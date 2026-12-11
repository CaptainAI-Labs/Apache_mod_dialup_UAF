#!/usr/bin/env python3
"""Patch apr_pools.c with per-thread allocation logging (binary records).

Records: kind, tid, pool, addr, size, node, caller0, caller1
  kind 1 = apr_palloc, 2 = apr_allocator_alloc
Each thread appends to $APR_ALOG_DIR/alog.<tid> with direct write(2).
"""
import sys

path = sys.argv[1]
s = open(path).read()

helper = r'''
/* ---- lab allocation logging (CVE-2026-137827 analysis) ---- */
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

struct alog_rec {
    unsigned int kind;
    unsigned int pad;
    long long tid;
    long long pid;
    unsigned long long pool;
    unsigned long long addr;
    unsigned long long size;
    unsigned long long node;
    unsigned long long ra0;
    unsigned long long ra1;
    unsigned long long tsc;
    unsigned long long ns;
    unsigned long long th;
};
static __thread int alog_fd = -1;

static unsigned long long alog_tsc(void)
{
    unsigned int lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((unsigned long long)hi << 32) | lo;
}

static unsigned long long alog_fnv(const char *s)
{
    unsigned long long h = 1469598103934665603ULL;
    if (!s) return 0;
    while (*s) {
        h ^= (unsigned char)*s++;
        h *= 1099511628211ULL;
    }
    return h;
}

static void alog_write(unsigned int kind, const void *pool, const void *addr,
                       unsigned long long size, const void *node,
                       void *ra0, void *ra1, unsigned long long th)
{
    struct alog_rec r;
    struct timespec _ts;
    if (alog_fd < 0) {
        char p[256];
        const char *d = getenv("APR_ALOG_DIR");
        if (!d) d = "/tmp";
        snprintf(p, sizeof(p), "%s/alog.%ld", d, (long)syscall(SYS_gettid));
        alog_fd = open(p, O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (alog_fd < 0) return;
    }
    memset(&r, 0, sizeof(r));
    r.kind = kind;
    r.tid = (long long)syscall(SYS_gettid);
    r.pid = (long long)getpid();
    r.pool = (unsigned long long)(unsigned long)pool;
    r.addr = (unsigned long long)(unsigned long)addr;
    r.size = size;
    r.node = (unsigned long long)(unsigned long)node;
    r.ra0 = (unsigned long long)(unsigned long)ra0;
    r.ra1 = (unsigned long long)(unsigned long)ra1;
    r.tsc = alog_tsc();
    clock_gettime(CLOCK_MONOTONIC, &_ts);
    r.ns = (unsigned long long)_ts.tv_sec * 1000000000ULL + _ts.tv_nsec;
    r.th = th;
    { ssize_t rc = write(alog_fd, &r, sizeof(r)); (void)rc; }
}
/* ---- end logging ---- */
'''

anchor = '#include "apr_private.h"'
assert anchor in s
s = s.replace(anchor, anchor + "\n" + helper, 1)

# log apr_palloc: right after the have_mem label
anchor2 = "have_mem:\n#if HAVE_VALGRIND"
assert anchor2 in s, "have_mem anchor not found"
s = s.replace(
    anchor2,
    "have_mem:\n"
    "    alog_write(1, pool, mem, (unsigned long long)in_size, active,\n"
    "               __builtin_return_address(0),\n"
    "               __builtin_return_address(1),\n"
    "               alog_fnv(pool ? pool->tag : NULL));\n"
    "#if HAVE_VALGRIND", 1)

# log pool lifecycle events (kind 5=create, 6=clear, 7=destroy)
anchor_create = """    *newpool = pool;

    return APR_SUCCESS;
}"""
assert s.count(anchor_create) >= 1, "create anchor missing"
s = s.replace(anchor_create, """    *newpool = pool;

    alog_write(5, pool, parent, 0, NULL,
               __builtin_return_address(0),
               __builtin_return_address(1), 0);

    return APR_SUCCESS;
}""", 1)

anchor_clear = """APR_DECLARE(void) apr_pool_clear(apr_pool_t *pool)
{
"""
assert anchor_clear in s, "clear anchor missing"
s = s.replace(anchor_clear, anchor_clear +
              "    alog_write(6, pool, NULL, 0, NULL,\n"
              "               __builtin_return_address(0),\n"
              "               __builtin_return_address(1), 0);\n", 1)

anchor_destroy = """APR_DECLARE(void) apr_pool_destroy(apr_pool_t *pool)
{
"""
assert anchor_destroy in s, "destroy anchor missing"
s = s.replace(anchor_destroy, anchor_destroy +
              "    alog_write(7, pool, NULL, 0, NULL,\n"
              "               __builtin_return_address(0),\n"
              "               __builtin_return_address(1), 0);\n", 1)

# log allocator_alloc: before its final return node
anchor3 = """    APR_VALGRIND_UNDEFINED(node->first_avail, size - APR_MEMNODE_T_SIZE);

    return node;
}"""
assert anchor3 in s, "allocator_alloc return anchor not found"
s = s.replace(
    anchor3,
    """    APR_VALGRIND_UNDEFINED(node->first_avail, size - APR_MEMNODE_T_SIZE);

    alog_write(2, allocator, node, (unsigned long long)size, NULL,
               __builtin_return_address(0),
               __builtin_return_address(1), 0);

    return node;
}""", 1)

open(path, "w").write(s)
print("patched", path)
