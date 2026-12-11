# Apache httpd 2.4.72 安全修复分析：CVE-2026-137827 与 CVE-2026-130807

分析对象：Apache HTTP Server 2.4.71（最后受影响版本）→ 2.4.72（2026-12-09 发布）。
上游仓库：<https://github.com/apache/httpd>（本地克隆的 `2.4.x` 分支，含 2.4.72 tag）。
官方公告：<https://httpd.apache.org/security/vulnerabilities_24.html>（Fixed in 2.4.72 章节）。

两个漏洞均位于 **HTTP/2 多线程模型** 与 **连接级共享状态** 的交界处：

- CVE-2026-137827（critical）：mod_http2 反向 DNS 查询在**主连接 pool** 上的并发使用；
- CVE-2026-130807（important）：mod_ssl 在 HTTP/2 连接关闭时**过早释放 SSL\***，与请求工作线程竞争。

---

## 1. CVE-2026-137827 — mod_http2 reverse-DNS race / heap corruption

### 1.1 公告要点

> Missing synchronization in mod_http2 in Apache HTTP Server 2.4.17 through 2.4.71
> allows a remote attacker to corrupt heap memory and crash a child process, possibly
> leading to remote code execution, via concurrent HTTP/2 requests to a resource that
> requires a reverse DNS lookup of the client address. Only servers with HTTP/2 enabled
> in a configuration which performs reverse DNS lookups of the client address (such as
> `Require host` or `HostnameLookups On`) are affected.

- 报告：2026-11-24，Bartlomiej Dmitruk（striga.ai）
- 修复：`2bdd1d8a4be2c35a35a0d4267e545e21c10e4571`（2.4.x，PR #1188），对应 trunk
  `bb505cfe360980fec693c24d326743de1a99ba2e`
- 影响：2.4.17 – 2.4.71；触发条件：HTTP/2 + 客户端地址反向 DNS（`Require host` /
  `HostnameLookups On`）+ 并发请求

### 1.2 漏洞代码路径

1. `modules/http2/h2_c2.c: h2_c2_create()`（2.4.71）为每个 HTTP/2 stream 创建一个
   “secondary connection” 并在 h2 worker 线程中处理请求：

   ```c
   c2 = (conn_rec *) apr_palloc(pool, sizeof(conn_rec));
   memcpy(c2, c1, sizeof(conn_rec));     /* client_addr / local_addr 指针被复制 */
   c2->master = c1;
   c2->pool   = pool;
   ```

   `c2->client_addr` 与主连接 `c1->client_addr` 指向**同一个 `apr_sockaddr_t`**，且该对象
   分配在主连接的 pool（`sockaddr->pool == c1->pool`）。

2. `Require host` 触发 `ap_get_useragent_host(..., REMOTE_DOUBLE_REV)`：
   `server/core.c: ap_get_remote_host()` 调用
   `apr_getnameinfo(&conn->remote_host, conn->client_addr, 0)`。

3. APR（`network_io/unix/sockaddr.c: apr_getnameinfo()`）在解析成功后执行：

   ```c
   *hostname = sockaddr->hostname = apr_pstrdup(sockaddr->pool, tmphostname);
   ```

   即：**把解析结果写回共享的 `apr_sockaddr_t`，并从主连接 pool 分配内存**。

4. mod_http2 的 h2 worker 线程（每个 stream 一个 c2）与主连接线程（h2 session /
   nghttp2 回调 / stream pool 的创建销毁）会**并发**操作同一个非线程安全的 APR pool
   及其 allocator。`apr_palloc()` 的 `first_avail`/freelist 操作没有加锁，导致：

   - 两个线程可能拿到同一块内存（hostname 互相覆盖）；
   - `apr_allocator_alloc/free` 的 freelist 被并发修改，节点重复入链/丢失；
   - 后续 MPM 回收连接 pool（`apr_pool_clear()`）时访问到损坏的节点链 → SIGSEGV。

### 1.3 修复 diff（2.4.x 2bdd1d8，摘录）

`modules/http2/h2_c2.c`：新增 `h2_c2_copy_sockaddr()`，在 `h2_c2_create()` 中把
client/local 地址复制到 **c2 自己的 pool**：

```c
static void h2_c2_copy_sockaddr(apr_sockaddr_t **dst, apr_sockaddr_t *src,
                                apr_pool_t *pool)
{
    if (src == NULL) { *dst = NULL; return; }
#if APR_VERSION_AT_LEAST(1,6,0)
    if (apr_sockaddr_info_copy(dst, src, pool) == APR_SUCCESS) return;
#endif
    *dst = (apr_sockaddr_t *)apr_pmemdup(pool, src, sizeof(*src));
    (*dst)->pool = pool;
    (*dst)->next = NULL;
    (*dst)->hostname = NULL;
}

conn_rec *h2_c2_create(...)
{
    ...
    memcpy(c2, c1, sizeof(conn_rec));

    h2_c2_copy_sockaddr(&c2->client_addr, c1->client_addr, pool);
    h2_c2_copy_sockaddr(&c2->local_addr,  c1->local_addr,  pool);
    ...
}
```

`modules/metadata/mod_remoteip.c`：secondary connection 上 `r->useragent_addr` 也改为
请求 pool 内的私有副本（mod_remoteip 场景同样的共享问题）。

修复后，`apr_getnameinfo()` 写回的 `sockaddr->hostname` 与分配均落在该 HTTP/2
请求自己的 pool 内，不再与主连接线程/其他 stream 共享。

---

## 2. CVE-2026-130807 — mod_ssl UAF in connection shutdown with HTTP/2

### 2.1 公告要点

> Use after free in mod_ssl in Apache HTTP Server 2.4.17 through 2.4.71 on all platforms
> allows an unauthenticated client to crash a child process or possibly execute arbitrary
> code via a TLS protocol error sent on an HTTP/2 connection while requests are in progress.

- 报告：2026-11-05（Google Cloud VRT：Simon Scannell、Anthony Weems）；
  2026-11-17（Assetnote：Adam Kues）
- 修复：`8c197121a5f6eb4471b95ff2871ef4f5dff08c76`（2.4.x，PR #1187），对应 trunk
  `50ab2d5a138b4f8627b2d7e50dd5558c28589994`
- 同一 PR #1187 还包含 CVE-2026-106165（`ffbc463`）与 CVE-2026-121991（`3223ae0`）的修复

### 2.2 漏洞代码路径

1. HTTP/2 请求在 mod_http2 worker 线程的 secondary connection 上处理。mod_ssl 的请求
   hook 通过回退拿到**主连接**的 SSL 状态（`modules/ssl/ssl_util.c:108` 等）：

   ```c
   sslconn = myConnConfig(r->connection);
   if (!(sslconn && sslconn->ssl) && r->connection->master)
       sslconn = myConnConfig(r->connection->master);
   ```

2. 每个请求都会经过 `ssl_hook_ReadReq()` / `ssl_hook_Fixup()` 等 hook，它们直接使用
   `SSL *ssl = sslconn->ssl;` 并调用 OpenSSL（`SSL_get_servername()`、
   `SSL_get_version()`、SAN/证书变量提取等）。

3. 连接关闭路径 `modules/ssl/ssl_engine_io.c: ssl_filter_io_shutdown()`（2.4.71）在
   TLS shutdown 后**立即释放** SSL 对象：

   ```c
   if (sslconn->client_cert) {
       X509_free(sslconn->client_cert);
       sslconn->client_cert = NULL;
   }
   SSL_free(ssl);
   sslconn->ssl = NULL;
   filter_ctx->pssl = NULL;
   ```

4. 客户端在 HTTP/2 连接上发送 **TLS 协议错误**（如坏 MAC 记录）时，主连接线程读取失败、
   关闭 HTTP/2 会话并走到 EOC → `ssl_filter_io_shutdown()` → `SSL_free()`。此时 worker
   线程可能正处于 mod_ssl 请求 hook 中、已经取到 `sslconn->ssl` 指针，随后继续访问已释放
   的 SSL 对象 → **use-after-free**。worker 线程只有到连接 pool 销毁时才保证全部结束，
   因此不能在此刻释放。

### 2.3 修复 diff（2.4.x 8c19712，摘录）

```c
static void ssl_filter_io_shutdown(ssl_filter_ctx_t *filter_ctx,
                                   conn_rec *c, int abortive)
{
    ...
    filter_ctx->pssl = NULL; /* so filters know we've been shutdown */
    if (c->outgoing) {
        /* 出站（proxy）连接没有 worker 线程，保持立即释放 */
        if (sslconn->client_cert) { X509_free(sslconn->client_cert); ... }
        SSL_free(ssl);
        sslconn->ssl = NULL;
    }
    /* 入站连接：把 SSL* / client_cert 延迟到连接 pool cleanup 释放 */
}

static apr_status_t ssl_io_filter_cleanup(void *data)
{
    ssl_filter_ctx_t *filter_ctx = data;
    SSLConnRec *sslconn = filter_ctx->config;

    if (filter_ctx->pssl) {
        SSL_free(filter_ctx->pssl);
        sslconn->ssl = filter_ctx->pssl = NULL;
    }
    else if (sslconn && sslconn->ssl) {
        if (sslconn->client_cert) { X509_free(sslconn->client_cert); ... }
        SSL_free(sslconn->ssl);
        sslconn->ssl = NULL;
    }
    return APR_SUCCESS;
}
```

修复后：入站连接 shutdown 时只做 TLS shutdown，`sslconn->ssl` 保持指向已 shutdown 但
仍分配的对象；`filter_ctx->pssl` 清空以阻止过滤器继续使用。真正的 `SSL_free()` 延迟到
连接 pool 销毁（所有 h2 worker 线程结束后）。

> 相关但不同 CVE 的同一批修复：`ffbc463`（worker 不得修改主连接 SSL* 的 app_data2、
> `ssl_hook_Access_classic` 在 secondary connection 上只读判断）、`3223ae0`
> （per-directory SSLVerifyDepth 应用顺序）。

---

## 3. 复现环境与检测方法

- Docker 镜像同时构建 2.4.71（vulnerable）与 2.4.72（fixed），ASan 版本 +
  Valgrind 用 plain 版本（见 `lab/Dockerfile`）。
- CVE-2026-137827：h2c 监听 8080，`<Location /dns> Require host <长主机名>`；
  客户端在容器内用 Python h2 并发请求 `/dns`。为了让微秒级 pool 竞争窗口稳定出现，
  使用 `tools/getnameinfo_sync.c`（LD_PRELOAD）把成功的 `getnameinfo()` 返回对齐到
  20 ms tick，使大量 worker 同时执行 `apr_pstrdup(sockaddr->pool, ...)`。该 shim
  不改变解析结果，只是把并发时序放大。
- CVE-2026-130807：TLS 8443 + ALPN h2；客户端突发请求后立即注入坏 MAC TLS 记录，
  触发主连接 shutdown；用 Valgrind 检测未被 ASan 插桩的 OpenSSL 内部读。
- 对照实验：同一负载在 2.4.72 上运行。

（具体命令与证据见 `README.md`、`evidence/`。）

---

## 4. 本实验复现结果

环境：`lab/` 中 Docker 镜像同时含 2.4.71 / 2.4.72（ASan 构建，`-no-pie`）与
2.4.71-osslasan（httpd + OpenSSL 均 ASan 插桩）。客户端在容器内经 127.0.0.1 访问。

### 4.1 CVE-2026-137827

- 触发配置：h2c `:8080`，`<Location /dns> Require host dnsaaa...a.lab`；
  `/etc/hosts` 将 127.0.0.1 的规范名设为该 200 字符主机名，使
  `ap_get_useragent_host(REMOTE_DOUBLE_REV)` 每次都成功执行 `apr_getnameinfo()`。
- 时序放大：`tools/getnameinfo_sync.c`（LD_PRELOAD）把成功的 `getnameinfo()` 返回
  对齐到 20 ms tick，使大量 h2 worker 同时执行
  `apr_pstrdup(sockaddr->pool, ...)`；不改变解析结果。
- 客户端：`client/h2_dns_race.py --mode churn --streams 300 --connections 6`。
- 结果（2.4.71）：子进程反复 `SIGSEGV`；gdb 中断显示崩溃栈为

  ```
  #0 apr_pool_clear ()
  #1 ap_queue_info_push_pool ()      mpm_fdqueue.c:236
  #2 close_connection ()             event.c:887
  ```

  说明 MPM 回收连接 transaction pool 时踩到被并发写坏的 pool 结构；同一时刻大量
  h2 worker 位于 `getaddrinfo -> do_double_reverse -> ap_get_remote_host`
  （见 `lab/evidence/dns_race_gdb_backtrace.txt`）。
- 实测计数：2.4.71 在 70 秒内 58 次子进程 `SIGSEGV`、161 次连接失败；
  同负载 2.4.72 为 0 次崩溃、0 次连接失败（124,428 请求完成）。
  证据：`lab/evidence/dns_race_2.4.71_crashes.txt`、
  `lab/evidence/dns_race_2.4.72_control.txt`。

### 4.2 CVE-2026-130807

- 触发配置：TLS `:8443` + ALPN h2；`SSLOptions +StdEnvVars +ExportCertData`、
  `SSLVerifyClient optional`（客户端证书带 4000 个 SAN，拉长 `ssl_hook_Fixup`
  持有 SSL* 的窗口）；客户端在请求进行中注入坏 MAC TLS 记录。
- gdb 断点 `ssl_filter_io_shutdown`（2.4.71）：
  - 进入函数时 worker 停在 `ssl_hook_Fixup`，其 `ssl` 局部量等于
    `filter_ctx->pssl`（两者均为 `0x624000252100`）；
  - `finish` 执行完 `SSL_free()` 后，ASan shadow byte = `0xfd`，即该 SSL 对象已释放。
  （`lab/evidence/ssl_uaf_gdb_same_pointer_2.4.71.txt`、
   `lab/evidence/ssl_uaf_workers_in_fixup_at_shutdown.txt`）
- 对照（2.4.72）：同一 `ssl_filter_io_shutdown` 断点、同一指针，函数返回后
  ASan shadow = `0x00`，即 SSL* **未释放**（延迟到连接 pool cleanup）。
  （`lab/evidence/ssl_fixed_control_2.4.72.txt`）
- 直接检测：`Dockerfile.openssl-asan`（httpd 与 OpenSSL 3.0.22 均 ASan 插桩）。
  为消除 race 的调度不确定性，gdb 先让 worker 停在 `ssl_hook_Fixup` 中
  （已完成 `ssl = sslconn->ssl`），再通过该请求的真实 connection 找到连接
  SSL filter 的 `ssl_filter_ctx_t`，调用**真实的**
  `ssl_filter_io_shutdown(filter_ctx, c1, 0)`，然后恢复 worker。ASan 直接报告：

  ```
  ==25==ERROR: AddressSanitizer: heap-use-after-free on address 0x...2130
  READ of size 8 thread T4
      #0 SSL_get_servername            libssl ssl_lib.c:2827
      #1 ssl_hook_Fixup                ssl_engine_kernel.c:1378
      ... h2_c2_process -> slot_run
  freed by thread T4 here:
      #2 SSL_free                      ssl_lib.c:1270
      #3 ssl_filter_io_shutdown        ssl_engine_io.c:1162
  0x...2130 is located 48 bytes inside of 7608-byte region [0x...2100, ...)
  ```

  即 h2 worker 在 `ssl_hook_Fixup` 中用已释放的 SSL* 调用
  `SSL_get_servername()`。完整报告见
  `lab/evidence/ssl_uaf_asan_report_full.txt`。

  说明：该报告中的释放调用由 gdb 确定性触发（避免依赖微秒级调度窗口）；
  同一函数由客户端 TLS 协议错误自然触发的证据见 4.2 的断点/线程栈与
  `ssl_uaf_workers_in_fixup_summary.txt`。两者使用相同的真实函数、连接与
  filter context，未修改目标代码。

### 4.3 结论

- CVE-2026-137827：共享 `apr_sockaddr_t` 使反向 DNS 解析写主连接 pool，2.4.71
  在并发 h2 请求下发生堆破坏并在连接 pool 回收时崩溃；2.4.72 的
  `h2_c2_copy_sockaddr()` 修复后同一负载稳定。
- CVE-2026-130807：2.4.71 在连接 shutdown 时立即 `SSL_free()`，而 h2 worker
  仍持有同一 SSL*；2.4.72 将释放延迟到连接 pool cleanup，函数返回时对象仍存活。
