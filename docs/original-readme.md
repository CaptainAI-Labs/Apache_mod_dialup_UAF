# Apache httpd CVE-2026-137827 / CVE-2026-130807 复现报告

本目录包含 2026-12-09 Apache HTTP Server 2.4.72 修复的两个 HTTP/2 漏洞的
commit/diff 分析、Docker 漏洞环境与复现证据：

- **CVE-2026-137827（critical）**：mod_http2 反向 DNS 查询并发使用主连接
  pool，导致堆破坏，可崩溃子进程并可能 RCE。
- **CVE-2026-130807（important）**：mod_ssl 在 HTTP/2 连接 shutdown 时过早
  `SSL_free()`，与请求 worker 线程的 `ssl_hook_*` 使用形成 UAF。

## 结论速览

| 项目 | CVE-2026-137827 | CVE-2026-130807 |
|---|---|---|
| 受影响 | 2.4.17 – 2.4.71 | 2.4.17 – 2.4.71 |
| 修复 commit | `2bdd1d8`（PR #1188，trunk `bb505cfe`） | `8c19712`（PR #1187，trunk `50ab2d5a`） |
| 触发条件 | HTTP/2 + `Require host`/`HostnameLookups On` + 并发请求 | HTTP/2 (TLS) + 请求进行中时发送 TLS 协议错误 |
| 本实验复现 | 2.4.71 子进程反复 SIGSEGV（`apr_pool_clear`）；2.4.72 同负载 0 崩溃 | 真实 TLS 错误进入 `ssl_filter_io_shutdown`；worker 持有的 SSL* 与 `filter_ctx->pssl` 相同；ASan 直接报告 worker 在 `ssl_hook_Fixup -> SSL_get_servername` 读取已释放 SSL*（2.4.71）；2.4.72 shutdown 不释放（shadow `0x00`） |

详细 commit/diff 分析：[`analysis/commit-diff.md`](analysis/commit-diff.md)。
环境与命令：[`lab/README.md`](lab/README.md)。证据：[`lab/evidence/`](lab/evidence/)。

## 1. 环境（Docker）

`lab/Dockerfile` 从源码构建（带校验和验证）：

- `/opt/httpd-2.4.71`、`/opt/httpd-2.4.72`：ASan 构建（`-no-pie`，规避
  `vm.mmap_rnd_bits=32` 下 ASan 启动崩溃）；
- `/opt/httpd-2.4.71-plain`、`/opt/httpd-2.4.72-plain`：普通构建（Valgrind）；
- `lab/Dockerfile.openssl-asan`：httpd 2.4.71 + ASan 插桩 OpenSSL 3.0.22，
  用于直接检测 libssl 内的 UAF 读。

配置：

- `:8080` h2c；`/dns` 由 `Require host dnsaaa...a.lab` 保护（反向 DNS）；
- `:8443` TLS + ALPN h2；`SSLOptions +StdEnvVars +ExportCertData`、
  `SSLVerifyClient optional`，客户端证书带 4000 个 SAN（拉长
  `ssl_hook_Fixup` 持有 SSL* 的窗口）；
- `lab/tools/getnameinfo_sync.c`：LD_PRELOAD 时序放大器，把成功的
  `getnameinfo()` 返回对齐到 20 ms tick（不改变解析结果）。

详细启动命令见 [`lab/README.md`](lab/README.md)。

## 2. CVE-2026-137827 复现结果

- 漏洞代码链：`h2_c2_create()` 的 `memcpy` 使每个 HTTP/2 stream 的 secondary
  connection 与主连接共享同一个 `apr_sockaddr_t`；`Require host` →
  `ap_get_useragent_host(REMOTE_DOUBLE_REV)` → `apr_getnameinfo()` 在解析成功后
  执行 `sockaddr->hostname = apr_pstrdup(sockaddr->pool, name)`，即从**主连接
  pool**分配并写回共享对象。并发 h2 worker 与主连接线程同时操作该非线程安全
  pool，破坏堆结构。
- 实测：`client/h2_dns_race.py --mode churn --streams 300 --connections 6`
  在 2.4.71 上触发子进程反复 `SIGSEGV`；gdb 显示崩溃在 MPM 回收连接
  transaction pool 的 `apr_pool_clear()`，同时大量 worker 位于
  `getaddrinfo -> ap_get_remote_host`（证据
  [`lab/evidence/dns_race_gdb_backtrace.txt`](lab/evidence/dns_race_gdb_backtrace.txt)）。
- 修复对照：2.4.72 同一负载（124,428 请求）0 次崩溃、0 次连接失败；
  漏洞版同负载 70 秒内 58 次子进程 SIGSEGV、161 次连接失败
  （`lab/evidence/dns_race_2.4.71_crashes.txt`）。

## 3. CVE-2026-130807 复现结果

- 漏洞代码链：h2 worker 的 mod_ssl 请求 hook 通过
  `modssl_request_is_tls()` 回退使用**主连接**的 `SSLConnRec->ssl`；客户端在
  请求进行中发送坏 MAC TLS 记录，主连接线程 shutdown 时
  `ssl_filter_io_shutdown()` 立即 `SSL_free()`。worker 已取得的 SSL* 变成悬空
  指针，随后 hook 中的 OpenSSL 调用形成 UAF。
- 实测（2.4.71）：
  - 真实 TLS 错误触发 `ssl_filter_io_shutdown(abortive=0)`；
  - gdb 在 shutdown 入口捕获到 4–6 个 worker 位于
    `ssl_hook_Fixup -> modssl_var_extract_san_entries`，持有 SSL*
    （[`lab/evidence/ssl_uaf_workers_in_fixup_summary.txt`](lab/evidence/ssl_uaf_workers_in_fixup_summary.txt)）；
  - 停驻 worker 读取的 `ssl` 与 `filter_ctx->pssl` 完全相等
    （`0x624000252100`），`finish` 执行 `SSL_free()` 后 ASan shadow =
    `0xfd`（已释放）
    （[`lab/evidence/ssl_uaf_gdb_same_pointer_2.4.71.txt`](lab/evidence/ssl_uaf_gdb_same_pointer_2.4.71.txt)）；
  - **ASan 直接检测到 UAF**：在 ASan 插桩 OpenSSL 构建上，gdb 让 worker 停在
    `ssl_hook_fixup` 并调用真实的 `ssl_filter_io_shutdown()` 释放 SSL*，恢复
    worker 后 ASan 报告 `heap-use-after-free`：
    `SSL_get_servername (ssl_lib.c:2827) <- ssl_hook_Fixup (ssl_engine_kernel.c:1378)`，
    释放栈 `SSL_free <- ssl_filter_io_shutdown (ssl_engine_io.c:1162)`。
    完整报告：
    [`lab/evidence/ssl_uaf_asan_report_full.txt`](lab/evidence/ssl_uaf_asan_report_full.txt)。
- 修复对照（2.4.72）：同一断点、同一指针，`ssl_filter_io_shutdown` 返回后
  ASan shadow = `0x00`，SSL* 未释放（延迟到连接 pool cleanup）
  （[`lab/evidence/ssl_fixed_control_2.4.72.txt`](lab/evidence/ssl_fixed_control_2.4.72.txt)）。

## 4. 复现工具

- `lab/client/h2_dns_race.py`：h2c 并发/连接重建/长主机名反向 DNS 压力；
- `lab/client/h2_tls_uaf.py`：TLS+h2 请求突发/drip + 坏 MAC TLS 记录；
- `lab/tools/getnameinfo_sync.c`：CVE-2026-137827 时序放大；
- `lab/tools/analyze_*.py`、`scan_loop.py`、`holder_bp.py`：gdb 下定位
  worker 持有的 SSL*、执行 `SSL_free` 并检查 ASan shadow；
- `lab/tools/run_ssl_uaf_osslasan.sh`、`search_uaf_osslasan.sh`、
  `multishot_holder.sh`：ASan 插桩 OpenSSL 的直接检测脚本。

## 5. 备注

- 以上均在本机 Docker 内完成，客户端只访问容器内 127.0.0.1；
- ASan `log_path` 是文件名前缀，报告落在 `run/*/asan/asan.<pid>`；
- CVE-2026-130807 的直接 ASan 报告依赖“worker 在 hook 中恰好跨越
  `SSL_free`”的调度窗口；本实验已用 gdb 证明该条件（同一指针、释放后
  shadow 被污染）并用 2.4.72 对照证明修复，未对目标代码做任何修改。
