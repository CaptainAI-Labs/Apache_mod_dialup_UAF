# 证据索引

## CVE-2026-137827（mod_http2 反向 DNS 竞态）

| 文件 | 内容 |
|---|---|
| `dns_race_2.4.71_client.txt` | 2.4.71 客户端输出（70 s，191,246 请求，161 连接失败） |
| `dns_race_2.4.71_crashes.txt` | error_log 中 58 条 `AH00051: child pid ... exit signal Segmentation fault (11)` |
| `dns_race_2.4.71_error_log.txt` | 完整 error_log |
| `dns_race_2.4.72_control.txt` | 2.4.72 同负载对照：0 崩溃、0 连接失败（124,428 请求） |
| `dns_race_gdb_backtrace.txt` | gdb 在 `ssl_filter_io_shutdown`/崩溃点的线程转储：崩溃线程位于 `apr_pool_clear <- ap_queue_info_push_pool <- close_connection`；大量 worker 位于 `getaddrinfo -> do_double_reverse -> ap_get_remote_host` |

## CVE-2026-130807（mod_ssl shutdown UAF）

| 文件 | 内容 |
|---|---|
| `ssl_uaf_asan_report_full.txt` | **ASan 直接报告**：`heap-use-after-free`，worker（T4）在 `ssl_hook_fixup -> SSL_get_servername`（ssl_lib.c:2827）读取已释放 SSL*；释放栈 `SSL_free <- ssl_filter_io_shutdown`（ssl_engine_io.c:1162）；对象为 7608 字节 SSL，读地址在对象内偏移 48 |
| `ssl_uaf_manual_shutdown_analysis.txt` | 生成上述报告时 gdb 的步骤日志：HOOK ssl=0x624000252100 → 找到真实 filter_ctx（pssl 相同）→ 调用真实 `ssl_filter_io_shutdown` → shadow=0xfd → 恢复 worker |
| `ssl_uaf_manual_shutdown_gdb.txt` | 对应 gdb 输出 |
| `ssl_uaf_workers_in_fixup_at_shutdown.txt` / `_summary.txt` | 客户端坏 MAC TLS 记录自然触发 shutdown 时，多个 worker 正停在 `ssl_hook_Fixup -> modssl_var_extract_san_entries` 并持有 SSL* |
| `ssl_uaf_gdb_same_pointer_2.4.71.txt` | worker 的 `ssl` 与 `filter_ctx->pssl` 相同（0x624000252100）；`finish`（SSL_free）后 ASan shadow=0xfd |
| `ssl_fixed_control_2.4.72.txt` | 2.4.72 对照：同一断点/指针，`ssl_filter_io_shutdown` 返回后 shadow=0x00（未释放，延迟到 pool cleanup） |
| `ssl_uaf_gdb_sync_2.4.71.txt`、`ssl_uaf_gdb_hook_parked_2.4.71.txt` | 其他确定性 gdb 尝试输出 |
| `ssl_uaf_attempt_*.txt`、`ssl_uaf_delay_*.txt`、`ssl_uaf_natural_*.txt`、`ssl_uaf_ossl_holder_*.txt`、`ssl_uaf_osslasan_attempt_*.txt` | 时序扫描过程记录（holders=0 等探索结果） |

说明：ASan 报告中的释放调用由 gdb 以真实 filter_ctx/connection 确定性调用真实
`ssl_filter_io_shutdown()`；客户端 TLS 协议错误自然触达同一函数的证据见
`ssl_uaf_workers_in_fixup_*.txt` 与 `ssl_uaf_gdb_same_pointer_2.4.71.txt`。
目标代码未做任何修改。
