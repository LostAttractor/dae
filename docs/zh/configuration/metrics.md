# Prometheus 指标

`/metrics` 始终在 Unix socket 和已启用的 `api.listen` 上提供，采用普通用户权限，没有独立端口或开关。核心子系统与活动插件共用此端点，也与 `dae status`、`dae status --recent` 共享底层统计。

- **鉴权方式**：通过 HTTPS 携带 Bearer `user_key`（或 `admin_key`）、开启 `allow_lan_anonymous` 后由直连 LAN 访问，或通过本地 Unix socket 读取（`curl --unix-socket /var/run/dae.sock http://unix/metrics`）。
- **浏览器与反向代理**：Prometheus 使用显式原始 key 抓取，不带 `Origin` 头，不受 `web_origins` 限制。浏览器读取与 API 共用精确来源白名单、credentialed CORS 和 Fetch Metadata 校验（默认仅允许同源，`cross-site` 请求直接拒绝）。通过 HTTPS 反代监控时，代理必须验证 dae CA、重写 `Host`、保留 `Origin`、无条件设置 `X-Dae-Proxy: 1`，且仅使用 key/Cookie 鉴权，绝不借用代理的 LAN 匿名身份，也禁止 HTTP 或 Unix 上游（详见[同源 HTTPS 反向代理](api-client.md#同源-https-反向代理)）。
- **插件序列生命周期**：插件指标带 `plugin_type` 与 `plugin_instance` 标签，Prometheus 的 `instance` 仍表示采集目标。未变更的实例跨重载保留计数，重建实例从零开始，关闭实例会移除对应序列。`dae_plugin_instance_start_time_seconds` 记录实例激活时间；查询趋势请使用 `rate` 或 `increase` 处理计数重置。

```yaml
scrape_configs:
  - job_name: dae
    scheme: https
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/dae-user.key
    tls_config:
      ca_file: /etc/prometheus/dae-ca.pem
    static_configs:
      - targets: ['192.168.1.1:9080']
```

## 核心流量统计

| 指标 | 标签 | 口径与生命周期 |
| --- | --- | --- |
| `dae_process_connections_total` | `network` | 进程生命周期内的用户态连接总数，与全局 status 共用数据源。 |
| `dae_process_traffic_bytes_total` | `network`, `direction` | 进程生命周期内的有效载荷字节数（包含观察到的内核直连 TCP/UDP 流量），与全局 status 共用数据源。 |
| `dae_group_connections_total` | `outbound`, `network` | 按出站组累计的进程生命周期用户态连接数，包含已回收路径。 |
| `dae_group_traffic_bytes_total` | `outbound`, `network`, `direction` | 按出站组累计的进程生命周期有效载荷字节数，包含已回收路径。 |
| `dae_group_selection_switches_total` | `outbound`, `reason` | 按出站组累计的节点切换次数，`reason` 取值 `failover`（故障转移）、`reselect`（自动重选）、`manual`（手动切换）；自动切换按每个实际变更节点的网络（`tcp4`/`tcp6`/`udp4`/`udp6`）各计 1 次（不含逐连接选路的 `random` 组），手动切换每次选择器变更计 1 次；活跃组跨重载保留，与 status 中的 `switches` 共用数据源。 |
| `dae_group_available_seconds_total` | `outbound` | 出站组累计可用秒数；可用 `rate(dae_group_available_seconds_total[24h])` 在任意 Prometheus 时间窗内计算精确时间加权可用率，不受抓取间隔影响。 |
| `dae_group_unavailable_total` | `outbound` | 出站组从可用转为不可用的累计次数（与节点级 `dae_node_unavailable_total` 对称）。 |
| `dae_node_alive_seconds_total` | `id`, `subtag`, `dialer` | 节点累计存活秒数（`rate(dae_node_alive_seconds_total[24h])` 可在任意窗口计算精确时间加权可用率）。 |
| `dae_group_timestamp_seconds` | `outbound`, `event` | 出站组可用性与选路切换事件的 Unix 时间戳（`available_since`、`failure_started`、`last_switch`、`last_failover`）。 |
| `dae_geo_traffic_bytes_total` | `country`, `direction` | 按两位大写 ISO-3166 alpha-2 国家/地区代码统计的累计观测有效载荷字节数（严格有界基数，绝不导出 MAC、IP、域名或 ASN）。 |
| `dae_inbound_probes_total` | `type` | WAN 入口 NAT 前未匹配本机 socket 的报文数（`tcp_syn_no_local_listener`、`udp_no_local_listener`），以及超出预算而省略的入站流观测事件数（`budget_dropped`）。内核程序重载时归零。 |

- 多时间窗观测统计（`POST /api/moon/stats`，见[运行时观测](observability.md)）直接复用同一 `stats.Store` 流量采样，不重复维护计数器。
- 回收路径明细或替换节点不会减少进程或出站组总量。
- 从配置中移除出站组会隐藏其序列；重新加入后从原累计值继续累加（包含移除期间排空的连接）。
- 路径级的连接、流量、拨号耗时和错误序列只保留当前配置中的节点；移除的路径在连接结束且最近一分钟历史过期后回收，重新出现时明细从零开始（历史趋势请用 `rate` 或 `increase`）。
- 设备身份（MAC）不作为 Prometheus 标签导出。
- 监听变更会先准备所需 socket，任一绑定失败都会拒绝配置并保留现有服务。

## DNS 登记表

| 指标 | 类型 | 含义 |
| --- | --- | --- |
| `dae_domain_registry_estimated_bytes` | Gauge | 用户态保留历史的估算字节数（并非进程 RSS 或内核表内存）。 |
| `dae_domain_registry_memory_limit_bytes` | Gauge | 该估算值对应的内存预算。 |
| `dae_domain_registry_pairs` | Gauge | 当前保留的域名–IP 配对数。 |
| `dae_domain_registry_incomplete_buckets` | Gauge | 当前历史不完整的 IP 桶数量。 |
| `dae_domain_registry_pair_omissions_total` | Counter | 累计配对漏记次数（同一配对重复漏记会重复计数）；跨 reload 保留，冷启动归零。 |

## UDP 丢包

`dae_udp_packet_drops_total{transport,direction,reason}` 是核心进程级累计指标（不带 `dae_plugin_` 前缀），跨重载不清零；所有标签组合在首次丢包前即以 `0` 导出。

- `direction` 为 `upload`（LAN 到外网）或 `download`。
- `transport` 标识在自身队列或协议中丢包的出站传输（`smux`、`tuic`、`hysteria2` 或 `juicity`）；dae 自身 UDP 数据路径和本地 socket 的丢包为空（下表记为 `—`）。
- 仅由实际丢包的那一层计数，收到通知的调用方不重复计数。
- 每种组合每分钟最多输出一条警告日志；正常运行的预期丢弃（`route_missing`、`filtered`、`closed_stream`、`carrier_closed`）只计数不打日志。

| `reason` | `direction` | `transport` | 含义 |
| --- | --- | --- | --- |
| `socket_overflow` | `upload` | — | tproxy UDP socket 接收队列溢出，随下一个入队数据报上报。 |
| `truncated` | `upload` | — | 数据报被截断。 |
| `route_missing` | `upload` | — | 内核路由记录已消失，或排队期间端点已被移除。 |
| `source_queue_full`、`task_limit`、`source_limit` | `upload` | — | 单源队列、全局任务数或积压源数量达到上限。 |
| `packet_memory_limit` | 两者 | —、`smux`（`upload`） | 共享 8 MiB 数据报内存预算已满。 |
| `expired` | `upload` | — | 截止前未能发出（含排队、建立、嗅探超时、阻塞写入）；配置换代取消的包不计入。 |
| `setup_capacity` | `upload` | — | 初始化关联或创建目的地 socket 时，共享慢操作额度已满。 |
| `setup_failed` | `upload` | — | 建立关联失败（路由、嗅探、MITM 或出站拨号），计入嗅探缓冲的全部包及回放失败的未发包。 |
| `slow_write_capacity` | `upload` | — | 阻塞 UDP 写入前，共享慢操作额度已满。 |
| `endpoint_limit` | `upload` | — | UDP 源端点数量已达上限。 |
| `packet_resource_limit` | `upload` | — | 进程级数据包资源上限或单源 socket 上限导致无法打开 UDP 关联或 socket。 |
| `dns_admission` | `upload` | — | 并发 DNS 查询数达到上限。 |
| `mitm_bridge_full` | 两者 | — | MITM HTTP/3 桥接队列已满。 |
| `filtered` | 两者 | — | 按请求路由的 MITM 源发往其他目的地，或改写目的地的 socket 收到非目标来源回包。 |
| `flow_queue_full` | `upload` | `smux` | `smux` 单流排队超过 64 KiB，淘汰该流最早的可丢数据报。 |
| `carrier_queue_full` | `upload` | `smux`、`tuic`、`hysteria2` | `smux` 会话超过 256 KiB（淘汰积压最多流的最早可丢包），或 QUIC DATAGRAM 发送队列已满。 |
| `codel` | `upload` | `smux` | CoDel 从 `smux` 流队首丢弃（排队超过 5 ms 持续 100 ms 以上，且超出基于速率和活跃流数的延迟阈值）。 |
| `socket_full` | `upload` | — | 出站 UDP socket 发送缓冲区已满（direct、Shadowsocks、SSR、SOCKS5、juicity 直接丢弃而不阻塞）。 |
| `too_large` | `upload` | `tuic`、`hysteria2` | QUIC 数据报超过最大单包尺寸，或所需分片数超过发送队列容量（32）。 |
| `carrier_closed` | `upload` | `tuic`、`hysteria2` | TUIC 或 Hysteria2 连接关闭时仍留在队列中的 QUIC 数据报。 |
| `transport_receive_full` | `download` | `tuic`、`hysteria2` | Hysteria2、TUIC 或 QUIC 数据报接收队列或分片重组表已满。 |
| `carrier_queue_full` | `download` | `hysteria2` | 端口跳跃接收队列已满（存放承载 Hysteria2 的 QUIC 包，QUIC 可能重传）。 |
| `unauthenticated` | `download` | `juicity` | 未 connect 的 juicity UDP socket 收到无法认证的数据报。 |
| `closed_stream` | `download` | —、`tuic`、`hysteria2` | 回包所属关联已关闭或正在关闭（`smux` 已关闭流收到的数据不计入，因会话无法再判断其承载类型）。 |
| `reply_queue_full` | `download` | — | 推送回包积压队列已满。 |
| `reply_socket_full` | `download` | — | 发往客户端的回包 socket 发送缓冲区已满（直接丢弃而不等待）。 |
| `reply_send_failed` | `download` | — | 向客户端发送回包失败（如无法建立回包 socket）；关联继续运行。 |

UDP 准入与排队关键机制：

- **端到端截止时间**：入口数据报在控制面转交、嗅探重放和 MITM 桥接全程保留原始截止时间，不会因重新入队而延期；过期包在转发或交付前丢弃（不约束传输内部或内核队列）。
- **8 MiB 共享数据包内存**：跨控制面代际统一核算入口包、嗅探待发包、MITM 桥接队列、推送回包积压和 `smux` 发送队列。转交所有权时连同内存预留一起移交，不做整包拷贝；已接纳的 `smux` 请求在预算内免受淘汰。解析器私有重组数据、DNS 请求副本、其他传输内部缓冲、空闲池和内核缓冲另计。
- **非阻塞 QUIC DATAGRAM 准入**：TUIC native UDP 与 Hysteria2 在载体队列满时直接丢包，不占住共享 UDP worker（`TryWriteTo` 返回 `ErrPacketDropped`，普通 `WriteTo` 按有损链路返回已写入）。分片数据报整体入队或整体丢弃：空间不足记一次 `carrier_queue_full`，所需分片超过 32 记 `too_large`。TUIC QUIC relay 模式和其他可靠流传输仍保留反压。
- **32 个慢操作额度**：关联初始化、目的地 socket 创建与阻塞 UDP 写入共用每控制面 32 个额度，为 128-worker 池中的其他就绪源留出余量。同一 worker 内的嵌套操作共用一份额度；拒绝准入时不阻塞、不新建 worker、不关闭关联。非阻塞发送不占额度，嗅探等待下一包时会释放 worker 与额度。

相关排队延迟与多路复用指标：

| 指标 | 类型 | 标签与含义 |
| --- | --- | --- |
| `dae_udp_queue_delay_seconds` | Histogram | `transport`（`smux`）；进程生命周期内数据报在发送队列中的等待时长，桶范围 1 ms 到 1 s。 |
| `dae_mux_lane_placements_total` | Counter | `lane`（`interactive`、`bulk_datagram`、`stream`）、`result`（`own` 本 lane 会话、`spare` 热备会话、`fallback` 其他 lane 会话）。 |

## 插件指标名称

下文插件指标名称均省略 **`dae_plugin_`** 前缀。Histogram 自动包含 `_bucket`、`_sum`、`_count`；耗时单位为秒，内存单位为字节。部分有界 Counter 标签组合在首次触发后才出现。采集只读取内存状态，不受日志级别影响。

## DNS 缓存

| 指标 | 类型 | 附加标签与含义 |
| --- | --- | --- |
| `dns_cache_lookups_total` | Counter | `result`：`hit`、`miss`、`bypass`（每次上游查询计一次）。 |
| `dns_cache_entries` | Gauge | 当前保留条目，包含等待过期清理的条目。 |
| `dns_cache_capacity_entries` | Gauge | 配置的条目上限。 |
| `dns_cache_memory_bytes` | Gauge | 保守计账内存（并非进程 RSS）。 |
| `dns_cache_memory_limit_bytes` | Gauge | 配置的计账内存上限。 |
| `dns_cache_evictions_total` | Counter | `reason`：`expired`、`capacity`。 |

- 命中、未命中和容量统计与插件 status 共用同一数据源。
- 不支持构造缓存 key 的查询记为 `bypass`；合法 key 未命中一律记为 `miss`，即使固定 TTL 为零或响应不可缓存。
- 惰性过期和后台清理均记为 `expired`，条目数或内存压力淘汰记为 `capacity`；覆盖同一 key 不计为淘汰。

## DNS 路由

| 指标 | 类型 | 附加标签 |
| --- | --- | --- |
| `dns_router_requests_total` | Counter | `entrypoint`, `result` |
| `dns_router_request_duration_seconds` | Histogram | `entrypoint` |
| `dns_router_upstream_attempts_total` | Counter | `upstream`, `transport`, `purpose`, `result` |
| `dns_router_upstream_attempt_duration_seconds` | Histogram | `upstream`, `transport`, `purpose` |
| `dns_router_policy_decisions_total` | Counter | `stage`, `action`, `purpose` |
| `dns_router_family_suppressions_total` | Counter | `family`：被抑制的地址族（`ipv4`、`ipv6`） |

- `entrypoint`：`middleware` 或跨插件显式调用的 `resolver`。请求耗时涵盖下游中间件和协同辅助任务。
- 请求 `result`：`success`、`bypass`、`error`、`timeout`、`canceled`。`success` 表示未返回错误（含 DNS 错误响应码与策略拒绝）。不支持的查询或前序插件已指定服务器的查询记为 `bypass`，但如果下游报错则按错误归类。
- `upstream` 与 `transport`：配置的上游 tag（动态指定服务器统一记为 `explicit`）；传输类型为 `udp`、`tcp`、`tls`、`https`、`quic`、`h3`。
- `purpose`：`query`、`probe`、`explicit`。地址族探测不增加客户端请求计数；多服务器竞速只算一次 resolver 调用，但每个服务器的传输交换单独计数（包括被取消的落选尝试）。
- 上游尝试 `result`：`success`、`truncated`、`error`、`timeout`、`canceled`。地址回退和 UDP/TCP 回退各自产生独立尝试；一次尝试对应一次 `transport.Exchange`（含内部 TCP 重连）。上游主机名解析不计入尝试，但其失败仍影响请求结果。无归属插件的独立 `Exchange` 调用不导出指标。
- 策略 `stage` 与 `action`：`request`（`asis`、`upstream`、`reject`）或 `response`（`accept`、`reject`、`reroute`），并以 `purpose`（`query` 或 `probe`）区分。

## Surge

| 指标 | 类型 | 附加标签与含义 |
| --- | --- | --- |
| `surge_modules` | Gauge | 已加载模块数。 |
| `surge_rules` | Gauge | `kind`：`script`、`url_rewrite`、`header_rewrite`、`body_rewrite`、`map_local`、`dns_host`、`destination`、`route`。 |
| `surge_scripts_total` | Counter | `phase`, `result`。 |
| `surge_script_duration_seconds` | Histogram | `phase`；仅统计实际 Runtime 执行耗时。 |
| `surge_execution_wait_duration_seconds` | Histogram | `kind`；等待执行槽位的耗时（含失败等待）。 |
| `surge_execution_slots_in_use` | Gauge | 已占用槽位数，含正文处理及 DNS 脚本后续解析。 |
| `surge_execution_slots_limit` | Gauge | 共享执行槽位上限。 |
| `surge_rule_matches_total` | Counter | `kind`：`url_rewrite`、`header_rewrite`、`body_rewrite`、`map_local`、`dns_host`。 |
| `surge_processing_skips_total` | Counter | `stage`, `reason`。 |
| `surge_runtime_info` | Gauge | `backend`：`quickjs` 或 `nodejs`（值为 `1`）。 |
| `surge_nodejs_workers` | Gauge | `state`：`active`、`idle`。 |
| `surge_nodejs_worker_limit` | Gauge | 当前实例的工作进程上限。 |
| `surge_nodejs_worker_starts_total` | Counter | 成功启动的应用工作进程数。 |
| `surge_nodejs_worker_start_failures_total` | Counter | 应用工作进程启动失败次数。 |
| `surge_nodejs_worker_reuses_total` | Counter | 从空闲池复用的租约次数。 |
| `surge_nodejs_worker_retirements_total` | Counter | `reason`：`idle` 或 `failed`（含取消）。 |
| `surge_nodejs_cgroup_memory_bytes` | Gauge | 缓存的进程池 `memory.current`（含内核计账，不等同于 RSS/PSS）。 |
| `surge_nodejs_cgroup_memory_peak_bytes` | Gauge | 内核记录的进程池 `memory.peak`。 |
| `surge_nodejs_cgroup_memory_limit_bytes` | Gauge | 进程池的 `memory.max`，继承 dae 的 cgroup 时为 `0`。 |
| `surge_nodejs_cgroup_oom_kills_total` | Counter | 进程池及工作进程的内核 `memory.events` `oom_kill` 计数（包含祖先组或宿主机 OOM 受害者，不等同于工作进程超限或回收次数）。 |
| `surge_nodejs_cgroup_sample_timestamp_seconds` | Gauge | 最近一次成功的 cgroup 采样时间戳，不可用时为 `0`。 |
| `surge_nodejs_idle_timeout_seconds` | Gauge | 多余空闲工作进程的回收超时时间。 |
| `surge_nodejs_rss_bytes` | Gauge | 已采样工作进程的 RSS 之和（共享页可能重复计入）。 |
| `surge_nodejs_pss_bytes` | Gauge | 已采样工作进程的 PSS 之和（共享页按比例分摊）。 |
| `surge_nodejs_memory_sampled_workers` | Gauge | 活跃和空闲进程中，已纳入 RSS/PSS 汇总的进程数。 |
| `surge_nodejs_memory_sample_timestamp_seconds` | Gauge | 汇总中最旧样本的时间戳，无样本时为 `0`。 |

### Node.js 进程池与内存说明

- **工作进程生命周期**：Node.js 指标仅在 Node.js 构建中提供（QuickJS 只上报 `surge_runtime_info`）。每个活动进程服务单次调用（等待宿主 HTTP 或定时器时仍算活动）。含脚本的实例在准备阶段预热 1 个进程（计入启动次数）并按需扩容；无脚本实例不创建进程。维护任务每 5 秒检查一次，回收空闲满 60 秒的多余进程，始终保留最近归还的 1 个空闲进程（绝不回收执行中的租约）。预检使用一次性进程池，不计入启动或回收；实例关闭也不计为回收。
- **内存采样**：后台每 5 秒读取一次 Linux `smaps_rollup`，metrics 与状态查询直接返回缓存值。请将 `surge_nodejs_memory_sampled_workers` 与 `active + idle` 进程总数对比，并结合采样时间判断时效。新建或不可读进程会被排除（采样数为 `0` 不代表运行中的进程零内存占用）。RSS/PSS 的覆盖范围大于 `memory_limit` 所限制的 V8 老生代堆。如果进程池继承 dae 的 cgroup，专用 cgroup 指标值均为零，RSS/PSS 仍继续采样。
- **展示位置**：`dae plugins surge status` 和 `dae plugins status --verbose` 展示同一底层统计的进程池计数、内存汇总、覆盖率和样本年龄。`dae status` 与 `dae status --recent` 保持核心视图简洁；`/api/status`、`dae status --json` 及插件 JSON 命令会在各 Surge 报告的 `runtimes` 字段中包含完整数值。

### 脚本、定时任务与规则语义

- **阶段与结果**：脚本 `phase` 为 `http-request`、`http-response`、`dns`、`cron` 或 `generic`；槽位等待的 `kind` 额外包含 `body_rewrite`。脚本 `result` 为 `unchanged`、`success`、`synthetic`、`abort`、`failed` 或 `skipped`。运行耗时不包含执行前跳过、槽位等待、正文缓冲及结果应用。HTTP 脚本失败后继续透明转发仍计为 `failed`；DNS 脚本成功返回后发生的下游解析失败不追溯为脚本失败。
- **Cron 与 generic 任务**：共用同一执行槽位池。预算内未抢到槽位记为 `skipped`；上次运行尚未结束时到达的定时触发会累加 `surge_processing_skips_total{stage="cron",reason="overlap"}`，不会并发另起调用。`success` 仅代表运行时正常完成，不代表业务逻辑成功。
- **规则与跳过**：规则命中只统计实际执行的 HTTP/DNS 匹配（DNS alias 每一跳单独计数），不要求必须修改内容。跳过 `stage` 为各脚本阶段加 `body_rewrite` 和 `map_local`；`reason` 使用固定分类（`body_limit`、`buffer_memory_limit`、`timeout`、`canceled`、`read_failed`、`decode_failed`、`error` 等）。正文准备失败按一次改写流程计数，单条正文规则失败则分别计数。

## PromQL 示例

可缓存查询的命中率：

```promql
sum by (instance, plugin_instance) (
  rate(dae_plugin_dns_cache_lookups_total{result="hit"}[5m])
)
/
sum by (instance, plugin_instance) (
  rate(dae_plugin_dns_cache_lookups_total{result=~"hit|miss"}[5m])
)
```

主查询上游尝试耗时 P95：

```promql
histogram_quantile(0.95,
  sum by (instance, plugin_instance, upstream, transport, le) (
    rate(dae_plugin_dns_router_upstream_attempt_duration_seconds_bucket{purpose="query"}[5m])
  )
)
```

脚本失败速率（包含失败后继续透明转发的情况）：

```promql
sum by (instance, plugin_instance, phase) (
  rate(dae_plugin_surge_scripts_total{result="failed"}[5m])
)
```

其他插件接入方式见 [Prometheus API](../../../component/plugin/README.md#prometheus-metrics)。
