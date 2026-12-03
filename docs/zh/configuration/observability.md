# 运行时可观测性、L7 检视与 TLS 密钥日志

dae 提供仅限管理员使用的运行时可观测能力，涵盖实时 L3/L4 流观测、多时间窗流量统计与世界地图、四列流量拓扑、按需 MITM L7 检视（HTTP/1.1、HTTP/2、HTTP/3、WebSocket 与 gRPC）以及兼容 Wireshark 的 NSS TLS 密钥日志。

Moon 是 CLI 和 Web **Observe** 页面（Pancake）共用的观测后端，默认开启。设置 `observability.enabled: false` 并重载 dae 即可关闭。关闭后仍可使用基础 Overview、设备管理、静态 Explain 和 Prometheus。

- **机器可读接口定义**：[可观测性 OpenAPI](../../api/observe.json)（已由主 [OpenAPI 3.1](../../api/openapi.json) 引用）
- **架构与零绕行快路径设计**：[可观测性架构设计](../design/observability.md)
- **API 鉴权与监听配置**：[页面与运行时 API](api.md)

## 安全边界

所有 `/api/moon/*` 接口与 Web 端 **Observe** 工作区均为**严格管理员专用**：

- **授权要求**：必须使用 HTTPS `api.admin_key`、管理员 `__Host-dae-session` 会话 Cookie，或本地 `0600` 权限 Unix socket `/var/run/dae.sock`。
- **绝不对普通用户或匿名 LAN 开放**：`api.user_key` 与 `allow_lan_anonymous` 均无法访问流、拓扑、统计、流解释、L7 明细或 TLS 密钥日志（一律返回 `401`/`403`）。
- 实时订阅接收元数据。动态 L7 检视、HTTP 正文捕获和 TLS 密钥日志都需要显式配置。敏感 HTTP 请求与响应头默认脱敏（`mitm.inspect.redact_headers: true`）。
- 流式推送与密钥日志导出通过 JSON 请求体传参，要求 `X-Dae-API: 1` 并拒绝 URL 查询参数。Observe 页面把过滤条件（包括搜索词和设备标识）写入 URL 片段。浏览器历史记录及复制的链接会保留片段，发送 HTTP 请求时会忽略它。TLS 密钥内容不会写入 URL。

## 配置说明

### `observability` 配置段

在顶层添加可选的 `observability` 段，用于配置 GeoIP 数据库、流历史容量、内核流遥测和 TLS 密钥日志：

```text
observability {
  enabled: true
  geoip {
    mmdb: 'GeoLite2-City.mmdb'
    asn_mmdb: 'GeoLite2-ASN.mmdb'
    auto_discover: true
  }
  flow_history_size: 0
  kernel_flow_events: true
  keylog {
    enabled: false
    legs: mitm_downstream, mitm_upstream, proxy_outbound
    file: '/var/cache/dae/keylog/sslkeylog.log'
    max_file_mb: 32
    max_backups: 2
    max_age_days: 1
    ring_capacity: 4096
  }
}
```

| 配置项 | 默认值 | 限制与行为 |
| --- | --- | --- |
| `enabled` | `true` | 开启 Moon 后端、管理员观测 API 和 Pancake 页面。关闭时结束实时订阅并释放内存中的观测记录，再次启用时从空历史开始。 |
| `geoip.mmdb` | `""` | 可选的 MaxMind、DB-IP 或 sing-box/Clash Country/City `.mmdb` 路径（相对路径按 `DAE_LOCATION_ASSET` 解析）。 |
| `geoip.asn_mmdb` | `""` | 可选的辅助 ASN `.mmdb` 数据库，与 Country/City 库组合查询。 |
| `geoip.auto_discover` | `true` | 自动发现时优先选择 City MMDB，其次选择 Country MMDB。没有可用的主 MMDB 时回退到 `geoip.dat`。 |
| `flow_history_size` | `0` | 保留的已完成流数量（0–131072）。设为正数后，在订阅之间继续采集流，并保留有界的 DNS 与 L7 元数据历史。 |
| `kernel_flow_events` | `true` | 允许在采集期间上报内核直连与阻断流的 eBPF 事件。设为 `false` 时，有实时订阅也不会启用内核流遥测。支持运行时修改。 |
| `keylog.enabled` | `false` | TLS 密钥日志总开关。绝不会随 `log_level` 或 `mitm.enabled` 自动开启。 |
| `keylog.legs` | `mitm_downstream, mitm_upstream, proxy_outbound` | 记录的 TLS 链路：`mitm_downstream`、`mitm_upstream`、`proxy_outbound`、`dns_upstream`。 |
| `keylog.file` | `""` | 可选的轮转 NSS 密钥日志文件路径（父目录以 `0700` 创建，`O_NOFOLLOW` 拒绝符号链接，文件权限强制 `0600`）。 |
| `keylog.max_file_mb` | `32` | 单文件轮转大小上限（MiB，`1`–`1024`）。 |
| `keylog.max_backups` | `2` | 保留的历史轮转文件数（`0`–`32`）。`0` 只保留当前文件。 |
| `keylog.max_age_days` | `1` | 轮转备份最长保留天数（`0`–`365`，`0` 表示不按天数清理）。Moon 开启期间，即使密钥记录已关闭，dae 仍会清理当前配置路径的到期备份。活动日志和原先配置的路径需单独管理。 |
| `keylog.ring_capacity` | `4096` | 内存环形缓冲区最多保留的握手记录数（`0`–`65536`），供管理员按需导出。`0` 禁用内存环。 |

Moon 启用时，配置重载会重新检查 GeoIP 文件，也支持在相同路径更新。请原子替换 MMDB 文件。替换文件加载失败时，dae 会继续使用上次成功加载的 GeoIP 数据。

默认历史容量为零。首个订阅 `flows`、`stats` 或 `topology` 的管理员客户端会启动共享流采集会话。守护进程在会话内追踪活跃连接和流采样，已完成流推送给在线客户端后即从服务端流列表移除。最后一个流消费者断开时释放临时记录，停止流轮询和内核流遥测。DNS 与 L7 可以独立订阅。一次性 REST 或 CLI 查询只读取当时可用的数据。

获得授权的标签页在 Overview、Live 或 Traffic & Map 可见时接收流、DNS 和 L7 元数据，并可在该管理员会话内保留有界摘要，包括已关闭的流。重新订阅后从新活动继续，没有消费者的时段会留下观测空档。Overview 和 Prometheus 使用的常规流量计数器有各自的生命周期。

内核流遥测运行时，新建的直连 TCP/443 连接可以提供可见的 TLS 服务器名称（SNI）。名称到达后会更新 Live、搜索结果与拓扑。对于获准写入路由日志且已采样的连接，dae 最多等待 250 毫秒。遥测关闭时，日志直接使用 DNS 提示或目标 IP。info 级文本路由日志的独立限额是每秒 16 条判定。

解析器在初始 SYN 后五秒内接收 ClientHello。握手须位于单条 TLS 记录内，含记录头最多 4096 字节，可跨最多四个顺序到达的 TCP 数据段。使用 Encrypted ClientHello（ECH）时只能看到外层服务器名称。对于 QUIC 或超出解析范围的握手，目的端继续显示 DNS 提示或 IP。

入站 TCP 流在三次握手后显示，入站 UDP 流在收到应答后显示。WAN 无本机 socket 计数以 NAT 前的入口为准，分别记录 TCP SYN 和 UDP 报文。成功的端口转发也可能增加这两个计数。预算丢弃计数记录因事件速率上限而省略的入站观测。

可观测性同时复用 `global.log_lan_hostnames` 与 `global.log_trim_domain_suffixes`，在流、DNS 查询与 L7 交互记录的客户端主机名解析与归一化过程中统一去除末尾 `.` 及已配置的本地域名后缀，并随配置重载立即生效。

### `mitm.inspect` 配置段

在 `mitm {}` 中配置可选的 `inspect {}` 子段，无需配置任何插件即可按范围检视 L7 HTTP/WebSocket/gRPC 流量。当 Moon 和 `mitm.enabled` 均已启用时，即使未配置插件也会初始化 MITM 宿主，使管理员可通过 `PUT /api/moon/inspect` 在运行期热开关与调整捕获范围，无需触发完整配置重载：

```text
mitm {
  enabled: true
  client_source_address: 'all'
  inspect {
    enabled: false
    host: '!secret.example.com', '*.example.com', 'api.test:8443', '192.0.2.5'
    ports: 80, 443
    capture_body: false
    max_body_bytes: 65536
    redact_headers: true
  }
}
```

| 配置项 | 默认值 | 限制与行为 |
| --- | --- | --- |
| `inspect.enabled` | `false` | 静态默认状态；可通过 `PUT /api/moon/inspect` 或 `dae observe inspect enable/disable` 实时切换。 |
| `inspect.host` | `[]` | 有序主机规则，支持通配符（`*.example.com`）、IPv4/IPv6 字面量、`!exclude` 排除前缀（首条命中生效）及可选 `:port` 端口（如 `api.test:8443`、`[2001:db8::2]:9443`）。 |
| `inspect.ports` | `80, 443` | 规则省略 `:port` 时使用的默认端口列表（`1`–`65535`）。 |
| `inspect.capture_body` | `false` | 为 `false` 时仅采集元数据、各阶段耗时、请求/响应头、插件变更轨迹及 WS/gRPC 帧头。 |
| `inspect.max_body_bytes` | `65536` | 单条消息正文捕获上限（`1` B–`4 MiB` 硬上限）。正文使用独立子预算，绝不会挤占插件改写额度或导致代理请求失败。 |
| `inspect.redact_headers` | `true` | 对授权头、Cookie、API 密钥、签名、WebSocket 密钥、Azure 授权头和加密密钥脱敏。按连字符分段后，末段为 `token`、`secret` 或 `credential` 的头也会脱敏，匹配时忽略大小写。敏感查询参数同样脱敏。已脱敏的头保留原始字节长度提示。 |

所有正向主机规则合计最多可指定 16 个不同端口。如果某端口通配规则之前有域名排除，捕获该端口需要匹配的 DNS 应答或字面地址规则。

只有同时通过 `mitm.client_source_address`（或设备级 MITM 覆盖）且命中 `mitm.inspect` 的连接才会被截获；未命中的直连流量继续留在内核 eBPF 直通路径。

检视按每个请求的实际主机和端口匹配，包括 HTTP/2 和 HTTP/3 的连接复用。资源刷新保留运行期设置。同一设置在配置文件中发生变化时，新值会在重载后生效。

Live 订阅可接收已经由 dae 处理的 HTTP 交换摘要。打开 Live 保持原有拦截范围。需要诊断详情时，为获准的客户端来源、主机和端口启用 Inspect。需要正文时，还须显式开启正文捕获并设置预算。常规 SSE 仅传输摘要，正文和 TLS 密钥分别通过专用管理员接口读取。在零历史模式下，关闭 Inspect 会结束诊断窗口并清除其保留的交换记录。TLS 密钥日志独立控制采集范围及启停。

已有直连 UDP 源套接字沿用缓存路由，直到该表项过期。使用新的源端口会重新判定路由。WebSocket 和流式 gRPC 在流结束后进入 L7 日志；进行中的连接可在 L4 日志查看。

## 命令行参考

`dae` 与 `dae-client` 共用 `observe` 子命令与标准 [API 连接参数](api-client.md)：

```sh
# 打开流列表，按 W 可按显示顺序保存当前缓冲的记录。
# 文件名以 .csv 结尾时使用 CSV，其余使用 JSONL。
dae observe ui

# 查询活跃与近期流（dae observe 等价于 dae observe flows）
dae observe flows --window 15m --limit 50 --wide
dae observe flows --verdict proxy --country US --domain example.com
dae observe flows --outbound '!direct' --mac '!aa:bb:cc:dd:ee:ff' --country '!CN'
dae observe flows --since 2026-11-23T12:00:00Z --until 2026-11-23T12:15:00Z

# 查看单条流的关联上下文（DNS 查询、DomainRegistry 共享 IP 证据、网络/接口上下文、密钥日志元数据、L7 明细与关联流）
dae observe flow 42

# 查询已捕获的 L7 交互记录（也可使用 dae observe inspect list）
dae observe l7 --window 15m --host example.com --mutated

# 查询或实时追踪已观测的 DNS 查询与应答
dae observe dns --window 15m --qname example.com --rcode NOERROR
dae observe dns -f --mac aa:bb:cc:dd:ee:ff

# 通过 POST SSE 实时追踪流事件（-f / --follow）
dae observe flows -f --window 15m -e 'domain(example.com) && verdict(proxy)'
dae observe -f --json

# 多时间窗流量统计与 GeoIP / Top-K 排行
dae observe stats --window 15m --by country
dae observe stats --window all --by node --top 20 --json

# 四列流量拓扑快照
dae observe topology --window 1m --outbound proxy
dae observe topology --window all --max-nodes 160

# 对已捕获流回放规则解释（同时展示原始命中规则与配置漂移标记）
dae observe explain flow-42
dae observe explain flow-42 --join work

# 运行期管理 MITM L7 检视与查看捕获明细
dae observe inspect status
dae observe inspect enable --host '*.example.com' --ports 80,443 --capture-body
dae observe inspect list --host example.com --mutated
dae observe inspect show l7-1 --body
dae observe inspect disable

# 管理 TLS 密钥日志并导出 NSS 密钥文件
dae observe keylog status
dae observe keylog enable --legs mitm_downstream,mitm_upstream,proxy_outbound
dae observe keylog dump -o sslkeylog.txt
dae observe keylog dump --flow-id 42 -o flow-42.keylog
dae observe keylog disable --purge
dae observe keylog clear

# 查看可观测能力并动态开关内核流事件
dae observe capabilities
dae observe capabilities --kernel-flow-events true
```

### 过滤表达式语法（`-e` / `filter.expr`）与结构化排除

一次请求的所有筛选条件合计最多使用 32 个正则表达式，模式文本总计最多 8 KiB。

在 Observe 筛选框中输入即可预览结果，已固定的条件也会同时生效。刷新页面会恢复输入框原文和已固定条件。按 **Add** 或 **Enter** 固定当前条件，再输入下一条。流量必须同时满足每个搜索词和每条谓词表达式。例如，固定 `github` 后输入 `dport(443)`，就能查看目的端口为 443 的 GitHub 流量。同一结构化字段支持多选，例如添加 `dport:80` 和 `dport:443` 会匹配任一目的端口。输入表达式时，可用方向键选择候选项，再按 **Tab** 将其补入光标处。

API 的 `search` 和 `expr` 分别存放首个搜索词和首条表达式，后续条件使用 `search_terms` 和 `expressions`。命中 `exclude.search` 或 `exclude.search_terms` 中的任意搜索词都会排除该流。

服务端过滤同时支持结构化包含字段（`FlowFilter`）、结构化排除字段（`filter.exclude`）、可选域名或源 MAC 存在性匹配（`filter.has_domain`、`filter.has_mac`）与 dae 风格谓词表达式（支持 `&&`、`||`、`!`）：

- 设备选择器通过 `device_ids` 匹配出站流的源 MAC 或 IP，以及入站转发流的 LAN 目标 MAC 或 IP。手动同时指定 `macs` 和 `source_ips` 时，两项都必须匹配。`dest_ports` 只匹配目的端口，`ports` 匹配任一端点的端口。
- **结构化排除（`filter.exclude`）**：与结构化过滤维度一一对应（`verdicts`、`datapaths`、`protocols`、`outbounds`、`nodes`、`device_ids`、`macs`、`source_ips`、`dest_ips`、`ports`、`dest_ports`、`domains`、`processes`、`countries`、`asns`、`l7_protocols`、`has_domain`、`has_mac`、`search`），凡命中任意已填排除维度的流均会被过滤掉（多维度取并集排除）。可重复命令行过滤参数（`--verdict`、`--datapath`、`--protocol`/`--proto`、`--outbound`、`--node`、`--country`、`--domain`、`--mac`、`--pname`）均支持 `!` 前缀（如 `--outbound '!direct' --mac '!aa:bb:cc:dd:ee:ff'`），自动路由到 `filter.exclude`。
- **路径排除（`filter.exclude_paths`）** 要求流命中同一项中的全部条件，命中任意一项即排除。可以只排除某台设备到特定出站的流量。`effective_outbounds` 匹配实际出站，`rule` 匹配流记录所处配置世代的策略规则。
- **统一滚动时间窗（`--window`、`filter.window`）与精确区间（`--since`、`--until`）**：流、L7、DNS、统计、拓扑及 SSE 流统一支持滚动时间窗（`1m`、`15m`、`1h`、`24h`、`all`），在每次查询与 SSE 推送时刻按当前时间动态计算，长连接不会发生时间漂移；显式 `since`/`until` 始终优先于滚动时间窗。
- **路由谓词**：`domain(...)`、`dip(...)`、`sip(...)`、`dport(...)`、`l4proto(tcp|udp)`、`mac(...)`、`pname(...)`、`outbound(...)`。
- **观测谓词**：`verdict(direct|proxy|block|mitm)`、`node(...)`、`country(US)`、`asn(13335)`、`datapath(kernel|userspace|mitm)`、`l7(http|h2|h3|ws|grpc)`、`status(400-599)`、`method(POST)`。

## Wireshark 实时解密工作流

dae 严格排除自身管理 API（`internal/apiserver`）与 API 客户端（`api/client`），绝不记录管理面 TLS 会话密钥。

### 通过轮转文件实时解密

1. 在 `observability.keylog` 中指定 `file` 路径（保持 `enabled: false` 按需开启）并重载配置：

   ```text
   observability {
     enabled: true
     keylog {
       enabled: false
       file: '/var/cache/dae/keylog/sslkeylog.log'
     }
   }
   ```

2. 通过本地 Unix socket 或管理员 HTTPS API 按需开启采集：

   ```sh
   sudo dae observe keylog enable --legs mitm_downstream,mitm_upstream,proxy_outbound
   ```

3. 直接将 Wireshark 或 `tshark` 指向该 `0600` 文件：

   ```sh
   wireshark -o tls.keylog_file:/var/cache/dae/keylog/sslkeylog.log
   tshark -o tls.keylog_file:/var/cache/dae/keylog/sslkeylog.log -i any -Y tls
   ```

4. 排查结束后关闭采集并清零内存密钥缓存：

   ```sh
   sudo dae observe keylog disable --purge
   ```

dae 按捕获顺序异步写入文件。文件队列满时丢弃新记录，`GET /api/moon/keylog` 会在计数非零时返回 `file_dropped_total` 和 `file_errors_total`。内存环和实时流独立工作。修改文件设置或停止 dae 时，先处理已入队的写入，再切换或关闭文件。仅重载 `keylog.enabled: false` 会保留内存环供导出。`disable --purge` 和 API 清理操作清零内存环，活动日志和备份仍保留在磁盘上。订阅者仍可能收到已经排队等待交付的行。通过 API 或 CLI 显式停用会撤销活动采集租约。仅重载配置会保留流租约。

实时订阅合计最多缓存 4 MiB 的密钥行，每个订阅最多 1 MiB。历史回填另有 16 MiB 的总额度，每个订阅最多 8 MiB。回填会等待可用额度，按序交付仍在环中的行后再交付实时行。实时订阅消费过慢时仍可能收到溢出通知。密钥日志文件写入需要 Unix。

多个流可以复用同一条代理 TLS 连接。`proxy_outbound` 的握手归属于出站传输，可按环节或 ClientRandom 导出。按流 ID 导出仅包含已归属该流的握手。

TUIC 开启 `reduce_rtt=1` 时，密钥日志仍包含 TLS 握手和 1-RTT 密钥。Go QUIC TLS 栈不会导出解密 0-RTT 数据包所需的早期数据密钥。

### 按需导出单流或会话 `.keylog`

在运行期开启 `mitm_upstream` 后，按 TLS 目标选择上游连接池。切换捕获状态可能会建立新的上游连接，进行中的交换仍使用原连接。

若不希望密钥持续落盘，可留空 `observability.keylog.file`，按需从有界内存环导出特定流或握手的密钥：

```sh
dae observe keylog dump --flow-id 42 -o flow-42.keylog
dae observe keylog dump --client-random <64位十六进制ClientRandom> -o single.keylog
```

在 Windows 上，`keylog dump -o` 和 `keylog pull -o` 创建文件时采用仅允许当前用户访问的受保护访问控制列表。已有文件也必须由当前用户所有，并具备相同的访问保护。要用 `dump` 覆盖已有文件，请使用由当前用户、本机管理员或 SYSTEM 控制的目录。在其他用户可写的目录中，每次导出请使用新文件名。

Web 端的 **Observe → Live** 可从 Capture 设置与详情面板下载密钥。下载通过带鉴权的 `POST /api/moon/keylog/export` 完成，响应带 `Cache-Control: no-store`，URL 中不含凭据。

Web 和 TUI 默认仅导出 L7 元数据。需要同时导出已捕获的内容时，在 Web 导出菜单勾选 **Include captured bodies**，或在 TUI 的导出提示中按 Tab。

每条 DNS 观测最多保留 64 条应答、8 KiB 应答文本。超出限额时设置 `answers_truncated`。DNS 转发与路由仍使用完整应答。

## 反向代理与 SSE 配置

`POST /api/moon/stream` 返回 `Content-Type: text/event-stream; charset=utf-8`、`Cache-Control: no-store` 与 `X-Accel-Buffering: no`，并定期发送 `heartbeat` 事件，心跳保留上一次数据事件的恢复游标。使用 nginx 反向代理时（详见[同源 HTTPS 反向代理](api-client.md#同源-https-反向代理)），请为流路径关闭缓冲并调高读取超时：

```nginx
location = /api/moon/stream {
    proxy_pass https://192.168.1.1:9080;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 3600s;
    proxy_ssl_trusted_certificate /etc/nginx/dae-ca.pem;
    proxy_ssl_verify on;
    proxy_ssl_name 192.168.1.1;
    proxy_set_header Host 192.168.1.1:9080;
    proxy_set_header Origin $http_origin;
    proxy_set_header X-Dae-Proxy 1;
}
```

## HTTP 与 SSE 接口概览

所有接口均要求管理员授权（`admin_key` Bearer、管理员 `browserSession` 或 Unix socket）；非 `GET` 请求要求 `X-Dae-API: 1`，JSON 正文上限 `64 KiB` 且拒绝查询参数。完整字段定义见 [`docs/api/observe.json`](../../api/observe.json)。

| 方法与路径 | 用途 |
| --- | --- |
| `POST /api/traffic/series` | 普通用户与管理员均可访问的全局多时间窗（`1m`/`15m`/`1h`/`24h`）流量速率序列，直接从 `stats.Store` 投影。 |
| `POST /api/device/traffic/series` | 已验证 LAN 设备专属的多时间窗（`1m`/`15m`/`1h`/`24h`）流量速率序列，严格限定为请求设备自身的 MAC。 |
| `GET /api/moon/capabilities` | 查询当前 GeoIP 元数据、内核流事件能力与状态、流历史容量、检视/密钥日志状态及支持窗口（`1m`、`15m`、`1h`、`24h`、`all`）。 |
| `PUT /api/moon/settings` | 修改 eBPF 流遥测许可。能力接口分别报告配置许可和当前实际采集状态。 |
| `POST /api/moon/stream` | 实时 Server-Sent Events 推送流（`text/event-stream`），通过 JSON 正文传入 `{channels, filter, l7_filter, dns_filter, window, top_k, throttle_ms, batch_ms, snapshot, topology_max_nodes, topology_column_limits}`（频道支持 `flows`、`topology`、`stats`、`l7`、`dns`、`keylog_status`）；有效的管理员授权下，普通路由重载保留订阅；重连后可通过查询接口获取仍保留的记录。 |
| `POST /api/moon/flows/query` | 筛选、排序并分页查询活跃流与已完成流（支持滚动 `filter.window` 与显式 `since`/`until`）。 |
| `GET /api/moon/flows/{id}` | 查询单条流的规则归因、GeoIP 信息、关联 DNS 查询、DomainRegistry 共享 IP 证据、网络与接口上下文、TLS 密钥日志元数据摘要（不含密钥）、关联 L7 摘要及同客户端关联流。 |
| `POST /api/moon/flows/{id}/explain` | 将捕获的流上下文回放到当前策略解释引擎，同时返回原始命中规则、配置漂移标记与 L7 插件步骤。 |
| `POST /api/moon/stats` | 获取多时间窗（`1m`/`15m`/`1h`/`24h`/`all`）速率曲线。未过滤时从 `stats.Store` 读取，使用过滤条件或显式时间边界时按保留流计算。未过滤的 `global_bytes` 给出实际采样时段的字节总量，`all` 则给出进程累计值。摘要的字节拆分、GeoIP 流量和排行来自保留流。查询范围可能涉及已淘汰的流记录或增量时，响应带有 `window_bytes_incomplete`。 |
| `POST /api/moon/topology` | 获取 `source → policy → [mitm] → [outbound] → destination` 的拓扑快照，附带隐藏策略列时所用的来源边。窗口或显式 `since`/`until` 用于选流，节点和边上的字节数合计这些流的累计字节。用 `max_nodes`（默认 `96`，上限 `500`）及按列 `column_limits`（`[4, 200]`）控制折叠分组。 |
| `POST /api/moon/dns/query` | 按结构化条件、滚动 `window`、`since`/`until` 与游标分页查询近期观测到的 DNS 查询与应答。 |
| `POST /api/moon/l7/query` | 按结构化条件、滚动 `window` 与 `since`/`until` 查询捕获的 HTTP/WS/gRPC 交互记录。 |
| `GET /api/moon/l7/{id}` | 获取明细请求/响应头（默认脱敏）、阶段耗时、插件变更轨迹及 WS/gRPC 元数据。 |
| `GET /api/moon/l7/{id}/body` | 按需惰性解压并读取已捕获的请求与响应正文。 |
| `POST /api/moon/l7/export` | 以 HAR 1.2 或 JSONL 导出交换记录。启用 `include_bodies` 时，HAR 将文本请求体写入 `request.postData.text`，将二进制请求体写入对应记录的 `_dae.request_body` 扩展。对其 `data` 字段进行 base64 解码即可还原捕获的字节。 |
| `GET` / `PUT /api/moon/inspect` | 读取检视设置，或发送 `enabled` 和需要修改的字段。单独发送 `enabled` 会保留主机、端口和正文设置。 |
| `GET` / `PUT` / `DELETE /api/moon/keylog` | 查询密钥日志状态、运行期开关与调整链路，或清零内存密钥环。 |
| `POST /api/moon/keylog/export` | 导出 NSS Key Log 纯文本（`text/plain; charset=utf-8`、`Cache-Control: no-store`、`Content-Disposition: attachment; filename="dae-sslkeylog.txt"`）。 |
