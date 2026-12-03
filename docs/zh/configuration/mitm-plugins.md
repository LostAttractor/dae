# 插件配置

`plugins` 独立管理有序插件实例，`mitm` 负责 HTTP 总开关、客户端准入和正文内存额度，顶层 `certificate` 管理 API HTTPS 与 MITM 共用的 CA。

默认构建内置 `surge` 插件，支持 HTTP/DNS sgmodule。JavaScript 后端在编译时选定：默认为 QuickJS，也可通过 `make SURGE_RUNTIME=nodejs` 切换为 Node.js。自有插件位于 `plugins/` 目录，与核心共用 Go 模块和版本。如需增减可选插件，将 [plugins.cfg.example](../../../plugins.cfg.example) 复制为本地 `plugins.cfg` 并按需取消注释；本地 `plugins.cfg` 和生成的注册表由 Git 忽略，不存在时按示例配置编译。高级 DNS 路由与缓存为两个独立可选插件，见 [DNS](dns.md)。

```text
mitm {
  enabled: true
  client_source_address: '02:00:00:00:00:50'
}
plugins {
  surge {
    module { personal: 'file:modules/personal.sgmodule' }
    script_timeout: 5s
  }
  work {
    type: surge
    module { work: 'file:modules/work.sgmodule' }
  }
}
```

## 实例配置与生命周期

`plugins` 下的每个子段对应一个插件实例：

- **实例 ID 与类型**：子段名同时作为实例 ID 和默认类型；需要多个同类实例时显式填写 `type`。系统诊断保留实例名 `dae-mitm-test`。
- **布尔简写**：当实例名等于类型且无私有参数时，`plugins { youtube: true }` 等价于 `youtube {}`，`youtube: false` 等价于 `youtube { enabled: false }`。配置格式化输出优先使用简写，并在配置块中省略与实例名相同的 `type` 和默认的 `enabled: true`（不省略私有参数）。两种写法共用实例名、重复 ID 和布尔校验；简写不支持函数或 annotation。
- **默认值与启停**：实例默认启用，设 `enabled: false` 关闭。`mitm.enabled` 默认关闭，只控制 HTTP/MITM，不影响 DNS、路由或后台任务。Surge 的 `store` 默认为 `true`，按实例 ID 自动保存在 `DAE_LOCATION_CACHE/plugins/<ID>/surge-store.json`（不同实例数据隔离；设 `store: false` 改为仅实例内存存储）。
- **无插件 L7 检视（`mitm.inspect`）**：如果只需观测解密后的 HTTP/gRPC 交互而不运行改写插件，可配置 `mitm.inspect` 或通过 `dae observe inspect` / `PUT /api/moon/inspect` 动态开关。它使用独立的 eBPF 捕获门控，保留原有路由，关闭时退回零开销；详见[运行时观测、L7 检视与 TLS 密钥日志](observability.md#mitminspect-配置段)。
- **启用与关闭插件的校验差异**：启用插件若出现未编译类型、重复 ID 或未知字段会直接报错。关闭的插件会跳过配置解析、资源准备、实例构造和后台任务，允许在配置中保留尚未编入的类型及其私有参数。
- **预检与重载**：启动和重载先校验所有启用实例的类型是否已编译，再调用 `Configure` 校验配置，并准备静态 `Plan` 与外部资源，之后才处理订阅、eBPF、连通性检查并构造正式实例。例如排在后面的 `bilijump` 未编译时会立即报错，不会先等前面的 Surge 模块下载。普通 `dae reload` 会刷新插件声明的外部资源，比较有效配置和资源内容（内置 Surge 比较模块及其依赖脚本），只重建发生变化的实例。刷新失败时回退到完整有效缓存或拒绝本次重载，不会把资源失败当成删除实例；静态校验或资源准备失败均保持当前控制平面不变。插件开发侧的 `Configured`/`Prepared`、`LoadResources`/`BuildInstances` 及进程替换约束见[插件 API（英文）](../../../component/plugin/README.md#configuration-preflight-and-preparation)。
- **交接与排空**：未变化的实例保留后台任务、缓存、内存状态和指标。被替换的实例在交接后，旧协议宿主会在默认 5 秒的排空预算内完成已开始的 HTTP 请求，超时后取消请求并关闭连接；待最后一个活动宿主释放实例且后台任务退出后，才取消后台任务并关闭实例资源。捕获与路由声明未变时，实例更新不会重建内核路由。后台任务队列、等待预算和缓存策略由各插件自行定义，宿主无法改写已经返回的响应。

### 路径、CA 与客户端设置

- `client_source_address` 写在 `mitm` 中；module、store 和 JS 限制写在 Surge 实例中（`dae plugins surge configure` 生成的 `module` 段放入对应 Surge 实例即可）。
- daemon 会自动准备共享持久化 CA，公开证书可直接通过 Unix API 导出，不依赖 `api.listen` 或 MITM 开关；如需指定已有证书，请配置顶层 `certificate`，见[本地 CA](certificate.md)。
- DNS、IP Host 和路由插件既不依赖 CA，也不会创建 CA。客户端开关只影响 HTTP/MITM。
- 相对路径均以 `DAE_LOCATION_CACHE` 为基准；Surge 模块及依赖缓存位于 `resources/surge`，由 `global.resource_cache` 统一控制。

## 共享正文内存额度

`buffer_memory_limit` 配置在宿主（默认 `268435456`，即 256 MiB），按进程共享受管理的 HTTP 正文缓冲额度。

- **计入范围**：正文快照、Surge 解压与改写输出、脚本 HTTP 响应、待交付回调数据，以及转发未完成、只读借用或请求重试仍需保留的数据。
- **申请与超限**：分配前先预留额度，扩容时同时计入新旧两份容量。额度不足时立即返回失败，不会占着部分额度等待其他请求。此时 Surge 会跳过当前处理步骤并转发原文（已成功应用的前序规则仍保留），脚本 HTTP 请求则通过回调报错。
- **重载期间**：新旧宿主并存时共用同一额度，上限取两者中较小值，旧宿主退出后完全切换到新上限。候选准备阶段不改变当前活动额度，调低上限也不会丢弃已持有的正文。
- **排除范围**：该额度**不是**进程 RSS 上限，不计入 JavaScript 引擎内存、宿主与脚本间 JSON/base64 桥接的临时对象、jq worker 中间对象、插件自行分配的内存、缓存及网络协议缓冲。单脚本 `memory_limit`、正文大小和并发限制仍然生效。
- **观测方式**：`dae plugins status` 会展示当前用量、有效上限、进程峰值和申请被拒次数。

## 执行顺序、HTTP 转发与捕获

### 插件链与路由判定

- **执行顺序**：插件按声明顺序串联执行——请求按 `A → B → 上游`，响应按 `B → A`。每个插件独立评估 scope，判断依据是当前请求进入插件链前准入的主机与端口；URL 或 `Host` 改写不会激活其他插件的 scope。单个 Surge 实例内部仍维持模块声明顺序与“每方向仅运行首个匹配脚本”的行为。
- **请求路由与纯检查**：每个 `Plan.HTTP` 条目同时携带捕获范围和路由属性。默认在 HTTP 处理后再决定路由；仅检查不改目标且始终转发的插件可声明 `PreserveRoute: true`。范围重叠时请求处理优先；Surge 会自动将含脚本、URL Rewrite 或 Map Local 的模块归为请求路由。
- **路由求值**：请求型连接先通过 scope 与客户端准入，执行 HTTP 规则后，再按有效目标决定出站、mark、`must` 和 `block`。原目标命中 `block` 不会阻断已准入请求生成本地响应或改写到允许的目标，但改写后的新目标命中 `block` 仍会拒绝。纯检查保留原有内核路由；未准入连接走普通路由。
- **连接池**：转发和脚本子请求共用连接池，按目标、节点、出站、mark 与 TLS 校验策略隔离；流量统计归属实际上游连接。

### 同端口复用、`:scheme` 与证书

- **跨主机请求复用（HTTP/2 与 HTTP/3）**：已准入的 HTTPS HTTP/2、HTTP/3 连接支持同端口跨主机复用，包括单主机证书未覆盖的业务 authority。未命中任何 HTTP scope 的请求会跳过所有插件钩子并保留原 `Alt-Svc`。只要没有插件显式改写 URL 的 scheme、主机或端口，所有 stream 都保持原接入目标、出站、mark 和上游 TLS 身份——仅修改 path/query、authority 或 `Host` 头不会重新触发 DNS 或选路。只有显式 URL 目标改写和插件主动请求才会为新目标解析、选路并校验 TLS。`domain()` 路由匹配的是实际接入目标，而非逐 stream 的业务 authority；插件收到的 `Flow.Host` 是业务 authority（不是独立认证凭据），`Source`/`Destination` 保留捕获地址。端口变化和 HTTP/1 跨主机请求仍返回 `421`。
- **HTTP/2 `:scheme`**：入站 HTTP/2 保留原始 `:scheme`；若与接入连接不一致（例如 TLS HTTP/2 携带 `:scheme=http`，不会被归一化为 HTTPS），在执行插件和选择上游前直接返回 `421`。详见[请求 scheme](../design/mitm-http.md#请求-scheme)。
- **本地单主机证书**：下游握手仅签发本地单主机证书，不探测上游证书，且与 scope、脚本阶段和 `PreserveRoute` 无关。本地签发缓存最多 256 项，叶证书有效期不超过 24 小时且不超过 CA 到期时间。实际转发时仍校验上游证书的名称、有效期和信任链，失败返回上游错误；本地响应无需拨号。详见[MITM HTTP 转发与证书身份](../design/mitm-http.md)。

### HTTP/3

HTTP/3 复用同一 CA、客户端开关与插件 scope，没有单独开关：

- 仅当完整 QUIC ClientHello 在 ALPN 中声明 `h3` 后才解密。
- 客户端与上游侧均使用 HTTP/3；插件主动发起的 HTTP 请求会按最终目标重新匹配 TCP 路由并使用 HTTP/1 或 HTTP/2。
- 支持同一源/目标/握手域名下的多连接、重连，以及同端口 authority 复用。
- 不支持跨地址迁移、0-RTT，下游 TLS session ticket 暂时禁用。
- 命中 scope 的请求仅保留同请求主机、同端口的 H3 `Alt-Svc` 广告；scope 外普通转发保留原 `Alt-Svc`。

### eBPF 内核直通与客户端准入

**eBPF direct 内核直通是 dae 的核心行为。**

- **按需捕获**：宿主只根据 HTTP scope 中的正向域名/IP 及对应端口生成 TCP/UDP 捕获条件，只有候选连接才进入用户态，无关的 SSH、HTTPS 等 direct 流量继续在内核直通。不会通过全量捕获 TCP/UDP 或仅按端口捕获来弥补缺少域名信息。
- **依赖 DNS 映射**：域名条件复用普通 `domain()` 的 DNS 域名—IP 映射，字面 IP 条件无需 DNS。缺少映射时，原本内核直连的流量不会仅因后续可能出现匹配 SNI/Host 而被捕获（已因其他规则进入用户态的连接仍可按实际主机名处理）。共享 IP 和正向通配符可能带入额外候选，但最终仍按原主机名、端口、scope 排除顺序和客户端开关决定是否执行插件。一个 scope 的排除项不会取消另一个 scope 的允许项。
- **映射同步边界**：客户端本地缓存的 IP 可能与 dae 当前 `DomainRegistry` 不同步（例如设备切网后沿用旧地址）。dae 重启按原期限恢复磁盘登记表，重载继承内存表；未观测到或已失效的映射无法支撑正向域名捕获。详见 [DomainRegistry](dns.md#持久化和诊断)。
- **已捕获 `direct` 连接**：被显式捕获后走 `direct` 出站的连接依赖用户态转发，停止 dae 时会断开，与未被捕获的 eBPF direct 不同。
- **客户端准入（`client_source_address`）**：在 eBPF 中先于目标 scope 路由判定。设备 MAC override 优先于配置文件；配置最多接受 4096 条 IP、CIDR、MAC 或 `all` 条目，按首个匹配项决定允许或拒绝，默认拒绝。未知 MAC 不命中 MAC 规则，但仍可命中 IP 或 `all`；IPv4 与原生 IPv6 前缀分别匹配。
- **动态更新**：动态设置通过整表替换发布，用户态路由复用同一编译结果。持久化或提交失败会回滚先前设置与内核表，回滚失败显式报错。关闭某设备的 HTTP/MITM 后，普通 direct 新连接保持内核直通（DNS、代理和 DNAT 仍走各自规则），已有连接保持其原有策略。

## 状态、指标与 Go 插件持久化

### 状态查询与 CLI 命令

`dae plugins status` 和 Web 的 Plugins 区域分别展示编入类型、配置启用状态、实例生命周期与 HTTP 生效情况：

- `compiled_plugins` 来自运行中的 daemon，不读取本地 `plugins.cfg` 推测。
- 实例列表包含已接受配置中的关闭实例和系统 `dae-mitm-test` 诊断。`scopes` 为有效 HTTP scope 数，`declared_scopes` 为实例声明数；关闭实例不求值 Plan，计数为零且省略 `details`。
- `http_active` 仅表示有效 scope 可参与 HTTP 处理（不保证某台设备已被截获或后台 worker 健康），未生效原因见 `http_reason`。
- `--verbose`（`-v`）仅查询 daemon 一次并聚合各插件完整状态；`--instance ID` 也可筛选关闭实例，但保留进程级编入清单和内存预算。没有自定义展示的插件直接输出完整 JSON 报告；Surge 跳过关闭实例的空 `details`；其他渲染失败会保留原始报告并继续展示其余插件，命令最终返回错误。
- `--json` 输出 `compiled_plugins`、`buffer_memory` 和 `plugins`，优先级高于 `-v`。
- 状态只反映成功接受的配置：失败重载保留旧状态，仅改动 disabled 配置也会刷新状态而不替换协议宿主或 API handler。普通 `dae status` 文本不展开插件详情。

常用查询命令均经 Unix socket 访问 daemon，无需开启 `api.listen`：

- `dae plugins surge status`：查看 Surge 模块状态。
- `dae plugins <类型> status --instance <ID>`：查询外部插件（如 `dae plugins bilijump status --instance personal`），无自定义 status 的插件也有通用命令。
- `dae ca`：本地 CA 证书管理。

状态字段见[管理页面与 API](api.md)，外部插件编译见[构建说明（英文）](../../en/user-guide/build-by-yourself.md#external-plugins)，插件开发见[插件 API（英文）](../../../component/plugin/README.md)。

### Prometheus 指标

插件可通过 `RuntimeServices.Metrics` 注册 Prometheus 指标，与核心指标一并由统一 API 的 `/metrics` 暴露。内置 `surge` 及可选的 `dns-cache`、`dns-router` 已提供指标。宿主会自动附加 `plugin_type` 和 `plugin_instance` 标签，指标随实例重建重置。详见[指标与 PromQL 示例](metrics.md)。

### Go 插件持久化存储

Go 插件可通过 `RuntimeServices.Storage` 使用 `Get`、`Put`、`Delete` 持久化实例状态，单值上限 8 MiB，支持原子替换并同步磁盘：

- **目录与权限**：保存在 `DAE_LOCATION_CACHE/plugins/state/`（默认基目录 `/var/lib/dae`），新目录权限 `0700`，文件权限 `0600`。
- **路径命名**：默认实例（实例名等于类型名）使用 `<类型>/`，命名实例使用 `<类型>@<实例名>/`（如 `plugins/state/bilijump/` 与 `plugins/state/bilijump@personal/`）。类型名与实例名分别转义（含 `@`），避免状态串用。路径与实例总数无关，新增实例不会移动已有数据。
- **生命周期**：相同类型与实例名在重载和重启后自动复用数据，改名或禁用不会自动删除文件。具体格式、有效期与开关由插件定义（例如 `bilijump` 默认持久化捕获的登录 Cookie，重载保留原有效期，设 `persist_cookie: false` 可改为仅内存）。开发约定见[持久化 API（英文）](../../../component/plugin/README.md#persistent-storage)。

## 排查偶发 HTTP / gRPC 失败

临时将 `global.log_level` 设为 `trace`，即可记录 MITM 请求从入口到响应结束的完整轨迹（也适用于仅声明捕获域名、不改写请求的透传模块）。使用 `connection_id` 和 `request_id` 关联同一次请求。

- `path_id` 是不含查询参数的转义路径的 SHA-256 前 16 位十六进制摘要，便于判断失败与重试是否访问同一路径。
- `host` 和 `connection_host` 记录连接最初的主机，`request_authority` 记录当前请求规范化后的主机与端口（格式非法时记为 `invalid`）。
- 自动诊断日志不记录原始路径、查询参数、认证头或正文内容。

| 事件 | 观察内容 |
| --- | --- |
| `mitm_request_begin` | 捕获主机、端口、原始源/目标地址、客户端 HTTP 协议与路径摘要 |
| `mitm_certificate` | 本地单主机证书（`certificate_source=single`）、证书摘要和 DNS/IP SAN（`trace`） |
| `mitm_authority_coalesced` / `mitm_authority_rejected` | 接受 H2/H3 跨主机请求（`trace`，`plugin_scope=false` 表示跳过插件）或拒绝 authority（`debug`），同时记录连接与请求的主机身份；实际转发目标在插件执行后决定 |
| `mitm_upstream_connection` | 上游连接本地/对端地址、`reused`、`was_idle`、`idle_ms`；传输层重试可能产生多条 |
| `mitm_upstream_tls` / `mitm_upstream_written` / `mitm_upstream_first_byte` | TLS 协商 ALPN、请求写出与首字节耗时（`elapsed_ms` 从本次上游转发尝试起算） |
| `mitm_upstream_response` | 上游 HTTP 状态、协议与正文长度声明（仅表示收到响应头） |
| `mitm_request_end` | 最终 HTTP 状态、总耗时、正文读写字节数、`body_eof`、错误及最终 `grpc_status` |
| `mitm_response_failed` | 响应正文读取或下游写入/flush 失败（`debug` 可见） |
| `mitm_http2_error` / `mitm_connection_end` | 客户端 HTTP/2 协议错误（`debug`）及 TCP 连接结束（`trace`） |

### 判读 outcome 与 421 原因

- **`mitm_request_end.outcome`**：取值为 `completed`、`local_rejection`、`processing_error`、`transfer_error`、`aborted`、`canceled` 或 `upgrade`。`completed` 只表示宿主 HTTP 处理流程结束，仍需核对 HTTP 和 gRPC 状态。写入字节数代表交给 HTTP 服务器的数据量，不是客户端接收确认。`grpc_status` 在正文 EOF 后读取，兼容普通 trailer 和 trailers-only 响应头（`missing` 表示无最终状态，`invalid` 表示格式非法）。Upgrade 隧道不记录 HTTP 正文字节数。
- **本地 `421` `reason`**：区分 `scheme_mismatch`（接口保留的请求 scheme 与透明监听连接不一致）、`invalid_authority`（格式非法）、`authority_port_mismatch`（端口不一致）和 `authority_mismatch`（协议不支持跨主机）。其他跨主机请求不会被本地拒绝。上游自身也可能返回 `421`，请结合 `outcome` 判断是否为本地拒绝；排查时对照 `connection_host` 与 `request_authority`，以及 `connection_scheme` 与 `request_scheme`（HTTP/2 保留客户端原始 `:scheme`）。

### 抓取日志

发生失败时记下时间点并正常重试一次，保留前后数分钟的完整日志。systemd 部署可执行：

```sh
sudo journalctl -u dae --since "10 minutes ago" -o short-iso-precise > mitm-failure.log
```

分析日志时的常见误区：

- 没有对应的 `mitm_request_begin`：继续排查捕获映射、TLS 握手和连接层。
- 没有 `upstream_error` 不代表响应完整；HTTP `200` 也不代表 gRPC 成功。
- 若响应头已发出后发生正文传输错误，宿主会中止 HTTP/1 连接或重置 HTTP/2、HTTP/3 流，不会把截断响应当成正常完成返回。
