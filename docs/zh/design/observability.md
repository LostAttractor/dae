# 可观测性架构设计

本文说明 dae 运行时可观测性、GeoIP 查询引擎、L7 检视与 TLS 密钥日志的模块职责、状态模型、安全边界与性能不变量。配置与使用方式见[运行时可观测性、L7 检视与 TLS 密钥日志](../configuration/observability.md)。

## 模块与依赖边界

可观测性严格遵守 `make check-boundaries` 校验的包依赖边界：

| 包路径 | 职责 | 边界约束 |
| --- | --- | --- |
| `api` | 公开线协议 DTO（`api/observe.go`）及与 `docs/api/observe.json` 的契约校验 | 仅依赖 Go 标准库 |
| `api/client` | 强类型管理员 REST、密钥导出与 `POST /api/moon/stream` SSE 读取器 | 仅导入 `api` 与标准库 |
| `client/cli` | `dae` 与 `dae-client` 共用的 `observe` CLI 子命令 | 不导入守护进程或 `control` |
| `internal/apiserver` | `ObserveStore` 接口、管理员专属 HTTP 处理器及不阻塞重载的 `PrepareStream` | 仅导入 `api`，绝不导入 `control` |
| `pkg/geoip` | 零拷贝 `mmap` MMDB 引擎、偏移缓存、`geoip.dat` 基数树回退与国家质心表 | 由 `control` 和守护进程的插件运行时使用 |
| `common/keylog` | 进程级 TLS 密钥日志管理器（`0600` 轮转文件 + 内存清零环形缓冲） | 出站拨号器与插件仅接收标准库 `io.Writer` |
| `component/mitm` | `FlowObserver`、动态 `InspectConfig`、插件变更轨迹与 WS/gRPC 帧窥探 | 不导入 `control`、`plugins/` 或 `internal/apiserver` |
| `control` | 进程级可观测中心、过滤 DSL、多时间窗聚合器、拓扑构建器与 eBPF 遥测读取 | 实现 `apiserver.ObserveStore`，不导入 `internal/apiserver` 或 `web` |
| `web/src/observe` | 严格 `style-src 'self'` CSP 下的管理员懒加载 `#observe/*` 工作区 | 页面先验证权限，授权后 Overview 和 Observe 视图按需加载共享元数据采集器。 |

## eBPF 快路径遥测不变量

**直连与阻断流量绝不因观测而绕行用户态。** 只有定长元数据经 BPF ring buffer 和 map 送往用户态。

### 运行期可切换标志与精确 `rule_id` 传递

- 可写的 BPF 设置 `observe_flags` 与 `observe_rate_limit` 控制事件上报。两个观测标志都关闭时，新连接跳过事件写入和 SNI 采样。已建立的 TCP 连接仅在等待握手时调用采样逻辑。
- `OBSERVE_ROUTE_LOG` 独立控制文本路由日志。`OBSERVE_FLOW_EVENTS` 允许采集新连接。会话期间关闭内核采集时，`OBSERVE_DRAIN_FLOWS` 继续统计已接纳的连接，直到它们结束。最后一个流量订阅断开后，内核停止逐连接计数和关闭事件上报。重新订阅时，内核按建连时间判断会话归属。环形缓冲区读取器和内核开关均已就绪时才开始计算覆盖时长；错误通过 `kernel_flow_events_error` 提供。共享读取器在所有使用方退出后停止。
- 编译后的 `route_rules()` 利用空闲的 BPF 寄存器 `R5` 向 `route_apply(..., rule_id)` 传递匹配规则在规则表中的起始索引，并将 `__u16 matched_rule`（`0xFFFF` 表示无规则/回退）写入 `struct route_state`。用户态匹配路径保持完全一致的索引口径，使内核流与用户态流都在决策瞬间记录精确的规则归因（`generation`、`policy`、`rule_id`、`expression`、`sources`）。

### 每流字节计数与关闭摘要

- `flow_events`（`BPF_MAP_TYPE_RINGBUF`）输出无填充的 160 字节 `struct kernel_flow_event`（`OPEN`、`CLOSE`、`BLOCK`），携带 `flow_id`、时间戳、上下行字节、持续时长、五元组、`pid`/`pname`、`mac`、`ifindex`/`physinif`、`dscp`、`mark`、`rule_id` 及 `close_reason`。所有 CPU 和路由世代共享同一个流 ID 序列。内核先为 OPEN 预留环形缓冲区空间，再将 ID 发布到连接表。
- 开启内核流遥测时，获准上报的直连 TCP/443 建连可产生一条 272 字节的 SNI 记录，包含流 ID、路由代际及可见主机名。读取端按流 ID 更新对应的活跃或已保留连接，共享 IP 上的多个域名也可分别归属。仅开启路由日志时不采样握手。
- **TCP（`tcp_flow_map`）**：`struct tcp_flow_state` 扩展至单缓存行 64 字节（新增 `flow_id`、`start_ns`、`upload_bytes`、`download_bytes` 与关闭标记）。上行与回包路径使用无锁原子加（`__sync_fetch_and_add`）更新字节数；收到 RST 或双向 FIN 后以原子位操作仅触发一次 `CLOSE_EMITTED` 并上报最终字节和耗时。
- **UDP（`udp_conn_state_map`）**：`struct udp_conn_state` 记录 `flow_id`、`start_ns` 与字节计数，并在现有 `bpf_timer` 到期清理回调删除表项前直接上报 `CLOSE`，无需新增内核定时器。用户态也会按五元组在共享的 TCP 和 UDP 连接表核对已发布的流 ID，以发现丢失的关闭事件，包括旧 UDP 定时器已无法送达读取端的情况。

### 动态 `mitm.inspect` eBPF 捕获门控

生产环境 `route_rules()` 是 JIT 编译的 eBPF 字节码，因此运行期调用 `PUT /api/moon/inspect` 只更新数据 map，不重编 BPF 程序：

1. 启用 `mitm.enabled` 时，编译器添加一条捕获规则，先查询 `inspect_targets_map` 中的目的地址和端口，再应用 HTTP 客户端策略。捕获规则沿用已选路由。
2. Inspect 表按地址记录字面 IP 和已保留 DNS 应答对应的端口。依次对每个已知域名应用排除规则。共享 IP 可以由任一允许的域名成为捕获候选，用户态按实际 HTTP 或 TLS 主机名决定是否拦截。端口上的通配规则之前若有域名排除，则该端口要求已知的候选地址。
3. 运行时通过一次 map 替换发布完整的捕获表。Inspect 有独立容量，启用后不会挤掉路由域名表中的条目，也不会占用用于路由的 DNS 用户态内存预算。

## GeoIP 查询

Observe 和插件运行时都使用 `pkg/geoip.Engine`，分别管理数据库配置和生命周期。Observe 自动发现时优先选择 City 库，读取坐标、城市名、国家和 ASN。插件服务在首次查询公网 IP 时打开数据库，优先选择 Country 库。只有国家代码时，Observe 可用国家质心在地图上定位。

引擎按数据偏移缓存已解码的 MMDB 记录。重载复用未变化的文件，等使用旧句柄的查询完成后，在写锁内一起切换数据库。没有可用的主 MMDB 时，引擎可以从 `geoip.dat` 加载国家前缀。

路由编译按批次扫描规则指定的 MMDB 字段，将规则展开为前缀。Observe 则在带限速和 TTL 缓存的后台任务中解析出站节点的主机名。

## 零重复统计与不阻塞重载的 SSE 推送

### 多时间窗聚合

- `stats.DefaultStore` 是 `/metrics`、`/api/status`、`POST /api/traffic/series` 与 `POST /api/device/traffic/series` 中进程、网络、出站组、节点、设备与内核直通统计的唯一数据源。
- `1m` 窗口直接投影 `stats.DefaultStore` 现有的 12×5 秒历史；`stats.DefaultStore` 本身在 `sampleTrafficAt` 内滚存 `15m`（90×10 秒）、`1h`（60×1 分钟）与 `24h`（144×10 分钟）速率环（以及上限 512 台空闲设备的按设备多窗滚动表），数据面零重复计数器。
- 全局速率曲线来自 `stats.DefaultStore.TrafficSeries`，`all` 复用 24 小时曲线。未筛选的 `global_bytes` 合计完全落在窗口内的采样区间的精确计数器增量，并给出实际覆盖的时段和计数缺口。`all` 使用进程累计值。按流拆分的字节数、排行和筛选后的速率曲线来自保留观测。最多保留 65,536 条流字节增量。窗口可能涉及已淘汰的流记录或增量时，响应带有 `window_bytes_incomplete`。
- 流、L7、DNS、统计、拓扑与 SSE 统一支持滚动时间窗（`1m`、`15m`、`1h`、`24h`、`all`），每次查询与 SSE 周期推送都以当前时刻动态计算窗口边界（显式 `since`/`until` 始终优先），长连接不会产生时间漂移。
- 默认 `flow_history_size: 0` 时，`flows`、`stats`、`topology` 订阅者共享活跃流表和一个状态核对轮询器。最后一个消费者断开时释放该表、UDP 各目标的临时计数、流数量分桶及字节采样。旧会话迟到的内核记录和用户态更新不能进入新会话。正容量会持续采集，并通过有界环形缓冲区跨重载保留已完成流。 零保留统计返回取活跃流快照时的完成序号。标签页仅合并截至该序号已结束的流，即使内核关闭通知延迟也能避免重复计数。
- 拓扑图（`source → policy → [mitm] → [outbound] → destination`）各列与单独的 WAN 入站分组分别以 `max_nodes / 4` 为默认限额（默认各 24 个节点）。按列上限为 4–200，可通过 `topology_max_nodes` 和 `topology_column_limits` 在 SSE 刷新中保持展开状态。
- **客户端身份与主机名归一化**：`ObserveHub` 维护有界 `ipToMAC` 缓存（上限 4,096 条），由观测到的流、DNS 与 L7 记录填充，并结合 LAN 邻居表回退钩子（`ResolveClientMAC`），确保孤立内核 `CLOSE` 事件在过滤和存储前恢复设备 MAC。LAN 主机名反查与 `log_trim_domain_suffixes` 后缀裁剪统一复用 `ControlPlane` 的 `routeLogNames` 缓存与 `shortName` 逻辑，覆盖流、DNS 查询与 L7 客户端信息。
- 开启历史保留后，DNS 按应答 IP 索引最多 4,096 条响应。流关联要求同一客户端在建连前收到成功的地址应答，且建连时 TTL 仍有效。保留容量为零时，DNS 事件直接推送给对应订阅者。

### 不阻塞重载的 `POST /api/moon/stream`

- API 在控制面锁内校验来源和管理员凭据，随后释放锁，再读取上限为 64 KiB 的请求体。
- Moon 持续开启时，普通路由重载保留订阅。关闭 Moon 会终止已有订阅。管理员密钥、Web 来源策略或 TLS 身份变更会关闭远程订阅。浏览器会话到期时，其订阅也随之关闭。
- SSE 循环通过 `http.NewResponseController(w).SetWriteDeadline(time.Time{})` 解除 `http.Server.WriteTimeout` 限制，执行跨重载保持的并发上限（`MaxConcurrentObserveStreams = 32`），逐帧即时 `Flush` 并定期发送 `: keepalive` 心跳。
- 条件一致的拓扑订阅共享同一张图，在稳定运行时每秒最多重建一次。隐藏策略列的连线直接按观测流聚合。流快照包含全部匹配的活跃流时会设置 `flow_snapshot_active_complete`，浏览器可据此同步活跃流，同时保留此前收到的已完成流。
- 当连接的 SNI 取代 DNS 提示时，匹配该流的订阅收到 `flow_update`。仅匹配旧域名的订阅收到包含流 ID 的 `flow_remove`。订阅缓冲已满时，服务端按流 ID 重发移除事件。局部快照保留其他行。若订阅长期无法消化积压的移除事件，达到队列上限后会断开。

## L7 检视与 TLS 密钥日志架构

### L7 `FlowObserver` 与有界捕获

- `component/mitm` 分别判断元数据订阅需求和 Inspect 采集权限。元数据订阅可观测已经经过 HTTP 栈的交换。诊断头部、正文预览及插件轨迹须通过 Inspect 的范围校验。历史容量为零时，停用 Inspect 会清除其有界交换记录。
- `IngressMeta`（携带 `FlowID`、`RuleID`、`Generation`、`PID`/`Pname`、`MAC`、接口索引）与拨号阶段写入的 `UpstreamMeta` 完整串联 L3/L4 流、L7 交互、插件改写与实际上游节点。
- 请求通过 Inspect 范围校验后，`Host.chain` 包装每个命中的 HTTP 插件以记录 `L7PluginStep` 变更轨迹（URL/主机改写、请求/响应头增改删、正文改写、本地响应状态、中止或错误），弥补静态 `explain` 无法预知脚本运行结果的空白。
- **独立正文子预算与惰性解压**：正文捕获复用 `plugin.Body.Observe` 并受限于独立的 `membuffer.Budget` 子预算，绝不会挤占插件正文改写额度或导致代理请求失败。原始字节保持压缩态存入有界 L7 环，仅在管理员调用 `GET /api/moon/l7/{id}/body` 时按有界解码上限惰性解压。
- **WebSocket 与 gRPC**：状态 `101` 的 WebSocket 隧道挂载非阻塞 RFC 6455 帧头窥探（统计收发字节/帧数并保留最近帧摘要，帧同步异常时静默退回纯字节计数）；gRPC 挂载 5 字节帧头窥探并与 EOF `Grpc-Status` / `Grpc-Message` trailer 关联。

### TLS 密钥日志管理器（`common/keylog`）

- **低开销热切换**：每次新的出站 TLS 握手按当前链路设置决定是否安装密钥日志 writer，已有会话和拨号器缓存键在切换时继续有效。MITM 上游链路启用记录时，请求按 TLS 目标选择安装了 writer 的连接池。writer 在每次回调时检查链路状态，涵盖切换前已开始的交换。
- **文件安全与内存清零**：可选文件落盘以 `0700` 创建父目录，使用 `O_NOFOLLOW` 拒绝符号链接，每次打开与轮转均经 `fchmod` 强制 `0600` 权限。TLS 回调把通过校验的 NSS 记录交给有界队列，由单个写入协程处理。文件变更和停止时按顺序处理已入队的记录。写入尝试完成后，协程清零其副本。独立的内存环按 `ClientRandom`、`FlowID` 与 `ConnID` 建立索引，并在淘汰、`Clear()`、带清理的禁用或 `Close()` 时清零缓冲的密钥。
- **控制面隔离**：绝不向 `internal/apiserver` 或 `api/client` 注入 `KeyLogWriter`。

## Web 可观测工作区

当 `GET /api/session` 返回 `features.moon: true` 时，Web 按需加载 Pancake 管理员工作区 `#observe/*`。页面与 CLI 共用 Moon API。

- 获准的标签页在相关视图可见时订阅，按当前管理员身份缓存有界的流、DNS、L7 摘要及聚合快照。重连后接收新事件，REST 可补查仍保留的记录。事件 ID 标识已发送的帧，服务端不保留逐帧回放日志。Inspector 详情跟随已选择的交换，TLS 密钥面板显示录制状态，导出需单独操作。
- **Live**（`#observe/topology`）整合拓扑、L4/L7 日志、Inspector 和采集设置。`#observe/flows` 与 `#observe/inspect` 分别以流日志和检查预设打开 Live。**Traffic & Map**（`#observe/traffic`）展示流量时序、地理分布和排名。**Explain**（`#explain`）打开独立的诊断工作区。
- **严格 CSP 合规**：不使用内联 `<style>` 注入、`dangerouslySetInnerHTML`、不可信 HTML/SVG 渲染或 Shiki/ECharts HTML 提示框，确保在 `default-src 'none'; script-src 'self'; style-src 'self'` 下零违规。
