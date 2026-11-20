# MITM HTTP 转发与证书身份

## 连接目标与身份边界

> 核心原则：没有显式 URL 目标改写时，保持原连接的接入目标、路由和 TLS 身份；HTTP authority 只用于业务路由与插件匹配。

```text
手机连接：原目标 IP:443，SNI grpc.biliapi.net
    ↓ dae 签发 grpc.biliapi.net 的单主机证书
手机发送多个 H2/H3 stream：
    :authority = grpc.biliapi.net
    :authority = api.live.bilibili.com
    ↓ 保留各自的 authority
dae 上游连接：原接入目标、原出站/mark，SNI grpc.biliapi.net
    ↓ dae 验证该接入点的证书链、有效期和主机名
原入口按各 stream 的 authority 分发
```

不同 authority 不触发新目标 DNS 解析，不重选原出站，也不改用业务域名验证上游证书。这是连接保持型 HTTP 转发：两侧 TLS 分别终止，HTTP transport 可以重连、并发建连或转换协议（不承诺两侧 socket 物理一一对应），但原接入计划在下游连接生命周期内固定不变。

| 层次 | 判断依据 | 作用 |
| --- | --- | --- |
| 新连接捕获 | 插件声明的域名/IP、对应端口、DNS 映射与客户端准入 | 决定是否进入 MITM |
| 下游 TLS | 原接入主机、ClientHello SNI 与本地 CA | 签发单主机证书，无上游网络访问 |
| 已解密请求准入 | authority 格式、scheme、协议与端口 | HTTPS/H2/H3 接受同端口不同主机，无 SAN 门槛 |
| 插件处理 | 改写前的 incoming authority 与各插件独立 scope | 未命中则跳过插件，保留 `Alt-Svc` |
| 普通上游转发 | 原连接接入目标与首次选定计划 | 固定地址、节点、出站、mark、TLS 身份与连接池 |
| 显式 URL 目标改写或插件主动请求 | 改写后 / 主动请求的 URL | 重新解析、选路并验证新目标 TLS，block 仍生效 |

关键边界：

- **捕获与 block**：未命中捕获的 direct 留在内核直通，不因 authority 或 scope 外转发扩大捕获。原目标命中 block 时普通转发仍失败；能产出本地响应或改写目标的插件先执行，因而无需连接被阻止的原目标。
- **规则变更与租约撤销**：连接建立后，普通请求不因客户端集合或路由变化重选路（新下游连接用新规则），但策略租约被强制终止时立即关闭上游资源。每次池复用前也会检查缓存原计划的租约——即便首次拨号未成功、未建立上游依赖，发现原计划已撤销也会关闭下游连接让客户端重连，而不是反复返回 502。
- **`domain()` 语义**：普通转发中 `domain()` 匹配**接入域名**，而非逐 stream 的业务 authority。例如连入允许的 grpc 入口后，携带另一被 block 域名的 authority 仍发往该入口；只有插件显式把 URL 改写到该域名时才触发新目标的 block 规则。

## 安全与协议语义

dae 作为 TLS 客户端验证的是**实际接入点**：`*.biliapi.net` 能证明 `grpc.biliapi.net`，但不能独立证明 `api.live.bilibili.com` 的 HTTPS 源站身份。入口是否有权承载某业务域名属于客户端与服务端的信任约定（相同 IP、相同组织或 scope 命中都不构成证明）。[RFC 9113 §9.1.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-9.1.1) 要求普通 HTTPS 跨源复用通过证书身份检查，[RFC 9110 §4.3.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.3.4) 讨论了替代服务身份验证；dae 保留客户端选定的入口，不替客户端重建业务授权模型，也不宣称 SAN 未覆盖的业务域名已获独立认证。

实现边界：

- dae 到上游照常校验 TLS 主机名、有效期和信任链；校验失败即中止并返回上游错误，绝不推给源站替客户端检查。
- 任意 authority 都不会驱使 dae 拨向别的网络目标；改变网络目标只能来自插件显式 URL 改写或插件主动 HTTP 请求。
- 插件收到的 `Flow.Host` / `Request.Head.Host` 是请求声明的业务主机而非认证证明；`Flow.Source/Destination` 保留捕获五元组。
- HTTPS/H2/H3 跨主机仍要求同端口；HTTP/1 跨主机、scheme 不一致、端口不一致或非法 authority 一律本地拒绝。
- 单主机证书会让严格遵循 SAN 复用的客户端多建几条连接；已自行采用统一接入身份的客户端照常复用。

### 请求 scheme

HTTP/2 入站采用固定版本的 Go 协议实现，适配层把原始 `:scheme` 保留在 `Request.URL.Scheme`。HTTP/2、HTTP/3 和 HTTP/1 absolute-form 的显式 scheme 均参与准入检查：与接入连接不一致时，在插件和上游之前直接返回 `421` 并记 `scheme_mismatch`（因此 TLS HTTP/2 里的 `:scheme=http` 不会被归一为 HTTPS，`Request.TLS` 只表示连接状态、不用于反推伪首部）。

authority 的默认端口按通过准入的 scheme 解释（HTTPS 为 443），显式端口必须与接入端口一致；HTTP/1 origin-form 按接入连接判定 scheme；不支持 h2c。协议源码来源、维护差异与更新方式见 [HTTP/2 适配说明](../../../internal/http2/README.md)。

## 实现与职责

```text
ServeConn / ServePacketConn
  ├─ interceptionTLSConfig
  │    Authority.TLSConfig：SNI 与原目标一致
  │      → ServerCertificate：主机格式 / CA 有效期 / 缓存 / 签发
  │      → 证书诊断 → 下游握手
  └─ HandlerForFlow / HTTP3 ConnContext
       ├─ connectionTransport：延迟固定本连接的原计划
       ├─ admitRequestAuthority：格式 / scheme / 协议 / 端口
       ├─ chainsForFlow：按 incoming authority 选择插件链
       └─ 插件执行后的 terminal
            ├─ upstreamRequest：未改写的 URL 网络目标绑定回原入口，保留 Host
            └─ plannedTransport：检查计划生命周期 → 池查找 → 拨号 / TLS / HTTP
```

以下文件相对 `component/mitm/`（控制面路由与租约位于 `control/http_route_plan.go` 和 `control/mitm_lifecycle.go`）：

| 文件 | 职责 |
| --- | --- |
| `../ca/authority.go` | CA 文件生成、读取与加载 |
| `../ca/tls.go` | ClientHello SNI 与接入身份绑定 |
| `../ca/certificate.go` | 唯一签发入口、主机校验、CA 有效期、LRU、签名与本地约束验证 |
| `certificate.go` | 组合 CA TLS 配置、禁用下游 ticket、记录选证书诊断（不重复签发策略） |
| `http_authority.go` | 请求准入与按 incoming authority 选择插件链 |
| `http_upstream.go` | 业务 authority 与网络目标分离、原计划固定 |
| `planned_transport.go` | 计划边界检查、池复用、响应租用与清理 |
| `request_trailer.go` | trailer 流式同步、转发时的空正文 framing |
| `http_failure.go` | 上游未处理请求的拒绝信号与 HTTP/3 建连失败传播 |

控制面的 `mitmMu` 同时保护当前宿主与已接受的插件配置摘要（仅存已编入类型与实例的 `ID`、`Type`、`Enabled`，不含私有配置）：运行中替换时共同发布，退役宿主排空后清理；候选控制面可在发布前设置自身摘要；状态查询合并该摘要、运行状态与不属于用户配置的系统诊断实例。

### HTTP URL 与连接目标分离

- 插件运行期间 `Request.Head.URL` 始终是业务 URL。终端对比插件执行后的 URL `scheme`/`host`/`port` 与 incoming authority：
  - 仅改 path/query、正文、普通头或 HTTP `Host`：保持原网络目标。
  - 改 `scheme`、URL 主机或端口：启用新目标计划（插件可独立决定 HTTP `Host` 是否随改）。
  - 大小写、尾点、默认端口等等价形式不视为目标变化。
- 普通转发在终端建浅请求副本与独立 URL，把 URL host 绑回原接入主机/端口并保留 `Host`——标准 HTTP/H3 transport 按 URL 选池、拨号并验 TLS，按 `Host` 编 HTTP authority。副本持转发游标并共享 trailer；插件链 `next` 边界统一把 `Response.Head.Request` 还原为插件的业务请求 Head（无插件响应在返回 ReverseProxy 时关联）。
- 插件主动请求走独立 `Exchange.Client`，按自身 URL 正常解析、选路和验 TLS，不继承原入口绑定。

### 原计划与连接池

- `connectionTransport` 在首次真实转发时延迟选定原计划并在连接内固定（计划结构仅在选路边界校验一次，缓存与连接池信任该契约）。并发原请求共用一次选路；失败、无效或取消不缓存。显式改写请求独立选路。
- 每个下游连接持有独立连接池，键含地址、节点、出站、mark 与策略租约，HTTP transport 再按 URL/TLS 区分连接；重连沿用原计划，不因 authority 漂移。
- 每次查池前经 `UpstreamPlan.Check` 检查租约（不重新解析或选路），撤销即终止下游；已拨号连接另靠资源依赖实时传播终止。
- 原 authority 插件链常驻，每连接额外缓存最多 **32** 个 authority 的插件链，超出按需创建。

### 双栈连接选择

显式目标改写、插件主动请求、资源下载以及底层 direct TCP 域名拨号共用 `pkg/outbound/happyeyeballs` 的地址发现与连接竞速（原接入目标的固定计划不参与）：

- **解析与交错**：A、AAAA 独立查询并优先 IPv6；A 先到时短暂等 AAAA，单族慢查询不阻塞另一族；后续按族交错尝试，及时吸纳迟到答案。等待与尝试间隔采用 [RFC 8305](https://www.rfc-editor.org/rfc/rfc8305.html) 默认值，不增配置项。
- **路由与 block**：每个候选地址独立选路与检租约（显式地址族限制有效）。block 地址跳过不拨号，全 block 直接拒绝；最终结果与 DNS 到达顺序无关。
- **复用与交接**：竞速只建连接、不并发发 HTTP 请求。候选路由已有池时先尝复用，仅底层确认无法复用且正文未发出时才重新发现并建连（同次请求内已未命中的池键不再重试复用）。竞速建出的连接若被同池其他等待者取走，直接在已验证路由重连而不重新发现。TCP/QUIC 握手成功后由目标池保存并交给所有共享等待者，交接期间保留池引用（即使池被淘汰也不跨池移交连接）；取消尝试退出后释放选择，未采用连接关闭。
- **UDP 边界**：普通 UDP 无握手，不以建 socket 判可达；DNS 插件在应答层选址，HTTP/3 在 QUIC 握手层选址。

### 证书

`../ca/authority.go` 管 CA 文件，`../ca/tls.go` 校验原目标/SNI，`../ca/certificate.go` 负责单主机签发：

- 签发缓存上限 **256** 项 LRU；叶证书有效期不超过 **24 小时**且不超 CA 到期时间（签发与命中均校验 CA 有效期）。
- 保留 DER 解析与本地 CA 名称约束校验；证书选择与插件 scope、脚本类型及 `PreserveRoute` 无关。
- 仅依赖本地 CA，不探测原目标；关闭下游 session ticket 与 QUIC 0-RTT。

### 消息与正文所有权

- 宿主负责 HTTP 消息生命周期、预算、framing、重试与交付；插件负责协议识别与内容处理。中间件收发受控 Request/Response，标准库 Head 仅载元数据，`Body` 是唯一正文入口。
- `Observe`（随消费推进、不预读不阻塞早响应）、`Snapshot`（有界缓冲、失败恢复原字节与错误）、`Replace` 和 `Transform`（创建新表示、清失效 metadata 并恢复默认交付）均按单条消息按需选择。因新表示要求完整，`206` 部分响应与 `101` 升级连接拒绝 `Replace`/`Transform`。
- 流式交付属于最终 Response：插件装完变换后显式声明 `DeliveryStreaming`，宿主不猜交付意图（冷流可保留 `Content-Length`/`ETag` 且不必等缓冲满；外层 `Replace` 不继承内层流式策略）。
- 请求经宿主转发函数封存后不可再装正文，但 `next` 返回时上传可能未完，仍可读 Head 或停观察；响应正文可在 Handler 返回后继续变换，输出 reader 接管输入 `Close` 而不钉住整个 Exchange。辅助请求走 routed `http.Client`，仅转交为下游结果时经 `Exchange.NewResponse` 接管。`Snapshot(ctx, limit)` 与取消 `Close` 同步发布回放游标且不持锁等源 `Read`，保证取消可立即释放预算。详见[插件正文契约](../../../component/plugin/README.md#messages-bodies-and-ownership)。

### 按需内容解码与消息提交

`component/plugin/codec` 由插件按需启用，不在宿主默认路径中。transport 维持自动解压关闭并处理 HTTP framing、H2/H3 stream、取消与 trailer；codec 负责 `Content-Encoding`、gRPC 5 字节头与逐消息压缩（HTTP DATA / Read 边界不等于 gRPC 消息边界；Protobuf、RPC 路径与成功判定、UMP 等归插件）。

| 接口 | 输入与所有权 | 提交边界 |
| --- | --- | --- |
| `HTTPView` | 消费同预算输入 View，失败也关；`identity` 不复制 | 完整解码后返回调用者拥有的 View |
| `HTTPReader` | 安装不预读；成功后接管源，`Close` 中断并释放 | 按读取交付，启动后错误直接传播，不拼回原压缩字节 |
| `GRPCDecoder.Next` | 返回须由调用者 `Close` 的 Message；`Wire`/`Payload` 为借用切片 | 完整单消息，不代表整条 RPC 成功 |
| `GRPCTransform` | 借用 Message 调业务回调；新 payload View 所有权交给变换器 | 单消息校验完成即输出，不等尾帧或 EOF |

编码与预算规则：

- HTTP 支持 `identity`、`gzip`、`deflate`（zlib/raw）和 `br`（多行声明顺合并、叠加编码逆序解）；gRPC `flag=1` 只认显式 `gzip`，不猜测缺失的 `Grpc-Encoding`。`GRPCFrame` 输出 `flag=0`，未改消息保留原 wire，压缩与非压缩可混排，不可删整流的 `Grpc-Encoding`。
- Codec 构造时一次绑定 context、共享正文预算和 Wire/Decoded 上限：HTTP 限总输入与每层输出，gRPC 限单帧（含头）与单 payload，不按长流累计拒绝。原 wire、解压结果、工作区与待提交输出同时记账；`Decoder.Close` 不代关已交付的 Message。

两种提交模式不可互换：

1. **Snapshot / unary**：保留完整原表示，HTTP 解码后确认恰好一条消息，待真实 HTTP EOF 后重读 `Response.Head.Trailer`，通过最终状态与业务校验才 `Replace` 或发布（framing EOF 不能代替 `grpc-status`，缺失状态兼容归业务方如 bilijump）；失败可退回交付原压缩字节与原策略。见[完整 unary 示例](../../../component/plugin/README.md#snapshot-and-unary-commit-after-full-validation)。
2. **Transform / streaming**：首消息完整即提交，不等最终 RPC 状态也不撤回已发内容；某消息的内容、预算或回调失败时保留当前原帧及全部尾流并停止改写（源错误、取消和截断照常传播，后续 `grpc-status: 13` 亦原样传给客户端）。`GRPCTransform` 仅接受 `identity` 外层 HTTP 编码，外层压缩在安装前拒绝以防混合表示（外层压缩的 unary 用 `HTTPView`，可接受错误直传的流式用 `HTTPReader`）。成功 `Body.Transform` 清失效 metadata 并恢复默认交付，随后显式 `SetDelivery(DeliveryStreaming)`；后续 `Replace` 关旧变换器并重置策略。见[按消息变换示例](../../../component/plugin/README.md#transform-and-streaming-commit-per-message)。

源码入口：[预算与上限](../../../component/plugin/codec/codec.go)、[HTTPView 与 HTTPReader](../../../component/plugin/codec/http.go)、[Message 与 Decoder](../../../component/plugin/codec/grpc.go)、[流式安装边界](../../../component/plugin/codec/grpc_transform.go)、[最终 trailer 发布](../../../component/plugin/message.go)。

### 零长度正文与 trailer

- 入口只装 trailer 同步 reader，不预读也不改 framing；插件完成后由 `prepareRequestFraming` 统一选转发 framing。
- 已声明 trailer 的请求直接走流式 framing——哪怕 `Content-Length: 0` 且结束帧未到，插件和上游也可先回响应。
- 未声明 trailer 的零长度请求转发时直接查协议层结束状态或插件完整内存快照（不等待结束帧）：已正常结束且无 trailer 则保留 `Content-Length: 0`；未结束（含 HTTP/3 尚未收到 FIN）则立即流式转发以允许晚到 trailer（转 HTTP/1 用 chunked，仅收定长的上游可能拒绝）。
- HTTP/2 与 HTTP/3 有效 trailer（含未预声明字段）在正常 EOF 交付，且只在首次 EOF 同步，避免覆盖插件修改。非零定长请求未声明 trailer 时转 HTTP/1 无法追加晚到 trailer，需发送方预声明。

### 网络等待与失败传播

- **超时与半关闭**：普通 HTTP 转发不加额外的上游响应头或上传总超时，由请求取消结束（接入首部、TLS/QUIC 握手、空闲和 H2 探测保留各自边界）。HTTP/1 上传关闭或请求结束时中断未完成正文读取；上游关闭也会打断该次尝试的上传读取，未读正文留给安全重试；仅收到响应头不打断双向流式上传。HTTP Upgrade 保留两端半关闭（受底层出站能力限制）。
- **QUIC / HTTP/3 与 Surge 预算**：下游 QUIC PING 本地终止，上游独立保活；HTTP/3 所有请求流结束后空闲 **90 秒**回收（保活包不延长）。未命中插件 scope 的已准入 H2 authority 走同一流式规则。Surge 的网络正文读取不耗脚本执行预算与执行槽位，读完重获槽位后再计解码、改写与脚本时长（正文大小、共享内存、并发与累计正则预算照常约束）。
- **安全重试信号**：流式请求最多缓存 **64 KiB** 重试副本（已有完整快照直接共享）。H2/H3 确认上游未处理且需重试但副本不可用（超限、内存不足或上传未完）时，向下游传播 `REFUSED_STREAM`（H2）或 `H3_REQUEST_REJECTED`（H3，内部重试用尽时也保留远端同错）；HTTP/1 无等价码，只能断连。无法确认上游未处理的错误绝不转成安全重试信号。
- **上游 QUIC 建连失败**：下游 QUIC 握手本地完成；上游 packet 拨号或 QUIC/TLS 握手失败时直接关闭下游 QUIC 连接，让客户端按传输失败自行回退协议（不掩盖为 HTTP 502，也不后台静默把 UDP 切 TCP）。已建连上的普通 HTTP/流级错误按单请求处理。

## 运行日志

按同一 `connection_id` 串联观察（请求级事件附带 `request_id`，Trace 只在首次边界取时，不逐次 Read 打点）：

- `mitm_certificate certificate_source=single`：本地单主机签发。
- `mitm_authority_coalesced`：原 `connection_host` 与业务 `request_authority`（`plugin_scope=false` 表示跳过插件）。
- `upstream_dial`：真实接入 `domain`、目的地址、出站与 mark。
- `mitm_response_ready`：插件链返回（不代表惰性正文变换完成）。
- `mitm_response_first_read` / `mitm_response_first_data`：最终正文首次被读 / 首次出数据。
- `mitm_response_first_write` / `mitm_response_first_flush`：首次写出 / flush 返回（不代表远端已收）。
- `mitm_request_end`：状态、正文完整性与 gRPC 结果。

`dae_mitm_http_stage_duration_seconds` 在日志关闭时也记录 `upstream`（实际 transport 调用，含成功与失败）、`response_ready`、`request` 和 `snapshot`（仅公共正文操作，不含 Surge 重等槽位）。各阶段是重叠墙钟区间，不可相加或相减当 CPU。421 排查与日志方法见[MITM 插件排查](../configuration/mitm-plugins.md#排查偶发-http--grpc-失败)。
