# 项目组织结构

dae 建立在 eBPF 数据路径之上：普通直连流量留在内核快速路径，只有明确命中的代理、DNS 和高级功能流量才进入用户态。各组件按规则编译、控制面发布、协议资源与业务处理划清边界。

| 目录 | 职责 |
| --- | --- |
| `cmd` | 命令参数、信号客户端和程序入口组装 |
| `internal/compiledplugins` | 由本地构建配置生成的插件注册表 |
| `internal/daemon` | 启动、资源加载、差异重载、服务发布与关闭 |
| `config` | 用户配置解析与校验 |
| `control` | 控制面、TCP/UDP 转发与内核资源交接（eBPF 代码在 `kern`） |
| `component/routing`、`outbound` | 路由规则、目的地址计划与出站选择 |
| `component/network`、`sniffing` | 接口管理与协议嗅探 |
| `component/ca` | CA 读写、原子初始化、公开导出与叶证书缓存（daemon 管生命周期，API 与 MITM 共用） |
| `component/mitm`、`component/pluginhost`、`component/plugin` | 协议连接宿主、插件实例/后台任务/存储/指标所有权与公开 API |
| `plugins/surge`、`plugins/dns-cache`、`plugins/dns-router` | sgmodule 支持、DNS 应答缓存与 DNS 解析策略/传输 |
| `pkg/outbound` | 客户端协议、传输、拨号链与会话基础能力（不依赖控制面或业务插件） |
| `pkg/config_parser`、`pkg/dnswire` | 配置解析基础能力（`grammar` 存语法，`internal/dae_config` 存生成的 Go 解析器）及严格的 DNS 报文解包与校验 |
| `api`、`api/client` | 公开数据契约与独立 HTTP/Unix 客户端 |
| `client/cli`、`client/plugincli`、`client/status` | 终端命令、不依赖守护进程的插件 CLI 辅助包与 API 状态展示 |
| `web`、`internal/webui` | 独立前端源码与构建、产物嵌入及静态托管 |
| `internal/apiserver` | TCP/Unix 监听、HTTP 路由、鉴权、请求校验与重载等待（经存储接口访问控制面） |
| `component/settings`、`component/clientset` | 设置持久化与客户端集合 |
| `pkg`、`common`、`trace`、`third_party` | 基础代码、追踪工具与固定版本依赖 |

延伸阅读：[出站连通性与故障转移](outbound-connectivity.md)、[API 鉴权与访问控制](api-access-control.md)。

## 仓库与依赖边界

所有自有代码在单仓库维护，同时用依赖检查守住包级别的边界：

- **自有 Go 代码**：共用根目录 `go.mod` / `go.sum`，核心、CLI、协议库、解析器和业务插件在同一提交演进并统一发版。日常开发无需 `go.work`，仅在联调外部插件或 fork 时使用本地 workspace。
- **前端与文档工具**：根目录文档工具与 `web/` 共用 pnpm workspace 和根 `pnpm-lock.yaml`（pnpm 版本由根 `package.json` 的 `packageManager` 固定）。`web/` 保留独立构建入口，不依赖 Go 工具链，只通过 HTTP API 契约与 Go 交互。第三方 submodule 不纳入 pnpm workspace。
- **固定版本第三方依赖**：`third_party/` 下的 Go fork（`go-yamux`、`quic-go` 和 `quickjs-go`）统一在各自 fork（`origin`）的 `dae` 分支维护。维护者在本地配置 `upstream` 用于同步上游。先在 fork 测试并推送提交，再在 dae 更新子模块指针并验证集成。普通构建使用记录的提交，不跟随分支最新版本。`kern/headers` 独立固定版本。
- **强制依赖方向**：
  - `component/outbound` 管理选路与运行状态并调用 `pkg/outbound`；协议库不反向依赖控制面，仅允许引用白名单内的基础包，可独立构造、拨号和关闭。
  - `pkg/proxylink` 提供无运行时依赖的链接标签与 Base64 解析，供协议库、订阅和配置共用。
  - 宿主只通过 `component/plugin` 契约调用插件，具体实现仅在入口处组装。
  - CLI 仅依赖 API、轻量展示包和插件客户端；Web 只通过 HTTP API 访问服务。

## 插件

MITM 是可选组件，自有业务插件的实现、测试和文档集中在 `plugins/`。

- **编译期选择**：复制 [plugins.cfg.example](../../../plugins.cfg.example) 为本地 `plugins.cfg` 即可选择插件（缺省时使用示例：默认仅启用 Surge，DNS cache 和 router 注释待按需开启）。`make` 生成 `internal/compiledplugins/plugins_generated.go`（不入版本库），把完整 Definition 表（静态校验、资源准备、工厂和命令）贯通启动与重载。编译编入不等于创建运行时实例，也不会扩大流量捕获。
- **契约与展示归属**：插件依赖[公开 API](../../../component/plugin/README.md)，宿主持有传输资源。各插件的报告类型、Schema 和客户端展示归各自的 `api` / `client` 包，核心只传递通用报告与服务。
- **共享接口作用域**：进程 `Runtime` 持有共享网卡监听器与接口名缓存。各控制面和 DNS router 通过独立 scope 注册回调；关闭 scope 会撤销并排空自身订阅，源监听器在全部配置代退出后关闭。未变化的插件实例跨 reload 复用 scope，不绑定单个控制面的关闭时机。
- **配置代所有权与重载窗口**：每个配置代一并拥有协议宿主、路由策略与出站。普通重载为旧代保留 30 秒连接准备窗口；若重建插件实例，旧宿主先排空，仍需旧宿主策略接纳的迟到 TCP/QUIC 准备（含查询宿主 DNS 地址策略的普通 TCP 准备）和 DNS 请求以 `net.ErrClosed` 失败，由客户端在新代重试。复用实例保留原窗口；新实例绝不搭配旧代路由执行请求。完整契约见[连接状态与重载生命周期（英文）](../../en/design/connection-lifecycle.md)。
- **目标重写**：原生 [rules / DNAT](../configuration/destination-rules.md) 与 Surge `[Host]` 的字面 IP 条目共用拨号目标重写；域名条目通过 DNS 插件应答。

## TCP 转发

连接准备与持续转发解耦。DNS、MITM 接管连接并运行各自的协议生命周期；普通转发用同一个协调循环管理双向复制、半关闭、排空、中止与空闲关闭。

| 文件 | 职责 |
| --- | --- |
| `control/tcp.go` | 嗅探、路由、协议接管选择、上游拨号及代理出站的首次写入 |
| `control/tcp_relay.go` | 接管分派、统计生命周期及双向复制协调 |
| `control/tcp_copy.go` | 连接对的端点、依赖与进度；统一复制结果、计数结算和半关闭 |
| `control/tcp_splice.go` | 原生 TCP 能力检查、嗅探前缀写出及标准库 `TCPConn.ReadFrom` |
| `control/tcp_counters_linux.go`、`tcp_monitor.go` | 内核写入计数及 Runtime 共用的活动采样、空闲策略 |
| `control/tcp_lifecycle.go` | 配置代际的连接准备跟踪、共享连接所有权与中止 |

关键约束：

- **代理首写合并**：无需等待应答的代理协议把请求头推迟到首次写入。setup 在拨号预算内将嗅探到的客户端数据作为代理出站首写，请求头与首段数据一次发出；客户端未发数据（如服务端先说话的协议）时，由复制阶段首次上游读取单独发出请求头。直连无请求头，嗅探前缀由复制工作者写出。
- **一次性复制选型与收敛**：复制前检查两端 socket 与计数能力，一次性选定原生或缓冲复制。原始连接包装始终负责关闭和资源释放；原生 socket 仅用于复制和采样。两个方向各自结算计数后再发 FIN，协调循环等双方结束。复制实现不持有路由配置，也不决定何时中止连接。
- **内核 socket 回查**：内核流状态 LRU 未命中时仍回查 dae 网络命名空间内的存活代理 socket——完整报文继续重定向，首分片直接丢弃，不退回直连路由。该判定完全由内核 socket 状态驱动，无需用户态计时器或连接表。

## DNS

核心 `dns_relay.go` / `dns_stream.go` 透明转发 TCP/UDP 53；`dns_observer.go` 在交付前登记应答证据（包括缓存回放），插件 observer 在成功交付后观察。报文须经 `dnswire.UnpackMessage`（`pkg/dnswire`）严格解析后才进入插件和证据登记。

| 文件 | 职责 |
| --- | --- |
| `control/domain_registry.go` | 共享 pair 的域名/IP 双向索引，DNS 批量登记、验证、期限延长与时间 GC |
| `control/domain_projection.go` | 按 IP 局部生成 AND/OR 聚合、容量选择与内核发布 |
| `control/domain_activity.go` | 活动规范化、合并队列与批次应用、精确 pair/IP 续期 |
| `control/domain_activity_conn.go` | TCP/UDP I/O 观察适配，保留半关闭能力 |
| `control/domain_direct.go`、`control/domain_direct_feed.go` | 直通活动槽位、代际 token、ring 读取与丢失补读 |
| `control/domain_capacity.go`、`control/domain_capacity_disk.go` | 字节记账、遗漏桶隔离、磁盘期限与按桶恢复 |
| `control/domain_registry_lifecycle.go` | 单后台循环负责应用活动、GC、持久化写入、关闭与 reload 继承 |
| `control/domain_registry_disk.go` | 二进制基线与日志编解码、续期窗口、压实和崩溃恢复 |

用户态按估算字节控制每代实时索引；超预算遗漏的新 pair 会暂时把所属 IP 哈希桶排除出投影，内核从完整且位图非零的 IP 中按优先级选择驻留子集（见 [DNS 设计](../configuration/dns.md)）。可选插件 `plugins/dns-router`（解析策略与传输）和 `plugins/dns-cache`（完整应答缓存）按 `Surge → router → 核心中继` 顺序接入；cache 始终在实际向上游交换时生效，不受声明顺序影响。

### 传输生命周期

- **流与上游隔离**：核心 `dnsStream` 持有客户端 TCP 连接，按 ID 和问题关联响应（AXFR/IXFR 首帧交付后才转发后续帧）。router 的 `transport.Exchange` 独占单次上游查询的上下文、应答副本和 socket，查询间不复用连接。并发 UDP 查询各自使用独立 socket；普通 TCP 查询断连后最多换新连接重试一次，不在存活流上重传。TLS 校验上游主机名，DoQ 处理 padding、FIN 与协议错误。
- **UDP 逐包交接**：捕获的 UDP DNS 请求（含 `must`）逐包分配不复用的 63 位 ID，有界 `dns_handoff_map` 保存完整五元组、来源、路由、配置代、进程名与原始回包路径。ID 经内部 netkit/veth 的 `skb->cb` 传到对端，再通过同一次 `recvmsg` 的时间戳与 mark 交给用户态。用户态原子取出并删除快照，校验完整五元组；缺失、截断或不匹配直接丢弃，不回退到最新五元组记录。Runtime 跨 reload 持有计数器和 maps，计数到顶直接拒绝而非回绕；LRU 淘汰只丢弃迟到包，不改变身份。
- **独立回包表**：普通 DNS 不写关联共用的回包表，而是经独立的 `dns_reply_map` 发布不可变回包路径；透明 UDP 和 raw 回退都通过逐包 mark 与 `SCM_TXTIME` 传递 ID。对端固定 TCX 出口在 qdisc 前校验 ID、迁入可信 `cb` 并清除合成时间戳与 mark；宿主校验完整报文的地址、协议、端口与分片边界后还原原接口和 MAC。记录保留至有界 LRU 淘汰以覆盖尾分片。`must` 仍走 UDP 关联，但发布路由前内核独立复查活动绑定的设备版本、来源和 LAN MAC，用户态在源串行锁内复查不可变绑定。
- **缓冲归属与取消**：核心 UDP 中继从缓冲池借用最大尺寸缓冲，按实收长度复制到独立拥有的 `DNSResponse.Wire` 后归还临时缓冲。地址族偏好探测使用独立预算与 TCP 连接，取消不影响客户端共享流。失败或取消的查询不发布应答副本；I/O worker 释放连接，取消返回不等待阻塞的 outbound `Close`。
- **缓存 TTL 老化**：缓存按 `ReceivedAt` 老化 TTL；核心登记证据前为缺失时间戳补填交付时间。缓存命中保留原始 `ReceivedAt`，每次交付独立刷新 Registry 保留期限。

### 证据生命周期

- **索引、聚合与 GC**：每个域名维护一份 bitmap，域名索引与 IP 索引共享 pair 期限。活动观察只延长已有记录（取最大期限），单调评估时间水位阻止迟到样本复活已回收证据。IP 节点记录全部关联域名、AND/OR 聚合及优先级——全零 bitmap 也参与 AND，以表达共享地址上的域名歧义。域名记录保存名下地址期限的下界并组织为最小堆；GC 只弹出下界到期的记录、清理过期地址并重算下界（新增 pair 立即拉低下界；冷恢复和重载批量安装后再建堆）。pair 增删重算 IP 聚合，纯续期只提高期限与优先级。单次 DNS 批量更新后，每个受影响 IP 只发布一次完整状态；已驻留 IP 的纯续期不重写位图。
- **用户态活动观察**：首次活动与 DNS 登记同步完成；持续 TCP/UDP I/O、MITM 和 splice 共享分片合并队列，每个 `(IP, 域名或空串)` 只保留最大观察时间。TCP 回调构造时规范化身份并包装入口已接受的 socket（保留原生 socket 与 `CloseWrite`）；UDP 按原始目标存储（首个目标保留嗅探名，其余用 IP）。持续 I/O 按连接（TCP 用相对单调基准的原子截止时间，无锁判断）或按目标（UDP 在端点锁内比较上次入队时间）节流至每秒最多 1 次；首次活动不节流。消费者先取 Registry 锁，再短暂锁全部分片交换两份可复用缓冲并释放分片锁，随后在分片锁外执行续期、GC 和内核发布。
- **内核直通活动**：使用配置代私有的槽位、ring buffer 和丢失计数。IP 位图成功发布后才启用槽位；成员变动时即使位图未变也更换 token，避免旧样本续期错误 pair 集合。全量重建批量写槽位，日常变更按 IP 单独写。BPF 只更新已有槽位的原始目标 IP，不建流状态。读者批量提交，Registry 在锁内确认已驻留、无待重试且 token 匹配后，按原始单调时间续期。丢失计数变化触发不删除槽位的有界分批补读。停止读者不持 Registry 锁；重载失败可恢复前驱读者。样本不持久化。
- **后台循环、关闭与重载继承**：发布前所有者调用一次 `Start`。单后台循环每秒应用活动并检查续期窗口、每分钟检查 GC、关闭续期窗口并压实；新 pair 由创建变更自行追加，激活成功后才写入。DNS 登记、GC、窗口结束和 reload 复制都会先排空队列（验证与状态读取不消费队列）。关闭时在队列锁内标记退休并截取末批活动，按旧窗口应用、停循环并写出末个续期窗口（普通关闭清空队列所有者；交接保留指向退休 Registry 的句柄）。新 Registry 复制 pair 与原期限、建双向索引、按新规则装 bitmap、切换共享句柄、用新窗口应用截取队列并做 GC，最后生成 IP 聚合（后续入队不等待聚合与内核发布）。冷恢复和 `ForkFrom` 只操作尚未发布的新 Registry：磁盘恢复在控制面生命周期锁内校验基线并重放日志；`ForkFrom` 停前驱循环、移交持久化、复制证据（保留序号与待处理活动）、安装候选内核投影，成功后交接共享队列（前驱可继续服务已有连接；失败则保留前驱队列并恢复循环）。
- **持久化**：归持有文件的 Registry 所有并随 reload 移交（含当前窗口到期时间）。变更在 Registry 锁内给新 pair 编号入待写列表，或在当前窗口登记一次续期 pair；窗口结束按最终期限写序号或精确值。编解码与 I/O 在 Registry 锁外完成（容量隔离在变更批次内同步发布），由专用写锁串行化——建 pair 时用 `TryLock` 刷盘，抢锁失败由持锁者或后台循环代写。续期帧总位于其引用 pair 的创建帧之后。reload 移交文件时持有写锁，候选被接纳前不写入，拒绝时归还文件和当前窗口。详见[持久化和诊断](../configuration/dns.md#持久化和诊断)。
- **证据扇出**：Runtime 用一把专用读写锁排序 DNS 证据扇出与 reload（`ForkFrom` 及加入服务代集合持写锁；扇出仅在读锁内复制代列表，复制证据不持 Runtime 锁）。每个已交付应答要么先于复制进入前驱，要么同时到达新代；Registry 停顿不会传导到 UDP 入口或 TCP 接入。应答只解析一次，各代按各自规则生成 bitmap。

### 内部解析

- `common/netutils/resolver.go` 封装稳定的标准库解析器指针、可原子替换的服务器/路由策略，以及独立的节点引导解析器。配置 `global.dns_resolver` 时覆盖内部服务器，否则用系统 DNS。
- `internal/daemon` 在监听器就绪和重载提交时切换策略；`control/daemon_dial.go` 提供 dae 进程身份和路由 DNS 拨号，复用 `route_dial.go` 的地址选择与 `dns_upstream.go` 的传输生命周期。代理链和订阅加载各自注入 bootstrap direct dialer，候选准备不替换活动全局拨号器。
- `InstallDefaultResolver` 统一完成校验、构造与发布，底层经带 mark 的 socket dialer 复用 outbound 的 `SoMarkControl`。direct 使用调用方注入策略（省略时用 `net.DefaultResolver`），每个实例持有一个 `net.Dialer` 供 TCP、连接型 UDP 和无连接 UDP（由 `net.ListenConfig` 创建）共用。独立引导解析器、原子策略快照与 `net.PacketConn` 适配共同避免循环依赖、保证重载一致并保留标准库报文语义。

## 流量控制与路由编译

路由实现按编译、谓词求值与执行划分职责：

| 文件 | 职责 |
| --- | --- |
| `control/routing_profile_compiler.go`、`routing_flow_compiler.go`、`routing_matcher_builder.go` | 展开片段与策略，共享谓词资源，校验完整程序 |
| `control/routing_state.go` | 编译后规则、动态 client/interface 更新与双端同步（发布后释放 Builder） |
| `control/routing_instruction.go` | 指令标志、动作生成与相对跳距编码 |
| `control/routing_predicate.go` | 用户态谓词求值，按需准备域名位图和 LPM 查询键 |
| `control/routing_matcher_userspace.go`、`control/routing_matcher_kernspace.go` | 用户态匹配器执行与内核程序发布 |
| `control/kern/routing_abi.h` | 内核指令布局、谓词资源与策略 maps |
| `control/kern/routing.h` | 内核策略选择、三态求值与控制动作执行 |
| `control/kern/tproxy.c` | 报文解析、连接归属、路由缓存与转发 |

policy 内的 `rules {}` 与出站规则共用过滤条件解析、别名和数据集展开。入口接口或默认绑定选定 policy 后，按三个阶段执行：

1. **目的地址阶段（`DestinationProgram`）**：内核用完整过滤条件捕获候选并立即交接，避免基于旧地址提交路由。用户态匹配原连接并选定首个 DNAT/Host 目标；原始五元组保留用于身份与回包，内核不直接改写报文地址。
2. **流量控制阶段**：用独立动作字段（不占出站编号）累积 `must`、`bump` 和 HTTP 捕获标志，在控制段末尾统一处理用户态路由要求。共享 IP 引起的 `must` 歧义不提前终止控制段，后续确定性 `must` 和捕获依然生效。
3. **出站选择阶段**：基于改写后的目的地址、地址族与原始来源/接口/进程/策略确定出站、mark 和 `must`。选路不撤销 DNAT 或 Surge Host 映射；新目标命中 block 仍拒绝。

### 程序布局与三态求值

- **共享规则表示**：Go 保存每项 24 字节的 `match_set` 和各策略有序的 span，直接为内核分类器生成 eBPF 比较、分支和调用。用户态求值器保留阶段信息，在目标改写后跳过入口阶段。精确目的地址谓词只在用户态执行。规则表示的 `MAX_MATCH_SET_LEN` 上限、域名位图容量与内核 verifier 的指令预算相互独立。
- **前向跳转与条件块**：非终结指令的 `mark` 字段存逻辑执行顺序下的正向跳距——OR 确定命中跳至子句尾（执行取反与动作），AND 确定失败直接跳至下一条规则。`condition -> use()` 编译为带 `ConditionalJump` 的入口谓词加共享主体（编译期校验块只能嵌套或分离、同阶段、跳至完整规则边界）。共享片段无需重写跳距，接口更新只改匹配值。
- **三态求值**：子句取“未命中 / 歧义 / 确定命中”三态——OR 取较强结果，取反不改歧义，AND 累积歧义标志且失败立即结束规则。歧义入口仅记录块尾位置（嵌套块取最远边界），终结动作在边界内继承歧义、越过即自动清除，无需运行时作用域栈。`must` 同样三态，在控制段末尾统一裁决。
- **BPF 验证边界**：`route()` 初始化单包状态。生成的全局子程序 `route_rules()` 直接写入唯一默认策略的 ID；有多个策略时才按实时接口绑定选择。它用前向跳转和立即数执行规则，不循环读取策略步骤，也不逐条查指令表。终结动作共用 `route_apply()`，只有命中依赖出站健康的路由时才读取守护进程状态快照。DNS 证据、前缀集合及 HTTP 准入仍按运行时状态求值。链接后的分类器必须先通过 verifier 才会发布；复杂规则图仍可能超限。
- **编译器职责**：Go 在 `route_rules()` 中特化静态条件和控制流，内嵌的 C 函数 `route_apply()` 负责最终动作。只在谓词需要相应运行态数据时读取 map。进程替换时，继任进程在加载新一代程序前，将重新生成的指令与重定位摘要和密封的预检输入核对。
- **规则特化**：连续判断同一端口字段的终结规则可以合并为平衡区间树，区间重叠时仍以第一条匹配规则为准。对最多覆盖 32 个端口、只有两种结果的密集子树使用位掩码，稀疏子树保留比较分支。纯域名 OR 按位图字合并掩码，任意字的确定命中都优先于歧义。规则正文相同、仅 fallback 不同的策略共用一份生成代码。
- **内核事件**：域名活动和路由日志使用独立的有界 ring，共用预留失败计数、读取、轮询和关闭机制。域名通知丢失后从内核状态补扫。内核和用户态选路日志同为 `info`；内核日志只报告丢失，不根据当前策略推测当时的决定。
- **用户态一致性与资源共享**：用户态跑相同的三态逻辑与单跳距游标（同步维护物理与逻辑位置，零跳或越界报错），按需查询域名位图或构造 LPM 键并在同次求值内复用。域名位图按去重后的域名条件 ID 编号（含取反共用的正向集合），静态 LPM 可跨程序复用；内核每包取一次域名映射快照（含未命中记忆）。动态 `client()` 占独立槽位，成员变更不影响静态规则。

### 目的地址重写与 HTTP 计划

- **统一路由输入**：`routingInput` 统一由原始来源、接口、进程、MAC、DSCP 与策略构造。`RouteParam.Dest` 留原目标，`destination` 只存选定的有效目标，`effectiveDestination()` 供后续选路与拨号。`routeDestination` 跳过入口阶段生成纯 `routeDecision` 再选拨号器。IP 重写保留逻辑域名与 Host/SNI，不递归 DNAT，也不重触 API 入口直通。Surge 字面 IP `[Host]` 与原生 DNAT 语义一致；域名条目不产生 DNAT 或扩大捕获；`use-local-host-item-for-proxy` 控制已捕获代理连接是否保留 Host 静态 DNS 地址。
- **UDP 目标固定**：UDP 源生命周期固定首次选定的节点、路由、profile 和目的地址匹配器；后续目的地址复用该规则，已匹配目标（含未命中改写的原地址）保持不变，直至生命周期结束后才按新配置重选。
- **HTTP 捕获与客户端准入**：插件用 `HTTPScope{Scope, PreserveRoute}` 声明捕获属性（默认 HTTP 处理后选路，纯检查设 `PreserveRoute: true`）。Surge 按模块将脚本、URL Rewrite 和 Map Local 归为请求路由，内核在目标处理前缀捕获并标 `control_plane_routing`；普通 MITM 保留内核路由。两类 HTTP 捕获段各带一个内部客户端准入谓词的 `ConditionalJump` 入口（首次进入按设备覆盖与客户端规则查一次并复用结果；拒绝则跳过整段并在诊断标记 `client_not_allowed`）。独立 DNAT、`must`/`bump`、DNS 和普通路由不受此准入影响。
- **控制面文件分工**：`route.go`（复用/重算与策略提交）、`routing_input.go`（输入构造）、`route_dial.go`（节点与带 mark 拨号器）、`route_log.go`（路由日志）、`destination_matcher.go`（IP 目标选择）、`udp_destination.go`（目标 socket 与回包还原）、`udp_binding.go`（内核源绑定）、`mitm.go`（插件接入与准入）、`http_target.go`（目标解析、DNS 候选与 DestinationRule）、`http_route_plan.go`（逐请求计划）、`http_dial.go`（上游拨号与统计）、`mitm_download.go`（后台客户端与 daemon 身份）。
- **HTTP 计划与连接池**：最终 HTTP 请求与脚本子请求共用同一计划构建器（HTTP/3 走 UDP 规则，脚本子请求走 TCP 规则，改写后均匹配 `DestinationRule` 并保留原来源与接口策略）。原 authority 用被截获 IP（代理按 `dial_target_override` 发域名），其他 authority 经系统解析成候选 IP 后再过 `DestinationRule`、流控与路由。请求型范围即使只改路径也在 HTTP 处理后首次定路由。每个原始连接最多缓存 32 个独立池（键含 URL/TLS authority、候选地址、出站、节点、mark、回退状态）；`planned_transport.go` 保留被淘汰池的在途响应并在结束后关闭（避免打断 HTTP/3 并发流）。HTTP 请求先收集完整候选计划，后台下载按需迭代、连上即停。各候选地址独立路由（block 不拨号，全 block 拒绝；代理收域名时同节点共用一次拨号）。TCP 重试发生在发 HTTP 数据前；HTTP/3 不因握手失败隐式回退 TCP。未知主机名复用有效 IP 的 DNS 映射（歧义无法消除则拒绝）；显式 IP URL 不借用映射。
- **出站绑定与 Trie 内存**：`groupBinding` 在共享路径锁下保存成功延迟统计、恢复窗口配置与完成状态；共享路径持有故障事实与恢复观察时间。自动选择控制器在节点通知时同步处理存活接替、切换后验证、分层选举、升级检查和探测需求；空闲物理会话可休眠并按需重建，逻辑身份不变。用户态 Trie 构造完毕即释放临时的未压缩 rank/select 数组，只保留紧凑查询索引。

### UDP 状态与 I/O 路径

- **UDP 路由缓存**：按 24 字节 `(源 IP, 源端口)` 建键，72 字节无空洞值直接存取完整 `routing_result`、过期时间、定时器、锁与 fallback 令牌（生命周期结束时令牌覆写为 `1` 作关闭标记）。进程谓词读取发送 socket 自身的归属存储。空闲超时、设备路由版本、reload 规则版本、fallback 令牌撤销与用户态源绑定共同约束生命周期。
- **UDP 流方向状态**：按五元组记首包方向。LAN 入口和本机发出启出站流；无状态的 LAN 出口（如端口转发）启入站流，其回复直连；WAN 入口（NAT/防火墙前）仅为非 dae 本机 socket（如 WireGuard）启入站流。入站流须待回包到达才落表，此前暂存于 16384 项待应答 LRU（记最近报文秒数），防止伪造洪泛耗尽状态表（被淘汰后回包按出站选路）。经 DNAT/端口重定向到达本机服务的流量在 WAN 入口无匹配 socket，由 conntrack 在 WAN 出口识别回包为入站并直连。经 `dae0` 中继的回复属于用户态关联，无状态时启出站流，保证本机进程对 full-cone 中继来源的回复仍按规则选路。双向空闲 300 秒删除（报文仅记秒数，定时器到期复核并按需重定时，回调所有权由处理该流的当前代接管）。
- **用户态空闲定时器**：UDP endpoint 和 Anyfrom 回包 socket 在所属锁内延长空闲截止时间，单一定时器到期复核最新值，早触发则重定时、确认实例身份一致才关闭，无需逐包重设。
- **写路径与非阻塞传输**：UDP 包期限从入队起算。已建立关联仅设/清 socket 写截止时间（不支持则用定时器到期关 socket）。`netproxy.NonBlockingWriter` 走 `TryWriteTo`，不设截止时间、不占写入槽也不建定时器：队列或发送缓冲区满直接丢弃并计入 UDP 容量丢包（不算路径错误、中继失败或上传字节）。smux UDP 流排入会话队列，入队即计上传字节。独占内核 UDP socket 的出站（direct、Shadowsocks、Shadowsocks 2022、流加密 Shadowsocks、SSR、SOCKS5、juicity underlay）经 `RawConn.Control` 以 `MSG_DONTWAIT` 发送，`EAGAIN` 丢弃并计为 `socket_full`，排队与公平交给出口 qdisc（如 cake）。加密层自实现 `TryWriteTo` 且不实现 `Unwrap`（不会越过加密直达 socket；下层阻塞时返回 `errors.ErrUnsupported` 回退阻塞路径）。它们的 `WriteTo` 同样不等发送缓冲区（仅解析域名时等待）。MITM HTTP/3 桥接对端队列满亦丢弃；其余传输（含 yamux）保持阻塞写与期限。仅新目标建 socket、setup、MITM 等非 socket 工作派生带期限 context。代际中断借 worker 写入槽实现：worker 先发布在写 socket 再复查取消，中断方先取消任务池再扫描各槽设立即到期并在后台关闭，使 Runtime 取源锁时不等待阻塞写。
- **回包路径与推送传输**：Anyfrom 回包共用 `netproxy.UDPSocket` 以 `MSG_DONTWAIT` 发送，满则丢包计 `reply_socket_full`，发送失败计 `reply_send_failed` 且不结束关联；仅 DNS 应答和 raw 无法寻址的带 zone 客户端地址在缓冲区满时以查询期限串行等待。`netproxy.PacketPusher`（如 smux UDP）由 session 接收循环直接交付（首次写前注册处理器），不为每个 socket 启读 goroutine：仅当目标已观测、Anyfrom socket 已就绪（缓存或无锁命中）且一次 `MSG_DONTWAIT` 成功时才在接收循环内直发；其余情况（首次观测目标、锁争用或新建 socket、raw 回退、缓冲区满）连同后续回包交给按需启动的有序 goroutine（队列上限 128 且受 UDP 内存预算约束，超出计 UDP 容量丢包；并在已排队回包后完成 socket 关闭）。

### Runtime、ControlPlane 与接口管理

- **`Runtime` 与代际状态**：`Runtime` 持有监听循环（TCP/UDP 原始监听 FD 经 `SyscallConn.Control` 注册并直接服务，无额外 FD 副本）、内核挂载、TCP 集合、UDP endpoint 与跨代连接 maps；`BPFState` 与 `ControlPlane` 仅属单一配置代。候选在独立规则、位图、LPM、策略、出站与 API 观察表中准备，失败可独立关闭。静态规则只上传一次；发布前排空旧 API 写入，仅刷新 selector 和变动的 client LPM 槽位。profile ID 在本代内从 1 分配（`0` 为用户态默认策略）。复制的域名证据按新条件重投影，TCX 按接口用 `link.Update` 原位替换（无全局暂停；多接口切换不是单一原子事务）。
- **`ControlPlane` 构造**：先校验配置，在不绑定业务 BPF 的用户态核心中准备出站、路由、连通性和完整插件静态 Plan，再绑定内核准备结果并构造正式服务。正式 Runtime 在代理长连接前先装最小 socket-owner hooks，完整业务 BPF 留到用户态准备完成后；连通性在绑定前保留逻辑 lease，投影时才发 fallback token。插件拆分 `LoadResources` 与 `BuildInstances`，进程替换预取只执行前者，不创建 VM 或 Worker。失败候选先取消准备再走统一关闭顺序，保留构造与清理错误；内核与用户态关闭阶段保持独立。
- **`InterfaceManager` 与 `HostNetworkMonitor`**：Runtime 的 `InterfaceManager` 持有唯一 link netlink 订阅和接口缓存，控制面与插件借用 scope。接口新增/删除/重命名回调有序；同名接口的 carrier/operstate 变化经可合并通知送往 `HostNetworkMonitor`，不重触绑定回调。监控器独立订阅地址、路由和策略规则事件，通过全量 dump 重建快照（事件只是刷新提示，不证明连通性；订阅中断与恢复亦触发刷新）。共享 link 事件源仅在完整进程退出时关闭。
- **生命周期与直通边界**：交接 ABI、TCP 归属及退出/接管契约见[连接状态与重载生命周期（英文）](../../en/design/connection-lifecycle.md)，代际分发、插件准入与排空见[配置与插件交接（英文）](../../en/design/connection-lifecycle.md#configuration-and-plugin-handover)。除自动接管的 DNS 53 外，未命中显式捕获或用户态路由的 direct 流量始终走 eBPF 直通：正向域名条件缺 DNS 映射时不扩大捕获，内核只筛候选、MITM 主机名判断留在用户态，DNS 尊重 `must` 与 API 直通前缀且不影响无关 UDP 源会话。

测试方法、基准命令和指标口径见[测试与性能测量](../development/testing-and-performance.md)。
