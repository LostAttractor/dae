# 进程热替换

进程替换是**带故障防护的原地进程重启**，不是全局原子或无损交接：进入 Block 之前失败会完好保留旧服务；进入 Block 之后旧连接已关闭、不可回滚，失败后保持 fail-closed 直到成功恢复。多 hook 的安装与撤旧是有防护的中间态，不构成单一原子事务。

## 触发与终端交互

- `reload` 是统一入口。通过本地 Unix socket 发起的 CLI 请求携带自身 PID；daemon 校验 `SO_PEERCRED`，打开 `/proc/<peer>/exe` 做完整文件内容比对——内容相同热重载配置，不同则触发进程替换，`reload --replace` 强制替换，`dae reload --binary ./new-dae` 直接指定新二进制（CLI 按自身工作目录打开并经 FD 传给 daemon，不传路径、不看版本标签；替换期间勿原地覆写该文件）。未带可执行 PID 的 API 请求只重载配置；TCP API 禁止进程替换。用法见[重载与暂停（英文）](../../en/user-guide/reload-and-suspend.md#process-replacement)。
- 交互终端下 `reload` 和 `suspend` 复用单条状态行（提权前先清行），进程替换期间新版本的预检与启动日志通过本次调用的匿名管道在状态行上方滚动（API 暂不可用也能看到；服务端不支持流时回退轮询）。本地 `reload` 的 stdout 只留最终结果；stderr 重定向或 `TERM=dumb` 时逐行输出纯文本。
- 管道日志不入操作历史、不对 TCP API 开放；慢速或断开读端不拖慢启动，CLI 断连也不取消已提交操作，最终结果以操作状态为准。

## 进程与资源所有权

- **单进程同 PID exec**：`dae run` 无常驻 supervisor 或主/从进程拆分。替换先关闭旧业务，再以同 PID exec 已打开的目标 ELF（PID 与 `/proc/<pid>/stat` starttime 不变，旧 Go heap、goroutine 和用户态连接全部消失）。因 exec 不跑旧映像 `defer`，Runtime 关闭、持久化 flush、API 排空与插件子进程回收都在 exec 前显式完成。
- **实例锁（`/var/run/dae.lock`）**：读取配置前加排他锁，启动与 exec 期间同样拒绝同目录第二实例（遗留未上锁文件无害，勿删运行中实例的锁文件）。锁 FD 跨 exec 继承，最后持有者退出时由内核释放。CLI 与短命预检进程不算业务实例。
- **预检与后代回收**：短生命周期预检进程只跑目标 ELF 的配置解析、`plugin.Preflight`、内核能力检查与不绑业务 BPF 的用户态控制面（读取并校验输入与插件静态 Plan，不建完整 Runtime、活插件实例、`Warm` 或 Worker）。预检借用锁 FD（不解锁）并用 `replacement_pid_map` 临时豁免（正常路径先撤销再 `Wait`，撤销失败禁止回收；异常退出由内核退出 hook 清除防 PID 复用）。daemon 自身设 Linux subreaper，在插件关闭与 `exec.Cmd.Wait` 后检查残留后代——有存活后代则有界终止、回收并判替换失败。
- **跨 exec 继承的固定对象**：`dae0`、`dae0peer`、`daens`、实例锁及未变动的 API/observability 监听器经 FD 保留身份。新运行时在提交与就绪确认均成功前只借用、无删除权；保留监听 FD 不等于 HTTP 零中断（旧 Go server 关闭到新 server 启动间可能超时或断连）。
- **Maps、Pins 与 Guard Bundle**：普通 restart 复用兼容 canonical pins，同进程 reload 共享 Runtime maps；仅进程替换或遗留 guard 恢复创建私有业务 maps（不要求两代私有布局兼容），提交成功后显式发布自身 canonical pins。阻断防护把入口 link、两张 UDP timer maps（`udp_conn_state_map`、`udp_routing_cache_map`，内核 UDP timer 需 map FD/pin 续命，TCP 无 timer）、该代 socket 身份 writer links、exit hook 与 `daemon_identity_map` 成组 pin 在 `/sys/fs/bpf/dae/guards/<link-id>/`。撤旧 guard 须同时释放 canonical 与 guard 两处引用；旧身份 writer 不能经同名 pin 的 `Update` 被覆盖。失败启动关闭时按仍挂载入口与 guard 的实际引用回收无用 `runtime_*` timer pins（检查出错则保守保留）。导出共享网络 links 时先短暂冻结 Runtime links 再复制 FD，提交或释放快照时解冻。
- **两份 sealed memfd**：
  - **交接描述（`handoff.Protocol`）**：≤64 KiB，在 API 排空和 Block 前写入并封印（含原 PID、进程名、事务期限、交割起点、operation、FD 角色、link 身份与固定拓扑；失败不影响旧服务）。恢复时严查大小、封印、版本、同 PID、期限、FD 唯一性/类型、实例锁、namespace 与 link 身份，非法直接拒绝、不降级冷启动（环境变量只标 FD 号，不授权）。exec 前 `CLOSE_RANGE_CLOEXEC` 封全部非标 FD，仅白名单清 CLOEXEC，新映像接手即恢复 CLOEXEC。新映像在路由与资源初始化前恢复主线程 `/proc/self/comm`，保证内部 DNS、下载与 worker 的 `pname()` 一致。
  - **原始操作输入**：独立 memfd，由父进程建空可封印文件经 `ExtraFiles` 交目标 ELF 写入并封印、父进程复核后纳入白名单。单项或完整资源组上限 **128 MiB**，整包上限 **512 MiB**。正式启动严格回放，缺项、不符、损坏或超限直接失败，不退回 live 文件或网络。
- **接口拓扑硬约束**：LAN/WAN 捕获接口列表及解析后的实际 ifindex/角色集合（含 `auto` 与通配符）在阻断前、安装与提交时必须完全一致；固定拓扑或启动条件变化需显式重启。

## 入口状态

`exited_map` 的四个状态统一定义于 `routing_abi.h` 并生成 Go 常量：

| 状态 | 行为 |
| --- | --- |
| `ONLINE = 0` | 正常分类与捕获 |
| `OFFLINE = 1` | 异常退出，按 `unexpected_exit_behavior` 的 `bypass`/`block` 处理 |
| `STARTING = 2` | 普通启动接管期间，保留未就绪时的保护 |
| `STOPPING = 3` | 主动阻断，仅放行可证明的明确直连、合法非捕获控制协议及受限进程豁免 |

退出 tracepoint 注销已退出的 daemon 身份，但不覆盖 `STOPPING`。普通停止设 `OFFLINE` 后卸入口；进程替换设 `STOPPING` 直至新运行时就绪。Block 拒绝 proxy、DNS/MITM 捕获、fallback、无法确认报文和非首分片，只放行可证明的 `explicit_direct`、ARP/ICMP 等非捕获控制协议，以及正式 daemon 与临时预检 PID 的受限豁免。普通异常退出与 panic 仍遵循 `unexpected_exit_behavior`，不全局改 fail-closed。

明确直连证据存在 `routing_result`（40 字节）偏移 31 的单字节和 `tcp_flow_state`（32 字节）偏移 20 的 u32 `explicit_direct`（偏移 24 单独记流量观察来源）。`explicit_direct == 0` 不能在 `STOPPING` 中证明直连；fallback `0` 仅表示不受代次撤销、不等同于明确直连，`1` 恒无效，其余为唯一递增令牌（无 `PERMANENT` 特殊值，持久序号不复用）。

## 交接状态

1. **用户态预取与静态准备**：旧 daemon 以自身环境、工作目录和有效参数拉起目标 ELF。校验私有 socket、父身份、继承锁与原期限后，目标执行非交互解析、插件 Preflight、kernel checks 与无业务 BPF 的用户态控制面，拉取配置、include/glob、订阅、模块/依赖、geodata 及插件静态 Plan 并封印原始输入（不读 settings/Registry，不建活插件/执行 `Warm`/启 Worker，不发布客户端集合）。此阶段旧数据面与 API 正常服务，新配置操作返 `409`。成功后父进程先撤 PID 豁免再 `Wait`，随后导出并冻结 kernel links。
2. **交割准备与 API 排空**：保存监听器与网络对象 FD，记交割起点并编码封印交接描述；成功后才暂停本地与管理 API 业务请求，在原期限内等在途请求结束（旧 server 收到的管理读写返 `503`；本地 operation 路由仅在 server 存活期可查）。排空取消可立即恢复原 handler。写 `STOPPING` 前再查取消；失败则清本轮新增 guard、解冻并按当前接口修补 hook。
3. **阻断与关闭（不可逆边界）**：将捕获入口 link、UDP timer maps 及身份 hooks/maps 成组 pin 至 `/sys/fs/bpf/dae/guards/<link-id>/`，写 `STOPPING` 并交出固定对象删除权。随后在 Startup 持有的 **15 秒**停机宽限内调 `Runtime.Close()`：关 UDP、监听器与 backlog，对旧 TCP 做 abortive close，等待连接、任务、插件关闭并完成 flush（保留旧回程供发 RST 至旧业务结束；关闭错误不可忽略）。
4. **同 PID exec 与重建**：收尾子进程回收，停信号接收器并查已排队真停止信号，复核原期限后 exec 目标 ELF。新映像校验并借用继承资源，首次读最终 settings，严格回放冻结输入并建用户态对象；完成后再加载完整私有业务 BPF、构正式插件实例、跑 `Warm`、在 `PrepareKernel` 首度恢复 DomainRegistry 并完成私有投影，最后建透明监听器。原 **3 分钟**事务期限不因 exec 重置。重绑前先释放停用的 wildcard 管理监听器；管理端口与 loopback 观测端口可互换但不跨监听地址复用旧 FD。
5. **本地提交的安装阶段**：`CommitReplacement` 先准备当前 settings 的 client ipset/nft 导出，以 checked update 更新 socket lookup、peer 侧 DNS 回复出口及两侧入口 links，再通过 `AfterLink` 把新 host TCX links 挂到旧 guard 之后并 pin（撤旧 guard 前须关闭旧 host link 额外 FD，否则 unpin 仍保活旧入口）。新入口保持 `STOPPING`，`SK_LOOKUP` 在进 `ONLINE` 前拒绝交付（含越过旧入口的迟到包）。
6. **数据面生效与就绪通知**：同次 `CommitReplacement` 发布已准备的 client ipset/nft 导出，经 `Host.Start` 启插件后台 worker 并启用 Registry 持久化；复核取消、期限与完整入口覆盖后，先落 `/sys/fs/bpf/dae/replacement_pending`，再发布自身 canonical pins（无捕获接口亦写恢复标记），随后逐步撤旧 guard 与旧身份 hooks，使新运行时进入 `ONLINE`。开放 API/observability 后，`ConfirmReady` 在接口仍冻结时校验全部 hook 与 guard 身份，在原期限内发 READY；成功后才移除恢复标记、清理冗余临时 bundles、解冻接口并取得 canonical pins、固定 netns 对象与 Unix API 的正常删除权，完成原 operation。若晚期 READY 失败或取消，新运行时重入 `STOPPING` 并终止，保留恢复标记和防护（不回退旧进程，也不忽略 READY 失败）。API handler 每次启动只发布一次，在继承监听器激活前备齐。

### 身份衔接与检查优化

- 经有效 sealed exec state 恢复时，`Run` 跳过已通过的 `CheckKernelFeatures`（仍跑插件 Configure/Preflight 与业务 BPF 加载验证；冷启动及失败后重启照常全检）。
- 旧 guard 读取旧 `socket_owner_map`（同 PID 不自动继承），因此临时跨 exec 保活旧 WAN socket-owner hooks 并向旧 guard 重新登记新 daemon 的 `daemon_identity_map`，使恢复期 daemon socket 可通过旧入口而不豁免其他进程；撤旧 guard 后再关旧 writer/exit hooks。`KernelProcessID` 用无 map 短命 BPF probe 取与内核同口径的 TGID，避免 PID namespace 中 `os.Getpid()` 错配。
- 准备路由时以旧 daemon 逻辑 PID/pname 评估自身资源请求，临时豁免则登预检真实 TGID；选择器仅借用内存 hints。正式 Runtime 先建 namespace 与接口视图、编译用户态路由，并在建立代理长连接前装最小 socket-owner hooks，完整业务 BPF 留到用户态就绪后；连通性在绑定前保逻辑 lease，投影时才发 fallback token。

### 失败边界与运行时取舍

| 阶段 | 失败后果 |
| --- | --- |
| Block 前（配置/端口重叠校验、下载、预取、API 排空取消） | 清理预检进程，保留旧服务与共享导出，重开原 API handler |
| Block 后（坏 settings、外部占端口、插件构造/`Warm`、BPF 加载、回放失败、发布/READY 失败） | 不可恢复旧业务，保留 pinned guard 与已发布集合，维持 fail-closed 直至成功恢复（绝不靠重新下载绕过回放失败） |

- **部分发布与清理告警**：客户端集合部分发布或激活失败时保留已应用部分、清临时备份，不回滚共享导出。接管成功后的备份、冗余 guard bundle 与无引用旧 UDP timer pins 清理失败只记警告；状态/拓扑校验失败或提交前撤旧 guard 失败仍为 fatal。普通配置 reload 保留原事务回滚语义。
- **防护覆盖约束**：guard 仅 pin 实际捕获流量的 LAN ingress 与 WAN egress（同 hook 回程程序不算替代入口）。恢复须覆盖全部旧受管 hook 才可撤旧（撤旧前失败回撤本轮新增 pin；开始撤旧后新防护必须保留；新接口集合覆盖不全则拒绝解除，绝不静默降级）。冷启动恢复期已登记 daemon 可借受限豁免取资源。
- **流量与连接语义**：阻断期捕获流量直接丢弃；新旧 guard 用私有 maps，重叠期新 guard 可能因缺本代证据阻断旧直连，不承诺零中断。替换成功进 `ONLINE` 后回到普通 restart 的 TCP 语义（无 handoff、proxy socket 或已保存属性的非 SYN 归 native，无永久 unknown-ACK 拒绝；非首分片仅在 `STOPPING` 统一阻断，RST 不保证端到端送达）。`tcp_proxy_socket_map` 满或失败回退 netns lookup；32 字节 `tcp_flow_map` LRU 淘汰仅丢属性。旧进程的用户态连接、内存缓存与私有 map 状态不迁移，指标归零重计；持久化配置、选择器与客户端成员恢复。

## 冻结输入的边界

- 冻结包分别保存：配置原始 bytes 与 include/glob 选择集合（含空匹配）、资产路径与 geodata 内容、按完整加载组记录的资源 cache（已接受响应、依赖、最终位置、有效 cache fallback、普通失败及跳过订阅决定）。回放重做解释，但不重新下载或扫描文件，也不重新纳入预取跳过的订阅。`ErrInputRecording` 与 `ErrInputReplay` 为 fatal，不得被 fallback、兼容解码或可选 skip 吞掉。
- `Configure → LoadResources → Plan` 无需活插件实例；启用插件缺失 `Resources.Plan` 直接报错，不构造实例兜底。原始输入录制/回放仅限本次初始化上下文，不传播给发布后服务、worker 或后续 reload。普通配置 reload 仍按输入相等复用实例；settings、Registry、Surge store 等可变业务状态不进输入包。

## 持久化恢复

- **DomainRegistry**：预检不读 settings，也不执行 `Restore`、启用持久化、修补 `.tmp` 或删旧文件。首次 `Restore` 发生在旧 Runtime 关闭并完成 flush、同 PID exec 后的 `PrepareKernel` 中（此时新捕获入口未装，严守单写者约束）：在 control-plane lifecycle 锁内校验 baseline、重放 journal、回收过期记录并建私有内核投影；提交时装新附件并发布集合，随后启插件后台 worker、启用持久化并撤 guard。投影不全不开放流量；未 `Restore` 或启用持久化前失败不写回共享文件；已启用持久化但撤 guard 失败时按单写者正常落盘。健康文件续用原 epoch 与追加位置；坏文件遵循正常重建语义。普通同进程 reload 继续接管内存证据与文件。
- **Settings**：旧 API 排空关闭并完成 exec 后，新启动只调一次 `settings.Open`，据此准备出站、私有路由与导出（不二次读取）。API 屏障只冻 daemon 写者，不锁外部编辑器；恢复服务后 watcher 照常处理外部变更。
- **Surge persistent store**：延迟至首次真实 read/write 才读内容——构造、`Warm`、未触 store 的脚本和 `Close` 不读内容、不建目录/JSON/`.lock`（路径与 symlink 规范化仍可能读文件系统元数据）。普通刷新、跨进程写锁与原子保存不变（首次 write 先加载快照再改单键）；坏 JSON/FIFO 错延至真实读写暴露且不覆写坏文件。此机制仅属 Surge，非所有插件统一的延迟恢复协议。

## UDP 方向与接收权

- **系统 conntrack（CT）作方向证据**：UDP 保留 `udp_conn_state_map`、`udp_inbound_pending_map`、binding、routing cache 与 timer 生命周期；系统 CT 仅为新私有代提供跨代恢复入站回复的宿主方向证据（`CT_ORIGINAL` 建入站 pending，`CT_REPLY` 恢复入站回复）。LAN ingress 查默认 CT zone 正向 tuple，本机 WAN egress 优先读报文附着 CT。缺失、过期或 NOTRACK 都不是直连证据；不能凭“无私有记录”“有本机 socket”或先收回复判入站；某 socket 回过入站也不豁免它发往其他远端的流。`DAE_REPLY_MARK` 只标 dae 合成回包，不证发起方向；WAN 合成回包重注入前必须匹配宿主 `CT_REPLY`（不符即丢，防反向建 CT 误导后续出站）；LAN 合成回包直走 LAN egress，不要求建宿主 CT。
- **CT 预检与边界**：缺少必要 CT 能力时，冷启动与替换预检直接失败、不回退猜测。预检在宿主 namespace 内做有界 IPv4/IPv6 回环 UDP 往返，再用未挂载 BPF probe 查正反 tuple，同步验证 lookup/release、options ABI、verifier 与 `ORIGINAL`/`REPLY`（不挂 loopback TC、不改防火墙或 CT 参数，错误标明地址族与阶段）。预检只证明当时默认 zone 对受控新流可用，不覆盖接口专用 NOTRACK、自定义 zone 或后续改规则；正常 lookup miss 仍按路由准入，不退出服务。
- **交接与准入**：`SK_LOOKUP` 仅查运行态并从本运行时 `listen_socket_map` 选监听器，不读路由缓存。`routing_tuples_map` 交接 TCP 与非 DNS UDP 首包路由；DNS 靠逐包 cookie 查 `dns_handoff_map`；源绑定与用户态 endpoint 管多目标生命周期。用户态复用已有源关联，新关联必须具备本运行时有效首包路由（DNS 逐目标读），信息不足即丢弃、不退回直连。替换关闭旧关联，提交后迟到包不读旧进程 maps。

## 管理器与命令结果

- **服务管理器集成**：预检与 exec 沿用 daemon 自身 cgroup、工作目录、有效参数与环境（交互修复过的配置用修复后路径），不采纳 CLI 环境。不依赖 systemd、不转交 `MainPID`，支持前台与 `Type=simple`。正式 systemd 单元用 `Type=notify`（默认 `NotifyAccess=main`），单进程发 `READY`/`RELOADING`/`STOPPING`（内部替换不发 `STOPPING`，`READY` 等真实业务就绪）；NixOS 用 `reloadIfChanged = true` 并将 `ExecReload` 指当前包 `dae reload`。Block 前 `RELOADING` 或可恢复操作 `READY` 发送失败使操作报错并保留旧 daemon；启动参数、环境或 credential 变更须显式重启。
- **信号与停机宽限**：daemon 直接处理 `SIGINT`/`SIGTERM`。Startup 从配置 I/O 前统一持有取消上下文、恢复期限与单次 **15 秒**停机 watchdog，`Run` 复用之（不可取消的阻塞 I/O 也受其约束，重复停机不延长）。恢复超时先启宽限再取消准备；准备完成停恢复计时器并等已启取消回调结束。exec 前信号屏障区分“停止接收”与已排队真停止信号；新映像沿用剩余事务期限，不重置 3 分钟。旧 Go watchdog 不跨 exec 存活，新 ELF 加载或初始化永久挂死需外部服务管理器介入。
- **操作记录**：全程保持 `kind=reload` 与同一随机 ID。CLI 仅重试交接期读取失败、绝不重提交；新映像以不变 PID 与新版本完结记录（旧运行时不提前报成功）。交接失败后的冷启动不恢复原 operation；替换期间拒绝新配置操作，避免旧队列请求遗失。
