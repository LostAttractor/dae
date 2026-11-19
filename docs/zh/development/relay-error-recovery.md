# Relay 生命周期与恢复

## 所有权与错误传播

- **Session 与 Lease**：outbound 的 Session 负责共享连接；owner 通过 `Lease.Abort(cause)` 禁止新分配并终止所有依赖它的 relay，通过 `StateEvent` 通知 dae 更新状态并调度恢复。
- **Runtime 退役**：`Runtime` 拥有整条协议链。`Dialer()` 负责数据面操作，`Session()` 返回可选控制器；`Retire()` 停止新操作并等待已保留连接释放资源。
- **路径复用（`DialerSet` / `pathRuntime`）**：在同一控制平面内，`DialerSet` 按完整路径的传输、入口和探测配置复用 `pathRuntime`。`pathRuntime` 拥有唯一的连通性 worker、Session 状态和恢复调度；`Dialer` 是组内成员，持有独立的统计身份、延迟计算与组回调。
- **成员生命周期**：监测需求取成员并集，手动探测按运行时合并，通知在运行时锁外发出。组关闭只释放自身成员，直到最后一个成员释放才停止 worker，其余调用者和存量连接继续按租约排空。新增组在激活前不收共享回调、不发布统计，激活时直接继承已观测状态。
- **错误归因**：`Failure` 记录协议、范围、来源与操作，用于日志、统计和确认探测。错误标签本身不能直接关闭整个节点，只有 owner 的 `Abort` 才触发关联连接终止。仅过滤有来源证据的本地主动清理错误；目标失败、单流 reset 和操作超时不自动判死共享连接，QUIC 连接终止等事实由协议 owner 处理。

### 半关闭、排空与 Abort

- **半关闭与读到 EOF**：客户端可以不发数据直接发 FIN 并继续收响应。普通 TCP 读到 EOF 即切换半关空闲期限，不等协议写出 FIN。普通 TCP 与 HTTP/1 Upgrade 优先用 `CloseWrite` 保留反向传输；上游不支持半关时，反向复制最多等待 10 秒。DNS/TCP 共享上游正常结束时不再接收新请求，但会保留待写回客户端的完整响应。
- **正常关闭排空（`CloseLinger` = 5 秒）**：
  - `Close` 会尽量写出已由 `Write` 接受的字节和 `CloseWrite` 的 FIN；数据仍在进程内队列时，连接最多等待 `netproxy.CloseLinger`（5 秒），或移交给持有队列的资源。
  - `Runtime` 退役后，最后一个连接关闭即关闭整条链，因此 `Layer.Resources` 只在所有租约释放后关闭。承载多路流的资源先将排队帧交给载体（同样以 `CloseLinger` 为上限）；载体已失败或 owner 已 `Abort` 时立即关闭。
  - 若载体在 `Close` 时会发 reset（例如前一跳流，或仍有未读数据的 TCP 连接），对端未读帧仍可能丢失：因此 `sing-mux` 会话会先半关载体并等待对端 EOF（共用同一上限），而 `anytls` 会话和 HTTP/2 CONNECT 连接池仍直接关闭载体。多层均需等待时，上限按层依次计算。
  - HTTP/2 CONNECT 上游仅在已半关且响应结束时等待 `END_STREAM` 写出（最多 `CloseLinger`），未完成交换（含 `Abort`）立即 reset。
- **QUIC 正常关闭排空**：TUIC、Juicity、Hysteria2 在正常关闭前最多等待 `CloseLinger`，让对端归还双向流额度。额度恢复只是排空线索而非应用层确认（对端握手后也可主动提高上限）；TUIC 接受 0-RTT 时单独计入握手新增的并发额度，避免误当早期流归还。`quinn` 按并发上限的 1/8 批量归还，零头可能等满期限；累计流上限达 `2^60` 后不再归还，缺额时等待期限或连接结束。
- **Abort 语义**：`Abort` 对客户端立即生效——用户态 TCP 直接发 RST，UDP 释放 endpoint，随后同步关闭上游（Meek 上游仍会先 POST 已接受字节，最多 `CloseLinger`，期间占用该 relay 及上游资源）。`Invalidate` 仅停止新分配，不得掩盖随后到来的设备或组策略 `Abort`。

### 确认探测触发

健康节点遇到异常上游错误（含超时、单流错误）可请求确认探测，已有 `confirming` 状态会合并并发报告；明确的调用方取消、目标拒绝和容量限制不触发确认。路径健康、能力发现和存活状态模型见[出站连通性与故障转移](../design/outbound-connectivity.md)。

## HY2 FastOpen

### 应答期限

- 首次 `Read` 解析代理应答时，设置最长 **8 秒**的内部 read deadline。有效 deadline 始终取内部期限与调用方期限中的较早者，调用方延长或清除 deadline 不能突破内部预算；应答成功后恢复最新的调用方 read deadline。
- 若更短的调用方 deadline 中断了应答解析，则直接关闭当前连接，不恢复半截协议头；该错误归为调用方来源，不触发路径确认。内部 8 秒耗尽属于协议侧错误，会触发路径确认。
- 8 秒从实际读取应答起算。正常 TCP relay 在 setup 阶段将嗅探数据作为首次写入发出（受拨号预算约束），再启动上游读取；客户端未发数据时，首次 `Read` 先单独发请求。从不调用 `Read` 的独立消费者依赖 `Close` 或 QUIC 保活机制结束连接。

### 单流终止与共享会话

- FastOpen 终结失败会保存原始错误、`Abort` 当前 stream 的 Lease 并取消其 I/O；relay 随即关闭连接并向 TCP 客户端发送 RST。后续读写返回同一错误，`Close` 幂等释放资源。目标拒绝同样终止当前连接，但不触发路径确认；应答成功后的正常 EOF 继续走半关闭。
- 不可恢复的 HY2 单流错误先执行带来源与资源信息的 stream `Abort`，再进入通用错误包装。单流失败不会关闭共享 QUIC 或兄弟 stream，也不重放数据；共享 QUIC 失效由资源 owner 负责 `Abort`、清理和重连。
- 健康检查不会主动销毁仍显示 connected 的共享 Session。无排队时，FastOpen 内部应答等待最多 8 秒，随后两次确认探测各受 8 秒预算约束；排队和共享会话恢复各有独立生命周期，不承诺固定总恢复时长。

## UDP 与连接策略

### UDP 会话与 HTTP/3

- **首包固定路由**：UDP 按 `sip/sport` 固定首包路由与节点，目的地址或节点可用性变化不会重选已有 endpoint。双向空闲 60 秒、不可恢复错误或主动关闭会结束生命周期；后续报文可用同一源端口重建会话，不重放失败数据。DNS 劫持按请求独立处理，已有普通 UDP 会话发往 53 端口时沿用原决策。
- **状态与保留**：内核保存直连和初始化决策，用户态 endpoint 持有源端口绑定。不同原始目的地址的 IP 重写使用独立 socket，共享节点、空闲计时和终止信号。MITM 与重写会话通过 `Retain` 保留所选 dialer，reload 后可继续沿用。
- **HTTP/3**：仅接管首目标经完整 ClientHello 确认的 `h3`。纯检查沿用原路由；请求改写按最终 HTTP 目标选上游，连接池按节点、mark、目标和策略代次隔离。请求路由模式不接受同源 UDP 向其他目的地址迁移。实际上游的资源、组策略或设备路由 `Abort` 会关闭客户端，单次 HTTP 请求错误不扩大为节点故障。重载排空期间仅向已有 HTTP/3 目标交付报文，不建新会话。

### 降级与策略变更

组无可用节点时按 `no_connectivity_behavior` 降级（状态模型见[无可用节点降级](../design/outbound-connectivity.md#无可用节点降级)）：`block` 直接丢弃且不建会话，`direct` 固定直连并归入原组的 fallback 代次。以下策略均默认 `keep`，可设为 `close`：

| 配置项 | 设为 `close` 时的关闭范围 |
| --- | --- |
| group `reselect_behavior` | 组内节点从 A 切到 B 时，关闭该组对应网络类型的旧连接（含 fallback）；手动 selector 同样生效，`random` 不支持 `close` |
| global `route_change_behavior` | 设备加入/退出被路由引用的 client set 时，关闭该 MAC 的全部旧转发连接；fallback 恢复时，仅关闭原组对应网络类型的 fallback 连接（含内核直连 fallback 流） |

- **组删除与策略切换**：任一策略为 `close` 时，删除组也会结束其 fallback 连接。reload 将策略改为 `keep` 后，原有 fallback 连接不再随恢复或改选关闭，但删除组时仍会结束。
- **设备代次机制**：覆盖 TCP/UDP、IPv4/IPv6、直连、代理与 MITM（API 自身除外）。通过 MAC 代次识别旧连接，无需逐条重算路由。API 与运行时设置文件仅在提交成功后推进代次；重复操作、未引用集合和失败回滚不触发关闭。内核设备代次表整体替换发布；在尚无设备拥有代次前（例如 `route_change_behavior: keep`）不发布该表，热路径零查询开销。
- **清理动作**：用户态 TCP 立即 RST；内核直连 TCP 下次发包时交透明监听入口拒绝，失效首片直接丢弃。设备代次变化后，UDP 等待旧 endpoint 释放绑定再建新生命周期，过期代次的初始化报文丢弃；fallback 令牌撤销后，内核直连 UDP 路由缓存失效，下一报文重新路由。正常 reload 交接设备和同名组的归属；UDP 初始化可在旧代宽限期内完成，期满未完成则结束。

## Reload 与停止

- **所有权边界**：`Runtime` 持有监听循环、跨代 TCP socket 集合、UDP endpoint、共享连接 maps 和内核挂载；各平面 tracker 只管接入与 setup，`BPFState` 持有该代程序和私有规则 maps。
- **普通 reload**：保留已建立的普通 TCP。未变更的接口复用 TCX、内部 Netkit/veth 和 `SK_LOOKUP` 挂载；候选备好私有规则环境后原位更新 TCX，逐接口切换期间两代均可接入，不暂停新决策。16 字节 TCP 长期状态独立于配置代，未捕获的 direct 继续内核直通；有界交接保存完整结果、30 秒有效期和 SYN 序号，常驻接入循环将旧代握手交回原配置处理（仅过期或 LRU 淘汰才拒绝）。旧代 UDP 缓存不会被误解为新代出站编号。宽限期后 MITM 请求先排空再关连接，DNS TCP 随旧 DNS relay 关闭；后续 reload 会等上一代退役，限制并存资源。
- **强制中断与停止**：`reload --abort` 和正常停止覆盖所有存活代际——先对客户端 socket 发 RST 并关闭，等全部关闭完成后再释放内核回包路径，不等待上游排空。终止信号受进程级停机超时兜底。
- **MITM 上游清理**：同步检查资源和组策略的 `Abort` 原因后再结束客户端依赖 lease，避免 HTTP transport 的快速关闭把共享会话故障掩盖成普通清理。

## 恢复调度

- **调度结构**：路由只选就绪节点，失败 relay 直接结束，后台恢复只服务后续请求。`connectivity_check.go` 的单调度循环依次执行健康检查、容量补充和后台能力探测；路径存活后，选举和升级的单次测试按网络模式并发，发布执行状态与 `retry_at`（探测与状态处理分别在 `connectivity_probe.go` 和 `connectivity_state.go`）。
- **共享故障与 0-RTT 处理**：共享资源故障按实际依赖子树终止，容量补充保留健康兄弟连接。启用 0-RTT 的 TUIC 节点凭票据在握手完成前就绪；早期数据被拒导致流表重置产生的临时零额度不触发扩容，TCP 拨号等握手完成后继续，真实额度耗尽仍按容量处理；服务端不可达时握手在 8 秒空闲期限内失败，按共享资源故障处理并丢弃票据，后续改为完整握手（在此之前已按票据提前就绪的环成员，包括扩容成员，握手失败时同样处理）。
- **混合链与认证错误**：混合链由第一个未就绪依赖决定恢复执行者；底层库自行恢复时 dae 不重复重连。认证或证书错误会阻断快速重试，等待环境变化或显式重查。
- **日志分工**：状态处理层统一记录——`info` 记选中节点与恢复，`warn` 记可用转不可用或配置问题阻断重试，`error` 记路由状态发布失败，`debug` 记单次探测失败、重试与扩容，`trace` 记成功的周期探测与拥塞采样。正常关闭不告警，不输出分享链接或认证数据。

## 验证

```sh
make
go test ./...
go test -race ./component/outbound/... ./control ./cmd
go test -race github.com/daeuniverse/dae/pkg/outbound/...
```

用户态测试不能替代需要 root 的 eBPF 测试。各客户端协议约束见[客户端协议](client-protocols.md)。
