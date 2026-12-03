# dae 的工作原理

[**简体中文**](./how-it-works.md) | [**English**](../en/how-it-works.md)

dae 通过 TCX 在 Linux traffic control 的 ingress 和 egress 挂载点加载 [eBPF](https://en.wikipedia.org/wiki/EBPF) 程序，在数据包进入 TCP/IP 网络栈之前完成分流，且无需创建 `clsact` qdisc。traffic control 在 Linux 网络栈中的位置见下图（收包路径，发包路径相反），其中 `netfilter` 对应 iptables/nftables。

![Linux 网络栈路径](../netstack-path.webp)

## 分流原理

### 分流依据

dae 支持按域名、源/目的 IP、源/目的端口、TCP/UDP、IPv4/IPv6、进程名、MAC 地址等维度分流：

- **数据包头（MACv2 帧）**：源/目的 IP、源/目的端口、TCP/UDP、IPv4/IPv6 和 MAC 地址直接由 eBPF 解析报文得到。
- **进程名**：在 cgroup v2 挂载点监听本地进程的 `socket`、`connect`、`sendmsg` 系统调用，从进程控制块读取命令行。这比 Clash 等用户态程序扫描整个 `procfs` 快得多（后者耗时可达十毫秒级）。进程信息记录在 socket 上并随其释放；内核创建的 MPTCP 子流归属其所属连接的进程。启用 WAN 拦截时，同一组 cgroup v2 程序还负责识别 dae 自身的 socket，因此在建立出站连接前必须成功挂载。
- **域名**：通过拦截 DNS 请求，建立域名与解析 IP 的映射。该方案避免了 Fake IP 无法按 IP 分流和污染缓存的问题，在首次选路前即可提供域名。出于观测目的，获准上报的内核直连 TCP/443 连接可在选路完成后补报可见的 TLS 服务器名称。按 DNS 域名选路有以下两个限制。
  1. 多站共用同一 IP（如国内与国外站点短时间内同 IP 访问）或浏览器 DNS 缓存可能导致误判。
  2. 客户端的 DNS 请求必须经过 dae（将 dae 作为网关或将 DNS 流量路由经过 dae），否则域名分流不会生效。

### 用户态嗅探与重路由

已进入用户态的流量可以进行域名嗅探和重新路由，且不会扩大内核捕获范围：

| 配置项 | 默认值 | 行为说明 |
| --- | --- | --- |
| `dial_target_override` | `true` | 代理连接使用通过验证的嗅探域名作为拨号目标，交由代理服务端重新解析。直连始终拨号客户端选定的目标 IP。 |
| `sniff_verify_mode` | `loose` | 控制嗅探域名与 DNS 记录的校验方式。 |
| `reroute_mode` | `while_possible` | `while_needed`：用已验证的嗅探域名重新匹配已进入用户态的流量；`while_possible`：额外让无可用节点的组的流量进入用户态（不在内核降级），以便重路由到可用出口；`none`：保留有效的内核路由决定。 |

只有通过验证的域名才能覆盖有效的内核路由决定。若没有可信域名，内核交给用户态决定的流量沿用目标 IP 的 DNS 映射（与内核依据一致），歧义无法消除时直接拒绝。

### 接口挂载顺序

接口上的 BPF 程序根据分流结果，将流量重定向到私有 Netkit/veth 代理路径或直接放行。同一接口同时绑定 WAN 和 LAN 时，TCX 执行顺序为：ingress 先 **WAN 后 LAN**，egress 先 **LAN 后 WAN**。此前已挂载的 TCX 程序优先级更高，必须返回 `TCX_NEXT` 才会继续执行 dae 的程序。

## 代理原理

状态归属与重载时序见[连接状态与重载生命周期（英文）](../en/design/connection-lifecycle.md)。

### 内核到用户态投递

匹配代理规则的报文会被重定向到私有 L2 设备对：dae 优先使用 **Netkit** 原生 hook；内核不支持 Netkit 时回落到 **veth** 并在两端挂载 TCX ingress hook。两条路径都将数据包送入 dae 的网络命名空间本地投递，再由 BPF `SK_LOOKUP` 程序从 socket map 选择对应的 TCP/UDP 监听 socket，保留原始目的地址和回包路径。无关直连流量始终留在内核。

### 原生 TCP splice 与流量计数

- **零拷贝直连转发**：已捕获但最终选择原生 TCP 直连的连接，在两个方向并行调用 Go `TCPConn.ReadFrom` 启用 Linux `splice(2)`。上传方向先写出嗅探缓冲，同时下载方向已开始运行。EOF 触发对端半关闭；错误、所有者中止或策略变更会关闭两端。MPTCP、协议包装及无法建立计数基线的 socket（例如尚未握手的 TCP Fast Open 连接）使用普通缓冲复制。
- **socket 归属查询**：已接受的 socket 会登记到 `SOCKHASH` 以加速归属查询（未命中时退回原有网络命名空间查询）。该 `SOCKHASH` 不挂载 `SK_MSG` 或 `SK_SKB` 程序，因此不影响 `splice(2)`。
- **有效载荷计数**：运行时监控器读取 `TCP_INFO.bytes_acked` 相对握手后基线的增量，仅在快照显示有待发送或未确认数据时查询 `SIOCOUTQ`。运行中采样保证单调递增下界，每个复制方向结束时在发送 FIN 前按实际复制量精确结算。全局、设备、status 和 Prometheus 共用同一套计数；采样异常时保留旧值并暂停空闲关闭判断，状态查询不会触发采样或关闭连接。

### 空闲回收与断联检测

- **双向有效载荷空闲回收**：普通与原生 TCP 转发共用空闲回收机制，超时沿用启动网络命名空间的 conntrack sysctl：
  - 双向打开：`net.netfilter.nf_conntrack_tcp_timeout_established`（缺失或非法时回落 `7440` 秒）
  - 任一方向半关闭：`net.netfilter.nf_conntrack_tcp_timeout_close_wait`（缺失或非法时回落 `60` 秒）

  启动和成功 reload 时会重新读取并作用于存量连接。监控器每 5 秒检查一次，关闭前再次确认。有效载荷传输和半关闭会续期，纯 ACK、keepalive 和重传不续期。DNS 和 MITM 保留各自的协议生命周期。
- **节点入口 TCP socket**：空闲 15 秒后启动 keepalive，间隔 5 秒、连续 3 次无应答即关闭（约 30 秒发现空闲失联）。在 Linux 6.15+ 上，普通 TCP socket 还会通过 `TCP_RTO_MAX_MS` 将重传与零窗口探测上限设为 15 秒，从而在“对端窗口归零且仍有在途数据”时将接收静默超时控制在 30 秒。其他已建立连接的黑洞沿用默认 `net.ipv4.tcp_retries2=15`（可能需数分钟），并不存在统一的 30 秒期限。
- **零窗口背压保护**：dae 不设置 `TCP_USER_TIMEOUT`，避免误杀持续应答零窗口探测的存活连接。旧内核和 MPTCP socket（含已回落 TCP 的连接）保留内核默认重传策略。以上设置不影响直连、bootstrap DNS 和 UDP socket，也不会修改系统 sysctl。

### MPTCP 与 TCP Fast Open

- **`mptcp: true`**：Linux 不记录哪些目的地支持 MPTCP，且回落为 TCP 的连接终身保留 MPTCP socket（无法设置 `TCP_RTO_MAX_MS`）。因此 dae 按 mark 和 interface 分别对每个节点地址发起 MPTCP 探测，直到有一次完成：协商成功则继续使用 MPTCP，否则后续改用普通 TCP。回落的探测连接会继续用完而不重拨；探测进行中的并发连接走普通 TCP；失败或取消的探测不记录结果。每次 `dae reload` 都会清空记录（配置未变也一样），资源刷新则保留记录。直连始终尝试 MPTCP。
- **`tcp_fast_open: true`**：为经普通 TCP 连接节点的 socket 设置 `TCP_FASTOPEN_CONNECT`（含 `mptcp` 降级为普通 TCP 的地址，以及经这些连接转发的 DNS/UDP；不用于 MPTCP、直连、UDP socket 和节点域名解析）。首次连接完成完整握手并获取 cookie；后续拨号在发出 SYN 前返回，随第一次写出携带数据发送，省去 1 个 RTT（健康检查延迟也会相应下降）。
  - **失败时机**：节点连接总是先写数据，因此连接失败会在首次读写时暴露而非拨号阶段。拨号期间完成握手的节点（SOCKS5、HTTP、TLS）仍在拨号预算内失败；无此类握手的节点（Shadowsocks、不带 TLS 的纯 TCP VMess/VLESS）遵循内核 SYN 重试与重传策略（转发 8 秒无应答仍会触发故障确认），且持有 cookie 的不可达地址不再回落到该节点的其他地址。
  - **启用条件**：节点服务端需启用 TFO（`net.ipv4.tcp_fastopen` 服务端位及监听 socket 的 `TCP_FASTOPEN`）；dae 所在命名空间需开启客户端位（`1`，默认开启），内核拒绝时记录一次日志。

从 benchmark 来看，dae 的代理性能略高于其他代理程序，但差距不如直连场景显著。

## 直连原理

传统透明代理必须把所有流量经网络栈拷贝到用户态分流，再把直连流量拷贝回网络栈发出。在 BT 下载等高并发场景下，即便规则设为直连，依然会消耗大量连接、端口、内存和 CPU，甚至在联机游戏中破坏 NAT 类型。

dae 在内核早期路径完成分流，直连流量直接走常规三层路由转发，大幅减少内核态与用户态切换和拷贝开销，此时 Linux 相当于一台纯粹的路由器或交换机。

> **网关连通性自检**
> 复杂拓扑用户请先按[内核参数（英文）](../en/user-guide/kernel-parameters.md)完成配置，在**关闭** dae 的状态下将客户端网关指向 dae 主机，确认网络畅通（例如访问 `223.5.5.5` 返回 `"UrlPathError"`），且在 dae 主机 `tcpdump` 能抓到客户端请求包。

由于 dae 不对直连流量做 SNAT，在“旁路由”拓扑中会形成**非对称路由**：客户端发包路径为 `客户端 → dae → 主路由`，回包路径为 `主路由 → 客户端`，绕过 dae。

> 此处“旁路由”指同时满足三点的设备：（1）被设为客户端网关；（2）对 TCP/UDP 做 SNAT；（3）LAN 与 WAN 处于同一网段（例如笔记本 `192.168.0.3` → 旁路由 `192.168.0.2` → 主路由 `192.168.0.1`，主路由侧只看到源 IP 为 `192.168.0.2` 的流量）。

非对称路由的利弊：

1. **性能更好**：回包不经过 dae，路径更短，直连速度与没有旁路由一致。
2. **严格状态防火墙风险**：部分企业级防火墙（如 Sophos Firewall）可能因状态不对称而丢包；家用网络一般不受影响。

在 benchmark 中，dae 的直连性能远超其他用户态透明代理方案。
