# 代理协议

每个 `node` 条目只能包含一个分享链接。多跳代理请使用[路由配置](configuration/routing.md)中的 group path expression 组合，不支持分享链接链式 URI。

## 支持的协议

| 协议 | 支持的传输 / 变体 | 链接格式与规范 |
| --- | --- | --- |
| **HTTP(S) / naiveproxy** | HTTP、HTTPS | `https://[[user:]pass@]hostname:port/` |
| **SOCKS** | SOCKS4、SOCKS4a、SOCKS5 | `socks4://[[user:]pass@]hostname:port/`<br>`socks5://[[user:]pass@]hostname:port/` |
| **VMess（`AEAD`、`alterID=0`）/ VLESS** | TCP、WS、TLS、REALITY、gRPC、Meek、HTTPUpgrade | [v2rayN URI Schema](https://github.com/2dust/v2rayN/wiki/%E5%88%86%E4%BA%AB%E9%93%BE%E6%8E%A5%E6%A0%BC%E5%BC%8F%E8%AF%B4%E6%98%8E(ver-2))、[DuckSoft URI Schema](https://github.com/XTLS/Xray-core/discussions/716) |
| **Shadowsocks** | AEAD 加密、流加密、`simple-obfs`、`v2ray-plugin`（仅 WebSocket + TLS） | [SIP002](https://shadowsocks.org/doc/sip002.html)、[SIP008](https://shadowsocks.org/doc/sip008.html) |
| **ShadowsocksR** | 标准 | 标准 SSR 链接 |
| **Trojan** | Trojan-gfw、Trojan-go | [trojan/trojan-go URI Schema](https://p4gefau1t.github.io/trojan-go/developer/url) |
| **TUIC (v5)** | QUIC | [Tuic URI Schema](https://github.com/daeuniverse/dae/discussions/182) |
| **Juicity** | QUIC | [Juicity URI Schema](https://github.com/juicity/juicity?tab=readme-ov-file#link-format) |
| **Hysteria2** | QUIC | [Hysteria2 URI Schema](https://v2.hysteria.network/zh/docs/developers/URI-Scheme) |
| **AnyTLS** | TLS | [AnyTLS URI Schema](https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md) |
| **Group 级代理路径** | 多跳组合 | [路由配置](configuration/routing.md)中的 group path expression |

> **Shadowsocks SIP003 插件**：链接声明不支持的 SIP003 插件时会直接拒绝节点构建；仅在未指定插件时使用基础 Shadowsocks 传输。

经典 Shadowsocks 和 ShadowsocksR 使用基于 MD5 的快速密钥派生算法。弱密码很容易被离线猜中。请为每个节点随机生成独立密码。新建连接时，如果两端都支持 Shadowsocks 2022，请按所选算法要求的长度生成随机预共享密钥，并使用 Base64 编码。

## VLESS 加密与 REALITY

### VLESS 加密

- **链接参数**：VLESS 链接的 `encryption` 可直接使用 `xray vlessenc` 输出的客户端值：支持 `mlkem768x25519plus` 的 `native`、`xorpub`、`random` 模式，以及 `1rtt`、`0rtt`。省略 `encryption` 或设为 `none` 时不启用 VLESS 加密。TLS 和 REALITY 属于独立传输配置；要求 REALITY `pqv` 验签的链接会被拒绝。
- **握手与 0-RTT**：完整握手结合临时 ML-KEM-768 与 X25519 密钥交换；若还需后量子身份认证，请选择 Xray 输出中的 ML-KEM-768 认证方案。`0rtt` 的首次连接仍执行完整握手，后续连接可使用节点本地票据恢复；若服务端拒绝票据，本次连接直接失败，不自动重放业务数据。
- **Vision 直通（`flow=xtls-rprx-vision`）**：进入直通后，内层 TLS 记录不再经过 VLESS AEAD，由应用自身 TLS 与外层传输加密保护（`random` 仍会变换记录头）。如需整条流全程由 VLESS 加密，请省略 `flow`。XUDP 数据报不会切换直通。

### REALITY `spx` 回退爬取

REALITY `spx` 爬取参数接受单个非负整数或升序范围（省略时默认为 `0`）。参数格式错误、重复或越界会拒绝节点构建：

| 参数 | 含义 | 上限 |
| --- | --- | --- |
| `p` | 填充字节数 | `4096` |
| `c` | 并发数 | `8` |
| `t` | 每个 worker 的请求数 | `8` |
| `i` | 间隔（毫秒） | `60000` |
| `r` | 返回延迟（毫秒） | `5000` |

回退爬取的运行时限制：

- 每个节点至多运行 **1 个任务**，全进程至多 **8 个任务**。
- 单个任务最长运行 **10 秒**，响应体上限 **1 MiB**。
- 发现的路径仅在本次任务期间保留：最多 **256 条**、合计不超过 **256 KiB**，单条路径及初始 `spx` 上限 **4096 字节**。
- 任务完成、超时或节点释放时关闭连接。

## Shadowsocks 多路复用（sing-mux）

SIP002 链接只描述标准 Shadowsocks 连接信息。请保持链接不变，通过节点选项或订阅过滤器启用 dae 多路复用：

```dae
node {
    hk: 'ss://LINK' [multiplex: smux, multiplex_max_connections: 10]
}
```

对于订阅中的节点，可使用展开的订阅描述，按解析后的节点名称、协议或原始链接匹配：

```dae
subscription {
    my_sub {
        link: 'https://example.com/subscription'
        option {
            filter: protocol(shadowsocks) && name(regex: '^HK') [multiplex: smux]
            filter: name(HK-legacy) [multiplex: off]
        }
    }
}
```

`multiplex` 启用兼容 sing-box 的多路复用（sing-mux）。sing-box 服务端只需开启 `multiplex.enabled` 即可同时接受 `smux` 与 `yamux`，无需额外服务端配置：

| `multiplex` 取值 | 行为 |
| --- | --- |
| `smux` / `yamux` | 同时复用 TCP 和 UDP。 |
| `smux-udp-passthrough` / `yamux-udp-passthrough` | 仅复用 TCP，UDP 继续走底层代理协议。 |
| `off` | 显式禁用多路复用。 |

### `smux`

- **共享接收缓冲**：每个 session 共用一个 **4 MiB** 接收缓冲区，只要其中一个流读取停滞（如暂停播放的视频），同一 session 上的其他流也会跟着停顿。
- **公平发送调度**：像 `fq_codel` 一样在各流之间按字节分配发送机会——刚有数据要发的流（如游戏、DNS）会在下一个可调度帧边界优先发出，不会被大流量上传堵在后面。公平调度只作用于仍在用户态队列中的数据，无法重排在途批次或已被底层承载接纳的字节，`smux` 也不调整底层 TCP 发送队列。
- **单流队列与承载写入**：每个流最多排队 **64 KiB** 实际缓冲区容量（优先填满已有帧，仅阻塞该流自身写者）。在途批次继续持有并计账其缓冲区；批次可跨帧边界填充，但已开始写入的帧必须先写完，不能插入其他帧。关闭中的流在 `FIN` 写完前保留发送状态；当有 **64 个关闭流**仍在排空时，session 暂停接纳新流，不丢弃已接受的尾部数据。每次承载写入最多 **64 KiB**，由正常写入提供反压并附带 `netproxy.DialTimeout` 截止时间（超时则终止 session；空闲发送器不写入也不刷新截止时间）。
- **UDP 数据报**：从不等待连接建立。每个 UDP socket（`smux` 流）最多排队 **64 KiB**、每个 session 最多 **256 KiB**；超限时丢弃该流或 session 中积压最多流的最早数据报，确保未排队的流总能放入自己的数据报。数据报持续排队超过 **5 ms** 且超出基于速率估计的公平份额等待时，CoDel 会主动丢弃一部分（该估计不保证按平均公平份额发送时完全不丢包，尤其是批次或流帧较大时）。回包由接收循环直接发给客户端；无法立即发出的回包（如来自新地址的首包）在对应 UDP socket 排队，最多 **128 个**，超出即丢弃。所有丢包与发送等待时长均计入[指标](configuration/metrics.md)。

### `yamux`

- **独立流控**：按流做流量控制，流之间互不阻塞。session 每 **30 秒**互发一次保活 ping。
- **下载窗口**：快速读取时单流下载窗口最高增至 **8 MiB**（100 ms RTT 下约 330 Mbit/s，200 ms RTT 下约 170 Mbit/s）。同一 session 共享 **32 MiB** 窗口增长额度（足够 4 条流达到满窗口）；流在关闭前持续占用已增长额度，关闭后若服务端 **5 秒**内未关闭则重置该流。
- **满载与回落**：剩余增长额度不足一个满窗口的 session 视为已满载，新流优先选其他 session。当所有 session 均满载且数量已达 `multiplex_max_connections` 时，新流维持初始 **256 KiB** 窗口（100 ms RTT 下约 20 Mbit/s，200 ms RTT 下约 10 Mbit/s），直到已增长的流关闭。
- **上传窗口**：受服务端固定 **256 KiB** 窗口限制（100 ms RTT 下单流约 20 Mbit/s）。

### 连接池与流量分道（Lane）

- **连接数与上限**：启用复用的节点默认保持 1 个 session（独立外层 TCP 连接），按需扩容至 `multiplex_max_connections`（默认 `4`，范围 `1`–`16`）。多 session 让多个并发连接使用独立的 TCP 拥塞控制，但不能提升单条内层 TCP 的吞吐量。
- **三类流量分道**：session 按 **交互 UDP**（游戏、DNS、通话）、**QUIC**（嗅探为 QUIC 的 UDP）和 **TCP** 隔离。外层 TCP 丢包会让同 session 所有流停顿一个 RTT，`smux` 中 TCP 读者停读也会卡住整个 session；分道后交互流量不受影响。
- **分道归属与热备**：session 归属首个用户流的 lane。`smux` session 需在最后一条流关闭且发送队列、在途数据和 `FIN` 全部排空后才恢复为干净热备（已预留但未入队的连通性检查不算干净热备；忙碌的无标签 session 仅作最后回落；排空事件直接通知既有恢复协调器收敛，不另起恢复循环）。无 session 的 lane 立即占用热备并请求补建新热备——默认 `4` 个正好对应 3 个 lane 各 1 个加 1 个热备。
- **借道与容量优先**：session 不足或热备尚未就绪时，流可借用其他 lane 的 session（交互 UDP 优先借 QUIC，其次 TCP；其余 lane 仅在别无选择时才用交互 session），借道后的流一直留在原 session。可用接收容量优先于 lane 归属：本 lane 饱和时优先选用健康热备或其他可用 session；若全部可用 session 均饱和，先共用其中一个，同时在连接数上限内占用任意空位请求新 session。
- **普通负载扩容**：某 lane 的所有 session 均承载至少 **4 条用户流**时，每次只请求 1 个新 session，且只能使用预留后的空位——需先为每个最近 **60 秒**内开过用户流但暂无 session 的 lane 以及缺失的热备各留 1 个位置（例如默认 `4` 个时，纯 TCP 节点使用 3 个 TCP session 加 1 个热备）。
- **连通性检查与空闲清理**：连通性检查优先用交互 session，其次热备，不改变 lane、不触发扩容，也不计入 4 条流阈值。额外 session 连续 **60 秒**无用户流且另有可用 session 时关闭（只要还有带 lane 的 session，最后一个热备始终保留）；空闲时断开的额外 session 不重建，除非它是活跃 lane 仅剩的热备。

## 外接其他代理程序（以 naiveproxy 为例）

如需扩展未内置的协议或保留完整的客户端指纹伪装，可以在 dae 后方外接其他代理程序。虽然 dae 内置支持 HTTPS 代理，但未使用 Chromium 网络栈，会削弱 naiveproxy 的伪装效果，因此推荐外接 naiveproxy：

1. **启动 naiveproxy**：

   下例监听本地 HTTP 端口。由于 HTTP 代理不支持转发 UDP，外接支持 SOCKS5 的程序时建议优先使用 SOCKS5 监听端口：

   ```bash
   naiveproxy --listen=http://127.0.0.1:1090 --proxy=https://yourlink
   ```

2. **在 dae 中添加本地节点**：

   在 `node` 段加入 `http://127.0.0.1:1090`，并在使用的出站 `group` 中引用该节点。

3. **防止回环（仅绑定 WAN 接口时需要）**：

   若配置了 `global.wan_interface`，需在 `routing.rules` 加入 `must` 控制并在 `routing` 靠前位置添加 `direct` 规则，避免 naiveproxy 发出的流量再次被 dae 捕获形成回环：

   ```dae
   routing {
       rules {
           pname(naiveproxy) -> must
       }
       pname(naiveproxy) -> direct
       # 其余路由和 fallback ...
   }
   ```

   `pname` 为进程名，可通过启动命令、`ps -ef` 或 dae 日志确认。`must` 跳过自动 DNS 接管，靠前的 `direct` 规则选择直连；同时避免让该进程命中显式 `bump`、MITM 或 DNAT 捕获，以保持内核直通。仅绑定 `lan_interface` 的用户无需此步。
