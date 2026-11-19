# 客户端协议

`pkg/outbound` 仅实现客户端侧协议链，统一暴露 `net.Conn`、`net.PacketConn`、`DialContext` 和 `ListenPacket`。测试里的本地对端仅用于验证协议线格式。

## 生命周期

### 延迟建连与握手

- **无需应答的协议**（SS、SS2022、流加密 SS、VMess、VLESS/Vision、Trojan、Juicity、TUIC、Hysteria2）：`DialContext` 阶段不发目标请求，请求头会合并进首次 `Write` 一同发出。
  - 若 TCP 流在首次 `Write` 前调用 `Read`，会先发请求头以支持服务端先说话的协议（Vision 会附带一条空的长填充记录）。
  - 若在首次 `Write` 前调用 `CloseWrite`，请求头会随协议结束记录（VMess 结束块、Vision `PaddingEnd` 记录）一并发出。
  - UDP 流等待首个数据报再发出请求。
  - `sing-mux` 流同样在首次 `Write` 时发请求，TCP 流首次 `Read` 前先发请求头。
  - 代理出站的 TCP relay 在 setup 阶段把嗅探到的数据作为首次写入，并受拨号预算约束。
- **需要应答的协议**（SSR、SOCKS5、HTTP 等）：由 `protocol.Handshake` 在返回前完成初始交换、取消处理、deadline 清理和连接交接。请求发出成功不代表远端目标已确认建连。

### 会话恢复与 0-RTT

- **TLS 会话缓存**：TUIC、Hysteria2 和 Juicity 按节点缓存 TLS 会话，重连时复用。
- **为何 Hysteria2 与 Juicity 不用 0-RTT**：Hysteria2 通过 HTTP/3 POST 认证，`http3` 不在 0-RTT 中发送该请求，其他请求也须等待认证完成；Juicity 参考服务端不接受 0-RTT。
- **TUIC 可选 0-RTT**（默认关闭，配置见下表）：
  - 持有允许早期数据的会话票据时，重连不等握手完成即可分配，`CONNECT`、首个载荷与 UDP 数据报均可在 0-RTT 中发出；无票据时退回普通握手。
  - 认证单向流（uni stream）在成员就绪前预留，防止 QUIC 模式 UDP 包耗尽额度导致无法认证。认证令牌取自完整握手的 TLS exporter，握手完成后才发送；TUIC v5 规范要求服务端在认证前仅接收命令头并暂停，认证通过后再继续执行。
  - 流的首次底层写入在服务端接受或拒绝早期数据后才返回。若服务端拒绝，它会丢弃整条早期流且不作处理，握手前也无可读数据，客户端会在 1-RTT 连接的新流上重发该写入，并转移读取与 deadline；在拒绝至握手完成之间，TCP 拨号等待连接恢复，不把重置流表造成的临时零额度当成扩容需求，恢复后优先为认证重新预留 uni 流。会话继续认证，拒绝不记为节点故障。
  - 被拒绝的 0-RTT UDP 数据报按 UDP 语义直接丢弃；QUIC 模式 UDP 包耗尽 uni 流额度时按承载容量丢包，不关闭成员。
  - **重放风险边界**：0-RTT 数据可能被链路攻击者重放。重放连接无法完成握手和认证：遵循规范在认证前暂停命令的服务端不会执行重放命令；但认证前即执行命令的服务端会再次连接目标并重发首个载荷。

### 会话所有权、多路复用与半关闭

- **共享会话 owner**：负责分配、维护实际依赖 lease 与关闭回收。Hysteria2 跳端口保持稳定 lease，正常轮换不会令整个会话失效。状态传播机制见[错误与恢复](relay-error-recovery.md)。
- **多目标 UDP 与子流复用**：`ListenPacket` 支持多目标；VLESS、普通 VMess 和 AnyTLS 按目标复用子流，共享关联的关闭与故障信号。AnyTLS 每流最多缓冲 1 MiB 未读数据，超限仅关闭该流。
- **gRPC 承载与 GOAWAY**：gRPC 流绑定实际承载连接的 lease；收到 `GOAWAY` 时允许旧流自然排空，父连接 `Abort` 仅终止依赖它的流，重连仍交由 gRPC 库处理。
- **半关闭与缓冲区所有权**：支持写半关时发送 FIN 并保留反向读取，否则由 relay 提供排空宽限。失败请求不等待重连、不重放数据。同步编码可使用 `BytesBuffer`；异步 HTTP 请求与 gRPC `Send` 必须持有独立内存，不得提前将底层库仍在读取的缓冲区归还对象池。

## 配置与边界

| 协议 | 当前约束 |
| --- | --- |
| HTTP / WS | HTTP 代理用 `CONNECT`，传输模式用 `PUT`；WS 用 HTTP/1.1 Upgrade |
| VMess | 请求头仅支持 AEAD（`alterId=0`）；正文支持 `aes-128-gcm`、`chacha20-poly1305`，空值或 `auto` 按硬件选择；nonce 用尽即终止流 |
| VMess UDP | 普通模式按目标复用子流；`packet-address` 模式只接受 IP，固定域名目标在 `DialContext` 内按调用者 context 解析 |
| VLESS / REALITY | `mlkem768x25519plus` 可单独使用或搭配 Vision，加密握手先于 VLESS 请求头；每节点最多保留一张恢复票据；REALITY 仅支持 VLESS+TCP，不支持 `pqv` |
| SSR | 标准 `ssr://` Base64 URL 链接，协议与混淆名必须小写 |
| Trojan | 额外 SS 层仅做加密，不插入 SOCKS 目标头；查询键用 `allowInsecure`、`sni`、`serviceName` |
| TUIC | 仅支持 v5；`reduce_rtt=1` 开启 0-RTT，同时兼容 sing-box 的 `zero_rtt_handshake`，导出统一为 `reduce_rtt` |
| gRPC / Meek | gRPC 需显式配置 TLS，未配置则为明文 H2，物理连接恢复由库管理；Meek 单次响应上限 1 MiB，POST 失败不重发 |

未实现的加密、传输组合以及 Hysteria2 `obfs` 参数都会明确报错。

### VLESS Encryption 限制与互通验证

单个 VLESS Encryption 配置串上限为 **32 KiB**、最多 **16** 个长期公钥、最多 **32** 段填充或间隔；总填充上限 **65553 字节**，总间隔上限 **60 秒**。

可用本机 Xray 验证冷握手、票据恢复与 Vision 双向直通：

```sh
XRAY_BIN=$(command -v xray) go test -run TestXrayVLESSEncryption ./pkg/outbound/protocol/vless
```

其余回归基于本地加密对端及真实 TLS、HTTP/2、gRPC、QUIC 连接；Vision 的 REALITY 包装测试不代表真实 REALITY 服务端鉴权互通。完整测试命令见[错误与恢复](relay-error-recovery.md#验证)。
