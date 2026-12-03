# Proxy Protocols

Each `node` entry takes one share link. To chain multiple proxies, compose paths with group path expressions in [Routing](configuration/routing.md) — share-link chain URIs are not supported.

## Supported protocols

| Protocol | Transports / Variants | Link Format & Schema |
| --- | --- | --- |
| **HTTP(S) / naiveproxy** | HTTP, HTTPS | `https://[[user:]pass@]hostname:port/` |
| **SOCKS** | SOCKS4, SOCKS4a, SOCKS5 | `socks4://[[user:]pass@]hostname:port/`<br>`socks5://[[user:]pass@]hostname:port/` |
| **VMess (`AEAD`, `alterID=0`) / VLESS** | TCP, WS, TLS, REALITY, gRPC, Meek, HTTPUpgrade | [v2rayN URI Schema](https://github.com/2dust/v2rayN/wiki/%E5%88%86%E4%BA%AB%E9%93%BE%E6%8E%A5%E6%A0%BC%E5%BC%8F%E8%AF%B4%E6%98%8E(ver-2)), [DuckSoft URI Schema](https://github.com/XTLS/Xray-core/discussions/716) |
| **Shadowsocks** | AEAD ciphers, stream ciphers, `simple-obfs`, `v2ray-plugin` (WebSocket + TLS only) | [SIP002](https://shadowsocks.org/doc/sip002.html), [SIP008](https://shadowsocks.org/doc/sip008.html) |
| **ShadowsocksR** | Standard | Standard SSR URI |
| **Trojan** | Trojan-gfw, Trojan-go | [trojan/trojan-go URI Schema](https://p4gefau1t.github.io/trojan-go/developer/url) |
| **TUIC (v5)** | QUIC | [Tuic URI Schema](https://github.com/daeuniverse/dae/discussions/182) |
| **Juicity** | QUIC | [Juicity URI Schema](https://github.com/juicity/juicity?tab=readme-ov-file#link-format) |
| **Hysteria2** | QUIC | [Hysteria2 URI Schema](https://v2.hysteria.network/docs/developers/URI-Scheme) |
| **AnyTLS** | TLS | [AnyTLS URI Schema](https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md) |
| **Group proxy paths** | Multi-hop composition | Group path expressions in [Routing](configuration/routing.md) |

> **Shadowsocks SIP003 plugins**: Specifying an unsupported SIP003 plugin rejects node construction. Plain Shadowsocks transport is used only when no plugin is specified.

Classic Shadowsocks and ShadowsocksR use fast MD5-based key derivation. Weak passwords are easy to guess offline. Generate a unique random password for each node. For a new connection where both ends support Shadowsocks 2022, generate a random pre-shared key of the length required by the cipher and encode it in Base64.

## VLESS Encryption and REALITY

### VLESS Encryption

- **Link parameter**: VLESS links accept the client-side `encryption` value produced by `xray vlessenc`: `mlkem768x25519plus` with `native`, `xorpub`, or `random`, and `1rtt` or `0rtt`. Omitting `encryption` or setting `none` disables VLESS Encryption. TLS and REALITY remain separate transport settings; links requiring REALITY `pqv` verification are rejected.
- **Handshake and 0-RTT**: The full handshake combines ephemeral ML-KEM-768 and X25519. For post-quantum authentication as well, choose Xray's ML-KEM-768 authentication option. With `0rtt`, the first connection still performs a full handshake; subsequent connections can resume with a node-local ticket. A rejected ticket fails that connection without replaying application data.
- **Vision direct mode (`flow=xtls-rprx-vision`)**: In direct mode, inner TLS records bypass VLESS AEAD and rely on the application's own TLS plus any outer transport security (`random` still masks record headers). Omit `flow` to keep VLESS Encryption on the entire stream. XUDP datagrams never switch to direct mode.

### REALITY `spx` crawler

REALITY `spx` crawler parameters accept a single nonnegative integer or an ordered range (default `0`). Malformed, duplicate, or out-of-range parameters reject node construction:

| Parameter | Meaning | Max Value |
| --- | --- | --- |
| `p` | Padding bytes | `4096` |
| `c` | Concurrency | `8` |
| `t` | Requests per worker | `8` |
| `i` | Interval (ms) | `60000` |
| `r` | Return delay (ms) | `5000` |

Camouflage crawling runtime limits:

- At most **1 task per node** and **8 tasks across the process**.
- Each task runs for at most **10 seconds** and reads response bodies up to **1 MiB**.
- Discovered paths live only for that task: up to **256 paths** and **256 KiB** total, with a **4096-byte** limit per path and on the initial `spx`.
- Completion, timeout, or node release closes the connection.

## Shadowsocks multiplexing (sing-mux)

SIP002 links carry only standard Shadowsocks connection details. Keep the share link unchanged and enable multiplexing through dae node or subscription options:

```dae
node {
    hk: 'ss://LINK' [multiplex: smux, multiplex_max_connections: 10]
}
```

For subscriptions, use an expanded descriptor matching parsed node name, protocol, or original link:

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

`multiplex` enables sing-box-compatible multiplexing (sing-mux). sing-box servers accept both `smux` and `yamux` once `multiplex.enabled` is set, with no extra server configuration:

| `multiplex` Value | Behavior |
| --- | --- |
| `smux` / `yamux` | Multiplexes both TCP and UDP. |
| `smux-udp-passthrough` / `yamux-udp-passthrough` | Multiplexes TCP; keeps UDP on the underlying proxy protocol. |
| `off` | Explicitly disables multiplexing. |

### `smux`

- **Shared receive buffer**: Each session shares one **4 MiB** receive buffer, so one stalled reader (such as a paused video) stalls every other stream on that session.
- **Fair send scheduling**: Allocates send bandwidth across streams by bytes, similar to `fq_codel`: a stream that just became active (such as gaming or DNS traffic) goes first at the next schedulable frame boundary rather than queuing behind a bulk upload. Fair scheduling applies only to data still in userspace queues — it cannot reorder in-flight batches or bytes already accepted by the carrier, and `smux` does not tune the carrier's TCP send queue.
- **Per-stream queues and carrier writes**: Each stream queues up to **64 KiB** of actual buffer capacity (filling existing frames first; only that stream's writer blocks). In-flight batches keep ownership and accounting of their buffers; batches can span frame boundaries, but a started frame must finish before another begins. Closed streams retain send ownership until `FIN` is written; once **64 closed streams** are still draining, the session refuses new opens without dropping accepted tails. Each carrier write sends at most **64 KiB** with ordinary backpressure and a `netproxy.DialTimeout` deadline (expiry terminates the session; an idle sender does no writes or deadline updates).
- **UDP datagrams**: Never block waiting for connection setup. Queued up to **64 KiB per UDP socket** (`smux` stream) and **256 KiB per session**; overflow drops the oldest datagram of that stream or of the session's fullest stream so an unqueued stream always fits its datagram. CoDel thins any stream whose datagrams keep waiting over **5 ms** beyond a rate-based fair-share estimate (this estimate does not guarantee zero drops at average fair-share rate, particularly with large batches or stream frames). Replies go straight to the client from the receive loop; replies that cannot be sent immediately (such as the first from a new address) queue up to **128** per UDP socket before dropping. All drops and per-datagram wait times are recorded in [metrics](configuration/metrics.md).

### `yamux`

- **Per-stream flow control**: Streams do not stall each other. Sessions exchange keepalive pings every **30 seconds**.
- **Download window**: Grows up to **8 MiB** when read quickly (~330 Mbit/s at 100 ms RTT, ~170 Mbit/s at 200 ms RTT). Each session shares a **32 MiB** growth pool (enough for 4 full-window streams); streams hold their growth until closed, and a closed stream is reset if the server does not close it within **5 seconds**.
- **Loaded sessions and fallback**: A session with less than one full window of growth remaining counts as loaded, so new streams prefer other sessions. When every session is loaded and `multiplex_max_connections` is reached, new streams stay at the initial **256 KiB** window (~20 Mbit/s at 100 ms RTT, ~10 Mbit/s at 200 ms RTT) until grown streams close.
- **Upload window**: Limited by the server's fixed **256 KiB** window (~20 Mbit/s per stream at 100 ms RTT).

### Session pool and traffic lanes

- **Pool sizing**: Each multiplexed node keeps 1 session (an independent outer TCP connection) and opens more on demand up to `multiplex_max_connections` (default `4`, range `1`–`16`). Multiple sessions give concurrent connections separate TCP congestion control, but do not increase a single inner TCP connection's throughput.
- **Traffic lanes**: Sessions are separated into three lanes — **interactive UDP** (games, DNS, calls), **QUIC** (UDP sniffed as QUIC), and **TCP** — so outer packet loss (which stalls all streams for an RTT) or a stalled `smux` TCP reader does not disrupt interactive traffic.
- **Assignment and spares**: A session adopts the lane of its first user stream. A `smux` session returns to spare status only after its last stream closes and all queued/in-flight data and `FIN` drain (an unqueued reserved connectivity check is not a clean spare; a busy untagged session is a last-resort fallback; drain events notify the existing recovery coordinator rather than running a separate loop). When a lane without a session claims the spare, another spare is requested immediately — the default `4` provides one session per lane plus one spare.
- **Borrowing and capacity priority**: With fewer sessions or before a spare is ready, a stream borrows another lane's session (interactive UDP prefers QUIC over TCP; other lanes use interactive only when nothing else is left) and stays on that session. Available receive capacity overrides lane affinity: a healthy spare or fallback beats a saturated session of the same lane. When all usable sessions are saturated, streams share one while requesting a new session in any free slot up to the limit.
- **Ordinary load scaling**: When every session in a lane carries at least **4 user streams**, it requests one new session at a time only from slots remaining after reserving 1 slot per active lane without a session (one that opened a user stream within the last **60 seconds**) and 1 slot for a missing spare. At the default `4`, a TCP-only node uses 3 TCP sessions plus 1 spare.
- **Connectivity checks and idle cleanup**: Checks use the interactive session, falling back to the spare; they never assign a lane, open sessions, or count toward the 4-stream threshold. Extra sessions with no user streams for **60 seconds** close while another session is connected, except the last spare while any session holds a lane. An extra session lost while idle is not recreated unless it is the last spare for an active lane.

## Using external proxy programs (example: naiveproxy)

To add protocols not implemented natively — or to keep full protocol camouflage — you can chain an external proxy program behind dae. Although dae supports HTTPS proxies directly, it does not use Chromium's networking stack, which weakens naiveproxy's camouflage. Running naiveproxy externally is recommended:

1. **Start naiveproxy**:

   The example below opens an HTTP listener. Because HTTP proxies cannot forward UDP, prefer a SOCKS5 listener whenever your external proxy supports it:

   ```bash
   naiveproxy --listen=http://127.0.0.1:1090 --proxy=https://yourlink
   ```

2. **Add the local node in dae**:

   Add `http://127.0.0.1:1090` under `node` and include it in your outbound `group`.

3. **Prevent routing loops (WAN-bound hosts only)**:

   If `global.wan_interface` is configured, add a `must` control in `routing.rules` and an early `direct` rule in `routing` so naiveproxy's own outbound traffic does not loop back into dae:

   ```dae
   routing {
       rules {
           pname(naiveproxy) -> must
       }
       pname(naiveproxy) -> direct
       # Other routes and fallback ...
   }
   ```

   Check the exact process name (`pname`) from your launch command, `ps -ef`, or dae logs. `must` skips automatic DNS interception, and the early `direct` rule forces direct forwarding; also avoid matching this process with explicit `bump`, MITM, or DNAT capture so its traffic stays in the kernel. Users who only bind `lan_interface` can skip this step.
