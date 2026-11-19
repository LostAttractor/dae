# Outbound

`pkg/outbound` provides client-side proxy protocol chains for dae over standard `net.Conn`, `net.PacketConn`, `DialContext`, and `ListenPacket` interfaces.

## Supported Protocols and Transports

- **Protocols**: Shadowsocks (AEAD, 2022, and stream ciphers), SSR, VMess AEAD, VLESS/Vision, Trojan, SOCKS5, HTTP, AnyTLS, TUIC, Juicity, and Hysteria2.
- **Transports**: TLS/uTLS/REALITY, WebSocket, gRPC/Gun, HTTPUpgrade, Meek, simple-obfs, and client multiplexing.

## Lifecycle and Ownership

- **Deferred request headers**: Protocols that do not expect a server reply defer their request header until the first `Write` and send both together. On TCP streams, calling `Read` or half-closing before any `Write` flushes the header first (plus at most the protocol's own end-of-stream or padding record). UDP streams wait for their first datagram. Handshakes that require a reply complete before returning the connection.
- **Runtime and retirement**: `Runtime.Dialer()` exposes traffic operations; `Runtime.Session()` returns an optional session controller. `Retire()` stops new dials and waits for retained connections to drain before releasing the chain.
- **Half-close**: `netproxy.CloseWrite` preserves reverse reads when supported, or returns `errors.ErrUnsupported`.
- **Sessions and failure isolation**: Sessions own shared connections and publish state events for recovery. Owners call `Lease.Abort(cause)` to tear down dependent traffic; single-stream errors never shut down a shared resource. Recovery follows the first unavailable dependency and never replays application data.

## Dependencies and Connection Pooling

`pkg/outbound` can build and retire protocol chains independently of dae's control plane, plugin host, and health checker.

- **Shared repo dependencies**: Only the pure link parser in `pkg/proxylink` and standard-library-only memory reservations in `pkg/membuffer`.
- **Packet queue budget**: Packet queues share a single process-wide budget; admission never exceeds it, including for requests protected from later eviction.
- **Shared pool state**: HTTP/2 and QUIC pools use `netproxy.PoolState` for member availability, capacity demand, and failure episodes, while each protocol retains ownership of negotiation, stream admission, and cleanup.
- **Connection tracking**: `TrackConn` and `TrackPacketConn` preserve underlying socket capabilities and release each owner once on close; nested tracking merges ownership without stacking connection wrappers.
- **Layer boundary**: Health checks, group selection, and physical-path sleep decisions live above this package.

## Protocol Notes

- **HTTP**: Proxy mode uses `CONNECT`; transport mode uses `PUT`.
- **VMess**: Requires `alterId=0` and supports AES-GCM or ChaCha20-Poly1305 body encryption.
- **VMess JSON share links**: Accept numeric or string values for `port`, `aid`, and `v`. `allowInsecure` accepts a boolean, a number (nonzero is true), `null`, `""`, or `"true"` / `"false"` / `"1"` / `"0"`; other strings are rejected. Link parsing does not depend on daemon-wide JSON initialization.

## Testing

Tests run against local wire peers and real TLS, HTTP/2, gRPC, and QUIC implementations. Run from the repository root (using the pinned `quic-go` dependency):

```sh
nix-shell --run 'go test -race ./pkg/outbound/... -count=1'
```
