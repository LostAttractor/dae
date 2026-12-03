# Working Principle of dae

[**简体中文**](../zh/how-it-works.md) | [**English**](./how-it-works.md)

dae attaches [eBPF](https://en.wikipedia.org/wiki/EBPF) programs via TCX at Linux traffic-control ingress and egress hooks, splitting traffic before it enters the TCP/IP stack without creating a `clsact` qdisc. The diagram below shows where traffic control sits in the Linux network stack (receive path; the send path is reversed), with `netfilter` representing iptables/nftables.

![Network Stack Path](../netstack-path.webp)

## Traffic Splitting Principle

### Splitting Criteria

dae splits traffic by domain name, source/destination IP, source/destination port, TCP/UDP, IPv4/IPv6, process name, MAC address, and more:

- **Packet headers (MACv2 frames)**: Source/destination IP, source/destination port, TCP/UDP, IPv4/IPv6, and MAC address are parsed directly from packet headers in eBPF.
- **Process name**: Collected by hooking local `socket`, `connect`, and `sendmsg` syscalls on cgroup v2 and reading the command line from the task control block—far faster than userspace proxies that scan `procfs` (which can take tens of milliseconds). The process tag lives on the socket and is freed with it; kernel-created MPTCP subflows inherit the parent connection's process. When WAN interception is enabled, the same cgroup v2 attachment identifies dae's own sockets, so it is required and attached before dae opens outbound connections.
- **Domain name**: Learned by intercepting DNS traffic and mapping queried domains to resolved IPs. This design avoids Fake IP's inability to split by IP and cache pollution, and supplies names before the first routing decision. For observability, an admitted kernel-direct TCP/443 connection can report the visible TLS server name after routing. DNS-based routing has two limitations.
  1. Shared IPs (e.g., domestic and foreign sites on one IP accessed together) or browser DNS caches can cause misjudgment.
  2. Client DNS traffic must pass through dae (either via dae as gateway or by routing DNS through it); otherwise domain rules will not match.

### Userspace Sniffing and Rerouting

Traffic already admitted to userspace can be sniffed and reevaluated without expanding kernel capture rules:

| Option | Default | Behavior |
| --- | --- | --- |
| `dial_target_override` | `true` | Uses a verified sniffed domain as the dial target for proxied connections so the proxy server resolves it. Direct connections always dial the client's chosen IP. |
| `sniff_verify_mode` | `loose` | Controls how sniffed domains are verified against DNS records. |
| `reroute_mode` | `while_possible` | `while_needed`: reevaluates traffic already in userspace with its verified domain. `while_possible`: also admits traffic from an unavailable proxy group to userspace instead of degrading in-kernel, allowing rerouting to a healthy outbound. `none`: preserves valid kernel decisions. |

Only a verified domain can override a valid kernel routing decision. Without one, traffic handed to userspace falls back to the destination IP's DNS mappings (the same evidence the kernel uses) and is rejected if ambiguity cannot be resolved.

### Interface Hook Ordering

Interface BPF programs decide whether to redirect each packet to dae's private Netkit/veth proxy path or let it pass directly. When an interface is bound as both WAN and LAN, TCX runs **WAN → LAN** on ingress and **LAN → WAN** on egress. Pre-existing TCX programs retain higher priority and must return `TCX_NEXT` for dae's programs on the same hook to execute.

## Proxy Mechanism

For state ownership and reload ordering, see [Connection State and Reload Lifecycles](design/connection-lifecycle.md).

### Kernel-to-Userspace Delivery

Selected packets are redirected into a private L2 device pair: dae prefers **Netkit** native hooks and falls back to **veth** with TCX ingress hooks on both ends when Netkit is unavailable. Both paths prepare packets for local delivery in dae's network namespace, where a BPF `SK_LOOKUP` program assigns the TCP or UDP listener from dae's socket map while preserving the original destination and return path. Unrelated direct traffic never enters userspace.

### Native TCP Splice and Byte Accounting

- **Zero-copy direct relay**: Captured connections routed to native TCP direct use two concurrent Go `TCPConn.ReadFrom` workers, allowing Linux `splice(2)`. The upload worker flushes sniffed bytes first while the download worker is already running. EOF half-closes the peer; errors or owner/policy aborts close both ends. MPTCP, protocol adapters, and sockets without a settled counter baseline (including a deferred TCP Fast Open handshake) use buffered copying.
- **Socket lookup**: Accepted sockets register in a `SOCKHASH` solely to speed up ownership lookup (misses fall back to network-namespace lookup). No `SK_MSG` or `SK_SKB` programs attach to this map, so `splice(2)` stays enabled.
- **Byte counters**: A single runtime monitor samples `TCP_INFO.bytes_acked` relative to the post-handshake baseline. It queries `SIOCOUTQ` only when the snapshot shows unsent or unacknowledged data. Running samples form monotonic lower bounds, and each finished copy settles exact byte counts before half-closing. Global, per-device, status, and Prometheus views share these totals. Sampling errors keep the last total and suppress idle closing; status queries never trigger sampling or closes.

### Idle Timeouts and Failure Detection

- **Payload-idle reclamation**: Both ordinary and native TCP relays enforce a bidirectional payload-idle timeout copied from the startup network namespace's conntrack sysctls:
  - Open in both directions: `net.netfilter.nf_conntrack_tcp_timeout_established` (fallback `7440` s)
  - Half-closed: `net.netfilter.nf_conntrack_tcp_timeout_close_wait` (fallback `60` s)

  Both values are reread at startup and on reload and apply to existing relays. The monitor checks every 5 seconds and rechecks before closing. Payload transfer and half-close renew the timer; pure ACKs, keepalives, and retransmissions do not. DNS and MITM keep protocol-specific lifecycles.
- **Node-entry TCP sockets**: Keepalive starts after 15 s idle, probing every 5 s with 3 retries (~30 s to detect idle loss). On Linux 6.15+, plain TCP sockets also set `TCP_RTO_MAX_MS` to 15 s, giving a 30 s receive-silence threshold when a peer advertises a zero window with data in flight. Other established black holes follow default `net.ipv4.tcp_retries2=15` (often several minutes); there is no universal 30-second cap.
- **Zero-window backpressure**: dae deliberately avoids `TCP_USER_TIMEOUT` so a live peer acknowledging zero-window probes is not killed. Older kernels and MPTCP sockets (including TCP fallbacks) use kernel retransmission defaults. These settings do not apply to direct, bootstrap DNS, or UDP sockets and do not modify system sysctls.

### MPTCP and TCP Fast Open

- **`mptcp: true`**: Linux does not cache which destinations support MPTCP, and a fallback connection stays on an MPTCP socket for life (which cannot set `TCP_RTO_MAX_MS`). dae therefore probes each node address per mark and interface until one dial completes: addresses that negotiate MPTCP keep using it, while others switch to plain TCP. In-flight fallback probes stay in use without redialing, concurrent dials during a probe use plain TCP, and failed or canceled probes record nothing. Every `dae reload` clears learned state (even if config is unchanged); resource refreshes keep it. Direct connections always try MPTCP.
- **`tcp_fast_open: true`**: Sets `TCP_FASTOPEN_CONNECT` on plain TCP node connections (including addresses `mptcp` downgraded to plain TCP, plus DNS/UDP carried over them), but not on MPTCP, direct, UDP, or node-resolution sockets. The first connection obtains a TFO cookie; later dials return before SYN and carry the first write with the SYN, saving 1 RTT (and reducing measured health-check latency).
  - **Failure timing**: Because node connections always write first, failures surface on the first read/write instead of during dial. Nodes with a dial-time handshake (SOCKS5, HTTP, TLS) still fail within the dial budget. Handshake-less nodes (Shadowsocks, plain TCP VMess/VLESS) follow kernel SYN retry and retransmit policy (an unanswered relay still triggers failure confirmation after 8 s), and unreachable addresses with a cached cookie no longer fall back to other node addresses.
  - **Requirements**: The node server must enable TFO (`net.ipv4.tcp_fastopen` server bit and `TCP_FASTOPEN` on its listener). dae's network namespace needs the client bit (`1`, default); dae logs once if the kernel refuses it.

In benchmarks, dae's proxied throughput slightly edges out other proxy tools, though the gap is modest compared to direct traffic.

## Direct Connection Mechanism

Conventional transparent proxies send all traffic through the network stack into userspace just to decide whether to go direct, then copy and re-inject direct packets back out. Under high-concurrency workloads like BitTorrent, even "direct" traffic burns sockets, ports, memory, and CPU, and can degrade NAT type in online games.

dae makes the split decision inside eBPF before the TCP/IP stack and lets direct packets proceed straight through normal Layer 3 routing—Linux behaves like a plain router or switch with minimal kernel-to-userspace overhead.

> **Gateway verification tip**
> In custom gateway topologies, configure [Kernel Parameters](user-guide/kernel-parameters.md) and **stop** dae first. Clients using the dae host as their gateway should still reach the Internet (e.g., requesting `223.5.5.5` returns `"UrlPathError"`), and `tcpdump` on the dae host should show the client packets.

Because dae does not SNAT direct traffic, "side-router" setups produce **asymmetric routing**: client outbound packets go `client → dae → main router`, while return packets go `main router → client`, bypassing dae.

> Here, a **side-router** means a host that: (1) acts as the client's gateway, (2) performs SNAT on TCP/UDP, and (3) shares the same subnet on its LAN and WAN interfaces (e.g., laptop `192.168.0.3` → side-router `192.168.0.2` → main router `192.168.0.1`, where the main router only sees source IP `192.168.0.2`).

Tradeoffs of asymmetric routing:

1. **Higher performance**: Return traffic skips dae, making direct traffic as fast as having no side-router at all.
2. **Strict stateful firewalls**: Enterprise firewalls that enforce symmetric state (such as Sophos Firewall) may drop packets. Typical home networks are unaffected.

In benchmarks, dae's direct throughput vastly outperforms userspace transparent proxies.
