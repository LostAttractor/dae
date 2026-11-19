# Connection State and Reload Lifecycles

`Runtime` owns the long-lived listeners, kernel attachments, TCP connection set, UDP endpoints, and connection maps shared across configuration generations. Each control plane and its `BPFState` own a single configuration generation; active connections hold the resources they need independently of that generation's retirement.

## Routing handoffs

The kernel emits `control_plane_routing` when userspace must finish routing. Setup handoffs and the UDP route cache share a 40-byte, padding-free `routing_result` struct:

| Field | Byte offset | Meaning |
| --- | --- | --- |
| `route_epoch` | 0 | Device connection-policy version |
| `profile_id` | 16 | Routing profile within the configuration generation |
| `physinif` | 32 | Physical ingress interface |
| `generation` | 36 | Configuration generation |

Userspace `routingResult` embeds `routing_result` and keeps either the local sender's process name from the handoff or the PID and process name of an internal request.

`routing_tuples_map` is a 16384-entry setup handoff LRU. Its 64-byte padding-free value packs the full `routing_result`, a monotonic-second expiry, the TCP initial sequence number, and the local sender's process name (for userspace `pname()`):

- **TCP**: `accept` atomically pops the entry. Retransmitted SYNs reuse the same handoff for up to 30 seconds without extending expiry. Handoff capacity and expiry never affect established TCP forwarding.
- **UDP**: Non-DNS UDP reads a snapshot when creating a source association; DNS uses a separate per-packet handoff.

## TCP flow ownership

### Proxy ownership (`tcp_proxy_socket_map`)

- A TCP packet belongs to a proxy only while dae owns its tuple: first via the setup handoff until `accept`, then via the accepted socket in dae's network namespace.
- `tcp_proxy_socket_map` is a 65536-entry SOCKHASH (shared across generations, unpinned) indexing live socket references—not cached ownership decisions. `accept` inserts the socket; the kernel deletes on close without letting an old socket remove its replacement, so no userspace cleanup or expiry is needed.
- An index miss falls back to a namespace socket lookup (covering pre-accept, a full map, or a socket still alive after FD close), so registration failure costs a lookup rather than a dropped connection. No `SK_MSG` or `SK_SKB` programs attach to the map, preserving splice for ordinary relays. Both lookup paths ignore listeners, `TIME_WAIT`, and closed sockets.
- Proxy lifetimes start with a dae-routed SYN and end with dae's sockets: a cold start owns none, and normal shutdown resets them. Any packet owned by neither handoff nor socket stays native with its own mark (including pre-existing flows and late segments after dae's socket closes).

### Direct flow properties (`tcp_flow_map`)

- `tcp_flow_map` is a bounded LRU of kernel-forwarded flow properties locked in by the SYN's routing decision. Its 32-byte `tcp_flow_state` stores device-policy version, mark, fallback token, SYN sequence number, and separate explicit-direct and traffic-observation fields.
- Only a dae-routed SYN creates or replaces an entry (including unmarked direct flows, sparing later packets a socket lookup). A sender's RST forwards with the saved mark and deletes the entry.

| Fallback token | Meaning |
| --- | --- |
| `0` | Direct flow not tied to a revocable fallback generation |
| `1` | Reserved invalid grant; never permits direct forwarding |
| Other values | Unique group/network fallback grant issued by userspace |

- **Enforcement & eviction**: Valid entries apply their saved mark. When a device-policy version changes or a fallback grant is revoked, packets route to the transparent TCP stack so the listener resets the connection for policy re-evaluation (dropped when offline). LRU eviction drops only saved properties—the flow continues natively with its own mark and is no longer reset when fallback ends. First fragments cannot carry a mark or split across proxy paths, so fragments of proxy-owned, marked, or invalid flows are dropped.

### Handshake rules and concurrency

- A new outbound SYN picks a new decision; same-ISN retransmits retain it, and selecting a proxy deletes any old entry. A SYN-ACK answers an inbound handshake: it follows an existing entry if present and never creates one. Inbound flows need no entry.
- A fixed array of nonblocking, tuple-hashed atomic gates serializes handshake decisions and RST cleanup. Contention drops the affected handshake packet for TCP to retransmit without spinning or blocking established data. Both the gates and `tcp_flow_map` survive reloads and are pinned across process replacement; userspace runs no per-flow timers or tuple deletes.

### Close and half-close behavior

- The transparent listener sets negative `TCP_LINGER2` to avoid lingering `FIN_WAIT2` sockets after dae's FIN is acknowledged (not a guarantee that every closing socket vanishes within a fixed bound).
- Clients may send FIN before payload and still receive a response. Ordinary relays start the half-closed idle limit at the first read EOF even if forwarding FIN blocks. When an upstream cannot half-close, ordinary TCP and HTTP/1 Upgrade tunnels allow up to **10 seconds** for reverse copying to finish. A pooled DNS/TCP upstream's EOF stops admission without discarding queued complete responses.
- When retiring a QUIC connection, dae waits up to **5 seconds** for bidirectional stream credit to recover (a hint, not an application receipt—peers may also raise concurrency limits post-handshake).

## Normal stop and unexpected exit

**Normal shutdown**: Drains userspace and removes all dae host attachments, pinned state (including obsolete map pins left by older versions), and internal network resources. There is no offline daemon and no separate unload command. Once removed, normal host routing resumes (mark-dependent connections may need to reconnect), a subsequent cold start starts clean, and an instance lock prevents concurrent daemons.

**Unexpected exit (e.g. `SIGKILL` or a daemon goroutine panic)**: Skips cleanup and leaves pinned programs plus `tcp_flow_map` behind. The exit hook marks the runtime offline, and a small fallback datapath keeps applying valid entries and marks. Proxy flows end with the process's sockets and must reconnect; pending proxy setups drop; unowned packets stay native.

`unexpected_exit_behavior` governs new managed outbound lifetimes while offline:

| Mode | Behavior | Tradeoff |
| --- | --- | --- |
| `bypass` (default) | Bypasses all old routing, block, DNS/MITM capture, and destination-rewrite rules; new TCP handshakes and UDP sources keep original marks with fallback token `0` | Prioritizes availability, but can expose traffic normally proxied or blocked |
| `block` | Rejects new managed outbound lifetimes while preserving native traffic and inbound replies | Prevents leaks without turning dae into an inbound firewall |

Offline boundaries and recovery invariants:

- A UDP source owned by a proxy binding or live proxy cache cannot escape by switching its destination to DNS. Offline fragments lacking lifetime identity are conservatively dropped. This setting is independent of `no_connectivity_behavior` and never runs the old rule interpreter to pick a replacement group.
- **Distinct runtime states**: `starting`, `online`, and terminal `offline` are separate. Startup never activates crash bypass, and an offline runtime can never publish another generation. A new process takes over compatible crash-retained links and turns online only once listeners and its routing generation are ready; exiting earlier leaves those links intact under `unexpected_exit_behavior`. Only sockets owned by the explicitly registered daemon process get the bootstrap exemption (matching socket marks do not; exit revokes registration).
- **Private UDP timer pins & monotonic token counter**: The two UDP maps holding BPF timers use private, per-runtime pins (a program reference alone does not hold the userspace reference BPF timers require), keeping UDP usable after a crash. A cold runtime creates fresh UDP caches rather than adopting old group IDs, and unreferenced timer pins are reclaimed at lifecycle boundaries rather than by per-flow GC. A pinned monotonic counter stops fallback token reuse across crashes (the live set is process-local, so cold takeover may end old interruptible grants); normal cleanup removes the counter only after all older grants and attachments are gone. Interface/host teardown and LRU pressure can still interrupt flows—crash retention is best-effort.

## Configuration and plugin handover

Persistent ingress loops dispatch setup work to the generation tagged in the handoff. Normal routing replacement gives the old generation a **30-second** setup grace period before stopping setup and draining remaining MITM/DNS work. Preparing the next routing candidate waits for prior retirement, bounding configuration resources to at most two live generations.

Publication order for both full routing replacement and in-place service replacement follows plugin instance ownership:

- **Reused instances**: Workers keep running. When every instance is unchanged, old protocol hosts drain asynchronously without delaying publication.
- **Rebuilt instances**: Waits for earlier control planes and protocol hosts to retire, pauses new admission, drains the current old host, and finishes final persistence before activating the successor. Waiting callers honor their contexts; activation failure wakes them with an error. Workers shared with the successor stay active throughout.
- **Atomic admission**: Selecting a host and registering work run inside one short lock. DNS requests and TCP/QUIC connections keep that admission until completion; already-admitted work finishes on the old host without hitting the new admission barrier (including auxiliary HTTP, internal DNS, and post-rewrite routing).
- **MITM owner transfer**: MITM route preparation hands over one owner bundling admission, upstream planner, and any retained dialer. TCP and QUIC release it on setup failure or protocol end (QUIC construction also cleans up on packet-budget rejection). Routing parameters carry only routing data—never lifetime ownership—and receive the admitted DNS-address policy explicitly.
- **Per-generation ownership**: Each routing generation owns its protocol host, routing policies, outbounds, and connection drain together. Rebuilt instances activate only on the new generation after the old host finishes draining; late TCP/QUIC setups (including ordinary TCP setup querying the host's DNS-address policy) and DNS requests needing old-host admission fail with `net.ErrClosed` even inside the 30-second grace period so clients retry on the new generation. Reused instances keep their old protocol host and normal grace period; new instances never run with an old generation's routing or outbounds.
- **Aborting replacement**: Interrupts setup admission and wakes retired hosts (even those already inside `Close`), keeping the abort callback registered throughout retirement. After securing shared worker ownership, the current old host cancels immediately without graceful drain delay, though final cleanup and persistence still finish before the successor starts.
- **No rollback on terminal failure**: If final flush or successor activation fails after closing the old instance, dae cannot roll back and executes terminal cleanup instead.

Ordinary TCP relays and UDP sessions keep their selected resources independently; late connection-policy leases from an old group follow its successor's policy. Suspend, shutdown, and abort terminate connections and release kernel return paths through `Runtime`.

For the embedding and persistence contract, see the [plugin lifecycle and storage documentation](../../../component/plugin/README.md#lifecycle).
