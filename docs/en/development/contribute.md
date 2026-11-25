# Contribute

Contributions are welcome — from clear bug reports and feature proposals to focused pull requests.

## Bug Reports and Feature Requests

Search existing issues first to avoid duplicates. If nothing matches, open a new [issue](https://github.com/LostAttractor/dae/issues/new/choose).

## Code and Local Verification

Core, CLI, outbound protocols, the config parser, and first-party plugins all share the root Go module and release version. Include contract changes and all affected first-party consumers in the same pull request.

Before starting a large PR, open an issue to align on requirements and design. All CI checks must pass before merge.

### Everyday Test Commands

Copy `plugins.cfg.example` to a local `plugins.cfg` and uncomment optional first-party plugins to test the full selection.

| Goal | Command | Notes |
| --- | --- | --- |
| Full Go suite (QuickJS) | `make test` | Covers core, `pkg/outbound`, parser, and first-party plugins |
| Full Go suite (Node.js) | `make test SURGE_RUNTIME=nodejs` | Tests the Node.js Surge backend |
| Fast cross-package pass | `make test TEST_ARGS=-short` | Skips long Linux TCP timer tests; use full `make test` for direct TCP, retransmission, or socket options (zero-window regression must survive the former 30 s timeout) |
| Lightweight client deps | `make client-test` | Verifies CGO-free API/CLI boundary |
| Privileged eBPF tests | `make ebpf-test` | Requires root |
| Documentation checks | `pnpm install --frozen-lockfile && pnpm run test-doc-tools && pnpm run markdown-lint && pnpm run check-broken-link` | Run from repo root; commit manifest and lockfile together on dependency changes |
| Frontend tests | `make -C web test` | During iteration, [select checks for the affected behavior](../../../web/README.md#browser-checks) |

The full Go suite needs delegated cgroup v2 memory for Surge `jq` and Node.js resource-limit tests. See the [temporary service procedure (Chinese)](../../zh/development/testing-and-performance.md#go-与解析器测试).

Test affected Go packages first during iteration, and omit `-count=1` unless you need a fresh run so Go can reuse cached passing results. See:

- [Build guide](../user-guide/build-by-yourself.md) for parser generation, third-party forks, and external plugin workspaces.
- [Testing and performance guide (Chinese)](../../zh/development/testing-and-performance.md) for DNS registry tests, direct activity benchmarks, and KVM kernel checks.
- To compare the generated router with the reference interpreter, build `go test -c -o /tmp/dae-routing.test ./control` and run `sudo /tmp/dae-routing.test -test.run '^$' -test.bench '^BenchmarkKernelRoutingCodegen' -test.benchtime 100ms -test.count 3`. Both use the same rules and private maps. Port trials and domain misses use TCP SYNs. Domain HIT and MAYBE trials time IPv4 first fragments, which are dropped when routing selects a mark or proxy handoff. The benchmark checks the timed tuple's route and mark outside the timed interval and verifies that neither a flow nor a proxy handoff was cached. Compare packet time, verifier work and classifier JIT size separately.
- Direct `go test` uses the BPF object generated at build time; no runtime tool paths are needed.
- [Queueing goals and validation](queueing-tests.md) for matched queueing benchmarks and ablation checks.

### Measure local processing throughput

Run the installed daemon binary on an idle device to estimate its processing capacity assuming an immediately available source and sink. The workloads use memory and require no network peer, running daemon or root access.

```sh
dae benchmark
dae benchmark vmess --parallel 1 --duration 3s
dae benchmark tuic
dae benchmark mitm
```

With no argument the command runs every profile. Each row has a fixed payload size and direction. Compare rows with the same cipher or JavaScript runtime. Encoders consume plaintext. Decoders replay wire data prepared and checked before timing.

| Profile | Measured client-side work |
| --- | --- |
| `relay` | Copy a resident 1 MiB payload through dae's userspace relay and discard the output. |
| `http` | Relay 1 MiB through an established HTTP/1.1 CONNECT tunnel. The `x/net HTTP/2 DATA` rows measure only the `golang.org/x/net/http2` framer, writing or parsing a 16 KiB frame. Use a configured HTTP/2 outbound below to exercise the CONNECT transport used by your Go build. |
| `socks5`, `trojan` | Relay 1 MiB through the established TCP wrapper, or encode and decode a 4 KiB UDP payload with its destination. |
| `ss`, `ss-stream`, `ss2022` | Classic SS AES-128-GCM records, AES-128-CFB stream or SS2022 AES-128-GCM records. Each direction processes 1 MiB. |
| `ssr`, `vmess` | SSR `auth_aes128_sha1` framing over AES-128-CFB, or VMess AES-128-GCM body records with length masking and padding. Downloads for `ss`, `ss-stream`, `ssr` and `vmess` initialize the reader once per 1 MiB replay. |
| `vless`, `vless-encryption`, `vless-vision` | Established VLESS TCP relay, native AEAD records, or the first 16 KiB of Vision padding and unpadding. The encryption rows name the cipher selected by the client, AES-256-GCM on devices with AES-GCM hardware support and ChaCha20-Poly1305 elsewhere. The Vision row measures startup processing. |
| `anytls` | Send 16 KiB in established PSH frames, or parse and dispatch the frame to a stream and read the payload. |
| `hysteria2`, `tuic` | Fragment a 4 KiB UDP payload with a fixed 1,200-byte carrier limit, or parse and reassemble the four fragments. |
| `juicity` | Encode or decode the address, length and 4 KiB payload on an established UDP-over-stream path. |
| `mitm` | Rewrite and verify a 256 KiB text response. The row names the active Surge runtime (`quickjs` or `nodejs`). Node.js builds require Node on `PATH`. When no usable cgroup v2 `memory` delegation is available, the benchmark uses the V8 old-generation limit and reports the fallback on stderr. |

Each row reports the median and range of three timed samples after warm-up, in decimal Mbit/s of processed payload. By default each sample starts operations for one second and includes the time to finish outstanding work. Up to four flows run concurrently, depending on the available CPUs. Use `--parallel 1` for a single flow. Compare the same row, build and flags across devices, and keep the Node.js memory limit mode fixed. The figures exclude socket I/O, kernel splice, outer TLS and QUIC, and optional wrappers such as WebSocket or mux. Use the end-to-end benchmarks below to investigate queueing, flow control and interactions between layers under load. Their steady-state throughput samples follow connection setup.

### Loopback outbound and MITM protocol benchmarks

Run from the Linux development environment with submodules initialized. Generate the BPF objects for the control package on the first build. The defaults use loopback sockets and need no running dae service or attached BPF programs.

```sh
make ebpf
GOWORK=off go test -p=1 -tags=no_webui -run '^$' \
  -bench '^Benchmark(OutboundRelay|SmuxTCPRelayBulk|MITMSurgeResponse|MITMGRPCStream)$' \
  -cpu=4 -benchtime=512x -count=6 ./control ./plugins/surge ./internal/mitmtest
```

- **Outbound** covers direct TCP/UDP and Shadowsocks 2022 TCP by default. Each TCP iteration sends and verifies a 1 MiB echo through the userspace relay. UDP checks the source address and payload of a 1200-byte echo through the outbound association. Throughput counts both directions. `BenchmarkSmuxTCPRelayBulk` separately measures 4 MiB one-way uploads and downloads over smux + Shadowsocks 2022. CPU-ms/GiB includes the in-process peer.
- **HTTPS body rewrite** uses the same 256 KiB uncompressed response for HTTP/1.1, HTTP/2 and HTTP/3. Both legs verify the protocol and TLS. HTTP/1.1 pools connections, while HTTP/2 and HTTP/3 multiplex streams. A Surge script changes the first and last bytes, and the client checks every byte. The default backend is QuickJS. Use `-tags=no_webui,surge_nodejs` for Node.js and keep its memory limit mode fixed across comparisons.
- **gRPC** runs a server-streaming RPC over two HTTP/2 TLS legs. The plugin marks the request, and the client checks 32 ordered 1 KiB messages, successful completion and the final trailer.

`-p=1` runs the packages sequentially. Use `-benchtime=1x -count=1` for a protocol smoke test. For A/B measurements fix the operation count, backend, toolchain and CPU set, alternate revisions on an idle machine and compare their output with `benchstat before.txt after.txt`. The MITM benchmarks run up to four requests concurrently with `-cpu=4` and serially with `-cpu=1`. Parallel `ns/op` is elapsed time divided by completed operations. `B/op` counts Go allocations in bytes.

To locate allocations, add `-memprofile allocs.out` when benchmarking a single package and inspect the call stacks with `go tool pprof -alloc_space allocs.out`. The relay's `B/op` includes the in-process peer, so use the same peer implementation for both revisions. For MITM, `BenchmarkRepeatedBodySnapshot` compares buffer growth for 256 KiB and 300 KiB bodies. `BenchmarkScriptHTTPRequestBody` isolates text and Base64 input for script HTTP requests.

#### Selecting an outbound or plugin

Set `DAE_BENCH_OUTBOUND_FILE=/absolute/path/outbound.dae` to use the same outbound for `OutboundRelay/configured`, HTTPS and gRPC. Supply one native `node` section. For example, this uses an existing local SOCKS5 peer.

```dae
node {
  entry: 'socks5://127.0.0.1:1080'
}
```

List hops from entry to exit, including any per-node multiplex options. HTTP/3 requires UDP support along the path. For an off-host exit, set `DAE_BENCH_ORIGIN_IP` to a local address reachable by the exit. The echo and HTTPS origins listen on ephemeral ports at that address.

Run the same TCP and UDP workloads through the configured chain. The UDP case is skipped for outbounds that report no UDP support.

```sh
DAE_BENCH_OUTBOUND_FILE="$PWD/outbound.dae" GOWORK=off go test -tags=no_webui -run '^$' \
  -bench '^BenchmarkOutboundRelay$/^configured$' -cpu=4 -benchtime=1x ./control
```

The plugin benchmark loads instances in native `.dae` configuration order from the compiled registry. The command below runs the bundled Surge example. To supply a workload, set `DAE_BENCH_PLUGIN_SCENARIO=/absolute/path/case.json` and point its `config` at your test configuration (mode `0600`). HTTP cases also accept the outbound file above. [Example scenario](../../../internal/daemon/testdata/plugin-benchmark/http.json)

```sh
make plugins ebpf
go test -tags=no_webui -run '^$' -bench '^BenchmarkConfiguredPlugins$' \
  -cpu=4 -benchtime=8x ./internal/daemon
```

An `http` case can set the method, host, path, headers and body or `body_file`, and check the status, headers, full response body and `trailers`. Set `origin.echo_request_body` to `true` to observe a plugin's request body rewrite in the response. Custom gRPC messages can use HTTP/2, framed binary files and a `Grpc-Status` trailer. A `dns` case uses the host's exchange and observation interfaces and can check `rcode`, `answer` and `expect_cached`.

By default the expected effect must differ from the plugin-free control. Set `allow_passthrough: true` inside `http` or `dns` for observation or passthrough cases. Use local files for plugin resources and loopback IP addresses for helper services. Kernel routing and device events require separate system tests.

## Pinned Kernel State and ABI

Ordinary restarts reuse compatible canonical bpffs pins; in-process reloads share the `Runtime`'s maps. See [connection lifecycle](../design/connection-lifecycle.md) for full state transitions.

### Pinned BPF Maps

| Map | Type | Key / Value | Role |
| --- | --- | --- | --- |
| `tcp_flow_map` | LRU hash | 40 B / 32 B | Native TCP flow properties |
| Atomic gate array | Array | 4 B / 8 B | Atomic gate paired with `tcp_flow_map` |
| `socket_owner_map` | Socket-local storage | 4 B / 20 B | Socket owner `pid` / `pname` |
| `daemon_identity_map` | Array / hash | 4 B / 8 B | Explicitly registered daemon identities |
| `fallback_sequence_map` | Array | 4 B / 8 B | Monotonic fallback token issuer |
| Device-policy maps | Outer / inner | — | Device connection-policy epochs |

### Fixed Binary Layout Contract

Metadata checks cannot detect same-size semantic changes, so `TestPinnedMapABI` and fixed-byte fixtures validate this layout independently of generated Go structs:

| Structure | Field | Offset | Meaning |
| --- | --- | --- | --- |
| `tcp_flow_state` (32 B) | `route_epoch` | 0 | Device connection-policy epoch |
| `tcp_flow_state` (32 B) | `mark` | 8 | Saved packet mark |
| `tcp_flow_state` (32 B) | `fallback` | 12 | Fallback token (`0`: not tied to a revocable generation, does not prove explicit direct; `1`: always invalid; others: unique non-reused group grants — no `PERMANENT` token) |
| `tcp_flow_state` (32 B) | `syn_seq` | 16 | Initial SYN sequence number |
| `tcp_flow_state` (32 B) | `explicit_direct` (`u32`) | 20 | Explicit-direct evidence (`0` cannot prove direct routing in `STOPPING`) |
| `tcp_flow_state` (32 B) | observation origin (`u8`) | 24 | Independent traffic observation origin |
| `routing_result` (40 B) | explicit-direct byte | 31 | Explicit-direct evidence |
| `socket_owner_map` (20 B) | `pid` / `pname` | 0 / 4 | Process ID (`u32`) and 16-byte process name |

### Pinned Lifecycle Guarantees and Test Isolation

- **Selective replacement**: A capacity mismatch replaces only that map. Replacing an incompatible flow map drops saved marks and fallback constraints, not the connections themselves.
- **What pins do not preserve**: Keeping kernel state does not preserve userspace relay sockets; process-local fallback generations can still end on cold restart.
- **Test coverage & isolation**: Persistent kernel lifecycle and native NAT tests (IPv4/IPv6 local sockets, local DNAT, LAN forwarding, concurrent SYN vs. delayed SYN-ACK) run in disposable network/mount namespaces with private bpffs and `/run`, starting only their own helper processes. Never touch a running daemon's pins or kill unrelated processes.

### Table Capacity Snapshots

- Status reads hash/LRU occupancy from the kernel's element counters. The optional BPF iterator queries only control-plane-selected map IDs; it never walks flow entries, refreshes LRU entries, or counts packets.
- Per-CPU sums are sampled (non-transactional under concurrent churn). Array rows report compiled instruction or LPM-map slots, not preallocated array cells.
- Userspace UDP rows read source, packet-resource, and reply-socket admission budgets once per shared resource; opening and closing reservations stay charged until released by their admission owner.
- Occupied entries are not active connection counts, and failed reads report unavailable (never an empty table). Tests use private small maps and pool fixtures.

## Process Replacement Tests

Process replacement is a restart with fail-closed protection, not an atomic or lossless handoff. Pre-Block failures keep the old service running; post-Block failures retain fail-closed guards until successful recovery. See the [process replacement design (Chinese)](../../zh/design/process-replacement.md) and [DNS persistence](../configuration/dns.md#persistence-and-diagnostics) for the complete architecture.

### Key Invariants Verified by Tests

- **Private maps vs. canonical pins**: Only replacement and guard recovery create private business maps; successful commit explicitly publishes canonical pins. Userspace TCP/UDP relay sockets, fallback leases, and private connection state never migrate across exec.
- **Guard bundles & UDP timers**: Each bundle under `/sys/fs/bpf/dae/guards/<link-id>/` holds its ingress link, `udp_conn_state_map`, `udp_routing_cache_map`, generation-local socket-owner writer links, exit hook, and `daemon_identity_map`. Only UDP uses timer maps, and kernel timers require a map FD or map pin (a link→program→map reference alone stops expiry GC). Reusing a pin name must not update an old identity writer to a new program, and recovery verifies coverage of every old capture hook before releasing guards.
- **TCP & `STOPPING` behavior**: TCP hands off from a short-lived setup entry to the real accepted socket; SOCKHASH is optional acceleration falling back to proxy netns socket lookup, and `tcp_flow_map` LRU eviction never closes connections. Under `STOPPING`, captured, uncertain traffic, and non-first fragments are rejected; existing explicit-direct traffic may continue through a single old guard, but private old/new maps do not share direct evidence — tests must allow direct pauses during guard overlap and post-Block failure while still blocking captured/uncertain traffic. In `ONLINE`, unknown non-SYN packets are native.
- **Handoff & strict input replay**: Both sides require matching `handoff.Protocol`. The sealed handoff description memfd is capped at **64 KiB**; the separate raw-input memfd (created by parent, written and sealed by target via `ExtraFiles`) caps each input or resource group at **128 MiB** and the full archive at **512 MiB**. Strict replay covers config bytes, include/glob selections, asset locations/bytes, and complete resource-cache groups (including failures, fallbacks, and skipped subscriptions). `ErrInputRecording`/`ErrInputReplay` are fatal and must never fall back to live I/O or skips.
- **Process identity & startup order**: Before initialization, startup restores the thread-group leader's `/proc/self/comm` so `pname()` routing survives FD-based exec. `KernelProcessID` uses a short-lived map-free BPF probe so kernel TGID matches socket owners even inside PID namespaces; preflight uses the old daemon's logical PID/pname for routing while granting temporary `replacement_pid_map` exemption to the helper's real kernel TGID (revoked before `Wait`, and also cleared on exit). Formal startup installs minimal host socket-owner hooks before proxy sockets, compiles userspace routing, then binds business BPF and restores `DomainRegistry` once in `PrepareKernel` after the old writer flushes. On validated sealed exec resume, `Run` skips repeating `CheckKernelFeatures` already passed by the target ELF, while still running plugin `Configure`/`Preflight` and loading business BPF.
- **Readiness & shutdown ownership**: `settings.Open` runs once after exec. `CommitReplacement` prepares/applies client exports, installs hooks, starts plugin workers, enables Registry persistence, creates `replacement_pending` before replacing canonical pins, releases old guards, and enters `ONLINE`. `ConfirmReady` validates attachments while interfaces remain frozen and sends `READY` within the original deadline before transferring cleanup ownership (late `READY` failures re-block and terminate; post-commit redundant bundle, unreferenced timer-pin, and backup cleanup failures log warnings, while state/topology validation and pre-commit guard-retirement errors stay fatal). `Startup` owns the single 15-second shutdown watchdog from before config I/O through `Run` (ELF loading and package init remain outside daemon watchdog scope).

### Test Suites and Commands

| Suite | Scope | Privileges |
| --- | --- | --- |
| Handoff & daemon lifecycle | Different/same-ELF self-exec, stable PID/starttime, fresh heap, FD whitelist & CLOEXEC, sealed memfd checks, stop-signal barrier, multi-thread child reaping, PID-exemption revocation before reaping, virtual-time lifecycle budget | None |
| Registry & settings recovery | Single-writer final Registry append/compaction/projection without baseline rebuild, no write-back on early close, staging retention on projection error, final settings preservation and corrupt-settings rejection | None |
| Surge lazy store | Lazy load/creation skipped through construct/non-store scripts/`Close`, pre-access sharing, atomic replace, bad JSON/FIFO failure & repair, cross-process merge, flock/gate deadlines | None |
| Systemd exec primitive | Transient `Type=simple` / `Type=notify` (`NotifyAccess=main`, `Restart=no`, `KillMode=control-group`) units: stable MainPID/starttime, preserved env/args, child reaping, `RELOADING` → `READY`, normal stop, `Result=signal` on SIGKILL | Root (no BPF) |
| End-to-end replacement | Full isolated replacement with private WAN veth + upstream HTTP subscription server (see below) | Root |

```sh
# 1. Handoff & daemon lifecycle
go test -race ./internal/daemon ./internal/handoff

# 2. Registry & settings replacement recovery
go test -race -tags=netgo,osusergo,trace ./control \
  -run '^TestReplacement(OpensFinalSettings|RejectsInvalidInitialSettings|RestoresFinalRegistry|RegistryCloseBeforePersistence|RegistryProjectionFailureKeepsStaged|RegistryRejectsClosedPlane)$' -count=1

# 3. Surge lazy persistent store (add -tags=surge_nodejs for Node.js, keeping CGO_ENABLED=1)
CGO_ENABLED=1 go test -race ./plugins/surge \
  -run '^(TestRuntimeStore|TestRuntimePersistentStore|TestRuntimeRetiredStoreIsReleased|TestConfiguredStore)' -count=1

# 4. Systemd exec primitive (no BPF)
go test -c -o /tmp/dae-handoff.test ./internal/handoff
sudo python3 -I scripts/test-exec-systemd.py /tmp/dae-handoff.test

# 5. End-to-end replacement with private WAN
sudo python3 -I scripts/test-process-replacement.py "$PWD/dae" --wan
```

Additional unit and privileged kernel tests cover:

- **Input replay & plugin host (no root)**: Frozen config/subscription/module replay after deleting sources and stopping servers, static plan compilation without business BPF or live plugins, factory order/rollback, and one-time snapshot FD ownership transfer.
- **Privileged kernel tests (`DAE_TEST_ISOLATED=1`)**: Run each in a fresh process with root, isolated PID/network/mount namespaces, private `/run`, and private bpffs. They cover guard bundle pin references & UDP timer GC, failed recovery pruning unused timer pins without expanding required hooks, pre-Block 409 vs. post-Block failure guard retention, temporary old WAN socket-owner hook retention, export prepare/partial-apply/after-apply failures, `READY` success/failure/cancellation, interface-freeze ownership transfer, and the 15-second pre-`Run` shutdown watchdog.

## UDP conntrack and replacement tests

UDP retains `udp_conn_state_map`, `udp_inbound_pending_map`, bindings, routing caches, and timers. Host-namespace conntrack (CT) supplies the direction evidence needed to restore inbound replies in a fresh private generation:

- **Direction rules**: Only `CT_ORIGINAL` creates inbound pending state, and only `CT_REPLY` restores inbound replies. LAN ingress looks up the packet's forward tuple in the default CT zone; local WAN egress reads attached CT (handling NAT-translated packets). Missing/expired CT and `NOTRACK` never prove direct or inbound traffic; without valid system CT, inbound continuity across replacement is not guaranteed.
- **Synthetic relay replies**: `DAE_REPLY_MARK` marks a synthetic reply, not connection direction. WAN synthetic replies must match an existing host CT `REPLY` entry before reinjection — late replies with missing or mismatched CT are dropped instead of creating reverse CT. LAN synthetic replies go straight to LAN egress and do not need host CT.
- **Startup/replacement preflight**: Exchanges real IPv4/IPv6 loopback UDP packets in the serving host namespace and verifies `ORIGINAL`/`REPLY` with an unattached BPF probe (testing lookup/release, options ABI, verifier support, and live tracking without attaching loopback TC, changing firewall rules, or flushing CT). Missing CT support fails startup or replacement preparation with family/stage-specific errors. Loopback success does not guarantee interface-specific `NOTRACK`, custom zones, or future firewall edits; normal runtime lookup misses still follow routing admission.

### CT and End-to-End Fixture Coverage

- **Host CT preflight (`TestHostConntrackIntegration`)**: Private network namespaces covering enabled tracking, no tracking, `NOTRACK`, and a non-default zone. Startup fixtures enable CT explicitly instead of bypassing the production check.
- **UDP CT replacement (`control/kern/tests`)**: Isolated router/LAN/WAN endpoints with real CT covering IPv4/IPv6, outbound reply-first/client-first ordering (with and without SNAT), first local inbound reply after replacement (with and without DNAT), `REDIRECT`, non-exemption for other destinations on the same socket, and rejection of CT-less, reply-marker-only, or `NOTRACK` exemptions.
- **Relay non-CT-creation (`TestUDPRelayDoesNotCreateInboundConntrack`)**: Uses production Netkit/veth paths (LAN/WAN, IPv4/IPv6), deletes only the fixture flow's host CT, injects a synthetic reply, and verifies WAN drops it, LAN delivers directly, no reverse CT appears, and the next client packet is still captured. Requires `DAE_TEST_ISOLATED=1` and isolated namespaces/bpffs.
- **End-to-end replacement (`scripts/test-process-replacement.py`)**: Requires root, Python 3.12+, `iproute2`, `nftables`, and `util-linux`. Adds a minimal `nft` CT state rule only inside its private host namespace. Verifies single resident daemon process, stable PID/starttime/exe/lock inode, new `StartedAt`/startup log across real and forced same-ELF execs, preflight rejection keeping old API/traffic alive, uncached subscription prefetch before Block followed by strict replay after deleting local files and stopping servers, Block DNS denial (API may return 503, time out, or disconnect while only listener FDs survive exec), post-Block invalid-settings/occupied-port failure keeping guards and exports intact, idle TCP RSTs, listener reuse/port changes, stable FDs, and repeated SIGKILL cold recovery.

Run with `--wan` to exercise daemon identity across a real private `wan0` veth and `upstream` namespace (verifying uncached WAN prefetch before Block, zero extra requests on exec replay, and that ordinary PIDs remain blocked for that same destination across every phase):

```sh
sudo python3 -I scripts/test-process-replacement.py "$PWD/dae" --wan
```

Both modes use isolated local networks only. See the [test procedures (Chinese)](../../zh/development/testing-and-performance.md#进程热替换) for full details.

## Replacement Measurements

### Timing Stages

Keep these intervals separate when reporting replacement latency:

| Metric / Log field | Scope | Notes |
| --- | --- | --- |
| First full `Restore` | Validation, journal replay, expiry GC, rule matching, BPF projection | Not just file read time |
| `Replacement inputs prepared` (`duration`, `bytes`) / `preparation_ms` | Parent prefetch start through sealed-archive validation, exemption revocation, and `Wait` | Includes target startup, probes, reads/downloads, userspace prep, sealing, and cleanup |
| `Replacement datapath ready` (`cutover`) / `cutover_ms` | Final handoff description sealing through dataplane readiness | Includes API drain, Block, old shutdown, and post-exec init — not pure blocking time |
| Continuous DNS inter-arrival gap | Client-observed gap between replies | Includes scheduling, client timeouts, and reconnects; a suite-wide gap spanning failures/cold recovery is not a single handoff's duration |

### Memory and CT Overhead

- **Process-tree memory**: Sum `/proc/<pid>/smaps_rollup` `PSS` and `Private_Clean + Private_Dirty` across the entire daemon tree (including temporary preflight and plugin children). Report stable states, 20 ms sampled peak, sampling interval, process count, config, resource-cache state, and toolchain. Do not substitute main-PID RSS, minimal exec-fixture RSS, or isolated BPF-map memory for total memory.
- **CT lookup cost**: Fix rules, packet sequences, CPU, kernel, and toolchain, and report both kernel `bpf-ns/op` and real UDP latency/throughput.

## Pre-commit Hook

This repository uses [pre-commit](https://github.com/pre-commit/pre-commit-hooks) to lint commits locally:

```bash
pip3 install pre-commit
pre-commit install
```

## How to Make a Clean Pull Request

1. Fork the repository on GitHub, clone your fork (`origin`), and add the main repo as `upstream`.
2. Pull the latest `upstream/next` and create a feature branch from `next`.
3. Implement your change, add or update tests (`make test`, `make ebpf-test`), and update documentation as needed.
4. Squash commits cleanly with Git's [interactive rebase](https://help.github.com/articles/interactive-rebase) and write present-tense commit messages following the [commit message guide](commit-msg-guide.md) (describe what the commit does when applied, not what you did).
5. Push your branch to `origin` and open a pull request targeting `next`.
6. After merge, pull `upstream/next` and delete your merged branch.

## Re-requesting a Review

Use GitHub's built-in **Re-request review** button instead of pinging reviewers in a comment. See [GitHub docs: Re-requesting a review](https://docs.github.com/en/free-pro-team@latest/github/collaborating-with-issues-and-pull-requests/incorporating-feedback-in-your-pull-request#re-requesting-a-review).
