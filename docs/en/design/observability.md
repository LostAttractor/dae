# Observability Architecture

This document describes the architecture, package boundaries, state models, and performance invariants of dae's runtime observability, GeoIP resolution, L7 inspection, and TLS key logging subsystems. For usage and configuration, see [Runtime Observability, L7 Inspection, and TLS Key Logging](../configuration/observability.md).

## Package boundaries

Observability preserves dae's dependency boundaries enforced by `make check-boundaries`:

| Package | Responsibility | Boundary constraint |
| --- | --- | --- |
| `api` | Wire DTOs (`api/observe.go`) and schema checks against `docs/api/observe.json` | Go standard library only |
| `api/client` | Typed Admin REST, keylog export, and `POST /api/moon/stream` SSE reader | Imports `api` + stdlib only |
| `client/cli` | Shared `observe` CLI commands (`dae` and `dae-client`) | No daemon or `control` imports |
| `internal/apiserver` | `ObserveStore` interface, Admin-only HTTP handlers, and reload-safe `PrepareStream` | Imports `api` only; never imports `control` |
| `pkg/geoip` | Zero-copy `mmap` MMDB engine, offset cache, `geoip.dat` radix fallback, country centroids | Used by `control` and the daemon plugin runtime |
| `common/keylog` | Process-lifetime TLS keylog manager (rotating `0600` file + zeroed in-memory ring) | Outbound dialers and plugins receive only stdlib `io.Writer` |
| `component/mitm` | `FlowObserver`, dynamic `InspectConfig`, plugin mutation trace, WS/gRPC frame taps | Never imports `control`, `plugins/`, or `internal/apiserver` |
| `control` | Process-lifetime observability hub, filter DSL, multi-window aggregator, topology builder, eBPF telemetry readers | Implements `apiserver.ObserveStore` without importing `internal/apiserver` or `web` |
| `web/src/observe` | Lazy-loaded Admin-only `#observe/*` workspace under strict `style-src 'self'` CSP | The shell checks access first. Authorized Overview and Observe views load the shared metadata collector on demand. |

## eBPF fast-path telemetry invariant

**Direct and blocked traffic is never diverted to userspace for observation.** Only fixed-size metadata records cross to userspace through BPF ring buffers and maps.

### Runtime-toggleable flags and exact `rule_id` propagation

- Mutable BPF settings (`observe_flags` and `observe_rate_limit`) control event admission. With both observation flags off, new connections skip ring writes and SNI sampling. Established TCP connections consult the sampler only while a handshake is pending.
- `OBSERVE_ROUTE_LOG` admits text route decisions independently. `OBSERVE_FLOW_EVENTS` admits new flow telemetry. Disabling kernel capture during an active session uses `OBSERVE_DRAIN_FLOWS` to finish counting previously admitted flows. The last flow consumer releases per-flow accounting, including close events. The kernel compares each connection's opening time with the current session boundary so reconnecting cannot resume an old cookie. Coverage begins when the ring reader and the kernel gate are both active. Failures are available in `kernel_flow_events_error`. The shared reader stops when it has no consumers.
- Compiled `route_rules()` passes the matched rule's start index in BPF register `R5` to `route_apply(..., rule_id)`, storing `__u16 matched_rule` (`0xFFFF` for none/fallback) in `struct route_state`. Userspace rule matching mirrors the same index so both kernel and userspace flows carry exact rule attribution (`generation`, `policy`, `rule_id`, `expression`, `sources`) captured at decision time.

### Per-flow byte accounting and close summaries

- `flow_events` (`BPF_MAP_TYPE_RINGBUF`) emits padding-free 160-byte `struct kernel_flow_event` records (`OPEN`, `CLOSE`, `BLOCK`) with `flow_id`, timestamps, byte totals, duration, 5-tuple, `pid`/`pname`, `mac`, `ifindex`/`physinif`, `dscp`, `mark`, `rule_id`, and `close_reason`. One sequence assigns unique IDs across CPUs and routing generations. The kernel reserves ring space for OPEN before publishing its ID to the connection map.
- An admitted kernel-direct TCP/443 telemetry open can produce one 272-byte SNI record with its flow ID, generation and visible hostname. The reader updates the corresponding active or retained flow, including when several names share an IP. Journal-only opens skip handshake sampling.
- **TCP (`tcp_flow_map`)**: `struct tcp_flow_state` is cache-line sized (64 bytes, carrying `flow_id`, `start_ns`, `upload_bytes`, `download_bytes`, and close flags). Upload and reply paths update byte totals with lock-free atomic increments (`__sync_fetch_and_add`). RST or bidirectional FIN atomically sets `CLOSE_EMITTED` once and emits a `CLOSE` event with final byte totals and duration.
- **UDP (`udp_conn_state_map`)**: `struct udp_conn_state` tracks per-association `flow_id`, `start_ns`, and byte counters. Existing `bpf_timer` expiry callbacks emit `CLOSE` right before deleting the entry, requiring zero extra kernel timers. Userspace also checks published TCP and UDP flow IDs by tuple in the shared connection maps to recover missing closes, including when a retired UDP timer can no longer reach its reader.

### Dynamic `mitm.inspect` eBPF capture gate

Because production `route_rules()` is JIT-compiled eBPF bytecode, runtime `PUT /api/moon/inspect` updates data maps rather than recompiling BPF programs:

1. With `mitm.enabled`, the compiler adds a capture rule that checks the destination and port in `inspect_targets_map` before consulting the HTTP client policy. The rule preserves the selected route.
2. The inspect table projects literal addresses and retained DNS answers into per-address port masks. Ordered exclusions apply to each known name. Shared addresses can match any eligible name, with final admission against the observed HTTP or TLS host. A wildcard on a port with a preceding domain exclusion requires a known candidate on that port.
3. Runtime updates publish a complete table through one map replacement. Inspect candidates have their own capacity, so enabling inspection cannot evict entries from the routing domain map or consume its userspace DNS budget.

## GeoIP lookups

Observe and the plugin runtime use `pkg/geoip.Engine` with separate database settings and lifetimes. Observe prefers City databases during discovery and reads coordinates, city names, country and ASN. The plugin service opens its databases on the first public IP lookup and prefers Country databases. With only a country code, Observe can place the country on the map using its centroid.

The engine caches decoded MMDB records by data offset. Reload reuses unchanged files and publishes the new readers together under a write lock, after lookups using the old readers have finished. When no primary MMDB is available, the engine can load country prefixes from `geoip.dat`.

Routing compilation scans the requested MMDB fields in batches to expand rules into prefixes. Observe resolves outbound node hostnames separately in a rate-limited background worker with a TTL cache.

## Zero-duplicate stats and reload-safe streaming

### Multi-window aggregation

- `stats.DefaultStore` is the single authoritative source for process, network, outbound, node, device, and kernel-direct counters exposed on `/metrics`, `/api/status`, `POST /api/traffic/series`, and `POST /api/device/traffic/series`.
- The `1m` window projects `stats.DefaultStore`'s 12×5s history directly, while `stats.DefaultStore` itself rolls `15m` (90×10s), `1h` (60×1m), and `24h` (144×10m) rate rings inside `sampleTrafficAt` (plus a bounded 512-entry per-device rollup table) with zero duplicate hot-path counters.
- Unfiltered rate series come from `stats.DefaultStore.TrafficSeries` (`all` uses the 24-hour series). Unfiltered `global_bytes` uses exact Store counter deltas from whole sample intervals within the window, with the delivered time range and any missing counter intervals reported separately. The `all` window uses the process totals. Flow byte breakdowns, rankings, and filtered rate series use retained observations. The hub retains up to 65,536 flow increments and sets `window_bytes_incomplete` when the range may include discarded records or increments.
- Unified rolling time ranges (`1m`, `15m`, `1h`, `24h`, `all`) across flows, L7 exchanges, DNS queries, stats, topology, and SSE streams evaluate dynamically against the current timestamp on every query and tick (explicit `since`/`until` always take precedence), preventing time drift on long-lived streams.
- With the default `flow_history_size: 0`, `flows`, `stats` and `topology` subscribers share the active flow table and one reconciliation poller. The final subscriber releases the table, per-destination UDP accounting, flow count buckets and byte samples. Later kernel records and userspace updates from that session cannot enter a new session. Zero-retention stats return the last completion sequence at the flow-table snapshot. Tabs can add completed records up to that sequence, including delayed kernel closes, without counting an active connection twice. A positive capacity keeps collection running and retains completed flows in a bounded ring across reloads.
- Topology graphs (`source → policy → [mitm] → [outbound] → destination`) use `max_nodes / 4` as the default limit for each column and the separate WAN inbound group (24 each by default). Per-column limits (4–200) survive periodic SSE updates via `topology_max_nodes` and `topology_column_limits`.
- **Client identity & hostname normalization**: `ObserveHub` maintains a bounded `ipToMAC` cache (4,096 entries) populated from observed flows, DNS queries, and L7 exchanges, backed by a LAN neighbor table lookup hook (`ResolveClientMAC`) so orphan kernel `CLOSE` events recover the client's MAC before filtering and storage. Hostname reverse-lookup and `log_trim_domain_suffixes` trimming reuse `ControlPlane`'s shared `routeLogNames` cache and `shortName` logic across flows, DNS queries, and L7 client metadata.
- With positive retention, DNS history holds up to 4,096 responses indexed by answer IP. Flow correlation requires a successful, unexpired address answer for the same client before the flow opened. At zero retention, DNS events go directly to their subscribers.

### Reload-safe `POST /api/moon/stream` SSE

- The API validates the stream origin and administrator credentials while holding the plane lock, then releases it before reading the 64 KiB request body.
- Streams survive routing reloads while Moon stays enabled. Disabling Moon closes active streams. Remote streams close when the administrator key, Web origin policy, or TLS identity changes. A cookie-authenticated stream also closes at session expiry.
- The SSE handler clears `http.Server.WriteTimeout` via `http.NewResponseController(w).SetWriteDeadline(time.Time{})`, enforces a server-wide concurrency cap (`MaxConcurrentObserveStreams = 32` preserved across reloads), flushes every JSON frame immediately, and emits periodic `: keepalive` comments.
- Equivalent topology subscriptions share a graph built at most once per second in steady state. Hidden policy columns use source edges aggregated directly from the observed flows. A flow snapshot sets `flow_snapshot_active_complete` when it includes every matching active flow. The browser can reconcile active rows from such a snapshot while preserving closed rows it received earlier.
- When a connection's SNI replaces a DNS hint, matching subscribers receive a `flow_update`. A subscription that matched only the old name receives `flow_remove` with the flow ID. A full subscription queue retries the removal by ID. A partial snapshot never invalidates unrelated rows. A subscriber that cannot drain its bounded correction queue disconnects.

## L7 inspection and TLS keylog architecture

### L7 `FlowObserver` and bounded capture

- `component/mitm` tests metadata demand separately from selective Inspect. A metadata subscriber observes exchanges already traversing the HTTP stack. Diagnostic headers, body previews and plugin traces require Inspect admission. At zero history capacity, stopping Inspect clears its bounded exchange store.
- `IngressMeta` (carrying `FlowID`, `RuleID`, `Generation`, `PID`/`Pname`, `MAC`, interface indices) and `UpstreamMeta` (recorded during upstream dial) correlate L3/L4 flows, L7 exchanges, plugin rewrites, and actual upstream dialers.
- For a request admitted by Inspect, `Host.chain` wraps each matched HTTP plugin to capture `L7PluginStep` diffs (URL/host rewrites, header add/modify/remove, body transform/replace, local response status, abort/error), bridging static `explain` traces with runtime script behavior.
- **Body sub-budget and lazy decoding**: Body capture reuses `plugin.Body.Observe` under a dedicated `membuffer.Budget` sub-budget so inspection can never starve Surge/plugin body rewrites or fail forwarded requests. Raw wire bytes stay compressed in the bounded L7 ring and are decompressed lazily with bounded output limits only when an administrator requests `GET /api/moon/l7/{id}/body`.
- **WebSocket and gRPC**: Upgraded `101` WebSocket tunnels attach a non-blocking RFC 6455 frame-header tap (tracking byte/frame counts and a bounded ring of recent frame summaries, falling back cleanly to raw counters on desync). gRPC streams attach a 5-byte frame header tap alongside EOF `Grpc-Status` / `Grpc-Message` trailers.

### TLS keylog manager (`common/keylog`)

- **Hot-path cost and live toggles**: New outbound TLS handshakes check the active leg before installing a key log writer. Existing sessions and dialer cache keys survive toggles. MITM upstream requests select a pool with a writer for their TLS target while the upstream leg is enabled. A writer checks the active leg on every callback, including calls from exchanges started before a toggle.
- **File hygiene and secret zeroing**: The optional file sink creates parent directories with mode `0700`, rejects symlinks with `O_NOFOLLOW`, and enforces mode `0600` via `fchmod` across rotations. The TLS callback adds validated NSS lines to a bounded queue for a single file writer. File changes and shutdown drain accepted lines in order. The writer zeroes its copy after the write attempt. The separate in-memory ring indexes handshakes by `ClientRandom`, `FlowID`, and `ConnID`, and zeroes buffered secrets on eviction, `Clear()`, disable-with-purge, or `Close()`.
- **Control-plane isolation**: `KeyLogWriter` is never wired into `internal/apiserver` or `api/client`.

## Web observability workspace

Pancake, the administrator workspace at `#observe/*`, loads on demand when `GET /api/session` returns `features.moon: true`. It queries the same Moon endpoints as the CLI.

- The authorized tab collects while the relevant view is visible and caches bounded flow, DNS and L7 summaries plus aggregate snapshots under the current administrator identity. On reconnect, streams deliver new events and REST can recover any retained records. Event IDs identify delivered frames. The server has no replay log. Opening an Inspector detail follows the selected exchange. Keylog controls expose recording status and the separate explicit export.
- **Live** (`#observe/topology`) combines topology, the L4/L7 log, the Inspector and capture controls. The `#observe/flows` and `#observe/inspect` links open Live with the flow and inspection presets. **Traffic & Map** (`#observe/traffic`) shows traffic series, geographic distribution and rankings. **Explain** (`#explain`) opens a separate diagnostic workspace.
- **CSP compliance**: Avoids inline `<style>` injection, `dangerouslySetInnerHTML`, untrusted HTML/SVG rendering, and Shiki/ECharts HTML tooltips to maintain zero violations under `default-src 'none'; script-src 'self'; style-src 'self'`.
