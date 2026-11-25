# Surge

The built-in `surge` plugin runs Surge scripts, focusing on HTTP request/response scripts in MITM flows. Each instance owns an ordered list of sgmodules, resource downloads, module rewrites, and the JavaScript bridge; HTTP/TLS serving and connection lifetimes belong to `component/mitm`.

User-facing guides and contracts:

- [Configuration guide](../../docs/en/configuration/surge-module.md)
- [Supported features (Chinese)](../../docs/zh/configuration/surge-module-support.md)
- [Script compatibility boundaries (Chinese)](../../docs/zh/development/surge-compatibility.md) (execution ownership, kernel passthrough, rule/event limits)
- [Common plugin contract](../../component/plugin/README.md)

## Code layout

| File / package | Responsibility |
| --- | --- |
| [`setup.go`](setup.go), [`config.go`](config.go), [`surge.go`](surge.go) | Plugin registration, config parsing, and top-level instance lifecycle |
| `module_*`, [`module_load.go`](module_load.go), [`module_dependencies.go`](module_dependencies.go) | sgmodule parsing, validated snapshot caching via [`resource.Cache`](../../common/resource/cache.go), and bounded dependency reads (scripts, Host sets, Map Local) |
| `handler_*` | HTTP request/response rewriting and script dispatch |
| `runtime_*`, [`runtime_vm.go`](runtime_vm.go), [`runtime_bridge.go`](runtime_bridge.go), [`runtime_http.go`](runtime_http.go) | VM contract, host call dispatch, async events, script HTTP client, Fetch redirects, and bounded decoding |
| [`execution.go`](execution.go) | Shared slot admission, metadata, limits, local `debug=true` refresh, and timing across HTTP, DNS, and background tasks |
| [`tasks.go`](tasks.go) | `cron` and `generic` background execution under the host's `Worker` lifecycle |
| [`notification.go`](notification.go) | Per-scope/script in-memory notification ring and JSON budget |
| [`metrics.go`](metrics.go) | Instance-level Prometheus collectors shared across connection-scoped engine copies |
| [`api`](api), [`client`](client) | Report types, [OpenAPI schemas](api/openapi.json), and engine-free CLI rendering and commands |

The [plugin host](../../component/mitm/host.go) supplies instance-scoped resource services. Automatic refreshes reuse remote resources until their next check; explicit reloads and refresh requests re-fetch them. `global.resource_cache` governs disk snapshots independently of the active in-memory resource set and schedule.

## Background tasks (`cron` and `generic`)

[`tasks.go`](tasks.go) executes `cron` and `generic` scripts via the host's `Worker` lifecycle and daemon-routed HTTP client, sharing execution slots and persistent storage with HTTP/DNS scripts. Manual and scheduled runs share `runTask`.

- **Execution scopes**: `generic` tasks run only on demand (omitted MAC always means local). `cron` runs once locally plus once per currently MITM-enabled LAN MAC when isolated (shared scripts run locally only). State and busy detection belong to the effective scope; all scopes share instance slots. Background HTTP uses daemon routing, not the selected device's routing identity.
- **Discovery and admission**: Local work requires no device discovery, global MITM, or CA, and is never delayed by slow or failed LAN discovery. Automatic discovery keeps at most one in-flight query and coalesces repeated ticks for a pending script. Device tasks are admitted only after batch discovery succeeds and recheck eligibility before running; execution timeout starts at admission (covering slot wait, revalidation, JS, and HTTP, not earlier discovery). Device targets need global MITM and a ready CA; explicit MACs need not be online, while `all`/IP/CIDR expand only over host-known LAN devices.
- **CLI and status**: [`client/scripts.go`](client/scripts.go) implements `list` (instance/module filters, JSON, local row first then MAC-sorted device rows for isolated scripts; counts/resolution use `(instance, module, name)`) and `run --mac` (isolated scripts only; shared scripts with MAC return `400`, malformed MAC `400`, disabled device or busy scope `409`, unavailable discovery `503`; acceptance reports `status.scope` and device-only `status.mac`). Status reads snapshots refreshed at activation, cron ticks, and manual triggers without discovery I/O; discovery failures mark idle device rows unavailable (or add module warnings) without touching local state, and confirmed removal of idle devices drops their in-memory counters.

## Persistent storage and MAC migration

Script persistence defaults to `store: true` at `BaseDir/plugins/<instance ID>/surge-store.json` (`store: false` is memory-only).

- **Isolation precedence**: Instance `isolate_lan` defaults to `true`, overridable in a named module block (`isolate_lan`) or per script (`script { name: 'script.name' isolate_lan: false }`), with precedence `script > module > instance` across HTTP, DNS, `cron`, and `generic` scripts independently of persistence. Names match exactly after argument substitution and condition filtering; missing, ambiguous, or duplicate overrides fail preparation. Policy changes rebuild the instance without altering download identity; unchanged descriptors allow reuse.
- **Bucket rules**: Local calls share the local bucket; isolated LAN calls use a host-confirmed direct MAC bucket (`unknown` reads `null`, writes/deletes `false`); disabled isolation routes all sources to the local bucket (intentionally sharing Cookies/tokens). Keys stay unchanged and shared across scripts/modules within a bucket (omitted key uses resolved script path). Capture and `cron` scripts must align on policy and scope. Policy changes never migrate, merge, or delete buckets; MAC reuse can inherit a bucket.
- **File format and lazy I/O**: One JSON file mapping buckets → keys → strings (64 MiB total, 4 MiB per value). Construction normalizes paths/symlinks without reading data; live runtimes share stores by normalized path via a weak cache. Non-storage scripts and `Close` never read/flush data or create dirs, JSON, or `.lock` files. First read or write loads the latest snapshot (first write preserves other keys). Invalid JSON, FIFOs, or access errors surface on read (or write returning `false`) without overwriting the bad file; repairing allows retry. Reads reuse decoded snapshots until file identity, size, or mtime changes; writes use a context-bounded cross-process sidecar lock, refresh-before-merge, and atomic replacement.
- **MAC migration**: `dae plugins surge store migrate OLD_MAC NEW_MAC --instance surge` (also in standalone `dae-client`) moves all keys in one device bucket via the admin API, rejecting existing targets (even empty) and active source/target runs across reload generations. Invalidates device DNS script caches; leaves local data, notifications, auth, routing, and task targets untouched. With `store: false`, moves runtime memory only; missing script runtime returns `503`. A `500` noting the migration was published means the move happened with unconfirmed durability (no auto-retry). See [usage and limits](../../docs/en/configuration/surge-module.md#migrating-data-after-a-mac-change).
- **DNS script cache**: Keyed by effective scope, script, domain, and plugin chain; `unknown` bypasses cache, while shared calls reuse local entries.

## Notifications

[`notification.go`](notification.go) keeps up to 50 messages per `(scope, mac, module, name, type)` under a 1 MiB conservative JSON budget per instance (counting scope/MAC bytes). Eviction drops the oldest entry from the longest history first (ties drop oldest overall). Reports include all retained messages regardless of log level and reset on reload.

- CLI text shows the latest 3 per scope/script; `surge status -v` and `plugins status -v` show all.
- Scope labels (`local`, `device`, `unknown`) reflect the effective bucket (shared LAN reports `local`; empty MAC never infers `local`; only `device` carries `mac`). MAC is never a Prometheus label.
- Console and notification log entries cap at 4096 UTF-8 bytes (`truncated=true` when trimmed).

## JavaScript runtimes (QuickJS and Node.js)

[`runtime_vm.go`](runtime_vm.go) defines the VM contract. Select the backend at build time (fixed across all instances in one binary):

- `make SURGE_RUNTIME=quickjs` (default): native adapter in [`internal/quickjs`](internal/quickjs) (requires cgo).
- `make SURGE_RUNTIME=nodejs`: Node.js adapter in [`internal/nodejs`](internal/nodejs) via the `surge_nodejs` build tag (excludes QuickJS/cgo; requires Node.js 22.13+ at runtime).

Both share the same bootstrap and Go host callbacks. Runtime preparation obeys the startup/reload context; each invocation uses its own context and deadline. Instances without scripts create no JS runtime.

### Node.js pool and cgroup v2 controls

- **Pool lifecycle**: Preparation prewarms one worker (no user scripts; failure rejects the candidate before publication). Preflight uses a disposable pool. Each invocation gets a fresh VM context; cancellation kills the leased process, and failed workers are discarded. Every 5 seconds, maintenance reaps excess workers idle for 60 seconds while keeping the most recently returned idle worker (active leases waiting on host I/O are kept). `Engine.Close` joins maintenance and releases the pool after draining or rollback.
- **Adapter layout**: Inside `internal/nodejs`, `pool.go` owns admission and reuse, `vm.go` owns invocation leases and host calls, `worker.go` configures Node and framing, and `pool_stats.go` owns idle maintenance and cached memory samples. Node and `jq` share `internal/processgroup` (backed by `containerd/cgroups`) for launch, pipes, cgroup placement, and retirement.
- **Isolation and limits**: Workers run with a minimal environment and Node's permission mode (`node:vm` is not a security boundary for hostile scripts). Configured `memory_limit` caps V8 old generation. With cgroup v2 memory delegation, each worker gets `memory.max = 2 × memory_limit + 64 MiB` and, where supported, `memory.swap.max = 0`; the parent pool gets `worker_limit × (capacity + 1)` to absorb delayed kernel charges from retired processes without stalling slot reuse (fixed headroom needs calibration per Node version/workload). Overlapping reload generations each have their own pool budget under the enclosing service's `MemoryMax`.
- **Delegation and cleanup**: With delegation, workers enter their cgroup at creation. Retirement kills the group, reaps the process, waits for descendants, and deletes the group. Cleanup failures pause new work and retry in the background (closing pools never resume). Kernel OOM kills are detected before group removal and may reflect worker, ancestor, or host memory pressure. When memory delegation or initial cgroup placement is unavailable, Node.js workers inherit dae's cgroup and retain the V8 old-generation limit. Each worker has a separate process group for cancellation and shutdown. Startup logs and runtime status report the fallback. The `jq` pool requires delegation.

## Metrics and status

[`metrics.go`](metrics.go) registers instance-level Prometheus collectors shared across connection-scoped engine copies (loaded rules, HTTP/DNS/cron/generic script outcomes and durations, slot waits/occupancy, rule matches, skips), independent of trace logging. See [metric definitions and examples](../../docs/en/configuration/metrics.md#surge).

Node.js pool counters, background RSS/PSS samples, and cached cgroup usage/peak/limit/OOM-kill stats appear in `dae plugins surge status`, `dae plugins status --verbose`, and JSON reports (core `dae status` and `status --recent` omit plugin runtime details). Collectors and queries read cached snapshots without process I/O; sample coverage and age flag partial or stale data.

## Body representation and decoding

HTTP plugins observe, snapshot, and replace bodies exclusively through `Body()` on the managed message (`Head` carries metadata only):

- Generic content decoding uses `component/plugin/codec` under the input `View`'s actual budget (including compression workspaces). `decodeBodyView` consumes and releases the input `View` even on error; callers close the returned `View` on success.
- Unsupported or corrupt encodings skip body-dependent scripts and replay the original body. Oversized request bodies still return `413`, and request cancellation propagates.
- `206` responses carry only a range, which shared `Body.Replace` rejects: Body Rewrite skips them and `requires-body` scripts receive no body, passing the range through unchanged.
- Valid bodyless responses may carry encoding headers; Surge treats empty input as identity (a Surge compatibility policy, not part of the shared codec). Originally bodyless `HEAD`/`304` responses update metadata only, avoiding body replacement that would strip validators.
- Shared `plugin.TakeHTTPResponse` strips forbidden bodies and trailers after all plugin edits (including synthetic responses and status changes to `204`/`205`/`304`; `205` is framed with `Content-Length: 0`), releasing the original body and its budget without changing delivery policy. Omitting the transmitted body differs from replacing the selected representation, so valid `ETag`, `Last-Modified`, `Content-Encoding`, and `Repr-Digest` stay intact while message-content digests do not; fields already cleared by a real body replacement are not restored.

## Reports and clients

[`api`](api) defines report structs and [OpenAPI schemas](api/openapi.json). [`client`](client) decodes/renders reports and implements CLI commands without importing the engine or any JS runtime; both the daemon's `Commands` and the standalone client register it explicitly. Runtime details appear in `plugins surge status` and `plugins status --verbose`; core status views consume only daemon-level fields.
