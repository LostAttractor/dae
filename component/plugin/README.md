# Go plugins

First-party plugins live under `plugins/` and share the root Go module and release version. External plugins may use an independent Go module.

To build a plugin, import `github.com/daeuniverse/dae/component/plugin` and export a `Plugin` definition:

```go
var Plugin = plugin.Definition{Configure: Configure, Resources: loadResources, Commands: Commands}

func Configure(spec plugin.Spec) (plugin.Factory, error) {
    conf, err := parseConfig(spec.Config) // defaults and validation, no I/O
    if err != nil {
        return nil, err
    }
    return func(ctx context.Context, services plugin.Services) (plugin.Plugin, error) {
        return prepare(ctx, conf, services)
    }, nil
}
```

## Decoding Settings and Registration

- **Struct decoding (`DecodeSettings`)**: Tag scalar fields with `mapstructure:"name"` and `default:"value"` and pass the struct pointer to `DecodeSettings`. Defaults apply before user values, so explicit `false`, `0`, and `""` override defaults; fields without a `default` tag keep their initial value. Use `mapstructure:"_"` for fields parsed separately (such as module sections), and keep conditional defaults/validation in the plugin.
- **Custom syntax (`DecodeSettingsFields` / `DecodeStringList`)**: `DecodeSettings` delegates to `DecodeSettingsFields`, which also accepts explicit scalar pointers, section/parameter callbacks, and a `_` rule-slice binding. Set defaults before calling `DecodeSettingsFields`. `DecodeStringList` parses keyed or unkeyed string lists. Both entry points reject duplicate and unknown keys. Never include raw configuration values (which may contain credentials) in decoder or validation errors.
- **Registration**: Implement `Plan` and optional protocol interfaces, declaring the exact same effects through `Resources.Plan` before instance construction. Copy [plugins.cfg.example](../../plugins.cfg.example) to a local `plugins.cfg` (uncommenting optional first-party entries or adding `type:Go/import/path`), then run `make`. Local `plugins.cfg` and the generated registry are ignored by Git. Host packages depend only on this contract, never on concrete plugins. See the [build guide](../../docs/en/user-guide/build-by-yourself.md#external-plugins) for external module workspaces.

## Configuration, preflight, and preparation

`pluginhost.Configure` validates all enabled plugin types before any I/O, then calls each `Definition.Configure` (leaving `Spec.Config` untouched and returning a factory holding validated config). Disabled instances are skipped; `Commands` is optional.

`Definition.Preflight` optionally probes local runtime dependencies with a cancelable context. It runs after validating all enabled instances and before kernel setup or resource downloads (on reload, before refreshing resources; suspension reuses the active runtime). Probes must release all resources and leave persistent state untouched.

### Mandatory Static Resource Plan (`Definition.Resources`)

Every enabled plugin — even one with no external inputs — must implement `Definition.Resources` so the host knows the full static plan before constructing any instance, VM, or running `Warm`:

| Field | Contract |
| --- | --- |
| `Plan` | Required `*plugin.Plan` declaring all static effects (`new(plugin.Plan)` explicitly declares no effects). A `nil` plan or missing `Resources` fails configuration; the host never constructs an instance just to call `Plan()` as a fallback. |
| `Key` | Identity of all validated external contents affecting the instance or plan, including dependencies. |
| `Value` | Immutable prepared data passed to the factory as `Services.Prepared`. |
| `Config` | Optional parsed/defaulted configuration; if omitted, the host compares `Spec.Config`. |

`Plugin.Plan()` remains available for standalone consumers and must match `Resources.Plan` (derive both from shared pure logic rather than spinning up a temporary engine or VM).

Resource loading must not start workers, retain closable handles after returning, or publish storage/metrics changes. Release temporary helpers on error. Refresh errors reject the candidate unless a complete validated cache fallback exists.

### Two-Phase Build Pipeline

1. **Prepare**: `Configuration.LoadResources(ctx, services)` produces process-local immutable `pluginhost.PreparedResources` (holding neither context nor `Services`). `PreparedResources.Plan()` aggregates declarations in order without live instances. `mitm.PreparePlan(options, plans...)` validates hosts and applies `DisableHTTP` filtering independently of instance creation (filtering HTTP keeps DNS middleware declarations; include diagnostic plans explicitly).
2. **Build**: Call `PreparedResources.BuildInstances(liveCtx, services, previous)` or `mitm.Build(liveCtx, prepared, options, services, previousHost)` only when runtime construction is permitted. Equal `(type, ID, inputs)` reuses the existing instance; only replacements invoke factories (in declaration order) with the caller's live context and formal scoped `Logger`, `Storage`, `Metrics`, and `SharedStates`. Factories must return a non-nil plugin, clean up partial resources on error, and treat `Services.Prepared` as immutable. `Configuration.Prepare` and `mitm.Load` combine both phases. Candidate resource metadata is published via `CommitResources` only after acceptance (including reused instances); the daemon owns worker activation and cleanup.

### Process Replacement Input Recording

During process replacement, the target ELF runs resource loading and static planning before Block, recording raw inputs through `common/resource` (never serialized `Config`/`Value` or live state). After exec, initialization strictly replays those raw inputs and rebuilds parsed objects.

- Pass the preparation context to input readers; never retain it in workers or mutable stores.
- Propagate `ErrInputRecording` and `ErrInputReplay` intact — they are fatal and must never trigger cache fallback, optional-resource skips, or empty declarations.
- Live plugin construction and `Warm` run after Block; workers start at activation. See the [replacement contract](../../docs/en/user-guide/reload-and-suspend.md#process-replacement).

## DNS contract

`Plugin` requires only `Plan() Plan`; `HTTPPlugin` adds `Wrap`, and `DNSPlugin` adds `WrapDNS`. A DNS-only plugin contributes `Plan.DNS` and needs no HTTP scope, CA, or client MITM switch. Captured TCP/UDP port-53 flows enter the DNS chain; DNS scopes never expand HTTP capture. See [DNS configuration](../../docs/en/configuration/dns.md) for persistence, ordering, and first-party DNS plugins.

### Request, Exchange, and Packet Immutability

- **`DNSRequest` & `DNSExchange`**: `DNSRequest` carries `DNSPacket`, transport, source, raw ingress `SourceMAC`, host-confirmed `SourceOrigin` (`SourceLocal`, `SourceLAN`, or zero-value `SourceUnknown`), original/effective destination, interface, plugin `Chain`, and upstream binding. Always verify `SourceMAC` via `Services.Devices.Identify` before using device-scoped state. `DNSExchange` embeds `DNSRequest` and adds invocation-scoped `DialContext`, `ListenPacket`, `Resolve`, and `Client`. Call `Copy()` to isolate query/routing mutations while preserving `SourceOrigin`, `Chain`, and services.
- **Plugin `Chain`**: Ordered plugin instances assigned by the host (never contains client IP/port). Unchanged chains keep the same identity across reload; reordering or replacing instances creates a new one. Plugin-derived caches (such as Surge script caches) isolate by `Chain`; preserve it in derived queries.
- **`DNSPacket`**: Immutable and safe to share across copies. `DNSWire(bytes)` copies exact received bytes (including malformed/opaque packets); `DNSMessage(msg)` copies a local message. Call `MessageCopy()` to edit (returns `nil` if strict decoding fails), then publish edits by assigning `exchange.DNSPacket = plugin.DNSMessage(m)`. `Wire()` returns read-only bytes or an encoding error; `IsWire()` detects exact wire packets. The core compresses unsigned local replies and truncates to the client's UDP limit as needed, while preserving compression and avoiding post-sign truncation for TSIG/SIG(0) replies (use `DNSWire` to preserve received signed packets verbatim).

### Upstream Routing, Caching, and Diagnostics

- **Single candidate (`exchange.ExchangeUpstream(ctx, upstream, transport)`)**: Called by resolver transports after request policy and before response policy. Pass concrete network, address, trusted hostname, and resolver identity in `Endpoint` (`dns://host:port` for plain UDP/TCP DNS, otherwise full URL with path/query). Before cache lookup, the core checks access, routes the candidate, sets `Egress` to the selected node's physical path (member paths for per-connection groups, or direct + effective mark — groups themselves never enter `Egress`), sets `DNSRequest.Upstream`, and binds dial callbacks. Dial accounting runs only on cache misses.
- **Multi-candidate queries (`exchange.UpstreamQuery()`)**: Call `Prepare(ctx, upstream)` per candidate to obtain a `PreparedDNSExchange` (re-prepare after network I/O so intervening policy/node changes apply). `Exchange(ctx, transport)` replays a cached answer or executes the attempt and offers the raw answer to caches; `Lookup()` replays only. `Finish(response)` records at most one outcome per consulted cache for the whole query (a replay counts as a hit in its cache and a miss in earlier consulted caches).
- **Upstream cache (`DNSUpstreamCache`)**: Caches raw upstream answers only (local answers and response policy stay outside). `DNSRequest.UpstreamKey()` combines `Egress` with `Endpoint` independently of resolved IP or plain-DNS transport; empty `Egress` must not be cached. Reloads that keep a node retain its cached answers.
- **Diagnostics**: Evaluates request middleware before upstream caches, derives each candidate's egress from the shared route evaluator and sampled node selection, and explains cache state without I/O, LRU mutation, or counter increments. Divergent egresses, scripts, unresolved endpoints, and unknown response policies stay explicitly uncertain.

### Dial Callbacks, Auxiliary HTTP, and Middleware Order

- **Exchange-bound dialing**: Use `DialContext(ctx, network, address, hostname)` / `ListenPacket(ctx, address, hostname)` for literal `IP:port` targets (passing trusted upstream endpoint hostname, or empty for literal IP — never the client's question name). They preserve client identity, marks, accounting, and lifetimes; close all owned connections before returning. Use the system resolver to bootstrap upstream hostnames.
- **Auxiliary queries (`exchange.Fork()`) & `DNSExchange.Client`**: `Fork()` gives probes a separate TCP lifetime and never sends unsolicited frames to the client (bound their context within the invocation deadline). `DNSExchange.Client` runs auxiliary HTTP with the original client's policy and isolated per-invocation pools; close response bodies before returning and never retain it for background workers (use the host's daemon HTTP client instead).
- **Execution order & observers**: Middleware runs requests `A → B → relay` and responses `B → A` synchronously. Set `ReceivedAt` once; cache hits set `Cached` and keep original `ReceivedAt`. Successful delivery (including replay) refreshes `DomainRegistry` retention using final TTL and the sliding window. Errors never implicitly retry or switch resolvers; pass unsupported operations through unchanged.
- **Optional DNS interfaces**:
  - `DNSObserver`: Receives isolated copies of final correlated responses (including local answers) while host admission is still held.
  - `DNSResolver`: Supplies an optional cross-plugin explicit-server service (`ServerAssigned` marks a preceding plugin's authoritative server choice).
  - `DNSAddressPolicy`: Decides whether proxied connections dial their DNS IP instead of sending the sniffed name (never expands capture; direct connections always dial the client's address). `UseDNSAddress(host)` returns `(use, applicable)` — first applicable instance wins even when `use` is `false`.

## HTTP contract

### Scopes and Kernel Capture

`Plan` declares immutable scopes and routing rules (the host takes ownership without copying). Scope rules match the incoming admitted authority — first match wins, unmatched hosts are denied, and separate scopes are ORed:

```go
scope := plugin.Scope{
    {Host: "private.example.com", Ports: []uint16{443}, Exclude: true},
    {Host: "*.example.com", Ports: []uint16{80, 443}},
}
plan := plugin.Plan{Scopes: []plugin.HTTPScope{{Scope: scope}}}
```

- **Host globs**: Case-insensitive `*` and `?`, no port or exclusion prefix. Empty `Ports` matches any nonzero port. Plugins validate their own inputs.
- **Kernel compilation**: Positive scope hosts and ports compile into TCP/UDP capture predicates (domains reuse DNS-derived `domain()` IP maps; literal IPs use destination-IP predicates). Missing DNS evidence never falls back to all-TCP/UDP or ports-only capture — unrelated `direct` traffic stays purely in eBPF. Connections already sent to userspace by another rule still match actual SNI/Host; exclusions and client selection run in userspace.
- **Pipeline order**: `DestinationProgram` captures candidates in kernel and picks the exact target in userspace (preserving Host/SNI on IP rewrites), then `FlowProgram` accumulates must/bump/HTTP capture effects, then `RoutingProgram` selects outbound and mark on the rewritten target with original source/interface/process/policy identity.
- **`PreserveRoute`**: Default (`false`) processes HTTP before final route selection (scripts, URL rewrites, local responses) and hands off before old-target block/mark/must decisions. Set `PreserveRoute: true` only for pure inspection that always forwards to the original target unchanged. Overlapping scopes prefer request processing over pure inspection; effects cannot expand their scope.

### Middleware, Authorities, TLS, and HTTP/3

`Wrap(flow, next)` builds per-connection and per-admitted-H2/H3-authority middleware (`requests A → B → upstream`, `responses B → A`, synchronous `next`):

```go
type Handler func(*Exchange) (*Response, error)
```

- **Response ownership**: Success returns a non-nil managed `Response` (non-nil `Head.Header` and private body — use `http.NoBody` for empty) and transfers body ownership. Close any previously owned response before replacing it or returning `nil, err`. The host links `Response.Head.Request` to `Exchange.Request.Head`. `HTTPError` requires both an underlying error and a valid HTTP error status.
- **Multi-authority H2/H3 & scheme checks**: Admitted HTTPS/H2 or HTTPS/H3 connections may carry additional authorities on the same ingress port. Out-of-scope requests bypass all plugin middleware (including response hooks) and forward normally (including `Alt-Svc`). Middleware is selected on the incoming authority before rewrites (`Flow.Host` holds this authority; `Flow.Source`/`Flow.Destination` remain the captured tuple). The original chain is kept plus an LRU cache of the 32 most recent additional authority chains per connection (building one authority does not block others). Only explicit URL scheme/host/port rewrites change the network target; explicit scheme mismatches (`:scheme=http` over TLS is not normalized), invalid authorities, port changes, and cross-host HTTP/1 requests return **421** (HTTP/1 origin-form derives scheme from ingress; h2c is unsupported; see the [HTTP/2 adapter](../../internal/http2/README.md)).
- **Local certificates**: The host mints a local single-host leaf per intercepted TLS/QUIC ingress (256-entry LRU cache, max 24 h validity capped by local CA; no upstream probe or SAN mirroring; downstream session tickets and 0-RTT disabled). Upstream forwarding verifies normal TLS against the actual ingress or rewritten target — `Flow.Host` is not independent proof of service identity. See [certificate design and tradeoffs](../../docs/zh/design/mitm-http.md).
- **HTTP/3**: Shares the same plugin contract and CA (`ServePacketConn` serves a fixed UDP association; `DialPacketContext` dials upstream via the planned outbound). Only QUIC ClientHellos advertising `h3` enter MITM; 0-RTT is disabled; multiple QUIC connection IDs on the same tuple are supported, but cross-tuple migration is not. HTTP/3 stays on HTTP/3 upstream; `Exchange.Client` uses HTTP/1 or HTTP/2 over a separate TCP route plan.
- **Upstream planning & safe retries**: Unrewritten forwarding binds the transport URL to the original ingress while keeping the business `Host` and URL visible to plugins. Original plans resolve lazily once per downstream connection (local responses pick no upstream); `Exchange.Client` and explicit URL rewrites resolve via the system resolver. Pools are isolated per client connection and keyed by full dial plan (pinned plans verify policy lifetime before reuse). Before forwarding, the host enables safe transport retries via complete snapshots or up to **64 KiB** of budget-bound streaming recording (released as soon as `RoundTrip` returns). Host entry points require an `UpstreamPlanner`.

### Messages, bodies, and ownership

`Request.Head` and `Response.Head` reuse standard-library metadata: never replace the `Head` pointer or mutate `Head.Body`/`Head.GetBody`. `Head.ContentLength` is the sole source of logical length; access bodies exclusively through `Body()`. When non-nil, `SetReadDeadline` bounds request reads and is reset by the host before the next layer.

- **Constructors & transfer**:
  - `NewRequest(raw, budget)` takes body ownership while preserving the HTTP server's lifetime reference.
  - `Exchange.NewResponse(raw)` owns a local or explicitly forwarded auxiliary response, inheriting the exchange's budget and observation association.
  - `NewResponse(raw, budget)` owns an independent auxiliary response (no automatic exchange association). After transfer, never read or close `raw`'s body.
  - `Request.Forward()` lends an upload cursor; `Response.TakeHTTP()` consumes the final response and normalizes forbidden bodies/framing after all plugin edits (closes bodies and strips trailers/transfer framing for `HEAD`, `204`, `205`, `304`, and non-upgrade `1xx`; `205` sets `Content-Length: 0`, `204`/`1xx` omit it, `304` preserves its header unchanged, `101` keeps its duplex body). After forwarding, body installation and committed metadata edits are forbidden, while reading `Head` and stopping observations remain allowed.
- **Shared memory budget (`pkg/membuffer`)**: Bound once at message construction and injected into `Services.BodyMemory` (embedders may set `mitm.Options.BodyMemory`). Protocol codec workspaces share this budget; arbitrary Go heap and JS interpreter heaps do not. [`pkg/membuffer`](../../pkg/membuffer) owns reservation-before-allocation (`Read`, `Copy`, `Buffer.Write`, `Buffer.Grow`, `ReadExact`) and shared immutable views (`View.Clone`, `View.Open`) — every owner must explicitly `Close()` (reclamation never relies on GC).

| Operation | Read and failure semantics | Representation and delivery |
| --- | --- | --- |
| `Observe(limit, complete)` | No read-ahead; bounded passive observation during consumption. Limit overrun, budget exhaustion, or incomplete read only suppresses the callback | Preserves bytes, original `n`/`err`, length, and delivery policy |
| `Snapshot(limit)` | Eager read; lends an immutable `membuffer.View` on success, restores prefix, tail, and actual error on failure | Replaces read backing only, not representation |
| `Replace(view)` | Acquires an independent ref before closing old body (caller still closes `view`). Rejects `101` and `206` responses unchanged | Updates framing, clears stale representation headers, restores `DeliveryDefault` |
| `Transform(install)` | `install` must not read/close input or start background work; failure leaves message unchanged, success transfers input ownership to output | Unknown length, clears stale representation headers, restores `DeliveryDefault` |

Key operational rules:

- **`Observe`**: Completes once positive `Content-Length` is fully read (or at `EOF` for non-positive length). Callback runs at most once with a borrowed read-only slice (never retain, do I/O, or re-enter `stop`/`Close`). `stop()` is idempotent and synchronizes with an active callback without blocking on source `Read` or closing uploads. Invalid limits, nil callbacks, or `101` upgrades install no observer.
- **`Snapshot`**: May share an unconsumed snapshot without bypassing pending observers. `membuffer.ErrBudgetExhausted` fails immediately without waiting. Concurrent `Body.Close()` interrupts a blocked `Snapshot`, releasing buffers and publishing no replay cursor. Serialize body installations and eager reads (only `Close` and observation `stop` may run concurrently).
- **`Replace` / `Transform` & streaming delivery**: Reject `101` (upgrade) and `206` (partial range). Both clear `Content-Encoding`, length, transfer framing, digests, validators, and range headers while preserving valid protocol trailers (responses publish final `Trailer` after transformer completion and before returning `EOF`, never on `Close`/read errors). Call `Response.SetDelivery(plugin.DeliveryStreaming)` to flush promptly regardless of length (re-declare after `Replace`/`Transform`, which reset to `DeliveryDefault`).
- **Lifetime**: Returning from `next` does not mean the upload finished; response bodies may continue streaming after `Handler` returns and must not retain the whole `Exchange`.

### Opt-in HTTP and gRPC codecs

The host does not automatically decompress HTTP bodies or parse gRPC; [`component/plugin/codec`](codec) provides opt-in helpers bound once to the exchange context, budget, and limits via `codec.New(ctx, budget, codec.Limits{Wire: ..., Decoded: ...})`:

- **HTTP decoding (`HTTPView` / `HTTPReader`)**: Supports `identity`, `gzip`, `deflate` (zlib with 6-byte probe fallback to raw deflate), and `br` (standard up to 24-bit window; Large Window rejected). Join multiple headers with `strings.Join(head.Header.Values("Content-Encoding"), ",")`. Stacked encodings decode in reverse order with at most **4** non-identity layers; streaming readers reserve at most **40 MiB** of workspace (exceeding either returns `ErrUnsupported`). `HTTPView` consumes and closes its input View (even on error; must share budget; releases each layer's workspace before the next). `HTTPReader` does no read-ahead on install and propagates errors directly once delivery starts. Each layer reads at most 1 extra byte to detect overruns and drains within bounds to actual `EOF` so trailers publish.
- **gRPC decoding & framing (`GRPCDecoder` / `GRPCFrame` / `GRPCTransform`)**: `GRPCDecoder.Next()` returns an owned `Message` (`Wire()` raw frame, `Payload()` decompressed read-only bytes — call `Message.Close()` explicitly; `Decoder.Close()` does not close returned messages). `flag=1` supports only explicitly declared `gzip`. `GRPCFrame(parts...)` admits the full frame upfront and returns a caller-owned `flag=0` View. `GRPCTransform` accepts only `identity` outer HTTP encoding (does not set `DeliveryStreaming`); its rewrite callback borrows `Message` (return `nil, nil` to keep the original frame, or a same-budget payload View to re-encode — empty View encodes an empty message, not deletion; retain `Grpc-Encoding` for mixed streams).
- **Limits & concurrency**: For HTTP, `Wire` caps total input and `Decoded` caps each layer's output; for gRPC, `Wire` caps one frame (including 5-byte header) and `Decoded` caps one payload. All simultaneously retained buffers and workspaces share the budget. Constructors leave `source` unowned on error and own closure on success. Serialize `Read`/`Next` calls; `Close` closes the underlying input before waiting for the read lock so blocked reads unblock promptly, and cancellation hooks bind lazily on first read.

#### Snapshot and unary: commit after full validation

Use this pattern when your plugin has identified a target unary RPC and enforces a strict HTTP `200` + final `grpc-status: 0` policy. Snapshot first to preserve the original body, decode completely, verify exactly one message, and read the **current** `Head.Trailer` after actual `EOF` (never cache an early `Trailer` map; whether missing status is allowed is a plugin policy decision, such as `bilijump`'s compatibility mode):

```go
package example

import (
    "context"
    "errors"
    "io"
    "net/http"
    "strings"

    "github.com/daeuniverse/dae/component/plugin"
    "github.com/daeuniverse/dae/component/plugin/codec"
    "github.com/daeuniverse/dae/pkg/membuffer"
)

func rewriteUnary(ctx context.Context, r *plugin.Response, limits codec.Limits,
    rewrite func(*codec.Message) (*membuffer.View, error)) error {
    snapshot, err := r.Body().Snapshot(limits.Wire)
    if err != nil {
        return err
    }
    budget := snapshot.Budget()
    c, err := codec.New(ctx, budget, limits)
    if err != nil {
        snapshot.Close()
        return err
    }
    decoded, err := c.HTTPView(snapshot, strings.Join(r.Head.Header.Values("Content-Encoding"), ","))
    if err != nil {
        return err
    }
    defer decoded.Close()
    source := decoded.Open()
    decoder, err := c.GRPCDecoder(source, r.Head.Header.Get("Grpc-Encoding"))
    if err != nil {
        source.Close()
        return err
    }
    defer decoder.Close()
    message, err := decoder.Next()
    if err != nil {
        return err
    }
    defer message.Close()
    extra, err := decoder.Next()
    if extra != nil {
        extra.Close()
        return errors.New("unary response contains multiple messages")
    }
    if err != io.EOF {
        return err
    }
    status := r.Head.Trailer.Get("Grpc-Status")
    if status == "" {
        status = r.Head.Header.Get("Grpc-Status")
    }
    if r.Head.StatusCode != http.StatusOK || status != "0" {
        return errors.New("RPC did not finish successfully")
    }
    payload, err := rewrite(message)
    defer payload.Close()
    if err != nil || payload == nil {
        return err
    }
    if payload.Budget() != budget {
        return codec.ErrBudgetMismatch
    }
    frame, err := c.GRPCFrame(payload.Bytes())
    if err != nil {
        return err
    }
    defer frame.Close()
    r.Body().Replace(frame)
    return nil
}
```

Keep `rewrite` free of side effects and commit business mutations only after validation and output framing succeed. Even though `HTTPView` consumes `snapshot`, `Body` retains the original representation: on error, the caller can still deliver `r` unchanged, or close `r` and return `nil, err` to abort.

#### Transform and streaming: commit per message

Use the host-injected `Services.BodyMemory` budget. This helper installs a lazy transformer without reading any messages and explicitly enables `DeliveryStreaming` after installation. Capture only required state in `rewrite`, never the full `Exchange`:

```go
package example

import (
    "context"
    "io"
    "strings"

    "github.com/daeuniverse/dae/component/plugin"
    "github.com/daeuniverse/dae/component/plugin/codec"
    "github.com/daeuniverse/dae/pkg/membuffer"
)

func installGRPCStream(ctx context.Context, r *plugin.Response, budget *membuffer.Budget,
    limits codec.Limits, rewrite func(*codec.Message) (*membuffer.View, error)) error {
    c, err := codec.New(ctx, budget, limits)
    if err != nil {
        return err
    }
    httpEncoding := strings.Join(r.Head.Header.Values("Content-Encoding"), ",")
    grpcEncoding := r.Head.Header.Get("Grpc-Encoding")
    if err := r.Body().Transform(func(source io.ReadCloser) (io.ReadCloser, error) {
        return c.GRPCTransform(source, httpEncoding, grpcEncoding, rewrite)
    }); err != nil {
        return err
    }
    r.SetDelivery(plugin.DeliveryStreaming)
    return nil
}
```

- Installation failure leaves body, `Head`, and delivery unchanged; a callback panic releases the borrowed `Message` and re-panics.
- Each validated message commits immediately without waiting for the next frame or `EOF`. Unsupported encoding, decode/callback errors, limit overruns, or budget exhaustion fall back to passing the current undelivered message and remaining stream through verbatim (already-delivered frames cannot be retracted). Real source errors, cancellation, and truncation propagate as errors.
- A nonzero final `grpc-status` may arrive after earlier frames have been delivered and still reaches the client — do not use streaming commit for RPCs that require whole-RPC atomicity. A subsequent `Body.Replace` closes the transformer and resets `DeliveryDefault`.

## Lifecycle

The factory prepares a non-nil plugin using its scoped logger, base directory, and `PrepareClient` (cleaning up partial resources on error). Optional lifecycle methods:

- **`Run(ctx, client)`**: Background worker started after activation. Set deadlines, honor cancellation, and join goroutines before returning; errors are logged. Uses the daemon HTTP client, which selects current routing per request.
- **`Close()`**: Releases resources after worker exit and protocol-host drain, or during setup rollback.
- **`Report()`**: Concurrent, JSON-serializable snapshot exposed in the status API's `details` (exclude config credentials; explicit script outputs such as Surge notifications are documented by the plugin and gated by status API auth).

### Concurrency, Admission, and Retirement

- HTTP handlers run concurrently; workers run once per instance (queues, retries, and caches belong to the plugin; copy needed exchange data before passing to background work). Unchanged instances keep their workers across reload.
- Replacing the last active owner cancels its worker. Retired protocol hosts drain active requests for up to **5 seconds**, then cancel requests and close connections; `Close()` runs only after the last protocol host releases the instance and its worker exits.
- The control plane selects a host and admits DNS/protocol work under one short lock. New work waits for replacement to finish (honoring context); admitted work stays on its original host (DNS observers run inside the admitted finalizer before admission releases). When replacement rebuilds plugin instances, late setups and DNS queries targeting the old host fail with `net.ErrClosed` so clients retry on the new generation (including ordinary TCP setup, which checks `DNSAddressPolicy`). Reused instances keep the normal setup grace period. Direct embedders can use `Host.Admit` and coordinate selection with retirement.

See [configuration](../../docs/en/configuration/mitm-plugins.md) and [status fields](../../docs/en/configuration/api.md).

## Interface observations

`Services.Interfaces` is the host's shared interface monitor and link cache (survives reload; a changed source triggers a new instance):

- Call `Services.Interfaces.NewScope()` to register callbacks and close the scope during rollback or cleanup (closing unregisters subscriptions and waits for in-flight callbacks without affecting other plugins).
- Never close the borrowed `Services.Interfaces` source or register unscoped callbacks on it. Callbacks must finish promptly and must not close their own scope or wait on synchronous registration.
- Standalone factory callers may pass `nil`, in which case plugins needing live observations own and close their own monitor.

## Device identity

`Services.Devices` is a host-owned service shared across reloads (borrow only; never close):

```go
type DeviceService interface {
    Identify(context.Context, netip.Addr, [6]byte) [6]byte
    MITMEnabled(context.Context) ([][6]byte, error)
}
```

- `Flow.SourceOrigin` and `DNSRequest.SourceOrigin` report verified ingress origin, not effective storage scope. Zero MAC, source IP, interface, or PID alone never prove local origin.
- `Identify` validates `(source IP, raw ingress MAC)` against directly connected LAN devices; zero MAC means unknown. Never fall back to a gateway MAC, unverified metadata, or an IP address as a device storage key.
- `MITMEnabled` lists devices currently eligible under MITM rules and per-device overrides (explicitly enabled MACs need not be online; `all`/IP/CIDR apply only to host-known LAN devices; explicit disable wins). No eligible devices disables device-scoped background runs without affecting local execution (which needs no device service, MITM, or CA; device discovery failures must not fail local execution).
- Selecting a device for background state does not impersonate its network routing — `Worker.Run(ctx, client)` still uses daemon routing.

## Persistent storage

### Configuration Resource Cache (`Services.ResourceCacheDir`)

`Services.ResourceCacheDir` is the shared config-resource cache root (empty when `global.resource_cache` is disabled). Use `common/resource.Cache` with `PrepareClient` to fetch and validate HTTP/HTTPS resource groups:

- Set a stable plugin-specific `Namespace` for in-memory snapshots and a plugin-specific `Dir` (or empty `Dir` to disable disk persistence — changing persistence does not change in-memory resource identity).
- Complete snapshots publish atomically and serve as fallback only after a failed refresh; local files always read current disk contents. Include URLs and interpretation options in the cache key and report cache warnings after a successful load.

### Instance Key-Value Store (`Services.Storage`)

`Services.Storage` provides concurrency-safe, instance-scoped `Get(key)`, `Put(key, []byte)`, and `Delete(key)` for small persistent state (supplied automatically via `Configuration.Prepare` when `Services.BaseDir` is non-empty; direct callers may pass `nil` for memory-only mode or inject a store):

```go
// Restore after activation (Run, or a synchronized first invocation).
raw, err := services.Storage.Get("state.json")
if errors.Is(err, fs.ErrNotExist) {
    // No state saved yet.
} else if err != nil {
    // Handle a storage failure without logging secret values.
} else {
    // Decode and validate the plugin's versioned state.
    _ = raw
}
// Serialize related fields as one value for atomic replacement.
err = services.Storage.Put("state.json", encodedState)
// Removing a missing key succeeds.
err = services.Storage.Delete("state.json")
```

| Property | Specification |
| --- | --- |
| Key format | 1–128 ASCII letters, digits, `.`, `_`, or `-`, starting with a letter or digit; invalid returns `fs.ErrInvalid` |
| Value limit | Opaque unencrypted bytes up to **8 MiB** on read and write; oversized returns `fs.ErrInvalid`; `Get` returns caller-owned bytes; do not mutate slice during `Put` |
| Atomicity | Single-key atomic replace (last-commit-wins across concurrent writers and handles); no multi-key transactions or CAS; no open handles between calls (no `Close` needed) |
| Disk layout | `BaseDir/plugins/state/<namespace>/<key>` (`BaseDir` defaults to `DAE_LOCATION_CACHE` / `/var/lib/dae`). `<namespace>` is `<type>` when `ID == type`, else `<type>@<instance>` (each part URL-path-escaped including `@`, `.`, `..`). Reads/deletes create no dirs; writes create dirs `0700`, files `0600`, fsync temp → rename → fsync dir. Renaming/removing an instance keeps its files. |

### State Ownership and Generation Handoff

- Plugins own schemas, validation, TTLs (preserve original timestamps on restore), limits, and error handling. Coalesce frequent writes in a worker, flush in `Close` after drain, and never perform storage I/O inside `Report`.
- Because preparation can overlap the active old generation, factories must never write state, and failed/abandoned preparations must not flush on `Close`. Restore mutable runtime state after activation so the old generation's final flush is visible.
- When replacing an instance, the daemon waits for all old protocol hosts to release it and complete `Close()` before starting the successor (reused instances keep running without re-restoring). Direct embedders should retire old hosts, call `old.DrainFor(next, abort)` (`abort` skips request drain, not final cleanup), and invoke the returned release function after starting or abandoning the successor.

## Prometheus metrics

### Built-in Host Timing Metrics

The host records wall-clock durations in `dae_mitm_http_stage_duration_seconds{stage}` (no debug mode required; intervals overlap and do not sum to CPU time; auxiliary requests are not attributed to the downstream exchange):

- `upstream`: `transport.RoundTrip` call
- `response_ready`: request entry through plugin chain return (including errors)
- `request`: full handler lifetime
- `snapshot`: shared `Snapshot` operation

Trace logs record first body `Read`, first data, first `Write`/`Flush`, and completion (a returned `Write`/`Flush` does not prove client receipt). Plugins observe their own protocol auth/transform work without conflating `Transform` installation with body processing or double-counting `Snapshot`.

### Plugin-Scoped Metrics (`Services.Metrics`)

`Services.Metrics` is an instance-scoped `prometheus.Registerer` (non-nil in `Configuration.Load` regardless of TCP API listener; may be `nil` for direct factory callers). The host automatically prepends `dae_plugin_` and attaches constant `plugin_type` and `plugin_instance` labels (reserve these labels and `instance_start_time_seconds`, which the host exports as `dae_plugin_instance_start_time_seconds`):

```go
requests := prometheus.NewCounter(prometheus.CounterOpts{
    Name: "example_requests_total",
    Help: "Requests processed by this example instance.",
})
if services.Metrics != nil {
    if err := services.Metrics.Register(requests); err != nil {
        return nil, err
    }
}
```

- Register collectors in the factory, return registration errors, and keep handles on the instance. Each generation owns a private registry: preparation registers, `Start` publishes, `Close` unregisters and joins in-flight scrapes before releasing resources (failed preparation leaves active metrics intact; reconstruction/reload resets counters and histograms, while listener-only changes preserve them).
- Custom collectors must expose a fixed schema, support concurrent scrapes, do no I/O, and copy state under lock before sending metrics. Metric help, types, and label names must match across instances; keep label cardinality bounded (never use query names, URLs, client IPs, or raw error strings).
- Embedders pass a process-owned `*mitm.Metrics` in `mitm.Options.Metrics` (the daemon aggregates it on its metrics listener). See [metrics and PromQL examples](../../docs/en/configuration/metrics.md).

## Commands

`Definition.Commands` returns fresh `[]*cobra.Command` wired with `plugin.CommandServices`, mounted under `dae plugins <type>` with `--instance <ID>`. Do not load config, start workers, query the daemon, or fetch remote resources while building commands — do all work inside `RunE` using Cobra's context and I/O streams. Command callbacks are optional; report unavailability instead of panicking when absent.

### Status Commands

- `services.Status(cmd.Context())` fetches the running daemon's status over the local Unix socket (no `api.listen` required), pre-filtered into `PluginStatus.Plugins` while keeping process-wide `PluginStatus.BufferMemory`. `services.BaseDir` provides the local cache directory (for example, Surge's [interactive configurator](../../plugins/surge/command_configure.go)).
- Plugins may define a read-only `status` subcommand; otherwise the host renders generic status. `dae plugins status [--instance ID]` prints an overview; `--verbose` (`-v`) runs each active type's `status` against the same snapshot (falling back to raw JSON on missing/failing renderers without hiding other types); `--json` prints the raw snapshot even with `-v`.

### Script Trigger and Store Migration APIs

- **`services.TriggerScript(ctx, instance, request)`** → `ScriptTrigger.TriggerScript(context.Context, api.ScriptRunRequest)`:
  - Must honor cancellation during admission, reject inactive/overlapping runs, and bind accepted tasks to the worker's lifetime so shutdown/reload cancels and joins them (the host also cancels admission on drain expiry). Surge uses a separate script-timeout budget for admission so discovery does not consume execution budget or history.
  - Admission timeout/cancellation returns **503**; request cancellation after acceptance does not stop the task. Requests never carry script source or arbitrary args; CLI prints an acceptance snapshot and results appear in status reports.
  - `ScriptTaskStatus.Scope` reports effective scope (`local`, `device` — the only one carrying a MAC, or `unknown`). Omitted MAC means local; MAC on a non-isolated script returns `ErrScriptDeviceUnsupported` (**400**), unavailable discovery returns `ErrScriptDeviceUnavailable` (**503**), and disabled devices return **409**.
- **`services.MigrateScriptStore(ctx, instance, request)`** → `ScriptStoreMigrator.MigrateScriptStore(context.Context, api.ScriptStoreMigrateRequest)` (admin-only API):
  - Synchronously moves an entire device partition preserving key/value data, rejects any existing target (even empty), and never changes device authorization or isolation. Both MACs must be valid, distinct, nonzero unicast 6-byte identities (local/unknown scopes rejected; devices need not be online or MITM-eligible; missing runtime = unavailable, never open historical files). Host fills `Instance`.
  - Error mapping: `ErrScriptStoreInvalid` (**400**), `ErrScriptStoreNotFound` (**404**), `ErrScriptStoreConflict` / `ErrScriptStoreBusy` (**409**), `ErrScriptStoreUnavailable` (**503**). Honor cancellation during lock waits.
  - The host retains the owner, joins drain outside its mutex, wires forced-shutdown cancellation, and runs under a 5-second API context (not a hard filesystem deadline). Post-publish errors must preserve `common/persist.AfterPublish` so the API returns a sanitized **500** noting that the move published with unconfirmed durability. Never expose stored values or paths, and never auto-retry on timeout/disconnect.

### CLI Formatting and Runtime Logging

- **Tables**: Use [`clitable.New()`](../../pkg/clitable/table.go) (`github.com/daeuniverse/dae/pkg/clitable`) for host-consistent borderless tables (two spaces between columns, left-aligned text, right-aligned numbers, uppercase headers, no trailing spaces). Align composite metrics across all rows together using `clitable.Parts` and `clitable.AlignRows` (keep units attached to numbers; use empty strings for absent middle fields; `cell.Decorate` for width-preserving ANSI styling; `cell.String()` for compact summaries):

```go
rows := []table.Row{
    {"tcp4", clitable.Parts("47", "/", "89296")},
    {"tcp6", clitable.Parts("8", "/", "402")},
}
writer.AppendRows(clitable.AlignRows(rows)) // 47/89296 and "8 /402  "
```

- **Diagnostics**: Place errors and warnings outside tables (one blank line before each section), formatted as `instance/module: detail` one per line without extra blank lines or indentation; keep full data in JSON output.
- **Runtime logs**: Use `plugin.Services.Logger`, which already attaches `plugin_instance` (do not repeat the plugin name prefix in messages).

## Client reports and commands

The host transports `Report()` as opaque JSON in `api.PluginInstanceStatus.Details`; each plugin owns its report schema, decoding, and rendering (`plugins status --verbose`, `plugins <type> status`, and `--json`).

Standalone lightweight clients register plugin CLI commands through `cli.NewMITMCommand` without importing the plugin's runtime implementation or `component` (see Surge's [`api`](../../plugins/surge/api) and [`client`](../../plugins/surge/client) packages). `cli.MITMCommands` factories receive three callbacks: scoped status, script trigger, and script-store migration. For example, Surge's `store migrate OLD_MAC NEW_MAC` auto-selects only when scoped status has exactly one instance (requiring `--instance` otherwise), never inspects module/task contents or device eligibility to pick an instance, and executes a single mutation through the shared SDK.
