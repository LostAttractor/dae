# Plugin Configuration

`plugins` manages ordered plugin instances, `mitm` controls the HTTP master switch, client admission, and body memory budget, and the top-level `certificate` section manages the CA shared by API HTTPS and MITM.

The default build includes the built-in `surge` plugin for HTTP/DNS sgmodules, using QuickJS by default or Node.js when built with `make SURGE_RUNTIME=nodejs`. First-party plugins live under `plugins/` and share the core Go module and version. Copy [plugins.cfg.example](../../../plugins.cfg.example) to a local `plugins.cfg` and uncomment optional plugins to choose what gets compiled in. Git ignores local `plugins.cfg` and the generated registry; without `plugins.cfg`, the selections in `plugins.cfg.example` are used. Advanced DNS routing and caching are separate optional plugins; see [DNS](dns.md).

```text
mitm {
  enabled: true
  client_source_address: '02:00:00:00:00:50'
}
plugins {
  surge {
    module { personal: 'file:modules/personal.sgmodule' }
    script_timeout: 5s
  }
  work {
    type: surge
    module { work: 'file:modules/work.sgmodule' }
  }
}
```

## Instance configuration and lifecycle

Each subsection under `plugins` defines one plugin instance.

- **Instance ID and type**: The subsection name is both the instance ID and its default plugin type. Set `type` explicitly to run multiple instances of the same plugin. The instance name `dae-mitm-test` is reserved for system diagnostics.
- **Boolean shorthand**: When an instance's name matches its type and it has no private settings, `plugins { youtube: true }` is shorthand for `youtube {}`, and `youtube: false` equals `youtube { enabled: false }`. Formatted config output prefers this shorthand and omits a redundant `type` or default `enabled: true` inside blocks (while keeping private settings). Both forms share name, duplicate-ID, and boolean validation; shorthand does not allow functions or annotations.
- **Enablement and defaults**: Instances are enabled by default (`enabled: false` disables them). `mitm.enabled` defaults to `false` and affects only HTTP/MITM, not DNS, routing, or background tasks. Surge's `store` defaults to `true`, saving per-instance data to `DAE_LOCATION_CACHE/plugins/<ID>/surge-store.json` (`store: false` keeps data in instance-local memory).
- **Zero-plugin L7 inspection (`mitm.inspect`)**: When you only need to observe decrypted HTTP/gRPC exchanges without running rewrite plugins, configure `mitm.inspect` or toggle it at runtime via `dae observe inspect` / `PUT /api/moon/inspect`. It uses a dedicated eBPF capture gate that preserves existing routing and falls back to zero overhead when disabled; see [Runtime Observability, L7 Inspection, and TLS Key Logging](observability.md#mitminspect-section).
- **Validation of enabled vs. disabled plugins**: Unknown enabled types, duplicate IDs, and unknown fields on enabled plugins are errors. Disabled plugins skip config parsing, resource preparation, instance construction, and background tasks, so uncompiled types and their private settings can remain in the file.
- **Preflight and reload**: On startup and reload, dae verifies that every enabled plugin type is compiled in, calls `Configure` to validate each instance, and prepares static plans and external resources before loading subscriptions, eBPF, connectivity checks, or live instances. For example, an uncompiled `bilijump` instance fails immediately instead of waiting for an earlier Surge module download. A normal `dae reload` refreshes declared external resources, compares effective config and resource contents (Surge compares modules and their dependent scripts), and rebuilds only changed instances. Failed refreshes fall back to a complete valid cache or reject the reload rather than treating the failure as instance deletion. Static validation or resource errors preserve the running control plane. See the [Plugin API](../../../component/plugin/README.md#configuration-preflight-and-preparation) for plugin author requirements.
- **Handoff and draining**: Unchanged instances keep their background tasks, caches, in-memory state, and metrics. Replaced instances drain in-flight HTTP requests on old protocol hosts (default 5-second drain budget, then cancel and close) and cancel background tasks and release resources only after the last active host drops them. If capture and routing plans are unchanged, an instance update does not rebuild kernel routing. Background task queues, waiting budgets, and caching are defined by each plugin; the host cannot modify a response after it has been returned.

### Paths, CA, and client settings

- Place `client_source_address` in `mitm`, and module, store, and JS limits inside the Surge instance (the `module` block printed by `dae plugins surge configure` goes inside your chosen Surge instance).
- dae automatically prepares a shared persistent CA whose public certificate can be exported over the Unix API regardless of `api.listen` or `mitm.enabled`. Configure an existing CA in the top-level `certificate` section; see [Local CA](certificate.md).
- DNS, IP Host, and routing plugins neither require nor create a CA. Client switches control only HTTP/MITM.
- Relative paths resolve against `DAE_LOCATION_CACHE`. Surge module and dependency caches live under `resources/surge`, governed by `global.resource_cache`.

## Shared body memory budget

`buffer_memory_limit` (configured on the host, default `268435456` / 256 MiB) sets a process-wide shared budget for managed HTTP body buffers.

- **What counts**: Body snapshots, Surge decompression and rewrite outputs, script HTTP responses, pending callback data, and buffers retained for unfinished forwarding, read-only borrowing, or request retries.
- **Allocation and exhaustion**: Capacity is reserved before allocation, and buffer growth counts both old and new capacities simultaneously. When the budget is exhausted, requests fail immediately rather than holding partial reservations while waiting. Surge skips the current processing step and forwards the original content (preserving earlier applied rules); script HTTP requests report failure through their callback.
- **Reload behavior**: While old and new hosts overlap after a reload, they share the budget under the smaller of the two limits; the new limit takes full effect once the old host exits. Candidate preparation does not alter the active budget, and lowering the limit does not discard existing bodies.
- **Scope**: This budget is **not** an RSS limit. It excludes JavaScript engine memory, temporary JSON/base64 bridge objects between host and scripts, jq worker intermediates, plugin-owned allocations, caches, and network protocol buffers. Per-script `memory_limit`, body-size, and concurrency limits still apply.
- **Monitoring**: `dae plugins status` reports current usage, effective limit, process peak, and rejected reservations.

## Execution order, HTTP forwarding, and capture

### Plugin pipeline and routing

- **Execution order**: Plugins run in declaration order: requests follow `A → B → upstream`, and responses follow `B → A`. Each plugin evaluates its scope independently against the request's initial admitted host and port; URL or `Host` rewrites do not activate another plugin's scope. Inside a Surge instance, module declaration order and "first matching script per direction" remain unchanged.
- **Request-routed vs. pure inspection**: Each `Plan.HTTP` entry carries both capture scope and routing behavior. By default, routing is resolved after HTTP processing; pure inspection plugins that never alter the target and always forward may set `PreserveRoute: true`. Request processing wins on overlapping scopes. Surge automatically marks modules with scripts, URL Rewrite, or Map Local as request-routed.
- **Routing resolution**: Request-routed connections pass scope and client admission, run HTTP rules, and then decide outbound, mark, `must`, and `block` from the effective target. A `block` on the original target does not prevent an admitted request from returning a local response or rewriting to an allowed target; a `block` on the new target still rejects it. Pure inspection preserves the existing kernel route, and unadmitted connections follow ordinary routing.
- **Connection pooling**: Forwarding and script subrequests share connection pools isolated by target, node, outbound, mark, and TLS verification mode. Traffic stats are attributed to the actual upstream connection.

### Coalescing, `:scheme`, and certificates

- **Cross-host coalescing (HTTP/2 and HTTP/3)**: Admitted HTTPS HTTP/2 and HTTP/3 connections allow same-port cross-host requests, including authorities outside the single-host certificate. Requests outside every HTTP scope skip all plugin hooks and keep the original `Alt-Svc`. Unless a plugin explicitly rewrites the URL scheme, host, or port, all streams keep the original ingress target, outbound, mark, and upstream TLS identity — path/query, authority, or `Host` header edits alone do not trigger new DNS lookups or routing. Only explicit URL-target rewrites and plugin-initiated requests resolve, route, and verify TLS for a new target. `domain()` routing matches the actual ingress target, not each stream's authority. `Flow.Host` exposes the application authority (not independent authentication evidence), while `Source`/`Destination` keep captured addresses. Port changes and HTTP/1 cross-host requests still return `421`.
- **HTTP/2 `:scheme`**: Inbound HTTP/2 preserves the original `:scheme`. If it disagrees with the ingress connection (including `:scheme=http` over TLS HTTP/2, which is not normalized to HTTPS), dae returns `421` before running plugins or selecting an upstream. See [Request scheme (Chinese)](../../zh/design/mitm-http.md#请求-scheme).
- **Local certificates**: Downstream handshakes issue a local single-host certificate without probing the upstream certificate, regardless of scope, script stage, or `PreserveRoute`. The local cache holds at most 256 entries, and leaf validity is capped at 24 hours and the CA's expiry. Upstream forwarding still verifies the upstream certificate's name, validity, and trust chain (returning an upstream error on failure). Local responses require no dialing. See [MITM HTTP forwarding and certificate identity (Chinese)](../../zh/design/mitm-http.md).

### HTTP/3

HTTP/3 shares the same CA, client switch, and plugin scopes with no separate toggle.

- Decryption begins only after a complete QUIC ClientHello advertises `h3` in ALPN.
- Both client and upstream legs use HTTP/3; plugin-initiated HTTP requests rematch TCP routing for the final target and use HTTP/1 or HTTP/2.
- Multiple connections, reconnects for the same source/destination/handshake domain, and same-port authority coalescing are supported.
- Cross-address migration, 0-RTT, and downstream TLS session tickets are not supported.
- In-scope requests keep only H3 `Alt-Svc` headers for the request's host and port; out-of-scope forwarding preserves the original `Alt-Svc`.

### eBPF direct forwarding and client admission

**eBPF direct forwarding is a core dae behavior.**

- **Selective capture**: The host generates TCP/UDP capture conditions only from positive domain/IP entries and their ports in HTTP scopes. Unrelated direct SSH, HTTPS, and other traffic stays in the kernel. dae never captures all TCP/UDP traffic or captures by port alone to make up for missing domain mappings.
- **DNS mapping dependency**: Domain capture reuses `domain()` DNS domain-to-IP mappings; literal IP conditions need no DNS. Without a mapping, an ordinary direct connection stays in the kernel even if a matching SNI/Host might appear later (connections already in userspace due to other rules can still match by hostname). Shared IPs and wildcards may bring in extra candidates, but the original hostname, port, exclusion order, and client switch decide whether plugins run. An exclusion in one scope does not cancel an allowance in another.
- **Mapping staleness**: Client-cached IPs can drift from dae's `DomainRegistry` (for example, after switching networks). Restarts restore the on-disk registry with original expiry times and reloads inherit the in-memory table; unobserved or expired mappings cannot trigger positive domain capture. See [DomainRegistry](dns.md#persistence-and-diagnostics).
- **Captured `direct` connections**: An explicitly captured connection routed to `direct` relies on dae userspace forwarding and drops when dae stops, unlike uncaptured eBPF direct traffic.
- **Client admission (`client_source_address`)**: Checked in eBPF before target scope routing. Device MAC overrides take precedence over config. Config accepts up to 4096 IP, CIDR, MAC, or `all` entries; the first match decides allow or deny, and the default is deny. An unknown MAC skips MAC rules but can still match IP or `all`; IPv4 and native IPv6 prefixes match separately.
- **Dynamic updates**: Settings publish by replacing the whole table, and userspace routing reuses the compiled result. Persistence or commit failure rolls back the previous settings and kernel table (rollback failure is reported explicitly). Once HTTP/MITM is turned off for a device, new ordinary direct connections stay in the kernel (DNS, proxy, and DNAT keep their own rules), while existing connections keep their lifetime policy.

## Status, metrics, and Go plugin storage

### Status and CLI commands

`dae plugins status` and the Web Plugins section separate compiled types, config enablement, instance lifecycle, and HTTP activation:

- `compiled_plugins` comes from the running daemon, not from a local `plugins.cfg`.
- Instance rows include disabled accepted instances and the `dae-mitm-test` diagnostic. `scopes` shows active HTTP scopes; `declared_scopes` shows declared scopes. Disabled instances skip Plan evaluation, report zero counts, and omit `details`.
- `http_active` means effective scopes can process HTTP (it does not guarantee client interception or worker health); `http_reason` explains why it is inactive.
- `--verbose` (`-v`) queries the daemon once and aggregates each plugin's full status output. `--instance ID` can select disabled instances while keeping the process-wide compiled list and memory budget. Plugins without a custom renderer show their raw JSON report; Surge skips absent disabled `details`; other render errors show the raw report, continue printing remaining plugins, and exit with an error.
- `--json` outputs `compiled_plugins`, `buffer_memory`, and `plugins`, taking precedence over `-v`.
- Status reflects only accepted configuration: failed reloads preserve old state, while disabled-only edits refresh status without replacing protocol hosts or the API handler. Ordinary `dae status` text does not expand plugin details.

Plugin-specific inspection commands query the daemon over the Unix socket and do not require `api.listen`:

- `dae plugins surge status` — inspect Surge modules.
- `dae plugins <type> status --instance <ID>` — external plugins (for example, `dae plugins bilijump status --instance personal`) or generic fallback status.
- `dae ca` — manage local certificates.

See [Management page/API](api.md) for status fields, the [Build Guide](../user-guide/build-by-yourself.md#external-plugins) for compiling external plugins, and the [Plugin API](../../../component/plugin/README.md) for plugin development.

### Prometheus metrics

Plugins can register Prometheus metrics via `RuntimeServices.Metrics`, served alongside core metrics at `/metrics` on the unified API. Built-in `surge` and optional `dns-cache` and `dns-router` already expose metrics. The host automatically attaches `plugin_type` and `plugin_instance` labels, and metrics reset when an instance is rebuilt. See [Metrics and PromQL examples](metrics.md).

### Go plugin persistent storage

Go plugins can persist state through `RuntimeServices.Storage` (`Get`, `Put`, `Delete`), with an 8 MiB per-value limit, atomic replacement, and disk sync:

- **Location and permissions**: Stored under `DAE_LOCATION_CACHE/plugins/state/` (default base `/var/lib/dae`), with mode `0700` for new directories and `0600` for files.
- **Directory layout**: Default instances (where instance ID equals type) use `<type>/`; named instances use `<type>@<instance>/` (for example, `plugins/state/bilijump/` and `plugins/state/bilijump@personal/`). Type and instance names are escaped separately (including `@`), preventing collisions. Paths do not depend on instance count, so adding another instance never moves existing data.
- **Lifecycle**: Matching type and instance names reuse data across reloads and restarts; renaming or disabling an instance does not delete files. Format, expiry, and toggles are plugin-defined (for example, `bilijump` persists captured login Cookies by default, keeps original expiry across reloads, and supports `persist_cookie: false` for memory-only storage). See the [Persistent storage API](../../../component/plugin/README.md#persistent-storage).

## Troubleshooting intermittent HTTP / gRPC failures

Temporarily set `global.log_level` to `trace` to trace MITM requests from ingress through response completion (including pass-through modules that only declare capture domains). Correlate events with `connection_id` and `request_id`.

- `path_id` is the first 16 hex digits of the SHA-256 digest of the escaped path (without query parameters), useful for checking whether a failure and retry hit the same path.
- `host` and `connection_host` identify the connection's original host; `request_authority` is the current request's normalized host and port (`invalid` when malformed).
- Automatic diagnostics never log raw paths, query parameters, authentication headers, or bodies.

| Event | What to inspect |
| --- | --- |
| `mitm_request_begin` | Captured host, port, original source/destination addresses, client HTTP protocol, and path digest |
| `mitm_certificate` | Local single-host certificate (`certificate_source=single`), certificate digest, and DNS/IP SANs (`trace`) |
| `mitm_authority_coalesced` / `mitm_authority_rejected` | Accepted H2/H3 cross-host requests (`trace`; `plugin_scope=false` means plugins are skipped) or rejected authorities (`debug`), recording both connection and request host identities; actual forwarding target is decided after plugin execution |
| `mitm_upstream_connection` | Upstream local/peer addresses, `reused`, `was_idle`, `idle_ms`; transport retries may emit multiple events |
| `mitm_upstream_tls` / `mitm_upstream_written` / `mitm_upstream_first_byte` | TLS ALPN, request write, and first-byte timing (`elapsed_ms` starts at this upstream attempt) |
| `mitm_upstream_response` | Upstream HTTP status, protocol, and declared body length (headers received only) |
| `mitm_request_end` | Final HTTP status, total duration, body bytes read/written, `body_eof`, errors, and final `grpc_status` |
| `mitm_response_failed` | Response body read or downstream write/flush failure (`debug`) |
| `mitm_http2_error` / `mitm_connection_end` | Client HTTP/2 protocol error (`debug`) and TCP connection end (`trace`) |

### Reading outcomes and 421 reasons

- **`mitm_request_end.outcome`**: `completed`, `local_rejection`, `processing_error`, `transfer_error`, `aborted`, `canceled`, or `upgrade`. `completed` only means host HTTP handling finished — still check the HTTP and gRPC status. Bytes written count data handed to the HTTP server, not client acknowledgment. `grpc_status` is read after body EOF from either normal trailers or trailers-only headers (`missing` = absent, `invalid` = malformed). Upgrade tunnels do not report HTTP body byte counts.
- **Local `421` `reason`**: `scheme_mismatch` (preserved request scheme differs from the transparent listener), `invalid_authority` (malformed), `authority_port_mismatch` (different port), or `authority_mismatch` (protocol disallows cross-host). Other cross-host requests are not rejected locally. Upstreams can also return `421` — check `outcome` to distinguish local rejection. Compare `connection_host` with `request_authority`, and `connection_scheme` with `request_scheme` (HTTP/2 preserves the client's original `:scheme`).

### Capturing logs

When a failure happens, note the timestamp, retry once normally, and capture logs covering several minutes before and after. On systemd:

```sh
sudo journalctl -u dae --since "10 minutes ago" -o short-iso-precise > mitm-failure.log
```

Key checks when analyzing the log:

- No `mitm_request_begin` event: check capture mappings, TLS handshakes, and the connection layer.
- Absence of `upstream_error` does not guarantee a complete response, and HTTP `200` does not guarantee gRPC success.
- If a body transfer error occurs after response headers are sent, dae aborts the HTTP/1 connection or resets the HTTP/2 or HTTP/3 stream rather than completing a truncated response.
