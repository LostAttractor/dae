# API and independent clients

`dae status`, its `--verbose` and `--recent` modes, and `dae plugins surge status` read runtime state through the same API client. The Web application communicates through HTTP APIs.

## Build and connect

With Go 1.27.2+ (or inside `nix-shell`):

```sh
make client
sudo ./dae-client status
./dae-client status --api https://192.168.1.1:9080 --recent
./dae-client plugins status --api https://192.168.1.1:9080 --json
./dae-client plugins status --api https://192.168.1.1:9080 --verbose
./dae-client plugins surge status --api https://192.168.1.1:9080 --instance personal
./dae-client status --api unix:///var/run/dae.sock --json
```

`make client` runs `CGO_ENABLED=0 go build -trimpath -o dae-client ./cmd/dae-client`. It needs no eBPF generation, clang, kernel headers, native runtime or daemon submodules. Go dependencies must already be cached or downloadable. Cross-compilation is supported, for example `GOOS=darwin GOARCH=arm64 make client`.

| Option | Meaning |
| --- | --- |
| `--api` | Defaults to `DAE_API_ENDPOINT`, then `unix:///var/run/dae.sock` |
| `--timeout` | Request timeout, default `10s` |
| `DAE_API_KEY` | User or administrator key, sent as Bearer over HTTPS only |
| `--api-key-file` / `DAE_API_KEY_FILE` | Read a key file, taking precedence over `DAE_API_KEY` |
| `--api-ca` / `DAE_API_CA` | Pin client TLS trust exclusively to the PEM CA file |
| `--json` | `status`: full snapshot, mutually exclusive with `--verbose` and `--recent`; MITM report commands: filtered instance array |
| `--color` | `status` text colors: `auto` (default), `always`, or `never` |

`status --color always` (or `--color=always`) preserves ANSI colors in pipes and
redirected output; `--color never` disables them. Both override the environment.
The default `auto` retains terminal detection and the `FORCE_COLOR`, `NO_COLOR`,
and `TERM` settings. This applies to ordinary, `--verbose`, and `--recent` text
views; `--json` always emits plain JSON. With `watch`, also enable its `--color`
(`-c`) option to display the colors:

```sh
watch --color -n 2 'dae status --recent --color always'
```

The standalone client also supports this, for example
`watch --color -n 2 'dae-client status --recent --color always'`.

Commands that wait for API responses (`status`, `selector`, `client`, `explain`,
and plugin status/list/run/store migrate commands) show a spinner on terminal stderr after
150 ms. It clears before results or errors are printed. Animation is disabled
for `--json`, redirected stderr, and `TERM=dumb`; stdout remains available for
pipes and redirection. Script run commands wait for acceptance, not script completion.

### Manage selectors

Both `dae` and `dae-client` provide:

```sh
dae selector                         # All selectors and candidates; * marks the actual choice
dae selector proxy                   # One group, including candidate IDs
dae selector set proxy 'Hong Kong'    # Exact display name
dae selector set proxy NODE_ID       # ID, including namesakes or different entrances
dae selector reset proxy             # Restore the explicit selector(n) default
dae selector proxy --json
```

Duplicate names require an ID rather than guessing by list order. Connection flags and environment variables are the same as for status. The daemon applies and persists changes; the CLI never edits the state file directly. Missing or ambiguous preferences remain visible alongside the temporary actual choice and can be restored on a later reload. Reset requires a configured default.

The Unix socket remains mode `0600` and is available regardless of `api.listen`. Neither command entry point elevates privileges automatically; use `sudo` or existing file system permission for the local socket.

On Unix the CLI ignores remote key and CA files, and the SDK sends no Bearer key.

Enable the [TCP API](api.md) and supply `user_key` or `admin_key` over HTTPS through `DAE_API_KEY` or `--api-key-file`. Credentialless status requests require both explicitly enabled `allow_lan_anonymous` and verified LAN ingress. Clients bypass environment proxies and reject redirects. Native direct endpoints use the actual API IP:port and trust the daemon CA. Alternatively, target an HTTPS reverse-proxy domain and trust its frontend certificate; self/device routes and CA/MITM verification still require direct access. CLI, SDK and Prometheus use explicit keys rather than browser cookies; raw-key requests without Origin are unaffected by `web_origins`.

The Go SDK owns its transport and does not depend on application changes to `http.DefaultTransport`. With `client.Options.Timeout` unset, ordinary requests default to ten seconds; `Profile` uses the sampling duration plus ten seconds of transfer allowance, so the default 30-second CPU capture gets a 40-second request timeout. Explicit Timeout values and caller contexts remain effective, and profiling does not mutate the concurrently shared client's timeout. Successful responses are limited to 32 MiB and error bodies to 8 KiB. Oversized error bodies still preserve the HTTP status in `client.Error.StatusCode`.

Status tables left-align every column uniformly with two-space gutters and compact `a/b` values (`UP/24H`, `FAIL/DUR`, `USED/LIMIT`, `AVG/MAX`, `CONNS`) without interior padding spaces. Display widths account for CJK text and ANSI colors.

## Capacity tables

Ordinary, `--verbose` and `--recent` status render the same `tables` snapshot under a `Tables` section when entries are visible.
`domain-registry` reports retained-history estimated bytes and the budget in
its `used` and `limit` fields. This is not process RSS. The CLI and Web display
these as IEC sizes (e.g. `1 MiB / 64 MiB`); JSON retains the byte counts. Its `breakdown.pairs`
counts retained pairs separately from memory. Its detail line also shows
`omit` behavior, domain, IP, address-family and GC counts, current incomplete
buckets, and cumulative pair omission events. Other tables and resource pools are grouped under
`Kernel tables` and `Userspace tables`, with `NAME`, `USED/LIMIT`, `USE%` and
`ON FULL` columns (rendered in a two-column grid when wide enough). These include dynamic kernel hash/LRU tables and the global
UDP source, packet-resource and reply-socket pools. `--verbose` lists all of them.
Ordinary and `--recent` views list only tables with an active `alert`. The CLI
and global Web status page show the same level and reason from the daemon:

| Condition | Alert |
| --- | --- |
| Table cannot be read | `warning`; usage is unknown, not zero |
| Registry buckets have incomplete history, or kernel slots cannot hold all eligible domain IPs | `degraded`; domain routing coverage is reduced |
| Kernel changes await retry | `warning`; pending work alone does not prove a loss of coverage |
| A bounded `reject` or `omit` table uses **more than 80%** of capacity | `warning`; exactly 80% is not an alert, and a full table alone is not evidence of rejected or omitted entries |

The daemon reports the first applicable condition per table. LRU (`evict`) tables
and unlimited tables (`on_full: unlimited` or `limit: 0`) do not warn on utilization.
Thresholds use raw counts, not rounded percentages. Alerts clear when the condition
clears; a cumulative pair omission count alone never triggers one. The
`domain-kernel` detail shows `CANDIDATES`, `OMITTED` and `PENDING`: omitted candidates
are `max(0, candidates - limit)`, independent of pending writes and incomplete buckets.
`--json` retains the raw counts and optional `alert` (`level`, `message`).
Plugin-defined reports remain separate in plugin status.

## Traffic table

For `selector` groups, the API's `nodes` includes only selected, continuously monitored, currently testing, or actively connected nodes. All status modes respect this scope; group/global totals still include omitted paths. Fetch `/api/selectors` for every candidate and its last test result.

All text status modes end with a shared `Traffic` table:

```text
TARGET                UP 1M         DOWN 1M       AVG/MAX ↑      AVG/MAX ↓      TOTAL ↑       TOTAL ↓
ALL                   ▂▂▂▂▂▂▂▂▂▂▂▂  █▂▂▂▂▂▂▂▂▂▂▂  54.3/146Kbps   2.48/20.8Mbps  12.2M         128M
direct (kernel)       ▃▂▄▅▃▃▃▃▃▂▃▃  ▄▅▅█▄▅▆▄▃▃▃▃  2.77/6.00Kbps  5.26/11.2Kbps  4.99M (41%)   42.5M (33%)
direct (userspace)    ..........▁▁  ..........▁▁  0/0bps         0/0bps         63.5K (0.5%)  112K (<0.1%)
proxy_jp · lightsail  ▂▂▂▂▂▂▂▂▂▂▂▂  █▂▂▂▂▂▂▂▂▂▂▂  51.5/144Kbps   2.47/20.8Mbps  7.15M (59%)   85.4M (67%)
```

- Ordinary status shows groups with active connections or cumulative payload bytes,
  including their selected or active/data-bearing dialers. `--recent` shows only
  groups and dialers with a nonzero upload or download sample in the last minute;
  selection, active connections and historical totals alone do not keep a row visible.
  After filtering, one dialer gives a `group · dialer` row; the dialer
  name identifies the visible dialer, while the figures still describe the whole group.
  Multiple dialers give a `group` parent row followed by indented tree rows (`├`/`└`). Distinct IDs
  remain separate even if their names match. `--verbose` expands groups with traffic or active
  connections (summarizing remaining zero-byte dialers as `N idle`) and lists completely idle
  groups in an `Idle (0B)` footer line.
  Built-in direct uses one `direct (userspace)` row with its group totals.
- `ALL` is always shown and uses daemon statistics; group rows, including collapsed
  rows, use group statistics from the API, including retired paths. Dialers are accounted for
  separately in each group. These aggregation levels should not be added together.
  `TOTAL ↑` and `TOTAL ↓` are cumulative payload bytes, preserved across reloads
  and reset on daemon restart.
- `direct (kernel)` is already included in `ALL`, not in the userspace `direct`
  group. Nonzero rows show each direction's cumulative share of `ALL` inline
  beside `TOTAL ↑` and `TOTAL ↓` (`(56%)`, `(0.2%)`, `(<0.1%)`); `ALL` and zero
  counts omit the suffix.
- `UP 1M` and `DOWN 1M` contain the twelve most recent completed five-second
  throughput samples, oldest first. Both directions share a scale within each
  row; rows scale independently. Missing history shows `-`.
- The `AVG/MAX` columns follow the graphs and precede `TOTAL ↑/↓`, showing each
  direction's average and maximum bit rates over the available samples. When the full table
  exceeds the terminal width, `TARGET` flexes down before hiding `AVG/MAX`;
  remaining overflow is clipped at the right edge.
- The shared `TARGET` label uses at most 42 display columns. Long labels
  are elided with `…`, and the `· dialer` suffix is dropped when space is tight.
  Whitespace within names is normalized so each entry occupies one row.

## Recent status view

All text modes render built-in direct in the header with active and lifetime connection
counts, plus `fallback N` when nonzero. It has no connectivity check or
availability history. `--verbose` also shows its per-network connection counts inline.
Built-in block remains hidden by the daemon unless present. Ordinary status lists every path
with active/selected paths placed first in a width-adaptive table, while `--verbose` renders
every path in config order using a two-tier layout with wrapped metadata and untruncated
`cause:` diagnostics.

`status --recent` puts each proxy group's current selection and connectivity on one row,
followed by the shared traffic table at the bottom.
For example, without color:

```text
dae unstable-20261119  HEALTHY  up 28m17s
Conns   116/3900 userspace · direct 8/120 (6.9%/3.1%), fallback 3

── Groups ──────────────────────────────────────────────────────────────
GROUP     STATE  24H      1H          CONNS                   SELECTED
proxy_hk  UP     100.00%  ......++++  0/100 (0.0%/2.5%)       Hong Kong 2
proxy_jp  UP     100.00%  ......++++  108/3780 (93.1%/94.5%)  lightsail
```

- `CONNS` shows active and lifetime connections, with each nonzero group's share relative
  to the corresponding daemon-wide userspace count (omitted below 80 columns). Fallback is a single
  process-lifetime direct counter, not a per-node, per-group or per-network metric.
  It counts no-connectivity fallback connections established in userspace, excluding
  fallback flows forwarded directly by eBPF, survives reloads and resets on restart; it is not the number currently using fallback.
- `SELECTED` uses `selected_node_ids`. This compact view only includes confirmed
  capabilities or live selections; `unknown` and `unsupported` networks without
  a current selection are omitted. If all displayed networks select one node,
  only its name is shown.
  Different selections are joined with semicolons and prefixed with `ipv4:`, `ipv6:`, `tcp:`,
  `udp:`, or explicit network names. Confirmed networks without a current
  selection show `-`; a group with no selection also shows `-`. `random` means per-connection
  selection with no stable group-level node. Existing connections may still use
  previously selected nodes.
- `STATE`, `24H`, and `1H` show current state, time-weighted
  availability, and ten six-minute connectivity buckets. Without color,
  `+`, `x`, and `.` mean available, unavailable, and
  unobserved. Color terminals use green/red dots and gray hollow dots. Unchecked
  groups show `N/A`, with `-` for availability and history.
- Group names use at most 20 display columns; each node selection uses at most
  32, with longer names elided using `…`, including CJK text and ANSI colors.
  Table headers, group rows and daemon summaries fit within the terminal width without
  wrapping into continuation lines; without a known terminal width, lines are not clipped.

## Independently deployable Web assets

```sh
make web
# Or build directly within the frontend directory:
make -C web
```

`web/` owns the TypeScript frontend source, build configuration and tests. `make web` writes to `build/web/` (configurable with `WEB_OUTPUT`); `make -C web` writes to `web/dist/`. Both require Make, Node.js 26.13+ and pnpm, without Go. Make installs the pinned frontend dependencies as needed and runs strict type checks before building. `dae-client` contains only terminal commands and does not include Web assets.

The bundle contains `index.html`, JavaScript and CSS under `assets/`, `dae-web.json` API-target metadata, and dependency license notices. The React interface uses Cloudflare's Kumo components with light and dark palettes that follow the system preference, and responsive Recharts traffic charts. Overview shows quick selectors, this device's settings and status; Setting separates device management, shared outbound choices and diagnostics into sections. All frontend dependencies are bundled locally. To update the UI without rebuilding dae, deploy the bundle and set `DAE_WEB_ROOT` in the daemon's service environment:

```sh
DAE_WEB_ROOT=/opt/dae-web dae run -c /etc/dae/config.dae
```

Assets are read on each request. Replace the complete bundle directory when updating; missing files return `404`. The entire directory and its subdirectories are public; put only frontend assets there. New JS, CSS and nested assets require no daemon routing changes. The API handler takes precedence for `/api/` and certificate download paths.

Charts load on demand when Overview has traffic samples. The build includes gzip sidecars, which dae serves to clients accepting gzip without runtime compression. Content-hashed JS/CSS under `assets/` use a one-year immutable cache; HTML and unhashed files use `no-store`. Deploy all chunks and sidecars together, and keep existing hashed filenames immutable.

Serve static assets with nginx or another server. `DAE_API_URL` fixes the API target during development and production builds; when unset, the page uses relative `/api/`. An explicit target must be an HTTPS origin (including a reverse-proxy domain), without a path prefix, userinfo, query or fragment. There is no runtime address selector or browser-storage override. Rebuild and redeploy the complete bundle to change the target.

The frontend constant and `dae-web.json` come from the same target parser. The daemon reads metadata from the actual embedded or `DAE_WEB_ROOT` bundle and combines it with verification destinations to generate CSP; there is no duplicate API-target setting. Missing or invalid metadata prevents page serving. An independent static server must use a matching CSP: default same-origin proxying needs only `connect-src 'self'`; same-site direct deployments allow only their fixed API and required proof endpoints, never unrestricted `https:`. Browsers impose limitations on IPv6 CSP host sources; client and server validation still require exact endpoints.

### Same-site direct access

Native dae APIs accept literal IP addresses only. For an independent HTTPS page on port 8443 of the same IP, directly calling dae on HTTPS port 9080:

```sh
DAE_API_URL=https://192.168.1.1:9080 make web
```

```text
global { lan_interface: br-lan }
api {
  listen: '9080'
  user_key: 'replace-with-a-user-key'
  admin_key: 'replace-with-a-different-admin-key'
  web_origins: 'https://192.168.1.1:8443'
}
```

The browser must trust both the static page certificate and dae CA. These endpoints are same-site but cross-origin, so the exact page origin and credentialed CORS are still required. `SameSite=Strict` does not support arbitrary cross-site deployments. Different LAN IPs, or an HTTP page calling an HTTPS API, are not equivalent same-site login setups. Direct access retains real ingress identity; self-service still requires LAN/MAC evidence.

### Same-origin HTTPS reverse proxy

Deploy a default bundle (without `DAE_API_URL`) at `https://dae-ui.example.com`; the browser calls nginx through same-origin `/api/`. The browser trusts the page certificate, while nginx obtains dae's public CA through a trusted channel and verifies its upstream. Never copy the CA private key or inject a long-lived API key into proxy requests. For example, configure dae with:

```text
api {
  listen: '192.168.1.1:9080'
  admin_key: 'replace-with-a-private-admin-key'
  web_origins: 'https://dae-ui.example.com'
}
```

Minimal nginx `server` configuration (replace certificates, asset directory and actual API IP):

```nginx
server {
    listen 443 ssl;
    server_name dae-ui.example.com;
    ssl_certificate /etc/nginx/dae-ui/fullchain.pem;
    ssl_certificate_key /etc/nginx/dae-ui/key.pem;
    root /srv/dae-web;
    index index.html;

    location / {
        try_files $uri $uri/ =404;
    }
    location /api/ {
        proxy_pass https://192.168.1.1:9080;
        proxy_ssl_trusted_certificate /etc/nginx/dae-ca.pem;
        proxy_ssl_verify on;
        proxy_ssl_name 192.168.1.1;
        proxy_set_header Host 192.168.1.1:9080;
        proxy_set_header Origin $http_origin;
        proxy_set_header X-Dae-Proxy 1;
    }
}
```

Preserve API paths, cookie attributes, Origin and Fetch Metadata. Always overwrite `X-Dae-Proxy`, regardless of a client-supplied value. The upstream Host must match dae's actual IP:port, so the preserved page Origin still belongs in `web_origins`. Both hops use TLS: never substitute HTTP/Unix upstreams or disable certificate verification.

Proxy requests receive only key/cookie privileges, not the proxy machine's LAN/MAC identity. Management, explicit-MAC operations and CA downloads remain available; anonymous LAN, self/device routes and browser CA/MITM verification do not. The page reports verification as unavailable rather than treating a proxy handshake as browser trust. The presence of `X-Dae-Proxy`, `Forwarded`, `X-Forwarded-*` or `X-Real-IP`, even empty, only removes capabilities and never grants identity. Ordinary TCP cannot reliably identify an unmarked proxy; setting the marker is part of the deployment contract. Cookies are not isolated by port: use a dedicated management hostname, not one shared with untrusted HTTPS services.

`make` and `make test` run `make web-assets` to build the frontend and replace `internal/webui/assets/` with its output before compiling Go. Generated bundles are ignored by Git; only `web/src/` is edited. When invoking `go build` or tests of `internal/webui` or `cmd` directly, first run `make web-assets` alongside the usual daemon build prerequisites. Client-only builds and tests do not need this step.

`dae plugins status`, plugin status commands and the standalone client share API connection options and report rendering. Select the connection with `--api`, `--timeout`, `DAE_API_ENDPOINT` and `DAE_API_KEY`; filter reports with `--instance`. The standalone entry point explicitly registers Surge’s lightweight client package, providing `plugins status` for any plugin report and `plugins surge status` for Surge tables without loading runtime plugins. `status` and `status --recent` show daemon state; runtime and worker statistics appear in `plugins surge status` and `plugins status --verbose`. Report commands emit an object containing the process-wide `buffer_memory` budget and filtered `plugins` array with `--json`; `status --json` emits the complete daemon snapshot.

`dae plugins surge list` flattens cron/generic effective scopes: every definition has a local row, and isolated scripts add device rows. Text explicitly distinguishes local/device MAC/unknown rather than inferring local from an empty MAC. Count and resolve definitions by instance/module/name, not rows. `dae plugins surge run demo.tool --instance surge --module tools` always executes locally, never automatically selecting a sole LAN device. For isolated scripts, add `--mac 02:00:00:00:00:50` to select a currently MITM-enabled device. MAC on a shared script returns 400 and asks to omit it; unavailable discovery returns 503; disabled devices or busy same-scope tasks return 409. Acceptance contains `status.scope` and device-only `status.mac`. Local work needs no LAN discovery, MITM or CA; status/list read snapshots without discovery I/O. Notifications group by instance, scope, MAC, module, script and type, displaying 3 per group. Terminal text is escaped; JSON preserves original values. See [Surge isolation, sharing risks and execution semantics](surge-module.md#manual-triggers).

Both command entry points support device storage migration:

```sh
dae plugins surge store migrate 02:00:00:00:00:11 02:00:00:00:00:22 --instance surge
dae-client plugins surge store migrate 02:00:00:00:00:11 02:00:00:00:00:22 --instance surge --json
```

Arguments are old MAC then new MAC. Without `--instance`, exactly one Surge instance must exist in the scoped status snapshot; zero or multiple instances fail without mutation. Module/task lists and device eligibility do not participate in selection. The command normalizes and validates distinct nonzero unicast six-byte MACs, then sends exactly one mutation. `--json` prints `instance`, `from_mac`, `to_mac` and `keys_moved`; text output escapes terminal controls. The daemon moves the whole device partition, not individual scripts, and never merges or overwrites an existing destination, even an empty one.

First stop old-MAC traffic/background eligibility and other processes writing the same store, then verify the target MAC and absence of target data. Authorization changes are separate. No current device presence or MITM permission is required; local data, notifications, counters and isolation configuration are untouched. Memory-only mode moves current runtime data without enabling persistence or preserving it across reloads; no active storage runtime returns `503`. Existing target or executing source/target scripts return `409`; a later old-MAC execution may recreate its partition. A published-but-durability-unconfirmed `500` means the move took effect. Timeout or connection failure also does not prove data was unchanged: do not automatically retry. See [storage API semantics](api.md#api), including cross-process limits.

TCP APIs, metrics and pprof share `api.listen` and authorization. Optional static files occupy remaining paths; Unix provides only APIs. The page uses its build-fixed target; login keys travel only from an HTTPS page to an HTTPS API. On the HTTPS management page, API calls and CA downloads include the HttpOnly cookie. HTTP setup requests omit credentials; challenge proofs omit all credentials.

## Architecture

| Directory | Responsibility |
| --- | --- |
| `api` | Public data contracts, verified ingress identity, operation errors and network order; standard library only |
| `api/client` | Concurrent reusable HTTP/Unix client, authentication, JSON and typed errors |
| `client/status` | Daemon snapshot rendering and generic plugin summaries, without runtime access |
| `client/cli` | Shared API connection options, instance filtering and explicit plugin command registration |
| `plugins/surge/api`, `plugins/surge/client` | Plugin-owned report schema, decoding, display and lightweight commands |
| `web` | Frontend source, browser requests and independent build |
| `internal/webui` | Embedding and static serving of frontend build output |
| `cmd/dae-client` | Independently buildable entry point |
| `internal/daemon` | Composing handlers, authentication, certificates and monitoring from accepted configuration; publication and reload coordination |
| `internal/apiserver` | TCP/Unix listeners, reload draining, HTTP routing, authorization and validation; runtime access through stores |
| `control` | Runtime projection, LAN identity, settings application and persistence |

Runtime and client code use `api` types directly. `internal/apiserver` owns the server-side protocol and transport without importing the control plane, clients or frontend. `handler.go` declares an access policy for each route; `access.go` gates Unix, LAN, device and key/session access; `auth.go` validates Bearer credentials; `session.go` handles raw-key login, cookie clearing and signed sessions with absolute expiry; `request.go`, `device.go` and `selectors.go` validate and handle operations; `server.go` and `unix.go` own listener lifecycle. The control plane supplies the stores defined in `state.go` and shares ingress identity and operation errors through `api`, without importing `internal/apiserver`. The server maps those errors to HTTP responses. `control` does not import UI packages; `internal/daemon` composes API and Web handlers. Unix and TCP use the same API handler, and reloads drain old requests before retiring the control plane.

The frontend boundary consists of its public build output and the HTTP API contract. `web/` builds independently within this repository; Go owns embedding and routing. API contracts, clients and generated frontend types are updated and verified in the same change.

`make client-test` runs tests with CGO disabled, checks OpenAPI against the Go wire types and rejects transitive imports of daemon implementation packages. CI runs it in a standalone job that needs neither Clang nor generated eBPF. TUI navigation, sorting, polling and presentation belong in client packages; only new runtime data or operations require daemon changes.

## API reference

See [Decision explanations and client management](explain.md) for read-only explanations, membership previews and device administration through the same independent API client.

The [OpenAPI 3.1 document](../../api/openapi.json) describes all operations and fields. Edit it directly; `make client-test` checks fields, required properties, types and array lengths against the Go contract. See [API configuration](api.md) for persistence and routing semantics, and the [detailed Chinese reference](../../zh/configuration/api-client.md) for field explanations and a complete Go example.

| Operation | Response / requirement |
| --- | --- |
| `GET /api/status` | `StatusSnapshot`; TCP uses a user/admin key or session, or explicitly enabled anonymous LAN access; Unix uses file system permissions |
| `GET /api/selectors` | `SelectorsResponse`; user authorization; `auth_mode` is `user_key`, `admin_key`, `lan` or `unix` |
| `PUT` / `DELETE /api/session` | Raw HTTPS key login: `200` JSON `{role, expires_at}` and `__Host-dae-session` cookie; logout: `204`, clears the cookie without revoking copies; requires `X-Dae-API: 1` |
| `PUT /api/selectors/{group}` | `SelectorState`; admin, `{"node_id":"..."}` |
| `DELETE /api/selectors/{group}` | Restore explicit `selector(n)`; admin, empty body; `409` without a default |
| `POST /api/probes` | `202` + `ProbeResponse`; admin, `{"outbound":"group","node_id":"..."}`; omit or leave `node_id` empty for the entire outbound |
| `POST /api/resources/refresh` | `202` + `Operation`; admin, empty body; refresh accepted resources, `409` if a refresh is queued/running |
| `GET /api/resources` | `ResourceRefreshStatus`; admin; latest API/automatic refresh and next check |
| `POST /api/operations` | `202` + `Operation`; admin; submit reload, suspend or refresh and receive a unique ID |
| `GET /api/operations/{id}` | `Operation`; admin; `404` for unknown or expired IDs |
| `POST /api/plugins/{instance}/store/migrate` | `200` + `ScriptStoreMigrateResponse`; admin, `ScriptStoreMigrateRequest` with `from_mac` and `to_mac`; synchronous, no values returned |
| `GET /api/device` | `DeviceState`; direct identifiable LAN caller, TCP only |
| `GET /api/device/status` | `DeviceStatus`; MAC-attributed upstream traffic, connections and used outbounds for the direct LAN caller |
| `POST /api/device/mitm-tests` | `201` + `MITMTest`; empty body, creates a short-lived browser challenge |
| `GET /api/device/mitm-tests/{id}` | This device's observations; `404` after expiry or configuration replacement |
| `PUT` / `DELETE /api/device/sets/{name}` | Join / leave a set; empty body |
| `PUT /api/device/mitm` | Explicit override, `{"enabled":true}` or `{"enabled":false}` |
| `DELETE /api/device/mitm` | Restore configuration; empty body |
| `GET /api/certificate` | Public CA name, SHA-256 fingerprint, and optional `mitm_test_generation` and `mitm_test_origins` |
| `POST /api/certificate/tests` | `201` + `CertificateTest`; empty body, issues a temporary certificate held in memory without replacing the management certificate; TCP API only |
| `GET /api/certificate/tests/{id}` | `CertificateTest` over HTTPS using a challenge certificate; success consumes the challenge; management or older challenge connections receive `409` and close for retry |
| `GET /api/certificate/ca.pem`, `/api/certificate/ca.cer`, `/api/certificate/ca.mobileconfig` | User-authorized CA downloads, `404` when unavailable |

`RefreshResources(ctx)` returns an `Operation`; query `Operation(ctx, id)` to
follow that request. `ResourceRefreshStatus(ctx)` returns the latest refresh as
`operation` and its next check as `next_check`. `SubmitOperation(ctx,
api.OperationRequest{Kind: "reload"})` submits a generic operation; `Abort` applies
only to reload and suspend. Refresh uses resources from the accepted configuration;
configuration-file changes require `dae reload`. See [resource refresh](api.md#resource-refresh).

JSON mutations require `X-Dae-API: 1`, supplied by the SDK; MITM changes additionally require the current CA fingerprint in `X-Dae-MITM`. `client.Options.APIKey` accepts user or administrator keys and `RootCAs` selects trusted roots. TCP credentials require HTTPS, Unix uses filesystem permissions, and anonymous LAN access grants only user privileges. See the [access model](api.md#access-and-connections).

The access gate runs before body parsing, feature checks and resource lookups, and passes the identity verified for this request to the handler. Administrator credentials cannot replace device identity. Current-device context and current-device explanations require verified LAN ingress; membership, MITM and MITM tests additionally require a nonzero unicast Ethernet MAC. Missing or invalid key/session credentials return `401` with `WWW-Authenticate: Bearer realm="dae"`; failed LAN/device authorization returns `403`, including device self-service over Unix. Protected resource lookups return `404` only after authorization. MITM tests belonging to another device also return `404` to conceal their existence. Unknown routes remain `404`; CA download/metadata routes require user privileges but no device MAC.

URL-encode names as path segments. Bodies are limited to 1 KiB, or 64 KiB for explanations and membership previews. JSON requires `Content-Type: application/json`, and other requests must have empty bodies. API query parameters are rejected. Browser origins follow the access model described above; certificate challenges bind their initiating origin. TCP Host must match the literal router address and listener port. GET routes also accept HEAD.

Successful state operations return `200`; probes return `202` with accepted targets; raw-key login returns `200` with `{role, expires_at}` and an HttpOnly session cookie, and logout clears the cookie with `204`. POST also requires `X-Dae-API: 1`, supplied by the SDK. Application errors have `{"error":"message"}`; route/method errors and some certificate errors may be plain text. Treat the HTTP status as the contract, rather than matching error text: `400` invalid input; `401`/`403` authorization; `404`/`405` resource/method; `409` changed CA, a certificate challenge requiring a fresh handshake, absent selector default, or unsupported probe target; `413`/`415` body size/media type; `500` application or persistence failure; `503` startup/reload.

Idle device statistics expire after their last minute of history; returning devices start a new observation period. `DeviceStatus.started_at` identifies that period and is zero when no observation exists.

The device SDK exposes `DeviceStatus(ctx)`, `StartMITMTest(ctx)` and `MITMTest(ctx, id)`. The last two create/read a challenge; `VerifyMITM(ctx)` completes verification from the calling client. Browser verification must send the proof HTTPS requests from that browser. Validate the returned `MITMTestProof` ID and fingerprint together with authenticated API observations. Discard only MITM results when `mitm_test_generation` changes.

Independently test CA trust with an authorized `POST /api/certificate/tests`, then read `/api/certificate/tests/{id}` over HTTPS on the same API port from the browser being tested. The POST issues a temporary certificate and new key held only in memory and returns `id`, `ca_fingerprint` and `expires_at`. The proof GET must use this or a newer challenge certificate for the same source/router IP pair; management certificates never prove a challenge. Retry `409` responses after the server closes the old connection. The Web client permits at most eight attempts within a shared ten-second deadline. Omit credentials, reject redirects, disable caching and compare the proof ID and CA fingerprint with the POST response. Success consumes the challenge; consumed or expired IDs return `404`. Challenges expire after one minute. Once none remain for the address pair, new connections use the original management certificate again. Clients sharing a source IP share the temporary selection; persistent certificate files stay unchanged.

Proof GET allows only its initiating Origin. Ordinary metadata follows user authorization and cannot prove trust. The proof requires no MAC, uses a fresh temporary certificate, and only CA changes invalidate the result.

## Snapshot semantics and TUI integration

The current status schema is `18`. Top-level `direct_fallback_connections` contains the single direct fallback counter; `PathStats` contains active/total connections, payload totals and history without fallback fields. Prometheus exports `dae_fallback_connections_total` as one unlabeled process counter. `tables` covers kernel tables and userspace resource pools with `scope`, `on_full` and optional `error` and `alert`; `limit: 0` means unlimited and a nonempty `error` makes `used` unavailable. Domain `breakdown.gc` counts time-collected pairs. Kernel `candidates` reports IPs eligible before capacity selection. The top-level `buffer_memory` object reports the process-wide body buffer budget even with no active plugins. Plugin state is carried in `plugins`; optional `details` contains the plugin-defined report. Surge reports contain `enabled` and `modules`, and the standalone Surge command combines these reports by instance. Clients tolerate additive response fields and reject unsupported schemas, null responses, duplicate keys and type errors. Unknown request fields are invalid. Breaking changes require a new schema version. The status endpoint is `/api/status`.

Node latency statistics contain successful probes only. Automatic selection exposes `selection` with the group-local role (selected, monitoring or standby), effective priority, signed score, verified recovery duration and measurement time. Failed nodes show `[degraded]`; `[recover 5s/30s verified]` appears after the first recovery success and advances only on successful probes. The state column also shows active verification, queueing or the actual next recheck countdown during recovery observation. Node `dormant` denotes physical sleep. The state column shows it once, with historical latency age, unless the latest observation failed: a failed node shows `unavailable` with its retry time instead. Standby paths may share monitoring from other groups; `recovery` reports actual check/retry progress. See [outbound selection](outbound-selection.md).

Registry `used` counts domain-IP pairs. Its `breakdown.domains`, `ips`, `ipv4` and
`ipv6` describe distinct retained names and addresses; IPs shared by multiple names
count once, and `ips = ipv4 + ipv6`. The CLI labels these quantities separately
from kernel residency and capacity omissions.

`groups[].nodes[].revision` identifies the node state revision. `observed_session_seq` and optional `session_detail` describe the observed session and its resource identity. `recovery` exposes the executor, phase, verification and attempt count; `retry_at` appears only when an actual backoff timer exists. Clients must not infer a countdown for library-managed recovery. Optional `failure` identifies the failure source and resource so a TUI can distinguish current recovery from the most recent failure.

Status is an observational snapshot, not a transaction across all subsystems. Health checks and node selection may update at different times. Clients accept transitional health differences; server tests check field invariants.

Network arrays always contain four entries ordered `tcp4`, `tcp6`, `udp4`, `udp6`. Node IDs are opaque identifiers, and an empty selected node ID means no currently selected node. Network support (`unknown`, `confirmed`, `unsupported`) describes capability separately from health.

Timestamps use RFC 3339, with Go's zero time indicating no observation. Durations are integer nanoseconds; selector `latency_ms` uses milliseconds. Top-level `uptime` is measured by the server from the same process statistics start as `started_at` and survives reloads. Display this duration rather than subtracting `started_at` from the client's clock. Availability ratios are time-weighted values from 0 to 1; `seen=false` means no valid observation.

Traffic totals are bytes. Each traffic history contains up to 12 completed five-second byte/second averages, oldest first, with equal lengths for upload and download. Counters survive reloads and reset on process restart. JavaScript consumers needing exact 64-bit counters must account for precision above `2^53-1`.

Global `stats` and `networks` traffic include observed kernel-direct payload.
`kernel_direct` breaks out that subset after the first successful five-second
sample. In these histories, `incomplete_samples` marks intervals without complete
kernel data. A successful read after a gap restores cumulative bytes but does
not make the affected rates complete. Kernel accounting covers
unfragmented TCP/UDP packets routed direct by dae, including
matching replies seen on the original client's return path, and counts TCP
retransmissions as observed traffic. Untracked traffic, daemon API traffic and
local responses are not included. Connection counts, group statistics and device
status retain their userspace scope.

Checked groups have ten six-minute history buckets over the last hour, oldest first. Each bucket records the worst observed state: unavailable, available, or unknown if unobserved. Unchecked groups have no connectivity history.

Create an `api/client.Client`, reuse it across requests, and pass cancelable contexts. Use `Status`, `Selectors`, `SelectNode`, `ResetSelector`, `Probe`, `Device`, `SetMembership`, `SetMITM`, `ResetMITM` and `Certificate` as needed. `SetMITM(ctx, false, fingerprint)` explicitly disables it; `ResetMITM(ctx, fingerprint)` restores configuration.

`MigrateScriptStore(ctx, "surge", api.ScriptStoreMigrateRequest{FromMAC: "02:00:00:00:00:11", ToMAC: "02:00:00:00:00:22"})` moves one device partition synchronously. It returns `*api.ScriptStoreMigrateResponse` with canonical MACs and `KeysMoved`, never stored values. Invalid/equal MACs return `400`, missing instance/source `404`, existing destination or executing source/target `409`, unavailable storage or canceled/timed-out lock waits `503`. The server uses a fixed five-second cancellable lock-wait budget. A published-but-durability-unconfirmed error is `500` and must not be retried automatically; nor should a timeout or lost response be interpreted as proof of no change.

`Probe(ctx, api.ProbeRequest{Outbound: "group", NodeID: "..."})` requests a one-shot probe. Empty/omitted NodeID targets the whole outbound. `ProbeResponse` contains `outbound` and accepted `node_ids`; `202` includes coalescing with queued/running checks, not a completed test result. It uses configured DNS probes, timeouts and concurrency bounds for any instantiated, checked outbound. Arbitrary URLs and per-request probe configuration are not supported. Poll selectors for selector results, and status for other outbound health/latency.

`SelectorState.track_all` is read-only group configuration; when true, the UI shows continuous monitoring instead of test buttons. There is no mutation API. `default_node_id` is present only for explicit `selector(n)`; hide default badges and reset controls when absent. Candidate `tested` distinguishes untested from failed, `checking` indicates queued/running work, `tracking` indicates continuous monitoring, and optional `checked_at` is the last completion time in RFC 3339. Untracked results are historical, not a continuous health guarantee.

Use `errors.As` with a `*client.Error` variable to inspect `StatusCode`. Poll at a suitable interval, such as two seconds; keep the last snapshot and back off on `503`. No push stream or cross-request transaction is currently provided. The library does not retry writes: after a timeout, query the current state before deciding whether to repeat an operation.

## Certificates, remote operations and profiling

```sh
# Export via the local socket, then transfer through a trusted channel.
sudo dae-client certificate download --format pem -o dae-ca.pem
# On the remote client:
export DAE_API_ENDPOINT=https://192.168.1.1:9080
export DAE_API_CA=/etc/dae/dae-ca.pem
export DAE_API_KEY_FILE=/etc/dae/user.key
dae-client status --recent
dae-client certificate info
dae-client certificate verify
dae-client certificate verify-mitm
# Administrator key required for these remote calls:
export DAE_API_KEY_FILE=/etc/dae/admin.key
dae-client operation reload
dae-client operation get OPERATION_ID
dae-client operation resources
dae-client pprof profile --seconds 30 --output cpu.pprof
go tool pprof cpu.pprof
```

Certificate verification requires a direct TCP endpoint and proves the CLI's configured trust store, not another browser's trust. MITM verification also requires a verified device MAC and enabled MITM. Operations are asynchronous; query `get ID` or submit `operation refresh`. Profiling requires `api.pprof: true`; its default timeout is one minute, adjustable with `--timeout`. Unix calls require no key.

pprof also supports HTTPS Basic Auth with username `dae` and password `admin_key`. `go tool pprof` can fetch a Basic URL, but credentials in URLs may appear in history, process arguments and tool output; prefer the key-file download above. Keys in query parameters are unsupported. See [metrics](metrics.md) for Prometheus configuration.

`make WEBUI=n` omits Web assets and skips frontend builds. `api { web: false }` disables page serving at runtime; API and CLI functions remain available. `pnpm --dir web dev` serves static development assets using the same fixed `DAE_API_URL` contract as production. Login development also requires an HTTPS page, same-site direct access or a same-origin HTTPS proxy, and exact `web_origins`. An ordinary HTTP localhost development page cannot log in to a remote API by widening the allowlist.

For local HTTPS and hot updates, set both `DAE_DEV_TLS_CERT` and `DAE_DEV_TLS_KEY` in `web/.env.local` to the development server's certificate and private key paths. Keep the key outside the workspace. This does not change the API target or start an API proxy.

For manual key login against a real router, use `pnpm --dir web dev:router` instead. Set `DAE_API_URL` to the HTTPS upstream and optionally `DAE_API_CA` to its public CA PEM. Allow `https://127.0.0.1:5173` in the router's `api.web_origins` and open that address. Only this development mode proxies relative `/api/` requests; it never injects a key or grants LAN identity.
