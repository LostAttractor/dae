# API and independent clients

`dae status` (including `--verbose` and `--recent`), `dae plugins surge status`, and the Web UI all read runtime state and perform actions through the same HTTP/Unix API. Standalone clients do not load config files, touch runtime state files, link QuickJS, or build eBPF programs.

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

`make client` runs `CGO_ENABLED=0 go build -trimpath -o dae-client ./cmd/dae-client`. It needs no eBPF generation, Clang, kernel headers, native runtime, or daemon submodules (Go modules must be cached or downloadable) and supports cross-compilation (e.g., `GOOS=darwin GOARCH=arm64 make client`).

Shared CLI options and environment variables:

| Option / variable | Meaning |
| --- | --- |
| `--api` | Endpoint URL; defaults to `DAE_API_ENDPOINT`, then `unix:///var/run/dae.sock` |
| `--timeout` | Per-request timeout (default `10s`); canceling the command context also cancels the request |
| `DAE_API_KEY` | `user_key` or `admin_key`, sent as Bearer over HTTPS only |
| `--api-key-file` / `DAE_API_KEY_FILE` | Read key from a file (takes precedence over `DAE_API_KEY`) |
| `--api-ca` / `DAE_API_CA` | Pin client TLS trust exclusively to a PEM CA file |
| `--json` | `status`: full snapshot (mutually exclusive with `--verbose` and `--recent`); plugin report commands: `{buffer_memory, plugins}` object |
| `--color` | `status` ANSI color mode: `auto` (default), `always`, or `never` |

Connection and terminal behavior:

- **Colors and `watch`**: `--color always` (or `--color=always`) keeps ANSI colors in pipes and redirects; `--color never` disables them (both override env vars). `auto` respects terminal detection plus `FORCE_COLOR`, `NO_COLOR`, and `TERM`. Applies to ordinary, `--verbose`, and `--recent` views (`--json` is always plain JSON). Pass `--color` (`-c`) to `watch`:

```sh
watch --color -n 2 'dae status --recent --color always'
watch --color -n 2 'dae-client status --recent --color always'
```

- **Progress spinner**: Commands waiting for API responses (`status`, `selector`, `client`, `explain`, and plugin `status`/`list`/`run`/`store migrate`) show a spinner on stderr after 150 ms and clear it before printing results or errors. Disabled for `--json`, redirected stderr, and `TERM=dumb`; stdout stays pipe-safe. Script `run` waits for acceptance, not completion.
- **Unix vs TCP auth**: `/var/run/dae.sock` (mode `0600`) is always available regardless of `api.listen`; neither CLI auto-elevates (use `sudo` or file system permissions). Over Unix, remote keys and CA files are ignored and the SDK sends no Bearer token. Over TCP ([API config](api.md)), pass `user_key` or `admin_key` over HTTPS (credentialless status requires both `allow_lan_anonymous: true` and verified LAN ingress). Clients bypass environment proxies and reject redirects. Native direct access uses literal IP:port + daemon CA; reverse-proxy domains use their frontend certificate (self-device and CA/MITM verification still require direct access). Raw-key CLI/SDK/Prometheus requests have no `Origin` and are unaffected by `web_origins`.
- **Go SDK transport and limits**: `api/client` owns its transport (independent of `http.DefaultTransport`). Unset `client.Options.Timeout` defaults to `10s`; `Profile` uses sampling duration + `10s` transfer allowance (e.g., 30s CPU → 40s) without mutating a shared client's timeout. Explicit `Timeout` and caller contexts take precedence. Max response size is `32 MiB`; max error body is `8 KiB` (oversized errors still set `client.Error.StatusCode`).
- **Table formatting**: Status tables left-align columns with two-space gutters, format pairs compactly without spaces (`UP/24H`, `FAIL/DUR`, `USED/LIMIT`, `AVG/MAX`, `CONNS`), and account for CJK and ANSI display widths.

### Manage selectors

Both `dae` and `dae-client` provide selector commands using the same connection flags:

```sh
dae selector                         # All selectors and candidates; * marks the actual choice
dae selector proxy                   # One group, including candidate IDs
dae selector set proxy 'Hong Kong'    # Exact display name
dae selector set proxy NODE_ID       # Candidate ID (disambiguates duplicates or entrances)
dae selector reset proxy             # Restore the explicit selector(n) default
dae selector proxy --json
```

Duplicate names require `NODE_ID` rather than guessing by position. The daemon applies and persists changes (the CLI never edits `runtime-state.json`). Missing or ambiguous saved preferences stay visible beside the temporary choice and auto-restore on reload. `reset` requires an explicit `selector(n)` default.

### Plugin status, scripts, and storage migration

- **Reports**: `dae plugins status`, `dae plugins <type> status`, and `dae-client` share connection options and `--instance` filtering (`dae-client` registers Surge's lightweight client package without loading script runtimes). Runtime and worker pool metrics appear in `plugins surge status` and `plugins status --verbose` (not ordinary `status` or `status --recent`). Report `--json` prints `{buffer_memory, plugins}`.
- **Cron/generic scripts**: `dae plugins surge list` flattens effective scopes (every definition has a local row; isolated scripts add device rows; text distinguishes `local`, `device MAC`, and `unknown`; counts/resolves by instance/module/name). `dae plugins surge run demo.tool --instance surge --module tools` always runs locally unless `--mac 02:00:00:00:00:50` targets an MITM-enabled device on an isolated script (`400` if MAC passed to a shared script, `409` if device disabled or same-scope task busy, `503` if discovery unavailable). Acceptance carries `status.scope` and device-only `status.mac`. Notifications group by instance, scope, MAC, module, script, and type (3 per group in text, control chars escaped; raw in JSON). See [manual execution](surge-module.md#manual-triggers).
- **Device storage migration**:

```sh
dae plugins surge store migrate 02:00:00:00:00:11 02:00:00:00:00:22 --instance surge
dae-client plugins surge store migrate 02:00:00:00:00:11 02:00:00:00:00:22 --instance surge --json
```

Arguments are `old-mac new-mac` (distinct nonzero unicast 6-byte MACs). Without `--instance`, selection succeeds only if the scoped status contains exactly one Surge instance. `--json` prints `instance`, `from_mac`, `to_mac`, and `keys_moved`. The daemon moves the entire device partition and refuses to merge or overwrite an existing target (`409`), even if empty. Before migrating, stop old-MAC traffic/background eligibility and other processes writing the same store file, and verify the target has no data. Neither device needs to be online or MITM-enabled; local data, notifications, counters, auth, and isolation config are untouched. Memory mode moves current runtime data without enabling persistence (`503` if no active runtime; `409` if source/target scripts are running; later old-MAC runs may recreate its partition). Never auto-retry on a published-but-durability-unconfirmed `500`, timeout, or disconnect—verify state first (see [storage API semantics](api.md#api)).

## Capacity tables

Ordinary, `--verbose`, and `--recent` status render the same `tables` snapshot under `Tables` when entries are visible:

- **`domain-registry`**: `used` and `limit` report estimated retained-history bytes and memory budget (not process RSS; IEC units in CLI/Web like `1 MiB / 64 MiB`, raw bytes in JSON). `breakdown.pairs` counts retained pairs separately. Its detail line also shows `omit` behavior, domains, IPs, address families, GC counts, active incomplete buckets, and cumulative pair omissions.
- **`Kernel tables` and `Userspace tables`**: Rendered with `NAME`, `USED/LIMIT`, `USE%`, and `ON FULL` (two-column grid on wide terminals), covering dynamic kernel hash/LRU tables and the global UDP source, packet-resource, and reply-socket pools. `--verbose` lists every table; ordinary and `--recent` list only tables with an active `alert`.

The CLI and Web UI display the same daemon-computed alert (first matching condition per table):

| Condition | Alert |
| --- | --- |
| Table cannot be read | `warning`; usage is unknown, not zero |
| Registry has incomplete buckets, or kernel slots cannot hold all eligible domain IPs | `degraded`; domain routing coverage is reduced |
| Kernel changes await retry | `warning`; pending work alone does not prove coverage loss |
| Bounded `reject` or `omit` table uses **more than 80%** of capacity | `warning`; exactly 80% does not alert, and 100% alone does not prove drops |

- LRU (`evict`) and unlimited (`on_full: unlimited` or `limit: 0`) tables never alert on utilization.
- Thresholds use raw counts, not rounded percentages; alerts clear when the condition clears (cumulative omission counts never alert alone).
- `domain-kernel` shows `CANDIDATES`, `OMITTED` (`max(0, candidates - limit)`), and `PENDING`. `--json` preserves raw counts and optional `alert` (`level`, `message`). Plugin reports stay in plugin status.

## Traffic table

For `selector` groups, `/api/status` includes only selected, continuously monitored, currently testing, or actively connected nodes (group/global totals still include omitted paths; query `/api/selectors` for all candidates). All text status views end with a shared `Traffic` table:

```text
TARGET                UP 1M         DOWN 1M       AVG/MAX ↑      AVG/MAX ↓      TOTAL ↑       TOTAL ↓
ALL                   ▂▂▂▂▂▂▂▂▂▂▂▂  █▂▂▂▂▂▂▂▂▂▂▂  54.3/146Kbps   2.48/20.8Mbps  12.2M         128M
direct (kernel)       ▃▂▄▅▃▃▃▃▃▂▃▃  ▄▅▅█▄▅▆▄▃▃▃▃  2.77/6.00Kbps  5.26/11.2Kbps  4.99M (41%)   42.5M (33%)
direct (userspace)    ..........▁▁  ..........▁▁  0/0bps         0/0bps         63.5K (0.5%)  112K (<0.1%)
proxy_jp · lightsail  ▂▂▂▂▂▂▂▂▂▂▂▂  █▂▂▂▂▂▂▂▂▂▂▂  51.5/144Kbps   2.47/20.8Mbps  7.15M (59%)   85.4M (67%)
```

- **Row filtering**: Ordinary status shows groups with active connections or cumulative payload bytes (and their selected/active/data-bearing dialers). `--recent` shows only groups and dialers with nonzero upload or download in the last minute. `--verbose` expands active/traffic-bearing groups (summarizing zero-byte dialers as `N idle`) and lists completely idle groups under `Idle (0B)`. One visible dialer collapses into `group · dialer` (figures remain group-wide); multiple dialers show a `group` parent row with `├`/`└` tree rows (distinct IDs stay separate even with matching names). Built-in direct uses a single `direct (userspace)` row.
- **Totals and shares**: `ALL` uses daemon-wide totals; group rows use group totals (including retired paths); dialers are counted per group—do not sum across levels. `TOTAL ↑`/`TOTAL ↓` are cumulative payload bytes (survive reload, reset on restart). `direct (kernel)` is included in `ALL` (not userspace `direct`). Nonzero rows show their share of `ALL` inline (`(56%)`, `(0.2%)`, `(<0.1%)`).
- **Graphs and width**: `UP 1M`/`DOWN 1M` plot the 12 most recent completed 5-second samples, oldest first (shared scale per row; `-` when absent), followed by `AVG/MAX`. `TARGET` is capped at 42 columns (whitespace normalized, `· dialer` dropped first, elided with `…`); on narrow terminals `TARGET` shrinks before hiding `AVG/MAX`.

## Recent status view

All text modes show built-in `direct` in the header (active/lifetime connections plus `fallback N` when nonzero; `--verbose` adds per-network counts; built-in `block` appears only when present). Ordinary status places active/selected paths first in a width-adaptive table; `--verbose` lists every path in config order with wrapped metadata and untruncated `cause:` diagnostics.

`status --recent` shows one line per proxy group above the `Traffic` table:

```text
dae unstable-20261119  HEALTHY  up 28m17s
Conns   116/3900 userspace · direct 8/120 (6.9%/3.1%), fallback 3

── Groups ──────────────────────────────────────────────────────────────
GROUP     STATE  24H      1H          SW 24H       CONNS                   SELECTED
proxy_hk  UP     100.00%  ......++++  0            0/100 (0.0%/2.5%)       Hong Kong 2
proxy_jp  UP     100.00%  ......++++  2 (2 fail)   108/3780 (93.1%/94.5%)  lightsail
```

- **`SW 24H`**: Node selection switches over the rolling 24-hour window (highlighting failovers such as `2 fail` or `3 (2 fail)`, manual-only changes as `1 manual`, `0` when none, and `-` for unchecked, `fixed`, or `random` groups; dropped first on very narrow terminals). Automatic switches (`failover`/`reselect`) count once per network (`tcp4`, `tcp6`, `udp4`, `udp6`) whose selected node changes—so a dual-stack failover changing both `tcp4` and `tcp6` counts as `2`—while `random` per-connection policies are excluded and manual selector switches count once per group change.
- **`CONNS` and `fallback`**: Active/lifetime connections plus share of daemon-wide userspace counts (omitted under 80 columns). `fallback` is a single process-lifetime counter of userspace direct-fallback connections (excluding eBPF-forwarded direct flows; survives reload, resets on restart; not a live count).
- **`SELECTED`**: Reflects `selected_node_ids` for confirmed or currently selected networks (`unknown`/`unsupported` networks without a selection are omitted). A shared selection prints just the node name; mixed selections join with semicolons (`ipv4:`, `ipv6:`, `tcp:`, `udp:`, or explicit network names). Missing selection shows `-`; `random` indicates per-connection selection. Existing connections keep prior nodes.
- **`STATE`, `24H`, `1H`**: Current state, time-weighted availability, and ten 6-minute buckets (`+`/`x`/`.` in plain text; green/red/gray dots in color). Unchecked groups show `N/A` and `-`.
- **Widths**: Group names cap at 20 columns and each selection at 32 (elided with `…`, CJK/ANSI-aware). Output fits terminal width without wrapping (unclipped if width is unknown).

## Independently deployable Web assets

```sh
make web
# Or build directly inside web/:
make -C web
```

- **Build targets**: `web/` uses TypeScript, React, Cloudflare Kumo (system light/dark), and Recharts (all bundled locally; charts load on demand when Overview has traffic samples). `make web` outputs to `build/web/` (`WEB_OUTPUT` overrides); `make -C web` outputs to `web/dist/`. Requires Make, Node.js 26.13+, and pnpm (no Go). `make` and `make test` run `make web-assets` into `internal/webui/assets/` (ignored by Git; edit `web/src/` only; run `make web-assets` before direct `go build` or `internal/webui`/`cmd` tests). `make WEBUI=n` skips Web assets; `api { web: false }` disables serving at runtime. `dae-client` contains no Web assets.
- **Updating without rebuilding dae**: Deploy the full bundle (`index.html`, `assets/`, `dae-web.json`, license notices, and gzip sidecars) and point `DAE_WEB_ROOT` to it:

```sh
DAE_WEB_ROOT=/opt/dae-web dae run -c /etc/dae/config.dae
```

Keep deployment edits in the deployed copy. Make regenerates altered build output.

- **Serving & caching**: Files are read per request; replace the entire directory atomically when updating (keep hashed filenames immutable). The entire directory is public (`/api/` and CA download routes take precedence). dae serves pre-built `.gz` sidecars directly without runtime compression; hashed `assets/` get a 1-year immutable cache while HTML/unhashed files use `no-store`.
- **API target & CSP**: On page load, the browser reads `api_origin` from the deployed `/dae-web.json`. An empty string uses same-origin `/api/`. Set a canonical HTTPS origin for a separate API (lowercase host, no default `:443`, path, userinfo, query or fragment). Reload the page after changing the file. dae reads the same file to build CSP and refuses to serve the page if the configuration is missing or invalid. External static servers must match CSP (`connect-src 'self'` for same-origin proxy; exact API + proof endpoints for same-site direct, never open `https:`; note browser IPv6 CSP limitations).

### Same-site direct access

Native dae APIs accept literal IPs only. To serve an independent HTTPS page on port `8443` calling dae on port `9080` of the same IP, set the deployed `dae-web.json` to:

```json
{"api_origin":"https://192.168.1.1:9080"}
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

The browser must trust both the static page certificate and dae's CA. Because different ports on the same IP are same-site but cross-origin, `web_origins` and credentialed CORS are required (`SameSite=Strict` disallows cross-site deployments; different LAN IPs or HTTP-to-HTTPS pages are not equivalent). Direct access retains real LAN/MAC identity.

### Same-origin HTTPS reverse proxy

Deploy a default bundle (empty `api_origin`) at `https://dae-ui.example.com` so the browser calls same-origin `/api/`. The browser trusts nginx's certificate while nginx trusts dae's public CA (`ca.pem` copied via a trusted channel). Never copy dae's CA private key or inject a long-lived API key in nginx.

dae config:

```text
api {
  listen: '192.168.1.1:9080'
  admin_key: 'replace-with-a-private-admin-key'
  web_origins: 'https://dae-ui.example.com'
}
```

Minimal nginx `server` block (replace certificates, root, and actual API IP):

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
    location = /api/moon/stream {
        proxy_pass https://192.168.1.1:9080;
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_ssl_trusted_certificate /etc/nginx/dae-ca.pem;
        proxy_ssl_verify on;
        proxy_ssl_name 192.168.1.1;
        proxy_set_header Host 192.168.1.1:9080;
        proxy_set_header Origin $http_origin;
        proxy_set_header X-Dae-Proxy 1;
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

Proxy contract and boundaries:

- **Required headers & TLS**: Preserve API paths, cookie attributes, `Origin`, and Fetch Metadata; unconditionally overwrite `X-Dae-Proxy: 1`. Rewrite upstream `Host` to dae's literal IP:port and list the frontend `Origin` in `web_origins`. Both hops must use TLS with verification enabled—never substitute HTTP/Unix upstreams. Disable proxy buffering (`proxy_buffering off;`) and raise `proxy_read_timeout` on `/api/moon/stream` so Server-Sent Events flush immediately (see [Runtime observability](observability.md#reverse-proxy-configuration-for-sse)).
- **Reduced capabilities**: Proxied requests use key/cookie privileges only and never inherit the proxy host's LAN/MAC identity. Key/cookie admin, explicit-MAC management, and CA downloads work; anonymous LAN, self-device routes, and browser CA/MITM verification do not (the UI marks verification unavailable). Any presence of `X-Dae-Proxy`, `Forwarded`, `X-Forwarded-*`, or `X-Real-IP` (even empty) only removes capabilities; setting `X-Dae-Proxy: 1` is required because plain TCP cannot reliably detect unmarked proxies.
- **Cookie scope**: Cookies are not port-isolated; use a dedicated management hostname rather than sharing one with untrusted HTTPS services.

### Frontend local development

- **Static dev server**: `pnpm --dir web dev` reads `DAE_API_URL` from the environment or `web/.env.local` and serves that target in `/dae-web.json`. Production builds ignore this setting. Login development still requires HTTPS, same-site direct access or a same-origin HTTPS proxy, and exact `web_origins` (an HTTP localhost page cannot log in to a remote API by widening the allowlist).
- **Local HTTPS HMR**: Set both `DAE_DEV_TLS_CERT` and `DAE_DEV_TLS_KEY` in `web/.env.local` (keep the key outside the workspace). This enables HTTPS for Vite without changing the API target or starting a proxy.
- **Real router login**: Run `pnpm --dir web dev:router` with `DAE_API_URL` set to the router's HTTPS endpoint (and optional `DAE_API_CA` pointing to its public CA PEM), add `https://127.0.0.1:5173` to the router's `api.web_origins`, and open that URL. Only `dev:router` proxies relative `/api/` requests; it never injects keys or grants LAN identity.

## Architecture

| Directory | Responsibility |
| --- | --- |
| `api` | Public data contracts, verified ingress identity, operation errors, network order (Go stdlib only) |
| `api/client` | Concurrent reusable HTTP/Unix SDK, authentication, JSON, typed errors |
| `client/status` | Daemon snapshot rendering and generic plugin summaries (no runtime access) |
| `client/cli` | Shared API flags, instance filtering, explicit plugin command registration |
| `client/plugincli` | Daemon-free plugin CLI registration, typed status decoding, and action helpers shared by `dae` and `dae-client` |
| `plugins/surge/api`, `plugins/surge/client` | Surge report schema, decoding, display, and lightweight CLI commands |
| `web` | Frontend source, browser requests, and independent build |
| `internal/webui` | Embedding and static serving of frontend build output |
| `cmd/dae-client` | Independently buildable CLI entry point |
| `internal/daemon` | Composing handlers, auth, certificates, and monitoring from accepted config; publication/reload coordination |
| `internal/apiserver` | TCP/Unix listeners, reload draining, HTTP routing, authorization, and validation via store interfaces |
| `control` | Runtime projection, LAN identity, settings application, and persistence |

- `internal/apiserver` owns the server protocol and transport (`handler.go`, `access.go`, `auth.go`, `session.go`, `request.go`, `device.go`, `selectors.go`, `server.go`, `unix.go`, `state.go`) without importing `control`, clients, or frontend packages. `control` implements the store interfaces and shares errors/identity through `api` without importing `internal/apiserver` or UI packages.
- TCP APIs, `/metrics`, and pprof share `api.listen` and authorization; optional static assets occupy remaining paths; Unix serves APIs only. Reloads drain in-flight requests before retiring the old control plane.
- `make client-test` runs with `CGO_ENABLED=0`, validates [OpenAPI](../../api/openapi.json) against Go wire types, and blocks transitive imports of daemon packages (runs in CI without Clang or eBPF). TUI layout, sorting, and polling belong in client packages.

## API reference

See [Decision explanations and client management](explain.md) for read-only explanations and admin MAC routes, [Runtime observability](observability.md) for admin-only `/api/moon/*` flow/stats/topology/L7/keylog REST and SSE endpoints, [API configuration](api.md) for persistence/routing semantics, and [OpenAPI 3.1](../../api/openapi.json) for machine-readable schemas (edit directly; verified by `make client-test`).

| Operation | Response / requirement |
| --- | --- |
| `GET /api/status` | `StatusSnapshot`; user key/session, explicit anonymous LAN, or Unix socket |
| `GET /api/selectors` | `SelectorsResponse`; user auth; `auth_mode`: `user_key`, `admin_key`, `lan`, `unix` |
| `GET /api/session` | `SessionContext` with `auth_mode`, `admin_enabled` and the caller’s `features.moon` flag |
| `PUT` / `DELETE /api/session` | Login (raw HTTPS key): `200` `{role, expires_at}` + `__Host-dae-session` cookie; logout: `204` clears cookie without revoking copies (`X-Dae-API: 1`) |
| `PUT /api/selectors/{group}` | `SelectorState`; admin, `{"node_id":"..."}` |
| `DELETE /api/selectors/{group}` | `SelectorState`; admin, empty body, restores `selector(n)` (`409` if no default) |
| `POST /api/probes` | `202` + `ProbeResponse`; admin, `{"outbound":"group","node_id":"..."}` (omit/empty `node_id` for whole outbound) |
| `POST /api/resources/refresh` | `202` + `Operation`; admin, empty body (`409` if refresh already queued/running) |
| `GET /api/resources` | `ResourceRefreshStatus`; admin; latest API/auto refresh and `next_check` |
| `POST /api/operations` | `202` + `Operation`; admin; submit `reload`, `suspend`, or `refresh` |
| `GET /api/operations/{id}` | `Operation`; admin (`404` for unknown/expired ID) |
| `POST /api/plugins/{instance}/actions/{action}` | Admin; invokes a plugin-defined action (e.g., Surge `scripts/run` → `202`, `store/migrate` → synchronous `200`, never returns stored values) |
| `GET /api/device` | `DeviceState`; verified direct LAN caller, TCP only |
| `GET /api/device/status` | `DeviceStatus`; MAC-attributed userspace upstream stats, verified direct LAN only |
| `POST /api/device/mitm-tests` | `201` + `MITMTest`; empty body, creates short-lived browser challenge |
| `GET /api/device/mitm-tests/{id}` | `MITMTest`; caller observations (`404` if expired, replaced, or foreign) |
| `PUT` / `DELETE /api/device/sets/{name}` | `DeviceState`; join/leave set, empty body |
| `PUT /api/device/mitm` | `DeviceState`; `{"enabled":true}` or `{"enabled":false}` |
| `DELETE /api/device/mitm` | `DeviceState`; restore config default, empty body |
| `GET /api/certificate` | `Certificate`; CA name, SHA-256 fingerprint, optional `mitm_test_generation` and `mitm_test_origins` (`404` if unavailable) |
| `POST /api/certificate/tests` | `201` + `CertificateTest`; empty body, issues in-memory temp cert, TCP API only |
| `GET /api/certificate/tests/{id}` | `CertificateTest`; HTTPS with challenge cert consumes challenge (`409` + close on mgmt/older cert) |
| `GET /api/certificate/ca.pem`, `/api/certificate/ca.cer`, `/api/certificate/ca.mobileconfig` | User-authorized CA downloads (`404` if unavailable) |

HTTP status contract (treat status codes—not error strings—as the contract; application errors return `{"error":"message"}`, while routing/method/some cert errors may be plain text):

| Status | Meaning |
| --- | --- |
| `400` | Invalid body, field, node ID, or address |
| `401` | Missing or invalid key/session (includes `WWW-Authenticate: Bearer realm="dae"`) |
| `403` | Unverifiable LAN/device identity, non-direct self-service, disallowed Origin/Fetch Metadata, credentials over HTTP, or missing `X-Dae-API: 1` |
| `404` / `405` | Unknown route/resource (or foreign MITM test) / unsupported method |
| `409` | Changed CA fingerprint, certificate challenge needing a fresh handshake, absent selector default, unsupported probe target, duplicate refresh, or migration conflict |
| `413` / `415` | Body too large / wrong `Content-Type` |
| `500` | Application or persistence failure (check daemon logs) |
| `503` | Starting, reloading, or unavailable runtime/lock wait |

Wire rules and verification specifics:

- **Request validation**: Mutations require `X-Dae-API: 1` (auto-set by SDK); MITM writes require `X-Dae-MITM`. Access gates run before body parsing, feature checks, and resource lookups (admin keys never replace device identity; see [access model](api.md#access-and-connections)). URL-encode path segments; body limit is `1 KiB` (`64 KiB` for explanations/previews); JSON bodies require `Content-Type: application/json`, others must be empty; query parameters are rejected; TCP `Host` must match the literal router IP:port; `GET` routes also accept `HEAD`.
- **Device & MITM verification**: `DeviceStatus.started_at` resets to zero when idle 1-minute history expires. `StartMITMTest`, `MITMTest`, and `VerifyMITM` drive MITM verification from Go clients; browsers must send the HTTPS proof request themselves, verify `MITMTestProof` ID and fingerprint alongside authenticated API observations, and clear only MITM results when `mitm_test_generation` changes.
- **CA trust verification**: Authorized `POST /api/certificate/tests` creates a 1-minute in-memory challenge; the browser retries HTTPS `GET /api/certificate/tests/{id}` (Web client: up to 8 attempts within 10s, `credentials: omit`, no redirects/cache) on `409` until a fresh challenge-cert handshake succeeds and consumes the ID (`404` thereafter). Bound to initiating `Origin`; needs no MAC; cleared only on CA fingerprint change.

## Snapshot semantics and TUI integration

`GET /api/status` uses schema `19`. It is an observational snapshot (not a cross-subsystem transaction), so health checks and selections may update slightly out of phase. Clients ignore additive fields and reject unsupported schemas, `null` bodies, duplicate JSON keys, and type mismatches; requests reject unknown fields.

| Field | Semantics |
| --- | --- |
| `version`, `started_at`, `last_reload_at` | Daemon version, process stats start time, last reload time (RFC 3339; Go zero time = unseen) |
| `uptime` | Server-measured duration since `started_at` in integer nanoseconds (survives reload; display directly instead of subtracting client clock) |
| `stats` | Process-lifetime connections, payload totals (includes observed kernel-direct payload), and 12×5s throughput history |
| `kernel_direct` | Kernel-direct payload subset (populated after first 5s sample); `incomplete_samples` marks gaps |
| `direct_fallback_connections` | Single process-lifetime userspace direct-fallback counter (exported in Prometheus as unlabeled `dae_fallback_connections_total`; absent from `PathStats`) |
| `networks` | Per-network stats in fixed order `tcp4`, `tcp6`, `udp4`, `udp6` |
| `tables` | Kernel tables and userspace pools (`scope`, `on_full`, optional `error` and `alert`; `limit: 0` = unlimited); `domain-registry` `used`/`limit` are estimated bytes & budget, `breakdown.pairs` counts pairs, `domains`/`ips`/`ipv4`/`ipv6` count distinct names/IPs (`ips = ipv4 + ipv6`), `gc` counts time-collected pairs; `domain-kernel` `candidates` counts pre-capacity IPs |
| `buffer_memory` | Process-wide body buffer memory budget (present even with no active plugins) |
| `groups` | Outbound group policy, criticality, health, availability (including 24h/lifetime `switches`), stats, nodes, and `selected_node_ids` (same 4-network order; `""` = unselected) |
| `groups[].nodes[].support` | Learned capability per network (`unknown`, `confirmed`, `unsupported`), distinct from current health |
| `plugins` | Instance state, counts, and admin-only `details` (Surge exposes `enabled`, `modules`, `runtimes`) |

Additional snapshot invariants:

- **Units & precision**: Durations are integer nanoseconds except selector `latency_ms` (milliseconds). Availability `up_ratio` is time-weighted `0..1` (`seen=false` = unobserved). Checked groups carry 10 six-minute buckets oldest first (worst state: `unavailable` > `available` > `unknown`); unchecked groups omit history. Traffic totals are bytes with up to 12 completed 5-second byte/s averages (equal upload/download lengths; survive reload, reset on restart; JS consumers needing exact 64-bit integers above `2^53-1` must use a BigInt-capable parser). Node IDs are opaque strings.
- **Kernel-direct accounting**: Covers unfragmented TCP/UDP packets routed direct by dae plus matching replies on the client's return path (including TCP retransmissions), excluding untracked traffic, API traffic, and local responses. A successful read after a gap restores cumulative bytes without backfilling missed rates. Connection counts, group stats, and device status remain userspace-only.
- **Node selection & recovery**: Latency covers successful probes only. Auto groups expose `selection` (group-local role `selected`/`monitoring`/`standby`, effective priority, signed score, verified recovery duration, measurement time; CLI shows `[degraded]` and `[recover 5s/30s verified]` advancing only on successful probes). `dormant` marks physical sleep (shown once with latency age unless latest probe failed, which shows `unavailable` + retry time). `revision`, `observed_session_seq`, `session_detail`, `recovery` (`retry_at` only when a real timer exists—never invent countdowns for library-managed recovery), and optional `failure` let TUIs distinguish active recovery from the last error. See [outbound selection](outbound-selection.md).
- **Selector candidate flags**: `SelectorState.track_all` is read-only; `default_node_id` exists only for `selector(n)`. Candidate `tested` distinguishes untested from failed, `checking` marks queued/active probes, `tracking` marks continuous monitoring, and `checked_at` is RFC 3339 (untracked results are historical).

### Go SDK usage

```go
package main

import (
    "context"
    "fmt"
    "os"
    "time"

    "github.com/daeuniverse/dae/api/client"
)

func main() {
    c, err := client.New(client.Options{
        Endpoint: os.Getenv("DAE_API_ENDPOINT"),
        APIKey:   os.Getenv("DAE_API_KEY"),
        Timeout:  5 * time.Second,
    })
    if err != nil {
        panic(err)
    }
    defer c.Close()

    snapshot, err := c.Status(context.Background())
    if err != nil {
        panic(err)
    }
    fmt.Println(snapshot.Version, snapshot.Stats.ActiveConnections)
}
```

- Reuse a single `api/client.Client` across requests with cancelable contexts; inspect HTTP errors via `errors.As(err, &apiErr)` (`*client.Error` → `StatusCode`).
- Available helpers include `Status`, `Selectors`, `SelectNode`, `ResetSelector`, `Probe` (`api.ProbeRequest{Outbound, NodeID}`), `Device`, `DeviceStatus`, `SetMembership`, `SetMITM(ctx, false, fingerprint)` (explicit off), `ResetMITM(ctx, fingerprint)` (restore default), `Certificate`, `StartMITMTest`, `MITMTest`, `VerifyMITM`, `RefreshResources`, `ResourceRefreshStatus`, `SubmitOperation` (`api.OperationRequest{Kind, Abort}`—`Abort` for `reload`/`suspend` only; see [resource refresh](api.md#resource-refresh)), `Operation`, and `InvokePluginAction` (calls `POST /api/plugins/{instance}/actions/{action}`, such as Surge `scripts/run` and `store/migrate`; `store/migrate` uses a `5s` cancellable lock-wait budget and must never auto-retry on `500`/timeout).
- Poll at a sensible interval (e.g., 2 seconds), keep the last snapshot and back off on `503`. For administrator observability, `api/client` also provides `ObserveCapabilities`, `UpdateObserveSettings`, `QueryFlows`, `Flow`, `ExplainFlow`, `ObserveStats`, `ObserveTopology`, `QueryL7`, `L7Exchange`, `L7Body`, `InspectStatus`, `UpdateInspect`, `KeylogStatus`, `UpdateKeylog`, `ClearKeylog`, `ExportKeylog`, and `StreamObserve` / `StreamObserveWithLastID` (reading `POST /api/moon/stream` SSE over HTTPS or Unix without capping stream lifetime by `Client.Timeout`). The SDK never auto-retries writes—re-query state after timeouts.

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

- **Certificate verification**: Requires direct TCP access and proves the CLI's configured trust store (not a browser's). `verify-mitm` also requires a verified device MAC and enabled MITM.
- **Operations & profiling**: Operations run asynchronously (`operation get ID` to inspect, `operation refresh` to refresh resources). Profiling requires `api.pprof: true` (default CLI timeout `1m`, adjustable with `--timeout`). Unix calls require no key.
- **pprof Basic Auth**: `/debug/pprof/` also accepts HTTPS Basic Auth (username `dae`, password `admin_key`) for external tools like `go tool pprof`, but prefer downloading with a key file to avoid leaking keys in shell history, process lists, or tool output. Query-parameter keys are unsupported. See [metrics](metrics.md) for Prometheus scraping.
