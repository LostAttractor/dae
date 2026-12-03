# Management Page and Runtime API

dae provides an HTTP(S) management page and runtime API for switching selectors, managing LAN device sets, inspecting status, and running administrative tasks.

- **Standalone CLI, Go SDK, and Web builds**: [API and independent clients](api-client.md)
- **Machine-readable contract**: [OpenAPI document](../../api/openapi.json)
- **Rule explanations and admin MAC management**: [Decision explanations and client management](explain.md)
- **Live flows, topology, L7 inspection, and TLS keylog**: [Runtime observability](observability.md)
- **Trust boundaries, listeners, and session lifecycle**: [Access-control design](../design/api-access-control.md)

Minimal example:

```text
global {
  lan_interface: br-lan
}
api {
  listen: '9080'
  user_key: 'replace-with-a-user-key'
  admin_key: 'replace-with-a-different-admin-key'
  allow_lan_anonymous: true
}
group {
  manual {
    filter: subtag(my_sub)
    policy: selector
    # track_all: true  # Monitor every candidate; apply with dae reload
  }
}
client {
  work {
    description: 'Use the selected node to access work services'
  }
}
routing {
  client(work) && domain(suffix: example.com) -> manual
  fallback: direct
}
```

## Access and connections

The local Unix socket `/var/run/dae.sock` (mode `0600`) always exposes the full API with administrator access and needs no API key. `api.listen` controls optional TCP access:

| `api.listen` value | Binding & routing behavior |
| --- | --- |
| Empty (default) | Disables TCP; only `/var/run/dae.sock` is served. |
| Bare port (e.g., `'9080'`) | Requires `global.lan_interface`. Binds matching ingress interfaces and tracks interface additions/removals. Waits if none match (never falls back to all addresses). |
| Explicit IP:port (e.g., `'192.168.1.1:9080'`) | Binds that IP; API bypass applies only while the IP is assigned locally. Explicit IPv6 link-local addresses and `%zone` literals are rejected—use a bare port with `global.lan_interface` instead. |
| Wildcard (`'0.0.0.0:9080'`, `'[::]:9080'`) | Follows Go's `tcp` socket selection and kernel capabilities; either may accept both IPv4 and IPv6 (`0.0.0.0` is not IPv4-only). |

Key listener rules:

- **Shared HTTP/HTTPS port**: HTTP and HTTPS share `api.listen`. HTTPS uses the daemon's persistent CA regardless of whether MITM is enabled. Native direct clients must connect by literal IP; domain names require an HTTPS reverse proxy.
- **Bridges, bonds, and hotplug**: A bare port rejects interfaces enslaved to a bridge, bond, or other master because local TCP delivery uses the master rather than the enslaved ingress port. Use an explicit IP:port to keep the existing ingress scope, or bind the master only if all its ports are intended LAN ingress. Under a bare port, kernel bypass and device-routing exemptions require a local destination, matching TCP port, and a logical LAN ingress interface with an active listener socket (the destination IP need not belong to that interface). Temporary port contention during hotplug is retried automatically without another link event.
- **Address changes and reloads**: Local address changes atomically update the address set shared by API bypass and device-routing exemptions without restarting the control plane (failed prep/publish retains the previous set and retries). Updating `lan_interface` patterns for the same endpoint keeps sockets on shared interfaces; incompatible binding-type changes may fail on port conflict (preserving the old service) and require a restart.

### Roles and authentication

| Role | Authorization | Capabilities |
| --- | --- | --- |
| User | HTTPS `user_key` / `admin_key` or its session cookie; verified direct LAN ingress when `allow_lan_anonymous` is enabled | Global status, metrics, selector reads, CA downloads and trust checks; identified device's own settings, status, and MITM checks |
| Administrator | HTTPS `admin_key` or its session cookie; filesystem-protected Unix socket | All user capabilities, plus selector changes, probes, scripts, reloads, resource refreshes, cross-device MAC management, rule explanations, impact previews, runtime observability (`/api/moon/*`), and pprof |

- **Keys and HTTPS**: `user_key` and `admin_key` must differ. Without `admin_key`, remote administration is disabled. `allow_lan_anonymous` never grants administrator access. Neither key establishes a device identity: `/api/device*` routes still verify LAN ingress (and require an Ethernet MAC for device mutations). Administrators and Unix clients manage other devices via explicit-MAC routes.
- **HTTP vs HTTPS over TCP**: All management and monitoring over TCP requires HTTPS, even for anonymous LAN. When `allow_lan_anonymous` is enabled, verified direct LAN clients may use HTTP only for CA metadata, downloads, and challenge creation (proofs always require HTTPS; the HTTP setup page sends no credentials and loads no management controls). Otherwise export the CA over Unix and distribute it through a trusted channel.
- **Browser sessions**: Only a raw `user_key` or `admin_key` over HTTPS can log in (`PUT /api/session`), returning `{role, expires_at}` and setting `__Host-dae-session` (`Secure; HttpOnly; SameSite=Strict; Path=/`, no `Domain`, 7-day absolute expiry bound to role and API host/port). Existing cookies, anonymous LAN, and Unix access cannot create or extend sessions. Pages send `credentials: include` without storing keys or exposing cookies to JavaScript. `DELETE /api/session` clears the browser cookie (including expired ones), but copied sessions remain valid until expiry or rotation of that role's key. Because cookies are not isolated by port, trust all HTTPS services on the same host/IP or use a dedicated management hostname. Tabs share login state. Explicit `Authorization` takes precedence: invalid keys never fall back to cookies, invalid cookies never fall back to anonymous LAN, and a valid raw key replaces an expired session.
- **Browser origins (`web_origins`)**: Exact HTTP(S) origin allowlist (no paths; normalized for host case and default ports) shared by browser API and monitoring requests, including keyed/cookie calls. Defaults to same-origin only (same scheme, host, and port). Same-site cross-origin pages (e.g., `https://192.168.1.1:8443` calling `https://192.168.1.1:9080`) must be listed explicitly. Management requests with `Sec-Fetch-Site: cross-site` are always rejected (different LAN IPs are not same-site). CLI and Prometheus raw-key calls without `Origin` are unaffected by `web_origins`.
- **Reverse proxy**: Independent pages read their API target from the deployed `dae-web.json` on page load (default same-origin `/api/`). Both proxy hops must use TLS; the proxy must verify dae's CA, rewrite `Host` to the actual API IP:port, preserve the page `Origin` (listed in `web_origins`), and unconditionally set `X-Dae-Proxy: 1`. HTTP or Unix upstreams are prohibited. Proxy/forwarding headers only strip privileges: anonymous LAN, self-device routes, and browser CA/MITM verification are unavailable through a proxy, while key/cookie management, explicit-MAC admin, and CA downloads still work. See the [minimal reverse-proxy example](api-client.md#same-origin-https-reverse-proxy).
- **Feature switches**: `api.web` defaults to `true` (`make WEBUI=n` excludes static pages from the binary). `/metrics` is always available with user auth and has no separate switch. `api.pprof` defaults to `false`; enabling it exposes `/debug/pprof/` with administrator auth.

See the [access-control design](../design/api-access-control.md) for detailed trust boundaries and listener/session lifecycles.

## Usage and Persistence

Visible Web UI pages refresh device and authorized global state every 2 seconds (rates use 5-second samples over up to 1 minute), pause when hidden, and display retry status on failed reads.

### Management page features

- **Selectors**: Users can read status; administrators can switch nodes, reset defaults, and run probes. Changes apply to every client using that group.
  - By default, `selector` continuously checks only the selected node (the startup barrier also waits only for it); switching checks the new choice immediately and pauses periodic checks on the old one (in-flight checks may finish). See [outbound selection](outbound-selection.md) for automatic policies.
  - The searchable dropdown shows the selected node when collapsed and scrolls large lists when expanded. Click **Test** beside a node or **Test All** to run one round of the group's DNS connectivity probe without changing selection or monitoring scope; untested nodes show **Not tested**.
  - Set `track_all: true` in the selector's `group` block and reload to continuously monitor all candidates using the group's interval settings (config-only, selector-only, not inherited through `group(name)`, startup barrier still waits only for the selected node). The UI replaces **Test / Test All** buttons with **Monitoring all nodes**.
  - In `dae status` (text/verbose/JSON), selector groups show only selected, monitored, currently testing, or actively connected nodes; idle untracked candidates keep their last result in `/api/selectors` and the UI, while group/global traffic totals still include them.
  - Plain `selector` has no configured default (restores a saved choice, else picks the first candidate, with no default badge or **Reset Default** button). Only explicit `selector(n)` (including `selector(0)`) declares a default path index.
- **This Device**: Join or leave multiple `client(name)` MAC sets (routing rule order still applies).
  - The API connection must arrive via `global.lan_interface` (patterns supported), and Ethernet identity requires a direct return route plus a source MAC matching the route interface's ARP/NDP neighbor. Changing MAC requires re-joining. Failed identification returns `403`, while authorized selector reads and CA downloads remain available.
  - Ingress observations record TCP endpoints, link type, timestamp, and interface indices, and are valid for 30 seconds while their LAN hook stays attached (retained across reloads that keep the datapath, cleared on new datapath generations). IPv6 link-local zones must follow receive direction through VLANs, bridges, or bonds—for `enp1s0f0np0 → lan (VLAN) → br-lan`, keep `lan_interface: lan` and configure `api.listen` as an explicit IP:port instead of a bare port.
  - Without Ethernet identity (e.g., pure IP ingress), the UI still shows the IP connection and ingress interface (and admin read-only explanations work), but device traffic, MAC-set mutations/comparisons, per-device MITM settings, and MITM tests require a verified Ethernet MAC (admin login does not substitute).
  - `client` block `description` sets the plain-text display label (used instead of the set name in UI and accessibility labels; API calls still use config names). Sets referenced by routing or configured for kernel export are shown; duplicate definitions are rejected; descriptions update on `dae reload` without changing membership.
  - For administrators, expanding a membership shows **Referenced** rules without evaluating a target or changing membership. Collapsed rows show a Policy indicator dot: green **Applies**, gray **Does not apply**, amber **Unknown** (hover/ARIA labels include policy name and state). Expanded rows show **Rules**, the full **Policy** badge, and before/after predicate values. `policy_match` is independent of rule `match`; missing ingress with multiple active policies leaves applicability unknown; shared fragments keep each policy occurrence, global system/plugin references appear once, and DNAT expressions retain target IP and optional port. **Compare a target** evaluates full conditions and rule order for a specific flow (**Uncertain** means available context is insufficient for a complete decision).
- **This Device Status**: Active/total connections, upload/download totals, recent rates, and used outbounds for the visiting device (no admin login needed). IPv4 and IPv6 share the ingress MAC identity. Counts cover userspace upstream connections (including splice acceleration, excluding kernel passthrough, local HTTP/DNS responses, and daemon-originated work). Totals survive reload, retire once idle for 1 minute (returning devices start a new `started_at` period), and reset on restart.
- **Global Status**: Version, uptime, global connections/traffic, outbound/node state, domain tables, and plugins (user-authorized; cleared on logout if anonymous LAN is unavailable).
- **HTTPS Modules**: Choose **Router default** (follows and displays `mitm.client_source_address`), **On**, or **Off** (overrides config, including explicit disable). [Install and trust the CA](certificate.md) first or the device's HTTPS connections will fail. The section warns until the browser verifies the CA, auto-tests while enabled (showing a red alert on failure), and provides **Test certificate** to verify CA trust and transparent MITM separately.

### Runtime state persistence

Choices persist in `$DAE_LOCATION_CACHE/runtime-state.json` (default `/var/lib/dae/runtime-state.json`, mode `0600`) across reloads, restarts, and disabling the API, without modifying the main config. Existing connections and UDP sessions keep their paths.

- **Labels and reset**: Selectors and HTTPS modules show **Default** or **Custom** for their source. **Reset Default** appears on selectors only when `selector(n)` defines an explicit default; MITM reset always clears the device override.
- **How selector preferences match**: Saved choices store each hop's source and name, entrance IP family, and explicit interface/mark (omitted mark keeps inheritance)—not runtime node IDs. Reordering, priority, TLS, multiplex, global mark, and probe tweaks do not break saved choices. Local nodes match by config name; subscription nodes match by subscription tag and name (or a subscription-address fingerprint for untagged sources). Unique names follow address/credential updates; link fingerprints disambiguate duplicate source names without storing credentials, so a duplicate node must continue matching its fingerprint even if its namesake disappears.
- **Temporary fallback**: If a filter excludes the saved path, its entrance family disappears, or matching becomes ambiguous, the preference stays saved while the explicit default or first candidate is used temporarily (**Temporary fallback** in UI). A later reload restores the path automatically; selecting any node (including the current fallback) replaces the saved preference. Health-check failure alone never changes selection.
- **Manual editing**: File system events (including atomic replaces) hot-reload the file; invalid contents, apply errors, or a temporarily missing file preserve current state. Unknown fields are rejected, and `track_all` cannot be set here. Avoid concurrent file edits and API writes:

```json
{
  "selectors": {},
  "clients": {"work": ["02:00:00:00:00:50"]},
  "mitm": {"02:00:00:00:00:50": true}
}
```

Keep all three top-level objects, use lowercase colon-separated MACs, delete entries to clear overrides/memberships, and use the UI or `dae selector set` to write `selectors` path objects (`nodes`, `ipversion`, `interface`, optional `mark`).

## Exporting MAC Sets

Configure `ipset`, `nftset`, or both in a `client` block to mirror MAC memberships into kernel firewall sets. Exported sets appear on the device page even without a routing rule reference:

```text
client {
  work {
    description: 'Join the work device set'
    ipset: dae_work
    nftset: 'inet/filter/dae_work'
  }
}
```

- **Backends**: `ipset` creates `hash:mac`. `nftset` takes `family/table/set` (`inet`, `ip`, `ip6`, `bridge`, `netdev`, or `arp`) and creates an `ether_addr` set. Members are MACs (never resolved IPs or maps). Requires kernel support and `CAP_NET_ADMIN`; CLI tools are not required.
- **Sync behavior**: Syncs on startup, reload, and membership changes with best-effort rollback on error. Each backend updates atomically, though backends and dae routing do not share a single transaction.
- **Set constraints**: Use dedicated plain MAC sets—never share sets between `client` blocks. dae creates missing tables/sets and replaces members without modifying firewall rules. `ipset` extensions and nft `constant`/`interval`/`timeout`/`dynamic` flags are unsupported (nft element counters reset on replacement). Sets remain on shutdown or config removal; run `dae reload` after a firewall rebuild.
- **Inspection and matching**: Inspect with `ipset list dae_work` or `nft list set inet filter dae_work`; match with iptables `-m set --match-set dae_work src` or `ether saddr @dae_work` in the same nft table.

## Certificate and MITM tests

Browser CA and MITM verification require a direct connection to dae using a literal IPv4 or non-link-local IPv6 address (reverse proxies report verification as unavailable because a proxy's TLS handshake cannot prove browser trust in dae's CA).

- **CA trust test**: Uses an in-memory temporary certificate and 1-minute challenge; requires neither MITM nor a device MAC.
- **Transparent MITM test**: Requires daemon MITM and device MITM enabled, using virtual port-443 destinations configured by `api.mitm_test_ipv4` (default `203.0.113.254`) and `api.mitm_test_ipv6` (default `2001:db8:ffff::254`). Neither test needs an extra listening port or upstream service.

Expand **Certificate & browser verification** for **Test certificate** and the **Download** menu (configuration profile, DER, PEM). The page also auto-runs tests when HTTPS modules are on, turned on, or when the device or CA changes:

1. **CA trust**: The browser calls `POST /api/certificate/tests` (issuing an in-memory temporary certificate and key) and fetches `GET /api/certificate/tests/{id}` over HTTPS on the same IP:port. The server requires a handshake using this or a newer challenge certificate for `(source IP, router IP)`; connections using the management certificate or an older challenge get `409` and close for retry. The page verifies the challenge ID and CA fingerprint before displaying **CA trusted by this browser**—no prior HTTPS visit or warning exception is needed.
2. **Transparent MITM**: If step 1 succeeds and MITM is enabled for the device, the browser connects to the same-family virtual IP on port 443 through normal kernel capture, device admission, and TLS decryption. The built-in `dae-mitm-test` plugin checks the ingress MAC and replies locally without dialing an upstream (different source IPs for router vs virtual destination are supported).

### Virtual address rules and limits

| Aspect | Rule / limit |
| --- | --- |
| Virtual IPs | Must be unused, routed to dae, outside local subnets and other Fake IP pools (local subnet overlap is rejected), and never assigned to a router interface. Adjust addresses/routing if your network drops documentation ranges. Capture is strictly limited to those two IPs on port 443; API traffic stays kernel-direct and unrelated traffic routes normally. |
| CA trust challenges | 1-minute TTL (+5-minute cert clock-skew margin, capped by CA expiry, does not extend deadline). Max 8 pending per source IP, 64 globally (`429` when exceeded). Consumed on proof; invalidated by CA replacement. |
| MITM challenges & observations | 1-minute TTL. Max 8 per verified MAC, 256 globally (`503` when exceeded). Invalidated by MITM config publication. |

Additional boundaries:

- Tests never modify the persistent management certificate, CA, MITM cache, or device settings. Once no trust challenges remain for `(source IP, router IP)`, new connections revert to the management certificate (clients sharing a source IP share the temporary cert; other source IPs are unaffected).
- A previously accepted exception for the management certificate cannot prove a challenge, and clients relying on that exception may temporarily fail new HTTPS handshakes while a challenge is pending—use the HTTP setup page to install and trust the CA.
- Challenges bind their initiating page `Origin` (including independent pages). Replacing the CA blocks old TLS connections from reading new CA metadata; same-CA reloads keep connections alive.
- A changed CA fingerprint clears both test results; changes to MITM test generation, device identity, or MITM setting clear only interception results. Results include timestamp and fingerprint and reflect only the invoking browser or CLI trust store. **Verification incomplete** means browser JavaScript could not distinguish certificate rejection, network failure, or browser policy failure.

## API

General request contract:

- JSON mutations (`POST`, `PUT`, `DELETE`) require `X-Dae-API: 1`; JSON bodies require `Content-Type: application/json`.
- MITM mutations also require `X-Dae-MITM: <current CA SHA-256 fingerprint>` (returns `409` if the CA changed—refresh, verify, and install the new CA).
- URL-encode path parameters; JSON APIs reject query parameters (pprof keeps standard query parameters and tool formats).
- Authorization runs before reading bodies or looking up resources: `401` for missing/invalid credentials; `403` for insufficient privileges or unverifiable device identity.

| Method and path | Behavior |
| --- | --- |
| `GET /api/session` | Returns the caller’s authentication mode, administrative access and available features. `features.moon` enables the Observe page and the observation cards on Overview. |
| `PUT /api/session` | Raw HTTPS Bearer key → `200` `{role, expires_at}` + HttpOnly session cookie; rejects existing sessions, anonymous LAN, and Unix access |
| `DELETE /api/session` | Empty body → `204`; clears browser session cookie without revoking copied sessions |
| `GET /api/status` | User: global runtime status (schema `19`) |
| `GET /api/device` | Caller IP, MAC, sets (`name`, `description`, `joined`), and MITM state (`enabled`, `override`, `default`, `ca_fingerprint`); `403` if MAC unknown |
| `GET /api/device/status` | Verified direct LAN only: caller device settings and MAC-attributed userspace upstream stats |
| `POST /api/device/mitm-tests` | Empty body → `201` with browser challenge URLs; does not change MITM settings |
| `GET /api/device/mitm-tests/{id}` | Caller's MITM test observations; `404` for expired, replaced, or foreign challenges |
| `PUT` / `DELETE /api/device/sets/{name}` | Join / leave a MAC set |
| `PUT /api/device/mitm` | Override MITM: `{"enabled":true}` or `{"enabled":false}` |
| `DELETE /api/device/mitm` | Clear device override and restore config default |
| `GET /api/selectors` | User: selector status; `admin_enabled` flags mutation permission; `auth_mode`: `user_key`, `admin_key`, `lan`, `unix` |
| `PUT /api/selectors/{name}` | Admin: select node with `{"node_id":"ID from status"}` |
| `DELETE /api/selectors/{name}` | Admin: restore explicit `selector(n)`; `409` if no default exists |
| `POST /api/probes` | Admin: `{"outbound":"manual","node_id":"node ID"}` probes one node (omit/empty `node_id` for whole outbound) → `202` with accepted node IDs |
| `POST /api/plugins/{instance}/actions/{action}` | Admin: invoke a plugin-defined action on an active instance (e.g., Surge `scripts/run` → `202` with run number and acceptance status; `store/migrate` → synchronous `200` with `instance`, canonical MACs, and `keys_moved`, never values) |
| `POST /api/resources/refresh` | Admin: empty body, refresh accepted resources → `202` with operation ID |
| `GET /api/resources` | Admin: latest API/automatic refresh operation and next scheduled check |
| `POST /api/operations` | Admin: submit `reload`, `suspend`, or `refresh` → `202` with unique operation ID |
| `GET /api/operations/{id}` | Admin: operation status; `404` for unknown or expired IDs |
| `GET /api/certificate` | CA name, SHA-256 fingerprint, optional `mitm_test_generation` and `mitm_test_origins`; `404` when unavailable |
| `POST /api/certificate/tests` | TCP API only, no MAC/MITM needed → `201` with 1-minute CA trust challenge and in-memory temporary cert |
| `GET /api/certificate/tests/{id}` | HTTPS only: challenge handshake returns `id`, `ca_fingerprint`, `expires_at` and consumes challenge; mgmt/older cert gets `409` + close; consumed/expired gets `404` |
| `GET /api/certificate/ca.pem`, `/api/certificate/ca.cer`, `/api/certificate/ca.mobileconfig` | User: download public CA without MAC identification |

In MITM state, `override: null` means config inheritance and `default` shows the configured value restored when the override is cleared. Re-fetch status after mutations.

### Selectors and manual probes

- **Probes (`POST /api/probes`)**: Works on any instantiated, health-checked outbound (selectors, automatic groups, direct node references) using configured DNS probes, timeouts, and concurrency limits—no arbitrary URLs or per-request overrides. `202` means accepted (coalescing with queued/running checks), not a completed result, and changes neither selection nor `track_all`. Poll `/api/selectors` for selector fields (`checking`, `tested`, `checked_at`, `healthy`, `latency_ms`) and `/api/status` for other outbounds. Errors: `404` unknown outbound, `400` node not in outbound, `409` unchecked builtin.
- **Health semantics**: Node `health` is computed server-side as `unknown`, `healthy`, `confirming` (failure confirmation in progress), or `unhealthy`. Dormant nodes retain their latest observation; boolean `healthy` reflects current availability. `support` reports learned per-network capability and `failing` marks confirmed networks whose latest probe failed (serving nothing until a probe succeeds while keeping capability confirmed). Group `health` is `healthy`, `warning`, or `degraded`; `checking` separately tracks probe activity.
- **Selector fields**: `SelectorState.track_all` is read-only config. `default_node_id` is present only for explicit `selector(n)` (hide default badges/reset controls when absent). `node_id` is the active runtime choice; a saved preference sets `overridden: true` with `saved_selection` (`name` and `status`: `matched`, `missing`, or `ambiguous`). Do not overwrite a `missing`/`ambiguous` preference with the temporary `node_id`.

### Surge scripts, storage migration, and notifications

- **Manual script runs**: `POST /api/plugins/{instance}/actions/scripts/run` accepts tasks asynchronously (`202`; execution continues after the response; background HTTP uses daemon routing). Omitted `mac` always runs locally (never auto-selects a sole LAN device; needs no LAN discovery, MITM, or CA). Explicit `mac` is allowed only on LAN-isolated scripts for a currently MITM-enabled device. Cron runs once locally plus once per enabled LAN MAC when isolated (shared scripts run locally only); explicitly enabled MACs need not be online, while all/IP/CIDR enumerate host-known LAN devices.
  - Poll `plugins[].details.modules[].tasks` in `/api/status` for completion (local row precedes device rows sorted by MAC; `unknown` is non-executable; status/list read snapshots with no discovery I/O; discovery failure never blocks local work or dispatches stale targets).
  - `status.scope` shows effective scope (`status.mac` is device-only), `type` is `cron`/`generic`, `runs` is per task+scope, `last_trigger` is `cron`/`http-api`. Generic tasks are ready when idle; successful `$done(value)` string or JSON-serialized outputs are retained in `last_output` up to 4096 UTF-8 bytes (`last_output_truncated: true` when shortened; omitted for `cron`, cleared on next start, failure, or skip; `scripts/run` still returns `202` asynchronously). Definitions count/resolve by `(instance, module, name)`. Only the latest attempt is kept; counters and outputs are preserved when a reload reuses the existing plugin instance and reset when the instance is rebuilt; manual runs preserve cron schedules. No inline source, argument overrides, or auto-retries.
  - Errors: `404` missing instance/task; `400` ambiguous name, malformed MAC, or MAC on non-isolated script (omit MAC); `409` disabled device or busy same-scope task; `503` inactive worker or unavailable discovery.
  - CLI helpers (require running daemon): `dae plugins surge list` (`--instance`, `--module`, `--json`) and `dae plugins surge run demo.tool --instance surge --module tools` (`--json` prints acceptance snapshot). See [manual execution](surge-module.md#manual-triggers).
- **LAN isolation & persistent storage**: Surge `isolate_lan` defaults to `true`, overridable per module or per `script { name: 'script.name' isolate_lan: false }` (precedence: script > module > instance; `.sgmodule` syntax unchanged). Local calls use the local bucket; isolated LAN calls use host-confirmed direct MAC buckets (`unknown` reads `null`, writes/deletes `false`, skips DNS script cache); disabled isolation maps all sources to the local bucket/cache (reported scope `local`; intentionally shares cookies/tokens across clients). Capture and cron must share policy and scope to share state. Policy changes never migrate, merge, or delete buckets. `store` controls persistence independently (single JSON map of buckets → keys → strings; max 64 MiB per instance, 4 MiB per value).
- **Storage migration (`POST /api/plugins/{instance}/actions/store/migrate`)**: Synchronously moves all `$persistentStore` keys from one device MAC partition to another within an instance and removes the old partition (no per-script/module selection; never merges or overwrites—an existing target, even empty, returns `409`).
  - MACs must be distinct nonzero unicast 6-byte addresses (`local`/`unknown` rejected); neither device needs to be online or MITM-enabled.
  - Errors: `400` invalid/equal MACs; `404` missing instance/source; `409` existing target or executing source/target scripts (including overlapping reload generations); `503` unavailable capability/runtime or canceled/timed-out 5-second lock wait (context limits lock waits, not file system I/O).
  - Before running `dae plugins surge store migrate 02:00:00:00:00:11 02:00:00:00:00:22 --instance surge`, stop old-MAC traffic and background eligibility, verify the target MAC has no data, and stop other processes writing the same store file (cross-process file locks serialize commits, not whole script runs).
  - Local storage, notifications, counters, queued tasks, auth, routing, and isolation settings are untouched; later old-MAC runs can create a new partition. Memory mode moves only current runtime data without enabling persistence.
  - A `500` saying `"script store migration was published, but durability is unconfirmed"` means the move already took effect (timeouts/disconnects likewise do not prove no change). Neither API clients nor CLI auto-retry—verify state first.
- **Notifications**: `plugins[].details.notifications` keeps up to 50 `$notification.post` entries per `(scope, mac, module, script, script_type)` newest first (omitted when empty), sharing a conservative 1 MiB JSON budget per instance (charging scope/MAC bytes and worst-case escaping; evicts oldest from the longest group first, ties by oldest). Each entry has `id`, `created_at`, `scope` (`local`/`device`/`unknown`; shared LAN reports `local`; `local` and `unknown` never mix), device-only `mac`, `module`, `script`, `script_type`, `title`, `subtitle`, `body` (1024 UTF-8 bytes max for names/title/subtitle, 4096 for body; shortened fields set `truncated: true`). Independent of log level and script success; preserved when a reload reuses the existing plugin instance and cleared when the instance is rebuilt or restarted. CLI text shows 3 per group; `surge status -v`, `plugins status -v`, and JSON show all retained entries. MACs are not Prometheus labels.

### Status snapshot and plugins

- **Schema and transport**: Daemon status uses schema `19` at `/api/status` over `/var/run/dae.sock` (no `api.listen` needed) for `dae status`, `dae plugins status`, and plugin commands. Use matching CLI and daemon versions.
- **Fallback & tables**: Top-level `direct_fallback_connections` counts process-lifetime no-connectivity fallbacks to direct established in userspace (excluding eBPF-forwarded direct flows; not on path/group/node stats). `tables` lists kernel tables and userspace pools with `scope` (`kernel`/`userspace`), `on_full` (`evict`/`reject`/`omit`/`unlimited`), optional `error` (nonempty means `used` is unavailable, not zero), and optional `alert` (`level`: `warning`/`degraded`, `message`). `limit: 0` means unlimited. Domain tables add time-based GC, kernel `candidates`, and `pending` changes; `domain-registry` `used`/`limit` are estimated history bytes and budget (not RSS), with `breakdown` (`pairs`, `domains`, `ips`, `ipv4`, `ipv6`, `gc`, `incomplete_buckets`, `omitted_pairs`).
- **Plugins & filtering**: `compiled_plugins` lists registered plugin types (excluding the system MITM diagnostic). `plugins` lists accepted instances (`id`, `type`, `enabled`, lifecycle state, rule counts, including disabled instances and system diagnostic). `declared_scopes` vs effective `scopes` reflect the HTTP switch (disabled instances report zero and no `details`). `http_active` means effective scopes can process HTTP (not a guarantee of device capture or worker health); when inactive, `http_reason` is `disabled`, `no_scopes`, `mitm_disabled`, `prepared`, `draining`, or `unavailable`.
- **Role visibility & CLI**: User and anonymous LAN callers keep stats and common plugin state but omit all `plugins[].details` (full plugin reports and script notifications require admin; automatic plugin state excludes config credentials while notifications keep script-authored text). `dae plugins status --json` prints process-wide `compiled_plugins`, `buffer_memory`, and full `plugins` even when empty or filtered; `dae plugins <type> status --instance <ID>` selects one instance; plain `dae status` omits plugin details. Node latencies include successful samples only; automatic groups expose degradation and scoring in `selection`. Failed reloads leave accepted plugin state unchanged.

### Resource refresh

```sh
sudo curl --unix-socket /var/run/dae.sock -X POST -H 'X-Dae-API: 1' http://localhost/api/resources/refresh
sudo curl --unix-socket /var/run/dae.sock http://localhost/api/operations/OPERATION_ID
sudo curl --unix-socket /var/run/dae.sock http://localhost/api/resources
```

- **Refresh behavior**: Refreshes subscriptions, modules, and dependencies from the accepted configuration (config file edits still require `dae reload`). Returns `202` with a unique operation ID, continues asynchronously, and publishes serially with `reload` and `suspend`. Calling refresh while one is queued or running returns `409`.
- **Operation fields**: `id`, `kind`, `state` (`queued`, `running`, `completed`, `failed`, `canceled`), `trigger` (`api` or `automatic`), queue/start/finish timestamps, `progress`, `result` (includes how many resource groups kept prior contents on download/validation failure), and `error`. `GET /api/resources` returns the latest refresh as `operation` (omitted before first refresh) and `next_check`. See [resource caching (Chinese)](../../zh/configuration/cache-directory.md#全局资源缓存) for automatic check intervals and fallback rules.
- **Generic operations (`POST /api/operations`)**: Accepts `{"kind":"reload"}`, `{"kind":"suspend"}`, or `{"kind":"refresh"}` (`reload` and `suspend` also accept `"abort":true`). Up to 16 operations can queue (`409` when full); the daemon retains current work plus the latest 64 completed operations (`GET /api/operations/{id}` returns `404` for unknown, expired, or previous-process IDs). A CLI timeout stops waiting without canceling accepted work. Local Unix operation routes stay available during control-plane replacement.
