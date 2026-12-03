# Runtime Observability, L7 Inspection, and TLS Key Logging

dae provides administrator-only runtime observability covering live L3/L4 flows, multi-window traffic statistics and GeoIP maps, 4-column traffic topology, selective MITM L7 inspection (HTTP/1.1, HTTP/2, HTTP/3, WebSocket, and gRPC), and Wireshark-compatible NSS TLS key logging.

Moon, the observability backend shared by the CLI and the Web **Observe** page (Pancake), is enabled by default. To disable it, set `observability.enabled: false` and reload dae. Basic Overview, device management, static Explain and Prometheus remain available when Moon is off.

- **Machine-readable API contract**: [Observability OpenAPI](../../api/observe.json) (referenced by [OpenAPI 3.1](../../api/openapi.json))
- **Architecture and fast-path invariants**: [Observability design](../design/observability.md)
- **API authentication and listeners**: [Management page and runtime API](api.md)

## Security model

Every `/api/moon/*` endpoint and the Web **Observe** workspace are strictly **administrator-only**:

- **Required credentials**: HTTPS `api.admin_key`, an administrator `__Host-dae-session` cookie, or the local mode-`0600` Unix socket `/var/run/dae.sock`.
- **No user or anonymous LAN exposure**: `api.user_key` and `allow_lan_anonymous` never grant access to flows, topology, statistics, flow explanations, L7 exchanges, or TLS keylogs (`401`/`403`).
- Live subscriptions receive metadata. Dynamic L7 inspection, HTTP body capture and TLS key logging each require explicit configuration. Sensitive HTTP headers are redacted by default (`mitm.inspect.redact_headers: true`).
- Streaming and keylog exports pass parameters in JSON request bodies, require `X-Dae-API: 1`, and reject query parameters. The Observe page stores its filters, including searches and device identifiers, in the URL fragment. Browsers retain it in history and copied links and omit it from HTTP requests. TLS key material stays out of URLs.

## Configuration

### `observability` section

Add an optional top-level `observability` block to configure GeoIP lookup, flow history capacity, kernel flow telemetry, and TLS key logging:

```text
observability {
  enabled: true
  geoip {
    mmdb: 'GeoLite2-City.mmdb'
    asn_mmdb: 'GeoLite2-ASN.mmdb'
    auto_discover: true
  }
  flow_history_size: 0
  kernel_flow_events: true
  keylog {
    enabled: false
    legs: mitm_downstream, mitm_upstream, proxy_outbound
    file: '/var/cache/dae/keylog/sslkeylog.log'
    max_file_mb: 32
    max_backups: 2
    max_age_days: 1
    ring_capacity: 4096
  }
}
```

| Field | Default | Limits / behavior |
| --- | --- | --- |
| `enabled` | `true` | Enables the Moon backend, its administrator API and the Pancake page. Disabling it closes live streams and releases in-memory observations. Enabling it again starts a new history. |
| `geoip.mmdb` | `""` | Optional MaxMind, DB-IP, or sing-box/Clash Country/City `.mmdb` path (resolved via `DAE_LOCATION_ASSET` when relative). |
| `geoip.asn_mmdb` | `""` | Optional secondary ASN `.mmdb` database paired with a Country/City database. |
| `geoip.auto_discover` | `true` | Discovers City MMDBs first, then Country MMDBs. Falls back to `geoip.dat` if no primary MMDB is available. |
| `flow_history_size` | `0` | Completed flows to retain (0–131072). A positive capacity keeps flow collection and bounded DNS/L7 metadata history active between subscribers. |
| `kernel_flow_events` | `true` | Permits eBPF telemetry for kernel-direct and blocked flows during collection. Set to `false` to exclude kernel telemetry even while streaming. This setting can also be changed at runtime. |
| `keylog.enabled` | `false` | Master switch for TLS key logging. Never enabled automatically by `log_level` or `mitm.enabled`. |
| `keylog.legs` | `mitm_downstream, mitm_upstream, proxy_outbound` | TLS legs to record: `mitm_downstream`, `mitm_upstream`, `proxy_outbound`, `dns_upstream`. |
| `keylog.file` | `""` | Optional rotating NSS keylog file path (created with `0700` parent directories, `O_NOFOLLOW` symlink rejection, and `0600` file permissions). |
| `keylog.max_file_mb` | `32` | Rotation size threshold in MiB (`1`–`1024`). |
| `keylog.max_backups` | `2` | Rotated backup files retained (`0`–`32`). Use `0` to keep only the active file. |
| `keylog.max_age_days` | `1` | Maximum rotated backup age in days (`0`–`365`; `0` disables age expiry). While Moon is enabled, dae prunes backups for the configured path even when key logging is off. The active log and previously configured paths require their own retention. |
| `keylog.ring_capacity` | `4096` | Bounded in-memory handshake ring capacity (`0`–`65536`) for on-demand Admin API/CLI export. Use `0` to disable the ring. |

At the default capacity of zero, the first administrator stream requesting `flows`, `stats` or `topology` starts a shared flow session. Live connections and flow samples exist for that session. Completed flows are delivered to connected clients and leave the daemon’s flow list. The last flow consumer disconnecting releases those records and stops the flow poller and kernel telemetry. DNS and L7 streams can run independently. A one-off REST or CLI query reads the data currently available. It does not start collection.

An authorized browser tab receives flow, DNS and L7 metadata while Overview, Live or Traffic & Map is visible. It can keep bounded summaries, including closed flows, for that administrator session. A later subscription sees new activity. Periods without a consumer are gaps in flow coverage. The ordinary traffic counters used by Overview and Prometheus have their own lifecycle.

With Moon enabled, reload checks GeoIP files even when their configured paths stay the same. Replace MMDB files atomically. If a replacement cannot be loaded, dae keeps the previously loaded GeoIP data.

New kernel-direct TCP/443 connections can supply a visible TLS server name (SNI) while flow telemetry is active. Live, search and topology update when the name arrives. For admitted text route logs, dae waits up to 250 ms if the flow is sampled. With telemetry off, the journal immediately uses a DNS hint or the destination IP. Info-level text route logging has its own limit of 16 decisions per second.

The parser accepts a ClientHello within five seconds of the initial SYN. It handles one TLS record of up to 4096 bytes including its header, across at most four in-order TCP data segments. With Encrypted ClientHello (ECH), only the outer server name is visible. For QUIC or an unsupported handshake, the destination keeps its DNS hint or IP address.

Inbound TCP flows appear after the three-way handshake and inbound UDP flows appear after a reply. The WAN counters for missing local sockets measure TCP SYN and UDP packets at WAN ingress before NAT. Successful port forwards can increment these counters. Budget drops track inbound observations omitted by the event rate limit.

Observability also reuses `global.log_lan_hostnames` and `global.log_trim_domain_suffixes` when resolving and normalizing client hostnames across flows, DNS queries, and L7 exchanges (trimming trailing `.` and configured local domain suffixes immediately, including across reloads).

### `mitm.inspect` section

Enable selective L7 HTTP/WebSocket/gRPC inspection under `mitm {}` without configuring any plugins. With Moon and `mitm.enabled` both enabled, the MITM host is instantiated even with zero plugins so `mitm.inspect` can be toggled or updated dynamically at runtime via `PUT /api/moon/inspect` without reloading the control plane:

```text
mitm {
  enabled: true
  client_source_address: 'all'
  inspect {
    enabled: false
    host: '!secret.example.com', '*.example.com', 'api.test:8443', '192.0.2.5'
    ports: 80, 443
    capture_body: false
    max_body_bytes: 65536
    redact_headers: true
  }
}
```

| Field | Default | Limits / behavior |
| --- | --- | --- |
| `inspect.enabled` | `false` | Static default; dynamically toggleable via `PUT /api/moon/inspect` or `dae observe inspect enable/disable`. |
| `inspect.host` | `[]` | Ordered host rules supporting globs (`*.example.com`), literal IPv4/IPv6 addresses, `!exclude` negations (first match wins), and optional `:port` suffixes (for example `api.test:8443` or `[2001:db8::2]:9443`). |
| `inspect.ports` | `80, 443` | Default port list (`1`–`65535`) applied to host rules that omit `:port`. |
| `inspect.capture_body` | `false` | When `false`, captures only metadata, timings, headers, plugin mutation diffs, and WS/gRPC frame headers. |
| `inspect.max_body_bytes` | `65536` | Per-message body capture limit (`1` B–`4 MiB` hard cap). Bodies share a dedicated sub-budget so inspection never starves plugins or fails proxied requests. |
| `inspect.redact_headers` | `true` | Redacts authorization headers, cookies, API keys, signatures, WebSocket keys, Azure authorization and encryption keys, and headers whose final hyphen-delimited component is `token`, `secret`, or `credential` (case-insensitive). Sensitive query parameters are also redacted. Redacted headers retain their original byte-length hint. |

Host rules may select up to 16 distinct allowed ports. A wildcard on a port with a preceding domain exclusion requires a matching DNS answer or a literal address rule on that port.

A Live subscriber can receive exchange summaries for HTTP traffic already handled by dae. Opening Live does not broaden interception. To collect diagnostic details, enable Inspect for the authorized client sources, hosts and ports. Enable body capture explicitly to retain body data within the configured budget. The ordinary SSE stream carries summaries; bodies and TLS secrets require their separate administrator endpoints. In zero-history mode, end the diagnostic window by turning Inspect off to clear its retained exchanges. TLS key logging has an independent scope and lifetime.

Only connections admitted by `mitm.client_source_address` (or per-device MITM overrides) and matching `mitm.inspect` are intercepted for inspection. Unmatched direct traffic remains in the kernel eBPF datapath.

Inspection matches the host and port of each request, including HTTP/2 and HTTP/3 connection reuse. Resource refreshes preserve runtime settings. If a setting changes in the configuration file, the new value takes effect on reload.

An existing direct UDP source socket keeps its cached route until that entry expires. A new source port gets a fresh routing decision. WebSocket and streaming gRPC exchanges appear in the L7 log when the stream ends; the L4 log shows the underlying connection while it is active.

## CLI reference

Both `dae` and `dae-client` share `observe` subcommands and standard [API connection flags](api-client.md):

```sh
# Open the flow table and press W to save its buffered rows in display order.
# A .csv filename selects CSV. Other filenames use JSONL.
dae observe ui

# Query recent/active flows (alias: dae observe)
dae observe flows --window 15m --limit 50 --wide
dae observe flows --verdict proxy --country US --domain example.com
dae observe flows --outbound '!direct' --mac '!aa:bb:cc:dd:ee:ff' --country '!CN'
dae observe flows --since 2026-11-23T12:00:00Z --until 2026-11-23T12:15:00Z

# Inspect a single flow with correlated DNS, DomainRegistry evidence, network context, keylog metadata, L7 exchanges, and related flows
dae observe flow 42

# Query captured L7 exchanges (also available as dae observe inspect list)
dae observe l7 --window 15m --host example.com --mutated

# Query or stream observed DNS queries and answers
dae observe dns --window 15m --qname example.com --rcode NOERROR
dae observe dns -f --mac aa:bb:cc:dd:ee:ff

# Stream live flows over POST SSE (-f / --follow)
dae observe flows -f --window 15m -e 'domain(example.com) && verdict(proxy)'
dae observe -f --json

# Multi-window traffic stats and GeoIP/top-K breakdowns
dae observe stats --window 15m --by country
dae observe stats --window all --by node --top 20 --json

# 4-column traffic topology snapshot
dae observe topology --window 1m --outbound proxy
dae observe topology --window all --max-nodes 160

# Explain a captured flow alongside its original matched rule and drift status
dae observe explain flow-42
dae observe explain flow-42 --join work

# Manage dynamic MITM L7 inspection and view captured exchanges
dae observe inspect status
dae observe inspect enable --host '*.example.com' --ports 80,443 --capture-body
dae observe inspect list --host example.com --mutated
dae observe inspect show l7-1 --body
dae observe inspect disable

# Manage TLS keylog capture and export NSS Key Log files
dae observe keylog status
dae observe keylog enable --legs mitm_downstream,mitm_upstream,proxy_outbound
dae observe keylog dump -o sslkeylog.txt
dae observe keylog dump --flow-id 42 -o flow-42.keylog
dae observe keylog disable --purge
dae observe keylog clear

# Inspect capabilities and toggle eBPF kernel flow events at runtime
dae observe capabilities
dae observe capabilities --kernel-flow-events true
```

### Filter expression syntax (`-e` / `filter.expr`) and structured exclusions

A request may use up to 32 regular expressions totaling 8 KiB of pattern text across its filters.

In the Observe filter box, typing previews the current input together with any pinned conditions. Reloading the page restores both. Press **Add** or **Enter** to pin a condition, then type the next one. Each search term and each predicate expression must match. For example, pin `github` and type `dport(443)` to narrow the results to GitHub flows on destination port 443. Multiple values for one structured field, such as `dport:80` and `dport:443`, match either value. When an expression suggestion appears, use the arrow keys to select it and **Tab** to insert it at the cursor.

The API accepts the first search and expression in `search` and `expr`, and additional conditions in `search_terms` and `expressions`. Matching any term in `exclude.search` or `exclude.search_terms` excludes the flow.

Server-side flow filtering supports structured include fields (`FlowFilter`), structured exclusions (`filter.exclude`), optional domain or source MAC presence matching (`filter.has_domain`, `filter.has_mac`), and a routing-style predicate expression (`&&`, `||`, `!`):

- The device picker sends `device_ids`, matching the source MAC or IP on outbound flows and the LAN destination MAC or IP on forwarded inbound flows. Explicit `macs` and `source_ips` conditions must both match. Use `dest_ports` for destination ports or `ports` for either endpoint.
- **Structured exclusions (`filter.exclude`)**: Mirrors the structured filter dimensions (`verdicts`, `datapaths`, `protocols`, `outbounds`, `nodes`, `device_ids`, `macs`, `source_ips`, `dest_ips`, `ports`, `dest_ports`, `domains`, `processes`, `countries`, `asns`, `l7_protocols`, `has_domain`, `has_mac`, `search`) and rejects any flow matching any populated exclusion field (union of exclusions). Repeatable CLI filter flags (`--verdict`, `--datapath`, `--protocol`/`--proto`, `--outbound`, `--node`, `--country`, `--domain`, `--mac`, `--pname`) accept a `!` prefix (for example `--outbound '!direct' --mac '!aa:bb:cc:dd:ee:ff'`) to populate `filter.exclude`.
- **Path exclusions (`filter.exclude_paths`)** match all fields in each entry and reject the flow if any entry matches. This supports excluding one source-to-outbound path while keeping that source's other traffic. `effective_outbounds` matches the selected outbound, and `rule` matches the captured rule in its policy generation.
- **Unified rolling time ranges (`--window`, `filter.window`) and custom bounds (`--since`, `--until`)**: Flows, L7 exchanges, DNS queries, statistics, topology, and SSE streams all support rolling time ranges (`1m`, `15m`, `1h`, `24h`, `all`) evaluated dynamically against the current time on every query and SSE tick so long-lived streams never drift. Explicit `since`/`until` timestamps always take precedence over rolling time ranges.
- **Routing predicates**: `domain(...)`, `dip(...)`, `sip(...)`, `dport(...)`, `l4proto(tcp|udp)`, `mac(...)`, `pname(...)`, `outbound(...)`.
- **Observability predicates**: `verdict(direct|proxy|block|mitm)`, `node(...)`, `country(US)`, `asn(13335)`, `datapath(kernel|userspace|mitm)`, `l7(http|h2|h3|ws|grpc)`, `status(400-599)`, `method(POST)`.

## Wireshark TLS decryption workflow

dae never logs TLS keys for its own management API (`internal/apiserver`) or API client (`api/client`).

### Live decryption with the rotating keylog file

1. Configure a `keylog.file` path inside `observability.keylog` (or enable keylog at runtime after configuring the path) and reload:

   ```text
   observability {
     enabled: true
     keylog {
       enabled: false
       file: '/var/cache/dae/keylog/sslkeylog.log'
     }
   }
   ```

2. Enable capture on demand over the local Unix socket or Admin HTTPS API:

   ```sh
   sudo dae observe keylog enable --legs mitm_downstream,mitm_upstream,proxy_outbound
   ```

3. Point Wireshark or `tshark` directly at the `0600` file. dae writes lines asynchronously in capture order:

   ```sh
   wireshark -o tls.keylog_file:/var/cache/dae/keylog/sslkeylog.log
   tshark -o tls.keylog_file:/var/cache/dae/keylog/sslkeylog.log -i any -Y tls
   ```

4. Disable and zero buffered in-memory secrets when finished:

   ```sh
   sudo dae observe keylog disable --purge
   ```

The file queue drops new lines when full. `GET /api/moon/keylog` reports `file_dropped_total` and `file_errors_total` when nonzero. The in-memory ring and live stream remain available independently. Changing the file settings or stopping dae drains accepted writes before changing or closing the file. Reloading only `keylog.enabled: false` preserves the in-memory ring for export. `disable --purge` and the API clear operation erase the ring, leaving the active log and backups on disk. Subscribers may still receive lines already queued for delivery. An explicit API or CLI disable also revokes active capture leases. Reloading configuration leaves stream leases in effect.

Live subscribers share 4 MiB for queued key lines, up to 1 MiB each. Backfill has a separate 16 MiB budget, up to 8 MiB per subscriber. Backfill waits for space and delivers retained lines in order before live delivery. A slow live consumer can still receive an overflow notice. Writing key log files requires Unix.

Pooled `proxy_outbound` TLS handshakes are associated with the outbound transport. Use a leg or ClientRandom filter to export them. A flow-ID export includes only handshakes attributed to that flow.

For TUIC with `reduce_rtt=1`, the keylog includes the TLS handshake and 1-RTT traffic secrets. The Go QUIC TLS stack does not export the early data secret needed to decrypt 0-RTT packets.

### On-demand `.keylog` export

Enabling `mitm_upstream` at runtime selects upstream pools per TLS target. Toggling capture can open new upstream connections. Exchanges already in progress keep their connections.

When you do not want keys written continuously to disk, omit `observability.keylog.file` and export specific handshakes from the bounded in-memory ring:

```sh
dae observe keylog dump --flow-id 42 -o flow-42.keylog
dae observe keylog dump --client-random <64-hex-client-random> -o single.keylog
```

On Windows, `keylog dump -o` and `keylog pull -o` create files with a protected access control list for the current user. An existing file must have the same owner-only protection. To replace it with `dump`, use a directory controlled by your account, local Administrators or SYSTEM. In a directory writable by other users, choose a new file name for each dump.

In the Web panel, **Observe → Live** provides authenticated keylog downloads from Capture settings and the Inspector. Downloads use `POST /api/moon/keylog/export` with `Cache-Control: no-store` and no credentials in the URL.

In the Web UI and TUI, L7 exports contain metadata by default. Select **Include captured bodies** in the Web export menu, or press Tab in the TUI export prompt, to include retained content in that download.

A DNS observation retains up to 64 answer records and 8 KiB of answer text. `answers_truncated` marks omitted data. DNS forwarding and routing process the full response.

## Reverse proxy configuration for SSE

`POST /api/moon/stream` returns `Content-Type: text/event-stream; charset=utf-8` with `Cache-Control: no-store` and `X-Accel-Buffering: no`, and sends periodic `heartbeat` events without advancing the resume cursor. When placing nginx in front of dae (see [same-origin HTTPS reverse proxy](api-client.md#same-origin-https-reverse-proxy)), add a dedicated location for the stream path so buffering and short read timeouts do not stall or cut live events:

```nginx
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
```

## HTTP and SSE API summary

All endpoints require administrator authorization (`bearerAuth` with `admin_key`, Admin `browserSession`, or Unix socket). Non-`GET` endpoints require `X-Dae-API: 1`, accept up to `64 KiB` JSON bodies, and reject query parameters. See [`docs/api/observe.json`](../../api/observe.json) for full schemas.

| Method and path | Purpose |
| --- | --- |
| `POST /api/traffic/series` | User/Admin multi-window (`1m`/`15m`/`1h`/`24h`) process-wide traffic rate series projected directly from `stats.Store`. |
| `POST /api/device/traffic/series` | Verified LAN device multi-window (`1m`/`15m`/`1h`/`24h`) traffic rate series scoped strictly to the requesting device's MAC. |
| `GET /api/moon/capabilities` | Active GeoIP metadata, kernel flow event support/state, flow history size, inspect/keylog state, and supported time ranges (`1m`, `15m`, `1h`, `24h`, `all`). |
| `PUT /api/moon/settings` | Change permission for eBPF flow telemetry. Capabilities report both the configured permission and actual collection state. |
| `POST /api/moon/stream` | Live Server-Sent Events stream (`text/event-stream`) with JSON `{channels, filter, l7_filter, dns_filter, window, top_k, throttle_ms, batch_ms, snapshot, topology_max_nodes, topology_column_limits}` body (channels: `flows`, `topology`, `stats`, `l7`, `dns`, `keylog_status`); survives routing reloads while administrator authorization remains valid. Reconnects can recover retained records through the query endpoints. |
| `POST /api/moon/flows/query` | Filter, sort, and paginate active + recently completed flows (supports rolling `filter.window` and explicit `since`/`until`). |
| `GET /api/moon/flows/{id}` | Single flow detail with rule attribution, GeoIP metadata, correlated DNS queries, DomainRegistry shared-IP evidence, network/interface context, TLS keylog metadata summary (no secrets), linked L7 summaries, and related sibling flows. |
| `POST /api/moon/flows/{id}/explain` | Replay a captured flow against the current policy alongside its original matched rule, drift flag, and L7 plugin steps. |
| `POST /api/moon/stats` | Multi-window (`1m`/`15m`/`1h`/`24h`/`all`) rates from `stats.Store` when unfiltered, or rates derived from retained flows for filters and explicit time ranges. Unfiltered `global_bytes` reports Store bytes for the stated sampled interval, or process totals for `all`. The summary byte breakdown, GeoIP traffic, and rankings describe retained flows. `window_bytes_incomplete` indicates the range may include discarded flow records or increments. |
| `POST /api/moon/topology` | Snapshot of `source → policy → [mitm] → [outbound] → destination` with projected source edges for the view without a policy column. The window or explicit `since`/`until` selects flows. Node and edge bytes sum the lifetime bytes of those flows. Use `max_nodes` (default `96`, maximum `500`) and per-column `column_limits` (`[4, 200]`) to control grouping. |
| `POST /api/moon/dns/query` | Query recently observed DNS queries and answers with structured filters, rolling `window`, `since`/`until`, and cursor pagination. |
| `POST /api/moon/l7/query` | Query captured HTTP/WS/gRPC exchanges with structured filters, rolling `window`, and `since`/`until`. |
| `GET /api/moon/l7/{id}` | Detailed headers (redacted by default), timings, plugin mutation steps, and WS/gRPC metadata. |
| `GET /api/moon/l7/{id}/body` | Lazily decompressed captured request and response body payloads. |
| `POST /api/moon/l7/export` | Export exchanges as HAR 1.2 or JSONL. With `include_bodies`, HAR stores text requests in `request.postData.text` and binary requests in the entry’s `_dae.request_body` extension. Decode its `data` field using base64 to recover the captured bytes. |
| `GET` / `PUT /api/moon/inspect` | Read inspection settings, or send `enabled` and any settings to change. Sending only `enabled` preserves the host, port, and body settings. |
| `GET` / `PUT` / `DELETE /api/moon/keylog` | Read keylog state, toggle capture/legs at runtime, or zero and clear the in-memory secret ring. |
| `POST /api/moon/keylog/export` | Export NSS Key Log text (`text/plain; charset=utf-8`, `Cache-Control: no-store`, `Content-Disposition: attachment; filename="dae-sslkeylog.txt"`). |
