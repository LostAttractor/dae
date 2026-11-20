# dae DNS Router Plugin

Optional advanced DNS routing and encrypted transports for dae's `component/plugin` API. It handles request/response policies, IP family preference, and UDP/TCP, DoT, DoH, DoQ, and HTTP/3 upstreams. It contains **no DNS response cache** — pair it with `dns-cache` when caching is needed.

## Build and configuration

This plugin shares dae's root Go module and release version. From the repository root, copy `plugins.cfg.example` to `plugins.cfg` if needed, uncomment `dns-router:github.com/daeuniverse/dae/plugins/dns-router`, and build:

```sh
make
```

Configure instances and middleware order at runtime (recommended order: `dns-cache`, `surge`, `dns-router`):

```text
plugins {
  dns-router {
    upstream { local: 'udp://192.0.2.53:53' secure: 'https://dns.example/dns-query' }
    routing {
      request { qname(suffix: lan) -> local fallback: secure }
      response { upstream(secure) -> accept fallback: accept }
    }
    # ipversion_prefer: 4
  }
}
```

## Routing and transport behavior

- **Predicates and defaults**: Request predicates are `qname`, `qtype`, `dip`, `sip`, and `interface` (tracks Linux link changes); response predicates are `qname`, `qtype`, `ip`, and `upstream`. Defaults are request `asis` and response `accept`; `reject` returns an empty response. Response rerouting is depth-bounded.
- **Upstreams and URLs**: Supported schemes are `udp`, `tcp`, `tcp+udp`, `tls`, `https`, `quic`, `h3`, and `http3`. Upstream tags must be unique and cannot be `asis`, `accept`, `reject`, `<OR>`, or `<AND>`. HTTPS/H3 upstreams preserve custom paths (including escaped separators) and query parameters, replacing only the `dns` parameter with the current query.
- **Surge integration and ordering**: Supplies `DNSResolver` for Surge encrypted and multi-server assignments. An earlier explicit plain-server assignment bypasses general router policy; unsupported operations and transaction-signed messages pass to the next handler unchanged.
- **Per-exchange dialing**: Endpoint hostnames resolve through dae's internal resolver and its TTL cache (refreshed per exchange rather than pinned). Upstream sockets use dae's request-bound dial services, keeping client identity, target routing, marks, accounting, and route/policy lifetimes. `transport.Exchange` scopes sockets to a single query: plain TCP may retry an interrupted query on one fresh connection (never retransmitting on a live stream), while on a cache miss DoH opens a new TLS connection and DoQ/HTTP/3 open a new QUIC connection — use `dns-cache` on busy resolvers to avoid repeated handshakes. Cancellation ends the exchange budget even if an outbound's `Close` blocks.
- **Target matching and Happy Eyeballs**: Dial services receive both the selected `IP:port` and the configured endpoint hostname (`domain()` rules match that hostname, not the client's DNS question, while still dialing the selected IP). Auxiliary family probes use independent budgets and TCP connections so probe cancellation never closes the client's stream. Address discovery and staggered attempts use dae's Happy Eyeballs scheduler (IPv6 preferred; slow DNS replies do not stall the other family; first successful reply wins, remaining attempts cancel and join), with short deadlines reserving separate time for per-address UDP-to-TCP fallback.
- **HTTP `Age` and edge cases**: HTTPS/H3 upstreams subtract HTTP `Age` from effective DNS TTLs (for negative answers, capping SOA TTL to `SOA MINIMUM` first without altering SOA record data; high-bit TTLs become zero before subtraction). Expired responses remain usable for the current exchange without gaining a fresh cache lifetime. `asis` preserves invalid or uncorrelated wire bytes without driving response policies or family suppression; correlated header-only errors match policy against the original question while returning the wire unchanged.
- **Preflight**: Configuration preflight validates literal rules and upstream references before plugin setup; geodata and interface subscriptions load afterward.

## Prometheus metrics

Scrape `/metrics` on dae's shared `api.listen` endpoint (with user authorization) or over the local Unix API; there is no separate port or switch. Collectors register via `plugin.RuntimeServices.Metrics` with the `dae_plugin_` prefix and `plugin_type` / `plugin_instance` labels:

| Local name | Type | Additional labels |
| --- | --- | --- |
| `dns_router_requests_total` | Counter | `entrypoint`, `result` |
| `dns_router_request_duration_seconds` | Histogram | `entrypoint` |
| `dns_router_upstream_attempts_total` | Counter | `upstream`, `transport`, `purpose`, `result` |
| `dns_router_upstream_attempt_duration_seconds` | Histogram | `upstream`, `transport`, `purpose` |
| `dns_router_policy_decisions_total` | Counter | `stage`, `action`, `purpose` |
| `dns_router_family_suppressions_total` | Counter | `family` (`ipv4`, `ipv6`) |

Label values and counting rules:

- `entrypoint`: `middleware` or `resolver` (duration includes downstream work and joining auxiliary queries).
- `result`: `success` (includes DNS error rcodes and policy rejection), `bypass`, `error`, `timeout`, `canceled`; upstream attempts also distinguish `truncated`.
- `upstream`: configured tag, or `explicit` for dynamically assigned servers.
- `transport`: `udp`, `tcp`, `tls`, `https`, `quic`, or `h3`.
- `purpose`: `query`, `probe`, or `explicit`.
- `action`: request `asis`, `upstream`, `reject`; response `accept`, `reject`, `reroute`.
- Each address/transport fallback (including internal TCP reconnects) counts as its own `transport.Exchange` attempt; bootstrap lookups are excluded from attempts (though bootstrap failures affect invocation results). Family probes do not add client invocations; explicit-server races record one invocation with separate attempts (including canceled losers). The standalone `Exchange` helper has no owning instance and exports no metrics.
- Metrics use in-memory counters independent of log level, reset when an instance is rebuilt, preserve active state on failed candidate preparation, and clear when an instance closes.

## Testing

Run tests from the repository root (the default suite includes composition with `dns-cache` and `surge`):

```sh
go test -race ./plugins/dns-router/...
```

License: AGPL-3.0-only. The policy and transport implementations were extracted from dae; their original copyright notices are retained.
