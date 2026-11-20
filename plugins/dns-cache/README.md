# dae DNS Cache Plugin

An independent bounded, memory-only DNS response cache built on dae's `component/plugin` API. It caches raw upstream answers after server selection and routing admission, and before response policies — so request policies and response rewrites still run on every request, including cache hits. Local plugin answers never enter this cache.

Query identity, negative TTLs, TTL aging, ordinary OPT reconstruction, and bounded LRU storage come from the shared `pkg/dnscache` package (also used by dae's internal resolver and Surge DNS script caches). This plugin owns EDNS option eligibility, upstream/policy namespaces, response metadata, `fixed_domain_ttl`, and diagnostics. The three caches keep separate instances and budgets; internal lookups never enter the client plugin chain.

## Build and configuration

This plugin shares dae's root Go module and release version. From the repository root, copy `plugins.cfg.example` to `plugins.cfg` if needed, uncomment `dns-cache:github.com/daeuniverse/dae/plugins/dns-cache`, and build:

```sh
make
```

Configure instances and middleware order at runtime (declaration order does not affect upstream caching):

```text
plugins {
  dns-cache {
    size: 32768
    memory_limit: 67108864
    fixed_domain_ttl { ddns.example.org: 0 }
  }
  # surge { ... }
  # dns-router { ... }
}
```

## Caching rules and key semantics

- **Capacity and eviction**: `size` caps entry count; `memory_limit` is a conservative accounted byte budget, not an RSS ceiling. LRU eviction and periodic expiration bound retained state.
- **Cache keys**: Keyed by `(egress, resolver identity, query flags)` — excluding client IPs, source ports, and plugin chain order:
  - *Egress*: The selected node's physical path, a `random` group's member paths, or `direct` with its effective mark. Answers with an unknown egress are not cached.
  - *Resolver identity*: Excludes resolved IPs. Plain DNS uses `dns://host:port` for both UDP and TCP; encrypted transports keep their full URL (including HTTP path and query).
- **Replay and TTL aging**: Hits preserve original receipt time (`ReceivedAt`, supplied by the cache if omitted by transport), mark the answer as a replay, restore the caller's ID/question, and age RR TTLs. High-bit TTLs are treated as zero and not cached (RFC 2181). Negative responses require an SOA and age the SOA TTL from the negative caching lifetime (RFC 2308) so clients cannot restart a full `SOA MINIMUM` on each hit.
- **Exclusions and `fixed_domain_ttl`**: Truncated, zero-TTL, signed, and transaction-specific answers are never replayed. `fixed_domain_ttl: 0` disables caching for that name; fixed TTL never modifies signed answers and requires strict wire parsing and request correlation (malformed or uncorrelated packets pass through unchanged).
- **EDNS handling**: Stores ordinary answers without OPT records and reconstructs OPT from the current query on every hit. Queries or replies with EDNS options (ECS, NSID, Padding, Cookies, etc.) pass through without caching or fixed-TTL rewriting until option-specific semantics are implemented.
- **`DomainRegistry` interaction**: Delivering a cached reply still lets dae independently refresh `DomainRegistry` retention using the delivered TTL and `global.dns_retention_window`, without renewing the cached entry's own TTL or receipt time. A validated upstream answer can be cached even if response policy rejects it or client delivery fails; only answers sent to clients contribute to `DomainRegistry` (registered before delivery, kept if delivery fails).
- **Reloads and egress switches**: Unchanged instances keep their entries and counters across reloads. Entries only apply while their resolver and egress serve the query — failover, latency switches, or `random`-group membership changes naturally stop serving stale-egress answers (while old entries expire normally and remain reusable if the original node serves again).
- **Status and static diagnostics**: `dae plugins dns-cache status` reports entry count, byte usage, hits, and misses. Static diagnostics evaluate middleware and routing before peeking read-only at the cache (without altering counters or LRU order; raw hits never bypass response policies). A hit is reported when all transport candidates share one cache key (candidates with no available node use their no-connectivity fallback; blocking fallbacks drop the candidate). Missing data, differing egresses, or runtime-dependent policies remain uncertain.

## Prometheus metrics

Scrape `/metrics` on dae's shared `api.listen` endpoint (with user authorization) or over the local Unix API; there is no separate port or switch. Metrics register via `plugin.RuntimeServices.Metrics` with the `dae_plugin_` prefix and `plugin_type` / `plugin_instance` labels:

| Local name | Type | Meaning |
| --- | --- | --- |
| `dns_cache_lookups_total{result}` | Counter | `hit`, `miss`, `bypass`, counted once per upstream query |
| `dns_cache_entries` | Gauge | Retained entries (including entries awaiting expiration cleanup) |
| `dns_cache_capacity_entries` | Gauge | Entry limit |
| `dns_cache_memory_bytes` | Gauge | Accounted bytes (not RSS) |
| `dns_cache_memory_limit_bytes` | Gauge | Accounted byte limit |
| `dns_cache_evictions_total{reason}` | Counter | `expired`, `capacity` |

- Lookup and capacity metrics read the same state as `status`.
- Unsupported query keys count as `bypass`; eligible keys without an entry count as `miss` even when the reply cannot be cached.
- `expired` covers both lazy and worker cleanup; `capacity` covers entry and byte pressure; replacing an existing key is not an eviction.
- Counters reset when an instance is rebuilt; failed candidate preparation preserves active metrics, and closing an instance removes its series.

## Testing

Run tests from the repository root:

```sh
go test ./plugins/dns-cache/...
```

License: AGPL-3.0-only.
