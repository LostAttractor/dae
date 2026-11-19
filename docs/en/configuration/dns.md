# DNS Relay, Evidence Retention, and Plugins

dae core transparently relays captured **TCP/UDP port 53** traffic and records domain-to-IP mappings from delivered DNS replies in `DomainRegistry`. These mappings power sniff verification, domain routing, and domain-based MITM/DNAT capture. Client response caching and advanced DNS routing belong to optional plugins.

## Transparent relay and system resolution

Port-53 TCP and UDP traffic on bound interfaces enters core DNS relay automatically and follows ordinary destination routing:

- **Transparent forwarding**: Core does not pick DNS upstreams, retry failed queries, switch transports, or modify upstream TTLs, AD, EDNS, or TC flags. Malformed frames pass through transparently without recording evidence.
- **Control overrides**: Explicit `block` still blocks DNS. `must` skips automatic DNS interception. Exact TCP management API addresses and ports stay kernel-direct.
- **Native DNAT**: Runs once before plugins. An original port-53 flow stays DNS even if DNAT changes its destination port:

  ```dae
  routing {
      rules {
          dip(192.0.2.53) && dport(53) -> dnat('198.51.100.53:1053')
      }
      fallback: direct
  }
  ```

  Replies preserve the server address and port the client originally contacted. If a plugin selects a different server, dae runs fresh target routing while preserving the original client, interface, process, and routing profile.
- **TCP relay lifecycle**: Uses a 30-second idle timeout refreshed on both requests and delivered responses (including AXFR/IXFR continuation frames). Client zone transfers use a dedicated upstream connection released when the transfer ends, so closing it does not affect unrelated queries. Closing a retained upstream drains admitted responses before closing the client connection. Auxiliary plugin queries cannot start zone transfers. A uniquely correlated header-only (no-Question) error reply completes its exchange without recording evidence.
- **UDP relay lifecycle**: Plugin admission and local replies respect device route epochs and cancellation, including cache hits under `route_change_behavior: close`.

For dae's own internal lookups, dae uses Go's standard library resolver. When `global.dns_resolver` is omitted, `/etc/resolv.conf` and `/etc/hosts` supply the system configuration — no DNS plugin is required. Go resolver sockets carry a mark to avoid recapture. libc-only NSS modules and macOS split-DNS are not emulated.

### Internal DNS server override

Set `global.dns_resolver` to override the DNS server used for dae's internal lookups:

```dae
global {
    dns_resolver: '1.1.1.1:53'
}
routing {
    dip(1.1.1.1) && dport(53) -> proxy
    fallback: direct
}
```

Replace `proxy` with an existing node or outbound group. The value must be an IPv4 or IPv6 literal with an optional port (default `53`), such as `1.1.1.1`, `2001:4860:4860::8888`, or `[2001:4860:4860::8888]:53`. Go handles UDP queries and TCP retries after truncation; `/etc/hosts` is still consulted first.

| Phase | Behavior |
| --- | --- |
| **Startup preparation** | Contacts the configured server directly for subscriptions, checks, and plugin preparation. |
| **After listener readiness** | Routes each internal DNS transport through current destination, flow, and routing rules using the server's IP/port, actual UDP/TCP transport, and daemon process identity (no client or interface). Supports proxy selection, mark, DNAT, `block`, and configured connectivity fallback. The queried domain is not used as the transport's routing hostname. |
| **Proxy bootstrap** | Physical proxy-chain connections and QUIC server names use a separate direct resolver pointed at the same configured server to break the DNS/proxy circular dependency. The server must be directly reachable for bootstrap. |
| **Reload** | Candidate preparation keeps using the current resolver policy; rejected reloads leave it unchanged. On commit, dae switches to the new server in direct bootstrap mode and enables the new routing callback once listeners are ready. In-flight dials keep their original policy snapshot. |

Scope and boundaries:

- Applies from the very first internal lookup — it is a server override, not a fallback.
- Routed failures do not fall back to system DNS or bypass `block`. Omitting the setting restores standard-library system resolution.
- Does not change client DNS servers, run through the client DNS plugin chain, or publish internal answers to `DomainRegistry`. Use DNS plugins for client query policy.

### Internal lookup cache

Both the default application resolver and every proxy bootstrap resolver cache ordinary DNS answers (such as A, AAAA, and TXT) at Go's DNS transport layer — no `dns-cache` plugin is needed. A cache hit opens no upstream DNS socket, while Go still handles `/etc/hosts`, search domains, in-flight query deduplication, address sorting, and TCP dial fallback.

- **Budget**: All internal resolvers share one bounded **4096-entry, 8 MiB** LRU cache in memory (conservative accounting, not process RSS). There is no disk storage and no background maintenance goroutine; expired entries are purged on lookup.
- **TTL and negative caching**: Lifetime is bounded by the shortest RR TTL in the reply, including CNAMEs. NXDOMAIN and NODATA require an SOA record and respect both its TTL and `MINIMUM`. Cache hits age TTLs without renewing them.
- **Not cached**: Zero or high-bit TTLs, truncated replies, errors such as SERVFAIL, signed replies, and unsafe replay cases. Transport errors, timeouts, and cancellations are not cached as negative answers.
- **Isolation**: Entries are keyed separately by resolver instance, DNS server, TCP/UDP transport, query type, and flags. Node resolver instances also isolate mark and interface policies, and application lookups stay separate from direct bootstrap lookups. Changing internal resolver policy or its routing callback creates a fresh namespace so in-flight old queries cannot populate it.
- **EDNS**: Accepts ordinary EDNS negotiation without options and rebuilds a fresh OPT record on each hit. Queries carrying EDNS options (ECS, Cookies, NSID, etc.) bypass the cache. Go still manages TCP retries after UDP truncation, with separate cache entries per transport.

Proxy entry address cache:

- Proxy entry dialers also retain the resolved IP addresses of a node's hostname until the earliest expiry of the DNS answers that produced them (hits do not renew expiry).
- A hit bypasses Go's resolver entirely, skipping its address sorting (which opens one UDP socket per address).
- Addresses are retained only when every DNS exchange in the lookup ended with a cached answer (counting a truncated UDP reply via its TCP retry). `/etc/hosts` answers, failures, timeouts, and uncacheable replies are never retained.
- Entry paths sharing the same DNS server, mark, and interface share these cached addresses. They survive idle wakeups and resource refreshes.
- Every `dae reload` clears these addresses, even when the configuration is unchanged, so `/etc/hosts` or `/etc/resolv.conf` edits for a cached node take effect on DNS TTL expiry or the next reload. Because Go rereads those files at most once every 5 seconds, addresses resolved within 5 seconds after a reload are kept only until that 5-second mark.

The internal resolver cache, the optional `dns-cache` plugin, and Surge DNS script results all share the bounded LRU storage in `pkg/dnscache`, while keeping independent entries and budgets.

## Sliding retention window

DNS TTL expiry does not prove an application has stopped using an IP — applications often ignore TTLs or keep resolved addresses in their own caches. dae therefore tracks mappings with a sliding retention window:

```dae
global {
    dns_retention_window: 168h
    dns_registry_memory_limit: 64MiB
}
```

The default window is 7 days and must be a positive duration. It is a **retention policy assumption**, not a measured client cache lifetime or a hard maximum age: longer DNS TTLs take precedence, and ongoing traffic keeps extending retention.

Each `(domain, IP)` pair stores a single absolute `retain_until` timestamp. Record type is checked on acceptance and not stored separately because the normalized IP determines its address family. `Verify.Registered` checks for evidence in the destination's address family, while `Verify.Paired` requires the exact `(domain, IP)` pair. With retention window `W`:

| Observation | Update |
| --- | --- |
| Valid DNS reply registered just before client delivery | `max(retain_until, registered_at + max(ttl, W))` |
| Observed connection or traffic activity | `max(retain_until, observed_at + W)` |
| GC | Delete due pairs, recompute affected IPs, and update kernel residency |

Key retention rules:

- **TTL calculation**: Uses the final delivered TTL; a CNAME alias uses the shortest TTL along its chain to the address RRset. Per RFC 2181, a TTL with its high bit set is treated as zero for retention math only (forwarded bytes stay unchanged). Updates never shorten an existing deadline.
- **Garbage collection**: Runs on updates and on a 1-minute sweep, so quiet entries may be collected up to one sweep late. Each domain maintains a min-heap lower bound of its address deadlines so GC visits only domains with due entries.
- **Eviction vs. expiry**: Kernel capacity eviction leaves userspace evidence intact; time-based GC removes both verification evidence and kernel entries. `Verify` is read-only and never refreshes retention. Once collected, a pair needs a new valid DNS observation to return.
- **Shared evidence**: `retain_until` is a collection deadline, not a DNS trust lifetime. Activity arriving before actual collection still refreshes an existing pair. Evidence is shared across all clients, so any client's traffic can renew a pair.

### Userspace memory budget

`global.dns_registry_memory_limit` sets a positive userspace byte budget per configuration generation, independent of kernel map slots. Default is `64MiB` (`67108864` bytes). Provide a plain positive integer for bytes or append a case-sensitive IEC unit without a space (for example, `512KiB`, `64MiB`, or `4GiB`).

- **Accounting**: Charges 128 bytes per pair, 384 bytes per distinct IP, and 384 bytes per distinct domain plus its canonical name length (rounded up to a multiple of 16 bytes) and nonzero bitmap (`4 × words` bytes). Any IP with at least one nonzero bitmap reserves four full bitmap vectors (`16 × words` bytes) once. This bounds the accounted live index — not process RSS, reload copies, queues, or cold-start decode buffers.
- **Map shrinking**: GC rebuilds large per-domain and per-IP maps when at most one quarter of their peak entries remain, preventing a handful of live pairs from pinning large tables.
- **Over-budget behavior**: GC runs before admission. Known pairs can still renew; new pairs whose incremental cost exceeds remaining budget are omitted without evicting live pairs or rewriting/rejecting DNS replies. Zero-rule names still support DNS verification and clear a shared IP's AND bits without allocating a domain bitmap.
- **Incomplete-history bucket suppression**: Omitting even a zero-rule pair leaves that IP's history incomplete. dae hashes IPs into **256 fixed buckets** and withdraws the entire affected bucket (including already-resident IPs) from kernel selection. Retained pairs still serve `Verify`. Because the kernel uses ordinary map-miss semantics (**not fail-closed**), negated domain predicates can match suppressed IPs. Failed kernel removals retry like other map changes.
- **Suppression duration and reload**: A suppressed bucket stays withdrawn until all missed DNS deadlines (including long TTLs) plus the activity observation grace expire. Unnamed activity or named activity without a known exact pair in that bucket extends the deadline; activity matching a known exact pair does not. Freeing memory or reloading does not clear missing history. If retained history exceeds the candidate budget under new rules, `dae reload` is rejected and the old generation continues serving.

### DNS evidence

- Only correlated, complete, successful ordinary `IN` `A`/`AAAA` replies contribute. dae validates ID, opcode, and question, follows bounded acyclic reachable CNAME chains, and rejects cycles, unrelated answers, error/TC responses, and malformed frames.
- **Pre-delivery registration**: Upstream, local, and cached replies are all registered **before delivery**, ensuring the kernel holds domain evidence before the client can connect to the returned IP. Failed delivery keeps the valid evidence (collected normally on expiry). Plugin DNS observers run after successful delivery.
- **Cached replies**: Replaying a cached answer still refreshes retention because the client just received a fresh answer it may retain anew. Cache TTL aging and original `ReceivedAt` are unaffected.
- **RRSIG**: RRSIG time checks still apply on acceptance, though dae does not authenticate DNSSEC. Once accepted, historical retention is independent of signature expiry.

### Traffic refresh

Matching rules for observed traffic:

| Traffic observation | Registry effect |
| --- | --- |
| Sniffed domain matches an existing `(domain, original IP)` pair | Refreshes only that exact pair. |
| Sniffed domain has no matching pair | Creates no evidence and refreshes no other names. |
| No sniffed domain (IP-only) | Refreshes all existing pairs for that IP. |

Always uses the client's original destination IP and sniffed domain — never a plugin-rewritten target or dae's own background lookups.

Refresh coverage and batching:

- **Sources**: Covers TCP/UDP ingress, ongoing userspace I/O, MITM, and captured TCP using standard-library splice (via kernel byte-counter growth polled roughly every 5 seconds; GC adds one extra polling interval of grace so activity just before a deadline still renews). Idle connections do not refresh. Observed client attempts count even if upstream dialing fails.
- **Synchronous vs. queued**: Connection entry, the first activity for a new UDP destination (the initial route decision still precedes any capacity promotion), and DNS registration are synchronous. Continued I/O enqueues at most once per second per connection (per destination for UDP), coalesced by `(original IP, canonical domain or "")` keeping the latest `observed_at`.
- **Batch application**: The Registry worker applies queued batches every second (and after splice polling). GC, DNS registration, renewal-window end, and reload copying flush already-queued activity first. Swapping two reusable buffers under a brief queue lock creates a clean observation boundary so earlier unknown-pair activity is consumed before later DNS registration; pair updates and kernel writes run without holding the queue lock. Processing time never replaces observation time, and empty batches never renew idle connections. Status and `Verify` read applied state without draining the queue.
- **Reload handoff**: Surviving connections share an activity handle redirected on publish. Reload waits for the old worker and any in-progress journal write, flushes pending activity, and copies evidence into an independent kernel projection. Only the copy locks the old Registry: while the new projection writes, the old configuration keeps verifying sniffed domains while activity queues for the new configuration (or returns to the old one if reload is rejected). Post-handoff activity uses the new window and applies before GC. DNS replies delivered while the old generation drains feed both generations using each generation's rules. Existing deadlines are preserved; normal shutdown rejects further activity.

## Kernel AND/OR projection

Userspace stores one evidence object per `(domain, IP)` pair shared by both domain and IP indexes, with one `retain_until`. Each domain owns one bitmap; each IP node stores its associated domains and aggregate. Named traffic looks up the exact pair; unnamed traffic visits only that IP's domains.

Kernel capacity is measured in **IP slots**, publishing two bitmaps atomically per IP:

```text
bump     = OR(all retained pairs' bitmaps for this IP)
routing  = AND(all retained pairs' bitmaps for this IP)
priority = max(retain_until of pairs with nonzero bitmaps)
```

Bits correspond to domain predicates across routing, MITM, DNAT, `bump`, and `must`. An AND hit is definite across all registered names; an OR-only hit means the IP is shared and ambiguous, so the full rule decides whether to capture for userspace sniffing.

> **Why zero-bit pairs must stay in AND**: If a matched domain (bit = 1) and an unrelated domain (bit = 0) share a CDN IP, the true aggregate is `OR = 1, AND = 0`. Dropping the unrelated pair would turn an ambiguous shared IP into a false definite match.

Selection and update behavior:

- **Slot selection**: IPs whose full OR bitmap is zero need no kernel slot. Remaining complete IPs rank by descending `priority` (tie-broken by IP) up to actual map capacity. Zero-bit pairs participate in AND but do not raise `priority`. Updates, activity, GC, and reload re-evaluate omitted candidates to fill free slots. Evicted entries are deleted before inserting replacements into the non-LRU map.
- **Incremental updates**: Pair additions and removals recompute only affected IPs, reusing bitmap buffers. All names, aliases, and addresses from one DNS reply register as a batch, publishing each affected IP once. Deadline extensions update only `retain_until` and `priority`; raising a resident IP's priority skips bitmap rewrites.
- **Capacity scaling**: When all new candidates fit, only changed IPs are processed. Competition triggers reselection, sorting only when candidates outnumber slots. Between membership changes, renewing an omitted IP below the last selection cutoff does not trigger reselection (equal priorities still compete by IP). Applying observations advances the monotonic watermark and checks due GC.

See [DNS architecture](../design/project-structure.md#dns) for component responsibilities and lifecycle.

### Kernel-direct activity and CDN tradeoff

Refreshing every pair on IP-only traffic is intentionally conservative: an active CDN IP can retain obsolete names and capture ambiguity indefinitely. Named traffic still renews only its exact pair, but IP-only traffic cannot tell co-hosted domains apart. Renewing only the newest name or expiring zero-rule witnesses early could turn an ambiguous IP into a false definite match, while a hard age cap would drop active mappings for clients that do not re-query DNS.

Eligible uncaptured kernel-direct traffic refreshes known pairs as unnamed activity:

- **Scope**: Covers LAN ingress and WAN egress outbound packets (including port-53 TCP/UDP when `must` skips DNS interception and routing picks `direct`), sampling the original destination IP at most once per IP every 5 seconds. Does not redirect packets, inspect payloads, track replies, or alter marks or connection lifetimes.
- **Slot safety**: Observation slots activate only after bitmap publication; membership changes rotate the slot token even if the bitmap is unchanged. Userspace accepts only resident IPs with a matching token and no pending change, and never creates new pairs from samples. Established TCP packets on a post-`skip_noalive` direct fast path without explicit-direct provenance or a fallback token do not renew via this path.
- **Delivery**: Notifications travel over a bounded kernel ring buffer. On overflow, the reader recovers latest slot timestamps in bounded batches without deleting slots. Samples are best-effort and not persisted (gaps can occur on shutdown, reload, delay, or failure); applied renewals follow normal persistence.
- **Boundaries**: Kernel domain routing and domain-based MITM/DNAT capture require resident kernel evidence. Missing, collected, or capacity-omitted IPs follow ordinary routing — retained userspace evidence alone never expands capture. Ordinary direct traffic without evidence stays in the kernel. Encrypted DNS unhandled by a DNS plugin cannot supply passive core observations.

## Persistence and diagnostics

Evidence is stored under `$DAE_LOCATION_CACHE` (default `/var/lib/dae`) with mode `0600`:

| File | Purpose |
| --- | --- |
| `domain-registry.base` | Baseline snapshot listing every pair and exact nanosecond deadline, grouped by domain, followed by a CRC32C checksum. A pair's position in the baseline is its ordinal. |
| `domain-registry.journal` | Append-only changes since the baseline. Each frame includes a length and CRC32C bound to the baseline epoch and file offset. Pre-extended in zero-filled 64 KiB chunks so appends overwrite allocated blocks without growing the file. |
| `domain-registry.capacity` | Created when capacity omissions occur. Stores the 256 bucket deadlines with a checksum independently of the baseline epoch. |

Write and durability model (since deadlines only advance and deletions happen only by expiry):

- **New pairs**: Registered in memory and the kernel before delivery, then appended immediately after delivery (even if delivery fails) with no per-record `fdatasync`, so DNS replies never block. If another writer or compaction holds the lock, new pairs queue for that writer or the background worker. A process crash can lose queued pairs not yet written, and power loss can lose unsynced writes until the next renewal window syncs them.
- **Renewals**: Batched in 10-minute intervals (not delayed by reload). At interval end, one frame lists each renewed pair once and calls `fdatasync` (also committing earlier new-pair frames). Recovery restores listed pairs to `window_start + 10m + W` (at most 10 minutes later than in memory); pairs with deadlines outside that range (e.g., DNS TTL > `W` or late-applied activity) record their exact deadline.
- **Deletions**: Never written; recovery collects expired pairs by deadline.
- **Capacity guard**: Synced in batches before delivery with 10 extra minutes of headroom per extended deadline to avoid per-packet syncs (recovery may therefore suppress a bucket up to 10 minutes longer). A damaged guard suppresses all projections; an unreadable guard is never overwritten. Write failures warn and retry without rejecting DNS (a crash before a successful write can lose that isolation).
- **Crashes vs. clean shutdown**: A crash loses at most the current 10-minute window's renewals, reverting those pairs to their last persisted deadline (up to 10 minutes earlier if renewed in the prior window, up to one retention window otherwise, or up to the DNS TTL if it exceeded `W`). Clean shutdown appends and `fdatasync`s a final renewal frame.

Compaction and recovery:

- **Compaction**: Runs when the journal reaches the baseline size (at least one 64 KiB chunk). Writes memory state to `domain-registry.base.tmp`, fsyncs, renames, and fsyncs the directory, then publishes an empty journal under a new epoch the same way. Interruption at any step leaves a valid pair (or a complete `.tmp` baseline that startup adopts if the published baseline is missing/invalid).
- **Ordinal clustering**: Renewal frames append sequentially at the journal tail using sorted delta-encoded ordinals (replay-time memory indexes, not disk offsets). New pairs get ordinals in creation order. Compaction puts domain groups with renewal marks in the current or just-closed window first (and renewed pairs first within each group) to shorten ordinal deltas without extra frequency counters, extra compactions, or in-place writes. Ordering within each group is unspecified, and cold restore starts without renewal marks. The 64 KiB chunk is a growth unit, not a per-renewal write size. See the [testing guide](../../zh/development/testing-and-performance.md) for encoding-layout measurements.
- **Cold restore**: Validates the full baseline (no entry or size cap; checks format, addresses/names, duplicates, trailing data, and checksums) and replays matching-epoch journal frames up to the first invalid frame (later writes resume there). Loads before interface attachment, collects expired pairs, enforces the byte budget with current-rule bitmaps before building the reverse index (pruning prefers complete previously unsuppressed buckets, then remaining buckets in stable order and pairs in disk-ordinal order), and suppresses buckets with omitted pairs before projection. Compaction will not replace a larger baseline until that isolation is durable. Startup writes evidence only after activation (at most adopting a `.tmp` baseline beforehand); missing or mismatched journals trigger a baseline rewrite on the first post-activation write. Unreadable files (I/O or permission error) log a warning, restore nothing, and stay untouched until the next start.
- **Reload & write failures**: Reload hands over in-memory evidence and both files to the new configuration. Write failures log a warning and fall back to rewriting the baseline at each window end and on clean close, without blocking safe retirement or reload adoption.
- **Process replacement**: Pre-exec prefetch does not call `Restore` or touch these shared files. After the old runtime closes cleanly (writing final renewals) and execs the new binary, the new runtime restores once during kernel preparation before host capture attaches, and requires full kernel projection to succeed before starting plugin workers, enabling persistence, or releasing blocking guards. See [process replacement persistence recovery](../../zh/design/process-replacement.md#持久化恢复) for full details.

### Inspect persisted records

`dae registry dump [directory]` exports the published baseline and its valid journal prefix read-only. The directory defaults to `$DAE_LOCATION_CACHE` or `/var/lib/dae`. It requires file read permission, but no running daemon, API socket, or configuration file. Output is indented JSON sorted by domain and IP:

```sh
dae registry dump
dae registry dump /path/to/registry | jq '.records[] | select(.domain == "example.org.")'
dae registry dump | jq -r '.records[] | [.domain, .ip, .retain_until] | @tsv'
```

- Each `records` entry is a `(domain, IP)` pair with its replayed UTC `retain_until` (not a DNS RR TTL or live kernel state). Expired records are included; unjournaled in-memory renewals are not visible.
- `epoch` is a hex string to avoid JSON precision loss. `baseline_bytes` and `journal_bytes` report file sizes read (including reserved zero tail); `journal_valid_bytes` reports the replayed journal prefix including its header. Valid checksums do not prove `fdatasync` completed (reads can see unsynced page cache).
- Missing journals, header/epoch mismatches, and truncated or corrupt tails appear in `warnings` (normal zero padding is not an error). Unreadable journals or missing/invalid baselines fail the command.
- Strictly read-only: never truncates journals, adopts `.tmp` baselines, deletes files, renews evidence, or triggers compaction. If the baseline is replaced mid-read, it asks the caller to retry.

### Runtime statistics

`dae status` and `/api/status` report live capacity and counts without scanning records, running GC, or refreshing deadlines:

| Table | Fields |
| --- | --- |
| `domain-registry` | `used` / `limit` (estimated bytes vs. configured budget); `breakdown.pairs` (retained pairs); `breakdown.domains` (distinct names); `breakdown.ips` (distinct IPs across all names, equal to `breakdown.ipv4 + breakdown.ipv6`); `breakdown.gc` (time-collected pairs, carried across reload, reset on cold start); `breakdown.incomplete_buckets` (currently suppressed buckets); `breakdown.omitted_pairs` (new-pair omission events, carried across reload, reset on cold start). |
| `domain-kernel` | `used` (resident IPs); `limit` (map capacity); `candidates` (eligible IPs with nonzero bitmaps outside incomplete buckets). Capacity-omitted IPs equal `max(0, candidates - limit)` regardless of pending writes. Differs from registry IP totals because zero-bitmap IPs need no kernel slot. |

Display and alerting:

- CLI and Web status show `domain-registry` in IEC units (e.g., `1 MiB / 64 MiB`) and `domain-kernel` in IP slots.
- Both tables follow the [capacity table alert policy](api-client.md#capacity-tables): usage above 80%, pending kernel updates, or unavailable usage raises a warning. Active `incomplete_buckets` or `candidates > limit` indicates reduced domain-routing coverage (past `omitted_pairs` alone does not). A non-empty `error` means counts are unknown, not zero.
- Use `dae status --verbose` to view healthy tables too; standard and `--recent` views show affected tables automatically.
- Startup logs state the retention window and observation coverage; capacity exclusions emit rate-limited summaries. Unobserved direct flows cannot receive per-flow omission logs.

## Build-time capacities

Override BPF map sizes at build time when needed:

```sh
make MAX_DOMAIN_ROUTING_NUM=131072 MAX_UDP_ROUTING_CACHE_NUM=131072
```

- Supported parameters: `MAX_MATCH_SET_LEN`, `MAX_DOMAIN_ROUTING_NUM`, `MAX_DST_MAPPING_NUM`, and `MAX_UDP_ROUTING_CACHE_NUM`. See [BPF map capacities](../user-guide/build-by-yourself.md#bpf-map-capacities) for purposes and defaults.
- Userspace reads the actual map capacity at runtime. UDP initiation direction uses system conntrack (no private direction-table knob), while `MAX_UDP_ROUTING_CACHE_NUM` controls the UDP routing cache and binding maps.
- Interface limits, LPM limits, process metadata, and API observation tables remain internal constants.
- Changing capacities requires rebuilding and restarting dae — `dae reload` does not resize maps. `MAX_MATCH_SET_LEN` changes bitmap width and therefore per-IP userspace memory cost.

## Optional plugins

First-party DNS plugins live in `plugins/` and share the core Go module. Copy `plugins.cfg.example` to `plugins.cfg` if needed, uncomment these entries, and run `make`:

```text
dns-cache:github.com/daeuniverse/dae/plugins/dns-cache
dns-router:github.com/daeuniverse/dae/plugins/dns-router
```

Request order is **Surge Host → `dns-router` → core relay**. `dns-cache` always wraps actual upstream exchanges regardless of declaration order. Omit unused instances:

```dae
plugins {
    dns-cache {
        size: 32768
        memory_limit: 67108864
        fixed_domain_ttl { ddns.example.org: 0 }
    }
    surge { module { hosts: 'file:modules/hosts.sgmodule' } }
    dns-router {
        upstream { local: 'udp://192.0.2.53:53' remote: 'https://dns.example/dns-query' }
        routing {
            request { qname(suffix: lan) -> local fallback: remote }
            response { fallback: accept }
        }
    }
}
```

### `dns-router`

- Handles request/response policy, `ipversion_prefer`, UDP/TCP, DoT/DoH/DoQ/HTTP3, and transport fallback.
- `asis` delegates to the next handler; Surge explicit server assignments take precedence over later general routing.
- Uses a separate connection per upstream exchange to preserve per-request routing. On a cache miss, DoH performs a fresh TLS handshake and DoQ/HTTP3 performs a fresh QUIC handshake — enable `dns-cache` on busy resolvers to avoid repeated handshakes.
- Reserves query budget for fallback transports and IP addresses so an unreachable IPv4 upstream cannot exhaust IPv6 fallback time.
- Caches the latest complete per-family resolution for domain-based upstreams: on a cache hit, it reuses the preferred address directly to determine egress and check `dns-cache` without re-resolving; on a miss, it refreshes addresses through the internal resolver (TTL-cached) before racing.
- Upstream tags must be unique and cannot be `asis`, `accept`, `reject`, `<OR>`, or `<AND>`.

### `dns-cache`

- Independent bounded LRU caching raw upstream answers after request policy, upstream selection, routing, and node selection (and before response policy and client delivery). Response policy runs on every request, including hits; rejected responses never publish domain evidence.
- Supports TTL aging, SOA negative caching, and `fixed_domain_ttl`. HTTPS/HTTP3 answers compute effective TTL first and then deduct HTTP `Age` (already-expired negative answers are not cached). Truncated replies are not cached; replies replayed to UDP clients are truncated to the client's EDNS size. Signed/transaction-specific replies and queries or responses carrying EDNS options bypass caching and fixed TTL rewriting until option-specific semantics are implemented.
- **Cache key**: `(egress, resolver identity, query)` — excludes client IP, source port, and configuration generation:
  - *Egress* is the selected node's physical path, or `direct` with its effective mark. Outbound groups only pick an egress and are not part of the key: groups selecting the same node share answers, and failover or reload that picks a different node stops using the old node's answers. For a `random` group, egress is the set of member paths (shared across the group; membership changes stop reusing old answers). If no node is selectable, egress is unknown and cache is skipped.
  - *Resolver identity* excludes resolved IP addresses: plain DNS uses `dns://host:port` (shared across UDP and TCP), while DoT/DoH/DoQ/HTTP3 keep the full URL (including HTTP path and query parameters). Different client-selected servers stay separate unless policy redirects them to the same upstream and egress.
- **Reload and counting**: Unchanged `dns-cache` instances keep their entries and metrics across reload; entries and counters clear only when an instance is rebuilt. Plugin-chain identity isolates only plugin-derived results (such as Surge DNS script address caches), not raw upstream answers. Each upstream query counts once per cache regardless of raced addresses or transport fallbacks; `ipversion_prefer` probes of the other family, response-rule re-dispatches, and each server in a Surge multi-server race count as separate upstream queries.
- **Static diagnostics**: Evaluates caches read-only after upstream selection, routing, and sampled node selection (including no-connectivity fallback) without dialing or changing counters/LRU order. Missing query/routing data, candidates with differing egresses, scripts, or unknown response content remain uncertain.

Use `dae plugins status` or the API's `plugins` status field to inspect active instances. See [plugin configuration](mitm-plugins.md) and [Surge module](surge-module.md) for more details.

## TODO

- Introduce provenance-aware sniff-only pairs; **sniff-only evidence must not satisfy `Verify`**.
- Optimize aggregation, ranking, locking, and persistence based on measurements while keeping complete shared-IP AND/OR invariants.
- Improve obsolete CDN retention under unnamed activity while accounting for the cost of missing mappings.
