# Prometheus metrics

`/metrics` is always served on both the Unix socket and any configured `api.listen` with user-level authorization—there is no separate port or switch. Core subsystems and active plugins share this endpoint and the same underlying counters as `dae status` and `dae status --recent`.

- **Authentication**: Use HTTPS Bearer `user_key` (or `admin_key`), enable `allow_lan_anonymous` for verified direct LAN access, or query the local Unix socket (`curl --unix-socket /var/run/dae.sock http://unix/metrics`).
- **Browser and reverse-proxy rules**: Prometheus scrapes use a raw key without an `Origin` header and are unaffected by `web_origins`. Browser requests follow the API's exact origin allowlist, credentialed CORS, and Fetch Metadata checks (`same-origin` by default; `cross-site` requests are rejected). An HTTPS monitoring proxy must verify dae's CA, rewrite `Host`, preserve `Origin`, unconditionally set `X-Dae-Proxy: 1`, and authenticate with a key or cookie—never the proxy's anonymous LAN identity, and never over HTTP or Unix upstreams (see [proxy deployment](api-client.md#same-origin-https-reverse-proxy)).
- **Plugin series lifecycle**: Plugin metrics include `plugin_type` and `plugin_instance` labels; Prometheus's `instance` label remains the scrape target. Unchanged instances preserve counters across reloads, replaced instances restart at zero, and closed instances remove their series. `dae_plugin_instance_start_time_seconds` records activation time. Use `rate` or `increase` to handle counter resets.

```yaml
scrape_configs:
  - job_name: dae
    scheme: https
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/dae-user.key
    tls_config:
      ca_file: /etc/prometheus/dae-ca.pem
    static_configs:
      - targets: ['192.168.1.1:9080']
```

## Core traffic statistics

| Metric | Labels | Scope & lifecycle |
| --- | --- | --- |
| `dae_process_connections_total` | `network` | Process-lifetime userspace connection total; shared with global status. |
| `dae_process_traffic_bytes_total` | `network`, `direction` | Process-lifetime payload bytes (includes observed kernel-direct TCP/UDP payload); shared with global status. |
| `dae_group_connections_total` | `outbound`, `network` | Process-lifetime userspace connections per outbound group, including retired paths. |
| `dae_group_traffic_bytes_total` | `outbound`, `network`, `direction` | Process-lifetime payload bytes per outbound group, including retired paths. |
| `dae_group_selection_switches_total` | `outbound`, `reason` | Cumulative outbound group node selection switches by `reason` (`failover`, `reselect`, `manual`); automatic reasons count once per network (`tcp4`/`tcp6`/`udp4`/`udp6`) whose selected node changes (excluding per-connection `random` groups), while `manual` counts once per selector change; retained across reloads for active groups and shared with status `switches`. |
| `dae_group_available_seconds_total` | `outbound` | Cumulative seconds the outbound group has been available; `rate(dae_group_available_seconds_total[24h])` gives exact time-weighted availability over any Prometheus window without missing brief outages between scrapes. |
| `dae_group_unavailable_total` | `outbound` | Cumulative transitions of an outbound group from available to unavailable (mirrors `dae_node_unavailable_total` for nodes). |
| `dae_node_alive_seconds_total` | `id`, `subtag`, `dialer` | Cumulative seconds the node has been considered alive (`rate(dae_node_alive_seconds_total[24h])` gives exact time-weighted node availability over any window). |
| `dae_group_timestamp_seconds` | `outbound`, `event` | Unix timestamp of group availability and selection events (`available_since`, `failure_started`, `last_switch`, `last_failover`). |
| `dae_geo_traffic_bytes_total` | `country`, `direction` | Cumulative observed payload bytes by two-letter uppercase ISO-3166 alpha-2 country code (bounded cardinality; never exports MAC, IP, domain, or ASN). |
| `dae_inbound_probes_total` | `type` | WAN ingress packets without a matching local socket before NAT (`tcp_syn_no_local_listener`, `udp_no_local_listener`) and inbound flow observation budget drops (`budget_dropped`). Counters reset when the kernel programs are reloaded. |

- Multi-window observability statistics (`POST /api/moon/stats`, see [Runtime Observability](observability.md)) reuse the same `stats.Store` traffic samples without duplicating counters.
- Retiring detailed path counters or replacing nodes never reduces process or group totals.
- Removing a group hides its series; re-adding it resumes its previous totals, including connections that drained while the group was absent.
- Path-level connection, traffic, dial-duration, and error series track nodes in the current configuration. Removed paths retire once their connections end and their last minute of history expires; returning paths start fresh counters (use `rate` or `increase` for trends).
- Device identities (MACs) are never exported as Prometheus labels.
- Listener changes prepare required sockets before publication; a bind failure rejects the configuration and preserves the running service.

## DNS registry

| Metric | Type | Meaning |
| --- | --- | --- |
| `dae_domain_registry_estimated_bytes` | Gauge | Estimated retained history size in userspace (not process RSS or kernel map memory). |
| `dae_domain_registry_memory_limit_bytes` | Gauge | Memory budget for that estimate. |
| `dae_domain_registry_pairs` | Gauge | Currently retained domain–IP pair count. |
| `dae_domain_registry_incomplete_buckets` | Gauge | Active IP buckets with incomplete history. |
| `dae_domain_registry_pair_omissions_total` | Counter | Cumulative pair omission events (counts repeated omissions of the same pair); survives reload, resets on cold start. |

## UDP packet drops

`dae_udp_packet_drops_total{transport,direction,reason}` is a core process-lifetime counter (no `dae_plugin_` prefix) that survives reloads. Every label combination is exported as `0` before its first drop.

- `direction` is `upload` (LAN to internet) or `download`.
- `transport` names the outbound transport that dropped the datagram (`smux`, `tuic`, `hysteria2`, or `juicity`), or is empty (`—` below) for dae's own UDP datapath and local sockets.
- Only the layer that drops a datagram counts it; callers notified of the drop do not double-count.
- Each combination logs at most one warning per minute, except normal operational drops (`route_missing`, `filtered`, `closed_stream`, `carrier_closed`), which are counted silently.

| `reason` | `direction` | `transport` | Meaning |
| --- | --- | --- | --- |
| `socket_overflow` | `upload` | — | Tproxy UDP socket receive queue overflowed (reported with the next queued datagram). |
| `truncated` | `upload` | — | Datagram was truncated. |
| `route_missing` | `upload` | — | Kernel routing record disappeared, or the endpoint was removed while queued. |
| `source_queue_full`, `task_limit`, `source_limit` | `upload` | — | Per-source queue, global task, or backlogged source limit reached. |
| `packet_memory_limit` | both | —, `smux` (`upload`) | Shared 8 MiB packet-memory budget exhausted. |
| `expired` | `upload` | — | Datagram missed its deadline (queueing, setup, sniffing timeout, or blocked write); cancellations from config reload are excluded. |
| `setup_capacity` | `upload` | — | Shared slow-operation permits exhausted while initializing an association or opening a destination socket. |
| `setup_failed` | `upload` | — | Association setup failed (routing, sniffing, MITM, or dial), counting all datagrams buffered for sniffing and any unsent replay datagrams. |
| `slow_write_capacity` | `upload` | — | Shared slow-operation permits exhausted before a blocking UDP write. |
| `endpoint_limit` | `upload` | — | UDP source endpoint limit reached. |
| `packet_resource_limit` | `upload` | — | Process-wide packet-resource limit or per-source socket limit prevented opening a UDP association or socket. |
| `dns_admission` | `upload` | — | Concurrent DNS query limit reached. |
| `mitm_bridge_full` | both | — | MITM HTTP/3 bridge queue full. |
| `filtered` | both | — | Request-routed MITM source sent to another destination, or a rewritten destination socket received from another source. |
| `flow_queue_full` | `upload` | `smux` | A `smux` stream exceeded 64 KiB of queued datagrams and evicted its oldest droppable datagram. |
| `carrier_queue_full` | `upload` | `smux`, `tuic`, `hysteria2` | A `smux` session exceeded 256 KiB and evicted the oldest droppable datagram of its fattest stream, or a QUIC DATAGRAM send queue was full. |
| `codel` | `upload` | `smux` | Dropped from a `smux` stream head by CoDel (queued >5 ms for >100 ms, exceeding its rate- and active-flow-based delay threshold). |
| `socket_full` | `upload` | — | Outbound UDP socket send buffer full (direct, Shadowsocks, SSR, SOCKS5, and juicity drop instead of blocking). |
| `too_large` | `upload` | `tuic`, `hysteria2` | QUIC datagram exceeds max packet size or requires more fragments than the send queue holds (32). |
| `carrier_closed` | `upload` | `tuic`, `hysteria2` | QUIC datagram remained queued when its TUIC or Hysteria2 connection closed. |
| `transport_receive_full` | `download` | `tuic`, `hysteria2` | Hysteria2, TUIC, or QUIC datagram receive queue or fragment reassembly table full. |
| `carrier_queue_full` | `download` | `hysteria2` | Port-hopping receive queue full (holds QUIC packets carrying Hysteria2, which QUIC may retransmit). |
| `unauthenticated` | `download` | `juicity` | Unconnected juicity UDP socket received an unauthenticated datagram. |
| `closed_stream` | `download` | —, `tuic`, `hysteria2` | Reply arrived for a closed or closing association (`smux` data on closed streams is not counted because stream type is unknown). |
| `reply_queue_full` | `download` | — | Pushed reply backlog full. |
| `reply_socket_full` | `download` | — | Client reply socket send buffer full (reply dropped instead of blocking). |
| `reply_send_failed` | `download` | — | Sending a reply to the client failed (e.g., reply socket creation failed); association continues. |

Key UDP admission and queueing semantics:

- **End-to-end deadlines**: Ingress datagrams keep their original deadline across control-plane handoff, sniffing replay, and the MITM bridge. Expired packets are discarded before forwarding or bridge delivery without refreshing deadlines (this does not set deadlines on transport-internal or kernel queues).
- **8 MiB packet-memory budget**: Shared across control-plane generations for ingress, pending sniffing packets, MITM bridge queues, pushed reply backlogs, and `smux` send queues. Ownership transfers move reservations without extra copies; admitted `smux` requests are eviction-protected within the budget. Private parser reassembly, DNS request copies, other transport-internal buffers, idle pools, and kernel buffers are accounted separately.
- **Nonblocking QUIC DATAGRAM admission**: TUIC native UDP and Hysteria2 drop datagrams when the carrier queue is full instead of pinning a shared UDP worker (`TryWriteTo` returns `ErrPacketDropped`; ordinary `WriteTo` reports written like a lossy link). Fragmented datagrams enqueue all-or-nothing: insufficient room counts one `carrier_queue_full` drop, and needing more than 32 fragments counts `too_large`. TUIC QUIC relay mode and reliable-stream transports keep backpressure.
- **32 slow-operation permits**: Association setup, destination socket creation, and blocking UDP writes share 32 permits per control plane to preserve headroom in the 128-worker pool. Nested setup/writes on one worker share a permit; refusal never blocks, spawns extra workers, or closes the association. Nonblocking sends use no permit, and sniffing releases both worker and permit while awaiting the next packet.

Related queue-delay and multiplexing metrics:

| Metric | Type | Labels / meaning |
| --- | --- | --- |
| `dae_udp_queue_delay_seconds` | Histogram | `transport` (`smux`); process-lifetime send-queue wait time, buckets 1 ms to 1 s. |
| `dae_mux_lane_placements_total` | Counter | `lane` (`interactive`, `bulk_datagram`, `stream`), `result` (`own`, `spare`, `fallback`). |

## Plugin metric names

All plugin metrics below omit the **`dae_plugin_`** prefix. Histograms expose `_bucket`, `_sum`, and `_count`; durations use seconds and memory uses bytes. Bounded counter vectors may appear lazily on their first event. Collection reads in-memory state and does not depend on log level.

## DNS cache

| Name | Type | Additional labels / meaning |
| --- | --- | --- |
| `dns_cache_lookups_total` | Counter | `result`: `hit`, `miss`, `bypass` (once per upstream query). |
| `dns_cache_entries` | Gauge | Retained entries, including entries awaiting expiry cleanup. |
| `dns_cache_capacity_entries` | Gauge | Configured entry limit. |
| `dns_cache_memory_bytes` | Gauge | Conservative accounted bytes (not process RSS). |
| `dns_cache_memory_limit_bytes` | Gauge | Configured accounted byte limit. |
| `dns_cache_evictions_total` | Counter | `reason`: `expired`, `capacity`. |

- Hit, miss, and capacity counters share the same authoritative state as plugin status.
- Unsupported query keys count as `bypass`. Eligible queries without a cached entry count as `miss`, even with a fixed zero TTL or an uncacheable response.
- Both lazy and background expiration count as `expired`; entry and memory pressure count as `capacity`. Overwriting the same key is not an eviction.

## DNS router

| Name | Type | Additional labels |
| --- | --- | --- |
| `dns_router_requests_total` | Counter | `entrypoint`, `result` |
| `dns_router_request_duration_seconds` | Histogram | `entrypoint` |
| `dns_router_upstream_attempts_total` | Counter | `upstream`, `transport`, `purpose`, `result` |
| `dns_router_upstream_attempt_duration_seconds` | Histogram | `upstream`, `transport`, `purpose` |
| `dns_router_policy_decisions_total` | Counter | `stage`, `action`, `purpose` |
| `dns_router_family_suppressions_total` | Counter | `family`: `ipv4`, `ipv6` (suppressed family) |

- `entrypoint`: `middleware` or cross-plugin explicit `resolver`. Request duration covers downstream middleware and joined auxiliary work.
- Request `result`: `success`, `bypass`, `error`, `timeout`, `canceled`. `success` means no error returned (including DNS error rcodes and policy rejections). Unsupported operations and prior server assignments count as `bypass`, unless a downstream error takes precedence.
- `upstream` & `transport`: Configured upstream tag (or `explicit` for dynamically assigned servers); transport is `udp`, `tcp`, `tls`, `https`, `quic`, or `h3`.
- `purpose`: `query`, `probe`, `explicit`. Family probes do not increment client request counts. Explicit resolver races count as one request while recording every server's transport attempt (including canceled losers).
- Attempt `result`: `success`, `truncated`, `error`, `timeout`, `canceled`. Address and UDP/TCP fallbacks create separate attempts; one attempt equals one `transport.Exchange` call (including internal TCP reconnects). Upstream hostname bootstrap sits outside attempts (though failures still affect requests). Standalone `Exchange` calls without an owning plugin export no metrics.
- Policy `stage` & `action`: `request` (`asis`, `upstream`, `reject`) or `response` (`accept`, `reject`, `reroute`), labeled with `purpose` (`query` or `probe`).

## Surge

| Name | Type | Additional labels / meaning |
| --- | --- | --- |
| `surge_modules` | Gauge | Loaded module count. |
| `surge_rules` | Gauge | `kind`: `script`, `url_rewrite`, `header_rewrite`, `body_rewrite`, `map_local`, `dns_host`, `destination`, `route`. |
| `surge_scripts_total` | Counter | `phase`, `result`. |
| `surge_script_duration_seconds` | Histogram | `phase`; runtime execution only. |
| `surge_execution_wait_duration_seconds` | Histogram | `kind`; slot acquisition wait, including failed waits. |
| `surge_execution_slots_in_use` | Gauge | Occupied slots, including body processing and DNS script continuations. |
| `surge_execution_slots_limit` | Gauge | Shared execution-slot capacity. |
| `surge_rule_matches_total` | Counter | `kind`: `url_rewrite`, `header_rewrite`, `body_rewrite`, `map_local`, `dns_host`. |
| `surge_processing_skips_total` | Counter | `stage`, `reason`. |
| `surge_runtime_info` | Gauge | `backend`: `quickjs` or `nodejs` (value `1`). |
| `surge_nodejs_workers` | Gauge | `state`: `active`, `idle`. |
| `surge_nodejs_worker_limit` | Gauge | Maximum workers for this instance. |
| `surge_nodejs_worker_starts_total` | Counter | Successfully spawned application workers. |
| `surge_nodejs_worker_start_failures_total` | Counter | Failed application worker spawns. |
| `surge_nodejs_worker_reuses_total` | Counter | Leases acquired from idle workers. |
| `surge_nodejs_worker_retirements_total` | Counter | `reason`: `idle`, `failed` (includes cancellation). |
| `surge_nodejs_cgroup_memory_bytes` | Gauge | Cached pool `memory.current` (includes kernel charges; differs from RSS/PSS). |
| `surge_nodejs_cgroup_memory_peak_bytes` | Gauge | Kernel pool `memory.peak`. |
| `surge_nodejs_cgroup_memory_limit_bytes` | Gauge | Pool `memory.max`, or `0` when the worker pool inherits dae's cgroup. |
| `surge_nodejs_cgroup_oom_kills_total` | Counter | Kernel `memory.events` `oom_kill` count for the pool and workers (includes ancestor/host OOM kills; does not equal worker-limit violations or retirements). |
| `surge_nodejs_cgroup_sample_timestamp_seconds` | Gauge | Last successful cgroup sample timestamp, or `0` when unavailable. |
| `surge_nodejs_idle_timeout_seconds` | Gauge | Idle timeout for reclaiming excess workers. |
| `surge_nodejs_rss_bytes` | Gauge | Sum of sampled worker RSS (shared pages may be counted multiple times). |
| `surge_nodejs_pss_bytes` | Gauge | Sum of sampled worker PSS (shared pages split proportionally). |
| `surge_nodejs_memory_sampled_workers` | Gauge | Active and idle workers included in the RSS/PSS sums. |
| `surge_nodejs_memory_sample_timestamp_seconds` | Gauge | Oldest sample timestamp included in the sums, or `0` if none. |

### Node.js pool and memory notes

- **Worker lifecycle**: Node.js metrics appear only in Node.js builds (QuickJS reports `surge_runtime_info` only). Each active worker serves one invocation, including while awaiting host HTTP or timers. Instances with scripts prewarm one worker during preparation (counted as a start) and scale on demand; instances without scripts spawn no workers. Every 5 seconds, maintenance reclaims excess workers idle for 60 seconds while keeping the most recently returned idle worker warm (active leases are never reclaimed). Preflight probes use disposable pools and are excluded from starts/retirements; instance shutdown is also not a retirement.
- **Memory sampling**: A background task reads Linux `smaps_rollup` every 5 seconds; scrapes and status APIs serve cached values. Compare `surge_nodejs_memory_sampled_workers` against `active + idle` workers and check `surge_nodejs_memory_sample_timestamp_seconds` for freshness. New or unreadable workers are omitted (`0` sampled workers does not imply `0` memory use). RSS and PSS cover more than the V8 old-generation heap bounded by `memory_limit`. When the pool inherits dae's cgroup, its dedicated cgroup metrics are all zero and RSS/PSS sampling continues.
- **Where values appear**: `dae plugins surge status` and `dae plugins status --verbose` render these same pool and memory metrics. `dae status` and `dae status --recent` keep core output concise, while `/api/status`, `dae status --json`, and plugin JSON commands include them under each Surge report's `runtimes` field.

### Script, cron, and rule semantics

- **Phases and results**: Script `phase` is `http-request`, `http-response`, `dns`, `cron`, or `generic`; slot-wait `kind` also includes `body_rewrite`. Script `result` is `unchanged`, `success`, `synthetic`, `abort`, `failed`, or `skipped`. Duration histograms exclude pre-execution skips, slot waits, body buffering, and result application. HTTP script failures that fall back to transparent forwarding still count as `failed`; downstream DNS resolution failures after a valid script result do not.
- **Cron and generic tasks**: Both share the execution slot pool. Failing to acquire a slot within budget counts as `skipped`. Overlapping cron ticks increment `surge_processing_skips_total{stage="cron",reason="overlap"}` without starting a second run. `success` means runtime completion, not business logic success.
- **Rules and skips**: Rule matches count actual HTTP/DNS evaluations (DNS alias hops count separately), whether or not content changes. Skip `stage` values are the script phases plus `body_rewrite` and `map_local`; `reason` uses bounded labels (`body_limit`, `buffer_memory_limit`, `timeout`, `canceled`, `read_failed`, `decode_failed`, `error`, etc.). Body preparation failures count once per rewrite pass; individual failing body rules each count a skip.

## PromQL examples

Cache hit ratio among eligible lookups:

```promql
sum by (instance, plugin_instance) (
  rate(dae_plugin_dns_cache_lookups_total{result="hit"}[5m])
)
/
sum by (instance, plugin_instance) (
  rate(dae_plugin_dns_cache_lookups_total{result=~"hit|miss"}[5m])
)
```

P95 main-query upstream attempt latency:

```promql
histogram_quantile(0.95,
  sum by (instance, plugin_instance, upstream, transport, le) (
    rate(dae_plugin_dns_router_upstream_attempt_duration_seconds_bucket{purpose="query"}[5m])
  )
)
```

HTTP/DNS/cron/generic script failure rate (including HTTP failures followed by transparent forwarding):

```promql
sum by (instance, plugin_instance, phase) (
  rate(dae_plugin_surge_scripts_total{result="failed"}[5m])
)
```

To instrument another plugin, see the [plugin registration API](../../../component/plugin/README.md#prometheus-metrics).
