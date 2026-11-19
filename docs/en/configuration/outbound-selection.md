# Automatic outbound selection

All automatic policies (`min`, `min_avg10`, `min_moving_avg`, `random`, and `failover`) first filter out unavailable paths, then rank remaining candidates in strict order:

1. **Non-degraded** paths before **degraded** paths
2. **Higher `priority`** before lower `priority`
3. **Policy-specific tie-breaker** (latency score or random)

If every usable path is degraded, degraded paths remain eligible as fallback.

## Measurements and degradation

Each latency policy computes its score from successful representative probe samples (failures never enter latency statistics, and latency stays unknown until the first success):

| Policy | Metric used | Notes |
| --- | --- | --- |
| `min` | Last successful probe | Most reactive to sudden changes. |
| `min_avg10` | Mean of last 10 successes | Smooths single-probe spikes. |
| `min_moving_avg` | EMA of successes | Configurable via `min_moving_avg(alpha: 0.18)`. |

- **Offsets and tolerance**: Within the same degradation and priority tier, latency policies compare `measured_stat + add_latency` and apply `check_tolerance`. Conditional `priority` evaluates the raw measured latency before `add_latency`. Negative `add_latency` never overrides degradation or priority.
- **Shared samples, per-group math**: All confirmed modes (`tcp4`, `tcp6`, `udp4`, `udp6`) of a path share the representative probe's samples, while each group applies its own statistics settings.

### Failure detection and black-hole handling

- **Upstream errors**: Trigger failure confirmation, coalescing concurrent reports into a single probe of the path.
- **Silent TCP black holes**: If a proxied TCP connection gets zero bytes from upstream within the probe timeout (`8s`) after the caller's first payload, dae suspects the path and triggers confirmation (callers normally give up before the relay errors). Because legitimately silent targets (long polls, one-way streams) look the same, this records no relay or connection failure; if confirmation succeeds, the path ignores silent connections for one `check_interval` (reset early if the path fails).
- **Carrier timeout**: Plain TCP node carriers (including MPTCP probes that fell back to plain TCP) close after `30s` of unacknowledged data — longer than a failed health check — so pools replace black-holed connections. Negotiated MPTCP carriers rely on keepalive.

### Degradation and recovery

- **Entering degradation**: A confirmed failure degrades the path across all supported modes (shared session or auth failures also affect the whole path). When the representative probe fails, that mode is marked failing while capabilities stay intact, and selectors immediately switch to an alive replacement without waiting for recovery.
- **Recovery observation**: The first successful recovery test allows the path to serve as a degraded fallback and starts the `failure_recovery` window (default `30s`), probing every `min(check_interval, 5s)`. Only a successful probe at the window boundary lifts degradation — elapsed time alone never does. A failure or paused observation restarts an incomplete window. Shared paths reuse probes while each group enforces its own window length.
- **Representative failover on recovery**: Recovery attempts probe every supported mode; the first to answer in `tcp6 → tcp4 → udp6 → udp4` order becomes the new representative, while modes that still fail receive no traffic until a probe succeeds. Switching representative does not skip `failure_recovery`.
- **Non-path errors**: Target errors, request cancellations, queue timeouts, and sleep never penalize a path directly and never count as recovery verification.
- **Monitoring interval**: `check_interval` (default `3m`) governs continuous checks on healthy nodes; recovery temporarily tightens checks to ~`5s` under defaults.

### Shared retry backoff rule

Retries for lasting conditions share one backoff formula: wait **1/4 of how long the condition has lasted**, clamped between `1s` and a cap, with jitter. An outage end is noticed within ~25% of its duration, while a long condition takes ~40 attempts to reach a `1h` cap after 4 hours, then probes once per hour.

| Condition | Cap | Notes |
| --- | --- | --- |
| Failed path recovery | `check_interval_max` | Counted from confirmed failure; session churn or reconnects never shorten the wait. Automatic groups keep failed paths monitored and skip them in elections/upgrades; selector groups monitor only selected/tracked members. |
| Unknown-mode discovery on a reachable path | `check_interval_max` | Counted from round start once a mode is confirmed; reset by manual check, environment change, or reload. |
| Missing pool capacity replenishment | `check_interval_max` | Counted from the first failed replenishment. |
| Unserved network elections | `upgrade_interval_max` | Used when no candidate is alive for a group. |

## Alive paths and switching

A path is **alive** when its latest representative probe succeeded in the current Session and no failure is awaiting confirmation. Dormant, reconnecting, and confirming paths are not alive. A confirming current path continues serving traffic until its failure is confirmed.

- **Immediate switch**: Once the current path's failure is confirmed, the group switches to the best alive path right away without probing it first. An alive path that outranks the current path also takes over directly.
- **Post-switch verification**: A path taking over from a failed one — or an unmonitored path selected on latency — gets one representative probe newer than the observation the switch relied on. An in-flight representative probe satisfies it, an idle path probes immediately (even while periodic checks are paused), and duplicate requests coalesce. If verification fails, it counts as a normal health failure and the group moves to the next alive path. Initial selection, switching to a just-probed path, and latency switches between continuously monitored paths skip extra verification.
- **Elections**: Run only when no path is alive (startup, group-wide outage, or sleeping failover standbys). The first candidate to become alive takes over immediately while the election continues; another candidate replaces it only if strictly better without `check_tolerance`. The election ends early once no remaining tier can beat the current winner.

## `policy: failover`

`failover` avoids periodic latency polling on a healthy path and its same-tier peers, switching reactively when failures or real observations occur.

```text
group {
    proxy {
        filter: subtag(primary) [priority: 10]
        filter: subtag(backup) [priority: 1]
        policy: failover
        failure_recovery: 30s
        probe_timeout: 3s
        selection_timeout: 15s
        upgrade_interval: 3m
        upgrade_interval_max: 1h
    }
}
```

The values above are the defaults. All five options require an explicit automatic policy and positive durations:

| Option | Default | Role |
| --- | --- | --- |
| `failure_recovery` | `30s` | Verified recovery window before lifting degradation. |
| `probe_timeout` | `3s` | Budget for a single candidate test (queueing, connect, verification) during an election or upgrade check. |
| `selection_timeout` | `15s` | Budget for one election round (and max request wait). |
| `upgrade_interval` | `3m` | Initial interval for checking higher-ranked or potentially better candidates. |
| `upgrade_interval_max` | `1h` | Upper bound for exponential upgrade-check backoff and unserved elections. |

How `failover` operates:

- **Event-driven re-selection**: Real results from manual checks, failure confirmations, shared-group monitoring, or recovery verification still re-evaluate paths by degradation, priority, and `latency + add_latency` (with `check_tolerance`). Recovering same-tier peers finish their observation window and then stop continuous checks. Silent failures are caught on subsequent traffic.
- **Dormant peer checks**: When a real test updates the current path's score, dormant same-tier peers with better historical scores and no confirmed outage get a bounded check without enabling periodic standby checks.
- **Failover and elections**: Unmonitored standbys stop being alive once their physical session is released. On confirmed failure, any still-alive path (for example, monitored by another group or under recovery) takes over immediately and is verified once; only if none is alive does an election run and make requests wait.
- **Tiered election rules**: Elections test tiers in order and concurrently within a tier; the first success takes over immediately. Candidates with offsets or conditional priorities that could still win are awaited within the deadline (conditional priority uses its max possible value for discovery and its measured value for selection). Alive candidates are not re-probed.
- **Shared budgets and capability checks**: Concurrent checks for confirmed modes of one path coalesce into one representative probe; if an earlier caller's shorter budget expires a shared check, a longer-budget caller may retry within its remaining time without resetting its deadline. After a successful test, the transport stays awake until the group commits or discards the result. Every replacement must have confirmed support for the destination network — unknown modes require real discovery, and session connect never substitutes for a connectivity probe.
- **Upgrade checks and fallback fairness**: Potential improvements are checked at `upgrade_interval` with exponential backoff and jitter up to `upgrade_interval_max`. When a takeover lowers the serving tier (lower-priority or degraded path), unmonitored higher-tier candidates receive an immediate upgrade check; monitored or recovering higher-tier paths return automatically once recovered. During a group-wide outage, elections follow the shared retry rule for non-recovering candidates; if every candidate is recovering, requests degrade immediately instead of waiting for an empty election. Tiered discovery remembers attempted candidates across bounded rounds so slow failing upper tiers cannot starve lower fallbacks, and waiting requests share their original total budget across rounds.

## Continuous policies and verification

Continuous policies (`min`, `min_avg10`, `min_moving_avg`, `random`) keep lower tiers asleep only when the serving tier has **another alive peer** supporting the same destination network (aliases of one physical path do not count as independent backups). A lone primary keeps lower-tier candidates monitored as hot standbys until a same-tier peer recovers.

- **Background upgrades**: While the current path is usable, dormant or untested better candidates probe in the background without disrupting traffic.
- **`skip_while_noalive` behavior**: Routes with effective `skip_while_noalive` skip the group immediately if its published state for the flow's protocol and IP family is unavailable. A previously available group that loses its last usable path can keep its published availability during a replacement election so matching requests still wait for it.
- **Request waiting and degradation**: Requests wait only when no path is alive, capped by one `selection_timeout` and by the request's own deadline (not reset across restarted elections or IP families). Kernel routing stays intact during elections — and at startup (before any election has failed), the kernel hands traffic to userspace to wait instead of degrading prematurely. A failed election publishes the group unavailable and degrades waiting and subsequent requests by `no_connectivity_behavior` without waiting during backoff; recovery clears backoff. Requests whose own context ends fail rather than degrade. Unrelated `direct` traffic keeps normal kernel bypass.

## Scheduling responsibilities

- **Group scheduler**: Owns selection, elections, and probe demand per destination network. Reacts synchronously to check results, switches to alive replacements immediately (requesting verification when needed), and rechecks liveness and ranking before committing an election winner without discarding tested runners-up.
- **Shared path worker**: Schedules one-shot tests, post-switch verification, continuous monitoring, and recovery observation, coalescing confirmed-mode probes into one representative check. Before a path is alive, one-shot tests serialize with the representative first; once alive, different modes run concurrently while same-mode tests serialize.
- **Transport lifetime**: Aggregates monitoring, selection, connection, and check demand. Holds resources after a successful check until the group commits or discards it; sleep and reconnection advance the Session readiness generation, ending the path's alive state.

## Dormancy and status

Physical sessions with no monitoring, selection, probe, or retained caller/connection demand are released and recreated on demand. Monitoring keeps only usable paths awake — failed paths sleep between recovery retries. Sleep keeps latency measurements and degradation state; pausing dae probes does not stop protocol keepalives on in-use sessions.

- **Pool replenishment**: An accepting pool with missing capacity can replenish even if path verification fails (including while periodic checks are paused for selected paths or retained callers). Successful repair triggers fresh verification rather than replacing it. Failures or lack of capacity progress back off under the shared retry rule from the first failure; an immediately dropped new slot does not clear backoff.
- **CLI `status` output**:
  - `Last` / `Avg10` / `EMA` show successful probe latencies only.
  - `--verbose` displays `[degraded]` during outage and `[recover 5s/30s verified]` after the first recovery success; compact mode omits redundant `[degraded]` when `STATE` already shows `unavailable` and uses `[recover 5s/30s]`. The numerator is **probe-verified recovery time**, not a wall clock — it starts at `0s` and advances only on subsequent successful probes.
  - `STATE` pairs health with the worker's current action: `healthy (verifying)`, `healthy (recheck 5.0s)`, `confirming (check queued)`, or `unavailable (retry #3, 1m12s)` (even while sleeping; `--verbose` moves details to the `RECOVERY` column as `retry #3 in 1m12s`). A released transport whose latest observation did not fail shows `dormant` with sample age beside latency.
- **API fields**: `selection.tracking` reports the group-local role (`selected`, `monitoring`, or `standby` — `standby` does not imply physical sleep or abandoned recovery). `recovery` reports the shared worker's action and retry time; node `dormant` reports physical sleep separately. `selection` also exposes `recovery_elapsed`, `failure_recovery`, effective priority, score, and `measured_at`.
- **Prometheus metrics**: `dae_check_latency_seconds` exports raw `last` and `moving` latencies; `dae_selection_score_seconds` exports the offset-adjusted selection score (which may be negative).
