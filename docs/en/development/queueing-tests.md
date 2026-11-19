# Queueing goals and validation

Queueing work aims to cut forwarding overhead and avoidable waiting under the same configuration. It does not aim for a single global queue, one algorithm for every protocol, or an absolute end-to-end latency bound.

## Constraints and objectives

### Hard constraints

- Explicit buffer ownership, bounded resource admission, and prompt cancellation/release.
- Ordered framing for reliable streams and accurate loss accounting.
- Rejecting a datagram must never break a healthy shared connection.
- Bytes already committed to a reliable stream cannot be selectively removed; cleanup is bounded, not an unconditional delivery guarantee.

### Performance objectives

| Situation | Observe | Interpretation |
| --- | --- | --- |
| Low offered load | Process CPU, CPU per probe, latency distribution, resident memory | Detect fixed and per-packet cost; CPU/GB is misleading for sparse small packets |
| Sustained congestion | Useful throughput, CPU/GB, interactive latency, loss, queue trend | Keep avoidable backlog short without starving the carrier |
| Overload or failure | Resource ceilings, progress by unrelated ready sources, rejection, cancellation, and recovery | Do not require normal throughput or an unconditional latency ceiling |
| Mechanism diagnosis | Controlled changes to batches, a single carrier, or synthetic writer cost | Explain a mechanism; do not treat the fixture as production CPU efficiency |

### Decision rules

- **Keep state minimal**: Prefer the fewest queueing states and feedback loops that meet the constraints and isolation goals. Do not add adaptive controls solely to chase a benchmark ratio.
- **Declare screening thresholds up front**: For example, 97% of baseline throughput and 105% of baseline CPU/GB can flag regressions in steady bulk workloads, but they are screening flags, not universal pass/fail gates. Weigh CPU deltas against absolute CPU time, headroom, throughput/latency gains, and complexity; paired runs that straddle a threshold are inconclusive.
- **Read latency with loss**: There is no universal 120 ms game-p99 gate. Always read latency alongside loss, missing probes, sample count, and max delay — dropping slow probes must not disguise itself as a latency win.
- **Attribute delay carefully**: A small congestion window or stalled carrier does not prove all waiting is unavoidable; attribute extra delay before blaming the transport. Conversely, normal in-flight bytes awaiting ACKs are not bufferbloat — shrinking the bandwidth-delay product can hurt throughput.

## Small matched comparisons

Run both binaries on the same host with identical CPU affinity, Go version, build tags, linker flags, dependencies, and fixture. Never overwrite a binary during a run.

The default matrix runs `normal` (game probes only) and `saturated` (game plus four bulk streams), twice per binary in alternating AB/BA order:

```sh
SUDO="flock $HOME/.cache/dae-root-tests.lock sudo -n" \
  OUT=/tmp/queue-comparison scripts/tests/queueing/matrix.sh \
  /tmp/before.test,/tmp/after.test 2 normal saturated
```

### Fixture nuances to keep in mind

- **Local topology**: 40 Mbit/s CAKE egress, 90 ms return-path netem, and a Shadowsocks 2022 / smux chain. Neither CAKE's interval parameter nor netem's delay represents a real node's RTT. Association setup is bypassed and covered by its own lifecycle tests. See the [detailed fixture guide](../../zh/development/testing-and-performance.md).
- **Server frame packetization**: The smux test server writes each complete frame to its carrier in one call without waiting to batch frames. Splitting header and payload into separate carrier writes can add encrypted records, reads, and wakeups on the client. Treat packetization as a fixture variable and compare variants explicitly when attributing small-packet CPU cost.
- **Socket sampling and CPU metrics**: Default comparison scenarios set `QEXP_SOCKET_SAMPLES=false` to skip 10 ms socket polling, preventing a variant from paying extra syscall overhead just for having more carriers. Diagnostic scenarios keep sampling unless disabled. Normalized CPU fields are omitted whenever socket sampling, synthetic writer spin, or the LAN-side QUIC client is enabled. Pure-game runs report `cpu_us_per_game_packet` over the window's offered probes; always pair it with delivery and loss counts.
- **Client process CPU**: Because the client process also generates traffic and records replies, its CPU is a comparative fixture metric, not isolated daemon CPU. Delivery patterns shift generator/recorder wakeups, so use stack attribution or equally isolated references before attributing mixed-load CPU deltas purely to queue scheduling.

## Mechanism ablation

`ablate.py` generates isolated Go overlays for three variants: the full scheduler (`base`), disabled CoDel (`no-codel`), and CoDel without the rate-based fair-share guard (`no-rate-guard`). It requires a fresh output directory, fails if source no longer matches its transforms, never edits production files, and adds no runtime config. Because ablated variants keep dependent state and tests, they isolate policy effects rather than measuring CPU or memory savings from deleting code.

Run inside the development environment:

```sh
work=$(mktemp -d)
python3 scripts/tests/queueing/ablate.py "$work/variants"
for variant in base no-codel no-rate-guard; do
  GOWORK=off go test -count=1 -overlay="$work/variants/$variant.json" \
    ./pkg/outbound/netproxy/fq -run '^TestDatagramQueueScenarios$' -v
done
```

- **Covered deterministic scenarios**: A standing queue below the byte limit, a datagram flow offered its byte-fair share alongside 16 stream flows (64 KiB batches), a slower carrier, and a datagram spanning batches.
- **Accounting**: Queue time ends at the first dequeue (excluding serialization and network RTT). Sent, dropped, and pending datagrams must equal total offered packets, and shared budget must return to zero on cleanup. Read queue-time distributions together with loss.
- **Scope**: These are mechanism checks, not real-network performance gates. Full policy-specific tests may fail intentionally on ablated variants.

## Report validity

- **Resolved `conditions`**: Every report records topology, workload, carrier limit, server frame packetization, writer delay, sampling mode, measurement window, and runtime platform.
- **Strict filtering**: `summarize.py` excludes incomplete intervals, late samples, missing required loss accounting, and unaccounted losses from aggregates, and refuses to pair runs with missing or mismatched conditions. Invalid counts and worst validity checks remain visible; exclusion reasons go to stderr. Invalid, incompatible, or missing pairs exit nonzero (validating measurement integrity, not performance).
- **Artifact fingerprints**: The matrix logs build settings and one binary fingerprint per artifact under `OUT/artifacts`, refusing mismatched Go versions or build flags before starting (source revisions may differ). Fingerprints establish binary identity, not correctness or full comparability — verify source and fixture differences separately.
- **Discipline**: Compare paired repetitions, never unrelated historical runs. A two-pair run is a screening check, not a confidence interval or automatic approval. Run targeted diagnostic scenarios only after a matched comparison reveals an issue; do not repeatedly run the full diagnostic matrix or tweak congestion control, socket options, or loss policy just to clear a threshold.
