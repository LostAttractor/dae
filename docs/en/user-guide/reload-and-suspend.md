# Reload and Suspend

Use `dae reload` to apply configuration changes without dropping established connections, upgrade the daemon binary in place, or resume after `dae suspend`.

## Reload

```shell
dae reload
```

Local `dae reload` compares its own executable contents against the running daemon (ignoring version labels, so rebuilding the same dev version is detected):

- **Identical binary**: performs an in-process **configuration reload**.
- **Different binary**: performs a same-PID **[process replacement](#process-replacement)**.

### What updates and what survives

Configuration reload refreshes subscriptions, routing rules, geoip/geosite/MMDB references, plugin resources, and the TCP API's local address/port bypass list, then diffs the effective inputs.

- **Minimal disruption**: Unchanged groups, physical paths, and plugin instances keep their transports, health/selection state, workers, caches, and metrics. Changes to unreferenced geoip/geosite/MMDB entries do not rebuild routing. An API listen-address change rebuilds routing even when config files are unchanged.
- **Safe validation**: Refresh errors fall back to a complete validated copy or reject the reload; preparation failures leave the running configuration serving traffic.

| What changed | Action taken |
| --- | --- |
| Nothing | Keep the current control plane and kernel generation |
| Logging, API credentials, or observability | Update only the affected service |
| Plugin inputs (same capture/routing declarations) | Replace the plugin's protocol host and changed instances |
| Routing or capture inputs | Build a new private kernel routing state; reuse unaffected instances |

Connection behavior during reload:

- **Established TCP**: Survives unless closed by a configured connection policy or `--abort`.
- **MITM and DNS**: Replaced MITM hosts drain active requests; DNS TCP connections close when their control plane retires.
- **In-flight handshakes**: Listeners and connection state live in a persistent runtime. TCX links update in place one interface at a time (a failure mid-update is terminal). Queued TCP setups keep their original config for up to 30 seconds (including SYN retransmissions); expired or evicted handoffs reset. Starting another kernel generation waits for the previous one to retire.

### Aborting connections and restart-only options

To reset established captured TCP connections (including those kept from earlier reloads), pass `--abort`:

```shell
dae reload --abort
```

- `--abort` takes effect even when configuration and resource contents are unchanged.
- Aborting reload and normal daemon shutdown reset captured TCP sockets before releasing their kernel return paths. Uncaptured kernel-direct connections are not owned by dae; forced process termination skips this cleanup.
- Changing `tproxy_port` or `so_mark_from_dae` requires a full restart (or [process replacement](#process-replacement)).

### Progress display, queueing, and limits

- **Terminal output**: Local reload and suspend show a single animated status line from API setup through daemon confirmation (a privilege prompt takes over the terminal before elevation continues). During process replacement, preflight and startup logs scroll above it; stdout prints only the final result. When stderr is redirected or `TERM=dumb`, stages print as plain lines. A slow or disconnected reader can miss lines without delaying startup—check the daemon's log destination for the full record.
- **Operation queue and timeouts**: Requests submit over the local Unix API (or remote operation API, which uses polling) and share a serialized queue of up to **16** pending reload, suspend, and refresh operations (a full queue rejects new requests). The CLI waits up to **4 minutes**; a client timeout does not cancel accepted work. The daemon retains the **64** most recently finished operation IDs (older/unknown IDs return an error). The local operation API stays available during configuration reload.

## Normal Stop and Unexpected Exit

### Normal stop

Graceful shutdown removes dae's kernel attachments, pinned state, and internal network resources (there is no separate unload command). Traffic reverts to ordinary host routing without dae's marks, block rules, capture, or destination rewrites. Connections depending on those marks may need to reconnect; starting dae again does not reset connections that stayed on ordinary routing.

### Unexpected exit (SIGKILL or panic)

If dae terminates without running normal cleanup (such as `SIGKILL` or a panic), it leaves a minimal kernel fallback datapath attached:

- Valid native connections keep their saved marks.
- Established proxy TCP connections end when dae's sockets close and must reconnect.
- New managed outbound connections follow `global.unexpected_exit_behavior`:

```dae
global {
    unexpected_exit_behavior: bypass
}
```

| Value | Behavior for new managed outbound traffic after crash |
| --- | --- |
| `bypass` (default) | Bypasses **all** old routing, block, DNS/MITM capture, and destination-rewrite rules for new TCP handshakes and new UDP source lifetimes. Connections admitted while bypassed remain direct even after dae restarts. |
| `block` | Blocks new managed outbound traffic while still permitting existing valid native traffic and proven inbound replies. Use this if crash bypass exposure is unacceptable. |

Notes on crash fallback and recovery:

- `unexpected_exit_behavior` is independent of `no_connectivity_behavior` and governs only managed interfaces while retained hooks remain attached.
- When dae restarts, it takes over crash-retained links and goes online once its listeners and rules are ready. If startup fails beforehand, the crash fallback stays active. Only the registered daemon's own sockets receive the bootstrap exemption.

## Process replacement

Process replacement upgrades the daemon binary **in place under the same PID**. It is a **restart with fail-closed protection**, not a lossless or globally atomic handoff: failures before traffic blocking leave the old service running untouched; failures after blocking stay fail-closed until recovery succeeds.

### Usage

Run one of the following locally (both `--binary` and `--replace` are local-only; remote API reloads remain configuration-only):

```shell
dae reload --binary /path/to/new/dae   # Select a replacement binary (forces replacement even if identical)
/path/to/new/dae reload                # Auto-detected via executable content comparison
dae reload --replace                   # Force replacement using the CLI's own executable
```

- `--binary` resolves relative paths against the CLI's working directory (even across privilege elevation) and pins the open file descriptor so renames or symlink swaps cannot alter the target. Do not overwrite the file in place during replacement.
- The daemon authenticates the local Unix peer and reuses its **own** run arguments, environment, and working directory—not the invoking CLI's.
- `dae run` holds an exclusive `/var/run/dae.lock` across exec, rejecting concurrent instances even mid-replacement (never delete a live instance's lock file).

### Replacement phases

1. **Preflight (recoverable)**: A short-lived helper process of the target binary validates configuration, includes, subscriptions, modules, geodata, static plugin plans, port overlaps (API/pprof/metrics), and kernel support while the old dataplane and API keep serving (concurrent config operations return `409`). All accepted raw inputs are frozen into a sealed memfd (**128 MiB** max per input/resource group; **512 MiB** max total). Any error here aborts cleanly with zero interruption.
2. **Block and exec (point of no return)**: Active management API requests drain (returning `503`, and disconnecting briefly during exec while listener FDs are inherited; the CLI retries polling, not submission). Entry programs switch to `STOPPING` (separate from `unexpected_exit_behavior`), dropping proxy/captured, fallback, uncertain traffic, and non-first fragments while allowing proven explicit-direct flows, required control protocols (such as ARP), and restricted daemon exemptions. Old TCP sockets close via the old return path (allowing idle clients to receive RST where delivered), the old runtime flushes state and reaps plugin descendants (under a **15-second** shutdown watchdog), and the process execs the target binary with the same PID, process start time, and restored process name (preserving `pname()` matching).
3. **Strict replay, commit, and recovery**: The new binary reads final settings once, strictly replays the sealed archive (missing or corrupt inputs fail rather than triggering live I/O), loads private business BPF, builds plugin instances and runs `Warm`, restores `DomainRegistry`, prepares and publishes client ipset/nftset exports, installs new hooks, validates full hook coverage, retires old guards, removes `/sys/fs/bpf/dae/replacement_pending`, enters `ONLINE`, and sends `READY`.
   - If any step fails after Block (including invalid final settings, port conflicts with external processes, plugin `Warm` failure, or a late `READY` failure), the old runtime is **not** resumed. Pinned blocking guards under `/sys/fs/bpf/dae/guards` stay active until a subsequent startup validates coverage of the guarded hooks and takes over cleanly.

### Prerequisites, limits, and boundaries

- **Unchanged interface topology**: LAN/WAN interception lists (including resolved `auto` WANs and wildcards) and fixed internal topology (`dae0`, `dae0peer`, `daens`) must remain identical. Apply interface-list edits with the running binary first, or restart explicitly. Changes to CLI arguments, environment, or systemd `LoadCredential` also require a normal restart. (Changing `tproxy_port` or `so_mark_from_dae` *is* supported because replacement builds private connection state; API/pprof/metrics ports can also be swapped.)
- **No session migration**: Active TCP connections, DNS sessions, UDP associations, in-memory caches, and counters are not migrated across exec. Persisted settings, `DomainRegistry`, and Surge's [persistent store](../../zh/configuration/surge-module.md#持久存储) reload cleanly under single-writer ownership.
- **No interruption ceiling**: Traffic blocked during replacement is dropped rather than queued. Neither uninterrupted direct traffic nor a fixed maximum downtime is guaranteed.
- **Deadlines and hangs**: Replacement enforces a **3-minute** transaction deadline across exec plus the **15-second** pre-exec shutdown watchdog. There is no resident supervisor—if an ELF loader or package initializer hangs before startup deadline handling installs, an external service manager must intervene.
- **Cold recovery**: After a failed handoff, cold startup starts with private maps and must cover the guarded interfaces (restore the original interception interface config if coverage validation fails). The newly registered daemon receives a restricted identity exemption to fetch startup resources; failed handoffs never silently fall back to bypass and do not restore the original reload operation ID.

For systemd/NixOS integration, see [Binary upgrades](run-as-daemon.md#binary-upgrades). For guard bundles, BPF map pinning, host conntrack verification, and state-machine internals, see the [process replacement design (Chinese)](../../zh/design/process-replacement.md).

## Suspend

`dae suspend` removes traffic interception using the currently accepted configuration and resources—even if the config file or external resources are unavailable:

```shell
dae suspend
```

- Does not download external resources; waits for any prior control-plane retirement and active API requests before applying.
- Uses the same progress display, queue, and 4-minute confirmation timeout as `dae reload`.
- Retains established connections unless `--abort` is passed.

To resume interception, run:

```shell
dae reload
```
