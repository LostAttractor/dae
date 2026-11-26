# Surge Module

The built-in `surge` plugin runs Surge HTTP request/response scripts in MITM flows, with module rewrites, persistent storage, DNS Host entries, `cron`, and `generic` scripts as supporting features. Its JavaScript backend is chosen at build time: QuickJS-NG via [buke/quickjs-go](https://github.com/buke/quickjs-go) by default, or Node.js in an alternative build. HTTPS interception uses a local CA and is off by default.

See [supported features](../../zh/configuration/surge-module-support.md) for API coverage and differences, and the [build guide](../user-guide/build-by-yourself.md#surge-javascript-runtime) to choose a JavaScript backend.

## Configuration and operation

Add the following settings to your main configuration. dae creates a persistent CA automatically; have clients [install and trust the certificate](certificate.md) before adding them to `client_source_address`:

```text
global {
  resource_cache: true # Enabled by default; shared cache for subscriptions, modules, and remote dependencies
}

mitm {
  enabled: true
  # Replace with the MAC of a client that trusts the CA; use 'all' to enable all clients.
  client_source_address: '02:00:00:00:00:50'
}
plugins {
  surge {
    module {
      demo: 'file:modules/demo.sgmodule'
      # Name is optional; declaration order sets matching priority:
      # 'https://example.com/module.sgmodule'
    }
  }
}
```

Plugin instances belong in `plugins {}`; see [plugin configuration](mitm-plugins.md) for running multiple instances.

### Module sources and trust boundaries

Declare modules as `name: 'source'` or an anonymous `'source'` (argument syntax is covered below). Names must be unique. The display name uses the configured name first, then `#!name`, then the filename.

| Source | Behavior |
| --- | --- |
| `file:modules/demo.sgmodule` | Relative to `DAE_LOCATION_CACHE` (default `/var/lib/dae`) |
| `file:///opt/dae/demo.sgmodule` | Absolute path |
| `http://`, `https://` | Fetches from network first; when `global.resource_cache` is enabled, saves a complete snapshot of the module and its dependencies and falls back to that snapshot as a whole on failure |

Key path, caching, and security rules:

- **Paths and CA**: Configure a custom CA in the top-level `certificate` section (relative `ca_cert` / `ca_key` paths resolve against `DAE_LOCATION_CACHE`). Persistent script storage defaults to `plugins/<instanceID>/surge-store.json` under that directory. Relative script and Map Local paths inside a module resolve against the module directory or final redirected URL.
- **Caching**: `global.resource_cache` is on by default for all HTTP(S) modules and dependencies; local files always read live disk contents. Cache entries are keyed by source and explicit arguments, not module name. See [cache directories](../../zh/configuration/cache-directory.md#全局资源缓存).
- **Transport restrictions**: Remote modules cannot read local files. HTTPS modules cannot reference HTTP dependencies, and HTTPS downloads cannot redirect to HTTP. Plain HTTP modules or dependencies emit a tamper warning in logs and module status (an HTTP-to-HTTPS redirect or cache fallback does not clear this warning).
- **Trust boundary**: Modules and scripts are trusted configuration that can access the local network through dae. `http_policies` preloads outbounds — it is **not** a permission allowlist. HTTPS protects transport only, not module author trustworthiness. Load only trusted sources.

### Startup, reload, and refresh lifecycle

- **Startup**: dae waits up to 60 seconds for initial node connectivity checks (continuing under the offline policy on timeout), resolves module hosts via the system resolver, downloads modules over normal routing, and takes over traffic once loading finishes.
- **Refresh budget and failure**: The module list shares a 2-minute refresh budget, and each module's own rules take effect only after it loads. Loading fails if neither a live source nor a valid cache is available; a failed reload keeps the running instance.
- **Draining on reload**: Reload stops new requests to the old instance and drains in-flight requests within a 5-second budget; ordinary TCP/UDP connections follow their own lifecycles.
- **Automatic updates**: Remote scripts refresh according to `script-update-interval` (seconds, default `86400`, `0` disables). Modules, subscriptions, and other dependencies use `global.resource_update_interval`. `dae reload` and the [resource refresh API](api.md#resource-refresh) attempt an immediate refresh.

### Instance settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `node_path` | `node` | Accepted only by Node.js builds: executable path or name in `PATH` (no CLI arguments) |
| `script_timeout` | `5s` | Default per-stage budget; HTTP stages include body decoding, rewrites, and script HTTP calls, excluding original body reads and slot waits (DNS and background tasks include queueing). Explicit script `timeout` (seconds) takes precedence |
| `memory_limit` | `134217728` | QuickJS heap limit per invocation, or Node.js V8 old-generation limit per worker (rounded down to MiB); in bytes |
| `max_body_size` | `33554432` | Body buffering limit in bytes; scripts can lower it further |
| `max_concurrent_scripts` | `16` | Shared concurrency slots for rule matching, rewrites, scripts, and diagnostics |
| `http_policies` | Empty | Comma-separated outbound groups to preload for script HTTP requests (e.g., `proxy,api`); adds no capture or routing rules |
| `allow_insecure` | `false` | Allows script `$httpClient` requests with `insecure: true` to skip upstream TLS certificate verification (uses isolated connection pools; does not weaken MITM forwarding, `fetch`, or module downloads) |
| `isolate_lan` | `true` | Isolates LAN script state by trusted MAC by default; overridable per module or script. Local execution always uses the local partition |
| `store` | `true` | Persists `$persistentStore` to disk; `false` keeps it in instance memory only. Filename is chosen automatically |

### Execution budgets and limits

Each script invocation runs in an independent context. JavaScript heap limits cover heap allocations. Node.js workers also use cgroup limits when available. The `jq` workers have their own cgroup limits.

| Resource | Limit |
| --- | --- |
| Script default `max-size` | 1 MiB |
| Module file size | 4 MiB |
| Single dependency / all dependencies | 16 MiB / 64 MiB |
| URL / header regex replacement output | 1 MiB (body replacements follow `max_body_size` and shared body budget) |
| Regular expressions per module | 1024 (for HTTP matching and replacement) |
| Regex budget per HTTP request + response (and diagnostics) | 250 ms cumulative time and 4096 operations |

- **Regex budget details**: Timing covers regex execution only (not upstream waits or body reads). Each regex also has its own timeout, so the final step can slightly overshoot the cumulative budget due to timeout-check granularity. Exhaustion or timeout stops the current step; diagnostics return incomplete results marked `regex_budget` rather than assuming non-matches.
- **HTTP slot queueing**: A `max_concurrent_scripts` slot is acquired before HTTP rule matching (queueing respects cancellation and does not burn script timeout), released while reading the network body and forwarding upstream, and re-acquired before starting the decode/rewrite/script budget. Slow uploads and downloads therefore do not starve other requests.

### Node.js backend

Build with `make SURGE_RUNTIME=nodejs` (defaults to `CGO_ENABLED=0`, excluding QuickJS) and install **Node.js 22.13 or later** on the host. Each binary embeds one script backend for all Surge instances (there is no runtime switch in config; `make SURGE_RUNTIME=quickjs` builds the QuickJS backend, which needs no Node.js).

```text
plugins {
  surge {
    node_path: '/usr/bin/node' # Optional; defaults to looking up node in PATH
    module {
      demo: 'file:modules/demo.sgmodule'
    }
  }
}
```

- **No extra packages**: Runs as an external Node.js process with no npm packages or extra script files. Only instances containing scripts create and prewarm a runtime (non-script modules such as Host-only or rewrite-only modules need no JS runtime). Prewarm failure rejects the candidate config and keeps the active instance.
- **Worker pool lifecycle**: Preparation prewarms one worker (protocol init + shared bootstrap, no user scripts). Additional workers spawn on demand up to `max_concurrent_scripts`. Every 5 seconds, maintenance reaps excess workers idle for 60 seconds while keeping the most recently used idle worker (workers executing scripts or waiting on HTTP/timers are not idle). Each invocation gets a fresh context. Timeout, cancellation, exception, or crash discards that worker for replacement on the next call; instance close terminates and reaps all workers.
- **Performance tradeoff**: Cold starts, cross-process body copies, and synchronous host calls add overhead. V8 helps CPU-heavy scripts, but short scripts may not be faster, and Node.js workers typically use more memory than QuickJS.
- **API parity and security**: Shares the same Surge APIs, storage, timers, Go HTTP client, outbound policies, and body budgets as QuickJS; `$environment['dae-runtime']` reports `quickjs` or `nodejs`. Node.js workers hide `process`, `require`, native modules, files, and direct network APIs, and ignore `NODE_OPTIONS` and `NODE_PATH`. They use isolated contexts and Node's permission model, but [node:vm is not a security sandbox](https://nodejs.org/api/vm.html) — load only trusted scripts.

#### cgroup v2 memory limits

Node.js uses a writable delegated cgroup v2 `memory` controller when available. When the memory controller is unavailable or the kernel cannot start the first worker in its cgroup (`clone3` returns `ENOSYS`), workers inherit dae's cgroup and keep the V8 old-generation limit. In this mode dae applies no worker or pool memory and swap caps, so allocations such as `ArrayBuffer` can increase process memory beyond `memory_limit`. The startup warning and the JSON status field `cgroup_unavailable_reason` explain the fallback. `dae plugins surge status` and `dae plugins status --verbose` show the active limit. Modules with `jq` rules still require cgroup delegation.

| Scope | Memory limit | Swap limit (when the kernel exposes `memory.swap.max`) |
| --- | --- | --- |
| Per worker | `memory.max = 2 × memory_limit + 64 MiB` | `memory.swap.max = 0` |
| Instance parent pool | `worker_limit × (max_concurrent_scripts + 1)` | `0` |

A kernel without swap support still enforces both RAM limits. In V8-only mode, timeout and shutdown terminate the worker's process group, including children started by a `node_path` wrapper that remain in that group. A wrapper can use `exec node` so that RSS/PSS samples measure Node directly.

- **Accounting**: The extra worker allowance on the parent pool absorbs delayed kernel accounting for exiting processes so slot reuse does not stall. Limits cover V8 heaps, ArrayBuffers, native allocations, and charged kernel memory (not equivalent to RSS/PSS, and excluding dae host bridge buffers; fixed headroom may need calibration for your Node version and workload). Each instance — including old and new generations overlapping during reload — has its own parent pool budget.
- **Delegation**: To enable worker and pool caps, place dae in a leaf under a writable delegated parent with `memory` enabled for children. Put the shared memory limit on the parent so it covers dae, all workers, and reload overlaps. If reaching the parent would bypass a cgroup's `memory.max` limit, dae treats delegation as unavailable. The bundled systemd unit sets up delegation with `Delegate=memory` and `DelegateSubgroup=daemon` (**systemd 254+**). With other supervisors, such as OpenWrt's procd, the launcher can prepare the same cgroup layout.
- **Process lifecycle and OOM with delegation**: Workers join their worker cgroup at creation. Retirement kills the group, waits for exit, and deletes the group. If cleanup fails, the pool retains ownership, retries in the background, and pauses new work until cleanup finishes (unless shutting down). A kernel OOM kill returns an explicit script error (it may stem from the worker limit, an ancestor limit, or host-wide memory pressure); a replacement spawns after reclamation.
- **Metrics and status**: `dae plugins surge status` and `dae plugins status --verbose` report busy/idle pool counts, capacity, start/reuse/reclaim/failure counts, RSS/PSS, and cgroup current/peak/limit/OOM-kill stats with sample age. Memory is sampled in the background every 5 seconds into a cache shared with Prometheus (`dae_plugin_surge_nodejs_*`; see [metrics reference](metrics.md#surge)); queries read the cache only. Unsampled processes do not mean zero usage; PSS is better than summed RSS for pool memory. Startup probes use a separate disposable pool excluded from operational counts; the retained prewarmed worker counts as an operational start, and shutdown does not count as failure or idle reclamation.

### Persistent storage

Storage is partitioned by **instance × effective execution scope × key**. Isolation precedence is **script override > module override > instance default** (unspecified values inherit from the parent), applying uniformly to HTTP, DNS, `cron`, and `generic` scripts without modifying `.sgmodule` files, JavaScript, or keys.

| Effective scope | When used | Storage behavior |
| --- | --- | --- |
| Local | All local invocations, and LAN invocations when isolation is disabled (`isolate_lan: false`) | Shares the instance's reserved local partition |
| Isolated LAN | LAN invocations with `isolate_lan: true` and host-confirmed direct MAC | Dedicated partition keyed by canonical device MAC |
| Unknown | LAN invocations with `isolate_lan: true` whose direct MAC cannot be confirmed | `read` returns `null`, `write` and delete return `false` (never infers local from IP, gateway MAC, or zero MAC) |

To override isolation per module or per script (for example, sharing a capture script and its background job while keeping other scripts isolated):

```text
module {
  account {
    link: 'file:modules/account.sgmodule'
    isolate_lan: true
    script { name: 'capture' isolate_lan: false }
    script { name: 'job' isolate_lan: false }
  }
}
```

- **Descriptor rules**: Set `isolate_lan: false` on the module itself to share all its scripts. Repeat `script { name: '...' isolate_lan: <bool> }` as needed with unique, nonempty names. Names match exact script names after argument substitution and condition filtering (Chinese characters, dots, and spaces are supported); missing or ambiguous matches fail loading. Identically named scripts in different modules stay independent. Descriptors coexist with `arguments {}` and survive remote module updates (unless the script is renamed or removed).
- **Files and persistence toggle**: Default file path is `/var/lib/dae/plugins/surge/surge-store.json` (renaming an instance creates a new file and leaves the old one untouched). `store: false` disables disk persistence only (not isolation): it never reads or modifies the file, clears in-memory data when the instance is rebuilt, and restores disk data on first access if re-enabled.
- **Lazy I/O**: Runtime construction may normalize paths/symlinks but never reads data. Scripts that do not touch storage and shutdown never create directories, JSON files, or lock files. The first read or write loads the latest snapshot (a first write still preserves other keys). Malformed JSON, FIFOs, or permission errors fail that access without overwriting the file; repairing the file allows retries on the same runtime.
- **Format, limits, and locking**: One JSON file structured as `partitions → keys → strings` (64 MiB total across all partitions, 4 MiB per value). Within one instance and scope, HTTP, DNS, `cron`, and `generic` scripts share keys directly; omitting a key uses the resolved `script-path`. Explicit keys must be nonempty strings without path separators; `$persistentStore.write` stores strings as-is, deletes on `null`, serializes other JSON-serializable values via `JSON.stringify`, and returns `false` without throwing or mutating the key on non-serializable inputs (`undefined`, functions, `Symbol`, circular objects, `BigInt`; `read` always returns a string or `null`). Writes acquire cross-process `surge-store.json.lock` (mode `0600` for data and lock), merge the latest snapshot, and atomically replace the file; lock waits are bounded by the script timeout. Reads reload only when file identity, size, or mtime changes. Single key writes are concurrency-safe, but multi-step read–modify–write sequences are not atomic transactions.
- **Operational caveats**: A Cookie-capture script and the `cron`/`generic` script reading it must use the same isolation policy and effective scope. Disabling isolation intentionally shares Cookies/tokens across clients and the local host (later writes overwrite earlier ones). Changing isolation does not migrate, merge, or delete existing partitions. A MAC identifies a device, not an authenticated user; changing or reusing a MAC changes or inherits its partition.

### Migrating data after a MAC change

When a device changes its MAC address, move its entire script-storage partition through the running daemon:

```bash
dae plugins surge store migrate 02:00:00:00:00:11 02:00:00:00:00:22 --instance surge
# Add --json for automation; standalone dae-client supports the same subcommand.
```

Pass the old MAC first and the new MAC second. Before migrating, stop traffic from the old MAC, revoke its background execution eligibility, stop any other process writing the same store file, and verify that the new MAC belongs to the intended device (migration may transfer Cookies/tokens) and has no existing partition. Neither device needs to be online or MITM-enabled. Admin access is required; omit `--instance` only when exactly one Surge instance exists (no bulk migration).

- **Atomicity and scope**: Preserves all keys and values and deletes the old partition on success. Does not split by script/module and never touches the local partition.
- **Error codes**:
  - `400`: Invalid MAC or identical source and destination MACs.
  - `404`: Source partition does not exist.
  - `409`: Destination partition already exists (even if empty; no overwrite, merge, or force mode), or a script is currently executing for either MAC (covers overlapping reload generations; retry after cleanup; unrelated devices, local, and unknown scopes do not conflict).
  - `503`: Instance has no script runtime (does not open historical files), or the 5-second server context budget for lock acquisition expires (filesystem I/O itself is not guaranteed immediately interruptible).
- **Caches and untouched state**: Invalidates device-scoped DNS script caches sharing the same store (local caches, in-flight responses, and external DNS caches stay unchanged). Does **not** migrate notifications, task history, MITM authorization, client sets, routing rules, or queued tasks' MACs, and creates no permanent alias (later runs for the old MAC can recreate its partition). With `store: false`, only in-memory data moves without touching disk.
- **Output and partial failures**: Prints `keys_moved` (`--json` outputs `instance`, canonical `from_mac`, `to_mac`, and `keys_moved`, never values). A `500` error stating that the migration was published but durability is unconfirmed means the data has already moved — **do not auto-retry**. Timeouts and disconnects also do not prove the data stayed unchanged; the CLI never retries automatically. Cross-process file locks serialize individual updates, not another process's full read–compute–write script run.

## Module arguments and interactive configuration

Modules declare arguments with `#!arguments=name:default,...` and substitute them literally via `{{{name}}}` (case-sensitive, Chinese names supported, no automatic JSON encoding). Unknown/duplicate arguments, missing required values, and values containing newlines or NUL fail validation.

```sh
dae plugins surge configure 'file:modules/youtube.sgmodule' \
  --name youtube > youtube-module.dae
```

- **Prompts and output**: Prompts go to stderr; the generated `module` block goes to stdout (paste it into your Surge instance under `plugins`). Press Enter to inherit a default, enter a value to pin it, or enter `""` for an empty string (required arguments need a value). Only explicit argument and isolation overrides are emitted (with neither, shorthand is generated). `--name` defaults to `module`.
- **What `configure` reads**: Fetches the module and enabled scripts after argument substitution and condition filtering (relative to final URL/dir, deduplicated). Skips Host sets and Map Local files, never executes scripts or reads source maps, and writes no config, store, or disk cache. Uses host networking (`HTTP_PROXY`/`HTTPS_PROXY`) with normal size and timeout limits. Any script fetch error aborts without outputting a fragment.

Example output (you can also write `'name=value'` or `'name='` for empty values manually):

```text
module {
  youtube {
    link: 'file:modules/youtube.sgmodule'
    arguments {
      '屏蔽上传按钮=false'
      '字幕翻译语言=zh-CN'
    }
  }
}
```

### Storage isolation prompts

`configure` shows isolation prompts only when static syntax analysis finds an unshadowed `$persistentStore.read(...)` or `.write(...)` call (including `"read"` / `"write"` string-literal subscripts).

- **Detection limits**: Ignores comments, strings, regexes, and shadowed local variables. Proves call syntax only, not runtime reachability. Aliases, dynamic keys, generated code, `eval`, `with`, or apparent API overrides may stay unconfirmed; unsupported syntax emits a warning rather than claiming the script is stateless. `$prefs` and Web Storage are not dae storage APIs. With no confirmed calls, prompts are skipped and inheritance stays intact.
- **Interactive selection**: When at least one script matches, choose a module policy first, then optionally override individual confirmed scripts (sorted by name; ambiguity is checked against *all* scripts so ambiguous names cannot get per-script overrides):

```text
Module isolation [inherit/isolate/share, Enter=inherit, cancel]: share
Script override [Enter=done, list, <number>, cancel]: list
1  "capture" (http-request) [inherit]
2  "refresh" (cron) [inherit]
Script override [Enter=done, list, <number>, cancel]: 1
Policy for "capture" (inherit from module) [inherit/isolate/share, Enter=inherit, cancel]: isolate
Script override [Enter=done, list, <number>, cancel]:
```

- **Choices and controls**: `inherit` removes an override, `isolate` writes `isolate_lan: true`, and `share` writes `isolate_lan: false` (explicit picks stay even if matching the parent). Revisit any script to change it; press Enter to keep a script's policy or finish at the selector. Typing `cancel` at an isolation prompt cancels the entire fragment (during argument prompts, `cancel` is a normal value). EOF before completion is an error.
- **Scope**: The module policy applies to **every script in the module**, including unconfirmed ones; manual `script` descriptors still work for unconfirmed scripts. Choosing `share` warns once on first selection and never migrates, merges, or deletes data. `configure` does not read or modify instance config.

For a module named `accounts`, the selections above emit:

```text
module {
  accounts {
    link: 'file:modules/accounts.sgmodule'
    isolate_lan: false
    script {
      name: 'capture'
      isolate_lan: true
    }
  }
}
```

## Module conditions and comments

Supported directives: `#!system`, `#!requirement`, leading `#!REQUIREMENT expression directive` (quote expressions containing spaces), and trailing `#!REQUIREMENT expression` / `//!REQUIREMENT expression`. Expressions support comparisons, `AND`/`OR`/`NOT`, parentheses, and `BEGINSWITH`/`ENDSWITH`/`CONTAINS`/`LIKE`/`MATCHES`.

- **Host environment**: `SYSTEM` is `linux`, `SYSTEM_VERSION` is the kernel version, and `DEVICE_MODEL`, `DEVICE_NAME`, and `LANGUAGE` come from the host. iOS/macOS/tvOS `ONLY` conditions are disabled.
- **Version and unknown variables**: `CORE_VERSION` comparisons are ignored rather than emulating a Surge version — compound expressions keep only the remaining conditions, and version-only expressions evaluate as satisfied (for example, `CORE_VERSION>=20 OR SYSTEM='iOS'` depends solely on `SYSTEM`). Other unknown variables warn and skip the line or module. Unsatisfied modules show status `disabled` without loading dependencies or capture rules.
- **Comments**: Sections support `#`, `;`, and `//` comments; trailing markers must sit outside quotes and be preceded by whitespace:

```ini
[MITM]
hostname = example.com # Host scope
[Rule]
DOMAIN,example.com,DIRECT #!REQUIREMENT SYSTEM='linux'
```

## Host and module scope

Declare target hosts under `[MITM]`, placing `-` exclusions before wildcards (`*`, `?`; first match wins):

```ini
[MITM]
hostname = %APPEND% -private.example.com, *.example.com
```

- **Ports**: Default HTTPS port is 443; specify custom ports with `example.com:8443` or all ports with `example.com:0`. Plaintext HTTP on port 80 is also handled for matching hosts.
- **Per-module isolation**: Each module computes its hostname list independently (`%APPEND%` appends, `%INSERT%` prepends, no marker replaces). Connections match modules using their initial host and port; URL/Host rewrites never activate other modules. Hostname-less modules still execute supported `[Rule]` and `[Host]` entries without a CA. Overlapping modules run in declaration order, with only the first matching script running in each direction.

### DNS Host and IP destination rewrites

Domain and wildcard entries in `[Host]` handle DNS, while literal IP-to-IP entries compile into native destination rules.

#### Domain `[Host]` entries (DNS)

Supports multiple mixed IPv4/IPv6 addresses, `*`/`?`, aliases (with cycle/depth limits; alias replies must match the alias query before rewriting), `server:`, `script:`, and `DOMAIN-SET:`/`RULE-SET:`. First match in module and entry order wins.

- **Static addresses**: Answered for `A`, `AAAA`, and `ANY` queries with a 60-second TTL (other query types get an empty response).
- **Explicit servers**: `server:IP[:port]` redirects the query; multiple plain IP servers race concurrently while keeping capture identity. Encrypted servers require the optional `dns-router` plugin.
- **System resolver (`system`, `syslib`, `force-syslib`)**: On Linux, uses dae's internal Go resolver (`/etc/hosts` and `/etc/resolv.conf`, overridable via [`global.dns_resolver`](dns.md#internal-dns-server-override); no macOS split-DNS or libc-only NSS). Preserves absolute names without appending search domains, and uses the internal DNS Dial service to preserve rcode and authority when Go address lookups cannot distinguish NXDOMAIN from NODATA. Default TTL is 0.
- **Domain/rule sets**: Downloaded via module dependencies and cached by `global.resource_cache`. If a set URL contains `=`, put spaces or tabs around the assignment `=` so it is not confused with query parameters:

```ini
[Host]
DOMAIN-SET:https://lists.example/domains?token=abc = 192.0.2.1
RULE-SET:https://lists.example/rules?token=abc = server:https://dns.example/query?token=def
```

- **DNS scripts**: Receive `$domain` and return one form via `$done({address|addresses|server|servers, ttl?})` (`$done({})` passes to the next handler). Budgets include slot waits; `$httpClient` preserves client routing identity, supports binary bodies, and uses an invocation-scoped connection pool. Default TTL is 0.
- **DNS script caching**: Positive-TTL address answers are cached per **effective scope + script + domain + plugin chain** (up to 4096 entries/instance, using the shared bounded LRU separately from upstream answers). Local and unisolated calls share the local cache; isolated LAN results key by trusted MAC regardless of device IP/port changes. Cache hits return remaining TTL; `unknown` scope or TTL `0` bypasses the cache. Invalidated on expiry or plugin instance/order changes, preserved on routing-only reloads.
- **Proxy interaction**: Domain `[Host]` entries never generate DNAT or expand HTTP capture. `use-local-host-item-for-proxy` (default `false`) controls whether already-captured proxy connections keep the static Host DNS IP; `direct` connections always keep it.

#### Literal IP destination rewrites

```ini
[Host]
192.0.2.1 = 198.51.100.1,198.51.100.2
```

- Host-only modules need neither a CA nor client MITM enablement.
- First match in module and entry order wins, preserving the original port. Multiple targets pick one randomly per connection; UDP pins the target per session and restores reply source addresses.
- Shares destination rules with native [rules / DNAT](../../zh/configuration/destination-rules.md) (native rules precede plugin rules). Only traffic matching the full filter enters userspace, and `block` rules on the rewritten destination still apply.
- Applies to both `direct` and `proxy`, takes precedence over `dial_target_override`, and never affects a proxy server's own address. See [DNS](dns.md) for transparent DNS forwarding and `DomainRegistry`.

### Restricting client sources

`client_source_address` accepts IPv4/IPv6, CIDR, MAC, `all`, and `-` exclusions. Comma-separated entries and repeated fields concatenate in order, with the first match winning (IP and MAC match independently). Clients are denied when omitted or unmatched — enabling everyone requires an explicit `all`:

```text
client_source_address: '-02:00:00:00:00:10,all'
```

You can also toggle **On**, **Off**, or **Router default** (clears override) per device in **HTTPS Modules** on the [management page/API](api.md); device overrides beat config. Enable only devices that trust the CA — dae does not probe trust or fall back to passthrough after TLS errors. Disabled clients pass through normally, and unknown MACs can still match IP/CIDR rules. See the [certificate guide](certificate.md).

## Body rewrites

`[Body Rewrite]` runs regex and `jq` rewrites in order (both inline pairs and successive rules) before passing the result to the script for that direction:

```ini
[Body Rewrite]
http-request ^https://api\.example\.com/ "old" "new"
http-response ^https://api\.example\.com/ "(item)-([0-9]+)" "$1:$2"
http-response-jq ^https://api\.example\.com/ ".enabled = true"
```

- **Regex and `jq` rules**: Use `http-request-jq` for request-side `jq`. Regex bodies must be valid UTF-8 (`^`/`$` match per line; empty replacements allowed). `jq` processes one JSON document; empty output or errors keep the previous step's body. Requests with chunked transfer or `Expect: 100-continue` skip body rewrites. Exceeding read or decompression limits returns `413` for requests and replays original content for responses. Locally synthesized responses skip the response chain.
- **Internal `jq` workers**: Powered by built-in `gojq` in internal worker processes spawned from the dae binary (no external `jq` needed). All Surge instances (including reload overlaps) share at most **4 processes** (1 active task each) and **16 queued tasks**, caching up to 32 compiled expressions per worker (64 KiB max each). After reading the body and acquiring a `max_concurrent_scripts` slot, decoding, queueing, and `jq` execution share `script_timeout`; full queues, timeouts, crashes, or limits preserve the previous body. Cancellation terminates and reaps the worker. Transfers respect `max_body_size` and count against the host shared body budget.
- **cgroup v2 limits for `jq`**: Modules with `jq` rules require a writable cgroup v2 `memory` controller: **128 MiB** `memory.max` per worker, **512 MiB** for the pool. On swap-capable kernels, the worker also requires `memory.swap.max = 0`. Loading verifies limits and compiles expressions inside a constrained worker (failure blocks load; unused `jq` creates no resources). Limits cover parsed/intermediate objects and process overhead (not an instantaneous RSS cap; complex queries or large bodies can still exhaust memory and fall back to the prior body). Workers and cgroups are reclaimed when the last `jq` instance closes.

## Forwarding and protocols

- **Capture and routing order**: Only positive hostname + port candidates enter userspace; actual hostname, exclusions, and client admission decide decryption, while unrelated direct traffic stays in eBPF. Request-routed modules (scripts, URL Rewrite, Map Local) process HTTP first, then route the final destination in order: `destination rules → flow → module pre-matching rejection → explicit dae rules → ordinary module rules → fallback`. A `block` on the original target does not preempt admitted requests, while a `block` on the new target rejects them. Pure inspection preserves the original route; unadmitted clients follow normal routing.
- **Shared routing and pools**: HTTP forwarding and `$httpClient` share request routing. The original host/port uses the intercepted IP (proxy connections apply `dial_target_override`); new targets use the system resolver and evaluate destination/routing rules per address while preserving client source, interface, and policy. Outbound, node, mark, or target changes isolate connection pools. `302`/`307` redirects the client; `reject` and Map Local synthesize local responses.
- **HTTP/1.1, TLS HTTP/2, and HTTP/3 (QUIC v1/v2)**: HTTP/3 automatically reuses the CA, client switch, and hostname scope, decrypting only after a complete ClientHello advertises `h3` in ALPN (other QUIC/UDP passes through). Both client and upstream legs use HTTP/3, supporting multiple connections and reconnects for the same tuple; upstream handshake failures do not auto-retry over TCP. HTTP/3 upstream routing matches UDP rules against the final destination (a `block` prevents upstream dialing while local responses still work).
- **Blocking HTTP/3 for specific domains**: Add a UDP 443 rule near the top of `routing` (whether the client retries over TCP is up to the client):

```text
domain(httpbin.org) && l4proto(udp) && dport(443) -> block
```

- **Protocol and capture boundaries**: Kernel domain capture relies on existing DNS domain-to-IP mappings (no catch-all or port-only capture; connections already in userspace can still use SNI/Host). Unsniffable hosts, ECH, or certificate pinning can fail interception. HTTP/2 and HTTP/3 allow same-port cross-host coalescing while keeping the original ingress target; TLS HTTP/2 returns `421` on `:scheme=http` (see [request scheme](../../zh/design/mitm-http.md#请求-scheme)). HTTP/3 does not support cross-address migration, 0-RTT, or WebTransport/CONNECT-UDP, and retains only same-host/port H3 `Alt-Svc`. WebSocket handling covers only the HTTP/1 handshake.

## Script HTTP requests

`$httpClient` and basic `fetch` share host routing, normal TLS verification, and the shared body budget:

- **Outbound `policy` and `allow_insecure`**: `policy` accepts `DIRECT`, `REJECT`, or any loaded dae outbound group. Preload groups used only by scripts via `http_policies: proxy,api` (groups unreferenced by routing are not loaded otherwise). `policy` overrides only the outbound (keeping destination rules, client identity, and mark across redirects); unknown or unavailable groups fail. `policy-descriptor` returns an error. `$httpClient` `insecure: true` fails by default and is allowed only when `allow_insecure: true` is configured on the instance; it uses isolated TLS connection pools (composable with `policy`) so unverified connections never contaminate verified pools, and does not weaken MITM forwarding, `fetch`, or module downloads (`insecure: false` or omitted always verifies TLS).
- **Downgrade protection**: Automatic redirects reject HTTPS-to-HTTP downgrades at every hop (including HTTP → HTTPS → HTTP), reporting an error to the callback or Promise. Cross-domain redirects, direct HTTP requests, and HTTP-to-HTTPS upgrades are allowed. `auto-redirect: false` and `redirect: "manual"` return the raw 30x response.
- **`fetch` support**: Provides `Headers`, `Request`, `Response`, `text()` / `json()` / `arrayBuffer()` / `bytes()`, cloning, `bodyUsed`, `AbortController`, and `AbortSignal.abort()` / `timeout()` (canceling only that request). Responses are fully buffered; `timeout` (seconds) can tighten the remaining script budget (defaults to remaining budget). Cookies are not sent unless `credentials: "include"` (uses current script's CookieJar); `redirect: "manual"` returns 30x and `"error"` refuses redirects. No streaming bodies, `Blob`/`FormData`, CORS, or cache/origin controls; unsupported options fail.

### Runtime utilities, Web Crypto, and trailers

- **HTTP/2 `trailers`**: `$response` exposes `trailers` (with `h2_trailers` compatibility alias) only when `requires-body=true` and upstream trailers exist; `$httpClient` callback `response` exposes `trailers`/`h2_trailers` when trailers exist, following the default case-insensitive object or `full-header-mode` `{field,value}[]` format. `$done` for `http-response` and synthetic `http-request` `{response}` accepts `trailers` (preferred) or `h2_trailers`: passing empty `{}` or `[]` clears upstream trailers and removes the `Trailer` header, while omitting it preserves upstream trailers.
- **GeoIP and ASN (`$utils`)**: `$utils.geoip(ip)`, `$utils.ipasn(ip)`, and `$utils.ipaso(ip)` use dae's GeoIP/MMDB engine (lazily loaded on first lookup, auto-discovering MMDB files such as `GeoLite2-Country.mmdb`, `Country.mmdb`, `GeoLite2-City.mmdb`, `geoip.mmdb`, `GeoLite2-ASN.mmdb`, and `asn.mmdb` from `DAE_LOCATION_ASSET` and asset directories, falling back to `geoip.dat` for country lookups, and hot-reloaded on daemon reload once loaded). They return uppercase ISO-3166-1 alpha-2 country codes, positive integer ASNs, and AS organization strings respectively, or `null` for non-string, invalid, private/non-public, or unknown IPs or missing databases; non-ISO country tags (such as vendor tags) return `null` from `geoip` without suppressing valid ASN/ASO lookups for public IPs (ASN/ASO require an MMDB). To update an MMDB, write the replacement to a new file in the same directory and rename it over the active path before reloading dae. Keep the old file contents intact until reload releases the memory mapping.
- **Web Crypto (`crypto`)**: Both QuickJS and Node.js expose Go stdlib-backed `crypto.getRandomValues` (integer TypedArrays, max 65536 bytes per call), `crypto.randomUUID`, and Promise-based `crypto.subtle` (`digest`, `importKey` in `raw` format, `sign`, `verify`, `encrypt`, `decrypt` for `SHA-1`/`SHA-256`/`SHA-384`/`SHA-512`, `HMAC`, `AES-GCM`, and `AES-CBC`), bounded by `min(memory_limit / 4, 32 MiB)` per operation.
- **Timers and safe logging**: `setTimeout`/`clearTimeout` and `setInterval`/`clearInterval` (all supporting callback `...args`) share the 64 pending-timer limit per invocation and cancel automatically on `$done()`, timeout, or abort. `console.*` safely serializes circular objects, `BigInt`, `Error`, `Symbol`, `undefined`, and functions without throwing.

```javascript
(async () => {
  const response = await fetch("https://api.example.com/data", { policy: "DIRECT" });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const data = await response.json();
  $persistentStore.write(JSON.stringify(data), "data");
})().catch(console.error).finally(() => $done());
```

## Execution and debug logging

After initialization, each module's load result is logged at `info`. Query live status on demand via the Unix status service (no `api.listen` needed):

```sh
./dae plugins surge status
```

### Status columns and task states

- **Load states**: `disabled` (conditions unsatisfied), `loaded`, `cached` (full module snapshot), or `cached dependencies` (partial dependency fallback). `debug` logs show per-module load progress; failed reloads keep showing the running old instance. Loading successfully does not prove a script matched or ran.
- **Columns**:
  - `MAP` (`host_mappings`): Literal IP mapping count (inspect actual rewrites in `debug` routing logs via `destination_ip`, `destination`, `outbound`).
  - `WARN` (`warnings`): Parse, load, and cache-fallback warning count (full messages print below the table; excludes TLS and script runtime logs).
  - `TASK`: Count of `cron` + `generic` definitions (also included in `SCR`/`scripts`, counted once regardless of scopes; all-zero columns are omitted unless every module is empty, single zeros render as `·`).
- **`Surge tasks` table** (also in `./dae plugins status -v` and JSON `details.modules[].tasks`): Lists one `local` row first for every script, followed by `device MAC …` rows sorted by MAC when isolated. `SCOPE` distinguishes `local`, `device`, and `unknown` (empty MAC never means local; `unknown` is non-executable; JSON sets `scope: "local"|"device"` and device-only `mac`). Columns `SCHEDULE`, `STATE`, `NEXT RUN`, and `LAST RUN` show type, expression, time zone, timeout, state, next run, and latest attempt (`last_trigger`: `cron` or `http-api`, `-` if never run).
- **Task states, results, and outputs**: States are `unavailable` (LAN query failed), `pending`, `ready` (idle `generic`), `scheduled`, `waiting` (slot queue), `running`, `unscheduled` (e.g., Feb 31), and `stopped`. `last_result` is `success` (`$done` called, not a guarantee of business success), `failed`, or `skipped` (overlap, revoked device, or pre-run query failure; metrics still count skipped when JS never ran). `last_error` reports categories (`timeout`, `canceled`, `error`, `device_disabled`, `device_query_failed`; details are in logs). For successful `generic` runs, string or JSON-serialized `$done(value)` results are retained in `last_output` up to 4096 UTF-8 bytes (`last_output_truncated: true` when shortened) and displayed safely (stripping terminal control characters while preserving line breaks) under `Surge task outputs` in `dae plugins surge status` and `dae plugins status -v` (omitted for `cron`; preserved when a reload reuses the existing plugin instance, and cleared on next start, failure, skip, or when the instance is rebuilt).
- **LAN discovery lifecycle**: Refreshes at startup, cron ticks, and explicit-MAC manual triggers (at most one async auto-query in flight; local tasks never wait; `status`/`list` read snapshots with no discovery I/O; eligibility is always rechecked before running). Discovery failures never block local runs or dispatch stale LAN targets: known idle device rows show `unavailable/device_query_failed` (or module warnings when no rows exist), while running tasks keep real state. A per-task timeout/cancel during recheck marks only that task `failed/timeout` or `failed/canceled`; canceled manual admission and shutdown are not discovery failures. Recovery clears warnings without wiping history; confirmed-removed idle devices drop from the list. Skipped entirely when all scripts disable isolation.

### Log levels, script parameters, and trace events

```sh
journalctl -u dae -f -o cat
```

- **Log levels**: `debug` covers download routing, client bypasses, and individual request failures; `trace` logs automatic execution steps; `warn` logs degraded behavior (original-content fallback, limit skips; normal cancellation and script aborts do not warn). `console.*` preserves level (`log` → `info`) and `$notification.post` logs at `info`. `global.log_level` filters logs without affecting recent-notification records.
- **Script parameters**: `enable=false` skips loading/execution; `full-header-mode=true` passes header arrays to keep duplicates; `debug=true` rereads local scripts before each run (normal failure behavior on read error; no Surge request-notes UI); `img-url` and `wake-system` are ignored and logged only at `trace`. Unknown parameters warn; invalid values for supported parameters fail loading.

| Log event | Meaning |
| --- | --- |
| `upstream_dial` | Actual outbound, node, mark, and destination for HTTP forwarding, script requests, or downloads (`source` included for client traffic) |
| `mitm_bypass` | Host matched, but client MITM is disabled |
| `request_begin` → `script_match` → `script_start` → `script_end` | Request ingress, match, execution, and outcome |
| `*_rewrite_match` / `map_local_match` | Static rule matched |
| `request_failed` | Surge request processing failed |
| `task_start` / `task_end` | `cron`/`generic` start and end (module, script, type, result, duration) |

At `trace`, events carry a structured `event` field correlated by `connection_id` and `request_id`. `scope` reports effective scope (shared LAN shows `local`, MAC only on `device`). If `request_begin` is missing, check client enablement, hostname, TCP/QUIC, TLS trust, domain verification, and interface binding in order. Automatic events never log URL paths, queries, auth headers, or bodies (script `console.*` output is not filtered).

### Recent notifications

In addition to `info` logging, `$notification.post(title, subtitle, body)` retains notifications in instance memory for HTTP, DNS, `cron`, and `generic` scripts (ordinary `console.log` is excluded):

- **Retention and eviction**: Up to **50 notifications per `(scope, mac, module, script, script_type)`**, sharing a **1 MiB conservative JSON budget per instance** (counting scope/MAC bytes and worst-case escaping). When over budget, the oldest record in the longest group is evicted first (ties evict the oldest record overall), so groups may hold fewer than 50 records. `scope` is explicitly `local`, `device`, or `unknown` (effective scope — shared LAN shows `local`, never mixing `local` and `unknown`). MACs are not Prometheus labels.
- **Viewing**: Text output under `Recent Surge notifications` shows the **latest 3 per scope and script** (newest first, noting hidden count); `--verbose` (`-v`) and `dae plugins status -v` show all retained entries. `--json` returns all entries in `details.notifications` (also at `plugins[].details.notifications` in `GET /api/status`, omitted when empty):

```sh
dae plugins surge status --instance surge
dae plugins surge status --instance surge --verbose
dae plugins surge status --instance surge --json
dae plugins status -v
```

```json
{
  "id": 3,
  "created_at": "2026-09-29T09:05:00+08:00",
  "module": "cron_demo",
  "scope": "device",
  "mac": "02:00:00:00:00:50",
  "script": "demo.cron",
  "script_type": "cron",
  "title": "Task completed",
  "subtitle": "Demo notification",
  "body": "This run has completed"
}
```

- **Limits and sanitization**: `id` increments per instance, is preserved when a reload reuses the existing plugin instance, clears when the instance is rebuilt or restarted, and is never written to `$persistentStore`. Module name, script name, title, and subtitle cap at 1024 UTF-8 bytes each; body caps at 4096 bytes (truncated on character boundaries with `truncated: true`). Posted notifications stay even if the script fails later. CLI strips terminal control characters while JSON keeps raw text (preserving line breaks); access uses standard admin status permissions. Extra notification options are ignored; no OS popup or push notification is sent.

## Scheduled cron scripts

Example module `modules/cron-demo.sgmodule` and sibling `cron.js`:

```ini
[Script]
demo.cron = type=cron,cronexp="5 9 * * *",script-path=cron.js
```

```javascript
console.log("Cron demo: " + $cronexp);
$done();
```

Register it in your Surge instance's `module` block:

```text
cron_demo: 'file:modules/cron-demo.sgmodule'
```

- **Schedule syntax**: `cronexp` is required — 5 fields (`min hour dom mon dow`) or 6 fields (leading `sec`). Supports `*`, lists, ranges, steps, and English month/weekday names (`0–6`, Sunday = `0`). Runs in the **daemon's local time zone** (not the client device's), e.g., `5 9 * * *` daily at 09:05 or `*/10 * * * * *` every 10 seconds.
- **Execution scopes**: Next future run is scheduled after plugin activation (no run during preparation, no startup catch-up). Each occurrence runs **once locally**, plus once per **currently MITM-enabled LAN device MAC** when isolation is enabled (shared scripts run once locally only). LAN targets require host MITM enabled and a ready CA; local execution does not depend on device services, LAN targets, MITM, or CA.
- **Device candidate discovery**: Candidates come from MACs in the current MITM policy, published routing and its referenced clientsets, and the LAN neighbor table (never from script storage or traffic stats). Unreferenced offline clientset members used only for ipset/nftset export are not candidates. IP-less candidates run only if eligibility does not depend on an IP; an explicit MAC or device override `On` does not require the device to be online. `all` and CIDR enumerate only host-known LAN devices and never trigger active scanning; explicit device `Off` overrides config.
- **Coalescing, budgets, and reload**: While automatic discovery is in flight, each script keeps at most one pending LAN run (repeated ticks coalesce as `skipped`; later scripts trigger a fresh query). Missed ticks during execution trigger at most once per scope before scheduling the next future run. Overlapping scheduled triggers for the same task and scope are `skipped`; manual triggers return a conflict. All tasks share `max_concurrent_scripts` (no priority slots for local). Budgets start at admission (including slot wait, eligibility recheck, JS, and HTTP, excluding earlier bulk discovery) using `timeout` or `script_timeout`. Reloads that reuse an unchanged plugin instance preserve tasks and counts; rebuilding or stopping the instance cancels old tasks, discovery, and HTTP requests and waits for cleanup, while a rebuilt instance reschedules and resets history/counts.
- **Runtime environment**: Exposes `$script.type = "cron"`, `$cronexp`, and `$argument` (no `$request`/`$response`). Scripts must call `$done()` (return value ignored). Shares `$persistentStore` per instance and effective scope (`store: false` disables persistence). Background `$httpClient` uses daemon routing (selected MAC determines state ownership only, not network source). Cron-only modules need no MITM hostname or capture rules (LAN Cookie capture still requires hostname, CA trust, device enablement, and DNS mapping). Output goes to daemon logs and [recent notifications](#recent-notifications).

## Manual generic scripts

`generic` scripts have no automatic trigger and run only on demand via CLI or API. Omitting `type` defaults to `generic` (name and `script-path` are still required; enabled `cron`/`generic` names must be unique per module).

Example `modules/tools.sgmodule` and sibling `tool.js`:

```ini
[Script]
demo.tool = type=generic,script-path=tool.js,argument=hello,timeout=10
```

```javascript
$notification.post("Generic demo", $argument, "Triggered by " + $trigger);
$done();
```

Add `tools: 'file:modules/tools.sgmodule'`, reload, and run locally with `dae plugins surge run demo.tool --instance surge --module tools`.

- **Runtime**: Provides `$script.type = "generic"`, `$trigger = "http-api"`, and `$argument` in a fresh VM per run. Scripts must call `$done()` (omitting it waits for timeout). On success, a string or `JSON.stringify`-serializable value passed to `$done(value)` is retained in task status `last_output` up to 4096 UTF-8 bytes (truncated on character boundaries with `last_output_truncated: true`) and displayed in `/api/status` and under `Surge task outputs` in `dae plugins surge status` / `dae plugins status -v`; `undefined` and non-serializable values record no output, and output is preserved when a reload reuses the existing plugin instance and clears on next start, failure, skip, or when the instance is rebuilt. `scripts/run` still returns `202` asynchronously without waiting for output.
- **Shared executor**: Shares the background executor, effective-scope store and notifications, daemon-routed HTTP client, and `max_concurrent_scripts` slots (timeout includes queueing) with `cron`. Duplicate triggers while waiting/running in the same scope are rejected. Local targets stay `ready` after activation (independent of MITM, CA, or device services); isolated device targets require current MITM eligibility. Stopping or rebuilding the instance cancels and cleans up (unchanged instances keep state across reload). Generic-only modules need no MITM hostname or capture rules.

## Manual triggers

List runnable `cron` and `generic` scripts on a running daemon, then invoke one by its `SCRIPT` name:

```sh
dae plugins surge list
dae plugins surge list --instance surge --module cron_demo
dae plugins surge list --json
dae plugins surge run demo.cron --instance surge --module cron_demo
dae plugins surge run demo.tool --instance surge --module tools
dae plugins surge run demo.tool --instance surge --module tools --mac 02:00:00:00:00:50
dae plugins surge status --instance surge
```

- **`list`**: Reads the loaded `cron`/`generic` snapshot (HTTP and DNS scripts are excluded), showing instance, module, script name, scope/MAC, type, status, and cron expression. Supports `--instance` and `--module` filters; `--json` returns a flat array (`[]` when empty). Every script has a local row (multiple scope rows for one definition do not create name ambiguity). Waiting/running tasks and `unscheduled` cron tasks remain listed (`unscheduled` cron tasks can still run manually). Quote names with spaces, e.g., `run 'Demo task'`.
- **`run`**: Omit `--module` if unique in the instance, and `--instance` if globally unique. **Omitting `--mac` always runs once locally** (never auto-picks a sole LAN device). `--mac` is valid only for isolated scripts on a currently MITM-enabled device — passing a MAC on a non-isolated script returns `400` instead of silently running locally. Returns the effective scope (`status.scope`, plus `status.mac` for device scope in `--json`) and `run` number (matches `runs` in that scope for the current instance lifecycle). Execution continues in the daemon, does not alter cron schedules, and injects `$trigger = "http-api"` (not injected on scheduled runs).

### Administrative HTTP API

Endpoint: `POST /api/plugins/{instanceID}/actions/scripts/run` (requires admin auth and `X-Dae-API: 1`; no script text or argument overrides).

- Local body: `{"module":"tools","script":"demo.tool"}`
- Device body: add `"mac":"02:00:00:00:00:50"`

| Status | Meaning |
| --- | --- |
| `202` | Accepted; task continues in the daemon worker even if the HTTP request finishes or disconnects |
| `400` | Ambiguous name, invalid MAC, or MAC supplied for a non-isolated script |
| `404` | Missing instance or script |
| `409` | Device disabled, or same task already waiting/running in the same scope |
| `503` | Inactive/stopped worker, unavailable device discovery, or canceled/timed-out device admission query |

Device admission queries respect request cancellation, worker shutdown, and the host drain deadline, with an independent timeout equal to the script's `timeout` (or `script_timeout`). Admission queries do not count toward `runs`, execution history, or the post-admission execution budget.

## Example

Copy [`demo.sgmodule`](../../../examples/surge/demo.sgmodule), [`request.js`](../../../examples/surge/request.js), and [`response.js`](../../../examples/surge/response.js) to `/var/lib/dae/modules/` and use the first configuration example above. From a client that trusts the CA, open `https://httpbin.org/get`: the request gains `X-Dae-Runtime` and the response gains `dae.runtime` (`quickjs` or `nodejs` per build backend). Visit `/dae-redirect` to test a `302` redirect.

See [supported features](../../zh/configuration/surge-module-support.md) for full API coverage, behavior differences, and limitations.
