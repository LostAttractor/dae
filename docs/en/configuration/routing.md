# Routing

The `routing` section decides which outbound handles each connection. To override the dialed IP using the same filter syntax, configure policy-local [`rules` / DNAT](../../zh/configuration/destination-rules.md) (Chinese guide) instead — `dnat` is not a routing outbound.

## Outbound targets and proxy paths

A routing target can be a built-in outbound (`direct`, `block`), a group, or a uniquely named node. Quote a target name when it contains spaces, non-ASCII characters, or matches a reserved keyword (`must`, `dnat`, `bump`). Rule parameters follow the name directly:

```shell
domain(full: special.example) -> 'Hong Kong 01'(skip_while_noalive)
fallback: 'Hong Kong 01'(mark: 0x800)
```

Each node entry holds a single share link. To build multi-hop proxy chains, compose stages inside a `group`.

### Declaring proxy paths

Each statement in a `group` declares an independent candidate path. Chain stages with `->` in physical order from client to destination:

```text
path  := stage ("->" stage)*
stage := "filter:" filter-expression annotation?
       | node(name) annotation?
       | group(name) annotation?
```

```shell
group {
    relay {
        filter: name(relay-node)
    }

    proxy_jp {
        # Single-hop candidate.
        filter: name(lightsail) [priority: 1]

        # Multi-hop proxy chain built with inline filters.
        filter: name(lightsail) -> filter: subtag(flowercloud) && name(keyword: 'Japan')

        # Reuse a policyless group as a stage.
        group(relay) -> filter: subtag(exit) [add_latency: 20ms]
        policy: min_moving_avg
    }
}
```

How stages and groups behave:

| Construct | Behavior |
| --- | --- |
| Group with `policy` | Selects among all expanded complete paths. |
| Group without `policy` | Reusable template for `group(name)`. Can also be routed to directly if it expands to exactly one path. |
| `filter: ...` | Expands to all matching nodes from the node pool. Multiple stages form a Cartesian product. |
| `node(name)` | References one original node strictly; fails if missing or duplicated. |
| `group(name)` (standalone stage) | Strictly references a policyless group and contributes all of its paths. |
| `filter: group(name)` | Imports complete candidate paths from a group (with or without `policy`) for further filtering with `&&`. |
| Empty group (no paths/filters) | Selects the unique same-name node if one exists, otherwise all nodes as single-hop candidates. Duplicate same-name nodes are ambiguous. |

### Same-name groups and path reuse

When a group and a node share the same name, `routing` always selects the group, regardless of how many paths it has. The original node stays in the node pool, so `filter: name(name)` and `node(name)` still refer to it. This lets you attach group options or combine single-hop and chained paths without changing routing rules:

```shell
node { foo: 'socks5://proxy.example:1080' }
group { foo { check_async: true } }
routing { fallback: foo }
```

```shell
group {
    lightsail {
        filter: subtag(flowercloud) && name(keyword: 'Japan') -> filter: name(lightsail)
        filter: name(lightsail)
        filter: name(lightsail) [interface: cu, priority: 1]
        policy: min_moving_avg
    }

    # Reuse expanded paths from lightsail and keep only those containing "Japan".
    lightsail_jp {
        filter: group(lightsail) && name(keyword: 'Japan')
        policy: min_moving_avg
    }
}
routing { fallback: lightsail }
```

In the example above (assuming the node pool has `lightsail` and subscription `flowercloud`, and the host has interface `cu`), `lightsail` combines chained Japanese entry hops with two single-hop candidates (one bound to `cu` with `priority: 1`). A policyless routing group still cannot expand to multiple paths, and directly routing to duplicate node names without a same-name group remains ambiguous.

Rules for `filter: group(name)`:

- **Path preservation**: Imports every candidate path from the source group, keeping path order, duplicates, chains, and annotations. Reference-site `priority` and `add_latency` add on top; entry options follow the usual merge and conflict checks.
- **Whole-chain matching**: `name()`, `link()`, and `protocol()` match the original values joined with ` -> ` (excluding display labels like interface, mark, or IPv4/IPv6). For example, `name('Japan 01 -> lightsail')` matches that chain, while `name(lightsail)` matches only the single-hop candidate. `keyword`, `regex`, and `!name(...)` apply to this full string.
- **Other predicates**: `subtag()` matches the exit (terminal) node's subscription tag. `ipversion()` constrains the entry hop and intersects with the source path's family restrictions.
- **Composition limits**: Each filter stage allows one `group(name)` with an exact name (`!group(...)` is not supported); write separate filter statements to combine groups. Forward references, nesting, and further `->` chaining are supported. Missing groups and cycles fail validation even if other predicates match nothing.
- **No runtime inheritance**: Only candidate paths are imported. The receiving group uses its own policy, checks, and selection state. A group referenced only by filters gets no runtime outbound, health checks, or selector API entry.

### Expansion order and path limits

Expansion is statement-major, then terminal-major within each Cartesian chain. For `entry-1`, `entry-2` followed by `exit-1`, `exit-2`, the order is:

1. `entry-1 -> exit-1`
2. `entry-2 -> exit-1`
3. `entry-1 -> exit-2`
4. `entry-2 -> exit-2`

`fixed(n)` indexes this stable complete-path list. Identical physical paths declared in separate statements remain distinct candidates.

| Resource | Limit |
| --- | --- |
| Hops per path | 16 |
| Expanded paths per routed target | 4,096 |
| Materialized paths per configuration | 16,384 |

### Shared health checks, capabilities, and startup

Within one running configuration, candidates share their connection pool, connectivity worker, and recovery state when all of the following match: complete proxy chain, node connection settings, entry interface / effective mark / address family, global transport options, and `udp_check_dns`, `check_interval`, `check_interval_max`.

Each group keeps its own `policy`, `priority`, `add_latency`, latency calculation, `check_tolerance`, traffic counters, candidate IDs, and manual selection. Shared node health therefore does not mean identical group availability.

- **Shared lifecycle**: Automatic monitoring stays active as long as any group needs the path. Manual checks coalesce per shared path and report to all referencing groups. When the last group releases the path, its worker stops while existing connections drain normally. Reload preparation uses an isolated runtime.
- **Startup and tiers**: `priority` and `add_latency` sum across path stages. Automatic policies probe candidates in degradation/priority tiers and release startup wait as soon as an alive path is picked or the bounded round finishes (`fixed(n)` waits only for index `n`). The global startup fallback deadline is 60 seconds. Use `policy: failover` for event-driven replacement; see [automatic outbound selection](outbound-selection.md) for details.
- **Capabilities and representative probe**: Supported network modes (`tcp6`, `tcp4`, `udp6`, `udp4`) are learned facts that survive failures until a reload relearns them without taking working modes out of service. To avoid multiplying probe connections across every stack, each path picks one representative probe — the first supported, non-failing mode in `tcp6 → tcp4 → udp6 → udp4` order — for routine health checks, recovery observation, and post-switch verification (routine checks also retry failing modes). If the protocol rejects the representative, the next supported mode takes over immediately without counting as a failure. A confirmed representative failure marks that mode failing and takes the path offline immediately; recovery probes every supported mode and promotes the first responder in representative order. Note that an isolated failure in a non-representative mode or a specific destination may go undetected. See [outbound connectivity design](../../zh/design/outbound-connectivity.md) (Chinese) for the full state model.
- **Tolerance on startup and new modes**: Latency selection ignores `check_tolerance` until startup completes and once per newly confirmed mode so late-discovered support can correct selection for new connections. Existing connections stay on their current outbound.

### Skipping unavailable groups and async checks

Set `skip_while_noalive: true` on a group to make ordinary routes fall through to later rules whenever that group is unavailable (default: `false`).

```shell
group { game_proxy { policy: failover skip_while_noalive: true } }
routing {
    dport(443) -> game_proxy(skip_while_noalive: false)
    dport(80) -> game_proxy
    fallback: block
}
```

When `game_proxy` is unavailable, port 80 falls through to `block`, while port 443 still selects `game_proxy` and follows `no_connectivity_behavior`.

- **Scope**: Applies to ordinary routes, rule sets, and plugin-added routes. Never applies to `fallback` or to paths imported via `group(name)`. Watch your subsequent rules carefully — a later `direct` rule will send skipped traffic direct.
- **`check_async`**: Setting `check_async: true` prevents initial group checks from blocking startup. It defaults to `true` when every active reference skips the group on unavailability, and `false` if any non-skipping route, `fallback`, or plugin requires it. Explicit `check_async` overrides the default. Directly routed nodes follow the same rule; template-only groups cannot set it, and `group(name)` does not inherit it.
- **Lazy instantiation**: Only groups and direct nodes referenced by the default policy, interface-bound policies, their included `rule_set`s, or plugin routes are instantiated at runtime. Unused definitions are validated but have no runtime outbound, probes, or status/selector API entries. Saved manual selector choices are kept across reloads for reactivation.

### Entry mark, interface and address family

You can pin the entry socket's `SO_MARK`, outbound device, and IP family on the first stage of a path:

```shell
group {
    proxy {
        filter: subtag(my_sub) [mark: 0x20, interface: wan0]
        policy: min_moving_avg
    }
    ipv4_only {
        filter: subtag(my_sub) && ipversion(4) [interface: wan1]
        policy: min_moving_avg
    }
    chain {
        filter: name(entry) && ipversion(6) [mark: 0x30, interface: wan0] -> node(exit)
        policy: min_moving_avg
    }
}
```

| Option | Behavior and constraints |
| --- | --- |
| `mark` | Sets `SO_MARK` on the entry socket (decimal or hex uint32). Cannot set the reserved TPROXY bit `0x08000000` or equal the internal DNS reply mark `0x20000000` (same limits apply to `global.so_mark_from_dae`). Omitting it inherits `global.so_mark_from_dae`; `mark: 0` sets zero explicitly. Independent of routing-rule `mark`. |
| `interface` | Binds entry sockets with `SO_BINDTODEVICE` for TCP, UDP, QUIC, probes, reconnects, and external bootstrap DNS (including TCP DNS retry). Loopback DNS (`127.0.0.1`, `127.0.0.53`, `::1`, from system DNS or `global.dns_resolver`) skips interface binding while keeping `mark`. Checked before candidate creation; runtime bind failures are retried by health checks. |
| `ipversion(4)` / `ipversion(6)` | Restricts the entry proxy connection's IP family (`ipversion(4, 6)` allows both; supports `!` and `&&`). Does not restrict DNS transport, destination IP family, TLS SNI, or HTTP Host. |

All three options apply only to the **first physical stage** (including after `group(name)` expansion). `mark` and `interface` may also be attached to an entry `node(name)` or `group(name)` reference. Conflicting nested annotations or settings on later stages are rejected.

**Dual-stack discovery and family expansion**:

- At startup and reload, each entry is resolved via its configured bootstrap DNS transport. After a successful lookup, dae creates candidates for families with an address and a valid local route and source address for the configured interface and mark.
- A failed DNS lookup keeps one candidate for connectivity checks to retry. A single allowed family stays pinned. With both allowed, dialing chooses the family (`egress.ipversion: 0`). The retry candidates follow the discovered candidates in the expanded list.
- A hostname splits into two candidates (IPv4 first, then IPv6) only when both families pass. A-only nodes, IPv4-only hosts/interfaces, and link-local-only IPv6 interfaces do not get empty IPv6 placeholders. Literal IPs undergo the same local route check.
- Each family candidate has its own health, latency, stats, and connection pool (multiple IPs of the same family belong to one candidate). Reload to rediscover families after DNS or network changes.
- Family expansion happens after logical path expansion and counts toward the path limits. `fixed(n)` and `selector(n)` index this expanded list; use `ipversion()` to pin a family.
- A directly routed node or policyless single logical path defaults to `min_moving_avg` across its family variants (an explicit `policy` always wins).
- Status and selector APIs expose `egress` (`ipversion`, effective `mark`, optional `interface`). Display names show IPv4/IPv6 labels only when a dual-stack path splits. Candidate IDs include family and entry options and stay stable across DNS changes and reordering.

## Rule sets, routing policies and interface bindings

Use `rule_set` to define reusable rule fragments, `policy` to define complete policies with a `fallback`, and `default` / `interface` to assign policies to traffic:

```shell
routing {
    rule_set {
        local {
            dip(geoip:private) -> direct
        }
        china {
            dip(geoip:cn) -> direct
            domain(geosite:cn) -> direct
        }
    }
    policy {
        main {
            use: local, china
            fallback: proxy
        }
        lan {
            use: local
            fallback: direct
        }
    }
    default: main
    interface {
        br-lan: lan
        eth1: lan
        wg0: main
    }
}
```

Key rules:

- **`use` composition**: `use: local, china` inserts both fragments in order. Rules and `use` statements can be interleaved. Fragments can reference other fragments, but cannot reference policies or form cycles.
- **Fragments vs policies**: Fragments hold only rules and `use` statements, never a `fallback`. Each policy must declare exactly one `fallback`, which always runs last regardless of where it is written.
- **Policy selection**: `default: main` handles traffic without an interface binding. Each `interface` entry maps one exact device name (no wildcards; quote special names like `"foo,bar": lan`) to a named policy. Each interface may appear only once, though multiple interfaces and `default` can share one policy (compiled once). Interface recreation updates the ifindex automatically.
- **Independence and capture**: Policies do not inherit from `default`. Interface bindings select policy-local DNAT, flow controls, and outbound rules, but do not capture traffic on their own — configure `global.lan_interface` / `global.wan_interface` separately. Inside rules, `interface(name)` remains available.
- **Namespaces**: Policy names and fragment names live in separate namespaces. Undefined references, duplicates, and cycles are rejected.

If you only need a single default policy, write rules, `use`, an optional `rules {}`, and `fallback` directly inside `routing` (an anonymous default policy):

```shell
routing {
    rule_set {
        local { dip(geoip:private) -> direct }
    }
    use: local
    fallback: proxy
}
```

An anonymous default policy can coexist with `rule_set`, named `policy`, and `interface`, but cannot be combined with `default: policy_name`.

### Shared conditions on rule fragments

Use `condition -> use(fragment)` to guard an entire fragment with a common entry predicate:

```shell
routing {
    rule_set {
        office {
            domain(suffix: corp.example) -> proxy
            dip(10.20.0.0/16) -> proxy
            dport(853) -> block
        }
        tcp_office {
            l4proto(tcp) -> use(office)
        }
    }

    sip(192.168.10.0/24) -> use(tcp_office)
    fallback: direct
}
```

Here every rule in `office` requires `sip(192.168.10.0/24)`, `l4proto(tcp)`, and its own predicate. If the entry condition fails or nothing in the fragment matches, evaluation continues after the `use` line.

- **Predicates**: All routing predicates work (`client()`, `interface()`, `domain()`, `!`, `&&`, multi-value lists). `condition -> use(a, b)` applies the condition to `a` then `b`; `use: a, b` stays unconditional.
- **Nesting**: Works in anonymous default policies, named policies, `rules {}`, and fragments. Nested conditions are ANDed; repeated functions intersect (outer `dport(80,443)` plus inner `dport(443,853)` matches only `443`).
- **Execution and semantics**: Both kernel and userspace evaluate the entry condition once and skip the whole fragment on a definite miss. DNAT capture and `must`/`bump` check their entry conditions in their respective phases. `domain()` keeps normal DNS-mapping and negation semantics (no extra capture to sniff SNI/Host).
- **Syntax edge cases**: Outbounds, marks, `skip_while_noalive`, and `fallback` behave as usual; a conditional `use` cannot be a `fallback`. `use(...)` only accepts fragment names — if an outbound is named `use` and takes parameters, quote it as `'use'(mark: 0x800)` (bare `-> use` still selects the outbound).
- **Compilation and export**: Export preserves conditions and references. Shared fragments reuse compiled bodies, and identical normalized conditions share entry checks. Bodies, entry conditions, and policy execution lengths count toward routing limits (`MaxMatchSetLen` bounds fragment/condition combinations).

### Splitting policies across files

Use `include` to split fragments, policies, and bindings across files, keeping a `routing { ... }` wrapper in each file. Declare each named fragment and policy once; references may precede declarations, and rule/`use` order (not file order) sets execution order. Export preserves references and rule order, placing `fallback` last. See [separate configuration files](separate-config.md) for a full example.

| Routing resource | Limit |
| --- | --- |
| Fragments and policies combined | 1,024 |
| Source rules and `use` statements | 65,536 |
| Interface bindings | 256 |
| Reference nesting depth | 64 |
| Shared physical rule pool / per-policy execution length | `MaxMatchSetLen` (default: 1,024) |

Unused definitions are validated but consume neither the active kernel rule pool nor interface listeners.

### Policy flow rules and global plugin capture

Handwritten `dnat`, `must`, and `bump` belong in a policy's `rules {}` and apply only to that policy. Flow fragments and outbound fragments share the `routing.rule_set` namespace but cannot mix action types or cross stages (empty fragments work in either). MITM, Surge Host, and plugin routes keep global scope; omitting `rules {}` does not disable automatic DNS interception.

Traffic is evaluated in this fixed order (independent of where `rules {}` appears in the policy):

1. Local API bypass
2. Selected-policy DNAT, plugin Host, and request-routing HTTP capture
3. Selected-policy `must` / `bump` controls and pure MITM capture
4. Module `pre-matching` rules
5. User policy rules
6. Ordinary module rules
7. Policy `fallback`

Key runtime semantics:

- **Target rewriting and early handoff**: DNAT matches the original destination; `must`/`bump` and outbound rules evaluate the effective (rewritten) destination while keeping client identity, interface, process, policy, and Host/SNI. DNAT/Host hits and request-routing HTTP scopes (Surge scripts, URL Rewrite, Map Local) hand off to userspace early so an old-target `block` does not preempt a rewrite (a final-target `block` still rejects it). Pure MITM keeps a valid kernel route. Deferred requests are planned before pool lookup, with pools isolated by effective address, node, outbound, mark, and TLS authority; local responses need no upstream.
- **No widened capture**: Missing DNS mappings never broaden capture, and unrelated `direct` traffic stays in the kernel. Exact userspace destination matching uses no kernel instruction slots; identical domain and static IP predicates are shared across stages.
- **Generations and UDP lifetimes**: Policy IDs are scoped to a configuration generation (shared by `default` and interfaces pointing to the same policy), and DNS relay coalescing includes policy ID. UDP lifetimes are keyed by source IP and port: an active source keeps its initial policy and route across binding/default/interface changes until the lifetime ends.
- **UDP resource limits**: Each retained UDP source allows up to 64 forwarding sockets, 256 destination-cache entries, and 256 domain-activity keys (idle children and cache entries reclaim after ~1 minute without changing the source's route or node; DNAT stays stable across eviction, and distinct original targets rewritten to one destination keep separate reply paths). Daemon-wide caps are 4,096 source lifetimes and 2,048 packet resources (shared with protocol-internal fixed-target streams); closing resources hold their permits until cleanup finishes, and excess new resources are rejected while existing flows keep working.

## Manual selection and client sets

`policy: selector` enables manual node selection (defaulting to index `0`; use `selector(n)` for another default). `client(name)` matches a MAC set that devices can join via the web UI or API. See [page and API configuration](api.md).

## Fragmented TCP/UDP

dae supports fragmented TCP and UDP only on an unmarked direct, unmarked pass-through, or trusted control-plane path. Pass-through covers established inbound UDP flows and outbounds whose connectivity state is unavailable.

- Non-initial fragments are never parsed as transport headers.
- If routing picks a proxy, `block`, or `direct(mark: ...)`, dae drops the initial fragment so the packet cannot reassemble over a different path.
- If proxied traffic suffers from IP fragmentation, lower the application or tunnel MTU instead.

## Examples

`geoip.dat` and `geosite.dat` are loaded on demand only when referenced by rules (including named rule sets, policies, and plugin rules). Plain IP/CIDR, domain, and port rules do not require them; `ext:` and `mmdb:` read only their specified files. A missing or invalid referenced file fails rule preparation.

```shell
### Built-in outbounds: block, direct
# Flow controls must and bump are configured in the current policy's rules {}.

### fallback outbound
# If no rule matches, traffic will go through the outbound defined by fallback.
# fallback: my_group

### Domain rule
domain(suffix: v2raya.org) -> my_group  # equals to domain(v2raya.org) -> my_group
domain(full: dns.google) -> my_group
domain(keyword: facebook) -> my_group
domain(regex: '\.goo.*\.com$') -> my_group
domain(geosite:category-ads) -> block
domain(geosite:cn)->direct

### Dest IP rule
dip(8.8.8.8) -> direct
dip(101.97.0.0/16) -> direct
dip(geoip:private) -> direct

### Source IP rule
sip(192.168.0.0/24) -> my_group
sip(192.168.50.0/24) -> direct

### Dest port rule
dport(80) -> direct
dport(10080-30000) -> direct

### Source port rule
sport(38563) -> direct
sport(10080-30000) -> direct

### Level 4 protocol rule:
l4proto(tcp) -> my_group
l4proto(udp) -> direct

### IP version rule:
ipversion(4) -> block
ipversion(6) -> ipv6_group

### Source MAC rule
mac('02:42:ac:11:00:02') -> direct

### Process Name rule (only support localhost process when binding to WAN)
pname(curl) -> direct

### DSCP rule (match DSCP; is useful for BT bypass). See https://github.com/daeuniverse/dae/discussions/295
dscp(0x4) -> direct

### Ingress interface rule
interface(br-lan) -> direct

### Multiple domains rule
domain(keyword: google, suffix: www.twitter.com, suffix: v2raya.org) -> my_group
### Multiple IP rule
dip(geoip:cn, geoip:private) -> direct
dip(9.9.9.9, 223.5.5.5) -> direct
sip(192.168.0.6, 192.168.0.10, 192.168.0.15) -> direct

### 'And' rule
dip(geoip:cn) && dport(80) -> direct
dip(8.8.8.8) && l4proto(tcp) && dport(1-1023, 8443) -> my_group
dip(1.1.1.1) && sip(10.0.0.1, 172.20.0.0/16) -> direct

### 'Not' rule
!domain(geosite:google-scholar,
        geosite:category-scholar-!cn,
        geosite:category-scholar-cn
    ) -> my_group

### Little more complex rule
domain(geosite:geolocation-!cn) &&
    !domain(geosite:google-scholar,
            geosite:category-scholar-!cn,
            geosite:category-scholar-cn
        ) -> my_group

### Customized DAT file
domain(ext:"yourdatfile.dat:yourtag")->direct
dip(ext:"yourdatfile.dat:yourtag")->direct

### Set fwmark
# Mark is useful when you want to redirect traffic to specific interface (such as wireguard) or for other advanced uses.

# An example of redirecting Disney traffic to wg0 is given here.
# You need set ip rule and ip table like this:
# 1. Set all traffic with mark 0x800/0x800 to use route table 1145:
# >> ip rule add fwmark 0x800/0x800 table 1145
# >> ip -6 rule add fwmark 0x800/0x800 table 1145
# 2. Set default route of route table 1145:
# >> ip route add default dev wg0 scope global table 1145
# >> ip -6 route add default dev wg0 scope global table 1145
# Notice that interface wg0, mark 0x800, table 1145 can be set by preferences, but cannot conflict.
# 3. Set routing rules in dae config file.
domain(geosite:disney) -> direct(mark: 0x800)

### Skip rules while the target group is not alive
# If "skip_while_noalive" is enabled on a rule or inherited from its group, it only applies while the target
# group is available. When the group is unavailable, the rule is treated as not hit
# and routing falls through to the following rules (and finally the fallback).
# This is useful when you prefer a specific egress for specific traffic, but do not
# require it: on failure the traffic transparently degrades to the general rules.
# It can be written as a bare parameter or with an explicit value:
domain(geosite:category-games) -> game_proxy(skip_while_noalive)
domain(geosite:category-games) -> game_proxy(skip_while_noalive: true)
# Notes:
# - A target published as unavailable for the flow's protocol and IP family is skipped immediately, including while it elects a node and when
#   reroute_mode is "while_possible". Rules with skipping disabled still degrade by
#   no_connectivity_behavior.
# - It only works with user-defined groups and direct node targets. Using it with "direct" or "block" is a
#   configuration error because built-in outbounds do not participate in connectivity checks.
# - A fallback never inherits the group default; explicitly enabling skipping on it is an error.
# - It can be combined with other parameters, e.g. -> my_group(mark: 0x1000, skip_while_noalive).
```

## Bridge member interface matching

With `global.lan_interface: br-lan`, `interface(name)` can match the bridge itself or the port where a packet entered it. For example, `lan` and `direct` can have different routes:

```text
routing {
    interface(direct) -> direct
    interface(lan) -> my_group
    fallback: direct
}
```

- `interface(br-lan)` matches traffic from either member; multiple values match any listed interface; `!interface(lan,direct)` requires neither capture nor member interface to match. An unresolved interface never matches index `0`.
- With a single LAN bridge `br-lan`, rules that name only `br-lan` use the capture interface directly. dae activates a system-wide eBPF receive observer if any bound LAN bridge has an `interface(name)` rule naming a different interface. This includes names of ports that may appear later. You can leave `br_netfilter` unloaded and keep your bridge firewall settings. The observer identifies ports for captures on the bridge master. Captures on a VLAN interface such as `br-lan.100` fall outside its scope.
- dae prefers the port recorded by bridge netfilter when available. With generic `xdp.frags` on the bridge, the kernel can replace the packet buffer before classification. dae follows this replacement when the corresponding tracing hooks are available. Replaced buffers can still use netfilter metadata on kernels without those hooks. When neither source identifies the port, `interface(name)` compares only the capture interface.
- **Retention**: Member identity persists across UDP caching and userspace rerouting. Policy `interface {}` bindings still match only the capture interface; use `interface(name)` inside the selected policy for bridge members.

## Flow controls in policy-local `rules {}`

Use a policy's `rules {}` block to apply `must` and `bump` before that policy's outbound rules run:

- **`must`**: Skips automatic DNS interception, then continues to normal outbound selection.
- **`bump`**: Forces userspace rerouting, while `routing {}` still picks the outbound and mark.

```text
routing {
    rules {
        pname(mosdns) -> must
        domain(full: api.example.com) && l4proto(tcp) -> bump
    }
    dip(geoip:cn) -> direct
    domain(geosite:cn) -> direct
    fallback: my_group
}
```

- Both controls are independent of MITM and can both match the same connection regardless of rule order. `must` never cancels explicit `bump`, MITM, or DNAT capture.
- The entire control phase finishes before userspace handoff, so an ambiguous domain match cannot hide a later definite `must` or capture action.
- Positive `domain()` filters require an existing DNS mapping to match kernel-direct connections; unmatched `direct` traffic stays in eBPF without widening capture.
- Named policies do not inherit `rules {}` from the default policy; anonymous default policies can define their own `rules {}`. See [`rules` / DNAT](../../zh/configuration/destination-rules.md) (Chinese guide) for combining flow controls with DNAT.
