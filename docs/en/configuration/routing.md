# Routing

`routing` selects an outbound. To override the dialed IP using the same filter syntax, use the policy-local [`rules` / DNAT](../../zh/configuration/destination-rules.md) section (Chinese guide); `dnat` is not a routing outbound.

## Outbound Targets and Proxy Paths

Routing targets may be built-in outbounds, groups, or uniquely named nodes. Quote a target name when it contains spaces or non-ASCII characters; parameters follow the quoted name directly:

```shell
domain(full: special.example) -> 'Hong Kong 01'(skip_while_noalive)
fallback: 'Hong Kong 01'(mark: 0x800)
```

Each statement in a group declares one candidate proxy path. Join stages with `->` in physical order from the client towards the destination. A stage can filter the global node pool inline or strictly reference one node or a reusable group:

```text
path  := stage ("->" stage)*
stage := "filter:" filter-expression annotation?
       | node(name) annotation?
       | group(name) annotation?
```

A group with `policy` is a selector over all of its expanded complete paths. A group without `policy` is a reusable template for `group(name)`; it can also be a routing target when it expands to exactly one path.

```shell
group {
    relay {
        filter: name(relay-node)
    }

    proxy_jp {
        # A direct, one-stage candidate.
        filter: name(lightsail) [priority: 1]

        # Inline filters form a proxy chain.
        filter: name(lightsail) -> filter: subtag(flowercloud) && name(keyword: 'Japan')

        # A policyless group can be reused as a stage.
        group(relay) -> filter: subtag(exit) [add_latency: 20ms]
        policy: min_moving_avg
    }
}
```

Every path statement is independent, so the direct `lightsail` candidate and the chained candidates coexist. Each filter stage expands to all matching nodes. Multiple stages form a Cartesian product; a referenced group contributes all paths declared by that group.

`filter: name(name)` is a node-property filter and may match multiple definitions. A standalone `node(name)` stage always references the original node and rejects missing or duplicate node names. A standalone `group(name)` stage strictly references a group without `policy`. Within a filter expression, `filter: group(name)` can reference a group with or without `policy`, importing all of its complete candidate paths for further filtering with `&&`.

Without path or filter statements, a group selects the unique same-name node, or all nodes as single-hop candidates if none has that name; duplicate same-name nodes are ambiguous. Explicit statements override this default.

When a group and a node share a name, routing always selects the group, regardless of its nodes or path count. Original nodes remain in the node pool: `filter: name(name)` and `node(name)` in any group still reference those nodes. This allows group settings without changing the routing target:

```shell
node { foo: 'socks5://proxy.example:1080' }
group { foo { check_async: true } }
routing { fallback: foo }
```

A same-name group can also combine proxy chains, ordinary single-hop paths, and single-hop paths bound to an outbound interface:

```shell
group {
    lightsail {
        filter: subtag(flowercloud) && name(keyword: 'Japan') -> filter: name(lightsail)
        filter: name(lightsail)
        filter: name(lightsail) [interface: cu, priority: 1]
        policy: min_moving_avg
    }
}
routing { fallback: lightsail }
```

This assumes the node pool contains `lightsail` and nodes from subscription `flowercloud`, and the host has a `cu` interface. Each matching Japanese node becomes an entry hop to the original `lightsail` node. Two additional single-hop candidates use `lightsail`, one bound to `cu` with `priority: 1`. Routing to `lightsail` uses the group's policy to select a complete path. A policyless routing group still cannot expand to multiple paths; without a same-name group, directly referencing duplicate node names remains ambiguous.

Reuse the `lightsail` group above and select complete paths containing Japanese node names:

```shell
group {
    lightsail_jp {
        filter: group(lightsail) && name(keyword: 'Japan')
        policy: min_moving_avg
    }
}
```

- `filter: group(lightsail)` imports every candidate from that group; additional predicates match complete paths. Path order, duplicate candidates, proxy chains and path annotations are preserved. Reference annotations add to `priority` and `add_latency`; entry options follow the same merge and conflict checks.
- `name()` matches the complete string formed by joining original node names with ` -> `, excluding interface, mark and IPv4/IPv6 display labels. For example, `name('Japan 01 -> lightsail')` matches that entire chain, while `name(lightsail)` matches only single-hop candidates. `keyword`, `regex` and `!name(...)` also operate on the complete string.
- `link()` and `protocol()` similarly match original links or protocol names joined with ` -> `; `subtag()` matches the terminal node's subscription tag. `ipversion()` still constrains the entry hop and intersects the source path's family restrictions.
- Each filter stage accepts one `group(name)` with an exact group name; `!group(...)` is unsupported. Use separate filter statements to combine groups. Forward references, nested references and further `->` composition are supported. Missing groups and dependency cycles are errors, even when other filters match nothing.
- Only candidate paths are imported. The receiving group uses its own policy, selected candidate, check settings and connection-switching behavior. A group referenced only by filters does not acquire its own runtime, connectivity checks or selector API entry.

Expansion is statement-major and then terminal-major within each Cartesian path. For `entry-1`, `entry-2` followed by `exit-1`, `exit-2`, the order is `entry-1 -> exit-1`, `entry-2 -> exit-1`, `entry-1 -> exit-2`, then `entry-2 -> exit-2`. `fixed(n)` indexes this stable complete-path order. Separately declared identical physical paths remain separate candidates.

Within one running configuration, candidates share their connection pool, connectivity worker and recovery state when their complete proxy chain, node connection settings, entry interface/effective mark/address family, global transport options, and `udp_check_dns`, `check_interval`, `check_interval_max` match. Each group retains its own `policy`, `priority`, `add_latency`, latency calculations, `check_tolerance`, traffic accounting, candidate IDs and manual selection. Shared node health does not imply identical group availability: each group applies its own candidate and selection policy.

Automatic monitoring continues while any group needs the shared path. Deselecting it in one selector or closing one group does not stop another group's checks. Manual checks coalesce per shared path and their results are visible to its groups. The last group releases the worker; retained callers and established connections drain according to their existing lifetimes. Reload preparation uses separate runtimes to isolate candidate connections, probes and statistics publication.

`priority` and `add_latency` annotations add across path stages. Automatic policies test candidates in degradation/priority tiers, releasing startup waiting when an alive path is selected or the bounded selection round is exhausted. `fixed(n)` only waits for index `n`. The global startup fallback deadline is 60 seconds. Use `policy: failover` for event-driven replacement; see [automatic outbound selection](outbound-selection.md) for monitoring scope, promotion, degradation and status semantics.

Capabilities are learned node facts: a confirmed or unsupported mode stays so across failures, until a reload relearns it with the other node facts. Relearning keeps paths in service: unsupported modes become unknown and are discovered again, and supported modes keep serving until a probe settles them, the representative through its own health checks. A representative the protocol rejects is no failure: the next supported mode represents the path and is probed at once. A supported mode whose latest probe failed is failing; it serves no traffic and cannot represent the path until a probe succeeds. The representative is the first supported mode in `tcp6 → tcp4 → udp6 → udp4` order that is not failing. Regular health checks, recovery observation and post-switch verification use it, and regular checks also retry failing modes. Serving modes share the resulting health state and successful latency; a path whose latest representative probe succeeded with no failure awaiting confirmation is alive and can take over directly.

Latency selection ignores `check_tolerance` until startup completes and once for each newly confirmed mode, so late support can correct selection for new connections. Existing connections remain on their original outbound.

Set `skip_while_noalive: true` in a group to make ordinary routes to that group fall through when it is unavailable. The default is `false`. This also applies inside rule sets and to plugin-added routes. It does not affect a policy's `fallback`, or another group that imports the group's paths with `group(name)`.

```shell
group { game_proxy { policy: failover skip_while_noalive: true } }
routing {
    dport(443) -> game_proxy(skip_while_noalive: false)
    dport(80) -> game_proxy
    fallback: block
}
```

When `game_proxy` is unavailable, port 80 falls through to `block`; port 443 still selects the group and uses the normal `no_connectivity_behavior`. Choose the following rules carefully: a later `direct` route can send skipped traffic directly.

`check_async: true` makes initial checks for the entire group run without blocking startup. It defaults to `true` when every active reference skips an unavailable group, whether inherited or explicit. A non-skipping route, a `fallback` to the group, or a plugin that requires the outbound makes the default `false`. Explicit `check_async` overrides this default. Directly routed nodes use the same default. `group(name)` does not inherit this setting, and groups used only as templates cannot configure it.

Groups and directly routed nodes are instantiated only when referenced by the default policy, an interface-bound policy, their recursively included `rule_set`s, or plugin routes. Targets referenced only by inactive definitions are validated but have no runtime outbound, connectivity checks, or status/selector API entry. Template dependencies are expanded into the active target's paths. Usage is determined from configuration, regardless of current traffic or availability, and is recalculated on reload; saved manual selector choices are retained for reactivation.

Each node entry contains exactly one share link; compose links with group path expressions.

Quote a real node or group name that is `must`, `dnat` or `bump` (for example, `'must'`) to reference it literally. Flow controls belong in the selected policy’s `rules {}`.

To bound health-check and runtime growth, a path may contain at most 16 hops, one routed target may expand to at most 4096 paths, and one configuration may materialize at most 16384 paths.

### Entry mark, interface and address family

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

- `mark` sets the entry socket's `SO_MARK`, accepting decimal or hexadecimal uint32 values except those containing the reserved TPROXY bit `0x08000000` or equal to the internal DNS reply mark `0x20000000`. The same restrictions apply to `global.so_mark_from_dae`. Omission inherits `global.so_mark_from_dae`; explicit `mark: 0` uses zero. It is independent of routing-rule `mark` parameters.
- `interface` binds sockets with `SO_BINDTODEVICE`. The same mark/interface apply to entry TCP, UDP, QUIC, health checks, reconnects and bootstrap DNS (including TCP DNS retry). Interface capabilities are checked before creating candidates; a failed bind on an existing candidate fails that operation and normal health checks retry it.
- Loopback DNS servers (such as `127.0.0.1`, `127.0.0.53` and `::1`) are reached locally without binding the proxy interface, while retaining its mark. This applies to both system DNS and `global.dns_resolver`; the local resolver controls its own upstream egress. External DNS still uses the configured interface, as do all proxy connections.
- `ipversion(4)` / `ipversion(6)` strictly restrict the connection to the entry proxy. `ipversion(4, 6)` allows both; negation and conjunction follow normal filter semantics. DNS transport may use either family independently. These filters do not restrict the proxy's destination-family capabilities or change TLS SNI / HTTP Host.
- All three settings belong to the first physical stage, also after `group(name)` expansion. `mark` and `interface` annotations may also be attached to an entry `node(name)` or `group(name)` reference. Conflicting nested annotations and settings on later stages are errors.

At startup/reload, each entry is resolved through its configured bootstrap DNS transport. A family is created only when it has an address and the kernel can select a usable route and source address on the local/configured interface, including its policy-routing mark. Only when both checks succeed for both families does a hostname entry produce two candidates (IPv4 first). A-only nodes, IPv4-only hosts/interfaces, and interfaces with only link-local IPv6 do not gain an IPv6 placeholder. Literal IP entries are checked in the same way. Candidates own independent health, latency, statistics and connection pools. Multiple addresses in one family belong to the same candidate. Names and subscription filters still match original node definitions. Reload to rediscover families after DNS or local network capabilities change; health checks handle connectivity changes for existing candidates.

Family expansion happens after logical path expansion and counts toward the path limits. `fixed(n)` and `selector(n)` index this expanded list; pin a family with `ipversion()` when needed. A directly routed node or policyless single logical path automatically uses `min_moving_avg` between its family variants. An explicit policy always wins. Status and selector APIs expose `egress` (`ipversion`, effective `mark`, optional `interface`); displayed names show IPv4/IPv6 labels only for split dual-stack paths, omitting them for single-stack paths. Candidate IDs include family and entry options and remain stable across DNS changes and reordering.

## Rule sets, routing policies and interface bindings

`rule_set` declares reusable rule fragments, `policy` declares complete policies with a fallback, and `default` and `interface` select policies:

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

- `use: local, china` inserts both fragments in order, just like two consecutive `use` statements. Rules and uses may be interleaved. Fragments may reference other fragments, but cannot reference policies or form cycles.
- Fragments contain only rules and uses, never a fallback. Each policy must declare exactly one `fallback`. It runs after all rules fail to match, regardless of where the field is written.
- `default: main` selects `main` for traffic without an interface binding. Each `interface` entry binds an exact device name to a named policy. Multiple interfaces and the default may share one policy, which is compiled only once.
- An interface name may appear only once, even when repeated entries select the same policy. Quote special names, for example `"foo,bar": lan`. Names are literal, not wildcard patterns. Interface recreation automatically updates the ifindex mapping.
- Policies are independent and do not inherit the default. Bindings select handwritten DNAT, flow controls and outbound rules; configure `global.lan_interface` / `global.wan_interface` separately to capture traffic. The `interface(name)` predicate remains available inside individual rules.
- Policy names and fragment names have separate namespaces. Undefined references, duplicate declarations and cycles are rejected.

For a single default policy, write rules, uses and one fallback directly inside `routing`:

```shell
routing {
    rule_set {
        local { dip(geoip:private) -> direct }
    }
    use: local
    fallback: proxy
}
```

This anonymous default policy may contain its own `rules {}` and can coexist with `rule_set`, named `policy` and `interface` declarations, but cannot be combined with `default: policy_name`. Its fallback is also required.

### Shared conditions on rule fragments

Use `condition -> use(fragment)` to set a common entry condition for a referenced fragment:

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

Each `office` rule now requires `sip(192.168.10.0/24)`, `l4proto(tcp)` and its own predicate to match. If the common condition fails, or no rule in the fragment matches, evaluation continues after the `use` statement.

- All existing routing predicates are supported, including `client()`, `interface()`, `domain()`, `!`, `&&` and multiple values within a function. For example: `client(work) && !l4proto(udp) -> use(office)`.
- `condition -> use(a, b)` references a then b, applying the condition to both. `use: a, b` remains an unconditional reference.
- Conditional uses work in the anonymous default policy, named policies and rule fragments. Nested conditions are ANDed with each other and the final rule. Repeated functions also intersect: an outer `dport(80,443)` and inner `dport(443,853)` match only 443.
- Outbounds, marks and `skip_while_noalive` keep their existing behavior. The enclosing policy's fallback runs after all rules fail to match. A conditional use cannot be a fallback.
- `use(...)` accepts only rule-set names. To pass options to an outbound named `use`, quote it: `'use'(mark: 0x800)`. Bare `-> use` still selects that outbound.
- Export preserves conditions and references; multiple fragments may be exported as consecutive conditional uses. References share the compiled fragment body; different conditions only add their own entry predicates. Identical normalized conditions also share entry instructions. Bodies, entry conditions and policy execution lengths count toward their respective routing limits; fragment/condition combinations are bounded by `MaxMatchSetLen`.

Both kernel and userspace routing evaluate the common condition on entry and skip the entire fragment on a definite miss. Matching rules do not repeat the entry condition. Nested uses evaluate each level; DNAT capture and must/bump evaluate their entry conditions in their respective phases. `domain()` retains the existing domain-to-IP mapping and negation semantics: a positive domain condition does not match without a DNS mapping, and no additional traffic is captured to obtain SNI/Host. Existing MITM, DNAT/Host capture and API bypass rules continue to follow their own predicates.

### Splitting policies across files

Use `include` to maintain fragments, policies and bindings in separate files, each with a `routing { ... }` wrapper. Declare each named fragment and policy once; compose larger policies with `use`. References may precede declarations. Rules and uses determine execution order, independently of declaration order. Export preserves references and rule order, placing fallback last in each policy. See [separate configuration files](separate-config.md) for a complete example.

A configuration supports up to 1024 fragments and policies, 65536 source rules and uses, 256 interface bindings and 64 reference levels. The shared physical rule pool and each policy's execution length are independently limited by `MaxMatchSetLen` (1024 by default). Unused definitions are validated but do not consume the active kernel rule pool or register interface listeners.

### Policy flow rules and global plugin capture

Handwritten DNAT, must and bump belong in a policy’s `rules {}` and apply only to that policy. `rules { use: name }` explicitly reuses flow fragments from `routing.rule_set`; each fragment contains either flow actions or outbound rules, never both. Flow fragments may only be referenced from `rules`, and outbound fragments from the policy body. Empty fragments work in either stage. Identical fragments and conditions share compiled instructions without expanding their scope. MITM, Surge Host and plugin routes retain global scope. Omitting policy rules does not disable automatic DNS interception.

Execution order is: local API bypass → selected-policy DNAT, plugin Host and request-routing HTTP capture → selected-policy must/bump controls and pure MITM capture → module `pre-matching` rules → user policy rules → ordinary module rules → policy fallback. Each policy owns its phase references and destination program; generated plugin fragments share instructions. DNAT matches the original target, while controls and outbound rules match the effective target. Inherited use conditions are evaluated in their respective stage. The position of the rules block within a policy does not change this execution order. MITM retains each declared domain/IP and its ports; DNAT/Host retain their complete predicates, including domains. Missing DNS mappings do not widen capture, and unrelated direct traffic stays in the kernel. Exact userspace destination matching does not consume kernel instruction slots; identical domain and static IP predicates share resources across stages.

DNAT/Host candidates hand off before flow controls or routing commit the old destination. Destination rules select an effective IP; subsequent flow/routing uses that IP and address family while retaining client identity and Host/SNI. Pure MITM inspection retains a valid kernel route. Request-routing scopes (Surge scripts, URL Rewrite and Map Local) also hand off early: admitted clients run HTTP processing before destination rules, flow controls and final routing. An old-target block cannot prevent an admitted request from rewriting its target; a final-target block still rejects it. Excluded clients follow ordinary connection routing. Every deferred request is planned before pool lookup; pools distinguish effective addresses, nodes, outbounds, marks and TLS authority. Local responses require no upstream connection.

Policy IDs are local to a configuration generation. Default and interface bindings to the same policy share its ID; the handoff generation selects the matching configuration. UDP lifetimes are keyed by source IP and port. An active source retains its initial policy and route when bindings, the default policy or interfaces change. After the lifetime ends, the next packet selects a route using the current bindings. Each generation's DNS relay coalesces requests by policy ID as well, preventing decisions from being shared across policies.

Each retained UDP source allows 64 forwarding sockets, 256 destination-cache
entries and 256 domain-activity keys. Idle children and cache entries are reclaimed
after about a minute without changing the source's route or selected node. DNAT
selection is stable after cache eviction; distinct original destinations retain
separate reply paths even when rewritten to one target. The daemon admits up to
4096 source lifetimes and 2048 packet resources, shared with protocol-internal
fixed-target streams. Closing resources keep their permits until cleanup finishes.
At capacity, new resources are rejected while existing associations remain usable.

## Manual Selection and Client Sets

`policy: selector` allows manual node selection, defaulting to the first node; `selector(n)` sets another default index. `client(name)` matches a MAC set that devices can join themselves. See the [page/API configuration](api.md).

## Fragmented TCP/UDP

dae supports fragmented TCP and UDP only on an unmarked direct, unmarked pass-through, or trusted control-plane path. Pass-through applies to an established inbound UDP flow or an outbound whose connectivity state is not available. dae never interprets non-initial fragment payload as a transport header. The initial fragment is dropped when routing selects a proxy, `block`, or `direct(mark: ...)`, so the packet cannot be reassembled through a different path. Avoid IP fragmentation when traffic must use a proxy; adjust the application or tunnel MTU instead.

## Examples

`geoip.dat` and `geosite.dat` are loaded independently when referenced by rules.
Unreferenced files need not be installed and are not read. Plain IP/CIDR, domain
and port rules do not depend on them. References in named rule sets, policies and
plugin rules also require the corresponding files; `ext:` and `mmdb:` read their
specified data files. Missing or invalid referenced files fail rule preparation.

```shell
### Built-in outbounds: block, direct
# Flow controls must and bump are configured in the current policy’s rules {}.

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

`interface(name)` matches either the capture interface or the ingress bridge member saved by kernel bridge netfilter (`physinif`). For example, with `global.lan_interface: br-lan` and members named `lan` and `direct`:

```text
routing {
    interface(direct) -> direct
    interface(lan) -> my_group
    fallback: direct
}
```

`interface(br-lan)` matches traffic from either member. Multiple values match any listed interface; `!interface(lan,direct)` requires neither identity to match any listed name. An unresolved interface never matches index `0`.

Member metadata requires kernel `CONFIG_BRIDGE_NETFILTER`, the `br_netfilter` module, and the corresponding protocol's bridge netfilter path, for example `net.bridge.bridge-nf-call-iptables=1` for IPv4 and `net.bridge.bridge-nf-call-ip6tables=1` for IPv6. dae only reads existing metadata and does not enable these settings. Without `physinif`, only the capture interface matches; ordinary `ingress_ifindex` has usually already become the bridge itself. VLAN and other encapsulations also depend on their bridge netfilter settings.

The member identity is retained through UDP caching and userspace rerouting. Policy interface bindings still select a policy by capture interface; `interface()` matches within the selected policy.

## Flow controls in policy-local `rules {}`

`must` skips automatic DNS interception and continues to ordinary outbound selection. `bump` requires userspace routing; `routing {}` still chooses the outbound and mark. These controls are independent of MITM and may both match a connection, regardless of their order. A `must` match does not cancel explicit `bump`, MITM or DNAT capture. The entire flow-control phase runs before handing off to userspace: an ambiguous domain match cannot hide a later definite `must` or capture action.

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

Positive domain filters require an existing DNS mapping to select kernel-direct connections. Unmatched direct traffic stays in eBPF; no broad capture is added to obtain a hostname. Shared-IP ambiguity and negation retain the existing domain matching semantics.

Flow controls belong in the selected policy’s `rules {}`, with an explicit filter for their scope. The policy body, including `fallback`, selects outbounds and their parameters. Flow controls run before that policy’s ordinary routing rules. Named policies do not inherit the default policy’s flow rules; an anonymous default policy can also contain its own rules block.

### Connectivity observations

Failover detects failures in the connection between dae and the proxy node. The design assumes nodes usually do not suffer an isolated failure in just one network stack. Continuously maintaining independent health for every mode on every node would require many additional connections, so dae deliberately uses one representative probe. Failure of that probe makes the whole path unavailable; an isolated failure in another mode may go undetected.

Capability discovery tests unknown modes individually. A confirmed representative failure marks that mode failing and the path unavailable, and notifies selectors; replacement does not wait for recovery. Recovery attempts probe every supported mode: the first to answer in representative order represents the path again, while modes that still fail keep failing. Periodic checks, recovery observation and post-switch verification share one representative probe. A new failure, sleep or Session generation ends the path's alive state until a new check succeeds. Being alive does not establish an unknown capability or guarantee reachability of every destination.
