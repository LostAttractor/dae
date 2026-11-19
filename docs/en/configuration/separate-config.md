# Separate Configuration Files

Use `include` to split nodes, DNS, and routing across multiple files. Routing policies compose shared `rule_set` fragments with ordered `use` statements, including nested fragment references.

**Path resolution**: Relative `include` paths always resolve from the directory containing the entry config file (even when written inside an included file). Absolute paths are used as-is, but every included file must reside under the entry config directory.

## Directory layout

```text
/etc/dae/
├── config.dae
└── config.d/
    ├── dns.dae
    ├── node.dae
    ├── 10-base.dae
    ├── 20-regional.dae
    ├── 30-policies.dae
    └── 40-interfaces.dae
```

## Configuration files

### `config.dae`

```shell
# config.dae
include {
    config.d/*.dae
}

global {
    tproxy_port: 12345
    log_level: warn
    lan_interface: br-lan, wg0
    wan_interface: auto
    auto_config_kernel_parameter: true
    dial_target_override: true
    reroute_mode: while_possible
}
```

### `config.d/dns.dae`

This example uses the optional `dns-router` plugin. Before building, copy `plugins.cfg.example` to `plugins.cfg` if needed, uncomment `dns-router:github.com/daeuniverse/dae/plugins/dns-router`, and run `make`. See [DNS](dns.md#optional-plugins) for details.

```shell
# config.d/dns.dae
plugins {
    dns-router {
        upstream {
            alidns: 'udp://dns.alidns.com:53'
            googledns: 'tcp+udp://dns.google:53'
        }
        routing {
            request {
                qname(geosite:category-ads-all) -> reject
                fallback: alidns
            }
            response {
                upstream(googledns) -> accept
                !qname(geosite:cn) && ip(geoip:private) -> googledns
                fallback: accept
            }
        }
    }
}
```

### `config.d/node.dae`

```shell
# config.d/node.dae
node {
    node1: 'socks5://127.0.0.1:1080'
    node2: 'socks5://127.0.0.1:1081'
}
subscription {
    my_sub: 'https://www.example.com/subscription/link'
}
group {
    my_group {
        filter: subtag(my_sub) && !name(keyword: 'ExpireAt:')
        policy: min_moving_avg
    }
    local_entry {
        filter: name(node1)
    }
    local_group {
        group(local_entry) -> node(node2)
        policy: fixed(0)
    }
}
```

### `config.d/10-base.dae`

```shell
# config.d/10-base.dae
routing {
    rule_set {
        base {
            pname(NetworkManager) -> direct
            dip(224.0.0.0/3, 'ff00::/8') -> direct
            dip(geoip:private) -> direct
        }
    }
}
```

### `config.d/20-regional.dae`

```shell
# config.d/20-regional.dae
routing {
    rule_set {
        regional {
            use: base
            domain(geosite:openai) -> local_group
            dip(geoip:cn) -> direct
            domain(geosite:cn) -> direct
        }
    }
}
```

### `config.d/30-policies.dae`

```shell
# config.d/30-policies.dae
routing {
    policy {
        main {
            use: regional
            fallback: my_group
        }
        lan {
            use: regional
            fallback: direct
        }
        tunnel {
            use: base
            fallback: my_group
        }
    }
}
```

### `config.d/40-interfaces.dae`

```shell
# config.d/40-interfaces.dae
routing {
    default: main
    interface {
        br-lan: lan
        wg0: tunnel
    }
}
```

## Composition and precedence

- **Wrapper and uniqueness**: Keep a `routing { ... }` wrapper in every routing file. Declare each named fragment and policy once across the merged config, and compose larger policies with `use`.
- **Execution order**: References may precede declarations. Rule and `use` order — not filenames — determines matching order. `use: a, b` expands `a` then `b`; reference cycles fail validation.
- **Fallbacks**: Fragments never contain `fallback`; each policy declares exactly one. Above, `main` and `lan` both reuse `regional` but fall back to `my_group` and `direct`, respectively.
- **Policy assignment**: `default: main` sets the default policy, while `interface` binds exact device names to complete policies (`wg0` uses `tunnel`, running only `base` before `my_group`). Multiple interfaces and `default` can share one policy, but an interface name cannot be bound twice.
- **Capture vs binding**: Interface bindings do not attach dae to devices; configure `global.lan_interface` / `global.wan_interface` separately.
- **Anonymous default policy**: For a single default policy, you can write rules, `use`, and `fallback` directly inside `routing` alongside `rule_set` and named `policy` blocks — omit `default: policy_name` in that case.
- **Policy-local vs global sections**: Handwritten DNAT, `must`, and `bump` belong in the selected policy's `rules {}` (reuse flow fragments via `rules { use: name }`; declaring a fragment never applies it to other policies). MITM, literal-IP Surge Host mappings, and plugin routes stay global; `plugins { ... }` and `mitm { ... }` remain top-level sections. Domain Host entries are handled by DNS and do not create DNAT rules.

See [routing](routing.md) for full matching and module precedence. After updating the sample nodes, subscription URL, and interface names, start dae with:

```sh
dae run -c /etc/dae/config.dae
```
