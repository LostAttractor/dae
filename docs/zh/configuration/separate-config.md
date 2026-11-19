# 拆分配置文件

使用 `include` 可以把节点、DNS 和路由配置拆分到多个文件中维护。路由策略通过有序的 `use` 组合共享的 `rule_set` 片段，片段之间也支持嵌套引用。

**路径解析规则**：相对 `include` 路径始终相对于入口配置文件所在目录解析（即使写在被包含文件中也是如此）。绝对路径按原样使用，但所有被包含文件都必须位于入口配置目录之下。

## 目录结构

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

## 配置文件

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

下例使用可选的 `dns-router` 插件。构建前如无本地 `plugins.cfg`，先复制 `plugins.cfg.example`，取消 `dns-router:github.com/daeuniverse/dae/plugins/dns-router` 注释后再运行 `make`。插件配置见 [DNS](dns.md#可选-dns-插件)。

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

## 组合与优先级

- **外层与唯一性**：每个路由文件都保留 `routing { ... }` 外层。每个命名片段和策略在合并后的配置中只能声明一次，大型策略通过 `use` 组合。
- **执行顺序**：引用可以先于声明。匹配顺序由规则和 `use` 的排列决定，而非文件名。`use: a, b` 先展开 `a` 再展开 `b`；循环引用会报错。
- **Fallback 规则**：片段不能包含 `fallback`，每个策略必须声明一个。上例中 `main` 和 `lan` 共用 `regional`，但分别回退到 `my_group` 和 `direct`。
- **策略分配**：`default: main` 指定默认策略，`interface` 将精确设备名绑定到完整策略（如 `wg0` 使用 `tunnel`，只运行 `base` 后回退到 `my_group`）。多个接口和 `default` 可共享同一策略，但同一接口名不能重复绑定。
- **接管与绑定分离**：接口路由绑定不会自动接管网卡流量，仍需在 `global.lan_interface` / `global.wan_interface` 中配置接管。
- **匿名默认策略**：若只需一个默认策略，也可直接把规则、`use` 和 `fallback` 写在 `routing` 内，与 `rule_set` 及命名 `policy` 共存；此时省略 `default: 策略名`。
- **策略局部 vs 全局配置**：手写 DNAT、`must`、`bump` 写在所属 policy 的 `rules {}` 中（用 `rules { use: name }` 复用流量片段，声明片段不会影响未引用它的策略）。MITM、字面 IP 的 Surge Host 映射和插件路由保持全局作用域；`plugins { ... }` 和 `mitm { ... }` 保持顶层定义。域名 Host 条目由 DNS 处理，不生成 DNAT 规则。

规则与模块优先级见[路由配置](routing.md)。替换示例节点、订阅地址和接口名后启动：

```sh
dae run -c /etc/dae/config.dae
```
