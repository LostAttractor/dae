# 路由

`routing` 用来决定每条连接走哪个出站。如果想用相同的过滤语法改写实际拨号 IP，请配置所属 policy 内的 [`rules` / DNAT](destination-rules.md)——`dnat` 不是 `routing` 的出站。

## 出站目标与代理路径

路由目标可以是内置出站（`direct`、`block`）、group 或唯一命名的节点。名称包含空格、非 ASCII 字符，或与保留关键字（`must`、`dnat`、`bump`）同名时，需要加引号；规则参数直接跟在名称后面：

```shell
domain(full: special.example) -> '香港 01'(skip_while_noalive)
fallback: '香港 01'(mark: 0x800)
```

每个 `node` 条目只放一个分享链接。需要多跳代理链时，在 `group` 中用路径表达式组合。

### 声明代理路径

`group` 中的每条语句定义一个独立的候选路径，用 `->` 按客户端到目标地址的实际顺序连接各个 stage：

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
        # 单跳候选。
        filter: name(lightsail) [priority: 1]

        # 用行内 filter 组成多跳代理链。
        filter: name(lightsail) -> filter: subtag(flowercloud) && name(keyword: '日本')

        # 复用无 policy 的 group 作为一个 stage。
        group(relay) -> filter: subtag(exit) [add_latency: 20ms]
        policy: min_moving_avg
    }
}
```

常见写法和展开规则：

| 写法 | 行为 |
| --- | --- |
| 带 `policy` 的 group | 在展开后的所有完整路径上执行选择。 |
| 不带 `policy` 的 group | 可被 `group(name)` 复用的路径模板；当它恰好展开为一条路径时，也可直接作为路由目标。 |
| `filter: ...` | 展开为节点池中所有匹配的节点；多个 stage 之间做笛卡尔积。 |
| `node(name)` | 严格引用原始节点池中的单个节点；不存在或重名时报错。 |
| 独立 `group(name)` stage | 严格引用无 `policy` 的 group，并展开其中的全部路径。 |
| `filter: group(name)` | 从任意 group（无论有无 `policy`）导入全部完整候选路径，供 `&&` 继续筛选。 |
| 未写路径或 filter 的 group | 优先选中唯一同名节点；无同名节点时选入全部节点作为单跳候选；多个同名节点报歧义。 |

### 同名 group 与路径复用

当 group 与节点同名时，`routing` 始终优先解析为 group，与它包含多少路径无关。原始节点仍保留在节点池中，`filter: name(name)` 和 `node(name)` 依然指向它。这样可以不改路由规则就给节点加 group 配置，或组合单跳与链式候选：

```shell
node { foo: 'socks5://proxy.example:1080' }
group { foo { check_async: true } }
routing { fallback: foo }
```

```shell
group {
    lightsail {
        filter: subtag(flowercloud) && name(keyword: '日本') -> filter: name(lightsail)
        filter: name(lightsail)
        filter: name(lightsail) [interface: cu, priority: 1]
        policy: min_moving_avg
    }

    # 复用 lightsail 展开后的完整路径，再筛选包含“日本”的候选。
    lightsail_jp {
        filter: group(lightsail) && name(keyword: '日本')
        policy: min_moving_avg
    }
}
routing { fallback: lightsail }
```

上例假定节点池包含 `lightsail` 和订阅 `flowercloud` 的节点，且本机存在 `cu` 接口：`lightsail` 同时包含日本中转链和两条单跳候选（其中一条绑定 `cu` 且 `priority: 1`）。无 policy 的 group 作为路由目标时仍不能展开为多条路径；没有同名 group 时，直接路由到重名节点仍报歧义。

`filter: group(name)` 的匹配与继承规则：

- **保留完整候选**：导入源组的全部候选路径，保留顺序、重复候选、代理链和路径注解。引用处的 `priority` 和 `add_latency` 会继续累加；入口选项遵循相同的合并与冲突检查。
- **整链字符串匹配**：`name()`、`link()` 和 `protocol()` 匹配各跳原始值用 ` -> ` 拼接后的完整字符串，不含 interface、mark、IPv4/IPv6 等展示标签。例如 `name('日本 01 -> lightsail')` 匹配整条链，`name(lightsail)` 只匹配单跳候选；`keyword`、`regex`、`!name(...)` 同样作用于整串。
- **其他谓词**：`subtag()` 匹配末跳（出口）节点的订阅标签；`ipversion()` 限制入口跳的地址族，并与源路径的限制取交集。
- **组合限制**：每条 filter stage 最多包含一个精确组名的 `group(name)`（不支持 `!group(...)`）；合并多个组请分写多条 filter。支持前向引用、嵌套引用及继续 `->` 拼接；引用不存在的组或循环依赖都会报错，即使其他条件未命中任何节点。
- **不继承运行时**：只导入候选路径，引用方使用自己的 policy、检查参数和切换行为。仅被过滤表达式引用的组不会创建独立运行时、健康检查或 selector API 条目。

### 展开顺序与数量上限

路径展开先按语句声明顺序，再在每条笛卡尔链内按出口优先（terminal-major）。例如 `entry-1`、`entry-2` 后接 `exit-1`、`exit-2`，展开顺序为：

1. `entry-1 -> exit-1`
2. `entry-2 -> exit-1`
3. `entry-1 -> exit-2`
4. `entry-2 -> exit-2`

`fixed(n)` 按这个稳定的完整路径列表索引。分别声明的相同物理路径仍视为不同候选。

| 资源项 | 上限 |
| --- | --- |
| 单条路径跳数 | 16 |
| 单个路由目标展开路径数 | 4,096 |
| 单份配置物化路径总数 | 16,384 |

### 共享探测、能力发现与启动行为

同一份运行配置中，如果候选路径的完整代理链、节点连接参数、入口接口 / 有效 mark / 地址族、全局传输选项，以及 `udp_check_dns`、`check_interval`、`check_interval_max` 完全一致，它们会共享连接池、连通性探测和恢复状态。

各组仍独立维护自己的 `policy`、`priority`、`add_latency`、延迟计算参数、`check_tolerance`、流量统计、候选 ID 和手动选择。因此节点健康状态共享，但各组可用性仍取决于各自策略。

- **共享生命周期**：只要任一组需要，自动监测就会持续运行。手动探测按共享路径合并，结果对所有引用组可见。最后一个组释放路径后停止探测，已有连接按原生命周期排空。reload 准备阶段使用独立运行时隔离探测与统计。
- **启动与分层**：跨 stage 的 `priority` 和 `add_latency` 会累加。自动策略按降级状态和优先级分层检查，选出存活路径或本轮耗尽后立即解除启动等待（`fixed(n)` 只等待索引 `n`）。全局启动兜底超时为 60 秒。按需故障切换使用 `policy: failover`，详见[自动节点选择](outbound-selection.md)。
- **能力与代表探针**：网络模式支持能力（`tcp6`、`tcp4`、`udp6`、`udp4`）是学习到的节点事实，不会因临时故障清空，直到 reload 重新学习（且重学习期间不中断已支持模式的服务）。为避免为每个网络栈建立大量探测连接，每条路径按 `tcp6 → tcp4 → udp6 → udp4` 选出第一个已支持且未失效的模式作为代表探针，统一负责日常检查、恢复观察和切换后验证（日常检查也会重测失效模式）。协议拒绝代表模式不算故障，会立即换由下一个已支持模式代表并探测。代表探测确认失败后，该模式标为失效、路径立即离线并触发切换；恢复尝试探测全部已支持模式，按代表顺序最先应答的成为新代表。非代表模式或特定目标的孤立故障可能无法被探针发现，完整状态模型见[出站连通性与故障转移](../design/outbound-connectivity.md)。
- **容差跳过**：启动完成前，以及每个新模式刚确认支持后的第一次选路，延迟策略会忽略 `check_tolerance`，让新连接及时修正到更优路径；已有连接保持原出站。

### 组不可用时跳过与异步首检

在 group 中设置 `skip_while_noalive: true`，指向它的普通路由会在该组不可用时自动跳过，继续匹配后续规则（默认 `false`）：

```shell
group { game_proxy { policy: failover skip_while_noalive: true } }
routing {
    dport(443) -> game_proxy(skip_while_noalive: false)
    dport(80) -> game_proxy
    fallback: block
}
```

当 `game_proxy` 不可用时，80 端口落到 `block`；443 端口显式关闭了跳过，仍选中该组并按 `no_connectivity_behavior` 处理。

- **适用范围**：对普通路由、规则集和插件添加的路由生效；`fallback` 和 `group(name)` 路径导入不继承该设置。注意检查后续规则，避免跳过后意外落到 `direct`。
- **`check_async`**：设为 `true` 后，首次检查不阻塞启动。当所有生效引用都会在组不可用时跳过，它默认开启；只要存在不跳过的路由、`fallback` 或插件明确依赖，默认就关闭。显式配置可覆盖推导。直接路由节点遵循相同规则；纯模板 group 不能配置，`group(name)` 也不继承。
- **按需实例化**：只有被默认策略、接口绑定策略、它们递归 `use` 的 `rule_set` 或插件路由引用的目标才会创建运行时出站。未启用的目标只做校验，不启动健康检查，也不出现在状态或 selector API 中；手动选择会在 reload 间保留以便重新启用时恢复。

### 入口 mark、接口和地址族

可以在路径第一跳上指定入口 socket 的 `SO_MARK`、绑定出口网卡和限制 IP 地址族：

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

| 选项 | 行为与约束 |
| --- | --- |
| `mark` | 设置入口 socket 的 `SO_MARK`（十进制或十六进制 uint32）。不能包含保留的 TPROXY 位 `0x08000000`，也不能等于内部 DNS 回复标记 `0x20000000`（`global.so_mark_from_dae` 同样受此限制）。省略时继承 `global.so_mark_from_dae`，显式 `mark: 0` 表示零。与 routing 规则的 `mark` 相互独立。 |
| `interface` | 通过 `SO_BINDTODEVICE` 绑定出口接口，覆盖 TCP、UDP、QUIC、测速、重连及外部 bootstrap DNS（含 TCP DNS 重试）。回环 DNS（`127.0.0.1`、`127.0.0.53`、`::1`，无论来自系统 DNS 还是 `global.dns_resolver`）不绑定代理接口，但保留 `mark`。创建候选前检查接口能力，运行期绑定失败由健康检查重试。 |
| `ipversion(4)` / `ipversion(6)` | 严格限制连接入口代理的地址族（`ipversion(4, 6)` 允许双栈，支持 `!` 和 `&&`）。不限制 DNS 传输地址族、代理访问目标的地址族，也不改变 TLS SNI / HTTP Host。 |

这三项只允许出现在**第一物理 stage**（包括 `group(name)` 展开后）。`mark` 和 `interface` 也可写在入口 `node(name)` 或 `group(name)` 引用上；嵌套冲突或写在后续 stage 会报错。

**双栈发现与地址族展开**：

- 启动和 reload 时，节点先经入口配置的 bootstrap DNS 解析。解析成功后，dae 为有解析结果且内核能按入口接口和 `mark` 选出可用路由与源地址的地址族创建候选。
- DNS 解析失败时保留一个候选供健康检查重试。只允许单一地址族时继续固定该族，允许双栈时由拨号器选族（`egress.ipversion: 0`）。供重试的候选排在已发现的候选之后。
- 仅当 IPv4 和 IPv6 都通过检查时，域名节点才拆分为两个候选（IPv4 在前）。纯 A 记录节点、仅 IPv4 接口或仅有链路本地 IPv6 的接口不会生成无用的 IPv6 占位节点。IP 字面量也会执行同样的本地路由检查。
- 各地址族候选独立维护健康状态、延迟、统计和连接池（同一地址族的多个 IP 属于同一候选）。DNS 或本地网络地址族能力变化后，通过 reload 重新发现。
- 地址族展开在逻辑路径展开之后进行，并计入路径数量上限。`fixed(n)` 和 `selector(n)` 按展开后的列表索引，需要固定地址族请配合 `ipversion()`。
- 直接路由节点或无 policy 的单逻辑路径在双栈变体间默认使用 `min_moving_avg`，显式 `policy` 始终优先。
- 状态和 selector API 返回 `egress`（`ipversion`、有效 `mark`、可选 `interface`）。显示名称仅在双栈拆分时标注 IPv4/IPv6；候选 ID 包含地址族与入口选项，不因 DNS 变化或重排而改变。

## 规则片段、路由策略与接口绑定

`rule_set` 定义可复用的规则片段，`policy` 定义带 `fallback` 的完整策略，`default` 和 `interface` 负责把流量分配到对应策略：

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

核心规则：

- **`use` 组合**：`use: local, china` 按顺序插入两个片段。规则与 `use` 可交错书写；片段可引用其他片段，但不能引用策略，也不能循环引用。
- **片段与策略边界**：片段只包含规则和 `use`，不能含 `fallback`。每个策略必须且只能声明一个 `fallback`，无论写在何处都在所有规则未命中后执行。每个片段只能包含同一动作族：流量片段（`dnat`/`must`/`bump`）供 `rules {}` 引用，出站片段供策略正文引用，混用或跨阶段引用会报错。
- **策略选择**：`default: main` 处理未绑定接口的流量；`interface` 将精确设备名映射到命名策略（不支持通配符，特殊名称加引号如 `"foo,bar": lan`）。同一接口名只能出现一次，但多个接口与 `default` 可共享同一策略（只编译一次）。接口重建后自动更新 ifindex。
- **独立性与接管**：策略彼此独立，不继承 `default`。接口绑定同时决定该策略的 DNAT、流量控制与出站规则，但不会自动接管网卡流量——仍需配置 `global.lan_interface` / `global.wan_interface`。规则内依然可以使用 `interface(name)`。
- **命名空间**：策略名与片段名互不冲突。未定义引用、重复声明和循环引用都会报错。

只需要一套默认策略时，可直接把规则、`use`、可选 `rules {}` 和 `fallback` 写在 `routing` 中（匿名默认策略）：

```shell
routing {
    rule_set {
        local { dip(geoip:private) -> direct }
    }
    use: local
    fallback: proxy
}
```

匿名默认策略可与 `rule_set`、命名 `policy`、`interface` 共存，但不能同时设置 `default: 策略名`。

### 为规则片段添加公共条件

使用 `条件 -> use(片段名)` 为整个片段附加公共入口条件：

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

上例中，`office` 的每条规则都必须同时满足 `sip(192.168.10.0/24)`、`l4proto(tcp)` 和自身条件。公共条件不成立或片段内无规则命中时，继续匹配 `use` 之后的规则。

- **谓词支持**：支持所有路由条件（`client()`、`interface()`、`domain()`、`!`、`&&`、多值匹配）。`条件 -> use(a, b)` 对 `a` 和 `b` 依次生效；`use: a, b` 仍是无条件引用。
- **嵌套与交集**：可用于匿名默认策略、命名策略、`rules {}` 和片段内部。嵌套条件逐层取 AND，同名函数取交集（外层 `dport(80,443)` 加内层 `dport(443,853)` 仅匹配 `443`）。
- **执行与语义**：内核和用户态在进入片段时只判断一次公共条件，确定失败就跳过整块。流量片段的 DNAT 捕获与 `must`/`bump` 在各自阶段判断入口条件。`domain()` 沿用原有 DNS 映射和否定匹配语义，不会为嗅探 SNI/Host 扩大捕获。
- **语法细节**：片段内的出站、mark、`skip_while_noalive` 和 `fallback` 保持原语义；条件引用不能用作 `fallback`。`use(...)` 只接受片段名——若某个出站名为 `use` 且要带参数，写成 `'use'(mark: 0x800)`（不带参数的 `-> use` 仍选该出站）。
- **编译与导出**：导出保留条件和引用；共享片段复用编译主体，相同的规范化条件也共享入口指令。主体、入口和策略执行长度均计入容量限制，片段/条件组合数受 `MaxMatchSetLen` 限制。

### 拆分为多个文件

用 `include` 将片段、策略和接口绑定拆到不同文件中，每个文件保留 `routing { ... }` 外层。每个命名片段和策略只能声明一次；引用可以先于声明，执行顺序只取决于规则与 `use` 的排列，与文件名无关。导出会保留引用与顺序，并把 `fallback` 放在策略末尾。完整示例见[拆分配置文件](separate-config.md)。

| 路由资源 | 上限 |
| --- | --- |
| 片段与策略总数 | 1,024 |
| 原始规则与 `use` 语句数 | 65,536 |
| 接口绑定数 | 256 |
| 引用嵌套深度 | 64 |
| 共享物理规则池 / 单策略执行长度 | `MaxMatchSetLen`（默认 1,024） |

未使用的定义也会做校验，但不占用活动内核规则池，也不注册接口监听。

### 策略流量规则与全局插件捕获

手写 `dnat`、`must`、`bump` 写在所属 policy 的 `rules {}` 中，仅对该策略生效。`rules { use: name }` 可显式复用流量片段；共享编译结果不会让未引用它的策略执行该片段。MITM、Surge Host 和插件路由保持全局作用域；省略 `rules {}` 不会关闭自动 DNS 接管。

阶段执行顺序固定如下（与 `rules {}` 在策略中的书写位置无关）：

1. API 本机访问直连
2. 选中 policy 的 DNAT、插件 Host 与请求型 HTTP 捕获
3. 选中 policy 的 `must` / `bump` 控制与纯 MITM 捕获
4. 模块 `pre-matching` 规则
5. 用户策略规则
6. 普通模块规则
7. 策略 `fallback`

关键运行行为：

- **目标改写与提前交接**：DNAT 匹配原始目标；`must`/`bump` 和出站规则基于改写后的有效目标求值，同时保留来源、接口、进程、策略身份和 Host/SNI。DNAT/Host 命中以及请求路由型 HTTP 范围（Surge 脚本、URL Rewrite、Map Local）会提前交接用户态，因此旧目标的 `block` 不会抢先阻断改写（最终目标的 `block` 仍会拒绝）。纯 MITM 保留已选定的内核路由。每个请求在查连接池前完成选路，连接池按实际目标、节点、出站、mark 和 TLS 权威隔离；本地响应无需上游连接。详见 [DNAT 行为](destination-rules.md#dnat-行为) 与 [MITM 插件](mitm-plugins.md)。
- **不扩大捕获**：缺少 DNS 映射不会隐式放宽捕获条件，无关 `direct` 流量继续在内核直通。用户态精确目的匹配不占内核指令槽位，相同域名和静态 IP 条件跨阶段共享。
- **配置代次与 UDP 生命周期**：策略 ID 仅在所属配置代内有效（同一策略被 `default` 和接口共用时共享 ID），DNS relay 合并键也包含策略 ID。UDP 按源 IP + 源端口维持生命周期：活动源保留首次选定的策略和路由，不会因绑定变更或接口重建立即重路由，直到生命周期结束。单源与全局 UDP 资源额度详见 [DNAT 行为](destination-rules.md#dnat-行为)。

## 手动选择与设备集合

`policy: selector` 支持手动切换节点（默认选索引 `0`，可用 `selector(n)` 指定默认索引）。`client(name)` 匹配设备自助加入的 MAC 集合。详见[页面/API 配置](api.md)。

## TCP/UDP 分片

dae 仅在无 mark 直连、无 mark 直通或可信控制平面路径上支持 TCP/UDP 分片。直通适用于已建立的入站 UDP 流，或尚无连通性状态的出站。

- 非首片载荷绝不会被解析为传输层头。
- 若首片被路由到代理、`block` 或 `direct(mark: ...)`，dae 会直接丢弃首片，避免报文经不同路径重组。
- 需要走代理的业务若出现 IP 分片，请调小应用或隧道的 MTU。

## 例子

`geoip.dat` 和 `geosite.dat` 按规则引用按需加载（包括具名规则片段、策略和插件规则中的引用）；未引用时无需安装也不会读取。普通 IP/CIDR、域名和端口规则不依赖它们；`ext:` 和 `mmdb:` 只读指定文件。被引用的文件缺失或损坏会导致规则准备失败。

```shell
### 内置出站：block, direct
# 流量控制 must 和 bump 配置在当前 policy 的 rules {} 中。

### fallback 出站
# 如果没有规则匹配，流量将通过 fallback 出站。
# fallback: my_group

### 域名规则
domain(suffix: v2raya.org) -> my_group # 相当于 domain(v2raya.org) -> my_group
domain(full: dns.google) -> my_group
domain(keyword: facebook) -> my_group
domain(regex: '\.goo.*\.com$') -> my_group
domain(geosite:category-ads) -> block
domain(geosite:cn)->direct

### 目标 IP 规则
dip(8.8.8.8) -> direct
dip(101.97.0.0/16) -> direct
dip(geoip:private) -> direct

### 源 IP 规则
sip(192.168.0.0/24) -> my_group
sip(192.168.50.0/24) -> direct

### 目标端口规则
dport(80) -> direct
dport(10080-30000) -> direct

### 源端口规则
sport(38563) -> direct
sport(10080-30000) -> direct

### 四层协议规则：
l4proto(tcp) -> my_group
l4proto(udp) -> direct

### IP 版本规则：
ipversion(4) -> block
ipversion(6) -> ipv6_group

### 源 MAC 地址规则
mac('02:42:ac:11:00:02') -> direct

### 进程名称规则（绑定 WAN 时仅支持本机进程）
pname(curl) -> direct

### DSCP 规则（匹配 DSCP，可用于绕过 BT），见 https://github.com/daeuniverse/dae/discussions/295
dscp(0x4) -> direct

### 入站接口规则
interface(br-lan) -> direct

### 多个域名规则
domain(keyword: google, suffix: www.twitter.com, suffix: v2raya.org) -> my_group
### 多个 IP 规则
dip(geoip:cn, geoip:private) -> direct
dip(9.9.9.9, 223.5.5.5) -> direct
sip(192.168.0.6, 192.168.0.10, 192.168.0.15) -> direct

### "并"规则
dip(geoip:cn) && dport(80) -> direct
dip(8.8.8.8) && l4proto(tcp) && dport(1-1023, 8443) -> my_group
dip(1.1.1.1) && sip(10.0.0.1, 172.20.0.0/16) -> direct

### "非"规则
!domain(geosite:google-scholar,
        geosite:category-scholar-!cn,
        geosite:category-scholar-cn
    ) -> my_group

### 更复杂一点的规则
domain(geosite:geolocation-!cn) &&
    !domain(geosite:google-scholar,
            geosite:category-scholar-!cn,
            geosite:category-scholar-cn
        ) -> my_group

### 个性化 DAT 文件
domain(ext:"yourdatfile.dat:yourtag")->direct
dip(ext:"yourdatfile.dat:yourtag")->direct

### 设置防火墙标记
# 当您想要将流量重定向到特定接口（例如 wireguard）或用于其他高级用途时，标记非常有用。
# 这里给出了将 Disney 流量重定向到 wg0 的示例。
# 您需要像这样设置 ip 规则和 ip 路由表：
# 1. 将所有标记为 0x800/0x800 的流量设置为使用路由表 1145：
# >> ip rule add fwmark 0x800/0x800 table 1145
# >> ip -6 rule add fwmark 0x800/0x800 table 1145
# 2. 设置路由表 1145 的默认路由：
# >> ip route add default dev wg0 scope global table 1145
# >> ip -6 route add default dev wg0 scope global table 1145
# 注意：接口 wg0，标记 0x800，表 1145 可以通过首选项设置，但不能冲突。
# 3. 在 dae 配置文件中设置路由规则。
domain(geosite:disney) -> direct(mark: 0x800)

### 目标 group 不存活时跳过规则
# 如果规则显式启用 "skip_while_noalive" 或从组继承该设置，那么只有当目标 group 可用时，该规则才
# 生效。当 group 不可用时，该规则被视为未命中，路由继续向下匹配后续规则（直至
# fallback）。
# 当你希望特定流量走特定出口、但这并非必需时很有用：出口故障时流量会透明地降级到
# 通用规则。
# 它可以作为裸参数书写，也可以显式给出值：
domain(geosite:category-games) -> game_proxy(skip_while_noalive)
domain(geosite:category-games) -> game_proxy(skip_while_noalive: true)
# 注意：
# - 若目标对当前协议和 IP 地址族已发布为不可用，立即跳过规则，选举期间或 reroute_mode 为 "while_possible" 时也如此。未启用跳过的规则仍按
#   no_connectivity_behavior 降级。
# - 只允许用于用户自定义 group 和直接节点目标。"direct" 和 "block" 不参与连通性检查，对它们使用该注解会导致配置错误。
# - fallback 不继承组默认值；在 fallback 上显式启用跳过会报配置错误。
# - 可以与其他参数组合，例如 -> my_group(mark: 0x1000, skip_while_noalive)。
```

## Bridge 成员接口匹配

将 `global.lan_interface` 设为 `br-lan` 后，`interface(name)` 可以匹配网桥本身，也可以匹配报文进入网桥时经过的成员接口。例如，成员接口 `lan` 和 `direct` 可以分别使用不同路由：

```text
routing {
    interface(direct) -> direct
    interface(lan) -> my_group
    fallback: direct
}
```

- `interface(br-lan)` 匹配两个成员的流量；多值条件匹配任一名称即可；`!interface(lan,direct)` 要求捕获接口和入口成员都不匹配。未解析出的接口绝不会以索引 `0` 命中。
- 只有一个 LAN 网桥 `br-lan` 时，只引用 `br-lan` 的规则直接按捕获接口匹配。如果生效的 `interface(name)` 规则引用了与某个已绑定 LAN 网桥不同的接口名，dae 才会挂载系统级 eBPF 收包观察程序。尚未出现的成员接口名也会启用观察，以支持热插拔。可以保持 `br_netfilter` 未加载，并沿用现有的网桥防火墙配置。该程序为网桥主接口上捕获的报文识别入口成员。直接绑定 `br-lan.100` 等 VLAN 接口时，这条路径不适用。
- 如果 bridge netfilter 已记录入口成员，dae 优先采用该值。在网桥上运行 generic `xdp.frags` 时，内核可能在分类前更换报文缓冲区。dae 会跟踪这次替换。如果内核缺少对应的可选挂载点，被替换的报文仍可使用 netfilter 元数据。两个来源都无法确定成员时，`interface(name)` 只比较捕获接口。
- **传递行为**：成员身份会保留到 UDP 缓存和用户态重路由中。策略的 `interface {}` 绑定仍按捕获接口选策略，成员区分请在策略内用 `interface(name)`。

## policy 内 `rules {}` 的流量控制

在策略的 `rules {}` 中配置 `must` 和 `bump`，它们在该策略的普通出站规则之前执行：

- **`must`**：跳过自动 DNS 接管，继续走普通路由选出站。
- **`bump`**：强制交由用户态重新路由，出站和 mark 仍由 `routing {}` 决定。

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

- 两者独立于 MITM，可同时命中且不受书写顺序影响。`must` 不会取消显式 `bump`、MITM 或 DNAT 捕获。
- 整个控制段跑完后才决定是否交接用户态，域名歧义不会遮蔽后续确定性的 `must` 或捕获动作。
- 正向 `domain()` 过滤需要已有 DNS 映射才能选中原本的内核直连；未命中的 `direct` 流量继续在 eBPF 直通，不会扩大捕获。
- 命名策略不继承默认策略的 `rules {}`；匿名默认策略可以定义自己的 `rules {}`。与 DNAT 的组合用法见 [policy.rules 配置](destination-rules.md)。
