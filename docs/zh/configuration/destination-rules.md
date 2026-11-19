# policy.rules：流量控制与 DNAT

`rules {}` 配置在所属 routing policy 内（或匿名默认策略的 `routing` 内），仅对选中的策略生效，策略之间不继承。连接命中策略后，按固定顺序执行：**按原始目标执行 DNAT → 按改写后的目标执行 `must`/`bump` → 由策略正文选择出站和 mark**。整个过程保留来源、接口、进程和策略身份，且独立于 MITM、JS 和 Surge 开关，不修改 DNS 报文内容。

```text
routing {
  rules {
    pname(mosdns) -> must
    domain(full: api.example.com) && l4proto(tcp) -> bump
    domain(full: api.example.com) && dport(443) -> dnat(198.51.100.20)
    sip(192.168.10.0/24) && dip(192.0.2.0/24) -> dnat(198.51.100.30)
    ipversion(6) && domain(suffix: example.net) -> dnat('2001:db8::20')
  }
  fallback: direct
}
```

## 语法与动作

左侧过滤条件与普通 `routing` 完全一致，支持 `domain`、`dip`、`sip`、`sport`、`dport`、`l4proto`、`ipversion`、`mac`、`client`、`pname`、`interface`、`dscp`、别名、`!`、多值、`&&` 以及数据集展开。右侧动作如下：

| 动作 | 作用 |
| --- | --- |
| `must` | 跳过自动 DNS 接管，继续由普通 `routing` 选择出站。无参数。 |
| `bump` | 强制交由用户态重新路由，出站和 mark 仍由 `routing` 决定。无参数。 |
| `dnat(ip)` / `dnat('IP:port')` | 覆盖实际拨号目标；省略端口时保留原端口。仅接受单个 IPv4/IPv6 字面量及可选非零端口，不接受 CIDR、zone 或域名。 |

组合与执行规则：

- **可同时命中**：三个动作互不排斥。`must` 不等于强制直连，也不会取消 `bump`、MITM 或 DNAT；`must` 和 `bump` 的书写顺序不影响组合结果，控制段结束时统一处理域名歧义。
- **阶段顺序**：API 精确直通最先执行，其后依次为目的地址改写、流量控制和普通路由。内核命中 DNAT/Host 候选后会立即交给用户态，不会先按旧地址提交出站、mark、`must` 或 `block`；未命中候选的流量继续走普通内核路径。
- **控制与出站分开写**：控制条件在所有普通路由之前判断。例如让 `naiveproxy` 跳过自动 DNS 接管并直连：

```text
routing {
  rules {
    pname(naiveproxy) -> must
  }
  pname(naiveproxy) -> direct
  # 其余路由和 fallback ...
}
```

### 复用流量片段

`rules {}` 支持 `use: name` 和 `条件 -> use(name)`，与策略正文共用 `routing.rule_set` 命名空间，但两种片段严格区分：

- 流量片段只能包含 `dnat`、`must`、`bump` 及其他流量片段引用，只能被 `rules {}` 引用。
- 出站片段只能在策略正文引用；混用动作或跨阶段引用会报错。
- DNAT 保留展开后的规则顺序；引用条件在各阶段分别求值（DNAT 看原始目标，`must`/`bump` 看改写后的目标）。`rules {}` 写在策略的任意位置都不改变阶段顺序。

```text
routing {
  rule_set {
    dns_controls {
      pname(mosdns) -> must
      client(direct) && dport(53) -> dnat('127.0.0.54:53')
    }
  }
  policy {
    main {
      rules { use: dns_controls }
      fallback: direct
    }
    tor { fallback: tor }
  }
  default: main
  interface { tor: tor }
}
```

上例中 `tor` 策略不会执行 `main.rules`。MITM、Surge Host 和插件路由仍按全局作用域生效，自动 DNS 接管也保持独立语义。插件配置位于顶层 `plugins`，HTTP/TLS 设置位于顶层 `mitm`。规则片段与接口绑定详见[路由规则集](routing.md)。

## DNAT 行为

### 匹配顺序与改写效果

- **优先级与首命中**：选中 policy 的手写 DNAT 规则按展开顺序在前，全局插件规则按内部顺序在后，首个匹配决定最终目标（省略端口时保留原端口）。不会递归改写（`A → B` 之后不会再触发 `B → C`）。
- **协议粒度**：TCP 每条连接决策一次；被捕获的普通 UDP association 固定实际目标并在回包时还原原来源；DNS 按请求透传（原端口 53 改写到其他端口后仍按 DNS 处理）。
- **按新目标重新路由**：用户态先确定目标（不阻断独立的 `must`/`bump`），随后的 `direct`/`proxy`/`block`、`mark`、`must` 和 `skip_while_noalive` 都基于改写后的目的 IP、端口和地址族重新求值，同时保留原始来源、接口、进程、MAC、DSCP、策略及 Host/SNI。原生 DNAT 同时适用于 `direct` 和 `proxy`。
- **示例**：命中 `dip(192.0.2.1) -> dnat(198.51.100.1)` 后，后续 `dip(198.51.100.1) -> proxy` 会生效；旧目标上的 `dip(192.0.2.1) -> block` 不会抢先阻断改写，但新目标若命中 `block` 则直接拒绝拨号。若用户态精确匹配未命中，则按原目标走正常流量控制与路由。
- **主机名与失败处理**：应用层 HTTP Host、TLS SNI 和证书校验名称保持原语义。改写后的目标连接失败时直接返回失败，不会静默回退到原 IP。

### 内核捕获与域名匹配

- **不扩大捕获范围**：内核捕获保留完整过滤条件（含 `domain()`），沿用已有 DNS 域名—IP 映射，无关 `direct` 流量继续在 eBPF 内核直通。缺少映射时，正向域名规则不会主动捕获内核直连；取反条件沿用普通路由语义，可能匹配更广范围。
- **用户态精确判定**：用户态根据连接可嗅探到的 TLS SNI、HTTP Host 或 QUIC 精确判断。无法取得主机名时，含 `domain()` 的规则（包括取反规则）一律不匹配并继续检查后续规则。DNS 请求的 qname 不会用来把 DNS 服务器连接当作被查询网站。详见 [DNS](dns.md)。

### UDP 会话保持与资源上限

UDP 按源 IP + 源端口维持会话：活动源会保留首次选定的策略、节点和目的地址规则快照，不会因重载、节点列表或设备集合变化而重新选路；只有显式终止策略或共享资源失效结束该会话后，下一次报文才启用新配置。

- 每个原始目标的 DNAT 选择由会话种子和匹配规则固定，缓存淘汰或子连接重建都不会重新随机。
- 两个不同原始目标被改写到同一目标 IP 时，仍使用独立子连接以正确还原回包来源。
- 重载前完全绕过用户态的 UDP 流没有可继承的会话状态。各组件职责见[项目结构](../design/project-structure.md)。

| 维度 | 资源项 | 上限 / 回收行为 |
| --- | --- | --- |
| 单 UDP 源 | 转发子连接 | 最多 64 个（空闲约 1 分钟回收，不改变源选择） |
| 单 UDP 源 | 目的地址缓存 | 最多 256 项（空闲约 1 分钟回收） |
| 单 UDP 源 | 域名活动键 | 最多 256 项（与共享统计源一致，子连接不重复计为逻辑源会话） |
| 单 UDP 源 | HTTP/3 首个 MITM bridge | 随源会话退出 |
| 全局 daemon | 源会话总数 | 最多 4,096 个 |
| 全局 daemon | 转发 packet 资源 | 共用 2,048 个额度（含协议内部固定目标子流；关闭完成前持续占用，满额时拒绝新增，已有连接不受影响） |

### 适用范围与 Surge Host

- **不支持的场景**：仅覆盖现有 TCP/UDP 转发路径，不提供 ICMP NAT、HTTP/3 解密或额外的 IP 分片转发。遇到 ECH 或无法嗅探主机名的协议，请改用 IP、端口、来源等条件。
- **编译与容量**：内核加载目的地址捕获、流量控制和出站规则；用户态由独立的 `DestinationProgram` 执行精确匹配，不占内核指令槽位。相同域名条件与静态 IP 集合跨阶段共享；内核指令、用户态目的地址指令与域名条件分别检查容量，超限时在准备阶段报错。
- **Surge `[Host]`**：字面 `IP → IP` 条目编译为同一套目的地址计划，对 `direct` 和 `proxy` 都生效，且优先于 `dial_target_override`（Host/SNI 语义不变）。域名与通配符条目由 DNS 处理，不自动生成 DNAT。`use-local-host-item-for-proxy` 控制被截获的代理连接是否保留域名静态 Host 的 DNS IP，见 [Surge 支持范围](surge-module-support.md)。
