# dae 与 OPNsense：最佳实践

[**简体中文**](dae-with-opnsense.md) | [**English**](../../en/tutorials/dae-with-opnsense.md)

本教程介绍如何将 dae 以旁挂方式接入 OPNsense：dae 运行在独立的 Linux 宿主机上，通过以太网（物理直连、Linux 网桥或 SR-IOV）与 OPNsense 相连。

## 接口规划

为 OPNsense 与 dae 之间的互联接口分配一个**独立于 OPN LAN 的网段**。假设该接口在 OPNsense 上命名为 `wan_proxy`：

```text
OPN LAN:       192.168.1.1/24
OPN wan_proxy: 192.168.2.2     网关：自动检测
dae enp1s0:    192.168.2.1     网关：192.168.2.2
```

## 在 OPNsense 上配置分流

1. **配置 GeoIP 数据库**：在 `防火墙：别名：GeoIP 设置` 中启用 GeoIP，参考 [OPNsense 官方文档](https://docs.opnsense.org/manual/how-tos/maxmind_geo_ip.html)。
2. **创建 GeoIP 别名**：在 `防火墙：别名：别名` 中添加 `proxyip`（类型选 `GeoIP`），在 `Asia` 区域勾选 `China`（或你所在国家/地区）。
3. **添加额外 IP 列表（可选）**：在 `防火墙：别名：别名` 中添加 `proxyip_ex`（类型选 `URL Table`），填入外部 CIDR 列表链接（每行一条 CIDR）。
4. **创建保留地址别名**：在 `防火墙：别名：别名` 中添加 `__private_network`（类型选 `Network`），填入所有保留地址段（或仅填内网实际使用的网段，参考[保留 IP 地址](https://www.wikiwand.com/zh-hant/保留IP地址)）。
5. **聚合别名**：在 `防火墙：别名：别名` 中添加 `proxyroute`（类型选 `Network group`），将 `proxyip`、`proxyip_ex`（如有）、`__private_network` 和系统内置的 `__lo0_network` 合并到一起。
6. **添加 dae 网关**：在 `系统：网关：单个` 中新建网关 `proxy`，接口选 `wan_proxy`，IP 填 dae 的地址 `192.168.2.1`。优先级必须低于默认网关（例如默认网关设 `254`，这里设 `255`）。
7. **添加浮动分流规则**：在 `防火墙：规则：浮动` 中新建规则：

   | 项目 | 配置 |
   | --- | --- |
   | 操作 | 通过 |
   | 快速 | 勾选 |
   | 接口 | LAN |
   | 方向 | in |
   | TCP/IP 版本 | IPv4 |
   | 协议 | TCP/UDP |
   | 目标 / 反转 | 勾选 |
   | 目标 | `proxyroute` |
   | 网关 | `proxy` |

   如需排除特定局域网设备，可通过**源 / 反转**将其排除，使其流量不经过 dae。
8. **放行 dae 回程流量**：在 `防火墙：规则：wan_proxy` 中新建规则，保持全部默认项并保存。
9. **代理 OPNsense 自身流量（可选）**：如需让 OPNsense 自身访问走代理（如 Google Drive 配置备份），在 `系统：路由：配置` 中为目标 IP 段添加静态路由指向网关 `proxy`。不建议在浮动规则中处理 WAN 流量，以免引发路由环路。

## 让 DNS 与直连流量正常通过 dae

本节只涉及 DNS 转发与直连排障，dae 自身的 `routing` 写法请参考主配置文档。

### 让 DNS 请求经过 dae（用于域名分流）

dae 从其转发的 DNS 应答中提取域名–IP 映射——它不监听 `53` 端口，只要 DNS 报文经过 dae 路由即可。域名规则和嗅探域名校验都依赖这份证据（详见 [DNS 配置](../configuration/dns.md)）。如果不使用域名规则，可跳过以下两步：

1. **配置 Unbound 查询转发**：在 `服务：Unbound DNS：查询转发` 中将请求转发至指定公共 DNS（例如 OpenDNS `208.67.222.222`）。不要使用运营商下发的 DNS，方便排障时继续用 `dig`/`nslookup` 直查上游 DNS。
2. **添加静态路由**：在 `系统：路由：配置` 中为 `208.67.222.222/32` 添加静态路由，网关设为 `proxy`。

完成后，DNS 请求会经过 dae 并转发至原目标服务器；如需改发其他上游，可启用可选的 `dns-router` 插件。

### 解决“代理正常但直连不通”

dae 不会对直连流量做 SNAT。如果流量先被 OPNsense 分流到 dae，又命中了 dae `routing` 中的 `direct` 规则（例如 Steam 流量送入 dae 后命中 `domain(geosite:steam@cn) -> direct`），可能出现无法登录或下载的问题。在运行 dae 的 Linux 主机上配置 NAT（SNAT / MASQUERADE）即可解决。

## 性能优化

将 OPNsense 与 dae 之间互联链路的 MTU 从 `1500` 调整为 `9000`（两端接口及中间链路/网桥需同步修改），可降低 CPU 负载。
