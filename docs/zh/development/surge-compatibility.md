# Surge 脚本兼容边界

`surge` 插件的目标是运行 Surge 脚本，核心场景是 MITM 下的 `http-request` 与 `http-response` 脚本；模块解析、重写、持久化存储和脚本 HTTP 客户端作为配套能力提供。配置方法见[配置指南](../configuration/surge-module.md)，详细 API 支持与差异见[支持范围](../configuration/surge-module-support.md)。

## 执行职责与隔离模型

- **后端选择**：插件解析 `sgmodule`，在匹配的请求或响应上通过编译期选定的 QuickJS 或 Node.js 后端执行脚本并应用结果。两种后端共享宿主 API 和出站客户端，单个二进制只内置一种后端。
- **宿主边界**：HTTP/TLS 终结、连接生命周期与实际选路由 dae 宿主负责，脚本发起的 HTTP 请求复用宿主路由客户端。运行时统一处理完成协议、超时、取消、正文内存预算和通知；脚本正常调用 `$done()` 仅表示执行结束，不代表业务操作成功。
- **执行域与 LAN 隔离**：
  - 实例选项 `isolate_lan` 默认为 `true`。可在 dae 模块描述符中按模块级或精确脚本名覆盖（优先级：**脚本 > 模块 > 实例**），不扩展 `sgmodule` 语法。
  - `scope` 表示有效执行域，明确区分本机（local）、设备（device，唯一携带 MAC）和未知（unknown）。关闭隔离时所有来源共享本机分区（存在跨客户端 Cookie/token 共享风险），且修改隔离设置不会自动迁移已有分区。

| 触发类型 | 执行与存储分区行为 |
| --- | --- |
| HTTP / DNS | 同有效执行域内按 key 共享存储；隔离模式下本机用本机分区、LAN 用宿主确认的直连 MAC，未知身份读返回 `null`、写/删返回 `false` 且绕过 DNS 脚本缓存；DNS 脚本通过 Host 引用触发 |
| `cron` | 每次先在本机运行一次（不依赖 LAN 发现、MITM 或 CA）；开启 LAN 隔离时，额外对每个当前启用 MITM 的设备 MAC 各运行一次；关闭隔离时仅本机运行一次 |
| `generic` | 未指定 MAC 时恒为本机执行 |

- **共享约束**：capture 与 cron 的隔离策略须保持一致才能共享同一分区。所有执行域共享实例并发名额；后台脚本发起的 HTTP 请求仍走 daemon 路由。

## MITM 与内核直通

- MITM 只捕获模块声明的域名/IP 与对应端口；脚本匹配、Host/DNAT 和重写均受此范围约束，不会为了获取 SNI/Host 扩大捕获面。
- 未命中捕获条件的 `direct` 流量继续在内核直通；缺少 DNS 域名映射时沿用普通路由规则，不增加用户态兜底。
- 已被捕获后选择 `direct` 的请求，以及脚本主动发起的 HTTP 直连，均由用户态拨号，不等同于内核直通。

## 不支持的脚本类型（`rule` 与 `event`）

解析时遇到以下两类脚本会记录警告并忽略，参见 Surge 官方 [rule](https://manual.nssurge.com/scripting/rule.html) 与 [event](https://manual.nssurge.com/scripting/event.html) 契约：

- **`rule`**：Surge 规则链中的同步条件脚本（以 `$done({matched: boolean})` 决定匹配）。dae 将静态 `[Rule]` 子集编译进原生路由，任意 JS 无法直接进入内核规则链，也不能用后台任务或全流量捕获代替。
- **`event`**：依赖宿主启动、重载、网络变化与系统通知事件。后台执行器仅提供运行能力，插件激活不等同于 Surge 的启动事件，因此不套用 `cron`/`generic` 触发。

## API 兼容边界

- 兼容以脚本可观察的输入、返回值和副作用为准，不以函数同名代替实际语义。新增能力须复用宿主的路由、资源限制与取消机制，保持实例隔离，并在 QuickJS 与 Node.js 后端之间维持一致行为；不引入 dae 专有 JS 全局对象。
- `$httpClient.policy` 通过宿主选择已加载的出站组，只作用于脚本主动发起的请求，保留目的地址规则、客户端身份和 mark，不影响捕获规则或原连接路由。脚本专用组需通过 `http_policies` 声明依赖；`$httpClient` 的 `insecure: true` 默认拒绝，仅在实例配置 `allow_insecure: true` 时启用，且使用独立 TLS 连接池以免污染正常校验连接池。基础 `fetch` 复用同一客户端、资源限制和逐请求取消机制，始终执行正常 TLS 校验。
- `$utils.geoip` / `ipasn` / `ipaso` 复用 dae 宿主管理的 GeoIP/MMDB 资源（首次查询按需加载、热重载且不影响未变实例，过滤私网等非公网 IP 及非 ISO 国家标签）；标准 Web Crypto（`crypto.getRandomValues`、`crypto.randomUUID` 与 `crypto.subtle` 受支持子集）由 Go 标准库提供并受宿主输入大小限制。
- `$environment` 报告 dae 宿主信息；脚本通知写入日志并保留在插件状态中，不模拟 Surge 应用界面或平台系统集成。`policy-descriptor`、`$network`、`$surge`、`$httpAPI`、HTTP/2 `trailers`、定时/手动脚本输出以及各 API 具体差异见[支持范围](../configuration/surge-module-support.md)。
