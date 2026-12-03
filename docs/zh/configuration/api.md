# 页面与运行时 API

dae 提供 HTTP(S) 管理页面和运行时 API，用于切换选择器节点、管理局域网设备集合、查看运行状态及执行管理操作。

- **独立 CLI、Go SDK 与前端构建**：[API 与独立客户端开发](api-client.md)
- **机器可读接口定义**：[OpenAPI 文档](../../api/openapi.json)
- **规则解释与管理员 MAC 管理**：[规则解释与设备管理](explain.md)
- **实时流、拓扑、L7 检视与 TLS 密钥日志**：[运行时可观测性](observability.md)
- **信任边界、监听器与会话生命周期**：[访问控制设计](../design/api-access-control.md)

最小示例配置：

```text
global {
  lan_interface: br-lan
}
api {
  listen: '9080'
  user_key: 'replace-with-a-user-key'
  admin_key: 'replace-with-a-different-admin-key'
  allow_lan_anonymous: true
}
group {
  manual {
    filter: subtag(my_sub)
    policy: selector
    # track_all: true  # 持续监测全部候选节点；修改后需 dae reload
  }
}
client {
  work {
    description: '加入后通过所选节点访问工作服务'
  }
}
routing {
  client(work) && domain(suffix: example.com) -> manual
  fallback: direct
}
```

## 权限与连接

本地 Unix socket `/var/run/dae.sock`（权限 `0600`）始终提供完整管理员 API 且无需 API key。`api.listen` 控制可选的 TCP 监听：

| `api.listen` 取值 | 监听与路由行为 |
| --- | --- |
| 留空（默认） | 禁用 TCP 监听，仅通过 `/var/run/dae.sock` 提供 API。 |
| 裸端口（如 `'9080'`） | 必须配置 `global.lan_interface`。绑定匹配的入口接口并跟随接口增删；暂无匹配接口时等待，不会回退为监听全部地址。 |
| 显式 IP:port（如 `'192.168.1.1:9080'`） | 绑定该地址；仅在本机持有该 IP 期间享有内核旁路。拒绝显式 IPv6 链路本地地址及 `%zone` 字面量，请改用裸端口加 `global.lan_interface`。 |
| 通配地址（`'0.0.0.0:9080'`、`'[::]:9080'`） | 遵循 Go `tcp` 与系统能力，两者均可能同时接受 IPv4 和 IPv6（`0.0.0.0` 不代表仅 IPv4）。 |

监听器关键规则：

- **同端口提供 HTTP/HTTPS**：HTTP 与 HTTPS 共用 `api.listen`；HTTPS 使用守护进程的持久化 CA，与 MITM 是否开启无关。原生直连客户端必须使用实际监听的 IP 字面地址；域名访问需经 HTTPS 反向代理。
- **网桥、bond 与热插拔**：裸端口拒绝 bridge、bond 等 master 的从接口，因为本机 TCP 流量交付给 master 而非从接口。要保留原入口范围请改用显式 IP:port；仅当 master 的所有端口都属于 LAN 入口时才绑定 master。裸端口模式下，内核路由旁路与设备路由豁免要求目的为本机地址、TCP 端口匹配且逻辑 LAN 入口存在活动监听 socket（目的 IP 不必属于该入口接口）。热插拔遇到端口临时占用会自动退避重试，无需再次触发接口事件。
- **地址变更与重载**：本机地址变化会自动原子更新 API 旁路与设备路由豁免共用的地址集合，不替换控制面也不中断管理服务（准备或发布失败时保留原集合并重试）。同一 LAN 端点的 `lan_interface` pattern 更新保留交集接口的 socket；无法复用的绑定类型切换可能因端口冲突失败（保留原服务），这类变更需要重启。

### 角色与鉴权

| 权限 | 授权方式 | 功能 |
| --- | --- | --- |
| 普通用户 | HTTPS `user_key` / `admin_key` 或其会话 Cookie；开启 `allow_lan_anonymous` 后的已验证直连 LAN | 全局 status、metrics、selector 读取、CA 下载与信任验证；已识别设备的自身设置、状态与 MITM 验证 |
| 管理员 | HTTPS `admin_key` 或其会话 Cookie；受文件权限保护的 Unix socket | 包含全部普通权限，以及节点切换、探测、脚本、重载、资源刷新、跨设备 MAC 管理、规则解释、路由影响预览、运行时可观测性（`/api/moon/*`）与 pprof |

- **密钥与 HTTPS**：`user_key` 与 `admin_key` 必须不同；未配置 `admin_key` 时无法远程管理；`allow_lan_anonymous` 永远只授予普通权限。两类 key 均不证明设备身份：`/api/device*` 接口仍会校验当前 LAN 连接，且设备写操作要求真实以太网 MAC。远程管理员和 Unix 客户端可通过显式 MAC 接口管理其他设备。
- **TCP 上的 HTTP 与 HTTPS**：所有经 TCP 的管理与监控接口均需 HTTPS（含匿名 LAN）。开启 `allow_lan_anonymous` 后，已验证直连 LAN 客户端仅能通过 HTTP 访问 CA 元数据、证书下载与挑战创建（挑战证明始终要求 HTTPS；HTTP 安装页不发送凭据也不加载管理控件）。未开启时请从 Unix socket 导出 CA 并经可信渠道分发。
- **浏览器会话**：仅原始 `user_key` 或 `admin_key` 可通过 HTTPS 登录（`PUT /api/session`），返回 `{role, expires_at}` 并写入 `__Host-dae-session` Cookie（`Secure; HttpOnly; SameSite=Strict; Path=/`，无 `Domain`，按角色及 API 主机/端口签名，7 天绝对到期）。已有 Cookie、匿名 LAN 与 Unix 隐式权限不能签发或延长会话。页面以 `credentials: include` 请求管理接口，不保存原始 key 也不向 JavaScript 暴露凭据。`DELETE /api/session` 清除浏览器 Cookie（包括已过期的），但已复制的会话需等到期或轮换对应 key 才失效。由于 Cookie 不按端口隔离，请确保同主机/IP 上的其他 HTTPS 服务可信，或使用专用管理主机名。同作用域标签页共享登录态。显式 `Authorization` 优先级最高：错误 key 不回退 Cookie，错误 Cookie 不回退匿名 LAN，正确原始 key 可替换过期会话。
- **浏览器来源（`web_origins`）**：精确 HTTP(S) origin 白名单（不含路径，规范化主机大小写与默认端口），由浏览器 API 与监控请求共用（含带 key/Cookie 请求），默认仅允许同源（协议、主机、端口全同）。同站跨源页面（如 `https://192.168.1.1:8443` 访问 `https://192.168.1.1:9080`）须显式加入白名单。携带 `Sec-Fetch-Site: cross-site` 的管理请求一律拒绝（不同 LAN IP 不属于同站）。CLI 与 Prometheus 等无 `Origin` 的原始 key 调用不受 `web_origins` 影响。
- **反向代理**：独立前端在页面加载时从部署的 `dae-web.json` 读取 API 目标（默认同源 `/api/`）。代理两段均须使用 TLS，上游须验证 dae CA、将 `Host` 改写为实际 API IP:port、保留已列入 `web_origins` 的页面 `Origin`，并无条件设置 `X-Dae-Proxy: 1`；禁止 HTTP 或 Unix 上游。代理/转发头只会减权：经代理的请求保留 key/Cookie 管理、显式 MAC 管理与 CA 下载，但不可使用匿名 LAN、自身设备接口与浏览器 CA/MITM 验证。详见[同源 HTTPS 反向代理示例](api-client.md#同源-https-反向代理)。
- **功能开关**：`api.web` 默认 `true`（`make WEBUI=n` 完全不编入静态页）；`/metrics` 始终作为普通用户 API 提供且无独立开关；`api.pprof` 默认 `false`，开启后 `/debug/pprof/` 需要管理员权限。

完整的信任边界及监听器、会话生命周期见[访问控制设计](../design/api-access-control.md)。

## 使用与持久化

页面可见时每 2 秒刷新设备与已授权的全局状态（速率采用 5 秒采样、最多 1 分钟历史），切到后台时暂停轮询，请求失败会展示更新时间与重试状态。

### 管理页面功能

- **Selectors**：普通用户可查看状态，管理员可切换节点、重置默认并触发探测；切换对使用该组的所有设备生效。
  - `selector` 默认只持续检测当前选中节点（启动屏障也只等待该节点）；切换后立即检测新节点并暂停旧节点的周期检测（正在进行的检测可完成）。自动策略范围见[自动节点选择](outbound-selection.md)。
  - 可搜索下拉框收起时显示当前节点，展开后可滚动查看大量候选与长名称。点击节点旁的 **Test** 或整组 **Test All** 会触发一轮组配置的 DNS 连通性探测，不改变选择或监测范围；未测节点显示 **Not tested**。
  - 在 selector 的 `group` 块中配置 `track_all: true` 并重载即可持续监测全部候选（沿用组的检测间隔；纯配置文件选项，仅适用于 `selector`，不通过 `group(name)` 继承；启动屏障仍只等待选中节点）。开启后页面显示 **Monitoring all nodes**，替代所有 **Test / Test All** 按钮。
  - `dae status`（文本/verbose/JSON）对 selector 组仅展示选中、持续追踪、正在检测或仍有活动连接的节点；空闲未追踪候选在 `/api/selectors` 与页面保留上次结果，组及全局总流量仍计入这些路径。
  - 裸 `selector` 没有默认节点（优先恢复已保存选择，否则选首个候选，无默认徽章或 **Reset Default** 按钮）；仅显式 `selector(n)`（含 `selector(0)`）声明默认路径索引。
- **This Device**：当前设备可加入多个 `client(name)` MAC 集合（仍按路由顺序匹配）。
  - API 连接须经 `global.lan_interface`（支持通配符）进入，以太网身份还要求回程路由直连且源 MAC 与该路由接口的 ARP/NDP 邻居一致。更换 MAC 后需重新加入。识别失败返回 `403`，已授权的节点列表读取与 CA 下载仍可用。
  - 入口观测记录 TCP 端点、链路类型、时间戳与接口索引，有效期 30 秒且对应 LAN 钩子须保持挂载（保留数据路径的重载会保留记录，新数据路径代次清空）。IPv6 链路本地端点的 zone 须沿接收方向经 VLAN、网桥或 bond 对应到观测入口——例如 `enp1s0f0np0 → lan（VLAN）→ br-lan` 可保留 `lan_interface: lan`，同时将 `api.listen` 设为显式 IP:port 而非裸端口。
  - 缺少以太网身份（如纯 IP 入口）时，页面仍显示当前 IP 连接与入口接口（管理员只读诊断也可用），但设备流量、MAC 集合修改/对比、单设备 MITM 设置与 MITM 测试均要求可验证的以太网 MAC（管理员登录无法替代）。
  - `client` 块的纯文本 `description` 用作页面与无障碍标签的显示名称（配置了简介时只显示简介，否则显示集合名；API 仍使用配置集合名）。路由引用或配置了内核导出的集合都会展示，重复定义报错；简介随 `dae reload` 更新，不影响现有成员。
  - 管理员展开成员设置后可查看 **Referenced** 关联规则（不求值目标也不改变成员）。折叠行以圆点显示 Policy 状态：绿色 **Applies**、灰色 **Does not apply**、黄色 **Unknown**（悬停与辅助标签含策略名和状态）。展开后独立展示 **Rules**、完整 **Policy** 标签以及成员变更前后的谓词值。`policy_match` 独立于规则 `match`；多活动策略且缺少入口信息时适用性为未知；共享片段保留各策略引用，系统或插件全局引用仅列一次，DNAT 保留目标 IP 与可选端口。**Compare a target** 会针对具体目标流量计算完整条件与规则顺序（**Uncertain** 表示上下文尚不足以确定完整结论）。
- **This Device Status**：当前设备的活动/累计连接、上下行流量、近期速率与实际使用的出站（无需管理员登录）。IPv4/IPv6 按入口 MAC 合并统计。口径为用户态上游连接（含 splice 加速，不含内核直通、本地 HTTP/DNS 响应与守护进程后台请求）。累计值跨 reload 保留；空闲满 1 分钟历史过期后回收（再次出现开启新的 `started_at` 周期）；重启归零。
- **Global Status**：版本、运行时长、全局连接/流量、出站/节点状态、域名表和插件状态（普通权限可读；无匿名 LAN 权限时退出登录即清空）。
- **HTTPS Modules**：为当前设备选择 **Router default**（跟随并显示 `mitm.client_source_address`）、**On** 或 **Off**（覆盖配置，含显式关闭）。开启前请先[安装并信任 CA](certificate.md)，否则该设备 HTTPS 连接将失败。浏览器验证 CA 前该区域持续提示警告；开启期间页面自动检测 CA，失败显示红色告警；**Test certificate** 可分别验证浏览器 CA 信任与透明 MITM 链路。

### 运行时状态持久化

运行期修改持久化在 `$DAE_LOCATION_CACHE/runtime-state.json`（默认 `/var/lib/dae/runtime-state.json`，权限 `0600`），跨重载、重启及关闭 API 保留，不改写主配置。已有连接与 UDP 会话保持原路径。

- **来源标签与重置**：选择器与 HTTPS 模块统一标注 **Default** 或 **Custom**。**Reset Default** 仅在 `selector(n)` 显式配置了默认节点时出现；MITM 重置始终清除当前设备覆盖。
- **选择器引用匹配规则**：保存的是完整逻辑路径引用（每跳来源与名称、入口地址族、显式 interface/mark，省略 mark 时保留继承关系），而非运行时节点 ID。候选重排、priority、TLS、multiplex、全局 mark 或探测参数变动不会破坏已保存选择。本地节点按配置名匹配，订阅节点按订阅标签与名称匹配（无标签订阅使用订阅地址指纹）。唯一同名节点可跟随地址或凭据更新；重名节点通过链接指纹消歧（不存原文或凭据），因此同源重名节点即使另一节点消失也必须继续匹配原指纹。
- **临时回退（Temporary fallback）**：当已保存路径被 filter 排除、入口地址族缺失或匹配有歧义时，保留偏好并临时使用显式默认或首个候选（页面提示 **Temporary fallback**）。后续 reload 路径恢复后自动切回；回退期间任选其他节点（包括当前回退节点）会覆盖保存偏好。健康检查失败本身不会清除或更改选择。
- **手工编辑**：文件系统事件（含原子替换）会触发热重载；内容非法、应用失败或文件暂时缺失时保留当前状态。拒绝未知字段，`track_all` 不可在此覆盖。避免与 API 同时修改：

```json
{
  "selectors": {},
  "clients": {"work": ["02:00:00:00:00:50"]},
  "mitm": {"02:00:00:00:00:50": true}
}
```

保留全部三个顶层对象，MAC 用小写冒号格式，删除对应条目即可清除覆盖或成员；`selectors` 的值为路径对象（`nodes`、`ipversion`、`interface` 及可选 `mark`），建议通过页面或 `dae selector set` 写入。

## 导出 MAC 集合

在 `client` 块中配置 `ipset`、`nftset` 或同时配置两者，可将设备集合同步到内核防火墙集合。导出集合即使未被路由引用也会显示在设备页面：

```text
client {
  work {
    description: '加入工作设备集合'
    ipset: dae_work
    nftset: 'inet/filter/dae_work'
  }
}
```

- **后端格式**：`ipset` 创建 `hash:mac`；`nftset` 格式为 `family/table/set`（支持 `inet`、`ip`、`ip6`、`bridge`、`netdev`、`arp`），创建 `ether_addr` set。仅同步 MAC（不解析 IP 或生成带值 map）。需要内核支持与 `CAP_NET_ADMIN`，不依赖命令行工具。
- **同步机制**：启动、配置重载与成员变更时同步，失败时尝试回滚。各后端各自原子更新，但多个后端与 dae 路由之间不构成单一事务。
- **集合约束**：集合必须专供单个 `client` 使用，不可跨 client 共享。dae 会创建缺失的表/集合并替换全部成员，不改动防火墙规则。不支持 ipset 扩展及 nft `constant`/`interval`/`timeout`/`dynamic` 标志（nft 元素计数器随替换重置）。停止 dae 或移除配置后保留集合；防火墙重建后请运行 `dae reload` 重新同步。
- **查看与匹配**：可用 `ipset list dae_work` 或 `nft list set inet filter dae_work` 查看；在 iptables 中用 `-m set --match-set dae_work src` 匹配，在同一 nft 表中用 `ether saddr @dae_work` 匹配。

## 证书与 MITM 测试

浏览器 CA 与 MITM 验证必须通过字面 IPv4 或非链路本地 IPv6 直连 dae（反向代理下显示不可用，因为代理的上游 TLS 握手无法证明浏览器信任 dae CA）。

- **CA 信任测试**：使用内存临时证书和 1 分钟挑战，不要求开启 MITM 或识别设备 MAC。
- **透明 MITM 测试**：要求 daemon 与当前设备均启用 MITM，使用虚拟 443 目标 `api.mitm_test_ipv4`（默认 `203.0.113.254`）和 `api.mitm_test_ipv6`（默认 `2001:db8:ffff::254`）。两项测试均无需额外监听端口或上游服务。

展开 **Certificate & browser verification** 可使用 **Test certificate** 和 **Download** 菜单（描述文件、DER、PEM）。当设备已开启 HTTPS Modules、刚开启它或设备/CA 变化时，页面也会自动执行测试：

1. **CA 信任测试**：浏览器调用 `POST /api/certificate/tests` 签发内存临时证书与新密钥，再经同一 IP:port 的 HTTPS 读取 `GET /api/certificate/tests/{id}`。服务端只接受 `(源 IP, 路由器 IP)` 使用本次或更新挑战证书完成的握手；管理证书或更早挑战的连接返回 `409` 并关闭供浏览器重试。核对挑战 ID 与 CA 指纹后显示 **CA trusted by this browser**，无需先打开 HTTPS 页面或接受证书警告。
2. **透明 MITM 测试**：若第一步通过且该设备已开启 MITM，浏览器访问同地址族的虚拟 IP:443，经正常透明捕获、设备准入与 TLS 解密后，由内置 `dae-mitm-test` 插件校验入口 MAC 并本地响应，不拨号上游（支持同一设备访问路由器和虚拟目标时选用不同源 IP）。

### 虚拟地址规则与配额限制

| 项目 | 规则与限制 |
| --- | --- |
| 虚拟目标地址 | 必须未被占用、流量能到达 dae、位于本地子网及其他 Fake IP 池之外（与本地子网重叠会被拒绝），且不可配置到路由器网卡上。若网络在到达 dae 前丢弃文档保留段，需调整目标地址或路由。捕获严格限于这两个 IP 的 443 端口；API 流量保持内核直通，无关流量正常路由。 |
| CA 信任挑战 | 有效期 1 分钟（证书本身额外预留 5 分钟时钟偏差，不超过 CA 到期时间，不延长挑战期限）。单源 IP 最多 8 个待完成、全局最多 64 个（超额返回 `429`）。证明成功即消费；更换 CA 使其失效。 |
| MITM 挑战与观测 | 有效期 1 分钟。单已验证 MAC 最多 8 条、全局最多 256 条（超额返回 `503`）。发布 MITM 配置使其失效。 |

其他边界说明：

- 测试绝不修改持久化管理证书、CA、MITM 证书缓存或设备开关。该 `(源 IP, 路由器 IP)` 无剩余信任挑战后，新连接自动恢复管理证书（共享源 IP 的客户端会共享此临时选择，其他源 IP 不受影响）。
- 先前对管理证书点的“接受风险”例外无法通过挑战证书验证；挑战有效期内，依赖该例外的 HTTPS 新连接可能失败，可回到 HTTP 安装页完成 CA 安装与信任。
- 挑战严格绑定发起请求的精确 `Origin`（支持独立前端）。更换 CA 后旧 TLS 连接无法读取新 CA 元数据；保持同一 CA 的重载保留连接。
- CA 指纹变化会清除两项结果；MITM 测试代次、设备身份或开关变化只清除透明 MITM 结果。结果附带时间戳与指纹，仅代表执行验证的浏览器或 CLI 信任库。浏览器脚本无法区分证书拒绝、网络不通或策略限制时会显示 **Verification incomplete**。

## API

通用请求约束：

- JSON 写操作（`POST`、`PUT`、`DELETE`）必须携带 `X-Dae-API: 1`；携带 JSON 正文时必须设置 `Content-Type: application/json`。
- MITM 写操作另须携带 `X-Dae-MITM: <当前 CA SHA-256 指纹>`（CA 变更时返回 `409`，需刷新页面并安装信任当前证书）。
- 路径参数须 URL 编码；JSON API 拒绝查询参数（pprof 保留标准工具格式与查询参数）。
- 授权检查先于读取正文与查询资源：缺失或无效凭据返回 `401`，权限不足或无法验证设备身份返回 `403`。

| 方法与路径 | 行为 |
| --- | --- |
| `GET /api/session` | 返回调用者的认证方式、管理权限和可用功能。Web 根据 `features.moon` 显示 Observe 页面及 Overview 的观测卡片。 |
| `PUT /api/session` | HTTPS 原始 Bearer key → `200` `{role, expires_at}` 及 HttpOnly 会话 Cookie；拒绝已有会话、匿名 LAN 与 Unix 隐式权限 |
| `DELETE /api/session` | 空正文 → `204`，清除浏览器会话 Cookie，不吊销已复制会话 |
| `GET /api/status` | 普通权限：全局运行状态（schema `19`） |
| `GET /api/device` | 当前设备 IP、MAC、集合（`name`、`description`、`joined`）与 MITM 状态（`enabled`、`override`、`default`、`ca_fingerprint`）；无法识别 MAC 返回 `403` |
| `GET /api/device/status` | 仅已识别直连 LAN：当前设备设置及按 MAC 归属的用户态上游统计 |
| `POST /api/device/mitm-tests` | 空正文 → `201` 返回浏览器挑战 URL，不改变 MITM 设置 |
| `GET /api/device/mitm-tests/{id}` | 当前设备的 MITM 测试观测；过期、配置更新或其他设备的挑战返回 `404` |
| `PUT` / `DELETE /api/device/sets/{name}` | 加入 / 退出 MAC 集合 |
| `PUT /api/device/mitm` | 覆盖 MITM 设置：`{"enabled":true}` 或 `{"enabled":false}` |
| `DELETE /api/device/mitm` | 清除设备覆盖，恢复配置默认 |
| `GET /api/selectors` | 普通权限：selector 状态；`admin_enabled` 表示管理写权限；`auth_mode` 为 `user_key`、`admin_key`、`lan`、`unix` |
| `PUT /api/selectors/{name}` | 管理员：通过 `{"node_id":"状态返回的 ID"}` 选择节点 |
| `DELETE /api/selectors/{name}` | 管理员：恢复显式 `selector(n)`；未配置默认返回 `409` |
| `POST /api/probes` | 管理员：`{"outbound":"manual","node_id":"节点 ID"}` 探测单节点（省略或留空 `node_id` 探测整个出站）→ `202` 返回接受的节点 ID |
| `POST /api/plugins/{instance}/actions/{action}` | 管理员：调用活动插件实例定义的动作（如 Surge `scripts/run` → `202` 返回运行编号与受理状态；`store/migrate` → 同步 `200` 返回 `instance`、规范化 MAC 与 `keys_moved`，不返回值） |
| `POST /api/resources/refresh` | 管理员：空正文，刷新已接受配置的资源 → `202` 返回操作 ID |
| `GET /api/resources` | 管理员：最近一次 API/自动刷新操作及下次计划检查时间 |
| `POST /api/operations` | 管理员：提交 `reload`、`suspend` 或 `refresh` → `202` 返回唯一操作 ID |
| `GET /api/operations/{id}` | 管理员：查询操作状态；未知或过期 ID 返回 `404` |
| `GET /api/certificate` | CA 名称、SHA-256 指纹及可选 `mitm_test_generation`、`mitm_test_origins`；不可用时 `404` |
| `POST /api/certificate/tests` | 仅 TCP API，不要求 MAC/MITM → `201` 返回 1 分钟 CA 信任挑战并签发内存临时证书 |
| `GET /api/certificate/tests/{id}` | 仅 HTTPS：挑战证书握手返回 `id`、`ca_fingerprint`、`expires_at` 并消费挑战；管理证书或旧挑战返回 `409` 并关闭；已消费或过期返回 `404` |
| `GET /api/certificate/ca.pem`、`/api/certificate/ca.cer`、`/api/certificate/ca.mobileconfig` | 普通权限下载公开 CA，无需识别 MAC |

MITM 状态中 `override: null` 表示继承配置，`default` 为配置对该设备的取值（清除覆盖后重新生效）。写操作后请重新拉取对应状态。

### 选择器与主动探测

- **主动探测（`POST /api/probes`）**：统一适用于所有已实例化且启用连通性检测的出站（selector、自动选择组、直接引用节点），沿用出站已配置的 DNS 探测、超时与并发限制，不接受任意 URL 或请求级覆盖。`202` 表示已受理（会合并排队或进行中的重复探测），不代表完成结果，也不改变节点选择或 `track_all`。selector 结果通过 `/api/selectors` 查询（`checking`、`tested`、`checked_at`、`healthy`、`latency_ms`），其他出站通过 `/api/status` 查询。错误码：`404` 未知出站、`400` 节点不属于该出站、`409` 无需检测的内置出站。
- **健康状态口径**：节点 `health` 由服务端统一计算为 `unknown`、`healthy`、`confirming`（失败确认中）或 `unhealthy`。休眠节点保留最近观测；布尔字段 `healthy` 表示当前运行时可用性。`support` 报告按网络学到的能力，`failing` 标记最近一次探测失败的已确认网络（再次探测成功前不承接流量，能力仍保持已确认）。组的 `health` 为 `healthy`、`warning` 或 `degraded`；`checking` 单独表示探测活动。
- **选择器字段**：`SelectorState.track_all` 为只读配置。`default_node_id` 仅在显式 `selector(n)` 时返回（省略时应隐藏默认标记与重置按钮）。`node_id` 为当前实际使用的运行时节点 ID；存在保存偏好时 `overridden` 为 `true` 并附带 `saved_selection`（`name` 与 `status`：`matched`、`missing`、`ambiguous`）。遇到 `missing`/`ambiguous` 时切勿把临时 `node_id` 回写为新偏好。

### Surge 脚本、存储迁移与通知

- **手动触发脚本**：`POST /api/plugins/{instance}/actions/scripts/run` 异步受理（`202`，响应结束后继续执行；后台 HTTP 始终走 daemon 路由）。省略 `mac` 恒在本机执行（绝不自动选中唯一 LAN 设备，不依赖 LAN 发现、MITM 或 CA）；显式 `mac` 仅限开启 LAN 隔离的脚本且目标设备当前已启用 MITM。cron 每次本机执行一次，开启隔离时另对各已启用 LAN 设备按 MAC 各执行一次（共享脚本仅本机一次）；显式启用 MAC 不要求在线，all/IP/CIDR 仅枚举宿主已知 LAN 设备。
  - 通过 `/api/status` 的 `plugins[].details.modules[].tasks` 查询进度（本机行在前，设备行按 MAC 排序；`unknown` 不可执行；status/list 只读快照不做设备发现 I/O；发现失败只影响设备行或模块告警，不阻断本机也不复用过期目标）。
  - `status.scope` 表示有效执行域（仅 device 含 `status.mac`），`type` 为 `cron`/`generic`，`runs` 按任务与执行域计数，`last_trigger` 为 `cron`/`http-api`。generic 任务空闲即 ready；成功调用 `$done(value)` 的字符串或 JSON 序列化结果以最多 4096 UTF-8 字节记录在 `last_output`（超长截断置 `last_output_truncated: true`，`cron` 不记录，新运行开始、失败或跳过时清空；触发接口仍异步返回 `202`）。按 `(instance, module, name)` 计数与消歧。只保留最新一次尝试；重载复用未变插件实例时保留计数与输出，实例重建时重置；手动执行不影响 cron 计划。不支持内联源码、参数覆盖或自动重试。
  - 错误码：`404` 实例或任务不存在；`400` 名称歧义、MAC 非法或未隔离脚本传入 MAC（应省略 MAC）；`409` 设备未启用或同执行域任务忙碌；`503` worker 未激活或设备发现不可用。
  - CLI 入口（需 daemon 运行中）：`dae plugins surge list`（支持 `--instance`、`--module`、`--json`）与 `dae plugins surge run demo.tool --instance surge --module tools`（`--json` 输出受理快照）。详见[手动触发](surge-module.md#手动触发)。
- **LAN 隔离与持久化存储**：Surge 实例 `isolate_lan` 默认 `true`，可在模块描述符或 `script { name: '脚本名' isolate_lan: false }` 覆盖（优先级：脚本 > 模块 > 实例，不改 `.sgmodule` 语法）。本机始终使用本机分区；开启隔离的 LAN 按宿主确认的直连 MAC 分区（`unknown` 身份读返回 `null`、写/删返回 `false`、跳过 DNS 脚本缓存）；关闭隔离时全部来源共享本机分区与缓存（上报 scope 为 `local`，会跨客户端共享 Cookie/token）。capture 与 cron 须一致才能共享状态。修改隔离策略不会自动迁移、合并或删除已有分区。`store` 独立控制持久化（单文件结构为 分区 → keys → strings，每实例上限 64 MiB、单值上限 4 MiB）。
- **设备存储迁移（`POST /api/plugins/{instance}/actions/store/migrate`）**：同步移动所选实例旧 MAC 分区的全部 `$persistentStore` 键值至新 MAC 并删除旧分区（不按模块/脚本筛选；拒绝合并或覆盖，目标分区即使为空也返回 `409`）。
  - 两个地址须为不同的非零单播 6 字节 MAC（不接受 `local`/`unknown`）；不要求设备在线或开启 MITM。
  - 错误码：`400` MAC 非法或相同；`404` 实例或源分区不存在；`409` 目标已存在或源/目标存在运行中脚本（含重载重叠代际）；`503` 能力/Runtime 不可用或固定 5 秒锁等待取消/超时（仅约束锁等待，不保证硬中断文件 I/O）。
  - 运行 `dae plugins surge store migrate 02:00:00:00:00:11 02:00:00:00:00:22 --instance surge` 前，请先停用旧 MAC 流量与后台资格、确认目标 MAC 无数据，并停止其他进程对同一存储文件的写入（跨进程文件锁仅串行化提交，不保护其他进程的整段脚本执行）。
  - 本机数据、通知、计数、排队任务、设备授权、路由与隔离配置均不受影响；旧 MAC 后续再次执行仍会新建分区。内存模式仅移动当前 Runtime 数据，不会开启持久化。
  - 若 `500` 明确提示 `script store migration was published, but durability is unconfirmed`，说明迁移已生效（超时或断线亦不证明未变更）。API 客户端与 CLI 均不自动重试，请先核实结果。
- **脚本通知**：`plugins[].details.notifications` 按 `(scope, mac, module, script, script_type)` 分组，各保留最多 50 条 `$notification.post`（最新在前，空时省略），并共享每实例 1 MiB 保守 JSON 预算（计入 scope/MAC 及最坏转义长度；超限时先淘汰最长组的最旧条目，相同时淘汰最旧条）。字段含 `id`、`created_at`、`scope`（`local`/`device`/`unknown`，共享 LAN 记 `local`，`local` 与 `unknown` 不混组）、设备专用 `mac`、`module`、`script`、`script_type`、`title`、`subtitle`、`body`（名称与标题/副标题上限 1024 UTF-8 字节、正文上限 4096，截断时置 `truncated: true`）。不受日志级别和脚本成败影响；重载复用未变插件实例时保留，实例重建或重启时清空。CLI 文本默认每组 3 条，`surge status -v`、`plugins status -v` 与 JSON 返回全部保留记录。MAC 不作为 Prometheus 标签。详见[近期通知](surge-module.md#近期通知)。

### 状态快照与插件报告

- **Schema 与访问**：守护进程状态 schema 为 `19`，通过 Unix socket `/var/run/dae.sock` 的 `/api/status` 提供（无需开启 `api.listen`），供 `dae status`、`dae plugins status` 及插件命令使用。请保持 CLI 与守护进程版本一致。
- **回退计数与容量表**：顶层 `direct_fallback_connections` 统计进程生命周期内因无可用节点而在用户态成功建立的 direct 回退连接（不含 eBPF 直接转发的 fallback 流，也不出现在路径/组/节点统计中）。`tables` 覆盖内核表与用户态资源池，包含 `scope`（`kernel`/`userspace`）、`on_full`（`evict`/`reject`/`omit`/`unlimited`）、可选 `error`（非空表示 `used` 不可用而非零）和可选 `alert`（`level` 为 `warning`/`degraded` 及 `message`）；`limit: 0` 表示无上限。域名表另提供时间 GC、内核 `candidates` 和待重试 `pending`；`domain-registry` 的 `used`/`limit` 为保留历史估算字节数与预算（非 RSS），`breakdown` 含 `pairs`、`domains`、`ips`、`ipv4`、`ipv6`、`gc`、`incomplete_buckets`、`omitted_pairs`。
- **插件与权限过滤**：`compiled_plugins` 列出已注册插件类型（不含系统 MITM 诊断）。`plugins` 列出已接受实例（ID、类型、`enabled`、宿主生命周期状态与规则数，含禁用实例与系统诊断）。`declared_scopes` 与有效 `scopes` 体现 HTTP 总开关（禁用实例计数为零且无 `details`）。`http_active` 表示有效范围可参与 HTTP 处理（不保证设备截获或 worker 健康）；未生效时 `http_reason` 为 `disabled`、`no_scopes`、`mitm_disabled`、`prepared`、`draining` 或 `unavailable`。
- **角色可见性与 CLI**：普通用户与匿名 LAN 保留统计及插件通用状态，但省略所有 `plugins[].details`（完整插件报告与通知需管理员权限；自动插件状态排除配置凭据，通知保留脚本显式写入的文本）。`dae plugins status --json` 即使在无活动实例或按实例筛选时也输出进程级 `compiled_plugins`、`buffer_memory` 与完整 `plugins`；`dae plugins <类型> status --instance <ID>` 查询单实例；普通 `dae status` 不展开插件详情。节点延迟仅统计成功样本；自动组在 `selection` 中暴露降级与评分。失败重载不会改变已接受的插件状态。

### 资源刷新

```sh
sudo curl --unix-socket /var/run/dae.sock -X POST -H 'X-Dae-API: 1' http://localhost/api/resources/refresh
sudo curl --unix-socket /var/run/dae.sock http://localhost/api/operations/OPERATION_ID
sudo curl --unix-socket /var/run/dae.sock http://localhost/api/resources
```

- **刷新行为**：刷新基于已接受配置的订阅、模块与依赖（修改配置文件仍需 `dae reload`）。返回 `202` 与唯一操作 ID，后台继续执行，并与 `reload`、`suspend` 串行发布；等待或运行中重复触发返回 `409`。
- **操作字段**：包含 `id`、`kind`、`state`（`queued`、`running`、`completed`、`failed`、`canceled`）、`trigger`（`api` 或 `automatic`）、排队/开始/完成时间、`progress`、`result`（记录因下载或校验失败而保留旧内容的资源组数量）和 `error`。`GET /api/resources` 返回最近一次刷新的 `operation`（首次刷新前省略）与下次检查时间 `next_check`。自动检查间隔与回退规则见[资源缓存](cache-directory.md#全局资源缓存)。
- **通用操作（`POST /api/operations`）**：接受 `{"kind":"reload"}`、`{"kind":"suspend"}` 或 `{"kind":"refresh"}`（`reload` 和 `suspend` 支持附加 `"abort":true`）。等待队列上限 16 项（满返回 `409`）；守护进程保留当前任务及最近 64 项已完成操作（未知、过期或上次进程的 ID 返回 `404`）。CLI 超时只停止等待，不取消已受理操作。控制面替换期间，本地 Unix 操作接口保持可用。
