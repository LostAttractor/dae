# 规则解释与设备管理

`dae explain`、`dae-client explain` 和 Web 的 **Explain Decisions** 基于当前配置与运行时证据，对一条假设的新连接做只读推演。它们不会连接目标、执行脚本、刷新路由缓存、触发节点探测或改动设置。检查连接时可以用 DNS 查询补全未提供的目标 IP。已建立的连接和 UDP 源关联可能仍保留先前的路由决定。如需对已捕获的实时流重放当前规则并对比其原始命中规则及配置漂移状态，请使用 `dae observe explain <flow-id>` 或 `POST /api/moon/flows/{id}/explain`（详见[运行时观测](observability.md#命令行参考)）。

**权限要求**：所有规则解释和路由影响预览都需要管理员权限——包括 `--self` 和 `/api/device/...` 诊断接口。TCP 使用 HTTPS 配合 `api.admin_key`；Unix socket 使用文件系统权限。普通/匿名 LAN 访问只具备普通用户权限（读取全局状态和指标，以及已识别设备的自身状态、上下文与设置）。

## 命令行

`dae` 和 `dae-client` 共用相同的子命令和 [API 连接参数](api-client.md)。执行 HTTPS 直连示例前，先通过可信渠道获取 daemon CA，并把 `api.admin_key` 写入本地文件：

```sh
export DAE_API_CA=/etc/dae/dae-ca.pem
export DAE_API_KEY_FILE=/etc/dae/admin.key

dae explain route 198.51.100.10:443 --self --api https://192.168.1.1:9080
dae explain route 198.51.100.10:443 --self --sni example.com --join work \
  --api https://192.168.1.1:9080 --json
dae explain route 198.51.100.10:443 --mac 02:00:00:00:00:10 \
  --source-ip 192.168.1.10 --source-port 40000 --interface br-lan --dscp 0
dae explain domain example.com
dae explain dns example.com --qtype AAAA
dae explain outbound proxy --network tcp4
dae explain plugins https://example.com/path --mac 02:00:00:00:00:10 \
  --source-ip 192.168.1.10
dae explain route --input request.json --json
```

输入与上下文规则：

- **JSON 输入与假设对比**：`--input -` 从标准输入读取完整 JSON 请求并覆盖其他输入参数（`--self` 仍决定调用设备接口）。`--join` 和 `--leave` 仅模拟成员关系变化。`explain` 与需要内核权限的包追踪命令 `trace` 相互独立。
- **当前设备身份（`--self`）**：要求可验证的 LAN TCP 入口（通过 Unix socket 的管理员请显式指定 `--mac` 与上下文）。纯 IP 接口返回 `link_type: ip` 且无 MAC，此时 `/api/device/context` 省略 `device`；成员变更与对比仍需要以太网 MAC。
- **继承字段范围**：设备接口只继承源 IP、MAC、成员关系、MITM 设置及观测到的入口/桥物理接口，不继承浏览器连接的临时源端口、DSCP、SNI、HTTP Host 或进程名。
- **未知字段与来源**：省略的报文参数保持未知；仅当未知字段可能改变结果时，`complete` 才为 `false` 并在 `missing` 中列出缺失项。`origin` 支持 `lan`、`local` 或 `daemon`（用户态显式目标路由）。非零输入 mark 依赖特定本机钩子语义，当前接口拒绝传入；规则生成的 `mark` 和 `must` 正常解释。

## 结果与边界

- **裁决类型**：`decision.verdict` 区分 `kernel_direct`、`userspace`、`drop`、`unknown`、`analysis` 和 `local_response`。出站名为 `direct` 本身不代表必然内核直通。
- **谓词真假与执行状态**：每一步分别给出 `match`（谓词真假）和 `status`（不匹配、短路、前序终止、出站不可用跳过、上下文不足、其他入口策略或未绑定策略）。标为 `supplementary` 的补充谓词不会改变实际裁决。
- **规则溯源**：`sources` 保留原始表达式和文件位置；合并规则列出多个来源，共享片段的每次复用拥有独立步骤 ID，展开后的条件显示在谓词详情中。
- **域名输入分离**：目标域名、TLS SNI、HTTP URL/Host 与内核域名—IP 映射彼此独立。传入 SNI 不会让内核 `domain()` 命中；缺少映射时按普通内核规则求值，不扩大捕获范围。
- **目标地址查询**：URL 中的字面 IP 无需查询。仅提供域名检查连接时，Web 默认自动补全，CLI 需要 `--resolve`。自动补全优先使用保留记录，其次查询 DNS。新查到的 DNS 结果只为选中的 IP 模拟映射，不写入内核；结果中只能切换已缓存的候选地址。手动模式不查询 DNS。
- **缓存记录查询（`kind: domain`）**：按目标域名与 IP 取交集；同时传入两者时仅返回匹配配对（不混入共享该 IP 的其他域名或该域名的其他 IP），且不发 DNS 查询。
- **Host / DNAT 与出站分析**：Host/DNAT 列出候选目标和改写后路由；随机多目标和随机节点保持候选列表，不消耗随机数。出站分析展示当前策略、候选、可用性、优先级和评分，不等待恢复检查。
- **DNS 路由插件**：解释请求策略、上游和响应谓词（可通过 `dns.answer_ips`、`dns.upstream`、`dns.rcode` 补充响应上下文）。未提供 DNS 服务器 IP 时仅做策略分析；提供 IP、端口和完整身份后还会分析内核捕获和精确缓存键。缓存查询不刷新 LRU、计数器或 TTL。
- **HTTP 插件**：覆盖声明式作用域、请求头、URL 改写、Map Local、Host 与脚本匹配。脚本及依赖正文的改写保留为未知执行边界；不支持解释的插件会明确标记，依赖它们的下游决定保持未确定。
- **快照与时效**：结果附带配置代次和观测时间。对比分析复用同一份路由、成员、域名和节点快照；插件对相同键复用只读观测。跨子系统采样不保证全局原子时刻，后续网络或健康变化仍可能影响真实连接。

## 设备集合与 MITM 管理

```sh
dae client list
dae client show work
dae client device --mac 02:00:00:00:00:10
dae client join work --mac 02:00:00:00:00:10
dae client leave work --self --api https://192.168.1.1:9080
dae client impact work --mac 02:00:00:00:00:10 --joined=false \
  --target 198.51.100.10:443 --source-ip 192.168.1.10
dae client mitm enable --mac 02:00:00:00:00:10
dae client mitm disable --mac 02:00:00:00:00:10
dae client mitm reset --mac 02:00:00:00:00:10
```

- **设备与 MITM 操作**：`list`、`show`、`device --self` 查看当前设备；加入、退出、`impact` 和 MITM 命令均支持 `--self` 或 `--mac`。接口只修改已配置的集合，不会新建集合。`mitm reset` 清除覆盖值（生效默认值可能依赖源 IP）。`ManagedDevice.mitm_available` 表示 HTTPS 模块是否提供 MITM 控制能力，与已保存的覆盖值或公开 API 证书状态无关。CLI 提交 MITM 变更时自动附带当前 CA 指纹。
- **影响预览**：`impact` 列出直接、取反及条件引用的成员影响，不保存任何改动；附带 `--target` 可获取同一快照下的变更前后推演（前序规则和其他条件仍可能优先）。结果还包含现有连接的保留/关闭策略以及 ipset/nftset 导出名称（不评估外部防火墙规则）。
- **Web 界面**：管理员可在集合行按需展开 **Routing impact**，点击 **Compare a target** 把拟变更的成员关系带入解释表单，在 **Manage Devices by MAC** 管理任意 MAC 的集合与 MITM 设置，并在 **Administrator context** 中通过高级 JSON 指定身份（高级 JSON 字段覆盖对应顶层表单项）。

## HTTP API

[诊断 OpenAPI](../../api/diagnostics.json) 被主 [OpenAPI](../../api/openapi.json) 引用。公开 Go 类型定义在 `api/diagnostics.go`，SDK 方法在 `api/client/diagnostics.go`。

| 接口 | 用途 |
| --- | --- |
| `GET /api/device/context` | 当前连接可继承的已验证上下文 |
| `POST /api/device/diagnostics/explain` | 管理员使用当前连接上下文解释 |
| `POST /api/diagnostics/explain` | 管理员指定上下文解释 |
| `POST /api/device/sets/{name}/impact` | 管理员预览当前设备的成员影响 |
| `POST /api/clients/{name}/impact` | 指定 MAC 的成员影响预览 |
| `GET /api/clients`、`GET /api/clients/{name}` | 管理员查看集合与成员 |
| `PUT` / `DELETE /api/clients/{name}/members/{mac}` | 管理员修改集合成员 |
| `GET /api/devices/{mac}` | 读取保存的设备偏好 |
| `PUT` / `DELETE /api/devices/{mac}/mitm` | 设置或重置 MITM 覆盖 |

**限制与请求头**：解释与影响预览的请求体上限为 64 KiB，求值超时 5 秒（其余设置接口维持 1 KiB 限制）。`POST`/`PUT`/`DELETE` 需要 `X-Dae-API: 1`；MITM 变更另需在 `X-Dae-MITM` 中传入当前 CA 指纹。设备接口拒绝身份覆盖，且不信任任何转发头。

```json
{
  "kind": "flow",
  "context": {"mac": "02:00:00:00:00:10", "source_ip": "192.168.1.10", "dscp": 0},
  "flow": {"protocol": "tcp", "destination": {"ip": "198.51.100.10", "port": 443}, "sni": "example.com"},
  "compare": {"client_sets": {"work": true}, "bindings": [{"ip": "198.51.100.10", "domains": ["example.com"]}]},
  "detail": "predicates"
}
```

`compare` 还支持通过 `mitm` 和 `outbounds` 指定假设（仅作用于私有副本）。`complete` 表示在给定上下文下推演是否完整，而非连通性保证。
