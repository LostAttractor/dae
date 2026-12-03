# API 与独立客户端开发

`dae status`（含 `--verbose` 与 `--recent`）、`dae plugins surge status` 和 Web 页面均通过同一套 HTTP/Unix API 读取运行状态并执行操作。独立客户端无需加载配置、读取运行时状态文件、链接 QuickJS 或生成 eBPF。

## 构建与使用

需要 Go 1.27.2+（或进入 `nix-shell`）：

```sh
make client
sudo ./dae-client status
./dae-client status --api https://192.168.1.1:9080 --recent
./dae-client plugins status --api https://192.168.1.1:9080 --json
./dae-client plugins status --api https://192.168.1.1:9080 --verbose
./dae-client plugins surge status --api https://192.168.1.1:9080 --instance personal
./dae-client status --api unix:///var/run/dae.sock --json
```

`make client` 等价于 `CGO_ENABLED=0 go build -trimpath -o dae-client ./cmd/dae-client`，不执行 `make ebpf`，无需 Clang、内核头文件、原生运行时或守护进程 submodule（Go 模块需已缓存或可下载），支持交叉编译（例如 `GOOS=darwin GOARCH=arm64 make client`）。

通用 CLI 参数与环境变量：

| 参数 / 变量 | 默认值与含义 |
| --- | --- |
| `--api` | 接口地址；默认取 `DAE_API_ENDPOINT`，未设置时为 `unix:///var/run/dae.sock` |
| `--timeout` | 单次请求超时（默认 `10s`）；取消命令上下文也会取消请求 |
| `DAE_API_KEY` | `user_key` 或 `admin_key`，仅通过 HTTPS 发送 Bearer 凭据 |
| `--api-key-file` / `DAE_API_KEY_FILE` | 从文件读取 key（优先于 `DAE_API_KEY`） |
| `--api-ca` / `DAE_API_CA` | 严格固定客户端 TLS 仅信任指定 PEM CA 文件 |
| `--json` | `status` 输出完整快照（与 `--verbose`、`--recent` 互斥）；插件报告命令输出 `{buffer_memory, plugins}` 对象 |
| `--color` | `status` 文本颜色模式：`auto`（默认）、`always` 或 `never` |

连接与终端交互说明：

- **颜色与 `watch`**：`--color always`（或 `--color=always`）在管道和重定向中保留 ANSI 颜色，`--color never` 强制关闭，两者均覆盖环境变量；`auto` 沿用终端检测及 `FORCE_COLOR`、`NO_COLOR`、`TERM`。适用于普通、`--verbose` 与 `--recent` 视图（`--json` 始终输出无色 JSON）。搭配 `watch` 时同时加上 `--color`（`-c`）：

```sh
watch --color -n 2 'dae status --recent --color always'
watch --color -n 2 'dae-client status --recent --color always'
```

- **加载动画**：等待 API 响应的命令（`status`、`selector`、`client`、`explain` 及插件 `status`/`list`/`run`/`store migrate`）在超过 150 ms 后在 stderr 显示加载动画，并在输出结果或错误前清除。`--json`、stderr 重定向或 `TERM=dumb` 时禁用，stdout 可安全用于管道。脚本 `run` 仅等待受理，不等待脚本跑完。
- **Unix 与 TCP 鉴权**：本地 socket `/var/run/dae.sock`（权限 `0600`）始终可用，不依赖 `api.listen`；两个入口均不自动提权（使用 `sudo` 或文件系统权限）。使用 Unix 时忽略远端 key 和 CA 文件，SDK 不发送 Bearer key。远程 TCP 需开启 [API 配置](api.md) 并通过 HTTPS 携带 `DAE_API_KEY` 或 `--api-key-file`（免密查询状态需同时开启 `allow_lan_anonymous` 并满足直连 LAN 入口校验）。客户端绕过环境变量代理并拒绝重定向。原生直连需使用字面 IP:port 并信任 daemon CA；反代域名需信任前端证书（自身设备接口与 CA/MITM 验证仍须直连）。CLI/SDK/Prometheus 的无 `Origin` 原始 key 请求不受 `web_origins` 限制。
- **Go SDK 传输与上限**：`api/client` 自建 transport，不依赖 `http.DefaultTransport`。未设 `client.Options.Timeout` 时默认 `10s`；`Profile` 自动使用采样时长加 `10s` 传输余量（如 30s CPU 采样对应 40s），且不修改并发共享客户端的超时。显式 `Timeout` 与调用者 context 优先。成功响应上限 `32 MiB`，错误正文上限 `8 KiB`（超长错误仍可通过 `client.Error.StatusCode` 读取状态码）。
- **表格排版**：状态表统一左对齐、固定两格列间距，复合值采用无空格 `a/b`（`UP/24H`、`FAIL/DUR`、`USED/LIMIT`、`AVG/MAX`、`CONNS`），宽度计算兼容中文与 ANSI 颜色。

### 管理 selector

`dae` 与 `dae-client` 均提供以下 selector 命令，共用连接参数：

```sh
dae selector                         # 列出所有 selector 及候选；* 标记当前实际选择
dae selector proxy                   # 查看单个组及候选 ID
dae selector set proxy '香港 01'      # 按精确显示名称选择
dae selector set proxy NODE_ID       # 按候选 ID 选择（可区分重名或不同入口）
dae selector reset proxy             # 恢复显式 selector(n) 默认
dae selector proxy --json
```

节点名必须精确匹配；重名时要求使用 `NODE_ID`，不按列表顺序猜测。守护进程负责应用并持久化（CLI 不直接编辑状态文件）。缺失或有歧义的保存偏好会与临时选择一同展示，并在后续 reload 恢复。`reset` 仅适用于显式 `selector(n)`。

### 插件状态、脚本触发与存储迁移

- **插件报告**：`dae plugins status`、`dae plugins <类型> status` 与 `dae-client` 共用连接参数及 `--instance` 筛选（`dae-client` 显式注册 Surge 轻量客户端包，不加载脚本运行时）。脚本运行时和进程池统计在 `plugins surge status` 与 `plugins status --verbose` 中展示（普通 `status` 与 `status --recent` 仅展示本体状态）。报告命令的 `--json` 输出 `{buffer_memory, plugins}`。
- **定时与通用脚本**：`dae plugins surge list` 按有效执行域平铺任务（每个定义有本机行，隔离脚本另有设备行；明确区分 `local`、`device MAC`、`unknown`；按实例/模块/名称计数与消歧）。`dae plugins surge run demo.tool --instance surge --module tools` 恒在本机执行，除非对开启隔离的脚本加 `--mac 02:00:00:00:00:50` 指定当前启用 MITM 的设备（共享脚本传 MAC 返回 `400`，设备未启用或同域任务忙碌返回 `409`，发现不可用返回 `503`）。受理快照含 `status.scope` 及设备专用 `status.mac`。通知按实例、scope、MAC、模块、脚本和类型分组（文本每组 3 条并转义控制字符，JSON 保留原值）。详见[手动触发](surge-module.md#手动触发)。
- **设备存储迁移**：

```sh
dae plugins surge store migrate 02:00:00:00:00:11 02:00:00:00:00:22 --instance surge
dae-client plugins surge store migrate 02:00:00:00:00:11 02:00:00:00:00:22 --instance surge --json
```

位置参数依次为 `旧 MAC 新 MAC`（两个不同的非零单播 6 字节 MAC）。省略 `--instance` 时，仅当范围内恰好存在一个 Surge 实例才会自动选择。`--json` 输出 `instance`、`from_mac`、`to_mac` 和 `keys_moved`。守护进程移动整个设备分区，目标分区即使为空也拒绝合并或覆盖（`409`）。迁移前请先停用旧 MAC 流量与后台资格、停止其他进程对同一存储的写入并核对目标无数据。两个设备均无需在线或启用 MITM；本机数据、通知、计数、设备授权与隔离配置不变。内存模式只移动当前 Runtime 数据且不开启持久化（无活动存储 Runtime 返回 `503`，源/目标脚本执行中返回 `409`，旧 MAC 后续执行仍可新建分区）。遇到“已发布但持久性未确认”的 `500`、超时或断线时绝不可自动重试，请先核实状态（详见 [API 存储语义](api.md#api)）。

## 容量表

普通、`--verbose` 和 `--recent` 状态视图在有可展示项时都在 `Tables` 分区下渲染同一份 `tables` 快照：

- **`domain-registry`**：`used` 与 `limit` 报告保留历史的估算字节数和内存预算（非进程 RSS；CLI 和 Web 以 `1 MiB / 64 MiB` 等 IEC 单位展示，JSON 保留字节数）。`breakdown.pairs` 单独记录配对数；明细行还展示满载策略 `omit`、域名数、IP 数、地址类型、GC、当前不完整桶数和累计配对漏记次数。
- **`Kernel tables` 与 `Userspace tables`**：以 `NAME`、`USED/LIMIT`、`USE%`、`ON FULL` 展示（宽终端下双栏并排），涵盖内核动态 hash/LRU 表以及全局 UDP source、packet resource、reply socket 三个池。`--verbose` 列出全部表；普通与 `--recent` 仅列出存在 `alert` 的表。

CLI 和 Web 全局状态页展示守护进程统一判定的最高优先级提醒（每表按顺序取第一项）：

| 条件 | 提醒 |
| --- | --- |
| 表不可读 | `warning`：用量未知，不是零 |
| Registry 存在历史不完整的桶，或内核槽位容不下全部候选域名 IP | `degraded`：域名路由覆盖已下降 |
| 内核变更待重试 | `warning`：仅有待重试变更不能证明覆盖下降 |
| 有上限的 `reject` 或 `omit` 表用量**超过 80%** | `warning`：正好 80% 不报；满额本身也不能断定已拒绝或漏记条目 |

- LRU 表（`evict`）和无上限表（`on_full: unlimited` 或 `limit: 0`）不按利用率报警。
- 阈值基于原始数值而非四舍五入百分比；条件消失后自动清除（历史累计漏记不会单独触发提醒）。
- `domain-kernel` 明细展示 `CANDIDATES`、`OMITTED`（`max(0, candidates - limit)`）与 `PENDING`。`--json` 保留原始计数和可选 `alert`（`level`、`message`）。插件报告仍在插件状态中展示。

## 流量表

对于 `selector` 组，`/api/status` 的 `nodes` 仅包含选中、持续追踪、正在检测或仍有活动连接的节点（组与全局统计仍包含省略路径；完整候选请查 `/api/selectors`）。所有文本状态视图底部都展示统一的 `Traffic` 表：

```text
TARGET                UP 1M         DOWN 1M       AVG/MAX ↑      AVG/MAX ↓      TOTAL ↑       TOTAL ↓
ALL                   ▂▂▂▂▂▂▂▂▂▂▂▂  █▂▂▂▂▂▂▂▂▂▂▂  54.3/146Kbps   2.48/20.8Mbps  12.2M         128M
direct (kernel)       ▃▂▄▅▃▃▃▃▃▂▃▃  ▄▅▅█▄▅▆▄▃▃▃▃  2.77/6.00Kbps  5.26/11.2Kbps  4.99M (41%)   42.5M (33%)
direct (userspace)    ..........▁▁  ..........▁▁  0/0bps         0/0bps         63.5K (0.5%)  112K (<0.1%)
proxy_jp · lightsail  ▂▂▂▂▂▂▂▂▂▂▂▂  █▂▂▂▂▂▂▂▂▂▂▂  51.5/144Kbps   2.47/20.8Mbps  7.15M (59%)   85.4M (67%)
```

- **行过滤与层级**：普通 status 展示有活动连接或累计有效载荷字节的组（及选中/活动/有流量的 dialer）。`--recent` 仅展示最近 1 分钟上传或下载样本非零的组和 dialer。`--verbose` 展开有流量或活动连接的组（其余零字节 dialer 汇总为 `N idle`），完全空闲的组汇总在表尾 `Idle (0B)`。仅剩一个可见 dialer 时合并为 `group · dialer`（数值仍为整组统计）；多个时显示 `group` 父行及 `├`/`└` 子行（同名不同 ID 仍分开展示）。内置 direct 使用单行 `direct (userspace)`。
- **统计口径与占比**：`ALL` 为全局统计，group 行为组级统计（含已退休路径），dialer 按组分别计量——各层级不可直接相加。`TOTAL ↑`/`TOTAL ↓` 为累计有效载荷字节（跨 reload 保留，重启归零）。`direct (kernel)` 已计入 `ALL`（不计入用户态 `direct`）。非零行内联显示占 `ALL` 的累计比例（如 `(56%)`、`(0.2%)`、`(<0.1%)`）。
- **趋势图与宽度**：`UP 1M`/`DOWN 1M` 绘制最近 12 个已完成 5 秒样本（左旧右新，同行上下行共尺度，无历史显示 `-`），后接 `AVG/MAX`。`TARGET` 上限 42 列（空白规范化，空间不足先省去 `· dialer`，超长以 `…` 省略）；终端偏窄时先缩窄 `TARGET`，再隐藏 `AVG/MAX`。

## 近期状态视图

所有文本模式都在顶部摘要中展示内置 `direct`（活动/累计连接数及非零 `fallback N`；`--verbose` 内联附加分网络连接数；内置 `block` 仅在存在时显示）。普通 status 将活跃/选中路径置前并以自适应列宽列出全部路径；`--verbose` 按配置顺序用双层布局展开全部路径并完整保留 `cause:` 诊断信息。

`status --recent` 每个代理组占一行，底部附统一流量表：

```text
dae unstable-20261119  HEALTHY  up 28m17s
Conns   116/3900 userspace · direct 8/120 (6.9%/3.1%), fallback 3

── Groups ──────────────────────────────────────────────────────────────
GROUP     STATE  24H      1H          SW 24H       CONNS                   SELECTED
proxy_hk  UP     100.00%  ......++++  0            0/100 (0.0%/2.5%)       香港 2
proxy_jp  UP     100.00%  ......++++  2 (2 fail)   108/3780 (93.1%/94.5%)  lightsail
```

- **`SW 24H`**：过去 24 小时滚动窗口内的选路切换次数（包含故障转移时标出如 `2 fail` 或 `3 (2 fail)`，仅手动切换显示 `1 manual`，无切换显示 `0`，无检查、`fixed` 或 `random` 组显示 `-`；终端过窄时最先折叠）。自动切换（`failover`/`reselect`）按**每个实际发生节点变更的网络（`tcp4`、`tcp6`、`udp4`、`udp6`）**各计 1 次——因此双栈故障同时切换 `tcp4` 与 `tcp6` 会记为 `2`；逐连接选路的 `random` 策略不计入自动切换；手动 selector 切换每次组切换计 1 次。
- **`CONNS` 与 `fallback`**：显示活动/累计连接数及占全局用户态连接的比例（终端不足 80 列时省去占比）。`fallback` 是单一的进程级用户态 direct 回退累计值（不含 eBPF 直接转发的 fallback 流，跨 reload 保留，重启清零，不代表当前正在 fallback 的连接数）。
- **`SELECTED`**：按 `selected_node_ids` 展示已确认支持或已有选择的网络（省略无选择的 `unknown`/`unsupported` 网络）。各网络一致时只显示节点名；不一致时以分号拼接（`ipv4:`、`ipv6:`、`tcp:`、`udp:` 或具体网络名）。无选择显示 `-`，逐连接随机选择显示 `random`。已有连接保持原节点。
- **`STATE`、`24H`、`1H`**：当前状态、时间加权可用率和 10 个 6 分钟连通性桶（无色 `+`/`x`/`.`，彩色绿/红/灰空心点）。无连通性检查的组显示 `N/A` 与 `-`。
- **列宽控制**：组名上限 20 列，节点选择上限 32 列（超长 `…` 省略，支持中文与 ANSI 颜色）。在已知终端宽度下不折行；未知宽度时不截断。

## Web 独立更新

```sh
make web
# 或直接在前端目录构建：
make -C web
```

- **构建方式**：`web/` 使用 TypeScript、React、Cloudflare Kumo（浅/深色跟随系统）与 Recharts（全本地打包，流量图表在 Overview 有样本时按需加载）。`make web` 输出到 `build/web/`（`WEB_OUTPUT` 可改），`make -C web` 输出到 `web/dist/`；需 Make、Node.js 26.13+ 和 pnpm（无需 Go，构建前自动做严格类型检查）。`make` 和 `make test` 会先运行 `make web-assets` 将产物写入 `internal/webui/assets/`（Git 忽略，仅编辑 `web/src/`；直接运行 `go build` 或 `internal/webui`/`cmd` 测试前也需先执行 `make web-assets`）。`make WEBUI=n` 跳过前端构建，`api { web: false }` 可运行时关闭页面。`dae-client` 不含 Web 资源。
- **不重新编译更新页面**：部署完整产物目录（`index.html`、`assets/`、`dae-web.json`、许可声明及 gzip 文件）并设置 `DAE_WEB_ROOT`：

```sh
DAE_WEB_ROOT=/opt/dae-web dae run -c /etc/dae/config.dae
```

请在部署副本中修改配置。Make 会重新生成被改动的构建产物。

- **托管与缓存**：资源按请求读取，更新时请整体替换目录（已有哈希文件名须保持不可变）。整个目录公开可读（`/api/` 与证书下载优先由 API handler 处理）。dae 直接返回预构建的 `.gz` 文件不做运行时压缩；`assets/` 下含哈希的 JS/CSS 使用一年期不可变缓存，HTML 与未哈希文件使用 `no-store`。
- **API 目标与 CSP**：浏览器在页面加载时从部署目录的 `/dae-web.json` 读取 `api_origin`。空字符串使用同源 `/api/`。独立 API 填写规范化的 HTTPS origin（小写主机名，省略默认端口 `:443`，无路径、用户信息、查询串或片段）。修改后刷新页面即可生效。daemon 读取同一文件生成 CSP，配置缺失或非法时拒绝提供页面。外部静态服务器应配置一致的 CSP（同源反代只需 `connect-src 'self'`，同站直连仅放行固定 API 与证明端点，绝不放开任意 `https:`；注意浏览器的 IPv6 CSP 限制）。

### 同站直连

原生 dae API 仅接受 IP 字面地址。要让同一 IP 上的独立 HTTPS 静态页从 8443 端口直连 dae 的 9080 端口，在部署目录的 `dae-web.json` 填入：

```json
{"api_origin":"https://192.168.1.1:9080"}
```

```text
global { lan_interface: br-lan }
api {
  listen: '9080'
  user_key: 'replace-with-a-user-key'
  admin_key: 'replace-with-a-different-admin-key'
  web_origins: 'https://192.168.1.1:8443'
}
```

浏览器须同时信任静态页证书与 dae CA。同 IP 不同端口属于同站跨源，因此仍需 `web_origins` 与 credentialed CORS（`SameSite=Strict` 不支持跨站部署；不同 LAN IP 或 HTTP 到 HTTPS 均不等价）。直连保留真实 LAN/MAC 身份。

### 同源 HTTPS 反向代理

将默认构建（`api_origin` 为空字符串）部署到 `https://dae-ui.example.com`，浏览器经同源 `/api/` 访问 nginx。浏览器信任 nginx 证书，nginx 通过可信渠道获取 dae 公开 CA（`ca.pem`）并验证上游；绝不复制 CA 私钥或在代理中注入长期 API key。

dae 配置：

```text
api {
  listen: '192.168.1.1:9080'
  admin_key: 'replace-with-a-private-admin-key'
  web_origins: 'https://dae-ui.example.com'
}
```

最小 nginx `server` 配置（替换证书、静态目录和实际 API IP）：

```nginx
server {
    listen 443 ssl;
    server_name dae-ui.example.com;
    ssl_certificate /etc/nginx/dae-ui/fullchain.pem;
    ssl_certificate_key /etc/nginx/dae-ui/key.pem;
    root /srv/dae-web;
    index index.html;

    location / {
        try_files $uri $uri/ =404;
    }
    location = /api/moon/stream {
        proxy_pass https://192.168.1.1:9080;
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_ssl_trusted_certificate /etc/nginx/dae-ca.pem;
        proxy_ssl_verify on;
        proxy_ssl_name 192.168.1.1;
        proxy_set_header Host 192.168.1.1:9080;
        proxy_set_header Origin $http_origin;
        proxy_set_header X-Dae-Proxy 1;
    }
    location /api/ {
        proxy_pass https://192.168.1.1:9080;
        proxy_ssl_trusted_certificate /etc/nginx/dae-ca.pem;
        proxy_ssl_verify on;
        proxy_ssl_name 192.168.1.1;
        proxy_set_header Host 192.168.1.1:9080;
        proxy_set_header Origin $http_origin;
        proxy_set_header X-Dae-Proxy 1;
    }
}
```

反向代理契约与边界：

- **必需的请求头与 TLS**：保留 API 路径、Cookie 属性、`Origin` 与 Fetch Metadata；无条件覆盖 `X-Dae-Proxy: 1`。上游 `Host` 必须改写为 dae 实际 IP:port，并将前端 `Origin` 加入 `web_origins`。两段均须启用 TLS 并校验证书，禁止使用 HTTP 或 Unix 上游。对 `/api/moon/stream` 请关闭代理缓冲（`proxy_buffering off;`）并调高 `proxy_read_timeout`，确保 Server-Sent Events 即时下发（详见[反向代理与 SSE 配置](observability.md#反向代理与-sse-配置)）。
- **能力收敛**：代理请求只享有 key/Cookie 权限，绝不借用代理主机的 LAN/MAC 身份。key/Cookie 管理、显式 MAC 管理与 CA 下载仍可用；匿名 LAN、自身设备接口及浏览器 CA/MITM 验证不可用（页面显示 unavailable）。`X-Dae-Proxy`、`Forwarded`、`X-Forwarded-*`、`X-Real-IP` 只要出现（含空值）就只减权不授信；普通 TCP 无法可靠识别未标记代理，因此正确设置 `X-Dae-Proxy: 1` 是部署契约的一部分。
- **Cookie 作用域**：Cookie 不按端口隔离，建议使用专用管理主机名，不与不受信任的 HTTPS 服务共享主机。

### 前端本地开发

- **静态开发服务器**：`pnpm --dir web dev` 从环境变量或 `web/.env.local` 读取 `DAE_API_URL`，通过 `/dae-web.json` 将目标提供给页面。生产构建忽略该设置。调试登录仍须 HTTPS 页面、同站直连或同源 HTTPS 反代及精确 `web_origins`（普通 HTTP localhost 页面无法通过放宽白名单登录远程 API）。
- **本地 HTTPS 热更新**：在 `web/.env.local` 同时配置 `DAE_DEV_TLS_CERT` 与 `DAE_DEV_TLS_KEY`（私钥放在工作区外），仅启用开发服务器 HTTPS，不改变 API 目标也不启动反代。
- **直连真实路由器调试登录**：使用 `pnpm --dir web dev:router`，设置 `DAE_API_URL` 指向路由器 HTTPS 地址（Node 未信任证书时再设 `DAE_API_CA` 指向公开 CA PEM），将 `https://127.0.0.1:5173` 加入路由器 `api.web_origins` 后访问该地址。仅此模式会代理相对 `/api/` 请求，绝不注入 key 或授予 LAN 身份。

## 代码边界

| 目录 | 职责 |
| --- | --- |
| `api` | 公开数据契约、已验证入口身份、业务错误及网络数组顺序（仅依赖 Go 标准库） |
| `api/client` | 可并发复用的 HTTP/Unix Go SDK、鉴权、JSON 与类型化错误 |
| `client/status` | 本体状态快照与通用插件摘要渲染（无运行时访问） |
| `client/cli` | 共用连接参数、实例筛选及显式插件命令注册 |
| `client/plugincli` | 不依赖守护进程的插件 CLI 注册、强类型状态解码与动作调用辅助包（`dae` 与 `dae-client` 共用） |
| `plugins/surge/api`、`plugins/surge/client` | Surge 报告 Schema、解码、展示与轻量 CLI 命令 |
| `web` | 前端源码、浏览器请求层与独立构建 |
| `internal/webui` | 嵌入与静态托管前端构建产物 |
| `cmd/dae-client` | 可独立构建的 CLI 入口 |
| `internal/daemon` | 按已接受配置组装 handler、鉴权、证书与监控；协调发布与重载 |
| `internal/apiserver` | TCP/Unix 监听、重载排空、HTTP 路由、鉴权与校验（经存储接口访问运行时） |
| `control` | 运行时投影、LAN 身份校验、设置应用与持久化 |

- `internal/apiserver` 负责服务端协议与传输（`handler.go`、`access.go`、`auth.go`、`session.go`、`request.go`、`device.go`、`selectors.go`、`server.go`、`unix.go`、`state.go`），不导入 `control`、客户端或前端；`control` 实现存储接口并通过 `api` 共享错误与身份，不导入 `internal/apiserver` 或 UI 包。
- TCP API、`/metrics` 与 pprof 共用 `api.listen` 和鉴权；可选静态页面占用其余路径；Unix 仅提供 API。重载会先排空旧请求再释放旧控制面。
- `make client-test` 在 `CGO_ENABLED=0` 下运行客户端测试，校验 [OpenAPI 文档](../../api/openapi.json) 与 Go 契约一致性，并拦截对守护进程实现的传递依赖（CI 独立作业执行，无需 Clang 或 eBPF）。TUI 排序、交互与轮询归属客户端。

## API 参考

只读规则解释与管理员 MAC 接口见 [规则解释与设备管理](explain.md)，管理员专用 `/api/moon/*` 实时流、统计、拓扑、L7 检视与密钥日志接口见 [运行时可观测性](observability.md)，持久化与路由语义见 [页面与运行时 API](api.md)，完整机器可读定义见 [OpenAPI 3.1 文档](../../api/openapi.json)（直接编辑，由 `make client-test` 校验）。

| 方法与路径 | 响应与要求 |
| --- | --- |
| `GET /api/status` | `StatusSnapshot`；普通/管理员 key 或会话、显式匿名 LAN 或 Unix socket |
| `GET /api/selectors` | `SelectorsResponse`；普通权限；`auth_mode`：`user_key`、`admin_key`、`lan`、`unix` |
| `GET /api/session` | `SessionContext`，含 `auth_mode`、`admin_enabled` 和当前调用者的 `features.moon` 标志 |
| `PUT` / `DELETE /api/session` | 登录（HTTPS 原始 key）：`200` `{role, expires_at}` + `__Host-dae-session` Cookie；退出：`204` 清 Cookie 不吊销复制件（需 `X-Dae-API: 1`） |
| `PUT /api/selectors/{group}` | `SelectorState`；管理员，`{"node_id":"..."}` |
| `DELETE /api/selectors/{group}` | `SelectorState`；管理员，空正文，恢复 `selector(n)`（无默认返回 `409`） |
| `POST /api/probes` | `202` + `ProbeResponse`；管理员，`{"outbound":"group","node_id":"..."}`（省略或留空 `node_id` 探测整个出站） |
| `POST /api/resources/refresh` | `202` + `Operation`；管理员，空正文（等待/运行中返回 `409`） |
| `GET /api/resources` | `ResourceRefreshStatus`；管理员；最近一次 API/自动刷新与 `next_check` |
| `POST /api/operations` | `202` + `Operation`；管理员；提交 `reload`、`suspend` 或 `refresh` |
| `GET /api/operations/{id}` | `Operation`；管理员（未知或过期 ID 返回 `404`） |
| `POST /api/plugins/{instance}/actions/{action}` | 管理员；调用活动插件实例定义的动作（如 Surge `scripts/run` → `202`、`store/migrate` → 同步 `200`，不返回存储值） |
| `GET /api/device` | `DeviceState`；已识别直连 LAN，仅 TCP |
| `GET /api/device/status` | `DeviceStatus`；按 MAC 归属的用户态上游统计，仅直连 LAN |
| `POST /api/device/mitm-tests` | `201` + `MITMTest`；空正文，创建短期浏览器挑战 |
| `GET /api/device/mitm-tests/{id}` | `MITMTest`；当前设备测试观测（过期、配置更新或他设备挑战返回 `404`） |
| `PUT` / `DELETE /api/device/sets/{name}` | `DeviceState`；加入/退出集合，空正文 |
| `PUT /api/device/mitm` | `DeviceState`；`{"enabled":true}` 或 `{"enabled":false}` |
| `DELETE /api/device/mitm` | `DeviceState`；恢复配置默认，空正文 |
| `GET /api/certificate` | `Certificate`；CA 名称、SHA-256 指纹及可选 `mitm_test_generation`、`mitm_test_origins`（不可用返回 `404`） |
| `POST /api/certificate/tests` | `201` + `CertificateTest`；空正文，签发内存临时证书，仅 TCP API |
| `GET /api/certificate/tests/{id}` | `CertificateTest`；HTTPS 挑战证书握手后消费挑战（管理证书或旧挑战返回 `409` 并关闭） |
| `GET /api/certificate/ca.pem`、`/api/certificate/ca.cer`、`/api/certificate/ca.mobileconfig` | 普通权限下载公开 CA（不可用返回 `404`） |

HTTP 状态码契约（客户端应按状态码而非英文错误文案处理；业务错误返回 `{"error":"说明"}`，路由/方法及部分证书错误可能为纯文本）：

| 状态码 | 含义 |
| --- | --- |
| `400` | 正文、字段、节点 ID 或地址非法 |
| `401` | 密钥/会话缺失或无效（附带 `WWW-Authenticate: Bearer realm="dae"`） |
| `403` | LAN/设备身份不可验证、非直连自助调用、来源或 Fetch Metadata 不被允许、HTTP 传凭据或缺少 `X-Dae-API: 1` |
| `404` / `405` | 路由/资源不存在（或他人设备的 MITM 测试）/ 方法不支持 |
| `409` | CA 指纹已变更、证书挑战需重新握手、selector 无默认节点、目标出站不支持探测、重复刷新或迁移冲突 |
| `413` / `415` | 正文过大 / `Content-Type` 不正确 |
| `500` | 应用或持久化失败（查看守护进程日志） |
| `503` | 正在启动、重载，或运行时/锁等待不可用 |

线协议与验证要点：

- **请求校验**：写请求须带 `X-Dae-API: 1`（SDK 自动携带），MITM 写请求另须 `X-Dae-MITM`。门禁先于读取正文、功能检查与资源查询（管理员凭据不替代设备身份，见 [API 访问模型](api.md#权限与连接)）。路径参数按 URL 段编码；正文上限 `1 KiB`（规则解释和影响预览为 `64 KiB`）；JSON 正文须设 `Content-Type: application/json`，其余正文须为空；拒绝查询参数；TCP `Host` 须匹配实际连接 IP:port；`GET` 同时支持 `HEAD`。
- **设备与 MITM 验证**：空闲 1 分钟历史过期后 `DeviceStatus.started_at` 归零。Go 客户端通过 `StartMITMTest`、`MITMTest` 与 `VerifyMITM` 验证 MITM；浏览器端须由被测浏览器发起 HTTPS 证明请求，联合核对 `MITMTestProof` ID/指纹与服务端观测，并在 `mitm_test_generation` 变更时仅清除 MITM 结果。
- **CA 信任验证**：经授权的 `POST /api/certificate/tests` 创建 1 分钟内存挑战；浏览器对 `409` 重试 HTTPS `GET /api/certificate/tests/{id}`（Web 端在 10 秒内最多重试 8 次，`credentials: omit`，不跟随重定向、禁用缓存），直至使用新挑战证书握手成功并消费该 ID（之后返回 `404`）。绑定发起 `Origin`，不要求 MAC，仅 CA 指纹变化时清除结果。

## 状态字段与 Go / TUI 集成

`GET /api/status` 当前 schema 为 `19`。状态是观察快照而非跨子系统事务，探测与选路可能先后更新。客户端容忍新增字段，拒绝不支持的 schema、`null` 响应、重复 JSON 键与类型错误；请求拒绝未知字段。

| 字段 | 语义 |
| --- | --- |
| `version`、`started_at`、`last_reload_at` | 守护进程版本、进程统计起点时间、上次重载完成时间（RFC 3339；Go 零时间表示未发生） |
| `uptime` | 服务端自 `started_at` 测得的运行时长，整数纳秒（跨重载保留，直接展示勿用客户端时钟相减） |
| `stats` | 进程生命周期连接数、有效载荷总计（含观察到的内核直连流量）及 12×5s 吞吐历史 |
| `kernel_direct` | 内核直连有效载荷子集（首次 5 秒采样后出现）；`incomplete_samples` 标记采样缺口 |
| `direct_fallback_connections` | 进程级单一用户态 direct 回退计数（Prometheus 导出为无标签 `dae_fallback_connections_total`；不在 `PathStats` 中） |
| `networks` | 分网络统计，固定顺序 `tcp4`、`tcp6`、`udp4`、`udp6` |
| `tables` | 内核表与用户态资源池（`scope`、`on_full`、可选 `error` 与 `alert`；`limit: 0` 无上限）；`domain-registry` 的 `used`/`limit` 为估算字节与预算，`breakdown.pairs` 计配对数，`domains`/`ips`/`ipv4`/`ipv6` 为去重计数（`ips = ipv4 + ipv6`），`gc` 为时间回收数；`domain-kernel` 的 `candidates` 为容量筛选前候选 IP 数 |
| `buffer_memory` | 进程级 body buffer 内存预算（无活动插件时也存在） |
| `groups` | 出站组策略、关键性、健康、可用性（含 24h/累计 `switches`）、统计、节点及 `selected_node_ids`（同四网络顺序；`""` 表示未选中） |
| `groups[].nodes[].support` | 按网络学到的能力（`unknown`、`confirmed`、`unsupported`），独立于当前健康 |
| `plugins` | 插件实例状态、计数及管理员专用 `details`（Surge 含 `enabled`、`modules`、`runtimes`） |

其他状态不变量：

- **单位与精度**：所有 duration 为整数纳秒，仅 selector `latency_ms` 为毫秒。可用率 `up_ratio` 为时间加权 `0..1`（`seen=false` 表示无观测）。启用检测的组提供 10 个 6 分钟历史桶（旧到新，取最差状态 `unavailable` > `available` > `unknown`）；未检测组省略历史。流量单位为字节，最多 12 个已完成 5 秒速率样本（上下行等长；跨重载保留、重启归零；JS 处理超过 `2^53-1` 的精确 64 位整数须使用大整数解析器）。节点 ID 为不透明字符串。
- **内核直连口径**：涵盖 dae 路由为直连的未分片 TCP/UDP 包及客户端回程接口上的匹配回包（含 TCP 重传），不含无法归因流量、API 流量与本地响应。采样恢复后补齐累计字节，不补写缺口速率。连接数、组统计与设备状态仍采用用户态口径。
- **节点选择与恢复**：延迟仅统计成功探测。自动组在 `selection` 中暴露本组角色（`selected`/`monitoring`/`standby`）、有效优先级、有符号评分、已验证恢复时长与测量时间（CLI 展示 `[degraded]` 及仅随成功探测推进的 `[recover 5s/30s verified]`）。`dormant` 表示物理休眠（最新未失败时展示一次并附延迟样本年龄；失败则显示 `unavailable` 与重试时间）。`revision`、`observed_session_seq`、`session_detail`、`recovery`（仅在确有退避定时器时给出 `retry_at`，勿为库内恢复推测倒计时）与可选 `failure` 便于 TUI 区分当前恢复与最近故障。详见[自动节点选择](outbound-selection.md)。
- **选择器候选状态**：`SelectorState.track_all` 为只读；`default_node_id` 仅在显式 `selector(n)` 时出现。候选的 `tested` 区分未测试与失败，`checking` 表示排队/探测中，`tracking` 表示持续追踪，`checked_at` 为 RFC 3339（未追踪结果为历史观测）。

### Go SDK 示例

```go
package main

import (
    "context"
    "fmt"
    "os"
    "time"

    "github.com/daeuniverse/dae/api/client"
)

func main() {
    c, err := client.New(client.Options{
        Endpoint: os.Getenv("DAE_API_ENDPOINT"),
        APIKey:   os.Getenv("DAE_API_KEY"),
        Timeout:  5 * time.Second,
    })
    if err != nil {
        panic(err)
    }
    defer c.Close()

    snapshot, err := c.Status(context.Background())
    if err != nil {
        panic(err)
    }
    fmt.Println(snapshot.Version, snapshot.Stats.ActiveConnections)
}
```

- 长期复用单个 `api/client.Client`，用可取消的 context 控制请求，通过 `errors.As(err, &apiErr)`（`*client.Error` → `StatusCode`）读取 HTTP 状态码。
- 常用方法包括 `Status`、`Selectors`、`SelectNode`、`ResetSelector`、`Probe`（`api.ProbeRequest{Outbound, NodeID}`）、`Device`、`DeviceStatus`、`SetMembership`、`SetMITM(ctx, false, fingerprint)`（显式关闭）、`ResetMITM(ctx, fingerprint)`（恢复配置）、`Certificate`、`StartMITMTest`、`MITMTest`、`VerifyMITM`、`RefreshResources`、`ResourceRefreshStatus`、`SubmitOperation`（`api.OperationRequest{Kind, Abort}`，`Abort` 仅用于 `reload`/`suspend`，见[资源刷新](api.md#资源刷新)）、`Operation` 与 `InvokePluginAction`（调用 `POST /api/plugins/{instance}/actions/{action}`，如 Surge `scripts/run` 与 `store/migrate`；后者固定 `5s` 可取消锁等待预算，遇到 `500`/超时不得自动重试）。
- 建议按需轮询（如 2 秒一次），遇到 `503` 时保留上一快照并退避。针对管理员可观测性，`api/client` 另提供 `ObserveCapabilities`、`UpdateObserveSettings`、`QueryFlows`、`Flow`、`ExplainFlow`、`ObserveStats`、`ObserveTopology`、`QueryL7`、`L7Exchange`、`L7Body`、`InspectStatus`、`UpdateInspect`、`KeylogStatus`、`UpdateKeylog`、`ClearKeylog`、`ExportKeylog` 及 `StreamObserve` / `StreamObserveWithLastID`（经 HTTPS 或 Unix 读取 `POST /api/moon/stream` SSE，不受 `Client.Timeout` 截断）。SDK 不自动重试写请求——超时后请重新查询状态。

## 证书、远程操作与性能采集

```sh
# 通过本地 socket 导出后，经可信渠道传输给远端客户端。
sudo dae-client certificate download --format pem -o dae-ca.pem
# 在远端客户端执行：
export DAE_API_ENDPOINT=https://192.168.1.1:9080
export DAE_API_CA=/etc/dae/dae-ca.pem
export DAE_API_KEY_FILE=/etc/dae/user.key
dae-client status --recent
dae-client certificate info
dae-client certificate verify
dae-client certificate verify-mitm
# 以下远程操作需要管理员 key：
export DAE_API_KEY_FILE=/etc/dae/admin.key
dae-client operation reload
dae-client operation get OPERATION_ID
dae-client operation resources
dae-client pprof profile --seconds 30 --output cpu.pprof
go tool pprof cpu.pprof
```

- **证书验证**：需直连 TCP，仅证明当前 CLI 配置的信任库（不代表浏览器）。`verify-mitm` 还要求可验证的设备 MAC 与已启用的 MITM。
- **操作与性能采集**：操作为异步任务（`operation get ID` 查询，`operation refresh` 刷新资源）。性能采集需开启 `api.pprof: true`（CLI 默认超时 `1m`，可用 `--timeout` 调整）。Unix 调用均无需 key。
- **pprof Basic Auth**：`/debug/pprof/` 也接受 HTTPS Basic Auth（用户名 `dae`，密码 `admin_key`）供 `go tool pprof` 等外部工具调用，但优先使用上述 key 文件下载方式，避免凭据泄露到命令历史、进程参数或工具输出中。不支持在查询参数中传 key。Prometheus 抓取配置见 [metrics](metrics.md)。
