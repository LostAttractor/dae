# Surge Module

内置 `surge` 插件重点兼容 MITM 中的 Surge 请求/响应脚本，并提供模块重写、持久存储、DNS Host、cron 和 generic 等配套能力。JavaScript 后端在编译时选定：默认通过 [buke/quickjs-go](https://github.com/buke/quickjs-go) 运行 QuickJS-NG，也可编译为 Node.js 后端。HTTPS 拦截使用本地 CA，默认关闭。

API 覆盖与差异见[支持范围](surge-module-support.md)，后端选择见[构建指南（英文）](../../en/user-guide/build-by-yourself.md#surge-javascript-runtime)。

## 配置与运行

在主配置中加入以下设置。dae 会自动初始化持久化 CA；请先让客户端[安装并信任证书](certificate.md)，再将其加入 `client_source_address`：

```text
global {
  resource_cache: true # 默认开启，统一缓存订阅、模块及远程依赖
}

mitm {
  enabled: true
  # 替换为已信任 CA 的客户端 MAC；全部启用填写 'all'。
  client_source_address: '02:00:00:00:00:50'
}
plugins {
  surge {
    module {
      demo: 'file:modules/demo.sgmodule'
      # 名称可省略，声明顺序决定匹配优先级：
      # 'https://example.com/module.sgmodule'
    }
  }
}
```

插件实例配置在 `plugins {}` 中，多实例用法见[插件配置](mitm-plugins.md)。

### 模块来源与安全边界

模块写为 `名称: '来源'` 或匿名 `'来源'`（参数配置见下节），名称不可重复。显示名优先采用配置名，其次 `#!name`，最后是文件名。

| 来源 | 行为 |
| --- | --- |
| `file:modules/demo.sgmodule` | 相对 `DAE_LOCATION_CACHE`（默认 `/var/lib/dae`） |
| `file:///opt/dae/demo.sgmodule` | 绝对路径 |
| `http://`、`https://` | 优先联网；`global.resource_cache` 开启时保存完整模块与依赖快照，失败时整体回退 |

路径、缓存与传输规则：

- **路径与 CA**：自定义 CA 配置在顶层 `certificate` 段（`ca_cert`、`ca_key` 相对路径基准为 `DAE_LOCATION_CACHE`）。脚本持久存储默认保存在该目录下的 `plugins/<实例ID>/surge-store.json`。模块内的相对脚本与 Map Local 路径相对模块目录或重定向后的最终 URL 解析。
- **缓存规则**：`global.resource_cache` 默认开启并覆盖所有 HTTP(S) 模块和依赖；本地文件始终读取磁盘最新内容。缓存按来源和显式参数区分，与模块名称无关，详见[缓存目录](cache-directory.md#全局资源缓存)。
- **传输限制**：远程模块不可读取本地文件。HTTPS 模块禁止引用 HTTP 依赖，HTTPS 下载禁止重定向到 HTTP。使用明文 HTTP 来源或依赖时，日志和模块状态会警告传输内容可能被篡改（HTTP 跳转 HTTPS 或缓存回退均不消除此警告）。
- **信任边界**：模块与脚本属于受信任配置，可通过 dae 访问本地网络。`http_policies` 只是出站预加载声明，**不是**权限白名单。HTTPS 只保护传输安全，不代表作者或内容可信，请只加载可信来源。

### 启动、重载与刷新周期

- **启动加载**：先等待初始节点连通性检查结束（最多等待 60 秒，超时按现有断网策略继续），再用系统解析器解析模块主机、按普通路由下载模块，加载完成后接管流量。
- **刷新预算与失败处理**：模块列表共用 2 分钟刷新预算，模块自身规则在加载后才生效。既无可用来源也无有效缓存时加载失败；失败重载保留当前运行中的旧实例。
- **重载排空**：重载会停止向旧实例派发新请求，并在 5 秒预算内排空在途请求；普通 TCP/UDP 连接按各自生命周期结束。
- **自动更新**：远程脚本按 `script-update-interval`（单位秒，默认 `86400`，`0` 关闭）自动检查；模块、订阅和普通依赖使用 `global.resource_update_interval`。执行 `dae reload` 或调用[资源刷新 API](api.md#资源刷新)会立即尝试刷新。

### 实例配置项

| 设置 | 默认值 | 含义 |
| --- | --- | --- |
| `node_path` | `node` | 仅 Node.js 构建接受：可执行文件路径或 `PATH` 中的名称（不接受命令行参数） |
| `script_timeout` | `5s` | 默认单阶段执行预算；HTTP 阶段含正文解码、改写和脚本内 HTTP 请求，不含读取原始正文或等待执行名额（DNS 与后台任务包含排队）。脚本显式 `timeout`（秒）优先 |
| `memory_limit` | `134217728` | QuickJS 单次堆上限，或 Node.js 每个 worker 的 V8 老生代上限（向下取整为 MiB）；单位字节 |
| `max_body_size` | `33554432` | 正文缓冲上限（字节）；脚本可进一步缩小 |
| `max_concurrent_scripts` | `16` | 规则匹配、改写、脚本和诊断共用的并发名额 |
| `http_policies` | 空 | 预加载供脚本主动请求使用的出站组（逗号分隔，如 `proxy,api`）；不增加捕获或路由规则 |
| `allow_insecure` | `false` | 是否允许脚本 `$httpClient` 携带 `insecure: true` 跳过上游 TLS 证书校验（使用独立连接池，不影响 MITM 转发、`fetch` 或模块下载的 TLS 校验） |
| `isolate_lan` | `true` | 默认按可信 MAC 隔离 LAN 脚本状态；可按模块或脚本覆盖。本机始终使用本机分区 |
| `store` | `true` | 是否持久化 `$persistentStore`；`false` 仅保存在实例内存中，文件名自动确定 |

### 执行预算与资源上限

每次脚本调用均在独立上下文中运行。JavaScript 堆限制只覆盖堆分配。Node.js worker 在可用时另有 cgroup 限额。`jq` worker 使用独立的 cgroup 限额。

| 资源项 | 上限 |
| --- | --- |
| 脚本默认 `max-size` | 1 MiB |
| 单个模块文件 | 4 MiB |
| 单个依赖 / 总依赖 | 16 MiB / 64 MiB |
| URL / 标头正则替换输出 | 1 MiB（正文替换受 `max_body_size` 和共享正文预算约束） |
| 单模块正则表达式数 | 1024（用于 HTTP 匹配与替换） |
| 单次 HTTP 请求 + 响应（及诊断）正则预算 | 累计 250 ms 且最多 4096 次操作 |

- **正则预算细节**：计时仅覆盖正则执行（不含上游网络等待和正文读取）。单条正则另有独立超时，因底层超时检查粒度，最后一次操作可能略微超出累计预算。预算耗尽或单条超时会终止当前处理，诊断返回不完整结果并标注 `regex_budget`，不会将未求值条件当作确定的不匹配。
- **HTTP 并发名额调度**：HTTP 规则匹配前获取 `max_concurrent_scripts` 名额（排队服从请求取消，不消耗脚本执行预算）；读取网络正文和转发上游期间释放名额，读完后重新排队获取名额，再开始正文解码、改写和脚本的执行预算。慢速上传/下载因此不会挤占其他请求的名额。

### Node.js 后端

使用 `make SURGE_RUNTIME=nodejs` 编译 dae（默认 `CGO_ENABLED=0`，不编译 QuickJS），并在宿主机安装 **Node.js 22.13 或更新版本**。每个二进制只内置一种脚本后端供所有 Surge 实例使用，配置文件不提供运行时切换（`make SURGE_RUNTIME=quickjs` 编译 QuickJS 后端，无需安装 Node.js）。

```text
plugins {
  surge {
    node_path: '/usr/bin/node' # 可选；省略时从 dae 的 PATH 查找 node
    module {
      demo: 'file:modules/demo.sgmodule'
    }
  }
}
```

- **免依赖运行**：以独立 Node.js 外部进程运行，无需 npm 包或额外脚本文件。仅包含脚本的实例才按 `node_path` 创建并预热运行时（纯 Host、改写等无脚本模块不需要 JS 运行时）。预热失败会拒绝候选配置并保留当前运行实例。
- **进程池生命周期**：准备阶段预热 1 个 worker（完成协议初始化和共享 bootstrap 编译，不执行用户脚本），并发增长时按需扩容至 `max_concurrent_scripts`。每 5 秒维护回收空闲满 60 秒的多余 worker，保留最近使用的 1 个空闲进程（正在运行或等待脚本 HTTP/定时器的进程不计为空闲）。每次执行使用全新独立上下文；超时、取消、异常或崩溃会丢弃该 worker 并在下次调用时重建；实例关闭时终止并回收全部进程。
- **性能权衡**：扩容和替换时的冷启动、正文跨进程复制及同步宿主调用会带来额外开销。V8 对计算密集脚本有优势，但短脚本不一定更快，且内存占用通常高于 QuickJS。
- **API 一致性与安全边界**：与 QuickJS 共用同一套 Surge API、存储、定时器、Go HTTP 客户端、出站策略和正文预算；`$environment['dae-runtime']` 返回 `quickjs` 或 `nodejs`。Node.js 后端屏蔽 `process`、`require`、原生模块、文件和直接网络 API，且不继承 `NODE_OPTIONS`/`NODE_PATH`。虽使用独立上下文和 Node 权限模式，但 [node:vm 不构成安全沙箱](https://nodejs.org/api/vm.html)，请仅加载可信脚本。

#### cgroup v2 内存限制

Node.js 优先使用可写且已委派 `memory` 控制器的 cgroup v2。缺少可用的内存控制器，或内核无法将首个 worker 启动到其 cgroup 中（`clone3` 返回 `ENOSYS`）时，worker 继承 dae 的 cgroup，并继续使用 V8 老生代上限。此模式下 dae 不设 worker 或进程池级别的内存和 swap 上限，`ArrayBuffer` 等分配可能使进程占用超过 `memory_limit`。启动告警与 JSON 状态中的 `cgroup_unavailable_reason` 说明降级原因。`dae plugins surge status` 和 `dae plugins status --verbose` 展示实际生效的限制。含 `jq` 规则的模块仍需要 cgroup 委派。

| 范围 | 内存上限 | Swap 上限（内核提供 `memory.swap.max` 时） |
| --- | --- | --- |
| 单个 worker | `memory.max = 2 × memory_limit + 64 MiB` | `memory.swap.max = 0` |
| 实例父池 | `单 worker 上限 × (max_concurrent_scripts + 1)` | `0` |

内核没有 swap 支持时，worker 和池的 RAM 硬限额依然生效。降级模式下，超时和关闭会终止 worker 的进程组，包括 `node_path` 包装器派生并留在该组的子进程。包装器可以用 `exec node` 启动 Node，使 RSS/PSS 直接采样 Node 进程。

- **计账口径**：父池多出的 1 份余量用于吸收退出进程尚未释放的内核计账，避免槽位复用被迫等待。限额涵盖 V8 堆、ArrayBuffer、原生分配和计入 cgroup 的内核内存（不等同于 RSS/PSS，也不含 dae 宿主桥接缓冲；固定运行时余量需按目标 Node 版本与负载校准）。各实例（包括重载期间并存的新旧代际）各自拥有独立父池额度。
- **委派**：要启用 worker 和进程池限额，可将 dae 启动在叶子组中，父组需已委派、可写，并为子组开启 `memory`。将共享内存上限设置在父组，覆盖 dae、所有 worker 及重载重叠期。如果使用该父组会绕过某个 cgroup 的 `memory.max` 硬限额，dae 会将委派视为不可用。仓库提供的 systemd unit 使用 `Delegate=memory` 和 `DelegateSubgroup=daemon`（需要 **systemd 254+**）。OpenWrt 的 procd 等进程管理器也可由启动脚本准备同样的 cgroup 布局。
- **有委派时的生命周期与 OOM**：worker 创建时直接进入独立 worker cgroup；回收时终止组内进程、等待退出并删除 cgroup。若清理失败，进程池保留所有权并在后台重试，期间暂停接单，清理完成后恢复（已进入最终关闭的池不恢复）。内核 OOM kill 会作为明确的脚本执行错误返回（可能由 worker、祖先组限额或整机内存压力触发），故障进程及其后代回收后才会重建替代进程。
- **状态与指标**：`dae plugins surge status` 和 `dae plugins status --verbose` 展示进程池忙闲数、容量、启动/复用/回收/失败计数、RSS/PSS 以及 cgroup 当前/峰值/上限/OOM 次数与采样年龄。内存每 5 秒后台采样并缓存，与 Prometheus（`dae_plugin_surge_nodejs_*`，见[指标说明（英文）](../../en/configuration/metrics.md#surge)）共用；查询只读缓存。未采样不代表零占用，PSS 比直接加总 RSS 更能反映池内存。启动探测使用独立临时池不计入业务计数，准备期保留的预热进程计入业务启动，实例关闭不计入失败或空闲回收。

### 持久存储

存储按 **实例 × 有效执行域 × key** 分区，隔离优先级为 **脚本覆盖 > 模块覆盖 > 实例默认**（未声明则逐层继承），统一适用于 HTTP、DNS、`cron` 和 `generic` 脚本，无需修改 `.sgmodule`、JavaScript 或持久化 key。

| 有效执行域 | 触发条件 | 存储行为 |
| --- | --- | --- |
| 本机 | 所有本机调用，以及关闭隔离（`isolate_lan: false`）的 LAN 调用 | 共享实例的保留本机分区 |
| 隔离 LAN | `isolate_lan: true` 且宿主已确认直连设备 MAC 的 LAN 调用 | 按规范化设备 MAC 独立分区 |
| 未知来源 | `isolate_lan: true` 但无法确认直连 MAC 的 LAN 调用 | `read` 返回 `null`，`write` 与删除返回 `false`（不凭 IP、网关 MAC 或零 MAC 推断本机） |

按模块或单个脚本覆写隔离策略（例如共享抓 Cookie 的 `capture` 与后台 `job`，同模块其他脚本仍保持隔离）：

```text
module {
  account {
    link: 'file:modules/account.sgmodule'
    isolate_lan: true
    script { name: 'capture' isolate_lan: false }
    script { name: 'job' isolate_lan: false }
  }
}
```

- **描述符规则**：若整个模块都要共享，直接设模块级 `isolate_lan: false` 即可。`script` 描述符可重复，每项须含非空 `name` 与布尔 `isolate_lan` 且名称不重复；名称在模块参数替换与条件过滤后精确匹配（支持中文、点号与空格），未找到或命中多条会拒绝加载。不同模块的同名脚本互不影响。描述符可与 `arguments {}` 并存，远程模块更新不覆盖本地策略（但脚本改名或删除时需同步更新）。
- **文件与持久化开关**：默认路径如 `/var/lib/dae/plugins/surge/surge-store.json`（实例改名会使用新文件，旧文件保留）。`store: false` 仅关闭落盘而不改变隔离规则：不读写已有文件，实例重建后内存数据清空，重新开启后首次访问时恢复磁盘数据。
- **懒加载 I/O**：运行时构造可能规范化绝对路径与 symlink，但绝不读取数据；不访问存储的脚本和 `Close` 均不创建目录、JSON 或 `.lock` 文件。首次读或写才加载最新快照（首次写入同样先载入快照以保留其他键）。损坏 JSON、FIFO 或权限错误在实际访问时报错（write 返回 `false`），不会用空缓存覆写坏文件，修复后同一运行时即可重试。
- **结构、上限与并发锁**：单文件 JSON 结构为 `分区 → keys → strings`（全部分区合计上限 64 MiB，单值上限 4 MiB）。同一实例与执行域内，HTTP、DNS、`cron`、`generic` 直接共享 key；省略 key 使用解析后的 `script-path`。显式 key 须为不含路径分隔符的非空字符串；`$persistentStore.write` 原样写入字符串，`null` 删除，其余可 JSON 序列化值自动经 `JSON.stringify` 存储，不可序列化值（`undefined`、函数、`Symbol`、循环引用、`BigInt`）返回 `false` 而不抛错或修改原键（`read` 始终返回字符串或 `null`）。写入通过同目录 `surge-store.json.lock`（数据与锁文件均 `0600`）跨进程加锁、合并最新数据并原子替换，锁等待受脚本超时约束；读取仅在文件身份、大小或修改时间变化时重新解析。单键写入并发安全，但多次读—写不构成原子事务。
- **注意与边界**：抓 Cookie 的 `capture` 脚本与读取它的 `cron`/`generic` 必须采用一致的隔离策略与有效执行域。关闭隔离会有意跨客户端与本机共享 Cookie/token，后写覆盖先写。修改隔离策略不会自动迁移、合并或删除已有分区。MAC 只是设备标识而非认证凭据，更换或复用 MAC 会切换或继承对应分区。

### MAC 变更后的数据迁移

设备更换 MAC 后，通过运行中的 daemon 将整个设备存储分区迁移到新 MAC：

```bash
dae plugins surge store migrate 02:00:00:00:00:11 02:00:00:00:00:22 --instance surge
# 自动化可加 --json；独立 dae-client 支持同一子命令。
```

位置参数依次为旧 MAC、新 MAC。迁移前请先停止旧 MAC 流量并取消其后台执行资格，停止其他进程对同一存储文件的写入，并核对新 MAC 确实属于目标设备（迁移会转交 Cookie/token）且目标分区无数据。新旧设备无需在线或启用 MITM；需要管理员权限；省略 `--instance` 时仅允许存在唯一 Surge 实例（不批量迁移）。

- **原子性与范围**：原样保留所有键值并在成功后删除旧分区；不按脚本或模块拆分，不触碰本机分区。
- **状态码说明**：
  - `400`：MAC 格式非法，或源与目标 MAC 相同。
  - `404`：源分区不存在。
  - `409`：目标分区已存在（即使为空；无覆盖、合并或强制模式），或源/目标 MAC 有脚本正在运行（含重载重叠代际；不会中断脚本，请待清理完成后重试；无关设备、本机与 `unknown` 不冲突）。
  - `503`：实例无脚本运行时（不会打开历史文件），或服务端 5 秒锁等待 context 预算耗尽（文件系统 I/O 本身不保证可即时中断）。
- **缓存与未迁移项**：成功后会使共用同一 store 的设备域 DNS 脚本缓存失效（本机缓存、在途响应和外部 DNS 缓存不变）。**不迁移**通知、任务历史、MITM 授权、client 集合、路由规则及排队任务的 MAC，也不会建立永久别名（旧 MAC 再次执行仍会新建分区）。`store: false` 仅移动内存数据，不读写磁盘。
- **返回与异常**：返回移动的键数量（`--json` 含 `instance`、规范化 `from_mac`、`to_mac` 和 `keys_moved`，不暴露值）。若返回 `500` 且提示迁移已发布但持久性未确认，说明数据已经移动——**切勿自动重试**。超时或断线同样不能证明未变更，CLI 不会自动重试。跨进程文件锁只串行化单次更新，不保护另一进程整段脚本的读—算—写。

## 模块参数与交互配置

模块通过 `#!arguments=名称:默认值,...` 声明参数，正文用 `{{{名称}}}` 按原文替换（大小写敏感，支持中文，不自动 JSON 编码）。未知/重复参数、缺少必填项，或值中含换行/NUL 会直接报错。

```sh
dae plugins surge configure 'file:modules/youtube.sgmodule' \
  --name youtube > youtube-module.dae
```

- **交互与输出**：提示输出到 stderr，生成的 `module` 段输出到 stdout（放入 `plugins` 中对应 Surge 实例即可）。回车继承默认值，输入显式值则固定该值，`""` 表示空字符串（无默认值必填）。仅写入显式参数与隔离覆盖，两者都未设置时输出简写形式。`--name` 默认 `module`。
- **读取范围**：仅读取模块及参数替换、条件过滤后启用的脚本（相对最终 URL/目录，重复 URL 只读一次）；不加载 Host 集合或 Map Local，不执行脚本，不读 source map，也不写入配置、存储或磁盘缓存。使用宿主网络和 `HTTP_PROXY`/`HTTPS_PROXY`，遵守现有大小与超时上限；任一脚本读取失败则中止且不输出片段。

输出示例（也可手工填写 `'名称=值'`，空值写 `'名称='`）：

```text
module {
  youtube {
    link: 'file:modules/youtube.sgmodule'
    arguments {
      '屏蔽上传按钮=false'
      '字幕翻译语言=zh-CN'
    }
  }
}
```

### 存储隔离问答

只有静态语法分析识别到未被局部绑定遮蔽的 `$persistentStore.read(...)` 或 `.write(...)` 调用（含 `"read"` / `"write"` 字符串字面量下标）时，才会出现隔离选项。

- **识别边界**：忽略注释、字符串、正则表达式和同名局部绑定；只证明存在调用表达式，不证明运行时一定执行。别名、动态属性名、生成代码、`eval`、`with` 或明显改写 API 可能导致无法确认；不支持的语法会给出警告而非断定无状态。`$prefs` 和 Web Storage 不是 dae 存储接口。无确认命中时跳过隔离问答，保留原有继承关系。
- **交互流程**：至少命中一个脚本时，先选模块策略，再按需覆写单个已确认脚本（按名称排序；歧义校验覆盖**全部**脚本，含未确认项，歧义名称不可单独覆写）：

```text
Module isolation [inherit/isolate/share, Enter=inherit, cancel]: share
Script override [Enter=done, list, <number>, cancel]: list
1  "capture" (http-request) [inherit]
2  "refresh" (cron) [inherit]
Script override [Enter=done, list, <number>, cancel]: 1
Policy for "capture" (inherit from module) [inherit/isolate/share, Enter=inherit, cancel]: isolate
Script override [Enter=done, list, <number>, cancel]:
```

- **选项与控制**：`inherit` 清除覆盖，`isolate` 写入 `isolate_lan: true`，`share` 写入 `isolate_lan: false`（显式选择即使与父层一致也保留）。可重复选中脚本修改，回车保留当前策略或在脚本列表处结束；在隔离问答输入 `cancel` 会取消整个配置片段（参数阶段 `cancel` 仍是普通值）；未完成前遇到 EOF 视为错误。
- **作用范围**：模块策略对**模块内全部脚本**生效（包括未确认脚本），无法静态确认的脚本仍可手写 `script` 描述符。首次选择 `share` 会提示风险，但不迁移、合并或删除已有数据。命令不读取或修改实例配置。

以 `accounts` 模块为例，上述选择会生成：

```text
module {
  accounts {
    link: 'file:modules/accounts.sgmodule'
    isolate_lan: false
    script {
      name: 'capture'
      isolate_lan: true
    }
  }
}
```

## 模块条件与注释

支持 `#!system`、`#!requirement`，以及行首 `#!REQUIREMENT 表达式 指令`（表达式含空格时用双引号包裹）和行尾 `#!REQUIREMENT 表达式` / `//!REQUIREMENT 表达式`。支持比较、`AND`/`OR`/`NOT`、括号以及 `BEGINSWITH`/`ENDSWITH`/`CONTAINS`/`LIKE`/`MATCHES`。

- **宿主变量**：`SYSTEM` 为 `linux`，`SYSTEM_VERSION` 为内核版本，`DEVICE_MODEL`、`DEVICE_NAME`、`LANGUAGE` 取自宿主。iOS/macOS/tvOS `ONLY` 条件不启用。
- **版本与未知变量**：`CORE_VERSION` 比较项直接忽略，不模拟 Surge 版本；复合表达式保留其余条件，纯版本条件视为满足（例如 `CORE_VERSION>=20 OR SYSTEM='iOS'` 只取决于 `SYSTEM`）。其他未知变量会告警并跳过对应行或模块。条件不满足的模块状态为 `disabled`，不加载依赖也不注册捕获规则。
- **注释**：各段均支持 `#`、`;`、`//`；行尾注释标记须位于引号外且由空白分隔：

```ini
[MITM]
hostname = example.com # 主机范围
[Rule]
DOMAIN,example.com,DIRECT #!REQUIREMENT SYSTEM='linux'
```

## 主机与模块作用域

在 `[MITM]` 中声明处理的主机，`-` 排除项须写在通配项前面（支持 `*`、`?`，首项匹配生效）：

```ini
[MITM]
hostname = %APPEND% -private.example.com, *.example.com
```

- **端口**：HTTPS 默认 443；其他端口写 `example.com:8443`，全端口写 `example.com:0`。匹配主机的明文 HTTP 80 端口也会处理。
- **模块独立性**：各模块独立计算 hostname 列表（`%APPEND%` 追加、`%INSERT%` 前插、无标记则替换）。连接只命中匹配其初始主机与端口的模块，URL/Host 改写不会激活其他模块。无 hostname 的模块仍执行受支持的 `[Rule]` 和 `[Host]`，无需 CA。重叠模块按声明顺序处理，每个方向仅执行首个匹配脚本。

### DNS Host 与 IP 目标重写

`[Host]` 中的域名/通配符条目负责 DNS 处理，字面 IP 映射则编译为原生目的地址规则。

#### 域名 `[Host]` 条目（DNS）

支持混合多 IPv4/IPv6、`*`/`?`、别名（带循环与深度限制，别名应答须先匹配实际别名查询再改写）、`server:`、`script:` 及 `DOMAIN-SET:`/`RULE-SET:`，按模块与条目顺序首个命中。

- **静态地址**：按 `A`/`AAAA`/`ANY` 返回，默认 TTL 60 秒；其他查询类型返回空应答。
- **显式服务器**：`server:IP[:port]` 重定向原查询；多个普通 IP 服务器并发竞速并返回成功应答，同时保留捕获身份。加密服务器由可选 `dns-router` 插件提供。
- **系统解析器（`system`、`syslib`、`force-syslib`）**：Linux 上使用 dae 内置 Go 解析器（支持 `/etc/hosts`，默认读取 `/etc/resolv.conf`，可用 [`global.dns_resolver`](dns.md#指定内部-dns-服务器) 覆盖；不模拟 macOS 分域解析或 libc-only NSS）。保留绝对域名不附加本机 search 域；当 Go 地址查询无法区分 NXDOMAIN 与 NODATA 时，经同一内部 DNS Dial 服务获取协议应答以保留 rcode 和 authority。默认 TTL 为 0。
- **域名集 / 规则集**：走模块依赖下载与 `global.resource_cache`。集合 URL 含 `=` 时，请在赋值 `=` 两侧加空格或 tab，避免与查询参数混淆：

```ini
[Host]
DOMAIN-SET:https://lists.example/domains?token=abc = 192.0.2.1
RULE-SET:https://lists.example/rules?token=abc = server:https://dns.example/query?token=def
```

- **DNS 脚本**：输入 `$domain`，经 `$done({address|addresses|server|servers, ttl?})` 返回一种结果形式（`$done({})` 交由后续处理器）。预算包含等待执行名额；`$httpClient` 保留原 DNS 客户端路由身份、支持二进制 body，连接池仅限本次调用。默认 TTL 为 0。
- **DNS 脚本缓存**：正 TTL 地址结果按 **有效执行域 + 脚本 + 域名 + 插件链** 缓存（每实例最多 4096 条，复用公共有界 LRU 且与上游答案隔离）。本机与未隔离脚本共用本机缓存；隔离 LAN 按可信 MAC 区分，不受设备 IP/端口变化影响。命中返回剩余 TTL；`unknown` 域或 TTL 为 0 绕过缓存。过期或插件实例/顺序变化时重新执行，仅路由变化的重载保留缓存。
- **代理行为**：域名 Host 不生成 DNAT，也不扩大 HTTP 捕获。`use-local-host-item-for-proxy`（默认 `false`）决定已截获的代理连接是否沿用静态 Host DNS IP；`direct` 始终保留该 IP。

#### 字面 IP 目标重写

```ini
[Host]
192.0.2.1 = 198.51.100.1,198.51.100.2
```

- 仅含 Host 的模块无需 CA 或客户端 MITM 开关。
- 按模块及条目顺序首个命中，保留原端口；多目标按连接随机选址，UDP 固定会话目标并还原回包源地址。
- 与原生 [rules / DNAT](destination-rules.md) 共用目的地址规则（原生规则排在插件之前）；仅完整过滤条件命中的流量进入用户态，新目标命中 `block` 仍生效。
- 同时作用于 `direct` 和 `proxy`，优先于 `dial_target_override`，不影响代理服务器自身地址。透明 DNS 转发与持久化域名登记见 [DNS](dns.md)。

### 限制客户端来源

`client_source_address` 支持 IPv4/IPv6、CIDR、MAC、`all` 与 `-` 排除；逗号与重复字段按顺序拼接，首个匹配项决定结果（IP 与 MAC 独立匹配）。省略或未命中时默认拒绝，全部启用必须显式写 `all`：

```text
client_source_address: '-02:00:00:00:00:10,all'
```

也可在[管理页面/API](api.md) 的 **HTTPS Modules** 中为设备设置 **On**、**Off** 或 **Router default**（清除覆盖），设备覆盖优先于配置。请只启用已信任 CA 的设备——dae 不探测信任状态，也不会在 TLS 失败后自动透传。未启用设备走原路由透传；未知 MAC 可在配置中通过 IP/CIDR 匹配。证书安装见[证书文档](certificate.md)。

## 正文重写

`[Body Rewrite]` 按顺序依次执行行内替换对与后续规则，再把结果交给该方向的脚本：

```ini
[Body Rewrite]
http-request ^https://api\.example\.com/ "old" "new"
http-response ^https://api\.example\.com/ "(item)-([0-9]+)" "$1:$2"
http-response-jq ^https://api\.example\.com/ ".enabled = true"
```

- **正则与 `jq` 规则**：请求侧 `jq` 使用 `http-request-jq`。正则要求有效 UTF-8（`^`/`$` 按行匹配，替换可为空）；`jq` 处理单个 JSON 文档，空输出或执行失败保留前一步正文。`chunked` 与 `Expect: 100-continue` 请求跳过正文重写。读取或解压超限时，请求返回 `413`，响应回放原文；本地合成响应不进入响应重写链。
- **内置 `jq` 工作进程**：由 Surge 插件启动同一 dae 二进制的内部工作进程执行 `gojq`（无需外部 `jq`）。所有 Surge 实例（含重载重叠期）共用最多 **4 个进程**（单进程单任务）与 **16 个排队任务**，单进程最多缓存 32 条已编译表达式（单条上限 64 KiB）。网络正文读完并拿到 `max_concurrent_scripts` 名额后，解码、排队和 `jq` 执行共用 `script_timeout`；队满、超时、进程退出或超限均保留前一步正文。取消时终止并回收进程。正文传输受 `max_body_size` 限制，返回正文计入宿主共享正文预算。
- **`jq` 的 cgroup v2 限制**：含 `jq` 规则的模块需要可写的 cgroup v2 `memory` 控制器——每 worker `memory.max` 为 **128 MiB**，整个池 **512 MiB**。内核支持 swap 时，worker 还要求 `memory.swap.max = 0`。加载时校验限额并在受限进程中编译表达式（建立失败报错，未用 `jq` 则不创建）。限额覆盖解析与中间对象及进程开销（非瞬间 RSS 硬顶，复杂表达式或大正文仍可能内存不足并保留原文）；最后一个使用 `jq` 的实例关闭后一并回收进程与 cgroup。

## 转发与协议

- **捕获与路由顺序**：启用 HTTP scope 后，仅按模块正向 hostname 及对应端口捕获候选连接，再按实际主机名、排除项和客户端开关决定解密，无关 direct 保持 eBPF 内核直通。含脚本、URL Rewrite 或 Map Local 的模块先执行 HTTP 处理，再按最终目标求值：`目的地址规则 → flow → 模块 pre-matching 拒绝 → dae 显式规则 → 普通模块规则 → fallback`。原目标 `block` 不抢先阻止已准入请求，新目标命中 `block` 则拒绝；纯检查保留原路由，未准入客户端按普通连接路由。
- **共享路由与连接池**：HTTP 转发与脚本 `$httpClient` 共用请求路由——原主机和端口使用截获 IP（代理按 `dial_target_override` 发域名），新目标走系统解析器并按每个地址独立求值目标规则与路由（保留客户端来源、接口和策略）。出站、节点、mark 或实际目标不同则隔离连接池。`302`/`307` 交由客户端请求新目标，`reject` 和 Map Local 直接本地响应。
- **HTTP/1.1、TLS HTTP/2 与 HTTP/3（QUIC v1/v2）**：HTTP/3 自动沿用 CA、客户端开关和 hostname 范围，仅在完整 ClientHello 的 ALPN 含 `h3` 时解密（其余 QUIC/UDP 透传）。客户端与上游均走 HTTP/3，支持同源/目标/域名多连接和重连，上游握手失败不自动回退 TCP。HTTP/3 上游按最终目标匹配 UDP 路由（命中 `block` 不拨上游，但本地响应仍可返回）。
- **按域名禁用 HTTP/3 上游**：在 `routing` 前部添加 UDP 443 规则（客户端是否改试 TCP 由客户端决定）：

```text
domain(httpbin.org) && l4proto(udp) && dport(443) -> block
```

- **协议与捕获边界**：内核域名捕获依赖已有 DNS 域名—IP 映射，不会全量或按端口兜底捕获（已因其他规则进入用户态的连接仍可用 SNI/Host）。无法嗅探主机名、ECH 或证书固定会导致处理失败。HTTP/2、HTTP/3 允许同端口跨主机 authority 复用并保持原接入目标；TLS HTTP/2 收到 `:scheme=http` 返回 `421`（见[请求 scheme](../design/mitm-http.md#请求-scheme)）。HTTP/3 暂不支持跨地址迁移、0-RTT 与 WebTransport/CONNECT-UDP，且仅保留同主机同端口的 H3 `Alt-Svc`。WebSocket 仅处理 HTTP/1 握手。

## 脚本 HTTP 请求

`$httpClient` 和基础 `fetch` 共用宿主路由、正常 TLS 校验与共享正文预算：

- **出站 `policy` 与 `allow_insecure`**：`policy` 可填 `DIRECT`、`REJECT` 或已加载的 dae 出站组。仅脚本使用的组须在实例中写 `http_policies: proxy,api` 预加载（未被路由引用的组默认不加载）。`policy` 只覆写该主动请求的出站（保留目的地址规则、客户端身份和 mark，并在重定向时沿用）；未知或不可用组报错。`policy-descriptor` 明确报错。`$httpClient` 的 `insecure: true` 默认报错，仅在实例配置 `allow_insecure: true` 时允许跳过该次请求的 TLS 校验，并使用独立的 TLS 连接池（可与 `policy` 组合），不污染正常校验连接池，也不影响 MITM 上游转发、`fetch` 或模块下载；`insecure: false` 或省略始终正常校验 TLS。
- **重定向防降级**：自动重定向逐跳禁止 HTTPS 降级到 HTTP（包括 HTTP → HTTPS → HTTP），拒绝时通过回调或 Promise 报错。跨域重定向、直连 HTTP 和 HTTP 升 HTTPS 均放行；`auto-redirect: false` 与 `redirect: "manual"` 返回原始 30x 响应。
- **`fetch` 能力**：支持 `Headers`、`Request`、`Response`、`text()` / `json()` / `arrayBuffer()` / `bytes()`、复制、`bodyUsed`、`AbortController` 和 `AbortSignal.abort()` / `timeout()`（只取消对应请求）。响应完整缓冲后交付；`timeout`（秒）可进一步收紧脚本剩余预算（默认用剩余预算）。默认不带 Cookie，`credentials: "include"` 使用本次脚本的 CookieJar；`redirect: "manual"` 返回 30x，`"error"` 拒绝跟随。不支持流式正文、`Blob`/`FormData`、CORS 或缓存/来源控制，不支持的选项会报错。

### 运行时工具、Web Crypto 与 trailers

- **HTTP/2 `trailers`**：`$response` 在声明 `requires-body=true` 且存在上游 trailer 时暴露 `trailers`（并兼容 `h2_trailers` 别名）；`$httpClient` 回调 `response` 存在 trailer 时同样暴露 `trailers`/`h2_trailers`，均遵循默认大小写不敏感对象或 `full-header-mode` `{field,value}[]` 格式。`http-response` 与 `http-request` 合成响应的 `$done` 优先读取 `trailers` 并兼容 `h2_trailers`：传入空 `{}` 或 `[]` 会清空上游 trailers 并移除 `Trailer` 头，省略则保留上游 trailers。
- **GeoIP 与 ASN（`$utils`）**：`$utils.geoip(ip)`、`$utils.ipasn(ip)` 与 `$utils.ipaso(ip)` 复用 dae 的 GeoIP/MMDB 资源（首次查询时按需加载，自动发现 `DAE_LOCATION_ASSET` 等资源目录中的 MMDB 如 `GeoLite2-Country.mmdb`/`Country.mmdb`/`GeoLite2-City.mmdb`/`geoip.mmdb`、`GeoLite2-ASN.mmdb`/`asn.mmdb`，缺少主 MMDB 时回退至 `geoip.dat` 查询国家码，已加载时随配置重载热更新）。分别返回大写 ISO-3166-1 alpha-2 国家码、正整数 ASN 和 AS 组织名；对非字符串、非法/私网等非公网 IP、未知 IP 或未安装对应数据库返回 `null`，非 ISO 国家标签（如厂商标签）在 `geoip` 中返回 `null`（不影响公网 IP 的 ASN/ASO 查询；ASN/ASO 需 MMDB）。 更新 MMDB 时，先在同一目录写入新文件，再通过重命名原子替换当前路径，最后重载 dae。重载释放内存映射前，请保留旧文件内容。
- **Web Crypto（`crypto`）**：QuickJS 与 Node.js 后端均提供由 Go 标准库支持的 `crypto.getRandomValues`（整数 TypedArray，单次上限 65536 字节）、`crypto.randomUUID` 与 Promise 风格 `crypto.subtle`（`digest`、`importKey` 仅 `raw`、`sign`、`verify`、`encrypt`、`decrypt`，支持 `SHA-1`/`SHA-256`/`SHA-384`/`SHA-512`、`HMAC`、`AES-GCM`、`AES-CBC`），单次输入/输出上限为 `min(memory_limit / 4, 32 MiB)`。
- **定时器与安全日志**：支持 `setTimeout`/`clearTimeout` 与 `setInterval`/`clearInterval`（支持回调 `...args`），共用每调用 64 个待处理定时器上限，调用 `$done()`、超时或取消时自动清理。`console.*` 安全格式化循环引用、`BigInt`、`Error`、`Symbol`、`undefined` 与函数，不抛出异常。

```javascript
(async () => {
  const response = await fetch("https://api.example.com/data", { policy: "DIRECT" });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const data = await response.json();
  $persistentStore.write(JSON.stringify(data), "data");
})().catch(console.error).finally(() => $done());
```

## 执行与调试日志

初始化后，各模块加载结果记录在 `info` 日志中。运行中可随时经 Unix 状态服务查询详情（无需开启 `api.listen`）：

```sh
./dae plugins surge status
```

### 状态列与任务状态

- **加载状态**：`disabled`（条件不满足）、`loaded`、`cached`（整模块使用上次完整快照）或 `cached dependencies`（部分依赖使用缓存）。`debug` 可查逐模块加载进度；重载失败后继续显示运行中的旧实例。加载成功不代表脚本已匹配或执行。
- **关键列**：
  - `MAP`（JSON `host_mappings`）：字面 IP 映射条数（实际改写看 `debug` 路由日志的 `destination_ip`、`destination`、`outbound`）。
  - `WARN`（JSON `warnings`）：解析、加载和缓存回退警告数（完整告警印在表下，不含 TLS 与脚本运行日志）。
  - `TASK`：`cron` 与 `generic` 定义数（计入 `SCR`/`scripts`，不因多执行域重复计数；全零列省略，单个零值以 `·` 显示）。
- **`Surge tasks` 表**（`./dae plugins status -v` 与 JSON `details.modules[].tasks` 同口径）：按有效执行域合并显示，每个脚本始终有首行 `local`，开启隔离时后跟按 MAC 排序的 `device MAC …` 行。`SCOPE` 显式区分 `local`、`device` 与 `unknown`（空 MAC 不能推断本机，`unknown` 不可执行；JSON 每行含 `scope: "local"|"device"`，仅 device 带 `mac`）。`SCHEDULE`、`STATE`、`NEXT RUN`、`LAST RUN` 展示类型、表达式、时区、超时、状态、下次运行及最近尝试（`last_trigger` 为 `cron` 或 `http-api`，未运行显示 `-`）。
- **状态、结果与输出**：状态含 `unavailable`（LAN 查询失败）、`pending`、`ready`（空闲 `generic`）、`scheduled`、`waiting`（排共享名额）、`running`、`unscheduled`（如 2 月 31 日）和 `stopped`。`last_result` 为 `success`（仅代表正常调用 `$done`，不保证业务成功）、`failed` 或 `skipped`（重叠、设备吊销或执行前查询失败；JS 未运行也会在指标中记为 skipped）。`last_error` 只返回分类（`timeout`、`canceled`、`error`、`device_disabled`、`device_query_failed`，详情见日志）。`generic` 脚本成功调用 `$done(value)` 产出的字符串或 JSON 序列化文本以最多 4096 UTF-8 字节保留在 `last_output`（超长截断置 `last_output_truncated: true`），并在 `dae plugins surge status` 与 `dae plugins status -v` 的 `Surge task outputs` 段安全展示（剥离终端控制字符并保留换行）；`cron` 不记录输出，新运行开始、失败、跳过或重载重建插件实例时清空（重载复用未变实例时保留）。
- **LAN 发现周期**：在插件启动、定时到期和指定 MAC 手动触发时刷新（自动发现异步且最多 1 个在途，本机任务不等待；`status`/`list` 只读快照不做 I/O；设备执行前复核资格）。发现失败不阻断本机，也不沿用旧 LAN 目标派发：已知空闲设备行显示 `unavailable/device_query_failed`（无设备行时进模块 Warnings），运行中任务保持真实状态。单个任务资格复核因自身超时或取消结束时，仅该任务记 `failed/timeout` 或 `failed/canceled`，不影响其他设备；取消手动准入和停机不计为发现失败。恢复后清除告警且保留执行历史；正常快照确认移除且无在途任务的设备会从列表删除。全部脚本关闭隔离时不查询 LAN 目标。

### 日志级别、脚本参数与追踪事件

```sh
journalctl -u dae -f -o cat
```

- **级别约定**：`debug` 记录下载选路、客户端旁路和单请求失败；`trace` 记录自动执行步骤；`warn` 记录退化行为（脚本失败回退原文、超限跳过；正常取消和脚本主动中止不告警）。`console.*` 保留级别（`log` 映为 `info`），`$notification.post` 写 `info`。`global.log_level` 仅过滤日志，不影响近期通知记录。
- **脚本参数**：`enable=false` 禁止加载与执行；`full-header-mode=true` 用字段数组传头以保留重复值；`debug=true` 每次运行前重读本地脚本（读取失败按该类脚本常规失败处理，无 Surge 备注界面）；`img-url` 和 `wake-system` 忽略并仅在 `trace` 记录。未知参数告警，已支持参数的非法值直接加载失败。

| 日志事件 | 含义 |
| --- | --- |
| `upstream_dial` | HTTP 转发、脚本请求或下载实际使用的出站、节点、mark 与目标（客户端流量附 `source`） |
| `mitm_bypass` | 主机匹配但客户端未开启 MITM |
| `request_begin` → `script_match` → `script_start` → `script_end` | 请求入口、命中、执行与结果 |
| `*_rewrite_match` / `map_local_match` | 静态规则命中 |
| `request_failed` | Surge 请求处理失败 |
| `task_start` / `task_end` | `cron`/`generic` 开始与结束（含模块、脚本、类型、结果与耗时） |

开启 `trace` 后，事件通过结构化 `event` 字段标识并由 `connection_id` 与 `request_id` 关联。`scope` 报告有效执行域（共享 LAN 显示 `local`，仅 `device` 带 MAC）。若缺少 `request_begin`，依次检查客户端开关、hostname、TCP/QUIC、TLS 信任、域名验证策略和网卡绑定。自动事件不记录 URL 路径、查询参数、认证头和正文（脚本自行 `console.*` 输出的不受此限）。

### 近期通知

脚本调用 `$notification.post(title, subtitle, body)` 时，除 `info` 日志外，当前实例还会在内存中保留通知记录（支持 HTTP、DNS、`cron`、`generic`，普通 `console.log` 不计入）：

- **容量与淘汰**：按 `(scope, mac, module, script, script_type)` 每组保留最多 **50 条**，且同实例共享 **1 MiB 保守 JSON 编码预算**（计入 scope/MAC 与最坏转义长度）。超限时先淘汰记录最多分组的最旧记录（数量相同则淘汰最旧一条），因此实际每组可能少于 50 条。`scope` 显式为 `local`、`device` 或 `unknown`（表示有效执行域，共享 LAN 记为 `local`，`local` 与 `unknown` 不混组）。MAC 不进入 Prometheus 标签。
- **查询方式**：文本 `Recent Surge notifications` 默认每组显示**最近 3 条**（最新在前，并提示隐藏条数）；`--verbose`（`-v`）和 `dae plugins status -v` 显示全部。`--json` 始终返回全部记录，位于 `details.notifications`（或 `GET /api/status` 的 `plugins[].details.notifications`，无通知时省略）：

```sh
dae plugins surge status --instance surge
dae plugins surge status --instance surge --verbose
dae plugins surge status --instance surge --json
dae plugins status -v
```

```json
{
  "id": 3,
  "created_at": "2026-09-29T09:05:00+08:00",
  "module": "cron_demo",
  "scope": "device",
  "mac": "02:00:00:00:00:50",
  "script": "demo.cron",
  "script_type": "cron",
  "title": "任务完成",
  "subtitle": "演示通知",
  "body": "本次运行已完成"
}
```

- **长度与展示边界**：`id` 按实例递增，重载复用未变插件实例时保留，实例重建或重启时清空，不写入 `$persistentStore`。模块名、脚本名、标题和副标题各限 1024 UTF-8 字节，正文限 4096 字节（按字符边界截断并置 `truncated: true`）。已发通知即使脚本随后失败仍会保留。CLI 展示会去除终端控制字符，JSON 保留原文及换行，访问沿用现有 status 管理权限。额外通知选项忽略，不产生系统弹窗或手机推送。

## cron 定时脚本

演示模块 `modules/cron-demo.sgmodule` 与同目录 `cron.js`：

```ini
[Script]
demo.cron = type=cron,cronexp="5 9 * * *",script-path=cron.js
```

```javascript
console.log("Cron demo: " + $cronexp);
$done();
```

在 Surge 实例的 `module` 段注册：

```text
cron_demo: 'file:modules/cron-demo.sgmodule'
```

- **表达式语法**：`cronexp` 必填——五字段为 `分 时 日 月 星期`，六字段在最前加 `秒`。支持 `*`、列表、范围、步长和英文月/星期名（星期 `0–6`，周日为 `0`）。按 **daemon 本地时区**（非手机时区）调度，如 `5 9 * * *` 每日 09:05、`*/10 * * * * *` 每 10 秒。
- **执行域**：插件激活后安排下一次未来触发（准备阶段不运行，启动不补跑历史）。每次到期始终执行**本机一次**；若脚本有效隔离开启，再对**当前 MITM 启用的 LAN 设备**每 MAC 执行一次（关闭隔离仅本机一次）。LAN 资格要求宿主 MITM 开启且 CA 就绪；本机执行不依赖设备服务、LAN 目标、MITM 开关或 CA。
- **设备候选来源**：取自当前 MITM 策略中的 MAC、已发布路由及其引用的 clientset MAC 以及 LAN 邻居表（不从脚本存储或流量统计推断）。仅用于导出 ipset/nftset、未被路由引用的离线 clientset 成员不作为候选。无 IP 候选仅在资格不依赖 IP 时执行；显式 MAC 或设备覆盖 `On` 不要求在线。`all` 和 CIDR 只枚举宿主已知 LAN 设备且不主动扫描；设备覆盖 `Off` 优先于配置。
- **合并、预算与重载**：自动发现进行中时，每脚本至多保留 1 项 LAN 待办（重复到期合并为 `skipped`，后来到期的其他脚本走新查询）。运行中错过多个时间点时，每执行域至多补触发一次再排未来时间。同任务同域等待或运行时，定时触发记 `skipped`，手动触发报冲突。所有任务共用 `max_concurrent_scripts`（本机无优先名额）。预算从实际准入起算，含共享名额排队、资格复查、JS 和 HTTP（不含此前批量发现），采用脚本 `timeout` 或 `script_timeout`。重载复用未变插件实例时保留任务与计数；实例重建或停止时会取消旧任务、发现和 HTTP 并等待清理，重建后的新实例重新调度并重置计数。
- **运行时环境**：提供 `$script.type = "cron"`、`$cronexp` 与 `$argument`（无 `$request`/`$response`），须调用 `$done()`（返回值忽略）。同实例同有效执行域共享 `$persistentStore`（`store: false` 关闭持久化）。后台 `$httpClient` 走 daemon 路由，选定 MAC 仅决定状态归属，不模拟设备网络来源。纯 cron 模块无需 MITM hostname 或捕获规则（LAN 抓 Cookie 仍需 hostname、CA 信任、设备开关和 DNS 映射）。输出写入日志并可在[近期通知](#近期通知)查看。

## generic 手动脚本

`generic` 无自动触发器，仅通过 CLI/API 按名称手动运行。省略 `type` 默认即 `generic`（仍需名称与 `script-path`，同模块内启用的 `cron`/`generic` 名称不得重复）。

示例 `modules/tools.sgmodule` 与同目录 `tool.js`：

```ini
[Script]
demo.tool = type=generic,script-path=tool.js,argument=hello,timeout=10
```

```javascript
$notification.post("Generic demo", $argument, "Triggered by " + $trigger);
$done();
```

在 `module` 段加入 `tools: 'file:modules/tools.sgmodule'`，重载后执行 `dae plugins surge run demo.tool --instance surge --module tools` 即可在本机运行。

- **运行时**：每次独立 VM，注入 `$script.type = "generic"`、`$trigger = "http-api"` 与 `$argument`，须调用 `$done()`（不调用则等超时）。成功结束时，传给 `$done(value)` 的字符串或可 `JSON.stringify` 序列化值会以最多 4096 UTF-8 字节记录在任务状态的 `last_output` 中（按字符边界截断并置 `last_output_truncated: true`），可在 `/api/status` 及 `dae plugins surge status` / `dae plugins status -v` 的 `Surge task outputs` 段查看；`undefined` 或不可序列化值不记录输出，重载复用未变插件实例时保留，新运行开始、失败、跳过或实例重建时清空。`scripts/run` 接口仍异步返回 `202`，不等待脚本输出。
- **共用后台机制**：与 `cron` 共用执行器、有效执行域存储与通知、daemon 路由 HTTP 客户端及 `max_concurrent_scripts`（超时含排队）。同任务同域忙碌时拒绝重复触发。激活后本机状态为空闲 `ready`（不依赖 MITM、CA 或设备服务）；隔离设备须满足当前 MITM 资格。实例重建或停止时取消并等待清理（重载复用未变实例时保留状态）；纯 generic 模块无需 MITM hostname 或捕获规则。

## 手动触发

daemon 运行时，先列出可手动触发的 `cron` 和 `generic` 脚本，再按 `SCRIPT` 名称执行：

```sh
dae plugins surge list
dae plugins surge list --instance surge --module cron_demo
dae plugins surge list --json
dae plugins surge run demo.cron --instance surge --module cron_demo
dae plugins surge run demo.tool --instance surge --module tools
dae plugins surge run demo.tool --instance surge --module tools --mac 02:00:00:00:00:50
dae plugins surge status --instance surge
```

- **`list`**：只读 daemon 已加载的 `cron`/`generic` 快照（不含 HTTP 和 DNS 脚本），按有效执行域展示实例、模块、脚本名、scope/MAC、类型、状态与 cron 表达式。支持 `--instance`、`--module` 过滤；`--json` 返回扁平数组（无匹配返回 `[]`）。每个定义都有本机行（多执行域行不构成名称歧义）。等待/运行中及 `unscheduled` cron 均会列出（`unscheduled` cron 仍可手动触发）。名称含空格需加引号，如 `run '演示任务'`。
- **`run`**：脚本名在实例内唯一可省 `--module`，跨实例唯一可省 `--instance`。**省略 `--mac` 始终在本机执行一次**，不会自动选择唯一 LAN 设备。`--mac` 仅用于开启隔离的脚本且须为当前 MITM 启用设备——未隔离脚本传入 MAC 会返回 `400` 要求省略，不会静默切为本机。命令返回有效执行域（`--json` 中为 `status.scope`，仅 device 带 `status.mac`）和本次运行编号 `run`（对应该域 `runs`，仅当前实例生命周期有效）。任务在 daemon 后台继续运行，不改变 cron 计划，且手动执行注入 `$trigger = "http-api"`（定时执行不注入）。

### 管理 HTTP API

接口：`POST /api/plugins/{实例ID}/actions/scripts/run`（需管理员权限与 `X-Dae-API: 1`，不接受内联源码或参数覆盖）。

- 本机正文：`{"module":"tools","script":"demo.tool"}`
- 设备执行：追加 `"mac":"02:00:00:00:00:50"`

| 状态码 | 含义 |
| --- | --- |
| `202` | 已受理；即使 HTTP 请求结束或断开，任务仍由 worker 继续执行 |
| `400` | 名称歧义、MAC 非法，或未隔离脚本传入 MAC |
| `404` | 实例或脚本不存在 |
| `409` | 设备已禁用，或同任务在同执行域正等待/运行 |
| `503` | worker 未激活/已停止、设备发现不可用，或设备准入查询被取消/超时 |

设备准入查询服从请求取消、worker 关闭和宿主排空期限，并使用独立超时（脚本 `timeout` 或默认 `script_timeout`）；该查询不计入 `runs`、执行历史或准入后的执行预算。

## 示例

将 [`demo.sgmodule`](../../../examples/surge/demo.sgmodule)、[`request.js`](../../../examples/surge/request.js) 和 [`response.js`](../../../examples/surge/response.js) 放入 `/var/lib/dae/modules/`，使用开头配置示例。在已信任 CA 的客户端访问 `https://httpbin.org/get`，请求会增加 `X-Dae-Runtime`，响应增加 `dae.runtime`（按编译后端为 `quickjs` 或 `nodejs`）；访问 `/dae-redirect` 可测试 `302` 重定向。

完整 API 支持范围、行为差异和限制见[支持范围](surge-module-support.md)。
