# Surge Module 支持范围

`surge` 插件以 Surge 脚本兼容为目标，重点支持 MITM 请求/响应脚本及配套模块能力。配置用法见[配置指南](surge-module.md)，证书与设备开关见[证书文档](certificate.md)，执行职责、内核直通与 `rule`/`event` 限制见[脚本兼容边界](../development/surge-compatibility.md)。

以下对照 [Surge Module](https://manual.nssurge.com/profile/module.html)、[HTTP 处理](https://manual.nssurge.com/http/overview.html)和[脚本 API](https://manual.nssurge.com/scripting/api.html)整理。未列出的能力不视为支持；加载无警告不代表完整兼容。

## 已支持

| 范围 | 支持内容 |
| --- | --- |
| 来源与参数 | `file`、HTTP(S)、全局资源缓存、相对依赖、名称与描述；`#!arguments` 默认值、中文名、空值、原文替换与交互配置（回车继承默认值，显式输入才覆盖） |
| HTTP 脚本 | `http-request`、`http-response`；`pattern`、`argument`、`timeout`、`requires-body`、`binary-body-mode`、`full-header-mode`、`max-size`、`enable`；每方向仅执行首个匹配的启用脚本 |
| 定时脚本 | `cron`：5/6 字段 `cronexp`、daemon 本地时区、`$cronexp`；每次本机执行 1 次，开启隔离时另对已启用 MITM 的 LAN 设备每 MAC 执行 1 次（关闭隔离仅本机 1 次）；同执行域共享存储，实例共享名额，后台 HTTP 走 daemon 路由；`status` 按执行域与 MAC 展示计划与最近状态 |
| 手动脚本 | `generic`（省略 `type` 时的默认值）：CLI/API 按名触发，省略 `--mac` 恒在本机执行，开启隔离可用 `--mac` 指定已启用 MITM 的设备；注入 `$trigger=http-api`；与 `cron` 共用后台执行、有效执行域存储/通知、状态与名额；`$done(value)` 产出有界 `last_output` / `last_output_truncated` 供 `status` 与 CLI 展示；`list` 列出两类任务 |
| 静态重写 | Header `add`/`del`/`replace`/`replace-regex`；URL `header`/`302`/`307`/`reject`；Map Local `file`/`text`/`base64`/`tiny-gif`、自定义头与状态码；请求/响应正则与 `jq` Body Rewrite |
| 脚本数据 | `$request`、`$response`、`$done`；数字 `status`、字符串或 `Uint8Array` `body`、修改/合成响应/`abort`；标准 HTTP/2 `trailers`（兼容 `h2_trailers` 别名） |
| 运行时 | 安全序列化 `console`、`Promise`、`async`/`await`、`setTimeout`/`setInterval` 定时器（支持 `...args`）、`$persistentStore`（非字符串自动 JSON 序列化）、`$httpClient` 7 种方法（支持配置门控的 `insecure`）、`$utils.ungzip`/`geoip`/`ipasn`/`ipaso`；`$notification.post` 写日志并保留于 `status` 近期通知；UTF-8 编解码、Base64、标准 Web Crypto（`crypto.getRandomValues`/`randomUUID`/`subtle`）、基础 `fetch`/`Headers`/`Request`/`Response`、有限 URL/DOM API |
| MITM | HTTP/1.1、TLS HTTP/2、HTTP/3（QUIC v1/v2）、`gzip`/`deflate`/`br`；主机通配、排除、端口；模块独立作用域；CA 管理、设备 MAC/IP 筛选与网页开关 |
| IP 目标重写 | `[Host]` 字面 IP → 单/多个 IPv4/IPv6；保留端口、按连接随机选址；对 `direct` 和 `proxy` 均生效 |
| DNS Host | 域名/通配符 → 混合 A/AAAA、别名、显式服务器、`DOMAIN-SET`/`RULE-SET`；DNS 脚本 `$domain` 与 `address`/`addresses`/`server`/`servers`/`ttl`；域名条目不自动生成 DNAT |
| 路由规则 | `DOMAIN`/`SUFFIX`/`KEYWORD`、基础 `WILDCARD`、`AND`/`OR`/`NOT`；`DIRECT`、`REJECT`、`pre-matching`、`extended-matching` 的 dae 映射 |

## 缺失与行为差异

### 模块与重写

| 范围 | 行为差异与限制 |
| --- | --- |
| 处理顺序 | 请求：Header → URL → Map Local → Body Rewrite → script；响应：Header → Body Rewrite → script。本地合成响应不进入响应重写链 |
| 条件与其他段 | 支持 `#!system`、`#!requirement`、行首/行尾 `REQUIREMENT` 及平台 `ONLY`（按 Linux 宿主求值）；忽略 `CORE_VERSION` 比较项（`AND`/`OR`/`NOT` 保留其余条件）；其他未知变量告警并跳过对应模块或行。不支持 `#!include`；`[General]` 仅识别 `use-local-host-item-for-proxy`；WireGuard、Ruleset 等段忽略 |
| 注释 | 各段支持 `#`、`;`、`//` 整行与行尾注释（行尾标记须在引号外且由空白分隔，保留 URL 和引号内文本）；参数替换后也可禁用整行 |
| 模块作用域 | `hostname` 按模块独立合并；无 `hostname` 的模块执行路由与 IP 目标重写，无需 CA。增删、排序、改参须重载，无模块管理 UI/API |
| 其他脚本类型与参数 | 不支持 `rule`/`event`；声明须含名称，省略 `type` 默认 `generic`；DNS 脚本由 `[Host]` 引用且无需 HTTP pattern。远程脚本按 `script-update-interval` 检查（默认 86400 秒，`0` 关闭）；`debug=true` 每次执行前重读本地脚本（无 Surge 请求备注界面）。`img-url`/`wake-system` 忽略（仅 `trace` 记录）；`enable=false` 不加载也不执行；未知参数告警，已支持参数非法值报错 |
| `cron` 边界 | 按 daemon 本地时区，支持通配、列表、范围、步长与英文月/星期名（星期 0–6）；不支持 `TZ`/`CRON_TZ`、`@every` 或系统唤醒。显式启用 MAC 不要求在线，`all`/IP/CIDR 仅覆盖宿主已知 LAN 设备；本机不依赖 LAN 目标、设备服务、MITM 或 CA，LAN 查询失败不阻断本机。同执行域同任务等待/运行时定时触发跳过、手动触发报冲突；启动不补跑，休眠/延迟恢复每到期任务至多触发一次。重载复用未变插件实例时保留历史与计数，实例重建时重置；`success` 仅表示运行时完成，不保证业务成功 |
| `generic` 边界 | 无自动触发，仅运行已加载命名脚本，不支持任意源码 evaluate 或界面上下文。每次独立 VM，超时含排队。须调用 `$done`；成功时 `$done(value)` 的字符串或 `JSON.stringify` 序列化结果保留在任务状态 `last_output`（上限 4096 UTF-8 字节，按字符边界截断并置 `last_output_truncated: true`），`undefined` 或不可序列化值不记录输出，重载复用未变插件实例时保留，新运行开始、失败、跳过或实例重建时清空，触发接口仍异步返回 `202`。同执行域同任务忙碌时冲突；始终有本机行，不自动选唯一 LAN 设备；关闭隔离传入 MAC 返回 400，设备发现不可用返回 503，禁用设备返回 409；实例重建或停止时取消并等待清理，计数与输出随之重置 |
| JS 引擎 | `auto`/`jsc`/`webview` 均使用编译时选定的 QuickJS 或 Node.js（`webview` 会提示）；无真实 WebView/JSC；Node.js 使用 V8 JIT |
| URL/Host 匹配 | 脚本 `pattern` 匹配当前 URL 及替换为 Host/SNI 后的 URL，仍按声明顺序首个命中，且限于连接已准入的模块，不扩大捕获或作用域。URL Rewrite 仅 HTTP(S)，非法目标返回 502；无 `{{{GATEWAY_ADDRESS}}}` |
| Body Rewrite | `http-request`/`http-response` 顺序执行正则替换对（支持捕获组与多行锚点，仅处理有效 UTF-8）；`-jq` 处理 JSON（`gojq` 不保证覆盖 Surge 全部 jq 扩展；无效表达式跳过，非 JSON/空输出/失败保留前一步正文）。`chunked` 与 `Expect` 请求跳过正文重写 |
| 分帧与正则 | 静态重写声明 `Content-Length`/`Transfer-Encoding` 会加载失败，脚本分帧由 dae 管理；`regexp2` ECMAScript 单条预算 50 ms，不保证覆盖全部 Surge 正则细节 |
| Host 代理行为 | `use-local-host-item-for-proxy` 决定已截获代理连接是否保留静态 Host 的 DNS IP；`direct` 始终保留，且不扩大捕获范围 |

### 脚本与 HTTP

| 范围 | 行为差异与限制 |
| --- | --- |
| 正文超限与失败 | 请求脚本或 Body Rewrite 读取/解压超限返回 413；响应正文读取/解压超限跳过脚本或重写并回放原文（原请求取消或读取失败仍报错）。脚本返回替换正文超限拒绝；未声明 `requires-body` 却返回响应 `body` 会中止连接。单条 Body Rewrite 失败保留前一步正文（读取失败除外） |
| 特殊请求与 206 响应 | `chunked` 与 `Expect: 100-continue` 请求忽略脚本返回的 `body`（仍可改头），空正文不暴露 `body` 属性。`206` 部分响应原样转发正文：跳过 Body Rewrite，`requires-body` 脚本拿不到正文且返回 `body` 不生效（仍可改头） |
| 异常与 `$done` | 普通 JS 异常或超时保留进入脚本前的内容，不回滚前序重写；正文读取或非法结果可失败。重复 `$done` 忽略；未调用时即使无待办也等待超时 |
| 标头（headers） | 默认字符串值对象（重复 `Cookie` 用 `;` 合并，其他用 `,` 合并）；`full-header-mode` 使用 `{field,value}[]`，返回头兼容对象或数组，保留 `Set-Cookie` 等重复值及同名字段顺序。Go HTTP 栈不保留原始大小写及跨字段线上顺序 |
| HTTP/2 trailers | `$response` 仅在声明 `requires-body=true` 且上游存在 trailer 时暴露 `trailers`（并保留 `h2_trailers` 兼容别名）；`$httpClient` 回调响应存在 trailer 时同样暴露 `trailers`/`h2_trailers`，均按默认大小写不敏感对象或 `full-header-mode` `{field,value}[]` 呈现。`http-response` 与 `http-request` 合成响应的 `$done` 优先读取 `trailers` 并兼容 `h2_trailers`：传入空 `{}` 或 `[]` 清空上游 trailers 并移除 `Trailer` 头，省略则保留上游 trailers；非法 trailer 字段名会报错 |
| 元数据 | `$script` 含每次执行独立的 `sessionID` 和 Unix 秒级 `startTime`；console 日志带 `module`/`script`/`session_id`。`$environment` 提供 Linux 系统、进程 locale、硬件型号（或架构）与 dae 构建信息，`surge-version`/`surge-build` 为空串；`$environment['dae-runtime']` 标识 `quickjs`/`nodejs`。显式空 `argument` 仍注入 `$argument`；手动触发注入 `$trigger="http-api"`，定时不注入 |
| 日志与定时器 | `console.log`/`info`/`warn`/`error`/`debug` 安全序列化循环引用（`[Circular]`）、`BigInt`、`Error`（QuickJS 与 Node.js 统一 `Name: message\nstack`）、`Symbol`、`undefined` 与函数，不抛出异常，普通对象/数组保持 JSON 格式。支持 `setTimeout`/`clearTimeout` 与 `setInterval`/`clearInterval`（均支持附加参数 `...args`），共用每调用 64 个并发待处理定时器上限；延时受本次执行超时约束，调用 `$done()`、超时或取消时自动清理全部定时器与间隔任务 |
| 存储与工具 | 分区按实例 × 有效执行域 × key，隔离优先级为脚本 > 模块 > 实例（默认 `isolate_lan: true`，不改 `.sgmodule` 语法）。本机用本机分区，隔离 LAN 用直连可信 MAC（未知身份读 `null`、写/删 `false`），关闭隔离全员共用本机分区（有跨客户端 Cookie/token 共享风险）；capture 与 cron 须策略和域一致才共享状态；变更策略不迁移/合并/删除旧分区。省略键按解析后的 `script-path` 区分，显式键须非空且无路径分隔符；`$persistentStore.write` 原样写入字符串、`null` 删除、其余可 JSON 序列化值自动经 `JSON.stringify` 存储，不可序列化值（`undefined`/函数/`Symbol`/循环引用/`BigInt`）返回 `false` 而不抛错或修改原键，`read` 始终返回字符串或 `null`。`$utils.ungzip` 失败返回 `null`；`$utils.geoip(ip)`、`$utils.ipasn(ip)`、`$utils.ipaso(ip)` 复用 dae 的 GeoIP/MMDB 资源（首次查询时按需加载，自动发现资源目录中的 MMDB 并支持 `geoip.dat` 国家查询回退，已加载时随配置重载热更新），分别返回大写 ISO-3166-1 alpha-2 国家码、正整数 ASN 和 AS 组织名；对非字符串、非法/私网等非公网 IP、未知 IP 或未安装对应数据库返回 `null`，非 ISO 国家标签在 `geoip` 中返回 `null`（不影响公网 IP 的 ASN/ASO 查询；ASN/ASO 需 MMDB，`geoip.dat` 仅含国家码）。通知写入日志和内存，额外选项忽略，无系统弹窗 |
| `$httpClient` | 原主机与端口沿用当前路由；新目标经系统解析器、目的地址规则与路由重选出站并保留客户端身份。文本/二进制均自动解压 `gzip`/`deflate`/`br`（含叠加编码，解压后移除 `Content-Encoding`/`Content-Length`，受大小与内存预算约束）。默认 `timeout` 5 秒且受脚本剩余预算约束。对象 `body` 自动 JSON 编码并设 `Content-Type`。支持 `full-header-mode`、`auto-redirect` 与 `auto-cookie`（后两项默认 `true`，CookieJar 仅本次执行共享）。`policy` 支持 `DIRECT`/`REJECT`/已加载出站组（脚本专用组用 `http_policies` 预加载，未知或不可用组报错，重定向沿用）；`policy-descriptor` 报错；`insecure: true` 仅在实例配置 `allow_insecure: true`（默认 `false`）时允许跳过上游 TLS 校验，并使用与正常校验完全隔离的 TLS 连接池（可与 `policy` 组合），未开启时报错（`insecure: false` 或省略始终正常校验 TLS） |
| Web API（`fetch` 等） | `fetch` 支持合法方法（禁用 `CONNECT`/`TRACE`/`TRACK`）、`Headers`/`Request`/`Response`、`text`/`json`/`arrayBuffer`/`bytes`、`clone`/`bodyUsed`、字符串/`URLSearchParams`/二进制正文及其他值转串；网络响应头不可变、元数据只读。完整缓冲，共用正文与并发限制，扩展支持 `policy`/`timeout`（默认用脚本剩余预算），始终校验 TLS。支持 `AbortController`/`AbortSignal.abort()`/`timeout()`。无 CORS，默认不带 Cookie（`credentials=include` 用本次 CookieJar），`manual` 返回 30x，`error` 拒绝跟随。不支持流、`Blob`/`FormData`、缓存/完整性/来源控制，不支持选项报错。URL/DOM 为有限实现，不执行页面脚本或加载资源 |
| Web Crypto（`crypto`） | QuickJS 与 Node.js 后端均提供由 Go 标准库支持的 `crypto.getRandomValues`（仅整数 TypedArray，单次上限 65536 字节，超限抛 `QuotaExceededError`，非整数类型抛 `TypeMismatchError`）、`crypto.randomUUID` 与基于 Promise 的 `crypto.subtle`（`digest`、`importKey` 仅 `raw` 格式、`sign`、`verify`、`encrypt`、`decrypt`），支持 `SHA-1`/`SHA-256`/`SHA-384`/`SHA-512`、`HMAC`、`AES-GCM`（128/192/256 位密钥、非空 IV 最长 1024 字节、可选 `additionalData`、`tagLength` 支持 96/104/112/120/128 位且自定义长度需 96 位 IV）和 `AES-CBC`（128/192/256 位密钥、16 字节 IV、PKCS#7 填充）。单次输入/输出受 `min(memory_limit / 4, 32 MiB)` 限制；不支持非对称算法、密钥派生/生成/导出或非 `raw` 密钥格式（拒绝并抛 `NotSupportedError`） |
| 宿主接口 | 无 `$network`、`$httpAPI`、`$surge`；不引入 dae 专有 JS 全局对象；两种后端均屏蔽 Node.js 原生 API、QuickJS `std`/`os` 及任意文件访问 |
| 文本编码与共享内存 | `TextEncoder`/`TextDecoder` 仅 UTF-8、不支持流式（非法字节替 U+FFFD，`fatal` 报错；默认去开头 BOM，`ignoreBOM` 保留；`encodeInto` 只写完整码点，`read` 计 UTF-16 单元，`written` 计字节）。支持 `SharedArrayBuffer` 与非阻塞 `Atomics`（两种后端均禁阻塞 `Atomics.wait`；QuickJS 缓冲受堆限，Node.js 缓冲在 V8 老生代之外） |

### MITM 与路由

| 范围 | 行为差异与限制 |
| --- | --- |
| MITM 选项 | 仅解析 `hostname`；忽略 `skip-server-cert-verify` 等，不支持 `hostname-disabled`、`p12`/Keystore；特殊主机占位符报错，非 443 TLS 端口须显式填写 |
| 信任与协议 | 不探测客户端信任或握手失败后透传；无自动 QUIC 阻断或 `h2c`。HTTP/2、HTTP/3 允许同端口跨主机 authority 复用；TLS HTTP/2 收到 `:scheme=http` 返回 421（见[请求 scheme](../design/mitm-http.md#请求-scheme)）。HTTP/3 不支持跨地址迁移、0-RTT、跨主机/端口 `Alt-Svc`、WebTransport/CONNECT-UDP，上游失败不回退 TCP。`CONNECT` 返回 405，WebSocket 仅处理 HTTP/1 握手；无 `force-http-engine-hosts` / `always-raw-tcp-hosts` |
| 路由类型 | 不支持 HTTP/IP/进程/端口/来源/规则集/`SCRIPT` 等模块规则；两字段 `FINAL,DIRECT` 加载失败。`WILDCARD` 无字符类，逻辑规则叶子限域名类型 |
| 拒绝与选项 | `REJECT` 映射为 dae `block`；无 DNS No Record、TCP RST、自适应拒绝或 `REJECT-TINYGIF`。`extended-matching` 使用当前目标 DNS/可信域名上下文（不匹配 URL 路径）；未知选项整条跳过 |
| 优先级 | `目的地址规则 → flow → pre-matching 拒绝 → dae 显式规则 → 普通模块规则 → fallback`。脚本、URL Rewrite、Map Local 先执行 HTTP 处理再按最终目标路由（原目标 `block` 不抢先阻断）；纯检查保留原路由；302/307 由客户端自行请求 |
| Host 范围 | 多个普通 IP DNS 服务器并发解析并保留捕获身份（取消并等待其余查询）；加密服务器需 `dns-router`。DNS 脚本正 TTL 地址结果按有效执行域、脚本、域名与插件链缓存（每实例上限 4096 条，本机与共享脚本共本机域，隔离 LAN 按可信 MAC 区分，命中递减 TTL；`unknown` 或 TTL=0 绕过，插件链变化隔离旧结果）。Linux `system`/`syslib`/`force-syslib` 使用 Go 内部解析器（默认系统 nameserver，可由 `global.dns_resolver` 覆盖，不模拟 macOS 分域解析或 libc-only NSS）。详见 [DNS Host](surge-module.md#dns-host-与-ip-目标重写) |
| 诊断 | 提供执行事件与分级 console 日志；无 Surge 抓包查看器、`notes` 或证书固定诊断页 |

## 资源限制

主要配置项与默认值见[配置与运行](surge-module.md#配置与运行)，常用硬性边界汇总如下：

| 项目 | 上限与说明 |
| --- | --- |
| console / 通知单条日志 | 4096 UTF-8 字节（截断日志带 `truncated=true`） |
| `generic` 脚本 `$done` 输出（`last_output`） | 4096 UTF-8 字节（按字符边界截断并置 `last_output_truncated: true`） |
| 近期通知内存保留 | 每执行域每脚本最多 50 条，并共享每实例 1 MiB 保守 JSON 预算（含 scope/MAC 字节；超限先淘汰最长分组最旧条，相同时淘汰最旧条），见[近期通知](surge-module.md#近期通知) |
| HTTP 叠加编码 | 最多 4 层非 `identity` 编码；不支持编码、超层或损坏正文会跳过依赖正文的脚本并转发原文（请求正文超限仍返回 413） |
| 脚本 HTTP 并发 | 20 并发，不设累计次数上限 |
| 请求/响应正文、`ungzip` 与 `crypto` 输入/输出 | `min(memory_limit / 4, 32 MiB)`（`crypto.getRandomValues` 单次上限 65536 字节） |
| HTML 解析输入 | `min(memory_limit / 4, 8 MiB)` |
| 持久存储 | 单值 4 MiB，单实例 JSON 总计 64 MiB |
| 并发待处理定时器 | 64 个（`setTimeout` 与 `setInterval` 共用；另有 DOM 节点、规则展开与声明数上限） |
| `jq` 工作进程内存（cgroup v2） | 单进程 128 MiB、共享池 512 MiB，禁用 swap；无法建立 cgroup 限制时拒绝加载含 `jq` 的模块，执行超限保留前一步正文 |

JavaScript 堆限制不覆盖 Go 缓冲或进程 RSS。Node.js 的 `memory_limit` 仅约束每个工作进程的 V8 老生代，不含 `ArrayBuffer` 等外部内存，且 Node.js 不提供恶意脚本的安全沙箱保证；cgroup 限额与部署边界见 [Node.js 后端](surge-module.md#nodejs-后端)。
