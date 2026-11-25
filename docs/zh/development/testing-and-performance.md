# 测试与性能测量

本文汇总 dae 的日常测试、KVM 内核回归、性能基准、消融脚本、排队实验和进程热替换验证方法。

## 日常测试

先进入 `nix-shell` 或 `direnv` 环境。若没有本地 `plugins.cfg`，先复制 `plugins.cfg.example` 并取消 DNS cache 与 router 的注释，以覆盖全部自有插件。

### Go 与解析器测试

```sh
make test
make test SURGE_RUNTIME=nodejs
make client-test
make config-parser-check
```

- **迭代提速**：日常修改先单测受影响的 Go 包；需要跨包快速回归时运行 `make test TEST_ARGS=-short` 跳过耗时的 Linux TCP 定时测试。改动直连 TCP、重传或 socket 选项时须跑完整 `make test`（零窗口回归需要真实连接跨过旧的 30 秒超时）。除非需要强制重跑，否则不加 `-count=1` 以复用 Go 缓存。
- **测试边界**：`make test` 覆盖核心、`pkg/outbound`、配置解析器及全部自有插件组合（含协议库与宿主依赖方向检查）；`make client-test` 检查无 CGO 的 API/CLI 边界。普通 Go 测试不替代需要 root 的 `make ebpf-test`。
- **Surge delegated cgroup v2 memory**：Surge worker 测试需要 delegated cgroup v2 memory（`-short` 不免除此要求）。普通终端未委派时，通过临时 systemd 单元以当前用户运行（退出后自动回收，不修改现有服务；测 Node 后端在末尾追加 `SURGE_RUNTIME=nodejs`）：

```sh
sudo systemd-run --wait --pipe --collect --uid="$(id -u)" \
  --property=Delegate=memory --property=DelegateSubgroup=daemon \
  --working-directory="$PWD" env "PATH=$PATH" "HOME=$HOME" \
  make test TEST_ARGS=-count=1
```

- **第三方独立模块 fork**：

```sh
go test -race github.com/buke/quickjs-go/...
(cd third_party/quic-go && GOWORK=off go test -race . ./http3)
```

### Web 前端与证书集成测试

- 日常开发按[改动范围选测](../../../web/README.md#browser-checks)（例如 `TEST_FILTER='traffic chart' pnpm --dir web test`）；涉及共享状态、会话权限、构建依赖、测试框架或影响面不明时，收尾取消 `TEST_FILTER` 跑完整 `make -C web test`（CI 默认全量）。
- 浏览器测试使用本地最小夹具和已安装的 Chromium（可通过 `CHROMIUM` 指定路径，`openssl` 和 NSS `certutil` 需在 PATH 中）。证书用例使用临时 `HOME`、浏览器配置和 NSS 信任库，不修改宿主信任设置，也不启用忽略 TLS 错误的参数。
- `pnpm --dir web run test:certificate` 需要 Go 工具链，单独验证生产 Go API、CSP 与浏览器请求集成（覆盖安装/未安装 CA、手动接受 HTTPS 警告、HTTP/HTTPS 页面；若存在私有 IPv4 网卡也会测普通 LAN HTTP，否则明确跳过）。

## Kernel Test

在支持 KVM 的 x86_64 Linux 主机上可直接复现 CI，或按需单跑任意一项：

```sh
nix build -L --no-link --keep-going .#checks.x86_64-linux.{kernel-control-lts,kernel-control-latest,kernel-proxy}
```

- `kernel-control-lts` / `kernel-control-latest`：分别在 6.18 LTS 和 `flake.lock` 最新内核上运行特权 control 与 daemon 测试（不代表逐一验证了 6.13 起的每个小版本）。
- `kernel-proxy`：搭建隔离的客户端、dae 网关和 sing-box 节点；目标服务拒绝直连，LAN/WAN 的 IPv4/IPv6 TCP 与 UDP 必须经真实代理才返回预期响应，网关同时监听 DNS 以覆盖 UDP 53 端口冲突。全程不依赖公网、不改宿主机网络。

## 持久内核状态、容量快照与防护

### 持久 BPF Map 与二进制布局契约

普通 restart 按表校验元数据并复用兼容的 canonical pins，同进程 reload 共享 Runtime maps。状态迁移详见[连接生命周期（英文）](../../en/design/connection-lifecycle.md)。

| Map | 类型 | 键 / 值大小 | 用途 |
| --- | --- | --- | --- |
| `tcp_flow_map` | LRU hash | 40 B / 32 B | Native TCP 连接属性 |
| 原子门数组 | Array | 4 B / 8 B | 配合 `tcp_flow_map` 的原子门 |
| `socket_owner_map` | Socket-local storage | 4 B / 20 B | Socket 归属 `pid`（偏移 0）与 16 B `pname`（偏移 4） |
| `daemon_identity_map` | Array / hash | 4 B / 8 B | 显式登记的 daemon 身份 |
| `fallback_sequence_map` | Array | 4 B / 8 B | 单调递增的 fallback 令牌发行器 |
| 设备策略 maps | Outer / inner | — | 设备连接策略 epoch |

`tcp_flow_state`（32 B）固定偏移契约：`route_epoch`（0）、`mark`（8）、`fallback`（12）、`syn_seq`（16）、`u32 explicit_direct`（20）、流量观察来源字节（24）；`routing_result`（40 B）偏移 31 字节记录明确直连证据。

- **语义约束**：`explicit_direct` 为 0 时不能在 `STOPPING` 中证明 direct；`fallback` 为 0 仅表示不受代次撤销约束（不等于 explicit direct），1 始终无效，其余为唯一不回卷、不复用的组代次令牌（无 `PERMANENT` 特殊 token）。
- **兼容性与校验**：运行时元数据比对无法发现同大小语义变更，`TestPinnedMapABI` 与固定字节夹具独立校验布局。容量不匹配只替换对应表；替换不兼容的 flow map 会丢失 mark 与代次约束，但不中断连接。保留内核状态不保留用户态 relay socket，冷重启仍可结束进程级 fallback 代次。
- **隔离要求**：持久生命周期与原生 NAT（双栈本机、本机 DNAT、LAN 转发、并发 SYN 与迟到 SYN-ACK）测试均在私有网络/mount 命名空间、私有 bpffs 与 `/run` 中运行，绝不接触宿主运行中 daemon 的 pins 或非夹具进程。

### 表项容量快照

- 状态接口读取内核已有元素计数；按需加载的 BPF iterator 只查当前控制面选中的 map ID，不遍历 flow、不刷新 LRU、不在热路径计数。并发增删下的 per-CPU 合计为采样值而非事务快照。
- 数组行汇报实际编译的指令或 LPM 槽位数，不把预分配数组误报为已满。
- 用户态 UDP 行读取 source、packet resource 与回包 socket 的已有准入预算（共享资源只计一次，建立/关闭中预留随所有者释放）。已占用表项不等于活动连接数；读取失败报告不可用而非空表。测试使用私有小表和自写资源池夹具。

### 替换私有状态与 Guard 边界

完整状态机见[进程热替换设计](../design/process-replacement.md)。测试必须遵守以下关键语义：

- **非原子交接**：Block 前失败保留旧服务；Block 后旧连接关闭不可回滚，失败后保持 fail-closed 直到成功恢复。仅进程替换与 guard 恢复创建私有业务 maps，成功提交后显式发布 canonical pins。
- **Guard bundle 与 UDP 定时器**：`/sys/fs/bpf/dae/guards/<link-id>/` 成组持有入口 link、`udp_conn_state_map`、`udp_routing_cache_map`、该代 socket-owner writer links、exit hook 和 `daemon_identity_map`。仅 UDP 有 timer maps，内核 timer 必须由 map FD 或 map pin 保活（仅有 link→program→map 引用不足以继续过期回收）。同名 pin 不得把旧身份 writer 更新为新程序；恢复前须验证覆盖全部旧捕获 hook。
- **直连暂停与 TCP/UDP 语义**：新旧私有 maps 不共享跨代 direct 证据，重叠 guard 期间及后置失败时允许直连暂停（测试不得要求直连不中断，但必须持续拒绝捕获及不确定流量）。TCP 使用短期 handoff + 真实 accepted socket（SOCKHASH 仅可选索引，满或失败回退 proxy netns lookup，无 TCP timer takeover，`ONLINE` 下未知非 SYN 归为 native）。UDP 依赖 host CT 提供新私有代恢复入站回复的方向证据（仅 `CT_ORIGINAL` 建 pending，仅 `CT_REPLY` 恢复入站回复；CT 缺失、过期或 `NOTRACK` 均不是 direct 证据）。

## 入口发现与出口约束

入口候选与 socket 选项见[路由配置](../configuration/routing.md#入口-mark接口和地址族)。单次配置准备中，相同 hostname、有效 mark、接口和 resolver 共享发现结果；每批展开最多 8 个 worker，取消后停止新查询，成功结果按声明顺序返回。

```sh
python3 scripts/entry-egress-ablation.py
python3 scripts/entry-egress-ablation.py --suite loopback-dns
```

- 脚本通过独立 Go overlay 逐项移除约束并要求对应断言失败（编译失败、权限不足、跳过或超时均不算检出）。出口测试在独立网络命名空间检查路由和 socket 选项；DNS 测试覆盖 UDP 截断后的 TCP 重试与 IPv4-mapped 回环地址。输出默认写到临时目录的 `summary.json` 和日志，可用 `--output` 指定路径。
- 默认套件支持 `--baseline-source /path/to/snapshot`。对比时需固定路径数、唯一入口数与运行环境，结合发现次数、查询次数和内存分配判断。立即返回、固定等待和真实 loopback DNS 三种夹具只测准备期计算、并发和本机查询，不代表转发吞吐。

## 性能测量

### 测量本机处理吞吐

在空闲设备上直接运行已安装的 dae 二进制，即可估算输入随时可读、输出立即被接收时的本端处理能力。负载使用内存，无需网络对端、运行中的 dae 服务或 root 权限。

```sh
dae benchmark
dae benchmark vmess --parallel 1 --duration 3s
dae benchmark tuic
dae benchmark mitm
```

不指定参数时运行全部项目。每行使用固定的正文大小和方向。跨设备或版本比较时，选择加密算法或 JavaScript 运行时相同的行。编码直接读取明文，解码回放计时前生成并验证的协议数据。

| 参数 | 实际测量的客户端工作 |
| --- | --- |
| `relay` | 将常驻内存的 1 MiB 数据复制到 dae 的用户态转发缓冲区，随后丢弃输出。 |
| `http` | 通过已建立的 HTTP/1.1 CONNECT 隧道转发 1 MiB。`x/net HTTP/2 DATA` 两行只测 `golang.org/x/net/http2` 写入或解析一个 16 KiB 帧。要测当前 Go 构建使用的 CONNECT 传输，可在下方端到端基准中配置 HTTP/2 出站。 |
| `socks5`、`trojan` | 通过已建 TCP 隧道转发 1 MiB，或对带目标地址的 4 KiB UDP 数据报编码、解码。 |
| `ss`、`ss-stream`、`ss2022` | 分别处理经典 SS AES-128-GCM 记录、AES-128-CFB 字节流、SS2022 AES-128-GCM 记录。每个方向每次处理 1 MiB。 |
| `ssr`、`vmess` | SSR 测 AES-128-CFB 上的 `auth_aes128_sha1` 成帧，VMess 测含长度掩码和填充的 AES-128-GCM 正文记录。`ss`、`ss-stream`、`ssr` 和 `vmess` 的下载测试每回放 1 MiB 初始化一次读取状态。 |
| `vless`、`vless-encryption`、`vless-vision` | 分别测已建 VLESS TCP 隧道、native 模式 AEAD 记录、Vision 首批 16 KiB 数据的填充和去填充。加密行标出客户端选用的算法，支持 AES-GCM 硬件加速时使用 AES-256-GCM，其余使用 ChaCha20-Poly1305。Vision 行衡量连接初期的处理开销。 |
| `anytls` | 在已建流上发送 16 KiB PSH 数据帧，或解析并分发该帧，再从流中读出正文。 |
| `hysteria2`、`tuic` | 将 4 KiB UDP 正文按固定的 1,200 B 上限分成四片，或解析并重组这四片。 |
| `juicity` | 在已建立的 UDP-over-stream 路径上编解码地址、长度和 4 KiB 正文。 |
| `mitm` | 改写并校验 256 KiB 文本响应，行名标出实际使用的 Surge 运行时（`quickjs` 或 `nodejs`）。Node.js 构建要求 PATH 中有 Node，并为 worker 委派 memory cgroup。插件警告写入 stderr。 |

每行给出预热后三轮实测的中位数和范围，按有效载荷换算为十进制 Mbit/s。默认每轮在一秒内发起操作，计时直到最后一笔完成。根据可用 CPU，默认最多四路并发。`--parallel 1` 可测单流。跨设备时应比较同一行并固定构建和参数。数字不含套接字 I/O、内核 splice、外层 TLS、QUIC 或可选的 WebSocket、mux 等封装。要观察负载下的排队、流控和各层交互，请运行下面的端到端基准。端到端的稳态吞吐采样从建连后开始。

### 回环出站和 MITM 协议基准

在已初始化子模块的 Linux 开发环境中运行以下命令。首次构建需要生成 `control` 使用的 BPF 对象。默认流量只经过本机回环，无需挂载 BPF 或启动 dae 服务。

```sh
make ebpf
GOWORK=off go test -p=1 -tags=no_webui -run '^$' \
  -bench '^Benchmark(OutboundRelay|SmuxTCPRelayBulk|MITMSurgeResponse|MITMGRPCStream)$' \
  -cpu=4 -benchtime=512x -count=6 ./control ./plugins/surge ./internal/mitmtest
```

- **出站**默认测 direct TCP/UDP 和 Shadowsocks 2022 TCP。TCP 每轮经用户态转发发送 1 MiB 并校验回显，UDP 每轮经出站关联发送 1200 B 并校验回包地址和内容，吞吐计入两个方向。`BenchmarkSmuxTCPRelayBulk` 另测 smux + Shadowsocks 2022 的 4 MiB 单向上传和下载，CPU-ms/GiB 包含进程内对端。
- **HTTPS 正文改写**使用相同的 256 KiB 未压缩响应分别测 HTTP/1.1、HTTP/2 和 HTTP/3，两段都验证协议和 TLS。HTTP/1.1 使用连接池，HTTP/2 和 HTTP/3 在同一连接上并行传输多个流。Surge 脚本改写首尾字节，客户端校验完整正文。默认使用 QuickJS，在委派了 memory 控制器的 cgroup 中用 `-tags=no_webui,surge_nodejs` 测 Node.js。
- **gRPC** 经双段 TLS 和 HTTP/2 调用真实的服务端流式 RPC。插件标记请求，客户端校验 32 条有序的 1 KiB 消息、成功状态和结尾的 trailer。

`-p=1` 让各包依次运行。快速核对协议时可用 `-benchtime=1x -count=1`。比较性能时固定操作数、后端、工具链和 CPU 集合，在同一台空闲机器上交替运行两个版本，再用 `benchstat before.txt after.txt` 对比。MITM 基准在 `-cpu=4` 时最多四路并发，`-cpu=1` 时串行。`ns/op` 是总耗时除以完成数，`B/op` 只统计 Go 分配。

定位分配时，可以给单个包加 `-memprofile allocs.out`，再用 `go tool pprof -alloc_space allocs.out` 查看调用栈。转发基准把进程内对端也算入 `B/op`，A/B 两侧应使用同一版对端。MITM 可以用 `BenchmarkRepeatedBodySnapshot` 对比 256 KiB 和 300 KiB 正文的扩容行为，用 `BenchmarkScriptHTTPRequestBody` 单测脚本 HTTP 请求的文本和 Base64 正文。

#### 更换出站或插件

设置 `DAE_BENCH_OUTBOUND_FILE=/绝对路径/outbound.dae` 即可让 `OutboundRelay/configured`、HTTPS 和 gRPC 走指定出站。文件只含一个原生 `node` 段，例如本机已有 SOCKS5 对端时可以这样写。

```dae
node {
  entry: 'socks5://127.0.0.1:1080'
}
```

多跳按声明顺序从入口连到末跳，可使用节点的多路复用选项。HTTP/3 需要支持 UDP 的出站链。若末跳在另一台主机，把 `DAE_BENCH_ORIGIN_IP` 设为末跳可达的本机 IP，回显和 HTTPS 源站会在该地址使用临时端口。

以下命令让同一套 TCP 和 UDP 负载走配置的出站链。出站明确返回不支持 UDP 时，基准会跳过 UDP 项。

```sh
DAE_BENCH_OUTBOUND_FILE="$PWD/outbound.dae" GOWORK=off go test -tags=no_webui -run '^$' \
  -bench '^BenchmarkOutboundRelay$/^configured$' -cpu=4 -benchtime=1x ./control
```

插件基准从当前编译的插件注册表加载原生 `.dae` 配置及实例顺序。以下命令运行内置 Surge 样例。使用自己的场景时，设置 `DAE_BENCH_PLUGIN_SCENARIO=/绝对路径/case.json`，让 JSON 中的 `config` 指向权限为 `0600` 的测试配置。HTTP 场景也可同时使用上面的出站文件。[场景示例](../../../internal/daemon/testdata/plugin-benchmark/http.json)

```sh
make plugins ebpf
go test -tags=no_webui -run '^$' -bench '^BenchmarkConfiguredPlugins$' \
  -cpu=4 -benchtime=8x ./internal/daemon
```

`http` 可指定方法、主机、路径、请求头、正文或 `body_file`，并校验响应状态、头、完整正文和 `trailers`。将 `origin.echo_request_body` 设为 `true`，可从回显验证插件对请求正文的改写。自定义 gRPC 消息可用 HTTP/2、带帧头的二进制文件和 `Grpc-Status` trailer。`dns` 使用宿主的 DNS 交换和观察接口，可校验 `rcode`、`answer` 和 `expect_cached`。

默认用无插件对照检验预期效果，纯观察或透传场景可在对应的 `http` 或 `dns` 中设置 `allow_passthrough: true`。插件资源使用本地文件，网络辅助服务使用回环 IP。内核路由和设备事件需要单独的系统测试。

### Reload 消融（`scripts/runtime-ablation.py`）

在临时副本与独立网络命名空间中执行 reload 消融（运行前需先生成生产及内核测试 BPF 对象，依赖 Go、Clang 与免密 sudo）：

- 支持 `--baseline` 传入源码快照，对比接入循环额外复制的监听 FD 数（`extra-fds` 不含基础 TCP/UDP 监听 socket 与 map FD）及配置发布开销。
- 逐项移除代际、SYN、长期 TCP 状态、过期、消费、策略归属和关闭屏障，要求对应断言失败；输出日志、固定 CPU 的交错重复样本与统计。

### 内核路由与转发基准

比较运行时生成器与参考解释器时，基准使用相同的规则和私有 map，在不挂载网卡的情况下运行生产分类器：

```sh
go test -c -o /tmp/dae-routing.test ./control
sudo /tmp/dae-routing.test -test.run '^$' -test.bench '^BenchmarkKernelRoutingCodegen' -test.benchtime 100ms -test.count 3
```

端口和域名未命中样本使用 TCP SYN。域名 HIT 和 MAYBE 样本使用 IPv4 首片，路由选出 mark 或代理交接时会丢弃首片。基准在计时区间外按五元组核对实际路由和 mark，并检查连接和代理交接缓存均为空。`bpf-ns/op` 是内核报告的每包时间，`verified-insns` 是 verifier 实际处理的指令数，`jit-bytes` 是整个分类器的本机机器码大小。

直接运行 `go test` 使用构建时生成的 BPF 对象，不需要传入运行时工具路径。

`make ebpf-audit` 生成通用参考匹配器的验证器日志和反汇编，不包含按配置生成的生产策略。生产策略的内核验证由 Kernel Test 的 `kernel-control-lts` 和 `kernel-control-latest` 检查覆盖。

`control/kern/tests` 的 C 用例各自加载独立 maps，Go 回归直接检查内核返回值与交接状态（不以最终出站名为 direct 代替内核直通）。fixture、功能回归与基准分别位于 `routing_test_helpers_test.go`、`routing_flow_test.go`、`routing_flow_benchmark_test.go`；`make ebpf-lint` 同时检查内核 C 与路由头文件。

```sh
go test -c -tags dae_bpf_tests -o /tmp/dae-kernel.test ./control/kern/tests
sudo /tmp/dae-kernel.test -test.run '^$' -test.bench 'Benchmark(RoutingFlow|RoutingLPM|RoutingConditionalBlock|HTTPClientAdmission|UDPRoutingCache)' -test.benchtime 30x -test.count 3
```

- **指标选择**：比较每包处理耗时看 `bpf-ns/op`（`ns/op` 包含批量调用开销）。
- **覆盖路径**：`BenchmarkRoutingFlow`（域名缺失、空位图、AND/OR 短路、顺序扫描）、`BenchmarkRoutingLPM`（目的/源 IP 与 MAC 单次及连续 AND 链，计时前校验命中结果并以 block 结束 SYN 防止缓存捷径）、`BenchmarkRoutingConditionalBlock`（逐条条件 vs 共享条件块）、`BenchmarkHTTPClientAdmission`（允许 vs 拒绝）、`BenchmarkUDPRoutingCache`（冷路由 vs 缓存命中）。

### BPF 程序指标与 Map 内存

`scripts/routing-program-metrics.go` 测量嵌入 ELF 模板的验证指令数、程序大小和加载耗时，不包含特定配置生成的程序；`scripts/routing-map-memory.go` 从 ELF 读取类型、容量和标志并逐表查询 `fdinfo.memlock`。两者均创建隔离 maps，不复用 daemon pins、不挂网卡。

```sh
make ebpf
go test scripts/routing-map-memory.go scripts/routing-map-memory_test.go
go build -o /tmp/dae-map-memory scripts/routing-map-memory.go
sudo /tmp/dae-map-memory control/bpf_bpfel.o
```

- **按需分配 HASH**（UDP 绑定、域名路由、路由接口/profile、`device_routes_map.inner`）：测 0、1、16、1,024、65,536 和满表（自动跳过超容量或重复点）。
- **预分配表**（HASH、LRU_HASH、ARRAY、PERCPU_ARRAY、ARRAY_OF_MAPS，如 TCP native LRU、UDP 路由缓存）：只测创建成本，并输出内核 possible CPU 数便于对比 per-CPU 开销。
- **嵌套与未测表**：外层 map 与单个 inner 模板分开报告，外层不填充子表（实际更新期可能并存旧/过渡/新子表，不能把单表值当运行时总量或更新峰值）。必测 map 缺失或不支持时退出失败；LPM、socket storage、SOCKMAP、SOCKHASH 显式标 `status=not_measured`。
- **口径说明**：`fdinfo.memlock` 不是进程 RSS，也不含 timer 或 socket storage 等运行期动态分配；加载成本、每包耗时和内存占用须分别衡量。`make test` 包含非特权覆盖检查；内核回归需先编译测试二进制，在隔离 PID/网络/挂载 namespace 下以 root + `DAE_TEST_ISOLATED=1` 运行 `TestMeasureMapKernel`。

### 用户态核心、DomainRegistry 与协议基准

| 类别 | 基准名 | 测量重点与注意点 |
| --- | --- | --- |
| 路由匹配器 | `BenchmarkRoutingMatcher` | 顺序端口、域名、混合 LPM、AND/OR 短路执行与输入准备开销 |
| 紧凑 Trie | `BenchmarkTrieHasPrefix` | 构造完成后固定 IPv4/IPv6 命中与未命中查询 |
| Dialer 状态与延迟 | `BenchmarkDialerUsable` / `SelectionSnapshot` / `LatencyUpdateAndSnapshot` | 含已填充延迟历史（不含协议 Session 查询）；`LatencyUpdateAndSnapshot` 在同一临界区记录检查并读取快照 |
| DNS 接收与 UDP 刷新 | `BenchmarkDNSUDPBuffer` / `BenchmarkUDPIdleRefresh` | 无网络 syscall；DNS 基准含中继取消与独立应答构造 |
| HTTP Scope 匹配 | `BenchmarkHTTPScopes` | Scope 构建与查询成本 |
| DomainRegistry 基础 | `BenchmarkDomainRegistry` | 有名/无名续期与冷恢复（内核回调为空，仅测用户态） |
| 压实与续期落盘 | `BenchmarkDomainRegistryCompaction` / `Renewals` | 压实（`baseline-bytes`）与单窗口 1,446 pair 编码/追加/`fdatasync`（受文件系统影响） |
| 续期编码布局 | `BenchmarkDomainRegistryRenewalLayout` | 1,446 pair 比较分散/热点在前/热点在后的 `frame-bytes`（含帧头与 CRC，不代表真实 I/O 收益） |
| 同步活动与锁竞争 | `BenchmarkDomainRegistryActivity` / `Contention` | 28,042 pair（含共享 IP 与全零 bitmap）；竞争基准 1/4 延长期限，输出 `p95-ns`/`p99-ns`（分配含采样开销，单次分配看 Activity） |
| 定期 GC | `BenchmarkDomainRegistryGC` | 重放 1 小时（~10.2 万 pair / 1.6 万共享 IP / 单域名 4,096 地址），`max-call-ns` 反映最慢一次持锁回收 |
| 容量换入与堆占用 | `BenchmarkDomainRegistryCapacity` / `(Churn)?Footprint` | 单槽位竞争；100 域名 × 3,000 地址留长寿命 pair 对比 `budgeted-bytes` 与 `retained-bytes` |
| 异步活动批处理与队列 | `BenchmarkDomainActivityBatch` / `IOContention` / `Queue` | 64 连接共享 IP，每 1,024 次应用批次（单连接每秒最多入队一次）；饱和负载尾延迟不能直接等同固定流量网络延迟 |
| sing-mux & SS2022 | `BenchmarkConnWrite` / `UDPSmuxRoundTrip` / `SmuxReceive` / `TCPWriteFrames` | `smuxtest` 最小 v1 服务端（额外拒绝带载荷控制帧和偶数流 ID，每帧单次载体写，无限流缓冲）；经 `net.Pipe` 计入两端开销；SS2022 比较双帧合并写与向量写 |
| DNS Router | `BenchmarkExchangeTCP` | `net.Pipe` 单次查询完整管理成本（含每查询 socket 与 worker 建立） |

运行命令（按需选跑）：

```sh
# 路由匹配器、Trie、Dialer、DNS/UDP、HTTP Scope
go test ./control -run '^$' -bench '^BenchmarkRoutingMatcher$' -benchmem -benchtime=100ms -count=3
go test ./pkg/trie -run '^$' -bench '^BenchmarkTrieHasPrefix$' -benchmem -cpu=1 -count=5
go test ./component/outbound/dialer -run '^$' -bench '^BenchmarkDialer(Usable|SelectionSnapshot)$' -benchmem -cpu=1,8,32 -count=5
go test ./component/outbound/dialer -run '^$' -bench '^BenchmarkDialerLatencyUpdateAndSnapshot$' -benchmem -cpu=1 -count=5
go test -tags=netgo,osusergo,trace ./control -run '^$' -bench '^Benchmark(DNSUDPBuffer|UDPIdleRefresh)$' -benchmem -cpu=1 -count=5
go test ./component/mitm -run '^$' -bench '^BenchmarkHTTPScopes$' -benchmem -benchtime=100ms -count=3

# DomainRegistry 持久化、活动、GC、容量与异步队列
go test -tags=netgo,osusergo,trace ./control -run '^$' -bench '^BenchmarkDomainRegistry$' -benchmem -benchtime=200ms -count=3
go test -tags=netgo,osusergo,trace ./control -run '^$' -bench '^BenchmarkDomainRegistry(Compaction|Renewals)$' -benchmem -count=3
go test -tags=netgo,osusergo,trace ./control -run '^$' -bench '^BenchmarkDomainRegistryRenewalLayout$' -benchtime=1x
go test -tags=netgo,osusergo,trace ./control -run '^$' -bench '^BenchmarkDomainRegistryActivity$' -benchmem -benchtime=300ms -count=5
go test -tags=netgo,osusergo,trace ./control -run '^$' -bench '^BenchmarkDomainRegistryContention$' -benchmem -benchtime=1024x -cpu=1,8,32 -count=3
go test -tags=netgo,osusergo,trace ./control -run '^$' -bench '^BenchmarkDomainRegistryGC$' -benchmem -count=3
go test -tags=netgo,osusergo,trace ./control -run '^$' -bench '^BenchmarkDomainRegistryCapacity$' -benchmem -benchtime=1024x -count=3
go test -tags=netgo,osusergo,trace ./control -run '^$' -bench '^BenchmarkDomainRegistry(Churn)?Footprint$' -benchtime=1x -count=5
go test -tags=netgo,osusergo,trace ./control -run '^$' -bench '^BenchmarkDomainActivityBatch$' -benchmem -benchtime=500ms -count=5
go test -tags=netgo,osusergo,trace ./control -run '^$' -bench '^BenchmarkDomainActivityIOContention$' -benchmem -benchtime=1s -cpu=1,8,32 -count=3
go test -tags=netgo,osusergo,trace ./control -run '^$' -bench '^BenchmarkDomainActivityQueue$' -benchmem -benchtime=1s -cpu=1,8,32 -count=3

# sing-mux、Shadowsocks 2022 与 DNS Router
go test ./pkg/outbound/transport/singmux -run '^$' -bench '^Benchmark(ConnWrite|UDPSmuxRoundTrip)$' -benchmem -count=5
go test ./control -run '^$' -bench '^BenchmarkSmuxReceive$' -benchmem -count=5
go test ./pkg/outbound/protocol/shadowsocks_2022 -run '^$' -bench '^BenchmarkTCPWriteFrames$' -benchmem -count=5
go test ./plugins/dns-router -run '^$' -bench '^BenchmarkExchangeTCP$' -benchmem -benchtime=300ms -count=5
```

补充验证要点：

- **HTTP/gRPC Codec（`component/plugin/codec`）**：`BenchmarkCodecHTTP` 在计时外准入输入 View，按成功、大小/格式错误和预算拒绝分别设定预算；流式首消息用通道闸门验证即时交付，`TestCodecCloseUnblocksSource` 因 Mutex 不属 `synctest` durable block 而采用显式超时后放行回收。
- **DomainRegistry 功能与直通观察**：只读导出/损坏尾部/排序检查使用保留示例域名，不读真实文件；热点压实覆盖 50,000 pair（100 近期续期、20,000 从未续期）；容量测试覆盖字节记账、稀疏回收、落盘失败和 16,000 待重试项的 `BenchmarkDomainDirectRenewalPending`（字节预算非进程 RSS，冷启动解码、双代重载和队列峰值须另测）；直通 feed 覆盖单调时间、ring 丢失补读与真实 BPF 续期，验证观察资格需分别覆盖首次发布失败、重试成功与位图不变但成员变化，发布成本应将全量批量写与日常逐 IP 写分开测。

## UDP 与多路复用排队实验

验收目标、场景分类和有效性要求见[排队目标与验收](queueing-tests.md)。以下说明实验夹具、命令与报告口径，不构成统一的端到端时延承诺。

### 夹具架构与默认拓扑

`scripts/tests/queueing` 在两个网络命名空间间运行以 `DAE_QUEUE_EXP=1` 启用的 `TestQueueingExperimentClient` 和 `TestQueueingExperimentServer`：

- **数据路径**：客户端模拟 LAN 主机 + dae——UDP 经真实 `udpTaskPool` → `writePacketUntil` → direct TCP / Shadowsocks 2022 / `sing-mux` smux 发出；TCP 负载直接写出站流。服务端采用树内最小夹具：`ss2022test`（SS2022）、`smuxtest`（smux）、`third_party/quic-go`（QUIC），辅以带时间戳和累计计数的 UDP 反射器与上传汇点。
- **模式变体**：客户端 UDP 跳过关联建立直接在 mux 开关联，拨号 context 仅模拟嗅探结果（QUIC 流带 QUIC 标记进入 bulk lane）。`QEXP_UDP=direct` 令每条 UDP 流使用独立 direct socket。设置 `LAN_RATE` 时，回包经绑定来源地址的透明 socket 发往客户端 `lo` 的 `192.168.77.10`（`tbf` 限速，队列大于 socket 发送缓冲以令回包 socket 先满；负载结束后改为不限速而不删除，避免丢弃排队回包），错误计数写入 `LABEL.client.nstat`。写者自旋变体通过 `ReadPassthrough` 保留读向 socket 调优。
- **固定本机条件**：客户端出口用 `TestQueueingExperimentCake` 经 netlink 建立 CAKE（`40 Mbit`、`diffserv3`、`triple-isolate`、`nonat`、`nowash`、`split-gso`、`raw`，`interval 50ms`、`target 5ms`——不用 `tc` 的 `rtt` 关键字以免把 target 缩为 2.5 ms，`run.sh` 用 `tc -s` 校验 Best Effort 档）。开启 BIG TCP（GSO/GRO `524280`），`tcp_wmem` 上限 `655360`。`netem` 仅加在服务端出口（上行单向时延不含回程 netem，但含两端处理和排队）。客户端与服务端分别绑在两半无 SMT 共享的物理核上。服务端 UDP socket 使用大接收缓冲，运行后若 `UdpRcvbufErrors` / `UdpInErrors`（含 IPv6）非零则判本次无效。

### 运行命令

```sh
go test -c -o /tmp/control.test -tags=netgo,osusergo,grpcnotrace,trace \
  -ldflags '-X github.com/daeuniverse/dae/common/consts.MaxMatchSetLen_=1024' ./control
sudo scripts/tests/queueing/run.sh /tmp/control.test w1 QEXP_WORKLOAD=game,bulk:4
SUDO="sudo -n" OUT=/tmp/qexp-ab scripts/tests/queueing/matrix.sh /tmp/before.test,/tmp/after.test 2 normal saturated
```

- `run.sh` 头部列出了全部可调变量（带宽、回程时延、拥塞控制、ECN、LAN 速率、MPTCP、smux 会话数、`QEXP_UDP`、写者自旋、下行慢读/停读等）。
- `matrix.sh` 默认仅跑 `normal`（纯游戏）与 `saturated`（游戏 + 四条大流）各两轮；`W1–W4`、`W6`、`W7` 和 `S4` 诊断场景需显式指定（`W5` 经 DNS 中继、`S5` Hysteria2 Brutal/TUIC 及 `go-yamux` 服务端尚未覆盖）。
- 传入两个二进制时，`matrix.sh` 在每轮内按 AB/BA 交替配对运行，以去掉 `.test` 的文件名作不同标签，要求 `OUT` 为空或不存在。`OUT/artifacts` 保存构建参数和 SHA-256 指纹（Go 版本或构建参数不同即拒绝执行；单跑 `run.sh` 可传入 `QEXP_BINARY`）。服务端丢 UDP 或中途中断的轮次不生成 JSON 报告。`summarize.py` 输出有效轮次中位数、范围、无效计数及条件完全一致时的配对变化（排除原因写 stderr）。

### 报告指标与丢包核账

| 指标 | 口径与注意事项 |
| --- | --- |
| `game_up_ms` / `itcp_up_ms` / `flood_up_ms` / `game_down_ms` | 仅统计预热后窗口内探针；`flood_up_ms` 每 16 ms 发满长探针；`game_down_ms` 扣除 netem 时延；`game_window_unechoed` 不计入分位数；`_q1`/`_q4` 差距大说明未达稳态 |
| `settle_s` / `settle_timeout` / `late` | 窗口结束后继续保持负载，直到 game 与 flood 各自收到一个窗口后探针回包（上限一个窗口）；`settle_timeout=true` 判时延无效；`late` 为负载停止后才到的窗口探针数，应为 0 |
| `notsent_bytes` | `QEXP_SOCKET_SAMPLES` 开启时每 10 ms 经 `SIOCOUTQNSD` 取所有载体最大值（MPTCP 回落扣除 `TCP_INFO` 在途字节 `bytes_sent − bytes_retrans − bytes_acked`）；默认配对场景关闭 |
| `cpu_ms_per_gb` / `cpu_us_per_game_packet` | 窗口内进程 `cpu_ms` 除以服务端有效接收 `uploaded_bytes`（洪泛按固定包长换算，含 `flood_mbit`）；开启 socket 采样、LAN QUIC 或写者自旋时不输出；纯游戏输出每探针 CPU（分母 `game_window_sent`），须结合交付与丢包解读 |
| `datagram_memory_peak` / `maxrss_kb` | 共享 UDP 数据报内存峰值字节与客户端最大常驻内存 |
| `upload_unaccounted` / `download_unaccounted` | 少收数减去对应方向 `drops`（`QEXP_UDP=direct` 纯 UDP 上行再减 `qdisc_drops`；含 TCP 负载时不输出上行核账，含 QUIC 流时两项均不输出）。下行少收仅统计 `NAME_probes_received − NAME_echoed − NAME_lan_dropped`（不含无回包的普通洪泛包）。`summarize.py` 对这两项、`late` 和 `settle_timeout` 汇报偏离 0 最远值 |

## 进程热替换

完整设计见[进程热替换设计](../design/process-replacement.md)。本节聚焦验证契约、测试入口与性能测量口径。

### 核心验证契约

- **Block 前用户态预取**：目标 ELF 在 Block 前运行配置解析、插件 Preflight、内核能力检查与无业务 BPF 的用户态 plane，读取并封印原始输入（`handoff.Protocol` 须一致；64 KiB 交接描述与独立输入 memfd 分开，单输入/资源组上限 **128 MiB**，总包上限 **512 MiB**）。此阶段不构造活插件/VM、不启 Worker、不读 settings/Registry；旧 API/数据面继续服务，新配置操作返回 409。
- **严苛回放与初始化顺序**：exec 后仅初始化 reader 绑定严格回放（`ErrInputRecording`/`ErrInputReplay` 致命，不得回退 live I/O 或 skip），先恢复主线程 `/proc/self/comm`（确保 `pname()` 路由不变）与最小 socket-owner hooks，读取最终 `settings.Open` 一次，再绑定业务 BPF、构造插件实例并在 `PrepareKernel` 首次恢复 `DomainRegistry`（旧写者已关闭并 flush）。经校验的 sealed exec 恢复会跳过目标 ELF 已通过的 `CheckKernelFeatures`，仍跑插件 Configure/Preflight 与业务 BPF 验证。
- **生效点、就绪与清理边界**：`ONLINE` 是本运行时数据面生效点，`ConfirmReady` 在接口冻结期间复核全部 hook 后发 READY，成功才解除冻结、清除恢复标记并取得正常删除权（晚期 READY 失败或取消须重新阻断并终止，不可忽略）。已提交运行时的冗余 guard-bundle、无引用旧 UDP timer pins 和成功接管后的导出备份清理失败仅记告警；状态/拓扑校验及提交前撤旧 guard 失败仍为 fatal。

### 测试命令与覆盖范围

| 套件 | 权限要求 | 覆盖重点 |
| --- | --- | --- |
| 协议与生命周期 | 无 root | 不同/同 ELF `TestSelfExec`（PID/starttime 恒定、新 heap、FD 白名单、子进程回收）、sealed memfd、信号屏障、撤销 PID 豁免后再回收、虚拟时间生命周期预算、快照 FD 一次性移交 |
| Registry 与 settings 恢复 | 无 root | 单写者最终状态恢复与新规则投影、未启用持久化关闭不写回、投影失败保 staging、最终 settings 读取及坏配置拒绝 |
| Surge 惰性存储（QuickJS & Node） | 无 root（Node 需 cgroup v2 委派） | 构造/无存储脚本/`Close` 不读盘不建文件、首次访问前共享、外部原子替换、坏 JSON/FIFO 失败与修复重试、跨进程合并 |
| systemd exec 原语 | root（无 BPF） | 唯一命名临时 `Type=simple`/`Type=notify`（`NotifyAccess=main / Restart=no / KillMode=control-group`）单元：MainPID/starttime 恒定、代际证据、RELOADING → READY、正常 stop、`Result=signal`（退出自动清理） |
| 端到端业务热替换 | root | 隔离 PID/网络/挂载命名空间、私有 `/run` 与 bpffs，详见下文 |

```sh
# 1. 协议与生命周期
go test -race ./internal/daemon ./internal/handoff

# 2. Registry 与 settings 替换恢复
go test -race -tags=netgo,osusergo,trace ./control \
  -run '^TestReplacement(OpensFinalSettings|RejectsInvalidInitialSettings|RestoresFinalRegistry|RegistryCloseBeforePersistence|RegistryProjectionFailureKeepsStaged|RegistryRejectsClosedPlane)$' -count=1

# 3. Surge 惰性存储（测 Node 后端加 -tags=surge_nodejs，保持 CGO_ENABLED=1 并沿用前文临时 cgroup 单元）
CGO_ENABLED=1 go test -race ./plugins/surge \
  -run '^(TestRuntimeStore|TestRuntimePersistentStore|TestRuntimeRetiredStoreIsReleased|TestConfiguredStore)' -count=1

# 4. systemd exec 原语（无 BPF）
go test -c -o /tmp/dae-handoff.test ./internal/handoff
sudo python3 -I scripts/test-exec-systemd.py /tmp/dae-handoff.test

# 5. 端到端业务热替换（含私有 WAN）
make
sudo python3 -I scripts/test-process-replacement.py "$PWD/dae"
sudo python3 -I scripts/test-process-replacement.py "$PWD/dae" --wan
```

其他分项回归覆盖：

- **输入回放与宿主准备（无 root / 少量 root）**：删源停服后从 sealed memfd 无新增请求重建节点、无业务 BPF 静态路由编译、`pluginhost` 完整声明与回滚、非 leader 线程恢复 `/proc/self/comm` 后匹配 `pname()`；需 root 校验最小 socket-owner hooks 先于业务 BPF 加载、绑定后按原 lease 发行 fallback token，以及 daemon/candidate 退出自动清除临时 PID 豁免。
- **特权内核替换回归（每项独立进程 + root + `DAE_TEST_ISOLATED=1` + 隔离 PID/网络/挂载 namespace + 私有 `/run` 与 bpffs）**：
  - 阻断与空闲 TCP RST（Netkit/veth、LAN/WAN、IPv4/IPv6）、guard bundle 引用与 UDP timer pin 清理（含活插件失败不累积 timer pins、失败恢复不扩大旧 hook 集合）。
  - Block 前 409/取消保留旧服务 vs Block 后取消/关闭失败/坏 settings/端口占用保留 guards 与旧导出。
  - 旧 WAN socket-owner hooks 临时保活与 `KernelProcessID`（PID namespace 口径一致）、导出 `prepare`/`partial-apply`/`after-apply` 失败语义。
  - `ONLINE` 后 READY 成功/失败/取消处置与接口冻结所有权转移、`OpenStartup` 至 `Run` 间阻塞 I/O 的 15 秒停机 watchdog（不覆盖 ELF 加载/包初始化）。
- **Host CT 与 UDP 替换回归**：`TestHostConntrackIntegration` 在私有 netns 做真实双栈回环 UDP + 未挂载 BPF probe，覆盖启用、未启用、`NOTRACK` 与非默认 zone；`control/kern/tests` 覆盖双栈、SNAT/DNAT、reply-first/client-first、`REDIRECT` 及拒绝无 CT/回包标记/`NOTRACK` 豁免；`TestUDPRelayDoesNotCreateInboundConntrack`（需 `DAE_TEST_ISOLATED=1` 与私有命名空间）在删掉夹具流 CT 后验证 WAN 丢弃迟到合成回复、不反向建 CT、LAN 直接送达且后续客户端包仍被捕获。

### 端到端夹具要点（`scripts/test-process-replacement.py`）

依赖 root、Python 3.12+、`iproute2`、`nftables`、`util-linux`，仅在自身私有 host namespace 添加最小 `nft` CT 规则，全程不访问外网：

- 验证单一业务进程、同内容 reload 不换代、不同内容及同 ELF 强制替换、多次 exec 的 PID/starttime/`/proc/<pid>/exe`/锁 inode 恒定与新 `StartedAt`/启动日志，以及拒绝并发第二个 `dae run`。
- 验证受控未缓存订阅在 Block 前完成预取（期间无 guard、旧 API/流量可用、导出不变），随后删源停服要求 exec 严格回放且零新增请求。
- 单独验证 Block 期捕获 DNS 阻断且无直出（期间 API 可能 503、超时或断连）、端口重叠在 Block 前失败、坏 settings 与外部占端口在 Block 后失败并保 guard 与旧导出、空闲 TCP RST、监听器复用/换端口、FD 稳定与连续 SIGKILL 冷启动恢复。
- `--wan` 模式额外建私有 `wan0` veth 和 `upstream` 命名空间托管随机 URL 订阅，确认未缓存 WAN 预取且普通其他 PID 在所有阶段均被显式 block 规则拒绝（不借 daemon 身份豁免）。

### 替换性能与内存口径

- **内存**：遍历整个 daemon 进程树（含临时预检与插件子进程）读取 `/proc/<pid>/smaps_rollup`，汇总 `PSS` 与 `Private_Clean + Private_Dirty`，分别记录稳定态和 **20 ms** 采样峰值，并附带采样间隔、进程数、配置/缓存状态与工具链。不得拿主 PID RSS、最小 exec 夹具 RSS 或单表 BPF map 内存充当完整替换收益。
- **耗时拆分**：区分首次完整 `Restore`（含校验重放、过期清理、规则匹配与 BPF 投影）、`Replacement inputs prepared`（`duration` / `bytes`，夹具报 `preparation_ms`，从预取开始到收包验证、撤销豁免并 `Wait`）、`Replacement datapath ready`（`cutover`，夹具报 `cutover_ms`，从最终描述封印到数据面 ready，非纯阻断时长），以及连续 DNS 最大到达间隔（含调度、超时与重建，跨故障总间隔不是单次切换耗时）。
- **CT 查询开销**：保持规则、包序列、CPU、内核与工具链一致，同时比较内核 `bpf-ns/op` 与真实 UDP 延迟/吞吐，不单看 map 内存或无 CT 路由缓存基准。
