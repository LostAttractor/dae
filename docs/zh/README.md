# 吃鹅直通手册

[**简体中文**](README.md) | [**English**](../en/README.md)

本手册涵盖内核要求、安装方式和最小可用配置。完整功能可从 [example.dae](../../example.dae) 起步，按需查阅：

- [页面 / API](configuration/api.md)：设备集合、手动选节点与 MITM 开关。
- [运行时可观测性、L7 检视与 TLS 密钥日志](configuration/observability.md)：实时流、拓扑、GeoIP 统计、按需 `mitm.inspect` 与 Wireshark 密钥导出（[架构设计](design/observability.md)）。
- [MITM 插件配置](configuration/mitm-plugins.md)与 [Surge Module](configuration/surge-module.md)：宿主与具名实例，以及内置 Surge 的[支持范围](configuration/surge-module-support.md)。
- [CA 与客户端安装](configuration/certificate.md)、[缓存和持久化目录](configuration/cache-directory.md)、[DNS 中继与插件](configuration/dns.md)、[rules / DNAT](configuration/destination-rules.md)（按连接过滤覆盖拨号 IP，无需修改 DNS 应答）。
- 设计与开发：[项目结构](design/project-structure.md)、[出站连通性与故障转移](design/outbound-connectivity.md)、[MITM HTTP 转发与证书身份](design/mitm-http.md)、[API 鉴权与访问控制](design/api-access-control.md)、[测试与性能测量](development/testing-and-performance.md)和[外部插件契约](../../component/plugin/README.md)。

## Linux 内核要求

### 内核版本

使用 `uname -r` 查看当前内核版本。

> **注意**
> dae 要求 **Linux 6.13 或更新版本**，且目标平台为受支持的小端架构。版本偏低请参考[内核升级指南（英文）](../en/user-guide/kernel-upgrade.md)。

- 容器共享宿主机内核，需确保宿主机满足要求。
- 使用发行版二进制时，守护进程加载和重载路由策略均不需要 Clang、bpftool 或内核头文件。
- 独立 [API 客户端](configuration/api-client.md)可运行在其他操作系统，不依赖上述内核特性。

绑定 LAN 或 WAN 接口均要求 Linux 6.13+：

| 模式 | 配置项 | 代理范围 | 不代理范围 |
| --- | --- | --- | --- |
| 绑定到 LAN | `lan_interface` | 来自局域网其他设备的转发流量（路由器/网关场景） | 本机程序发出的流量 |
| 绑定到 WAN | `wan_interface` | 本机程序发出的流量（可填 `auto` 或具体接口） | 来自其他接口的转发流量 |

如需同时代理本机和局域网流量，同时填写 `wan_interface` 和 `lan_interface`。

内核和用户态选路日志均在 `global.log_level: info`（默认）、`debug` 或 `trace` 时可见。从 `msg=route` 记录中筛选 `datapath=kernel`，即可看到内核的实际直连或阻断决定，包括连通性回退。命中流缓存不会重新判定。内核事件会限速，丢失摘要也记在 `info`；限速与缓冲区满都不改变转发结果。

选路日志的 `source` 和 `destination` 都带端口。某一端显示名称或改写后的目标时，后面对应的 `source_ip` 或 `destination_ip` 会保留数据包的原始 IP 和端口。例如，配置 `global.log_trim_domain_suffixes: 'home.arpa,lan'` 后，来自 `laptop.home.arpa` 的连接可以显示为：

```text
source=laptop:53000 destination=www.example.org:443 source_ip=10.0.0.10:53000 destination_ip=192.0.2.5:443
```

LAN 源设备名称默认开启。首次记录时，dae 在后台通过自身解析器反查源地址，默认使用系统 hosts 和 DNS，也可以用 `global.dns_resolver` 指定 DNS 服务器。查询中或查不到名称时显示数字端点，结果缓存一分钟。设置 `global.log_lan_hostnames: false` 并 reload 即可关闭反查。域名后缀裁剪可选，仅影响选路日志的名称显示。匹配忽略大小写，按完整 DNS 标签取最长的配置后缀。名称恰好等于后缀时保留全名。

内核直连 TCP/443 的日志中，`destination_name_source=sni` 表示域名来自该连接的 TLS 握手。没有握手域名时，如果 DNS 登记表里只有一个仍在保留期内的关联域名，日志会显示它并标记 `destination_name_source=dns`。DNS 提示有歧义或不可用时显示 IP。用户态用嗅探到的名称标注原始目的端点时，会附上 `destination_name_source=sniffed`。拨号目标被改写时，日志显示改写后的主机和端口，嗅探到的主机若不同则另列在 `sniffed`。

## 内核配置选项

`dae run` 会在等待网络、加载规则资源和下载订阅之前自动检查内核能力。你也可以在启动前独立检查（无需配置文件）：

```shell
sudo dae check-kernel
```

`check-kernel` 的检查范围和行为：

- **检查项目**：Linux 版本、BTF、生产 eBPF 程序/映射/helper 加载、bpffs 可写性、cgroup v2 hooks、Netkit/veth、TCX、`SK_LOOKUP`、进程退出 tracepoint、IPv4/IPv6 策略路由、透明套接字及宿主 UDP conntrack。
- **安全探测**：网络挂载探测在临时网络命名空间中进行，cgroup 探针仅放行流量，conntrack 探针在服务命名空间内交换回环数据报，不挂载程序也不改防火墙规则；探测完成后自动清理资源。
- **失败与降级**：缺少必需能力或权限会直接阻止启动；缺少可选长进程名 helper 时降级为截断进程名；IPv6 策略路由不可用时仅告警。接口状态、sysctl 和具体配置项会在正式启动时再检查。

### 核心内核配置

自定义内核请核对以下选项（部分由 Kconfig 依赖自动选中）。仅凭内核版本号无法证明功能完整；即使系统没有内核配置文件，`check-kernel` 也能直接探测运行中的内核。

```text
CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_JIT=y
CONFIG_DEBUG_INFO_BTF=y
CONFIG_CGROUPS=y
CONFIG_CGROUP_BPF=y
CONFIG_NAMESPACES=y
CONFIG_NET_NS=y
CONFIG_NET=y
CONFIG_INET=y
CONFIG_IPV6=y
CONFIG_NETFILTER=y
CONFIG_NF_CONNTRACK=y
CONFIG_IP_MULTIPLE_TABLES=y
CONFIG_NET_XGRESS=y
CONFIG_NET_INGRESS=y
CONFIG_NET_EGRESS=y
CONFIG_PERF_EVENTS=y
CONFIG_KPROBES=y
CONFIG_KPROBE_EVENTS=y
CONFIG_BPF_EVENTS=y
```

关键说明：

- **内部链路（Netkit / veth）**：需要 `CONFIG_NETKIT=y` 或 `CONFIG_VETH=y`/`m`（模块可加载）之一。dae 优先使用 Netkit L2 设备；仅当内核明确不支持 Netkit 时自动回落到 veth + 两端 TCX ingress。权限不足、名称冲突或资源不足会直接报错，不会误判为不支持 Netkit。
- **宿主 UDP conntrack**：UDP 方向判断依赖系统 conntrack 及其 `bpf_skb_ct_lookup` / `bpf_ct_release` kfunc。支持 `CONFIG_NF_CONNTRACK=m`，但模块须已加载且具备模块 BTF（`CONFIG_DEBUG_INFO_BTF_MODULES=y`）。服务命名空间必须实际启用 IPv4/IPv6 流量跟踪——仅加载模块并不够，dae 也不会改宿主防火墙。检查失败会拒绝冷启动或热替换准备（探针检查默认 zone 的回环路径，不覆盖接口专用 `NOTRACK` 或自定义 zone）。
- **无需传统 TC qdisc 或 stream parser**：宿主接口用 TCX link，内部接口用 Netkit 原生 hook 或 veth TCX，不需要 `CONFIG_NET_CLS_BPF`、`CONFIG_NET_SCH_INGRESS`、`CONFIG_NET_CLS_ACT` 和 `CONFIG_BPF_STREAM_PARSER`（`CONFIG_BPF_SYSCALL` 会自动选中 `NET_XGRESS`、`NET_INGRESS` 和 `NET_EGRESS`）。
- **BTF 与追踪**：按当前内核 `DEBUG_INFO_BTF` 的 Kconfig 依赖启用调试信息选项。`KPROBES`/`KPROBE_EVENTS` 是启用 `BPF_EVENTS` 的常规路径（守护进程使用 BPF helper 和进程退出 tracepoint，`dae trace` 还会挂载 kprobe）。

在 POSIX shell 中查看当前内核配置：

```sh
zcat /proc/config.gz 2>/dev/null || cat "/boot/config-$(uname -r)" /boot/config 2>/dev/null
```

### 运行环境

- **bpffs**：`/sys/fs/bpf` 须挂载为可读写的 bpffs，且允许 dae 写入。
- **cgroup v2**：已挂载 cgroup v2 并允许挂载 BPF 程序。
- **BTF 与 tracefs**：内核 BTF（通常为 `/sys/kernel/btf/vmlinux`）和 tracepoint 元数据（通常为 `/sys/kernel/tracing` 或 `/sys/kernel/debug/tracing`）须可访问。
- **权限**：需要 BPF、网络命名空间/设备创建、网络管理、套接字及 perf event 权限（自带服务以 root 运行）。容器环境需在 capabilities、挂载和系统调用策略中放行。
- **IPv4 与 IPv6 协议栈**：内部命名空间要求内核同时启用 IPv4 和 IPv6（不要求外网有 IPv6 连通性）。转发和 sysctl 设置见[内核参数（英文）](../en/user-guide/kernel-parameters.md)。

### 可选及配置相关能力

| 功能 | 要求与行为 |
| --- | --- |
| IPv6 捕获策略路由 | `CONFIG_IPV6_MULTIPLE_TABLES`；不可用时告警，跳过安装对应 IPv6 捕获路由/规则。 |
| 长进程名 | cgroup socket-address 程序支持 `bpf_get_current_task`；否则进程名路由使用截断的 task 名称。 |
| TCP splice 加速 | 原生 TCP 直连转发使用 Go `TCPConn.ReadFrom` 和 Linux `splice(2)`。socket 或内核计数不满足条件时退回缓冲复制，无需额外 BPF 程序或构建标签。 |
| `dae trace` | Linux 6.13+、kprobe 及可访问的内核符号/BTF。`make` 在 `amd64`、`arm64`、`riscv64`、`loong64`、`ppc64le` 上包含该命令，其他架构省略。由 `dae trace` 自行检查，不由 `check-kernel` 检查。 |
| 网桥成员匹配 | 所需的 `CONFIG_BRIDGE_NETFILTER` 与 bridge netfilter 设置见[路由配置](configuration/routing.md)。 |
| 设备集合导出 | 配置 [ipset/nftset 导出](configuration/api.md) 时，需具备对应内核能力与网络管理权限。 |

### Geo 数据文件

`geoip.dat` 和 `geosite.dat` 各自按需加载——只有在规则、具名规则集、策略或插件规则中实际引用时才需要安装，没有引用就不会读取。`geoip:`、`geosite:`、`ext:` 和 `mmdb:` 的写法见[路由例子](configuration/routing.md#例子)。

CI 产物、Release 二进制和 Docker 镜像都不附带 Geo 数据文件，需要时自行下载或挂载。

## 安装

### 预编译二进制

从 [Releases](https://github.com/LostAttractor/dae/releases) 下载对应平台的 `dae-<target>`（例如 `dae-linux-x86_64`）：

- systemd 服务安装与升级：[服务部署（英文）](../en/user-guide/run-as-daemon.md)
- 配置热重载、暂停与同 PID exec 热替换：[重载与暂停（英文）](../en/user-guide/reload-and-suspend.md)及[进程热替换设计](design/process-replacement.md)
- 目标平台、校验文件与 `next` 分支构建：[分发流程（英文）](../en/user-guide/build-by-yourself.md#distribution-pipeline)

### Alpine

见 [在 Alpine Linux 上运行](tutorials/run-on-alpine.md)。

### Docker

本分叉镜像发布在 `ghcr.io/lostattractor/dae`：

- `:next` — 主分支 `next` 的最新构建
- `:latest` — 最新正式版（预发布不会更新 `latest`）
- `:<version>` — 指定版本号，不含开头的 `v`（例如 `:1.2.3`）

```shell
docker pull ghcr.io/lostattractor/dae:next
```

镜像包含 dae，不含配置文件和 Geo 数据。请从宿主机挂载 `/etc/dae/config.dae`、持久化状态目录 `/var/lib/dae`（存放托管 CA、运行时设置与缓存）以及所需 Geo 数据。详情见[容器构建文档（英文）](../en/user-guide/build-by-yourself.md#docker)。

发布构建按摘要固定基础镜像和 BuildKit，并从 Debian 镜像对应的签名快照安装 Clang。Dependabot 配置合入默认分支后，在分叉仓库的设置中启用版本更新，即可按周检查镜像更新。更新 PR 会用 LLVM 15–23 编译 dae，并构建四个发布架构。每个 LLVM 版本生成的 eBPF 测试程序都在独立的 Ubuntu 26.04 x86_64 runner 上执行完整套件。CI 对 amd64 做两次冷构建，比较可运行镜像摘要。发布索引另含每次构建的来源证明。

也可以使用 Docker Compose 构建并启动：

```shell
git clone --depth=1 --recurse-submodules https://github.com/LostAttractor/dae
cd dae
docker compose up -d --build
```

### NixOS

仓库的 flake 使用默认插件组合打包当前源码，并提供 `services.dae` 模块（取代 Nixpkgs 中的同名模块）。请使用 `git+https` URL，确保 Nix 拉取固定的子模块：

```nix
{
  inputs.dae.url = "git+https://github.com/LostAttractor/dae";

  outputs = { nixpkgs, dae, ... }: {
    nixosConfigurations.HOSTNAME = nixpkgs.lib.nixosSystem {
      modules = [
        dae.nixosModules.default
        {
          services.dae = {
            enable = true;
            configFile = "/etc/dae/config.dae";
          };
        }
      ];
    };
  };
}
```

常用模块选项（完整清单见 [`nix/module.nix`](../../nix/module.nix)）：

- **`configFile` / `config`**：二者必选其一。`configFile` 须位于 Nix store 之外且限制其他用户访问；`config` 会写入 `/etc/dae/config.dae` 并在改动时自动重载服务，但内容在 Nix store 中对所有用户可读。
- **`assets` / `assetsPath`**：设置 `DAE_LOCATION_ASSET`（默认包含 `v2ray-geoip` 和 `v2ray-domain-list-community`）。
- **`cachePath`**：设置 `DAE_LOCATION_CACHE`。
- **`openFirewall`**：放行 TCP/UDP `12345` 端口。

仅构建软件包可运行 `nix build git+https://github.com/LostAttractor/dae`。

如需自定义编译选项，通过软件包 `override` 传参：

| 参数 | 作用 |
| --- | --- |
| `surgeRuntime` | 编译期指定 Surge 后端：`nodejs`（默认，使用 Node.js 进程）或 `quickjs`（内嵌 QuickJS-NG）。 |
| `plugins` | 替换 `plugins.cfg` 中的插件清单。 |
| `pluginModules` | 将外部插件源码加入 Go workspace。 |
| `vendorHash` | 与选定插件依赖一致的 Go 依赖哈希。 |
| `runtimeInputs` | 加入服务 `PATH` 的额外可执行程序（`nodejs` 后端会自动附带 Node.js）。 |

```nix
services.dae.package = dae.packages.${pkgs.stdenv.hostPlatform.system}.dae.override {
  plugins = ''
    surge:github.com/daeuniverse/dae/plugins/surge
    example:example.com/dae-plugin-example
  '';
  pluginModules = [ dae-plugin-example ]; # 设置了 `flake = false` 的 flake 输入。
  vendorHash = "sha256-..."; # 先设为 ""，再填入构建报错给出的哈希。
  runtimeInputs = [ pkgs.ffmpeg ];
};
```

### 手动构建

见[构建指南（英文）](../en/user-guide/build-by-yourself.md)。

## 最小 dae 配置

最小可启动配置（不绑定任何接口）：

```shell
global{}
routing { fallback: direct }
```

使用已有 SOCKS5 代理本机流量的最小可用配置（不依赖 Geo 数据和 DNS 插件；将节点地址替换为你的服务）：

```shell
global {
  # 按需绑定 LAN 和/或 WAN 接口，替换为实际接口名。
  #lan_interface: docker0
  wan_interface: auto # 自动跟随主路由表的默认路由接口。

  log_level: info
  allow_insecure: false
  auto_config_kernel_parameter: true
}

node {
  proxy: 'socks5://127.0.0.1:1080'
}

# 更多 Routing 样例见 https://github.com/LostAttractor/dae/blob/next/docs/zh/configuration/routing.md
routing {
  pname(NetworkManager) -> direct
  dip(224.0.0.0/3, 'ff00::/8') -> direct

  dip(127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, '::1/128', 'fc00::/7') -> direct

  fallback: proxy
}
```

配置要点：

- **`wan_interface: auto`**：仅跟随主路由表中的 IPv4/IPv6 默认路由接口；只存在于策略路由表中的默认路由不会自动捕获，需手动列出接口名。
- **DNS**：核心按普通路由透明转发捕获到的 TCP/UDP 53 端口流量；需要上游分流或缓存时，请启用可选 [DNS 插件](configuration/dns.md)。
- **模块化路由**：可用有序 `use` 组合 `rule_set` 片段，每个 `policy` 独立声明 fallback，`default: 策略名` 与接口绑定可共用同一策略。详见[路由配置](configuration/routing.md)、[拆分配置文件](configuration/separate-config.md)和[完整样例](../../example.dae)。
- **Proxmox VE（PVE）**：参考 [讨论 #37](https://github.com/daeuniverse/dae/discussions/37)。

## PPPoE

代理 PPPoE 接口时，请将 `wan_interface` 或 `lan_interface` 设为 `pppd` 生成的接口（如 `ppp0`、`pppoe-wan`），而不是底层物理网卡。如果 PPPoE 是 WAN 口，直接用 `wan_interface: auto` 即可。

## 热重载和暂停

修改配置后可以热重载而不中断已有连接，需要临时停用代理时也可以暂停拦截。详见[热重载与暂停（英文）](../en/user-guide/reload-and-suspend.md)。

## 错误排查

见[故障排查（英文）](../en/troubleshooting.md)。
