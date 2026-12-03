# Quick Start Guide

[**简体中文**](../zh/README.md) | [**English**](README.md)

This guide covers kernel prerequisites, installation, and a minimal working configuration. For the full set of features, start from [example.dae](../../example.dae) and explore:

- [Management API](configuration/api.md): device sets, manual node selection, and MITM controls.
- [Runtime observability, L7 inspection, and TLS key logging](configuration/observability.md): live flows, topology, GeoIP stats, selective `mitm.inspect`, and Wireshark keylog export ([architecture design](design/observability.md)).
- [MITM plugins](configuration/mitm-plugins.md) and [Surge Module](configuration/surge-module.md): named plugin instances and the [compatibility subset (Chinese)](../zh/configuration/surge-module-support.md).
- [DNS relay and plugins](configuration/dns.md), [destination overrides (Chinese)](../zh/configuration/destination-rules.md), and the [external plugin Go contract](../../component/plugin/README.md).

## Linux Kernel Requirement

### Kernel Version

Check your kernel version with `uname -r`.

> **Note**
> dae requires **Linux 6.13 or newer** on a supported little-endian architecture. If your kernel is older, see the [Kernel Upgrade Guide](user-guide/kernel-upgrade.md).

- Containers share the host kernel and must run on a compatible host.
- Released binaries load and reload routing policies without Clang, bpftool, or kernel headers on the daemon host.
- The standalone [API client](configuration/api-client.md) runs on other operating systems and does not need these kernel features.

Both interface binding modes require Linux 6.13+:

| Mode | Config key | Traffic covered | Traffic not covered |
| --- | --- | --- | --- |
| Bind to LAN | `lan_interface` | Traffic forwarded from LAN clients (router / gateway mode) | Local programs on the dae host |
| Bind to WAN | `wan_interface` | Traffic originated by local programs on the dae host | Traffic arriving from other interfaces |

Set both `lan_interface` and `wan_interface` if you want dae to handle both local and LAN traffic.

Route logs are visible at `global.log_level: info` (the default), `debug`, or `trace` for both userspace and kernel routing. Filter `msg=route` records by `datapath=kernel` to see kernel direct or block decisions, including connectivity fallback. Cache hits do not produce new decisions. Kernel events are rate-limited; loss summaries are also logged at `info`, and neither limit nor buffer overflow changes forwarding.

Route logs show `source` and `destination` with ports. When a name or rewritten target is shown, the corresponding `source_ip` or `destination_ip` follows with the packet's original IP and port. For example, with `global.log_trim_domain_suffixes: 'home.arpa,lan'`, a connection from `laptop.home.arpa` can appear as:

```text
source=laptop:53000 destination=www.example.org:443 source_ip=10.0.0.10:53000 destination_ip=192.0.2.5:443
```

LAN source names are enabled by default. The first log triggers a background reverse lookup through dae's resolver (system hosts and DNS by default, or the server in `global.dns_resolver`). Pending or unsuccessful lookups leave the numeric endpoint visible. Results are cached for one minute. Set `global.log_lan_hostnames: false` and reload to disable lookups. Suffix trimming is optional and applies only to names displayed in route logs. The longest configured suffix matches on whole labels, case-insensitively. A name equal to the suffix stays intact.

On kernel-direct TCP/443, `destination_name_source=sni` identifies the server name read from that connection's TLS handshake. Without a handshake name, kernel logs use `destination_name_source=dns` when the DNS registry has one retained name for the destination IP. Ambiguous or unavailable DNS hints leave the IP visible. Userspace logs mark a name taken from the packet with `destination_name_source=sniffed` when it labels the original endpoint. A rewritten dial target keeps its own host and port, with a differing observed host recorded in `sniffed`.

## Kernel Configurations

`dae run` automatically probes kernel support before waiting for the network, loading rule resources, or downloading subscriptions. You can run the same check standalone without a config file:

```shell
sudo dae check-kernel
```

What `check-kernel` verifies:

- **Probed capabilities**: Linux version, BTF, production eBPF programs/maps/helpers, writable bpffs, cgroup v2 hooks, Netkit/veth, TCX, `SK_LOOKUP`, process-exit tracepoint, IPv4/IPv6 policy routing, transparent sockets, and host UDP conntrack.
- **Safe execution**: Network attachment probes run in a temporary namespace, cgroup probes only pass traffic, and the conntrack probe exchanges loopback datagrams in the serving namespace without attaching programs or touching firewall rules. All probe resources are cleaned up on exit.
- **Pass/warn behavior**: Missing required capabilities or privileges fail startup. Missing long-process-name helper falls back to truncated task names; unavailable IPv6 policy routing logs a warning. Interface state, sysctls, and config-specific requirements are checked during normal startup.

### Core kernel configuration

If you build a custom kernel, ensure these options are enabled (some are auto-selected by Kconfig dependencies). A version number alone does not guarantee support; `check-kernel` probes the running kernel directly even if its config file is absent.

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

Key kernel notes:

- **Internal link (`Netkit` or `veth`)**: Enable `CONFIG_NETKIT=y` or `CONFIG_VETH=y`/`m` (loadable). dae prefers a Netkit L2 pair and falls back to veth with TCX ingress hooks only when the kernel reports Netkit unsupported. Permission, name-conflict, and resource errors are surfaced as real errors.
- **Host UDP conntrack**: Required for UDP direction tracking via `bpf_skb_ct_lookup` / `bpf_ct_release` kfuncs. `CONFIG_NF_CONNTRACK=m` works if the module is loaded and module BTF is available (`CONFIG_DEBUG_INFO_BTF_MODULES=y`). The serving namespace must actively track IPv4/IPv6 flows—loading the module alone is not enough, and dae never modifies the host firewall to enable tracking. Startup and replacement preparation fail if this check fails. (The probe tests loopback in the default zone, not interface-specific `NOTRACK` or custom zones.)
- **No legacy TC qdisc or stream parser needed**: Host interfaces use TCX links and internal links use Netkit or veth TCX. `CONFIG_NET_CLS_BPF`, `CONFIG_NET_SCH_INGRESS`, `CONFIG_NET_CLS_ACT`, and `CONFIG_BPF_STREAM_PARSER` are not required. (`CONFIG_BPF_SYSCALL` automatically selects `NET_XGRESS`, `NET_INGRESS`, and `NET_EGRESS`.)
- **BTF and tracing**: Enable the debug-info dependencies required by your kernel's `DEBUG_INFO_BTF`. `KPROBES`/`KPROBE_EVENTS` provide the usual path to `BPF_EVENTS` (the daemon uses BPF helpers and a process-exit tracepoint; `dae trace` also attaches kprobes).

Inspect your installed kernel config in a POSIX shell:

```sh
zcat /proc/config.gz 2>/dev/null || cat "/boot/config-$(uname -r)" /boot/config 2>/dev/null
```

### Runtime environment

- **bpffs**: Mount read-write at `/sys/fs/bpf` and make it writable by dae.
- **cgroup v2**: Mount cgroup v2 and permit BPF program attachment.
- **BTF and tracefs**: Expose kernel BTF (typically `/sys/kernel/btf/vmlinux`) and tracepoint metadata (typically `/sys/kernel/tracing` or `/sys/kernel/debug/tracing`).
- **Privileges**: Grant privileges for BPF, network namespace/device creation, network administration, sockets, and perf events (the provided service runs as root). Container capabilities, mounts, and seccomp/syscall policies must permit these operations.
- **IPv4 and IPv6 stack**: Keep both enabled in the kernel for the internal namespace (an IPv6 Internet connection is not required). For forwarding and sysctl tuning, see [Kernel Parameters](user-guide/kernel-parameters.md).

### Optional and configuration-specific features

| Feature | Requirement and behavior |
| --- | --- |
| IPv6 interception policy routing | `CONFIG_IPV6_MULTIPLE_TABLES`; missing support logs a warning and skips installing the IPv6 interception route/rule. |
| Long process names | `bpf_get_current_task` in cgroup socket-address programs; otherwise process-name routing uses truncated task names. |
| TCP splice acceleration | Native TCP direct relay uses Go `TCPConn.ReadFrom` and Linux `splice(2)`. Unsupported sockets or missing kernel counters fall back to buffered copying; no extra BPF program or build tag is needed. |
| `dae trace` | Linux 6.13+, kprobes, and accessible kernel symbols/BTF. Included by `make` on `amd64`, `arm64`, `riscv64`, `loong64`, and `ppc64le`; omitted on other daemon targets. Checked by `dae trace`, not `check-kernel`. |
| Bridge-member matching | See [Routing](configuration/routing.md) for `CONFIG_BRIDGE_NETFILTER` and bridge netfilter settings. |
| Client-set export | Configured [ipset/nftset exports](configuration/api.md) require their kernel facilities and network-administration privileges. |

### Geo data files

`geoip.dat` and `geosite.dat` are loaded independently and only when referenced by rules, rule sets, policies, or plugin rules. If no rule references them, you do not need to install them. See [routing examples](configuration/routing.md#examples) for `geoip:`, `geosite:`, `ext:`, and `mmdb:` syntax.

CI artifacts, Release binaries, and Docker images do not bundle Geo data files; install or mount them separately if needed.

## Installation

### Pre-compiled binaries

Download `dae-<target>` (for example, `dae-linux-x86_64`) from [Releases](https://github.com/LostAttractor/dae/releases).

- Systemd installation and binary upgrades: [Run as a Daemon](user-guide/run-as-daemon.md)
- Hot reload, suspend, and same-PID exec replacement: [Reload and Suspend](user-guide/reload-and-suspend.md) (and [process replacement design (Chinese)](../zh/design/process-replacement.md))
- Supported targets, checksums, and `next` branch builds: [Distribution pipeline](user-guide/build-by-yourself.md#distribution-pipeline)

### Alpine

See [Run on Alpine Linux](tutorials/run-on-alpine.md).

### Docker

Images are published to `ghcr.io/lostattractor/dae`:

- `:next` — latest build from the `next` branch
- `:latest` — latest stable release (prereleases do not update `latest`)
- `:<version>` — specific release without the leading `v` (for example, `:1.2.3`)

```shell
docker pull ghcr.io/lostattractor/dae:next
```

The image includes the daemon. Mount `/etc/dae/config.dae`, persistent state directory `/var/lib/dae` (for managed CA, runtime settings, and caches), and any Geo data files from the host. See the [Docker guide](user-guide/build-by-yourself.md#docker) for details.

Or build and run with Docker Compose:

```shell
git clone --depth=1 --recurse-submodules https://github.com/LostAttractor/dae
cd dae
docker compose up -d --build
```

### NixOS

The repository flake packages the current source with the default plugin selection and provides a `services.dae` module that replaces the Nixpkgs module of the same name. Use a `git+https` URL so Nix fetches pinned submodules:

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

Key module options (see [`nix/module.nix`](../../nix/module.nix) for the full list):

- **`configFile` / `config`**: Set exactly one. `configFile` must live outside the Nix store and not be readable by others. `config` writes `/etc/dae/config.dae` and reloads the service on change, but its text stays world-readable in the Nix store.
- **`assets` / `assetsPath`**: Exports `DAE_LOCATION_ASSET` (defaults to `v2ray-geoip` and `v2ray-domain-list-community`).
- **`cachePath`**: Sets `DAE_LOCATION_CACHE`.
- **`openFirewall`**: Opens TCP/UDP port `12345`.

To build only the package, run `nix build git+https://github.com/LostAttractor/dae`.

Customize build options via package overrides:

| Parameter | Purpose |
| --- | --- |
| `surgeRuntime` | Compile-time Surge backend: `nodejs` (default; runs in Node.js) or `quickjs` (embedded QuickJS-NG). |
| `plugins` | Replaces the `plugins.cfg` selection. |
| `pluginModules` | Adds external plugin source trees to a Go workspace. |
| `vendorHash` | Go dependency hash matching the selected plugins. |
| `runtimeInputs` | Extra executables added to the service `PATH` (along with Node.js for the `nodejs` backend). |

```nix
services.dae.package = dae.packages.${pkgs.stdenv.hostPlatform.system}.dae.override {
  plugins = ''
    surge:github.com/daeuniverse/dae/plugins/surge
    example:example.com/dae-plugin-example
  '';
  pluginModules = [ dae-plugin-example ]; # A flake input with `flake = false`.
  vendorHash = "sha256-..."; # Use the hash reported by a build with "".
  runtimeInputs = [ pkgs.ffmpeg ];
};
```

### Build from scratch

See the [Build Guide](user-guide/build-by-yourself.md).

## Minimal Configuration

Minimal bootable config (binds no interfaces):

```shell
global{}
routing { fallback: direct }
```

Working local-proxy example using an existing SOCKS5 server (no Geo data or DNS plugins required; replace the node URL with your own):

```shell
global {
  # Bind to LAN and/or WAN as needed. Replace interface names with your own.
  #lan_interface: docker0
  wan_interface: auto # Auto-detect WAN interfaces from main routing table.

  log_level: info
  allow_insecure: false
  auto_config_kernel_parameter: true
}

node {
  proxy: 'socks5://127.0.0.1:1080'
}

# See https://github.com/LostAttractor/dae/blob/next/docs/en/configuration/routing.md for full examples.
routing {
  pname(NetworkManager) -> direct
  dip(224.0.0.0/3, 'ff00::/8') -> direct

  dip(127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, '::1/128', 'fc00::/7') -> direct

  fallback: proxy
}
```

Configuration notes:

- **`wan_interface: auto`**: Follows IPv4 and IPv6 default-route interfaces in the main routing table. Default routes that exist only in policy-routing tables are not auto-detected—list those interfaces explicitly.
- **DNS**: Core transparently relays captured TCP/UDP port 53 traffic using normal routing. For upstream selection and caching, use optional [DNS plugins](configuration/dns.md).
- **Modular routing**: Compose `rule_set` fragments with ordered `use` statements; each `policy` defines one fallback, and both `default: policy_name` and interface bindings can share a policy. See [Routing](configuration/routing.md), [Separate Configuration Files](configuration/separate-config.md), and [example.dae](../../example.dae).
- **Proxmox VE (PVE)**: See [discussion #37](https://github.com/daeuniverse/dae/discussions/37).

## PPPoE Interface

To proxy a PPPoE interface, bind `wan_interface` or `lan_interface` to the interface created by `pppd` (for example, `ppp0` or `pppoe-wan`), not the underlying physical NIC. If PPPoE is your WAN, `wan_interface: auto` works automatically.

## Reload and Suspend

Hot-reload configuration changes without interrupting existing connections, or pause interception temporarily with `dae suspend`. See [Reload and Suspend](user-guide/reload-and-suspend.md).

## Troubleshooting

See [Troubleshooting](troubleshooting.md).
