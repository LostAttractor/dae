# dae

<img src="./logo.png" border="0" width="25%">

<p align="left">
    <img src="https://github.com/LostAttractor/dae/actions/workflows/build.yml/badge.svg" alt="Build"/>
    <img src="https://custom-icon-badges.herokuapp.com/github/license/LostAttractor/dae?logo=law&color=orange" alt="License"/>
    <img src="https://custom-icon-badges.herokuapp.com/github/v/release/LostAttractor/dae?logo=rocket" alt="version">
    <img src="https://custom-icon-badges.herokuapp.com/github/issues-pr-closed/LostAttractor/dae?color=purple&logo=git-pull-request&logoColor=white"/>
    <img src="https://custom-icon-badges.herokuapp.com/github/last-commit/LostAttractor/dae?logo=history&logoColor=white" alt="lastcommit"/>
</p>

**_dae_** (meaning "goose") is a high-performance Linux transparent proxy powered by eBPF.

By running traffic splitting directly inside the Linux kernel, dae lets direct traffic bypass the userspace proxy completely. The result is genuine direct forwarding with minimal overhead and near-zero extra resource usage.

As the successor to [v2rayA](https://github.com/v2rayA/v2rayA), dae drops `v2ray-core` in favor of a purpose-built engine.

## Features

- [x] **Real Direct** traffic splitting in eBPF (requires IP forwarding) for [high performance](https://docs.google.com/spreadsheets/d/1UaWU6nNho7edBNjNqC8dfGXLlW0-cm84MM7sH6Gp7UE/edit?usp=sharing).
- [x] Split local traffic by process name and LAN traffic by MAC address, with invert-match rules.
- [x] [Interface routing policies and reusable rule sets](./docs/en/configuration/routing.md), composable across [separate configuration files](./docs/en/configuration/separate-config.md).
- [x] Automatic node selection based on independent TCP, UDP, IPv4, and IPv6 latency checks.
- [x] Transparent DNS relay in core, with optional [DNS plugins](./docs/en/configuration/dns.md) for advanced routing and caching.
- [x] Full-cone NAT support for Shadowsocks, Trojan(-Go), and SOCKS5 (untested).
- [x] Broad outbound protocol support — see [Proxy Protocols](./docs/en/proxy-protocols.md).
- [x] Filter-based [destination IP overrides (Chinese)](./docs/zh/configuration/destination-rules.md) without altering DNS responses.
- [x] Opt-in [Surge Module HTTP/HTTPS scripts](./docs/en/configuration/surge-module.md) (compile-time QuickJS-NG or Node.js runtime), [CA management](./docs/en/configuration/certificate.md), and a documented [compatibility subset (Chinese)](./docs/zh/configuration/surge-module-support.md).

## Getting Started

Follow the [Quick Start Guide](./docs/en/README.md) to install and configure `dae`.

- **Kernel requirement**: Linux 6.13+ with dae's required [kernel features and runtime environment](./docs/en/README.md#kernel-configurations). Run `sudo dae check-kernel` before starting the daemon. Geo data files are only required when referenced by rules.
- The daemon generates routing instructions itself. Clang and bpftool are not required to load or reload a configuration.
- **Building from source**: Requires Go 1.27.2+, cgo, a target C compiler, and Clang/LLVM for eBPF. See the [Build Guide](./docs/en/user-guide/build-by-yourself.md) for static musl and cross-compilation instructions.
- **Configuration & plugins**: Start from [example.dae](./example.dae), which demonstrates ordered `plugins` instances and `rules` flow controls / DNAT. Core [DNS](./docs/en/configuration/dns.md) acts as a transparent relay with persistent domain evidence; advanced resolvers and caches are separate plugins. The default build includes Surge. To add external Go plugins, copy [plugins.cfg.example](./plugins.cfg.example) to `plugins.cfg` and [build them with dae](./docs/en/user-guide/build-by-yourself.md#external-plugins).
- **State directory**: `DAE_LOCATION_CACHE` sets the [writable state directory (Chinese)](./docs/zh/configuration/cache-directory.md) for certificates, subscription caches, and Surge resources (default `/var/lib/dae`).

## Notes

1. **Sharing a public host (e.g., VPS) with a UDP server (such as Shadowsocks)**: Add `l4proto(udp) && sport(your_server_ports) -> must` in `rules {}`, and place `l4proto(udp) && sport(your_server_ports) -> direct` near the top of `routing {}`. Otherwise, outbound UDP replies to clients may be proxied or mistaken for DNS queries. `must` skips automatic DNS interception and `direct` forces direct forwarding; avoid explicit bump, MITM, or DNAT rules on those replies so they stay in the kernel.
2. **Slow first load on domestic sites (mainland China)**: Check whether domestic domains are being resolved through foreign DNS. For example, `ocsp.digicert.cn` appears in `geosite:geolocation-!cn`, which can stall TLS handshakes. Audit broad domain sets carefully in DNS routing.

## How It Works

See [How it works](./docs/en/how-it-works.md).

## TODO

- [ ] Automatically detect DNS upstream/source loops (when an upstream is also a client) and remind the user to add a `sip` rule.
- [ ] MACv2 extension extraction.
- [ ] Log to userspace.
- [ ] Protocol-oriented node feature detection/filtering, such as full-cone NAT (especially VMess and VLESS).
- [ ] Add quick-start guide.
- [ ] ...

## Contributors

Thanks to all [contributors](https://github.com/daeuniverse/dae/graphs/contributors). To contribute, read the [contributing guide](./docs/en/development/contribute.md) and follow the [commit message conventions](./docs/en/development/commit-msg-guide.md).

## License

[AGPL-3.0 (C) daeuniverse](./LICENSE)
