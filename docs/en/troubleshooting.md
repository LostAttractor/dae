# Troubleshooting

Common issues and how to diagnose them.

## No Network After `dae suspend`

Do not hand out the dae host's IP as the DNS server in DHCP (use a reachable DNS server such as `223.5.5.5` instead). When suspended, dae stops intercepting DNS requests, so queries addressed directly to it will fail.

## Proxmox VE (PVE)

- [PVE NIC hardware passthrough](https://github.com/daeuniverse/dae/issues/43)

## Binding to WAN, No Network Access

### Local DNS service conflict

If you forward DNS to a local `adguardhome` or `mosdns` instance, follow [External DNS](configuration/external-dns.md).

### Firewall blocking marked packets

When binding to WAN, either disable the host firewall or allow packets carrying mark `0x8000000` (dae's listener port is already protected by its own rule).

#### UFW

Add the following rules to allow marked packets (also required for LAN binding in some UFW setups):

```bash
# /etc/ufw/before.rules
-A ufw-before-input -m mark --mark 0x8000000 -j ACCEPT

# /etc/ufw/before6.rules
-A ufw6-before-input -m mark --mark 0x8000000 -j ACCEPT
```

#### firewalld

`firewalld` does not natively persist mark rules cleanly; insert the nftables rule after every boot and firewall reload:

```bash
sudo nft 'insert rule inet firewalld filter_INPUT mark 0x8000000 accept'
```

## Binding to LAN, DNS Fails on Client Devices

### Check interface bindings

Verify that `lan_interface` lists all LAN interfaces you want to serve. If the same NIC serves both WAN and LAN, set both `wan_interface: eth1` and `lan_interface: eth1`. For multiple LAN interfaces, separate them with commas: `lan_interface: eth1,docker0`.

### Check port 53 conflicts

From a LAN client, compare IP connectivity against DNS resolution:

```bash
curl -i 1.1.1.1
curl -i google.com
```

If `1.1.1.1` succeeds while `google.com` fails, check whether another service on the dae host is listening on port `53`:

```bash
netstat -ulpen | grep 53
# or:
lsof -i:53 -n
```

Stop that service or move it off port `53`, and make sure `/etc/resolv.conf` points to a reachable DNS server (for example, `nameserver 223.5.5.5`, not `127.0.0.1`).

## Failed to Load eBPF Objects

Run the kernel preflight with the **exact same privileges and container environment** as the daemon:

```sh
sudo dae check-kernel
```

Common causes:

- **Missing kernel features or mounts**: Check [Kernel Configurations](README.md#kernel-configurations). Even a 6.13+ kernel can lack BTF, cgroup BPF, tracing metadata, or both Netkit and veth. Container capabilities, mounts, and seccomp policies can also block BPF syscalls.
- **Verifier failures**: Set `global.log_level: trace` and run `dae run -c <config>` to capture the kernel verifier log. Rebuild with the [documented toolchain](user-guide/build-by-yourself.md#build-dependencies) (Clang 15+; CI tests Clang 15–23).
- **Map allocation errors**: Check available memory and [BPF map capacities](user-guide/build-by-yourself.md#bpf-map-capacities).

Note that unsupported TCP sockets or missing kernel counters simply fall back to buffered relay; failures in the core eBPF collection abort startup.

## QuickJS Build Fails or Binary Will Not Start

- **Missing cgo**: The default Surge QuickJS backend requires `CGO_ENABLED=1` (`make SURGE_RUNTIME=quickjs`). For a cgo-free build, use `make SURGE_RUNTIME=nodejs` (or `-tags=surge_nodejs` with direct `go` commands).
- **Cross-compile C errors**: Missing `stdlib.h`, unsupported instructions, or incompatible object files usually mean `CC` or its sysroot targets the build host rather than `GOARCH`. (`CLANG` is a separate host tool for eBPF.)
- **`No such file or directory` when running an existing binary**: Usually a missing dynamic linker (ELF interpreter)—for example, a Nix dynamic binary referencing `/nix/store`, or a glibc binary run on Alpine. Inspect with `readelf -lW ./dae` and `readelf -dW ./dae`.

For a self-contained portable binary (no separate QuickJS shared library needed), build a [static musl binary](user-guide/build-by-yourself.md#musl) and verify it with `scripts/check-static.sh dae`.
