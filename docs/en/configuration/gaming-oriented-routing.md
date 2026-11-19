# Gaming-Oriented Routing

To minimize latency for gaming traffic, avoid sending it through a userspace proxy. Instead, match game packets by DSCP, tag them with `direct(mark: 0x800)` in dae, and steer marked packets straight into a kernel WireGuard tunnel with policy routing.

## dae configuration

In `/etc/dae/config.dae`, mark DSCP `8` packets instead of proxying them:

```shell
routing {
    # Avoid routing game traffic through a userspace proxy:
    # dscp(8) -> game

    # Use fwmark for kernel-level WireGuard routing:
    dscp(8) -> direct(mark: 0x800)
}
```

## OpenWrt network configuration

In `/etc/config/network`, configure the WireGuard tunnel, a dedicated routing table (`114`), and policy rules matching mark `0x800/0x800`.

> **MTU note**: Pick the tunnel MTU carefully. For example, CS2 requires an MTU larger than `1300` because of its 1300-byte UDP ping packets.

```text
config interface 'wg100'
        option proto 'wireguard'
        option private_key '[Client Private Key]'
        list addresses '10.7.0.2/24'
        list addresses 'fd42:42:42::2/64'
        option mtu '1420'

config wireguard_wg100
        option public_key '[Server Public Key]'
        option endpoint_host '[Your Server IP]'
        list allowed_ips '0.0.0.0/0'
        list allowed_ips '::/0'

config route
        option interface 'wg100'
        option target '0.0.0.0/0'
        option gateway '10.7.0.1'
        option table '114'

config route6
        option interface 'wg100'
        option target '::/0'
        option gateway 'fd42:42:42::1'
        option table '114'

config rule
        option lookup '114'
        option mark '0x800/0x800'

config rule6
        option lookup '114'
        option mark '0x800/0x800'
```

## OpenWrt firewall configuration

In `/etc/config/firewall`, add SNAT rules so packets from the gaming PC use the WireGuard tunnel addresses:

```text
config nat
        option src 'vpn'
        option src_ip '[Gaming PC IPv4 Address]'
        option target 'SNAT'
        option snat_ip '10.7.0.2'
        option family 'ipv4'
        list proto 'all'

config nat
        option src 'vpn'
        option src_ip '[Gaming PC IPv6 Address]'
        option target 'SNAT'
        option snat_ip 'fd42:42:42::2'
        option family 'ipv6'
        list proto 'all'
```
