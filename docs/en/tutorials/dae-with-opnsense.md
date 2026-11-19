# dae with OPNsense: Best Practices

[**简体中文**](../../zh/tutorials/dae-with-opnsense.md) | [**English**](dae-with-opnsense.md)

This guide shows how to run dae as a bypass proxy alongside OPNsense, with dae installed on a separate Linux host connected to OPNsense via Ethernet (physical NIC, Linux bridge, or SR-IOV).

## Interfaces

Assign the link between OPNsense and dae to a **different subnet** from OPNsense's LAN. Assuming the interface on OPNsense is named `wan_proxy`:

```text
OPN LAN:       192.168.1.1/24
OPN wan_proxy: 192.168.2.2     Gateway: Auto Detect
dae enp1s0:    192.168.2.1     Gateway: 192.168.2.2
```

## Traffic Splitting in OPNsense

1. **Configure GeoIP**: Set up GeoIP databases under `Firewall: Aliases: GeoIP Settings` (see the [OPNsense GeoIP guide](https://docs.opnsense.org/manual/how-tos/maxmind_geo_ip.html)).
2. **Create a GeoIP alias**: Under `Firewall: Aliases: Aliases`, add `proxyip` (Type: `GeoIP`) and select your country (for example, `Asia` → `China`).
3. **Add an extra IP list (optional)**: Under `Firewall: Aliases: Aliases`, add `proxyip_ex` (Type: `URL Table`) pointing to a third-party CIDR list (one CIDR per line).
4. **Create a reserved-address alias**: Under `Firewall: Aliases: Aliases`, add `__private_network` (Type: `Network`) containing all reserved IP ranges (or those used in your network; see [Reserved IP Addresses](https://www.wikiwand.com/zh-hant/保留IP地址)).
5. **Aggregate aliases**: Under `Firewall: Aliases: Aliases`, add `proxyroute` (Type: `Network group`) combining `proxyip`, `proxyip_ex` (if created), `__private_network`, and the built-in `__lo0_network`.
6. **Add the dae gateway**: Under `System: Gateways: Single`, add gateway `proxy` on interface `wan_proxy` with IP `192.168.2.1`. Give it a lower priority than your default gateway (for example, default gateway `254`, `proxy` `255`).
7. **Create the floating split rule**: Under `Firewall: Rules: Floating`, add a rule with these settings:

   | Field | Value |
   | --- | --- |
   | Action | Pass |
   | Quick | Checked |
   | Interface | LAN |
   | Direction | in |
   | TCP/IP Version | IPv4 |
   | Protocol | TCP/UDP |
   | Destination / Invert | Checked |
   | Destination | `proxyroute` |
   | Gateway | `proxy` |

   You can also exclude specific LAN devices using **Source / Invert** so their traffic never goes to dae.
8. **Allow return traffic from dae**: Under `Firewall: Rules: wan_proxy`, create a rule with all defaults and save.
9. **Route OPNsense's own traffic (optional)**: To proxy OPNsense itself (for example, Google Drive backups), add static routes for those target subnets via gateway `proxy` under `System: Routes: Configuration`. Avoid handling WAN traffic in floating rules, as it can cause routing loops.

## Routing DNS and Direct Traffic Through dae

This section covers routing DNS through dae and fixing direct-connection issues—refer to the main dae docs for writing `routing` rules.

### Route DNS through dae (for domain rules)

dae learns domain-to-IP mappings from DNS replies it relays—it does not listen on port `53`, so DNS packets only need to traverse dae. Both domain rules and sniffed-domain verification depend on this evidence (see [DNS](../configuration/dns.md)). Skip these steps if you do not use domain rules:

1. **Unbound query forwarding**: Under `Services: Unbound DNS: Query Forwarding`, forward queries to a dedicated public DNS server (such as OpenDNS `208.67.222.222`). Do not pick your ISP's upstream DNS, so `dig`/`nslookup` against your ISP DNS still works when troubleshooting.
2. **Static route to that DNS server**: Under `System: Routes: Configuration`, add a static route for `208.67.222.222/32` with gateway `proxy`.

DNS queries now traverse dae and are relayed to their original server (or redirected to another upstream if you enable the optional `dns-router` plugin).

### Fix "proxy works, direct fails"

Because dae does not perform SNAT, traffic that OPNsense sends to dae and dae matches as `direct` (for example, Steam traffic routed to dae and matched by `domain(geosite:steam@cn) -> direct`) may fail to connect or download. Configure NAT (masquerade/SNAT) on the Linux host running dae to resolve this.

## Performance Optimization

Raising the MTU between OPNsense and dae from `1500` to `9000` (on both interfaces and any intermediate link/bridge) reduces CPU overhead.
