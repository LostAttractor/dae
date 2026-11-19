# Use External DNS

> **Note**
> DNS queries must pass through dae so dae can record domain-to-IP mappings for domain-based routing.

This guide shows how to pair dae with an external DNS server such as AdGuardHome — forwarding client queries to it while proxying its encrypted upstream queries (such as `dns.google`) through dae without creating a routing loop.

## External DNS on localhost

Assume AdGuardHome runs on the same machine as dae with the following settings:

```text
Listen on: 127.0.0.1:53 (same host as dae)
China mainland: udp://223.5.5.5:53
Others: https://dns.google/dns-query
```

Configure dae as follows:

1. Set `wan_interface` in `global` so dae intercepts AdGuardHome's outbound traffic.

2. Prevent DNS loops by adding a `must` control in `routing.rules` and a matching `direct` rule near the top of `routing`, and make sure `dns.google` routes through your proxy:

   ```dae
   routing {
       rules {
           pname(AdGuardHome) && l4proto(udp) && dport(53) -> must
       }
       pname(AdGuardHome) && l4proto(udp) && dport(53) -> direct
       # Ensure dns.google routes to a proxy, followed by other routes and fallback ...
   }
   ```

3. Forward DNS requests to AdGuardHome with the optional `dns-router` plugin (see [DNS](dns.md#optional-plugins)):

   ```dae
   plugins {
       dns-router {
           upstream {
               adguardhome: 'udp://127.0.0.1:53'
           }
           routing {
               request {
                   fallback: adguardhome
               }
               response {
                   fallback: accept
               }
           }
       }
   }
   ```

4. **Point `/etc/resolv.conf` away from localhost (WAN-bound hosts)**: Do not set `/etc/resolv.conf` to your local AdGuardHome directly. Use an external IP such as `nameserver 119.29.29.29` so queries leave via the network interface and get captured by dae. If a local service such as `dnsmasq` overwrites `/etc/resolv.conf` on reboot, uninstall it or lock the file with `sudo chattr +i /etc/resolv.conf`.

5. **Configure DHCP (LAN-bound hosts)**: Distribute dae's LAN IP as the DNS server so client queries pass through dae.

## External DNS on another machine in LAN

Assume AdGuardHome runs on another LAN host:

```text
Listen on: 192.168.30.3:53 (MAC: 8c:16:45:36:1c:5a)
China mainland: udp://223.5.5.5:53
Others: https://dns.google/dns-query
```

Configure dae as follows:

1. Set `lan_interface` in `global` so dae intercepts traffic from AdGuardHome.

2. Add a `must` control in `routing.rules` and a matching `direct` rule near the top of `routing` to prevent loops, and ensure `dns.google` routes through your proxy:

   ```dae
   routing {
       rules {
           sip(192.168.30.3) && l4proto(udp) && dport(53) -> must
       }
       sip(192.168.30.3) && l4proto(udp) && dport(53) -> direct
       # Ensure dns.google routes to a proxy, followed by other routes and fallback ...
   }
   # On the same L2 link, you can replace sip(...) in both rules with mac(8c:16:45:36:1c:5a).
   ```

3. Forward DNS requests to AdGuardHome with `dns-router` (see [DNS](dns.md#optional-plugins)):

   ```dae
   plugins {
       dns-router {
           upstream {
               adguardhome: 'udp://192.168.30.3:53'
           }
           routing {
               request {
                   fallback: adguardhome
               }
               response {
                   fallback: accept
               }
           }
       }
   }
   ```

4. **Configure DHCP**: Distribute dae's LAN IP as the DNS server for LAN clients.

## Troubleshooting

- **Silent DNS failures**: If DNS does not work and dae logs no warnings or errors, move your external DNS server from port 53 to a non-53 port (and update `dns-router` accordingly). See [#31](https://github.com/daeuniverse/dae/issues/31#issuecomment-1467358364).
- **Proxmox VE (PVE)**: Refer to [#37](https://github.com/daeuniverse/dae/discussions/37).
