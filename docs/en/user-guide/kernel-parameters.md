# Configure Kernel Parameters

When acting as a router or gateway (`lan_interface` configured), Linux needs IP forwarding enabled and ICMP redirects disabled.

> **Note**
> Setting `global.auto_config_kernel_parameter: true` configures these host parameters automatically. dae does not restore previous host values when it exits or when automatic configuration is disabled on reload—store your desired defaults in `/etc/sysctl.d/` and run `sudo sysctl --system` if you need to restore them.

Parameters on dae's internal `dae0`/`dae0peer` interfaces are always managed by dae regardless of `auto_config_kernel_parameter` (including loose, mark-aware reverse-path filtering and local-source acceptance for raw UDP DNS replies).

## Manual Configuration

If you prefer managing sysctls manually (`auto_config_kernel_parameter: false`), apply the following settings.

### 1. Enable forwarding and disable redirects on each LAN interface

Replace `docker0` with each LAN interface you want to proxy:

```shell
export lan_ifname=docker0

sudo tee /etc/sysctl.d/60-dae-lan-$lan_ifname.conf << EOF
net.ipv4.conf.$lan_ifname.forwarding = 1
net.ipv6.conf.$lan_ifname.forwarding = 1
net.ipv4.conf.$lan_ifname.send_redirects = 0
EOF
sudo sysctl --system
```

### 2. Disable global `send_redirects`

The kernel sends ICMP redirects whenever either `conf/all` or the per-interface `send_redirects` is enabled, so disable `all` as well:

```shell
echo "net.ipv4.conf.all.send_redirects = 0" | sudo tee /etc/sysctl.d/60-dae-send-redirects.conf
sudo sysctl --system
```

### 3. Enable global IPv4 and IPv6 forwarding

```shell
sudo tee /etc/sysctl.d/60-ip-forward.conf << EOF
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
EOF
sudo sysctl --system
```

### 4. Keep IPv6 Router Advertisements working on WAN

Enabling `net.ipv6.conf.all.forwarding = 1` suppresses IPv6 Router Advertisements (RA) when `accept_ra` is `1`. On WAN interfaces that rely on RA, set `accept_ra = 2` (replace `eth0` with your WAN interface; see <https://sysctl-explorer.net/net/ipv6/accept_ra>):

```shell
export wan_ifname=eth0

if [ "$(cat /proc/sys/net/ipv6/conf/$wan_ifname/accept_ra)" = "1" ]; then
    sudo tee /etc/sysctl.d/60-dae-wan-$wan_ifname.conf << EOF
net.ipv6.conf.$wan_ifname.accept_ra = 2
EOF
    sudo sysctl --system
fi
```
