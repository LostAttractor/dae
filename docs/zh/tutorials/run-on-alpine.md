# 在 Alpine Linux 上运行

[**简体中文**](run-on-alpine.md) | [**English**](../../en/tutorials/run-on-alpine.md)

本教程介绍如何在基于 OpenRC 的 Alpine Linux 上安装并运行 dae。

> **前提条件**
>
> - 需要 Linux 6.13+ 以及 dae 所需的[内核配置与挂载](../README.md#内核配置选项)（含 BTF、cgroup BPF 以及 Netkit 或 veth；缺少 Netkit 时自动回落到 veth + TCX）。
> - `linux-virt`、`linux-lts`、`linux-edge` 等内核包名不能证明能力完整。安装后请运行 `dae check-kernel` 实测，必要时更换或自行编译内核。
> - 容器场景下内核由宿主机提供，宿主机需放行所需权限与挂载。

## 1. 启用 Community 仓库

运行 `setup-apkrepos`，在菜单中输入 `c` 启用社区仓库：

```text
 (f)    Find and use fastest mirror
 (s)    Show mirrorlist
 (r)    Use random mirror
 (e)    Edit /etc/apk/repositories with text editor
 (c)    Community repo enable
 (skip) Skip setting up apk repositories
```

## 2. 启用 cgroup v2

在 `/etc/rc.conf` 中设置统一 cgroup 模式：

```sh
rc_cgroup_mode="unified"
```

启用并启动 `cgroups` 服务（如果系统当前以旧版 cgroup 布局启动，需重启生效）：

```sh
rc-update add cgroups boot
rc-service cgroups start
```

## 3. 挂载 bpffs

如果 `/sys/fs/bpf` 尚未挂载，在 `/etc/fstab` 中添加：

```text
bpffs /sys/fs/bpf bpf defaults 0 0
```

以 root 挂载（须允许 dae 写入；`check-kernel` 还会检查 BTF 与 tracepoint 元数据）：

```sh
mkdir -p /sys/fs/bpf
mount /sys/fs/bpf
```

## 4. 安装 dae 并创建 OpenRC 服务

从 [Releases](https://github.com/LostAttractor/dae/releases) 下载对应架构的 `dae-<target>` 并以 root 安装：

```sh
install -m 755 dae-linux-x86_64 /usr/local/bin/dae
```

创建 `/etc/init.d/dae`：

```sh
#!/sbin/openrc-run

description="dae Service"
command="/usr/local/bin/dae"
command_args="run --disable-timestamp -c /etc/dae/config.dae"
command_background=true
pidfile="/run/${RC_SVCNAME}.pid"
output_log="/var/log/dae.log"
error_log="/var/log/dae.log"
rc_ulimit="-n 1048576"

depend() {
    need net
}

start_pre() {
    "$command" validate -c /etc/dae/config.dae
}
```

将配置文件放到 `/etc/dae/config.dae`，并设置权限（配置文件权限须为 `600` 或 `640`）：

```sh
chmod 755 /etc/init.d/dae
chmod 640 /etc/dae/config.dae
```

以 root 检查内核支持与配置，然后启动服务：

```sh
dae check-kernel
dae validate -c /etc/dae/config.dae
rc-service dae start
```

## 5. 设置开机自启

```sh
rc-update add dae
```
