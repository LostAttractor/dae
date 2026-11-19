# Run on Alpine Linux

[**简体中文**](../../zh/tutorials/run-on-alpine.md) | [**English**](run-on-alpine.md)

This guide sets up dae on Alpine Linux with OpenRC.

> **Prerequisites**
>
> - Linux 6.13+ with dae's [required kernel features and mounts](../README.md#kernel-configurations) (including BTF, cgroup BPF, and Netkit or veth; missing Netkit falls back to veth + TCX).
> - Kernel package names (`linux-virt`, `linux-lts`, `linux-edge`) do not guarantee support. Run `dae check-kernel` after installation and switch or build a kernel if required features are missing.
> - Inside containers, the host provides the kernel and must allow the required privileges and mounts.

## 1. Enable the Community Repository

Run `setup-apkrepos` and enter `c` when prompted:

```text
 (f)    Find and use fastest mirror
 (s)    Show mirrorlist
 (r)    Use random mirror
 (e)    Edit /etc/apk/repositories with text editor
 (c)    Community repo enable
 (skip) Skip setting up apk repositories
```

## 2. Enable cgroup v2

Set unified cgroup mode in `/etc/rc.conf`:

```sh
rc_cgroup_mode="unified"
```

Enable and start the `cgroups` service (reboot if the system booted with a legacy cgroup layout):

```sh
rc-update add cgroups boot
rc-service cgroups start
```

## 3. Mount bpffs

If `/sys/fs/bpf` is not already mounted, add this line to `/etc/fstab`:

```text
bpffs /sys/fs/bpf bpf defaults 0 0
```

Mount it as root (it must be writable by dae; `check-kernel` also checks BTF and tracepoint metadata):

```sh
mkdir -p /sys/fs/bpf
mount /sys/fs/bpf
```

## 4. Install dae and Create the OpenRC Service

Download `dae-<target>` for your architecture from [Releases](https://github.com/LostAttractor/dae/releases) and install it as root:

```sh
install -m 755 dae-linux-x86_64 /usr/local/bin/dae
```

Create `/etc/init.d/dae`:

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

Place your configuration at `/etc/dae/config.dae` and set permissions (`600` or `640` for the config):

```sh
chmod 755 /etc/init.d/dae
chmod 640 /etc/dae/config.dae
```

Verify kernel support and config, then start the service as root:

```sh
dae check-kernel
dae validate -c /etc/dae/config.dae
rc-service dae start
```

## 5. Start dae at Boot

```sh
rc-update add dae
```
