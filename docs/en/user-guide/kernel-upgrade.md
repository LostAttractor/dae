# Kernel Upgrade Guide

dae requires **Linux 6.13 or newer** with BPF, BTF, Netkit (preferred) or veth with TCX, and the other capabilities listed in [Kernel Configurations](../README.md#kernel-configurations). Containers share the host kernel and cannot upgrade it from inside.

## 1. Inspect the Current Kernel

Check your version, runtime support, and kernel config before upgrading:

```shell
uname -r
sudo dae check-kernel
zcat /proc/config.gz 2>/dev/null || cat "/boot/config-$(uname -r)" /boot/config 2>/dev/null
```

- If `check-kernel` reports only missing permissions or mounts (such as `/sys/fs/bpf` or cgroup v2), fix the runtime environment instead of upgrading the kernel.
- TCP splice acceleration uses the Go standard library and needs no extra BPF tracing features.

## 2. Install a Supported Kernel

Follow your distribution's current documentation to install an explicitly supported **Linux 6.13+** kernel (package names and bootloader steps vary by distro; dae does not publish third-party kernel packages). Verify that the target kernel enables BTF and either `CONFIG_NETKIT` or `CONFIG_VETH`—a newer version number alone is not enough.

## 3. Reboot and Verify

Keep the previous kernel entry as a fallback in your bootloader, reboot into the new kernel, and re-run `uname -r` and `sudo dae check-kernel` to confirm everything passes.
