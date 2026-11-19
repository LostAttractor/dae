# Run dae as a Daemon Service

This guide shows how to run and upgrade dae as a [systemd](https://wiki.debian.org/systemd) service so it starts automatically at boot.

## Prerequisites

- **systemd**: Your Linux distribution uses systemd as its service manager.
- **Kernel and runtime environment**: Meet the [kernel requirements](../README.md#kernel-configurations) and verify with `sudo dae check-kernel` after installing (`dae run` also runs this check before waiting for the network or fetching resources).

### Optional Geo Data Files

`geoip.dat` and `geosite.dat` are loaded independently and only when referenced by `geoip:` or `geosite:` rules (including rule sets, policies, and plugin rules). Skip this step if your config does not reference them. (`ext:` and `mmdb:` load their own specified files.)

To download both standard datasets:

```shell
mkdir -p /usr/local/share/dae/
pushd /usr/local/share/dae/
curl -L -o geoip.dat https://github.com/v2fly/geoip/releases/latest/download/geoip.dat
curl -L -o geosite.dat https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat
popd
```

### Configuration File

Save your configuration at `/etc/dae/config.dae` with restricted permissions:

```bash
mkdir -p /etc/dae
curl -L -o /etc/dae/config.dae https://github.com/LostAttractor/dae/raw/next/example.dae
chmod 600 /etc/dae/config.dae
```

## Download Pre-compiled Binaries

Download `dae-<target>` (for example, `dae-linux-x86_64`) and its matching `.dgst` checksum file from [Releases](https://github.com/LostAttractor/dae/releases).

> **Note**
> Unreleased builds from the `next` branch are published as artifacts in the [Build (Next)](https://github.com/LostAttractor/dae/actions/workflows/build.yml) and [Daily Build (Next)](https://github.com/LostAttractor/dae/actions/workflows/daily-build.yml) workflows. See the [distribution pipeline](build-by-yourself.md#distribution-pipeline) for target names.

Install and verify the binary:

```bash
sudo install -Dm755 dae-linux-x86_64 /usr/bin/dae

dae --help
dae --version
sudo dae check-kernel
dae validate -c /etc/dae/config.dae
```

## Setup

Install the sample systemd unit and enable the service:

```bash
sudo curl -L -o /etc/systemd/system/dae.service https://github.com/LostAttractor/dae/raw/next/install/dae.service

sudo systemctl daemon-reload
sudo systemctl enable dae --now
sudo systemctl status dae
```

## Check System Logs

```bash
sudo journalctl -xefu dae
```

## Binary upgrades

If dae is already running, launching another `dae run` exits immediately and points you to `dae reload` without touching the running service (including during startup or replacement, enforced via file lock rather than a PID file).

To upgrade in place:

1. Install the new binary over the path invoked by `ExecReload`.
2. Run `systemctl reload dae`.

How systemd handles the reload:

- **Automatic mode detection**: If the executable is unchanged, `dae reload` reloads configuration. If it changed, dae runs target preflight and input preparation while the old dataplane and API stay online, then blocks captured traffic, closes the old runtime, and execs the new binary in the same PID (replaying sealed inputs strictly without live downloads). Sessions are not migrated and no fixed downtime ceiling is promised; see [Process replacement](reload-and-suspend.md#process-replacement) for full behavior and failure boundaries.
- **Service types**: Works with `Type=notify`, `Type=simple`, and foreground runs—no `MainPID` transfer or resident supervisor is needed. In the sample `Type=notify` unit (`NotifyAccess=main`), the process emits `RELOADING` and sends `READY` only after the new runtime is live (internal replacement does not send `STOPPING`). If an ELF loader or package initializer hangs before startup deadlines install, systemd must intervene.
- **Timeout**: Allow at least **4 minutes** for the service's reload timeout if subscriptions or external resources load slowly.

### NixOS systemd unit

For a NixOS unit running this fork directly:

```nix
{ config, ... }:
let
  dae = config.services.dae.package;
in {
  systemd.services.dae = {
    reloadIfChanged = true;
    serviceConfig = {
      Type = "notify";
      ExecReload = [ "" "${dae}/bin/dae reload" ];
    };
  };
}
```

- Keep `ExecStart` pointing directly at the package's `dae run`. [`reloadIfChanged`](https://github.com/NixOS/nixpkgs/blob/master/nixos/lib/systemd-unit-options.nix) triggers reload even when the Nix store path changes—no wrapper binary is needed.
- Point `run -c` at a mutable runtime configuration path.
- Preflight and exec inherit the running daemon's arguments, environment, and working directory (not the reload CLI's). Changes to those settings, systemd `LoadCredential` snapshots, or other startup conditions require an explicit restart.
