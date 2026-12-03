# Build Guide

This guide covers building dae from source, choosing a Surge JavaScript runtime, creating static and cross-compiled binaries, tuning BPF map sizes, and compiling external plugins.

## Build dependencies

| Tool | Requirement | Notes |
| --- | --- | --- |
| Go, Make, Git | Go 1.27.2+ | Core, CLI, `pkg/outbound`, config parser, and first-party `plugins/` share the root `go.mod`/`go.sum` (no `go.work` needed normally). |
| Clang / LLVM | Clang 15+ with BPF backend (`CLANG`, `STRIP`, `LLVM_OBJDUMP`) | CI tests Clang 15–23; releases use Clang 23. Older versions emit a non-fatal warning under `-Werror`. |
| C compiler (`CC`) | Target C compiler + libc headers (and static archives for `STATIC=y`) | Required for QuickJS/cgo builds (`CGO_ENABLED=1`), even if Surge is disabled in config. Not needed for `SURGE_RUNTIME=nodejs`. |
| Node.js & pnpm | Node.js 26.13+ and pnpm | Bundles the embedded Web UI (Recharts) and doc tools via the root pnpm workspace. Run `corepack enable pnpm` if Corepack is installed; `make` runs `pnpm install --frozen-lockfile`. |

Keep the two C toolchains separate when cross-compiling:

- `CLANG` and Makefile `CFLAGS` build eBPF objects on the host.
- `CC` and `CGO_CFLAGS` compile QuickJS/cgo for the target (`netgo,osusergo` keep Go's DNS and user lookups).

### Quick build

```sh
git clone --recurse-submodules https://github.com/LostAttractor/dae.git
cd dae
make
```

Pinned third-party forks live as Git submodules: `third_party/go-yamux`, `third_party/quic-go`, `third_party/quickjs-go` (a fork of [buke/quickjs-go](https://github.com/buke/quickjs-go)), and `kern/headers`. After switching revisions, run `git submodule update --init --recursive`. `make` initializes missing submodules automatically, but you must initialize them manually before running `go` or `docker build` directly.

Make writes plugin registrations and generated eBPF objects into the checkout.
Use separate worktrees when building different plugin selections or eBPF configurations concurrently.

### NixOS and Flake builds

- **Dev shell**: Run `direnv allow && make` (or `nix-shell --run make`). Regular builds may link against host libc.
- **Flake package**: `nix build` builds `nix/package.nix` from tracked files and submodules using pinned Nixpkgs (`nixos-26.05`, `buildGo127Module`, `pnpm_12`). It ignores local `plugins.cfg`/`go.work` and defaults to `SURGE_RUNTIME=nodejs` (the NixOS module puts Node.js on the service `PATH`). Override plugins and runtime via [package parameters](../README.md#nixos). `nix flake check` also runs the NixOS KVM module test.
- **Worktrees**: Build with `nix build /path/to/worktree` or override a system flake input with `--override-input dae git+file:///path/to/worktree`. Untracked files are ignored (`git add -N` to include new files). Dirty worktrees use local submodules and evaluate unlocked; clean trees fetch submodule commits from `.gitmodules` URLs, so push submodule commits first.
- **Dependency hashes**: After changing `go.mod`, `go.sum`, or `pnpm-lock.yaml`, run `nix/update-hashes.sh` to update fixed-output hashes in `nix/package.nix`. (When bumping Go minimum version or NixOS release branch, update `Makefile` and `nix/package.nix` together.)

### Git hooks

`pnpm install` (and `make`) configures `.husky/` via `core.hooksPath` (set `HUSKY=0` to skip):

- `pre-commit`: Runs `nix/update-hashes.sh` when `go.mod`, `go.sum`, `pnpm-lock.yaml`, `flake.lock`, or `nix/package.nix` change, stopping the commit if a hash updates (without Nix, prints a reminder and continues).
- `post-checkout`: Copies hook wiring to newly created worktrees before their first `pnpm install`.

Both hooks still invoke `.git/hooks/pre-commit` and `.git/hooks/post-checkout`; other hooks under `.git/hooks` do not run while `core.hooksPath` is set.

## Compiler requirements and CI coverage

| Component | Compiler variable | Requirement |
| --- | --- | --- |
| eBPF programs and tracing | `CLANG`, `STRIP`, `LLVM_OBJDUMP` | Host Clang with BPF backend and matching LLVM tools (15+ recommended). |
| QuickJS/cgo | `CC` | Target C compiler, libc headers, and libraries (static archives for `STATIC=y`). |
| QuickJS/cgo on MIPS64 | `CC` | Clang 23+ when using Clang (enforced by the binding; older backends can miscompile BigInt atomics). |
| Node.js backend | `SURGE_RUNTIME=nodejs` | No target C compiler required; eBPF still needs host Clang. |

CI's `setup-llvm` installs Clang 23 by default and exports matching `CLANG`, `STRIP`, and `LLVM_OBJDUMP` (also used as `CC` for native Go and AddressSanitizer tests); `setup-musl` prepares target musl toolchains for static builds.

| Workflow | Scope |
| --- | --- |
| Go Test | Native Linux x86_64: `make test` (`go test ./...`) for QuickJS and Node (default and all plugins), package boundaries, standalone API clients, cgo-free API server, backend isolation, pinned QuickJS/QUIC contracts, parser consistency, and Web tests. |
| BPF Test | Each Clang version from 15 through 23 builds its test binary on Ubuntu 24.04. Each binary runs the full suite on its own Ubuntu 26.04 x86_64 runner, including BIG TCP and live bridge metadata tests. |
| eBPF Audit | The generic reference matcher is loaded in a Linux 6.18 VM; verifier logs and dumps describe the reference, not a generated policy. |
| Kernel Test | Privileged control and daemon tests, including verification of generated production policies, on Linux 6.18 LTS and the latest kernel in `flake.lock`. Also runs a NixOS LAN/WAN proxy network test against an official sing-box release. |
| Musl Static Test | Native x86_64: QuickJS AddressSanitizer tests; musl-linked daemon and full Surge/QuickJS tests run inside Alpine without host shared libraries. |
| PR / Next / daily / release builds | Every release target: static ELF check, `dae --version`, and 5 QuickJS smoke tests (native or QEMU user-mode). |
| Docker | Multi-arch build and static-link check for `arm/v7`, `arm64`, `amd64`, and `386` (no runtime network suite on those arches). |

Release targets cover `amd64` v1/v2/v3, `386`, `arm64`, ARM 5/6/7, `mipsle`, `mips64le`, `ppc64le`, `loong64`, and RISC-V RVA20/RVA22/RVA23. The 5 QuickJS smoke tests cover request rewrites, binary/text conversion, result presence and synthetic responses, Promises/timers, and 64-bit Atomics (including negative BigInt operands). QEMU user-mode passes do not verify target-device eBPF/network behavior, and the two Kernel Test kernels do not certify every kernel release back to 6.13.

Run Kernel Test locally on an x86_64 Linux host with KVM (isolated client/gateway/sing-box network; no Internet or host network changes needed):

```sh
nix build -L --no-link --keep-going .#checks.x86_64-linux.{kernel-control-lts,kernel-control-latest,kernel-proxy}
```

Build and run the local eBPF unit suite (requires a kernel SKB test-run interface supporting BIG TCP and configurable linear data length):

```sh
make ebpf-test-build  # Produces build/ebpf-test/kernel.test (no root needed)
sudo make ebpf-test   # Builds and runs against the local kernel
```

### Distribution pipeline

Preview, Next, daily, release, and prerelease builds all run through `seed-build.yml` using target definitions in `install/release-targets.json` (RISC-V artifacts are named `linux-riscv64` for `rva20u64`, `linux-riscv64_rva22u64`, and `linux-riscv64_rva23u64`):

- Each target builds `dae-<target>`, runs static ELF checks and QuickJS smoke tests, and uploads the raw executable without a ZIP wrapper.
- Releases and prereleases also upload `dae-<target>.dgst` (MD5, SHA1, SHA256, SHA512 checksums) and publish all assets once every target succeeds.
- Trigger a build manually from **Actions → Build binaries → Run workflow** or via GitHub CLI (requires the workflow to exist on the default branch; see [manual workflow runs](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)):

```shell
gh workflow run seed-build.yml --ref next
```

After downloading a binary, run `chmod +x dae-linux-x86_64`, supply your config, and install Geo data [when the configuration references it](#optional-geo-data-files). The daemon specializes routing policies without an external compiler.

## Surge JavaScript runtime

Select the Surge JavaScript backend at compile time with `SURGE_RUNTIME` (there is no runtime toggle):

```sh
make SURGE_RUNTIME=quickjs # Default; CGO_ENABLED=1, embeds QuickJS-NG
make SURGE_RUNTIME=nodejs  # CGO_ENABLED=0, adds surge_nodejs tag, skips QuickJS submodule
```

- **QuickJS (`quickjs`)**: Excludes the Node adapter and needs no Node.js on the deployment host.
- **Node.js (`nodejs`)**: Excludes QuickJS C sources and requires Node.js 22.13+ on the deployment host (configurable via `node_path`). Note that Node.js and pnpm are still used at *build* time to bundle the Web UI.
- Scripts can detect the active backend via `$environment['dae-runtime']`. See [Surge Node.js backend](../configuration/surge-module.md#nodejs-backend) for process lifetime, API scope, and memory limits.
- The daemon core does not import QuickJS or require cgo; external plugins may bring their own native dependencies.

## Static builds

With cgo enabled, `STATIC=y` requests external static linking and a 2 MiB thread stack using the libc supplied by `CC` (`STATIC=y` does not switch compilers). With `CGO_ENABLED=0` (such as `SURGE_RUNTIME=nodejs`), Go links without an external C linker.

### glibc

The default Nix dev shell includes `glibc.static`:

```sh
make STATIC=y
scripts/check-static.sh dae
# Without direnv:
nix-shell --run 'make STATIC=y && scripts/check-static.sh dae'
```

On other glibc distributions, install static libc development packages and run `make STATIC=y`.

> **Note**
> dae uses `netgo,osusergo` and disables QuickJS native module imports and `std`/`os` modules. QuickJS's bundled loader still emits a harmless `dlopen` linker warning, though that code path is disabled at runtime.

### musl

On Debian/Ubuntu (`sudo apt install musl-tools`):

```sh
make STATIC=y CC=musl-gcc
scripts/check-static.sh dae
```

On NixOS (`musl.nix` sets the host musl compiler and defaults `STATIC=y`):

```sh
nix-shell musl.nix --run 'make && scripts/check-static.sh dae'
```

`scripts/check-static.sh` rejects any ELF interpreter or startup shared-library dependency (it does not detect runtime `dlopen`). The resulting musl binary runs across Linux distributions without glibc or `/nix/store` dependencies.

## Cross-compilation

Setting only `GOARCH` is not enough for cgo builds—`CC` and its sysroot must match the target architecture and ABI. (eBPF generation runs as a host tool independently of `CC`.)

Use `scripts/setup-musl.sh` to install the pinned `20261001` `cross-tools/musl-cross` toolchain (GCC 16.2.0, musl 1.2.6; checksums in `scripts/musl-cross.sha256`):

```sh
export GOOS=linux GOARCH=arm GOARM=5 CGO_ENABLED=1
cc=$(scripts/setup-musl.sh /tmp/dae-musl)
make STATIC=y CC="$cc"
scripts/check-static.sh dae
```

- **Supported targets**: `amd64`, `386`, `arm64`, ARM 5/6/7, `mipsle`, `mips64le`, `riscv64`, `loong64`, `ppc64le`. Select float ABI via `GOARM`, `GOMIPS`, or `GOMIPS64`.
- **Host toolchain selection**: Uses the archive's GCC on compatible x86_64 hosts, or host Clang 23 + LLD with the archive's target headers/static libs on `aarch64` or incompatible glibc hosts.
- **Special targets**: ARMv5 uses the kit's atomic runtime (no distro cross-GCC needed). Optional `GOMIPS64=softfloat` builds musl and compiler-rt from source with LLVM 23, CMake, and Make (default N64 is hard float). Keep `-w` when linking MIPS test binaries with LLD to avoid incompatible Go/C DWARF sections.

### Docker

The Dockerfile builds a static musl daemon with Clang 23 and copies it into Alpine. The Go, Node.js, Debian and Alpine images are pinned by digest. The Debian builder installs LLVM from the signed package snapshot used for its own root filesystem. Dependabot checks the image pins and the BuildKit pin weekly. On a fork, enable Dependabot version updates in the repository settings after the configuration reaches the default branch. Update PRs compile the daemon with LLVM 15–23 and build the four release platforms. CI builds amd64 twice from a cold cache and compares the runnable manifest digests.

To reproduce a published platform manifest, check out the release commit with its submodules. Use the BuildKit image in `.github/buildkit/Dockerfile`, an amd64 Linux builder, and the same target platform, embedded `VERSION` and OCI source, revision and version labels as the release workflow. Pass the commit's Unix timestamp (`git show -s --format=%ct HEAD`) as `SOURCE_DATE_EPOCH` and enable `rewrite-timestamp=true` with OCI media types on export. The published index also carries per-build provenance.

`.dockerignore` lists the compiler inputs, including `plugins.cfg.example`, and excludes local deployment settings, dotenv files and previous Web output.

Default entrypoint command is `dae run -c /etc/dae/config.dae`. Mount your config, persistent state directory `/var/lib/dae` (for managed CA, runtime settings, and caches), and optional Geo data from the host:

```yaml
volumes:
  - /etc/dae:/etc/dae
  - /var/lib/dae:/var/lib/dae
  - /usr/local/share/dae:/usr/local/share/dae:ro
```

Arguments after the image name go directly to `dae` (e.g., `docker run --rm ghcr.io/lostattractor/dae:next --version`).

CI publishes `linux/amd64`, `linux/arm64`, `linux/arm/v7`, and `linux/386` to `ghcr.io/lostattractor/dae` (each platform pushes by immutable digest first; multi-arch tags publish only after all four succeed):

| Build trigger | Published image tags |
| --- | --- |
| Push or manual build of `next` | `next`, `sha-<12-char commit>` |
| Stable release | `<version>` (without leading `v`), `latest`, `sha-<12-char commit>` |
| Prerelease | `<version>` (without leading `v`), `sha-<12-char commit>` |
| Manual build of a `v*` tag | `<version>` (without leading `v`), `sha-<12-char commit>` (does not move `latest`) |
| Manual build of another branch | `sha-<12-char commit>` |

Publishing notes:

- Release workflows invoke the Docker workflow explicitly after uploading assets (releases created with `GITHUB_TOKEN` do not trigger `release` event workflows; see [workflow trigger behavior](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow)).
- New GHCR packages default to **Private**; set package visibility to **Public** after the first push to allow anonymous pulls (see [GHCR permissions](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry)).

## Running Go commands directly

When bypassing `make`, pass the required environment and build tags explicitly:

```sh
export CGO_ENABLED=1
go test -count=1 -tags=netgo,osusergo,grpcnotrace ./plugins/surge

# Node backend (no QuickJS or cgo):
CGO_ENABLED=0 go test -count=1 -tags=surge_nodejs,netgo,osusergo,grpcnotrace ./plugins/surge/...
```

Node backend and `jq` resource-limit tests require a writable delegated cgroup v2 memory controller to test real OOM/recovery/cleanup. On systemd 254+, run them inside a transient user unit (always pass `-count=1` so cached results do not mask delegation issues):

```sh
systemd-run --user --wait --pipe --collect \
  --property=Delegate=memory --property=DelegateSubgroup=daemon \
  --working-directory="$PWD" \
  env "PATH=$PATH" GOWORK=off \
  go test -count=1 -tags=surge_nodejs,netgo,osusergo,grpcnotrace ./plugins/surge/...
```

Use the same `systemd-run` wrapper for `make test SURGE_RUNTIME=nodejs TEST_ARGS=-count=1` or `make test TEST_ARGS=-count=1` (preserving your compiler environment variables).

## Debug builds

Set `DEBUG_FLAGS=y` (default `n`) for source-level debugging:

```sh
make STATIC=y DEBUG_FLAGS=y OUTPUT=dae-debug
```

- **Effect**: Omits `-s -w` and `-trimpath`, passes `-gcflags="all=-N -l"`, and disables eBPF stripping (even if `NOSTRIP=n`). Applies to `make`, `make test`, `make ebpf-test`, `make client`, and `make client-test`. (`NOSTRIP=y` disables eBPF stripping alone.)
- eBPF still compiles with `-O2`; QuickJS uses `CGO_CFLAGS` (Go default `-O2 -g`).
- Use `DEBUG_FLAGS=n` for release binaries—debug builds are larger and run unoptimized Go code.

## Binary size

- **Build optimizations**: Release builds use `-trimpath -s -w` and enable `grpcnotrace` by default to drop gRPC's trace web UI and template dependencies (`make GRPC_TRACE=y` re-enables it). VMess links use stdlib JSON locally without global decoder registration.
- **Compressed eBPF objects**: `make ebpf` (and full `go generate`) runs `cmd/dae-bpf-pack` to deterministically compress each `.o` into `.o.gz` for embedding while keeping raw `.o` files for ELF/BTF audits. Objects are decompressed and checksum-verified byte-for-byte on load (no package-global cache). Do not invoke bare `bpf2go` alone; run `make clean-ebpf` to remove both raw and compressed objects.
- **Inspecting size**: Use `go version -m dae`, `readelf -SW dae`, and `size -A dae` (`NOBITS` sections such as `.bss` and `.noptrbss` take no space on disk; Go runtime function/type metadata stays required even when stripped). Always compare builds with matching toolchains, plugins, tags, and static settings.

## BPF map capacities

Override rule-scale and traffic-state capacities in `control/kern/tproxy.c` via `make` variables:

| Parameter | Default | Purpose |
| --- | ---: | --- |
| `MAX_MATCH_SET_LEN` | 1024 | Routing instruction capacity and domain bitmap width (multiple of 32, `32`–`65536`). A 65536-bit build supports 65535 physical routing instructions because rule ID 65535 is reserved. |
| `MAX_DOMAIN_ROUTING_NUM` | 65536 | Complete IP states resident in the kernel domain projection |
| `MAX_DST_MAPPING_NUM` | 262144 | Native TCP routing properties in LRU `tcp_flow_map` |
| `MAX_DST_MAPPING_NUM_UDP` | 131072 | UDP connection state in `udp_conn_state_map` |
| `MAX_UDP_ROUTING_CACHE_NUM` | 65536 | Capacity of each UDP source-routing cache and userspace binding map |

```sh
make MAX_DOMAIN_ROUTING_NUM=131072 MAX_UDP_ROUTING_CACHE_NUM=131072
```

Capacity notes:

- All parameters must be positive integers. `MAX_MATCH_SET_LEN` scales both domain bitmap width (increasing memory per IP) and `MAX_LPM_NUM` (`MAX_MATCH_SET_LEN + 8`). The TCP setup handoff LRU is fixed at `16384`; interface, per-trie LPM, process, and API observation tables are internal constants.
- `make ebpf` writes the generated Go routing limit into `internal/routingabi/abi_generated.go` (run plain `make ebpf` to reset defaults). `make ebpf`, `make test`, `make ebpf-test`, and `make ebpf-audit` all propagate these overrides.
- Map sizes only take effect after rebuilding and **restarting** the daemon (configuration reload does not resize maps).
- These settings bound dae's BPF maps, not host conntrack; see [UDP conntrack requirements](../development/contribute.md#udp-conntrack-and-replacement-tests) and [DNS retention](../configuration/dns.md).

## External plugins

Copy [`plugins.cfg.example`](../../../plugins.cfg.example) to `plugins.cfg` to select which plugins are compiled into `./dae`:

- Surge is enabled by default; first-party DNS cache and router plugins are commented out. Uncomment them to build and test all first-party plugins (`make`, `make test`, `make test SURGE_RUNTIME=nodejs`).
- Without a local `plugins.cfg`, `make` uses `plugins.cfg.example`. Pass `PLUGINS_CONFIG=/path/to/file` to override (a missing non-default file fails the build). Releases and Docker always build with `plugins.cfg.example` and `GOWORK=off`.

Add one `type:Go/import/path` entry per line (`#` comments and blank lines allowed; an empty file compiles no plugins):

```text
surge:github.com/daeuniverse/dae/plugins/surge
bilijump:example.com/dae-mitm-bilijump
demo:example.com/dae-mitm-demo
```

- Type names must be unique CLI names matching `[a-z][a-z0-9_-]*` (`status` and `help` are reserved). Runtime instance order belongs in `plugins {}`.
- Each plugin package exports `Plugin` (`plugin.Definition` with `Configure` and optional `Commands`).
- For published modules, run `go get <module>@<version>`. For local development beside `dae`, create a local `go.work` (use `go work use` if one already exists; do not commit `go.work`):

```sh
go work init . ../dae-mitm-bilijump ../dae-mitm-demo
go work edit "-replace=github.com/daeuniverse/dae@v0.0.0=$PWD"
make

# Test local example plugins:
GOWORK="$PWD/go.work" make -C ../dae-mitm-demo test
GOWORK="$PWD/go.work" make -C ../dae-mitm-bilijump test TEST_ARGS=-race
```

`make` and `make test` regenerate `internal/compiledplugins/plugins_generated.go` automatically. Run `make plugins` manually before direct `go build` or `go test` commands (including on a fresh checkout). Both `plugins.cfg` and `plugins_generated.go` are Git-ignored, and generation never overwrites your local `plugins.cfg`.

See [MITM plugin configuration](../configuration/mitm-plugins.md), [DNS configuration](../configuration/dns.md), and the [plugin API](../../../component/plugin/README.md).

## Config parser generation

The ANTLR grammar lives at `pkg/config_parser/grammar/dae_config.g4` and generates Go code into `pkg/config_parser/internal/dae_config`:

```sh
make config-parser
make config-parser-check
```

Regeneration requires Python 3, Java, and Go (all included in `nix-shell`) and downloads SHA-256-verified ANTLR 4.13.1 into `build/tools`. Ordinary builds use the committed parser and need neither Java nor ANTLR. Commit grammar and generated files together.

## Run

### Runtime requirements

Verify that the host kernel and mounts satisfy [Kernel Configurations](../README.md#kernel-configurations):

```sh
sudo ./dae check-kernel
```

### Optional Geo data files

`geoip.dat` ([v2fly/geoip](https://github.com/v2fly/geoip/releases/latest)) and `geosite.dat` ([v2fly/domain-list-community](https://github.com/v2fly/domain-list-community/releases/latest)) are loaded independently only when referenced by `geoip:` or `geosite:` rules (including rule sets, policies, and plugin rules). Plain IP/CIDR and domain rules need neither file; `ext:` and `mmdb:` load their own referenced files.

To install both standard datasets:

```shell
mkdir -p /usr/local/share/dae/
pushd /usr/local/share/dae/
curl -L -o geoip.dat https://github.com/v2fly/geoip/releases/latest/download/geoip.dat
curl -L -o geosite.dat https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat
popd
```

### Run

Download [example.dae](../../../example.dae), customize it, validate, and start dae:

```shell
curl -L -o example.dae https://github.com/LostAttractor/dae/raw/next/example.dae
./dae validate -c example.dae
./dae run -c example.dae
```

> **Note**
> To manage dae as a background service, see [Run as a Daemon](run-as-daemon.md).
