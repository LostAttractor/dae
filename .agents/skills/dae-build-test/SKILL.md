---
name: dae-build-test
description: Build and test dae (Go, eBPF, plugins, Surge runtimes, Web, Nix, config parser).
---

# dae Build and Test

## Build & eBPF

- `make` builds `./dae` (Go, eBPF, Web); see `Makefile` for targets/vars. `make ebpf` initializes missing submodules.
- After eBPF C changes: `make ebpf-lint`; `make ebpf-test-build` compiles kernel tests, `make ebpf-test` runs them (requires root).

## Go, Plugins & Runtimes

- Test affected Go packages first; add `-race` (keeping required build tags/CGO) for concurrency, connection, or lifecycle changes.
- Temporary plugin coverage: copy `plugins.cfg.example` (enable optional first-party plugins) and run `make test PLUGINS_CONFIG=/path/to/plugins.cfg`.
- Node backend without CGO: `make test SURGE_RUNTIME=nodejs` (combine with `PLUGINS_CONFIG` if needed).
- Run `make check-boundaries` on dependency/plugin boundary changes (included in `make test`) and `make client-test` on API/client changes.

## Web

- During iteration, filter affected [Browser checks](../../../web/README.md#browser-checks) (e.g. `TEST_FILTER='traffic chart' pnpm --dir web test`); skip for unrelated changes.
- Run full `make -C web test` (unset `TEST_FILTER`) once when finishing cross-cutting or uncertain changes.

## Nix & Config Parser

- After changing `nix/`, `flake.*`, `Makefile`, or build toolchains: `nix flake check` (requires KVM; track new files first with `git add -N`).
- After changing `pkg/config_parser/grammar/dae_config.g4`: run `make config-parser` and commit generated files (`make config-parser-check` verifies consistency).
