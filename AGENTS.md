# AGENTS.md

## Setup

- Run `git submodule update --init --recursive` in every clone/worktree.
- Use `direnv allow` or `nix-shell` (without Nix: Go 1.27.2+, Clang/LLVM with BPF backend, Node.js 26.13+, Corepack + `corepack enable pnpm`).
- Run `pnpm install` (or `make`) to install JS dependencies and husky hooks.

## Workflow

- Change unreleased features directly; skip compatibility shims and migration code/docs.
- Reuse existing Prometheus metrics and stats across views (`status`, `--recent`, etc.); avoid duplicate counters.
- Keep first-party Go code in root `go.mod` and update all `plugins/` on plugin API changes (external plugins use `plugins.cfg` / `go.work`).
- Use minimal self-written test fixtures; do not add third-party scripts, modules, or blobs without permission.
- After editing `go.mod`, `go.sum`, or `pnpm-lock.yaml`, run `nix/update-hashes.sh` and commit `nix/package.nix` (handled by `.husky/pre-commit`).

## Design Goal

Keep work in eBPF; send only explicitly matched proxy, DNS, or MITM traffic to userspace.
