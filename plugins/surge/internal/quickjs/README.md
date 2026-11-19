# QuickJS Adapter

The default Surge build uses a fork of [`buke/quickjs-go`](https://github.com/buke/quickjs-go) with bundled QuickJS-NG sources, pinned as the [`third_party/quickjs-go`](../../../../third_party/quickjs-go) Git submodule. Binding fixes belong in that repository; this package implements Surge's primitive host bridge and execution limits.

- **Build requirements**: Requires Linux and cgo. Run `git submodule update --init --recursive` before running Go commands directly. Building with `make SURGE_RUNTIME=nodejs` enables the `surge_nodejs` build tag, excluding this package and its C dependency.
- **Execution isolation**: Each invocation owns one runtime on a locked OS thread. Bare contexts disable libc handlers, `std`, `os`, module loading, and blocking `Atomics` operations.
- **Stack bounds**: A small Linux C helper caps the native stack to the current pthread's available stack, including musl worker threads.
