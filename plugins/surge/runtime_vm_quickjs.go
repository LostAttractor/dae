//go:build !surge_nodejs

// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"time"

	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
	"github.com/daeuniverse/dae/plugins/surge/internal/quickjs"
)

const compiledJSRuntime = "quickjs"

type quickJSBootstrap struct {
	core, web, fetch, crypto []byte
}

var quickJSBootstrapChunks = sync.OnceValues(compileQuickJSBootstrapChunks)

func compileQuickJSBootstrapChunks() (quickJSBootstrap, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	vm, err := quickjs.NewVM(16<<20, 1<<20)
	if err != nil {
		return quickJSBootstrap{}, err
	}
	defer vm.Close()
	var chunks quickJSBootstrap
	if chunks.core, err = vm.Compile(runtimeBootstrap); err != nil {
		return quickJSBootstrap{}, fmt.Errorf("compile core bootstrap: %w", err)
	}
	if chunks.web, err = vm.Compile(runtimeWebBootstrap); err != nil {
		return quickJSBootstrap{}, fmt.Errorf("compile web bootstrap: %w", err)
	}
	if chunks.fetch, err = vm.Compile(runtimeFetchBootstrap); err != nil {
		return quickJSBootstrap{}, fmt.Errorf("compile fetch bootstrap: %w", err)
	}
	if chunks.crypto, err = vm.Compile(runtimeCryptoBootstrap); err != nil {
		return quickJSBootstrap{}, fmt.Errorf("compile crypto bootstrap: %w", err)
	}
	return chunks, nil
}

type runtimeBackend struct{ memoryLimit uint64 }

func newRuntimeBackend(_ context.Context, opts RuntimeOptions) (*runtimeBackend, error) {
	return &runtimeBackend{memoryLimit: uint64(opts.MemoryLimit)}, nil
}
func (*runtimeBackend) Close() error { return nil }
func (*runtimeBackend) Warm(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := quickJSBootstrapChunks()
	return err
}

func (*runtimeBackend) status() surgeapi.SurgeRuntimeStatus {
	return surgeapi.SurgeRuntimeStatus{Backend: compiledJSRuntime}
}

type quickJSVM struct {
	*quickjs.VM
	stop        func() bool
	memoryLimit uint64
}

func (b *runtimeBackend) newVM(ctx context.Context) (scriptVM, error) {
	// QuickJS tracks the native C stack, including during Go host callbacks.
	runtime.LockOSThread()
	vm, err := quickjs.NewVM(b.memoryLimit, 1<<20)
	if err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= 0 {
		vm.Close()
		runtime.UnlockOSThread()
		return nil, context.DeadlineExceeded
	}
	if err := ctx.Err(); err != nil {
		vm.Close()
		runtime.UnlockOSThread()
		return nil, err
	}
	return &quickJSVM{VM: vm, stop: context.AfterFunc(ctx, vm.Interrupt), memoryLimit: b.memoryLimit}, nil
}

func (vm *quickJSVM) RunScript(in vmRunInput) error {
	chunks, err := quickJSBootstrapChunks()
	if err != nil {
		return fmt.Errorf("initialize Surge script: %w", err)
	}
	if err := vm.SetFeatureLoader(func(name string) ([]byte, error) {
		switch name {
		case "web":
			return chunks.web, nil
		case "fetch":
			return chunks.fetch, nil
		case "crypto":
			return chunks.crypto, nil
		default:
			return nil, fmt.Errorf("unknown bootstrap feature %q", name)
		}
	}); err != nil {
		return fmt.Errorf("initialize Surge script: %w", err)
	}
	if err := vm.SetInputJSON(in.InputJSON); err != nil {
		return fmt.Errorf("initialize Surge script input: %w", err)
	}
	if len(in.RequestBody) > 0 || len(in.ResponseBody) > 0 {
		if err := vm.SetBinaryBodies(in.RequestBody, in.ResponseBody); err != nil {
			return fmt.Errorf("initialize Surge script input: %w", err)
		}
	}
	if err := vm.EvalBytecode(chunks.core); err != nil {
		return fmt.Errorf("initialize Surge script: %w", err)
	}
	if err := vm.Eval(in.Source); err != nil {
		return fmt.Errorf("execute Surge script %q: %w", in.ScriptName, err)
	}
	return nil
}

func (vm *quickJSVM) Eval(source string) error {
	// Check source size even on hits from a runtime with a larger memory limit.
	if uint64(len(source)) > vm.memoryLimit {
		return vm.VM.Eval(source)
	}
	bytecode := runtimeBytecode.get(source)
	if bytecode == nil {
		var err error
		bytecode, err = vm.Compile(source)
		if err != nil {
			return err
		}
		runtimeBytecode.put(source, bytecode)
	}
	return vm.EvalBytecode(bytecode)
}

func (*quickJSVM) MarkDone() {}

func (vm *quickJSVM) Close() {
	vm.stop()
	vm.VM.Close()
	runtime.UnlockOSThread()
}
