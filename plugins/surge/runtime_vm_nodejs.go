//go:build surge_nodejs

// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"fmt"

	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
	"github.com/daeuniverse/dae/plugins/surge/internal/nodejs"
)

const compiledJSRuntime = "nodejs"

type runtimeBackend struct{ pool *nodejs.Pool }

func newRuntimeBackend(ctx context.Context, opts RuntimeOptions) (*runtimeBackend, error) {
	features := map[string]string{
		"web":    runtimeWebBootstrap,
		"fetch":  runtimeFetchBootstrap,
		"crypto": runtimeCryptoBootstrap,
	}
	pool, err := nodejs.NewPoolWithFeatures(ctx, opts.NodePath, opts.MemoryLimit, opts.NodeWorkers, runtimeBootstrap, features)
	if err != nil {
		return nil, err
	}
	return &runtimeBackend{pool: pool}, nil
}

func (b *runtimeBackend) newVM(ctx context.Context) (scriptVM, error) {
	vm, err := b.pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	return &nodeJSVM{VM: vm}, nil
}
func (b *runtimeBackend) Warm(ctx context.Context) error { return b.pool.Warm(ctx) }
func (b *runtimeBackend) Close() error                   { return b.pool.Close() }

func (b *runtimeBackend) status() surgeapi.SurgeRuntimeStatus {
	return surgeapi.SurgeRuntimeStatus{Backend: compiledJSRuntime, NodeJS: new(b.pool.Stats())}
}

type nodeJSVM struct {
	*nodejs.VM
}

func (vm *nodeJSVM) RunScript(in vmRunInput) error {
	if err := vm.VM.Run(nodejs.RunOptions{
		InputJSON:    in.InputJSON,
		RequestBody:  in.RequestBody,
		ResponseBody: in.ResponseBody,
		Source:       in.Source,
	}); err != nil {
		return fmt.Errorf("execute Surge script %q: %w", in.ScriptName, err)
	}
	return nil
}
