//go:build surge_nodejs

// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"

	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
	"github.com/daeuniverse/dae/plugins/surge/internal/nodejs"
)

const compiledJSRuntime = "nodejs"

type runtimeBackend struct{ pool *nodejs.Pool }

func newRuntimeBackend(ctx context.Context, opts RuntimeOptions) (*runtimeBackend, error) {
	pool, err := nodejs.NewPool(ctx, opts.NodePath, opts.MemoryLimit, opts.NodeWorkers, runtimeBootstrapSource)
	if err != nil {
		return nil, err
	}
	return &runtimeBackend{pool: pool}, nil
}

func (b *runtimeBackend) newVM(ctx context.Context) (scriptVM, error) { return b.pool.Acquire(ctx) }
func (b *runtimeBackend) Warm(ctx context.Context) error              { return b.pool.Warm(ctx) }
func (b *runtimeBackend) Close() error                                { return b.pool.Close() }

func (b *runtimeBackend) status() surgeapi.SurgeRuntimeStatus {
	return surgeapi.SurgeRuntimeStatus{Backend: compiledJSRuntime, NodeJS: new(b.pool.Stats())}
}
