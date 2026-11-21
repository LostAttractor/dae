//go:build linux && (cgo || surge_nodejs)

// SPDX-License-Identifier: AGPL-3.0-only

package devicebench

import (
	"path/filepath"
	"sync"
	"testing"

	"github.com/daeuniverse/dae/plugins/surge"
)

func TestMITMRewrite(t *testing.T) {
	base := t.TempDir()
	t.Setenv("TMPDIR", base)
	work, err := NewMITM(t.Context(), surge.Plugin, t.Output())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := work.Close(); err != nil {
			t.Error(err)
		}
		dirs, err := filepath.Glob(filepath.Join(base, "dae-mitm-bench-*"))
		if err != nil || len(dirs) != 0 {
			t.Errorf("MITM benchmark directories left after cleanup: %v, %v", dirs, err)
		}
	})
	if work.Backend != "quickjs" && work.Backend != "nodejs" {
		t.Fatalf("unexpected Surge backend %q", work.Backend)
	}
	var requests sync.WaitGroup
	for range 4 {
		requests.Go(func() {
			n, err := work.Rewrite(t.Context())
			if err != nil || n != mitmBenchSize {
				t.Errorf("response = %d bytes, %v", n, err)
			}
		})
	}
	requests.Wait()
}
