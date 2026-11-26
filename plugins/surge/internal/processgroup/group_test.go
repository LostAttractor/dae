//go:build linux

// SPDX-License-Identifier: AGPL-3.0-only

package processgroup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/containerd/cgroups/v3/cgroup2"
)

func TestConfigureMemoryWithoutSwap(t *testing.T) {
	path := t.TempDir()
	for _, name := range []string{"memory.max", "memory.oom.group"} {
		if err := os.WriteFile(filepath.Join(path, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	manager, err := cgroup2.Load("/", cgroup2.WithMountpoint(path))
	if err != nil {
		t.Fatal(err)
	}
	g := &Group{Manager: manager, Path: path, owner: &Group{}}
	if err := g.configureMemory(64 << 20); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"memory.max": "67108864", "memory.oom.group": "1"} {
		data, err := os.ReadFile(filepath.Join(path, name))
		if err != nil || strings.TrimSpace(string(data)) != want {
			t.Errorf("%s=%q, %v; want %s", name, data, err, want)
		}
	}
	swap := filepath.Join(path, "memory.swap.max")
	if _, err := os.Stat(swap); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected swap file: %v", err)
	}
	if err := os.Mkdir(swap, 0700); err != nil {
		t.Fatal(err)
	}
	if err := g.configureMemory(64 << 20); !errors.Is(err, syscall.EISDIR) {
		t.Fatalf("swap write error ignored: %v", err)
	}
}

func TestUnavailableOnAccess(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{syscall.EACCES, true},
		{syscall.EPERM, true},
		{syscall.EROFS, true},
		{syscall.EOPNOTSUPP, true},
		{syscall.ENOSPC, false},
		{syscall.EINVAL, false},
	} {
		err := unavailableOnAccess(&os.PathError{Op: "mkdir", Path: "/worker", Err: tc.err})
		if !errors.Is(err, tc.err) || errors.Is(err, ErrUnavailable) != tc.want {
			t.Errorf("classify %v: %v", tc.err, err)
		}
	}
}

func TestPoolParentMountRoot(t *testing.T) {
	for _, tc := range []struct {
		name, root, current, controllers string
		memoryMax, want                  bool
	}{
		{"hierarchy-root", "mount", "daemon", "memory", false, false},
		{"hierarchy-root-service-name", "dae.service", "daemon", "memory", false, false},
		{"delegated-root", "mount", "daemon", "memory pids", true, true},
		{"delegated-service-root", "dae.service", "daemon", "memory", true, true},
		{"delegated-scope-root", "test.scope", "daemon", "memory", true, true},
		{"disabled-memory", "mount", "daemon", "pids", true, false},
		{"disabled-service-root", "dae.service", "daemon", "pids", true, false},
		{"root-service-needs-subgroup", "dae.service", ".", "memory", true, false},
		{"root-scope-needs-subgroup", "test.scope", ".", "memory", true, false},
		{"slice-root", "app.slice", "daemon", "memory", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), tc.root)
			current := filepath.Join(root, tc.current)
			if err := os.MkdirAll(current, 0700); err != nil {
				t.Fatal(err)
			}
			if current != root {
				if err := os.WriteFile(filepath.Join(current, "cgroup.subtree_control"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.memoryMax {
				if err := os.WriteFile(filepath.Join(root, "memory.max"), []byte("max"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			control := filepath.Join(root, "cgroup.subtree_control")
			if err := os.WriteFile(control, []byte(tc.controllers), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := poolParent(root, current)
			if tc.want {
				if err != nil || got != root {
					t.Fatalf("parent=%q, err=%v, want %q", got, err, root)
				}
			} else if !errors.Is(err, ErrUnavailable) || got != "" {
				t.Fatalf("accepted undelegated root: %q, %v", got, err)
			}
			data, err := os.ReadFile(control)
			if err != nil || string(data) != tc.controllers {
				t.Fatalf("modified mount-root controllers: %q, %v", data, err)
			}
		})
	}
}

func TestPoolParentRejectsInvalidPaths(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		name, root, current, wantErr string
	}{
		{"relative-root", "mount", root, "absolute"},
		{"relative-current", root, "daemon", "absolute"},
		{"outside-root", root, filepath.Dir(root), "outside mount"},
		{"root-prefix-is-not-ancestor", root, root + "-other/daemon", "outside mount"},
		{"root-parent-traversal", root + "/child/..", root, "parent traversal"},
		{"current-parent-traversal", root, root + "/child/../daemon", "parent traversal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := poolParent(tc.root, tc.current)
			if err == nil || errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), tc.wantErr) || got != "" {
				t.Fatalf("invalid path = (%q, %v), want error containing %q", got, err, tc.wantErr)
			}
		})
	}
}

func TestPoolParentPreservesMemoryLimit(t *testing.T) {
	for _, tc := range []struct {
		name, current, limited string
		unavailable            bool
	}{
		{"limited-daemon-leaf", "daemon", "daemon", true},
		{"limited-intermediate", "router/daemon", "router", true},
		{"limited-parent", "router/daemon", ".", false},
		{"unlimited-nested", "router/daemon", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			parent := filepath.Join(root, "parent")
			current := filepath.Join(parent, tc.current)
			if err := os.MkdirAll(current, 0700); err != nil {
				t.Fatal(err)
			}
			for path := current; ; path = filepath.Dir(path) {
				var controllers []byte
				if path == parent {
					controllers = []byte("memory\n")
				}
				if err := os.WriteFile(filepath.Join(path, "cgroup.subtree_control"), controllers, 0600); err != nil {
					t.Fatal(err)
				}
				if path == parent {
					break
				}
			}
			child, _, _ := strings.Cut(tc.current, "/")
			if err := os.WriteFile(filepath.Join(parent, child, "memory.max"), []byte("max\n"), 0600); err != nil {
				t.Fatal(err)
			}
			limitPath := filepath.Join(parent, tc.limited)
			if tc.limited != "" {
				if err := os.WriteFile(filepath.Join(limitPath, "memory.max"), []byte("134217728\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := poolParent(root, current)
			if tc.unavailable {
				if got != "" || !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), limitPath) {
					t.Fatalf("crossed cgroup limit in %s: parent=%q err=%v", limitPath, got, err)
				}
			} else if err != nil || got != parent {
				t.Fatalf("parent=%q, err=%v, want %q", got, err, parent)
			}
		})
	}
}

func TestPoolParentDelegationBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, unit, current, controllers string
		writable, unavailable            bool
		want                             string
	}{
		{"service", "app.slice/dae.service", "app.slice/dae.service/daemon", "memory", true, false, "app.slice/dae.service"},
		{"scope", "app.slice/test.scope", "app.slice/test.scope/daemon", "memory cpu", true, false, "app.slice/test.scope"},
		{"enable-failure", "app.slice/dae.service", "app.slice/dae.service/daemon", "memory", false, false, ""},
		{"service-without-memory", "app.slice/dae.service", "app.slice/dae.service/daemon", "cpu", false, true, ""},
		{"scope-without-memory", "app.slice/test.scope", "app.slice/test.scope/daemon", "", false, true, ""},
		{"missing-subgroup", "app.slice/dae.service", "app.slice/dae.service", "memory", true, true, ""},
		{"nested-service", "app.slice/outer.service/inner.service", "app.slice/outer.service/inner.service/daemon", "memory", true, false, "app.slice/outer.service/inner.service"},
		{"slice", "app.slice", "app.slice/daemon", "memory", true, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			current, unit := filepath.Join(root, tc.current), filepath.Join(root, tc.unit)
			if err := os.MkdirAll(current, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(unit, "cgroup.controllers"), []byte(tc.controllers), 0600); err != nil {
				t.Fatal(err)
			}
			for path := current; ; path = filepath.Dir(path) {
				control := filepath.Join(path, "cgroup.subtree_control")
				if path == unit && !tc.writable {
					// A failed enable must not fall back to an ancestor.
					if err := os.Mkdir(control, 0700); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(control, nil, 0600); err != nil {
					t.Fatal(err)
				}
				if path == root {
					break
				}
			}
			// An otherwise usable ancestor must never let us escape the unit.
			if err := os.WriteFile(filepath.Join(root, "memory.max"), []byte("max"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "cgroup.subtree_control"), []byte("memory"), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := poolParent(root, current)
			if tc.want == "" {
				if err == nil || got != "" || errors.Is(err, ErrUnavailable) != tc.unavailable {
					t.Fatalf("escaped delegation boundary: %q, %v", got, err)
				}
			} else if err != nil || got != filepath.Join(root, tc.want) {
				t.Fatalf("parent=%q, err=%v", got, err)
			}
			data, err := os.ReadFile(filepath.Join(root, "cgroup.subtree_control"))
			if err != nil || string(data) != "memory" {
				t.Fatal("modified ancestor controller", string(data), err)
			}
		})
	}
}

func TestNewPoolRollsBackInvalidLimit(t *testing.T) {
	group, err := NewPool("invalid-pool-limit", -2)
	if group != nil || err == nil || errors.Is(err, ErrUnavailable) || errors.Is(err, ErrCleanup) {
		if group != nil {
			_ = group.Delete()
		}
		t.Fatalf("invalid limit did not return a clean setup error: group=%v err=%v", group, err)
	}
}
