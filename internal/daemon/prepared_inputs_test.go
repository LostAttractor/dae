// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/common/resource"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
	"github.com/daeuniverse/dae/internal/handoff"
	log "github.com/sirupsen/logrus"
)

func TestReplacementPreparationRejectsInvalidKeylogFile(t *testing.T) {
	level := log.GetLevel()
	t.Cleanup(func() { log.SetLevel(level) })
	dir := t.TempDir()
	sink := filepath.Join(dir, "sslkeylog")
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), sink); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.dae")
	input := fmt.Sprintf("global { log_level: info }\n observability { keylog { enabled: true\n file: '%s' } }\n routing { fallback: direct }", sink)
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareReplacementInputs(t.Context(), path, preflightRequest{}, nil); !errors.Is(err, keylog.ErrSymlinkPath) {
		t.Fatalf("replacement preflight returned %v, want keylog symlink error", err)
	}
}

func TestReplacementPreparationAppliesLogLevel(t *testing.T) {
	standard := log.StandardLogger()
	level, output, formatter := standard.GetLevel(), standard.Out, standard.Formatter
	t.Cleanup(func() {
		standard.SetLevel(level)
		standard.SetOutput(output)
		standard.SetFormatter(formatter)
	})
	standard.SetLevel(log.InfoLevel)
	var logs bytes.Buffer
	standard.SetOutput(&logs)
	json := &log.JSONFormatter{}
	standard.SetFormatter(json)
	path := filepath.Join(t.TempDir(), "config.dae")
	if err := os.WriteFile(path, []byte("global { log_level: debug }\nplugins { fixture {} }\nrouting { fallback: direct }"), 0600); err != nil {
		t.Fatal(err)
	}
	stop := errors.New("stop before kernel checks")
	definitions := map[string]plugin.Definition{"fixture": {
		Configure: func(plugin.Spec) (plugin.Configured, error) {
			return plugin.Configured{
				Preflight: func(context.Context) error {
					log.Debug("fixture debug message")
					return stop
				},
				Build: func(context.Context, plugin.RuntimeServices) (plugin.Plugin, error) {
					return nil, errors.New("unexpected plugin construction")
				},
			}, nil
		},
	}}
	if _, err := prepareReplacementInputs(t.Context(), path, preflightRequest{}, definitions); !errors.Is(err, stop) {
		t.Fatalf("preflight returned %v, want fixture error", err)
	}
	if standard.Formatter != json || !strings.Contains(logs.String(), `"msg":"fixture debug message"`) {
		t.Fatalf("preflight did not send debug logs through the original formatter and writer: %s", &logs)
	}
}

func TestPreparedInputsRebuildWithoutLiveSources(t *testing.T) {
	// Linux paths are byte strings, including across the sealed input transport.
	dir := filepath.Join(t.TempDir(), "inputs-\xff")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DAE_LOCATION_CACHE", dir)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/nodes":
			_, _ = io.WriteString(w, "socks5://127.0.0.1:1080\n")
		case "/module":
			_, _ = io.WriteString(w, "static module")
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	local := filepath.Join(dir, "nodes.txt")
	if err := os.WriteFile(local, []byte("socks5://127.0.0.1:1081\n"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.dae")
	text := fmt.Sprintf(`global { resource_cache: false }
subscription { '%s/nodes' '%s/missing' 'file:nodes.txt' }
plugins { fixture {} }
routing { fallback: direct }`, server.URL, server.URL)
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	definitions := map[string]plugin.Definition{"fixture": {
		Configure: func(plugin.Spec) (plugin.Configured, error) {
			return plugin.Configured{
				Prepare: func(ctx context.Context, services plugin.ResourceServices) (plugin.Prepared, error) {
					source, err := resource.Parse(server.URL+"/module", "")
					if err != nil {
						return plugin.Prepared{}, err
					}
					value, _, err := (resource.Cache{Namespace: "fixture"}).Load(ctx, services.HTTPClient,
						resource.LoadOptions{Key: source.Location, MaxBytes: 1024}, func(read resource.ReadFunc) (string, error) {
							result, err := read(source, resource.ReadOptions{MaxBytes: 1024})
							return string(result.Data), err
						})
					if err == nil && value != "static module" {
						err = errors.New("unexpected module")
					}
					return plugin.Prepared{
						Build: func(context.Context, plugin.RuntimeServices) (plugin.Plugin, error) {
							t.Fatal("input preparation constructed a live plugin")
							return nil, nil
						},
					}, err
				},
			}, nil
		},
	}}
	prepare := func(ctx context.Context) *controlInputs {
		t.Helper()
		conf, _, err := config.LoadContext(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		conf.Global.SoMarkFromDae = 0 // Loopback-only, unprivileged fixture.
		inputs, err := loadControlInputs(ctx, conf, false, []string{dir}, path, nil)
		if err != nil {
			t.Fatal(err)
		}
		plugins, err := configurePlugins(conf, definitions)
		if err != nil {
			t.Fatal(err)
		}
		plane, err := control.NewUserspaceControlPlane(ctx, control.UserspaceResources{}, inputs.rules, inputs.nodes, conf, nil,
			func(client *http.Client) (control.PreparedMITM, error) {
				return loadMITM(ctx, conf, nil, client, nil, plugins, nil, []string{dir}, nil, nil, nil)
			})
		if err != nil {
			t.Fatal(err)
		}
		if err := plane.Close(); err != nil {
			t.Fatal(err)
		}
		return inputs
	}
	ctx, recorded := resource.WithInputRecording(t.Context())
	first := prepare(ctx)
	if requests.Load() != 3 || len(first.nodes) != 2 {
		t.Fatalf("requests=%d nodes=%d; wanted one module, two remote decisions and two accepted nodes", requests.Load(), len(first.nodes))
	}
	file, err := handoff.NewSealableFile("prepared-input-test")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := validateEmptyInputFile(file); err != nil {
		t.Fatal(err)
	}
	if err := recorded.Encode(file); err != nil {
		t.Fatal(err)
	}
	if _, err := readPreparedInputs(t.Context(), file); err == nil {
		t.Fatal("accepted unsealed prepared inputs")
	}
	if err := handoff.SealFile(file); err != nil {
		t.Fatal(err)
	}
	inputs, err := readPreparedInputs(t.Context(), file)
	if err != nil {
		t.Fatal(err)
	}
	server.Close()
	for _, name := range []string{path, local} {
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	startup := &Startup{ctx: t.Context(), inputs: inputs}
	second := prepare(startup.InitializationContext())
	if requests.Load() != 3 || !first.equal(second) {
		t.Fatal("replay retried a skipped source or changed accepted inputs")
	}
	if resource.HasInputs(startup.ctx) {
		t.Fatal("runtime lifetime context retained input replay")
	}
	startup.inputs = nil
	if resource.HasInputs(startup.InitializationContext()) {
		t.Fatal("startup retained completed input replay")
	}
}
