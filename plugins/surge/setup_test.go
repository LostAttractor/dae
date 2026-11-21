// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/daeuniverse/dae/component/mitm"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	localca "github.com/daeuniverse/dae/component/ca"
	"github.com/daeuniverse/dae/component/plugin"
	log "github.com/sirupsen/logrus"
)

func TestLoadSurgeProxyDownloadsAndOfflineCache(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DAE_LOCATION_CACHE", dir)
	if err := localca.Generate(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key"), "download test", time.Hour); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Connection", "close")
		switch r.URL.Path {
		case "/entry":
			http.Redirect(w, r, "/v2/module.sgmodule", http.StatusFound)
		case "/v2/module.sgmodule":
			fmt.Fprint(w, `[MITM]
hostname = target.test
[Script]
test = type=http-request,pattern=^https://target\.test/script,script-path=../script.js
[Map Local]
^https://target\.test/data data-type=file data=../data.json
`)
		case "/script.js":
			fmt.Fprint(w, `$done({response:{status:201,body:"proxy-script"}});`)
		case "/data.json":
			fmt.Fprint(w, `{"from":"proxy"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := server.Client()
	defer client.CloseIdleConnections()
	var dials atomic.Int32
	var offline atomic.Bool
	client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		if network != "tcp" || address != "127.0.0.1:1" {
			return nil, fmt.Errorf("unexpected download destination: %s %s", network, address)
		}
		if offline.Load() {
			return nil, errors.New("proxy unavailable")
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	conf := Config{
		Modules:       []ModuleSource{{Name: "cached", Link: "https://127.0.0.1:1/entry"}},
		ScriptTimeout: time.Second, MemoryLimit: 16 << 20,
		MaxBodySize: 1 << 20, MaxConcurrentScripts: 1,
	}
	for _, cached := range []bool{false, true} {
		offline.Store(cached)
		prepared, err := prepareResources(context.Background(), "test", conf, plugin.ResourceServices{BaseDir: dir, ResourceCacheDir: filepath.Join(dir, "resources"), HTTPClient: client, Logger: log.NewEntry(log.StandardLogger())})
		if err != nil {
			t.Fatal(err)
		}
		rawEngine, err := prepared.Build(context.Background(), plugin.RuntimeServices{BodyMemory: testBodyMemory, BaseDir: dir, DataDir: filepath.Join(dir, "plugins", "test"), Logger: log.NewEntry(log.StandardLogger())})
		if err != nil {
			t.Fatal(err)
		}
		engine := rawEngine.(*Engine)
		handler, closeTransport := proxyTestHost(t, engine).Handler("https", "target.test", 443, testUpstream(func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("downloaded resources should produce local responses")
		}))
		for _, test := range []struct {
			path, body string
			status     int
		}{
			{"/script", "proxy-script", http.StatusCreated},
			{"/data", `{"from":"proxy"}`, http.StatusOK},
		} {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://target.test"+test.path, nil))
			if response.Code != test.status || response.Body.String() != test.body {
				t.Errorf("cached=%t path=%s: status=%d body=%q", cached, test.path, response.Code, response.Body.String())
			}
		}
		closeTransport()
	}
	if requests.Load() != 4 || dials.Load() != 5 {
		t.Fatalf("downloads bypassed supplied proxy or cache: requests=%d dials=%d", requests.Load(), dials.Load())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := prepareResources(ctx, "test", conf, plugin.ResourceServices{BaseDir: dir, HTTPClient: client, Logger: log.NewEntry(log.StandardLogger())}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled startup used cache: %v", err)
	}
}

func TestSurgeRejectedScriptRenameKeepsOfflineCacheAndIsolatesSharedURL(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "resources")
	var renamed, offline atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if offline.Load() {
			http.Error(w, "offline", http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/mod.sgmodule":
			name := "old_script"
			if renamed.Load() {
				name = "new_script"
			}
			fmt.Fprintf(w, "[MITM]\nhostname = target.test\n[Script]\n%s = type=http-request,pattern=^https://target\\.test/,script-path=/script.js\n", name)
		case "/script.js":
			fmt.Fprint(w, `$done({});`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	services := plugin.ResourceServices{BaseDir: dir, ResourceCacheDir: cacheDir, HTTPClient: server.Client(), Logger: log.NewEntry(log.StandardLogger())}
	confA := Config{
		Modules: []ModuleSource{{
			Name:            "mod",
			Link:            server.URL + "/mod.sgmodule",
			ScriptIsolation: map[string]bool{"old_script": false},
		}},
		ScriptTimeout: time.Second, MemoryLimit: 16 << 20, MaxBodySize: 1 << 20, MaxConcurrentScripts: 1,
	}
	confB := Config{
		Modules:              []ModuleSource{{Name: "mod", Link: server.URL + "/mod.sgmodule"}},
		ScriptTimeout:        time.Second,
		MemoryLimit:          16 << 20,
		MaxBodySize:          1 << 20,
		MaxConcurrentScripts: 1,
	}

	// Both instances initially load v1 and populate their respective validated caches.
	if _, err := prepareModules(t.Context(), confA, services); err != nil {
		t.Fatalf("initial load A: %v", err)
	}
	if _, err := prepareModules(t.Context(), confB, services); err != nil {
		t.Fatalf("initial load B: %v", err)
	}

	// Upstream renames the script: instance B accepts v2, while instance A rejects v2
	// and falls back to its own v1 cache without overwriting it.
	renamed.Store(true)
	modsB, err := prepareModules(t.Context(), confB, services)
	if err != nil || len(modsB) != 1 || modsB[0].Scripts[0].Name != "new_script" {
		t.Fatalf("instance B v2 load: mods=%+v err=%v", modsB, err)
	}
	modsA, err := prepareModules(t.Context(), confA, services)
	if err != nil || len(modsA) != 1 || modsA[0].Scripts[0].Name != "old_script" {
		t.Fatalf("instance A did not keep validated v1 fallback: mods=%+v err=%v", modsA, err)
	}

	// Simulate an offline cold start for both instances: each must retain its own valid snapshot.
	offline.Store(true)
	coldA, err := prepareModules(t.Context(), confA, services)
	if err != nil || len(coldA) != 1 || coldA[0].Scripts[0].Name != "old_script" {
		t.Fatalf("offline cold start A failed after upstream rename: mods=%+v err=%v", coldA, err)
	}
	coldB, err := prepareModules(t.Context(), confB, services)
	if err != nil || len(coldB) != 1 || coldB[0].Scripts[0].Name != "new_script" {
		t.Fatalf("offline cold start B failed: mods=%+v err=%v", coldB, err)
	}
}

func TestLoadSurgeLocationLoadsScriptsAndPersistsStore(t *testing.T) {
	for _, test := range []struct {
		name     string
		absolute bool
	}{
		{name: "cache directory"},
		{name: "absolute module path keeps state in cache directory", absolute: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			configDir, envDir := t.TempDir(), t.TempDir()
			t.Setenv("DAE_LOCATION_CACHE", envDir)
			t.Chdir(configDir)
			resourceDir := envDir
			if test.absolute {
				resourceDir = t.TempDir()
			}
			if resourceDir != configDir {
				// Model an immutable Nix configuration directory with no module,
				// CA or state files in it. Verify it remains empty after execution.
				if err := os.Chmod(configDir, 0500); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(configDir, 0700) })
			}

			certPath := filepath.Join(resourceDir, "ca", "root.pem")
			keyPath := filepath.Join(resourceDir, "ca", "root.key")
			modulePath := filepath.Join(resourceDir, "modules", "example.sgmodule")
			scriptPath := filepath.Join(resourceDir, "modules", "scripts", "persist.js")
			storePath := filepath.Join(envDir, "plugins", "test", "surge-store.json")
			if err := localca.Generate(certPath, keyPath, "Surge location test", time.Hour); err != nil {
				t.Fatal(err)
			}
			for _, dir := range []string{filepath.Dir(scriptPath), filepath.Dir(storePath)} {
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			module := `[MITM]
hostname = example.test
[Script]
persist = type=http-request,pattern=^https://example\.test/persist,script-path=scripts/persist.js
`
			script := `
const counter = Number($persistentStore.read("counter")) + 1;
if (!$persistentStore.write(String(counter), "counter")) throw Error("store write failed");
$done({response:{status:201,body:"from-module-script:"+$persistentStore.read("seed")+":"+counter}});
`
			for path, contents := range map[string]string{
				modulePath: module,
				scriptPath: script,
				storePath:  `{"02:00:00:00:00:01":{"counter":"5","seed":"on-disk"}}`,
			} {
				if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			conf := Config{
				Modules:       []ModuleSource{{Link: "file:modules/example.sgmodule"}},
				Store:         true,
				IsolateLAN:    true,
				ScriptTimeout: time.Second, MemoryLimit: 16 << 20,
				MaxBodySize: 1 << 20, MaxConcurrentScripts: 1,
			}
			if test.absolute {
				conf.Modules = []ModuleSource{{Link: "file://" + modulePath}}
			}
			prepared, err := prepareResources(context.Background(), "test", conf, plugin.ResourceServices{BaseDir: envDir, HTTPClient: http.DefaultClient, Logger: log.NewEntry(log.StandardLogger())})
			if err != nil {
				t.Fatal(err)
			}
			rawEngine, err := prepared.Build(context.Background(), plugin.RuntimeServices{BodyMemory: testBodyMemory, BaseDir: envDir, DataDir: filepath.Join(envDir, "plugins", "test"), Logger: log.NewEntry(log.StandardLogger()), Devices: newTestDevices(testDeviceMAC)})
			if err != nil {
				t.Fatal(err)
			}
			engine := rawEngine.(*Engine)
			if proxyTestHost(t, engine).Match("example.test", 443) == mitm.HTTPBypass {
				t.Fatal("module MITM hostname was not loaded")
			}
			upstreamCalled := false
			handler, closeTransport := proxyTestHost(t, engine).HandlerForFlow("https", plugin.Flow{Host: "example.test", Port: 443, SourceOrigin: plugin.SourceLAN, SourceMAC: testDeviceMAC}, testUpstream(func(context.Context, string, string) (net.Conn, error) {
				upstreamCalled = true
				return nil, errors.New("script should return a synthetic response")
			}))
			defer closeTransport()
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://example.test/persist", nil))
			if upstreamCalled || response.Code != http.StatusCreated || response.Body.String() != "from-module-script:on-disk:6" {
				t.Fatalf("loaded script/store did not execute: upstream=%t status=%d body=%q", upstreamCalled, response.Code, response.Body.String())
			}
			data, err := os.ReadFile(storePath)
			if err != nil {
				t.Fatal(err)
			}
			var stored map[string]map[string]string
			if err := json.Unmarshal(data, &stored); err != nil {
				t.Fatal(err)
			}
			if stored[testDeviceName]["counter"] != "6" || stored[testDeviceName]["seed"] != "on-disk" {
				t.Fatalf("persistent store was not updated at %s: %s", storePath, data)
			}
			entries, err := os.ReadDir(configDir)
			if err != nil || len(entries) != 0 {
				t.Fatalf("unexpected files in configuration directory: %v, err=%v", entries, err)
			}
		})
	}
}
