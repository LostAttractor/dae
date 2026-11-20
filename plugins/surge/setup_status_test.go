// SPDX-License-Identifier: AGPL-3.0-only
package surge

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	localca "github.com/daeuniverse/dae/component/ca"
	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/plugin"
	log "github.com/sirupsen/logrus"
)

func prepareStatusTestEngine(ctx context.Context, conf Config, dir string, logger *log.Entry) (*Engine, error) {
	prepared, err := prepareResources(ctx, "test", conf, plugin.ResourceServices{BaseDir: dir, HTTPClient: http.DefaultClient, Logger: logger})
	if err != nil {
		return nil, err
	}
	p, err := prepared.Build(ctx, plugin.RuntimeServices{BaseDir: dir, BodyMemory: testBodyMemory, Logger: logger})
	if err != nil {
		return nil, err
	}
	return p.(*Engine), nil
}

func TestLoadHostModuleWithoutCA(t *testing.T) {
	dir := t.TempDir()
	const source = `[General]
use-local-host-item-for-proxy = true
[Host]
192.0.2.1 = 198.51.100.1,198.51.100.2
`
	path := filepath.Join(dir, "host.sgmodule")
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	conf := Config{
		Modules:       []ModuleSource{{Link: "file://" + path}},
		ScriptTimeout: time.Second, MemoryLimit: 16 << 20, MaxBodySize: 1 << 20, MaxConcurrentScripts: 1,
	}
	engine, err := prepareStatusTestEngine(t.Context(), conf, dir, log.NewEntry(log.StandardLogger()))
	if err != nil {
		t.Fatal(err)
	}
	if engine.Status().Modules[0].HostMappings != 1 || len(modulePlan(engine.options.HTTPPolicies, engine.options.Modules).Destinations) != 1 || len(engine.Status().Modules[0].Warnings) != 0 {
		t.Fatalf("Host-only module failed to load or display mappings: %+v", engine.Status())
	}
	mitmPath := filepath.Join(dir, "mitm.sgmodule")
	if err := os.WriteFile(mitmPath, []byte(source+"\n[MITM]\nhostname=example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	conf.Modules[0].Link = "file://" + mitmPath
	engine, err = prepareStatusTestEngine(t.Context(), conf, dir, log.NewEntry(log.StandardLogger()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mitm.New(mitm.Options{}, mitm.Instance{ID: "surge", Plugin: engine, Plan: modulePlan(engine.options.HTTPPolicies, engine.options.Modules)}); err == nil || !strings.Contains(err.Error(), "certificate authority") {
		t.Fatalf("MITM must still require a CA: %v", err)
	}
}

func TestLoadDNSHostWithoutCompatibilityWarning(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "host.sgmodule")
	if err := os.WriteFile(path, []byte("[Host]\nexample.com = 192.0.2.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	logger := log.New()
	logger.SetOutput(&output)
	conf := Config{
		Modules:       []ModuleSource{{Name: "host-compatibility", Link: "file://" + path}},
		ScriptTimeout: time.Second, MemoryLimit: 16 << 20, MaxBodySize: 1 << 20, MaxConcurrentScripts: 1,
	}
	engine, err := prepareStatusTestEngine(t.Context(), conf, dir, log.NewEntry(logger))
	if err != nil {
		t.Fatal(err)
	}
	status := engine.Status().Modules[0]
	plan := modulePlan(engine.options.HTTPPolicies, engine.options.Modules)
	if status.HostMappings != 1 || len(plan.Destinations) != 0 || len(plan.DNS) != 1 || len(status.Warnings) != 0 {
		t.Fatalf("DNS Host plan: %+v", status)
	}
	if strings.Contains(output.String(), "level=warning") {
		t.Fatalf("supported Host emitted a warning: %s", output.String())
	}
}

func TestLoadSurgeTraceParametersAndFailureSummary(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DAE_LOCATION_CACHE", dir)
	if err := localca.Generate(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key"), "status test", time.Hour); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{
		"module.sgmodule": `[MITM]
hostname=example.test
[Script]
test=type=http-request,pattern=.,script-path=test.js,img-url=icon,wake-system=true,enable=true,full-header-mode=true,unknown-option=true
`,
		"test.js": `$done({});`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	conf := Config{
		Modules:       []ModuleSource{{Name: "ready", Link: "file:module.sgmodule"}},
		ScriptTimeout: time.Second, MemoryLimit: 16 << 20,
		MaxBodySize: 1 << 20, MaxConcurrentScripts: 1,
	}
	logger := log.StandardLogger()
	oldOutput, oldLevel, oldFormatter := logger.Out, logger.GetLevel(), logger.Formatter
	t.Cleanup(func() { logger.SetOutput(oldOutput); logger.SetLevel(oldLevel); logger.SetFormatter(oldFormatter) })
	var output bytes.Buffer
	logger.SetOutput(&output)
	logger.SetFormatter(&log.TextFormatter{DisableQuote: true, DisableTimestamp: true})
	for _, level := range []log.Level{log.InfoLevel, log.TraceLevel} {
		output.Reset()
		logger.SetLevel(level)
		engine, err := prepareStatusTestEngine(context.Background(), conf, dir, log.NewEntry(log.StandardLogger()))
		if err != nil {
			t.Fatal(err)
		}
		if status := engine.Status(); len(status.Modules) != 1 || status.Modules[0].Scripts != 1 || len(status.Modules[0].Warnings) != 1 {
			t.Fatalf("ignored options changed loading or warnings: %+v", status)
		}
		for _, parameter := range []string{"img-url", "wake-system"} {
			if got := strings.Contains(output.String(), `parameter "`+parameter+`"`); got != (level == log.TraceLevel) {
				t.Errorf("%s diagnostic at %s: %s", parameter, level, output.String())
			}
		}
		if !strings.Contains(output.String(), "unknown-option") {
			t.Fatalf("unknown option warning disappeared: %s", output.String())
		}
		output.Reset()
		engine.traceRequest(httptest.NewRequest(http.MethodGet, "http://example.test/", nil), "request_begin")
		if got := strings.Contains(output.String(), "request_begin"); got != (level == log.TraceLevel) {
			t.Fatalf("automatic request events at %s: %s", level, output.String())
		}
	}
	output.Reset()
	logger.SetLevel(log.DebugLevel)
	conf.Modules = append(conf.Modules,
		ModuleSource{Name: "broken", Link: "file:missing.sgmodule"},
		ModuleSource{Name: "later", Link: "file:module.sgmodule"},
	)
	if _, err := prepareStatusTestEngine(context.Background(), conf, dir, log.NewEntry(log.StandardLogger())); err == nil {
		t.Fatal("missing module did not fail loading")
	}
	// Other modules may load or be canceled by the failure, but never fail.
	for _, want := range []string{"Surge module load status", "module=ready state=", "module=broken state=failed", "module=later state="} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("failure summary missing %q:\n%s", want, output.String())
		}
	}
	if strings.Count(output.String(), "state=failed") != 1 {
		t.Errorf("canceled modules reported as failed:\n%s", output.String())
	}
}
