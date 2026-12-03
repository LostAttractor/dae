// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/dae/api"
	apiclient "github.com/daeuniverse/dae/api/client"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/component/settings"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
	"github.com/daeuniverse/dae/internal/apiserver"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/daeuniverse/dae/pkg/geodata"
	"google.golang.org/protobuf/proto"
)

type reloadWorker struct {
	starts atomic.Int32
	plan   plugin.Plan
	store  *atomic.Int32
	state  atomic.Int32
	ready  chan struct{}
}

func (p *reloadWorker) Plan() plugin.Plan { return p.plan }
func (p *reloadWorker) Run(ctx context.Context) error {
	p.state.Store(p.store.Load())
	p.starts.Add(1)
	close(p.ready)
	<-ctx.Done()
	return nil
}
func (p *reloadWorker) Close() error {
	if p.starts.Load() != 0 {
		p.store.Store(p.state.Load())
	}
	return nil
}

func initializeKernelTestCertificates(t *testing.T, app *application) {
	t.Helper()
	certificates, err := prepareCertificates(app.conf, nil)
	if err != nil {
		t.Fatal(err)
	}
	app.setCertificates(certificates)
}

// serveKernelTestIngress opens the transparent sockets before publication, in
// the order Run uses: a generation is never published without its ingress.
func serveKernelTestIngress(t *testing.T, datapath *control.Runtime, port uint16) {
	t.Helper()
	ready := make(chan bool, 1)
	stopped := make(chan error, 1)
	go func() {
		_, err := control.GetDaeNetns().With(func() (*control.Listener, error) {
			return datapath.ListenAndServe(ready, port)
		})
		stopped <- err
	}()
	select {
	case started := <-ready:
		if !started {
			t.Fatal(<-stopped)
		}
	case err := <-stopped:
		t.Fatal(err)
	}
}

// Run alone in a fresh process and mount/network namespace with writable bpffs:
// the daemon owns a process-lifetime netns. Exercise the real loader and
// publication boundary, including the no-op/abort decision.
func TestDaemonDifferentialReloadKernel(t *testing.T) {
	if os.Getenv("DAE_TEST_ISOLATED") != "1" {
		t.Skip("requires isolated network/mount namespaces and BPF privileges")
	}
	dir := t.TempDir()
	t.Setenv("DAE_LOCATION_CACHE", dir)
	t.Setenv("DAE_LOCATION_ASSET", dir)
	writeGeodata := func(subnet, domain, unused string) {
		t.Helper()
		prefix := netip.MustParsePrefix(subnet)
		for name, data := range map[string]proto.Message{
			"geoip.dat": &geodata.GeoIPList{Entry: []*geodata.GeoIP{{CountryCode: "reload-test", Cidr: []*geodata.CIDR{{Ip: prefix.Addr().AsSlice(), Prefix: uint32(prefix.Bits())}}}}},
			"geosite.dat": &geodata.GeoSiteList{Entry: []*geodata.GeoSite{
				{CountryCode: "reload-test", Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: domain}}},
				{CountryCode: "unused", Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: unused}}},
			}},
		} {
			data, err := proto.Marshal(data)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	writeGeodata("198.51.100.0/24", "old.example", "unused.example")
	plan := plugin.Plan{Destinations: routing.DestinationRewrites{{
		Filter: []*config_parser.Function{
			{Name: "dip", Params: []*config_parser.Param{{Key: "geoip", Val: "reload-test"}}},
			{Name: "domain", Params: []*config_parser.Param{{Key: "geosite", Val: "reload-test"}}},
			{Name: "dport", Params: []*config_parser.Param{{Val: "443"}}},
		},
		To: []netip.Addr{netip.MustParseAddr("192.0.2.20")},
	}}}
	path := filepath.Join(dir, "config.dae")
	write := func(body string) *config.Config {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		conf, _, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return conf
	}
	base := "global { disable_waiting_network:true }\nplugins { fixture {} }\nmitm { enabled:true inspect { host:'198.51.100.10' } }\nrouting { fallback:direct }"
	text := base + "\nobservability { enabled:false }"
	conf := write(text)
	resourcePath := filepath.Join(dir, "resource")
	if err := os.WriteFile(resourcePath, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	var built, persisted atomic.Int32
	persisted.Store(1)
	definitions := map[string]plugin.Definition{"fixture": {Configure: func(plugin.Spec) (plugin.Configured, error) {
		return plugin.Configured{
			Prepare: func(context.Context, plugin.ResourceServices) (plugin.Prepared, error) {
				content, err := os.ReadFile(resourcePath)
				return plugin.Prepared{
					Key:  string(content),
					Plan: plan,
					Build: func(context.Context, plugin.RuntimeServices) (plugin.Plugin, error) {
						built.Add(1)
						return &reloadWorker{plan: plan, store: &persisted, ready: make(chan struct{})}, nil
					},
				}, err
			},
		}, nil
	}}}
	resolver, err := InstallDefaultResolver(conf.Global.SoMarkFromDae, conf.Global.DNSResolver)
	if err != nil {
		t.Fatal(err)
	}
	store, err := settings.Open(filepath.Join(dir, "runtime.json"))
	if err != nil {
		t.Fatal(err)
	}
	datapath := control.NewRuntime()
	client, closeClient := datapath.NewWorkerClient()
	app := &application{options: Options{ConfigFile: path}, conf: conf, datapath: datapath, resolver: resolver, settings: store, definitions: definitions, workerClient: client, operations: newOperations()}
	app.geoIP = newPluginGeoIPService(app.geoDirs)
	t.Cleanup(func() { _ = app.geoIP.Close() })
	initializeKernelTestCertificates(t, app)
	t.Cleanup(func() { resolver.SetRoute(nil); _ = datapath.Close(); closeClient(); _ = cleanupKernelResources() })
	plugins, err := configurePlugins(conf, definitions)
	if err != nil {
		t.Fatal(err)
	}
	app.inputs, err = loadControlInputs(t.Context(), conf, false, nil, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := app.preparePlane(t.Context(), conf, app.inputs, func(download *http.Client) (control.PreparedMITM, error) {
		return loadMITM(t.Context(), conf, app.certificates.Authority(), download, client, plugins, nil, app.geoDirs, datapath, &app.pluginMetrics, app.geoIP)
	})
	if err != nil {
		t.Fatal(err)
	}
	serveKernelTestIngress(t, datapath, conf.Global.TproxyPort)
	if err := app.publishPlane(candidate, false); err != nil {
		t.Fatal(err)
	}
	original, host := app.plane, app.plane.MITMHost()
	initialStatus := app.plane.PluginStatus()
	if !reflect.DeepEqual(initialStatus.CompiledPlugins, []string{"fixture"}) || len(initialStatus.Plugins) != 1 || !initialStatus.Plugins[0].Enabled {
		t.Fatalf("initial assembly omitted plugin configuration: %+v", initialStatus)
	}
	worker := host.Instances()[0].Plugin.(*reloadWorker)
	<-worker.ready
	worker.state.Store(2)
	if result, err := app.reload(t.Context(), false, false); err != nil || result != "No changes" {
		t.Fatalf("unchanged reload: %s, %v", result, err)
	}
	if app.plane != original || app.plane.MITMHost() != host || built.Load() != 1 {
		t.Fatal("unchanged reload reconstructed running resources")
	}
	socket := filepath.Join(dir, "dae.sock")
	app.localAPI, err = apiserver.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.localAPI.Close)
	remote, err := apiclient.New(apiclient.Options{Endpoint: "unix://" + socket})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remote.Close)
	for _, enabled := range []bool{true, false} {
		if enabled {
			write(base + "\nobservability { flow_history_size:32 kernel_flow_events:true geoip { auto_discover:false } }")
			if _, err := app.reload(t.Context(), false, false); err != nil {
				t.Fatal(err)
			}
		} else {
			next := write(text)
			prepared, err := loadMITM(t.Context(), next, app.certificates.Authority(), http.DefaultClient, client, plugins, host, nil, datapath, nil, app.geoIP)
			if err != nil {
				t.Fatal(err)
			}
			discard := func() {
				if prepared.Host != nil {
					_ = prepared.Host.Close()
					prepared.Host = nil
				}
			}
			defer discard()
			_, err = app.replaceServices(t.Context(), next, app.inputs, netip.AddrPort{}, app.certificates, &prepared, func() {
				// The old API can finish an Inspect request before the drain
				// completes, after the candidate was compared with the old host.
				status, err := remote.UpdateInspect(t.Context(), api.InspectUpdateRequest{Enabled: new(true)})
				if err != nil || !status.Active || !app.plane.InspectCaptureEnabled() {
					t.Fatalf("could not enable Inspect before drain: %+v, %v", status, err)
				}
				app.localAPI.SetHandler(nil)
			}, false)
			discard()
			if err != nil {
				t.Fatal(err)
			}
			app.publishAPI()
			if app.plane.InspectCaptureEnabled() || host.Inspect().Enabled {
				t.Fatal("Moon disable left Inspect enabled after an update completed during the drain")
			}
		}
		if (datapath.ObserveHub() != nil) != enabled || (app.plane.MITMHost().Observer() != nil) != enabled {
			t.Fatalf("Moon hub and MITM observer did not follow enabled=%v", enabled)
		}
		if app.plane != original || app.plane.MITMHost() != host || built.Load() != 1 {
			t.Fatal("toggling Moon rebuilt routing or the running plugin host")
		}
		if _, err := remote.Status(t.Context()); err != nil {
			t.Fatalf("base status with Moon enabled=%v: %v", enabled, err)
		}
		caps, err := remote.ObserveCapabilities(t.Context())
		if enabled {
			if err != nil || caps.FlowHistorySize != 32 || !caps.KernelFlowEventsConfigured || !caps.KernelFlowEventsEnabled {
				t.Fatalf("Moon capabilities after enabling: %+v, %v", caps, err)
			}
		} else if apiErr, ok := errors.AsType[*apiclient.Error](err); !ok || apiErr.StatusCode != http.StatusNotFound {
			t.Fatalf("Moon capabilities after disabling: %v, want 404", err)
		}
	}
	write(strings.Replace(text, "fixture {}", "fixture {} uncompiled:false", 1))
	if _, err := app.reload(t.Context(), false, false); err != nil {
		t.Fatal(err)
	}
	status := app.plane.PluginStatus()
	if app.plane != original || app.plane.MITMHost() != host || built.Load() != 1 || len(status.Plugins) != 2 || status.Plugins[1].ID != "uncompiled" || status.Plugins[1].State != "disabled" {
		t.Fatalf("disabled-only edit replaced runtime or lost status: %+v", status)
	}
	write(strings.Replace(text, "fixture {}", "fixture {} uncompiled:true rejected:false", 1))
	if _, err := app.reload(t.Context(), false, false); err == nil {
		t.Fatal("uncompiled enabled instance accepted")
	}
	if after := app.plane.PluginStatus(); !reflect.DeepEqual(after.Plugins, status.Plugins) || !reflect.DeepEqual(after.CompiledPlugins, status.CompiledPlugins) {
		t.Fatalf("failed reload changed plugin status: %+v", after)
	}
	management := "api { admin_key:'new-key' }\n" + strings.Replace(text, "disable_waiting_network:true", "disable_waiting_network:true log_level:debug", 1)
	write(management)
	if _, err := app.reload(t.Context(), false, false); err != nil {
		t.Fatal(err)
	}
	if app.plane != original || app.plane.MITMHost() != host {
		t.Fatal("management edit rebuilt datapath/plugins")
	}
	for _, level := range []string{"warn", "error", "info"} {
		write(strings.Replace(management, "log_level:debug", "log_level:"+level, 1))
		if _, err := app.reload(t.Context(), false, false); err != nil {
			t.Fatal(err)
		}
		if (app.plane == original) != (level == "error") || !app.plane.MITMHost().SameInstances(host) || built.Load() != 1 {
			t.Fatalf("unexpected generation or plugin change at log level %s", level)
		}
		original, host = app.plane, app.plane.MITMHost()
	}
	if err := os.WriteFile(resourcePath, []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}
	// Resource refresh uses accepted configuration even while disk edits are invalid.
	acceptedFile, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("invalid configuration"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.apply(t.Context(), app.conf, false, false, true); err != nil {
		t.Fatalf("resource change: %v", err)
	}
	if err := os.WriteFile(path, acceptedFile, 0600); err != nil {
		t.Fatal(err)
	}
	if app.plane != original || app.plane.MITMHost().SameInstances(host) || built.Load() != 2 {
		t.Fatal("resource change did not replace only the plugin")
	}
	worker = app.plane.MITMHost().Instances()[0].Plugin.(*reloadWorker)
	<-worker.ready
	if worker.state.Load() != 2 {
		t.Fatal("in-place replacement did not restore the final old-instance state")
	}
	worker.state.Store(3)
	host = app.plane.MITMHost()
	if err := os.Remove(resourcePath); err != nil {
		t.Fatal(err)
	}
	if _, err := app.reload(t.Context(), false, false); err == nil {
		t.Fatal("missing external resource accepted as deletion")
	}
	if app.plane != original || app.plane.MITMHost() != host {
		t.Fatal("failed resource refresh changed active resources")
	}
	if err := os.WriteFile(resourcePath, []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}
	writeGeodata("203.0.113.0/24", "new.example", "unused.example")
	if _, err := app.reload(t.Context(), false, false); err != nil {
		t.Fatalf("plugin geodata refresh: %v", err)
	}
	if app.plane == original || !app.plane.MITMHost().SameInstances(host) || built.Load() != 2 {
		t.Fatal("plugin geodata change failed to replace routing while retaining instances")
	}
	original, host = app.plane, app.plane.MITMHost()
	writeGeodata("203.0.113.0/24", "new.example", "changed-unused.example")
	if result, err := app.reload(t.Context(), false, false); err != nil || result != "No changes" {
		t.Fatalf("unused geodata change: %s, %v", result, err)
	}
	if app.plane != original || app.plane.MITMHost() != host {
		t.Fatal("unchanged effective geodata rebuilt resources")
	}
	for _, file := range []string{"geoip.dat", "geosite.dat"} {
		for _, corrupt := range []bool{false, true} {
			writeGeodata("203.0.113.0/24", "new.example", "unused.example")
			path := filepath.Join(dir, file)
			if corrupt {
				if err := os.WriteFile(path, []byte{0xff}, 0600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if _, err := app.reload(t.Context(), false, false); err == nil {
				t.Fatalf("accepted unavailable plugin geodata %s (corrupt=%v)", file, corrupt)
			}
			if app.plane != original || app.plane.MITMHost() != host {
				t.Fatal("failed geodata refresh changed active resources")
			}
		}
	}
	writeGeodata("203.0.113.0/24", "new.example", "unused.example")
	if err := os.WriteFile(path, []byte("invalid configuration"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.reload(t.Context(), false, false); err == nil {
		t.Fatal("invalid reload succeeded")
	}
	if app.plane != original {
		t.Fatal("failed reload replaced the active plane")
	}
	write(text)
	if _, err := app.reload(t.Context(), false, true); err != nil {
		t.Fatalf("explicit no-change abort: %v", err)
	}
	if app.plane == original || built.Load() != 2 || !app.plane.MITMHost().SameInstances(host) {
		t.Fatal("abort failed to replace ingress while preserving plugin instances")
	}
	if err := os.Remove(resourcePath); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"geoip.dat", "geosite.dat"} {
		if err := os.Remove(filepath.Join(dir, file)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, []byte("invalid configuration"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.reload(t.Context(), true, true); err != nil {
		t.Fatalf("suspend did not use accepted resources: %v", err)
	}
	if built.Load() != 2 || !app.plane.MITMHost().SameInstances(host) {
		t.Fatal("suspend reconstructed accepted plugin state")
	}
	writeGeodata("203.0.113.0/24", "new.example", "unused.example")
	if err := os.WriteFile(resourcePath, []byte("third"), 0600); err != nil {
		t.Fatal(err)
	}
	write(text)
	if _, err := app.reload(t.Context(), false, true); err != nil {
		t.Fatalf("replace routing and plugin instances: %v", err)
	}
	worker = app.plane.MITMHost().Instances()[0].Plugin.(*reloadWorker)
	<-worker.ready
	if built.Load() != 3 || worker.state.Load() != 3 {
		t.Fatalf("full replacement did not restore final state: built=%d state=%d", built.Load(), worker.state.Load())
	}
	worker.state.Store(4)
	write(strings.Replace(text, "routing {", "routing { domain(suffix:handoff.test) -> direct\n", 1))
	if _, err := app.reload(t.Context(), false, false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resourcePath, []byte("fourth"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.reload(t.Context(), false, false); err != nil {
		t.Fatal(err)
	}
	worker = app.plane.MITMHost().Instances()[0].Plugin.(*reloadWorker)
	<-worker.ready
	if built.Load() != 4 || worker.state.Load() != 4 {
		t.Fatalf("service replacement after routing replacement lost state: built=%d state=%d", built.Load(), worker.state.Load())
	}
}
