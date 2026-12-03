// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/assets"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/network"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/component/settings"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestUserspaceFlowKeepsUnconfirmedEgressUnknown(t *testing.T) {
	src := netip.MustParseAddrPort("192.0.2.10:49152")
	dst := netip.MustParseAddrPort("198.51.100.20:443")
	plane := &ControlPlane{}
	for _, origin := range []plugin.SourceOrigin{plugin.SourceLocal, plugin.SourceLAN} {
		rr := &routingResult{bpfRoutingResult: bpfRoutingResult{
			SourceOrigin: uint8(origin), Ifindex: 7,
		}}
		flow := plane.buildUserspaceFlowRecord("tcp", src, dst, "", rr, &DialOption{Mark: 42}, false, false)
		if flow.EgressIfIndex != 0 || flow.EgressInterface != "" || flow.Mark != 42 {
			t.Fatalf("origin %d: unexpected egress interface or mark: %+v", origin, flow)
		}
		if origin == plugin.SourceLAN && flow.IngressIfIndex != 7 {
			t.Fatalf("LAN ingress ifindex = %d, want 7", flow.IngressIfIndex)
		}
	}
}

func enableTestMoon(t *testing.T, rt *Runtime) *ObserveHub {
	t.Helper()
	cfg := config.DefaultObservability()
	cfg.FlowHistorySize = 32
	cfg.GeoIP.AutoDiscover = false
	update, err := rt.PrepareMoon(config.Observability{}, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	update.Commit()
	return rt.ObserveHub()
}

func TestRuntimeMoonLifecycle(t *testing.T) {
	rt := NewRuntime()
	t.Cleanup(func() { _ = rt.Close() })
	on := config.DefaultObservability()
	on.GeoIP.AutoDiscover = false
	on.FlowHistorySize = 32
	on.KernelFlowEvents = true
	on.Keylog.Enabled = true
	prepare := func(previous, next config.Observability) *PreparedMoon {
		t.Helper()
		update, err := rt.PrepareMoon(previous, next, nil)
		if err != nil {
			t.Fatal(err)
		}
		return update
	}
	// Opting out does not initialize a hub, even when capture settings are present.
	off := on
	off.Enabled = false
	prepare(config.Observability{}, off).Commit()
	if rt.ObserveHub() != nil || rt.KeyLog().Enabled() {
		t.Fatal("opted-out runtime allocated Moon or enabled key logging")
	}

	enable := prepare(off, on)
	if rt.ObserveHub() != nil || rt.KeyLog().Enabled() {
		t.Fatal("preparing activation changed public runtime state")
	}
	enable.Commit()
	old := rt.ObserveHub()
	if old == nil || !rt.KeyLog().Enabled() {
		t.Fatal("accepted configuration did not enable Moon and its key logger")
	}
	fid := old.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp"})
	writer := rt.KeyLog().ConnWriter(keylog.LegProxyOutbound, keylog.ConnMeta{FlowID: fid})
	line := []byte("SERVER_HANDSHAKE_TRAFFIC_SECRET " + strings.Repeat("12", 32) + " " + strings.Repeat("34", 32) + "\n")
	_, _ = writer.Write(line)
	if rt.KeyLog().Status().Handshakes != 1 {
		t.Fatal("test key log entry was not recorded")
	}
	events, err := old.Subscribe(t.Context(), api.ObserveStreamRequest{Channels: []string{"flows"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	old.UpdateUserspaceFlow(fid, 64, 0, nil)
	if len(events) == 0 {
		t.Fatal("expected a queued flow event before Moon disables")
	}
	bad := on
	bad.Keylog.Legs = []string{"invalid"}
	if u, err := rt.PrepareMoon(on, bad, nil); err == nil {
		u.Discard()
		t.Fatal("invalid keylog update was accepted")
	}
	prepare(on, off).Discard()
	if rt.ObserveHub() != old || !rt.KeyLog().Enabled() {
		t.Fatal("rejected change modified active Moon")
	}

	prepare(on, off).Commit()
	_, _ = writer.Write(line)
	if rt.ObserveHub() != nil || rt.KeyLog().Enabled() || rt.KeyLog().Status().Handshakes != 0 || old.histCap != 0 {
		t.Fatal("Moon disable retained active state or history")
	}
	select {
	case _, ok := <-events:
		if ok {
			t.Fatal("Moon disable kept a queued observation in its closing subscription")
		}
	case <-time.After(time.Second):
		t.Fatal("waiting for Moon subscription to close")
	}

	prepare(off, on).Commit()
	fresh := rt.ObserveHub()
	if fresh == nil || fresh == old || fresh.Keylog != old.Keylog {
		t.Fatal("re-enable should start a clean hub with the runtime's stable keylog manager")
	}
	old.UpdateUserspaceFlow(fid, 500, 500, nil)
	old.CloseUserspaceFlow(fid, 500, 500, "fin")
	plane := new(ControlPlane)
	plane.attachObserveHub(fresh, false)
	sink := *plane.flowEventSink.Load()
	// Previously queued kernel events can arrive at the newly attached reader.
	for i, kind := range []uint8{FlowEventOpen, FlowEventBlock, FlowEventClose} {
		sink(KernelFlowEvent{EventType: kind, FlowID: (1 << 63) + uint64(i), TimestampNS: 1}, "")
	}
	result, err := fresh.QueryFlows(t.Context(), api.FlowQueryRequest{})
	if err != nil || result.Total != 0 {
		t.Fatalf("fresh hub retained past activity: %+v (%v)", result, err)
	}
	if nextFID := fresh.OpenUserspaceFlow(api.FlowRecord{Protocol: "tcp"}); nextFID <= fid {
		t.Fatalf("re-enabled Moon reused the flow ID sequence: %d <= %d", nextFID, fid)
	}
}

func TestObserveConfigReloadPreservesRuntimeSettings(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{})
	t.Cleanup(func() { _ = hub.Close() })
	cfg := config.DefaultObservability()
	if err := hub.ConfigureFromConfig(cfg, nil); err != nil {
		t.Fatal(err)
	}
	if err := hub.Keylog.Configure(keylog.Config{Enabled: true, Legs: keylog.LegMITMDownstream}); err != nil {
		t.Fatal(err)
	}
	hub.kernelEventsCfg.Store(true)
	next := cfg
	next.FlowHistorySize = 128
	if err := hub.ReloadObservability(cfg, next, nil); err != nil {
		t.Fatal(err)
	}
	if !hub.Keylog.Enabled() || !hub.kernelEventsCfg.Load() || hub.histCap != 128 || hub.MITMObserver() != hub.MITMObserver() {
		t.Fatal("unrelated changes reverted runtime state or replaced the observer")
	}
	// Reloading to flow_history_size: 0 switches cleanly to pure live-stream mode, and reloading back restores the ring.
	zero := next
	zero.FlowHistorySize = 0
	if err := hub.ReloadObservability(next, zero, nil); err != nil {
		t.Fatal(err)
	}
	if hub.histCap != 0 {
		t.Fatalf("reload to flow_history_size=0 left histCap=%d", hub.histCap)
	}
	if err := hub.ReloadObservability(zero, next, nil); err != nil {
		t.Fatal(err)
	}
	if hub.histCap != 128 {
		t.Fatalf("reload from flow_history_size=0 to 128 left histCap=%d", hub.histCap)
	}
	bad := next
	bad.Keylog.Enabled = true
	bad.Keylog.File = t.TempDir()
	if err := hub.ReloadObservability(next, bad, nil); err == nil {
		t.Fatal("reload succeeded with a directory as the TLS keylog file")
	}
	if status := hub.Keylog.Status(); !status.Enabled || status.FilePath != "" {
		t.Fatalf("failed reload changed the active keylog settings: %+v", status)
	}
	preparedCfg := next
	preparedCfg.Keylog.File = filepath.Join(t.TempDir(), "sslkeylog.log")
	preparedCfg.Keylog.Enabled = true
	preparedCfg.FlowHistorySize = 512
	prepared, err := hub.PrepareObservability(next, preparedCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Discard()
	if hub.Keylog.Status().FileActive || hub.histCap != 128 {
		t.Fatal("preparation alone published observability settings")
	}
	prepared.Commit()
	if !hub.Keylog.Status().FileActive || hub.histCap != 512 {
		t.Fatal("validated observability settings were not committed")
	}
}

func TestObservabilityReloadRefreshesSameGeoIPPath(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{})
	t.Cleanup(func() { _ = hub.Close() })
	dir := t.TempDir()
	ip := netip.MustParseAddr("198.51.100.10")
	writeCountry := func(name, code string) string {
		return writeObserveTestMMDB(t, dir, name, "GeoLite2-Country", []string{"198.51.100.0/24"},
			[][]byte{obsMMDBMap("country", obsMMDBMap("iso_code", obsMMDBStr(code)))})
	}
	cfg := config.DefaultObservability()
	cfg.GeoIP.MMDB = writeCountry("country.mmdb", "US")
	if err := hub.ConfigureFromConfig(cfg, nil); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.mmdb")
	if err := os.WriteFile(bad, []byte("invalid MMDB"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(bad, cfg.GeoIP.MMDB); err != nil {
		t.Fatal(err)
	}
	if err := hub.ReloadObservability(cfg, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if loc := hub.Geo.LookupIP(ip); loc == nil || loc.CountryCode != "US" {
		t.Fatalf("bad refresh replaced usable GeoIP data: %+v", loc)
	}
	if err := os.Rename(writeCountry("next.mmdb", "JP"), cfg.GeoIP.MMDB); err != nil {
		t.Fatal(err)
	}
	if err := hub.ReloadObservability(cfg, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if loc := hub.Geo.LookupIP(ip); loc == nil || loc.CountryCode != "JP" {
		t.Fatalf("valid refresh did not update the same GeoIP path: %+v", loc)
	}
}

func TestObserveEndToEndMITMObserverAndRuntimeInspectSync(t *testing.T) {
	rt := NewRuntime()
	defer rt.Close()

	hub := enableTestMoon(t, rt)
	if hub == nil || rt.KeyLog() == nil {
		t.Fatal("Runtime must initialize process-lifetime ObserveHub and KeyLog")
	}

	dir := t.TempDir()
	writeObserveTestMMDB(t, dir, "GeoLite2-City.mmdb", "GeoLite2-City",
		[]string{"198.51.100.0/24"},
		[][]byte{obsMMDBMap(
			"country", obsMMDBMap("iso_code", obsMMDBStr("SG")),
			"city", obsMMDBMap("names", obsMMDBMap("en", obsMMDBStr("Singapore"))),
		)},
	)
	obsCfg := config.DefaultObservability()
	obsCfg.FlowHistorySize = 128
	if err := hub.ConfigureFromConfig(obsCfg, assets.NewLocationFinder([]string{dir})); err != nil {
		t.Fatalf("ConfigureFromConfig failed: %v", err)
	}

	// Build a real zero-plugin mitm.Host wired with Runtime's KeyLog & MITMObserver.
	inspectInit := mitm.DefaultInspectConfig()
	host, err := mitm.New(mitm.Options{
		KeyLog:   rt.KeyLog(),
		Observer: hub.MITMObserver(),
		Inspect:  &inspectInit,
	})
	if err != nil {
		t.Fatalf("mitm.New zero-plugin host failed: %v", err)
	}
	defer host.Close()

	// Construct a minimal ControlPlane with dynamic inspect routingState + mitmHost.
	plane := &ControlPlane{
		routingGeneration: 7,
		routingState:      &routingState{inspectCapture: true},
		core:              &controlPlaneCore{domainRegistry: newDomainRegistry(0, time.Hour, nil, nil)},
		ctx:               t.Context(),
	}
	plane.mitmHost = host
	plane.attachObserveHub(hub, false)

	// Toggle inspect dynamically via ObserveHub.UpdateInspect -> must update BOTH mitm.Host and eBPF inspect state!
	redact := true
	st, err := hub.UpdateInspect(t.Context(), api.InspectUpdateRequest{
		Enabled:       new(true),
		Hosts:         []string{"api.example.com", "198.51.100.10"},
		Ports:         []int{443},
		CaptureBody:   new(true),
		MaxBodyBytes:  new(int64(8192)),
		RedactHeaders: &redact,
	})
	if err != nil {
		t.Fatalf("UpdateInspect failed: %v", err)
	}
	if !st.Active || !st.MITMEnabled || !host.Inspect().Enabled || !plane.InspectCaptureEnabled() {
		t.Fatalf("transactional inspect update failed: status=%+v host=%+v planeGate=%v", st, host.Inspect(), plane.InspectCaptureEnabled())
	}
	if mode := host.Match("api.example.com", 443); mode != mitm.HTTPInspect {
		t.Fatalf("host.Match(api.example.com:443) = %v, want HTTPInspect", mode)
	}

	// Record a MITM TCP flow and feed a synthetic mitm.HTTPExchangeEvent through the observer adapter.
	fid := hub.OpenUserspaceFlow(api.FlowRecord{
		Protocol: "tcp", Verdict: "mitm", Datapath: "mitm", MITM: true,
		SourceIP: "192.168.1.25", SourcePort: 50000, DestIP: "198.51.100.10", DestPort: 443,
		Domain: "api.example.com", Outbound: "proxy",
	})
	hub.MITMObserver().ObserveHTTP(&mitm.HTTPExchangeEvent{
		ID:            "ex-e2e-1",
		FlowID:        fid,
		StartedAt:     time.Now(),
		Duration:      12 * time.Millisecond,
		Scheme:        "https",
		Protocol:      "HTTP/2.0",
		Kind:          "http",
		Method:        "POST",
		Host:          "api.example.com",
		Path:          "/v1/test",
		Status:        201,
		Outcome:       "ok",
		ContentType:   "application/json",
		RequestBytes:  14,
		ResponseBytes: 15,
		ResponseBody:  &mitm.CapturedBody{ContentType: "application/json", Data: []byte(`{"ok":true}`), RawBytes: 11},
		Upstream:      &mitm.UpstreamObservation{UpstreamMeta: mitm.UpstreamMeta{Outbound: "proxy", Dialer: "sg-01"}},
	})

	flowDetail, err := hub.Flow(t.Context(), "1")
	if err != nil {
		t.Fatalf("hub.Flow failed: %v", err)
	}
	if flowDetail.Flow.DestGeo == nil || flowDetail.Flow.DestGeo.CountryCode != "SG" || flowDetail.Flow.L7Count != 1 || len(flowDetail.L7Exchanges) != 1 {
		t.Fatalf("unexpected correlated flow detail: %+v", flowDetail)
	}
	body, err := hub.L7Body(t.Context(), "ex-e2e-1")
	if err != nil || body.Response == nil || body.Response.Data != `{"ok":true}` {
		t.Fatalf("hub.L7Body = %+v, err=%v", body, err)
	}

	// Verify kernel flow event conversion preserves rule metadata, close reason, and bytes.
	plane.routingMatcher = &RoutingMatcher{
		ruleMetadata: map[uint32]routingRuleMetadata{
			3: {expression: "dip(198.51.100.0/24) -> direct"},
		},
	}
	var srcIP, dstIP [16]byte
	copy(srcIP[10:], []byte{0xff, 0xff, 192, 168, 1, 25})
	copy(dstIP[10:], []byte{0xff, 0xff, 198, 51, 100, 10})
	ev := KernelFlowEvent{
		FlowID:        (uint64(1) << 63) | 77,
		Generation:    7,
		RuleID:        3,
		Src:           srcIP,
		Dst:           dstIP,
		Sport:         [2]byte{0xc3, 0x50},
		Dport:         [2]byte{0x01, 0xbb},
		EventType:     FlowEventClose,
		L4Proto:       uint8(consts.L4ProtoType_TCP),
		Outbound:      uint8(consts.OutboundDirect),
		CloseReason:   FlowCloseFIN,
		DurationMS:    1234,
		UploadBytes:   1024,
		DownloadBytes: 4096,
	}
	hub.RecordKernelFlowEvent(plane.convertKernelFlowEvent(ev, nil, nil, time.Time{}))
	kf, err := hub.Flow(t.Context(), "9223372036854775885")
	if err != nil {
		t.Fatalf("kernel flow lookup failed: %v", err)
	}
	if kf.Flow.Datapath != "kernel" || kf.Flow.CloseReason != "fin" || kf.Flow.Rule == nil || kf.Flow.Rule.Expression != "dip(198.51.100.0/24) -> direct" {
		t.Fatalf("unexpected kernel flow record: %+v", kf.Flow)
	}
	if elapsed := kf.Flow.ClosedAt.Sub(kf.Flow.StartedAt); elapsed != 1234*time.Millisecond {
		t.Fatalf("orphan close spans %v, want %v", elapsed, 1234*time.Millisecond)
	}

	// Disabling inspect closes both mitm.Host inspect and eBPF inspect gate cleanly.
	if _, err := hub.UpdateInspect(t.Context(), api.InspectUpdateRequest{Enabled: new(false)}); err != nil {
		t.Fatalf("disable UpdateInspect failed: %v", err)
	}
	if host.Inspect().Enabled || plane.InspectCaptureEnabled() {
		t.Fatalf("inspect did not disable cleanly: host=%v gate=%v", host.Inspect().Enabled, plane.InspectCaptureEnabled())
	}

	restored, err := hub.UpdateInspect(t.Context(), api.InspectUpdateRequest{Enabled: new(true)})
	if err != nil || !restored.Active || !slices.Equal(restored.Config.Hosts, st.Config.Hosts) || !slices.Equal(restored.Config.Ports, st.Config.Ports) || !restored.Config.CaptureBody || restored.Config.MaxBodyBytes != 8192 {
		t.Fatalf("toggle lost saved scope: %+v, %v", restored, err)
	}
	if _, err := hub.UpdateInspect(t.Context(), api.InspectUpdateRequest{Enabled: new(true), Hosts: []string{}}); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("enabled empty scope: %v", err)
	}
	// Ensure Reload broadcast works without closing streams.
	subCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ch, err := hub.Subscribe(subCtx, api.ObserveStreamRequest{Channels: []string{"flows"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	hub.EmitReload(8)
	select {
	case ev := <-ch:
		if ev.Type != "reload" || ev.Generation != 8 {
			t.Fatalf("unexpected reload event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reload event")
	}
}

func TestObserveIntegrationConcurrentInspectAndSyncMITMInspect(t *testing.T) {
	rt := NewRuntime()
	defer rt.Close()
	hub := enableTestMoon(t, rt)

	inspectInit := mitm.DefaultInspectConfig()
	host, err := mitm.New(mitm.Options{
		KeyLog:   rt.KeyLog(),
		Observer: hub.MITMObserver(),
		Inspect:  &inspectInit,
	})
	if err != nil {
		t.Fatalf("mitm.New failed: %v", err)
	}
	defer host.Close()

	plane := &ControlPlane{
		routingGeneration: 1,
		routingState:      &routingState{inspectCapture: true},
		core:              &controlPlaneCore{domainRegistry: newDomainRegistry(0, time.Hour, nil, nil)},
		ctx:               t.Context(),
	}
	plane.mitmHost = host
	plane.attachObserveHub(hub, false)

	// With inspect disabled and no L7 subscribers, MITMObserver().Active() must be false.
	obs := hub.MITMObserver()
	if obs.Active() {
		t.Fatal("MITMObserver().Active() should be false when inspect is disabled and no L7 subscriber exists")
	}

	// A subscription only reads authorized observations.
	subCtx, cancelSub := context.WithCancel(t.Context())
	ch, err := hub.Subscribe(subCtx, api.ObserveStreamRequest{Channels: []string{"l7"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	if obs.Active() {
		t.Fatal("a subscriber activated disabled inspect capture")
	}
	cancelSub()
	for range ch {
	}
	if obs.Active() {
		t.Fatal("MITMObserver().Active() should return to false after L7 subscriber exits")
	}

	// SyncMITMInspect updates host, eBPF inspect gate, and hub active flag atomically.
	cfgOn := config.MITMInspect{
		Enabled:       true,
		Host:          []string{"reload.example.com"},
		Ports:         []uint16{443},
		CaptureBody:   true,
		MaxBodyBytes:  4096,
		RedactHeaders: true,
	}
	if err := plane.SyncMITMInspect(cfgOn); err != nil {
		t.Fatalf("SyncMITMInspect(on) failed: %v", err)
	}
	if !host.Inspect().Enabled || !plane.InspectCaptureEnabled() || !obs.Active() {
		t.Fatalf("SyncMITMInspect(on) did not synchronize state: host=%v gate=%v obs=%v", host.Inspect().Enabled, plane.InspectCaptureEnabled(), obs.Active())
	}

	// Concurrent UpdateInspect + SyncMITMInspect must stay race-free and leave host/gate consistent.
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			enabled := n%2 == 0
			_, _ = hub.UpdateInspect(t.Context(), api.InspectUpdateRequest{
				Enabled: new(enabled),
				Hosts:   []string{"concurrent.example.com"},
				Ports:   []int{443},
			})
		}(i)
	}
	wg.Wait()
	if host.Inspect().Enabled != plane.InspectCaptureEnabled() {
		t.Fatalf("host.Inspect().Enabled (%v) diverged from plane.InspectCaptureEnabled() (%v)", host.Inspect().Enabled, plane.InspectCaptureEnabled())
	}
}

func TestObserveSubscribeDoesNotEnableKernelFlowEvents(t *testing.T) {
	hub := NewObserveHub(ObserveHubOptions{})
	defer hub.Close()

	var kernelEnabled atomic.Bool
	hub.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		Generation:                1,
		KernelFlowEventsSupported: true,
		SetKernelFlowEvents: func(enabled bool, _ *time.Time) error {
			kernelEnabled.Store(enabled)
			return nil
		},
	})

	for _, chName := range []string{"topology", "stats", "flows", "l7", "dns"} {
		t.Run(chName, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			ch, err := hub.Subscribe(ctx, api.ObserveStreamRequest{Channels: []string{chName}}, "")
			if err != nil {
				t.Fatalf("Subscribe(%s) failed: %v", chName, err)
			}
			caps, err := hub.Capabilities(ctx)
			if err != nil || caps.KernelFlowEventsConfigured || caps.KernelFlowEventsEnabled {
				t.Fatalf("subscriber changed configured policy: %+v, %v", caps, err)
			}
			if kernelEnabled.Load() || hub.KernelObserveActive() {
				t.Fatalf("Subscribe(%s) activated kernel flow events (hook=%v active=%v)", chName, kernelEnabled.Load(), hub.KernelObserveActive())
			}
			cancel()
			for range ch {
			}
			if kernelEnabled.Load() || hub.KernelObserveActive() {
				t.Fatalf("Subscribe(%s) activated kernel flow events after disconnect", chName)
			}
		})
	}

}

func TestObserveRealControlPlaneExplainAndMITMDisableHTTP(t *testing.T) {
	parseConf := func(t *testing.T, mitmEnabled bool) (*config.Config, *PreparedRules) {
		t.Helper()
		mitmFlag := "false"
		if mitmEnabled {
			mitmFlag = "true"
		}
		section, err := config_parser.Parse(`
global {}
mitm { enabled: ` + mitmFlag + ` }
routing {
  dip(198.51.100.0/24) -> direct
  fallback: block
}
`)
		if err != nil {
			t.Fatal(err)
		}
		conf, err := config.New(section)
		if err != nil {
			t.Fatal(err)
		}
		rules, err := PrepareRules(t.Context(), &conf.Routing, nil)
		if err != nil {
			t.Fatal(err)
		}
		return conf, rules
	}

	t.Run("dns_only_host_reports_mitm_disabled_and_real_explain_works", func(t *testing.T) {
		rt := NewRuntime()
		defer rt.Close()
		hub := enableTestMoon(t, rt)

		conf, rules := parseConf(t, false)
		store, err := settings.Open(filepath.Join(t.TempDir(), "runtime-state.json"))
		if err != nil {
			t.Fatal(err)
		}
		// Simulate a DNS-only plugin host: mitmHost != nil, DisableHTTP == true, mitm.enabled == false.
		dnsOnlyHost, err := mitm.New(mitm.Options{DisableHTTP: true, Observer: hub.MITMObserver()})
		if err != nil {
			t.Fatal(err)
		}
		plane, err := NewUserspaceControlPlane(
			t.Context(),
			UserspaceResources{SkipConnectivityWait: true},
			rules,
			nil,
			conf,
			store,
			func(*http.Client) (PreparedMITM, error) {
				return PreparedMITM{Host: dnsOnlyHost}, nil
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		defer plane.Close()
		plane.routingGeneration = 3
		plane.attachObserveHub(hub, false)

		caps, err := hub.Capabilities(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if caps.MITMEnabled || caps.InspectEnabled {
			t.Fatalf("DNS-only host with mitm.enabled=false must report mitm_enabled=false, got %+v", caps)
		}
		st, err := hub.InspectStatus(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if st.MITMEnabled || st.Active {
			t.Fatalf("InspectStatus with mitm.enabled=false = %+v, want mitm_enabled=false", st)
		}
		if _, err := hub.UpdateInspect(t.Context(), api.InspectUpdateRequest{Enabled: new(true)}); !errors.Is(err, ErrObserveConflict) {
			t.Fatalf("UpdateInspect(enabled=true) with mitm.enabled=false err = %v, want ErrObserveConflict", err)
		}

		// Record a flow and verify real ControlPlane.Explain runs cleanly through ObserveHub.
		fid := hub.OpenUserspaceFlow(api.FlowRecord{
			Protocol: "tcp", Verdict: "direct", Origin: "local",
			SourceIP: "192.0.2.10", SourcePort: 41234,
			DestIP: "198.51.100.5", DestPort: 443,
			Outbound: "direct",
		})
		exp, err := hub.ExplainFlow(t.Context(), "1", api.FlowExplainRequest{Detail: "predicates"})
		if err != nil {
			t.Fatalf("ExplainFlow(%d) through real ControlPlane failed: %v", fid, err)
		}
		if exp.Explain == nil || exp.Explain.Current.Decision.Outbound != "direct" {
			t.Fatalf("unexpected real ExplainFlow result: %+v", exp)
		}
	})

	t.Run("mitm_enabled_zero_plugins_allows_runtime_inspect", func(t *testing.T) {
		rt := NewRuntime()
		defer rt.Close()
		hub := enableTestMoon(t, rt)

		conf, rules := parseConf(t, true)
		store, err := settings.Open(filepath.Join(t.TempDir(), "runtime-state.json"))
		if err != nil {
			t.Fatal(err)
		}
		insInit := mitm.DefaultInspectConfig()
		host, err := mitm.New(mitm.Options{Inspect: &insInit, Observer: hub.MITMObserver()})
		if err != nil {
			t.Fatal(err)
		}
		plane, err := NewUserspaceControlPlane(
			t.Context(),
			UserspaceResources{SkipConnectivityWait: true},
			rules,
			nil,
			conf,
			store,
			func(*http.Client) (PreparedMITM, error) {
				return PreparedMITM{Host: host}, nil
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		defer plane.Close()
		plane.routingGeneration = 4
		plane.attachObserveHub(hub, false)

		caps, err := hub.Capabilities(t.Context())
		if err != nil || !caps.MITMEnabled || caps.InspectEnabled {
			t.Fatalf("Capabilities = %+v, err=%v (want mitm_enabled=true, inspect_enabled=false)", caps, err)
		}
		st, err := hub.UpdateInspect(t.Context(), api.InspectUpdateRequest{Enabled: new(true), Hosts: []string{"example.com"}, Ports: []int{443}})
		if err != nil || !st.MITMEnabled || !st.Active {
			t.Fatalf("UpdateInspect(on) = %+v, err=%v", st, err)
		}
	})
}

func TestObserveRouterOriginRequiresWANLocation(t *testing.T) {
	dir := t.TempDir()
	writeObserveTestMMDB(t, dir, "GeoLite2-City.mmdb", "GeoLite2-City",
		[]string{"203.0.113.0/24", "198.51.100.0/24"},
		[][]byte{
			obsMMDBMap(
				"country", obsMMDBMap("iso_code", obsMMDBStr("JP")),
				"city", obsMMDBMap("names", obsMMDBMap("en", obsMMDBStr("Tokyo"))),
			),
			obsMMDBMap(
				"country", obsMMDBMap("iso_code", obsMMDBStr("US")),
				"city", obsMMDBMap("names", obsMMDBMap("en", obsMMDBStr("Los Angeles"))),
			),
		},
	)
	geoMgr, err := NewObserveGeoManager(config.ObservabilityGeoIP{MMDB: "GeoLite2-City.mmdb", AutoDiscover: false}, assets.NewLocationFinder([]string{dir}))
	if err != nil {
		t.Fatal(err)
	}
	defer geoMgr.Close()

	// 1. ResolveRouterOriginFromSnapshot ignores LAN/CGNAT/link-local and resolves main default WAN IP.
	snap := network.HostNetworkSnapshot{
		Interfaces: []network.DefaultRouteInterface{
			{Index: 2, Name: "wan-alt", IPv4Default: true, MainDefault: false, IPv4Source: "198.51.100.2"},
			{Index: 3, Name: "pppoe-wan", IPv4Default: true, MainDefault: true, IPv4Source: "203.0.113.10"},
			{Index: 4, Name: "cgnat-wan", IPv4Default: true, MainDefault: true, IPv4Source: "100.64.1.5"},
		},
		LocalAddresses: []netip.Addr{
			netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("192.168.1.1"),
			netip.MustParseAddr("100.64.1.5"),
			netip.MustParseAddr("fe80::1"),
			netip.MustParseAddr("203.0.113.10"),
		},
	}
	wanOrigin := geoMgr.ResolveRouterOriginFromSnapshot(snap)
	if wanOrigin == nil || wanOrigin.CountryCode != "JP" || wanOrigin.City != "Tokyo" || !hasValidGeoCoords(wanOrigin.Latitude, wanOrigin.Longitude) {
		t.Fatalf("ResolveRouterOriginFromSnapshot = %+v, want JP/Tokyo with valid coords", wanOrigin)
	}

	aggFallback := NewObserveStatsAggregator(nil)
	defer aggFallback.Close()
	now := time.Now().Truncate(time.Second)
	resp, err := aggFallback.BuildStats(
		api.ObserveStatsRequest{Window: "15m"},
		[]*api.FlowRecord{
			{
				FlowID: 1, State: "active", Verdict: "direct", Outbound: "direct", Protocol: "tcp",
				StartedAt: now, UpdatedAt: now, DestIP: "223.5.5.5",
				DestGeo:     &api.GeoLocation{CountryCode: "CN", CountryName: "China", Latitude: 35.86, Longitude: 104.19},
				UploadBytes: 100, DownloadBytes: 500,
			},
			{
				FlowID: 2, State: "active", Verdict: "proxy", Outbound: "proxy", NodeID: "n-jp", NodeName: "jp-01", Protocol: "tcp",
				StartedAt: now, UpdatedAt: now, DestIP: "198.51.100.9",
				DestGeo:     &api.GeoLocation{CountryCode: "US", CountryName: "United States", Latitude: 39.82, Longitude: -98.57},
				NodeGeo:     &api.GeoLocation{CountryCode: "JP", CountryName: "Japan", Latitude: 35.68, Longitude: 139.65},
				UploadBytes: 1000, DownloadBytes: 5000,
			},
		},
		nil, nil, 1, now,
	)
	if err != nil {
		t.Fatalf("BuildStats fallback failed: %v", err)
	}
	if resp.LocalOrigin != nil {
		t.Fatalf("expected unknown router location, got %+v", resp.LocalOrigin)
	}
	for _, arc := range resp.Arcs {
		if arc.SourceCountry != "" || hasValidGeoCoords(arc.SourceLat, arc.SourceLon) {
			t.Fatalf("arc has fabricated router origin: %+v", arc)
		}
	}
}

func TestObserveRouterOriginPrefersCityOverCountryOnlyCandidate(t *testing.T) {
	dir := t.TempDir()
	// IPv4 resolves only to country (no city/coords), while secondary IPv4 resolves to
	// Shanghai with exact non-centroid coordinates.
	writeObserveTestMMDB(t, dir, "GeoLite2-City.mmdb", "GeoLite2-City",
		[]string{"203.0.113.0/24", "198.51.100.0/24"},
		[][]byte{
			obsMMDBMap(
				"country", obsMMDBMap("iso_code", obsMMDBStr("CN")),
			),
			obsMMDBMap(
				"country", obsMMDBMap("iso_code", obsMMDBStr("CN")),
				"city", obsMMDBMap("names", obsMMDBMap("en", obsMMDBStr("Shanghai"))),
				"location", obsMMDBMap("latitude", obsMMDBFloat64(31.2304), "longitude", obsMMDBFloat64(121.4737)),
			),
		},
	)
	geoMgr, err := NewObserveGeoManager(config.ObservabilityGeoIP{MMDB: "GeoLite2-City.mmdb", AutoDiscover: false}, assets.NewLocationFinder([]string{dir}))
	if err != nil {
		t.Fatal(err)
	}
	defer geoMgr.Close()

	// Candidate 1 (main default) has only CN centroid; candidate 2 has Shanghai + exact coords -> prefer Shanghai.
	snap := network.HostNetworkSnapshot{
		Interfaces: []network.DefaultRouteInterface{
			{Index: 2, Name: "pppoe-main", IPv4Default: true, MainDefault: true, IPv4Source: "203.0.113.10"},
			{Index: 3, Name: "pppoe-alt", IPv4Default: true, MainDefault: false, IPv4Source: "198.51.100.20"},
		},
	}
	origin := geoMgr.ResolveRouterOriginFromSnapshot(snap)
	if origin == nil || origin.CountryCode != "CN" || origin.City != "Shanghai" || origin.Latitude != 31.2304 || origin.Longitude != 121.4737 {
		t.Fatalf("ResolveRouterOriginFromSnapshot = %+v, want CN/Shanghai (31.2304, 121.4737)", origin)
	}

	// When only the country-only candidate exists, still fall back cleanly to the country centroid.
	countryOnly := geoMgr.ResolveRouterOriginFromSnapshot(network.HostNetworkSnapshot{
		Interfaces: []network.DefaultRouteInterface{
			{Index: 2, Name: "pppoe-main", IPv4Default: true, MainDefault: true, IPv4Source: "203.0.113.10"},
		},
	})
	if countryOnly == nil || countryOnly.CountryCode != "CN" || countryOnly.City != "" || !hasValidGeoCoords(countryOnly.Latitude, countryOnly.Longitude) {
		t.Fatalf("country-only fallback = %+v, want CN centroid", countryOnly)
	}
}

func TestObserveCollectionFollowsFlowSubscribers(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{})
	t.Cleanup(func() { _ = h.Close() })
	var enabled atomic.Bool
	var enables atomic.Int32
	h.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		KernelFlowEventsSupported: true,
		SetKernelFlowEvents: func(on bool, _ *time.Time) error {
			enabled.Store(on)
			if on {
				enables.Add(1)
			}
			return nil
		},
	})
	if _, err := h.UpdateSettings(t.Context(), api.ObserveSettingsRequest{KernelFlowEvents: new(true)}); err != nil {
		t.Fatal(err)
	}
	subscribe := func(channel string) func() {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		stream, err := h.Subscribe(ctx, api.ObserveStreamRequest{Channels: []string{channel}}, "")
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		return func() {
			cancel()
			for range stream {
			}
		}
	}
	checkIdle := func() {
		t.Helper()
		q, err := h.QueryFlows(t.Context(), api.FlowQueryRequest{})
		if err != nil || q.Total != 0 || h.FlowCollectionActive() || enabled.Load() || !h.kernelCoverageStart().IsZero() {
			t.Fatalf("idle session retained flows=%d enabled=%v err=%v", q.Total, enabled.Load(), err)
		}
		h.subsMu.Lock()
		defer h.subsMu.Unlock()
		h.Aggregator.mu.RLock()
		defer h.Aggregator.mu.RUnlock()
		if h.pollerStop != nil || h.Aggregator.ring1mFlow.count != 0 || len(h.Aggregator.deltas) > 0 {
			t.Fatal("idle session retained a poller or flow samples")
		}
	}
	flow := api.FlowRecord{Domain: "session.example", Verdict: "direct"}
	checkIdle()
	if id := h.OpenUserspaceFlow(flow); id != 0 {
		t.Fatalf("idle open got id %d", id)
	}
	endDNS, endL7 := subscribe("dns"), subscribe("l7")
	checkIdle()
	endFlows, endStats, endTopology := subscribe("flows"), subscribe("stats"), subscribe("topology")
	first := h.flowSession.Load()
	if first == nil || enables.Load() != 1 || !enabled.Load() || h.kernelCoverageStart().IsZero() {
		t.Fatal("flow consumers did not share the first capture")
	}
	endpoint := &UdpEndpoint{firstDst: netip.MustParseAddrPort("198.51.100.25:443")}
	if endpoint.startObserveFlow(h, h.currentFlowSession(), api.FlowRecord{Protocol: "udp", DestIP: "198.51.100.25", DestPort: 443}, nil) == 0 {
		t.Fatal("an observed UDP endpoint did not join the active session")
	}
	oldID := h.OpenUserspaceFlow(flow)
	h.UpdateUserspaceFlow(oldID, 512, 0, nil)
	oldPacket := endpoint.observe.Load()
	endFlows()
	endStats()
	if !enabled.Load() || h.flowSession.Load() != first {
		t.Fatal("another flow consumer is still connected")
	}
	endTopology()
	if endpoint.observe.Load() != nil {
		t.Fatal("last subscriber left per-destination accounting on a live UDP socket")
	}
	checkIdle()
	endDNS()
	endL7()
	endNew := subscribe("stats")
	defer endNew()
	if !enabled.Load() || first == h.flowSession.Load() || enables.Load() != 2 {
		t.Fatal("reconnect reused a terminated session")
	}
	oldPacket.record(netip.MustParseAddrPort("203.0.113.10:53"), 200, 50)
	if id := endpoint.startObserveFlow(h, first, flow, nil); id != 0 || endpoint.observe.Load() != nil {
		t.Fatal("UDP admission from an ended session registered in the new one")
	}
	if id := h.openUserspaceFlow(api.FlowRecord{Verdict: "block"}, first); id != 0 {
		t.Fatal("blocked admission from an ended session registered in the new one")
	}
	if active, _ := h.snapshotFlows(); len(active) > 0 {
		t.Fatal("old UDP endpoint created a destination in the new session")
	}
	h.UpdateUserspaceFlow(oldID, 1024, 0, nil)
	h.RecordKernelFlowEvent(ObserveKernelFlowInput{Type: ObserveKernelFlowClose, Flow: api.FlowRecord{FlowID: 8901}, session: first})
	if len(h.Aggregator.deltas) != 0 || h.Aggregator.ring1mFlow.count != 0 {
		t.Fatal("late callbacks injected a previous session into the new capture")
	}
	if next := h.OpenUserspaceFlow(flow); next <= oldID {
		t.Fatal("new session reused a flow ID")
	}
}

func TestKernelCaptureRetriesAndReportsCoverage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewObserveHub(ObserveHubOptions{})
		defer h.Close()
		var running, fail atomic.Bool
		h.SetControlPlaneHooks(&ObserveControlPlaneHooks{
			KernelFlowEventsSupported: true,
			KernelReaderRunning:       running.Load,
			LookupKernelFlow:          func(kernelFlowLookup) (kernelFlowState, error) { return kernelFlowState{}, nil },
			SetKernelFlowEvents: func(on bool, session *time.Time) error {
				if fail.Load() {
					return errors.New("event ring unavailable")
				}
				running.Store(on || session != nil)
				return nil
			},
		})
		h.configureCollection(nil, new(true))
		subscriber, cancel := context.WithCancel(t.Context())
		fail.Store(true)
		events, err := h.Subscribe(subscriber, api.ObserveStreamRequest{Channels: []string{"flows"}}, "")
		if err != nil {
			t.Fatal(err)
		}
		check := func(enabled, issue bool) {
			t.Helper()
			caps, err := h.Capabilities(t.Context())
			if err != nil || caps.KernelFlowEventsEnabled != enabled || (caps.KernelFlowEventsError != "") != issue || !h.kernelCoverageStart().IsZero() != enabled {
				t.Fatalf("enabled=%t issue=%q since=%v err=%v", caps.KernelFlowEventsEnabled, caps.KernelFlowEventsError, h.kernelCoverageStart(), err)
			}
		}
		check(false, true)
		nextPoll := func() { time.Sleep(directTCPPollInterval + time.Millisecond); synctest.Wait() }
		fail.Store(false)
		nextPoll()
		check(true, false)
		first := h.kernelCoverageStart()
		running.Store(false) // the ring reader exited while the SSE subscription stayed connected
		check(false, true)
		nextPoll()
		check(true, false)
		if !h.kernelCoverageStart().After(first) {
			t.Fatal("reader recovery retained a coverage interval across a gap")
		}
		fail.Store(true)
		cancel()
		for range events {
		}
		check(false, true)
		if !running.Load() {
			t.Fatal("test expected the first disable operation to fail")
		}
		fail.Store(false)
		nextPoll()
		check(false, false)
		if running.Load() {
			t.Fatal("idle hub did not retry the failed disable")
		}
	})
}

func TestObserveCollectionConcurrentDisconnectAndReload(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{})
	t.Cleanup(func() { _ = h.Close() })
	var enabled atomic.Bool
	h.SetControlPlaneHooks(&ObserveControlPlaneHooks{KernelFlowEventsSupported: true, SetKernelFlowEvents: func(on bool, _ *time.Time) error { enabled.Store(on); return nil }})
	if _, err := h.UpdateSettings(t.Context(), api.ObserveSettingsRequest{KernelFlowEvents: new(true)}); err != nil {
		t.Fatal(err)
	}
	var clients sync.WaitGroup
	for range 12 {
		clients.Go(func() {
			for range 10 {
				ctx, cancel := context.WithCancel(t.Context())
				stream, err := h.Subscribe(ctx, api.ObserveStreamRequest{}, "")
				if err != nil {
					cancel()
					t.Error(err)
					return
				}
				id := h.OpenUserspaceFlow(api.FlowRecord{SourceIP: "192.0.2.5", Verdict: "proxy"})
				h.UpdateUserspaceFlow(id, 50, 0, nil)
				cancel()
				for range stream {
				}
				h.CloseUserspaceFlow(id, 50, 50, "fin")
			}
		})
	}
	for range 8 {
		h.ConfigureHistorySize(32)
		h.ConfigureHistorySize(0)
	}
	clients.Wait()
	if h.FlowCollectionActive() || enabled.Load() || len(h.Aggregator.deltas) > 0 {
		t.Fatal("last close or configuration change left capture enabled")
	}
	h.ConfigureHistorySize(4)
	id := h.OpenUserspaceFlow(api.FlowRecord{Verdict: "proxy"})
	h.CloseUserspaceFlow(id, 1, 2, "fin")
	result, err := h.QueryFlows(t.Context(), api.FlowQueryRequest{})
	if err != nil || result.Total != 1 || !enabled.Load() {
		t.Fatalf("explicit retention failed: flows=%d enabled=%v err=%v", result.Total, enabled.Load(), err)
	}
	h.ConfigureHistorySize(0)
	result, err = h.QueryFlows(t.Context(), api.FlowQueryRequest{})
	if err != nil || result.Total != 0 || enabled.Load() {
		t.Fatalf("disabling retention kept flows=%d enabled=%v err=%v", result.Total, enabled.Load(), err)
	}
}
