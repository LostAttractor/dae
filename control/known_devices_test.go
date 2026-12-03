// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	apiclient "github.com/daeuniverse/dae/api/client"
	"github.com/daeuniverse/dae/component/settings"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/internal/testutil"
	"github.com/daeuniverse/dae/pkg/dnscache"
	"github.com/vishvananda/netlink"
)

func TestControlPlaneKnownDevicesWithoutObserveHub(t *testing.T) {
	c := diagnosticPlane(t, "client(proxy_all) -> block\nclient(work) -> block", "")
	// Ensure ObserveHub is nil so offline configured devices still work.
	c.observeHubOverride = nil

	offlineSetMAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x20}
	offlineMITMMAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x10}
	neighborOnlyMAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x30}
	bothMAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x05}

	if _, err := c.UpdateManagedMembership("work", offlineSetMAC, true); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateManagedMembership("proxy_all", offlineSetMAC, true); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateManagedMITM(offlineMITMMAC, new(false)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateManagedMITM(bothMAC, new(true)); err != nil {
		t.Fatal(err)
	}

	// Attach mocked kernel LAN neighbors (including link-local IPv6, IPv4, and invalid/failed neighbor).
	failed := deviceTestNeighbor("192.0.2.99", [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x99})
	failed.State = netlink.NUD_FAILED
	rt := deviceTestRuntime(c, []netlink.Neigh{
		deviceTestNeighbor("fe80::5", bothMAC),
		deviceTestNeighbor("10.0.18.202", bothMAC),
		deviceTestNeighbor("fd00::5", bothMAC),
		deviceTestNeighbor("10.0.18.202", bothMAC), // duplicate IP
		deviceTestNeighbor("10.0.18.30", neighborOnlyMAC),
		failed,
	})
	c.core.bpf = &BPFState{Runtime: rt}

	// Seed cached LAN hostnames with suffix trimming (no real DNS lookup).
	lanNames := &lanLogNames{
		cache:   dnscache.NewStore[netip.Addr, string](64, 0),
		queue:   make(chan netip.Addr, 4),
		pending: map[netip.Addr]bool{},
	}
	lanNames.cache.Put(netip.MustParseAddr("10.0.18.202"), dnscache.Record[string]{
		Value:   "NAS.home.example.",
		Expires: time.Now().Add(time.Minute),
	}, 0)
	lanNames.cache.Put(netip.MustParseAddr("10.0.18.30"), dnscache.Record[string]{
		Value:   "printer.home.example.",
		Expires: time.Now().Add(time.Minute),
	}, 0)
	c.logNames.Store(&routeLogNames{lan: lanNames, suffixes: []string{"home.example"}})

	got := c.KnownDevices(t.Context())
	if len(got.Devices) != 4 {
		t.Fatalf("got %d devices, want 4: %+v", len(got.Devices), got.Devices)
	}

	// All devices are inactive (ObserveHub nil). Configured come first:
	// 1. bothMAC (configured: MITM override=true, hostname "NAS")
	// 2. offlineMITMMAC (configured: MITM override=false, no hostname, MAC 02:...:10)
	// 3. offlineSetMAC (configured: sets [proxy_all, work], no hostname, MAC 02:...:20)
	// 4. neighborOnlyMAC (unconfigured neighbor, hostname "printer")
	wantOrder := []string{
		"02:00:00:00:00:05",
		"02:00:00:00:00:10",
		"02:00:00:00:00:20",
		"02:00:00:00:00:30",
	}
	for i, wantMAC := range wantOrder {
		if got.Devices[i].MAC != wantMAC {
			t.Fatalf("device[%d].MAC = %s, want %s (full: %+v)", i, got.Devices[i].MAC, wantMAC, got.Devices)
		}
		if got.Devices[i].Active || got.Devices[i].ActiveFlows != 0 {
			t.Fatalf("device[%d] unexpectedly active: %+v", i, got.Devices[i])
		}
		if !got.Devices[i].LastSeen.IsZero() {
			t.Fatalf("device[%d] unexpectedly has last_seen: %+v", i, got.Devices[i])
		}
	}

	nas := got.Devices[0]
	if nas.Hostname != "NAS" {
		t.Fatalf("NAS hostname = %q, want %q", nas.Hostname, "NAS")
	}
	if !slices.Equal(nas.IPs, []string{"10.0.18.202", "fd00::5", "fe80::5"}) {
		t.Fatalf("NAS IPs = %v, want [10.0.18.202 fd00::5 fe80::5]", nas.IPs)
	}
	if nas.MITMOverride == nil || !*nas.MITMOverride {
		t.Fatalf("NAS mitm_override = %v, want true", nas.MITMOverride)
	}

	offMITM := got.Devices[1]
	if offMITM.MITMOverride == nil || *offMITM.MITMOverride {
		t.Fatalf("offline MITM override = %v, want false", offMITM.MITMOverride)
	}
	if offMITM.IPs == nil || len(offMITM.IPs) != 0 || offMITM.ClientSets == nil || len(offMITM.ClientSets) != 0 {
		t.Fatalf("offline MITM slices should be empty non-nil: %+v", offMITM)
	}

	offSet := got.Devices[2]
	if !slices.Equal(offSet.ClientSets, []string{"proxy_all", "work"}) {
		t.Fatalf("offline set client_sets = %v, want [proxy_all work]", offSet.ClientSets)
	}
	if offSet.MITMOverride != nil {
		t.Fatalf("offline set mitm_override = %v, want nil", offSet.MITMOverride)
	}

	printer := got.Devices[3]
	if printer.Hostname != "printer" || !slices.Equal(printer.IPs, []string{"10.0.18.30"}) {
		t.Fatalf("neighbor-only device = %+v", printer)
	}
}

func TestControlPlaneKnownDevicesMergesObserveHubAndSortsDeterministically(t *testing.T) {
	store, err := settings.Open(filepath.Join(t.TempDir(), "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	c := &ControlPlane{
		planeAPI: planeAPI{
			settings: store,
			clients: map[string]config.Client{
				"proxy_all": {IPSet: "proxy_all"},
				"gaming":    {IPSet: "gaming"},
			},
		},
		routingState: &routingState{},
	}
	c.logNames.Store(&routeLogNames{suffixes: []string{"home.lan"}})

	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()
	c.observeHubOverride = hub

	// Configure MACs:
	// - activeConfigured: bc:24:11:92:65:fe (in proxy_all, MITM true)
	// - offlineConfigured: 02:00:00:00:00:aa (in gaming)
	activeCfgMAC := [6]byte{0xbc, 0x24, 0x11, 0x92, 0x65, 0xfe}
	offlineCfgMAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0xaa}
	if err := c.updateClientSet("proxy_all", netip.Addr{}, activeCfgMAC, true); err != nil {
		t.Fatal(err)
	}
	if err := c.updateMITMSettings(activeCfgMAC, new(true)); err != nil {
		t.Fatal(err)
	}
	if err := c.updateClientSet("gaming", netip.Addr{}, offlineCfgMAC, true); err != nil {
		t.Fatal(err)
	}

	t3 := time.Now()
	t2 := t3.Add(-time.Second)
	t1 := t2.Add(-time.Second)

	// Active flow #1 for activeConfigured (uppercase MAC to verify normalization & dedup).
	id1 := hub.OpenUserspaceFlow(api.FlowRecord{
		Origin:          "lan",
		SourceIP:        "10.0.18.202",
		MAC:             "BC:24:11:92:65:FE",
		Hostname:        "NAS.home.lan.",
		StartedAt:       t1,
		UpdatedAt:       t2,
		UploadRateBPS:   1000,
		DownloadRateBPS: 4000,
	})
	// Active flow #2 for activeConfigured with IPv6 and newer timestamp.
	hub.OpenUserspaceFlow(api.FlowRecord{
		Origin:          "lan",
		SourceIP:        "fd00::202",
		MAC:             "bc:24:11:92:65:fe",
		StartedAt:       t2,
		UpdatedAt:       t3,
		UploadRateBPS:   24,
		DownloadRateBPS: 4192,
	})

	// Active unconfigured device with 3 active flows (higher active_flows than NAS, but unconfigured -> sorts AFTER active configured NAS!).
	for range 3 {
		hub.OpenUserspaceFlow(api.FlowRecord{
			Origin:          "lan",
			SourceIP:        "10.0.18.50",
			MAC:             "02:00:00:00:00:50",
			Hostname:        "Phone",
			StartedAt:       t2,
			UpdatedAt:       t3,
			UploadRateBPS:   100,
			DownloadRateBPS: 200,
		})
	}

	// Active unconfigured device with 1 active flow (sorts after 3-flow Phone).
	hub.OpenUserspaceFlow(api.FlowRecord{
		Origin:          "lan",
		SourceIP:        "10.0.18.51",
		MAC:             "02:00:00:00:00:51",
		Hostname:        "Tablet",
		StartedAt:       t2,
		UpdatedAt:       t3,
		UploadRateBPS:   50,
		DownloadRateBPS: 75,
	})

	// Completed (closed) flow for recently seen unconfigured device:
	// must be active=false, active_flows=0, rates=0, last_seen=closedAt.
	closedID := hub.OpenUserspaceFlow(api.FlowRecord{
		Origin:          "lan",
		SourceIP:        "10.0.18.60",
		MAC:             "02:00:00:00:00:60",
		Hostname:        "Laptop.home.lan",
		StartedAt:       t1,
		UpdatedAt:       t2,
		UploadRateBPS:   9999,
		DownloadRateBPS: 8888,
	})
	hub.CloseUserspaceFlow(closedID, 1000, 2000, "fin")

	// Local / daemon flows must be ignored even if something bogus were present.
	hub.OpenUserspaceFlow(api.FlowRecord{
		Origin:    "local",
		SourceIP:  "127.0.0.1",
		MAC:       "02:00:00:00:00:ff",
		Hostname:  "router-local",
		StartedAt: t3,
		UpdatedAt: t3,
	})
	// Multicast MAC must be ignored.
	hub.OpenUserspaceFlow(api.FlowRecord{
		Origin:    "lan",
		SourceIP:  "10.0.18.99",
		MAC:       "01:00:5e:00:00:01",
		StartedAt: t3,
		UpdatedAt: t3,
	})
	// Cached ipToMAC-only entry (no flows) should still appear as inactive unconfigured.
	hub.recordIPMAC("10.0.18.70", "02:00:00:00:00:70", time.Now())

	_ = id1
	got := c.KnownDevices(context.Background())

	// Expected deterministic order:
	// 1. bc:24:11:92:65:fe (active=true, configured=true, 2 flows)
	// 2. 02:00:00:00:00:50 (active=true, configured=false, 3 flows)
	// 3. 02:00:00:00:00:51 (active=true, configured=false, 1 flow)
	// 4. 02:00:00:00:00:aa (active=false, configured=true, offline)
	// 5. 02:00:00:00:00:60 (active=false, configured=false, recent last_seen)
	// 6. 02:00:00:00:00:70 (active=false, configured=false, zero last_seen from ipToMAC)
	wantMACs := []string{
		"bc:24:11:92:65:fe",
		"02:00:00:00:00:50",
		"02:00:00:00:00:51",
		"02:00:00:00:00:aa",
		"02:00:00:00:00:60",
		"02:00:00:00:00:70",
	}
	if len(got.Devices) != len(wantMACs) {
		t.Fatalf("got %d devices, want %d: %+v", len(got.Devices), len(wantMACs), got.Devices)
	}
	for i, wantMAC := range wantMACs {
		if got.Devices[i].MAC != wantMAC {
			t.Fatalf("device[%d].MAC = %s, want %s (all: %+v)", i, got.Devices[i].MAC, wantMAC, got.Devices)
		}
	}

	nas := got.Devices[0]
	if nas.Hostname != "NAS" || !nas.Active || nas.ActiveFlows != 2 || nas.UploadRateBPS != 1024 || nas.DownloadRateBPS != 8192 {
		t.Fatalf("unexpected NAS stats: %+v", nas)
	}
	if !slices.Equal(nas.IPs, []string{"10.0.18.202", "fd00::202"}) {
		t.Fatalf("NAS IPs = %v, want [10.0.18.202 fd00::202]", nas.IPs)
	}
	if !slices.Equal(nas.ClientSets, []string{"proxy_all"}) || nas.MITMOverride == nil || !*nas.MITMOverride {
		t.Fatalf("NAS config = %+v", nas)
	}
	if !nas.LastSeen.Equal(t3) {
		t.Fatalf("NAS last_seen = %v, want %v", nas.LastSeen, t3)
	}

	laptop := got.Devices[4]
	if laptop.Hostname != "Laptop" || laptop.Active || laptop.ActiveFlows != 0 || laptop.UploadRateBPS != 0 || laptop.DownloadRateBPS != 0 {
		t.Fatalf("closed-flow device should be inactive with zero rates: %+v", laptop)
	}
	if laptop.LastSeen.IsZero() {
		t.Fatalf("closed-flow device should preserve last_seen: %+v", laptop)
	}
}

func TestKnownDevicesHTTPIntegration(t *testing.T) {
	c := diagnosticPlane(t, "client(work) -> block", "")
	mac := "02:00:00:00:00:10"
	server := httptest.NewTLSServer(c.apiHandlerWithPolicy(config.API{UserKey: "user-secret", AdminKey: "admin-secret", AllowLANAnonymous: true}, "test", testClientIngress, nil, nil))
	defer server.Close()

	admin, err := apiclient.New(apiclient.Options{RootCAs: testutil.TLSRoots(server), Endpoint: server.URL, APIKey: "admin-secret"})
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	user, err := apiclient.New(apiclient.Options{RootCAs: testutil.TLSRoots(server), Endpoint: server.URL, APIKey: "user-secret"})
	if err != nil {
		t.Fatal(err)
	}
	defer user.Close()
	guest, err := apiclient.New(apiclient.Options{RootCAs: testutil.TLSRoots(server), Endpoint: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer guest.Close()

	if _, err := admin.SetClientMember(t.Context(), "work", mac, true); err != nil {
		t.Fatal(err)
	}

	if _, err := guest.KnownDevices(t.Context()); err == nil {
		t.Fatal("guest accessed GET /api/devices")
	} else if e, ok := errors.AsType[*apiclient.Error](err); !ok || e.StatusCode != 401 {
		t.Fatalf("guest error = %v, want 401", err)
	}
	if _, err := user.KnownDevices(t.Context()); err == nil {
		t.Fatal("user accessed GET /api/devices")
	} else if e, ok := errors.AsType[*apiclient.Error](err); !ok || e.StatusCode != 403 {
		t.Fatalf("user error = %v, want 403", err)
	}

	devices, err := admin.KnownDevices(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(devices.Devices) != 1 || devices.Devices[0].MAC != mac || !slices.Equal(devices.Devices[0].ClientSets, []string{"work"}) {
		t.Fatalf("admin KnownDevices = %+v", devices)
	}
}

func TestKnownDevicesIdleNeighborsDoNotStartIdentityCollection(t *testing.T) {
	c := diagnosticPlane(t, "client(work) -> block", "")
	hub := NewObserveHub(ObserveHubOptions{})
	defer hub.Close()
	c.observeHubOverride = hub
	c.core.bpf = &BPFState{Runtime: deviceTestRuntime(c, []netlink.Neigh{
		deviceTestNeighbor("192.0.2.11", [6]byte{2, 0, 0, 0, 0, 11}),
	})}
	got := c.KnownDevices(t.Context())
	if len(got.Devices) != 1 || !slices.Equal(got.Devices[0].IPs, []string{"192.0.2.11"}) || len(hub.ipToMAC) != 0 {
		t.Fatalf("idle device query returned %+v, retained %d addresses", got, len(hub.ipToMAC))
	}
}

func TestKnownDevicesNeighborSupersedesHistoricalAddress(t *testing.T) {
	c := diagnosticPlane(t, "client(work) -> block", "")
	hub := NewObserveHub(ObserveHubOptions{FlowHistorySize: 32})
	defer hub.Close()
	c.observeHubOverride = hub

	ip := "10.0.18.20"
	const old = "02:00:00:00:00:01"
	const current = "02:00:00:00:00:02"
	previous := time.Now().Add(-time.Second)
	id := hub.OpenUserspaceFlow(api.FlowRecord{MAC: old, SourceIP: ip, Origin: "lan", StartedAt: previous, Hostname: "old"})
	hub.CloseUserspaceFlow(id, 1, 1, "fin")
	c.core.bpf = &BPFState{Runtime: deviceTestRuntime(c, []netlink.Neigh{
		deviceTestNeighbor(ip, [6]byte{2, 0, 0, 0, 0, 2}),
	})}

	got := c.KnownDevices(t.Context())
	for _, dev := range got.Devices {
		switch dev.MAC {
		case old:
			if len(dev.IPs) != 0 || dev.Hostname != "old" {
				t.Fatalf("old device still owns address: %+v", dev)
			}
		case current:
			if !slices.Equal(dev.IPs, []string{ip}) {
				t.Fatalf("current device is missing address: %+v", dev)
			}
		}
	}
	if len(got.Devices) != 2 {
		t.Fatalf("want both devices, got %+v", got)
	}
	hub.recordIPMAC(ip, old, previous)
	if got := hub.lookupIPMAC(ip, time.Time{}); got != current {
		t.Fatalf("late event overwrote current owner: %q", got)
	}
	if got := hub.lookupIPMAC(ip, previous); got != "" {
		t.Fatalf("current owner incorrectly assigned to older event: %q", got)
	}
}
