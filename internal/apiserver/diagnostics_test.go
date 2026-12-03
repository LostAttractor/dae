// SPDX-License-Identifier: AGPL-3.0-only

package apiserver

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
)

type accessDiagnostics struct {
	DiagnosticStore
	calls     int
	context   api.DiagnosticContext
	inherited bool
	devices   api.KnownDevices
}

func (d *accessDiagnostics) Explain(_ context.Context, request api.ExplainRequest, inherited bool) (*api.ExplainResponse, error) {
	d.calls++
	d.context, d.inherited = request.Context, inherited
	return &api.ExplainResponse{Current: api.ExplainResult{Notes: []string{"administrator-only"}}}, nil
}

func (d *accessDiagnostics) ClientImpact(_ context.Context, _ string, request api.ClientImpactRequest, inherited bool) (*api.ClientImpact, error) {
	d.calls++
	d.context, d.inherited = request.Context, inherited
	return &api.ClientImpact{Exports: []string{"administrator-only"}}, nil
}

func (d *accessDiagnostics) DiagnosticDeviceContext(input api.DiagnosticContext) api.DeviceContext {
	return api.DeviceContext{Context: input}
}

func (d *accessDiagnostics) KnownDevices(_ context.Context) api.KnownDevices {
	d.calls++
	if d.devices.Devices != nil {
		return d.devices
	}
	return api.KnownDevices{Devices: []api.KnownDevice{{
		MAC:             "bc:24:11:92:65:fe",
		Hostname:        "administrator-only",
		IPs:             []string{"10.0.18.202"},
		Active:          true,
		ActiveFlows:     42,
		UploadRateBPS:   1024,
		DownloadRateBPS: 8192,
		ClientSets:      []string{"proxy_all"},
		MITMOverride:    new(true),
	}}}
}

func TestDiagnosticAuthorizationMatrix(t *testing.T) {
	identity := api.ClientIdentity{LinkType: "ethernet", MAC: [6]byte{2, 0, 0, 0, 0, 10}, IfIndex: 5}
	verified := func(netip.AddrPort, netip.AddrPort) (api.ClientIdentity, error) { return identity, nil }
	cookie := loginCookie(t, NewHandler(Options{AdminKey: "secret"}), "secret")
	token := cookie.Name + "=" + cookie.Value
	for _, test := range []struct {
		name, key, bearer, cookie    string
		lan, ipOnly, unix            bool
		admin, self, device, context int
	}{
		{name: "keyed LAN", key: "secret", lan: true, admin: 401, self: 401, device: 401, context: 200},
		{name: "keyed IP LAN", key: "secret", lan: true, ipOnly: true, admin: 401, self: 401, device: 401, context: 200},
		{name: "keyed unknown ingress", key: "secret", admin: 401, self: 401, device: 401, context: 403},
		{name: "keyless LAN", lan: true, admin: 401, self: 401, device: 401, context: 200},
		{name: "keyless IP LAN", lan: true, ipOnly: true, admin: 401, self: 401, device: 401, context: 200},
		{name: "keyless unknown ingress", admin: 401, self: 401, device: 401, context: 403},
		{name: "keyless stale credentials", lan: true, bearer: "old", cookie: sessionCookieName + "=old", admin: 401, self: 401, device: 401, context: 401},
		{name: "key LAN", key: "secret", bearer: "secret", lan: true, admin: 200, self: 200, device: 200, context: 200},
		{name: "key IP LAN", key: "secret", bearer: "secret", lan: true, ipOnly: true, admin: 200, self: 200, device: 403, context: 200},
		{name: "key without LAN", key: "secret", bearer: "secret", admin: 200, self: 403, device: 403, context: 403},
		{name: "session LAN", key: "secret", cookie: token, lan: true, admin: 200, self: 200, device: 200, context: 200},
		{name: "session without LAN", key: "secret", cookie: token, admin: 200, self: 403, device: 403, context: 403},
		{name: "invalid key overrides session", key: "secret", bearer: "wrong", cookie: token, lan: true, admin: 401, self: 401, device: 401, context: 401},
		{name: "invalid session LAN", key: "secret", cookie: sessionCookieName + "=invalid", lan: true, admin: 401, self: 401, device: 401, context: 401},
		{name: "rotated session LAN", key: "new-secret", cookie: token, lan: true, admin: 401, self: 401, device: 401, context: 401},
		{name: "keyed local socket", key: "secret", unix: true, admin: 200, self: 403, device: 403, context: 403},
		{name: "keyless local socket", unix: true, admin: 200, self: 403, device: 403, context: 403},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &accessDiagnostics{}
			resolver := ClientResolver(rejectLANClient)
			if test.lan {
				resolver = verified
				if test.ipOnly {
					resolver = func(netip.AddrPort, netip.AddrPort) (api.ClientIdentity, error) {
						return api.ClientIdentity{LinkType: "ip", IfIndex: 5}, nil
					}
				}
			}
			h := NewHandler(Options{AdminKey: test.key, AllowLANAnonymous: true, ResolveClient: resolver, Diagnostics: store, Devices: &gateDevices{}})
			for _, route := range []struct {
				method, path, body string
				want               int
				self               bool
			}{
				{"POST", "/api/diagnostics/explain", `{}`, test.admin, false},
				{"POST", "/api/clients/known/impact", `{"joined":true}`, test.admin, false},
				{"GET", "/api/devices", "", test.admin, false},
				{"POST", "/api/device/diagnostics/explain", `{}`, test.self, true},
				{"POST", "/api/device/sets/known/impact", `{"joined":true}`, test.device, true},
				{"GET", "/api/device/context", "", test.context, true},
			} {
				before := store.calls
				r := httptest.NewRequestWithContext(t.Context(), route.method, "https://192.0.2.1:9080"+route.path, strings.NewReader(route.body))
				r.RemoteAddr = "192.0.2.10:45000"
				var local net.Addr = &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 9080}
				if test.unix {
					local = &net.UnixAddr{Name: "/run/dae/dae.sock", Net: "unix"}
				}
				r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, local))
				r.Header.Set("X-Dae-API", "1")
				if route.body != "" {
					r.Header.Set("Content-Type", "application/json")
				}
				r.Header.Set("Cookie", test.cookie)
				r.Header.Set("Sec-Fetch-Site", "same-origin")
				if test.bearer != "" {
					r.Header.Set("Authorization", "Bearer "+test.bearer)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != route.want {
					t.Fatalf("%s: got %d, want %d: %s", route.path, w.Code, route.want, w.Body.String())
				}
				if route.want != 200 {
					if store.calls != before || strings.Contains(w.Body.String(), "administrator-only") {
						t.Fatalf("%s reached diagnostics without authorization", route.path)
					}
				} else if route.method == "POST" || route.path == "/api/devices" {
					if store.calls != before+1 || !strings.Contains(w.Body.String(), "administrator-only") {
						t.Fatalf("%s lost full administrator diagnostics", route.path)
					}
					if route.method == "POST" {
						if store.inherited != route.self {
							t.Fatalf("%s changed the identity scope", route.path)
						}
						if route.self && (store.context.SourceIP != "192.0.2.10" || store.context.IfIndex == nil || *store.context.IfIndex != 5) {
							t.Fatalf("%s lost verified identity: %+v", route.path, store.context)
						}
					}
				}
			}
		})
	}
}

func TestKnownDevicesEndpoint(t *testing.T) {
	seenAt := time.Date(2026, 11, 25, 3, 0, 0, 0, time.UTC)
	store := &accessDiagnostics{
		devices: api.KnownDevices{
			Devices: []api.KnownDevice{
				{
					MAC:             "bc:24:11:92:65:fe",
					Hostname:        "NAS",
					IPs:             []string{"10.0.18.202"},
					Active:          true,
					ActiveFlows:     42,
					UploadRateBPS:   1024,
					DownloadRateBPS: 8192,
					ClientSets:      []string{"proxy_all"},
					MITMOverride:    new(true),
					LastSeen:        seenAt,
				},
				{
					MAC:          "02:00:00:00:00:10",
					IPs:          []string{},
					ClientSets:   []string{},
					MITMOverride: nil,
				},
			},
		},
	}
	h := NewHandler(Options{
		UserKey:           "user",
		AdminKey:          "admin",
		AllowLANAnonymous: true,
		ResolveClient:     verifiedTestLAN,
		Diagnostics:       store,
	})

	// Access control: Guest/LAN anonymous (401), User key (403), HTTP admin (403), Admin HTTPS (200), Unix (200).
	for _, tc := range []struct {
		name       string
		path, key  string
		tls, local bool
		want       int
	}{
		{name: "guest LAN anonymous rejected", path: "/api/devices", tls: true, want: 401},
		{name: "user key rejected", path: "/api/devices", key: "Bearer user", tls: true, want: 403},
		{name: "HTTP admin rejected", path: "/api/devices", key: "Bearer admin", tls: false, want: 403},
		{name: "query params rejected", path: "/api/devices?q=nas", key: "Bearer admin", tls: true, want: 400},
		{name: "admin HTTPS allowed", path: "/api/devices", key: "Bearer admin", tls: true, want: 200},
		{name: "unix socket allowed", path: "/api/devices", local: true, want: 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := accessRequest(t, h, http.MethodGet, tc.path, tc.key, "", tc.tls, tc.local)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
			if tc.want == 200 {
				var raw struct {
					Devices []map[string]any `json:"devices"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
					t.Fatalf("invalid JSON: %v: %s", err, w.Body.String())
				}
				if len(raw.Devices) != 2 {
					t.Fatalf("got %d devices, want 2: %s", len(raw.Devices), w.Body.String())
				}
				first := raw.Devices[0]
				if first["mac"] != "bc:24:11:92:65:fe" || first["hostname"] != "NAS" || first["active"] != true || first["mitm_override"] != true || first["last_seen"] != "2026-11-25T03:00:00Z" {
					t.Fatalf("unexpected first device JSON: %+v", first)
				}
				second := raw.Devices[1]
				if second["mac"] != "02:00:00:00:00:10" {
					t.Fatalf("unexpected second device MAC: %+v", second)
				}
				if _, exists := second["hostname"]; exists {
					t.Fatalf("empty hostname should be omitted: %+v", second)
				}
				if _, exists := second["last_seen"]; exists {
					t.Fatalf("zero last_seen should be omitted: %+v", second)
				}
				if val, exists := second["mitm_override"]; !exists || val != nil {
					t.Fatalf("nil mitm_override should serialize as null matching ManagedDevice: %+v", second)
				}
			}
		})
	}

	// Diagnostics nil -> 503.
	noDiag := NewHandler(Options{AdminKey: "admin"})
	if w := accessRequest(t, noDiag, http.MethodGet, "/api/devices", "Bearer admin", "", true, false); w.Code != 503 {
		t.Fatalf("nil diagnostics status = %d, want 503", w.Code)
	}
}

func TestLANCannotQueryAnyDiagnosticKind(t *testing.T) {
	store := &accessDiagnostics{}
	h := NewHandler(Options{AdminKey: "secret", Diagnostics: store, ResolveClient: func(netip.AddrPort, netip.AddrPort) (api.ClientIdentity, error) {
		return api.ClientIdentity{LinkType: "ip", IfIndex: 5}, nil
	}})
	for _, kind := range []string{"flow", "dns", "domain", "outbound", "plugins"} {
		w := sessionRequest(t, h, "POST", "/api/device/diagnostics/explain", `{"kind":"`+kind+`","compare":{"bindings":[{"ip":"203.0.113.77","domains":["other-device.example"]}]}}`, map[string]string{"X-Dae-API": "1", "Content-Type": "application/json"})
		if w.Code != 401 || store.calls != 0 {
			t.Fatalf("kind %s: %d %s", kind, w.Code, w.Body.String())
		}
	}
}
