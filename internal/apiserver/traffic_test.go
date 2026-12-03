// SPDX-License-Identifier: AGPL-3.0-only

package apiserver

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
)

func trafficSeriesRequest(t *testing.T, h http.Handler, path, body, auth string, local bool) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(http.MethodPost, "https://192.0.2.1:9080"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(http.MethodPost, "https://192.0.2.1:9080"+path, nil)
	}
	req.RemoteAddr = "192.0.2.2:45000"
	var addr net.Addr = &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 9080}
	if local {
		addr = &net.UnixAddr{Net: "unix", Name: "dae.sock"}
	}
	req = req.WithContext(context.WithValue(t.Context(), http.LocalAddrContextKey, addr))
	req.Header.Set("X-Dae-API", "1")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestTrafficSeriesAuthorizationAndValidation(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var gotWindow string
	handler := NewHandler(Options{
		UserKey:           "user",
		AdminKey:          "admin",
		AllowLANAnonymous: false,
		ResolveClient:     verifiedTestLAN,
		TrafficSeries: func(window string) (api.TrafficSeriesResponse, error) {
			gotWindow = window
			return api.TrafficSeriesResponse{
				Schema:      api.TrafficSeriesSchemaVersion,
				Window:      window,
				StepSeconds: 60,
				ObservedAt:  now,
				UploadBytes: 1000,
				Series:      []api.TrafficSeriesPoint{},
			}, nil
		},
	})

	// Guest without credentials is denied when AllowLANAnonymous is false.
	if w := trafficSeriesRequest(t, handler, "/api/traffic/series", `{"window":"1h"}`, "", false); w.Code != http.StatusUnauthorized {
		t.Fatalf("guest status = %d, want 401: %s", w.Code, w.Body.String())
	}

	// User key is allowed.
	w := trafficSeriesRequest(t, handler, "/api/traffic/series", `{"window":"1h"}`, "Bearer user", false)
	if w.Code != http.StatusOK || gotWindow != "1h" {
		t.Fatalf("user status = %d window=%q body=%s", w.Code, gotWindow, w.Body.String())
	}
	var resp api.TrafficSeriesResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Window != "1h" || resp.UploadBytes != 1000 {
		t.Fatalf("unexpected response: %+v", resp)
	}

	// Empty body defaults to 1m.
	w = trafficSeriesRequest(t, handler, "/api/traffic/series", "", "Bearer user", false)
	if w.Code != http.StatusOK || gotWindow != "1m" {
		t.Fatalf("empty body status = %d window=%q body=%s", w.Code, gotWindow, w.Body.String())
	}

	// Admin key and Unix socket are allowed.
	if w := trafficSeriesRequest(t, handler, "/api/traffic/series", `{"window":"24h"}`, "Bearer admin", false); w.Code != http.StatusOK || gotWindow != "24h" {
		t.Fatalf("admin status = %d window=%q", w.Code, gotWindow)
	}
	if w := trafficSeriesRequest(t, handler, "/api/traffic/series", `{"window":"15m"}`, "", true); w.Code != http.StatusOK || gotWindow != "15m" {
		t.Fatalf("unix status = %d window=%q", w.Code, gotWindow)
	}

	// Invalid window returns 400.
	if w := trafficSeriesRequest(t, handler, "/api/traffic/series", `{"window":"all"}`, "Bearer user", false); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid window status = %d, want 400: %s", w.Code, w.Body.String())
	}

	// Query parameters are rejected with 400.
	if w := trafficSeriesRequest(t, handler, "/api/traffic/series?window=1h", `{}`, "Bearer user", false); w.Code != http.StatusBadRequest {
		t.Fatalf("query param status = %d, want 400", w.Code)
	}

	// Unknown JSON member is rejected with 400.
	if w := trafficSeriesRequest(t, handler, "/api/traffic/series", `{"window":"1h","extra":true}`, "Bearer user", false); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status = %d, want 400", w.Code)
	}

	// Nil callback returns 503.
	nilHandler := NewHandler(Options{UserKey: "user"})
	if w := trafficSeriesRequest(t, nilHandler, "/api/traffic/series", `{"window":"1m"}`, "Bearer user", false); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil handler status = %d, want 503", w.Code)
	}
}

func TestDeviceTrafficSeriesScopedToVerifiedLANDevice(t *testing.T) {
	callerMAC := [6]byte{2, 0, 0, 0, 0, 0x42}
	var gotIP netip.Addr
	var gotMAC [6]byte
	var gotWindow string

	handler := NewHandler(Options{
		UserKey:           "user",
		AdminKey:          "admin",
		AllowLANAnonymous: true,
		ResolveClient: func(source, destination netip.AddrPort) (api.ClientIdentity, error) {
			return api.ClientIdentity{LinkType: "ethernet", MAC: callerMAC}, nil
		},
		DeviceTrafficSeries: func(ip netip.Addr, mac [6]byte, window string) (api.TrafficSeriesResponse, error) {
			gotIP, gotMAC, gotWindow = ip, mac, window
			return api.TrafficSeriesResponse{
				Schema:      api.TrafficSeriesSchemaVersion,
				Window:      window,
				StepSeconds: 10,
				ObservedAt:  time.Now(),
				Series:      []api.TrafficSeriesPoint{},
			}, nil
		},
	})

	// Anonymous verified LAN device is allowed and strictly scoped to its verified MAC.
	w := trafficSeriesRequest(t, handler, "/api/device/traffic/series", `{"window":"15m"}`, "", false)
	if w.Code != http.StatusOK || gotMAC != callerMAC || gotIP.String() != "192.0.2.2" || gotWindow != "15m" {
		t.Fatalf("LAN device status=%d ip=%v mac=%x window=%q body=%s", w.Code, gotIP, gotMAC, gotWindow, w.Body.String())
	}

	// Cross-device override attempt via unknown JSON field (e.g. "mac") is rejected with 400.
	if w := trafficSeriesRequest(t, handler, "/api/device/traffic/series", `{"window":"15m","mac":"02:00:00:00:00:99"}`, "", false); w.Code != http.StatusBadRequest {
		t.Fatalf("cross-device field status = %d, want 400: %s", w.Code, w.Body.String())
	}

	// Unix socket is denied on current-device endpoint (no LAN identity).
	if w := trafficSeriesRequest(t, handler, "/api/device/traffic/series", `{"window":"1m"}`, "", true); w.Code != http.StatusForbidden {
		t.Fatalf("unix device series status = %d, want 403: %s", w.Code, w.Body.String())
	}

	// Unverified LAN identity is denied even with Admin key.
	unverified := NewHandler(Options{
		AdminKey: "admin",
		ResolveClient: func(netip.AddrPort, netip.AddrPort) (api.ClientIdentity, error) {
			return api.ClientIdentity{}, errors.New("not LAN")
		},
		DeviceTrafficSeries: func(netip.Addr, [6]byte, string) (api.TrafficSeriesResponse, error) {
			t.Fatal("unverified caller reached DeviceTrafficSeries")
			return api.TrafficSeriesResponse{}, nil
		},
	})
	if w := trafficSeriesRequest(t, unverified, "/api/device/traffic/series", `{"window":"1m"}`, "Bearer admin", false); w.Code != http.StatusForbidden {
		t.Fatalf("unverified admin status = %d, want 403", w.Code)
	}

	// Guest denied when AllowLANAnonymous is false.
	noAnon := NewHandler(Options{
		UserKey:           "user",
		AllowLANAnonymous: false,
		ResolveClient:     verifiedTestLAN,
		DeviceTrafficSeries: func(netip.Addr, [6]byte, string) (api.TrafficSeriesResponse, error) {
			return api.TrafficSeriesResponse{}, nil
		},
	})
	if w := trafficSeriesRequest(t, noAnon, "/api/device/traffic/series", `{"window":"1m"}`, "", false); w.Code != http.StatusUnauthorized {
		t.Fatalf("guest device series status = %d, want 401", w.Code)
	}

	// Invalid window returns 400.
	if w := trafficSeriesRequest(t, handler, "/api/device/traffic/series", `{"window":"bad"}`, "", false); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid window status = %d, want 400", w.Code)
	}

	// Nil DeviceTrafficSeries callback returns 503.
	nilDev := NewHandler(Options{AllowLANAnonymous: true, ResolveClient: verifiedTestLAN})
	if w := trafficSeriesRequest(t, nilDev, "/api/device/traffic/series", `{"window":"1m"}`, "", false); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil device handler status = %d, want 503", w.Code)
	}
}
