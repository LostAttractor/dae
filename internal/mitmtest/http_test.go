// SPDX-License-Identifier: AGPL-3.0-only

package mitmtest_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/internal/mitmtest"
)

func TestHTTPConcurrentRequests(t *testing.T) {
	const clients = 4
	for _, major := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("h%d", major), func(t *testing.T) {
			arrived, release := make(chan struct{}, clients), make(chan struct{})
			f := mitmtest.NewHTTP(t, major, "example.com", netip.MustParseAddr("127.0.0.2"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				arrived <- struct{}{}
				select {
				case <-release:
					_, _ = io.WriteString(w, "loopback")
				case <-r.Context().Done():
				}
			}))
			host, err := mitm.New(mitm.Options{Authority: f.Authority, UpstreamTLSConfig: &tls.Config{RootCAs: f.Roots}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = host.Close() })
			client := f.Client(t, host, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan error, clients)
			fetch := func() error {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
				if err != nil {
					return err
				}
				resp, err := client.Do(req)
				if err != nil {
					return err
				}
				defer resp.Body.Close()
				if err := f.CheckResponse(resp); err != nil {
					return err
				}
				got, err := io.ReadAll(resp.Body)
				if err != nil || resp.StatusCode != http.StatusOK || string(got) != "loopback" {
					return fmt.Errorf("unexpected response: %s %q (%v)", resp.Status, got, err)
				}
				return nil
			}
			for range clients {
				go func() { done <- fetch() }()
			}
			for i := range clients {
				select {
				case <-arrived:
				case err := <-done:
					t.Fatalf("request finished before the upstream gate opened: %v", err)
				case <-ctx.Done():
					t.Fatalf("only %d requests reached the upstream concurrently", i)
				}
			}
			close(release)
			for range clients {
				if err := <-done; err != nil {
					t.Error(err)
				}
			}
		})
	}
}
