// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/daeuniverse/dae/component/plugin"
	log "github.com/sirupsen/logrus"
)

func TestRouteLogDomainSuffixes(t *testing.T) {
	names := routeLogNames{suffixes: []string{"example", "home.example", "2.1"}}
	for host, want := range map[string]string{
		"NAS.Home.Example.": "NAS", "a.b.HOME.example": "a.b",
		"nothome.example": "nothome", "someexample.": "someexample",
		"home.example.": "home.example", "example": "example",
		"other.net.": "other.net", "192.0.2.1": "192.0.2.1",
		"nas\\.home.example": "nas\\.home", "2001:db8::1": "2001:db8::1",
		"fe80::1%vlan.example.": "fe80::1%vlan.example.",
	} {
		if got := names.shortName(host); got != want {
			t.Errorf("shortName(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestRouteLogDestination(t *testing.T) {
	dst := netip.MustParseAddrPort("192.0.2.1:443")
	names := routeLogNames{suffixes: []string{"lan"}}
	for _, test := range []struct {
		name                                   string
		target                                 routeLogTarget
		destination, original, origin, sniffed string
	}{
		{"IP only", routeLogTarget{}, dst.String(), "", "", ""},
		{"blocked with SNI", routeLogTarget{sniffed: "www.lan"}, "www:443", dst.String(), "sniffed", ""},
		{"dial by IP", routeLogTarget{dial: dst.String(), sniffed: "www.lan"}, "www:443", dst.String(), "sniffed", ""},
		{"mapped IP", routeLogTarget{dial: "[::ffff:192.0.2.1]:443"}, dst.String(), "", "", ""},
		{"sniffed IP", routeLogTarget{sniffed: "192.0.2.1"}, dst.String(), "", "", ""},
		{"different sniffed IP", routeLogTarget{sniffed: "192.0.2.5"}, dst.String(), "", "", "192.0.2.5"},
		{"dial by name", routeLogTarget{dial: "WWW.lan.:8443", sniffed: "www.lan"}, "WWW:8443", dst.String(), "", ""},
		{"DNAT", routeLogTarget{dial: "[2001:db8::2]:8443", sniffed: "www.lan"}, "[2001:db8::2]:8443", dst.String(), "", "www"},
		{"rewritten port", routeLogTarget{dial: "192.0.2.1:8443", sniffed: "www.lan"}, "192.0.2.1:8443", dst.String(), "", "www"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fields := log.Fields{}
			test.target.addFields(fields, &names, dst)
			for k, want := range map[string]string{"destination": test.destination, "destination_ip": test.original, "destination_name_source": test.origin, "sniffed": test.sniffed} {
				if got, ok := fields[k]; ok != (want != "") || ok && got != want {
					t.Errorf("%s = %v, want %q", k, got, want)
				}
			}
		})
	}
}

func TestLANRouteLogHostnames(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hook := mitmClientLogHook(t)
		src := netip.MustParseAddrPort("192.0.2.4:50000")
		dst := netip.MustParseAddrPort("198.51.100.5:443")
		reply := make(chan []string)
		var queries []string
		c := &ControlPlane{ctx: t.Context()}
		c.logNames.Store(&routeLogNames{lan: newLANLogNames(c.ctx, func(ctx context.Context, addr string) ([]string, error) {
			queries = append(queries, addr)
			select {
			case names := <-reply:
				return names, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})})
		defer c.SetRouteLogNames(false, nil)
		check := func(origin plugin.SourceOrigin, want string) {
			t.Helper()
			c.logBlocked(src, dst, "", "tcp4", &routingResult{SourceOrigin: uint8(origin)}, new(routeBlocked))
			fields := hook.LastEntry().Data
			var ip any
			if want == "" {
				want = src.String()
			} else {
				ip = src.String()
			}
			if fields["source"] != want || fields["source_ip"] != ip {
				t.Fatalf("source label for origin %v: %v, want %q", origin, fields, want)
			}
		}
		check(plugin.SourceLocal, "")
		check(plugin.SourceUnknown, "")
		synctest.Wait()
		if len(queries) != 0 {
			t.Fatal("non-LAN traffic triggered a lookup")
		}
		check(plugin.SourceLAN, "")
		synctest.Wait()
		for range 10 {
			check(plugin.SourceLAN, "")
		}
		reply <- []string{"laptop.lan."}
		synctest.Wait()
		check(plugin.SourceLAN, "laptop.lan:50000")
		c.SetRouteLogNames(true, []string{"lan"})
		check(plugin.SourceLAN, "laptop:50000")
		check(plugin.SourceLocal, "")
		if len(queries) != 1 || queries[0] != src.Addr().String() {
			t.Fatalf("duplicate or incorrect lookups: %v", queries)
		}

		time.Sleep(time.Minute)
		check(plugin.SourceLAN, "")
		synctest.Wait()
		time.Sleep(time.Second) // Let the unanswered lookup time out.
		synctest.Wait()
		check(plugin.SourceLAN, "")
		synctest.Wait()
		if len(queries) != 2 {
			t.Fatalf("missing negative cache after timeout: %v", queries)
		}
		time.Sleep(time.Minute)
		check(plugin.SourceLAN, "")
		synctest.Wait()
		c.SetRouteLogNames(false, nil) // Cancels and joins the blocked lookup.
		check(plugin.SourceLAN, "")
		if len(queries) != 3 || c.logNames.Load().lan != nil {
			t.Fatal("disabling lookups retained a worker or retried DNS")
		}
	})
}
