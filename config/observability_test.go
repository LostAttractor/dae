// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"reflect"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestObservabilityDefaultsAndRoundTrip(t *testing.T) {
	for _, snippet := range []string{"", "observability {}"} {
		conf := parseConfig(t, "global {}\n"+snippet+"\nrouting { fallback: direct }")
		want := DefaultObservability()
		if !reflect.DeepEqual(conf.Observability, want) {
			t.Fatalf("snippet %q: observability = %+v, want %+v", snippet, conf.Observability, want)
		}
		if conf.Observability.FlowHistorySize != 0 {
			t.Fatalf("snippet %q: flow_history_size = %d, want 0", snippet, conf.Observability.FlowHistorySize)
		}
		if !conf.Observability.Enabled {
			t.Fatal("Moon must be enabled by default")
		}
		if conf.Observability.Keylog.Enabled {
			t.Fatal("keylog must be disabled by default")
		}
		if !conf.Observability.KernelFlowEvents {
			t.Fatal("kernel flow events must be available to subscribers by default")
		}
		if !conf.Observability.GeoIP.AutoDiscover {
			t.Fatal("geoip.auto_discover must default to true")
		}
	}

	conf := parseConfig(t, `
global {}
observability {
	enabled: false
	geoip {
		mmdb: '/var/lib/dae/GeoLite2-City.mmdb'
		asn_mmdb: '/var/lib/dae/GeoLite2-ASN.mmdb'
		auto_discover: false
	}
	flow_history_size: 8192
	kernel_flow_events: false
	keylog {
		enabled: true
		legs: mitm_downstream, proxy_outbound, dns_upstream
		file: '/var/cache/dae/keylog/sslkeylog.log'
		max_file_mb: 64
		max_backups: 4
		max_age_days: 7
		ring_capacity: 2048
	}
}
routing { fallback: direct }
`)
	o := conf.Observability
	if o.GeoIP.MMDB != "/var/lib/dae/GeoLite2-City.mmdb" || o.GeoIP.ASNMMDB != "/var/lib/dae/GeoLite2-ASN.mmdb" || o.GeoIP.AutoDiscover {
		t.Fatalf("unexpected geoip config: %+v", o.GeoIP)
	}
	if o.Enabled || o.FlowHistorySize != 8192 || o.KernelFlowEvents {
		t.Fatalf("unexpected observability fields: %+v", o)
	}
	wantLegs := []string{"mitm_downstream", "proxy_outbound", "dns_upstream"}
	if !o.Keylog.Enabled || !reflect.DeepEqual(o.Keylog.Legs, wantLegs) || o.Keylog.MaxFileMB != 64 || o.Keylog.MaxBackups != 4 || o.Keylog.MaxAgeDays != 7 || o.Keylog.RingCapacity != 2048 {
		t.Fatalf("unexpected keylog config: %+v", o.Keylog)
	}

	raw, err := conf.Marshal(2)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip := parseConfig(t, string(raw))
	if !reflect.DeepEqual(conf.Observability, roundTrip.Observability) {
		t.Fatalf("observability changed after round trip:\nbefore: %+v\nafter:  %+v\n%s", conf.Observability, roundTrip.Observability, raw)
	}

	// Explicit flow_history_size: 0 enables pure live-stream mode and round-trips cleanly.
	zeroConf := parseConfig(t, "global {}\nobservability { flow_history_size: 0 }\nrouting { fallback: direct }")
	if zeroConf.Observability.FlowHistorySize != 0 {
		t.Fatalf("explicit flow_history_size: 0 parsed as %d, want 0", zeroConf.Observability.FlowHistorySize)
	}
	zeroRaw, err := zeroConf.Marshal(2)
	if err != nil {
		t.Fatal(err)
	}
	zeroRoundTrip := parseConfig(t, string(zeroRaw))
	if zeroRoundTrip.Observability.FlowHistorySize != 0 {
		t.Fatalf("explicit flow_history_size: 0 changed after round trip: %d\n%s", zeroRoundTrip.Observability.FlowHistorySize, zeroRaw)
	}
}

func TestObservabilityRejectsInvalid(t *testing.T) {
	for _, body := range []string{
		`observability { enabled: invalid }`,
		`observability { flow_history_size: -1 }`,
		`observability { flow_history_size: 200000 }`,
		`observability { keylog { legs: invalid_leg } }`,
		`observability { keylog { max_file_mb: 0 } }`,
		`observability { keylog { max_file_mb: 2048 } }`,
		`observability { keylog { max_backups: -1 } }`,
		`observability { keylog { max_backups: 64 } }`,
		`observability { keylog { max_age_days: -1 } }`,
		`observability { keylog { max_age_days: 400 } }`,
		`observability { keylog { ring_capacity: -1 } }`,
		`observability { keylog { ring_capacity: 100000 } }`,
		`observability { unknown: true }`,
	} {
		t.Run(body, func(t *testing.T) {
			sections, err := config_parser.Parse("global {}\n" + body + "\nrouting { fallback: direct }")
			if err == nil {
				_, err = New(sections)
			}
			if err == nil {
				t.Fatalf("accepted invalid observability config: %s", body)
			}
		})
	}
}

func TestMITMInspectDefaultsScopeAndRoundTrip(t *testing.T) {
	for _, snippet := range []string{"", "mitm {}", "mitm { inspect {} }"} {
		conf := parseConfig(t, "global {}\n"+snippet+"\nrouting { fallback: direct }")
		want := DefaultMITMInspect()
		if !reflect.DeepEqual(conf.MITM.Inspect, want) {
			t.Fatalf("snippet %q: inspect = %+v, want %+v", snippet, conf.MITM.Inspect, want)
		}
		if conf.MITM.Inspect.Enabled || conf.MITM.Inspect.CaptureBody || !conf.MITM.Inspect.RedactHeaders || conf.MITM.Inspect.MaxBodyBytes != DefaultMITMInspectMaxBodyBytes {
			t.Fatalf("unsafe default inspect settings: %+v", conf.MITM.Inspect)
		}
	}

	conf := parseConfig(t, `
global {}
mitm {
	enabled: true
	client_source_address: 'all'
	inspect {
		enabled: true
		host: '*.example.com', '!secret.example.com', 'api.test:8443', '192.0.2.5', '2001:db8::1', '[2001:db8::2]:9443'
		ports: 80, 443, 8080
		capture_body: true
		max_body_bytes: 131072
		redact_headers: false
	}
}
routing { fallback: direct }
`)
	ins := conf.MITM.Inspect
	if !ins.Enabled || !ins.CaptureBody || ins.RedactHeaders || ins.MaxBodyBytes != 131072 {
		t.Fatalf("unexpected mitm.inspect: %+v", ins)
	}
	if !reflect.DeepEqual(conf.EffectiveMITMInspect(), ins) {
		t.Fatal("Moon must honor the configured inspection policy by default")
	}
	conf.Observability.Enabled = false
	if conf.EffectiveMITMInspect().Enabled {
		t.Fatal("L7 inspection must be inactive when Moon is off")
	}
	scope, err := ins.Scope()
	if err != nil {
		t.Fatal(err)
	}
	if !scope.Match("app.example.com", 443) || !scope.Match("app.example.com", 8080) || scope.Match("app.example.com", 9000) {
		t.Fatalf("wildcard host/port matching failed: %+v", scope)
	}
	if scope.Match("secret.example.com", 443) {
		// Note: *.example.com comes before !secret.example.com so first match wins; test reverse order below.
	}
	if !scope.Match("api.test", 8443) || scope.Match("api.test", 443) {
		t.Fatalf("explicit port rule failed: %+v", scope)
	}
	if !scope.Match("192.0.2.5", 443) || !scope.Match("2001:db8::1", 80) || !scope.Match("2001:db8::2", 9443) || scope.Match("2001:db8::2", 443) {
		t.Fatalf("IP literal matching failed: %+v", scope)
	}

	// Verify exclusion ordering (first matching rule wins).
	exclScope, err := ParseInspectScope([]string{"!secret.example.com", "*.example.com"}, []uint16{443})
	if err != nil {
		t.Fatal(err)
	}
	if exclScope.Match("secret.example.com", 443) || !exclScope.Match("public.example.com", 443) {
		t.Fatalf("exclusion ordering failed: %+v", exclScope)
	}

	raw, err := conf.Marshal(2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "inspect {") {
		t.Fatalf("marshaled config omitted inspect block:\n%s", raw)
	}
	roundTrip := parseConfig(t, string(raw))
	if !reflect.DeepEqual(conf.MITM, roundTrip.MITM) {
		t.Fatalf("mitm changed after round trip:\nbefore: %+v\nafter:  %+v\n%s", conf.MITM, roundTrip.MITM, raw)
	}
}

func TestMITMInspectRejectsInvalid(t *testing.T) {
	for _, body := range []string{
		`mitm { inspect { max_body_bytes: 0 } }`,
		`mitm { inspect { max_body_bytes: -1 } }`,
		`mitm { inspect { max_body_bytes: 4194305 } }`,
		`mitm { inspect { ports: 0 } }`,
		`mitm { inspect { host: '' } }`,
		`mitm { inspect { host: '!' } }`,
		`mitm { inspect { host: 'example.com:0' } }`,
		`mitm { inspect { host: 'example.com:70000' } }`,
		`mitm { inspect { host: 'bad/host' } }`,
		`mitm { inspect { unknown: true } }`,
	} {
		t.Run(body, func(t *testing.T) {
			sections, err := config_parser.Parse("global {}\n" + body + "\nrouting { fallback: direct }")
			if err == nil {
				_, err = New(sections)
			}
			if err == nil {
				t.Fatalf("accepted invalid mitm.inspect config: %s", body)
			}
		})
	}
}
