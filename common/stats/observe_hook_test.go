// SPDX-License-Identifier: AGPL-3.0-only

package stats

import (
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common"
	"github.com/prometheus/client_golang/prometheus"
)

func TestTrafficRollupIncludesKernelAndUserspaceRates(t *testing.T) {
	base := time.Unix(1700000000, 0)
	store := newStoreAt(base)

	proxyPath := Path{NodeID: "node-1", Outbound: "proxy", Dialer: "hk-01", Network: common.NetworkTCP4}
	directPath := Path{Outbound: "direct", Dialer: "direct", Network: common.NetworkTCP4}

	cProxy := store.OpenConnection(proxyPath, false)
	cDirect := store.OpenConnection(directPath, false)
	cProxy.RecordUpload(1000)
	cProxy.RecordDownload(2000)
	cDirect.RecordUpload(500)
	cDirect.RecordDownload(1500)

	kernel := [common.NetworkTypeCount]api.TrafficCounters{
		common.NetworkTCP4: {UploadBytes: 500, DownloadBytes: 2500},
	}
	store.sampleTrafficAt(base.Add(5*time.Second), &kernel)

	series, err := store.TrafficSeries("15m", base.Add(5*time.Second))
	if err != nil || len(series.Series) != 1 {
		t.Fatalf("traffic rollup = %+v, %v", series, err)
	}
	got := series.Series[0]
	if got.ProxyUploadBPS != 200 || got.ProxyDownloadBPS != 400 {
		t.Fatalf("proxy rates = (%d, %d), want (200, 400)", got.ProxyUploadBPS, got.ProxyDownloadBPS)
	}
	// Direct includes userspace direct (100/300) + kernel direct (100/500) = 200/800.
	if got.DirectUploadBPS != 200 || got.DirectDownloadBPS != 800 {
		t.Fatalf("direct rates = (%d, %d), want (200, 800)", got.DirectUploadBPS, got.DirectDownloadBPS)
	}
	if got.UploadBPS != 400 || got.DownloadBPS != 1200 {
		t.Fatalf("total rates = (%d, %d), want (400, 1200)", got.UploadBPS, got.DownloadBPS)
	}
	if got.ActiveConnections != 2 {
		t.Fatalf("active connections = %d, want 2", got.ActiveConnections)
	}

	_ = cProxy.Close()
	_ = cDirect.Close()
}

func TestRecordGeoTrafficExportsBoundedISOPrometheusMetrics(t *testing.T) {
	store := newStoreAt(time.Now())
	store.RecordGeoTraffic("us", 100, 250)
	store.RecordGeoTraffic("US", 50, 100)
	store.RecordGeoTraffic("JP", 40, 80)
	// Non-ISO labels must be rejected to keep Prometheus cardinality bounded.
	store.RecordGeoTraffic("CLOUDFLARE", 999, 999)
	store.RecordGeoTraffic("1.1.1.1", 999, 999)
	store.RecordGeoTraffic("aa:bb:cc:dd:ee:ff", 999, 999)
	store.RecordGeoTraffic("", 999, 999)

	registry := prometheus.NewRegistry()
	registry.MustRegister(store)
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, fam := range families {
		if fam.GetName() != "dae_geo_traffic_bytes_total" {
			continue
		}
		for _, m := range fam.GetMetric() {
			var cc, dir string
			for _, l := range m.GetLabel() {
				switch l.GetName() {
				case "country":
					cc = l.GetValue()
				case "direction":
					dir = l.GetValue()
				}
			}
			got[cc+":"+dir] = m.GetCounter().GetValue()
		}
	}
	if len(got) != 4 {
		t.Fatalf("exported %d geo series, want 4: %+v", len(got), got)
	}
	if got["US:upload"] != 150 || got["US:download"] != 350 || got["JP:upload"] != 40 || got["JP:download"] != 80 {
		t.Fatalf("unexpected geo metric values: %+v", got)
	}
}
