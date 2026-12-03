// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"context"
	"encoding/csv"
	json "encoding/json/v2"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/keylog"
)

func TestObserveFilterNewPredicatesAndDSL(t *testing.T) {
	now := time.Now().UTC()
	okFlow := &api.FlowRecord{
		ID:            "1",
		FlowID:        1,
		State:         "closed",
		Datapath:      "userspace",
		Verdict:       "proxy",
		Protocol:      "tcp",
		Domain:        "ok.example.com",
		UploadBytes:   100,
		DownloadBytes: 200,
		DurationMS:    50,
		CloseReason:   "eof",
		StartedAt:     now.Add(-time.Second),
		UpdatedAt:     now,
		Rule:          &api.FlowRuleAttribution{Expression: "domain(suffix:example.com)", Policy: "proxy"},
	}
	errFlow := &api.FlowRecord{
		ID:            "2",
		FlowID:        2,
		State:         "closed",
		Datapath:      "userspace",
		Verdict:       "proxy",
		Protocol:      "tcp",
		Domain:        "fail.example.com",
		UploadBytes:   2048,
		DownloadBytes: 4096,
		DurationMS:    1200,
		CloseReason:   "dial_failed",
		Error:         "dial tcp: i/o timeout",
		HasKeylog:     true,
		StartedAt:     now.Add(-2 * time.Second),
		UpdatedAt:     now,
		Rule:          &api.FlowRuleAttribution{Expression: "domain(suffix:fail.example.com)", Policy: "fallback"},
	}

	cases := []struct {
		name      string
		filter    api.FlowFilter
		wantOK    bool
		wantError bool
	}{
		{
			name:      "has_error true",
			filter:    api.FlowFilter{HasError: new(true)},
			wantOK:    false,
			wantError: true,
		},
		{
			name:      "has_error false",
			filter:    api.FlowFilter{HasError: new(false)},
			wantOK:    true,
			wantError: false,
		},
		{
			name:      "has_keylog true",
			filter:    api.FlowFilter{HasKeylog: new(true)},
			wantOK:    false,
			wantError: true,
		},
		{
			name:      "close_reasons include",
			filter:    api.FlowFilter{CloseReasons: []string{"dial_failed"}},
			wantOK:    false,
			wantError: true,
		},
		{
			name:      "close_reasons exclude",
			filter:    api.FlowFilter{Exclude: &api.FlowFilterExclude{CloseReasons: []string{"dial_failed"}}},
			wantOK:    true,
			wantError: false,
		},
		{
			name:      "min_bytes and min_duration_ms",
			filter:    api.FlowFilter{MinBytes: 1024, MinDurationMS: 500},
			wantOK:    false,
			wantError: true,
		},
		{
			name:      "dsl error and keylog and close_reason",
			filter:    api.FlowFilter{Expr: `error() && keylog() && close_reason(dial_failed)`},
			wantOK:    false,
			wantError: true,
		},
		{
			name:      "dsl negated error and rule and policy",
			filter:    api.FlowFilter{Expr: `!error() && rule(example.com) && policy(proxy)`},
			wantOK:    true,
			wantError: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			compiled, err := CompileFlowFilter(tc.filter)
			if err != nil {
				t.Fatalf("CompileFlowFilter: %v", err)
			}
			if got := compiled.MatchAt(okFlow, now); got != tc.wantOK {
				t.Fatalf("okFlow match = %v, want %v", got, tc.wantOK)
			}
			if got := compiled.MatchAt(errFlow, now); got != tc.wantError {
				t.Fatalf("errFlow match = %v, want %v", got, tc.wantError)
			}
		})
	}
}

func TestObserveStreamFlowBatchCoalescing(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 64})
	defer h.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	ch, err := h.Subscribe(ctx, api.ObserveStreamRequest{
		Channels: []string{"flows"},
		BatchMS:  40,
		Filter:   api.FlowFilter{ActiveOnly: true},
	}, "")
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	// Open and update the same flow multiple times within one 40ms batch window.
	id1 := h.OpenUserspaceFlow(api.FlowRecord{
		Verdict:  "proxy",
		Protocol: "tcp",
		SourceIP: "192.0.2.10",
		DestIP:   "198.51.100.1",
		DestPort: 443,
		Domain:   "batch.example.com",
	})
	h.UpdateUserspaceFlow(id1, 100, 200, nil)
	h.UpdateUserspaceFlow(id1, 500, 900, nil)

	// Wait for coalesced flow_batch containing the latest counters.
	var batch api.ObserveStreamEvent
	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-ch:
			if ev.Type == "flow_batch" {
				batch = ev
				goto gotBatch
			}
		case <-deadline:
			t.Fatal("timed out waiting for flow_batch")
		}
	}
gotBatch:
	if len(batch.Flows) != 1 {
		t.Fatalf("batch.Flows len = %d, want 1 (coalesced): %+v", len(batch.Flows), batch.Flows)
	}
	if batch.Flows[0].FlowID != id1 || batch.Flows[0].UploadBytes != 500 || batch.Flows[0].DownloadBytes != 900 {
		t.Fatalf("unexpected coalesced flow: %+v", batch.Flows[0])
	}

	// Closing flow makes it stop matching ActiveOnly filter -> appears in RemovedFlowIDs.
	h.CloseUserspaceFlow(id1, 500, 900, "eof")
	deadline = time.After(2 * time.Second)
	for {
		select {
		case ev := <-ch:
			if ev.Type == "flow_batch" && len(ev.RemovedFlowIDs) > 0 {
				if ev.RemovedFlowIDs[0] != strconv.FormatUint(id1, 10) {
					t.Fatalf("RemovedFlowIDs = %v, want [%d]", ev.RemovedFlowIDs, id1)
				}
				return
			}
		case <-deadline:
			t.Fatal("timed out waiting for flow_batch removal")
		}
	}
}

func TestObserveClearFlowsAndClearL7(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{
		FlowHistorySize: 64,
		L7Store:         NewObserveL7Store(ObserveL7StoreConfig{MaxExchanges: 32}),
		DNSStore:        NewObserveDNSStore(ObserveDNSStoreConfig{MaxRecords: 32}),
	})
	defer h.Close()

	activeID := h.OpenUserspaceFlow(api.FlowRecord{Verdict: "proxy", Protocol: "tcp", SourceIP: "192.0.2.1", DestIP: "198.51.100.1", DestPort: 443})
	closedID := h.OpenUserspaceFlow(api.FlowRecord{Verdict: "proxy", Protocol: "tcp", SourceIP: "192.0.2.1", DestIP: "198.51.100.2", DestPort: 443})
	h.CloseUserspaceFlow(closedID, 10, 20, "eof")
	h.RecordDNSQuery(api.DNSQueryRecord{QName: "clear.example.com", QType: "A", RCode: "NOERROR"}, nil)
	h.RecordL7Exchange(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{FlowID: activeID, Kind: "http", Method: "GET", URL: "https://clear.example.com/", Host: "clear.example.com", Status: 200},
		},
	})

	cleared, err := h.ClearFlows(t.Context())
	if err != nil {
		t.Fatalf("ClearFlows: %v", err)
	}
	if cleared.ClearedFlows != 1 || cleared.ClearedDNS != 1 {
		t.Fatalf("ClearFlows = %+v, want cleared_flows=1 cleared_dns=1", cleared)
	}
	// Active flow remains; closed history & DNS are gone.
	flowsResp, err := h.QueryFlows(t.Context(), api.FlowQueryRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if flowsResp.Total != 1 || flowsResp.Flows[0].FlowID != activeID {
		t.Fatalf("flows after clear = %+v, want only active flow %d", flowsResp.Flows, activeID)
	}
	dnsResp, err := h.QueryDNS(t.Context(), api.DNSQueryRequest{})
	if err != nil || dnsResp.Total != 0 {
		t.Fatalf("DNS after clear = %+v, err=%v", dnsResp, err)
	}

	if _, err := h.ClearL7(t.Context()); err != nil {
		t.Fatalf("ClearL7: %v", err)
	}
	l7Resp, err := h.QueryL7(t.Context(), api.L7QueryRequest{})
	if err != nil || l7Resp.Total != 0 {
		t.Fatalf("L7 after clear = %+v, err=%v", l7Resp, err)
	}
}

func TestObserveExportFlowsAndL7(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{
		FlowHistorySize: 64,
		L7Store:         NewObserveL7Store(ObserveL7StoreConfig{MaxExchanges: 32}),
	})
	defer h.Close()

	fid := h.OpenUserspaceFlow(api.FlowRecord{
		Verdict:    "proxy",
		Protocol:   "tcp",
		SourceIP:   "192.0.2.10",
		DestIP:     "198.51.100.10",
		DestPort:   443,
		Domain:     "export.example.com",
		DialMS:     12.5,
		TLSVersion: "TLS 1.3",
		TLSCipher:  "TLS_AES_128_GCM_SHA256",
		Rule:       &api.FlowRuleAttribution{Expression: "domain(export.example.com)", Policy: "proxy"},
	})
	h.CloseUserspaceFlowWithError(fid, 128, 256, "error", "upstream reset")

	h.RecordL7Exchange(ObserveL7RecordInput{
		Detail: api.L7ExchangeDetail{
			Exchange: api.L7Exchange{
				FlowID:          fid,
				StartedAt:       time.Now().UTC(),
				Scheme:          "https",
				Protocol:        "HTTP/2.0",
				Kind:            "http",
				Method:          "POST",
				URL:             "https://export.example.com/api?k=v",
				Host:            "export.example.com",
				Path:            "/api?k=v",
				Status:          201,
				Outcome:         "ok",
				ContentType:     "application/json",
				DurationMS:      42.5,
				RequestBytes:    12,
				ResponseBytes:   15,
				HasRequestBody:  true,
				HasResponseBody: true,
				Upstream:        &api.L7Upstream{Outbound: "proxy", Dialer: "hk-1"},
			},
			RequestHeaders:  []api.L7Header{{Name: "Content-Type", Value: "application/json"}},
			ResponseHeaders: []api.L7Header{{Name: "Content-Type", Value: "application/json"}},
			Timings:         api.L7Timings{DialMS: 10, TLSMS: 12, TTFBMS: 15, TransferMS: 5.5},
		},
		RequestBody:  &ObserveL7BodyInput{Data: []byte(`{"hi":"dae"}`), ContentType: "application/json", RawBytes: 12},
		ResponseBody: &ObserveL7BodyInput{Data: []byte(`{"status":"ok"}`), ContentType: "application/json", RawBytes: 15},
	})

	// Flow JSONL export.
	data, ct, fn, err := h.ExportFlows(t.Context(), api.FlowExportRequest{Format: "jsonl"})
	if err != nil {
		t.Fatalf("ExportFlows jsonl: %v", err)
	}
	if !strings.HasPrefix(ct, "application/x-ndjson") || fn != "dae-flows.jsonl" {
		t.Fatalf("unexpected jsonl meta: ct=%q fn=%q", ct, fn)
	}
	var decoded api.FlowRecord
	if err := json.Unmarshal(bytes.TrimSpace(data), &decoded); err != nil {
		t.Fatalf("decode flow jsonl: %v (%s)", err, data)
	}
	if decoded.FlowID != fid || decoded.DialMS != 12.5 || decoded.Error != "upstream reset" || decoded.TLSVersion != "TLS 1.3" {
		t.Fatalf("unexpected exported flow: %+v", decoded)
	}

	// Flow CSV export.
	csvData, ct, fn, err := h.ExportFlows(t.Context(), api.FlowExportRequest{Format: "csv"})
	if err != nil {
		t.Fatalf("ExportFlows csv: %v", err)
	}
	if !strings.HasPrefix(ct, "text/csv") || fn != "dae-flows.csv" {
		t.Fatalf("unexpected csv meta: ct=%q fn=%q", ct, fn)
	}
	rows, err := csv.NewReader(bytes.NewReader(csvData)).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("csv rows = %d, err=%v", len(rows), err)
	}

	t.Run("flow output budget", func(t *testing.T) {
		before := exportFlowsMaxOutputBytes
		t.Cleanup(func() { exportFlowsMaxOutputBytes = before })
		for format, size := range map[string]int{"csv": len(csvData), "jsonl": len(data)} {
			exportFlowsMaxOutputBytes = int64(size - 1)
			got, _, _, err := h.ExportFlows(t.Context(), api.FlowExportRequest{Format: format})
			if len(got) != 0 || !errors.Is(err, ErrObserveInvalid) {
				t.Fatalf("%s: got %d bytes, err %v", format, len(got), err)
			}
		}
	})

	// L7 HAR 1.2 export with bodies.
	harData, ct, fn, err := h.ExportL7(t.Context(), api.L7ExportRequest{Format: "har", IncludeBodies: true})
	if err != nil {
		t.Fatalf("ExportL7 har: %v", err)
	}
	if !strings.HasPrefix(ct, "application/json") || fn != "dae-capture.har" {
		t.Fatalf("unexpected har meta: ct=%q fn=%q", ct, fn)
	}
	var har struct {
		Log struct {
			Version string `json:"version"`
			Entries []struct {
				Request struct {
					Method   string `json:"method"`
					PostData *struct {
						Text string `json:"text"`
					} `json:"postData"`
				} `json:"request"`
				Response struct {
					Status  int `json:"status"`
					Content struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"response"`
				Dae struct {
					RequestBody *api.L7BodyPayload `json:"request_body"`
				} `json:"_dae"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(harData, &har); err != nil {
		t.Fatalf("decode HAR: %v", err)
	}
	if har.Log.Version != "1.2" || len(har.Log.Entries) != 1 || har.Log.Entries[0].Response.Status != 201 ||
		har.Log.Entries[0].Request.PostData == nil || har.Log.Entries[0].Request.PostData.Text != `{"hi":"dae"}` ||
		har.Log.Entries[0].Response.Content.Text != `{"status":"ok"}` || har.Log.Entries[0].Dae.RequestBody != nil {
		t.Fatalf("unexpected HAR archive: %+v", har)
	}

	t.Run("HAR binary request", func(t *testing.T) {
		ex := h.L7Store.Record(ObserveL7RecordInput{
			Detail:      api.L7ExchangeDetail{Exchange: api.L7Exchange{HasRequestBody: true, RequestBytes: 2}},
			RequestBody: &ObserveL7BodyInput{Data: []byte{0, 0xff}, RawBytes: 2, ContentType: "application/octet-stream"},
		})
		data, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{ExchangeIDs: []string{ex.ID}, IncludeBodies: true})
		if err != nil {
			t.Fatal(err)
		}
		har.Log.Entries = nil
		if err := json.Unmarshal(data, &har); err != nil || len(har.Log.Entries) != 1 {
			t.Fatalf("decode HAR: %s, %v", data, err)
		}
		entry := har.Log.Entries[0]
		body := entry.Dae.RequestBody
		if entry.Request.PostData != nil || body == nil || body.Encoding != "base64" || body.Data != "AP8=" || body.ContentType != "application/octet-stream" {
			t.Fatalf("unexpected binary request: %s", data)
		}
	})

	// L7 JSONL export.
	l7NDJSON, ct, fn, err := h.ExportL7(t.Context(), api.L7ExportRequest{Format: "jsonl"})
	if err != nil {
		t.Fatalf("ExportL7 jsonl: %v", err)
	}
	if !strings.HasPrefix(ct, "application/x-ndjson") || fn != "dae-l7.jsonl" || len(bytes.TrimSpace(l7NDJSON)) == 0 {
		t.Fatalf("unexpected L7 jsonl: ct=%q fn=%q len=%d", ct, fn, len(l7NDJSON))
	}

	// Invalid format -> ErrObserveInvalid.
	if _, _, _, err := h.ExportFlows(t.Context(), api.FlowExportRequest{Format: "xml"}); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("ExportFlows invalid format err = %v, want ErrObserveInvalid", err)
	}
	if _, _, _, err := h.ExportL7(t.Context(), api.L7ExportRequest{Format: "pcap"}); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("ExportL7 invalid format err = %v, want ErrObserveInvalid", err)
	}
}

func TestKeylogStatusStreamsKeepFileCountersWithoutErrorDetails(t *testing.T) {
	status := keylog.Status{FileDropped: 4, FileErrors: 2, LastError: "open /local/keys.log: failed"}
	explicit := keylogStatusToAPI(status)
	if explicit.LastError != status.LastError {
		t.Fatalf("explicit status lost error details: %+v", explicit)
	}
	stream := convertKeylogStreamEvent(keylog.StreamEvent{Type: keylog.StreamEventStatus, Status: &status}).KeylogStatus
	if stream == nil || stream.FileDroppedTotal != 4 || stream.FileErrorsTotal != 2 || stream.LastError == "" || stream.LastError == explicit.LastError {
		t.Fatalf("stream status has incorrect counters or error message: %+v", stream)
	}
	summary := keylogStatusForStream(explicit)
	if !keylogStatusEqual(summary, *stream) {
		t.Fatal("stream status messages differ")
	}
	summary.FileDroppedTotal++
	if keylogStatusEqual(summary, *stream) {
		t.Fatal("increased file drop count did not change stream status")
	}
}

func TestObserveSubscribeKeylogLiveAndResume(t *testing.T) {
	mgr, err := keylog.NewManager(keylog.Config{
		Enabled:      true,
		Legs:         keylog.LegProxyOutbound,
		RingCapacity: 64,
	})
	if err != nil {
		t.Fatalf("keylog.NewManager: %v", err)
	}
	defer mgr.Close()

	h := NewObserveHub(ObserveHubOptions{Keylog: mgr})
	defer h.Close()

	w := mgr.ConnWriter(keylog.LegProxyOutbound, keylog.ConnMeta{FlowID: 10, Host: "a.example.com"})
	_, _ = w.Write([]byte("CLIENT_RANDOM 0101010101010101010101010101010101010101010101010101010101010101 aaaa\n"))

	ctx, cancel := context.WithCancel(t.Context())
	ch, err := h.SubscribeKeylog(ctx, api.KeylogStreamRequest{Legs: []string{"proxy_outbound"}}, "")
	if err != nil {
		t.Fatalf("SubscribeKeylog: %v", err)
	}
	statusEv := <-ch
	if statusEv.Type != "keylog_status" || statusEv.KeylogStatus == nil || !statusEv.KeylogStatus.Enabled {
		t.Fatalf("unexpected initial keylog_status event: %+v", statusEv)
	}
	ev1 := <-ch
	if ev1.Type != "keylog" || ev1.Host != "a.example.com" || ev1.FlowID != 10 || ev1.Seq == 0 {
		t.Fatalf("unexpected backfill event: %+v", ev1)
	}

	// Live write arrives on open stream.
	w2 := mgr.ConnWriter(keylog.LegProxyOutbound, keylog.ConnMeta{FlowID: 11, Host: "b.example.com"})
	_, _ = w2.Write([]byte("CLIENT_RANDOM 0202020202020202020202020202020202020202020202020202020202020202 bbbb\n"))
	ev2 := <-ch
	if ev2.Type != "keylog" || ev2.Host != "b.example.com" || ev2.Seq <= ev1.Seq {
		t.Fatalf("unexpected live event: %+v", ev2)
	}
	cancel()
	for range ch {
	}

	// Write a 3rd key while disconnected, then resume from ev2.Seq.
	w3 := mgr.ConnWriter(keylog.LegProxyOutbound, keylog.ConnMeta{FlowID: 12, Host: "c.example.com"})
	_, _ = w3.Write([]byte("CLIENT_RANDOM 0303030303030303030303030303030303030303030303030303030303030303 cccc\n"))

	ctx2, cancel2 := context.WithCancel(t.Context())
	defer cancel2()
	ch2, err := h.SubscribeKeylog(ctx2, api.KeylogStreamRequest{}, keylog.FormatCursor(ev2.Epoch, ev2.Seq))
	if err != nil {
		t.Fatalf("SubscribeKeylog resume: %v", err)
	}
	statusEv2 := <-ch2
	if statusEv2.Type != "keylog_status" {
		t.Fatalf("unexpected resume keylog_status event: %+v", statusEv2)
	}
	ev3 := <-ch2
	if ev3.Type != "keylog" || ev3.Host != "c.example.com" || ev3.Seq <= ev2.Seq || ev3.Epoch != mgr.Epoch() {
		t.Fatalf("unexpected resumed event: %+v", ev3)
	}

	// Invalid Last-Event-ID (including epochless numeric cursor) & invalid leg return ErrObserveInvalid.
	if _, err := h.SubscribeKeylog(t.Context(), api.KeylogStreamRequest{}, "not-a-number"); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("invalid Last-Event-ID err = %v, want ErrObserveInvalid", err)
	}
	if _, err := h.SubscribeKeylog(t.Context(), api.KeylogStreamRequest{}, "123"); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("epochless Last-Event-ID err = %v, want ErrObserveInvalid", err)
	}
	if _, err := h.SubscribeKeylog(t.Context(), api.KeylogStreamRequest{Legs: []string{"bogus"}}, ""); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("invalid leg err = %v, want ErrObserveInvalid", err)
	}
}

func TestObserveStatsAttributionAndTopologyHealth(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{
		FlowHistorySize: 64,
		DNSStore:        NewObserveDNSStore(ObserveDNSStoreConfig{MaxRecords: 32}),
	})
	defer h.Close()

	h.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		Generation: 3,
		NodeHealth: func() map[string]ObserveNodeHealth {
			return map[string]ObserveNodeHealth{
				"out:group:proxy": {Health: "healthy", LatencyMS: 38.5},
				"out:node:hk-1":   {Health: "healthy", LatencyMS: 24.0},
			}
		},
	})

	// Record DNS queries (one cached NOERROR, one NXDOMAIN error).
	h.RecordDNSQuery(api.DNSQueryRecord{
		Timestamp:  time.Now().UTC(),
		QName:      "api.example.com",
		QType:      "A",
		RCode:      "NOERROR",
		Upstream:   "udp://1.1.1.1:53",
		DurationMS: 14,
		CacheHit:   true,
	}, map[netip.Addr]uint32{netip.MustParseAddr("198.51.100.1"): 60})
	h.RecordDNSQuery(api.DNSQueryRecord{
		Timestamp:  time.Now().UTC(),
		QName:      "missing.example.com",
		QType:      "A",
		RCode:      "NXDOMAIN",
		Upstream:   "udp://1.1.1.1:53",
		DurationMS: 26,
	}, nil)

	// Record a healthy MITM flow + a failed userspace dial flow.
	fid := h.OpenUserspaceFlow(api.FlowRecord{
		Verdict:  "proxy",
		Outbound: "proxy",
		NodeName: "hk-1",
		MITM:     true,
		Protocol: "tcp",
		SourceIP: "192.0.2.10",
		DestIP:   "198.51.100.1",
		DestPort: 443,
		Domain:   "api.example.com",
		DialMS:   24.0,
		Rule:     &api.FlowRuleAttribution{Expression: "domain(suffix:example.com)", Policy: "proxy"},
	})
	h.CloseUserspaceFlow(fid, 1000, 2000, "eof")
	h.recordFailedUserspaceFlow(api.FlowRecord{
		Verdict:     "proxy",
		Outbound:    "proxy",
		Protocol:    "tcp",
		SourceIP:    "192.0.2.10",
		DestIP:      "198.51.100.2",
		DestPort:    443,
		Domain:      "bad.example.com",
		DialMS:      50.0,
		CloseReason: "dial_failed",
		Error:       "connection refused",
		Rule:        &api.FlowRuleAttribution{Expression: "domain(suffix:example.com)", Policy: "proxy"},
	}, nil)

	h.Aggregator.trafficSeriesFn = func(_ string, now time.Time) (api.TrafficSeriesResponse, error) {
		return api.TrafficSeriesResponse{Series: []api.TrafficSeriesPoint{
			{Timestamp: now.Add(-api.TrafficHistoryInterval)}, {Timestamp: now},
		}}, nil
	}
	stats, err := h.Stats(t.Context(), api.ObserveStatsRequest{Window: "1m"})
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	var seriesErrors uint64
	for _, point := range stats.Series {
		seriesErrors += point.ErrorFlows
	}
	if seriesErrors != 1 {
		t.Fatalf("series error flows = %d, want 1", seriesErrors)
	}
	if stats.Summary.ErrorFlows != 1 {
		t.Fatalf("Summary.ErrorFlows = %d, want 1", stats.Summary.ErrorFlows)
	}
	if stats.Summary.MITMUploadBytes != 1000 || stats.Summary.MITMDownloadBytes != 2000 {
		t.Fatalf("MITM bytes = (%d, %d), want (1000, 2000)", stats.Summary.MITMUploadBytes, stats.Summary.MITMDownloadBytes)
	}
	if stats.Summary.AvgDialMS <= 0 {
		t.Fatalf("Summary.AvgDialMS = %v, want > 0", stats.Summary.AvgDialMS)
	}
	if len(stats.TopRules) == 0 || stats.TopRules[0].Label != "domain(suffix:example.com)" || stats.TopRules[0].Sublabel != "proxy" || stats.TopRules[0].Flows != 2 {
		t.Fatalf("unexpected TopRules: %+v", stats.TopRules)
	}
	if stats.DNS == nil || stats.DNS.Queries != 2 || stats.DNS.Errors != 1 || stats.DNS.CacheHits != 1 || stats.DNS.ByRCode["NXDOMAIN"] != 1 {
		t.Fatalf("unexpected DNS summary: %+v", stats.DNS)
	}

	topo, err := h.Topology(t.Context(), api.TopologyRequest{Window: "1m"})
	if err != nil {
		t.Fatalf("Topology: %v", err)
	}
	var foundHealthyNode, foundLatencyEdge bool
	for _, n := range topo.Nodes {
		if n.ID == "out:group:proxy" && n.Health == "healthy" {
			foundHealthyNode = true
		}
	}
	for _, e := range topo.Edges {
		if e.Target == "out:group:proxy" && e.LatencyMS > 0 {
			foundLatencyEdge = true
		}
	}
	if !foundHealthyNode || !foundLatencyEdge {
		t.Fatalf("topology health=%v latencyEdge=%v nodes=%+v edges=%+v", foundHealthyNode, foundLatencyEdge, topo.Nodes, topo.Edges)
	}
}

func TestObserveUpdateInspectIncremental(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{})
	defer h.Close()

	cfg := api.InspectConfig{Enabled: true, Hosts: []string{"a.example.com"}}
	h.SetControlPlaneHooks(&ObserveControlPlaneHooks{
		InspectStatus: func(context.Context) (api.InspectStatus, error) {
			return api.InspectStatus{Schema: api.ObserveSchemaVersion, MITMEnabled: true, Active: cfg.Enabled, Config: cfg}, nil
		},
		UpdateInspect: func(_ context.Context, req api.InspectUpdateRequest) (api.InspectStatus, error) {
			cfg = req.Apply(cfg)
			return api.InspectStatus{Schema: api.ObserveSchemaVersion, MITMEnabled: true, Active: cfg.Enabled, Config: cfg}, nil
		},
	})

	// Empty update must return ErrObserveInvalid.
	if _, err := h.UpdateInspect(t.Context(), api.InspectUpdateRequest{}); !errors.Is(err, ErrObserveInvalid) {
		t.Fatalf("empty UpdateInspect err = %v, want ErrObserveInvalid", err)
	}

	// Incremental add_hosts without enabled preserves Enabled=true.
	st, err := h.UpdateInspect(t.Context(), api.InspectUpdateRequest{AddHosts: []string{"b.example.com"}})
	if err != nil {
		t.Fatalf("UpdateInspect add_hosts: %v", err)
	}
	if !st.Config.Enabled || len(st.Config.Hosts) != 2 {
		t.Fatalf("unexpected inspect status after add_hosts: %+v", st.Config)
	}

	// Incremental remove_hosts removes a.example.com.
	st, err = h.UpdateInspect(t.Context(), api.InspectUpdateRequest{RemoveHosts: []string{"a.example.com"}})
	if err != nil {
		t.Fatalf("UpdateInspect remove_hosts: %v", err)
	}
	if len(st.Config.Hosts) != 1 || st.Config.Hosts[0] != "b.example.com" {
		t.Fatalf("unexpected inspect status after remove_hosts: %+v", st.Config)
	}
}

func TestObserveHostnamePreservedAcrossMACAndIPv6Flows(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 64})
	defer h.Close()

	const mac = "30:c5:99:55:14:84"
	// 1. IPv4 flow arrives with resolved hostname.
	h.OpenUserspaceFlow(api.FlowRecord{
		Origin:   "lan",
		Verdict:  "direct",
		Protocol: "tcp",
		SourceIP: "10.0.0.42",
		MAC:      mac,
		Hostname: "CADesktop",
		DestIP:   "198.51.100.1",
		DestPort: 443,
	})
	// 2. Subsequent IPv6 flow for the same MAC lacks DHCP hostname -> must inherit "CADesktop".
	v6ID := h.OpenUserspaceFlow(api.FlowRecord{
		Origin:   "lan",
		Verdict:  "direct",
		Protocol: "udp",
		SourceIP: "240b:10:bf05:5f00::1234",
		MAC:      mac,
		Hostname: "",
		DestIP:   "2604:2dc0::1",
		DestPort: 51413,
	})
	detail, err := h.Flow(t.Context(), strconv.FormatUint(v6ID, 10))
	if err != nil {
		t.Fatalf("Flow(%d): %v", v6ID, err)
	}
	if detail.Flow.Hostname != "CADesktop" {
		t.Fatalf("IPv6 flow Hostname = %q, want CADesktop", detail.Flow.Hostname)
	}

	// 3. Direct BuildObserveTopology when an IPv6 flow (empty hostname) precedes an IPv4 flow (with hostname)
	// must still label src:dev:<mac> as "CADesktop" (never flapping to raw MAC).
	now := time.Now().UTC()
	topo, err := BuildObserveTopology(api.TopologyRequest{Window: "1m"}, []*api.FlowRecord{
		{
			ID: "1", FlowID: 1, State: "active", Origin: "lan", Verdict: "direct", Protocol: "udp",
			SourceIP: "240b:10:bf05:5f00::1234", MAC: mac, Hostname: "", DestIP: "2604:2dc0::1", DestPort: 51413,
			StartedAt: now, UpdatedAt: now,
		},
		{
			ID: "2", FlowID: 2, State: "active", Origin: "lan", Verdict: "direct", Protocol: "tcp",
			SourceIP: "10.0.0.42", MAC: mac, Hostname: "CADesktop", DestIP: "198.51.100.1", DestPort: 443,
			StartedAt: now, UpdatedAt: now,
		},
	}, nil, 1, now)
	if err != nil {
		t.Fatalf("BuildObserveTopology: %v", err)
	}
	var found bool
	for _, n := range topo.Nodes {
		if n.ID == "src:dev:"+mac {
			found = true
			if n.Label != "CADesktop" || n.Sublabel != mac {
				t.Fatalf("topology device node = {Label:%q Sublabel:%q}, want {Label:CADesktop Sublabel:%s}", n.Label, n.Sublabel, mac)
			}
		}
	}
	if !found {
		t.Fatalf("missing src:dev:%s node in %+v", mac, topo.Nodes)
	}

	// 4. Stats TopDevices must likewise prefer resolved hostname when raw-MAC flow arrives first.
	agg := NewObserveStatsAggregator(nil)
	stats, err := agg.buildStatsWithFilter(api.ObserveStatsRequest{Window: "1m"}, nil, nil, nil, nil, []*api.FlowRecord{
		{
			ID: "1", FlowID: 1, State: "active", Origin: "lan", Verdict: "direct", Protocol: "udp",
			SourceIP: "240b:10:bf05:5f00::1234", MAC: mac, Hostname: "", DestIP: "2604:2dc0::1", DestPort: 51413,
			UploadBytes: 500, StartedAt: now, UpdatedAt: now,
		},
		{
			ID: "2", FlowID: 2, State: "active", Origin: "lan", Verdict: "direct", Protocol: "tcp",
			SourceIP: "10.0.0.42", MAC: mac, Hostname: "CADesktop", DestIP: "198.51.100.1", DestPort: 443,
			UploadBytes: 100, StartedAt: now, UpdatedAt: now,
		},
	}, nil, discardedFlowHistory{}, nil, 1, now)
	if err != nil {
		t.Fatalf("buildStatsWithFilter: %v", err)
	}
	if len(stats.TopDevices) == 0 || stats.TopDevices[0].Label != "CADesktop" {
		t.Fatalf("TopDevices = %+v, want Label=CADesktop", stats.TopDevices)
	}
}

func TestObserveHighRateStreamSustainedWithoutDisconnect(t *testing.T) {
	h := NewObserveHub(ObserveHubOptions{FlowHistorySize: 0})
	defer h.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	ch, err := h.Subscribe(ctx, api.ObserveStreamRequest{
		Channels:   []string{"flows", "topology", "stats"},
		Snapshot:   true,
		BatchMS:    40,
		ThrottleMS: 250,
	}, "")
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	var (
		receivedFlows int
		sawTopology   bool
		sawStats      bool
		oversized     int
		readDone      = make(chan error, 1)
	)
	go func() {
		for ev := range ch {
			switch ev.Type {
			case "flow_batch":
				receivedFlows += len(ev.Flows)
				if len(ev.Flows) > observeBatchFrameMaxFlows {
					oversized++
				}
			case "topology":
				sawTopology = true
			case "stats":
				sawStats = true
			}
		}
		if ctx.Err() == nil {
			readDone <- errors.New("stream channel closed unexpectedly before context cancel")
			return
		}
		readDone <- nil
	}()

	// Hammer the hub concurrently with 1,500 rapid flows + updates + closes + rate expiry.
	const workers = 3
	const perWorker = 500
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range perWorker {
				fid := h.OpenUserspaceFlow(api.FlowRecord{
					Origin:   "lan",
					Verdict:  "direct",
					Protocol: "tcp",
					SourceIP: "10.0.0.10",
					MAC:      "aa:bb:cc:dd:ee:01",
					Hostname: "NAS",
					DestIP:   "198.51.100.1",
					DestPort: 443,
					Domain:   "highrate.example.com",
				})
				h.UpdateUserspaceFlow(fid, uint64(100+i), uint64(200+i), nil)
				if i%3 == 0 {
					h.CloseUserspaceFlow(fid, uint64(100+i), uint64(200+i), "eof")
				}
				if w == 0 && i%100 == 0 {
					h.expireFlowRates(time.Now().Add(time.Minute))
				}
			}
		})
	}
	wg.Wait()

	// Allow periodic batch/topology/stats ticks to flush.
	time.Sleep(350 * time.Millisecond)
	cancel()

	if err := <-readDone; err != nil {
		t.Fatal(err)
	}
	if oversized > 0 {
		t.Fatalf("observed %d flow_batch frames exceeding observeBatchFrameMaxFlows (%d)", oversized, observeBatchFrameMaxFlows)
	}
	if receivedFlows == 0 || !sawTopology || !sawStats {
		t.Fatalf("high-rate stream missing events: receivedFlows=%d sawTopology=%v sawStats=%v", receivedFlows, sawTopology, sawStats)
	}
}
