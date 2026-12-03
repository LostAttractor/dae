// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/internal/testutil"
)

func TestObserveGeoCoordinatePairs(t *testing.T) {
	for _, tc := range []struct {
		lat, lon float64
	}{{0, 37.5}, {51.48, 0}, {1, 2}, {0, 0}} {
		for _, obj := range []struct {
			value    any
			lat, lon string
		}{
			{GeoLocation{Latitude: tc.lat, Longitude: tc.lon}, "latitude", "longitude"},
			{ObserveTrafficArc{ViaLat: tc.lat, ViaLon: tc.lon}, "via_lat", "via_lon"},
		} {
			data, err := jsonv2.Marshal(obj.value)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]any
			if err := json.Unmarshal(data, &fields); err != nil {
				t.Fatal(err)
			}
			if tc.lat == 0 && tc.lon == 0 {
				if fields[obj.lat] != nil || fields[obj.lon] != nil {
					t.Errorf("%T: unknown coordinates in %s", obj.value, data)
				}
			} else if fields[obj.lat] != tc.lat || fields[obj.lon] != tc.lon {
				t.Errorf("%T: missing or incorrect (%v, %v) in %s", obj.value, tc.lat, tc.lon, data)
			}
		}
	}
}

func TestObserveOpenAPIMatchesWireTypes(t *testing.T) {
	schemas := testutil.LoadSchemas(t, "../docs/api/openapi.json", "../docs/api/diagnostics.json", "../docs/api/observe.json")

	for _, name := range []string{
		"FlowQueryResponse",
		"FlowDetailResponse",
		"FlowExplainResponse",
		"ObserveStatsResponse",
		"TopologyResponse",
		"L7ExchangeDetail",
		"L7QueryResponse",
		"L7BodyResponse",
		"DNSQueryResponse",
		"InspectStatus",
		"KeylogStatus",
		"ObserveCapabilities",
		"FlowClearResponse",
	} {
		version := schemas[name].Properties["schema"].Const
		if version == nil || *version != ObserveSchemaVersion {
			t.Errorf("%s.schema const does not match ObserveSchemaVersion (%d)", name, ObserveSchemaVersion)
		}
	}

	types := []reflect.Type{
		reflect.TypeFor[GeoLocation](),
		reflect.TypeFor[NodeGeo](),
		reflect.TypeFor[FlowRuleAttribution](),
		reflect.TypeFor[FlowRuleSelector](),
		reflect.TypeFor[FlowRecord](),
		reflect.TypeFor[FlowFilterExclude](),
		reflect.TypeFor[FlowFilter](),
		reflect.TypeFor[FlowQueryRequest](),
		reflect.TypeFor[FlowQueryResponse](),
		reflect.TypeFor[DNSAnswerRecord](),
		reflect.TypeFor[DNSQueryRecord](),
		reflect.TypeFor[DomainEvidenceRecord](),
		reflect.TypeFor[FlowNetworkContext](),
		reflect.TypeFor[FlowKeylogSummary](),
		reflect.TypeFor[DNSFilter](),
		reflect.TypeFor[DNSQueryRequest](),
		reflect.TypeFor[DNSQueryResponse](),
		reflect.TypeFor[FlowDetailResponse](),
		reflect.TypeFor[ObserveStreamRequest](),
		reflect.TypeFor[ObserveStreamEvent](),
		reflect.TypeFor[FlowExplainRequest](),
		reflect.TypeFor[FlowExplainResponse](),
		reflect.TypeFor[ObserveStatsRequest](),
		reflect.TypeFor[ObserveSeriesPoint](),
		reflect.TypeFor[ObserveStatsSummary](),
		reflect.TypeFor[ObserveDNSSummary](),
		reflect.TypeFor[ObserveGeoTarget](),
		reflect.TypeFor[ObserveGeoCityStat](),
		reflect.TypeFor[ObserveGeoStat](),
		reflect.TypeFor[ObserveTrafficArc](),
		reflect.TypeFor[ObserveTopEntry](),
		reflect.TypeFor[ObserveGlobalBytes](),
		reflect.TypeFor[ObserveStatsResponse](),
		reflect.TypeFor[TopologyRequest](),
		reflect.TypeFor[TopologyPort](),
		reflect.TypeFor[TopologyInterface](),
		reflect.TypeFor[InboundProbeSummary](),
		reflect.TypeFor[TopologyNode](),
		reflect.TypeFor[TopologyEdge](),
		reflect.TypeFor[TopologyResponse](),
		reflect.TypeFor[L7Timings](),
		reflect.TypeFor[L7Header](),
		reflect.TypeFor[L7HeaderDiff](),
		reflect.TypeFor[L7PluginStep](),
		reflect.TypeFor[L7WSFrame](),
		reflect.TypeFor[L7GRPCInfo](),
		reflect.TypeFor[L7Upstream](),
		reflect.TypeFor[L7ClientInfo](),
		reflect.TypeFor[L7Exchange](),
		reflect.TypeFor[L7ExchangeDetail](),
		reflect.TypeFor[L7Filter](),
		reflect.TypeFor[L7QueryRequest](),
		reflect.TypeFor[L7QueryResponse](),
		reflect.TypeFor[L7BodyPayload](),
		reflect.TypeFor[L7BodyResponse](),
		reflect.TypeFor[InspectConfig](),
		reflect.TypeFor[InspectUpdateRequest](),
		reflect.TypeFor[InspectStatus](),
		reflect.TypeFor[KeylogStatus](),
		reflect.TypeFor[KeylogUpdateRequest](),
		reflect.TypeFor[KeylogExportRequest](),
		reflect.TypeFor[KeylogStreamRequest](),
		reflect.TypeFor[KeylogStreamEvent](),
		reflect.TypeFor[FlowClearResponse](),
		reflect.TypeFor[FlowExportRequest](),
		reflect.TypeFor[L7ExportRequest](),
		reflect.TypeFor[ObserveGeoIPCapability](),
		reflect.TypeFor[ObserveCapabilities](),
		reflect.TypeFor[ObserveSettingsRequest](),
	}
	schemas.Check(t, types...)
}

func TestObserveOpenAPIRoutesAreAdminOnlyAndWired(t *testing.T) {
	type operation struct {
		Access     string             `json:"x-dae-access"`
		Security   []map[string][]any `json:"security"`
		Parameters []map[string]any   `json:"parameters"`
		Responses  map[string]struct {
			Content map[string]any `json:"content"`
		} `json:"responses"`
	}
	var observeDoc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	rawObserve, err := os.ReadFile("../docs/api/observe.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawObserve, &observeDoc); err != nil {
		t.Fatal(err)
	}

	var rootDoc struct {
		Paths map[string]struct {
			Ref string `json:"$ref"`
		} `json:"paths"`
	}
	rawRoot, err := os.ReadFile("../docs/api/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawRoot, &rootDoc); err != nil {
		t.Fatal(err)
	}

	if len(observeDoc.Paths) == 0 {
		t.Fatal("observe.json defines no paths")
	}

	for path, methods := range observeDoc.Paths {
		if strings.HasPrefix(path, "/api/device/observe") {
			t.Errorf("unexpected device observe endpoint %s: all observability APIs must be admin-only", path)
		}
		if !strings.HasPrefix(path, "/api/moon/") {
			t.Errorf("unexpected observe path prefix %s", path)
		}
		rootEntry, ok := rootDoc.Paths[path]
		if !ok || !strings.HasPrefix(rootEntry.Ref, "./observe.json#/paths/") {
			t.Errorf("path %s is not wired via $ref in docs/api/openapi.json", path)
		}
		for method, rawOp := range methods {
			if method == "parameters" {
				continue
			}
			var op operation
			if err := json.Unmarshal(rawOp, &op); err != nil {
				t.Fatalf("%s %s: %v", method, path, err)
			}
			if op.Access != "admin" {
				t.Errorf("%s %s: x-dae-access = %q, want admin", method, path, op.Access)
			}
			for _, sec := range op.Security {
				if len(sec) == 0 {
					t.Errorf("%s %s: anonymous security entry is forbidden on admin-only observe endpoints", method, path)
				}
			}
			for _, param := range op.Parameters {
				if in, _ := param["in"].(string); in == "query" {
					t.Errorf("%s %s: URL query parameter forbidden", method, path)
				}
			}
			if path == "/api/moon/stream" || path == "/api/moon/keylog/stream" {
				if method != "post" {
					t.Errorf("%s must use POST, got %s", path, method)
				}
				if _, ok := op.Responses["200"].Content["text/event-stream"]; !ok {
					t.Errorf("POST %s must declare text/event-stream response", path)
				}
			}
		}
	}
}
