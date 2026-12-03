// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"reflect"
	"testing"

	"github.com/daeuniverse/dae/internal/testutil"
)

// Keep the host wire contract aligned with its editable OpenAPI documents.
func TestOpenAPIMatchesWireTypes(t *testing.T) {
	schemas := testutil.LoadSchemas(t, "../docs/api/openapi.json", "../docs/api/diagnostics.json")
	version := schemas["StatusSnapshot"].Properties["schema"].Const
	if version == nil || *version != StatusSchemaVersion {
		t.Fatal("documented status schema version does not match the wire contract")
	}
	trafficVersion := schemas["TrafficSeriesResponse"].Properties["schema"].Const
	if trafficVersion == nil || *trafficVersion != TrafficSeriesSchemaVersion {
		t.Fatal("documented traffic series schema version does not match the wire contract")
	}

	for _, typ := range []reflect.Type{reflect.TypeFor[StatusSnapshot](), reflect.TypeFor[TrafficSeriesRequest](), reflect.TypeFor[TrafficSeriesPoint](), reflect.TypeFor[TrafficSeriesResponse](), reflect.TypeFor[ResourceRefreshStatus](), reflect.TypeFor[Operation](), reflect.TypeFor[OperationRequest](), reflect.TypeFor[SelectorsResponse](), reflect.TypeFor[DeviceState](), reflect.TypeFor[DeviceStatus](), reflect.TypeFor[MITMTest](), reflect.TypeFor[MITMTestProof](), reflect.TypeFor[Session](), reflect.TypeFor[Certificate](), reflect.TypeFor[CertificateTest](), reflect.TypeFor[SelectNodeRequest](), reflect.TypeFor[ProbeRequest](), reflect.TypeFor[ProbeResponse](), reflect.TypeFor[SetMITMRequest]()} {
		schemas.Check(t, typ)
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[ExplainRequest](), reflect.TypeFor[ExplainResponse](), reflect.TypeFor[DeviceContext](), reflect.TypeFor[ClientGroups](), reflect.TypeFor[KnownDevice](), reflect.TypeFor[KnownDevices](), reflect.TypeFor[ManagedDevice](), reflect.TypeFor[ClientImpactRequest](), reflect.TypeFor[ClientImpact]()} {
		schemas.Check(t, typ)
	}
	schemas.Check(t, reflect.TypeFor[SessionContext]())
}
