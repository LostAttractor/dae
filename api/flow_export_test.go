// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"encoding/csv"
	"testing"
)

func TestWriteFlowRecordsCSVProtectsTextCells(t *testing.T) {
	var output bytes.Buffer
	flows := []FlowRecord{{
		ID: "flow-17", Hostname: "  +router", NodeName: "＠edge", ProcessName: "\tworker",
		Error: `unexpected response, "host" missing`, DurationMS: -3, DialMS: -1.25,
	}}
	if err := WriteFlowRecords(t.Context(), &output, flows, "csv"); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&output).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("CSV rows = %v, error = %v", rows, err)
	}
	fields := make(map[string]string, len(rows[0]))
	for i, column := range rows[0] {
		fields[column] = rows[1][i]
	}
	for column, want := range map[string]string{
		"id": "flow-17", "hostname": "'  +router", "node_name": "'＠edge", "process_name": "'\tworker",
		"error": flows[0].Error, "duration_ms": "-3", "dial_ms": "-1.25",
	} {
		if got := fields[column]; got != want {
			t.Errorf("%s = %q, want %q", column, got, want)
		}
	}
}
