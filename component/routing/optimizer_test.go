/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package routing

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestMergeKeepsDisplayAndExecutionParamsSeparate(t *testing.T) {
	plain := &config_parser.Param{Val: "first"}
	expanded := &config_parser.Param{Val: "expanded"}
	external := &config_parser.Param{Key: "geosite", Val: "group"}
	last := &config_parser.Param{Val: "last"}
	rules := []*config_parser.RoutingRule{
		{AndFunctions: []*config_parser.Function{{Name: "domain", Params: []*config_parser.Param{plain}}}},
		{AndFunctions: []*config_parser.Function{{Name: "domain", Params: []*config_parser.Param{expanded}, DisplayParams: []*config_parser.Param{external}}}},
		{AndFunctions: []*config_parser.Function{{Name: "domain", Params: []*config_parser.Param{last}}}},
	}
	merged, err := new(MergeAndSortRulesOptimizer).Optimize(rules)
	if err != nil || len(merged) != 1 {
		t.Fatalf("merged %d rules: %v", len(merged), err)
	}
	f := merged[0].AndFunctions[0]
	if !slices.Equal(f.DisplayParams, []*config_parser.Param{plain, external, last}) || !slices.Equal(f.Params, []*config_parser.Param{expanded, plain, last}) {
		t.Fatalf("display %v, execution %v", f.DisplayParams, f.Params)
	}
}

func BenchmarkMergeRulesWithDisplayParams(b *testing.B) {
	const count = 4096
	params := []*config_parser.Param{{Val: "example.org"}}
	display := []*config_parser.Param{{Key: "geosite", Val: "group"}}
	rules := make([]*config_parser.RoutingRule, count)
	for i := range rules {
		rules[i] = &config_parser.RoutingRule{AndFunctions: []*config_parser.Function{{Name: "domain", Params: params}}}
	}
	first := rules[0].AndFunctions[0]
	b.ReportAllocs()
	for b.Loop() {
		first.Params, first.DisplayParams = params, display
		if _, err := new(MergeAndSortRulesOptimizer).Optimize(rules); err != nil {
			b.Fatal(err)
		}
	}
}

func TestDatReaderOptimizerHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rules := []*config_parser.RoutingRule{{
		AndFunctions: []*config_parser.Function{{Params: []*config_parser.Param{{Val: "example.com"}}}},
	}}
	_, err := NewDatReaderOptimizer(ctx, nil).Optimize(rules)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Optimize error = %v, want context cancellation", err)
	}
}
