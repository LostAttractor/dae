// SPDX-License-Identifier: AGPL-3.0-only

package plugin

import (
	"strings"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

// DomainRule constructs a routing rule matching one or more domain patterns
// (e.g. "suffix:example.com", "full:ads.example.com", "keyword:track") targeting outbound.
func DomainRule(outbound string, patterns ...string) *config_parser.RoutingRule {
	params := make([]*config_parser.Param, 0, len(patterns))
	for _, pattern := range patterns {
		if key, val, ok := strings.Cut(pattern, ":"); ok {
			params = append(params, &config_parser.Param{Key: key, Val: val})
		} else {
			params = append(params, &config_parser.Param{Val: pattern})
		}
	}
	return FunctionRule(outbound, &config_parser.Function{Name: "domain", Params: params})
}

// FunctionRule constructs a routing rule combining predicate functions with AND
// and targeting outbound.
func FunctionRule(outbound string, fns ...*config_parser.Function) *config_parser.RoutingRule {
	return &config_parser.RoutingRule{
		AndFunctions: fns,
		Outbound:     config_parser.Function{Name: outbound},
	}
}
