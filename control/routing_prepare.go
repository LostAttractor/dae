/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/daeuniverse/dae/common/assets"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

type preparedRules struct {
	// Validation-only IDs for targets in inactive definitions. These never
	// enter the active matcher or kernel maps.
	validationOutbounds map[string]uint8
	apiBypass           []netip.AddrPort
	apiScoped           bool
	apiPort             uint16
	destinations        routing.DestinationRewrites
	routing             *config.Routing
	earlyRoutes         []*config_parser.RoutingRule
	lateRoutes          []*config_parser.RoutingRule
	capture             *routingCapture
}

func prepareDestinationRules(ctx context.Context, rules routing.DestinationRewrites, dirs []string) (routing.DestinationRewrites, error) {
	reader := routing.NewDatReaderOptimizer(ctx, assets.NewLocationFinder(dirs))
	result := make(routing.DestinationRewrites, 0, len(rules))
	for i, rule := range rules {
		if len(rule.To) == 0 {
			return nil, fmt.Errorf("destination rule %d: missing target", i+1)
		}
		for _, ip := range rule.To {
			if !ip.IsValid() || ip.Zone() != "" {
				return nil, fmt.Errorf("destination rule %d: invalid target IP", i+1)
			}
		}
		if len(rule.Filter) == 0 {
			return nil, fmt.Errorf("destination rule %d: missing predicate", i+1)
		}
		// Only predicate normalization applies here; rules with equal actions
		// must retain their original order, without merging equal actions.
		normalized, err := routing.ApplyRulesOptimizers([]*config_parser.RoutingRule{{AndFunctions: rule.Filter, Outbound: config_parser.Function{Name: "direct"}}}, &routing.AliasOptimizer{}, reader, &routing.DeduplicateParamsOptimizer{})
		if err != nil {
			return nil, fmt.Errorf("destination rule %d: %w", i+1, err)
		}
		rule.Filter = normalized[0].AndFunctions
		result = append(result, rule)
	}
	return result, nil
}

func prepareRoutingRules(ctx context.Context, routingConfig *config.Routing, externGeoDataDirs []string) (preparedRules, error) {
	var prepared preparedRules
	locationFinder := assets.NewLocationFinder(externGeoDataDirs)
	datReader := routing.NewDatReaderOptimizer(ctx, locationFinder)
	if err := ctx.Err(); err != nil {
		return prepared, err
	}
	var err error
	prepared.routing, err = prepareRoutingConfig(routingConfig, datReader)
	if err != nil {
		return prepared, fmt.Errorf("prepare routing rules: %w", err)
	}
	return prepared, nil
}

func (p *preparedRules) enableMITMPlan(plan plugin.Plan) {
	p.earlyRoutes = plan.EarlyRoutes
	p.lateRoutes = plan.Routes
	if len(plan.HTTP) != 0 {
		if p.capture == nil {
			p.capture = &routingCapture{}
		}
		for _, scope := range plan.HTTP {
			if scope.PreserveRoute {
				p.capture.http = append(p.capture.http, scope.Scope)
			} else {
				p.capture.requestRouting = append(p.capture.requestRouting, scope.Scope)
			}
		}
	}
}

func (p *preparedRules) enableInspectCapture() {
	if p.capture == nil {
		p.capture = &routingCapture{}
	}
	p.capture.inspect = true
}
