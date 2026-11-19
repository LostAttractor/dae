/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package routing

import (
	"fmt"
	"strconv"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/config_parser"
	log "github.com/sirupsen/logrus"
)

type DomainSet struct {
	Key       consts.RoutingDomainKey
	RuleIndex int
	Domains   []string
}

type Outbound struct {
	Name string
	Mark uint32
	// SkipWhileNoalive makes the rule conditional on the target outbound
	// group's connectivity: if the group is unavailable, the rule is treated
	// as not hit and routing falls through to the next rule.
	SkipWhileNoalive bool
}

// ForEachLogicalOr resolves all but the final value to the logical-OR target.
func (o *Outbound) ForEachLogicalOr[T, ID any](values []T, resolve func(string) (ID, error), visit func(T, ID) error) error {
	for i, value := range values {
		name := consts.OutboundLogicalOr.String()
		if i == len(values)-1 {
			name = o.Name
		}
		id, err := resolve(name)
		if err != nil {
			return err
		}
		if err := visit(value, id); err != nil {
			return err
		}
	}
	return nil
}

type RulesBuilder struct {
	parsers map[string]FunctionParser
}

func NewRulesBuilder() *RulesBuilder {
	return &RulesBuilder{
		parsers: make(map[string]FunctionParser),
	}
}

func (b *RulesBuilder) RegisterFunctionParser(funcName string, parser FunctionParser) {
	b.parsers[funcName] = parser
}

func (b *RulesBuilder) Apply(rules []*config_parser.RoutingRule) error {
	for _, rule := range rules {
		if err := b.ApplyRule(rule, false); err != nil {
			return err
		}
	}
	return nil
}

func (b *RulesBuilder) ApplyRule(rule *config_parser.RoutingRule, defaultSkipWhileNoalive bool) error {
	log.WithField("rule", rule.String(true, false, false)).Trace("Compiling routing rule")
	outbound, err := parseOutbound(&rule.Outbound, defaultSkipWhileNoalive)
	if err != nil {
		return err
	}
	return b.ApplyPredicate(rule.AndFunctions, outbound)
}

// ApplyPredicate shares predicate parsing and logical edges with non-routing
// programs. The caller owns the terminal action; no target name is parsed here.
func (b *RulesBuilder) ApplyPredicate(functions []*config_parser.Function, outbound *Outbound) error {
	if len(functions) == 0 {
		return fmt.Errorf("empty predicate")
	}
	// rule is like: domain(suffix: baidu.com) && dport(443) -> proxy
	for iFunc, f := range functions {
		if f == nil || len(f.Params) == 0 {
			return fmt.Errorf("predicate functions require arguments")
		}
		// f is like: domain(suffix: baidu.com)
		functionParser, ok := b.parsers[f.Name]
		if !ok {
			return fmt.Errorf("unknown function: %v", f.Name)
		}
		if f.Name == consts.Function_Client && len(f.Params) != 1 {
			return fmt.Errorf("client requires exactly one set name")
		}
		paramValueGroups, keyOrder := groupParamValuesByKey(f.Params)
		for jMatchSet, key := range keyOrder {
			paramValueGroup := paramValueGroups[key]
			overrideOutbound := *outbound
			if jMatchSet < len(keyOrder)-1 {
				overrideOutbound.Name = consts.OutboundLogicalOr.String()
			} else if iFunc < len(functions)-1 {
				overrideOutbound.Name = consts.OutboundLogicalAnd.String()
			}

			{
				// Debug
				symNot := ""
				if f.Not {
					symNot = "!"
				}
				log.Tracef("\t%v%v(%v) -> %v", symNot, f.Name, key, overrideOutbound.Name)
			}

			if err := functionParser(f, key, paramValueGroup, &overrideOutbound); err != nil {
				return fmt.Errorf("failed to parse '%v': %w", f.String(false, false, false), err)
			}
		}
	}
	return nil
}

func groupParamValuesByKey(params []*config_parser.Param) (keyToValues map[string][]string, keyOrder []string) {
	groups := make(map[string][]string)
	for _, param := range params {
		if _, ok := groups[param.Key]; !ok {
			keyOrder = append(keyOrder, param.Key)
		}
		groups[param.Key] = append(groups[param.Key], param.Val)
	}
	return groups, keyOrder
}

func ParseOutbound(rawOutbound *config_parser.Function) (*Outbound, error) {
	return parseOutbound(rawOutbound, false)
}

func parseOutbound(rawOutbound *config_parser.Function, defaultSkipWhileNoalive bool) (outbound *Outbound, err error) {
	outbound = &Outbound{Name: rawOutbound.Name, SkipWhileNoalive: defaultSkipWhileNoalive}
	for _, p := range rawOutbound.Params {
		switch p.Key {
		case consts.OutboundParam_Mark:
			var _mark uint64
			_mark, err = strconv.ParseUint(p.Val, 0, 32)
			if err != nil {
				return nil, fmt.Errorf("failed to parse mark: %v", err)
			}
			outbound.Mark = uint32(_mark)
		case consts.OutboundParam_SkipWhileNoalive:
			skip, parseErr := strconv.ParseBool(p.Val)
			if parseErr != nil {
				return nil, fmt.Errorf("failed to parse %v: %v", consts.OutboundParam_SkipWhileNoalive, parseErr)
			}
			outbound.SkipWhileNoalive = skip
		case "":
			if p.Val != consts.OutboundParam_SkipWhileNoalive {
				return nil, fmt.Errorf("unknown outbound param: %v", p.Val)
			}
			outbound.SkipWhileNoalive = true
		default:
			return nil, fmt.Errorf("unknown outbound param key: %v", p.Key)
		}
	}
	return outbound, nil
}
