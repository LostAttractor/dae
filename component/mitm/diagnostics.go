// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"context"
	"fmt"
	"net/url"
	"slices"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/component/plugin"
)

// ExplainHTTP reads accepted immutable plans and calls only the optional pure
// HTTPExplainer capability. A missing capability is an explicit unknown boundary.
func (h *Host) ExplainHTTP(ctx context.Context, req plugin.HTTPExplainRequest) plugin.HTTPExplanation {
	result := plugin.HTTPExplanation{Complete: true}
	if h.options.DisableHTTP {
		result.Steps = []api.ExplainStep{{ID: "http/disabled", Stage: "configuration", Expression: "HTTP interception", Status: "inactive", Match: "miss", Reason: "http_disabled"}}
		return result
	}
	host := req.Flow.Destination.IP
	if req.Flow.HTTP != nil {
		if u, err := url.Parse(req.Flow.HTTP.URL); err == nil {
			host = u.Hostname()
		}
	}
	if req.Flow.SNI != nil && *req.Flow.SNI != "" {
		host = *req.Flow.SNI
	}
	for _, instance := range h.instances {
		if ctx.Err() != nil {
			result.Complete = false
			return result
		}
		step := api.ExplainStep{ID: "http_plugin/" + instance.ID, Stage: "http_plugin", Expression: instance.Type + ":" + instance.ID, Status: "not_reached", Match: "miss", Reason: "scope_miss"}
		matched := false
		for n, scope := range instance.plan.HTTP {
			decision, allowed := scope.Scope.Decide(host, uint16(req.Flow.Destination.Port))
			matched = matched || allowed
			for i, rule := range scope.Scope {
				hit := rule.Match(host, uint16(req.Flow.Destination.Port))
				condition := api.ExplainCondition{Expression: fmt.Sprintf("scope %d: %s ports=%v exclude=%t", n, rule.Host, rule.Ports, rule.Exclude), Actual: fmt.Sprintf("%s:%d", host, req.Flow.Destination.Port), Expected: rule.Host, Match: "miss", Status: "evaluated", Reason: "host_mismatch"}
				if len(rule.Ports) != 0 && !slices.Contains(rule.Ports, uint16(req.Flow.Destination.Port)) {
					condition.Reason = "port_mismatch"
				}
				if decision >= 0 && i > decision {
					condition.Status = "supplementary"
				}
				if hit {
					condition.Match, condition.Reason = "match", "scope_match"
					if rule.Exclude {
						condition.Reason = "scope_exclusion"
					}
				}
				step.Conditions = append(step.Conditions, condition)
			}
		}
		if matched {
			step.Match, step.Reason = "match", "scope_match"
		}
		if result.Terminal {
			step.Reason = "earlier_local_response"
		} else if !result.Complete {
			step.Status, step.Reason = "conditional", "earlier_unknown_plugin"
		} else {
			step.Status = "evaluated"
		}
		result.Steps = append(result.Steps, step)
		if result.Terminal || !matched {
			continue
		}
		if implementation, ok := instance.Plugin.(plugin.HTTPExplainer); ok {
			priorComplete := result.Complete
			output := implementation.ExplainHTTP(ctx, req)
			for i := range output.Steps {
				output.Steps[i].Parent = step.ID
				output.Steps[i].ID = step.ID + "/" + output.Steps[i].ID
				if !priorComplete {
					output.Steps[i].Status = "conditional"
					output.Steps[i].Reason = "earlier_unknown_plugin: " + output.Steps[i].Reason
				}
			}
			result.Steps = append(result.Steps, output.Steps...)
			result.Complete, result.Terminal = priorComplete && output.Complete, priorComplete && output.Terminal
			if output.HTTP != nil && priorComplete && output.Complete {
				req.Flow.HTTP, result.HTTP = output.HTTP, output.HTTP
			}
		} else {
			result.Steps[len(result.Steps)-1].Status, result.Steps[len(result.Steps)-1].Reason = "unknown", "plugin_explanation_unavailable"
			result.Complete = false
		}
	}
	return result
}

// ExplainDNS evaluates DNS middleware declarations in declaration order.
func (h *Host) ExplainDNS(ctx context.Context, req plugin.DNSExplainRequest) plugin.DNSExplanation {
	result := plugin.DNSExplanation{Complete: true}
	req.Query.Chain = h.dnsChain
	upstreamSelected := false
	for _, instance := range h.instances {
		if _, ok := instance.Plugin.(plugin.DNSPlugin); !ok {
			continue
		}
		if ctx.Err() != nil {
			result.Complete = false
			return result
		}
		step := api.ExplainStep{ID: "dns_plugin/" + instance.ID, Stage: "dns_plugin", Expression: instance.Type + ":" + instance.ID, Status: "not_reached", Match: "miss", Reason: "scope_miss"}
		matched := false
		for _, scope := range instance.plan.DNS {
			if scope.MatchPacket(req.Query.DNSPacket) {
				matched = true
				break
			}
		}
		if _, known := req.Query.Question(); !known && len(instance.plan.DNS) != 0 {
			step.Match, step.Reason = "unknown", "missing_dns_question"
		} else if matched {
			step.Match, step.Reason = "match", "scope_match"
		}
		if upstreamSelected {
			step.Status, step.Reason = "not_reached", "earlier_upstream_transport"
		} else if result.Terminal {
			step.Reason = "earlier_local_response"
		} else if !result.Complete {
			step.Status, step.Reason = "conditional", "earlier_unknown_plugin"
		} else {
			step.Status = "evaluated"
		}
		result.Steps = append(result.Steps, step)
		if result.Terminal || upstreamSelected {
			continue
		}
		if step.Match == "unknown" {
			result.Complete = false
			continue
		}
		if !matched {
			continue
		}
		if implementation, ok := instance.Plugin.(plugin.DNSExplainer); ok {
			priorComplete := result.Complete
			output := implementation.ExplainDNS(ctx, req)
			for i := range output.Steps {
				output.Steps[i].Parent = step.ID
				output.Steps[i].ID = step.ID + "/" + output.Steps[i].ID
				if !priorComplete {
					output.Steps[i].Status = "conditional"
					output.Steps[i].Reason = "earlier_unknown_plugin: " + output.Steps[i].Reason
				}
			}
			result.Steps = append(result.Steps, output.Steps...)
			result.Complete, result.Terminal = priorComplete && output.Complete, priorComplete && output.Terminal
			if len(output.Dials) != 0 && priorComplete {
				result.Dials = output.Dials
				upstreamSelected = true
			}
			if priorComplete && output.Complete {
				if output.NextQuery != nil {
					req.Query = *output.NextQuery
					req.Query.Chain = h.dnsChain
				}
				if output.Response != nil {
					result.Response = output.Response
					if !output.Terminal {
						req.Query.DNSPacket = plugin.DNSMessage(output.Response)
					}
				}
			}
		} else {
			result.Steps[len(result.Steps)-1].Status, result.Steps[len(result.Steps)-1].Reason = "unknown", "plugin_explanation_unavailable"
			result.Complete = false
		}
	}
	if !result.Terminal {
		query := req.Query
		result.NextQuery = &query
	}
	return result
}

// ExplainDNSCache runs only at the raw transport boundary, after route policy.
// Like live execution it matches scopes against the actual upstream query.
func (h *Host) ExplainDNSCache(ctx context.Context, req plugin.DNSCacheExplainRequest) plugin.DNSCacheExplanation {
	result := plugin.DNSCacheExplanation{Complete: true}
	req.Query.Chain = h.dnsChain
	for _, instance := range h.dnsCaches {
		if !instance.matchesDNS(req.Query.DNSPacket) {
			if _, known := req.Query.Question(); !known && len(instance.plan.DNS) != 0 {
				result.Complete = false
				result.Steps = append(result.Steps, api.ExplainStep{ID: "dns_upstream_cache/" + instance.ID, Stage: "dns_cache", Status: "unknown", Match: "unknown", Reason: "missing_dns_question"})
			}
			continue
		}
		if ctx.Err() != nil {
			result.Complete = false
			break
		}
		explainer, ok := instance.Plugin.(plugin.DNSCacheExplainer)
		if !ok {
			result.Complete = false
			continue
		}
		output := explainer.ExplainDNSCache(ctx, req)
		for _, step := range output.Steps {
			step.ID = "dns_upstream_cache/" + instance.ID + "/" + step.ID
			result.Steps = append(result.Steps, step)
		}
		result.Complete = result.Complete && output.Complete
		if output.CacheHit && result.Complete {
			result.CacheHit = true
			break
		}
	}
	return result
}
