// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"fmt"
	"slices"

	"github.com/daeuniverse/dae/common/consts"
)

func routeRulePC(profileID uint32, pc int) string {
	return fmt.Sprintf("route_rules_p%d_i%d", profileID, pc)
}

type routeFallbackChoice struct {
	profile uint32
	match   bpfMatchSet
	ruleID  uint32
}

type routeProfileBody struct {
	profile   routingProfile
	steps     []uint32
	fallbacks []routeFallbackChoice
}

type routeProfileTarget struct {
	profile uint32
	label   string
}

func planRouteProfiles(matches []bpfMatchSet, profiles []routingProfile) ([]routeProfileBody, []routeProfileTarget, error) {
	var bodies []routeProfileBody
	targets := make([]routeProfileTarget, 0, len(profiles))
	for _, profile := range profiles {
		steps, err := routeProfileSteps(profile, len(matches))
		if err != nil {
			return nil, nil, fmt.Errorf("generate routing policy %q: %w", profile.Name, err)
		}
		fallback := matches[steps[len(steps)-1]]
		sharesFallback := canDispatchRouteFallback(matches, steps, fallback)
		i := slices.IndexFunc(bodies, func(body routeProfileBody) bool {
			return slices.Equal(body.steps, steps) ||
				sharesFallback && len(body.fallbacks) != 0 && len(body.steps) == len(steps) &&
					slices.Equal(body.steps[:len(steps)-1], steps[:len(steps)-1])
		})
		if i == -1 {
			i = len(bodies)
			bodies = append(bodies, routeProfileBody{profile: profile, steps: steps})
		}
		body := &bodies[i]
		if sharesFallback {
			body.fallbacks = append(body.fallbacks, routeFallbackChoice{profile.ID, fallback, steps[len(steps)-1]})
		}
		targets = append(targets, routeProfileTarget{profile.ID, routeRulePC(body.profile.ID, 0) + "_entry"})
	}
	return bodies, targets, nil
}

func routeProfileSteps(profile routingProfile, matchCount int) ([]uint32, error) {
	var steps []uint32
	for _, span := range profile.Spans {
		if span.Start > span.End || span.End > uint32(matchCount) {
			return nil, fmt.Errorf("invalid routing span [%d, %d)", span.Start, span.End)
		}
		if span.len() > consts.MaxMatchSetLen-len(steps) {
			return nil, fmt.Errorf("routing execution exceeds %d match sets", consts.MaxMatchSetLen)
		}
		for i := span.Start; i < span.End; i++ {
			steps = append(steps, i)
		}
	}
	if len(steps) == 0 {
		return nil, fmt.Errorf("empty routing policy")
	}
	return steps, nil
}

func canDispatchRouteFallback(matches []bpfMatchSet, steps []uint32, tail bpfMatchSet) bool {
	if consts.MatchType(tail.Type) != consts.MatchType_Fallback ||
		consts.MatchAction(tail.Action) != consts.MatchActionRoute ||
		tail.Flags&(matchFlagNot|matchFlagSkipNoalive) != 0 {
		return false
	}
	if len(steps) == 1 {
		return true
	}
	prev := consts.MatchAction(matches[steps[len(steps)-2]].Action)
	return prev != consts.MatchActionOr && prev != consts.MatchActionAnd
}
