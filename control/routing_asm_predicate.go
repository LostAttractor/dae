// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"fmt"
	"maps"
	"math/bits"
	"slices"
	"strconv"
	"unsafe"

	"github.com/cilium/ebpf/asm"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/internal/routingabi"
)

const (
	routeParamsSport     = int16(unsafe.Offsetof(bpfRouteParams{}.Sport))
	routeParamsDport     = int16(unsafe.Offsetof(bpfRouteParams{}.Dport))
	routeParamsL4proto   = int16(unsafe.Offsetof(bpfRouteParams{}.L4protoType))
	routeParamsIPversion = int16(unsafe.Offsetof(bpfRouteParams{}.IpversionType))
	routeParamsDSCP      = int16(unsafe.Offsetof(bpfRouteParams{}.Dscp))
	routeParamsHasPname  = int16(unsafe.Offsetof(bpfRouteParams{}.HasPname))
	routeParamsPname     = int16(unsafe.Offsetof(bpfRouteParams{}.Pname))
	routeParamsIfindex   = int16(unsafe.Offsetof(bpfRouteParams{}.Ifindex))
	routeParamsPhysinif  = int16(unsafe.Offsetof(bpfRouteParams{}.Physinif))
	routeMatchIfindex    = int16(unsafe.Offsetof(bpfMatchSet{}.Value))
	routeDomainBump      = int16(unsafe.Offsetof(bpfDomainRouting{}.Bump))
	routeDomainRouting   = int16(unsafe.Offsetof(bpfDomainRouting{}.Routing))
)

func (e *routeAsmEmitter) predicate(match bpfMatchSet, physical uint32, label, target string, whenHit bool) error {
	kind := consts.MatchType(match.Type)
	index := binary.LittleEndian.Uint32(match.Value[:])
	equal, within := asm.JEq, asm.JLE
	miss := label + "_miss"
	if !whenHit {
		equal, within = asm.JNE, asm.JGT
		miss = target
	}
	switch kind {
	case consts.MatchType_Fallback:
		if whenHit {
			e.emit(asm.Ja.Label(target))
		}
	case consts.MatchType_Port, consts.MatchType_SourcePort:
		offset := routeParamsDport
		if kind == consts.MatchType_SourcePort {
			offset = routeParamsSport
		}
		first, last := ParsePortRange(match.Value[:])
		if first > last {
			return fmt.Errorf("invalid port range %d-%d", first, last)
		}
		e.emit(asm.LoadMem(asm.R0, asm.R6, offset, asm.Half))
		if first == last {
			e.emit(equal.Imm32(asm.R0, int32(common.Htons(first)), target))
		} else {
			e.emit(
				asm.HostTo(asm.BE, asm.R0, asm.Half),
				asm.Sub.Imm32(asm.R0, int32(first)),
				within.Imm32(asm.R0, int32(last-first), target),
			)
		}
	case consts.MatchType_L4Proto, consts.MatchType_IpVersion:
		offset := routeParamsL4proto
		if kind == consts.MatchType_IpVersion {
			offset = routeParamsIPversion
		}
		mask := int32(match.Value[0])
		e.emit(asm.LoadMem(asm.R0, asm.R6, offset, asm.Byte))
		if whenHit {
			e.emit(asm.JSet.Imm32(asm.R0, mask, target))
		} else {
			e.emit(asm.And.Imm32(asm.R0, mask), asm.JEq.Imm32(asm.R0, 0, target))
		}
	case consts.MatchType_Dscp:
		e.emit(asm.LoadMem(asm.R0, asm.R6, routeParamsDSCP, asm.Byte), equal.Imm32(asm.R0, int32(match.Value[0]), target))
	case consts.MatchType_ProcessName:
		e.emit(asm.LoadMem(asm.R0, asm.R6, routeParamsHasPname, asm.Byte), asm.JEq.Imm32(asm.R0, 0, miss))
		for i := range 4 {
			e.emit(
				asm.LoadMem(asm.R0, asm.R6, routeParamsPname+int16(i*4), asm.Word),
				asm.JNE.Imm32(asm.R0, int32(binary.NativeEndian.Uint32(match.Value[i*4:])), miss),
			)
		}
		if whenHit {
			e.emit(asm.Ja.Label(target))
			e.bind(miss)
		}
	case consts.MatchType_IfIndex:
		if physical >= consts.MaxMatchSetLen {
			return fmt.Errorf("invalid interface rule slot %d", physical)
		}
		// A hotplug update can change a compiled rule's ifindex.
		const key = -4
		e.emit(
			asm.StoreImm(asm.R10, key, int64(physical), asm.Word),
			asm.Mov.Reg(asm.R2, asm.R10),
			asm.Add.Imm(asm.R2, key),
			asm.LoadMapPtr(asm.R1, 0).WithReference("routing_map"),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, miss),
			asm.LoadMem(asm.R0, asm.R0, routeMatchIfindex, asm.Word),
			asm.JEq.Imm32(asm.R0, 0, miss),
			asm.LoadMem(asm.R1, asm.R6, routeParamsIfindex, asm.Word),
		)
		hit := target
		if !whenHit {
			hit = label + "_hit"
		}
		e.emit(
			asm.JEq.Reg32(asm.R0, asm.R1, hit),
			asm.LoadMem(asm.R1, asm.R6, routeParamsPhysinif, asm.Word),
			equal.Reg32(asm.R0, asm.R1, target),
		)
		if whenHit {
			e.bind(miss)
		} else {
			e.bind(hit)
		}
	case consts.MatchType_APIIngress:
		e.emit(asm.Mov.Reg(asm.R1, asm.R6), asm.Mov.Imm32(asm.R2, int32(index)), asm.Call.Label("route_api_ingress"))
		e.emit(equal.Imm32(asm.R0, routingabi.MATCH_HIT, target))
	case consts.MatchType_HTTPClient:
		e.emit(asm.Mov.Reg(asm.R1, asm.R6), asm.Mov.Reg(asm.R2, asm.R7), asm.Call.Label("route_http_client"))
		e.emit(equal.Imm32(asm.R0, routingabi.MATCH_HIT, target))
	case consts.MatchType_HTTPInspect:
		e.emit(asm.Mov.Reg(asm.R1, asm.R6), asm.Call.Label("route_http_inspect_gate"))
		e.emit(equal.Imm32(asm.R0, routingabi.MATCH_HIT, target))
	case consts.MatchType_Mac, consts.MatchType_IpSet, consts.MatchType_SourceIpSet:
		e.emit(
			asm.Mov.Reg(asm.R1, asm.R6),
			asm.Mov.Imm32(asm.R2, int32(kind)),
			asm.Mov.Imm32(asm.R3, int32(index)),
			asm.Call.Label("route_match_lpm"),
			asm.JSLT.Imm32(asm.R0, 0, routeRulesExit),
			equal.Imm32(asm.R0, routingabi.MATCH_HIT, target),
		)
	default:
		return fmt.Errorf("unsupported kernel match type %d", match.Type)
	}
	return nil
}

func routeDomainBit(m bpfMatchSet, physical uint32) (word, mask uint32, err error) {
	id := binary.LittleEndian.Uint32(m.Value[:])
	if id >= consts.MaxMatchSetLen {
		return 0, 0, fmt.Errorf("generate routing predicate at match set %d: invalid domain ID %d", physical, id)
	}
	return id / 32, uint32(1) << (id % 32), nil
}

func (e *routeAsmEmitter) clause(matches []bpfMatchSet, steps []uint32, label, fail string, failDistance int, domainReady bool) error {
	tail := matches[steps[len(steps)-1]]
	if consts.MatchAction(tail.Action) == consts.MatchActionAnd && tail.Mark != uint32(failDistance) {
		return fmt.Errorf("invalid AND jump at match set %d: %d", steps[len(steps)-1], tail.Mark)
	}
	var domainCount int
	for _, physical := range steps {
		if consts.MatchType(matches[physical].Type) == consts.MatchType_DomainSet {
			domainCount++
		}
	}
	pass := label + "_pass"
	hit, miss := pass, fail
	not := tail.Flags&matchFlagNot != 0
	if not {
		hit, miss = miss, hit
	}
	if domainCount == len(steps) {
		if err := e.domainClause(matches, steps, label, hit, miss, domainReady); err != nil {
			return err
		}
	} else {
		clauseHit := hit
		if domainCount > 0 && !not {
			clauseHit = label + "_hit"
		}
		for i, physical := range steps {
			match := matches[physical]
			predicateLabel := label + "_pred" + strconv.Itoa(i)
			if consts.MatchType(match.Type) == consts.MatchType_DomainSet {
				word, mask, err := routeDomainBit(match, physical)
				if err != nil {
					return err
				}
				next := predicateLabel + "_next"
				e.emit(asm.JEq.Imm(asm.R8, 0, next))
				e.domainWord(routeDomainRouting, word, mask, clauseHit)
				e.emit(
					asm.LoadMem(asm.R0, asm.R8, routeDomainBump+int16(word*4), asm.Word),
					asm.And.Imm32(asm.R0, int32(mask)),
					asm.RSh.Imm32(asm.R0, int32(bits.TrailingZeros32(mask))),
					asm.Or.Reg32(asm.R9, asm.R0),
				)
				e.bind(next)
				continue
			}
			target, whenHit := clauseHit, true
			if i+1 == len(steps) && domainCount == 0 && !not {
				target, whenHit = miss, false
			}
			if err := e.predicate(match, physical, predicateLabel, target, whenHit); err != nil {
				return fmt.Errorf("generate routing predicate at match set %d: %w", physical, err)
			}
		}
		if domainCount > 0 {
			maybe := label + "_maybe"
			e.emit(asm.JSet.Imm32(asm.R9, 1, maybe), asm.Ja.Label(miss))
			if !not {
				e.bind(clauseHit)
				e.emit(asm.And.Imm32(asm.R9, ^1), asm.Ja.Label(pass))
			}
			e.bind(maybe)
			e.emit(asm.Mov.Imm32(asm.R9, 2))
		}
	}
	if domainCount > 0 || !not && len(steps) > 1 {
		e.bind(pass)
	}
	return nil
}

func (e *routeAsmEmitter) domainWord(offset int16, word, mask uint32, label string) {
	e.emit(asm.LoadMem(asm.R0, asm.R8, offset+int16(word*4), asm.Word), asm.JSet.Imm32(asm.R0, int32(mask), label))
}

func (e *routeAsmEmitter) domainClause(matches []bpfMatchSet, steps []uint32, label, hit, miss string, domainReady bool) error {
	words := make(map[uint32]uint32)
	for _, physical := range steps {
		word, mask, err := routeDomainBit(matches[physical], physical)
		if err != nil {
			return err
		}
		words[word] |= mask
	}
	offsets := slices.Sorted(maps.Keys(words))
	maybe := label + "_maybe"
	if !domainReady {
		e.emit(asm.JEq.Imm(asm.R8, 0, miss))
	}
	// A HIT in any word dominates every MAYBE in this clause.
	for _, word := range offsets {
		e.domainWord(routeDomainRouting, word, words[word], hit)
	}
	for _, word := range offsets {
		e.domainWord(routeDomainBump, word, words[word], maybe)
	}
	e.emit(asm.Ja.Label(miss))
	e.bind(maybe)
	e.emit(asm.Mov.Imm32(asm.R9, 2))
	return nil
}
