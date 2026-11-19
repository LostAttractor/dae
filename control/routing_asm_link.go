// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

const routeRulesInstructionLimit = 1_000_000

// The verifier can inline map lookups and insert zero extensions. Use short
// jumps only for local edges, leaving headroom in their signed 16-bit offset.
const routeShortJumpSlots = 1024

func (m *RoutingMatcher) specializeRouting(ctx context.Context, spec *ebpf.CollectionSpec) error {
	body, err := compileRouteRules(m)
	if err != nil {
		return err
	}
	if err := checkRoutingReplay(ctx, body); err != nil {
		return err
	}
	body, err = linkRouteBranches(body)
	if err != nil {
		return err
	}
	return m.linkRoutingRules(spec, body)
}

func (m *RoutingMatcher) linkRoutingRules(spec *ebpf.CollectionSpec, body asm.Instructions) error {
	routingMap := spec.Maps["routing_map"]
	if routingMap == nil {
		return errors.New("classifier spec has no routing_map")
	}
	replaced := false
	for name, program := range spec.Programs {
		if !slices.Contains(program.Instructions.FunctionReferences(), "route_rules") {
			continue
		}
		linked, err := linkRouteProgram(program.Instructions, body)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if count := linked.Size() / asm.InstructionSize; count > routeRulesInstructionLimit {
			return fmt.Errorf("%s: %d BPF instructions exceed the limit of %d", name, count, routeRulesInstructionLimit)
		}
		program.Instructions = linked
		replaced = true
	}
	if !replaced {
		return errors.New("no classifier calls the route_rules BPF function")
	}
	// Only hot-pluggable interface predicates still use routing_map slots.
	slots := uint32(1)
	for _, patch := range m.interfaceRulePatches {
		if patch.matchIndex < m.routing.end {
			slots = max(slots, uint32(patch.matchIndex+1))
		}
	}
	routingMap.MaxEntries = slots
	return nil
}

// The ELF reader flattens dependencies into each classifier. Relink whole
// functions to retain their local branches and CO-RE relocations without
// leaving unreachable functions in the verifier's BTF function records.
func linkRouteProgram(original, body asm.Instructions) (asm.Instructions, error) {
	funcs := make(map[string]asm.Instructions)
	var order []string
	start := 0
	for i, ins := range original {
		if btf.FuncMetadata(&ins) == nil {
			continue
		}
		name := ins.Symbol()
		if name == "" || (i != 0 && len(order) == 0) {
			return nil, fmt.Errorf("missing BPF function symbol at instruction %d", i)
		}
		if len(order) != 0 {
			funcs[order[len(order)-1]] = original[start:i]
		}
		start = i
		order = append(order, name)
	}
	if len(order) == 0 {
		return nil, errors.New("classifier has no BTF functions")
	}
	funcs[order[len(order)-1]] = original[start:]
	stub := funcs["route_rules"]
	if len(stub) == 0 || btf.FuncMetadata(&stub[0]).Linkage != btf.GlobalFunc {
		return nil, errors.New("missing global route_rules BTF function")
	}
	if len(body) == 0 {
		return nil, errors.New("empty routing function")
	}
	entry := btf.WithFuncMetadata(body[0].WithSymbol("route_rules").WithSource(stub[0].Source()), btf.FuncMetadata(&stub[0]))
	funcs["route_rules"] = body

	live := make(map[string]bool)
	pending := []string{order[0]}
	var length int
	for len(pending) != 0 {
		last := len(pending) - 1
		name := pending[last]
		pending = pending[:last]
		if live[name] {
			continue
		}
		insns, ok := funcs[name]
		if !ok {
			return nil, fmt.Errorf("missing BPF function %q", name)
		}
		live[name] = true
		length += len(insns)
		pending = append(pending, insns.FunctionReferences()...)
	}
	linked := make(asm.Instructions, 0, length)
	for _, name := range order {
		if !live[name] {
			continue
		}
		start := len(linked)
		linked = append(linked, funcs[name]...)
		if name == "route_rules" {
			linked[start] = entry
		}
	}
	return linked, nil
}

// Rule branches form a forward-only graph. Lay out reachable instructions
// backwards so each branch has its final target distance. Short offsets are
// measured in BPF slots, and a 64-bit immediate occupies two slots.
func linkRouteBranches(insns asm.Instructions) (asm.Instructions, error) {
	if len(insns) == 0 {
		return nil, errors.New("empty routing function")
	}
	labels, err := insns.SymbolOffsets()
	if err != nil {
		return nil, err
	}
	live := make([]bool, len(insns)+1)
	live[0] = true
	for i, ins := range insns {
		if !live[i] {
			continue
		}
		op := ins.OpCode.JumpOp()
		if op != asm.InvalidJumpOp && op != asm.Exit && op != asm.Call {
			target, ok := labels[ins.Reference()]
			if !ok || target <= i {
				return nil, fmt.Errorf("invalid forward routing branch %q at instruction %d", ins.Reference(), i)
			}
			live[target] = true
		}
		if op != asm.Exit && op != asm.Ja {
			live[i+1] = true
		}
	}
	if live[len(insns)] {
		return nil, errors.New("routing function falls through its end")
	}

	reversed := make(asm.Instructions, 0, len(insns))
	distance := make([]int, len(insns))
	slots := 0
	for i := len(insns) - 1; i >= 0; i-- {
		if !live[i] {
			continue
		}
		ins := insns[i]
		op := ins.OpCode.JumpOp()
		if op != asm.InvalidJumpOp && op != asm.Call && op != asm.Exit &&
			slots-distance[labels[ins.Reference()]] > routeShortJumpSlots {
			long := asm.LongJump(ins.Reference())
			if op == asm.Ja {
				ins = long.WithSymbol(ins.Symbol())
			} else {
				// The taken edge skips the short JA and executes the long JA.
				skip := asm.Instruction{OpCode: asm.Ja.Op(asm.ImmSource), Offset: 1}
				reversed = append(reversed, long, skip)
				slots += 2
				ins = ins.WithReference("")
				ins.Offset = 1
			}
		}
		reversed = append(reversed, ins)
		slots += int(ins.Size() / asm.InstructionSize)
		distance[i] = slots
	}
	slices.Reverse(reversed)
	return reversed, nil
}
