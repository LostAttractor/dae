// SPDX-License-Identifier: AGPL-3.0-only

package kernel

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

const (
	// MaxBPFStack matches Linux kernel MAX_BPF_STACK in include/linux/filter.h.
	MaxBPFStack = 512
	// MaxBPFCallFrames matches Linux kernel MAX_CALL_FRAMES in include/linux/bpf_verifier.h.
	MaxBPFCallFrames = 8

	bpfStackGranularity = 32
)

// StackFrame records a single BPF subprogram's stack usage in bytes.
type StackFrame struct {
	Name  string
	Depth int
}

// ProgramStackReport describes the worst-case call chain and combined stack
// size for an eBPF program using the Linux verifier's check_max_stack_depth
// accounting rules.
type ProgramStackReport struct {
	Program  string
	Combined int
	Calls    int
	Chain    []StackFrame
}

// FormatChain formats the call chain as "prog(176) -> sub(80) -> leaf(40)".
func (r ProgramStackReport) FormatChain() string {
	parts := make([]string, len(r.Chain))
	for i, f := range r.Chain {
		parts[i] = fmt.Sprintf("%s(%d)", f.Name, f.Depth)
	}
	return strings.Join(parts, " -> ")
}

type subprogInfo struct {
	name  string
	start int
	end   int
	depth int
	calls map[int]bool
}

// AnalyzeProgramStack computes the worst-case combined stack depth of a BPF
// program and its linked subprograms, matching Linux kernel
// check_max_stack_depth_subprog: non-leaf frames are rounded up to 32-byte
// multiples via round_up(max(depth, 1), 32), while leaf frames contribute
// their exact byte depth. Asynchronous callbacks referenced via PseudoFunc
// (e.g. bpf_timer callbacks) are audited independently from depth 0.
func AnalyzeProgramStack(name string, insns asm.Instructions) (ProgramStackReport, error) {
	if len(insns) == 0 {
		return ProgramStackReport{Program: name, Calls: 1, Chain: []StackFrame{{Name: name}}}, nil
	}

	// Map instruction offsets (in 8-byte BPF instruction units) and symbols.
	pcOf := make([]int, len(insns))
	indexAtPC := make(map[int]int, len(insns))
	symPC := make(map[string]int)
	totalPC := 0
	for i, ins := range insns {
		pcOf[i] = totalPC
		indexAtPC[totalPC] = i
		if sym := ins.Symbol(); sym != "" {
			symPC[sym] = totalPC
		}
		totalPC += int(ins.Size() / 8)
	}

	subStarts := map[int]string{0: name}
	asyncRoots := map[int]bool{}
	resolveTarget := func(pc int, ins asm.Instruction) (int, string, bool) {
		if ref := ins.Reference(); ref != "" {
			if target, ok := symPC[ref]; ok {
				return target, ref, true
			}
			return 0, "", false
		}
		target := pc + 1 + int(ins.Constant)
		if idx, ok := indexAtPC[target]; ok {
			sym := insns[idx].Symbol()
			if sym == "" {
				sym = fmt.Sprintf("subprog_%d", target)
			}
			return target, sym, true
		}
		return 0, "", false
	}

	for i, ins := range insns {
		pc := pcOf[i]
		if ins.IsFunctionCall() {
			if target, sym, ok := resolveTarget(pc, ins); ok {
				if target != 0 {
					subStarts[target] = sym
				}
			}
		} else if ins.OpCode == asm.LoadImmOp(asm.DWord) && ins.Src == asm.PseudoFunc {
			if target, sym, ok := resolveTarget(pc, ins); ok {
				if target != 0 {
					subStarts[target] = sym
					asyncRoots[target] = true
				}
			}
		}
	}

	starts := slices.Sorted(maps.Keys(subStarts))
	subprogs := make(map[int]*subprogInfo, len(starts))
	for si, start := range starts {
		end := totalPC
		if si+1 < len(starts) {
			end = starts[si+1]
		}
		subprogs[start] = &subprogInfo{
			name:  subStarts[start],
			start: start,
			end:   end,
			calls: make(map[int]bool),
		}
	}

	for _, start := range starts {
		sp := subprogs[start]
		startIdx := indexAtPC[sp.start]
		endIdx := len(insns)
		if idx, ok := indexAtPC[sp.end]; ok {
			endIdx = idx
		}
		sp.depth = computeSubprogStackDepth(insns[startIdx:endIdx], pcOf[startIdx:endIdx], symPC, indexAtPC, startIdx)
		for idx := startIdx; idx < endIdx; idx++ {
			ins := insns[idx]
			if !ins.IsFunctionCall() {
				continue
			}
			if target, _, ok := resolveTarget(pcOf[idx], ins); ok && subprogs[target] != nil {
				sp.calls[target] = true
			}
		}
	}

	worst := ProgramStackReport{Program: name}
	roots := []int{0}
	for _, r := range slices.Sorted(maps.Keys(asyncRoots)) {
		roots = append(roots, r)
	}
	for _, root := range roots {
		report, err := worstCallChain(name, root, subprogs)
		if err != nil {
			return ProgramStackReport{}, err
		}
		if report.Combined > worst.Combined ||
			(report.Combined == worst.Combined && report.Calls > worst.Calls) {
			worst = report
		}
	}
	return worst, nil
}

// computeSubprogStackDepth tracks frame-pointer (R10) relative offsets across
// the subprogram's control-flow graph to find the deepest stack slot touched.
func computeSubprogStackDepth(subInsns asm.Instructions, subPCs []int, symPC map[string]int, indexAtPC map[int]int, baseIdx int) int {
	n := len(subInsns)
	if n == 0 {
		return 0
	}
	// Keep the lowest known frame-pointer offset on any incoming path.
	type fpState struct {
		seen bool
		regs [11]int
		know [11]bool
	}
	states := make([]fpState, n)
	states[0].seen = true
	states[0].know[asm.RFP] = true
	states[0].regs[asm.RFP] = 0

	worklist := []int{0}
	inQueue := make([]bool, n)
	inQueue[0] = true

	maxDepth := 0
	recordOff := func(off int) {
		if off < 0 && -off > maxDepth {
			maxDepth = -off
		}
	}

	mergeInto := func(dstIdx int, st fpState) {
		if dstIdx < 0 || dstIdx >= n {
			return
		}
		cur := &states[dstIdx]
		if !cur.seen {
			*cur = st
			cur.seen = true
			if !inQueue[dstIdx] {
				worklist = append(worklist, dstIdx)
				inQueue[dstIdx] = true
			}
			return
		}
		changed := false
		for r, known := range st.know {
			if known && (!cur.know[r] || st.regs[r] < cur.regs[r]) {
				cur.know[r] = true
				cur.regs[r] = st.regs[r]
				changed = true
			}
		}
		if changed && !inQueue[dstIdx] {
			worklist = append(worklist, dstIdx)
			inQueue[dstIdx] = true
		}
	}

	// Once a frame exceeds the kernel limit, its precise maximum is irrelevant.
	// This also bounds back edges that keep lowering a frame-pointer offset.
	for len(worklist) > 0 && maxDepth <= MaxBPFStack {
		i := worklist[0]
		worklist = worklist[1:]
		inQueue[i] = false

		st := states[i]
		ins := subInsns[i]
		pc := subPCs[i]
		cls := ins.OpCode.Class()

		switch {
		case cls == asm.LdXClass || cls.IsStore():
			base := ins.Dst
			if cls == asm.LdXClass {
				base = ins.Src
			}
			if int(base) < len(st.know) && st.know[base] {
				recordOff(st.regs[base] + int(ins.Offset))
			}
			if cls == asm.LdXClass && int(ins.Dst) < len(st.know) {
				st.know[ins.Dst] = false
			}
		case cls == asm.LdClass:
			if int(ins.Dst) < len(st.know) {
				st.know[ins.Dst] = false
			}
		case cls == asm.ALU64Class:
			op := ins.OpCode.ALUOp()
			dst := int(ins.Dst)
			src := int(ins.Src)
			if op == asm.Mov && ins.OpCode.Source() == asm.RegSource {
				if src < len(st.know) && st.know[src] && dst < len(st.know) {
					st.know[dst] = true
					st.regs[dst] = st.regs[src]
				} else if dst < len(st.know) {
					st.know[dst] = false
				}
			} else if (op == asm.Add || op == asm.Sub) && ins.OpCode.Source() == asm.ImmSource {
				if dst < len(st.know) && st.know[dst] {
					delta := int(ins.Constant)
					if op == asm.Sub {
						delta = -delta
					}
					st.regs[dst] += delta
					recordOff(st.regs[dst])
				}
			} else if dst < len(st.know) {
				st.know[dst] = false
			}
		case cls == asm.ALUClass:
			if int(ins.Dst) < len(st.know) {
				st.know[ins.Dst] = false
			}
		case cls == asm.JumpClass || cls == asm.Jump32Class:
			jop := ins.OpCode.JumpOp()
			if jop == asm.Exit {
				continue
			}
			if jop == asm.Call {
				for r := asm.R0; r <= asm.R5; r++ {
					st.know[r] = false
				}
				st.know[asm.RFP] = true
				st.regs[asm.RFP] = 0
				mergeInto(i+1, st)
				continue
			}
			st.know[asm.RFP] = true
			st.regs[asm.RFP] = 0
			// Resolve jump target within this subprogram.
			var targetIdx int
			hasTarget := false
			if ref := ins.Reference(); ref != "" {
				if tpc, ok := symPC[ref]; ok {
					if gidx, ok := indexAtPC[tpc]; ok {
						targetIdx = gidx - baseIdx
						hasTarget = true
					}
				}
			} else {
				tpc := pc + 1 + int(ins.Offset)
				if gidx, ok := indexAtPC[tpc]; ok {
					targetIdx = gidx - baseIdx
					hasTarget = true
				}
			}
			if hasTarget {
				mergeInto(targetIdx, st)
			}
			if jop != asm.Ja {
				mergeInto(i+1, st)
			}
			continue
		}

		st.know[asm.RFP] = true
		st.regs[asm.RFP] = 0
		mergeInto(i+1, st)
	}

	return maxDepth
}

func roundUpBPFStack(depth int) int {
	if depth <= 0 {
		depth = 1
	}
	return ((depth + bpfStackGranularity - 1) / bpfStackGranularity) * bpfStackGranularity
}

func worstCallChain(progName string, root int, subprogs map[int]*subprogInfo) (ProgramStackReport, error) {
	var best ProgramStackReport
	best.Program = progName
	visited := make(map[int]bool)

	var dfs func(cur int, chain []StackFrame, accum int) error
	dfs = func(cur int, chain []StackFrame, accum int) error {
		sp := subprogs[cur]
		if visited[cur] {
			return fmt.Errorf("program %s has recursive BPF call involving %s", progName, sp.name)
		}
		nextChain := append(slices.Clone(chain), StackFrame{Name: sp.name, Depth: sp.depth})
		if len(nextChain) > MaxBPFCallFrames {
			return fmt.Errorf("program %s exceeds max BPF call depth (%d > %d)", progName, len(nextChain), MaxBPFCallFrames)
		}

		// Record stopping at this frame as a leaf (covers calls that may not be taken).
		leafTotal := accum + sp.depth
		if leafTotal > best.Combined ||
			(leafTotal == best.Combined && len(nextChain) > best.Calls) {
			best = ProgramStackReport{
				Program:  progName,
				Combined: leafTotal,
				Calls:    len(nextChain),
				Chain:    nextChain,
			}
		}

		if len(sp.calls) == 0 {
			return nil
		}
		visited[cur] = true
		defer delete(visited, cur)

		nonLeafAccum := accum + roundUpBPFStack(sp.depth)
		callees := slices.Sorted(maps.Keys(sp.calls))
		for _, callee := range callees {
			if err := dfs(callee, nextChain, nonLeafAccum); err != nil {
				return err
			}
		}
		return nil
	}

	if err := dfs(root, nil, 0); err != nil {
		return ProgramStackReport{}, err
	}
	return best, nil
}

// CheckCollectionStack audits every program in spec against limit (typically
// MaxBPFStack). All reports are returned even when one or more programs exceed
// the limit so callers can log or persist the complete breakdown.
func CheckCollectionStack(spec *ebpf.CollectionSpec, limit int) ([]ProgramStackReport, error) {
	if spec == nil {
		return nil, fmt.Errorf("collection spec is nil")
	}
	names := make([]string, 0, len(spec.Programs))
	for name, prog := range spec.Programs {
		if prog != nil {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	reports := make([]ProgramStackReport, 0, len(names))
	var violations []string
	for _, name := range names {
		report, err := AnalyzeProgramStack(name, spec.Programs[name].Instructions)
		if err != nil {
			return reports, err
		}
		reports = append(reports, report)
		if report.Combined > limit {
			violations = append(violations, fmt.Sprintf("%s: combined stack size of %d calls is %d (> %d): %s",
				report.Program, report.Calls, report.Combined, limit, report.FormatChain()))
		}
	}
	if len(violations) > 0 {
		return reports, fmt.Errorf("eBPF stack budget exceeded:\n  %s", strings.Join(violations, "\n  "))
	}
	return reports, nil
}
