// SPDX-License-Identifier: AGPL-3.0-only

package kernel

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func TestAnalyzeProgramStackMergesFrameOffsets(t *testing.T) {
	insns := asm.Instructions{
		asm.LoadMem(asm.R2, asm.R1, 0, asm.Word),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.JEq.Imm(asm.R2, 0, "near"),
		asm.Add.Imm(asm.R3, -64),
		asm.Ja.Label("store"),
		asm.Add.Imm(asm.R3, -16).WithSymbol("near"),
		asm.StoreImm(asm.R3, -40, 0, asm.Word).WithSymbol("store"),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	}
	report, err := AnalyzeProgramStack("entry", insns)
	if err != nil {
		t.Fatal(err)
	}
	if report.Combined != 104 {
		t.Fatalf("combined stack = %d, want 104", report.Combined)
	}
}

func TestAnalyzeProgramStackBoundsDecreasingOffsetLoop(t *testing.T) {
	insns := asm.Instructions{
		asm.Mov.Reg(asm.R1, asm.RFP),
		asm.Add.Imm(asm.R1, -8).WithSymbol("loop"),
		asm.StoreImm(asm.R1, 0, 0, asm.Word),
		asm.Ja.Label("loop"),
	}
	report, err := AnalyzeProgramStack("entry", insns)
	if err != nil {
		t.Fatal(err)
	}
	if report.Combined <= MaxBPFStack {
		t.Fatalf("combined stack = %d, want more than %d", report.Combined, MaxBPFStack)
	}
}

func TestAnalyzeProgramStackRoundingAndIndirectFP(t *testing.T) {
	// main(424 -> 448) -> mid(0 -> 32) -> inner(64 -> 64) -> leaf(40) = 584 (> 512)
	insns := asm.Instructions{
		// main: indirect FP access at r10 - 424, plus an internal jump label that must NOT split main.
		asm.Mov.Reg(asm.R1, asm.RFP).WithSymbol("main"),
		asm.Add.Imm(asm.R1, -424),
		asm.JEq.Imm(asm.R2, 0, "main_done"),
		asm.Call.Label("mid"),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("main_done"),
		asm.Return(),

		// mid: 0-byte non-leaf frame still consumes round_up(max(0, 1), 32) = 32 bytes.
		asm.Call.Label("inner").WithSymbol("mid"),
		asm.Return(),

		// inner: 64-byte non-leaf frame (already 32-byte aligned).
		asm.StoreMem(asm.RFP, -64, asm.R0, asm.DWord).WithSymbol("inner"),
		asm.Call.Label("leaf"),
		asm.Return(),

		// leaf: 40-byte leaf frame is NOT rounded up to 32.
		asm.StoreImm(asm.RFP, -40, 0, asm.Word).WithSymbol("leaf"),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	}

	report, err := AnalyzeProgramStack("main", insns)
	if err != nil {
		t.Fatal(err)
	}
	const want = 448 + 32 + 64 + 40
	if report.Combined != want || report.Calls != 4 {
		t.Fatalf("got combined=%d calls=%d (%s), want combined=%d calls=4",
			report.Combined, report.Calls, report.FormatChain(), want)
	}

	spec := &ebpf.CollectionSpec{
		Programs: map[string]*ebpf.ProgramSpec{
			"main": {Instructions: insns},
		},
	}
	if _, err := CheckCollectionStack(spec, MaxBPFStack); err == nil {
		t.Fatal("expected CheckCollectionStack to reject 584-byte program")
	}
}

func TestAnalyzeProgramStackAsyncCallbackIsIndependent(t *testing.T) {
	// Entry uses 400 bytes and references async timer callback (200 bytes) via PseudoFunc.
	// Because the callback runs asynchronously, combined stack is max(400, 200) = 400, not 600.
	insns := asm.Instructions{
		asm.StoreMem(asm.RFP, -400, asm.R0, asm.DWord).WithSymbol("entry"),
		asm.Instruction{
			OpCode: asm.LoadImmOp(asm.DWord),
			Dst:    asm.R2,
			Src:    asm.PseudoFunc,
		}.WithReference("timer_cb"),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),

		asm.StoreImm(asm.RFP, -200, 0, asm.Word).WithSymbol("timer_cb"),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	}

	report, err := AnalyzeProgramStack("entry", insns)
	if err != nil {
		t.Fatal(err)
	}
	if report.Combined != 400 || report.Calls != 1 {
		t.Fatalf("got combined=%d calls=%d (%s), want combined=400 calls=1",
			report.Combined, report.Calls, report.FormatChain())
	}
}

func TestAnalyzeProgramStackWithinBudget(t *testing.T) {
	// entry(176 -> 192) -> route(0 -> 32) -> rules(80 -> 96) -> apply(40) = 360
	insns := asm.Instructions{
		asm.StoreMem(asm.RFP, -176, asm.R0, asm.DWord).WithSymbol("entry"),
		asm.Call.Label("route"),
		asm.Return(),

		asm.Call.Label("rules").WithSymbol("route"),
		asm.Return(),

		asm.StoreMem(asm.RFP, -80, asm.R0, asm.DWord).WithSymbol("rules"),
		asm.Call.Label("apply"),
		asm.Return(),

		asm.StoreImm(asm.RFP, -40, 0, asm.Word).WithSymbol("apply"),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	}
	spec := &ebpf.CollectionSpec{
		Programs: map[string]*ebpf.ProgramSpec{
			"entry": {Instructions: insns},
		},
	}
	reports, err := CheckCollectionStack(spec, MaxBPFStack)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(reports) != 1 || reports[0].Combined != 360 || reports[0].Calls != 4 {
		t.Fatalf("unexpected reports: %+v", reports)
	}
}
