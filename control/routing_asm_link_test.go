// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"io"
	"math"
	"testing"

	"github.com/cilium/ebpf/asm"
)

func TestRoutingASMBranchDistance(t *testing.T) {
	for extra := range 2 {
		program := asm.Instructions{asm.JSet.Imm32(asm.R0, 1, "end")}
		for range routeShortJumpSlots / 2 {
			program = append(program, asm.LoadImm(asm.R0, 0, asm.DWord))
		}
		for range routeShortJumpSlots%2 + extra {
			program = append(program, asm.Mov.Imm(asm.R0, 0))
		}
		program = append(program, asm.Return().WithSymbol("end"), asm.Ja.Label("unreachable"))

		linked, err := linkRouteBranches(program)
		if err != nil {
			t.Fatal(err)
		}
		if err := linked.Marshal(io.Discard, binary.LittleEndian); err != nil {
			t.Fatal(err)
		}
		if extra == 0 && linked[0].Offset != routeShortJumpSlots {
			t.Fatalf("short jump offset %d", linked[0].Offset)
		}
		if extra == 1 && (linked[0].Offset != 1 || linked[1].Offset != 1 || linked[2].Constant != routeShortJumpSlots+1 || linked[2].OpCode.Class() != asm.Jump32Class) {
			t.Fatalf("incorrect long conditional: %v", linked[:3])
		}
		if linked[len(linked)-1].OpCode.JumpOp() != asm.Exit {
			t.Fatal("unreachable tail not removed")
		}
	}
	for _, bad := range []asm.Instructions{
		{asm.Ja.Label("undefined")},
		{asm.Ja.Label("back").WithSymbol("back")},
		{asm.Mov.Imm(asm.R0, 1)},
	} {
		if _, err := linkRouteBranches(bad); err == nil {
			t.Fatalf("accepted invalid control flow: %v", bad)
		}
	}
}

func TestRoutingASMLeavesRoomForVerifierFixups(t *testing.T) {
	// Both branches cross a lookup and still fit a signed 16-bit offset
	// before the verifier expands it. The other entry keeps the lookup live.
	program := asm.Instructions{
		asm.JEq.Imm32(asm.R0, 0, "lookup"),
		asm.JEq.Imm32(asm.R0, 1, "end"),
		asm.Ja.Label("end"),
		asm.FnMapLookupElem.Call().WithSymbol("lookup"),
	}
	for range math.MaxInt16 - 2 {
		program = append(program, asm.Mov.Imm(asm.R0, 0))
	}
	program = append(program, asm.Return().WithSymbol("end"))
	linked, err := linkRouteBranches(program)
	if err != nil {
		t.Fatal(err)
	}
	if err := linked.Marshal(io.Discard, binary.LittleEndian); err != nil {
		t.Fatal(err)
	}
	long := asm.LongJump("end").OpCode
	if linked[3].OpCode != long || linked[3].Constant != math.MaxInt16 ||
		linked[4].OpCode != long || linked[4].Constant != math.MaxInt16-1 {
		t.Fatalf("expected two long jumps across the lookup: %v", linked[:5])
	}
}
