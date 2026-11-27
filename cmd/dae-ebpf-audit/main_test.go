/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

func TestRunPublishesPIDBeforeObjectLoad(t *testing.T) {
	outputDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outputDir, "audit.ready"), []byte("stale\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run(filepath.Join(outputDir, "missing.o"), outputDir, false); err == nil {
		t.Fatal("missing object was accepted")
	}
	if _, err := os.Stat(filepath.Join(outputDir, "audit.ready")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale ready marker remains: %v", err)
	}
	pid, err := os.ReadFile(filepath.Join(outputDir, "audit.pid"))
	if err != nil {
		t.Fatal(err)
	}
	if want := strconv.Itoa(os.Getpid()) + "\n"; string(pid) != want {
		t.Fatalf("pid marker = %q, want %q", pid, want)
	}
}

func TestDaeParamSize(t *testing.T) {
	if size := unsafe.Sizeof(daeParam{}); size != daeParamSize {
		t.Fatalf("daeParam size is %d, want %d", size, daeParamSize)
	}
}

func TestValidateDaeParamType(t *testing.T) {
	u32 := &btf.Int{Name: "__u32", Size: 4, Encoding: btf.Unsigned}
	u8 := &btf.Int{Name: "__u8", Size: 1, Encoding: btf.Unsigned}
	valid := &btf.Struct{
		Name: "dae_param",
		Size: daeParamSize,
		Members: []btf.Member{
			{Name: "control_plane_pid", Type: u32, Offset: 0},
			{Name: "dae0_ifindex", Type: u32, Offset: 32},
			{Name: "dae0peer_ifindex", Type: u32, Offset: 64},
			{Name: "dae0peer_mac", Type: &btf.Array{Type: u8, Nelems: 6}, Offset: 96},
			{Name: "has_bpf_get_current_task", Type: u8, Offset: 144},
			{Name: "padding", Type: u8, Offset: 152},
		},
	}
	if err := validateDaeParamType(valid); err != nil {
		t.Fatalf("valid dae_param rejected: %v", err)
	}

	invalid := btf.Copy(valid).(*btf.Struct)
	invalid.Members[1], invalid.Members[2] = invalid.Members[2], invalid.Members[1]
	if err := validateDaeParamType(invalid); err == nil {
		t.Fatal("dae_param with reordered members was accepted")
	}
}

func TestValidateDaeParamQualifiers(t *testing.T) {
	strct := &btf.Struct{Name: "dae_param", Size: daeParamSize}
	qualified := &btf.Volatile{Type: &btf.Const{Type: strct}}
	if err := validateDaeParamQualifiers(qualified); err != nil {
		t.Fatalf("volatile const dae_param rejected: %v", err)
	}
	if err := validateDaeParamQualifiers(&btf.Const{Type: strct}); err == nil {
		t.Fatal("non-volatile dae_param accepted")
	}
}

func TestAuditSpecStackDepth(t *testing.T) {
	dir := t.TempDir()
	okSpec := &ebpf.CollectionSpec{
		Programs: map[string]*ebpf.ProgramSpec{
			"small": {
				Instructions: asm.Instructions{
					asm.StoreMem(asm.RFP, -128, asm.R0, asm.DWord).WithSymbol("small"),
					asm.Mov.Imm(asm.R0, 0),
					asm.Return(),
				},
			},
		},
	}
	if err := auditSpecStackDepth(okSpec, dir); err != nil {
		t.Fatalf("valid spec rejected: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "stack-depth.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "small\t1\t128\tsmall(128)") {
		t.Fatalf("unexpected stack-depth.tsv: %q", data)
	}

	badSpec := &ebpf.CollectionSpec{
		Programs: map[string]*ebpf.ProgramSpec{
			"too_deep": {
				Instructions: asm.Instructions{
					asm.StoreMem(asm.RFP, -480, asm.R0, asm.DWord).WithSymbol("too_deep"),
					asm.Call.Label("callee"),
					asm.Return(),
					asm.StoreImm(asm.RFP, -40, 0, asm.Word).WithSymbol("callee"),
					asm.Mov.Imm(asm.R0, 0),
					asm.Return(),
				},
			},
		},
	}
	if err := auditSpecStackDepth(badSpec, dir); err == nil {
		t.Fatal("over-budget spec was accepted")
	}
}
