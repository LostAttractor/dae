// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/resource"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

func TestKernelProbesDoNotLoadProductionResources(t *testing.T) {
	production, err := loadBPFSpec()
	if err != nil {
		t.Fatal(err)
	}
	probe := kernelProbeSpec(production)
	if len(probe.Maps) != 1 || probe.Maps["exited_map"].MaxEntries != 1 || probe.Maps["exited_map"].Pinning != ebpf.PinNone {
		t.Fatal("preflight allocates production or pinned maps")
	}
	if probe.Programs["tproxy_dae0peer_egress"] == nil {
		t.Fatal("preflight omits the DNS reply TCX egress hook")
	}
	for name, program := range probe.Programs {
		if len(program.Instructions) != 2 || program.Type != production.Programs[name].Type || program.AttachType != production.Programs[name].AttachType {
			t.Fatalf("invalid attachment probe %s", name)
		}
	}
}

func TestKernelChecksReportIndependentFailures(t *testing.T) {
	unsupported := errors.New("unsupported")
	err := runKernelChecks(t.Context(),
		kernelCheck{"Netkit", func() error { return unsupported }},
		kernelCheck{"TCX", func() error { return nil }},
		kernelCheck{"bpffs", func() error { return os.ErrPermission }},
	)
	if !errors.Is(err, unsupported) || !errors.Is(err, os.ErrPermission) ||
		!strings.Contains(err.Error(), "Netkit") || !strings.Contains(err.Error(), "bpffs") {
		t.Fatalf("missing named failures: %v", err)
	}
}

func TestKernelChecksStopOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := runKernelChecks(ctx,
		kernelCheck{"first", func() error { cancel(); return os.ErrPermission }},
		kernelCheck{"second", func() error { t.Fatal("probe ran after cancellation"); return nil }},
	)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("lost cancellation or probe failure: %v", err)
	}
}

func TestCheckProductionBPFHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := &ControlPlane{}
	if err := c.CheckProductionBPF(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("CheckProductionBPF ignored canceled context: %v", err)
	}
}

func TestReplacementChecksGeneratedRouting(t *testing.T) {
	matcher, _ := routingMatcherForTest(t, prepareFlowRulesForTest(t, "", "dport(443) -> block"))
	ctx, inputs := resource.WithInputRecording(t.Context())
	first, err := prepareRoutingSpec(ctx, matcher)
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if err := inputs.Encode(&archive); err != nil {
		t.Fatal(err)
	}
	decoded, err := resource.DecodeInputs(&archive)
	if err != nil {
		t.Fatal(err)
	}
	replay := resource.WithInputReplay(t.Context(), decoded)
	second, err := prepareRoutingSpec(replay, matcher)
	if err != nil {
		t.Fatal(err)
	}
	if a, b := first.Programs["lan_ingress_l2"], second.Programs["lan_ingress_l2"]; a.Instructions.String() != b.Instructions.String() {
		t.Fatal("replayed classifier differs from preflight")
	}
	changed, _ := routingMatcherForTest(t, prepareFlowRulesForTest(t, "", "dport(444) -> block"))
	if _, err := prepareRoutingSpec(replay, changed); !errors.Is(err, resource.ErrInputReplay) {
		t.Fatalf("changed policy passed the preflight fingerprint: %v", err)
	}
}

func TestRoutingReplayChecksMapRelocation(t *testing.T) {
	ctx, inputs := resource.WithInputRecording(t.Context())
	body := asm.Instructions{asm.LoadMapPtr(asm.R1, 0).WithReference("domain_routing_map")}
	if err := checkRoutingReplay(ctx, body); err != nil {
		t.Fatal(err)
	}
	body[0] = body[0].WithReference("routing_map")
	if err := checkRoutingReplay(resource.WithInputReplay(t.Context(), inputs), body); !errors.Is(err, resource.ErrInputReplay) {
		t.Fatalf("different map relocation passed preflight: %v", err)
	}
}

func TestProductionBPFRequiresCompiledRouting(t *testing.T) {
	c := &ControlPlane{}
	for _, err := range []error{c.CheckProductionBPF(t.Context()), c.PrepareKernelBindings(t.Context(), nil)} {
		if err == nil || !strings.Contains(err.Error(), "compiled routing is required") {
			t.Fatalf("missing routing was not rejected before kernel access: %v", err)
		}
	}
}

func TestKernelFeaturePreflightIntegration(t *testing.T) {
	testKernelFeaturePreflight(t, func() error {
		return CheckKernelFeatures(t.Context())
	})
}

func TestProductionBPFSpecializedVerifierLoad(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root is required for isolated BPF verifier tests")
	}
	c := &ControlPlane{routingMatcher: new(RoutingMatcher)}
	if err := c.CheckProductionBPF(t.Context()); err == nil || !strings.Contains(err.Error(), "generate eBPF routing") {
		t.Fatalf("invalid routing did not fail generation during preflight: %v", err)
	}
	builder, err := compileTestRouting(preparedRules{}, map[string]uint8{"direct": 0}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.routingMatcher, err = builder.BuildUserspace()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CheckProductionBPF(t.Context()); err != nil {
		t.Fatalf("preflight failed to verify the specialized collection: %+v", err)
	}
}

func TestKernelFeaturePreflightVethIntegration(t *testing.T) {
	var usedVeth bool
	testKernelFeaturePreflight(t, func() error {
		return checkKernelFeatures(t.Context(), func(device netlink.Link) error {
			if device.Type() == "netkit" {
				return unix.EOPNOTSUPP
			}
			usedVeth = device.Type() == "veth"
			return netlink.LinkAdd(device)
		})
	})
	if !usedVeth {
		t.Fatal("kernel preflight did not exercise the veth fallback")
	}
}

func testKernelFeaturePreflight(t *testing.T, check func() error) {
	t.Helper()
	withConntrackTestNamespace(t, "tracked", func() {
		before, err := netns.Get()
		if err != nil {
			t.Fatal(err)
		}
		defer before.Close()
		// The preflight must neither touch an active dae instance nor leave pins.
		pins, err := os.ReadDir(consts.BpfPinRoot)
		if err != nil {
			t.Fatal(err)
		}
		if err := check(); err != nil {
			t.Fatal(err)
		}
		after, err := netns.Get()
		if err != nil {
			t.Fatal(err)
		}
		defer after.Close()
		if !before.Equal(after) {
			t.Fatal("preflight changed the caller's network namespace")
		}
		remaining, err := os.ReadDir(consts.BpfPinRoot)
		if err != nil {
			t.Fatal(err)
		}
		if len(pins) != len(remaining) {
			t.Fatalf("preflight leaked pinned resources: before=%v after=%v", pins, remaining)
		}
		for i := range pins {
			if pins[i].Name() != remaining[i].Name() {
				t.Fatalf("preflight changed pinned resources: before=%v after=%v", pins, remaining)
			}
		}
	})
}
