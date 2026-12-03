/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	log "github.com/sirupsen/logrus"
)

// The embedded ELF is immutable. Callers rewrite constants and map definitions
// on private copies; kernel BTF is shared across startup and reload generations.
var parsedBPFSpec = sync.OnceValues(loadBpf)
var kernelBTFCache = btf.NewCache()

func loadBPFSpec() (*ebpf.CollectionSpec, error) {
	spec, err := parsedBPFSpec()
	if err != nil {
		return nil, err
	}
	return spec.Copy(), nil
}

// BPFState is one configuration generation. Its programs reference private
// routing maps and Runtime-owned connection maps. Closing it never closes traffic.
type BPFState struct {
	*bpfObjects
	*Runtime
	routingGeneration          uint32
	routeLogMu                 sync.Mutex
	routeLogClosed             bool
	routeLog                   *kernelEventStream
	compiledRouting            bool
	closeOnce                  sync.Once
	closeErr                   error
	routingRegistrationCancels []func()
}

func (b *BPFState) Close() error {
	b.closeOnce.Do(func() {
		b.clearRoutingRegistrations()
		b.routeLogMu.Lock()
		b.routeLogClosed = true
		rl := b.routeLog
		b.routeLog = nil
		b.routeLogMu.Unlock()
		if rl != nil {
			rl.stop(true)
		}
		b.routeLogMu.Lock()
		b.closeErr = b.bpfObjects.Close()
		b.routeLogMu.Unlock()
	})
	return b.closeErr
}

// detectCgroupPath returns the first-found cgroup2 mount point.
func detectCgroupPath() (string, error) {
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return "", err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 3 && fields[2] == "cgroup2" {
			return fields[1], nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", errors.New("cgroup2 not mounted")
}

func loadBpfObjectsWithConstants(obj any, opts *ebpf.CollectionOptions, constants map[string]any, spec *ebpf.CollectionSpec) error {
	for name, value := range constants {
		variable, ok := spec.Variables[name]
		if !ok {
			return fmt.Errorf("missing constant %s", name)
		}
		if !variable.Constant() {
			return fmt.Errorf("variable %s is not a constant", name)
		}
		if err := variable.Set(value); err != nil {
			return fmt.Errorf("set constant %s: %w", name, err)
		}
	}
	if opts != nil && opts.Maps.PinPath != "" {
		if err := removeIncompatiblePinnedMaps(spec, opts.Maps.PinPath); err != nil {
			return err
		}
	} else {
		// A replacement must not adopt its predecessor's business maps.
		for _, m := range spec.Maps {
			m.Pinning = ebpf.PinNone
		}
	}
	return spec.LoadAndAssign(obj, opts)
}

// KernelProcessID returns the caller's TGID in the same namespace as BPF socket
// owners and exit hooks, which can differ from os.Getpid() in a PID namespace.
func KernelProcessID() (uint32, error) {
	probe, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.SocketFilter, License: "GPL",
		Instructions: asm.Instructions{asm.FnGetCurrentPidTgid.Call(), asm.RSh.Imm(asm.R0, 32), asm.Return()},
	})
	if err != nil {
		return 0, fmt.Errorf("load kernel process ID probe: %w", err)
	}
	kernelPID, _, err := probe.Test(make([]byte, 14))
	if err := errors.Join(err, probe.Close()); err != nil {
		return 0, fmt.Errorf("read kernel process ID: %w", err)
	}
	if kernelPID == 0 {
		return 0, errors.New("kernel process ID is zero")
	}
	return kernelPID, nil
}

func fullLoadBpfObjects(
	bpf *bpfObjects,
	opts *ebpf.CollectionOptions,
	spec *ebpf.CollectionSpec,
	kernelRouteLog bool,
) (uint32, error) {
	hasBpfGetCurrentTask, err := probeBPFCurrentTask()
	if err != nil {
		return 0, err
	}
	kernelPID, err := KernelProcessID()
	if err != nil {
		return 0, err
	}
	constants := map[string]any{
		"proxy_netns_id": GetDaeNetns().ID(),
		"PARAM": bpfDaeParam{
			ControlPlanePid:      kernelPID,
			Dae0Ifindex:          uint32(GetDaeNetns().Dae0().Attrs().Index),
			Dae0peerIfindex:      uint32(GetDaeNetns().Dae0Peer().Attrs().Index),
			Dae0peerMac:          [6]byte(GetDaeNetns().Dae0Peer().Attrs().HardwareAddr),
			HasBpfGetCurrentTask: hasBpfGetCurrentTask,
		},
	}
	if err = loadBpfObjectsWithConstants(bpf, opts, constants, spec); err != nil {
		return 0, explainBPFLoadError(err)
	}
	return kernelPID, nil
}

func probeBPFCurrentTask() (uint8, error) {
	err := features.HaveProgramHelper(ebpf.CGroupSockAddr, asm.FnGetCurrentTask)
	if err == nil {
		return 1, nil
	}
	if !errors.Is(err, ebpf.ErrNotSupported) {
		return 0, fmt.Errorf("probe bpf_get_current_task (requires BPF privileges): %w", err)
	}
	log.Warn("Kernel lacks bpf_get_current_task; process name routing uses truncated task names")
	return 0, nil
}

func explainBPFLoadError(err error) error {
	if log.IsLevelEnabled(log.TraceLevel) {
		if verifierErr, ok := errors.AsType[*ebpf.VerifierError](err); ok {
			log.WithField("verifier", fmt.Sprintf("%+v", verifierErr)).Trace("eBPF verifier rejected program")
		}
	}
	if strings.Contains(err.Error(), "no BTF found for kernel version") {
		return fmt.Errorf("%w: compile the kernel with CONFIG_DEBUG_INFO_BTF=y", err)
	} else if strings.Contains(err.Error(), "unknown func bpf_trace_printk") {
		return fmt.Errorf("%w: compile dae without bpf_printk", err)
	} else if strings.Contains(err.Error(), "unknown func bpf_probe_read") {
		return fmt.Errorf("%w: compile the kernel with CONFIG_BPF_EVENTS=y and CONFIG_KPROBE_EVENTS=y", err)
	}
	return err
}

func (b *BPFState) clearRoutingRegistrations() {
	for _, cancel := range b.routingRegistrationCancels {
		cancel()
	}
	b.routingRegistrationCancels = nil
}

func removeIncompatiblePinnedMaps(spec *ebpf.CollectionSpec, pinPath string) error {
	for _, mapSpec := range spec.Maps {
		if mapSpec.Pinning != ebpf.PinByName {
			continue
		}
		path := filepath.Join(pinPath, mapSpec.Name)
		pinned, err := ebpf.LoadPinnedMap(path, nil)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("load pinned map %q for compatibility check: %w", mapSpec.Name, err)
		}
		compatibleErr := mapSpec.Compatible(pinned)
		if err := pinned.Close(); err != nil {
			return fmt.Errorf("close pinned map %q: %w", mapSpec.Name, err)
		}
		if compatibleErr == nil {
			continue
		}
		if !errors.Is(compatibleErr, ebpf.ErrMapIncompatible) {
			return fmt.Errorf("check pinned map %q compatibility: %w", mapSpec.Name, compatibleErr)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove incompatible pinned map %q: %w", mapSpec.Name, err)
		}
		log.WithField("map", mapSpec.Name).Info("Removed incompatible pinned eBPF map")
	}
	return nil
}
