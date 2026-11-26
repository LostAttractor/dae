/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"path/filepath"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/daeuniverse/dae/common/resource"
	"github.com/daeuniverse/dae/internal/routingabi"
	log "github.com/sirupsen/logrus"
)

// ControlPlanePreparation owns prepared kernel resources until NewControlPlane
// consumes them. Its cloned Runtime map descriptors can be discarded independently.
type ControlPlanePreparation struct {
	bpf      *BPFState
	isReload bool
}

// PrepareKernelBindings loads the classifiers specialized for this plane
// without attaching them to traffic interfaces.
func (c *ControlPlane) PrepareKernelBindings(ctx context.Context, runtime *Runtime) error {
	if c.routingMatcher == nil {
		return errors.New("compiled routing is required for kernel preparation")
	}
	preparation, err := prepareControlPlane(ctx, runtime, c.soMarkFromDae, c.routingMatcher, c.kernelRouteLog)
	if err != nil {
		return err
	}
	if err := c.BindKernel(preparation); err != nil {
		return errors.Join(err, preparation.Close())
	}
	return nil
}

func prepareControlPlane(
	ctx context.Context,
	runtime *Runtime,
	soMarkFromDae uint32,
	routing *RoutingMatcher,
	kernelRouteLog bool,
) (*ControlPlanePreparation, error) {
	started := time.Now()
	bpf, err := prepareBPF(ctx, runtime, soMarkFromDae, routing, kernelRouteLog)
	if err != nil {
		return nil, err
	}
	log.WithField("duration", time.Since(started)).Debug("Prepared eBPF resources")
	return &ControlPlanePreparation{bpf: bpf, isReload: runtime.IsReload()}, nil
}

func prepareBPF(ctx context.Context, runtime *Runtime, soMarkFromDae uint32, routing *RoutingMatcher, kernelRouteLog bool) (_ *BPFState, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	spec, err := prepareRoutingSpec(ctx, routing)
	if err != nil {
		return nil, err
	}
	if err := runtime.waitForRetirement(ctx); err != nil {
		return nil, err
	}
	runtime.lifecycle.Lock()
	defer runtime.lifecycle.Unlock()
	select {
	case <-runtime.done:
		return nil, net.ErrClosed
	default:
	}
	if runtime.offline {
		return nil, net.ErrClosed
	}
	if err := runtime.prepareHost(ctx, soMarkFromDae); err != nil {
		return nil, err
	}

	if err := runtime.prepareKernelPins(); err != nil {
		return nil, err
	}
	pinPath := kernelPinPath()
	mapReplacements := maps.Clone(runtime.shared)
	if mapReplacements == nil {
		mapReplacements = make(map[string]*ebpf.Map)
	}
	if runtime.socketIdentity != nil {
		mapReplacements["socket_owner_map"] = runtime.socketIdentity.SocketOwner
	}
	var previousRoutes *ebpf.Map
	if len(runtime.shared) == 0 && !runtime.kernelLinks.privatePins {
		if err := runtime.pruneUDPTimerPins(false); err != nil {
			log.WithError(err).Warn("Prune unreferenced runtime timer pins")
		}
		previousRoutes, err = loadPinnedDeviceRoutes(pinPath)
		if err != nil {
			return nil, err
		}
		if previousRoutes != nil {
			defer previousRoutes.Close()
			mapReplacements["device_routes_map"] = previousRoutes
		}
	}

	log.Debug("Loading eBPF programs and maps")
	var programOptions ebpf.ProgramOptions
	if log.IsLevelEnabled(log.TraceLevel) {
		programOptions.LogLevel = ebpf.LogLevelBranch | ebpf.LogLevelStats
	}
	collectionOpts := &ebpf.CollectionOptions{
		MapReplacements: mapReplacements,
		Cache:           kernelBTFCache,
		Programs:        programOptions,
	}
	if !runtime.kernelLinks.privatePins {
		collectionOpts.Maps.PinPath = pinPath
	}
	if runtime.nextGeneration == ^uint32(0) {
		return nil, errors.New("routing generation exhausted")
	}
	runtime.nextGeneration++
	bpf := &BPFState{bpfObjects: new(bpfObjects), Runtime: runtime, routingGeneration: runtime.nextGeneration}
	kernelPID, err := fullLoadBpfObjects(bpf.bpfObjects, collectionOpts, spec, kernelRouteLog)
	if err != nil {
		return nil, fmt.Errorf("load eBPF objects: %w", err)
	}
	bpf.compiledRouting = routing != nil
	// The full generation now owns the socket map descriptor; pinned links keep
	// the early writers alive without retaining their preparation descriptors.
	if err := runtime.socketIdentity.Close(); err != nil {
		return nil, errors.Join(err, bpf.Close())
	}
	runtime.socketIdentity = nil
	if err := bpf.RoutingGeneration.Set(bpf.routingGeneration); err != nil {
		return nil, errors.Join(err, bpf.Close())
	}
	if len(runtime.shared) != 0 {
		return bpf, nil
	}
	initialState := uint8(routingabi.DAEMON_STARTING)
	if runtime.recoveringGuards || runtime.staged {
		initialState = uint8(routingabi.DAEMON_STOPPING)
	}
	if err := bpf.ExitedMap.Update(uint32(0), initialState, ebpf.UpdateAny); err != nil {
		return nil, errors.Join(fmt.Errorf("initialize datapath state: %w", err), bpf.Close())
	}
	if err := bpf.DaemonIdentityMap.Update(uint32(0), uint64(kernelPID), ebpf.UpdateAny); err != nil {
		return nil, errors.Join(fmt.Errorf("register daemon socket identity: %w", err), bpf.Close())
	}
	if previousRoutes == nil && !runtime.kernelLinks.privatePins {
		if err := bpf.DeviceRoutesMap.Pin(filepath.Join(pinPath, "device_routes_map")); err != nil {
			return nil, errors.Join(fmt.Errorf("pin device route epochs: %w", err), bpf.Close())
		}
	}
	if err := runtime.retainMaps(bpf.bpfObjects); err != nil {
		return nil, errors.Join(err, bpf.Close())
	}
	if err := runtime.pinUDPTimers(); err != nil {
		return nil, errors.Join(err, bpf.Close())
	}
	runtime.soMarkFromDae = soMarkFromDae
	if contextErr := ctx.Err(); contextErr != nil {
		return nil, errors.Join(contextErr, bpf.Close())
	}
	log.Debug("Loaded eBPF programs and maps")
	return bpf, nil
}

func prepareRoutingSpec(ctx context.Context, routing *RoutingMatcher) (*ebpf.CollectionSpec, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	spec, err := loadBPFSpec()
	if err != nil || routing == nil {
		return spec, err
	}
	if err := spec.Variables[bpfVarBridgeRxEnabled].Set(routing.hasInterfacePredicates()); err != nil {
		return nil, fmt.Errorf("configure bridge port observation: %w", err)
	}
	if err := routing.specializeRouting(ctx, spec); err != nil {
		return nil, fmt.Errorf("generate eBPF routing: %w", err)
	}
	return spec, ctx.Err()
}

// Replacement runs the same executable with sealed inputs. Match immediates
// and symbolic relocations before the successor can publish its generation.
func checkRoutingReplay(ctx context.Context, body asm.Instructions) error {
	if !resource.HasInputs(ctx) {
		return ctx.Err()
	}
	h := sha256.New()
	for _, ins := range body {
		if _, err := ins.Marshal(h, binary.LittleEndian); err != nil {
			return err
		}
		fmt.Fprintf(h, "%s\x00%s\x00", ins.Symbol(), ins.Reference())
	}
	key := fmt.Sprintf("routing/asm/v1:%x", h.Sum(nil))
	_, err := resource.ReadInput(ctx, key, func(context.Context) ([]byte, error) { return nil, nil })
	return err
}

func (p *ControlPlanePreparation) take() (*BPFState, bool, error) {
	if p == nil {
		return nil, false, errors.New("control plane preparation is nil")
	}
	if p.bpf == nil {
		return nil, false, errors.New("control plane preparation has no BPF state")
	}
	bpf := p.bpf
	p.bpf = nil
	return bpf, p.isReload, nil
}

func (p *ControlPlanePreparation) Close() error {
	if p == nil {
		return nil
	}
	if p.bpf == nil {
		return nil
	}
	bpf := p.bpf
	p.bpf = nil
	return bpf.Close()
}
