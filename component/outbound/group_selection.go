package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
)

// ConnectionSelection binds the selected path to its network and policy lifetime.
type ConnectionSelection struct {
	Dialer  *dialer.Dialer
	Network common.NetworkType
	Lease   *netproxy.Lease
}

// SelectConnection returns the selected path with its connection generation.
// A name target (strictIP false) may use the other address family. While an
// election runs, it waits within both the selection timeout and ctx.
func (g *DialerGroup) SelectConnection(ctx context.Context, network common.NetworkType, strictIP bool) (ConnectionSelection, error) {
	g.awaitElection(ctx, network, strictIP)
	g.mu.Lock()
	defer g.mu.Unlock()
	d, err := g.selectLocked(&network)
	if !strictIP && errors.Is(err, ErrNoAliveDialer) {
		network = otherFamily(network)
		d, err = g.selectLocked(&network)
	}
	if err != nil {
		return ConnectionSelection{}, err
	}
	return ConnectionSelection{Dialer: d, Network: network, Lease: g.connectionLease(&network, false)}, nil
}

// FallbackLease returns the generation that a new no-connectivity fallback
// connection of the network joins.
func (g *DialerGroup) FallbackLease(network common.NetworkType) *netproxy.Lease {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.connectionLease(&network, true)
}

func (g *DialerGroup) IsSelector() bool {
	return g.Kind == GroupKindSelector && g.selectionPolicy.Policy == consts.DialerSelectionPolicy_Selector
}

func (g *DialerGroup) DefaultSelection() string {
	index := g.selectionPolicy.FixedIndex
	if !g.IsSelector() || !g.selectionPolicy.FixedIndexSet || index < 0 || index >= len(g.Dialers) {
		return ""
	}
	return g.Dialers[index].StatsID()
}

// Selection returns the requested path, including when it is unavailable.
func (g *DialerGroup) Selection() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.IsSelector() {
		return ""
	}
	if selected := g.fixedDialer(); selected != nil {
		return selected.StatsID()
	}
	return ""
}

// SetSelection changes the path for new connections. An empty ID restores the
// startup choice (the explicit default, or the first path). This internal restore
// is also used when no saved selection exists; the API only allows resetting an
// explicit default. Kernel connectivity is published before success returns.
func (g *DialerGroup) SetSelection(id string) error {
	return g.ChangeSelection(id, func() error { return nil })
}

// ChangeSelection publishes a choice, then commits its settings. On failure it
// restores the old choice without terminating existing connection generations.
// commit must not call this group; notifications and selections wait for it.
func (g *DialerGroup) ChangeSelection(id string, commit func() error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed.Load() {
		return net.ErrClosed
	}
	if !g.IsSelector() {
		return fmt.Errorf("group %q does not use selector policy", g.Name)
	}
	index := g.selectionPolicy.FixedIndex
	if index < 0 || index >= len(g.Dialers) {
		return fmt.Errorf("group %q: selector initial index %d is out of range for %d paths", g.Name, index, len(g.Dialers))
	}
	if id != "" {
		index = slices.IndexFunc(g.Dialers, func(d *dialer.Dialer) bool { return d.StatsID() == id })
		if index == -1 {
			return fmt.Errorf("group %q has no path %q", g.Name, id)
		}
	}
	previous := g.selectionIndex
	if previous == index {
		return commit()
	}
	g.selectionIndex = index
	err := g.updateConnectivity()
	if err == nil {
		err = commit()
	}
	if err != nil {
		g.selectionIndex = previous
		return errors.Join(fmt.Errorf("change selector %q: %w", g.Name, err), g.updateConnectivity())
	}
	g.closeRecoveredConnections()
	g.updateCheckTracking()
	for i := range common.NetworkTypeCount {
		g.closeReselectedConnections(common.NetworkIndex(i).NetworkType())
		g.connections.networks[i].selected = g.Dialers[index].StatsID()
	}
	g.Dialers[index].RequestConnectivityCheck()
	g.recordSelectionSwitch(api.SelectionSwitchManual)
	return nil
}

// TrackAll is immutable configuration, applied before any checker starts.
func (g *DialerGroup) TrackAll() bool {
	return g.IsSelector() && g.selectionPolicy.TrackAll
}

// Caller holds mu or is constructing an unpublished group.
func (g *DialerGroup) updateCheckTracking() {
	if g.automatic != nil {
		g.automatic.refreshDemand()
		return
	}
	if !g.IsSelector() {
		return
	}
	for i, d := range g.Dialers {
		d.SetCheckEnabled(g.TrackAll() || i == g.selectionIndex)
	}
}

// EnableSelectionTolerance switches latency selection from startup best-so-far
// behavior to the configured steady-state hysteresis.
func (g *DialerGroup) EnableSelectionTolerance() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.automatic != nil {
		g.automatic.enableTolerance()
	}
}

func (g *DialerGroup) policyDialers() []*dialer.Dialer {
	if g.selectionPolicy.Policy == "" || g.selectionPolicy.Policy == consts.DialerSelectionPolicy_Fixed || g.IsSelector() {
		index := g.selectionIndex
		if index < 0 || index >= len(g.Dialers) {
			return nil
		}
		return g.Dialers[index : index+1]
	}
	return g.Dialers
}

func (g *DialerGroup) fixedDialer() *dialer.Dialer {
	index := g.selectionIndex
	if index < 0 || index >= len(g.Dialers) {
		return nil
	}
	return g.Dialers[index]
}

// SelectsPerConnection reports whether each connection picks its own node, so
// no single node stands for the group's traffic.
func (g *DialerGroup) SelectsPerConnection() bool {
	return g.Kind == GroupKindSelector && g.selectionPolicy.Policy == consts.DialerSelectionPolicy_Random
}

// SelectedDialer returns the dialer currently selected for the given network
// type. It returns nil for policies without a stable selection (e.g. random)
// or when no dialer is alive.
func (g *DialerGroup) SelectedDialer(networkType *common.NetworkType) *dialer.Dialer {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed.Load() {
		return nil
	}
	var selected *dialer.Dialer
	if g.Kind != GroupKindSelector {
		selected = g.Dialers[0]
	} else {
		switch g.selectionPolicy.Policy {
		case "", consts.DialerSelectionPolicy_Fixed, consts.DialerSelectionPolicy_Selector:
			selected = g.fixedDialer()
		case consts.DialerSelectionPolicy_Random:
			return nil
		default:
			selected = g.automatic.selectedDialer(networkType.Index())
		}
	}
	if selected == nil || !selected.Usable(networkType) {
		return nil
	}
	return selected
}

func (g *DialerGroup) Select(ctx context.Context, networkType *common.NetworkType) (*dialer.Dialer, error) {
	g.awaitElection(ctx, *networkType, true)
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.selectLocked(networkType)
}

// awaitElection waits within both the selection timeout and ctx while an
// election may still select a path for the network, or for a name target
// (strictIP false) for either allowed address family simultaneously.
func (g *DialerGroup) awaitElection(ctx context.Context, network common.NetworkType, strictIP bool) {
	if g.automatic == nil {
		return
	}
	if strictIP {
		if g.automatic.available(network.Index()) {
			return
		}
		ctx, cancel := context.WithTimeout(ctx, g.selectionPolicy.SelectionTimeout)
		defer cancel()
		g.automatic.wait(ctx, network.Index())
		return
	}
	other := otherFamily(network)
	if g.automatic.available(network.Index()) || g.automatic.available(other.Index()) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, g.selectionPolicy.SelectionTimeout)
	defer cancel()
	g.automatic.waitAny(ctx, network.Index(), other.Index())
}

func otherFamily(network common.NetworkType) common.NetworkType {
	network.IpVersion = (consts.IpVersion_X - network.IpVersion.ToIpVersionType()).ToIpVersionStr()
	return network
}

// Caller holds mu, which also protects the matching connection generation.
func (g *DialerGroup) selectLocked(networkType *common.NetworkType) (*dialer.Dialer, error) {
	if g.closed.Load() {
		return nil, net.ErrClosed
	}
	if len(g.Dialers) == 0 {
		return nil, ErrNoDialer
	}
	if g.Kind != GroupKindSelector {
		d := g.Dialers[0]
		if !d.Usable(networkType) {
			return nil, ErrNoAliveDialer
		}
		return d, nil
	}
	var selected *dialer.Dialer
	switch g.selectionPolicy.Policy {
	case "", consts.DialerSelectionPolicy_Fixed, consts.DialerSelectionPolicy_Selector:
		selected = g.fixedDialer()
	case consts.DialerSelectionPolicy_Random:
		selected = g.selectRandom(networkType)
	default:
		selected = g.automatic.selectedDialer(networkType.Index())
	}
	if selected == nil || !selected.Usable(networkType) {
		return nil, ErrNoAliveDialer
	}
	g.updateConnectionSelection(networkType, selected)
	return selected, nil
}
