/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/stats"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
)

type groupNodeKey struct {
	group  string
	nodeID string
}

type pathStatsIndex struct {
	groups map[string][common.NetworkTypeCount]api.PathStats
	nodes  map[groupNodeKey]api.PathStats
}

func sumNetworkStats(networks [common.NetworkTypeCount]api.PathStats) (total api.PathStats) {
	for _, values := range networks {
		stats.AddPathStats(&total, values)
	}
	return total
}

// Values come from one store snapshot, with aligned traffic history samples.
func indexTrafficStats(snapshot stats.TrafficSnapshot) pathStatsIndex {
	index := pathStatsIndex{
		groups: snapshot.GroupTotals(),
		nodes:  make(map[groupNodeKey]api.PathStats),
	}
	for path, values := range snapshot.Paths {
		if !path.InGroup() {
			continue
		}
		nodeKey := groupNodeKey{group: path.Outbound, nodeID: path.NodeID}
		node := index.nodes[nodeKey]
		stats.AddPathStats(&node, values)
		index.nodes[nodeKey] = node
	}
	return index
}

func (c *ControlPlane) tableStatuses() []api.TableUsage {
	var tables []api.TableUsage
	if c.core != nil && c.core.domainRegistry != nil {
		usage := c.core.domainRegistry.Usage()
		tables = append(tables,
			api.TableUsage{Name: "domain-kernel", Scope: "kernel", OnFull: "omit", Used: int64(usage.KernelUsed), Limit: int64(usage.KernelMax), Candidates: usage.KernelCandidates, Pending: usage.KernelPending},
			api.TableUsage{
				Name: "domain-registry", Scope: "userspace", OnFull: "omit",
				Used: usage.MemoryUsed, Limit: usage.MemoryLimit,
				Breakdown: &api.TableUsageBreakdown{
					Pairs: usage.UserUsed, Domains: usage.Domains, IPs: usage.IPs, IPv4: usage.IPv4, IPv6: usage.IPv6, GC: usage.GC,
					IncompleteBuckets: usage.IncompleteBuckets, OmittedPairs: usage.OmittedPairs,
				},
			},
		)
	}
	tables = append(tables, c.kernelTableStatuses()...)
	tables = append(tables, c.userspaceTableStatuses()...)
	for i := range tables {
		tables[i].Alert = tableAlert(tables[i])
	}
	return tables
}

func tableAlert(usage api.TableUsage) *api.TableAlert {
	level := api.GroupHealthWarning
	var message string
	switch {
	case usage.Error != "":
		message = "Usage unavailable"
	case usage.Breakdown != nil && usage.Breakdown.IncompleteBuckets > 0:
		level, message = api.GroupHealthDegraded, "Incomplete domain history reduces routing coverage"
	case usage.Name == "domain-kernel" && usage.Limit > 0 && int64(usage.Candidates) > usage.Limit:
		level, message = api.GroupHealthDegraded, "Eligible IPs omitted by kernel capacity"
	case usage.Pending > 0:
		message = "Projection changes awaiting retry"
	case usage.Limit > 0 && (usage.OnFull == "reject" || usage.OnFull == "omit"):
		if usage.Used >= usage.Limit {
			message = "Capacity reached"
		} else if usage.Used >= 0 && usage.Limit-usage.Used <= (usage.Limit-1)/5 {
			// Less than one fifth free without overflowing or rounding the percentage.
			message = "Usage above 80% of capacity"
		}
	}
	if message == "" {
		return nil
	}
	return &api.TableAlert{Level: level, Message: message}
}

func (r *Runtime) DomainRegistryUsage() (RegistryUsage, bool) {
	r.mu.Lock()
	c := r.current
	r.mu.Unlock()
	if c == nil || c.core == nil || c.core.domainRegistry == nil {
		return RegistryUsage{}, false
	}
	return c.core.domainRegistry.Usage(), true
}

func nodeAnnotationStatus(group *outbound.DialerGroup, node *dialer.Dialer) *api.NodeAnnotationStatus {
	annotation, ok := group.DialerAnnotation(node)
	if !ok {
		return nil
	}

	hasPriority := annotation.Priority != 0 ||
		len(annotation.PriorityTerms) > 0 ||
		len(annotation.ConditionalPriority) > 0
	if annotation.AddLatency == 0 && !hasPriority {
		return nil
	}

	status := &api.NodeAnnotationStatus{
		PriorityConditional: len(annotation.ConditionalPriority) > 0,
	}
	for _, term := range annotation.PriorityTerms {
		status.PriorityConditional = status.PriorityConditional || len(term.Conditional) > 0
	}
	if annotation.AddLatency != 0 {
		status.AddLatency = annotation.AddLatency.String()
	}
	if hasPriority {
		priority := annotation.Priority
		status.Priority = &priority
	}
	return status
}

func newNodeStatus(path api.PathStats, group *outbound.DialerGroup, node *dialer.Dialer) api.NodeStatus {
	runtime := node.RuntimeStatus()
	status := api.NodeStatus{
		Health:             nodeHealthStatus(node.ChecksConnectivity(), runtime),
		Revision:           runtime.Revision,
		ObservedSessionSeq: runtime.ObservedSessionSeq,
		Recovery:           runtime.Recovery,
		ID:                 node.StatsID(),
		Name:               node.Name,
		Subtag:             node.Property.SubscriptionTag,
		Protocol:           node.Property.Protocol,
		Address:            node.Property.Address,
		Annotation:         nodeAnnotationStatus(group, node),
		Egress:             node.Egress,
		ChecksConnectivity: node.ChecksConnectivity(),
		Selection:          group.NodeSelectionStatus(node, runtime),
		InitialCheckDone:   runtime.InitialCheckDone,
		Healthy:            runtime.Healthy,
		Dormant:            runtime.Dormant,
		ConfirmingFailure:  runtime.ConfirmingFailure,
		Availability:       runtime.Availability,
		Support:            api.NetworkValues[api.NetworkSupportState](runtime.SupportState),
		Failing:            api.NetworkValues[bool](runtime.Failing),
		Stats:              path,
	}
	if failure := runtime.Failure; failure != nil {
		status.Failure = new(*failure)
	}
	if runtime.HasSession {
		status.SessionDetail = &api.SessionStatus{
			State: runtime.Session.State.String(),
			Seq:   runtime.Session.Seq, ReadinessVersion: runtime.Session.ReadinessVersion,
			Resource: api.ResourceRef(runtime.Session.Resource), EpisodeID: runtime.Session.EpisodeID,
			Accepting: runtime.Session.Accepting, UsableCapacity: runtime.Session.UsableCapacity,
			RecoveryRequired: runtime.Session.RecoveryRequired,
		}
	}
	if runtime.HasLatency {
		latency := runtime.Latency
		status.Latency = &latency
	}
	return status
}

func newGroupStatus(paths pathStatsIndex, group *outbound.DialerGroup, critical, async bool) api.GroupStatus {
	networks := paths.groups[group.Name]
	nodeCapacity := len(group.Dialers)
	if group.IsSelector() && !group.TrackAll() {
		// Usually only the selected node is visible between probes.
		nodeCapacity = min(1, nodeCapacity)
	}
	status := api.GroupStatus{
		Name:               group.Name,
		TargetKind:         group.TargetKind.String(),
		Policy:             group.DisplayPolicy(),
		Critical:           critical,
		ChecksConnectivity: group.ChecksConnectivity(),
		CheckAsync:         async,
		Stats:              sumNetworkStats(networks),
		Networks:           api.NetworkValues[api.PathStats](networks),
		Nodes:              make([]api.NodeStatus, 0, nodeCapacity),
	}
	if status.ChecksConnectivity {
		status.Connectivity, status.Availability = group.Connectivity()
	}
	selectedID := group.Selection()
	// Capture network selections before filtering so a concurrent switch cannot
	// leave selected_node_ids referring to an omitted candidate.
	for index := range common.NetworkIndex(common.NetworkTypeCount) {
		if selected := group.SelectedDialer(index.NetworkType()); selected != nil {
			status.SelectedNodeIDs[index] = selected.StatsID()
		}
	}
	for _, node := range group.Dialers {
		id := node.StatsID()
		path := paths.nodes[groupNodeKey{group: group.Name, nodeID: id}]
		if group.IsSelector() && id != selectedID && !slices.Contains(status.SelectedNodeIDs[:], id) &&
			path.ActiveConnections == 0 && !node.HasCheckActivity() {
			continue
		}
		status.Nodes = append(status.Nodes, newNodeStatus(path, group, node))
	}
	status.Health = groupHealthStatus(status)
	return status
}

// StatusSnapshot aggregates this plane's current runtime state. The caller must
// keep the plane alive until snapshot construction returns.
func (c *ControlPlane) StatusSnapshot(version string) *api.StatusSnapshot {
	traffic := stats.DefaultStore.TrafficSnapshot()
	snapshot := &api.StatusSnapshot{
		Schema:                    api.StatusSchemaVersion,
		Version:                   version,
		StartedAt:                 traffic.StartedAt,
		LastReloadAt:              stats.DefaultStore.LastReload(),
		Stats:                     sumNetworkStats(traffic.Networks),
		KernelDirect:              traffic.KernelDirect,
		DirectFallbackConnections: traffic.DirectFallbackConnections,
		Networks:                  api.NetworkValues[api.PathStats](traffic.Networks),
		Tables:                    c.tableStatuses(),
		Groups:                    c.groupStatuses(indexTrafficStats(traffic)),
	}
	snapshot.Uptime = time.Since(snapshot.StartedAt)
	snapshot.PluginStatus = c.PluginStatus()
	return snapshot
}

func (c *ControlPlane) DeviceStatus(ip netip.Addr, mac [6]byte) api.DeviceStatus {
	snapshot := stats.DefaultStore.DeviceTrafficSnapshot(mac)
	groups := snapshot.GroupTotals()
	outbounds := make([]api.DeviceOutboundStatus, 0, len(groups))
	for name, networks := range groups {
		outbounds = append(outbounds, api.DeviceOutboundStatus{Name: name, Stats: sumNetworkStats(networks)})
	}
	slices.SortFunc(outbounds, func(a, b api.DeviceOutboundStatus) int { return strings.Compare(a.Name, b.Name) })
	return api.DeviceStatus{
		Device: c.DeviceState(ip, mac), Scope: "userspace_upstream",
		StartedAt: snapshot.StartedAt, Stats: sumNetworkStats(snapshot.Networks),
		Networks:                  api.NetworkValues[api.PathStats](snapshot.Networks),
		DirectFallbackConnections: snapshot.DirectFallbackConnections, Outbounds: outbounds,
	}
}

// TrafficSeries returns the process-wide multi-window traffic rate series.
func (c *ControlPlane) TrafficSeries(window string) (api.TrafficSeriesResponse, error) {
	return stats.DefaultStore.TrafficSeries(window, time.Now())
}

// DeviceTrafficSeries returns the requesting device's multi-window traffic rate series.
func (c *ControlPlane) DeviceTrafficSeries(_ netip.Addr, mac [6]byte, window string) (api.TrafficSeriesResponse, error) {
	return stats.DefaultStore.DeviceTrafficSeries(mac, window, time.Now())
}

// GroupsStatus reads the current paths and their last observed connectivity.
// It does not select nodes or wait for connectivity checks.
func (c *ControlPlane) GroupsStatus() []api.GroupStatus {
	return c.groupStatuses(indexTrafficStats(stats.DefaultStore.TrafficSnapshot()))
}

func (c *ControlPlane) groupStatuses(paths pathStatsIndex) []api.GroupStatus {
	groups := make([]api.GroupStatus, 0, len(c.outbounds))
	for index, group := range c.outbounds {
		if group.Kind == outbound.GroupKindInvisible {
			continue
		}
		critical := index < len(c.criticalOutbounds) && c.criticalOutbounds[index]
		async := index < len(c.outboundCheckAsync) && c.outboundCheckAsync[index]
		groups = append(groups, newGroupStatus(paths, group, critical, async))
	}
	return groups
}
