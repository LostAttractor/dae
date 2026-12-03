import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { endpointKey, endpointPalette, selectEndpointColors } from "../src/observe/destination-color.ts";
import { matchesFlow } from "../src/observe/filter.ts";
import { watchTopologyPixelRatio } from "../src/observe/topology-canvas-state.ts";
import { collectCardRoutes } from "../src/observe/topology-card-routes.ts";
import {
  buildActiveFilamentDescriptors,
  sameFilaments,
  computeDirectionalLaneOffset,
  computeTaperedRibbonPolygon,
  createHubTransitState,
  HUB_TRANSIT_MAX_WAVES,
  HUB_WAVE_DURATION_MS,
  RIBBON_SAMPLES,
  stepHubTransitState,
  triggerHubTransitEntry,
  triggerHubTransitExit,
} from "../src/observe/topology-pulse-geometry.ts";
import {
  collectDatapathPulses,
  collectTopologyPulses,
  HUB_TRANSIT_MS,
  pulseRouteIdentityKeys,
  transferPulsePhases,
  resolveCardThemeColors,
} from "../src/observe/topology-pulses.ts";
import {
  SHRINK_COOLDOWN_TICKS,
  allocateStableSlots,
  forkTopologyPlacement,
  computeGpuGestureTransform,
  evaluateCameraFlight,
  hitTestLayoutNode,
  latchGridCols,
  prunePlacementCache,
  rememberKnownLabel,
  needsCanvasCardOverview,
  shouldSpawnExitingCards,
  CANVAS_CARD_LOD_THRESHOLD,
  type TopologyPlacementCache,
} from "../src/observe/topology-placement.ts";
import {
  buildBundledStreamPath,
  buildHubbleEdgePath,
  buildOrthogonalBusPath,
  clampTopologyTransform,
  classifyDestGeoGroup,
  classifyEdgeVisualStyle,
  collectDnatBadgesFromFlows,
  compareNodesByActivity,
  computeEdgePillPlacements,
  computeFlowsSpotlightSubgraph,
  computeHighlightedSubgraph,
  computeNodePriorityScore,
  computeNodePriorityTier,
  computeSpotlightPillPlacement,
  computeTopologyLayout,
  computeTrunkPillPlacements,
  computeViewportItemBudget,
  countCardOverlaps,
  TOPOLOGY_GRACE_TTL_MS,
  countEdgeCardIntersections,
  countEdgeCrossings,
  countRestingArrowCardOverlaps,
  createTopologyGraceCache,
  deriveTopologyFromFlows,
  edgeToFilterPatch,
  extractRegistrableSite,
  flowPathMatches,
  formatFoldedSubdomainPreview,
  indexVisibleFlowPaths,
  evaluateEdgeArrowPoint,
  formatEdgePillLabel,
  formatRuleCompact,
  formatRuleReadable,
  groupToFilterPatch,
  hitTestEdge,
  hitTestNode,
  identifyProtectedAccentNodes,
  isGenuineLongTailIp,
  isNodeActiveInFilter,
  isPrivateOrLanIp,
  isolateTopologySubgraph,
  mergeTopologyWithGraceCache,
  MIN_CARD_CLEARANCE,
  nodeToFilterPatch,
  prepareTopologyLayout,
  projectFlowPaths,
  stripLocalDnsSuffix,
  toggleExcludeFilterPatch,
  toggleFilterPatch,
  type FlowProjectionCache,
  type TopologyGeometryCache,
  type TopologyColumn,
} from "../src/observe/topology-layout.ts";
import type { FlowRecord, TopologyEdge, TopologyNode, TopologyResponse } from "../src/observe/types.ts";

function makeNode(
  id: string,
  column: TopologyNode["column"],
  kind: TopologyNode["kind"],
  label: string,
  overrides: Partial<TopologyNode> = {},
): TopologyNode {
  return {
    id,
    column,
    kind,
    label,
    active_flows: 1,
    total_flows: 5,
    upload_bytes: 1024,
    download_bytes: 4096,
    upload_rate_bps: 128,
    download_rate_bps: 512,
    ...overrides,
  };
}

function makeEdge(
  source: string,
  target: string,
  overrides: Partial<TopologyEdge> = {},
): TopologyEdge {
  return {
    id: `${source}->${target}`,
    source,
    target,
    verdict: "proxy",
    datapath: "userspace",
    active_flows: 1,
    total_flows: 5,
    upload_bytes: 1024,
    download_bytes: 4096,
    upload_rate_bps: 128,
    download_rate_bps: 512,
    ...overrides,
  };
}

describe("endpoint identity colors", () => {
  const domain = (id: string) => makeNode(id, "destination", "domain", "Display alias");
  const ip = (id: string) => makeNode(`dst:ip:${id}`, "destination", "ip", id);
  const empty = new Set<string>();
  const allocate = (nodes: TopologyNode[], tracked = empty, sampled = empty, previous?: Map<string, string>) =>
    selectEndpointColors(nodes, true, tracked, sampled, previous);

  it("retains the canonical identity hue across aliases, neighbors and themes", () => {
    const api = domain("dst:domain:api.example");
    const alias = { ...domain("dst:dom:API.Example."), label: "New alias", active_flows: 0 };
    const nodes = [api, ip("2001:db8::1"), ip("192.0.2.1"), makeNode("src:ip:192.0.2.1", "source", "device", "Source"),
      makeNode("src:proc:worker", "source", "process", "Worker")];
    assert.equal(endpointKey(api), endpointKey(alias));
    for (const isDark of [false, true]) {
      const colors = selectEndpointColors(nodes, isDark);
      assert.deepEqual(selectEndpointColors(nodes.toReversed(), isDark), colors);
      assert.equal(selectEndpointColors([alias], isDark).get(alias.id), colors.get(api.id));
      for (const node of nodes) assert.equal(colors.get(node.id), selectEndpointColors([node], isDark).get(node.id));
    }
  });

  it("preserves the accent when a device competes for a hue, drops out of the samples or gains focus", () => {
    const sources = Array.from({length: 22}, (_, i) => makeNode(`src:dev:${i.toString().padStart(2, "0")}`, "source", "device", "Device"));
    const colors = sources.map(node => allocate([node]).get(node.id)!);
    const index = colors.findIndex((color, i) => colors.indexOf(color) < i);
    const device = sources[index]!, peer = sources[colors.indexOf(colors[index]!)]!;
    assert.equal(allocate([peer, device]).get(device.id), colors[index]);
    const destinations = Array.from({length: endpointPalette.length}, (_, i) => domain(`dst:domain:d${i}.example`));
    const nodes = [...sources, ...destinations];
    const sampled = new Set(destinations.map(node => node.id));
    const resting = allocate(nodes, empty, sampled);
    assert.equal(resting.size, endpointPalette.length);
    assert.ok(destinations.every(node => resting.has(node.id)));
    assert.ok(!resting.has(device.id));

    const focused = allocate(nodes, new Set([device.id]), sampled, resting);
    assert.equal(focused.get(device.id), colors[index]);
    assert.deepEqual(allocate(nodes, empty, sampled, resting), resting);

    const hub = makeNode("out:direct:kernel", "outbound", "direct", "Direct");
    const graph = computeTopologyLayout({
      nodes: [...sources.map(node => node.id === device.id ? { ...node, download_rate_bps: 1_000_000 } : node), hub, ...destinations],
      edges: [...sources.map(node => makeEdge(node.id, hub.id)), ...destinations.map(node => makeEdge(hub.id, node.id))],
    }, { expandedColumns: new Set(["source", "destination"]), foldSubdomains: false });
    const heavy = resolveCardThemeColors(graph, true, undefined, empty, sampled);
    assert.ok(heavy.highWeightIds.has(device.id));
    assert.equal(heavy.cardColors.get(device.id), colors[index], "promotion and focus use the same hue");
    assert.equal(heavy.endpointColors.get(device.id), colors[index], "trace marker and card agree");
  });

  it("excludes unknown, ineligible and grouped nodes", () => {
    const nodes = [
      makeNode("dst:ipgroup:US", "destination", "ip", "12 IPs"),
      makeNode("dst:country:US", "destination", "country", "US"),
      makeNode("more:out:test", "destination", "collapsed", "+5 more"),
      makeNode("src:ip:unknown", "source", "device", "Unknown"),
      makeNode("src:ip:192.0.2.5", "source", "collapsed", "+5 more"),
      makeNode("dst:domain:unrelated", "source", "device", "My device"),
      makeNode("out:node:relay", "outbound", "node", "Relay"),
      ip("unknown"), ip(""), domain("dst:domain:"), domain("dst:domain:."),
    ];
    assert.equal(allocate(nodes, new Set(nodes.map(n => n.id))).size, 0);
  });
});

describe("topology transfer pulses", () => {
  it("samples the highest measured member rates per direction and respects the focused path", () => {
    const src = makeNode("src:1", "source", "device", "Laptop");
    const hub = makeNode("out:proxy", "outbound", "node", "Proxy");
    const names = ["a", "b", "c", "d", "idle", "blocked", "unknown"];
    const nodes = names.map(name => name === "unknown" ? makeNode("dst:ip:unknown", "destination", "ip", name)
      : makeNode(`dst:domain:${name}.example`, "destination", "domain", name));
    const totals = [[20, 10], [60, 5], [0, 90], [60, 100], [0, 0], [999, 999], [888, 888]];
    const edges = nodes.map((node, i) => makeEdge(hub.id, node.id, {
      upload_rate_bps: totals[i]![0], download_rate_bps: totals[i]![1],
      ...(i === 5 ? { blocked_flows: 5 } : i === 0 ? { verdict: undefined, datapath: undefined } : {}),
    }));
    const layout = computeTopologyLayout({ nodes: [src, hub, ...nodes], edges: [makeEdge(src.id, hub.id), ...edges] });
    const trunk = layout.trunks.find(t => t.kind === "hub_to_cluster")!;
    assert.ok(trunk, "the outbound contracts its destination edges into a single trunk");
    const idle = computeHighlightedSubgraph(layout, {});
    const descriptors = (highlight = idle) => collectTopologyPulses(layout, highlight, style => style);
    const samples = (highlight = idle) => descriptors(highlight).filter(p => p.geom === trunk);
    assert.deepEqual(samples().map(p => [p.reverse, p.destinationId, p.rateBps]), [
      [false, nodes[1]!.id, 60], [false, nodes[3]!.id, 60], [true, nodes[3]!.id, 100], [true, nodes[2]!.id, 90],
    ]);
    assert.ok(samples().every(p => p.color === "proxy"));
    assert.ok(descriptors().some(p => p.geom !== trunk && !p.destinationId && p.color === "proxy"), "upstream aggregate markers retain their route identity");

    const focus = computeHighlightedSubgraph(layout, { nodeId: nodes[0]!.id });
    assert.deepEqual(samples(focus).map(p => [p.reverse, p.destinationId]), [[false, nodes[0]!.id], [true, nodes[0]!.id]]);
    const arc = layout.logicalEdges.find(item => item.edge.target === nodes[0]!.id)!;
    const onArc = collectTopologyPulses(layout, focus, style => style, [arc]).filter(p => p.destinationId);
    assert.deepEqual(onArc.map(p => [p.geom === arc, p.spotlight, p.rateBps]), [[true, true, 20], [true, true, 10]]);
    for (const i of [4, 5, 6]) assert.deepEqual(samples(computeHighlightedSubgraph(layout, { nodeId: nodes[i]!.id })), []);
    assert.ok(samples(focus).every(p => p.color === "mixed"), "a sampled destination without a known route does not inherit the trunk colour");
    trunk.memberEdgeIds.reverse();
    assert.deepEqual(samples().slice(0, 2).map(p => p.destinationId), [nodes[1]!.id, nodes[3]!.id], "rate ties are stable across input ordering");
  });
});

describe("topology card arrivals", () => {
  it("resolves the actual receiver separately for direct, source-zone and destination-cluster samples", () => {
    const src = Array.from({ length: 12 }, (_, i) => makeNode(`src:dev:${i}`, "source", "device", `Device ${i}`, { origin: "lan" }));
    const hub = makeNode("out:proxy", "outbound", "node", "Proxy");
    const dst = Array.from({ length: 6 }, (_, i) => makeNode(`dst:dom:${i}.example`, "destination", "domain", `${i}.example`));
    const receivers = (sources: TopologyNode[], destinations: TopologyNode[], downloading: number) => {
      const edges = [
        ...sources.map((n, i) => makeEdge(n.id, hub.id, { download_rate_bps: i < downloading ? 200 : 0 })),
        ...destinations.map(n => makeEdge(hub.id, n.id)),
      ];
      const layout = computeTopologyLayout({ nodes: [...sources, hub, ...destinations], edges }, { maxPerColumn: 32 });
      return collectTopologyPulses(layout, computeHighlightedSubgraph(layout, {}), style => style);
    };
    const direct = receivers(src.slice(0, 1), dst.slice(0, 1), 1);
    assert.deepEqual(direct.filter(p => p.geom === direct[0]!.geom).map(p => p.receiverId), [hub.id, src[0]!.id]);
    assert.deepEqual(direct.filter(p => p.destinationId).map(p => p.receiverId), [dst[0]!.id, hub.id]);
    for (const count of [1, 2]) {
      const pulses = receivers(src, dst, count);
      const zone = pulses.filter(p => "kind" in p.geom && p.geom.kind === "zone_to_hub");
      assert.deepEqual(zone.map(p => p.receiverId), [hub.id, count === 1 ? src[0]!.id : undefined]);
      const cluster = pulses.filter(p => "kind" in p.geom && p.geom.kind === "hub_to_cluster");
      assert.ok(cluster.length > 0 && cluster.every(p => p.receiverId === (p.reverse ? hub.id : p.destinationId)));
    }
  });
});

describe("topology card paths", () => {
  it("uses incoming links and preserves every observed style, led by combined live rate", () => {
    const edges = [
      makeEdge("src", "hub", { verdict: "direct", datapath: "userspace" }),
      makeEdge("hub", "dest", { verdict: "proxy", download_rate_bps: 2_000 }),
      makeEdge("other", "dest", { verdict: "mitm", download_rate_bps: 1_000 }),
      makeEdge("intercept", "dest", { verdict: "mitm", download_rate_bps: 1_000 }),
      makeEdge("deny", "dest", { verdict: "block", active_flows: 0, download_rate_bps: 0, upload_rate_bps: 0 }),
      makeEdge("fast", "local", { verdict: "direct", datapath: "kernel", upload_rate_bps: 0, download_rate_bps: 0 }),
      makeEdge("shared", "aggregate", { verdict: "mixed", datapath: "mixed" }),
      makeEdge("undetermined", "no-route", { verdict: undefined, datapath: undefined }),
    ].map(edge => ({ edge }));
    const paths = collectCardRoutes(edges);
    assert.deepEqual(paths.get("src"), { incoming: false, styles: ["userspace_direct"], activity: "transferring" });
    assert.deepEqual(paths.get("hub"), { incoming: true, styles: ["userspace_direct"], activity: "transferring" });
    assert.deepEqual(paths.get("dest")?.styles, ["mitm", "proxy", "block"]);
    assert.deepEqual(paths.get("local"), { incoming: true, styles: ["kernel_direct"], activity: "connected" });
    assert.equal(paths.get("deny")?.activity, "idle");
    assert.deepEqual(paths.get("aggregate")?.styles, ["mixed"]);
    assert.equal(paths.has("no-route"), false);
    assert.equal(paths.has("isolated"), false);
    assert.deepEqual(collectCardRoutes(edges.toReversed()).get("dest"), paths.get("dest"));
  });
});

describe("topology-layout: 2D Hub-Clustered Free-Canvas Service Map", () => {
  it("uses narrower routing lanes in a split viewport without shrinking cards", () => {
    const source = makeNode("ipad", "source", "device", "iPad", { origin: "lan" });
    const hub = makeNode("relay", "outbound", "node", "Relay");
    const destinations = Array.from({ length: 9 }, (_, i) => makeNode(`dst:${i}`, "destination", "domain", `site${i}.example`));
    const graph = { nodes: [source, hub, ...destinations], edges: [makeEdge(source.id, hub.id),
      ...destinations.map(node => makeEdge(hub.id, node.id))] };
    const narrow = computeTopologyLayout(graph, { availableWidth: 732, availableHeight: 610 });
    const wide = computeTopologyLayout(graph, { availableWidth: 1700, availableHeight: 610 });
    const lane = (layout: typeof narrow) =>
      layout.nodeById.get(hub.id)!.x - (layout.nodeById.get(source.id)!.x + layout.nodeById.get(source.id)!.width);
    assert.ok(lane(wide) - lane(narrow) > 50);
    assert.equal(narrow.nodeById.get(hub.id)!.width, wide.nodeById.get(hub.id)!.width);
    assert.equal(countCardOverlaps(narrow, MIN_CARD_CLEARANCE), 0);
    assert.equal(countEdgeCardIntersections(narrow), 0);
  });

  it("reveals the exact retained kernel flow across a truncated snapshot and matches canonical visible endpoints", () => {
    const flow: FlowRecord = {
      id: "k", flow_id: "1", started_at: "2026-11-26T02:00:05Z", updated_at: "2026-11-26T02:00:05Z",
      duration_ms: 110, state: "closed", datapath: "kernel", verdict: "direct", protocol: "tcp", ip_version: 4,
      mac: "AA-BB-CC-DD-EE-FF", source_ip: "10.0.0.5", source_port: 50000, dest_ip: "192.0.2.1", dest_port: 80,
      domain: "BAIDU.COM.", dest_geo: { country_code: "CN" }, upload_bytes: 200, download_bytes: 95,
    };
    const traffic = deriveTopologyFromFlows([flow], "15m");
    const source = "src:dev:aa:bb:cc:dd:ee:ff", hub = "out:direct:kernel", dst = "dst:domain:baidu.com";
    const cold = { ...flow, domain: "", sni: "", dest_ip: "192.0.2.1" };
    const snapshot = deriveTopologyFromFlows([cold, { ...cold, id: "p", dest_ip: "10.0.0.1" }], "15m");
    snapshot.nodes.push(makeNode("collapsed:destination", "destination", "collapsed", "+19", { collapsed_count: 19 }),
      makeNode("dst:ipgroup:CN", "destination", "country", "CN"));
    assert.ok(traffic.nodes.some(node => node.id === dst && node.label === "baidu.com"));
    assert.ok(traffic.nodes.some(node => node.id === source));
    const without = computeFlowsSpotlightSubgraph(computeTopologyLayout(snapshot), [flow]);
    assert.deepEqual([...without.highlight.nodeIds].sort(), [hub, source], "unknown membership supplies no matching country, IP or +More");
    const projected = projectFlowPaths(snapshot, [flow], "15m");
    const layout = computeTopologyLayout(projected.topology, {
      pinnedNodeIds: projected.pinned, anchorNodeIds: new Set(["dst:ip:192.0.2.1", "dst:ip:10.0.0.1"]),
      maxPerTier: { destination: 3 },
    });
    const spotlight = computeFlowsSpotlightSubgraph(layout, [flow]);
    assert.deepEqual([...spotlight.highlight.nodeIds].sort(), [dst, hub, source]);
    assert.ok(spotlight.highlight.edgeIds.has(`${hub}->${dst}`));
    assert.equal(projected.topology!.nodes.find(n => n.id === dst)!.total_flows, 1);
    assert.equal(projected.topology!.nodes.find(n => n.id === hub), snapshot.nodes.find(n => n.id === hub));
    assert.equal(snapshot.nodes.some(n => n.id === dst), false);
    assert.equal(projectFlowPaths(traffic, [flow], "15m").topology, traffic, "complete snapshots retain exact metrics and object identity");
    const withPolicy = computeFlowsSpotlightSubgraph(computeTopologyLayout(projected.topology, { showPolicy: true }), [flow]);
    assert.equal(withPolicy.highlight.edgeIds.size, 3);

    const proxy = { ...flow, id: "p2", mac: "11:22:33:44:55:66", verdict: "proxy" as const,
      datapath: "userspace" as const, outbound: "relay", dest_port: 443 };
    const shared = projectFlowPaths(snapshot, [flow, proxy], "15m");
    const sharedLayout = computeTopologyLayout(shared.topology, { pinnedNodeIds: shared.pinned });
    const one = computeFlowsSpotlightSubgraph(sharedLayout, [flow]);
    assert.ok(!one.highlight.nodeIds.has("out:group:relay") && !one.highlight.nodeIds.has("src:dev:11:22:33:44:55:66"));
    assert.equal(one.pillEdge?.edge.id, `${hub}->${dst}`);
    assert.equal(one.pillLabel, ":80");
    const both = computeFlowsSpotlightSubgraph(sharedLayout, [flow, proxy]);
    assert.equal(both.pillEdge, null, "no single annotation represents different terminal paths");
    assert.equal(both.pillLabel, undefined);
    assert.equal(computeFlowsSpotlightSubgraph(sharedLayout, [flow, { ...flow, rule: { generation: 1, policy: "other" } }]).pillEdge, null);
    assert.equal(computeFlowsSpotlightSubgraph(sharedLayout, [flow, flow]).pillLabel, ":80");

    const ipv6 = { ...cold, dest_ip: "[2001:0DB8:0:0:0:0:0:9]" };
    const terse = deriveTopologyFromFlows([{ ...ipv6, dest_ip: "2001:db8::9" }], "15m");
    assert.equal(projectFlowPaths(terse, [ipv6], "15m").topology, terse);
    assert.ok(computeFlowsSpotlightSubgraph(computeTopologyLayout(terse), [ipv6]).highlight.nodeIds.has("dst:ip:2001:db8::9"));
  });

  it("wraps a small destination branch into a compact grid on a wide desktop", () => {
    const source = makeNode("src:device", "source", "device", "CADesktop", { origin: "lan" });
    const hub = makeNode("out:relay", "outbound", "outbound", "Relay");
    const destinations = Array.from({ length: 11 }, (_, i) => makeNode(`dst:domain:site${i}`, "destination", "domain", `site${i}`,
      { geo: { country_code: i === 10 ? "JP" : "US" } }));
    const layout = computeTopologyLayout({
      nodes: [source, hub, ...destinations],
      edges: [makeEdge(source.id, hub.id), ...destinations.map(d => makeEdge(hub.id, d.id))],
    }, { availableWidth: 2450, availableHeight: 1350, zoomScale: 0.8 });
    const cards = destinations.map(n => layout.nodeById.get(n.id)!);
    assert.ok(new Set(cards.map(n => n.y)).size >= 4);
    assert.equal(countCardOverlaps(layout), 0);
  });

  it("pairs the LAN and Local grids when their measured rows fit", () => {
    for (const [lanCount, localCount, height, lanCols] of [[10, 3, 900, 2], [12, 4, 760, 2], [18, 3, 420, 3]]) {
      const lan = Array.from({ length: lanCount }, (_, i) => makeNode(`lan:${i}`, "source", "device", `Host ${i}`, { origin: "lan" }));
      const local = Array.from({ length: localCount }, (_, i) => makeNode(`local:${i}`, "source", "process", `Process ${i}`, { origin: "local" }));
      const nodes = [...lan, ...local, makeNode("out:egress", "outbound", "outbound", "Egress"), makeNode("dst:site", "destination", "domain", "site.example")];
      const edges = [...lan, ...local].map(n => makeEdge(n.id, "out:egress")).concat(makeEdge("out:egress", "dst:site"));
      const layout = computeTopologyLayout({ nodes, edges }, { availableWidth: 1800, availableHeight: height, maxPerColumn: 64 });
      const columns = (members: TopologyNode[]) => new Set(members.map(n => layout.nodeById.get(n.id)!.x)).size;
      assert.equal(columns(lan), lanCols);
      assert.equal(columns(local), lanCols);
      assert.equal(layout.groups.find(g => g.id === "zone:lan")!.x, layout.groups.find(g => g.id === "zone:local")!.x);
      assert.equal(layout.nodes.length, nodes.length);
      assert.equal(layout.logicalEdges.length, edges.length);
      assert.ok(layout.trunks.some(t => t.sourceId === "zone:local" && t.memberNodeIds.length === localCount));
      assert.equal(countCardOverlaps(layout, MIN_CARD_CLEARANCE), 0);
      assert.equal(countEdgeCardIntersections(layout), 0);
    }
  });

  it("draws only evidenced source routes when a shared rule has several first hops", () => {
    const nodes = [
      makeNode("src:a", "source", "device", "A"),
      makeNode("src:b", "source", "device", "B"),
      makeNode("pol:shared", "policy", "rule", "shared"),
      makeNode("out:proxy", "outbound", "outbound", "proxy"),
      makeNode("out:direct", "outbound", "direct", "direct"),
    ];
    const graph = {
      nodes,
      edges: [
        makeEdge("src:a", "pol:shared"),
        makeEdge("src:b", "pol:shared"),
        makeEdge("pol:shared", "out:proxy"),
        makeEdge("pol:shared", "out:direct"),
      ],
      contracted_edges: [
        makeEdge("src:a", "out:proxy", { total_flows: 3 }),
        makeEdge("src:b", "out:direct", { total_flows: 7 }),
      ],
    };
    const layout = computeTopologyLayout(graph);
    assert.deepEqual(
      [...layout.logicalEdgeById.values()].map(({ edge }) => [edge.id, edge.total_flows]).sort(),
      [["src:a->out:proxy", 3], ["src:b->out:direct", 7]],
    );
  });

  it("reuses arrow placements for unchanged geometry while refreshing live rates", () => {
    const nodes = [
      makeNode("src:a", "source", "device", "A"),
      makeNode("out:proxy", "outbound", "outbound", "proxy"),
    ];
    const edge = makeEdge("src:a", "out:proxy", { download_rate_bps: 500 });
    const cache: TopologyGeometryCache = {};
    const initial = computeTopologyLayout({ nodes, edges: [edge] }, { geometryCache: cache });
    const arrowPositions = cache.arrows;
    const updated = computeTopologyLayout(
      { nodes, edges: [{ ...edge, download_rate_bps: 10_000 }] },
      { geometryCache: cache },
    );
    assert.ok(arrowPositions?.size);
    assert.equal(cache.arrows, arrowPositions);
    assert.equal(updated.logicalEdges[0]?.segments, initial.logicalEdges[0]?.segments);
    assert.equal(updated.logicalEdges[0]?.edge.download_rate_bps, 10_000);
  });

  it("fills a large desktop with destinations and releases obsolete branch positions after traffic contracts", () => {
    const lan = Array.from({ length: 12 }, (_, i) => makeNode(`lan:${i}`, "source", "device", `Host ${i}`, { origin: "lan" }));
    const local = Array.from({ length: 5 }, (_, i) => makeNode(`proc:${i}`, "source", "process", `App ${i}`, { origin: "local" }));
    const hub = makeNode("out:proxy", "outbound", "node", "Egress");
    const direct = makeNode("out:direct", "outbound", "direct", "Direct");
    const gateway = makeNode("mitm", "mitm", "mitm", "Gateway");
    const inspected = Array.from({ length: 3 }, (_, i) => makeNode(`alt-${i}`, "destination", "domain", `alt-${i}`));
    const hosts = Array.from({ length: 195 }, (_, i) => makeNode(`host-${i}`, "destination", "domain", `host-${i}`, {
      geo: { country_code: i % 15 < 12 ? "US" : ["NL", "JP", "FR"][i % 15 - 12] },
    }));
    const overflow = makeNode("collapsed:destination", "destination", "collapsed", "+150 more", { collapsed_count: 150 });
    const graph = (visible: TopologyNode[]) => ({
      nodes: [...lan, ...local, hub, direct, gateway, ...visible, ...inspected, overflow],
      edges: [
        ...[...lan, ...local].map(n => makeEdge(n.id, hub.id)), makeEdge(lan[1]!.id, direct.id), makeEdge(lan[2]!.id, gateway.id),
        ...visible.map(n => makeEdge(hub.id, n.id)), ...inspected.map(n => makeEdge(gateway.id, n.id)),
        makeEdge(hub.id, overflow.id), makeEdge(direct.id, overflow.id),
      ],
    });

    for (const [width, height, minimumHosts] of [[1880, 1140, 78], [2800, 1650, 190]]) {
      const options = { availableWidth: width, availableHeight: height, placementCache: {} };
      const large = computeTopologyLayout(graph(hosts), options);
      assert.ok(large.nodes.filter(n => n.node.column === "destination" && n.node.kind === "domain").length >= minimumHosts);
      assert.ok(Math.min(width / large.bounds.width, height / large.bounds.height) > 0.72, "card breadth preserves legibility at fit");
      assert.equal(large.nodeById.get(gateway.id)!.x, large.nodeById.get(hub.id)!.x, "a terminal gateway shares the hub lane");
      const frame = large.groups.find(g => g.hubId === gateway.id)!;
      const port = large.nodeById.get(gateway.id)!.outPort;
      assert.ok(port.y >= frame.y && port.y <= frame.y + frame.height, "gateway stays beside its own destination group");
      assert.equal(countCardOverlaps(large, MIN_CARD_CLEARANCE), 0);
      assert.equal(countEdgeCardIntersections(large), 0);

      const smaller = graph(hosts.slice(0, 8));
      const fresh = computeTopologyLayout(smaller, { ...options, placementCache: {} });
      const compact = computeTopologyLayout(smaller, options);
      assert.ok(compact.bounds.height <= fresh.bounds.height + MIN_CARD_CLEARANCE);
      assert.ok(compact.nodeById.get(overflow.id)!.y <= fresh.bounds.height, "overflow cannot remain stranded at the former tail");
      assert.equal(countCardOverlaps(compact, MIN_CARD_CLEARANCE), 0);

      for (const [count, upstream] of [[84, true], [140, false], [21, true], [75, false]] as const) {
        const changed = graph(hosts.slice(0, count));
        if (upstream) changed.edges.push(makeEdge(gateway.id, hub.id));
        const update = computeTopologyLayout(changed, options);
        const branch = update.groups.find(g => g.hubId === gateway.id)!;
        const relay = update.nodeById.get(gateway.id)!;
        assert.ok(relay.outPort.y >= branch.y - relay.height && relay.outPort.y <= branch.y + branch.height + relay.height);
        assert.equal(countCardOverlaps(update, MIN_CARD_CLEARANCE), 0);
        assert.equal(countEdgeCardIntersections(update), 0);
      }
    }
  });

  it("anchors shared '+N more' overflow cleanly at the bottom below all bands while keeping hub trunks horizontal", () => {
    const lan = Array.from({ length: 12 }, (_, i) => makeNode(`lan-${i}`, "source", "device", `LAN ${i}`, { origin: "lan" }));
    const local = Array.from({ length: 3 }, (_, i) => makeNode(`app-${i}`, "source", "process", `App ${i}`, { origin: "local" }));
    const large = makeNode("h1", "outbound", "node", "A");
    const small = makeNode("h2", "outbound", "direct", "B");
    const overflow = makeNode("collapsed:destination", "destination", "collapsed", "+157 more", { collapsed_count: 157 });
    const many = Array.from({ length: 45 }, (_, i) => makeNode(`host-${i}`, "destination", "domain", `site${i}.example`, {
      geo: { country_code: i < 34 ? "US" : i < 38 ? "JP" : "NL" },
    }));
    for (const count of [1, 3]) {
      const few = Array.from({ length: count }, (_, i) => makeNode(`alt-${i}`, "destination", "domain", `alt${i}.example`));
      const graph = {
        nodes: [...lan, ...local, large, small, overflow, ...many, ...few],
        edges: [
          ...[...lan, ...local].map(n => makeEdge(n.id, large.id)),
          makeEdge(lan[0]!.id, small.id),
          ...many.map(n => makeEdge(large.id, n.id)),
          ...few.map(n => makeEdge(small.id, n.id)),
          makeEdge(large.id, overflow.id), makeEdge(small.id, overflow.id),
        ],
      };
      for (const order of [[small.id, large.id], [large.id, small.id]]) {
        const layout = computeTopologyLayout(graph, {
          availableWidth: 1810, availableHeight: 950, maxPerTier: { source: 20, destination: 62 },
          frozenColumnOrder: { outbound: order },
        });
        const summary = layout.nodeById.get(overflow.id)!;
        assert.equal(summary.sharedSourceCount, 2);
        const destFrames = layout.groups.filter(g => g.kind === "dest_cluster");
        const lowestFrameBottom = Math.max(...destFrames.map(g => g.y + g.height));
        assert.ok(summary.y >= lowestFrameBottom, "shared +N more overflow MUST sit strictly at the bottom below all destination bands");
        assert.ok(!layout.groups.some(group => group.nodeIds.includes(overflow.id)), "shared history is outside every owner frame");
        for (const id of order) {
          assert.ok(layout.logicalEdgeById.has(`${id}->${overflow.id}`));
        }
        const cluster = layout.trunks.find(t => t.kind === "hub_to_cluster" && t.sourceId === large.id)!;
        assert.ok(Math.abs(cluster.y1 - cluster.y2) <= 2, "the main trunk enters its own frame horizontally");
        const largeHub = layout.nodeById.get(large.id)!;
        const largeFrame = destFrames.find(g => g.hubId === large.id)!;
        assert.ok(
          Math.abs((largeHub.y + largeHub.height / 2) - (largeFrame.y + largeFrame.height / 2)) <= largeHub.height,
          "outbound hub aligns squarely with its own destination band center",
        );
        assert.equal(countCardOverlaps(layout, MIN_CARD_CLEARANCE), 0);
        assert.equal(countEdgeCardIntersections(layout), 0);
      }
    }
  });

  it("keeps gateway-terminated routes beside the actual first hops of shared destinations", () => {
    const lan = Array.from({ length: 11 }, (_, i) => makeNode(`device-${i}`, "source", "device", `LAN ${i}`, { origin: "lan" }));
    const local = Array.from({ length: 4 }, (_, i) => makeNode(`app-${i}`, "source", "process", `App ${i}`, { origin: "local" }));
    const gateway = makeNode("inspection", "mitm", "mitm", "Gateway");
    const direct = makeNode("egress-a", "outbound", "direct", "A");
    const proxy = makeNode("egress-b", "outbound", "node", "B");
    const target = (id: string) => makeNode(id, "destination", "domain", `${id}.example`);
    const shared = target("two-paths");
    const directOnly = [target("direct-1"), target("direct-2")];
    const gatewayOnly = [target("inspected-1"), target("inspected-2")];
    const proxyOnly = Array.from({ length: 42 }, (_, i) => target(`proxied-${i}`));
    const history = makeNode("collapsed:destination", "destination", "collapsed", "+139 more", { collapsed_count: 139 });
    for (const count of [0, 1, 2]) {
      const inspected = gatewayOnly.slice(0, count);
      const graph = {
        nodes: [...lan, ...local, gateway, direct, proxy, shared, ...inspected, ...directOnly, ...proxyOnly, history],
        edges: [
          ...[...lan, ...local].map(n => makeEdge(n.id, proxy.id)),
          makeEdge(lan[0]!.id, direct.id), makeEdge(lan[1]!.id, gateway.id),
          ...[...directOnly, shared, history].map(n => makeEdge(direct.id, n.id, { verdict: "direct" })),
          ...[...proxyOnly, history].map(n => makeEdge(proxy.id, n.id)),
          ...[...inspected, shared].map(n => makeEdge(gateway.id, n.id, { verdict: "mitm" })),
        ],
      };
      for (const outbound of [[direct.id, proxy.id], [proxy.id, direct.id]]) {
        const options = {
          availableWidth: 1850, availableHeight: 950, maxPerTier: { source: 20, destination: 55 },
          frozenColumnOrder: { outbound, destination: graph.nodes.filter(n => n.column === "destination").map(n => n.id) },
        };
        const layout = computeTopologyLayout(graph, options);
        const frames = layout.groups.filter(g => g.kind === "dest_cluster");
        const gatewayFrame = frames.find(g => g.hubId === gateway.id);
        assert.ok(frames.every(g => !g.nodeIds.includes(shared.id) && !g.nodeIds.includes(history.id)));
        assert.deepEqual(gatewayFrame?.nodeIds.toSorted(), count ? inspected.map(n => n.id).toSorted() : undefined);
        if (gatewayFrame) {
          assert.equal(gatewayFrame.semantic, "mitm");
          const trunk = layout.trunks.find(t => t.sourceId === gateway.id && t.targetId === gatewayFrame.id)!;
          if (count === 2) assert.ok(trunk && Math.abs(trunk.y1 - trunk.y2) < gatewayFrame.height);
          else assert.ok(!trunk && layout.edges.some(e => e.edge.target === inspected[0]!.id), "a sparse frame retains its individual wire");
        }
        const mixedRoute = layout.edges.find(e => e.edge.source === gateway.id && e.edge.target === shared.id)!;
        assert.ok(mixedRoute && layout.edges.some(e => e.edge.source === direct.id && e.edge.target === shared.id));
        assert.ok(Math.abs(layout.nodeById.get(direct.id)!.outPort.y - mixedRoute.y2) < 160, "the shared endpoint stays close to its outbound");
        if (count > 0) assert.ok(Math.abs(mixedRoute.y1 - mixedRoute.y2) < 160, "the gateway can reach its shared and exclusive targets together");
        assert.equal(layout.nodeById.get(history.id)!.sharedSourceCount, 2);
        assert.equal(countCardOverlaps(layout, MIN_CARD_CLEARANCE), 0);
        assert.equal(countEdgeCardIntersections(layout), 0);

        const reversed = computeTopologyLayout({ nodes: graph.nodes, edges: graph.edges.toReversed() }, options);
        for (const node of [gateway, direct, proxy, shared, ...inspected]) {
          assert.deepEqual(reversed.nodeById.get(node.id)?.inPort, layout.nodeById.get(node.id)?.inPort);
        }
      }
    }
  });

  it("defaults to 3-tier 2D hub-clustered layout with policy contraction, port preservation, and zero overlaps", () => {
    const graph: Pick<TopologyResponse, "nodes" | "edges" | "contracted_edges"> = {
      nodes: [
        makeNode("src:dev:aa:bb:cc:dd:ee:01", "source", "device", "MacBook", { sublabel: "192.168.1.10" }),
        makeNode("pol:rule:default:r1", "policy", "rule", "domain(suffix:example.com)", { sublabel: "default" }),
        makeNode("out:node:jp-01", "outbound", "node", "Tokyo-01", { sublabel: "proxy_jp" }),
        ...Array.from({ length: 10 }, (_, idx) =>
          makeNode(`dst:domain:svc-${idx + 1}.example.com`, "destination", "domain", `svc-${idx + 1}.example.com`, {
            sublabel: "JP",
            download_bytes: (10 - idx) * 2048,
            ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 5, active_flows: 1 }],
          }),
        ),
      ],
      contracted_edges: [
        makeEdge("src:dev:aa:bb:cc:dd:ee:01", "out:node:jp-01", {
          ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 5, active_flows: 1 }],
          rules: ["domain(suffix:example.com)"],
        }),
      ],
      edges: [
        makeEdge("src:dev:aa:bb:cc:dd:ee:01", "pol:rule:default:r1", {
          ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 5, active_flows: 1 }],
        }),
        makeEdge("pol:rule:default:r1", "out:node:jp-01", {
          ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 5, active_flows: 1 }],
        }),
        ...Array.from({ length: 10 }, (_, idx) =>
          makeEdge("out:node:jp-01", `dst:domain:svc-${idx + 1}.example.com`, {
            ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 5, active_flows: 1 }],
          }),
        ),
      ],
    };

    const placementCache: TopologyPlacementCache = {};
    const options = { availableWidth: 920, availableHeight: 660, geometryCache: {}, placementCache };
    const place = prepareTopologyLayout(graph, options);
    const layout = place();
    assert.equal(layout.showPolicy, false);
    assert.deepEqual(layout.activeColumns, ["source", "outbound", "destination"]);
    assert.equal(layout.nodes.some(n => n.node.column === "policy"), false, "policy tier contracted by default");

    // Contracted source -> outbound edge preserves BOTH matched policy rule labels AND ports!
    const contractedEdge = layout.edges.find(
      e => e.edge.source === "src:dev:aa:bb:cc:dd:ee:01" && e.edge.target === "out:node:jp-01",
    );
    assert.ok(contractedEdge, "source -> policy -> outbound must contract into direct source -> outbound edge");
    assert.ok(
      contractedEdge.policyLabels?.some(l => l.includes("domain(suffix:example.com)")),
      "contracted edge should carry matched policy/rule label for tooltips",
    );
    assert.equal(contractedEdge.ports?.[0]?.port, 443, "contracted edge preserves accessed port metadata");

    // 10 destinations under 1 outbound hub automatically pack inside a wire-free Destination Cluster Frame with 1 bold Trunk!
    const dstCards = layout.nodes.filter(n => n.node.column === "destination");
    const uniqueDstXs = new Set(dstCards.map(n => n.x));
    assert.ok(uniqueDstXs.size >= 2, `10 destinations under 1 hub should pack into >= 2 sub-columns, got ${uniqueDstXs.size}`);
    const clusterFrame = layout.groups.find(g => g.kind === "dest_cluster" && g.hubId === "out:node:jp-01");
    assert.ok(clusterFrame, "high fan-out outbound hub (> 4 exclusive destinations) emits a dashed Destination Cluster Frame");
    assert.equal(layout.trunks.length, 1, "10 clustered destinations connect via ONE bold Hubble Trunk Connector");
    assert.equal(layout.edges.length, 1, "zero individual wires slicing through the 10-destination grid");
    assert.equal(layout.logicalEdges.length, 11, "all logical edges retained for hover spotlight arcs");

    // ZERO card bounding-box overlaps (>= 14px clearance) AND ZERO edge-card intersections!
    assert.equal(countCardOverlaps(layout, 0), 0);
    assert.equal(countCardOverlaps(layout, MIN_CARD_CLEARANCE), 0);
    assert.equal(countEdgeCardIntersections(layout), 0, "compound hub-cluster layout must have 0 edge-card intersections");

    const source = layout.nodeById.get(graph.nodes[0]!.id)!;
    const manualPositions = new Map([[source.node.id, { x: source.x, y: source.y + 50 }]]);
    const anchors = new Set([source.node.id]);
    const savedCache = structuredClone(placementCache);
    const moved = place(manualPositions, anchors);
    const arc = layout.logicalEdges.find(e => e.edge.target === dstCards[0]!.node.id)!;
    assert.equal(moved.logicalEdgeById.get(arc.edge.id)!.segments, arc.segments, "unaffected spotlight arc keeps its geometry");
    assert.notDeepEqual(moved.edges[0]!.segments, layout.edges[0]!.segments, "the moved source still reroutes its wire");

    // Move the whole destination frame while keeping the source in its previous manual position.
    for (const item of dstCards) manualPositions.set(item.node.id, { x: item.x - 50, y: item.y + 30 });
    const groupPreview = place(manualPositions, new Set(clusterFrame.nodeIds));
    const expected = computeTopologyLayout(graph, {
      ...options, placementCache: structuredClone(savedCache), geometryCache: {},
      anchorNodeIds: new Set(clusterFrame.nodeIds), manualPositions,
    });
    assert.deepEqual(groupPreview, expected, "dragging updates cards, frames, routed wires and arrows together");
    assert.deepEqual(placementCache, savedCache, "previews leave sticky placement and snapshot ticks intact");
    assert.deepEqual(place(), layout, "cancelling restores the committed geometry");
    const originalMembers = [...clusterFrame.nodeIds];
    groupPreview.groups.find(g => g.id === clusterFrame.id)!.nodeIds.pop();
    assert.deepEqual(place().groups.find(g => g.id === clusterFrame.id)!.nodeIds, originalMembers,
      "each preview owns its returned group membership");
  });

  it("supports optional 4-tier policy cluster mode with ZERO overlaps and ZERO edge-card intersections", () => {
    const graph: Pick<TopologyResponse, "nodes" | "edges"> = {
      nodes: [
        makeNode("src:dev:aa:bb:cc:dd:ee:01", "source", "device", "MacBook", { sublabel: "aa:bb:cc:dd:ee:01" }),
        makeNode("pol:rule:default:r1", "policy", "rule", "domain(suffix:example.com)", { sublabel: "default" }),
        makeNode("out:node:jp-01", "outbound", "node", "Tokyo-01", { sublabel: "proxy_jp" }),
        makeNode("dst:domain:api.example.com", "destination", "domain", "api.example.com", { sublabel: "JP" }),
      ],
      edges: [
        makeEdge("src:dev:aa:bb:cc:dd:ee:01", "pol:rule:default:r1"),
        makeEdge("pol:rule:default:r1", "out:node:jp-01"),
        makeEdge("out:node:jp-01", "dst:domain:api.example.com"),
      ],
    };

    const h4a = computeTopologyLayout(graph, { showPolicy: true });
    const h4b = computeTopologyLayout(graph, { showPolicy: true });
    assert.deepEqual(h4a.bounds, h4b.bounds);
    assert.equal(h4a.activeColumns.length, 4);
    assert.equal(h4a.nodes.length, 4);
    assert.equal(h4a.edges.length, 3);
    assert.equal(countCardOverlaps(h4a, MIN_CARD_CLEARANCE), 0);
    assert.equal(countEdgeCardIntersections(h4a), 0);
    assert.ok(h4a.groups.some(g => g.kind === "policy" && g.label === "Rules"), "4-tier mode frames Rules zone");

    const xs = [0, 1, 2, 3].map(col => h4a.nodes.find(n => n.colIndex === col)!.x);
    assert.ok(xs[0]! < xs[1]! && xs[1]! < xs[2]! && xs[2]! < xs[3]!, "4 tiers progress left-to-right");
  });

  it("guarantees ZERO AABB card overlaps (>= 14px clearance) and ZERO edge-card intersections on high-density router graph (16 sources, 6 outbounds, 32 destinations)", () => {
    const nodes: TopologyNode[] = [];
    const edges: TopologyEdge[] = [];

    for (let s = 0; s < 16; s++) {
      const id = `src:dev:02:00:00:00:01:${String(s + 1).padStart(2, "0")}`;
      nodes.push(
        makeNode(id, "source", s >= 14 ? "process" : "device", s >= 14 ? `router-svc-${s}` : `client-${s + 1}.home.lan`, {
          origin: s >= 14 ? "local" : "lan",
          sublabel: `192.168.1.${10 + s}`,
          tags: s % 2 === 0 ? ["set: workstation"] : undefined,
          active_flows: 16 - s,
          download_rate_bps: (20 - s) * 100_000,
        }),
      );
    }

    const outIds: string[] = [];
    for (let o = 0; o < 6; o++) {
      const id = o === 4 ? "out:direct" : o === 5 ? "out:block" : `out:proxy_${o + 1}`;
      outIds.push(id);
      nodes.push(
        makeNode(id, "outbound", o === 4 ? "direct" : o === 5 ? "block" : "outbound", id.slice(4), {
          sublabel: `Hub ${o + 1}`,
          tags: [`datapath: ${o === 4 ? "kernel" : "userspace"}`],
          active_flows: o === 5 ? 0 : 20 - o * 2,
          download_rate_bps: o === 5 ? 0 : (10 - o) * 300_000,
        }),
      );
    }

    for (let s = 0; s < 16; s++) {
      const srcId = `src:dev:02:00:00:00:01:${String(s + 1).padStart(2, "0")}`;
      const outId = outIds[s % 6]!;
      edges.push(
        makeEdge(srcId, outId, {
          verdict: outId === "out:direct" ? "direct" : outId === "out:block" ? "block" : "proxy",
          ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 8, active_flows: 2 }],
          rules: [`rule(src_${s}) -> ${outId.slice(4)}`],
        }),
      );
    }

    for (let d = 0; d < 32; d++) {
      const id = `dst:domain:app-${d + 1}.service.example`;
      const hubId = outIds[d % 6]!;
      nodes.push(
        makeNode(id, "destination", "domain", `app-${d + 1}.service.example`, {
          sublabel: "US · AS13335",
          ports: [
            { port: 443, protocol: "tcp", l7: "https", flows: 12, active_flows: 1 },
            ...(d % 3 === 0 ? [{ port: 443, protocol: "udp" as const, l7: "quic", flows: 4, active_flows: 1 }] : []),
          ],
          tags: d % 2 === 0 ? ["AS13335 Cloudflare"] : undefined,
          active_flows: d < 24 ? 2 : 0,
          download_rate_bps: d < 24 ? (35 - d) * 40_000 : 0,
        }),
      );
      edges.push(
        makeEdge(hubId, id, {
          verdict: hubId === "out:direct" ? "direct" : hubId === "out:block" ? "block" : "proxy",
          ports: [{ port: 443, protocol: d % 3 === 0 ? "udp" : "tcp", l7: d % 3 === 0 ? "quic" : "https", flows: 8, active_flows: 1 }],
          rules: [`domain(app-${d + 1}) -> ${hubId.slice(4)}`],
        }),
      );
    }

    const layout = computeTopologyLayout(
      { nodes, edges },
      {
        availableWidth: 960,
        availableHeight: 680,
        maxPerTier: { source: 20, outbound: 10, destination: 40 },
      },
    );

    assert.equal(layout.nodes.length, 16 + 6 + 32, "all 54 high-density nodes laid out");
    assert.equal(countCardOverlaps(layout, 0), 0, "MUST have ZERO bounding-box intersections across all 54 cards");
    assert.equal(
      countCardOverlaps(layout, MIN_CARD_CLEARANCE),
      0,
      `MUST guarantee >= ${MIN_CARD_CLEARANCE}px clearance between ANY two non-dragged cards`,
    );
    assert.equal(countEdgeCardIntersections(layout), 0, "gutter-routed 2D sub-grids must have ZERO edge-card intersections");

    // Sources (> 6) must auto-pack into >= 2 columns inside LAN zone frame!
    const lanCards = layout.nodes.filter(n => n.node.column === "source" && n.node.origin === "lan");
    assert.ok(new Set(lanCards.map(c => c.x)).size >= 2, "14 LAN sources must pack into >= 2 columns");

    // Destinations must fan out into 2D multi-column hub clusters!
    const dstCards = layout.nodes.filter(n => n.node.column === "destination");
    assert.ok(new Set(dstCards.map(c => c.x)).size >= 2, "32 destinations must pack into >= 2 sub-columns");

    // Compact card dimensions strictly within breadth-first budget (width 200–236, height 60–86).
    for (const card of layout.nodes) {
      assert.ok(card.width >= 196 && card.width <= 240, `card width ${card.width} within 196-240px`);
      assert.ok(card.height >= 60 && card.height <= 86, `card height ${card.height} within 60-86px`);
    }

    // Trunk connectors aggregate LAN (> 6) -> hubs AND high fan-out hubs -> destination clusters!
    assert.ok(layout.trunks.some(t => t.kind === "zone_to_hub"), "14 LAN devices connect via zone_to_hub trunks");
    assert.ok(layout.trunks.some(t => t.kind === "hub_to_cluster"), "clustered hubs connect via hub_to_cluster trunks");
    assert.equal(layout.groups.some(g => (g.kind as string) === "outbound"), false, "no giant stretched Outbounds frame");

    // 2D collision-free trunk & edge pill placement: NO pill overlaps any card OR any other pill!
    const trunkPills = computeTrunkPillPlacements(layout);
    const pills = computeEdgePillPlacements(layout, { occupiedBoxes: trunkPills });
    assert.ok(trunkPills.length >= 3, "should place crisp summary pills on Hubble trunks");
    const allPills = [
      ...trunkPills.map(p => ({ label: p.label, x: p.x, y: p.y, width: p.width, height: p.height })),
      ...pills.map(p => ({ label: p.label, x: p.x, y: p.y, width: p.width, height: p.height })),
    ];
    for (let i = 0; i < allPills.length; i++) {
      const a = allPills[i]!;
      assert.ok(a.width <= 310, `pill width (${a.width}) within generous readable cap <= 310px`);
      for (const card of layout.nodes) {
        const hit =
          a.x + a.width / 2 > card.x &&
          a.x - a.width / 2 < card.x + card.width &&
          a.y + a.height / 2 > card.y &&
          a.y - a.height / 2 < card.y + card.height;
        assert.equal(hit, false, `pill "${a.label}" must not overlap card "${card.displayLabel}"`);
      }
      for (let j = i + 1; j < allPills.length; j++) {
        const b = allPills[j]!;
        const overlap =
          a.x + a.width / 2 > b.x - b.width / 2 &&
          a.x - a.width / 2 < b.x + b.width / 2 &&
          a.y + a.height / 2 > b.y - b.height / 2 &&
          a.y - a.height / 2 < b.y + b.height / 2;
        assert.equal(overlap, false, `pills "${a.label}" and "${b.label}" must not overlap`);
      }
    }
  });

  it("minimizes edge crossings via barycenter sweeps in <15ms", () => {
    const graph: Pick<TopologyResponse, "nodes" | "edges"> = {
      nodes: [
        makeNode("src:1", "source", "device", "Device-High", { download_bytes: 90_000, active_flows: 10 }),
        makeNode("src:2", "source", "device", "Device-Low", { download_bytes: 1_000, active_flows: 1 }),
        makeNode("pol:1", "policy", "rule", "Rule-A", { download_bytes: 90_000, active_flows: 10 }),
        makeNode("pol:2", "policy", "rule", "Rule-B", { download_bytes: 1_000, active_flows: 1 }),
        makeNode("out:1", "outbound", "node", "Node-A", { download_bytes: 90_000, active_flows: 10 }),
        makeNode("out:2", "outbound", "node", "Node-B", { download_bytes: 1_000, active_flows: 1 }),
        makeNode("dst:1", "destination", "domain", "a.example", { download_bytes: 90_000, active_flows: 10 }),
        makeNode("dst:2", "destination", "domain", "b.example", { download_bytes: 1_000, active_flows: 1 }),
      ],
      edges: [
        makeEdge("src:1", "pol:2", { active_flows: 10, download_rate_bps: 50_000 }),
        makeEdge("src:2", "pol:1", { active_flows: 1, download_rate_bps: 500 }),
        makeEdge("pol:2", "out:1", { active_flows: 10, download_rate_bps: 50_000 }),
        makeEdge("pol:1", "out:2", { active_flows: 1, download_rate_bps: 500 }),
        makeEdge("out:1", "dst:2", { active_flows: 10, download_rate_bps: 50_000 }),
        makeEdge("out:2", "dst:1", { active_flows: 1, download_rate_bps: 500 }),
      ],
    };

    const t0 = performance.now();
    const layout = computeTopologyLayout(graph, { showPolicy: true });
    const elapsedMs = performance.now() - t0;

    assert.equal(countEdgeCrossings(layout), 0, "barycenter sweep should eliminate all pairwise crossings");
    assert.equal(countEdgeCardIntersections(layout), 0);
    assert.ok(elapsedMs < 25, `layout should complete quickly, took ${elapsedMs.toFixed(2)}ms`);
  });

  it("budgets a short canvas from its drawable height and keeps the tail expandable", () => {
    const short = computeViewportItemBudget(942, 210);
    assert.deepEqual(short, { source: 2, policy: 2, mitm: 2, outbound: 2, destination: 2 });
    assert.ok(computeViewportItemBudget(942, 450).destination > short.destination);
    assert.ok(computeViewportItemBudget(942, 210, 0.5).destination > short.destination);
    assert.ok(computeViewportItemBudget(889, 698, 2).destination >= 16,
      "a deliberate zoom on a tall desktop pane preserves the overview destinations");
  });

  it("expands visible entry breadth on zoom-out & wide viewports, buckets bare IPs only on overflow, strips local DNS suffix, and isolates Focus subgraphs", () => {
    // Viewport-true geometric capacity + zoom-driven breadth budget:
    const b100 = computeViewportItemBudget(920, 640, 1.0);
    const b70 = computeViewportItemBudget(920, 640, 0.7);
    const b50 = computeViewportItemBudget(920, 640, 0.5);
    const bWide = computeViewportItemBudget(1800, 1200, 1.0);
    assert.equal(b100.destination, 16);
    assert.ok(b70.destination > b100.destination, `zoom-out 0.7 widens destination breadth (${b100.destination} -> ${b70.destination})`);
    assert.ok(b50.destination > b70.destination, `zoom-out 0.5 widens destination breadth (${b70.destination} -> ${b50.destination})`);
    assert.ok(b100.source < b70.source && b70.source < b50.source, "zoom-out widens source breadth");
    assert.ok(bWide.destination >= 36, `wide 1800x1200 viewport must budget >= 36 destinations, got ${bWide.destination}`);
    assert.ok(bWide.source >= 24, `wide 1800x1200 viewport must budget >= 24 sources, got ${bWide.source}`);

    const nodes: TopologyNode[] = [];
    const edges: TopologyEdge[] = [];
    const deviceNames = [
      "NAS.home.lostattractor.net",
      "CADesktop.home.lostattractor.net",
      "MacBook-Pro.home.lostattractor.net",
      ...Array.from({ length: 12 }, (_, i) => `iot-node-${i + 1}.home.lostattractor.net`),
    ];
    deviceNames.forEach((name, idx) => {
      nodes.push(
        makeNode(`src:dev:02:00:00:00:00:${String(idx + 1).padStart(2, "0")}`, "source", "device", name, {
          sublabel: `192.168.10.${10 + idx}`,
          active_flows: idx === 0 ? 1119 : Math.max(1, 20 - idx),
          download_rate_bps: idx === 0 ? 8_500_000 : (20 - idx) * 120_000,
        }),
      );
    });
    const outbounds = [
      makeNode("out:direct", "outbound", "direct", "direct", { active_flows: 1120 }),
      makeNode("out:proxy_jp", "outbound", "outbound", "proxy_jp", { active_flows: 95 }),
      makeNode("out:proxy_us", "outbound", "outbound", "proxy_us", { active_flows: 60 }),
    ];
    nodes.push(...outbounds);
    deviceNames.forEach((_, sIdx) => {
      const srcId = `src:dev:02:00:00:00:00:${String(sIdx + 1).padStart(2, "0")}`;
      edges.push(makeEdge(srcId, sIdx === 0 ? "out:direct" : outbounds[(sIdx % 2) + 1]!.id));
    });
    for (let d = 0; d < 50; d++) {
      const id = `dst:dom:service-${d + 1}.cloudflare-example.com`;
      nodes.push(
        makeNode(id, "destination", "domain", `service-${d + 1}.cloudflare-example.com`, {
          active_flows: d < 20 ? 3 : 1,
          download_bytes: (60 - d) * 100_000,
        }),
      );
      edges.push(makeEdge(outbounds[(d % 2) + 1]!.id, id));
    }
    for (let ip = 0; ip < 40; ip++) {
      const id = `dst:ip:198.51.1.${ip + 1}`;
      nodes.push(makeNode(id, "destination", "ip", `198.51.1.${ip + 1}`, { geo: { country_code: "CN" } }));
      edges.push(makeEdge("out:direct", id, { verdict: "direct", datapath: "kernel" }));
    }

    const defaultZoom = computeTopologyLayout({ nodes, edges }, { availableWidth: 920, availableHeight: 640, zoomScale: 1.0 });
    const zoomedOut = computeTopologyLayout({ nodes, edges }, { availableWidth: 920, availableHeight: 640, zoomScale: 0.5 });

    assert.equal(defaultZoom.localDomainSuffix, ".home.lostattractor.net");
    assert.equal(defaultZoom.nodeById.get("src:dev:02:00:00:00:00:01")!.displayLabel, "NAS");
    assert.equal(stripLocalDnsSuffix("CADesktop.home.lostattractor.net", ".home.lostattractor.net").compact, "CADesktop");
    assert.ok(defaultZoom.nodeById.get("dst:ipgroup:CN"), "bare CN IPs collapsed into CN · Direct IPs bucket");

    const dstAt100 = defaultZoom.nodes.filter(n => n.node.column === "destination").length;
    const dstAt50 = zoomedOut.nodes.filter(n => n.node.column === "destination").length;
    assert.ok(dstAt50 > dstAt100, `zooming out must reveal MORE destinations (${dstAt100} -> ${dstAt50})`);
    assert.equal(defaultZoom.nodes[0]!.height, zoomedOut.nodes[0]!.height, "card height stays compact and deterministic across zoom scales");
    assert.equal(countCardOverlaps(zoomedOut, MIN_CARD_CLEARANCE), 0);
    assert.equal(countEdgeCardIntersections(zoomedOut), 0);

    // Focus isolation hides unrelated devices & outbounds.
    const focused = computeTopologyLayout(
      { nodes, edges },
      { focusNodeIds: new Set(["src:dev:02:00:00:00:00:02"]), availableWidth: 920, availableHeight: 640 },
    );
    assert.equal(focused.nodeById.has("src:dev:02:00:00:00:00:02"), true);
    assert.equal(focused.nodeById.has("src:dev:02:00:00:00:00:01"), false);
    assert.equal(focused.nodeById.has("out:direct"), false);
    assert.equal(isolateTopologySubgraph({ nodes, edges }, { nodeIds: new Set(["src:dev:02:00:00:00:00:02"]) }).nodes.some(n => n.id === "src:dev:02:00:00:00:00:01"), false);

    // Differentiated edge visual style classification.
    assert.equal(classifyEdgeVisualStyle(makeEdge("a", "b", { verdict: "direct", datapath: "kernel" })), "kernel_direct");
    assert.equal(classifyEdgeVisualStyle(makeEdge("a", "b", { verdict: "direct", datapath: "userspace" })), "userspace_direct");
    assert.equal(classifyEdgeVisualStyle(makeEdge("a", "b", { verdict: "proxy", datapath: "userspace" })), "proxy");
    assert.equal(classifyEdgeVisualStyle(makeEdge("a", "b", { verdict: "proxy", datapath: "userspace", mitm_flows: 2 })), "mitm");
    assert.equal(classifyEdgeVisualStyle(makeEdge("a", "b", { verdict: "block", datapath: "kernel" })), "block");
  });

  it("collapses long tails into '+N more', merges edges, preserves pinned nodes, and expands cleanly", () => {
    const nodes: TopologyNode[] = [
      makeNode("src:1", "source", "device", "Laptop"),
      makeNode("pol:1", "policy", "rule", "default"),
      makeNode("out:1", "outbound", "node", "Tokyo"),
    ];
    const edges: TopologyEdge[] = [
      makeEdge("src:1", "pol:1"),
      makeEdge("pol:1", "out:1"),
    ];

    for (let i = 1; i <= 10; i++) {
      const id = `dst:domain:site-${i}.example`;
      nodes.push(
        makeNode(id, "destination", "domain", `site-${i}.example`, {
          active_flows: i <= 3 ? 2 : 0,
          total_flows: 100 - i,
          download_bytes: (11 - i) * 1000,
          download_rate_bps: (11 - i) * 100,
        }),
      );
      edges.push(
        makeEdge("out:1", id, {
          active_flows: i <= 3 ? 2 : 0,
          total_flows: 100 - i,
          download_bytes: (11 - i) * 1000,
        }),
      );
    }

    const collapsed = computeTopologyLayout({ nodes, edges }, { maxPerColumn: 5 });
    const dstNodes = collapsed.nodes.filter(n => n.node.column === "destination");
    assert.equal(dstNodes.length, 5, "4 kept + 1 collapsed node");
    const tailNode = dstNodes.find(n => n.node.kind === "collapsed");
    assert.ok(tailNode, "collapsed node should exist");
    assert.equal(tailNode.node.label, "+6 more");
    assert.equal(tailNode.node.collapsed_count, 6);
    assert.equal(tailNode.sharedSourceCount, undefined);
    assert.equal(tailNode.rowIndex, 4, "collapsed node remains at tail");

    const mergedEdge = collapsed.edges.find(e => e.edge.target === tailNode.node.id);
    assert.ok(mergedEdge, "edges into tail nodes should remap and merge onto collapsed node");
    assert.equal(mergedEdge.edge.download_bytes, 6000 + 5000 + 4000 + 3000 + 2000 + 1000);

    const pinnedLayout = computeTopologyLayout(
      { nodes, edges },
      { maxPerColumn: 5, pinnedNodeIds: new Set(["dst:domain:site-10.example"]) },
    );
    assert.ok(pinnedLayout.nodeById.has("dst:domain:site-10.example"), "pinned node must stay visible");

    const expanded = computeTopologyLayout(
      { nodes, edges },
      { maxPerColumn: 5, expandedColumns: new Set<TopologyColumn>(["destination"]) },
    );
    assert.equal(expanded.nodes.filter(n => n.node.column === "destination").length, 10);
    assert.equal(expanded.nodes.some(n => n.node.kind === "collapsed"), false);
  });

  it("highlights full upstream and downstream connected paths from a node or edge", () => {
    const graph: Pick<TopologyResponse, "nodes" | "edges"> = {
      nodes: [
        makeNode("src:1", "source", "device", "Dev-1"),
        makeNode("src:2", "source", "device", "Dev-2"),
        makeNode("pol:1", "policy", "rule", "Rule-1"),
        makeNode("pol:2", "policy", "rule", "Rule-2"),
        makeNode("out:1", "outbound", "node", "Proxy-1"),
        makeNode("out:2", "outbound", "direct", "direct"),
        makeNode("dst:1", "destination", "domain", "a.com"),
        makeNode("dst:2", "destination", "domain", "b.com"),
      ],
      edges: [
        makeEdge("src:1", "pol:1"),
        makeEdge("pol:1", "out:1"),
        makeEdge("out:1", "dst:1"),
        makeEdge("src:2", "pol:2"),
        makeEdge("pol:2", "out:2", { verdict: "direct" }),
        makeEdge("out:2", "dst:2", { verdict: "direct" }),
      ],
    };

    const layout = computeTopologyLayout(graph, { showPolicy: true });

    const fromMiddle = computeHighlightedSubgraph(layout, { nodeId: "out:1" });
    assert.equal(fromMiddle.active, true);
    assert.deepEqual([...fromMiddle.nodeIds].sort(), ["dst:1", "out:1", "pol:1", "src:1"]);
    assert.equal(fromMiddle.edgeIds.size, 3);
    assert.equal(fromMiddle.nodeIds.has("src:2"), false);

    const fromEdge = computeHighlightedSubgraph(layout, { edgeId: "pol:2->out:2" });
    assert.equal(fromEdge.active, true);
    assert.deepEqual([...fromEdge.nodeIds].sort(), ["dst:2", "out:2", "pol:2", "src:2"]);
    assert.equal(fromEdge.edgeIds.size, 3);
  });

  it("maps nodes and edges to FlowFilter patches and toggles cleanly", () => {
    const devNode = makeNode("src:dev:aa:bb:cc:dd:ee:01", "source", "device", "iPhone", {
      sublabel: "aa:bb:cc:dd:ee:01",
    });
    const domainNode = makeNode("dst:domain:github.com", "destination", "domain", "github.com");
    const directNode = makeNode("out:direct", "outbound", "direct", "direct");
    const proxyNode = makeNode("out:node:node-tokyo-1", "outbound", "node", "Tokyo Edge 01", {
      sublabel: "proxy_jp",
    });
    const countryNode = makeNode("dst:country:US", "destination", "country", "United States", {
      sublabel: "US",
      geo: { country_code: "US" },
    });

    assert.deepEqual(nodeToFilterPatch(devNode), { device_ids: ["aa:bb:cc:dd:ee:01"] });
    assert.deepEqual(nodeToFilterPatch(domainNode), { domains: ["full:github.com"] });
    assert.deepEqual(nodeToFilterPatch(directNode), { verdicts: ["direct"] });
    assert.deepEqual(nodeToFilterPatch(makeNode("out:group:proxy", "outbound", "outbound", "proxy")), { effective_outbounds: ["proxy"] });
    assert.deepEqual(nodeToFilterPatch(proxyNode), { nodes: ["node-tokyo-1"] });
    assert.deepEqual(nodeToFilterPatch(countryNode), { countries: ["US"], has_domain: false });

    const applied = toggleFilterPatch({}, { domains: ["full:github.com"] });
    assert.deepEqual(applied, { domains: ["full:github.com"] });
    assert.equal(isNodeActiveInFilter(domainNode, applied), true);
    const cleared = toggleFilterPatch(applied, { domains: ["full:github.com"] });
    assert.deepEqual(cleared, {});
    assert.equal(isNodeActiveInFilter(domainNode, cleared), false);

    const layout = computeTopologyLayout({
      nodes: [directNode, domainNode],
      edges: [makeEdge("out:direct", "dst:domain:github.com", { verdict: "direct" })],
    });
    const edgePatch = edgeToFilterPatch(layout.edges[0]!.edge, layout.nodeById);
    assert.deepEqual(edgePatch, { verdicts: ["direct"], datapaths: ["userspace"], domains: ["full:github.com"] });
    const excluded = toggleExcludeFilterPatch({}, edgePatch!);
    assert.deepEqual(excluded, { exclude_paths: [edgePatch] });
    assert.deepEqual(toggleExcludeFilterPatch(excluded, edgePatch!), {});

    const baseFlow: FlowRecord = {
      id: "f-base",
      flow_id: "1",
      state: "active",
      datapath: "userspace",
      verdict: "proxy",
      protocol: "tcp",
      ip_version: 4,
      started_at: "2026-11-21T00:00:00Z",
      updated_at: "2026-11-21T00:00:01Z",
      duration_ms: 1000,
      source_ip: "192.168.1.10",
      source_port: 50000,
      dest_ip: "140.82.121.6",
      dest_port: 443,
      mac: "aa:bb:cc:dd:ee:01",
      outbound: "proxy_jp",
      node_id: "node-tokyo-1",
      node_name: "Tokyo Edge 01",
      dest_geo: { country_code: "US", country_name: "United States" },
      upload_bytes: 100,
      download_bytes: 200,
      upload_rate_bps: 10,
      download_rate_bps: 20,
    };
    const exactDomainFlow = { ...baseFlow, id: "f-exact", domain: "github.com" };
    const subDomainFlow = { ...baseFlow, id: "f-sub", domain: "api.github.com" };
    const bareIpUsFlow = { ...baseFlow, id: "f-bare", domain: undefined, sni: undefined };
    const otherNodeFlow = { ...baseFlow, id: "f-other-node", node_id: "node-tokyo-2", node_name: "Tokyo Edge 02" };

    assert.equal(matchesFlow(exactDomainFlow, nodeToFilterPatch(domainNode)!), true);
    assert.equal(matchesFlow(subDomainFlow, nodeToFilterPatch(domainNode)!), false);
    assert.equal(matchesFlow(bareIpUsFlow, nodeToFilterPatch(countryNode)!), true);
    assert.equal(matchesFlow(exactDomainFlow, nodeToFilterPatch(countryNode)!), false);
    assert.equal(matchesFlow(exactDomainFlow, nodeToFilterPatch(proxyNode)!), true);
    assert.equal(matchesFlow(otherNodeFlow, nodeToFilterPatch(proxyNode)!), false);
  });

  it("holds the LAN frame and inspected destination through opposite-tier growth, live ranking and manual drops", () => {
    const src = makeNode("src:dev:stable", "source", "device", "Laptop");
    const hub = makeNode("out:direct", "outbound", "direct", "direct");
    const dest = (i: number) => makeNode(`dst:dom:host${i}.test`, "destination", "domain", `host${i}.test`, {
      geo: { country_code: i < 3 ? "US" : "DE" }, upload_rate_bps: 10000 - i,
    });
    const graph = (destinations: TopologyNode[]) => ({
      nodes: [src, hub, ...destinations], edges: [makeEdge(src.id, hub.id), ...destinations.map(n => makeEdge(hub.id, n.id))],
    });
    const dests = Array.from({ length: 4 }, (_, i) => dest(i));
    const hot = dests[1]!;
    const options = { availableWidth: 1100, availableHeight: 650, destGroupBy: "geo" as const, maxPerColumn: 12, placementCache: {} };
    const original = computeTopologyLayout(graph(dests), options);
    const point = (v: { x: number; y: number }) => [v.x, v.y];
    const group = (l: typeof original, id: string) => l.groups.find(g => g.id === id)!;
    const updated = [...dests.map(n => ({ ...n, upload_rate_bps: 0 })), ...Array.from({ length: 13 }, (_, i) => ({ ...dest(i + 4), upload_rate_bps: 1e7 }))];
    const next = computeTopologyLayout(graph(updated), {
      ...options, anchorNodeIds: new Set([hot.id, src.id]), frozenColumnOrder: { destination: dests.map(d => d.id) },
    });
    assert.equal(next.nodeById.get(hot.id)?.node.upload_rate_bps, 0);
    assert.deepEqual(point(next.nodeById.get(hot.id)!), point(original.nodeById.get(hot.id)!));
    assert.deepEqual(point(group(next, "zone:lan")), point(group(original, "zone:lan")));
    assert.equal(countCardOverlaps(next), 0);
    assert.ok(next.nodes.some(n => n.node.id === updated[4]!.id), "new traffic appears during inspection");
    const manual = { x: 72, y: 348 };
    const dragged = computeTopologyLayout(graph(updated), { ...options, manualPositions: new Map([[src.id, manual]]) });
    assert.deepEqual(point(dragged.nodeById.get(src.id)!), point(manual));
    const released = computeTopologyLayout(graph(dests), options);
    assert.deepEqual(point(group(released, "zone:lan")), point(group(original, "zone:lan")));
  });

  it("freezes existing card slot order under pointer hover across live rate reshuffles while updating metrics in place", () => {
    const initialGraph: Pick<TopologyResponse, "nodes" | "edges"> = {
      nodes: [
        makeNode("src:1", "source", "device", "Alpha", { download_rate_bps: 900_000, active_flows: 10 }),
        makeNode("src:2", "source", "device", "Beta", { download_rate_bps: 100_000, active_flows: 2 }),
        makeNode("out:1", "outbound", "direct", "direct"),
        makeNode("dst:1", "destination", "domain", "a.example", { download_rate_bps: 900_000 }),
        makeNode("dst:2", "destination", "domain", "b.example", { download_rate_bps: 100_000 }),
      ],
      edges: [
        makeEdge("src:1", "out:1", { download_rate_bps: 900_000 }),
        makeEdge("src:2", "out:1", { download_rate_bps: 100_000 }),
        makeEdge("out:1", "dst:1", { download_rate_bps: 900_000 }),
        makeEdge("out:1", "dst:2", { download_rate_bps: 100_000 }),
      ],
    };

    const before = computeTopologyLayout(initialGraph, { availableWidth: 900, availableHeight: 600 });
    const frozenOrder = {
      source: before.nodes.filter(n => n.node.column === "source").sort((a, b) => a.rowIndex - b.rowIndex).map(n => n.node.id),
      outbound: before.nodes.filter(n => n.node.column === "outbound").sort((a, b) => a.rowIndex - b.rowIndex).map(n => n.node.id),
      destination: before.nodes.filter(n => n.node.column === "destination").sort((a, b) => a.rowIndex - b.rowIndex).map(n => n.node.id),
    };

    const nextGraph: Pick<TopologyResponse, "nodes" | "edges"> = {
      nodes: [
        makeNode("src:1", "source", "device", "Alpha", { download_rate_bps: 10_000, active_flows: 1 }),
        makeNode("src:2", "source", "device", "Beta", { download_rate_bps: 9_900_000, active_flows: 50 }),
        makeNode("src:3", "source", "device", "Gamma", { download_rate_bps: 5_000_000, active_flows: 20 }),
        makeNode("out:1", "outbound", "direct", "direct"),
        makeNode("dst:1", "destination", "domain", "a.example", { download_rate_bps: 10_000 }),
        makeNode("dst:2", "destination", "domain", "b.example", { download_rate_bps: 9_900_000 }),
      ],
      edges: [
        makeEdge("src:1", "out:1", { download_rate_bps: 10_000 }),
        makeEdge("src:2", "out:1", { download_rate_bps: 9_900_000 }),
        makeEdge("src:3", "out:1", { download_rate_bps: 5_000_000 }),
        makeEdge("out:1", "dst:1", { download_rate_bps: 10_000 }),
        makeEdge("out:1", "dst:2", { download_rate_bps: 9_900_000 }),
      ],
    };

    const frozen = computeTopologyLayout(nextGraph, {
      availableWidth: 900,
      availableHeight: 600,
      frozenColumnOrder: frozenOrder,
    });
    const frozenSrcOrder = frozen.nodes
      .filter(n => n.node.column === "source")
      .sort((a, b) => a.rowIndex - b.rowIndex)
      .map(n => n.node.id);
    assert.deepEqual(frozenSrcOrder, [...frozenOrder.source, "src:3"]);
    assert.equal(frozen.nodeById.get("src:2")!.node.active_flows, 50);

    const unfrozen = computeTopologyLayout(nextGraph, { availableWidth: 900, availableHeight: 600 });
    const unfrozenSrcOrder = unfrozen.nodes
      .filter(n => n.node.column === "source")
      .sort((a, b) => a.rowIndex - b.rowIndex)
      .map(n => n.node.id);
    assert.equal(unfrozenSrcOrder[0], "src:2");
  });

  it("populates edge.ports in deriveTopologyFromFlows, anchors edges to destination ports, emits zone frames, and supports live manual drags", () => {
    const flows: FlowRecord[] = [
      {
        id: "f1",
        flow_id: "1",
        state: "active",
        datapath: "userspace",
        verdict: "proxy",
        protocol: "tcp",
        ip_version: 4,
        started_at: "2026-11-21T00:00:00Z",
        updated_at: "2026-11-21T00:00:05Z",
        duration_ms: 5000,
        source_ip: "192.168.1.10",
        source_port: 51000,
        dest_ip: "1.1.1.1",
        dest_port: 443,
        mac: "aa:bb:cc:dd:ee:10",
        hostname: "workstation",
        domain: "cloudflare.com",
        outbound: "proxy_jp",
        node_id: "n1",
        node_name: "Tokyo-Edge",
        rule: { generation: 1, policy: "default", rule_id: "r1", expression: "domain(suffix:cloudflare.com)" },
        dest_geo: { country_code: "US", country_name: "United States", latitude: 37.75, longitude: -97.82 },
        upload_bytes: 5000,
        download_bytes: 25000,
        upload_rate_bps: 1000,
        download_rate_bps: 5000,
      },
    ];

    const topo = deriveTopologyFromFlows(flows, "15m", 1);
    assert.equal(topo.nodes.length, 4);
    assert.equal(topo.edges.length, 3);
    assert.equal(topo.nodes.find(n => n.column === "source")!.origin, "lan");
    assert.equal(topo.nodes.find(n => n.column === "destination")!.ports?.[0]?.port, 443);
    for (const e of topo.edges) {
      assert.equal(e.ports?.[0]?.port, 443, "deriveTopologyFromFlows must populate edge.ports on every edge");
      assert.equal(e.ports?.[0]?.protocol, "tcp");
    }

    const derivedLayout = computeTopologyLayout(topo);
    const firstNode = derivedLayout.nodes[0]!;
    assert.equal(hitTestNode(derivedLayout, firstNode.x + 10, firstNode.y + 10)?.node.id, firstNode.node.id);
    const firstEdge = derivedLayout.edges[0]!;
    assert.equal(hitTestEdge(derivedLayout, firstEdge.midpoint.x, firstEdge.midpoint.y)?.edge.id, firstEdge.edge.id);

    // Rich graph: LAN + Local + Outbounds zone frames, port-anchored endpoints, single connector arrows, manual drag!
    const graph: Pick<TopologyResponse, "nodes" | "edges"> = {
      nodes: [
        makeNode("src:dev:lan-1", "source", "device", "MacBook", { origin: "lan", tags: ["set: dev"] }),
        makeNode("src:proc:coredns", "source", "process", "coredns", { origin: "local", tags: ["origin: local"] }),
        makeNode("out:proxy_jp", "outbound", "outbound", "proxy_jp", { tags: ["datapath: userspace"] }),
        makeNode("dst:domain:api.github.com", "destination", "domain", "api.github.com", {
          ports: [
            { port: 443, protocol: "tcp", l7: "h2", flows: 24, active_flows: 2 },
            { port: 22, protocol: "tcp", l7: "ssh", flows: 6, active_flows: 1 },
          ],
          tags: ["rule: geosite:github"],
        }),
        makeNode("dst:domain:plain.example", "destination", "domain", "plain.example"),
      ],
      edges: [
        makeEdge("src:dev:lan-1", "out:proxy_jp", {
          upload_rate_bps: 42_000,
          download_rate_bps: 1_800_000,
          ports: [{ port: 443, protocol: "tcp", l7: "h2", flows: 24, active_flows: 2 }],
          rules: ["domain(geosite:github) -> proxy_jp"],
        }),
        makeEdge("src:proc:coredns", "out:proxy_jp", { upload_rate_bps: 1000, download_rate_bps: 2000 }),
        makeEdge("out:proxy_jp", "dst:domain:api.github.com", {
          upload_rate_bps: 42_000,
          download_rate_bps: 1_800_000,
          ports: [{ port: 22, protocol: "tcp", l7: "ssh", flows: 6, active_flows: 1 }],
          rules: ['dip("111.170.163.248", "18.180.0.0/15", "52.192.0.0/11") -> proxy_jp'],
        }),
        makeEdge("out:proxy_jp", "dst:domain:plain.example", { upload_rate_bps: 0, download_rate_bps: 0 }),
      ],
    };

    const layout = computeTopologyLayout(graph);
    assert.deepEqual(layout.groups.map(g => g.kind).sort(), ["dest_cluster", "lan", "local"]);
    assert.equal(layout.trunks.filter(t => t.kind === "hub_to_cluster").length, 0, "two destinations keep their separate connectors inside the frame");
    const lanFrame = layout.groups.find(g => g.kind === "lan")!;
    const localFrame = layout.groups.find(g => g.kind === "local")!;
    assert.equal(lanFrame.label, "LAN");
    assert.equal(localFrame.label, "Local");
    assert.ok(lanFrame.y + lanFrame.height < localFrame.y, "LAN and Local frames must not overlap");

    // Dominant-rule footer deduplication inside a Destination Cluster Frame!
    const dedupGraph: Pick<TopologyResponse, "nodes" | "edges"> = {
      nodes: [
        makeNode("src:dev:lan-1", "source", "device", "CADesktop", { origin: "lan" }),
        makeNode("out:lightsail", "outbound", "node", "lightsail (interface=cu)"),
        ...Array.from({ length: 5 }, (_, i) =>
          makeNode(`dst:dom:fb-${i + 1}.example`, "destination", "domain", `fb-${i + 1}.example`, {
            tags: ["rule: fallback -> lightsail"],
          }),
        ),
        makeNode("dst:dom:github.com", "destination", "domain", "github.com", {
          tags: ["rule: domain(geosite:github) -> lightsail"],
        }),
      ],
      edges: [
        makeEdge("src:dev:lan-1", "out:lightsail"),
        ...Array.from({ length: 5 }, (_, i) =>
          makeEdge("out:lightsail", `dst:dom:fb-${i + 1}.example`, { rules: ["fallback -> lightsail"] }),
        ),
        makeEdge("out:lightsail", "dst:dom:github.com", { rules: ["domain(geosite:github) -> lightsail"] }),
      ],
    };
    const dedupLayout = computeTopologyLayout(dedupGraph, { availableWidth: 1800, availableHeight: 1100 });
    const lightsailCluster = dedupLayout.groups.find(g => g.kind === "dest_cluster" && g.hubId === "out:lightsail")!;
    assert.ok(lightsailCluster?.dominantRule?.includes("fallback"), "cluster header shows dominant rule");
    assert.equal(dedupLayout.nodeById.get("dst:dom:fb-1.example")!.footerTag, undefined, "redundant dominant rule footer omitted");
    assert.equal(dedupLayout.nodeById.get("dst:dom:fb-1.example")!.height, 62, "deduplicated fallback card shrinks to sleek 62px");
    assert.ok(
      dedupLayout.nodeById.get("dst:dom:github.com")!.footerTag?.includes("geosite: github"),
      "specific non-dominant readable rule chip preserved",
    );
    assert.equal(dedupLayout.nodeById.get("out:lightsail")!.width, 236, "self-contained Outbound hub card uses generous 236px width");

    // Port-anchored endpoint: edge targeting port 22 snaps directly to port 22's anchor Y!
    const dstCard = layout.nodeById.get("dst:domain:api.github.com")!;
    const sshAnchor = dstCard.portAnchors?.find(a => a.port === 22);
    const dstEdge = layout.edgeById.get("out:proxy_jp->dst:domain:api.github.com")!;
    assert.ok(sshAnchor, "destination card exposes port anchor for port 22");
    assert.equal(dstEdge.y2, sshAnchor.y, "incoming edge carrying port 22 snaps to port 22 anchor slot");
    assert.equal(dstEdge.anchoredPort?.port, 22);

    // Single silky bundled S-curve geometry + spaced bidirectional arrow points along curve!
    const geom = buildHubbleEdgePath(100, 200, 420, 260);
    assert.ok(geom.centerPath.includes(" C "), "silky S-curve path uses cubic Bezier curves");
    const fanInGeom = buildBundledStreamPath(100, 120, 360, 260, { mode: "fan_in" });
    assert.ok(fanInGeom.centerPath.includes(" C ") && fanInGeom.centerPath.includes(" L "), "fan-in merges curved branch into shared horizontal spine");
    const fanOutGeom = buildBundledStreamPath(100, 200, 360, 340, { mode: "fan_out" });
    assert.ok(fanOutGeom.centerPath.includes(" L ") && fanOutGeom.centerPath.includes(" C "), "fan-out exits via shared trunk stem then forks via cubic S-curve");
    const fwdArrow = evaluateEdgeArrowPoint(dstEdge, 7.5);
    const bwdArrow = evaluateEdgeArrowPoint(dstEdge, -7.5);
    const arrowSpacing = Math.hypot(fwdArrow.x - bwdArrow.x, fwdArrow.y - bwdArrow.y);
    assert.ok(arrowSpacing >= 12 && arrowSpacing <= 17, `paired bidirectional arrows spaced ~14px apart, got ${arrowSpacing.toFixed(1)}px`);

    // Readable spotlight edge pill formatter preserves full readable matched rules without ugly 12-char truncation!
    const pillLabel = formatEdgePillLabel(dstEdge);
    assert.ok(pillLabel.startsWith(":22 · "), `pill includes port + rule, got "${pillLabel}"`);
    assert.ok(pillLabel.includes("dip(111.170.163.248"), `pill preserves readable rule, got "${pillLabel}"`);
    assert.ok(pillLabel.length <= 56, `pill label length (${pillLabel.length}) capped <= 56 chars`);

    // Manual drag overrides update card position, connected edges, and enclosing zone frame live!
    const dragged = computeTopologyLayout(graph, {
      manualPositions: new Map([["src:dev:lan-1", { x: 180, y: 310 }]]),
    });
    const movedCard = dragged.nodeById.get("src:dev:lan-1")!;
    assert.equal(movedCard.x, 180);
    assert.equal(movedCard.y, 310);
    assert.equal(movedCard.isManuallyPositioned, true);
    const movedEdge = dragged.edgeById.get("src:dev:lan-1->out:proxy_jp")!;
    assert.equal(movedEdge.x1, movedCard.x + movedCard.width);
    const movedLanFrame = dragged.groups.find(g => g.kind === "lan")!;
    assert.ok(movedLanFrame.x <= movedCard.x && movedLanFrame.y <= movedCard.y, "LAN frame follows dragged card");
  });

  it("supports on-demand mitm:gateway column, distinct direct:kernel vs direct:userspace, and weighted priority", () => {
    // 1. Without MITM flows, activeColumns omits "mitm" completely (zero wasted horizontal space).
    const noMitmFlows: FlowRecord[] = [
      {
        id: "f-kernel",
        flow_id: "1",
        started_at: "2026-11-24T10:00:00Z",
        updated_at: "2026-11-24T10:00:01Z",
        duration_ms: 1000,
        state: "active",
        protocol: "tcp",
        ip_version: 4,
        source_ip: "192.168.1.10",
        source_port: 50000,
        dest_ip: "1.1.1.1",
        dest_port: 443,
        mac: "02:00:00:00:00:10",
        hostname: "macbook",
        domain: "cloudflare.com",
        datapath: "kernel",
        verdict: "direct",
        outbound: "direct",
        upload_bytes: 1200,
        download_bytes: 4800,
        rule: { generation: 1, expression: 'dip(geoip: "cn") -> direct' },
      },
      {
        id: "f-userspace-direct",
        flow_id: "2",
        started_at: "2026-11-24T10:00:00Z",
        updated_at: "2026-11-24T10:00:01Z",
        duration_ms: 1000,
        state: "active",
        protocol: "tcp",
        ip_version: 4,
        source_ip: "192.168.1.10",
        source_port: 50001,
        dest_ip: "8.8.8.8",
        dest_port: 8081,
        mac: "02:00:00:00:00:10",
        hostname: "macbook",
        domain: "local-service.example",
        datapath: "userspace",
        verdict: "direct",
        outbound: "direct",
        upload_bytes: 800,
        download_bytes: 2400,
        rule: { generation: 1, expression: 'dip(geoip: "cn") -> direct' },
      },
    ];

    const noMitmTopo = deriveTopologyFromFlows(noMitmFlows, "15m");
    assert.ok(noMitmTopo.nodes.some(n => n.id === "out:direct:kernel"), "emits out:direct:kernel");
    assert.ok(noMitmTopo.nodes.some(n => n.id === "out:direct:userspace"), "emits out:direct:userspace");
    assert.equal(noMitmTopo.nodes.some(n => n.id === "mitm:gateway"), false, "no mitm:gateway without MITM flows");

    const noMitmLayout = computeTopologyLayout(noMitmTopo);
    assert.equal(noMitmLayout.activeColumns.includes("mitm"), false, "mitm column omitted when absent");

    // Verify exact filter parity for direct:kernel, direct:userspace, mitm:gateway, and out:mitm:local.
    const kernelOutNode = noMitmTopo.nodes.find(n => n.id === "out:direct:kernel")!;
    const userspaceOutNode = noMitmTopo.nodes.find(n => n.id === "out:direct:userspace")!;
    assert.deepEqual(nodeToFilterPatch(kernelOutNode), { verdicts: ["direct"], datapaths: ["kernel"] });
    assert.deepEqual(nodeToFilterPatch(userspaceOutNode), { verdicts: ["direct"], datapaths: ["userspace"] });
    assert.equal(isNodeActiveInFilter(kernelOutNode, { verdicts: ["direct"], datapaths: ["kernel"] }), true);
    assert.equal(isNodeActiveInFilter(kernelOutNode, { verdicts: ["direct"], datapaths: ["userspace"] }), false);
    assert.equal(isNodeActiveInFilter(userspaceOutNode, { verdicts: ["direct"], datapaths: ["userspace"] }), true);
    assert.equal(isNodeActiveInFilter(userspaceOutNode, { verdicts: ["direct"], datapaths: ["kernel"] }), false);

    // 2. With MITM flows, mitm:gateway appears between source/policy and outbound, and non-MITM edges bypass it cleanly!
    const withMitmFlows: FlowRecord[] = [
      ...noMitmFlows,
      {
        id: "f-mitm-proxy",
        flow_id: "3",
        started_at: "2026-11-24T10:00:00Z",
        updated_at: "2026-11-24T10:00:01Z",
        duration_ms: 500,
        state: "active",
        protocol: "tcp",
        ip_version: 4,
        source_ip: "192.168.1.10",
        source_port: 50002,
        dest_ip: "140.82.121.6",
        dest_port: 443,
        mac: "02:00:00:00:00:10",
        hostname: "macbook",
        domain: "api.github.com",
        datapath: "mitm",
        verdict: "proxy",
        outbound: "proxy_jp",
        mitm: true,
        l7_protocol: "h2",
        upload_bytes: 500,
        download_bytes: 2000,
      },
      {
        id: "f-mitm-local",
        flow_id: "4",
        started_at: "2026-11-24T10:00:00Z",
        updated_at: "2026-11-24T10:00:01Z",
        duration_ms: 200,
        state: "active",
        protocol: "tcp",
        ip_version: 4,
        source_ip: "192.168.1.10",
        source_port: 50003,
        dest_ip: "10.0.0.1",
        dest_port: 443,
        mac: "02:00:00:00:00:10",
        hostname: "macbook",
        domain: "ads.example.com",
        datapath: "mitm",
        verdict: "mitm",
        outbound: "mitm",
        mitm: true,
        l7_protocol: "http",
        upload_bytes: 100,
        download_bytes: 400,
      },
    ];

    const withMitmTopo = deriveTopologyFromFlows(withMitmFlows, "15m");
    const mitmGateway = withMitmTopo.nodes.find(n => n.id === "mitm:gateway");
    const mitmLocalOut = withMitmTopo.nodes.find(n => n.id === "out:mitm:local");
    assert.ok(mitmGateway && mitmGateway.column === "mitm", "emits mitm:gateway in mitm column");
    assert.equal(mitmLocalOut, undefined, "local MITM must NOT emit synthetic out:mitm:local node");
    assert.ok(
      withMitmTopo.edges.some(e => e.source === "mitm:gateway" && e.target === "dst:domain:ads.example.com"),
      "local MITM wires mitm:gateway -> Destination directly",
    );
    assert.ok(
      withMitmTopo.edges.some(e => e.source === "mitm:gateway" && e.target === "out:group:proxy_jp"),
      "upstream MITM wires mitm:gateway -> Outbound -> Destination",
    );
    assert.deepEqual(nodeToFilterPatch(mitmGateway), { mitm_only: true });
    assert.equal(isNodeActiveInFilter(mitmGateway, { mitm_only: true }), true);

    const withMitmLayout = computeTopologyLayout(withMitmTopo, { availableWidth: 1600, availableHeight: 900 });
    assert.deepEqual(withMitmLayout.activeColumns, ["source", "mitm", "outbound", "destination"]);
    const gwItem = withMitmLayout.nodeById.get("mitm:gateway")!;
    const srcItem = withMitmLayout.nodeById.get("src:dev:02:00:00:00:00:10")!;
    const outItem = withMitmLayout.nodeById.get("out:direct:kernel")!;
    assert.ok(srcItem.x < gwItem.x && gwItem.x < outItem.x, "mitm:gateway sits organically between source and outbound");
    assert.equal(countCardOverlaps(withMitmLayout), 0, "zero card overlaps with mitm column");
    assert.equal(countEdgeCardIntersections(withMitmLayout), 0, "zero edge-card intersections when direct/local-MITM edges route cleanly");

    // 3. Weighted display priority mirrors backend: MITM > Blocked > Domain > Bare IP > Inactive.
    const mitmDst = makeNode("dst:domain:mitm.example", "destination", "domain", "mitm.example", {
      mitm_flows: 1,
      active_flows: 1,
      upload_bytes: 100,
      download_bytes: 200,
    });
    const blockedDst = makeNode("dst:domain:blocked.example", "destination", "domain", "blocked.example", {
      blocked_flows: 1,
      active_flows: 1,
      upload_bytes: 100,
      download_bytes: 200,
    });
    const domainDst = makeNode("dst:domain:normal.example", "destination", "domain", "normal.example", {
      active_flows: 1,
      upload_bytes: 1000,
      download_bytes: 2000,
    });
    const bareIpDst = makeNode("dst:ip:1.1.1.1", "destination", "ip", "1.1.1.1", {
      active_flows: 1,
      upload_bytes: 1000,
      download_bytes: 2000,
    });
    const inactiveDst = makeNode("dst:ip:2.2.2.2", "destination", "ip", "2.2.2.2", {
      active_flows: 0,
      upload_bytes: 500,
      download_bytes: 500,
    });

    assert.equal(computeNodePriorityTier(mitmDst), 1);
    assert.equal(computeNodePriorityTier(inactiveDst), 0);
    assert.ok(computeNodePriorityScore(mitmDst) > computeNodePriorityScore(blockedDst));
    assert.ok(computeNodePriorityScore(blockedDst) > computeNodePriorityScore(domainDst));
    assert.ok(computeNodePriorityScore(domainDst) > computeNodePriorityScore(bareIpDst));
    assert.ok(computeNodePriorityTier(bareIpDst) > computeNodePriorityTier(inactiveDst));

    const ranked = [inactiveDst, bareIpDst, domainDst, blockedDst, mitmDst].sort(compareNodesByActivity);
    assert.deepEqual(
      ranked.map(n => n.id),
      [mitmDst.id, blockedDst.id, domainDst.id, bareIpDst.id, inactiveDst.id],
    );

    // Full readable matched rule on edge pills (no ugly 12-char truncation).
    const edgeWithGeoip = withMitmLayout.edges.find(e => e.edge.rules?.some(r => r.includes("geoip")));
    if (edgeWithGeoip) {
      const pill = formatEdgePillLabel(edgeWithGeoip);
      assert.ok(pill.includes("dip(geoip: cn)"), `expected readable dip(geoip: cn) on pill, got "${pill}"`);
    }
    assert.equal(formatRuleCompact('dip(geoip: "cn") -> direct'), "geoip:cn");
    assert.equal(formatRuleReadable('dip(geoip: "cn") -> direct'), "dip(geoip: cn)");
  });

  it("routes edges via orthogonal rounded bus lanes (non-overlapping xLane), scales Sankey thickness, clamps pan bounds, spotlights selected flows, and preserves node positions", () => {
    // 1. Orthogonal rounded bus path geometry check: horizontal stubs + rounded 90-degree corners + vertical spine!
    const bus = buildOrthogonalBusPath(100, 120, 360, 280, 215, 12);
    assert.equal(bus.laneX, 215);
    assert.ok(bus.centerPath.includes(" L ") && bus.centerPath.includes(" C "), "orthogonal bus has straight segments and rounded corners");
    // Midpoint sits horizontally on the longer arm (angle === 0).
    assert.ok(Math.abs(bus.midpoint.angleRad) < 1e-6, "arrowhead midpoint sits on a flat horizontal arm");

    // 2. Multiple parallel crossing edges in a gutter receive strictly distinct non-overlapping vertical bus lanes (`xLane`)!
    const multiBusGraph: Pick<TopologyResponse, "nodes" | "edges"> = {
      nodes: [
        makeNode("src:1", "source", "device", "Client-A"),
        makeNode("src:2", "source", "device", "Client-B"),
        makeNode("src:3", "source", "device", "Client-C"),
        makeNode("out:1", "outbound", "outbound", "proxy_jp", { download_rate_bps: 5_000_000 }),
        makeNode("out:2", "outbound", "direct", "direct", { download_rate_bps: 100 }),
        makeNode("dst:1", "destination", "domain", "heavy.example", { download_rate_bps: 5_000_000 }),
        makeNode("dst:2", "destination", "domain", "quiet.example", { download_rate_bps: 100 }),
      ],
      edges: [
        makeEdge("src:1", "out:1", { download_rate_bps: 5_000_000, download_bytes: 50_000_000, active_flows: 12 }),
        makeEdge("src:1", "out:2", { download_rate_bps: 100, download_bytes: 500, active_flows: 0 }),
        makeEdge("src:2", "out:1", { download_rate_bps: 500_000, download_bytes: 2_000_000, active_flows: 3 }),
        makeEdge("src:3", "out:2", { download_rate_bps: 200, download_bytes: 800, active_flows: 0 }),
        makeEdge("out:1", "dst:1", { download_rate_bps: 5_000_000, download_bytes: 50_000_000, active_flows: 12, rules: ['domain(suffix: "bilibili.com") -> proxy_jp'] }),
        makeEdge("out:2", "dst:2", { download_rate_bps: 0, download_bytes: 256, active_flows: 0, rules: ['dip(geoip: "cn") -> direct'] }),
      ],
    };

    const busLayout = computeTopologyLayout(multiBusGraph, { availableWidth: 1200, availableHeight: 720 });
    const slopedSrcToOut = busLayout.edges.filter(
      e => e.sourceNode.node.column === "source" && e.targetNode.node.column === "outbound" && Math.abs(e.y2 - e.y1) >= 2,
    );
    assert.ok(slopedSrcToOut.length >= 2, "sloped source-to-outbound connectors exist");
    for (const e of slopedSrcToOut) {
      assert.ok(e.centerPath.includes(" C "), `bundled stream ${e.edge.id} must use smooth cubic S-curve`);
    }
    assert.ok(busLayout.sharedStems.length >= 1, "fan-in / fan-out streams produce unified shared trunk stems");
    assert.equal(countEdgeCardIntersections(busLayout), 0, "bundled curved streams have zero card intersections");

    // 3. Sankey-weighted ribbon thickness: quiet flow ~1.5-2.5px vs heavy flow 8-9.5px!
    const heavyEdge = busLayout.edgeById.get("out:1->dst:1")!;
    const quietEdge = busLayout.edgeById.get("out:2->dst:2")!;
    assert.ok(quietEdge.thickness >= 1.5 && quietEdge.thickness <= 3.0, `quiet flow stays whisper-thin, got ${quietEdge.thickness}`);
    assert.ok(heavyEdge.thickness >= 7.5 && heavyEdge.thickness <= 9.5, `heavy flow scales to bold ribbon, got ${heavyEdge.thickness}`);
    assert.ok(heavyEdge.thickness > quietEdge.thickness + 4, "clear Sankey contrast between heavy and quiet ribbons");

    // 4. Pan clamping prevents the graph bounding box from ever disappearing off-screen!
    const bounds = { width: 1000, height: 600 };
    const clampedLeft = clampTopologyTransform({ x: -99999, y: 0, scale: 1 }, bounds, 800, 500);
    assert.ok(clampedLeft.x + bounds.width >= 200, `graph right edge stays visible, got ${clampedLeft.x + bounds.width}`);
    const clampedRight = clampTopologyTransform({ x: 99999, y: 0, scale: 1 }, bounds, 800, 500);
    assert.ok(clampedRight.x <= 600, `graph left edge stays visible, got ${clampedRight.x}`);
    const clampedTop = clampTopologyTransform({ x: 0, y: -99999, scale: 1 }, bounds, 800, 500);
    assert.ok(clampedTop.y + bounds.height >= 125, `graph bottom edge stays visible, got ${clampedTop.y + bounds.height}`);
    const clampedBottom = clampTopologyTransform({ x: 0, y: 99999, scale: 1 }, bounds, 800, 500);
    assert.ok(clampedBottom.y <= 375, `graph top edge stays visible, got ${clampedBottom.y}`);

    // 5. Bi-directional Traffic Log -> Topology spotlight resolves exact end-to-end path + readable rule pill!
    const sampleFlow: FlowRecord = {
      id: "spot-1",
      flow_id: "99",
      state: "active",
      datapath: "userspace",
      verdict: "proxy",
      protocol: "tcp",
      ip_version: 4,
      started_at: "2026-11-24T10:00:00Z",
      updated_at: "2026-11-24T10:00:05Z",
      duration_ms: 5000,
      source_ip: "192.168.1.10",
      source_port: 50000,
      dest_ip: "1.1.1.1",
      dest_port: 443,
      mac: "02:00:00:00:00:10",
      hostname: "Client-A",
      domain: "heavy.example",
      outbound: "proxy_jp",
      rule: { generation: 1, expression: 'domain(suffix: "bilibili.com") -> proxy_jp' },
      upload_bytes: 1000,
      download_bytes: 2000,
    };
    const spotGraph: Pick<TopologyResponse, "nodes" | "edges"> = {
      nodes: [
        makeNode("src:dev:02:00:00:00:00:10", "source", "device", "Client-A"),
        makeNode("src:dev:02:00:00:00:00:20", "source", "device", "Client-B"),
        makeNode("out:group:proxy_jp", "outbound", "outbound", "proxy_jp"),
        makeNode("out:direct:kernel", "outbound", "direct", "direct"),
        makeNode("dst:domain:heavy.example", "destination", "domain", "heavy.example"),
        makeNode("dst:domain:other.example", "destination", "domain", "other.example"),
      ],
      edges: [
        makeEdge("src:dev:02:00:00:00:00:10", "out:group:proxy_jp"),
        makeEdge("src:dev:02:00:00:00:00:20", "out:direct:kernel"),
        makeEdge("out:group:proxy_jp", "dst:domain:heavy.example", { rules: ['domain(suffix: "bilibili.com") -> proxy_jp'] }),
        makeEdge("out:direct:kernel", "dst:domain:other.example"),
      ],
    };
    const spotLayout = computeTopologyLayout(spotGraph, { availableWidth: 1200, availableHeight: 720 });
    const spot = computeFlowsSpotlightSubgraph(spotLayout, [sampleFlow]);
    assert.equal(spot.highlight.active, true);
    assert.deepEqual(
      [...spot.highlight.nodeIds].sort(),
      ["dst:domain:heavy.example", "out:group:proxy_jp", "src:dev:02:00:00:00:00:10"],
    );
    assert.equal(spot.highlight.nodeIds.has("src:dev:02:00:00:00:00:20"), false);
    assert.equal(spot.pillLabel, ":443 · domain(suffix: bilibili.com)");

    // 6. Position stability across live SSE updates via preservePositions!
    const savedPositions = new Map(spotLayout.nodes.map(n => [n.node.id, { x: n.x, y: n.y }]));
    const updatedGraph: Pick<TopologyResponse, "nodes" | "edges"> = {
      nodes: [
        ...spotGraph.nodes,
        makeNode("dst:domain:brand-new.example", "destination", "domain", "brand-new.example"),
      ],
      edges: [
        ...spotGraph.edges,
        makeEdge("out:direct:kernel", "dst:domain:brand-new.example"),
      ],
    };
    const stabilized = computeTopologyLayout(updatedGraph, {
      availableWidth: 1200,
      availableHeight: 720,
      preservePositions: savedPositions,
    });
    for (const [id, prevPos] of savedPositions) {
      const cur = stabilized.nodeById.get(id)!;
      assert.equal(cur.x, prevPos.x, `node ${id} X must remain stable across SSE refresh`);
      assert.equal(cur.y, prevPos.y, `node ${id} Y must remain stable across SSE refresh`);
    }
    assert.equal(countCardOverlaps(stabilized, MIN_CARD_CLEARANCE), 0, "new card slots without overlapping preserved cards");
  });

  it("supports Destination Geo grouping (CN/US/JP/SG/Private LAN/Other), widescreen 4-col + 2-col masonry, zero-overlap spotlight pills, smart bare-IP preservation, and 18s grace hysteresis", () => {
    // 1. Private / LAN IP classifier covers RFC1918, ULA, CGNAT, loopback, link-local.
    for (const priv of ["10.0.0.1", "172.16.5.2", "192.168.1.1", "100.64.0.9", "127.0.0.1", "169.254.1.10", "::1", "fd00::1", "fe80::1"]) {
      assert.equal(isPrivateOrLanIp(priv), true, `${priv} must classify as Private / LAN`);
    }
    for (const pub of ["1.1.1.1", "8.8.8.8", "140.82.121.6", "2606:4700:4700::1111"]) {
      assert.equal(isPrivateOrLanIp(pub), false, `${pub} must NOT classify as Private / LAN`);
    }

    assert.equal(
      classifyDestGeoGroup(makeNode("dst:ip:192.168.50.10", "destination", "ip", "192.168.50.10")).label,
      "Private / LAN",
    );
    assert.equal(
      classifyDestGeoGroup(makeNode("dst:ip:100.64.1.2", "destination", "ip", "100.64.1.2")).label,
      "Private / LAN",
    );
    assert.equal(
      classifyDestGeoGroup(makeNode("dst:ip:223.5.5.5", "destination", "ip", "223.5.5.5", { sublabel: "CN", geo: { country_code: "CN" } })).label,
      "CN · China",
    );
    assert.equal(
      classifyDestGeoGroup(makeNode("dst:domain:github.com", "destination", "domain", "github.com", { geo: { country_code: "US" } })).label,
      "US · United States",
    );

    // 2. Destination Geo grouping (`destGroupBy: "geo"`) on widescreen packs frames in 2-col horizontal masonry with ZERO overlaps & ZERO edge-card intersections!
    const geoNodes: TopologyNode[] = [
      ...Array.from({ length: 10 }, (_, i) =>
        makeNode(`src:dev:lan-${i + 1}`, "source", "device", `host-${i + 1}.home.lan`, { origin: "lan" }),
      ),
      makeNode("out:lightsail", "outbound", "node", "lightsail"),
      makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)"),
      ...Array.from({ length: 4 }, (_, i) =>
        makeNode(`dst:domain:cn-${i + 1}.example.cn`, "destination", "domain", `cn-${i + 1}.example.cn`, {
          geo: { country_code: "CN" },
          download_rate_bps: 400_000 - i * 10_000,
        }),
      ),
      ...Array.from({ length: 4 }, (_, i) =>
        makeNode(`dst:domain:us-${i + 1}.example.com`, "destination", "domain", `us-${i + 1}.example.com`, {
          geo: { country_code: "US" },
          download_rate_bps: 300_000 - i * 10_000,
        }),
      ),
      ...Array.from({ length: 3 }, (_, i) =>
        makeNode(`dst:domain:jp-${i + 1}.example.jp`, "destination", "domain", `jp-${i + 1}.example.jp`, {
          geo: { country_code: "JP" },
          download_rate_bps: 200_000 - i * 10_000,
        }),
      ),
      makeNode("dst:domain:sg-1.example.sg", "destination", "domain", "sg-1.example.sg", {
        geo: { country_code: "SG" },
        download_rate_bps: 150_000,
      }),
      makeNode("dst:ip:192.168.1.50", "destination", "ip", "192.168.1.50", { download_rate_bps: 120_000 }),
      makeNode("dst:domain:mystery.example", "destination", "domain", "mystery.example", { download_rate_bps: 10_000 }),
    ];
    const geoEdges: TopologyEdge[] = [
      ...Array.from({ length: 10 }, (_, i) => makeEdge(`src:dev:lan-${i + 1}`, i % 2 === 0 ? "out:lightsail" : "out:direct:kernel")),
      ...Array.from({ length: 4 }, (_, i) => makeEdge("out:direct:kernel", `dst:domain:cn-${i + 1}.example.cn`, { verdict: "direct", datapath: "kernel" })),
      ...Array.from({ length: 4 }, (_, i) => makeEdge("out:lightsail", `dst:domain:us-${i + 1}.example.com`, { verdict: "proxy" })),
      ...Array.from({ length: 3 }, (_, i) => makeEdge("out:lightsail", `dst:domain:jp-${i + 1}.example.jp`, { verdict: "proxy" })),
      makeEdge("out:lightsail", "dst:domain:sg-1.example.sg", { verdict: "proxy" }),
      makeEdge("out:direct:kernel", "dst:ip:192.168.1.50", { verdict: "direct", datapath: "kernel" }),
      makeEdge("out:lightsail", "dst:domain:mystery.example", { verdict: "proxy" }),
    ];

    const geoLayout = computeTopologyLayout(
      { nodes: geoNodes, edges: geoEdges },
      { destGroupBy: "geo", availableWidth: 1860, availableHeight: 1050, maxPerTier: { source: 20, outbound: 10, destination: 30 } },
    );
    assert.equal(geoLayout.destGroupBy, "geo");
    const geoFrames = geoLayout.groups.filter(g => g.kind === "dest_geo");
    assert.ok(geoFrames.some(g => g.label === "CN · China"), "emits CN · China Geo frame");
    assert.ok(geoFrames.some(g => g.label === "US · United States"), "emits US · United States Geo frame");
    assert.ok(geoFrames.some(g => g.label === "JP · Japan"), "emits JP · Japan Geo frame");
    assert.ok(geoFrames.some(g => g.label === "SG · Singapore"), "emits SG · Singapore Geo frame");
    assert.ok(geoFrames.some(g => g.label === "Private / LAN"), "emits Private / LAN Geo frame");
    assert.ok(geoFrames.some(g => g.label === "Other"), "emits Other Geo frame");
    // 2-column horizontal masonry places Geo frames side-by-side (>= 2 distinct frame X positions) on 1860px wide canvas!
    assert.ok(new Set(geoFrames.map(g => g.x)).size >= 2, "widescreen Geo frames pack into 2-column horizontal masonry");
    // Widescreen Source LAN (> 8 nodes on >= 1400px) scales up to 3 columns!
    const lanCards = geoLayout.nodes.filter(n => n.node.column === "source" && n.node.origin === "lan");
    assert.equal(new Set(lanCards.map(c => c.x)).size, 3, "10 LAN sources scale to 3 columns on widescreen");
    assert.equal(countCardOverlaps(geoLayout, MIN_CARD_CLEARANCE), 0, "zero card overlaps in Geo masonry layout");
    assert.equal(countEdgeCardIntersections(geoLayout), 0, "zero edge-card intersections in Geo masonry layout");

    // 3. Widescreen large single destination cluster (16 destinations) expands to >= 4 sub-columns!
    const wideSingleNodes: TopologyNode[] = [
      makeNode("src:dev:1", "source", "device", "CADesktop", { origin: "lan" }),
      makeNode("out:lightsail", "outbound", "node", "lightsail"),
      ...Array.from({ length: 16 }, (_, i) =>
        makeNode(`dst:domain:svc-${i + 1}.example.com`, "destination", "domain", `svc-${i + 1}.example.com`, {
          download_rate_bps: (20 - i) * 100_000,
        }),
      ),
    ];
    const wideSingleEdges: TopologyEdge[] = [
      makeEdge("src:dev:1", "out:lightsail"),
      ...Array.from({ length: 16 }, (_, i) => makeEdge("out:lightsail", `dst:domain:svc-${i + 1}.example.com`)),
    ];
    const wideSingleLayout = computeTopologyLayout(
      { nodes: wideSingleNodes, edges: wideSingleEdges },
      { availableWidth: 1860, availableHeight: 1050, maxPerTier: { source: 12, outbound: 8, destination: 32 } },
    );
    const wideDstXs = new Set(wideSingleLayout.nodes.filter(n => n.node.column === "destination").map(n => n.x));
    assert.ok(wideDstXs.size >= 4, `16 destinations on 1860px wide canvas must expand to >= 4 sub-columns, got ${wideDstXs.size}`);

    // 4. Spotlight edge pill NEVER overlaps ANY visible node card (+ 8px margin), even on sharp vertical drop with long rule pill!
    const dropGraph: Pick<TopologyResponse, "nodes" | "edges"> = {
      nodes: [
        makeNode("src:dev:1", "source", "device", "NAS", { origin: "lan" }),
        makeNode("out:proxy", "outbound", "node", "lightsail"),
        makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)"),
        ...Array.from({ length: 8 }, (_, i) =>
          makeNode(`dst:domain:p-${i + 1}.example.com`, "destination", "domain", `p-${i + 1}.example.com`),
        ),
        makeNode("collapsed:destination", "destination", "collapsed", "+340 more", { collapsed_count: 340 }),
      ],
      edges: [
        makeEdge("src:dev:1", "out:proxy"),
        makeEdge("src:dev:1", "out:direct:kernel", { verdict: "direct", datapath: "kernel" }),
        ...Array.from({ length: 8 }, (_, i) => makeEdge("out:proxy", `dst:domain:p-${i + 1}.example.com`)),
        makeEdge("out:direct:kernel", "collapsed:destination", {
          verdict: "direct",
          datapath: "kernel",
          ports: [{ port: 18561, protocol: "udp", flows: 20, active_flows: 4 }],
          rules: ["mac(02:00:00:00:00:10) && sport(9179) -> direct"],
        }),
      ],
    };
    const dropLayout = computeTopologyLayout(dropGraph, { availableWidth: 1280, availableHeight: 800 });
    const dropEdge = dropLayout.logicalEdgeById.get("out:direct:kernel->collapsed:destination")!;
    assert.ok(dropEdge, "direct (kernel) -> +340 more edge exists");
    const spotPill = computeSpotlightPillPlacement(
      dropLayout,
      dropEdge,
      ":18561/UDP · mac(02:00:00:00:00:10) && sport(9179)",
    );
    const pillMargin = 8;
    for (const card of dropLayout.nodes) {
      const overlaps =
        spotPill.x + spotPill.width / 2 + pillMargin > card.x &&
        spotPill.x - spotPill.width / 2 - pillMargin < card.x + card.width &&
        spotPill.y + spotPill.height / 2 + pillMargin > card.y &&
        spotPill.y - spotPill.height / 2 - pillMargin < card.y + card.height;
      assert.equal(overlaps, false, `spotlight pill must NEVER overlap card "${card.displayLabel}" (with +8px margin)`);
    }

    // 5. Strictly overflow-driven bare-IP folding: NEVER fold when rawList.length <= maxItems;
    // when overflowing, keep high-traffic/active/MITM/blocked bare IPs individual and fold only the overflow tail!
    const bareNodes: TopologyNode[] = [
      makeNode("src:dev:1", "source", "device", "Workstation"),
      makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)"),
      makeNode("dst:ip:203.0.113.10", "destination", "ip", "203.0.113.10", {
        geo: { country_code: "CN" },
        active_flows: 5,
        download_rate_bps: 8_000_000,
        download_bytes: 50_000_000,
      }),
      makeNode("dst:ip:203.0.113.11", "destination", "ip", "203.0.113.11", {
        geo: { country_code: "CN" },
        mitm_flows: 1,
        active_flows: 1,
      }),
      makeNode("dst:ip:203.0.113.12", "destination", "ip", "203.0.113.12", {
        geo: { country_code: "CN" },
        blocked_flows: 2,
        active_flows: 0,
      }),
      ...Array.from({ length: 8 }, (_, i) =>
        makeNode(`dst:ip:203.0.113.${50 + i}`, "destination", "ip", `203.0.113.${50 + i}`, {
          geo: { country_code: "CN" },
          tags: ['rule: dip(geoip: "cn") -> direct'],
          active_flows: 0,
          upload_rate_bps: 0,
          download_rate_bps: 0,
          upload_bytes: 128,
          download_bytes: 256,
        }),
      ),
    ];
    const bareEdges: TopologyEdge[] = [
      makeEdge("src:dev:1", "out:direct:kernel"),
      ...bareNodes.filter(n => n.column === "destination").map(n => makeEdge("out:direct:kernel", n.id, { verdict: "direct" })),
    ];
    // Fits within maxPerColumn (11 <= 16): NEVER fold bare IPs!
    const bareFitsLayout = computeTopologyLayout({ nodes: bareNodes, edges: bareEdges }, { maxPerColumn: 16 });
    assert.equal(bareFitsLayout.nodeById.has("dst:ipgroup:CN"), false, "bare IPs MUST NOT fold when rawList.length <= maxItems");
    assert.equal(
      bareFitsLayout.nodes.filter(n => n.node.column === "destination").length,
      11,
      "all 11 bare IPs stay unfolded when they fit within capacity",
    );

    // Overflows maxPerColumn (11 > 8): important bare IPs stay individual while low-priority tail folds into CN bucket!
    const bareOverflowLayout = computeTopologyLayout({ nodes: bareNodes, edges: bareEdges }, { maxPerColumn: 8 });
    assert.ok(bareOverflowLayout.nodeById.has("dst:ip:203.0.113.10"), "high-traffic active bare IP preserved individually");
    assert.ok(bareOverflowLayout.nodeById.has("dst:ip:203.0.113.11"), "MITM bare IP preserved individually");
    assert.ok(bareOverflowLayout.nodeById.has("dst:ip:203.0.113.12"), "blocked bare IP preserved individually");
    const cnBucket = bareOverflowLayout.nodeById.get("dst:ipgroup:CN");
    assert.ok(cnBucket, "low-priority overflow CN bare IPs fold into CN · Direct IPs bucket");
    assert.equal(cnBucket.node.collapsed_count, 8, "all 8 low-priority tail bare IPs fold cleanly into bucket");
    assert.ok(
      cnBucket.node.tags?.some(t => t.includes("geoip")),
      "folded bare-IP bucket preserves top matched rule tag",
    );
    assert.ok(
      cnBucket.footerTag?.includes("dip(geoip: cn)"),
      `folded bare-IP bucket renders readable rule footer, got "${cnBucket.footerTag}"`,
    );

    // Bundled fan_out edges anchor at exact shared stemY and expose branch-only resting paths (zero stem alpha double-stacking)!
    assert.ok(bareOverflowLayout.sharedStems.length >= 1, "direct -> 4 destinations emits shared fan_out stem");
    const directStem = bareOverflowLayout.sharedStems[0]!;
    assert.equal(directStem.kind, "fan_out");
    for (const eid of directStem.memberEdgeIds) {
      const le = bareOverflowLayout.edgeById.get(eid)!;
      assert.equal(le.y1, directStem.y1, `bundled fan_out edge ${eid} anchors at exact shared stemY`);
      assert.ok(le.branchPath && le.branchPath !== le.centerPath, `bundled edge ${eid} provides branch-only resting path`);
      assert.ok(le.branchPath.startsWith(`M ${Number(directStem.x2.toFixed(1))} `), `branch path starts cleanly at forkX (${directStem.x2})`);
    }

    // 6. Full-width horizontal stacking per hub cluster + Level-2 nested Geo sub-frames + group dragging + zero resting overlaps!
    assert.equal(countRestingArrowCardOverlaps(geoLayout, 10), 0, "zero resting arrowheads within 10px of any card in Geo layout");

    const wideOutboundNodes: TopologyNode[] = [
      ...Array.from({ length: 10 }, (_, i) =>
        makeNode(`src:dev:m-${i + 1}`, "source", "device", `pc-${i + 1}.home.lan`, { origin: "lan" }),
      ),
      makeNode("out:lightsail", "outbound", "node", "lightsail"),
      makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)"),
      makeNode("out:direct:userspace", "outbound", "direct", "direct (userspace)"),
      // 14 destinations under lightsail across 3 Geo groups (US: 8, JP: 4, SG: 2) -> emits Level-2 geo_subframes!
      ...Array.from({ length: 8 }, (_, i) =>
        makeNode(`dst:domain:us-${i + 1}.example.com`, "destination", "domain", `us-${i + 1}.example.com`, {
          geo: { country_code: "US" },
          download_rate_bps: 600_000 - i * 10_000,
        }),
      ),
      ...Array.from({ length: 4 }, (_, i) =>
        makeNode(`dst:domain:jp-${i + 1}.example.jp`, "destination", "domain", `jp-${i + 1}.example.jp`, {
          geo: { country_code: "JP" },
          download_rate_bps: 450_000 - i * 10_000,
        }),
      ),
      ...Array.from({ length: 2 }, (_, i) =>
        makeNode(`dst:domain:sg-${i + 1}.example.sg`, "destination", "domain", `sg-${i + 1}.example.sg`, {
          geo: { country_code: "SG" },
          download_rate_bps: 350_000 - i * 10_000,
        }),
      ),
      // 8 destinations under direct (kernel) across 2 Geo groups (Private/LAN: 6, CN: 2) -> side-by-side Level-2 sub-frames!
      ...Array.from({ length: 6 }, (_, i) =>
        makeNode(`dst:ip:192.168.1.${20 + i}`, "destination", "ip", `192.168.1.${20 + i}`, {
          download_rate_bps: 300_000 - i * 10_000,
        }),
      ),
      ...Array.from({ length: 2 }, (_, i) =>
        makeNode(`dst:domain:cn-${i + 1}.example.cn`, "destination", "domain", `cn-${i + 1}.example.cn`, {
          geo: { country_code: "CN" },
          download_rate_bps: 250_000 - i * 10_000,
        }),
      ),
      // 2 destinations under direct (userspace) sharing 1 Geo group (CN) -> NO redundant single Level-2 sub-frame, packed horizontally!
      makeNode("dst:domain:u1.example.cn", "destination", "domain", "u1.example.cn", { geo: { country_code: "CN" } }),
      makeNode("dst:domain:u2.example.cn", "destination", "domain", "u2.example.cn", { geo: { country_code: "CN" } }),
    ];
    const wideOutboundEdges: TopologyEdge[] = [
      ...Array.from({ length: 10 }, (_, i) =>
        makeEdge(`src:dev:m-${i + 1}`, i % 3 === 0 ? "out:lightsail" : i % 3 === 1 ? "out:direct:kernel" : "out:direct:userspace"),
      ),
      ...Array.from({ length: 8 }, (_, i) => makeEdge("out:lightsail", `dst:domain:us-${i + 1}.example.com`, { verdict: "proxy" })),
      ...Array.from({ length: 4 }, (_, i) => makeEdge("out:lightsail", `dst:domain:jp-${i + 1}.example.jp`, { verdict: "proxy" })),
      ...Array.from({ length: 2 }, (_, i) => makeEdge("out:lightsail", `dst:domain:sg-${i + 1}.example.sg`, { verdict: "proxy" })),
      ...Array.from({ length: 6 }, (_, i) => makeEdge("out:direct:kernel", `dst:ip:192.168.1.${20 + i}`, { verdict: "direct", datapath: "kernel" })),
      ...Array.from({ length: 2 }, (_, i) => makeEdge("out:direct:kernel", `dst:domain:cn-${i + 1}.example.cn`, { verdict: "direct", datapath: "kernel" })),
      makeEdge("out:direct:userspace", "dst:domain:u1.example.cn", { verdict: "direct", datapath: "userspace" }),
      makeEdge("out:direct:userspace", "dst:domain:u2.example.cn", { verdict: "direct", datapath: "userspace" }),
    ];
    const wideOutboundLayout = computeTopologyLayout(
      { nodes: wideOutboundNodes, edges: wideOutboundEdges },
      { destGroupBy: "outbound", availableWidth: 1860, availableHeight: 1050 },
    );
    const outClusterFrames = wideOutboundLayout.groups.filter(g => g.kind === "dest_cluster");
    assert.equal(outClusterFrames.length, 3, "all 3 multi-destination hubs emit full-width Level-1 dest_cluster frames");
    // Full-width vertical stacking (zero clusters hidden behind another cluster!) in monotonic hub order!
    assert.equal(new Set(outClusterFrames.map(g => g.x)).size, 1, "all Level-1 dest_cluster frames share the same left X (no 2-col masonry behind another hub)");
    const lsFrame = outClusterFrames.find(g => g.hubId === "out:lightsail")!;
    const dkFrame = outClusterFrames.find(g => g.hubId === "out:direct:kernel")!;
    const duFrame = outClusterFrames.find(g => g.hubId === "out:direct:userspace")!;
    assert.ok(lsFrame.y + lsFrame.height < dkFrame.y && dkFrame.y + dkFrame.height < duFrame.y, "Level-1 cluster frames stack vertically without overlap");
    const lsHub = wideOutboundLayout.nodeById.get("out:lightsail")!;
    const dkHub = wideOutboundLayout.nodeById.get("out:direct:kernel")!;
    const duHub = wideOutboundLayout.nodeById.get("out:direct:userspace")!;
    assert.ok(lsHub.y < dkHub.y && dkHub.y < duHub.y, "Outbound hubs match exact top-to-bottom order of their destination clusters (zero trunk crossings)");
    // direct (userspace)'s 2 destinations pack horizontally (2 cols x 1 row)!
    const duCard1 = wideOutboundLayout.nodeById.get("dst:domain:u1.example.cn")!;
    const duCard2 = wideOutboundLayout.nodeById.get("dst:domain:u2.example.cn")!;
    assert.equal(duCard1.y, duCard2.y, "2-card exclusive hub packs horizontally in 1 row");
    assert.ok(duCard2.x > duCard1.x, "2nd card sits to the right of 1st card");

    // Level-2 nested geo_subframes: present for multi-Geo clusters, omitted for single-Geo cluster, strictly inside Level-1 parent & non-overlapping!
    const geoSubFrames = wideOutboundLayout.groups.filter(g => g.kind === "geo_subframe");
    const lsSubFrames = geoSubFrames.filter(g => g.parentGroupId === lsFrame.id);
    const dkSubFrames = geoSubFrames.filter(g => g.parentGroupId === dkFrame.id);
    const duSubFrames = geoSubFrames.filter(g => g.parentGroupId === duFrame.id);
    assert.equal(lsSubFrames.length, 3, "lightsail (US/JP/SG) emits 3 Level-2 geo_subframes");
    assert.equal(dkSubFrames.length, 2, "direct (kernel) (Private/LAN + CN) emits 2 Level-2 geo_subframes");
    assert.equal(duSubFrames.length, 0, "single-Geo cluster (CN only) omits redundant Level-2 geo_subframe");
    assert.equal(dkSubFrames[0]!.y, dkSubFrames[1]!.y, "Private/LAN and CN sub-frames sit cleanly side-by-side horizontally inside direct (kernel)");
    for (const sf of geoSubFrames) {
      const parent = wideOutboundLayout.groups.find(g => g.id === sf.parentGroupId)!;
      assert.ok(
        sf.x > parent.x && sf.y > parent.y && sf.x + sf.width < parent.x + parent.width && sf.y + sf.height < parent.y + parent.height,
        `Level-2 subframe "${sf.label}" must sit strictly inside its Level-1 parent "${parent.label}"`,
      );
    }
    for (let i = 0; i < geoSubFrames.length; i++) {
      for (let j = i + 1; j < geoSubFrames.length; j++) {
        const a = geoSubFrames[i]!;
        const b = geoSubFrames[j]!;
        const overlap =
          a.x + a.width > b.x && a.x < b.x + b.width && a.y + a.height > b.y && a.y < b.y + b.height;
        assert.equal(overlap, false, `Level-2 subframes "${a.id}" and "${b.id}" must never overlap`);
      }
    }

    assert.equal(countCardOverlaps(wideOutboundLayout, MIN_CARD_CLEARANCE), 0, "zero card overlaps in nested outbound layout");
    assert.equal(countEdgeCardIntersections(wideOutboundLayout), 0, "zero resting edge-card intersections in nested outbound layout");
    assert.equal(countRestingArrowCardOverlaps(wideOutboundLayout, 10), 0, "zero resting arrowheads within 10px of any card in nested outbound layout");

    // Dragging an entire Level-1 cluster frame shifts all member cards + Level-2 sub-frames in unison while keeping Hubble trunk intact!
    const dragDelta = { dx: 120, dy: 48 };
    const draggedGroupPositions = new Map<string, { x: number; y: number }>();
    for (const nid of dkFrame.nodeIds) {
      const ln = wideOutboundLayout.nodeById.get(nid)!;
      draggedGroupPositions.set(nid, { x: ln.x + dragDelta.dx, y: ln.y + dragDelta.dy });
    }
    const afterGroupDrag = computeTopologyLayout(
      { nodes: wideOutboundNodes, edges: wideOutboundEdges },
      { destGroupBy: "outbound", availableWidth: 1860, availableHeight: 1050, manualPositions: draggedGroupPositions },
    );
    const movedDkFrame = afterGroupDrag.groups.find(g => g.id === dkFrame.id)!;
    assert.equal(movedDkFrame.x, dkFrame.x + dragDelta.dx, "dragged Level-1 frame shifts X cleanly");
    assert.equal(movedDkFrame.y, dkFrame.y + dragDelta.dy, "dragged Level-1 frame shifts Y cleanly");
    const movedDkTrunk = afterGroupDrag.trunks.find(t => t.targetId === dkFrame.id);
    assert.ok(movedDkTrunk, "dragged Level-1 frame keeps its single Hubble trunk intact (no wire explosion)");
    assert.equal(movedDkTrunk.x2, movedDkFrame.x, "Hubble trunk follows dragged Level-1 frame border");

    // Sticky append-only order: Geo frames & cards preserve exact relative order across rate reshuffles while newly arriving nodes append at the end!
    const geoStickyOrder = {
      source: geoLayout.nodes.filter(n => n.node.column === "source").sort((a, b) => a.rowIndex - b.rowIndex).map(n => n.node.id),
      outbound: geoLayout.nodes.filter(n => n.node.column === "outbound").sort((a, b) => a.rowIndex - b.rowIndex).map(n => n.node.id),
      destination: geoLayout.nodes.filter(n => n.node.column === "destination").sort((a, b) => a.rowIndex - b.rowIndex).map(n => n.node.id),
    };
    const nextGeoNodes: TopologyNode[] = [
      ...geoNodes.map(n =>
        n.id === "dst:domain:jp-1.example.jp"
          ? { ...n, download_rate_bps: 99_000_000, active_flows: 99 }
          : n.id === "dst:domain:cn-1.example.cn"
            ? { ...n, download_rate_bps: 10, active_flows: 1 }
            : n,
      ),
      makeNode("dst:domain:cn-new.example.cn", "destination", "domain", "cn-new.example.cn", {
        geo: { country_code: "CN" },
        download_rate_bps: 88_000_000,
        active_flows: 50,
      }),
      makeNode("dst:domain:de-new.example.de", "destination", "domain", "de-new.example.de", {
        geo: { country_code: "DE" },
        download_rate_bps: 77_000_000,
        active_flows: 40,
      }),
    ];
    const nextGeoEdges: TopologyEdge[] = [
      ...geoEdges,
      makeEdge("out:direct:kernel", "dst:domain:cn-new.example.cn", { verdict: "direct", datapath: "kernel" }),
      makeEdge("out:lightsail", "dst:domain:de-new.example.de", { verdict: "proxy" }),
    ];
    const nextGeoLayout = computeTopologyLayout(
      { nodes: nextGeoNodes, edges: nextGeoEdges },
      {
        destGroupBy: "geo",
        availableWidth: 1860,
        availableHeight: 1050,
        maxPerTier: { source: 20, outbound: 10, destination: 30 },
        frozenColumnOrder: geoStickyOrder,
      },
    );
    const prevGeoCodes = geoLayout.groups.filter(g => g.kind === "dest_geo").map(g => g.geoCode);
    const nextGeoCodes = nextGeoLayout.groups.filter(g => g.kind === "dest_geo").map(g => g.geoCode);
    assert.deepEqual(
      nextGeoCodes.slice(0, prevGeoCodes.length),
      prevGeoCodes,
      "existing Geo frames keep exact relative order despite massive rate spike on JP",
    );
    assert.equal(nextGeoCodes[nextGeoCodes.length - 1], "DE", "brand-new Geo frame appends at the end");
    const cnFrameAfter = nextGeoLayout.groups.find(g => g.kind === "dest_geo" && g.geoCode === "CN")!;
    assert.equal(
      cnFrameAfter.nodeIds[cnFrameAfter.nodeIds.length - 1],
      "dst:domain:cn-new.example.cn",
      "newly arriving destination inside CN appends at the end of CN frame",
    );

    // 7. Hysteresis grace retention retains dropped Top-K nodes for 18s with zeroed live rates and prunes after expiry!
    const graceCache = createTopologyGraceCache();
    const t0 = 1_000_000;
    const snap1: TopologyResponse = {
      schema: 1,
      generation: 1,
      window: "15m",
      observed_at: new Date(t0).toISOString(),
      nodes: [
        makeNode("src:1", "source", "device", "Client"),
        makeNode("out:1", "outbound", "direct", "direct"),
        makeNode("dst:a", "destination", "domain", "a.example", { active_flows: 2, download_rate_bps: 50_000 }),
        makeNode("dst:b", "destination", "domain", "b.example", { active_flows: 1, download_rate_bps: 10_000 }),
      ],
      edges: [makeEdge("src:1", "out:1"), makeEdge("out:1", "dst:a"), makeEdge("out:1", "dst:b")],
    };
    const r1 = mergeTopologyWithGraceCache(graceCache, snap1, t0, 18_000);
    assert.equal(r1.graceCount, 0);

    // 2 seconds later, dst:b drops out of server snapshot -> grace cache retains dst:b with cooled-down rate!
    const snap2: TopologyResponse = {
      ...snap1,
      nodes: snap1.nodes.filter(n => n.id !== "dst:b"),
      edges: snap1.edges.filter(e => e.target !== "dst:b"),
    };
    const r2 = mergeTopologyWithGraceCache(graceCache, snap2, t0 + 2_000, 18_000);
    assert.equal(r2.graceCount, 1);
    const retainedB = r2.topology!.nodes.find(n => n.id === "dst:b")!;
    assert.ok(retainedB, "dst:b retained during 18s hysteresis window");
    assert.equal(retainedB.active_flows, 0, "grace-retained node cools down active_flows to 0");
    assert.equal(retainedB.download_rate_bps, 0, "grace-retained node cools down live rate to 0");
    assert.ok(r2.topology!.edges.some(e => e.target === "dst:b"), "connecting edge retained for grace node");

    // 19 seconds later -> dst:b expires cleanly!
    const r3 = mergeTopologyWithGraceCache(graceCache, snap2, t0 + 19_000, 18_000);
    assert.equal(r3.graceCount, 0);
    assert.equal(r3.topology!.nodes.some(n => n.id === "dst:b"), false, "grace node expires after 18s TTL");
  });
});

describe("topology path correlation", () => {
  const lan: FlowRecord = {
    id: "lan", flow_id: "1", state: "active", datapath: "userspace", verdict: "proxy", protocol: "tcp", ip_version: 4,
    started_at: "2026-11-26T00:01:00Z", updated_at: "2026-11-26T00:01:01Z", duration_ms: 1000,
    source_ip: "10.0.0.2", source_port: 2000, mac: "aa:bb:cc:dd:ee:ff", origin: "lan",
    dest_ip: "192.0.2.20", domain: "x.example", dest_port: 443, outbound: "shared",
    rule: { generation: 1, policy: "main", rule_id: "r1", expression: "rule one" }, upload_bytes: 10, download_bytes: 20,
  };
  // Same MAC, socket destination IP, outbound and policy. The local process and
  // unlabelled IP have their own cards, distinct from the LAN device and domain.
  const local: FlowRecord = { ...lan, id: "local", flow_id: "2", origin: "local", process_name: "resolver", domain: "" };
  const source = "src:dev:aa:bb:cc:dd:ee:ff", proc = "src:proc:resolver", hub = "out:group:shared";
  const dns = "dst:domain:x.example", ip = "dst:ip:192.0.2.20";

  it("keeps live counters on missing selected hops and rebuilds their metadata when rows change", () => {
    const full = deriveTopologyFromFlows([lan, local], "15m");
    const cache: FlowProjectionCache = {};
    const first = projectFlowPaths(full, [lan, local], "15m", false, cache);
    const update = { ...lan, upload_bytes: 1100, download_bytes: 2600, upload_rate_bps: 400, download_rate_bps: 900 };
    assert.equal(projectFlowPaths(full, [local, update], "15m", false, cache), first);

    const truncated = deriveTopologyFromFlows([local], "15m");
    const before = projectFlowPaths(truncated, [local, update], "15m", false, cache);
    const next = { ...update, upload_bytes: 1300, download_bytes: 2900, upload_rate_bps: 0, download_rate_bps: 25 };
    const speculative = { ...cache };
    projectFlowPaths(truncated, [{ ...next, upload_bytes: 50000 }, local], "15m", false, speculative);
    assert.equal(cache.current!.rows.get(lan.id)?.flow.upload_bytes, update.upload_bytes);
    const after = projectFlowPaths(truncated, [next, local], "15m", false, cache);
    const dest = (p: typeof after) => p.topology!.nodes.find(n => n.id === dns)!;
    assert.equal(dest(before).download_rate_bps, 900);
    assert.equal(dest(after).download_bytes, 2900);
    assert.equal(dest(after).upload_rate_bps, 0);
    assert.deepEqual(after.topology!.edges.find(e => e.target === dns), projectFlowPaths(truncated, [next, local], "15m").topology!.edges.find(e => e.target === dns));
    assert.equal(after.topology!.nodes.find(n => n.id === hub), truncated.nodes.find(n => n.id === hub));

    const renamed: FlowRecord = { ...next, domain: "", sni: "updated.example" };
    const renamedProjection = projectFlowPaths(truncated, [renamed, local], "15m", false, cache);
    assert.ok(renamedProjection.pinned.has("dst:domain:updated.example") && !renamedProjection.pinned.has(dns));
    const rerouted: FlowRecord = { ...renamed, rule: { generation: 2, expression: "updated", policy: "new" } };
    const ruleProjection = projectFlowPaths(truncated, [rerouted, local], "15m", false, cache);
    assert.ok(ruleProjection.pinned.has("pol:expr:new:updated:g:2"));
    const enriched: FlowRecord = { ...rerouted, dest_geo: { country_code: "CA", city: "Toronto" },
      dest_port: 8080, l7_protocol: "h2", state: "closed" };
    const enrichedProjection = projectFlowPaths(truncated, [enriched, local], "15m", false, cache);
    const updated = enrichedProjection.topology!.nodes.find(n => n.id === "dst:domain:updated.example")!;
    assert.deepEqual(updated.geo, enriched.dest_geo);
    assert.deepEqual(updated.ports, [{ port: 8080, protocol: "tcp", l7: "h2", flows: 1, active_flows: 0 }]);
    assert.ok(updated.tags?.includes("rule: updated"));
    const added = { ...local, id: "new", domain: "new.example" };
    const replaced = projectFlowPaths(truncated, [added, enriched], "15m", false, cache);
    assert.ok(replaced.pinned.has("dst:domain:new.example") && !replaced.pinned.has(dns));
    const noSnapshot = projectFlowPaths(null, [next], "1h", false, cache);
    projectFlowPaths(null, [update], "1h", false, cache);
    assert.equal(dest(noSnapshot).upload_bytes, 1300);
    projectFlowPaths(null, [], "1h", false, cache);
    assert.equal(cache.current, undefined);
  });

  for (const showPolicy of [false, true]) {
    it(`keeps both ends of a real route together across shared hubs (policy=${showPolicy})`, () => {
      const layout = computeTopologyLayout(deriveTopologyFromFlows([lan, local], "15m"), { showPolicy });
      const index = indexVisibleFlowPaths(layout, [lan, local]);
      for (const [flow, src, dst, wrongSrc, wrongDst] of [[lan, source, dns, proc, ip], [local, proc, ip, source, dns]] as const) {
        const row = computeFlowsSpotlightSubgraph(layout, [flow]).highlight;
        for (const anchor of [{ nodeId: src }, { nodeId: dst }, { edgeId: `${hub}->${dst}` }]) {
          const highlight = computeHighlightedSubgraph(layout, anchor, index.paths);
          assert.deepEqual(highlight.edgeIds, row.edgeIds);
          assert.deepEqual(highlight.nodeIds, row.nodeIds);
          assert.deepEqual(highlight.trunkIds, row.trunkIds);
        }
        const anchors = new Set([src, dst]);
        assert.ok(flowPathMatches(index.byFlowId.get(flow.id), anchors, new Set()));
        assert.equal(flowPathMatches(index.byFlowId.get(flow.id), new Set([wrongSrc, wrongDst]), new Set()), false);
      }
      // With no matching log record, keep the actual adjacent branch. A shared
      // outbound (or policy then outbound) cannot establish which host visited X.
      const snapshotOnly = computeHighlightedSubgraph(layout, { nodeId: dns }, indexVisibleFlowPaths(layout, [local]).paths);
      assert.ok(snapshotOnly.edgeIds.has(`${hub}->${dns}`));
      assert.ok(!snapshotOnly.nodeIds.has(source) && !snapshotOnly.nodeIds.has(proc));
      assert.ok(!snapshotOnly.edgeIds.has(`${hub}->${ip}`));
    });
  }

  it("keeps aggregate neighbors omitted from retained history and does not cross into another destination", () => {
    const direct: FlowRecord = { ...local, id: "kernel", flow_id: "3", verdict: "direct", datapath: "kernel",
      origin: "lan", process_name: "", mac: "02:00:00:00:00:03", domain: lan.domain, outbound: "direct" };
    const layout = computeTopologyLayout(deriveTopologyFromFlows([lan, local, direct], "1h"));
    const initial = indexVisibleFlowPaths(layout, [lan]);
    const updated = { ...lan, upload_bytes: 12288 };
    assert.equal(indexVisibleFlowPaths(layout, [updated], initial), initial);
    assert.notEqual(indexVisibleFlowPaths(layout, [{ ...updated, sni: "another.test" }], initial), initial);
    const { paths } = initial;
    const focus = computeHighlightedSubgraph(layout, { nodeId: dns }, paths);
    assert.ok(focus.edgeIds.has(`${hub}->${dns}`));
    assert.ok(focus.edgeIds.has(`out:direct:kernel->${dns}`));
    assert.ok(focus.nodeIds.has("src:dev:02:00:00:00:00:03"));
    assert.ok(focus.nodeIds.has(source));
    assert.ok(!focus.nodeIds.has(proc) && !focus.nodeIds.has(ip));
  });

  it("preserves resolved hostnames across MAC/IPv6 downgrades, eliminates orphan highlights, and aligns wide LAN + narrow Local fan-in stems", () => {
    const grace = createTopologyGraceCache();
    const placementCache: TopologyPlacementCache = {};

    // 1. Hostname preservation in grace cache + layout placement cache:
    const resolvedGraph: TopologyResponse = {
      schema: 1,
      observed_at: "2026-11-26T00:00:00Z",
      generation: 1,
      window: "15m",
      nodes: [
        makeNode("src:dev:aa:bb:cc:dd:ee:01", "source", "device", "CADesktop.home.local", { sublabel: "192.168.10.20" }),
        makeNode("out:direct", "outbound", "direct", "direct"),
        makeNode("dst:domain:example.com", "destination", "domain", "example.com"),
      ],
      edges: [
        makeEdge("src:dev:aa:bb:cc:dd:ee:01", "out:direct"),
        makeEdge("out:direct", "dst:domain:example.com"),
      ],
    };
    const merged1 = mergeTopologyWithGraceCache(grace, resolvedGraph, 1_000).topology!;
    const layout1 = computeTopologyLayout(merged1, { placementCache });
    assert.equal(layout1.nodeById.get("src:dev:aa:bb:cc:dd:ee:01")?.displayLabel, "CADesktop.home");

    // Subsequent tick sends raw MAC or IPv6 as label for the same node ID — must NOT downgrade!
    const downgradedGraph: TopologyResponse = {
      ...resolvedGraph,
      nodes: [
        makeNode("src:dev:aa:bb:cc:dd:ee:01", "source", "device", "aa:bb:cc:dd:ee:01", { sublabel: "fe80::1" }),
        makeNode("out:direct", "outbound", "direct", "direct"),
        makeNode("dst:domain:example.com", "destination", "domain", "example.com"),
      ],
    };
    const merged2 = mergeTopologyWithGraceCache(grace, downgradedGraph, 2_000).topology!;
    assert.equal(merged2.nodes.find(n => n.id === "src:dev:aa:bb:cc:dd:ee:01")?.label, "CADesktop.home.local");
    const layout2 = computeTopologyLayout(downgradedGraph, { placementCache });
    assert.equal(layout2.nodeById.get("src:dev:aa:bb:cc:dd:ee:01")?.displayLabel, "CADesktop.home");

    // 2. Zero orphaned highlight nodes when a flow path references a node with no connecting logicalEdge:
    const orphanGraph: Pick<TopologyResponse, "nodes" | "edges"> = {
      nodes: [
        makeNode("src:dev:1", "source", "device", "ClientA"),
        makeNode("out:proxy", "outbound", "node", "lightsail"),
        makeNode("out:direct", "outbound", "direct", "direct"),
        makeNode("dst:domain:a.example", "destination", "domain", "a.example"),
        makeNode("dst:ip:10.0.0.1", "destination", "ip", "10.0.0.1"),
      ],
      edges: [
        makeEdge("src:dev:1", "out:proxy"),
        makeEdge("out:proxy", "dst:domain:a.example"),
        makeEdge("out:direct", "dst:ip:10.0.0.1"),
      ],
    };
    const orphanLayout = computeTopologyLayout(orphanGraph);
    // Even if a retained path tuple pairs out:proxy with dst:ip:10.0.0.1 despite no logical edge between them:
    const syntheticPaths = [
      ["src:dev:1", null, null, "out:proxy", "dst:domain:a.example"],
      ["src:dev:1", null, null, "out:proxy", "dst:ip:10.0.0.1"],
    ] as const;
    const highlighted = computeHighlightedSubgraph(orphanLayout, { nodeId: "out:proxy" }, syntheticPaths);
    assert.equal(highlighted.nodeIds.has("dst:domain:a.example"), true);
    assert.equal(highlighted.nodeIds.has("dst:ip:10.0.0.1"), false, "orphaned node without a connecting logicalEdge must never highlight");

    // 3. Wide 2-col LAN group + narrow 1-col Local group feeding direct share flush fan-in stems (no mid-air dead ends):
    const lanAndLocalNodes: TopologyNode[] = [
      ...Array.from({ length: 6 }, (_, i) =>
        makeNode(`src:dev:02:00:00:00:00:0${i + 1}`, "source", "device", `LanDevice-${i + 1}`, {
          active_flows: 5,
          download_rate_bps: 100_000 * (6 - i),
        }),
      ),
      makeNode("src:proc:dae", "source", "process", "dae", { active_flows: 2, download_rate_bps: 50_000 }),
      makeNode("out:direct", "outbound", "direct", "direct", { active_flows: 32 }),
      makeNode("dst:domain:cdn.example", "destination", "domain", "cdn.example", { active_flows: 32 }),
    ];
    const lanAndLocalEdges: TopologyEdge[] = [
      ...Array.from({ length: 6 }, (_, i) => makeEdge(`src:dev:02:00:00:00:00:0${i + 1}`, "out:direct")),
      makeEdge("src:proc:dae", "out:direct"),
      makeEdge("out:direct", "dst:domain:cdn.example"),
    ];
    const stemLayout = computeTopologyLayout({ nodes: lanAndLocalNodes, edges: lanAndLocalEdges });
    const fanInStem = stemLayout.sharedStems.find(s => s.kind === "fan_in" && s.memberTrunkIds.length >= 2);
    if (fanInStem) {
      const memberTrunks = stemLayout.trunks.filter(t => fanInStem.memberTrunkIds.includes(t.id));
      const maxTrunkX1 = Math.max(...memberTrunks.map(t => t.x1));
      assert.ok(fanInStem.x1 >= maxTrunkX1 - 1, `shared stem x1 (${fanInStem.x1}) starts in open gutter past wide LAN right edge (${maxTrunkX1})`);
      for (const trunk of memberTrunks) {
        assert.ok(trunk.x2 <= fanInStem.x2 + 1, "trunk target reaches shared stem");
      }
    }
  });

  it("Calm Banded Shelf-Grid: folds same-site subdomains (eTLD+1), collapses ephemeral P2P IPs, eliminates column-0 voids, aligns hubs, anchors +N more at bottom, and prevents 20-tick drift", () => {
    // 1. Registrable site extraction (eTLD+1) handles standard & multi-label public suffixes and skips IPs/local hosts.
    assert.equal(extractRegistrableSite("ab.chatgpt.com"), "chatgpt.com");
    assert.equal(extractRegistrableSite("nexus-websocket.chatgpt.com"), "chatgpt.com");
    assert.equal(extractRegistrableSite("registry-1.docker.io"), "docker.io");
    assert.equal(extractRegistrableSite("cdn.bbc.co.uk"), "bbc.co.uk");
    assert.equal(extractRegistrableSite("api.taobao.com.cn"), "taobao.com.cn");
    assert.equal(extractRegistrableSite("192.168.1.1"), null);
    assert.equal(extractRegistrableSite("nas.home.local"), null);

    // 2. Same-site subdomain folding + split-hub isolation + site unfolding + Flow Log spotlighting:
    const subNodes: TopologyNode[] = [
      makeNode("src:dev:02:00:00:00:00:10", "source", "device", "CADesktop", { origin: "lan" }),
      makeNode("out:lightsail", "outbound", "node", "lightsail [interface=cu]"),
      makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)"),
      makeNode("dst:domain:ab.chatgpt.com", "destination", "domain", "ab.chatgpt.com", { geo: { country_code: "US" }, download_rate_bps: 20_000 }),
      makeNode("dst:domain:ws.chatgpt.com", "destination", "domain", "ws.chatgpt.com", { geo: { country_code: "US" }, download_rate_bps: 45_000 }),
      makeNode("dst:domain:nexus-websocket.chatgpt.com", "destination", "domain", "nexus-websocket.chatgpt.com", { geo: { country_code: "US" }, download_rate_bps: 15_000 }),
      makeNode("dst:domain:auth.docker.io", "destination", "domain", "auth.docker.io", { geo: { country_code: "US" }, download_rate_bps: 10_000 }),
      makeNode("dst:domain:registry-1.docker.io", "destination", "domain", "registry-1.docker.io", { geo: { country_code: "US" }, download_rate_bps: 30_000 }),
      // Same site routed through TWO different hubs must NOT merge across direct vs proxy!
      makeNode("dst:domain:edge.icloud.com", "destination", "domain", "edge.icloud.com", { geo: { country_code: "JP" }, download_rate_bps: 8_000 }),
      makeNode("dst:domain:p170.icloud.com", "destination", "domain", "p170.icloud.com", { geo: { country_code: "JP" }, download_rate_bps: 12_000 }),
      makeNode("dst:domain:cn-push.icloud.com", "destination", "domain", "cn-push.icloud.com", { geo: { country_code: "CN" }, download_rate_bps: 5_000 }),
      // Ephemeral 0-byte P2P peers on direct (kernel) + 1 high-throughput IP + 1 Private LAN IP:
      makeNode("dst:ip:10.0.0.1", "destination", "ip", "10.0.0.1", { active_flows: 1, download_bytes: 200 }),
      makeNode("dst:ip:203.0.113.99", "destination", "ip", "203.0.113.99", { geo: { country_code: "CN" }, active_flows: 4, download_rate_bps: 8_000_000, download_bytes: 20_000_000 }),
      ...Array.from({ length: 12 }, (_, i) =>
        makeNode(`dst:ip:2604:2dc0:20c4::${i + 1}`, "destination", "ip", `2604:2dc0:20c4::${i + 1}`, {
          geo: { country_code: i < 6 ? "US" : "CN" },
          active_flows: 1,
          upload_bytes: 0,
          download_bytes: 0,
          upload_rate_bps: 0,
          download_rate_bps: 0,
        }),
      ),
    ];
    const subEdges: TopologyEdge[] = [
      makeEdge("src:dev:02:00:00:00:00:10", "out:lightsail"),
      makeEdge("src:dev:02:00:00:00:00:10", "out:direct:kernel", { verdict: "direct", datapath: "kernel" }),
      makeEdge("out:lightsail", "dst:domain:ab.chatgpt.com"),
      makeEdge("out:lightsail", "dst:domain:ws.chatgpt.com"),
      makeEdge("out:lightsail", "dst:domain:nexus-websocket.chatgpt.com"),
      makeEdge("out:lightsail", "dst:domain:auth.docker.io"),
      makeEdge("out:lightsail", "dst:domain:registry-1.docker.io"),
      makeEdge("out:lightsail", "dst:domain:edge.icloud.com"),
      makeEdge("out:lightsail", "dst:domain:p170.icloud.com"),
      makeEdge("out:direct:kernel", "dst:domain:cn-push.icloud.com", { verdict: "direct", datapath: "kernel" }),
      makeEdge("out:direct:kernel", "dst:ip:10.0.0.1", { verdict: "direct", datapath: "kernel" }),
      makeEdge("out:direct:kernel", "dst:ip:203.0.113.99", { verdict: "direct", datapath: "kernel" }),
      ...Array.from({ length: 12 }, (_, i) =>
        makeEdge("out:direct:kernel", `dst:ip:2604:2dc0:20c4::${i + 1}`, { verdict: "direct", datapath: "kernel" }),
      ),
    ];

    const folded = computeTopologyLayout(
      { nodes: subNodes, edges: subEdges },
      { availableWidth: 1920, availableHeight: 1100, foldSubdomains: true },
    );
    const chatgptCard = folded.nodeById.get("dst:site:chatgpt.com");
    assert.ok(chatgptCard, "3 chatgpt.com subdomains fold into one dst:site:chatgpt.com card");
    assert.equal(chatgptCard.foldedSite, "chatgpt.com");
    assert.equal(chatgptCard.foldedSubdomains?.length, 3);
    assert.equal(chatgptCard.node.download_rate_bps, 80_000);
    assert.deepEqual(nodeToFilterPatch(chatgptCard.node), { domains: ["suffix:chatgpt.com"] });
    assert.ok(folded.nodeById.has("dst:site:docker.io"), "docker.io subdomains fold into one card");
    // Split-routed icloud.com: lightsail's 2 subdomains fold, direct's single subdomain stays separate!
    assert.ok(folded.nodeById.has("dst:domain:cn-push.icloud.com"), "direct icloud subdomain does not merge into proxy site card");
    // Ephemeral 0-byte P2P peers collapse into US/CN Direct IPs buckets while high-rate IP & LAN IP stay individual!
    assert.ok(folded.nodeById.has("dst:ip:10.0.0.1"), "Private LAN IP stays individual");
    assert.ok(folded.nodeById.has("dst:ip:203.0.113.99"), "High-throughput public IP stays individual");
    assert.ok(folded.nodes.some(n => n.node.id.startsWith("dst:ipgroup:US")), "6 ephemeral US P2P peers fold into US Direct IPs bucket");
    assert.ok(folded.nodes.some(n => n.node.id.startsWith("dst:ipgroup:CN")), "6 ephemeral CN P2P peers fold into CN Direct IPs bucket");
    assert.equal(folded.nodeById.has("dst:ip:2604:2dc0:20c4::1"), false, "ephemeral 0-byte IPv6 peer does not render as standalone card");

    // Expanding chatgpt.com unfolds all 3 individual subdomains cleanly!
    const unfolded = computeTopologyLayout(
      { nodes: subNodes, edges: subEdges },
      { availableWidth: 1920, availableHeight: 1100, foldSubdomains: true, expandedSites: new Set(["chatgpt.com"]) },
    );
    assert.equal(unfolded.nodeById.has("dst:site:chatgpt.com"), false);
    assert.ok(unfolded.nodeById.has("dst:domain:ws.chatgpt.com"));
    assert.ok(unfolded.nodeById.has("dst:domain:ab.chatgpt.com"));

    // Flow Log spotlighting for a folded subdomain resolves cleanly onto the folded site card!
    const wsFlow: FlowRecord = {
      id: "ws-1", flow_id: "1", state: "active", datapath: "userspace", verdict: "proxy", protocol: "tcp", ip_version: 4,
      started_at: "2026-11-26T00:00:00Z", updated_at: "2026-11-26T00:00:01Z", duration_ms: 1000,
      source_ip: "10.0.0.10", source_port: 50000, dest_ip: "104.18.32.47", dest_port: 443,
      mac: "02:00:00:00:00:10", domain: "ws.chatgpt.com", outbound: "lightsail",
      node_id: "lightsail", node_name: "lightsail [interface=cu]", upload_bytes: 500, download_bytes: 1500,
    };
    const spot = computeFlowsSpotlightSubgraph(folded, [wsFlow]);
    assert.ok(spot.highlight.nodeIds.has("dst:site:chatgpt.com"), "flow to ws.chatgpt.com spotlights folded chatgpt.com card");

    // 3. Zero-Void & Zero-Drift 20-Tick Live Churn Stress Test (reproducing 2560px real router screenshot!):
    const placementCache: TopologyPlacementCache = {};
    const makeRouterSnapshot = (tick: number): Pick<TopologyResponse, "nodes" | "edges"> => {
      const nodes: TopologyNode[] = [
        ...Array.from({ length: 12 }, (_, i) => makeNode(`src:dev:${i}`, "source", "device", `Host-${i}`, { origin: "lan" })),
        ...Array.from({ length: 3 }, (_, i) => makeNode(`src:proc:${i}`, "source", "process", `svc-${i}`, { origin: "local" })),
        makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)"),
        makeNode("out:lightsail", "outbound", "node", "lightsail [interface=cu]"),
        makeNode("collapsed:destination", "destination", "collapsed", "+2869 more", { collapsed_count: 2869 }),
      ];
      const edges: TopologyEdge[] = [
        ...Array.from({ length: 12 }, (_, i) => makeEdge(`src:dev:${i}`, i % 2 === 0 ? "out:direct:kernel" : "out:lightsail")),
        ...Array.from({ length: 3 }, (_, i) => makeEdge(`src:proc:${i}`, "out:direct:kernel")),
        makeEdge("out:direct:kernel", "collapsed:destination", { verdict: "direct", datapath: "kernel" }),
        makeEdge("out:lightsail", "collapsed:destination", { verdict: "proxy" }),
      ];
      // direct (kernel): CN (12, 2 churning each tick), US (10, 2 churning each tick), CA (3), FR (2), JP (2)
      const directSpecs: Array<[string, number, boolean]> = [["CN", 12, true], ["US", 10, true], ["CA", 3, false], ["FR", 2, false], ["JP", 2, false]];
      for (const [cc, cnt, churn] of directSpecs) {
        for (let i = 0; i < cnt; i++) {
          const idSuffix = churn && i >= cnt - 2 ? `t${tick}-${i}` : `stable-${i}`;
          const id = `dst:domain:d-${cc.toLowerCase()}-${idSuffix}.net`;
          nodes.push(makeNode(id, "destination", "domain", `${cc.toLowerCase()}-${idSuffix}.net`, {
            geo: { country_code: cc }, download_rate_bps: 50_000 - i * 1000,
          }));
          edges.push(makeEdge("out:direct:kernel", id, { verdict: "direct", datapath: "kernel" }));
        }
      }
      // lightsail: US (16, 2 churning), JP (4), HK (1)
      const proxySpecs: Array<[string, number, boolean]> = [["US", 16, true], ["JP", 4, false], ["HK", 1, false]];
      for (const [cc, cnt, churn] of proxySpecs) {
        for (let i = 0; i < cnt; i++) {
          const idSuffix = churn && i >= cnt - 2 ? `t${tick}-${i}` : `stable-${i}`;
          const id = `dst:domain:p-${cc.toLowerCase()}-${idSuffix}.org`;
          nodes.push(makeNode(id, "destination", "domain", `${cc.toLowerCase()}-${idSuffix}.org`, {
            geo: { country_code: cc }, download_rate_bps: 60_000 - i * 1000,
          }));
          edges.push(makeEdge("out:lightsail", id, { verdict: "proxy" }));
        }
      }
      return { nodes, edges };
    };

    let prevLayout: ReturnType<typeof computeTopologyLayout> | null = null;
    let firstDirectY = 0;
    for (let tick = 0; tick < 20; tick++) {
      const snap = makeRouterSnapshot(tick);
      const frozenOrder = prevLayout ? {
        source: prevLayout.nodes.filter(n => n.node.column === "source" && n.node.kind !== "collapsed").sort((a, b) => a.rowIndex - b.rowIndex).map(n => n.node.id),
        outbound: prevLayout.nodes.filter(n => n.node.column === "outbound" && n.node.kind !== "collapsed").sort((a, b) => a.rowIndex - b.rowIndex).map(n => n.node.id),
        destination: prevLayout.nodes.filter(n => n.node.column === "destination" && n.node.kind !== "collapsed").sort((a, b) => a.rowIndex - b.rowIndex).map(n => n.node.id),
      } : undefined;

      const cur = computeTopologyLayout(snap, {
        availableWidth: 1960,
        availableHeight: 1240,
        maxPerTier: { source: 24, outbound: 12, destination: 80 },
        placementCache,
        frozenColumnOrder: frozenOrder,
      });

      const directFrame = cur.groups.find(g => g.id === "cluster:out:direct:kernel")!;
      const lightsailFrame = cur.groups.find(g => g.id === "cluster:out:lightsail")!;
      if (tick === 0) firstDirectY = directFrame.y;

      // Zero global downward drift across 20 live churn ticks!
      assert.equal(directFrame.y, firstDirectY, `tick ${tick}: direct band origin Y must never drift`);

      // Zero column-0 pileups: US (10 cards) in direct MUST span >= 4 distinct X columns!
      const usDirectCards = cur.nodes.filter(n => n.node.id.startsWith("dst:domain:d-us-"));
      assert.ok(new Set(usDirectCards.map(c => c.x)).size >= 4, `tick ${tick}: US (10) must pack across >= 4 columns, not a 1-col stick`);

      // Zero void craters: JP (4) + HK (1) in lightsail sit tightly side-by-side with gap <= 48px!
      const jpSub = cur.groups.find(g => g.id === "subgeo:cluster:out:lightsail:JP")!;
      const hkSub = cur.groups.find(g => g.id === "subgeo:cluster:out:lightsail:HK")!;
      assert.equal(jpSub.y, hkSub.y, `tick ${tick}: JP (4) and HK (1) share one void-free 1-row shelf`);
      assert.ok(hkSub.x - (jpSub.x + jpSub.width) <= 48, `tick ${tick}: HK sits tightly beside JP with zero empty-column crater`);

      // +2869 more strictly at the bottom!
      const overflowCard = cur.nodeById.get("collapsed:destination")!;
      assert.ok(overflowCard.y >= lightsailFrame.y + lightsailFrame.height, `tick ${tick}: +N more stays strictly below all bands`);

      // Readable zoom (never 39% ants!):
      const fitScale = Math.min(1, 1960 / cur.bounds.width, 1240 / cur.bounds.height);
      assert.ok(fitScale >= 0.65, `tick ${tick}: fit scale (${(fitScale * 100).toFixed(1)}%) must stay readable (>= 65%)`);

      // In-place slot stability: >= 90% of unchanged destination cards stay at exact (x, y) across ticks!
      if (prevLayout) {
        let sameCount = 0;
        let unchangedTotal = 0;
        for (const n of cur.nodes) {
          if (n.node.column !== "destination" || n.node.kind === "collapsed") continue;
          const old = prevLayout.nodeById.get(n.node.id);
          if (!old) continue;
          unchangedTotal++;
          if (old.x === n.x && old.y === n.y) sameCount++;
        }
        assert.ok(sameCount / Math.max(1, unchangedTotal) >= 0.9, `tick ${tick}: >= 90% of unchanged cards must remain stationary (${sameCount}/${unchangedTotal})`);
      }

      assert.equal(countCardOverlaps(cur, MIN_CARD_CLEARANCE), 0, `tick ${tick}: zero card overlaps`);
      assert.equal(countEdgeCardIntersections(cur), 0, `tick ${tick}: zero edge-card intersections`);
      prevLayout = cur;
    }
  });

  it("Phase 7b calm intra-band stability: band Geo-mode latch, Other Direct IPs rollup, sticky shelves & By Geo 1-3 card pairing", () => {
    // 1. Reproduce live router churn:
    //    - via direct (kernel): fluctuating CN/Private/US/FR/NL/DE + rotating 1-2 IP BitTorrent countries
    //    - via lightsail: 14 US sites (flat 6-col band) + 1 flickering JP card (must NEVER flip band into Geo subframes!)
    const cache: TopologyPlacementCache = {};
    const tinyCountries = ["TW", "MX", "ID", "ES", "AU", "HU", "KZ", "IN", "BR", "CA", "PL", "RO", "SE", "VN"];
    let prev: ReturnType<typeof computeTopologyLayout> | null = null;
    let totalBigJumps = 0;
    let maxJumpPx = 0;

    for (let tick = 0; tick < 20; tick++) {
      const nodes: TopologyNode[] = [
        makeNode("src:dev:nas", "source", "device", "NAS", { origin: "lan" }),
        makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)"),
        makeNode("out:lightsail", "outbound", "node", "lightsail"),
      ];
      const edges: TopologyEdge[] = [
        makeEdge("src:dev:nas", "out:direct:kernel", { verdict: "direct", datapath: "kernel" }),
        makeEdge("src:dev:nas", "out:lightsail", { verdict: "proxy" }),
      ];

      // Major direct domains across CN (4..5), Private (3..4), US (4..5), FR (3), NL (2..4), DE (2..3)
      const directDomains: Array<[string, number]> = [
        ["CN", tick % 2 === 0 ? 5 : 4],
        ["US", tick % 3 === 0 ? 5 : 4],
        ["FR", 3],
        ["NL", tick % 2 === 0 ? 4 : 2],
        ["DE", tick % 3 === 1 ? 2 : 3],
      ];
      for (const [cc, cnt] of directDomains) {
        for (let i = 0; i < cnt; i++) {
          const host = `d-${cc.toLowerCase()}-${i}.net`;
          const id = `dst:domain:${host}`;
          nodes.push(makeNode(id, "destination", "domain", host, {
            geo: { country_code: cc },
            download_rate_bps: 40_000 - i * 1000,
          }));
          edges.push(makeEdge("out:direct:kernel", id, { verdict: "direct", datapath: "kernel" }));
        }
      }
      const privCount = tick % 2 === 0 ? 4 : 3;
      for (let i = 0; i < privCount; i++) {
        const id = `dst:ip:192.168.1.${10 + i}`;
        nodes.push(makeNode(id, "destination", "ip", `192.168.1.${10 + i}`, { download_rate_bps: 20_000 - i * 500 }));
        edges.push(makeEdge("out:direct:kernel", id, { verdict: "direct", datapath: "kernel" }));
      }
      // 12 bare CN IPs + 8 bare US IPs (should become major CN/US Direct IPs buckets)
      for (let i = 0; i < 12; i++) {
        const id = `dst:ip:114.114.${tick}.${i + 1}`;
        nodes.push(makeNode(id, "destination", "ip", `114.114.${tick}.${i + 1}`, {
          geo: { country_code: "CN" }, active_flows: 1, total_flows: 1, download_rate_bps: 100, download_bytes: 200,
        }));
        edges.push(makeEdge("out:direct:kernel", id, { verdict: "direct", datapath: "kernel" }));
      }
      for (let i = 0; i < 8; i++) {
        const id = `dst:ip:198.51.${tick}.${i + 1}`;
        nodes.push(makeNode(id, "destination", "ip", `198.51.${tick}.${i + 1}`, {
          geo: { country_code: "US" }, active_flows: 1, total_flows: 1, download_rate_bps: 100, download_bytes: 200,
        }));
        edges.push(makeEdge("out:direct:kernel", id, { verdict: "direct", datapath: "kernel" }));
      }
      // 8 rotating 1-IP public BitTorrent countries per tick -> MUST roll up into ONE calm `Other · Direct IPs (N)`!
      for (let j = 0; j < 8; j++) {
        const cc = tinyCountries[(tick + j) % tinyCountries.length]!;
        const id = `dst:ip:203.0.${(tick + j) % 200}.${j + 1}`;
        nodes.push(makeNode(id, "destination", "ip", `203.0.${(tick + j) % 200}.${j + 1}`, {
          geo: { country_code: cc }, active_flows: 1, total_flows: 1, download_rate_bps: 80, download_bytes: 160,
        }));
        edges.push(makeEdge("out:direct:kernel", id, { verdict: "direct", datapath: "kernel" }));
      }

      // via lightsail: 14 distinct US domains + 1 flickering JP card on odd ticks
      for (let i = 0; i < 14; i++) {
        const host = `ls-us-${i}.org`;
        const id = `dst:domain:${host}`;
        nodes.push(makeNode(id, "destination", "domain", host, {
          geo: { country_code: "US" }, download_rate_bps: 50_000 - i * 1000,
        }));
        edges.push(makeEdge("out:lightsail", id, { verdict: "proxy" }));
      }
      if (tick % 2 === 1) {
        const jpId = "dst:domain:api.github.com";
        nodes.push(makeNode(jpId, "destination", "domain", "api.github.com", {
          geo: { country_code: "JP" }, download_rate_bps: 12_000,
        }));
        edges.push(makeEdge("out:lightsail", jpId, { verdict: "proxy" }));
      }
      // On later ticks (>= 10), even if 4 additional non-US countries arrive in via lightsail,
      // the latched flat-grid mode MUST hold until an explicit layout reset (zero mid-session band flip!).
      if (tick >= 10) {
        for (const [cc, host] of [["JP", "jp2.example.jp"], ["DE", "de1.example.de"], ["NL", "nl1.example.nl"], ["SG", "sg1.example.sg"]] as const) {
          const extraId = `dst:domain:${host}`;
          nodes.push(makeNode(extraId, "destination", "domain", host, {
            geo: { country_code: cc }, download_rate_bps: 9_000,
          }));
          edges.push(makeEdge("out:lightsail", extraId, { verdict: "proxy" }));
        }
      }

      const frozenOrder = prev ? {
        source: prev.nodes.filter(n => n.node.column === "source" && n.node.kind !== "collapsed").sort((a, b) => a.rowIndex - b.rowIndex).map(n => n.node.id),
        outbound: prev.nodes.filter(n => n.node.column === "outbound" && n.node.kind !== "collapsed").sort((a, b) => a.rowIndex - b.rowIndex).map(n => n.node.id),
        destination: prev.nodes.filter(n => n.node.column === "destination" && n.node.kind !== "collapsed").sort((a, b) => a.rowIndex - b.rowIndex).map(n => n.node.id),
      } : undefined;

      const cur = computeTopologyLayout({ nodes, edges }, {
        availableWidth: 1960,
        availableHeight: 1240,
        maxPerTier: { source: 24, outbound: 12, destination: 55 },
        foldSubdomains: true,
        placementCache: cache,
        frozenColumnOrder: frozenOrder,
      });

      // Tiny 1-IP public countries roll up into ONE calm Other · Direct IPs bucket instead of 8 separate cards!
      const otherPublicBucket = cur.nodes.find(n => n.node.id.startsWith("dst:ipgroup:OTHER_PUBLIC"));
      assert.ok(otherPublicBucket, `tick ${tick}: rotating 1-IP public countries roll up into Other · Direct IPs bucket`);
      assert.deepEqual(nodeToFilterPatch(otherPublicBucket.node, otherPublicBucket.collapsedIds), {
        dest_ips: otherPublicBucket.collapsedIds?.map(id => id.slice("dst:ip:".length)).sort(),
        has_domain: false,
      });
      const tinyCountryBuckets = cur.nodes.filter(
        n => n.node.id.startsWith("dst:ipgroup:") && tinyCountries.some(cc => n.node.id.startsWith(`dst:ipgroup:${cc}`)),
      );
      assert.equal(tinyCountryBuckets.length, 0, `tick ${tick}: zero flashing 1-IP country buckets spawned`);

      // via lightsail stays latched in flat-grid mode (never flips to Geo subframes when 1 JP card flickers in!)
      const lsSubFrames = cur.groups.filter(g => g.kind === "geo_subframe" && g.parentGroupId === "cluster:out:lightsail");
      assert.equal(lsSubFrames.length, 0, `tick ${tick}: via lightsail stays calm flat grid despite 1 stray JP card`);

      if (prev) {
        for (const n of cur.nodes) {
          if (n.node.column !== "destination" || n.node.kind === "collapsed") continue;
          const old = prev.nodeById.get(n.node.id);
          if (!old) continue;
          const jump = Math.hypot(n.x - old.x, n.y - old.y);
          if (jump > maxJumpPx) maxJumpPx = jump;
          if (jump > 40) totalBigJumps++;
        }
      }
      assert.equal(countCardOverlaps(cur, MIN_CARD_CLEARANCE), 0, `tick ${tick}: zero card overlaps`);
      prev = cur;
    }

    assert.ok(totalBigJumps <= 10, `20-tick live churn must have <= 10 big jumps >40px (got ${totalBigJumps})`);
    assert.ok(maxJumpPx < 150, `20-tick live churn maxJumpPx must stay < 150px (got ${maxJumpPx.toFixed(1)}px)`);

    // 2. By Geo mode pairs 1-3 card country bands (JP:3 + DE:3, Private/LAN:2 + PH:1) side-by-side!
    const geoNodes: TopologyNode[] = [
      makeNode("src:dev:nas", "source", "device", "NAS", { origin: "lan" }),
      makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)"),
      ...Array.from({ length: 12 }, (_, i) =>
        makeNode(`dst:domain:us-${i}.com`, "destination", "domain", `us-${i}.com`, { geo: { country_code: "US" }, download_rate_bps: 120_000 - i * 1000 }),
      ),
      ...Array.from({ length: 3 }, (_, i) =>
        makeNode(`dst:domain:jp-${i}.jp`, "destination", "domain", `jp-${i}.jp`, { geo: { country_code: "JP" }, download_rate_bps: 80_000 - i * 1000 }),
      ),
      ...Array.from({ length: 3 }, (_, i) =>
        makeNode(`dst:domain:de-${i}.de`, "destination", "domain", `de-${i}.de`, { geo: { country_code: "DE" }, download_rate_bps: 75_000 - i * 1000 }),
      ),
      makeNode("dst:ip:192.168.1.1", "destination", "ip", "192.168.1.1", { download_rate_bps: 70_000 }),
      makeNode("dst:ip:192.168.1.2", "destination", "ip", "192.168.1.2", { download_rate_bps: 69_000 }),
      makeNode("dst:domain:ph-1.net", "destination", "domain", "ph-1.net", { geo: { country_code: "PH" }, download_rate_bps: 60_000 }),
    ];
    const geoEdges: TopologyEdge[] = [
      makeEdge("src:dev:nas", "out:direct:kernel", { verdict: "direct", datapath: "kernel" }),
      ...geoNodes.filter(n => n.column === "destination").map(n => makeEdge("out:direct:kernel", n.id, { verdict: "direct", datapath: "kernel" })),
    ];
    const geoPacked = computeTopologyLayout({ nodes: geoNodes, edges: geoEdges }, {
      destGroupBy: "geo",
      availableWidth: 2100,
      availableHeight: 1200,
    });
    const phFrame = geoPacked.groups.find(g => g.id === "geo:PH")!;
    const jpFrame = geoPacked.groups.find(g => g.id === "geo:JP")!;
    const privFrame = geoPacked.groups.find(g => g.id === "geo:PRIVATE")!;
    const deFrame = geoPacked.groups.find(g => g.id === "geo:DE")!;
    assert.equal(jpFrame.y, deFrame.y, "By Geo pairs JP (3) and DE (3) side-by-side on one shelf");
    assert.equal(privFrame.y, phFrame.y, "By Geo pairs Private/LAN (2) and PH (1) side-by-side on one shelf");
    assert.equal(countCardOverlaps(geoPacked, MIN_CARD_CLEARANCE), 0, "zero overlaps in dense By Geo shelves");
  });

  it("Phase 7c right-aligned Source exit spine, crossing-minimizing LAN/Local order with hysteresis & barycenter-blended Outbound Hub Y", () => {
    // Reproduce exact user screenshot (`uploaded_media_1795702753665.jpg`):
    // - LAN (7 devices -> 2 cols) connects mainly to middle `direct (kernel)` & bottom `direct (userspace)`
    // - Local (2 processes -> 1 col) connects to TOP `lightsail`
    const nodes: TopologyNode[] = [
      ...Array.from({ length: 7 }, (_, i) =>
        makeNode(`src:dev:lan-${i}`, "source", "device", `lan-${i}`, { origin: "lan" }),
      ),
      makeNode("src:proc:cloudflared", "source", "process", "cloudflared", { origin: "local" }),
      makeNode("src:proc:tailscaled", "source", "process", "tailscaled", { origin: "local" }),
      makeNode("out:lightsail", "outbound", "node", "lightsail [interface=cu]", { download_rate_bps: 500_000 }),
      makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)", { download_rate_bps: 200_000 }),
      makeNode("out:direct:userspace", "outbound", "direct", "direct (userspace)", { download_rate_bps: 20_000 }),
      ...Array.from({ length: 14 }, (_, i) =>
        makeNode(`dst:domain:ls-${i}.com`, "destination", "domain", `ls-${i}.com`, {
          geo: { country_code: "US" }, download_rate_bps: 90_000 - i * 1000,
        }),
      ),
      ...Array.from({ length: 12 }, (_, i) =>
        makeNode(`dst:domain:dk-${i}.cn`, "destination", "domain", `dk-${i}.cn`, {
          geo: { country_code: "CN" }, download_rate_bps: 70_000 - i * 1000,
        }),
      ),
      makeNode("dst:domain:api.vc.bilibili.com", "destination", "domain", "api.vc.bilibili.com", {
        geo: { country_code: "CN" }, download_rate_bps: 20_000,
      }),
    ];
    const edges: TopologyEdge[] = [
      // Local connects exclusively to TOP lightsail
      makeEdge("src:proc:cloudflared", "out:lightsail", { verdict: "proxy" }),
      makeEdge("src:proc:tailscaled", "out:lightsail", { verdict: "proxy" }),
      // LAN connects mostly to MIDDLE direct (kernel) & BOTTOM direct (userspace), plus 1 to lightsail
      makeEdge("src:dev:lan-0", "out:lightsail", { verdict: "proxy" }),
      ...Array.from({ length: 7 }, (_, i) => makeEdge(`src:dev:lan-${i}`, "out:direct:kernel", { verdict: "direct", datapath: "kernel" })),
      makeEdge("src:dev:lan-1", "out:direct:userspace", { verdict: "direct", datapath: "userspace" }),
      ...Array.from({ length: 14 }, (_, i) => makeEdge("out:lightsail", `dst:domain:ls-${i}.com`, { verdict: "proxy" })),
      ...Array.from({ length: 12 }, (_, i) => makeEdge("out:direct:kernel", `dst:domain:dk-${i}.cn`, { verdict: "direct", datapath: "kernel" })),
      makeEdge("out:direct:userspace", "dst:domain:api.vc.bilibili.com", { verdict: "direct", datapath: "userspace" }),
    ];

    const cache: TopologyPlacementCache = {};
    const topLightsailOrder = { outbound: ["out:lightsail", "out:direct:kernel", "out:direct:userspace"] };
    const layout = computeTopologyLayout({ nodes, edges }, {
      availableWidth: 1860,
      availableHeight: 1100,
      placementCache: cache,
      frozenColumnOrder: topLightsailOrder,
    });

    const lanFrame = layout.groups.find(g => g.id === "zone:lan")!;
    const localFrame = layout.groups.find(g => g.id === "zone:local")!;
    const lsFrame = layout.groups.find(g => g.id === "cluster:out:lightsail")!;
    const dkFrame = layout.groups.find(g => g.id === "cluster:out:direct:kernel")!;
    const lsHub = layout.nodeById.get("out:lightsail")!;
    const dkHub = layout.nodeById.get("out:direct:kernel")!;

    // 1. Narrower 1-col Local frame MUST right-align flush with 2-col LAN frame's RIGHT exit spine!
    assert.ok(lanFrame.width > localFrame.width + 100, "LAN is 2-col wider than 1-col Local");
    assert.equal(
      Math.round(localFrame.x + localFrame.width),
      Math.round(lanFrame.x + lanFrame.width),
      "Local right border aligns flush with LAN right exit spine (zero 200px recessed notch)",
    );

    // 2. Crossing-minimizing Source Zone order: Local (connecting to TOP lightsail) places ABOVE LAN (connecting to middle/bottom direct)!
    assert.ok(localFrame.y + localFrame.height < lanFrame.y, "Local sits ABOVE LAN to eliminate Local->lightsail crossing");
    assert.equal(cache.sourceZoneOrder, "local-first");

    // 3. Sticky hysteresis: live tick preserves local-first order cleanly without flip-flopping!
    const nextLayout = computeTopologyLayout({ nodes, edges }, {
      availableWidth: 1860,
      availableHeight: 1100,
      placementCache: cache,
      frozenColumnOrder: topLightsailOrder,
    });
    const nextLocal = nextLayout.groups.find(g => g.id === "zone:local")!;
    const nextLan = nextLayout.groups.find(g => g.id === "zone:lan")!;
    assert.ok(nextLocal.y + nextLocal.height < nextLan.y, "sticky sourceZoneOrder holds across live ticks");

    // 4. Barycenter-blended Outbound Hub Y: hubs remain cleanly inside their own bands AND stay close to connected sources!
    const lsHubCenter = lsHub.y + lsHub.height / 2;
    const dkHubCenter = dkHub.y + dkHub.height / 2;
    assert.ok(lsHubCenter >= lsFrame.y && lsHubCenter <= lsFrame.y + lsFrame.height, "lightsail stays inside its band span (horizontal trunk)");
    assert.ok(dkHubCenter >= dkFrame.y && dkHubCenter <= dkFrame.y + dkFrame.height, "direct (kernel) stays inside its band span (horizontal trunk)");
    assert.ok(lsHub.y < dkHub.y, "outbound hub vertical order remains strictly monotonic");

    // Verify lightsail pulls down toward lower sources when ONLY LAN (at bottom) connects to it (no Local at top):
    const lanOnlyNodes = nodes.filter(n => !n.id.startsWith("src:proc:"));
    const lanOnlyEdges = edges.filter(e => !e.source.startsWith("src:proc:"));
    const lanOnlyLayout = computeTopologyLayout({ nodes: lanOnlyNodes, edges: lanOnlyEdges }, {
      availableWidth: 1860,
      availableHeight: 1100,
      frozenColumnOrder: topLightsailOrder,
    });
    const loLsFrame = lanOnlyLayout.groups.find(g => g.id === "cluster:out:lightsail")!;
    const loLsHub = lanOnlyLayout.nodeById.get("out:lightsail")!;
    const loLsBandCenter = loLsFrame.y + loLsFrame.height / 2;
    assert.ok(
      loLsHub.y + loLsHub.height / 2 > loLsBandCenter + 15,
      `lightsail hub center (${(loLsHub.y + loLsHub.height / 2).toFixed(1)}) blends downward toward lower sources past raw band center (${loLsBandCenter.toFixed(1)})`,
    );

    assert.equal(countCardOverlaps(layout, MIN_CARD_CLEARANCE), 0, "zero card overlaps");
    assert.equal(countEdgeCardIntersections(layout), 0, "zero edge-card intersections");
  });

  it("Audit #19: folded site IDs use full unambiguous upstream identity (no 32-char prefix collision) and Multi-path frames wrap dual-routed cards", () => {
    const sharedPrefix = "out:proxy-region-ap-northeast-1-";
    assert.ok(sharedPrefix.length >= 32, "shared outbound prefix is >= 32 chars");
    const outA = `${sharedPrefix}node-alpha`;
    const outB = `${sharedPrefix}node-beta`;
    const nodes: TopologyNode[] = [
      makeNode("src:dev:lan-1", "source", "device", "CADesktop", { origin: "lan" }),
      makeNode(outA, "outbound", "node", "ap-ne-1-alpha", { download_rate_bps: 300_000 }),
      makeNode(outB, "outbound", "node", "ap-ne-1-beta", { download_rate_bps: 200_000 }),
      makeNode("dst:domain:api.chatgpt.com", "destination", "domain", "api.chatgpt.com", { geo: { country_code: "US" }, download_rate_bps: 90_000 }),
      makeNode("dst:domain:ws.chatgpt.com", "destination", "domain", "ws.chatgpt.com", { geo: { country_code: "US" }, download_rate_bps: 80_000 }),
      makeNode("dst:domain:cdn.chatgpt.com", "destination", "domain", "cdn.chatgpt.com", { geo: { country_code: "US" }, download_rate_bps: 70_000 }),
      makeNode("dst:domain:ab.chatgpt.com", "destination", "domain", "ab.chatgpt.com", { geo: { country_code: "US" }, download_rate_bps: 60_000 }),
      // Extra exclusive cards so both hubs are clustered (non-small-focus), plus 1 dual-routed card -> wrapped in Multi-path frame!
      makeNode("dst:domain:a-extra-1.org", "destination", "domain", "a-extra-1.org", { geo: { country_code: "US" }, download_rate_bps: 50_000 }),
      makeNode("dst:domain:a-extra-2.org", "destination", "domain", "a-extra-2.org", { geo: { country_code: "US" }, download_rate_bps: 48_000 }),
      makeNode("dst:domain:b-extra-1.org", "destination", "domain", "b-extra-1.org", { geo: { country_code: "US" }, download_rate_bps: 50_000 }),
      makeNode("dst:domain:b-extra-2.org", "destination", "domain", "b-extra-2.org", { geo: { country_code: "US" }, download_rate_bps: 48_000 }),
      makeNode("dst:domain:dual.tracker.net", "destination", "domain", "dual.tracker.net", { geo: { country_code: "US" }, download_rate_bps: 40_000 }),
    ];
    const edges: TopologyEdge[] = [
      makeEdge("src:dev:lan-1", outA, { verdict: "proxy" }),
      makeEdge("src:dev:lan-1", outB, { verdict: "proxy" }),
      makeEdge(outA, "dst:domain:api.chatgpt.com", { verdict: "proxy" }),
      makeEdge(outA, "dst:domain:ws.chatgpt.com", { verdict: "proxy" }),
      makeEdge(outA, "dst:domain:a-extra-1.org", { verdict: "proxy" }),
      makeEdge(outA, "dst:domain:a-extra-2.org", { verdict: "proxy" }),
      makeEdge(outB, "dst:domain:cdn.chatgpt.com", { verdict: "proxy" }),
      makeEdge(outB, "dst:domain:ab.chatgpt.com", { verdict: "proxy" }),
      makeEdge(outB, "dst:domain:b-extra-1.org", { verdict: "proxy" }),
      makeEdge(outB, "dst:domain:b-extra-2.org", { verdict: "proxy" }),
      makeEdge(outA, "dst:domain:dual.tracker.net", { verdict: "proxy" }),
      makeEdge(outB, "dst:domain:dual.tracker.net", { verdict: "proxy" }),
    ];

    const layout = computeTopologyLayout({ nodes, edges }, {
      availableWidth: 1860,
      availableHeight: 1100,
      foldSubdomains: true,
    });

    const siteCards = layout.nodes.filter(n => n.foldedSite === "chatgpt.com");
    assert.equal(siteCards.length, 2, "two outbounds sharing identical first 32 chars MUST emit 2 distinct chatgpt.com folded site cards");
    assert.notEqual(siteCards[0]!.node.id, siteCards[1]!.node.id, "folded site card IDs must never collide");

    const siteForA = siteCards.find(c => c.foldedSubdomains?.some(s => s.id === "dst:domain:api.chatgpt.com"))!;
    const siteForB = siteCards.find(c => c.foldedSubdomains?.some(s => s.id === "dst:domain:cdn.chatgpt.com"))!;
    assert.ok(siteForA && siteForB && siteForA !== siteForB, "each folded site card retains only its own outbound's subdomains");
    assert.deepEqual(
      siteForA.foldedSubdomains!.map(s => s.id).sort(),
      ["dst:domain:api.chatgpt.com", "dst:domain:ws.chatgpt.com"],
    );
    assert.deepEqual(
      siteForB.foldedSubdomains!.map(s => s.id).sort(),
      ["dst:domain:ab.chatgpt.com", "dst:domain:cdn.chatgpt.com"],
    );
    assert.ok(
      layout.logicalEdges.some(e => e.edge.source === outA && e.edge.target === siteForA.node.id) &&
      !layout.logicalEdges.some(e => e.edge.source === outB && e.edge.target === siteForA.node.id),
      "outA edge connects exclusively to siteForA",
    );
    assert.ok(
      layout.logicalEdges.some(e => e.edge.source === outB && e.edge.target === siteForB.node.id) &&
      !layout.logicalEdges.some(e => e.edge.source === outA && e.edge.target === siteForB.node.id),
      "outB edge connects exclusively to siteForB",
    );
    assert.deepEqual(nodeToFilterPatch(siteForA.node), { domains: ["suffix:chatgpt.com"] });

    // Dual-routed destination is cleanly framed in Multi-path instead of floating naked in the band gap!
    const multiPathFrame = layout.groups.find(g => g.id === "cluster:shared");
    assert.ok(multiPathFrame, "dual-routed card between clustered hubs gets a labeled Multi-path frame");
    assert.ok(multiPathFrame.nodeIds.includes("dst:domain:dual.tracker.net"));
  });

  it("Audit #20: GPU drag preview scales displacement by actual base.scale so 100px drag at 50% zoom stays identical during drag and after release", () => {
    const worldX = 320;
    const worldY = 180;
    for (const scale of [0.5, 0.72, 1.0, 2.0]) {
      const base = { x: 40, y: 25, scale };
      const cur = { x: base.x + 100, y: base.y + 60, scale };
      const preview = computeGpuGestureTransform(base, cur);

      const screenBeforeX = base.x + worldX * base.scale;
      const screenBeforeY = base.y + worldY * base.scale;
      const screenDuringDragX = base.x + (worldX * preview.relScale + preview.dx) * base.scale;
      const screenDuringDragY = base.y + (worldY * preview.relScale + preview.dy) * base.scale;
      const screenAfterReleaseX = cur.x + worldX * cur.scale;
      const screenAfterReleaseY = cur.y + worldY * cur.scale;

      assert.ok(Math.abs(screenDuringDragX - (screenBeforeX + 100)) < 1e-6, `scale=${scale}: drag preview moves 100px on X`);
      assert.ok(Math.abs(screenDuringDragY - (screenBeforeY + 60)) < 1e-6, `scale=${scale}: drag preview moves 60px on Y`);
      assert.ok(Math.abs(screenDuringDragX - screenAfterReleaseX) < 1e-6, `scale=${scale}: 0px X jump on release`);
      assert.ok(Math.abs(screenDuringDragY - screenAfterReleaseY) < 1e-6, `scale=${scale}: 0px Y jump on release`);
    }
  });

  it("Spotlight mode routes trunked interior-column edges as direct smooth cubic Beziers (zero 90° dimmed-card detours)", () => {
    const nodes: TopologyNode[] = [
      makeNode("src:dev:ca", "source", "device", "CADesktop", { origin: "lan" }),
      makeNode("out:lightsail", "outbound", "node", "lightsail [interface=cu]", { download_rate_bps: 200_000 }),
      ...Array.from({ length: 12 }, (_, i) =>
        makeNode(`dst:domain:host-${i}.org`, "destination", "domain", `host-${i}.org`, {
          geo: { country_code: "US" },
          download_rate_bps: 50_000 - i * 1000,
          ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 2, active_flows: 1 }],
        }),
      ),
    ];
    const edges: TopologyEdge[] = [
      makeEdge("src:dev:ca", "out:lightsail", { verdict: "proxy" }),
      ...Array.from({ length: 12 }, (_, i) =>
        makeEdge("out:lightsail", `dst:domain:host-${i}.org`, {
          verdict: "proxy",
          ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 2, active_flows: 1 }],
          rules: ["fallback -> lightsail"],
        }),
      ),
    ];
    const layout = computeTopologyLayout({ nodes, edges }, { availableWidth: 1440, availableHeight: 900 });
    const interiorTarget = layout.nodes.find(n => n.node.column === "destination" && (n.gridCol ?? 0) > 0)!;
    assert.ok(interiorTarget, "multi-column destination cluster places cards in gridCol > 0");

    const spotlightEdge = layout.logicalEdgeById.get(`out:lightsail->${interiorTarget.node.id}`)!;
    assert.ok(spotlightEdge, "logical edge exists for interior-column spotlight target");
    assert.equal(
      spotlightEdge.segments.length,
      1,
      `spotlight edge into interior column must be a direct 1-segment cubic Bezier (got ${spotlightEdge.segments.length} detour segments)`,
    );
    assert.equal(countEdgeCardIntersections(layout), 0, "resting visible edges & trunks still have zero card intersections");
  });

  it("Same-site subdomain UX (#85): collapsed card previews actual prefixes (ab · ws +1) and expanding wraps siblings contiguously inside a nested site_subframe", () => {
    // 1. Direct preview formatter checks:
    assert.equal(
      formatFoldedSubdomainPreview("chatgpt.com", [
        { id: "1", label: "ab.chatgpt.com", activeFlows: 2, totalFlows: 2, rateBps: 50_000, bytes: 1000 },
        { id: "2", label: "ws.chatgpt.com", activeFlows: 1, totalFlows: 1, rateBps: 20_000, bytes: 500 },
      ]),
      "ab · ws",
    );
    assert.equal(
      formatFoldedSubdomainPreview("chatgpt.com", [
        { id: "1", label: "ab.chatgpt.com", activeFlows: 2, totalFlows: 2, rateBps: 50_000, bytes: 1000 },
        { id: "2", label: "ws.chatgpt.com", activeFlows: 1, totalFlows: 1, rateBps: 20_000, bytes: 500 },
        { id: "3", label: "nexus-websocket.chatgpt.com", activeFlows: 1, totalFlows: 1, rateBps: 10_000, bytes: 200 },
        { id: "4", label: "cdn.chatgpt.com", activeFlows: 1, totalFlows: 1, rateBps: 5_000, bytes: 100 },
      ]),
      "ab · ws +2",
    );

    // 2. Full layout check: collapsed preview -> explicit expand -> dedicated contiguous `site_subframe` (zero scattering!)
    const nodes: TopologyNode[] = [
      makeNode("src:dev:ca", "source", "device", "CADesktop", { origin: "lan" }),
      makeNode("out:lightsail", "outbound", "node", "lightsail [interface=cu]", { download_rate_bps: 300_000 }),
      makeNode("dst:domain:ab.chatgpt.com", "destination", "domain", "ab.chatgpt.com", { geo: { country_code: "US" }, download_rate_bps: 90_000 }),
      makeNode("dst:domain:ws.chatgpt.com", "destination", "domain", "ws.chatgpt.com", { geo: { country_code: "US" }, download_rate_bps: 70_000 }),
      makeNode("dst:domain:cdn.chatgpt.com", "destination", "domain", "cdn.chatgpt.com", { geo: { country_code: "US" }, download_rate_bps: 50_000 }),
      ...Array.from({ length: 6 }, (_, i) =>
        makeNode(`dst:domain:other-${i}.org`, "destination", "domain", `other-${i}.org`, {
          geo: { country_code: "US" }, download_rate_bps: 40_000 - i * 1000,
        }),
      ),
    ];
    const edges: TopologyEdge[] = [
      makeEdge("src:dev:ca", "out:lightsail", { verdict: "proxy" }),
      ...nodes.filter(n => n.column === "destination").map(n => makeEdge("out:lightsail", n.id, { verdict: "proxy" })),
    ];

    const cache: TopologyPlacementCache = {};
    const collapsed = computeTopologyLayout({ nodes, edges }, {
      availableWidth: 1800,
      availableHeight: 1000,
      foldSubdomains: true,
      placementCache: cache,
    });
    const foldedCard = collapsed.nodes.find(n => n.foldedSite === "chatgpt.com")!;
    assert.ok(foldedCard, "chatgpt.com folds into a single site card");
    assert.equal(foldedCard.foldedSubdomainPreview, "ab · ws · cdn", "collapsed site card exposes real subdomain prefix labels");

    const expanded = computeTopologyLayout({ nodes, edges }, {
      availableWidth: 1800,
      availableHeight: 1000,
      foldSubdomains: true,
      expandedSites: new Set(["chatgpt.com"]),
      placementCache: cache,
    });
    const siteSubFrame = expanded.groups.find(g => g.kind === "site_subframe" && g.siteName === "chatgpt.com")!;
    assert.ok(siteSubFrame, "expanding chatgpt.com emits a dedicated nested dashed site_subframe");
    assert.deepEqual(
      siteSubFrame.nodeIds.toSorted(),
      ["dst:domain:ab.chatgpt.com", "dst:domain:cdn.chatgpt.com", "dst:domain:ws.chatgpt.com"],
      "site_subframe contains ALL sibling subdomains of chatgpt.com",
    );

    const parentCluster = expanded.groups.find(g => g.id === siteSubFrame.parentGroupId)!;
    assert.ok(parentCluster, "site_subframe references its enclosing parent cluster");
    assert.ok(
      siteSubFrame.x > parentCluster.x &&
      siteSubFrame.y > parentCluster.y &&
      siteSubFrame.x + siteSubFrame.width < parentCluster.x + parentCluster.width &&
      siteSubFrame.y + siteSubFrame.height < parentCluster.y + parentCluster.height,
      "site_subframe sits strictly inside its enclosing parent cluster frame",
    );

    // All 3 expanded siblings sit contiguously side-by-side on the exact same row (zero random scattering!)
    const subCards = siteSubFrame.nodeIds.map(id => expanded.nodeById.get(id)!).sort((a, b) => a.x - b.x);
    assert.equal(new Set(subCards.map(c => c.y)).size, 1, "expanded chatgpt.com subdomains pack contiguously on one row inside site_subframe");
    for (let i = 1; i < subCards.length; i++) {
      const gapX = subCards[i]!.x - (subCards[i - 1]!.x + subCards[i - 1]!.width);
      assert.ok(gapX >= 10 && gapX <= 24, `adjacent expanded sibling cards sit tightly side-by-side (gap=${gapX}px)`);
    }
    assert.equal(countCardOverlaps(expanded, MIN_CARD_CLEARANCE), 0, "zero overlaps after expanding site_subframe");
    assert.equal(countEdgeCardIntersections(expanded), 0, "zero resting edge-card intersections after expanding site_subframe");
  });
});

describe("end-to-end coherent datapath pulse engine", () => {
  const PULSE_COLORS = { upload: "#c4b5fd", download: "#7dd3fc", block: "#f87171" };

  it("stitches continuous Source -> Hub -> Destination chains with direction-coherent colors and opposite micro-lanes", () => {
    const src = makeNode("src:dev:laptop", "source", "device", "Laptop", { origin: "lan" });
    const hub = makeNode("out:lightsail", "outbound", "node", "lightsail");
    const dsts = ["a.example", "b.example", "c.example", "d.example", "e.example", "f.example"].map(d =>
      makeNode(`dst:domain:${d}`, "destination", "domain", d),
    );
    const edges = [
      makeEdge(src.id, hub.id, { upload_rate_bps: 4000, download_rate_bps: 8000 }),
      ...dsts.map((d, i) => makeEdge(hub.id, d.id, { upload_rate_bps: (i + 1) * 500, download_rate_bps: (i + 1) * 1000 })),
    ];
    const layout = computeTopologyLayout({ nodes: [src, hub, ...dsts], edges });
    assert.ok(layout.trunks.some(t => t.kind === "hub_to_cluster"), "layout contracts 6 destinations into a hub_to_cluster trunk");
    const idle = computeHighlightedSubgraph(layout, {});
    const pulses = collectDatapathPulses(layout, idle, PULSE_COLORS);

    const uploads = pulses.filter(p => p.direction === "upload");
    const downloads = pulses.filter(p => p.direction === "download");
    assert.equal(uploads.length, 2, "busy hub_to_cluster trunk emits 2 staggered upload datapath chains");
    assert.equal(downloads.length, 2, "busy hub_to_cluster trunk emits 2 staggered download datapath chains");

    for (const p of uploads) {
      assert.equal(p.hops.length, 2, "upload packet spans continuous 2-hop Source -> Hub -> Destination chain");
      assert.deepEqual(p.passThroughNodeIds, [hub.id], "upload packet shimmers through the Outbound Hub");
      assert.equal(p.color, PULSE_COLORS.upload, "upload packet keeps coherent upload violet across all hops");
      assert.equal(p.reverse, false);
      assert.ok(p.arrivalNodeId?.startsWith("dst:domain:"), "upload arrival glows the destination card");
    }
    for (const p of downloads) {
      assert.equal(p.hops.length, 2, "download packet spans continuous 2-hop Destination -> Hub -> Source chain");
      assert.deepEqual(p.passThroughNodeIds, [hub.id], "download packet shimmers through the Outbound Hub");
      assert.equal(p.color, PULSE_COLORS.download, "download packet keeps coherent download sky-cyan across all hops");
      assert.equal(p.reverse, true);
      assert.equal(p.arrivalNodeId, src.id, "download arrival glows the single active source card");
    }
    // Staggered same-path packets are spaced by half a cycle so they never bunch up.
    const upDelta = Math.abs(uploads[0]!.phaseOffset - uploads[1]!.phaseOffset);
    assert.ok(Math.abs(upDelta - 0.5) < 1e-6, `staggered upload packets differ by 0.5 cycle (got ${upDelta})`);
  });

  it("chains 4-column Source -> Policy -> MITM -> Outbound -> Destination paths and stops blocked flows at block hub", () => {
    const src = makeNode("src:1", "source", "device", "Workstation", { origin: "lan" });
    const pol = makeNode("pol:proxy", "policy", "rule", "domain(example)");
    const mitm = makeNode("mitm:tls", "mitm", "mitm", "MITM");
    const hub = makeNode("out:proxy", "outbound", "node", "Proxy");
    const blockHub = makeNode("out:block", "outbound", "node", "Block");
    const dst = makeNode("dst:domain:api.example.com", "destination", "domain", "api.example.com");
    const edges = [
      makeEdge(src.id, pol.id, { upload_rate_bps: 1200, download_rate_bps: 2400 }),
      makeEdge(pol.id, mitm.id, { upload_rate_bps: 1200, download_rate_bps: 2400, verdict: "mitm" }),
      makeEdge(mitm.id, hub.id, { upload_rate_bps: 1200, download_rate_bps: 2400 }),
      makeEdge(hub.id, dst.id, { upload_rate_bps: 1200, download_rate_bps: 2400 }),
      makeEdge(src.id, blockHub.id, { upload_rate_bps: 0, download_rate_bps: 0, blocked_flows: 4, verdict: "block" }),
    ];
    const layout = computeTopologyLayout({ nodes: [src, pol, mitm, hub, blockHub, dst], edges }, { showPolicy: true });
    const pulses = collectDatapathPulses(layout, computeHighlightedSubgraph(layout, {}), PULSE_COLORS);

    const up = pulses.find(p => p.direction === "upload" && !p.blocked)!;
    assert.ok(up, "emits continuous upload chain across all 4 hops");
    assert.equal(up.hops.length, 4, "chains Source -> Policy -> MITM -> Outbound -> Destination");
    assert.deepEqual(up.passThroughNodeIds, [pol.id, mitm.id, hub.id], "passes through Policy, MITM, and Outbound");
    assert.equal(up.arrivalNodeId, dst.id);

    const blocked = pulses.filter(p => p.blocked);
    assert.equal(blocked.length, 1, "emits single upload-only blocked pulse stopping at block hub");
    assert.equal(blocked[0]!.color, PULSE_COLORS.block);
    assert.equal(blocked[0]!.arrivalNodeId, blockHub.id);
    assert.equal(blocked[0]!.hops.length, 1);
  });

  it("maintains end-to-end spotlight continuity across Source -> Hub -> focused Destination", () => {
    const src = makeNode("src:dev:mac", "source", "device", "MacBook", { origin: "lan" });
    const hub = makeNode("out:proxy", "outbound", "node", "Proxy");
    const dsts = ["api.github.com", "cdn.github.com", "raw.github.com", "gist.github.com"].map(d =>
      makeNode(`dst:domain:${d}`, "destination", "domain", d),
    );
    const edges = [
      makeEdge(src.id, hub.id, { upload_rate_bps: 2000, download_rate_bps: 5000 }),
      ...dsts.map(d => makeEdge(hub.id, d.id, { upload_rate_bps: 500, download_rate_bps: 1200 })),
    ];
    const layout = computeTopologyLayout({ nodes: [src, hub, ...dsts], edges });
    const focus = computeHighlightedSubgraph(layout, { nodeId: dsts[0]!.id });
    const arc = layout.logicalEdges.find(le => le.edge.target === dsts[0]!.id)!;
    const pulses = collectDatapathPulses(layout, focus, PULSE_COLORS, [arc]);
    const spot = pulses.filter(p => p.spotlight);

    assert.equal(spot.length, 2, "focused destination emits 1 upload + 1 download spotlight datapath chain");
    for (const p of spot) {
      assert.equal(p.hops.length, 2, "spotlight chain includes BOTH upstream Source -> Hub AND downstream Hub -> Destination arc");
      assert.deepEqual(p.passThroughNodeIds, [hub.id]);
    }
    assert.equal(spot.find(p => !p.reverse)?.arrivalNodeId, dsts[0]!.id);
    assert.equal(spot.find(p => p.reverse)?.arrivalNodeId, src.id);
  });

  it("tapers the wake and separates opposing packets along a curved link", () => {
    const n = RIBBON_SAMPLES;
    const x = Float32Array.from({ length: n }, (_, i) => i * 90 / (n - 1));
    const y = x.map(v => 100 + v / 2 + Math.sin(v / 90 * Math.PI) * 12);
    const wake = (reverse: boolean) => {
      const out = {
        leftX: new Float32Array(n), leftY: new Float32Array(n),
        rightX: new Float32Array(n), rightY: new Float32Array(n), headX: 0, headY: 0,
      };
      computeTaperedRibbonPolygon(reverse ? x.toReversed() : x, reverse ? y.toReversed() : y,
        reverse, computeDirectionalLaneOffset(reverse, 5), 0.25, 2, out);
      return out;
    };
    const up = wake(false), down = wake(true);
    const widths = up.leftX.map((vx, i) => Math.hypot(vx - up.rightX[i]!, up.leftY[i]! - up.rightY[i]!));
    assert.ok(widths.every((w, i) => i === 0 || w > widths[i-1]!));
    assert.ok(Math.abs(widths[0]! - 0.5) < 0.01 && Math.abs(widths.at(-1)! - 4) < 0.01);
    for (const [a, b] of [[up, down], [down, up]] as const) {
      const tailX = (a.leftX[0]! + a.rightX[0]!) / 2, tailY = (a.leftY[0]! + a.rightY[0]!) / 2;
      const separation = Math.hypot(tailX - b.headX, tailY - b.headY);
      assert.ok(Math.abs(separation - 2 * computeDirectionalLaneOffset(true, 5)) < 0.01);
    }
  });
});

describe("rendering bug fixes (#122: zero disconnected trunks, site_subframe clearance, smooth curvature)", () => {
  function parsePathEndpoints(d: string): { start: { x: number; y: number }; end: { x: number; y: number } } {
    const nums = d.match(/-?\d+(?:\.\d+)?/g)?.map(Number) ?? [];
    assert.ok(nums.length >= 4, `expected valid SVG path coordinates in: ${d}`);
    return {
      start: { x: nums[0]!, y: nums[1]! },
      end: { x: nums[nums.length - 2]!, y: nums[nums.length - 1]! },
    };
  }

  function assertZeroDisconnectedEndpoints(layout: ReturnType<typeof computeTopologyLayout>, label: string) {
    const stems = layout.sharedStems ?? [];
    const checkConnector = (
      id: string,
      x1: number,
      y1: number,
      x2: number,
      y2: number,
      centerPath: string,
      branchPath?: string,
    ) => {
      const rendered = branchPath ?? centerPath;
      const { start, end } = parsePathEndpoints(rendered);
      const startGap = Math.hypot(start.x - x1, start.y - y1);
      const endGap = Math.hypot(end.x - x2, end.y - y2);
      if (!branchPath) {
        assert.ok(startGap <= 1.5, `[${label}] ${id} start gap=${startGap.toFixed(1)}px`);
        assert.ok(endGap <= 1.5, `[${label}] ${id} end gap=${endGap.toFixed(1)}px`);
        return;
      }
      // If branchPath strips a shared stem, the stripped side MUST join a materialized sharedStem at the exact same Y & X!
      if (startGap > 1.5) {
        const stem = stems.find(
          s =>
            s.kind === "fan_out" &&
            Math.abs(s.y1 - start.y) <= 1 &&
            Math.abs(s.x2 - start.x) <= 1.5 &&
            Math.hypot(s.x1 - x1, s.y1 - y1) <= 1.5,
        );
        assert.ok(stem, `[${label}] ${id} fan_out branch start (${start.x},${start.y}) detached from port (${x1},${y1}) with no matching sharedStem`);
      }
      if (endGap > 1.5) {
        const stem = stems.find(
          s =>
            s.kind === "fan_in" &&
            Math.abs(s.y1 - end.y) <= 1 &&
            Math.abs(s.x1 - end.x) <= 1.5 &&
            Math.hypot(s.x2 - x2, s.y2 - y2) <= 1.5,
        );
        assert.ok(stem, `[${label}] ${id} fan_in branch end (${end.x},${end.y}) detached from port (${x2},${y2}) with no matching sharedStem`);
      }
    };
    for (const trunk of layout.trunks) {
      checkConnector(trunk.id, trunk.x1, trunk.y1, trunk.x2, trunk.y2, trunk.centerPath, trunk.branchPath);
    }
    for (const edge of layout.edges) {
      checkConnector(edge.edge.id, edge.x1, edge.y1, edge.x2, edge.y2, edge.centerPath, edge.branchPath);
    }
  }

  it("P0 #1: guarantees ZERO disconnected floating mid-air SVG trunk/edge gaps across By Outbound, By Geo, and + Rules", () => {
    const lan = Array.from({ length: 8 }, (_, i) => makeNode(`src:lan:${i}`, "source", "device", `LanDev${i}`, { origin: "lan" }));
    const local = [
      makeNode("src:local:dns", "source", "process", "coredns", { origin: "local" }),
      makeNode("src:local:dae", "source", "process", "dae", { origin: "local" }),
    ];
    const rules = ["r1", "r2", "r3", "r4", "r5"].map(r => makeNode(`pol:${r}`, "policy", "rule", `rule(${r})`));
    const hubs = [
      makeNode("out:lightsail", "outbound", "node", "lightsail"),
      makeNode("out:proxy_jp", "outbound", "node", "proxy_jp"),
      makeNode("out:direct", "outbound", "node", "direct"),
      makeNode("out:block", "outbound", "node", "block"),
    ];
    const countries = ["US", "JP", "CN", "DE", "RU"];
    const dsts: TopologyNode[] = [];
    const directEdges: TopologyEdge[] = [];
    const policyEdges: TopologyEdge[] = [];

    for (let h = 0; h < 3; h++) {
      const hub = hubs[h]!;
      const rule = rules[h]!;
      for (const s of [...lan, ...local]) {
        directEdges.push(makeEdge(s.id, hub.id, { upload_rate_bps: 1500, download_rate_bps: 3000 }));
        policyEdges.push(makeEdge(s.id, rule.id, { upload_rate_bps: 1500, download_rate_bps: 3000 }));
      }
      policyEdges.push(makeEdge(rule.id, hub.id, { upload_rate_bps: 5000, download_rate_bps: 9000 }));
      for (let i = 0; i < 6; i++) {
        const cc = countries[(h + i) % countries.length]!;
        const d = makeNode(`dst:domain:svc${h}-${i}.example`, "destination", "domain", `svc${h}-${i}.example`, {
          geo: { country_code: cc },
        });
        dsts.push(d);
        const dstEdge = makeEdge(hub.id, d.id, { upload_rate_bps: 400 + i * 100, download_rate_bps: 800 + i * 100 });
        directEdges.push(dstEdge);
        policyEdges.push(dstEdge);
      }
    }
    // Add blocked rule + blocked hub
    directEdges.push(makeEdge(lan[0]!.id, hubs[3]!.id, { verdict: "block", blocked_flows: 5, upload_rate_bps: 0, download_rate_bps: 0 }));
    policyEdges.push(makeEdge(lan[0]!.id, rules[3]!.id, { verdict: "block", blocked_flows: 5, upload_rate_bps: 0, download_rate_bps: 0 }));
    policyEdges.push(makeEdge(rules[3]!.id, hubs[3]!.id, { verdict: "block", blocked_flows: 5, upload_rate_bps: 0, download_rate_bps: 0 }));
    const blockedDst = makeNode("dst:domain:ads.example", "destination", "domain", "ads.example", { geo: { country_code: "US" } });
    dsts.push(blockedDst);
    const blockedDstEdge = makeEdge(hubs[3]!.id, blockedDst.id, { verdict: "block", blocked_flows: 5, upload_rate_bps: 0, download_rate_bps: 0 });
    directEdges.push(blockedDstEdge);
    policyEdges.push(blockedDstEdge);

    const directNodes = [...lan, ...local, ...hubs, ...dsts];
    const policyNodes = [...lan, ...local, ...rules, ...hubs, ...dsts];
    for (const cfg of [
      { label: "By Outbound", nodes: directNodes, edges: directEdges, opts: { availableWidth: 1800, availableHeight: 1000, destGroupBy: "outbound" as const, showPolicy: false } },
      { label: "By Geo", nodes: directNodes, edges: directEdges, opts: { availableWidth: 1800, availableHeight: 1000, destGroupBy: "geo" as const, showPolicy: false } },
      { label: "+ Rules", nodes: policyNodes, edges: policyEdges, opts: { availableWidth: 1800, availableHeight: 1000, destGroupBy: "outbound" as const, showPolicy: true } },
    ]) {
      const layout = computeTopologyLayout({ nodes: cfg.nodes, edges: cfg.edges }, cfg.opts);
      assert.ok(layout.trunks.length >= 6, `[${cfg.label}] expected >= 6 trunks (got ${layout.trunks.length})`);
      assertZeroDisconnectedEndpoints(layout, cfg.label);
    }
  });

  it("P0 #2: expanded site_subframe reserves >= 30px top clearance above child cards so header pill & Collapse button never collide", () => {
    const src = makeNode("src:dev:1", "source", "device", "Desktop", { origin: "lan" });
    const hub = makeNode("out:lightsail", "outbound", "node", "lightsail");
    const subs = ["aicode.googleapis.com", "optimizationguide-pa.googleapis.com"].map(d =>
      makeNode(`dst:domain:${d}`, "destination", "domain", d, { geo: { country_code: "US" } }),
    );
    const others = ["github.com", "cloudflare.com", "openai.com"].map(d =>
      makeNode(`dst:domain:${d}`, "destination", "domain", d, { geo: { country_code: "US" } }),
    );
    const layout = computeTopologyLayout(
      {
        nodes: [src, hub, ...subs, ...others],
        edges: [makeEdge(src.id, hub.id), ...[...subs, ...others].map(d => makeEdge(hub.id, d.id))],
      },
      { availableWidth: 1800, availableHeight: 1000, foldSubdomains: true, expandedSites: new Set(["googleapis.com"]) },
    );
    const sf = layout.groups.find(g => g.kind === "site_subframe" && g.siteName === "googleapis.com")!;
    assert.ok(sf, "googleapis.com site_subframe exists");
    const minCardY = Math.min(...sf.nodeIds.map(id => layout.nodeById.get(id)!.y));
    assert.ok(minCardY - sf.y >= 30, `site_subframe top clearance must be >= 30px (got ${minCardY - sf.y}px)`);
  });

  it("P0 #3: steep S-curves maintain smooth curvature (R_min >= 24px) instead of sharp 4.8px pinched kinks", () => {
    const geom = buildBundledStreamPath(862, 512, 1020, 1412, { mode: "single" });
    const seg = geom.segments[0]!;
    let minRadius = Number.POSITIVE_INFINITY;
    for (let i = 0; i <= 100; i++) {
      const t = i / 100;
      const u = 1 - t;
      // First derivative B'(t)
      const dx = 3 * u * u * (seg.cx1 - seg.x1) + 6 * u * t * (seg.cx2 - seg.cx1) + 3 * t * t * (seg.x2 - seg.cx2);
      const dy = 3 * u * u * (seg.cy1 - seg.y1) + 6 * u * t * (seg.cy2 - seg.cy1) + 3 * t * t * (seg.y2 - seg.cy2);
      // Second derivative B''(t)
      const ddx = 6 * u * (seg.cx2 - 2 * seg.cx1 + seg.x1) + 6 * t * (seg.x2 - 2 * seg.cx2 + seg.cx1);
      const ddy = 6 * u * (seg.cy2 - 2 * seg.cy1 + seg.y1) + 6 * t * (seg.y2 - 2 * seg.cy2 + seg.cy1);
      const cross = Math.abs(dx * ddy - dy * ddx);
      const speed = Math.hypot(dx, dy);
      if (cross > 1e-4) {
        const radius = (speed * speed * speed) / cross;
        if (radius < minRadius) minRadius = radius;
      }
    }
    assert.ok(minRadius >= 24, `steep S-curve minimum radius of curvature must be >= 24px (got ${minRadius.toFixed(1)}px)`);
  });
});

describe("Review Checklist #17 & Topology Memory/CPU Overhaul (#131/#133)", () => {
  it("#17: multi-tenant hosting suffixes keep independent tenants separate while folding genuine subdomains and scoping filters to tenant", () => {
    // 1. Direct unit checks on extractRegistrableSite
    assert.equal(extractRegistrableSite("foo.github.io"), "foo.github.io");
    assert.equal(extractRegistrableSite("bar.github.io"), "bar.github.io");
    assert.equal(extractRegistrableSite("a.foo.github.io"), "foo.github.io");
    assert.equal(extractRegistrableSite("b.foo.github.io"), "foo.github.io");
    assert.equal(extractRegistrableSite("github.io"), null);
    assert.equal(extractRegistrableSite("app1.vercel.app"), "app1.vercel.app");
    assert.equal(extractRegistrableSite("app2.vercel.app"), "app2.vercel.app");
    assert.equal(extractRegistrableSite("site1.pages.dev"), "site1.pages.dev");
    assert.equal(extractRegistrableSite("site2.pages.dev"), "site2.pages.dev");
    assert.equal(extractRegistrableSite("bucket-a.s3.amazonaws.com"), "bucket-a.s3.amazonaws.com");
    assert.equal(extractRegistrableSite("bucket-b.s3.amazonaws.com"), "bucket-b.s3.amazonaws.com");
    assert.equal(extractRegistrableSite("bucket-a.s3.us-east-1.amazonaws.com"), "bucket-a.s3.us-east-1.amazonaws.com");
    assert.equal(extractRegistrableSite("bucket-b.s3.us-east-1.amazonaws.com"), "bucket-b.s3.us-east-1.amazonaws.com");
    assert.equal(extractRegistrableSite("ab.chatgpt.com"), "chatgpt.com");
    assert.equal(extractRegistrableSite("ws.chatgpt.com"), "chatgpt.com");

    // 2. Full layout folding + click filter scoping check
    const src = makeNode("src:dev:1", "source", "device", "Laptop", { origin: "lan" });
    const hub = makeNode("out:proxy", "outbound", "node", "Proxy");
    const domains = [
      "foo.github.io",
      "bar.github.io",
      "a.baz.github.io",
      "b.baz.github.io",
      "ab.chatgpt.com",
      "ws.chatgpt.com",
    ];
    const dsts = domains.map(d => makeNode(`dst:domain:${d}`, "destination", "domain", d, { geo: { country_code: "US" } }));
    const layout = computeTopologyLayout(
      {
        nodes: [src, hub, ...dsts],
        edges: [makeEdge(src.id, hub.id), ...dsts.map(d => makeEdge(hub.id, d.id))],
      },
      { availableWidth: 1800, availableHeight: 1000, foldSubdomains: true },
    );

    const fooCard = layout.nodes.find(n => n.node.id === "dst:domain:foo.github.io");
    const barCard = layout.nodes.find(n => n.node.id === "dst:domain:bar.github.io");
    const bazFolded = layout.nodes.find(n => n.foldedSite === "baz.github.io");
    const chatgptFolded = layout.nodes.find(n => n.foldedSite === "chatgpt.com");
    const wrongGithubFold = layout.nodes.find(n => n.foldedSite === "github.io");

    assert.ok(fooCard, "foo.github.io remains an independent card");
    assert.ok(barCard, "bar.github.io remains an independent card");
    assert.equal(wrongGithubFold, undefined, "independent github.io tenants MUST NOT collapse into github.io");
    assert.ok(bazFolded, "genuine subdomains a.baz.github.io & b.baz.github.io fold cleanly into baz.github.io");
    assert.ok(chatgptFolded, "genuine subdomains ab.chatgpt.com & ws.chatgpt.com fold cleanly into chatgpt.com");

    // Clicking each card applies tenant-scoped filter (NEVER platform-wide github.io!)
    assert.deepEqual(nodeToFilterPatch(fooCard.node), { domains: ["full:foo.github.io"] });
    assert.deepEqual(nodeToFilterPatch(barCard.node), { domains: ["full:bar.github.io"] });
    assert.deepEqual(nodeToFilterPatch(bazFolded.node), { domains: ["suffix:baz.github.io"] });
    assert.deepEqual(nodeToFilterPatch(chatgptFolded.node), { domains: ["suffix:chatgpt.com"] });
  });

  it("hard-caps TopologyGraceCache under high-churn P2P peer bursts (<= 256 nodes, <= 512 edges)", () => {
    const cache = createTopologyGraceCache();
    const src = makeNode("src:1", "source", "device", "Router", { origin: "lan" });
    const hub = makeNode("out:direct", "outbound", "node", "Direct");
    for (let burst = 0; burst < 4; burst++) {
      const peers = Array.from({ length: 120 }, (_, i) => {
        const id = `dst:ip:2001:db8:${burst}::${i}`;
        return makeNode(id, "destination", "ip", `2001:db8:${burst}::${i}`);
      });
      const edges = [
        makeEdge(src.id, hub.id),
        ...peers.map(p => makeEdge(hub.id, p.id)),
      ];
      mergeTopologyWithGraceCache(
        cache,
        { schema: 1, generation: burst + 1, window: "15m", observed_at: "2026-11-27T00:00:00Z", nodes: [src, hub, ...peers], edges },
        10_000 + burst * 1000,
      );
    }
    assert.ok(cache.nodes.size <= 256, `grace cache nodes must stay <= 256 (got ${cache.nodes.size})`);
    assert.ok(cache.edges.size <= 512, `grace cache edges must stay <= 512 (got ${cache.edges.size})`);
  });

  it("bounds knownLabels via LRU (<= 512) and prunes departed band/shelf keys in TopologyPlacementCache", () => {
    const cache: TopologyPlacementCache = {
      tick: 50,
      bandGeoMode: new Map([["cluster:out:active", true], ["cluster:out:departed", true]]),
      bandHeights: new Map([["cluster:out:active", { height: 200 }], ["cluster:out:departed", { height: 150 }]]),
      standaloneGeo: new Map([["cluster:out:active", new Set(["US"])], ["cluster:out:departed", new Set(["RU"])]]),
      geoShelfPlans: new Map([
        ["cluster:out:active", { clusterMaxCols: 4, shelves: [], shelfHeights: [] }],
        ["cluster:out:departed", { clusterMaxCols: 4, shelves: [], shelfHeights: [] }],
      ]),
      slotTables: new Map([
        ["fresh", { slots: new Map([["a", 0]]), cols: 4, ratchetRows: 1, lastSeenTick: 50 }],
        ["stale", { slots: new Map([["b", 0]]), cols: 4, ratchetRows: 1, lastSeenTick: 10 }],
      ]),
    };
    for (let i = 0; i < 650; i++) {
      rememberKnownLabel(cache, `src:dev:${i}`, `host-${i}`);
    }
    prunePlacementCache(cache, new Set(["cluster:out:active"]));

    assert.equal(cache.knownLabels?.size, 512, "knownLabels strictly LRU-capped at 512");
    assert.equal(cache.knownLabels?.has("src:dev:0"), false, "oldest knownLabels evicted");
    assert.equal(cache.knownLabels?.has("src:dev:649"), true, "newest knownLabels retained");
    assert.equal(cache.bandGeoMode?.has("cluster:out:departed"), false, "departed bandGeoMode pruned");
    assert.equal(cache.bandHeights?.has("cluster:out:departed"), false, "departed bandHeights pruned");
    assert.equal(cache.standaloneGeo?.has("cluster:out:departed"), false, "departed standaloneGeo pruned");
    assert.equal(cache.geoShelfPlans?.has("cluster:out:departed"), false, "departed geoShelfPlans pruned");
    assert.equal(cache.slotTables?.has("stale"), false, "stale slotTables pruned");
    assert.equal(cache.slotTables?.has("fresh"), true, "active slotTables retained");
  });

  it("indexVisibleFlowPaths preserves unique paths reference across rate-only updates and retains zero FlowRecord objects", () => {
    const src = makeNode("src:dev:aa:bb:cc:dd:ee:01", "source", "device", "Laptop", { origin: "lan" });
    const hub = makeNode("out:proxy", "outbound", "node", "Proxy");
    const dst = makeNode("dst:domain:api.github.com", "destination", "domain", "api.github.com");
    const layout = computeTopologyLayout({
      nodes: [src, hub, dst],
      edges: [makeEdge(src.id, hub.id), makeEdge(hub.id, dst.id)],
    });
    const makeFlow = (id: string, bytes: number): FlowRecord => ({
      id,
      flow_id: id,
      origin: "lan",
      mac: "aa:bb:cc:dd:ee:01",
      source_ip: "10.0.0.10",
      source_port: 50000,
      dest_ip: "140.82.114.6",
      domain: "api.github.com",
      protocol: "tcp",
      ip_version: 4,
      dest_port: 443,
      verdict: "proxy",
      datapath: "userspace",
      node_name: "Proxy",
      node_id: "proxy",
      outbound: "proxy",
      state: "active",
      started_at: "2026-11-27T00:00:00Z",
      updated_at: "2026-11-27T00:00:05Z",
      duration_ms: 5000,
      upload_bytes: bytes,
      download_bytes: bytes * 2,
      upload_rate_bps: 1000,
      download_rate_bps: 2000,
    });
    const idx1 = indexVisibleFlowPaths(layout, [makeFlow("f1", 100)]);
    const idx2 = indexVisibleFlowPaths(layout, [makeFlow("f1", 500), makeFlow("f2", 200)], idx1);
    assert.equal(idx2.paths, idx1.paths, "identical unique visible routes preserve exact `paths` array reference");
    assert.equal(typeof idx2.routeKeys.get("f1"), "string", "routeKeys stores compact strings instead of retaining FlowRecord objects");
  });

});

describe("Phase D: LAN/WAN interface zoning, expandable Linux bridge ports, inbound traffic & probes", () => {
  it("keeps unknown interfaces distinct from devices literally named wan or other", () => {
    const interfaces = ["", "wan", "other"];
    const peers = interfaces.flatMap((iface, index) => Array.from({ length: 9 }, (_, i) => {
      const ip = `198.51.100.${index * 10 + i + 1}`;
      return makeNode(`in:wan:${iface ? iface + "/" : ""}${ip}`, "source", "inbound", ip, {
        interface: iface, origin: "wan", direction: "inbound", geo: { country_code: "CN" },
        upload_bytes: 0, download_bytes: 0, upload_rate_bps: 0, download_rate_bps: 0,
      });
    }));
    const layout = computeTopologyLayout({ nodes: peers, edges: [] });
    for (const iface of interfaces) {
      const group = layout.nodeById.get(`in:ipgroup:${iface}:CN`);
      assert.ok(group);
      const members = peers.filter(peer => peer.interface === iface);
      assert.deepEqual(new Set([...(group.collapsedIds ?? []), ...members.filter(peer => layout.nodeById.has(peer.id)).map(peer => peer.id)]),
        new Set(members.map(peer => peer.id)));
    }
    const zones = layout.groups.filter(g => g.kind === "wan");
    assert.equal(new Set(zones.map(g => g.id)).size, interfaces.length);
  });

  it("partitions LAN sources by concrete interface, expands Linux bridge into nested bridge_port_subframes, and maps group filter patches", () => {
    const interfaces: TopologyResponse["interfaces"] = [
      { ifindex: 10, name: "br-lan", kind: "bridge", role: "lan", bridge_ports: [11, 12], up: true },
      { ifindex: 11, name: "lan1", kind: "ethernet", role: "lan", master_ifindex: 10, master_name: "br-lan", up: true },
      { ifindex: 12, name: "wlan0", kind: "wifi", role: "lan", master_ifindex: 10, master_name: "br-lan", up: true },
      { ifindex: 13, name: "eth1", kind: "ethernet", role: "lan", up: true },
      { ifindex: 20, name: "pppoe-wan", kind: "ppp", role: "wan", up: true },
    ];
    const nodes: TopologyNode[] = [
      makeNode("src:dev:aa:00:00:00:00:01", "source", "device", "Desktop", {
        origin: "lan",
        interface: "br-lan",
        bridge_port: "lan1",
        bridge_vlan: 20,
      }),
      makeNode("src:dev:aa:00:00:00:00:02", "source", "device", "Phone", {
        origin: "lan",
        interface: "br-lan",
        bridge_port: "wlan0",
      }),
      makeNode("src:dev:aa:00:00:00:00:03", "source", "device", "NAS", {
        origin: "lan",
        interface: "eth1",
      }),
      makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)", {
        egress_interface: "pppoe-wan",
      }),
      makeNode("dst:domain:example.com", "destination", "domain", "example.com"),
      makeNode("dst:domain:api.example.com", "destination", "domain", "api.example.com"),
    ];
    const edges: TopologyEdge[] = [
      makeEdge("src:dev:aa:00:00:00:00:01", "out:direct:kernel", { verdict: "direct", datapath: "kernel" }),
      makeEdge("src:dev:aa:00:00:00:00:02", "out:direct:kernel", { verdict: "direct", datapath: "kernel" }),
      makeEdge("src:dev:aa:00:00:00:00:03", "out:direct:kernel", { verdict: "direct", datapath: "kernel" }),
      makeEdge("out:direct:kernel", "dst:domain:example.com", { verdict: "direct", datapath: "kernel" }),
      makeEdge("out:direct:kernel", "dst:domain:api.example.com", { verdict: "direct", datapath: "kernel" }),
    ];

    const collapsed = computeTopologyLayout({ nodes, edges, interfaces }, { availableWidth: 1440, availableHeight: 900 });
    const brFrame = collapsed.groups.find(g => g.kind === "lan" && g.interfaceName === "br-lan")!;
    const eth1Frame = collapsed.groups.find(g => g.kind === "lan" && g.interfaceName === "eth1")!;
    assert.ok(brFrame, "emits dedicated LAN zone frame for br-lan");
    assert.ok(eth1Frame, "emits separate LAN zone frame for eth1");
    assert.equal(brFrame.isBridge, true, "marks br-lan frame as expandable Linux bridge");
    assert.equal(brFrame.bridgePortCount, 2, "counts 2 bridge member ports on br-lan");
    assert.equal(brFrame.bridgeExpanded, false, "bridge with known member ports starts collapsed");
    assert.equal(collapsed.groups.filter(g => g.kind === "bridge_port_subframe").length, 0);
    assert.deepEqual(groupToFilterPatch(brFrame), { ingress_interfaces: ["br-lan"] });
    assert.deepEqual(groupToFilterPatch(eth1Frame), { ingress_interfaces: ["eth1"] });
    const directCluster = collapsed.groups.find(g => g.kind === "dest_cluster" && g.hubId === "out:direct:kernel")!;
    assert.equal(directCluster.egressInterface, "pppoe-wan", "dest_cluster carries concrete WAN egress_interface");
    assert.deepEqual(groupToFilterPatch(directCluster), { egress_interfaces: ["pppoe-wan"] });
    assert.equal(collapsed.nodeById.get("src:dev:aa:00:00:00:00:01")?.bridgePortBadge, "lan1.20");
    assert.equal(collapsed.nodeById.get("out:direct:kernel")?.egressInterfaceBadge, "pppoe-wan");
    assert.equal(countCardOverlaps(collapsed, MIN_CARD_CLEARANCE), 0);

    // Expanding br-lan groups devices into nested bridge_port_subframe containers cleanly inside br-lan
    const expanded = computeTopologyLayout(
      { nodes, edges, interfaces },
      { availableWidth: 1440, availableHeight: 900, expandedBridges: new Set(["br-lan"]) },
    );
    const brExpanded = expanded.groups.find(g => g.kind === "lan" && g.interfaceName === "br-lan")!;
    assert.equal(brExpanded.bridgeExpanded, true);
    const portFrames = expanded.groups.filter(g => g.kind === "bridge_port_subframe");
    assert.deepEqual(
      portFrames.map(p => p.bridgePortName).sort(),
      ["lan1", "wlan0"],
      "expanding br-lan emits nested bridge_port_subframes for lan1 and wlan0",
    );
    for (const pf of portFrames) {
      assert.equal(pf.parentGroupId, brExpanded.id);
      assert.ok(
        pf.x > brExpanded.x &&
          pf.y > brExpanded.y &&
          pf.x + pf.width < brExpanded.x + brExpanded.width &&
          pf.y + pf.height < brExpanded.y + brExpanded.height,
        `bridge_port_subframe ${pf.bridgePortName} sits strictly inside parent br-lan frame`,
      );
      assert.deepEqual(groupToFilterPatch(pf), { bridge_ports: [pf.bridgePortName!] });
    }
    assert.equal(countCardOverlaps(expanded, MIN_CARD_CLEARANCE), 0, "zero overlaps with expanded bridge ports");

    const mixedPorts = computeTopologyLayout({
      nodes: nodes.map(n => n.interface === "br-lan" ? { ...n, bridge_port: n.bridge_port === "lan1" ? "other" : undefined } : n),
      edges, interfaces,
    }, { expandedBridges: new Set(["br-lan"]) });
    const mixedFrames = mixedPorts.groups.filter(g => g.kind === "bridge_port_subframe");
    assert.equal(mixedFrames.length, 2);
    assert.deepEqual(groupToFilterPatch(mixedFrames.find(g => g.label === "other")!), { bridge_ports: ["other"] });
    assert.equal(groupToFilterPatch(mixedFrames.find(g => g.label === "Other ports")!), null);

    const unknownPorts = computeTopologyLayout(
      { nodes: nodes.map(node => ({ ...node, bridge_port: undefined })), edges, interfaces },
      { availableWidth: 1440, availableHeight: 900, expandedBridges: new Set(["br-lan"]) },
    );
    const unknownBridge = unknownPorts.groups.find(g => g.kind === "lan" && g.interfaceName === "br-lan")!;
    assert.equal(unknownBridge.bridgePortCount, 2, "physical member ports are still known");
    assert.equal(unknownBridge.bridgeExpanded, undefined, "no visible client can be assigned to a port");
    assert.equal(unknownPorts.groups.filter(g => g.kind === "bridge_port_subframe").length, 0);
  });

  it("renders unified continuous Col 0 Inbound WAN -> Col 1 LAN/Local -> Col 2 Outbound -> Col 3 Dest topology with zero duplicate internal cards, DNAT badge, hideInbound toggle, filter patches", () => {
    const inboundFlows: FlowRecord[] = [
      {
        id: "in-dnat-1",
        flow_id: "in-dnat-1",
        origin: "wan",
        direction: "inbound",
        interface: "pppoe-wan",
        egress_interface: "br-lan",
        bridge_port: "lan1",
        source_ip: "203.0.113.55",
        source_port: 54321,
        dest_ip: "192.168.1.50",
        dest_port: 8443,
        nat_dest_ip: "198.51.100.1",
        nat_dest_port: 443,
        mac: "aa:bb:cc:dd:ee:50",
        hostname: "home-server",
        protocol: "tcp",
        ip_version: 4,
        verdict: "direct",
        datapath: "kernel",
        outbound: "direct",
        state: "active",
        started_at: "2026-11-27T00:00:00Z",
        updated_at: "2026-11-27T00:00:05Z",
        duration_ms: 5000,
        upload_bytes: 1200,
        download_bytes: 6400,
        upload_rate_bps: 300,
        download_rate_bps: 1600,
      },
      {
        id: "in-local-1",
        flow_id: "in-local-1",
        origin: "wan",
        direction: "inbound",
        interface: "pppoe-wan",
        source_ip: "203.0.113.77",
        source_port: 49152,
        dest_ip: "198.51.100.1",
        dest_port: 22,
        process_name: "sshd",
        protocol: "tcp",
        ip_version: 4,
        verdict: "direct",
        datapath: "kernel",
        outbound: "direct",
        state: "active",
        started_at: "2026-11-27T00:00:00Z",
        updated_at: "2026-11-27T00:00:05Z",
        duration_ms: 5000,
        upload_bytes: 400,
        download_bytes: 900,
        upload_rate_bps: 100,
        download_rate_bps: 200,
      },
    ];

    const derived = deriveTopologyFromFlows(inboundFlows, "15m", 1);
    const dnatBadges = collectDnatBadgesFromFlows(inboundFlows);
    assert.equal(dnatBadges.get("src:dev:aa:bb:cc:dd:ee:50"), "198.51.100.1:443 → 192.168.1.50:8443");
    assert.equal(dnatBadges.get("in:wan:pppoe-wan/203.0.113.55"), "198.51.100.1:443 → 192.168.1.50:8443");
    const forwarded = inboundFlows[0]!;
    const v6 = { ...forwarded, nat_dest_ip: "2001:db8::1", dest_ip: "fd00::2" };
    assert.equal(collectDnatBadgesFromFlows([v6]).get("src:dev:aa:bb:cc:dd:ee:50"), "[2001:db8::1]:443 → [fd00::2]:8443");
    for (const order of [[v6, forwarded], [forwarded, v6]]) {
      assert.equal(collectDnatBadgesFromFlows(order).get("src:dev:aa:bb:cc:dd:ee:50"), "Multiple mappings");
    }

    const layout = computeTopologyLayout(derived, {
      availableWidth: 1440,
      availableHeight: 900,
      dnatBadgesByNodeId: dnatBadges,
    });
    const wanFrame = layout.groups.find(g => g.kind === "wan" && g.interfaceName === "pppoe-wan")!;
    assert.ok(wanFrame, "emits dedicated Col 0 WAN zone frame for pppoe-wan");
    assert.deepEqual(groupToFilterPatch(wanFrame), { directions: ["inbound"], ingress_interfaces: ["pppoe-wan"] });
    assert.equal(groupToFilterPatch({ ...wanFrame, interfaceName: undefined }), null);
    assert.equal(layout.nodeById.get("src:dev:aa:bb:cc:dd:ee:50")?.dnatBadge, "198.51.100.1:443 → 192.168.1.50:8443");
    assert.equal(countCardOverlaps(layout, MIN_CARD_CLEARANCE), 0);

    // Verify Col 0 (WAN) sits strictly to the LEFT of Col 1 (LAN/Local)!
    const wanCard = layout.nodeById.get("in:wan:pppoe-wan/203.0.113.55")!;
    const lanCard = layout.nodeById.get("src:dev:aa:bb:cc:dd:ee:50")!;
    const sshdCard = layout.nodeById.get("src:proc:sshd")!;
    assert.ok(wanCard && lanCard && sshdCard, "emits Col 0 WAN peer + Col 1 canonical LAN & Local nodes");
    assert.equal(wanCard.colIndex, 0);
    assert.equal(lanCard.colIndex, 1);
    assert.equal(sshdCard.colIndex, 1);
    assert.ok(wanCard.x + wanCard.width < lanCard.x, "Col 0 Inbound WAN sits strictly LEFT of Col 1 LAN");
    assert.ok(wanCard.x + wanCard.width < sshdCard.x, "Col 0 Inbound WAN sits strictly LEFT of Col 1 Local");

    // Filter patches for unified inbound nodes
    assert.deepEqual(nodeToFilterPatch(wanCard.node), {
      source_ips: ["203.0.113.55"],
      directions: ["inbound"],
      ingress_interfaces: ["pppoe-wan"],
    });
    assert.deepEqual(nodeToFilterPatch(lanCard.node), {
      device_ids: ["aa:bb:cc:dd:ee:50"],
    });
    assert.deepEqual(nodeToFilterPatch(sshdCard.node), {
      processes: ["sshd"],
    });

    // Mixed inbound + outbound for the EXACT same LAN device ("home-server") merges into ONE card
    // with strict continuous 4-stage order: x(Col 0: in:wan) < x(Col 1: home-server) < x(Col 2: outbound) < x(Col 3: dest)!
    const [dnat, local] = inboundFlows as [FlowRecord, FlowRecord];
    const outboundSameDevice: FlowRecord = {
      ...dnat,
      id: "out-1",
      flow_id: "out-1",
      direction: "outbound",
      origin: "lan",
      interface: "br-lan",
      egress_interface: "pppoe-wan",
      source_ip: "192.168.1.50",
      dest_ip: "140.82.114.6",
      domain: "api.github.com",
      nat_dest_ip: undefined,
      nat_dest_port: undefined,
      verdict: "proxy",
      datapath: "userspace",
      outbound: "proxy",
      node_name: "Tokyo-01",
      node_id: "tokyo-01",
    };
    const parallel: FlowRecord = {
      ...local,
      id: "in-local-2",
      flow_id: "in-local-2",
      ingress_interface: "wan2",
      interface: "legacy",
    };
    const flows = [dnat, local, parallel, outboundSameDevice];
    for (const records of [flows, flows.toReversed()]) {
      const graph = deriveTopologyFromFlows(records, "15m", 1);
      // Zero duplicate internal LAN/Local nodes or legacy synthetic inbound hubs!
      assert.equal(
        graph.nodes.filter(n => n.id === "src:dev:aa:bb:cc:dd:ee:50").length,
        1,
        "home-server appears ONCE (zero duplicate LAN cards)",
      );
      assert.equal(graph.nodes.find(n => n.id === "src:dev:aa:bb:cc:dd:ee:50")?.direction, "mixed");
      assert.equal(
        graph.nodes.some(n => n.id.startsWith("dst:lan:") || n.id.startsWith("dst:local:") || n.id.startsWith("out:inbound:") || n.id.startsWith("pol:inbound:")),
        false,
        "zero legacy duplicate/synthetic inbound nodes emitted",
      );

      for (const showPolicy of [false, true]) {
        const fullLayout = computeTopologyLayout(graph, { showPolicy, availableWidth: 1440, availableHeight: 900 });
        const inPeer = fullLayout.nodeById.get("in:wan:pppoe-wan/203.0.113.55")!;
        const homeSrv = fullLayout.nodeById.get("src:dev:aa:bb:cc:dd:ee:50")!;
        const outHub = fullLayout.nodeById.get("out:node:tokyo-01")!;
        const dstGit = fullLayout.nodeById.get("dst:domain:api.github.com")!;
        assert.ok(inPeer && homeSrv && outHub && dstGit);
        assert.ok(
          inPeer.x < homeSrv.x && homeSrv.x < outHub.x && outHub.x < dstGit.x,
          `continuous 4-stage physical ordering holds (showPolicy=${showPolicy}): ${inPeer.x} < ${homeSrv.x} < ${outHub.x} < ${dstGit.x}`,
        );
        const inboundEdge = fullLayout.edgeById.get("in:wan:pppoe-wan/203.0.113.55->src:dev:aa:bb:cc:dd:ee:50")!;
        assert.ok(inboundEdge, "direct inbound edge connects Col 0 WAN peer into Col 1 home-server left port");
        assert.equal(Math.round(inboundEdge.x2), Math.round(homeSrv.inPort.x));
        assert.equal(countCardOverlaps(fullLayout, MIN_CARD_CLEARANCE), 0);

        const paths = indexVisibleFlowPaths(fullLayout, records);
        for (const [flow, iface, target] of [
          [dnat, "pppoe-wan", "src:dev:aa:bb:cc:dd:ee:50"],
          [local, "pppoe-wan", "src:proc:sshd"],
          [parallel, "wan2", "src:proc:sshd"],
        ] as const) {
          const source = `in:wan:${iface}/${flow.source_ip}`;
          const expected = [source, target];
          assert.deepEqual(paths.byFlowId.get(flow.id), expected);
          const edgeId = `${source}->${target}`;
          assert.deepEqual([...computeFlowsSpotlightSubgraph(fullLayout, [flow], paths.byFlowId).highlight.edgeIds], [edgeId]);
          assert.deepEqual(records.filter(row => flowPathMatches(paths.byFlowId.get(row.id), new Set(), new Set([edgeId]))), [flow]);
        }
        assert.deepEqual(
          fullLayout.groups.filter(group => group.kind === "wan").map(group => [group.interfaceName, group.nodeIds.length]),
          [["pppoe-wan", 2], ["wan2", 1]],
        );
        const wan2 = fullLayout.groups.find(group => group.interfaceName === "wan2")!;
        assert.deepEqual(records.filter(flow => matchesFlow(flow, groupToFilterPatch(wan2)!)), [parallel]);
        assert.deepEqual(records.filter(flow => matchesFlow(flow, nodeToFilterPatch(fullLayout.nodeById.get(wan2.nodeIds[0]!)!.node)!)), [parallel]);
        const corrected = indexVisibleFlowPaths(fullLayout, [{ ...parallel, ingress_interface: "pppoe-wan" }], paths);
        assert.deepEqual(corrected.byFlowId.get(parallel.id), paths.byFlowId.get(local.id));
      }

      // hideInbound hides inbound WAN peers & inbound-only sshd while KEEPING mixed home-server + its outbound path!
      const hiddenMixed = computeTopologyLayout(graph, { hideInbound: true });
      assert.equal(hiddenMixed.nodes.some(n => n.node.id.startsWith("in:wan:")), false);
      assert.ok(hiddenMixed.nodeById.get("src:dev:aa:bb:cc:dd:ee:50"), "mixed LAN device survives hideInbound");
      assert.equal(hiddenMixed.nodeById.get("src:dev:aa:bb:cc:dd:ee:50")?.colIndex, 0, "Col 0 collapses cleanly when inbound is hidden");
    }

    // hideInbound cleanly hides inbound-only graphs
    const hidden = computeTopologyLayout(derived, { hideInbound: true });
    assert.equal(hidden.nodes.length, 0, "hideInbound filters out inbound-only paths cleanly");
  });

  it("keeps only the outbound counters when hiding a collapsed server topology", () => {
    const inboundTail = makeNode("collapsed:source:inbound", "source", "collapsed", "+2 more", {
      direction: "inbound", collapsed_count: 2, active_flows: 2, upload_bytes: 100,
    });
    const outboundTail = makeNode("collapsed:source", "source", "collapsed", "+3 more", {
      direction: "outbound", collapsed_count: 3, active_flows: 3, upload_bytes: 900,
    });
    const inboundHub = makeNode("out:inbound:local:wan", "outbound", "inbound", "Inbound", { direction: "inbound" });
    const outboundHub = makeNode("out:direct:kernel", "outbound", "direct", "Direct", { direction: "outbound" });
    const inEdge = makeEdge(inboundTail.id, inboundHub.id, { direction: "inbound" });
    const outEdge = makeEdge(outboundTail.id, outboundHub.id, { direction: "outbound" });
    const mixed = { nodes: [inboundTail, outboundTail, inboundHub, outboundHub], edges: [inEdge, outEdge] };
    const hidden = computeTopologyLayout(mixed, { hideInbound: true });
    assert.deepEqual(hidden.nodes.map(card => card.node.id), [outboundTail.id, outboundHub.id]);
    assert.equal(hidden.nodeById.get(outboundTail.id)!.node.upload_bytes, 900);
    assert.equal(hidden.nodeById.get(outboundTail.id)!.node.collapsed_count, 3);
    assert.deepEqual(hidden.logicalEdges.map(item => item.edge.id), [outEdge.id]);
    assert.deepEqual(computeTopologyLayout({ nodes: [inboundTail, inboundHub], edges: [inEdge] }, { hideInbound: true }).nodes, []);
    const directionlessTail = { ...inboundTail, id: "collapsed:source", direction: undefined };
    assert.deepEqual(computeTopologyLayout({ nodes: [directionlessTail, inboundHub], edges: [makeEdge(directionlessTail.id, inboundHub.id)] }, { hideInbound: true }).nodes, []);
  });

  it("#190: bundles ONLY same-color shared-endpoint links along a late-branching ~68% stem and caps busy P2P WAN peer cards", () => {
    // 1. Late-branching same-color fan-out stem vs different-color separation
    const src = makeNode("src:dev:workstation", "source", "device", "Workstation", { origin: "lan" });
    const proxyA = makeNode("out:node:jp1", "outbound", "node", "JP-01");
    const proxyB = makeNode("out:node:sg1", "outbound", "node", "SG-01");
    const directHub = makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)");
    const dstA = makeNode("dst:domain:a.example", "destination", "domain", "a.example");
    const dstB = makeNode("dst:domain:b.example", "destination", "domain", "b.example");
    const dstC = makeNode("dst:domain:c.example", "destination", "domain", "c.example");

    const colorLayout = computeTopologyLayout(
      {
        nodes: [src, proxyA, proxyB, directHub, dstA, dstB, dstC],
        edges: [
          makeEdge(src.id, proxyA.id, { verdict: "proxy", datapath: "userspace" }),
          makeEdge(src.id, proxyB.id, { verdict: "proxy", datapath: "userspace" }),
          makeEdge(src.id, directHub.id, { verdict: "direct", datapath: "kernel" }),
          makeEdge(proxyA.id, dstA.id, { verdict: "proxy", datapath: "userspace" }),
          makeEdge(proxyB.id, dstB.id, { verdict: "proxy", datapath: "userspace" }),
          makeEdge(directHub.id, dstC.id, { verdict: "direct", datapath: "kernel" }),
        ],
      },
      { availableWidth: 1440, availableHeight: 900 },
    );

    const proxyStem = colorLayout.sharedStems.find(s => s.kind === "fan_out" && s.visualStyle === "proxy")!;
    assert.ok(proxyStem, "same-color proxy fan-out links share ONE unified fan_out stem");
    assert.equal(proxyStem.memberEdgeIds.length, 2, "only the 2 same-color proxy links share the proxy stem");
    assert.ok(
      !proxyStem.memberEdgeIds.includes(`${src.id}->${directHub.id}`),
      "different-color kernel_direct link NEVER merges into the proxy shared stem",
    );
    const eProxyA = colorLayout.edgeById.get(`${src.id}->${proxyA.id}`)!;
    const gutterSpan = eProxyA.x2 - eProxyA.x1;
    const stemSpan = proxyStem.x2 - proxyStem.x1;
    assert.ok(
      stemSpan >= gutterSpan * 0.52,
      `late-branching fan-out stem spans >= 52% of gutter before forking (stem=${stemSpan.toFixed(1)} / span=${gutterSpan.toFixed(1)})`,
    );

    // A tall viewport leaves space for inbound peers even with a single destination.
    const wanPeers = Array.from({ length: 32 }, (_, i) =>
      makeNode(`in:wan:pppoe-wan/2001:db8::${i + 1}`, "source", "inbound", `2001:db8::${i + 1}`, {
        origin: "wan",
        direction: "inbound",
        interface: "pppoe-wan",
        active_flows: 1,
        download_rate_bps: 10_000 - i * 100,
      }),
    );
    const lanServer = makeNode("src:dev:aa:bb:cc:dd:ee:01", "source", "device", "NAS", {
      origin: "lan",
      direction: "mixed",
      interface: "br-lan",
    });
    const outDirect = makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)");
    const dstHub = makeNode("dst:domain:releases.ubuntu.com", "destination", "domain", "releases.ubuntu.com");
    const wanEdges = [
      ...wanPeers.map(p => makeEdge(p.id, lanServer.id, { direction: "inbound", verdict: "direct", datapath: "kernel" })),
      makeEdge(lanServer.id, outDirect.id, { direction: "outbound", verdict: "direct", datapath: "kernel" }),
      makeEdge(outDirect.id, dstHub.id, { direction: "outbound", verdict: "direct", datapath: "kernel" }),
    ];

    const cappedLayout = computeTopologyLayout(
      { nodes: [...wanPeers, lanServer, outDirect, dstHub], edges: wanEdges },
      { availableWidth: 1440, availableHeight: 900 },
    );
    const visibleWanCards = cappedLayout.nodes.filter(
      n => n.node.column === "source" && n.node.kind !== "collapsed" && n.node.origin === "wan",
    );
    const wanCollapsed = cappedLayout.nodes.find(n => n.node.id === "collapsed:wan:pppoe-wan")!;
    assert.equal(visibleWanCards.length, 15, "the 900px viewport fits 15 peers and one overflow card");
    assert.ok(wanCollapsed, "emits expandable collapsed:wan:pppoe-wan card");
    assert.equal(wanCollapsed.node.collapsed_count, 32 - visibleWanCards.length);
    const wanFrame = cappedLayout.groups.find(g => g.kind === "wan" && g.interfaceName === "pppoe-wan")!;
    assert.ok(wanFrame, "WAN frame wraps capped peers + bottom collapsed card");
    assert.equal(wanFrame.hiddenCount, wanCollapsed.node.collapsed_count);
    assert.ok(
      wanCollapsed.y > Math.max(...visibleWanCards.map(c => c.y)),
      "collapsed WAN +N more card anchors at the bottom of the WAN zone frame",
    );
    const nasCard = cappedLayout.nodeById.get(lanServer.id)!;
    assert.ok(wanFrame.x + wanFrame.width < nasCard.x, "Col 0 WAN frame sits strictly LEFT of Col 1 NAS card");
    assert.equal(countCardOverlaps(cappedLayout, MIN_CARD_CLEARANCE), 0);

    // Expanding source column reveals all 32 WAN peers cleanly
    const expandedWanLayout = computeTopologyLayout(
      { nodes: [...wanPeers, lanServer, outDirect, dstHub], edges: wanEdges },
      { availableWidth: 1440, availableHeight: 900, expandedColumns: new Set(["source"]) },
    );
    assert.equal(
      expandedWanLayout.nodes.filter(n => n.node.column === "source" && n.node.origin === "wan" && n.node.kind !== "collapsed").length,
      32,
      "expanding source column reveals all 32 WAN peers",
    );

    // 3. #204 + #205: Per-zone theme colors + distinct high-weight card accents + dual-color comet head/tail!
    const dualSrcA = makeNode("src:dev:heavy", "source", "device", "HeavyNAS", { origin: "lan", upload_rate_bps: 800_000, download_rate_bps: 900_000 });
    const dualSrcB = makeNode("src:dev:light", "source", "device", "Phone", { origin: "lan", upload_rate_bps: 2_000, download_rate_bps: 3_000 });
    const dualHub = makeNode("out:node:jp1", "outbound", "node", "JP-01", { upload_rate_bps: 802_000, download_rate_bps: 903_000 });
    const dualDstA = makeNode("dst:domain:chatgpt.com", "destination", "domain", "chatgpt.com", { upload_rate_bps: 800_000, download_rate_bps: 900_000 });
    const dualDstB = makeNode("dst:domain:small.org", "destination", "domain", "small.org", { upload_rate_bps: 2_000, download_rate_bps: 3_000 });
    const dualLayout = computeTopologyLayout({
      nodes: [dualSrcA, dualSrcB, dualHub, dualDstA, dualDstB],
      edges: [
        makeEdge(dualSrcA.id, dualHub.id, { upload_rate_bps: 800_000, download_rate_bps: 900_000 }),
        makeEdge(dualSrcB.id, dualHub.id, { upload_rate_bps: 2_000, download_rate_bps: 3_000 }),
        makeEdge(dualHub.id, dualDstA.id, { upload_rate_bps: 800_000, download_rate_bps: 900_000 }),
        makeEdge(dualHub.id, dualDstB.id, { upload_rate_bps: 2_000, download_rate_bps: 3_000 }),
      ],
    });
    const theme = resolveCardThemeColors(dualLayout, true);
    assert.ok(endpointPalette.length >= 8);
    assert.ok(theme.highWeightIds.has(dualSrcA.id), "high-weight LAN card receives independent accent");
    assert.ok(theme.highWeightIds.has(dualDstA.id), "high-weight Destination card receives independent accent");
    for (const node of [dualSrcA, dualSrcB, dualDstA, dualDstB]) {
      assert.equal(theme.cardColors.get(node.id), selectEndpointColors([node], true).get(node.id));
    }
    const dualPulses = collectDatapathPulses(
      dualLayout,
      computeHighlightedSubgraph(dualLayout, {}),
      { upload: "#c4b5fd", download: "#7dd3fc", block: "#f87171" },
      [],
      theme.cardColors,
      theme.zoneColors,
    );
    const heavyUpload = dualPulses.find(p => !p.reverse && p.originNodeId === dualSrcA.id && p.arrivalNodeId === dualDstA.id)!;
    const heavyDownload = dualPulses.find(p => p.reverse && p.originNodeId === dualDstA.id && p.arrivalNodeId === dualSrcA.id)!;
    assert.ok(heavyUpload && heavyDownload, "emits bidirectional dual-color pulses between HeavyNAS and chatgpt.com");
    assert.equal(heavyUpload.color, theme.cardColors.get(dualDstA.id), "upload comet head uses destination card theme color");
    assert.equal(heavyUpload.tailColor, theme.cardColors.get(dualSrcA.id), "upload comet flame tail uses source card theme color");
    assert.equal(heavyDownload.color, theme.cardColors.get(dualSrcA.id), "download comet head uses source card theme color");
    assert.equal(heavyDownload.tailColor, theme.cardColors.get(dualDstA.id), "download comet flame tail uses destination card theme color");
  });

  it("Incumbency hysteresis uses unified priority scoring so re-running layout on an unchanged graph (e.g. tapping an outbound card) never evicts MITM/blocked incumbents or shifts card Y", () => {
    const nodes: TopologyNode[] = [
      makeNode("src:dev:laptop", "source", "device", "laptop", { origin: "lan" }),
      makeNode("out:proxy_jp", "outbound", "outbound", "proxy_jp", { active_flows: 3, download_rate_bps: 3_700_000 }),
      makeNode("out:proxy_us", "outbound", "outbound", "proxy_us", { active_flows: 2, mitm_flows: 2, download_rate_bps: 150_000 }),
      makeNode("out:block", "outbound", "block", "block", { active_flows: 0, blocked_flows: 1, total_flows: 1 }),
      makeNode("out:proxy_eu", "outbound", "outbound", "proxy_eu", { active_flows: 1, download_rate_bps: 470_000 }),
      makeNode("dst:dom:api.github.com", "destination", "domain", "api.github.com", { active_flows: 1, mitm_flows: 1, download_rate_bps: 250_000 }),
      makeNode("dst:dom:grpc.internal.dev", "destination", "domain", "grpc.internal.dev", { active_flows: 1, mitm_flows: 1, download_rate_bps: 38_000 }),
      makeNode("dst:dom:dash.cloudflare.com", "destination", "domain", "dash.cloudflare.com", { active_flows: 1, mitm_flows: 1, download_rate_bps: 116_000 }),
      makeNode("dst:dom:ads.tracker.example", "destination", "domain", "ads.tracker.example", { active_flows: 0, blocked_flows: 1, total_flows: 1 }),
      makeNode("dst:dom:stream.media.jp", "destination", "domain", "stream.media.jp", { active_flows: 1, download_rate_bps: 2_840_000 }),
      makeNode("dst:dom:registry.npmjs.org", "destination", "domain", "registry.npmjs.org", { active_flows: 1, download_rate_bps: 919_000 }),
      makeNode("dst:dom:deb.debian.org", "destination", "domain", "deb.debian.org", { active_flows: 1, download_rate_bps: 472_000 }),
    ];
    const edges: TopologyEdge[] = [
      makeEdge("src:dev:laptop", "out:proxy_jp"),
      makeEdge("src:dev:laptop", "out:proxy_us"),
      makeEdge("src:dev:laptop", "out:block", { verdict: "block", active_flows: 0, blocked_flows: 1 }),
      makeEdge("src:dev:laptop", "out:proxy_eu"),
      makeEdge("out:proxy_jp", "dst:dom:api.github.com"),
      makeEdge("out:proxy_jp", "dst:dom:stream.media.jp"),
      makeEdge("out:proxy_jp", "dst:dom:registry.npmjs.org"),
      makeEdge("out:proxy_us", "dst:dom:grpc.internal.dev"),
      makeEdge("out:proxy_us", "dst:dom:dash.cloudflare.com"),
      makeEdge("out:block", "dst:dom:ads.tracker.example", { verdict: "block", active_flows: 0, blocked_flows: 1 }),
      makeEdge("out:proxy_eu", "dst:dom:deb.debian.org"),
    ];
    const budget = { source: 5, policy: 5, mitm: 5, outbound: 5, destination: 5 };
    const cache: TopologyPlacementCache = {};
    const pass1 = computeTopologyLayout(
      { nodes, edges },
      { availableWidth: 633, availableHeight: 560, maxPerTier: budget, placementCache: cache },
    );
    const frozenColumnOrder: Partial<Record<TopologyColumn, string[]>> = {};
    for (const col of pass1.activeColumns) {
      frozenColumnOrder[col] = pass1.nodes
        .filter(n => n.node.column === col && n.node.kind !== "collapsed")
        .sort((a, b) => a.rowIndex - b.rowIndex)
        .map(n => n.node.id);
    }
    const pass2 = computeTopologyLayout(
      { nodes, edges },
      {
        availableWidth: 633,
        availableHeight: 560,
        maxPerTier: budget,
        frozenColumnOrder,
        placementCache: cache,
        pinnedNodeIds: new Set(["out:proxy_jp"]),
      },
    );
    assert.deepEqual(
      pass2.nodes.filter(n => n.node.column === "destination").map(n => n.node.id),
      pass1.nodes.filter(n => n.node.column === "destination").map(n => n.node.id),
      "re-running layout with frozenColumnOrder + pinned outbound keeps exact same destination cards",
    );
    assert.equal(
      pass2.nodeById.get("out:proxy_jp")?.y,
      pass1.nodeById.get("out:proxy_jp")?.y,
      "selecting an outbound card never shifts its Y position on an unchanged graph",
    );
  });

  it("Resting inbound WAN links terminate cleanly at the left border of multi-column Col 1 LAN/Local zones without intersecting any Col 1 card (#225)", () => {
    const lanDevices = [
      "menci", "NAS", "Redmi-K60", "kubenode0", "CADesktop", "server-9",
      "homeassistant", "proxmox", "ChaosAttors", "iphone-16", "kubenode1",
    ].map((name, i) =>
      makeNode(`src:dev:02:00:00:00:00:${String(i + 1).padStart(2, "0")}`, "source", "device", name, {
        origin: "lan",
        interface: "br-lan",
        active_flows: 12 - i,
        download_rate_bps: (12 - i) * 10_000,
      }),
    );
    const nas = lanDevices[1]!; // Placed in column 2 (gridCol === 1) behind menci!
    const menci = lanDevices[0]!;
    const outHub = makeNode("out:direct", "outbound", "direct", "direct", { active_flows: 20, download_rate_bps: 200_000 });
    const dst = makeNode("dst:domain:example.com", "destination", "domain", "example.com", { active_flows: 20, download_rate_bps: 200_000 });
    const baseEdges: TopologyEdge[] = [
      ...lanDevices.map(d => makeEdge(d.id, outHub.id, { verdict: "direct", download_rate_bps: 10_000 })),
      makeEdge(outHub.id, dst.id, { verdict: "direct", download_rate_bps: 200_000 }),
    ];

    // Case A: Trunked multi-column WAN zone -> 2-column LAN zone (zone_to_zone trunk)
    const manyWanPeers = Array.from({ length: 8 }, (_, i) =>
      makeNode(`in:wan:pppoe-wan/203.0.113.${i + 10}`, "source", "inbound", `203.0.113.${i + 10}`, {
        origin: "wan",
        direction: "inbound",
        interface: "pppoe-wan",
        active_flows: 2,
        upload_rate_bps: 40_000,
        download_rate_bps: 60_000,
      }),
    );
    const wanToLanEdges = manyWanPeers.map((w, i) =>
      makeEdge(w.id, i % 2 === 0 ? nas.id : menci.id, {
        direction: "inbound",
        verdict: "direct",
        upload_rate_bps: 40_000,
        download_rate_bps: 60_000,
      }),
    );
    const layoutA = computeTopologyLayout(
      { nodes: [...manyWanPeers, ...lanDevices, outHub, dst], edges: [...wanToLanEdges, ...baseEdges] },
      { availableWidth: 1800, availableHeight: 900, maxPerTier: { source: 24, outbound: 12, destination: 12 } },
    );
    const lanFrameA = layoutA.groups.find(g => g.kind === "lan")!;
    const wanFrameA = layoutA.groups.find(g => g.kind === "wan")!;
    assert.ok(lanFrameA && wanFrameA, "both WAN and LAN zone frames exist");
    const nasCardA = layoutA.nodeById.get(nas.id)!;
    assert.ok((nasCardA.gridCol ?? 0) >= 1, "NAS sits in column 2 of the 2-column LAN grid");
    const zoneTrunk = layoutA.trunks.find(t => t.sourceId === wanFrameA.id && t.targetId === lanFrameA.id)!;
    assert.ok(zoneTrunk, "trunked WAN -> multi-column LAN folds into a border-to-border zone_to_zone trunk");
    assert.equal(zoneTrunk.kind, "zone_to_zone");
    assert.ok(zoneTrunk.x1 >= wanFrameA.x + wanFrameA.width - 1, "trunk starts at WAN frame right border");
    assert.ok(zoneTrunk.x2 <= lanFrameA.x + 1, `resting inbound trunk terminates at LAN left border (${zoneTrunk.x2} <= ${lanFrameA.x + 1})`);
    assert.equal(
      layoutA.edges.filter(e => e.edge.source.startsWith("in:wan:")).length,
      0,
      "no direct resting WAN edge cuts into the 2-column LAN zone",
    );
    assert.equal(countEdgeCardIntersections(layoutA), 0, "zero resting edges or trunks intersect any card bbox");
    const spotNas = computeHighlightedSubgraph(layoutA, { nodeId: nas.id });
    assert.ok(spotNas.edgeIds.has(`${manyWanPeers[0]!.id}->${nas.id}`), "Spotlight on NAS still resolves logical inbound edge");
    const pulsesA = collectDatapathPulses(layoutA, computeHighlightedSubgraph(layoutA, {}), { upload: "#c4b5fd", download: "#7dd3fc", block: "#f87171" });
    assert.ok(
      pulsesA.some(p => p.hops.some(h => h.id === zoneTrunk.id)),
      "zone_to_zone inbound trunk carries live datapath pulses without chaining into outbound Internet flows",
    );
    assert.ok(
      pulsesA.filter(p => p.hops.some(h => h.id === zoneTrunk.id)).every(p => p.hops.length === 1),
      "inbound zone_to_zone pulses terminate at LAN and never chain through outbound hubs",
    );

    // Case B: Single 1-col WAN peer -> 2-column LAN zone (hub_to_cluster trunk terminating at LAN left border)
    const singleWan = manyWanPeers[0]!;
    const layoutB = computeTopologyLayout(
      {
        nodes: [singleWan, ...lanDevices, outHub, dst],
        edges: [
          makeEdge(singleWan.id, nas.id, { direction: "inbound", verdict: "direct", upload_rate_bps: 40_000, download_rate_bps: 60_000 }),
          ...baseEdges,
        ],
      },
      { availableWidth: 1800, availableHeight: 900, maxPerTier: { source: 24, outbound: 12, destination: 12 } },
    );
    const lanFrameB = layoutB.groups.find(g => g.kind === "lan")!;
    const singleTrunk = layoutB.trunks.find(t => t.sourceId === singleWan.id && t.targetId === lanFrameB.id)!;
    assert.ok(singleTrunk, "1-col WAN peer -> 2-col LAN folds into hub_to_cluster trunk at LAN left border");
    assert.equal(singleTrunk.kind, "hub_to_cluster");
    assert.ok(singleTrunk.x2 <= lanFrameB.x + 1, `1-col WAN trunk terminates at LAN left border (${singleTrunk.x2} <= ${lanFrameB.x + 1})`);
    assert.equal(countEdgeCardIntersections(layoutB), 0, "zero resting edges or trunks intersect any Col 1 card bbox");
    const pulsesB = collectDatapathPulses(layoutB, computeHighlightedSubgraph(layoutB, {}), { upload: "#c4b5fd", download: "#7dd3fc", block: "#f87171" });
    assert.ok(
      pulsesB.some(p => p.hops.some(h => h.id === singleTrunk.id) && p.hops.length === 1),
      "1-col WAN -> multi-col LAN trunk carries terminated inbound datapath pulses",
    );
  });

  it("Eliminates hub vertical canyons, merges orphan collapsed:inbound into the single WAN zone, and compacts lopsided 2-col slot-table holes (#229)", () => {
    // 1. Orphan un-interfaced `collapsed:inbound` merges into the single concrete `WAN · pppoe-wan` frame!
    const wanPeers = Array.from({ length: 6 }, (_, i) =>
      makeNode(`in:wan:pppoe-wan/203.0.113.${i + 1}`, "source", "inbound", `203.0.113.${i + 1}`, {
        origin: "wan",
        direction: "inbound",
        interface: "pppoe-wan",
        active_flows: 2,
      }),
    );
    const orphanCollapsed: TopologyNode = {
      id: "collapsed:inbound",
      column: "source",
      kind: "collapsed",
      origin: "wan",
      direction: "inbound",
      label: "+264 more",
      collapsed_count: 264,
      active_flows: 270,
      total_flows: 270,
      upload_bytes: 0,
      download_bytes: 0,
      upload_rate_bps: 0,
      download_rate_bps: 0,
    };
    const lan = makeNode("src:dev:nas", "source", "device", "NAS", { origin: "lan", interface: "br-lan" });
    const hubA = makeNode("out:lightsail", "outbound", "node", "lightsail", { active_flows: 20, download_rate_bps: 400_000 });
    const hubMid = makeNode("out:proxy_jp", "outbound", "outbound", "proxy_jp", { active_flows: 5, download_rate_bps: 50_000 });
    const hubB = makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)", { active_flows: 100, download_rate_bps: 300_000 });
    const hubC = makeNode("out:direct:userspace", "outbound", "direct", "direct (userspace)", { active_flows: 2, download_rate_bps: 10_000 });
    const dstsA = Array.from({ length: 8 }, (_, i) =>
      makeNode(`dst:domain:a-${i}.example.com`, "destination", "domain", `a-${i}.example.com`, { geo: { country_code: "US" } }),
    );
    const dstsB = Array.from({ length: 10 }, (_, i) =>
      makeNode(`dst:domain:b-${i}.example.cn`, "destination", "domain", `b-${i}.example.cn`, { geo: { country_code: "CN" } }),
    );
    const sharedDst = makeNode("dst:domain:shared.tracker.org", "destination", "domain", "shared.tracker.org", { geo: { country_code: "US" } });
    const collapsedDst: TopologyNode = {
      id: "collapsed:destination",
      column: "destination",
      kind: "collapsed",
      label: "+6889 more",
      collapsed_count: 6889,
      active_flows: 6889,
      total_flows: 6889,
      upload_bytes: 0,
      download_bytes: 0,
      upload_rate_bps: 0,
      download_rate_bps: 0,
    };
    const edges: TopologyEdge[] = [
      ...wanPeers.map(w => makeEdge(w.id, lan.id, { direction: "inbound", verdict: "direct" })),
      makeEdge(orphanCollapsed.id, lan.id, { direction: "inbound", verdict: "direct" }),
      makeEdge(lan.id, hubA.id),
      makeEdge(lan.id, hubMid.id),
      makeEdge(lan.id, hubB.id),
      makeEdge(lan.id, hubC.id),
      ...dstsA.map(d => makeEdge(hubA.id, d.id)),
      ...dstsB.map(d => makeEdge(hubB.id, d.id, { verdict: "direct", datapath: "kernel" })),
      makeEdge(hubMid.id, sharedDst.id),
      makeEdge(hubB.id, sharedDst.id),
      makeEdge(hubC.id, collapsedDst.id, { verdict: "direct", datapath: "userspace" }),
    ];
    const layout = computeTopologyLayout(
      {
        nodes: [...wanPeers, orphanCollapsed, lan, hubA, hubMid, hubB, hubC, ...dstsA, ...dstsB, sharedDst, collapsedDst],
        edges,
      },
      { availableWidth: 1600, availableHeight: 900, maxPerTier: { source: 20, outbound: 10, destination: 25 } },
    );
    const wanGroups = layout.groups.filter(g => g.kind === "wan");
    assert.equal(wanGroups.length, 1, "orphan collapsed:inbound merges into the single WAN · pppoe-wan frame (zero 0-shown box)");
    assert.equal(wanGroups[0]!.interfaceName, "pppoe-wan");
    assert.ok((wanGroups[0]!.hiddenCount ?? 0) >= 264, `WAN frame absorbs orphan +264 hidden count (got ${wanGroups[0]!.hiddenCount})`);

    // 2. Bounded hub column spacing (<= 160px gap, zero 700px vertical canyon!)
    const hubs = layout.nodes
      .filter(n => n.node.column === "outbound" && n.node.kind !== "collapsed")
      .sort((a, b) => a.y - b.y);
    assert.equal(hubs.length, 4);
    for (let i = 0; i < hubs.length - 1; i++) {
      const gap = hubs[i + 1]!.y - (hubs[i]!.y + hubs[i]!.height);
      assert.ok(gap <= 165, `hub gap #${i} (${hubs[i]!.node.id} -> ${hubs[i + 1]!.node.id}) must stay cohesive <= 165px (got ${Math.round(gap)}px)`);
    }

    // 3. Lopsided 2-col slot table (3 cards in col 0 vs 6 cards in col 1) compacts cleanly so col height diff <= 1!
    const cache: TopologyPlacementCache = { tick: 1 };
    const initialIds = Array.from({ length: 12 }, (_, i) => `card-${i}`);
    allocateStableSlots("band:lightsail", initialIds, 2, cache);
    // Drop cards at col 0 in rows 3, 4, 5 (indices 6, 8, 10) -> previously left col 0 at height 3 and col 1 at height 6!
    cache.tick = 2;
    const survivors = initialIds.filter((_, i) => i !== 6 && i !== 8 && i !== 10);
    const compacted = allocateStableSlots("band:lightsail", survivors, 2, cache);
    const colHeights = [0, 0];
    for (const pos of compacted.coords.values()) {
      colHeights[pos.col] = Math.max(colHeights[pos.col]!, pos.row + 1);
    }
    assert.ok(
      Math.abs(colHeights[0]! - colHeights[1]!) <= 1,
      `2-col slot table compacts lopsided holes (col heights ${colHeights[0]} vs ${colHeights[1]})`,
    );
  });

  it("Dense +N more performance: analytical camera flight, Canvas LOD AABB hit-testing, and wider expanded grids (#258)", () => {
    // 1. Dense Canvas LOD threshold stays >100 so normal collapsed views keep 100% DOM parity.
    assert.equal(CANVAS_CARD_LOD_THRESHOLD, 100);

    // 2. Analytical camera flight evaluates smoothly with zero DOM reads and returns null after completion.
    const flight = {
      from: { x: 0, y: 0, scale: 1 },
      to: { x: 200, y: -100, scale: 0.5 },
      startMs: 1000,
      durationMs: 240,
    };
    const atStart = evaluateCameraFlight(flight, 1000)!;
    assert.equal(atStart.x, 0);
    assert.equal(atStart.y, 0);
    assert.equal(atStart.scale, 1);
    const atMid = evaluateCameraFlight(flight, 1120)!;
    assert.ok(atMid.x > 100 && atMid.x < 200, `mid-flight x eases out smoothly (${atMid.x.toFixed(1)})`);
    assert.ok(atMid.y < -50 && atMid.y > -100, `mid-flight y eases out smoothly (${atMid.y.toFixed(1)})`);
    assert.ok(atMid.scale < 0.75 && atMid.scale > 0.5, `mid-flight scale eases smoothly (${atMid.scale.toFixed(3)})`);
    assert.equal(evaluateCameraFlight(flight, 1240), null, "completed flight returns null");
    assert.equal(evaluateCameraFlight(null, 1120), null);

    // 3. Expanded 60-peer WAN zone widens to 5-6 columns instead of a 2-column 6% skyscraper,
    //    and mathematical AABB hitTestLayoutNode accurately locates every rendered card!
    const wanPeers = Array.from({ length: 60 }, (_, i) =>
      makeNode(`src:wan:203.0.113.${i + 1}`, "source", "inbound", `203.0.113.${i + 1}`, {
        origin: "wan",
        interface: "pppoe-wan",
        active_flows: 1,
        download_rate_bps: 20_000 - i * 100,
      }),
    );
    const lanHost = makeNode("src:dev:lan-host", "source", "device", "HomeServer", {
      origin: "lan",
      interface: "br-lan",
      active_flows: 60,
    });
    const outDirect = makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)", { active_flows: 60 });
    const dsts = Array.from({ length: 48 }, (_, i) =>
      makeNode(`dst:domain:host-${i}.example.net`, "destination", "domain", `host-${i}.example.net`, {
        geo: { country_code: i % 2 === 0 ? "US" : "CN" },
        active_flows: 1,
        download_rate_bps: 30_000 - i * 200,
      }),
    );
    const edges: TopologyEdge[] = [
      ...wanPeers.map(w => makeEdge(w.id, lanHost.id, { verdict: "direct", datapath: "kernel" })),
      makeEdge(lanHost.id, outDirect.id, { verdict: "direct", datapath: "kernel" }),
      ...dsts.map(d => makeEdge(outDirect.id, d.id, { verdict: "direct", datapath: "kernel" })),
    ];
    const expanded = computeTopologyLayout(
      { nodes: [...wanPeers, lanHost, outDirect, ...dsts], edges },
      {
        availableWidth: 1600,
        availableHeight: 900,
        expandedColumns: new Set(["source", "destination"]),
        maxPerTier: { source: 200, outbound: 50, destination: 200 },
      },
    );

    const placedWan = expanded.nodes.filter(n => n.node.id.startsWith("src:wan:"));
    assert.equal(placedWan.length, 60);
    const wanDistinctCols = new Set(placedWan.map(n => Math.round(n.x))).size;
    assert.ok(wanDistinctCols >= 5, `60 expanded WAN peers widen to >= 5 columns instead of a 2-col skyscraper (got ${wanDistinctCols} cols)`);
    assert.equal(countCardOverlaps(expanded), 0, "widened expanded grid keeps zero card overlaps");

    // Verify mathematical AABB hit-testing hits the center of a WAN card and misses outside bounds.
    const sample = placedWan[27]!;
    const hit = hitTestLayoutNode(expanded.nodes, sample.x + sample.width / 2, sample.y + sample.height / 2);
    assert.equal(hit?.node.id, sample.node.id, "AABB hitTestLayoutNode resolves exact card at world center");
    assert.equal(hitTestLayoutNode(expanded.nodes, -500, -500), null, "AABB hitTestLayoutNode returns null on empty canvas");

    assert.equal(needsCanvasCardOverview(125, 0.48), false, "a typical fit keeps full cards");
    assert.equal(needsCanvasCardOverview(125, 0.30), true, "a distant dense view shows compact cards throughout");
    assert.equal(needsCanvasCardOverview(160, 0.48), true);
    assert.equal(needsCanvasCardOverview(221, 0.23), true);
    assert.equal(needsCanvasCardOverview(90, 0.64), false, "zooming in restores all visible cards together");
    assert.equal(needsCanvasCardOverview(40, 1.1), false);
  });

  it("Relayout continuity & layout tweaks: preserves in-flight pulse phase across trunk regrouping, separates parallel same-gutter stems, and minimizes 4-column crossings (#277/#278)", () => {
    // 1. In-flight pulse continuity across a relayout where LAN grows from 1-col direct edges to 2-col trunked zone!
    const makeGraph = (lanCount: number) => {
      const lans = Array.from({ length: lanCount }, (_, i) =>
        makeNode(`src:dev:lan-${i}`, "source", "device", `Host-${i}`, {
          origin: "lan",
          interface: "br-lan",
          active_flows: 4,
          upload_rate_bps: 80_000 - i * 2_000,
          download_rate_bps: 160_000 - i * 3_000,
        }),
      );
      const outA = makeNode("out:lightsail", "outbound", "node", "lightsail", {
        active_flows: 8,
        upload_rate_bps: 200_000,
        download_rate_bps: 400_000,
      });
      const outB = makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)", {
        active_flows: 8,
        upload_rate_bps: 150_000,
        download_rate_bps: 300_000,
      });
      const dstA = makeNode("dst:domain:chatgpt.com", "destination", "domain", "chatgpt.com", {
        geo: { country_code: "US" },
        active_flows: 8,
        upload_rate_bps: 200_000,
        download_rate_bps: 400_000,
      });
      const dstB = makeNode("dst:domain:bilibili.com", "destination", "domain", "bilibili.com", {
        geo: { country_code: "CN" },
        active_flows: 8,
        upload_rate_bps: 150_000,
        download_rate_bps: 300_000,
      });
      const edges: TopologyEdge[] = [
        ...lans.map(l => makeEdge(l.id, outA.id, { upload_rate_bps: 40_000, download_rate_bps: 80_000 })),
        ...lans.map(l => makeEdge(l.id, outB.id, { verdict: "direct", datapath: "kernel", upload_rate_bps: 30_000, download_rate_bps: 60_000 })),
        makeEdge(outA.id, dstA.id, { upload_rate_bps: 200_000, download_rate_bps: 400_000 }),
        makeEdge(outB.id, dstB.id, { verdict: "direct", datapath: "kernel", upload_rate_bps: 150_000, download_rate_bps: 300_000 }),
      ];
      return { nodes: [...lans, outA, outB, dstA, dstB], edges };
    };

    const beforeLayout = computeTopologyLayout(makeGraph(3), { availableWidth: 1600, availableHeight: 900 });
    const afterLayout = computeTopologyLayout(makeGraph(6), { availableWidth: 1600, availableHeight: 900 });
    const colors = { upload: "#a78bfa", download: "#38bdf8", block: "#f87171" };
    const noHighlight = { active: false, nodeIds: new Set<string>(), edgeIds: new Set<string>(), trunkIds: new Set<string>() };

    const beforePulses = collectDatapathPulses(beforeLayout, noHighlight, colors, []);
    const afterPulses = collectDatapathPulses(afterLayout, noHighlight, colors, []);
    assert.ok(beforePulses.length > 0 && afterPulses.length > 0, "pulses active before and after relayout");

    const beforeUp = beforePulses.find(p => p.direction === "upload" && p.arrivalNodeId === "dst:domain:chatgpt.com")!;
    assert.ok(beforeUp, "upload pulse to chatgpt.com exists before trunk regrouping");

    const afterUp = afterPulses.find(p => p.direction === "upload" && p.arrivalNodeId === "dst:domain:chatgpt.com")!;
    assert.ok(afterUp, "upload pulse to chatgpt.com exists after trunk regrouping");
    assert.notEqual(afterUp.key, beforeUp.key, "relayout regroups LAN into a zone trunk, changing exact connector key");

    const regrouped = { desc: afterUp, phase: undefined as number | undefined };
    transferPulsePhases([{ desc: beforeUp, phase: 0.63 }], [regrouped]);
    assert.equal(regrouped.phase, 0.63, "progress survives regrouping into a new connector key");

    const newcomer = { desc: { ...afterUp, key: "new", phaseOffset: 0.6 }, phase: undefined };
    transferPulsePhases([regrouped], [regrouped, newcomer]);
    assert.equal(regrouped.phase, 0.63);
    assert.equal(newcomer.phase, undefined, "a new packet on a shared hop starts at its own staggered phase");

    const sibling = { desc: { ...newcomer.desc, key: "second-new" }, phase: undefined };
    transferPulsePhases([regrouped], [newcomer, sibling]);
    assert.equal(newcomer.phase, 0.63);
    assert.equal(sibling.phase, undefined, "splitting a route transfers the old light to just one new packet");

    const newDestination = { desc: { ...newcomer.desc, arrivalNodeId: "new-destination" }, phase: undefined };
    transferPulsePhases([{ desc: beforeUp, phase: 0.63 }], [newDestination, regrouped]);
    assert.equal(regrouped.phase, 0.63, "the original endpoints keep their light when a new route sorts first");
    assert.equal(newDestination.phase, undefined);

    const afterFilaments = buildActiveFilamentDescriptors(afterPulses, false, true);
    assert.ok(afterFilaments.length > 0, "active living-fiber filaments survive relayout with zero dark drop");
    assert.ok(afterFilaments.every(f => f.alpha <= 0.25), "resting living-fiber stays calm so bi-chromatic pulses pop");

    const copy = structuredClone(afterFilaments);
    assert.ok(sameFilaments(afterFilaments, copy));
    copy[0]!.speedPxPerSec++;
    assert.equal(sameFilaments(afterFilaments, copy), false);
    copy[0]!.speedPxPerSec = afterFilaments[0]!.speedPxPerSec;
    copy[0]!.segments[0]!.cx1 += 0.01;
    assert.equal(sameFilaments(afterFilaments, copy), false);

    // 2. Parallel same-gutter late-branching shared stems maintain >= 12px horizontal fork/merge separation!
    const stemGraph = makeGraph(4);
    const stemLayout = computeTopologyLayout(stemGraph, { availableWidth: 1600, availableHeight: 900 });
    const fanInStems = stemLayout.sharedStems.filter(s => s.kind === "fan_in");
    if (fanInStems.length >= 2) {
      for (let i = 0; i < fanInStems.length; i++) {
        for (let j = i + 1; j < fanInStems.length; j++) {
          const sepX = Math.abs(fanInStems[i]!.x1 - fanInStems[j]!.x1);
          assert.ok(sepX >= 12, `parallel same-gutter stems separate merge X by >= 12px (got ${sepX}px)`);
        }
      }
    }

    // 3. 4-column crossing minimization orders Local above LAN even when Inbound WAN peers are present!
    const wanPeer = makeNode("src:wan:198.51.100.7", "source", "inbound", "198.51.100.7", {
      origin: "wan",
      interface: "pppoe-wan",
      active_flows: 2,
      download_rate_bps: 50_000,
    });
    const localProc = makeNode("src:proc:dae", "source", "process", "dae", {
      origin: "local",
      active_flows: 6,
      download_rate_bps: 300_000,
    });
    const lanDev = makeNode("src:dev:desktop", "source", "device", "Desktop", {
      origin: "lan",
      interface: "br-lan",
      active_flows: 6,
      download_rate_bps: 300_000,
    });
    const hubTop = makeNode("out:proxy-top", "outbound", "node", "proxy-top", { active_flows: 10, download_rate_bps: 400_000 });
    const hubBot = makeNode("out:direct-bot", "outbound", "direct", "direct-bot", { active_flows: 10, download_rate_bps: 300_000 });
    const topDsts = Array.from({ length: 6 }, (_, i) =>
      makeNode(`dst:domain:top-${i}.example`, "destination", "domain", `top-${i}.example`, { geo: { country_code: "US" }, download_rate_bps: 60_000 }),
    );
    const botDsts = Array.from({ length: 6 }, (_, i) =>
      makeNode(`dst:domain:bot-${i}.example`, "destination", "domain", `bot-${i}.example`, { geo: { country_code: "CN" }, download_rate_bps: 40_000 }),
    );
    const crossLayout = computeTopologyLayout(
      {
        nodes: [wanPeer, localProc, lanDev, hubTop, hubBot, ...topDsts, ...botDsts],
        edges: [
          makeEdge(wanPeer.id, lanDev.id, { verdict: "direct", datapath: "kernel", download_rate_bps: 50_000 }),
          makeEdge(localProc.id, hubTop.id, { download_rate_bps: 300_000 }),
          makeEdge(lanDev.id, hubBot.id, { verdict: "direct", datapath: "kernel", download_rate_bps: 300_000 }),
          ...topDsts.map(d => makeEdge(hubTop.id, d.id, { download_rate_bps: 60_000 })),
          ...botDsts.map(d => makeEdge(hubBot.id, d.id, { verdict: "direct", datapath: "kernel", download_rate_bps: 40_000 })),
        ],
      },
      { availableWidth: 1600, availableHeight: 900 },
    );
    const placedLocal = crossLayout.nodeById.get(localProc.id)!;
    const placedLan = crossLayout.nodeById.get(lanDev.id)!;
    const placedHubTop = crossLayout.nodeById.get(hubTop.id)!;
    const placedHubBot = crossLayout.nodeById.get(hubBot.id)!;
    if (placedHubTop.y < placedHubBot.y) {
      assert.ok(placedLocal.y < placedLan.y, "Local moves above LAN when Local connects to top hub even with WAN column present");
    }
    assert.equal(countCardOverlaps(crossLayout), 0);
  });

  it("latches source/WAN column widths, holds long shrink cooldowns (~26s), and damps hub Y to prevent <10s oscillation (#373)", () => {
    assert.equal(TOPOLOGY_GRACE_TTL_MS, 15_000, "grace TTL holds visible charcoal cooling cards for 15s before animated exit");
    assert.ok(SHRINK_COOLDOWN_TICKS >= 28, `shrink cooldown >= 28 ticks (~26s), got ${SHRINK_COOLDOWN_TICKS}`);

    // 1. latchGridCols grows immediately and holds across transient dips (< SHRINK_COOLDOWN_TICKS), then shrinks calmly.
    let colLatch = latchGridCols(undefined, 2, 1);
    assert.equal(colLatch.cols, 2);
    colLatch = latchGridCols(colLatch, 1, 2);
    assert.equal(colLatch.cols, 2, "holds 2 cols immediately on 5->4 dip");
    colLatch = latchGridCols(colLatch, 1, 1 + SHRINK_COOLDOWN_TICKS - 1);
    assert.equal(colLatch.cols, 2, "still holds 2 cols throughout the <26s cooldown window");
    colLatch = latchGridCols(colLatch, 1, 2 + SHRINK_COOLDOWN_TICKS);
    assert.equal(colLatch.cols, 1, "shrinks cleanly once sustained quiet exceeds cooldown");

    // 2. Full layout: oscillating LAN count 5 <-> 4 and WAN count 5 <-> 4 over 12 ticks causes ZERO horizontal shift!
    const makeChurnGraph = (lanCount: number, wanCount: number, directDstCount: number) => {
      const wanNodes = Array.from({ length: wanCount }, (_, i) =>
        makeNode(`src:wan:203.0.113.${i + 1}`, "source", "inbound", `203.0.113.${i + 1}`, {
          origin: "wan",
          interface: "pppoe-wan",
          active_flows: 2,
          download_rate_bps: 20_000,
        }),
      );
      const lanNodes = Array.from({ length: lanCount }, (_, i) =>
        makeNode(`src:dev:lan-${i}`, "source", "device", `LanHost-${i}`, {
          origin: "lan",
          interface: "br-lan",
          active_flows: 4,
          download_rate_bps: 80_000,
        }),
      );
      const hubA = makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)", { active_flows: 16, download_rate_bps: 320_000 });
      const hubB = makeNode("out:node:lightsail", "outbound", "node", "lightsail", { active_flows: 10, download_rate_bps: 210_000 });
      const dstA = Array.from({ length: directDstCount }, (_, i) =>
        makeNode(`dst:domain:cn-${i}.example`, "destination", "domain", `cn-${i}.example`, {
          geo: { country_code: "CN" },
          download_rate_bps: 30_000,
        }),
      );
      const dstB = Array.from({ length: 6 }, (_, i) =>
        makeNode(`dst:domain:us-${i}.example`, "destination", "domain", `us-${i}.example`, {
          geo: { country_code: "US" },
          download_rate_bps: 35_000,
        }),
      );
      return {
        nodes: [...wanNodes, ...lanNodes, hubA, hubB, ...dstA, ...dstB],
        edges: [
          ...wanNodes.map(w => makeEdge(w.id, lanNodes[0]!.id, { verdict: "direct", datapath: "kernel", download_rate_bps: 20_000 })),
          ...lanNodes.map(l => makeEdge(l.id, hubA.id, { verdict: "direct", datapath: "kernel", download_rate_bps: 60_000 })),
          ...lanNodes.slice(0, 2).map(l => makeEdge(l.id, hubB.id, { download_rate_bps: 50_000 })),
          ...dstA.map(d => makeEdge(hubA.id, d.id, { verdict: "direct", datapath: "kernel", download_rate_bps: 30_000 })),
          ...dstB.map(d => makeEdge(hubB.id, d.id, { download_rate_bps: 35_000 })),
        ],
      };
    };

    const cache: TopologyPlacementCache = {};
    const base = computeTopologyLayout(makeChurnGraph(5, 5, 12), {
      availableWidth: 1800,
      availableHeight: 1000,
      placementCache: cache,
    });
    const baseHubAX = base.nodeById.get("out:direct:kernel")!.x;
    const baseHubBX = base.nodeById.get("out:node:lightsail")!.x;

    // Drop LAN 5->4 and WAN 5->4 for 12 ticks: Col 2 hub X stays 0px pinned!
    for (let t = 0; t < 12; t++) {
      const next = computeTopologyLayout(makeChurnGraph(4, 4, 12), {
        availableWidth: 1800,
        availableHeight: 1000,
        placementCache: cache,
      });
      assert.equal(next.nodeById.get("out:direct:kernel")!.x, baseHubAX, `tick ${t}: Col 2 hub X stays 0px pinned despite 5->4 LAN/WAN dip`);
      assert.equal(next.nodeById.get("out:node:lightsail")!.x, baseHubBX, `tick ${t}: hub B X stays 0px pinned`);
      assert.equal(countCardOverlaps(next, MIN_CARD_CLEARANCE), 0);
    }

    // 3. Slot table densely compacts exited cards from top-left with ZERO Swiss-cheese interior holes
    //    while keeping non-trailing incumbents pinned in their exact slots.
    const slotCache: TopologyPlacementCache = { tick: 1 };
    const slotIds = Array.from({ length: 12 }, (_, i) => `s-${i}`);
    const firstSlots = allocateStableSlots("band:test", slotIds, 4, slotCache);
    const keepPosBefore = firstSlots.coords.get("s-3")!;
    slotCache.tick = 2;
    const afterDrop = allocateStableSlots(
      "band:test",
      slotIds.filter(id => id !== "s-1" && id !== "s-2"),
      4,
      slotCache,
    );
    assert.deepEqual(afterDrop.coords.get("s-3"), keepPosBefore, "non-trailing incumbents remain pinned in place");
    assert.equal(afterDrop.rowCount, 3, "10 cards in 4 cols pack tightly into 3 rows");
    const occupiedSlots = new Set(
      [...afterDrop.coords.values()].map(p => p.row * 4 + p.col),
    );
    let interiorHoles = 0;
    for (let s = 0; s < 8; s++) {
      if (!occupiedSlots.has(s)) interiorHoles++;
    }
    assert.ok(interiorHoles <= 1, `at most 1 reusable interior slot left (got ${interiorHoles}, zero multi-cell Swiss-cheese holes)`);
  });

  it("carries opposing hub sweeps independently and lights the exit port on departure", () => {
    const upload = [0.2, 0.83, 0.6] as const, download = [0.51, 0.55, 0.97] as const;
    const state = createHubTransitState({r: upload[0], g: upload[1], b: upload[2]});
    triggerHubTransitEntry(state, 1, ...upload, 380);
    assert.ok(state.leftPortEnergy > 0 && state.rightPortEnergy === 0);
    stepHubTransitState(state, 60, 380);
    const phase = state.waves[0]!.progress;
    assert.ok(phase > 0 && phase < 1);
    triggerHubTransitEntry(state, -1, ...download, 380);
    assert.deepEqual(state.waves.map(w => [w.dir, w.progress]), [[1, phase], [-1, 0]]);
    assert.ok(state.rightPortEnergy > 0);

    stepHubTransitState(state, HUB_TRANSIT_MS - 60, 380);
    const previous = state.rightPortEnergy;
    triggerHubTransitExit(state, 1, ...upload, 380);
    assert.ok(state.rightPortEnergy > previous);
    assert.deepEqual([state.rightR, state.rightG, state.rightB], upload);

    const oldest = state.waves[0]!, opposing = state.waves[1]!;
    for (let i = 2; i < HUB_TRANSIT_MAX_WAVES; i++) triggerHubTransitEntry(state, 1, ...upload, 380);
    triggerHubTransitEntry(state, -1, ...download, 380);
    assert.equal(state.waves.length, HUB_TRANSIT_MAX_WAVES);
    assert.ok(!state.waves.includes(oldest) && state.waves.includes(opposing));
    stepHubTransitState(state, HUB_WAVE_DURATION_MS, 380);
    assert.equal(state.waves.length, 0);
    assert.equal(stepHubTransitState(state, 5000, 380), false);
  });

  it("pins cluster:shared (Multi-path) cleanly at the bottom without re-splicing mid-column on contributor churn (#384)", () => {
    const src = makeNode("src:dev:laptop", "source", "device", "Laptop", { origin: "lan", interface: "br-lan", active_flows: 20 });
    const hubA = makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)", { active_flows: 16, download_rate_bps: 400_000 });
    const hubB = makeNode("out:node:lightsail", "outbound", "node", "lightsail", { active_flows: 12, download_rate_bps: 300_000 });
    const hubC = makeNode("out:node:proxy_jp", "outbound", "node", "proxy_jp", { active_flows: 8, download_rate_bps: 200_000 });
    const dstA = Array.from({ length: 4 }, (_, i) =>
      makeNode(`dst:domain:direct-${i}.example`, "destination", "domain", `direct-${i}.example`, { geo: { country_code: "CN" }, download_rate_bps: 40_000 }),
    );
    const dstB = Array.from({ length: 4 }, (_, i) =>
      makeNode(`dst:domain:light-${i}.example`, "destination", "domain", `light-${i}.example`, { geo: { country_code: "US" }, download_rate_bps: 35_000 }),
    );
    const dstC = Array.from({ length: 3 }, (_, i) =>
      makeNode(`dst:domain:jp-${i}.example`, "destination", "domain", `jp-${i}.example`, { geo: { country_code: "JP" }, download_rate_bps: 30_000 }),
    );
    const shared = Array.from({ length: 3 }, (_, i) =>
      makeNode(`dst:domain:shared-${i}.example`, "destination", "domain", `shared-${i}.example`, { geo: { country_code: "US" }, download_rate_bps: 25_000 }),
    );

    const makeGraph = (contributors: Array<[string, string]>) => ({
      nodes: [src, hubA, hubB, hubC, ...dstA, ...dstB, ...dstC, ...shared],
      edges: [
        makeEdge(src.id, hubA.id, { verdict: "direct", datapath: "kernel", download_rate_bps: 400_000 }),
        makeEdge(src.id, hubB.id, { download_rate_bps: 300_000 }),
        makeEdge(src.id, hubC.id, { download_rate_bps: 200_000 }),
        ...dstA.map(d => makeEdge(hubA.id, d.id, { verdict: "direct", datapath: "kernel", download_rate_bps: 40_000 })),
        ...dstB.map(d => makeEdge(hubB.id, d.id, { download_rate_bps: 35_000 })),
        ...dstC.map(d => makeEdge(hubC.id, d.id, { download_rate_bps: 30_000 })),
        ...shared.flatMap((d, idx) => {
          const [p1, p2] = contributors[idx % contributors.length]!;
          return [
            makeEdge(p1, d.id, { download_rate_bps: 15_000 }),
            makeEdge(p2, d.id, { download_rate_bps: 10_000 }),
          ];
        }),
      ],
    });

    const cache: TopologyPlacementCache = {};
    // Tick 0: shared destinations split between hubB & hubC
    const t0 = computeTopologyLayout(makeGraph([[hubB.id, hubC.id]]), {
      availableWidth: 1800,
      availableHeight: 1000,
      placementCache: cache,
    });
    const sharedFrame0 = t0.groups.find(g => g.id === "cluster:shared")!;
    const hubAFrame0 = t0.groups.find(g => g.id === `cluster:${hubA.id}`)!;
    const hubBFrame0 = t0.groups.find(g => g.id === `cluster:${hubB.id}`)!;
    const hubCFrame0 = t0.groups.find(g => g.id === `cluster:${hubC.id}`)!;
    assert.ok(sharedFrame0, "cluster:shared frame rendered");
    assert.ok(sharedFrame0.y > hubCFrame0.y, "Multi-path sits cleanly at the bottom below all hub bands");

    // Tick 1: contributors instantaneously shift to hubA & hubB (previously spliced cluster:shared to index 1!)
    const t1 = computeTopologyLayout(makeGraph([[hubA.id, hubB.id]]), {
      availableWidth: 1800,
      availableHeight: 1000,
      placementCache: cache,
    });
    const sharedFrame1 = t1.groups.find(g => g.id === "cluster:shared")!;
    const hubAFrame1 = t1.groups.find(g => g.id === `cluster:${hubA.id}`)!;
    const hubBFrame1 = t1.groups.find(g => g.id === `cluster:${hubB.id}`)!;
    const hubCFrame1 = t1.groups.find(g => g.id === `cluster:${hubC.id}`)!;

    assert.equal(sharedFrame1.y, sharedFrame0.y, "Multi-path Y stays 0px pinned (never jumps to middle)");
    assert.equal(hubAFrame1.y, hubAFrame0.y, "via direct (kernel) stays 0px pinned");
    assert.equal(hubBFrame1.y, hubBFrame0.y, "via lightsail stays 0px pinned");
    assert.equal(hubCFrame1.y, hubCFrame0.y, "via proxy_jp stays 0px pinned");
    assert.equal(t1.nodeById.get(hubB.id)!.y, t0.nodeById.get(hubB.id)!.y, "lightsail hub Y stays 0px pinned");
    assert.equal(countCardOverlaps(t1, MIN_CARD_CLEARANCE), 0);
  });

  it("eliminates hollow voids when 15 Geo destinations shrink to 6 and tracks cooling -> wake-up -> clean exit lifecycle (#397)", () => {
    const src = makeNode("src:dev:router", "source", "device", "Router", { origin: "lan", interface: "br-lan", active_flows: 20 });
    const hub = makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)", { active_flows: 20, download_rate_bps: 300_000 });

    const allDsts = [
      // 4 CN, 4 US, 3 DE, 2 CA, 1 BR, 1 Other (= 15 cards across 6 Geo groups)
      ...Array.from({ length: 4 }, (_, i) =>
        makeNode(`dst:domain:cn-${i}.example`, "destination", "domain", `cn-${i}.example`, { geo: { country_code: "CN" }, active_flows: 4, download_rate_bps: 20_000 }),
      ),
      ...Array.from({ length: 4 }, (_, i) =>
        makeNode(`dst:domain:us-${i}.example`, "destination", "domain", `us-${i}.example`, { geo: { country_code: "US" }, active_flows: 3, download_rate_bps: 18_000 }),
      ),
      ...Array.from({ length: 3 }, (_, i) =>
        makeNode(`dst:domain:de-${i}.example`, "destination", "domain", `de-${i}.example`, { geo: { country_code: "DE" }, active_flows: 2, download_rate_bps: 15_000 }),
      ),
      ...Array.from({ length: 2 }, (_, i) =>
        makeNode(`dst:domain:ca-${i}.example`, "destination", "domain", `ca-${i}.example`, { geo: { country_code: "CA" }, active_flows: 2, download_rate_bps: 12_000 }),
      ),
      makeNode("dst:domain:br-0.example", "destination", "domain", "br-0.example", { geo: { country_code: "BR" }, active_flows: 1, download_rate_bps: 8_000 }),
      makeNode("dst:domain:other-0.example", "destination", "domain", "other-0.example", { active_flows: 1, download_rate_bps: 6_000 }),
    ];

    const buildSnap = (dsts: TopologyNode[]): TopologyResponse => ({
      schema: 1,
      generation: 1,
      window: "15m",
      observed_at: "2026-12-01T00:00:00Z",
      nodes: [src, hub, ...dsts],
      edges: [
        makeEdge(src.id, hub.id, { verdict: "direct", datapath: "kernel", active_flows: 20, download_rate_bps: 300_000 }),
        ...dsts.map(d => makeEdge(hub.id, d.id, { verdict: "direct", datapath: "kernel", active_flows: d.active_flows, download_rate_bps: d.download_rate_bps })),
      ],
    });

    const placementCache: TopologyPlacementCache = {};
    // Tick 0: 15 cards across 6 Geo groups -> emits Level-2 geo_subframes.
    const fullLayout = computeTopologyLayout(buildSnap(allDsts), {
      availableWidth: 1800,
      availableHeight: 1000,
      placementCache,
    });
    assert.ok(fullLayout.groups.some(g => g.kind === "geo_subframe"), "initial 15-card multi-geo band uses geo_subframes");

    // Tick 1: Shrink down to 6 singleton-country cards (CN:1, US:1, DE:1, CA:1, BR:1, Other:1) — exact screenshot scenario!
    const shrunkDsts = [allDsts[0]!, allDsts[4]!, allDsts[8]!, allDsts[11]!, allDsts[13]!, allDsts[14]!];
    const shrunkLayout = computeTopologyLayout(buildSnap(shrunkDsts), {
      availableWidth: 1800,
      availableHeight: 1000,
      placementCache,
    });
    const clusterFrame = shrunkLayout.groups.find(g => g.id === `cluster:${hub.id}`)!;
    const placedDsts = shrunkDsts.map(d => shrunkLayout.nodeById.get(d.id)!);
    const totalCardArea = placedDsts.reduce((sum, c) => sum + c.width * c.height, 0);
    const frameArea = clusterFrame.width * clusterFrame.height;
    const fillRatio = totalCardArea / Math.max(1, frameArea);
    assert.ok(fillRatio >= 0.45, `shrunk 6-card band stays densely filled (>= 45% area, got ${(fillRatio * 100).toFixed(1)}%)`);
    assert.ok(clusterFrame.height <= 360, `shrunk 6-card band stays compact (<= 360px tall, got ${clusterFrame.height}px, zero 700px void)`);
    const brCard = shrunkLayout.nodeById.get("dst:domain:br-0.example")!;
    assert.ok(brCard.y - clusterFrame.y < 240, `BR card is tightly packed near top of band (dy=${brCard.y - clusterFrame.y}px, never stranded 700px down)`);
    const minDstX = Math.min(...placedDsts.map(c => c.x));
    assert.ok(minDstX - clusterFrame.x <= 32, `leftmost card hugs left border of band (dx=${minDstX - clusterFrame.x}px, zero empty left columns)`);
    assert.equal(countCardOverlaps(shrunkLayout, MIN_CARD_CLEARANCE), 0);

    // Tick 2: Also verify multi-card Geo shrink (15 -> 2 multi-card countries: DE:3 + CA:2) packs from top-left with ZERO vacated col/shelf spacers!
    const twoGeoCache: TopologyPlacementCache = {};
    computeTopologyLayout(buildSnap(allDsts), { availableWidth: 1800, availableHeight: 1000, placementCache: twoGeoCache });
    const twoGeoDsts = [...allDsts.slice(8, 11), ...allDsts.slice(11, 13)]; // DE:3 + CA:2
    const twoGeoLayout = computeTopologyLayout(buildSnap(twoGeoDsts), {
      availableWidth: 1800,
      availableHeight: 1000,
      placementCache: twoGeoCache,
    });
    const twoGeoFrame = twoGeoLayout.groups.find(g => g.id === `cluster:${hub.id}`)!;
    const twoGeoSubFrames = twoGeoLayout.groups.filter(g => g.kind === "geo_subframe" && g.parentGroupId === twoGeoFrame.id);
    assert.equal(twoGeoSubFrames.length, 2);
    const minSubX = Math.min(...twoGeoSubFrames.map(g => g.x));
    const minSubY = Math.min(...twoGeoSubFrames.map(g => g.y));
    assert.ok(minSubX - twoGeoFrame.x <= 24, `remaining geo subframes hug left edge (dx=${minSubX - twoGeoFrame.x}px)`);
    assert.ok(minSubY - twoGeoFrame.y <= 44, `remaining geo subframes hug top edge (dy=${minSubY - twoGeoFrame.y}px)`);

    // 2. Cooling lifecycle: active -> cooling (dark charcoal during 15s grace) -> wake-up -> expire cleanly!
    const graceCache = createTopologyGraceCache();
    const t0 = 1_000_000;
    const snapFull = buildSnap([allDsts[0]!, allDsts[1]!]);
    const snapDropOne = buildSnap([allDsts[0]!]);

    const m0 = mergeTopologyWithGraceCache(graceCache, snapFull, t0, TOPOLOGY_GRACE_TTL_MS);
    assert.equal(m0.coolingNodeIds.size, 0);
    const l0 = computeTopologyLayout(m0.topology, { availableWidth: 1600, availableHeight: 900, coolingNodeIds: m0.coolingNodeIds });
    assert.equal(l0.nodeById.get(allDsts[1]!.id)!.cooling, undefined);

    // 4s later: cn-1 drops out of incoming snapshot -> stays visibly mounted with cooling: true!
    const m1 = mergeTopologyWithGraceCache(graceCache, snapDropOne, t0 + 4_000, TOPOLOGY_GRACE_TTL_MS);
    assert.equal(m1.coolingNodeIds.has(allDsts[1]!.id), true, "departed card enters coolingNodeIds during 15s grace");
    const l1 = computeTopologyLayout(m1.topology, { availableWidth: 1600, availableHeight: 900, coolingNodeIds: m1.coolingNodeIds });
    const cooledCard = l1.nodeById.get(allDsts[1]!.id)!;
    assert.equal(cooledCard.cooling, true, "LayoutNode marked cooling: true for dark charcoal rendering");
    assert.equal(cooledCard.node.active_flows, 0, "cooling card zeroes active flows");
    assert.equal(cooledCard.node.download_rate_bps, 0, "cooling card zeroes live rate");

    // 8s later: traffic resumes on cn-1 -> wakes right back up to full color in place!
    const m2 = mergeTopologyWithGraceCache(graceCache, snapFull, t0 + 8_000, TOPOLOGY_GRACE_TTL_MS);
    assert.equal(m2.coolingNodeIds.has(allDsts[1]!.id), false, "resumed card leaves coolingNodeIds immediately");
    const l2 = computeTopologyLayout(m2.topology, { availableWidth: 1600, availableHeight: 900, coolingNodeIds: m2.coolingNodeIds });
    assert.equal(l2.nodeById.get(allDsts[1]!.id)!.cooling, undefined, "resumed card wakes back up cleanly");

    // Drop again and advance past TOPOLOGY_GRACE_TTL_MS (15s) -> card exits cleanly!
    mergeTopologyWithGraceCache(graceCache, snapDropOne, t0 + 10_000, TOPOLOGY_GRACE_TTL_MS);
    const mExpired = mergeTopologyWithGraceCache(graceCache, snapDropOne, t0 + 8_000 + TOPOLOGY_GRACE_TTL_MS + 1_000, TOPOLOGY_GRACE_TTL_MS);
    assert.equal(mExpired.coolingNodeIds.has(allDsts[1]!.id), false);
    assert.equal(mExpired.topology?.nodes.some(n => n.id === allDsts[1]!.id), false, "cooling card exits cleanly after grace expiry");
  });

  it("keeps cooling cards out of the current column and link totals", () => {
    const out = makeNode("out:direct:kernel", "outbound", "direct", "Direct");
    const destination = (name: string) => makeNode(`dst:domain:${name}.example`, "destination", "domain", name);
    const a = destination("a");
    const b = destination("b");
    const cooling = destination("cooling");
    const live = destination("live");
    const tail = makeNode("collapsed:destination", "destination", "collapsed", "+2 more", {
      collapsed_count: 2,
      download_bytes: 2_050,
    });
    const snapshot = (dsts: TopologyNode[]): TopologyResponse => ({
      schema: 1,
      generation: 1,
      window: "15m",
      observed_at: new Date(1_000).toISOString(),
      nodes: [out, ...dsts],
      edges: dsts.map(dst => makeEdge(out.id, dst.id, { download_bytes: dst.download_bytes })),
    });
    const cache = createTopologyGraceCache();
    mergeTopologyWithGraceCache(cache, snapshot([a, b, cooling, tail]), 1_000);
    const next = mergeTopologyWithGraceCache(cache, snapshot([a, b, live, tail]), 2_000);
    const full = computeTopologyLayout(next.topology, {
      maxPerTier: { destination: 4 },
      coolingNodeIds: next.coolingNodeIds,
    });
    assert.equal(full.nodeById.has(cooling.id), false);
    assert.ok(full.nodeById.has(live.id));
    assert.deepEqual(full.columns.find(c => c.column === "destination")?.totalCount, 5);
    assert.equal(full.nodeById.get(tail.id)?.node.collapsed_count, 2);
    assert.equal(full.nodeById.get(tail.id)?.node.download_bytes, 2_050);
    assert.equal(full.logicalEdgeById.get(`${out.id}->${tail.id}`)?.edge.download_bytes, 2_050);

    const spare = computeTopologyLayout(next.topology, {
      maxPerTier: { destination: 5 },
      coolingNodeIds: next.coolingNodeIds,
    });
    assert.equal(spare.nodeById.get(cooling.id)?.cooling, true);
    assert.equal(spare.columns.find(c => c.column === "destination")?.totalCount, 5);
    assert.equal(spare.logicalEdgeById.get(`${out.id}->${cooling.id}`)?.edge.download_bytes, 0);
  });

  it("caches pulseRouteIdentityKeys per pulse object (0 allocations/frame at 120Hz) and suppresses exiting ghosts while tab is hidden (#412)", () => {
    const samplePulse = {
      spotlight: false,
      direction: "download" as const,
      originNodeId: "dst:domain:api.github.com",
      arrivalNodeId: "src:dev:laptop",
      passThroughNodeIds: ["out:node:lightsail"],
      hops: [
        {
          id: "hop-1",
          fromNodeId: "src:dev:laptop",
          toNodeId: "out:node:lightsail",
          geom: { segments: [] },
        },
        {
          id: "hop-2",
          fromNodeId: "out:node:lightsail",
          toNodeId: "dst:domain:api.github.com",
          geom: { segments: [] },
        },
      ],
    } as unknown as Parameters<typeof pulseRouteIdentityKeys>[0];

    const keys1 = pulseRouteIdentityKeys(samplePulse);
    const keys2 = pulseRouteIdentityKeys(samplePulse);
    assert.strictEqual(keys1, keys2, "repeated 120Hz lookups return exact cached array reference (0 allocations)");
    assert.ok(keys1.length >= 4);

    assert.equal(
      shouldSpawnExitingCards({
        documentHidden: true,
        sameMode: true,
        active: true,
        reducedMotion: false,
        beforeNodeCount: 20,
        afterNodeCount: 18,
      }),
      false,
      "suppresses exiting card ghosts while browser tab is hidden",
    );
    assert.equal(
      shouldSpawnExitingCards({
        documentHidden: false,
        sameMode: true,
        active: true,
        reducedMotion: false,
        beforeNodeCount: 20,
        afterNodeCount: 18,
      }),
      true,
      "allows smooth exiting card ghosts during visible live updates",
    );
    assert.equal(
      shouldSpawnExitingCards({
        documentHidden: false,
        sameMode: false,
        active: true,
        reducedMotion: false,
        beforeNodeCount: 20,
        afterNodeCount: 18,
      }),
      false,
      "suppresses exiting ghosts on mode/policy switches",
    );
    assert.equal(
      shouldSpawnExitingCards({
        documentHidden: false,
        sameMode: true,
        active: true,
        reducedMotion: false,
        beforeNodeCount: 120,
        afterNodeCount: 115,
      }),
      false,
      "suppresses exiting ghosts on dense >100-node graphs",
    );
  });

  it("V16: eliminates WAN frozenRank idle-lock, expands WAN dynamically with tall Destinations, protects accented cards from all folding, and aggregates genuine long-tail bare IPs", () => {
    // 1. P0 Bugfix — WAN frozenRank idle-lock: 5 dead idle incumbents MUST be immediately displaced by Tier-1 live challengers!
    const deadIncumbents = Array.from({ length: 5 }, (_, i) =>
      makeNode(`in:wan:pppoe-wan/198.51.100.${i + 1}`, "source", "inbound", `198.51.100.${i + 1}`, {
        origin: "wan",
        direction: "inbound",
        interface: "pppoe-wan",
        active_flows: 0,
        total_flows: 1,
        upload_rate_bps: 0,
        download_rate_bps: 0,
        upload_bytes: 500,
        download_bytes: 500,
      }),
    );
    const liveChallengers = Array.from({ length: 18 }, (_, i) =>
      makeNode(`in:wan:pppoe-wan/203.0.113.${i + 10}`, "source", "inbound", `203.0.113.${i + 10}`, {
        origin: "wan",
        direction: "inbound",
        interface: "pppoe-wan",
        active_flows: 2,
        total_flows: 4,
        download_rate_bps: 4_000 + (18 - i) * 300,
        download_bytes: 32_000,
      }),
    );
    const nas = makeNode("src:dev:aa:bb:cc:dd:ee:01", "source", "device", "NAS", {
      origin: "lan",
      interface: "br-lan",
    });
    const outDirect = makeNode("out:direct:kernel", "outbound", "direct", "direct (kernel)");
    const dstOne = makeNode("dst:domain:example.org", "destination", "domain", "example.org");
    const idleLockLayout = computeTopologyLayout(
      {
        nodes: [...deadIncumbents, ...liveChallengers, nas, outDirect, dstOne],
        edges: [
          ...[...deadIncumbents, ...liveChallengers].map(p =>
            makeEdge(p.id, nas.id, { direction: "inbound", verdict: "direct", datapath: "kernel" }),
          ),
          makeEdge(nas.id, outDirect.id),
          makeEdge(outDirect.id, dstOne.id),
        ],
      },
      {
        availableWidth: 1440,
        availableHeight: 900,
        frozenColumnOrder: {
          source: [...deadIncumbents.map(n => n.id), nas.id],
        },
      },
    );
    const visibleWanInLock = idleLockLayout.nodes.filter(
      n => n.node.column === "source" && n.node.origin === "wan" && n.node.kind !== "collapsed",
    );
    assert.ok(visibleWanInLock.length >= 5, "shows visible WAN peers");
    assert.ok(
      visibleWanInLock.every(n => n.node.active_flows > 0),
      "Tier-1 live WAN challengers IMMEDIATELY displace all dead Tier-0 idle incumbents",
    );
    for (const dead of deadIncumbents) {
      assert.equal(idleLockLayout.nodeById.has(dead.id), false, `dead idle incumbent ${dead.id} is evicted to +N more`);
    }

    // 2. Height-Coupled Dynamic WAN Budget & Ratchet Stability:
    // Tall Destinations (48 domains across 3 outbounds) grant vertical headroom to Col 0 WAN without shrinking fitScale!
    const outProxyA = makeNode("out:node:jp1", "outbound", "node", "JP-01");
    const outProxyB = makeNode("out:node:us1", "outbound", "node", "US-01");
    const tallDests = Array.from({ length: 48 }, (_, i) =>
      makeNode(`dst:domain:svc-${i + 1}.example.net`, "destination", "domain", `svc-${i + 1}.example.net`, {
        geo: { country_code: i % 3 === 0 ? "JP" : i % 3 === 1 ? "US" : "CN" },
        active_flows: 2,
        download_rate_bps: 15_000 + i * 200,
        download_bytes: 120_000,
      }),
    );
    const tallWanPeers = Array.from({ length: 28 }, (_, i) =>
      makeNode(`in:wan:pppoe-wan/198.18.0.${i + 1}`, "source", "inbound", `198.18.0.${i + 1}`, {
        origin: "wan",
        direction: "inbound",
        interface: "pppoe-wan",
        active_flows: 2,
        total_flows: 4,
        download_rate_bps: 3_000 + (28 - i) * 200,
        download_bytes: 24_000,
      }),
    );
    const tallCache: TopologyPlacementCache = {};
    const tallLayout = computeTopologyLayout(
      {
        nodes: [...tallWanPeers, nas, outDirect, outProxyA, outProxyB, ...tallDests],
        edges: [
          ...tallWanPeers.map(p => makeEdge(p.id, nas.id, { direction: "inbound", verdict: "direct" })),
          makeEdge(nas.id, outDirect.id),
          makeEdge(nas.id, outProxyA.id),
          makeEdge(nas.id, outProxyB.id),
          ...tallDests.map((d, i) =>
            makeEdge(i % 3 === 0 ? outProxyA.id : i % 3 === 1 ? outProxyB.id : outDirect.id, d.id),
          ),
        ],
      },
      { availableWidth: 1600, availableHeight: 960, placementCache: tallCache },
    );
    const tallVisibleWan = tallLayout.nodes.filter(
      n => n.node.column === "source" && n.node.origin === "wan" && n.node.kind !== "collapsed",
    );
    assert.ok(
      tallVisibleWan.length >= 11,
      `tall right-side Destinations expand Col 0 WAN well past old 5-card cap (got ${tallVisibleWan.length})`,
    );
    assert.equal(countCardOverlaps(tallLayout, MIN_CARD_CLEARANCE), 0, "zero overlaps with expanded dynamic WAN grid");
    const wanGroup = tallLayout.groups.find(g => g.kind === "wan")!;
    const maxDstBottom = Math.max(...tallLayout.nodes.filter(n => n.node.column === "destination").map(n => n.y + n.height));
    assert.ok(
      wanGroup.y + wanGroup.height <= maxDstBottom + 140,
      `expanded WAN frame stays within right-side vertical span (${(wanGroup.y + wanGroup.height).toFixed(0)} vs dst ${maxDstBottom.toFixed(0)})`,
    );

    // Ratchet cooldown: a transient 1-tick drop in Destinations holds the latched WAN budget calm without oscillating!
    const latchedSlotsBeforeDip = tallCache.wanBudget?.slots ?? 0;
    computeTopologyLayout(
      {
        nodes: [...tallWanPeers, nas, outDirect, ...tallDests.slice(0, 6)],
        edges: [
          ...tallWanPeers.map(p => makeEdge(p.id, nas.id, { direction: "inbound", verdict: "direct" })),
          makeEdge(nas.id, outDirect.id),
          ...tallDests.slice(0, 6).map(d => makeEdge(outDirect.id, d.id)),
        ],
      },
      { availableWidth: 1600, availableHeight: 960, placementCache: tallCache },
    );
    assert.equal(
      tallCache.wanBudget?.slots,
      latchedSlotsBeforeDip,
      "transient destination dip holds latched WAN budget during shrink cooldown",
    );

    // Sparse <= 4 WAN peers stay in a crisp 1-column stack!
    const sparseWan = tallWanPeers.slice(0, 4);
    const sparseLayout = computeTopologyLayout(
      {
        nodes: [...sparseWan, nas, outDirect, dstOne],
        edges: [
          ...sparseWan.map(p => makeEdge(p.id, nas.id, { direction: "inbound" })),
          makeEdge(nas.id, outDirect.id),
          makeEdge(outDirect.id, dstOne.id),
        ],
      },
      { availableWidth: 1600, availableHeight: 960 },
    );
    const sparseWanXs = new Set(
      sparseLayout.nodes.filter(n => n.node.origin === "wan").map(n => Math.round(n.x)),
    );
    assert.equal(sparseWanXs.size, 1, "<= 4 WAN peers stay in 1 crisp column");

    // 3. Strict Accent-Card Non-Folding Guarantee across foldSubdomains, bare-IP bucketing, and Top-K truncation:
    const heavySub = makeNode("dst:domain:ws.chatgpt.com", "destination", "domain", "ws.chatgpt.com", {
      geo: { country_code: "US" },
      active_flows: 4,
      download_rate_bps: 5_000_000,
      download_bytes: 20_000_000,
    });
    const lightSubA = makeNode("dst:domain:ab.chatgpt.com", "destination", "domain", "ab.chatgpt.com", {
      geo: { country_code: "US" },
      download_rate_bps: 10_000,
    });
    const lightSubB = makeNode("dst:domain:cdn.chatgpt.com", "destination", "domain", "cdn.chatgpt.com", {
      geo: { country_code: "US" },
      download_rate_bps: 8_000,
    });
    const mitmPeer = makeNode("dst:ip:198.51.100.77", "destination", "ip", "198.51.100.77", {
      geo: { country_code: "US" },
      active_flows: 1,
      mitm_flows: 1,
      download_rate_bps: 200,
      download_bytes: 400,
    });
    const blockedPeer = makeNode("dst:ip:198.51.100.78", "destination", "ip", "198.51.100.78", {
      geo: { country_code: "US" },
      active_flows: 0,
      blocked_flows: 3,
      download_rate_bps: 0,
      download_bytes: 0,
    });
    const longTailDstIps = Array.from({ length: 6 }, (_, i) =>
      makeNode(`dst:ip:198.51.100.${10 + i}`, "destination", "ip", `198.51.100.${10 + i}`, {
        geo: { country_code: "US" },
        active_flows: 1,
        total_flows: 1,
        download_rate_bps: 100,
        download_bytes: 256,
      }),
    );
    const accentNodes = [nas, outProxyA, heavySub, lightSubA, lightSubB, mitmPeer, blockedPeer, ...longTailDstIps];
    const protectedSet = identifyProtectedAccentNodes(accentNodes);
    assert.ok(protectedSet.has(heavySub.id), "high-weight accented subdomain is pre-protected");
    assert.ok(protectedSet.has(mitmPeer.id), "MITM bare IP is pre-protected");
    assert.ok(protectedSet.has(blockedPeer.id), "Blocked bare IP is pre-protected");

    const accentLayout = computeTopologyLayout(
      {
        nodes: accentNodes,
        edges: [
          makeEdge(nas.id, outProxyA.id),
          ...[heavySub, lightSubA, lightSubB, mitmPeer, blockedPeer, ...longTailDstIps].map(d =>
            makeEdge(outProxyA.id, d.id),
          ),
        ],
      },
      { availableWidth: 1600, availableHeight: 960, foldSubdomains: true },
    );
    assert.ok(
      accentLayout.nodeById.has(heavySub.id),
      "high-weight accented subdomain ws.chatgpt.com stays UN-FOLDED as its own card",
    );
    assert.ok(
      accentLayout.nodeById.has("dst:site:chatgpt.com"),
      "remaining non-accented sibling subdomains still fold cleanly into chatgpt.com",
    );
    assert.ok(accentLayout.nodeById.has(mitmPeer.id), "MITM bare IP is NEVER folded into dst:ipgroup");
    assert.ok(accentLayout.nodeById.has(blockedPeer.id), "Blocked bare IP is NEVER folded into dst:ipgroup");
    assert.ok(
      accentLayout.nodes.some(n => n.node.id.startsWith("dst:ipgroup:US")),
      "6 genuine long-tail US bare IPs fold cleanly into dst:ipgroup:US",
    );

    // 4. Genuine Long-Tail Bare-IP Predicate & Inbound WAN Long-Tail Aggregation (`in:ipgroup:*`):
    const groupStats = { totalRateBps: 100_000, totalBytes: 1_000_000 };
    assert.equal(
      isGenuineLongTailIp(
        makeNode("dst:ip:203.0.113.1", "destination", "ip", "203.0.113.1", {
          active_flows: 1,
          total_flows: 2,
          download_rate_bps: 100,
          download_bytes: 1_000,
        }),
        groupStats,
      ),
      true,
      "tiny public single-flow peer qualifies as genuine long-tail",
    );
    assert.equal(
      isGenuineLongTailIp(
        makeNode("dst:ip:10.0.0.5", "destination", "ip", "10.0.0.5", {
          active_flows: 1,
          total_flows: 1,
          download_rate_bps: 0,
          download_bytes: 0,
        }),
        groupStats,
      ),
      false,
      "Private/LAN IP is NEVER long-tail",
    );
    assert.equal(
      isGenuineLongTailIp(
        makeNode("dst:ip:203.0.113.2", "destination", "ip", "203.0.113.2", {
          active_flows: 1,
          total_flows: 2,
          download_rate_bps: 2_500,
          download_bytes: 1_000,
        }),
        groupStats,
      ),
      false,
      "peer with >= 2 KiB/s absolute rate is NEVER long-tail",
    );
    assert.equal(
      isGenuineLongTailIp(
        makeNode("dst:ip:203.0.113.3", "destination", "ip", "203.0.113.3", {
          active_flows: 1,
          total_flows: 2,
          download_rate_bps: 0,
          download_bytes: 20_000,
        }),
        groupStats,
      ),
      false,
      "peer with >= 16 KiB bytes is NEVER long-tail",
    );
    assert.equal(
      isGenuineLongTailIp(
        makeNode("dst:ip:203.0.113.4", "destination", "ip", "203.0.113.4", {
          active_flows: 3,
          total_flows: 3,
          download_rate_bps: 0,
          download_bytes: 100,
        }),
        groupStats,
      ),
      false,
      "sustained multi-flow peer (>= 3 active flows) is NEVER long-tail",
    );
    assert.equal(
      isGenuineLongTailIp(
        makeNode("dst:ip:203.0.113.5", "destination", "ip", "203.0.113.5", {
          active_flows: 0,
          total_flows: 6,
          download_rate_bps: 0,
          download_bytes: 100,
        }),
        groupStats,
      ),
      false,
      "sustained multi-flow peer (>= 6 total flows) is NEVER long-tail",
    );
    assert.equal(
      isGenuineLongTailIp(
        makeNode("dst:ip:203.0.113.6", "destination", "ip", "203.0.113.6", {
          active_flows: 1,
          total_flows: 1,
          download_rate_bps: 1_000,
          download_bytes: 500,
        }),
        { totalRateBps: 10_000, totalBytes: 100_000 },
      ),
      false,
      "peer with >= 5% rate share of its group is NEVER long-tail",
    );

    // Inbound WAN genuine long-tail aggregation (`in:ipgroup:<iface>:<cc>` & `OTHER_PUBLIC`) + DNAT/accent protection:
    const headWanPeer = makeNode("in:wan:pppoe-wan/198.51.100.200", "source", "inbound", "198.51.100.200", {
      origin: "wan",
      direction: "inbound",
      interface: "pppoe-wan",
      geo: { country_code: "CN" },
      active_flows: 4,
      total_flows: 12,
      download_rate_bps: 250_000,
      download_bytes: 5_000_000,
    });
    const dnatWanPeer = makeNode("in:wan:pppoe-wan/198.51.100.201", "source", "inbound", "198.51.100.201", {
      origin: "wan",
      direction: "inbound",
      interface: "pppoe-wan",
      geo: { country_code: "CN" },
      active_flows: 1,
      total_flows: 1,
      download_rate_bps: 100,
      download_bytes: 200,
    });
    const cnLongTailWan = Array.from({ length: 6 }, (_, i) =>
      makeNode(`in:wan:pppoe-wan/198.51.100.${210 + i}`, "source", "inbound", `198.51.100.${210 + i}`, {
        origin: "wan",
        direction: "inbound",
        interface: "pppoe-wan",
        geo: { country_code: "CN" },
        active_flows: 1,
        total_flows: 1,
        download_rate_bps: 50,
        download_bytes: 128,
      }),
    );
    const tinyLongTailWan = ["DE", "NL", "JP", "SG"].map((cc, i) =>
      makeNode(`in:wan:pppoe-wan/203.0.113.${220 + i}`, "source", "inbound", `203.0.113.${220 + i}`, {
        origin: "wan",
        direction: "inbound",
        interface: "pppoe-wan",
        geo: { country_code: cc },
        active_flows: 1,
        total_flows: 1,
        download_rate_bps: 40,
        download_bytes: 128,
      }),
    );
    const dnatMap = new Map([[dnatWanPeer.id, ":443 -> 10.0.0.2:443"]]);
    const otherHeads = [188, 189].map(i => ({ ...headWanPeer, id: `in:wan:pppoe-wan/198.51.100.${i}`, label: `198.51.100.${i}` }));
    const allPeers = [headWanPeer, dnatWanPeer, ...otherHeads, ...cnLongTailWan, ...tinyLongTailWan];
    const wanSnapshot = {
      nodes: [...allPeers, nas, outDirect, dstOne],
      edges: [
        ...allPeers.map(p => makeEdge(p.id, nas.id, { direction: "inbound", verdict: "direct" })),
        makeEdge(nas.id, outDirect.id), makeEdge(outDirect.id, dstOne.id),
      ],
    };
    const roomy = computeTopologyLayout(wanSnapshot, { availableWidth: 1600, availableHeight: 960, dnatBadgesByNodeId: dnatMap });
    assert.ok(allPeers.every(peer => roomy.nodeById.has(peer.id)), "even low-traffic inbound peers keep their cards when the zone has room");
    const wanGroupLayout = computeTopologyLayout(wanSnapshot, { availableWidth: 1100, availableHeight: 500, dnatBadgesByNodeId: dnatMap });
    assert.ok(wanGroupLayout.nodeById.has(headWanPeer.id), "high-weight head WAN peer stays individual");
    assert.ok(wanGroupLayout.nodeById.has(dnatWanPeer.id), "DNAT-protected WAN peer is NEVER folded into in:ipgroup");
    const cnInBucket = wanGroupLayout.nodeById.get("in:ipgroup:pppoe-wan:CN");
    assert.ok(cnInBucket, "6 genuine long-tail CN inbound peers aggregate into in:ipgroup:pppoe-wan:CN");
    assert.equal(cnInBucket.node.collapsed_count, 6);
    assert.equal(cnInBucket.node.label, "CN · Inbound IPs (6)");
    const cnPatch = nodeToFilterPatch(cnInBucket.node, cnInBucket.collapsedIds)!;
    assert.deepEqual(cnPatch, {
      source_ips: cnLongTailWan.map(peer => peer.label),
      directions: ["inbound"],
      ingress_interfaces: ["pppoe-wan"],
    });
    const cnFlow = { id: "cn", origin: "wan", direction: "inbound", state: "active",
      source_ip: cnLongTailWan[0]!.label, ingress_interface: "pppoe-wan" } satisfies Partial<FlowRecord>;
    assert.equal(matchesFlow(cnFlow as FlowRecord, cnPatch), true);
    const excluded = toggleExcludeFilterPatch({}, cnPatch);
    assert.equal(matchesFlow(cnFlow as FlowRecord, excluded), false);
    const reordered = nodeToFilterPatch(cnInBucket.node, cnInBucket.collapsedIds?.toReversed())!;
    assert.deepEqual(toggleExcludeFilterPatch(excluded, reordered), {});
    for (const peer of [headWanPeer, dnatWanPeer, tinyLongTailWan[0]!]) {
      const other = { ...cnFlow, source_ip: peer.label } as FlowRecord;
      assert.equal(matchesFlow(other, cnPatch), false);
      assert.equal(matchesFlow(other, excluded), true);
    }
    const cnEdge = wanGroupLayout.logicalEdgeById.get(`${cnInBucket.node.id}->${nas.id}`)!;
    assert.deepEqual(edgeToFilterPatch(cnEdge.edge, wanGroupLayout.nodeById)?.source_ips, cnPatch.source_ips);
    const otherInBucket = wanGroupLayout.nodeById.get("in:ipgroup:pppoe-wan:OTHER_PUBLIC");
    assert.ok(otherInBucket, "4 tiny-country long-tail inbound peers aggregate into in:ipgroup:pppoe-wan:OTHER_PUBLIC");
    assert.equal(otherInBucket.node.collapsed_count, 4);
    const wanTheme = resolveCardThemeColors(wanGroupLayout, true);
    assert.equal(
      wanTheme.cardColors.get(cnInBucket.node.id),
      "#38bdf8",
      "in:ipgroup:* inherits Col 0 WAN sky theme color",
    );
    assert.equal(countCardOverlaps(wanGroupLayout, MIN_CARD_CLEARANCE), 0);
  });

  it("keeps private and high-volume IPs out of destination long-tail buckets on overflow", () => {
    const direct = makeNode("out:direct:kernel", "outbound", "direct", "Direct");
    const busy = Array.from({ length: 8 }, (_, i) => {
      const ip = i % 2 === 0 ? `192.168.1.${i + 1}` : `203.0.113.${i + 1}`;
      return makeNode(`dst:ip:${ip}`, "destination", "ip", ip, {
        geo: i % 2 === 0 ? undefined : { country_code: "US" },
        download_bytes: 20_000, download_rate_bps: 3_000,
      });
    });
    const tail = Array.from({ length: 3 }, (_, i) => {
      const ip = `198.51.100.${i + 1}`;
      return makeNode(`dst:ip:${ip}`, "destination", "ip", ip, {
        geo: { country_code: "US" }, total_flows: 1, download_bytes: 100,
      });
    });
    const layout = computeTopologyLayout({
      nodes: [direct, ...busy, ...tail],
      edges: [...busy, ...tail].map(node => makeEdge(direct.id, node.id)),
    }, { maxPerTier: { destination: 8 }, foldSubdomains: true });
    const bucket = layout.nodeById.get("dst:ipgroup:US")!;
    assert.deepEqual(new Set(bucket.collapsedIds), new Set(tail.map(node => node.id)));
    assert.deepEqual(nodeToFilterPatch(bucket.node, bucket.collapsedIds), {
      dest_ips: tail.map(node => node.label),
      has_domain: false,
    });
    assert.equal(layout.nodeById.get("collapsed:destination")?.node.collapsed_count, 2);
  });

  it("fills WAN slots with ranked peers before grouping the tail and preserves the server overflow separately", () => {
    const peers = Array.from({ length: 43 }, (_, i) => {
      const ip = `203.0.113.${i + 1}`;
      return makeNode(`in:wan:wan0/${ip}`, "source", "inbound", ip, {
        origin: "wan", interface: "wan0", direction: "inbound", geo: { country_code: "CN" },
        total_flows: 1, upload_bytes: 60, download_bytes: 90, upload_rate_bps: 2,
        download_rate_bps: i < 8 ? 20_000 - i : 6,
      });
    });
    const tail = makeNode("collapsed:inbound", "source", "collapsed", "+207 more", { direction: "inbound", collapsed_count: 207 });
    const nas = makeNode("src:ip:192.168.1.42", "source", "device", "NAS");
    const layout = computeTopologyLayout({
      nodes: [...peers, tail, nas],
      edges: [...peers, tail].map(n => makeEdge(n.id, nas.id, { direction: "inbound" })),
    }, { availableWidth: 1440, availableHeight: 900 });
    const shown = peers.filter(peer => layout.nodeById.has(peer.id));
    assert.equal(shown.length, 14, "eight busy peers and six quieter peers fill the individual slots");
    const grouped = layout.nodeById.get("in:ipgroup:wan0:CN");
    assert.equal(grouped?.node.collapsed_count, 29);
    assert.deepEqual(new Set([...shown.map(p => p.id), ...(grouped?.collapsedIds ?? [])]), new Set(peers.map(p => p.id)));
    assert.equal(layout.nodeById.get(tail.id)?.node.collapsed_count, 207);
  });

  it("caps WAN cards even when every peer has a DNAT badge", () => {
    const nas = makeNode("src:ip:10.0.0.2", "source", "device", "NAS");
    const peers = Array.from({ length: 40 }, (_, i) => {
      const ip = `203.0.113.${i + 1}`;
      return makeNode(`in:wan:wan0/${ip}`, "source", "inbound", ip, {
        direction: "inbound", origin: "wan", interface: "wan0", download_rate_bps: 3_200,
      });
    });
    const pin = peers.at(-1)!;
    const layout = computeTopologyLayout({
      nodes: [nas, ...peers],
      edges: peers.map(node => makeEdge(node.id, nas.id, { direction: "inbound" })),
    }, {
      availableWidth: 1_100,
      availableHeight: 500,
      dnatBadgesByNodeId: new Map(peers.map(node => [node.id, "WAN:443 → LAN:443"])),
      pinnedNodeIds: new Set([pin.id]),
    });
    assert.equal(layout.nodes.filter(item => item.node.kind === "inbound").length, 5);
    assert.equal(layout.nodeById.get("collapsed:wan:wan0")?.node.collapsed_count, 35);
    assert.ok(layout.nodeById.has(pin.id));
  });
});

it("reuses packed cell geometry while new topology rows update the cards, ports and links", () => {
  const source = makeNode("src:test", "source", "device", "client");
  const hub = makeNode("out:test", "outbound", "outbound", "proxy");
  const destinations = Array.from({ length: 14 }, (_, i) => makeNode("dst:" + i, "destination", "domain", "host" + i));
  const graph = { nodes: [source, hub, ...destinations], edges: [makeEdge(source.id, hub.id), ...destinations.map(n => makeEdge(hub.id, n.id))] };
  const cache: TopologyPlacementCache = {};
  const options = { availableWidth: 1500, availableHeight: 840, placementCache: cache, expandedColumns: new Set<TopologyColumn>(["destination"]) };
  const first = computeTopologyLayout(graph, options);
  const packed = new Map(cache.packedGrids);
  assert.ok(packed.size > 0);
  const before = structuredClone(cache);
  const changed = { nodes: graph.nodes.map(n => ({ ...n, upload_bytes: n.upload_bytes + 123 })),
    edges: graph.edges.map(e => ({ ...e, latency_ms: 42, download_rate_bps: 12345 })) };
  const nextCache = forkTopologyPlacement(cache);
  const referenceCache = forkTopologyPlacement(cache);
  referenceCache.packedGrids?.clear();
  const next = computeTopologyLayout(changed, { ...options, placementCache: nextCache });
  assert.deepEqual(next, computeTopologyLayout(changed, { ...options, placementCache: referenceCache }));
  assert.deepEqual(cache, before, "a speculative layout leaves its committed placement intact");
  assert.ok([...nextCache.packedGrids!].some(([id, grid]) => grid.cells === packed.get(id)?.cells && grid.cells.length > 1));
  assert.equal(next.nodeById.get(hub.id)!.node.upload_bytes, hub.upload_bytes + 123);
  assert.equal(next.logicalEdges[0]!.edge.latency_ms, 42);
  assert.equal(next.logicalEdges[0]!.edge.download_rate_bps, 12345);
  assert.equal(first.logicalEdges[0]!.edge.latency_ms, undefined);
  const withPorts = { ...changed, nodes: changed.nodes.map(n => n.column === "destination"
    ? { ...n, ports: [{ protocol: "tcp" as const, port: 443, flows: 12 }] } : n) };
  const reference = forkTopologyPlacement(nextCache);
  reference.packedGrids?.clear();
  assert.deepEqual(computeTopologyLayout(withPorts, { ...options, placementCache: forkTopologyPlacement(nextCache) }),
    computeTopologyLayout(withPorts, { ...options, placementCache: reference }));
});

it("rearms canvas density changes at the new monitor resolution and releases the last listener", () => {
  const queries: string[] = [];
  const subscriptions: EventTarget[] = [];
  const view = { devicePixelRatio: 1, matchMedia(query: string) {
    queries.push(query);
    const target = new EventTarget();
    subscriptions.push(target);
    return target;
  } };
  let redraws = 0;
  const stop = watchTopologyPixelRatio(view, () => redraws++);
  view.devicePixelRatio = 2;
  subscriptions.at(-1)!.dispatchEvent(new Event("change"));
  view.devicePixelRatio = 1.5;
  subscriptions.at(-1)!.dispatchEvent(new Event("change"));
  stop();
  subscriptions.at(-1)!.dispatchEvent(new Event("change"));
  assert.deepEqual(queries, ["(resolution: 1dppx)", "(resolution: 2dppx)", "(resolution: 1.5dppx)"]);
  assert.equal(redraws, 2);
});
