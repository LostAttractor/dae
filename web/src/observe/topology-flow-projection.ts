import { flowDestinationId, flowDomainLabel, flowSourceId, topologyIdentityKey } from "./topology-flow-identity.ts";
import {
  flowIngressInterface,
  hasInboundDnat,
  isActiveFlow,
  isForwardedInbound,
  isInboundFlow,
  type FlowRecord,
  type ObserveTimeWindow,
  type TopologyEdge,
  type TopologyNode,
  type TopologyPort,
  type TopologyResponse,
} from "./types.ts";
import { isMITMFlow } from "./filter.ts";
import { mergeTag, mergeStringLists } from "./topology-layout-metrics.ts";

function sameFlowRoute(a: FlowRecord, b: FlowRecord, showPolicy: boolean) {
  return a === b || (a.direction === b.direction && a.mac === b.mac && a.source_ip === b.source_ip && a.origin === b.origin &&
    (!isInboundFlow(a) || (flowIngressInterface(a) === flowIngressInterface(b) && hasInboundDnat(a) === hasInboundDnat(b) &&
      isForwardedInbound(a) === isForwardedInbound(b) && a.egress_interface === b.egress_interface)) &&
    a.process_name === b.process_name && a.dest_ip === b.dest_ip && a.domain === b.domain &&
    a.sni === b.sni && a.dest_geo?.country_code === b.dest_geo?.country_code &&
    a.node_id === b.node_id && a.node_name === b.node_name && a.outbound === b.outbound &&
    a.verdict === b.verdict && a.datapath === b.datapath && isMITMFlow(a) === isMITMFlow(b) &&
    (!showPolicy || (a.reason === b.reason && a.rule?.expression === b.rule?.expression &&
      a.rule?.policy === b.rule?.policy && a.rule?.rule_id === b.rule?.rule_id && a.rule?.generation === b.rule?.generation)));
}

function inferL7FromPort(port: number, protocol: "tcp" | "udp", explicit?: string): string | undefined {
  if (explicit) return explicit;
  if (port === 443) return protocol === "udp" ? "quic" : "https";
  if (port === 80) return "http";
  if (port === 53) return "dns";
  if (port === 853) return "dot";
  if (port === 22) return "ssh";
  return undefined;
}

/** Mirror control/observe_topology.go hasTopologyMITMUpstreamOutbound. */
export function hasTopologyMITMUpstreamOutbound(flow: FlowRecord): boolean {
  if (flow.node_id || flow.node_name) return true;
  const ob = (flow.outbound ?? "").trim();
  if (ob && ob.toLowerCase() !== "mitm") return true;
  return flow.verdict === "direct" || flow.verdict === "block";
}

export function topologyPolicyIdentity(flow: FlowRecord): Pick<TopologyNode, "id" | "column" | "kind" | "label" | "sublabel" | "rule" | "direction"> {
  if (isInboundFlow(flow)) {
    const dnat = hasInboundDnat(flow);
    return {
      id: dnat ? "pol:inbound:dnat" : "pol:inbound:local",
      column: "policy",
      kind: "policy",
      direction: "inbound",
      label: dnat ? "DNAT" : "inbound",
      sublabel: dnat && flow.nat_dest_port ? `:${flow.nat_dest_port}` : flowIngressInterface(flow) || undefined,
    };
  }
  const recorded = flow.rule;
  if (recorded?.expression || recorded?.policy) {
    const policy = recorded.policy ?? "";
    const generation = recorded.generation ? `:g:${recorded.generation}` : "";
    const rule = { generation: recorded.generation, policy };
    if (recorded.expression) {
      const id = recorded.rule_id
        ? `pol:rule:${policy}:${recorded.rule_id}`
        : `pol:expr:${policy}:${recorded.expression}`;
      return {
        id: id + generation, column: "policy", kind: "rule",
        label: recorded.expression, sublabel: recorded.policy,
        rule: recorded.rule_id ? { ...rule, id: recorded.rule_id } : { ...rule, expression: recorded.expression },
      };
    }
    return { id: `pol:policy:${policy}${generation}`, column: "policy", kind: "policy", label: policy, rule };
  }
  const reason = flow.reason || "default";
  return { id: `pol:reason:${reason}`, column: "policy", kind: "policy", label: reason };
}

function topologyDirectOutboundID(flow: FlowRecord): string {
  if (isMITMFlow(flow) && flow.outbound?.trim().toLowerCase() === "direct") return "out:direct:mitm";
  return flow.datapath === "userspace" || flow.datapath === "mitm"
    ? "out:direct:userspace"
    : "out:direct:kernel";
}

export function topologyOutboundIdentity(flow: FlowRecord): Pick<TopologyNode, "id" | "kind" | "column" | "label" | "sublabel" | "geo"> {
  const outbound = flow.outbound?.trim() ?? "";
  if (flow.verdict !== "direct" && flow.verdict !== "block") {
    if (flow.node_id || flow.node_name) {
      return {
        id: `out:node:${flow.node_id || flow.node_name}`, column: "outbound", kind: "node",
        label: flow.node_name || flow.node_id!, sublabel: outbound, geo: flow.node_geo,
      };
    }
    if (outbound && !["direct", "block"].includes(outbound.toLowerCase())) {
      return { id: `out:group:${outbound.toLowerCase()}`, column: "outbound", kind: "outbound", label: outbound };
    }
  }
  if (flow.verdict === "block" || (flow.verdict !== "direct" && outbound.toLowerCase() === "block")) {
    return { id: "out:block", column: "outbound", kind: "block", label: "block" };
  }
  const id = topologyDirectOutboundID(flow);
  const [label, sublabel] = id === "out:direct:mitm" ? ["direct (MITM)", "MITM upstream"]
    : id === "out:direct:userspace" ? ["direct (userspace)", "userspace"]
    : ["direct (kernel)", "eBPF fast path"];
  return { id, column: "outbound", kind: "direct", label, sublabel };
}

/**
 * Fallback client-side 4-tier topology synthesis from live flows when no
 * server topology snapshot has arrived yet (populates `origin`, node `ports`, edge `ports`, `tags`, `rules`).
 */
export function deriveTopologyFromFlows(
  flows: readonly FlowRecord[],
  window: ObserveTimeWindow,
  generation = 0,
  memberships?: Map<string, ProjectionMembership>,
): TopologyResponse {
  const nodes = new Map<string, TopologyNode>();
  const edges = new Map<string, TopologyEdge>();
  const contractedEdges = new Map<string, TopologyEdge>();
  const nodePortAgg = new Map<string, Map<string, TopologyPort>>();
  const edgePortAgg = new Map<string, Map<string, TopologyPort>>();
  const tagAgg = new Map<string, Set<string>>();
  let membership: ProjectionMembership | undefined;

  const addTag = (nodeId: string, tag: string) => {
    const clean = tag.trim();
    if (!clean) return;
    let set = tagAgg.get(nodeId);
    if (!set) {
      set = new Set();
      tagAgg.set(nodeId, set);
    }
    if (set.size < 6) set.add(clean);
  };

  const addPortToAgg = (
    agg: Map<string, Map<string, TopologyPort>>,
    ownerId: string,
    port: number,
    protocol: "tcp" | "udp",
    l7: string | undefined,
    active: boolean,
  ) => {
    if (!port) return;
    let map = agg.get(ownerId);
    if (!map) {
      map = new Map();
      agg.set(ownerId, map);
    }
    const resolvedL7 = inferL7FromPort(port, protocol, l7);
    const key = `${protocol}:${port}:${resolvedL7 || ""}`;
    const existing = map.get(key);
    if (!existing) {
      map.set(key, {
        port,
        protocol,
        ...(resolvedL7 ? { l7: resolvedL7 } : {}),
        flows: 1,
        active_flows: active ? 1 : 0,
      });
    } else {
      existing.flows += 1;
      if (active) existing.active_flows = (existing.active_flows || 0) + 1;
    }
  };

  const ensureNode = (
    seed: Omit<
      TopologyNode,
      "active_flows" | "total_flows" | "upload_bytes" | "download_bytes" | "upload_rate_bps" | "download_rate_bps"
    >,
  ): TopologyNode => {
    const existing = nodes.get(seed.id);
    if (existing) {
      if (!existing.geo && seed.geo) existing.geo = seed.geo;
      if (!existing.sublabel && seed.sublabel) existing.sublabel = seed.sublabel;
      if (!existing.origin && seed.origin) existing.origin = seed.origin;
      if (!existing.interface && seed.interface) existing.interface = seed.interface;
      if (!existing.bridge_port && seed.bridge_port) existing.bridge_port = seed.bridge_port;
      if (!existing.bridge_vlan && seed.bridge_vlan) existing.bridge_vlan = seed.bridge_vlan;
      if (seed.direction) {
        existing.direction = mergeTag(existing.direction, seed.direction) as TopologyNode["direction"];
      }
      return existing;
    }
    const created: TopologyNode = {
      ...seed,
      active_flows: 0,
      total_flows: 0,
      blocked_flows: 0,
      mitm_flows: 0,
      upload_bytes: 0,
      download_bytes: 0,
      upload_rate_bps: 0,
      download_rate_bps: 0,
    };
    nodes.set(seed.id, created);
    return created;
  };

  const addFlowToNode = (node: TopologyNode, flow: FlowRecord, active: boolean) => {
    membership?.targets.push(node);
    node.total_flows += 1;
    if (active) node.active_flows += 1;
    if (flow.verdict === "block") node.blocked_flows = (node.blocked_flows || 0) + 1;
    if (isMITMFlow(flow)) node.mitm_flows = (node.mitm_flows || 0) + 1;
    node.upload_bytes += flow.upload_bytes || 0;
    node.download_bytes += flow.download_bytes || 0;
    node.upload_rate_bps += flow.upload_rate_bps || 0;
    node.download_rate_bps += flow.download_rate_bps || 0;
  };

  const addEdge = (src: string, dst: string, flow: FlowRecord, active: boolean, graph = edges) => {
    const id = `${src}->${dst}`;
    let edge = graph.get(id);
    const ruleExpr = flow.rule?.expression;
    if (!edge) {
      edge = {
        id,
        source: src,
        target: dst,
        direction: isInboundFlow(flow) ? "inbound" : "outbound",
        verdict: flow.verdict,
        datapath: flow.datapath,
        active_flows: 0,
        total_flows: 0,
        blocked_flows: 0,
        mitm_flows: 0,
        upload_bytes: 0,
        download_bytes: 0,
        upload_rate_bps: 0,
        download_rate_bps: 0,
        ...(ruleExpr ? { rules: [ruleExpr] } : {}),
      };
      graph.set(id, edge);
    } else {
      edge.verdict = mergeTag(edge.verdict, flow.verdict) as TopologyEdge["verdict"];
      edge.datapath = mergeTag(edge.datapath, flow.datapath) as TopologyEdge["datapath"];
      if (ruleExpr) edge.rules = mergeStringLists(edge.rules, [ruleExpr]);
    }
    membership?.targets.push(edge);
    edge.total_flows += 1;
    if (active) edge.active_flows += 1;
    if (flow.verdict === "block") edge.blocked_flows = (edge.blocked_flows || 0) + 1;
    if (isMITMFlow(flow)) edge.mitm_flows = (edge.mitm_flows || 0) + 1;
    edge.upload_bytes += flow.upload_bytes || 0;
    edge.download_bytes += flow.download_bytes || 0;
    edge.upload_rate_bps += flow.upload_rate_bps || 0;
    edge.download_rate_bps += flow.download_rate_bps || 0;
    if (flow.dest_port && (flow.protocol === "tcp" || flow.protocol === "udp")) {
      addPortToAgg(edgePortAgg, id, flow.dest_port, flow.protocol, flow.l7_protocol, active);
    }
  };

  for (const flow of flows) {
    if (memberships) {
      membership = { flow, targets: [] };
      memberships.set(flow.id, membership);
    }
    const active = isActiveFlow(flow);
    if (isInboundFlow(flow)) {
      const ingress = flowIngressInterface(flow);
      const egress = flow.egress_interface?.trim();
      const city = flow.dest_geo?.city?.trim();
      const cc = flow.dest_geo?.country_code?.trim().toUpperCase();
      const peerSub = city && cc ? `${city}, ${cc}` : city || cc || undefined;
      const src = ensureNode({
        id: flowSourceId(flow),
        column: "source",
        kind: "inbound",
        origin: "wan",
        direction: "inbound",
        interface: ingress || undefined,
        label: flow.source_ip?.trim() || "unknown",
        sublabel: peerSub,
        geo: flow.dest_geo,
      });
      // Reuse the EXACT canonical Col 1 internal LAN/Local node (ZERO duplicate internal cards!)
      const dst = isForwardedInbound(flow)
        ? ensureNode({
            id: flowDestinationId(flow),
            column: "source",
            kind: "device",
            origin: "lan",
            direction: "inbound",
            label: flow.hostname?.trim() || flow.mac?.toLowerCase() || flow.dest_ip?.trim() || "LAN",
            sublabel: flow.hostname?.trim()
              ? flow.mac?.toLowerCase() || flow.dest_ip?.trim()
              : flow.mac
                ? flow.dest_ip?.trim()
                : undefined,
            interface: egress || undefined,
            bridge_port: flow.bridge_port?.trim() || undefined,
            bridge_vlan: flow.bridge_vlan || undefined,
          })
        : flow.process_name?.trim()
          ? ensureNode({
              id: flowDestinationId(flow),
              column: "source",
              kind: "process",
              origin: "local",
              direction: "inbound",
              label: flow.process_name.trim(),
              sublabel: flow.dest_ip?.trim() || undefined,
            })
          : ensureNode({
              id: flowDestinationId(flow),
              column: "source",
              kind: "local",
              origin: "local",
              direction: "inbound",
              label: flow.dest_ip?.trim() || "router",
              sublabel: flow.dest_ip?.trim() ? "router" : undefined,
            });
      if (flow.dest_port && (flow.protocol === "tcp" || flow.protocol === "udp")) {
        addPortToAgg(nodePortAgg, src.id, flow.dest_port, flow.protocol, flow.l7_protocol, active);
        addPortToAgg(nodePortAgg, dst.id, flow.dest_port, flow.protocol, flow.l7_protocol, active);
      }
      addFlowToNode(src, flow, active);
      addFlowToNode(dst, flow, active);
      // Direct edge in BOTH `edges` and `contractedEdges` (matches control/observe_topology.go!)
      addEdge(src.id, dst.id, flow, active);
      addEdge(src.id, dst.id, flow, active, contractedEdges);
      continue;
    }

    const resolvedOrigin: TopologyNode["origin"] =
      flow.origin === "local" || flow.origin === "daemon"
        ? flow.origin
        : flow.mac
          ? "lan"
          : flow.process_name
            ? "local"
            : "lan";

    const src =
      flow.process_name && (flow.origin === "local" || flow.origin === "daemon" || !flow.mac)
        ? ensureNode({
            id: flowSourceId(flow),
            column: "source",
            kind: "process",
            origin: resolvedOrigin,
            direction: "outbound",
            interface: flowIngressInterface(flow) || undefined,
            label: flow.process_name,
            sublabel: flow.source_ip,
          })
        : flow.mac
          ? ensureNode({
              id: flowSourceId(flow),
              column: "source",
              kind: "device",
              origin: resolvedOrigin,
              direction: "outbound",
              interface: flowIngressInterface(flow) || undefined,
              bridge_port: flow.bridge_port?.trim() || undefined,
              bridge_vlan: flow.bridge_vlan || undefined,
              label: flow.hostname || flow.mac.toLowerCase(),
              sublabel: flow.hostname ? flow.source_ip || flow.mac.toLowerCase() : flow.source_ip,
            })
          : ensureNode({
              id: flowSourceId(flow),
              column: "source",
              kind: "device",
              origin: resolvedOrigin,
              direction: "outbound",
              interface: flowIngressInterface(flow) || undefined,
              bridge_port: flow.bridge_port?.trim() || undefined,
              bridge_vlan: flow.bridge_vlan || undefined,
              label: flow.source_ip || "unknown",
            });

    if (flow.client_sets?.length) {
      for (const s of flow.client_sets) addTag(src.id, `set: ${s}`);
    }

    const pol = ensureNode(topologyPolicyIdentity(flow));

    const isMitmFlow = isMITMFlow(flow);
    const hasUpstreamOutbound = !isMitmFlow || hasTopologyMITMUpstreamOutbound(flow);

    const out = hasUpstreamOutbound ? ensureNode(topologyOutboundIdentity(flow)) : null;
    if (out && flow.datapath) addTag(out.id, `datapath: ${flow.datapath}`);

    const domainLabel = flowDomainLabel(flow);
    const destinationId = flowDestinationId(flow);
    const dst = domainLabel
      ? ensureNode({
          id: destinationId,
          column: "destination",
          kind: "domain",
          label: domainLabel,
          sublabel: flow.dest_geo?.country_code || flow.dest_ip,
          geo: flow.dest_geo,
        })
      : flow.dest_ip
        ? ensureNode({
            id: destinationId,
            column: "destination",
            kind: "ip",
            label: flow.dest_ip,
            sublabel: flow.dest_geo?.country_code,
            geo: flow.dest_geo,
          })
        : flow.dest_geo?.country_code
          ? ensureNode({
              id: destinationId,
              column: "destination",
              kind: "country",
              label: flow.dest_geo.country_name || flow.dest_geo.country_code.toUpperCase(),
              sublabel: flow.dest_geo.country_code.toUpperCase(),
              geo: flow.dest_geo,
            })
          : ensureNode({
              id: destinationId,
              column: "destination",
              kind: "ip",
              label: "unknown",
              geo: flow.dest_geo,
            });

    if (flow.dest_port && (flow.protocol === "tcp" || flow.protocol === "udp")) {
      addPortToAgg(nodePortAgg, dst.id, flow.dest_port, flow.protocol, flow.l7_protocol, active);
    }
    if (flow.rule?.expression) addTag(dst.id, `rule: ${flow.rule.expression}`);

    addFlowToNode(src, flow, active);
    addFlowToNode(pol, flow, active);
    if (out) addFlowToNode(out, flow, active);
    addFlowToNode(dst, flow, active);

    addEdge(src.id, pol.id, flow, active);
    if (isMitmFlow) {
      const mitm = ensureNode({
        id: "mitm:gateway",
        column: "mitm",
        kind: "mitm",
        label: "MITM",
        sublabel: "L7 & Plugins",
      });
      addFlowToNode(mitm, flow, active);
      if (flow.dest_port && (flow.protocol === "tcp" || flow.protocol === "udp")) {
        addPortToAgg(nodePortAgg, mitm.id, flow.dest_port, flow.protocol, flow.l7_protocol, active);
      }
      if (flow.rule?.expression) addTag(mitm.id, `rule: ${flow.rule.expression}`);
      addEdge(pol.id, mitm.id, flow, active);
      addEdge(src.id, mitm.id, flow, active, contractedEdges);
      if (out) {
        addEdge(mitm.id, out.id, flow, active);
        addEdge(out.id, dst.id, flow, active);
      } else {
        // Local MITM flows wire directly `Policy -> mitm:gateway -> Destination` (no synthetic out:mitm:local!).
        addEdge(mitm.id, dst.id, flow, active);
      }
    } else if (out) {
      addEdge(pol.id, out.id, flow, active);
      addEdge(src.id, out.id, flow, active, contractedEdges);
      addEdge(out.id, dst.id, flow, active);
    }
  }

  for (const [id, node] of nodes) {
    const pMap = nodePortAgg.get(id);
    if (pMap?.size) {
      node.ports = [...pMap.values()]
        .sort((a, b) => (b.active_flows || 0) - (a.active_flows || 0) || b.flows - a.flows || a.port - b.port)
        .slice(0, 4);
    }
    const tSet = tagAgg.get(id);
    if (tSet?.size) {
      node.tags = [...tSet];
    }
  }

  for (const edge of [...edges.values(), ...contractedEdges.values()]) {
    const pMap = edgePortAgg.get(edge.id);
    if (pMap?.size) {
      edge.ports = [...pMap.values()]
        .sort((a, b) => (b.active_flows || 0) - (a.active_flows || 0) || b.flows - a.flows || a.port - b.port)
        .slice(0, 4);
    }
  }

  return {
    schema: 1,
    generation,
    window,
    observed_at: new Date().toISOString(),
    nodes: [...nodes.values()],
    edges: [...edges.values()],
    contracted_edges: [...contractedEdges.values()],
  };
}

interface ProjectionMembership {
  flow: FlowRecord;
  targets: (TopologyNode | TopologyEdge)[];
}

type FlowPathProjection = { topology: TopologyResponse | null; pinned: Set<string> };

export interface FlowProjectionCache {
  current?: {
    rows: Map<string, ProjectionMembership>;
    paths: TopologyResponse;
    snapshot: TopologyResponse | null;
    passiveHover: boolean;
    result: FlowPathProjection;
  };
}

function sameLocation(a: FlowRecord["dest_geo"], b: FlowRecord["dest_geo"]) {
  return a === b || (a && b && a.country_code === b.country_code && a.country_name === b.country_name &&
    a.continent_code === b.continent_code && a.city === b.city && a.latitude === b.latitude &&
    a.longitude === b.longitude && a.asn === b.asn && a.as_org === b.as_org);
}

function sameProjectedMetadata(a: FlowRecord, b: FlowRecord) {
  return a === b || (sameFlowRoute(a, b, true) && a.hostname === b.hostname && a.protocol === b.protocol &&
    a.dest_port === b.dest_port && a.l7_protocol === b.l7_protocol && isActiveFlow(a) === isActiveFlow(b) &&
    flowIngressInterface(a) === flowIngressInterface(b) && a.bridge_port === b.bridge_port && a.bridge_vlan === b.bridge_vlan &&
    a.nat_dest_port === b.nat_dest_port &&
    (a.client_sets === b.client_sets || (a.client_sets && b.client_sets && a.client_sets.length === b.client_sets.length &&
      a.client_sets.every((set, i) => set === b.client_sets![i]))) &&
    sameLocation(a.dest_geo, b.dest_geo) && sameLocation(a.node_geo, b.node_geo));
}

// A log row may outlive the snapshot that contained it, or rank below its
// server-side Top K. Add only its missing hops for the life of the preview.
export function projectFlowPaths(
  snapshot: TopologyResponse | null, flows: readonly FlowRecord[], window: ObserveTimeWindow, passiveHover = false,
  cache?: FlowProjectionCache,
): FlowPathProjection {
  if (!flows.length) {
    if (cache) cache.current = undefined;
    return { topology: snapshot, pinned: new Set() };
  }
  const previous = cache?.current;
  let paths: TopologyResponse;
  let rows = previous?.rows;
  if (previous && previous.paths.window === window && previous.paths.generation === (snapshot?.generation ?? 0) &&
    previous.rows.size === flows.length && flows.every(flow => {
      const row = previous.rows.get(flow.id);
      return row && sameProjectedMetadata(row.flow, flow);
    })) {
    const sameSnapshot = previous.snapshot === snapshot && previous.passiveHover === passiveHover;
    if (sameSnapshot && previous.result.topology === snapshot) return previous.result;

    // A render may be abandoned after this call. Copy only changed aggregates
    // and reconnect all rows that share them before publishing the next cache.
    const updated = new Map<TopologyNode | TopologyEdge, TopologyNode | TopologyEdge>();
    for (const flow of flows) {
      const row = previous.rows.get(flow.id)!;
      const old = row.flow;
      if (flow === old) continue;
      const up = flow.upload_bytes - old.upload_bytes, down = flow.download_bytes - old.download_bytes;
      const upRate = (flow.upload_rate_bps ?? 0) - (old.upload_rate_bps ?? 0);
      const downRate = (flow.download_rate_bps ?? 0) - (old.download_rate_bps ?? 0);
      if (!up && !down && !upRate && !downRate) continue;
      for (const target of row.targets) {
        let copy = updated.get(target);
        if (!copy) { copy = { ...target }; updated.set(target, copy); }
        copy.upload_bytes += up;
        copy.download_bytes += down;
        copy.upload_rate_bps += upRate;
        copy.download_rate_bps += downRate;
      }
    }
    if (sameSnapshot && !updated.size) return previous.result;
    paths = previous.paths;
    if (updated.size) {
      const latest = <T extends TopologyNode | TopologyEdge>(item: T): T => (updated.get(item) as T | undefined) ?? item;
      paths = { ...paths, nodes: paths.nodes.map(latest), edges: paths.edges.map(latest),
        contracted_edges: paths.contracted_edges?.map(latest) };
      rows = new Map(flows.map(flow => [flow.id, { flow, targets: previous.rows.get(flow.id)!.targets.map(latest) }]));
    }
  } else {
    rows = cache ? new Map() : undefined;
    paths = deriveTopologyFromFlows(flows, window, snapshot?.generation, rows);
  }
  const result = mergeProjectedFlowPaths(snapshot, flows, paths, passiveHover);
  if (cache && rows) cache.current = { rows, paths, snapshot, passiveHover, result };
  return result;
}

function mergeProjectedFlowPaths(
  snapshot: TopologyResponse | null, flows: readonly FlowRecord[], paths: TopologyResponse, passiveHover: boolean,
): FlowPathProjection {
  const pinned = new Set<string>();
  const known = new Map(snapshot?.nodes.map(n => [topologyIdentityKey(n.id), n.id]));
  // Some snapshots represent a route by its outbound group. This is a
  // supported parent of the concrete node, even when it has several members.
  for (const n of paths.nodes) {
    if (known.has(n.id)) continue;
    const group = n.kind === "node" && n.sublabel ? known.get(`out:group:${n.sublabel.toLowerCase()}`)
      : n.kind === "direct" ? known.get("out:direct") : undefined;
    if (group) known.set(n.id, group);
  }
  if (snapshot && passiveHover && flows.length === 1) {
    const flow = flows[0]!;
    const destination = flowDestinationId(flow);
    const terminal = paths.edges.find(edge => edge.target === destination);
    const from = terminal && known.get(terminal.source), to = known.get(destination);
    if (known.has(flowSourceId(flow)) && from && to && snapshot.edges.some(e => e.source === from && e.target === to)) {
      // The pointer can trace the existing terminal hop without inserting new
      // layout tiers. Clicking the row reveals every recorded intermediate hop.
      return { topology: snapshot, pinned };
    }
  }
  const extraNodes = paths.nodes.filter(n => !known.has(n.id)).map(n => ({ ...n }));
  for (const node of paths.nodes) pinned.add(known.get(node.id) ?? node.id);
  if (!snapshot) return { pinned, topology: { ...paths, observed_at: new Date().toISOString(), nodes: extraNodes,
    edges: paths.edges.map(e => ({ ...e })), contracted_edges: paths.contracted_edges?.map(e => ({ ...e })),
  } };

  const missingEdges = (observed: readonly TopologyEdge[], existing: Set<string>) => {
    const extra: TopologyEdge[] = [];
    for (const edge of observed) {
      const source = known.get(edge.source) ?? edge.source, target = known.get(edge.target) ?? edge.target;
      const id = `${source}->${target}`;
      if (!existing.has(id)) extra.push({ ...edge, id, source, target });
    }
    return extra;
  };
  const key = (edge: TopologyEdge) => `${edge.source}->${edge.target}`;
  const existing = new Set(snapshot.edges.map(key));
  const extraEdges = missingEdges(paths.edges, existing);
  for (const edge of snapshot.contracted_edges ?? []) existing.add(key(edge));
  const contracted = missingEdges(paths.contracted_edges ?? [], existing);
  if (!extraNodes.length && !extraEdges.length && !contracted.length) return { topology: snapshot, pinned };
  return { pinned, topology: { ...snapshot,
    nodes: [...snapshot.nodes, ...extraNodes],
    edges: [...snapshot.edges, ...extraEdges],
    contracted_edges: [...(snapshot.contracted_edges ?? []), ...contracted],
  } };
}
