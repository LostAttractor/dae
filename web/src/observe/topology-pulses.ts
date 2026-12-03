import { endpointColor, endpointKey } from "./destination-color.ts";
import type { TopologyNode } from "./types.ts";
import {
  ACCENT_BUCKET_RULES,
  classifyEdgeVisualStyle,
  identifyProtectedAccentNodes,
  nodeTrafficWeight,
  type EdgeSemantic,
  type EdgeVisualStyle,
  type HighlightedSubgraph,
  type LayoutEdge,
  type LayoutTrunk,
  type TopologyLayout,
} from "./topology-layout.ts";

export { identifyProtectedAccentNodes, nodeTrafficWeight };

export interface PulseDescriptor {
  key: string;
  geom: LayoutEdge | LayoutTrunk;
  destinationId?: string;
  receiverId?: string;
  color: string;
  rateBps: number;
  phaseOffset: number;
  reverse: boolean;
  spotlight: boolean;
}

export interface DatapathHop {
  geom: LayoutEdge | LayoutTrunk;
  id: string;
  fromNodeId?: string;
  toNodeId?: string;
  blocked?: boolean;
}

export interface DatapathPulse {
  key: string;
  /** Ordered hops from upstream (source) to downstream (destination). */
  hops: readonly DatapathHop[];
  /** Intermediate hub/policy/mitm node IDs crossed between adjacent hops. */
  passThroughNodeIds: readonly string[];
  /** Origin card that emitted this packet (source on upload/inbound, destination on download). */
  originNodeId?: string;
  /** Terminal card that flashes on arrival (destination on upload, source on download). */
  arrivalNodeId?: string;
  direction: "upload" | "download";
  /** True when direction === "download" (traverses hops in reverse, right -> left). */
  reverse: boolean;
  /** Comet head color (destination/target card's theme color, or semantic fallback). */
  color: string;
  /** Trailing flame-tail color (origin/source card's theme color; defaults to `color` when no card theme map is passed). */
  tailColor?: string;
  rateBps: number;
  phaseOffset: number;
  spotlight: boolean;
  blocked?: boolean;
}

export interface DatapathPulseColors {
  upload: string;
  download: string;
  block: string;
}

interface PulseSource {
  destinationId?: string;
  uploadReceiver?: string;
  downloadReceiver?: string;
  color: string;
  upload: number;
  download: number;
  uploadArc?: LayoutEdge;
  downloadArc?: LayoutEdge;
}

function connectorPhase(id: string): number {
  let hash = 2166136261;
  for (let i = 0; i < id.length; i++) hash = Math.imul(hash ^ id.charCodeAt(i), 16777619);
  return ((hash >>> 0) % 1000) / 1000;
}

function receivingCard(node: TopologyNode): string | undefined {
  if (node.kind === "collapsed" || node.id === "src:ip:unknown") return;
  if (node.column === "destination" && !endpointKey(node)) return;
  return node.id;
}

function trunkDestinations(
  trunk: LayoutTrunk,
  edges: ReadonlyMap<string, LayoutEdge>,
  highlight: HighlightedSubgraph,
  routeColor: (style: EdgeVisualStyle) => string,
  spotlight: boolean,
): PulseSource[] {
  const byDestination = new Map<string, PulseSource>();
  for (const edgeId of trunk.memberEdgeIds) {
    const member = edges.get(edgeId);
    if (!member || member.totalRateBps <= 0) continue;
    const style = classifyEdgeVisualStyle(member.edge);
    if (style === "block") continue;
    const node = member.targetNode.node;
    if (highlight.active && (!highlight.edgeIds.has(edgeId) || !highlight.nodeIds.has(node.id))) continue;
    let source = byDestination.get(node.id);
    if (!source) {
      const targetId = node.column === "destination" ? (endpointKey(node) ? node.id : undefined) : receivingCard(node);
      if (!targetId) continue;
      source = {
        destinationId: targetId,
        uploadReceiver: targetId,
        downloadReceiver: receivingCard(member.sourceNode.node),
        color: routeColor(style),
        upload: 0,
        download: 0,
      };
      byDestination.set(node.id, source);
    } else if (source.color !== routeColor(style)) {
      source.color = routeColor("mixed");
    }
    source.upload += member.edge.upload_rate_bps;
    source.download += member.edge.download_rate_bps;
    if (spotlight) {
      if (!source.uploadArc || member.edge.upload_rate_bps > source.uploadArc.edge.upload_rate_bps) source.uploadArc = member;
      if (!source.downloadArc || member.edge.download_rate_bps > source.downloadArc.edge.download_rate_bps) source.downloadArc = member;
    }
  }
  return [...byDestination.values()];
}

function zoneReceivers(
  trunk: LayoutTrunk,
  edges: ReadonlyMap<string, LayoutEdge>,
): Pick<PulseSource, "uploadReceiver" | "downloadReceiver"> & { topUploadSource?: string } {
  let uploadReceiver: string | undefined;
  let topUploadSource: string | undefined;
  let topUploadRate = -1;
  const downloadReceivers = new Set<string>();
  for (const id of trunk.memberEdgeIds) {
    const member = edges.get(id);
    if (!member) continue;
    if (classifyEdgeVisualStyle(member.edge) === "block") continue;
    if (member.edge.upload_rate_bps > 0) {
      if (member.edge.upload_rate_bps > topUploadRate) {
        topUploadRate = member.edge.upload_rate_bps;
        uploadReceiver = receivingCard(member.targetNode.node);
        topUploadSource = receivingCard(member.sourceNode.node);
      } else if (!uploadReceiver) {
        uploadReceiver = receivingCard(member.targetNode.node);
      }
    }
    if (member.edge.download_rate_bps > 0) {
      const recv = receivingCard(member.sourceNode.node);
      if (recv) downloadReceivers.add(recv);
    }
  }
  return {
    uploadReceiver,
    downloadReceiver: downloadReceivers.size === 1 ? [...downloadReceivers][0] : undefined,
    topUploadSource,
  };
}

export function collectTopologyPulses(
  layout: Pick<TopologyLayout, "edges" | "trunks" | "logicalEdgeById">,
  highlight: HighlightedSubgraph,
  routeColor: (style: EdgeVisualStyle) => string,
  spotlightArcs: readonly LayoutEdge[] = [],
): PulseDescriptor[] {
  const pulses: PulseDescriptor[] = [];
  const spotlightById = new Map(spotlightArcs.map(item => [item.edge.id, item]));
  const add = (geom: LayoutEdge | LayoutTrunk, sources: PulseSource[]) => {
    const isTrunk = "kind" in geom;
    const id = isTrunk ? geom.id : geom.edge.id;
    const phase = connectorPhase(id);
    for (const direction of ["upload", "download"] as const) {
      const reverse = direction === "download";
      const active = sources.filter(s => s[direction] > 0);
      if (active.length > 1) {
        active.sort((a, b) => b[direction] - a[direction] || (a.destinationId ?? "").localeCompare(b.destinationId ?? ""));
      }
      // Limit each direction independently. Separate the two same-direction samples by half a cycle.
      for (const [index, sample] of active.slice(0, 2).entries()) {
        const arc = reverse ? sample.downloadArc : sample.uploadArc;
        pulses.push({
          key: `${id}:${direction}:${sample.destinationId ?? ""}`,
          geom: arc ?? geom,
          destinationId: sample.destinationId,
          receiverId: reverse ? sample.downloadReceiver : sample.uploadReceiver,
          color: sample.color,
          rateBps: sample[direction],
          phaseOffset: (phase + index * 0.5 + (reverse ? 0.25 : 0)) % 1,
          reverse,
          spotlight: Boolean(arc),
        });
      }
    }
  };

  for (const item of layout.edges) {
    const style = classifyEdgeVisualStyle(item.edge);
    if (style === "block" || item.totalRateBps <= 0) continue;
    if (highlight.active && (!highlight.edgeIds.has(item.edge.id) || !highlight.nodeIds.has(item.edge.target))) continue;
    if (item.targetNode.sharedSourceCount && !highlight.active) continue;
    const destination = item.targetNode.node.column === "destination" && Boolean(endpointKey(item.targetNode.node));
    add(item, [{
      destinationId: destination ? item.edge.target : undefined,
      uploadReceiver: receivingCard(item.targetNode.node),
      downloadReceiver: receivingCard(item.sourceNode.node),
      color: routeColor(style),
      upload: item.edge.upload_rate_bps,
      download: item.edge.download_rate_bps,
    }]);
  }

  for (const trunk of layout.trunks) {
    if (trunk.visualStyle === "block" || trunk.totalRateBps <= 0) continue;
    if (highlight.active && !highlight.trunkIds.has(trunk.id)) continue;
    if (trunk.kind === "hub_to_cluster") {
      const spotlight = spotlightById.size > 0 && trunk.memberEdgeIds.some(id => spotlightById.has(id));
      add(trunk, trunkDestinations(trunk, spotlight ? spotlightById : layout.logicalEdgeById, highlight, routeColor, spotlight));
    } else {
      const spotlightMembers = spotlightById.size > 0
        ? trunk.memberEdgeIds
            .map(id => spotlightById.get(id))
            .filter((m): m is LayoutEdge => Boolean(m && m.totalRateBps > 0 && classifyEdgeVisualStyle(m.edge) !== "block"))
        : [];
      if (spotlightMembers.length > 0) {
        for (const m of spotlightMembers.slice(0, 2)) {
          const style = classifyEdgeVisualStyle(m.edge);
          add(m, [{
            uploadReceiver: receivingCard(m.targetNode.node),
            downloadReceiver: receivingCard(m.sourceNode.node),
            color: routeColor(style),
            upload: m.edge.upload_rate_bps,
            download: m.edge.download_rate_bps,
            uploadArc: m,
            downloadArc: m,
          }]);
        }
      } else {
        add(trunk, [{
          color: routeColor(trunk.visualStyle),
          upload: trunk.uploadRateBps,
          download: trunk.downloadRateBps,
          ...zoneReceivers(trunk, layout.logicalEdgeById),
        }]);
      }
    }
  }
  return pulses;
}

export function colorTopologyPulses(samples: readonly PulseDescriptor[], slots: ReadonlyMap<string, number>, isDark: boolean): PulseDescriptor[] {
  return samples.map(sample => {
    const source = "edge" in sample.geom ? sample.geom.edge.source :
      sample.geom.kind === "zone_to_hub" && sample.geom.memberNodeIds.length === 1 ? sample.geom.memberNodeIds[0] : undefined;
    const id = sample.destinationId ?? source;
    const color = id && endpointColor(slots, id, isDark);
    return color ? { ...sample, color } : sample;
  });
}

// ── End-to-End Multi-Hop Datapath Pulse Engine ─────────────────────────────────────────

interface DirectedConnector {
  hop: DatapathHop;
  /** Unique connector identity for chain keys and deduplication. */
  uid: string;
  /** Upstream graph anchor (node ID or zone ID). */
  inKey: string;
  /** Downstream graph anchor (node ID or cluster ID). */
  outKey: string;
  /** Flow rate in the active direction (bps). */
  rateBps: number;
  /** Whether this connector is a spotlight arc or connects directly to one. */
  isSpotlightArc: boolean;
  /** Optional sampled destination ID for hub_to_cluster arrival glows & download origin color. */
  sampleDestId?: string;
  /** Optional sampled upload origin ID for zone_to_hub upload origin color. */
  sampleSourceId?: string;
}

const MAX_CHAINS_PER_HUB_BASE = 6;
const MAX_CHAINS_PER_HUB_SPOTLIGHT = 8;

function stitchDirectionChains(
  connectors: readonly DirectedConnector[],
  direction: "upload" | "download",
  colors: DatapathPulseColors,
  spotlightLayer: boolean,
  cardColors?: ReadonlyMap<string, string>,
  zoneColors?: ReadonlyMap<string, string>,
): DatapathPulse[] {
  if (connectors.length === 0) return [];
  const maxPerNode = spotlightLayer ? MAX_CHAINS_PER_HUB_SPOTLIGHT : MAX_CHAINS_PER_HUB_BASE;

  // Partition blocked connectors (they terminate at the block hub/edge and never chain past it).
  const normalConns: DirectedConnector[] = [];
  const blockedConns: DirectedConnector[] = [];
  for (const conn of connectors) {
    if (conn.hop.blocked) blockedConns.push(conn);
    else normalConns.push(conn);
  }

  const sortByRate = (a: DirectedConnector, b: DirectedConnector) =>
    b.rateBps - a.rateBps || a.uid.localeCompare(b.uid);

  const outByKey = new Map<string, DirectedConnector[]>();
  const inByKey = new Map<string, DirectedConnector[]>();
  for (const conn of normalConns) {
    let outs = outByKey.get(conn.inKey);
    if (!outs) {
      outs = [];
      outByKey.set(conn.inKey, outs);
    }
    outs.push(conn);
    let ins = inByKey.get(conn.outKey);
    if (!ins) {
      ins = [];
      inByKey.set(conn.outKey, ins);
    }
    ins.push(conn);
  }
  for (const arr of outByKey.values()) arr.sort(sortByRate);
  for (const arr of inByKey.values()) arr.sort(sortByRate);

  // Entry connectors: connectors whose upstream anchor has no active incoming connector.
  const entryConns = normalConns.filter(c => !inByKey.has(c.inKey)).sort(sortByRate);
  const usedUids = new Set<string>();
  let chains: DirectedConnector[][] = entryConns.map(c => {
    usedUids.add(c.uid);
    return [c];
  });

  // Iteratively extend chains through intermediate nodes (Policy -> MITM -> Outbound Hub, max 5 hops).
  for (let depth = 0; depth < 5; depth++) {
    const endingByNode = new Map<string, DirectedConnector[][]>();
    const finished: DirectedConnector[][] = [];
    for (const chain of chains) {
      const tail = chain[chain.length - 1]!;
      const nexts = outByKey.get(tail.outKey);
      if (nexts && nexts.length > 0 && !chain.some(c => c.inKey === tail.outKey)) {
        let bucket = endingByNode.get(tail.outKey);
        if (!bucket) {
          bucket = [];
          endingByNode.set(tail.outKey, bucket);
        }
        bucket.push(chain);
      } else {
        finished.push(chain);
      }
    }
    if (endingByNode.size === 0) break;

    const nextChains: DirectedConnector[][] = [...finished];
    for (const [midKey, inChains] of endingByNode) {
      inChains.sort((a, b) => {
        const ra = Math.min(...a.map(c => c.rateBps));
        const rb = Math.min(...b.map(c => c.rateBps));
        return rb - ra || a[0]!.uid.localeCompare(b[0]!.uid);
      });
      const outConns = outByKey.get(midKey)!;
      const pairCount = Math.min(maxPerNode, Math.max(inChains.length, outConns.length));
      for (let i = 0; i < pairCount; i++) {
        const prefix = inChains[i % inChains.length]!;
        const next = outConns[i % outConns.length]!;
        if (prefix.some(c => c.hop.id === next.hop.id)) continue;
        usedUids.add(next.uid);
        nextChains.push([...prefix, next]);
      }
    }
    chains = nextChains;
  }

  // Fallback: any active non-blocked connector not covered by a multi-hop chain (e.g. orphan hub -> dest)
  // still animates cleanly as a standalone chain so no active traffic goes dark.
  for (const conn of normalConns) {
    if (!usedUids.has(conn.uid)) {
      usedUids.add(conn.uid);
      chains.push([conn]);
    }
  }

  // Blocked connectors (upload-only, stopping cleanly at the block hub/edge).
  if (direction === "upload") {
    for (const conn of blockedConns.slice(0, 4)) {
      chains.push([conn]);
    }
  }

  // In spotlight layer, only emit chains that contain at least one spotlight arc.
  const filteredChains = spotlightLayer
    ? chains.filter(chain => chain.some(c => c.isSpotlightArc))
    : chains;

  // Group identical physical hop paths so multiple staggered packets on the same path
  // (e.g., 2 top destinations sharing LAN -> hub -> cluster) spread evenly across the cycle.
  const pathGroups = new Map<string, DirectedConnector[][]>();
  for (const chain of filteredChains) {
    const pathSig = chain.map(c => c.hop.id).join(">>");
    let group = pathGroups.get(pathSig);
    if (!group) {
      group = [];
      pathGroups.set(pathSig, group);
    }
    group.push(chain);
  }

  const pulses: DatapathPulse[] = [];
  const reverse = direction === "download";
  for (const [pathSig, group] of pathGroups) {
    const basePhase = connectorPhase(pathSig);
    const count = group.length;
    for (let idx = 0; idx < count; idx++) {
      const chain = group[idx]!;
      const first = chain[0]!;
      const last = chain[chain.length - 1]!;
      const isBlocked = chain.some(c => c.hop.blocked);
      const passThroughNodeIds: string[] = [];
      for (let h = 0; h < chain.length - 1; h++) {
        passThroughNodeIds.push(chain[h]!.outKey);
      }
      const originNodeId = reverse
        ? (last.sampleDestId ?? last.hop.toNodeId)
        : (first.sampleSourceId ?? first.hop.fromNodeId);
      const arrivalNodeId = reverse
        ? (first.sampleSourceId ?? first.hop.fromNodeId)
        : (last.sampleDestId ?? last.hop.toNodeId);
      const stripInboundPrefix = (k: string) => (k.startsWith("inbound_target:") ? k.slice("inbound_target:".length) : k);
      const originFallbackZone = stripInboundPrefix(reverse ? last.outKey : first.inKey);
      const arrivalFallbackZone = stripInboundPrefix(reverse ? first.inKey : last.outKey);
      const fallbackDirColor = reverse ? colors.download : colors.upload;
      // Dual-color comet semantics (#204 + #205):
      // - Comet head (`color`): destination/target card's theme color (or semantic fallback when no theme map is provided).
      // - Trailing flame wake (`tailColor`): origin/source card's theme color!
      // - Opposing directions (A -> B vs B -> A) naturally show reversed head/tail colors along the single centerline.
      const resolvedTailColor = isBlocked
        ? colors.block
        : (originNodeId ? cardColors?.get(originNodeId) : undefined) ??
          zoneColors?.get(originFallbackZone) ??
          fallbackDirColor;
      const resolvedHeadColor = isBlocked
        ? colors.block
        : (arrivalNodeId ? cardColors?.get(arrivalNodeId) : undefined) ??
          zoneColors?.get(arrivalFallbackZone) ??
          (cardColors || zoneColors ? resolvedTailColor : fallbackDirColor);
      const rateBps = chain.reduce((acc, c) => Math.min(acc, c.rateBps), Number.POSITIVE_INFINITY);
      const stagger = idx / Math.max(1, count);
      const dirOffset = reverse ? 0.25 : 0;
      const key = `${spotlightLayer ? "spot" : "base"}:${direction}:${chain.map(c => c.uid).join(">>")}`;
      pulses.push({
        key,
        hops: chain.map(c => c.hop),
        passThroughNodeIds,
        originNodeId,
        arrivalNodeId,
        direction,
        reverse,
        color: resolvedHeadColor,
        ...(resolvedTailColor !== resolvedHeadColor ? { tailColor: resolvedTailColor } : {}),
        rateBps: Number.isFinite(rateBps) ? rateBps : 0,
        phaseOffset: (basePhase + stagger + dirOffset) % 1,
        spotlight: spotlightLayer,
        blocked: isBlocked || undefined,
      });
    }
  }
  return pulses;
}

export function hasActiveBlockedFlows(active: number, blocked: number | undefined): boolean {
  return active > 0 && (blocked ?? 0) > 0;
}

function buildConnectorPool(
  layout: Pick<TopologyLayout, "edges" | "trunks" | "logicalEdgeById">,
  highlight: HighlightedSubgraph,
  spotlightArcs: readonly LayoutEdge[],
  direction: "upload" | "download",
  spotlightLayer: boolean,
): DirectedConnector[] {
  const connectors: DirectedConnector[] = [];
  const spotlightById = new Map(spotlightArcs.map(item => [item.edge.id, item]));
  const hasSpotlight = spotlightArcs.length > 0;

  // Track which hub/endpoints already have explicit spotlight arcs so spotlight mode
  // uses the crisp direct spotlight arc instead of the dimmed trunk behind it.
  const spotlightCoveredTrunkIds = new Set<string>();
  if (hasSpotlight) {
    for (const trunk of layout.trunks) {
      if (trunk.memberEdgeIds.some(id => spotlightById.has(id))) {
        spotlightCoveredTrunkIds.add(trunk.id);
      }
    }
  }

  // 1. Direct visible edges (Source -> Hub, Policy -> MITM, Hub -> Dest, etc.)
  for (const item of layout.edges) {
    const style = classifyEdgeVisualStyle(item.edge);
    const isBlocked = style === "block";
    if (highlight.active && (!highlight.edgeIds.has(item.edge.id) || !highlight.nodeIds.has(item.edge.target))) continue;
    if (item.targetNode.sharedSourceCount && !highlight.active) continue;
    if (isBlocked) {
      if (direction !== "upload") continue;
      if (item.totalRateBps <= 0 && !hasActiveBlockedFlows(item.edge.active_flows, item.edge.blocked_flows)) continue;
    } else {
      const rate = direction === "upload" ? item.edge.upload_rate_bps : item.edge.download_rate_bps;
      if (rate <= 0) continue;
    }
    const isSpotArc = spotlightById.has(item.edge.id);
    if (!spotlightLayer && isSpotArc) continue;
    const rate = isBlocked
      ? Math.max(item.edge.upload_rate_bps, 1024)
      : direction === "upload"
        ? item.edge.upload_rate_bps
        : item.edge.download_rate_bps;
    const isInboundConnector = item.edge.direction === "inbound" || item.edge.source.startsWith("in:wan:") || item.edge.source.startsWith("src:wan:");
    connectors.push({
      hop: {
        geom: item,
        id: item.edge.id,
        fromNodeId: receivingCard(item.sourceNode.node),
        toNodeId: receivingCard(item.targetNode.node),
        blocked: isBlocked || undefined,
      },
      uid: item.edge.id,
      inKey: item.edge.source,
      // Terminate inbound WAN -> LAN/Local pulses cleanly on the canonical internal device card
      // (arrival glow on its left port) instead of chaining across into unrelated outbound routes!
      outKey: isInboundConnector ? `inbound_target:${item.edge.target}` : item.edge.target,
      rateBps: rate,
      isSpotlightArc: isSpotArc,
    });
  }

  // 2. Spotlight arcs (direct curves bypassing trunks in spotlight layer)
  if (spotlightLayer && hasSpotlight) {
    const seenEdgeIds = new Set(connectors.map(c => c.hop.id));
    for (const arc of spotlightArcs) {
      if (seenEdgeIds.has(arc.edge.id)) continue;
      const style = classifyEdgeVisualStyle(arc.edge);
      const isBlocked = style === "block";
      if (isBlocked) {
        if (direction !== "upload") continue;
        if (arc.totalRateBps <= 0 && !hasActiveBlockedFlows(arc.edge.active_flows, arc.edge.blocked_flows)) continue;
      } else {
        const rate = direction === "upload" ? arc.edge.upload_rate_bps : arc.edge.download_rate_bps;
        if (rate <= 0) continue;
      }
      const rate = isBlocked
        ? Math.max(arc.edge.upload_rate_bps, 1024)
        : direction === "upload"
          ? arc.edge.upload_rate_bps
          : arc.edge.download_rate_bps;
      connectors.push({
        hop: {
          geom: arc,
          id: arc.edge.id,
          fromNodeId: receivingCard(arc.sourceNode.node),
          toNodeId: receivingCard(arc.targetNode.node),
          blocked: isBlocked || undefined,
        },
        uid: arc.edge.id,
        inKey: arc.edge.source,
        outKey: arc.edge.target,
        rateBps: rate,
        isSpotlightArc: true,
      });
    }
  }

  // 3. Aggregated trunks (zone_to_hub, zone_to_zone & hub_to_cluster)
  for (const trunk of layout.trunks) {
    if (highlight.active && !highlight.trunkIds.has(trunk.id)) continue;
    if (spotlightCoveredTrunkIds.has(trunk.id)) continue;

    const isBlocked = trunk.visualStyle === "block";
    if (isBlocked) {
      if (direction !== "upload") continue;
      if (trunk.totalRateBps <= 0 && !hasActiveBlockedFlows(trunk.activeFlows, trunk.blockedFlows)) continue;
      const isInboundTarget = trunk.kind === "zone_to_zone" || trunk.sourceId.startsWith("zone:wan") || trunk.targetId.startsWith("zone:");
      connectors.push({
        hop: {
          geom: trunk,
          id: trunk.id,
          fromNodeId: trunk.kind === "hub_to_cluster" ? trunk.hubNodeId : undefined,
          toNodeId: trunk.kind === "zone_to_hub" ? trunk.hubNodeId : undefined,
          blocked: true,
        },
        uid: trunk.id,
        inKey: trunk.kind === "hub_to_cluster" ? trunk.hubNodeId : trunk.sourceId,
        outKey:
          trunk.kind === "zone_to_hub"
            ? (isInboundTarget ? `inbound_target:${trunk.hubNodeId}` : trunk.hubNodeId)
            : (isInboundTarget ? `inbound_target:${trunk.targetId}` : trunk.targetId),
        rateBps: Math.max(trunk.uploadRateBps, 1024),
        isSpotlightArc: false,
      });
      continue;
    }

    if (trunk.totalRateBps <= 0) continue;
    if (trunk.kind === "zone_to_hub" || trunk.kind === "zone_to_zone") {
      const rate = direction === "upload" ? trunk.uploadRateBps : trunk.downloadRateBps;
      if (rate <= 0) continue;
      const recv = zoneReceivers(trunk, layout.logicalEdgeById);
      const isInboundTrunk = trunk.kind === "zone_to_zone" || trunk.sourceId.startsWith("zone:wan");
      connectors.push({
        hop: {
          geom: trunk,
          id: trunk.id,
          fromNodeId: recv.downloadReceiver,
          toNodeId: trunk.kind === "zone_to_zone" ? recv.uploadReceiver : (recv.uploadReceiver ?? trunk.hubNodeId),
        },
        uid: trunk.id,
        inKey: trunk.sourceId,
        outKey:
          trunk.kind === "zone_to_zone"
            ? `inbound_target:${trunk.targetId}`
            : isInboundTrunk
              ? `inbound_target:${trunk.hubNodeId}`
              : trunk.hubNodeId,
        rateBps: rate,
        isSpotlightArc: false,
        sampleSourceId: recv.topUploadSource ?? recv.downloadReceiver,
        ...(trunk.kind === "zone_to_zone" && recv.uploadReceiver ? { sampleDestId: recv.uploadReceiver } : {}),
      });
    } else {
      // hub_to_cluster: emit top 2 active destinations per direction so busy trunks carry
      // a steady 2-packet rhythm AND glow the actual top receiving destination cards.
      const isInboundZoneTarget = trunk.targetId.startsWith("zone:");
      const samples = trunkDestinations(trunk, layout.logicalEdgeById, highlight, style => style, false)
        .filter(s => s[direction] > 0)
        .sort((a, b) => b[direction] - a[direction] || (a.destinationId ?? "").localeCompare(b.destinationId ?? ""))
        .slice(0, 2);
      for (const sample of samples) {
        connectors.push({
          hop: {
            geom: trunk,
            id: trunk.id,
            fromNodeId: trunk.hubNodeId,
            toNodeId: sample.destinationId,
          },
          uid: `${trunk.id}:${sample.destinationId ?? ""}`,
          inKey: trunk.hubNodeId,
          outKey: isInboundZoneTarget ? `inbound_target:${trunk.targetId}` : trunk.targetId,
          rateBps: sample[direction],
          isSpotlightArc: false,
          sampleDestId: sample.destinationId,
        });
      }
    }
  }

  return connectors;
}

/**
 * Builds continuous end-to-end multi-hop datapath pulses (`Source -> ... -> Hub -> Destination`)
 * with dual-color flowing-light comets (target card's theme color at the glowing orb head,
 * origin card's theme color trailing in the flame wake) along the single centerline.
 */
export function collectDatapathPulses(
  layout: Pick<TopologyLayout, "edges" | "trunks" | "logicalEdgeById">,
  highlight: HighlightedSubgraph,
  colors: DatapathPulseColors,
  spotlightArcs: readonly LayoutEdge[] = [],
  cardColors?: ReadonlyMap<string, string>,
  zoneColors?: ReadonlyMap<string, string>,
): DatapathPulse[] {
  const pulses: DatapathPulse[] = [];
  const hasSpotlight = spotlightArcs.length > 0;

  for (const direction of ["upload", "download"] as const) {
    const basePool = buildConnectorPool(layout, highlight, spotlightArcs, direction, false);
    pulses.push(...stitchDirectionChains(basePool, direction, colors, false, cardColors, zoneColors));
    if (hasSpotlight) {
      const spotPool = buildConnectorPool(layout, highlight, spotlightArcs, direction, true);
      pulses.push(...stitchDirectionChains(spotPool, direction, colors, true, cardColors, zoneColors));
    }
  }

  return pulses;
}

/**
 * Curated high-contrast luminous accent pairs `[light, dark]` for high-weight topology cards.
 * Distinct OKLab hues ensure any two high-weight cards (e.g. a top LAN device and a top
 * destination host) carry unmistakable, contrasting packet colors along the single centerline.
 */
export const HIGH_WEIGHT_ACCENT_PALETTE: readonly (readonly [string, string])[] = [
  ["#0284c7", "#38bdf8"], // electric sky
  ["#9333ea", "#c084fc"], // luminous orchid
  ["#ea580c", "#fb923c"], // sunset coral
  ["#059669", "#34d399"], // vivid emerald
  ["#db2777", "#f472b6"], // radiant magenta
  ["#ca8a04", "#facc15"], // warm gold
  ["#0891b2", "#22d3ee"], // bright cyan
  ["#4f46e5", "#818cf8"], // electric indigo
  ["#65a30d", "#a3e635"], // crisp lime
  ["#e11d48", "#fb7185"], // rose ruby
] as const;

export interface CardThemeAssignment {
  /** Theme color for every visible node ID (used for card accent AND packet head/tail continuity). */
  cardColors: Map<string, string>;
  /** Set of high-weight node IDs assigned their own independent luminous accent color. */
  highWeightIds: Set<string>;
  /** Stable slot indices for high-weight cards (persist across ticks to prevent color flicker). */
  highWeightSlots: Map<string, number>;
  /** Default theme color per zone/group frame ID (fallback when a trunk has no single origin card). */
  zoneColors: Map<string, string>;
}

function hashThemeKey(key: string): number {
  let h = 2166136261;
  for (let i = 0; i < key.length; i++) {
    h = Math.imul(h ^ key.charCodeAt(i), 16777619);
  }
  return h >>> 0;
}

/**
 * Per-Zone Default Theme Color + Stable Distinct Accent Colors for High-Weight Cards:
 * - Left-side source zones (`Inbound WAN` sky, `LAN` emerald, `Local` amber) and right-side
 *   destination bands (`proxy` indigo, `direct` coral-orange, `mitm` orchid) use contrasting hues
 *   so opposing traffic on the single centerline NEVER blends into the same color!
 * - High-weight cards in each tier receive their own independent, collision-free luminous accent
 *   color that persists across live ticks via `previousSlots`.
 */
export function resolveCardThemeColors(
  layout: Pick<TopologyLayout, "nodes" | "groups">,
  isDark: boolean,
  previousSlots?: ReadonlyMap<string, number>,
  trackedIds?: ReadonlySet<string>,
  endpointColors?: ReadonlyMap<string, string>,
): CardThemeAssignment {
  const cardColors = new Map<string, string>();
  const highWeightIds = new Set<string>();
  const highWeightSlots = new Map<string, number>();
  const zoneColors = new Map<string, string>();

  const zoneDefaults = {
    wan: isDark ? "#38bdf8" : "#0284c7",
    lan: isDark ? "#34d399" : "#059669",
    local: isDark ? "#fbbf24" : "#d97706",
    policy: isDark ? "#f59e0b" : "#b45309",
    mitm: isDark ? "#a78bfa" : "#7c3aed",
    outDirectKernel: isDark ? "#2dd4bf" : "#0d9488",
    outDirectUserspace: isDark ? "#22d3ee" : "#0891b2",
    outProxy: isDark ? "#60a5fa" : "#2563eb",
    outBlock: isDark ? "#f87171" : "#dc2626",
    destProxy: isDark ? "#818cf8" : "#4f46e5",
    destDirect: isDark ? "#fb923c" : "#ea580c",
    destMitm: isDark ? "#c084fc" : "#9333ea",
    destBlock: isDark ? "#f87171" : "#dc2626",
    destMixed: isDark ? "#a78bfa" : "#6366f1",
  };

  const nodeGroupSemantic = new Map<string, EdgeSemantic | undefined>();
  const nodeGroupKind = new Map<string, TopologyLayout["groups"][number]["kind"]>();
  for (const g of layout.groups) {
    let zColor = zoneDefaults.destMixed;
    if (g.kind === "wan") zColor = zoneDefaults.wan;
    else if (g.kind === "lan" || g.kind === "bridge_port_subframe") zColor = zoneDefaults.lan;
    else if (g.kind === "local") zColor = zoneDefaults.local;
    else if (g.kind === "policy") zColor = zoneDefaults.policy;
    else if (g.kind === "dest_cluster" || g.kind === "dest_geo") {
      zColor =
        g.semantic === "direct"
          ? zoneDefaults.destDirect
          : g.semantic === "mitm"
            ? zoneDefaults.destMitm
            : g.semantic === "block"
              ? zoneDefaults.destBlock
              : g.semantic === "proxy"
                ? zoneDefaults.destProxy
                : zoneDefaults.destMixed;
    }
    zoneColors.set(g.id, zColor);
    if (g.kind === "geo_subframe" || g.kind === "site_subframe" || g.kind === "bridge_port_subframe") continue;
    for (const id of g.nodeIds) {
      nodeGroupKind.set(id, g.kind);
      nodeGroupSemantic.set(id, g.semantic);
    }
  }

  const regularByBucket: Record<"wan" | "lan" | "local" | "outbound" | "destination", Array<{ id: string; weight: number }>> = {
    wan: [],
    lan: [],
    local: [],
    outbound: [],
    destination: [],
  };

  for (const item of layout.nodes) {
    const { node } = item;
    let defaultColor = zoneDefaults.destMixed;
    if (node.column === "source") {
      const gKind = nodeGroupKind.get(node.id);
      const isWan =
        gKind === "wan" ||
        node.kind === "inbound" ||
        node.origin === "wan" ||
        node.id.startsWith("in:wan:") ||
        node.id.startsWith("in:ipgroup:") ||
        node.id.startsWith("src:wan:") ||
        node.id.startsWith("collapsed:wan") ||
        node.id === "collapsed:inbound";
      const isLocal =
        !isWan &&
        (gKind === "local" ||
          node.origin === "local" ||
          node.origin === "daemon" ||
          node.kind === "process" ||
          node.kind === "local" ||
          node.id.startsWith("src:local:"));
      defaultColor = isWan ? zoneDefaults.wan : isLocal ? zoneDefaults.local : zoneDefaults.lan;
      if (node.kind !== "collapsed") {
        const w = nodeTrafficWeight(node);
        if (isWan) regularByBucket.wan.push({ id: node.id, weight: w });
        else if (isLocal) regularByBucket.local.push({ id: node.id, weight: w });
        else regularByBucket.lan.push({ id: node.id, weight: w });
      }
    } else if (node.column === "policy") {
      defaultColor = zoneDefaults.policy;
    } else if (node.column === "mitm") {
      defaultColor = zoneDefaults.mitm;
    } else if (node.column === "outbound") {
      if (node.kind === "block") defaultColor = zoneDefaults.outBlock;
      else if (node.id === "out:direct:userspace") defaultColor = zoneDefaults.outDirectUserspace;
      else if (node.kind === "direct") defaultColor = zoneDefaults.outDirectKernel;
      else defaultColor = zoneDefaults.outProxy;
      if (node.kind !== "collapsed" && node.kind !== "block") {
        regularByBucket.outbound.push({ id: node.id, weight: nodeTrafficWeight(node) });
      }
    } else if (node.column === "destination") {
      const sem = nodeGroupSemantic.get(node.id);
      if (sem === "direct") defaultColor = zoneDefaults.destDirect;
      else if (sem === "mitm") defaultColor = zoneDefaults.destMitm;
      else if (sem === "block") defaultColor = zoneDefaults.destBlock;
      else if (sem === "proxy") defaultColor = zoneDefaults.destProxy;
      else defaultColor = zoneDefaults.destMixed;
      if (node.kind !== "collapsed") {
        regularByBucket.destination.push({ id: node.id, weight: nodeTrafficWeight(node) });
      }
    }
    cardColors.set(node.id, defaultColor);
  }

  const promoted: Array<{ id: string; priority: number; weight: number }> = [];
  const promoteBucket = (
    entries: Array<{ id: string; weight: number }>,
    maxSlots: number,
    minShare: number,
    basePriority: number,
  ) => {
    if (entries.length === 0) return;
    entries.sort((a, b) => b.weight - a.weight || a.id.localeCompare(b.id));
    const totalW = entries.reduce((sum, e) => sum + e.weight, 0);
    let picked = 0;
    for (const entry of entries) {
      if (picked >= maxSlots) break;
      const isTracked = Boolean(trackedIds?.has(entry.id));
      const isIncumbent = Boolean(previousSlots?.has(entry.id));
      const share = totalW > 0 ? entry.weight / totalW : 0;
      const qualifies =
        isTracked ||
        (entries.length >= 2 && entry.weight > 0 && (share >= minShare || (isIncumbent && share >= minShare * 0.6)));
      if (!qualifies) continue;
      promoted.push({
        id: entry.id,
        priority: isTracked ? 0 : isIncumbent ? basePriority : basePriority + 1,
        weight: entry.weight,
      });
      picked++;
    }
  };

  promoteBucket(
    regularByBucket.lan,
    ACCENT_BUCKET_RULES.lan.maxSlots,
    ACCENT_BUCKET_RULES.lan.minShare,
    ACCENT_BUCKET_RULES.lan.basePriority,
  );
  promoteBucket(
    regularByBucket.wan,
    ACCENT_BUCKET_RULES.wan.maxSlots,
    ACCENT_BUCKET_RULES.wan.minShare,
    ACCENT_BUCKET_RULES.wan.basePriority,
  );
  promoteBucket(
    regularByBucket.local,
    ACCENT_BUCKET_RULES.local.maxSlots,
    ACCENT_BUCKET_RULES.local.minShare,
    ACCENT_BUCKET_RULES.local.basePriority,
  );
  promoteBucket(
    regularByBucket.destination,
    ACCENT_BUCKET_RULES.destination.maxSlots,
    ACCENT_BUCKET_RULES.destination.minShare,
    ACCENT_BUCKET_RULES.destination.basePriority,
  );
  promoteBucket(
    regularByBucket.outbound,
    ACCENT_BUCKET_RULES.outbound.maxSlots,
    ACCENT_BUCKET_RULES.outbound.minShare,
    ACCENT_BUCKET_RULES.outbound.basePriority,
  );

  promoted.sort((a, b) => a.priority - b.priority || b.weight - a.weight || a.id.localeCompare(b.id));
  const winners = promoted.slice(0, HIGH_WEIGHT_ACCENT_PALETTE.length);
  const occupied = new Set<number>();

  for (const w of winners) {
    const prev = previousSlots?.get(w.id);
    if (prev !== undefined && !occupied.has(prev) && prev < HIGH_WEIGHT_ACCENT_PALETTE.length) {
      highWeightSlots.set(w.id, prev);
      occupied.add(prev);
    }
  }
  for (const w of winners) {
    if (highWeightSlots.has(w.id)) continue;
    let slot = hashThemeKey(w.id) % HIGH_WEIGHT_ACCENT_PALETTE.length;
    while (occupied.has(slot)) {
      slot = (slot + 1) % HIGH_WEIGHT_ACCENT_PALETTE.length;
    }
    highWeightSlots.set(w.id, slot);
    occupied.add(slot);
  }
  for (const [id, slot] of highWeightSlots) {
    const existingEndpointColor = endpointColors?.get(id);
    const pair = HIGH_WEIGHT_ACCENT_PALETTE[slot];
    if (!existingEndpointColor && !pair) continue;
    cardColors.set(id, existingEndpointColor ?? pair![isDark ? 1 : 0]);
    highWeightIds.add(id);
  }
  if (endpointColors) {
    for (const [id, color] of endpointColors) {
      if (cardColors.has(id)) {
        cardColors.set(id, color);
      }
    }
  }

  return { cardColors, highWeightIds, highWeightSlots, zoneColors };
}

const pulseRouteKeysCache = new WeakMap<object, readonly string[]>();

/**
 * Returns ordered logical route-identity keys for an in-flight pulse so that when a re-layout
 * regroups trunk IDs or late-branching bundles, the pulse remaps smoothly onto the updated
 * curve geometry while preserving its exact `[0, 1)` travel progress.
 * Results are cached per pulse object in a WeakMap so 120Hz RAF loops allocate 0 strings/arrays.
 */
export function pulseRouteIdentityKeys(
  pulse: Pick<DatapathPulse, "spotlight" | "direction" | "originNodeId" | "arrivalNodeId" | "passThroughNodeIds" | "hops">,
): readonly string[] {
  const cached = pulseRouteKeysCache.get(pulse);
  if (cached) return cached;
  const layer = pulse.spotlight ? "spot" : "base";
  const prefix = `${layer}:${pulse.direction}`;
  const keys: string[] = [];
  const firstHop = pulse.hops[0];
  const lastHop = pulse.hops[pulse.hops.length - 1];
  const origin = pulse.originNodeId ?? (pulse.direction === "download" ? lastHop?.toNodeId : firstHop?.fromNodeId);
  const arrival = pulse.arrivalNodeId ?? (pulse.direction === "download" ? firstHop?.fromNodeId : lastHop?.toNodeId);

  if (origin && arrival) {
    keys.push(`${prefix}:ep:${origin}->${arrival}`);
  }
  if (pulse.passThroughNodeIds.length > 0 && arrival) {
    keys.push(`${prefix}:hub:${pulse.passThroughNodeIds.join("|")}->${arrival}`);
  }
  if (origin && pulse.passThroughNodeIds.length > 0) {
    keys.push(`${prefix}:src:${origin}->${pulse.passThroughNodeIds[0]!}`);
  }
  if (firstHop?.fromNodeId && firstHop?.toNodeId) {
    keys.push(`${prefix}:hop0:${firstHop.fromNodeId}->${firstHop.toNodeId}`);
  }
  if (lastHop && lastHop !== firstHop && lastHop.fromNodeId && lastHop.toNodeId) {
    keys.push(`${prefix}:hopN:${lastHop.fromNodeId}->${lastHop.toNodeId}`);
  }
  pulseRouteKeysCache.set(pulse, keys);
  return keys;
}

/**
 * Looks up a pulse's existing continuous travel progress `[0, 1)`, checking exact connector key
 * first and falling back to logical route-identity keys when trunk IDs regroup across relayouts.
 */
export function resolveContinuousPulsePhase(
  pulse: Pick<
    DatapathPulse,
    "key" | "spotlight" | "direction" | "originNodeId" | "arrivalNodeId" | "passThroughNodeIds" | "hops" | "phaseOffset"
  >,
  phaseByKey: ReadonlyMap<string, number>,
  phaseByRoute: ReadonlyMap<string, number>,
): number | undefined {
  const exact = phaseByKey.get(pulse.key);
  if (exact !== undefined) return exact;
  const routeKeys = pulseRouteIdentityKeys(pulse);
  for (let i = 0; i < routeKeys.length; i++) {
    const remapped = phaseByRoute.get(routeKeys[i]!);
    if (remapped !== undefined) return remapped;
  }
  return undefined;
}

/** Duration (ms) a multi-hop light pulse glides across an intermediate hub card before launching out the far port. */
export const HUB_TRANSIT_MS = 140;

/** Records a pulse's updated continuous progress under both its exact key and logical route keys. */
export function recordContinuousPulsePhase(
  pulse: Pick<
    DatapathPulse,
    "key" | "spotlight" | "direction" | "originNodeId" | "arrivalNodeId" | "passThroughNodeIds" | "hops"
  >,
  phase: number,
  phaseByKey: Map<string, number>,
  phaseByRoute: Map<string, number>,
): void {
  phaseByKey.set(pulse.key, phase);
  const routeKeys = pulseRouteIdentityKeys(pulse);
  for (const routeKey of routeKeys) phaseByRoute.set(routeKey, phase);
}
