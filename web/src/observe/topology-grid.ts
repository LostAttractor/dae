import { groupTopologyRows } from "./topology-grouping.ts";
import { stripLocalDnsSuffix } from "./local-suffix.ts";
import { formatRuleReadable } from "./filter.ts";
import {
  SHRINK_COOLDOWN_TICKS,
  allocateStableSlots,
  latchGridCols,
  rememberKnownLabel,
  type BandHeightRatchet,
  type GeoShelfPlanState,
  type GeoShelfSlotState,
} from "./topology-placement.ts";
import type { TopologyNode, TopologyPort, TopologyResponse } from "./types.ts";
import type { EdgeSemantic, TopologyLayoutOptions, LayoutGroupFrame, LayoutNode, TopologyLayoutInput } from "./topology-layout-model.ts";
import {
  CARD_HEIGHT_BASE,
  CARD_HEIGHT_WITH_FOOTER,
  CARD_HEIGHT_COLLAPSED,
  SUBGRID_GAP_X,
  INTER_CLUSTER_GAP,
  FRAME_MASONRY_GAP_X,
  ZONE_FRAME_PAD_X,
  ZONE_FRAME_PAD_TOP,
  ZONE_FRAME_PAD_BOTTOM,
  INTER_ZONE_FRAME_GAP,
  SUBFRAME_PAD_X,
  SUBFRAME_PAD_TOP,
  SITE_SUBFRAME_PAD_TOP,
  SUBFRAME_PAD_BOTTOM,
  SUBFRAME_GAP_X,
  SUBFRAME_GAP_Y,
  classifyDestGeoGroup,
  isRawAddressLabel,
  packingScale,
  extractRegistrableSite,
  formatFoldedSubdomainPreview,
  isInboundCollapsedNode,
  isInboundWanPeerNode,
  chooseAspectBalancedSourceCols,
  classifySourceZone,
  compareNodesByActivity,
  classifyEdgeSemantic,
  edgeWeight,
  buildCompactFooterTags,
  computeCompactCardSize,
  relaxVerticalSlots,
  normalizeRuleKey,
  formatClusterDominantRule,
} from "./topology-layout-metrics.ts";

/**
 * Deterministic Hubble Compound Cluster Topology Layout:
 * - Zero wires slicing through card grids!
 * - High fan-out Outbound hubs (> 4 exclusive destinations) pack their destinations inside a sleek
 *   dashed Destination Cluster Frame (`via <hub>`) with a 100% wire-free 2/3/4-col grid and ONE bold
 *   horizontal Hubble Trunk Connector.
 * - Balanced Source Zone: `LAN` (> 6 -> 2-col + trunk, <= 6 -> 1-col direct) & `Local` (> 4 -> 2-col + trunk, <= 4 -> 1-col direct).
 * - Self-contained Outbound Hub Cards (236px wide, NO stretched dashed Outbounds box) aligned squarely
 *   to the vertical center of their own Destination Cluster Frame.
 * - Dominant rule deduplication: omits redundant cluster-dominant rule footers from member cards.
 * - Mathematical 2D AABB overlap-separation pass guaranteeing >= 14px clearance between ALL non-dragged cards.
 */
export function planTopologyGrid(response: TopologyLayoutInput, options: TopologyLayoutOptions) {
  const grouped = groupTopologyRows(response, options);
  if (grouped.empty) return { empty: grouped.empty };
  const {
    showPolicy, destGroupBy, availableWidth, availableHeight, zoomScale, rowGap,
    paddingX, paddingY, expandedColumns, colWidths, filteredResponse, hasOutboundColumn,
    activeColumns, channelGap, colIndexMap, coolingNodeIds, sourceColIdx,
    localDomainSuffix, collapsedMembers, bucketCounts, foldedSitesMeta, keptByCol,
    colTotals, targetSourceHeight, mergedEdgesMap, mergedPolicyLabels, activeEdges,
    nodePolicyLabels,
  } = grouped;

  // 3. Weighted barycenter crossing minimization (2 forward-backward sweeps), preserving LAN / Local source contiguity.
  const outgoing = new Map<string, { neighbor: string; weight: number }[]>();
  const incoming = new Map<string, { neighbor: string; weight: number }[]>();
  for (const edge of activeEdges) {
    const w = edgeWeight(edge);
    let out = outgoing.get(edge.source);
    if (!out) {
      out = [];
      outgoing.set(edge.source, out);
    }
    out.push({ neighbor: edge.target, weight: w });

    let inc = incoming.get(edge.target);
    if (!inc) {
      inc = [];
      incoming.set(edge.target, inc);
    }
    inc.push({ neighbor: edge.source, weight: w });
  }

  const initialRank = new Map<string, number>();
  for (const list of keptByCol) {
    list.forEach((node, idx) => initialRank.set(node.id, idx));
  }

  const orderByCol: TopologyNode[][] = keptByCol.map((list, cIdx) => {
    const column = activeColumns[cIdx]!;
    if (column === "source" && !options.frozenColumnOrder?.source?.length) {
      const lan = list.filter(n => n.kind !== "collapsed" && classifySourceZone(n) === "lan");
      const local = list.filter(n => n.kind !== "collapsed" && classifySourceZone(n) === "local");
      const wan = list.filter(n => n.kind !== "collapsed" && classifySourceZone(n) === "wan");
      const collapsed = list.filter(n => n.kind === "collapsed");
      return [...lan, ...local, ...wan, ...collapsed];
    }
    return [...list];
  });

  function positionMap(colIdx: number): Map<string, number> {
    const map = new Map<string, number>();
    orderByCol[colIdx]!.forEach((node, idx) => map.set(node.id, idx));
    return map;
  }

  function reorderColumn(colIdx: number, neighborColIdx: number, direction: "incoming" | "outgoing") {
    const column = activeColumns[colIdx]!;
    if (options.frozenColumnOrder?.[column]?.length) return;
    const list = orderByCol[colIdx]!;
    if (list.length <= 1) return;
    const neighborPos = positionMap(neighborColIdx);
    const adj = direction === "incoming" ? incoming : outgoing;

    const scores = new Map<string, number>();
    list.forEach((node, currentIndex) => {
      if (node.kind === "collapsed") {
        scores.set(node.id, Number.POSITIVE_INFINITY);
        return;
      }
      const links = adj.get(node.id);
      if (!links?.length) {
        scores.set(node.id, currentIndex);
        return;
      }
      let weightedSum = 0;
      let totalWeight = 0;
      for (const link of links) {
        const pos = neighborPos.get(link.neighbor);
        if (pos === undefined) continue;
        weightedSum += pos * link.weight;
        totalWeight += link.weight;
      }
      scores.set(node.id, totalWeight > 0 ? weightedSum / totalWeight : currentIndex);
    });

    list.sort((a, b) => {
      if (column === "source") {
        const zoneRank = (n: TopologyNode) => {
          if (n.kind === "collapsed") return 3;
          const z = classifySourceZone(n);
          return z === "lan" ? 0 : z === "local" ? 1 : 2;
        };
        const aZone = zoneRank(a);
        const bZone = zoneRank(b);
        if (aZone !== bZone) return aZone - bZone;
      }
      const sa = scores.get(a.id) ?? 0;
      const sb = scores.get(b.id) ?? 0;
      if (Math.abs(sa - sb) > 1e-6) return sa - sb;
      return (initialRank.get(a.id) ?? 0) - (initialRank.get(b.id) ?? 0);
    });
  }

  for (let pass = 0; pass < 2; pass++) {
    for (let colIdx = 1; colIdx < activeColumns.length; colIdx++) {
      reorderColumn(colIdx, colIdx - 1, "incoming");
    }
    for (let colIdx = activeColumns.length - 2; colIdx >= 0; colIdx--) {
      reorderColumn(colIdx, colIdx + 1, "outgoing");
    }
  }

  // Format clean display labels (strip repetitive local DNS suffix on source devices; compact rule cards).
  const knownLabels = options.placementCache
    ? (options.placementCache.knownLabels ??= new Map<string, string>())
    : null;
  const formatDisplay = (node: TopologyNode): { displayLabel: string; displaySublabel?: string } => {
    if (node.column === "source" && node.kind === "device") {
      let rawLabel = node.label;
      if (options.placementCache) {
        if (!isRawAddressLabel(rawLabel)) {
          rememberKnownLabel(options.placementCache, node.id, rawLabel);
        } else {
          const cachedLabel = knownLabels?.get(node.id);
          if (cachedLabel) rawLabel = cachedLabel;
        }
      }
      const { compact, strippedSuffix } = stripLocalDnsSuffix(rawLabel, localDomainSuffix);
      if (strippedSuffix) {
        return {
          displayLabel: compact,
          displaySublabel: node.sublabel || strippedSuffix.replace(/^\./, ""),
        };
      }
      if (rawLabel !== node.label) {
        return { displayLabel: rawLabel, displaySublabel: node.sublabel || node.label };
      }
    }
    if (node.id === "mitm:gateway" || node.column === "mitm") {
      return {
        displayLabel:
          node.label && node.label.toLowerCase() !== "mitm" ? node.label : "MITM · L7 & Plugins",
        displaySublabel: node.sublabel || "TLS decrypt & inspect",
      };
    }
    if (node.column === "policy" && node.kind === "rule") {
      const readable = formatRuleReadable(node.label);
      if (readable) return { displayLabel: readable, displaySublabel: node.sublabel };
    }
    return { displayLabel: node.label, displaySublabel: node.sublabel };
  };

  // Detect non-adjacent skip edges that actually skip over Policy (MITM-skip edges route organically around mitm:gateway).
  const hasInboundWanNodes = (orderByCol[sourceColIdx] ?? []).some(
    n => isInboundWanPeerNode(n) || isInboundCollapsedNode(n),
  );
  const nodeColLookup = new Map<string, number>();
  orderByCol.forEach((list, cIdx) => {
    for (const n of list) {
      const shiftedCol = hasInboundWanNodes
        ? isInboundWanPeerNode(n) || isInboundCollapsedNode(n)
          ? 0
          : cIdx + 1
        : cIdx;
      nodeColLookup.set(n.id, shiftedCol);
    }
  });
  const policyIdxForSkip = colIndexMap.get("policy") !== undefined
    ? colIndexMap.get("policy")! + (hasInboundWanNodes ? 1 : 0)
    : undefined;
  let skipEdgeCount = 0;
  for (const edge of activeEdges) {
    const sc = nodeColLookup.get(edge.source);
    const tc = nodeColLookup.get(edge.target);
    if (sc === undefined || tc === undefined || Math.abs(tc - sc) <= 1) continue;
    if (policyIdxForSkip !== undefined && sc < policyIdxForSkip && tc > policyIdxForSkip) {
      skipEdgeCount++;
    }
  }
  const bypassHeadroom = skipEdgeCount > 0 ? Math.min(54, 22 + skipEdgeCount * 8) : 0;

  // Index Linux interface hierarchy metadata (`topology.interfaces`) for interface zoning & Linux bridge expansion.
  type TopologyIface = NonNullable<TopologyResponse["interfaces"]>[number];
  const ifaceByName = new Map<string, TopologyIface>();
  const ifaceByIndex = new Map<number, TopologyIface>();
  for (const iface of filteredResponse.interfaces ?? []) {
    if (iface.name) ifaceByName.set(iface.name, iface);
    if (iface.ifindex > 0) ifaceByIndex.set(iface.ifindex, iface);
  }
  const resolveBridgeMetadata = (ifaceName: string, members: readonly TopologyNode[]) => {
    const info = ifaceByName.get(ifaceName);
    const portNames = new Set<string>();
    for (const m of members) {
      const bp = m.bridge_port?.trim();
      if (bp) portNames.add(bp);
    }
    if (info?.bridge_ports?.length) {
      for (const idx of info.bridge_ports) {
        const portIface = ifaceByIndex.get(idx);
        if (portIface?.name) portNames.add(portIface.name);
      }
    }
    for (const candidate of filteredResponse.interfaces ?? []) {
      if (
        (candidate.master_name && candidate.master_name === ifaceName) ||
        (info && info.ifindex > 0 && candidate.master_ifindex === info.ifindex)
      ) {
        if (candidate.name) portNames.add(candidate.name);
      }
    }
    const isBridge = info?.kind === "bridge" || (info?.bridge_ports?.length ?? 0) > 0 || portNames.size > 0;
    return {
      isBridge,
      portCount: portNames.size,
      kind: info?.kind,
    };
  };

  // Reserve source width before choosing the destination grid. Once card heights are
  // known, stacked source groups may use fewer columns within this budget.
  const srcList = orderByCol[sourceColIdx] ?? [];
  const lanNodes = srcList.filter(n => n.kind !== "collapsed" && classifySourceZone(n) === "lan");
  const localNodes = srcList.filter(n => n.kind !== "collapsed" && classifySourceZone(n) === "local");
  const wanNodes = srcList.filter(n => n.kind !== "collapsed" && classifySourceZone(n) === "wan");
  const srcCollapsed = srcList.filter(n => n.kind === "collapsed");

  const worldWidth = availableWidth / packingScale(availableWidth, zoomScale);
  const worldHeight = availableHeight / packingScale(availableWidth, zoomScale);
  const sourceRowPitch = CARD_HEIGHT_BASE + rowGap + 10;
  const targetWanRows = Math.max(4, Math.floor((targetSourceHeight - 80) / sourceRowPitch));
  const estLocalRows = localNodes.length > 0 ? Math.min(4, Math.ceil(localNodes.length / 2)) + 1 : 0;
  const targetLanRows = Math.max(4, targetWanRows - estLocalRows);

  const rawMaxLanCols = chooseAspectBalancedSourceCols(lanNodes.length, targetLanRows, availableWidth, 1400);
  const rawMaxLocalCols = chooseAspectBalancedSourceCols(localNodes.length, Math.max(4, Math.floor(targetWanRows * 0.45)), availableWidth, 1600);
  const rawMaxWanCols = chooseAspectBalancedSourceCols(wanNodes.length, targetWanRows, availableWidth, 1600, expandedColumns.has("source"));
  let maxLanCols = rawMaxLanCols;
  let maxLocalCols = rawMaxLocalCols;
  let maxWanCols = rawMaxWanCols;
  if (options.placementCache) {
    const tick = options.placementCache.tick ?? 0;
    const prevSrc = options.placementCache.sourceGridCols;
    const sameWidth = Boolean(prevSrc && Math.abs(prevSrc.availableWidth - availableWidth) <= 60);
    const nextLan = latchGridCols(sameWidth ? prevSrc?.lan : undefined, rawMaxLanCols, tick);
    const nextLocal = latchGridCols(sameWidth ? prevSrc?.local : undefined, rawMaxLocalCols, tick);
    const nextWan = latchGridCols(sameWidth ? prevSrc?.wan : undefined, rawMaxWanCols, tick);
    options.placementCache.sourceGridCols = {
      availableWidth,
      lan: nextLan,
      local: nextLocal,
      wan: nextWan,
    };
    maxLanCols = nextLan.cols;
    maxLocalCols = nextLocal.cols;
    maxWanCols = nextWan.cols;
  }

  // Identify Destination Compound Clusters BEFORE sizing cards so dominant-rule footer deduplication
  // shrinks redundant 82px cards cleanly to sleek 62px cards!
  const outboundColIdx = colIndexMap.get("outbound");
  const dstColIdx = colIndexMap.get("destination");
  const outOrder = outboundColIdx !== undefined ? orderByCol[outboundColIdx] ?? [] : [];
  const outRegular = outOrder.filter(n => n.kind !== "collapsed");
  const outCollapsed = outOrder.filter(n => n.kind === "collapsed");
  const mitmColIdx = colIndexMap.get("mitm");
  const gateways = mitmColIdx === undefined ? [] : orderByCol[mitmColIdx]!.filter(n => n.kind !== "collapsed");
  const routeParents = [...outRegular, ...gateways];
  const parentIds = new Set(routeParents.map(n => n.id));

  const dstList = dstColIdx !== undefined ? orderByCol[dstColIdx] ?? [] : [];
  const dstRegular = dstList.filter(n => n.kind !== "collapsed");
  const dstCollapsed = dstList.filter(n => n.kind === "collapsed");

  const parentsByDest = new Map(dstList.map(n => [
    n.id, new Set((incoming.get(n.id) ?? []).map(link => link.neighbor)),
  ]));
  const exclusiveByHub = new Map<string, TopologyNode[]>();
  const sharedDsts: TopologyNode[] = [];
  for (const dst of dstRegular) {
    const parents = parentsByDest.get(dst.id)!;
    const hubId = parents.values().next().value;
    if (parents.size === 1 && hubId !== undefined && parentIds.has(hubId)) {
      let list = exclusiveByHub.get(hubId);
      if (!list) {
        list = [];
        exclusiveByHub.set(hubId, list);
      }
      list.push(dst);
    } else {
      sharedDsts.push(dst);
    }
  }

  const isSmallFocus = Boolean(options.focusNodeIds?.size && dstRegular.length <= 8);

  interface DestClusterPlan {
    hubId?: string;
    frameId: string;
    label: string;
    clustered: boolean;
    framed: boolean;
    members: TopologyNode[];
    collapsedNodes: TopologyNode[];
    hiddenCount: number;
    dominantRule?: string;
    dominantRuleKey?: string;
    egressInterface?: string;
    semantic: EdgeSemantic;
    subCols: number;
  }

  interface DestGeoPlan {
    id: string;
    geoCode: string;
    label: string;
    members: TopologyNode[];
    semantic: EdgeSemantic;
    subCols: number;
    trunked: boolean;
    masonryCol: 0 | 1;
  }

  const destClusterPlans: DestClusterPlan[] = [];
  const geoClusterPlans: DestGeoPlan[] = [];
  const clusteredHubIds = new Set<string>();
  const destToClusterId = new Map<string, string>();
  const destToGeoFrameId = new Map<string, string>();
  const dominantRuleKeyByNode = new Map<string, string>();
  const attachedCollapsedIds = new Set<string>();

  // A gateway whose traffic terminates at its destinations is a peer of the
  // outbounds. Only a gateway forwarding to an outbound needs a separate lane.
  const parallelGateways = gateways.length > 0 && hasOutboundColumn &&
    destGroupBy === "outbound" && gateways.every(g => (outgoing.get(g.id) ?? []).every(l => parentsByDest.has(l.neighbor)));
  const dstCardW = colWidths.destination;
  if (destGroupBy === "geo") {
    const byGeo = new Map<string, { label: string; isPrivate: boolean; members: TopologyNode[] }>();
    for (const dst of dstRegular) {
      const info = classifyDestGeoGroup(dst);
      let entry = byGeo.get(info.key);
      if (!entry) {
        entry = { label: info.label, isPrivate: info.isPrivate, members: [] };
        byGeo.set(info.key, entry);
      }
      entry.members.push(dst);
    }

    const geoEntries = [...byGeo.entries()].map(([geoCode, info]) => {
      let totalRate = 0;
      let totalActive = 0;
      let totalBytes = 0;
      let totalFlows = 0;
      let hasMitm = false;
      let hasBlock = false;
      let hasDirect = false;
      let hasProxy = false;

      for (const m of info.members) {
        totalRate += (m.upload_rate_bps || 0) + (m.download_rate_bps || 0);
        totalActive += m.active_flows || 0;
        totalBytes += (m.upload_bytes || 0) + (m.download_bytes || 0);
        totalFlows += m.total_flows || 0;
        for (const link of incoming.get(m.id) ?? []) {
          const edge = mergedEdgesMap.get(`${link.neighbor}->${m.id}`);
          if (!edge) continue;
          const sem = classifyEdgeSemantic(edge);
          if (sem === "mitm") hasMitm = true;
          else if (sem === "block") hasBlock = true;
          else if (sem === "direct") hasDirect = true;
          else if (sem === "proxy") hasProxy = true;
        }
      }

      let semantic: EdgeSemantic = "mixed";
      if (hasBlock && !hasProxy && !hasDirect && !hasMitm) semantic = "block";
      else if (hasDirect && !hasProxy && !hasMitm) semantic = "direct";
      else if (hasMitm && !hasProxy && !hasDirect) semantic = "mitm";
      else if (hasProxy && !hasDirect && !hasBlock) semantic = "proxy";
      else if (info.isPrivate && !hasProxy && !hasMitm && !hasBlock) semantic = "direct";
      else if (hasProxy || hasMitm) semantic = "proxy";

      return {
        id: `geo:${geoCode}`,
        geoCode,
        label: info.label,
        isPrivate: info.isPrivate,
        members: info.members,
        semantic,
        totalRate,
        totalActive,
        totalBytes,
        totalFlows,
      };
    });

    const frozenDstIds = options.frozenColumnOrder?.destination;
    const frozenDstRank = frozenDstIds?.length
      ? new Map<string, number>(frozenDstIds.map((id, idx) => [id, idx]))
      : null;
    const minGeoFrozenRank = (members: readonly TopologyNode[]): number => {
      if (!frozenDstRank) return Number.POSITIVE_INFINITY;
      let best = Number.POSITIVE_INFINITY;
      for (const m of members) {
        const r = frozenDstRank.get(m.id);
        if (r !== undefined && r < best) best = r;
      }
      return best;
    };

    geoEntries.sort((a, b) => {
      const order = options.placementCache?.frameOrder;
      const previous = (order?.get(a.id) ?? Infinity) - (order?.get(b.id) ?? Infinity);
      if (previous) return previous;
      if (frozenDstRank) {
        const ra = minGeoFrozenRank(a.members);
        const rb = minGeoFrozenRank(b.members);
        if (ra !== rb) return ra - rb;
      }
      const aOther = a.geoCode === "OTHER" && a.totalActive === 0 && a.totalRate === 0 ? 1 : 0;
      const bOther = b.geoCode === "OTHER" && b.totalActive === 0 && b.totalRate === 0 ? 1 : 0;
      if (aOther !== bOther) return aOther - bOther;
      if (b.totalRate !== a.totalRate) return b.totalRate - a.totalRate;
      if (b.totalActive !== a.totalActive) return b.totalActive - a.totalActive;
      if (b.totalBytes !== a.totalBytes) return b.totalBytes - a.totalBytes;
      if (b.totalFlows !== a.totalFlows) return b.totalFlows - a.totalFlows;
      if (b.members.length !== a.members.length) return b.members.length - a.members.length;
      return a.geoCode.localeCompare(b.geoCode);
    });

    if (!frozenDstRank && dstColIdx !== undefined) {
      orderByCol[dstColIdx] = [...geoEntries.flatMap(e => e.members), ...dstCollapsed];
    }

    for (const entry of geoEntries) {
      geoClusterPlans.push({
        id: entry.id,
        geoCode: entry.geoCode,
        label: entry.label,
        members: entry.members,
        semantic: entry.semantic,
        subCols: 1,
        trunked: entry.members.length >= 2,
        masonryCol: 0,
      });
    }
  } else {
    // A "via" frame requires one immediate route parent for every destination it contains.
    let hasBigHubCluster = false;
    for (const hub of routeParents) {
      const members = exclusiveByHub.get(hub.id) ?? [];
      if (members.length > 4 && !isSmallFocus) {
        hasBigHubCluster = true;
        break;
      }
    }
    for (const hub of routeParents) {
      const members = exclusiveByHub.get(hub.id) ?? [];
      if (!members.length) continue;
      const clustered =
        !isSmallFocus && (members.length > 4 || (hasBigHubCluster && members.length >= 2));
      if (clustered) clusteredHubIds.add(hub.id);
    }

    // Attach any collapsed destination node exclusively fed by a clustered hub inside its cluster!
    const collapsedByHub = new Map<string, TopologyNode[]>();
    for (const cNode of dstCollapsed) {
      const parents = parentsByDest.get(cNode.id)!;
      const primaryHub = parents.values().next().value;
      if (parents.size === 1 && primaryHub && clusteredHubIds.has(primaryHub)) {
        let arr = collapsedByHub.get(primaryHub);
        if (!arr) {
          arr = [];
          collapsedByHub.set(primaryHub, arr);
        }
        arr.push(cNode);
        attachedCollapsedIds.add(cNode.id);
      }
    }

    for (const hub of routeParents) {
      const members = exclusiveByHub.get(hub.id) ?? [];
      if (!members.length) continue;
      const clustered = clusteredHubIds.has(hub.id);
      const frameId = `cluster:${hub.id}`;
      const attachedCollapsed = clustered ? collapsedByHub.get(hub.id) ?? [] : [];
      const hiddenCount = attachedCollapsed.reduce((sum, n) => sum + (n.collapsed_count || 1), 0);

      let dominantRule: string | undefined;
      let dominantRuleKey: string | undefined;
      let semantic: EdgeSemantic =
        hub.kind === "block" ? "block" : hub.kind === "direct" ? "direct" : hub.column === "mitm" || hub.mitm_flows ? "mitm" : "proxy";

      if (clustered) {
        const ruleCounts = new Map<string, { count: number; sample: string }>();
        let hasMitm = false;
        let hasBlock = false;
        let hasDirect = false;
        let hasProxy = false;

        for (const m of members) {
          const edge = mergedEdgesMap.get(`${hub.id}->${m.id}`);
          if (edge) {
            const sem = classifyEdgeSemantic(edge);
            if (sem === "mitm") hasMitm = true;
            else if (sem === "block") hasBlock = true;
            else if (sem === "direct") hasDirect = true;
            else if (sem === "proxy") hasProxy = true;
          }
          const candidateRules: string[] = [];
          if (edge?.rules?.length) candidateRules.push(edge.rules[0]!);
          else {
            const ruleTag = m.tags?.find(t => /^rule:/i.test(t.trim()));
            if (ruleTag) candidateRules.push(ruleTag);
          }
          for (const r of candidateRules) {
            const key = normalizeRuleKey(r);
            if (!key) continue;
            const prev = ruleCounts.get(key);
            if (prev) prev.count += 1;
            else ruleCounts.set(key, { count: 1, sample: r });
          }
        }

        if (hasBlock && !hasProxy && !hasDirect && !hasMitm) semantic = "block";
        else if (hasDirect && !hasProxy && !hasMitm) semantic = "direct";
        else if (hasMitm && !hasProxy && !hasDirect) semantic = "mitm";
        else if (hasProxy || hasMitm) semantic = "proxy";

        let topEntry: { key: string; count: number; sample: string } | null = null;
        for (const [key, info] of ruleCounts) {
          if (!topEntry || info.count > topEntry.count) {
            topEntry = { key, count: info.count, sample: info.sample };
          }
        }
        if (topEntry && topEntry.count >= 2 && topEntry.count >= members.length * 0.5) {
          dominantRuleKey = topEntry.key;
          dominantRule = formatClusterDominantRule(topEntry.sample, hub.label);
          for (const m of members) {
            dominantRuleKeyByNode.set(m.id, dominantRuleKey);
          }
        }

        for (const m of members) destToClusterId.set(m.id, frameId);
        for (const c of attachedCollapsed) destToClusterId.set(c.id, frameId);
      }

      destClusterPlans.push({
        hubId: hub.id,
        frameId,
        label: hub.kind === "inbound" ? hub.label : `via ${hub.label}`,
        clustered,
        framed: true,
        members,
        collapsedNodes: attachedCollapsed,
        hiddenCount,
        dominantRule,
        dominantRuleKey,
        ...(hub.egress_interface?.trim() ? { egressInterface: hub.egress_interface.trim() } : {}),
        semantic,
        subCols: 1,
      });
    }

    // A gateway can terminate a route before the outbound tier. Keep its branch beside
    // the outbounds that reach the same destinations, preserving their relative order.
    for (const gateway of gateways) {
      const idx = destClusterPlans.findIndex(plan => plan.hubId === gateway.id);
      if (idx < 0 || !outRegular.length) continue;
      const [plan] = destClusterPlans.splice(idx, 1);
      const peers = new Set<string>();
      for (const dst of sharedDsts) {
        const parents = parentsByDest.get(dst.id)!;
        if (parents.has(gateway.id)) for (const parent of parents) peers.add(parent);
      }
      const ranks = destClusterPlans.flatMap((p, i) => p.hubId && peers.has(p.hubId) ? [i] : []);
      const middle = destClusterPlans.length / 2;
      const peer = ranks[Math.floor(ranks.length / 2)];
      const slot = peer === undefined ? Math.floor(middle) : peer < middle ? peer + 1 : peer;
      destClusterPlans.splice(slot, 0, plan!);
    }

    if (sharedDsts.length) {
      const allMultiParent = sharedDsts.every(n => parentsByDest.get(n.id)!.size > 1);
      const clustered = !isSmallFocus && allMultiParent &&
        (sharedDsts.length > 4 || (sharedDsts.length >= 3 && clusteredHubIds.size > 0));
      const framedHubCount = destClusterPlans.filter(p => p.framed && p.hubId).length;
      const framed = clustered || (!isSmallFocus && !gateways.length && framedHubCount >= 2 && allMultiParent);
      const contributors = new Set(sharedDsts.flatMap(n => [...parentsByDest.get(n.id)!]));
      const frameId = "cluster:shared";
      if (framed) for (const n of sharedDsts) destToClusterId.set(n.id, frameId);
      let slot = destClusterPlans.length;
      // Keep `Multi-path` (`cluster:shared`) anchored cleanly at the bottom of `destClusterPlans` in standard
      // outbound layouts so instantaneous contributor changes never re-splice it between primary hub bands;
      // only position beside a terminal MITM gateway when one is active.
      if (gateways.length > 0) {
        const ranks = destClusterPlans.flatMap((plan, i) => plan.hubId && contributors.has(plan.hubId) ? [i] : []);
        const peer = ranks[0];
        if (ranks.length > 1) slot = ranks[Math.floor(ranks.length / 2)]!;
        else if (peer !== undefined && gateways.some(n => contributors.has(n.id))) {
          slot = peer < destClusterPlans.length / 2 ? peer + 1 : peer;
        }
      }
      destClusterPlans.splice(slot, 0, {
        frameId, label: "Multi-path", clustered, framed, members: sharedDsts, collapsedNodes: [],
        hiddenCount: 0, semantic: "mixed", subCols: 1,
      });
    }

    // Latch `By Outbound` destination band vertical order across live ticks so neither `cluster:shared`
    // (`Multi-path`) nor sibling `via <hub>` bands can swap positions on instantaneous contributor/rate churn.
    if (options.placementCache && destClusterPlans.length > 1) {
      const bandOrder = (options.placementCache.destBandOrder ??= new Map<string, number>());
      if (bandOrder.size > 0) {
        const indexed = destClusterPlans.map((plan, naturalIdx) => ({
          plan,
          naturalIdx,
          stickyRank: bandOrder.get(plan.frameId),
        }));
        indexed.sort((a, b) => {
          if (a.stickyRank !== undefined && b.stickyRank !== undefined) {
            return a.stickyRank - b.stickyRank || a.naturalIdx - b.naturalIdx;
          }
          if (a.stickyRank !== undefined) return -1;
          if (b.stickyRank !== undefined) return 1;
          return a.naturalIdx - b.naturalIdx;
        });
        for (let i = 0; i < indexed.length; i++) {
          destClusterPlans[i] = indexed[i]!.plan;
        }
      }
      for (let i = 0; i < destClusterPlans.length; i++) {
        const fid = destClusterPlans[i]!.frameId;
        if (!bandOrder.has(fid)) {
          bandOrder.set(fid, bandOrder.size);
        }
      }
      while (bandOrder.size > 64) {
        const oldestKey = bandOrder.keys().next().value;
        if (oldestKey === undefined) break;
        bandOrder.delete(oldestKey);
      }
    }
  }

  const unattachedDstCollapsed = dstCollapsed.filter(n => !attachedCollapsedIds.has(n.id));

  // Precompute deterministic compact card sizes for every visible node (deduplicating dominant cluster rules!).
  const cardMeta = new Map<
    string,
    {
      width: number;
      height: number;
      footerTags: string[];
      footerTagTitle?: string;
      policyLabels?: string[];
      dnatBadge?: string;
      bridgePortBadge?: string;
      egressInterfaceBadge?: string;
      portOffsets: Array<{ port: TopologyPort; offsetY: number }>;
    }
  >();

  for (let colIdx = 0; colIdx < activeColumns.length; colIdx++) {
    const column = activeColumns[colIdx]!;
    const colW = colWidths[column];
    for (const node of orderByCol[colIdx]!) {
      const pLabels = nodePolicyLabels.get(node.id);
      let footerEntries = buildCompactFooterTags(node, pLabels);
      const domRuleKey = dominantRuleKeyByNode.get(node.id);
      if (domRuleKey && footerEntries.length > 0) {
        footerEntries = footerEntries.filter(entry => {
          if (!entry.isRule) return true;
          return normalizeRuleKey(entry.raw) !== domRuleKey;
        });
      }
      const dnatBadge = options.dnatBadgesByNodeId?.get(node.id);
      const bridgePortBadge = node.bridge_port?.trim()
        ? node.bridge_vlan && node.bridge_vlan > 0
          ? `${node.bridge_port.trim()}.${node.bridge_vlan}`
          : node.bridge_port.trim()
        : undefined;
      const egressInterfaceBadge =
        node.column === "outbound" && node.egress_interface?.trim() ? node.egress_interface.trim() : undefined;
      if (dnatBadge) {
        // Show DNAT translation cleanly as the primary footer row when present.
        footerEntries = [{ display: `DNAT ${dnatBadge}`, raw: `DNAT ${dnatBadge}`, isRule: false }, ...footerEntries].slice(0, 2);
      } else if (bridgePortBadge && footerEntries.length === 0 && (node.column === "source" || node.id.startsWith("dst:lan:"))) {
        footerEntries = [{ display: `port: ${bridgePortBadge}`, raw: `bridge_port: ${bridgePortBadge}`, isRule: false }];
      } else if (egressInterfaceBadge && footerEntries.length === 0) {
        footerEntries = [{ display: `↗ ${egressInterfaceBadge}`, raw: `egress: ${egressInterfaceBadge}`, isRule: false }];
      }
      const footerTags = footerEntries.map(e => e.display);
      const footerTagTitle = footerEntries[0]?.raw;
      const effectiveFooterTags =
        footerTags.length > 0
          ? footerTags
          : foldedSitesMeta.has(node.id)
            ? [foldedSitesMeta.get(node.id)!.site]
            : footerTags;
      const sized = computeCompactCardSize(node, colW, effectiveFooterTags, options.nodeHeight);
      cardMeta.set(node.id, {
        width: sized.width,
        height: sized.height,
        footerTags,
        ...(footerTagTitle && footerTagTitle !== footerTags[0] ? { footerTagTitle } : {}),
        policyLabels: pLabels,
        ...(dnatBadge ? { dnatBadge } : {}),
        ...(bridgePortBadge ? { bridgePortBadge } : {}),
        ...(egressInterfaceBadge ? { egressInterfaceBadge } : {}),
        portOffsets: sized.portOffsets,
      });
    }
  }

  // 4. Compound Hub-Clustered 2D Placement!
  const cardsTopY = paddingY + bypassHeadroom + ZONE_FRAME_PAD_TOP;
  const targetH = Math.max(420, availableHeight - cardsTopY - 40);
  const maxSingleColRows = Math.max(5, Math.floor(targetH / (CARD_HEIGHT_WITH_FOOTER + rowGap)));

  const placedCoords = new Map<string, { x: number; y: number; gridRow: number; gridCol: number }>();

  function packSubGrid(
    nodes: readonly TopologyNode[],
    startX: number,
    startY: number,
    subCols: number,
    cardW: number,
    gapX: number,
    gapY: number,
    tableKey?: string,
  ): { width: number; height: number; bottomY: number } {
    if (!nodes.length) return { width: 0, height: 0, bottomY: startY };
    const cols = options.placementCache ? Math.max(1, subCols) : Math.max(1, Math.min(subCols, nodes.length));

    // Deterministic 2D In-Place Slot Table: pins incumbents to exact `(row, col)` cells,
    // reuses freed cells in-place for newly arriving cards, and guarantees ZERO column-0 pileups.
    const assignment = allocateStableSlots(
      tableKey ?? `grid:${nodes[0]!.column}:${cols}`,
      nodes.map(n => n.id),
      cols,
      options.placementCache,
    );
    const actualCols = Math.max(1, assignment.usedCols);
    const totalGridW = actualCols * cardW + (actualCols - 1) * gapX;

    const rows: Array<Array<TopologyNode | undefined>> = Array.from(
      { length: assignment.rowCount },
      () => new Array<TopologyNode | undefined>(actualCols),
    );
    for (const node of nodes) {
      const pos = assignment.coords.get(node.id);
      if (!pos) continue;
      rows[pos.row]![pos.col] = node;
    }

    let cy = startY;
    for (let r = 0; r < rows.length; r++) {
      const rowSlice = rows[r]!;
      let maxRowH = 0;
      for (let c = 0; c < actualCols; c++) {
        const node = rowSlice[c];
        if (!node) continue;
        const h = cardMeta.get(node.id)!.height;
        if (h > maxRowH) maxRowH = h;
      }
      if (maxRowH <= 0) continue;
      for (let c = 0; c < actualCols; c++) {
        const node = rowSlice[c];
        if (!node) continue;
        const x = startX + c * (cardW + gapX);
        placedCoords.set(node.id, { x, y: cy, gridRow: r, gridCol: c });
      }
      cy += maxRowH + (r < rows.length - 1 ? gapY : 0);
    }
    return { width: totalGridW, height: cy - startY, bottomY: cy };
  }

  // 4a. Source Zone (`LAN` interface-partitioned frames w/ expandable Linux bridge ports, `Local`, and `WAN` inbound frames)
  interface SourceZonePlan {
    id: string;
    kind: "lan" | "local" | "wan";
    label: string;
    interfaceName?: string;
    interfaceKind?: string;
    isBridge?: boolean;
    bridgePortCount?: number;
    bridgeExpanded?: boolean;
    nodes: TopologyNode[];
    collapsedNode?: TopologyNode;
    hiddenCount?: number;
    cols: number;
    trunked: boolean;
    boxWidth: number;
  }
  interface PlannedBridgePortSubFrame {
    id: string;
    parentGroupId: string;
    interfaceName: string;
    bridgePortName: string;
    interfaceKind?: string;
    members: TopologyNode[];
  }

  let lanCols = maxLanCols;
  let localCols = maxLocalCols;
  if (availableWidth >= 900 && maxLanCols >= 2 && maxLocalCols <= 2 && localNodes.length >= 3) {
    localCols = 2;
    if (maxLanCols > 2 && lanNodes.length <= 24) {
      const previousHeight = estimateGridBlockHeight(lanNodes, maxLanCols, false) + estimateGridBlockHeight(localNodes, maxLocalCols, false);
      const pairedHeight = estimateGridBlockHeight(lanNodes, 2, false) + estimateGridBlockHeight(localNodes, 2, false);
      const overflowHeight = srcCollapsed.length ? estimateGridBlockHeight(srcCollapsed, 1, true) + rowGap * 2 : 0;
      // Leave both frames, the space between them, and the canvas fit margins clear.
      const room = worldHeight - cardsTopY - INTER_ZONE_FRAME_GAP - ZONE_FRAME_PAD_TOP
        - ZONE_FRAME_PAD_BOTTOM - paddingY - 12 - 32 - overflowHeight;
      if (pairedHeight <= Math.max(previousHeight, room)) lanCols = 2;
      else if (localNodes.length >= 3) localCols = 3;
    }
  }

  const lanZonePlans: SourceZonePlan[] = [];
  if (lanNodes.length > 0) {
    const byLanIface = new Map<string, TopologyNode[]>();
    for (const n of lanNodes) {
      const iface = n.interface?.trim() || "";
      let list = byLanIface.get(iface);
      if (!list) {
        list = [];
        byLanIface.set(iface, list);
      }
      list.push(n);
    }
    const concreteLanIfaces = [...byLanIface.keys()].filter(Boolean);
    if (concreteLanIfaces.length === 0) {
      // Legacy / interface-less topology: preserve exact single `zone:lan` frame.
      lanZonePlans.push({
        id: "zone:lan",
        kind: "lan",
        label: "LAN",
        nodes: lanNodes,
        cols: lanCols,
        trunked: lanCols > 1,
        boxWidth: 0,
      });
    } else {
      const orderedKeys = [...byLanIface.keys()].sort((a, b) => {
        if (!a) return 1;
        if (!b) return -1;
        return a.localeCompare(b);
      });
      const singleLanZone = orderedKeys.length === 1;
      for (const ifaceName of orderedKeys) {
        const members = byLanIface.get(ifaceName)!;
        const bridgeMeta = ifaceName ? resolveBridgeMetadata(ifaceName, members) : { isBridge: false, portCount: 0, kind: undefined };
        const canExpand = bridgeMeta.isBridge && members.some(m => Boolean(m.bridge_port?.trim()));
        const bridgeExpanded = canExpand ? options.expandedBridges?.has(ifaceName) ?? false : undefined;
        const zoneCols = singleLanZone
          ? lanCols
          : members.length > 24
            ? Math.min(lanCols, Math.ceil(Math.sqrt(members.length * 0.65)))
            : members.length >= 5
              ? Math.min(lanCols, 2)
              : 1;
        lanZonePlans.push({
          id: singleLanZone || !ifaceName ? "zone:lan" : `zone:lan:${ifaceName}`,
          kind: "lan",
          label: ifaceName ? `LAN · ${ifaceName}` : "LAN",
          ...(ifaceName ? { interfaceName: ifaceName } : {}),
          ...(bridgeMeta.kind ? { interfaceKind: bridgeMeta.kind } : {}),
          ...(bridgeMeta.isBridge
            ? {
                isBridge: true,
                bridgePortCount: bridgeMeta.portCount,
                bridgeExpanded,
              }
            : {}),
          nodes: members,
          cols: zoneCols,
          trunked: zoneCols > 1 || bridgeExpanded === true,
          boxWidth: 0,
        });
      }
    }
  }

  const wanCollapsedByIface = new Map<string, TopologyNode>();
  const genericSrcCollapsed: TopologyNode[] = [];
  for (const cNode of srcCollapsed) {
    if (isInboundCollapsedNode(cNode)) {
      const iface = cNode.interface?.trim() || "";
      wanCollapsedByIface.set(iface, cNode);
    } else {
      genericSrcCollapsed.push(cNode);
    }
  }

  const wanZonePlans: SourceZonePlan[] = [];
  if (wanNodes.length > 0 || wanCollapsedByIface.size > 0) {
    const byWanIface = new Map<string, TopologyNode[]>();
    for (const n of wanNodes) {
      const iface = n.interface?.trim() || "";
      let list = byWanIface.get(iface);
      if (!list) {
        list = [];
        byWanIface.set(iface, list);
      }
      list.push(n);
    }
    for (const iface of wanCollapsedByIface.keys()) {
      if (!byWanIface.has(iface)) byWanIface.set(iface, []);
    }
    const orderedWanKeys = [...byWanIface.keys()].sort((a, b) => {
      if (!a) return 1;
      if (!b) return -1;
      return a.localeCompare(b);
    });
    const singleWanZone = orderedWanKeys.length === 1;
    for (const ifaceName of orderedWanKeys) {
      const members = byWanIface.get(ifaceName)!;
      const collapsedNode = wanCollapsedByIface.get(ifaceName);
      const info = ifaceName ? ifaceByName.get(ifaceName) : undefined;
      const zoneCols = singleWanZone
        ? maxWanCols
        : members.length > 24
          ? Math.min(maxWanCols, Math.ceil(Math.sqrt(members.length * 0.65)))
          : members.length >= 5
            ? Math.min(maxWanCols, 2)
            : 1;
      wanZonePlans.push({
        id: ifaceName ? `zone:wan:${ifaceName}` : "zone:wan",
        kind: "wan",
        label: ifaceName ? `WAN · ${ifaceName}` : "WAN",
        ...(ifaceName ? { interfaceName: ifaceName } : {}),
        ...(info?.kind ? { interfaceKind: info.kind } : {}),
        nodes: members,
        ...(collapsedNode
          ? { collapsedNode, hiddenCount: collapsedNode.collapsed_count || 1 }
          : {}),
        cols: zoneCols,
        trunked: zoneCols > 1,
        boxWidth: 0,
      });
    }
  }

  const hasInboundColumn = wanZonePlans.length > 0;
  const lanTrunked = lanZonePlans.some(p => p.trunked);
  const localTrunked = localCols > 1;
  const srcCols = Math.max(lanCols, localCols, maxWanCols);
  const srcCardW = colWidths.source;
  const placedWanIds: string[] = [];
  const placedSourceIds: string[] = [];
  const plannedBridgePortSubFrames: PlannedBridgePortSubFrame[] = [];
  const sourceNodeToZoneId = new Map<string, string>();
  const trunkedSourceZoneIds = new Set<string>();

  // 4a-0. On-Demand Col 0: Inbound WAN Peers placed cleanly to the LEFT of Col 1 (Unified LAN / Local)!
  // Collapses to 0px width whenever no inbound peers exist (standard 3-col layout 100% untouched).
  const wanStartX = paddingX + ZONE_FRAME_PAD_X;
  let wanCursorY = cardsTopY;
  let wanZoneMaxRight = wanStartX + srcCardW;
  let wanTotalHeight = 0;

  if (hasInboundColumn) {
    let placedAnyWanZone = false;
    for (const plan of wanZonePlans) {
      if (placedAnyWanZone) wanCursorY += INTER_ZONE_FRAME_GAP + ZONE_FRAME_PAD_TOP;
      const box = packSubGrid(plan.nodes, wanStartX, wanCursorY, plan.cols, srcCardW, SUBGRID_GAP_X, rowGap, plan.id);
      plan.boxWidth = box.width;
      wanZoneMaxRight = Math.max(wanZoneMaxRight, wanStartX + box.width);
      wanCursorY = box.bottomY;
      if (plan.collapsedNode) {
        const cMeta = cardMeta.get(plan.collapsedNode.id)!;
        if (plan.nodes.length > 0) wanCursorY += rowGap;
        const cX = wanStartX + Math.max(0, Math.round((plan.boxWidth - cMeta.width) / 2));
        placedCoords.set(plan.collapsedNode.id, { x: cX, y: wanCursorY, gridRow: 0, gridCol: 0 });
        plan.boxWidth = Math.max(plan.boxWidth, cMeta.width);
        wanZoneMaxRight = Math.max(wanZoneMaxRight, wanStartX + plan.boxWidth);
        wanCursorY += cMeta.height;
        placedWanIds.push(plan.collapsedNode.id);
        sourceNodeToZoneId.set(plan.collapsedNode.id, plan.id);
      }
      for (const n of plan.nodes) {
        placedWanIds.push(n.id);
        sourceNodeToZoneId.set(n.id, plan.id);
      }
      if (plan.trunked) trunkedSourceZoneIds.add(plan.id);
      placedAnyWanZone = true;
    }
    // Right-align narrower WAN zones to Col 0's exit spine so inbound links exit cleanly into the Col 0 -> Col 1 gutter!
    for (const plan of wanZonePlans) {
      if ((plan.nodes.length > 0 || plan.collapsedNode) && wanStartX + plan.boxWidth < wanZoneMaxRight) {
        const dx = wanZoneMaxRight - (wanStartX + plan.boxWidth);
        for (const n of plan.nodes) {
          const pos = placedCoords.get(n.id);
          if (pos) pos.x += dx;
        }
        if (plan.collapsedNode) {
          const cPos = placedCoords.get(plan.collapsedNode.id);
          if (cPos) cPos.x += dx;
        }
      }
    }
    wanTotalHeight = Math.max(0, wanCursorY - cardsTopY);
  }

  const inboundGap = Math.max(88, Math.round(channelGap * 0.82));
  const hasInternalSourceCards = lanZonePlans.length > 0 || localNodes.length > 0 || genericSrcCollapsed.length > 0;
  const srcStartX = hasInboundColumn
    ? wanZoneMaxRight + ZONE_FRAME_PAD_X + inboundGap + ZONE_FRAME_PAD_X
    : paddingX + ZONE_FRAME_PAD_X;
  let srcCursorY = cardsTopY;
  let srcZoneMaxRight = hasInternalSourceCards ? srcStartX + srcCardW : wanZoneMaxRight;

  const packSourceZonePlan = (plan: SourceZonePlan, addLeadingGap: boolean) => {
    if (addLeadingGap) srcCursorY += INTER_ZONE_FRAME_GAP + ZONE_FRAME_PAD_TOP;
    if (plan.bridgeExpanded && plan.interfaceName) {
      const byPort = new Map<string, TopologyNode[]>();
      for (const n of plan.nodes) {
        const port = n.bridge_port?.trim() || "";
        let arr = byPort.get(port);
        if (!arr) {
          arr = [];
          byPort.set(port, arr);
        }
        arr.push(n);
      }
      const orderedPorts = [...byPort.keys()].sort((a, b) => {
        if (!a) return 1;
        if (!b) return -1;
        return a.localeCompare(b);
      });
      let innerY = srcCursorY + SUBFRAME_PAD_TOP;
      let maxSubW = 0;
      for (let pi = 0; pi < orderedPorts.length; pi++) {
        const portName = orderedPorts[pi]!;
        const members = byPort.get(portName)!;
        if (pi > 0) innerY += SUBFRAME_GAP_Y + SUBFRAME_PAD_TOP;
        const portCols = Math.min(plan.cols, Math.max(1, members.length));
        const portBox = packSubGrid(
          members,
          srcStartX + SUBFRAME_PAD_X,
          innerY,
          portCols,
          srcCardW,
          SUBGRID_GAP_X,
          rowGap,
          `zone:bridge:${plan.interfaceName}:${portName}`,
        );
        maxSubW = Math.max(maxSubW, portBox.width + SUBFRAME_PAD_X * 2);
        innerY = portBox.bottomY + SUBFRAME_PAD_BOTTOM;
        plannedBridgePortSubFrames.push({
          id: `bridge_port:${plan.interfaceName}:${portName}`,
          parentGroupId: plan.id,
          interfaceName: plan.interfaceName,
          bridgePortName: portName,
          interfaceKind: ifaceByName.get(portName)?.kind,
          members,
        });
      }
      plan.boxWidth = maxSubW;
      srcZoneMaxRight = Math.max(srcZoneMaxRight, srcStartX + maxSubW);
      srcCursorY = innerY;
    } else {
      const box = packSubGrid(plan.nodes, srcStartX, srcCursorY, plan.cols, srcCardW, SUBGRID_GAP_X, rowGap, plan.id);
      plan.boxWidth = box.width;
      srcZoneMaxRight = Math.max(srcZoneMaxRight, srcStartX + box.width);
      srcCursorY = box.bottomY;
    }
    if (plan.collapsedNode) {
      const cMeta = cardMeta.get(plan.collapsedNode.id)!;
      if (plan.nodes.length > 0) srcCursorY += rowGap;
      const cX = srcStartX + Math.max(0, Math.round((plan.boxWidth - cMeta.width) / 2));
      placedCoords.set(plan.collapsedNode.id, { x: cX, y: srcCursorY, gridRow: 0, gridCol: 0 });
      plan.boxWidth = Math.max(plan.boxWidth, cMeta.width);
      srcZoneMaxRight = Math.max(srcZoneMaxRight, srcStartX + plan.boxWidth);
      srcCursorY += cMeta.height;
      placedSourceIds.push(plan.collapsedNode.id);
      sourceNodeToZoneId.set(plan.collapsedNode.id, plan.id);
    }
    for (const n of plan.nodes) {
      placedSourceIds.push(n.id);
      sourceNodeToZoneId.set(n.id, plan.id);
    }
    if (plan.trunked) trunkedSourceZoneIds.add(plan.id);
  };

  let placedAnySourceZone = false;
  for (const plan of lanZonePlans) {
    packSourceZonePlan(plan, placedAnySourceZone);
    placedAnySourceZone = true;
  }

  let localBoxWidth = 0;
  let localBoxHeight = 0;
  if (localNodes.length > 0) {
    if (placedAnySourceZone) srcCursorY += INTER_ZONE_FRAME_GAP + ZONE_FRAME_PAD_TOP;
    const localBox = packSubGrid(localNodes, srcStartX, srcCursorY, localCols, srcCardW, SUBGRID_GAP_X, rowGap, "zone:local");
    localBoxWidth = localBox.width;
    localBoxHeight = localBox.height;
    srcZoneMaxRight = Math.max(srcZoneMaxRight, srcStartX + localBox.width);
    srcCursorY = localBox.bottomY;
    for (const n of localNodes) {
      placedSourceIds.push(n.id);
      sourceNodeToZoneId.set(n.id, "zone:local");
    }
    if (localTrunked) trunkedSourceZoneIds.add("zone:local");
    placedAnySourceZone = true;
  }

  // Right-align every Col 1 internal Source Zone frame (`LAN`, `Local`) to the Source column's RIGHT exit spine
  // so narrower 1-col zones flush-exit cleanly into the source->outbound gutter without scraping sibling corners!
  for (const plan of lanZonePlans) {
    if ((plan.nodes.length > 0 || plan.collapsedNode) && srcStartX + plan.boxWidth < srcZoneMaxRight) {
      const dx = srcZoneMaxRight - (srcStartX + plan.boxWidth);
      for (const n of plan.nodes) {
        const pos = placedCoords.get(n.id);
        if (pos) pos.x += dx;
      }
      if (plan.collapsedNode) {
        const cPos = placedCoords.get(plan.collapsedNode.id);
        if (cPos) cPos.x += dx;
      }
    }
  }
  if (localNodes.length > 0 && srcStartX + localBoxWidth < srcZoneMaxRight) {
    const dx = srcZoneMaxRight - (srcStartX + localBoxWidth);
    for (const n of localNodes) {
      const pos = placedCoords.get(n.id);
      if (pos) pos.x += dx;
    }
  }

  if (genericSrcCollapsed.length > 0) {
    srcCursorY += rowGap + ZONE_FRAME_PAD_BOTTOM + 6;
    const collapsedStartX = srcZoneMaxRight - srcCardW;
    for (const cNode of genericSrcCollapsed) {
      placedCoords.set(cNode.id, { x: collapsedStartX, y: srcCursorY, gridRow: 0, gridCol: 0 });
      srcCursorY += cardMeta.get(cNode.id)!.height + rowGap;
      placedSourceIds.push(cNode.id);
    }
  }
  const srcTotalHeight = Math.max(0, srcCursorY - cardsTopY);

  let prevZoneRight = srcZoneMaxRight + ZONE_FRAME_PAD_X;

  // 4b. Reserve X positions for optional Policy tier, on-demand MITM Gateway tier, Outbound Hubs, and Destination tier.
  const policyColIdx = colIndexMap.get("policy");
  let polStartX = prevZoneRight + channelGap;
  let polMaxRight = polStartX + colWidths.policy;
  if (policyColIdx !== undefined) {
    const polRegular = (orderByCol[policyColIdx] ?? []).filter(n => n.kind !== "collapsed");
    const polCols = polRegular.length > maxSingleColRows ? 2 : 1;
    polMaxRight = polStartX + polCols * colWidths.policy + (polCols - 1) * SUBGRID_GAP_X;
    prevZoneRight = polMaxRight + ZONE_FRAME_PAD_X;
  }

  let mitmStartX = prevZoneRight + channelGap;
  if (mitmColIdx !== undefined && !parallelGateways) {
    prevZoneRight = mitmStartX + colWidths.mitm;
  }

  const outboundStartX = prevZoneRight + channelGap;
  const outCardW = colWidths.outbound;
  const outboundRight = hasOutboundColumn ? outboundStartX + outCardW : prevZoneRight;

  // 4c. Destination Tier — pack clustered frames (`via <hub>` or Geo country zones) with widescreen 4-5 cols & 2-col masonry!
  const dstStartX = outboundRight + channelGap + ZONE_FRAME_PAD_X;
  const pitch = dstCardW + SUBGRID_GAP_X;
  const effectiveDstBudgetW = Math.max(2 * pitch, worldWidth - dstStartX - paddingX);
  const destRows = destGroupBy === "geo"
    ? geoClusterPlans.map(p => ({ cards: p.members, framed: true, geoShelves: 0 }))
    : destClusterPlans.map(p => {
        let geoShelves = 0;
        if (p.clustered && p.members.length >= 2) {
          const geoSet = new Set<string>();
          for (const m of p.members) geoSet.add(classifyDestGeoGroup(m).key);
          if (geoSet.size >= 2) geoShelves = geoSet.size;
        }
        return { cards: [...p.members, ...p.collapsedNodes], framed: p.framed, geoShelves };
      });
  // A tall branch can consume the entire viewport height while leaving
  // horizontal space at the resulting fit scale. Widen its grid until the
  // next limiting dimension is the width rather than the height.
  const widthBudget = Math.max(2, Math.floor((effectiveDstBudgetW - ZONE_FRAME_PAD_X * 2 + SUBGRID_GAP_X) / pitch));
  const framedBranches = destRows.filter(p => p.framed);
  const largestBranch = Math.max(1, ...destRows.map(p => (p.framed ? p.cards.length : 1)));
  // Multi-band busy routers stack multiple destination frames vertically; factor total stacked cards
  // into balanced widescreen aspect ratio (targeting ~16:10) while keeping single-branch graphs compact!
  const totalFramedCards = framedBranches.reduce((sum, p) => sum + p.cards.length, 0);
  const effectiveAspectCards =
    framedBranches.length >= 2
      ? Math.max(largestBranch, Math.round(totalFramedCards * 0.72))
      : largestBranch;
  // Start small. A few destinations on a wide screen should still form a
  // readable block; widen only when an extra column genuinely improves fit scale.
  const frameAspect = Math.min(2, availableWidth / Math.max(1, availableHeight));
  const balancedCols = Math.ceil(Math.sqrt(effectiveAspectCards * frameAspect * (CARD_HEIGHT_BASE + rowGap) / pitch));
  const initialCols = Math.min(widthBudget, Math.max(2, balancedCols));
  const estimateFitScaleForCols = (cols: number): number => {
    const branchHeight = destRows.reduce((sum, p, idx) => {
      const shelvesPerRow = Math.max(2, Math.floor(cols * 0.75));
      const extraGeoShelves =
        p.geoShelves >= 2 ? Math.max(1, Math.ceil(p.geoShelves / shelvesPerRow)) : 0;
      const geoOverhead = extraGeoShelves * (SUBFRAME_PAD_TOP + SUBFRAME_PAD_BOTTOM + SUBFRAME_GAP_Y);
      const gap = idx > 0 ? INTER_CLUSTER_GAP : 0;
      return sum + gap + estimateGridBlockHeight(p.cards, p.framed ? cols : 1, p.framed) + geoOverhead;
    }, 0);
    const estimatedHeight =
      Math.max(srcTotalHeight, branchHeight + unattachedDstCollapsed.length * (CARD_HEIGHT_COLLAPSED + INTER_CLUSTER_GAP)) +
      cardsTopY +
      paddingY;
    const estimatedWidth = dstStartX + cols * pitch + ZONE_FRAME_PAD_X + paddingX;
    return Math.min(1, availableWidth / Math.max(1, estimatedWidth), availableHeight / Math.max(1, estimatedHeight));
  };
  let maxColsByWidth = initialCols;
  let bestFitScale = estimateFitScaleForCols(initialCols);
  const maxSearchCols = Math.min(largestBranch, 12);
  for (let cols = initialCols + 1; cols <= maxSearchCols; cols++) {
    const nextScale = estimateFitScaleForCols(cols);
    if (nextScale > bestFitScale + 0.003) {
      bestFitScale = nextScale;
      maxColsByWidth = cols;
    } else if (nextScale < bestFitScale - 0.01) {
      break;
    }
  }
  // Latch `maxColsByWidth` across live ticks at the same viewport width & mode so minor card count
  // fluctuations never oscillate column counts (e.g. 5 <-> 6) and wipe pinned 2D slot tables.
  if (options.placementCache) {
    const tick = options.placementCache.tick ?? 0;
    const prev = options.placementCache.bandMaxCols;
    let nextShrinkSinceTick: number | undefined;
    if (
      prev &&
      prev.destGroupBy === destGroupBy &&
      Math.abs(prev.availableWidth - availableWidth) <= 60
    ) {
      const latchedScale = estimateFitScaleForCols(prev.cols);
      if (maxColsByWidth > prev.cols) {
        // Grow immediately only if the wider grid improves fit meaningfully (> +0.08).
        if (bestFitScale <= latchedScale + 0.08) {
          maxColsByWidth = prev.cols;
        }
      } else if (maxColsByWidth < prev.cols) {
        // Hold latched column count across transient dips until SHRINK_COOLDOWN_TICKS elapse,
        // unless a massive structural collapse drops branch count sharply.
        const massiveDrop = largestBranch <= Math.max(4, prev.cols) && bestFitScale > latchedScale + 0.20;
        if (!massiveDrop) {
          const shrinkStart = prev.shrinkSinceTick ?? tick;
          if (tick - shrinkStart < SHRINK_COOLDOWN_TICKS) {
            maxColsByWidth = prev.cols;
            nextShrinkSinceTick = shrinkStart;
          }
        }
      }
    }
    options.placementCache.bandMaxCols = {
      cols: maxColsByWidth,
      availableWidth,
      destGroupBy,
      ...(nextShrinkSinceTick !== undefined ? { shrinkSinceTick: nextShrinkSinceTick } : {}),
    };
  }
  for (const p of geoClusterPlans) {
    const prevCols = options.placementCache?.slotTables?.get(p.id)?.cols ?? 0;
    p.subCols = Math.min(maxColsByWidth, Math.max(p.members.length, prevCols));
  }
  for (const p of destClusterPlans) {
    if (p.clustered) {
      const prevCols = options.placementCache?.slotTables?.get(p.frameId)?.cols ?? 0;
      p.subCols = Math.min(maxColsByWidth, Math.max(p.members.length + p.collapsedNodes.length, prevCols));
    }
  }
  let maxDstSubCols = 1;
  let dstCursorY = cardsTopY;
  const placedDestIds: string[] = [];
  const hubBlockBounds = new Map<string, { top: number; bottom: number; clustered: boolean }>();

  function estimateGridBlockHeight(nodes: readonly TopologyNode[], subCols: number, framed: boolean): number {
    if (!nodes.length) return 0;
    const cols = Math.max(1, Math.min(subCols, nodes.length));
    const rows = Math.ceil(nodes.length / cols);
    let h = 0;
    for (let r = 0; r < rows; r++) {
      const slice = nodes.slice(r * cols, (r + 1) * cols);
      h += Math.max(...slice.map(n => cardMeta.get(n.id)!.height));
      if (r < rows - 1) h += rowGap;
    }
    return h + (framed ? ZONE_FRAME_PAD_TOP + ZONE_FRAME_PAD_BOTTOM : 0);
  }

  interface NestedGeoSubGroup {
    id: string;
    geoCode: string;
    label: string;
    members: TopologyNode[];
  }

  const frozenDstOrderIds = options.frozenColumnOrder?.destination;
  const frozenDstOrderRank = frozenDstOrderIds?.length
    ? new Map<string, number>(frozenDstOrderIds.map((id, idx) => [id, idx]))
    : null;

  const planNestedGeoSubGroups = (
    parentFrameId: string,
    members: readonly TopologyNode[],
  ): NestedGeoSubGroup[] | null => {
    if (members.length < 2) return null;
    const byGeo = new Map<string, { label: string; members: TopologyNode[]; rate: number; bytes: number }>();
    for (const node of members) {
      const info = classifyDestGeoGroup(node);
      let entry = byGeo.get(info.key);
      if (!entry) {
        entry = { label: info.label, members: [], rate: 0, bytes: 0 };
        byGeo.set(info.key, entry);
      }
      entry.members.push(node);
      entry.rate += (node.upload_rate_bps || 0) + (node.download_rate_bps || 0);
      entry.bytes += (node.upload_bytes || 0) + (node.download_bytes || 0);
    }
    if (byGeo.size < 2) return null;

    const minRank = (list: readonly TopologyNode[]): number => {
      if (!frozenDstOrderRank) return Number.POSITIVE_INFINITY;
      let best = Number.POSITIVE_INFINITY;
      for (const m of list) {
        const r = frozenDstOrderRank.get(m.id);
        if (r !== undefined && r < best) best = r;
      }
      return best;
    };

    const entries = [...byGeo.entries()].map(([geoCode, data]) => ({
      geoCode,
      label: data.label,
      members: data.members,
      rate: data.rate,
      bytes: data.bytes,
    }));
    entries.sort((a, b) => {
      const order = options.placementCache?.frameOrder;
      const previous = (order?.get(`subgeo:${parentFrameId}:${a.geoCode}`) ?? Infinity) -
        (order?.get(`subgeo:${parentFrameId}:${b.geoCode}`) ?? Infinity);
      if (previous) return previous;
      if (frozenDstOrderRank) {
        const ra = minRank(a.members);
        const rb = minRank(b.members);
        if (ra !== rb) return ra - rb;
      }
      const aOther = a.geoCode === "OTHER" ? 1 : 0;
      const bOther = b.geoCode === "OTHER" ? 1 : 0;
      if (aOther !== bOther) return aOther - bOther;
      if (b.members.length !== a.members.length) return b.members.length - a.members.length;
      if (b.rate !== a.rate) return b.rate - a.rate;
      if (b.bytes !== a.bytes) return b.bytes - a.bytes;
      return a.geoCode.localeCompare(b.geoCode);
    });

    // Anti-fragmentation & band Geo-subframe mode latching:
    // 1. Never flip a large band (e.g. 16 US cards in `via lightsail`) between flat grid and Geo subframes
    //    when 1 stray singleton card of another country arrives/leaves.
    // 2. Once a band picks flat vs Geo-subframe mode, latch it in `placementCache.bandGeoMode` with strong
    //    hysteresis so live traffic never teleports cards across table keys.
    const multiGeoCount = entries.filter(e => e.members.length >= 2).length;
    const modeMap = options.placementCache
      ? (options.placementCache.bandGeoMode ??= new Map<string, boolean>())
      : null;
    const prevBandGeoMode = modeMap?.get(parentFrameId);

    let useGeoSubFrames: boolean;
    if (members.length <= 7 && multiGeoCount === 0) {
      // Never fragment a small all-singleton band (e.g. 6 single-country Direct-IP cards)
      // into scattered tiny 1-card geo islands — pack all 6 cards cleanly into a dense 3x2 grid!
      useGeoSubFrames = false;
    } else if (prevBandGeoMode === true) {
      useGeoSubFrames = entries.length >= 2;
    } else if (prevBandGeoMode === false) {
      // Strictly keep a non-trivial band latched in flat-grid mode until an explicit layout reset
      // (`placementCache` reset on Relayout / filter / window / mode switch) — zero mid-session teleports!
      useGeoSubFrames = false;
    } else {
      useGeoSubFrames =
        members.length < 8
          ? entries.length >= 2
          : multiGeoCount >= 2;
    }
    if (prevBandGeoMode !== undefined || members.length >= 4 || useGeoSubFrames) {
      modeMap?.set(parentFrameId, useGeoSubFrames);
    }
    if (!useGeoSubFrames) return null;

    // Anti-fragmentation with strong promotion hysteresis: if <= 3 Geo groups show all; if > 3, keep groups
    // previously promoted (while >= 1 member remains), promote brand-new countries out of `Other regions`
    // only at >= 4 cards once established (preventing 895px mid-session teleports on 2-3 card countries),
    // and always group `OTHER` into `Other regions` when present.
    const standaloneGeoMap = options.placementCache
      ? (options.placementCache.standaloneGeo ??= new Map<string, Set<string>>())
      : null;
    const prevStandalone = standaloneGeoMap?.get(parentFrameId);
    const promoteMin = prevStandalone && prevStandalone.size >= 2 ? 4 : 2;
    let finalGroups: Array<{ geoCode: string; label: string; members: TopologyNode[] }> = entries;
    if (entries.length > 3) {
      const multi = entries.filter(
        e =>
          e.geoCode !== "OTHER" &&
          (e.members.length >= promoteMin || Boolean(prevStandalone?.has(e.geoCode))),
      );
      const singletons = entries.filter(
        e =>
          e.geoCode === "OTHER" ||
          (e.members.length < promoteMin && !prevStandalone?.has(e.geoCode)),
      );
      if (singletons.length >= 2 || (singletons.length === 1 && singletons[0]!.geoCode === "OTHER")) {
        finalGroups = [
          ...multi,
          {
            geoCode: "OTHER_REGIONS",
            label: "Other regions",
            members: singletons.flatMap(s => s.members),
          },
        ];
      }
    }
    if (standaloneGeoMap) {
      const nextStandalone = new Set<string>();
      for (const g of finalGroups) {
        if (g.geoCode !== "OTHER_REGIONS" && g.geoCode !== "OTHER") {
          nextStandalone.add(g.geoCode);
        }
      }
      standaloneGeoMap.set(parentFrameId, nextStandalone);
    }

    if (finalGroups.length < 2) {
      modeMap?.set(parentFrameId, false);
      return null;
    }
    return finalGroups.map(g => ({
      id: `subgeo:${parentFrameId}:${g.geoCode}`,
      geoCode: g.geoCode,
      label: g.label,
      members: g.members,
    }));
  };

  interface PlannedGeoSubFrame {
    id: string;
    parentGroupId: string;
    geoCode: string;
    label: string;
    members: TopologyNode[];
  }
  const plannedGeoSubFrames: PlannedGeoSubFrame[] = [];

  interface PlannedSiteSubFrame {
    id: string;
    parentGroupId: string;
    siteName: string;
    members: TopologyNode[];
  }
  const plannedSiteSubFrames: PlannedSiteSubFrame[] = [];

  /**
   * Pack destination cards while grouping any explicitly expanded eTLD+1 site's sibling subdomains
   * contiguously inside a dedicated nested dashed `site_subframe` (NEVER scattered across empty grid holes!).
   */
  const packNodesWithExpandedSites = (
    parentFrameId: string,
    nodes: readonly TopologyNode[],
    startX: number,
    startY: number,
    subCols: number,
    cardW: number,
    gapX: number,
    gapY: number,
    tableKey: string,
  ): { width: number; height: number; bottomY: number } => {
    const expanded = options.expandedSites;
    if (!expanded?.size || nodes.length < 2) {
      return packSubGrid(nodes, startX, startY, subCols, cardW, gapX, gapY, tableKey);
    }

    const bySite = new Map<string, TopologyNode[]>();
    for (const n of nodes) {
      if (n.kind !== "domain") continue;
      const site = extractRegistrableSite(n.label, localDomainSuffix);
      if (!site || !expanded.has(site)) continue;
      let list = bySite.get(site);
      if (!list) {
        list = [];
        bySite.set(site, list);
      }
      list.push(n);
    }

    const expandedGroups: Array<{ site: string; members: TopologyNode[] }> = [];
    const groupedIds = new Set<string>();
    for (const [site, members] of bySite) {
      if (members.length < 2) continue;
      expandedGroups.push({ site, members: [...members].sort(compareNodesByActivity) });
      for (const m of members) groupedIds.add(m.id);
    }

    if (expandedGroups.length === 0) {
      return packSubGrid(nodes, startX, startY, subCols, cardW, gapX, gapY, tableKey);
    }

    const regularNodes = nodes.filter(n => !groupedIds.has(n.id));
    let curY = startY;
    let maxW = 0;

    if (regularNodes.length > 0) {
      const regBox = packSubGrid(regularNodes, startX, curY, subCols, cardW, gapX, gapY, tableKey);
      maxW = Math.max(maxW, regBox.width);
      curY = regBox.bottomY + SUBFRAME_GAP_Y;
    }

    expandedGroups.sort((a, b) => a.site.localeCompare(b.site));
    for (let i = 0; i < expandedGroups.length; i++) {
      const eg = expandedGroups[i]!;
      const siteFrameId = `subsite:${parentFrameId}:${eg.site}`;
      const siteCols = Math.max(1, Math.min(subCols, eg.members.length));
      const cardsY = curY + SITE_SUBFRAME_PAD_TOP;
      const siteBox = packSubGrid(
        eg.members,
        startX + SUBFRAME_PAD_X,
        cardsY,
        siteCols,
        cardW,
        gapX,
        gapY,
        siteFrameId,
      );
      plannedSiteSubFrames.push({
        id: siteFrameId,
        parentGroupId: parentFrameId,
        siteName: eg.site,
        members: eg.members,
      });
      maxW = Math.max(maxW, siteBox.width + SUBFRAME_PAD_X * 2);
      curY = siteBox.bottomY + SUBFRAME_PAD_BOTTOM + (i < expandedGroups.length - 1 ? SUBFRAME_GAP_Y : 0);
    }

    return { width: maxW, height: Math.max(0, curY - startY), bottomY: curY };
  };

  const packNestedGeoSubFrames = (
    parentFrameId: string,
    subGroups: readonly NestedGeoSubGroup[],
    collapsedNodes: readonly TopologyNode[],
    startX: number,
    startY: number,
    clusterMaxCols: number,
  ): { bottomY: number; usedCols: number } => {
    // Zero-Void Dense Top-Left Shelf Packer:
    // - Departed cards remain VISIBLY mounted as cooling charcoal cards during their grace window;
    //   once they fade out and exit, shelves always pack densely from top-left with ZERO hollow
    //   vacated column spacers and ZERO empty vertical shelf voids!
    const totalMembers = subGroups.reduce((sum, sg) => sum + sg.members.length, 0);
    const effectiveClusterCols = Math.max(1, Math.min(clusterMaxCols, totalMembers));

    const solveDenseShelves = (): GeoShelfSlotState[][] => {
      const shelfPlans: Array<{ cost: number; height: number; cols: number[] }> = [];
      shelfPlans[subGroups.length] = { cost: 0, height: 0, cols: [] };
      for (let first = subGroups.length - 1; first >= 0; first--) {
        let best = { cost: Infinity, height: Infinity, cols: [] as number[] };
        const counts: number[] = [];
        for (let end = first; end < subGroups.length && counts.length < effectiveClusterCols; end++) {
          counts.push(subGroups[end]!.members.length);
          const groupCount = counts.length;
          let cols: number[];
          let shelfRows: number;
          if (groupCount === 1) {
            const n = counts[0]!;
            const c = Math.max(1, Math.min(effectiveClusterCols, n));
            cols = [c];
            shelfRows = Math.ceil(n / c);
          } else {
            let low = 1;
            let high = Math.max(...counts);
            while (low < high) {
              const rows = Math.floor((low + high) / 2);
              if (counts.reduce((sum, n) => sum + Math.ceil(n / rows), 0) > effectiveClusterCols) low = rows + 1;
              else high = rows;
            }
            cols = counts.map(n => Math.ceil(n / low));
            const usedColsSum = cols.reduce((sum, c) => sum + c, 0);
            if (usedColsSum > effectiveClusterCols) continue;
            // Reject 1-column tall sticks (>= 3 rows), multi-row vertical cliffs (> 1 row difference),
            // oversized multi-country shelves (> 3 rows), or sparse (< 70% filled) combinations so
            // multi-country shelves stay dense rectangles with zero empty voids!
            if (low >= 3 && cols.some((c, i) => c < 2 && counts[i]! >= 3)) continue;
            if (low >= 3 && usedColsSum < effectiveClusterCols - 1) continue;
            const rowCounts = counts.map((n, i) => Math.ceil(n / cols[i]!));
            const minR = Math.min(...rowCounts);
            const maxR = Math.max(...rowCounts);
            const totalCards = counts.reduce((sum, n) => sum + n, 0);
            if (maxR > 3 || maxR - minR > 1) continue;
            if (totalCards / Math.max(1, usedColsSum * maxR) < 0.7) continue;
            shelfRows = maxR;
          }
          const content = Math.max(
            ...cols.map((c, i) => estimateGridBlockHeight(subGroups[first + i]!.members, c, false)),
          );
          const shelfH = SUBFRAME_PAD_TOP + content + SUBFRAME_PAD_BOTTOM + SUBFRAME_GAP_Y;
          const usedColsSum = cols.reduce((sum, c) => sum + c, 0);
          const trailingEmpty = Math.max(0, effectiveClusterCols - usedColsSum);
          const voidPenalty = groupCount > 1 && shelfRows > 1 ? trailingEmpty * 18 : 0;
          const nextPlan = shelfPlans[end + 1]!;
          const totalHeight = shelfH + nextPlan.height;
          const totalCost = shelfH + voidPenalty + nextPlan.cost;
          if (totalCost < best.cost - 0.5 || (Math.abs(totalCost - best.cost) <= 0.5 && totalHeight < best.height)) {
            best = { cost: totalCost, height: totalHeight, cols };
          }
        }
        shelfPlans[first] = best;
      }
      const shelves: GeoShelfSlotState[][] = [];
      for (let first = 0; first < subGroups.length;) {
        const row = shelfPlans[first]!.cols;
        const shelfSlots: GeoShelfSlotState[] = [];
        for (const cols of row) {
          const sg = subGroups[first++]!;
          shelfSlots.push({ geoCode: sg.geoCode, cols });
        }
        shelves.push(shelfSlots);
      }
      return shelves;
    };

    const cache = options.placementCache;
    const tick = cache?.tick ?? 0;
    const activeByGeo = new Map(subGroups.map(sg => [sg.geoCode, sg]));
    const ONE_ROW_TOLERANCE = CARD_HEIGHT_WITH_FOOTER + rowGap + 12;
    const GENTLE_ROW_COOLDOWN = 4;
    const ratchetOneRow = (
      current: BandHeightRatchet | undefined,
      naturalH: number,
    ): BandHeightRatchet => {
      if (!current || naturalH >= current.height) return { height: naturalH };
      if (current.height - naturalH > ONE_ROW_TOLERANCE) return { height: naturalH };
      if (current.shrinkSinceTick === undefined) return { height: current.height, shrinkSinceTick: tick };
      if (tick - current.shrinkSinceTick >= GENTLE_ROW_COOLDOWN) return { height: naturalH };
      return current;
    };

    let plan: GeoShelfPlanState;
    if (!cache) {
      plan = { clusterMaxCols: effectiveClusterCols, shelves: solveDenseShelves(), shelfHeights: [] };
    } else {
      const plansMap = (cache.geoShelfPlans ??= new Map<string, GeoShelfPlanState>());
      const existing = plansMap.get(parentFrameId);
      // Reuse existing dense shelf slots ONLY when every country on those shelves is still active
      // (ZERO vacated horizontal spacers and ZERO empty shelves!). Whenever a country actually exits
      // after its visible cooling period or a 1-col tall stick (>=3 rows) forms, re-solve densely from top-left!
      const canReuseExisting =
        Boolean(existing) &&
        existing!.clusterMaxCols === effectiveClusterCols &&
        existing!.shelves.every(shelf =>
          shelf.length > 0 &&
          shelf.every(slot => {
            const sg = activeByGeo.get(slot.geoCode);
            if (!sg) return false;
            if (slot.cols === 1 && sg.members.length >= 3 && effectiveClusterCols >= 2) return false;
            return true;
          }),
        );
      if (!canReuseExisting) {
        plan = { clusterMaxCols: effectiveClusterCols, shelves: solveDenseShelves(), shelfHeights: [] };
        plansMap.set(parentFrameId, plan);
      } else {
        plan = existing!;
        const assignedGeos = new Set<string>();
        for (const shelf of plan.shelves) {
          for (const slot of shelf) assignedGeos.add(slot.geoCode);
        }
        const newSubGroups = subGroups.filter(sg => !assignedGeos.has(sg.geoCode));
        for (const sg of newSubGroups) {
          let placed = false;
          for (const shelf of plan.shelves) {
            const usedCols = shelf.reduce((sum, s) => sum + s.cols, 0);
            const freeCols = effectiveClusterCols - usedCols;
            if (freeCols >= 1) {
              shelf.push({ geoCode: sg.geoCode, cols: Math.min(freeCols, sg.members.length) });
              placed = true;
              break;
            }
          }
          if (!placed) {
            plan.shelves.push([{ geoCode: sg.geoCode, cols: Math.max(1, Math.min(effectiveClusterCols, sg.members.length)) }]);
          }
        }
      }
    }

    let bottomY = startY;
    let maxUsedCols = 1;
    let renderedShelfCount = 0;
    for (let s = 0; s < plan.shelves.length; s++) {
      const shelf = plan.shelves[s]!;
      const cardsY = bottomY + SUBFRAME_PAD_TOP + (renderedShelfCount > 0 ? SUBFRAME_GAP_Y : 0);
      let x = startX + SUBFRAME_PAD_X;
      let naturalShelfBottom = cardsY;
      let shelfColsSum = 0;
      for (const slot of shelf) {
        const sg = activeByGeo.get(slot.geoCode);
        if (!sg) continue;
        const box = packNodesWithExpandedSites(sg.id, sg.members, x, cardsY, slot.cols, dstCardW, SUBGRID_GAP_X, rowGap, sg.id);
        plannedGeoSubFrames.push({ ...sg, parentGroupId: parentFrameId });
        naturalShelfBottom = Math.max(naturalShelfBottom, box.bottomY + SUBFRAME_PAD_BOTTOM);
        const reservedInnerW = slot.cols * dstCardW + Math.max(0, slot.cols - 1) * SUBGRID_GAP_X;
        x += (cache ? Math.max(box.width, reservedInnerW) : box.width) + SUBFRAME_PAD_X * 2 + SUBFRAME_GAP_X;
        shelfColsSum += slot.cols;
      }
      const naturalShelfH = Math.max(0, naturalShelfBottom - cardsY);
      if (cache) {
        const nextRatchet = ratchetOneRow(plan.shelfHeights[s], naturalShelfH);
        plan.shelfHeights[s] = nextRatchet;
        bottomY = Math.max(bottomY, cardsY + Math.max(naturalShelfH, nextRatchet.height));
      } else {
        bottomY = Math.max(bottomY, naturalShelfBottom);
      }
      maxUsedCols = Math.max(maxUsedCols, shelfColsSum);
      renderedShelfCount++;
    }
    if (collapsedNodes.length > 0) {
      const cBox = packSubGrid(
        collapsedNodes,
        startX + SUBFRAME_PAD_X,
        bottomY + rowGap,
        Math.min(effectiveClusterCols, collapsedNodes.length),
        dstCardW,
        SUBGRID_GAP_X,
        rowGap,
        `${parentFrameId}:collapsed`,
      );
      bottomY = cBox.bottomY;
    }
    return { bottomY, usedCols: maxUsedCols };
  };

  if (destGroupBy === "geo") {
    // Unified Zero-Void Sticky Shelf Packer for `By Geo` mode:
    // Preserves exact sticky `frameOrder` (no 2<->3 card teleporting between top/bottom sections!).
    // Consecutive compact (1-3 card) Geo frames sit neatly side-by-side on shared rows on wide screens.
    const canPairCompact = availableWidth >= 1200 && !isSmallFocus;
    const maxRowW = Math.max(
      effectiveDstBudgetW,
      maxColsByWidth * dstCardW + Math.max(0, maxColsByWidth - 1) * SUBGRID_GAP_X + ZONE_FRAME_PAD_X * 2,
    );

    let idx = 0;
    let rowCount = 0;
    while (idx < geoClusterPlans.length) {
      const plan = geoClusterPlans[idx]!;
      if (rowCount > 0) {
        dstCursorY += INTER_CLUSTER_GAP + ZONE_FRAME_PAD_BOTTOM + ZONE_FRAME_PAD_TOP;
      }
      const planHasExpandedSite = (members: readonly TopologyNode[]): boolean => {
        if (!options.expandedSites?.size || members.length < 2) return false;
        const counts = new Map<string, number>();
        for (const m of members) {
          if (m.kind !== "domain") continue;
          const site = extractRegistrableSite(m.label, localDomainSuffix);
          if (!site || !options.expandedSites.has(site)) continue;
          const next = (counts.get(site) ?? 0) + 1;
          if (next >= 2) return true;
          counts.set(site, next);
        }
        return false;
      };
      const isCompact = canPairCompact && plan.members.length <= 3 && !planHasExpandedSite(plan.members);
      if (isCompact) {
        let rowX = dstStartX;
        let rowMaxBottom = dstCursorY;
        let inRow = 0;
        let rowColsUsed = 0;
        const geoRowColCap = Math.max(maxColsByWidth, widthBudget);
        while (
          idx < geoClusterPlans.length &&
          geoClusterPlans[idx]!.members.length <= 3 &&
          !planHasExpandedSite(geoClusterPlans[idx]!.members)
        ) {
          const cur = geoClusterPlans[idx]!;
          const cols = Math.max(1, Math.min(cur.subCols, cur.members.length));
          const frameW = cols * dstCardW + (cols - 1) * SUBGRID_GAP_X + ZONE_FRAME_PAD_X * 2;
          if (inRow > 0 && (rowX - dstStartX + frameW > maxRowW + 24 || rowColsUsed + cols > geoRowColCap)) break;
          if (inRow > 0) {
            cur.masonryCol = 1;
            cur.trunked = true;
          }
          const box = packSubGrid(cur.members, rowX, dstCursorY, cols, dstCardW, SUBGRID_GAP_X, rowGap, cur.id);
          maxDstSubCols = Math.max(maxDstSubCols, rowColsUsed + cols);
          for (const n of cur.members) {
            placedDestIds.push(n.id);
            if (cur.trunked) destToGeoFrameId.set(n.id, cur.id);
          }
          rowMaxBottom = Math.max(rowMaxBottom, box.bottomY);
          rowX += box.width + ZONE_FRAME_PAD_X * 2 + FRAME_MASONRY_GAP_X;
          rowColsUsed += cols;
          inRow++;
          idx++;
        }
        dstCursorY = rowMaxBottom;
      } else {
        maxDstSubCols = Math.max(maxDstSubCols, Math.min(plan.subCols, plan.members.length));
        const box = packNodesWithExpandedSites(
          plan.id,
          plan.members,
          dstStartX,
          dstCursorY,
          plan.subCols,
          dstCardW,
          SUBGRID_GAP_X,
          rowGap,
          plan.id,
        );
        for (const n of plan.members) {
          placedDestIds.push(n.id);
          if (plan.trunked) destToGeoFrameId.set(n.id, plan.id);
        }
        dstCursorY = box.bottomY;
        idx++;
      }
      rowCount++;
    }

    // Overflow (`+N more`) ALWAYS anchored cleanly at the very bottom!
    if (unattachedDstCollapsed.length > 0) {
      if (placedDestIds.length > 0) {
        dstCursorY += INTER_CLUSTER_GAP + ZONE_FRAME_PAD_BOTTOM;
      }
      const bandInnerW =
        maxDstSubCols * dstCardW + Math.max(0, maxDstSubCols - 1) * SUBGRID_GAP_X;
      const footerW =
        maxDstSubCols >= 2 ? Math.min(bandInnerW, Math.max(dstCardW, 340)) : Math.min(dstCardW, 204);
      for (const cNode of unattachedDstCollapsed) {
        const cMeta = cardMeta.get(cNode.id);
        if (cMeta) cMeta.width = footerW;
        placedCoords.set(cNode.id, { x: dstStartX, y: dstCursorY, gridRow: 0, gridCol: 0 });
        placedDestIds.push(cNode.id);
        dstCursorY += (cMeta?.height ?? CARD_HEIGHT_COLLAPSED) + rowGap;
      }
    }
  } else {
    // Outbound mode: full-width horizontal stacking per hub cluster in the EXACT same top-to-bottom order
    // as Outbound hubs — with zero-void horizontal Geo shelves inside clustered frames and
    // `+N more` ALWAYS anchored cleanly at the very bottom (never floating between hubs)!
    for (let i = 0; i < destClusterPlans.length; i++) {
      const plan = destClusterPlans[i]!;
      const clusterId = plan.frameId;
      const nestedGeo = plan.clustered ? planNestedGeoSubGroups(clusterId, plan.members) : null;
      if (i > 0) {
        const prevPlan = destClusterPlans[i - 1]!;
        const gap = !prevPlan.hubId || !plan.hubId ? rowGap : INTER_CLUSTER_GAP;
        dstCursorY += gap + (prevPlan.framed ? ZONE_FRAME_PAD_BOTTOM : 0);
        if (plan.framed) dstCursorY += ZONE_FRAME_PAD_TOP;
      }
      const gridNodes = [...plan.members, ...plan.collapsedNodes];
      const blockTop = plan.clustered ? dstCursorY - ZONE_FRAME_PAD_TOP : dstCursorY;
      let bottomY: number;
      if (nestedGeo) {
        const packed = packNestedGeoSubFrames(
          clusterId,
          nestedGeo,
          plan.collapsedNodes,
          dstStartX,
          dstCursorY,
          maxColsByWidth,
        );
        maxDstSubCols = Math.max(maxDstSubCols, packed.usedCols);
        bottomY = packed.bottomY;
      } else {
        maxDstSubCols = Math.max(
          maxDstSubCols,
          Math.min(plan.subCols, plan.members.length + plan.collapsedNodes.length),
        );
        const box = packNodesWithExpandedSites(
          clusterId,
          gridNodes,
          dstStartX,
          dstCursorY,
          plan.subCols,
          dstCardW,
          SUBGRID_GAP_X,
          rowGap,
          clusterId,
        );
        bottomY = box.bottomY;
      }
      for (const n of gridNodes) placedDestIds.push(n.id);
      // Damp ONLY tiny 1-row boundary flutters briefly (4 ticks, <= 1 row) so downstream bands
      // don't bounce on 1-card boundary flips, while immediately snapping any >= 2-row drop to ZERO void!
      let ratchetedBottomY = bottomY;
      if (options.placementCache) {
        const bandHeights = (options.placementCache.bandHeights ??= new Map<string, BandHeightRatchet>());
        const tick = options.placementCache.tick ?? 0;
        const naturalBandH = Math.max(0, bottomY - dstCursorY);
        const prevRatchet = bandHeights.get(clusterId);
        const ONE_ROW_TOLERANCE = CARD_HEIGHT_WITH_FOOTER + rowGap + 12;
        let nextRatchet: BandHeightRatchet;
        if (!prevRatchet || naturalBandH >= prevRatchet.height || prevRatchet.height - naturalBandH > ONE_ROW_TOLERANCE) {
          nextRatchet = { height: naturalBandH };
        } else if (prevRatchet.shrinkSinceTick === undefined) {
          nextRatchet = { height: prevRatchet.height, shrinkSinceTick: tick };
        } else if (tick - prevRatchet.shrinkSinceTick >= 4) {
          nextRatchet = { height: naturalBandH };
        } else {
          nextRatchet = prevRatchet;
        }
        bandHeights.set(clusterId, nextRatchet);
        ratchetedBottomY = dstCursorY + Math.max(naturalBandH, nextRatchet.height);
        dstCursorY = ratchetedBottomY;
      } else {
        dstCursorY = bottomY;
      }
      const blockBottom = plan.clustered ? ratchetedBottomY + ZONE_FRAME_PAD_BOTTOM : ratchetedBottomY;
      if (plan.hubId) hubBlockBounds.set(plan.hubId, { top: blockTop, bottom: blockBottom, clustered: plan.clustered });
    }

    // Shared & trailing `+N more` overflow cards ALWAYS anchor cleanly at the bottom below all bands!
    if (unattachedDstCollapsed.length > 0) {
      if (placedDestIds.length > 0) {
        const lastFramed = destClusterPlans.at(-1)?.framed;
        dstCursorY += INTER_CLUSTER_GAP + (lastFramed ? ZONE_FRAME_PAD_BOTTOM : 0);
      }
      const bandInnerW =
        maxDstSubCols * dstCardW + Math.max(0, maxDstSubCols - 1) * SUBGRID_GAP_X;
      const footerW =
        maxDstSubCols >= 2 ? Math.min(bandInnerW, Math.max(dstCardW, 340)) : Math.min(dstCardW, 204);
      for (const cNode of unattachedDstCollapsed) {
        const cMeta = cardMeta.get(cNode.id);
        if (cMeta) cMeta.width = footerW;
        placedCoords.set(cNode.id, { x: dstStartX, y: dstCursorY, gridRow: 0, gridCol: 0 });
        placedDestIds.push(cNode.id);
        dstCursorY += (cMeta?.height ?? CARD_HEIGHT_COLLAPSED) + rowGap;
      }
    }
  }
  const dstTotalHeight = Math.max(0, dstCursorY - cardsTopY);

  // 4d. 4-Column Crossing-Minimizing Source Zone order (`LAN` vs `Local` with traffic-weighted barycenter & sticky hysteresis) + balanced vertical anchoring.
  if (lanZonePlans.length === 1 && !lanZonePlans[0]!.bridgeExpanded && lanNodes.length > 0 && localNodes.length > 0 && hubBlockBounds.size >= 2) {
    const zoneOutboundBarycenter = (members: readonly TopologyNode[]): number | null => {
      let sumY = 0;
      let totalW = 0;
      for (const node of members) {
        const directLinks = outgoing.get(node.id) ?? [];
        for (const { neighbor, weight } of directLinks) {
          const w = 1 + Math.log10(1 + Math.max(0, weight) / 4096);
          const b = hubBlockBounds.get(neighbor);
          if (b) {
            sumY += ((b.top + b.bottom) / 2) * w;
            totalW += w;
          } else {
            // Walk 1 hop when policy/MITM sits between Source and Outbound.
            for (const hop of outgoing.get(neighbor) ?? []) {
              const hb = hubBlockBounds.get(hop.neighbor);
              if (hb) {
                const hw = 1 + Math.log10(1 + Math.max(0, hop.weight) / 4096);
                sumY += ((hb.top + hb.bottom) / 2) * hw;
                totalW += hw;
              }
            }
          }
        }
      }
      return totalW > 0 ? sumY / totalW : null;
    };
    const lanTargetY = zoneOutboundBarycenter(lanNodes);
    const localTargetY = zoneOutboundBarycenter(localNodes);
    let chosenOrder: "lan-first" | "local-first" = options.placementCache?.sourceZoneOrder ?? "lan-first";
    if (lanTargetY !== null && localTargetY !== null) {
      if (!options.placementCache?.sourceZoneOrder) {
        chosenOrder = localTargetY + 40 < lanTargetY ? "local-first" : "lan-first";
      } else if (chosenOrder === "lan-first" && lanTargetY - localTargetY >= 240) {
        chosenOrder = "local-first";
      } else if (chosenOrder === "local-first" && localTargetY - lanTargetY >= 240) {
        chosenOrder = "lan-first";
      }
    }
    if (options.placementCache) {
      options.placementCache.sourceZoneOrder = chosenOrder;
    }
    if (chosenOrder === "local-first") {
      // Swap vertical stack positions cleanly while keeping every card's right-aligned X and internal (row, col) intact.
      const localMinY = Math.min(...localNodes.map(n => placedCoords.get(n.id)!.y));
      const lanMinY = Math.min(...lanNodes.map(n => placedCoords.get(n.id)!.y));
      const localShiftY = cardsTopY - localMinY;
      const newLanTopY = cardsTopY + localBoxHeight + INTER_ZONE_FRAME_GAP + ZONE_FRAME_PAD_TOP;
      const lanShiftY = newLanTopY - lanMinY;
      for (const n of localNodes) {
        const pos = placedCoords.get(n.id);
        if (pos) pos.y += localShiftY;
      }
      for (const n of lanNodes) {
        const pos = placedCoords.get(n.id);
        if (pos) pos.y += lanShiftY;
      }
    }
  }

  // A frame accepts a trunk anywhere along its border. A single card has one fixed center.
  const attachmentRange = (top: number, bottom: number, framed: boolean) => {
    const center = (top + bottom) / 2;
    return framed
      ? { top: Math.min(center, top + ZONE_FRAME_PAD_TOP + 22), bottom: Math.max(center, bottom - ZONE_FRAME_PAD_BOTTOM - 22) }
      : { top: center, bottom: center };
  };
  // The midpoint of two disjoint feasible ranges minimizes the longest vertical detour.
  const nearestSlot = (ideal: number, low: number, high: number) =>
    low <= high ? Math.min(high, Math.max(low, ideal)) : (low + high) / 2;
  const sourceRangeByHub = new Map<string, { top: number; bottom: number }>();
  const terminalGateways = new Set(gateways.filter(n => hubBlockBounds.has(n.id)).map(n => n.id));
  if (terminalGateways.size) {
    for (const [members, trunked] of [[lanNodes, lanTrunked], [localNodes, localTrunked]] as const) {
      if (!members.length) continue;
      const first = Math.min(...members.map(n => placedCoords.get(n.id)!.y));
      const last = Math.max(...members.map(n => placedCoords.get(n.id)!.y + cardMeta.get(n.id)!.height));
      for (const node of members) {
        const center = placedCoords.get(node.id)!.y + cardMeta.get(node.id)!.height / 2;
        for (const { neighbor } of outgoing.get(node.id) ?? []) {
          if (!terminalGateways.has(neighbor)) continue;
          const span = sourceRangeByHub.get(neighbor);
          sourceRangeByHub.set(neighbor, {
            top: Math.max(span?.top ?? -Infinity, trunked ? first + 24 : center),
            bottom: Math.min(span?.bottom ?? Infinity, trunked ? last - 24 : center),
          });
        }
      }
    }
  }
  let sourceOffset = 0;
  if (placedSourceIds.length > 0 && placedDestIds.length > 0) {
    if (srcTotalHeight + 24 < dstTotalHeight) {
      let low = -Infinity;
      let high = Infinity;
      for (const [id, src] of sourceRangeByHub) {
        const block = hubBlockBounds.get(id)!;
        const dst = attachmentRange(block.top, block.bottom, block.clustered);
        low = Math.max(low, dst.top - src.bottom);
        high = Math.min(high, dst.bottom - src.top);
      }
      // Balance Sources against the connected Outbound bands' barycenter (not dragged down by small tail hubs)
      // so LAN/Local stay naturally centered opposite their primary hubs with short, calm curves!
      let targetCenterY = cardsTopY + dstTotalHeight / 2;
      if (hubBlockBounds.size > 0) {
        let minTop = Infinity;
        let maxBot = -Infinity;
        for (const b of hubBlockBounds.values()) {
          if (b.top < minTop) minTop = b.top;
          if (b.bottom > maxBot) maxBot = b.bottom;
        }
        const activeMidY =
          Number.isFinite(minTop) && Number.isFinite(maxBot) ? (minTop + maxBot) / 2 : targetCenterY;
        let connSumY = 0;
        let connWeight = 0;
        for (const srcNode of [...lanNodes, ...localNodes]) {
          for (const { neighbor, weight } of outgoing.get(srcNode.id) ?? []) {
            const b = hubBlockBounds.get(neighbor);
            if (b) {
              const w = 1 + Math.log10(1 + Math.max(0, weight) / 4096);
              connSumY += ((b.top + b.bottom) / 2) * w;
              connWeight += w;
            }
          }
        }
        targetCenterY = connWeight > 0 ? (connSumY / connWeight) * 0.70 + activeMidY * 0.30 : activeMidY;
      }
      const idealOffset = targetCenterY - (cardsTopY + srcTotalHeight / 2);
      const spare = dstTotalHeight - srcTotalHeight;
      let rawOffset = Math.round(Math.min(spare, Math.max(0, nearestSlot(idealOffset, low, high))));
      if (options.placementCache?.sourceOffset !== undefined && Math.abs(rawOffset - options.placementCache.sourceOffset) < 36) {
        rawOffset = Math.min(spare, Math.max(0, options.placementCache.sourceOffset));
      }
      if (options.placementCache) options.placementCache.sourceOffset = rawOffset;
      sourceOffset = rawOffset;
      for (const id of placedSourceIds) {
        const pos = placedCoords.get(id);
        if (pos) pos.y += sourceOffset;
      }
    } else if (dstTotalHeight + 24 < srcTotalHeight) {
      const deltaY = Math.round((srcTotalHeight - dstTotalHeight) / 2);
      for (const id of placedDestIds) {
        const pos = placedCoords.get(id);
        if (pos) pos.y += deltaY;
      }
      for (const bounds of hubBlockBounds.values()) {
        bounds.top += deltaY;
        bounds.bottom += deltaY;
      }
    }
  }

  // Center Col 0 (Inbound WAN) vertically opposite the traffic-weighted center of its connected
  // Col 1 (LAN / Local) targets with deadband damping so WAN->LAN wires stay horizontal & calm!
  if (hasInboundColumn && placedWanIds.length > 0 && placedSourceIds.length > 0) {
    let targetSumY = 0;
    let targetWeight = 0;
    for (const id of placedWanIds) {
      for (const { neighbor, weight } of outgoing.get(id) ?? []) {
        const pos = placedCoords.get(neighbor);
        const nMeta = cardMeta.get(neighbor);
        if (!pos || !nMeta) continue;
        const w = 1 + Math.log10(1 + Math.max(0, weight) / 4096);
        targetSumY += (pos.y + nMeta.height / 2) * w;
        targetWeight += w;
      }
    }
    const desiredCenterY =
      targetWeight > 0
        ? targetSumY / targetWeight
        : cardsTopY + sourceOffset + srcTotalHeight / 2;
    const wanCenterY = cardsTopY + wanTotalHeight / 2;
    let wanOffset = Math.max(0, Math.round(desiredCenterY - wanCenterY));
    if (options.placementCache?.wanOffset !== undefined && Math.abs(wanOffset - options.placementCache.wanOffset) < 36) {
      wanOffset = Math.max(0, options.placementCache.wanOffset);
    }
    if (options.placementCache) options.placementCache.wanOffset = wanOffset;
    if (wanOffset > 0) {
      for (const id of placedWanIds) {
        const pos = placedCoords.get(id);
        if (pos) pos.y += wanOffset;
      }
    }
  }

  const neighborIdealY = (nodeId: string, direction: "incoming" | "outgoing" | "both"): number | null => {
    const links =
      direction === "incoming"
        ? incoming.get(nodeId) ?? []
        : direction === "outgoing"
          ? outgoing.get(nodeId) ?? []
          : [...(incoming.get(nodeId) ?? []), ...(outgoing.get(nodeId) ?? [])];
    let weightedCenterSum = 0;
    let totalWeight = 0;
    for (const link of links) {
      const pos = placedCoords.get(link.neighbor);
      const nMeta = cardMeta.get(link.neighbor);
      if (!pos || !nMeta) continue;
      weightedCenterSum += (pos.y + nMeta.height / 2) * link.weight;
      totalWeight += link.weight;
    }
    if (totalWeight <= 0) return null;
    const myH = cardMeta.get(nodeId)!.height;
    return weightedCenterSum / totalWeight - myH / 2;
  };

  // 4e. Outbound Hub Cards — align each hub's vertical center DIRECTLY to its own Destination Band!
  if (outboundColIdx !== undefined) {
    const regularOutgoingIdealY = (nodeId: string): number | null => {
      const links = (outgoing.get(nodeId) ?? []).filter(l => {
        const target = orderByCol[dstColIdx ?? -1]?.find(n => n.id === l.neighbor);
        return target && target.kind !== "collapsed";
      });
      if (!links.length) return null;
      let weightedCenterSum = 0;
      let totalWeight = 0;
      for (const link of links) {
        const pos = placedCoords.get(link.neighbor);
        const nMeta = cardMeta.get(link.neighbor);
        if (!pos || !nMeta) continue;
        weightedCenterSum += (pos.y + nMeta.height / 2) * link.weight;
        totalWeight += link.weight;
      }
      if (totalWeight <= 0) return null;
      const myH = cardMeta.get(nodeId)!.height;
      return weightedCenterSum / totalWeight - myH / 2;
    };

    // Match outbound vertical order cleanly to their destination clusters so hub->cluster trunks stay horizontal!
    if (!options.frozenColumnOrder?.outbound?.length && outRegular.length > 1) {
      const hubSortKey = (n: TopologyNode): number => {
        const cb = hubBlockBounds.get(n.id);
        if (cb) return (cb.top + cb.bottom) / 2;
        const regY = regularOutgoingIdealY(n.id);
        if (regY !== null) return regY;
        const outY = neighborIdealY(n.id, "outgoing");
        return outY !== null ? outY + 5000 : Number.POSITIVE_INFINITY;
      };
      outRegular.sort((a, b) => hubSortKey(a) - hubSortKey(b));
      orderByCol[outboundColIdx] = [...outRegular, ...outCollapsed];
    }

    // Equal-weight incoming source barycenter (immune to live byte-rate spikes) for calm, min-edge-length hub Y.
    const unweightedIncomingCenterY = (nodeId: string): number | null => {
      const links = incoming.get(nodeId) ?? [];
      let sum = 0;
      let count = 0;
      for (const link of links) {
        const pos = placedCoords.get(link.neighbor);
        const nMeta = cardMeta.get(link.neighbor);
        if (!pos || !nMeta) continue;
        sum += pos.y + nMeta.height / 2;
        count += 1;
      }
      return count > 0 ? sum / count : null;
    };

    let fallbackCursor = cardsTopY;
    const hubGap = Math.max(rowGap, 24);
    const relaxInputs = outRegular.map(n => {
      const meta = cardMeta.get(n.id)!;
      const clusterBounds = hubBlockBounds.get(n.id);
      let idealY: number | null = null;
      if (clusterBounds) {
        // Blend Destination Band center (55%) with connected Sources' barycenter (45%), clamped cleanly
        // inside the band's attachment span so `hub -> band` stays horizontal while `source -> hub` curves shrink!
        const bandCenterY = (clusterBounds.top + clusterBounds.bottom) / 2;
        const srcCenterY = unweightedIncomingCenterY(n.id);
        let targetCenterY = bandCenterY;
        if (srcCenterY !== null) {
          const blended = bandCenterY * 0.55 + srcCenterY * 0.45;
          const minHubCenter = clusterBounds.top + ZONE_FRAME_PAD_TOP + meta.height / 2;
          const maxHubCenter = clusterBounds.bottom - ZONE_FRAME_PAD_BOTTOM - meta.height / 2;
          targetCenterY =
            minHubCenter <= maxHubCenter
              ? Math.max(minHubCenter, Math.min(maxHubCenter, blended))
              : bandCenterY;
        }
        idealY = targetCenterY - meta.height / 2;
      } else {
        // Never let tail `+N more` collapsed nodes drag unbanded hubs all the way to the bottom!
        const regOut = regularOutgoingIdealY(n.id);
        const srcCenter = unweightedIncomingCenterY(n.id);
        const srcY = srcCenter !== null ? srcCenter - meta.height / 2 : null;
        if (regOut !== null && srcY !== null) {
          idealY = regOut * 0.45 + srcY * 0.55;
        } else {
          idealY = regOut ?? srcY ?? neighborIdealY(n.id, "incoming");
        }
      }
      const resolvedIdeal = idealY !== null ? Math.max(cardsTopY, idealY) : fallbackCursor;
      fallbackCursor = Math.max(fallbackCursor, resolvedIdeal) + meta.height + hubGap;
      return { height: meta.height, idealY: resolvedIdeal };
    });
    const relaxed = relaxVerticalSlots(relaxInputs, cardsTopY, hubGap);
    // Cohesive Hub Stack: pull separated hubs together up to each banded hub's safe band-center
    // slack (staying squarely aligned with its own destination band!) while pulling unbanded hubs
    // freely so Column 2 stays cohesive with ZERO vertical canyons and 100% horizontal band trunks!
    const MAX_HUB_GAP = 128;
    if (outRegular.length >= 2) {
      const heights = outRegular.map(n => cardMeta.get(n.id)!.height);
      const minAllow = outRegular.map((n, idx) => {
        const cb = hubBlockBounds.get(n.id);
        if (!cb) return cardsTopY;
        const h = heights[idx]!;
        const bandCenter = (cb.top + cb.bottom) / 2;
        const bandLo = cb.top + ZONE_FRAME_PAD_TOP;
        const centerLo = bandCenter - h * 1.4;
        const bandHi = cb.bottom - ZONE_FRAME_PAD_BOTTOM - h;
        const lo = Math.max(cardsTopY, bandLo, centerLo);
        return lo <= bandHi ? lo : cardsTopY;
      });
      const maxAllow = outRegular.map((n, idx) => {
        const cb = hubBlockBounds.get(n.id);
        if (!cb) return Number.POSITIVE_INFINITY;
        const h = heights[idx]!;
        const bandCenter = (cb.top + cb.bottom) / 2;
        const bandLo = cb.top + ZONE_FRAME_PAD_TOP;
        const bandHi = cb.bottom - ZONE_FRAME_PAD_BOTTOM - h;
        const centerHi = bandCenter + h * 0.4;
        const hi = Math.min(bandHi, centerHi);
        return bandLo <= hi ? hi : Number.POSITIVE_INFINITY;
      });
      for (let pass = 0; pass < 4; pass++) {
        let changed = false;
        for (let i = 0; i < outRegular.length - 1; i++) {
          const gap = relaxed[i + 1]! - (relaxed[i]! + heights[i]!);
          if (gap <= MAX_HUB_GAP) continue;
          const excess = gap - MAX_HUB_GAP;
          const upperSlack = Math.max(0, maxAllow[i]! - relaxed[i]!);
          const lowerSlack = Math.max(0, relaxed[i + 1]! - minAllow[i + 1]!);
          let downMove = Math.min(excess * 0.5, upperSlack);
          const upMove = Math.min(excess - downMove, lowerSlack);
          downMove = Math.min(excess - upMove, upperSlack);
          if (downMove < 0.5 && upMove < 0.5) continue;
          if (downMove >= 0.5) {
            for (let k = i; k >= 0; k--) {
              relaxed[k] = Math.min(maxAllow[k]!, relaxed[k]! + downMove);
              if (k > 0 && relaxed[k]! - (relaxed[k - 1]! + heights[k - 1]!) >= hubGap) break;
            }
          }
          if (upMove >= 0.5) {
            for (let k = i + 1; k < outRegular.length; k++) {
              relaxed[k] = Math.max(minAllow[k]!, relaxed[k]! - upMove);
              if (k < outRegular.length - 1 && relaxed[k + 1]! - (relaxed[k]! + heights[k]!) >= hubGap) break;
            }
          }
          changed = true;
        }
        for (let i = 0; i < outRegular.length; i++) {
          const floor = i === 0 ? cardsTopY : relaxed[i - 1]! + heights[i - 1]! + hubGap;
          if (relaxed[i]! < floor) relaxed[i] = floor;
        }
        if (!changed) break;
      }
    }
    // Calm outbound hub vertical deadband (>= 44px) so minor destination band fluctuations
    // never jolt Column 2 hubs up and down on live SSE ticks (while strictly preserving non-overlap).
    if (options.placementCache) {
      const HUB_Y_DEADBAND = 44;
      const prevHubYs = options.placementCache.hubYPositions;
      if (prevHubYs && prevHubYs.size > 0) {
        const damped = relaxed.slice();
        for (let i = 0; i < outRegular.length; i++) {
          const n = outRegular[i]!;
          const prevY = prevHubYs.get(n.id);
          if (prevY === undefined || Math.abs(damped[i]! - prevY) >= HUB_Y_DEADBAND) continue;
          const h = cardMeta.get(n.id)!.height;
          const floor = i === 0 ? cardsTopY : damped[i - 1]! + cardMeta.get(outRegular[i - 1]!.id)!.height + hubGap;
          const nextCeil = i < outRegular.length - 1 ? damped[i + 1]! - hubGap - h : Number.POSITIVE_INFINITY;
          if (prevY < floor || prevY > nextCeil) continue;
          const cb = hubBlockBounds.get(n.id);
          if (cb && cb.clustered && (prevY + h * 0.5 < cb.top || prevY + h * 0.5 > cb.bottom)) continue;
          damped[i] = prevY;
        }
        for (let i = 0; i < outRegular.length; i++) {
          const floor = i === 0 ? cardsTopY : damped[i - 1]! + cardMeta.get(outRegular[i - 1]!.id)!.height + hubGap;
          relaxed[i] = Math.max(floor, damped[i]!);
        }
      }
      const nextHubYs = new Map<string, number>();
      outRegular.forEach((n, idx) => {
        nextHubYs.set(n.id, relaxed[idx]!);
      });
      options.placementCache.hubYPositions = nextHubYs;
    }
    let outBottomY = cardsTopY;
    outRegular.forEach((n, idx) => {
      const y = relaxed[idx]!;
      placedCoords.set(n.id, { x: outboundStartX, y, gridRow: idx, gridCol: 0 });
      outBottomY = Math.max(outBottomY, y + cardMeta.get(n.id)!.height);
    });
    if (outCollapsed.length > 0) {
      let cy = outRegular.length > 0 ? outBottomY + hubGap : cardsTopY;
      for (const cNode of outCollapsed) {
        placedCoords.set(cNode.id, { x: outboundStartX, y: cy, gridRow: 0, gridCol: 0 });
        cy += cardMeta.get(cNode.id)!.height + rowGap;
      }
    }
  }

  // 4f. Optional Policy / Rules Cluster (`showPolicy = true`) & On-Demand MITM Gateway tier!
  if (mitmColIdx !== undefined) {
    const mitmList = orderByCol[mitmColIdx] ?? [];
    const mitmRegular = mitmList.filter(n => n.kind !== "collapsed");
    const mitmCollapsed = mitmList.filter(n => n.kind === "collapsed");
    let fallbackCursor = cardsTopY;
    const relaxInputs = mitmRegular.map(n => {
      const meta = cardMeta.get(n.id)!;
      let ideal = neighborIdealY(n.id, "both");
      const block = hubBlockBounds.get(n.id);
      if (block) {
        // One frame is one visible wire regardless of its member count or byte rate.
        // Balance its usable port range against shared targets and the upstream sources.
        const range = attachmentRange(block.top, block.bottom, block.clustered);
        const src = sourceRangeByHub.get(n.id);
        let low = Math.max(range.top, src ? src.top + sourceOffset : -Infinity);
        let high = Math.min(range.bottom, src ? src.bottom + sourceOffset : Infinity);
        for (const { neighbor } of outgoing.get(n.id) ?? []) {
          if (parentsByDest.get(neighbor)?.size === 1 && block.clustered) continue;
          const pos = placedCoords.get(neighbor);
          const target = cardMeta.get(neighbor);
          if (!pos || !target) continue;
          const center = pos.y + target.height / 2;
          low = Math.max(low, center);
          high = Math.min(high, center);
        }
        const next = nearestSlot((block.top + block.bottom) / 2, low, high);
        ideal = Math.min(range.bottom, Math.max(range.top, next)) - meta.height / 2;
      }
      const idealY = ideal !== null ? Math.max(cardsTopY, ideal) : fallbackCursor;
      fallbackCursor = Math.max(fallbackCursor, idealY) + meta.height + rowGap;
      return { height: meta.height, idealY };
    });
    const relaxed = relaxVerticalSlots(relaxInputs, cardsTopY, rowGap);
    let mitmBottomY = cardsTopY;
    mitmRegular.forEach((n, idx) => {
      const y = relaxed[idx]!;
      placedCoords.set(n.id, { x: mitmStartX, y, gridRow: idx, gridCol: 0 });
      mitmBottomY = Math.max(mitmBottomY, y + cardMeta.get(n.id)!.height);
    });
    if (mitmCollapsed.length > 0) {
      let cy = mitmRegular.length > 0 ? mitmBottomY + rowGap : cardsTopY;
      for (const cNode of mitmCollapsed) {
        placedCoords.set(cNode.id, { x: mitmStartX, y: cy, gridRow: 0, gridCol: 0 });
        cy += cardMeta.get(cNode.id)!.height + rowGap;
      }
    }
  }

  if (policyColIdx !== undefined) {
    const polList = orderByCol[policyColIdx] ?? [];
    const polRegular = polList.filter(n => n.kind !== "collapsed");
    const polCollapsed = polList.filter(n => n.kind === "collapsed");
    const polCardW = colWidths.policy;
    const polCols = polRegular.length > maxSingleColRows ? 2 : 1;

    let polBottomY = cardsTopY;
    if (polCols === 1) {
      let fallbackCursor = cardsTopY;
      const relaxInputs = polRegular.map(n => {
        const meta = cardMeta.get(n.id)!;
        const ideal = neighborIdealY(n.id, "both");
        const idealY = ideal !== null ? Math.max(cardsTopY, ideal) : fallbackCursor;
        fallbackCursor = Math.max(fallbackCursor, idealY) + meta.height + rowGap;
        return { height: meta.height, idealY };
      });
      const relaxed = relaxVerticalSlots(relaxInputs, cardsTopY, rowGap);
      polRegular.forEach((n, idx) => {
        const y = relaxed[idx]!;
        placedCoords.set(n.id, { x: polStartX, y, gridRow: idx, gridCol: 0 });
        polBottomY = Math.max(polBottomY, y + cardMeta.get(n.id)!.height);
      });
    } else {
      const box = packSubGrid(polRegular, polStartX, cardsTopY, polCols, polCardW, SUBGRID_GAP_X, rowGap, "zone:policy");
      polBottomY = box.bottomY;
    }
    if (polCollapsed.length > 0) {
      let cy = polRegular.length > 0 ? polBottomY + rowGap + ZONE_FRAME_PAD_BOTTOM : cardsTopY;
      for (const cNode of polCollapsed) {
        placedCoords.set(cNode.id, { x: polStartX, y: cy, gridRow: 0, gridCol: 0 });
        cy += cardMeta.get(cNode.id)!.height + rowGap;
      }
    }
  }

  // Keep labels, tags and automatic grid coordinates with the snapshot.
  const gridCards: LayoutNode[] = [];

  for (let colIdx = 0; colIdx < activeColumns.length; colIdx++) {
    const list = orderByCol[colIdx]!;
    list.forEach((node, rowIndex) => {
      const meta = cardMeta.get(node.id)!;
      const autoPos = placedCoords.get(node.id) ?? { x: paddingX, y: cardsTopY, gridRow: rowIndex, gridCol: 0 };
      const finalX = Math.round(autoPos.x);
      const finalY = Math.round(autoPos.y);
      const { displayLabel, displaySublabel } = formatDisplay(node);
      const sourceCount = node.column === "destination" && node.kind === "collapsed"
        ? new Set(incoming.get(node.id)?.map(link => link.neighbor)).size
        : 0;

      const foldedMeta = foldedSitesMeta.get(node.id);
      const effectiveColIndex = hasInboundColumn
        ? isInboundWanPeerNode(node) || isInboundCollapsedNode(node)
          ? 0
          : colIdx + 1
        : colIdx;
      const ln: LayoutNode = {
        node,
        colIndex: effectiveColIndex,
        rowIndex,
        gridRow: autoPos.gridRow,
        gridCol: autoPos.gridCol,
        x: finalX,
        y: finalY,
        width: meta.width,
        height: meta.height,
        inPort: { x: finalX, y: finalY + meta.height / 2 },
        outPort: { x: finalX + meta.width, y: finalY + meta.height / 2 },
        displayLabel,
        displaySublabel,
        fullLabel: node.label,
        ...(sourceCount > 1 ? { sharedSourceCount: sourceCount } : {}),
        ...(collapsedMembers.has(node.id) ? { collapsedIds: collapsedMembers.get(node.id) } : {}),
        ...(bucketCounts.has(node.id) ? { bucketCount: bucketCounts.get(node.id) } : {}),
        ...(foldedMeta
          ? {
              foldedSite: foldedMeta.site,
              foldedSubdomains: foldedMeta.subdomains,
              foldedSubdomainPreview: formatFoldedSubdomainPreview(foldedMeta.site, foldedMeta.subdomains),
            }
          : {}),
        ...(meta.footerTags.length ? { footerTag: meta.footerTags[0], footerTags: meta.footerTags } : {}),
        ...(meta.footerTagTitle ? { footerTagTitle: meta.footerTagTitle } : {}),
        ...(meta.policyLabels?.length ? { policyLabels: meta.policyLabels } : {}),
        ...(meta.dnatBadge ? { dnatBadge: meta.dnatBadge } : {}),
        ...(meta.bridgePortBadge ? { bridgePortBadge: meta.bridgePortBadge } : {}),
        ...(meta.egressInterfaceBadge ? { egressInterfaceBadge: meta.egressInterfaceBadge } : {}),
        ...(coolingNodeIds?.has(node.id) ? { cooling: true } : {}),
      };
      gridCards.push(ln);
    });
  }

  // Group membership and paint order belong to the traffic snapshot. Only bounds change during a drag.
  const framePlans: GroupFramePlan[] = [];
  const framesById = new Map<string, GroupFramePlan>();
  const visibleIds = new Set(gridCards.map(card => card.node.id));
  function planFrame(attributes: Omit<GroupFramePlan["frame"], "nodeIds">, members: readonly TopologyNode[]) {
    const frame = { ...attributes, nodeIds: members.map(n => n.id).filter(id => visibleIds.has(id)) };
    const plan: GroupFramePlan = { frame, children: [] };
    if (frame.parentGroupId) {
      const parent = framesById.get(frame.parentGroupId);
      if (!parent) return;
      parent.children.push(plan);
    } else {
      framePlans.push(plan);
    }
    framesById.set(frame.id, plan);
  }

  for (const zone of lanZonePlans) {
    planFrame({
      id: zone.id, kind: "lan", label: zone.label,
      ...(zone.interfaceName && { interfaceName: zone.interfaceName }),
      ...(zone.interfaceKind && { interfaceKind: zone.interfaceKind }),
      ...(zone.isBridge && { isBridge: true }),
      ...(zone.bridgePortCount !== undefined && { bridgePortCount: zone.bridgePortCount }),
      ...(zone.bridgeExpanded !== undefined && { bridgeExpanded: zone.bridgeExpanded }),
    }, zone.nodes);
  }
  const local = gridCards.filter(({ node }) =>
    node.column === "source" && node.kind !== "collapsed" && classifySourceZone(node) === "local");
  planFrame({ id: "zone:local", label: "Local", kind: "local" }, local.map(card => card.node));
  for (const zone of wanZonePlans) {
    planFrame({
      id: zone.id, kind: "wan", label: zone.label,
      ...(zone.interfaceName && { interfaceName: zone.interfaceName }),
      ...(zone.interfaceKind && { interfaceKind: zone.interfaceKind }),
      ...(zone.hiddenCount && { hiddenCount: zone.hiddenCount }),
    }, zone.collapsedNode ? [...zone.nodes, zone.collapsedNode] : zone.nodes);
  }
  if (showPolicy) {
    const rules = gridCards.filter(({ node }) => node.column === "policy" && node.kind !== "collapsed");
    planFrame({ id: "zone:policy", label: "Rules", kind: "policy" }, rules.map(card => card.node));
  }
  for (const zone of geoClusterPlans) {
    planFrame({ id: zone.id, label: zone.label, kind: "dest_geo", geoCode: zone.geoCode, semantic: zone.semantic }, zone.members);
  }
  for (const zone of destClusterPlans) {
    if (!zone.framed) continue;
    planFrame({
      id: zone.frameId, label: zone.label, kind: "dest_cluster", semantic: zone.semantic,
      ...(zone.hubId && { hubId: zone.hubId }),
      ...(zone.dominantRule && { dominantRule: zone.dominantRule }),
      ...(zone.egressInterface && { egressInterface: zone.egressInterface }),
      ...(zone.hiddenCount > 0 && { hiddenCount: zone.hiddenCount }),
    }, [...zone.members, ...zone.collapsedNodes]);
  }
  for (const port of plannedBridgePortSubFrames) {
    planFrame({
      id: port.id, parentGroupId: port.parentGroupId, kind: "bridge_port_subframe",
      label: port.bridgePortName || "Other ports", interfaceName: port.interfaceName, bridgePortName: port.bridgePortName,
      ...(port.interfaceKind && { interfaceKind: port.interfaceKind }),
    }, port.members);
  }
  for (const geo of plannedGeoSubFrames) {
    planFrame({ id: geo.id, parentGroupId: geo.parentGroupId, label: geo.label, kind: "geo_subframe", geoCode: geo.geoCode }, geo.members);
  }
  for (const site of plannedSiteSubFrames) {
    planFrame({ id: site.id, parentGroupId: site.parentGroupId, label: site.siteName, kind: "site_subframe", siteName: site.siteName }, site.members);
  }

  return {
    options, showPolicy, destGroupBy, activeColumns, orderByCol, colWidths, colTotals, rowGap,
    sourceColIdx, dstColIdx, srcCols, maxDstSubCols, hasInboundColumn, paddingX, paddingY, cardsTopY,
    gridCards, cardMeta, localDomainSuffix,
    framePlans,
    activeEdges, mergedPolicyLabels, destToGeoFrameId, destToClusterId, sourceNodeToZoneId, trunkedSourceZoneIds, attachmentRange,
  };
}

export type FrameBox = Pick<LayoutGroupFrame, "x" | "y" | "width" | "height">;
export interface GroupFramePlan {
  frame: Omit<LayoutGroupFrame, keyof FrameBox | "inPort" | "outPort">;
  children: GroupFramePlan[];
}
