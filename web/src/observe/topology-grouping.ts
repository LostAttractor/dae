import { detectCommonLocalSuffix, isIpLiteral } from "./local-suffix.ts";
import type { TopologyEdge, TopologyNode } from "./types.ts";
import {
  DEFAULT_TOPOLOGY_COLUMNS,
  type TopologyColumn,
  type TopologyDestGroupBy,
  MIN_CARD_CLEARANCE,
  COLUMN_TITLES,
  type TopologyLayoutOptions,
  type FoldedSubdomainEntry,
  type LayoutColumnHeader,
  type TopologyLayout,
  type TopologyLayoutInput,
} from "./topology-layout-model.ts";
import {
  DEFAULT_PADDING_X,
  DEFAULT_PADDING_Y,
  CARD_WIDTH_SOURCE,
  CARD_WIDTH_POLICY,
  CARD_WIDTH_MITM,
  CARD_WIDTH_OUTBOUND,
  CARD_WIDTH_DEST,
  CARD_HEIGHT_BASE,
  SUBGRID_GAP_X,
  SUBGRID_GAP_Y,
  ZONE_FRAME_PAD_TOP,
  ZONE_FRAME_PAD_BOTTOM,
  INTER_ZONE_FRAME_GAP,
  packingScale,
  threeColumnGap,
  computeViewportItemBudget,
  extractRegistrableSite,
  extractCountryCode,
  isInboundCollapsedNode,
  isInboundWanPeerNode,
  nodeTrafficWeight,
  identifyProtectedAccentNodes,
  type LongTailGroupStats,
  isGenuineLongTailIp,
  selectWithTierHysteresis,
  computeHeightCoupledWanBudget,
  computeNodePriorityTier,
  compareNodesByActivity,
  mergeTag,
  mergeStringLists,
  mergePorts,
  isolateTopologySubgraph,
  type ContractedGraph,
  contractPolicyColumn,
} from "./topology-layout-metrics.ts";

export function groupTopologyRows(response: TopologyLayoutInput, options: TopologyLayoutOptions) {
  const showPolicy = options.showPolicy ?? false;
  const destGroupBy: TopologyDestGroupBy = options.destGroupBy ?? "outbound";

  const availableWidth = options.availableWidth ?? 960;
  const availableHeight = options.availableHeight ?? 680;
  const zoomScale = options.zoomScale ?? 1;
  const rowGap = Math.max(MIN_CARD_CLEARANCE, options.rowGap ?? SUBGRID_GAP_Y);
  const paddingX = options.paddingX ?? DEFAULT_PADDING_X;
  const paddingY = options.paddingY ?? DEFAULT_PADDING_Y;
  const expandedColumns = options.expandedColumns ?? new Set<TopologyColumn>();
  const pinnedNodeIds = new Set([...(options.pinnedNodeIds ?? []), ...(options.anchorNodeIds ?? [])]);

  const colWidths: Record<TopologyColumn, number> = {
    source: options.nodeWidth ?? CARD_WIDTH_SOURCE,
    policy: options.nodeWidth ?? CARD_WIDTH_POLICY,
    mitm: options.nodeWidth ?? CARD_WIDTH_MITM,
    outbound: options.nodeWidth ?? CARD_WIDTH_OUTBOUND,
    destination: options.nodeWidth ?? CARD_WIDTH_DEST,
  };
  const defaultBudget = computeViewportItemBudget(availableWidth, availableHeight, zoomScale);

  const limitForColumn = (column: TopologyColumn): number => {
    if (options.maxPerTier?.[column] !== undefined) {
      return Math.max(2, options.maxPerTier[column]!);
    }
    if (options.maxPerColumn !== undefined) {
      return Math.max(2, options.maxPerColumn);
    }
    return defaultBudget[column];
  };

  if (!response?.nodes?.length) {
    const emptyActiveColumns: TopologyColumn[] = showPolicy
      ? ["source", "policy", "outbound", "destination"]
      : [...DEFAULT_TOPOLOGY_COLUMNS];
    const emptyChannelGap = options.columnGap ?? (showPolicy ? 124 : threeColumnGap(availableWidth));
    let cursorX = paddingX;
    const emptyColumns: LayoutColumnHeader[] = emptyActiveColumns.map((column, colIndex) => {
      const w = colWidths[column];
      const header: LayoutColumnHeader = {
        column,
        colIndex,
        title: COLUMN_TITLES[column],
        x: cursorX,
        y: paddingY,
        width: w,
        height: 160,
        visibleCount: 0,
        totalCount: 0,
        hiddenCount: 0,
      };
      cursorX += w + emptyChannelGap;
      return header;
    });
    const totalW =
      paddingX * 2 +
      emptyActiveColumns.reduce((sum, col) => sum + colWidths[col], 0) +
      Math.max(0, emptyActiveColumns.length - 1) * emptyChannelGap;

    const empty: TopologyLayout = {
      showPolicy,
      destGroupBy,
      rowGap,
      activeColumns: emptyActiveColumns,
      columnWidths: colWidths,
      groups: [],
      nodes: [],
      edges: [],
      trunks: [],
      sharedStems: [],
      logicalEdges: [],
      nodeById: new Map(),
      edgeById: new Map(),
      trunkById: new Map(),
      logicalEdgeById: new Map(),
      columns: emptyColumns,
      gridCols: emptyActiveColumns.length,
      occupied: { x: 0, y: 0, width: 0, height: 0 },
      bounds: { width: totalW, height: paddingY * 2 + 180 },
    };
    return { empty };
  }

  const filteredResponse = options.hideInbound
    ? (() => {
        const keepNodes = response.nodes.filter(
          n =>
            n.direction !== "inbound" &&
            n.kind !== "inbound" &&
            n.origin !== "wan" &&
            !isInboundWanPeerNode(n) &&
            !isInboundCollapsedNode(n),
        );
        const keepIds = new Set(keepNodes.map(n => n.id));
        const filterEdges = (edges?: TopologyEdge[]) =>
          (edges ?? []).filter(e => e.direction !== "inbound" && keepIds.has(e.source) && keepIds.has(e.target));
        const edges = filterEdges(response.edges);
        const contractedEdges = response.contracted_edges && filterEdges(response.contracted_edges);
        const connectedIds = new Set<string>();
        for (const list of [edges, contractedEdges ?? []]) {
          for (const edge of list) {
            connectedIds.add(edge.source);
            connectedIds.add(edge.target);
          }
        }
        return {
          ...response,
          nodes: keepNodes.filter(n => n.kind !== "collapsed" || connectedIds.has(n.id)),
          edges,
          contracted_edges: contractedEdges,
        };
      })()
    : response;

  const graph: ContractedGraph = showPolicy
    ? {
        nodes: filteredResponse.nodes,
        edges: filteredResponse.edges,
        edgePolicyLabels: new Map(),
        nodePolicyLabels: new Map(),
      }
    : contractPolicyColumn(filteredResponse);
  const { nodes: workingNodes, edges: workingEdges } =
    options.focusNodeIds?.size || options.focusEdgeId
      ? isolateTopologySubgraph(graph, { nodeIds: options.focusNodeIds, edgeId: options.focusEdgeId })
      : graph;
  const { edgePolicyLabels, nodePolicyLabels } = graph;

  // Include `"mitm"` column strictly on demand — zero wasted space when no MITM flows exist!
  // Also omit empty `"outbound"` column when ONLY local MITM (`mitm:gateway -> Destination`) flows exist.
  const hasMitmColumn = workingNodes.some(n => n.column === "mitm");
  const hasOutboundColumn = workingNodes.some(n => n.column === "outbound") || !hasMitmColumn;
  const activeColumns: TopologyColumn[] = [
    "source",
    ...(showPolicy ? (["policy"] as const) : []),
    ...(hasMitmColumn ? (["mitm"] as const) : []),
    ...(hasOutboundColumn ? (["outbound"] as const) : []),
    "destination",
  ];
  const channelGap =
    options.columnGap ?? (showPolicy && hasMitmColumn ? 108 : showPolicy || hasMitmColumn ? 124 : threeColumnGap(availableWidth));

  const colIndexMap = new Map<TopologyColumn, number>();
  activeColumns.forEach((col, idx) => colIndexMap.set(col, idx));

  // 1. Partition nodes into active tiers & detect common local DNS suffix for sources.
  const rawByCol: TopologyNode[][] = activeColumns.map(() => []);
  const coolingByCol: TopologyNode[][] = activeColumns.map(() => []);
  const coolingNodeIds = options.coolingNodeIds;
  for (const node of workingNodes) {
    const colIdx = colIndexMap.get(node.column as TopologyColumn);
    if (colIdx === undefined) continue;
    const columns = coolingNodeIds?.has(node.id) ? coolingByCol : rawByCol;
    columns[colIdx]!.push(node);
  }

  const sourceColIdx = colIndexMap.get("source") ?? 0;
  const localDomainSuffix = detectCommonLocalSuffix(
    (rawByCol[sourceColIdx] ?? []).filter(n => n.kind === "device").map(n => n.label),
  );

  const remap = new Map<string, string>();
  const collapsedMembers = new Map<string, string[]>();
  const bucketCounts = new Map<string, number>();
  const foldedSitesMeta = new Map<string, { site: string; subdomains: FoldedSubdomainEntry[] }>();
  const keptByCol: TopologyNode[][] = activeColumns.map(() => []);
  const colTotals: { total: number; hidden: number }[] = activeColumns.map(() => ({ total: 0, hidden: 0 }));

  // Pre-identify protected accent & semantic nodes BEFORE folding, bare-IP bucketing, or Top-K truncation
  // so high-weight accented, MITM, Blocked, DNAT, pinned, and focused cards are NEVER folded or evicted.
  const protectedAccentIds = identifyProtectedAccentNodes(rawByCol.flat(), {
    pinnedNodeIds,
    focusNodeIds: options.focusNodeIds,
    dnatBadgesByNodeId: options.dnatBadgesByNodeId,
  });

  const preWorldWidth = availableWidth / packingScale(availableWidth, zoomScale);
  const preWorldHeight = availableHeight / packingScale(availableWidth, zoomScale);
  let targetSourceHeight = preWorldHeight * 0.85;

  if (options.placementCache) {
    options.placementCache.tick = (options.placementCache.tick ?? 0) + 1;
    const expandedKey = [
      options.expandedSites?.size ? [...options.expandedSites].sort().join(",") : "",
      options.expandedBridges?.size ? `bridges:${[...options.expandedBridges].sort().join(",")}` : "",
    ].join("|");
    if (
      options.placementCache.expandedSitesKey !== undefined &&
      options.placementCache.expandedSitesKey !== expandedKey
    ) {
      // Explicit site expand/collapse action: smoothly reflow neighboring cards & shelves to make clean room
      // for the nested dashed site subframe (or reclaim space cleanly on collapse).
      options.placementCache.geoShelfPlans?.clear();
      options.placementCache.bandHeights?.clear();
      options.placementCache.slotTables?.clear();
      options.placementCache.packedGrids?.clear();
    }
    options.placementCache.expandedSitesKey = expandedKey;
  }

  // Precompute incoming parent signature per destination node so subdomain & P2P folding
  // NEVER merges hosts routed through different outbound hubs (e.g. direct vs proxy).
  const rawDstParents = new Map<string, Set<string>>();
  for (const edge of workingEdges) {
    if (coolingNodeIds?.has(edge.source) || coolingNodeIds?.has(edge.target)) continue;
    let set = rawDstParents.get(edge.target);
    if (!set) {
      set = new Set();
      rawDstParents.set(edge.target, set);
    }
    set.add(edge.source);
  }
  const parentSignature = (nodeId: string): string => {
    const parents = rawDstParents.get(nodeId);
    if (!parents || parents.size === 0) return "";
    return [...parents].sort().join(",");
  };

  // Process right-side columns (destination / outbound / mitm / policy) BEFORE `"source"` so Col 0 Inbound WAN
  // gets an accurate height-coupled vertical budget from the post-folding destination & outbound bands!
  const budgetColOrder = activeColumns
    .map((col, idx) => ({ col, idx }))
    .sort((a, b) => (a.col === "source" ? 1 : 0) - (b.col === "source" ? 1 : 0))
    .map(entry => entry.idx);

  for (const colIdx of budgetColOrder) {
    const column = activeColumns[colIdx]!;
    const maxItems = limitForColumn(column);
    const rawList = rawByCol[colIdx]!;
    const coolingNodes = coolingByCol[colIdx]!;

    let candidateList = rawList;

    // 1a. Same-Site Subdomain Folding (eTLD+1): group sibling subdomains routed through the
    // same outbound hub(s) into ONE rich site card (`chatgpt.com` with `+2 sub` badge).
    // Strictly skips folding any explicitly protected (pinned/focused/MITM/Blocked) subdomain OR
    // genuinely standout high-weight accented outlier (`>= 2.5x` average destination weight)!
    if (column === "destination" && options.foldSubdomains && !expandedColumns.has("destination")) {
      const expandedSites = options.expandedSites;
      const groupsByParentAndSite = new Map<string, { site: string; parentSig: string; members: TopologyNode[] }>();
      const parentSigsBySite = new Map<string, Set<string>>();
      const passthrough: TopologyNode[] = [];
      let totalDstWeight = 0;
      let regularDstCount = 0;
      for (const n of candidateList) {
        if (n.kind === "collapsed") continue;
        totalDstWeight += nodeTrafficWeight(n);
        regularDstCount++;
      }
      const avgDstWeight = regularDstCount > 0 ? totalDstWeight / regularDstCount : 0;

      for (const node of candidateList) {
        const isExplicitlyProtected =
          pinnedNodeIds.has(node.id) ||
          Boolean(options.focusNodeIds?.has(node.id)) ||
          Boolean(options.dnatBadgesByNodeId?.has(node.id)) ||
          (node.mitm_flows ?? 0) > 0 ||
          (node.blocked_flows ?? 0) > 0;
        const isStandoutAccented =
          protectedAccentIds.has(node.id) &&
          avgDstWeight > 0 &&
          nodeTrafficWeight(node) >= avgDstWeight * 2.5;
        if (
          node.kind !== "domain" ||
          isExplicitlyProtected ||
          isStandoutAccented
        ) {
          passthrough.push(node);
          continue;
        }
        const site = extractRegistrableSite(node.label, localDomainSuffix);
        if (!site || expandedSites?.has(site)) {
          passthrough.push(node);
          continue;
        }
        const pSig = parentSignature(node.id);
        const key = `${pSig}|${site}`;
        let group = groupsByParentAndSite.get(key);
        if (!group) {
          group = { site, parentSig: pSig, members: [] };
          groupsByParentAndSite.set(key, group);
        }
        group.members.push(node);
        let sigs = parentSigsBySite.get(site);
        if (!sigs) {
          sigs = new Set();
          parentSigsBySite.set(site, sigs);
        }
        sigs.add(pSig);
      }

      let foldedAny = false;
      const foldedList: TopologyNode[] = [...passthrough];
      for (const { site, parentSig, members } of groupsByParentAndSite.values()) {
        if (members.length < 2) {
          foldedList.push(members[0]!);
          continue;
        }
        foldedAny = true;
        const sortedMembers = [...members].sort(compareNodesByActivity);
        const multiParentSite = (parentSigsBySite.get(site)?.size ?? 1) > 1;
        const hubTag = multiParentSite && parentSig
          ? `@${encodeURIComponent(parentSig)}`
          : "";
        const siteId = `dst:site:${site}${hubTag}`;
        const geoLead = sortedMembers.find(m => m.geo?.country_code)?.geo;
        const leadCC = extractCountryCode(sortedMembers[0]!) ?? (geoLead?.country_code?.toUpperCase());

        const siteNode: TopologyNode = {
          id: siteId,
          column: "destination",
          kind: "domain",
          label: site,
          sublabel: leadCC ? `${leadCC} · ${sortedMembers.length} hosts` : `${sortedMembers.length} hosts`,
          ...(geoLead ? { geo: { ...geoLead } } : {}),
          active_flows: 0,
          total_flows: 0,
          blocked_flows: 0,
          mitm_flows: 0,
          upload_bytes: 0,
          download_bytes: 0,
          upload_rate_bps: 0,
          download_rate_bps: 0,
          collapsed_count: sortedMembers.length,
        };

        const memberIds: string[] = [];
        const subdomains: FoldedSubdomainEntry[] = [];
        const ruleTagCounts = new Map<string, number>();

        for (const m of sortedMembers) {
          remap.set(m.id, siteId);
          memberIds.push(m.id);
          const rateBps = (m.upload_rate_bps || 0) + (m.download_rate_bps || 0);
          const totalBytes = (m.upload_bytes || 0) + (m.download_bytes || 0);
          subdomains.push({
            id: m.id,
            label: m.label,
            activeFlows: m.active_flows || 0,
            totalFlows: m.total_flows || 0,
            rateBps,
            bytes: totalBytes,
          });
          siteNode.active_flows += m.active_flows || 0;
          siteNode.total_flows += m.total_flows || 0;
          siteNode.blocked_flows = (siteNode.blocked_flows || 0) + (m.blocked_flows || 0);
          siteNode.mitm_flows = (siteNode.mitm_flows || 0) + (m.mitm_flows || 0);
          siteNode.upload_bytes += m.upload_bytes || 0;
          siteNode.download_bytes += m.download_bytes || 0;
          siteNode.upload_rate_bps += m.upload_rate_bps || 0;
          siteNode.download_rate_bps += m.download_rate_bps || 0;
          siteNode.ports = mergePorts(siteNode.ports, m.ports);
          if (m.tags?.length) {
            for (const rawTag of m.tags) {
              const trimmed = rawTag.trim();
              if (/^(?:rule|policy):/i.test(trimmed) || trimmed.includes("->")) {
                ruleTagCounts.set(trimmed, (ruleTagCounts.get(trimmed) ?? 0) + 1);
              }
            }
          }
        }
        if (ruleTagCounts.size > 0) {
          siteNode.tags = [...ruleTagCounts.entries()]
            .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
            .slice(0, 2)
            .map(([tag]) => tag);
        }
        collapsedMembers.set(siteId, memberIds);
        bucketCounts.set(siteId, sortedMembers.length);
        foldedSitesMeta.set(siteId, { site, subdomains });
        foldedList.push(siteNode);
      }
      if (foldedAny) candidateList = foldedList;
    }

    // 1b. Genuine Long-Tail Bare-IP Aggregation (Col 3 Destinations):
    // - Never folds protected accent/MITM/Blocked/pinned/focused cards, private/LAN IPs, head/body peers
    //   (>= 5% rate/byte share), meaningful volume (>= 2 KiB/s or >= 16 KiB), or multi-flow peers (>= 3 active / >= 6 total).
    // - Only aggregates when there is an actual long-tail crowd (>= 3 genuine long-tail IPs, or >= 2 when overflowing).
    if (column === "destination" && !expandedColumns.has("destination")) {
      const bareIps: TopologyNode[] = [];
      const nonBareIps: TopologyNode[] = [];
      let dstTotalRateBps = 0;
      let dstTotalBytes = 0;
      for (const node of candidateList) {
        dstTotalRateBps += (node.upload_rate_bps || 0) + (node.download_rate_bps || 0);
        dstTotalBytes += (node.upload_bytes || 0) + (node.download_bytes || 0);
        if (node.kind !== "collapsed" && (node.kind === "ip" || isIpLiteral(node.label))) {
          bareIps.push(node);
        } else {
          nonBareIps.push(node);
        }
      }

      const overflowBare = candidateList.length > maxItems && bareIps.length >= 4;
      if (overflowBare || options.foldSubdomains) {
        const stats = { totalRateBps: dstTotalRateBps, totalBytes: dstTotalBytes };
        const foldableBare = bareIps.filter(node => isGenuineLongTailIp(node, stats, protectedAccentIds));
        if (foldableBare.length >= (overflowBare ? 2 : 3)) {
          foldableBare.sort(compareNodesByActivity);
          const foldingIds = new Set(foldableBare.map(node => node.id));
          const keptIndividualBare = bareIps.filter(node => !foldingIds.has(node.id));
          const byGroup = new Map<string, { cc?: string; parentSig: string; members: TopologyNode[] }>();
          for (const ipNode of foldableBare) {
            const cc = extractCountryCode(ipNode);
            const geoKey = cc ?? "other";
            const pSig = options.foldSubdomains ? parentSignature(ipNode.id) : "";
            const groupKey = pSig ? `${pSig}|${geoKey}` : geoKey;
            let entry = byGroup.get(groupKey);
            if (!entry) {
              entry = { cc, parentSig: pSig, members: [] };
              byGroup.set(groupKey, entry);
            }
            entry.members.push(ipNode);
          }

          const bucketed: TopologyNode[] = [...nonBareIps, ...keptIndividualBare];
          const promotedIpBuckets = options.placementCache
            ? (options.placementCache.promotedIpBuckets ??= new Set<string>())
            : null;
          const activePromotedKeys = new Set<string>();

          // Roll up ephemeral 1-2 IP low-activity public countries into ONE calm `Other · Direct IPs (N)`
          // card per route parent so long-tail BitTorrent/P2P countries never flicker 70+ times/18s.
          const mergedGroups: Array<{
            cc?: string;
            isOtherPublic?: boolean;
            countryCount?: number;
            parentSig: string;
            members: TopologyNode[];
          }> = [];
          const tinyPublicByParent = new Map<
            string,
            Array<{ cc: string; parentSig: string; members: TopologyNode[] }>
          >();

          for (const entry of byGroup.values()) {
            const { cc, parentSig, members } = entry;
            if (cc) {
              const promoteKey = `${parentSig}|${cc}`;
              const groupRate = members.reduce(
                (sum, m) => sum + (m.upload_rate_bps || 0) + (m.download_rate_bps || 0),
                0,
              );
              const isMajor =
                members.length >= 3 ||
                groupRate >= 50_000 ||
                (members.length >= 2 && Boolean(promotedIpBuckets?.has(promoteKey)));
              if (isMajor) {
                activePromotedKeys.add(promoteKey);
                promotedIpBuckets?.add(promoteKey);
                mergedGroups.push(entry);
              } else {
                let list = tinyPublicByParent.get(parentSig);
                if (!list) {
                  list = [];
                  tinyPublicByParent.set(parentSig, list);
                }
                list.push({ cc, parentSig, members });
              }
            } else if (!overflowBare && members.length < 3) {
              for (const m of members) bucketed.push(m);
            } else {
              mergedGroups.push(entry);
            }
          }

          if (promotedIpBuckets) {
            for (const key of [...promotedIpBuckets]) {
              if (!key.startsWith("in:") && !activePromotedKeys.has(key)) promotedIpBuckets.delete(key);
            }
          }

          for (const [parentSig, tinyList] of tinyPublicByParent) {
            const totalTinyMembers = tinyList.reduce((sum, t) => sum + t.members.length, 0);
            if (tinyList.length >= 2 && (overflowBare || totalTinyMembers >= 3)) {
              const allMembers = tinyList.flatMap(t => t.members);
              mergedGroups.push({
                cc: undefined,
                isOtherPublic: true,
                countryCount: tinyList.length,
                parentSig,
                members: allMembers,
              });
            } else if (!overflowBare) {
              for (const t of tinyList) {
                for (const m of t.members) bucketed.push(m);
              }
            } else {
              for (const t of tinyList) {
                mergedGroups.push(t);
              }
            }
          }

          const mergedParentSigsByGeo = new Map<string, Set<string>>();
          for (const g of mergedGroups) {
            const gk = g.cc ?? (g.isOtherPublic ? "OTHER_PUBLIC" : "other");
            let sigs = mergedParentSigsByGeo.get(gk);
            if (!sigs) {
              sigs = new Set();
              mergedParentSigsByGeo.set(gk, sigs);
            }
            sigs.add(g.parentSig);
          }

          for (const { cc, isOtherPublic, countryCount, parentSig, members } of mergedGroups) {
            const geoKey = cc ?? (isOtherPublic ? "OTHER_PUBLIC" : "other");
            const splitSuffix =
              parentSig && (mergedParentSigsByGeo.get(geoKey)?.size ?? 1) > 1
                ? `@${encodeURIComponent(parentSig)}`
                : "";
            const bucketId = `dst:ipgroup:${geoKey}${splitSuffix}`;
            const bucketLabel = `${cc ?? "Other"} · Direct IPs (${members.length})`;
            const bucketNode: TopologyNode = {
              id: bucketId,
              column: "destination",
              kind: "country",
              label: bucketLabel,
              sublabel: isOtherPublic
                ? `${countryCount ?? 2} countries · ${members.length} bare IPs`
                : `${members.length} bare IP${members.length === 1 ? "" : "s"}`,
              ...(cc ? { geo: { country_code: cc } } : {}),
              active_flows: 0,
              total_flows: 0,
              blocked_flows: 0,
              mitm_flows: 0,
              upload_bytes: 0,
              download_bytes: 0,
              upload_rate_bps: 0,
              download_rate_bps: 0,
              collapsed_count: members.length,
            };
            const memberIds: string[] = [];
            const ruleTagCounts = new Map<string, number>();
            for (const m of members) {
              remap.set(m.id, bucketId);
              memberIds.push(m.id);
              bucketNode.active_flows += m.active_flows || 0;
              bucketNode.total_flows += m.total_flows || 0;
              bucketNode.blocked_flows = (bucketNode.blocked_flows || 0) + (m.blocked_flows || 0);
              bucketNode.mitm_flows = (bucketNode.mitm_flows || 0) + (m.mitm_flows || 0);
              bucketNode.upload_bytes += m.upload_bytes || 0;
              bucketNode.download_bytes += m.download_bytes || 0;
              bucketNode.upload_rate_bps += m.upload_rate_bps || 0;
              bucketNode.download_rate_bps += m.download_rate_bps || 0;
              bucketNode.ports = mergePorts(bucketNode.ports, m.ports);
              if (m.tags?.length) {
                for (const rawTag of m.tags) {
                  const trimmed = rawTag.trim();
                  if (/^(?:rule|policy):/i.test(trimmed) || trimmed.includes("->")) {
                    ruleTagCounts.set(trimmed, (ruleTagCounts.get(trimmed) ?? 0) + 1);
                  }
                }
              }
              if (!bucketNode.geo?.country_name && m.geo?.country_name && bucketNode.geo) {
                bucketNode.geo = { ...bucketNode.geo, country_name: m.geo.country_name };
              }
            }
            if (ruleTagCounts.size > 0) {
              const topRuleTags = [...ruleTagCounts.entries()]
                .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
                .slice(0, 2)
                .map(([tag]) => tag);
              bucketNode.tags = topRuleTags;
            }
            collapsedMembers.set(bucketId, memberIds);
            bucketCounts.set(bucketId, members.length);
            bucketed.push(bucketNode);
          }
          candidateList = bucketed;
        }
      }
    }

    const frozenIds = options.frozenColumnOrder?.[column];
    const frozenRank = frozenIds?.length
      ? new Map<string, number>(frozenIds.map((id, idx) => [id, idx]))
      : null;

    const sortByStickyOrder = (a: TopologyNode, b: TopologyNode): number => {
      const aCollapsed = a.kind === "collapsed" ? 1 : 0;
      const bCollapsed = b.kind === "collapsed" ? 1 : 0;
      if (aCollapsed !== bCollapsed) return aCollapsed - bCollapsed;
      if (frozenRank) {
        const ra = frozenRank.get(a.id);
        const rb = frozenRank.get(b.id);
        if (ra !== undefined && rb !== undefined) return ra - rb;
        if (ra !== undefined) return -1;
        if (rb !== undefined) return 1;
      }
      return compareNodesByActivity(a, b);
    };

    // 1c. Independent Col 0 (Inbound WAN) vs Col 1 (LAN/Local) budgeting:
    // - The WAN grid can fill the viewport or match taller outbound/destination bands.
    // - Genuine long-tail inbound bare IPs aggregate calmly into `in:ipgroup:<iface>:<cc>` / `OTHER_PUBLIC`
    //   while strictly protecting accented/high-weight/MITM/Blocked/DNAT/pinned/head peers.
    // - Uses Tier + Hysteresis incumbency selection so live Tier-1 WAN peers IMMEDIATELY displace dead idle incumbents!
    const keptWanNodes: TopologyNode[] = [];
    let wanTotalCount = 0;
    let wanHiddenCount = 0;
    if (column === "source") {
      // Estimate right-side (Outbound + Destination) vertical span from already-budgeted columns!
      const dstIdx = colIndexMap.get("destination");
      const outIdx = colIndexMap.get("outbound");
      const keptDst = dstIdx !== undefined ? (keptByCol[dstIdx] ?? []) : [];
      const keptOut = outIdx !== undefined ? (keptByCol[outIdx] ?? []) : [];
      const dstRegularPre = keptDst.filter(n => n.kind !== "collapsed" && !coolingNodeIds?.has(n.id));
      const outRegularPre = keptOut.filter(n => n.kind !== "collapsed" && !coolingNodeIds?.has(n.id));
      const estDstCols = Math.max(
        2,
        Math.min(6, Math.floor((preWorldWidth - 680) / (CARD_WIDTH_DEST + SUBGRID_GAP_X))),
      );
      const bandMemberCounts = new Map<string, number>();
      for (const d of dstRegularPre) {
        const origIds = collapsedMembers.get(d.id);
        const sampleId = origIds?.[0] ?? d.id;
        const pSig = parentSignature(sampleId) || "shared";
        bandMemberCounts.set(pSig, (bandMemberCounts.get(pSig) ?? 0) + 1);
      }
      let estDstHeight = 0;
      let bandIdx = 0;
      const dstRowPitch = CARD_HEIGHT_BASE + rowGap + 12;
      for (const count of bandMemberCounts.values()) {
        if (bandIdx > 0) estDstHeight += INTER_ZONE_FRAME_GAP;
        const colsInBand = Math.min(estDstCols, Math.max(1, count));
        const rowsInBand = Math.ceil(count / colsInBand);
        estDstHeight +=
          ZONE_FRAME_PAD_TOP +
          ZONE_FRAME_PAD_BOTTOM +
          rowsInBand * dstRowPitch;
        bandIdx++;
      }
      if (keptDst.some(n => n.kind === "collapsed")) {
        estDstHeight += CARD_HEIGHT_BASE + rowGap;
      }
      const estOutHeight =
        outRegularPre.length * (CARD_HEIGHT_BASE + rowGap) +
        Math.max(0, outRegularPre.length - 1) * 20;
      targetSourceHeight = Math.max(targetSourceHeight, estDstHeight, estOutHeight);

      const wanByIface = new Map<string, TopologyNode[]>();
      const wanPreCollapsedByIface = new Map<string, TopologyNode[]>();
      const internalCandidates: TopologyNode[] = [];
      for (const node of candidateList) {
        if (isInboundCollapsedNode(node)) {
          const iface = node.interface?.trim() || "";
          let arr = wanPreCollapsedByIface.get(iface);
          if (!arr) {
            arr = [];
            wanPreCollapsedByIface.set(iface, arr);
          }
          arr.push(node);
          wanTotalCount += node.collapsed_count || 1;
        } else if (isInboundWanPeerNode(node)) {
          const iface = node.interface?.trim() || "";
          let list = wanByIface.get(iface);
          if (!list) {
            list = [];
            wanByIface.set(iface, list);
          }
          list.push(node);
          wanTotalCount += 1;
        } else {
          internalCandidates.push(node);
        }
      }
      // When there is a single concrete WAN interface (e.g. `pppoe-wan`), absorb any un-interfaced
      // `collapsed:inbound` tail directly into that WAN zone instead of spawning a second `0 shown` box!
      if (wanPreCollapsedByIface.has("") && !wanByIface.has("") && wanByIface.size === 1) {
        const onlyWanIface = wanByIface.keys().next().value!;
        const targetArr = wanPreCollapsedByIface.get(onlyWanIface) ?? [];
        for (const orphan of wanPreCollapsedByIface.get("")!) {
          targetArr.push(orphan.interface ? orphan : { ...orphan, interface: onlyWanIface });
        }
        wanPreCollapsedByIface.set(onlyWanIface, targetArr);
        wanPreCollapsedByIface.delete("");
      }
      const allWanIfaces = new Set([...wanByIface.keys(), ...wanPreCollapsedByIface.keys()]);
      const maxWanPerIface = computeHeightCoupledWanBudget({
        availableWidth,
        targetHeight: targetSourceHeight,
        wanIfaceCount: allWanIfaces.size,
        rowGap,
        placementCache: options.placementCache,
      });

      const promotedWanIpBuckets = options.placementCache
        ? (options.placementCache.promotedIpBuckets ??= new Set<string>())
        : null;
      const activePromotedWanKeys = new Set<string>();

      for (const iface of allWanIfaces) {
        let members = wanByIface.get(iface) ?? [];
        const preCollapsed = wanPreCollapsedByIface.get(iface) ?? [];

        // 1c-i. Genuine Long-Tail Inbound Bare-IP Aggregation (`in:ipgroup:<iface>:<cc>` / `OTHER_PUBLIC`):
        if (!expandedColumns.has("source") && members.length + preCollapsed.length > maxWanPerIface && members.length >= 3) {
          let wanRateSum = 0;
          let wanBytesSum = 0;
          for (const m of members) {
            wanRateSum += (m.upload_rate_bps || 0) + (m.download_rate_bps || 0);
            wanBytesSum += (m.upload_bytes || 0) + (m.download_bytes || 0);
          }
          for (const pc of preCollapsed) {
            wanRateSum += (pc.upload_rate_bps || 0) + (pc.download_rate_bps || 0);
            wanBytesSum += (pc.upload_bytes || 0) + (pc.download_bytes || 0);
          }
          const wanGroupStats: LongTailGroupStats = { totalRateBps: wanRateSum, totalBytes: wanBytesSum };
          const longTailWan: TopologyNode[] = [];
          const keptDirectWan: TopologyNode[] = [];
          for (const m of members) {
            if (isGenuineLongTailIp(m, wanGroupStats, protectedAccentIds)) {
              longTailWan.push(m);
            } else {
              keptDirectWan.push(m);
            }
          }
          if (longTailWan.length >= 2) {
            const byCountry = new Map<string, { cc?: string; members: TopologyNode[] }>();
            for (const m of longTailWan) {
              const cc = extractCountryCode(m);
              const key = cc ?? "OTHER_PUBLIC";
              let entry = byCountry.get(key);
              if (!entry) {
                entry = { cc, members: [] };
                byCountry.set(key, entry);
              }
              entry.members.push(m);
            }
            const mergedWanGroups: Array<{
              cc?: string;
              members: TopologyNode[];
            }> = [];
            const tinyCountries: Array<{ cc: string; members: TopologyNode[] }> = [];
            let unknownCountryMembers: TopologyNode[] = [];

            for (const entry of byCountry.values()) {
              if (entry.cc) {
                const promoteKey = `in:${iface}|${entry.cc}`;
                const isMajor =
                  entry.members.length >= 3 ||
                  (entry.members.length >= 2 && Boolean(promotedWanIpBuckets?.has(promoteKey)));
                if (isMajor) {
                  activePromotedWanKeys.add(promoteKey);
                  promotedWanIpBuckets?.add(promoteKey);
                  mergedWanGroups.push(entry);
                } else {
                  tinyCountries.push({ cc: entry.cc, members: entry.members });
                }
              } else {
                unknownCountryMembers = entry.members;
              }
            }

            const combinedOtherMembers = [
              ...tinyCountries.flatMap(t => t.members),
              ...unknownCountryMembers,
            ];
            if (combinedOtherMembers.length >= 2) {
              mergedWanGroups.push({
                members: combinedOtherMembers,
              });
            } else {
              keptDirectWan.push(...combinedOtherMembers);
            }

            if (mergedWanGroups.length > 0) {
              const nextMembers: TopologyNode[] = [...keptDirectWan];
              // Reserve a card per country group and show individual peers in every remaining slot.
              const freeSlots = maxWanPerIface - preCollapsed.length - keptDirectWan.length - mergedWanGroups.length;
              if (freeSlots > 0) {
                const candidates = mergedWanGroups.flatMap(g => g.members.toSorted(compareNodesByActivity).slice(0, -1));
                const visible = selectWithTierHysteresis(candidates.sort(compareNodesByActivity), freeSlots, frozenRank, pinnedNodeIds, protectedAccentIds);
                const visibleIds = new Set(visible.map(n => n.id));
                nextMembers.push(...visible);
                for (const g of mergedWanGroups) g.members = g.members.filter(n => !visibleIds.has(n.id));
              }
              for (const g of mergedWanGroups) {
                if (g.members.length === 1) {
                  nextMembers.push(g.members[0]!);
                  continue;
                }
                const bucketId = `in:ipgroup:${iface}:${g.cc ?? "OTHER_PUBLIC"}`;
                const bucketLabel = g.cc
                  ? `${g.cc} · Inbound IPs (${g.members.length})`
                  : `Other · Inbound IPs (${g.members.length})`;
                const regions = g.cc ? 1 : new Set(g.members.map(extractCountryCode)).size;
                const bucketSublabel = g.cc
                  ? `${g.members.length} long-tail IPs`
                  : `${regions} ${regions === 1 ? "region" : "regions"} · ${g.members.length} IPs`;
                const bucketNode: TopologyNode = {
                  id: bucketId,
                  column: "source",
                  kind: "inbound",
                  origin: "wan",
                  direction: "inbound",
                  ...(iface ? { interface: iface } : {}),
                  label: bucketLabel,
                  sublabel: bucketSublabel,
                  ...(g.cc ? { geo: { country_code: g.cc } } : {}),
                  active_flows: 0,
                  total_flows: 0,
                  blocked_flows: 0,
                  mitm_flows: 0,
                  upload_bytes: 0,
                  download_bytes: 0,
                  upload_rate_bps: 0,
                  download_rate_bps: 0,
                  collapsed_count: g.members.length,
                };
                const memberIds: string[] = [];
                for (const m of g.members) {
                  remap.set(m.id, bucketId);
                  memberIds.push(m.id);
                  bucketNode.active_flows += m.active_flows || 0;
                  bucketNode.total_flows += m.total_flows || 0;
                  bucketNode.blocked_flows = (bucketNode.blocked_flows || 0) + (m.blocked_flows || 0);
                  bucketNode.mitm_flows = (bucketNode.mitm_flows || 0) + (m.mitm_flows || 0);
                  bucketNode.upload_bytes += m.upload_bytes || 0;
                  bucketNode.download_bytes += m.download_bytes || 0;
                  bucketNode.upload_rate_bps += m.upload_rate_bps || 0;
                  bucketNode.download_rate_bps += m.download_rate_bps || 0;
                  bucketNode.ports = mergePorts(bucketNode.ports, m.ports);
                  if (!bucketNode.geo?.country_name && m.geo?.country_name && bucketNode.geo) {
                    bucketNode.geo = { ...bucketNode.geo, country_name: m.geo.country_name };
                  }
                }
                collapsedMembers.set(bucketId, memberIds);
                bucketCounts.set(bucketId, g.members.length);
                nextMembers.push(bucketNode);
              }
              members = nextMembers;
            }
          }
        }

        if (expandedColumns.has("source") || (members.length <= maxWanPerIface && preCollapsed.length === 0)) {
          keptWanNodes.push(...[...members].sort(sortByStickyOrder), ...preCollapsed);
          for (const pc of preCollapsed) wanHiddenCount += pc.collapsed_count || 1;
          continue;
        }

        // 1c-ii. Tier + Hysteresis WAN selection (zero idle-lock: Tier-1 live peers IMMEDIATELY replace idle incumbents!):
        const sortedByActivity = [...members].sort(compareNodesByActivity);
        const keepCount = Math.max(1, maxWanPerIface - 1);
        const pinCount = members.filter(n => pinnedNodeIds.has(n.id)).length;
        const wanIpBuckets = sortedByActivity.filter(
          n => n.id.startsWith("in:ipgroup:") && (n.collapsed_count ?? 0) >= 3 && computeNodePriorityTier(n) > 0 && !protectedAccentIds.has(n.id),
        );
        const reservedWanBuckets = keepCount >= 6 ? wanIpBuckets.slice(0, 2) : [];
        const keptWan = selectWithTierHysteresis(
          sortedByActivity,
          Math.max(keepCount, pinCount),
          frozenRank,
          pinnedNodeIds,
          protectedAccentIds,
          reservedWanBuckets,
        ).sort(sortByStickyOrder);
        const keptWanSet = new Set(keptWan.map(n => n.id));
        const tailWan = sortedByActivity.filter(n => !keptWanSet.has(n.id));
        keptWanNodes.push(...keptWan);
        const allTail = [...tailWan, ...preCollapsed];
        if (allTail.length === 0) continue;
        if (tailWan.length === 0 && preCollapsed.length === 1) {
          keptWanNodes.push(preCollapsed[0]!);
          wanHiddenCount += preCollapsed[0]!.collapsed_count || 1;
          continue;
        }
        const collapsedWanId = iface ? `collapsed:wan:${iface}` : "collapsed:wan";
        const hiddenCount = allTail.reduce(
          (sum, m) => sum + (bucketCounts.get(m.id) ?? (m.kind === "collapsed" ? m.collapsed_count || 1 : 1)),
          0,
        );
        const collapsedWan: TopologyNode = {
          id: collapsedWanId,
          column: "source",
          kind: "collapsed",
          origin: "wan",
          direction: "inbound",
          ...(iface ? { interface: iface } : {}),
          label: `+${hiddenCount} more`,
          collapsed_count: hiddenCount,
          active_flows: 0,
          total_flows: 0,
          blocked_flows: 0,
          mitm_flows: 0,
          upload_bytes: 0,
          download_bytes: 0,
          upload_rate_bps: 0,
          download_rate_bps: 0,
        };
        const tailIds: string[] = [];
        for (const m of allTail) {
          remap.set(m.id, collapsedWanId);
          const nested = collapsedMembers.get(m.id);
          if (nested) {
            for (const origId of nested) {
              remap.set(origId, collapsedWanId);
              tailIds.push(origId);
            }
          } else {
            tailIds.push(m.id);
          }
          collapsedWan.active_flows += m.active_flows || 0;
          collapsedWan.total_flows += m.total_flows || 0;
          collapsedWan.blocked_flows = (collapsedWan.blocked_flows || 0) + (m.blocked_flows || 0);
          collapsedWan.mitm_flows = (collapsedWan.mitm_flows || 0) + (m.mitm_flows || 0);
          collapsedWan.upload_bytes += m.upload_bytes || 0;
          collapsedWan.download_bytes += m.download_bytes || 0;
          collapsedWan.upload_rate_bps += m.upload_rate_bps || 0;
          collapsedWan.download_rate_bps += m.download_rate_bps || 0;
        }
        collapsedMembers.set(collapsedWanId, tailIds);
        keptWanNodes.push(collapsedWan);
        wanHiddenCount += hiddenCount;
      }

      if (promotedWanIpBuckets) {
        for (const key of [...promotedWanIpBuckets]) {
          if (key.startsWith("in:") && !activePromotedWanKeys.has(key)) promotedWanIpBuckets.delete(key);
        }
      }
      for (const node of coolingNodes) {
        if (!isInboundWanPeerNode(node)) continue;
        const iface = node.interface?.trim() || "";
        const shown = keptWanNodes.filter(n => (n.interface?.trim() || "") === iface).length;
        if (expandedColumns.has("source") || pinnedNodeIds.has(node.id) || shown < maxWanPerIface) {
          keptWanNodes.push(node);
        }
      }
      candidateList = internalCandidates;
    }

    // Use spare display slots for cooling cards without folding them into current traffic.
    const expanded = expandedColumns.has(column) && options.maxPerTier?.[column] === undefined;
    const coolingRegular = coolingNodes.filter(node => !isInboundWanPeerNode(node));
    const withCooling = (nodes: TopologyNode[]): TopologyNode[] => {
      const shown = [...nodes];
      for (const node of coolingRegular) {
        if (expanded || pinnedNodeIds.has(node.id) || shown.length < maxItems) shown.push(node);
      }
      return [...shown, ...keptWanNodes];
    };

    const byActivity = [...candidateList].sort(compareNodesByActivity);
    const preCollapsed = byActivity.filter(n => n.kind === "collapsed");
    const regular = byActivity.filter(n => n.kind !== "collapsed");
    const preHidden = preCollapsed.reduce((sum, n) => sum + (n.collapsed_count || 1), 0);
    const regularEntityCount = regular.reduce((sum, n) => sum + (bucketCounts.get(n.id) ?? 1), 0);
    const totalCount = regularEntityCount + preHidden + wanTotalCount;

    if (expanded || regular.length + preCollapsed.length <= maxItems) {
      keptByCol[colIdx] = withCooling([...regular.sort(sortByStickyOrder), ...preCollapsed]);
      colTotals[colIdx] = { total: totalCount, hidden: preHidden + wanHiddenCount };
      continue;
    }

    const keepSlots = Math.max(1, maxItems - 1);
    const ipBuckets = regular.filter(
      node =>
        !protectedAccentIds.has(node.id) &&
        column === "destination" &&
        node.id.startsWith("dst:ipgroup:") &&
        (node.collapsed_count ?? 0) >= 3,
    );
    // Reserve up to 2 slots for already-aggregated multi-IP country buckets (e.g. `CN · Direct IPs (40)`)
    // when budget allows so direct bare-IP traffic stays visible instead of getting double-collapsed.
    const reservedBuckets = keepSlots >= 6 ? ipBuckets.slice(0, 2) : [];
    const allowProtectedOverflow =
      options.maxPerColumn === undefined && options.maxPerTier?.[column] === undefined;
    const kept = selectWithTierHysteresis(
      regular,
      keepSlots,
      frozenRank,
      pinnedNodeIds,
      protectedAccentIds,
      reservedBuckets,
      allowProtectedOverflow,
    ).sort(sortByStickyOrder);
    const keptSet = new Set(kept.map(n => n.id));
    const tail = regular.filter(n => !keptSet.has(n.id));
    const allCollapsedSource = [...tail, ...preCollapsed];

    if (!allCollapsedSource.length) {
      keptByCol[colIdx] = withCooling(kept);
      colTotals[colIdx] = { total: totalCount, hidden: wanHiddenCount };
      continue;
    }

    const collapsedId = `collapsed:${column}`;
    const hiddenCount = allCollapsedSource.reduce(
      (sum, n) => sum + (bucketCounts.get(n.id) ?? (n.kind === "collapsed" ? n.collapsed_count || 1 : 1)),
      0,
    );
    const aggregated: TopologyNode = {
      id: collapsedId,
      column,
      kind: "collapsed",
      label: `+${hiddenCount} more`,
      sublabel: "Click to expand",
      active_flows: 0,
      total_flows: 0,
      blocked_flows: 0,
      mitm_flows: 0,
      upload_bytes: 0,
      download_bytes: 0,
      upload_rate_bps: 0,
      download_rate_bps: 0,
      collapsed_count: hiddenCount,
    };

    const memberIds: string[] = [];
    for (const node of allCollapsedSource) {
      remap.set(node.id, collapsedId);
      const nested = collapsedMembers.get(node.id);
      if (nested) {
        for (const origId of nested) {
          remap.set(origId, collapsedId);
          memberIds.push(origId);
        }
      } else {
        memberIds.push(node.id);
      }
      aggregated.active_flows += node.active_flows || 0;
      aggregated.total_flows += node.total_flows || 0;
      aggregated.blocked_flows = (aggregated.blocked_flows || 0) + (node.blocked_flows || 0);
      aggregated.mitm_flows = (aggregated.mitm_flows || 0) + (node.mitm_flows || 0);
      aggregated.upload_bytes += node.upload_bytes || 0;
      aggregated.download_bytes += node.download_bytes || 0;
      aggregated.upload_rate_bps += node.upload_rate_bps || 0;
      aggregated.download_rate_bps += node.download_rate_bps || 0;
    }

    collapsedMembers.set(collapsedId, memberIds);
    keptByCol[colIdx] = withCooling([...kept, aggregated]);
    colTotals[colIdx] = { total: totalCount, hidden: hiddenCount + wanHiddenCount };
  }

  // 2. Remap & merge edges cleanly per (src, dst) pair, preserving both rules AND ports!
  const keptNodeSet = new Set<string>();
  for (const list of keptByCol) {
    for (const n of list) keptNodeSet.add(n.id);
  }

  const mergedEdgesMap = new Map<string, TopologyEdge>();
  const mergedPolicyLabels = new Map<string, string[]>();

  for (const rawEdge of workingEdges) {
    if (coolingNodeIds?.has(rawEdge.source) || coolingNodeIds?.has(rawEdge.target)) continue;
    const src = remap.get(rawEdge.source) ?? rawEdge.source;
    const dst = remap.get(rawEdge.target) ?? rawEdge.target;
    if (src === dst || !keptNodeSet.has(src) || !keptNodeSet.has(dst)) continue;
    const id = `${src}->${dst}`;
    const rawPolicies = edgePolicyLabels.get(`${rawEdge.source}->${rawEdge.target}`);
    if (rawPolicies?.length) {
      let destLabels = mergedPolicyLabels.get(id);
      if (!destLabels) {
        destLabels = [];
        mergedPolicyLabels.set(id, destLabels);
      }
      for (const lbl of rawPolicies) {
        if (!destLabels.includes(lbl)) destLabels.push(lbl);
      }
    }

    const existing = mergedEdgesMap.get(id);
    if (!existing) {
      mergedEdgesMap.set(id, {
        ...rawEdge,
        id,
        source: src,
        target: dst,
        rules: mergeStringLists(rawEdge.rules, undefined),
        ports: mergePorts(rawEdge.ports, undefined),
      });
      continue;
    }
    existing.active_flows += rawEdge.active_flows || 0;
    existing.total_flows += rawEdge.total_flows || 0;
    existing.blocked_flows = (existing.blocked_flows || 0) + (rawEdge.blocked_flows || 0);
    existing.mitm_flows = (existing.mitm_flows || 0) + (rawEdge.mitm_flows || 0);
    existing.upload_bytes += rawEdge.upload_bytes || 0;
    existing.download_bytes += rawEdge.download_bytes || 0;
    existing.upload_rate_bps += rawEdge.upload_rate_bps || 0;
    existing.download_rate_bps += rawEdge.download_rate_bps || 0;
    existing.verdict = mergeTag(existing.verdict, rawEdge.verdict) as TopologyEdge["verdict"];
    existing.datapath = mergeTag(existing.datapath, rawEdge.datapath) as TopologyEdge["datapath"];
    existing.rules = mergeStringLists(existing.rules, rawEdge.rules);
    existing.ports = mergePorts(existing.ports, rawEdge.ports);
    if (rawEdge.latency_ms !== undefined) {
      existing.latency_ms =
        existing.latency_ms !== undefined ? (existing.latency_ms + rawEdge.latency_ms) / 2 : rawEdge.latency_ms;
    }
  }

  const activeEdges = [...mergedEdgesMap.values()];
  if (coolingNodeIds?.size) {
    for (const edge of workingEdges) {
      if (!coolingNodeIds.has(edge.source) && !coolingNodeIds.has(edge.target)) continue;
      if (!keptNodeSet.has(edge.source) || !keptNodeSet.has(edge.target)) continue;
      activeEdges.push({
        ...edge,
        total_flows: 0,
        blocked_flows: 0,
        mitm_flows: 0,
        upload_bytes: 0,
        download_bytes: 0,
        ports: undefined,
      });
    }
  }

  return {
    showPolicy, destGroupBy, availableWidth, availableHeight, zoomScale, rowGap,
    paddingX, paddingY, expandedColumns, colWidths, filteredResponse, hasOutboundColumn,
    activeColumns, channelGap, colIndexMap, coolingNodeIds, sourceColIdx,
    localDomainSuffix, collapsedMembers, bucketCounts, foldedSitesMeta, keptByCol,
    colTotals, targetSourceHeight, mergedEdgesMap, mergedPolicyLabels, activeEdges,
    nodePolicyLabels,
  };
}
