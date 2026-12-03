import { isIpLiteral } from "./local-suffix.ts";
import { flowDestinationId, flowSourceId, topologyIdentityKey } from "./topology-flow-identity.ts";
import { isInboundFlow, type FlowFilter, type FlowRecord, type TopologyEdge, type TopologyNode } from "./types.ts";
import { formatRuleReadable, isMITMFlow, normalizeExclude, normalizeFilter } from "./filter.ts";
import type {
  Point2D,
  TopologyLayoutOptions,
  LayoutGroupFrame,
  LayoutTrunk,
  LayoutNode,
  LayoutEdge,
  EdgePillPlacement,
  TopologyLayout,
  HighlightedSubgraph,
  TopologyLayoutInput,
} from "./topology-layout-model.ts";
import {
  SUBGRID_GAP_Y,
  MAC_PATTERN,
  IPV4_PATTERN,
  ipFromTopologyNodeId,
  classifyEdgeVisualStyle,
  summarizeRuleLabel,
  truncateText,
  compactRateLabel,
} from "./topology-layout-metrics.ts";
import {
  evaluateSegmentsPoint,
  computeSegmentMidpoint,
  evaluateEdgeArrowPoint,
  buildHubbleEdgePath,
  cubicBezierPoint,
} from "./topology-path-geometry.ts";
import { planTopologyGrid } from "./topology-grid.ts";
import { positionTopologyGrid } from "./topology-route-layout.ts";
import { hasTopologyMITMUpstreamOutbound, topologyPolicyIdentity, topologyOutboundIdentity } from "./topology-flow-projection.ts";

export { detectCommonLocalSuffix, isIpLiteral, stripLocalDnsSuffix } from "./local-suffix.ts";
export { formatRuleCompact, formatRuleReadable } from "./filter.ts";
export {
  TOPOLOGY_COLUMNS,
  DEFAULT_TOPOLOGY_COLUMNS,
  type TopologyColumn,
  type TopologyDestGroupBy,
  type EdgeSemantic,
  type EdgeVisualStyle,
  MIN_CARD_CLEARANCE,
  TOPOLOGY_GRACE_TTL_MS,
  COLUMN_TITLES,
  type Point2D,
  type TopologyLayoutOptions,
  type TopologyGeometryCache,
  type LayoutPortAnchor,
  type LayoutGroupFrame,
  type LayoutTrunk,
  type FoldedSubdomainEntry,
  type LayoutNode,
  type CubicBezierSegment,
  type EdgeMidpoint,
  type HubbleEdgeGeometry,
  type LayoutSharedStem,
  type LayoutEdge,
  type EdgePillPlacement,
  type LayoutColumnHeader,
  type TopologyLayout,
  type HighlightedSubgraph,
  type CanvasTransform2D,
  clampTopologyTransform,
} from "./topology-layout-model.ts";
export {
  isPrivateOrLanIp,
  type DestGeoGroupInfo,
  classifyDestGeoGroup,
  type TopologyGraceCache,
  createTopologyGraceCache,
  clearTopologyGraceCache,
  mergeTopologyWithGraceCache,
  MAX_TOPOLOGY_COLUMN_NODES,
  computeViewportItemBudget,
  extractRegistrableSite,
  formatFoldedSubdomainPreview,
  nodeTrafficWeight,
  type ProtectedAccentOptions,
  highWeightNodeIds,
  identifyProtectedAccentNodes,
  type LongTailGroupStats,
  isGenuineLongTailIp,
  collectDnatBadgesFromFlows,
  computeNodePriorityTier,
  computeNodePriorityScore,
  compareNodesByActivity,
  classifyEdgeSemantic,
  classifyEdgeVisualStyle,
  isolateTopologySubgraph,
  countCardOverlaps,
  summarizeRuleLabel,
} from "./topology-layout-metrics.ts";
export {
  edgeArrowFraction,
  evaluateSegmentsPoint,
  evaluateEdgeArrowPoint,
  buildOrthogonalBusPath,
  buildBundledStreamPath,
  buildHubbleEdgePath,
  cubicBezierPoint,
} from "./topology-path-geometry.ts";
export {
  hasTopologyMITMUpstreamOutbound,
  deriveTopologyFromFlows,
  type FlowProjectionCache,
  projectFlowPaths,
} from "./topology-flow-projection.ts";

export function computeTopologyLayout(
  response: TopologyLayoutInput,
  options: TopologyLayoutOptions = {},
): TopologyLayout {
  return prepareTopologyLayout(response, options)(options.manualPositions);
}

// Grid membership and automatic slots depend on traffic, filters and the viewport. A pointer move only changes coordinates.
export function prepareTopologyLayout(response: TopologyLayoutInput, options: TopologyLayoutOptions = {}):
  (manualPositions?: ReadonlyMap<string, Point2D>, dragAnchors?: ReadonlySet<string>) => TopologyLayout {
  const plan = planTopologyGrid(response, options);
  if (plan.empty) return () => plan.empty;
  return (positions, dragAnchors) => positionTopologyGrid(plan, positions, dragAnchors);
}


/**
 * Build a readable, non-truncated spotlight edge pill showing Port + full readable Matched Rule
 * (e.g. `:443 · dip(geoip: cn)`, `:443 · domain(suffix: bilibili.com)`, `:53/UDP · l4proto(udp)`).
 */
export function formatEdgePillLabel(edge: LayoutEdge): string {
  const topPort = edge.ports?.[0] ?? edge.anchoredPort;
  const portPart = topPort ? `:${topPort.port}${topPort.protocol === "udp" ? "/UDP" : ""}` : "";
  const rawRule = edge.rules?.[0] ?? edge.policyLabels?.[0];
  const rulePart = rawRule ? summarizeRuleLabel(rawRule) : "";

  if (portPart && rulePart) {
    return truncateText(`${portPart} · ${rulePart}`, 56);
  }
  if (rulePart) {
    return truncateText(rulePart, 56);
  }
  if (portPart) {
    const protoFull = topPort ? `:${topPort.port} ${topPort.protocol.toUpperCase()}` : portPart;
    if (edge.totalRateBps > 0 || edge.totalBytes > 0) {
      const dn = compactRateLabel(edge.edge.download_rate_bps, edge.edge.download_bytes);
      return truncateText(`${protoFull} · ↓${dn}`, 36);
    }
    return truncateText(protoFull, 36);
  }
  const up = compactRateLabel(edge.edge.upload_rate_bps, edge.edge.upload_bytes);
  const dn = compactRateLabel(edge.edge.download_rate_bps, edge.edge.download_bytes);
  if (edge.hasUpload && edge.hasDownload) return truncateText(`↑${up} ↓${dn}`, 28);
  return edge.hasUpload ? `↑${up}` : `↓${dn}`;
}

export interface TrunkPillPlacement {
  trunk: LayoutTrunk;
  label: string;
  x: number;
  y: number;
  width: number;
  height: number;
}

/**
 * 2D label-box collision avoidance for inline edge pills:
 * - Zero duplicate identical pills at rest (deduplicates repetitive `:443 · fallback` spam!)
 * - Max 4 non-overlapping pills on individual 1-to-1 edges at rest; focused/hovered edges prioritized.
 * - Guarantees NO edge pill overlaps any other pill OR any card bounding box!
 */
export function computeEdgePillPlacements(
  layout: TopologyLayout,
  options: {
    hoveredEdgeId?: string | null;
    selectedEdgeId?: string | null;
    highlightedEdgeIds?: ReadonlySet<string>;
    maxPills?: number;
    occupiedBoxes?: ReadonlyArray<{ x: number; y: number; width: number; height: number }>;
  } = {},
): EdgePillPlacement[] {
  const { hoveredEdgeId, selectedEdgeId, highlightedEdgeIds, occupiedBoxes } = options;
  const hasFocus = Boolean(hoveredEdgeId || selectedEdgeId || (highlightedEdgeIds && highlightedEdgeIds.size > 0));
  const maxPills = options.maxPills ?? (hasFocus ? 4 : 4);

  const priorityScore = (e: LayoutEdge): number => {
    if (e.edge.id === hoveredEdgeId) return 1_000_000_000;
    if (e.edge.id === selectedEdgeId) return 900_000_000;
    const inHighlight = highlightedEdgeIds?.has(e.edge.id) ? 100_000_000 : 0;
    const hasMeta = (e.ports?.length ? 20_000 : 0) + (e.rules?.length ? 20_000 : 0);
    return inHighlight + hasMeta + e.totalRateBps + Math.log1p(e.totalBytes) * 100;
  };

  const candidates = layout.edges
    .filter(e => {
      if (hasFocus) {
        return e.edge.id === hoveredEdgeId || e.edge.id === selectedEdgeId || Boolean(highlightedEdgeIds?.has(e.edge.id));
      }
      return Boolean(e.ports?.length || e.rules?.length || e.totalRateBps > 0);
    })
    .sort((a, b) => priorityScore(b) - priorityScore(a));

  const placed: EdgePillPlacement[] = [];
  const seenLabels = new Set<string>();
  const cardPad = 8;
  const pillPad = 10;
  const pillH = 18;

  const collidesCard = (x: number, y: number, w: number, h: number): boolean => {
    const left = x - w / 2 - cardPad;
    const right = x + w / 2 + cardPad;
    const top = y - h / 2 - cardPad;
    const bottom = y + h / 2 + cardPad;
    for (const n of layout.nodes) {
      if (right > n.x && left < n.x + n.width && bottom > n.y && top < n.y + n.height) {
        return true;
      }
    }
    // Also keep pills strictly clear of dashed zone & cluster frame headers (`LAN · N`, `Local · N`, `via ...`).
    for (const g of layout.groups) {
      if (right > g.x - 2 && left < g.x + g.width + 2 && bottom > g.y - 4 && top < g.y + 26) {
        return true;
      }
    }
    return false;
  };

  const collidesBox = (x: number, y: number, w: number, h: number): boolean => {
    const left = x - w / 2 - pillPad;
    const right = x + w / 2 + pillPad;
    const top = y - h / 2 - pillPad;
    const bottom = y + h / 2 + pillPad;
    for (const p of placed) {
      if (right > p.x - p.width / 2 && left < p.x + p.width / 2 && bottom > p.y - p.height / 2 && top < p.y + p.height / 2) {
        return true;
      }
    }
    if (occupiedBoxes) {
      for (const b of occupiedBoxes) {
        if (right > b.x - b.width / 2 && left < b.x + b.width / 2 && bottom > b.y - b.height / 2 && top < b.y + b.height / 2) {
          return true;
        }
      }
    }
    return false;
  };

  const tCandidates = [0.5, 0.36, 0.64];
  const normalOffsets = [-21, 21, -33, 33];

  for (const edge of candidates) {
    if (placed.length >= maxPills) break;
    const isExplicitlyFocused = edge.edge.id === hoveredEdgeId || edge.edge.id === selectedEdgeId;
    if (!isExplicitlyFocused && edge.targetNode.node.kind === "collapsed") continue;
    const label = formatEdgePillLabel(edge);
    if (!isExplicitlyFocused && seenLabels.has(label.toLowerCase())) continue;

    const width = Math.min(310, Math.max(58, Math.round(label.length * 5.9 + 18)));
    const mainSeg = edge.segments[edge.mainSegmentIndex] ?? edge.segments[0];
    if (!mainSeg) continue;

    let chosen: { x: number; y: number } | null = null;
    outer: for (const t of tCandidates) {
      const pt = computeSegmentMidpoint(mainSeg, t);
      // Offset perpendicular to curve tangent (pointing upward first) so pills never slice across sloped curves or arrowheads!
      let nx = -Math.sin(pt.angleRad);
      let ny = Math.cos(pt.angleRad);
      if (ny > 0) {
        nx = -nx;
        ny = -ny;
      }
      for (const nOff of normalOffsets) {
        const cx = pt.x + nx * nOff;
        const cy = pt.y + ny * nOff;
        // Keep clear of the midpoint bidirectional arrowheads.
        if (Math.hypot(cx - edge.midpoint.x, cy - edge.midpoint.y) < 16) continue;
        if (!collidesCard(cx, cy, width, pillH) && !collidesBox(cx, cy, width, pillH)) {
          chosen = { x: cx, y: cy };
          break outer;
        }
      }
    }
    if (chosen) {
      seenLabels.add(label.toLowerCase());
      placed.push({ edge, label, x: chosen.x, y: chosen.y, width, height: pillH });
    }
  }

  return placed;
}

/** Place ONE crisp summary pill cleanly on each Hubble Trunk Connector without colliding with cards or sibling pills. */
export function computeTrunkPillPlacements(
  layout: TopologyLayout,
  options: {
    activeTrunkIds?: ReadonlySet<string>;
    dimmed?: boolean;
  } = {},
): TrunkPillPlacement[] {
  const placed: TrunkPillPlacement[] = [];
  const cardPad = 8;
  const pillPad = 8;
  const pillH = 20;

  const collidesCard = (x: number, y: number, w: number, h: number): boolean => {
    const left = x - w / 2 - cardPad;
    const right = x + w / 2 + cardPad;
    const top = y - h / 2 - cardPad;
    const bottom = y + h / 2 + cardPad;
    for (const n of layout.nodes) {
      if (right > n.x && left < n.x + n.width && bottom > n.y && top < n.y + n.height) {
        return true;
      }
    }
    for (const g of layout.groups) {
      if (right > g.x - 2 && left < g.x + g.width + 2 && bottom > g.y - 4 && top < g.y + 26) {
        return true;
      }
    }
    return false;
  };

  const collidesPill = (x: number, y: number, w: number, h: number): boolean => {
    const left = x - w / 2 - pillPad;
    const right = x + w / 2 + pillPad;
    const top = y - h / 2 - pillPad;
    const bottom = y + h / 2 + pillPad;
    for (const p of placed) {
      if (right > p.x - p.width / 2 && left < p.x + p.width / 2 && bottom > p.y - p.height / 2 && top < p.y + p.height / 2) {
        return true;
      }
    }
    return false;
  };

  const sorted = [...layout.trunks].sort((a, b) => {
    const aAct = options.activeTrunkIds?.has(a.id) ? 1 : 0;
    const bAct = options.activeTrunkIds?.has(b.id) ? 1 : 0;
    if (aAct !== bAct) return bAct - aAct;
    return b.totalRateBps - a.totalRateBps || b.totalBytes - a.totalBytes;
  });

  const yOffsets = [-22, 22, -36, 36];
  const tCandidates = [0.5, 0.42, 0.58, 0.34, 0.66, 0.28, 0.72];

  for (const trunk of sorted) {
    if (options.dimmed && options.activeTrunkIds && !options.activeTrunkIds.has(trunk.id)) continue;
    const label = trunk.summaryPill;
    if (!label) continue;
    const width = Math.min(168, Math.max(62, Math.round(label.length * 5.8 + 16)));
    const mainSeg = trunk.segments[trunk.mainSegmentIndex] ?? trunk.segments[0];
    if (!mainSeg) continue;

    let chosen: { x: number; y: number } | null = null;
    outer: for (const t of tCandidates) {
      const pt = computeSegmentMidpoint(mainSeg, t);
      for (const yOff of yOffsets) {
        const cx = pt.x;
        const cy = pt.y + yOff;
        if (!collidesCard(cx, cy, width, pillH) && !collidesPill(cx, cy, width, pillH)) {
          chosen = { x: cx, y: cy };
          break outer;
        }
      }
    }
    if (chosen) {
      placed.push({ trunk, label, x: chosen.x, y: chosen.y, width, height: pillH });
    }
  }

  return placed;
}

export interface SpotlightPillPlacement {
  label: string;
  /** Center X coordinate of the spotlight pill. */
  x: number;
  /** Center Y coordinate of the spotlight pill. */
  y: number;
  width: number;
  height: number;
}

/**
 * Compute a guaranteed zero-overlap placement for a spotlight edge pill against ALL visible
 * node cards (`+ 8px` margin). Nudges along horizontal arms, vertical bus spines, and open
 * gutter space so a spotlight pill NEVER overlaps any node card (even on sharp vertical drops).
 */
export function computeSpotlightPillPlacement(
  layout: TopologyLayout,
  edge: LayoutEdge,
  customLabel?: string,
  cardMargin = 8,
): SpotlightPillPlacement {
  const label = customLabel || formatEdgePillLabel(edge);
  const width = Math.min(320, Math.max(64, Math.round(label.length * 6.0 + 18)));
  const height = 21;
  const geom = edge.segments.length
    ? {
        segments: edge.segments,
        midpoint: edge.midpoint,
        mainSegmentIndex: edge.mainSegmentIndex,
        laneX: edge.laneX,
      }
    : buildHubbleEdgePath(edge.x1, edge.y1, edge.x2, edge.y2, edge.laneX);

  const collidesAnyCard = (cx: number, cy: number): boolean => {
    const left = cx - width / 2 - cardMargin;
    const right = cx + width / 2 + cardMargin;
    const top = cy - height / 2 - cardMargin;
    const bottom = cy + height / 2 + cardMargin;
    for (const n of layout.nodes) {
      if (right > n.x && left < n.x + n.width && bottom > n.y && top < n.y + n.height) {
        return true;
      }
    }
    return false;
  };

  const collidesGroupHeader = (cx: number, cy: number): boolean => {
    const left = cx - width / 2 - 4;
    const right = cx + width / 2 + 4;
    const top = cy - height / 2 - 4;
    const bottom = cy + height / 2 + 4;
    for (const g of layout.groups) {
      if (right > g.x - 2 && left < g.x + g.width + 2 && bottom > g.y - 4 && top < g.y + 26) {
        return true;
      }
    }
    return false;
  };

  const inWorld = (cx: number, cy: number): boolean =>
    cx - width / 2 >= 4 && cy - height / 2 >= 4;

  const anchorX = geom.midpoint.x;
  const anchorY = geom.midpoint.y;

  const best: {
    clean: { x: number; y: number; dist: number } | null;
    cardOnly: { x: number; y: number; dist: number } | null;
  } = { clean: null, cardOnly: null };

  const consider = (cx: number, cy: number) => {
    if (!inWorld(cx, cy)) return;
    if (collidesAnyCard(cx, cy)) return;
    const dist = Math.hypot(cx - anchorX, cy - anchorY);
    if (!collidesGroupHeader(cx, cy)) {
      if (!best.clean || dist < best.clean.dist) best.clean = { x: cx, y: cy, dist };
    } else if (!best.cardOnly || dist < best.cardOnly.dist) {
      best.cardOnly = { x: cx, y: cy, dist };
    }
  };

  // 1. Test along the main segment + horizontal shifts into open gutter space.
  const mainSeg = geom.segments[geom.mainSegmentIndex] ?? geom.segments[0];
  if (mainSeg) {
    for (const t of [0.5, 0.35, 0.65, 0.2, 0.8]) {
      const pt = computeSegmentMidpoint(mainSeg, t);
      for (const dy of [-21, 21, -35, 35, -50, 50]) {
        for (const dx of [0, 32, -32, 68, -68, 108, -108]) {
          consider(pt.x + dx, pt.y + dy);
        }
      }
    }
  }

  // 2. Test along the vertical bus spine segment (great for sharp vertical orthogonal drops!).
  for (const seg of geom.segments) {
    const isVertical = Math.abs(seg.x2 - seg.x1) < 1 && Math.abs(seg.y2 - seg.y1) > 12;
    if (isVertical) {
      for (const t of [0.5, 0.35, 0.65, 0.2, 0.8, 0.12, 0.88]) {
        const pt = computeSegmentMidpoint(seg, t);
        for (const dx of [0, 28, -28, 60, -60, 96, -96, 136, -136]) {
          for (const dy of [0, -18, 18]) {
            consider(pt.x + dx, pt.y + dy);
          }
        }
      }
    } else {
      for (const t of [0.5, 0.3, 0.7]) {
        const pt = computeSegmentMidpoint(seg, t);
        for (const dy of [-21, 21, -36, 36]) {
          consider(pt.x, pt.y + dy);
        }
      }
    }
  }

  const getBestClean = () => best.clean;
  const getBestCardOnly = () => best.cardOnly;

  const firstClean = getBestClean();
  if (firstClean) return { label, x: firstClean.x, y: firstClean.y, width, height };

  // 3. Sweep open vertical gutter space around laneX and midpoint in 18px vertical steps.
  const laneCenter = geom.laneX ?? (edge.x1 + edge.x2) / 2;
  const midSpanY = (edge.y1 + edge.y2) / 2;
  const sweepXs = [
    laneCenter,
    (edge.x1 + edge.x2) / 2,
    laneCenter + 48,
    laneCenter - 48,
    laneCenter + 96,
    laneCenter - 96,
    edge.x2 - width / 2 - 12,
    edge.x1 + width / 2 + 12,
  ];
  for (let step = 0; step <= 18; step++) {
    const delta = step * 18;
    const ys = delta === 0 ? [midSpanY] : [midSpanY - delta, midSpanY + delta];
    for (const cy of ys) {
      for (const cx of sweepXs) {
        consider(cx, cy);
      }
    }
    const sweptClean = getBestClean();
    if (sweptClean) return { label, x: sweptClean.x, y: sweptClean.y, width, height };
  }

  const cardOnly = getBestCardOnly();
  if (cardOnly) return { label, x: cardOnly.x, y: cardOnly.y, width, height };

  // 4. Guaranteed collision-free fallback strictly above top-most card or strictly below bottom-most card.
  let minCardY = Number.POSITIVE_INFINITY;
  let maxCardBottom = 0;
  for (const n of layout.nodes) {
    if (n.y < minCardY) minCardY = n.y;
    if (n.y + n.height > maxCardBottom) maxCardBottom = n.y + n.height;
  }
  const clampedX = Math.max(width / 2 + 8, Math.min(Math.max(width / 2 + 8, layout.bounds.width - width / 2 - 8), laneCenter));
  const aboveY = minCardY - height / 2 - cardMargin - 4;
  if (Number.isFinite(aboveY) && aboveY - height / 2 >= 4 && !collidesAnyCard(clampedX, aboveY)) {
    return { label, x: clampedX, y: aboveY, width, height };
  }
  const belowY = maxCardBottom + height / 2 + cardMargin + 4;
  return { label, x: clampedX, y: belowY, width, height };
}

/** Count pairwise crossings between edges spanning adjacent columns/tiers. */
export function countEdgeCrossings(layout: TopologyLayout): number {
  let crossings = 0;
  for (let colIdx = 0; colIdx < layout.activeColumns.length - 1; colIdx++) {
    const span = layout.edges.filter(
      e => e.sourceNode.colIndex === colIdx && e.targetNode.colIndex === colIdx + 1,
    );
    for (let i = 0; i < span.length; i++) {
      const a = span[i]!;
      for (let j = i + 1; j < span.length; j++) {
        const b = span[j]!;
        const srcDiff = a.sourceNode.rowIndex - b.sourceNode.rowIndex;
        const dstDiff = a.targetNode.rowIndex - b.targetNode.rowIndex;
        if ((srcDiff < 0 && dstDiff > 0) || (srcDiff > 0 && dstDiff < 0)) {
          crossings++;
        }
      }
    }
  }
  return crossings;
}

/** Evaluate point & tangent along a LayoutEdge (1 or multi-segment Bezier path) at `t in [0, 1]`. */
export function evaluateLayoutEdgePoint(
  edge: Pick<LayoutEdge, "segments" | "x1" | "y1" | "cx1" | "cy1" | "cx2" | "cy2" | "x2" | "y2">,
  t: number,
): { x: number; y: number; dx: number; dy: number } {
  const segs = edge.segments;
  if (!segs?.length) {
    return cubicBezierPoint(edge.x1, edge.y1, edge.cx1, edge.cy1, edge.cx2, edge.cy2, edge.x2, edge.y2, t);
  }
  return evaluateSegmentsPoint(segs, t);
}

/**
 * Geometric invariant verifier: counts how many rendered connectors (direct edges + trunks)
 * have an interior sample slicing through the interior of any card.
 */
export function countEdgeCardIntersections(layout: TopologyLayout, samples = 36): number {
  let intersections = 0;
  const inset = 1;
  const connectors: Array<Pick<LayoutEdge, "segments" | "x1" | "y1" | "cx1" | "cy1" | "cx2" | "cy2" | "x2" | "y2">> = [
    ...layout.edges,
    ...layout.trunks,
  ];
  for (const conn of connectors) {
    const hitCards = new Set<string>();
    const totalSamples = Math.max(samples, conn.segments.length * 20);
    for (let s = 1; s < totalSamples; s++) {
      const t = s / totalSamples;
      const pt = evaluateLayoutEdgePoint(conn, t);
      for (const card of layout.nodes) {
        if (hitCards.has(card.node.id)) continue;
        if (
          pt.x > card.x + inset &&
          pt.x < card.x + card.width - inset &&
          pt.y > card.y + inset &&
          pt.y < card.y + card.height - inset
        ) {
          hitCards.add(card.node.id);
          intersections++;
        }
      }
    }
  }
  return intersections;
}

/**
 * Geometric invariant verifier: counts resting arrowheads (on trunks & direct edges)
 * whose center falls within `margin` px of any node card bounding box.
 */
export function countRestingArrowCardOverlaps(layout: TopologyLayout, margin = 10): number {
  let overlaps = 0;
  const checkPoints = (points: readonly Point2D[]) => {
    for (const pt of points) {
      for (const card of layout.nodes) {
        if (
          pt.x > card.x - margin &&
          pt.x < card.x + card.width + margin &&
          pt.y > card.y - margin &&
          pt.y < card.y + card.height + margin
        ) {
          overlaps++;
          return;
        }
      }
    }
  };
  for (const trunk of layout.trunks) {
    const isBi = trunk.hasUpload && trunk.hasDownload && trunk.visualStyle !== "block";
    const pts = isBi
      ? [trunk.midpoint, evaluateEdgeArrowPoint(trunk, 9.2), evaluateEdgeArrowPoint(trunk, -9.2)]
      : [trunk.midpoint];
    checkPoints(pts);
  }
  for (const edge of layout.edges) {
    const isBi = edge.hasUpload && edge.hasDownload && classifyEdgeVisualStyle(edge.edge) !== "block";
    const pts = isBi
      ? [edge.midpoint, evaluateEdgeArrowPoint(edge, 8.2), evaluateEdgeArrowPoint(edge, -8.2)]
      : [edge.midpoint];
    checkPoints(pts);
  }
  return overlaps;
}

/**
 * Compute all upstream and downstream nodes, logical edges, and trunks connected to the anchor
 * node, edge, or trunk.
 */
export function computeHighlightedSubgraph(
  layout: TopologyLayout,
  anchor: { nodeId?: string | null; edgeId?: string | null; trunkId?: string | null },
  paths: readonly VisibleFlowPath[] = [],
): HighlightedSubgraph {
  const nodeIds = new Set<string>();
  const edgeIds = new Set<string>();
  const trunkIds = new Set<string>();

  const outAdj = new Map<string, LayoutEdge[]>();
  const inAdj = new Map<string, LayoutEdge[]>();
  for (const edge of layout.logicalEdges) {
    let out = outAdj.get(edge.edge.source);
    if (!out) {
      out = [];
      outAdj.set(edge.edge.source, out);
    }
    out.push(edge);

    let inc = inAdj.get(edge.edge.target);
    if (!inc) {
      inc = [];
      inAdj.set(edge.edge.target, inc);
    }
    inc.push(edge);
  }

  const nodeId = anchor.nodeId && layout.nodeById.has(anchor.nodeId) ? anchor.nodeId : null;
  const trunk = anchor.trunkId ? layout.trunkById.get(anchor.trunkId) : undefined;
  const seedEdges = new Set(trunk?.memberEdgeIds);
  if (anchor.edgeId && layout.logicalEdgeById.has(anchor.edgeId)) seedEdges.add(anchor.edgeId);
  if (!nodeId && !seedEdges.size) return { active: false, nodeIds, edgeIds, trunkIds };
  if (nodeId) nodeIds.add(nodeId);
  for (const id of seedEdges) edgeIds.add(id);

  // An aggregate edge proves adjacency. A subset of traffic reaching a shared
  // hop cannot be assigned to one of its outgoing branches without a flow.
  function followAggregates(reverse: boolean) {
    const incoming = reverse ? outAdj : inAdj;
    const outgoing = reverse ? inAdj : outAdj;
    const reached = new Set(seedEdges);
    const whole = new Set(seedEdges);
    for (const column of reverse ? layout.activeColumns.toReversed() : layout.activeColumns) {
      for (const { node } of layout.nodes) {
        if (node.column !== column) continue;
        const before = incoming.get(node.id) ?? [];
        if (node.id !== nodeId && !before.some(e => reached.has(e.edge.id))) continue;
        const all = node.id === nodeId || before.every(e => whole.has(e.edge.id));
        const after = outgoing.get(node.id) ?? [];
        if (!all && after.length !== 1) continue;
        for (const { edge } of after) {
          reached.add(edge.id);
          edgeIds.add(edge.id);
          if (all) whole.add(edge.id);
        }
      }
    }
  }
  followAggregates(false);
  followAggregates(true);

  // A retained flow can cross ambiguous fan-in / fan-out. Keep its adjacent
  // pairs together instead of joining independently observed endpoint sets.
  // Only add edges that actually exist in layout.logicalEdgeById (never light up orphaned nodes without edges!).
  const anchorNodes = new Set(nodeId ? [nodeId] : []);
  for (const path of paths) {
    if (!flowPathMatches(path, anchorNodes, seedEdges)) continue;
    for (let i = 1; i < path.length; i++) {
      const v = path[i], u = path[i - 1];
      if (u && v) {
        const edge = layout.logicalEdgeById.get(`${u}->${v}`);
        if (edge) edgeIds.add(edge.edge.id);
      }
    }
  }

  for (const id of edgeIds) {
    const le = layout.logicalEdgeById.get(id);
    if (le) {
      nodeIds.add(le.edge.source);
      nodeIds.add(le.edge.target);
    }
  }

  for (const trunk of layout.trunks) {
    if (trunk.memberEdgeIds.some(eId => edgeIds.has(eId))) {
      trunkIds.add(trunk.id);
    }
  }

  return { active: true, nodeIds, edgeIds, trunkIds };
}

export interface FlowSpotlightResult {
  highlight: HighlightedSubgraph;
  spotlightArcs: LayoutEdge[];
  pillEdge: LayoutEdge | null;
  pillLabel?: string;
}

export function visibleTopologyIds(layout: TopologyLayout): Map<string, string> {
  const ids = new Map<string, string>();
  for (const item of layout.nodes) {
    for (const member of item.collapsedIds ?? []) ids.set(topologyIdentityKey(member), item.node.id);
  }
  for (const item of layout.nodes) ids.set(topologyIdentityKey(item.node.id), item.node.id);
  return ids;
}

function resolveFlowPath(layout: TopologyLayout, visible: ReadonlyMap<string, string>, flow: FlowRecord) {
  const resolve = (id: string) => visible.get(id) ?? null;
  if (isInboundFlow(flow)) {
    // Unified direct inbound path: Col 0 `in:wan:<peer>` -> Col 1 canonical LAN/Local card (ZERO duplicate internal cards!)
    return [resolve(flowSourceId(flow)), resolve(flowDestinationId(flow))];
  }
  const path = [resolve(flowSourceId(flow))];
  if (layout.showPolicy) path.push(resolve(topologyPolicyIdentity(flow).id));
  const mitm = isMITMFlow(flow);
  if (mitm) path.push(resolve("mitm:gateway"));
  if (!mitm || hasTopologyMITMUpstreamOutbound(flow)) {
    const outbound = topologyOutboundIdentity(flow);
    let id = resolve(outbound.id);
    if (!id && outbound.kind === "node" && outbound.sublabel) id = resolve(`out:group:${outbound.sublabel.toLowerCase()}`);
    if (!id && outbound.kind === "direct") id = resolve("out:direct");
    path.push(id);
  }
  path.push(resolve(flowDestinationId(flow)));
  return path;
}

export type VisibleFlowPath = readonly (string | null)[];

export function flowPathMatches(path: VisibleFlowPath | undefined, nodes: ReadonlySet<string>, edges: ReadonlySet<string>): boolean {
  return path?.some((v, i) => {
    if (!v) return false;
    if (nodes.has(v)) return true;
    const u = path[i - 1];
    return Boolean(edges.size && u && edges.has(`${u}->${v}`));
  }) ?? false;
}

function flowRouteFingerprint(flow: FlowRecord, showPolicy: boolean): string {
  if (isInboundFlow(flow)) {
    return [flowSourceId(flow), flowDestinationId(flow)].join("\x1f");
  }
  const base = `${flow.mac ?? ""}\x1f${flow.source_ip ?? ""}\x1f${flow.origin ?? ""}\x1f${flow.process_name ?? ""}\x1f${flow.dest_ip ?? ""}\x1f${flow.domain ?? ""}\x1f${flow.sni ?? ""}\x1f${flow.dest_geo?.country_code ?? ""}\x1f${flow.node_id ?? ""}\x1f${flow.node_name ?? ""}\x1f${flow.outbound ?? ""}\x1f${flow.verdict ?? ""}\x1f${flow.datapath ?? ""}\x1f${isMITMFlow(flow) ? 1 : 0}`;
  if (!showPolicy) return base;
  return `${base}\x1f${flow.reason ?? ""}\x1f${flow.rule?.expression ?? ""}\x1f${flow.rule?.policy ?? ""}\x1f${flow.rule?.rule_id ?? ""}\x1f${flow.rule?.generation ?? ""}`;
}

function visiblePathKey(path: VisibleFlowPath): string {
  let out = "";
  for (let i = 0; i < path.length; i++) {
    if (i > 0) out += "\x1f";
    const seg = path[i];
    if (seg) out += seg;
  }
  return out;
}

export function indexVisibleFlowPaths(layout: TopologyLayout, flows: readonly FlowRecord[], previous?: FlowPathIndex): FlowPathIndex {
  const visible = visibleTopologyIds(layout);
  let compatible = Boolean(previous && layout.showPolicy === previous.showPolicy && visible.size === previous.visible.size);
  if (compatible && previous) {
    for (const [id, mapped] of visible) {
      if (previous.visible.get(id) !== mapped) {
        compatible = false;
        break;
      }
    }
  }

  const byFlowId = new Map<string, VisibleFlowPath>();
  const pathMap = new Map<string, VisibleFlowPath>();
  const routeKeys = new Map<string, string>();
  let allSameFlows = compatible && previous !== undefined && flows.length === previous.routeKeys.size;

  for (const flow of flows) {
    const fp = flowRouteFingerprint(flow, layout.showPolicy);
    const prevFp = compatible ? previous!.routeKeys.get(flow.id) : undefined;
    let path: VisibleFlowPath;
    if (prevFp === fp) {
      path = previous!.byFlowId.get(flow.id)!;
    } else {
      allSameFlows = false;
      path = resolveFlowPath(layout, visible, flow);
    }
    const key = visiblePathKey(path);
    const known = pathMap.get(key);
    if (!known) pathMap.set(key, path);
    byFlowId.set(flow.id, known ?? path);
    routeKeys.set(flow.id, fp);
  }

  if (allSameFlows && previous) return previous;

  // Preserve `previous.paths` array reference when the set of unique topology routes did NOT change,
  // preventing unnecessary `TopologyCanvas` re-renders on routine 150ms flow batches!
  let paths: VisibleFlowPath[];
  let pathKeys: Set<string>;
  if (previous && previous.pathKeys.size === pathMap.size) {
    let sameUniquePaths = true;
    for (const key of pathMap.keys()) {
      if (!previous.pathKeys.has(key)) {
        sameUniquePaths = false;
        break;
      }
    }
    if (sameUniquePaths) {
      paths = previous.paths;
      pathKeys = previous.pathKeys;
    } else {
      paths = [...pathMap.values()];
      pathKeys = new Set(pathMap.keys());
    }
  } else {
    paths = [...pathMap.values()];
    pathKeys = new Set(pathMap.keys());
  }

  return { paths, pathKeys, byFlowId, visible, routeKeys, showPolicy: layout.showPolicy };
}

export interface FlowPathIndex {
  paths: VisibleFlowPath[];
  pathKeys: Set<string>;
  byFlowId: Map<string, VisibleFlowPath>;
  visible: Map<string, string>;
  /** Compact route fingerprint strings keyed by flow.id (retains ZERO strong FlowRecord objects!). */
  routeKeys: Map<string, string>;
  showPolicy: boolean;
}

/**
 * Resolve exact end-to-end topology nodes, edges, trunks, and readable spotlight pill(s)
 * for one or more selected Traffic Log rows (bi-directional Traffic Log -> Topology spotlight).
 */
export function computeFlowsSpotlightSubgraph(
  layout: TopologyLayout,
  flows: readonly FlowRecord[],
  indexedPaths?: ReadonlyMap<string, VisibleFlowPath>,
): FlowSpotlightResult {
  const nodeIds = new Set<string>();
  const edgeIds = new Set<string>();
  const trunkIds = new Set<string>();
  const spotlightArcs: LayoutEdge[] = [];
  const seenArcIds = new Set<string>();
  let commonPill: { edge: LayoutEdge; label: string; rule: string } | undefined;
  let canShowPill = true;

  if (!flows.length || !layout.nodes.length) {
    return {
      highlight: { active: false, nodeIds, edgeIds, trunkIds },
      spotlightArcs,
      pillEdge: null,
    };
  }

  const visible = visibleTopologyIds(layout);
  for (const flow of flows) {
    const chain = indexedPaths?.get(flow.id) ?? resolveFlowPath(layout, visible, flow);
    let terminalEdge: LayoutEdge | undefined;
    for (const id of chain) if (id) nodeIds.add(id);

    for (let i = 0; i < chain.length - 1; i++) {
      const u = chain[i], v = chain[i + 1];
      if (!u || !v) continue;
      const eid = `${u}->${v}`;
      const le = layout.logicalEdgeById.get(eid);
      if (le) {
        edgeIds.add(le.edge.id);
        if (!layout.edgeById.has(le.edge.id) && !seenArcIds.has(le.edge.id)) {
          seenArcIds.add(le.edge.id);
          spotlightArcs.push(le);
        }
        if (i === chain.length - 2 && le.targetNode.node.column === "destination") terminalEdge = le;
      }
    }

    if (!terminalEdge) canShowPill = false;
    if (terminalEdge && canShowPill) {
      const port = flow.dest_port ? `:${flow.dest_port}${flow.protocol === "udp" ? "/UDP" : ""}` : "";
      const rule = flow.rule?.expression || flow.rule?.policy || "";
      const label = [port, rule && formatRuleReadable(rule)].filter(Boolean).join(" · ");
      if (!commonPill) commonPill = { edge: terminalEdge, label, rule };
      else if (commonPill.edge !== terminalEdge || commonPill.label !== label || commonPill.rule !== rule) canShowPill = false;
    }
  }

  for (const trunk of layout.trunks) {
    if (trunk.memberEdgeIds.some(eId => edgeIds.has(eId))) {
      trunkIds.add(trunk.id);
    }
  }

  return {
    highlight: {
      active: nodeIds.size > 0 || edgeIds.size > 0 || trunkIds.size > 0,
      nodeIds,
      edgeIds,
      trunkIds,
    },
    spotlightArcs,
    pillEdge: canShowPill ? commonPill?.edge ?? null : null,
    pillLabel: canShowPill && commonPill?.label ? truncateText(commonPill.label, 56) : undefined,
  };
}

/** Map a topology zone/interface/bridge-port/egress frame header click to its structured FlowFilter patch. */
export function groupToFilterPatch(group: LayoutGroupFrame): Partial<FlowFilter> | null {
  if (group.kind === "bridge_port_subframe") {
    const port = group.bridgePortName?.trim();
    return port ? { bridge_ports: [port] } : null;
  }
  if (group.kind === "lan" && group.interfaceName?.trim()) {
    return { ingress_interfaces: [group.interfaceName.trim()] };
  }
  if (group.kind === "wan" && group.interfaceName?.trim()) {
    return { directions: ["inbound"], ingress_interfaces: [group.interfaceName.trim()] };
  }
  if (group.kind === "dest_cluster" && group.egressInterface?.trim()) {
    return { egress_interfaces: [group.egressInterface.trim()] };
  }
  return null;
}

/** Map a topology node to a structured FlowFilter patch matching backend IDs. */
export function nodeToFilterPatch(node: TopologyNode, memberIds?: readonly string[]): Partial<FlowFilter> | null {
  if (node.kind === "collapsed") return null;

  if (
    node.id === "mitm:gateway" ||
    node.id === "out:mitm:local" ||
    node.kind === "mitm" ||
    node.column === "mitm"
  ) {
    return { mitm_only: true };
  }

  const isInboundIpGroup = node.id.startsWith("in:ipgroup:");
  if (isInboundIpGroup || node.id.startsWith("dst:ipgroup:")) {
    const ips = memberIds?.map(ipFromTopologyNodeId).filter(ip => ip !== null).sort();
    if (!ips?.length) return null;
    if (!isInboundIpGroup) return { dest_ips: ips, has_domain: false };
    const iface = node.interface?.trim();
    return { source_ips: ips, directions: ["inbound"], ...(iface ? { ingress_interfaces: [iface] } : {}) };
  }

  if (node.id.startsWith("in:wan:") || node.id.startsWith("src:wan:")) {
    const prefixLen = node.id.startsWith("in:wan:") ? 7 : 8;
    const rest = node.id.slice(prefixLen);
    const slash = rest.indexOf("/");
    const idIface = slash > 0 ? rest.slice(0, slash) : "";
    const idIp = slash >= 0 ? rest.slice(slash + 1) : rest;
    const ip = isIpLiteral(node.label) ? node.label : isIpLiteral(idIp) ? idIp : "";
    if (!ip) return null;
    const iface = node.interface?.trim() || idIface;
    return {
      source_ips: [ip],
      directions: ["inbound"],
      ...(iface ? { ingress_interfaces: [iface] } : {}),
    };
  }

  switch (node.kind) {
    case "device": {
      if (node.id.startsWith("dst:lan:")) {
        const key = node.id.slice("dst:lan:".length);
        if (MAC_PATTERN.test(key)) {
          return { device_ids: [key.toLowerCase()], directions: ["inbound"] };
        }
        return { dest_ips: [key], directions: ["inbound"] };
      }
      if (node.id.startsWith("src:dev:")) {
        return { device_ids: [node.id.slice("src:dev:".length).toLowerCase()] };
      }
      if (node.id.startsWith("src:ip:")) {
        const ip = node.id.slice("src:ip:".length);
        return node.direction === "inbound"
          ? { dest_ips: [ip], directions: ["inbound"] }
          : { source_ips: [ip] };
      }
      if (node.sublabel && MAC_PATTERN.test(node.sublabel)) {
        return { device_ids: [node.sublabel.toLowerCase()] };
      }
      if (MAC_PATTERN.test(node.label)) {
        return { device_ids: [node.label.toLowerCase()] };
      }
      if (IPV4_PATTERN.test(node.label) || node.label.includes(":")) {
        return node.column === "destination" ? { dest_ips: [node.label] } : { source_ips: [node.label] };
      }
      return { search: node.label };
    }
    case "inbound":
      return null;
    case "local": {
      if (node.id.startsWith("src:local:")) {
        const key = node.id.slice("src:local:".length);
        if (isIpLiteral(key)) return { dest_ips: [key], directions: ["inbound"] };
      }
      if (node.label && node.label !== "router" && !isIpLiteral(node.label)) {
        return { directions: ["inbound"], processes: [node.label] };
      }
      return { directions: ["inbound"] };
    }
    case "process":
      return { processes: [node.label] };
    case "policy":
    case "rule":
      return node.rule ? { rule: node.rule } : null;
    case "direct": {
      if (node.id === "out:direct:mitm") {
        return { mitm_only: true, effective_outbounds: ["direct"] };
      }
      if (node.id === "out:direct:kernel") {
        return { verdicts: ["direct"], datapaths: ["kernel"] };
      }
      if (node.id === "out:direct:userspace") {
        return { verdicts: ["direct"], datapaths: ["userspace"] };
      }
      return { verdicts: ["direct"] };
    }
    case "block":
      return { verdicts: ["block"] };
    case "outbound":
      return { effective_outbounds: [node.label] };
    case "node": {
      const nodeId = node.id.startsWith("out:node:") ? node.id.slice("out:node:".length) : node.label;
      return { nodes: [nodeId] };
    }
    case "domain": {
      if (node.id.startsWith("dst:site:")) {
        const site = node.id.slice("dst:site:".length).split("@")[0]!.trim().toLowerCase();
        return { domains: [`suffix:${site}`] };
      }
      const rawDom = (node.id.startsWith("dst:domain:") ? node.id.slice("dst:domain:".length) : node.label)
        .trim()
        .toLowerCase();
      return { domains: [`full:${rawDom}`] };
    }
    case "country": {
      const cc =
        node.geo?.country_code ||
        (node.id.startsWith("dst:country:")
          ? node.id.slice("dst:country:".length)
          : node.sublabel || node.label);
      return { countries: [cc.toUpperCase()], has_domain: false };
    }
    case "ip": {
      if (node.column === "source") {
        const ip = node.id.startsWith("src:ip:") ? node.id.slice("src:ip:".length) : node.label;
        return node.direction === "inbound" ? { source_ips: [ip], directions: ["inbound"] } : { source_ips: [ip] };
      }
      const ip = node.id.startsWith("dst:ip:") ? node.id.slice("dst:ip:".length) : node.label;
      return { dest_ips: [ip] };
    }
    default:
      return { search: node.label };
  }
}

export function edgeToFilterPatch(
  edge: TopologyEdge,
  nodeById: ReadonlyMap<string, LayoutNode>,
): Partial<FlowFilter> | null {
  const source = nodeById.get(edge.source);
  const target = nodeById.get(edge.target);
  const srcPatch = source && nodeToFilterPatch(source.node, source.collapsedIds);
  const dstPatch = target && nodeToFilterPatch(target.node, target.collapsedIds);
  if (!srcPatch || !dstPatch) return null;

  const combined: FlowFilter = {};
  const apply = (patch: Partial<FlowFilter> | null) => {
    if (!patch) return;
    for (const [key, value] of Object.entries(patch)) {
      if (value === undefined) continue;
      if (Array.isArray(value)) {
        const prev = (combined as Record<string, unknown>)[key];
        const existing = Array.isArray(prev) ? prev : [];
        (combined as Record<string, unknown>)[key] = [...existing, ...value];
      } else if ((combined as Record<string, unknown>)[key] === undefined) {
        (combined as Record<string, unknown>)[key] = value;
      }
    }
  };
  apply(srcPatch);
  apply(dstPatch);

  if (edge.verdict && edge.verdict !== "mixed" && !combined.verdicts?.length) {
    combined.verdicts = [edge.verdict];
  }
  if (edge.datapath && edge.datapath !== "mixed" && !combined.datapaths?.length) {
    combined.datapaths = [edge.datapath];
  }
  const normalized = normalizeFilter(combined);
  return Object.keys(normalized).length ? normalized : null;
}

export function trunkToFilterPatches(trunk: LayoutTrunk, layout: TopologyLayout): Partial<FlowFilter>[] {
  const patches: Partial<FlowFilter>[] = [];
  for (const id of trunk.memberEdgeIds) {
    const edge = layout.logicalEdgeById.get(id);
    const patch = edge && edgeToFilterPatch(edge.edge, layout.nodeById);
    if (!patch) return [];
    patches.push(patch);
  }
  return patches;
}

/** Toggle a filter patch on/off cleanly against the current FlowFilter. */
export function toggleFilterPatch(current: FlowFilter, patch: Partial<FlowFilter>): FlowFilter {
  const base = normalizeFilter(current);
  const normPatch = normalizeFilter(patch);
  const entries = Object.entries(normPatch);
  if (!entries.length) return base;

  const allAlreadyPresent = entries.every(([key, value]) => {
    const curVal = (base as Record<string, unknown>)[key];
    if (Array.isArray(value)) {
      if (!Array.isArray(curVal)) return false;
      const curSet = new Set(curVal.map(v => String(v).toLowerCase()));
      return value.every(v => curSet.has(String(v).toLowerCase()));
    }
    return JSON.stringify(curVal) === JSON.stringify(value);
  });

  const next: FlowFilter = { ...base };
  for (const [key, value] of entries) {
    const curVal = (next as Record<string, unknown>)[key];
    if (allAlreadyPresent) {
      if (Array.isArray(value) && Array.isArray(curVal)) {
        const drop = new Set(value.map(v => String(v).toLowerCase()));
        const kept = curVal.filter(v => !drop.has(String(v).toLowerCase()));
        if (kept.length) (next as Record<string, unknown>)[key] = kept;
        else delete (next as Record<string, unknown>)[key];
      } else {
        delete (next as Record<string, unknown>)[key];
      }
    } else if (Array.isArray(value)) {
      const existing = Array.isArray(curVal) ? curVal : [];
      (next as Record<string, unknown>)[key] = [...existing, ...value];
    } else {
      (next as Record<string, unknown>)[key] = value;
    }
  }
  return normalizeFilter(next);
}

/** Negate a compound selector as one path, while preserving the single-dimension chip semantics. */
export function toggleExcludeFilterPatch(current: FlowFilter, patch: Partial<FlowFilter>): FlowFilter {
  const base = normalizeFilter(current);
  const path = normalizeExclude(patch);
  if (!path) return base;
  const excludeEntries = Object.entries(path);
  if (excludeEntries.length > 1 || path.rule) return toggleExcludedPaths(base, [path]);

  const curExclude = (base.exclude ?? {}) as Record<string, unknown>;
  const allAlreadyExcluded = excludeEntries.every(([key, value]) => {
    const curVal = curExclude[key];
    if (Array.isArray(value)) {
      if (!Array.isArray(curVal)) return false;
      const curSet = new Set(curVal.map(v => String(v).toLowerCase()));
      return value.every(v => curSet.has(String(v).toLowerCase()));
    }
    return JSON.stringify(curVal) === JSON.stringify(value);
  });

  const next: FlowFilter = {
    ...base,
    exclude: { ...(base.exclude ?? {}) },
  };
  const nextExclude = next.exclude as Record<string, unknown>;
  const nextInclude = next as Record<string, unknown>;

  for (const [key, value] of excludeEntries) {
    const curExVal = nextExclude[key];
    if (allAlreadyExcluded) {
      if (Array.isArray(value) && Array.isArray(curExVal)) {
        const drop = new Set(value.map(v => String(v).toLowerCase()));
        const kept = curExVal.filter(v => !drop.has(String(v).toLowerCase()));
        if (kept.length) nextExclude[key] = kept;
        else delete nextExclude[key];
      } else {
        delete nextExclude[key];
      }
    } else {
      if (Array.isArray(value)) {
        const existing = Array.isArray(curExVal) ? curExVal : [];
        nextExclude[key] = [...existing, ...value];
        const curIncVal = nextInclude[key];
        if (Array.isArray(curIncVal)) {
          const drop = new Set(value.map(v => String(v).toLowerCase()));
          const keptInc = curIncVal.filter(v => !drop.has(String(v).toLowerCase()));
          if (keptInc.length) nextInclude[key] = keptInc;
          else delete nextInclude[key];
        }
      } else {
        nextExclude[key] = value;
        if (JSON.stringify(nextInclude[key]) === JSON.stringify(value)) delete nextInclude[key];
      }
    }
  }
  return normalizeFilter(next);
}

export function toggleExcludedPaths(current: FlowFilter, patches: readonly Partial<FlowFilter>[]): FlowFilter {
  const base = normalizeFilter(current);
  const paths = new Map((base.exclude_paths ?? []).map(path => [JSON.stringify(path), path]));
  const candidates = patches.flatMap(patch => normalizeExclude(patch) ?? []);
  const remove = candidates.every(path => paths.has(JSON.stringify(path)));
  for (const path of candidates) {
    const key = JSON.stringify(path);
    if (remove) paths.delete(key);
    else paths.set(key, path);
  }
  return normalizeFilter({ ...base, exclude_paths: [...paths.values()] });
}

/** Check whether a topology node's filter patch is currently active in a pre-normalized `FlowFilter`. */
export function isNodeActiveInNormalizedFilter(node: TopologyNode, base: FlowFilter, memberIds?: readonly string[]): boolean {
  const patch = nodeToFilterPatch(node, memberIds);
  if (!patch) return false;
  const normPatch = normalizeFilter(patch);
  const entries = Object.entries(normPatch);
  if (!entries.length) return false;
  return entries.every(([key, value]) => {
    const curVal = (base as Record<string, unknown>)[key];
    if (Array.isArray(value)) {
      if (!Array.isArray(curVal)) return false;
      const curSet = new Set(curVal.map(v => String(v).toLowerCase()));
      return value.every(v => curSet.has(String(v).toLowerCase()));
    }
    return JSON.stringify(curVal) === JSON.stringify(value);
  });
}

/** Check whether a topology node's filter patch is currently active in `filter`. */
export function isNodeActiveInFilter(node: TopologyNode, filter: FlowFilter): boolean {
  return isNodeActiveInNormalizedFilter(node, normalizeFilter(filter));
}

export function hitTestNode(layout: TopologyLayout, worldX: number, worldY: number): LayoutNode | null {
  for (let i = layout.nodes.length - 1; i >= 0; i--) {
    const item = layout.nodes[i]!;
    if (
      worldX >= item.x &&
      worldX <= item.x + item.width &&
      worldY >= item.y &&
      worldY <= item.y + item.height
    ) {
      return item;
    }
  }
  const padY = (layout.rowGap ?? SUBGRID_GAP_Y) / 2 + 1;
  let best: LayoutNode | null = null;
  let bestDist = Number.POSITIVE_INFINITY;
  for (let i = layout.nodes.length - 1; i >= 0; i--) {
    const item = layout.nodes[i]!;
    if (
      worldX >= item.x &&
      worldX <= item.x + item.width &&
      worldY >= item.y - padY &&
      worldY <= item.y + item.height + padY
    ) {
      const dist = Math.abs(worldY - (item.y + item.height / 2));
      if (dist < bestDist) {
        bestDist = dist;
        best = item;
      }
    }
  }
  return best;
}

export function hitTestEdge(
  layout: TopologyLayout,
  worldX: number,
  worldY: number,
  tolerance = 9,
): LayoutEdge | null {
  let best: LayoutEdge | null = null;
  let bestDistSq = tolerance * tolerance;
  const steps = 16;

  for (const item of layout.edges) {
    const minX = Math.min(item.x1, item.x2, item.cx1, item.cx2) - tolerance;
    const maxX = Math.max(item.x1, item.x2, item.cx1, item.cx2) + tolerance;
    const minY = Math.min(item.y1, item.y2, item.cy1, item.cy2) - tolerance;
    const maxY = Math.max(item.y1, item.y2, item.cy1, item.cy2) + tolerance;
    if (worldX < minX || worldX > maxX || worldY < minY || worldY > maxY) continue;

    const thresh = Math.max(tolerance, item.thickness * 0.8 + 4);
    const threshSq = thresh * thresh;
    const totalSteps = steps * Math.max(1, item.segments.length);
    for (let s = 0; s <= totalSteps; s++) {
      const pt = evaluateLayoutEdgePoint(item, s / totalSteps);
      const dx = worldX - pt.x;
      const dy = worldY - pt.y;
      const dSq = dx * dx + dy * dy;
      if (dSq <= threshSq && dSq < bestDistSq) {
        bestDistSq = dSq;
        best = item;
      }
    }
  }
  return best;
}
