import { prunePlacementCache, stabilizeTopologyPlacement } from "./topology-placement.ts";
import type { TopologyEdge, TopologyPort } from "./types.ts";
import {
  type EdgeVisualStyle,
  MIN_CARD_CLEARANCE,
  COLUMN_TITLES,
  type Point2D,
  type LayoutGroupFrame,
  type LayoutTrunk,
  type LayoutNode,
  type CubicBezierSegment,
  type EdgeMidpoint,
  type HubbleEdgeGeometry,
  type LayoutSharedStem,
  type LayoutEdge,
  type LayoutColumnHeader,
  type TopologyLayout,
} from "./topology-layout-model.ts";
import {
  ZONE_FRAME_PAD_X,
  ZONE_FRAME_PAD_TOP,
  ZONE_FRAME_PAD_BOTTOM,
  SUBFRAME_PAD_X,
  SUBFRAME_PAD_TOP,
  SITE_SUBFRAME_PAD_TOP,
  SUBFRAME_PAD_BOTTOM,
  isInboundCollapsedNode,
  mergeTag,
  mergeStringLists,
  mergePorts,
  classifyEdgeSemantic,
  classifyEdgeVisualStyle,
  computeEdgeThickness,
  enforceZeroCardOverlap,
  formatTrunkSummaryPill,
} from "./topology-layout-metrics.ts";
import {
  segmentsToSvgPath,
  approxSegmentLength,
  evaluateSegmentsPoint,
  computeSegmentMidpoint,
  buildOrthogonalCorridorPath,
  buildBundledStreamPath,
  buildSmoothCorridorPath,
  cubicBezierPoint,
} from "./topology-path-geometry.ts";
import type { planTopologyGrid, FrameBox, GroupFramePlan } from "./topology-grid.ts";

function measureGroupFrames(plans: readonly GroupFramePlan[], nodes: ReadonlyMap<string, LayoutNode>) {
  const groups: LayoutGroupFrame[] = [];
  const groupById = new Map<string, LayoutGroupFrame>();
  function measure({ frame, children }: GroupFramePlan): LayoutGroupFrame | undefined {
    let left = Infinity, top = Infinity, right = -Infinity, bottom = -Infinity;
    const include = (box: FrameBox) => {
      left = Math.min(left, box.x);
      top = Math.min(top, box.y);
      right = Math.max(right, box.x + box.width);
      bottom = Math.max(bottom, box.y + box.height);
    };
    for (const id of frame.nodeIds) include(nodes.get(id)!);
    for (let i = children.length - 1; i >= 0; i--) {
      const child = measure(children[i]!);
      if (child) include(child);
    }
    if (left === Infinity) return;

    const nested = Boolean(frame.parentGroupId);
    const padX = nested ? SUBFRAME_PAD_X : ZONE_FRAME_PAD_X;
    const padTop = frame.kind === "site_subframe" ? SITE_SUBFRAME_PAD_TOP : nested ? SUBFRAME_PAD_TOP : ZONE_FRAME_PAD_TOP;
    const padBottom = nested ? SUBFRAME_PAD_BOTTOM : ZONE_FRAME_PAD_BOTTOM;
    const x = Math.round(left - padX), y = Math.round(top - padTop);
    const width = Math.round(right - left + 2 * padX), height = Math.round(bottom - top + padTop + padBottom);
    const midY = Math.round(y + padTop + (height - padTop - padBottom) / 2);
    const measured = { ...frame, nodeIds: [...frame.nodeIds], x, y, width, height, inPort: { x, y: midY }, outPort: { x: x + width, y: midY } };
    groups.push(measured);
    groupById.set(frame.id, measured);
    return measured;
  }
  // Measure from the leaves up, then paint parents before children in their original sibling order.
  for (let i = plans.length - 1; i >= 0; i--) measure(plans[i]!);
  return { groups: groups.reverse(), groupById };
}

export function positionTopologyGrid(
  plan: Exclude<ReturnType<typeof planTopologyGrid>, { empty: TopologyLayout }>,
  manualPositions: ReadonlyMap<string, Point2D> | undefined,
  dragAnchors: ReadonlySet<string> | undefined,
): TopologyLayout {
  const {
    options, showPolicy, destGroupBy, activeColumns, orderByCol, colWidths, colTotals, rowGap,
    sourceColIdx, dstColIdx, srcCols, maxDstSubCols, hasInboundColumn, paddingX, paddingY, cardsTopY,
    gridCards, cardMeta, localDomainSuffix,
    framePlans,
    activeEdges, mergedPolicyLabels, destToGeoFrameId, destToClusterId, sourceNodeToZoneId, trunkedSourceZoneIds, attachmentRange,
  } = plan;
  const nodeById = new Map<string, LayoutNode>();
  const layoutNodes = gridCards.map(card => {
    const id = card.node.id;
    const manual = manualPositions?.has(id);
    const preserved = !manual && card.node.kind !== "collapsed" ? options.preservePositions?.get(id) : undefined;
    const placed = { ...card };
    if (manual) placed.isManuallyPositioned = true;
    else if (preserved) {
      placed.x = Math.round(preserved.x);
      placed.y = Math.round(preserved.y);
    }
    nodeById.set(id, placed);
    return placed;
  });

  // Mathematical Zero-Overlap Guarantee: >= 14px vertical/horizontal clearance between ANY two non-dragged cards!
  // Anchor preserved existing nodes so newly arriving SSE nodes slot cleanly around them without shifting existing cards.
  const geometry = !manualPositions?.size && !options.preservePositions?.size && !dragAnchors ? options.geometryCache : undefined;
  const separated = geometry?.separated;
  if (separated?.top === cardsTopY && separated.boxes.length === layoutNodes.length && gridCards.every((card, i) => {
    const box = separated.boxes[i]!;
    return box.id === card.node.id && box.x === card.x && box.y === card.y && box.width === card.width && box.height === card.height;
  })) {
    // Collision resolution depends only on the ordered automatic card bounds.
    // Keep fresh nodes and ports in the result as live counters change.
    for (const [i, card] of layoutNodes.entries()) {
      card.x = separated.boxes[i]!.placedX;
      card.y = separated.boxes[i]!.placedY;
    }
  } else {
    const preserved = options.preservePositions?.size ? new Set(options.preservePositions.keys()) : undefined;
    enforceZeroCardOverlap(layoutNodes, cardsTopY, MIN_CARD_CLEARANCE, preserved);
    if (geometry) geometry.separated = { top: cardsTopY, boxes: gridCards.map((card, i) => ({
      id: card.node.id, x: card.x, y: card.y, width: card.width, height: card.height,
      placedX: layoutNodes[i]!.x, placedY: layoutNodes[i]!.y,
    })) };
  }

  let { groups, groupById } = measureGroupFrames(framePlans, nodeById);
  const placement = options.placementCache;
  let moved = placement && stabilizeTopologyPlacement(
    layoutNodes, groups, placement, dragAnchors ?? options.anchorNodeIds, MIN_CARD_CLEARANCE, !dragAnchors,
  );
  if (manualPositions?.size) {
    for (const card of layoutNodes) {
      const manual = manualPositions.get(card.node.id);
      if (!manual) continue;
      card.x = Math.round(manual.x);
      card.y = Math.round(manual.y);
      moved = true;
    }
  }
  if (moved) ({ groups, groupById } = measureGroupFrames(framePlans, nodeById));

  // Sync inPort, outPort, and portAnchors after AABB separation!
  for (const ln of layoutNodes) {
    const meta = cardMeta.get(ln.node.id)!;
    ln.inPort = { x: ln.x, y: ln.y + ln.height / 2 };
    ln.outPort = { x: ln.x + ln.width, y: ln.y + ln.height / 2 };
    if (meta.portOffsets.length) {
      ln.portAnchors = meta.portOffsets.map(({ port, offsetY }) => ({
        key: `${port.protocol}:${port.port}:${port.l7 || ""}`,
        port: port.port,
        protocol: port.protocol,
        l7: port.l7,
        flows: port.flows,
        active_flows: port.active_flows,
        y: ln.y + offsetY,
      }));
    }
  }

  // Build column metadata descriptors (used for Expand/Collapse counts).
  const columns: LayoutColumnHeader[] = activeColumns.map((column, colIdx) => {
    const colCards = layoutNodes.filter(ln => ln.node.column === column);
    const minX = colCards.length ? Math.min(...colCards.map(c => c.x)) : paddingX;
    const maxX = colCards.length ? Math.max(...colCards.map(c => c.x + c.width)) : minX + colWidths[column];
    const minY = colCards.length ? Math.min(...colCards.map(c => c.y)) : cardsTopY;
    const maxY = colCards.length ? Math.max(...colCards.map(c => c.y + c.height)) : minY + 120;
    return {
      column,
      colIndex: colIdx,
      title: COLUMN_TITLES[column],
      x: minX,
      y: minY,
      width: maxX - minX,
      height: Math.max(80, maxY - minY),
      visibleCount: orderByCol[colIdx]!.length,
      totalCount: colTotals[colIdx]!.total,
      hiddenCount: colTotals[colIdx]!.hidden,
    };
  });

  // 5. Partition logical edges into Aggregate Trunk Connectors vs Direct 1-to-1 Connectors (ZERO grid slicing!).
  let maxTotalMetric = 0;
  for (const edge of activeEdges) {
    const upRate = edge.upload_rate_bps || 0;
    const dnRate = edge.download_rate_bps || 0;
    const upBytes = edge.upload_bytes || 0;
    const dnBytes = edge.download_bytes || 0;
    const totM = Math.log1p((upRate + dnRate) * 2 + (upBytes + dnBytes) / 64 + (edge.active_flows || 0) * 256);
    if (totM > maxTotalMetric) maxTotalMetric = totM;
  }

  interface TrunkBucket {
    id: string;
    kind: LayoutTrunk["kind"];
    sourceId: string;
    targetId: string;
    sourceLabel: string;
    targetLabel: string;
    hubNodeId: string;
    edges: TopologyEdge[];
    memberNodeIds: Set<string>;
  }

  const trunkBuckets = new Map<string, TrunkBucket>();
  const directActiveEdges: TopologyEdge[] = [];

  for (const edge of activeEdges) {
    const sourceNode = nodeById.get(edge.source);
    const targetNode = nodeById.get(edge.target);
    if (!sourceNode || !targetNode) continue;

    // 5a. Trunked source zone (WAN / LAN / Local) and/or multi-column Col 1 target zone (`LAN · <iface>` / `Local`):
    // NEVER slice resting wires across cards inside a multi-column source or target zone frame!
    const isSourceTrunkTarget = targetNode.colIndex > sourceNode.colIndex;
    if (
      sourceNode.node.column === "source" &&
      (sourceNode.node.kind !== "collapsed" || isInboundCollapsedNode(sourceNode.node)) &&
      isSourceTrunkTarget
    ) {
      const zoneId = sourceNodeToZoneId.get(sourceNode.node.id);
      const zoneFrame = zoneId && trunkedSourceZoneIds.has(zoneId) ? groupById.get(zoneId) : undefined;
      const targetZoneId = targetNode.node.column === "source" ? sourceNodeToZoneId.get(targetNode.node.id) : undefined;
      const targetZoneFrame =
        targetZoneId && trunkedSourceZoneIds.has(targetZoneId) ? groupById.get(targetZoneId) : undefined;

      if (zoneFrame && targetZoneFrame && zoneId && targetZoneId) {
        // Col 0 trunked WAN zone -> Col 1 multi-column LAN/Local zone: border-to-border zone trunk!
        const trunkId = `trunk:${zoneId}->${targetZoneId}`;
        let bucket = trunkBuckets.get(trunkId);
        if (!bucket) {
          bucket = {
            id: trunkId,
            kind: "zone_to_zone",
            sourceId: zoneId,
            targetId: targetZoneId,
            sourceLabel: `${zoneFrame.label} (${zoneFrame.nodeIds.length})`,
            targetLabel: `${targetZoneFrame.label} (${targetZoneFrame.nodeIds.length})`,
            hubNodeId: targetZoneId,
            edges: [],
            memberNodeIds: new Set(),
          };
          trunkBuckets.set(trunkId, bucket);
        }
        bucket.edges.push(edge);
        bucket.memberNodeIds.add(edge.source);
        bucket.memberNodeIds.add(edge.target);
        continue;
      }

      if (!zoneFrame && targetZoneFrame && targetZoneId) {
        // Col 0 1-col WAN peer card -> Col 1 multi-column LAN/Local zone: terminate cleanly at zone left border!
        const trunkId = `trunk:${edge.source}->${targetZoneId}`;
        let bucket = trunkBuckets.get(trunkId);
        if (!bucket) {
          const regularCount = targetZoneFrame.nodeIds.filter(id => nodeById.get(id)?.node.kind !== "collapsed").length;
          bucket = {
            id: trunkId,
            kind: "hub_to_cluster",
            sourceId: edge.source,
            targetId: targetZoneId,
            sourceLabel: sourceNode.displayLabel,
            targetLabel: `${targetZoneFrame.label} (${regularCount})`,
            hubNodeId: edge.source,
            edges: [],
            memberNodeIds: new Set(),
          };
          trunkBuckets.set(trunkId, bucket);
        }
        bucket.edges.push(edge);
        bucket.memberNodeIds.add(edge.target);
        continue;
      }

      if (zoneFrame && zoneId) {
        const trunkId = `trunk:${zoneId}->${edge.target}`;
        let bucket = trunkBuckets.get(trunkId);
        if (!bucket) {
          bucket = {
            id: trunkId,
            kind: "zone_to_hub",
            sourceId: zoneId,
            targetId: edge.target,
            sourceLabel: `${zoneFrame.label} (${zoneFrame.nodeIds.length})`,
            targetLabel: targetNode.displayLabel,
            hubNodeId: edge.target,
            edges: [],
            memberNodeIds: new Set(),
          };
          trunkBuckets.set(trunkId, bucket);
        }
        bucket.edges.push(edge);
        bucket.memberNodeIds.add(edge.source);
        continue;
      }
    }

    // 5b. Any upstream node (outbound/mitm/policy/source) -> clustered destination inside `cluster:<hubId>`, `cluster:shared`, or trunked `geo:<cc>`!
    if (
      sourceNode.colIndex < targetNode.colIndex &&
      targetNode.node.column === "destination"
    ) {
      const targetClusterId =
        destGroupBy === "geo"
          ? destToGeoFrameId.get(edge.target) ?? null
          : destToClusterId.get(edge.target) ?? null;
      if (targetClusterId) {
        const clusterFrame = groupById.get(targetClusterId);
        if (clusterFrame) {
          const trunkId = `trunk:${edge.source}->${targetClusterId}`;
          let bucket = trunkBuckets.get(trunkId);
          if (!bucket) {
            const regularCount = clusterFrame.nodeIds.filter(id => nodeById.get(id)?.node.kind !== "collapsed").length;
            bucket = {
              id: trunkId,
              kind: "hub_to_cluster",
              sourceId: edge.source,
              targetId: targetClusterId,
              sourceLabel: sourceNode.displayLabel,
              targetLabel: `${clusterFrame.label} (${regularCount} destinations)`,
              hubNodeId: edge.source,
              edges: [],
              memberNodeIds: new Set(),
            };
            trunkBuckets.set(trunkId, bucket);
          }
          bucket.edges.push(edge);
          bucket.memberNodeIds.add(edge.target);
          continue;
        }
      }
    }

    directActiveEdges.push(edge);
  }

  // Compute clean anchor offsets for direct 1-to-1 edges + trunks leaving/entering hubs and zone frames!
  const outDirectByNode = new Map<string, TopologyEdge[]>();
  const inDirectByNode = new Map<string, TopologyEdge[]>();
  for (const edge of directActiveEdges) {
    let outList = outDirectByNode.get(edge.source);
    if (!outList) {
      outList = [];
      outDirectByNode.set(edge.source, outList);
    }
    outList.push(edge);
    let inList = inDirectByNode.get(edge.target);
    if (!inList) {
      inList = [];
      inDirectByNode.set(edge.target, inList);
    }
    inList.push(edge);
  }

  const outAnchorOffset = new Map<string, number>();
  const inAnchorOffset = new Map<string, number>();

  // Compact organic port anchor offsets so fan-in / fan-out streams bundle cleanly with subtle 1-2px braid cohesion.
  for (const [srcId, list] of outDirectByNode) {
    const srcNode = nodeById.get(srcId)!;
    list.sort((a, b) => {
      const ta = nodeById.get(a.target)!;
      const tb = nodeById.get(b.target)!;
      return ta.y + ta.height / 2 - (tb.y + tb.height / 2);
    });
    const count = list.length;
    const maxSpread = Math.min(srcNode.height * 0.14, (count - 1) * 1.4);
    list.forEach((e, idx) => {
      const frac = count <= 1 ? 0 : idx / (count - 1) - 0.5;
      outAnchorOffset.set(e.id, Number((frac * 2 * maxSpread).toFixed(1)));
    });
  }

  for (const [dstId, list] of inDirectByNode) {
    const dstNode = nodeById.get(dstId)!;
    list.sort((a, b) => {
      const sa = nodeById.get(a.source)!;
      const sb = nodeById.get(b.source)!;
      return sa.y + sa.height / 2 - (sb.y + sb.height / 2);
    });
    const count = list.length;
    const maxSpread = Math.min(dstNode.height * 0.14, (count - 1) * 1.4);
    list.forEach((e, idx) => {
      const frac = count <= 1 ? 0 : idx / (count - 1) - 0.5;
      inAnchorOffset.set(e.id, Number((frac * 2 * maxSpread).toFixed(1)));
    });
  }

  // Helper: route smoothly around ANY intermediate column cards AND non-target destination frames (>= 10px padding)!
  interface ObstacleBox {
    x: number;
    y: number;
    width: number;
    height: number;
  }

  const findIntersectingObstacles = (
    geom: HubbleEdgeGeometry,
    x1: number,
    x2: number,
    excludeIds: ReadonlySet<string>,
    excludeFrameIds?: ReadonlySet<string>,
  ): ObstacleBox[] => {
    const minX = Math.min(x1, x2);
    const maxX = Math.max(x1, x2);
    const pad = 10;

    // Fast convex-hull Y-bound pre-filter: skip sampling Bezier points entirely when
    // zero candidate cards or frames intersect the curve's AABB.
    let minY = Number.POSITIVE_INFINITY;
    let maxY = Number.NEGATIVE_INFINITY;
    for (const seg of geom.segments) {
      if (seg.y1 < minY) minY = seg.y1;
      if (seg.cy1 < minY) minY = seg.cy1;
      if (seg.cy2 < minY) minY = seg.cy2;
      if (seg.y2 < minY) minY = seg.y2;
      if (seg.y1 > maxY) maxY = seg.y1;
      if (seg.cy1 > maxY) maxY = seg.cy1;
      if (seg.cy2 > maxY) maxY = seg.cy2;
      if (seg.y2 > maxY) maxY = seg.y2;
    }

    const candCards: ObstacleBox[] = [];
    for (const card of layoutNodes) {
      if (excludeIds.has(card.node.id)) continue;
      if (card.x + card.width <= minX + 2 || card.x >= maxX - 2) continue;
      if (card.y + card.height + pad <= minY || card.y - pad >= maxY) continue;
      candCards.push(card);
    }

    const candFrames: ObstacleBox[] = [];
    for (const frame of groups) {
      if (excludeFrameIds?.has(frame.id)) continue;
      if (frame.kind !== "dest_cluster" && frame.kind !== "dest_geo" && frame.kind !== "geo_subframe") continue;
      if (frame.x + frame.width <= minX + 2 || frame.x >= maxX - 2) continue;
      if (frame.y + frame.height + pad <= minY || frame.y - pad >= maxY) continue;
      candFrames.push(frame);
    }

    if (candCards.length === 0 && candFrames.length === 0) return [];

    const hitBoxes: ObstacleBox[] = [];
    const steps = Math.max(40, geom.segments.length * 18);
    const samples: Array<{ x: number; y: number }> = [];
    for (let s = 1; s < steps; s++) {
      samples.push(evaluateSegmentsPoint(geom.segments, s / steps));
    }

    for (const card of candCards) {
      for (const pt of samples) {
        if (
          pt.x > card.x - pad &&
          pt.x < card.x + card.width + pad &&
          pt.y > card.y - pad &&
          pt.y < card.y + card.height + pad
        ) {
          hitBoxes.push(card);
          break;
        }
      }
    }

    for (const frame of candFrames) {
      for (const pt of samples) {
        if (
          pt.x > frame.x - pad &&
          pt.x < frame.x + frame.width + pad &&
          pt.y > frame.y - pad &&
          pt.y < frame.y + frame.height + pad
        ) {
          hitBoxes.push(frame);
          break;
        }
      }
    }

    return hitBoxes;
  };

  let corridorSlotCounter = 0;
  const routeAroundObstacles = (
    x1: number,
    y1: number,
    x2: number,
    y2: number,
    bundle: { mode: "single" | "fan_in" | "fan_out"; joinX?: number },
    excludeIds: ReadonlySet<string>,
    excludeFrameIds?: ReadonlySet<string>,
  ): HubbleEdgeGeometry => {
    const directGeom = buildBundledStreamPath(x1, y1, x2, y2, bundle);
    const hitBoxes = findIntersectingObstacles(directGeom, x1, x2, excludeIds, excludeFrameIds);
    if (!hitBoxes.length) return directGeom;

    const spanMinX = Math.min(x1, x2);
    const spanMaxX = Math.max(x1, x2);
    const spanObstacles: ObstacleBox[] = [];
    for (const c of layoutNodes) {
      if (!excludeIds.has(c.node.id) && c.x + c.width > spanMinX + 2 && c.x < spanMaxX - 2) {
        spanObstacles.push(c);
      }
    }
    for (const f of groups) {
      if (
        (f.kind === "dest_cluster" || f.kind === "dest_geo" || f.kind === "geo_subframe") &&
        !excludeFrameIds?.has(f.id) &&
        f.x + f.width > spanMinX + 2 &&
        f.x < spanMaxX - 2
      ) {
        spanObstacles.push(f);
      }
    }

    let blockMinX = Number.POSITIVE_INFINITY;
    let blockMaxX = Number.NEGATIVE_INFINITY;
    let blockMinY = Number.POSITIVE_INFINITY;
    let blockMaxY = Number.NEGATIVE_INFINITY;
    for (const c of hitBoxes) {
      blockMinX = Math.min(blockMinX, c.x);
      blockMaxX = Math.max(blockMaxX, c.x + c.width);
      blockMinY = Math.min(blockMinY, c.y);
      blockMaxY = Math.max(blockMaxY, c.y + c.height);
    }

    let allMinX = blockMinX;
    let allMaxX = blockMaxX;
    let allMinY = blockMinY;
    let allMaxY = blockMaxY;
    for (const c of spanObstacles) {
      allMinX = Math.min(allMinX, c.x);
      allMaxX = Math.max(allMaxX, c.x + c.width);
      allMinY = Math.min(allMinY, c.y);
      allMaxY = Math.max(allMaxY, c.y + c.height);
    }

    // Merge Y-intervals of all obstacle cards & left-column destination frames in the horizontal span!
    const intervals = spanObstacles
      .map(c => ({ top: c.y - 10, bottom: c.y + c.height + 10 }))
      .sort((a, b) => a.top - b.top);
    const mergedIntervals: Array<{ top: number; bottom: number }> = [];
    for (const iv of intervals) {
      const last = mergedIntervals[mergedIntervals.length - 1];
      if (!last || iv.top > last.bottom) {
        mergedIntervals.push({ ...iv });
      } else {
        last.bottom = Math.max(last.bottom, iv.bottom);
      }
    }

    const slotIndex = corridorSlotCounter++;
    const slotOffset = (slotIndex % 5) * 7;
    const clearMargin = 16 + slotOffset;
    const midY = (y1 + y2) / 2;

    const candidateCorridorYs: number[] = [];
    for (let i = 0; i < mergedIntervals.length - 1; i++) {
      const gapTop = mergedIntervals[i]!.bottom;
      const gapBot = mergedIntervals[i + 1]!.top;
      if (gapBot - gapTop >= 10) {
        const center = (gapTop + gapBot) / 2;
        const jitter = ((slotIndex % 3) - 1) * Math.min(4, (gapBot - gapTop - 6) * 0.22);
        candidateCorridorYs.push(Math.round(center + jitter));
      }
    }
    if (allMinY - clearMargin >= 6) candidateCorridorYs.push(Math.round(allMinY - clearMargin));
    candidateCorridorYs.push(Math.round(allMaxY + clearMargin));
    if (blockMinY - clearMargin >= 6) candidateCorridorYs.push(Math.round(blockMinY - clearMargin));
    candidateCorridorYs.push(Math.round(blockMaxY + clearMargin));

    candidateCorridorYs.sort((a, b) => Math.abs(a - midY) - Math.abs(b - midY));

    const dirX = x2 >= x1 ? 1 : -1;
    const minRamp = Math.min(48, Math.abs(x2 - x1) * 0.32);
    const gutter1X =
      dirX > 0
        ? Math.max(x1 + minRamp, Math.min(allMinX - 16, blockMinX - 16))
        : Math.min(x1 - minRamp, Math.max(allMaxX + 16, blockMaxX + 16));
    const gutter2X =
      dirX > 0
        ? Math.min(x2 - minRamp, Math.max(allMaxX + 16, blockMaxX + 16))
        : Math.max(x2 + minRamp, Math.min(allMinX - 16, blockMinX - 16));

    for (const cy of candidateCorridorYs) {
      const candidate = buildSmoothCorridorPath(x1, y1, x2, y2, gutter1X, gutter2X, cy);
      if (findIntersectingObstacles(candidate, x1, x2, excludeIds, excludeFrameIds).length === 0) {
        return candidate;
      }
    }

    // Fallback with tighter orthogonal-rounded corridor if smooth S-curve skirts an edge.
    for (const cy of candidateCorridorYs) {
      const tight1 =
        dirX > 0
          ? Math.max(x1 + 16, Math.min(allMinX - 18, blockMinX - 18) - slotOffset * 0.4)
          : Math.min(x1 - 16, Math.max(allMaxX + 18, blockMaxX + 18) + slotOffset * 0.4);
      const tight2 =
        dirX > 0
          ? Math.min(x2 - 16, Math.max(allMaxX + 18, blockMaxX + 18) + slotOffset * 0.4)
          : Math.max(x2 + 16, Math.min(allMinX - 18, blockMinX - 18) - slotOffset * 0.4);
      const candidate = buildOrthogonalCorridorPath(x1, y1, x2, y2, tight1, tight2, cy, 12);
      if (findIntersectingObstacles(candidate, x1, x2, excludeIds, excludeFrameIds).length === 0) {
        return candidate;
      }
    }

    // If no collision-free corridor exists (e.g. tight multi-col grid gap), prefer the clean direct curve
    // instead of returning a broken 90°-elbow corridor that still clips sibling cards.
    return directGeom;
  };

  // Fast allocation-free dual-FNV1a fingerprint for obstacle/connector cache invalidation
  // (replaces giant multi-hundred-KB `JSON.stringify` strings on every layout tick).
  const hashMixStr = (h: number, s: string): number => {
    for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
    return Math.imul(h ^ 0x1f, 16777619);
  };
  const hashMixNum = (h: number, n: number): number => Math.imul(h ^ (n | 0), 16777619);

  const cache = dragAnchors && options.geometryCache ? { ...options.geometryCache } : options.geometryCache;
  let obstacles: string | undefined;
  if (cache) {
    let h1 = 2166136261;
    let h2 = 0x9e3779b9;
    h1 = hashMixNum(h1, layoutNodes.length);
    h2 = hashMixNum(h2, groups.length);
    for (const n of layoutNodes) {
      h1 = hashMixStr(h1, n.node.id);
      h1 = hashMixNum(hashMixNum(hashMixNum(hashMixNum(h1, n.x), n.y), n.width), n.height);
      h2 = hashMixNum(hashMixNum(h2, n.x * 31 + n.y), n.width * 17 + n.height);
    }
    for (const g of groups) {
      h1 = hashMixStr(hashMixStr(h1, g.id), g.kind);
      h1 = hashMixNum(hashMixNum(hashMixNum(hashMixNum(h1, g.x), g.y), g.width), g.height);
      h2 = hashMixNum(hashMixNum(h2, g.x * 31 + g.y), g.width * 17 + g.height);
    }
    obstacles = `${layoutNodes.length}:${groups.length}:${(h1 >>> 0).toString(36)}:${(h2 >>> 0).toString(36)}`;
  }
  const previousRoutedPaths = cache?.obstacles === obstacles ? cache?.paths : undefined;
  const paths = cache ? new Map<string, { geometry: HubbleEdgeGeometry; slots: number }>() : undefined;
  const buildStreamPath = (
    x1: number, y1: number, x2: number, y2: number,
    bundle: Parameters<typeof routeAroundObstacles>[4],
    excluded?: ReadonlySet<string>, frames?: ReadonlySet<string>,
  ) => {
    const build = () => excluded
      ? routeAroundObstacles(x1, y1, x2, y2, bundle, excluded, frames)
      : buildBundledStreamPath(x1, y1, x2, y2, bundle);
    if (!paths) return build();
    const previousSlots = corridorSlotCounter;
    let key: string;
    if (excluded) {
      let eh = 2166136261;
      for (const id of excluded) eh = hashMixStr(eh, id);
      if (frames) {
        eh = hashMixNum(eh, 0x7f);
        for (const fid of frames) eh = hashMixStr(eh, fid);
      }
      key = `${x1}|${y1}|${x2}|${y2}|${bundle.mode}|${bundle.joinX ?? ""}|${previousSlots}|${excluded.size}|${frames?.size ?? 0}|${(eh >>> 0).toString(36)}`;
    } else {
      key = `${x1}|${y1}|${x2}|${y2}|${bundle.mode}|${bundle.joinX ?? ""}`;
    }
    const found = (excluded ? previousRoutedPaths : cache?.paths)?.get(key);
    if (found) {
      corridorSlotCounter += found.slots;
      paths.set(key, found);
      return found.geometry;
    }
    const geometry = build();
    paths.set(key, { geometry, slots: corridorSlotCounter - previousSlots });
    return geometry;
  };

  // Precompute endpoints for direct edges + trunks so we can assign deterministic non-overlapping vertical bus lanes (`xLane`) per inter-column gutter!
  interface DirectEdgeEndpoints {
    edge: TopologyEdge;
    sourceNode: LayoutNode;
    targetNode: LayoutNode;
    x1: number;
    y1: number;
    x2: number;
    y2: number;
    anchoredPort?: TopologyPort;
    edgePorts?: TopologyPort[];
  }

  const directEndpointsById = new Map<string, DirectEdgeEndpoints>();
  const directEdgeIdSet = new Set(directActiveEdges.map(e => e.id));
  for (const edge of activeEdges) {
    const isDirect = directEdgeIdSet.has(edge.id);
    const sourceNode = nodeById.get(edge.source);
    const targetNode = nodeById.get(edge.target);
    if (!sourceNode || !targetNode) continue;

    const outOff = isDirect ? outAnchorOffset.get(edge.id) ?? 0 : 0;
    const inOff = isDirect ? inAnchorOffset.get(edge.id) ?? 0 : 0;
    let x1 = sourceNode.outPort.x;
    let y1 = sourceNode.outPort.y + outOff;
    let x2 = targetNode.inPort.x;
    let y2 = targetNode.inPort.y + inOff;

    let anchoredPort: TopologyPort | undefined;
    const edgePorts = edge.ports?.length ? edge.ports : undefined;
    if (edgePorts && targetNode.portAnchors?.length) {
      const primary = edgePorts[0]!;
      const matchedAnchor =
        targetNode.portAnchors.find(a => a.port === primary.port && a.protocol === primary.protocol) ??
        targetNode.portAnchors.find(a => a.port === primary.port);
      if (matchedAnchor) {
        y2 = matchedAnchor.y;
        anchoredPort = primary;
      }
    }

    if (targetNode.x + targetNode.width + 18 < sourceNode.x) {
      x1 = sourceNode.x;
      x2 = targetNode.x + targetNode.width;
    }

    directEndpointsById.set(edge.id, {
      edge,
      sourceNode,
      targetNode,
      x1,
      y1,
      x2,
      y2,
      anchoredPort,
      edgePorts,
    });
  }

  // Precompute trunk endpoints & join them with adjacent direct edges in the SAME inter-column gutter lane pool!
  const trunksByZoneSource = new Map<string, TrunkBucket[]>();
  for (const bucket of trunkBuckets.values()) {
    if (bucket.kind === "zone_to_hub" || bucket.kind === "zone_to_zone") {
      let arr = trunksByZoneSource.get(bucket.sourceId);
      if (!arr) {
        arr = [];
        trunksByZoneSource.set(bucket.sourceId, arr);
      }
      arr.push(bucket);
    }
  }
  const bucketTargetCenterY = (b: TrunkBucket): number => {
    if (b.kind === "zone_to_zone") {
      const f = groupById.get(b.targetId);
      return f ? f.y + f.height / 2 : 0;
    }
    const t = nodeById.get(b.targetId);
    return t ? t.inPort.y : 0;
  };
  const zoneTrunkOutY = new Map<string, number>();
  for (const [zoneId, list] of trunksByZoneSource) {
    const frame = groupById.get(zoneId)!;
    list.sort((a, b) => bucketTargetCenterY(a) - bucketTargetCenterY(b));
    const minAnchorY = frame.y + ZONE_FRAME_PAD_TOP + 24;
    const maxAnchorY = Math.max(minAnchorY, frame.y + frame.height - ZONE_FRAME_PAD_BOTTOM - 24);
    if (list.length === 1) {
      const targetY = bucketTargetCenterY(list[0]!);
      zoneTrunkOutY.set(list[0]!.id, Math.round(Math.max(minAnchorY, Math.min(maxAnchorY, targetY))));
    } else {
      const rawYs = list.map((b, idx) => {
        const targetY = bucketTargetCenterY(b);
        const evenY = minAnchorY + ((maxAnchorY - minAnchorY) * (idx + 0.5)) / list.length;
        return Math.round(evenY * 0.45 + Math.max(minAnchorY, Math.min(maxAnchorY, targetY)) * 0.55);
      });
      // Enforce >= 12px vertical exit separation between parallel trunks leaving the same zone border.
      const minGap = Math.min(12, Math.floor((maxAnchorY - minAnchorY) / Math.max(1, list.length - 1)));
      for (let i = 1; i < rawYs.length; i++) {
        if (rawYs[i]! < rawYs[i - 1]! + minGap) rawYs[i] = rawYs[i - 1]! + minGap;
      }
      if (rawYs.length > 0 && rawYs[rawYs.length - 1]! > maxAnchorY) {
        const overflow = rawYs[rawYs.length - 1]! - maxAnchorY;
        for (let i = 0; i < rawYs.length; i++) rawYs[i] = Math.max(minAnchorY, rawYs[i]! - overflow);
      }
      list.forEach((b, idx) => zoneTrunkOutY.set(b.id, rawYs[idx]!));
    }
  }

  const trunksByHubOut = new Map<string, TrunkBucket[]>();
  const trunksByClusterIn = new Map<string, TrunkBucket[]>();
  for (const bucket of trunkBuckets.values()) {
    if (bucket.kind === "hub_to_cluster") {
      let outArr = trunksByHubOut.get(bucket.sourceId);
      if (!outArr) {
        outArr = [];
        trunksByHubOut.set(bucket.sourceId, outArr);
      }
      outArr.push(bucket);
    }
    if (bucket.kind === "hub_to_cluster" || bucket.kind === "zone_to_zone") {
      let inArr = trunksByClusterIn.get(bucket.targetId);
      if (!inArr) {
        inArr = [];
        trunksByClusterIn.set(bucket.targetId, inArr);
      }
      inArr.push(bucket);
    }
  }
  const hubTrunkOutOffset = new Map<string, number>();
  for (const [hubId, list] of trunksByHubOut) {
    if (list.length <= 1) continue;
    const hub = nodeById.get(hubId);
    if (!hub) continue;
    list.sort((a, b) => {
      const fa = groupById.get(a.targetId);
      const fb = groupById.get(b.targetId);
      return (fa ? fa.y + fa.height / 2 : 0) - (fb ? fb.y + fb.height / 2 : 0);
    });
    const spread = Math.min(hub.height * 0.22, (list.length - 1) * 9);
    list.forEach((b, idx) => {
      const frac = idx / (list.length - 1) - 0.5;
      hubTrunkOutOffset.set(b.id, Math.round(frac * 2 * spread));
    });
  }
  const bucketSourceCenterY = (b: TrunkBucket): number => {
    if (b.kind === "zone_to_zone") {
      return zoneTrunkOutY.get(b.id) ?? (() => {
        const f = groupById.get(b.sourceId);
        return f ? f.y + f.height / 2 : 0;
      })();
    }
    const h = nodeById.get(b.sourceId);
    return h ? h.outPort.y : 0;
  };
  const clusterTrunkInY = new Map<string, number>();
  for (const [clusterId, list] of trunksByClusterIn) {
    const frame = groupById.get(clusterId);
    if (!frame) continue;
    if (list.length === 1) {
      const trunk = list[0]!;
      if (trunk.kind === "zone_to_zone") {
        const range = attachmentRange(frame.y, frame.y + frame.height, true);
        clusterTrunkInY.set(trunk.id, Math.round(Math.min(range.bottom, Math.max(range.top, bucketSourceCenterY(trunk)))));
        continue;
      }
      const hub = nodeById.get(trunk.sourceId);
      if (hub && frame.hubId === hub.node.id) {
        const range = attachmentRange(frame.y, frame.y + frame.height, true);
        clusterTrunkInY.set(trunk.id, Math.round(Math.min(range.bottom, Math.max(range.top, hub.outPort.y))));
      }
      continue;
    }
    list.sort((a, b) => bucketSourceCenterY(a) - bucketSourceCenterY(b));
    const minInY = frame.y + ZONE_FRAME_PAD_TOP + 22;
    const maxInY = Math.max(minInY, frame.y + frame.height - ZONE_FRAME_PAD_BOTTOM - 22);
    list.forEach((b, idx) => {
      const evenY = minInY + ((maxInY - minInY) * (idx + 0.5)) / list.length;
      clusterTrunkInY.set(b.id, Math.round(evenY));
    });
  }

  const trunkEndpointsById = new Map<string, { x1: number; y1: number; x2: number; y2: number; srcCol: number; dstCol: number }>();
  for (const bucket of trunkBuckets.values()) {
    if (bucket.kind === "zone_to_zone") {
      const sourceFrame = groupById.get(bucket.sourceId);
      const targetFrame = groupById.get(bucket.targetId);
      if (!sourceFrame || !targetFrame) continue;
      const x1 = sourceFrame.x + sourceFrame.width;
      const y1 = zoneTrunkOutY.get(bucket.id) ?? sourceFrame.outPort.y;
      const x2 = targetFrame.x;
      const minInY = targetFrame.y + ZONE_FRAME_PAD_TOP + 18;
      const maxInY = Math.max(minInY, targetFrame.y + targetFrame.height - ZONE_FRAME_PAD_BOTTOM - 18);
      const y2 = clusterTrunkInY.get(bucket.id) ?? Math.round(Math.max(minInY, Math.min(maxInY, y1)));
      const srcCol = sourceFrame.kind === "wan" ? 0 : hasInboundColumn ? sourceColIdx + 1 : sourceColIdx;
      const dstCol =
        targetFrame.kind === "lan" || targetFrame.kind === "local"
          ? (hasInboundColumn ? sourceColIdx + 1 : sourceColIdx)
          : dstColIdx !== undefined
            ? (hasInboundColumn ? dstColIdx + 1 : dstColIdx)
            : srcCol + 1;
      trunkEndpointsById.set(bucket.id, { x1, y1, x2, y2, srcCol, dstCol });
      continue;
    }
    const hubNode = nodeById.get(bucket.hubNodeId);
    if (!hubNode) continue;
    if (bucket.kind === "zone_to_hub") {
      const frame = groupById.get(bucket.sourceId);
      if (!frame) continue;
      const x1 = frame.x + frame.width;
      const y1 = zoneTrunkOutY.get(bucket.id) ?? frame.outPort.y;
      const x2 = hubNode.inPort.x;
      const hasDirectIn = (inDirectByNode.get(hubNode.node.id)?.length ?? 0) > 0;
      const y2 = hubNode.inPort.y - (hasDirectIn ? 6 : 0);
      const zoneCol = frame.kind === "wan" ? 0 : hasInboundColumn ? sourceColIdx + 1 : sourceColIdx;
      trunkEndpointsById.set(bucket.id, { x1, y1, x2, y2, srcCol: zoneCol, dstCol: hubNode.colIndex });
    } else {
      const clusterFrame = groupById.get(bucket.targetId);
      if (!clusterFrame) continue;
      const x1 = hubNode.outPort.x;
      const y1 = hubNode.outPort.y + (hubTrunkOutOffset.get(bucket.id) ?? 0);
      const x2 = clusterFrame.x;
      const fannedInY = clusterTrunkInY.get(bucket.id);
      let y2: number;
      if (fannedInY !== undefined) {
        y2 = fannedInY;
      } else {
        const minInY = clusterFrame.y + ZONE_FRAME_PAD_TOP + 18;
        const maxInY = Math.max(minInY, clusterFrame.y + clusterFrame.height - ZONE_FRAME_PAD_BOTTOM - 18);
        y2 = Math.round(Math.max(minInY, Math.min(maxInY, y1)));
        clusterFrame.inPort = { x: x2, y: y2 };
      }
      const shiftedDstCol =
        clusterFrame.kind === "lan" || clusterFrame.kind === "local"
          ? (hasInboundColumn ? sourceColIdx + 1 : sourceColIdx)
          : dstColIdx !== undefined
            ? (hasInboundColumn ? dstColIdx + 1 : dstColIdx)
            : hubNode.colIndex + 1;
      trunkEndpointsById.set(bucket.id, {
        x1,
        y1,
        x2,
        y2,
        srcCol: hubNode.colIndex,
        dstCol: shiftedDstCol,
      });
    }
  }

  // Late-Branching Same-Color Stream Bundling per inter-column gutter:
  // - Only links sharing BOTH the same visual color/style AND a common source (fan-out) or target (fan-in) bundle!
  // - Fan-out (same source + same color -> multiple targets): ride ONE unified horizontal trunk for ~68% of the span,
  //   then fork smoothly via C1-continuous cubic Beziers near the terminal end.
  // - Fan-in (multiple sources + same color -> same target): curve smoothly early and merge into ONE unified horizontal
  //   trunk for the remaining ~68% of the span into the target.
  interface StreamBundlePlan {
    mode: "single" | "fan_in" | "fan_out";
    joinX?: number;
    stemKey?: string;
    stemX1?: number;
    stemY1?: number;
    stemX2?: number;
    stemY2?: number;
  }

  const gutterSourceCounts = new Map<string, number>();
  const gutterTargetCounts = new Map<string, number>();
  const gutterFanInMaxSrcX = new Map<string, number>();
  const gutterFanOutMinDstX = new Map<string, number>();
  const gutterFanInMaxDy = new Map<string, number>();
  const gutterFanOutMaxDy = new Map<string, number>();

  const bumpGutterCounts = (
    gutterKey: string,
    style: EdgeVisualStyle,
    srcKey: string,
    dstKey: string,
    x1: number,
    y1: number,
    x2: number,
    y2: number,
  ) => {
    const sk = `${gutterKey}|${style}|S:${srcKey}`;
    const tk = `${gutterKey}|${style}|T:${dstKey}`;
    const absDy = Math.abs(y2 - y1);
    gutterSourceCounts.set(sk, (gutterSourceCounts.get(sk) ?? 0) + 1);
    gutterTargetCounts.set(tk, (gutterTargetCounts.get(tk) ?? 0) + 1);
    gutterFanInMaxSrcX.set(tk, Math.max(gutterFanInMaxSrcX.get(tk) ?? x1, x1));
    gutterFanOutMinDstX.set(sk, Math.min(gutterFanOutMinDstX.get(sk) ?? x2, x2));
    gutterFanInMaxDy.set(tk, Math.max(gutterFanInMaxDy.get(tk) ?? 0, absDy));
    gutterFanOutMaxDy.set(sk, Math.max(gutterFanOutMaxDy.get(sk) ?? 0, absDy));
  };

  for (const edge of directActiveEdges) {
    const ep = directEndpointsById.get(edge.id);
    if (!ep || ep.x2 <= ep.x1 + 32) continue;
    bumpGutterCounts(
      `${ep.sourceNode.colIndex}->${ep.targetNode.colIndex}`,
      classifyEdgeVisualStyle(edge),
      edge.source,
      edge.target,
      ep.x1,
      ep.y1,
      ep.x2,
      ep.y2,
    );
  }
  const trunkVisualStyleById = new Map<string, EdgeVisualStyle>();
  for (const [trunkId, ep] of trunkEndpointsById) {
    const bucket = trunkBuckets.get(trunkId);
    if (!bucket) continue;
    let verdict: TopologyEdge["verdict"];
    let datapath: TopologyEdge["datapath"];
    let blockedFlows = 0;
    let totalFlows = 0;
    let mitmFlows = 0;
    for (const e of bucket.edges) {
      verdict = mergeTag(verdict, e.verdict) as TopologyEdge["verdict"];
      datapath = mergeTag(datapath, e.datapath) as TopologyEdge["datapath"];
      blockedFlows += e.blocked_flows || 0;
      totalFlows += e.total_flows || 0;
      mitmFlows += e.mitm_flows || 0;
    }
    const style = classifyEdgeVisualStyle({
      id: trunkId,
      source: bucket.sourceId,
      target: bucket.targetId,
      verdict,
      datapath,
      active_flows: 0,
      total_flows: totalFlows,
      blocked_flows: blockedFlows,
      mitm_flows: mitmFlows,
      upload_bytes: 0,
      download_bytes: 0,
      upload_rate_bps: 0,
      download_rate_bps: 0,
    });
    trunkVisualStyleById.set(trunkId, style);
    if (ep.x2 <= ep.x1 + 32) continue;
    bumpGutterCounts(`${ep.srcCol}->${ep.dstCol}`, style, bucket.sourceId, bucket.targetId, ep.x1, ep.y1, ep.x2, ep.y2);
  }

  // Parallel same-gutter shared-stem channel separation (>= 12px horizontal stagger at fork/merge bends
  // so distinct parallel late-branching trunks never collide on top of one another in the same gutter!)
  const gutterStemJoinX = new Map<string, number>();
  const gutterUsedJoinXs = new Map<string, Array<{ joinX: number; stemY: number }>>();
  const allocateSeparatedJoinX = (
    gutterKey: string,
    stemKey: string,
    preferredJoinX: number,
    stemY: number,
    minX: number,
    maxX: number,
  ): number => {
    const existing = gutterStemJoinX.get(stemKey);
    if (existing !== undefined) return existing;
    const used = gutterUsedJoinXs.get(gutterKey) ?? [];
    const MIN_JOIN_SEP_X = 12;
    let candidate = Math.round(Math.max(minX, Math.min(maxX, preferredJoinX)));
    const collides = (x: number) => used.some(u => Math.abs(u.joinX - x) < MIN_JOIN_SEP_X);
    if (collides(candidate)) {
      for (let step = 1; step <= 6; step++) {
        const delta = step * MIN_JOIN_SEP_X;
        const left = candidate - delta;
        if (left >= minX && !collides(left)) {
          candidate = left;
          break;
        }
        const right = candidate + delta;
        if (right <= maxX && !collides(right)) {
          candidate = right;
          break;
        }
      }
    }
    used.push({ joinX: candidate, stemY });
    gutterUsedJoinXs.set(gutterKey, used);
    gutterStemJoinX.set(stemKey, candidate);
    return candidate;
  };

  const resolveStreamBundle = (
    gutterKey: string,
    style: EdgeVisualStyle,
    srcKey: string,
    dstKey: string,
    x1: number,
    y1: number,
    x2: number,
    y2: number,
    srcCenterY: number,
    dstCenterY: number,
    bundleOpts: { allowFanOut?: boolean; allowFanIn?: boolean } = {},
  ): StreamBundlePlan => {
    const dx = x2 - x1;
    if (dx < 54) return { mode: "single" };
    // High-aspect steep drops skip flat stems so the S-curve uses the full gutter width (smooth R_min >= 24px).
    if (Math.abs(y2 - y1) > 1.8 * dx) return { mode: "single" };
    const allowFanIn = bundleOpts.allowFanIn ?? true;
    const allowFanOut = bundleOpts.allowFanOut ?? true;
    const sk = `${gutterKey}|${style}|S:${srcKey}`;
    const tk = `${gutterKey}|${style}|T:${dstKey}`;
    const srcDeg = gutterSourceCounts.get(sk) ?? 1;
    const dstDeg = gutterTargetCounts.get(tk) ?? 1;
    if (allowFanIn && dstDeg >= 2 && (dstDeg >= srcDeg || !allowFanOut || srcDeg <= 1)) {
      // Late-stem fan-in: branches curve cleanly across ~32% near sources, then ride ONE unified
      // same-color shared stem for ~68% of the gutter straight into the shared target!
      const gutterStart = Math.max(x1, gutterFanInMaxSrcX.get(tk) ?? x1);
      const openSpan = Math.max(24, x2 - gutterStart);
      const maxDy = gutterFanInMaxDy.get(tk) ?? Math.abs(y2 - y1);
      const desiredCurve = Math.min(openSpan * 0.48, Math.max(openSpan * 0.32, maxDy * 0.28));
      const stemY = Math.round(dstCenterY);
      const stemKey = `stem:in:${gutterKey}:${style}:${dstKey}@${stemY}`;
      const minSafeJoin = Math.ceil(gutterStart + Math.min(40, openSpan * 0.28));
      const maxSafeJoin = Math.floor(x2 - Math.min(24, openSpan * 0.25));
      const mergeX = allocateSeparatedJoinX(
        gutterKey,
        stemKey,
        gutterStart + desiredCurve,
        dstCenterY,
        Math.min(minSafeJoin, maxSafeJoin),
        Math.max(minSafeJoin, maxSafeJoin),
      );
      return {
        mode: "fan_in",
        joinX: mergeX,
        stemKey,
        stemX1: mergeX,
        stemY1: dstCenterY,
        stemX2: x2,
        stemY2: dstCenterY,
      };
    }
    if (allowFanOut && srcDeg >= 2) {
      // Late-branching fan-out: same-color links stay unified along ONE shared horizontal stem
      // for ~68% of the gutter, forking smoothly via C1-continuous cubic Beziers near the terminal end!
      const gutterEnd = Math.min(x2, gutterFanOutMinDstX.get(sk) ?? x2);
      const openSpan = Math.max(24, gutterEnd - x1);
      const maxDy = gutterFanOutMaxDy.get(sk) ?? Math.abs(y2 - y1);
      const desiredCurve = Math.min(openSpan * 0.48, Math.max(openSpan * 0.32, maxDy * 0.28));
      const stemY = Math.round(srcCenterY);
      const stemKey = `stem:out:${gutterKey}:${style}:${srcKey}@${stemY}`;
      const minSafeJoin = Math.ceil(x1 + Math.min(24, openSpan * 0.25));
      const maxSafeJoin = Math.floor(gutterEnd - Math.min(40, openSpan * 0.28));
      const forkX = allocateSeparatedJoinX(
        gutterKey,
        stemKey,
        gutterEnd - desiredCurve,
        srcCenterY,
        Math.min(minSafeJoin, maxSafeJoin),
        Math.max(minSafeJoin, maxSafeJoin),
      );
      return {
        mode: "fan_out",
        joinX: forkX,
        stemKey,
        stemX1: x1,
        stemY1: srcCenterY,
        stemX2: forkX,
        stemY2: srcCenterY,
      };
    }
    return { mode: "single" };
  };

  interface SharedStemAccum {
    id: string;
    kind: "fan_in" | "fan_out";
    x1: number;
    y1: number;
    x2: number;
    y2: number;
    upRate: number;
    dnRate: number;
    upBytes: number;
    dnBytes: number;
    activeFlows: number;
    totalFlows: number;
    blockedFlows: number;
    mitmFlows: number;
    verdict?: TopologyEdge["verdict"];
    datapath?: TopologyEdge["datapath"];
    memberEdgeIds: string[];
    memberTrunkIds: string[];
  }
  const sharedStemMap = new Map<string, SharedStemAccum>();

  const recordSharedStem = (
    plan: StreamBundlePlan,
    stemSeg: CubicBezierSegment,
    metrics: {
      edgeId?: string;
      trunkId?: string;
      upRate: number;
      dnRate: number;
      upBytes: number;
      dnBytes: number;
      activeFlows: number;
      totalFlows: number;
      blockedFlows: number;
      mitmFlows: number;
      verdict?: TopologyEdge["verdict"];
      datapath?: TopologyEdge["datapath"];
    },
  ) => {
    if (!plan.stemKey || (plan.mode !== "fan_in" && plan.mode !== "fan_out")) return;
    const sx1 = Math.min(stemSeg.x1, stemSeg.x2);
    const sx2 = Math.max(stemSeg.x1, stemSeg.x2);
    const sy1 = stemSeg.y1;
    const sy2 = stemSeg.y2;
    let acc = sharedStemMap.get(plan.stemKey);
    if (!acc) {
      acc = {
        id: plan.stemKey,
        kind: plan.mode,
        x1: sx1,
        y1: sy1,
        x2: sx2,
        y2: sy2,
        upRate: 0,
        dnRate: 0,
        upBytes: 0,
        dnBytes: 0,
        activeFlows: 0,
        totalFlows: 0,
        blockedFlows: 0,
        mitmFlows: 0,
        memberEdgeIds: [],
        memberTrunkIds: [],
      };
      sharedStemMap.set(plan.stemKey, acc);
    } else {
      acc.x1 = Math.min(acc.x1, sx1);
      acc.x2 = Math.max(acc.x2, sx2);
    }
    acc.upRate += metrics.upRate;
    acc.dnRate += metrics.dnRate;
    acc.upBytes += metrics.upBytes;
    acc.dnBytes += metrics.dnBytes;
    acc.activeFlows += metrics.activeFlows;
    acc.totalFlows += metrics.totalFlows;
    acc.blockedFlows += metrics.blockedFlows;
    acc.mitmFlows += metrics.mitmFlows;
    acc.verdict = mergeTag(acc.verdict, metrics.verdict) as TopologyEdge["verdict"];
    acc.datapath = mergeTag(acc.datapath, metrics.datapath) as TopologyEdge["datapath"];
    if (metrics.edgeId) acc.memberEdgeIds.push(metrics.edgeId);
    if (metrics.trunkId) acc.memberTrunkIds.push(metrics.trunkId);
  };

  // Helper to materialize a single LayoutEdge with silky bundled Merge-Then-Fork S-curve geometry.
  // Bundled fan_out / fan_in edges anchor at the EXACT shared stemY (zero stepped seams!).
  const pendingEdgeBranchPath = new Map<string, string>();
  const pendingTrunkBranchPath = new Map<string, string>();
  const framesByNode = new Map<string, string[]>();
  for (const group of groups) {
    for (const node of group.nodeIds) {
      const frames = framesByNode.get(node);
      if (frames) frames.push(group.id);
      else framesByNode.set(node, [group.id]);
    }
  }

  const materializeLayoutEdge = (edge: TopologyEdge, isDirect: boolean): LayoutEdge | null => {
    const ep = directEndpointsById.get(edge.id);
    if (!ep) return null;
    const { sourceNode, targetNode, x1, x2, anchoredPort, edgePorts } = ep;
    let { y1, y2 } = ep;

    const colSpan = Math.abs(targetNode.colIndex - sourceNode.colIndex);
    const gutterKey = `${sourceNode.colIndex}->${targetNode.colIndex}`;
    const bundlePlan = isDirect
      ? resolveStreamBundle(
          gutterKey,
          classifyEdgeVisualStyle(edge),
          edge.source,
          edge.target,
          x1,
          y1,
          x2,
          y2,
          sourceNode.outPort.y,
          anchoredPort ? y2 : targetNode.inPort.y,
          { allowFanOut: true, allowFanIn: !anchoredPort },
        )
      : { mode: "single" as const };

    if (isDirect && bundlePlan.mode === "fan_out") {
      y1 = sourceNode.outPort.y;
    } else if (isDirect && bundlePlan.mode === "fan_in" && !anchoredPort) {
      y2 = targetNode.inPort.y;
    }

    let geom: HubbleEdgeGeometry;
    // Resting direct edges (`isDirect`) route cleanly around resting cards/frames.
    // Trunked spotlight-only edges (`!isDirect`) render strictly in the elevated spotlight layer over ~12% dimmed
    // background cards, so they ALWAYS use a direct, smooth single cubic Bezier curve (zero 90° crack-snaking!).
    if (isDirect) {
      const excludeIds = new Set([sourceNode.node.id, targetNode.node.id]);
      const excludeFrameIds = new Set([
        ...(framesByNode.get(sourceNode.node.id) ?? []),
        ...(framesByNode.get(targetNode.node.id) ?? []),
      ]);
      geom = buildStreamPath(x1, y1, x2, y2, bundlePlan, excludeIds, excludeFrameIds);
    } else {
      geom = buildStreamPath(x1, y1, x2, y2, bundlePlan);
    }

    const policyLabels = mergedPolicyLabels.get(edge.id);
    const rules = mergeStringLists(edge.rules, policyLabels);
    const upRate = edge.upload_rate_bps || 0;
    const dnRate = edge.download_rate_bps || 0;
    const upBytes = edge.upload_bytes || 0;
    const dnBytes = edge.download_bytes || 0;

    if (isDirect && geom.bundleMode && geom.bundleMode !== "single" && geom.segments.length >= 2) {
      const stemSeg = geom.bundleMode === "fan_out" ? geom.segments[0]! : geom.segments[1]!;
      const branchSeg = geom.bundleMode === "fan_out" ? geom.segments[1]! : geom.segments[0]!;
      pendingEdgeBranchPath.set(edge.id, segmentsToSvgPath([branchSeg]));
      recordSharedStem(bundlePlan, stemSeg, {
        edgeId: edge.id,
        upRate,
        dnRate,
        upBytes,
        dnBytes,
        activeFlows: edge.active_flows || 0,
        totalFlows: edge.total_flows || 0,
        blockedFlows: edge.blocked_flows || 0,
        mitmFlows: edge.mitm_flows || 0,
        verdict: edge.verdict,
        datapath: edge.datapath,
      });
    }

    return {
      edge,
      sourceNode,
      targetNode,
      x1,
      y1,
      cx1: geom.cx1,
      cy1: geom.cy1,
      cx2: geom.cx2,
      cy2: geom.cy2,
      x2,
      y2,
      segments: geom.segments,
      centerPath: geom.centerPath,
      midpoint: geom.midpoint,
      mainSegmentIndex: geom.mainSegmentIndex,
      laneX: geom.laneX,
      thickness: computeEdgeThickness(upRate + dnRate, upBytes + dnBytes, edge.active_flows || 0, maxTotalMetric),
      totalRateBps: upRate + dnRate,
      totalBytes: upBytes + dnBytes,
      hasUpload: upRate > 0 || upBytes > 0,
      hasDownload: dnRate > 0 || dnBytes > 0,
      semantic: classifyEdgeSemantic(edge),
      ...(anchoredPort ? { anchoredPort } : {}),
      ...(edgePorts ? { ports: edgePorts } : {}),
      ...(policyLabels?.length ? { policyLabels } : {}),
      ...(rules?.length ? { rules } : {}),
    };
  };

  const layoutEdges: LayoutEdge[] = [];
  const edgeById = new Map<string, LayoutEdge>();
  const logicalEdges: LayoutEdge[] = [];
  const logicalEdgeById = new Map<string, LayoutEdge>();

  for (const edge of activeEdges) {
    const isDirect = directEdgeIdSet.has(edge.id);
    const materialized = materializeLayoutEdge(edge, isDirect);
    if (!materialized) continue;
    logicalEdges.push(materialized);
    logicalEdgeById.set(edge.id, materialized);
    if (isDirect) {
      layoutEdges.push(materialized);
      edgeById.set(edge.id, materialized);
    }
  }

  const trunks: LayoutTrunk[] = [];
  const trunkById = new Map<string, LayoutTrunk>();
  let maxTrunkMetric = maxTotalMetric;
  for (const bucket of trunkBuckets.values()) {
    let upR = 0;
    let dnR = 0;
    let upB = 0;
    let dnB = 0;
    let act = 0;
    for (const e of bucket.edges) {
      upR += e.upload_rate_bps || 0;
      dnR += e.download_rate_bps || 0;
      upB += e.upload_bytes || 0;
      dnB += e.download_bytes || 0;
      act += e.active_flows || 0;
    }
    const m = Math.log1p((upR + dnR) * 2 + (upB + dnB) / 64 + act * 256);
    if (m > maxTrunkMetric) maxTrunkMetric = m;
  }

  for (const bucket of trunkBuckets.values()) {
    const ep = trunkEndpointsById.get(bucket.id);
    const hubNode = bucket.kind === "zone_to_zone" ? undefined : nodeById.get(bucket.hubNodeId);
    if (!ep || (bucket.kind !== "zone_to_zone" && !hubNode)) continue;

    let upRate = 0;
    let dnRate = 0;
    let upBytes = 0;
    let dnBytes = 0;
    let activeFlows = 0;
    let totalFlows = 0;
    let blockedFlows = 0;
    let mitmFlows = 0;
    let verdict: TopologyEdge["verdict"];
    let datapath: TopologyEdge["datapath"];
    let ports: TopologyPort[] | undefined;
    let rules: string[] | undefined;

    for (const e of bucket.edges) {
      upRate += e.upload_rate_bps || 0;
      dnRate += e.download_rate_bps || 0;
      upBytes += e.upload_bytes || 0;
      dnBytes += e.download_bytes || 0;
      activeFlows += e.active_flows || 0;
      totalFlows += e.total_flows || 0;
      blockedFlows += e.blocked_flows || 0;
      mitmFlows += e.mitm_flows || 0;
      verdict = mergeTag(verdict, e.verdict) as TopologyEdge["verdict"];
      datapath = mergeTag(datapath, e.datapath) as TopologyEdge["datapath"];
      ports = mergePorts(ports, e.ports);
      rules = mergeStringLists(rules, mergeStringLists(e.rules, mergedPolicyLabels.get(e.id)));
    }

    const { x1, x2 } = ep;
    let { y1, y2 } = ep;
    const gutterKey = `${ep.srcCol}->${ep.dstCol}`;
    const trunkBundle = resolveStreamBundle(
      gutterKey,
      trunkVisualStyleById.get(bucket.id) ?? "mixed",
      bucket.sourceId,
      bucket.targetId,
      x1,
      y1,
      x2,
      y2,
      bucket.kind === "hub_to_cluster" && hubNode ? hubNode.outPort.y : y1,
      bucket.kind === "zone_to_hub" && hubNode ? hubNode.inPort.y : y2,
      // Frame-border spread ports (`zone_to_hub` fan_out, `hub_to_cluster` fan_in, `zone_to_zone` both)
      // have distinct Ys and must NEVER collapse into a single shared stem (prevents disconnected mid-air trunk gaps!).
      { allowFanOut: bucket.kind === "hub_to_cluster", allowFanIn: bucket.kind === "zone_to_hub" },
    );
    if (trunkBundle.mode === "fan_out" && bucket.kind === "hub_to_cluster" && hubNode) {
      y1 = hubNode.outPort.y;
    } else if (trunkBundle.mode === "fan_in" && bucket.kind === "zone_to_hub" && hubNode) {
      y2 = hubNode.inPort.y;
    }
    const excludeIds = new Set<string>(
      bucket.kind === "zone_to_zone" ? [...bucket.memberNodeIds] : [bucket.hubNodeId, ...bucket.memberNodeIds],
    );
    const excludeFrameIds = new Set<string>([bucket.sourceId, bucket.targetId]);
    const geom = buildStreamPath(x1, y1, x2, y2, trunkBundle, excludeIds, excludeFrameIds);

    if (geom.bundleMode && geom.bundleMode !== "single" && geom.segments.length >= 2) {
      const stemSeg = geom.bundleMode === "fan_out" ? geom.segments[0]! : geom.segments[1]!;
      const branchSeg = geom.bundleMode === "fan_out" ? geom.segments[1]! : geom.segments[0]!;
      pendingTrunkBranchPath.set(bucket.id, segmentsToSvgPath([branchSeg]));
      recordSharedStem(trunkBundle, stemSeg, {
        trunkId: bucket.id,
        upRate,
        dnRate,
        upBytes,
        dnBytes,
        activeFlows,
        totalFlows,
        blockedFlows,
        mitmFlows,
        verdict,
        datapath,
      });
    }

    const synthEdge: TopologyEdge = {
      id: bucket.id,
      source: bucket.sourceId,
      target: bucket.targetId,
      verdict,
      datapath,
      active_flows: activeFlows,
      total_flows: totalFlows,
      blocked_flows: blockedFlows,
      mitm_flows: mitmFlows,
      upload_bytes: upBytes,
      download_bytes: dnBytes,
      upload_rate_bps: upRate,
      download_rate_bps: dnRate,
      ports,
      rules,
    };
    const rawThickness = computeEdgeThickness(upRate + dnRate, upBytes + dnBytes, activeFlows, maxTrunkMetric);
    const thickness = Number(Math.min(10, Math.max(2.5, rawThickness + 0.5)).toFixed(2));
    const regularMemberCount = [...bucket.memberNodeIds].filter(id => nodeById.get(id)?.node.kind !== "collapsed").length;

    const trunk: LayoutTrunk = {
      id: bucket.id,
      kind: bucket.kind,
      sourceId: bucket.sourceId,
      targetId: bucket.targetId,
      sourceLabel: bucket.sourceLabel,
      targetLabel: bucket.targetLabel,
      hubNodeId: bucket.hubNodeId,
      memberNodeIds: [...bucket.memberNodeIds],
      memberEdgeIds: bucket.edges.map(e => e.id),
      x1,
      y1,
      cx1: geom.cx1,
      cy1: geom.cy1,
      cx2: geom.cx2,
      cy2: geom.cy2,
      x2,
      y2,
      segments: geom.segments,
      centerPath: geom.centerPath,
      midpoint: geom.midpoint,
      mainSegmentIndex: geom.mainSegmentIndex,
      laneX: geom.laneX,
      thickness,
      totalRateBps: upRate + dnRate,
      totalBytes: upBytes + dnBytes,
      uploadRateBps: upRate,
      downloadRateBps: dnRate,
      uploadBytes: upBytes,
      downloadBytes: dnBytes,
      activeFlows,
      totalFlows,
      blockedFlows,
      mitmFlows,
      hasUpload: upRate > 0 || upBytes > 0,
      hasDownload: dnRate > 0 || dnBytes > 0,
      verdict,
      datapath,
      semantic: classifyEdgeSemantic(synthEdge),
      visualStyle: classifyEdgeVisualStyle(synthEdge),
      ...(ports?.length ? { ports } : {}),
      ...(rules?.length ? { rules } : {}),
      summaryPill: formatTrunkSummaryPill(ports, upRate, dnRate, upBytes + dnBytes, Math.max(1, regularMemberCount), activeFlows),
    };
    trunks.push(trunk);
    trunkById.set(trunk.id, trunk);
  }

  // Materialize unified Sankey-weighted shared stems where >= 2 bundled streams merge or fork.
  const sharedStems: LayoutSharedStem[] = [];
  for (const acc of sharedStemMap.values()) {
    const count = acc.memberEdgeIds.length + acc.memberTrunkIds.length;
    if (count < 2 || Math.abs(acc.x2 - acc.x1) < 10) continue;
    const synthEdge: TopologyEdge = {
      id: acc.id,
      source: acc.id,
      target: acc.id,
      verdict: acc.verdict,
      datapath: acc.datapath,
      active_flows: acc.activeFlows,
      total_flows: acc.totalFlows,
      blocked_flows: acc.blockedFlows,
      mitm_flows: acc.mitmFlows,
      upload_bytes: acc.upBytes,
      download_bytes: acc.dnBytes,
      upload_rate_bps: acc.upRate,
      download_rate_bps: acc.dnRate,
    };
    const rawT = computeEdgeThickness(acc.upRate + acc.dnRate, acc.upBytes + acc.dnBytes, acc.activeFlows, maxTrunkMetric);
    sharedStems.push({
      id: acc.id,
      kind: acc.kind,
      x1: acc.x1,
      y1: acc.y1,
      x2: acc.x2,
      y2: acc.y2,
      thickness: Number(Math.min(11, Math.max(3.2, rawT + 1.1)).toFixed(2)),
      semantic: classifyEdgeSemantic(synthEdge),
      visualStyle: classifyEdgeVisualStyle(synthEdge),
      memberEdgeIds: acc.memberEdgeIds,
      memberTrunkIds: acc.memberTrunkIds,
    });
    // Attach branch-only resting paths ONLY for connectors belonging to a materialized shared stem
    // so the shared stem is drawn ONCE without alpha double-stacking!
    for (const eid of acc.memberEdgeIds) {
      const bp = pendingEdgeBranchPath.get(eid);
      const le = edgeById.get(eid);
      if (bp && le) le.branchPath = bp;
    }
    for (const tid of acc.memberTrunkIds) {
      const bp = pendingTrunkBranchPath.get(tid);
      const lt = trunkById.get(tid);
      if (bp && lt) lt.branchPath = bp;
    }
  }

  // Ensure every resting arrowhead sits cleanly outside ALL node cards (+10px) and never stacks onto sibling arrowheads!
  const placedArrowCenters: Point2D[] = [];
  const restingConnectors: Array<{
    id: string;
    target: LayoutEdge | LayoutTrunk;
    isBidirectional: boolean;
    arrowOffsetPx: number;
  }> = [
    ...trunks.map(t => ({
      id: t.id,
      target: t,
      isBidirectional: t.hasUpload && t.hasDownload && t.visualStyle !== "block",
      arrowOffsetPx: 9.2,
    })),
    ...layoutEdges.map(e => ({
      id: e.edge.id,
      target: e,
      isBidirectional: e.hasUpload && e.hasDownload && classifyEdgeVisualStyle(e.edge) !== "block",
      arrowOffsetPx: 8.2,
    })),
  ].sort((a, b) => a.id.localeCompare(b.id));
  let arrowsKey: string | undefined;
  if (cache) {
    let ah = 2166136261;
    ah = hashMixNum(ah, restingConnectors.length);
    for (const conn of restingConnectors) {
      ah = hashMixStr(ah, conn.id);
      ah = hashMixNum(ah, conn.isBidirectional ? 1 : 0);
      ah = hashMixStr(ah, conn.target.centerPath);
      ah = hashMixNum(ah, conn.target.mainSegmentIndex);
    }
    arrowsKey = `${restingConnectors.length}:${(ah >>> 0).toString(36)}`;
  }
  const cachedArrows = cache && cache.obstacles === obstacles && cache.arrowsKey === arrowsKey
    ? cache.arrows
    : undefined;

  const arrowHitsCard = (pts: readonly Point2D[], margin: number): boolean => {
    for (const pt of pts) {
      for (const card of layoutNodes) {
        if (
          pt.x > card.x - margin &&
          pt.x < card.x + card.width + margin &&
          pt.y > card.y - margin &&
          pt.y < card.y + card.height + margin
        ) {
          return true;
        }
      }
    }
    return false;
  };

  const minDistToPlacedArrows = (pts: readonly Point2D[]): number => {
    if (!placedArrowCenters.length) return Number.POSITIVE_INFINITY;
    let best = Number.POSITIVE_INFINITY;
    for (const pt of pts) {
      for (const other of placedArrowCenters) {
        const d = Math.hypot(pt.x - other.x, pt.y - other.y);
        if (d < best) best = d;
      }
    }
    return best;
  };

  const evalArrowPointsAt = (
    seg: CubicBezierSegment,
    t: number,
    isBidirectional: boolean,
    offsetPx: number,
  ): { mid: EdgeMidpoint; points: Point2D[] } => {
    const mid = computeSegmentMidpoint(seg, t);
    if (!isBidirectional) return { mid, points: [mid] };
    const center = cubicBezierPoint(seg.x1, seg.y1, seg.cx1, seg.cy1, seg.cx2, seg.cy2, seg.x2, seg.y2, t);
    const speed = Math.hypot(center.dx, center.dy);
    const denom = speed > 1 ? speed : approxSegmentLength(seg);
    const dt = denom > 1 ? Math.max(-0.34, Math.min(0.34, offsetPx / denom)) : 0;
    const fwd = computeSegmentMidpoint(seg, Math.max(0.06, Math.min(0.94, t + dt)));
    const bwd = computeSegmentMidpoint(seg, Math.max(0.06, Math.min(0.94, t - dt)));
    return { mid, points: [mid, fwd, bwd] };
  };

  const primaryTCandidates = [0.5, 0.42, 0.58, 0.34, 0.66, 0.26, 0.74, 0.18, 0.82, 0.12, 0.88];
  const secondaryTCandidates = [0.5, 0.36, 0.64, 0.24, 0.76];
  const ARROW_CARD_CLEAR_STRICT = 15;
  const ARROW_CARD_CLEAR_MIN = 11;
  const MIN_ARROW_STACK_DIST = 24;

  for (const conn of restingConnectors) {
    const { target, isBidirectional, arrowOffsetPx } = conn;
    if (!target.segments.length) continue;
    if (cachedArrows) {
      Object.assign(target, cachedArrows.get(conn.id));
      continue;
    }

    const segIndices: number[] = [target.mainSegmentIndex];
    const otherSegs = target.segments
      .map((seg, idx) => ({ idx, len: approxSegmentLength(seg) }))
      .filter(it => it.idx !== target.mainSegmentIndex && it.len >= 22)
      .sort((a, b) => b.len - a.len);
    for (const o of otherSegs) segIndices.push(o.idx);

    let chosen: { segIdx: number; t: number; mid: EdgeMidpoint; points: Point2D[] } | null = null;
    let bestStrictCardOnly: { segIdx: number; t: number; mid: EdgeMidpoint; points: Point2D[]; spacing: number } | null = null;
    let bestMinCardOnly: { segIdx: number; t: number; mid: EdgeMidpoint; points: Point2D[]; spacing: number } | null = null;

    outer: for (const segIdx of segIndices) {
      const seg = target.segments[segIdx];
      if (!seg) continue;
      const tList = segIdx === target.mainSegmentIndex ? primaryTCandidates : secondaryTCandidates;
      for (const t of tList) {
        const { mid, points } = evalArrowPointsAt(seg, t, isBidirectional, arrowOffsetPx);
        const clearStrict = !arrowHitsCard(points, ARROW_CARD_CLEAR_STRICT);
        const spacing = minDistToPlacedArrows(points);
        if (clearStrict && spacing >= MIN_ARROW_STACK_DIST) {
          chosen = { segIdx, t, mid, points };
          break outer;
        }
        if (clearStrict) {
          if (!bestStrictCardOnly || spacing > bestStrictCardOnly.spacing) {
            bestStrictCardOnly = { segIdx, t, mid, points, spacing };
          }
        } else if (!arrowHitsCard(points, ARROW_CARD_CLEAR_MIN)) {
          if (!bestMinCardOnly || spacing > bestMinCardOnly.spacing) {
            bestMinCardOnly = { segIdx, t, mid, points, spacing };
          }
        }
      }
    }

    const picked = chosen ?? bestStrictCardOnly ?? bestMinCardOnly;
    if (picked) {
      target.mainSegmentIndex = picked.segIdx;
      target.arrowT = picked.t;
      target.midpoint = picked.mid;
      for (const pt of picked.points) placedArrowCenters.push(pt);
    } else {
      placedArrowCenters.push(target.midpoint);
    }
  }
  if (cache) {
    cache.obstacles = obstacles;
    cache.paths = paths;
    cache.arrowsKey = arrowsKey;
    cache.arrows = cachedArrows ?? new Map(restingConnectors.map(({ id, target }) => [id, {
      mainSegmentIndex: target.mainSegmentIndex,
      arrowT: target.arrowT,
      midpoint: target.midpoint,
    }]));
  }

  // Compute exact overall bounds from nodes, zone frames, and rerouted corridor connectors with compact margin.
  let minBoundX = Infinity, minBoundY = Infinity;
  let maxBoundX = 0, maxBoundY = 0;
  for (const box of [...layoutNodes, ...groups]) {
    minBoundX = Math.min(minBoundX, box.x);
    minBoundY = Math.min(minBoundY, box.y);
    maxBoundX = Math.max(maxBoundX, box.x + box.width);
    maxBoundY = Math.max(maxBoundY, box.y + box.height);
  }
  for (const conn of [...trunks, ...layoutEdges]) {
    for (const seg of conn.segments) {
      minBoundX = Math.min(minBoundX, seg.x1, seg.x2, seg.cx1, seg.cx2);
      minBoundY = Math.min(minBoundY, seg.y1, seg.y2, seg.cy1, seg.cy2);
      maxBoundX = Math.max(maxBoundX, seg.x1, seg.x2, seg.cx1, seg.cx2);
      maxBoundY = Math.max(maxBoundY, seg.y1, seg.y2, seg.cy1, seg.cy2);
    }
  }
  const totalWidth = Math.max(600, Math.round(maxBoundX + paddingX));
  const totalHeight = Math.max(320, Math.round(maxBoundY + paddingY + 12));

  if (options.placementCache && !dragAnchors) {
    prunePlacementCache(options.placementCache, new Set(groups.map(g => g.id)));
  }

  return {
    showPolicy,
    destGroupBy,
    rowGap,
    activeColumns,
    columnWidths: colWidths,
    localDomainSuffix,
    groups,
    nodes: layoutNodes,
    edges: layoutEdges,
    trunks,
    sharedStems,
    logicalEdges,
    nodeById,
    edgeById,
    trunkById,
    logicalEdgeById,
    columns,
    gridCols: activeColumns.length + Math.max(0, srcCols - 1) + Math.max(0, maxDstSubCols - 1),
    occupied: { x: minBoundX, y: minBoundY, width: maxBoundX - minBoundX, height: maxBoundY - minBoundY },
    bounds: { width: totalWidth, height: totalHeight },
  };
}
