import type { Point2D, CubicBezierSegment, EdgeMidpoint, HubbleEdgeGeometry, LayoutEdge } from "./topology-layout-model.ts";

function fmtNum(n: number): string {
  return Number(n.toFixed(1)).toString();
}

export function segmentsToSvgPath(segments: readonly CubicBezierSegment[]): string {
  if (!segments.length) return "";
  const first = segments[0]!;
  let d = `M ${fmtNum(first.x1)} ${fmtNum(first.y1)}`;
  for (const s of segments) {
    const isLine =
      Math.abs(s.cx1 - s.x1) < 0.05 &&
      Math.abs(s.cy1 - s.y1) < 0.05 &&
      Math.abs(s.cx2 - s.x2) < 0.05 &&
      Math.abs(s.cy2 - s.y2) < 0.05;
    if (isLine) {
      d += ` L ${fmtNum(s.x2)} ${fmtNum(s.y2)}`;
    } else {
      d += ` C ${fmtNum(s.cx1)} ${fmtNum(s.cy1)}, ${fmtNum(s.cx2)} ${fmtNum(s.cy2)}, ${fmtNum(s.x2)} ${fmtNum(s.y2)}`;
    }
  }
  return d;
}

export function approxSegmentLength(s: CubicBezierSegment): number {
  const chord = Math.hypot(s.x2 - s.x1, s.y2 - s.y1);
  const ctrl =
    Math.hypot(s.cx1 - s.x1, s.cy1 - s.y1) +
    Math.hypot(s.cx2 - s.cx1, s.cy2 - s.cy1) +
    Math.hypot(s.x2 - s.cx2, s.y2 - s.cy2);
  return Math.max(1e-3, (chord + ctrl) * 0.5);
}

// Motion-path distances are measured along the whole link. Preserve the main
// segment and Bézier parameter chosen by arrow collision avoidance.
export function edgeArrowFraction(edge: Pick<LayoutEdge, "segments" | "mainSegmentIndex" | "arrowT">): number {
  let total = 0;
  let anchor = 0;
  for (const [index, seg] of edge.segments.entries()) {
    let previous: Point2D = { x: seg.x1, y: seg.y1 };
    const t = edge.arrowT ?? 0.5;
    for (let step = 1; step <= 12; step++) {
      const point = cubicBezierPoint(seg.x1, seg.y1, seg.cx1, seg.cy1, seg.cx2, seg.cy2, seg.x2, seg.y2, step / 12);
      const length = Math.hypot(point.x - previous.x, point.y - previous.y);
      if (index < edge.mainSegmentIndex) anchor += length;
      else if (index === edge.mainSegmentIndex) anchor += length * Math.max(0, Math.min(1, t * 12 - step + 1));
      total += length;
      previous = point;
    }
  }
  return total ? anchor / total : 0.5;
}

/** Evaluate point & tangent along a multi-segment cubic Bezier chain using arc-length-weighted parameterization. */
export function evaluateSegmentsPoint(
  segments: readonly CubicBezierSegment[],
  t: number,
): { x: number; y: number; dx: number; dy: number } {
  if (segments.length === 1) {
    const s = segments[0]!;
    return cubicBezierPoint(s.x1, s.y1, s.cx1, s.cy1, s.cx2, s.cy2, s.x2, s.y2, Math.max(0, Math.min(1, t)));
  }
  const clamped = Math.max(0, Math.min(1, t));
  let totalLen = 0;
  const lengths = segments.map(s => {
    const l = approxSegmentLength(s);
    totalLen += l;
    return l;
  });
  let target = clamped * totalLen;
  for (let i = 0; i < segments.length; i++) {
    const len = lengths[i]!;
    const seg = segments[i]!;
    if (target <= len || i === segments.length - 1) {
      const localT = len > 0 ? Math.max(0, Math.min(1, target / len)) : 0;
      const pt = cubicBezierPoint(seg.x1, seg.y1, seg.cx1, seg.cy1, seg.cx2, seg.cy2, seg.x2, seg.y2, localT);
      if (Math.hypot(pt.dx, pt.dy) < 1e-4) {
        return { x: pt.x, y: pt.y, dx: seg.x2 - seg.x1, dy: seg.y2 - seg.y1 };
      }
      return pt;
    }
    target -= len;
  }
  const last = segments[segments.length - 1]!;
  return cubicBezierPoint(last.x1, last.y1, last.cx1, last.cy1, last.cx2, last.cy2, last.x2, last.y2, 1);
}

function makeLinearSegment(x1: number, y1: number, x2: number, y2: number): CubicBezierSegment {
  return { x1, y1, cx1: x1, cy1: y1, cx2: x2, cy2: y2, x2, y2 };
}

export function computeSegmentMidpoint(seg: CubicBezierSegment, t = 0.5): EdgeMidpoint {
  const pt = cubicBezierPoint(seg.x1, seg.y1, seg.cx1, seg.cy1, seg.cx2, seg.cy2, seg.x2, seg.y2, t);
  const dx = Math.hypot(pt.dx, pt.dy) < 1e-4 ? seg.x2 - seg.x1 : pt.dx;
  const dy = Math.hypot(pt.dx, pt.dy) < 1e-4 ? seg.y2 - seg.y1 : pt.dy;
  return { x: pt.x, y: pt.y, angleRad: Math.atan2(dy, dx) };
}

/**
 * Evaluate a point & tangent offset by `deltaPx` along the main curve segment around `t = 0.5`
 * so paired bidirectional arrowheads sit dead-center on curved Hubble connectors.
 */
export function evaluateEdgeArrowPoint(
  edge: Pick<LayoutEdge, "segments" | "mainSegmentIndex" | "midpoint" | "arrowT">,
  offsetPx: number,
): EdgeMidpoint {
  const seg = edge.segments[edge.mainSegmentIndex] ?? edge.segments[0];
  if (!seg) return edge.midpoint;
  const baseT = edge.arrowT ?? 0.5;
  const center = cubicBezierPoint(seg.x1, seg.y1, seg.cx1, seg.cy1, seg.cx2, seg.cy2, seg.x2, seg.y2, baseT);
  const speed = Math.hypot(center.dx, center.dy);
  const denom = speed > 1 ? speed : approxSegmentLength(seg);
  const dt = denom > 1 ? Math.max(-0.34, Math.min(0.34, offsetPx / denom)) : 0;
  return computeSegmentMidpoint(seg, Math.max(0.06, Math.min(0.94, baseT + dt)));
}

const QUARTER_CIRCLE_KAPPA = 0.55228475;

/**
 * Build an orthogonal rounded Manhattan bus path (`M -> L -> rounded 90° corner -> L -> rounded 90° corner -> L`)
 * through a deterministic vertical bus lane `laneX` (zero steep diagonal bezier X crossings).
 */
export function buildOrthogonalBusPath(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  laneX?: number,
  cornerRadius = 12,
): HubbleEdgeGeometry {
  const dxRaw = x2 - x1;
  const dyRaw = y2 - y1;
  const absDx = Math.abs(dxRaw);
  const absDy = Math.abs(dyRaw);

  if (absDy < 2 || absDx < 6) {
    const seg = makeLinearSegment(x1, y1, x2, y2);
    const segments = [seg];
    return {
      centerPath: segmentsToSvgPath(segments),
      segments,
      midpoint: computeSegmentMidpoint(seg, 0.5),
      mainSegmentIndex: 0,
      laneX: (x1 + x2) / 2,
      cx1: x1,
      cy1: y1,
      cx2: x2,
      cy2: y2,
    };
  }

  const dirX = dxRaw >= 0 ? 1 : -1;
  const dirY = dyRaw >= 0 ? 1 : -1;
  const minStub = Math.min(18, absDx * 0.22);
  const defaultLane = (x1 + x2) / 2;
  const rawLane = laneX !== undefined && Number.isFinite(laneX) ? laneX : defaultLane;
  const loX = Math.min(x1, x2) + minStub;
  const hiX = Math.max(x1, x2) - minStub;
  const lx = hiX >= loX ? Math.max(loX, Math.min(hiX, rawLane)) : defaultLane;

  const arm1Len = Math.abs(lx - x1);
  const arm2Len = Math.abs(x2 - lx);
  const r = Math.max(
    1.5,
    Math.min(cornerRadius, absDy / 2, Math.max(1.5, arm1Len - 1), Math.max(1.5, arm2Len - 1)),
  );
  const kr = r * QUARTER_CIRCLE_KAPPA;

  const c1StartX = lx - dirX * r;
  const c1EndY = y1 + dirY * r;
  const c2StartY = y2 - dirY * r;
  const c2EndX = lx + dirX * r;

  const segs: CubicBezierSegment[] = [];
  // 1. Horizontal stub-out
  if (Math.abs(c1StartX - x1) > 0.2) {
    segs.push(makeLinearSegment(x1, y1, c1StartX, y1));
  }
  const arm1Idx = segs.length > 0 ? 0 : -1;

  // 2. Corner 1: horizontal -> vertical
  segs.push({
    x1: c1StartX,
    y1,
    cx1: c1StartX + dirX * kr,
    cy1: y1,
    cx2: lx,
    cy2: c1EndY - dirY * kr,
    x2: lx,
    y2: c1EndY,
  });

  // 3. Vertical bus spine
  if (Math.abs(c2StartY - c1EndY) > 0.2) {
    segs.push(makeLinearSegment(lx, c1EndY, lx, c2StartY));
  }

  // 4. Corner 2: vertical -> horizontal
  segs.push({
    x1: lx,
    y1: c2StartY,
    cx1: lx,
    cy1: c2StartY + dirY * kr,
    cx2: c2EndX - dirX * kr,
    cy2: y2,
    x2: c2EndX,
    y2,
  });

  // 5. Horizontal stub-in
  let arm2Idx = -1;
  if (Math.abs(x2 - c2EndX) > 0.2) {
    arm2Idx = segs.length;
    segs.push(makeLinearSegment(c2EndX, y2, x2, y2));
  }

  // Place midpoint & arrowheads on the longer horizontal arm so arrows sit horizontally & clear of vertical bus lanes.
  let mainSegmentIndex: number;
  if (arm1Idx >= 0 && arm2Idx >= 0) {
    mainSegmentIndex = arm2Len >= arm1Len ? arm2Idx : arm1Idx;
  } else if (arm2Idx >= 0) {
    mainSegmentIndex = arm2Idx;
  } else if (arm1Idx >= 0) {
    mainSegmentIndex = arm1Idx;
  } else {
    mainSegmentIndex = Math.floor(segs.length / 2);
  }

  const mainSeg = segs[mainSegmentIndex]!;
  return {
    centerPath: segmentsToSvgPath(segs),
    segments: segs,
    midpoint: computeSegmentMidpoint(mainSeg, 0.5),
    mainSegmentIndex,
    laneX: lx,
    cx1: lx,
    cy1: y1,
    cx2: lx,
    cy2: y2,
  };
}

/**
 * Build a multi-column orthogonal rounded corridor path:
 * `(x1, y1) -> lane1X -> corridorY -> lane2X -> (x2, y2)` with smooth rounded corners (`r = 12px`).
 */
export function buildOrthogonalCorridorPath(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  lane1X: number,
  lane2X: number,
  corridorY: number,
  cornerRadius = 12,
): HubbleEdgeGeometry {
  const pts: Point2D[] = [
    { x: x1, y: y1 },
    { x: lane1X, y: y1 },
    { x: lane1X, y: corridorY },
    { x: lane2X, y: corridorY },
    { x: lane2X, y: y2 },
    { x: x2, y: y2 },
  ];
  // Remove consecutive duplicate points.
  const clean: Point2D[] = [];
  for (const p of pts) {
    const prev = clean[clean.length - 1];
    if (!prev || Math.hypot(p.x - prev.x, p.y - prev.y) > 0.5) {
      clean.push(p);
    }
  }
  if (clean.length <= 2) {
    return buildOrthogonalBusPath(x1, y1, x2, y2, (lane1X + lane2X) / 2, cornerRadius);
  }

  const segs: CubicBezierSegment[] = [];
  let cursor = clean[0]!;
  let corridorSegIndex = -1;
  let longestHorizIdx = 0;
  let longestHorizLen = -1;

  for (let i = 1; i < clean.length - 1; i++) {
    const prev = clean[i - 1]!;
    const curr = clean[i]!;
    const next = clean[i + 1]!;
    const v1x = curr.x - prev.x;
    const v1y = curr.y - prev.y;
    const v2x = next.x - curr.x;
    const v2y = next.y - curr.y;
    const len1 = Math.hypot(v1x, v1y);
    const len2 = Math.hypot(v2x, v2y);
    if (len1 < 0.5 || len2 < 0.5) continue;

    const u1x = v1x / len1;
    const u1y = v1y / len1;
    const u2x = v2x / len2;
    const u2y = v2y / len2;

    // Collinear check
    if (Math.abs(u1x * u2y - u1y * u2x) < 1e-3) {
      continue;
    }

    const r = Math.min(cornerRadius, len1 * 0.45, len2 * 0.45);
    const turnStart: Point2D = { x: curr.x - u1x * r, y: curr.y - u1y * r };
    const turnEnd: Point2D = { x: curr.x + u2x * r, y: curr.y + u2y * r };

    if (Math.hypot(turnStart.x - cursor.x, turnStart.y - cursor.y) > 0.2) {
      const seg = makeLinearSegment(cursor.x, cursor.y, turnStart.x, turnStart.y);
      const idx = segs.length;
      segs.push(seg);
      if (Math.abs(seg.y2 - seg.y1) < 0.5) {
        const hLen = Math.abs(seg.x2 - seg.x1);
        if (Math.abs(seg.y1 - corridorY) < 1 && hLen > 12) corridorSegIndex = idx;
        if (hLen > longestHorizLen) {
          longestHorizLen = hLen;
          longestHorizIdx = idx;
        }
      }
    }

    const kr = r * QUARTER_CIRCLE_KAPPA;
    segs.push({
      x1: turnStart.x,
      y1: turnStart.y,
      cx1: turnStart.x + u1x * kr,
      cy1: turnStart.y + u1y * kr,
      cx2: turnEnd.x - u2x * kr,
      cy2: turnEnd.y - u2y * kr,
      x2: turnEnd.x,
      y2: turnEnd.y,
    });
    cursor = turnEnd;
  }

  const last = clean[clean.length - 1]!;
  if (Math.hypot(last.x - cursor.x, last.y - cursor.y) > 0.2) {
    const seg = makeLinearSegment(cursor.x, cursor.y, last.x, last.y);
    const idx = segs.length;
    segs.push(seg);
    if (Math.abs(seg.y2 - seg.y1) < 0.5) {
      const hLen = Math.abs(seg.x2 - seg.x1);
      if (hLen > longestHorizLen) {
        longestHorizLen = hLen;
        longestHorizIdx = idx;
      }
    }
  }

  const mainSegmentIndex = corridorSegIndex >= 0 ? corridorSegIndex : longestHorizIdx;
  const mainSeg = segs[mainSegmentIndex] ?? segs[0]!;
  return {
    centerPath: segmentsToSvgPath(segs),
    segments: segs,
    midpoint: computeSegmentMidpoint(mainSeg, 0.5),
    mainSegmentIndex,
    laneX: lane1X,
    cx1: lane1X,
    cy1: corridorY,
    cx2: lane2X,
    cy2: corridorY,
  };
}

/**
 * Build a silky horizontal-tangent cubic S-curve (`C`) between two endpoints.
 * Exits and enters with zero vertical slope (C1-smooth join with horizontal stems).
 */
function makeSmoothSCurveSegment(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  tension = 0.48,
  allowVerticalEase = false,
): CubicBezierSegment {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const absDx = Math.abs(dx);
  const absDy = Math.abs(dy);
  if (allowVerticalEase && absDx > 1 && absDy > 1.8 * absDx) {
    const ratio = absDy / absDx;
    const pull = dx * Math.max(tension, 0.56);
    const verticalEase = Math.min(0.18, (ratio - 1.8) * 0.06);
    return {
      x1,
      y1,
      cx1: x1 + pull,
      cy1: y1 + dy * verticalEase,
      cx2: x2 - pull,
      cy2: y2 - dy * verticalEase,
      x2,
      y2,
    };
  }
  const pull = dx * tension;
  return {
    x1,
    y1,
    cx1: x1 + pull,
    cy1: y1,
    cx2: x2 - pull,
    cy2: y2,
    x2,
    y2,
  };
}

/**
 * Build an organic "Merge → Shared Trunk → Fork" bundled S-curve stream:
 * - `fan_in`: silky horizontal-tangent cubic S-curve merging into a shared horizontal confluence spine `(mergeX, y2) -> (x2, y2)`.
 * - `fan_out`: shared horizontal trunk stem `(x1, y1) -> (forkX, y1)` smoothly forking via cubic S-curve into `(x2, y2)`.
 * - `single`: continuous silky horizontal-tangent cubic S-curve (`M x1 y1 C ...`).
 */
export function buildBundledStreamPath(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  options: {
    mode?: "single" | "fan_in" | "fan_out";
    joinX?: number;
    tension?: number;
  } = {},
): HubbleEdgeGeometry {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const absDx = Math.abs(dx);
  const absDy = Math.abs(dy);
  const tension = options.tension ?? 0.48;

  const mode = options.mode ?? "single";
  const loX = Math.min(x1, x2);
  const hiX = Math.max(x1, x2);

  if (absDy < 1.5 || absDx < 12) {
    if (absDx >= 54 && (mode === "fan_in" || mode === "fan_out")) {
      const dir = dx >= 0 ? 1 : -1;
      const defaultJoin = mode === "fan_in" ? x1 + dx * 0.32 : x1 + dx * 0.68;
      const rawJoin = options.joinX !== undefined && Number.isFinite(options.joinX) ? options.joinX : defaultJoin;
      const minFirst = mode === "fan_in" ? Math.min(40, absDx * 0.28) : Math.min(24, absDx * 0.25);
      const minSecond = mode === "fan_in" ? Math.min(24, absDx * 0.25) : Math.min(40, absDx * 0.28);
      const joinX =
        dir > 0
          ? Math.max(x1 + minFirst, Math.min(x2 - minSecond, rawJoin))
          : Math.min(x1 - minFirst, Math.max(x2 + minSecond, rawJoin));
      const seg1 = makeLinearSegment(x1, y1, joinX, y1);
      const seg2 = makeLinearSegment(joinX, y1, x2, y2);
      const segs = [seg1, seg2];
      const mainSegmentIndex = mode === "fan_in" ? 0 : 1;
      return {
        centerPath: segmentsToSvgPath(segs),
        segments: segs,
        midpoint: computeSegmentMidpoint(segs[mainSegmentIndex]!, 0.5),
        mainSegmentIndex,
        laneX: joinX,
        bundleMode: mode,
        bundleJoinX: joinX,
        cx1: x1,
        cy1: y1,
        cx2: x2,
        cy2: y2,
      };
    }
    const seg = makeLinearSegment(x1, y1, x2, y2);
    return {
      centerPath: segmentsToSvgPath([seg]),
      segments: [seg],
      midpoint: computeSegmentMidpoint(seg, 0.5),
      mainSegmentIndex: 0,
      laneX: (x1 + x2) / 2,
      bundleMode: "single",
      cx1: x1,
      cy1: y1,
      cx2: x2,
      cy2: y2,
    };
  }

  if (mode === "fan_in" && absDx >= 54) {
    const defaultMerge = x1 + dx * 0.32;
    const rawMerge = options.joinX !== undefined && Number.isFinite(options.joinX) ? options.joinX : defaultMerge;
    const minCurveSpan = Math.min(40, absDx * 0.28);
    const minStemSpan = Math.min(24, absDx * 0.25);
    const mergeX =
      dx >= 0
        ? Math.max(x1 + minCurveSpan, Math.min(x2 - minStemSpan, rawMerge))
        : Math.min(x1 - minCurveSpan, Math.max(x2 + minStemSpan, rawMerge));
    const curveSeg = makeSmoothSCurveSegment(x1, y1, mergeX, y2, Math.max(0.48, tension));
    const stemSeg = makeLinearSegment(mergeX, y2, x2, y2);
    const segs = [curveSeg, stemSeg];
    return {
      centerPath: segmentsToSvgPath(segs),
      segments: segs,
      midpoint: computeSegmentMidpoint(curveSeg, 0.5),
      mainSegmentIndex: 0,
      laneX: mergeX,
      bundleMode: "fan_in",
      bundleJoinX: mergeX,
      cx1: curveSeg.cx1,
      cy1: curveSeg.cy1,
      cx2: curveSeg.cx2,
      cy2: curveSeg.cy2,
    };
  }

  if (mode === "fan_out" && absDx >= 54) {
    const defaultFork = x1 + dx * 0.68;
    const rawFork = options.joinX !== undefined && Number.isFinite(options.joinX) ? options.joinX : defaultFork;
    const minStemSpan = Math.min(24, absDx * 0.25);
    const minCurveSpan = Math.min(40, absDx * 0.28);
    const forkX =
      dx >= 0
        ? Math.max(x1 + minStemSpan, Math.min(x2 - minCurveSpan, rawFork))
        : Math.min(x1 - minStemSpan, Math.max(x2 + minCurveSpan, rawFork));
    const stemSeg = makeLinearSegment(x1, y1, forkX, y1);
    const curveSeg = makeSmoothSCurveSegment(forkX, y1, x2, y2, Math.max(0.48, tension));
    const segs = [stemSeg, curveSeg];
    return {
      centerPath: segmentsToSvgPath(segs),
      segments: segs,
      midpoint: computeSegmentMidpoint(curveSeg, 0.5),
      mainSegmentIndex: 1,
      laneX: forkX,
      bundleMode: "fan_out",
      bundleJoinX: forkX,
      cx1: curveSeg.cx1,
      cy1: curveSeg.cy1,
      cx2: curveSeg.cx2,
      cy2: curveSeg.cy2,
    };
  }

  const curveSeg = makeSmoothSCurveSegment(x1, y1, x2, y2, tension, true);
  return {
    centerPath: segmentsToSvgPath([curveSeg]),
    segments: [curveSeg],
    midpoint: computeSegmentMidpoint(curveSeg, 0.5),
    mainSegmentIndex: 0,
    laneX: (loX + hiX) / 2,
    bundleMode: "single",
    cx1: curveSeg.cx1,
    cy1: curveSeg.cy1,
    cx2: curveSeg.cx2,
    cy2: curveSeg.cy2,
  };
}

/**
 * Build a silky C1-smooth obstacle-avoiding S-corridor path:
 * `(x1, y1) --[S-curve]--> (lane1X, corridorY) --[glide]--> (lane2X, corridorY) --[S-curve]--> (x2, y2)`
 * Zero sharp 90-degree PCB elbows!
 */
export function buildSmoothCorridorPath(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  lane1X: number,
  lane2X: number,
  corridorY: number,
): HubbleEdgeGeometry {
  const dirX = x2 >= x1 ? 1 : -1;
  const span = Math.abs(x2 - x1);
  if (span < 40) {
    return buildBundledStreamPath(x1, y1, x2, y2, { mode: "single" });
  }

  // Reserve generous horizontal entry/exit ramp spans (>= 48px when space permits, scaled by vertical step)
  // so steep corridor transitions maintain smooth curvature (R_min >= 24px) without pinched elbows.
  const entryMinStep = Math.min(Math.max(48, Math.abs(corridorY - y1) * 0.7), span * 0.42);
  const exitMinStep = Math.min(Math.max(48, Math.abs(y2 - corridorY) * 0.7), span * 0.42);
  let l1 =
    dirX > 0
      ? Math.max(x1 + entryMinStep, Math.min(x2 - exitMinStep, lane1X))
      : Math.min(x1 - entryMinStep, Math.max(x2 + exitMinStep, lane1X));
  let l2 =
    dirX > 0
      ? Math.max(l1, Math.min(x2 - exitMinStep, lane2X))
      : Math.min(l1, Math.max(x2 + exitMinStep, lane2X));
  if (dirX > 0 && l2 < l1) {
    const mid = (l1 + l2) / 2;
    l1 = mid;
    l2 = mid;
  } else if (dirX < 0 && l2 > l1) {
    const mid = (l1 + l2) / 2;
    l1 = mid;
    l2 = mid;
  }

  const segs: CubicBezierSegment[] = [];
  if (Math.abs(corridorY - y1) < 1) {
    segs.push(makeLinearSegment(x1, y1, l1, corridorY));
  } else {
    segs.push(makeSmoothSCurveSegment(x1, y1, l1, corridorY, 0.56));
  }

  let corridorSegIndex = -1;
  if (Math.abs(l2 - l1) > 1) {
    corridorSegIndex = segs.length;
    segs.push(makeLinearSegment(l1, corridorY, l2, corridorY));
  }

  if (Math.abs(y2 - corridorY) < 1) {
    segs.push(makeLinearSegment(l2, corridorY, x2, y2));
  } else {
    segs.push(makeSmoothSCurveSegment(l2, corridorY, x2, y2, 0.56));
  }

  const mainSegmentIndex =
    corridorSegIndex >= 0 && Math.abs(l2 - l1) >= 24
      ? corridorSegIndex
      : segs.reduce((bestIdx, seg, idx) => (approxSegmentLength(seg) > approxSegmentLength(segs[bestIdx]!) ? idx : bestIdx), 0);
  const mainSeg = segs[mainSegmentIndex] ?? segs[0]!;
  return {
    centerPath: segmentsToSvgPath(segs),
    segments: segs,
    midpoint: computeSegmentMidpoint(mainSeg, 0.5),
    mainSegmentIndex,
    laneX: l1,
    cx1: l1,
    cy1: corridorY,
    cx2: l2,
    cy2: corridorY,
  };
}

/**
 * Build a silky horizontal-tangent bundled S-curve connector (organic river stream).
 */
export function buildHubbleEdgePath(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  laneX?: number,
  mode: "single" | "fan_in" | "fan_out" = "single",
): HubbleEdgeGeometry {
  return buildBundledStreamPath(x1, y1, x2, y2, { mode, joinX: laneX });
}

/** Evaluate point & tangent along a cubic Bezier curve at `t in [0, 1]`. */
export function cubicBezierPoint(
  x1: number,
  y1: number,
  cx1: number,
  cy1: number,
  cx2: number,
  cy2: number,
  x2: number,
  y2: number,
  t: number,
): { x: number; y: number; dx: number; dy: number } {
  const u = 1 - t;
  const tt = t * t;
  const uu = u * u;
  const uuu = uu * u;
  const ttt = tt * t;

  const x = uuu * x1 + 3 * uu * t * cx1 + 3 * u * tt * cx2 + ttt * x2;
  const y = uuu * y1 + 3 * uu * t * cy1 + 3 * u * tt * cy2 + ttt * y2;

  const dx = 3 * uu * (cx1 - x1) + 6 * u * t * (cx2 - cx1) + 3 * tt * (x2 - cx2);
  const dy = 3 * uu * (cy1 - y1) + 6 * u * t * (cy2 - cy1) + 3 * tt * (y2 - cy2);

  return { x, y, dx, dy };
}
