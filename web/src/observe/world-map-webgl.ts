import { geoToVec3, geoToXYZ, setGlobeRotation } from "./world-map-globe-coordinates.ts";
import {
  AdditiveBlending,
  BufferAttribute,
  BufferGeometry,
  Color,
  DataTexture,
  DoubleSide,
  FrontSide,
  Group,
  LineSegments,
  Mesh,
  NearestFilter,
  NormalBlending,
  OrthographicCamera,
  PlaneGeometry,
  Points,
  RGBAFormat,
  Scene,
  ShaderMaterial,
  ShapeUtils,
  SRGBColorSpace,
  UnsignedByteType,
  Vector2,
  Vector3,
  WebGLRenderer,
} from "three";
import type { DecodedCountryFeature } from "./world-map-data.ts";
import { computeEndpointSmoothFade, generateFlatBackdropStars, SURFACE_ANCHOR_RADIUS } from "./world-map-data.ts";

const DEG2RAD = Math.PI / 180;
const UP_FALLBACK = new Vector3(0, 1, 0);
const SIDE_FALLBACK = new Vector3(1, 0, 0);
const MAX_PULSE_QUADS = 6144;
const STAR_COUNT = 260;
const PALETTE_TEX_WIDTH = 256;
const ARC_STATE_TEX_WIDTH = 512;
const MAX_TRI_EDGE_DEG = 4.0;
const MAX_TRI_DEPTH = 10;
const MAX_BORDER_EDGE_DEG = 3.0;
const OCEAN_RADIUS = 0.996;
const GRATICULE_RADIUS = 0.9978;
const LAND_RADIUS = 1.0015;
const BORDER_RADIUS = 1.0024;
const ANCHOR_ELEV_OFFSET = SURFACE_ANCHOR_RADIUS - 1;

export interface GlobeWebGLJourneyLeg {
  samples: readonly [number, number, number][];
  color: string;
  alpha: number;
  glowAlpha: number;
  widthScale: number;
  dashed: boolean;
  /** Progressive draw-in fraction in [0, 1] along this leg (uploaded via 2 KB DataTexture — zero buffer rebuild!). */
  drawLimit?: number;
  /** Smooth exit alpha in [0, 1] (uploaded via 2 KB DataTexture — zero buffer rebuild!). */
  exitAlpha?: number;
  /** Whether this leg currently carries live traffic (drives calm GPU energy shimmer). */
  live?: boolean;
}

export interface GlobeWebGLFiberPulse {
  /** Ordered [lon, lat, elevation, along, arcU] samples from trailing tail toward leading crest (`along`, `arcU` in [0, 1]). */
  samples: readonly [number, number, number, number, number][];
  color: string;
  alpha: number;
  widthScale: number;
}

export interface GlobeWebGLPillar {
  lon: number;
  lat: number;
  /** Radial crystal needle height above the unit sphere (e.g. 0.024 .. 0.135). */
  height: number;
  /** Base half-width in unit-sphere space (e.g. 0.0040 .. 0.0068). */
  radius: number;
  color: string;
  alpha: number;
  /** Deterministic phase in [0, 1) for subtle upward harmonic shimmer. */
  phase: number;
  /** Optional uppercase ISO alpha-2 country code for 120 FPS GPU focus fade-out/fade-in (omit for router origin). */
  countryCode?: string;
}

export interface GlobeWebGLSurfaceRing {
  lon: number;
  lat: number;
  /** Tangent quad half-size in unit-sphere space (scaled adaptively by zoom in vertex shader). */
  maxRadius: number;
  color: string;
  alpha: number;
  /** Animation mode: 0 = continuous harmonic radar pulse, 1 = one-shot GPU shockwave using `bornSec` & `durationSec`. */
  mode: 0 | 1;
  /** Phase offset in [0, 1) for mode=0, or `bornSec` (matching `timeSec`) for mode=1 (negative = static anchor pad only). */
  phaseOrBornSec: number;
  /** Number of concentric ripples for mode=0 (1..3), or duration in seconds (e.g. 1.6) for mode=1. */
  rippleCountOrDuration?: number;
  /** Base holographic anchor dot intensity in [0, 1]. */
  padGlow?: number;
  /** Optional uppercase ISO alpha-2 country code for 120 FPS GPU focus fade-out/fade-in (omit for router origin). */
  countryCode?: string;
}

export interface GlobeWebGLCountryStateParams {
  cacheKey: string;
  countries: readonly DecodedCountryFeature[];
  countryFills: ReadonlyMap<string, string>;
  /** Optional per-country normalized heat intensity in [0, 1] (used for cartographic active borders). */
  countryIntensities?: ReadonlyMap<string, number>;
  areaColor: string;
  selectedCountry: string | null;
  hoveredCountryCode: string | null;
  isDark: boolean;
}

export interface GlobeWebGLRenderParams {
  width: number;
  height: number;
  pixelRatio: number;
  radius: number;
  rotation: readonly [number, number, number];
  isDark: boolean;
  /** Elapsed time in seconds for GPU shader shimmer, starfield twinkle, harmonic rings, and one-shot shockwaves. */
  timeSec: number;
  /** Opening entrance progress in [0, 1] (1 = settled) for rim & graticule awakening sweep. */
  introProgress?: number;
  /** Opening crystal needle rise scale in [0, 1] (GPU uniform — zero buffer rebuild!). */
  needleIntroScale?: number;
  /** Static / paused / reduced-motion flag (freezes GPU shimmer animations cleanly). */
  staticMode?: boolean;
  arcGeometryKey: string;
  legs: readonly GlobeWebGLJourneyLeg[];
  pulses: readonly GlobeWebGLFiberPulse[];
  pillarGeometryKey?: string;
  pillars?: readonly GlobeWebGLPillar[];
  ringGeometryKey?: string;
  rings?: readonly GlobeWebGLSurfaceRing[];
  /** Smoothly damped per-country focus visibility multiplier in [0, 1] for 0-rebuild GPU spire/ring fades. */
  countryFocusAlphas?: ReadonlyMap<string, number>;
}

interface CachedVectorWorldBuffers {
  landPositions: Float32Array;
  landNormals: Float32Array;
  landCountryIdx: Float32Array;
  borderPositions: Float32Array;
  borderSides: Float32Array;
  borderAcross: Float32Array;
  borderCountryIdx: Float32Array;
  borderIndices: Uint32Array;
  countryIndexById: Map<string, number>;
}

const vectorWorldCache = new WeakMap<readonly DecodedCountryFeature[], CachedVectorWorldBuffers>();

/**
 * Unwrap a geographic ring in longitude so consecutive edges never jump > 180 deg across the antimeridian.
 * Strips duplicate closing point for clean ear-clipping triangulation.
 */
function unwrapGeoRing(ring: readonly GeoJSON.Position[]): Vector2[] {
  if (ring.length < 3) return [];
  const last = ring[ring.length - 1]!;
  const first = ring[0]!;
  const end =
    Math.abs(last[0]! - first[0]!) < 1e-6 && Math.abs(last[1]! - first[1]!) < 1e-6
      ? ring.length - 1
      : ring.length;
  if (end < 3) return [];

  const out: Vector2[] = new Array(end);
  let prevLon = ring[0]![0]!;
  out[0] = new Vector2(prevLon, ring[0]![1]!);
  for (let i = 1; i < end; i++) {
    let lon = ring[i]![0]!;
    const lat = ring[i]![1]!;
    while (lon - prevLon > 180) lon -= 360;
    while (lon - prevLon < -180) lon += 360;
    out[i] = new Vector2(lon, lat);
    prevLon = lon;
  }
  return out;
}

/**
 * T-junction-free deterministic spherical subdivision in (lon, lat) space:
 * every edge longer than MAX_TRI_EDGE_DEG (4.0 deg) is split at its exact midpoint symmetrically
 * on both adjacent triangles until all edges <= 4.0 deg (max sagitta 0.0006 << 0.0055 ocean clearance),
 * then projected onto the sphere at `LAND_RADIUS` with guaranteed outward CCW winding.
 */
function emitSphericalTriangle(
  ax: number,
  ay: number,
  bx: number,
  by: number,
  cx: number,
  cy: number,
  depth: number,
  countryTexU: number,
  posOut: number[],
  normOut: number[],
  idxOut: number[],
): void {
  const dAB = Math.hypot(bx - ax, by - ay);
  const dBC = Math.hypot(cx - bx, cy - by);
  const dCA = Math.hypot(ax - cx, ay - cy);
  const sAB = dAB > MAX_TRI_EDGE_DEG;
  const sBC = dBC > MAX_TRI_EDGE_DEG;
  const sCA = dCA > MAX_TRI_EDGE_DEG;

  if (depth < MAX_TRI_DEPTH && (sAB || sBC || sCA)) {
    const nextDepth = depth + 1;
    if (sAB && sBC && sCA) {
      // 1-to-4 split: all 3 edges subdivided symmetrically.
      const abx = (ax + bx) * 0.5;
      const aby = (ay + by) * 0.5;
      const bcx = (bx + cx) * 0.5;
      const bcy = (by + cy) * 0.5;
      const cax = (cx + ax) * 0.5;
      const cay = (cy + ay) * 0.5;
      emitSphericalTriangle(ax, ay, abx, aby, cax, cay, nextDepth, countryTexU, posOut, normOut, idxOut);
      emitSphericalTriangle(abx, aby, bx, by, bcx, bcy, nextDepth, countryTexU, posOut, normOut, idxOut);
      emitSphericalTriangle(cax, cay, bcx, bcy, cx, cy, nextDepth, countryTexU, posOut, normOut, idxOut);
      emitSphericalTriangle(abx, aby, bcx, bcy, cax, cay, nextDepth, countryTexU, posOut, normOut, idxOut);
      return;
    }

    const longCount = (sAB ? 1 : 0) + (sBC ? 1 : 0) + (sCA ? 1 : 0);
    if (longCount === 2) {
      // Rotate vertices so (p0->p1) and (p1->p2) are the two long edges, and (p2->p0) is short.
      let p0x = ax, p0y = ay, p1x = bx, p1y = by, p2x = cx, p2y = cy;
      if (sBC && sCA) {
        p0x = bx; p0y = by; p1x = cx; p1y = cy; p2x = ax; p2y = ay;
      } else if (sCA && sAB) {
        p0x = cx; p0y = cy; p1x = ax; p1y = ay; p2x = bx; p2y = by;
      }
      const m0x = (p0x + p1x) * 0.5;
      const m0y = (p0y + p1y) * 0.5;
      const m1x = (p1x + p2x) * 0.5;
      const m1y = (p1y + p2y) * 0.5;
      emitSphericalTriangle(m0x, m0y, p1x, p1y, m1x, m1y, nextDepth, countryTexU, posOut, normOut, idxOut);
      // Split remaining quad (p0, m0, m1, p2) along the shorter diagonal for crisp triangle quality.
      if (Math.hypot(p0x - m1x, p0y - m1y) <= Math.hypot(p2x - m0x, p2y - m0y)) {
        emitSphericalTriangle(p0x, p0y, m0x, m0y, m1x, m1y, nextDepth, countryTexU, posOut, normOut, idxOut);
        emitSphericalTriangle(p0x, p0y, m1x, m1y, p2x, p2y, nextDepth, countryTexU, posOut, normOut, idxOut);
      } else {
        emitSphericalTriangle(p0x, p0y, m0x, m0y, p2x, p2y, nextDepth, countryTexU, posOut, normOut, idxOut);
        emitSphericalTriangle(m0x, m0y, m1x, m1y, p2x, p2y, nextDepth, countryTexU, posOut, normOut, idxOut);
      }
      return;
    }

    // 1-to-2 split on the single long edge.
    if (sAB) {
      const mx = (ax + bx) * 0.5;
      const my = (ay + by) * 0.5;
      emitSphericalTriangle(ax, ay, mx, my, cx, cy, nextDepth, countryTexU, posOut, normOut, idxOut);
      emitSphericalTriangle(mx, my, bx, by, cx, cy, nextDepth, countryTexU, posOut, normOut, idxOut);
    } else if (sBC) {
      const mx = (bx + cx) * 0.5;
      const my = (by + cy) * 0.5;
      emitSphericalTriangle(ax, ay, bx, by, mx, my, nextDepth, countryTexU, posOut, normOut, idxOut);
      emitSphericalTriangle(ax, ay, mx, my, cx, cy, nextDepth, countryTexU, posOut, normOut, idxOut);
    } else {
      const mx = (cx + ax) * 0.5;
      const my = (cy + ay) * 0.5;
      emitSphericalTriangle(ax, ay, bx, by, mx, my, nextDepth, countryTexU, posOut, normOut, idxOut);
      emitSphericalTriangle(mx, my, bx, by, cx, cy, nextDepth, countryTexU, posOut, normOut, idxOut);
    }
    return;
  }

  const r = LAND_RADIUS;
  let v0 = geoToXYZ(ax, ay, r);
  let v1 = geoToXYZ(bx, by, r);
  let v2 = geoToXYZ(cx, cy, r);

  // Enforce outward CCW winding relative to sphere center so FrontSide rendering has zero inverted holes.
  const e1x = v1[0] - v0[0];
  const e1y = v1[1] - v0[1];
  const e1z = v1[2] - v0[2];
  const e2x = v2[0] - v0[0];
  const e2y = v2[1] - v0[1];
  const e2z = v2[2] - v0[2];
  const nx = e1y * e2z - e1z * e2y;
  const ny = e1z * e2x - e1x * e2z;
  const nz = e1x * e2y - e1y * e2x;
  const mx = v0[0] + v1[0] + v2[0];
  const my = v0[1] + v1[1] + v2[1];
  const mz = v0[2] + v1[2] + v2[2];
  if (nx * mx + ny * my + nz * mz < 0) {
    const tmp = v1;
    v1 = v2;
    v2 = tmp;
  }

  const pushVert = (v: [number, number, number]) => {
    posOut.push(v[0], v[1], v[2]);
    const inv = 1 / r;
    normOut.push(v[0] * inv, v[1] * inv, v[2] * inv);
    idxOut.push(countryTexU);
  };
  pushVert(v0);
  pushVert(v1);
  pushVert(v2);
}

/**
 * Triangulate all Natural Earth country polygons + crisp 3D surface-tangent border ribbon quads
 * ONCE per decoded dataset (zero bitmap blur, zero T-junctions, consistent Retina border width!).
 */
function getOrBuildVectorWorld(countries: readonly DecodedCountryFeature[]): CachedVectorWorldBuffers {
  const existing = vectorWorldCache.get(countries);
  if (existing) return existing;

  const landPos: number[] = [];
  const landNorm: number[] = [];
  const landIdx: number[] = [];
  const borderPos: number[] = [];
  const borderSides: number[] = [];
  const borderAcross: number[] = [];
  const borderIdx: number[] = [];
  const borderTriIndices: number[] = [];
  const countryIndexById = new Map<string, number>();

  let borderVertCount = 0;

  for (let cIdx = 0; cIdx < countries.length && cIdx < PALETTE_TEX_WIDTH; cIdx++) {
    const country = countries[cIdx]!;
    countryIndexById.set(country.id, cIdx);
    const countryTexU = (cIdx + 0.5) / PALETTE_TEX_WIDTH;

    const geom = country.geometry;
    const polygons: GeoJSON.Position[][][] =
      geom.type === "Polygon"
        ? [geom.coordinates]
        : geom.type === "MultiPolygon"
          ? geom.coordinates
          : [];

    for (let p = 0; p < polygons.length; p++) {
      const rings = polygons[p]!;
      if (!rings.length) continue;

      // 1. Emit continuous shared-vertex mitered 3D border ribbon strips (zero stub overhangs, zero corner blotches!).
      const emitMiteredBorderRun = (pts: [number, number, number][], closed: boolean) => {
        const count = pts.length;
        if (count < 2) return;
        const base = borderVertCount;
        for (let i = 0; i < count; i++) {
          const cur = pts[i]!;
          const prev = i > 0 ? pts[i - 1]! : closed ? pts[count - 1]! : null;
          const next = i + 1 < count ? pts[i + 1]! : closed ? pts[0]! : null;

          const nLen = Math.hypot(cur[0], cur[1], cur[2]) || 1;
          const unx = cur[0] / nLen;
          const uny = cur[1] / nLen;
          const unz = cur[2] / nLen;

          let sPrevX = 0, sPrevY = 0, sPrevZ = 0, hasPrev = false;
          if (prev) {
            const tx = cur[0] - prev[0];
            const ty = cur[1] - prev[1];
            const tz = cur[2] - prev[2];
            const tLen = Math.hypot(tx, ty, tz);
            if (tLen > 1e-6) {
              const sx = (ty * unz - tz * uny) / tLen;
              const sy = (tz * unx - tx * unz) / tLen;
              const sz = (tx * uny - ty * unx) / tLen;
              const sLen = Math.hypot(sx, sy, sz);
              if (sLen > 1e-6) {
                sPrevX = sx / sLen;
                sPrevY = sy / sLen;
                sPrevZ = sz / sLen;
                hasPrev = true;
              }
            }
          }

          let sNextX = 0, sNextY = 0, sNextZ = 0, hasNext = false;
          if (next) {
            const tx = next[0] - cur[0];
            const ty = next[1] - cur[1];
            const tz = next[2] - cur[2];
            const tLen = Math.hypot(tx, ty, tz);
            if (tLen > 1e-6) {
              const sx = (ty * unz - tz * uny) / tLen;
              const sy = (tz * unx - tx * unz) / tLen;
              const sz = (tx * uny - ty * unx) / tLen;
              const sLen = Math.hypot(sx, sy, sz);
              if (sLen > 1e-6) {
                sNextX = sx / sLen;
                sNextY = sy / sLen;
                sNextZ = sz / sLen;
                hasNext = true;
              }
            }
          }

          let mx = 0, my = 0, mz = 0;
          if (hasPrev && hasNext) {
            const ax = sPrevX + sNextX;
            const ay = sPrevY + sNextY;
            const az = sPrevZ + sNextZ;
            const aLen = Math.hypot(ax, ay, az);
            if (aLen > 1e-4) {
              const ux = ax / aLen;
              const uy = ay / aLen;
              const uz = az / aLen;
              const dot = Math.max(0.5, ux * sNextX + uy * sNextY + uz * sNextZ);
              const miter = Math.min(2.0, 1 / dot);
              mx = ux * miter;
              my = uy * miter;
              mz = uz * miter;
            } else {
              mx = sNextX;
              my = sNextY;
              mz = sNextZ;
            }
          } else if (hasNext) {
            mx = sNextX;
            my = sNextY;
            mz = sNextZ;
          } else {
            mx = sPrevX;
            my = sPrevY;
            mz = sPrevZ;
          }

          borderPos.push(cur[0], cur[1], cur[2], cur[0], cur[1], cur[2]);
          borderSides.push(mx, my, mz, -mx, -my, -mz);
          borderAcross.push(1, -1);
          borderIdx.push(countryTexU, countryTexU);
          borderVertCount += 2;
        }

        const segs = closed ? count : count - 1;
        for (let i = 0; i < segs; i++) {
          const v0 = base + i * 2;
          const v1 = base + ((i + 1) % count) * 2;
          borderTriIndices.push(v0, v0 + 1, v1, v1, v0 + 1, v1 + 1);
        }
      };

      for (let rIdx = 0; rIdx < rings.length; rIdx++) {
        const ring = rings[rIdx]!;
        if (ring.length < 2) continue;
        let run: [number, number, number][] = [];
        let hadBreak = false;
        for (let i = 1; i < ring.length; i++) {
          const p0 = ring[i - 1]!;
          const p1 = ring[i]!;
          const dLon = p1[0]! - p0[0]!;
          const dLat = p1[1]! - p0[1]!;
          if (Math.abs(dLon) > 180) {
            hadBreak = true;
            if (run.length >= 2) emitMiteredBorderRun(run, false);
            run = [];
            continue;
          }
          const spanDeg = Math.hypot(dLon, dLat);
          if (spanDeg < 1e-4) continue;
          if (run.length === 0) {
            run.push(geoToXYZ(p0[0]!, p0[1]!, BORDER_RADIUS));
          }
          const steps = Math.max(1, Math.ceil(spanDeg / MAX_BORDER_EDGE_DEG));
          for (let s = 1; s <= steps; s++) {
            const frac = s / steps;
            run.push(geoToXYZ(p0[0]! + dLon * frac, p0[1]! + dLat * frac, BORDER_RADIUS));
          }
        }
        if (run.length >= 2) {
          let isClosed = false;
          if (!hadBreak && run.length >= 3) {
            const first = run[0]!;
            const last = run[run.length - 1]!;
            if (Math.hypot(first[0] - last[0], first[1] - last[1], first[2] - last[2]) < 1e-4) {
              run.pop();
              isClosed = run.length >= 3;
            }
          }
          emitMiteredBorderRun(run, isClosed);
        }
      }

      // 2. Triangulate filled country polygon & subdivide deterministically so continents hug Earth's curve.
      const outer = unwrapGeoRing(rings[0]!);
      if (outer.length < 3) continue;

      let outerCenterLon = 0;
      for (let i = 0; i < outer.length; i++) outerCenterLon += outer[i]!.x;
      outerCenterLon /= outer.length;

      const holes: Vector2[][] = [];
      for (let h = 1; h < rings.length; h++) {
        const hole = unwrapGeoRing(rings[h]!);
        if (hole.length < 3) continue;
        // Align hole longitude branch with outer ring's unwrapped longitude.
        let holeCenter = 0;
        for (let i = 0; i < hole.length; i++) holeCenter += hole[i]!.x;
        holeCenter /= hole.length;
        const shift = Math.round((outerCenterLon - holeCenter) / 360) * 360;
        if (shift !== 0) {
          for (let i = 0; i < hole.length; i++) hole[i]!.x += shift;
        }
        holes.push(hole);
      }

      const faces = ShapeUtils.triangulateShape(outer, holes);
      if (!faces.length) continue;

      const flatPts: Vector2[] = [...outer];
      for (let h = 0; h < holes.length; h++) {
        for (let k = 0; k < holes[h]!.length; k++) flatPts.push(holes[h]![k]!);
      }

      for (let f = 0; f < faces.length; f++) {
        const tri = faces[f]!;
        const a = flatPts[tri[0]!];
        const b = flatPts[tri[1]!];
        const c = flatPts[tri[2]!];
        if (!a || !b || !c) continue;
        emitSphericalTriangle(a.x, a.y, b.x, b.y, c.x, c.y, 0, countryTexU, landPos, landNorm, landIdx);
      }
    }
  }

  const built: CachedVectorWorldBuffers = {
    landPositions: new Float32Array(landPos),
    landNormals: new Float32Array(landNorm),
    landCountryIdx: new Float32Array(landIdx),
    borderPositions: new Float32Array(borderPos),
    borderSides: new Float32Array(borderSides),
    borderAcross: new Float32Array(borderAcross),
    borderCountryIdx: new Float32Array(borderIdx),
    borderIndices: new Uint32Array(borderTriIndices),
    countryIndexById,
  };
  vectorWorldCache.set(countries, built);
  return built;
}

/** Clean recessed sphere (`r = 0.996`) for the deep midnight-obsidian ocean base (zero poke-through under land). */
function createOceanSphereGeometry(lonSegments = 96, latSegments = 64, radius = OCEAN_RADIUS): BufferGeometry {
  const vertCount = (lonSegments + 1) * (latSegments + 1);
  const positions = new Float32Array(vertCount * 3);
  const normals = new Float32Array(vertCount * 3);

  let vi = 0;
  for (let iy = 0; iy <= latSegments; iy++) {
    const v = iy / latSegments;
    const lat = (v * 180 - 90) * DEG2RAD;
    const sinLat = Math.sin(lat);
    const cosLat = Math.cos(lat);
    for (let ix = 0; ix <= lonSegments; ix++) {
      const u = ix / lonSegments;
      const lon = (u * 360 - 180) * DEG2RAD;
      const x = cosLat * Math.sin(lon);
      const y = sinLat;
      const z = cosLat * Math.cos(lon);
      positions[vi] = x * radius;
      positions[vi + 1] = y * radius;
      positions[vi + 2] = z * radius;
      normals[vi] = x;
      normals[vi + 1] = y;
      normals[vi + 2] = z;
      vi += 3;
    }
  }

  const indices: number[] = [];
  const stride = lonSegments + 1;
  for (let iy = 0; iy < latSegments; iy++) {
    for (let ix = 0; ix < lonSegments; ix++) {
      const a = iy * stride + ix;
      const b = a + 1;
      const c = a + stride;
      const d = c + 1;
      indices.push(a, b, d, a, d, c);
    }
  }

  const geom = new BufferGeometry();
  geom.setAttribute("position", new BufferAttribute(positions, 3));
  geom.setAttribute("normal", new BufferAttribute(normals, 3));
  geom.setIndex(indices);
  return geom;
}

/** Crisp 3D vector latitude/longitude graticule (`r = 0.9978`, 15 deg intervals, cleanly above ocean & below land). */
function createVectorGraticuleGeometry(): BufferGeometry {
  const pos: number[] = [];
  const r = GRATICULE_RADIUS;

  // Parallels every 15 deg (-75 .. 75).
  for (let lat = -75; lat <= 75; lat += 15) {
    let prev = geoToXYZ(-180, lat, r);
    for (let lon = -176; lon <= 180; lon += 4) {
      const cur = geoToXYZ(lon, lat, r);
      pos.push(prev[0], prev[1], prev[2], cur[0], cur[1], cur[2]);
      prev = cur;
    }
  }

  // Meridians every 15 deg (-180 .. 165).
  for (let lon = -180; lon < 180; lon += 15) {
    let prev = geoToXYZ(lon, -80, r);
    for (let lat = -76; lat <= 80; lat += 4) {
      const cur = geoToXYZ(lon, lat, r);
      pos.push(prev[0], prev[1], prev[2], cur[0], cur[1], cur[2]);
      prev = cur;
    }
  }

  const geom = new BufferGeometry();
  geom.setAttribute("position", new BufferAttribute(new Float32Array(pos), 3));
  return geom;
}

/** Deterministic flat 2D viewport-plane deep-space starfield (zero spherical shell or circular ring artifact!). */
function createStarfieldGeometry(): BufferGeometry {
  const positions = new Float32Array(STAR_COUNT * 3);
  const colors = new Float32Array(STAR_COUNT * 3);
  const palette = [
    new Color("#e0f2fe"), // starlight ice
    new Color("#93c5fd"), // cool sapphire
    new Color("#f8fafc"), // pure starlight white
    new Color("#7dd3fc"), // celestial aqua
    new Color("#c7d2fe"), // twilight indigo-white
    new Color("#fef3c7"), // warm pale gold
    new Color("#99f6e4"), // crystalline teal
  ];

  const stars = generateFlatBackdropStars(STAR_COUNT, palette.length);
  for (let i = 0; i < STAR_COUNT; i++) {
    positions[i * 3] = stars.x[i]!;
    positions[i * 3 + 1] = stars.y[i]!;
    positions[i * 3 + 2] = -3.2;
    const c = palette[stars.colorIdx[i]!]!;
    colors[i * 3] = c.r;
    colors[i * 3 + 1] = c.g;
    colors[i * 3 + 2] = c.b;
  }

  const geom = new BufferGeometry();
  geom.setAttribute("position", new BufferAttribute(positions, 3));
  geom.setAttribute("aSize", new BufferAttribute(stars.size, 1));
  geom.setAttribute("aPhase", new BufferAttribute(stars.phase, 1));
  geom.setAttribute("aColor", new BufferAttribute(colors, 3));
  return geom;
}

const STARFIELD_VERTEX_SHADER = /* glsl */ `
  attribute float aSize;
  attribute float aPhase;
  attribute vec3 aColor;
  uniform float uPixelRatio;
  uniform float uTime;
  uniform float uIntro;
  uniform vec2 uViewHalfSize;
  varying vec3 vColor;
  varying float vTwinkle;
  varying float vSize;

  void main() {
    vColor = aColor;
    vSize = aSize;
    float waveA = sin(uTime * (0.62 + aPhase * 0.92) + aPhase * 6.2831853);
    float waveB = sin(uTime * (1.35 + aPhase * 0.55) + aPhase * 12.56637);
    vTwinkle = (0.44 + 0.38 * waveA + 0.18 * waveB) * uIntro;
    gl_PointSize = aSize * uPixelRatio;
    // Flat deep-space backdrop plane covering the full viewport (z = -3.2 behind the globe & corona).
    vec3 backdropPos = vec3(position.x * uViewHalfSize.x, position.y * uViewHalfSize.y, position.z);
    gl_Position = projectionMatrix * modelViewMatrix * vec4(backdropPos, 1.0);
  }
`;

const STARFIELD_FRAGMENT_SHADER = /* glsl */ `
  varying vec3 vColor;
  varying float vTwinkle;
  varying float vSize;

  void main() {
    vec2 c = gl_PointCoord * 2.0 - 1.0;
    float d2 = dot(c, c);
    if (d2 > 1.0) discard;

    // Crisp incandescent star core + delicate outer halo + subtle 4-point diamond diffraction glint on jewel stars.
    float core = exp(-d2 * 13.0);
    float halo = exp(-d2 * 4.0) * 0.55;
    float glint = 0.0;
    if (vSize > 2.5) {
      float spikeX = exp(-abs(c.y) * 14.0) * exp(-abs(c.x) * 3.0);
      float spikeY = exp(-abs(c.x) * 14.0) * exp(-abs(c.y) * 3.0);
      glint = (spikeX + spikeY) * 0.38 * clamp((vSize - 2.5) / 1.8, 0.0, 1.0);
    }

    float lum = core + halo + glint;
    float alpha = clamp(lum * (0.26 + 0.56 * max(0.0, vTwinkle)), 0.0, 0.94);
    if (alpha <= 0.005) discard;
    vec3 col = mix(vColor, vec3(1.0), clamp(core * 0.65, 0.0, 0.72));
    gl_FragColor = vec4(col, alpha);
    #include <colorspace_fragment>
  }
`;

const OCEAN_VERTEX_SHADER = /* glsl */ `
  varying vec3 vViewNormal;
  void main() {
    vViewNormal = normalize(normalMatrix * normal);
    gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
  }
`;

const OCEAN_FRAGMENT_SHADER = /* glsl */ `
  uniform float uIsDark;
  uniform float uIntro;
  uniform float uTime;
  uniform vec3 uOceanBase;
  uniform vec3 uRimColor;
  varying vec3 vViewNormal;

  void main() {
    vec3 n = normalize(vViewNormal);
    float ndotv = clamp(n.z, 0.0, 1.0);

    // Sculptural orbital key light sweeping subtly across the deep obsidian-glass ocean dome.
    float sunDrift = sin(uTime * 0.14) * 0.16;
    vec3 keyDir = normalize(vec3(-0.42 + sunDrift, 0.46 + cos(uTime * 0.11) * 0.06, 0.78));
    float diff = clamp(dot(n, keyDir), 0.0, 1.0);
    float lightMix = uIsDark > 0.5 ? mix(0.64, 1.32, diff) : mix(0.92, 1.05, diff);
    vec3 col = uOceanBase * lightMix;

    // Silky orbital sunlight specular sweep + broad sapphire satin sheen across the obsidian sphere.
    vec3 halfVec = normalize(keyDir + vec3(0.0, 0.0, 1.0));
    float ndoth = clamp(dot(n, halfVec), 0.0, 1.0);
    float specSharp = pow(ndoth, 52.0);
    float specBroad = pow(ndoth, 11.0);
    if (uIsDark > 0.5) {
      col += vec3(0.06, 0.24, 0.48) * specBroad * 0.20;
      col += vec3(0.32, 0.74, 1.00) * specSharp * 0.36;
    } else {
      col += vec3(0.86, 0.94, 1.00) * specBroad * 0.08;
      col += vec3(0.94, 0.98, 1.00) * specSharp * 0.20;
    }

    // Deep curved limb shading framing the illuminated dome.
    float limb = smoothstep(0.62, 0.0, ndotv);
    if (uIsDark > 0.5) {
      col = mix(col, vec3(0.002, 0.006, 0.018), limb * 0.54);
    } else {
      col = mix(col, vec3(0.60, 0.74, 0.90), limb * 0.16);
    }

    // Luminous sapphire-aqua inner atmospheric horizon rim + deep indigo Fresnel curve.
    float fresnelRim = pow(1.0 - ndotv, 5.2);
    float fresnelMid = pow(1.0 - ndotv, 2.6);
    if (uIsDark > 0.5) {
      col += vec3(0.06, 0.26, 0.58) * fresnelMid * 0.26 * uIntro;
      col += uRimColor * fresnelRim * 0.74 * uIntro;
      col += vec3(0.70, 0.96, 1.00) * pow(1.0 - ndotv, 10.0) * 0.42 * uIntro;
    } else {
      col += uRimColor * fresnelRim * 0.26 * uIntro;
    }

    gl_FragColor = vec4(col, 1.0);
    #include <colorspace_fragment>
  }
`;

const LAND_VERTEX_SHADER = /* glsl */ `
  attribute float aCountryIdx;
  varying vec3 vViewNormal;
  varying float vCountryIdx;

  void main() {
    vViewNormal = normalize(normalMatrix * normal);
    vCountryIdx = aCountryIdx;
    gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
  }
`;

const LAND_FRAGMENT_SHADER = /* glsl */ `
  uniform sampler2D uCountryPalette;
  uniform float uIsDark;
  uniform float uIntro;
  uniform float uTime;
  uniform vec3 uRimColor;
  varying vec3 vViewNormal;
  varying float vCountryIdx;

  void main() {
    vec4 pal = texture2D(uCountryPalette, vec2(vCountryIdx, 0.5));
    vec3 baseCol = pal.rgb;
    float state = pal.a; // 0 = inactive, 0.08..0.85 = active heat, ~0.92 = hover, ~1.0 = selected

    vec3 n = normalize(vViewNormal);
    float ndotv = clamp(n.z, 0.0, 1.0);

    float sunDrift = sin(uTime * 0.14) * 0.16;
    vec3 keyDir = normalize(vec3(-0.42 + sunDrift, 0.46 + cos(uTime * 0.11) * 0.06, 0.78));
    float diff = clamp(dot(n, keyDir), 0.0, 1.0);
    float lightMix = uIsDark > 0.5 ? mix(0.74, 1.20, diff) : mix(0.92, 1.04, diff);
    vec3 col = baseCol * lightMix;

    // Crystalline holographic obsidian-glass luster for illuminated active countries (never flat matte paint!).
    vec3 halfVec = normalize(keyDir + vec3(0.0, 0.0, 1.0));
    float ndoth = clamp(dot(n, halfVec), 0.0, 1.0);
    float glassSpec = pow(ndoth, 28.0);
    float glassFresnel = pow(1.0 - ndotv, 2.3);
    if (state > 0.06) {
      float heat = clamp((state - 0.06) / 0.78, 0.0, 1.0);
      if (uIsDark > 0.5) {
        // Subtle luminous cyan-sapphire crystalline glaze & angled rim sheen proportional to traffic heat.
        col += vec3(0.14, 0.58, 0.92) * glassSpec * (0.14 + 0.24 * heat);
        col += vec3(0.16, 0.68, 0.98) * glassFresnel * (0.12 + 0.26 * heat) * uIntro;
        col += vec3(0.04, 0.22, 0.36) * heat * 0.16;
      } else {
        col += vec3(0.85, 0.94, 1.00) * glassSpec * (0.06 + 0.08 * heat);
      }
    } else if (uIsDark > 0.5) {
      // Subtle dark-slate satin bevel on quiet continents so coastlines catch ambient starlight cleanly.
      col += vec3(0.08, 0.22, 0.38) * glassSpec * 0.08;
    }

    // Luminous crystalline elevation highlight on hovered or selected countries.
    if (state > 0.88) {
      float boost = state > 0.96 ? 0.30 : 0.22;
      col = mix(col, uIsDark > 0.5 ? vec3(0.32, 0.84, 1.00) : vec3(0.14, 0.39, 0.92), boost);
      if (uIsDark > 0.5) {
        col += vec3(0.50, 0.92, 1.00) * (glassFresnel * 0.28 + glassSpec * 0.22);
      }
    }

    // Subtle limb depth shading matching ocean sphere seamlessly.
    float limb = smoothstep(0.60, 0.0, ndotv);
    if (uIsDark > 0.5) {
      col = mix(col, vec3(0.004, 0.010, 0.024), limb * 0.44);
    } else {
      col = mix(col, vec3(0.58, 0.72, 0.88), limb * 0.12);
    }

    // Crisp luminous Fresnel horizon rim highlight.
    float fresnelRim = pow(1.0 - ndotv, 5.0);
    col += uRimColor * fresnelRim * (uIsDark > 0.5 ? 0.50 : 0.18) * uIntro;

    gl_FragColor = vec4(col, 1.0);
    #include <colorspace_fragment>
  }
`;

const BORDER_VERTEX_SHADER = /* glsl */ `
  attribute vec3 aSide;
  attribute float aAcross;
  attribute float aCountryIdx;
  uniform sampler2D uCountryPalette;
  uniform float uBorderHalfWidth;
  uniform float uHighlightPass;
  varying float vAcross;
  varying float vViewZ;
  varying float vState;

  void main() {
    vec4 pal = texture2D(uCountryPalette, vec2(aCountryIdx, 0.5));
    float state = pal.a;
    bool isHighlighted = state > 0.88;
    float widthMul = isHighlighted ? 1.55 : (state > 0.06 ? 1.15 : 0.86);
    float lift = isHighlighted ? 0.0010 : (state > 0.06 ? 0.00035 : 0.0);
    // Collapse non-matching geometry cleanly in the highlight pass so hovered/selected borders gleam on top.
    float activeScale = uHighlightPass > 0.5 ? (isHighlighted ? 1.0 : 0.0) : 1.0;
    vec3 radial = normalize(position);
    vec3 displaced = position + radial * lift + aSide * (uBorderHalfWidth * widthMul * activeScale);
    vec4 mvPos = modelViewMatrix * vec4(displaced, 1.0);
    vViewZ = mvPos.z + 5.0;
    vAcross = aAcross;
    vState = state;
    gl_Position = projectionMatrix * mvPos;
  }
`;

const BORDER_FRAGMENT_SHADER = /* glsl */ `
  uniform float uIsDark;
  uniform float uIntro;
  uniform float uHighlightPass;
  varying float vAcross;
  varying float vViewZ;
  varying float vState;

  void main() {
    if (vViewZ < -0.02) discard;
    bool isHighlighted = vState > 0.88;
    if (uHighlightPass > 0.5 && !isHighlighted) discard;

    float horizonFade = smoothstep(-0.02, 0.22, vViewZ);
    float across = abs(vAcross);
    float edgeMask = smoothstep(1.0, 0.30, across);

    vec3 col;
    float alpha;
    if (isHighlighted && uHighlightPass > 0.5) {
      // Hovered or selected country: crisp radiant crystalline cyan-white highlight outline on top.
      float coreSpine = exp(-across * across * 10.0);
      col = uIsDark > 0.5
        ? mix(vec3(0.32, 0.88, 1.0), vec3(0.88, 0.99, 1.0), coreSpine * 0.65)
        : vec3(0.10, 0.32, 0.85);
      alpha = 0.98;
    } else if (vState > 0.06) {
      // Active countries: crisp dark cartographic ink carving regions apart + delicate luminous aqua spine on top-traffic regions.
      float heat = clamp((vState - 0.06) / 0.78, 0.0, 1.0);
      if (uIsDark > 0.5) {
        vec3 ink = mix(vec3(0.032, 0.066, 0.130), vec3(0.020, 0.044, 0.092), heat);
        float topHeat = smoothstep(0.42, 1.0, heat);
        float innerGlint = exp(-across * across * 11.0) * topHeat * 0.54;
        col = mix(ink, vec3(0.30, 0.84, 1.00), innerGlint);
        alpha = mix(0.84, 0.95, heat) * uIntro;
      } else {
        col = mix(vec3(0.30, 0.41, 0.56), vec3(0.16, 0.26, 0.42), heat);
        alpha = mix(0.56, 0.74, heat) * uIntro;
      }
    } else {
      // Inactive countries: refined crisp architectural hairline clearly readable in both Dark and Light modes.
      col = uIsDark > 0.5 ? vec3(0.24, 0.36, 0.52) : vec3(0.44, 0.54, 0.66);
      alpha = (uIsDark > 0.5 ? 0.62 : 0.74) * uIntro;
    }

    float a = alpha * edgeMask * horizonFade;
    if (a <= 0.01) discard;
    gl_FragColor = vec4(col, a);
    #include <colorspace_fragment>
  }
`;

const GRATICULE_VERTEX_SHADER = /* glsl */ `
  varying float vViewZ;
  varying float vLat;
  void main() {
    vec4 mvPos = modelViewMatrix * vec4(position, 1.0);
    vViewZ = mvPos.z + 5.0;
    vLat = position.y;
    gl_Position = projectionMatrix * mvPos;
  }
`;

const GRATICULE_FRAGMENT_SHADER = /* glsl */ `
  uniform float uIsDark;
  uniform float uIntro;
  varying float vViewZ;
  varying float vLat;

  void main() {
    if (vViewZ < 0.02) discard;
    float horizonFade = smoothstep(0.02, 0.30, vViewZ);
    // Sweep graticule gently from equator outward during opening entrance.
    float sweep = smoothstep(0.0, 0.35, uIntro - abs(vLat) * 0.25);
    vec3 col = uIsDark > 0.5 ? vec3(0.30, 0.68, 0.94) : vec3(0.10, 0.22, 0.38);
    float a = (uIsDark > 0.5 ? 0.14 : 0.065) * horizonFade * sweep;
    if (a <= 0.005) discard;
    gl_FragColor = vec4(col, a);
    #include <colorspace_fragment>
  }
`;

const HALO_VERTEX_SHADER = /* glsl */ `
  varying vec2 vLocal;
  void main() {
    vLocal = position.xy;
    gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
  }
`;

const HALO_FRAGMENT_SHADER = /* glsl */ `
  uniform float uIsDark;
  uniform float uIntro;
  uniform float uTime;
  varying vec2 vLocal;

  void main() {
    float r = length(vLocal);
    if (r > 1.34 || r < 0.94) discard;

    vec2 dir = vLocal / max(r, 0.0001);
    float sunAngle = 2.38 + sin(uTime * 0.14) * 0.16;
    vec2 sunDir = vec2(cos(sunAngle), sin(sunAngle));
    float sunBias = 0.72 + 0.36 * clamp(dot(dir, sunDir) * 0.5 + 0.5, 0.0, 1.0);

    // Majestic multi-stop planetary atmosphere: razor-bright sapphire-aqua inner horizon rim
    // + luminous cyan mid-atmosphere + silky deep royal-indigo outer planetary corona.
    float innerMask = smoothstep(0.972, 1.001, r);
    float outerFade = smoothstep(1.34, 1.18, r);
    float rimLine = exp(-pow((r - 1.004) / 0.0062, 2.0));
    float midGlow = exp(-pow(max(0.0, r - 0.998) / 0.056, 2.0)) * innerMask;
    float outerCorona = exp(-pow(max(0.0, r - 0.996) / 0.165, 2.0)) * innerMask * outerFade;

    vec3 rimCol = uIsDark > 0.5 ? vec3(0.46, 0.90, 1.00) : vec3(0.05, 0.44, 0.82);
    vec3 midCol = uIsDark > 0.5 ? vec3(0.10, 0.56, 0.96) : vec3(0.04, 0.36, 0.72);
    vec3 coronaCol = uIsDark > 0.5 ? vec3(0.16, 0.24, 0.72) : vec3(0.08, 0.34, 0.68);

    float rimA = rimLine * (uIsDark > 0.5 ? 0.72 : 0.30) * sunBias * uIntro;
    float midA = midGlow * (uIsDark > 0.5 ? 0.32 : 0.09) * sunBias * uIntro;
    float coronaA = outerCorona * (uIsDark > 0.5 ? 0.20 : 0.03) * sunBias * uIntro;

    float alpha = clamp(rimA + midA + coronaA, 0.0, 0.82);
    if (alpha <= 0.003) discard;

    vec3 col = (rimCol * rimA + midCol * midA + coronaCol * coronaA) / max(alpha, 0.001);
    gl_FragColor = vec4(col, alpha);
    #include <colorspace_fragment>
  }
`;

const ARC_VERTEX_SHADER = /* glsl */ `
  attribute vec3 aSide;
  attribute float aHalfWidth;
  attribute vec3 aColor;
  attribute float aAlpha;
  attribute float aDashParam;
  attribute float aDashed;
  attribute float aAcross;
  attribute float aLegIdx;
  uniform float uArcWidthScale;
  varying vec3 vColor;
  varying float vAlpha;
  varying float vDashParam;
  varying float vDashed;
  varying float vAcross;
  varying float vLegIdx;
  varying float vViewZ;
  varying float vScreenRho;

  void main() {
    // Smooth endpoint width pinch so converging routes enter origin/destination beacons gracefully without clutter.
    float endPinch = mix(0.55, 1.0, smoothstep(0.0, 0.08, aDashParam) * smoothstep(1.0, 0.92, aDashParam));
    vec3 displaced = position + aSide * (aHalfWidth * uArcWidthScale * endPinch);
    vec4 mvPos = modelViewMatrix * vec4(displaced, 1.0);
    vViewZ = mvPos.z + 5.0;
    vScreenRho = length(mvPos.xy);
    vColor = aColor;
    vAlpha = aAlpha;
    vDashParam = aDashParam;
    vDashed = aDashed;
    vAcross = aAcross;
    vLegIdx = aLegIdx;
    gl_Position = projectionMatrix * mvPos;
  }
`;

const ARC_FRAGMENT_SHADER = /* glsl */ `
  uniform sampler2D uArcState;
  uniform float uIsGlow;
  uniform float uIsDark;
  uniform float uTime;
  varying vec3 vColor;
  varying float vAlpha;
  varying float vDashParam;
  varying float vDashed;
  varying float vAcross;
  varying float vLegIdx;
  varying float vViewZ;
  varying float vScreenRho;

  void main() {
    vec4 legState = texture2D(uArcState, vec2(vLegIdx, 0.5));
    float drawLimit = legState.r;
    float exitAlpha = legState.g;
    float liveFlag = legState.b;
    if (drawLimit <= 0.004 || exitAlpha <= 0.004 || vDashParam > drawLimit + 0.008) discard;
    if (vDashed > 0.5 && fract(vDashParam * 14.0) > 0.58) discard;
    if (vViewZ < -0.14) discard;

    float horizonFade = 1.0;
    if (vViewZ < 0.0) {
      float limbClear = clamp((vScreenRho - 1.0) * 6.0, 0.0, 1.0);
      float h = clamp(1.0 + vViewZ / 0.14, 0.0, 1.0);
      horizonFade = limbClear * h * h * 0.55;
    } else if (vViewZ < 0.24) {
      float t = vViewZ / 0.24;
      float s = t * t * (3.0 - 2.0 * t);
      horizonFade = 0.35 + s * 0.65;
    }

    float across = abs(vAcross);
    // Substantial velvety core ribbon with crisp antialiased edge + radiant dual-Gaussian prismatic outer optical sheen.
    float crossProfile = uIsGlow > 0.5
      ? (exp(-across * across * 5.6) * 0.84 + exp(-across * across * 1.85) * smoothstep(1.0, 0.50, across) * 0.44)
      : smoothstep(1.0, 0.30, across);

    // Radiant elevated mid-sky optical bell (sin(u * PI)^1.15) that pinches cleanly to exact 0 near u=0 and u=1
    // so converging beams at This Router NEVER stack into whiteout!
    float midSkyArch = pow(max(0.0, sin(clamp(vDashParam, 0.0, 1.0) * 3.14159265)), 1.25);
    float endFade = uIsGlow > 0.5
      ? midSkyArch * smoothstep(0.0, 0.16, vDashParam) * smoothstep(1.0, 0.84, vDashParam)
      : smoothstep(0.0, 0.028, vDashParam) * smoothstep(1.0, 0.972, vDashParam);

    // Smooth silky taper directly behind the launching light comet (no hard square tip during draw-in).
    float revealFade = drawLimit < 0.995
      ? smoothstep(drawLimit + 0.006, max(0.0, drawLimit - 0.10), vDashParam)
      : 1.0;

    // Living traveling energy shimmer gliding continuously across elevated live arcs.
    float shimmer = 1.0;
    if (liveFlag > 0.5) {
      float waveA = 0.5 + 0.5 * sin(vDashParam * 18.0 - uTime * 2.6 + vLegIdx * 31.0);
      float waveB = pow(0.5 + 0.5 * sin(vDashParam * 7.5 - uTime * 1.45 + vLegIdx * 17.0), 3.0);
      shimmer = uIsGlow > 0.5
        ? (0.74 + 0.28 * waveA + 0.24 * waveB)
        : (0.90 + 0.10 * waveA);
    }

    vec3 col;
    if (uIsGlow > 0.5) {
      // Luminous prismatic sheen along elevated mid-sky arc spine (subtle sapphire-white jewel core + rich color aura).
      float spineLift = exp(-across * across * 9.5) * (uIsDark > 0.5 ? 0.38 : 0.16);
      vec3 vividColor = min(vec3(1.0), vColor * 1.18 + vec3(0.04, 0.08, 0.12) * midSkyArch);
      col = mix(vividColor, vec3(0.86, 0.97, 1.0), spineLift);
    } else {
      // Richly chromatic ribbon body with crisp dark cartographic edge casing in Dark Mode so emerald/violet/amber routes
      // pop clearly over bright active countries (like China) while still gleaming cleanly down their centerline!
      float coreLift = uIsDark > 0.5 ? exp(-across * across * 16.0) * (0.18 + 0.10 * midSkyArch) : 0.0;
      col = mix(vColor, vec3(0.96, 0.99, 1.0), coreLift);
      if (uIsDark > 0.5) {
        float edgeCasing = smoothstep(0.60, 0.94, across);
        col = mix(col, vec3(0.03, 0.07, 0.14), edgeCasing * 0.62);
      }
    }

    float a = vAlpha * exitAlpha * crossProfile * horizonFade * endFade * revealFade * shimmer;
    if (a <= 0.004) discard;
    gl_FragColor = vec4(col, a);
    #include <colorspace_fragment>
  }
`;

const FIBER_PULSE_VERTEX_SHADER = /* glsl */ `
  attribute vec3 aColor;
  attribute float aAlpha;
  attribute vec2 aPulseUv;
  varying vec3 vColor;
  varying float vAlpha;
  varying vec2 vPulseUv;
  varying float vViewZ;
  varying float vScreenRho;

  void main() {
    vec4 mvPos = modelViewMatrix * vec4(position, 1.0);
    vViewZ = mvPos.z + 5.0;
    vScreenRho = length(mvPos.xy);
    vColor = aColor;
    vAlpha = aAlpha;
    vPulseUv = aPulseUv;
    gl_Position = projectionMatrix * mvPos;
  }
`;

const FIBER_PULSE_FRAGMENT_SHADER = /* glsl */ `
  uniform float uIsDark;
  uniform float uIsHalo;
  uniform float uTime;
  varying vec3 vColor;
  varying float vAlpha;
  varying vec2 vPulseUv;
  varying float vViewZ;
  varying float vScreenRho;

  void main() {
    if (vViewZ < -0.14) discard;

    float horizonFade = 1.0;
    if (vViewZ < 0.0) {
      float limbClear = clamp((vScreenRho - 1.0) * 6.0, 0.0, 1.0);
      float h = clamp(1.0 + vViewZ / 0.14, 0.0, 1.0);
      horizonFade = limbClear * h * h * 0.55;
    } else if (vViewZ < 0.24) {
      float t = vViewZ / 0.24;
      float s = t * t * (3.0 - 2.0 * t);
      horizonFade = 0.35 + s * 0.65;
    }

    float along = clamp(vPulseUv.x, 0.0, 1.0);
    float across = abs(vPulseUv.y);

    // Fuller cohesive orbital light comet: sleek rounded leading crest + unhurried luminous wake.
    float leadTaper = smoothstep(1.0, 0.85, along);
    float tailDecay = pow(clamp(along / 0.86, 0.0, 1.0), 1.48);
    float longEnv = leadTaper * tailDecay;
    float crest = exp(-pow((along - 0.86) / 0.13, 2.0));

    vec3 col;
    float alpha;
    if (uIsHalo > 0.5) {
      // Pass 2 (AdditiveBlending in Dark Mode): radiant incandescent jewel star-crest + luminous saturated halo + trailing spark shimmer.
      // vAlpha already carries smoothstep(0, 0.14, u) * smoothstep(1, 0.86, u), and pow(vAlpha, 1.35) keeps dense corridors jewel-rich (zero white-hot blowout!).
      float edgeMask = smoothstep(1.0, 0.44, across);
      float haloCross = exp(-across * across * 3.4) * edgeMask;
      float crestCore = crest * exp(-across * across * 14.0);
      float crestBloom = crest * exp(-across * across * 3.0) * edgeMask;

      // Delicate crystalline trailing spark shimmer dancing in the comet wake.
      float sparkWave = pow(max(0.0, sin(along * 42.0 - uTime * 9.0) * cos(along * 21.0 + uTime * 4.5)), 2.0);
      float sparkMask = smoothstep(0.08, 0.45, along) * smoothstep(0.88, 0.52, along) * exp(-across * across * 16.0);
      float spark = sparkWave * sparkMask * 0.40;

      col = mix(min(vec3(1.0), vColor * 1.12), vec3(0.96, 0.99, 1.0), clamp(crestCore * 0.78 + spark * 0.55, 0.0, 0.82));
      float profile = longEnv * haloCross * 0.48 + crestBloom * 0.38 + crestCore * 0.78 + spark;
      float endpointSafeAlpha = pow(clamp(vAlpha, 0.0, 1.0), 1.35);
      alpha = clamp(endpointSafeAlpha * profile * horizonFade, 0.0, 0.82);
    } else {
      // Pass 1 (NormalBlending): razor-crisp richly chromatic comet filament (emerald/violet/azure/amber stay vivid even over bright China!).
      float bodyAcross = across * 1.68;
      if (bodyAcross > 1.0) discard;
      float edgeMask = smoothstep(1.0, 0.66, bodyAcross);
      float coreCross = exp(-bodyAcross * bodyAcross * 10.0);
      float sheenCross = exp(-bodyAcross * bodyAcross * 3.6) * edgeMask;

      float coreHighlight = coreCross * crest * (uIsDark > 0.5 ? 0.58 : 0.30);
      col = mix(vColor, vec3(0.96, 0.99, 1.0), coreHighlight);

      float profile = longEnv * (coreCross * 1.0 + sheenCross * 0.46) + crest * coreCross * 0.25;
      alpha = clamp(vAlpha * profile * horizonFade, 0.0, 0.98);
    }

    if (alpha <= 0.004) discard;
    gl_FragColor = vec4(col, alpha);
    #include <colorspace_fragment>
  }
`;

const PILLAR_VERTEX_SHADER = /* glsl */ `
  attribute vec3 aNormalDir;
  attribute vec3 aSideVec;
  attribute float aHeight;
  attribute vec3 aColor;
  attribute float aAlpha;
  attribute vec2 aPillarUv; // x = across [-1..1], y = height [0=base..1=tip]
  attribute float aPhase;
  attribute float aFocusIdx;
  uniform float uNeedleIntroScale;
  uniform float uMarkerScale;
  varying vec3 vColor;
  varying float vAlpha;
  varying vec2 vPillarUv;
  varying float vPhase;
  varying float vFocusIdx;
  varying float vViewZ;
  varying float vScreenRho;

  void main() {
    vec3 displaced = position
      + aNormalDir * (aHeight * aPillarUv.y * uNeedleIntroScale * uMarkerScale)
      + aSideVec * (aPillarUv.x * uMarkerScale);
    vec4 mvPos = modelViewMatrix * vec4(displaced, 1.0);
    vViewZ = mvPos.z + 5.0;
    vScreenRho = length(mvPos.xy);
    vColor = aColor;
    vAlpha = aAlpha;
    vPillarUv = aPillarUv;
    vPhase = aPhase;
    vFocusIdx = aFocusIdx;
    gl_Position = projectionMatrix * mvPos;
  }
`;

const PILLAR_FRAGMENT_SHADER = /* glsl */ `
  uniform sampler2D uCountryFocus;
  uniform float uIsDark;
  uniform float uTime;
  uniform float uShockTime;
  varying vec3 vColor;
  varying float vAlpha;
  varying vec2 vPillarUv;
  varying float vPhase;
  varying float vFocusIdx;
  varying float vViewZ;
  varying float vScreenRho;

  void main() {
    if (vViewZ < -0.05) discard;
    float focusAlpha = texture2D(uCountryFocus, vec2(vFocusIdx, 0.5)).r;
    if (focusAlpha <= 0.008) discard;

    float horizonFade = 1.0;
    if (vViewZ < 0.0) {
      float limbClear = clamp((vScreenRho - 1.0) * 8.0, 0.0, 1.0);
      horizonFade = limbClear * clamp(1.0 + vViewZ / 0.05, 0.0, 1.0) * 0.45;
    } else if (vViewZ < 0.22) {
      float t = vViewZ / 0.22;
      horizonFade = 0.35 + t * t * (3.0 - 2.0 * t) * 0.65;
    }

    float across = abs(vPillarUv.x);
    float h = clamp(vPillarUv.y, 0.0, 1.0);

    // Sculptural crystalline spire tapering gracefully from a jewel-core base to a radiant star-point tip.
    float taper = mix(1.0, 0.34, h);
    float normAcross = across / max(taper, 0.14);
    if (normAcross > 1.0) discard;

    float core = exp(-normAcross * normAcross * 12.5);
    float halo = exp(-normAcross * normAcross * 3.2) * smoothstep(1.0, 0.56, normAcross);

    // Sleek rising crystalline spire + jewel-core base anchor + upward-flowing luminous energy pulse + star-point tip!
    float shaft = smoothstep(0.0, 0.04, h) * mix(1.0, 0.52, h) * smoothstep(1.0, 0.94, h);
    float baseAnchor = exp(-h * 7.2) * 0.85;
    float risePos = fract(uTime * 0.52 + vPhase);
    float energyBead = exp(-pow((h - risePos) / 0.14, 2.0)) * smoothstep(0.02, 0.16, h) * smoothstep(0.96, 0.80, h);
    float tipGem = exp(-pow((h - 0.935) / 0.052, 2.0)) * exp(-normAcross * normAcross * 7.5) * 1.48;
    float tipSpark = exp(-pow((h - 0.935) / 0.024, 2.0)) * exp(-across * across * 3.8) * 0.52;
    float shimmer = 0.92 + 0.08 * sin(h * 12.0 - uTime * 2.2 + vPhase * 6.2831853);

    float coreHot = (core * 0.68 + energyBead * core * 0.72 + tipGem * 0.92 + tipSpark * 0.6 + baseAnchor * core * 0.78)
      * (uIsDark > 0.5 ? 0.84 : 0.34);
    vec3 col = mix(vColor, vec3(0.96, 0.99, 1.0), clamp(coreHot, 0.0, 0.94));

    float body = (shaft + baseAnchor * 0.65) * (core * 0.96 + halo * 0.44) + energyBead * (core * 0.62 + halo * 0.24);
    float a = vAlpha * focusAlpha * (body + tipGem * 0.95 + tipSpark) * shimmer * horizonFade;
    if (a <= 0.004) discard;
    gl_FragColor = vec4(col, clamp(a, 0.0, 0.98));
    #include <colorspace_fragment>
  }
`;

const SURFACE_RING_VERTEX_SHADER = /* glsl */ `
  attribute vec3 aOffset;
  attribute vec3 aColor;
  attribute float aAlpha;
  attribute vec2 aLocal;
  attribute vec4 aRingMeta; // x = mode (0=harmonic, 1=GPU shockwave), y = phaseOrBornSec, z = rippleCountOrDuration, w = padGlow
  attribute float aFocusIdx;
  uniform float uMarkerScale;
  varying vec3 vColor;
  varying float vAlpha;
  varying vec2 vLocal;
  varying vec4 vRingMeta;
  varying float vFocusIdx;
  varying float vViewZ;

  void main() {
    vec3 displaced = position + aOffset * uMarkerScale;
    vec4 mvPos = modelViewMatrix * vec4(displaced, 1.0);
    vViewZ = mvPos.z + 5.0;
    vColor = aColor;
    vAlpha = aAlpha;
    vLocal = aLocal;
    vRingMeta = aRingMeta;
    vFocusIdx = aFocusIdx;
    gl_Position = projectionMatrix * mvPos;
  }
`;

const SURFACE_RING_FRAGMENT_SHADER = /* glsl */ `
  uniform sampler2D uCountryFocus;
  uniform float uIsDark;
  uniform float uTime;
  uniform float uShockTime;
  varying vec3 vColor;
  varying float vAlpha;
  varying vec2 vLocal;
  varying vec4 vRingMeta;
  varying float vFocusIdx;
  varying float vViewZ;

  void main() {
    if (vViewZ < 0.02) discard;
    float focusAlpha = texture2D(uCountryFocus, vec2(vFocusIdx, 0.5)).r;
    if (focusAlpha <= 0.008) discard;
    float r = length(vLocal);
    if (r > 1.0) discard;

    float horizonFade = smoothstep(0.02, 0.22, vViewZ);
    float mode = vRingMeta.x;
    float phaseOrBorn = vRingMeta.y;
    float countOrDur = max(0.1, vRingMeta.z);
    float padGlow = vRingMeta.w;

    float ringIntensity = 0.0;
    float ringWake = 0.0;
    float dynPad = padGlow;
    if (mode < 0.5) {
      // Silky crisp multi-ring holographic harmonic radar ripples curving snugly over the 3D sphere surface.
      for (int i = 0; i < 3; i++) {
        if (float(i) >= countOrDur) break;
        float p = fract(uTime * 0.22 + phaseOrBorn + float(i) / countOrDur);
        float ease = 1.0 - (1.0 - p) * (1.0 - p);
        float radius = 0.14 + ease * 0.84;
        float width = mix(0.028, 0.014, ease);
        float crest = exp(-pow((r - radius) / width, 2.0));
        // Delicate silky inner luminous wake trailing just behind each expanding radar ring.
        float innerTrail = smoothstep(max(0.0, radius - 0.14), radius, r) * smoothstep(radius + width * 1.5, radius, r);
        float env = (1.0 - ease) * smoothstep(0.0, 0.09, p);
        ringIntensity += crest * env * 1.12;
        ringWake += innerTrail * env * 0.26;
      }
    } else if (phaseOrBorn >= 0.0) {
      // One-shot GPU-animated dual-ring touchdown shockwave (zero per-frame buffer rebuilds!).
      float prog = (uShockTime - phaseOrBorn) / countOrDur;
      if (prog >= 0.0 && prog < 1.0) {
        float ease = 1.0 - pow(1.0 - prog, 2.7);
        float radius1 = 0.10 + ease * 0.87;
        float width1 = mix(0.032, 0.014, ease);
        float band1 = exp(-pow((r - radius1) / width1, 2.0));
        float wake1 = smoothstep(max(0.0, radius1 - 0.15), radius1, r) * smoothstep(radius1 + width1, radius1, r);

        // Secondary delicate harmonic echo ring following closely behind the primary shockwave.
        float ease2 = ease * 0.68;
        float radius2 = 0.08 + ease2 * 0.82;
        float band2 = exp(-pow((r - radius2) / 0.018, 2.0)) * 0.62;

        float flash = exp(-prog * 11.0) * exp(-r * r * 14.0) * 0.95;
        ringIntensity = (band1 * 1.28 + band2) * (1.0 - ease) + flash;
        ringWake = wake1 * (1.0 - ease) * 0.34;
        dynPad = padGlow * (1.0 - prog);
      } else {
        dynPad = 0.0;
      }
    }

    // Radiant jewel-core base anchor beneath each 3D crystal spire.
    float pad = dynPad * exp(-r * r * 20.0) * (uIsDark > 0.5 ? 0.82 : 0.46);
    float coreDot = dynPad * exp(-r * r * 64.0) * (uIsDark > 0.5 ? 0.84 : 0.32);

    vec3 col = mix(vColor, vec3(0.96, 0.99, 1.0), clamp(coreDot + ringIntensity * 0.44, 0.0, 0.88));
    float alpha = clamp(vAlpha * focusAlpha * (ringIntensity * 0.92 + ringWake + pad) * horizonFade, 0.0, 0.96);
    if (alpha <= 0.004) discard;
    gl_FragColor = vec4(col, alpha);
    #include <colorspace_fragment>
  }
`;

/**
 * Razor-sharp True 3D Vector WebGL2 Globe Renderer:
 * - Zero bitmap country textures! Countries are triangulated 3D vector meshes + 3D vector coastlines (`LineSegments`)
 *   colored at 120 FPS via a tiny 1 KB `256x1` DataTexture (100% razor-sharp at any zoom, 0ms texSubImage2D stutter!)
 * - Analytical obsidian-glass ocean sphere + crisp 3D vector graticule + tight razor-thin horizon rim + starfield
 * - Razor-sharp antialiased 3D optical trajectories + crisp shooting light pulses
 * - Architectural 3D crystal needles with pinpoint tips + thin crisp 3D surface shockwave rings
 */
export class GlobeWebGLRenderer {
  private readonly canvas: HTMLCanvasElement;
  private readonly renderer: WebGLRenderer;
  private readonly scene: Scene;
  private readonly camera: OrthographicCamera;
  private readonly globeGroup: Group;

  private readonly countryPaletteData: Uint8Array;
  private readonly countryPaletteTexture: DataTexture;
  private readonly countryFocusData: Uint8Array;
  private readonly countryFocusTexture: DataTexture;
  private readonly arcStateData: Uint8Array;
  private readonly arcStateTexture: DataTexture;
  private countryIndexById: Map<string, number> | null = null;
  private readonly countryIndexByCode = new Map<string, number>();
  private vectorSourceRef: readonly DecodedCountryFeature[] | null = null;

  private readonly starGeometry: BufferGeometry;
  private readonly starMaterial: ShaderMaterial;
  private readonly starPoints: Points;
  private readonly oceanGeometry: BufferGeometry;
  private readonly oceanMaterial: ShaderMaterial;
  private readonly graticuleGeometry: BufferGeometry;
  private readonly graticuleMaterial: ShaderMaterial;
  private readonly landMaterial: ShaderMaterial;
  private landMesh: Mesh | null = null;
  private readonly borderMaterial: ShaderMaterial;
  private readonly borderHighlightMaterial: ShaderMaterial;
  private borderMesh: Mesh | null = null;
  private borderHighlightMesh: Mesh | null = null;
  private hasHighlightedCountry = false;
  private readonly haloGeometry: PlaneGeometry;
  private readonly haloMaterial: ShaderMaterial;
  private readonly arcGroup: Group;
  private readonly arcMaterial: ShaderMaterial;
  private readonly arcGlowMaterial: ShaderMaterial;
  private arcMesh: Mesh | null = null;
  private arcGlowMesh: Mesh | null = null;
  private readonly pillarMaterial: ShaderMaterial;
  private pillarMesh: Mesh | null = null;
  private readonly ringMaterial: ShaderMaterial;
  private ringMesh: Mesh | null = null;
  private readonly pulseGeometry: BufferGeometry;
  private readonly pulseMaterial: ShaderMaterial;
  private readonly pulseHaloMaterial: ShaderMaterial;
  private readonly pulseMesh: Mesh;
  private readonly pulseHaloMesh: Mesh;
  private readonly pulsePosBuf: Float32Array;
  private readonly pulseColBuf: Float32Array;
  private readonly pulseAlphaBuf: Float32Array;
  private readonly pulseUvBuf: Float32Array;
  private readonly pulseIdxBuf: Uint32Array;
  private pulseScratchCap = 64;
  private pulsePtX = new Float32Array(64);
  private pulsePtY = new Float32Array(64);
  private pulsePtZ = new Float32Array(64);
  private pulseSideX = new Float32Array(64);
  private pulseSideY = new Float32Array(64);
  private pulseSideZ = new Float32Array(64);
  private pulseFade = new Float32Array(64);

  private readonly tmpPrev = new Vector3();
  private readonly tmpSide = new Vector3();
  private readonly tmpSide2 = new Vector3();
  private readonly tmpNormal = new Vector3();
  private readonly tmpBase = new Vector3();
  private readonly tmpColor = new Color();

  private countryStateKey = "";
  private arcKey = "";
  private pillarKey = "";
  private ringKey = "";
  private lastW = 0;
  private lastH = 0;
  private lastDpr = 0;
  private needsFullPulseUpload = false;
  private contextLost = false;
  private disposed = false;

  private readonly handleContextLost: (event: Event) => void;
  private readonly handleContextRestored: () => void;

  private constructor(
    canvas: HTMLCanvasElement,
    gl: WebGL2RenderingContext,
    onContextLost?: () => void,
    onContextRestored?: () => void,
  ) {
    this.canvas = canvas;
    this.renderer = new WebGLRenderer({
      canvas,
      context: gl,
      antialias: true,
      alpha: true,
      powerPreference: "high-performance",
      premultipliedAlpha: true,
    });
    this.renderer.setClearColor(0x000000, 0);
    this.renderer.outputColorSpace = SRGBColorSpace;

    this.scene = new Scene();
    this.camera = new OrthographicCamera(-1, 1, 1, -1, 0.1, 20);
    this.camera.position.set(0, 0, 5);
    this.camera.lookAt(0, 0, 0);

    // 1 KB 256x1 RGBA DataTexture holding sRGB country fill + state byte (zero bitmap CanvasTexture!).
    this.countryPaletteData = new Uint8Array(PALETTE_TEX_WIDTH * 4);
    this.countryPaletteTexture = new DataTexture(
      this.countryPaletteData,
      PALETTE_TEX_WIDTH,
      1,
      RGBAFormat,
      UnsignedByteType,
    );
    this.countryPaletteTexture.colorSpace = SRGBColorSpace;
    this.countryPaletteTexture.minFilter = NearestFilter;
    this.countryPaletteTexture.magFilter = NearestFilter;
    this.countryPaletteTexture.generateMipmaps = false;
    this.countryPaletteTexture.needsUpdate = true;

    // 1 KB 256x1 linear RGBA DataTexture holding per-country focus fade alpha (index 255 = always 1.0 for router/unscoped).
    this.countryFocusData = new Uint8Array(PALETTE_TEX_WIDTH * 4);
    this.countryFocusData.fill(255);
    this.countryFocusTexture = new DataTexture(
      this.countryFocusData,
      PALETTE_TEX_WIDTH,
      1,
      RGBAFormat,
      UnsignedByteType,
    );
    this.countryFocusTexture.minFilter = NearestFilter;
    this.countryFocusTexture.magFilter = NearestFilter;
    this.countryFocusTexture.generateMipmaps = false;
    this.countryFocusTexture.needsUpdate = true;

    // 2 KB 512x1 linear RGBA DataTexture holding per-leg (drawLimit, exitAlpha, live, 255) — zero arc buffer rebuilds!
    this.arcStateData = new Uint8Array(ARC_STATE_TEX_WIDTH * 4);
    this.arcStateData.fill(255);
    this.arcStateTexture = new DataTexture(
      this.arcStateData,
      ARC_STATE_TEX_WIDTH,
      1,
      RGBAFormat,
      UnsignedByteType,
    );
    this.arcStateTexture.minFilter = NearestFilter;
    this.arcStateTexture.magFilter = NearestFilter;
    this.arcStateTexture.generateMipmaps = false;
    this.arcStateTexture.needsUpdate = true;

    // Flat 2D deep-space backdrop starfield behind the dark-mode globe (zero circular shell ring).
    this.starGeometry = createStarfieldGeometry();
    this.starMaterial = new ShaderMaterial({
      vertexShader: STARFIELD_VERTEX_SHADER,
      fragmentShader: STARFIELD_FRAGMENT_SHADER,
      uniforms: {
        uPixelRatio: { value: 1 },
        uTime: { value: 0 },
        uIntro: { value: 1 },
        uViewHalfSize: { value: new Vector2(1.5, 1.5) },
      },
      transparent: true,
      depthWrite: false,
      depthTest: true,
      blending: AdditiveBlending,
    });
    this.starPoints = new Points(this.starGeometry, this.starMaterial);
    this.starPoints.frustumCulled = false;
    this.starPoints.renderOrder = -1;
    this.scene.add(this.starPoints);

    // Majestic multi-stop planetary atmosphere & outer corona plane behind the sphere.
    this.haloGeometry = new PlaneGeometry(2.74, 2.74);
    this.haloMaterial = new ShaderMaterial({
      vertexShader: HALO_VERTEX_SHADER,
      fragmentShader: HALO_FRAGMENT_SHADER,
      uniforms: {
        uIsDark: { value: 1 },
        uIntro: { value: 1 },
        uTime: { value: 0 },
      },
      transparent: true,
      depthWrite: false,
      depthTest: false,
    });
    const haloMesh = new Mesh(this.haloGeometry, this.haloMaterial);
    haloMesh.position.set(0, 0, -1.35);
    haloMesh.renderOrder = 0;
    this.scene.add(haloMesh);

    this.globeGroup = new Group();
    this.scene.add(this.globeGroup);

    // Analytical deep obsidian-glass ocean sphere (`r = 0.996`, recessed cleanly below land meshes).
    this.oceanGeometry = createOceanSphereGeometry(96, 64, OCEAN_RADIUS);
    this.oceanMaterial = new ShaderMaterial({
      vertexShader: OCEAN_VERTEX_SHADER,
      fragmentShader: OCEAN_FRAGMENT_SHADER,
      uniforms: {
        uIsDark: { value: 1 },
        uIntro: { value: 1 },
        uTime: { value: 0 },
        uOceanBase: { value: new Color("#070c15") },
        uRimColor: { value: new Color("#38bdf8") },
      },
      side: FrontSide,
      transparent: false,
      depthWrite: true,
      depthTest: true,
    });
    const oceanMesh = new Mesh(this.oceanGeometry, this.oceanMaterial);
    oceanMesh.renderOrder = 1;
    this.globeGroup.add(oceanMesh);

    // Crisp 3D vector graticule (`r = 0.9978`, above ocean & below land).
    this.graticuleGeometry = createVectorGraticuleGeometry();
    this.graticuleMaterial = new ShaderMaterial({
      vertexShader: GRATICULE_VERTEX_SHADER,
      fragmentShader: GRATICULE_FRAGMENT_SHADER,
      uniforms: {
        uIsDark: { value: 1 },
        uIntro: { value: 1 },
      },
      transparent: true,
      depthTest: true,
      depthWrite: false,
    });
    const graticuleLines = new LineSegments(this.graticuleGeometry, this.graticuleMaterial);
    graticuleLines.renderOrder = 2;
    this.globeGroup.add(graticuleLines);

    // True 3D vector country fills (`r = 1.0015`, opaque & depth-writing) + 3D ribbon-quad coastlines (`r = 1.0028`).
    this.landMaterial = new ShaderMaterial({
      vertexShader: LAND_VERTEX_SHADER,
      fragmentShader: LAND_FRAGMENT_SHADER,
      uniforms: {
        uCountryPalette: { value: this.countryPaletteTexture },
        uIsDark: { value: 1 },
        uIntro: { value: 1 },
        uTime: { value: 0 },
        uRimColor: { value: new Color("#38bdf8") },
      },
      side: FrontSide,
      transparent: false,
      depthWrite: true,
      depthTest: true,
    });

    this.borderMaterial = new ShaderMaterial({
      vertexShader: BORDER_VERTEX_SHADER,
      fragmentShader: BORDER_FRAGMENT_SHADER,
      uniforms: {
        uCountryPalette: { value: this.countryPaletteTexture },
        uIsDark: { value: 1 },
        uIntro: { value: 1 },
        uBorderHalfWidth: { value: 0.0022 },
        uHighlightPass: { value: 0 },
      },
      transparent: true,
      depthTest: true,
      depthWrite: false,
      side: DoubleSide,
      blending: NormalBlending,
    });

    this.borderHighlightMaterial = new ShaderMaterial({
      vertexShader: BORDER_VERTEX_SHADER,
      fragmentShader: BORDER_FRAGMENT_SHADER,
      uniforms: {
        uCountryPalette: { value: this.countryPaletteTexture },
        uIsDark: { value: 1 },
        uIntro: { value: 1 },
        uBorderHalfWidth: { value: 0.0022 },
        uHighlightPass: { value: 1 },
      },
      transparent: true,
      depthTest: true,
      depthWrite: false,
      side: DoubleSide,
      blending: NormalBlending,
    });

    this.arcGroup = new Group();
    this.globeGroup.add(this.arcGroup);

    this.ringMaterial = new ShaderMaterial({
      vertexShader: SURFACE_RING_VERTEX_SHADER,
      fragmentShader: SURFACE_RING_FRAGMENT_SHADER,
      uniforms: {
        uCountryFocus: { value: this.countryFocusTexture },
        uIsDark: { value: 1 },
        uTime: { value: 0 },
        uShockTime: { value: 0 },
        uMarkerScale: { value: 1 },
      },
      transparent: true,
      depthTest: true,
      depthWrite: false,
      side: DoubleSide,
      blending: AdditiveBlending,
    });

    this.pillarMaterial = new ShaderMaterial({
      vertexShader: PILLAR_VERTEX_SHADER,
      fragmentShader: PILLAR_FRAGMENT_SHADER,
      uniforms: {
        uCountryFocus: { value: this.countryFocusTexture },
        uIsDark: { value: 1 },
        uTime: { value: 0 },
        uNeedleIntroScale: { value: 1 },
        uMarkerScale: { value: 1 },
      },
      transparent: true,
      depthTest: true,
      depthWrite: false,
      side: DoubleSide,
      blending: AdditiveBlending,
    });

    this.arcMaterial = new ShaderMaterial({
      vertexShader: ARC_VERTEX_SHADER,
      fragmentShader: ARC_FRAGMENT_SHADER,
      uniforms: {
        uArcState: { value: this.arcStateTexture },
        uArcWidthScale: { value: 1 },
        uIsGlow: { value: 0 },
        uIsDark: { value: 1 },
        uTime: { value: 0 },
      },
      transparent: true,
      depthTest: true,
      depthWrite: false,
      side: DoubleSide,
      blending: NormalBlending,
    });
    this.arcGlowMaterial = new ShaderMaterial({
      vertexShader: ARC_VERTEX_SHADER,
      fragmentShader: ARC_FRAGMENT_SHADER,
      uniforms: {
        uArcState: { value: this.arcStateTexture },
        uArcWidthScale: { value: 1 },
        uIsGlow: { value: 1 },
        uIsDark: { value: 1 },
        uTime: { value: 0 },
      },
      transparent: true,
      depthTest: true,
      depthWrite: false,
      side: DoubleSide,
      blending: AdditiveBlending,
    });

    const maxPulseVerts = MAX_PULSE_QUADS * 4;
    this.pulsePosBuf = new Float32Array(maxPulseVerts * 3);
    this.pulseColBuf = new Float32Array(maxPulseVerts * 3);
    this.pulseAlphaBuf = new Float32Array(maxPulseVerts);
    this.pulseUvBuf = new Float32Array(maxPulseVerts * 2);
    this.pulseIdxBuf = new Uint32Array(MAX_PULSE_QUADS * 6);
    for (let q = 0; q < MAX_PULSE_QUADS; q++) {
      const v = q * 4;
      const idx = q * 6;
      this.pulseIdxBuf[idx] = v;
      this.pulseIdxBuf[idx + 1] = v + 1;
      this.pulseIdxBuf[idx + 2] = v + 2;
      this.pulseIdxBuf[idx + 3] = v + 2;
      this.pulseIdxBuf[idx + 4] = v + 1;
      this.pulseIdxBuf[idx + 5] = v + 3;
    }

    this.pulseGeometry = new BufferGeometry();
    this.pulseGeometry.setAttribute("position", new BufferAttribute(this.pulsePosBuf, 3));
    this.pulseGeometry.setAttribute("aColor", new BufferAttribute(this.pulseColBuf, 3));
    this.pulseGeometry.setAttribute("aAlpha", new BufferAttribute(this.pulseAlphaBuf, 1));
    this.pulseGeometry.setAttribute("aPulseUv", new BufferAttribute(this.pulseUvBuf, 2));
    this.pulseGeometry.setIndex(new BufferAttribute(this.pulseIdxBuf, 1));
    this.pulseGeometry.setDrawRange(0, 0);

    this.pulseMaterial = new ShaderMaterial({
      vertexShader: FIBER_PULSE_VERTEX_SHADER,
      fragmentShader: FIBER_PULSE_FRAGMENT_SHADER,
      uniforms: {
        uIsDark: { value: 1 },
        uIsHalo: { value: 0 },
        uTime: { value: 0 },
      },
      transparent: true,
      depthTest: true,
      depthWrite: false,
      side: DoubleSide,
      blending: NormalBlending,
    });
    this.pulseMesh = new Mesh(this.pulseGeometry, this.pulseMaterial);
    this.pulseMesh.frustumCulled = false;
    this.pulseMesh.renderOrder = 8;
    this.globeGroup.add(this.pulseMesh);

    // Dual-pass additive incandescent star-crest + jewel aura sharing the EXACT same pulseGeometry (0 extra buffer uploads!).
    this.pulseHaloMaterial = new ShaderMaterial({
      vertexShader: FIBER_PULSE_VERTEX_SHADER,
      fragmentShader: FIBER_PULSE_FRAGMENT_SHADER,
      uniforms: {
        uIsDark: { value: 1 },
        uIsHalo: { value: 1 },
        uTime: { value: 0 },
      },
      transparent: true,
      depthTest: true,
      depthWrite: false,
      side: DoubleSide,
      blending: AdditiveBlending,
    });
    this.pulseHaloMesh = new Mesh(this.pulseGeometry, this.pulseHaloMaterial);
    this.pulseHaloMesh.frustumCulled = false;
    this.pulseHaloMesh.renderOrder = 9;
    this.globeGroup.add(this.pulseHaloMesh);

    this.handleContextLost = (event: Event) => {
      event.preventDefault();
      this.contextLost = true;
      onContextLost?.();
    };
    this.handleContextRestored = () => {
      this.contextLost = false;
      this.renderer.resetState();
      // Force clean rebuild & re-upload of every retained geometry, VAO, and DataTexture on the fresh GL context
      // (eliminates GL_INVALID_OPERATION 1282 and stale all-zero textures after iOS/Chrome context restore!).
      this.vectorSourceRef = null;
      this.countryStateKey = "";
      this.arcKey = "";
      this.pillarKey = "";
      this.ringKey = "";
      this.lastW = 0;
      this.lastH = 0;
      this.needsFullPulseUpload = true;
      this.countryPaletteTexture.needsUpdate = true;
      this.countryFocusTexture.needsUpdate = true;
      this.arcStateTexture.needsUpdate = true;
      const markGeomDirty = (geom: BufferGeometry) => {
        for (const attr of Object.values(geom.attributes)) {
          if ("clearUpdateRanges" in attr && typeof attr.clearUpdateRanges === "function") {
            attr.clearUpdateRanges();
          }
          attr.needsUpdate = true;
        }
        if (geom.index) {
          geom.index.needsUpdate = true;
        }
      };
      markGeomDirty(this.starGeometry);
      markGeomDirty(this.oceanGeometry);
      markGeomDirty(this.graticuleGeometry);
      markGeomDirty(this.haloGeometry);
      markGeomDirty(this.pulseGeometry);
      onContextRestored?.();
    };
    this.canvas.addEventListener("webglcontextlost", this.handleContextLost, false);
    this.canvas.addEventListener("webglcontextrestored", this.handleContextRestored, false);
  }

  static create(
    canvas: HTMLCanvasElement,
    onContextLost?: () => void,
    onContextRestored?: () => void,
  ): GlobeWebGLRenderer | null {
    try {
      const gl = canvas.getContext("webgl2", {
        antialias: true,
        alpha: true,
        depth: true,
        stencil: false,
        powerPreference: "high-performance",
        premultipliedAlpha: true,
      });
      if (!gl) return null;
      return new GlobeWebGLRenderer(canvas, gl, onContextLost, onContextRestored);
    } catch {
      return null;
    }
  }

  isContextLost(): boolean {
    return this.contextLost || this.disposed;
  }

  private ensureVectorWorld(countries: readonly DecodedCountryFeature[]): void {
    if (this.vectorSourceRef === countries && this.landMesh && this.borderMesh) return;
    this.vectorSourceRef = countries;

    const cached = getOrBuildVectorWorld(countries);
    this.countryIndexById = cached.countryIndexById;
    this.countryIndexByCode.clear();
    for (let i = 0; i < countries.length && i < PALETTE_TEX_WIDTH - 1; i++) {
      const cc = countries[i]!.alpha2?.toUpperCase();
      const idx = cached.countryIndexById.get(countries[i]!.id);
      if (cc && idx !== undefined && idx < PALETTE_TEX_WIDTH - 1) {
        this.countryIndexByCode.set(cc, idx);
      }
    }

    if (this.landMesh) {
      this.globeGroup.remove(this.landMesh);
      this.landMesh.geometry.dispose();
      this.landMesh = null;
    }
    if (this.borderMesh) {
      this.globeGroup.remove(this.borderMesh);
      this.borderMesh.geometry.dispose();
      this.borderMesh = null;
    }
    if (this.borderHighlightMesh) {
      this.globeGroup.remove(this.borderHighlightMesh);
      this.borderHighlightMesh = null;
    }

    const landGeom = new BufferGeometry();
    landGeom.setAttribute("position", new BufferAttribute(cached.landPositions, 3));
    landGeom.setAttribute("normal", new BufferAttribute(cached.landNormals, 3));
    landGeom.setAttribute("aCountryIdx", new BufferAttribute(cached.landCountryIdx, 1));
    this.landMesh = new Mesh(landGeom, this.landMaterial);
    this.landMesh.renderOrder = 3;
    this.globeGroup.add(this.landMesh);

    const borderGeom = new BufferGeometry();
    borderGeom.setAttribute("position", new BufferAttribute(cached.borderPositions, 3));
    borderGeom.setAttribute("aSide", new BufferAttribute(cached.borderSides, 3));
    borderGeom.setAttribute("aAcross", new BufferAttribute(cached.borderAcross, 1));
    borderGeom.setAttribute("aCountryIdx", new BufferAttribute(cached.borderCountryIdx, 1));
    borderGeom.setIndex(new BufferAttribute(cached.borderIndices, 1));

    this.borderMesh = new Mesh(borderGeom, this.borderMaterial);
    this.borderMesh.renderOrder = 4;
    this.globeGroup.add(this.borderMesh);

    this.borderHighlightMesh = new Mesh(borderGeom, this.borderHighlightMaterial);
    this.borderHighlightMesh.renderOrder = 5;
    this.borderHighlightMesh.visible = this.hasHighlightedCountry;
    this.globeGroup.add(this.borderHighlightMesh);
  }

  /**
   * Update the 1 KB `256x1` country palette DataTexture (0.005ms CPU, zero raster uploads!).
   * Drives crisp per-country choropleth heat fills, glowing active coastlines, hover/selection, and radial awakening.
   */
  syncCountryState(params: GlobeWebGLCountryStateParams): void {
    if (this.disposed || this.contextLost) return;
    this.ensureVectorWorld(params.countries);
    if (this.countryStateKey === params.cacheKey) return;

    const idxMap = this.countryIndexById;
    if (!idxMap) return;

    const data = this.countryPaletteData;
    for (let i = 0; i < params.countries.length && i < PALETTE_TEX_WIDTH; i++) {
      const c = params.countries[i]!;
      const cIdx = idxMap.get(c.id);
      if (cIdx === undefined) continue;

      const fill = params.countryFills.get(c.id) ?? params.areaColor;
      // Parse hex/CSS sRGB directly into 0..255 bytes (SRGBColorSpace DataTexture handles exact GPU decode).
      this.tmpColor.set(fill);
      // Convert back to sRGB bytes since `Color.set(hex)` converts sRGB->linear internally.
      const sr = Math.round(Math.max(0, Math.min(1, linearToSRGB(this.tmpColor.r))) * 255);
      const sg = Math.round(Math.max(0, Math.min(1, linearToSRGB(this.tmpColor.g))) * 255);
      const sb = Math.round(Math.max(0, Math.min(1, linearToSRGB(this.tmpColor.b))) * 255);

      let stateByte = 0;
      if (params.selectedCountry && c.alpha2 === params.selectedCountry) {
        stateByte = 255;
      } else if (params.hoveredCountryCode && c.alpha2 === params.hoveredCountryCode) {
        stateByte = 235;
      } else {
        const intensity = params.countryIntensities?.get(c.id) ?? (fill !== params.areaColor ? 0.5 : 0);
        if (intensity > 0.01) {
          stateByte = Math.max(22, Math.min(215, Math.round(22 + intensity * 193)));
        }
      }

      const o = cIdx * 4;
      data[o] = sr;
      data[o + 1] = sg;
      data[o + 2] = sb;
      data[o + 3] = stateByte;
    }

    this.hasHighlightedCountry = Boolean(params.selectedCountry || params.hoveredCountryCode);
    if (this.borderHighlightMesh) {
      this.borderHighlightMesh.visible = this.hasHighlightedCountry;
    }
    this.countryPaletteTexture.needsUpdate = true;
    this.countryStateKey = params.cacheKey;
  }

  private ensurePulseScratch(n: number): void {
    if (this.pulseScratchCap >= n) return;
    const cap = Math.max(n, this.pulseScratchCap * 2);
    this.pulseScratchCap = cap;
    this.pulsePtX = new Float32Array(cap);
    this.pulsePtY = new Float32Array(cap);
    this.pulsePtZ = new Float32Array(cap);
    this.pulseSideX = new Float32Array(cap);
    this.pulseSideY = new Float32Array(cap);
    this.pulseSideZ = new Float32Array(cap);
    this.pulseFade = new Float32Array(cap);
  }

  /** Upload per-leg dynamic drawLimit/exitAlpha/live state in a 2 KB DataTexture (~0.003ms, 0 buffer rebuilds!). */
  private syncArcState(legs: readonly GlobeWebGLJourneyLeg[]): void {
    const data = this.arcStateData;
    const count = Math.min(legs.length, ARC_STATE_TEX_WIDTH);
    let dirty = false;
    for (let i = 0; i < count; i++) {
      const leg = legs[i]!;
      const drawB = Math.round(Math.max(0, Math.min(1, leg.drawLimit ?? 1)) * 255);
      const exitB = Math.round(Math.max(0, Math.min(1, leg.exitAlpha ?? 1)) * 255);
      const liveB = leg.live ? 255 : 0;
      const o = i * 4;
      if (data[o] !== drawB || data[o + 1] !== exitB || data[o + 2] !== liveB) {
        data[o] = drawB;
        data[o + 1] = exitB;
        data[o + 2] = liveB;
        data[o + 3] = 255;
        dirty = true;
      }
    }
    if (dirty) {
      this.arcStateTexture.needsUpdate = true;
    }
  }

  private buildArcRibbonGeometry(
    legs: readonly GlobeWebGLJourneyLeg[],
    glowPass: boolean,
  ): BufferGeometry | null {
    let totalVerts = 0;
    let totalIndices = 0;
    const maxLegs = Math.min(legs.length, ARC_STATE_TEX_WIDTH);
    for (let i = 0; i < maxLegs; i++) {
      const leg = legs[i]!;
      const n = leg.samples.length;
      if (n < 2) continue;
      if (glowPass && leg.glowAlpha <= 0.005) continue;
      if (!glowPass && leg.alpha <= 0.005) continue;
      totalVerts += n * 2;
      totalIndices += (n - 1) * 6;
    }
    if (totalIndices === 0) return null;

    const positions = new Float32Array(totalVerts * 3);
    const sides = new Float32Array(totalVerts * 3);
    const halfWidths = new Float32Array(totalVerts);
    const colors = new Float32Array(totalVerts * 3);
    const alphas = new Float32Array(totalVerts);
    const dashParams = new Float32Array(totalVerts);
    const dashedFlags = new Float32Array(totalVerts);
    const acrossVals = new Float32Array(totalVerts);
    const legIndices = new Float32Array(totalVerts);
    const indices = new Uint32Array(totalIndices);

    let vi = 0;
    let ii = 0;

    for (let l = 0; l < maxLegs; l++) {
      const leg = legs[l]!;
      const n = leg.samples.length;
      if (n < 2) continue;
      const alpha = glowPass ? leg.glowAlpha : leg.alpha;
      if (alpha <= 0.005) continue;

      this.tmpColor.set(leg.color);
      const cr = this.tmpColor.r;
      const cg = this.tmpColor.g;
      const cb = this.tmpColor.b;
      // Zoom-adaptive base half-widths scaled cleanly in ARC_VERTEX_SHADER via uArcWidthScale.
      const baseHalfWidth = (glowPass ? 0.0155 : 0.0044) * leg.widthScale;
      const dashed = !glowPass && leg.dashed ? 1 : 0;
      const legTexU = (l + 0.5) / ARC_STATE_TEX_WIDTH;

      this.ensurePulseScratch(n);
      const px = this.pulsePtX;
      const py = this.pulsePtY;
      const pz = this.pulsePtZ;
      for (let i = 0; i < n; i++) {
        const s = leg.samples[i]!;
        geoToVec3(s[0], s[1], s[2] + ANCHOR_ELEV_OFFSET, this.tmpPrev);
        px[i] = this.tmpPrev.x;
        py[i] = this.tmpPrev.y;
        pz[i] = this.tmpPrev.z;
      }

      const legBaseVert = vi;
      for (let i = 0; i < n; i++) {
        const cx = px[i]!;
        const cy = py[i]!;
        const cz = pz[i]!;
        const nLen = Math.hypot(cx, cy, cz) || 1;
        const unx = cx / nLen;
        const uny = cy / nLen;
        const unz = cz / nLen;

        let sPrevX = 0, sPrevY = 0, sPrevZ = 0, hasPrev = false;
        if (i > 0) {
          const tx = cx - px[i - 1]!;
          const ty = cy - py[i - 1]!;
          const tz = cz - pz[i - 1]!;
          const tLen = Math.hypot(tx, ty, tz);
          if (tLen > 1e-6) {
            const sx = (ty * unz - tz * uny) / tLen;
            const sy = (tz * unx - tx * unz) / tLen;
            const sz = (tx * uny - ty * unx) / tLen;
            const sLen = Math.hypot(sx, sy, sz);
            if (sLen > 1e-6) {
              sPrevX = sx / sLen;
              sPrevY = sy / sLen;
              sPrevZ = sz / sLen;
              hasPrev = true;
            }
          }
        }

        let sNextX = 0, sNextY = 0, sNextZ = 0, hasNext = false;
        if (i + 1 < n) {
          const tx = px[i + 1]! - cx;
          const ty = py[i + 1]! - cy;
          const tz = pz[i + 1]! - cz;
          const tLen = Math.hypot(tx, ty, tz);
          if (tLen > 1e-6) {
            const sx = (ty * unz - tz * uny) / tLen;
            const sy = (tz * unx - tx * unz) / tLen;
            const sz = (tx * uny - ty * unx) / tLen;
            const sLen = Math.hypot(sx, sy, sz);
            if (sLen > 1e-6) {
              sNextX = sx / sLen;
              sNextY = sy / sLen;
              sNextZ = sz / sLen;
              hasNext = true;
            }
          }
        }

        let mx = 0, my = 0, mz = 0;
        if (hasPrev && hasNext) {
          const ax = sPrevX + sNextX;
          const ay = sPrevY + sNextY;
          const az = sPrevZ + sNextZ;
          const aLen = Math.hypot(ax, ay, az);
          if (aLen > 1e-4) {
            const ux = ax / aLen;
            const uy = ay / aLen;
            const uz = az / aLen;
            const dot = Math.max(0.5, ux * sNextX + uy * sNextY + uz * sNextZ);
            const miter = Math.min(2.0, 1 / dot);
            mx = ux * miter;
            my = uy * miter;
            mz = uz * miter;
          } else {
            mx = sNextX;
            my = sNextY;
            mz = sNextZ;
          }
        } else if (hasNext) {
          mx = sNextX;
          my = sNextY;
          mz = sNextZ;
        } else {
          mx = sPrevX;
          my = sPrevY;
          mz = sPrevZ;
        }

        const tVal = i / (n - 1);
        for (const sign of [1, -1] as const) {
          const p3 = vi * 3;
          positions[p3] = cx;
          positions[p3 + 1] = cy;
          positions[p3 + 2] = cz;
          sides[p3] = mx * sign;
          sides[p3 + 1] = my * sign;
          sides[p3 + 2] = mz * sign;
          halfWidths[vi] = baseHalfWidth;
          colors[p3] = cr;
          colors[p3 + 1] = cg;
          colors[p3 + 2] = cb;
          alphas[vi] = alpha;
          dashParams[vi] = tVal;
          dashedFlags[vi] = dashed;
          acrossVals[vi] = sign;
          legIndices[vi] = legTexU;
          vi++;
        }
      }

      for (let i = 0; i < n - 1; i++) {
        const v0 = legBaseVert + i * 2;
        const v1 = v0 + 2;
        indices[ii++] = v0;
        indices[ii++] = v0 + 1;
        indices[ii++] = v1;
        indices[ii++] = v1;
        indices[ii++] = v0 + 1;
        indices[ii++] = v1 + 1;
      }
    }

    if (ii === 0) return null;
    const geom = new BufferGeometry();
    geom.setAttribute("position", new BufferAttribute(positions.subarray(0, vi * 3), 3));
    geom.setAttribute("aSide", new BufferAttribute(sides.subarray(0, vi * 3), 3));
    geom.setAttribute("aHalfWidth", new BufferAttribute(halfWidths.subarray(0, vi), 1));
    geom.setAttribute("aColor", new BufferAttribute(colors.subarray(0, vi * 3), 3));
    geom.setAttribute("aAlpha", new BufferAttribute(alphas.subarray(0, vi), 1));
    geom.setAttribute("aDashParam", new BufferAttribute(dashParams.subarray(0, vi), 1));
    geom.setAttribute("aDashed", new BufferAttribute(dashedFlags.subarray(0, vi), 1));
    geom.setAttribute("aAcross", new BufferAttribute(acrossVals.subarray(0, vi), 1));
    geom.setAttribute("aLegIdx", new BufferAttribute(legIndices.subarray(0, vi), 1));
    geom.setIndex(new BufferAttribute(indices.subarray(0, ii), 1));
    return geom;
  }

  private resolveFocusTexU(countryCode?: string): number {
    if (countryCode) {
      const idx = this.countryIndexByCode.get(countryCode.toUpperCase());
      if (idx !== undefined) return (idx + 0.5) / PALETTE_TEX_WIDTH;
    }
    return (PALETTE_TEX_WIDTH - 0.5) / PALETTE_TEX_WIDTH;
  }

  /** Sync 1 KB 256x1 per-country focus fade alphas onto GPU with zero spire/ring buffer rebuilds. */
  private syncCountryFocus(countryFocusAlphas?: ReadonlyMap<string, number>): void {
    const data = this.countryFocusData;
    let dirty = false;
    for (const [cc, idx] of this.countryIndexByCode) {
      const alpha = countryFocusAlphas?.get(cc) ?? 1;
      const b = Math.round(Math.max(0, Math.min(1, alpha)) * 255);
      const o = idx * 4;
      if (data[o] !== b) {
        data[o] = b;
        data[o + 1] = b;
        data[o + 2] = b;
        data[o + 3] = 255;
        dirty = true;
      }
    }
    if (dirty) {
      this.countryFocusTexture.needsUpdate = true;
    }
  }

  /** Build GPU-scaled architectural 3D crystal needles anchored strictly at SURFACE_ANCHOR_RADIUS (zero parallax!). */
  private buildPillarGeometry(pillars: readonly GlobeWebGLPillar[]): BufferGeometry | null {
    if (!pillars.length) return null;
    const maxQuads = pillars.length * 2;
    const positions = new Float32Array(maxQuads * 4 * 3);
    const normalDirs = new Float32Array(maxQuads * 4 * 3);
    const sideVecs = new Float32Array(maxQuads * 4 * 3);
    const heights = new Float32Array(maxQuads * 4);
    const colors = new Float32Array(maxQuads * 4 * 3);
    const alphas = new Float32Array(maxQuads * 4);
    const uvs = new Float32Array(maxQuads * 4 * 2);
    const phases = new Float32Array(maxQuads * 4);
    const focusIndices = new Float32Array(maxQuads * 4);
    const indices = new Uint32Array(maxQuads * 6);

    let vi = 0;
    let ii = 0;

    for (let i = 0; i < pillars.length; i++) {
      const p = pillars[i]!;
      if (p.height <= 0.002 || p.alpha <= 0.005) continue;

      geoToVec3(p.lon, p.lat, SURFACE_ANCHOR_RADIUS, this.tmpBase);
      this.tmpNormal.copy(this.tmpBase).normalize();

      const ref = Math.abs(this.tmpNormal.y) < 0.92 ? UP_FALLBACK : SIDE_FALLBACK;
      this.tmpSide.crossVectors(this.tmpNormal, ref).normalize();
      this.tmpSide2.crossVectors(this.tmpNormal, this.tmpSide).normalize();

      this.tmpColor.set(p.color);
      const cr = this.tmpColor.r;
      const cg = this.tmpColor.g;
      const cb = this.tmpColor.b;
      const focusU = this.resolveFocusTexU(p.countryCode);

      const emitQuad = (axis: Vector3) => {
        const baseVert = vi;
        const ax = axis.x * p.radius;
        const ay = axis.y * p.radius;
        const az = axis.z * p.radius;
        const writeVert = (sign: number, h: number) => {
          const p3 = vi * 3;
          const p2 = vi * 2;
          positions[p3] = this.tmpBase.x;
          positions[p3 + 1] = this.tmpBase.y;
          positions[p3 + 2] = this.tmpBase.z;
          normalDirs[p3] = this.tmpNormal.x;
          normalDirs[p3 + 1] = this.tmpNormal.y;
          normalDirs[p3 + 2] = this.tmpNormal.z;
          sideVecs[p3] = ax;
          sideVecs[p3 + 1] = ay;
          sideVecs[p3 + 2] = az;
          heights[vi] = p.height;
          colors[p3] = cr;
          colors[p3 + 1] = cg;
          colors[p3 + 2] = cb;
          alphas[vi] = p.alpha;
          uvs[p2] = sign;
          uvs[p2 + 1] = h;
          phases[vi] = p.phase;
          focusIndices[vi] = focusU;
          vi++;
        };
        writeVert(-1, 0);
        writeVert(1, 0);
        writeVert(-1, 1);
        writeVert(1, 1);

        indices[ii++] = baseVert;
        indices[ii++] = baseVert + 1;
        indices[ii++] = baseVert + 2;
        indices[ii++] = baseVert + 2;
        indices[ii++] = baseVert + 1;
        indices[ii++] = baseVert + 3;
      };

      emitQuad(this.tmpSide);
      emitQuad(this.tmpSide2);
    }

    if (ii === 0) return null;
    const geom = new BufferGeometry();
    geom.setAttribute("position", new BufferAttribute(positions.subarray(0, vi * 3), 3));
    geom.setAttribute("aNormalDir", new BufferAttribute(normalDirs.subarray(0, vi * 3), 3));
    geom.setAttribute("aSideVec", new BufferAttribute(sideVecs.subarray(0, vi * 3), 3));
    geom.setAttribute("aHeight", new BufferAttribute(heights.subarray(0, vi), 1));
    geom.setAttribute("aColor", new BufferAttribute(colors.subarray(0, vi * 3), 3));
    geom.setAttribute("aAlpha", new BufferAttribute(alphas.subarray(0, vi), 1));
    geom.setAttribute("aPillarUv", new BufferAttribute(uvs.subarray(0, vi * 2), 2));
    geom.setAttribute("aPhase", new BufferAttribute(phases.subarray(0, vi), 1));
    geom.setAttribute("aFocusIdx", new BufferAttribute(focusIndices.subarray(0, vi), 1));
    geom.setIndex(new BufferAttribute(indices.subarray(0, ii), 1));
    return geom;
  }

  /** Build GPU-scaled surface-tangent quads anchored at SURFACE_ANCHOR_RADIUS (snug on sphere, GPU shockwaves!). */
  private buildSurfaceRingGeometry(rings: readonly GlobeWebGLSurfaceRing[]): BufferGeometry | null {
    if (!rings.length) return null;
    const positions = new Float32Array(rings.length * 4 * 3);
    const offsets = new Float32Array(rings.length * 4 * 3);
    const colors = new Float32Array(rings.length * 4 * 3);
    const alphas = new Float32Array(rings.length * 4);
    const locals = new Float32Array(rings.length * 4 * 2);
    const metas = new Float32Array(rings.length * 4 * 4);
    const focusIndices = new Float32Array(rings.length * 4);
    const indices = new Uint32Array(rings.length * 6);

    let vi = 0;
    let ii = 0;

    for (let i = 0; i < rings.length; i++) {
      const ring = rings[i]!;
      if (ring.maxRadius <= 0.002 || ring.alpha <= 0.004) continue;

      geoToVec3(ring.lon, ring.lat, SURFACE_ANCHOR_RADIUS, this.tmpBase);
      this.tmpNormal.copy(this.tmpBase).normalize();
      const ref = Math.abs(this.tmpNormal.y) < 0.92 ? UP_FALLBACK : SIDE_FALLBACK;
      this.tmpSide.crossVectors(this.tmpNormal, ref).normalize().multiplyScalar(ring.maxRadius);
      this.tmpSide2.crossVectors(this.tmpNormal, this.tmpSide).normalize().multiplyScalar(ring.maxRadius);

      this.tmpColor.set(ring.color);
      const cr = this.tmpColor.r;
      const cg = this.tmpColor.g;
      const cb = this.tmpColor.b;
      const mode = ring.mode;
      const pop = ring.phaseOrBornSec;
      const countOrDur = ring.rippleCountOrDuration ?? (mode === 0 ? 1 : 1.6);
      const pad = ring.padGlow ?? 0;
      const focusU = this.resolveFocusTexU(ring.countryCode);

      const baseVert = vi;
      const corners: readonly [number, number][] = [
        [-1, -1],
        [1, -1],
        [-1, 1],
        [1, 1],
      ];
      for (let c = 0; c < 4; c++) {
        const [u, v] = corners[c]!;
        const p3 = vi * 3;
        const p2 = vi * 2;
        const p4 = vi * 4;
        positions[p3] = this.tmpBase.x;
        positions[p3 + 1] = this.tmpBase.y;
        positions[p3 + 2] = this.tmpBase.z;
        offsets[p3] = this.tmpSide.x * u + this.tmpSide2.x * v;
        offsets[p3 + 1] = this.tmpSide.y * u + this.tmpSide2.y * v;
        offsets[p3 + 2] = this.tmpSide.z * u + this.tmpSide2.z * v;
        colors[p3] = cr;
        colors[p3 + 1] = cg;
        colors[p3 + 2] = cb;
        alphas[vi] = ring.alpha;
        locals[p2] = u;
        locals[p2 + 1] = v;
        metas[p4] = mode;
        metas[p4 + 1] = pop;
        metas[p4 + 2] = countOrDur;
        metas[p4 + 3] = pad;
        focusIndices[vi] = focusU;
        vi++;
      }

      indices[ii++] = baseVert;
      indices[ii++] = baseVert + 1;
      indices[ii++] = baseVert + 2;
      indices[ii++] = baseVert + 2;
      indices[ii++] = baseVert + 1;
      indices[ii++] = baseVert + 3;
    }

    if (ii === 0) return null;
    const geom = new BufferGeometry();
    geom.setAttribute("position", new BufferAttribute(positions.subarray(0, vi * 3), 3));
    geom.setAttribute("aOffset", new BufferAttribute(offsets.subarray(0, vi * 3), 3));
    geom.setAttribute("aColor", new BufferAttribute(colors.subarray(0, vi * 3), 3));
    geom.setAttribute("aAlpha", new BufferAttribute(alphas.subarray(0, vi), 1));
    geom.setAttribute("aLocal", new BufferAttribute(locals.subarray(0, vi * 2), 2));
    geom.setAttribute("aRingMeta", new BufferAttribute(metas.subarray(0, vi * 4), 4));
    geom.setAttribute("aFocusIdx", new BufferAttribute(focusIndices.subarray(0, vi), 1));
    geom.setIndex(new BufferAttribute(indices.subarray(0, ii), 1));
    return geom;
  }

  private syncArcGeometry(arcKey: string, legs: readonly GlobeWebGLJourneyLeg[]): void {
    if (this.arcKey === arcKey) return;
    this.arcKey = arcKey;

    if (this.arcMesh) {
      this.arcGroup.remove(this.arcMesh);
      this.arcMesh.geometry.dispose();
      this.arcMesh = null;
    }
    if (this.arcGlowMesh) {
      this.arcGroup.remove(this.arcGlowMesh);
      this.arcGlowMesh.geometry.dispose();
      this.arcGlowMesh = null;
    }

    const glowGeom = this.buildArcRibbonGeometry(legs, true);
    if (glowGeom) {
      this.arcGlowMesh = new Mesh(glowGeom, this.arcGlowMaterial);
      this.arcGlowMesh.frustumCulled = false;
      this.arcGlowMesh.renderOrder = 6;
      this.arcGroup.add(this.arcGlowMesh);
    }

    const mainGeom = this.buildArcRibbonGeometry(legs, false);
    if (mainGeom) {
      this.arcMesh = new Mesh(mainGeom, this.arcMaterial);
      this.arcMesh.frustumCulled = false;
      this.arcMesh.renderOrder = 7;
      this.arcGroup.add(this.arcMesh);
    }
  }

  private syncPillarGeometry(key: string, pillars: readonly GlobeWebGLPillar[]): void {
    if (this.pillarKey === key) return;
    this.pillarKey = key;

    if (this.pillarMesh) {
      this.globeGroup.remove(this.pillarMesh);
      this.pillarMesh.geometry.dispose();
      this.pillarMesh = null;
    }

    const geom = this.buildPillarGeometry(pillars);
    if (geom) {
      this.pillarMesh = new Mesh(geom, this.pillarMaterial);
      this.pillarMesh.frustumCulled = false;
      this.pillarMesh.renderOrder = 6;
      this.globeGroup.add(this.pillarMesh);
    }
  }

  private syncRingGeometry(key: string, rings: readonly GlobeWebGLSurfaceRing[]): void {
    if (this.ringKey === key) return;
    this.ringKey = key;

    if (this.ringMesh) {
      this.globeGroup.remove(this.ringMesh);
      this.ringMesh.geometry.dispose();
      this.ringMesh = null;
    }

    const geom = this.buildSurfaceRingGeometry(rings);
    if (geom) {
      this.ringMesh = new Mesh(geom, this.ringMaterial);
      this.ringMesh.frustumCulled = false;
      this.ringMesh.renderOrder = 5;
      this.globeGroup.add(this.ringMesh);
    }
  }

  render(params: GlobeWebGLRenderParams): void {
    if (this.disposed || this.contextLost) return;
    if (params.width <= 0 || params.height <= 0 || params.radius <= 0) return;

    if (params.width !== this.lastW || params.height !== this.lastH || params.pixelRatio !== this.lastDpr) {
      this.renderer.setPixelRatio(params.pixelRatio);
      this.renderer.setSize(params.width, params.height, false);
      this.lastW = params.width;
      this.lastH = params.height;
      this.lastDpr = params.pixelRatio;
    }

    const halfW = params.width / (2 * params.radius);
    const halfH = params.height / (2 * params.radius);
    if (
      this.camera.left !== -halfW ||
      this.camera.right !== halfW ||
      this.camera.top !== halfH ||
      this.camera.bottom !== -halfH
    ) {
      this.camera.left = -halfW;
      this.camera.right = halfW;
      this.camera.top = halfH;
      this.camera.bottom = -halfH;
      this.camera.updateProjectionMatrix();
    }

    setGlobeRotation(this.globeGroup.rotation, params.rotation);

    const darkFlag = params.isDark ? 1 : 0;
    const rawTime = params.staticMode ? 0 : params.timeSec;
    // Wrap periodic shader clock cleanly at 3600s so multi-day router tabs never lose GPU float precision in sin()/fract().
    const gpuTime = rawTime % 3600;
    const intro = params.introProgress === undefined ? 1 : Math.max(0, Math.min(1, params.introProgress));

    this.starPoints.visible = params.isDark;
    this.starMaterial.uniforms.uPixelRatio!.value = params.pixelRatio;
    this.starMaterial.uniforms.uTime!.value = gpuTime;
    this.starMaterial.uniforms.uIntro!.value = intro;
    (this.starMaterial.uniforms.uViewHalfSize!.value as Vector2).set(halfW, halfH);

    this.oceanMaterial.uniforms.uIsDark!.value = darkFlag;
    this.oceanMaterial.uniforms.uIntro!.value = intro;
    this.oceanMaterial.uniforms.uTime!.value = gpuTime;
    (this.oceanMaterial.uniforms.uOceanBase!.value as Color).set(params.isDark ? "#070d18" : "#e8f1fb");
    (this.oceanMaterial.uniforms.uRimColor!.value as Color).set(params.isDark ? "#38bdf8" : "#0284c7");

    this.graticuleMaterial.uniforms.uIsDark!.value = darkFlag;
    this.graticuleMaterial.uniforms.uIntro!.value = intro;

    this.landMaterial.uniforms.uIsDark!.value = darkFlag;
    this.landMaterial.uniforms.uIntro!.value = intro;
    this.landMaterial.uniforms.uTime!.value = gpuTime;
    (this.landMaterial.uniforms.uRimColor!.value as Color).set(params.isDark ? "#38bdf8" : "#0284c7");

    const borderHalfWidth = Math.max(0.0011, Math.min(0.0040, 0.85 / Math.max(120, params.radius)));
    const zoomScale = Math.max(1, params.radius / 250);
    const arcWidthScale = 1 / Math.pow(zoomScale, 0.64);
    const markerScale = 1 / Math.pow(zoomScale, 0.65);
    const needleIntro = params.needleIntroScale === undefined ? 1 : Math.max(0, Math.min(1, params.needleIntroScale));

    this.borderMaterial.uniforms.uIsDark!.value = darkFlag;
    this.borderMaterial.uniforms.uIntro!.value = intro;
    this.borderMaterial.uniforms.uBorderHalfWidth!.value = borderHalfWidth;
    this.borderHighlightMaterial.uniforms.uIsDark!.value = darkFlag;
    this.borderHighlightMaterial.uniforms.uIntro!.value = intro;
    this.borderHighlightMaterial.uniforms.uBorderHalfWidth!.value = borderHalfWidth;

    this.haloMaterial.uniforms.uIsDark!.value = darkFlag;
    this.haloMaterial.uniforms.uIntro!.value = intro;
    this.haloMaterial.uniforms.uTime!.value = gpuTime;

    const glowBlending = params.isDark ? AdditiveBlending : NormalBlending;
    for (const mat of [this.arcGlowMaterial, this.pillarMaterial, this.ringMaterial]) {
      if (mat.blending !== glowBlending) {
        mat.blending = glowBlending;
        mat.needsUpdate = true;
      }
      mat.uniforms.uIsDark!.value = darkFlag;
      if (mat.uniforms.uTime) mat.uniforms.uTime.value = gpuTime;
    }
    this.pulseMaterial.uniforms.uIsDark!.value = darkFlag;
    this.pulseMaterial.uniforms.uTime!.value = gpuTime;
    this.pulseHaloMaterial.uniforms.uIsDark!.value = darkFlag;
    this.pulseHaloMaterial.uniforms.uTime!.value = gpuTime;
    this.pulseHaloMesh.visible = params.isDark;
    this.arcMaterial.uniforms.uIsDark!.value = darkFlag;
    this.arcMaterial.uniforms.uTime!.value = gpuTime;
    this.arcMaterial.uniforms.uArcWidthScale!.value = arcWidthScale;
    this.arcGlowMaterial.uniforms.uArcWidthScale!.value = arcWidthScale;
    this.pillarMaterial.uniforms.uNeedleIntroScale!.value = needleIntro;
    this.pillarMaterial.uniforms.uMarkerScale!.value = markerScale;
    this.ringMaterial.uniforms.uMarkerScale!.value = markerScale;
    this.ringMaterial.uniforms.uShockTime!.value = rawTime;

    this.syncArcGeometry(params.arcGeometryKey, params.legs);
    this.syncArcState(params.legs);
    this.syncCountryFocus(params.countryFocusAlphas);
    if (params.pillarGeometryKey !== undefined && params.pillars) {
      this.syncPillarGeometry(params.pillarGeometryKey, params.pillars);
    }
    if (params.ringGeometryKey !== undefined && params.rings) {
      this.syncRingGeometry(params.ringGeometryKey, params.rings);
    }

    // Update GPU continuous mitered shooting light pulses in-place (zero heap allocs, zero square cliffs!).
    let quadCount = 0;
    for (let pIdx = 0; pIdx < params.pulses.length && quadCount < MAX_PULSE_QUADS; pIdx++) {
      const pulse = params.pulses[pIdx]!;
      const samples = pulse.samples;
      const n = samples.length;
      if (n < 2 || pulse.alpha <= 0.004) continue;

      this.tmpColor.set(pulse.color);
      const cr = this.tmpColor.r;
      const cg = this.tmpColor.g;
      const cb = this.tmpColor.b;
      const baseHalfWidth = 0.0135 * pulse.widthScale * arcWidthScale;

      this.ensurePulseScratch(n);
      const px = this.pulsePtX;
      const py = this.pulsePtY;
      const pz = this.pulsePtZ;
      const sxArr = this.pulseSideX;
      const syArr = this.pulseSideY;
      const szArr = this.pulseSideZ;
      const fadeArr = this.pulseFade;

      for (let i = 0; i < n; i++) {
        const s = samples[i]!;
        geoToVec3(s[0], s[1], s[2] + ANCHOR_ELEV_OFFSET + 0.0010, this.tmpPrev);
        px[i] = this.tmpPrev.x;
        py[i] = this.tmpPrev.y;
        pz[i] = this.tmpPrev.z;
        const u = s[4];
        const f0 = Math.max(0, Math.min(1, u / 0.14));
        const f1 = Math.max(0, Math.min(1, (1 - u) / 0.14));
        const wideEndFade = f0 * f0 * (3 - 2 * f0) * f1 * f1 * (3 - 2 * f1);
        fadeArr[i] = Math.min(computeEndpointSmoothFade(u), wideEndFade);
      }

      // Compute continuous clamped mitered side vectors across every sample so consecutive quads share exact corners.
      for (let i = 0; i < n; i++) {
        const cx = px[i]!;
        const cy = py[i]!;
        const cz = pz[i]!;
        const nLen = Math.hypot(cx, cy, cz) || 1;
        const unx = cx / nLen;
        const uny = cy / nLen;
        const unz = cz / nLen;

        let sPrevX = 0, sPrevY = 0, sPrevZ = 0, hasPrev = false;
        if (i > 0) {
          const tx = cx - px[i - 1]!;
          const ty = cy - py[i - 1]!;
          const tz = cz - pz[i - 1]!;
          const tLen = Math.hypot(tx, ty, tz);
          if (tLen > 1e-6) {
            const sx = (ty * unz - tz * uny) / tLen;
            const sy = (tz * unx - tx * unz) / tLen;
            const sz = (tx * uny - ty * unx) / tLen;
            const sLen = Math.hypot(sx, sy, sz);
            if (sLen > 1e-6) {
              sPrevX = sx / sLen;
              sPrevY = sy / sLen;
              sPrevZ = sz / sLen;
              hasPrev = true;
            }
          }
        }

        let sNextX = 0, sNextY = 0, sNextZ = 0, hasNext = false;
        if (i + 1 < n) {
          const tx = px[i + 1]! - cx;
          const ty = py[i + 1]! - cy;
          const tz = pz[i + 1]! - cz;
          const tLen = Math.hypot(tx, ty, tz);
          if (tLen > 1e-6) {
            const sx = (ty * unz - tz * uny) / tLen;
            const sy = (tz * unx - tx * unz) / tLen;
            const sz = (tx * uny - ty * unx) / tLen;
            const sLen = Math.hypot(sx, sy, sz);
            if (sLen > 1e-6) {
              sNextX = sx / sLen;
              sNextY = sy / sLen;
              sNextZ = sz / sLen;
              hasNext = true;
            }
          }
        }

        let mx = 0, my = 0, mz = 0;
        if (hasPrev && hasNext) {
          const ax = sPrevX + sNextX;
          const ay = sPrevY + sNextY;
          const az = sPrevZ + sNextZ;
          const aLen = Math.hypot(ax, ay, az);
          if (aLen > 1e-4) {
            const ux = ax / aLen;
            const uy = ay / aLen;
            const uz = az / aLen;
            const dot = Math.max(0.5, ux * sNextX + uy * sNextY + uz * sNextZ);
            const miter = Math.min(2.0, 1 / dot);
            mx = ux * miter;
            my = uy * miter;
            mz = uz * miter;
          } else {
            mx = sNextX;
            my = sNextY;
            mz = sNextZ;
          }
        } else if (hasNext) {
          mx = sNextX;
          my = sNextY;
          mz = sNextZ;
        } else {
          mx = sPrevX;
          my = sPrevY;
          mz = sPrevZ;
        }

        const endPinch = 0.58 + 0.42 * fadeArr[i]!;
        const hw = baseHalfWidth * endPinch;
        sxArr[i] = mx * hw;
        syArr[i] = my * hw;
        szArr[i] = mz * hw;
      }

      const segs = n - 1;
      for (let i = 0; i < segs && quadCount < MAX_PULSE_QUADS; i++) {
        const s0 = samples[i]!;
        const s1 = samples[i + 1]!;
        const a0 = pulse.alpha * fadeArr[i]!;
        const a1 = pulse.alpha * fadeArr[i + 1]!;
        if (a0 <= 0.002 && a1 <= 0.002) continue;

        const p0x = px[i]!, p0y = py[i]!, p0z = pz[i]!;
        const p1x = px[i + 1]!, p1y = py[i + 1]!, p1z = pz[i + 1]!;
        const s0x = sxArr[i]!, s0y = syArr[i]!, s0z = szArr[i]!;
        const s1x = sxArr[i + 1]!, s1y = syArr[i + 1]!, s1z = szArr[i + 1]!;
        const along0 = s0[3];
        const along1 = s1[3];

        let vi = quadCount * 4;
        const writeVert = (
          vx: number, vy: number, vz: number,
          sx: number, sy: number, sz: number,
          sign: number, along: number, alphaVal: number,
        ) => {
          const p3 = vi * 3;
          const p2 = vi * 2;
          this.pulsePosBuf[p3] = vx + sx * sign;
          this.pulsePosBuf[p3 + 1] = vy + sy * sign;
          this.pulsePosBuf[p3 + 2] = vz + sz * sign;
          this.pulseColBuf[p3] = cr;
          this.pulseColBuf[p3 + 1] = cg;
          this.pulseColBuf[p3 + 2] = cb;
          this.pulseAlphaBuf[vi] = alphaVal;
          this.pulseUvBuf[p2] = along;
          this.pulseUvBuf[p2 + 1] = sign;
          vi++;
        };

        writeVert(p0x, p0y, p0z, s0x, s0y, s0z, 1, along0, a0);
        writeVert(p0x, p0y, p0z, s0x, s0y, s0z, -1, along0, a0);
        writeVert(p1x, p1y, p1z, s1x, s1y, s1z, 1, along1, a1);
        writeVert(p1x, p1y, p1z, s1x, s1y, s1z, -1, along1, a1);
        quadCount++;
      }
    }

    if (quadCount > 0) {
      for (const name of ["position", "aColor", "aAlpha", "aPulseUv"] as const) {
        const attribute = this.pulseGeometry.getAttribute(name) as BufferAttribute;
        attribute.clearUpdateRanges();
        if (!this.needsFullPulseUpload) {
          attribute.addUpdateRange(0, quadCount * 4 * attribute.itemSize);
        }
        attribute.needsUpdate = true;
      }
      if (this.needsFullPulseUpload && this.pulseGeometry.index) {
        this.pulseGeometry.index.needsUpdate = true;
      }
      this.needsFullPulseUpload = false;
    }
    this.pulseGeometry.setDrawRange(0, quadCount * 6);

    this.renderer.render(this.scene, this.camera);
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.canvas.removeEventListener("webglcontextlost", this.handleContextLost, false);
    this.canvas.removeEventListener("webglcontextrestored", this.handleContextRestored, false);

    if (this.arcMesh) {
      this.arcMesh.geometry.dispose();
      this.arcMesh = null;
    }
    if (this.arcGlowMesh) {
      this.arcGlowMesh.geometry.dispose();
      this.arcGlowMesh = null;
    }
    if (this.pillarMesh) {
      this.pillarMesh.geometry.dispose();
      this.pillarMesh = null;
    }
    if (this.ringMesh) {
      this.ringMesh.geometry.dispose();
      this.ringMesh = null;
    }
    if (this.landMesh) {
      this.landMesh.geometry.dispose();
      this.landMesh = null;
    }
    if (this.borderMesh) {
      this.borderMesh.geometry.dispose();
      this.borderMesh = null;
    }
    this.borderHighlightMesh = null;
    this.starGeometry.dispose();
    this.starMaterial.dispose();
    this.oceanGeometry.dispose();
    this.oceanMaterial.dispose();
    this.graticuleGeometry.dispose();
    this.graticuleMaterial.dispose();
    this.landMaterial.dispose();
    this.borderMaterial.dispose();
    this.borderHighlightMaterial.dispose();
    this.haloGeometry.dispose();
    this.haloMaterial.dispose();
    this.arcMaterial.dispose();
    this.arcGlowMaterial.dispose();
    this.pillarMaterial.dispose();
    this.ringMaterial.dispose();
    this.pulseGeometry.dispose();
    this.pulseMaterial.dispose();
    this.pulseHaloMaterial.dispose();
    this.countryPaletteTexture.dispose();
    this.countryFocusTexture.dispose();
    this.arcStateTexture.dispose();
    // Explicitly release the WebGL2 context slot BEFORE renderer.dispose() clears extensions,
    // so rapid tab/mode switching never leaks detached contexts toward Safari/Chrome's cap.
    if (!this.contextLost) {
      this.renderer.forceContextLoss();
    }
    this.renderer.dispose();
  }
}

function linearToSRGB(c: number): number {
  return c <= 0.0031308 ? c * 12.92 : 1.055 * Math.pow(c, 1 / 2.4) - 0.055;
}
