import type { CubicBezierSegment } from "./topology-layout.ts";
import type { DatapathPulse } from "./topology-pulses.ts";
export interface RGBTuple {
  r: number;
  g: number;
  b: number;
}

const rgbParseCache = new Map<string, RGBTuple>();

export function parseCssColorRGB01(color: string): RGBTuple {
  const cached = rgbParseCache.get(color);
  if (cached) return cached;
  const trimmed = color.trim();
  let r = 0.65;
  let g = 0.55;
  let b = 0.98;
  if (trimmed.startsWith("#")) {
    const hex = trimmed.slice(1);
    if (hex.length === 3) {
      r = Number.parseInt(hex[0]! + hex[0]!, 16) / 255;
      g = Number.parseInt(hex[1]! + hex[1]!, 16) / 255;
      b = Number.parseInt(hex[2]! + hex[2]!, 16) / 255;
    } else if (hex.length >= 6) {
      r = Number.parseInt(hex.slice(0, 2), 16) / 255;
      g = Number.parseInt(hex.slice(2, 4), 16) / 255;
      b = Number.parseInt(hex.slice(4, 6), 16) / 255;
    }
  } else {
    const match = trimmed.match(/rgba?\(\s*(\d+(?:\.\d+)?)\s*[,\s]\s*(\d+(?:\.\d+)?)\s*[,\s]\s*(\d+(?:\.\d+)?)/i);
    if (match) {
      r = Math.min(1, Math.max(0, Number(match[1]) / 255));
      g = Math.min(1, Math.max(0, Number(match[2]) / 255));
      b = Math.min(1, Math.max(0, Number(match[3]) / 255));
    }
  }
  const tuple: RGBTuple = { r, g, b };
  if (rgbParseCache.size < 1024) rgbParseCache.set(color, tuple);
  return tuple;
}

export const RIBBON_SAMPLES = 16;
const taper = Array.from({ length: RIBBON_SAMPLES }, (_, i) => (i / (RIBBON_SAMPLES - 1)) ** 1.2);

export interface TaperedRibbonBuffers {
  /** Left hull x coordinates (tail -> head, length >= count). */
  leftX: Float32Array;
  /** Left hull y coordinates (tail -> head, length >= count). */
  leftY: Float32Array;
  /** Right hull x coordinates (tail -> head, length >= count). */
  rightX: Float32Array;
  /** Right hull y coordinates (tail -> head, length >= count). */
  rightY: Float32Array;
  headX: number;
  headY: number;
}

export function computeTaperedRibbonPolygon(
  xs: Float32Array,
  ys: Float32Array,
  reverse: boolean,
  laneOffsetPx: number,
  tailHalfWidth: number,
  headHalfWidth: number,
  out: TaperedRibbonBuffers,
) {
  const count = RIBBON_SAMPLES;

  let prevUtx = 1;
  let prevUty = 0;
  let headX = 0;
  let headY = 0;

  for (let i = 0; i < count; i++) {
    let dx: number;
    let dy: number;
    if (i === 0) {
      dx = xs[1]! - xs[0]!;
      dy = ys[1]! - ys[0]!;
    } else if (i === count - 1) {
      dx = xs[i]! - xs[i - 1]!;
      dy = ys[i]! - ys[i - 1]!;
    } else {
      dx = xs[i + 1]! - xs[i - 1]!;
      dy = ys[i + 1]! - ys[i - 1]!;
    }
    const len = Math.hypot(dx, dy);
    let utx: number;
    let uty: number;
    if (len > 1e-4) {
      utx = dx / len;
      uty = dy / len;
      prevUtx = utx;
      prevUty = uty;
    } else {
      utx = prevUtx;
      uty = prevUty;
    }

    // Canonical wire forward tangent (always along t: 0 -> 1) so upload (-1) and
    // download (+1) map to opposite sides of the same wire.
    const wtx = reverse ? -utx : utx;
    const wty = reverse ? -uty : uty;
    const wnx = -wty;
    const wny = wtx;

    const cx = xs[i]! + wnx * laneOffsetPx;
    const cy = ys[i]! + wny * laneOffsetPx;
    if (i === count - 1) {
      headX = cx;
      headY = cy;
    }

    const hw = tailHalfWidth + (headHalfWidth - tailHalfWidth) * taper[i]!;
    const nx = -uty;
    const ny = utx;
    out.leftX[i] = cx + nx * hw;
    out.leftY[i] = cy + ny * hw;
    out.rightX[i] = cx - nx * hw;
    out.rightY[i] = cy - ny * hw;
  }

  out.headX = headX;
  out.headY = headY;
}

/**
 * Smoothly integrates a non-strobing card transit/arrival glow energy in `[0, 1]`.
 * Applies exponential decay (`decayTauMs`) and asymptotic impulse blending
 * `1 - (1 - decayed) * (1 - impulse)` so rapid bidirectional traffic settles into
 * a calm breathing presence instead of abruptly resetting/strobing on every pulse.
 */
export function stepDampedGlowEnergy(
  current: number,
  dtMs: number,
  impulse: number,
  decayTauMs: number,
): number {
  const safeCurrent = current > 0 ? (current < 1 ? current : 1) : 0;
  const decayed = dtMs > 0 && decayTauMs > 0 ? safeCurrent * Math.exp(-dtMs / decayTauMs) : safeCurrent;
  if (impulse <= 0) return decayed < 0.004 ? 0 : decayed;
  const clampedImpulse = impulse >= 1 ? 1 : impulse;
  const next = 1 - (1 - decayed) * (1 - clampedImpulse);
  return next > 1 ? 1 : next;
}
export interface ActiveFilamentDescriptor {
  segments: readonly CubicBezierSegment[];
  color: string;
  alpha: number;
  halfWidth: number;
  speedPxPerSec: number;
  phase: number;
  reverse: boolean;
}

export function sameFilaments(a: readonly ActiveFilamentDescriptor[], b: readonly ActiveFilamentDescriptor[]): boolean {
  return a.length === b.length && a.every((prev, i) => {
    const next = b[i]!;
    return prev.color === next.color && prev.alpha === next.alpha && prev.halfWidth === next.halfWidth &&
      prev.speedPxPerSec === next.speedPxPerSec && prev.phase === next.phase && prev.reverse === next.reverse &&
      (prev.segments === next.segments || (prev.segments.length === next.segments.length && prev.segments.every((s, j) => {
        const t = next.segments[j]!;
        return s.x1 === t.x1 && s.y1 === t.y1 && s.cx1 === t.cx1 && s.cy1 === t.cy1 &&
          s.cx2 === t.cx2 && s.cy2 === t.cy2 && s.x2 === t.x2 && s.y2 === t.y2;
      })));
  });
}

/**
 * Generates deduplicated living-fiber filament descriptors for the given pulse layer.
 * Shared between WebGL2 pulse rendering and relayout continuity unit tests.
 */
export function buildActiveFilamentDescriptors(
  pulses: readonly DatapathPulse[],
  spotlightLayer: boolean,
  isDark: boolean,
): ActiveFilamentDescriptor[] {
  const seen = new Set<string>();
  const filaments: ActiveFilamentDescriptor[] = [];
  for (let i = 0; i < pulses.length; i++) {
    const desc = pulses[i]!;
    if (desc.spotlight !== spotlightLayer || desc.blocked) continue;
    const rateFactor = desc.rateBps > 0 ? Math.min(1, Math.log10(1 + desc.rateBps / 1024) / 3.5) : 0;
    const speedPxPerSec = 95 + 115 * rateFactor;
    for (let h = 0; h < desc.hops.length; h++) {
      const hop = desc.hops[h]!;
      const dedupKey = `${hop.id}:${desc.direction}`;
      if (seen.has(dedupKey)) continue;
      seen.add(dedupKey);
      filaments.push({
        segments: hop.geom.segments,
        color: desc.tailColor ?? desc.color,
        alpha: isDark ? (spotlightLayer ? 0.34 : 0.19) : spotlightLayer ? 0.24 : 0.14,
        halfWidth: spotlightLayer ? 3.8 : 2.6,
        speedPxPerSec,
        phase: desc.phaseOffset,
        reverse: desc.reverse,
      });
    }
  }
  return filaments;
}

export const HUB_WAVE_DURATION_MS = 220;
/** Maximum independent concurrent bidirectional light waves tracked per intermediate hub card. */
export const HUB_TRANSIT_MAX_WAVES = 4;

export interface HubTransitWave {
  /** +1 = Left->Right (upload), -1 = Right->Left (download). */
  dir: -1 | 1;
  /** Normalized horizontal crossing progress in `[0, 1]`. */
  progress: number;
  /** Crossing duration in milliseconds (synced with `HUB_TRANSIT_MS`). */
  durationMs: number;
  r: number;
  g: number;
  b: number;
  intensity: number;
}

export interface HubTransitState {
  /** Independent ring-capped concurrent waves so opposing L->R and R->L passes never reset or reverse each other. */
  waves: HubTransitWave[];
  leftPortEnergy: number;
  rightPortEnergy: number;
  leftR: number;
  leftG: number;
  leftB: number;
  rightR: number;
  rightG: number;
  rightB: number;
}

export function createHubTransitState({ r, g, b }: RGBTuple): HubTransitState {
  return {
    waves: [],
    leftPortEnergy: 0,
    rightPortEnergy: 0,
    leftR: r,
    leftG: g,
    leftB: b,
    rightR: r,
    rightG: g,
    rightB: b,
  };
}

/**
 * Triggers an intermediate hub entry event: pushes a NEW independent horizontal wave
 * (never resetting or reversing any in-flight opposing wave) and ignites the entry port flare.
 */
export function triggerHubTransitEntry(
  state: HubTransitState,
  dir: -1 | 1,
  r: number,
  g: number,
  b: number,
  portDecayTauMs: number,
  intensity = 0.72,
  durationMs = HUB_WAVE_DURATION_MS,
): void {
  const wave: HubTransitWave = {
    dir,
    progress: 0,
    durationMs: Math.max(40, durationMs),
    r,
    g,
    b,
    intensity,
  };
  if (state.waves.length < HUB_TRANSIT_MAX_WAVES) {
    state.waves.push(wave);
  } else {
    // Replace the most-completed (oldest) wave in the ring buffer, preserving younger/opposing waves intact.
    let replaceIdx = 0;
    let bestProgress = state.waves[0]!.progress;
    for (let i = 1; i < state.waves.length; i++) {
      if (state.waves[i]!.progress > bestProgress) {
        bestProgress = state.waves[i]!.progress;
        replaceIdx = i;
      }
    }
    state.waves[replaceIdx] = wave;
  }

  if (dir > 0) {
    state.leftPortEnergy = stepDampedGlowEnergy(state.leftPortEnergy, 0, 0.54, portDecayTauMs);
    state.leftR = r;
    state.leftG = g;
    state.leftB = b;
  } else {
    state.rightPortEnergy = stepDampedGlowEnergy(state.rightPortEnergy, 0, 0.54, portDecayTauMs);
    state.rightR = r;
    state.rightG = g;
    state.rightB = b;
  }
}

/**
 * Ignites the opposite exit port caustic flare at the exact moment an outgoing hop launches
 * from an intermediate hub card (`dir > 0` -> right exit port; `dir < 0` -> left exit port).
 */
export function triggerHubTransitExit(
  state: HubTransitState,
  dir: -1 | 1,
  r: number,
  g: number,
  b: number,
  portDecayTauMs: number,
): void {
  if (dir > 0) {
    state.rightPortEnergy = stepDampedGlowEnergy(state.rightPortEnergy, 0, 0.58, portDecayTauMs);
    state.rightR = r;
    state.rightG = g;
    state.rightB = b;
  } else {
    state.leftPortEnergy = stepDampedGlowEnergy(state.leftPortEnergy, 0, 0.58, portDecayTauMs);
    state.leftR = r;
    state.leftG = g;
    state.leftB = b;
  }
}

/**
 * Advances all independent concurrent hub transit waves and port flares by `dtMs`.
 * Returns `true` while any wave or port flare remains visible.
 */
export function stepHubTransitState(
  state: HubTransitState,
  dtMs: number,
  portDecayTauMs: number,
): boolean {
  let writeIdx = 0;
  for (let i = 0; i < state.waves.length; i++) {
    const w = state.waves[i]!;
    w.progress += dtMs / w.durationMs;
    if (w.progress < 1) {
      state.waves[writeIdx++] = w;
    }
  }
  state.waves.length = writeIdx;
  state.leftPortEnergy = stepDampedGlowEnergy(state.leftPortEnergy, dtMs, 0, portDecayTauMs);
  state.rightPortEnergy = stepDampedGlowEnergy(state.rightPortEnergy, dtMs, 0, portDecayTauMs);
  return state.waves.length > 0 || state.leftPortEnergy > 0 || state.rightPortEnergy > 0;
}

/**
 * Computes a subtle perpendicular directional micro-lane offset (world units) so opposing
 * upload (`L->R`) and download (`R->L`) capsules glide smoothly side-by-side along shared
 * links and hub ports instead of colliding head-on.
 */
export function computeDirectionalLaneOffset(reverse: boolean, orbRadiusWorld: number): number {
  const offset = Math.min(2.6, Math.max(1.2, orbRadiusWorld * 0.42));
  return reverse ? offset : -offset;
}
