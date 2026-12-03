import { Badge } from "@cloudflare/kumo/components/badge";
import {
  ArrowsInSimpleIcon,
  ArrowsOutSimpleIcon,
  CrosshairIcon,
  MagnifyingGlassMinusIcon,
  MagnifyingGlassPlusIcon,
  PauseIcon,
  PlayIcon,
} from "@phosphor-icons/react";
import { geoDistance, geoOrthographic, geoPath, type GeoPermissibleObjects } from "d3-geo";
import { useCallback, useEffect, useEffectEvent, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import type {
  KeyboardEvent as ReactKeyboardEvent,
  MouseEvent as ReactMouseEvent,
  PointerEvent as ReactPointerEvent,
  RefObject,
} from "react";
import countriesAtlas from "world-atlas/countries-110m.json";
import { paintFlatBase, paintGlobeBase } from "./world-map-basemap.ts";
import { bytes } from "../traffic-data.ts";
import { floating } from "../ui.ts";
import { trafficArcKey, trafficArcPeerCity, trafficArcPeerCountry } from "./types.ts";
import type { GeoLocation, NodeGeo, ObserveGeoStat, ObserveGeoTarget, ObserveTopEntry, ObserveTrafficArc } from "./types.ts";
import { useObserveThemeAndMotion } from "./ui-shared.ts";
import {
  GLOBE_MAX_ZOOM,
  GLOBE_MIN_ZOOM,
  MAP2D_MAX_ZOOM,
  MAP2D_MIN_ZOOM,
  SURFACE_ANCHOR_RADIUS,
  assignParallelArcOffsets,
  buildCountryTargetClusters,
  sampleElevatedGlobeArc,
  projectGlobeArcInto,
  buildMapArcLeg,
  clampGlobeLat,
  clampMap2DPan,
  clampPulseInterval,
  clampZoom,
  computeArcTrackAlpha,
  computeContinuousDenseScale,
  computeContinuousEdgeFade,
  computeCountryTrafficIntensity,
  computeDestinationPinRadius,
  computeInitialGlobeRotation,
  computeJourneySplit,
  computeMap2DCenterLon,
  computeUnifiedArcTimeline,
  computeZoomAroundPoint,
  createWorldProjection,
  declutterScreenPoints,
  decodeWorldCountries,
  easeOutCubic,
  filterPinsForVisibleArcs,
  findCountryAtLonLat,
  globeSymbolScale,
  hitsGlobeArc,
  interpolateChoroplethColor,
  isRawCoordinateLabel,
  isValidGeoCoord,
  measureCachedTextWidth,
  normalizeLon,
  normalizeWheelDeltaY,
  pickChoroplethColor,
  placeNonOverlappingLabels,
  projectGlobePoint3D,
  pruneExpiredShockwaves,
  pruneStaleBeaconBirths,
  resolveLocalRouterOrigin,
  sampleMapArcLeg,
  scheduleArcArrivalStagger,
  selectVisibleArcs,
  stableHashPhase,
  stepDampedAlpha,
  type ArcBudgetMode,
  type CountryCityPoint,
  type CountryTargetCluster,
  type DecodedCountryFeature,
  type GlobeArcPoint3D,
  type LabelCandidate,
  type LabelRect,
  type LocalRouterOrigin,
  type MapArcLeg,
} from "./world-map-data.ts";
import type {
  GlobeWebGLFiberPulse,
  GlobeWebGLJourneyLeg,
  GlobeWebGLPillar,
  GlobeWebGLRenderer,
  GlobeWebGLSurfaceRing,
} from "./world-map-webgl.ts";

let cachedCountries: DecodedCountryFeature[] | null = null;
type WorldMapWebGLModule = typeof import("./world-map-webgl.ts");
let globeWebglModulePromise: Promise<WorldMapWebGLModule> | null = null;
let globeWebglModuleResolved: WorldMapWebGLModule | null = null;

/** Eagerly preload the Three.js WebGL2 globe chunk in parallel with stats fetches (keeps `three` out of non-map routes). */
export function preloadGlobeWebGL(): Promise<WorldMapWebGLModule> {
  if (!globeWebglModulePromise) {
    globeWebglModulePromise = import("./world-map-webgl.ts").then(mod => {
      globeWebglModuleResolved = mod;
      return mod;
    });
  }
  return globeWebglModulePromise;
}

const CALM_WORLD_ARC_SPEED = 0.13;
const ARC_FLIGHT_DURATION_SEC = 3.1;
const ARC_GRACE_TTL_MS = 20_000;
const ARC_RECENT_SEEN_COOLDOWN_SEC = 20;
const ARC_ENTER_FADE_SEC = 0.45;
const ARC_ACTIVITY_LERP_SEC = 1.25;
const FOCUS_DAMP_TAU_SEC = 0.26;
const COUNTRY_COLOR_DAMP_TAU_SEC = 1.15;
const AUTO_ROTATION_STEP_SECONDS = 1 / 30;
// Both the terrain cache and the animated layer use a full-size RGBA buffer.
const MAX_MAP_PIXELS = 8 * 1024 * 1024;

type PinchPosition = { x: number; y: number; distance: number };

function lostCaptureInsideCanvas(event: ReactPointerEvent<HTMLCanvasElement>) {
  // When capture is released over the canvas, its normal mouse move and up still follow.
  return event.type === "lostpointercapture" && event.pointerType === "mouse" &&
    document.elementFromPoint(event.clientX, event.clientY) === event.currentTarget;
}

function useMapTouchGestures(
  ref: RefObject<HTMLCanvasElement | null>,
  enabled: boolean,
  fullscreen: boolean,
  onStart: () => void,
  onMove: (previous: PinchPosition, current: PinchPosition) => void,
) {
  const start = useEffectEvent(onStart);
  const move = useEffectEvent(onMove);
  useEffect(() => {
    const canvas = ref.current;
    if (!enabled || !canvas) return;
    let previous: PinchPosition | null = null;
    let first: Touch | null = null;
    const handleTouch = (event: TouchEvent) => {
      if (event.targetTouches.length === 1 && event.type === "touchstart") {
        first = event.targetTouches[0]!;
        // The fullscreen canvas owns one-finger gestures. Claim this stroke here so its
        // native pan recognizer cannot suppress the next tap on a camera control.
        if (fullscreen && event.cancelable) event.preventDefault();
      } else if (first && event.targetTouches.length === 1 && event.type === "touchmove") {
        const finger = event.targetTouches[0]!;
        const dx = Math.abs(finger.clientX - first.clientX), dy = Math.abs(finger.clientY - first.clientY);
        if (event.cancelable && dx > 4 && dx > dy) event.preventDefault();
      } else {
        first = null;
      }
      if (event.targetTouches.length !== 2 || event.type === "touchcancel") {
        previous = null;
        return;
      }
      const [a, b] = event.targetTouches;
      const rect = canvas.getBoundingClientRect();
      const current = {
        x: (a!.clientX + b!.clientX) / 2 - rect.left,
        y: (a!.clientY + b!.clientY) / 2 - rect.top,
        distance: Math.hypot(a!.clientX - b!.clientX, a!.clientY - b!.clientY),
      };
      // With one finger the inline canvas still allows the browser's vertical page scroll.
      if (event.cancelable) event.preventDefault();
      if (!previous) start();
      else if (event.type === "touchmove" && previous.distance > 0 && current.distance > 0) move(previous, current);
      previous = current;
    };
    const events = ["touchstart", "touchmove", "touchend", "touchcancel"] as const;
    for (const name of events) canvas.addEventListener(name, handleTouch, { passive: false });
    return () => {
      for (const name of events) canvas.removeEventListener(name, handleTouch);
    };
  }, [ref, enabled, fullscreen]);
}

function getBundledWorldCountries(): DecodedCountryFeature[] {
  if (!cachedCountries) cachedCountries = decodeWorldCountries(countriesAtlas);
  return cachedCountries;
}

/** Crisp, high-contrast obsidian-to-sapphire/aqua Moon globe palette: jewel-like clarity under sharp vector coastlines. */
const MAP_PALETTE = {
  light: {
    area: "#DCE5F0",
    bubble: "#2563EB",
    scale: ["#CFE2FB", "#9EC5F8", "#62A0F0", "#2F78DB", "#1453B8"],
  },
  dark: {
    area: "#162030",
    bubble: "#38BDF8",
    scale: ["#1A3150", "#1B4974", "#186B9E", "#1E93C4", "#38BDF8"],
  },
} as const;

export type MapMode = "globe" | "2d";

export interface MapFocusTarget {
  lon: number;
  lat: number;
  zoom?: number;
  countryCode?: string;
  seq: number;
}

export interface WorldMapProps {
  geo: readonly ObserveGeoStat[];
  arcs: readonly ObserveTrafficArc[];
  nodeLocations: readonly NodeGeo[];
  topDomains?: readonly ObserveTopEntry[];
  /** Whether the backend GeoIP database provides city-level coordinates (e.g. GeoLite2-City.mmdb). */
  hasCity?: boolean;
  localOrigin?: GeoLocation | null;
  mode: MapMode;
  arcBudget?: ArcBudgetMode;
  selectedCountry: string | null;
  /** External hovered country code (e.g. hovering a row in Top Countries / Nodes / Domains) for live cross-highlight. */
  externalHoveredCountry?: string | null;
  /** Explicit camera fly-to target (e.g. clicking Locate on a country/node breakdown row). */
  focusTarget?: MapFocusTarget | null;
  active?: boolean;
  paused?: boolean;
  /** Hide the bottom-left Live Outbound Paths overlay on compact embeds (e.g. Overview Mini Globe). */
  compact?: boolean;
  onHoverCountryChange?: (countryCode: string | null) => void;
  onSelectCountry: (countryCode: string | null) => void;
  onJumpToCountry?: (countryCode: string) => void;
}

interface MapHover {
  kind: "country" | "node" | "origin" | "route";
  countryCode?: string;
  countryName?: string;
  stat?: ObserveGeoStat;
  city?: CountryCityPoint;
  cluster?: CountryTargetCluster;
  node?: NodeGeo;
  route?: PreparedGlobeJourney;
  x: number;
  y: number;
}

interface MapStrokeColors {
  originColor: string;
  proxyColor: string;
  hop1Color: string;
  directColor: string;
  inboundColor: string;
  blockColor: string;
  labelBg: string;
  labelBorder: string;
  labelText: string;
}

interface ArcJourney2D {
  key: string;
  leg1: MapArcLeg;
  leg2?: MapArcLeg;
  split: number;
  verdict: "proxy" | "direct" | "block";
  activeFlows: number;
  flows: number;
  weight: number;
  hasUpload: boolean;
  hasDownload: boolean;
  inbound: boolean;
  peerCountry: string;
  peerCity?: string;
  viaCountry?: string;
  targetCount: number;
  topTargets: readonly ObserveGeoTarget[];
  phaseOffset: number;
}

interface PreparedGlobeJourney {
  key: string;
  leg1: [number, number, number][];
  leg2?: [number, number, number][];
  split: number;
  verdict: "proxy" | "direct" | "block";
  activeFlows: number;
  flows: number;
  weight: number;
  hasUpload: boolean;
  hasDownload: boolean;
  inbound: boolean;
  peerCountry: string;
  peerCity?: string;
  viaCountry?: string;
  targetCount: number;
  topTargets: readonly ObserveGeoTarget[];
  phaseOffset: number;
}

function resolveMapStrokeColors(isDark: boolean): MapStrokeColors {
  if (typeof document === "undefined") {
    return {
      originColor: isDark ? "#38bdf8" : "#0284c7",
      proxyColor: isDark ? "#3b82f6" : "#2563eb",
      hop1Color: isDark ? "#a855f7" : "#7c3aed",
      directColor: isDark ? "#10b981" : "#059669",
      inboundColor: isDark ? "#f59e0b" : "#d97706",
      blockColor: isDark ? "#f87171" : "#dc2626",
      labelBg: isDark ? "rgba(15, 20, 30, 0.88)" : "rgba(255, 255, 255, 0.94)",
      labelBorder: isDark ? "rgba(56, 189, 248, 0.5)" : "rgba(2, 132, 199, 0.4)",
      labelText: isDark ? "#f3f4f6" : "#0f172a",
    };
  }
  const styles = getComputedStyle(document.documentElement);
  return {
    originColor: isDark ? "#38bdf8" : "#0284c7",
    proxyColor: styles.getPropertyValue("--chart-download").trim() || (isDark ? "#3b82f6" : "#2563eb"),
    hop1Color: styles.getPropertyValue("--chart-upload").trim() || (isDark ? "#a855f7" : "#7c3aed"),
    directColor: isDark ? "#10b981" : (styles.getPropertyValue("--color-kumo-success").trim() || "#059669"),
    inboundColor: isDark ? "#f59e0b" : "#d97706",
    blockColor: styles.getPropertyValue("--color-kumo-danger").trim() || (isDark ? "#f87171" : "#dc2626"),
    labelBg: isDark ? "rgba(15, 20, 30, 0.88)" : "rgba(255, 255, 255, 0.94)",
    labelBorder: isDark ? "rgba(56, 189, 248, 0.5)" : "rgba(2, 132, 199, 0.4)",
    labelText: isDark ? "#f3f4f6" : "#0f172a",
  };
}

function pickArcColor(
  verdict: "proxy" | "direct" | "block",
  hop: 1 | 2,
  colors: MapStrokeColors,
  inbound = false,
): string {
  if (verdict === "block") return colors.blockColor;
  if (inbound) return colors.inboundColor;
  if (verdict === "direct") return colors.directColor;
  return hop === 1 ? colors.hop1Color : colors.proxyColor;
}

const cssRgbCache = new Map<string, readonly [number, number, number]>();
let colorProbeCtx: CanvasRenderingContext2D | null = null;

function cssColorToRgb(color: string): readonly [number, number, number] {
  const cached = cssRgbCache.get(color);
  if (cached) return cached;
  const trimmed = color.trim();
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(trimmed);
  if (hex) {
    const h = hex[1]!;
    const rgb: readonly [number, number, number] =
      h.length === 3
        ? [parseInt(h[0]! + h[0]!, 16), parseInt(h[1]! + h[1]!, 16), parseInt(h[2]! + h[2]!, 16)]
        : [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16)];
    cssRgbCache.set(color, rgb);
    return rgb;
  }
  const rgbMatch = /^rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)/i.exec(trimmed);
  if (rgbMatch) {
    const rgb: readonly [number, number, number] = [
      Math.round(Number(rgbMatch[1])),
      Math.round(Number(rgbMatch[2])),
      Math.round(Number(rgbMatch[3])),
    ];
    cssRgbCache.set(color, rgb);
    return rgb;
  }
  if (typeof document !== "undefined") {
    if (!colorProbeCtx) {
      const probe = document.createElement("canvas");
      probe.width = 1;
      probe.height = 1;
      colorProbeCtx = probe.getContext("2d", { willReadFrequently: true });
    }
    if (colorProbeCtx) {
      colorProbeCtx.clearRect(0, 0, 1, 1);
      colorProbeCtx.fillStyle = "#4290f0";
      colorProbeCtx.fillStyle = trimmed;
      colorProbeCtx.fillRect(0, 0, 1, 1);
      const px = colorProbeCtx.getImageData(0, 0, 1, 1).data;
      const rgb: readonly [number, number, number] = [px[0] ?? 66, px[1] ?? 144, px[2] ?? 240];
      cssRgbCache.set(color, rgb);
      return rgb;
    }
  }
  return [66, 144, 240];
}

function rgbaOf(rgb: readonly [number, number, number], alpha: number): string {
  return `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${Math.max(0, Math.min(1, alpha)).toFixed(3)})`;
}

let ribbonLeftX = new Float32Array(64);
let ribbonLeftY = new Float32Array(64);
let ribbonRightX = new Float32Array(64);
let ribbonRightY = new Float32Array(64);

function ensureRibbonBuffers(n: number) {
  if (ribbonLeftX.length >= n) return;
  const cap = Math.max(n, ribbonLeftX.length * 2);
  ribbonLeftX = new Float32Array(cap);
  ribbonLeftY = new Float32Array(cap);
  ribbonRightX = new Float32Array(cap);
  ribbonRightY = new Float32Array(cap);
}

const originGlowSprites = new Map<boolean, HTMLCanvasElement>();
function getOriginGlowSprite(isDark: boolean): HTMLCanvasElement | null {
  if (typeof document === "undefined") return null;
  const cached = originGlowSprites.get(isDark);
  if (cached) return cached;
  const size = 64;
  const canvas = document.createElement("canvas");
  canvas.width = size;
  canvas.height = size;
  const gctx = canvas.getContext("2d");
  if (!gctx) return null;
  const half = size / 2;
  const grad = gctx.createRadialGradient(half, half, 3, half, half, half);
  grad.addColorStop(0, isDark ? "rgba(56, 189, 248, 0.36)" : "rgba(2, 132, 199, 0.28)");
  grad.addColorStop(1, "rgba(56, 189, 248, 0)");
  gctx.fillStyle = grad;
  gctx.fillRect(0, 0, size, size);
  originGlowSprites.set(isDark, canvas);
  return canvas;
}

/**
 * Draw a sleek optical-fiber waveguide light-segment filled ONCE with a silky asymmetric
 * tail-to-crest linear gradient and optional inner core filament (zero round-cap beading or flashbang orbs).
 * Reuses typed scratch arrays (zero per-frame heap allocations at 120Hz).
 */
function drawGlobeTaperedRibbon(
  ctx: CanvasRenderingContext2D,
  samples: readonly { x: number; y: number; frac: number; alpha: number }[],
  rgb: readonly [number, number, number],
  peakAlpha: number,
  tailHalfW: number,
  headHalfW: number,
  isDark = true,
) {
  const n = samples.length;
  if (n < 2) return;
  const first = samples[0]!;
  const last = samples[n - 1]!;
  if (Math.hypot(last.x - first.x, last.y - first.y) < 0.75) return;

  ensureRibbonBuffers(n);
  let alphaSum = 0;

  for (let i = 0; i < n; i++) {
    const cur = samples[i]!;
    const prev = samples[Math.max(0, i - 1)]!;
    const next = samples[Math.min(n - 1, i + 1)]!;
    let tx = next.x - prev.x;
    let ty = next.y - prev.y;
    const len = Math.hypot(tx, ty);
    if (len > 1e-4) {
      tx /= len;
      ty /= len;
    } else {
      tx = 1;
      ty = 0;
    }
    const nx = -ty;
    const ny = tx;
    const f = Math.max(0, Math.min(1, cur.frac));
    // Smooth optical-waveguide profile: gently widens toward crest (~0.84) then smoothly tapers into a silky leading nose.
    const widthEnv = f <= 0.84 ? Math.pow(f / 0.84, 0.72) : Math.max(0.18, 1 - ((f - 0.84) / 0.16) * 0.78);
    const halfW = tailHalfW + widthEnv * (headHalfW - tailHalfW);
    ribbonLeftX[i] = cur.x + nx * halfW;
    ribbonLeftY[i] = cur.y + ny * halfW;
    ribbonRightX[i] = cur.x - nx * halfW;
    ribbonRightY[i] = cur.y - ny * halfW;
    alphaSum += cur.alpha;
  }

  const avgAlpha = alphaSum / n;
  const maxA = peakAlpha * avgAlpha;
  if (maxA <= 0.004) return;

  const grad = ctx.createLinearGradient(first.x, first.y, last.x, last.y);
  grad.addColorStop(0, rgbaOf(rgb, 0));
  grad.addColorStop(0.36, rgbaOf(rgb, 0.22 * maxA));
  grad.addColorStop(0.76, rgbaOf(rgb, 0.82 * maxA));
  grad.addColorStop(0.88, rgbaOf(rgb, maxA));
  grad.addColorStop(1, rgbaOf(rgb, 0.08 * maxA));

  ctx.globalAlpha = 1;
  ctx.fillStyle = grad;
  ctx.beginPath();
  ctx.moveTo(ribbonLeftX[0]!, ribbonLeftY[0]!);
  for (let i = 1; i < n; i++) {
    ctx.lineTo(ribbonLeftX[i]!, ribbonLeftY[i]!);
  }
  for (let i = n - 1; i >= 0; i--) {
    ctx.lineTo(ribbonRightX[i]!, ribbonRightY[i]!);
  }
  ctx.closePath();
  ctx.fill();

  // Delicate luminous core filament confined strictly inside the leading fiber crest.
  const coreStart = Math.max(0, Math.floor(n * 0.45));
  if (n - coreStart >= 2) {
    const cFirst = samples[coreStart]!;
    const coreGrad = ctx.createLinearGradient(cFirst.x, cFirst.y, last.x, last.y);
    const coreRgb: readonly [number, number, number] = isDark
      ? [
          Math.round(rgb[0] + (255 - rgb[0]) * 0.56),
          Math.round(rgb[1] + (255 - rgb[1]) * 0.56),
          Math.round(rgb[2] + (255 - rgb[2]) * 0.56),
        ]
      : rgb;
    coreGrad.addColorStop(0, rgbaOf(coreRgb, 0));
    coreGrad.addColorStop(0.68, rgbaOf(coreRgb, (isDark ? 0.68 : 0.46) * maxA));
    coreGrad.addColorStop(1, rgbaOf(coreRgb, 0));
    ctx.strokeStyle = coreGrad;
    ctx.lineWidth = Math.max(0.75, headHalfW * 0.58);
    ctx.beginPath();
    ctx.moveTo(cFirst.x, cFirst.y);
    for (let i = coreStart + 1; i < n; i++) {
      ctx.lineTo(samples[i]!.x, samples[i]!.y);
    }
    ctx.stroke();
  }
}

function drawRoundedPill(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number,
) {
  const rad = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + rad, y);
  ctx.lineTo(x + w - rad, y);
  ctx.quadraticCurveTo(x + w, y, x + w, y + rad);
  ctx.lineTo(x + w, y + h - rad);
  ctx.quadraticCurveTo(x + w, y + h, x + w - rad, y + h);
  ctx.lineTo(x + rad, y + h);
  ctx.quadraticCurveTo(x, y + h, x, y + h - rad);
  ctx.lineTo(x, y + rad);
  ctx.quadraticCurveTo(x, y, x + rad, y);
  ctx.closePath();
}

function drawRouterBeacon(
  ctx: CanvasRenderingContext2D,
  ox: number,
  oy: number,
  label: string,
  width: number,
  height: number,
  isDark: boolean,
  staticMode: boolean,
  sec: number,
  strokes: MapStrokeColors,
  alphaScale = 1,
  scale = 1,
  skipRadarRings = false,
  textWidthCache?: Map<string, number>,
) {
  ctx.save();
  ctx.globalAlpha = alphaScale;

  // 3 staggered concentric radar pulse rings (skipped on WebGL2 where true 3D tangential surface rings render on the sphere).
  if (!skipRadarRings) {
    if (!staticMode) {
      for (let ring = 0; ring < 3; ring++) {
        const rPhase = (sec * 0.24 + ring / 3) % 1;
        const easeOut = 1 - (1 - rPhase) * (1 - rPhase);
        const radius = (6.0 + easeOut * 20) * scale;
        ctx.strokeStyle = strokes.originColor;
        ctx.lineWidth = (1.25 - easeOut * 0.55) * scale;
        ctx.globalAlpha = (1 - easeOut) * (isDark ? 0.40 : 0.34) * alphaScale;
        ctx.beginPath();
        ctx.arc(ox, oy, radius, 0, Math.PI * 2);
        ctx.stroke();
      }
    } else {
      ctx.strokeStyle = strokes.originColor;
      ctx.lineWidth = 1.1 * scale;
      ctx.globalAlpha = 0.34 * alphaScale;
      ctx.beginPath();
      ctx.arc(ox, oy, 11.5 * scale, 0, Math.PI * 2);
      ctx.stroke();
    }
  }

  // Soft radial glow halo (pre-baked offscreen sprite for zero per-frame gradient allocation at 120Hz).
  const glowR = 13 * scale;
  ctx.globalAlpha = alphaScale;
  const glowSprite = getOriginGlowSprite(isDark);
  if (glowSprite) {
    ctx.drawImage(glowSprite, ox - glowR, oy - glowR, glowR * 2, glowR * 2);
  } else {
    const grad = ctx.createRadialGradient(ox, oy, 1.5 * scale, ox, oy, glowR);
    grad.addColorStop(0, isDark ? "rgba(56, 189, 248, 0.36)" : "rgba(2, 132, 199, 0.28)");
    grad.addColorStop(1, "rgba(56, 189, 248, 0)");
    ctx.fillStyle = grad;
    ctx.beginPath();
    ctx.arc(ox, oy, glowR, 0, Math.PI * 2);
    ctx.fill();
  }

  // Crisp beacon core.
  ctx.fillStyle = strokes.originColor;
  ctx.strokeStyle = isDark ? "#0b111c" : "#ffffff";
  ctx.lineWidth = 1.8 * scale;
  ctx.beginPath();
  ctx.arc(ox, oy, 5.2 * scale, 0, Math.PI * 2);
  ctx.fill();
  ctx.stroke();

  ctx.fillStyle = "#ffffff";
  ctx.beginPath();
  ctx.arc(ox, oy, 2 * scale, 0, Math.PI * 2);
  ctx.fill();

  // Crisp pill label clamped inside canvas bounds (width cached to avoid 120Hz measureText main-thread churn).
  const routerFont = "600 10.5px system-ui, -apple-system, sans-serif";
  ctx.font = routerFont;
  const textW = textWidthCache
    ? measureCachedTextWidth(t => ctx.measureText(t).width, routerFont, label, textWidthCache)
    : ctx.measureText(label).width;
  const pillW = textW + 14;
  const pillH = 20;
  const pillX = Math.max(8, Math.min(width - pillW - 8, ox - pillW / 2));
  const gap = 6 + 6 * scale;
  const pillY = oy + gap + pillH > height - 8 ? oy - pillH - gap : oy + gap;

  drawRoundedPill(ctx, pillX, pillY, pillW, pillH, 10);
  ctx.fillStyle = strokes.labelBg;
  ctx.fill();
  ctx.strokeStyle = strokes.labelBorder;
  ctx.lineWidth = 1;
  ctx.stroke();

  ctx.fillStyle = strokes.labelText;
  ctx.textBaseline = "middle";
  ctx.fillText(label, pillX + 7, pillY + pillH / 2 + 0.5);

  ctx.restore();
  return { left: pillX, right: pillX + pillW, top: pillY, bottom: pillY + pillH };
}

function drawProxyDiamond(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  color: string,
  isDark: boolean,
  staticMode: boolean,
  sec: number,
  phaseOffset: number,
  alphaScale = 1,
  scale = 1,
) {
  ctx.save();
  if (!staticMode) {
    const relayPhase = (sec * 0.25 + phaseOffset) % 1;
    ctx.strokeStyle = color;
    ctx.lineWidth = 0.9 * scale;
    ctx.globalAlpha = (1 - relayPhase) * 0.28 * alphaScale;
    ctx.beginPath();
    ctx.arc(x, y, (4.5 + relayPhase * 7.5) * scale, 0, Math.PI * 2);
    ctx.stroke();
  }

  // Subtle compact purple glow behind diamond.
  ctx.globalAlpha = 0.16 * alphaScale;
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.arc(x, y, 5.2 * scale, 0, Math.PI * 2);
  ctx.fill();

  ctx.globalAlpha = 0.94 * alphaScale;
  ctx.translate(x, y);
  ctx.rotate(Math.PI / 4);
  ctx.scale(scale, scale);
  ctx.fillStyle = color;
  ctx.strokeStyle = isDark ? "#0b111c" : "#ffffff";
  ctx.lineWidth = 1.25;
  ctx.beginPath();
  ctx.rect(-3.4, -3.4, 6.8, 6.8);
  ctx.fill();
  ctx.stroke();
  ctx.restore();
}

function drawDestinationPin(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  r: number,
  color: string,
  isDark: boolean,
  alphaScale: number,
  highlighted: boolean,
  prominent: boolean,
  withRipple: boolean,
  staticMode: boolean,
  sec: number,
  phaseOffset: number,
  scale = 1,
  targetCount = 1,
) {
  ctx.save();
  const compactR = Math.min(3.6, r * 0.86);
  if (withRipple && !staticMode && highlighted) {
    const ripplePhase = (sec * 0.22 + phaseOffset) % 1;
    const rippleR = (compactR + ripplePhase * 7.5) * scale;
    ctx.strokeStyle = color;
    ctx.lineWidth = 0.9 * scale;
    ctx.globalAlpha = (1 - ripplePhase) * (isDark ? 0.30 : 0.24) * alphaScale;
    ctx.beginPath();
    ctx.arc(x, y, rippleR, 0, Math.PI * 2);
    ctx.stroke();
  }

  // Delicate hairline ring for prominent multi-target beacons without heavy overlapping bubbles.
  if (targetCount > 1 && highlighted && prominent) {
    ctx.strokeStyle = isDark ? "rgba(125, 211, 252, 0.55)" : color;
    ctx.lineWidth = 0.75 * scale;
    ctx.globalAlpha = 0.42 * alphaScale;
    ctx.beginPath();
    ctx.arc(x, y, (compactR + 2.2) * scale, 0, Math.PI * 2);
    ctx.stroke();
  }

  // Tight soft pinpoint halo only for prominent/active destinations.
  if (prominent && highlighted) {
    ctx.globalAlpha = (isDark ? 0.16 : 0.12) * alphaScale;
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(x, y, compactR * 1.65 * scale, 0, Math.PI * 2);
    ctx.fill();
  }

  // Crisp tiny pinpoint core (1.8–3.6px).
  const coreRadius = prominent ? compactR : Math.min(2.0, compactR * 0.7);
  ctx.globalAlpha = (highlighted ? (prominent ? 0.92 : 0.54) : 0.2) * alphaScale;
  ctx.fillStyle = isDark && prominent && highlighted ? "#e0f2fe" : color;
  ctx.beginPath();
  ctx.arc(x, y, coreRadius * scale, 0, Math.PI * 2);
  ctx.fill();

  if (prominent) {
    ctx.lineWidth = 0.75 * scale;
    ctx.strokeStyle = highlighted ? color : isDark ? "rgba(15,23,42,0.7)" : "rgba(255,255,255,0.85)";
    ctx.stroke();
  }
  ctx.restore();
}

function drawPlacedMapLabel(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  text: string,
  isDark: boolean,
  alphaScale: number,
  fontPx: number,
  emphasized = false,
) {
  ctx.save();
  ctx.font = `${emphasized ? 600 : 500} ${fontPx.toFixed(1)}px system-ui, -apple-system, sans-serif`;
  ctx.textBaseline = "middle";
  ctx.globalAlpha = Math.max(0.18, Math.min(0.96, alphaScale));
  ctx.lineJoin = "round";
  ctx.lineWidth = isDark ? 3.2 : 3.0;
  ctx.strokeStyle = isDark ? "rgba(7, 12, 21, 0.92)" : "rgba(255, 255, 255, 0.96)";
  ctx.strokeText(text, x, y);
  ctx.fillStyle = emphasized
    ? (isDark ? "#f0f9ff" : "#0f172a")
    : (isDark ? "#e2e8f0" : "#1e293b");
  ctx.fillText(text, x, y);
  ctx.restore();
}

function drawCanvasArrowhead(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  angleRad: number,
  fillColor: string,
  outlineColor: string,
  length: number,
  width: number,
  alpha: number,
) {
  const cos = Math.cos(angleRad);
  const sin = Math.sin(angleRad);
  const tipX = x + cos * (length * 0.56);
  const tipY = y + sin * (length * 0.56);
  const backX = x - cos * (length * 0.44);
  const backY = y - sin * (length * 0.44);
  const notchX = x - cos * (length * 0.22);
  const notchY = y - sin * (length * 0.22);
  const wing = width * 0.5;
  ctx.save();
  ctx.globalAlpha = alpha;
  ctx.fillStyle = fillColor;
  ctx.strokeStyle = outlineColor;
  ctx.lineWidth = Math.max(0.65, width * 0.1);
  ctx.lineJoin = "round";
  ctx.beginPath();
  ctx.moveTo(tipX, tipY);
  ctx.lineTo(backX - sin * wing, backY + cos * wing);
  ctx.lineTo(notchX, notchY);
  ctx.lineTo(backX + sin * wing, backY - cos * wing);
  ctx.closePath();
  ctx.fill();
  ctx.stroke();
  ctx.restore();
}

function samplePolylineTangent2D(
  leg: MapArcLeg,
  t: number,
): { x: number; y: number; angle: number } | null {
  const pt = sampleMapArcLeg(leg, t);
  if (!pt || Math.hypot(pt.dx, pt.dy) < 0.1) return null;
  return { x: pt.x, y: pt.y, angle: Math.atan2(pt.dy, pt.dx) };
}

function sampleGlobeTangent3D(
  points: readonly GlobeArcPoint3D[],
  t: number,
): { x: number; y: number; angle: number; alpha: number } | null {
  const pt = sampleGlobePolyline3D(points, t);
  const pPrev = sampleGlobePolyline3D(points, Math.max(0, t - 0.035));
  const pNext = sampleGlobePolyline3D(points, Math.min(1, t + 0.035));
  if (!pt || !pPrev || !pNext || pt.alpha < 0.12) return null;
  const dx = pNext.x - pPrev.x;
  const dy = pNext.y - pPrev.y;
  if (Math.hypot(dx, dy) < 0.25) return null;
  return { x: pt.x, y: pt.y, angle: Math.atan2(dy, dx), alpha: Math.min(pt.alpha, pPrev.alpha, pNext.alpha) };
}

function sampleGlobePolyline3D(points: readonly GlobeArcPoint3D[], t: number): GlobeArcPoint3D | null {
  if (points.length < 2) return null;
  const clamped = Math.max(0, Math.min(1, t));
  const exactIdx = clamped * (points.length - 1);
  const idx0 = Math.floor(exactIdx);
  const idx1 = Math.min(points.length - 1, idx0 + 1);
  const p0 = points[idx0]!;
  const p1 = points[idx1]!;
  if (!p0.visible || !p1.visible) return null;
  const frac = exactIdx - idx0;
  return {
    x: p0.x + (p1.x - p0.x) * frac,
    y: p0.y + (p1.y - p0.y) * frac,
    depth: p0.depth + (p1.depth - p0.depth) * frac,
    rho: p0.rho + (p1.rho - p0.rho) * frac,
    visible: true,
    alpha: p0.alpha + (p1.alpha - p0.alpha) * frac,
    t: clamped,
  };
}

function sliceGlobePoints(
  points: readonly GlobeArcPoint3D[],
  drawLimit: number,
): readonly GlobeArcPoint3D[] {
  if (drawLimit >= 0.999 || points.length < 2) return points;
  if (drawLimit <= 0.005) return [];
  const exact = (points.length - 1) * drawLimit;
  const idx = Math.floor(exact);
  const frac = exact - idx;
  const out = points.slice(0, Math.min(points.length, idx + 1));
  if (frac > 0.01 && idx + 1 < points.length) {
    const a = points[idx]!;
    const b = points[idx + 1]!;
    out.push({
      x: a.x + (b.x - a.x) * frac,
      y: a.y + (b.y - a.y) * frac,
      depth: a.depth + (b.depth - a.depth) * frac,
      rho: a.rho + (b.rho - a.rho) * frac,
      visible: a.visible && b.visible,
      alpha: a.alpha + (b.alpha - a.alpha) * frac,
      t: a.t + (b.t - a.t) * frac,
    });
  }
  return out;
}

function drawVisibleGlobeArcPath(
  ctx: CanvasRenderingContext2D,
  points: readonly GlobeArcPoint3D[],
  baseAlpha: number,
) {
  if (points.length < 2) return;
  // Batch full-visibility front-hemisphere segments into one path, and fade horizon-crossing segments smoothly.
  let drawingFront = false;
  ctx.globalAlpha = baseAlpha;
  ctx.beginPath();
  for (let i = 1; i < points.length; i++) {
    const prev = points[i - 1]!;
    const curr = points[i]!;
    if (!prev.visible || !curr.visible) {
      drawingFront = false;
      continue;
    }
    const segAlpha = Math.min(prev.alpha, curr.alpha);
    if (segAlpha >= 0.96) {
      if (!drawingFront) {
        ctx.moveTo(prev.x, prev.y);
        drawingFront = true;
      }
      ctx.lineTo(curr.x, curr.y);
    } else {
      drawingFront = false;
    }
  }
  ctx.stroke();

  // Draw horizon-fading segments with smooth alpha falloff as they curve behind Earth's limb.
  for (let i = 1; i < points.length; i++) {
    const prev = points[i - 1]!;
    const curr = points[i]!;
    if (!prev.visible || !curr.visible) continue;
    const segAlpha = Math.min(prev.alpha, curr.alpha);
    if (segAlpha >= 0.96 || segAlpha <= 0.02) continue;
    ctx.globalAlpha = baseAlpha * segAlpha;
    ctx.beginPath();
    ctx.moveTo(prev.x, prev.y);
    ctx.lineTo(curr.x, curr.y);
    ctx.stroke();
  }
}

function MapHoverTooltip({
  hover,
  routerOrigin,
  width,
  height,
}: {
  hover: MapHover;
  routerOrigin: LocalRouterOrigin;
  width: number;
  height: number;
}) {
  const hasTargets =
    (hover.kind === "country" && ((hover.city?.topTargets.length ?? 0) > 0 || (hover.cluster?.subTargets.length ?? 0) > 0)) ||
    (hover.kind === "route" && (hover.route?.topTargets.length ?? 0) > 0);
  const tipW = Math.min(344, Math.max(200, width - 16));
  const tipH = hasTargets ? 248 : 176;
  const rawLeft = hover.x + 14 + tipW > width ? hover.x - tipW - 10 : hover.x + 14;
  const rawTop = hover.y + 12 + tipH > height ? hover.y - tipH - 8 : hover.y + 12;
  const left = Math.max(8, Math.min(Math.max(8, width - tipW - 8), rawLeft));
  const top = Math.max(8, Math.min(Math.max(8, height - tipH - 8), rawTop));
  const compactOrigin =
    routerOrigin.city && routerOrigin.countryCode
      ? `${routerOrigin.city}, ${routerOrigin.countryCode}`
      : routerOrigin.label;

  return (
    <div
      role="tooltip"
      style={{ transform: `translate3d(${Math.round(left)}px, ${Math.round(top)}px, 0)` }}
      className={`pointer-events-none absolute top-0 left-0 z-20 max-h-[calc(100%-1rem)] w-[min(21.5rem,calc(100%-1rem))] max-w-[min(21.5rem,calc(100vw-2rem))] overflow-hidden px-3 py-2.5 text-xs text-kumo-default ${floating}`}
    >
      {hover.kind === "origin" ? (
        <div className="flex min-w-0 flex-col gap-1">
          <div className="flex min-w-0 items-center justify-between gap-2">
            <span className="min-w-0 flex-1 truncate font-semibold">{routerOrigin.label}</span>
            <Badge variant="info" className="shrink-0">Origin</Badge>
          </div>
          <p className="text-[11px] text-kumo-subtle">
            Resolved local router egress location.
          </p>
          <p className="truncate font-mono text-[11px] text-kumo-subtle tabular-nums">
            {routerOrigin.lat.toFixed(2)}°, {routerOrigin.lon.toFixed(2)}°
          </p>
        </div>
      ) : hover.kind === "route" && hover.route ? (
        <div className="flex min-w-0 flex-col gap-1.5">
          <div className="flex min-w-0 items-center justify-between gap-2">
            <strong className="min-w-0 flex-1 truncate font-semibold">
              {(hover.route.inbound
                ? [hover.route.peerCity ? `${hover.route.peerCity}, ${hover.route.peerCountry}` : hover.route.peerCountry, hover.route.viaCountry, compactOrigin]
                : [compactOrigin, hover.route.viaCountry, hover.route.peerCity ? `${hover.route.peerCity}, ${hover.route.peerCountry}` : hover.route.peerCountry]
              )
                .filter(Boolean)
                .join(" → ")}
            </strong>
            {hover.route.targetCount > 1 && (
              <Badge variant="secondary" className="shrink-0 tabular-nums">
                {hover.route.targetCount} targets
              </Badge>
            )}
          </div>
          <span className="truncate text-kumo-subtle tabular-nums">
            {hover.route.verdict} · {hover.route.activeFlows.toLocaleString()} active / {hover.route.flows.toLocaleString()} total
          </span>
          {hover.route.topTargets.length > 0 && (
            <ul className="flex min-w-0 flex-col gap-0.5 border-t border-kumo-hairline pt-1.5 text-[11px] text-kumo-subtle">
              {hover.route.topTargets.slice(0, 3).map(t => (
                <li key={t.label} className="flex min-w-0 items-center justify-between gap-2 tabular-nums">
                  <span className="min-w-0 flex-1 truncate text-kumo-default">{t.label}</span>
                  <span className="shrink-0 font-mono text-[10px]">
                    {t.bytes ? bytes(t.bytes) : `${t.flows.toLocaleString()}f`}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      ) : hover.kind === "node" && hover.node ? (
        <div className="flex min-w-0 flex-col gap-1">
          <div className="flex min-w-0 items-center justify-between gap-2">
            <span className="min-w-0 flex-1 truncate font-semibold">{hover.node.node_name}</span>
            <Badge variant="purple" className="shrink-0">Proxy</Badge>
          </div>
          {hover.node.outbound && <p className="truncate text-[11px] text-kumo-subtle">Outbound: {hover.node.outbound}</p>}
          <p className="truncate text-[11px] text-kumo-subtle">
            {[
              hover.node.location.city,
              hover.node.location.country_name || hover.node.location.country_code,
            ]
              .filter(Boolean)
              .join(", ") || "Location resolved"}
          </p>
          {hover.node.location.asn && (
            <p className="truncate font-mono text-[11px] text-kumo-subtle">
              AS{hover.node.location.asn} {hover.node.location.as_org || ""}
            </p>
          )}
        </div>
      ) : hover.city ? (
        <div className="flex min-w-0 flex-col gap-1.5">
          <div className="flex min-w-0 items-center justify-between gap-2">
            <span className="min-w-0 flex-1 truncate font-semibold">
              {hover.city.city
                ? `${hover.city.city}, ${hover.countryName || hover.countryCode}`
                : hover.countryName || hover.countryCode}
            </span>
            {hover.countryCode && <Badge variant="secondary" className="shrink-0">{hover.countryCode}</Badge>}
          </div>
          <p className="truncate font-mono text-[10.5px] text-kumo-subtle tabular-nums">
            {hover.city.lat.toFixed(2)}°, {hover.city.lon.toFixed(2)}°
            {hover.city.targetCount > 1 ? ` · ${hover.city.targetCount} targets` : ""}
          </p>
          <dl className="grid grid-cols-2 gap-x-3 gap-y-1 border-t border-kumo-hairline pt-1.5 tabular-nums [&>div]:min-w-0">
            <div>
              <dt className="truncate text-[11px] text-kumo-subtle">Flows (active)</dt>
              <dd className="truncate font-medium">
                {hover.city.flows.toLocaleString()} ({hover.city.activeFlows.toLocaleString()})
              </dd>
            </div>
            <div>
              <dt className="truncate text-[11px] text-kumo-subtle">↑ / ↓ Bytes</dt>
              <dd className="truncate font-medium">
                {bytes(hover.city.uploadBytes)} / {bytes(hover.city.downloadBytes)}
              </dd>
            </div>
          </dl>
          {hover.city.topTargets.length > 0 && (
            <ul className="flex min-w-0 flex-col gap-0.5 border-t border-kumo-hairline pt-1.5 text-[11px] text-kumo-subtle">
              {hover.city.topTargets.slice(0, 4).map(t => (
                <li key={t.label} className="flex min-w-0 items-center justify-between gap-2 tabular-nums">
                  <span className="min-w-0 flex-1 truncate text-kumo-default">{t.label}</span>
                  <span className="shrink-0 font-mono text-[10px]">
                    {t.bytes ? bytes(t.bytes) : `${t.flows.toLocaleString()}f`}
                  </span>
                </li>
              ))}
            </ul>
          )}
          <p className="truncate text-[11px] text-kumo-subtle">Click to filter {hover.countryCode} · Double-click for Live flows</p>
        </div>
      ) : (
        <div className="flex min-w-0 flex-col gap-1.5">
          <div className="flex min-w-0 items-center justify-between gap-2">
            <span className="min-w-0 flex-1 truncate font-semibold">{hover.countryName || hover.countryCode}</span>
            <div className="flex shrink-0 items-center gap-1">
              {hover.cluster && hover.cluster.cityCount > 1 && (
                <Badge variant="info" className="shrink-0 tabular-nums">{hover.cluster.cityCount} cities</Badge>
              )}
              {hover.cluster && hover.cluster.targetCount > 1 && (
                <Badge variant="secondary" className="shrink-0 tabular-nums">{hover.cluster.targetCount} targets</Badge>
              )}
              {hover.countryCode && <Badge variant="secondary" className="shrink-0">{hover.countryCode}</Badge>}
            </div>
          </div>
          {hover.stat ? (
            <>
              <dl className="grid grid-cols-2 gap-x-3 gap-y-1 border-t border-kumo-hairline pt-1.5 tabular-nums [&>div]:min-w-0">
                <div>
                  <dt className="truncate text-[11px] text-kumo-subtle">Flows (active)</dt>
                  <dd className="truncate font-medium">
                    {hover.stat.flows.toLocaleString()} ({hover.stat.active_flows.toLocaleString()})
                  </dd>
                </div>
                <div>
                  <dt className="truncate text-[11px] text-kumo-subtle">↑ / ↓ Bytes</dt>
                  <dd className="truncate font-medium">
                    {bytes(hover.stat.upload_bytes)} / {bytes(hover.stat.download_bytes)}
                  </dd>
                </div>
                <div>
                  <dt className="truncate text-[11px] text-kumo-subtle">Proxy / Direct</dt>
                  <dd className="truncate font-medium">
                    {hover.stat.proxy_flows.toLocaleString()} / {hover.stat.direct_flows.toLocaleString()}
                  </dd>
                </div>
                <div>
                  <dt className="truncate text-[11px] text-kumo-subtle">Blocked</dt>
                  <dd className="truncate font-medium">{hover.stat.blocked_flows.toLocaleString()}</dd>
                </div>
              </dl>
              {hover.cluster && hover.cluster.subTargets.length > 0 && (
                <div className="flex min-w-0 flex-col gap-0.5 border-t border-kumo-hairline pt-1.5 text-[11px] text-kumo-subtle">
                  <span className="truncate text-[10px] font-medium tracking-wide uppercase">
                    Top Targets ({hover.cluster.targetCount})
                  </span>
                  <ul className="flex min-w-0 flex-col gap-0.5">
                    {hover.cluster.subTargets.slice(0, 3).map(t => (
                      <li key={`${t.kind}:${t.label}`} className="flex min-w-0 items-center justify-between gap-2 tabular-nums">
                        <span className="min-w-0 flex-1 truncate text-kumo-default">{t.label}</span>
                        <span className="shrink-0 font-mono text-[10px]">
                          {t.bytes > 0 ? bytes(t.bytes) : t.flows > 0 ? `${t.flows.toLocaleString()}f` : t.kind}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              <p className="truncate text-[11px] text-kumo-subtle">Click to filter · Double-click for Live flows</p>
            </>
          ) : (
            <p className="text-[11px] text-kumo-subtle">No observed traffic in this window.</p>
          )}
        </div>
      )}
    </div>
  );
}

function RouteTickerOverlay({
  routes,
  routerOrigin,
  selectedCountry,
  onSelectCountry,
}: {
  routes: readonly ObserveTrafficArc[];
  routerOrigin: LocalRouterOrigin;
  selectedCountry: string | null;
  onSelectCountry: (countryCode: string | null) => void;
}) {
  const [hovered, setHovered] = useState(false);
  const frozenKeysRef = useRef<string[] | null>(null);

  useEffect(() => {
    if (!hovered) frozenKeysRef.current = null;
  }, [hovered]);

  const stableRoutes = useMemo(() => {
    if (!hovered) {
      frozenKeysRef.current = routes.map(trafficArcKey);
      return routes;
    }
    if (!frozenKeysRef.current) {
      frozenKeysRef.current = routes.map(trafficArcKey);
    }
    const byKey = new Map(routes.map(r => [trafficArcKey(r), r]));
    const ordered: ObserveTrafficArc[] = [];
    const seen = new Set<string>();
    for (const k of frozenKeysRef.current) {
      const hit = byKey.get(k);
      if (hit) {
        ordered.push(hit);
        seen.add(k);
      }
    }
    for (const r of routes) {
      const k = trafficArcKey(r);
      if (!seen.has(k)) ordered.push(r);
    }
    return ordered.slice(0, 3);
  }, [routes, hovered]);

  return (
    <div
      className="world-map-route-ticker absolute bottom-2.5 left-2.5 z-10 hidden min-h-[7rem] w-56 max-w-[calc(100%-13.5rem)] flex-col gap-0.5 overflow-hidden rounded-lg bg-kumo-control/90 px-2.5 py-1.5 text-[11px] ring-1 ring-inset ring-kumo-line backdrop-blur-xs md:flex"
      aria-label="Top traffic routes"
      onPointerEnter={() => setHovered(true)}
      onPointerLeave={() => setHovered(false)}
    >
      <div className="flex h-4 min-w-0 shrink-0 items-center justify-between gap-2 text-[10px] font-semibold tracking-wide text-kumo-subtle uppercase">
        <span className="min-w-0 flex-1 truncate">Live Routes</span>
        <span className="shrink-0">{routerOrigin.countryCode || "Local"}</span>
      </div>
      {stableRoutes.length === 0 ? (
        <div className="flex flex-1 items-center text-[10.5px] text-kumo-subtle">
          No active routes
        </div>
      ) : (
        stableRoutes.map(route => {
          const cc = trafficArcPeerCountry(route);
          const peerCity = trafficArcPeerCity(route);
          const peerLabel = peerCity ? `${peerCity}, ${cc}` : cc;
          const isSelected = selectedCountry === cc;
          const [from, to] = route.direction === "inbound" ? [peerLabel, "Local"] : ["Local", peerLabel];
          const hopText = route.via_node_name
            ? `${from} → ${route.via_node_name} → ${to}`
            : `${from} → ${to}${route.verdict === "direct" ? " (Direct)" : ""}`;
          return (
            <button
              key={trafficArcKey(route)}
              type="button"
              aria-pressed={isSelected}
              onClick={() => onSelectCountry(isSelected ? null : cc)}
              className={`flex min-h-6 min-w-0 shrink-0 cursor-pointer items-center justify-between gap-1.5 rounded px-1.5 py-0.5 text-left leading-tight transition-colors outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                isSelected ? "bg-kumo-info-tint text-kumo-info" : "text-kumo-default hover:bg-kumo-tint"
              }`}
            >
              <span className="min-w-0 flex-1 truncate font-medium">{hopText}</span>
              <span className="shrink-0 font-mono text-[10px] text-kumo-subtle tabular-nums">
                {route.active_flows > 0 ? `${route.active_flows} live` : bytes(route.upload_bytes + route.download_bytes)}
              </span>
            </button>
          );
        })
      )}
    </div>
  );
}

function handleCameraKey(
  event: ReactKeyboardEvent<HTMLCanvasElement>,
  pan: ((dx: number, dy: number) => void) | null,
  zoom: (factor: number) => void,
  reset: () => void,
  toggleRotation?: () => void,
) {
  if (event.ctrlKey || event.metaKey || event.altKey || event.defaultPrevented) return;
  const dx = Number(event.key === "ArrowRight") - Number(event.key === "ArrowLeft");
  const dy = Number(event.key === "ArrowUp") - Number(event.key === "ArrowDown");
  if ((dx || dy) && pan) pan(dx, dy);
  else if (event.key === "+" || event.key === "=") zoom(1.25);
  else if (event.key === "-" || event.key === "_") zoom(1 / 1.25);
  else if (event.key === "0" || event.key.toLowerCase() === "r") reset();
  else if (event.key === " " && toggleRotation) {
    if (!event.repeat) toggleRotation();
  }
  else return;
  event.preventDefault();
}

function MapCameraToolbar({
  zoom,
  minZoom,
  maxZoom,
  showAutoRotate,
  autoRotateEnabled,
  isFullscreen = false,
  onZoomIn,
  onZoomOut,
  onReset,
  onToggleAutoRotate,
  onToggleFullscreen,
}: {
  zoom: number;
  minZoom: number;
  maxZoom: number;
  showAutoRotate: boolean;
  autoRotateEnabled?: boolean;
  isFullscreen?: boolean;
  onZoomIn: () => void;
  onZoomOut: () => void;
  onReset: () => void;
  onToggleAutoRotate?: () => void;
  onToggleFullscreen?: () => void;
}) {
  return (
    <div
      role="group"
      aria-label="Map camera controls"
      className="absolute right-2.5 bottom-2.5 z-10 inline-flex max-w-[calc(100%-1.25rem)] touch-manipulation items-center gap-0.5 overflow-hidden rounded-lg bg-kumo-control/90 p-1 ring ring-kumo-line backdrop-blur-xs pointer-coarse:[&>button]:size-11 [&_svg]:pointer-events-none"
    >
      <span className="shrink-0 px-1.5 font-mono text-[11px] text-kumo-subtle tabular-nums" aria-live="off">
        {zoom.toFixed(1)}×
      </span>
      <button
        type="button"
        aria-label="Zoom in"
        title="Zoom in (+)"
        disabled={zoom >= maxZoom - 0.01}
        onClick={onZoomIn}
        className="inline-flex size-6 cursor-pointer items-center justify-center rounded text-kumo-default transition-colors outline-none hover:bg-kumo-tint disabled:cursor-not-allowed disabled:opacity-40 focus-visible:ring-2 focus-visible:ring-kumo-brand"
      >
        <MagnifyingGlassPlusIcon size={14} aria-hidden />
      </button>
      <button
        type="button"
        aria-label="Zoom out"
        title="Zoom out (-)"
        disabled={zoom <= minZoom + 0.01}
        onClick={onZoomOut}
        className="inline-flex size-6 cursor-pointer items-center justify-center rounded text-kumo-default transition-colors outline-none hover:bg-kumo-tint disabled:cursor-not-allowed disabled:opacity-40 focus-visible:ring-2 focus-visible:ring-kumo-brand"
      >
        <MagnifyingGlassMinusIcon size={14} aria-hidden />
      </button>
      <button
        type="button"
        aria-label="Reset map view"
        title="Center on router (R)"
        onClick={onReset}
        className="inline-flex size-6 cursor-pointer items-center justify-center rounded text-kumo-default transition-colors outline-none hover:bg-kumo-tint focus-visible:ring-2 focus-visible:ring-kumo-brand"
      >
        <CrosshairIcon size={14} aria-hidden />
      </button>
      {showAutoRotate && onToggleAutoRotate && (
        <button
          type="button"
          aria-label={autoRotateEnabled ? "Pause globe auto-rotation" : "Resume globe auto-rotation"}
          aria-pressed={autoRotateEnabled}
          title={autoRotateEnabled ? "Pause auto-rotation (Space)" : "Resume auto-rotation (Space)"}
          onClick={onToggleAutoRotate}
          className={`inline-flex size-6 cursor-pointer items-center justify-center rounded transition-colors outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
            autoRotateEnabled
              ? "bg-kumo-info-tint text-kumo-info"
              : "text-kumo-subtle hover:bg-kumo-tint hover:text-kumo-default"
          }`}
        >
          {autoRotateEnabled ? <PauseIcon size={13} aria-hidden /> : <PlayIcon size={13} aria-hidden />}
        </button>
      )}
      {onToggleFullscreen && (
        <button
          type="button"
          aria-label="Toggle fullscreen map"
          aria-pressed={isFullscreen}
          title={isFullscreen ? "Exit fullscreen (Esc)" : "Fullscreen map"}
          onClick={onToggleFullscreen}
          className={`inline-flex size-6 cursor-pointer items-center justify-center rounded transition-colors outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
            isFullscreen
              ? "bg-kumo-info-tint text-kumo-info"
              : "text-kumo-subtle hover:bg-kumo-tint hover:text-kumo-default"
          }`}
        >
          {isFullscreen ? <ArrowsInSimpleIcon size={14} aria-hidden /> : <ArrowsOutSimpleIcon size={14} aria-hidden />}
        </button>
      )}
    </div>
  );
}

function MapLegendStrip({
  routerOrigin,
  scale,
  mode,
  compact = false,
  isFullscreen = false,
  hasCity,
}: {
  routerOrigin: LocalRouterOrigin;
  scale: readonly string[];
  mode: MapMode;
  compact?: boolean;
  isFullscreen?: boolean;
  hasCity?: boolean;
}) {
  const plainWheelZoom = !compact || isFullscreen;
  return (
    <div className="mt-2 flex min-w-0 flex-wrap items-center justify-between gap-x-2.5 gap-y-1.5 text-[11px] text-kumo-subtle">
      <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
        <span className="inline-flex min-w-0 items-center gap-1.5">
          {routerOrigin.available && <span className="inline-block size-2 shrink-0 rounded-full bg-sky-400 ring-2 ring-sky-400/35" aria-hidden />}
          <span className="truncate">{routerOrigin.label}</span>
        </span>
        <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap">
          <span className="inline-block h-0.5 w-3 bg-(--chart-upload)" aria-hidden /> Proxy hop
        </span>
        <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap">
          <span className="inline-block h-0.5 w-3 bg-(--chart-download)" aria-hidden /> Peer
        </span>
        <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap">
          <span className="inline-block h-0.5 w-3 bg-kumo-success" aria-hidden /> Direct
        </span>
        <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap">
          <span className="inline-block size-1.5 rotate-45 bg-(--chart-upload)" aria-hidden /> Node
        </span>
        <span className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap sm:border-l sm:border-kumo-hairline sm:pl-2">
          <span className="inline-flex items-center gap-1 whitespace-nowrap">
            <span className="font-mono text-(--chart-upload)" aria-hidden>▶</span> Up
          </span>
          <span className="inline-flex items-center gap-1 whitespace-nowrap">
            <span className="font-mono text-(--chart-download)" aria-hidden>◀</span> Down
          </span>
        </span>
        {hasCity === false && !compact && (
          <span className="hidden whitespace-nowrap border-l border-kumo-hairline pl-2 text-[10.5px] text-kumo-subtle 2xl:inline">
            Country precision · add GeoLite2-City.mmdb for cities
          </span>
        )}
      </div>
      <div className="flex shrink-0 items-center gap-2">
        <span className="hidden text-[10.5px] text-kumo-subtle xl:pointer-fine:inline">
          {mode === "globe"
            ? plainWheelZoom ? "Drag rotate · Scroll zoom" : "Drag rotate · Ctrl+scroll zoom"
            : plainWheelZoom ? "Scroll zoom · Drag pan" : "Ctrl+scroll zoom · Drag pan"}
        </span>
        <span className="hidden text-[10.5px] pointer-coarse:inline">Hold for details · Pinch to zoom</span>
        <div className="flex items-center gap-1" aria-label="Traffic intensity scale">
          <span>Low</span>
          <span className="inline-flex overflow-hidden rounded-xs ring-1 ring-kumo-hairline">
            {scale.map((hex, i) => (
              <svg key={i} width={12} height={8} aria-hidden="true">
                <rect width={12} height={8} fill={hex} />
              </svg>
            ))}
          </span>
          <span>High</span>
        </div>
      </div>
    </div>
  );
}

// Both globe views share the camera preference for the lifetime of this browser tab.
const globeRotationKey = "dae.globe.autoRotate";
let globeAutoRotate = true;
try {
  globeAutoRotate = sessionStorage.getItem(globeRotationKey) !== "off";
} catch { /* Storage can be unavailable in an embedded panel. */ }
const rotationListeners = new Set<() => void>();
function subscribeRotation(listener: () => void) {
  rotationListeners.add(listener);
  return () => { rotationListeners.delete(listener); };
}
const getGlobeAutoRotate = () => globeAutoRotate;
function setGlobeAutoRotate(enabled: boolean) {
  if (globeAutoRotate === enabled) return;
  globeAutoRotate = enabled;
  try {
    if (enabled) sessionStorage.removeItem(globeRotationKey);
    else sessionStorage.setItem(globeRotationKey, "off");
  } catch { /* Keep the in-memory choice when storage is unavailable. */ }
  for (const listener of rotationListeners) listener();
}

function sampleGeoPolyline3D(
  samples: readonly [number, number, number][],
  t: number,
): [number, number, number] | null {
  if (samples.length < 2) return null;
  const clamped = Math.max(0, Math.min(1, t));
  const exactIdx = clamped * (samples.length - 1);
  const idx0 = Math.floor(exactIdx);
  const idx1 = Math.min(samples.length - 1, idx0 + 1);
  const frac = exactIdx - idx0;
  const s0 = samples[idx0]!;
  const s1 = samples[idx1]!;
  let dLon = s1[0] - s0[0];
  if (dLon > 180) dLon -= 360;
  else if (dLon < -180) dLon += 360;
  return [
    normalizeLon(s0[0] + dLon * frac),
    s0[1] + (s1[1] - s0[1]) * frac,
    s0[2] + (s1[2] - s0[2]) * frac,
  ];
}

/**
 * Three.js WebGL2 Interactive 3D Globe (with seamless automatic Canvas 2D fallback) + crisp 2D HUD overlay
 * for Retina-sharp beacons, multi-target/city markers, directional arrowheads, elevated 3D great-circle
 * flight arcs, smooth drag rotation, wheel/pinch zoom, and country/city/route hit-testing.
 */
function InteractiveGlobeCanvas({
  countries,
  geo,
  geoByCode,
  countryClusters,
  countryFills,
  targetCountryIntensities,
  rippleCountryCodes,
  allArcs,
  visibleArcs,
  rankedVisibleCount,
  topLiveRoutes,
  routerOrigin,
  maxCountryMetric,
  nodeLocations,
  selectedCountry,
  isDark,
  reducedMotion,
  paused,
  active,
  strokeColors,
  mapColors,
  width,
  height,
  pixelRatio,
  showRouteTicker,
  compact,
  isFullscreen,
  hoveredCountryCode,
  focusTarget,
  onHoverCountryChange,
  onSelectCountry,
  onJumpToCountry,
  onToggleFullscreen,
}: {
  countries: readonly DecodedCountryFeature[];
  geo: readonly ObserveGeoStat[];
  geoByCode: ReadonlyMap<string, ObserveGeoStat>;
  countryClusters: ReadonlyMap<string, CountryTargetCluster>;
  countryFills: ReadonlyMap<string, string>;
  targetCountryIntensities: ReadonlyMap<string, number>;
  rippleCountryCodes: ReadonlySet<string>;
  allArcs: readonly ObserveTrafficArc[];
  visibleArcs: readonly ObserveTrafficArc[];
  rankedVisibleCount: number;
  topLiveRoutes: readonly ObserveTrafficArc[];
  routerOrigin: LocalRouterOrigin;
  maxCountryMetric: number;
  nodeLocations: readonly NodeGeo[];
  selectedCountry: string | null;
  isDark: boolean;
  reducedMotion: boolean;
  paused: boolean;
  active: boolean;
  strokeColors: MapStrokeColors;
  mapColors: (typeof MAP_PALETTE)["dark"] | (typeof MAP_PALETTE)["light"];
  width: number;
  height: number;
  pixelRatio: number;
  showRouteTicker: boolean;
  compact: boolean;
  isFullscreen: boolean;
  hoveredCountryCode: string | null;
  focusTarget?: MapFocusTarget | null;
  onHoverCountryChange: (code: string | null) => void;
  onSelectCountry: (countryCode: string | null) => void;
  onJumpToCountry?: (countryCode: string) => void;
  onToggleFullscreen: () => void;
}) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const webglCanvasRef = useRef<HTMLCanvasElement>(null);
  const webglRef = useRef<GlobeWebGLRenderer | null>(null);
  const [webglActive, setWebglActive] = useState(false);
  const webglActiveRef = useRef(false);
  webglActiveRef.current = webglActive;
  const renderGlobeFrameRef = useRef<(nowMs: number) => void>(() => {});
  const offscreenRef = useRef<HTMLCanvasElement | null>(null);
  const offscreenKeyRef = useRef<string>("");
  const journeyActivityAlphaRef = useRef<Map<string, number>>(new Map());
  const arcFocusAlphaRef = useRef<Map<string, number>>(new Map());
  const countryFocusAlphaRef = useRef<Map<string, number>>(new Map());
  const markerFocusAlphaRef = useRef<Map<string, number>>(new Map());
  const recentlySeenArcSecRef = useRef<Map<string, number>>(new Map());
  const exitingCityPinsRef = useRef<
    Map<string, { cp: { city: CountryCityPoint; stat?: ObserveGeoStat; radius: number }; alpha: number }>
  >(new Map());
  const exitingDestPinsRef = useRef<
    Map<
      string,
      {
        pin: {
          stat: ObserveGeoStat;
          cc: string;
          lon: number;
          lat: number;
          radius: number;
          metric: number;
          targetCount: number;
          cluster?: CountryTargetCluster;
        };
        alpha: number;
      }
    >
  >(new Map());
  const prevCityPinsMapRef = useRef<Map<string, { city: CountryCityPoint; stat?: ObserveGeoStat; radius: number }>>(new Map());
  const prevDestPinsMapRef = useRef<
    Map<
      string,
      {
        stat: ObserveGeoStat;
        cc: string;
        lon: number;
        lat: number;
        radius: number;
        metric: number;
        targetCount: number;
        cluster?: CountryTargetCluster;
      }
    >
  >(new Map());
  const pinTopologyVersionRef = useRef(0);
  const arcLifecycleRef = useRef<
    Map<
      string,
      {
        journey: PreparedGlobeJourney;
        bornSec: number | null;
        delayRemainingSec: number;
        enterAlpha: number;
        exitAlpha: number;
        landingFired: boolean;
        state: "entering" | "active" | "exiting";
      }
    >
  >(new Map());
  const arcTopologyVersionRef = useRef(0);
  const denseScaleRef = useRef(1);
  const seenInitialArcsRef = useRef(false);
  const beaconBirthRef = useRef<Map<string, number>>(new Map());
  const seenInitialBeaconsRef = useRef(false);
  const displayedIntensityRef = useRef<Map<string, number>>(new Map());
  const animatedFillsRef = useRef<Map<string, string>>(new Map());
  const initializedIntensityRef = useRef(false);
  const hadNonEmptyGeoRef = useRef(false);
  const colorBakeVersionRef = useRef(0);
  const lastColorBakeMsRef = useRef(0);
  const lastFrameMsRef = useRef<number | null>(null);
  const webglPulsesRef = useRef<GlobeWebGLFiberPulse[]>([]);
  const webglLegsRef = useRef<GlobeWebGLJourneyLeg[]>([]);
  const webglPillarsRef = useRef<GlobeWebGLPillar[]>([]);
  const webglRingsRef = useRef<GlobeWebGLSurfaceRing[]>([]);
  const landingShockwavesRef = useRef<Array<{ lon: number; lat: number; color: string; bornSec: number }>>([]);
  const shockwaveVersionRef = useRef(0);
  const lastPillarGeomKeyRef = useRef("");
  const lastRingGeomKeyRef = useRef("");
  const hiddenStartSecRef = useRef<number | null>(null);
  const textWidthCacheRef = useRef<Map<string, number>>(new Map());
  const projectedArcCacheRef = useRef<
    WeakMap<
      readonly [number, number, number][],
      { buf: GlobeArcPoint3D[]; rot0: number; rot1: number; rot2: number; cx: number; cy: number; radius: number }
    >
  >(new WeakMap());
  const currentPinCCsRef = useRef<Set<string>>(new Set());
  const curCityKeysRef = useRef<Set<string>>(new Set());
  const curDestCCsRef = useRef<Set<string>>(new Set());
  const countriesWithCitiesRef = useRef<Set<string>>(new Set());
  const incomingKeysRef = useRef<Set<string>>(new Set());
  const seenJourneyKeysRef = useRef<Set<string>>(new Set());
  const topArrowKeysRef = useRef<Set<string>>(new Set());
  const labelAlphaByKeyRef = useRef<Map<string, number>>(new Map());
  const placedLabelsCacheRef = useRef<{
    rot0: number;
    rot1: number;
    rot2: number;
    zoom: number;
    width: number;
    height: number;
    dataSig: string;
    slots: Array<{ key: string; text: string; offsetX: number; offsetY: number }>;
  } | null>(null);

  // Cinematic opening choreography state (0 CLS, immediately cancelled on any user interaction or hover).
  const entryAnimRef = useRef<{
    startMs: number | null;
    active: boolean;
    routerRingFired: boolean;
    lastAppliedLonOffset: number;
  }>({
    startMs: null,
    active: !reducedMotion && !compact,
    routerRingFired: false,
    lastAppliedLonOffset: 0,
  });

  // Smooth spherical fly-to camera animation (triggered on country selection or Locate button click).
  const flyToRef = useRef<{
    fromRot: [number, number, number];
    toRot: [number, number, number];
    fromZoom: number;
    toZoom: number;
    startMs: number;
    durationMs: number;
  } | null>(null);
  const lastSelectedCountryRef = useRef<string | null>(selectedCountry);
  const lastFocusSeqRef = useRef<number>(focusTarget?.seq ?? 0);

  const [zoom, setZoom] = useState(1);
  const autoRotateEnabled = useSyncExternalStore(subscribeRotation, getGlobeAutoRotate);
  const [hover, setHover] = useState<MapHover | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const rotationRef = useRef<[number, number, number]>(computeInitialGlobeRotation(routerOrigin));
  const zoomRef = useRef(1);
  zoomRef.current = zoom;
  const userInteractedRef = useRef(false);
  const holdAfterDragRef = useRef(false);
  const hoverPointRef = useRef<{ x: number; y: number } | null>(null);
  const hoverRef = useRef<MapHover | null>(null);
  const routerLabelBounds = useRef<ReturnType<typeof drawRouterBeacon> | null>(null);
  const drawnLegs = useRef<{ points: readonly GlobeArcPoint3D[]; route: PreparedGlobeJourney }[]>([]);

  const cancelEntryAndFlyTo = useCallback(() => {
    entryAnimRef.current.active = false;
    flyToRef.current = null;
  }, []);

  const startFlyToCoords = useCallback(
    (lon: number, lat: number, targetZoom?: number) => {
      if (!isValidGeoCoord(lat, lon)) return;
      entryAnimRef.current.active = false;
      userInteractedRef.current = true;
      setGlobeAutoRotate(false);
      const toRot = computeInitialGlobeRotation({ lon, lat });
      const nextZoom = clampZoom(
        targetZoom !== undefined ? Math.max(zoomRef.current, targetZoom) : Math.max(zoomRef.current, 1.48),
        GLOBE_MIN_ZOOM,
        GLOBE_MAX_ZOOM,
      );
      if (reducedMotion || paused) {
        flyToRef.current = null;
        rotationRef.current = toRot;
        zoomRef.current = nextZoom;
        setZoom(nextZoom);
        return;
      }
      flyToRef.current = {
        fromRot: [...rotationRef.current],
        toRot,
        fromZoom: zoomRef.current,
        toZoom: nextZoom,
        startMs: performance.now(),
        durationMs: 950,
      };
    },
    [reducedMotion, paused],
  );

  // Precompute angular distance delay (0..620ms) per country from This Router for the calm radial awakening wave.
  const countryRadialDelayMs = useMemo(() => {
    const map = new Map<string, number>();
    const originPt: [number, number] = [routerOrigin.lon, routerOrigin.lat];
    for (let i = 0; i < countries.length; i++) {
      const c = countries[i]!;
      const [[west, south], [east, north]] = c.bounds;
      const midLon = Number.isFinite(west) && Number.isFinite(east) ? (west + east) * 0.5 : 0;
      const midLat = Number.isFinite(south) && Number.isFinite(north) ? (south + north) * 0.5 : 0;
      const dist = geoDistance(originPt, [midLon, midLat]);
      const delay = Number.isFinite(dist) ? Math.min(620, (dist / Math.PI) * 620) : 240;
      map.set(c.id, delay);
    }
    return map;
  }, [countries, routerOrigin.lon, routerOrigin.lat]);

  // Smooth fly-to whenever the user selects a country (from globe click or LIVE ROUTES ticker).
  useEffect(() => {
    if (lastSelectedCountryRef.current === selectedCountry) return;
    lastSelectedCountryRef.current = selectedCountry;
    if (!selectedCountry) return;
    const stat = geoByCode.get(selectedCountry.toUpperCase());
    if (stat && isValidGeoCoord(stat.latitude, stat.longitude)) {
      startFlyToCoords(stat.longitude, stat.latitude, 1.55);
    }
  }, [selectedCountry, geoByCode, startFlyToCoords]);

  // Smooth fly-to whenever TrafficMapView triggers an explicit focusTarget (Locate button on Top Countries / Nodes).
  useEffect(() => {
    if (!focusTarget || focusTarget.seq === lastFocusSeqRef.current) return;
    lastFocusSeqRef.current = focusTarget.seq;
    startFlyToCoords(focusTarget.lon, focusTarget.lat, focusTarget.zoom ?? 1.65);
  }, [focusTarget, startFlyToCoords]);

  // Pause recentlySeenArcSecRef aging across hidden-tab sleeps so wakeup doesn't re-fire draw-in comets.
  useEffect(() => {
    const nowSec = performance.now() / 1000;
    if (!active) {
      if (hiddenStartSecRef.current === null) {
        hiddenStartSecRef.current = nowSec;
      }
      return;
    }
    if (hiddenStartSecRef.current !== null) {
      const sleepSec = Math.max(0, nowSec - hiddenStartSecRef.current);
      hiddenStartSecRef.current = null;
      if (sleepSec > 0.25) {
        const recent = recentlySeenArcSecRef.current;
        for (const [k, ts] of recent) {
          recent.set(k, ts + sleepSec);
        }
      }
    }
  }, [active]);

  // Eagerly preload & initialize Three.js WebGL2 vector globe renderer; Canvas 2D paints immediately on Frame 0 while pending.
  useLayoutEffect(() => {
    const glCanvas = webglCanvasRef.current;
    if (!glCanvas) return;
    let cancelled = false;
    let instance: GlobeWebGLRenderer | null = null;

    const mountRenderer = (mod: WorldMapWebGLModule) => {
      if (cancelled) return;
      const created = mod.GlobeWebGLRenderer.create(
        glCanvas,
        () => {
          if (cancelled) return;
          webglActiveRef.current = false;
          offscreenKeyRef.current = "";
          renderGlobeFrameRef.current(performance.now());
          setWebglActive(false);
        },
        () => {
          if (cancelled) return;
          webglActiveRef.current = true;
          lastPillarGeomKeyRef.current = "";
          lastRingGeomKeyRef.current = "";
          renderGlobeFrameRef.current(performance.now());
          setWebglActive(true);
        },
      );
      if (!created) return;
      instance = created;
      webglRef.current = created;
      webglActiveRef.current = true;
      // Render the first WebGL2 frame synchronously before showing the WebGL2 canvas so there is zero blank swap frame.
      renderGlobeFrameRef.current(performance.now());
      setWebglActive(true);
    };

    if (globeWebglModuleResolved) {
      mountRenderer(globeWebglModuleResolved);
    } else {
      // Paint instant Frame-0 Canvas 2D globe immediately while the WebGL2 chunk downloads/compiles in parallel.
      renderGlobeFrameRef.current(performance.now());
      void preloadGlobeWebGL()
        .then(mountRenderer)
        .catch(() => {
          // Silently stay on the Canvas 2D fallback if WebGL2 fails to initialize.
        });
    }

    return () => {
      cancelled = true;
      webglActiveRef.current = false;
      setWebglActive(false);
      if (webglRef.current === instance) {
        webglRef.current = null;
      }
      instance?.dispose();
    };
  }, []);

  const dragRef = useRef<{
    pointerId: number;
    button: number;
    startX: number;
    startY: number;
    moved: boolean;
    origRot: [number, number, number];
  } | null>(null);

  // Re-center ONLY when authoritative router coordinates genuinely change (never reset rotation on live SSE ticks!).
  const originCoordKey = `${routerOrigin.available}:${routerOrigin.lon.toFixed(2)},${routerOrigin.lat.toFixed(2)}`;
  const routerOriginRef = useRef(routerOrigin);
  routerOriginRef.current = routerOrigin;
  const appliedOriginKeyRef = useRef(originCoordKey);
  useEffect(() => {
    if (appliedOriginKeyRef.current === originCoordKey) return;
    appliedOriginKeyRef.current = originCoordKey;
    if (userInteractedRef.current) return;
    rotationRef.current = computeInitialGlobeRotation(routerOriginRef.current);
    offscreenKeyRef.current = "";
  }, [originCoordKey]);

  // Validated destination pins sorted by traffic descending (for hit-testing & crisp pinpoints).
  const destPins = useMemo(() => {
    return geo
      .filter(g => isValidGeoCoord(g.latitude, g.longitude))
      .map(stat => {
        const cc = stat.country_code.toUpperCase();
        const metric = stat.upload_bytes + stat.download_bytes + stat.flows * 1024;
        const cluster = countryClusters.get(cc);
        return {
          stat,
          cc,
          lon: stat.longitude,
          lat: stat.latitude,
          radius: computeDestinationPinRadius(metric, maxCountryMetric),
          metric,
          targetCount: cluster?.targetCount ?? 1,
          cluster,
        };
      })
      .sort((a, b) => b.metric - a.metric);
  }, [geo, maxCountryMetric, countryClusters]);

  // City-level pins across all countries that have distinct city coordinates.
  const cityPins = useMemo(() => {
    const list: Array<{ city: CountryCityPoint; stat?: ObserveGeoStat; radius: number }> = [];
    for (const cluster of countryClusters.values()) {
      if (cluster.cityPoints.length === 0) continue;
      const stat = geoByCode.get(cluster.countryCode);
      for (const city of cluster.cityPoints) {
        const metric = city.uploadBytes + city.downloadBytes + city.flows * 1024;
        list.push({
          city,
          stat,
          radius: Math.max(2.1, computeDestinationPinRadius(metric, maxCountryMetric) * 0.85),
        });
      }
    }
    return list;
  }, [countryClusters, geoByCode, maxCountryMetric]);

  const validNodes = useMemo(
    () => nodeLocations.filter(n => isValidGeoCoord(n.location?.latitude, n.location?.longitude)),
    [nodeLocations],
  );

  // Prepare 3D flight journeys: 2-hop proxy arcs stay paired as ONE continuous Local -> Proxy -> Dest journey,
  // with gentle parallel altitude/lateral separation so multiple routes into the same country never collapse.
  const preparedJourneys = useMemo<PreparedGlobeJourney[]>(() => {
    const offsets = assignParallelArcOffsets(visibleArcs);
    const out: PreparedGlobeJourney[] = [];
    for (const arc of visibleArcs) {
      const hasVia = isValidGeoCoord(arc.via_lat, arc.via_lon);
      const weight = Math.log1p(arc.upload_bytes + arc.download_bytes + arc.flows * 512);
      const viaCC = arc.via_country?.toUpperCase();
      const key = trafficArcKey(arc);
      const phaseOffset = stableHashPhase(key);
      const from: [number, number] = [arc.source_lon, arc.source_lat];
      const to: [number, number] = [arc.dest_lon, arc.dest_lat];
      const via: [number, number] | undefined = hasVia ? [arc.via_lon!, arc.via_lat!] : undefined;
      const split = via ? computeJourneySplit(geoDistance(from, via), geoDistance(via, to)) : 1;
      const sep = offsets.get(key);
      const arcOpts =
        sep && sep.slotCount > 1
          ? { altitudeOffset: sep.altitudeOffset, lateralSpreadDeg: sep.lateralSpreadDeg }
          : undefined;

      out.push({
        key,
        leg1: sampleElevatedGlobeArc(from, via ?? to, undefined, via ? undefined : arcOpts),
        leg2: via ? sampleElevatedGlobeArc(via, to, undefined, arcOpts) : undefined,
        split,
        verdict: arc.verdict,
        activeFlows: arc.active_flows,
        flows: arc.flows,
        weight,
        hasUpload: (arc.upload_bytes || 0) > 0,
        hasDownload: (arc.download_bytes || 0) > 0,
        inbound: arc.direction === "inbound",
        peerCountry: trafficArcPeerCountry(arc),
        peerCity: trafficArcPeerCity(arc) || undefined,
        viaCountry: viaCC,
        targetCount: Math.max(arc.target_count ?? 0, arc.top_targets?.length ?? 0, 1),
        topTargets: arc.top_targets ?? [],
        phaseOffset,
      });
    }
    return out;
  }, [visibleArcs]);

  // Keep displayed country & city pins strictly in 1:1 lockstep with visible arcs (Top 24 / Top 60 / All)
  // plus cities of the currently hovered/selected country — ZERO orphan disconnected city dots!
  const activeFocusCCForPins = hoveredCountryCode || selectedCountry;
  const { visibleCityPins, visibleDestPins } = useMemo(
    () => filterPinsForVisibleArcs(visibleArcs, cityPins, destPins, activeFocusCCForPins),
    [visibleArcs, cityPins, destPins, activeFocusCCForPins],
  );

  // Keep atmospheric halo (1.18r) and peak elevated arcs (~1.26r) cleanly inside canvas bounds at zoom = 1.
  const baseRadius = Math.min(width, height) * 0.385;
  const geometry = useMemo(
    () => ({
      width,
      height,
      baseRadius,
      countries,
      geoByCode,
      countryClusters,
      destPins: visibleDestPins,
      cityPins: visibleCityPins,
      validNodes,
      preparedJourneys,
      routerOrigin,
    }),
    [width, height, baseRadius, countries, geoByCode, countryClusters, visibleDestPins, visibleCityPins, validNodes, preparedJourneys, routerOrigin],
  );
  const paintedGeometryRef = useRef({ geometry, rotation: rotationRef.current, zoom });
  const versions = useRef({ geo: 0, arcs: 0 });
  useLayoutEffect(() => {
    versions.current.geo++;
  }, [countryFills, selectedCountry, hoveredCountryCode, isDark]);
  useLayoutEffect(() => {
    versions.current.arcs++;
  }, [preparedJourneys, selectedCountry, isDark, paused, reducedMotion, strokeColors]);

  const drawState = {
    ...geometry,
    geometry,
    countryFills,
    targetCountryIntensities,
    countryRadialDelayMs,
    rippleCountryCodes,
    maxCountryMetric,
    isDark,
    reducedMotion,
    paused,
    compact,
    selectedCountry,
    hoveredCountryCode,
    strokeColors,
    mapColors,
    showRouteTicker,
    isFullscreen,
  };
  const drawStateRef = useRef(drawState);
  useLayoutEffect(() => { drawStateRef.current = drawState; });

  const hitTestGlobe = useCallback(
    (x: number, y: number, preview = false, routeKey?: string | null): MapHover | null => {
      const { width, height, baseRadius, routerOrigin, validNodes, cityPins, destPins, countries, geoByCode, countryClusters } =
        drawStateRef.current.geometry;
      const cx = width / 2;
      const cy = height / 2;
      const radius = baseRadius * zoomRef.current;
      const scale = globeSymbolScale(radius);
      const rot = rotationRef.current;
      const anchorR = webglActiveRef.current ? SURFACE_ANCHOR_RADIUS : 1;

      const originP3 = projectGlobePoint3D(routerOrigin.lon, routerOrigin.lat, anchorR, rot, cx, cy, radius);
      const label = routerLabelBounds.current;
      if (preview && label && x >= label.left && x <= label.right && y >= label.top && y <= label.bottom) {
        return { kind: "origin", x, y };
      }
      if (routerOrigin.available && originP3.visible && Math.hypot(originP3.x - x, originP3.y - y) <= Math.max(13, 5.2 * scale + 7)) {
        return { kind: "origin", x, y };
      }

      for (const node of validNodes) {
        const p3 = projectGlobePoint3D(
          node.location.longitude!,
          node.location.latitude!,
          anchorR,
          rot,
          cx,
          cy,
          radius,
        );
        if (p3.visible && Math.hypot(p3.x - x, p3.y - y) <= Math.max(10, 6 * scale + 4)) {
          return { kind: "node", node, x, y };
        }
      }

      // Check distinct city pins first so city-level markers show city details on hover.
      for (const cp of cityPins) {
        const p3 = projectGlobePoint3D(cp.city.lon, cp.city.lat, anchorR, rot, cx, cy, radius);
        if (p3.visible && Math.hypot(p3.x - x, p3.y - y) <= Math.max(8, cp.radius * scale + 4)) {
          return {
            kind: "country",
            countryCode: cp.city.countryCode,
            countryName: cp.city.countryName,
            stat: cp.stat,
            city: cp.city,
            cluster: countryClusters.get(cp.city.countryCode),
            x,
            y,
          };
        }
      }

      for (const pin of destPins) {
        const p3 = projectGlobePoint3D(pin.lon, pin.lat, anchorR, rot, cx, cy, radius);
        if (p3.visible && Math.hypot(p3.x - x, p3.y - y) <= Math.max(8, pin.radius * scale + 4)) {
          return {
            kind: "country",
            countryCode: pin.cc,
            countryName: pin.stat.country_name || pin.cc,
            stat: pin.stat,
            cluster: pin.cluster,
            x,
            y,
          };
        }
      }

      if (preview) {
        const leg = drawnLegs.current.findLast(leg =>
          (routeKey === undefined || leg.route.key === routeKey) && hitsGlobeArc(leg.points, x, y, Math.max(4, 4 * scale)),
        );
        if (leg) return { kind: "route", route: leg.route, x, y };
      }
      if (Math.hypot(x - cx, y - cy) > radius) return null;
      const proj = geoOrthographic()
        .translate([cx, cy])
        .scale(radius)
        .clipAngle(90)
        .rotate(rot);
      const lonLat = proj.invert?.([x, y]);
      if (!lonLat || !Number.isFinite(lonLat[0]) || !Number.isFinite(lonLat[1])) return null;

      const country = findCountryAtLonLat(countries, lonLat[0], lonLat[1]);
      if (!country) return null;
      const cc = country.alpha2 || undefined;
      const stat = cc ? geoByCode.get(cc) : undefined;
      return {
        kind: "country",
        countryCode: cc,
        countryName: stat?.country_name || country.name,
        stat,
        cluster: cc ? countryClusters.get(cc) : undefined,
        x,
        y,
      };
    },
    [],
  );

  const updateGlobeHover = useCallback((next: MapHover | null) => {
    if (next) entryAnimRef.current.active = false;
    const previous = hoverRef.current;
    if (next === previous || (next && previous &&
      next.kind === previous.kind && next.x === previous.x && next.y === previous.y &&
      next.countryCode === previous.countryCode && next.countryName === previous.countryName &&
      next.stat === previous.stat && next.city === previous.city && next.cluster === previous.cluster &&
      next.node === previous.node && next.route === previous.route)) return;
    hoverRef.current = next;
    setHover(next);
    if (next?.countryCode !== previous?.countryCode) onHoverCountryChange(next?.countryCode ?? null);
  }, [onHoverCountryChange]);

  const renderGlobeFrame = useCallback((nowMs: number) => {
    const canvas = canvasRef.current;
    const state = drawStateRef.current;
    if (!canvas || state.width <= 0 || state.height <= 0) return;

    const dpr = pixelRatio;
    const targetW = Math.round(state.width * dpr);
    const targetH = Math.round(state.height * dpr);
    if (canvas.width !== targetW || canvas.height !== targetH) {
      canvas.width = targetW;
      canvas.height = targetH;
      offscreenKeyRef.current = "";
    }
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const staticMode = state.reducedMotion || state.paused;
    const sec = nowMs / 1000;
    const prevMs = lastFrameMsRef.current;
    const frameDt = prevMs === null ? 0.016 : Math.max(0, Math.min((nowMs - prevMs) / 1000, 0.05));
    lastFrameMsRef.current = nowMs;

    // Calm, majestic opening choreography (~1.95s): unhurried zoom-in (0.84->1.00), 22 deg spin-in,
    // rim/graticule sweep, slow radial continent awakening, and router lock-on shockwave
    // (cancelled immediately on any user hover/drag/wheel/click/key/reset/fly-to).
    let introProgress = 1;
    let entryZoomMul = 1;
    let entryElapsedMs = 3000;
    const entry = entryAnimRef.current;
    if (entry.active && !staticMode && !hoverRef.current && !dragRef.current && !flyToRef.current) {
      if (entry.startMs === null) entry.startMs = nowMs;
      entryElapsedMs = Math.max(0, nowMs - entry.startMs);
      if (entryElapsedMs >= 1950) {
        entry.active = false;
        entry.lastAppliedLonOffset = 0;
      } else {
        const easeOutQuart = (t: number) => 1 - Math.pow(1 - t, 4);
        introProgress = easeOutCubic(Math.min(1, entryElapsedMs / 900));
        entryZoomMul = 0.84 + 0.16 * easeOutQuart(Math.min(1, entryElapsedMs / 1650));
        const targetOffset = 22 * (1 - easeOutQuart(Math.min(1, entryElapsedMs / 1750)));
        const deltaOffset = targetOffset - entry.lastAppliedLonOffset;
        if (Math.abs(deltaOffset) > 1e-4) {
          const [lon, lat, roll] = rotationRef.current;
          rotationRef.current = [normalizeLon(lon + deltaOffset), lat, roll];
          entry.lastAppliedLonOffset = targetOffset;
        }
        if (!entry.routerRingFired && entryElapsedMs >= 280 && state.routerOrigin.available) {
          entry.routerRingFired = true;
          landingShockwavesRef.current.push({
            lon: state.routerOrigin.lon,
            lat: state.routerOrigin.lat,
            color: state.strokeColors.originColor,
            bornSec: sec,
          });
          shockwaveVersionRef.current += 1;
        }
      }
    } else if (entry.active && (staticMode || hoverRef.current || dragRef.current || flyToRef.current)) {
      entry.active = false;
      entry.lastAppliedLonOffset = 0;
    }

    // Smooth spherical camera fly-to (950ms cubic-out) when locating or selecting a country/node.
    const fly = flyToRef.current;
    if (fly && !staticMode) {
      const t = Math.max(0, Math.min(1, (nowMs - fly.startMs) / fly.durationMs));
      const e = easeOutCubic(t);
      const dLon = normalizeLon(fly.toRot[0] - fly.fromRot[0]);
      const nextLon = normalizeLon(fly.fromRot[0] + dLon * e);
      const nextLat = clampGlobeLat(fly.fromRot[1] + (fly.toRot[1] - fly.fromRot[1]) * e);
      rotationRef.current = [nextLon, nextLat, 0];
      const nextZoom = clampZoom(fly.fromZoom + (fly.toZoom - fly.fromZoom) * e, GLOBE_MIN_ZOOM, GLOBE_MAX_ZOOM);
      zoomRef.current = nextZoom;
      if (t >= 1) {
        flyToRef.current = null;
        setZoom(fly.toZoom);
      }
    }

    const cx = state.width / 2;
    const cy = state.height / 2;
    const curZoom = zoomRef.current * entryZoomMul;
    const radius = state.baseRadius * curZoom;
    const symbolScale = globeSymbolScale(radius);
    const rot = rotationRef.current;

    const gl = webglRef.current;
    const useWebGL = Boolean(gl && !gl.isContextLost());

    // 1a. Unmistakable smooth per-country choropleth color exponential damping (tau = 1.15s) + calm radial awakening wave.
    // On WebGL2 vector globe, updating the 1 KB 256x1 DataTexture takes ~0.005ms every RAF frame (zero snap!).
    const dispIntensities = displayedIntensityRef.current;
    const animFills = animatedFillsRef.current;
    let effectiveFills: ReadonlyMap<string, string> = state.countryFills;
    let effectiveIntensities: ReadonlyMap<string, number> = state.targetCountryIntensities;
    if (!staticMode) {
      const hasGeoNow = state.targetCountryIntensities.size > 0;
      if (!initializedIntensityRef.current) {
        dispIntensities.clear();
        for (const [id, val] of state.targetCountryIntensities) {
          dispIntensities.set(id, entry.active || !state.compact ? 0 : val);
        }
        initializedIntensityRef.current = true;
        if (hasGeoNow) hadNonEmptyGeoRef.current = true;
      } else if (hasGeoNow && !hadNonEmptyGeoRef.current) {
        // First real stats batch arrived after mount: start from 0 so regions visibly illuminate instead of snapping.
        hadNonEmptyGeoRef.current = true;
        if (!state.compact) {
          dispIntensities.clear();
        }
      }
      const damp = 1 - Math.exp(-frameDt / COUNTRY_COLOR_DAMP_TAU_SEC);
      let anyIntensityMoving = false;
      for (let i = 0; i < state.countries.length; i++) {
        const id = state.countries[i]!.id;
        let target = state.targetCountryIntensities.get(id) ?? 0;
        if (entry.active && target > 0) {
          const delay = state.countryRadialDelayMs.get(id) ?? 220;
          const wave = easeOutCubic(Math.max(0, Math.min(1, (entryElapsedMs - 160 - delay) / 850)));
          target *= wave;
        }
        const cur = dispIntensities.get(id) ?? 0;
        const diff = target - cur;
        if (Math.abs(diff) > 0.002) {
          dispIntensities.set(id, cur + diff * damp);
          anyIntensityMoving = true;
        } else if (cur !== target) {
          dispIntensities.set(id, target);
          anyIntensityMoving = true;
        }
      }
      if (anyIntensityMoving || entry.active) {
        const bakeIntervalMs = useWebGL ? 0 : 200;
        if (nowMs - lastColorBakeMsRef.current >= bakeIntervalMs || animFills.size === 0) {
          for (let i = 0; i < state.countries.length; i++) {
            const id = state.countries[i]!.id;
            const val = dispIntensities.get(id) ?? 0;
            animFills.set(id, interpolateChoroplethColor(val, state.mapColors.scale, state.mapColors.area));
          }
          colorBakeVersionRef.current += 1;
          lastColorBakeMsRef.current = nowMs;
        }
        effectiveFills = animFills;
        effectiveIntensities = dispIntensities;
      } else if (animFills.size > 0) {
        animFills.clear();
        colorBakeVersionRef.current += 1;
      }
    } else {
      initializedIntensityRef.current = false;
      hadNonEmptyGeoRef.current = false;
      animFills.clear();
    }

    const baseGeoKey = `${versions.current.geo}:${colorBakeVersionRef.current}:${state.isDark ? 1 : 0}`;

    if (useWebGL && gl) {
      // Sync 1 KB 256x1 country state DataTexture (0.005ms, razor-sharp 3D vector countries & coastlines!).
      gl.syncCountryState({
        cacheKey: baseGeoKey,
        countries: state.countries,
        countryFills: effectiveFills,
        countryIntensities: effectiveIntensities,
        areaColor: state.mapColors.area,
        selectedCountry: state.selectedCountry,
        hoveredCountryCode: state.hoveredCountryCode,
        isDark: state.isDark,
      });

      // Clear the transparent 2D HUD overlay canvas.
      ctx.save();
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, targetW, targetH);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    } else {
      // Canvas 2D fallback: render or reuse cached base globe (atmosphere + ocean sphere + graticule + countries).
      const cacheKey = `${targetW}x${targetH}:${rot[0].toFixed(2)},${rot[1].toFixed(2)}:${curZoom.toFixed(3)}:${baseGeoKey}`;
      if (typeof document !== "undefined") {
        if (!offscreenRef.current) {
          offscreenRef.current = document.createElement("canvas");
        }
        const off = offscreenRef.current;
        if (off.width !== targetW || off.height !== targetH) {
          off.width = targetW;
          off.height = targetH;
          offscreenKeyRef.current = "";
        }
        if (offscreenKeyRef.current !== cacheKey) {
          const octx = off.getContext("2d");
          if (octx) {
            paintGlobeBase(octx, state, effectiveFills, state.mapColors.area, state.strokeColors.originColor, rot, radius, dpr);
            offscreenKeyRef.current = cacheKey;
          }
        }
      }

      ctx.save();
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, targetW, targetH);
      if (offscreenRef.current && offscreenKeyRef.current === cacheKey) {
        ctx.drawImage(offscreenRef.current, 0, 0);
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    const activeFocusCC = state.hoveredCountryCode || state.selectedCountry;
    const anchorR = useWebGL ? SURFACE_ANCHOR_RADIUS : 1;

    // Smoothly damped per-country focus visibility multiplier (tau = 260ms, instant in staticMode)
    // so hovering/inspecting a region gracefully dissolves & restores unselected markers, spires, rings & labels.
    const countryFocusMap = countryFocusAlphaRef.current;
    const focusStepDt = staticMode ? 0 : frameDt;
    const currentPinCCs = currentPinCCsRef.current;
    currentPinCCs.clear();
    for (let i = 0; i < state.cityPins.length; i++) currentPinCCs.add(state.cityPins[i]!.city.countryCode);
    for (let i = 0; i < state.destPins.length; i++) currentPinCCs.add(state.destPins[i]!.cc);

    // Track pins that just disappeared (e.g. scoped country filter arrived) so they fade out smoothly over ~450ms.
    const exitingCities = exitingCityPinsRef.current;
    const exitingDests = exitingDestPinsRef.current;
    const curCityKeys = curCityKeysRef.current;
    curCityKeys.clear();
    let pinTopologyChanged = false;
    for (let i = 0; i < state.cityPins.length; i++) {
      const cp = state.cityPins[i]!;
      curCityKeys.add(cp.city.key);
      if (exitingCities.delete(cp.city.key)) pinTopologyChanged = true;
    }
    if (!staticMode) {
      for (const [k, prevCp] of prevCityPinsMapRef.current) {
        if (!curCityKeys.has(k) && !exitingCities.has(k)) {
          const startAlpha = markerFocusAlphaRef.current.get(`city:${k}`) ?? 1;
          if (startAlpha > 0.03) {
            exitingCities.set(k, { cp: prevCp, alpha: startAlpha });
            pinTopologyChanged = true;
          }
        }
      }
      for (const [k, item] of exitingCities) {
        item.alpha = Math.max(0, item.alpha - frameDt / ARC_ENTER_FADE_SEC);
        if (item.alpha <= 0.01) {
          exitingCities.delete(k);
          pinTopologyChanged = true;
        }
      }
    } else if (exitingCities.size > 0) {
      exitingCities.clear();
      pinTopologyChanged = true;
    }
    prevCityPinsMapRef.current.clear();
    for (let i = 0; i < state.cityPins.length; i++) {
      const cp = state.cityPins[i]!;
      prevCityPinsMapRef.current.set(cp.city.key, cp);
    }

    const curDestCCs = curDestCCsRef.current;
    curDestCCs.clear();
    for (let i = 0; i < state.destPins.length; i++) {
      const pin = state.destPins[i]!;
      curDestCCs.add(pin.cc);
      if (exitingDests.delete(pin.cc)) pinTopologyChanged = true;
    }
    if (!staticMode) {
      for (const [cc, prevPin] of prevDestPinsMapRef.current) {
        if (!curDestCCs.has(cc) && !exitingDests.has(cc)) {
          const startAlpha = markerFocusAlphaRef.current.get(`cc:${cc}`) ?? 1;
          if (startAlpha > 0.03) {
            exitingDests.set(cc, { pin: prevPin, alpha: startAlpha });
            pinTopologyChanged = true;
          }
        }
      }
      for (const [cc, item] of exitingDests) {
        item.alpha = Math.max(0, item.alpha - frameDt / ARC_ENTER_FADE_SEC);
        if (item.alpha <= 0.01) {
          exitingDests.delete(cc);
          pinTopologyChanged = true;
        }
      }
    } else if (exitingDests.size > 0) {
      exitingDests.clear();
      pinTopologyChanged = true;
    }
    prevDestPinsMapRef.current.clear();
    for (let i = 0; i < state.destPins.length; i++) {
      const pin = state.destPins[i]!;
      prevDestPinsMapRef.current.set(pin.cc, pin);
    }
    if (pinTopologyChanged) {
      pinTopologyVersionRef.current += 1;
    }

    for (let i = 0; i < state.countries.length; i++) {
      const cc = state.countries[i]!.alpha2?.toUpperCase();
      if (!cc) continue;
      let target = !activeFocusCC || cc === activeFocusCC ? 1 : 0.18;
      if (!currentPinCCs.has(cc)) {
        const exDest = exitingDests.get(cc);
        let exCityMax = 0;
        for (const item of exitingCities.values()) {
          if (item.cp.city.countryCode === cc && item.alpha > exCityMax) exCityMax = item.alpha;
        }
        if (exDest || exCityMax > 0) {
          target = Math.max(exDest?.alpha ?? 0, exCityMax);
        }
      }
      const prev = countryFocusMap.get(cc) ?? target;
      const next = stepDampedAlpha(prev, target, focusStepDt, FOCUS_DAMP_TAU_SEC);
      countryFocusMap.set(cc, next);
    }

    // 2. Destination pinpoints, multi-target cluster rings, city pins, beacon arrival bloom & zoomed-in micro-dots.
    const beaconBirths = beaconBirthRef.current;
    pruneStaleBeaconBirths(beaconBirths, nowMs, 5_000, 256);
    const isInitialBeacons = !seenInitialBeaconsRef.current;
    if (state.destPins.length > 0 || state.cityPins.length > 0) {
      seenInitialBeaconsRef.current = true;
    }
    const beaconBloom = (key: string): { scaleMul: number; arrivalRipple: number } => {
      if (staticMode) return { scaleMul: 1, arrivalRipple: 0 };
      let born = beaconBirths.get(key);
      if (born === undefined) {
        born = isInitialBeacons ? nowMs - 1000 : nowMs;
        beaconBirths.set(key, born);
      }
      const ageSec = Math.max(0, (nowMs - born) / 1000);
      if (ageSec >= 0.65) return { scaleMul: 1, arrivalRipple: 0 };
      const bloomT = easeOutCubic(Math.min(1, ageSec / 0.45));
      return { scaleMul: 0.28 + 0.72 * bloomT, arrivalRipple: 1 - ageSec / 0.65 };
    };

    // 2. Visible-arc-locked destination & city beacon layer (1:1 with Top 24/Top 60/All arcs; de-cluttered within < 9px).
    const countriesWithCities = countriesWithCitiesRef.current;
    countriesWithCities.clear();
    for (let i = 0; i < state.cityPins.length; i++) {
      countriesWithCities.add(state.cityPins[i]!.city.countryCode);
    }

    const labelCandidates: LabelCandidate[] = [];
    const labelAlphaByKey = labelAlphaByKeyRef.current;
    labelAlphaByKey.clear();
    const labelFontPx = Math.max(9.5, Math.min(11.5, 10.2 * Math.min(1.12, symbolScale)));
    const labelFontPxKey = labelFontPx.toFixed(1);
    const textWidthCache = textWidthCacheRef.current;
    const markerFocusMap = markerFocusAlphaRef.current;

    for (let i = 0; i < state.destPins.length; i++) {
      const pin = state.destPins[i]!;
      if (countriesWithCities.has(pin.cc)) continue;
      const isFocused = !activeFocusCC || activeFocusCC === pin.cc;
      const isExplicitCountryFocus = pin.cc === state.hoveredCountryCode || pin.cc === state.selectedCountry;
      const mkKey = `cc:${pin.cc}`;
      const pinFocusAlpha = stepDampedAlpha(
        markerFocusMap.get(mkKey) ?? (isFocused ? 1 : 0.2),
        isFocused ? 1 : 0.2,
        focusStepDt,
        FOCUS_DAMP_TAU_SEC,
      );
      markerFocusMap.set(mkKey, pinFocusAlpha);
      const p3 = projectGlobePoint3D(pin.lon, pin.lat, anchorR, rot, cx, cy, radius);
      if (!p3.visible) continue;
      const { scaleMul, arrivalRipple } = beaconBloom(mkKey);
      const isProminent = i < 18 || isExplicitCountryFocus;
      const withRipple = state.rippleCountryCodes.has(pin.cc) || isExplicitCountryFocus;
      drawDestinationPin(
        ctx,
        p3.x,
        p3.y,
        pin.radius,
        state.mapColors.bubble,
        state.isDark,
        p3.alpha * pinFocusAlpha,
        true,
        isProminent,
        withRipple && pinFocusAlpha > 0.45,
        staticMode,
        sec,
        stableHashPhase(pin.cc),
        symbolScale * scaleMul,
        pin.targetCount,
      );
      if (arrivalRipple > 0.02 && isFocused) {
        ctx.save();
        ctx.strokeStyle = state.strokeColors.originColor;
        ctx.lineWidth = 1.1 * symbolScale;
        ctx.globalAlpha = arrivalRipple * 0.55 * p3.alpha * pinFocusAlpha;
        ctx.beginPath();
        ctx.arc(p3.x, p3.y, (pin.radius + (1 - arrivalRipple) * 12) * symbolScale, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }
    }
    for (const { pin, alpha: exAlpha } of exitingDests.values()) {
      if (countriesWithCities.has(pin.cc) || exAlpha <= 0.015) continue;
      const p3 = projectGlobePoint3D(pin.lon, pin.lat, anchorR, rot, cx, cy, radius);
      if (!p3.visible) continue;
      drawDestinationPin(
        ctx,
        p3.x,
        p3.y,
        pin.radius,
        state.mapColors.bubble,
        state.isDark,
        p3.alpha * exAlpha,
        true,
        false,
        false,
        staticMode,
        sec,
        stableHashPhase(pin.cc),
        symbolScale,
        pin.targetCount,
      );
    }

    // Project visible-arc city beacons and de-clutter dots closer than 9px (preserving highest-traffic & hovered cities).
    const projectedCityBeacons: Array<{
      cp: (typeof state.cityPins)[number];
      x: number;
      y: number;
      alpha: number;
      focusAlpha: number;
      isFocused: boolean;
      isExplicit: boolean;
      isExitingPin: boolean;
      metric: number;
      priority: number;
      alwaysKeep: boolean;
      index: number;
    }> = [];
    for (let i = 0; i < state.cityPins.length; i++) {
      const cp = state.cityPins[i]!;
      const isFocused = !activeFocusCC || activeFocusCC === cp.city.countryCode;
      const mkKey = `city:${cp.city.key}`;
      const pinFocusAlpha = stepDampedAlpha(
        markerFocusMap.get(mkKey) ?? (isFocused ? 1 : 0.0),
        isFocused ? 1 : 0.0,
        focusStepDt,
        FOCUS_DAMP_TAU_SEC,
      );
      markerFocusMap.set(mkKey, pinFocusAlpha);
      const p3 = projectGlobePoint3D(cp.city.lon, cp.city.lat, anchorR, rot, cx, cy, radius);
      if (!p3.visible) continue;
      const isExplicit = cp.city.countryCode === state.hoveredCountryCode || cp.city.countryCode === state.selectedCountry;
      const metric = cp.city.uploadBytes + cp.city.downloadBytes + cp.city.flows * 1024;
      const priority =
        (isExplicit ? 10_000 : 0) +
        (cp.city.activeFlows > 0 ? 2_000 + cp.city.activeFlows * 4 : 100) +
        Math.log1p(metric) * 10;
      projectedCityBeacons.push({
        cp,
        x: p3.x,
        y: p3.y,
        alpha: p3.alpha,
        focusAlpha: pinFocusAlpha,
        isFocused,
        isExplicit,
        isExitingPin: false,
        metric,
        priority,
        alwaysKeep: isExplicit && hoverRef.current?.city?.key === cp.city.key,
        index: i,
      });
    }
    for (const { cp, alpha: exAlpha } of exitingCities.values()) {
      if (exAlpha <= 0.015) continue;
      const p3 = projectGlobePoint3D(cp.city.lon, cp.city.lat, anchorR, rot, cx, cy, radius);
      if (!p3.visible) continue;
      projectedCityBeacons.push({
        cp,
        x: p3.x,
        y: p3.y,
        alpha: p3.alpha,
        focusAlpha: exAlpha,
        isFocused: false,
        isExplicit: false,
        isExitingPin: true,
        metric: 0,
        priority: 10,
        alwaysKeep: false,
        index: 999,
      });
    }

    const keptCityBeacons = declutterScreenPoints(projectedCityBeacons, 9);
    const cityLabelFont = `500 ${labelFontPxKey}px system-ui, -apple-system, sans-serif`;
    ctx.save();
    ctx.font = cityLabelFont;
    for (let i = 0; i < keptCityBeacons.length; i++) {
      const item = keptCityBeacons[i]!;
      const { cp, x, y, alpha, focusAlpha, isFocused, isExplicit, isExitingPin, priority, alwaysKeep } = item;
      const { scaleMul, arrivalRipple } = isExitingPin ? { scaleMul: 1, arrivalRipple: 0 } : beaconBloom(`city:${cp.city.key}`);
      const dotVis = isExitingPin ? focusAlpha : 0.22 + 0.78 * focusAlpha;
      drawDestinationPin(
        ctx,
        x,
        y,
        cp.radius,
        state.mapColors.bubble,
        state.isDark,
        alpha * dotVis,
        true,
        !isExitingPin,
        !isExitingPin && focusAlpha > 0.45 && cp.city.activeFlows > 0 && (isExplicit || i < 4),
        staticMode,
        sec,
        stableHashPhase(cp.city.key),
        symbolScale * scaleMul,
        cp.city.targetCount,
      );
      if (arrivalRipple > 0.02 && isFocused) {
        ctx.save();
        ctx.strokeStyle = state.strokeColors.originColor;
        ctx.lineWidth = 1.05 * symbolScale;
        ctx.globalAlpha = arrivalRipple * 0.55 * alpha * dotVis;
        ctx.beginPath();
        ctx.arc(x, y, (cp.radius + (1 - arrivalRipple) * 11) * symbolScale, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }
      // Queue real city names (NEVER raw coordinate strings!) for collision-free label placement on top of arcs,
      // fading smoothly via focusAlpha during inspect/un-inspect transitions.
      if ((isExplicit || curZoom >= 1.35 || i < 8) && focusAlpha > 0.04 && !isRawCoordinateLabel(cp.city.city)) {
        const text = cp.city.city.trim();
        const key = `city:${cp.city.key}`;
        labelAlphaByKey.set(key, focusAlpha);
        labelCandidates.push({
          key,
          text,
          anchorX: x,
          anchorY: y,
          width: measureCachedTextWidth(t => ctx.measureText(t).width, cityLabelFont, text, textWidthCache),
          height: labelFontPx + 2,
          priority: priority * (0.25 + 0.75 * focusAlpha),
          alwaysKeep,
        });
      }
    }
    ctx.restore();

    // 3. True 3D Elevated Great-Circle Flight Arcs + Calm Staggered Draw-In + 20s Grace Cooldown + Seamless Multi-Hop Streams.
    const lifecycleMap = arcLifecycleRef.current;
    const recentSeenMap = recentlySeenArcSecRef.current;
    const incomingKeys = incomingKeysRef.current;
    incomingKeys.clear();
    const newlyArrivingKeys: string[] = [];
    const isInitialBatch = !seenInitialArcsRef.current;
    if (state.preparedJourneys.length > 0) {
      seenInitialArcsRef.current = true;
    }

    for (let i = 0; i < state.preparedJourneys.length; i++) {
      const key = state.preparedJourneys[i]!.key;
      incomingKeys.add(key);
      if (!lifecycleMap.has(key)) {
        newlyArrivingKeys.push(key);
      }
    }

    const arrivalSchedule =
      newlyArrivingKeys.length > 0
        ? scheduleArcArrivalStagger(
            newlyArrivingKeys,
            recentSeenMap,
            sec,
            ARC_RECENT_SEEN_COOLDOWN_SEC,
            isInitialBatch ? 0.08 : 0.13,
            1.8,
          )
        : null;

    let topologyChanged = false;
    for (let i = 0; i < state.preparedJourneys.length; i++) {
      const journey = state.preparedJourneys[i]!;
      const existing = lifecycleMap.get(journey.key);
      const hasTwoHops = Boolean(journey.leg2 && journey.leg2.length >= 2);
      const initSpeed = hasTwoHops ? CALM_WORLD_ARC_SPEED * 0.82 : CALM_WORLD_ARC_SPEED * 1.02;
      if (!existing) {
        const sched = arrivalSchedule?.get(journey.key);
        const instant = staticMode || (isInitialBatch && state.compact);
        const skipDrawIn = instant || Boolean(sched?.skipDrawIn);
        const staggerSec = skipDrawIn ? 0 : (sched?.delaySec ?? 0);
        lifecycleMap.set(journey.key, {
          journey,
          bornSec: skipDrawIn
            ? sec - ARC_FLIGHT_DURATION_SEC - journey.phaseOffset / Math.max(0.05, initSpeed)
            : staggerSec > 0
              ? null
              : sec - 0.016,
          delayRemainingSec: staggerSec,
          enterAlpha: instant ? 1 : skipDrawIn ? 0.02 : 1,
          exitAlpha: 1,
          landingFired: skipDrawIn,
          state: skipDrawIn ? "active" : "entering",
        });
        topologyChanged = true;
      } else {
        existing.journey = journey;
        if (existing.state === "exiting") {
          // Gracefully resume an exiting route right in place without re-firing a fast draw-in rocket!
          existing.state = "active";
          existing.delayRemainingSec = 0;
          existing.landingFired = true;
          if (existing.bornSec === null) {
            existing.bornSec = sec - ARC_FLIGHT_DURATION_SEC - journey.phaseOffset / Math.max(0.05, initSpeed);
          }
        }
      }
      recentSeenMap.set(journey.key, sec);
    }

    if (recentSeenMap.size > 256) {
      for (const [k, ts] of recentSeenMap) {
        if (sec - ts > 60) recentSeenMap.delete(k);
      }
    }

    const renderEntries: Array<{
      journey: PreparedGlobeJourney;
      bornSec: number | null;
      visibilityAlpha: number;
      isExiting: boolean;
      waiting: boolean;
    }> = [];

    for (const [key, entryItem] of lifecycleMap) {
      let waiting = false;
      if (!incomingKeys.has(key)) {
        if (staticMode) {
          lifecycleMap.delete(key);
          topologyChanged = true;
          continue;
        }
        entryItem.state = "exiting";
        entryItem.exitAlpha = Math.max(0, entryItem.exitAlpha - frameDt / 0.55);
        if (entryItem.exitAlpha <= 0.01) {
          lifecycleMap.delete(key);
          topologyChanged = true;
          continue;
        }
      } else if (entryItem.state === "entering") {
        if (staticMode) {
          entryItem.bornSec = sec - ARC_FLIGHT_DURATION_SEC;
          entryItem.delayRemainingSec = 0;
          entryItem.enterAlpha = 1;
          entryItem.exitAlpha = 1;
          entryItem.landingFired = true;
          entryItem.state = "active";
        } else if (entryItem.delayRemainingSec > 0) {
          entryItem.delayRemainingSec = Math.max(0, entryItem.delayRemainingSec - frameDt);
          if (entryItem.delayRemainingSec <= 0) {
            entryItem.bornSec = sec - 0.016;
          } else {
            waiting = true;
          }
        } else {
          if (entryItem.bornSec === null) entryItem.bornSec = sec - 0.016;
          const elapsed = sec - entryItem.bornSec;
          if (elapsed >= ARC_FLIGHT_DURATION_SEC) {
            entryItem.state = "active";
            if (!entryItem.landingFired) {
              entryItem.landingFired = true;
              const endSamples = entryItem.journey.leg2 ?? entryItem.journey.leg1;
              const landingPt = endSamples[endSamples.length - 1];
              if (landingPt && landingShockwavesRef.current.length < 16) {
                landingShockwavesRef.current.push({
                  lon: landingPt[0],
                  lat: landingPt[1],
                  color: pickArcColor(entryItem.journey.verdict, 2, state.strokeColors),
                  bornSec: sec,
                });
                shockwaveVersionRef.current += 1;
              }
            }
          }
        }
      } else {
        // Active route: smoothly bloom enterAlpha / resumed exitAlpha back to 1.0 over ~450ms.
        entryItem.enterAlpha = staticMode ? 1 : Math.min(1, entryItem.enterAlpha + frameDt / ARC_ENTER_FADE_SEC);
        entryItem.exitAlpha = staticMode ? 1 : Math.min(1, entryItem.exitAlpha + frameDt / ARC_ENTER_FADE_SEC);
      }
      renderEntries.push({
        journey: entryItem.journey,
        bornSec: entryItem.bornSec,
        visibilityAlpha: entryItem.exitAlpha * entryItem.enterAlpha,
        isExiting: entryItem.state === "exiting",
        waiting,
      });
    }
    if (topologyChanged) {
      arcTopologyVersionRef.current += 1;
    }

    // Keep the sky serene: O(N) top-3 primary artery scan (zero filter/sort allocations at 120Hz).
    const topArrowRouteKeys = topArrowKeysRef.current;
    topArrowRouteKeys.clear();
    let t0k = "", t0a = -1, t0w = -1;
    let t1k = "", t1a = -1, t1w = -1;
    let t2k = "", t2a = -1, t2w = -1;
    for (let k = 0; k < renderEntries.length; k++) {
      const e = renderEntries[k]!;
      if (e.isExiting || e.waiting || e.journey.verdict === "block") continue;
      const af = e.journey.activeFlows;
      const wt = e.journey.weight;
      if (af > t0a || (af === t0a && wt > t0w)) {
        t2k = t1k; t2a = t1a; t2w = t1w;
        t1k = t0k; t1a = t0a; t1w = t0w;
        t0k = e.journey.key; t0a = af; t0w = wt;
      } else if (af > t1a || (af === t1a && wt > t1w)) {
        t2k = t1k; t2a = t1a; t2w = t1w;
        t1k = e.journey.key; t1a = af; t1w = wt;
      } else if (af > t2a || (af === t2a && wt > t2w)) {
        t2k = e.journey.key; t2a = af; t2w = wt;
      }
    }
    if (t0k) topArrowRouteKeys.add(t0k);
    if (t1k) topArrowRouteKeys.add(t1k);
    if (t2k) topArrowRouteKeys.add(t2k);
    const hoveredRouteKey = hoverRef.current?.kind === "route" ? hoverRef.current.route?.key ?? null : null;

    // Smooth continuous density scale (damped over time — eliminates step cliffs at 32/55 legs).
    let totalLegs = 0;
    for (let k = 0; k < renderEntries.length; k++) {
      totalLegs += renderEntries[k]!.journey.leg2 ? 2 : 1;
    }
    const targetDenseScale = computeContinuousDenseScale(totalLegs);
    if (staticMode) {
      denseScaleRef.current = targetDenseScale;
    } else {
      const denseDamp = 1 - Math.exp(-frameDt / 0.65);
      denseScaleRef.current += (targetDenseScale - denseScaleRef.current) * denseDamp;
    }
    const denseScale = denseScaleRef.current;

    drawnLegs.current.length = 0;
    const placedGlobeArrows: Array<{ x: number; y: number }> = [];
    const globeArrowClearance = (x: number, y: number, minDist: number): boolean => {
      if (minDist <= 0) return true;
      const minSq = minDist * minDist;
      for (let a = 0; a < placedGlobeArrows.length; a++) {
        const prev = placedGlobeArrows[a]!;
        const dx = prev.x - x;
        const dy = prev.y - y;
        if (dx * dx + dy * dy < minSq) return false;
      }
      return true;
    };
    const globeUploadArrowColor = state.isDark ? "#c084fc" : state.strokeColors.hop1Color;
    const globeArrowOutline = state.isDark ? "rgba(11, 17, 28, 0.82)" : "#ffffff";

    const activityMap = journeyActivityAlphaRef.current;
    const seenJourneyKeys = seenJourneyKeysRef.current;
    seenJourneyKeys.clear();
    const lerpStep = frameDt / ARC_ACTIVITY_LERP_SEC;

    const projArcCache = projectedArcCacheRef.current;
    const rot0 = rot[0];
    const rot1 = rot[1];
    const rot2 = rot[2] || 0;
    const projectArcCached = (samples: readonly [number, number, number][]): GlobeArcPoint3D[] => {
      let cached = projArcCache.get(samples);
      if (cached) {
        if (
          cached.rot0 === rot0 &&
          cached.rot1 === rot1 &&
          cached.rot2 === rot2 &&
          cached.cx === cx &&
          cached.cy === cy &&
          cached.radius === radius
        ) {
          return cached.buf;
        }
        projectGlobeArcInto(samples, rot, cx, cy, radius, cached.buf);
        cached.rot0 = rot0;
        cached.rot1 = rot1;
        cached.rot2 = rot2;
        cached.cx = cx;
        cached.cy = cy;
        cached.radius = radius;
        return cached.buf;
      }
      const buf = projectGlobeArcInto(samples, rot, cx, cy, radius, []);
      projArcCache.set(samples, { buf, rot0, rot1, rot2, cx, cy, radius });
      return buf;
    };

    const webglLegs = webglLegsRef.current;
    const webglPulses = webglPulsesRef.current;
    webglLegs.length = 0;
    webglPulses.length = 0;

    const drawGlobeLegTrackAndArrows = (
      pts: readonly GlobeArcPoint3D[],
      rawSamples: readonly [number, number, number][],
      journey: PreparedGlobeJourney,
      hop: 1 | 2,
      liveAlpha: number,
      focusAlpha: number,
      isExplicitFocus: boolean,
      baseWidth: number,
      drawLimit: number,
      visibilityAlpha: number,
      isExiting: boolean,
    ): boolean => {
      if (pts.length < 2) return false;
      const color = pickArcColor(journey.verdict, hop, state.strokeColors, journey.inbound);
      const focusScale = 0.20 + 0.80 * focusAlpha;
      const baseTrackAlpha = computeArcTrackAlpha(liveAlpha, state.isDark, denseScale, isExplicitFocus ? 1.24 : 1, false);
      const effectiveVis = visibilityAlpha * focusScale;
      const mainAlpha = baseTrackAlpha * effectiveVis;
      const glowFactor = Math.max(liveAlpha, isExplicitFocus ? 1 : 0);

      // Always keep every leg in `webglLegs` with dynamic `drawLimit` & smoothly damped focus/exit visibility in `arcStateTexture` (0 buffer rebuilds!).
      if (useWebGL) {
        const flowWeightBoost = Math.min(
          1.78,
          0.78 + Math.min(1.0, journey.weight / 18) * 0.66 + Math.min(0.34, Math.log1p(journey.activeFlows) * 0.08),
        );
        webglLegs.push({
          samples: rawSamples,
          color,
          alpha: Math.min(0.96, baseTrackAlpha * (state.isDark ? 0.96 : 0.90)),
          glowAlpha:
            journey.verdict !== "block"
              ? (state.isDark
                  ? (0.10 + 0.28 * glowFactor) * denseScale
                  : glowFactor > 0.01
                    ? 0.09 * denseScale * glowFactor
                    : 0)
              : 0,
          widthScale: Math.max(0.72, flowWeightBoost * Math.max(0.76, denseScale)),
          dashed: staticMode || journey.verdict === "block",
          drawLimit,
          exitAlpha: effectiveVis,
          live: liveAlpha > 0.15 && !staticMode,
        });
      }

      if (drawLimit <= 0.005 || visibilityAlpha <= 0.01) return false;
      const drawnPts = drawLimit < 0.999 ? sliceGlobePoints(pts, drawLimit) : pts;
      if (drawnPts.length < 2) return false;

      let anyVisible = false;
      let visibleSpanPx = 0;
      for (let k = 0; k < drawnPts.length; k++) {
        if (drawnPts[k]!.visible) {
          anyVisible = true;
          if (k > 0 && drawnPts[k - 1]!.visible) {
            visibleSpanPx += Math.hypot(drawnPts[k]!.x - drawnPts[k - 1]!.x, drawnPts[k]!.y - drawnPts[k - 1]!.y);
          }
        }
      }
      if (!anyVisible) return false;
      if (!isExiting) {
        drawnLegs.current.push({ points: drawnPts, route: journey });
      }

      if (!useWebGL && glowFactor * effectiveVis > 0.01 && journey.verdict !== "block") {
        ctx.strokeStyle = color;
        ctx.lineWidth = baseWidth + 3.2 * symbolScale;
        drawVisibleGlobeArcPath(ctx, drawnPts, (state.isDark ? 0.15 : 0.1) * denseScale * glowFactor * effectiveVis);
      }

      // On WebGL2, avoid visible duplicated 2D arc strokes on top of 3D ribbons (keep transparent geometry trace for active hit/width metrics only).
      if (!useWebGL || !isExiting) {
        ctx.strokeStyle = useWebGL ? "rgba(0, 0, 0, 0)" : color;
        ctx.lineWidth = baseWidth;
        if (staticMode || journey.verdict === "block") {
          ctx.setLineDash([5 * symbolScale, 4 * symbolScale]);
        }
        drawVisibleGlobeArcPath(ctx, drawnPts, useWebGL ? 0.2 : mainAlpha);
        ctx.setLineDash([]);
      }

      const isRouteHovered = hoveredRouteKey === journey.key;
      const showDirectionArrow = isExplicitFocus || isRouteHovered || topArrowRouteKeys.has(journey.key);
      if (showDirectionArrow && drawLimit >= 0.88 && !isExiting && visibleSpanPx >= 36 * symbolScale && focusAlpha > 0.05) {
        const arrowScale = (isExplicitFocus || isRouteHovered ? 1.15 : 0.92) * Math.max(0.82, denseScale) * symbolScale;
        const arrowLen = 7.4 * arrowScale;
        const arrowWid = 6.2 * arrowScale;
        const arrowAlpha = Math.min(0.94, mainAlpha + 0.22) * focusAlpha;
        const minDist = isExplicitFocus || isRouteHovered ? 14 * symbolScale : 48 * symbolScale;
        const isBidir =
          (isExplicitFocus || isRouteHovered) &&
          journey.hasUpload &&
          journey.hasDownload &&
          journey.verdict !== "block" &&
          visibleSpanPx >= 48 * symbolScale;
        const forwardColor = journey.inbound ? color : globeUploadArrowColor;
        const reverseColor = journey.inbound ? globeUploadArrowColor : color;
        const tCandidates = [0.5, 0.66, 0.36, 0.78];

        if (isBidir) {
          const dt = Math.min(0.095, Math.max(0.036, (6.8 * symbolScale) / Math.max(60 * symbolScale, visibleSpanPx)));
          for (const tMid of tCandidates) {
            const fwd = sampleGlobeTangent3D(drawnPts, Math.min(0.9, tMid + dt));
            const bwd = sampleGlobeTangent3D(drawnPts, Math.max(0.1, tMid - dt));
            if (!fwd || !bwd) continue;
            if (!globeArrowClearance(fwd.x, fwd.y, minDist) || !globeArrowClearance(bwd.x, bwd.y, minDist)) {
              continue;
            }
            drawCanvasArrowhead(
              ctx,
              fwd.x,
              fwd.y,
              fwd.angle,
              forwardColor,
              globeArrowOutline,
              arrowLen,
              arrowWid,
              arrowAlpha * fwd.alpha,
            );
            drawCanvasArrowhead(
              ctx,
              bwd.x,
              bwd.y,
              bwd.angle + Math.PI,
              reverseColor,
              globeArrowOutline,
              arrowLen,
              arrowWid,
              arrowAlpha * bwd.alpha,
            );
            placedGlobeArrows.push({ x: fwd.x, y: fwd.y }, { x: bwd.x, y: bwd.y });
            break;
          }
        } else {
          for (const tMid of tCandidates) {
            const mid = sampleGlobeTangent3D(drawnPts, tMid);
            if (!mid) continue;
            if (!globeArrowClearance(mid.x, mid.y, minDist)) continue;
            const forwardBytes = journey.inbound ? journey.hasDownload : journey.hasUpload;
            const reverseBytes = journey.inbound ? journey.hasUpload : journey.hasDownload;
            const reverse = reverseBytes && !forwardBytes && journey.verdict !== "block";
            drawCanvasArrowhead(
              ctx,
              mid.x,
              mid.y,
              reverse ? mid.angle + Math.PI : mid.angle,
              reverse ? reverseColor : forwardBytes ? forwardColor : color,
              globeArrowOutline,
              arrowLen,
              arrowWid,
              arrowAlpha * mid.alpha,
            );
            placedGlobeArrows.push({ x: mid.x, y: mid.y });
            break;
          }
        }
      }
      return true;
    };

    const arcFocusMap = arcFocusAlphaRef.current;
    for (let i = 0; i < renderEntries.length; i++) {
      const { journey, bornSec, visibilityAlpha, isExiting, waiting } = renderEntries[i]!;
      seenJourneyKeys.add(journey.key);

      const targetAlpha = journey.activeFlows > 0 ? 1 : 0;
      let liveAlpha: number;
      if (staticMode || !activityMap.has(journey.key)) {
        liveAlpha = targetAlpha;
      } else {
        const prev = activityMap.get(journey.key)!;
        liveAlpha =
          prev < targetAlpha
            ? Math.min(targetAlpha, prev + lerpStep)
            : Math.max(targetAlpha, prev - lerpStep);
      }
      activityMap.set(journey.key, liveAlpha);

      const matchesFocus =
        !activeFocusCC || journey.peerCountry === activeFocusCC || journey.viaCountry === activeFocusCC;
      const isExplicitFocus = Boolean(activeFocusCC && matchesFocus);
      const targetFocus = matchesFocus ? 1 : 0;
      const focusAlpha = stepDampedAlpha(
        arcFocusMap.get(journey.key) ?? targetFocus,
        targetFocus,
        focusStepDt,
        FOCUS_DAMP_TAU_SEC,
      );
      arcFocusMap.set(journey.key, focusAlpha);
      const baseWidth =
        Math.max(1.15, Math.min(3.35, (1.15 + journey.weight * 0.12) * denseScale)) *
        symbolScale *
        (isExplicitFocus ? 1.32 : 1);

      const hasTwoHops = Boolean(journey.leg2 && journey.leg2.length >= 2);
      const speed = hasTwoHops ? CALM_WORLD_ARC_SPEED * 0.82 : CALM_WORLD_ARC_SPEED * 1.02;
      const tailSteps = hasTwoHops ? 18 : 14;
      const tailSpan = hasTwoHops ? 0.26 : 0.34;
      const multiWave = journey.activeFlows >= 2 || isExplicitFocus || (i < 6 && journey.activeFlows > 0);

      const elapsedSec = waiting || bornSec === null ? 0 : Math.max(0, sec - bornSec);
      const timeline = staticMode
        ? { drawLimit: 1, leadCometHeadPos: null, steadyPhases: [] as number[] }
        : computeUnifiedArcTimeline(elapsedSec, ARC_FLIGHT_DURATION_SEC, speed, tailSpan, multiWave);
      const drawProgress = timeline.drawLimit;

      ctx.save();
      ctx.lineCap = "round";
      ctx.lineJoin = "round";

      const leg1Limit = hasTwoHops ? Math.min(1, drawProgress / journey.split) : drawProgress;
      const leg2Limit =
        hasTwoHops && drawProgress > journey.split
          ? Math.min(1, (drawProgress - journey.split) / (1 - journey.split))
          : 0;

      const pts1 = projectArcCached(journey.leg1);
      const pts2 = journey.leg2 ? projectArcCached(journey.leg2) : null;
      const visible1 = drawGlobeLegTrackAndArrows(
        pts1, journey.leg1, journey, pts2 ? 1 : 2, liveAlpha, focusAlpha, isExplicitFocus, baseWidth, leg1Limit, visibilityAlpha, isExiting,
      );
      const visible2 = pts2 && journey.leg2 && drawGlobeLegTrackAndArrows(
        pts2, journey.leg2, journey, 2, liveAlpha, focusAlpha, isExplicitFocus, baseWidth, leg2Limit, visibilityAlpha, isExiting,
      );

      const pulseWidthScale = Math.max(0.75, baseWidth / Math.max(0.55, symbolScale));
      const sampleGeoJourney = (u: number): [number, number, number] | null => {
        const uc = Math.max(0, Math.min(1, u));
        if (!hasTwoHops || !journey.leg2) return sampleGeoPolyline3D(journey.leg1, uc);
        if (uc < journey.split) return sampleGeoPolyline3D(journey.leg1, uc / journey.split);
        return sampleGeoPolyline3D(journey.leg2, (uc - journey.split) / (1 - journey.split));
      };
      const sampleScreenJourney = (u: number): GlobeArcPoint3D | null => {
        const uc = Math.max(0, Math.min(1, u));
        if (!hasTwoHops || !pts2) return sampleGlobePolyline3D(pts1, uc);
        if (uc < journey.split) return sampleGlobePolyline3D(pts1, uc / journey.split);
        return sampleGlobePolyline3D(pts2, (uc - journey.split) / (1 - journey.split));
      };

      // Emit a smoothly clamped, evenly resampled pulse capsule with ZERO dropped vertices and ZERO square cliffs.
      const emitContinuousPulse = (
        headPos: number,
        reverse: boolean,
        pulseColor: string,
        pulseAlpha: number,
        widthMul: number,
      ) => {
        if (pulseAlpha <= 0.008) return;
        const interval = clampPulseInterval(headPos, tailSpan, reverse);
        if (!interval) return;
        if (useWebGL) {
          const fiberSamples: [number, number, number, number, number][] = [];
          for (let s = 0; s <= tailSteps; s++) {
            const frac = s / tailSteps;
            const u = interval.u0 + (interval.u1 - interval.u0) * frac;
            const posAlongDir = reverse ? 1 - u : u;
            const along = Math.max(0, Math.min(1, (posAlongDir - interval.tailPos) / tailSpan));
            const geoPt = sampleGeoJourney(u);
            if (geoPt) fiberSamples.push([geoPt[0], geoPt[1], geoPt[2], along, u]);
          }
          if (fiberSamples.length >= 2) {
            webglPulses.push({
              samples: fiberSamples,
              color: pulseColor,
              alpha: pulseAlpha,
              widthScale: pulseWidthScale * widthMul,
            });
          }
        } else {
          const rgb = cssColorToRgb(pulseColor);
          const tailHalfW = 0.24 * symbolScale;
          const headHalfW = Math.max(1.1 * symbolScale, baseWidth * 0.68);
          let run: Array<{ x: number; y: number; frac: number; alpha: number }> = [];
          const flushRun = () => {
            if (run.length >= 2) {
              drawGlobeTaperedRibbon(ctx, run, rgb, pulseAlpha, tailHalfW, headHalfW, state.isDark);
            }
            run = [];
          };
          for (let s = 0; s <= tailSteps; s++) {
            const frac = s / tailSteps;
            const u = interval.u0 + (interval.u1 - interval.u0) * frac;
            const posAlongDir = reverse ? 1 - u : u;
            const along = Math.max(0, Math.min(1, (posAlongDir - interval.tailPos) / tailSpan));
            const pt = sampleScreenJourney(u);
            if (!pt || pt.alpha <= 0.01) {
              flushRun();
              continue;
            }
            run.push({ x: pt.x, y: pt.y, frac: along, alpha: pt.alpha });
          }
          flushRun();
        }
      };

      if ((visible1 || visible2) && !staticMode && !isExiting && !waiting && focusAlpha > 0.015) {
        const downloadColor = pickArcColor(journey.verdict, 2, state.strokeColors, journey.inbound);
        // 1. Unified launch comet: launches right at u=0, draws the optical fiber behind its head, and smoothly absorbs past u=1.
        if (timeline.leadCometHeadPos !== null) {
          const tipColor = pickArcColor(
            journey.verdict,
            hasTwoHops && timeline.leadCometHeadPos < journey.split ? 1 : 2,
            state.strokeColors,
            journey.inbound,
          );
          emitContinuousPulse(
            timeline.leadCometHeadPos,
            false,
            tipColor,
            (state.isDark ? 0.94 : 0.82) * visibilityAlpha * focusAlpha,
            1.28,
          );
        }

        // 2. Seamless steady periodic waves anchored to `bornSec` (depart smoothly from endpoints, zero mid-air pop-in!).
        if (timeline.steadyPhases.length > 0 && liveAlpha > 0.01 && journey.verdict !== "block") {
          const dirs: Array<{ reverse: boolean; pulseColor: string; delayCycles: number }> = [];
          if (journey.hasUpload) {
            dirs.push({ reverse: journey.inbound, pulseColor: state.strokeColors.hop1Color, delayCycles: 0 });
          }
          if (journey.hasDownload) {
            dirs.push({ reverse: !journey.inbound, pulseColor: downloadColor, delayCycles: journey.hasUpload ? 0.25 : 0 });
          }
          if (!dirs.length) {
            dirs.push({ reverse: false, pulseColor: downloadColor, delayCycles: 0 });
          }

          const afterSec = Math.max(0, elapsedSec - ARC_FLIGHT_DURATION_SEC);
          const baseCycles = afterSec * speed;
          for (const dir of dirs) {
            if (baseCycles < dir.delayCycles) continue;
            const dirCycles = baseCycles - dir.delayCycles;
            const waveCount = multiWave && dirCycles >= 0.5 ? 2 : 1;
            for (let w = 0; w < waveCount; w++) {
              const rawPhase = (dirCycles - w * 0.5) % 1;
              const headPos = rawPhase * (1 + tailSpan);
              const edgeFade = computeContinuousEdgeFade(rawPhase) * liveAlpha * visibilityAlpha * focusAlpha;
              emitContinuousPulse(
                headPos,
                dir.reverse,
                dir.pulseColor,
                (state.isDark ? 0.90 : 0.78) * edgeFade * (w === 0 ? 1 : 0.76),
                w === 0 ? 1.16 : 0.94,
              );
            }
          }
        }
      }

      ctx.restore();
    }

    for (const [k, v] of activityMap) {
      if (!seenJourneyKeys.has(k) && v <= 0.001) {
        activityMap.delete(k);
        arcFocusMap.delete(k);
      }
    }

    if (useWebGL && gl) {
      // Always prune expired one-shot shockwaves (even below 16 entries) so dead quads never linger in GPU buffers.
      const shockwaves = landingShockwavesRef.current;
      if (pruneExpiredShockwaves(shockwaves, sec, 2.2)) {
        shockwaveVersionRef.current += 1;
      }

      const needleIntroScale = entry.active ? easeOutCubic(Math.max(0, Math.min(1, (entryElapsedMs - 420) / 950))) : 1;
      const pillarGeomKey = `${versions.current.geo}:${pinTopologyVersionRef.current}:${state.validNodes.length}:${state.routerOrigin.lon.toFixed(1)},${state.routerOrigin.lat.toFixed(1)}:${compact ? 1 : 0}`;
      const ringGeomKey = `${pillarGeomKey}:${shockwaveVersionRef.current}:${staticMode ? 1 : 0}`;

      // Gate pillars & rings JS array construction strictly on geometry key changes (~0 work on 99% of 120Hz frames!).
      const pillars = webglPillarsRef.current;
      const rings = webglRingsRef.current;
      const rebuildPillars = pillarGeomKey !== lastPillarGeomKeyRef.current;
      const rebuildRings = ringGeomKey !== lastRingGeomKeyRef.current;
      if (rebuildPillars || rebuildRings) {
        if (rebuildPillars) pillars.length = 0;
        if (rebuildRings) rings.length = 0;

        const maxLogMetric = Math.max(1, Math.log1p(state.maxCountryMetric));
        const baseSpireColor = state.isDark ? "#38bdf8" : "#2563eb";
        const highlightSpireColor = state.isDark ? "#7dd3fc" : "#0284c7";
        const pillarLimit = compact ? 18 : 36;

        let emittedDestPillars = 0;
        const emitCityPillarAndRing = (cp: (typeof state.cityPins)[number], idx: number) => {
          const isExplicit = cp.city.countryCode === state.hoveredCountryCode || cp.city.countryCode === state.selectedCountry;
          const metric = cp.city.uploadBytes + cp.city.downloadBytes + cp.city.flows * 1024;
          const intensity = Math.min(1, Math.log1p(metric) / maxLogMetric);
          if (rebuildPillars) {
            const h = (0.032 + intensity * 0.108) * (isExplicit ? 1.24 : 1);
            pillars.push({
              lon: cp.city.lon,
              lat: cp.city.lat,
              height: h,
              radius: 0.0044 + intensity * 0.0022,
              color: isExplicit ? highlightSpireColor : baseSpireColor,
              alpha: state.isDark ? 0.96 : 0.78,
              phase: stableHashPhase(cp.city.key),
              countryCode: cp.city.countryCode,
            });
          }
          if (rebuildRings) {
            if (isExplicit || idx < 8) {
              rings.push({
                lon: cp.city.lon,
                lat: cp.city.lat,
                maxRadius: isExplicit ? 0.082 : 0.058,
                color: isExplicit ? highlightSpireColor : baseSpireColor,
                alpha: state.isDark ? 0.88 : 0.56,
                mode: 0,
                phaseOrBornSec: stableHashPhase(cp.city.key),
                rippleCountOrDuration: isExplicit ? 2 : 1,
                padGlow: 0.94,
                countryCode: cp.city.countryCode,
              });
            } else {
              rings.push({
                lon: cp.city.lon,
                lat: cp.city.lat,
                maxRadius: 0.028,
                color: baseSpireColor,
                alpha: state.isDark ? 0.62 : 0.38,
                mode: 1,
                phaseOrBornSec: -1,
                padGlow: 0.92,
                countryCode: cp.city.countryCode,
              });
            }
          }
          emittedDestPillars++;
        };
        for (let i = 0; i < state.cityPins.length && emittedDestPillars < pillarLimit; i++) {
          emitCityPillarAndRing(state.cityPins[i]!, i);
        }
        for (const item of exitingCities.values()) {
          if (emittedDestPillars >= pillarLimit) break;
          emitCityPillarAndRing(item.cp, emittedDestPillars);
        }

        const emitDestPillarAndRing = (
          pin: Pick<(typeof state.destPins)[number], "cc" | "lon" | "lat" | "metric">,
          idx: number,
        ) => {
          if (countriesWithCities.has(pin.cc)) return;
          const isExplicit = pin.cc === state.hoveredCountryCode || pin.cc === state.selectedCountry;
          const intensity = Math.min(1, Math.log1p(pin.metric) / maxLogMetric);
          if (rebuildPillars) {
            const h = (0.028 + intensity * 0.110) * (isExplicit ? 1.24 : 1);
            pillars.push({
              lon: pin.lon,
              lat: pin.lat,
              height: h,
              radius: 0.0042 + intensity * 0.0022,
              color: isExplicit ? highlightSpireColor : baseSpireColor,
              alpha: state.isDark ? 0.94 : 0.74,
              phase: stableHashPhase(pin.cc),
              countryCode: pin.cc,
            });
          }
          if (rebuildRings) {
            const hasPulseRing = isExplicit || state.rippleCountryCodes.has(pin.cc);
            if (hasPulseRing) {
              rings.push({
                lon: pin.lon,
                lat: pin.lat,
                maxRadius: isExplicit ? 0.084 : 0.062,
                color: isExplicit ? highlightSpireColor : baseSpireColor,
                alpha: state.isDark ? 0.88 : 0.56,
                mode: 0,
                phaseOrBornSec: stableHashPhase(pin.cc),
                rippleCountOrDuration: isExplicit ? 2 : 1,
                padGlow: 0.94,
                countryCode: pin.cc,
              });
            } else if (idx < 20) {
              rings.push({
                lon: pin.lon,
                lat: pin.lat,
                maxRadius: 0.028,
                color: baseSpireColor,
                alpha: state.isDark ? 0.60 : 0.36,
                mode: 1,
                phaseOrBornSec: -1,
                padGlow: 0.92,
                countryCode: pin.cc,
              });
            }
          }
          emittedDestPillars++;
        };
        for (let i = 0; i < state.destPins.length && emittedDestPillars < pillarLimit; i++) {
          emitDestPillarAndRing(state.destPins[i]!, i);
        }
        for (const item of exitingDests.values()) {
          if (emittedDestPillars >= pillarLimit) break;
          emitDestPillarAndRing(item.pin, emittedDestPillars);
        }

        // Proxy relay node 3D violet crystal needles.
        for (let i = 0; i < state.validNodes.length && i < 16; i++) {
          const node = state.validNodes[i]!;
          const nodeCC = node.location.country_code?.toUpperCase();
          if (rebuildPillars) {
            pillars.push({
              lon: node.location.longitude!,
              lat: node.location.latitude!,
              height: 0.068,
              radius: 0.0052,
              color: state.strokeColors.hop1Color,
              alpha: state.isDark ? 0.96 : 0.78,
              phase: stableHashPhase(node.node_id || node.node_name),
              countryCode: nodeCC,
            });
          }
          if (rebuildRings) {
            rings.push({
              lon: node.location.longitude!,
              lat: node.location.latitude!,
              maxRadius: 0.048,
              color: state.strokeColors.hop1Color,
              alpha: state.isDark ? 0.78 : 0.46,
              mode: 0,
              phaseOrBornSec: stableHashPhase(node.node_id || node.node_name),
              rippleCountOrDuration: 1,
              padGlow: 0.96,
              countryCode: nodeCC,
            });
          }
        }

        // Iconic Local Router 3D crystal spire + 3 concentric snug 3D tangential surface radar rings.
        if (state.routerOrigin.available) {
          if (rebuildPillars) {
            pillars.push({
              lon: state.routerOrigin.lon,
              lat: state.routerOrigin.lat,
              height: compact ? 0.090 : 0.108,
              radius: 0.0060,
              color: state.strokeColors.originColor,
              alpha: state.isDark ? 0.98 : 0.84,
              phase: 0,
            });
          }
          if (rebuildRings) {
            rings.push({
              lon: state.routerOrigin.lon,
              lat: state.routerOrigin.lat,
              maxRadius: compact ? 0.090 : 0.108,
              color: state.strokeColors.originColor,
              alpha: state.isDark ? 0.96 : 0.68,
              mode: 0,
              phaseOrBornSec: 0,
              rippleCountOrDuration: 3,
              padGlow: 1.0,
            });
          }
        }

        if (rebuildRings && !staticMode) {
          for (let i = 0; i < shockwaves.length; i++) {
            const sw = shockwaves[i]!;
            rings.push({
              lon: sw.lon,
              lat: sw.lat,
              maxRadius: 0.094,
              color: sw.color,
              alpha: state.isDark ? 0.96 : 0.72,
              mode: 1,
              phaseOrBornSec: sw.bornSec,
              rippleCountOrDuration: 1.75,
              padGlow: 0.48,
            });
          }
        }
        lastPillarGeomKeyRef.current = pillarGeomKey;
        lastRingGeomKeyRef.current = ringGeomKey;
      }

      gl.render({
        width: state.width,
        height: state.height,
        pixelRatio: dpr,
        radius,
        rotation: rot,
        isDark: state.isDark,
        timeSec: sec,
        introProgress,
        needleIntroScale,
        staticMode,
        arcGeometryKey: `${versions.current.arcs}:${arcTopologyVersionRef.current}:${staticMode ? 1 : 0}`,
        legs: webglLegs,
        pulses: webglPulses,
        pillarGeometryKey: pillarGeomKey,
        pillars,
        ringGeometryKey: ringGeomKey,
        rings,
        countryFocusAlphas: countryFocusMap,
      });
    }

    // 4. Proxy Node Relay Hubs (glowing purple diamonds on front hemisphere, anchored at exact SURFACE_ANCHOR_RADIUS).
    const proxyLabelFont = `600 ${labelFontPxKey}px system-ui, -apple-system, sans-serif`;
    ctx.save();
    ctx.font = proxyLabelFont;
    for (let i = 0; i < state.validNodes.length; i++) {
      const node = state.validNodes[i]!;
      const p3 = projectGlobePoint3D(
        node.location.longitude!,
        node.location.latitude!,
        anchorR,
        rot,
        cx,
        cy,
        radius,
      );
      if (!p3.visible) continue;
      drawProxyDiamond(
        ctx,
        p3.x,
        p3.y,
        state.strokeColors.hop1Color,
        state.isDark,
        staticMode,
        sec,
        stableHashPhase(node.node_id || node.node_name),
        p3.alpha,
        symbolScale,
      );
      const nodeLabel = node.location.city?.trim() || "";
      if (!state.compact && !isRawCoordinateLabel(nodeLabel)) {
        labelCandidates.push({
          key: `node:${node.node_id || node.node_name}`,
          text: nodeLabel,
          anchorX: p3.x,
          anchorY: p3.y,
          width: measureCachedTextWidth(t => ctx.measureText(t).width, proxyLabelFont, nodeLabel, textWidthCache),
          height: labelFontPx + 2,
          priority: 5_000,
        });
      }
    }
    ctx.restore();

    // 5. Local Router Beacon (concentric radar pulses + "This Router · XX" pill, anchored at exact SURFACE_ANCHOR_RADIUS).
    const originP3 = projectGlobePoint3D(
      state.routerOrigin.lon,
      state.routerOrigin.lat,
      anchorR,
      rot,
      cx,
      cy,
      radius,
    );
    routerLabelBounds.current = null;
    if (state.routerOrigin.available && originP3.visible) {
      routerLabelBounds.current = drawRouterBeacon(
        ctx,
        originP3.x,
        originP3.y,
        state.routerOrigin.label,
        state.width,
        state.height,
        state.isDark,
        staticMode,
        sec,
        state.strokeColors,
        originP3.alpha,
        symbolScale,
        useWebGL,
        textWidthCache,
      );
    }

    // 6. Collision-free floating city & proxy labels on top of arcs/beacons (slot-cached for 120Hz smoothness!).
    if (labelCandidates.length > 0) {
      const hoveredCityKey = hoverRef.current?.city?.key ?? "";
      const dataSig = `${versions.current.geo}:${pinTopologyVersionRef.current}:${state.validNodes.length}:${activeFocusCC ?? ""}:${hoveredCityKey}:${labelCandidates.length}:${routerLabelBounds.current ? 1 : 0}:${state.isFullscreen ? 1 : 0}`;
      const cachedLabels = placedLabelsCacheRef.current;
      const canReuseSlots =
        exitingCities.size === 0 &&
        cachedLabels !== null &&
        cachedLabels.dataSig === dataSig &&
        cachedLabels.width === state.width &&
        cachedLabels.height === state.height &&
        Math.abs(cachedLabels.zoom - curZoom) < 0.005 &&
        Math.abs(normalizeLon(cachedLabels.rot0 - rot0)) < 0.40 &&
        Math.abs(cachedLabels.rot1 - rot1) < 0.40 &&
        Math.abs(cachedLabels.rot2 - rot2) < 0.40;

      if (canReuseSlots) {
        const candByKey = new Map<string, LabelCandidate>();
        for (let i = 0; i < labelCandidates.length; i++) {
          candByKey.set(labelCandidates[i]!.key, labelCandidates[i]!);
        }
        for (let i = 0; i < cachedLabels.slots.length; i++) {
          const slot = cachedLabels.slots[i]!;
          const cand = candByKey.get(slot.key);
          if (!cand) continue;
          const isProxyOrFocus = slot.key.startsWith("node:") || Boolean(hoveredCityKey && slot.key === `city:${hoveredCityKey}`);
          const lblAlpha = labelAlphaByKey.get(slot.key) ?? 1;
          drawPlacedMapLabel(
            ctx,
            cand.anchorX + slot.offsetX,
            cand.anchorY + slot.offsetY,
            slot.text,
            state.isDark,
            0.94 * lblAlpha,
            labelFontPx,
            isProxyOrFocus,
          );
        }
      } else {
        const exclusions: LabelRect[] = [];
        if (state.routerOrigin.available && originP3.visible) {
          exclusions.push({
            left: originP3.x - 18,
            top: originP3.y - 18,
            right: originP3.x + 18,
            bottom: originP3.y + 18,
          });
        }
        if (routerLabelBounds.current) {
          const rb = routerLabelBounds.current;
          exclusions.push({ left: rb.left - 6, top: rb.top - 16, right: rb.right + 6, bottom: rb.bottom + 6 });
        }
        if (state.showRouteTicker && state.width >= 768) {
          exclusions.push({ left: 0, top: state.height - 130, right: 244, bottom: state.height });
        }
        exclusions.push({ left: state.width - 216, top: state.height - 54, right: state.width, bottom: state.height });
        if (state.isFullscreen) {
          exclusions.push({ left: 0, top: 0, right: 64, bottom: 64 });
        }
        const maxLabels = state.compact ? 6 : curZoom < 1.35 ? 10 : curZoom < 2.6 ? 22 : 38;
        const seenOriginCities = routerLabelBounds.current && state.routerOrigin.city ? [state.routerOrigin.city] : undefined;
        const placed = placeNonOverlappingLabels(
          labelCandidates,
          exclusions,
          { width: state.width, height: state.height },
          maxLabels,
          seenOriginCities,
        );
        const candByKey = new Map<string, LabelCandidate>();
        for (let i = 0; i < labelCandidates.length; i++) {
          candByKey.set(labelCandidates[i]!.key, labelCandidates[i]!);
        }
        const nextSlots: Array<{ key: string; text: string; offsetX: number; offsetY: number }> = [];
        for (let i = 0; i < placed.length; i++) {
          const lbl = placed[i]!;
          const cand = candByKey.get(lbl.key);
          if (cand) {
            nextSlots.push({
              key: lbl.key,
              text: lbl.text,
              offsetX: lbl.x - cand.anchorX,
              offsetY: lbl.y - cand.anchorY,
            });
          }
          const isProxyOrFocus = lbl.key.startsWith("node:") || Boolean(hoveredCityKey && lbl.key === `city:${hoveredCityKey}`);
          const lblAlpha = labelAlphaByKey.get(lbl.key) ?? 1;
          drawPlacedMapLabel(ctx, lbl.x, lbl.y, lbl.text, state.isDark, 0.94 * lblAlpha, labelFontPx, isProxyOrFocus);
        }
        placedLabelsCacheRef.current = {
          rot0,
          rot1,
          rot2,
          zoom: curZoom,
          width: state.width,
          height: state.height,
          dataSig,
          slots: nextSlots,
        };
      }
    } else {
      placedLabelsCacheRef.current = null;
    }

    ctx.restore();

    const painted = paintedGeometryRef.current;
    if (painted.geometry !== state.geometry || painted.rotation !== rot || painted.zoom !== curZoom) {
      painted.geometry = state.geometry;
      painted.rotation = rot;
      painted.zoom = curZoom;
      const point = hoverPointRef.current;
      if (point && !dragRef.current) {
        const previous = hoverRef.current;
        // Focus can change which routes are drawn. Keep picking the same route until the pointer moves.
        const routeKey = previous ? previous.route?.key ?? null : undefined;
        updateGlobeHover(point.x >= 0 && point.x < state.width && point.y >= 0 && point.y < state.height
          ? hitTestGlobe(point.x, point.y, true, routeKey)
          : null);
      }
    }
  }, [hitTestGlobe, updateGlobeHover, pixelRatio]);
  useLayoutEffect(() => { renderGlobeFrameRef.current = renderGlobeFrame; }, [renderGlobeFrame]);

  const shouldRunLoop = active && !reducedMotion && !paused && width > 0 && height > 0;

  useEffect(() => {
    if (!shouldRunLoop) return;
    let rafId = 0;
    let prevTime: number | null = null;
    let rotationElapsed = 0;
    const tick = (now: number) => {
      const dt = prevTime === null ? 0.016 : Math.min((now - prevTime) / 1000, 0.05);
      prevTime = now;

      if (globeAutoRotate && !dragRef.current && !holdAfterDragRef.current && !hoverRef.current && !flyToRef.current) {
        const [lon, lat, roll] = rotationRef.current;
        const angularSpeed = 2.0 / Math.max(1, zoomRef.current * 0.85);
        if (webglActiveRef.current) {
          // GPU-accelerated Three.js WebGL2 rotates smoothly at native display refresh rate (60–240Hz).
          rotationRef.current = [normalizeLon(lon + angularSpeed * dt), lat, roll];
          rotationElapsed = 0;
        } else {
          // Canvas 2D fallback steps at 30 Hz so the offscreen base map cache can be reused.
          rotationElapsed += dt;
          const advance = Math.floor((rotationElapsed + 0.0005) / AUTO_ROTATION_STEP_SECONDS) * AUTO_ROTATION_STEP_SECONDS;
          if (advance > 0) {
            rotationElapsed -= advance;
            rotationRef.current = [normalizeLon(lon + angularSpeed * advance), lat, roll];
          }
        }
      } else {
        rotationElapsed = 0;
      }

      renderGlobeFrame(now);
      rafId = requestAnimationFrame(tick);
    };
    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [shouldRunLoop, renderGlobeFrame]);

  // Single static render whenever props/camera/WebGL state change while loop is stopped.
  useEffect(() => {
    if (shouldRunLoop || !active) return;
    renderGlobeFrame(performance.now());
  }, [
    shouldRunLoop,
    active,
    webglActive,
    renderGlobeFrame,
    width,
    height,
    zoom,
    isDark,
    reducedMotion,
    paused,
    selectedCountry,
    hoveredCountryCode,
    preparedJourneys,
    destPins,
    cityPins,
    validNodes,
    routerOrigin,
    strokeColors,
  ]);

  const stepZoom = useCallback(
    (factor: number) => {
      cancelEntryAndFlyTo();
      userInteractedRef.current = true;
      const next = clampZoom(zoomRef.current * factor, GLOBE_MIN_ZOOM, GLOBE_MAX_ZOOM);
      if (next === zoomRef.current) return;
      setGlobeAutoRotate(false);
      zoomRef.current = next;
      setZoom(next);
      if (!shouldRunLoop) renderGlobeFrame(performance.now());
    },
    [cancelEntryAndFlyTo, shouldRunLoop, renderGlobeFrame],
  );

  // Full Global Traffic Map (!compact) and fullscreen maps zoom directly on scroll wheel;
  // compact dashboard cards leave plain vertical scrolling to the page unless Ctrl/Meta is held.
  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const handleWheel = (event: WheelEvent) => {
      const allowPlainWheel = !compact || isFullscreen;
      if (!allowPlainWheel && !event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      const normDeltaY = normalizeWheelDeltaY(event.deltaY, event.deltaMode);
      if (normDeltaY === 0) return;
      const sensitivity = event.ctrlKey || event.metaKey ? 0.008 : 0.0024;
      stepZoom(Math.exp(-normDeltaY * sensitivity));
    };
    el.addEventListener("wheel", handleWheel, { passive: false });
    return () => el.removeEventListener("wheel", handleWheel);
  }, [compact, isFullscreen, stepZoom]);

  const pointerOnGlobe = (x: number, y: number) =>
    Math.hypot(x - width / 2, y - height / 2) <= baseRadius * zoomRef.current;

  const handlePointerDown = (event: ReactPointerEvent<HTMLCanvasElement>) => {
    if (!event.isPrimary || dragRef.current || (event.button !== 0 && event.button !== 1)) return;
    if (event.button === 1) event.preventDefault();
    cancelEntryAndFlyTo();
    event.currentTarget.setPointerCapture(event.pointerId);
    userInteractedRef.current = true;
    if (event.pointerType === "touch") {
      const rect = event.currentTarget.getBoundingClientRect();
      updateGlobeHover(hitTestGlobe(event.clientX - rect.left, event.clientY - rect.top, true));
    }
    dragRef.current = {
      pointerId: event.pointerId,
      button: event.button,
      startX: event.clientX,
      startY: event.clientY,
      moved: false,
      origRot: [...rotationRef.current],
    };
    setIsDragging(true);
  };

  const handlePointerMove = (event: ReactPointerEvent<HTMLCanvasElement>) => {
    const rect = event.currentTarget.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    const drag = dragRef.current;

    if (drag && drag.pointerId === event.pointerId) {
      const dx = event.clientX - drag.startX;
      const dy = event.clientY - drag.startY;
      if (!drag.moved) {
        if (Math.hypot(dx, dy) < 5) return;
        hoverPointRef.current = null;
        updateGlobeHover(null);
        if (!isFullscreen && event.pointerType === "touch" && Math.abs(dy) > Math.abs(dx)) {
          dragRef.current = null;
          setIsDragging(false);
          return;
        }
        drag.moved = true;
      }

      const sensitivity = 0.36 / Math.max(0.85, zoomRef.current);
      const next: [number, number, number] = [
        normalizeLon(drag.origRot[0] + dx * sensitivity),
        clampGlobeLat(drag.origRot[1] - dy * sensitivity),
        drag.origRot[2],
      ];

      rotationRef.current = next;
      if (!shouldRunLoop) renderGlobeFrame(performance.now());
      return;
    }

    if (event.pointerType === "touch") return;
    if (holdAfterDragRef.current && !pointerOnGlobe(x, y)) {
      holdAfterDragRef.current = false;
      hoverPointRef.current = null;
      updateGlobeHover(null);
      return;
    }
    hoverPointRef.current = { x, y };
    updateGlobeHover(hitTestGlobe(x, y, true));
  };

  const finishDrag = (event: ReactPointerEvent<HTMLCanvasElement>) => {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId || lostCaptureInsideCanvas(event)) return;
    dragRef.current = null;
    setIsDragging(false);
    if (event.pointerType === "touch") updateGlobeHover(null);
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }

    const rect = event.currentTarget.getBoundingClientRect();
    const x = event.clientX - rect.left, y = event.clientY - rect.top;
    holdAfterDragRef.current = event.type === "pointerup" && drag.moved &&
      event.pointerType === "mouse" && pointerOnGlobe(x, y);
    if (event.type === "pointerup" && !drag.moved && drag.button === 0) {
      const hit = hitTestGlobe(x, y);
      if (hit?.kind === "country" && hit.countryCode) {
        onSelectCountry(selectedCountry === hit.countryCode ? null : hit.countryCode);
      }
    }
  };

  const handleDoubleClick = (event: ReactMouseEvent<HTMLCanvasElement>) => {
    if (!onJumpToCountry) return;
    const rect = event.currentTarget.getBoundingClientRect();
    const hit = hitTestGlobe(event.clientX - rect.left, event.clientY - rect.top);
    if (hit?.kind === "country" && hit.countryCode) {
      onJumpToCountry(hit.countryCode);
    }
  };

  const resetCamera = useCallback(() => {
    cancelEntryAndFlyTo();
    setGlobeAutoRotate(false);
    rotationRef.current = computeInitialGlobeRotation(routerOrigin);
    setCameraPosition("");
    zoomRef.current = 1;
    setZoom(1);
    offscreenKeyRef.current = "";
    if (!shouldRunLoop) renderGlobeFrame(performance.now());
  }, [cancelEntryAndFlyTo, routerOrigin, shouldRunLoop, renderGlobeFrame]);

  useMapTouchGestures(canvasRef, true, isFullscreen, () => {
    cancelEntryAndFlyTo();
    dragRef.current = null;
    setIsDragging(false);
    holdAfterDragRef.current = false;
    hoverPointRef.current = null;
    updateGlobeHover(null);
  }, (previous, current) => stepZoom(current.distance / previous.distance));

  const [cameraPosition, setCameraPosition] = useState("");
  const centerCountry = () => {
    const [lon, lat] = rotationRef.current;
    return findCountryAtLonLat(countries, -lon, -lat);
  };
  const rotateCamera = (dx: number, dy: number) => {
    cancelEntryAndFlyTo();
    userInteractedRef.current = true;
    setGlobeAutoRotate(false);
    const [lon, lat, roll] = rotationRef.current;
    const step = 12 / Math.max(1, zoomRef.current);
    rotationRef.current = [normalizeLon(lon + dx * step), clampGlobeLat(lat + dy * step), roll];
    setCameraPosition(`Centered on ${centerCountry()?.name || "open water"}.`);
    if (!shouldRunLoop) renderGlobeFrame(performance.now());
  };

  const toggleRotation = () => {
    if (!autoRotateEnabled) {
      holdAfterDragRef.current = false;
      hoverPointRef.current = null;
      updateGlobeHover(null);
    }
    setGlobeAutoRotate(!autoRotateEnabled);
  };

  return (
    <div
      ref={wrapRef}
      data-zoom={zoom.toFixed(2)}
      data-arcs-visible={rankedVisibleCount}
      data-arcs-total={allArcs.length}
      data-globe-renderer={webglActive ? "webgl2" : "canvas2d"}
      className={`world-map-globe-stage relative w-full overflow-hidden rounded-lg bg-kumo-recessed/50 ring-1 ring-inset ring-kumo-hairline select-none ${
        isFullscreen ? "min-h-0 flex-1 touch-none overscroll-contain"
          : compact ? "mx-auto aspect-square max-w-[390px] touch-pan-y"
          : "aspect-square max-h-[540px] min-h-[360px] touch-pan-y lg:min-h-[420px]"
      }`}
      onMouseDown={e => {
        if (e.button === 1) e.preventDefault();
      }}
      onAuxClick={e => {
        if (e.button === 1) e.preventDefault();
      }}
    >
      <canvas
        ref={canvasRef}
        role="img"
        tabIndex={0}
        aria-label="Interactive 3D traffic globe"
        onPointerLeave={event => {
          if (!event.currentTarget.hasPointerCapture(event.pointerId)) finishDrag(event);
          holdAfterDragRef.current = false;
          hoverPointRef.current = null;
          updateGlobeHover(null);
        }}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={finishDrag}
        onPointerCancel={finishDrag}
        onLostPointerCapture={finishDrag}
        onDoubleClick={handleDoubleClick}
        aria-description={`Arrow keys rotate the globe. Enter selects the centered country. Plus and minus zoom. R resets the view.${reducedMotion ? "" : " Space toggles auto-rotation."}`}
        aria-keyshortcuts={reducedMotion ? undefined : "Space"}
        onBlur={() => setCameraPosition("")}
        onKeyDown={event => {
          if (event.key === "Enter" && !event.ctrlKey && !event.altKey && !event.metaKey) {
            event.preventDefault();
            const country = centerCountry();
            if (!event.repeat && country?.alpha2) onSelectCountry(selectedCountry === country.alpha2 ? null : country.alpha2);
          } else handleCameraKey(event, rotateCamera, stepZoom, resetCamera, reducedMotion ? undefined : toggleRotation);
        }}
        className={`absolute inset-0 z-[2] block size-full outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-kumo-brand ${
          isDragging ? "cursor-grabbing" : hover?.kind === "country" ? "cursor-pointer" : "cursor-grab"
        }`}
      />
      <span className="sr-only" role="status">
        {cameraPosition} {selectedCountry ? `Selected country: ${geoByCode.get(selectedCountry)?.country_name || selectedCountry}.` : "No country selected."}
      </span>
      <canvas
        ref={webglCanvasRef}
        data-globe-webgl="true"
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 z-[1] block size-full"
      />

      {showRouteTicker && (
        <RouteTickerOverlay
          routes={topLiveRoutes}
          routerOrigin={routerOrigin}
          selectedCountry={selectedCountry}
          onSelectCountry={onSelectCountry}
        />
      )}

      <MapCameraToolbar
        zoom={zoom}
        minZoom={GLOBE_MIN_ZOOM}
        maxZoom={GLOBE_MAX_ZOOM}
        showAutoRotate={!reducedMotion}
        autoRotateEnabled={autoRotateEnabled}
        isFullscreen={isFullscreen}
        onZoomIn={() => stepZoom(1.3)}
        onZoomOut={() => stepZoom(1 / 1.3)}
        onReset={resetCamera}
        onToggleAutoRotate={toggleRotation}
        onToggleFullscreen={onToggleFullscreen}
      />

      {hover && (
        <MapHoverTooltip hover={hover} routerOrigin={routerOrigin} width={width} height={height} />
      )}
    </div>
  );
}

export function WorldMap({
  geo,
  arcs,
  nodeLocations,
  topDomains = [],
  hasCity,
  localOrigin,
  mode,
  arcBudget = "top24",
  selectedCountry,
  externalHoveredCountry = null,
  focusTarget = null,
  active = true,
  paused = false,
  compact = false,
  onHoverCountryChange,
  onSelectCountry,
  onJumpToCountry,
}: WorldMapProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const map2DWrapRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const offscreen2DRef = useRef<HTMLCanvasElement | null>(null);
  const offscreen2DKeyRef = useRef<string>("");
  const arcGraceRef = useRef({ scope: "", entries: new Map<string, { arc: ObserveTrafficArc; lastActiveAt: number }>() });
  const journeyActivityAlpha2DRef = useRef<Map<string, number>>(new Map());
  const arcFocusAlpha2DRef = useRef<Map<string, number>>(new Map());
  const markerFocusAlpha2DRef = useRef<Map<string, number>>(new Map());
  const textWidthCache2DRef = useRef<Map<string, number>>(new Map());
  const last2DFrameMsRef = useRef<number | null>(null);

  const [size, setSize] = useState({ width: 0, height: 0, pixelRatio: 1 });
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [isFallbackFullscreen, setIsFallbackFullscreen] = useState(false);
  const { isDark, reducedMotion, tabHidden, themeVersion } = useObserveThemeAndMotion();
  const [inViewport, setInViewport] = useState(false);
  const visible = active && inViewport && !tabHidden;
  const [hover, setHover] = useState<MapHover | null>(null);
  const [globeHoveredCountry, setGlobeHoveredCountry] = useState<string | null>(null);
  const hoveredCountryCode = mode === "2d" ? hover?.countryCode ?? null : globeHoveredCountry;
  const effectiveHoveredCountry = hoveredCountryCode || externalHoveredCountry || null;
  useEffect(() => {
    onHoverCountryChange?.(hoveredCountryCode);
  }, [hoveredCountryCode, onHoverCountryChange]);

  useEffect(() => {
    const canvas = containerRef.current?.querySelector("canvas");
    if (!canvas) return;
    const intersection = new IntersectionObserver(entries => setInViewport(entries[entries.length - 1]!.isIntersecting));
    const measure = (entries?: ResizeObserverEntry[]) => {
      const box = entries?.[entries.length - 1]?.contentRect;
      const width = box ? Math.round(box.width) : canvas.clientWidth;
      const height = box ? Math.round(box.height) : canvas.clientHeight;
      const pixelRatio = Math.min(window.devicePixelRatio || 1, Math.sqrt(MAX_MAP_PIXELS / Math.max(1, width * height)));
      setSize(prev => prev.width === width && prev.height === height && prev.pixelRatio === pixelRatio
        ? prev : { width, height, pixelRatio });
    };
    const resize = new ResizeObserver(entries => measure(entries));
    let resolution = matchMedia(`(resolution: ${window.devicePixelRatio}dppx)`);
    const onDensityChange = () => {
      measure();
      resolution = matchMedia(`(resolution: ${window.devicePixelRatio}dppx)`);
      resolution.addEventListener("change", onDensityChange, { once: true });
    };
    resolution.addEventListener("change", onDensityChange, { once: true });
    resize.observe(canvas);
    intersection.observe(canvas);
    return () => {
      resize.disconnect();
      intersection.disconnect();
      resolution.removeEventListener("change", onDensityChange);
    };
  }, [mode]);

  useEffect(() => {
    if (!isFullscreen) return;
    const map = containerRef.current;
    const canvas = map?.querySelector("canvas");
    canvas?.focus({ preventScroll: true });
    return () => {
      if (document.activeElement === canvas) {
        map?.querySelector<HTMLButtonElement>('[aria-label="Toggle fullscreen map"]')?.focus({ preventScroll: true });
      }
    };
  }, [isFullscreen]);

  // Sync native Fullscreen API exit (e.g. Esc or browser chrome).
  useEffect(() => {
    const onFullscreenChange = () => {
      const el = containerRef.current;
      const nativeActive = Boolean(el && document.fullscreenElement === el);
      if (nativeActive) {
        setIsFallbackFullscreen(false);
        setIsFullscreen(true);
      } else {
        setIsFullscreen(prev => (prev ? false : prev));
        setIsFallbackFullscreen(false);
      }
    };
    document.addEventListener("fullscreenchange", onFullscreenChange);
    return () => document.removeEventListener("fullscreenchange", onFullscreenChange);
  }, []);

  // Esc key cleanly exits CSS viewport-fullscreen fallback.
  useEffect(() => {
    if (!isFallbackFullscreen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setIsFallbackFullscreen(false);
        setIsFullscreen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isFallbackFullscreen]);

  const toggleFullscreen = useCallback(async () => {
    const el = containerRef.current;
    if (!el) return;
    if (isFullscreen) {
      if (document.fullscreenElement === el && typeof document.exitFullscreen === "function") {
        try {
          await document.exitFullscreen();
        } catch {
          // Fall back to resetting state below.
        }
      }
      setIsFallbackFullscreen(false);
      setIsFullscreen(false);
      return;
    }
    if (typeof el.requestFullscreen === "function") {
      try {
        await el.requestFullscreen();
        setIsFallbackFullscreen(false);
        setIsFullscreen(true);
        return;
      } catch {
        // Native Fullscreen API rejected/unavailable — use seamless CSS viewport fullscreen fallback.
      }
    }
    setIsFallbackFullscreen(true);
    setIsFullscreen(true);
  }, [isFullscreen]);

  // 2D map pan/zoom camera state.
  const [map2DTransform, setMap2DTransform] = useState({ zoom: 1, panX: 0, panY: 0 });
  const lastMap2DFocusSeqRef = useRef(focusTarget?.seq ?? 0);
  const map2DTransformRef = useRef(map2DTransform);
  useLayoutEffect(() => { map2DTransformRef.current = map2DTransform; }, [map2DTransform]);
  const map2DDragRef = useRef<{
    pointerId: number;
    button: number;
    startX: number;
    startY: number;
    origPanX: number;
    origPanY: number;
    moved: boolean;
  } | null>(null);
  const [map2DDragging, setMap2DDragging] = useState(false);

  // Reset hover when switching between 3D Globe and 2D Map, and eagerly preload WebGL2 chunk on Globe mount.
  useEffect(() => {
    setHover(null);
    setGlobeHoveredCountry(null);
    if (mode !== "2d") {
      offscreen2DRef.current = null;
      offscreen2DKeyRef.current = "";
      map2DDragRef.current = null;
      setMap2DDragging(false);
      void preloadGlobeWebGL().catch(() => { /* Canvas 2D fallback stays active. */ });
    }
  }, [mode]);

  const mapColors = isDark ? MAP_PALETTE.dark : MAP_PALETTE.light;
  const strokeColors = useMemo(() => resolveMapStrokeColors(isDark), [isDark, themeVersion]);
  const countries = useMemo(() => getBundledWorldCountries(), []);

  const routerOrigin = useMemo(() => resolveLocalRouterOrigin(localOrigin), [localOrigin]);

  const radiatingArcs = useMemo(
    () => arcs.filter(arc =>
      isValidGeoCoord(arc.source_lat, arc.source_lon) && isValidGeoCoord(arc.dest_lat, arc.dest_lon),
    ),
    [arcs],
  );

  // Smart Top-N arc budget + hover-reveal for any country outside Top-N.
  const rankedArcs = useMemo(
    () =>
      selectVisibleArcs(radiatingArcs, {
        budget: arcBudget,
        selectedCountry,
        hoveredCountry: effectiveHoveredCountry,
      }),
    [radiatingArcs, arcBudget, selectedCountry, effectiveHoveredCountry],
  );

  // Grace retention for recently active arcs so flying packets never vanish abruptly when active_flows flickers 1->0 or drops out of Top-K.
  const arcFrame = useMemo(() => {
    const scopeKey = `${arcBudget}:${selectedCountry || ""}`;
    const previous = arcGraceRef.current;
    const graceMap = new Map(scopeKey === previous.scope && radiatingArcs.length ? previous.entries : undefined);
    const now = Date.now();
    const out: ObserveTrafficArc[] = [];
    const seen = new Set<string>();

    for (const arc of rankedArcs.visible) {
      const key = trafficArcKey(arc);
      seen.add(key);
      out.push(arc);
      if (arc.active_flows > 0) {
        graceMap.set(key, { arc, lastActiveAt: now });
      } else {
        const existing = graceMap.get(key);
        if (existing) {
          graceMap.set(key, { arc, lastActiveAt: existing.lastActiveAt });
        }
      }
    }

    for (const [key, entry] of graceMap) {
      if (now - entry.lastActiveAt > ARC_GRACE_TTL_MS) {
        graceMap.delete(key);
        continue;
      }
      if (!seen.has(key)) {
        seen.add(key);
        out.push({ ...entry.arc, active_flows: 0 });
      }
    }
    return { visible: out, grace: { scope: scopeKey, entries: graceMap } };
  }, [rankedArcs.visible, radiatingArcs.length, arcBudget, selectedCountry]);
  useLayoutEffect(() => { arcGraceRef.current = arcFrame.grace; }, [arcFrame]);
  const stableVisibleArcs = arcFrame.visible;

  const geoByCode = useMemo(() => {
    const map = new Map<string, ObserveGeoStat>();
    for (const item of geo) {
      if (item.country_code) map.set(item.country_code.toUpperCase(), item);
    }
    return map;
  }, [geo]);

  const maxCountryMetric = useMemo(() => {
    let max = 0;
    for (const item of geo) {
      const val = item.upload_bytes + item.download_bytes + item.flows * 1024;
      if (val > max) max = val;
    }
    return max;
  }, [geo]);

  // Top live routes for the floating ticker.
  const topLiveRoutes = useMemo(() => {
    return [...radiatingArcs]
      .sort(
        (a, b) =>
          b.active_flows - a.active_flows ||
          b.upload_bytes + b.download_bytes - (a.upload_bytes + a.download_bytes) ||
          b.flows - a.flows,
      )
      .slice(0, 3);
  }, [radiatingArcs]);

  // Limit landing ripples to the four busiest destinations so dense regions stay calm and uncluttered.
  const rippleCountryCodes = useMemo(() => {
    const ranked = [...geo]
      .filter(g => g.active_flows > 0 || g.flows > 0)
      .sort(
        (a, b) =>
          b.active_flows - a.active_flows ||
          b.upload_bytes + b.download_bytes - (a.upload_bytes + a.download_bytes),
      )
      .slice(0, 4);
    return new Set(ranked.map(g => g.country_code.toUpperCase()));
  }, [geo]);

  // Coherent 2D Natural Earth projection dynamically centered on LocalOrigin longitude.
  const map2DCenterLon = useMemo(() => computeMap2DCenterLon(routerOrigin.lon), [routerOrigin.lon]);

  const projection = useMemo(
    () => mode === "2d" && size.width && size.height
      ? createWorldProjection(countries, size.width, size.height, map2DCenterLon)
      : null,
    [mode, countries, size.width, size.height, map2DCenterLon],
  );

  useEffect(() => {
    if (!focusTarget || focusTarget.seq === lastMap2DFocusSeqRef.current) return;
    if (mode !== "2d") {
      lastMap2DFocusSeqRef.current = focusTarget.seq;
      return;
    }
    const point = projection?.([focusTarget.lon, focusTarget.lat]);
    if (!point) return;
    lastMap2DFocusSeqRef.current = focusTarget.seq;
    setMap2DTransform(prev => {
      const zoom = clampZoom(Math.max(prev.zoom, focusTarget.zoom ?? 1.65), MAP2D_MIN_ZOOM, MAP2D_MAX_ZOOM);
      const [panX, panY] = clampMap2DPan(size.width / 2 - point[0] * zoom, size.height / 2 - point[1] * zoom,
        size.width, size.height, zoom);
      return { zoom, panX, panY };
    });
  }, [focusTarget, mode, projection, size.width, size.height]);

  // Both projections use the same choropleth colors + normalized intensity map for smooth transitions.
  const targetCountryIntensities = useMemo(() => {
    const map = new Map<string, number>();
    for (const c of countries) {
      const stat = c.alpha2 ? geoByCode.get(c.alpha2) : undefined;
      const metric = stat ? stat.upload_bytes + stat.download_bytes + stat.flows * 1024 : 0;
      map.set(c.id, computeCountryTrafficIntensity(metric, maxCountryMetric));
    }
    return map;
  }, [countries, geoByCode, maxCountryMetric]);

  const countryFills = useMemo(() => {
    const fills = new Map<string, string>();
    for (const c of countries) {
      const stat = c.alpha2 ? geoByCode.get(c.alpha2) : undefined;
      const metric = stat ? stat.upload_bytes + stat.download_bytes + stat.flows * 1024 : 0;
      fills.set(c.id, pickChoroplethColor(metric, maxCountryMetric, mapColors.scale, mapColors.area));
    }
    return fills;
  }, [countries, geoByCode, maxCountryMetric, mapColors]);

  // Multi-target & city-level clusters per country (works with City MMDB AND country-only GeoIP).
  const countryClusters = useMemo(
    () => buildCountryTargetClusters(geo, stableVisibleArcs, nodeLocations, topDomains, countries),
    [geo, stableVisibleArcs, nodeLocations, topDomains, countries],
  );

  useLayoutEffect(() => { offscreen2DKeyRef.current = ""; }, [countryFills, projection, isDark, themeVersion]);
  const focusPaths = useMemo(() => {
    const pathFor = (code: string | null | undefined) => {
      const country = code && countries.find(country => country.alpha2 === code);
      if (!country || !projection || mode !== "2d") return null;
      const path = geoPath(projection)(country.geometry as GeoPermissibleObjects);
      return path ? new Path2D(path) : null;
    };
    return { hovered: pathFor(effectiveHoveredCountry), selected: pathFor(selectedCountry) };
  }, [projection, countries, mode, effectiveHoveredCountry, selectedCountry]);

  const originScreenPt = useMemo(() => {
    if (!projection || !routerOrigin.available) return null;
    const pt = projection([routerOrigin.lon, routerOrigin.lat]);
    return pt ? ([pt[0], pt[1]] as [number, number]) : null;
  }, [projection, routerOrigin]);

  // Smooth screen-space elevated quadratic Bezier journeys (2-hop proxy arcs stay paired as ONE continuous journey).
  const arcJourneys2D = useMemo<ArcJourney2D[]>(() => {
    if (!projection) return [];
    const out: ArcJourney2D[] = [];

    for (const arc of stableVisibleArcs) {
      const hasVia = isValidGeoCoord(arc.via_lat, arc.via_lon);
      const weight = Math.log1p(arc.upload_bytes + arc.download_bytes + arc.flows * 512);
      const viaCC = arc.via_country?.toUpperCase();
      const key = trafficArcKey(arc);
      const phaseOffset = stableHashPhase(key);

      const from: [number, number] = [arc.source_lon, arc.source_lat];
      const to: [number, number] = [arc.dest_lon, arc.dest_lat];

      const hasUpload = (arc.upload_bytes || 0) > 0;
      const hasDownload = (arc.download_bytes || 0) > 0;
      const inbound = arc.direction === "inbound";
      const peerCountry = trafficArcPeerCountry(arc);
      const peerCity = trafficArcPeerCity(arc) || undefined;
      const targetCount = Math.max(arc.target_count ?? 0, arc.top_targets?.length ?? 0, 1);
      const topTargets = arc.top_targets ?? [];

      const via: [number, number] | null = hasVia ? [arc.via_lon!, arc.via_lat!] : null;
      const first = via && buildMapArcLeg(from, via, projection, size.height, 30);
      const second = first && via && buildMapArcLeg(via, to, projection, size.height, 34);
      const leg1 = second ? first : buildMapArcLeg(from, to, projection, size.height, 34);
      if (!leg1) continue;
      out.push({
        key,
        leg1,
        leg2: second ?? undefined,
        split: second ? computeJourneySplit(leg1.length, second.length) : 1,
        verdict: arc.verdict,
        activeFlows: arc.active_flows,
        flows: arc.flows,
        weight,
        hasUpload,
        hasDownload,
        inbound,
        peerCountry,
        peerCity,
        viaCountry: viaCC,
        targetCount,
        topTargets,
        phaseOffset,
      });
    }
    return out;
  }, [stableVisibleArcs, projection, size.height]);

  // Subtle destination pinpoints (2–4.5px), city pins, and proxy node pins for 2D map.
  const destPins2D = useMemo(() => {
    if (!projection) return [];
    const list: {
      stat: ObserveGeoStat;
      cc: string;
      x: number;
      y: number;
      r: number;
      targetCount: number;
      cluster?: CountryTargetCluster;
    }[] = [];
    for (const stat of geo) {
      if (!isValidGeoCoord(stat.latitude, stat.longitude)) continue;
      const pt = projection([stat.longitude, stat.latitude]);
      if (!pt) continue;
      const cc = stat.country_code.toUpperCase();
      const metric = stat.upload_bytes + stat.download_bytes + stat.flows * 1024;
      const cluster = countryClusters.get(cc);
      list.push({
        stat,
        cc,
        x: pt[0],
        y: pt[1],
        r: computeDestinationPinRadius(metric, maxCountryMetric),
        targetCount: cluster?.targetCount ?? 1,
        cluster,
      });
    }
    return list;
  }, [geo, projection, maxCountryMetric, countryClusters]);

  const cityPins2D = useMemo(() => {
    if (!projection) return [];
    const list: { city: CountryCityPoint; stat?: ObserveGeoStat; x: number; y: number; r: number }[] = [];
    for (const cluster of countryClusters.values()) {
      if (cluster.cityPoints.length === 0) continue;
      const stat = geoByCode.get(cluster.countryCode);
      for (const city of cluster.cityPoints) {
        const pt = projection([city.lon, city.lat]);
        if (!pt) continue;
        const metric = city.uploadBytes + city.downloadBytes + city.flows * 1024;
        list.push({
          city,
          stat,
          x: pt[0],
          y: pt[1],
          r: Math.max(2.1, computeDestinationPinRadius(metric, maxCountryMetric) * 0.85),
        });
      }
    }
    return list;
  }, [countryClusters, geoByCode, projection, maxCountryMetric]);

  const { visibleCityPins: visibleCityPins2D, visibleDestPins: visibleDestPins2D } = useMemo(
    () => filterPinsForVisibleArcs(stableVisibleArcs, cityPins2D, destPins2D, effectiveHoveredCountry || selectedCountry),
    [stableVisibleArcs, cityPins2D, destPins2D, effectiveHoveredCountry, selectedCountry],
  );

  const nodePins2D = useMemo(() => {
    if (!projection) return [];
    const list: { node: NodeGeo; x: number; y: number }[] = [];
    for (const node of nodeLocations) {
      if (!isValidGeoCoord(node.location?.latitude, node.location?.longitude)) continue;
      const pt = projection([node.location.longitude!, node.location.latitude!]);
      if (!pt) continue;
      list.push({ node, x: pt[0], y: pt[1] });
    }
    return list;
  }, [nodeLocations, projection]);

  // Anchor zoom gestures on the pointer; full Global Traffic Map & fullscreen maps zoom directly on scroll wheel.
  useEffect(() => {
    if (mode !== "2d") return;
    const el = map2DWrapRef.current;
    if (!el) return;
    const handleWheel = (event: WheelEvent) => {
      const allowPlainWheel = !compact || isFullscreen;
      if (!allowPlainWheel && !event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      const normDeltaY = normalizeWheelDeltaY(event.deltaY, event.deltaMode);
      if (normDeltaY === 0) return;
      const rect = el.getBoundingClientRect();
      const focusX = event.clientX - rect.left;
      const focusY = event.clientY - rect.top;
      const sensitivity = event.ctrlKey || event.metaKey ? 0.008 : 0.0024;
      const factor = Math.exp(-normDeltaY * sensitivity);
      setMap2DTransform(prev =>
        computeZoomAroundPoint(
          prev.zoom,
          prev.zoom * factor,
          prev.panX,
          prev.panY,
          focusX,
          focusY,
          size.width,
          size.height,
        ),
      );
    };
    el.addEventListener("wheel", handleWheel, { passive: false });
    return () => el.removeEventListener("wheel", handleWheel);
  }, [compact, isFullscreen, mode, size.width, size.height]);

  // Re-clamp 2D pan if container resizes.
  useEffect(() => {
    setMap2DTransform(prev => {
      const [panX, panY] = clampMap2DPan(prev.panX, prev.panY, size.width, size.height, prev.zoom);
      if (panX === prev.panX && panY === prev.panY) return prev;
      return { ...prev, panX, panY };
    });
  }, [size.width, size.height]);

  const hasRoutesToAnimate = arcJourneys2D.length > 0 || Boolean(originScreenPt);
  const shouldAnimate2D =
    visible && mode === "2d" && !reducedMotion && !paused && size.width > 0 && size.height > 0 && hasRoutesToAnimate;

  const draw2DState = {
    size,
    countries,
    countryFills,
    countryClusters,
    projection,
    arcJourneys2D,
    destPins2D: visibleDestPins2D,
    cityPins2D: visibleCityPins2D,
    rippleCountryCodes,
    nodePins2D,
    originScreenPt,
    routerOrigin,
    isDark,
    reducedMotion,
    paused,
    compact,
    isFullscreen,
    selectedCountry,
    hoveredCountryCode: effectiveHoveredCountry,
    bubbleColor: mapColors.bubble,
    areaColor: mapColors.area,
    strokeColors,
    transform: map2DTransform,
    focusPaths,
  };

  const draw2DStateRef = useRef(draw2DState);
  useLayoutEffect(() => { draw2DStateRef.current = draw2DState; });

  const drawCanvas2D = useCallback((nowMs: number) => {
    const canvas = canvasRef.current;
    const st = draw2DStateRef.current;
    if (!canvas || !st.projection) return;

    const dpr = st.size.pixelRatio;
    const targetW = Math.round(st.size.width * dpr);
    const targetH = Math.round(st.size.height * dpr);
    if (canvas.width !== targetW || canvas.height !== targetH) {
      canvas.width = targetW;
      canvas.height = targetH;
      offscreen2DKeyRef.current = "";
    }
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const { zoom, panX, panY } = st.transform;
    const invSqrtZoom = 1 / Math.sqrt(Math.max(1, zoom));
    const staticMode = st.reducedMotion || st.paused;
    const sec = nowMs / 1000;
    const prev2DMs = last2DFrameMsRef.current;
    const frameDt = prev2DMs === null ? 0.016 : Math.max(0, Math.min((nowMs - prev2DMs) / 1000, 0.05));
    last2DFrameMsRef.current = nowMs;
    const activeFocusCC = st.hoveredCountryCode || st.selectedCountry;

    // Hover and selection are painted over the cached geography.
    const cacheKey = `${targetW}x${targetH}:${zoom.toFixed(3)}:${panX.toFixed(1)},${panY.toFixed(1)}`;
    if (typeof document !== "undefined") {
      if (!offscreen2DRef.current) {
        offscreen2DRef.current = document.createElement("canvas");
      }
      const off = offscreen2DRef.current;
      if (off.width !== targetW || off.height !== targetH) {
        off.width = targetW;
        off.height = targetH;
        offscreen2DKeyRef.current = "";
      }
      if (offscreen2DKeyRef.current !== cacheKey) {
        const octx = off.getContext("2d");
        if (octx) {
          octx.save();
          octx.setTransform(dpr, 0, 0, dpr, 0, 0);
          octx.clearRect(0, 0, st.size.width, st.size.height);
          octx.translate(panX, panY);
          octx.scale(zoom, zoom);

          paintFlatBase(octx, st, st.projection, invSqrtZoom);

          octx.restore();
          offscreen2DKeyRef.current = cacheKey;
        }
      }
    }

    ctx.save();
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, targetW, targetH);
    if (offscreen2DRef.current && offscreen2DKeyRef.current === cacheKey) {
      ctx.drawImage(offscreen2DRef.current, 0, 0);
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    // Apply 2D zoom/pan transform for map-anchored paths & markers.
    ctx.save();
    ctx.translate(panX, panY);
    ctx.scale(zoom, zoom);

    if (st.focusPaths.hovered) {
      ctx.fillStyle = st.isDark ? "rgba(56, 189, 248, 0.14)" : "rgba(37, 99, 235, 0.1)";
      ctx.fill(st.focusPaths.hovered);
      ctx.strokeStyle = st.strokeColors.originColor;
      ctx.lineWidth = 1.4 * invSqrtZoom;
      ctx.stroke(st.focusPaths.hovered);
    }
    if (st.focusPaths.selected) {
      ctx.strokeStyle = st.isDark ? "#38bdf8" : "#0051c3";
      ctx.lineWidth = 1.8 * invSqrtZoom;
      ctx.stroke(st.focusPaths.selected);
    }

    // 1. Coherent screen-space quadratic Bezier journeys + continuous multi-hop tapered comet trails.
    const totalLegs2D = st.arcJourneys2D.reduce((acc, j) => acc + (j.leg2 ? 2 : 1), 0);
    const denseScale = totalLegs2D > 55 ? 0.62 : totalLegs2D > 32 ? 0.78 : 1;
    const placed2DArrows: Array<{ x: number; y: number }> = [];
    const arrowClearance2D = (x: number, y: number, minDist: number): boolean => {
      if (minDist <= 0) return true;
      const minSq = minDist * minDist;
      for (let a = 0; a < placed2DArrows.length; a++) {
        const prev = placed2DArrows[a]!;
        const dx = prev.x - x;
        const dy = prev.y - y;
        if (dx * dx + dy * dy < minSq) return false;
      }
      return true;
    };

    const activityMap2D = journeyActivityAlpha2DRef.current;
    const seenKeys2D = new Set<string>();
    const lerpStep2D = frameDt / ARC_ACTIVITY_LERP_SEC;
    const arrowOutline2D = st.isDark ? "rgba(11, 17, 28, 0.82)" : "#ffffff";
    const uploadArrowColor2D = st.isDark ? "#c084fc" : st.strokeColors.hop1Color;

    const draw2DLegTrackAndArrows = (
      leg: MapArcLeg,
      journey: ArcJourney2D,
      hop: 1 | 2,
      liveAlpha: number,
      matchesFocus: boolean,
      isExplicitFocus2D: boolean,
      focusBoost: number,
      baseWidth: number,
    ) => {
      const color = pickArcColor(journey.verdict, hop, st.strokeColors, journey.inbound);
      const tracePath = () => {
        ctx.beginPath();
        for (const { points } of leg.segments) {
          ctx.moveTo(points[0]![0], points[0]![1]);
          for (let k = 1; k < points.length; k++) {
            ctx.lineTo(points[k]![0], points[k]![1]);
          }
        }
        ctx.stroke();
      };

      const glowFactor = Math.max(liveAlpha, isExplicitFocus2D ? 1 : 0);
      if (glowFactor > 0.01 && journey.verdict !== "block") {
        ctx.strokeStyle = color;
        ctx.lineWidth = baseWidth + 4.0 * invSqrtZoom;
        ctx.globalAlpha = (st.isDark ? 0.16 : 0.09) * denseScale * focusBoost * glowFactor;
        tracePath();
      }

      const dimmedByFilter2D = Boolean(activeFocusCC && !matchesFocus);
      const mainAlpha2D = computeArcTrackAlpha(liveAlpha, st.isDark, denseScale, focusBoost, dimmedByFilter2D);
      ctx.strokeStyle = color;
      ctx.lineWidth = baseWidth;
      ctx.globalAlpha = mainAlpha2D;
      if (staticMode || journey.verdict === "block") {
        ctx.setLineDash([5 * invSqrtZoom, 4 * invSqrtZoom]);
      }
      tracePath();
      ctx.setLineDash([]);

      const span2D = leg.length;
      if (span2D * zoom >= 26 && (!activeFocusCC || matchesFocus)) {
        const screenArrowFactor = Math.min(2.2, Math.pow(Math.max(0.85, zoom), 0.72));
        const arrowWorldScale = screenArrowFactor / Math.max(0.5, zoom);
        const arrowScale = (isExplicitFocus2D ? 1.2 : 1) * Math.max(0.8, denseScale) * arrowWorldScale;
        const arrowLen = 7.8 * arrowScale;
        const arrowWid = 6.6 * arrowScale;
        const arrowAlpha = Math.min(0.96, mainAlpha2D + 0.28);
        const minDist2D = isExplicitFocus2D ? 0 : 18 * arrowWorldScale;
        const isBidir =
          journey.hasUpload && journey.hasDownload && journey.verdict !== "block" && span2D * zoom >= 42;
        const forwardColor = journey.inbound ? color : uploadArrowColor2D;
        const reverseColor = journey.inbound ? uploadArrowColor2D : color;
        const tCandidates = [0.5, 0.66, 0.36, 0.78];

        if (isBidir) {
          const dt = Math.min(0.095, Math.max(0.036, (6.8 * arrowWorldScale) / Math.max(60, span2D)));
          for (const tMid of tCandidates) {
            const fwd = samplePolylineTangent2D(leg, Math.min(0.9, tMid + dt));
            const bwd = samplePolylineTangent2D(leg, Math.max(0.1, tMid - dt));
            if (!fwd || !bwd) continue;
            if (!arrowClearance2D(fwd.x, fwd.y, minDist2D) || !arrowClearance2D(bwd.x, bwd.y, minDist2D)) {
              continue;
            }
            drawCanvasArrowhead(
              ctx,
              fwd.x,
              fwd.y,
              fwd.angle,
              forwardColor,
              arrowOutline2D,
              arrowLen,
              arrowWid,
              arrowAlpha,
            );
            drawCanvasArrowhead(
              ctx,
              bwd.x,
              bwd.y,
              bwd.angle + Math.PI,
              reverseColor,
              arrowOutline2D,
              arrowLen,
              arrowWid,
              arrowAlpha,
            );
            placed2DArrows.push({ x: fwd.x, y: fwd.y }, { x: bwd.x, y: bwd.y });
            break;
          }
        } else {
          for (const tMid of tCandidates) {
            const mid = samplePolylineTangent2D(leg, tMid);
            if (!mid) continue;
            if (!arrowClearance2D(mid.x, mid.y, minDist2D)) continue;
            const forwardBytes = journey.inbound ? journey.hasDownload : journey.hasUpload;
            const reverseBytes = journey.inbound ? journey.hasUpload : journey.hasDownload;
            const reverse = reverseBytes && !forwardBytes && journey.verdict !== "block";
            drawCanvasArrowhead(
              ctx,
              mid.x,
              mid.y,
              reverse ? mid.angle + Math.PI : mid.angle,
              reverse ? reverseColor : forwardBytes ? forwardColor : color,
              arrowOutline2D,
              arrowLen,
              arrowWid,
              arrowAlpha,
            );
            placed2DArrows.push({ x: mid.x, y: mid.y });
            break;
          }
        }
      }
    };

    for (let i = 0; i < st.arcJourneys2D.length; i++) {
      const journey = st.arcJourneys2D[i]!;
      seenKeys2D.add(journey.key);

      const targetAlpha = journey.activeFlows > 0 ? 1 : 0;
      let liveAlpha: number;
      if (staticMode || !activityMap2D.has(journey.key)) {
        liveAlpha = targetAlpha;
      } else {
        const prev = activityMap2D.get(journey.key)!;
        liveAlpha =
          prev < targetAlpha
            ? Math.min(targetAlpha, prev + lerpStep2D)
            : Math.max(targetAlpha, prev - lerpStep2D);
      }
      activityMap2D.set(journey.key, liveAlpha);

      const matchesFocus =
        !activeFocusCC || journey.peerCountry === activeFocusCC || journey.viaCountry === activeFocusCC;
      const isExplicitFocus2D = Boolean(activeFocusCC && matchesFocus);
      const focusDt2D = staticMode ? 0 : frameDt;
      const arcFocus2D = stepDampedAlpha(
        arcFocusAlpha2DRef.current.get(journey.key) ?? (matchesFocus ? 1 : 0),
        matchesFocus ? 1 : 0,
        focusDt2D,
        FOCUS_DAMP_TAU_SEC,
      );
      arcFocusAlpha2DRef.current.set(journey.key, arcFocus2D);
      const focusBoost = 0.22 + (isExplicitFocus2D ? 1.08 : 0.78) * arcFocus2D;
      const baseWidth =
        Math.max(0.95, Math.min(2.6, (1.0 + journey.weight * 0.085) * denseScale)) *
        invSqrtZoom *
        (isExplicitFocus2D ? 1.35 : 1);

      ctx.save();
      ctx.lineCap = "round";
      ctx.lineJoin = "round";

      if (journey.leg2) {
        draw2DLegTrackAndArrows(
          journey.leg1,
          journey,
          1,
          liveAlpha,
          matchesFocus,
          isExplicitFocus2D,
          focusBoost,
          baseWidth,
        );
        draw2DLegTrackAndArrows(
          journey.leg2,
          journey,
          2,
          liveAlpha,
          matchesFocus,
          isExplicitFocus2D,
          focusBoost,
          baseWidth,
        );
      } else {
        draw2DLegTrackAndArrows(
          journey.leg1,
          journey,
          2,
          liveAlpha,
          matchesFocus,
          isExplicitFocus2D,
          focusBoost,
          baseWidth,
        );
      }

      // Radiant optical-fiber waveguide light-streams gliding along 2D arcs (smoothly damped during region inspect).
      if (!staticMode && liveAlpha > 0.01 && journey.verdict !== "block" && arcFocus2D > 0.015) {
        const hasTwoHops = Boolean(journey.leg2);
        const speed = hasTwoHops ? CALM_WORLD_ARC_SPEED * 0.82 : CALM_WORLD_ARC_SPEED * 1.05;
        const tailSteps = hasTwoHops ? 16 : 12;
        const tailSpan = hasTwoHops ? 0.22 : 0.28;
        const downloadColor = pickArcColor(journey.verdict, 2, st.strokeColors);
        const multiWave2D = journey.activeFlows >= 2 || isExplicitFocus2D;

        const sampleJourney2D = (u: number) => {
          if (!journey.leg2) return sampleMapArcLeg(journey.leg1, u);
          if (u < journey.split) return sampleMapArcLeg(journey.leg1, u / journey.split);
          return sampleMapArcLeg(journey.leg2, (u - journey.split) / (1 - journey.split));
        };

        const dirs: Array<{ reverse: boolean; pulseColor: string; phaseShift: number }> = [];
        if (journey.hasUpload) {
          dirs.push({ reverse: journey.inbound, pulseColor: st.strokeColors.hop1Color, phaseShift: 0 });
        }
        if (journey.hasDownload) {
          dirs.push({ reverse: !journey.inbound, pulseColor: downloadColor, phaseShift: 0.5 });
        }
        if (!dirs.length) {
          dirs.push({ reverse: false, pulseColor: downloadColor, phaseShift: 0 });
        }

        const tailHalfW = 0.26 * invSqrtZoom;
        const headHalfW = Math.max(1.3 * invSqrtZoom, baseWidth * 0.82);
        const ribbonBaseAlpha = (st.isDark ? 0.94 : 0.78) * arcFocus2D;
        const prevComposite = ctx.globalCompositeOperation;
        if (st.isDark) ctx.globalCompositeOperation = "lighter";

        for (const dir of dirs) {
          const waveCount = multiWave2D ? 2 : 1;
          const rgb = cssColorToRgb(dir.pulseColor);
          for (let w = 0; w < waveCount; w++) {
            const rawPhase = (sec * speed + journey.phaseOffset + dir.phaseShift + w * 0.5) % 1;
            const headU = dir.reverse ? 1 - rawPhase : rawPhase;
            const edgeFade = computeContinuousEdgeFade(rawPhase) * liveAlpha;
            if (edgeFade <= 0.01) continue;

            const run: Array<{ x: number; y: number; frac: number; alpha: number }> = [];
            const flush = () => {
              if (run.length >= 2) {
                drawGlobeTaperedRibbon(
                  ctx,
                  run,
                  rgb,
                  ribbonBaseAlpha * edgeFade * (w === 0 ? 1 : 0.72),
                  tailHalfW,
                  headHalfW * (w === 0 ? 1 : 0.85),
                  st.isDark,
                );
              }
              run.length = 0;
            };
            let previous: MapArcLeg["segments"][number] | undefined;
            for (let s = tailSteps; s >= 0; s--) {
              const back = (s / tailSteps) * tailSpan;
              const u = dir.reverse ? headU + back : headU - back;
              if (u < 0 || u > 1) continue;
              const pt = sampleJourney2D(u);
              if (!pt) continue;
              if (previous && previous !== pt.segment) {
                const end = previous.points.at(dir.reverse ? 0 : -1)!;
                const start = pt.segment.points.at(dir.reverse ? -1 : 0)!;
                if (Math.hypot(end[0] - start[0], end[1] - start[1]) > 0.01) flush();
              }
              previous = pt.segment;
              run.push({ x: pt.x, y: pt.y, frac: 1 - s / tailSteps, alpha: 1 });
            }
            flush();
          }
        }
        ctx.globalCompositeOperation = prevComposite;
      }
      ctx.restore();
    }

    for (const [k, v] of activityMap2D) {
      if (!seenKeys2D.has(k) && v <= 0.001) {
        activityMap2D.delete(k);
      }
    }

    ctx.restore(); // Exit map zoom/pan so markers & pill labels stay crisp at 1:1 pixel scale.

    // 2. Visible-arc-locked destination & city beacons with screen-space de-cluttering + smooth focus fade labels.
    const countriesWithMultiCities2D = new Set<string>();
    for (let i = 0; i < st.cityPins2D.length; i++) {
      countriesWithMultiCities2D.add(st.cityPins2D[i]!.city.countryCode);
    }
    const markerFocus2D = markerFocusAlpha2DRef.current;
    const focusDt2D = staticMode ? 0 : frameDt;

    for (let i = 0; i < st.destPins2D.length; i++) {
      const pin = st.destPins2D[i]!;
      if (countriesWithMultiCities2D.has(pin.cc)) continue;
      const sx = pin.x * zoom + panX;
      const sy = pin.y * zoom + panY;
      if (sx < -20 || sx > st.size.width + 20 || sy < -20 || sy > st.size.height + 20) continue;
      const highlighted = !activeFocusCC || activeFocusCC === pin.cc;
      const pinAlpha = stepDampedAlpha(
        markerFocus2D.get(`cc2d:${pin.cc}`) ?? (highlighted ? 1 : 0.2),
        highlighted ? 1 : 0.2,
        focusDt2D,
        FOCUS_DAMP_TAU_SEC,
      );
      markerFocus2D.set(`cc2d:${pin.cc}`, pinAlpha);
      const isExplicit = pin.cc === st.hoveredCountryCode || pin.cc === st.selectedCountry;
      const prominent = i < 18 || isExplicit;
      const withRipple = (st.rippleCountryCodes.has(pin.cc) || isExplicit) && pinAlpha > 0.45;
      drawDestinationPin(
        ctx,
        sx,
        sy,
        pin.r,
        st.bubbleColor,
        st.isDark,
        pinAlpha,
        true,
        prominent,
        withRipple,
        staticMode,
        sec,
        stableHashPhase(pin.cc),
        1,
        pin.targetCount,
      );
    }

    const projectedCities2D: Array<{
      cp: (typeof st.cityPins2D)[number];
      x: number;
      y: number;
      focusAlpha: number;
      isExplicit: boolean;
      priority: number;
    }> = [];
    for (let i = 0; i < st.cityPins2D.length; i++) {
      const cp = st.cityPins2D[i]!;
      const sx = cp.x * zoom + panX;
      const sy = cp.y * zoom + panY;
      if (sx < -20 || sx > st.size.width + 20 || sy < -20 || sy > st.size.height + 20) continue;
      const highlighted = !activeFocusCC || activeFocusCC === cp.city.countryCode;
      const focusAlpha = stepDampedAlpha(
        markerFocus2D.get(`city2d:${cp.city.key}`) ?? (highlighted ? 1 : 0),
        highlighted ? 1 : 0,
        focusDt2D,
        FOCUS_DAMP_TAU_SEC,
      );
      markerFocus2D.set(`city2d:${cp.city.key}`, focusAlpha);
      const isExplicit = cp.city.countryCode === st.hoveredCountryCode || cp.city.countryCode === st.selectedCountry;
      const metric = cp.city.uploadBytes + cp.city.downloadBytes + cp.city.flows * 1024;
      const priority =
        (isExplicit ? 10_000 : 0) +
        (cp.city.activeFlows > 0 ? 2_000 + cp.city.activeFlows * 4 : 100) +
        Math.log1p(metric) * 10;
      projectedCities2D.push({ cp, x: sx, y: sy, focusAlpha, isExplicit, priority });
    }

    const keptCities2D = declutterScreenPoints(projectedCities2D, 9);
    const labelCandidates2D: LabelCandidate[] = [];
    const labelAlpha2D = new Map<string, number>();
    const font2DPx = 10.2;
    const cityFont2D = `500 ${font2DPx}px system-ui, -apple-system, sans-serif`;
    const textWidthCache2D = textWidthCache2DRef.current;
    ctx.save();
    ctx.font = cityFont2D;
    for (let i = 0; i < keptCities2D.length; i++) {
      const { cp, x: sx, y: sy, focusAlpha, isExplicit, priority } = keptCities2D[i]!;
      drawDestinationPin(
        ctx,
        sx,
        sy,
        cp.r,
        st.bubbleColor,
        st.isDark,
        0.22 + 0.78 * focusAlpha,
        true,
        true,
        focusAlpha > 0.45 && cp.city.activeFlows > 0 && (isExplicit || i < 8),
        staticMode,
        sec,
        stableHashPhase(cp.city.key),
        1,
        cp.city.targetCount,
      );
      if ((isExplicit || zoom >= 1.35 || i < 8) && focusAlpha > 0.04 && !isRawCoordinateLabel(cp.city.city)) {
        const text = cp.city.city.trim();
        const key = `city2d:${cp.city.key}`;
        labelAlpha2D.set(key, focusAlpha);
        labelCandidates2D.push({
          key,
          text,
          anchorX: sx,
          anchorY: sy,
          width: measureCachedTextWidth(t => ctx.measureText(t).width, cityFont2D, text, textWidthCache2D),
          height: font2DPx + 2,
          priority: priority * (0.25 + 0.75 * focusAlpha),
        });
      }
    }
    ctx.restore();

    // 3. Proxy Node Relay Hubs (glowing purple diamonds).
    const proxyFont2D = `600 ${font2DPx}px system-ui, -apple-system, sans-serif`;
    ctx.save();
    ctx.font = proxyFont2D;
    for (let i = 0; i < st.nodePins2D.length; i++) {
      const pin = st.nodePins2D[i]!;
      const sx = pin.x * zoom + panX;
      const sy = pin.y * zoom + panY;
      if (sx < -20 || sx > st.size.width + 20 || sy < -20 || sy > st.size.height + 20) continue;
      drawProxyDiamond(
        ctx,
        sx,
        sy,
        st.strokeColors.hop1Color,
        st.isDark,
        staticMode,
        sec,
        stableHashPhase(pin.node.node_id || pin.node.node_name),
        1,
      );
      const nodeLabel = pin.node.location.city?.trim() || "";
      if (!st.compact && !isRawCoordinateLabel(nodeLabel)) {
        labelCandidates2D.push({
          key: `node2d:${pin.node.node_id || pin.node.node_name}`,
          text: nodeLabel,
          anchorX: sx,
          anchorY: sy,
          width: measureCachedTextWidth(t => ctx.measureText(t).width, proxyFont2D, nodeLabel, textWidthCache2D),
          height: font2DPx + 2,
          priority: 5_000,
        });
      }
    }
    ctx.restore();

    // 4. Local Router Beacon.
    let routerBounds2D: ReturnType<typeof drawRouterBeacon> | null = null;
    if (st.originScreenPt) {
      const ox = st.originScreenPt[0] * zoom + panX;
      const oy = st.originScreenPt[1] * zoom + panY;
      if (ox >= -30 && ox <= st.size.width + 30 && oy >= -30 && oy <= st.size.height + 30) {
        routerBounds2D = drawRouterBeacon(
          ctx,
          ox,
          oy,
          st.routerOrigin.label,
          st.size.width,
          st.size.height,
          st.isDark,
          staticMode,
          sec,
          st.strokeColors,
          1,
          1,
          false,
          textWidthCache2D,
        );
      }
    }

    if (labelCandidates2D.length > 0) {
      const exclusions2D: LabelRect[] = [];
      if (st.originScreenPt) {
        const ox = st.originScreenPt[0] * zoom + panX;
        const oy = st.originScreenPt[1] * zoom + panY;
        if (ox >= -30 && ox <= st.size.width + 30 && oy >= -30 && oy <= st.size.height + 30) {
          exclusions2D.push({ left: ox - 18, top: oy - 18, right: ox + 18, bottom: oy + 18 });
        }
      }
      if (routerBounds2D) {
        exclusions2D.push({
          left: routerBounds2D.left - 6,
          top: routerBounds2D.top - 16,
          right: routerBounds2D.right + 6,
          bottom: routerBounds2D.bottom + 6,
        });
      }
      if (!st.compact && st.size.width >= 768) {
        exclusions2D.push({ left: 0, top: st.size.height - 130, right: 244, bottom: st.size.height });
      }
      exclusions2D.push({ left: st.size.width - 216, top: st.size.height - 54, right: st.size.width, bottom: st.size.height });
      if (st.isFullscreen) {
        exclusions2D.push({ left: 0, top: 0, right: 64, bottom: 64 });
      }
      const maxLabels2D = st.compact ? 6 : zoom < 1.35 ? 10 : zoom < 2.6 ? 22 : 38;
      const seenOriginCities2D = routerBounds2D && st.routerOrigin.city ? [st.routerOrigin.city] : undefined;
      const placed2D = placeNonOverlappingLabels(
        labelCandidates2D,
        exclusions2D,
        { width: st.size.width, height: st.size.height },
        maxLabels2D,
        seenOriginCities2D,
      );
      for (let i = 0; i < placed2D.length; i++) {
        const lbl = placed2D[i]!;
        const lblAlpha = labelAlpha2D.get(lbl.key) ?? 1;
        drawPlacedMapLabel(ctx, lbl.x, lbl.y, lbl.text, st.isDark, 0.94 * lblAlpha, font2DPx, lbl.key.startsWith("node2d:"));
      }
    }

    ctx.restore();
  }, []);

  // 2D rAF loop (strictly paused when hidden/paused/reducedMotion/inactive).
  useEffect(() => {
    if (!shouldAnimate2D) return;
    let rafId = 0;
    const tick = (ts: number) => {
      drawCanvas2D(ts);
      rafId = requestAnimationFrame(tick);
    };
    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [shouldAnimate2D, drawCanvas2D]);

  // Single static 2D canvas frame when not animating.
  useEffect(() => {
    if (shouldAnimate2D || !visible || mode !== "2d") return;
    drawCanvas2D(performance.now());
  }, [
    shouldAnimate2D,
    visible,
    mode,
    drawCanvas2D,
    size,
    arcJourneys2D,
    visibleCityPins2D,
    visibleDestPins2D,
    nodePins2D,
    originScreenPt,
    routerOrigin,
    isDark,
    reducedMotion,
    paused,
    selectedCountry,
    focusPaths,
    countryFills,
    strokeColors,
    map2DTransform,
  ]);

  const hitTest2D = useCallback(
    (x: number, y: number): MapHover | null => {
      const { zoom, panX, panY } = map2DTransformRef.current;
      if (originScreenPt) {
        const ox = originScreenPt[0] * zoom + panX;
        const oy = originScreenPt[1] * zoom + panY;
        if (Math.hypot(ox - x, oy - y) <= 13) {
          return { kind: "origin", x, y };
        }
      }
      for (const pin of nodePins2D) {
        const px = pin.x * zoom + panX;
        const py = pin.y * zoom + panY;
        if (Math.hypot(px - x, py - y) <= 10) {
          return { kind: "node", node: pin.node, x, y };
        }
      }
      for (const cp of visibleCityPins2D) {
        const px = cp.x * zoom + panX;
        const py = cp.y * zoom + panY;
        if (Math.hypot(px - x, py - y) <= Math.max(8, cp.r + 4)) {
          return {
            kind: "country",
            countryCode: cp.city.countryCode,
            countryName: cp.city.countryName,
            stat: cp.stat,
            city: cp.city,
            cluster: countryClusters.get(cp.city.countryCode),
            x,
            y,
          };
        }
      }
      for (const pin of visibleDestPins2D) {
        const px = pin.x * zoom + panX;
        const py = pin.y * zoom + panY;
        if (Math.hypot(px - x, py - y) <= Math.max(8, pin.r + 4)) {
          return {
            kind: "country",
            countryCode: pin.cc,
            countryName: pin.stat.country_name || pin.cc,
            stat: pin.stat,
            cluster: pin.cluster,
            x,
            y,
          };
        }
      }

      const mapX = (x - panX) / zoom;
      const mapY = (y - panY) / zoom;
      const lonLat = projection?.invert?.([mapX, mapY]);
      if (!lonLat || !Number.isFinite(lonLat[0]) || !Number.isFinite(lonLat[1])) return null;
      const country = findCountryAtLonLat(countries, lonLat[0], lonLat[1]);
      if (!country) return null;
      const cc = country.alpha2 || undefined;
      const stat = cc ? geoByCode.get(cc) : undefined;
      return {
        kind: "country",
        countryCode: cc,
        countryName: stat?.country_name || country.name,
        stat,
        cluster: cc ? countryClusters.get(cc) : undefined,
        x,
        y,
      };
    },
    [originScreenPt, nodePins2D, visibleCityPins2D, visibleDestPins2D, projection, countries, geoByCode, countryClusters],
  );

  const handle2DPointerDown = (event: ReactPointerEvent<HTMLCanvasElement>) => {
    if (!event.isPrimary || (event.button !== 0 && event.button !== 1)) return;
    const isMiddle = event.button === 1;
    if (isMiddle) event.preventDefault();
    const canPan = isMiddle || map2DTransformRef.current.zoom > 1.001;
    if (canPan) {
      event.currentTarget.setPointerCapture(event.pointerId);
    }
    if (event.pointerType === "touch") {
      const rect = event.currentTarget.getBoundingClientRect();
      setHover(hitTest2D(event.clientX - rect.left, event.clientY - rect.top));
    }
    map2DDragRef.current = {
      pointerId: event.pointerId,
      button: event.button,
      startX: event.clientX,
      startY: event.clientY,
      origPanX: map2DTransformRef.current.panX,
      origPanY: map2DTransformRef.current.panY,
      moved: false,
    };
    if (canPan) {
      setMap2DDragging(true);
    }
  };

  const handle2DPointerMove = useCallback(
    (event: ReactPointerEvent<HTMLCanvasElement>) => {
      const rect = event.currentTarget.getBoundingClientRect();
      const x = event.clientX - rect.left;
      const y = event.clientY - rect.top;

      const drag = map2DDragRef.current;
      if (drag && drag.pointerId === event.pointerId) {
        const dx = event.clientX - drag.startX;
        const dy = event.clientY - drag.startY;
        if (!drag.moved) {
          if (Math.hypot(dx, dy) < 4) return;
          setHover(null);
          if (!isFullscreen && event.pointerType === "touch" && Math.abs(dy) > Math.abs(dx)) {
            map2DDragRef.current = null;
            setMap2DDragging(false);
            return;
          }
          drag.moved = true;
        }
        const curZoom = map2DTransformRef.current.zoom;
        if (curZoom > 1.001) {
          const [panX, panY] = clampMap2DPan(
            drag.origPanX + dx,
            drag.origPanY + dy,
            size.width,
            size.height,
            curZoom,
          );
          setMap2DTransform(prev => (prev.panX === panX && prev.panY === panY ? prev : { ...prev, panX, panY }));
        }
        return;
      }

      if (event.pointerType === "touch") return;
      setHover(hitTest2D(x, y));
    },
    [hitTest2D, size.width, size.height, isFullscreen],
  );

  const finish2DDrag = (event: ReactPointerEvent<HTMLCanvasElement>) => {
    const drag = map2DDragRef.current;
    if (!drag || drag.pointerId !== event.pointerId || lostCaptureInsideCanvas(event)) return;
    map2DDragRef.current = null;
    setMap2DDragging(false);
    if (event.pointerType === "touch") setHover(null);
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    if (event.type === "pointerup" && !drag.moved && drag.button === 0) {
      const rect = event.currentTarget.getBoundingClientRect();
      const hit = hitTest2D(event.clientX - rect.left, event.clientY - rect.top);
      if (hit?.kind === "country" && hit.countryCode) {
        onSelectCountry(selectedCountry === hit.countryCode ? null : hit.countryCode);
      }
    }
  };

  const handle2DDoubleClick = (event: ReactMouseEvent<HTMLCanvasElement>) => {
    if (!onJumpToCountry) return;
    const rect = event.currentTarget.getBoundingClientRect();
    const hit = hitTest2D(event.clientX - rect.left, event.clientY - rect.top);
    if (hit?.kind === "country" && hit.countryCode) {
      onJumpToCountry(hit.countryCode);
    }
  };

  const step2DZoom = useCallback(
    (factor: number) => {
      setMap2DTransform(prev =>
        computeZoomAroundPoint(
          prev.zoom,
          prev.zoom * factor,
          prev.panX,
          prev.panY,
          size.width / 2,
          size.height / 2,
          size.width,
          size.height,
        ),
      );
    },
    [size.width, size.height],
  );

  const pan2DCamera = (dx: number, dy: number) => {
    setHover(null);
    setMap2DTransform(prev => {
      const [panX, panY] = clampMap2DPan(prev.panX - 40 * dx, prev.panY + 40 * dy, size.width, size.height, prev.zoom);
      return { ...prev, panX, panY };
    });
  };
  const reset2DCamera = useCallback(() => {
    setMap2DTransform({ zoom: 1, panX: 0, panY: 0 });
  }, []);

  useMapTouchGestures(canvasRef, mode === "2d", isFullscreen, () => {
    map2DDragRef.current = null;
    setMap2DDragging(false);
    setHover(null);
  }, (previous, current) => {
    setMap2DTransform(prev => computeZoomAroundPoint(
      prev.zoom, prev.zoom * current.distance / previous.distance,
      prev.panX + current.x - previous.x, prev.panY + current.y - previous.y,
      current.x, current.y, size.width, size.height,
    ));
  });

  const showRouteTicker = (!compact || isFullscreen) && size.width >= 380;
  const fullscreenShellClass = isFallbackFullscreen
    ? "fixed inset-0 z-50 flex flex-col bg-kumo-base p-4"
    : isFullscreen
      ? "flex h-screen w-screen flex-col bg-kumo-base p-4"
      : "relative w-full";

  if (mode === "globe") {
    return (
      <div
        ref={containerRef}
        data-map-fullscreen={isFullscreen ? "true" : "false"}
        className={`world-map-globe select-none ${fullscreenShellClass}`}
      >
        <InteractiveGlobeCanvas
          countries={countries}
          geo={geo}
          geoByCode={geoByCode}
          countryClusters={countryClusters}
          countryFills={countryFills}
          targetCountryIntensities={targetCountryIntensities}
          rippleCountryCodes={rippleCountryCodes}
          allArcs={radiatingArcs}
          visibleArcs={stableVisibleArcs}
          rankedVisibleCount={rankedArcs.visible.length}
          topLiveRoutes={topLiveRoutes}
          routerOrigin={routerOrigin}
          maxCountryMetric={maxCountryMetric}
          nodeLocations={nodeLocations}
          selectedCountry={selectedCountry}
          isDark={isDark}
          reducedMotion={reducedMotion}
          paused={paused}
          active={visible}
          strokeColors={strokeColors}
          mapColors={mapColors}
          width={size.width}
          height={size.height}
          pixelRatio={size.pixelRatio}
          showRouteTicker={showRouteTicker}
          compact={compact}
          isFullscreen={isFullscreen}
          hoveredCountryCode={effectiveHoveredCountry}
          focusTarget={focusTarget}
          onHoverCountryChange={setGlobeHoveredCountry}
          onSelectCountry={onSelectCountry}
          onJumpToCountry={onJumpToCountry}
          onToggleFullscreen={toggleFullscreen}
        />
        <MapLegendStrip
          routerOrigin={routerOrigin}
          scale={mapColors.scale}
          mode="globe"
          compact={compact}
          isFullscreen={isFullscreen}
          hasCity={hasCity}
        />
      </div>
    );
  }

  return (
    <div
      ref={containerRef}
      data-map-fullscreen={isFullscreen ? "true" : "false"}
      className={`world-map-2d select-none ${fullscreenShellClass}`}
    >
      <div
        ref={map2DWrapRef}
        data-zoom={map2DTransform.zoom.toFixed(2)}
        data-arcs-visible={rankedArcs.visible.length}
        data-arcs-total={rankedArcs.totalCount}
        onMouseDown={e => {
          if (e.button === 1) e.preventDefault();
        }}
        onAuxClick={e => {
          if (e.button === 1) e.preventDefault();
        }}
        className={`relative w-full overflow-hidden rounded-lg bg-kumo-recessed/40 ring ring-kumo-hairline ${
          isFullscreen ? "min-h-0 flex-1 touch-none overscroll-contain" : "aspect-[100/42] max-h-[380px] min-h-[280px] touch-pan-y"
        }`}
      >
        {/* Single offscreen-cached Canvas 2D layer: static base map blitted from offscreen canvas + live arcs/pins on top */}
        <canvas
          ref={canvasRef}
          role="img"
          aria-label="Interactive world traffic map"
          aria-description="Plus and minus zoom. Arrow keys pan when zoomed in. R resets the view."
          tabIndex={0}
          onKeyDown={event => handleCameraKey(event, map2DTransform.zoom > 1 ? pan2DCamera : null, step2DZoom, reset2DCamera)}
          onPointerDown={handle2DPointerDown}
          onPointerMove={handle2DPointerMove}
          onPointerUp={finish2DDrag}
          onPointerCancel={finish2DDrag}
          onLostPointerCapture={finish2DDrag}
          onDoubleClick={handle2DDoubleClick}
          onPointerLeave={event => {
            if (!event.currentTarget.hasPointerCapture(event.pointerId)) finish2DDrag(event);
            if (!map2DDragRef.current) {
              setHover(null);
            }
          }}
          className={`absolute inset-0 block size-full outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-kumo-brand ${
            map2DDragging
              ? "cursor-grabbing"
              : hover?.kind === "country"
                ? "cursor-pointer"
                : map2DTransform.zoom > 1.001
                  ? "cursor-grab"
                  : ""
          }`}
        />

        {showRouteTicker && (
          <RouteTickerOverlay
            routes={topLiveRoutes}
            routerOrigin={routerOrigin}
            selectedCountry={selectedCountry}
            onSelectCountry={onSelectCountry}
          />
        )}

        <MapCameraToolbar
          zoom={map2DTransform.zoom}
          minZoom={MAP2D_MIN_ZOOM}
          maxZoom={MAP2D_MAX_ZOOM}
          showAutoRotate={false}
          isFullscreen={isFullscreen}
          onZoomIn={() => step2DZoom(1.35)}
          onZoomOut={() => step2DZoom(1 / 1.35)}
          onReset={reset2DCamera}
          onToggleFullscreen={toggleFullscreen}
        />

        {hover && (
          <MapHoverTooltip hover={hover} routerOrigin={routerOrigin} width={size.width} height={size.height} />
        )}
      </div>

      <MapLegendStrip
        routerOrigin={routerOrigin}
        scale={mapColors.scale}
        mode="2d"
        compact={compact}
        isFullscreen={isFullscreen}
        hasCity={hasCity}
      />
    </div>
  );
}
