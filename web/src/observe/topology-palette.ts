import type { CubicBezierSegment, EdgeSemantic, EdgeVisualStyle, TopologyLayout } from "./topology-layout.ts";

export interface Transform {
  x: number;
  y: number;
  scale: number;
}

export interface ZoneStyle {
  stroke: string;
  fill: string;
  pillBg: string;
  pillText: string;
}

export interface ThemePalette {
  isDark: boolean;
  proxy: string;
  direct: string;
  userspaceDirect: string;
  mitm: string;
  block: string;
  mixed: string;
  upload: string;
  download: string;
  zoneStyles: Record<"lan" | "local" | "wan" | "policy", ZoneStyle>;
  clusterStyles: Record<EdgeSemantic, ZoneStyle>;
  pillBg: string;
  pillText: string;
  pillBorder: string;
  dotFill: string;
}

export const MIN_SCALE = 0.35;
export const MAX_SCALE = 2.2;
export const HOVER_LEAVE_GRACE_MS = 140;

function readCssVar(styles: CSSStyleDeclaration, names: string[], fallback: string): string {
  for (const name of names) {
    const val = styles.getPropertyValue(name).trim();
    if (val) return val;
  }
  return fallback;
}

export function resolvePalette(isDark: boolean): ThemePalette {
  const zoneStyles: ThemePalette["zoneStyles"] = {
    lan: {
      stroke: isDark ? "rgba(52, 211, 153, 0.42)" : "rgba(16, 185, 129, 0.46)",
      fill: isDark ? "rgba(16, 185, 129, 0.045)" : "rgba(16, 185, 129, 0.035)",
      pillBg: isDark ? "rgba(16, 185, 129, 0.22)" : "rgba(16, 185, 129, 0.14)",
      pillText: isDark ? "#6ee7b7" : "#047857",
    },
    local: {
      stroke: isDark ? "rgba(96, 165, 250, 0.42)" : "rgba(59, 130, 246, 0.44)",
      fill: isDark ? "rgba(59, 130, 246, 0.045)" : "rgba(59, 130, 246, 0.035)",
      pillBg: isDark ? "rgba(59, 130, 246, 0.22)" : "rgba(59, 130, 246, 0.13)",
      pillText: isDark ? "#93c5fd" : "#1d4ed8",
    },
    wan: {
      stroke: isDark ? "rgba(56, 189, 248, 0.48)" : "rgba(2, 132, 199, 0.46)",
      fill: isDark ? "rgba(14, 165, 233, 0.05)" : "rgba(14, 165, 233, 0.035)",
      pillBg: isDark ? "rgba(14, 165, 233, 0.24)" : "rgba(2, 132, 199, 0.14)",
      pillText: isDark ? "#7dd3fc" : "#0369a1",
    },
    policy: {
      stroke: isDark ? "rgba(251, 191, 36, 0.42)" : "rgba(217, 119, 6, 0.42)",
      fill: isDark ? "rgba(245, 158, 11, 0.045)" : "rgba(245, 158, 11, 0.035)",
      pillBg: isDark ? "rgba(245, 158, 11, 0.2)" : "rgba(245, 158, 11, 0.14)",
      pillText: isDark ? "#fcd34d" : "#b45309",
    },
  };

  const clusterStyles: ThemePalette["clusterStyles"] = {
    proxy: {
      stroke: isDark ? "rgba(96, 165, 250, 0.44)" : "rgba(37, 99, 235, 0.42)",
      fill: isDark ? "rgba(59, 130, 246, 0.04)" : "rgba(37, 99, 235, 0.03)",
      pillBg: isDark ? "rgba(59, 130, 246, 0.22)" : "rgba(37, 99, 235, 0.13)",
      pillText: isDark ? "#93c5fd" : "#1d4ed8",
    },
    direct: {
      stroke: isDark ? "rgba(52, 211, 153, 0.44)" : "rgba(22, 163, 74, 0.42)",
      fill: isDark ? "rgba(16, 185, 129, 0.04)" : "rgba(22, 163, 74, 0.03)",
      pillBg: isDark ? "rgba(16, 185, 129, 0.22)" : "rgba(22, 163, 74, 0.13)",
      pillText: isDark ? "#6ee7b7" : "#047857",
    },
    mitm: {
      stroke: isDark ? "rgba(167, 139, 250, 0.46)" : "rgba(124, 58, 237, 0.42)",
      fill: isDark ? "rgba(139, 92, 246, 0.045)" : "rgba(124, 58, 237, 0.03)",
      pillBg: isDark ? "rgba(139, 92, 246, 0.24)" : "rgba(124, 58, 237, 0.13)",
      pillText: isDark ? "#c4b5fd" : "#6d28d9",
    },
    block: {
      stroke: isDark ? "rgba(248, 113, 113, 0.46)" : "rgba(220, 38, 38, 0.44)",
      fill: isDark ? "rgba(239, 68, 68, 0.045)" : "rgba(220, 38, 38, 0.03)",
      pillBg: isDark ? "rgba(239, 68, 68, 0.24)" : "rgba(220, 38, 38, 0.13)",
      pillText: isDark ? "#fca5a5" : "#b91c1c",
    },
    mixed: {
      stroke: isDark ? "rgba(148, 163, 184, 0.44)" : "rgba(100, 116, 139, 0.4)",
      fill: isDark ? "rgba(148, 163, 184, 0.045)" : "rgba(100, 116, 139, 0.03)",
      pillBg: isDark ? "rgba(148, 163, 184, 0.24)" : "rgba(100, 116, 139, 0.13)",
      pillText: isDark ? "#e2e8f0" : "#334155",
    },
  };

  if (typeof document === "undefined") {
    return {
      isDark,
      proxy: "#3b82f6",
      direct: "#10b981",
      userspaceDirect: "#0d9488",
      mitm: "#8b5cf6",
      block: "#dc2626",
      mixed: "#64748b",
      upload: "#8d58ee",
      download: "#4290f0",
      zoneStyles,
      clusterStyles,
      pillBg: "#ffffff",
      pillText: "#0f172a",
      pillBorder: "#cbd5e1",
      dotFill: "#ffffff",
    };
  }
  const styles = getComputedStyle(document.documentElement);
  return {
    isDark,
    proxy: readCssVar(styles, ["--chart-download"], isDark ? "#60a5fa" : "#2563eb"),
    direct: readCssVar(styles, ["--color-kumo-success"], isDark ? "#34d399" : "#16a34a"),
    userspaceDirect: isDark ? "#2dd4bf" : "#0d9488",
    mitm: readCssVar(styles, ["--chart-upload"], isDark ? "#a78bfa" : "#7c3aed"),
    block: readCssVar(styles, ["--color-kumo-danger"], isDark ? "#f87171" : "#dc2626"),
    mixed: isDark ? "#94a3b8" : "#64748b",
    upload: readCssVar(styles, ["--chart-upload"], isDark ? "#a78bfa" : "#8d58ee"),
    download: readCssVar(styles, ["--chart-download"], isDark ? "#60a5fa" : "#4290f0"),
    zoneStyles,
    clusterStyles,
    pillBg: isDark ? "#1c2026" : "#ffffff",
    pillText: isDark ? "#f3f4f6" : "#0f172a",
    pillBorder: isDark ? "#333942" : "#cbd5e1",
    dotFill: isDark ? "#16191e" : "#ffffff",
  };
}

export function visualStyleColor(style: EdgeVisualStyle, palette: ThemePalette): string {
  switch (style) {
    case "proxy":
      return palette.proxy;
    case "kernel_direct":
      return palette.direct;
    case "userspace_direct":
      return palette.userspaceDirect;
    case "mitm":
      return palette.mitm;
    case "block":
      return palette.block;
    default:
      return palette.mixed;
  }
}

export {
  HIGH_WEIGHT_ACCENT_PALETTE,
  resolveCardThemeColors,
  type CardThemeAssignment,
} from "./topology-pulses.ts";

export function computeTooltipTransform(screenX: number, screenY: number, viewW: number, viewH: number): string {
  const tipW = Math.min(336, Math.max(220, viewW - 24));
  const maxLeft = Math.max(8, viewW - tipW - 8);
  const rawLeft = screenX + 16 + tipW > viewW - 8 ? screenX - tipW - 14 : screenX + 16;
  const left = Math.max(8, Math.min(maxLeft, rawLeft));
  const y = Math.round(screenY);
  const top = y < viewH / 2 ? `${y + 14}px` : `calc(${y - 12}px - 100%)`;
  return `translate3d(${Math.round(left)}px, clamp(8px, ${top}, calc(${viewH - 8}px - 100%)), 0)`;
}

export function computeFitTransform(
  layout: TopologyLayout,
  viewW: number,
  diagramHeight: number,
  topInset = 12,
): Transform {
  const box = layout.occupied;
  if (!box.width || !box.height || !viewW || !diagramHeight) return { x: 0, y: 0, scale: 1 };
  const top = Math.max(12, topInset);
  const availableH = Math.max(1, diagramHeight - top);
  const dense = layout.columns.some(column => column.hiddenCount > 0);
  const sparse = !dense && layout.nodes.length > 0 && layout.nodes.length <= 6;
  const maxFitScale = sparse ? (layout.nodes.length <= 4 ? 1.28 : 1.18) : 1;
  const scale = Math.min(maxFitScale, Math.max(1, viewW - 36) / box.width, availableH / box.height);
  const fittedH = box.height * scale;
  const centerY = !dense || fittedH < availableH * 0.72;
  return {
    x: (viewW - box.width * scale) / 2 - box.x * scale,
    y: top + (centerY ? (availableH - fittedH) / 2 : 0) - box.y * scale,
    scale,
  };
}

export function markerScale(zoom: number): number {
  return Math.max(0.55, Math.min(1.5, 1 / zoom));
}

/** Analytical bounding box of cubic Bezier segments — eliminates forced synchronous SVG getBBox() reflows! */
export function computeSegmentsBounds(
  segments: readonly CubicBezierSegment[],
): { x: number; y: number; width: number; height: number } | null {
  if (!segments.length) return null;
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  for (const s of segments) {
    if (s.x1 < minX) minX = s.x1;
    if (s.x2 < minX) minX = s.x2;
    if (s.cx1 < minX) minX = s.cx1;
    if (s.cx2 < minX) minX = s.cx2;
    if (s.x1 > maxX) maxX = s.x1;
    if (s.x2 > maxX) maxX = s.x2;
    if (s.cx1 > maxX) maxX = s.cx1;
    if (s.cx2 > maxX) maxX = s.cx2;
    if (s.y1 < minY) minY = s.y1;
    if (s.y2 < minY) minY = s.y2;
    if (s.cy1 < minY) minY = s.cy1;
    if (s.cy2 < minY) minY = s.cy2;
    if (s.y1 > maxY) maxY = s.y1;
    if (s.y2 > maxY) maxY = s.y2;
    if (s.cy1 > maxY) maxY = s.cy1;
    if (s.cy2 > maxY) maxY = s.cy2;
  }
  return { x: minX, y: minY, width: Math.max(0, maxX - minX), height: Math.max(0, maxY - minY) };
}
