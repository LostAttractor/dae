import type { components } from "./api.generated.ts";

type PathStats = components["schemas"]["PathStats"];
type TrafficSeriesPoint = components["schemas"]["TrafficSeriesPoint"];
export type TrafficWindow = "1m" | "15m" | "1h" | "24h";

export type TrafficChartMode = "direction" | "datapath";

export interface TrafficPoint {
  seconds: number;
  upload: number | null;
  download: number | null;
}

export interface UnifiedTrafficPoint {
  /** Numeric X key for relative axis (seconds <= 0) or bucket index/timestamp. */
  x: number;
  /** Formatted X-axis tick label (used when axisStyle === "clock"). */
  label: string;
  /** Tooltip heading for this bucket. */
  tooltipTitle: string;
  upload: number | null;
  download: number | null;
  proxy: number | null;
  direct: number | null;
  mitm?: number | null;
  active?: number;
  blocked?: number;
  errors?: number;
}

export interface SeriesConfig {
  key: "upload" | "download" | "proxy" | "direct";
  name: string;
  color: string;
  gradientId: string;
  dash?: string;
}

export const HISTORY_SAMPLE_COUNT = 12;
export const HISTORY_SAMPLE_SECONDS = 5;

const intByteFormatter = new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 });
const fracByteFormatter = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });

export function bytes(value = 0) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${(unit ? fracByteFormatter : intByteFormatter).format(value)} ${units[unit]}`;
}

export function share(value = 0, total = 0) {
  if (value <= 0 || total <= 0) return "";
  const pct = (value * 100) / total;
  if (pct < 0.05) return "<0.1%";
  if (pct < 10) return `${pct.toFixed(1)}%`;
  return `${Math.round(pct)}%`;
}

export const rate = (value = 0) => `${bytes(value)}/s`;

export function peakRate<
  T extends { upload?: number | null; download?: number | null; proxy?: number | null; direct?: number | null },
>(points: readonly T[], key: "upload" | "download" | "proxy" | "direct"): number {
  let max = 0;
  for (const point of points) {
    const value = point[key];
    if (typeof value === "number" && Number.isFinite(value) && value > max) max = value;
  }
  return max;
}

export function peakSeriesRate(
  points: readonly Pick<UnifiedTrafficPoint, "upload" | "download" | "proxy" | "direct">[],
  mode: TrafficChartMode = "direction",
): number {
  if (mode === "datapath") {
    return Math.max(peakRate(points, "proxy"), peakRate(points, "direct"));
  }
  return Math.max(peakRate(points, "upload"), peakRate(points, "download"));
}

export function splitRatio(download = 0, upload = 0): { downloadPct: number; uploadPct: number; total: number } {
  const dl = Math.max(0, Number.isFinite(download) ? download : 0);
  const ul = Math.max(0, Number.isFinite(upload) ? upload : 0);
  const total = dl + ul;
  if (total <= 0) return { downloadPct: 0, uploadPct: 0, total: 0 };
  if (dl === 0) return { downloadPct: 0, uploadPct: 100, total };
  if (ul === 0) return { downloadPct: 100, uploadPct: 0, total };
  const raw = (dl / total) * 100;
  const downloadPct = Math.min(99, Math.max(1, raw));
  return { downloadPct, uploadPct: 100 - downloadPct, total };
}

/**
 * Stabilize a ranked list's key order while `frozenKeys` is active (e.g. pointer hovering),
 * updating live metrics in place and appending newly arrived items at the end.
 */
export function applyFrozenRowOrder<T extends { key: string }>(
  items: readonly T[],
  frozenKeys: readonly string[] | null,
): T[] {
  if (!frozenKeys?.length) return [...items];
  const byKey = new Map<string, T>();
  for (const item of items) byKey.set(item.key, item);
  const ordered: T[] = [];
  const seen = new Set<string>();
  for (const key of frozenKeys) {
    const live = byKey.get(key);
    if (live) {
      ordered.push(live);
      seen.add(key);
    }
  }
  for (const item of items) {
    if (!seen.has(item.key)) ordered.push(item);
  }
  return ordered;
}

export const series: readonly SeriesConfig[] = [
  { key: "upload", name: "Upload", color: "var(--chart-upload)", gradientId: "traffic-ul-fill", dash: "5 4" },
  { key: "download", name: "Download", color: "var(--chart-download)", gradientId: "traffic-dl-fill" },
];

export const datapathSeries: readonly SeriesConfig[] = [
  { key: "proxy", name: "Proxy", color: "var(--chart-download)", gradientId: "traffic-proxy-fill" },
  { key: "direct", name: "Kernel Direct", color: "var(--chart-direct)", gradientId: "traffic-direct-fill" },
];

export function formatSeriesClockLabel(ts: number, window: TrafficWindow | "all"): string {
  if (!Number.isFinite(ts) || ts <= 0) return "";
  const date = new Date(ts);
  if (window === "1m" || window === "15m") {
    return date.toLocaleTimeString(undefined, {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }
  return date.toLocaleTimeString(undefined, {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatWindowCaption(window: TrafficWindow, stepSeconds?: number): string {
  if (window === "1m") {
    return `Transfer rate · Recent minute (${stepSeconds ?? 5}s)`;
  }
  const label = window === "15m" ? "Last 15m" : window === "1h" ? "Last 1h" : "Last 24h";
  return stepSeconds ? `Transfer rate · ${label} (${stepSeconds}s)` : `Transfer rate · ${label}`;
}

/** Convert legacy 1m PathStats.history arrays into unified chart points (12 five-second slots). */
export function buildHistoryChartPoints(stats: PathStats): UnifiedTrafficPoint[] {
  const history = stats.history || {};
  const upload = (history.upload_bytes_per_second || []).slice(-HISTORY_SAMPLE_COUNT);
  const download = (history.download_bytes_per_second || []).slice(-HISTORY_SAMPLE_COUNT);
  const incomplete = (history.incomplete_samples || []).slice(-HISTORY_SAMPLE_COUNT);
  return Array.from({ length: HISTORY_SAMPLE_COUNT }, (_, index) => {
    const missing = incomplete[index - HISTORY_SAMPLE_COUNT + incomplete.length];
    const seconds = (index - HISTORY_SAMPLE_COUNT + 1) * HISTORY_SAMPLE_SECONDS;
    const ul = missing ? null : upload[index - HISTORY_SAMPLE_COUNT + upload.length] ?? null;
    const dl = missing ? null : download[index - HISTORY_SAMPLE_COUNT + download.length] ?? null;
    return {
      x: seconds,
      label: seconds === 0 ? "Latest" : `${seconds}s`,
      tooltipTitle: seconds === 0 ? "Latest sample" : `${Math.abs(seconds)}s before latest`,
      upload: ul,
      download: dl,
      proxy: null,
      direct: null,
    };
  });
}

/** Convert API TrafficSeriesPoint[] or ObserveSeriesPoint[] into unified chart points. */
export function buildSeriesChartPoints(
  points: readonly (TrafficSeriesPoint & {
    blocked_flows?: number;
    error_flows?: number;
    mitm_upload_bps?: number;
    mitm_download_bps?: number;
  })[],
  window: TrafficWindow | "all",
  axisStyle: "relative" | "clock" = "clock",
  stepSeconds = 5,
): UnifiedTrafficPoint[] {
  if (axisStyle === "relative") {
    const sliced = points.slice(-HISTORY_SAMPLE_COUNT);
    const padCount = Math.max(0, HISTORY_SAMPLE_COUNT - sliced.length);
    return Array.from({ length: HISTORY_SAMPLE_COUNT }, (_, index) => {
      const seconds = (index - HISTORY_SAMPLE_COUNT + 1) * stepSeconds;
      const pt = index >= padCount ? sliced[index - padCount] : undefined;
      if (!pt || pt.incomplete) {
        return {
          x: seconds,
          label: seconds === 0 ? "Latest" : `${seconds}s`,
          tooltipTitle: seconds === 0 ? "Latest sample" : `${Math.abs(seconds)}s before latest`,
          upload: null,
          download: null,
          proxy: null,
          direct: null,
        };
      }
      const proxyTotal = (pt.proxy_upload_bps ?? 0) + (pt.proxy_download_bps ?? 0);
      const directTotal = (pt.direct_upload_bps ?? 0) + (pt.direct_download_bps ?? 0);
      const mitmTotal = (pt.mitm_upload_bps ?? 0) + (pt.mitm_download_bps ?? 0);
      return {
        x: seconds,
        label: seconds === 0 ? "Latest" : `${seconds}s`,
        tooltipTitle: seconds === 0 ? "Latest sample" : `${Math.abs(seconds)}s before latest`,
        upload: pt.upload_bps ?? 0,
        download: pt.download_bps ?? 0,
        proxy: proxyTotal,
        direct: directTotal,
        mitm: mitmTotal > 0 ? mitmTotal : null,
        active: pt.active_connections,
        blocked: pt.blocked_flows,
        errors: pt.error_flows,
      };
    });
  }

  const chartPoints: UnifiedTrafficPoint[] = [];
  for (const pt of points) {
    const ts = Date.parse(pt.timestamp);
    if (!Number.isFinite(ts)) continue;
    const clock = {
      x: ts,
      label: formatSeriesClockLabel(ts, window),
      tooltipTitle: new Date(ts).toLocaleTimeString(undefined, { hour12: false }),
      active: pt.active_connections,
      blocked: pt.blocked_flows,
      errors: pt.error_flows,
    };
    if (pt.incomplete) {
      chartPoints.push({
        ...clock,
        upload: null,
        download: null,
        proxy: null,
        direct: null,
      });
      continue;
    }
    const mitmTotal = (pt.mitm_upload_bps ?? 0) + (pt.mitm_download_bps ?? 0);
    chartPoints.push({
      ...clock,
      upload: pt.upload_bps ?? 0,
      download: pt.download_bps ?? 0,
      proxy: (pt.proxy_upload_bps ?? 0) + (pt.proxy_download_bps ?? 0),
      direct: (pt.direct_upload_bps ?? 0) + (pt.direct_download_bps ?? 0),
      mitm: mitmTotal > 0 ? mitmTotal : null,
    });
  }
  return chartPoints;
}
