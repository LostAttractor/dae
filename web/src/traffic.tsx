import { ArrowDownIcon, ArrowUpIcon, PulseIcon } from "@phosphor-icons/react";
import { Component, lazy, Suspense, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { SegmentedControl, SkeletonChart } from "./primitives.tsx";
import type { PathStats, TrafficSeriesResponse, TrafficWindow } from "./types.ts";
import {
  buildHistoryChartPoints,
  buildSeriesChartPoints,
  bytes,
  datapathSeries,
  formatWindowCaption,
  peakRate,
  rate,
  series as directionSeries,
  share,
  splitRatio,
  type TrafficChartMode,
  type UnifiedTrafficPoint,
} from "./traffic-data.ts";

const TrafficSeriesChart = lazy(() => import("./traffic-chart.tsx"));
const empty = "traffic-empty grid h-full place-content-center text-center text-kumo-subtle";

class ChartBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    return this.state.failed ? (
      <p className={empty} role="status">
        Traffic chart unavailable.{" "}
        <a href="" className="text-kumo-link">
          Reload page
        </a>
      </p>
    ) : (
      this.props.children
    );
  }
}

export function Swatch({ series: key }: { series: string }) {
  const cls =
    key === "upload"
      ? "border-dashed border-(--chart-upload)"
      : key === "direct"
        ? "border-kumo-success"
        : "border-(--chart-download)";
  return <span className={`inline-block w-3.5 flex-none border-t-2 ${cls}`} aria-hidden="true" />;
}

export function TransferRatioBar({
  downloadBytes,
  uploadBytes,
  label,
  className = "mb-3.5",
}: {
  downloadBytes: number;
  uploadBytes: number;
  label: string;
  className?: string;
}) {
  const ratio = splitRatio(downloadBytes, uploadBytes);
  if (ratio.total <= 0) return null;
  return (
    <div
      className={`traffic-ratio grid gap-1.5 tabular-nums ${className}`}
      aria-label={`${label} transfer: ${bytes(downloadBytes)} downloaded, ${bytes(uploadBytes)} uploaded`}
    >
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-0.5 text-[11px] text-kumo-subtle">
        <span className="inline-flex min-w-0 items-center gap-1">
          <span className="inline-block size-2 shrink-0 rounded-full bg-(--chart-download)" aria-hidden="true" />
          <span className="text-kumo-subtle">↓</span>
          <span className="font-medium text-kumo-default">{bytes(downloadBytes)}</span>
          {share(downloadBytes, ratio.total) && <span>({share(downloadBytes, ratio.total)})</span>}
        </span>
        <span>{label}</span>
        <span className="inline-flex min-w-0 items-center gap-1">
          <span className="inline-block size-2 shrink-0 rounded-full bg-(--chart-upload)" aria-hidden="true" />
          <span className="text-kumo-subtle">↑</span>
          <span className="font-medium text-kumo-default">{bytes(uploadBytes)}</span>
          {share(uploadBytes, ratio.total) && <span>({share(uploadBytes, ratio.total)})</span>}
        </span>
      </div>
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-kumo-recessed">
        <svg className="block h-full w-full" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">
          {ratio.downloadPct > 0 && (
            <rect x={0} y={0} width={ratio.downloadPct} height={6} fill="var(--chart-download)" />
          )}
          {ratio.uploadPct > 0 && (
            <rect x={ratio.downloadPct} y={0} width={ratio.uploadPct} height={6} fill="var(--chart-upload)" />
          )}
        </svg>
      </div>
    </div>
  );
}

export interface TrafficPanelProps {
  stats: PathStats;
  window?: TrafficWindow;
  seriesData?: TrafficSeriesResponse | null;
  seriesError?: boolean;
  allowDatapathToggle?: boolean;
  chartMode?: TrafficChartMode;
  onChartModeChange?: (mode: TrafficChartMode) => void;
}

export function TrafficPanel({
  stats,
  window = "1m",
  seriesData = null,
  seriesError = false,
  allowDatapathToggle = false,
  chartMode: controlledChartMode,
  onChartModeChange,
}: TrafficPanelProps) {
  const [uncontrolledChartMode, setUncontrolledChartMode] = useState<TrafficChartMode>("direction");
  const chartMode = controlledChartMode ?? uncontrolledChartMode;
  const setChartMode = (next: TrafficChartMode) => {
    setUncontrolledChartMode(next);
    onChartModeChange?.(next);
  };
  const effectiveMode: TrafficChartMode = allowDatapathToggle ? chartMode : "direction";

  const matchingSeries = seriesData?.window === window ? seriesData : null;
  const axisStyle: "relative" | "clock" = window === "1m" ? "relative" : "clock";

  const data: UnifiedTrafficPoint[] = useMemo(() => {
    if (matchingSeries?.series.length) {
      return buildSeriesChartPoints(matchingSeries.series, window, axisStyle, matchingSeries.step_seconds || 5);
    }
    return window === "1m" ? buildHistoryChartPoints(stats) : [];
  }, [matchingSeries, window, axisStyle, stats]);

  const hasSamples = data.some(point =>
    effectiveMode === "datapath"
      ? point.proxy !== null || point.direct !== null
      : point.upload !== null || point.download !== null,
  );
  const latest = data.at(-1);
  const activeConnections = stats.active_connections ?? seriesData?.active_connections ?? 0;
  const totalConnections = stats.total_connections ?? seriesData?.total_connections;
  const peakUpload = Math.max(peakRate(data, "upload"), matchingSeries?.peak_upload_bps ?? 0);
  const peakDownload = Math.max(
    peakRate(data, "download"),
    matchingSeries?.peak_download_bps ?? 0,
  );
  const transfer = matchingSeries ?? (window === "1m" ? stats : null);
  const incomplete = matchingSeries
    ? matchingSeries.series.some(point => point.incomplete)
    : window === "1m" && stats.history?.incomplete_samples?.some(Boolean);
  let emptyMessage = "Waiting for the first traffic sample…";
  if (incomplete) {
    emptyMessage = "No complete traffic samples.";
  } else if (window !== "1m") {
    emptyMessage = matchingSeries
      ? `Waiting for traffic samples in the ${window} window…`
      : seriesError ? `Traffic samples unavailable for the ${window} window.` : `Loading ${window} traffic samples…`;
  }
  const activeLegend = effectiveMode === "datapath" ? datapathSeries : directionSeries;
  const tile =
    "row-span-2 grid min-w-0 grid-rows-subgrid items-start gap-y-1 rounded-lg bg-kumo-base px-2.5 py-2 ring ring-kumo-hairline sm:px-3 sm:py-2.5";

  return (
    <div className="traffic-panel">
      <dl className="traffic-metrics mb-3 grid grid-cols-3 grid-rows-[auto_auto] gap-2 tabular-nums sm:gap-2.5">
        <div className={tile}>
          <dt className="flex min-w-0 items-center gap-1.5 self-start text-[11px] font-medium leading-tight text-kumo-subtle sm:text-xs">
            <span
              className={`inline-block size-2 shrink-0 rounded-full ${activeConnections > 0 ? "bg-kumo-success shadow-[0_0_6px_var(--color-kumo-success)]" : "bg-kumo-line"}`}
              aria-hidden="true"
            />
            <PulseIcon className="hidden size-3.5 shrink-0 text-kumo-subtle sm:block pointer-coarse:lg:max-2xl:hidden" aria-hidden />
            <span>Active connections</span>
          </dt>
          <dd className="grid min-w-0 gap-y-0.5">
            <span className="truncate text-sm font-semibold tracking-tight text-kumo-default sm:text-xl">
              {activeConnections.toLocaleString()}
            </span>
            {totalConnections != null && (
              <span className="truncate text-[11px] text-kumo-subtle">{totalConnections.toLocaleString()} total</span>
            )}
          </dd>
        </div>

        <div className={tile}>
          <dt className="flex min-w-0 items-center gap-1.5 text-[11px] font-medium text-kumo-subtle sm:text-xs">
            <ArrowUpIcon className="size-3.5 shrink-0 text-(--chart-upload)" weight="bold" aria-hidden />
            <span>Upload rate</span>
          </dt>
          <dd className="grid min-w-0 gap-y-0.5">
            <span className="truncate text-sm font-semibold tracking-tight text-kumo-default sm:text-xl">
              {!latest || latest.upload === null ? "—" : rate(latest.upload)}
            </span>
            {peakUpload > 0 && (
              <span className="truncate text-[11px] text-kumo-subtle">Peak {rate(peakUpload)}</span>
            )}
          </dd>
        </div>

        <div className={tile}>
          <dt className="flex min-w-0 items-center gap-1.5 text-[11px] font-medium text-kumo-subtle sm:text-xs">
            <ArrowDownIcon className="size-3.5 shrink-0 text-(--chart-download)" weight="bold" aria-hidden />
            <span>Download rate</span>
          </dt>
          <dd className="grid min-w-0 gap-y-0.5">
            <span className="truncate text-sm font-semibold tracking-tight text-kumo-default sm:text-xl">
              {!latest || latest.download === null ? "—" : rate(latest.download)}
            </span>
            {peakDownload > 0 && (
              <span className="truncate text-[11px] text-kumo-subtle">Peak {rate(peakDownload)}</span>
            )}
          </dd>
        </div>
      </dl>

      {transfer && (
        <TransferRatioBar
          downloadBytes={transfer.download_bytes ?? 0}
          uploadBytes={transfer.upload_bytes ?? 0}
          label={matchingSeries ? (window === "1m" ? "Cumulative" : `Last ${window}`) : "Cumulative"}
        />
      )}

      <figure className="traffic-figure border-t border-kumo-hairline pt-3">
        <figcaption className="mb-2 flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5">
          <span className="chart-caption text-xs text-kumo-subtle">
            {formatWindowCaption(window, matchingSeries?.step_seconds)}
          </span>
          <div className="flex flex-wrap items-center gap-2.5">
            {allowDatapathToggle && (
              <SegmentedControl
                size="xs"
                ariaLabel="Chart breakdown mode"
                value={effectiveMode}
                onChange={setChartMode}
                options={[
                  { value: "direction", label: "Dir" },
                  { value: "datapath", label: "Proxy / Direct" },
                ]}
              />
            )}
            <span className="traffic-legend flex flex-wrap gap-3 text-xs text-kumo-subtle">
              {activeLegend.map(item => (
                <span key={item.key} className="inline-flex items-center gap-1.5">
                  <Swatch series={item.key} />
                  {item.name}
                </span>
              ))}
            </span>
          </div>
        </figcaption>
        <div className="traffic-chart h-48 w-full min-w-0 sm:h-44 [&_.recharts-surface]:rounded-md [&_.recharts-surface:focus-visible]:outline-2 [&_.recharts-surface:focus-visible]:outline-offset-2 [&_.recharts-surface:focus-visible]:outline-kumo-brand">
          {hasSamples ? (
            <ChartBoundary>
              <Suspense
                fallback={
                  <div className={empty} role="status">
                    <SkeletonChart className="h-full w-full" />
                    <span className="sr-only">Loading traffic chart…</span>
                  </div>
                }
              >
                <TrafficSeriesChart data={data} mode={effectiveMode} axisStyle={axisStyle} />
              </Suspense>
            </ChartBoundary>
          ) : (
            <p className={empty} role="status">{emptyMessage}</p>
          )}
        </div>
      </figure>
    </div>
  );
}
