import { useId } from "react";
import type { TooltipContentProps } from "recharts";
import {
  Area,
  CartesianGrid,
  ComposedChart,
  Line,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  datapathSeries,
  peakSeriesRate,
  rate,
  series as directionSeries,
  type SeriesConfig,
  type TrafficChartMode,
  type UnifiedTrafficPoint,
} from "./traffic-data.ts";
import { floating } from "./ui.ts";

const relativeAge = (value: number) => (value === 0 ? "Latest" : `${value}s`);

/** Compute crisp base-1024 Y-axis ticks with 1.5x intermediate steps (e.g. 1.5/3/4.5 MiB/s) so peaks fill the chart cleanly. */
function computeBinaryRateScale(peak: number): { domainMax: number; ticks: number[] } {
  const target = Math.max(4, peak * 1.16);
  const rawStep = target / 3;
  const unitPower = Math.max(0, Math.floor(Math.log(rawStep) / Math.log(1024)));
  const unit = Math.pow(1024, unitPower);
  const scaled = rawStep / unit;
  const niceSteps = [1, 1.5, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024];
  const nice =
    niceSteps.find(n => n >= scaled && (unitPower > 0 || Number.isInteger(n))) ?? Math.ceil(scaled);
  const step = Math.max(1, Math.round(nice * unit));
  const ticks = [0, step, step * 2, step * 3];
  return { domainMax: step * 3, ticks };
}

function ChartSwatch({ seriesKey }: { seriesKey: string }) {
  const cls =
    seriesKey === "upload"
      ? "border-dashed border-(--chart-upload)"
      : seriesKey === "direct"
        ? "border-kumo-success"
        : "border-(--chart-download)";
  return <span className={`inline-block w-3.5 flex-none border-t-2 ${cls}`} aria-hidden="true" />;
}

function UnifiedRateTooltip({ active, payload }: TooltipContentProps) {
  if (!active || !payload?.length) return null;
  const seen = new Set<string>();
  const rows = payload.filter(entry => {
    const key = String(entry.dataKey ?? "");
    if (!key || entry.stroke === "none" || seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  if (!rows.length) return null;
  const datum = rows[0]?.payload as UnifiedTrafficPoint | undefined;
  const combined = rows.reduce((sum, entry) => sum + (typeof entry.value === "number" ? entry.value : 0), 0);
  const showActiveBlocked =
    datum && (typeof datum.active === "number" || typeof datum.blocked === "number") && datum.blocked !== undefined;

  return (
    <div className={`traffic-tooltip px-3 py-2 text-xs text-kumo-default ${floating}`}>
      <p className="mb-1.5 font-medium text-kumo-subtle">{datum?.tooltipTitle ?? ""}</p>
      <dl className="grid gap-1 tabular-nums">
        {rows.map(entry => (
          <div key={String(entry.dataKey)} className="flex items-center justify-between gap-4">
            <dt className="inline-flex items-center gap-1.5 text-kumo-subtle">
              <ChartSwatch seriesKey={String(entry.dataKey)} />
              {entry.name}
            </dt>
            <dd className="font-semibold text-kumo-default">
              {rate(typeof entry.value === "number" ? entry.value : 0)}
            </dd>
          </div>
        ))}
        <div className="mt-0.5 flex items-center justify-between gap-4 border-t border-kumo-hairline pt-1">
          <dt className="text-kumo-subtle">Total</dt>
          <dd className="font-semibold text-kumo-default">{rate(combined)}</dd>
        </div>
        {showActiveBlocked && (
          <div className="flex items-center justify-between gap-4 text-[11px] text-kumo-subtle">
            <dt>Active / Blocked</dt>
            <dd className="font-medium text-kumo-default">
              {(datum.active ?? 0).toLocaleString()} / {(datum.blocked ?? 0).toLocaleString()}
            </dd>
          </div>
        )}
        {datum?.mitm != null && datum.mitm > 0 && (
          <div className="flex items-center justify-between gap-4 text-[11px] text-kumo-subtle">
            <dt>MITM</dt>
            <dd className="font-medium text-(--chart-mitm)">{rate(datum.mitm)}</dd>
          </div>
        )}
        {datum?.errors != null && datum.errors > 0 && (
          <div className="flex items-center justify-between gap-4 text-[11px] text-kumo-danger">
            <dt>Errors</dt>
            <dd className="font-semibold">{datum.errors.toLocaleString()}</dd>
          </div>
        )}
      </dl>
    </div>
  );
}

export interface TrafficSeriesChartProps {
  data: readonly UnifiedTrafficPoint[];
  mode?: TrafficChartMode;
  axisStyle?: "relative" | "clock";
  ariaLabel?: string;
  showDots?: boolean;
}

/**
 * Single unified Recharts ComposedChart engine powering both Overview (TrafficPanel)
 * and Observe (TrafficMapView) with glowing gradients, Peak ReferenceLine, smooth lines,
 * Direction (Upload/Download) + Datapath (Proxy/Kernel Direct) modes, and rich tooltips.
 */
export function TrafficSeriesChart({
  data,
  mode = "direction",
  axisStyle = "relative",
  ariaLabel,
  showDots,
}: TrafficSeriesChartProps) {
  const chartId = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const gradId = (base: string) => `${chartId}-${base}`;
  const activeSeries: readonly SeriesConfig[] = mode === "datapath" ? datapathSeries : directionSeries;
  const peak = peakSeriesRate(data, mode);
  const yScale = computeBinaryRateScale(peak);
  const renderDots = showDots ?? (axisStyle === "relative" || data.length <= 16);
  const defaultAriaLabel =
    mode === "datapath"
      ? "Proxy and kernel-direct transfer rates in bytes per second."
      : "Upload and download rates in bytes per second. Use left and right arrow keys to explore samples.";

  return (
    <ResponsiveContainer width="100%" height="100%" minWidth={0}>
      <ComposedChart
        data={data as UnifiedTrafficPoint[]}
        margin={{ top: 24, right: 16, bottom: 0, left: 0 }}
        accessibilityLayer
        aria-label={ariaLabel ?? defaultAriaLabel}
      >
        <defs>
          <linearGradient id={gradId("traffic-dl-fill")} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--chart-download)" stopOpacity={0.3} />
            <stop offset="72%" stopColor="var(--chart-download)" stopOpacity={0.07} />
            <stop offset="100%" stopColor="var(--chart-download)" stopOpacity={0} />
          </linearGradient>
          <linearGradient id={gradId("traffic-ul-fill")} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--chart-upload)" stopOpacity={0.26} />
            <stop offset="72%" stopColor="var(--chart-upload)" stopOpacity={0.05} />
            <stop offset="100%" stopColor="var(--chart-upload)" stopOpacity={0} />
          </linearGradient>
          <linearGradient id={gradId("traffic-proxy-fill")} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--chart-download)" stopOpacity={0.3} />
            <stop offset="72%" stopColor="var(--chart-download)" stopOpacity={0.07} />
            <stop offset="100%" stopColor="var(--chart-download)" stopOpacity={0} />
          </linearGradient>
          <linearGradient id={gradId("traffic-direct-fill")} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--color-kumo-success)" stopOpacity={0.28} />
            <stop offset="72%" stopColor="var(--color-kumo-success)" stopOpacity={0.06} />
            <stop offset="100%" stopColor="var(--color-kumo-success)" stopOpacity={0} />
          </linearGradient>
        </defs>
        <CartesianGrid vertical={false} stroke="var(--color-kumo-hairline)" strokeDasharray="3 3" />
        {axisStyle === "relative" ? (
          <XAxis
            type="number"
            dataKey="x"
            domain={[-55, 0]}
            ticks={[-55, -30, 0]}
            tickFormatter={relativeAge}
            tickLine={false}
            axisLine={false}
            tickMargin={10}
            height={32}
            tick={{ fill: "var(--text-color-kumo-subtle)", fontSize: 12 }}
          />
        ) : (
          <XAxis
            dataKey="label"
            tickLine={false}
            axisLine={false}
            tickMargin={8}
            minTickGap={28}
            height={30}
            tick={{ fill: "var(--text-color-kumo-subtle)", fontSize: 11 }}
          />
        )}
        <YAxis
          domain={[0, yScale.domainMax]}
          ticks={yScale.ticks}
          width={80}
          allowDecimals={false}
          tickFormatter={rate}
          tickLine={false}
          axisLine={false}
          tickMargin={6}
          tick={{ fill: "var(--text-color-kumo-subtle)", fontSize: 11.5 }}
        />
        {peak > 0 && (
          <ReferenceLine
            y={peak}
            stroke="var(--color-kumo-line)"
            strokeDasharray="2 4"
            strokeOpacity={0.75}
            label={{
              value: `Peak ${rate(peak)}`,
              position: "top",
              fill: "var(--text-color-kumo-subtle)",
              fontSize: 10.5,
              offset: 4,
            }}
          />
        )}
        <Tooltip
          content={UnifiedRateTooltip}
          isAnimationActive={false}
          cursor={{ stroke: "var(--color-kumo-line)", strokeDasharray: "3 3" }}
        />
        {activeSeries.map(item => (
          <Area
            key={`${item.key}-area`}
            type="monotone"
            dataKey={item.key}
            stroke="none"
            fill={`url(#${gradId(item.gradientId)})`}
            fillOpacity={1}
            dot={false}
            activeDot={false}
            tooltipType="none"
            isAnimationActive={false}
            connectNulls={false}
          />
        ))}
        {activeSeries.map(item => (
          <Line
            key={item.key}
            type="monotone"
            dataKey={item.key}
            name={item.name}
            stroke={item.color}
            strokeWidth={2.25}
            strokeDasharray={item.dash}
            dot={renderDots ? { r: 2.25, strokeWidth: 0, fill: item.color } : false}
            activeDot={{ r: 5, strokeWidth: 2.5, stroke: "var(--color-kumo-base)", fill: item.color }}
            isAnimationActive={false}
            connectNulls={false}
          />
        ))}
      </ComposedChart>
    </ResponsiveContainer>
  );
}

export default TrafficSeriesChart;
