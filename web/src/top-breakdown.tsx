import { Badge } from "@cloudflare/kumo/components/badge";
import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import {
  CrosshairIcon,
  DevicesIcon,
  FunnelSimpleIcon,
  GlobeHemisphereWestIcon,
  HardDrivesIcon,
  LinkSimpleIcon,
  ShareNetworkIcon,
  type Icon,
} from "@phosphor-icons/react";
import { useEffect, useMemo, useRef, useState, type HTMLAttributes } from "react";
import { deviceMAC, exactDomainFilter, normalizeDeviceIdentity, normalizeIPAddress } from "./observe/filter.ts";
import type { components } from "./api.generated.ts";
import { applyFrozenRowOrder, bytes } from "./traffic-data.ts";
import { cardTitle, formatCountryBadge } from "./ui.ts";

export { applyFrozenRowOrder };

type ObserveGeoStat = components["schemas"]["ObserveGeoStat"];
type FlowFilter = components["schemas"]["FlowFilter"];
type ObserveTopEntry = components["schemas"]["ObserveTopEntry"];
type NodeGeo = components["schemas"]["NodeGeo"];

export type TopBreakdownCategory = "devices" | "domains" | "countries" | "nodes" | "outbounds" | "rules";

/** Canonical category icons shared identically across Overview and Observe → Traffic & Map. */
export const TOP_CATEGORY_ICONS: Readonly<Record<TopBreakdownCategory, Icon>> = {
  devices: DevicesIcon,
  domains: LinkSimpleIcon,
  countries: GlobeHemisphereWestIcon,
  nodes: HardDrivesIcon,
  outbounds: ShareNetworkIcon,
  rules: FunnelSimpleIcon,
};

export function buildDeviceFilterPatch(entry: ObserveTopEntry): Partial<FlowFilter> {
  if (deviceMAC.test(entry.key)) return { device_ids: [normalizeDeviceIdentity(entry.key)] };
  if (entry.sublabel && deviceMAC.test(entry.sublabel)) return { device_ids: [normalizeDeviceIdentity(entry.sublabel)] };
  return { device_ids: [normalizeIPAddress(entry.key)], has_mac: false };
}

export function buildTopCountryRows(
  geo: readonly ObserveGeoStat[],
  options: { limit?: number; filterPrefix?: Partial<FlowFilter>; href?: string } = {},
): TopBreakdownRow[] {
  const { limit = 10, filterPrefix, href } = options;
  return geo.slice(0, limit).map(item => ({
    key: item.country_code,
    label: item.country_name || item.country_code,
    badge: item.country_code,
    sublabel: `Proxy ${(item.proxy_flows ?? 0).toLocaleString()} · Direct ${(item.direct_flows ?? 0).toLocaleString()} · Blocked ${(item.blocked_flows ?? 0).toLocaleString()}`,
    flows: item.flows ?? 0,
    activeFlows: item.active_flows ?? 0,
    totalBytes: (item.upload_bytes ?? 0) + (item.download_bytes ?? 0),
    filterPatch: { ...filterPrefix, countries: [item.country_code.toUpperCase()] },
    href,
  }));
}

export function buildTopNodeRows(
  entries: readonly ObserveTopEntry[],
  options: {
    limit?: number;
    nodeGeoByNameOrId?: ReadonlyMap<string, NodeGeo>;
    filterPrefix?: Partial<FlowFilter>;
    href?: string;
  } = {},
): TopBreakdownRow[] {
  const { limit = 10, nodeGeoByNameOrId, filterPrefix, href } = options;
  return entries.slice(0, limit).map(item => {
    const loc = nodeGeoByNameOrId?.get(item.key) ?? nodeGeoByNameOrId?.get(item.label);
    const geoParts: string[] = [];
    if (item.sublabel) geoParts.push(item.sublabel);
    if (loc?.location?.city || loc?.location?.country_name || loc?.location?.country_code) {
      geoParts.push(
        [loc.location.city, loc.location.country_name || loc.location.country_code].filter(Boolean).join(", "),
      );
    }
    if (loc?.location?.asn) {
      geoParts.push(`AS${loc.location.asn}${loc.location.as_org ? ` ${loc.location.as_org}` : ""}`);
    }
    return {
      key: item.key,
      label: item.label || item.key,
      badge: item.country_code || loc?.location?.country_code,
      sublabel: geoParts.join(" · ") || undefined,
      flows: item.flows ?? 0,
      activeFlows: item.active_flows ?? 0,
      totalBytes: (item.upload_bytes ?? 0) + (item.download_bytes ?? 0),
      filterPatch: { ...filterPrefix, nodes: [item.key] },
      href,
    };
  });
}

export function buildTopOutboundRows(
  entries: readonly ObserveTopEntry[],
  options: { limit?: number; filterPrefix?: Partial<FlowFilter>; href?: string } = {},
): TopBreakdownRow[] {
  const { limit = 10, filterPrefix, href } = options;
  return entries.slice(0, limit).map(item => ({
    key: item.key,
    label: item.label || item.key,
    sublabel: item.sublabel,
    flows: item.flows ?? 0,
    activeFlows: item.active_flows ?? 0,
    totalBytes: (item.upload_bytes ?? 0) + (item.download_bytes ?? 0),
    filterPatch: { ...filterPrefix, effective_outbounds: [item.key] },
    href,
  }));
}

export function buildTopDeviceRows(
  entries: readonly ObserveTopEntry[],
  options: { limit?: number; href?: string } = {},
): TopBreakdownRow[] {
  const { limit = 10, href } = options;
  return entries.slice(0, limit).map(item => ({
    key: item.key,
    label: item.label || item.key,
    sublabel:
      [item.sublabel && item.sublabel !== item.label ? item.sublabel : undefined, ...(item.client_sets ?? [])]
        .filter(Boolean)
        .join(" · ") || undefined,
    flows: item.flows ?? 0,
    activeFlows: item.active_flows ?? 0,
    totalBytes: (item.upload_bytes ?? 0) + (item.download_bytes ?? 0),
    filterPatch: buildDeviceFilterPatch(item),
    href,
  }));
}

export function buildTopDomainRows(
  entries: readonly ObserveTopEntry[],
  options: { limit?: number; filterPrefix?: Partial<FlowFilter>; href?: string } = {},
): TopBreakdownRow[] {
  const { limit = 10, filterPrefix, href } = options;
  return entries.slice(0, limit).map(item => ({
    key: item.key,
    label: item.label || item.key,
    badge: item.country_code,
    sublabel: item.sublabel,
    flows: item.flows ?? 0,
    activeFlows: item.active_flows ?? 0,
    totalBytes: (item.upload_bytes ?? 0) + (item.download_bytes ?? 0),
    filterPatch: { ...filterPrefix, domains: [exactDomainFilter(item.key)] },
    href,
  }));
}

export function buildTopRuleRows(
  entries: readonly ObserveTopEntry[],
  options: { limit?: number; filterPrefix?: Partial<FlowFilter>; href?: string } = {},
): TopBreakdownRow[] {
  const { limit = 10, filterPrefix, href } = options;
  return entries.slice(0, limit).map(item => ({
    key: item.key,
    label: item.label || item.key,
    sublabel: item.sublabel,
    flows: item.flows ?? 0,
    activeFlows: item.active_flows ?? 0,
    totalBytes: (item.upload_bytes ?? 0) + (item.download_bytes ?? 0),
    filterPatch: item.rule
      ? { ...filterPrefix, rule: item.rule }
      : { ...filterPrefix, search: item.label || item.key },
    href,
  }));
}

export interface TopBreakdownRow {
  key: string;
  label: string;
  sublabel?: string;
  badge?: string;
  flows: number;
  activeFlows: number;
  totalBytes: number;
  filterPatch?: Partial<FlowFilter>;
  href?: string;
}

const SERIES_COLORS = [
  "var(--chart-series-1)",
  "var(--chart-series-2)",
  "var(--chart-series-3)",
  "var(--chart-series-4)",
  "var(--chart-series-5)",
  "var(--chart-series-6)",
  "var(--chart-series-7)",
  "var(--chart-series-8)",
  "var(--chart-error)",
  "var(--text-color-kumo-subtle)",
] as const;

function flowCount(count: number): string {
  return `${count.toLocaleString()} ${count === 1 ? "flow" : "flows"}`;
}

function breakdownMetric(rows: readonly TopBreakdownRow[]) {
  const field = rows.some(row => row.totalBytes > 0) ? "totalBytes" : "flows";
  return {
    field,
    total: rows.reduce((sum, row) => sum + row[field], 0),
    label: field === "totalBytes" ? "Share of shown bytes" : "Share of shown flows",
    format: field === "totalBytes" ? bytes : flowCount,
  } as const;
}

function formatSharePct(value: number, total: number): string {
  if (total <= 0 || value <= 0) return "0%";
  const pct = (value / total) * 100;
  return pct < 1 ? "<1%" : `${Math.round(pct)}%`;
}

export function useFrozenRowOrder<T extends { key: string }>(
  items: readonly T[],
  frozen: boolean,
  resetKey?: string,
): T[] {
  const frozenKeysRef = useRef<string[] | null>(null);
  const prevResetRef = useRef(resetKey);

  if (prevResetRef.current !== resetKey) {
    prevResetRef.current = resetKey;
    frozenKeysRef.current = null;
  }

  useEffect(() => {
    if (!frozen) frozenKeysRef.current = null;
  }, [frozen]);

  return useMemo(() => {
    if (!frozen) {
      frozenKeysRef.current = items.map(item => item.key);
      return [...items];
    }
    if (!frozenKeysRef.current) {
      frozenKeysRef.current = items.map(item => item.key);
    }
    return applyFrozenRowOrder(items, frozenKeysRef.current);
  }, [items, frozen]);
}

type BreakdownProps = {
  rows: readonly TopBreakdownRow[];
  emptyText: string;
  resetKey?: string;
  highlightedKey?: string | null;
  onSelectRow?: (row: TopBreakdownRow) => void;
  onHoverRow?: (row: TopBreakdownRow | null) => void;
  onLocateRow?: (row: TopBreakdownRow) => void;
  canLocateRow?: (row: TopBreakdownRow) => boolean;
};

function BreakdownTarget({
  row, onSelectRow, className, tabIndex, ...props
}: HTMLAttributes<HTMLElement> & Pick<BreakdownProps, "onSelectRow"> & { row: TopBreakdownRow }) {
  const actionClass = `${className} cursor-pointer hover:bg-kumo-tint focus-visible:outline-2 focus-visible:outline-kumo-brand`;
  if (onSelectRow && row.filterPatch) {
    return <button className={actionClass} tabIndex={tabIndex} type="button" onClick={() => onSelectRow(row)} {...props} />;
  }
  if (row.href) return <a className={actionClass} tabIndex={tabIndex} href={row.href} {...props} />;
  return <div className={className} {...props} />;
}

export function TopBreakdownContent({
  rows,
  emptyText,
  resetKey,
  highlightedKey,
  onSelectRow,
  onHoverRow,
  onLocateRow,
  canLocateRow,
}: BreakdownProps) {
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const displayRows = useFrozenRowOrder(rows, hovered || focused, resetKey);
  if (!displayRows.length) {
    return <p className="py-3 text-xs text-kumo-subtle">{emptyText}</p>;
  }

  const metric = breakdownMetric(displayRows);
  const entries = displayRows.map((row, index) => {
    const value = row[metric.field];
    return {
      row,
      value: metric.format(value),
      pct: formatSharePct(value, metric.total),
      share: metric.total > 0 ? value / metric.total : 0,
      color: SERIES_COLORS[index % SERIES_COLORS.length],
    };
  });
  return (
    <div
      className="@container min-w-0"
      onPointerEnter={() => setHovered(true)}
      onPointerLeave={() => {
        setHovered(false);
        onHoverRow?.(null);
      }}
      onFocus={() => setFocused(true)}
      onBlur={() => {
        setFocused(false);
        onHoverRow?.(null);
      }}
    >
      <div className="mb-1.5 flex items-baseline justify-between gap-2 text-xs text-kumo-subtle">
        <span>{metric.label}</span>
        <span className="font-medium text-kumo-default tabular-nums">{metric.format(metric.total)}</span>
      </div>
      <div className="ui-bar-reveal mb-1 flex h-1.5 overflow-hidden rounded-full bg-kumo-recessed" role="group" aria-label={metric.label}>
        {entries.map(({ row, value, pct, share, color }) => share > 0 && (
          <BreakdownTarget
            key={row.key}
            row={row}
            onSelectRow={onSelectRow}
            tabIndex={-1}
            title={`${row.label}: ${value} (${pct})`}
            onPointerEnter={onHoverRow ? () => onHoverRow(row) : undefined}
            className="ui-bar-smooth h-full shrink-0 [&:is(a,button):hover]:opacity-80"
            style={{ width: `${share * 100}%`, backgroundColor: color }}
          />
        ))}
      </div>
      <ul className="divide-y divide-kumo-hairline">
        {entries.map(({ row, value, pct, color }) => {
          const details = [
            metric.field === "totalBytes" && flowCount(row.flows),
            row.activeFlows > 0 && `${row.activeFlows.toLocaleString()} live`,
          ].filter(Boolean).join(" · ");
          const isHighlighted = Boolean(highlightedKey && highlightedKey.toUpperCase() === row.key.toUpperCase());
          const showLocate = Boolean(onLocateRow && (!canLocateRow || canLocateRow(row)));
          return (
            <li
              key={row.key}
              className="flex min-w-0 items-center gap-1"
              onPointerEnter={onHoverRow ? () => onHoverRow(row) : undefined}
              onPointerLeave={onHoverRow ? () => onHoverRow(null) : undefined}
            >
              <BreakdownTarget
                row={row}
                onSelectRow={onSelectRow}
                data-breakdown-key={row.key}
                className={`grid min-h-11 min-w-0 flex-1 grid-cols-[minmax(0,1fr)_auto] items-baseline gap-x-2 gap-y-0.5 rounded-sm px-1 py-2 text-left text-xs no-underline transition-colors ${
                  isHighlighted ? "bg-kumo-info-tint/60 ring-1 ring-inset ring-kumo-info/35" : ""
                }`}
              >
                <span className="col-span-2 flex min-w-0 items-center gap-1.5 @xs:col-span-1">
                  <span aria-hidden="true" className="size-2 shrink-0 rounded-full" style={{ backgroundColor: color }} />
                  <span title={row.label} className="truncate font-medium text-kumo-default">{row.label}</span>
                  {row.badge && <Badge variant="outline" className="shrink-0">{formatCountryBadge(row.badge)}</Badge>}
                </span>
                <span className="pl-3.5 font-mono text-[11px] text-kumo-default tabular-nums @xs:pl-0 @xs:text-right">
                  {value} <span className="text-kumo-subtle">({pct})</span>
                </span>
                {row.sublabel && (
                  <span
                    title={row.sublabel}
                    className="col-span-2 col-start-1 row-start-2 truncate pl-3.5 text-[11px] text-kumo-subtle @xs:col-span-1"
                  >
                    {row.sublabel}
                  </span>
                )}
                {details && (
                  <span className="col-start-2 whitespace-nowrap text-right font-mono text-[11px] text-kumo-subtle tabular-nums">
                    {details}
                  </span>
                )}
              </BreakdownTarget>
              {showLocate && onLocateRow && (
                <button
                  type="button"
                  aria-label={`Locate ${row.label} on map`}
                  title={`Fly to ${row.label} on map`}
                  onClick={() => onLocateRow(row)}
                  className="inline-flex size-7 shrink-0 cursor-pointer items-center justify-center rounded-md text-kumo-subtle transition-colors outline-none hover:bg-kumo-tint hover:text-kumo-info focus-visible:ring-2 focus-visible:ring-kumo-brand"
                >
                  <CrosshairIcon size={13} aria-hidden />
                </button>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export function TopBreakdownCard({
  title, icon: Icon, subtitle, className = "", ...content
}: BreakdownProps & { title: string; icon: Icon; subtitle?: string; className?: string }) {
  return (
    <LayerCard render={<section aria-label={title} />} className={`mb-3 break-inside-avoid ${className}`}>
      <LayerCard.Secondary className="justify-between gap-2">
        <h3 className={`${cardTitle} flex min-w-0 items-center gap-1.5`}>
          <Icon size={15} className="shrink-0 text-kumo-subtle" aria-hidden />
          {title}
        </h3>
        {subtitle && <span className="shrink-0 text-xs text-kumo-subtle tabular-nums">{subtitle}</span>}
      </LayerCard.Secondary>
      <LayerCard.Primary className="min-w-0 px-3 pt-3 pb-1 md:px-4">
        <TopBreakdownContent {...content} />
      </LayerCard.Primary>
    </LayerCard>
  );
}
