import type { ReactNode } from "react";
import type {
  DeviceStatus,
  FlowFilter,
  GlobalStatus,
  GroupStatus,
  ObserveDrilldown,
  Page,
  PathStats,
  TrafficSeriesResponse,
  TrafficWindow,
} from "./types.ts";
import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import { Tabs } from "@cloudflare/kumo/components/tabs";
import { ArrowRightIcon } from "@phosphor-icons/react";
import { Component, lazy, Suspense, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { request } from "./api.ts";
import { Disclosure } from "./disclosure.tsx";
import { nodeHealthLabels } from "./health.ts";
import { InlineNotice, StatusBanner } from "./notice.tsx";
import { createView } from "./react-view.ts";
import { TimeWindowPicker } from "./time-window.tsx";
import { bytes, share, type TrafficChartMode } from "./traffic-data.ts";
import { TrafficPanel } from "./traffic.tsx";
import { cardTitle, framedList, groupLabel, inset } from "./ui.ts";
import {
  decodeOverviewParams,
  defaultOverviewTopCategory,
  encodeOverviewParams,
  overviewStatesEqual,
  parseHashLocation,
  replaceHashParams,
  type OverviewScope,
  type OverviewTopCategory,
  type OverviewURLState,
} from "./shell-url.ts";

interface ScopeState<T> {
  snapshot: T | null;
  message?: string;
  tone?: "warning" | "error";
  updatedAt?: number;
  error?: string;
}

const OverviewInsights = lazy(() => import("./overview-insights.tsx"));

class OverviewInsightsBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    return this.state.failed ? null : this.props.children;
  }
}

function useTrafficSeries(
  endpoint: "/api/device/traffic/series" | "/api/traffic/series",
  window: TrafficWindow,
  scope: string | null,
  refreshToken: number | undefined,
) {
  const key = scope === null ? null : `${scope}/${window}`;
  const [result, setResult] = useState<{ key: string; data: TrafficSeriesResponse | null } | null>(null);

  const pending = useRef<Promise<TrafficSeriesResponse> | null>(null);
  // A scope change invalidates its response. Routine status polls share the pending read.
  useEffect(() => () => { pending.current = null; }, [endpoint, key]);
  useEffect(() => {
    if (key === null) {
      setResult(null);
      return;
    }
    if (pending.current) return;
    const read = request<TrafficSeriesResponse>(endpoint, "POST", { window });
    pending.current = read;
    const finish = (data: TrafficSeriesResponse | null) => {
      if (pending.current !== read) return;
      pending.current = null;
      setResult({ key, data });
    };
    read.then(response => finish(response.window === window ? response : null), () => finish(null));
  }, [endpoint, window, key, refreshToken]);

  return result?.key === key ? result : null;
}

function MetricValue({ value, pct }: { value: string; pct?: string }) {
  return pct ? (
    <>
      {value} <span className="font-normal text-kumo-subtle">({pct})</span>
    </>
  ) : (
    value
  );
}

function ConnectionMetrics({ stats, total = false, totalStats }: { stats: PathStats; total?: boolean; totalStats?: PathStats }) {
  const connections = total ? stats.total_connections ?? 0 : stats.active_connections ?? 0;
  const totalConnections = total ? totalStats?.total_connections : totalStats?.active_connections;
  const metrics: [string, ReactNode][] = [
    [total ? "Total connections" : "Active connections", <MetricValue value={connections.toLocaleString()} pct={share(connections, totalConnections)} />],
    ["Uploaded", <MetricValue value={bytes(stats.upload_bytes)} pct={share(stats.upload_bytes, totalStats?.upload_bytes)} />],
    ["Downloaded", <MetricValue value={bytes(stats.download_bytes)} pct={share(stats.download_bytes, totalStats?.download_bytes)} />],
  ];
  return (
    <dl className="connection-metrics grid grid-cols-[repeat(auto-fit,minmax(min(100%,5rem),1fr))] gap-x-3 gap-y-2.5">
      {metrics.map(([label, value]) => (
        <div key={label} className="flex min-w-0 flex-col justify-between gap-1">
          <dt className="text-xs text-kumo-subtle">{label}</dt>
          <dd className="text-sm font-medium tabular-nums">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function StatusSection({
  title,
  meta,
  collapsedMeta,
  className,
  defaultOpenOnWide = false,
  children,
}: {
  title: string;
  meta?: ReactNode;
  collapsedMeta?: ReactNode;
  className: string;
  defaultOpenOnWide?: boolean;
  children: ReactNode;
}) {
  const [roomy] = useState(() => (defaultOpenOnWide ? matchMedia("(min-width: 1024px) and (min-height: 600px) and (not (pointer: coarse))") : null));
  const [open, setOpen] = useState(() => roomy?.matches ?? false);
  const manuallyToggled = useRef(false);
  useEffect(() => {
    if (!roomy) return;
    const applyDefault = () => {
      if (!manuallyToggled.current) setOpen(roomy.matches);
    };
    roomy.addEventListener("change", applyDefault);
    applyDefault();
    return () => roomy.removeEventListener("change", applyDefault);
  }, [roomy]);
  const controlled = defaultOpenOnWide || collapsedMeta != null;
  const shownMeta = open ? meta : collapsedMeta ?? meta;
  return (
    <Disclosure
      className={`status-section border-t border-kumo-hairline ${className}`}
      title={title}
      meta={shownMeta}
      isOpen={controlled ? open : undefined}
      onOpenChange={
        controlled
          ? next => {
              manuallyToggled.current = true;
              setOpen(next);
            }
          : undefined
      }
    >
      {children}
    </Disclosure>
  );
}

function Records({ entries, compact = false, mono = false }: { entries: [string, ReactNode, ReactNode?][]; compact?: boolean; mono?: boolean }) {
  return (
    <dl className="status-records">
      {entries.map(([name, detail, meta]) => (
        <div
          key={name}
          className={`grid border-t border-kumo-hairline first:border-t-0 first:pt-0 last:pb-0 ${compact ? "gap-0.5 py-2" : "gap-1.5 py-3"}`}
        >
          <dt className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
            <span className={`min-w-0 font-medium ${mono ? "font-mono text-xs" : ""}`}>{name}</span>
            {meta != null && <span className="shrink-0 text-xs text-kumo-subtle">{meta}</span>}
          </dt>
          <dd className="grid gap-1 text-xs text-kumo-subtle tabular-nums">{detail}</dd>
        </div>
      ))}
    </dl>
  );
}

function TableDetails({ table }: { table: GlobalStatus["tables"][number] }) {
  const detail = table.breakdown;
  const registry = table.name === "domain-registry";
  const limit = table.limit ? (registry ? bytes(table.limit) : table.limit.toLocaleString()) : "unlimited";
  return (
    <>
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
        {table.error ? (
          <InlineNotice tone="error">
            Unavailable: {table.error}; limit: {limit}
          </InlineNotice>
        ) : (
          <span>
            {registry ? `Estimated memory: ${bytes(table.used)}` : table.used.toLocaleString()} / {limit}
            {!registry && " entries"}
            {table.limit > 0 && ` (${((table.used / table.limit) * 100).toFixed(1)}%)`}
          </span>
        )}
        <span>On full: {table.on_full}</span>
      </div>
      {(table.name === "domain-kernel" || detail) && (
        <div className="grid grid-cols-2 gap-x-3 gap-y-0.5 pt-1">
          {table.name === "domain-kernel" && (
            <>
              <span>Candidates: {(table.candidates ?? 0).toLocaleString()}</span>
              <span>Omitted: {table.error ? "unavailable" : Math.max(0, (table.candidates ?? 0) - table.limit).toLocaleString()}</span>
              <span>Pending: {(table.pending ?? 0).toLocaleString()}</span>
            </>
          )}
          {detail && (
            <>
              <span>Pairs: {detail.pairs.toLocaleString()}</span>
              <span>Domains: {detail.domains.toLocaleString()}</span>
              <span>IPs: {detail.ips.toLocaleString()}</span>
              <span>IPv4: {detail.ipv4.toLocaleString()}</span>
              <span>IPv6: {detail.ipv6.toLocaleString()}</span>
              <span>GC (pairs): {detail.gc.toLocaleString()}</span>
              <span>Incomplete buckets: {detail.incomplete_buckets.toLocaleString()}</span>
              <span>Pair omissions: {detail.omitted_pairs.toLocaleString()}</span>
            </>
          )}
        </div>
      )}
    </>
  );
}

function TableAlerts({ tables }: { tables: GlobalStatus["tables"] }) {
  return tables.map(
    ({ name, alert }) =>
      alert && (
        <div key={name} className="table-alert">
          <StatusBanner
            tone={alert.level === "degraded" ? "error" : "warning"}
            title={`${alert.level === "degraded" ? "Degraded" : "Warning"}: ${name}`}
            description={alert.message}
          />
        </div>
      ),
  );
}

function formatSwitchSummary(recent: number, failovers: number) {
  if (!recent) return "0";
  const failText = `${failovers.toLocaleString()} failover${failovers === 1 ? "" : "s"}`;
  if (failovers > 0 && failovers === recent) return failText;
  if (failovers > 0) return `${recent.toLocaleString()} (${failText})`;
  return recent.toLocaleString();
}

function routerClockMs(startedAt: string, uptimeNs: number): number | null {
  if (!startedAt || startedAt.startsWith("0001-")) return null;
  const startedMs = Date.parse(startedAt);
  if (!Number.isFinite(startedMs) || !Number.isFinite(uptimeNs)) return null;
  return startedMs + uptimeNs / 1e6;
}

function formatRelativeAgo(iso?: string, nowMs?: number | null) {
  if (!iso || iso.startsWith("0001-") || nowMs == null || !Number.isFinite(nowMs)) return "";
  const ms = nowMs - Date.parse(iso);
  if (!Number.isFinite(ms)) return "";
  const seconds = Math.max(0, Math.floor(ms / 1000));
  if (seconds < 60) return "just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function groupFilterPatch(name: string): Partial<FlowFilter> {
  if (name === "direct") return { verdicts: ["direct"] };
  if (name === "block") return { verdicts: ["block"] };
  return { outbounds: [name] };
}

function GroupEntry({
  group,
  totalStats,
  nowMs,
  admin,
  window,
  onOpenObserve,
}: {
  group: GroupStatus;
  totalStats: PathStats;
  nowMs: number | null;
  admin: boolean;
  window: TrafficWindow;
  onOpenObserve?: ObserveDrilldown;
}) {
  const [open, setOpen] = useState(false);
  const active = group.stats.active_connections ?? 0;
  const nodesLabel = `${group.nodes.length} node${group.nodes.length === 1 ? "" : "s"}`;
  const sw = group.availability?.switches;
  const failovers24h = sw?.failovers_24h ?? 0;
  const switches24h = sw?.recent_24h ?? 0;
  const baseMeta = active > 0 ? `${active.toLocaleString()} active · ${nodesLabel}` : nodesLabel;
  const meta = failovers24h > 0 ? `${baseMeta} · ${failovers24h.toLocaleString()} failover${failovers24h === 1 ? "" : "s"}` : baseMeta;
  const switchParts: string[] = [];
  if (sw) {
    if (sw.failovers_24h > 0) switchParts.push(`${sw.failovers_24h.toLocaleString()} failover${sw.failovers_24h === 1 ? "" : "s"}`);
    if (sw.reselects_24h > 0) switchParts.push(`${sw.reselects_24h.toLocaleString()} reselect${sw.reselects_24h === 1 ? "" : "s"}`);
    if (sw.manual_switches_24h > 0) switchParts.push(`${sw.manual_switches_24h.toLocaleString()} manual`);
  }
  const lastFailoverAgo = formatRelativeAgo(sw?.last_failover_at, nowMs);
  const lastSwitchAgo = formatRelativeAgo(sw?.last_switch_at, nowMs);
  const canDrill = admin && Boolean(onOpenObserve);

  return (
    <Disclosure
      className="status-entry px-4"
      name={group.name}
      isOpen={open}
      onOpenChange={setOpen}
      title={<strong className="font-medium">{group.name}</strong>}
      meta={meta}
    >
      <div className="grid gap-3 -mb-1">
        <div className="flex flex-wrap items-center justify-between gap-2 -mt-2">
          <p className="status-entry-description text-xs text-kumo-subtle">
            {group.policy || group.target_kind} · {group.health}
          </p>
          {canDrill && (
            <button
              type="button"
              data-observe-group={group.name}
              onClick={() => onOpenObserve!("topology", groupFilterPatch(group.name), window)}
              className="inline-flex cursor-pointer items-center gap-1 rounded text-xs font-medium text-kumo-link outline-none hover:underline focus-visible:ring-2 focus-visible:ring-kumo-brand"
            >
              Observe
              <ArrowRightIcon className="size-3" aria-hidden />
            </button>
          )}
        </div>
        {sw && (switches24h > 0 || sw.total > 0) && (
          <p className="status-entry-switches -mt-1.5 text-xs text-kumo-subtle tabular-nums">
            24h switches: {switchParts.length ? switchParts.join(", ") : "0"}
            {lastFailoverAgo ? ` · last failover ${lastFailoverAgo}` : lastSwitchAgo ? ` · last switch ${lastSwitchAgo}` : ""}
          </p>
        )}
        <ConnectionMetrics stats={group.stats} totalStats={totalStats} />
        {open &&
          (group.nodes.length ? (
            <div className="status-node-section border-t border-kumo-hairline pt-3">
              <h4 className={`mb-2.5 ${groupLabel}`}>Nodes</h4>
              <div
                className="status-nodes -mr-2 max-h-72 overflow-y-auto overscroll-contain pr-2 [scrollbar-width:thin] focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-kumo-brand"
                tabIndex={0}
                role="region"
                aria-label={`${group.name} nodes`}
              >
                <ul className="grid gap-3">
                  {group.nodes.map((node, index) => (
                    <li key={index} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 text-sm">
                      <div className="grid min-w-0 gap-0.5">
                        {canDrill ? (
                          <button
                            type="button"
                            data-observe-node={node.name}
                            onClick={() =>
                              onOpenObserve!(
                                "topology",
                                node.name === "direct"
                                  ? { verdicts: ["direct"] }
                                  : { nodes: [node.name] },
                                window,
                              )
                            }
                            className="status-node-name min-w-0 cursor-pointer text-left font-medium text-kumo-default outline-none hover:text-kumo-link hover:underline focus-visible:rounded-xs focus-visible:ring-2 focus-visible:ring-kumo-brand"
                          >
                            {node.name}
                          </button>
                        ) : (
                          <span className="status-node-name min-w-0 font-medium">{node.name}</span>
                        )}
                        <span className="status-node-state text-xs text-kumo-subtle">{nodeHealthLabels[node.health]}</span>
                        {((node.stats.upload_bytes ?? 0) > 0 || (node.stats.download_bytes ?? 0) > 0) && (
                          <span className="status-node-traffic text-xs text-kumo-subtle tabular-nums">
                            ↑ <MetricValue value={bytes(node.stats.upload_bytes)} pct={share(node.stats.upload_bytes, totalStats.upload_bytes)} /> · ↓{" "}
                            <MetricValue value={bytes(node.stats.download_bytes)} pct={share(node.stats.download_bytes, totalStats.download_bytes)} />
                          </span>
                        )}
                      </div>
                      <span
                        className={`status-node-count shrink-0 whitespace-nowrap text-right text-xs tabular-nums ${node.stats.active_connections ? "font-medium text-kumo-default" : "text-kumo-subtle"}`}
                      >
                        {node.stats.active_connections} active
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          ) : (
            <p className="border-t border-kumo-hairline pt-3 text-sm text-kumo-subtle">No nodes in this group.</p>
          ))}
      </div>
    </Disclosure>
  );
}

function StatusDetails({
  snapshot,
  global,
  prefix,
  admin,
  window,
  onOpenObserve,
}: {
  prefix: string;
  admin: boolean;
  window: TrafficWindow;
  onOpenObserve?: ObserveDrilldown;
} & ({ snapshot: GlobalStatus; global: true } | { snapshot: DeviceStatus; global: false })) {
  const uptime = global ? Math.max(0, Math.floor(snapshot.uptime / 60e9)) : 0;
  const uptimeText = global ? `${Math.floor(uptime / 1440)}d ${Math.floor(uptime / 60) % 24}h ${uptime % 60}m` : "";
  const routerNowMs = global ? routerClockMs(snapshot.started_at, snapshot.uptime) : null;
  const totalConnections = (snapshot.stats.total_connections ?? 0).toLocaleString();
  const switches24h = global ? snapshot.groups.reduce((sum, group) => sum + (group.availability?.switches?.recent_24h ?? 0), 0) : 0;
  const failovers24h = global ? snapshot.groups.reduce((sum, group) => sum + (group.availability?.switches?.failovers_24h ?? 0), 0) : 0;
  const connectionMeta = global
    ? `${totalConnections} total · ${uptimeText}`
    : `${totalConnections} · ↑${bytes(snapshot.stats.upload_bytes)} · ↓${bytes(snapshot.stats.download_bytes)}`;
  return (
    <div className="status-sections mt-4 border-b border-kumo-hairline">
      <StatusSection className="connection-details" title="Connection statistics" collapsedMeta={connectionMeta} defaultOpenOnWide>
        <ConnectionMetrics stats={snapshot.stats} total />
        <dl className="status-facts grid gap-2 border-t border-kumo-hairline pt-4 text-sm">
          <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
            <dt className="text-kumo-subtle">{global ? "Uptime" : "Observed since"}</dt>
            <dd className="tabular-nums">
              {global ? uptimeText : snapshot.started_at.startsWith("0001-") ? "No traffic observed" : new Date(snapshot.started_at).toLocaleString()}
            </dd>
          </div>
          {global && (
            <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
              <dt className="text-kumo-subtle">Direct fallback connections</dt>
              <dd className="tabular-nums">{snapshot.direct_fallback_connections}</dd>
            </div>
          )}
          {global && (
            <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
              <dt className="text-kumo-subtle">Node switches (24h)</dt>
              <dd className="tabular-nums">{formatSwitchSummary(switches24h, failovers24h)}</dd>
            </div>
          )}
          {global && snapshot.kernel_direct && (
            <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
              <dt className="text-kumo-subtle">Direct (kernel)</dt>
              <dd className="tabular-nums">
                ↑ <MetricValue value={bytes(snapshot.kernel_direct.upload_bytes)} pct={share(snapshot.kernel_direct.upload_bytes, snapshot.stats.upload_bytes)} /> · ↓{" "}
                <MetricValue value={bytes(snapshot.kernel_direct.download_bytes)} pct={share(snapshot.kernel_direct.download_bytes, snapshot.stats.download_bytes)} />
              </dd>
            </div>
          )}
        </dl>
      </StatusSection>
      <StatusSection className="outbounds-section" title="Outbounds" meta={global ? snapshot.groups.length : snapshot.outbounds.length} defaultOpenOnWide>
        {global ? (
          <div id={`${prefix}-groups`} className={`status-groups ${framedList} empty:hidden`}>
            {snapshot.groups.map(group => (
              <GroupEntry
                key={group.name}
                group={group}
                totalStats={snapshot.stats}
                nowMs={routerNowMs}
                admin={admin}
                window={window}
                onOpenObserve={onOpenObserve}
              />
            ))}
          </div>
        ) : (
          <div id="device-outbounds" className={`status-groups ${framedList} empty:hidden`}>
            {snapshot.outbounds.map(outbound => (
              <div className="outbound-entry grid gap-2 px-4 py-3" key={outbound.name}>
                <h4 className="font-medium">{outbound.name}</h4>
                <ConnectionMetrics stats={outbound.stats} totalStats={snapshot.stats} />
              </div>
            ))}
          </div>
        )}
        {global
          ? !snapshot.groups.length && <p className="text-sm text-kumo-subtle">No outbounds available.</p>
          : !snapshot.outbounds.length && <p className="text-sm text-kumo-subtle">No attributed upstream connections yet.</p>}
      </StatusSection>
      {global && (
        <>
          <StatusSection className="tables-section" title="Tables" meta={snapshot.tables.length}>
            {snapshot.tables.length > 0 && (
              <Records
                compact
                mono
                entries={snapshot.tables.map(table => [
                  table.name,
                  <TableDetails table={table} />,
                  table.scope === "kernel" ? "Kernel" : "Userspace",
                ])}
              />
            )}
            {!snapshot.tables.length && <p className="text-sm text-kumo-subtle">No tables available.</p>}
          </StatusSection>
          <StatusSection className="plugins-section" title="Plugins" meta={snapshot.plugins?.length || 0}>
            <div className="grid gap-1 text-xs text-kumo-subtle tabular-nums">
              <p className="buffer-memory">
                Body buffers (process): {bytes(snapshot.buffer_memory.used)} / {bytes(snapshot.buffer_memory.limit)}; peak: {bytes(snapshot.buffer_memory.peak)}; denied:{" "}
                {snapshot.buffer_memory.denied.toLocaleString()}
              </p>
              <p>Compiled plugins: {snapshot.compiled_plugins.join(", ") || "none"}</p>
            </div>
            {snapshot.plugins?.length ? (
              <div className="border-t border-kumo-hairline pt-4">
                <Records
                  compact
                  entries={snapshot.plugins.map(plugin => [
                    plugin.id,
                    <>
                      <span>
                        {plugin.enabled ? "Enabled" : "Disabled"}; lifecycle: {plugin.state}
                      </span>
                      <span>
                        HTTP: {plugin.http_active ? "active" : plugin.http_reason}; scopes (effective/declared): {plugin.scopes}/{plugin.declared_scopes}
                      </span>
                    </>,
                    plugin.type,
                  ])}
                />
              </div>
            ) : (
              <p className="text-sm text-kumo-subtle">No plugins configured.</p>
            )}
          </StatusSection>
        </>
      )}
    </div>
  );
}

function ScopeStatus({
  state,
  scope,
  visible,
  labelledBy,
  window,
  seriesResult,
  chartMode,
  onChartModeChange,
  admin,
  onOpenObserve,
}: {
  state: ScopeState<DeviceStatus | GlobalStatus>;
  scope: "device" | "global";
  visible: boolean;
  labelledBy: string;
  window: TrafficWindow;
  seriesResult: ReturnType<typeof useTrafficSeries>;
  chartMode?: TrafficChartMode;
  onChartModeChange?: (mode: TrafficChartMode) => void;
  admin: boolean;
  onOpenObserve?: ObserveDrilldown;
}) {
  const prefix = scope;
  return (
    <div id={`${prefix}-status`} className="status-scope-panel min-w-0" role="tabpanel" aria-labelledby={labelledBy}>
      <h3 id={`${prefix}-heading`} className="sr-only">
        {scope === "global" ? "All devices" : "This device"}
      </h3>
      {state.error && (
        <div className="status-updated mb-2 text-xs text-kumo-subtle">
          <InlineNotice tone="error">{state.error}</InlineNotice>
        </div>
      )}
      <div id={`${prefix}-traffic`}>
        {state.snapshot && visible ? (
          <TrafficPanel
            stats={state.snapshot.stats}
            window={window}
            seriesData={seriesResult?.data}
            seriesError={seriesResult !== null && seriesResult.data === null}
            allowDatapathToggle={scope === "global"}
            chartMode={scope === "global" ? chartMode : "direction"}
            onChartModeChange={scope === "global" ? onChartModeChange : undefined}
          />
        ) : (
          !state.snapshot &&
          (state.tone ? (
            <StatusBanner tone={state.tone} title={state.message || ""} />
          ) : (
            <p className="mt-1.5 text-sm text-kumo-subtle">{state.message}</p>
          ))
        )}
        {visible && !state.error && scope === "global" && state.snapshot && "tables" in state.snapshot && (
          <TableAlerts tables={state.snapshot.tables} />
        )}
        {state.snapshot &&
          ("groups" in state.snapshot ? (
            <StatusDetails
              snapshot={state.snapshot}
              global
              prefix={prefix}
              admin={admin}
              window={window}
              onOpenObserve={onOpenObserve}
            />
          ) : (
            <StatusDetails
              snapshot={state.snapshot}
              global={false}
              prefix={prefix}
              admin={admin}
              window={window}
              onOpenObserve={onOpenObserve}
            />
          ))}
      </div>
    </div>
  );
}

function readInitialOverviewState(): OverviewURLState {
  if (typeof location === "undefined") {
    return { scope: "device", window: "1m", chart: "direction" };
  }
  const parsed = parseHashLocation(location.hash);
  if (parsed.route !== "overview") {
    return { scope: "device", window: "1m", chart: "direction" };
  }
  return decodeOverviewParams(parsed.params);
}

interface ExternalOverviewSync {
  seq: number;
  state: OverviewURLState;
}

function Status({
  device,
  global,
  hasGlobal,
  globalResolved,
  admin,
  moonAvailable,
  observeIdentity,
  visible,
  externalSync,
  insightsContainer,
  onOpenObserve,
}: {
  device: ScopeState<DeviceStatus>;
  global: ScopeState<GlobalStatus>;
  hasGlobal: boolean;
  globalResolved: boolean;
  admin: boolean;
  moonAvailable: boolean;
  observeIdentity: string | null;
  visible: boolean;
  externalSync: ExternalOverviewSync | null;
  insightsContainer?: HTMLElement | null;
  onOpenObserve?: ObserveDrilldown;
}) {
  const [initial] = useState(readInitialOverviewState);
  const [scope, setScope] = useState<OverviewScope>(initial.scope);
  const [window, setWindow] = useState<TrafficWindow>(initial.window);
  const [chartMode, setChartMode] = useState<TrafficChartMode>(initial.chart);
  const [topCategory, setTopCategory] = useState<OverviewTopCategory | undefined>(initial.top);
  const lastAppliedSyncSeq = useRef(0);

  useLayoutEffect(() => {
    if (!externalSync || externalSync.seq === lastAppliedSyncSeq.current) return;
    lastAppliedSyncSeq.current = externalSync.seq;
    const next = externalSync.state;
    const current: OverviewURLState = {
      scope,
      window,
      ...(topCategory ? { top: topCategory } : {}),
      chart: chartMode,
    };
    if (overviewStatesEqual(current, next)) return;
    setScope(next.scope);
    setWindow(next.window);
    setChartMode(next.chart);
    setTopCategory(next.top);
  }, [externalSync, scope, window, chartMode, topCategory]);

  useLayoutEffect(() => {
    if (globalResolved && !hasGlobal && scope !== "device") {
      setScope("device");
    }
  }, [globalResolved, hasGlobal, scope]);

  const activeScope: "device" | "global" = scope === "global" && hasGlobal ? "global" : "device";
  const awaitingGlobal = !globalResolved && scope === "global";
  const effectiveTopCategory: OverviewTopCategory =
    topCategory && !(activeScope === "device" && topCategory === "devices")
      ? topCategory
      : defaultOverviewTopCategory(activeScope);

  useEffect(() => {
    if (!visible) return;
    const urlScope: OverviewScope = awaitingGlobal ? "global" : activeScope;
    const params = encodeOverviewParams({
      scope: urlScope,
      window,
      top: topCategory,
      chart: urlScope === "global" ? chartMode : "direction",
    });
    replaceHashParams("overview", params);
  }, [visible, awaitingGlobal, activeScope, window, topCategory, chartMode]);

  // Fetch multi-window traffic series for ALL roles (zero /api/moon/* calls for non-Admin).
  const deviceSeries = useTrafficSeries(
    "/api/device/traffic/series",
    window,
    visible && !awaitingGlobal && activeScope === "device" ? device.snapshot?.device?.mac ?? null : null,
    device.updatedAt,
  );
  const globalSeries = useTrafficSeries(
    "/api/traffic/series",
    window,
    visible && activeScope === "global" && hasGlobal && global.snapshot ? "global" : null,
    global.updatedAt,
  );

  const globalAlertCount =
    hasGlobal && !global.error && global.snapshot
      ? global.snapshot.tables.filter(table => Boolean(table.alert)).length
      : 0;
  const globalTabLabel = !hasGlobal
    ? "All devices"
    : global.error
      ? "All devices (failed)"
      : globalAlertCount
        ? `All devices (${globalAlertCount})`
        : "All devices";

  const controlsTarget = document.getElementById("overview-traffic-controls");
  const historyDescription = moonAvailable
    ? "Sets the transfer history, traffic map and rankings."
    : "Sets the transfer history.";
  const controls = (
    <div role="group" aria-label="Traffic view controls"
      className="grid min-w-0 grid-cols-[auto_1fr] items-center gap-x-2 gap-y-1.5 border-b border-kumo-hairline pb-2 sm:flex sm:flex-wrap sm:justify-between sm:gap-x-4">
      <div className="col-span-2 grid min-w-0 grid-cols-subgrid items-center justify-items-start sm:flex sm:gap-2">
        <span className="text-xs font-semibold text-kumo-default">Traffic scope</span>
        <Tabs
          className="scope-tabs min-w-0"
          listClassName="max-sm:min-h-11 pointer-coarse:min-h-11"
          size="sm"
          variant="segmented"
          value={activeScope}
          activateOnFocus
          onValueChange={next => {
            if (next === "device") setScope("device");
            else if (next === "global" && hasGlobal) setScope("global");
          }}
          tabs={[
            {
              value: "device",
              label: "This device",
              className: `${inset} max-sm:min-h-11 pointer-coarse:min-h-11`,
              render: <button type="button" id="device-tab" aria-controls="device-status" />,
            },
            {
              value: "global",
              label: globalTabLabel,
              className: `${inset} max-sm:min-h-11 pointer-coarse:min-h-11`,
              render: (
                <button
                  type="button"
                  id="global-tab"
                  aria-controls="global-status"
                  aria-disabled={!hasGlobal}
                  title={!hasGlobal ? global.message : global.error}
                />
              ),
            },
          ]}
        />
      </div>
      <div className="col-span-2 grid grid-cols-subgrid items-center justify-items-start sm:flex sm:gap-2" title={historyDescription}>
        <span className="text-xs font-medium text-kumo-subtle">History</span>
        <TimeWindowPicker
          value={window}
          onChange={setWindow}
          ariaLabel="Traffic history window"
          ariaDescription={historyDescription}
          idPrefix="status-window"
        />
      </div>
    </div>
  );
  return (
    <div className="grid min-w-0 gap-4 md:gap-5">
      {controlsTarget ? createPortal(controls, controlsTarget) : controls}
      <LayerCard render={<section aria-labelledby="traffic-title" />} className="status-card min-w-0">
        <LayerCard.Secondary className="flex-wrap justify-between gap-2">
          <h2 id="traffic-title" className={cardTitle}>Status</h2>
          <span className="text-xs font-normal text-kumo-subtle">
            {activeScope === "global" ? "All devices" : "This device"}
          </span>
        </LayerCard.Secondary>
        <LayerCard.Primary id="traffic-content" className="min-h-[360px] gap-0 p-4 md:p-5">
          <div className="status-grid grid">
            <div className="min-w-0" hidden={activeScope !== "device"}>
              <ScopeStatus
                state={device}
                scope="device"
                visible={visible && activeScope === "device"}
                labelledBy="device-tab"
                window={window}
                seriesResult={deviceSeries}
                admin={admin}
                onOpenObserve={onOpenObserve}
              />
            </div>
            <div className="min-w-0" hidden={!hasGlobal || activeScope !== "global"}>
              <ScopeStatus
                state={global}
                scope="global"
                visible={visible && hasGlobal && activeScope === "global"}
                labelledBy="global-tab"
                window={window}
                seriesResult={globalSeries}
                chartMode={chartMode}
                onChartModeChange={setChartMode}
                admin={admin}
                onOpenObserve={onOpenObserve}
              />
            </div>
          </div>
          <p className="traffic-note mt-4 text-xs text-kumo-subtle">
            {activeScope === "global"
              ? "All devices includes observed kernel-direct traffic."
              : "This device counts userspace upstream traffic only."}
          </p>
        </LayerCard.Primary>
      </LayerCard>
      {moonAvailable &&
        visible &&
        !awaitingGlobal &&
        (() => {
          const deck = (
            <OverviewInsightsBoundary key={observeIdentity}>
              <Suspense fallback={null}>
                <OverviewInsights
                  visible={visible}
                  scope={activeScope}
                  deviceMac={device.snapshot?.device?.mac}
                  window={window}
                  topCategory={effectiveTopCategory}
                  onTopCategoryChange={next => {
                    setTopCategory(next === defaultOverviewTopCategory(activeScope) ? undefined : next);
                  }}
                  onOpenObserve={onOpenObserve}
                />
              </Suspense>
            </OverviewInsightsBoundary>
          );
          const portalTarget =
            insightsContainer ?? (typeof document !== "undefined" ? document.getElementById("overview-insights") : null);
          return portalTarget ? createPortal(deck, portalTarget) : deck;
        })()}
    </div>
  );
}

export interface CreateStatusOptions {
  insightsContainer?: HTMLElement | null;
  onOpenObserve?: ObserveDrilldown;
}

export function createStatus(overviewContainer: HTMLElement, options: CreateStatusOptions = {}) {
  let renderOverview: ReturnType<typeof createView> | undefined;
  let device: ScopeState<DeviceStatus> = { snapshot: null, message: "Loading traffic…" };
  let global: ScopeState<GlobalStatus> = { snapshot: null, message: "Login required to view all devices." };
  let page: Page | undefined,
    hasGlobal = false,
    globalResolved = false,
    admin = false,
    moonAvailable = false;
  let observeIdentity: string | null = null;
  let syncSeq = 0;
  let externalSync: ExternalOverviewSync | null = null;
  const updateOverview = () =>
    renderOverview?.(
      <Status
        device={device}
        global={global}
        hasGlobal={hasGlobal}
        globalResolved={globalResolved}
        admin={admin}
        moonAvailable={moonAvailable}
        observeIdentity={observeIdentity}
        visible={page === "overview"}
        externalSync={externalSync}
        insightsContainer={options.insightsContainer}
        onOpenObserve={moonAvailable ? options.onOpenObserve : undefined}
      />,
    );
  const snapshotState = <T,>(snapshot: T): ScopeState<T> => ({ snapshot, updatedAt: Date.now() });
  return {
    setView: (nextPage: Page) => {
      if (page === nextPage) return;
      page = nextPage;
      if (page === "overview") renderOverview ??= createView(overviewContainer);
      updateOverview();
    },
    syncFromHash: (params: URLSearchParams) => {
      const decoded = decodeOverviewParams(params);
      externalSync = { seq: ++syncSeq, state: decoded };
      updateOverview();
    },
    setAccess: (nextAdmin: boolean, nextMoon: boolean, identity: string | null) => {
      if (admin === nextAdmin && moonAvailable === nextMoon && observeIdentity === identity) return;
      observeIdentity = identity;
      admin = nextAdmin;
      moonAvailable = nextMoon;
      updateOverview();
    },
    setDevice: (snapshot: DeviceStatus) => {
      device = snapshotState(snapshot);
      updateOverview();
    },
    setGlobal: (snapshot: GlobalStatus) => {
      global = snapshotState(snapshot);
      updateOverview();
    },
    allowGlobal: () => {
      if (hasGlobal && globalResolved) return;
      hasGlobal = true;
      globalResolved = true;
      global = { snapshot: null, message: "Loading traffic…" };
      updateOverview();
    },
    clearGlobal: (message: string) => {
      hasGlobal = false;
      globalResolved = true;
      global = { snapshot: null, message };
      updateOverview();
    },
    deviceUnavailable: (message: string) => {
      device = { snapshot: null, message, tone: "warning" };
      updateOverview();
    },
    deviceError: (message: string, clear: boolean) => {
      device = clear ? { snapshot: null, message, tone: "error" } : { ...device, error: "Device update failed · Retrying" };
      updateOverview();
    },
    globalError: () => {
      global = { ...global, message: "Global traffic is unavailable.", error: "Global update failed · Retrying" };
      updateOverview();
    },
  };
}
