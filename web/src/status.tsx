import type { ReactNode } from "react";
import type { Page, DeviceStatus, GlobalStatus, GroupStatus, PathStats } from "./types.ts";
interface ScopeState<T> { snapshot: T | null; message?: string; tone?: "warning" | "error"; updatedAt?: number; error?: string }
import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import { Tabs } from "@cloudflare/kumo/components/tabs";
import { useEffect, useLayoutEffect, useState } from "react";
import { createView } from "./react-view.ts";
import { Disclosure } from "./disclosure.tsx";
import { inset } from "./setting.tsx";
import { cardTitle, framedList, groupLabel } from "./ui.ts";
import { InlineNotice, StatusBanner } from "./notice.tsx";
import { bytes, share } from "./traffic-data.ts";
import { TrafficPanel } from "./traffic.tsx";
import { nodeHealthLabels } from "./health.ts";
import { UpdatedAt } from "./updated.tsx";

const muted = "text-kumo-subtle";

function MetricValue({ value, pct }: { value: string; pct?: string }) {
  return pct ? <>{value} <span className="font-normal text-kumo-subtle">({pct})</span></> : value;
}

function ConnectionMetrics({ stats, total = false, totalStats }: { stats: PathStats; total?: boolean; totalStats?: PathStats }) {
  const connections = total ? stats.total_connections ?? 0 : stats.active_connections ?? 0;
  const totalConnections = total ? totalStats?.total_connections : totalStats?.active_connections;
  const metrics: [string, ReactNode][] = [
    [total ? "Total connections" : "Active connections", <MetricValue value={connections.toLocaleString()} pct={share(connections, totalConnections)} />],
    ["Uploaded", <MetricValue value={bytes(stats.upload_bytes)} pct={share(stats.upload_bytes, totalStats?.upload_bytes)} />],
    ["Downloaded", <MetricValue value={bytes(stats.download_bytes)} pct={share(stats.download_bytes, totalStats?.download_bytes)} />],
  ];
  return <dl className="connection-metrics grid grid-cols-[repeat(auto-fit,minmax(min(100%,5rem),1fr))] gap-x-3 gap-y-2.5">
    {metrics.map(([label, value]) => <div key={label} className="flex min-w-0 flex-col justify-between gap-1">
      <dt className="text-xs text-kumo-subtle">{label}</dt><dd className="text-sm font-medium tabular-nums">{value}</dd>
    </div>)}
  </dl>;
}

function StatusSection({ title, count, className, children }: { title: string; count?: number; className: string; children: ReactNode }) {
  return <Disclosure className={`status-section border-t border-kumo-hairline ${className}`} title={title} meta={count}>{children}</Disclosure>;
}

function Records({ entries }: { entries: [string, ReactNode, ReactNode?][] }) {
  return <dl className="status-records">{entries.map(([name, detail, meta]) => <div key={name} className="grid gap-1.5 border-t border-kumo-hairline py-3 first:border-t-0 first:pt-0 last:pb-0">
    <dt className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
      <span className="min-w-0 font-medium">{name}</span>
      {meta != null && <span className="shrink-0 text-xs text-kumo-subtle">{meta}</span>}
    </dt>
    <dd className="grid gap-1 text-xs text-kumo-subtle tabular-nums">{detail}</dd>
  </div>)}</dl>;
}

function TableDetails({ table }: { table: GlobalStatus["tables"][number] }) {
  const detail = table.breakdown;
  const registry = table.name === "domain-registry";
  const limit = table.limit ? registry ? bytes(table.limit) : table.limit.toLocaleString() : "unlimited";
  return <>
    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
      {table.error ? <InlineNotice tone="error">Unavailable: {table.error}; limit: {limit}</InlineNotice> : <span>
        {registry ? `Estimated memory: ${bytes(table.used)}` : table.used.toLocaleString()} / {limit}{!registry && " entries"}
        {table.limit > 0 && ` (${(table.used / table.limit * 100).toFixed(1)}%)`}
      </span>}
      <span>On full: {table.on_full}</span>
    </div>
    {(table.name === "domain-kernel" || detail) && <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
      {table.name === "domain-kernel" && <>
        <span>Candidates: {(table.candidates ?? 0).toLocaleString()}</span>
        <span>Omitted: {table.error ? "unavailable" : Math.max(0, (table.candidates ?? 0) - table.limit).toLocaleString()}</span>
        <span>Pending: {(table.pending ?? 0).toLocaleString()}</span>
      </>}
      {detail && <>
        <span>Pairs: {detail.pairs.toLocaleString()}</span>
        <span>Domains: {detail.domains.toLocaleString()}</span><span>IPs: {detail.ips.toLocaleString()}</span>
        <span>IPv4: {detail.ipv4.toLocaleString()}</span><span>IPv6: {detail.ipv6.toLocaleString()}</span>
        <span>GC (pairs): {detail.gc.toLocaleString()}</span>
        <span>Incomplete buckets: {detail.incomplete_buckets.toLocaleString()}</span>
        <span>Pair omissions: {detail.omitted_pairs.toLocaleString()}</span>
      </>}
    </div>}
  </>;
}

function TableAlerts({ tables }: { tables: GlobalStatus["tables"] }) {
  return tables.map(({ name, alert }) => alert && <div key={name} className="table-alert">
    <StatusBanner tone={alert.level === "degraded" ? "error" : "warning"}
      title={`${alert.level === "degraded" ? "Degraded" : "Warning"}: ${name}`} description={alert.message} />
  </div>);
}

function GroupEntry({ group, totalStats }: { group: GroupStatus; totalStats: PathStats }) {
  const [open, setOpen] = useState(false);
  return <Disclosure className="status-entry px-4" name={group.name} isOpen={open} onOpenChange={setOpen}
    title={<strong className="font-medium">{group.name}</strong>} meta={`${group.nodes.length} node${group.nodes.length === 1 ? "" : "s"}`}>
    <div className="grid gap-3 -mb-1">
      <p className="status-entry-description -mt-2 text-xs text-kumo-subtle">{group.policy || group.target_kind} · {group.health}</p>
      <ConnectionMetrics stats={group.stats} totalStats={totalStats} />
      {open && (group.nodes.length ? <div className="status-node-section border-t border-kumo-hairline pt-3">
        <h4 className={`mb-2.5 ${groupLabel}`}>Nodes</h4>
        <div className="status-nodes -mr-2 max-h-72 overflow-y-auto overscroll-contain pr-2 [scrollbar-width:thin] focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-kumo-brand" tabIndex={0} role="region" aria-label={`${group.name} nodes`}>
          <ul className="grid gap-3">{group.nodes.map((node, index) => <li key={index} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 text-sm">
            <div className="grid min-w-0 gap-0.5">
              <span className="status-node-name min-w-0 font-medium">{node.name}</span>
              <span className="status-node-state text-xs text-kumo-subtle">{nodeHealthLabels[node.health]}</span>
              {((node.stats.upload_bytes ?? 0) > 0 || (node.stats.download_bytes ?? 0) > 0) && <span className="status-node-traffic text-xs text-kumo-subtle tabular-nums">
                ↑ <MetricValue value={bytes(node.stats.upload_bytes)} pct={share(node.stats.upload_bytes, totalStats.upload_bytes)} /> · ↓ <MetricValue value={bytes(node.stats.download_bytes)} pct={share(node.stats.download_bytes, totalStats.download_bytes)} />
              </span>}
            </div>
            <span className={`status-node-count shrink-0 whitespace-nowrap text-right text-xs tabular-nums ${node.stats.active_connections ? "font-medium text-kumo-default" : "text-kumo-subtle"}`}>{node.stats.active_connections} active</span>
          </li>)}</ul>
        </div>
      </div> : <p className="border-t border-kumo-hairline pt-3 text-sm text-kumo-subtle">No nodes in this group.</p>)}
    </div>
  </Disclosure>;
}

function StatusDetails({ snapshot, global, prefix }: { prefix: string } & ({ snapshot: GlobalStatus; global: true } | { snapshot: DeviceStatus; global: false })) {
  const uptime = global ? Math.max(0, Math.floor(snapshot.uptime / 60e9)) : 0;
  return <div className="status-sections mt-4 border-b border-kumo-hairline">
    <StatusSection className="connection-details" title="Connection statistics">
      <ConnectionMetrics stats={snapshot.stats} total />
      <dl className="status-facts grid gap-2 border-t border-kumo-hairline pt-4 text-sm">
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1"><dt className="text-kumo-subtle">{global ? "Uptime" : "Observed since"}</dt><dd className="tabular-nums">{global
          ? `${Math.floor(uptime / 1440)}d ${Math.floor(uptime / 60) % 24}h ${uptime % 60}m`
          : snapshot.started_at.startsWith("0001-") ? "No traffic observed" : new Date(snapshot.started_at).toLocaleString()}</dd></div>
        {global && <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1"><dt className="text-kumo-subtle">Direct fallback connections</dt><dd className="tabular-nums">{snapshot.direct_fallback_connections}</dd></div>}
        {global && snapshot.kernel_direct && <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1"><dt className="text-kumo-subtle">Direct (kernel)</dt><dd className="tabular-nums">
          ↑ <MetricValue value={bytes(snapshot.kernel_direct.upload_bytes)} pct={share(snapshot.kernel_direct.upload_bytes, snapshot.stats.upload_bytes)} /> · ↓ <MetricValue value={bytes(snapshot.kernel_direct.download_bytes)} pct={share(snapshot.kernel_direct.download_bytes, snapshot.stats.download_bytes)} />
        </dd></div>}
      </dl>
    </StatusSection>
    <StatusSection className="outbounds-section" title="Outbounds" count={global ? snapshot.groups.length : snapshot.outbounds.length}>
      {global ? <div id={`${prefix}-groups`} className={`status-groups ${framedList} empty:hidden`}>
        {snapshot.groups.map(group => <GroupEntry key={group.name} group={group} totalStats={snapshot.stats} />)}
      </div> : <div id="device-outbounds" className={`status-groups ${framedList} empty:hidden`}>
        {snapshot.outbounds.map(outbound => <div className="outbound-entry grid gap-2 px-4 py-3" key={outbound.name}>
          <h4 className="font-medium">{outbound.name}</h4><ConnectionMetrics stats={outbound.stats} totalStats={snapshot.stats} />
        </div>)}
      </div>}
      {global ? !snapshot.groups.length && <p className="text-sm text-kumo-subtle">No outbounds available.</p>
        : !snapshot.outbounds.length && <p className="text-sm text-kumo-subtle">No attributed upstream connections yet.</p>}
    </StatusSection>
    {global && <>
      <StatusSection className="tables-section" title="Tables" count={snapshot.tables.length}>
        {snapshot.tables.length > 0 && <Records entries={snapshot.tables.map(table => [table.name, <TableDetails table={table} />, table.scope === "kernel" ? "Kernel" : "Userspace"])} />}
        {!snapshot.tables.length && <p className="text-sm text-kumo-subtle">No tables available.</p>}
      </StatusSection>
      <StatusSection className="plugins-section" title="Plugins" count={snapshot.plugins?.length || 0}>
        <div className="grid gap-1 text-xs text-kumo-subtle tabular-nums">
          <p className="buffer-memory">Body buffers (process): {bytes(snapshot.buffer_memory.used)} / {bytes(snapshot.buffer_memory.limit)}; peak: {bytes(snapshot.buffer_memory.peak)}; denied: {snapshot.buffer_memory.denied.toLocaleString()}</p>
          <p>Compiled plugins: {snapshot.compiled_plugins.join(", ") || "none"}</p>
        </div>
        {snapshot.plugins?.length ? <div className="border-t border-kumo-hairline pt-4">
          <Records entries={snapshot.plugins.map(plugin => [plugin.id, <>
            <span>{plugin.enabled ? "Enabled" : "Disabled"}; lifecycle: {plugin.state}</span>
            <span>HTTP: {plugin.http_active ? "active" : plugin.http_reason}; scopes (effective/declared): {plugin.scopes}/{plugin.declared_scopes}</span>
          </>, plugin.type])} />
        </div> : <p className="text-sm text-kumo-subtle">No plugins configured.</p>}
      </StatusSection>
    </>}
  </div>;
}

function useWide(query: string) {
  const [media] = useState(() => matchMedia(query));
  const [wide, setWide] = useState(media.matches);
  useEffect(() => {
    const update = () => setWide(media.matches);
    media.addEventListener("change", update);
    update();
    return () => media.removeEventListener("change", update);
  }, [media]);
  return wide;
}

function ScopeStatus({ state, scope, visible, labelledBy }: { state: ScopeState<DeviceStatus | GlobalStatus>; scope: "device" | "global"; visible: boolean; labelledBy?: string }) {
  const prefix = scope;
  return <div id={`${prefix}-status`} className="status-scope-panel min-w-0" role={labelledBy ? "tabpanel" : "region"}
    aria-labelledby={labelledBy || `${prefix}-heading`}>
    <h3 id={`${prefix}-heading`} className={labelledBy ? "sr-only" : groupLabel}>{scope === "global" ? "All devices" : "This device"}</h3>
    <div id={`${prefix}-traffic`}>
      {state.snapshot && visible ? <TrafficPanel stats={state.snapshot.stats} /> : !state.snapshot && (state.tone
        ? <StatusBanner tone={state.tone} title={state.message || ""} /> : <p className="mt-1.5 text-sm text-kumo-subtle">{state.message}</p>)}
      {visible && !state.error && scope === "global" && state.snapshot && "tables" in state.snapshot && <TableAlerts tables={state.snapshot.tables} />}
      {state.snapshot && ("groups" in state.snapshot ? <StatusDetails snapshot={state.snapshot} global prefix={prefix} /> : <StatusDetails snapshot={state.snapshot} global={false} prefix={prefix} />)}
    </div>
    <div className="status-updated mt-3 text-xs text-kumo-subtle empty:hidden">
      {state.error ? <InlineNotice tone="error">{state.error}</InlineNotice> : state.updatedAt != null && <UpdatedAt timestamp={state.updatedAt} />}
    </div>
  </div>;
}

function Status({ device, global, hasGlobal, visible }: { device: ScopeState<DeviceStatus>; global: ScopeState<GlobalStatus>; hasGlobal: boolean; visible: boolean }) {
  const wide = useWide("(min-width: 1024px)");
  const [scope, setScope] = useState("device");
  useLayoutEffect(() => { if (!hasGlobal) setScope("device"); }, [hasGlobal]);
  return <LayerCard render={<section aria-labelledby="traffic-title" />} className="status-card min-w-0">
    <LayerCard.Secondary><h2 id="traffic-title" className={cardTitle}>Status</h2></LayerCard.Secondary>
    <LayerCard.Primary id="traffic-content" className="gap-0 p-4 md:p-5">
      {!wide && <Tabs className="scope-tabs mb-4" variant="underline" value={scope} activateOnFocus
        onValueChange={next => { if (next === "device" || hasGlobal) setScope(next); }} tabs={[
          { value: "device", label: "This device", className: inset, render: <button type="button" id="device-tab" aria-controls="device-status" /> },
          { value: "global", label: "All devices", className: inset, render: <button type="button" id="global-tab" aria-controls="global-status" aria-disabled={!hasGlobal} title={!hasGlobal ? global.message : undefined} /> },
        ]} />}
      <div className={`status-grid grid gap-5 ${wide && hasGlobal ? "[&>div+div]:border-t [&>div+div]:border-kumo-hairline [&>div+div]:pt-5" : ""}`}>
        <div hidden={!wide && scope !== "device"}>
          <ScopeStatus state={device} scope="device" visible={visible && (wide || scope === "device")} labelledBy={!wide ? "device-tab" : undefined} />
        </div>
        <div hidden={!hasGlobal || (!wide && scope !== "global")}>
          <ScopeStatus state={global} scope="global" visible={visible && hasGlobal && (wide || scope === "global")} labelledBy={!wide ? "global-tab" : undefined} />
        </div>
      </div>
      <p className="traffic-note mt-4 text-xs text-kumo-subtle">{hasGlobal ? "All devices includes observed kernel-direct traffic. " : ""}This device counts userspace upstream traffic only.</p>
    </LayerCard.Primary>
  </LayerCard>;
}

// Both scopes consume the existing snapshots without additional polling or counters.
export function createStatus(overviewContainer: HTMLElement) {
  const renderOverview = createView(overviewContainer);
  let device: ScopeState<DeviceStatus> = { snapshot: null, message: "Loading traffic…" };
  let global: ScopeState<GlobalStatus> = { snapshot: null, message: "Login required to view all devices." };
  let page: Page | undefined, hasGlobal = false;
  const updateOverview = () => renderOverview(<Status device={device} global={global} hasGlobal={hasGlobal} visible={page === "overview"} />);
  const snapshotState = <T,>(snapshot: T): ScopeState<T> => ({ snapshot, updatedAt: Date.now() });
  return {
    setView: (nextPage: Page) => {
      if (page === nextPage) return;
      page = nextPage; updateOverview();
    },
    setDevice: (snapshot: DeviceStatus) => { device = snapshotState(snapshot); updateOverview(); },
    setGlobal: (snapshot: GlobalStatus) => { global = snapshotState(snapshot); updateOverview(); },
    allowGlobal: () => {
      if (hasGlobal) return;
      hasGlobal = true;
      global = { snapshot: null, message: "Loading traffic…" };
      updateOverview();
    },
    clearGlobal: (message: string) => { hasGlobal = false; global = { snapshot: null, message }; updateOverview(); },
    deviceUnavailable: (message: string) => { device = { snapshot: null, message, tone: "warning" }; updateOverview(); },
    deviceError: (message: string, clear: boolean) => {
      device = clear ? { snapshot: null, message, tone: "error" } : { ...device, error: "Device update failed · Retrying" };
      updateOverview();
    },
    globalError: () => { global = { ...global, message: "Global traffic is unavailable.", error: "Global update failed · Retrying" }; updateOverview(); },
  };
}
