import { compareObserveTimes } from "./observe/observe-time.ts";
import { flowDomainLabel } from "./observe/topology-flow-identity.ts";
import { exactDomainFilter, normalizeDeviceIdentity } from "./observe/filter.ts";
import { isActiveFlow, type FlowRecord } from "./observe/types.ts";
import { Badge, type BadgeVariant } from "@cloudflare/kumo/components/badge";
import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import { ArrowRightIcon, PauseIcon, PlayIcon } from "@phosphor-icons/react";
import { useEffect, useState, type ReactNode } from "react";
import type { components } from "./api.generated.ts";
import { request } from "./api.ts";
import { currentObserveHistory } from "./observe/session-history.ts";
import { SkeletonRows } from "./primitives.tsx";
import { bytes, rate } from "./traffic-data.ts";
import type { ObserveDrilldown, TrafficWindow } from "./types.ts";
import { cardTitle } from "./ui.ts";
import { overviewObserveHref } from "./url-state.ts";

type FlowQueryRequest = components["schemas"]["FlowQueryRequest"];
type FlowQueryResponse = components["schemas"]["FlowQueryResponse"];
type FlowRuleAttribution = components["schemas"]["FlowRuleAttribution"];

const MINI_FLOW_LIMIT = 10;

const VERDICT_META: Record<
  FlowRecord["verdict"],
  { label: string; dot: string; variant: BadgeVariant }
> = {
  proxy: { label: "proxy", dot: "bg-kumo-info", variant: "info" },
  direct: { label: "direct", dot: "bg-kumo-success", variant: "secondary" },
  block: { label: "block", dot: "bg-kumo-danger", variant: "error" },
  mitm: { label: "mitm", dot: "bg-kumo-warning", variant: "warning" },
};

function formatHostPort(host: string, port: number): string {
  if (!port) return host;
  if (host.includes(":") && !host.startsWith("[")) return `[${host}]:${port}`;
  return `${host}:${port}`;
}

function compactRuleLabel(rule?: FlowRuleAttribution): string | undefined {
  const raw = rule?.expression?.trim();
  if (!raw) return rule?.policy?.trim() || undefined;
  const lhs = raw.split("->")[0]?.trim() || raw;
  if (lhs === "fallback") return "fallback";
  const geoip = lhs.match(/^dip\(\s*geoip\s*:\s*["']?([^"')]+)["']?\s*\)$/i);
  if (geoip?.[1]) return `geoip:${geoip[1].trim()}`;
  const dom = lhs.match(/^domain\(\s*(?:(geosite|suffix|full|keyword)\s*:\s*)?["']?([^"')]+)["']?\s*\)$/i);
  if (dom?.[2]) return dom[1] ? `${dom[1].toLowerCase()}:${dom[2].trim()}` : dom[2].trim();
  const pname = lhs.match(/^pname\(\s*["']?([^"')]+)["']?\s*\)$/i);
  if (pname?.[1]) return `pname:${pname[1].trim()}`;
  const proto = lhs.match(/^l4proto\(\s*["']?([^"')]+)["']?\s*\)$/i);
  if (proto?.[1]) return proto[1].trim().toLowerCase();
  return lhs.length > 26 ? `${lhs.slice(0, 25)}…` : lhs;
}

export interface OverviewMiniFlowsProps {
  visible: boolean;
  scope: "device" | "global";
  deviceMac?: string;
  window: TrafficWindow;
  onOpenObserve?: ObserveDrilldown;
  headerPrefix?: ReactNode;
  className?: string;
}

export default function OverviewMiniFlows({
  visible,
  scope,
  deviceMac,
  window,
  onOpenObserve,
  headerPrefix,
  className = "",
}: OverviewMiniFlowsProps) {
  const scopedMac = scope === "device" && deviceMac ? normalizeDeviceIdentity(deviceMac) : undefined;
  const hasScope = scope === "global" || scopedMac !== undefined;
  const key = `${scope}/${scopedMac ?? ""}`;

  const [paused, setPaused] = useState(false);
  const [result, setResult] = useState<{
    key: string;
    data: FlowQueryResponse | null;
    updatedAt: Date | null;
    failed: boolean;
    activeAsOf?: string;
  } | null>(null);

  const current = result?.key === key ? result : null;
  const flows = current?.data?.flows ?? [];
  const totalCount = current?.data?.total ?? 0;
  const activeCount = current?.data?.active ?? 0;

  useEffect(() => {
    if (!visible || paused || !hasScope) return;
    let active = true;
    const history = currentObserveHistory();
    if (!history) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let disconnectTimer: ReturnType<typeof setTimeout> | undefined;
    let received = false;
    let unavailable = false;
    let queryCleared = false;
    let snapshot: FlowQueryResponse | undefined;
    let inScope = new Set<string>();
    const matchesDevice = (flow: FlowRecord) => !scopedMac || normalizeDeviceIdentity(flow.mac ?? "") === scopedMac;

    const body: FlowQueryRequest = {
      limit: MINI_FLOW_LIMIT,
      sort_by: "updated_at",
      order: "desc",
      ...(scopedMac ? { filter: { macs: [scopedMac] } } : {}),
    };

    const renderRows = (cached = false) => {
      timer = undefined;
      if (!active) return;
      const rows = Array.from(history.rows("flow")).filter(matchesDevice);
      inScope = new Set(rows.map(row => row.id));
      const latest = rows.map(flow => ({ flow, at: Date.parse(flow.updated_at) }))
        .sort((a, b) => b.at - a.at || compareObserveTimes(b.flow.updated_at, a.flow.updated_at)).slice(0, MINI_FLOW_LIMIT).map(item => item.flow);
      if (!rows.length && !received && !snapshot) {
        if (unavailable) setResult(prev => prev?.key === key ? { ...prev, failed: true } : { key, data: null, updatedAt: null, failed: true });
        return;
      }
      const now = cached && latest[0] ? new Date(latest[0].updated_at) : new Date();
      const liveCount = history.activeFlowCount(scopedMac);
      const data: FlowQueryResponse = {
        schema: 1, generation: snapshot?.generation ?? 0, observed_at: snapshot?.observed_at ?? now.toISOString(),
        flows: latest, total: Math.max(rows.length, history.hasClearedFlowHistory ? snapshot?.active ?? 0 : snapshot?.total ?? 0),
        active: liveCount ?? snapshot?.active ?? rows.filter(isActiveFlow).length,
      };
      setResult(prev => cached && prev?.key === key ? prev : { key, data, updatedAt: now, failed: unavailable,
        activeAsOf: liveCount === undefined ? snapshot?.observed_at : undefined });
    };
    renderRows(true);
    const unsubscribe = history.subscribe(event => {
      if (!active) return;
      if (event.type === "flow_snapshot") {
        if (!event.flow_snapshot_active_complete && !(event.flows ?? []).some(matchesDevice)) return;
      } else if (event.type === "flow_batch") {
        let changed = false;
        for (const flow of event.flows ?? []) {
          const { id } = flow;
          if (history.get("flow", id) !== flow) continue;
          const matches = matchesDevice(flow);
          if (!matches && !inScope.has(id)) continue;
          if (matches) inScope.add(id);
          else inScope.delete(id);
          changed = true;
        }
        for (const id of event.removed_flow_ids ?? []) {
          if (scopedMac && !inScope.has(id)) continue;
          inScope.delete(id);
          changed = true;
        }
        if (!changed) return;
      } else if (event.flow) {
        const { id } = event.flow;
        if (history.get("flow", id) !== event.flow) return;
        const matches = matchesDevice(event.flow);
        if (!matches && !inScope.has(id)) return;
        if (matches) inScope.add(id);
        else inScope.delete(id);
      } else if (event.type === "flow_remove" && event.flow_id) {
        if (scopedMac && !inScope.has(event.flow_id)) return;
        inScope.delete(event.flow_id);
      } else if (event.type !== "dropped") return;
      received = true;
      unavailable = false;
      clearTimeout(disconnectTimer);
      disconnectTimer = undefined;
      timer ??= setTimeout(renderRows, 250);
    }, status => {
      if (!active) return;
      if (status === "live") {
        clearTimeout(disconnectTimer);
        disconnectTimer = undefined;
        if (unavailable) {
          unavailable = false;
          setResult(prev => prev?.key === key ? { ...prev, failed: false } : prev);
        }
        return;
      }
      if (status !== "error" && status !== "reconnecting") return;
      // Grace-debounce brief transient reconnects (~900ms) when we already have live rows
      // so short hiccups never flicker the status strip.
      const applyFailed = () => {
        if (!active) return;
        unavailable = true;
        setResult(prev => prev?.key === key ? { ...prev, failed: true } : { key, data: null, updatedAt: null, failed: true });
      };
      if (status === "reconnecting" && (received || snapshot)) {
        disconnectTimer ??= setTimeout(() => {
          disconnectTimer = undefined;
          applyFailed();
        }, 900);
      } else {
        clearTimeout(disconnectTimer);
        disconnectTimer = undefined;
        applyFailed();
      }
    }, () => {
      queryCleared = true;
      received = true;
      snapshot = undefined;
      clearTimeout(timer);
      renderRows();
    });
    void request<FlowQueryResponse>("/api/moon/flows/query", "POST", body).then(data => {
      if (!active || queryCleared) return;
      snapshot = data;
      history.observeServerTime(data.observed_at);
      for (const row of data.flows) if (history.acceptsAutomaticFlow(row)) history.put("flow", row.id, row);
      renderRows();
    }, () => {
      if (active && !received) {
        unavailable = true;
        setResult(prev => prev?.key === key ? { ...prev, failed: true } : { key, data: null, updatedAt: null, failed: true });
      }
    });
    return () => { active = false; clearTimeout(timer); clearTimeout(disconnectTimer); unsubscribe(); };
  }, [visible, paused, hasScope, key, scopedMac]);

  const [pollStatus, statusDot] = paused
    ? ["Updates paused", "bg-kumo-badge-neutral"]
    : current?.failed
      ? current.data
        ? ["Snapshot is stale · Retrying…", "bg-kumo-warning"]
        : ["Update failed · Retrying…", "bg-kumo-danger"]
      : current?.data
        ? ["Live", "bg-kumo-success"]
        : ["Connecting…", "bg-kumo-info"];

  return (
    // Stretch within the map's grid row only while more records can use the space.
    <div className="flex h-full min-w-0 flex-col">
      <LayerCard
        render={<section aria-labelledby="overview-mini-flows-title" />}
        className={`overview-mini-flows-card flex max-h-max min-h-0 min-w-0 flex-col md:flex-[1_1_31rem] ${className}`}
      >
        <LayerCard.Secondary className="flex-wrap justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2">
            {headerPrefix}
            <h3 id="overview-mini-flows-title" className={`truncate ${cardTitle}`}>
              Live Traffic
            </h3>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              onClick={() => setPaused(prev => !prev)}
              className="inline-flex h-7 cursor-pointer items-center gap-1 rounded-md bg-kumo-control px-2 text-xs font-medium text-kumo-default ring-1 ring-inset ring-kumo-line outline-none transition-colors hover:bg-kumo-tint focus-visible:ring-2 focus-visible:ring-kumo-brand"
            >
              {paused ? (
                <>
                  <PlayIcon className="size-3 shrink-0" aria-hidden />
                  <span>Resume</span>
                </>
              ) : (
                <>
                  <PauseIcon className="size-3 shrink-0" aria-hidden />
                  <span>Pause</span>
                </>
              )}
            </button>
            <a
              href={overviewObserveHref("topology", window, scopedMac)}
              className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-kumo-link no-underline outline-none hover:underline focus-visible:rounded-sm focus-visible:ring-2 focus-visible:ring-kumo-brand"
            >
              Open Live
              <ArrowRightIcon className="size-3" aria-hidden />
            </a>
          </div>
        </LayerCard.Secondary>

        <LayerCard.Primary className="@container flex min-h-0 flex-auto flex-col gap-3 p-4 md:p-5">
          <div className="flex h-5 flex-nowrap items-center justify-between gap-x-3 text-xs text-kumo-subtle tabular-nums">
            <span role="status" title={pollStatus} className={`inline-flex min-w-0 items-center gap-1.5 truncate ${current?.failed && !paused ? "font-medium text-kumo-default" : ""}`}>
              <span aria-hidden="true" className={`size-1.5 shrink-0 rounded-full ${statusDot}`} />
              <span className="truncate">{pollStatus}</span>
            </span>
            {current?.updatedAt && (
              <span className="shrink-0 whitespace-nowrap">
                Last updated <time dateTime={current.updatedAt.toISOString()} title={current.updatedAt.toLocaleString()}>{current.updatedAt.toLocaleTimeString()}</time>
              </span>
            )}
          </div>
          <div className="min-h-0 min-w-0 overflow-y-auto max-md:max-h-[340px] md:flex-auto overscroll-contain [scrollbar-width:thin]">
            {!current ? (
              paused ? (
                <p className="flex min-h-16 items-center justify-center text-center text-xs text-kumo-subtle" role="status">
                  No snapshot yet.
                </p>
              ) : (
                <SkeletonRows rows={6} compact />
              )
            ) : current.failed && !current.data ? (
              <p className="flex min-h-16 items-center justify-center text-center text-xs text-kumo-subtle" role="status">
                Live traffic is unavailable.
              </p>
            ) : flows.length === 0 ? (
              <p className="flex min-h-16 items-center justify-center text-center text-xs text-kumo-subtle" role="status">
                No recent flows recorded yet.
              </p>
            ) : (
              <ul className="divide-y divide-kumo-hairline">
                {flows.slice(0, MINI_FLOW_LIMIT).map(flow => {
                  const verdictMeta = VERDICT_META[flow.verdict] ?? VERDICT_META.direct;
                  const destDomain = flowDomainLabel(flow);
                  const destLabel = destDomain
                    ? flow.dest_port && !destDomain.includes(":")
                      ? `${destDomain}:${flow.dest_port}`
                      : destDomain
                    : formatHostPort(flow.dest_ip, flow.dest_port);
                  const sourceLabel = flow.hostname?.trim() || flow.source_ip;
                  const ruleText = compactRuleLabel(flow.rule);
                  const outboundLabel = flow.node_name?.trim() || flow.outbound?.trim();
                  const totalBytes = (flow.upload_bytes ?? 0) + (flow.download_bytes ?? 0);
                  const liveBps = (flow.upload_rate_bps ?? 0) + (flow.download_rate_bps ?? 0);
                  const metricText = isActiveFlow(flow) && liveBps > 0 ? rate(liveBps) : bytes(totalBytes);
                  const showMitm = Boolean(flow.mitm) && flow.verdict !== "mitm";

                  return (
                    <li key={flow.id} className="ui-row-enter py-1.5 first:pt-0 last:pb-0">
                      <button
                        type="button"
                        data-overview-flow-id={flow.id}
                        onClick={() => {
                          if (!onOpenObserve) return;
                          onOpenObserve(
                            "topology",
                            {
                              ...(scopedMac ? { device_ids: [scopedMac] } : {}),
                              ...(destDomain
                                ? { domains: [exactDomainFilter(destDomain)] }
                                : { dest_ips: [flow.dest_ip] }),
                            },
                            window,
                          );
                        }}
                        className="group block w-full min-w-0 cursor-pointer rounded-md px-1.5 py-1 text-left transition-colors outline-none hover:bg-kumo-tint focus-visible:ring-2 focus-visible:ring-kumo-brand"
                      >
                        <div className="flex min-w-0 items-center justify-between gap-2">
                          <div className="flex min-w-0 items-center gap-1.5">
                            <span
                              className={`size-1.5 shrink-0 rounded-full ${verdictMeta.dot}`}
                              aria-hidden="true"
                            />
                            <Badge variant={verdictMeta.variant} className="shrink-0">
                              {verdictMeta.label}
                            </Badge>
                            {showMitm && (
                              <Badge variant="warning" className="shrink-0">
                                MITM
                              </Badge>
                            )}
                            <span
                              className="min-w-0 truncate font-mono text-xs font-medium text-kumo-default group-hover:text-kumo-link"
                              title={destLabel}
                            >
                              {destLabel}
                            </span>
                          </div>
                          <span className="shrink-0 whitespace-nowrap font-mono text-[11px] text-kumo-subtle tabular-nums">
                            {metricText}
                          </span>
                        </div>
                        <div className="mt-0.5 flex min-w-0 items-center justify-between gap-2 text-[11px] text-kumo-subtle">
                          <span className="min-w-0 truncate font-mono" title={sourceLabel}>
                            {sourceLabel}
                          </span>
                          <div className="flex min-w-0 shrink items-center gap-1.5">
                            {ruleText && (
                              <span
                                className="max-w-[10rem] truncate rounded bg-kumo-recessed px-1 font-mono text-[10px] text-kumo-subtle ring-1 ring-inset ring-kumo-hairline @[26rem]:max-w-[16rem]"
                                title={flow.rule?.expression || ruleText}
                              >
                                {ruleText}
                              </span>
                            )}
                            {outboundLabel && (
                              <span className="max-w-[6.5rem] truncate @[26rem]:max-w-[11rem]" title={outboundLabel}>
                                {outboundLabel}
                              </span>
                            )}
                          </div>
                        </div>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          {current?.data && (
            <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-t border-kumo-hairline pt-2.5 text-xs text-kumo-subtle tabular-nums">
              <span title={current?.activeAsOf ? `Active count at ${new Date(current.activeAsOf).toLocaleString()}` : undefined}>{activeCount.toLocaleString()} active · {totalCount.toLocaleString()} recent</span>
              {flows.length > 0 && onOpenObserve && (
                <span className="shrink-0 text-[11px] text-kumo-subtle">Select a flow to filter</span>
              )}
            </div>
          )}
        </LayerCard.Primary>
      </LayerCard>
    </div>
  );
}
