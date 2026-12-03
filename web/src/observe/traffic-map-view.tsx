import { InboundProbes } from "./inbound-probes.tsx";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { Empty } from "@cloudflare/kumo/components/empty";
import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import {
  ArrowsClockwiseIcon,
  ChartPieSliceIcon,
  GlobeHemisphereWestIcon,
  MapTrifoldIcon,
} from "@phosphor-icons/react";
import { Component, lazy, Suspense, useCallback, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { StatusBanner } from "../notice.tsx";
import { SegmentedControl, SkeletonChart } from "../primitives.tsx";
import { TimeWindowPicker } from "../time-window.tsx";
import {
  TOP_CATEGORY_ICONS,
  TopBreakdownCard,
  buildTopCountryRows,
  buildTopDeviceRows,
  buildTopDomainRows,
  buildTopNodeRows,
  buildTopOutboundRows,
  buildTopRuleRows,
  type TopBreakdownRow,
} from "../top-breakdown.tsx";
import {
  buildSeriesChartPoints,
  bytes,
  datapathSeries,
  rate,
  series as directionSeries,
  share,
  type TrafficChartMode,
} from "../traffic-data.ts";
import { Swatch, TransferRatioBar } from "../traffic.tsx";
import { cardTitle, framedOutline } from "../ui.ts";
import { FilterBar } from "./filter-bar.tsx";
import { canMatchFlowLocally, filterKey, filterToChips } from "./filter.ts";
import { TAB_RANKING_COVERAGE } from "./session-stats.ts";
import { useTabStats } from "./use-tab-stats.ts";
import { useObserveSelector } from "./store.ts";
import type {
  NodeGeo,
  TrafficMapViewProps,
} from "./types.ts";
import { WorldMap, preloadGlobeWebGL, type MapFocusTarget, type MapMode } from "./world-map.tsx";
import { isValidGeoCoord, type ArcBudgetMode } from "./world-map-data.ts";

const TrafficSeriesChart = lazy(() => import("../traffic-chart.tsx"));
const BYTE_SAMPLE_TIME = new Intl.DateTimeFormat(undefined, { dateStyle: "short", timeStyle: "medium" });

const ARC_BUDGET_OPTIONS: readonly { value: ArcBudgetMode; label: string }[] = [
  { value: "top24", label: "Top 24" },
  { value: "top60", label: "Top 60" },
  { value: "all", label: "All" },
];

class ChartBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    return this.state.failed ? (
      <p className="grid h-full place-content-center text-center text-xs text-kumo-subtle" role="status">
        Traffic chart unavailable.
      </p>
    ) : (
      this.props.children
    );
  }
}

export default function TrafficMapView({
  store,
  active = true,
  trafficSettings,
  onTrafficSettingsChange,
  onJumpToFlows,
}: TrafficMapViewProps) {
  const state = useObserveSelector(store, s => ({
    stats: s.stats,
    capabilities: s.capabilities,
    filter: s.filter,
    window: s.window,
    paused: s.paused,
  }));
  useEffect(() => {
    if (!active) return;
    store.startStream(["stats"]);
    return () => store.stopStream();
  }, [active, store]);
  const [uncontrolledMapMode, setUncontrolledMapMode] = useState<MapMode>("globe");
  const [uncontrolledArcBudget, setUncontrolledArcBudget] = useState<ArcBudgetMode>("top24");
  const [uncontrolledChartMode, setUncontrolledChartMode] = useState<TrafficChartMode>("direction");
  const mapMode = trafficSettings ? trafficSettings.mapMode : uncontrolledMapMode;
  const arcBudget = trafficSettings ? trafficSettings.arcBudget : uncontrolledArcBudget;
  const chartMode = trafficSettings ? trafficSettings.seriesMode : uncontrolledChartMode;

  // Kick off Three.js WebGL2 globe bundle preload immediately on route entry (in parallel with stats fetch).
  useEffect(() => {
    if (active && mapMode === "globe") {
      void preloadGlobeWebGL().catch(() => { /* Canvas 2D fallback stays active. */ });
    }
  }, [active, mapMode]);

  const setMapMode = useCallback(
    (next: MapMode) => {
      setUncontrolledMapMode(next);
      onTrafficSettingsChange?.({ mapMode: next });
    },
    [onTrafficSettingsChange],
  );
  const setArcBudget = useCallback(
    (next: ArcBudgetMode) => {
      setUncontrolledArcBudget(next);
      onTrafficSettingsChange?.({ arcBudget: next });
    },
    [onTrafficSettingsChange],
  );
  const setChartMode = useCallback(
    (next: TrafficChartMode) => {
      setUncontrolledChartMode(next);
      onTrafficSettingsChange?.({ seriesMode: next });
    },
    [onTrafficSettingsChange],
  );
  const [refresh, setRefresh] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [hoveredBreakdownCountry, setHoveredBreakdownCountry] = useState<string | null>(null);
  const [hoveredGlobeCountry, setHoveredGlobeCountry] = useState<string | null>(null);
  const [mapFocusTarget, setMapFocusTarget] = useState<MapFocusTarget | null>(null);

  const currentFilterKey = useMemo(() => filterKey(state.filter), [state.filter]);
  const filterChips = useMemo(() => filterToChips(state.filter), [state.filter]);
  const selectedCountry = state.filter.countries?.length === 1 ? state.filter.countries[0]! : null;
  const scoped = filterChips.length > 0;

  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    void store
      .fetchStats(state.window, state.filter)
      .then(
        () => {
          if (!cancelled) setLoading(false);
        },
        (err: unknown) => {
          if (!cancelled) {
            setLoading(false);
            setError(err instanceof Error ? err.message : "Failed to load traffic statistics.");
          }
        },
      );
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active, refresh, store, state.window, currentFilterKey]);

  const historySize = state.capabilities?.generation === state.stats?.generation ? state.capabilities?.flow_history_size : undefined;
  const stats = useTabStats(state.stats?.window === state.window ? state.stats : null, state.filter, historySize, 10, active && !state.paused);
  const summary = stats?.summary;
  const globalBytes = stats?.global_bytes;
  const bytesScoped = stats ? stats.series_scoped === true : scoped;
  const displayedBytes = bytesScoped ? summary : globalBytes;
  const byteRange = globalBytes?.since && globalBytes.until
    ? BYTE_SAMPLE_TIME.formatRange(new Date(globalBytes.since), new Date(globalBytes.until))
    : null;
  const geo = stats?.geo ?? [];
  const arcs = stats?.arcs ?? [];
  const nodeLocations = stats?.node_locations ?? [];

  const seriesChartData = useMemo(
    () =>
      buildSeriesChartPoints(
        stats?.series ?? [],
        state.window,
        "clock",
        stats?.step_seconds ?? 5,
      ),
    [stats?.series, state.window, stats?.step_seconds],
  );

  const nodeGeoByNameOrId = useMemo(() => {
    const map = new Map<string, NodeGeo>();
    for (const loc of nodeLocations) {
      map.set(loc.node_id, loc);
      map.set(loc.node_name, loc);
    }
    return map;
  }, [nodeLocations]);

  const countryRows = useMemo<TopBreakdownRow[]>(() => buildTopCountryRows(geo, { limit: 10 }), [geo]);
  const nodeRows = useMemo<TopBreakdownRow[]>(
    () => buildTopNodeRows(stats?.top_nodes ?? [], { limit: 10, nodeGeoByNameOrId }),
    [stats?.top_nodes, nodeGeoByNameOrId],
  );
  const outboundRows = useMemo<TopBreakdownRow[]>(
    () => buildTopOutboundRows(stats?.top_outbounds ?? [], { limit: 10 }),
    [stats?.top_outbounds],
  );
  const deviceRows = useMemo<TopBreakdownRow[]>(
    () => buildTopDeviceRows(stats?.top_devices ?? [], { limit: 10 }),
    [stats?.top_devices],
  );
  const domainRows = useMemo<TopBreakdownRow[]>(
    () => buildTopDomainRows(stats?.top_domains ?? [], { limit: 10 }),
    [stats?.top_domains],
  );
  const ruleRows = useMemo<TopBreakdownRow[]>(
    () => buildTopRuleRows(stats?.top_rules ?? [], { limit: 10 }),
    [stats?.top_rules],
  );
  const inboundFlows = summary?.inbound_flows ?? 0;
  const inboundUploadBytes = summary?.inbound_upload_bytes ?? 0;
  const inboundDownloadBytes = summary?.inbound_download_bytes ?? 0;
  const routeMixRows = useMemo<TopBreakdownRow[]>(() => {
    if (!summary) return [];
    const rows: TopBreakdownRow[] = [];
    const directBytes = (summary.direct_upload_bytes ?? 0) + (summary.direct_download_bytes ?? 0);
    const proxyBytes = (summary.proxy_upload_bytes ?? 0) + (summary.proxy_download_bytes ?? 0);
    if (summary.direct_flows > 0 || directBytes > 0) {
      rows.push({
        key: "mix:direct",
        label: "Direct",
        sublabel: `↑ ${bytes(summary.direct_upload_bytes ?? 0)} · ↓ ${bytes(summary.direct_download_bytes ?? 0)}`,
        flows: summary.direct_flows,
        activeFlows: 0,
        totalBytes: directBytes,
        // The route totals include MITM flows that do not have a direct or proxy verdict.
        filterPatch: summary.mitm_flows === 0 ? { verdicts: ["direct"] } : undefined,
      });
    }
    if (summary.proxy_flows > 0 || proxyBytes > 0) {
      rows.push({
        key: "mix:proxy",
        label: "Proxy",
        sublabel: `↑ ${bytes(summary.proxy_upload_bytes ?? 0)} · ↓ ${bytes(summary.proxy_download_bytes ?? 0)}`,
        flows: summary.proxy_flows,
        activeFlows: 0,
        totalBytes: proxyBytes,
        filterPatch: summary.mitm_flows === 0 ? { verdicts: ["proxy"] } : undefined,
      });
    }
    if (summary.blocked_flows > 0) {
      rows.push({
        key: "mix:block",
        label: "Blocked",
        sublabel: `${summary.blocked_flows.toLocaleString()} blocked flows`,
        flows: summary.blocked_flows,
        activeFlows: 0,
        totalBytes: 0,
        filterPatch: { verdicts: ["block"] },
      });
    }
    return rows.sort((a, b) => b.totalBytes - a.totalBytes || b.flows - a.flows);
  }, [summary]);
  const totalVerdictFlows = summary
    ? summary.proxy_flows + summary.direct_flows + summary.blocked_flows
    : 0;
  const proxyPct = share(summary?.proxy_flows ?? 0, totalVerdictFlows) || "0%";
  const directPct = share(summary?.direct_flows ?? 0, totalVerdictFlows) || "0%";
  const blockPct = share(summary?.blocked_flows ?? 0, totalVerdictFlows) || "0%";

  const geoCap = state.capabilities?.geoip;
  const activeLegend = chartMode === "datapath" ? datapathSeries : directionSeries;
  const handleSelectRow = useCallback(
    (row: TopBreakdownRow) => {
      if (row.filterPatch) onJumpToFlows(row.filterPatch);
    },
    [onJumpToFlows],
  );

  const geoByUpperCode = useMemo(() => {
    const map = new Map<string, (typeof geo)[number]>();
    for (const g of geo) {
      if (g.country_code) map.set(g.country_code.toUpperCase(), g);
    }
    return map;
  }, [geo]);

  const handleHoverGeoRow = useCallback((row: TopBreakdownRow | null) => {
    const cc = row?.badge?.toUpperCase() || null;
    setHoveredBreakdownCountry(prev => (prev === cc ? prev : cc));
  }, []);

  const handleLocateCountryRow = useCallback(
    (row: TopBreakdownRow) => {
      const cc = row.key.toUpperCase();
      const stat = geoByUpperCode.get(cc);
      if (stat && isValidGeoCoord(stat.latitude, stat.longitude)) {
        setMapFocusTarget(prev => ({
          lon: stat.longitude,
          lat: stat.latitude,
          zoom: 1.65,
          countryCode: cc,
          seq: (prev?.seq ?? 0) + 1,
        }));
      }
      store.patchFilter({ countries: selectedCountry === cc ? undefined : [cc] });
    },
    [geoByUpperCode, selectedCountry, store],
  );

  const handleLocateNodeRow = useCallback(
    (row: TopBreakdownRow) => {
      const loc = nodeGeoByNameOrId.get(row.key) ?? nodeGeoByNameOrId.get(row.label);
      if (loc && isValidGeoCoord(loc.location?.latitude, loc.location?.longitude)) {
        setMapFocusTarget(prev => ({
          lon: loc.location.longitude!,
          lat: loc.location.latitude!,
          zoom: 1.8,
          countryCode: loc.location.country_code?.toUpperCase(),
          seq: (prev?.seq ?? 0) + 1,
        }));
      }
    },
    [nodeGeoByNameOrId],
  );

  const canLocateCountryRow = useCallback(
    (row: TopBreakdownRow) => {
      const stat = geoByUpperCode.get(row.key.toUpperCase());
      return Boolean(stat && isValidGeoCoord(stat.latitude, stat.longitude));
    },
    [geoByUpperCode],
  );

  const canLocateNodeRow = useCallback(
    (row: TopBreakdownRow) => {
      const loc = nodeGeoByNameOrId.get(row.key) ?? nodeGeoByNameOrId.get(row.label);
      return Boolean(loc && isValidGeoCoord(loc.location?.latitude, loc.location?.longitude));
    },
    [nodeGeoByNameOrId],
  );

  const isGlobeMode = mapMode === "globe";

  const contextControls = (
    <>
      <InboundProbes probes={stats?.inbound_probes} />
      {geoCap && (
        <Badge
          variant={geoCap.available ? "success" : "secondary"}
          className="h-7 rounded-md px-2 text-xs"
        >
          {geoCap.available
            ? `GeoIP: ${geoCap.has_city ? "City" : "Country"}${geoCap.has_asn ? " + ASN" : ""}`
            : "GeoIP unavailable"}
        </Badge>
      )}
      {geoCap && (
        <span className="mx-0.5 hidden h-4 w-px shrink-0 bg-kumo-hairline sm:inline-block" aria-hidden />
      )}
      <TimeWindowPicker
        value={state.window}
        onChange={w => store.setWindow(w)}
        ariaLabel="Statistics time window"
        idPrefix="traffic-window"
        size="sm"
      />
      <Button
        type="button"
        size="sm"
        variant="secondary"
        className="h-7 rounded-md px-2 text-xs"
        disabled={loading}
        onClick={() => setRefresh(n => n + 1)}
      >
        <ArrowsClockwiseIcon size={13} className={loading ? "animate-spin" : ""} aria-hidden />
        <span>Refresh</span>
      </Button>
    </>
  );

  const kpiStrip = (
    <dl
      aria-label="Traffic key performance indicators"
      className={`${framedOutline} ui-card-cascade grid grid-cols-2 gap-px overflow-hidden bg-kumo-hairline tabular-nums sm:grid-cols-3 xl:grid-cols-6 [&>div]:min-w-0 [&>div]:bg-kumo-base [&>div]:px-3 [&>div]:py-2`}
    >
      <div>
        <dt className="truncate text-xs text-kumo-subtle">Active Connections</dt>
        <dd className="mt-1 truncate text-xl font-semibold text-kumo-default">
          {summary?.active_connections.toLocaleString() ?? "—"}
        </dd>
        <dd className="mt-0.5 truncate text-[11px] text-kumo-subtle">
          {summary ? `${summary.total_flows.toLocaleString()} retained flows` : "—"}
        </dd>
        {inboundFlows > 0 && (
          <dd className="mt-0.5">
            <button
              type="button"
              className="max-w-full truncate rounded text-[11px] text-kumo-link hover:underline focus-visible:ring-2 focus-visible:ring-kumo-brand"
              title={`Open inbound flows · ${(summary?.inbound_active_flows ?? 0).toLocaleString()} active · ↑ ${bytes(inboundUploadBytes)} · ↓ ${bytes(inboundDownloadBytes)}`}
              onClick={() => onJumpToFlows({ directions: ["inbound"] })}
            >
              {inboundFlows.toLocaleString()} inbound · {bytes(inboundUploadBytes + inboundDownloadBytes)}
            </button>
          </dd>
        )}
      </div>

      <div>
        <dt className="truncate text-xs text-kumo-subtle">Throughput</dt>
        <dd className="mt-1 truncate text-base font-semibold leading-6 text-kumo-default">
          ↓ {summary ? rate(summary.download_rate_bps) : "—"}
        </dd>
        <dd className="mt-0.5 truncate text-xs font-medium text-kumo-default">
          ↑ {summary ? rate(summary.upload_rate_bps) : "—"}
        </dd>
      </div>

      <div>
        <dt className="truncate text-xs text-kumo-subtle">
          {bytesScoped ? "Observed Bytes" : "Sampled Global Bytes"}
        </dt>
        <dd className="mt-1 truncate text-xl font-semibold text-kumo-default">
          {displayedBytes ? bytes(displayedBytes.upload_bytes + displayedBytes.download_bytes) : "—"}
        </dd>
        <dd className="mt-0.5 truncate text-[11px] text-kumo-subtle">
          {displayedBytes ? `↑ ${bytes(displayedBytes.upload_bytes)} · ↓ ${bytes(displayedBytes.download_bytes)}` : "Waiting for samples"}
        </dd>
        {byteRange && <dd className="mt-0.5 truncate text-[11px] text-kumo-subtle" title={byteRange}>{byteRange}</dd>}
      </div>

      <div>
        <dt className="truncate text-xs text-kumo-subtle">Proxy / Direct / Block</dt>
        <dd className="mt-1 truncate text-lg font-semibold leading-7 text-kumo-default">
          {summary ? `${proxyPct} / ${directPct} / ${blockPct}` : "—"}
        </dd>
        <dd className="mt-0.5 truncate text-[11px] text-kumo-subtle">
          {summary
            ? `${summary.mitm_flows.toLocaleString()} MITM${(summary.error_flows ?? 0) > 0 ? ` · ${summary.error_flows!.toLocaleString()} err` : ""}`
            : "—"}
        </dd>
      </div>

      <div>
        <dt className="truncate text-xs text-kumo-subtle">Active Devices</dt>
        <dd className="mt-1 truncate text-xl font-semibold text-kumo-default">
          {summary?.active_devices.toLocaleString() ?? "—"}
        </dd>
        <dd className="mt-0.5 truncate text-[11px] text-kumo-subtle">
          {stats?.dns?.queries
            ? `DNS ${stats.dns.queries.toLocaleString()}${stats.dns.avg_ms ? ` · ${Math.round(stats.dns.avg_ms)}ms` : ""}`
            : "Observed LAN / local hosts"}
        </dd>
      </div>

      <div>
        <dt className="truncate text-xs text-kumo-subtle">Countries</dt>
        <dd className="mt-1 truncate text-xl font-semibold text-kumo-default">
          {summary?.countries.toLocaleString() ?? "—"}
        </dd>
        <dd className="mt-0.5 truncate text-[11px] text-kumo-subtle">
          {nodeLocations.length.toLocaleString()} geolocated proxy nodes
        </dd>
      </div>
    </dl>
  );

  const mapCard = (
    <LayerCard
      render={<section aria-labelledby="traffic-map-title" />}
      className="ui-card-fade flex min-w-0 flex-col"
    >
      <LayerCard.Secondary className="flex-wrap justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <h2 id="traffic-map-title" className={`${cardTitle} truncate`}>
            {scoped ? "Filtered Traffic Map" : "Global Traffic Map"}
          </h2>
          <Badge variant="secondary" className="shrink-0 tabular-nums">
            {geo.length} {geo.length === 1 ? "country" : "countries"} · {arcs.length}{" "}
            {arcs.length === 1 ? "route" : "routes"}
          </Badge>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <SegmentedControl
            ariaLabel="Visible route limit"
            value={arcBudget}
            onChange={setArcBudget}
            options={ARC_BUDGET_OPTIONS.map(opt => ({ value: opt.value, label: opt.label }))}
            buttonClassName="tabular-nums"
          />
          <SegmentedControl
            ariaLabel="Map projection mode"
            value={mapMode}
            onChange={setMapMode}
            options={[
              {
                value: "globe",
                label: (
                  <>
                    <GlobeHemisphereWestIcon size={13} aria-hidden />
                    3D Globe
                  </>
                ),
              },
              {
                value: "2d",
                label: (
                  <>
                    <MapTrifoldIcon size={13} aria-hidden />
                    2D Map
                  </>
                ),
              },
            ]}
          />
        </div>
      </LayerCard.Secondary>
      <LayerCard.Primary className="flex flex-1 flex-col justify-between p-3 md:p-4">
        <WorldMap
          geo={geo}
          arcs={arcs}
          nodeLocations={nodeLocations}
          topDomains={stats?.top_domains}
          hasCity={geoCap ? geoCap.has_city : undefined}
          localOrigin={stats?.local_origin}
          mode={mapMode}
          arcBudget={arcBudget}
          selectedCountry={selectedCountry}
          externalHoveredCountry={hoveredBreakdownCountry}
          focusTarget={mapFocusTarget}
          active={active}
          paused={state.paused}
          onHoverCountryChange={setHoveredGlobeCountry}
          onSelectCountry={country => store.patchFilter({ countries: country ? [country] : undefined })}
          onJumpToCountry={iso => onJumpToFlows({ countries: [iso] })}
        />
      </LayerCard.Primary>
    </LayerCard>
  );

  const seriesCard = (
    <LayerCard
      render={<section aria-labelledby="traffic-series-title" />}
      className="ui-card-cascade ui-card-cascade-2 flex min-w-0 flex-1 flex-col"
    >
      <LayerCard.Secondary className="flex-wrap justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h2 id="traffic-series-title" className={cardTitle}>
            Transfer Rate ({state.window})
          </h2>
          {stats?.series_scoped && (
            <span title="Transfer rate series is scoped to the active filter">
              <Badge variant="info" data-series-scoped="true">
                Scoped
              </Badge>
            </span>
          )}
          {stats?.step_seconds && (
            <span className="text-xs text-kumo-subtle tabular-nums">{stats.step_seconds}s buckets</span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="flex flex-wrap gap-2.5 text-xs text-kumo-subtle">
            {activeLegend.map(item => (
              <span key={item.key} className="inline-flex items-center gap-1.5">
                <Swatch series={item.key} />
                {item.name}
              </span>
            ))}
          </span>
          <SegmentedControl
            ariaLabel="Chart breakdown mode"
            value={chartMode}
            onChange={setChartMode}
            options={[
              { value: "direction", label: "Download / Upload" },
              { value: "datapath", label: "Proxy vs Direct" },
            ]}
          />
        </div>
      </LayerCard.Secondary>
      <LayerCard.Primary className="flex flex-1 flex-col justify-between p-3.5 md:p-4">
        {!stats && !loading ? (
          <div className="grid min-h-[13rem] flex-1 place-items-center">
            <Empty
              size="sm"
              title="No statistics available"
              description="Live traffic series will populate once flows are observed."
            />
          </div>
        ) : seriesChartData.length === 0 ? (
          <div className="grid h-52 min-h-[13rem] flex-1 place-content-center text-xs text-kumo-subtle" role="status">
            Waiting for traffic samples in the {state.window} window…
          </div>
        ) : (
          <div className="flex min-h-0 flex-1 flex-col gap-3">
            {displayedBytes && (
              <TransferRatioBar
                downloadBytes={displayedBytes.download_bytes}
                uploadBytes={displayedBytes.upload_bytes}
                label={bytesScoped ? "Observed" : "Sampled"}
                className="mb-0"
              />
            )}
            <div className="h-52 min-h-[13rem] w-full min-w-0 flex-1 [&_.recharts-surface]:rounded-md [&_.recharts-surface:focus-visible]:outline-2 [&_.recharts-surface:focus-visible]:outline-offset-2 [&_.recharts-surface:focus-visible]:outline-kumo-brand">
              <ChartBoundary>
                <Suspense fallback={<SkeletonChart className="h-full" />}>
                  <TrafficSeriesChart
                    data={seriesChartData}
                    mode={chartMode}
                    axisStyle="clock"
                    showDots={false}
                    ariaLabel={`Traffic throughput over ${state.window}`}
                  />
                </Suspense>
              </ChartBoundary>
            </div>
          </div>
        )}
      </LayerCard.Primary>
    </LayerCard>
  );

  const caveatNotes = [
    historySize === 0 && !canMatchFlowLocally(state.filter)
      ? "Router evaluates this filter across current observations."
      : null,
    Boolean(stats?.tab_closed_flows) ? `${TAB_RANKING_COVERAGE} Time series is router-side.` : null,
    stats?.window_bytes_incomplete
      ? "History incomplete for this window — rankings use retained records."
      : null,
    globalBytes?.incomplete ? "Some global byte counters were unavailable in this range." : null,
  ].filter((note): note is string => Boolean(note));

  return (
    <div className="traffic-map-view grid w-full gap-3">
      <FilterBar store={store} contextControls={contextControls} compactMobile />

      {error && (
        <StatusBanner
          tone="warning"
          title="Unable to refresh traffic statistics"
          description={error}
          action={
            <Button type="button" size="sm" onClick={() => setRefresh(n => n + 1)}>
              Retry
            </Button>
          }
        />
      )}
      {caveatNotes.length > 0 && (
        <div
          role="status"
          title={caveatNotes.join(" · ")}
          className="flex min-w-0 items-center rounded-lg bg-kumo-recessed/70 px-3 py-1.5 text-xs text-kumo-subtle ring-1 ring-inset ring-kumo-hairline"
        >
          <span className="min-w-0 truncate">{caveatNotes.join(" · ")}</span>
        </div>
      )}

      {/* Row 1: Crisp 6-column KPI ribbon (balanced density across 1280px–2560px with zero stretched empty boxes!) */}
      {kpiStrip}

      {/* Row 2: Hero Dashboard — Balanced 3D Globe + Transfer Rate side-by-side, OR wide 2D Map + Transfer Rate */}
      {isGlobeMode ? (
        <div
          data-map-layout="globe-split"
          className="grid grid-cols-1 items-stretch gap-3 lg:grid-cols-[minmax(420px,45%)_minmax(0,1fr)] xl:grid-cols-[minmax(480px,44%)_minmax(0,1fr)] 2xl:grid-cols-[minmax(540px,44%)_minmax(0,1fr)]"
        >
          {mapCard}
          {seriesCard}
        </div>
      ) : (
        <div data-map-layout="2d-stacked" className="grid gap-3">
          {mapCard}
          {seriesCard}
        </div>
      )}

      <section aria-label="Traffic rankings" className="ui-card-cascade ui-card-cascade-3 min-w-0 gap-3 md:columns-2 xl:columns-3">
        <TopBreakdownCard
          title="Top Proxy Nodes"
          icon={TOP_CATEGORY_ICONS.nodes}
          subtitle={`${nodeRows.length} shown`}
          rows={nodeRows}
          resetKey={`nodes:${state.window}:${selectedCountry ?? ""}`}
          emptyText="No proxy node traffic recorded in this window."
          onSelectRow={handleSelectRow}
          onHoverRow={handleHoverGeoRow}
          onLocateRow={handleLocateNodeRow}
          canLocateRow={canLocateNodeRow}
        />
        <TopBreakdownCard
          title="Top Outbounds"
          icon={TOP_CATEGORY_ICONS.outbounds}
          subtitle={`${outboundRows.length} shown`}
          rows={outboundRows}
          resetKey={`outbounds:${state.window}`}
          emptyText="No outbound activity recorded in this window."
          onSelectRow={handleSelectRow}
        />
        <TopBreakdownCard
          title="Route Mix"
          icon={ChartPieSliceIcon}
          subtitle={summary ? `${totalVerdictFlows.toLocaleString()} flows` : undefined}
          rows={routeMixRows}
          resetKey={`mix:${state.window}`}
          emptyText="No routed traffic recorded in this window."
          onSelectRow={handleSelectRow}
        />
        <TopBreakdownCard
          title="Top Devices"
          icon={TOP_CATEGORY_ICONS.devices}
          subtitle={`${deviceRows.length} shown`}
          rows={deviceRows}
          resetKey={`devices:${state.window}`}
          emptyText="No client device traffic recorded in this window."
          onSelectRow={handleSelectRow}
        />
        <TopBreakdownCard
          title="Top Countries"
          icon={TOP_CATEGORY_ICONS.countries}
          subtitle={selectedCountry ? `Filtered: ${selectedCountry}` : `${geo.length} total`}
          rows={countryRows}
          highlightedKey={hoveredGlobeCountry ?? selectedCountry}
          resetKey={`countries:${state.window}:${selectedCountry ?? ""}`}
          emptyText="No geolocated peer countries recorded in this window."
          onSelectRow={handleSelectRow}
          onHoverRow={handleHoverGeoRow}
          onLocateRow={handleLocateCountryRow}
          canLocateRow={canLocateCountryRow}
        />
        {ruleRows.length > 0 && (
          <TopBreakdownCard
            title="Top Matched Rules"
            icon={TOP_CATEGORY_ICONS.rules}
            subtitle={`${ruleRows.length} shown`}
            rows={ruleRows}
            resetKey={`rules:${state.window}`}
            emptyText="No rule matches recorded in this window."
            onSelectRow={handleSelectRow}
          />
        )}
        <TopBreakdownCard
          title="Top Domains"
          icon={TOP_CATEGORY_ICONS.domains}
          subtitle={selectedCountry ? `In ${selectedCountry}` : `${domainRows.length} shown`}
          rows={domainRows}
          resetKey={`domains:${state.window}:${selectedCountry ?? ""}`}
          emptyText="No domain traffic recorded in this window."
          onSelectRow={handleSelectRow}
          onHoverRow={handleHoverGeoRow}
        />
      </section>
    </div>
  );
}
