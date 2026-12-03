import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import { ArrowRightIcon, GlobeHemisphereWestIcon } from "@phosphor-icons/react";
import {
  Component,
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ComponentType,
  type ReactNode,
} from "react";
import type { components } from "./api.generated.ts";
import type { MapMode, WorldMapProps } from "./observe/world-map.tsx";
import type { ObserveDrilldown, TrafficWindow } from "./types.ts";
import { overviewObserveHref } from "./url-state.ts";
import { cardTitle } from "./ui.ts";

type ObserveStatsResponse = components["schemas"]["ObserveStatsResponse"];

const LazyWorldMap = lazy<ComponentType<WorldMapProps>>(() =>
  import("./observe/world-map.tsx").then(mod => ({ default: mod.WorldMap })),
);

function mapPlaceholder(label?: string) {
  return (
    <div
      className="mx-auto flex aspect-square w-full max-w-[390px] items-center justify-center rounded-lg bg-kumo-recessed/50 text-xs text-kumo-subtle ring-1 ring-inset ring-kumo-hairline"
      role={label ? "status" : undefined}
      aria-hidden={label ? undefined : true}
    >
      {label}
    </div>
  );
}

class GlobeBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    return this.state.failed ? (
      <div
        className="mx-auto flex aspect-square max-h-[340px] w-full max-w-[340px] items-center justify-center rounded-lg bg-kumo-recessed/50 px-4 text-center text-xs text-kumo-subtle ring-1 ring-inset ring-kumo-hairline"
        role="status"
      >
        Traffic map is unavailable.
      </div>
    ) : (
      this.props.children
    );
  }
}

export interface OverviewMiniGlobeProps {
  visible: boolean;
  scope: "device" | "global";
  deviceMac?: string;
  window: TrafficWindow;
  stats: ObserveStatsResponse | null;
  statsLoading?: boolean;
  onOpenObserve?: ObserveDrilldown;
  headerPrefix?: ReactNode;
  className?: string;
}

export default function OverviewMiniGlobe({
  visible,
  scope,
  deviceMac,
  window,
  stats,
  statsLoading = false,
  onOpenObserve,
  headerPrefix,
  className = "",
}: OverviewMiniGlobeProps) {
  const [mapMode, setMapMode] = useState<MapMode>("globe");
  const [mapRequested, setMapRequested] = useState(false);
  const mapStage = useRef<HTMLDivElement>(null);
  const scopedMac = scope === "device" && deviceMac ? deviceMac.toLowerCase() : undefined;

  useEffect(() => {
    const stage = mapStage.current;
    if (!visible || mapRequested || !stage) return;
    if (typeof IntersectionObserver === "undefined") {
      setMapRequested(true);
      return;
    }
    const observer = new IntersectionObserver(entries => {
      if (entries.some(entry => entry.isIntersecting)) setMapRequested(true);
    });
    observer.observe(stage);
    return () => observer.disconnect();
  }, [mapRequested, visible]);

  const selectMode = (mode: MapMode) => {
    setMapMode(mode);
    setMapRequested(true);
  };

  const geo = stats?.geo ?? [];
  const arcs = stats?.arcs ?? [];
  const nodeLocations = stats?.node_locations ?? [];
  const localOrigin = stats?.local_origin ?? null;

  const activeArcCount = useMemo(
    () => arcs.reduce((acc, arc) => acc + ((arc.active_flows ?? 0) > 0 ? 1 : 0), 0),
    [arcs],
  );
  const countryCount = geo.length;
  const totalArcCount = arcs.length;

  const handleDrillCountry = useCallback(
    (countryCode: string | null) => {
      if (!countryCode || !onOpenObserve) return;
      onOpenObserve(
        "traffic",
        {
          ...(scopedMac ? { device_ids: [scopedMac] } : {}),
          countries: [countryCode.toUpperCase()],
        },
        window,
      );
    },
    [onOpenObserve, scopedMac, window],
  );

  const summaryText = !stats
    ? statsLoading
      ? "Loading traffic map…"
      : "Traffic map data is unavailable."
    : countryCount === 0 && totalArcCount === 0
      ? `No GeoIP coordinates recorded in the ${window} window yet.`
      : `${countryCount.toLocaleString()} ${countryCount === 1 ? "country" : "countries"} · ${
          activeArcCount > 0
            ? `${activeArcCount.toLocaleString()} active ${activeArcCount === 1 ? "arc" : "arcs"}`
            : `${totalArcCount.toLocaleString()} ${totalArcCount === 1 ? "arc" : "arcs"}`
        }`;

  return (
    <LayerCard
      render={<section aria-labelledby="overview-mini-globe-title" />}
      className={`overview-mini-globe-card flex h-full min-w-0 flex-col ${className}`}
    >
      <LayerCard.Secondary className="flex-wrap justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          {headerPrefix}
          <GlobeHemisphereWestIcon className="size-4 shrink-0 text-kumo-subtle" aria-hidden />
          <h3 id="overview-mini-globe-title" className={`truncate ${cardTitle}`}>
            Traffic Map
          </h3>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <div
            role="group"
            aria-label="Map projection"
            className="inline-flex h-7 items-center rounded-md bg-kumo-recessed p-0.5 ring-1 ring-inset ring-kumo-hairline"
          >
            <button
              type="button"
              aria-pressed={mapMode === "globe"}
              onClick={() => selectMode("globe")}
              className={`h-6 cursor-pointer rounded px-2 text-xs font-medium outline-none transition-colors focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                mapMode === "globe"
                  ? "bg-kumo-control text-kumo-default shadow-xs ring-1 ring-inset ring-kumo-line"
                  : "text-kumo-subtle hover:text-kumo-default"
              }`}
            >
              3D
            </button>
            <button
              type="button"
              aria-pressed={mapMode === "2d"}
              onClick={() => selectMode("2d")}
              className={`h-6 cursor-pointer rounded px-2 text-xs font-medium outline-none transition-colors focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                mapMode === "2d"
                  ? "bg-kumo-control text-kumo-default shadow-xs ring-1 ring-inset ring-kumo-line"
                  : "text-kumo-subtle hover:text-kumo-default"
              }`}
            >
              2D
            </button>
          </div>
          <a
            href={overviewObserveHref("traffic", window, scopedMac)}
            className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-kumo-link no-underline outline-none hover:underline focus-visible:rounded-sm focus-visible:ring-2 focus-visible:ring-kumo-brand"
          >
            Open Map
            <ArrowRightIcon className="size-3" aria-hidden />
          </a>
        </div>
      </LayerCard.Secondary>

      <LayerCard.Primary className="flex flex-1 flex-col justify-between gap-3 p-4 md:p-5">
        <div ref={mapStage} className="overview-mini-globe-stage w-full min-w-0 overflow-hidden">
          {!mapRequested || (!stats && statsLoading) ? (
            mapPlaceholder(mapRequested ? "Loading traffic map…" : undefined)
          ) : (
            <GlobeBoundary>
              <Suspense fallback={mapPlaceholder("Loading traffic map…")}>
                <LazyWorldMap
                  geo={geo}
                  arcs={arcs}
                  nodeLocations={nodeLocations}
                  topDomains={stats?.top_domains}
                  localOrigin={localOrigin}
                  mode={mapMode}
                  arcBudget="top24"
                  selectedCountry={null}
                  active={visible}
                  paused={false}
                  compact
                  onSelectCountry={handleDrillCountry}
                  onJumpToCountry={handleDrillCountry}
                />
              </Suspense>
            </GlobeBoundary>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-t border-kumo-hairline pt-2.5 text-xs text-kumo-subtle tabular-nums">
          <span
            className="min-w-0 truncate"
            title={
              stats?.window_bytes_incomplete
                ? `${summaryText} · The map shows traffic from retained observations only.`
                : summaryText
            }
          >
            {summaryText}
            {stats?.window_bytes_incomplete ? " · Retained only" : ""}
          </span>
          {countryCount > 0 && onOpenObserve && (
            <span className="shrink-0 text-[11px] text-kumo-subtle">Click country to filter</span>
          )}
        </div>
      </LayerCard.Primary>
    </LayerCard>
  );
}
