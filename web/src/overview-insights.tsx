import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import {
  ArrowLeftIcon,
  ArrowRightIcon,
  ArrowsCounterClockwiseIcon,
  DotsSixVerticalIcon,
  EyeIcon,
  EyeSlashIcon,
  SlidersHorizontalIcon,
} from "@phosphor-icons/react";
import {
  Component,
  lazy,
  Suspense,
  useEffect,
  useMemo,
  useRef,
  useState,
  type DragEvent,
  type ReactNode,
} from "react";
import type { components } from "./api.generated.ts";
import { request } from "./api.ts";
import { TAB_RANKING_COVERAGE } from "./observe/session-stats.ts";
import { useTabStats } from "./observe/use-tab-stats.ts";
import type { ObserveCapabilities, FlowFilter } from "./observe/types.ts";
import { currentObserveHistory } from "./observe/session-history.ts";
import type { TopCategory } from "./overview-top.tsx";
import type { ObserveDrilldown, TrafficWindow } from "./types.ts";
import { floating } from "./ui.ts";
import {
  computeOverviewInsightGridSpans,
  DEFAULT_OVERVIEW_INSIGHTS_LAYOUT,
  loadOverviewInsightsLayout,
  moveOverviewInsightCard,
  overviewInsightsLayoutsEqual,
  reorderOverviewInsightCards,
  resetOverviewInsightsLayout,
  saveOverviewInsightsLayout,
  setOverviewInsightCardSize,
  toggleOverviewInsightCard,
  type OverviewInsightCardId,
  type OverviewInsightCardSize,
  type OverviewInsightsLayout,
} from "./url-state.ts";

export {
  computeOverviewInsightGridSpans,
  DEFAULT_OVERVIEW_INSIGHTS_LAYOUT,
  loadOverviewInsightsLayout,
  moveOverviewInsightCard,
  overviewInsightsLayoutsEqual,
  reorderOverviewInsightCards,
  resetOverviewInsightsLayout,
  saveOverviewInsightsLayout,
  setOverviewInsightCardSize,
  toggleOverviewInsightCard,
  type OverviewInsightCardId,
  type OverviewInsightCardSize,
  type OverviewInsightsLayout,
};

type ObserveStatsRequest = components["schemas"]["ObserveStatsRequest"];
type ObserveStatsResponse = components["schemas"]["ObserveStatsResponse"];

const OverviewMiniGlobe = lazy(() => import("./overview-mini-globe.tsx"));
const OverviewMiniFlows = lazy(() => import("./overview-mini-flows.tsx"));
const OverviewTop = lazy(() => import("./overview-top.tsx"));

const STATS_TOP_LIMIT = 5;

const CARD_META: Record<OverviewInsightCardId, { label: string; shortLabel: string }> = {
  globe: { label: "Global Traffic Map", shortLabel: "Traffic Map" },
  flows: { label: "Live Traffic Log", shortLabel: "Live Traffic" },
  top: { label: "Top Traffic", shortLabel: "Top Traffic" },
};

class InsightCardBoundary extends Component<{ label: string; children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    return this.state.failed ? (
      <LayerCard className="flex h-full min-w-0 flex-col">
        <LayerCard.Primary className="flex flex-1 items-center justify-center p-6 text-center text-xs text-kumo-subtle">
          {this.props.label} is unavailable.
        </LayerCard.Primary>
      </LayerCard>
    ) : (
      this.props.children
    );
  }
}

function CardLoadingFallback({ label }: { label: string }) {
  return (
    <LayerCard className="flex h-full min-h-[260px] min-w-0 flex-col">
      <LayerCard.Primary className="flex flex-1 items-center justify-center p-6 text-center text-xs text-kumo-subtle">
        Loading {label}…
      </LayerCard.Primary>
    </LayerCard>
  );
}

export interface OverviewInsightsProps {
  visible: boolean;
  scope: "device" | "global";
  deviceMac?: string;
  window: TrafficWindow;
  topCategory: TopCategory;
  onTopCategoryChange: (next: TopCategory) => void;
  onOpenObserve?: ObserveDrilldown;
}

export default function OverviewInsights({
  visible,
  scope,
  deviceMac,
  window,
  topCategory,
  onTopCategoryChange,
  onOpenObserve,
}: OverviewInsightsProps) {
  const scopedMac = scope === "device" && deviceMac ? deviceMac.toLowerCase() : undefined;
  const hasScope = scope === "global" || scopedMac !== undefined;

  const [layout, setLayout] = useState<OverviewInsightsLayout>(() => loadOverviewInsightsLayout());
  const [customizeOpen, setCustomizeOpen] = useState(false);
  const [draggedId, setDraggedId] = useState<OverviewInsightCardId | null>(null);
  const [dragOverId, setDragOverId] = useState<OverviewInsightCardId | null>(null);

  const popoverContainerRef = useRef<HTMLDivElement>(null);
  const cardRefs = useRef<Partial<Record<OverviewInsightCardId, HTMLDivElement | null>>>({});

  const updateLayout = (updater: (prev: OverviewInsightsLayout) => OverviewInsightsLayout) => {
    setLayout(prev => {
      const next = updater(prev);
      saveOverviewInsightsLayout(next);
      return next;
    });
  };

  useEffect(() => {
    if (!customizeOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setCustomizeOpen(false);
    };
    const onPointerDown = (event: PointerEvent) => {
      const target = event.target as Node | null;
      if (target && popoverContainerRef.current && !popoverContainerRef.current.contains(target)) {
        setCustomizeOpen(false);
      }
    };
    document.addEventListener("keydown", onKeyDown);
    document.addEventListener("pointerdown", onPointerDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      document.removeEventListener("pointerdown", onPointerDown);
    };
  }, [customizeOpen]);

  const hiddenSet = useMemo(() => new Set(layout.hidden), [layout.hidden]);
  const visibleCards = useMemo(
    () => layout.order.filter(id => !hiddenSet.has(id)),
    [layout.order, hiddenSet],
  );
  const gridSpans = useMemo(() => computeOverviewInsightGridSpans(layout), [layout]);
  const isDefaultLayout = useMemo(
    () => overviewInsightsLayoutsEqual(layout, DEFAULT_OVERVIEW_INSIGHTS_LAYOUT),
    [layout],
  );
  const needsStats = !hiddenSet.has("globe") || !hiddenSet.has("top");

  // Both cards share the same scoped statistics subscription.
  const statsKey = `${scope}/${scopedMac ?? ""}/${window}`;
  const [statsState, setStatsState] = useState<{
    key: string;
    stats: ObserveStatsResponse | null;
  } | null>(null);
  const currentStats = statsState?.key === statsKey ? statsState : null;
  const [retention, setRetention] = useState<Pick<ObserveCapabilities, "generation" | "flow_history_size">>();
  const statsGeneration = currentStats?.stats?.generation;
  const historySize = retention && retention.generation === statsGeneration ? retention.flow_history_size : undefined;
  const statsFilter = useMemo<FlowFilter>(() => scopedMac ? { macs: [scopedMac] } : {}, [scopedMac]);
  const sharedStats = useTabStats(currentStats?.stats ?? null, statsFilter, historySize, STATS_TOP_LIMIT, visible && needsStats);
  useEffect(() => {
    if (!visible || !needsStats || !hasScope || statsGeneration === undefined) return;
    let active = true;
    void request<ObserveCapabilities>("/api/moon/capabilities").then(cap => {
      if (active) setRetention(cap);
    }, () => {});
    return () => { active = false; };
  }, [visible, needsStats, hasScope, statsGeneration]);
  const statsLoading = currentStats === null;

  useEffect(() => {
    if (!visible || !hasScope || !needsStats) return;
    let active = true;
    const history = currentObserveHistory();
    const snapshotKey = "overview/" + statsKey;
    const cached = history?.get("stats", snapshotKey);
    if (cached) setStatsState({ key: statsKey, stats: cached });

    const body: ObserveStatsRequest = scopedMac
      ? { window, top_k: STATS_TOP_LIMIT, filter: { macs: [scopedMac] } }
      : { window, top_k: STATS_TOP_LIMIT };

    const show = (stats: ObserveStatsResponse) => {
      if (!active) return;
      history?.put("stats", snapshotKey, stats);
      setStatsState({ key: statsKey, stats: history?.get("stats", snapshotKey) ?? stats });
    };
    let inFlight = false;
    let settledOnce = false;
    const pollStats = () => {
      if (!active || inFlight || (settledOnce && typeof document !== "undefined" && document.hidden)) return;
      inFlight = true;
      void request<ObserveStatsResponse>("/api/moon/stats", "POST", body)
        .then(stats => {
          settledOnce = true;
          show(stats);
        }, () => {
          if (active && !settledOnce && !cached) setStatsState({ key: statsKey, stats: null });
          settledOnce = true;
        })
        .finally(() => {
          inFlight = false;
        });
    };
    pollStats();
    const timer = setInterval(pollStats, 5000);
    const onVisibility = () => {
      if (typeof document !== "undefined" && !document.hidden) pollStats();
    };
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibility);
    }
    return () => {
      active = false;
      clearInterval(timer);
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibility);
      }
    };
  }, [visible, hasScope, needsStats, statsKey, window, scopedMac]);

  if (!hasScope) return null;

  const handleDragStart = (cardId: OverviewInsightCardId) => (event: DragEvent<HTMLButtonElement>) => {
    setDraggedId(cardId);
    event.dataTransfer.effectAllowed = "move";
    event.dataTransfer.setData("text/plain", cardId);
    const cardEl = cardRefs.current[cardId];
    if (cardEl && typeof event.dataTransfer.setDragImage === "function") {
      event.dataTransfer.setDragImage(cardEl, 24, 24);
    }
  };

  const handleDragOver = (cardId: OverviewInsightCardId) => (event: DragEvent<HTMLDivElement>) => {
    if (!draggedId || draggedId === cardId) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = "move";
    if (dragOverId !== cardId) setDragOverId(cardId);
  };

  const handleDrop = (targetId: OverviewInsightCardId) => (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    const sourceId = (draggedId ?? event.dataTransfer.getData("text/plain")) as OverviewInsightCardId;
    setDraggedId(null);
    setDragOverId(null);
    if (sourceId && sourceId !== targetId && (sourceId === "globe" || sourceId === "flows" || sourceId === "top")) {
      updateLayout(prev => reorderOverviewInsightCards(prev, sourceId, targetId));
    }
  };

  const handleDragEnd = () => {
    setDraggedId(null);
    setDragOverId(null);
  };

  const renderDragHandle = (cardId: OverviewInsightCardId) => (
    <button
      type="button"
      draggable
      data-drag-handle={cardId}
      onDragStart={handleDragStart(cardId)}
      onDragEnd={handleDragEnd}
      aria-label={`Drag to reorder ${CARD_META[cardId].label}`}
      title="Drag to reorder card"
      className="-ml-1 inline-flex size-6 shrink-0 cursor-grab items-center justify-center rounded text-kumo-subtle outline-none transition-colors hover:bg-kumo-tint hover:text-kumo-default active:cursor-grabbing focus-visible:ring-2 focus-visible:ring-kumo-brand"
    >
      <DotsSixVerticalIcon className="size-3.5" aria-hidden />
    </button>
  );

  return (
    <section
      aria-labelledby="overview-insights-title"
      className="overview-insights-deck grid min-w-0 gap-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <h2 id="overview-insights-title" className="text-sm font-semibold text-kumo-default">
            Live Insights
          </h2>
        </div>

        <div ref={popoverContainerRef} className="relative flex shrink-0 items-center gap-2">
          {layout.hidden.length > 0 && (
            <span className="text-xs text-kumo-subtle tabular-nums">
              {visibleCards.length}/{layout.order.length} visible
            </span>
          )}
          <button
            id="overview-insights-customize"
            type="button"
            aria-expanded={customizeOpen}
            aria-controls="overview-insights-customize-panel"
            onClick={() => setCustomizeOpen(prev => !prev)}
            className="inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-md bg-kumo-control px-2.5 text-xs font-medium text-kumo-default ring-1 ring-inset ring-kumo-line outline-none transition-colors hover:bg-kumo-tint focus-visible:ring-2 focus-visible:ring-kumo-brand"
          >
            <SlidersHorizontalIcon className="size-3.5 text-kumo-subtle" aria-hidden />
            <span>Customize</span>
          </button>

          {customizeOpen && (
            <div
              id="overview-insights-customize-panel"
              role="dialog"
              aria-label="Customize Live Insights layout"
              className={`${floating} ui-popover-enter absolute top-full right-0 z-30 mt-2 w-80 max-w-[calc(100vw-2rem)] p-3`}
            >
              <div className="mb-2.5 flex items-center justify-between gap-2">
                <p className="text-xs font-semibold text-kumo-default">Dashboard Cards</p>
                <button
                  type="button"
                  disabled={isDefaultLayout}
                  onClick={() => updateLayout(() => resetOverviewInsightsLayout())}
                  className="inline-flex h-6 cursor-pointer items-center gap-1 rounded px-1.5 text-[11px] font-medium text-kumo-link outline-none hover:underline disabled:cursor-default disabled:opacity-45 disabled:no-underline focus-visible:ring-2 focus-visible:ring-kumo-brand"
                >
                  <ArrowsCounterClockwiseIcon className="size-3" aria-hidden />
                  <span>Reset layout</span>
                </button>
              </div>

              <ul className="divide-y divide-kumo-hairline">
                {layout.order.map((cardId, idx) => {
                  const isHidden = hiddenSet.has(cardId);
                  const size = layout.sizes[cardId];
                  const meta = CARD_META[cardId];
                  return (
                    <li
                      key={cardId}
                      data-customize-card={cardId}
                      className="grid gap-1.5 py-2 first:pt-0 last:pb-0"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <button
                          type="button"
                          aria-pressed={!isHidden}
                          onClick={() => updateLayout(prev => toggleOverviewInsightCard(prev, cardId))}
                          className="inline-flex min-w-0 cursor-pointer items-center gap-1.5 rounded text-left text-xs font-medium text-kumo-default outline-none hover:text-kumo-link focus-visible:ring-2 focus-visible:ring-kumo-brand"
                        >
                          {isHidden ? (
                            <EyeSlashIcon className="size-3.5 shrink-0 text-kumo-subtle" aria-hidden />
                          ) : (
                            <EyeIcon className="size-3.5 shrink-0 text-kumo-brand" aria-hidden />
                          )}
                          <span className={`truncate ${isHidden ? "text-kumo-subtle line-through" : ""}`}>
                            {meta.label}
                          </span>
                        </button>

                        <div className="flex shrink-0 items-center gap-1">
                          <button
                            type="button"
                            disabled={idx === 0}
                            aria-label={`Move ${meta.label} left`}
                            onClick={() => updateLayout(prev => moveOverviewInsightCard(prev, cardId, -1))}
                            className="inline-flex size-6 cursor-pointer items-center justify-center rounded bg-kumo-recessed text-kumo-default ring-1 ring-inset ring-kumo-hairline outline-none hover:bg-kumo-tint disabled:cursor-not-allowed disabled:opacity-40 focus-visible:ring-2 focus-visible:ring-kumo-brand"
                          >
                            <ArrowLeftIcon className="size-3" aria-hidden />
                          </button>
                          <button
                            type="button"
                            disabled={idx === layout.order.length - 1}
                            aria-label={`Move ${meta.label} right`}
                            onClick={() => updateLayout(prev => moveOverviewInsightCard(prev, cardId, 1))}
                            className="inline-flex size-6 cursor-pointer items-center justify-center rounded bg-kumo-recessed text-kumo-default ring-1 ring-inset ring-kumo-hairline outline-none hover:bg-kumo-tint disabled:cursor-not-allowed disabled:opacity-40 focus-visible:ring-2 focus-visible:ring-kumo-brand"
                          >
                            <ArrowRightIcon className="size-3" aria-hidden />
                          </button>
                        </div>
                      </div>

                      <div className="flex items-center justify-between gap-2 pl-5">
                        <span className="text-[11px] text-kumo-subtle">Width</span>
                        <div
                          role="group"
                          aria-label={`${meta.label} width`}
                          className="inline-flex h-6 items-center rounded-md bg-kumo-recessed p-0.5 ring-1 ring-inset ring-kumo-hairline"
                        >
                          {(["compact", "wide"] as const).map((option: OverviewInsightCardSize) => (
                            <button
                              key={option}
                              type="button"
                              aria-pressed={size === option}
                              onClick={() =>
                                updateLayout(prev => setOverviewInsightCardSize(prev, cardId, option))
                              }
                              className={`h-5 cursor-pointer rounded px-2 text-[11px] font-medium capitalize outline-none transition-colors focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                                size === option
                                  ? "bg-kumo-control text-kumo-default shadow-xs ring-1 ring-inset ring-kumo-line"
                                  : "text-kumo-subtle hover:text-kumo-default"
                              }`}
                            >
                              {option}
                            </button>
                          ))}
                        </div>
                      </div>
                    </li>
                  );
                })}
              </ul>

              <p className="mt-2.5 border-t border-kumo-hairline pt-2 text-[11px] text-kumo-subtle">
                Drag card grips or use arrows to reorder. Saved in this browser.
              </p>
            </div>
          )}
        </div>
      </div>

      {needsStats && (
        <p
          className="min-h-4 truncate text-xs text-kumo-subtle"
          title={
            sharedStats
              ? [
                  sharedStats.kernel_flow_events_since
                    ? `Kernel flows have been observed continuously since ${new Date(sharedStats.kernel_flow_events_since).toLocaleString()}.`
                    : "Kernel flow collection is off. The map and rankings omit direct kernel traffic from periods when collection was off.",
                  sharedStats.tab_closed_flows ? TAB_RANKING_COVERAGE : null,
                ]
                  .filter(Boolean)
                  .join(" ")
              : undefined
          }
        >
          {sharedStats ? (
            <>
              {sharedStats.kernel_flow_events_since
                ? `Kernel flows observed since ${new Date(sharedStats.kernel_flow_events_since).toLocaleString()}.`
                : "Kernel flow collection is off — direct kernel traffic is omitted."}
              {Boolean(sharedStats.tab_closed_flows) && ` ${TAB_RANKING_COVERAGE}`}
            </>
          ) : (
            "\u00A0"
          )}
        </p>
      )}
      {visibleCards.length === 0 ? (
        <LayerCard className="min-w-0">
          <LayerCard.Primary className="flex flex-wrap items-center justify-between gap-3 p-4 text-sm text-kumo-subtle">
            <span>All Live Insights cards are hidden.</span>
            <button
              type="button"
              onClick={() => updateLayout(() => resetOverviewInsightsLayout())}
              className="inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-md bg-kumo-control px-2.5 text-xs font-medium text-kumo-default ring-1 ring-inset ring-kumo-line outline-none hover:bg-kumo-tint focus-visible:ring-2 focus-visible:ring-kumo-brand"
            >
              <ArrowsCounterClockwiseIcon className="size-3.5" aria-hidden />
              <span>Restore default layout</span>
            </button>
          </LayerCard.Primary>
        </LayerCard>
      ) : (
        <div className="overview-insights-grid grid grid-cols-1 items-stretch gap-3 md:grid-cols-2 xl:grid-cols-12 min-[1680px]:!grid-cols-2">
          {visibleCards.map(cardId => {
            const isDragged = draggedId === cardId;
            const isDropTarget = dragOverId === cardId && draggedId !== null && draggedId !== cardId;
            const handle = renderDragHandle(cardId);

            return (
              <div
                key={cardId}
                ref={el => {
                  cardRefs.current[cardId] = el;
                }}
                data-insight-card={cardId}
                data-insight-size={layout.sizes[cardId]}
                onDragOver={handleDragOver(cardId)}
                onDragLeave={() => {
                  if (dragOverId === cardId) setDragOverId(null);
                }}
                onDrop={handleDrop(cardId)}
                className={`${gridSpans[cardId]} min-w-0 rounded-xl transition-opacity ${
                  isDragged ? "opacity-60" : ""
                } ${isDropTarget ? "ring-2 ring-kumo-brand/70 ring-offset-2 ring-offset-kumo-canvas" : ""}`}
              >
                <InsightCardBoundary label={CARD_META[cardId].label}>
                  <Suspense fallback={<CardLoadingFallback label={CARD_META[cardId].shortLabel} />}>
                    {cardId === "globe" && (
                      <OverviewMiniGlobe
                        visible={visible}
                        scope={scope}
                        deviceMac={deviceMac}
                        window={window}
                        stats={sharedStats}
                        statsLoading={statsLoading}
                        onOpenObserve={onOpenObserve}
                        headerPrefix={handle}
                      />
                    )}
                    {cardId === "flows" && (
                      <OverviewMiniFlows
                        visible={visible}
                        scope={scope}
                        deviceMac={deviceMac}
                        window={window}
                        onOpenObserve={onOpenObserve}
                        headerPrefix={handle}
                      />
                    )}
                    {cardId === "top" && (
                      <OverviewTop
                        scope={scope}
                        deviceMac={deviceMac}
                        window={window}
                        stats={sharedStats}
                        statsLoading={statsLoading}
                        category={topCategory}
                        onCategoryChange={onTopCategoryChange}
                        onOpenObserve={onOpenObserve}
                        headerPrefix={handle}
                      />
                    )}
                  </Suspense>
                </InsightCardBoundary>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
