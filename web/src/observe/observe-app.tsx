import { formatHashLocation } from "../shell-url.ts";
import type { OpenExplain } from "../types.ts";
import { useEffect, useMemo, type MouseEvent } from "react";
import { createPortal } from "react-dom";
import { Tabs } from "@cloudflare/kumo/components/tabs";
import {
  GlobeHemisphereWestIcon,
  GraphIcon,
  type Icon,
} from "@phosphor-icons/react";
import type { Route } from "../types.ts";
import { inset } from "../ui.ts";
import {
  encodeObserveParams,
  type ObserveLiveSettings,
  type ObserveTrafficSettings,
} from "../url-state.ts";
import { CaptureControls } from "./capture-controls.tsx";
import { useObserveSelector } from "./store.ts";
import type {
  FlowFilter,
  ObserveSection,
  ObserveStore,
} from "./types.ts";

export interface ObserveViews {
  TopologyView?: typeof import("./topology-view.tsx").default;
  TrafficMapView?: typeof import("./traffic-map-view.tsx").default;
}

type PrimaryObserveTab = "live" | "traffic";

const primaryTabs: readonly [PrimaryObserveTab, string, ObserveSection, Icon][] = [
  ["live", "Live", "topology", GraphIcon],
  ["traffic", "Traffic & Map", "traffic", GlobeHemisphereWestIcon],
];

const isPrimaryTab = (value: string): value is PrimaryObserveTab =>
  primaryTabs.some(([key]) => key === value);

const plainClick = (event: MouseEvent) =>
  event.button === 0 && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey;

export interface ObserveAppProps {
  views: ObserveViews;
  navigation: HTMLElement;
  active: boolean;
  section: ObserveSection;
  generation: number;
  store: ObserveStore;
  liveSettings?: ObserveLiveSettings;
  onLiveSettingsChange?: (patch: Partial<ObserveLiveSettings>) => void;
  trafficSettings?: ObserveTrafficSettings;
  onTrafficSettingsChange?: (patch: Partial<ObserveTrafficSettings>) => void;
  onNavigate: (route: Route, params?: URLSearchParams) => void;
  onJumpToLive: (patch: Partial<FlowFilter>) => void;
  onOpenExplain: OpenExplain;
}

export function ObserveApp({
  views: { TopologyView, TrafficMapView },
  navigation,
  active,
  section,
  generation,
  store,
  liveSettings,
  onLiveSettingsChange,
  trafficSettings,
  onTrafficSettingsChange,
  onNavigate,
  onJumpToLive,
  onOpenExplain,
}: ObserveAppProps) {
  const state = useObserveSelector(store, s => ({
    streamStatus: s.streamStatus,
    pinnedFilter: s.pinnedFilter,
    filterDraft: s.filterDraft,
    liveWindow: s.liveWindow,
    window: s.window,
  }));
  const primaryTab: PrimaryObserveTab = section === "traffic" ? "traffic" : "live";
  const livePreset = section === "flows" ? "flows" : section === "inspect" ? "inspect" : "topology";
  const connected = state.streamStatus === "live";
  const captureControlsEl = useMemo(() => (active ? <CaptureControls store={store} /> : null), [active, store]);

  // Reloads and subscription transitions can change the available capture sources.
  useEffect(() => {
    if (active) void store.refreshCapabilities();
  }, [active, primaryTab, generation, connected, store]);

  const { pinnedFilter: filter, filterDraft: draft, liveWindow, window: mapWindow } = state;
  const tabParams = useMemo(() => ({
    live: encodeObserveParams({ window: liveWindow, filter, draft, live: liveSettings }, "topology"),
    traffic: encodeObserveParams({ window: mapWindow, filter, draft, traffic: trafficSettings }, "traffic"),
  }), [filter, draft, liveWindow, mapWindow, liveSettings, trafficSettings]);

  return (
    <>
      {active && createPortal(
        <Tabs
          variant="segmented"
          listClassName="h-9 gap-0.5 rounded-lg bg-kumo-recessed p-0.5 ring ring-kumo-hairline/70"
          indicatorClassName="pointer-events-none"
          value={primaryTab}
          activateOnFocus
          onValueChange={next => {
            if (isPrimaryTab(next)) {
              onNavigate(next === "traffic" ? "observe/traffic" : "observe/topology", tabParams[next]);
            }
          }}
          tabs={primaryTabs.map(([key, label, targetSection, Icon]) => ({
            value: key,
            label: (
              <span className="inline-flex items-center gap-1.5">
                <Icon size={14} aria-hidden className="hidden min-[480px]:block" />
                {key === "traffic" ? <span><span className="max-[479px]:sr-only pointer-coarse:md:max-lg:sr-only">Traffic &amp; </span>Map</span> : label}
              </span>
            ),
            nativeButton: false,
            className: `${inset} min-w-9 justify-center rounded-md text-sm max-[479px]:px-1.5`,
            render: props => (
              <a
                {...props}
                id={`observe-${key}-tab`}
                href={formatHashLocation(`observe/${targetSection}`, tabParams[key])}
                aria-current={primaryTab === key ? "page" : undefined}
                onPointerDown={event => {
                  if (!plainClick(event)) event.preventDefault();
                  props.onPointerDown?.(event);
                }}
                onClick={event => {
                  if (!plainClick(event)) return;
                  event.preventDefault();
                  props.onClick?.(event);
                }}
              />
            ),
          }))}
        />,
        navigation,
      )}

      {primaryTab === "live" && TopologyView && (
        <div key="observe-live" className="ui-panel-enter flex min-h-0 min-w-0 flex-1 flex-col">
          <TopologyView
            store={store}
            active={active}
            preset={livePreset}
            liveSettings={liveSettings}
            onLiveSettingsChange={onLiveSettingsChange}
            captureControls={captureControlsEl}
            onOpenExplain={onOpenExplain}
          />
        </div>
      )}
      {primaryTab === "traffic" && TrafficMapView && (
        <div key="observe-traffic" className="ui-panel-enter min-w-0">
          <TrafficMapView
            store={store}
            active={active}
            trafficSettings={trafficSettings}
            onTrafficSettingsChange={onTrafficSettingsChange}
            onJumpToFlows={onJumpToLive}
          />
        </div>
      )}
    </>
  );
}
