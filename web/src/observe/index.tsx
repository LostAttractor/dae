import { parseHashLocation, replaceHashParams } from "../shell-url.ts";
import type { OpenExplain } from "../types.ts";
import { createView } from "../react-view.ts";
import type { FlowFilter, ObserveSection, Route, TimeWindowValue } from "../types.ts";
import {
  DEFAULT_OBSERVE_LIVE_SETTINGS,
  DEFAULT_OBSERVE_TRAFFIC_SETTINGS,
  decodeObserveParams,
  encodeObserveParams,
  observeLiveSettingsEqual,
  observeTrafficSettingsEqual,
  type ObserveLiveSettings,
  type ObserveTrafficSettings,
} from "../url-state.ts";
import { topologyWindowFor } from "./filter.ts";
import { ObserveApp, type ObserveViews } from "./observe-app.tsx";
import { createObserveStore } from "./store.ts";

export interface CreateObserveOptions {
  views: ObserveViews;
  generation: number;
  navigation: HTMLElement;
  onNavigate: (route: Route, params?: URLSearchParams) => void;
  onOpenExplain: OpenExplain;
}

export function createObserve(container: HTMLElement, options: CreateObserveOptions) {
  const render = createView(container);
  const store = createObserveStore();

  // Synchronously hydrate filter, window, and view settings from location.hash BEFORE
  // ObserveApp mounts or starts SSE / API queries.
  const initialParsed =
    typeof location !== "undefined" ? parseHashLocation(location.hash) : null;
  const initialSection: ObserveSection =
    initialParsed && initialParsed.route.startsWith("observe/")
      ? (initialParsed.route.slice("observe/".length) as ObserveSection)
      : "topology";
  const initialDecoded =
    initialParsed && initialParsed.route.startsWith("observe/")
      ? decodeObserveParams(initialParsed.params, initialSection)
      : null;

  let active = false;
  let section: ObserveSection = initialSection;
  let { generation, views } = options;
  let liveSettings: ObserveLiveSettings = initialDecoded
    ? { ...initialDecoded.live }
    : { ...DEFAULT_OBSERVE_LIVE_SETTINGS };
  let trafficSettings: ObserveTrafficSettings = initialDecoded
    ? { ...initialDecoded.traffic }
    : { ...DEFAULT_OBSERVE_TRAFFIC_SETTINGS };
  let suppressHashSync = false;

  function rangeFor(target: ObserveSection, window: TimeWindowValue) {
    return target === "traffic" ? { window: topologyWindowFor(window) } : { liveWindow: window };
  }

  if (initialDecoded) {
    store.setFilterAndDraft(initialDecoded.filter, initialDecoded.draft ?? "", rangeFor(initialSection, initialDecoded.window));
  }

  let lastPinnedFilter = store.getState().pinnedFilter;
  let lastDraft = store.getState().filterDraft;
  let lastStoreLiveWindow = store.getState().liveWindow;
  let lastStoreWindow = store.getState().window;

  function buildParams(targetSection: ObserveSection): URLSearchParams {
    const st = store.getState();
    return encodeObserveParams(
      {
        window: targetSection === "traffic" ? st.window : st.liveWindow,
        filter: st.pinnedFilter,
        draft: st.filterDraft,
        live: liveSettings,
        traffic: trafficSettings,
      },
      targetSection,
    );
  }

  function syncHashToURL() {
    if (!active || suppressHashSync) return;
    replaceHashParams(`observe/${section}`, buildParams(section));
  }

  const unsubscribe = store.subscribe(() => {
    const st = store.getState();
    const changed =
      st.pinnedFilter !== lastPinnedFilter || st.filterDraft !== lastDraft ||
      st.liveWindow !== lastStoreLiveWindow ||
      st.window !== lastStoreWindow;
    if (!changed) return;
    lastPinnedFilter = st.pinnedFilter;
    lastDraft = st.filterDraft;
    lastStoreLiveWindow = st.liveWindow;
    lastStoreWindow = st.window;
    syncHashToURL();
  });

  function handleLiveSettingsChange(patch: Partial<ObserveLiveSettings>) {
    const next: ObserveLiveSettings = { ...liveSettings, ...patch };
    if (observeLiveSettingsEqual(liveSettings, next)) return;
    liveSettings = next;
    syncHashToURL();
    update();
  }

  function handleTrafficSettingsChange(patch: Partial<ObserveTrafficSettings>) {
    const next: ObserveTrafficSettings = { ...trafficSettings, ...patch };
    if (observeTrafficSettingsEqual(trafficSettings, next)) return;
    trafficSettings = next;
    syncHashToURL();
    update();
  }

  function handleJumpToLive(patch: Partial<FlowFilter>) {
    suppressHashSync = true;
    try {
      const st = store.getState();
      store.setFilterAndDraft({ ...st.pinnedFilter, ...patch }, st.filterDraft, { liveWindow: st.window });
    } finally {
      suppressHashSync = false;
    }
    options.onNavigate("observe/topology", buildParams("topology"));
  }

  const update = () => {
    render(
      <ObserveApp
        views={views}
        navigation={options.navigation}
        active={active}
        section={section}
        generation={generation}
        store={store}
        liveSettings={liveSettings}
        onLiveSettingsChange={handleLiveSettingsChange}
        trafficSettings={trafficSettings}
        onTrafficSettingsChange={handleTrafficSettingsChange}
        onNavigate={options.onNavigate}
        onJumpToLive={handleJumpToLive}
        onOpenExplain={options.onOpenExplain}
      />,
    );
  };

  return {
    getStore() {
      return store;
    },
    destroy() {
      unsubscribe();
      render.unmount();
      store.destroy();
    },
    setActive(next: boolean) {
      if (active === next) return;
      active = next;
      update();
    },
    setViews(next: ObserveViews) {
      views = next;
      update();
    },
    setSection(next: ObserveSection) {
      if (section === next) return;
      section = next;
      update();
    },
    setGeneration(next: number) {
      if (generation === next) return;
      generation = next;
      update();
    },
    applyDrilldown(targetSection: ObserveSection, filterPatch?: Partial<FlowFilter>, window?: TimeWindowValue) {
      suppressHashSync = true;
      try {
        store.setFilterAndDraft(filterPatch ?? {}, "", window && rangeFor(targetSection, window));
      } finally {
        suppressHashSync = false;
      }
    },
    getHashParams(targetSection: ObserveSection): URLSearchParams {
      return buildParams(targetSection);
    },
    syncFromHash(params: URLSearchParams, nextSection: ObserveSection) {
      const decoded = decodeObserveParams(params, nextSection);
      let settingsChanged = false;
      suppressHashSync = true;
      try {
        store.setFilterAndDraft(decoded.filter, decoded.draft ?? "", rangeFor(nextSection, decoded.window));
        if (nextSection === "traffic") {
          if (!observeTrafficSettingsEqual(trafficSettings, decoded.traffic)) {
            trafficSettings = { ...decoded.traffic };
            settingsChanged = true;
          }
        } else if (!observeLiveSettingsEqual(liveSettings, decoded.live)) {
          liveSettings = { ...decoded.live };
          settingsChanged = true;
        }
      } finally {
        suppressHashSync = false;
      }
      if (section !== nextSection) {
        section = nextSection;
        settingsChanged = true;
      }
      if (settingsChanged) update();
    },
  };
}
