import type { TrafficChartMode, TrafficWindow } from "./traffic-data.ts";

export type OverviewScope = "device" | "global";
export type OverviewTopCategory = "devices" | "domains" | "countries" | "nodes";

export interface OverviewURLState {
  scope: OverviewScope;
  window: TrafficWindow;
  top?: OverviewTopCategory;
  chart: TrafficChartMode;
}

export interface ParsedHashLocation {
  route: Route;
  params: URLSearchParams;
  /** True when the hash used an alias (e.g. #observe) or invalid route that should be canonicalized. */
  canonicalize: boolean;
  /** True when the route segment was not recognized. */
  invalid: boolean;
}

export const VALID_ROUTES = [
  "overview",
  "observe/topology",
  "observe/flows",
  "observe/traffic",
  "observe/inspect",
  "explain",
] as const;

type Route = (typeof VALID_ROUTES)[number];
const VALID_ROUTE_SET = new Set<string>(VALID_ROUTES);
const VALID_TRAFFIC_WINDOWS = new Set<string>(["1m", "15m", "1h", "24h"]);
const VALID_OVERVIEW_TOP = new Set<string>(["devices", "domains", "countries", "nodes"]);
export const DEFAULT_OVERVIEW_SCOPE: OverviewScope = "device";
export const DEFAULT_OVERVIEW_WINDOW: TrafficWindow = "1m";
export const DEFAULT_OVERVIEW_CHART: TrafficChartMode = "direction";

export function isValidRoute(value: string): value is Route {
  return VALID_ROUTE_SET.has(value);
}

export function defaultOverviewTopCategory(scope: OverviewScope): OverviewTopCategory {
  return scope === "global" ? "devices" : "domains";
}

export function parseHashLocation(hash: string): ParsedHashLocation {
  const withoutHash = hash.startsWith("#") ? hash.slice(1) : hash;
  const queryIdx = withoutHash.indexOf("?");
  const rawRoute = queryIdx >= 0 ? withoutHash.slice(0, queryIdx) : withoutHash;
  const rawQuery = queryIdx >= 0 ? withoutHash.slice(queryIdx + 1) : "";
  const params = new URLSearchParams(rawQuery);

  if (rawRoute === "") {
    return {
      route: "overview",
      params,
      canonicalize: rawQuery.length > 0,
      invalid: false,
    };
  }
  if (rawRoute === "observe") {
    return {
      route: "observe/topology",
      params,
      canonicalize: true,
      invalid: false,
    };
  }
  if (isValidRoute(rawRoute)) {
    return {
      route: rawRoute,
      params,
      canonicalize: false,
      invalid: false,
    };
  }
  return {
    route: "overview",
    params: new URLSearchParams(),
    canonicalize: true,
    invalid: true,
  };
}

export function formatHashLocation(route: Route, params?: URLSearchParams): string {
  const qs = params?.toString() ?? "";
  return qs ? `#${route}?${qs}` : `#${route}`;
}

interface BrowserLocationHistory {
  location?: { hash: string };
  history?: { replaceState: (data: unknown, unused: string, url?: string | null) => void };
}

const hashReplaceListeners = new Set<(nextHash: string) => void>();

export function subscribeHashReplace(listener: (nextHash: string) => void): () => void {
  hashReplaceListeners.add(listener);
  return () => { hashReplaceListeners.delete(listener); };
}

export function replaceHashParams(route: Route, params: URLSearchParams): boolean {
  const env = globalThis as unknown as BrowserLocationHistory;
  const loc = env.location;
  const hist = env.history;
  if (!loc || !hist) return false;
  const next = formatHashLocation(route, params);
  if (route === "overview" && next === "#overview" && (loc.hash === "" || loc.hash === "#")) {
    return false;
  }
  if (loc.hash === next) return false;
  hist.replaceState(null, "", next);
  for (const listener of hashReplaceListeners) listener(next);
  return true;
}

export function encodeOverviewParams(state: Partial<OverviewURLState>): URLSearchParams {
  const params = new URLSearchParams();
  const scope: OverviewScope = state.scope === "global" ? "global" : DEFAULT_OVERVIEW_SCOPE;
  if (scope !== DEFAULT_OVERVIEW_SCOPE) params.set("scope", scope);

  const win: TrafficWindow =
    state.window && VALID_TRAFFIC_WINDOWS.has(state.window) ? state.window : DEFAULT_OVERVIEW_WINDOW;
  if (win !== DEFAULT_OVERVIEW_WINDOW) params.set("w", win);

  const defaultTop = defaultOverviewTopCategory(scope);
  if (
    state.top &&
    VALID_OVERVIEW_TOP.has(state.top) &&
    state.top !== defaultTop &&
    !(scope === "device" && state.top === "devices")
  ) {
    params.set("top", state.top);
  }

  const chart: TrafficChartMode = state.chart === "datapath" ? "datapath" : DEFAULT_OVERVIEW_CHART;
  if (chart !== DEFAULT_OVERVIEW_CHART) params.set("chart", chart);

  return params;
}

export function decodeOverviewParams(params: URLSearchParams): OverviewURLState {
  const scope: OverviewScope = params.get("scope") === "global" ? "global" : DEFAULT_OVERVIEW_SCOPE;
  const rawWin = params.get("w");
  const window: TrafficWindow =
    rawWin && VALID_TRAFFIC_WINDOWS.has(rawWin) ? (rawWin as TrafficWindow) : DEFAULT_OVERVIEW_WINDOW;
  const rawTop = params.get("top");
  let top: OverviewTopCategory | undefined =
    rawTop && VALID_OVERVIEW_TOP.has(rawTop) ? (rawTop as OverviewTopCategory) : undefined;
  if (scope === "device" && top === "devices") top = undefined;
  const chart: TrafficChartMode =
    params.get("chart") === "datapath" ? "datapath" : DEFAULT_OVERVIEW_CHART;

  return {
    scope,
    window,
    ...(top ? { top } : {}),
    chart,
  };
}

export function overviewStatesEqual(a: OverviewURLState, b: OverviewURLState): boolean {
  return a.scope === b.scope && a.window === b.window && a.top === b.top && a.chart === b.chart;
}
