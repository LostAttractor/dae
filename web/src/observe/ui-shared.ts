import { useEffect, useState } from "react";
import type { BadgeVariant } from "@cloudflare/kumo/components/badge";
import type { FlowRecord, ObserveWindow, StreamStatus } from "./types.ts";

export {
  computeWindowSinceISO,
  LIVE_WINDOWS,
  topologyWindowFor,
  windowDurationMs,
} from "./filter.ts";

export const WINDOWS: readonly ObserveWindow[] = ["1m", "15m", "1h", "24h"];
export const MAC_PATTERN = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;

export const STREAM_STATUS_META: Record<
  StreamStatus,
  { label: string; variant: "success" | "warning" | "error" | "secondary" | "info" }
> = {
  live: { label: "Live", variant: "success" },
  connecting: { label: "Connecting…", variant: "info" },
  reconnecting: { label: "Reconnecting…", variant: "warning" },
  paused: { label: "Paused", variant: "secondary" },
  error: { label: "Error", variant: "error" },
  idle: { label: "Idle", variant: "secondary" },
};

export const VERDICT_BADGE_META: Record<
  FlowRecord["verdict"],
  { variant: BadgeVariant; warningText: boolean }
> = {
  direct: { variant: "secondary", warningText: false },
  proxy: { variant: "info", warningText: false },
  block: { variant: "error", warningText: false },
  mitm: { variant: "warning", warningText: true },
};

export function dnsRcodeBadgeMeta(rcode: string): { variant: BadgeVariant; warningText: boolean } {
  const upper = rcode.trim().toUpperCase();
  if (upper === "NOERROR" || upper === "OK") return { variant: "success", warningText: false };
  if (upper === "NXDOMAIN" || upper === "SERVFAIL" || upper === "REFUSED" || upper === "FORMERR") {
    return { variant: "error", warningText: false };
  }
  return { variant: "warning", warningText: true };
}

const CLOCK_CACHE_MAX = 512;
const clockCache = new Map<string, string>();

export function formatClock(iso: string): string {
  const cached = clockCache.get(iso);
  if (cached !== undefined) {
    clockCache.delete(iso);
    clockCache.set(iso, cached);
    return cached;
  }
  const ts = Date.parse(iso);
  let formatted = "—";
  if (Number.isFinite(ts)) {
    const d = new Date(ts);
    const hh = String(d.getHours()).padStart(2, "0");
    const mm = String(d.getMinutes()).padStart(2, "0");
    const ss = String(d.getSeconds()).padStart(2, "0");
    formatted = `${hh}:${mm}:${ss}`;
  }
  if (clockCache.size >= CLOCK_CACHE_MAX) {
    const oldest = clockCache.keys().next().value;
    if (oldest !== undefined) clockCache.delete(oldest);
  }
  clockCache.set(iso, formatted);
  return formatted;
}

export function formatTimeMs(iso: string): string {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return "—";
  const d = new Date(ts);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  const ms = String(d.getMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function readIsDarkMode(): boolean {
  if (typeof document === "undefined") return false;
  const root = document.documentElement;
  if (root.dataset.mode === "dark") return true;
  if (root.dataset.mode === "light") return false;
  return Boolean(window.matchMedia?.("(prefers-color-scheme: dark)").matches);
}

export interface ObserveThemeAndMotion {
  isDark: boolean;
  reducedMotion: boolean;
  tabHidden: boolean;
  themeVersion: number;
}

/** Shared theme (`data-mode` / `prefers-color-scheme`), reduced-motion, and tab-visibility observer. */
export function useObserveThemeAndMotion(): ObserveThemeAndMotion {
  const [isDark, setIsDark] = useState<boolean>(() => readIsDarkMode());
  const [themeVersion, setThemeVersion] = useState(0);
  const [reducedMotion, setReducedMotion] = useState<boolean>(() =>
    typeof window !== "undefined" && Boolean(window.matchMedia?.("(prefers-reduced-motion: reduce)").matches),
  );
  const [tabHidden, setTabHidden] = useState<boolean>(() => typeof document !== "undefined" && document.hidden);

  useEffect(() => {
    const syncTheme = () => {
      setIsDark(readIsDarkMode());
      setThemeVersion(v => v + 1);
    };
    const observer = new MutationObserver(syncTheme);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ["data-mode", "class"] });

    const mqDark = window.matchMedia?.("(prefers-color-scheme: dark)");
    mqDark?.addEventListener("change", syncTheme);

    const mqMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)");
    const onMotion = () => setReducedMotion(Boolean(mqMotion?.matches));
    mqMotion?.addEventListener("change", onMotion);

    const onVisibility = () => setTabHidden(document.hidden);
    document.addEventListener("visibilitychange", onVisibility);

    return () => {
      observer.disconnect();
      mqDark?.removeEventListener("change", syncTheme);
      mqMotion?.removeEventListener("change", onMotion);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, []);

  return { isDark, reducedMotion, tabHidden, themeVersion };
}
