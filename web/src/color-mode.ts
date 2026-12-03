// Kumo selects its dark palette with data-mode. Supports System (default), Light, and Dark.
export type ColorModePreference = "system" | "light" | "dark";
export type ResolvedColorMode = "light" | "dark";

const STORAGE_KEY = "dae.colorMode";
const listeners = new Set<() => void>();

let currentPreference: ColorModePreference = "system";
let currentResolved: ResolvedColorMode = "light";
let initialized = false;
let targetRoot: HTMLElement | null = null;
let mediaQuery: MediaQueryList | null = null;

function readStoredPreference(): ColorModePreference {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw === "light" || raw === "dark" || raw === "system") return raw;
  } catch {
    // Ignore storage quota or private-mode restrictions.
  }
  return "system";
}

function writeStoredPreference(pref: ColorModePreference) {
  try {
    if (pref === "system") window.localStorage.removeItem(STORAGE_KEY);
    else window.localStorage.setItem(STORAGE_KEY, pref);
  } catch {
    // Ignore storage restrictions.
  }
}

function applyMode() {
  const root = targetRoot ?? (typeof document !== "undefined" ? document.documentElement : null);
  const darkMatches = mediaQuery?.matches ?? false;
  const resolved: ResolvedColorMode =
    currentPreference === "system" ? (darkMatches ? "dark" : "light") : currentPreference;
  currentResolved = resolved;
  if (root) {
    root.dataset.mode = resolved;
    root.dataset.modePreference = currentPreference;
  }
  for (const listener of listeners) listener();
}

export function followColorScheme(root = document.documentElement) {
  targetRoot = root;
  if (!initialized && typeof window !== "undefined") {
    initialized = true;
    currentPreference = readStoredPreference();
    mediaQuery = window.matchMedia("(prefers-color-scheme: dark)");
    mediaQuery.addEventListener("change", applyMode);
  }
  applyMode();
}

export function getColorModePreference(): ColorModePreference {
  return currentPreference;
}

export function getResolvedColorMode(): ResolvedColorMode {
  return currentResolved;
}

export function setColorModePreference(next: ColorModePreference) {
  if (next === currentPreference) return;
  currentPreference = next;
  writeStoredPreference(next);
  applyMode();
}

export function cycleColorMode(): ColorModePreference {
  const order: readonly ColorModePreference[] = ["system", "light", "dark"];
  const next = order[(order.indexOf(currentPreference) + 1) % order.length]!;
  setColorModePreference(next);
  return next;
}

export function subscribeColorMode(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
