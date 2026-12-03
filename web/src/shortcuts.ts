/**
 * Lightweight global keyboard shortcut & two-key chord engine.
 * Respects editable inputs, IME composition, and open modals/popovers.
 */

export function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false;
  return Boolean(
    target.closest(
      "input, textarea, select, [contenteditable]:not([contenteditable=false]), [role=textbox], [role=combobox], [role=searchbox]",
    ),
  );
}

export function isInteractiveControl(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false;
  return Boolean(
    target.closest(
      "button, a[href], summary, [role=button], [role=tab], [role=switch], [role=slider], [role=checkbox], [role=radio], [role=menuitem]",
    ),
  );
}

export function hasOpenOverlay(target?: EventTarget | null): boolean {
  if (
    target instanceof Element &&
    target.closest("#popup-layer, [role=dialog], [role=menu], [role=listbox]")
  ) {
    return true;
  }
  return Boolean(
    typeof document !== "undefined" &&
      document.querySelector('dialog[open], [aria-modal="true"]:not([hidden])'),
  );
}

export interface GlobalShortcutHandlers {
  onTogglePalette: () => void;
  onToggleShortcutsHelp: () => void;
  onNavigate: (target: "overview" | "observe/topology" | "observe/traffic" | "observe/inspect" | "explain") => void;
  onRefresh: () => void;
  onCycleTheme: () => void;
  isMoonAvailable: () => boolean;
  isAdmin: () => boolean;
}

const CHORD_TIMEOUT_MS = 750;

/**
 * Bind global desktop navigation & utility shortcuts:
 * - Cmd/Ctrl+K: Command Palette
 * - ?: Keyboard shortcuts help modal
 * - g then o / l / m / i / e: Go to Overview / Live / Traffic & Map / L7 Inspect / Explain
 * - r: Refresh current panel
 * - Shift+T: Cycle theme (System / Light / Dark)
 */
export function bindGlobalShortcuts(handlers: GlobalShortcutHandlers): () => void {
  let chordPrefix: string | null = null;
  let chordTimer: ReturnType<typeof setTimeout> | null = null;

  const clearChord = () => {
    chordPrefix = null;
    if (chordTimer !== null) {
      clearTimeout(chordTimer);
      chordTimer = null;
    }
  };

  const onKeyDown = (event: KeyboardEvent) => {
    if (event.isComposing) return;

    // Cmd/Ctrl+K works even when focused in an input (standard Command Palette behavior).
    if ((event.metaKey || event.ctrlKey) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === "k") {
      event.preventDefault();
      clearChord();
      handlers.onTogglePalette();
      return;
    }

    if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
    if (isEditableTarget(event.target) || hasOpenOverlay(event.target)) {
      clearChord();
      return;
    }

    const key = event.key;

    if (chordPrefix === "g") {
      clearChord();
      const lower = key.toLowerCase();
      if (lower === "o") {
        event.preventDefault();
        handlers.onNavigate("overview");
      } else if (lower === "l" && handlers.isMoonAvailable()) {
        event.preventDefault();
        handlers.onNavigate("observe/topology");
      } else if (lower === "m" && handlers.isMoonAvailable()) {
        event.preventDefault();
        handlers.onNavigate("observe/traffic");
      } else if (lower === "i" && handlers.isMoonAvailable()) {
        event.preventDefault();
        handlers.onNavigate("observe/inspect");
      } else if (lower === "e" && handlers.isAdmin()) {
        event.preventDefault();
        handlers.onNavigate("explain");
      }
      return;
    }

    if (key === "?") {
      event.preventDefault();
      handlers.onToggleShortcutsHelp();
      return;
    }

    if (key === "g" && !event.shiftKey && !isInteractiveControl(event.target)) {
      chordPrefix = "g";
      chordTimer = setTimeout(clearChord, CHORD_TIMEOUT_MS);
      return;
    }

    if (key === "T" && event.shiftKey && !isInteractiveControl(event.target)) {
      event.preventDefault();
      handlers.onCycleTheme();
      return;
    }

    if (key === "r" && !event.shiftKey && !isInteractiveControl(event.target)) {
      // Let canvas/globe handle 'r' when focused on a map/topology canvas directly.
      const el = event.target instanceof Element ? event.target : null;
      if (el?.closest(".topology-canvas-wrap, [data-world-map-canvas]")) return;
      event.preventDefault();
      handlers.onRefresh();
    }
  };

  window.addEventListener("keydown", onKeyDown);
  return () => {
    clearChord();
    window.removeEventListener("keydown", onKeyDown);
  };
}
