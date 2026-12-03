import { lazy, Suspense } from "react";
import type { CommandPaletteContext } from "./command-palette.tsx";
import { createView } from "./react-view.ts";

const LazyCommandPalette = lazy(() =>
  import("./command-palette.tsx").then(m => ({ default: m.CommandPalette })),
);
const LazyShortcutsModal = lazy(() =>
  import("./command-palette.tsx").then(m => ({ default: m.ShortcutsModal })),
);

export interface CommandHostController {
  update: () => void;
  togglePalette: () => void;
  toggleShortcuts: () => void;
}

export function createCommandHost(container: HTMLElement, getContext: () => CommandPaletteContext): CommandHostController {
  let render: ReturnType<typeof createView> | undefined;
  let open: "palette" | "shortcuts" | null = null;

  function show(next: typeof open) {
    open = next;
    render ??= createView(container);
    const close = () => { if (open === next) show(null); };
    render(next && (
      <Suspense fallback={null}>
        {next === "palette"
          ? <LazyCommandPalette onClose={close} context={getContext()} />
          : <LazyShortcutsModal onClose={close} />}
      </Suspense>
    ));
  }

  const togglePalette = () => show(open === "palette" ? null : "palette");
  const toggleShortcuts = () => show(open === "shortcuts" ? null : "shortcuts");

  window.addEventListener("dae-open-command-palette", togglePalette);
  window.addEventListener("dae-open-shortcuts", toggleShortcuts);

  return {
    update() { if (open === "palette") show(open); },
    togglePalette,
    toggleShortcuts,
  };
}
