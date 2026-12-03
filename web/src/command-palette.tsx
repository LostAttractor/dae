import { Button } from "@cloudflare/kumo/components/button";
import { CommandPalette as KumoCommandPalette } from "@cloudflare/kumo/components/command-palette";
import { Dialog } from "@cloudflare/kumo/components/dialog";
import {
  ArrowsClockwiseIcon,
  ChartLineUpIcon,
  GlobeHemisphereWestIcon,
  GraphIcon,
  KeyboardIcon,
  MonitorIcon,
  MoonIcon,
  PathIcon,
  PauseIcon,
  PlayIcon,
  ProhibitIcon,
  PulseIcon,
  ShieldCheckIcon,
  SlidersHorizontalIcon,
  SunIcon,
  TrashIcon,
  XIcon,
} from "@phosphor-icons/react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { setColorModePreference } from "./color-mode.ts";
import { Kbd } from "./primitives.tsx";
import type { Route, SelectorState } from "./types.ts";

export interface CommandItem {
  id: string;
  group: "Navigation" | "Live Controls" | "Quick Filters" | "Outbound Nodes" | "Appearance & Help";
  label: string;
  description?: string;
  keywords?: string;
  shortcut?: string[];
  icon: ReactNode;
  run: () => void;
}

export interface CommandPaletteContext {
  admin: boolean;
  moonAvailable: boolean;
  activePage: string;
  livePaused?: boolean;
  selectors?: readonly SelectorState[];
  onNavigate: (route: Route) => void;
  onRefresh: () => void;
  onTogglePause?: () => void;
  onOpenCapture?: () => void;
  onClearHistory?: () => void;
  onApplyLiveFilter?: (preset: "active" | "mitm" | "block" | "kernel" | "userspace" | "reset") => void;
  onSelectNode?: (groupName: string, nodeId: string, nodeName: string) => void;
  onOpenShortcuts: () => void;
}

function scoreCommand(item: CommandItem, tokens: readonly string[]): number {
  if (!tokens.length) return 1;
  const hay = `${item.label} ${item.description ?? ""} ${item.keywords ?? ""} ${item.group}`.toLowerCase();
  const title = item.label.toLowerCase();
  let score = 0;
  for (const token of tokens) {
    const idx = hay.indexOf(token);
    if (idx < 0) return -1;
    score += title.startsWith(token) ? 10 : title.includes(token) ? 6 : 2;
  }
  return score;
}

interface CommandGroup {
  label: CommandItem["group"];
  items: CommandItem[];
}

export function CommandPalette({
  onClose,
  context,
}: {
  onClose: () => void;
  context: CommandPaletteContext;
}) {
  const [query, setQuery] = useState("");

  const allCommands = useMemo<CommandItem[]>(() => {
    const items: CommandItem[] = [
      {
        id: "nav-overview",
        group: "Navigation",
        label: "Go to Overview",
        description: "Outbound selectors, device settings, status & live insights",
        keywords: "home dashboard status",
        shortcut: ["g", "o"],
        icon: <ChartLineUpIcon size={15} aria-hidden />,
        run: () => context.onNavigate("overview"),
      },
    ];

    if (context.moonAvailable) {
      items.push(
        {
          id: "nav-live",
          group: "Navigation",
          label: "Go to Observe · Live",
          description: "Real-time topology service map & traffic log",
          keywords: "topology flows stream hubble",
          shortcut: ["g", "l"],
          icon: <GraphIcon size={15} aria-hidden />,
          run: () => context.onNavigate("observe/topology"),
        },
        {
          id: "nav-traffic",
          group: "Navigation",
          label: "Go to Observe · Traffic & Map",
          description: "3D globe, 2D world map, throughput series & top rankings",
          keywords: "globe geo map stats charts",
          shortcut: ["g", "m"],
          icon: <GlobeHemisphereWestIcon size={15} aria-hidden />,
          run: () => context.onNavigate("observe/traffic"),
        },
        {
          id: "nav-inspect",
          group: "Navigation",
          label: "Go to Observe · L7 Inspect",
          description: "HTTP, WebSocket, gRPC headers, payloads & plugin mutations",
          keywords: "mitm http headers body tls",
          shortcut: ["g", "i"],
          icon: <ShieldCheckIcon size={15} aria-hidden />,
          run: () => context.onNavigate("observe/inspect"),
        },
      );
    }

    if (context.admin) {
      items.push({
        id: "nav-explain",
        group: "Navigation",
        label: "Go to Explain",
        description: "Dry-run routing rules, DNS policy & membership impact",
        keywords: "diagnostics trace rules test",
        shortcut: ["g", "e"],
        icon: <PathIcon size={15} aria-hidden />,
        run: () => context.onNavigate("explain"),
      });
    }

    items.push({
      id: "action-refresh",
      group: "Live Controls",
      label: "Refresh Network State",
      description: "Reload selectors, device status & certificate state",
      keywords: "reload sync poll",
      shortcut: ["r"],
      icon: <ArrowsClockwiseIcon size={15} aria-hidden />,
      run: () => context.onRefresh(),
    });

    if (context.moonAvailable && context.onTogglePause) {
      items.push({
        id: "live-pause",
        group: "Live Controls",
        label: context.livePaused ? "Resume Live Stream" : "Pause Live Stream",
        description: "Freeze or resume live topology & flow updates",
        keywords: "freeze stop start stream",
        shortcut: ["Space"],
        icon: context.livePaused ? <PlayIcon size={15} aria-hidden /> : <PauseIcon size={15} aria-hidden />,
        run: () => context.onTogglePause?.(),
      });
    }

    if (context.moonAvailable && context.onOpenCapture) {
      items.push({
        id: "live-capture",
        group: "Live Controls",
        label: "Open Capture & Inspection Settings",
        description: "Configure Kernel flows, L7 MITM body capture & TLS SSLKEYLOG",
        keywords: "mitm keylog sslkeylog kernel capture",
        shortcut: ["c"],
        icon: <SlidersHorizontalIcon size={15} aria-hidden />,
        run: () => context.onOpenCapture?.(),
      });
    }

    if (context.moonAvailable && context.onClearHistory) {
      items.push({
        id: "live-clear",
        group: "Live Controls",
        label: "Clear Local Traffic History",
        description: "Clear flows, L7 exchanges & DNS queries buffered in this tab",
        keywords: "purge reset buffer",
        icon: <TrashIcon size={15} aria-hidden />,
        run: () => context.onClearHistory?.(),
      });
    }

    if (context.moonAvailable && context.onApplyLiveFilter) {
      items.push(
        {
          id: "filter-active",
          group: "Quick Filters",
          label: "Filter: Active Flows Only",
          description: "Toggle active-only filter in Live view",
          keywords: "live open connections",
          icon: <PulseIcon size={15} className="text-kumo-success" aria-hidden />,
          run: () => context.onApplyLiveFilter?.("active"),
        },
        {
          id: "filter-mitm",
          group: "Quick Filters",
          label: "Filter: MITM / L7 Flows",
          description: "Show HTTPS/L7 intercepted flows in Live view",
          keywords: "tls https inspect",
          icon: <ShieldCheckIcon size={15} className="text-(--chart-upload)" aria-hidden />,
          run: () => context.onApplyLiveFilter?.("mitm"),
        },
        {
          id: "filter-block",
          group: "Quick Filters",
          label: "Filter: Blocked Flows",
          description: "Show flows blocked by routing policy",
          keywords: "deny reject drop",
          icon: <ProhibitIcon size={15} className="text-kumo-danger" aria-hidden />,
          run: () => context.onApplyLiveFilter?.("block"),
        },
        {
          id: "filter-reset",
          group: "Quick Filters",
          label: "Reset All Live Filters",
          description: "Clear pinned filter chips and search draft",
          keywords: "clear all",
          icon: <XIcon size={15} aria-hidden />,
          run: () => context.onApplyLiveFilter?.("reset"),
        },
      );
    }

    if (context.admin && context.selectors?.length && context.onSelectNode) {
      for (const selector of context.selectors) {
        for (const node of selector.nodes.slice(0, 24)) {
          if (node.id === selector.node_id) continue;
          items.push({
            id: `node:${selector.name}:${node.id}`,
            group: "Outbound Nodes",
            label: `Switch ${selector.name} → ${node.name}`,
            description:
              typeof node.latency_ms === "number" && Number.isFinite(node.latency_ms)
                ? `${node.health} · ${Math.round(node.latency_ms)} ms`
                : node.health,
            keywords: `outbound proxy selector ${selector.name} ${node.name}`,
            icon: <GraphIcon size={15} aria-hidden />,
            run: () => context.onSelectNode?.(selector.name, node.id, node.name),
          });
        }
      }
    }

    items.push(
      {
        id: "theme-light",
        group: "Appearance & Help",
        label: "Theme: Light",
        description: "Switch panel appearance to light mode",
        keywords: "color mode bright day",
        icon: <SunIcon size={15} aria-hidden />,
        run: () => setColorModePreference("light"),
      },
      {
        id: "theme-dark",
        group: "Appearance & Help",
        label: "Theme: Dark",
        description: "Switch panel appearance to dark mode",
        keywords: "color mode night",
        icon: <MoonIcon size={15} aria-hidden />,
        run: () => setColorModePreference("dark"),
      },
      {
        id: "theme-system",
        group: "Appearance & Help",
        label: "Theme: Follow System",
        description: "Match operating system light/dark preference",
        keywords: "color mode auto os",
        icon: <MonitorIcon size={15} aria-hidden />,
        run: () => setColorModePreference("system"),
      },
      {
        id: "help-shortcuts",
        group: "Appearance & Help",
        label: "Keyboard Shortcuts Reference",
        description: "View all navigation, Live log, and topology shortcuts",
        keywords: "hotkeys keys help cheat sheet",
        shortcut: ["?"],
        icon: <KeyboardIcon size={15} aria-hidden />,
        run: () => context.onOpenShortcuts(),
      },
    );

    return items;
  }, [context]);

  const filtered = useMemo(() => {
    const tokens = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    if (!tokens.length) {
      // Keep outbound node switching discoverable via search without cluttering the default view.
      return allCommands.filter(item => item.group !== "Outbound Nodes");
    }
    return allCommands
      .map(item => ({ item, score: scoreCommand(item, tokens) }))
      .filter(entry => entry.score >= 0)
      .sort((a, b) => b.score - a.score)
      .map(entry => entry.item)
      .slice(0, 40);
  }, [allCommands, query]);

  const grouped = useMemo<CommandGroup[]>(() => {
    const map = new Map<CommandItem["group"], CommandItem[]>();
    for (const item of filtered) {
      let list = map.get(item.group);
      if (!list) {
        list = [];
        map.set(item.group, list);
      }
      list.push(item);
    }
    return [...map.entries()].map(([label, items]) => ({ label, items }));
  }, [filtered]);

  const execute = (item: CommandItem) => {
    onClose();
    item.run();
  };

  const portalTarget = typeof document !== "undefined" ? document.getElementById("popup-layer") ?? undefined : undefined;

  return (
    <KumoCommandPalette.Root<CommandGroup, CommandItem>
      open
      onOpenChange={next => {
        if (!next) onClose();
      }}
      container={portalTarget}
      items={grouped}
      value={query}
      onValueChange={setQuery}
      filter={() => true}
      itemToStringValue={group => group.label}
      getSelectableItems={groups => groups.flatMap(g => g.items)}
      onSelect={item => execute(item)}
    >
      <div id="command-palette-dialog" className="contents">
        <KumoCommandPalette.Input
          id="command-palette-input"
          placeholder="Jump to view, filter traffic, switch node, or toggle capture…"
          spellCheck={false}
          autoComplete="off"
          className="text-sm"
          trailing={
            query ? (
              <Button
                type="button"
                size="sm"
                variant="ghost"
                aria-label="Clear command search"
                onClick={() => {
                  setQuery("");
                  document.getElementById("command-palette-input")?.focus();
                }}
              >
                <XIcon size={13} aria-hidden />
              </Button>
            ) : undefined
          }
        />

        <KumoCommandPalette.List className="max-h-[min(60dvh,28rem)] pb-3">
          <div id="command-palette-list">
            <KumoCommandPalette.Results>
              {(group: CommandGroup) => (
                <KumoCommandPalette.Group key={group.label} items={group.items}>
                  <KumoCommandPalette.GroupLabel>{group.label}</KumoCommandPalette.GroupLabel>
                  <KumoCommandPalette.Items>
                    {(item: CommandItem) => (
                      <KumoCommandPalette.Item
                        key={item.id}
                        value={item}
                        onClick={() => execute(item)}
                        className="justify-between py-2 text-xs data-[highlighted]:bg-kumo-info-tint"
                      >
                        <div id={`cmd-opt-${item.id}`} className="flex min-w-0 flex-1 items-center gap-2.5">
                          <span className="shrink-0 text-kumo-subtle group-data-[highlighted]:text-kumo-link">
                            {item.icon}
                          </span>
                          <div className="min-w-0">
                            <div className="truncate font-medium text-kumo-default">{item.label}</div>
                            {item.description && (
                              <div className="truncate text-[11px] text-kumo-subtle">{item.description}</div>
                            )}
                          </div>
                        </div>
                        {item.shortcut && (
                          <span className="flex shrink-0 items-center gap-1">
                            {item.shortcut.map((key, idx) => (
                              <Kbd key={idx}>{key}</Kbd>
                            ))}
                          </span>
                        )}
                      </KumoCommandPalette.Item>
                    )}
                  </KumoCommandPalette.Items>
                </KumoCommandPalette.Group>
              )}
            </KumoCommandPalette.Results>
            <KumoCommandPalette.Empty>
              No matching commands for “{query}”.
            </KumoCommandPalette.Empty>
          </div>
        </KumoCommandPalette.List>

        <KumoCommandPalette.Footer>
          <span className="inline-flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1"><Kbd>↑</Kbd><Kbd>↓</Kbd> navigate</span>
            <span className="inline-flex items-center gap-1"><Kbd>↵</Kbd> run</span>
            <span className="inline-flex items-center gap-1"><Kbd>Esc</Kbd> close</span>
          </span>
          <span>Type a node name to switch outbounds</span>
        </KumoCommandPalette.Footer>
      </div>
    </KumoCommandPalette.Root>
  );
}

const SHORTCUT_GROUPS: readonly {
  title: string;
  items: readonly { keys: readonly string[]; label: string }[];
}[] = [
  {
    title: "Global & Navigation",
    items: [
      { keys: ["⌘/Ctrl", "K"], label: "Open Command Palette" },
      { keys: ["?"], label: "Toggle Keyboard Shortcuts" },
      { keys: ["g", "o"], label: "Go to Overview" },
      { keys: ["g", "l"], label: "Go to Observe · Live" },
      { keys: ["g", "m"], label: "Go to Observe · Traffic & Map" },
      { keys: ["g", "i"], label: "Go to Observe · L7 Inspect" },
      { keys: ["g", "e"], label: "Go to Explain" },
      { keys: ["r"], label: "Refresh current panel" },
      { keys: ["Shift", "T"], label: "Cycle theme (System / Light / Dark)" },
    ],
  },
  {
    title: "Observe · Live Traffic Log",
    items: [
      { keys: ["/"], label: "Focus filter & predicate input" },
      { keys: ["Space"], label: "Pause / Resume live stream" },
      { keys: ["j", "k"], label: "Move down / up through flows" },
      { keys: ["Enter"], label: "Inspect selected flow / exchange" },
      { keys: ["i"], label: "Toggle Unified Inspector" },
      { keys: ["x"], label: "Check / pin active flow" },
      { keys: ["f"], label: "Follow / jump to newest flows" },
      { keys: ["c"], label: "Toggle Capture & Inspection settings" },
      { keys: ["1", "–", "7"], label: "Switch log mode (All, L7, DNS, MITM, Blocked, Kernel, Userspace)" },
    ],
  },
  {
    title: "Topology & Map",
    items: [
      { keys: ["+", "-"], label: "Zoom topology or map in / out" },
      { keys: ["0"], label: "Fit / reset topology view" },
      { keys: ["R"], label: "Reset focused globe or 2D map" },
      { keys: ["Space"], label: "Toggle focused globe auto-rotation" },
    ],
  },
  {
    title: "Inspector & Selection",
    items: [
      { keys: ["[", "]"], label: "Previous / next Inspector tab" },
      { keys: ["Enter"], label: "Inspect focused card or row" },
      { keys: ["Esc"], label: "Close Inspector or clear selection" },
    ],
  },
];

export function ShortcutsModal({ onClose }: { onClose: () => void }) {
  useEffect(() => {
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === "?") {
        event.preventDefault();
        event.stopPropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [onClose]);

  const portalTarget = typeof document !== "undefined" ? document.getElementById("popup-layer") ?? undefined : undefined;

  return (
    <Dialog.Root
      open
      onOpenChange={next => {
        if (!next) onClose();
      }}
    >
      <Dialog
        size="xl"
        container={portalTarget}
        className="z-50 flex max-h-[min(84dvh,38rem)] max-w-2xl flex-col overflow-hidden p-0"
      >
        <div id="shortcuts-help-dialog" className="flex min-h-0 flex-1 flex-col">
          <div className="flex items-center justify-between gap-2 border-b border-kumo-hairline px-4 py-3">
            <div className="flex items-center gap-2">
              <KeyboardIcon size={17} className="text-kumo-subtle" aria-hidden />
              <Dialog.Title id="shortcuts-help-title" className="text-sm font-semibold text-kumo-default">
                Keyboard Shortcuts
              </Dialog.Title>
            </div>
            <Dialog.Close
              render={
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  aria-label="Close keyboard shortcuts"
                />
              }
            >
              <XIcon size={15} aria-hidden />
            </Dialog.Close>
          </div>

          <div className="grid gap-4 overflow-y-auto overscroll-contain p-4 sm:grid-cols-2">
            {SHORTCUT_GROUPS.map(group => (
              <section key={group.title} className="grid content-start gap-2">
                <h3 className="text-xs font-semibold text-kumo-subtle">{group.title}</h3>
                <dl className="divide-y divide-kumo-hairline rounded-lg bg-kumo-base ring-1 ring-inset ring-kumo-line">
                  {group.items.map(item => (
                    <div
                      key={item.label}
                      className="flex items-center justify-between gap-3 px-2.5 py-1.5 text-xs"
                    >
                      <dt className="text-kumo-default">{item.label}</dt>
                      <dd className="flex shrink-0 items-center gap-1">
                        {item.keys.map((key, idx) =>
                          key === "–" ? (
                            <span key={idx} className="text-kumo-subtle">–</span>
                          ) : (
                            <Kbd key={idx}>{key}</Kbd>
                          ),
                        )}
                      </dd>
                    </div>
                  ))}
                </dl>
              </section>
            ))}
          </div>
        </div>
      </Dialog>
    </Dialog.Root>
  );
}
