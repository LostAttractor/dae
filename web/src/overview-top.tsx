import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import { Tabs } from "@cloudflare/kumo/primitives/tabs";
import { ArrowRightIcon, type Icon } from "@phosphor-icons/react";
import { useMemo, type ReactNode } from "react";
import type { components } from "./api.generated.ts";
import { SkeletonRows } from "./primitives.tsx";
import {
  TOP_CATEGORY_ICONS,
  TopBreakdownContent,
  buildTopCountryRows,
  buildTopDeviceRows,
  buildTopDomainRows,
  buildTopNodeRows,
  type TopBreakdownRow,
} from "./top-breakdown.tsx";
import type { FlowFilter, ObserveDrilldown, TrafficWindow } from "./types.ts";
import { cardTitle } from "./ui.ts";
import { overviewObserveHref } from "./url-state.ts";

type ObserveStatsResponse = components["schemas"]["ObserveStatsResponse"];

export type TopCategory = "devices" | "domains" | "countries" | "nodes";

const TOP_LIMIT = 5;

const CATEGORIES: readonly {
  key: TopCategory;
  label: string;
  emptyLabel: string;
  icon: Icon;
}[] = [
  { key: "devices", label: "Devices", emptyLabel: "device", icon: TOP_CATEGORY_ICONS.devices },
  { key: "domains", label: "Domains", emptyLabel: "domain", icon: TOP_CATEGORY_ICONS.domains },
  { key: "countries", label: "Countries", emptyLabel: "country", icon: TOP_CATEGORY_ICONS.countries },
  { key: "nodes", label: "Nodes", emptyLabel: "proxy node", icon: TOP_CATEGORY_ICONS.nodes },
];

export default function OverviewTop({
  scope,
  deviceMac,
  window,
  stats,
  statsLoading = false,
  category,
  onCategoryChange,
  onOpenObserve,
  headerPrefix,
  className = "",
}: {
  scope: "device" | "global";
  deviceMac?: string;
  window: TrafficWindow;
  stats: ObserveStatsResponse | null;
  /** True while the parent's shared stats fetch for the active scope/window is still in flight. */
  statsLoading?: boolean;
  category: TopCategory;
  onCategoryChange: (next: TopCategory) => void;
  onOpenObserve?: ObserveDrilldown;
  headerPrefix?: ReactNode;
  className?: string;
}) {
  const scopedMac = scope === "device" && deviceMac ? deviceMac.toLowerCase() : undefined;
  const visibleCategories = useMemo(
    () => (scopedMac ? CATEGORIES.filter(item => item.key !== "devices") : CATEGORIES),
    [scopedMac],
  );

  const effectiveCategory: TopCategory = scopedMac && category === "devices" ? "domains" : category;

  const rowsByCategory = useMemo<Record<TopCategory, TopBreakdownRow[]>>(() => {
    if (!stats) return { devices: [], domains: [], countries: [], nodes: [] };
    const macScope: Partial<FlowFilter> | undefined = scopedMac ? { device_ids: [scopedMac] } : undefined;
    const nodeGeoByNameOrId = new Map<string, components["schemas"]["NodeGeo"]>();
    for (const loc of stats.node_locations ?? []) {
      nodeGeoByNameOrId.set(loc.node_id, loc);
      nodeGeoByNameOrId.set(loc.node_name, loc);
    }

    return {
      devices: buildTopDeviceRows(stats.top_devices ?? [], { limit: TOP_LIMIT, href: "#observe/topology" }),
      domains: buildTopDomainRows(stats.top_domains ?? [], {
        limit: TOP_LIMIT,
        filterPrefix: macScope,
        href: "#observe/topology",
      }),
      countries: buildTopCountryRows(stats.geo ?? [], {
        limit: TOP_LIMIT,
        filterPrefix: macScope,
        href: "#observe/topology",
      }),
      nodes: buildTopNodeRows(stats.top_nodes ?? [], {
        limit: TOP_LIMIT,
        nodeGeoByNameOrId,
        filterPrefix: macScope,
        href: "#observe/topology",
      }),
    };
  }, [stats, scopedMac]);

  const activeCategory =
    visibleCategories.find(item => item.key === effectiveCategory) ?? visibleCategories[0]!;
  const rows = rowsByCategory[activeCategory.key];

  return (
    <LayerCard
      render={<section aria-labelledby="overview-top-title" />}
      className={`overview-top-card flex h-full min-w-0 flex-col ${className}`}
    >
      <LayerCard.Secondary className="flex-wrap justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          {headerPrefix}
          <h3 id="overview-top-title" className={cardTitle}>
            Top Traffic
          </h3>
        </div>
        <a
          href={overviewObserveHref("traffic", window, scopedMac)}
          className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-kumo-link no-underline outline-none hover:underline focus-visible:rounded-sm focus-visible:ring-2 focus-visible:ring-kumo-brand"
        >
          Open Observe
          <ArrowRightIcon className="size-3" aria-hidden />
        </a>
      </LayerCard.Secondary>

      <Tabs.Root
        value={activeCategory.key}
        onValueChange={onCategoryChange}
        render={<LayerCard.Primary />}
        className="@container flex flex-1 flex-col gap-3 p-4 md:p-5"
      >
        <Tabs.List
          activateOnFocus
          aria-label="Top traffic categories"
          className="flex flex-wrap items-center gap-0.5 rounded-lg bg-kumo-recessed p-1 ring ring-kumo-hairline sm:flex-nowrap"
        >
          {visibleCategories.map(({ key, label, icon: Icon }) => {
            const count = rowsByCategory[key].length;
            const selected = activeCategory.key === key;
            return (
              <Tabs.Tab
                key={key}
                value={key}
                className={`flex min-w-0 flex-1 cursor-pointer items-center justify-center gap-1 whitespace-nowrap rounded-md px-1.5 py-1.5 text-[11px] font-medium transition-colors duration-150 outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                  selected
                    ? "bg-kumo-control text-kumo-default shadow-xs ring ring-kumo-line"
                    : "text-kumo-subtle hover:text-kumo-default"
                }`}
              >
                <Icon className="hidden size-3 shrink-0 @[28rem]:inline-block" aria-hidden />
                <span>{label}</span>
                {count > 0 && (
                  <span className="shrink-0 text-[10px] text-kumo-subtle tabular-nums">{count}</span>
                )}
              </Tabs.Tab>
            );
          })}
        </Tabs.List>

        {stats?.window_bytes_incomplete && (
          <p className="text-xs text-kumo-subtle" role="status">Traffic rankings may be incomplete because some flows or byte samples were discarded.</p>
        )}
        <Tabs.Panel key={activeCategory.key} value={activeCategory.key} className="ui-panel-enter min-w-0">
          {!stats ? (
            statsLoading ? (
              <div role="status">
                <span className="sr-only">Loading top traffic…</span>
                <SkeletonRows rows={5} />
              </div>
            ) : (
              <p className="py-5 text-center text-xs text-kumo-subtle" role="status">
                Top traffic is unavailable.
              </p>
            )
          ) : (
            <TopBreakdownContent
              rows={rows}
              resetKey={`${activeCategory.key}:${scope}:${window}`}
              emptyText={`No ${activeCategory.emptyLabel} traffic recorded in the ${window} window.`}
              onSelectRow={
                onOpenObserve
                  ? row => {
                      onOpenObserve("topology", row.filterPatch, window);
                    }
                  : undefined
              }
            />
          )}
        </Tabs.Panel>
      </Tabs.Root>
    </LayerCard>
  );
}
