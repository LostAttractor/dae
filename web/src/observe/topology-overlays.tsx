import { Badge } from "@cloudflare/kumo/components/badge";
import { CopyIcon, EyeIcon, FunnelIcon, ProhibitIcon } from "@phosphor-icons/react";
import { bytes, rate } from "../traffic-data.ts";
import { floating } from "../ui.ts";
import { routeNames, type CardRoutes } from "./topology-card-routes.ts";
import type { LayoutEdge, LayoutNode, LayoutTrunk, TopologyLayout } from "./topology-layout.ts";
import type { ThemePalette } from "./topology-palette.ts";
import type { PulseDescriptor } from "./topology-pulses.ts";

export interface ContextMenuState {
  x: number;
  y: number;
  returnFocus?: HTMLElement | SVGElement;
  target:
    | { kind: "node"; item: LayoutNode }
    | { kind: "edge"; item: LayoutEdge }
    | { kind: "trunk"; item: LayoutTrunk };
}

export function TopologyContextMenu({
  menu,
  viewport,
  onClose,
  onInspect,
  onInclude,
  onExclude,
  onCopy,
}: {
  menu: ContextMenuState;
  viewport: { width: number; height: number };
  onClose: () => void;
  onInspect: () => void;
  onInclude?: () => void;
  onExclude?: () => void;
  onCopy: () => void;
}) {
  const title =
    menu.target.kind === "node"
      ? menu.target.item.displayLabel
      : menu.target.kind === "edge"
        ? `${menu.target.item.sourceNode.displayLabel} → ${menu.target.item.targetNode.displayLabel}`
        : `${menu.target.item.sourceLabel} → ${menu.target.item.targetLabel}`;

  const itemCls =
    "flex w-full cursor-pointer items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-xs text-kumo-default transition-colors hover:bg-kumo-tint outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand";

  return (
    <div
      role="menu"
      data-topology-context-menu="true"
      aria-label={`Actions for ${title}`}
      style={{
        transform: `translate(clamp(8px, ${menu.x}px, calc(${viewport.width - 8}px - 100%)), clamp(8px, ${menu.y}px, calc(${viewport.height - 8}px - 100%)))`,
      }}
      onContextMenu={e => {
        e.preventDefault();
        onClose();
      }}
      onKeyDown={e => {
        if (e.key !== "Escape") return;
        e.preventDefault();
        e.stopPropagation();
        onClose();
      }}
      className={`pointer-events-auto absolute top-0 left-0 z-50 box-border max-h-[calc(100%-16px)] w-52 max-w-[calc(100%-16px)] overflow-auto overscroll-contain p-1 text-xs text-kumo-default ${floating}`}
    >
      <div className="truncate border-b border-kumo-hairline px-2.5 py-1.5 font-mono text-[11px] font-semibold text-kumo-subtle">
        {title}
      </div>
      <div className="grid gap-0.5 pt-1">
        <button type="button" role="menuitem" data-context-action="inspect" onClick={onInspect} className={itemCls}>
          <EyeIcon size={13} className="shrink-0 text-kumo-subtle" aria-hidden />
          <span className="truncate">Inspect traffic</span>
        </button>
        {onInclude && (
          <button type="button" role="menuitem" data-context-action="include" onClick={onInclude} className={itemCls}>
            <FunnelIcon size={13} className="shrink-0 text-kumo-info" aria-hidden />
            <span className="truncate">Filter (Include)</span>
          </button>
        )}
        {onExclude && (
          <button
            type="button"
            role="menuitem"
            data-context-action="exclude"
            onClick={onExclude}
            className="flex w-full cursor-pointer items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-xs text-kumo-danger transition-colors outline-none hover:bg-kumo-danger/10 focus-visible:ring-2 focus-visible:ring-kumo-brand"
          >
            <ProhibitIcon size={13} className="shrink-0" aria-hidden />
            <span className="truncate">Exclude (NOT)</span>
          </button>
        )}
        <div className="my-0.5 border-t border-kumo-hairline" />
        <button type="button" role="menuitem" data-context-action="copy" onClick={onCopy} className={itemCls}>
          <CopyIcon size={13} className="shrink-0 text-kumo-subtle" aria-hidden />
          <span className="truncate">Copy</span>
        </button>
      </div>
    </div>
  );
}

export function NodeTooltipContent({
  item,
  routes,
  identityColor,
}: {
  item: LayoutNode;
  routes?: CardRoutes;
  identityColor?: string;
}) {
  const { node } = item;
  return (
    <div className="grid max-w-full min-w-0 gap-1.5 overflow-hidden">
      <div className="flex min-w-0 items-start justify-between gap-2">
        <div className="min-w-0 flex-1 overflow-hidden">
          <p className="flex min-w-0 items-center gap-1.5 font-semibold text-kumo-default">
            {identityColor && (
              <span
                aria-hidden
                data-tooltip-endpoint-mark
                data-tooltip-destination-mark={node.column === "destination" ? "" : undefined}
                className="size-2.5 shrink-0 rounded-sm"
                style={{ backgroundColor: identityColor }}
              />
            )}
            <span className="truncate">{item.fullLabel}</span>
          </p>
          {node.sublabel && <p className="truncate text-[11px] text-kumo-subtle">{node.sublabel}</p>}
        </div>
        <Badge variant="secondary" className="shrink-0">
          {node.origin ? `${node.origin} · ${node.kind}` : node.kind}
        </Badge>
      </div>
      {routes && (
        <p className="text-[11px] text-kumo-subtle">
          {routes.incoming ? "Incoming" : "Outgoing"} paths · {routes.styles.map(style => routeNames[style]).join(", ")}
        </p>
      )}
      {(node.direction === "inbound" || node.interface || node.bridge_port || node.egress_interface || item.dnatBadge) && (
        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10.5px] text-kumo-subtle">
          {node.direction === "inbound" && (
            <span className="rounded bg-sky-500/15 px-1.5 py-px font-semibold text-sky-700 dark:text-sky-300">
              INBOUND
            </span>
          )}
          {node.interface && <span>in:{node.interface}</span>}
          {node.bridge_port && (
            <span>
              port:{node.bridge_port}
              {node.bridge_vlan ? `.${node.bridge_vlan}` : ""}
            </span>
          )}
          {node.egress_interface && <span>↗ {node.egress_interface}</span>}
          {item.dnatBadge && (
            <span className="text-sky-700 dark:text-sky-300">DNAT {item.dnatBadge}</span>
          )}
        </div>
      )}
      {node.geo && (node.geo.city || node.geo.country_name || node.geo.as_org) && (
        <p className="min-w-0 truncate text-[11px] text-kumo-subtle">
          {[node.geo.city, node.geo.country_name || node.geo.country_code].filter(Boolean).join(", ")}
          {node.geo.asn ? ` · AS${node.geo.asn}` : ""}
          {node.geo.as_org ? ` ${node.geo.as_org}` : ""}
        </p>
      )}
      {item.foldedSubdomains && item.foldedSubdomains.length >= 2 && (
        <div className="min-w-0 overflow-hidden border-t border-kumo-hairline pt-1.5">
          <p className="truncate text-[10.5px] font-medium text-kumo-subtle">
            Grouped subdomains ({item.foldedSubdomains.length})
          </p>
          <div className="mt-1 grid gap-0.5">
            {item.foldedSubdomains.slice(0, 5).map(sub => (
              <div key={sub.id} className="flex min-w-0 items-center justify-between gap-2 text-[10.5px] tabular-nums">
                <span className="min-w-0 flex-1 truncate font-mono text-kumo-default">{sub.label}</span>
                <span className="shrink-0 font-mono text-kumo-subtle">
                  {sub.rateBps > 0 ? rate(sub.rateBps) : bytes(sub.bytes)}
                </span>
              </div>
            ))}
            {item.foldedSubdomains.length > 5 && (
              <p className="truncate text-[10px] text-kumo-subtle">
                +{item.foldedSubdomains.length - 5} more subdomains · Click badge to unfold
              </p>
            )}
          </div>
        </div>
      )}
      {node.ports && node.ports.length > 0 && (
        <div className="flex min-w-0 flex-wrap gap-1 overflow-hidden border-t border-kumo-hairline pt-1.5">
          {node.ports.slice(0, 4).map(p => (
            <span
              key={`${p.protocol}:${p.port}:${p.l7 || ""}`}
              className="max-w-full truncate rounded bg-kumo-recessed px-1.5 py-0.5 font-mono text-[10px] text-kumo-default ring-1 ring-kumo-hairline"
            >
              {p.port} {p.protocol.toUpperCase()}
              {p.l7 ? ` · ${p.l7.toUpperCase()}` : ""} ({p.flows})
            </span>
          ))}
        </div>
      )}
      <dl className="grid min-w-0 grid-cols-2 gap-x-2.5 gap-y-1 overflow-hidden border-t border-kumo-hairline pt-1.5 tabular-nums">
        <div className="min-w-0 overflow-hidden">
          <dt className="truncate text-[10.5px] text-kumo-subtle">Active / Total</dt>
          <dd className="truncate font-medium">
            {node.active_flows.toLocaleString()} / {node.total_flows.toLocaleString()}
          </dd>
        </div>
        <div className="min-w-0 overflow-hidden">
          <dt className="truncate text-[10.5px] text-kumo-subtle">Rate ↑ / ↓</dt>
          <dd className="truncate font-medium">
            {rate(node.upload_rate_bps)} / {rate(node.download_rate_bps)}
          </dd>
        </div>
        <div className="min-w-0 overflow-hidden">
          <dt className="truncate text-[10.5px] text-kumo-subtle">Lifetime bytes ↑ / ↓</dt>
          <dd className="truncate font-medium">
            {bytes(node.upload_bytes)} / {bytes(node.download_bytes)}
          </dd>
        </div>
        <div className="min-w-0 overflow-hidden">
          <dt className="truncate text-[10.5px] text-kumo-subtle">Drops / MITM</dt>
          <dd className="truncate font-medium">
            {(node.blocked_flows ?? 0).toLocaleString()} / {(node.mitm_flows ?? 0).toLocaleString()}
          </dd>
        </div>
      </dl>
      <p className="truncate text-[10.5px] text-kumo-subtle">
        {node.kind === "collapsed"
          ? `Click to expand ${node.collapsed_count ?? ""} hidden nodes`
          : node.id.startsWith("in:ipgroup:") || node.id.startsWith("dst:ipgroup:")
            ? `Grouped ${node.collapsed_count ?? ""} long-tail IPs · Click to select · Double-click to inspect`
            : "Click to select · Double-click to inspect · Right-click for menu"}
      </p>
    </div>
  );
}

export function EdgeTooltipContent({ item }: { item: LayoutEdge }) {
  const { edge, sourceNode, targetNode, rules, policyLabels, ports } = item;
  const shownRules = rules?.length ? rules : policyLabels;
  const shownPorts = ports?.length ? ports : edge.ports;
  return (
    <div className="grid max-w-full min-w-0 gap-1.5 overflow-hidden">
      <div className="min-w-0 overflow-hidden">
        <p className="truncate font-semibold text-kumo-default">
          {sourceNode.displayLabel} → {targetNode.displayLabel}
        </p>
        <div className="mt-1 flex min-w-0 flex-wrap gap-1 overflow-hidden">
          {edge.verdict && (
            <Badge
              variant={
                edge.verdict === "block"
                  ? "error"
                  : edge.verdict === "direct"
                    ? "success"
                    : edge.verdict === "mitm"
                      ? "purple"
                      : "info"
              }
            >
              {edge.verdict}
            </Badge>
          )}
          {edge.datapath && <Badge variant="secondary">{edge.datapath}</Badge>}
        </div>
      </div>

      {shownPorts && shownPorts.length > 0 && (
        <div className="min-w-0 overflow-hidden border-t border-kumo-hairline pt-1.5">
          <p className="truncate text-[10.5px] font-medium text-kumo-subtle">Ports accessed on this edge</p>
          <div className="mt-1 flex min-w-0 flex-wrap gap-1 overflow-hidden">
            {shownPorts.slice(0, 4).map(p => (
              <span
                key={`${p.protocol}:${p.port}:${p.l7 || ""}`}
                className="max-w-full truncate rounded bg-kumo-recessed px-1.5 py-0.5 font-mono text-[10px] text-kumo-default ring-1 ring-kumo-hairline"
              >
                {p.port} {p.protocol.toUpperCase()}
                {p.l7 ? ` · ${p.l7.toUpperCase()}` : ""} ({p.flows})
              </span>
            ))}
          </div>
        </div>
      )}

      {shownRules && shownRules.length > 0 && (
        <div className="min-w-0 overflow-hidden border-t border-kumo-hairline pt-1.5">
          <p className="truncate text-[10.5px] font-medium text-kumo-subtle">Matched routing rules</p>
          <div className="mt-1 flex max-w-full min-w-0 flex-col gap-1 overflow-hidden">
            {shownRules.slice(0, 4).map(lbl => (
              <span
                key={lbl}
                className="block max-w-full overflow-hidden rounded bg-kumo-recessed px-1.5 py-0.5 font-mono text-[10px] text-ellipsis whitespace-nowrap text-kumo-default ring-1 ring-kumo-hairline"
              >
                {lbl}
              </span>
            ))}
            {shownRules.length > 4 && (
              <span className="truncate text-[10px] text-kumo-subtle">+{shownRules.length - 4} more</span>
            )}
          </div>
        </div>
      )}

      <dl className="grid min-w-0 grid-cols-2 gap-x-2.5 gap-y-1 overflow-hidden border-t border-kumo-hairline pt-1.5 tabular-nums">
        <div className="min-w-0 overflow-hidden">
          <dt className="truncate text-[10.5px] text-kumo-subtle">Active / Total</dt>
          <dd className="truncate font-medium">
            {edge.active_flows.toLocaleString()} / {edge.total_flows.toLocaleString()}
          </dd>
        </div>
        <div className="min-w-0 overflow-hidden">
          <dt className="truncate text-[10.5px] text-kumo-subtle">Rate ↑ / ↓</dt>
          <dd className="truncate font-medium">
            {rate(edge.upload_rate_bps)} / {rate(edge.download_rate_bps)}
          </dd>
        </div>
        <div className="min-w-0 overflow-hidden">
          <dt className="truncate text-[10.5px] text-kumo-subtle">Lifetime bytes ↑ / ↓</dt>
          <dd className="truncate font-medium">
            {bytes(edge.upload_bytes)} / {bytes(edge.download_bytes)}
          </dd>
        </div>
        {edge.latency_ms !== undefined && (
          <div className="min-w-0 overflow-hidden">
            <dt className="truncate text-[10.5px] text-kumo-subtle">Latency</dt>
            <dd className="truncate font-medium">{edge.latency_ms.toFixed(1)} ms</dd>
          </div>
        )}
      </dl>
      <p className="truncate text-[10.5px] text-kumo-subtle">
        Click to scope log · Double-click to inspect · Right-click for menu
      </p>
    </div>
  );
}

export function TrunkTooltipContent({
  item,
  samples,
  layout,
  palette,
}: {
  palette: ThemePalette;
  item: LayoutTrunk;
  samples: PulseDescriptor[];
  layout: TopologyLayout;
}) {
  return (
    <div className="grid max-w-full min-w-0 gap-1.5 overflow-hidden">
      <div className="min-w-0 overflow-hidden">
        <p className="truncate font-semibold text-kumo-default">
          {item.sourceLabel} → {item.targetLabel}
        </p>
        <div className="mt-1 flex min-w-0 flex-wrap gap-1 overflow-hidden">
          {item.verdict && (
            <Badge
              variant={
                item.verdict === "block"
                  ? "error"
                  : item.verdict === "direct"
                    ? "success"
                    : item.verdict === "mitm"
                      ? "purple"
                      : "info"
              }
            >
              {item.verdict}
            </Badge>
          )}
          {item.datapath && <Badge variant="secondary">{item.datapath}</Badge>}
          <Badge variant="outline">{item.memberEdgeIds.length} links</Badge>
        </div>
      </div>

      {samples.length > 0 && (
        <div className="min-w-0 border-t border-kumo-hairline pt-1.5">
          <p className="text-[10.5px] font-medium text-kumo-subtle">Top destinations by rate</p>
          {samples.map(sample => (
            <div
              key={sample.key}
              data-sample-destination={sample.destinationId}
              data-direction={sample.reverse ? "download" : "upload"}
              className="flex min-w-0 items-center gap-1.5 text-[11px]"
            >
              <svg aria-hidden width="12" height="10" className="shrink-0" viewBox="-6 -5 12 10">
                <circle r={3.4} fill={sample.color} stroke={palette.dotFill} strokeWidth={1} />
              </svg>
              <span className="min-w-0 flex-1 truncate">{layout.nodeById.get(sample.destinationId!)?.fullLabel}</span>
              <span className="shrink-0 text-kumo-subtle tabular-nums">
                <span className="sr-only">{sample.reverse ? "Download " : "Upload "}</span>
                <span aria-hidden>{sample.reverse ? "↓" : "↑"}</span> {rate(sample.rateBps)}
              </span>
            </div>
          ))}
        </div>
      )}

      {item.ports && item.ports.length > 0 && (
        <div className="min-w-0 overflow-hidden border-t border-kumo-hairline pt-1.5">
          <p className="truncate text-[10.5px] font-medium text-kumo-subtle">Top ports across trunk</p>
          <div className="mt-1 flex min-w-0 flex-wrap gap-1 overflow-hidden">
            {item.ports.slice(0, 4).map(p => (
              <span
                key={`${p.protocol}:${p.port}:${p.l7 || ""}`}
                className="max-w-full truncate rounded bg-kumo-recessed px-1.5 py-0.5 font-mono text-[10px] text-kumo-default ring-1 ring-kumo-hairline"
              >
                {p.port} {p.protocol.toUpperCase()}
                {p.l7 ? ` · ${p.l7.toUpperCase()}` : ""} ({p.flows})
              </span>
            ))}
          </div>
        </div>
      )}

      {item.rules && item.rules.length > 0 && (
        <div className="min-w-0 overflow-hidden border-t border-kumo-hairline pt-1.5">
          <p className="truncate text-[10.5px] font-medium text-kumo-subtle">Matched routing rules</p>
          <div className="mt-1 flex max-w-full min-w-0 flex-col gap-1 overflow-hidden">
            {item.rules.slice(0, 4).map(lbl => (
              <span
                key={lbl}
                className="block max-w-full overflow-hidden rounded bg-kumo-recessed px-1.5 py-0.5 font-mono text-[10px] text-ellipsis whitespace-nowrap text-kumo-default ring-1 ring-kumo-hairline"
              >
                {lbl}
              </span>
            ))}
            {item.rules.length > 4 && (
              <span className="truncate text-[10px] text-kumo-subtle">+{item.rules.length - 4} more</span>
            )}
          </div>
        </div>
      )}

      <dl className="grid min-w-0 grid-cols-2 gap-x-2.5 gap-y-1 overflow-hidden border-t border-kumo-hairline pt-1.5 tabular-nums">
        <div className="min-w-0 overflow-hidden">
          <dt className="truncate text-[10.5px] text-kumo-subtle">Active / Total</dt>
          <dd className="truncate font-medium">
            {item.activeFlows.toLocaleString()} / {item.totalFlows.toLocaleString()}
          </dd>
        </div>
        <div className="min-w-0 overflow-hidden">
          <dt className="truncate text-[10.5px] text-kumo-subtle">Rate ↑ / ↓</dt>
          <dd className="truncate font-medium">
            {rate(item.uploadRateBps)} / {rate(item.downloadRateBps)}
          </dd>
        </div>
        <div className="min-w-0 overflow-hidden">
          <dt className="truncate text-[10.5px] text-kumo-subtle">Lifetime bytes ↑ / ↓</dt>
          <dd className="truncate font-medium">
            {bytes(item.uploadBytes)} / {bytes(item.downloadBytes)}
          </dd>
        </div>
      </dl>
      <p className="truncate text-[10.5px] text-kumo-subtle">
        Click to scope log · Double-click to inspect · Right-click for menu
      </p>
    </div>
  );
}
