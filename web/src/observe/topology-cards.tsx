import {
  ArrowDownLeftIcon,
  ArrowsOutSimpleIcon,
  DesktopIcon,
  FunnelSimpleIcon,
  GlobeHemisphereWestIcon,
  HardDrivesIcon,
  LightningIcon,
  ProhibitIcon,
  ShareNetworkIcon,
  ShieldCheckIcon,
  TerminalIcon,
} from "@phosphor-icons/react";
import { memo, type CSSProperties, type KeyboardEvent as ReactKeyboardEvent, type MouseEvent as ReactMouseEvent, type PointerEvent as ReactPointerEvent } from "react";
import { bytes, rate } from "../traffic-data.ts";
import { countryCodeToFlag } from "../ui.ts";
import { routeNames, type CardRoutes } from "./topology-card-routes.ts";
import { groupToFilterPatch, type EdgeVisualStyle, type LayoutGroupFrame, type LayoutNode, type TopologyLayout } from "./topology-layout.ts";
import type { ContextMenuState } from "./topology-overlays.tsx";
import { visualStyleColor, type ThemePalette } from "./topology-palette.ts";
import type { TopologyNode } from "./types.ts";

function FrameHeading({
  group,
  count,
  scale,
  background,
  color,
  draggable,
  palette,
  onToggleExpandBridge,
  onFilterGroup,
}: {
  group: LayoutGroupFrame;
  count: number;
  scale: number;
  background: string;
  color: string;
  draggable?: boolean;
  palette: ThemePalette;
  onToggleExpandBridge?: (ifaceName: string) => void;
  onFilterGroup?: (group: LayoutGroupFrame) => void;
}) {
  const nested = group.kind === "geo_subframe" || group.kind === "bridge_port_subframe";
  // Restrained structural hierarchy: band headers (`11px`) and nested shelf/port headers (`10.5px`)
  // stay cleanly subordinate to service card titles (`13px` / `14.5px` in overview), while gently
  // scaling at extreme zoom-out (`scale < 0.68`) so screen text remains >= 7px readable.
  const clampedScale = Math.max(0.35, Math.min(scale, 1));
  const fontSize = nested
    ? Math.min(15.5, Math.max(10.5, 7.4 / clampedScale))
    : Math.min(16.5, Math.max(11, 7.8 / clampedScale));
  const insetX = nested ? 7 : 10;
  const flag = group.geoCode ? countryCodeToFlag(group.geoCode) : "";
  const label = flag ? `${flag} ${group.label}` : group.label;
  const countLabel = group.hiddenCount
    ? count > 0
      ? `${count} shown (+${group.hiddenCount} more)`
      : `+${group.hiddenCount} more`
    : String(count);
  const width = group.width - 2 * insetX;
  const rule = group.dominantRule;
  const showBridgeToggle = Boolean(
    group.kind === "lan" &&
      group.interfaceName &&
      group.bridgeExpanded !== undefined &&
      onToggleExpandBridge,
  );
  const showEgressPill = Boolean(group.kind === "dest_cluster" && group.egressInterface && width > 180);
  const showRule =
    rule &&
    !showBridgeToggle &&
    width > (label.length + countLabel.length + rule.length + (showEgressPill ? group.egressInterface!.length + 3 : 0)) * fontSize * 0.58 + 56;
  const canFilterLabel = onFilterGroup && group.kind !== "dest_cluster" && groupToFilterPatch(group);
  const filterTitle = group.kind === "bridge_port_subframe"
    ? `Filter by bridge port ${group.bridgePortName}`
    : `Filter by interface ${group.interfaceName}`;

  return (
    <foreignObject x={insetX} y={0} width={width} height={nested ? 20 : 30} className="pointer-events-none">
      <div
        className={`flex h-full items-center justify-between gap-2 leading-none whitespace-nowrap ${nested ? "font-medium" : "font-medium tracking-[0.01em]"}`}
        style={{ fontSize }}
      >
        {canFilterLabel ? (
          <button
            type="button"
            data-zone-filter-action={group.id}
            title={filterTitle}
            onPointerDown={e => e.stopPropagation()}
            onClick={e => {
              e.stopPropagation();
              onFilterGroup?.(group);
            }}
            className={`pointer-events-auto inline-flex min-w-0 cursor-pointer items-center gap-1 rounded-full transition-opacity hover:opacity-90 ${nested ? "px-1.5 py-px" : "px-2 py-0.5"}`}
            style={{ backgroundColor: background, color }}
          >
            {draggable && (
              <span aria-hidden className="shrink-0 opacity-65">
                ⠿
              </span>
            )}
            <span className="truncate">{label}</span>
            <span className="shrink-0 tabular-nums opacity-85">· {countLabel}</span>
          </button>
        ) : (
          <span
            className={`inline-flex min-w-0 items-center gap-1 rounded-full ${nested ? "px-1.5 py-px" : "px-2 py-0.5"}`}
            style={{ backgroundColor: background, color }}
          >
            {draggable && (
              <span aria-hidden className="shrink-0 opacity-65">
                ⠿
              </span>
            )}
            <span className="truncate">{label}</span>
            <span className="shrink-0 tabular-nums opacity-85">· {countLabel}</span>
          </span>
        )}
        <div className="flex shrink-0 items-center gap-1">
          {showBridgeToggle && (
            <button
              type="button"
              data-bridge-toggle={group.interfaceName}
              aria-expanded={Boolean(group.bridgeExpanded)}
              title={
                group.bridgeExpanded
                  ? `Collapse ${group.interfaceName} bridge ports`
                  : `Expand ${group.interfaceName} into ${group.bridgePortCount} bridge ports`
              }
              onPointerDown={e => e.stopPropagation()}
              onClick={e => {
                e.stopPropagation();
                onToggleExpandBridge?.(group.interfaceName!);
              }}
              className="pointer-events-auto inline-flex shrink-0 cursor-pointer items-center gap-0.5 rounded-full border border-emerald-500/35 bg-kumo-base/90 px-1.5 py-0.5 font-mono text-[0.86em] font-semibold leading-none text-emerald-700 transition-colors hover:bg-emerald-500/15 dark:border-emerald-400/40 dark:text-emerald-200 dark:hover:bg-emerald-400/20"
            >
              {group.bridgePortCount} {group.bridgePortCount === 1 ? "port" : "ports"} {group.bridgeExpanded ? "▾" : "▸"}
            </button>
          )}
          {showEgressPill && (
            <button
              type="button"
              data-egress-filter={group.egressInterface}
              title={`Filter by egress interface ${group.egressInterface}`}
              onPointerDown={e => e.stopPropagation()}
              onClick={e => {
                e.stopPropagation();
                onFilterGroup?.(group);
              }}
              className="pointer-events-auto inline-flex max-w-[120px] shrink-0 cursor-pointer items-center gap-0.5 truncate rounded-full border px-1.5 py-px font-mono text-[0.88em] transition-opacity hover:opacity-90"
              style={{ backgroundColor: palette.pillBg, color: palette.pillText, borderColor: palette.pillBorder }}
            >
              ↗ {group.egressInterface}
            </button>
          )}
          {showRule && (
            <span
              data-cluster-dominant-rule={group.id}
              className="max-w-[45%] shrink-0 truncate rounded-full border px-1.5 py-px font-mono text-[0.9em]"
              style={{ backgroundColor: palette.pillBg, color: palette.pillText, borderColor: palette.pillBorder }}
            >
              {rule}
            </span>
          )}
        </div>
      </div>
    </foreignObject>
  );
}

export const ZoneGroupFrameSvg = memo(function ZoneGroupFrameSvg({
  group,
  scale,
  layout,
  palette,
  dimmed,
  isDragging,
  disableMotion,
  onPointerDown,
  onToggleExpandSite,
  onToggleExpandBridge,
  onFilterGroup,
}: {
  group: LayoutGroupFrame;
  scale: number;
  layout: TopologyLayout;
  palette: ThemePalette;
  dimmed: boolean;
  isDragging: boolean;
  disableMotion: boolean;
  onPointerDown?: (group: LayoutGroupFrame, event: ReactPointerEvent<SVGElement>) => void;
  onToggleExpandSite?: (site: string) => void;
  onToggleExpandBridge?: (ifaceName: string) => void;
  onFilterGroup?: (group: LayoutGroupFrame) => void;
}) {
  const count = group.nodeIds.filter(id => layout.nodeById.get(id)?.node.kind !== "collapsed").length;
  if (group.kind === "bridge_port_subframe") {
    const subFill = palette.isDark ? "rgba(16, 185, 129, 0.045)" : "rgba(16, 185, 129, 0.032)";
    const subStroke = palette.isDark ? "rgba(52, 211, 153, 0.36)" : "rgba(16, 185, 129, 0.38)";
    const subPillBg = palette.isDark ? "rgba(16, 185, 129, 0.18)" : "rgba(16, 185, 129, 0.12)";
    const subText = palette.isDark ? "#6ee7b7" : "#047857";
    return (
      <g
        data-zone-frame="bridge_port_subframe"
        data-zone-frame-id={group.id}
        data-parent-group-id={group.parentGroupId}
        data-bridge-port={group.bridgePortName}
        style={{
          transform: `translate3d(${group.x}px, ${group.y}px, 0)`,
          opacity: dimmed ? 0.1 : 1,
        }}
        className={`pointer-events-none ${disableMotion ? "" : "hubble-highlight-fade"}`}
      >
        <rect
          x={0}
          y={0}
          width={group.width}
          height={group.height}
          rx={8}
          fill={subFill}
          stroke={subStroke}
          strokeWidth={0.95}
          vectorEffect="non-scaling-stroke"
          strokeDasharray="3 3"
        />
        <FrameHeading
          group={group}
          count={count}
          scale={scale}
          background={subPillBg}
          color={subText}
          palette={palette}
          onFilterGroup={onFilterGroup}
        />
      </g>
    );
  }
  if (group.kind === "site_subframe") {
    const subFill = palette.isDark ? "rgba(56, 189, 248, 0.045)" : "rgba(14, 165, 233, 0.035)";
    const subStroke = palette.isDark ? "rgba(56, 189, 248, 0.42)" : "rgba(2, 132, 199, 0.38)";
    const subPillBg = palette.isDark ? "rgba(56, 189, 248, 0.16)" : "rgba(14, 165, 233, 0.12)";
    const subText = palette.isDark ? "#bae6fd" : "#0369a1";
    const siteName = group.siteName ?? group.label;
    return (
      <g
        data-zone-frame="site_subframe"
        data-zone-frame-id={group.id}
        data-parent-group-id={group.parentGroupId}
        data-site-subframe={siteName}
        style={{
          transform: `translate3d(${group.x}px, ${group.y}px, 0)`,
          opacity: dimmed ? 0.1 : 1,
        }}
        className={`pointer-events-none ${disableMotion ? "" : "hubble-highlight-fade"}`}
      >
        <rect
          x={0}
          y={0}
          width={group.width}
          height={group.height}
          rx={8}
          fill={subFill}
          stroke={subStroke}
          strokeWidth={1.05}
          vectorEffect="non-scaling-stroke"
          strokeDasharray="4 3"
        />
        <foreignObject
          x={8}
          y={3}
          width={Math.max(120, group.width - 16)}
          height={24}
          className="overflow-visible"
        >
          <div className="flex h-full items-center justify-between gap-2 text-[10.5px] leading-tight font-medium">
            <span
              className="inline-flex max-w-[70%] items-center gap-1 truncate rounded-full px-2 py-0.5"
              style={{ backgroundColor: subPillBg, color: subText }}
            >
              <span className="truncate">{group.label}</span>
              <span className="shrink-0 tabular-nums opacity-85">· {count}</span>
            </span>
            {onToggleExpandSite && (
              <button
                type="button"
                data-card-action="collapse-site"
                data-folded-site={siteName}
                aria-label={`Collapse ${siteName} subdomains`}
                title={`Fold ${count} subdomains back into ${siteName}`}
                onPointerDown={e => e.stopPropagation()}
                onClick={e => {
                  e.stopPropagation();
                  onToggleExpandSite(siteName);
                }}
                className="pointer-events-auto inline-flex shrink-0 cursor-pointer items-center gap-0.5 rounded-full border border-sky-500/35 bg-kumo-base/90 px-2 py-0.5 font-mono text-[9.5px] font-semibold leading-none text-sky-700 transition-colors hover:bg-sky-500/15 dark:border-sky-400/40 dark:text-sky-200 dark:hover:bg-sky-400/20"
              >
                Collapse ▴
              </button>
            )}
          </div>
        </foreignObject>
      </g>
    );
  }
  if (group.kind === "geo_subframe") {
    const isPrivate = group.geoCode === "PRIVATE";
    const subFill = isPrivate
      ? palette.isDark
        ? "rgba(16, 185, 129, 0.032)"
        : "rgba(16, 185, 129, 0.025)"
      : palette.isDark
        ? "rgba(148, 163, 184, 0.032)"
        : "rgba(15, 23, 42, 0.022)";
    const subStroke = isPrivate
      ? palette.isDark
        ? "rgba(52, 211, 153, 0.28)"
        : "rgba(16, 185, 129, 0.3)"
      : palette.isDark
        ? "rgba(148, 163, 184, 0.24)"
        : "rgba(100, 116, 139, 0.24)";
    const subPillBg = isPrivate
      ? palette.isDark
        ? "rgba(16, 185, 129, 0.14)"
        : "rgba(16, 185, 129, 0.1)"
      : palette.isDark
        ? "rgba(148, 163, 184, 0.14)"
        : "rgba(100, 116, 139, 0.1)";
    const subText = isPrivate
      ? palette.isDark
        ? "#6ee7b7"
        : "#047857"
      : palette.isDark
        ? "#cbd5e1"
        : "#475569";
    return (
      <g
        data-zone-frame="geo_subframe"
        data-zone-frame-id={group.id}
        data-parent-group-id={group.parentGroupId}
        data-geo-zone={group.geoCode}
        style={{
          transform: `translate3d(${group.x}px, ${group.y}px, 0)`,
          opacity: dimmed ? 0.1 : 1,
        }}
        className={`pointer-events-none ${disableMotion ? "" : "hubble-highlight-fade"}`}
      >
        <rect
          x={0}
          y={0}
          width={group.width}
          height={group.height}
          rx={8}
          fill={subFill}
          stroke={subStroke}
          strokeWidth={0.85}
          vectorEffect="non-scaling-stroke"
          strokeDasharray="2 3"
        />
        <FrameHeading
          group={group}
          count={count}
          scale={scale}
          background={subPillBg}
          color={subText}
          palette={palette}
        />
      </g>
    );
  }

  const style =
    group.kind === "dest_cluster" || group.kind === "dest_geo"
      ? group.geoCode === "PRIVATE"
        ? palette.zoneStyles.lan
        : palette.clusterStyles[group.semantic ?? "proxy"]
      : palette.zoneStyles[group.kind];

  const hasDrag = Boolean(onPointerDown);
  const dragHandlers = hasDrag
    ? {
        "data-zone-drag-handle": group.id,
        onPointerDown: (e: ReactPointerEvent<SVGRectElement>) => onPointerDown?.(group, e),
      }
    : {};

  return (
    <g
      data-zone-frame={group.kind}
      data-zone-frame-id={group.id}
      data-cluster-hub={group.hubId}
      data-geo-zone={group.geoCode}
      data-interface={group.interfaceName}
      data-bridge-expanded={group.isBridge ? String(Boolean(group.bridgeExpanded)) : undefined}
      style={{
        transform: `translate3d(${group.x}px, ${group.y}px, 0)`,
        opacity: dimmed ? 0.14 : 1,
      }}
      className={`group/zone ${disableMotion ? "" : "hubble-highlight-fade"}`}
    >
      <rect
        x={0}
        y={0}
        width={group.width}
        height={group.height}
        rx={12}
        fill={style.fill}
        stroke={style.stroke}
        strokeWidth={isDragging ? 2 : 1.3}
        vectorEffect="non-scaling-stroke"
        strokeDasharray="6 4"
        {...dragHandlers}
        className={hasDrag ? `pointer-events-auto ${isDragging ? "cursor-grabbing" : "cursor-grab"}` : undefined}
      />
      {hasDrag && (
        <rect
          x={0}
          y={0}
          width={group.width}
          height={28}
          rx={12}
          fill="transparent"
          {...dragHandlers}
          className={isDragging ? "pointer-events-auto cursor-grabbing" : "pointer-events-auto cursor-grab"}
        >
          <title>Drag to move {group.label} group</title>
        </rect>
      )}
      <FrameHeading
        group={group}
        count={count}
        scale={scale}
        background={style.pillBg}
        color={style.pillText}
        draggable={hasDrag}
        palette={palette}
        onToggleExpandBridge={onToggleExpandBridge}
        onFilterGroup={onFilterGroup}
      />
    </g>
  );
});

export interface HubbleServiceCardProps {
  item: LayoutNode;
  routes?: CardRoutes;
  identityColor?: string;
  themeColor?: string;
  isHighWeight?: boolean;
  palette: ThemePalette;
  isHighlighted: boolean;
  isHovered: boolean;
  tooltipId?: string;
  isSelected: boolean;
  isDragging: boolean;
  disableMotion: boolean;
  canvasFace?: boolean;
  onPointerDown: (item: LayoutNode, event: ReactPointerEvent<HTMLDivElement>) => void;
  onDoubleClick: (item: LayoutNode, event: ReactMouseEvent<HTMLDivElement>) => void;
  onPointerEnter: (nodeId: string, event: ReactPointerEvent<HTMLDivElement>) => void;
  onPointerLeave: (event: ReactPointerEvent<HTMLDivElement>) => void;
  onContextMenu: (item: LayoutNode, event: ReactMouseEvent<HTMLDivElement>) => void;
  onKeyDown: (event: ReactKeyboardEvent, target: ContextMenuState["target"]) => void;
  onActivate: (node: TopologyNode) => void;
  onExclude?: (item: LayoutNode) => void;
  onToggleExpandSite?: (site: string) => void;
}

function isMitmGatewayOrLocalNode(node: TopologyNode): boolean {
  return (
    node.column === "mitm" ||
    node.kind === "mitm" ||
    node.id === "mitm:gateway" ||
    node.id === "out:mitm:local"
  );
}

function isUserspaceDirectNode(node: TopologyNode): boolean {
  if (node.id === "out:direct:userspace") return true;
  if (node.kind !== "direct") return false;
  return (
    Boolean(node.sublabel?.toLowerCase().includes("userspace")) ||
    node.label.toLowerCase().includes("userspace")
  );
}

const destinationRouteIcons = {
  proxy: GlobeHemisphereWestIcon,
  kernel_direct: LightningIcon,
  userspace_direct: ShareNetworkIcon,
  mitm: ShieldCheckIcon,
  block: ProhibitIcon,
  mixed: ArrowsOutSimpleIcon,
} satisfies Record<EdgeVisualStyle, typeof GlobeHemisphereWestIcon>;

function renderCardIcon(node: TopologyNode, route?: EdgeVisualStyle, identityColor?: string, accentColor?: string) {
  const cls = "shrink-0";
  if (node.kind === "inbound") {
    const isInboundIpGroup = node.id.startsWith("in:ipgroup:");
    return (
      <span
        style={accentColor ? { backgroundColor: accentColor, color: "var(--color-kumo-base)" } : undefined}
        className="flex size-5 shrink-0 items-center justify-center rounded-md bg-sky-500/16 text-sky-600 ring-1 ring-inset ring-sky-500/35 dark:text-sky-300"
      >
        {isInboundIpGroup ? (
          <GlobeHemisphereWestIcon size={12} weight="bold" className={cls} aria-hidden />
        ) : (
          <ArrowDownLeftIcon size={12} weight="bold" className={cls} aria-hidden />
        )}
      </span>
    );
  }
  const pillColor = identityColor ?? accentColor;
  if (node.column === "destination" || (pillColor && node.column === "source")) {
    const Icon =
      node.column === "source"
        ? node.kind === "process" || node.origin === "local" || node.origin === "daemon"
          ? TerminalIcon
          : DesktopIcon
        : route
          ? destinationRouteIcons[route]
          : GlobeHemisphereWestIcon;
    return (
      <span
        aria-hidden
        data-endpoint-mark={identityColor ? "" : undefined}
        data-destination-mark={identityColor && node.column === "destination" ? "" : undefined}
        style={pillColor ? { backgroundColor: pillColor, color: "var(--color-kumo-base)" } : undefined}
        className={`flex size-5 shrink-0 items-center justify-center rounded-md ${
          route
            ? "bg-[color-mix(in_srgb,var(--node-route)_24%,var(--color-kumo-base))] text-[color:color-mix(in_srgb,var(--node-route)_55%,var(--text-color-kumo-default))]"
            : "bg-kumo-recessed text-kumo-subtle"
        }`}
      >
        <Icon size={14} weight="bold" />
      </span>
    );
  }
  if (isMitmGatewayOrLocalNode(node)) {
    return (
      <span className="flex size-5 shrink-0 items-center justify-center rounded-md bg-violet-500/18 text-violet-600 ring-1 ring-inset ring-violet-500/35 dark:text-violet-300">
        <ShieldCheckIcon size={12} weight="fill" className={cls} aria-hidden />
      </span>
    );
  }
  if (node.kind === "process" || node.origin === "local" || node.origin === "daemon") {
    return (
      <span className="flex size-5 shrink-0 items-center justify-center rounded-md bg-blue-500/12 text-blue-600 dark:text-blue-400">
        <TerminalIcon size={12} className={cls} aria-hidden />
      </span>
    );
  }
  if (node.column === "source" && (node.origin === "wan" || node.direction === "inbound")) {
    return (
      <span className="flex size-5 shrink-0 items-center justify-center rounded-md bg-sky-500/14 text-sky-600 dark:text-sky-400">
        <GlobeHemisphereWestIcon size={12} className={cls} aria-hidden />
      </span>
    );
  }
  if (node.column === "source") {
    return (
      <span className="flex size-5 shrink-0 items-center justify-center rounded-md bg-emerald-500/12 text-emerald-600 dark:text-emerald-400">
        <DesktopIcon size={12} className={cls} aria-hidden />
      </span>
    );
  }
  if (node.column === "policy" || node.kind === "rule" || node.kind === "policy") {
    return (
      <span className="flex size-5 shrink-0 items-center justify-center rounded-md bg-amber-500/12 text-amber-600 dark:text-amber-400">
        <FunnelSimpleIcon size={12} className={cls} aria-hidden />
      </span>
    );
  }
  if (isUserspaceDirectNode(node)) {
    return (
      <span className="flex size-5 shrink-0 items-center justify-center rounded-md bg-teal-500/14 text-teal-600 ring-1 ring-inset ring-teal-500/30 dark:text-teal-300">
        <ShareNetworkIcon size={12} className={cls} aria-hidden />
      </span>
    );
  }
  if (node.kind === "direct") {
    return (
      <span className="flex size-5 shrink-0 items-center justify-center rounded-md bg-emerald-500/14 text-emerald-600 dark:text-emerald-400">
        <LightningIcon size={12} className={cls} aria-hidden />
      </span>
    );
  }
  if (node.kind === "block" || (node.blocked_flows && node.blocked_flows >= node.total_flows && node.total_flows > 0)) {
    return (
      <span className="flex size-5 shrink-0 items-center justify-center rounded-md bg-red-500/12 text-red-600 dark:text-red-400">
        <ProhibitIcon size={12} className={cls} aria-hidden />
      </span>
    );
  }
  if (node.column === "outbound") {
    return (
      <span className="flex size-5 shrink-0 items-center justify-center rounded-md bg-blue-500/12 text-blue-600 dark:text-blue-400">
        <HardDrivesIcon size={12} className={cls} aria-hidden />
      </span>
    );
  }
  if (node.mitm_flows && node.mitm_flows > 0) {
    return (
      <span className="flex size-5 shrink-0 items-center justify-center rounded-md bg-violet-500/12 text-violet-600 dark:text-violet-400">
        <ShieldCheckIcon size={12} className={cls} aria-hidden />
      </span>
    );
  }
  return (
    <span className="flex size-5 shrink-0 items-center justify-center rounded-md bg-kumo-recessed text-kumo-subtle ring-1 ring-kumo-hairline">
      <GlobeHemisphereWestIcon size={12} className={cls} aria-hidden />
    </span>
  );
}

export const HubbleServiceCard = memo(function HubbleServiceCard({
  item,
  routes,
  identityColor,
  themeColor,
  isHighWeight,
  palette,
  isHighlighted,
  isHovered,
  tooltipId,
  isSelected,
  isDragging,
  disableMotion,
  canvasFace = false,
  onPointerDown,
  onDoubleClick,
  onPointerEnter,
  onPointerLeave,
  onContextMenu,
  onKeyDown,
  onActivate,
  onExclude,
  onToggleExpandSite,
}: HubbleServiceCardProps) {
  const { node } = item;
  const isCollapsed = node.kind === "collapsed";
  const isCooling = Boolean(item.cooling) && !isCollapsed;
  const isMitmGateway = node.column === "mitm" && !isCollapsed;
  const isOutboundHub = node.column === "outbound" && !isCollapsed;
  const totalRate = (node.upload_rate_bps || 0) + (node.download_rate_bps || 0);
  const totalBytes = (node.upload_bytes || 0) + (node.download_bytes || 0);
  const highlightMotion = disableMotion ? "" : "hubble-highlight-fade";

  if (isCollapsed) {
    const collapsedDesc = [
      `Expand hidden ${node.column}s`,
      item.sharedSourceCount ? `Shared by ${item.sharedSourceCount} incoming paths` : "",
    ]
      .filter(Boolean)
      .join(". ");
    return (
      <div
        data-node-id={node.id}
        data-node-column={node.column}
        data-node-kind="collapsed"
        data-dimmed={!isHighlighted ? "true" : undefined}
        role="button"
        tabIndex={0}
        aria-describedby={tooltipId}
        aria-description={collapsedDesc}
        onKeyDown={e => onKeyDown(e, { kind: "node", item })}
        onClick={e => {
          if (e.detail === 0) onActivate(node);
        }}
        style={{
          left: 0,
          top: 0,
          width: item.width,
          height: item.height,
          transform: `translate3d(${item.x}px, ${item.y}px, 0)`,
          contain: "layout style paint",
        }}
        onPointerDown={e => onPointerDown(item, e)}
        onPointerEnter={e => onPointerEnter(node.id, e)}
        onPointerLeave={onPointerLeave}
        className={`${canvasFace ? "z-40" : ""} pointer-events-auto absolute box-border flex cursor-pointer items-center justify-between gap-2.5 overflow-hidden rounded-lg border-[1.5px] border-dashed border-kumo-line bg-kumo-recessed/90 px-3 py-1.5 text-left transition-colors hover:border-kumo-brand hover:bg-kumo-control ${highlightMotion} ${
          isHighlighted ? "opacity-100" : "opacity-[0.12]"
        }`}
      >
        <div className="min-w-0 flex-1">
          <div className="flex min-w-0 items-center gap-1.5">
            <span className="truncate text-[11.5px] font-semibold leading-tight text-kumo-default">
              {item.displayLabel}
            </span>
            {item.sharedSourceCount ? (
              <span className="shrink-0 rounded-full bg-kumo-base/80 px-1.5 py-px font-mono text-[9.5px] font-medium leading-tight text-kumo-default/85 ring-1 ring-kumo-hairline">
                {item.sharedSourceCount} paths
              </span>
            ) : null}
          </div>
          <div className="truncate text-[10px] leading-tight text-kumo-default/80 group-data-[distant]/map:hidden">
            Click to expand more {node.column}s
          </div>
        </div>
        <div className="shrink-0 text-right font-mono text-[10px] font-medium leading-tight text-kumo-default/85 tabular-nums">
          <div className="truncate">{node.active_flows > 0 ? `${node.active_flows.toLocaleString()} live` : `${node.total_flows.toLocaleString()}`}</div>
          <div className="truncate text-sky-700 dark:text-sky-300 group-data-[distant]/map:hidden">
            {totalRate > 0 ? rate(totalRate) : bytes(totalBytes)}
          </div>
        </div>
      </div>
    );
  }

  const visiblePorts = (node.ports ?? []).slice(0, 2);
  const preferRate = totalRate > 0;
  const upload = (preferRate ? node.upload_rate_bps : node.upload_bytes) || 0;
  const download = (preferRate ? node.download_rate_bps : node.download_bytes) || 0;
  const total = upload + download;
  const formatTraffic = preferRate ? rate : bytes;
  const showBoth = visiblePorts.length === 0 && preferRate && upload > 0 && download > 0;
  const downloadLeads = download >= upload;
  const primaryRoute = routes?.styles[0];
  const routeColor = primaryRoute && visualStyleColor(primaryRoute, palette);
  const accentColor = isHighWeight && themeColor ? themeColor : identityColor ?? themeColor;
  const surfaceColor = isHighWeight && themeColor
    ? "var(--node-theme)"
    : identityColor
      ? "var(--node-endpoint)"
      : routeColor ?? (themeColor ? "var(--node-theme)" : undefined);
  const tint = routes?.activity === "transferring" ? 15 : routes?.activity === "connected" ? 10 : isHighWeight ? 11 : 6;
  const routeLabels = routes?.styles.map(style => routeNames[style]).join(", ");
  const routeSummary =
    primaryRoute && routes
      ? routeNames[primaryRoute] + (routes.styles.length > 1 ? ` +${routes.styles.length - 1}` : "")
      : "";

  const coolingBg = palette.isDark ? "#0d1016" : "#f1f5f9";
  const coolingBorder = palette.isDark ? "rgba(148, 163, 184, 0.20)" : "rgba(100, 116, 139, 0.28)";
  const coolingAccent = palette.isDark ? "rgba(148, 163, 184, 0.28)" : "rgba(100, 116, 139, 0.34)";
  const restingOpacityClass = !isHighlighted
    ? "opacity-[0.12]"
    : isCooling
      ? palette.isDark
        ? "opacity-[0.58]"
        : "opacity-[0.62]"
      : "opacity-100";

  const excludeButton = onExclude && (
    <button
      type="button"
      data-card-action="exclude"
      aria-label={`Exclude ${item.displayLabel}`}
      title={`Exclude ${item.displayLabel} from view`}
      onClick={e => {
        e.stopPropagation();
        onExclude(item);
      }}
      className="pointer-events-none absolute right-0 inline-flex size-4.5 cursor-pointer items-center justify-center rounded bg-kumo-recessed text-kumo-subtle opacity-0 ring-1 ring-kumo-hairline transition-opacity hover:text-kumo-danger focus-visible:pointer-events-auto focus-visible:opacity-100 group-hover:pointer-events-auto group-hover:opacity-100"
    >
      <ProhibitIcon size={11} aria-hidden />
    </button>
  );

  return (
    <div
      data-node-id={node.id}
      data-canvas-face={canvasFace || undefined}
      data-node-column={node.column}
      data-node-kind={node.kind}
      data-ip-group={node.id.startsWith("in:ipgroup:") || node.id.startsWith("dst:ipgroup:") ? "true" : undefined}
      data-direction={node.direction}
      data-interface={node.interface}
      data-bridge-port={node.bridge_port}
      data-egress-interface={node.egress_interface}
      data-selected={isSelected ? "true" : undefined}
      data-dimmed={!isHighlighted ? "true" : undefined}
      data-cooling={isCooling ? "true" : undefined}
      data-hub-card={isOutboundHub ? "true" : undefined}
      data-mitm-gateway={isMitmGateway ? "true" : undefined}
      data-route-types={routes?.styles.join(" ")}
      data-route-activity={isCooling ? "idle" : routes?.activity}
      data-endpoint-color={identityColor}
      data-card-theme-color={themeColor}
      data-high-weight={isHighWeight && !isCooling ? "true" : undefined}
      data-destination-color={node.column === "destination" ? identityColor : undefined}
      data-source-color={node.column === "source" ? identityColor : undefined}
      style={
        {
          left: 0,
          top: 0,
          width: item.width,
          height: item.height,
          transform: `translate3d(${item.x}px, ${item.y}px, 0)`,
          contain: "layout style paint",
          "--node-route": routeColor,
          "--node-endpoint": identityColor,
          "--node-theme": themeColor,
          "--node-destination": node.column === "destination" ? identityColor : undefined,
          backgroundColor: canvasFace ? "transparent" : isCooling
            ? coolingBg
            : surfaceColor
              ? `color-mix(in srgb, ${surfaceColor} ${tint}%, var(--color-kumo-base))`
              : undefined,
          borderColor: canvasFace ? "transparent" : isCooling
            ? coolingBorder
            : isHighWeight && themeColor
              ? `color-mix(in srgb, ${themeColor} 58%, var(--color-kumo-line))`
              : routeColor
                ? `color-mix(in srgb, ${routeColor} ${routes?.activity === "transferring" ? 58 : 35}%, var(--color-kumo-line))`
                : themeColor
                  ? `color-mix(in srgb, ${themeColor} 32%, var(--color-kumo-line))`
                  : undefined,
        } as CSSProperties
      }
      onPointerDown={e => onPointerDown(item, e)}
      onDoubleClick={e => onDoubleClick(item, e)}
      onPointerEnter={e => onPointerEnter(node.id, e)}
      onPointerLeave={onPointerLeave}
      onContextMenu={e => onContextMenu(item, e)}
      className={`group pointer-events-auto absolute box-border flex flex-col justify-between overflow-hidden rounded-lg border border-kumo-line text-kumo-default ${
        disableMotion ? "" : "transition-[background-color,border-color,opacity,filter] duration-500"
      } ${highlightMotion} ${
        isMitmGateway ? "bg-violet-500/[0.08] dark:bg-violet-500/[0.13]" : "bg-kumo-base"
      } ${!isCooling && (routes || identityColor || isHighWeight) ? "[&_.text-kumo-subtle]:text-kumo-default/75" : ""} ${
        isDragging
          ? "z-30 cursor-grabbing shadow-lg ring-2 ring-kumo-brand"
          : isSelected
            ? "z-20 cursor-pointer shadow-md ring-2 ring-kumo-brand"
            : isHovered
              ? "z-20 cursor-pointer shadow-sm ring-1 ring-kumo-brand/75"
              : canvasFace
                ? "z-10 cursor-pointer"
                : isMitmGateway
                  ? "z-10 cursor-pointer border-violet-500/50 shadow-sm hover:ring-1 hover:ring-violet-400"
                  : isOutboundHub
                    ? "z-10 cursor-pointer shadow-sm hover:ring-1 hover:ring-kumo-brand/75"
                    : "z-10 cursor-pointer shadow-xs hover:ring-1 hover:ring-kumo-brand/70"
      } ${restingOpacityClass}`}
    >
      {themeColor && !canvasFace && (
        <span
          aria-hidden
          className="pointer-events-none absolute inset-y-0 left-0 w-[3px] transition-colors duration-500"
          style={{
            backgroundColor: isCooling ? coolingAccent : accentColor,
            opacity: isCooling ? 0.55 : isHighWeight ? 0.95 : 0.42,
          }}
        />
      )}
      <button
        type="button"
        aria-label={item.fullLabel}
        aria-describedby={tooltipId}
        aria-description={routes && `${routes.incoming ? "Incoming" : "Outgoing"} paths: ${routeLabels}`}
        aria-pressed={isSelected}
        className="pointer-events-none absolute inset-0 z-10 rounded-lg focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-kumo-brand"
        onKeyDown={e => onKeyDown(e, { kind: "node", item })}
        onClick={() => onActivate(node)}
      />
      {canvasFace ? (
        <div className="absolute inset-x-2 top-1.5 z-20">{excludeButton}</div>
      ) : (
        <div className="flex min-h-0 flex-1 flex-col justify-between px-2.5 py-1.5">
          <div className="flex h-5 min-w-0 items-center gap-1.5">
            <span className={isCooling ? "inline-flex shrink-0 grayscale opacity-55 transition-all duration-500" : "inline-flex shrink-0"}>
              {renderCardIcon(node, isCooling ? undefined : primaryRoute, isCooling ? undefined : identityColor, isCooling ? undefined : isHighWeight ? themeColor : undefined)}
            </span>
            {isMitmGateway && (
              <span
                data-mitm-intercept-badge="true"
                className="shrink-0 rounded bg-violet-500/20 px-1 py-0.5 font-mono text-[8.5px] font-bold tracking-wider text-violet-700 uppercase ring-1 ring-inset ring-violet-500/35 dark:text-violet-200"
              >
                Intercept
              </span>
            )}
            {!isMitmGateway &&
              (node.kind === "inbound" ||
                Boolean(item.dnatBadge && node.column === "source") ||
                (node.direction === "inbound" && node.column === "destination")) && (
              <span
                data-inbound-badge="true"
                className="shrink-0 rounded bg-sky-500/18 px-1 py-0.5 font-mono text-[8.5px] font-bold tracking-wider text-sky-700 uppercase ring-1 ring-inset ring-sky-500/35 dark:text-sky-200"
              >
                {node.id.includes(":dnat") || item.dnatBadge ? "DNAT" : "IN"}
              </span>
            )}
            {node.health && node.health !== "unknown" && (
              <span
                className={`inline-block size-1.5 shrink-0 rounded-full ${
                  node.health === "healthy"
                    ? "bg-kumo-success"
                    : node.health === "degraded"
                      ? "bg-kumo-danger"
                      : "bg-kumo-warning"
                }`}
                title={`Health: ${node.health}`}
                aria-hidden
              />
            )}
            <span className="min-w-0 flex-1 truncate text-[13px] font-semibold leading-snug text-kumo-default group-data-[overview]/map:text-[14.5px]">
              {item.displayLabel}
            </span>
            <div className="relative flex shrink-0 items-center">
              <span
                title={
                  isCooling
                    ? "Cooling down — recently active"
                    : node.active_flows > 0
                      ? `${node.active_flows} active flows`
                      : `${node.total_flows} total flows`
                }
                className={`inline-flex items-center gap-1 rounded-full px-1.5 py-0.5 font-mono text-[10px] font-semibold leading-none tabular-nums transition-opacity ${
                  onExclude ? "group-hover:opacity-0" : ""
                } ${
                  isCooling
                    ? "bg-slate-500/15 text-slate-400 dark:bg-slate-400/12 dark:text-slate-400"
                    : node.active_flows > 0
                      ? "bg-emerald-500/14 text-emerald-700 dark:text-emerald-300"
                      : "bg-kumo-recessed text-kumo-subtle"
                }`}
              >
                {isCooling ? (
                  <>
                    <span className="inline-block size-1.5 rounded-full bg-slate-500/75" aria-hidden />
                    <span>idle</span>
                  </>
                ) : (
                  <>
                    {node.active_flows > 0 && (
                      <span className="inline-block size-1.5 rounded-full bg-emerald-500" aria-hidden />
                    )}
                    {node.active_flows > 0 ? (
                      <span>
                        {node.active_flows}
                        <span className="group-data-[overview]/map:sr-only"> live</span>
                      </span>
                    ) : (
                      node.total_flows
                    )}
                  </>
                )}
              </span>
              {excludeButton}
            </div>
          </div>

          <div className="flex h-4.5 min-w-0 items-center justify-between gap-1.5 overflow-hidden">
            {routes && routes.styles.length > 1 && (
              <span data-route-swatches="" title={routeLabels} aria-hidden className="inline-flex shrink-0 gap-0.5">
                {routes.styles.map(style => (
                  <span
                    key={style}
                    className="size-1.5 rounded-full"
                    style={{ backgroundColor: visualStyleColor(style, palette) }}
                  />
                ))}
              </span>
            )}
            {visiblePorts.length > 0 ? (
              <div className="flex min-w-0 flex-1 items-center gap-1 overflow-hidden">
                {visiblePorts.map(p => (
                  <span
                    key={`${p.protocol}:${p.port}:${p.l7 || ""}`}
                    data-port-row={`${p.port}/${p.protocol}`}
                    className="inline-flex shrink-0 items-center rounded bg-kumo-recessed px-1 py-0.5 font-mono text-[10px] font-medium leading-none text-kumo-subtle ring-1 ring-kumo-hairline/80 group-data-[overview]/map:text-[11px] group-data-[overview]/map:not-first:hidden"
                  >
                    {p.port}/{p.protocol.toUpperCase()}
                  </span>
                ))}
              </div>
            ) : (
              <span className="min-w-0 flex-1 truncate text-[10.5px] leading-snug text-kumo-subtle group-data-[overview]/map:text-[11.5px]">
                {item.displaySublabel || node.geo?.country_code || routeSummary || "\u00A0"}
              </span>
            )}
            <span className="ml-auto flex shrink-0 gap-1 font-mono text-[10.5px] font-medium leading-none tabular-nums group-data-[overview]/map:text-[11px]">
              {isCooling ? (
                <span className="text-slate-500 dark:text-slate-400">0 B/s</span>
              ) : (
                <>
                  {(showBoth || upload > download) && (
                    <span className={`text-violet-700 dark:text-violet-300 ${downloadLeads ? "group-data-[overview]/map:hidden" : ""}`}>
                      ↑{formatTraffic(upload)}
                    </span>
                  )}
                  {(showBoth || (downloadLeads && download > 0)) && (
                    <span className={`text-blue-700 dark:text-sky-300 ${downloadLeads ? "" : "group-data-[overview]/map:hidden"}`}>
                      ↓{formatTraffic(download)}
                    </span>
                  )}
                  {total === 0 && <span className="text-kumo-subtle">0 B</span>}
                </>
              )}
            </span>
          </div>

          <div
            data-traffic-basis={preferRate ? "rate" : "bytes"}
            aria-hidden="true"
            className="flex h-[3px] w-full shrink-0 overflow-hidden rounded-full bg-kumo-recessed"
          >
            {total > 0 && !isCooling && (
              <>
                <div className="h-full bg-(--chart-upload)" style={{ width: `${(upload / total) * 100}%` }} />
                <div className="h-full flex-1 bg-(--chart-download)" />
              </>
            )}
            {isCooling && <div className="h-full w-full bg-slate-500/25" />}
          </div>
        </div>
      )}

      {item.foldedSite && item.foldedSubdomains && item.foldedSubdomains.length >= 2 ? (
        <button
          type="button"
          data-card-action="expand-site"
          data-folded-site={item.foldedSite}
          aria-label={`Expand ${item.foldedSubdomains.length} subdomains of ${item.foldedSite}: ${item.foldedSubdomainPreview ?? ""}`}
          title={`Expand ${item.foldedSubdomains.length} subdomains of ${item.foldedSite}:\n${item.foldedSubdomains
            .slice(0, 6)
            .map(s => `${s.label}${s.rateBps > 0 ? ` (${rate(s.rateBps)})` : ""}`)
            .join("\n")}`}
          onPointerDown={e => e.stopPropagation()}
          onClick={e => {
            e.stopPropagation();
            onToggleExpandSite?.(item.foldedSite!);
          }}
          className={canvasFace
            ? "pointer-events-none absolute right-2 bottom-1 z-20 rounded bg-kumo-control px-1.5 text-[10px] text-kumo-default opacity-0 focus-visible:pointer-events-auto focus-visible:opacity-100 group-hover:pointer-events-auto group-hover:opacity-100 group-focus-within:pointer-events-auto group-focus-within:opacity-100"
            : "relative z-20 flex h-[20px] w-full shrink-0 cursor-pointer items-center justify-between gap-1.5 overflow-hidden border-t border-sky-500/25 bg-sky-500/[0.08] px-2.5 text-left font-mono text-[10px] leading-snug text-sky-700 transition-colors hover:bg-sky-500/[0.16] group-data-[distant]/map:hidden dark:border-sky-400/25 dark:bg-sky-400/[0.1] dark:text-sky-200 dark:hover:bg-sky-400/[0.18]"}
        >
          {!canvasFace && <span className="min-w-0 flex-1 truncate">{item.foldedSubdomainPreview || item.foldedSite}</span>}
          <span className="shrink-0 font-semibold tabular-nums opacity-90">
            {item.foldedSubdomains.length} ▾
          </span>
        </button>
      ) : (
        !canvasFace && item.footerTag && (
          <div
            className="flex h-[20px] shrink-0 items-center overflow-hidden border-t border-kumo-hairline bg-kumo-recessed/70 px-2.5 group-data-[distant]/map:hidden"
            title={item.footerTagTitle ?? item.footerTag}
          >
            <span className="block max-w-full truncate font-mono text-[10px] leading-snug text-kumo-subtle group-data-[overview]/map:text-[11px]">
              {item.footerTag}
            </span>
          </div>
        )
      )}
    </div>
  );
}, function areHubbleServiceCardPropsEqual(prev: HubbleServiceCardProps, next: HubbleServiceCardProps): boolean {
  if (
    prev.isHighlighted !== next.isHighlighted ||
    prev.isHovered !== next.isHovered ||
    prev.isSelected !== next.isSelected ||
    prev.isDragging !== next.isDragging ||
    prev.disableMotion !== next.disableMotion ||
    prev.canvasFace !== next.canvasFace ||
    prev.identityColor !== next.identityColor ||
    prev.themeColor !== next.themeColor ||
    prev.isHighWeight !== next.isHighWeight ||
    prev.tooltipId !== next.tooltipId ||
    prev.palette.isDark !== next.palette.isDark ||
    Boolean(prev.onExclude) !== Boolean(next.onExclude)
  ) {
    return false;
  }
  const a = prev.item;
  const b = next.item;
  if (a !== b) {
    if (
      a.x !== b.x ||
      a.y !== b.y ||
      a.width !== b.width ||
      a.height !== b.height ||
      a.displayLabel !== b.displayLabel ||
      a.displaySublabel !== b.displaySublabel ||
      a.fullLabel !== b.fullLabel ||
      a.footerTag !== b.footerTag ||
      a.dnatBadge !== b.dnatBadge ||
      a.foldedSite !== b.foldedSite ||
      a.foldedSubdomainPreview !== b.foldedSubdomainPreview ||
      (a.foldedSubdomains?.length ?? 0) !== (b.foldedSubdomains?.length ?? 0) ||
      (a.collapsedIds?.length ?? 0) !== (b.collapsedIds?.length ?? 0) ||
      a.collapsedIds?.some((id, index) => id !== b.collapsedIds?.[index]) ||
      a.sharedSourceCount !== b.sharedSourceCount ||
      Boolean(a.cooling) !== Boolean(b.cooling)
    ) {
      return false;
    }
    const na = a.node;
    const nb = b.node;
    if (
      na.id !== nb.id ||
      na.kind !== nb.kind ||
      na.column !== nb.column ||
      na.direction !== nb.direction ||
      na.health !== nb.health ||
      na.active_flows !== nb.active_flows ||
      na.total_flows !== nb.total_flows ||
      na.upload_rate_bps !== nb.upload_rate_bps ||
      na.download_rate_bps !== nb.download_rate_bps ||
      na.upload_bytes !== nb.upload_bytes ||
      na.download_bytes !== nb.download_bytes ||
      (na.ports?.length ?? 0) !== (nb.ports?.length ?? 0) ||
      na.ports?.[0]?.port !== nb.ports?.[0]?.port ||
      na.ports?.[0]?.protocol !== nb.ports?.[0]?.protocol ||
      na.ports?.[1]?.port !== nb.ports?.[1]?.port
    ) {
      return false;
    }
  }
  const ra = prev.routes;
  const rb = next.routes;
  if (ra !== rb) {
    if (!ra || !rb) return false;
    if (ra.activity !== rb.activity || ra.incoming !== rb.incoming || ra.styles.length !== rb.styles.length) return false;
    for (let i = 0; i < ra.styles.length; i++) {
      if (ra.styles[i] !== rb.styles[i]) return false;
    }
  }
  return true;
});
