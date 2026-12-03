import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { InputGroup } from "@cloudflare/kumo/components/input-group";
import { Popover } from "@cloudflare/kumo/components/popover";
import {
  CaretDownIcon,
  CaretRightIcon,
  CaretUpDownIcon,
  CheckIcon,
  DesktopIcon,
  MagnifyingGlassIcon,
  ProhibitIcon,
  XIcon,
} from "@phosphor-icons/react";
import { applyFrozenRowOrder } from "../top-breakdown.tsx";
import { bytes, rate } from "../traffic-data.ts";
import { floating } from "../ui.ts";
import {
  applyDeviceSelectionToFilter,
  excludedDeviceKeysFromFilter,
  extractObservedDevices,
  selectedDeviceKeysFromFilter,
  toggleDeviceExclusionInFilter,
  type ObservedDevice,
} from "./device-helpers.ts";
import { useObserveSelector } from "./store.ts";
import { detectCommonLocalSuffix, stripLocalDnsSuffix } from "./local-suffix.ts";
import type { FlowRecord, ObserveStore } from "./types.ts";

export {
  applyDeviceSelectionToFilter,
  extractObservedDevices,
  selectedDeviceKeysFromFilter,
  type ObservedDevice,
};

export interface DeviceSelectorProps {
  store: ObserveStore;
  inline?: boolean;
  scopeActions?: ReactNode;
}

const QUICK_DEVICE_LIMIT = 3;
const DEVICE_SCAN_THROTTLE_MS = 1200;

export function DeviceSelector({ store, inline = false, scopeActions }: DeviceSelectorProps) {
  const state = useObserveSelector(store, s => ({
    topology: s.topology,
    stats: s.stats,
    pinnedFilter: s.pinnedFilter,
    liveWindow: s.liveWindow,
    window: s.window,
  }));
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [expandedMacs, setExpandedMacs] = useState<Set<string>>(() => new Set());
  const [inlineOrderKeys, setInlineOrderKeys] = useState<string[] | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const anchorRef = useRef<HTMLDivElement>(null);
  const frozenPopoverKeysRef = useRef<string[] | null>(null);

  // Throttle 2,000-flow device extraction to ~1.2s (and skip when tab is hidden) while updating
  // immediately on first data arrival, popover open, or empty-to-non-empty transition.
  const [sampledFlows, setSampledFlows] = useState<readonly FlowRecord[]>(() => store.getState().flows);
  const lastSampledFlowsRef = useRef(sampledFlows);
  lastSampledFlowsRef.current = sampledFlows;
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    let dirtyWhileHidden = false;
    const syncNow = () => {
      const latest = store.getState().flows;
      if (latest !== lastSampledFlowsRef.current) setSampledFlows(latest);
    };
    const unsubscribe = store.subscribe(() => {
      const latest = store.getState().flows;
      if (latest === lastSampledFlowsRef.current) return;
      if (typeof document !== "undefined" && document.hidden) {
        dirtyWhileHidden = true;
        return;
      }
      // First arrival or clear -> reflect immediately with zero lag.
      if (lastSampledFlowsRef.current.length === 0 || latest.length === 0) {
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
        setSampledFlows(latest);
        return;
      }
      timer ??= setTimeout(() => {
        timer = undefined;
        if (typeof document !== "undefined" && document.hidden) {
          dirtyWhileHidden = true;
          return;
        }
        syncNow();
      }, DEVICE_SCAN_THROTTLE_MS);
    });
    const onVisibility = () => {
      if (typeof document !== "undefined" && !document.hidden && dirtyWhileHidden) {
        dirtyWhileHidden = false;
        syncNow();
      }
    };
    if (typeof document !== "undefined") document.addEventListener("visibilitychange", onVisibility);
    syncNow();
    return () => {
      clearTimeout(timer);
      unsubscribe();
      if (typeof document !== "undefined") document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [store]);

  useEffect(() => {
    if (open) {
      const latest = store.getState().flows;
      if (latest !== lastSampledFlowsRef.current) setSampledFlows(latest);
    }
  }, [open, store]);

  const devices = useMemo(
    () => extractObservedDevices(sampledFlows, state.topology, state.stats),
    [sampledFlows, state.topology, state.stats],
  );

  const selectedKeys = useMemo(() => selectedDeviceKeysFromFilter(state.pinnedFilter), [state.pinnedFilter]);
  const excludedKeys = useMemo(() => excludedDeviceKeysFromFilter(state.pinnedFilter), [state.pinnedFilter]);
  const selectedCount = selectedKeys.size;
  const excludedCount = excludedKeys.size;

  // Keep excluded / selected devices visible in the picker even after flows/topology filter them out.
  const allDevices = useMemo(() => {
    const seenKeys = new Set(devices.map(d => d.key));
    const seenIPs = new Set<string>();
    for (const d of devices) {
      for (const ip of d.ips) seenIPs.add(ip);
    }
    const extras: ObservedDevice[] = [];
    for (const key of [...selectedKeys, ...excludedKeys]) {
      if (seenKeys.has(key)) continue;
      const isMac = key.startsWith("mac:");
      const value = isMac ? key.slice(4) : key.slice(3);
      if (!isMac && seenIPs.has(value)) continue;
      seenKeys.add(key);
      extras.push({
        key,
        kind: isMac ? "mac" : "ip",
        value,
        label: value,
        mac: isMac ? value : undefined,
        ip: isMac ? undefined : value,
        ips: isMac ? [] : [value],
        ipStats: {},
        activeFlows: 0,
        totalFlows: 0,
        uploadRateBps: 0,
        downloadRateBps: 0,
        totalBytes: 0,
      });
    }
    return extras.length ? [...devices, ...extras] : devices;
  }, [devices, selectedKeys, excludedKeys]);

  // Freeze popover list order while open (updates live metrics in place; zero row jumping under cursor).
  useEffect(() => {
    if (!open) {
      frozenPopoverKeysRef.current = null;
    }
  }, [open]);

  const stabilizedPopoverDevices = useMemo(() => {
    if (!open) return allDevices;
    if (!frozenPopoverKeysRef.current) {
      frozenPopoverKeysRef.current = allDevices.map(d => d.key);
    }
    return applyFrozenRowOrder(allDevices, frozenPopoverKeysRef.current);
  }, [allDevices, open]);

  const filteredDevices = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return stabilizedPopoverDevices;
    return stabilizedPopoverDevices.filter(
      d =>
        d.label.toLowerCase().includes(q) ||
        (d.mac?.toLowerCase().includes(q) ?? false) ||
        d.ips.some(ip => ip.toLowerCase().includes(q)),
    );
  }, [stabilizedPopoverDevices, query]);

  // Permanently stabilize inline quick pills: lock order on initial arrival & only re-rank
  // when selection, exclusion, or time window explicitly changes (never periodically shuffle!).
  const latestAllDevicesRef = useRef(allDevices);
  latestAllDevicesRef.current = allDevices;

  const selectionSig = useMemo(
    () => `${[...selectedKeys].sort().join(",")}|${[...excludedKeys].sort().join(",")}`,
    [selectedKeys, excludedKeys],
  );

  const computeInlineRankedKeys = () => {
    const list = latestAllDevicesRef.current;
    const isDeviceSelected = (d: ObservedDevice) =>
      selectedKeys.has(d.key) || d.ips.some(ip => selectedKeys.has(`ip:${ip}`));
    const isDeviceExcluded = (d: ObservedDevice) =>
      excludedKeys.has(d.key) || d.ips.some(ip => excludedKeys.has(`ip:${ip}`));
    return [...list]
      .sort((a, b) => {
        const aPin = isDeviceSelected(a) ? 2 : isDeviceExcluded(a) ? 1 : 0;
        const bPin = isDeviceSelected(b) ? 2 : isDeviceExcluded(b) ? 1 : 0;
        if (aPin !== bPin) return bPin - aPin;
        return 0;
      })
      .map(d => d.key);
  };

  useEffect(() => {
    setInlineOrderKeys(computeInlineRankedKeys());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectionSig, state.liveWindow, state.window, allDevices.length === 0]);

  const inlineDevices = useMemo(
    () => applyFrozenRowOrder(allDevices, inlineOrderKeys),
    [allDevices, inlineOrderKeys],
  );

  const portalContainer =
    typeof document !== "undefined" ? document.getElementById("popup-layer") ?? undefined : undefined;

  function clearDevices() {
    if (selectedCount === 0 && excludedCount === 0) return;
    let next = applyDeviceSelectionToFilter(state.pinnedFilter, new Set());
    if (next.exclude) {
      const nextEx = { ...next.exclude };
      delete nextEx.device_ids;
      next = { ...next, exclude: Object.keys(nextEx).length ? nextEx : undefined };
    }
    store.setFilter(next);
  }

  function focusSingleKey(key: string) {
    const isOnlySelected = selectedCount === 1 && selectedKeys.has(key);
    const next = isOnlySelected ? new Set<string>() : new Set<string>([key]);
    store.setFilter(applyDeviceSelectionToFilter(state.pinnedFilter, next));
  }

  function toggleMultiKey(key: string) {
    const next = new Set(selectedKeys);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    store.setFilter(applyDeviceSelectionToFilter(state.pinnedFilter, next));
  }

  function toggleExcludeKey(key: string) {
    store.setFilter(toggleDeviceExclusionInFilter(state.pinnedFilter, key));
  }

  function toggleExpandMac(key: string) {
    setExpandedMacs(prev => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  const sharedSuffix = useMemo(
    () => detectCommonLocalSuffix(allDevices.map(d => d.label)),
    [allDevices],
  );
  const compactLabel = (label: string) => stripLocalDnsSuffix(label, sharedSuffix).compact;

  const singleSelectedDevice =
    selectedCount === 1
      ? allDevices.find(d => selectedKeys.has(d.key) || d.ips.some(ip => selectedKeys.has(`ip:${ip}`)))
      : undefined;

  const singleSelectedKey = selectedCount === 1 ? [...selectedKeys][0]! : null;
  const selectedRate = singleSelectedDevice ? singleSelectedDevice.uploadRateBps + singleSelectedDevice.downloadRateBps : 0;
  const triggerLabel =
    selectedCount === 0
      ? excludedCount > 0
        ? `All devices (${allDevices.length}) · -${excludedCount}`
        : `All devices (${allDevices.length})`
      : selectedCount === 1
        ? singleSelectedKey?.startsWith("ip:") && singleSelectedDevice?.kind === "mac"
          ? `${compactLabel(singleSelectedDevice.label)} (${singleSelectedKey.slice(3)})`
          : compactLabel(singleSelectedDevice?.label ?? singleSelectedKey!.replace(/^(?:mac|ip):/, ""))
        : `${selectedCount} devices`;

  return (
    <div
      className={`observe-device-selector flex min-w-0 flex-wrap items-center gap-1.5 ${
        inline ? "max-sm:flex-[1_1_7rem]" : ""
      }`}
      role="region"
      aria-label="LAN device selector"
    >
      <div className="hidden h-7 shrink-0 items-center gap-1 text-xs font-medium leading-none text-kumo-subtle sm:inline-flex">
        <DesktopIcon size={14} aria-hidden />
      </div>

      {/* Unified searchable device picker popover */}
      <div ref={anchorRef} className="inline-flex min-w-0 max-w-full">
        <Popover
          open={open}
          onOpenChange={next => {
            if (next) setQuery("");
            setOpen(next);
          }}
        >
          <Popover.Trigger
            render={
              <button
                id="observe-device-picker-trigger"
                type="button"
                title={singleSelectedKey ?? undefined}
                aria-label={`Select LAN devices: ${triggerLabel}`}
                className={`inline-flex h-7 min-w-0 max-w-56 cursor-pointer items-center gap-1.5 rounded-md px-2.5 text-xs font-medium leading-none transition-colors outline-none ring-1 ring-inset focus-visible:ring-2 focus-visible:ring-kumo-brand max-sm:min-h-11 ${
                  selectedCount > 0
                    ? "bg-kumo-info-tint text-kumo-info ring-kumo-brand/40"
                    : "bg-kumo-control text-kumo-default ring-kumo-line hover:bg-kumo-tint"
                }`}
              />
            }
          >
            <span className="truncate">{triggerLabel}</span>
            {scopeActions && selectedRate > 0 && <span className="hidden shrink-0 font-mono text-[10.5px] tabular-nums text-kumo-subtle md:inline">{rate(selectedRate)}</span>}
            <CaretUpDownIcon size={13} className="shrink-0 opacity-70" aria-hidden />
          </Popover.Trigger>
          <Popover.Portal container={portalContainer}>
            <Popover.Positioner anchor={anchorRef} side="bottom" align="start" sideOffset={6} positionMethod="fixed">
              <Popover.Popup
                initialFocus={searchRef}
                className={`observe-device-popover z-50 w-[min(27rem,calc(100vw-24px))] overflow-hidden p-2 text-xs text-kumo-default outline-none ${floating}`}
              >
                <Popover.Title className="sr-only">Filter traffic by LAN device</Popover.Title>
                <div className="grid gap-2">
                  <InputGroup size="sm" className="observe-search-group h-7 w-full overflow-hidden rounded-md">
                    <InputGroup.Addon>
                      <MagnifyingGlassIcon size={13} className="text-kumo-subtle" aria-hidden />
                    </InputGroup.Addon>
                    <InputGroup.Input
                      ref={searchRef}
                      id="observe-device-search"
                      role="searchbox"
                      aria-label="Search LAN devices by hostname, IP, or MAC"
                      placeholder="Search hostname, IP, or MAC…"
                      value={query}
                      onChange={e => setQuery(e.target.value)}
                      spellCheck={false}
                      autoCapitalize="none"
                      className="h-full text-xs"
                    />
                    {query && (
                      <InputGroup.Addon align="end" className="h-full pr-0.5">
                        <InputGroup.Button
                          type="button"
                          variant="ghost"
                          aria-label="Clear device search"
                          className="h-6 rounded-sm px-1 text-kumo-subtle hover:text-kumo-default"
                          onClick={() => {
                            setQuery("");
                            searchRef.current?.focus();
                          }}
                        >
                          <XIcon size={11} aria-hidden />
                        </InputGroup.Button>
                      </InputGroup.Addon>
                    )}
                  </InputGroup>

                  <div className="flex items-center justify-between gap-2 border-b border-kumo-hairline pb-1.5 text-[11px] text-kumo-subtle">
                    <span className="tabular-nums">
                      {filteredDevices.length} of {allDevices.length} devices · Click focus · ⊘ exclude
                    </span>
                    {!scopeActions && (selectedCount > 0 || excludedCount > 0) && (
                      <button
                        type="button"
                        onClick={() => {
                          clearDevices();
                          setOpen(false);
                        }}
                        className="cursor-pointer font-medium text-kumo-link hover:underline"
                      >
                        All devices
                      </button>
                    )}
                  </div>

                  {filteredDevices.length === 0 ? (
                    <p className="py-5 text-center text-kumo-subtle">
                      {allDevices.length === 0 ? "No LAN devices observed yet." : "No devices match your search."}
                    </p>
                  ) : (
                    <ul
                      className="grid max-h-80 gap-0.5 overflow-y-auto overscroll-contain pr-0.5"
                      role="listbox"
                      aria-label="Observed LAN devices"
                      aria-multiselectable="true"
                    >
                      {filteredDevices.map(device => {
                        const isSelected = selectedKeys.has(device.key);
                        const isExcluded = excludedKeys.has(device.key);
                        const hasIPSubmenu = device.kind === "mac" && device.ips.length > 0;
                        const anyIPSelected = device.ips.some(ip => selectedKeys.has(`ip:${ip}`));
                        const anyIPExcluded = device.ips.some(ip => excludedKeys.has(`ip:${ip}`));
                        const isExpanded = expandedMacs.has(device.key);
                        const totalRate = device.uploadRateBps + device.downloadRateBps;
                        const ipSummary =
                          device.ips.length > 1
                            ? `${device.ips[0]} +${device.ips.length - 1}`
                            : device.ip;
                        return (
                          <li key={device.key} className="grid gap-0.5">
                            <div
                              className={`flex items-center gap-1.5 rounded-md px-1.5 py-1 transition-colors ${
                                isExcluded
                                  ? "bg-kumo-danger/10"
                                  : isSelected || anyIPSelected
                                    ? "bg-kumo-info-tint/80"
                                    : "hover:bg-kumo-tint"
                              }`}
                            >
                              <button
                                type="button"
                                role="checkbox"
                                aria-checked={isSelected}
                                aria-label={`Multi-select ${device.label}`}
                                onClick={() => toggleMultiKey(device.key)}
                                className={`inline-flex size-4 shrink-0 cursor-pointer items-center justify-center rounded border transition-colors outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                                  isSelected
                                    ? "border-kumo-brand bg-kumo-brand text-white"
                                    : "border-kumo-line bg-kumo-base hover:border-kumo-brand"
                                }`}
                              >
                                {isSelected && <CheckIcon size={10} weight="bold" aria-hidden />}
                              </button>

                              <button
                                type="button"
                                onClick={() => {
                                  focusSingleKey(device.key);
                                  setOpen(false);
                                }}
                                className="flex min-w-0 flex-1 cursor-pointer items-center justify-between gap-2 rounded px-1 py-0.5 text-left outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
                              >
                                <div className="min-w-0">
                                  <div className="flex items-center gap-1.5">
                                    <span
                                      className={`inline-block size-1.5 shrink-0 rounded-full ${
                                        isExcluded
                                          ? "bg-kumo-danger"
                                          : device.activeFlows > 0
                                            ? "bg-kumo-success"
                                            : "bg-kumo-badge-neutral"
                                      }`}
                                      aria-hidden
                                    />
                                    <span
                                      className={`truncate font-medium ${
                                        isExcluded ? "text-kumo-subtle line-through" : "text-kumo-default"
                                      }`}
                                    >
                                      {device.label}
                                    </span>
                                    {isExcluded && (
                                      <Badge variant="error" className="px-1 py-0 text-[9.5px]">
                                        Excluded
                                      </Badge>
                                    )}
                                    {!isExcluded && anyIPExcluded && (
                                      <Badge variant="outline" className="px-1 py-0 text-[9.5px] text-kumo-danger">
                                        IP excluded
                                      </Badge>
                                    )}
                                  </div>
                                  <p className="truncate pl-3 font-mono text-[10.5px] text-kumo-subtle">
                                    {[ipSummary, device.mac].filter(Boolean).join(" · ") || device.value}
                                  </p>
                                </div>

                                <div className="shrink-0 text-right font-mono tabular-nums">
                                  <div className="flex items-center justify-end gap-1">
                                    {device.activeFlows > 0 ? (
                                      <Badge variant="info" className="px-1.5 py-0 text-[10px]">
                                        {device.activeFlows} live
                                      </Badge>
                                    ) : (
                                      <span className="text-[10.5px] text-kumo-subtle">
                                        {device.totalFlows} flows
                                      </span>
                                    )}
                                  </div>
                                  <p className="mt-0.5 text-[10px] text-kumo-subtle">
                                    {totalRate > 0
                                      ? `↑${rate(device.uploadRateBps)} ↓${rate(device.downloadRateBps)}`
                                      : bytes(device.totalBytes)}
                                  </p>
                                </div>
                              </button>

                              {hasIPSubmenu && (
                                <button
                                  type="button"
                                  data-device-expand={device.key}
                                  aria-expanded={isExpanded}
                                  aria-label={`${isExpanded ? "Collapse" : "Expand"} ${device.ips.length} IPs for ${device.label}`}
                                  title={`Select or exclude individual IPs (${device.ips.length})`}
                                  onClick={() => toggleExpandMac(device.key)}
                                  className={`inline-flex h-6 shrink-0 cursor-pointer items-center gap-0.5 rounded px-1.5 font-mono text-[10px] transition-colors outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                                    isExpanded || anyIPSelected || anyIPExcluded
                                      ? "bg-kumo-recessed text-kumo-default ring ring-kumo-line"
                                      : "text-kumo-subtle hover:bg-kumo-tint hover:text-kumo-default"
                                  }`}
                                >
                                  {isExpanded ? (
                                    <CaretDownIcon size={10} weight="bold" aria-hidden />
                                  ) : (
                                    <CaretRightIcon size={10} weight="bold" aria-hidden />
                                  )}
                                  <span>
                                    {device.ips.length} {device.ips.length === 1 ? "IP" : "IPs"}
                                  </span>
                                </button>
                              )}

                              <button
                                type="button"
                                data-device-exclude={device.key}
                                aria-pressed={isExcluded}
                                aria-label={isExcluded ? `Un-exclude ${device.label}` : `Exclude ${device.label}`}
                                title={isExcluded ? "Remove device exclusion" : "Exclude device MAC (All IPs)"}
                                onClick={() => toggleExcludeKey(device.key)}
                                className={`inline-flex size-6 shrink-0 cursor-pointer items-center justify-center rounded transition-colors outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                                  isExcluded
                                    ? "bg-kumo-danger/15 text-kumo-danger"
                                    : "text-kumo-subtle hover:bg-kumo-danger/10 hover:text-kumo-danger"
                                }`}
                              >
                                <ProhibitIcon size={13} aria-hidden />
                              </button>
                            </div>

                            {hasIPSubmenu && isExpanded && (
                              <div
                                data-device-ip-menu={device.key}
                                className="ml-5 grid gap-0.5 border-l border-kumo-hairline pl-2 py-0.5"
                              >
                                <div className="flex items-center justify-between px-1 py-0.5 text-[10px] text-kumo-subtle">
                                  <span>MAC (All IPs) · {device.mac}</span>
                                  <button
                                    type="button"
                                    onClick={() => {
                                      focusSingleKey(device.key);
                                      setOpen(false);
                                    }}
                                    className="cursor-pointer font-medium text-kumo-link hover:underline"
                                  >
                                    All IPs
                                  </button>
                                </div>
                                {device.ips.map(ip => {
                                  const ipKey = `ip:${ip}`;
                                  const ipSelected = selectedKeys.has(ipKey);
                                  const ipExcluded = excludedKeys.has(ipKey);
                                  const stat = device.ipStats[ip];
                                  const ipRate = (stat?.uploadRateBps ?? 0) + (stat?.downloadRateBps ?? 0);
                                  return (
                                    <div
                                      key={ipKey}
                                      className={`flex items-center gap-1.5 rounded px-1.5 py-0.5 transition-colors ${
                                        ipExcluded
                                          ? "bg-kumo-danger/10"
                                          : ipSelected
                                            ? "bg-kumo-info-tint/80"
                                            : "hover:bg-kumo-tint"
                                      }`}
                                    >
                                      <button
                                        type="button"
                                        role="checkbox"
                                        aria-checked={ipSelected}
                                        aria-label={`Multi-select IP ${ip}`}
                                        onClick={() => toggleMultiKey(ipKey)}
                                        className={`inline-flex size-3.5 shrink-0 cursor-pointer items-center justify-center rounded border transition-colors outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                                          ipSelected
                                            ? "border-kumo-brand bg-kumo-brand text-white"
                                            : "border-kumo-line bg-kumo-base hover:border-kumo-brand"
                                        }`}
                                      >
                                        {ipSelected && <CheckIcon size={9} weight="bold" aria-hidden />}
                                      </button>
                                      <button
                                        type="button"
                                        data-device-ip-select={ip}
                                        onClick={() => {
                                          focusSingleKey(ipKey);
                                          setOpen(false);
                                        }}
                                        className="flex min-w-0 flex-1 cursor-pointer items-center justify-between gap-2 rounded px-0.5 py-0.5 text-left font-mono text-[11px] outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
                                      >
                                        <span
                                          className={`truncate ${
                                            ipExcluded ? "text-kumo-subtle line-through" : "text-kumo-default"
                                          }`}
                                        >
                                          {ip}
                                        </span>
                                        {stat && (
                                          <span className="shrink-0 text-[10px] text-kumo-subtle tabular-nums">
                                            {ipRate > 0
                                              ? rate(ipRate)
                                              : stat.activeFlows > 0
                                                ? `${stat.activeFlows} live`
                                                : `${stat.totalFlows} flows`}
                                          </span>
                                        )}
                                      </button>
                                      <button
                                        type="button"
                                        data-device-exclude={ipKey}
                                        aria-pressed={ipExcluded}
                                        aria-label={ipExcluded ? `Un-exclude IP ${ip}` : `Exclude IP ${ip}`}
                                        title={ipExcluded ? "Remove IP exclusion" : `Exclude ${ip} only`}
                                        onClick={() => toggleExcludeKey(ipKey)}
                                        className={`inline-flex size-5 shrink-0 cursor-pointer items-center justify-center rounded transition-colors outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                                          ipExcluded
                                            ? "bg-kumo-danger/15 text-kumo-danger"
                                            : "text-kumo-subtle hover:bg-kumo-danger/10 hover:text-kumo-danger"
                                        }`}
                                      >
                                        <ProhibitIcon size={11} aria-hidden />
                                      </button>
                                    </div>
                                  );
                                })}
                              </div>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>
              </Popover.Popup>
            </Popover.Positioner>
          </Popover.Portal>
        </Popover>
      </div>

      {/* Compact segmented pill bar for top active devices (stabilized: hover-frozen + 8s throttled re-ranking) */}
      {scopeActions}
      {!scopeActions && inlineDevices.length > 0 && (
        <div
          className={
            inline
              ? "hidden min-w-0 flex-wrap items-center gap-1 md:flex"
              : "hidden min-w-0 flex-wrap items-center gap-1 min-[1560px]:flex"
          }
          role="group"
          aria-label="Quick device focus"
        >
          {inlineDevices.slice(0, QUICK_DEVICE_LIMIT).map((device, idx) => {
            const selected =
              selectedKeys.has(device.key) || device.ips.some(ip => selectedKeys.has(`ip:${ip}`));
            const excluded = excludedKeys.has(device.key);
            const totalRate = device.uploadRateBps + device.downloadRateBps;
            const shortName = compactLabel(device.label);
            const compactRowVisibility = !inline && idx >= 2 ? "hidden min-[1800px]:inline-flex" : "inline-flex";
            return (
              <button
                key={device.key}
                type="button"
                aria-pressed={selected}
                onClick={event => {
                  if (event.altKey) {
                    toggleExcludeKey(device.key);
                  } else if (event.shiftKey || event.ctrlKey || event.metaKey) {
                    toggleMultiKey(device.key);
                  } else {
                    focusSingleKey(device.key);
                  }
                }}
                title={`${device.label}${device.ips.length ? ` · ${device.ips.join(", ")}` : ""}${device.mac ? ` (${device.mac})` : ""}\n${device.activeFlows} active · ↑${rate(device.uploadRateBps)} ↓${rate(device.downloadRateBps)}\nClick to focus · Shift+click multi-select · Alt+click to exclude`}
                className={`${compactRowVisibility} h-7 cursor-pointer items-center gap-1.5 rounded-md px-2 text-xs font-medium leading-none transition-colors outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                  inline ? "max-w-36 2xl:max-w-44" : "max-w-22 min-[1800px]:max-w-36 2xl:max-w-44"
                } ${
                  excluded
                    ? "bg-kumo-danger/10 text-kumo-danger line-through ring-1 ring-inset ring-kumo-danger/35"
                    : selected
                      ? "bg-kumo-brand text-white"
                      : "bg-kumo-recessed text-kumo-default ring-1 ring-inset ring-kumo-hairline hover:bg-kumo-tint"
                }`}
              >
                {excluded ? (
                  <ProhibitIcon size={11} className="shrink-0" aria-hidden />
                ) : (
                  <span
                    className={`inline-block size-1.5 shrink-0 rounded-full ${
                      selected
                        ? "bg-white"
                        : device.activeFlows > 0
                          ? "bg-kumo-success"
                          : "bg-kumo-badge-neutral"
                    }`}
                    aria-hidden
                  />
                )}
                <span className="inline-flex min-w-0 items-baseline gap-1.5 leading-none">
                  <span className="truncate">{shortName}</span>
                  <span
                    className={`hidden shrink-0 font-mono text-[10.5px] tabular-nums min-[1800px]:inline ${
                      selected ? "text-white/85" : "text-kumo-subtle"
                    }`}
                  >
                    {totalRate > 0 ? rate(totalRate) : `${device.activeFlows}`}
                  </span>
                </span>
              </button>
            );
          })}

          {((!inline && inlineDevices.length > 2) || inlineDevices.length > QUICK_DEVICE_LIMIT) && (
            <button
              type="button"
              onClick={() => setOpen(true)}
              title={`Show more devices`}
              className={`${
                !inline && inlineDevices.length <= QUICK_DEVICE_LIMIT ? "inline-flex min-[1800px]:hidden" : "inline-flex"
              } h-7 cursor-pointer items-center rounded-md bg-kumo-recessed px-2 font-mono text-xs font-medium leading-none text-kumo-subtle tabular-nums ring-1 ring-inset ring-kumo-hairline transition-colors outline-none hover:bg-kumo-tint hover:text-kumo-default focus-visible:ring-2 focus-visible:ring-kumo-brand`}
            >
              {!inline ? (
                <>
                  <span className="min-[1800px]:hidden">+{inlineDevices.length - 2}</span>
                  <span className="hidden min-[1800px]:inline">+{inlineDevices.length - QUICK_DEVICE_LIMIT}</span>
                </>
              ) : (
                `+${inlineDevices.length - QUICK_DEVICE_LIMIT}`
              )}
            </button>
          )}
        </div>
      )}

      {!scopeActions && (selectedCount > 0 || excludedCount > 0) && (
        <button
          type="button"
          onClick={clearDevices}
          className="ml-auto cursor-pointer text-xs text-kumo-link underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand md:ml-1"
        >
          All devices
        </button>
      )}
    </div>
  );
}
