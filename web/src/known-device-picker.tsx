import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { InputGroup } from "@cloudflare/kumo/components/input-group";
import { Popover } from "@cloudflare/kumo/components/popover";
import {
  ArrowBendUpLeftIcon,
  ArrowsClockwiseIcon,
  CaretUpDownIcon,
  CheckIcon,
  DesktopIcon,
  MagnifyingGlassIcon,
  PlusCircleIcon,
  XIcon,
} from "@phosphor-icons/react";
import { useMemo, useRef, useState, type KeyboardEvent } from "react";
import {
  deviceDisplayName,
  devicePrimaryIP,
  filterKnownDevices,
  findKnownDeviceByMAC,
  formatDeviceTitle,
  normalizeMAC,
  stripLocalHostnameSuffix,
  useKnownDevices,
} from "./known-devices.ts";
import type { APIRequest, KnownDevice } from "./types.ts";
import { floating } from "./ui.ts";

export type DeviceSelection =
  | { kind: "self" }
  | { kind: "device"; mac: string; device?: KnownDevice };

export interface KnownDevicePickerProps {
  /** Strictly fetches GET /api/devices ONLY when true (Admin). */
  enabled: boolean;
  request: APIRequest;
  /** Currently selected device MAC (when not selecting "This device"). */
  selectedMac?: string | null;
  /** True when "This device" is selected. */
  selectedSelf?: boolean;
  /** LAN identity of this browser's device, if available. */
  selfDevice?: { mac: string; source_ip?: string } | null;
  /** Whether to show a "This device" option when selfDevice is present. */
  allowSelf?: boolean;
  /** Whether typing a valid MAC offers a manual selection fallback. Default: true. */
  allowManualMac?: boolean;
  /** Trigger placeholder when nothing is selected. */
  placeholder?: string;
  /** Fixed trigger label (for action triggers such as "Fill from known device"). */
  triggerLabel?: string;
  /** Accessible label for the trigger button. */
  ariaLabel?: string;
  /** Optional DOM id on the trigger button. */
  id?: string;
  /** Compact header sizing (e.g. inside LayerCard.Secondary). */
  compact?: boolean;
  /** Popover horizontal alignment. */
  align?: "start" | "end";
  /** Disable opening while another action is pending. */
  disabled?: boolean;
  /** Invoked when the user chooses "This device", a known device, or a manual MAC. */
  onSelect: (selection: DeviceSelection) => void;
  className?: string;
}

function getPopupLayer(): HTMLElement | undefined {
  return typeof document !== "undefined" ? (document.getElementById("popup-layer") ?? undefined) : undefined;
}

export function KnownDevicePicker({
  enabled,
  request,
  selectedMac,
  selectedSelf = false,
  selfDevice = null,
  allowSelf = false,
  allowManualMac = true,
  placeholder = "Select device…",
  triggerLabel,
  ariaLabel,
  id,
  compact = false,
  align = "start",
  disabled = false,
  onSelect,
  className = "",
}: KnownDevicePickerProps) {
  const { devices, loading, loaded, unavailable, refresh } = useKnownDevices(enabled, request);
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const triggerRef = useRef<HTMLButtonElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const popupRef = useRef<HTMLDivElement>(null);

  const normalizedSelectedMac = normalizeMAC(selectedMac);
  const normalizedSelfMac = normalizeMAC(selfDevice?.mac);
  const selfKnown = useMemo(
    () => (normalizedSelfMac ? findKnownDeviceByMAC(devices, normalizedSelfMac) : undefined),
    [devices, normalizedSelfMac],
  );
  const selectedKnown = useMemo(
    () => (normalizedSelectedMac ? findKnownDeviceByMAC(devices, normalizedSelectedMac) : undefined),
    [devices, normalizedSelectedMac],
  );

  const showSelfOption = Boolean(allowSelf && selfDevice && normalizedSelfMac);
  const selfShortHost = stripLocalHostnameSuffix(selfKnown?.hostname);
  const selfMatchesQuery = useMemo(() => {
    if (!showSelfOption || !selfDevice) return false;
    const trimmed = query.trim().toLowerCase();
    if (!trimmed) return true;
    const haystack = [
      "this device",
      selfShortHost,
      selfKnown?.hostname ?? "",
      selfDevice.mac,
      selfDevice.mac.replaceAll(":", ""),
      selfDevice.source_ip ?? "",
    ]
      .join(" ")
      .toLowerCase();
    return trimmed.split(/\s+/).every(token => haystack.includes(token));
  }, [showSelfOption, selfDevice, query, selfShortHost, selfKnown]);

  const filteredDevices = useMemo(() => {
    const base = showSelfOption && normalizedSelfMac
      ? devices.filter(item => item.mac !== normalizedSelfMac)
      : devices;
    return filterKnownDevices(base, query);
  }, [devices, query, showSelfOption, normalizedSelfMac]);

  const manualMac = useMemo(() => {
    if (!allowManualMac) return null;
    const parsed = normalizeMAC(query);
    if (!parsed) return null;
    if (showSelfOption && parsed === normalizedSelfMac) return null;
    if (filteredDevices.some(item => item.mac === parsed)) return null;
    return parsed;
  }, [allowManualMac, query, showSelfOption, normalizedSelfMac, filteredDevices]);

  if (!enabled) return null;

  const triggerDisplay = (() => {
    if (triggerLabel) {
      return {
        primary: triggerLabel,
        secondary: "",
        active: false,
        title: triggerLabel,
      };
    }
    if (selectedSelf && selfDevice) {
      const label = selfShortHost ? `This device · ${selfShortHost}` : `This device · ${selfDevice.mac}`;
      return {
        primary: label,
        secondary: "",
        active: true,
        title: `${label}${selfDevice.source_ip ? ` (${selfDevice.source_ip})` : ""}`,
      };
    }
    if (normalizedSelectedMac) {
      const host = stripLocalHostnameSuffix(selectedKnown?.hostname);
      const label = host ? `${host} · ${normalizedSelectedMac}` : normalizedSelectedMac;
      return {
        primary: label,
        secondary: "",
        active: Boolean(selectedKnown?.active),
        title: selectedKnown ? formatDeviceTitle(selectedKnown) : normalizedSelectedMac,
      };
    }
    return {
      primary: placeholder,
      secondary: "",
      active: false,
      title: placeholder,
    };
  })();

  function choose(selection: DeviceSelection) {
    setOpen(false);
    setQuery("");
    onSelect(selection);
    triggerRef.current?.focus({ preventScroll: true });
  }

  function handleKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (!(event.target instanceof HTMLElement)) return;
    const fromSearch = event.target === searchRef.current;

    if (fromSearch && event.key === "Enter" && manualMac && filteredDevices.length === 0 && !selfMatchesQuery) {
      event.preventDefault();
      choose({ kind: "device", mac: manualMac });
      return;
    }

    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return;
    if (fromSearch && (event.key === "Home" || event.key === "End")) return;
    const buttons = [...(listRef.current?.querySelectorAll<HTMLButtonElement>(".known-device-option") ?? [])];
    if (!buttons.length) return;
    const currentIndex = buttons.indexOf(event.target.closest<HTMLButtonElement>(".known-device-option")!);
    let next = currentIndex + (event.key === "ArrowDown" ? 1 : -1);
    if (event.key === "Home") next = 0;
    if (event.key === "End" || (fromSearch && event.key === "ArrowUp")) next = buttons.length - 1;
    event.preventDefault();
    buttons[Math.max(0, Math.min(buttons.length - 1, next))]?.focus();
  }

  const totalKnownCount = devices.length;
  const visibleOptionCount = filteredDevices.length + (selfMatchesQuery ? 1 : 0);
  const statusLine = loading && !loaded
    ? "Loading known devices…"
    : query.trim()
      ? `${visibleOptionCount} matching`
      : totalKnownCount > 0
        ? `${totalKnownCount} known device${totalKnownCount === 1 ? "" : "s"}`
        : unavailable
          ? "Known device list unavailable · enter a MAC manually"
          : "No known devices yet";

  return (
    <div className={`known-device-picker inline-flex min-w-0 max-w-full items-center gap-1 ${className}`}>
      <Popover
        open={open}
        onOpenChange={next => {
          if (next) {
            setQuery("");
            void refresh();
          }
          setOpen(next);
        }}
      >
        <Popover.Trigger
          render={
            <Button
              ref={triggerRef}
              id={id}
              type="button"
              disabled={disabled}
              title={triggerDisplay.title}
              aria-label={ariaLabel ?? `Select device: ${triggerDisplay.primary}`}
              className={`known-device-trigger max-w-full min-w-0 justify-between gap-2 bg-kumo-control font-normal text-kumo-default disabled:bg-kumo-control/50 ${
                compact ? "h-8 max-w-[18rem] shrink px-2.5 text-xs max-sm:min-h-11" : "w-full"
              }`}
            />
          }
        >
          <span className="flex min-w-0 items-center gap-1.5">
            {triggerLabel ? (
              <DesktopIcon className="size-3.5 shrink-0 text-kumo-subtle" aria-hidden />
            ) : (
              <span
                className={`size-2 shrink-0 rounded-full ${
                  triggerDisplay.active
                    ? "bg-kumo-success"
                    : normalizedSelectedMac
                      ? "bg-kumo-line"
                      : "bg-kumo-subtle/50"
                }`}
                aria-hidden="true"
              />
            )}
            <span className="min-w-0 truncate">{triggerDisplay.primary}</span>
          </span>
          <CaretUpDownIcon className="shrink-0 text-kumo-subtle" size={compact ? 14 : 16} aria-hidden />
        </Popover.Trigger>

        <Popover.Portal container={getPopupLayer()}>
          <Popover.Positioner anchor={triggerRef} side="bottom" align={align} sideOffset={6} positionMethod="fixed">
            <Popover.Popup
              render={<div ref={popupRef} />}
              initialFocus={interaction => (interaction === "touch" ? popupRef.current : searchRef.current)}
              className={`known-device-popover max-h-[min(var(--available-height),26rem)] w-[min(24rem,calc(100vw-24px))] gap-0 overflow-hidden p-1.5 text-sm outline-0 transition-opacity data-starting-style:scale-none data-ending-style:scale-none ${floating}`}
            >
              <Popover.Title className="sr-only">Choose a device</Popover.Title>
              <div className="flex min-h-0 flex-col" onKeyDown={handleKeyDown}>
                <InputGroup className="known-device-search w-full flex-none">
                  <InputGroup.Addon>
                    <MagnifyingGlassIcon aria-hidden />
                  </InputGroup.Addon>
                  <InputGroup.Input
                    ref={searchRef}
                    role="searchbox"
                    aria-label="Search devices by hostname, MAC, or IP"
                    placeholder="Search hostname, MAC, or IP…"
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    value={query}
                    onChange={event => {
                      setQuery(event.target.value);
                      if (listRef.current) listRef.current.scrollTop = 0;
                    }}
                  />
                  {query && (
                    <InputGroup.Addon align="end" className="pr-1">
                      <InputGroup.Button
                        shape="square"
                        icon={XIcon}
                        aria-label="Clear search"
                        onClick={() => {
                          setQuery("");
                          searchRef.current?.focus();
                        }}
                      />
                    </InputGroup.Addon>
                  )}
                </InputGroup>

                <div className="mx-1.5 mt-2 mb-1 flex flex-none items-center justify-between gap-2 border-b border-kumo-hairline pb-1.5 text-xs text-kumo-subtle">
                  <span role="status" className="min-w-0 truncate">
                    {statusLine}
                  </span>
                  <button
                    type="button"
                    disabled={loading}
                    onClick={() => void refresh()}
                    aria-label="Refresh known devices"
                    title="Refresh known devices"
                    className="inline-flex size-5 shrink-0 cursor-pointer items-center justify-center rounded text-kumo-subtle outline-none hover:bg-kumo-tint hover:text-kumo-default disabled:cursor-default disabled:opacity-50 focus-visible:ring-2 focus-visible:ring-kumo-brand"
                  >
                    <ArrowsClockwiseIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden />
                  </button>
                </div>

                <div
                  ref={listRef}
                  className="known-device-list grid min-h-0 gap-0.5 overflow-y-auto overscroll-contain [scrollbar-gutter:stable]"
                >
                  {showSelfOption && selfDevice && selfMatchesQuery && (
                    <button
                      type="button"
                      data-device-option="self"
                      aria-pressed={selectedSelf}
                      onClick={() => choose({ kind: "self" })}
                      className={`known-device-option flex w-full cursor-pointer items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left outline-none hover:bg-kumo-tint focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                        selectedSelf ? "bg-kumo-info-tint" : ""
                      }`}
                    >
                      <span className="flex min-w-0 items-start gap-2">
                        <span className="mt-1.5 size-2 shrink-0 rounded-full bg-kumo-success" aria-hidden="true" />
                        <span className="grid min-w-0 gap-0.5">
                          <span className="truncate font-medium text-kumo-default">
                            This device{selfShortHost ? ` · ${selfShortHost}` : ""}
                          </span>
                          <span className="truncate font-mono text-xs text-kumo-subtle">
                            {selfDevice.mac}
                            {selfDevice.source_ip ? ` · ${selfDevice.source_ip}` : ""}
                          </span>
                        </span>
                      </span>
                      {selectedSelf && <CheckIcon className="shrink-0 text-kumo-link" size={14} weight="bold" aria-hidden />}
                    </button>
                  )}

                  {filteredDevices.map(device => {
                    const isSelected = !selectedSelf && normalizedSelectedMac === device.mac;
                    const primary = deviceDisplayName(device);
                    const hasHost = Boolean(stripLocalHostnameSuffix(device.hostname));
                    const primaryIP = devicePrimaryIP(device);
                    const setCount = device.client_sets?.length ?? 0;
                    const subtitleParts = [
                      hasHost ? device.mac : null,
                      primaryIP ?? null,
                      device.active && (device.active_flows ?? 0) > 0
                        ? `${device.active_flows!.toLocaleString()} active`
                        : null,
                    ].filter(Boolean);

                    return (
                      <button
                        key={device.mac}
                        type="button"
                        data-device-option={device.mac}
                        aria-pressed={isSelected}
                        title={formatDeviceTitle(device)}
                        onClick={() => choose({ kind: "device", mac: device.mac, device })}
                        className={`known-device-option flex w-full cursor-pointer items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left outline-none hover:bg-kumo-tint focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                          isSelected ? "bg-kumo-info-tint" : ""
                        }`}
                      >
                        <span className="flex min-w-0 items-start gap-2">
                          <span
                            className={`mt-1.5 size-2 shrink-0 rounded-full bg-kumo-success ${device.active ? "" : "invisible"}`}
                            aria-hidden="true"
                            title={device.active ? "Active traffic" : undefined}
                          />
                          <span className="grid min-w-0 gap-0.5">
                            <span className={`truncate font-medium text-kumo-default ${hasHost ? "" : "font-mono text-xs"}`}>
                              {primary}
                            </span>
                            {subtitleParts.length > 0 && (
                              <span className="truncate font-mono text-xs text-kumo-subtle">
                                {subtitleParts.join(" · ")}
                              </span>
                            )}
                          </span>
                        </span>

                        <span className="flex shrink-0 items-center gap-1.5">
                          {setCount > 0 && (
                            <Badge variant="secondary" className="tabular-nums">
                              {setCount} {setCount === 1 ? "rule" : "rules"}
                            </Badge>
                          )}
                          {device.mitm_override === true && <Badge variant="success">MITM</Badge>}
                          {device.mitm_override === false && <Badge variant="secondary">No MITM</Badge>}
                          {isSelected && <CheckIcon className="shrink-0 text-kumo-link" size={14} weight="bold" aria-hidden />}
                        </span>
                      </button>
                    );
                  })}

                  {manualMac && (
                    <button
                      type="button"
                      data-device-option="manual-mac"
                      onClick={() => choose({ kind: "device", mac: manualMac })}
                      className="known-device-option flex w-full cursor-pointer items-center gap-2 rounded-md px-2.5 py-2 text-left outline-none hover:bg-kumo-tint focus-visible:ring-2 focus-visible:ring-kumo-brand"
                    >
                      <PlusCircleIcon className="size-4 shrink-0 text-kumo-link" aria-hidden />
                      <span className="grid min-w-0 gap-0.5">
                        <span className="truncate text-sm font-medium text-kumo-default">
                          Use MAC <code className="font-mono">{manualMac}</code>
                        </span>
                        <span className="text-xs text-kumo-subtle">Configure offline or unseen device</span>
                      </span>
                    </button>
                  )}
                </div>

                {visibleOptionCount === 0 && !manualMac && (
                  <p className="px-2.5 py-3 text-xs text-kumo-subtle">
                    {query.trim()
                      ? allowManualMac
                        ? "No matching devices. Enter a full MAC address (e.g. 02:00:00:00:00:10) to configure it manually."
                        : "No matching devices."
                      : allowManualMac
                        ? "No known devices reported yet. Enter a MAC address (e.g. 02:00:00:00:00:10) above."
                        : "No known devices reported yet."}
                  </p>
                )}
              </div>
            </Popover.Popup>
          </Popover.Positioner>
        </Popover.Portal>
      </Popover>
      {showSelfOption && normalizedSelectedMac && !selectedSelf && (
        <Button
          type="button"
          size="sm"
          variant="ghost"
          disabled={disabled}
          data-return-self=""
          className="shrink-0 gap-1 px-1.5 text-xs text-kumo-link max-sm:min-h-11 pointer-coarse:min-h-11"
          onClick={() => choose({ kind: "self" })}
        >
          <ArrowBendUpLeftIcon aria-hidden size={15} weight="bold" />
          Back to this device
        </Button>
      )}
    </div>
  );
}
