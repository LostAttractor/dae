import { memo, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { floating } from "../ui.ts";
import { errorMessage } from "../api.ts";
import { InlineNotice } from "../notice.tsx";
import { Popover } from "@cloudflare/kumo/components/popover";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { InputGroup } from "@cloudflare/kumo/components/input-group";
import {
  ArrowCounterClockwiseIcon,
  ArrowDownLeftIcon,
  CaretDownIcon,
  CpuIcon,
  MagnifyingGlassIcon,
  PauseIcon,
  PlayIcon,
  QuestionIcon,
  ProhibitIcon,
  PulseIcon,
  ShieldCheckIcon,
  TerminalWindowIcon,
  TrashIcon,
  WarningCircleIcon,
  XIcon,
} from "@phosphor-icons/react";
import { useFilterCompletion } from "./filter-completion.tsx";
import { DeviceSelector } from "./device-selector.tsx";
import {
  canMatchFlowLocally,
  filterToChips,
  type FilterChip,
  removeFilterChip,
  toggleFilterChipNegation,
} from "./filter.ts";
import { useObserveSelector } from "./store.ts";
import type { ObserveCapabilities, ObserveStore } from "./types.ts";
import { isInboundFlow } from "./types.ts";
import { STREAM_STATUS_META } from "./ui-shared.ts";

const StreamEventRate = memo(function StreamEventRate({ store }: { store: ObserveStore }) {
  const eventsPerSec = useObserveSelector(store, s => s.eventsPerSec, Object.is);
  if (eventsPerSec <= 0) return null;
  return <span className="hidden opacity-85 2xl:inline"> · {eventsPerSec}/s</span>;
});

const quickFilterClass = "h-7 gap-1 rounded-md px-2 text-xs aria-pressed:bg-kumo-info-tint aria-pressed:ring-kumo-brand sm:aria-[pressed=false]:bg-transparent sm:aria-[pressed=false]:shadow-none sm:aria-[pressed=false]:ring-0";

function KernelCaptureNotice({ store, capabilities }: { store: ObserveStore; capabilities: ObserveCapabilities }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const supported = capabilities.kernel_flow_events_supported;
  const configured = capabilities.kernel_flow_events_configured;

  async function enable() {
    setBusy(true);
    setError("");
    try {
      await store.setKernelFlowEvents(true);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div id="kernel-capture-notice" className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-kumo-hairline pt-1.5 text-xs">
      <InlineNotice tone="info">
        {capabilities.kernel_flow_events_error || (!supported
          ? "This router does not support kernel flow capture."
          : configured
            ? "Kernel flow capture is configured but currently inactive."
            : "Kernel flow capture is off. Enabling it records new kernel connections from that point on.")}
      </InlineNotice>
      {supported && !configured && (
        <Button type="button" variant="secondary" size="sm" className="h-7 rounded-md px-2 text-xs max-sm:min-h-11" disabled={busy} onClick={enable}>
          {busy ? "Enabling…" : "Enable kernel capture"}
        </Button>
      )}
      {error && <p className="w-full text-kumo-danger" role="alert">{error}</p>}
    </div>
  );
}

export interface FilterBarProps {
  liveShortcuts?: boolean;
  store: ObserveStore;
  onClearHistory?: () => void;
  showDeviceSelector?: boolean;
  captureControls?: ReactNode;
  contextControls?: ReactNode;
  phonePanes?: ReactNode;
  compactMobile?: boolean;
}

export function FilterBar({
  liveShortcuts = false,
  store,
  onClearHistory,
  showDeviceSelector = true,
  captureControls,
  contextControls,
  phonePanes,
  compactMobile = false,
}: FilterBarProps) {
  const state = useObserveSelector(store, s => ({
    filter: s.filter,
    pinnedFilter: s.pinnedFilter,
    filterDraft: s.filterDraft,
    filterDraftError: s.filterDraftError,
    streamStatus: s.streamStatus,
    streamError: s.streamError,
    paused: s.paused,
    capabilities: s.capabilities,
    droppedCount: s.droppedCount,
    hasInbound:
      (s.stats?.summary?.inbound_flows ?? 0) > 0 ||
      Boolean(s.topology?.interfaces?.some(iface => (iface.inbound_flows ?? 0) > 0)) ||
      s.flows.some(isInboundFlow),
  }));
  const { pinnedFilter, filterDraft, filterDraftError: inputError, hasInbound } = state;
  const [toolsOpen, setToolsOpen] = useState(false);
  const [tabletQuery] = useState(() => matchMedia("(pointer: coarse) and (40rem <= width < 72rem)"));
  const [phoneQuery] = useState(() => matchMedia("(max-width: 39.999rem)"));
  const [tabletWidth, setTabletWidth] = useState(tabletQuery.matches);
  const [phoneWidth, setPhoneWidth] = useState(phoneQuery.matches);
  const compactPhoneTools = Boolean(phonePanes || (compactMobile && phoneWidth));
  const compactLive = Boolean(onClearHistory && tabletWidth && !compactPhoneTools);
  useEffect(() => {
    const syncTablet = () => setTabletWidth(tabletQuery.matches);
    const syncPhone = () => setPhoneWidth(phoneQuery.matches);
    tabletQuery.addEventListener("change", syncTablet);
    phoneQuery.addEventListener("change", syncPhone);
    syncTablet();
    syncPhone();
    return () => {
      tabletQuery.removeEventListener("change", syncTablet);
      phoneQuery.removeEventListener("change", syncPhone);
    };
  }, [tabletQuery, phoneQuery]);
  const inputRef = useRef<HTMLInputElement>(null);
  const showTools = !compactPhoneTools || toolsOpen;

  const chips = filterToChips(pinnedFilter);
  const inlineDeviceScope = showDeviceSelector && !filterDraft && chips.length === 1 && chips[0]?.field === "device_ids" && !chips[0].negated;
  // Debounce brief transient reconnects (~900ms grace window) so minor hiccups never flash or jitter status pills.
  const [shownStreamStatus, setShownStreamStatus] = useState(state.streamStatus);
  useEffect(() => {
    if (state.streamStatus === "reconnecting" && shownStreamStatus === "live") {
      const timer = setTimeout(() => setShownStreamStatus("reconnecting"), 900);
      return () => clearTimeout(timer);
    }
    setShownStreamStatus(state.streamStatus);
  }, [state.streamStatus, shownStreamStatus]);
  const badge = STREAM_STATUS_META[shownStreamStatus];

  const completion = useFilterCompletion(filterDraft, store.setFilterDraft, inputRef);

  useEffect(() => {
    if (!liveShortcuts) return;
    function onKeyDown(event: KeyboardEvent) {
      const { key, target } = event;
      if ((key !== "/" && key !== " ") || event.defaultPrevented || event.isComposing ||
          event.altKey || event.ctrlKey || event.metaKey || !(target instanceof Element)) return;
      if (target.closest("input, textarea, select, [contenteditable]:not([contenteditable=false]), [role=textbox], [role=combobox], #popup-layer, [role=dialog], [role=menu], [role=listbox]") ||
          document.querySelector('dialog[open], [aria-modal="true"]:not([hidden])')) return;
      if (key === "/") {
        const input = inputRef.current;
        if (!input?.checkVisibility() || (document.fullscreenElement && !document.fullscreenElement.contains(input))) return;
        event.preventDefault();
        input.focus();
      } else {
        if (event.shiftKey || target.closest("button, a[href], summary, [role=button], [role=tab], [role=switch], [role=slider], [role=checkbox], [role=radio]")) return;
        event.preventDefault();
        if (!event.repeat) store.setPaused(!store.getState().paused);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [liveShortcuts, store]);

  function submitToken(event: FormEvent) {
    event.preventDefault();
    // Keep typing after either Enter or a click on Add, including during validation.
    inputRef.current?.focus();
    void store.commitFilterDraft();
  }

  function editExprChip(chip: FilterChip) {
    store.setFilterAndDraft(removeFilterChip(pinnedFilter, chip), String(chip.value));
    inputRef.current?.focus();
  }

  function toggleDatapath(dp: "kernel" | "userspace" | "mitm") {
    const current = pinnedFilter.datapaths ?? [];
    const exists = current.includes(dp);
    const next = exists ? current.filter(v => v !== dp) : [...current, dp];
    store.patchFilter({ datapaths: next.length ? next : undefined });
  }

  function toggleVerdict(verdict: "direct" | "proxy" | "block" | "mitm") {
    const current = pinnedFilter.verdicts ?? [];
    const exists = current.includes(verdict);
    const next = exists ? current.filter(v => v !== verdict) : [...current, verdict];
    store.patchFilter({ verdicts: next.length ? next : undefined });
  }

  function toggleInbound() {
    const current = pinnedFilter.directions ?? [];
    const exists = current.includes("inbound");
    const next = exists ? current.filter(v => v !== "inbound") : [...current, "inbound" as const];
    store.patchFilter({ directions: next.length ? next : undefined });
  }

  const filterChips = chips.length > 0 && (
    <div className={inlineDeviceScope ? "observe-filter-chips inline-flex" : "observe-filter-chips flex flex-wrap items-center gap-1.5 border-t border-kumo-hairline pt-1.5"}>
      {chips.map(chip => {
        const isExprChip = chip.field === "expr";
        return (
          <span
            key={chip.id}
            data-negated={chip.negated ? "true" : undefined}
            data-chip-field={chip.field}
            className={inlineDeviceScope ? "inline-flex items-center rounded-md bg-kumo-control px-1 ring-1 ring-inset ring-kumo-line" : `inline-flex h-6 min-w-0 max-w-full items-center gap-1 rounded-md px-2 font-mono text-xs ring-1 ring-inset ${
              chip.negated
                ? "bg-kumo-danger/10 text-kumo-danger ring-kumo-danger/35"
                : isExprChip
                  ? "bg-kumo-info-tint/70 text-kumo-info ring-kumo-brand/35"
                  : "bg-kumo-recessed text-kumo-default ring-kumo-line"
            }`}
          >
            {isExprChip ? (
              <button
                type="button"
                data-chip-edit-expr="true"
                title={filterDraft ? `${chip.value} · Add or clear the input to edit` : `Edit ${chip.value}`}
                disabled={Boolean(filterDraft)}
                onClick={() => editExprChip(chip)}
                className="min-w-0 cursor-pointer truncate text-left underline-offset-2 enabled:hover:underline disabled:cursor-default focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
              >
                {chip.label}
              </button>
            ) : (
              <span title={chip.label} className={`min-w-0 truncate ${inlineDeviceScope ? "sr-only" : ""} ${chip.negated ? "line-through decoration-kumo-danger/60" : ""}`}>
                {chip.label}
              </span>
            )}
            {chip.invertible && (
              <button
                type="button"
                data-chip-invert={chip.id}
                aria-label={chip.negated ? `Include filter ${chip.label}` : `Exclude filter ${chip.label}`}
                title={chip.negated ? "Restore to Include" : "Exclude (NOT)"}
                className={`ml-0.5 inline-flex size-4 shrink-0 cursor-pointer items-center justify-center rounded transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                  chip.negated
                    ? "text-kumo-danger hover:bg-kumo-danger/15"
                    : "text-kumo-subtle hover:bg-kumo-danger/12 hover:text-kumo-danger"
                }`}
                onClick={() => store.setFilter(toggleFilterChipNegation(pinnedFilter, chip))}
              >
                {chip.negated ? (
                  <ArrowCounterClockwiseIcon size={11} weight="bold" aria-hidden />
                ) : (
                  <ProhibitIcon size={11} aria-hidden />
                )}
              </button>
            )}
            <span className="h-3 w-px bg-kumo-hairline/80" aria-hidden />
            <button
              type="button"
              aria-label={`Remove filter ${chip.label}`}
              title={inlineDeviceScope ? "Return to all devices" : "Remove filter"}
              className={`inline-flex ${inlineDeviceScope ? "h-7 px-2 text-xs" : "size-4"} shrink-0 cursor-pointer items-center justify-center rounded transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand ${
                chip.negated
                  ? "text-kumo-danger/80 hover:bg-kumo-danger/15 hover:text-kumo-danger"
                  : "text-kumo-subtle hover:bg-kumo-tint hover:text-kumo-default"
              }`}
              onClick={() => store.setFilter(removeFilterChip(pinnedFilter, chip))}
            >
              {inlineDeviceScope ? "Reset" : <XIcon size={10} weight="bold" aria-hidden />}
            </button>
          </span>
        );
      })}
      {!inlineDeviceScope && <button
        type="button"
        className="ml-1 cursor-pointer text-xs text-kumo-link underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
        onClick={() => store.resetFilter()}
      >
        Reset all
      </button>}
    </div>
  );

  const streamControls = (
    <>
      <span className="inline-flex items-center gap-1 text-xs tabular-nums" title={state.streamError ?? undefined}>
        <Badge
          variant={badge.variant}
          className={`h-7 rounded-md px-2 text-xs ${badge.variant === "warning" ? "text-kumo-default" : ""}`}
        >
          {shownStreamStatus === "live" && <span aria-hidden className="hidden size-1.5 shrink-0 rounded-full bg-current sm:inline-block" />}
          <span>{badge.label}</span>
          {shownStreamStatus === "live" ? <StreamEventRate store={store} /> : null}
        </Badge>
        {state.streamError && shownStreamStatus !== "live" && (
          <span className="sr-only" role="alert">
            {state.streamError}
          </span>
        )}
        {state.droppedCount > 0 && (
          <Badge variant="warning" className="h-7 rounded-md px-2 text-xs text-kumo-default">
            Drop {state.droppedCount.toLocaleString()}
          </Badge>
        )}
      </span>
      <Button
        id="observe-pause-toggle"
        aria-keyshortcuts={liveShortcuts ? "Space" : undefined}
        title={liveShortcuts ? (state.paused ? "Resume Live (Space)" : "Pause Live (Space)") : undefined}
        type="button"
        size="sm"
        variant={state.paused ? "primary" : "secondary"}
        className="h-7 rounded-md px-2 text-xs max-sm:min-h-11"
        onClick={() => store.setPaused(!state.paused)}
      >
        {state.paused ? <PlayIcon size={13} className="max-sm:hidden" aria-hidden /> : <PauseIcon size={13} className="max-sm:hidden" aria-hidden />}
        {state.paused ? "Resume" : "Pause"}
      </Button>
    </>
  );

  const clearHistory = onClearHistory && (
    <Button
      id="observe-clear-flows"
      type="button"
      size="sm"
      variant="ghost"
      className="h-7 rounded-md px-2 text-xs text-kumo-subtle hover:text-kumo-danger"
      onClick={onClearHistory}
      title="Clear local traffic history"
      aria-label="Clear history (local traffic)"
    >
      <TrashIcon size={13} aria-hidden />
      <span className={compactLive ? undefined : "hidden xl:inline"}>Clear history</span>
    </Button>
  );
  const streamTools = (
    <div hidden={!showTools} className="ml-auto flex flex-wrap items-center gap-1.5" role="group" aria-label="Stream controls">
      {captureControls}
      {captureControls && <span className="hidden h-4 w-px shrink-0 bg-kumo-hairline sm:inline-block" aria-hidden />}
      {!compactPhoneTools && streamControls}
      {!compactLive && clearHistory && (
        <>
          <span className="hidden h-4 w-px shrink-0 bg-kumo-hairline xl:inline-block" aria-hidden />
          {clearHistory}
        </>
      )}
    </div>
  );

  const inlineToolbarDevice = Boolean(showDeviceSelector && !compactLive && !compactPhoneTools && !contextControls);

  return (
    <div data-compact-live={compactLive || undefined} className="observe-filter-bar grid gap-1 rounded-lg bg-kumo-base px-2 py-1.5 ring-1 ring-inset ring-kumo-line">
      <div className="flex flex-wrap items-center gap-1.5">
        <form className="relative grid min-w-0 flex-[1_1_14rem] gap-1 lg:flex-[0_1_clamp(14rem,20vw,22rem)]" onSubmit={submitToken}>
          <InputGroup size="sm" className="observe-search-group h-7 min-w-0 flex-1 overflow-hidden rounded-md">
            <InputGroup.Addon className="pl-2 pr-1">
              <MagnifyingGlassIcon size={13} className="text-kumo-subtle" aria-hidden />
            </InputGroup.Addon>
            <InputGroup.Input
              ref={inputRef}
              id="observe-filter-input"
              aria-keyshortcuts={liveShortcuts ? "/" : undefined}
              title={liveShortcuts ? "Search flows (/)" : undefined}
              aria-label="Filter flows or enter dae predicate expression"
              placeholder="Search flows or enter a filter"
              aria-invalid={Boolean(inputError)}
              aria-describedby={inputError ? "observe-filter-error" : undefined}
              value={filterDraft}
              {...completion.inputProps}
              spellCheck={false}
              autoCapitalize="none"
              className="h-full text-xs placeholder:text-kumo-subtle!"
            />
            <InputGroup.Addon align="end" className="h-full gap-0 pr-0">
              {filterDraft && (
                <InputGroup.Button
                  type="button"
                  variant="ghost"
                  aria-label="Clear filter input"
                  className="h-full rounded-none px-1.5 text-kumo-subtle hover:text-kumo-default"
                  onClick={() => { store.setFilterDraft(""); inputRef.current?.focus(); }}
                >
                  <XIcon size={12} aria-hidden />
                </InputGroup.Button>
              )}
              <Popover>
                <Popover.Trigger render={<InputGroup.Button type="button" variant="ghost" aria-label="Filter examples" />}>
                  <QuestionIcon size={15} aria-hidden />
                </Popover.Trigger>
                <Popover.Content container={document.getElementById("popup-layer") ?? undefined} align="end" sideOffset={6}
                  className={`grid max-w-[calc(100vw-2rem)] gap-1.5 p-3 text-xs ${floating}`}>
                  <Popover.Title className="font-semibold">Filter examples</Popover.Title>
                  <span>Type to filter live. Add or Enter keeps a condition.</span>
                  <span>Press Tab to complete an expression.</span>
                  {liveShortcuts && <span>Press / to search or Space to pause and resume Live.</span>}
                  <span>Destination port · <code>dport:443</code></span>
                  <span>Exclude a country · <code>-country:CN</code></span>
                  <span>Error flows · <code>error:true</code></span>
                  <span>Inbound traffic · <code>direction:inbound</code></span>
                  <span>Interface / bridge · <code>in:br-lan</code> · <code>bridge_port:wlan0</code></span>
                  <span>Domain suffix · <code>domain(suffix:example.com)</code></span>
                </Popover.Content>
              </Popover>
              <InputGroup.Button
                type="submit"
                title="Keep this filter and enter another"
                variant="ghost"
                className="h-full rounded-none rounded-r-md border-l border-kumo-line bg-kumo-control px-2.5 text-xs font-medium text-kumo-default hover:bg-kumo-tint"
              >
                Add
              </InputGroup.Button>
            </InputGroup.Addon>
          </InputGroup>
          {completion.listbox}
          {inputError && <p id="observe-filter-error" role="alert" className="text-xs text-kumo-danger">{inputError}</p>}
        </form>

        {compactPhoneTools && (
          <>
            {phonePanes}
            <Button
              type="button"
              size="sm"
              variant={toolsOpen ? "primary" : "secondary"}
              className="min-h-9 gap-1.5"
              aria-expanded={toolsOpen}
              aria-controls="live-quick-filters live-context-tools"
              onClick={() => setToolsOpen(!toolsOpen)}
            >
              <span>Tools</span>
              {chips.length > 0 && !toolsOpen && (
                <span className="inline-flex min-w-4 items-center justify-center rounded-full bg-kumo-brand px-1 font-mono text-[10px] font-semibold text-white tabular-nums">
                  {chips.length}
                </span>
              )}
            </Button>
          </>
        )}
        {inlineToolbarDevice && (
          <DeviceSelector store={store} inline={false} scopeActions={inlineDeviceScope ? filterChips : undefined} />
        )}
        <div id={compactPhoneTools ? "live-quick-filters" : undefined} hidden={!showTools} className="flex flex-wrap items-center gap-1 sm:gap-0.5 sm:rounded-md sm:bg-kumo-recessed sm:px-0.5" role="group" aria-label="Quick flow filters">
          <Button
            type="button"
            size="sm"
            aria-pressed={pinnedFilter.active_only ?? false}
            variant="secondary"
            className={quickFilterClass}
            onClick={() => store.patchFilter({ active_only: !pinnedFilter.active_only || undefined })}
          >
            <PulseIcon size={14} aria-hidden className="hidden shrink-0 sm:block text-kumo-success" />
            Active
          </Button>
          <Button
            id="observe-filter-kernel"
            type="button"
            size="sm"
            aria-pressed={pinnedFilter.datapaths?.includes("kernel") ?? false}
            variant="secondary"
            className={quickFilterClass}
            onClick={() => toggleDatapath("kernel")}
          >
            <CpuIcon size={14} aria-hidden className="hidden shrink-0 sm:block text-kumo-subtle" />
            Kernel
          </Button>
          <Button
            id="observe-filter-userspace"
            type="button"
            size="sm"
            aria-pressed={pinnedFilter.datapaths?.includes("userspace") ?? false}
            variant="secondary"
            className={quickFilterClass}
            onClick={() => toggleDatapath("userspace")}
          >
            <TerminalWindowIcon size={14} aria-hidden className="hidden shrink-0 sm:block text-kumo-subtle" />
            Userspace
          </Button>
          <Button
            type="button"
            size="sm"
            aria-pressed={pinnedFilter.verdicts?.includes("block") ?? false}
            variant="secondary"
            className={quickFilterClass}
            onClick={() => toggleVerdict("block")}
          >
            <ProhibitIcon size={14} aria-hidden className="hidden shrink-0 sm:block text-kumo-danger" />
            Blocked
          </Button>
          <Button
            type="button"
            size="sm"
            aria-pressed={pinnedFilter.mitm_only ?? false}
            variant="secondary"
            className={quickFilterClass}
            onClick={() => store.patchFilter({ mitm_only: !pinnedFilter.mitm_only || undefined })}
          >
            <ShieldCheckIcon size={14} aria-hidden className="hidden shrink-0 sm:block text-(--chart-upload)" />
            MITM
          </Button>
          <Button
            id="observe-filter-errors"
            type="button"
            size="sm"
            aria-pressed={pinnedFilter.has_error ?? false}
            variant="secondary"
            className={`${quickFilterClass}${compactLive ? " hidden" : ""}`}
            onClick={() => store.patchFilter({ has_error: !pinnedFilter.has_error || undefined })}
          >
            <WarningCircleIcon size={14} aria-hidden className="hidden shrink-0 sm:block text-(--chart-error)" />
            Errors
          </Button>
          {(hasInbound || pinnedFilter.directions?.includes("inbound")) && (
            <Button
              id="observe-filter-inbound"
              type="button"
              size="sm"
              aria-pressed={pinnedFilter.directions?.includes("inbound") ?? false}
              variant="secondary"
              className={quickFilterClass}
              onClick={toggleInbound}
            >
              <ArrowDownLeftIcon size={14} aria-hidden className="hidden shrink-0 sm:block text-kumo-info" />
              Inbound
            </Button>
          )}
        </div>

        {!compactLive && streamTools}
      </div>

      {(!inlineToolbarDevice && (showDeviceSelector || contextControls || compactPhoneTools)) && (
        <div
          hidden={Boolean(compactMobile && phoneWidth && !phonePanes && !toolsOpen)}
          className="observe-context-bar flex min-w-0 flex-wrap items-center justify-between gap-1.5 border-t border-kumo-hairline pt-1.5"
        >
          {showDeviceSelector ? <DeviceSelector store={store} inline scopeActions={inlineDeviceScope ? filterChips : undefined} /> : <span />}
          {compactLive && streamTools}
          {compactPhoneTools && <div className="ml-auto flex flex-wrap items-center gap-1.5">{streamControls}</div>}
          {compactLive && contextControls && (
            <Button type="button" size="sm" variant="secondary" aria-label="View options" aria-expanded={toolsOpen}
              aria-controls="live-context-tools" onClick={() => setToolsOpen(!toolsOpen)}>
              View <CaretDownIcon size={13} aria-hidden className={toolsOpen ? "rotate-180" : undefined} />
            </Button>
          )}
          {contextControls && (
            <div id={compactPhoneTools || compactLive ? "live-context-tools" : undefined} hidden={compactLive ? !toolsOpen : !showTools}
              className={`flex max-w-full flex-wrap items-center gap-1.5 ${compactLive ? "col-span-full border-t border-kumo-hairline pt-1" : "ml-auto"}`}>
              {contextControls}
              {compactLive && clearHistory}
            </div>
          )}
        </div>
      )}

      {!inlineDeviceScope && filterChips}

      {captureControls && state.capabilities && !state.capabilities.kernel_flow_events_enabled &&
        state.filter.datapaths?.includes("kernel") && !state.filter.exclude?.datapaths?.includes("kernel") && (
          <KernelCaptureNotice store={store} capabilities={state.capabilities} />
        )}
      {!canMatchFlowLocally(state.filter) && (
        <p className="text-xs text-kumo-subtle">This filter uses router-side matching. Results include live matches and available router history.</p>
      )}
    </div>
  );
}
