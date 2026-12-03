import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { Checkbox } from "@cloudflare/kumo/components/checkbox";
import { Input } from "@cloudflare/kumo/components/input";
import { Meter } from "@cloudflare/kumo/components/meter";
import { Popover } from "@cloudflare/kumo/components/popover";
import { Select } from "@cloudflare/kumo/components/select";
import { Switch } from "@cloudflare/kumo/components/switch";
import {
  DownloadSimpleIcon,
  SlidersHorizontalIcon,
  TrashIcon,
  XIcon,
} from "@phosphor-icons/react";
import { errorMessage, request } from "../api.ts";
import { InlineNotice, StatusBanner } from "../notice.tsx";
import { bytes } from "../traffic-data.ts";
import { floating } from "../ui.ts";
import {
  KEYLOG_LEGS,
  MAX_BODY_BYTE_OPTIONS,
  parseHostsInput,
  parsePortsInput,
  type KeylogLeg,
} from "./inspect-helpers.ts";
import { createBrowserObserveStream } from "./stream.ts";
import { clearServerL7, downloadKeylog } from "./export-helpers.ts";
import { useObserveSelector } from "./store.ts";
import type {
  InspectStatus,
  InspectUpdateRequest,
  KeylogStatus,
  KeylogUpdateRequest,
  ObserveStore,
} from "./types.ts";

export interface CaptureControlsProps {
  store: ObserveStore;
}

export function CaptureControls({ store }: CaptureControlsProps) {
  const state = useObserveSelector(store, s => ({
    capabilities: s.capabilities,
    streamStatus: s.streamStatus,
  }));
  const anchorRef = useRef<HTMLDivElement>(null);
  const mountedRef = useRef(true);
  const inspectRead = useRef<Promise<unknown> | null>(null);
  const keylogRead = useRef<Promise<unknown> | null>(null);
  const pollingCapabilities = useRef(false);
  const draftDirty = useRef(false);

  const [popoverOpen, setPopoverOpen] = useState(false);
  const [kernelBusy, setKernelBusy] = useState(false);
  const [kernelError, setKernelError] = useState<string | null>(null);

  // Runtime L7 Inspect state
  const [inspectStatus, setInspectStatus] = useState<InspectStatus | null>(null);
  const [inspectLoading, setInspectLoading] = useState(false);
  const [inspectSaving, setInspectSaving] = useState(false);
  const [inspectActionError, setInspectActionError] = useState<string | null>(null);
  const [inspectReadError, setInspectReadError] = useState<string | null>(null);
  const inspectError = inspectActionError ?? inspectReadError;
  const [inspectFeedback, setInspectFeedback] = useState<string | null>(null);

  const [draftHosts, setDraftHosts] = useState("");
  const [draftPorts, setDraftPorts] = useState("");
  const [draftCaptureBody, setDraftCaptureBody] = useState(false);
  const [draftMaxBodyBytes, setDraftMaxBodyBytes] = useState("65536");
  const [draftRedactHeaders, setDraftRedactHeaders] = useState(true);

  // TLS Keylog state
  const [keylogStatus, setKeylogStatus] = useState<KeylogStatus | null>(null);
  const [keylogLoading, setKeylogLoading] = useState(false);
  const [keylogBusy, setKeylogBusy] = useState(false);
  const [keylogExporting, setKeylogExporting] = useState(false);
  const [keylogActionError, setKeylogActionError] = useState<string | null>(null);
  const [keylogReadError, setKeylogReadError] = useState<string | null>(null);
  const keylogError = keylogActionError ?? keylogReadError;
  const [keylogFeedback, setKeylogFeedback] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const keylogFeedbackRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const syncInspectDraft = useCallback((status: InspectStatus) => {
    draftDirty.current = false;
    setDraftHosts((status.config.hosts ?? []).join(", "));
    setDraftPorts((status.config.ports ?? []).join(", "));
    setDraftCaptureBody(status.config.capture_body);
    setDraftMaxBodyBytes(String(status.config.max_body_bytes ?? 65536));
    setDraftRedactHeaders(status.config.redact_headers ?? true);
  }, []);

  const receiveInspect = useCallback((status: InspectStatus) => {
    inspectRead.current = null;
    setInspectLoading(false);
    setInspectReadError(null);
    setInspectStatus(status);
    if (!draftDirty.current) syncInspectDraft(status);
  }, [syncInspectDraft]);
  const receiveKeylog = useCallback((status: KeylogStatus) => {
    keylogRead.current = null;
    setKeylogLoading(false);
    setKeylogReadError(null);
    setKeylogStatus(status);
  }, []);

  const refreshControls = useCallback((showLoading = true) => {
    if (showLoading) {
      // Each open must establish the router's current rules before allowing edits.
      draftDirty.current = false;
      setInspectStatus(null);
      setKeylogStatus(null);
      setInspectLoading(true);
      setKeylogLoading(true);
      setInspectReadError(null);
      setKeylogReadError(null);
    }
    async function read<T>(
      path: string, pending: { current: Promise<unknown> | null }, apply: (status: T) => void,
      loading: (value: boolean) => void, reportError: (message: string | null) => void,
    ) {
      if (!showLoading && pending.current) return;
      const response = request<T>(path);
      pending.current = response;
      const current = () => mountedRef.current && pending.current === response;
      try {
        const status = await response;
        if (current()) apply(status);
      } catch (err) {
        if (current()) {
          if (showLoading) reportError(errorMessage(err));
          loading(false);
          pending.current = null;
        }
      }
    }
    void read("/api/moon/inspect", inspectRead, receiveInspect, setInspectLoading, setInspectReadError);
    void read("/api/moon/keylog", keylogRead, receiveKeylog, setKeylogLoading, setKeylogReadError);
  }, [receiveInspect, receiveKeylog]);

  useEffect(() => {
    if (popoverOpen) refreshControls();
    else {
      setInspectActionError(null);
      setKeylogActionError(null);
    }
    const refresh = () => {
      if (document.hidden) return;
      if (popoverOpen) refreshControls(false);
      if (!pollingCapabilities.current) {
        pollingCapabilities.current = true;
        void store.refreshCapabilities().finally(() => { pollingCapabilities.current = false; });
      }
    };
    const timer = setInterval(refresh, 5000);
    window.addEventListener("focus", refresh);
    return () => {
      clearInterval(timer);
      window.removeEventListener("focus", refresh);
    };
  }, [popoverOpen, refreshControls, store]);

  useEffect(() => {
    const onToggleCapture = () => setPopoverOpen(prev => !prev);
    const onOpenCapture = (event: Event) => {
      const detail = (event as CustomEvent<{ handled?: boolean }>).detail;
      if (detail) detail.handled = true;
      setPopoverOpen(true);
    };
    window.addEventListener("dae-toggle-capture", onToggleCapture);
    window.addEventListener("dae-open-capture", onOpenCapture);
    window.dispatchEvent(new CustomEvent("dae-capture-ready"));
    return () => {
      window.removeEventListener("dae-toggle-capture", onToggleCapture);
      window.removeEventListener("dae-open-capture", onOpenCapture);
    };
  }, []);

  const kernelSupported = state.capabilities?.kernel_flow_events_supported ?? false;
  const kernelConfigured = state.capabilities?.kernel_flow_events_configured ?? false;
  const kernelEnabled = state.capabilities?.kernel_flow_events_enabled ?? false;
  const kernelWaiting = kernelConfigured && state.streamStatus === "live" && !kernelEnabled;
  const openInspect = popoverOpen ? inspectStatus : null;
  const openKeylog = popoverOpen ? keylogStatus : null;
  const mitmEnabled = openInspect?.mitm_enabled ?? state.capabilities?.mitm_enabled ?? true;
  const inspectActive = openInspect?.active ?? state.capabilities?.inspect_enabled ?? false;
  const keylogEnabled = openKeylog?.enabled ?? state.capabilities?.keylog_enabled ?? false;
  useEffect(() => {
    if (!popoverOpen || !keylogEnabled || keylogBusy) return;
    const stream = createBrowserObserveStream({
      requestBody: { channels: ["keylog_status"], throttle_ms: 1000 },
      onEvent: event => {
        if (event.keylog_status) receiveKeylog(event.keylog_status);
      },
    });
    stream.start();
    return () => stream.stop();
  }, [popoverOpen, keylogEnabled, keylogBusy, receiveKeylog]);

  const activeSources = [kernelEnabled && "Kernel", inspectActive && "L7", keylogEnabled && "TLS keys"].filter(Boolean);

  async function toggleKernel(next: boolean) {
    if (kernelBusy) return;
    setKernelBusy(true);
    setKernelError(null);
    try {
      await store.setKernelFlowEvents(next);
    } catch (err) {
      if (mountedRef.current) setKernelError(errorMessage(err));
    } finally {
      if (mountedRef.current) setKernelBusy(false);
    }
  }

  async function quickToggleInspect() {
    if (inspectSaving) return;
    const nextEnabled = !inspectActive;
    inspectRead.current = null;
    setInspectLoading(false);
    setInspectSaving(true);
    setInspectActionError(null);
    try {
      const updated = await request<InspectStatus>("/api/moon/inspect", "PUT", { enabled: nextEnabled });
      if (!mountedRef.current) return;
      receiveInspect(updated);
      setInspectFeedback(updated.active ? "L7 inspection enabled." : "L7 inspection paused.");
      void store.refreshCapabilities({ mitm_enabled: updated.mitm_enabled, inspect_enabled: updated.active });
    } catch (err) {
      if (mountedRef.current) {
        setInspectActionError(errorMessage(err));
        setPopoverOpen(true);
      }
    } finally {
      if (mountedRef.current) setInspectSaving(false);
    }
  }

  const inspectFormDisabled = !inspectStatus || inspectLoading || inspectSaving;

  async function handleSaveInspect(event: FormEvent) {
    event.preventDefault();
    if (inspectFormDisabled) return;
    setInspectActionError(null);
    setInspectFeedback(null);

    const parsedPorts = parsePortsInput(draftPorts);
    if (parsedPorts.error) {
      setInspectActionError(parsedPorts.error);
      return;
    }

    const hosts = parseHostsInput(draftHosts);
    const maxBodyBytes = Number(draftMaxBodyBytes);
    const payload: InspectUpdateRequest = {
      capture_body: draftCaptureBody,
      redact_headers: draftRedactHeaders,
      hosts,
      ports: parsedPorts.ports,
      ...(Number.isInteger(maxBodyBytes) && maxBodyBytes >= 1 ? { max_body_bytes: maxBodyBytes } : {}),
    };

    inspectRead.current = null;
    setInspectLoading(false);
    setInspectSaving(true);
    try {
      const updated = await request<InspectStatus>("/api/moon/inspect", "PUT", payload);
      if (!mountedRef.current) return;
      draftDirty.current = false;
      receiveInspect(updated);
      setInspectFeedback(updated.active ? "L7 inspection settings applied." : "L7 inspection saved (inactive).");
      void store.refreshCapabilities({ mitm_enabled: updated.mitm_enabled, inspect_enabled: updated.active });
    } catch (err) {
      if (mountedRef.current) setInspectActionError(errorMessage(err));
    } finally {
      if (mountedRef.current) setInspectSaving(false);
    }
  }

  async function updateKeylog(patch: KeylogUpdateRequest, feedback: (status: KeylogStatus) => string) {
    if (keylogBusy) return;
    keylogRead.current = null;
    setKeylogLoading(false);
    setKeylogBusy(true);
    setKeylogActionError(null);
    setKeylogFeedback(null);
    try {
      const updated = await request<KeylogStatus>("/api/moon/keylog", "PUT", patch);
      if (!mountedRef.current) return;
      receiveKeylog(updated);
      setKeylogFeedback(feedback(updated));
      void store.refreshCapabilities({ keylog_enabled: updated.enabled });
    } catch (err) {
      if (mountedRef.current) setKeylogActionError(errorMessage(err));
    } finally {
      if (mountedRef.current) setKeylogBusy(false);
    }
  }

  function handleToggleKeylogLeg(leg: KeylogLeg, checked: boolean) {
    if (!keylogStatus) return;
    const current = keylogStatus.legs;
    const next = checked ? [...new Set([...current, leg])] : current.filter(item => item !== leg);
    if (next.length) {
      void updateKeylog({ legs: next }, updated => `Updated TLS keylog legs (${updated.legs.length} enabled).`);
    }
  }

  function setKeylogEnabled(enabled: boolean) {
    void updateKeylog({ enabled }, updated => `TLS keylog capture ${updated.enabled ? "enabled" : "disabled"}.`);
  }

  async function handleClearL7Buffer() {
    if (inspectSaving) return;
    setInspectSaving(true);
    setInspectActionError(null);
    setInspectFeedback(null);
    try {
      const updated = await clearServerL7();
      if (!mountedRef.current) return;
      receiveInspect(updated);
      setInspectFeedback("Cleared router L7 exchange buffer.");
    } catch (err) {
      if (mountedRef.current) setInspectActionError(errorMessage(err));
    } finally {
      if (mountedRef.current) setInspectSaving(false);
    }
  }

  async function handleClearKeylogRing() {
    if (keylogBusy || !confirmClear || !keylogStatus?.ring_used) return;
    keylogFeedbackRef.current?.focus({ preventScroll: true });
    setConfirmClear(false);
    keylogRead.current = null;
    setKeylogLoading(false);
    setKeylogBusy(true);
    setKeylogActionError(null);
    setKeylogFeedback(null);
    try {
      const updated = await request<KeylogStatus>("/api/moon/keylog", "DELETE");
      if (!mountedRef.current) return;
      receiveKeylog(updated);
      setKeylogFeedback("Cleared the router’s buffered TLS key records.");
    } catch (err) {
      if (mountedRef.current) setKeylogActionError(errorMessage(err));
    } finally {
      if (mountedRef.current) setKeylogBusy(false);
    }
  }

  async function handleDownloadSessionKeylog() {
    if (keylogExporting) return;
    setKeylogExporting(true);
    setKeylogActionError(null);
    setKeylogFeedback(null);
    try {
      await downloadKeylog({}, "dae-session.keylog");
      if (mountedRef.current) setKeylogFeedback("Downloaded session TLS keylog.");
    } catch (err) {
      if (mountedRef.current) {
        setKeylogActionError(errorMessage(err));
        setPopoverOpen(true);
      }
    } finally {
      if (mountedRef.current) setKeylogExporting(false);
    }
  }

  const budgetPct =
    inspectStatus && inspectStatus.budget_limit > 0
      ? Math.min(100, Math.round((inspectStatus.budget_used / inspectStatus.budget_limit) * 100))
      : 0;

  const inspectMaxBodyItems = useMemo(() => {
    if (Object.hasOwn(MAX_BODY_BYTE_OPTIONS, draftMaxBodyBytes)) return MAX_BODY_BYTE_OPTIONS;
    const numeric = Number(draftMaxBodyBytes);
    return {
      ...MAX_BODY_BYTE_OPTIONS,
      [draftMaxBodyBytes]: Number.isFinite(numeric) && numeric > 0 ? bytes(numeric) : draftMaxBodyBytes,
    };
  }, [draftMaxBodyBytes]);

  const portalContainer =
    typeof document !== "undefined" ? document.getElementById("popup-layer") ?? undefined : undefined;

  return (
    <div
      ref={anchorRef}
      className="observe-capture-controls flex flex-wrap items-center gap-1.5"
      role="group"
      aria-label="Router capture settings"
    >
      <Popover
        open={popoverOpen}
        onOpenChange={next => {
          setPopoverOpen(next);
          if (!next) {
            setConfirmClear(false);
            if (inspectStatus) syncInspectDraft(inspectStatus);
          }
        }}
      >
        <Popover.Trigger
          render={
            <Button
              id="capture-settings-trigger"
              type="button"
              size="sm"
              variant={popoverOpen ? "primary" : "secondary"}
              className="h-7 rounded-md px-2 text-xs"
            />
          }
        >
          {(inspectActive || keylogEnabled) && (
            <span
              aria-hidden
              className={`size-1.5 shrink-0 rounded-full ${popoverOpen ? "bg-white" : "bg-kumo-success"}`}
            />
          )}
          <SlidersHorizontalIcon size={13} aria-hidden />
          Capture
          {activeSources.length > 0 && (
            <span className={popoverOpen ? "opacity-85" : "text-kumo-subtle"}>
              <span className="capture-active-count sm:hidden" title={activeSources.join(", ")}>· {activeSources.length} active</span>
              <span className="capture-active-names hidden sm:inline">· {activeSources.join(", ")}</span>
            </span>
          )}
        </Popover.Trigger>
        <Popover.Portal container={portalContainer}>
          <Popover.Positioner anchor={anchorRef} side="bottom" align="end" sideOffset={6} positionMethod="fixed" className="z-50">
            <Popover.Popup
              className={`observe-capture-popover z-50 max-h-[min(var(--available-height),48rem)] w-[min(35rem,calc(100vw-24px))] overflow-y-auto overscroll-contain p-3.5 text-xs text-kumo-default outline-none ${floating}`}
            >
              <div className="mb-2.5 flex items-center justify-between gap-2 border-b border-kumo-hairline pb-2">
                <div>
                  <Popover.Title className="text-sm font-semibold text-kumo-default">
                    Capture & Inspection Settings
                  </Popover.Title>
                  <p className="mt-0.5 text-[11px] text-kumo-subtle">
                    These settings change what the router records.
                  </p>
                </div>
                <Popover.Close
                  render={<Button type="button" size="sm" variant="ghost" aria-label="Close capture settings" />}
                >
                  <XIcon size={14} aria-hidden />
                </Popover.Close>
              </div>

              <div className="grid gap-3">
                {kernelSupported && (
                  <section className="grid gap-1.5 border-b border-kumo-hairline pb-2.5">
                    <Switch
                      size="sm"
                      label="Capture kernel flow events"
                      checked={kernelConfigured}
                      disabled={kernelBusy}
                      onCheckedChange={value => void toggleKernel(value)}
                    />
                    {state.capabilities?.kernel_flow_events_error
                      ? <InlineNotice tone="error">{state.capabilities.kernel_flow_events_error}</InlineNotice>
                      : kernelWaiting && <p className="text-kumo-subtle">Configured but currently inactive.</p>}
                    {kernelError && <InlineNotice tone="error">{kernelError}</InlineNotice>}
                  </section>
                )}
                {/* L7 Inspect section */}
                <section aria-labelledby="capture-inspect-heading" className="grid gap-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <h3 id="capture-inspect-heading" className="text-xs font-semibold text-kumo-default">
                        L7 Inspect
                      </h3>
                      {inspectStatus && (
                        <Badge
                          variant={
                            !mitmEnabled
                              ? "warning"
                              : inspectActive
                                ? "success"
                                : "secondary"
                          }
                          className={!inspectStatus.mitm_enabled ? "text-kumo-default" : undefined}
                        >
                          {!mitmEnabled
                            ? "MITM disabled"
                            : inspectActive
                              ? "Active"
                              : "Disabled"}
                        </Badge>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5">
                      {mitmEnabled && (
                        <Button
                          id="capture-inspect-toggle"
                          type="button"
                          size="sm"
                          variant="secondary"
                          aria-pressed={inspectActive}
                          disabled={inspectSaving}
                          onClick={() => void quickToggleInspect()}
                        >
                          {inspectActive ? "Pause L7" : "Start L7"}
                        </Button>
                      )}
                      {inspectStatus && inspectStatus.captured_count > 0 && (
                        <Button
                          id="capture-inspect-clear"
                          type="button"
                          size="sm"
                          variant="ghost"
                          disabled={inspectSaving}
                          onClick={() => void handleClearL7Buffer()}
                          title="Clear buffered L7 exchanges on router"
                        >
                          <TrashIcon size={12} aria-hidden />
                          Clear
                        </Button>
                      )}
                    </div>
                    {inspectStatus && (
                      <span className="font-mono text-[11px] text-kumo-subtle tabular-nums">
                        {inspectStatus.captured_count.toLocaleString()} captured
                        {inspectStatus.dropped_count > 0
                          ? ` · ${inspectStatus.dropped_count.toLocaleString()} dropped`
                          : ""}
                      </span>
                    )}
                  </div>

                  {inspectStatus && !mitmEnabled && (
                    <StatusBanner
                      tone="warning"
                      title="MITM is disabled in router configuration"
                      description="To inspect encrypted HTTPS/H2/gRPC traffic, add mitm { enabled: true } with a CA in your dae config and enable HTTPS Modules for the target device."
                    />
                  )}

                  <form className="grid gap-2" onSubmit={handleSaveInspect}>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
                      <Switch
                        id="inspect-capture-body-switch"
                        size="sm"
                        label="Capture Body"
                        checked={draftCaptureBody}
                        disabled={inspectFormDisabled}
                        onCheckedChange={value => { draftDirty.current = true; setDraftCaptureBody(value); }}
                      />
                      <Switch
                        id="inspect-redact-headers-switch"
                        size="sm"
                        label="Redact Sensitive Headers"
                        checked={draftRedactHeaders}
                        disabled={inspectFormDisabled}
                        onCheckedChange={value => { draftDirty.current = true; setDraftRedactHeaders(value); }}
                      />
                    </div>

                    <div className="grid gap-2 sm:grid-cols-2">
                      <Input
                        id="inspect-hosts-input"
                        size="sm"
                        label="Host rules"
                        aria-label="Host rules"
                        placeholder="api.example.com, *.internal"
                        value={draftHosts}
                        disabled={inspectFormDisabled}
                        onChange={e => { draftDirty.current = true; setDraftHosts(e.target.value); }}
                        spellCheck={false}
                        autoCapitalize="none"
                        className="w-full font-mono"
                      />
                      <div className="grid grid-cols-2 gap-2">
                        <Input
                          id="inspect-ports-input"
                          size="sm"
                          label="Ports"
                          aria-label="Ports"
                          placeholder="80, 443"
                          value={draftPorts}
                          disabled={inspectFormDisabled}
                          onChange={e => { draftDirty.current = true; setDraftPorts(e.target.value); }}
                          spellCheck={false}
                          autoCapitalize="none"
                          className="w-full font-mono"
                        />
                        <Select
                          size="sm"
                          label="Max body"
                          className="w-full"
                          value={draftMaxBodyBytes}
                          disabled={inspectFormDisabled || !draftCaptureBody}
                          items={inspectMaxBodyItems}
                          onValueChange={val => {
                            if (typeof val !== "string") return;
                            draftDirty.current = true;
                            setDraftMaxBodyBytes(val);
                          }}
                          render={<button type="button" id="inspect-max-body-select" />}
                        />
                      </div>
                    </div>

                    <p className="text-xs text-kumo-subtle">Add an allow rule before enabling inspection. An empty list matches no hosts.</p>
                    <p className="text-xs text-kumo-subtle">Existing UDP sockets use the new targets after their cached routes refresh.</p>
                    {(inspectStatus?.omitted_candidates ?? 0) > 0 && (
                      <InlineNotice tone="warning">
                        {inspectStatus?.omitted_candidates} candidate addresses are waiting for space in the kernel Inspect table.
                      </InlineNotice>
                    )}

                    {inspectStatus && inspectStatus.budget_limit > 0 && (
                      <Meter
                        label="Body capture memory budget"
                        value={budgetPct}
                        customValue={`${bytes(inspectStatus.budget_used)} / ${bytes(inspectStatus.budget_limit)}`}
                      />
                    )}

                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        {inspectError && (
                          <InlineNotice tone="error" className="text-xs">
                            {inspectError}
                          </InlineNotice>
                        )}
                        {!inspectError && inspectFeedback && (
                          <InlineNotice tone="success" className="text-xs">
                            {inspectFeedback}
                          </InlineNotice>
                        )}
                      </div>
                      <div className="flex items-center gap-1.5">
                        {inspectStatus && (
                          <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            disabled={inspectSaving}
                            onClick={() => {
                              syncInspectDraft(inspectStatus);
                              setInspectActionError(null);
                              setInspectFeedback(null);
                            }}
                          >
                            Reset
                          </Button>
                        )}
                        <Button
                          id="inspect-save-button"
                          type="submit"
                          size="sm"
                          variant="primary"
                          disabled={inspectFormDisabled}
                        >
                          {inspectSaving ? "Applying…" : "Save & Apply"}
                        </Button>
                      </div>
                    </div>
                  </form>
                </section>

                {/* TLS Keylog section */}
                <section aria-labelledby="capture-keylog-heading" className="grid gap-2.5 border-t border-kumo-hairline pt-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <h3 id="capture-keylog-heading" className="text-xs font-semibold text-kumo-default">
                        TLS Keylog (SSLKEYLOG)
                      </h3>
                      {keylogStatus && (
                        <Badge variant={keylogStatus.enabled ? "success" : "secondary"}>
                          {keylogStatus.enabled ? "Recording" : "Off"}
                        </Badge>
                      )}
                    </div>
                    {keylogStatus && (
                      <span className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-kumo-subtle tabular-nums">
                        <span>
                          {keylogStatus.ring_used.toLocaleString()} / {keylogStatus.ring_capacity.toLocaleString()} · {bytes(keylogStatus.ring_bytes)}
                        </span>
                        {(keylogStatus.active_streams ?? 0) > 0 && (
                          <Badge variant="outline" className="font-mono text-[10px]">
                            {keylogStatus.active_streams} streams
                          </Badge>
                        )}
                        {keylogStatus.file_active && (
                          <Badge variant="info" className="font-mono text-[10px]">
                            File sink
                          </Badge>
                        )}
                      </span>
                    )}
                  </div>
                  {keylogStatus?.last_error && (
                    <InlineNotice tone="error" className="text-xs">
                      {keylogStatus.last_error}
                    </InlineNotice>
                  )}

                  <Switch
                    id="keylog-enabled-switch"
                    size="sm"
                    label="Capture TLS session secrets"
                    checked={keylogEnabled}
                    disabled={keylogLoading || keylogBusy}
                    onCheckedChange={setKeylogEnabled}
                  />

                  <div className="grid gap-1.5">
                    <span className="text-[11px] font-medium text-kumo-subtle">Captured TLS legs</span>
                    <div className="grid grid-cols-2 gap-2">
                      {KEYLOG_LEGS.map(leg => {
                        const checked = keylogStatus?.legs.includes(leg.id) ?? false;
                        return (
                          <Checkbox
                            key={leg.id}
                            label={leg.label}
                            checked={checked}
                            className="ring-kumo-default/45 hover:ring-kumo-default/70"
                            disabled={!keylogStatus || keylogLoading || keylogBusy || (checked && keylogStatus.legs.length === 1)}
                            onCheckedChange={next => handleToggleKeylogLeg(leg.id, Boolean(next))}
                          />
                        );
                      })}
                    </div>
                    <p className="text-xs text-kumo-subtle">Keep at least one leg selected. Turn off recording to stop all legs.</p>
                    {keylogStatus?.legs.includes("mitm_upstream") && (
                      <p className="text-xs text-kumo-subtle">
                        Enabling MITM upstream recording applies to newly created pools. Pools created while recording was off keep their existing settings.
                      </p>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div ref={keylogFeedbackRef} tabIndex={-1} role="status" className="min-w-0 flex-1">
                      {keylogError && (
                        <InlineNotice tone="error" className="text-xs">
                          {keylogError}
                        </InlineNotice>
                      )}
                      {!keylogError && keylogFeedback && (
                        <InlineNotice tone="success" className="text-xs">
                          {keylogFeedback}
                        </InlineNotice>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        id="keylog-download-session-button"
                        type="button"
                        size="sm"
                        variant="secondary"
                        disabled={keylogExporting || keylogLoading}
                        onClick={() => void handleDownloadSessionKeylog()}
                      >
                        <DownloadSimpleIcon size={13} aria-hidden />
                        {keylogExporting ? "Exporting…" : "Download .keylog"}
                      </Button>
                      <Button
                        id="keylog-clear-ring-button"
                        type="button"
                        size="sm"
                        variant={confirmClear ? "secondary" : "secondary-destructive"}
                        disabled={keylogBusy || (!confirmClear && (keylogLoading || !keylogStatus?.ring_used))}
                        aria-expanded={confirmClear}
                        aria-controls={confirmClear ? "keylog-clear-confirmation" : undefined}
                        onClick={() => setConfirmClear(value => !value)}
                      >
                        {confirmClear ? "Cancel" : "Clear records…"}
                      </Button>
                    </div>
                  </div>
                  {confirmClear && keylogStatus && (
                    <div id="keylog-clear-confirmation" className="grid justify-items-start gap-2">
                      <p id="keylog-clear-description" role="status">
                        Clear all buffered TLS key records from this router? It currently holds {keylogStatus.ring_used.toLocaleString()}.
                        This cannot be undone.
                      </p>
                      <Button type="button" size="sm" variant="destructive"
                        aria-describedby="keylog-clear-description"
                        disabled={keylogBusy || !keylogStatus.ring_used}
                        onClick={() => void handleClearKeylogRing()}>
                        <TrashIcon size={13} aria-hidden /> Clear buffered keys
                      </Button>
                    </div>
                  )}
                </section>
              </div>
            </Popover.Popup>
          </Popover.Positioner>
        </Popover.Portal>
      </Popover>
    </div>
  );
}
