import type { APIRequest, DeviceActions, DeviceState, ClientSetState, ClientImpactResponse } from "./types.ts";
import { Button } from "@cloudflare/kumo/components/button";
import { Collapsible } from "@cloudflare/kumo/components/collapsible";
import { Empty } from "@cloudflare/kumo/components/empty";
import { Switch } from "@cloudflare/kumo/components/switch";
import { CaretDownIcon } from "@phosphor-icons/react";
import { createRef, useEffect, useImperativeHandle, useLayoutEffect, useRef, useState, type Ref } from "react";
import { createPortal } from "react-dom";
import { DeviceConfigEditor, type DeviceConfigEditorHandle } from "./device-config-editor.tsx";
import { KnownDevicePicker, type DeviceSelection } from "./known-device-picker.tsx";
import { findKnownDeviceByMAC, normalizeMAC, refreshKnownDevices, useKnownDevices } from "./known-devices.ts";
import { createView } from "./react-view.ts";
import { StatusBanner } from "./notice.tsx";
import { nested } from "./ui.ts";
import { useRequest } from "./use-request.ts";
import { TraceSteps } from "./trace.tsx";

interface ClientActions extends DeviceActions { onCompare: (set: ClientSetState) => void }

const note = "text-sm text-kumo-subtle";

function ClientImpact({ set, contextKey, request, onCompare }: { set: ClientSetState; contextKey: string; request: APIRequest; onCompare: ClientActions["onCompare"] }) {
  const [retry, setRetry] = useState(0);
  const result = useRequest<ClientImpactResponse>();
  useEffect(() => {
    const operation = result.start();
    request<ClientImpactResponse>(`/api/device/sets/${encodeURIComponent(set.name)}/impact`, "POST", { joined: !set.joined, context: {} })
      .then(operation.resolve, operation.reject);
    return operation.cancel;
  }, [retry, contextKey, set.name, set.joined, request, result.start]);
  const impact = result.value;
  // Routing effects read as details of the row above, like Kumo's indented disclosure panel.
  return <div className={`impact-content mt-1 mb-3 grid gap-4 py-1 ${nested}`} aria-busy={result.pending}>
    {result.pending && <p>Loading routing effects…</p>}
    {result.error && <StatusBanner tone="error" title="Could not load routing effects" description={result.error}
      action={<Button type="button" onClick={() => setRetry(value => value + 1)}>Retry</Button>} />}
    {impact && <>
      <div className="impact-summary flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <div className="grid min-w-0 gap-1">
          <p className="font-medium">Change: {impact.joined_before ? "On" : "Off"} → {impact.joined_after ? "On" : "Off"}.</p>
          <p className={note}>{impact.connection_behavior === "retain" ? "Existing connections keep their current route." : impact.connection_behavior === "close" ? "This router closes existing connections when routing changes." : `Existing connections: ${impact.connection_behavior}.`}</p>
        </div>
        <Button className="compare-target shrink-0" type="button" onClick={() => onCompare(set)}>Compare a target</Button>
      </div>
      {impact.rules.length ? <TraceSteps steps={impact.rules} /> : <p className={note}>No active dae routing references.</p>}
      <div className="impact-actions grid min-w-0 justify-items-start gap-2">
        {impact.exports.map((exported, index) => <p key={index} className={note}>{exported} · external firewall rules are not evaluated.</p>)}
        <p className={note}>Policy applicability uses this device's ingress. Referenced rules still depend on their conditions and order. Compare a target to evaluate the route.</p>
      </div>
    </>}
  </div>;
}

// Rows share the parent's columns, so names, states, switches and arrows stay aligned.
// Narrow containers move the name above its controls.
function ClientSetRow({ set, contextKey, actions, allowed }: { set: ClientSetState; contextKey: string; actions: ClientActions; allowed: boolean }) {
  const [open, setOpen] = useState(false);
  const label = set.description || set.name;
  return <div className="set-row col-span-full grid min-w-0 grid-cols-subgrid items-center border-t border-kumo-hairline py-1 first:border-t-0 @max-[16rem]:gap-y-2" data-name={set.name}>
    <strong className="set-name min-w-0 font-medium @max-[16rem]:col-span-full @max-[16rem]:pt-2">{label}</strong>
    <span className={`set-state w-[3ch] text-center text-sm whitespace-nowrap @max-[16rem]:col-start-2 ${set.joined ? "text-kumo-default" : "text-kumo-subtle"}`} aria-hidden="true">{set.joined ? "On" : "Off"}</span>
    {/* The label extends the switch's touch target to 48 by 44 pixels. */}
    <label className={`client-toggle flex h-11 w-12 cursor-pointer items-center ${allowed ? "justify-center" : "justify-end"}`}><Switch aria-label={label} checked={set.joined} onCheckedChange={() => actions.run(async () => {
      actions.update(await actions.request<DeviceState>(`/api/device/sets/${encodeURIComponent(set.name)}`, set.joined ? "DELETE" : "PUT"));
      if (allowed) void refreshKnownDevices(actions.request);
    }, `${label} turned ${set.joined ? "off" : "on"} for this device.`)} /></label>
    {allowed && <Collapsible.Root className="set-details contents" open={open} onOpenChange={setOpen}>
      <Collapsible.Trigger className="disclosure-trigger col-start-4 grid size-9 place-items-center rounded-lg text-kumo-subtle hover:bg-kumo-tint">
        <span className="sr-only">Routing details for {label}</span>
        <CaretDownIcon className={open ? "rotate-180" : ""} size={14} weight="bold" aria-hidden />
      </Collapsible.Trigger>
      <Collapsible.Panel className="col-span-full min-w-0">
        {open && <ClientImpact key={contextKey} set={set} contextKey={contextKey} request={actions.request} onCompare={actions.onCompare} />}
      </Collapsible.Panel>
    </Collapsible.Root>}
  </div>;
}

function ClientSets({ device, generation, actions, allowed }: { device: DeviceState; generation: number; actions: ClientActions; allowed: boolean }) {
  const contextKey = JSON.stringify([generation, device.mac, device.source_ip, device.sets]);
  if (!device.sets.length) return <Empty size="sm" title="No routing options" />;
  const columns = allowed ? "grid-cols-[minmax(0,1fr)_repeat(3,max-content)]" : "grid-cols-[minmax(0,1fr)_repeat(2,max-content)]";
  return <>
    <StatusBanner tone="warning" title="Changes may interrupt active connections." />
    <div className={`client-options grid gap-x-3 ${columns}`}>{device.sets.map(set =>
      <ClientSetRow key={set.name} set={set} contextKey={contextKey} actions={actions} allowed={allowed} />
    )}</div>
  </>;
}

interface UnavailableNotice {
  text: string;
  tone: "error" | "warning";
}

interface ClientSetsHandle {
  refresh: () => Promise<void>;
}

function OverviewDeviceSets({
  device,
  unavailable,
  generation,
  actions,
  allowed,
  ref,
}: {
  device: DeviceState | null;
  unavailable: UnavailableNotice | null;
  generation: number;
  actions: ClientActions;
  allowed: boolean;
  ref: Ref<ClientSetsHandle>;
}) {
  const { devices: knownDevices } = useKnownDevices(allowed, actions.request);
  const [selectedMac, setSelectedMac] = useState<string | null>(null);
  const [selectionNonce, setSelectionNonce] = useState(0);
  const editorRef = useRef<DeviceConfigEditorHandle>(null);

  useImperativeHandle(ref, () => ({
    async refresh() {
      if (!allowed) return;
      await editorRef.current?.refresh();
    },
  }));

  useLayoutEffect(() => {
    if (!allowed) setSelectedMac(null);
  }, [allowed]);

  const selfMac = normalizeMAC(device?.mac);
  const effectiveMac = allowed && selectedMac !== selfMac ? selectedMac : null;
  const managingOtherDevice = effectiveMac !== null;
  const needsSelection = allowed && !device && unavailable !== null && !managingOtherDevice;
  const hideSelfSection = managingOtherDevice || needsSelection;

  useLayoutEffect(() => {
    const selfContainer = document.getElementById("overview-self-device");
    if (selfContainer) selfContainer.hidden = hideSelfSection;
    return () => {
      const container = document.getElementById("overview-self-device");
      if (container) container.hidden = false;
    };
  }, [hideSelfSection]);

  const pickerTarget = typeof document !== "undefined" ? document.getElementById("overview-device-picker") : null;
  const managedTarget = typeof document !== "undefined" ? document.getElementById("overview-managed-device") : null;

  function handleSelect(selection: DeviceSelection) {
    if (selection.kind === "self" || selection.mac === selfMac) {
      setSelectedMac(null);
      return;
    }
    setSelectedMac(selection.mac);
    setSelectionNonce(n => n + 1);
  }

  return <>
    {device ? (
      <ClientSets
        key={`${device.mac}/${device.source_ip}/${allowed}`}
        device={device}
        generation={generation}
        actions={actions}
        allowed={allowed}
      />
    ) : unavailable ? (
      <StatusBanner tone={unavailable.tone} title={unavailable.text} />
    ) : null}

    {allowed && pickerTarget && createPortal(
      <KnownDevicePicker
        id="overview-device-picker-trigger"
        enabled={allowed}
        request={actions.request}
        allowSelf={Boolean(device)}
        selfDevice={device ? { mac: device.mac, source_ip: device.source_ip } : null}
        selectedSelf={Boolean(device && effectiveMac === null)}
        selectedMac={effectiveMac}
        placeholder="Select device…"
        compact
        align="end"
        onSelect={handleSelect}
      />,
      pickerTarget,
    )}

    {allowed && managedTarget && createPortal(
      managingOtherDevice && effectiveMac ? (
        <DeviceConfigEditor
          ref={editorRef}
          key={effectiveMac}
          mac={effectiveMac}
          knownDevice={findKnownDeviceByMAC(knownDevices, effectiveMac)}
          request={actions.request}
          reloadKey={generation * 10000 + selectionNonce}
          idPrefix="overview-managed"
          layout="stacked"
          borderedTop={false}
        />
      ) : needsSelection ? (
        <p className="py-2 text-sm text-kumo-subtle" role="status">
          Select a known device above to view and edit its routing rules and HTTPS modules.
        </p>
      ) : null,
      managedTarget,
    )}
  </>;
}

export function createClientSets(container: HTMLElement, actions: ClientActions) {
  let render: ReturnType<typeof createView> | undefined;
  let allowed = false;
  let device: DeviceState | null = null;
  let unavailable: UnavailableNotice | null = null;
  let generation = 0;
  const handleRef = createRef<ClientSetsHandle>();
  const update = () => {
    render?.(
      <OverviewDeviceSets
        ref={handleRef}
        device={device}
        unavailable={unavailable}
        generation={generation}
        actions={actions}
        allowed={allowed}
      />,
    );
  };
  return {
    mount() {
      if (render) return;
      render = createView(container);
      update();
    },
    setAccess: (next: boolean) => { if (allowed !== next) { allowed = next; update(); } },
    setGeneration: (next: number) => { if (generation !== next) { generation = next; update(); } },
    show: (next: DeviceState) => { device = next; unavailable = null; update(); },
    unavailable: (text: string, tone: "error" | "warning" = "error") => { device = null; unavailable = { text, tone }; update(); },
    refresh: () => handleRef.current?.refresh(),
  };
}
