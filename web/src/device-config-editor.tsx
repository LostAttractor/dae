import { Badge } from "@cloudflare/kumo/components/badge";
import { Empty } from "@cloudflare/kumo/components/empty";
import { Switch } from "@cloudflare/kumo/components/switch";
import { useEffect, useImperativeHandle, useState, type Ref } from "react";
import { errorMessage } from "./api.ts";
import {
  deviceDisplayName,
  devicePrimaryIP,
  refreshKnownDevices,
  stripLocalHostnameSuffix,
} from "./known-devices.ts";
import { type MITMChoice, MITMChoiceRow, mitmChoice } from "./mitm.tsx";
import { StatusBanner } from "./notice.tsx";
import type { APIRequest, CertificateMetadata, ClientSetState, KnownDevice, ManagedDevice } from "./types.ts";
import { groupLabel } from "./ui.ts";
import { useRequest } from "./use-request.ts";

const note = "text-sm text-kumo-subtle";

export interface ManagedDeviceSettingsProps {
  device: ManagedDevice;
  knownDevice?: KnownDevice;
  pending: boolean;
  /** Prefix for DOM IDs: `"managed"` produces `#managed-set-0` and `#managed-mitm-choice`. */
  idPrefix: string;
  /** `"split"` matches Setting → Devices (2-col on lg); `"stacked"` matches Overview → Device Setting. */
  layout?: "split" | "stacked";
  /** Show top border above the header (true in Setting → Devices below the form). */
  borderedTop?: boolean;
  onToggleSet: (set: ClientSetState, switchId: string) => void;
  onChooseMitm: (next: MITMChoice) => void;
}

/**
 * Shared Routing Rules switches + HTTPS Modules (MITM) editor for any managed MAC device.
 * Used by both `Overview → Device Setting` and `Setting → Devices`.
 */
export function ManagedDeviceSettings({
  device,
  knownDevice,
  pending,
  idPrefix,
  layout = "split",
  borderedTop = true,
  onToggleSet,
  onChooseMitm,
}: ManagedDeviceSettingsProps) {
  const enabledCount = device.sets.filter(set => set.joined).length;
  const mitmSummary = !device.mitm_available
    ? "HTTPS modules unavailable"
    : device.mitm_override === null
      ? "HTTPS: Router default"
      : device.mitm_override
        ? "HTTPS: On"
        : "HTTPS: Off";
  const shortHost = stripLocalHostnameSuffix(knownDevice?.hostname);
  const primaryIP = knownDevice ? devicePrimaryIP(knownDevice) : undefined;
  const routingTitleId = `${idPrefix}-routing-title`;
  const httpsTitleId = `${idPrefix}-https-title`;
  const mitmChoiceId = `${idPrefix}-mitm-choice`;
  const split = layout === "split";

  return (
    <fieldset className="managed-device-settings min-w-0" disabled={pending}>
      <legend className="sr-only">Settings for {knownDevice ? deviceDisplayName(knownDevice) : device.mac}</legend>

      <div
        className={`managed-device-header flex flex-wrap items-center justify-between gap-x-4 gap-y-2 ${
          borderedTop ? "mt-5 border-t border-kumo-hairline pt-5" : "pb-4"
        }`}
      >
        <div className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5">
          {shortHost ? (
            <>
              <span className="truncate font-semibold text-kumo-default" title={knownDevice?.hostname}>
                {shortHost}
              </span>
              <code className="font-mono text-xs text-kumo-subtle">{device.mac}</code>
            </>
          ) : (
            <>
              <span className={groupLabel}>Device</span>
              <code className="font-mono text-sm font-medium text-kumo-default">{device.mac}</code>
            </>
          )}
          {primaryIP && <span className="font-mono text-xs text-kumo-subtle">· {primaryIP}</span>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="secondary">
            {enabledCount} of {device.sets.length} rules on
          </Badge>
          <Badge variant={device.mitm_available && device.mitm_override === true ? "success" : "secondary"}>
            {mitmSummary}
          </Badge>
        </div>
      </div>

      <div
        className={`managed-device-sections border-t border-kumo-hairline ${
          split
            ? `mt-5 pt-5 ${
                device.mitm_available
                  ? "grid gap-y-2 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)] lg:gap-8"
                  : "max-w-2xl"
              }`
            : "grid gap-0 pt-4"
        }`}
      >
        <section className="min-w-0" aria-labelledby={routingTitleId}>
          <h3 id={routingTitleId} className={groupLabel}>
            Routing Rules
          </h3>
          {device.sets.length ? (
            <div className="managed-sets mt-1.5">
              {device.sets.map((set, index) => {
                const label = set.description || set.name;
                const switchId = `${idPrefix}-set-${index}`;
                return (
                  <div
                    key={set.name}
                    className="managed-set grid grid-cols-[minmax(0,1fr)_max-content_max-content] items-center gap-x-3 border-t border-kumo-hairline py-1 first:border-t-0"
                    data-name={set.name}
                  >
                    <strong className="min-w-0 font-medium">{label}</strong>
                    <span
                      className={`managed-set-state w-[3ch] text-center text-sm ${
                        set.joined ? "text-kumo-default" : "text-kumo-subtle"
                      }`}
                      aria-hidden="true"
                    >
                      {set.joined ? "On" : "Off"}
                    </span>
                    <label className="flex h-11 w-12 cursor-pointer items-center justify-end">
                      <Switch
                        id={switchId}
                        aria-label={label}
                        checked={set.joined}
                        onCheckedChange={() => onToggleSet(set, switchId)}
                      />
                    </label>
                  </div>
                );
              })}
            </div>
          ) : (
            <Empty size="sm" title="No routing options" />
          )}
        </section>

        {/* The routing rows' 44px touch targets already leave space below the last row on narrow screens. */}
        {device.mitm_available ? (
          <section
            className={`min-w-0 border-t border-kumo-hairline ${
              split ? "pt-5 lg:border-t-0 lg:border-l lg:pt-0 lg:pl-8" : "mt-2 pt-5"
            }`}
            aria-labelledby={httpsTitleId}
          >
            <h3 id={httpsTitleId} className={groupLabel}>
              HTTPS Modules
            </h3>
            <StatusBanner
              tone="warning"
              title="Install and trust the CA certificate on that device first"
              description="Otherwise its HTTPS connections fail while HTTPS modules are on."
            />
            <div className="mt-3">
              <MITMChoiceRow
                id={mitmChoiceId}
                value={mitmChoice(device.mitm_override)}
                defaultLabel="Router default"
                onChange={onChooseMitm}
              />
            </div>
            <p className="mt-2 text-sm text-kumo-subtle">
              Its router default depends on the source IP the device connects from.
            </p>
          </section>
        ) : (
          <p className={`mt-2 border-t border-kumo-hairline pt-4 ${note}`}>
            HTTPS modules are not enabled on this router.
          </p>
        )}
      </div>
    </fieldset>
  );
}

export interface DeviceConfigEditorHandle {
  refresh: () => Promise<void>;
}

export interface DeviceConfigEditorProps {
  mac: string;
  knownDevice?: KnownDevice;
  request: APIRequest;
  /** Increment to trigger a clean reload (e.g. daemon generation change). */
  reloadKey?: number;
  idPrefix?: string;
  layout?: "split" | "stacked";
  borderedTop?: boolean;
  ref?: Ref<DeviceConfigEditorHandle>;
}

/**
 * Self-contained loader + editor for a managed device (`GET /api/devices/{mac}`,
 * `PUT/DELETE /api/clients/{set}/members/{mac}`, `PUT/DELETE /api/devices/{mac}/mitm`).
 */
export function DeviceConfigEditor({
  mac,
  knownDevice,
  request,
  reloadKey = 0,
  idPrefix = "overview-managed",
  layout = "stacked",
  borderedTop = false,
  ref,
}: DeviceConfigEditorProps) {
  const lookup = useRequest<ManagedDevice>();
  const [device, setDevice] = useState<ManagedDevice | null>(null);

  useImperativeHandle(ref, () => ({
    async refresh() {
      if (!mac) return;
      if (lookup.pending) throw new Error("A device action is still in progress. Refresh again after it finishes.");
      const operation = lookup.start(null);
      try {
        const loaded = await request<ManagedDevice>(`/api/devices/${encodeURIComponent(mac)}`);
        if (!operation.current()) return;
        setDevice(loaded);
        operation.resolve(loaded);
      } catch (err) {
        if (!operation.current()) return;
        setDevice(null);
        const msg = errorMessage(err);
        operation.reject(msg);
        throw new Error(msg);
      }
    },
  }));

  useEffect(() => {
    if (!mac) {
      lookup.reset();
      setDevice(null);
      return;
    }
    const operation = lookup.start(null);
    request<ManagedDevice>(`/api/devices/${encodeURIComponent(mac)}`).then(
      loaded => {
        if (!operation.current()) return;
        setDevice(loaded);
        operation.resolve(loaded);
      },
      err => {
        if (!operation.current()) return;
        setDevice(null);
        operation.reject(err);
      },
    );
    return operation.cancel;
  }, [mac, reloadKey, request, lookup.start, lookup.reset]);

  async function mutate(
    change: (base: string) => Promise<ManagedDevice | null>,
    focusTarget: Element | null,
  ) {
    if (!device || lookup.pending) return;
    const operation = lookup.start(focusTarget);
    let saved = false;
    try {
      const base = `/api/devices/${encodeURIComponent(device.mac)}`;
      const result = await change(base);
      saved = true;
      const next = result ?? (await request<ManagedDevice>(base));
      if (!operation.current()) return;
      setDevice(next);
      operation.resolve(next);
      void refreshKnownDevices(request);
    } catch (err) {
      if (!operation.current()) return;
      setDevice(null);
      const message = saved
        ? `Changes were saved, but the updated settings could not be loaded. Refresh to reload. ${errorMessage(err)}`
        : errorMessage(err);
      operation.reject(message);
    }
  }

  function handleToggle(set: ClientSetState, switchId: string) {
    if (!device || lookup.pending) return;
    void mutate(async () => {
      await request(
        `/api/clients/${encodeURIComponent(set.name)}/members/${encodeURIComponent(device.mac)}`,
        set.joined ? "DELETE" : "PUT",
      );
      return null;
    }, document.getElementById(switchId));
  }

  function handleMitm(next: MITMChoice) {
    if (!device?.mitm_available || lookup.pending || next === mitmChoice(device.mitm_override)) return;
    void mutate(async base => {
      const certificate = await request<CertificateMetadata>("/api/certificate");
      return request<ManagedDevice>(
        `${base}/mitm`,
        next === "default" ? "DELETE" : "PUT",
        next === "default" ? undefined : { enabled: next === "on" },
        { "X-Dae-MITM": certificate.fingerprint },
      );
    }, document.getElementById(`${idPrefix}-mitm-choice`));
  }

  return (
    <div className="overview-managed-result min-w-0" aria-live="polite" aria-busy={lookup.pending}>
      {lookup.pending && !device && (
        <p className="py-2 text-sm text-kumo-subtle">Loading device settings…</p>
      )}
      {lookup.error && (
        <StatusBanner tone="error" title="Device settings unavailable" description={lookup.error} />
      )}
      {device && (
        <ManagedDeviceSettings
          device={device}
          knownDevice={knownDevice}
          pending={lookup.pending}
          idPrefix={idPrefix}
          layout={layout}
          borderedTop={borderedTop}
          onToggleSet={handleToggle}
          onChooseMitm={handleMitm}
        />
      )}
    </div>
  );
}
