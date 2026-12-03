import { useCallback, useEffect, useRef, useSyncExternalStore } from "react";

export interface KnownDevice {
  mac: string;
  hostname?: string;
  ips?: string[];
  active?: boolean;
  active_flows?: number;
  upload_rate_bps?: number;
  download_rate_bps?: number;
  client_sets?: string[];
  mitm_override?: boolean | null;
  last_seen?: string;
}

export interface KnownDevicesResponse {
  devices: KnownDevice[];
}

export type KnownDevicesRequest = <T = unknown>(
  path: string,
  method?: "GET" | "POST" | "PUT" | "DELETE",
  body?: unknown,
  headers?: Record<string, string>,
) => Promise<T>;

const toErrorMessage = (error: unknown): string => (error instanceof Error ? error.message : String(error));

const MAC_PATTERN = /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i;
const IPV4_PATTERN = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const LOCAL_DNS_SUFFIXES = [
  ".home.arpa",
  ".localdomain",
  ".lan",
  ".local",
  ".home",
  ".internal",
  ".intranet",
  ".corp",
  ".dhcp",
  ".arpa",
] as const;

const STALE_MS = 15_000;

export function normalizeMAC(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!MAC_PATTERN.test(trimmed)) return null;
  return trimmed.replaceAll("-", ":").toLowerCase();
}

export function isValidMAC(raw: string | null | undefined): boolean {
  return normalizeMAC(raw) !== null;
}

/**
 * Strip common local DNS suffixes (`.lan`, `.local`, `.home.arpa`, etc.) for concise UI labels
 * while keeping the original hostname intact if stripping would leave an empty string.
 */
export function stripLocalHostnameSuffix(hostname?: string | null): string {
  const cleaned = hostname?.trim().replace(/\.+$/, "") ?? "";
  if (!cleaned) return "";
  let current = cleaned;
  let changed = true;
  while (changed) {
    changed = false;
    const lower = current.toLowerCase();
    for (const suffix of LOCAL_DNS_SUFFIXES) {
      if (lower.endsWith(suffix) && current.length > suffix.length) {
        current = current.slice(0, current.length - suffix.length).replace(/\.+$/, "");
        changed = true;
        break;
      }
    }
  }
  return current || cleaned;
}

export function deviceDisplayName(device: Pick<KnownDevice, "mac" | "hostname">): string {
  const shortHost = stripLocalHostnameSuffix(device.hostname);
  return shortHost || normalizeMAC(device.mac) || device.mac;
}

export function devicePrimaryIP(device: Pick<KnownDevice, "ips">): string | undefined {
  const ips = device.ips;
  if (!ips?.length) return undefined;
  const trimmed = ips.map(ip => ip.trim()).filter(Boolean);
  if (!trimmed.length) return undefined;
  return trimmed.find(ip => IPV4_PATTERN.test(ip)) ?? trimmed[0];
}

export function formatDeviceTitle(device: KnownDevice): string {
  const parts: string[] = [];
  const fullHost = device.hostname?.trim();
  if (fullHost) parts.push(fullHost);
  parts.push(device.mac);
  const ips = device.ips?.filter(Boolean);
  if (ips?.length) parts.push(ips.join(", "));
  if (device.client_sets?.length) parts.push(`Rules: ${device.client_sets.join(", ")}`);
  if (device.mitm_override === true) parts.push("HTTPS: On");
  else if (device.mitm_override === false) parts.push("HTTPS: Off");
  return parts.join(" · ");
}

export function normalizeKnownDevice(raw: KnownDevice): KnownDevice {
  const mac = normalizeMAC(raw.mac) ?? raw.mac.trim().toLowerCase();
  const hostname = raw.hostname?.trim() || undefined;
  const ips = raw.ips?.map(ip => ip.trim()).filter(Boolean);
  const clientSets = raw.client_sets?.map(set => set.trim()).filter(Boolean);
  return {
    ...raw,
    mac,
    ...(hostname ? { hostname } : {}),
    ...(ips?.length ? { ips } : {}),
    ...(clientSets?.length ? { client_sets: clientSets } : {}),
  };
}

function parseTimestampMs(iso?: string): number {
  if (!iso || iso.startsWith("0001-")) return 0;
  const parsed = Date.parse(iso);
  return Number.isFinite(parsed) ? parsed : 0;
}

export function isDeviceConfigured(device: Pick<KnownDevice, "client_sets" | "mitm_override">): boolean {
  return (device.client_sets?.length ?? 0) > 0 || device.mitm_override === true || device.mitm_override === false;
}

export function sortKnownDevices(devices: readonly KnownDevice[]): KnownDevice[] {
  return [...devices].sort((a, b) => {
    const activeDiff = Number(Boolean(b.active)) - Number(Boolean(a.active));
    if (activeDiff !== 0) return activeDiff;

    const configuredDiff = Number(isDeviceConfigured(b)) - Number(isDeviceConfigured(a));
    if (configuredDiff !== 0) return configuredDiff;

    const flowsDiff = (b.active_flows ?? 0) - (a.active_flows ?? 0);
    if (flowsDiff !== 0) return flowsDiff;

    const seenDiff = parseTimestampMs(b.last_seen) - parseTimestampMs(a.last_seen);
    if (seenDiff !== 0) return seenDiff;

    const labelDiff = deviceDisplayName(a).localeCompare(deviceDisplayName(b), undefined, {
      sensitivity: "base",
      numeric: true,
    });
    if (labelDiff !== 0) return labelDiff;

    return a.mac.localeCompare(b.mac);
  });
}

export function filterKnownDevices(devices: readonly KnownDevice[], query: string): KnownDevice[] {
  const tokens = query
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  if (!tokens.length) return [...devices];

  return devices.filter(device => {
    const fullHost = (device.hostname ?? "").toLowerCase();
    const shortHost = stripLocalHostnameSuffix(device.hostname).toLowerCase();
    const mac = device.mac.toLowerCase();
    const macDash = mac.replaceAll(":", "-");
    const macBare = mac.replaceAll(":", "");
    const ips = (device.ips ?? []).map(ip => ip.toLowerCase());
    const sets = (device.client_sets ?? []).map(set => set.toLowerCase());

    return tokens.every(token => {
      const bareToken = token.replace(/[:-]/g, "");
      if (shortHost.includes(token) || fullHost.includes(token)) return true;
      if (mac.includes(token) || macDash.includes(token)) return true;
      if (bareToken.length >= 2 && /^[0-9a-f]+$/.test(bareToken) && macBare.includes(bareToken)) return true;
      if (ips.some(ip => ip.includes(token))) return true;
      if (sets.some(set => set.includes(token))) return true;
      return false;
    });
  });
}

export function findKnownDeviceByMAC(
  devices: readonly KnownDevice[],
  mac?: string | null,
): KnownDevice | undefined {
  const normalized = normalizeMAC(mac);
  if (!normalized) return undefined;
  return devices.find(device => (normalizeMAC(device.mac) ?? device.mac.toLowerCase()) === normalized);
}

export interface KnownDevicesSnapshot {
  devices: KnownDevice[];
  loading: boolean;
  loaded: boolean;
  unavailable: boolean;
  error: string | null;
}

const EMPTY_SNAPSHOT: KnownDevicesSnapshot = Object.freeze({
  devices: [],
  loading: false,
  loaded: false,
  unavailable: false,
  error: null,
});

interface StoreState {
  snapshot: KnownDevicesSnapshot;
  fetchedAt: number;
  version: number;
  inFlight: Promise<KnownDevice[]> | null;
  lastRequest: KnownDevicesRequest | null;
  enabledCount: number;
  listeners: Set<() => void>;
}

const store: StoreState = {
  snapshot: EMPTY_SNAPSHOT,
  fetchedAt: 0,
  version: 0,
  inFlight: null,
  lastRequest: null,
  enabledCount: 0,
  listeners: new Set(),
};

function emit() {
  for (const listener of store.listeners) listener();
}

function setSnapshot(next: KnownDevicesSnapshot) {
  store.snapshot = next;
  emit();
}

function subscribe(listener: () => void) {
  store.listeners.add(listener);
  return () => {
    store.listeners.delete(listener);
  };
}

function getSnapshot(): KnownDevicesSnapshot {
  return store.snapshot;
}

export function clearKnownDevicesCache() {
  store.version++;
  store.fetchedAt = 0;
  store.inFlight = null;
  store.lastRequest = null;
  if (store.snapshot !== EMPTY_SNAPSHOT) {
    setSnapshot(EMPTY_SNAPSHOT);
  }
}

async function fetchKnownDevices(req: KnownDevicesRequest, force: boolean): Promise<KnownDevice[]> {
  if (!force && store.inFlight) return store.inFlight;
  if (!force && store.snapshot.loaded && !store.snapshot.unavailable && Date.now() - store.fetchedAt < STALE_MS) {
    return store.snapshot.devices;
  }

  const version = ++store.version;
  store.lastRequest = req;
  setSnapshot({
    ...store.snapshot,
    loading: true,
    error: null,
  });

  const promise = (async () => {
    try {
      const response = await req<KnownDevicesResponse>("/api/devices", "GET");
      if (version !== store.version) return store.snapshot.devices;
      const rawList = Array.isArray(response?.devices) ? response.devices : [];
      const deduped = new Map<string, KnownDevice>();
      for (const item of rawList) {
        if (!item?.mac) continue;
        const normalized = normalizeKnownDevice(item);
        deduped.set(normalized.mac, normalized);
      }
      const sorted = sortKnownDevices([...deduped.values()]);
      store.fetchedAt = Date.now();
      setSnapshot({
        devices: sorted,
        loading: false,
        loaded: true,
        unavailable: false,
        error: null,
      });
      return sorted;
    } catch (err) {
      if (version !== store.version) return store.snapshot.devices;
      store.fetchedAt = Date.now();
      setSnapshot({
        devices: [],
        loading: false,
        loaded: true,
        unavailable: true,
        error: toErrorMessage(err),
      });
      return [];
    } finally {
      if (version === store.version) {
        store.inFlight = null;
      }
    }
  })();

  store.inFlight = promise;
  return promise;
}

/**
 * Imperatively refreshes the shared known-devices directory (`GET /api/devices`).
 * No-ops when no admin-authorized request handle is active.
 */
export function refreshKnownDevices(req?: KnownDevicesRequest): Promise<KnownDevice[]> {
  const target = req ?? (store.enabledCount > 0 ? store.lastRequest : null);
  if (!target) return Promise.resolve([]);
  return fetchKnownDevices(target, true);
}

export interface UseKnownDevicesResult extends KnownDevicesSnapshot {
  refresh: () => Promise<KnownDevice[]>;
}

/**
 * Shared client cache hook for `GET /api/devices`.
 * Strictly fetches ONLY when `enabled === true` (Administrator access).
 */
export function useKnownDevices(enabled: boolean, request: KnownDevicesRequest): UseKnownDevicesResult {
  const snapshot = useSyncExternalStore(subscribe, getSnapshot, () => EMPTY_SNAPSHOT);
  const wasEnabledRef = useRef(false);

  useEffect(() => {
    if (enabled) {
      store.enabledCount++;
      wasEnabledRef.current = true;
      void fetchKnownDevices(request, false);
      return () => {
        store.enabledCount = Math.max(0, store.enabledCount - 1);
      };
    }
    if (wasEnabledRef.current) {
      wasEnabledRef.current = false;
      if (store.enabledCount === 0) {
        clearKnownDevicesCache();
      }
    }
    return undefined;
  }, [enabled, request]);

  const refresh = useCallback(() => {
    if (!enabled) return Promise.resolve([]);
    return fetchKnownDevices(request, true);
  }, [enabled, request]);

  if (!enabled) {
    return {
      ...EMPTY_SNAPSHOT,
      refresh,
    };
  }

  return {
    ...snapshot,
    refresh,
  };
}
