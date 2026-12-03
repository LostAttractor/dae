import { deviceIdentityKey, deviceMAC, normalizeDeviceIdentity, normalizeFilter, normalizeIPAddress } from "./filter.ts";
import { flowDeviceIP, flowDeviceMAC, isActiveFlow } from "./types.ts";
import type {
  FlowFilter,
  FlowRecord,
  ObserveStatsResponse,
  TopologyResponse,
} from "./types.ts";

export interface ObservedDeviceIPStat {
  ip: string;
  activeFlows: number;
  totalFlows: number;
  uploadRateBps: number;
  downloadRateBps: number;
  totalBytes: number;
}

export interface ObservedDevice {
  key: string;
  kind: "mac" | "ip";
  value: string;
  label: string;
  mac?: string;
  ip?: string;
  ips: string[];
  ipStats: Record<string, ObservedDeviceIPStat>;
  activeFlows: number;
  totalFlows: number;
  uploadRateBps: number;
  downloadRateBps: number;
  totalBytes: number;
}

function compareDeviceIPs(a: string, b: string): number {
  const aV6 = a.includes(":") ? 1 : 0;
  const bV6 = b.includes(":") ? 1 : 0;
  if (aV6 !== bV6) return aV6 - bV6;
  return a.localeCompare(b);
}

function addIPToDevice(
  device: ObservedDevice,
  ip: string | undefined,
) {
  if (!ip) return;
  if (!device.ips.includes(ip)) {
    device.ips.push(ip);
    device.ips.sort(compareDeviceIPs);
  }
  device.ip = device.ips[0];
  device.ipStats[ip] ??= { ip, activeFlows: 0, totalFlows: 0, uploadRateBps: 0, downloadRateBps: 0, totalBytes: 0 };
}

/**
 * Aggregate observed LAN devices from live flows, topology source nodes, and stats top_devices,
 * grouping all observed IPv4/IPv6 addresses belonging to the same MAC into ONE unified ObservedDevice,
 * sorted by live activity (active flows, live throughput, total bytes, total flows).
 */
export function extractObservedDevices(
  flows: readonly FlowRecord[],
  topology?: TopologyResponse | null,
  stats?: ObserveStatsResponse | null,
): ObservedDevice[] {
  const map = new Map<string, ObservedDevice>();
  const byIP = new Map<string, ObservedDeviceIPStat>();
  const owners = new Map<string, string | null>();
  for (const flow of flows) {
    const deviceMAC = flowDeviceMAC(flow);
    const mac = deviceMAC ? normalizeDeviceIdentity(deviceMAC) : undefined;
    const ip = normalizeIPAddress(flowDeviceIP(flow) ?? "") || undefined;
    const value = mac || ip;
    if (!value) continue;
    const key = deviceIdentityKey(value);
    const label = flow.hostname || ip || value;
    let device = map.get(key);
    if (!device) {
      device = { key, kind: mac ? "mac" : "ip", value, label, mac, ip, ips: [], ipStats: {},
        activeFlows: 0, totalFlows: 0, uploadRateBps: 0, downloadRateBps: 0, totalBytes: 0 };
      map.set(key, device);
    } else if (flow.hostname && (device.label === value || device.ips.includes(device.label))) {
      device.label = flow.hostname;
    }
    addIPToDevice(device, ip);
    const counters: Array<ObservedDevice | ObservedDeviceIPStat> = [device];
    if (ip) {
      if (mac) {
        if (!owners.has(ip)) owners.set(ip, key);
        else if (owners.get(ip) !== key) owners.set(ip, null);
      }
      let address = byIP.get(ip);
      if (!address) {
        address = { ip, activeFlows: 0, totalFlows: 0, uploadRateBps: 0, downloadRateBps: 0, totalBytes: 0 };
        byIP.set(ip, address);
      }
      counters.push(address);
    }
    for (const count of counters) {
      count.activeFlows += isActiveFlow(flow) ? 1 : 0;
      count.totalFlows++;
      count.uploadRateBps += flow.upload_rate_bps ?? 0;
      count.downloadRateBps += flow.download_rate_bps ?? 0;
      count.totalBytes += (flow.upload_bytes ?? 0) + (flow.download_bytes ?? 0);
    }
  }

  if (topology) {
    for (const node of topology.nodes) {
      if (node.column !== "source" || node.kind !== "device") continue;
      const mac = node.id.startsWith("src:dev:")
        ? normalizeDeviceIdentity(node.id.slice("src:dev:".length))
        : node.sublabel && deviceMAC.test(node.sublabel)
          ? normalizeDeviceIdentity(node.sublabel)
          : undefined;
      const ip = node.id.startsWith("src:ip:")
        ? normalizeIPAddress(node.id.slice("src:ip:".length))
        : node.sublabel && !deviceMAC.test(node.sublabel)
          ? normalizeIPAddress(node.sublabel)
          : undefined;
      if (!mac && !ip) continue;
      const key = mac ? `mac:${mac}` : `ip:${ip!}`;
      const existing = map.get(key);
      if (existing) {
        existing.activeFlows = Math.max(existing.activeFlows, node.active_flows);
        existing.totalFlows = Math.max(existing.totalFlows, node.total_flows);
        existing.uploadRateBps = Math.max(existing.uploadRateBps, node.upload_rate_bps || 0);
        existing.downloadRateBps = Math.max(existing.downloadRateBps, node.download_rate_bps || 0);
        existing.totalBytes = Math.max(existing.totalBytes, (node.upload_bytes || 0) + (node.download_bytes || 0));
        addIPToDevice(existing, ip);
        if (node.label && (existing.label === existing.mac || existing.ips.includes(existing.label))) {
          existing.label = node.label;
        }
      } else {
        const created: ObservedDevice = {
          key,
          kind: mac ? "mac" : "ip",
          value: mac || ip!,
          label: node.label || ip || mac || key,
          mac,
          ip,
          ips: [],
          ipStats: {},
          activeFlows: node.active_flows,
          totalFlows: node.total_flows,
          uploadRateBps: node.upload_rate_bps || 0,
          downloadRateBps: node.download_rate_bps || 0,
          totalBytes: (node.upload_bytes || 0) + (node.download_bytes || 0),
        };
        addIPToDevice(created, ip);
        map.set(key, created);
      }
    }
  }

  if (stats?.top_devices) {
    for (const entry of stats.top_devices) {
      const mac = deviceMAC.test(entry.key)
        ? normalizeDeviceIdentity(entry.key)
        : entry.sublabel && deviceMAC.test(entry.sublabel)
          ? normalizeDeviceIdentity(entry.sublabel)
          : undefined;
      const ip = !deviceMAC.test(entry.key)
        ? normalizeIPAddress(entry.key)
        : entry.sublabel && !deviceMAC.test(entry.sublabel)
          ? normalizeIPAddress(entry.sublabel)
          : undefined;
      if (!mac && !ip) continue;
      const key = mac ? `mac:${mac}` : `ip:${ip!}`;
      const existing = map.get(key);
      if (existing) {
        addIPToDevice(existing, ip);
      } else {
        const created: ObservedDevice = {
          key,
          kind: mac ? "mac" : "ip",
          value: mac || ip!,
          label: entry.label || ip || mac || key,
          mac,
          ip,
          ips: [],
          ipStats: {},
          activeFlows: entry.active_flows,
          totalFlows: entry.flows,
          uploadRateBps: entry.upload_rate_bps || 0,
          downloadRateBps: entry.download_rate_bps || 0,
          totalBytes: (entry.upload_bytes || 0) + (entry.download_bytes || 0),
        };
        addIPToDevice(created, ip);
        map.set(key, created);
      }
    }
  }

  // Selecting a MAC matches that MAC alone. Selecting an IP (including an expanded
  // address row) matches every flow on that device IP, even when multiple devices used it.
  for (const device of map.values()) {
    for (const ip of device.ips) {
      const counts = byIP.get(ip);
      if (!counts) continue;
      device.ipStats[ip] = counts;
      if (device.kind !== "ip") continue;
      const ownerKey = owners.get(ip);
      const owner = ownerKey && map.get(ownerKey);
      if (device.label === ip && owner && owner.label !== owner.mac && !owner.ips.includes(owner.label)) {
        device.label = owner.label;
      }
      device.activeFlows = Math.max(device.activeFlows, counts.activeFlows);
      device.totalFlows = Math.max(device.totalFlows, counts.totalFlows);
      device.uploadRateBps = Math.max(device.uploadRateBps, counts.uploadRateBps);
      device.downloadRateBps = Math.max(device.downloadRateBps, counts.downloadRateBps);
      device.totalBytes = Math.max(device.totalBytes, counts.totalBytes);
    }
  }

  return [...map.values()].sort((a, b) => {
    const aLive = a.activeFlows > 0 ? 1 : 0;
    const bLive = b.activeFlows > 0 ? 1 : 0;
    if (aLive !== bLive) return bLive - aLive;
    const aRate = a.uploadRateBps + a.downloadRateBps;
    const bRate = b.uploadRateBps + b.downloadRateBps;
    if (aRate !== bRate) return bRate - aRate;
    if (a.activeFlows !== b.activeFlows) return b.activeFlows - a.activeFlows;
    if (a.totalBytes !== b.totalBytes) return b.totalBytes - a.totalBytes;
    if (a.totalFlows !== b.totalFlows) return b.totalFlows - a.totalFlows;
    return a.label.localeCompare(b.label);
  });
}

export function selectedDeviceKeysFromFilter(filter: FlowFilter): Set<string> {
  return new Set(filter.device_ids?.map(deviceIdentityKey));
}

export function excludedDeviceKeysFromFilter(filter: FlowFilter): Set<string> {
  return new Set(filter.exclude?.device_ids?.map(deviceIdentityKey));
}

export function applyDeviceSelectionToFilter(
  filter: FlowFilter,
  selectedKeys: ReadonlySet<string>,
): FlowFilter {
  return normalizeFilter({
    ...filter,
    device_ids: [...selectedKeys].map(key => key.slice(key.indexOf(":") + 1)),
    exclude: filter.exclude && {
      ...filter.exclude,
      device_ids: filter.exclude.device_ids?.filter(id => !selectedKeys.has(deviceIdentityKey(id))),
    },
  });
}

export function toggleDeviceExclusionInFilter(filter: FlowFilter, deviceKey: string): FlowFilter {
  const excluded = excludedDeviceKeysFromFilter(filter);
  const remove = excluded.has(deviceKey);
  return normalizeFilter({
    ...filter,
    device_ids: remove ? filter.device_ids : filter.device_ids?.filter(id => deviceIdentityKey(id) !== deviceKey),
    exclude: {
      ...filter.exclude,
      device_ids: remove
        ? filter.exclude?.device_ids?.filter(id => deviceIdentityKey(id) !== deviceKey)
        : [...(filter.exclude?.device_ids ?? []), deviceKey.slice(deviceKey.indexOf(":") + 1)],
    },
  });
}
