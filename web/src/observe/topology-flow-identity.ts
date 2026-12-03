import { normalizeDeviceIdentity, normalizeIPAddress } from "./filter.ts";
import { flowIngressInterface, hasInboundDnat, isForwardedInbound, isInboundFlow } from "./types.ts";
import type { FlowRecord } from "./types.ts";

export function flowDomainLabel(flow: FlowRecord): string {
  return (flow.domain?.trim() || flow.sni?.trim() || "").toLowerCase().replace(/\.$/, "");
}

export function topologyInboundGatewayId(flow: FlowRecord): string {
  const iface = flowIngressInterface(flow) || "wan";
  return `out:inbound:${hasInboundDnat(flow) ? "dnat" : "local"}:${iface.toLowerCase()}`;
}

// Match the server's single identity per tier. A named endpoint and a bare IP
// on the same socket address can belong to entirely different routes.
export function flowSourceId(flow: FlowRecord): string {
  if (isInboundFlow(flow)) {
    const iface = flowIngressInterface(flow);
    const ip = normalizeIPAddress(flow.source_ip?.trim() || "unknown");
    return iface ? `in:wan:${iface}/${ip}` : `in:wan:${ip}`;
  }
  if (flow.process_name && (flow.origin === "local" || flow.origin === "daemon" || !flow.mac)) {
    return `src:proc:${flow.process_name.toLowerCase()}`;
  }
  if (flow.mac) return `src:dev:${normalizeDeviceIdentity(flow.mac)}`;
  return `src:ip:${normalizeIPAddress(flow.source_ip || "unknown")}`;
}

export function flowDestinationId(flow: FlowRecord): string {
  if (isInboundFlow(flow)) {
    // Reuse the EXACT same canonical LAN/Local internal node ID as outbound flows (zero duplicate internal cards!).
    if (isForwardedInbound(flow)) {
      if (flow.mac) return `src:dev:${normalizeDeviceIdentity(flow.mac)}`;
      return `src:ip:${normalizeIPAddress(flow.dest_ip?.trim() || "unknown")}`;
    }
    if (flow.process_name?.trim()) {
      return `src:proc:${flow.process_name.trim().toLowerCase()}`;
    }
    const ipKey = flow.dest_ip?.trim() ? normalizeIPAddress(flow.dest_ip) : "";
    return `src:local:${ipKey || "router"}`;
  }
  const name = flowDomainLabel(flow);
  if (name) return `dst:domain:${name}`;
  if (flow.dest_ip?.trim()) return `dst:ip:${normalizeIPAddress(flow.dest_ip)}`;
  if (flow.dest_geo?.country_code?.trim()) return `dst:country:${flow.dest_geo.country_code.trim().toUpperCase()}`;
  return "dst:ip:unknown";
}

export function topologyIdentityKey(id: string): string {
  if (id.startsWith("dst:domain:") || id.startsWith("dst:dom:")) {
    return "dst:domain:" + id.slice(id.indexOf(":", 4) + 1).trim().toLowerCase().replace(/\.$/, "");
  }
  if (/^out:[^:]+$/.test(id) && id !== "out:direct" && id !== "out:block") {
    return "out:group:" + id.slice(4).toLowerCase();
  }
  if (id.startsWith("dst:ip:") || id.startsWith("src:ip:")) return id.slice(0, 7) + normalizeIPAddress(id.slice(7));
  if (id.startsWith("in:wan:")) {
    const addressOffset = id.indexOf("/", 7) + 1;
    if (addressOffset) return id.slice(0, addressOffset) + normalizeIPAddress(id.slice(addressOffset));
    return "in:wan:" + normalizeIPAddress(id.slice(7));
  }
  if (id.startsWith("src:wan:")) {
    const addressOffset = id.indexOf("/", 8) + 1;
    if (addressOffset) return id.slice(0, addressOffset) + normalizeIPAddress(id.slice(addressOffset));
    return "src:wan:" + normalizeIPAddress(id.slice(8));
  }
  if (id.startsWith("dst:lan:")) return "dst:lan:" + normalizeDeviceIdentity(id.slice(8));
  if (id.startsWith("src:dev:")) return "src:dev:" + normalizeDeviceIdentity(id.slice(8));
  return id;
}
