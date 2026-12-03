import { nanoseconds } from "./observe-time.ts";
import { compileIPMatcher, normalizeDeviceIdentity } from "./filter.ts";
import type { DNSQueryRecord, FlowRecord } from "./types.ts";

type FlowDNSIdentity = Pick<FlowRecord, "started_at" | "dest_ip" | "source_ip" | "mac" | "domain" | "sni">;

function dnsName(name?: string) {
  return (name ?? "").trim().replace(/\.$/, "").toLowerCase();
}

export function createDNSCorrelation(flow: FlowDNSIdentity) {
  const opened = nanoseconds(flow.started_at);
  const mac = normalizeDeviceIdentity(flow.mac ?? "");
  const sourceMatches = compileIPMatcher([flow.source_ip]);
  const destinationMatches = compileIPMatcher([flow.dest_ip]);
  const domain = dnsName(flow.domain);
  const sni = dnsName(flow.sni);

  function matches(query: DNSQueryRecord): boolean {
    if (opened === null || query.rcode !== "NOERROR" || query.error || !query.correlation_ttls) return false;
    const clientMac = normalizeDeviceIdentity(query.client_mac ?? "");
    if (mac && clientMac ? mac !== clientMac : !sourceMatches?.(query.client_ip)) return false;
    const ttl = query.correlation_ttls[flow.dest_ip] ??
      Object.entries(query.correlation_ttls).find(([address]) => destinationMatches?.(address))?.[1];
    if (!Number.isSafeInteger(ttl) || !ttl || ttl < 0) return false;
    const duration = Math.trunc(query.duration_ms * 1_000_000);
    if (!Number.isSafeInteger(duration) || duration < 0) return false;
    const sent = nanoseconds(query.timestamp);
    if (sent === null) return false;
    const age = opened - sent - BigInt(duration);
    return age >= 0n && age < BigInt(ttl) * 1_000_000_000n;
  }

  function merge(server: readonly DNSQueryRecord[], local?: Iterable<DNSQueryRecord>): DNSQueryRecord[] {
    if (!local) return [...server];
    // Server matches can include validated addresses outside the wire evidence budget.
    const rows = new Map(server.map(query => [query.id, query]));
    for (const query of local) if (!rows.has(query.id) && matches(query)) rows.set(query.id, query);
    const ranked = Array.from(rows.values(), query => {
      const name = dnsName(query.qname);
      return { query, nameMatch: Boolean(name && (name === domain || name === sni)), at: nanoseconds(query.timestamp) ?? 0n };
    });
    ranked.sort((a, b) => Number(b.nameMatch) - Number(a.nameMatch) || Number(b.at - a.at));
    return ranked.slice(0, 8).map(({ query }) => query);
  }
  return { matches, merge };
}
