import { canMatchFlowLocally, createFlowMatcher, isErrorFlow, normalizeDeviceIdentity, windowDurationMs } from "./filter.ts";
import { flowWindowBytes } from "./flow-samples.ts";
import type { ObserveHistory } from "./session-history.ts";
import { compareObserveTimes } from "./observe-time.ts";
import { flowDomainLabel } from "./topology-flow-identity.ts";
import { flowDeviceIP, flowDeviceMAC, geoCityKey, isInboundFlow, trafficArcKey } from "./types.ts";
import type { FlowFilter, FlowRecord, ObserveGeoCityStat, ObserveGeoStat, ObserveStatsResponse, ObserveTopEntry, ObserveTrafficArc } from "./types.ts";

export const TAB_RANKING_COVERAGE = "Includes completed flows observed in this tab. Active traffic outside the router’s top entries may be missing from rankings.";

type Totals = { flows: number; upload_bytes: number; download_bytes: number };
function rank(a: Totals, b: Totals) {
  return (b.upload_bytes + b.download_bytes) - (a.upload_bytes + a.download_bytes) || b.flows - a.flows;
}
/** Match backend rule identity: generation + policy + rule_id, falling back to expression only when rule_id is absent (#14). */
function ruleSelectorKey(rule: NonNullable<FlowFilter["rule"]>): string {
  return JSON.stringify([rule.generation, rule.policy, rule.id ? `id:${rule.id}` : `expr:${rule.expression ?? ""}`]);
}
function flowRuleSelector(flow: FlowRecord): FlowFilter["rule"] {
  const r = flow.rule;
  if (!r || (!r.expression && !r.policy && !r.rule_id)) return undefined;
  return {
    generation: r.generation,
    policy: r.policy ?? "",
    ...(r.rule_id ? { id: r.rule_id } : {}),
    ...(r.expression ? { expression: r.expression } : {}),
  };
}

// A zero-retention router's snapshot already includes every matching active flow.
// Kernel close timestamps can precede delivery. Compare daemon completion order to the snapshot.
export function withTabClosedFlows(
  server: ObserveStatsResponse, history: ObserveHistory, filter: FlowFilter, topK: number,
): ObserveStatsResponse {
  if (server.completed_through === undefined || filter.active_only || !canMatchFlowLocally(filter)) return server;
  const { since, until, window: _window, ...scope } = filter;
  const matches = createFlowMatcher(scope);
  const duration = windowDurationMs(server.window);
  const subMillis = /\.\d{3}(\d{1,6})(?:Z|[+-]\d\d:\d\d)$/.exec(server.observed_at)?.[1] ?? "";
  const from = since ?? (until || duration === null ? undefined
    : new Date(Date.parse(server.observed_at) - duration).toISOString().replace("Z", subMillis + "Z"));
  const to = until ?? server.observed_at;
  const closed: FlowRecord[] = [];
  for (const flow of history.rows("flow")) {
    if (!flow.completion_seq || flow.completion_seq > server.completed_through || flow.state === "active" || !matches(flow)) continue;
    if (compareObserveTimes(flow.updated_at, server.observed_at) <= 0 &&
        (!from || compareObserveTimes(flow.updated_at, from) >= 0) && compareObserveTimes(flow.started_at, to) <= 0) closed.push(flow);
  }
  if (!closed.length) return server;

  const result = { ...server, summary: { ...server.summary }, tab_closed_flows: closed.length };
  const topKeys = ["top_devices", "top_domains", "top_nodes", "top_outbounds", "top_processes", "top_rules"] as const;
  const tops = new Map(topKeys.map(key => [key, new Map((server[key] ?? []).map(row => [
    key === "top_rules" && row.rule ? ruleSelectorKey(row.rule) : row.key,
    { ...row },
  ]))]));
  const geo = new Map(server.geo.map(row => [row.country_code, { ...row }]));
  const geoCities = new Map<string, Map<string, ObserveGeoCityStat>>();
  const arcs = new Map(server.arcs?.map(row => [trafficArcKey(row), { ...row }]));
  const locations = new Map(server.node_locations.map(node => [node.node_id, node]));
  for (const flow of closed) {
    const { upload, download, incomplete } = flowWindowBytes(flow, history.counterSamples(flow), from, to);
    if (incomplete) result.window_bytes_incomplete = true;
    const verdict = flow.verdict === "mitm"
      ? (flow.node_id || flow.outbound && flow.outbound.toLowerCase() !== "direct" ? "proxy" : "direct")
      : flow.verdict;
    const addTotals = (row: Totals) => {
      row.flows++;
      row.upload_bytes += upload;
      row.download_bytes += download;
    };
    const addTop = (
      field: typeof topKeys[number],
      key?: string,
      label = key,
      sublabel?: string,
      country_code?: string,
      rule?: FlowFilter["rule"],
    ) => {
      if (!key) return;
      const map = tops.get(field)!;
      const mapKey = field === "top_rules" && rule ? ruleSelectorKey(rule) : key;
      const row: ObserveTopEntry = map.get(mapKey) ?? {
        key,
        label: label || key,
        sublabel,
        country_code,
        ...(rule ? { rule } : {}),
        flows: 0,
        active_flows: 0,
        upload_bytes: 0,
        download_bytes: 0,
      };
      addTotals(row);
      if (verdict === "block") row.blocked_flows = (row.blocked_flows ?? 0) + 1;
      if (field === "top_devices" && flow.client_sets?.length) row.client_sets = [...new Set([...(row.client_sets ?? []), ...flow.client_sets])];
      if (field === "top_rules" && rule && !row.rule) row.rule = rule;
      map.set(mapKey, row);
    };
    const s = result.summary;
    s.total_flows++;
    if (flow.mitm || flow.verdict === "mitm") s.mitm_flows++;
    if (isErrorFlow(flow)) s.error_flows = (s.error_flows ?? 0) + 1;
    const inbound = isInboundFlow(flow);
    if (inbound) {
      s.inbound_flows = (s.inbound_flows ?? 0) + 1;
      s.inbound_upload_bytes = (s.inbound_upload_bytes ?? 0) + upload;
      s.inbound_download_bytes = (s.inbound_download_bytes ?? 0) + download;
    }
    s.upload_bytes += upload;
    s.download_bytes += download;
    if (verdict === "block") s.blocked_flows++;
    else {
      s[`${verdict}_flows`]++;
      s[`${verdict}_upload_bytes`] += upload;
      s[`${verdict}_download_bytes`] += download;
    }
    const cc = flow.dest_geo?.country_code?.toUpperCase();
    const node = flow.node_id && locations.get(flow.node_id);
    const via = flow.node_geo ?? (node ? node.location : undefined);
    const deviceMAC = flowDeviceMAC(flow);
    const deviceIP = flowDeviceIP(flow);
    const device = normalizeDeviceIdentity(deviceMAC || deviceIP || "");
    addTop("top_devices", device, flow.hostname || device, flow.hostname && deviceMAC ? device : deviceIP);
    addTop("top_domains", flowDomainLabel(flow), undefined, flow.dest_ip, cc);
    addTop("top_nodes", flow.node_id || flow.node_name, flow.node_name, flow.outbound, via?.country_code);
    addTop("top_outbounds", flow.outbound);
    addTop("top_processes", flow.process_name, undefined, flow.origin);
    const ruleSelector = flowRuleSelector(flow);
    if (ruleSelector && (flow.rule?.expression || flow.rule?.policy)) {
      const rulePolicy = flow.rule.policy ?? "";
      const ruleLabel = flow.rule.expression || rulePolicy;
      const ruleSub = rulePolicy === ruleLabel ? flow.rule.rule_id : rulePolicy;
      const ruleKey = `${rulePolicy}:${flow.rule.rule_id || flow.rule.expression || ""}`;
      addTop("top_rules", ruleKey, ruleLabel, ruleSub || undefined, undefined, ruleSelector);
    }
    if (!cc) continue;
    const existingCountry = geo.get(cc);
    const country: ObserveGeoStat = existingCountry ?? {
      country_code: cc, country_name: flow.dest_geo?.country_name || cc, continent_code: flow.dest_geo?.continent_code,
      latitude: flow.dest_geo?.latitude ?? 0, longitude: flow.dest_geo?.longitude ?? 0,
      active_flows: 0, direct_flows: 0, proxy_flows: 0, blocked_flows: 0, flows: 0, upload_bytes: 0, download_bytes: 0,
    };
    addTotals(country);
    if (verdict === "block") country.blocked_flows++;
    else if (verdict === "direct") country.direct_flows++;
    else country.proxy_flows++;
    geo.set(cc, country);
    const peerCity = flow.dest_geo?.city?.trim() || undefined;
    const rawLat = flow.dest_geo?.latitude ?? 0;
    const rawLon = flow.dest_geo?.longitude ?? 0;
    const hasCoords = Boolean(geoCityKey(undefined, rawLat, rawLon));
    const peerLat = hasCoords ? rawLat : country.latitude;
    const peerLon = hasCoords ? rawLon : country.longitude;
    const cityKey = geoCityKey(peerCity, peerLat, peerLon);
    const distinctCoords = hasCoords && existingCountry &&
      (Math.abs(peerLat - country.latitude) > 0.05 || Math.abs(peerLon - country.longitude) > 0.05);
    if (peerCity || distinctCoords) {
      let cities = geoCities.get(cc);
      if (!cities) {
        cities = new Map(country.cities?.map(city => [geoCityKey(city.city, city.latitude, city.longitude), { ...city }]));
        geoCities.set(cc, cities);
      }
      const city = cities.get(cityKey) ?? {
        city: peerCity, latitude: peerLat, longitude: peerLon, flows: 0, active_flows: 0, upload_bytes: 0, download_bytes: 0,
      };
      if (hasCoords && !geoCityKey(undefined, city.latitude, city.longitude)) {
        city.latitude = peerLat;
        city.longitude = peerLon;
      }
      addTotals(city);
      cities.set(cityKey, city);
    }
    const local = server.local_origin;
    const route: ObserveTrafficArc = {
      direction: inbound ? "inbound" : "outbound", verdict,
      source_country: inbound ? cc : local?.country_code,
      source_city: inbound ? peerCity : local?.city,
      source_lat: inbound ? peerLat : local?.latitude ?? 0,
      source_lon: inbound ? peerLon : local?.longitude ?? 0,
      via_node_id: flow.node_id, via_node_name: flow.node_name || (node ? node.node_name : undefined),
      via_country: via?.country_code, via_city: via?.city, via_lat: via?.latitude, via_lon: via?.longitude,
      dest_country: inbound ? local?.country_code ?? "" : cc,
      dest_city: inbound ? local?.city : peerCity,
      dest_lat: inbound ? local?.latitude ?? 0 : peerLat,
      dest_lon: inbound ? local?.longitude ?? 0 : peerLon,
      flows: 0, active_flows: 0, upload_bytes: 0, download_bytes: 0,
    };
    const key = trafficArcKey(route);
    const arc = arcs.get(key) ?? route;
    addTotals(arc);
    arcs.set(key, arc);
  }
  for (const key of topKeys) result[key] = [...tops.get(key)!.values()].sort((a, b) => rank(a, b) || a.key.localeCompare(b.key)).slice(0, topK);
  for (const [cc, cities] of geoCities) {
    geo.get(cc)!.cities = [...cities.values()].sort((a, b) => rank(a, b) ||
      (a.city ?? "").localeCompare(b.city ?? "") || a.latitude - b.latitude || a.longitude - b.longitude).slice(0, 16);
  }
  result.geo = [...geo.values()].sort((a, b) => rank(a, b) || a.country_code.localeCompare(b.country_code));
  result.summary.countries = result.geo.length;
  result.arcs = [...arcs.values()].sort((a, b) => rank(a, b) || trafficArcKey(a).localeCompare(trafficArcKey(b))).slice(0, 128);
  return result;
}
