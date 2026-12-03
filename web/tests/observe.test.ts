import assert from "node:assert/strict";
import test from "node:test";
import { filterCompletions } from "../src/observe/expression-completions.ts";
import { decodeObserveParams, encodeObserveParams } from "../src/url-state.ts";
import {
  BARE_IP_ONLY_EXPR,
  appendFilterRule,
  canMatchFlowLocally,
  canMatchDNSLocally,
  canMatchL7Locally,
  exactDomainFilter,
  normalizeIPAddress,
  normalizeDomainPatterns,
  normalizeL7Filter,
  createDeviceAddressMatcher,
  createFlowMatcher,
  filterKey,
  filterToChips,
  formatDuration,
  formatEndpoint,
  formatRuleCompact,
  formatRuleReadable,
  isDaePredicateExpression,
  isFilterEmpty,
  matchesDNSQuery,
  matchesFlow,
  mergeFilterPatch,
  normalizeDNSFilter,
  normalizeFilter,
  parseQuickFilterToken,
  removeFilterChip,
  toggleFilterChipNegation,
} from "../src/observe/filter.ts";
import {
  applyDeviceSelectionToFilter,
  excludedDeviceKeysFromFilter,
  extractObservedDevices,
  foldQuietLanSources,
  selectedDeviceKeysFromFilter,
  toggleDeviceExclusionInFilter,
} from "../src/observe/device-helpers.ts";
import {
  applyFrozenRowOrder,
  buildHistoryChartPoints,
  buildSeriesChartPoints,
  peakSeriesRate,
} from "../src/traffic-data.ts";
import { toggleExcludeFilterPatch } from "../src/observe/topology-layout.ts";
import { flowWindowBytes } from "../src/observe/flow-samples.ts";
import { withTabClosedFlows } from "../src/observe/session-stats.ts";
import { ObserveHistory } from "../src/observe/session-history.ts";
import { matchesL7Exchange } from "../src/observe/inspect-helpers.ts";
import { createSSEParser, ObserveStreamClient } from "../src/observe/sse-parser.ts";
import {
  createObserveStoreCore,
  type StreamFactoryOptions,
  MAX_DNS_QUERIES,
  MAX_FLOWS,
  MAX_L7_EXCHANGES,
  sortFlows,
} from "../src/observe/store-core.ts";
import type {
  DNSQueryRecord,
  FlowRecord,
  L7Exchange,
  ObserveCapabilities,
  ObserveStreamEvent,
  ObserveStatsResponse,
  StreamStatus,
  TopologyResponse,
} from "../src/observe/types.ts";

function makeFlow(overrides: Partial<FlowRecord> = {}): FlowRecord {
  const id = overrides.id ?? "flow-1";
  return {
    id,
    flow_id: overrides.flow_id ?? "1",
    state: "active",
    datapath: "userspace",
    verdict: "proxy",
    protocol: "tcp",
    ip_version: 4,
    started_at: "2026-11-21T05:00:00Z",
    updated_at: "2026-11-21T05:00:05Z",
    duration_ms: 5000,
    source_ip: "192.168.1.10",
    source_port: 54321,
    dest_ip: "1.1.1.1",
    dest_port: 443,
    domain: "api.example.com",
    mac: "02:00:00:00:00:10",
    hostname: "laptop",
    process_name: "curl",
    outbound: "proxy_jp",
    node_id: "node-tokyo",
    node_name: "Tokyo",
    dest_geo: { country_code: "US", country_name: "United States", asn: 13335, as_org: "Cloudflare" },
    upload_bytes: 1024,
    download_bytes: 4096,
    ...overrides,
  };
}

function makeL7(overrides: Partial<L7Exchange> = {}): L7Exchange {
  return {
    id: overrides.id ?? "l7-1",
    flow_id: overrides.flow_id ?? "1",
    started_at: "2026-11-21T05:00:01Z",
    duration_ms: 42.5,
    scheme: "https",
    protocol: "HTTP/2.0",
    kind: "http",
    method: "GET",
    url: "https://api.example.com/v1/items",
    host: "api.example.com",
    path: "/v1/items",
    status: 200,
    outcome: "ok",
    request_bytes: 120,
    response_bytes: 2048,
    ...overrides,
  };
}

test("filter normalization, token parsing, chips, and client-side matching", () => {
  assert.equal(isFilterEmpty({ verdicts: [], search: "   " }), true);

  const normalized = normalizeFilter({
    countries: ["us", "US", "jp"],
    macs: ["02:00:00:00:00:AA"],
    ports: [443, 443, 0, 70000],
    domains: ["Example.COM"],
    active_only: false,
    search: "  cloudflare  ",
  });
  assert.deepEqual(normalized, {
    countries: ["US", "JP"],
    macs: ["02:00:00:00:00:aa"],
    ports: [443],
    domains: ["example.com"],
    search: "cloudflare",
  });

  assert.deepEqual(parseQuickFilterToken("verdict:proxy"), { verdicts: ["proxy"] });
  assert.deepEqual(parseQuickFilterToken("dp:kernel"), { datapaths: ["kernel"] });
  for (const invalid of ["port:", "dport:70000", "-port:0", "proto:ttcp", "asn:AS", "active:typo", "domain:suffix:", "-host:keyword:", "expr:"]) {
    assert.throws(() => parseQuickFilterToken(invalid), Error, invalid);
  }
  for (const invalid of ["-expr:dport(443)", "! Expr: dport(443)"]) {
    assert.throws(() => parseQuickFilterToken(invalid), /Negate the predicate/);
  }
  assert.deepEqual(parseQuickFilterToken("expr: !dport(443)"), { expr: "!dport(443)" });
  assert.deepEqual(parseQuickFilterToken("[2001:db8::1]:443"), { search: "[2001:db8::1]:443" });
  assert.deepEqual(parseQuickFilterToken("port:443"), { ports: [443] });
  assert.deepEqual(parseQuickFilterToken("country:jp"), { countries: ["JP"] });
  assert.deepEqual(parseQuickFilterToken("asn:AS13335"), { asns: [13335] });
  assert.deepEqual(parseQuickFilterToken("mitm:true"), { mitm_only: true });
  assert.deepEqual(parseQuickFilterToken("plain text"), { search: "plain text" });

  const merged = mergeFilterPatch({ outbounds: ["proxy_jp"] }, { outbounds: ["proxy_hk"], countries: ["us"] });
  assert.deepEqual(merged, { outbounds: ["proxy_jp", "proxy_hk"], countries: ["US"] });

  const chips = filterToChips(merged);
  assert.equal(chips.length, 3);
  const afterRemove = removeFilterChip(merged, chips[0]!);
  assert.deepEqual(afterRemove, { outbounds: ["proxy_hk"], countries: ["US"] });

  const flow = makeFlow();
  assert.equal(matchesFlow(flow, { verdicts: ["proxy"], countries: ["US"], domains: ["example.com"], asns: [13335] }), true);
  assert.equal(matchesFlow(flow, { countries: ["DE"] }), false);
  assert.equal(matchesFlow(flow, { mitm_only: true }), false);
  assert.equal(matchesFlow(flow, { search: "cloudflare" }), true);
  assert.equal(matchesFlow(flow, { search: "nonexistent" }), false);

  assert.equal(formatEndpoint("2001:db8::1", 443), "[2001:db8::1]:443");
  assert.equal(formatEndpoint("1.1.1.1", 443, "example.com"), "example.com:443");
  assert.equal(formatDuration(250), "250 ms");
  assert.equal(formatDuration(2500), "2.5 s");
  assert.equal(formatDuration(125_000), "2m 5s");
});

test("Add accumulates independently removable search terms and predicate expressions", () => {
  const build = (...input: string[]) => input.map(parseQuickFilterToken).reduce(appendFilterRule, {});
  const filter = build("laptop", "curl", "CURL", "-old", "-closed", "dport(443)", "pname(curl)", "dport(443)");
  assert.deepEqual(filter, {
    search: "laptop", search_terms: ["curl"], expr: "dport(443)", expressions: ["pname(curl)"],
    exclude: { search: "old", search_terms: ["closed"] },
  });
  assert.deepEqual(normalizeFilter({ search_terms: ["", " hello ", "HELLO"], expressions: ["dport(443)"] }),
    { search: "hello", expr: "dport(443)" });
  assert.deepEqual(normalizeFilter({ expr: 'domain("regexp:\\D")', expressions: ['domain("regexp:\\d")'] }).expressions,
    ['domain("regexp:\\d")'], "case can change the meaning of predicate arguments");
  assert.notEqual(filterKey(filter), filterKey({ ...filter, search_terms: ["other"] }));
  assert.notEqual(filterKey(filter), filterKey({ ...filter, expressions: ["dport(80)"] }));
  const chips = filterToChips(filter);
  assert.deepEqual(chips.map(c => c.id), ["search:laptop", "search:curl", "expr:dport(443)", "expr:pname(curl)", "exclude:search:old", "exclude:search:closed"]);
  for (const chip of chips) assert.deepEqual(filterToChips(removeFilterChip(filter, chip)).map(c => c.id),
    chips.filter(c => c !== chip).map(c => c.id));
  const inverted = toggleFilterChipNegation(filter, chips[0]!);
  assert.equal(inverted.search, "curl");
  assert.deepEqual(inverted.exclude, { search: "old", search_terms: ["closed", "laptop"] });
  const restored = toggleFilterChipNegation(inverted, filterToChips(inverted).find(c => c.id === "exclude:search:laptop")!);
  assert.deepEqual(restored.search_terms, ["laptop"]);
  assert.deepEqual(restored.exclude, filter.exclude);
  assert.deepEqual(mergeFilterPatch({ search: "old", expr: "dport(80)" }, { search: "new", expr: "dport(443)" }),
    { search: "new", expr: "dport(443)" });
  assert.deepEqual(build("outbound:proxy", "outbound:direct"), { outbounds: ["proxy", "direct"] });

  const flow = makeFlow();
  assert.equal(matchesFlow(flow, build("laptop", "curl")), true);
  assert.equal(matchesFlow(flow, build("laptop", "other")), false);
  assert.equal(matchesFlow(flow, build("-other", "-curl")), false);
  assert.equal(matchesFlow(flow, { exclude_paths: [{ search: "laptop", search_terms: ["other"] }] }), true);
  assert.equal(matchesFlow(flow, { exclude_paths: [{ search: "laptop", search_terms: ["curl"] }] }), false);
  assert.equal(canMatchFlowLocally({ expr: BARE_IP_ONLY_EXPR, expressions: ["dport(443)"] }), false);
  assert.equal(canMatchFlowLocally({ expressions: [BARE_IP_ONLY_EXPR] }), true);
  assert.equal(matchesFlow(flow, { expressions: [BARE_IP_ONLY_EXPR] }), false);
  for (const invalid of ["domain(full:foo", "status(", "expr: method(GET) &&", 'domain("unfinished)', "dport(443))",
    "src:192.168.", "src:10.0.0.0/", "dst:2001:db8::/129"]) {
    assert.throws(() => parseQuickFilterToken(invalid), Error, invalid);
  }
  assert.deepEqual(parseQuickFilterToken('domain("regexp:[)]")'), { expr: 'domain("regexp:[)]")' });
});

test("SSE parser handles split UTF-8 chunks, CRLF, comments, multi-line data, id and retry", () => {
  const frames: Array<{ id?: string; event?: string; data: string; retry?: number }> = [];
  const parser = createSSEParser(frame => frames.push(frame));

  const feed = (text: string) => parser.feed(new TextEncoder().encode(text));
  feed(": keepalive\r\n\r\n");
  feed("id: 42\r\nevent: flow\r\nretry: 1500\r\ndata: {\"seq\":42,");
  feed("\"type\":\"heartbeat\"}\r\n\r\n");
  feed("data: line1\ndata: line2\n\n");
  feed("id: 43\ndata: trailing");

  assert.equal(frames.length, 2);
  assert.deepEqual(frames[0], { id: "42", event: "flow", retry: 1500, data: '{"seq":42,"type":"heartbeat"}' });
  assert.deepEqual(frames[1], { data: "line1\nline2" });
});

test("clearing cold history removes unparsed rows and preserves Overview snapshots", () => {
  const p = "dae.observe.v1/";
  const backing = new Map([
    [p + "flow/a", "broken flow"], [p + "dns/b", "broken dns"],
    [p + "stats/overview/1m", JSON.stringify({ observed_at: "2026-11-21T05:00:00Z" })],
  ]);
  const reads: string[] = [];
  const storage: Storage = {
    get length() { return backing.size; }, key: i => [...backing.keys()][i] ?? null,
    getItem(key) { reads.push(key); return backing.get(key) ?? null; },
    setItem: (key, value) => backing.set(key, value), removeItem: key => backing.delete(key), clear: () => backing.clear(),
  };
  const history = new ObserveHistory(storage);
  history.clearObserve();
  assert.deepEqual(reads, [p + "cleared-through"]);
  assert.deepEqual([...backing.keys()].sort(), [p + "cleared-through", p + "stats/overview/1m"]);
  assert.equal(history.get("stats", "overview/1m")?.observed_at, "2026-11-21T05:00:00Z");
  history.clear();
  assert.equal(backing.size, 0);
});

test("SSE parser joins a fragmented snapshot line and consumes a split CRLF once", () => {
  const frames: string[] = [];
  const parser = createSSEParser(frame => frames.push(frame.data));
  const chunk = "a".repeat(256);
  const feed = (text: string) => parser.feed(new TextEncoder().encode(text));
  feed("data: ");
  for (let i = 0; i < 4096; i++) feed(chunk);
  feed("\r");
  feed("");
  feed("\ndata: done\r");
  feed("\n\r");
  feed("\ndata: next\r\r");
  assert.deepEqual(frames, [chunk.repeat(4096) + "\ndone", "next"]);
});

test("SSE bounds fragmented lines and multiline payloads by wire bytes", () => {
  const frames: string[] = [];
  const parser = createSSEParser(frame => frames.push(frame.data));
  const encoder = new TextEncoder();
  for (const byte of encoder.encode("\ufeffdata: ☀️\r\n\r\n")) parser.feed(Uint8Array.of(byte));
  assert.deepEqual(frames, ["☀️"]);

  const segment = encoder.encode("é".repeat(512 * 1024));
  for (let i = 0; i < 16; i++) parser.feed(segment);
  assert.throws(() => parser.feed(Uint8Array.of(97)), /exceeds 16 MiB/);

  const multiline = createSSEParser(() => assert.fail("oversized frame was delivered"));
  const prefix = encoder.encode("data: ");
  const line = encoder.encode("data: " + "a".repeat(1024 * 1024 - 1) + "\n");
  for (let i = 0; i < 16; i++) multiline.feed(line);
  multiline.feed(prefix);
  multiline.feed(Uint8Array.of(97));
  assert.throws(() => multiline.feed(Uint8Array.of(10)), /exceeds 16 MiB/);
});

test("ObserveStreamClient streams POST SSE with X-Dae-API, Last-Event-ID, and fatal-error stop", async () => {
  const received: ObserveStreamEvent[] = [];
  const statuses: Array<[StreamStatus, string | null | undefined]> = [];
  const calls: Array<{ url: string; headers: Record<string, string>; body: string }> = [];

  let callIndex = 0;
  const fakeFetch: typeof fetch = async (input, init) => {
    const url = input instanceof URL ? input.href : String(input);
    const headers = Object.fromEntries(new Headers(init?.headers).entries());
    calls.push({ url, headers, body: String(init?.body ?? "") });
    callIndex++;
    if (callIndex === 1) {
      const encoder = new TextEncoder();
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          const ev: ObserveStreamEvent = {
            seq: 11,
            type: "flow_open",
            timestamp: "2026-11-21T05:00:00Z",
            flow: makeFlow({ id: "f-11", flow_id: "11" }),
          };
          controller.enqueue(encoder.encode(`id: 11\ndata: ${JSON.stringify(ev)}\n\nid: 12\ndata: ${JSON.stringify(ev)}\n`));
          controller.close();
        },
      });
      return new Response(body, { status: 200, headers: { "Content-Type": "text/event-stream" } });
    }
    return new Response(JSON.stringify({ error: "unsupported stream request" }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  };

  const client = new ObserveStreamClient({
    requestBody: { channels: ["flows"], snapshot: true },
    onEvent: ev => received.push(ev),
    onStatus: (status, err) => statuses.push([status, err]),
    fetchFn: fakeFetch,
    originFn: () => "https://192.168.1.1:9080",
    credentialsMode: "include",
    minBackoffMs: 10,
    maxBackoffMs: 20,
  });

  client.start();
  await new Promise(resolve => setTimeout(resolve, 80));
  client.stop();

  assert.equal(received.length, 1);
  assert.equal(received[0]!.seq, 11);
  assert.equal(calls.length, 2);
  assert.equal(calls[0]!.url, "https://192.168.1.1:9080/api/moon/stream");
  assert.equal(calls[0]!.headers["x-dae-api"], "1");
  assert.equal(calls[0]!.headers["last-event-id"], undefined);
  assert.equal(calls[1]!.headers["last-event-id"], "11");
  assert.ok(statuses.some(([s, e]) => s === "error" && e === "unsupported stream request"));
});

test("ObserveStreamClient recovers when a session check confirms access after a denial", { timeout: 1000 }, async t => {
  const received = Promise.withResolvers<void>();
  let calls = 0, denials = 0;
  const client = new ObserveStreamClient({
    requestBody: { channels: ["flows"] },
    onEvent: () => received.resolve(),
    onAccessDenied: () => { denials++; },
    fetchFn: async () => {
      if (++calls === 1) return new Response(null, { status: 401 });
      return new Response('data: {"seq":1,"type":"heartbeat","timestamp":"2026-12-01T00:00:00Z"}\n\n', {
        headers: { "Content-Type": "text/event-stream" },
      });
    },
    originFn: () => "https://router.test", minBackoffMs: 1,
  });
  t.after(() => client.stop());
  client.start();
  await received.promise;
  assert.equal(denials, 1);
  assert.equal(calls, 2);
});

test("ObserveStreamClient keeps retrying protocol and consumer failures and honors an empty cursor", { timeout: 1_000 }, async t => {
  const statuses: Array<[StreamStatus, string | null | undefined]> = [];
  const headers: Array<string | null> = [];
  const received: number[] = [];
  const encoder = new TextEncoder();
  const heartbeat = (seq: number) => JSON.stringify({ type: "heartbeat", seq, timestamp: "2026-11-21T05:00:00Z" });
  const frames = [
    `retry: 30000\nid: wire-cursor\ndata: ${heartbeat(1)}\n\nid: unusable\ndata: {\n\n`,
    'data: {"type":null}\n\n',
    `id:\n\nid: unapplied\ndata: ${heartbeat(3)}\n\n`,
    `data: ${heartbeat(4)}\n\n`,
  ];
  let cancelled = 0;
  const recovered = Promise.withResolvers<void>();
  const client = new ObserveStreamClient({
    requestBody: { channels: ["flows"] },
    onEvent: event => {
      if (event.seq === 3) throw new Error("consumer failed");
      received.push(event.seq);
    },
    onStatus: (status, err) => {
      statuses.push([status, err]);
      if (status === "live" && received.includes(4)) recovered.resolve();
    },
    fetchFn: async (_, init) => {
      const frame = frames[headers.length];
      headers.push(new Headers(init?.headers).get("Last-Event-ID"));
      const body = new ReadableStream<Uint8Array>({
        start(controller) { if (frame) controller.enqueue(encoder.encode(frame)); },
        cancel() { cancelled++; },
      });
      return new Response(body, { headers: { "Content-Type": "text/event-stream; charset=utf-8" } });
    },
    originFn: () => "https://192.0.2.1:9080",
    minBackoffMs: 1,
    maxBackoffMs: 1,
  });
  t.after(() => client.stop());
  client.start();
  await recovered.promise;
  assert.deepEqual(received, [1, 4]);
  assert.deepEqual(headers, [null, "wire-cursor", "wire-cursor", null]);
  assert.equal(cancelled, 3);
  assert.deepEqual(statuses.map(([status]) => status), ["connecting", "live", "reconnecting", "reconnecting", "reconnecting", "live"]);
  assert.match(statuses[2]![1] ?? "", /protocol error: invalid event JSON/);
  assert.match(statuses[3]![1] ?? "", /protocol error: invalid event envelope/);
  assert.match(statuses[4]![1] ?? "", /consumer could not apply/);
});

test("domain filters accept string lists only and invalid hash paths do not widen exclusions", () => {
  assert.equal(normalizeDomainPatterns("example.org"), undefined);
  assert.deepEqual(normalizeDomainPatterns([null, " EU.Example.Org ", 7, "eu.example.org"]), ["eu.example.org"]);
  assert.deepEqual(normalizeL7Filter({ hosts: ["*.Example.Org"] }).hosts, ["suffix:example.org"]);
  const params = new URLSearchParams([
    ["x_path", JSON.stringify({ domains: "example.org", outbounds: ["proxy"] })],
    ["x_path", JSON.stringify({ domains: ["valid.example.org"], outbounds: ["direct"] })],
  ]);
  assert.deepEqual(decodeObserveParams(params).filter.exclude_paths, [{ domains: ["valid.example.org"], outbounds: ["direct"] }]);
});

test("drafts publish their raw input immediately and change the effective query once per valid edit", async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const streams: unknown[] = [];
  const pauseStates: boolean[] = [];
  const store = createObserveStoreCore({
    requestFn: async () => { throw new Error("Local filters do not need remote validation"); },
    createStream: ({ requestBody }) => {
      streams.push(requestBody);
      return { start() {}, stop() {}, setPaused: paused => { pauseStates.push(paused); } };
    },
  });
  store.startStream(["flows"]);
  store.setFilterAndDraft({ search: "first" }, "", { liveWindow: "1h" });
  assert.equal(streams.length, 2);
  store.setPaused(true);
  store.setFilterDraft("second", true);
  t.mock.timers.tick(300);
  assert.equal(store.getState().filterDraft, "second");
  assert.deepEqual(store.getState().filter, { search: "first" });
  assert.equal(await store.commitFilterDraft(), false);
  store.setFilterDraft("second");
  t.mock.timers.tick(179);
  assert.equal(streams.length, 2);
  t.mock.timers.tick(1);
  assert.deepEqual(store.getState().pinnedFilter, { search: "first" });
  assert.deepEqual(store.getState().filter, { search: "first", search_terms: ["second"] });
  assert.equal(streams.length, 3);
  assert.equal(pauseStates.at(-1), true);
  assert.equal(await store.commitFilterDraft(), true);
  assert.equal(streams.length, 3, "pinning a preview does not reconnect the same effective query");
  assert.equal(store.getState().filterDraft, "");
  assert.deepEqual(store.getState().pinnedFilter, store.getState().filter);
  store.setFilterDraft("dport:");
  t.mock.timers.tick(180);
  assert.equal(store.getState().filterDraftError, null, "an unfinished draft can still be completed");
  assert.equal(await store.commitFilterDraft(), false);
  assert.match(store.getState().filterDraftError!, /port/i);
  assert.equal(store.getState().filterDraft, "dport:");
  assert.equal(streams.length, 3);

  store.setFilterAndDraft({ verdicts: ["block"] }, "third", { liveWindow: "24h" });
  assert.equal(streams.length, 4, "history restores both filter scopes and the live window in one stream");
  assert.deepEqual(store.getState().filter, { verdicts: ["block"], search: "third" });
  store.setFilter({ protocols: ["tcp"] });
  assert.deepEqual(store.getState().pinnedFilter, { protocols: ["tcp"] });
  assert.deepEqual(store.getState().filter, { protocols: ["tcp"], search: "third" });
  store.clear();
  assert.equal(store.getState().filterDraft, "third", "clearing rows preserves the active query");
  store.setFilterDraft("pending");
  store.resetFilter();
  t.mock.timers.tick(200);
  assert.deepEqual(store.getState().filter, {});
  assert.equal(store.getState().filterDraft, "");
  assert.equal(store.getState().filterDraftError, null);
  store.setFilterDraft("never applied");
  store.destroy();
  t.mock.timers.tick(200);
  assert.deepEqual(store.getState().filter, {});
});

test("validates Go-only drafts before using the live stream and ignores superseded results", async () => {
  const probes: ReturnType<typeof Promise.withResolvers<unknown>>[] = [];
  const streams: unknown[] = [];
  const store = createObserveStoreCore({
    requestFn: <T>(path: string, method?: string, body?: unknown) => {
      assert.equal(path, "/api/moon/flows/query");
      assert.equal(method, "POST");
      assert.equal((body as { limit: number }).limit, 1);
      const result = Promise.withResolvers<unknown>();
      probes.push(result);
      return result.promise as Promise<T>;
    },
    createStream: ({ requestBody }) => {
      streams.push(requestBody);
      return { start() {}, stop() {}, setPaused() {} };
    },
  });
  const pinned = { search: "base" };
  store.setFilterAndDraft(pinned, "badpredicate(foo)");
  store.startStream(["flows", "topology"]);
  assert.deepEqual(store.getState().filter, pinned, "a newly opened URL starts with the pinned query");
  const invalid = store.commitFilterDraft();
  assert.equal(probes.length, 1, "Add and hydration share the same pending probe");
  probes[0]!.reject(new Error("Unknown dae predicate"));
  assert.equal(await invalid, false);
  assert.equal(store.getState().filterDraftError, "Unknown dae predicate");
  assert.equal(store.getState().filterDraft, "badpredicate(foo)");
  assert.deepEqual(store.getState().filter, pinned);
  assert.equal(streams.length, 1);
  store.setFilterDraft("domain(suffix:old.example)");
  const stale = store.commitFilterDraft();
  store.setFilterDraft("domain(suffix:new.example)");
  const current = store.commitFilterDraft();
  probes[2]!.resolve({});
  assert.equal(await current, true);
  assert.deepEqual(store.getState().pinnedFilter, { ...pinned, expr: "domain(suffix:new.example)" });
  assert.equal(store.getState().filterDraft, "");
  assert.equal(streams.length, 2);
  probes[1]!.reject(new Error("Late error"));
  assert.equal(await stale, false);
  assert.equal(store.getState().filterDraftError, null);
  store.setFilterAndDraft(pinned, "domain(suffix:new.example)");
  assert.equal(probes.length, 3, "editing a valid pinned expression retains the effective query");
  assert.equal(await store.commitFilterDraft(), true);
  assert.equal(streams.length, 2);
  const firstExpr = "pname(worker)";
  const secondExpr = "dport(443)";
  store.setFilter({ expr: firstExpr, expressions: [secondExpr] });
  const beforeEditing = streams.length;
  store.setFilterAndDraft({ expr: secondExpr }, firstExpr);
  assert.equal(streams.length, beforeEditing);
  assert.equal(probes.length, 3);
  assert.equal(await store.commitFilterDraft(), true);
  assert.equal(streams.length, beforeEditing, "reordering independently ANDed clauses keeps the active stream");
  store.destroy();
});

test("createObserveStoreCore bounds rings, prefers evicting closed flows, pauses cleanly, and tracks drops", () => {
  let streamStarts = 0;
  let pausedArg: boolean | null = null;
  const store = createObserveStoreCore({
    requestFn: async () => { throw new Error("unused"); },
    batchIntervalMs: 0,
    maxFlows: 3,
    maxL7: 2,
    createStream: () => ({
      start: () => { streamStarts++; },
      stop: () => {},
      setPaused: value => { pausedArg = value; },
    }),
  });

  store.startStream(["flows", "l7"]);
  assert.equal(streamStarts, 1);

  store.ingestEvent({
    seq: 1,
    type: "flow_open",
    timestamp: "2026-11-21T05:00:01Z",
    flow: makeFlow({ id: "closed-old", flow_id: "1", state: "closed", updated_at: "2026-11-21T05:00:01Z" }),
  });
  store.ingestEvent({
    seq: 2,
    type: "flow_open",
    timestamp: "2026-11-21T05:00:02Z",
    flow: makeFlow({ id: "active-1", flow_id: "2", state: "active", updated_at: "2026-11-21T05:00:02Z" }),
  });
  store.ingestEvent({
    seq: 3,
    type: "flow_open",
    timestamp: "2026-11-21T05:00:03Z",
    flow: makeFlow({ id: "active-2", flow_id: "3", state: "active", updated_at: "2026-11-21T05:00:03Z" }),
  });
  store.ingestEvent({
    seq: 4,
    type: "flow_open",
    timestamp: "2026-11-21T05:00:04Z",
    flow: makeFlow({ id: "active-3", flow_id: "4", state: "active", updated_at: "2026-11-21T05:00:04Z" }),
  });

  // Closed flow should be evicted first when maxFlows (3) is exceeded.
  assert.deepEqual(store.getState().flows.map(f => f.id), ["active-3", "active-2", "active-1"]);

  // L7 ring bounded at 2.
  store.ingestEvent({ seq: 5, type: "l7", timestamp: "2026-11-21T05:00:05Z", l7: makeL7({ id: "a", started_at: "2026-11-21T05:00:01Z" }) });
  store.ingestEvent({ seq: 6, type: "l7", timestamp: "2026-11-21T05:00:06Z", l7: makeL7({ id: "b", started_at: "2026-11-21T05:00:02Z" }) });
  store.ingestEvent({ seq: 7, type: "l7", timestamp: "2026-11-21T05:00:07Z", l7: makeL7({ id: "c", started_at: "2026-11-21T05:00:03Z" }) });
  assert.deepEqual(store.getState().l7Exchanges.map(e => e.id), ["c", "b"]);

  // Dropped events accumulate.
  store.ingestEvent({ seq: 8, type: "dropped", timestamp: "2026-11-21T05:00:08Z", dropped: 7 });
  assert.equal(store.getState().droppedCount, 7);

  // Pausing ignores incoming live updates and forwards pause to stream.
  store.setPaused(true);
  assert.equal(pausedArg, true);
  store.ingestEvent({
    seq: 9,
    type: "flow_open",
    timestamp: "2026-11-21T05:00:09Z",
    flow: makeFlow({ id: "ignored-while-paused", flow_id: "9" }),
  });
  assert.equal(store.getState().flows.some(f => f.id === "ignored-while-paused"), false);

  // Filter change restarts active stream.
  store.patchFilter({ verdicts: ["block"] });
  assert.equal(streamStarts, 2);

  store.clear();
  assert.equal(store.getState().flows.length, 0);
  assert.equal(store.getState().l7Exchanges.length, 0);
  assert.equal(store.getState().droppedCount, 0);
  store.destroy();
});

test("createFlowMatcher matches mitm_only parity with backend and compiles reusable predicates", () => {
  const mitmByFlag = makeFlow({ id: "m1", mitm: true, verdict: "proxy", datapath: "userspace" });
  const mitmByVerdict = makeFlow({ id: "m2", mitm: false, verdict: "mitm", datapath: "userspace" });
  const mitmByDatapath = makeFlow({ id: "m3", mitm: false, verdict: "proxy", datapath: "mitm" });
  const plainProxy = makeFlow({ id: "m4", mitm: false, verdict: "proxy", datapath: "userspace" });

  const matcher = createFlowMatcher({ mitm_only: true });
  assert.equal(matcher(mitmByFlag), true);
  assert.equal(matcher(mitmByVerdict), true);
  assert.equal(matcher(mitmByDatapath), true);
  assert.equal(matcher(plainProxy), false);

  // Domain matchers mirror control/observe_filter.go (full:, suffix:, keyword:, bare suffix) & BARE_IP_ONLY_EXPR.
  const sub = makeFlow({ id: "d1", domain: "api.github.com", original_outbound: "fallback_jp" });
  const exact = makeFlow({ id: "d2", domain: "github.com" });
  const unrelated = makeFlow({ id: "d3", domain: "mygithub.com" });
  const bare = makeFlow({ id: "d4", domain: undefined, sni: undefined });

  assert.equal(matchesFlow(exact, { domains: ["full:github.com"] }), true);
  assert.equal(matchesFlow(sub, { domains: ["full:github.com"] }), false);
  assert.equal(matchesFlow(sub, { domains: ["github.com"] }), true);
  assert.equal(matchesFlow(unrelated, { domains: ["github.com"] }), false, "suffix match must not substring-match mygithub.com");
  assert.equal(matchesFlow(unrelated, { domains: ["keyword:github"] }), true);
  assert.equal(matchesFlow(sub, { outbounds: ["fallback_jp"] }), true, "outbounds checks original_outbound parity");
  assert.equal(matchesFlow(bare, { countries: ["US"], has_domain: false }), true);
  assert.equal(matchesFlow(exact, { countries: ["US"], has_domain: false }), false);
  assert.equal(matchesFlow(bare, { countries: ["US"], expr: BARE_IP_ONLY_EXPR }), true);
  assert.equal(matchesFlow(exact, { countries: ["US"], expr: BARE_IP_ONLY_EXPR }), false);
});

test("row drill-down identities agree across device lists, filter chips and refreshed URLs", () => {
  const host = exactDomainFilter("GitHub.Com.");
  assert.equal(matchesFlow(makeFlow({ domain: "", sni: "GITHUB.com." }), { domains: [host] }), true);
  assert.equal(matchesFlow(makeFlow({ domain: "api.github.com", sni: "" }), { domains: [host] }), false);
  const mac = "02:01:01:AA:AA:01", alternate = mac.replaceAll(":", "-");
  const aliases = [makeFlow({ mac: alternate, source_ip: "2001:0db8:0000::a" }), makeFlow({ mac, source_ip: "2001:db8::a" })];
  const groups = extractObservedDevices(aliases);
  assert.deepEqual(groups.map(row => [row.key, row.ips]), [["mac:" + mac.toLowerCase(), ["2001:db8::a"]]]);
  assert.equal(createDeviceAddressMatcher({ macs: [mac] })(alternate), true);
  assert.equal(createDeviceAddressMatcher({ exclude: { macs: [alternate] } })(mac), false);
  assert.equal(normalizeIPAddress("::ffff:c000:201"), "192.0.2.1");
  const patterns = [String.raw`regexp:\D+.test$`, String.raw`regexp:\d+.test$`];
  const filter = { domains: patterns, exclude: { domains: patterns } };
  const params = encodeObserveParams({ filter }, "topology");
  assert.deepEqual(decodeObserveParams(params, "topology").filter, filter);
  assert.deepEqual(removeFilterChip(filter, filterToChips(filter)[0]!).domains, [patterns[1]]);
  assert.deepEqual(normalizeL7Filter({ hosts: patterns }).hosts, patterns);
  assert.equal(normalizeDNSFilter({ qname: patterns[0] }).qname, patterns[0]);
  assert.equal(canMatchL7Locally({ hosts: patterns }), false);
  assert.equal(canMatchDNSLocally({ qname: patterns[0] }), false);
});

test("local flow, DNS and L7 time bounds include the exact nanosecond", () => {
  const at = (digit: number) => `2026-11-21T05:00:00.12345678${digit}Z`;
  const bound = at(5);
  for (const digit of [4, 5, 6]) {
    const stamp = at(digit);
    const flow = makeFlow({ started_at: stamp, updated_at: stamp });
    const dns: DNSQueryRecord = { id: "dns", timestamp: stamp, duration_ms: 1, protocol: "udp", qtype: "A", rcode: "NOERROR", qname: "host.lan" };
    const l7 = makeL7({ started_at: stamp });
    for (const [filter, expected] of [[{ since: bound }, digit >= 5], [{ until: bound }, digit <= 5]] as const) {
      assert.equal(matchesFlow(flow, filter), expected);
      assert.equal(matchesDNSQuery(dns, filter), expected);
      assert.equal(matchesL7Exchange(l7, filter), expected);
    }
  }
  assert.ok(matchesFlow(makeFlow({ started_at: at(4), updated_at: at(6) }), { since: bound, until: bound }));
});

test("capabilities follow reloads and live reconnects across pending reads and writes", async () => {
  const pending: PromiseWithResolvers<ObserveCapabilities>[] = [];
  const store = createObserveStoreCore({
    requestFn: <T>() => {
      const request = Promise.withResolvers<ObserveCapabilities>();
      pending.push(request);
      return request.promise as Promise<T>;
    },
    createStream: () => ({ start() {}, stop() {}, setPaused() {} }),
  });
  const idle: ObserveCapabilities = {
    schema: 1, generation: 1, windows: ["1m"], flow_history_size: 0,
    mitm_enabled: true, inspect_enabled: false, keylog_enabled: false,
    kernel_flow_events_supported: true, kernel_flow_events_configured: true, kernel_flow_events_enabled: false,
    geoip: { available: false, has_asn: false, has_city: false, has_coords: false, source: "none" },
  };
  const active = { ...idle, kernel_flow_events_enabled: true };
  try {
    const previousGeneration = store.refreshCapabilities();
    const reloaded = store.refreshCapabilities();
    assert.equal(pending.length, 2, "a device reload must fetch a fresh snapshot before the view sees the new generation");
    const next = { ...idle, generation: 2 };
    pending[1]!.resolve(next);
    await reloaded;
    pending[0]!.resolve(idle);
    await previousGeneration;
    assert.equal(store.getState().capabilities, next);

    const oldPoll = store.refreshCapabilities();
    const write = store.setKernelFlowEvents(true);
    store.setStreamStatus("live");
    const connected = store.refreshCapabilities();
    assert.equal(pending.length, 4, "read the on-demand capture state after the setting takes effect");
    pending[3]!.resolve(next);
    await write;
    await Promise.resolve();
    assert.equal(pending.length, 5);
    const subscribed = { ...active, generation: 2 };
    pending[4]!.resolve(subscribed);
    await connected;
    pending[2]!.resolve(next);
    await oldPoll;
    assert.equal(store.getState().capabilities, subscribed);

    const kernelWrite = store.setKernelFlowEvents(false);
    const failing = store.refreshCapabilities({ inspect_enabled: true });
    assert.equal(store.getState().capabilities?.inspect_enabled, true, "confirmed capture changes appear before the summary GET");
    pending[5]!.resolve(next);
    await kernelWrite;
    await Promise.resolve();
    assert.deepEqual(store.getState().capabilities, { ...next, inspect_enabled: true }, "kernel response preserves later actions");
    pending[6]!.reject(new Error("offline"));
    assert.equal(await failing, null);
    assert.deepEqual(store.getState().capabilities, { ...next, inspect_enabled: true });
  } finally { store.destroy(); }
});

test("shared metadata and view stream must both recover before Live is healthy", () => {
  const streams: StreamFactoryOptions[] = [];
  const history = new ObserveHistory();
  const store = createObserveStoreCore({ history,
    requestFn: async () => { throw new Error("unused"); },
    createStream(options) { streams.push(options); return { start() {}, stop() {}, setPaused() {} }; },
  });
  const status = () => [store.getState().streamStatus, store.getState().streamError];
  store.startStream(["flows", "topology"]);
  const view = streams[0]!;
  view.onStatus("error", "Topology unavailable");
  history.setStatus("live");
  assert.deepEqual(status(), ["error", "Topology unavailable"]);
  view.onStatus("live");
  assert.deepEqual(status(), ["live", null]);
  history.setStatus("reconnecting", "Metadata interrupted");
  view.onStatus("live");
  assert.deepEqual(status(), ["reconnecting", "Metadata interrupted"]);
  store.startStream(["flows"]);
  view.onStatus("error", "Stale error");
  history.setStatus("live");
  assert.deepEqual(status(), ["live", null]);
  store.stopStream();
  history.setStatus("error", "Late error");
  assert.deepEqual(status(), ["idle", null]);
  store.destroy();
  history.close();
});

test("topology freshness follows its own samples across reconnects and queued flushes", async () => {
  const history = new ObserveHistory();
  const streams: StreamFactoryOptions[] = [];
  const scheduled = Promise.withResolvers<() => void>();
  const store = createObserveStoreCore({
    history, batchIntervalMs: 1,
    scheduleFrame(flush) { scheduled.resolve(flush); return () => {}; },
    requestFn: async () => { throw new Error("unused"); },
    createStream(options) { streams.push(options); return { start() {}, stop() {}, setPaused() {} }; },
  });
  const status = () => store.getState().topologyStreamStatus;
  try {
    history.setStatus("live");
    store.startStream(["flows", "topology"]);
    const view = streams[0]!;
    const sample = (seq: number) => {
      const timestamp = new Date(1_700_000_000_000 + seq * 1000).toISOString();
      view.onEvent({ type: "topology", seq, timestamp, topology: {
        schema: 1, generation: 1, window: "15m", observed_at: timestamp, nodes: [], edges: [],
      } });
    };
    sample(1);
    history.setStatus("reconnecting");
    assert.equal(status(), "live", "metadata outages do not stop a healthy topology stream");
    sample(2);
    view.onStatus("reconnecting");
    view.onStatus("live");
    view.onEvent({ type: "heartbeat", seq: 3, timestamp: new Date().toISOString() });
    (await scheduled.promise)();
    assert.equal(status(), "disconnected", "a buffered sample and a heartbeat cannot confirm recovery");
    sample(1);
    assert.equal(status(), "waiting", "a replay confirms reconnection while a newer sample is pending");
    assert.equal(store.getState().topology?.observed_at, new Date(1_700_000_002_000).toISOString());
    sample(4);
    assert.equal(status(), "live");
    assert.equal(store.getState().topology?.observed_at, new Date(1_700_000_004_000).toISOString());
    view.onStatus("connecting"); // A tab becoming visible opens a fresh connection without backoff.
    view.onStatus("live");
    view.onEvent({ type: "heartbeat", seq: 5, timestamp: new Date().toISOString() });
    assert.equal(status(), "waiting");
    sample(2);
    assert.equal(status(), "waiting", "an older frame does not restart the animation");
    sample(6);
    assert.equal(status(), "live");
    store.setPaused(true);
    view.onStatus("error", "late disconnect");
    assert.equal(status(), "live", "pause freezes the last topology status");
  } finally {
    store.destroy();
    history.close();
  }
});

test("Live matches and trims traffic against the router clock", () => {
  const history = new ObserveHistory();
  const routerNow = Date.now() - 20 * 60_000;
  const timestamp = new Date(routerNow).toISOString();
  const cachedAt = new Date(routerNow - 2 * 60_000).toISOString();
  const cached = makeFlow({ id: "cached", state: "closed", started_at: cachedAt, updated_at: cachedAt });
  const flow = makeFlow({ id: "fresh", state: "closed", started_at: timestamp, updated_at: timestamp });
  const dns: DNSQueryRecord = { id: "dns", timestamp, duration_ms: 1, protocol: "udp", qtype: "A", rcode: "NOERROR", qname: "host.lan" };
  history.put("flow", cached.id, cached);
  const store = createObserveStoreCore({
    history, batchIntervalMs: 0,
    requestFn: async () => { throw new Error("unused"); },
    createStream: () => ({ start() {}, stop() {}, setPaused() {} }),
  });
  store.startStream(["flows", "dns", "l7"]);
  history.receive({ type: "flow_close", seq: 1, timestamp, flow });
  history.receive({ type: "dns", seq: 2, timestamp, dns });
  history.receive({ type: "l7", seq: 3, timestamp, l7: makeL7({ started_at: timestamp }) });
  assert.deepEqual(store.getState().flows.map(row => row.id), ["fresh", "cached"]);
  store.applyTimeWindowTrim("1m");
  assert.deepEqual(store.getState().flows.map(row => row.id), ["fresh"]);
  assert.equal(store.getState().dnsQueries.length, 1);
  assert.equal(store.getState().l7Exchanges.length, 1);
  store.destroy();
  history.close();
});

test("shared active counts survive view mounts and reconnect without restoring cleared history", async () => {
  const history = new ObserveHistory();
  const routerNow = Date.now() - 20 * 60_000;
  const timestamp = new Date(routerNow).toISOString();
  const active = makeFlow({ id: "active", updated_at: timestamp });
  const closed = makeFlow({ id: "old-close", state: "closed", closed_at: timestamp, updated_at: timestamp });
  const reconnectedAt = new Date(routerNow + 60_000).toISOString();
  const disconnectedClose = makeFlow({ id: "disconnected-close", state: "closed", closed_at: reconnectedAt, updated_at: reconnectedAt });
  const snapshot: ObserveStreamEvent = { type: "flow_snapshot", seq: 1, timestamp, flows: [active, closed], flow_snapshot_active_complete: true };
  const reconnect = { ...snapshot, seq: 2, timestamp: reconnectedAt, flows: [active, { ...closed, updated_at: reconnectedAt }, disconnectedClose] };
  history.setStatus("live");
  history.receive(snapshot);

  const store = createObserveStoreCore({ history, batchIntervalMs: 0,
    requestFn: async <T>() => ({ flows: reconnect.flows, total: 3, active: 1, observed_at: reconnectedAt }) as T,
    createStream: () => ({ start() {}, stop() {}, setPaused() {} }),
  });
  store.setLiveWindow("all");
  store.startStream(["flows", "topology"]);
  assert.equal(history.activeFlowCount(), 1);
  assert.equal(history.activeFlowCount(active.mac), 1);
  assert.equal(store.getState().flows.length, 2);
  store.clear();
  history.setStatus("reconnecting");
  assert.equal(history.activeFlowCount(), undefined);
  history.setStatus("live");
  history.receive(reconnect);
  assert.equal(history.activeFlowCount(active.mac), 1);
  assert.equal(history.get("flow", closed.id), undefined);
  assert.deepEqual(new Set(store.getState().flows.map(flow => flow.id)), new Set([active.id, disconnectedClose.id]));

  // A separate, server-filtered subscription can send the same retained history.
  store.ingestEvent({ ...reconnect, seq: 3 });
  await store.queryFlows({ automatic: true });
  assert.equal(history.get("flow", closed.id), undefined);
  assert.deepEqual(new Set(store.getState().flows.map(flow => flow.id)), new Set([active.id, disconnectedClose.id]));
  const terminal = { ...active, state: "closed" as const };
  history.receive({ type: "flow_batch", seq: 4, timestamp, flows: [terminal] });
  assert.equal(history.activeFlowCount(), 0);
  assert.equal(store.getState().flows.find(flow => flow.id === active.id)?.state, "closed");
  await store.queryFlows();
  assert.ok(store.getState().flows.some(flow => flow.id === closed.id), "explicit backfill still restores router history");
  store.destroy();
  history.close();
});

test("automatic L7 and DNS queries honor a local clear while explicit queries restore history", async () => {
  const history = new ObserveHistory();
  const timestamp = "2026-11-21T05:00:00Z";
  const later = "2026-11-21T05:01:00Z";
  const oldDNS: DNSQueryRecord = { id: "old-dns", timestamp, duration_ms: 1, protocol: "udp", qtype: "A", rcode: "NOERROR", qname: "host.lan" };
  const oldL7 = makeL7({ id: "old-l7", started_at: timestamp });
  const earlier = "2026-11-21T04:59:59Z";
  const spanningL7 = { ...oldL7, id: "spanning-l7", started_at: earlier, duration_ms: 45_000 };
  const spanningDNS = { ...oldDNS, id: "spanning-dns", timestamp: earlier, duration_ms: 45_000 };
  const store = createObserveStoreCore({
    history, batchIntervalMs: 0,
    createStream: () => ({ start() {}, stop() {}, setPaused() {} }),
    requestFn: async <T>(path: string) => (path.endsWith("/l7/query")
      ? { observed_at: later, exchanges: [spanningL7, oldL7, { ...oldL7, id: "new-l7", started_at: later }] }
      : { observed_at: later, queries: [spanningDNS, oldDNS, { ...oldDNS, id: "new-dns", timestamp: later }] }) as T,
  });
  store.setLiveWindow("all");
  store.startStream(["flows", "dns", "l7"]);
  history.receive({ type: "l7", seq: 1, timestamp, l7: oldL7 });
  history.receive({ type: "dns", seq: 2, timestamp, dns: oldDNS });
  history.observeServerTime("2026-11-21T05:00:30Z");
  store.clear();
  history.setStatus("reconnecting");
  history.setStatus("live");
  await Promise.all([store.queryL7({ automatic: true }), store.queryDNS({ automatic: true })]);
  assert.deepEqual(store.getState().l7Exchanges.map(row => row.id), ["new-l7", "spanning-l7"]);
  assert.deepEqual(store.getState().dnsQueries.map(row => row.id), ["new-dns", "spanning-dns"]);
  assert.equal(history.get("l7", oldL7.id), undefined);
  assert.equal(history.get("dns", oldDNS.id), undefined);
  await Promise.all([store.queryL7(), store.queryDNS()]);
  assert.deepEqual(store.getState().l7Exchanges.map(row => row.id), ["new-l7", "old-l7", "spanning-l7"]);
  assert.deepEqual(store.getState().dnsQueries.map(row => row.id), ["new-dns", "old-dns", "spanning-dns"]);
  store.destroy();
  history.close();
});

test("Go-only regular expressions use filtered DNS and L7 streams without replaying unverified history", () => {
  const streams: StreamFactoryOptions[] = [];
  const history = new ObserveHistory();
  const store = createObserveStoreCore({ history, batchIntervalMs: 0,
    requestFn: async () => { throw new Error("unused"); },
    createStream(options) { streams.push(options); return { start() {}, stop() {}, setPaused() {} }; },
  });
  const timestamp = new Date().toISOString();
  const dns: DNSQueryRecord = { id: "dns", timestamp, duration_ms: 1, protocol: "udp", qtype: "A", rcode: "NOERROR", qname: "host.lan" };
  const pattern = "regexp:^[[:alpha:]]+[.]lan$";
  store.startStream(["flows", "dns", "l7"]);
  history.receive({ type: "dns", seq: 1, timestamp, dns });
  assert.deepEqual(store.getState().dnsQueries.map(q => q.id), ["dns"]);
  store.setDNSFilter({ qname: pattern });
  store.setL7Filter({ hosts: [pattern] });
  const filtered = streams.at(-1)!;
  assert.deepEqual(new Set(filtered.requestBody.channels), new Set(["dns", "l7"]));
  history.receive({ type: "dns", seq: 2, timestamp, dns });
  assert.deepEqual(store.getState().dnsQueries, []);
  filtered.onEvent({ type: "dns", seq: 3, timestamp, dns });
  assert.deepEqual(store.getState().dnsQueries.map(q => q.id), ["dns"]);
  assert.equal(matchesDNSQuery(dns, { qname: pattern }, true), true);
  store.destroy();
  history.close();
});

test("store prunes mismatched flows on filter change and tracks serverFlowTotal/serverFlowActive from queryFlows", async () => {
  const store = createObserveStoreCore({
    requestFn: async <T = unknown>(path: string): Promise<T> => {
      assert.equal(path, "/api/moon/flows/query");
      return {
        schema: 1,
        generation: 2,
        observed_at: "2026-11-21T06:00:00Z",
        total: 840,
        active: 112,
        flows: [makeFlow({ id: "srv-1", domain: "github.com", state: "active" })],
      } as T;
    },
    batchIntervalMs: 0,
    createStream: () => ({ start: () => {}, stop: () => {}, setPaused: () => {} }),
  });

  store.ingestEvent({
    seq: 1,
    type: "flow_open",
    timestamp: "2026-11-21T05:00:01Z",
    flow: makeFlow({ id: "keep-me", domain: "github.com" }),
  });
  store.ingestEvent({
    seq: 2,
    type: "flow_open",
    timestamp: "2026-11-21T05:00:02Z",
    flow: makeFlow({ id: "drop-me", domain: "api.github.com" }),
  });
  assert.equal(store.getState().flows.length, 2);

  // Applying exact full:github.com filter immediately prunes stale api.github.com flow.
  store.setFilter({ domains: ["full:github.com"] });
  assert.deepEqual(store.getState().flows.map(f => f.id), ["keep-me"]);
  assert.equal(store.getState().serverFlowTotal, null);

  await store.queryFlows({ limit: 500 });
  assert.equal(store.getState().serverFlowTotal, 840);
  assert.equal(store.getState().serverFlowActive, 112);
  assert.deepEqual(new Set(store.getState().flows.map(f => f.id)), new Set(["srv-1", "keep-me"]));

  store.ingestEvent({
    seq: 10,
    type: "flow_snapshot",
    timestamp: "2026-11-21T06:00:05Z",
    flow_snapshot_active_complete: true,
  });
  assert.deepEqual(store.getState().flows, []);
  assert.equal(store.getState().serverFlowTotal, null);
  assert.equal(store.getState().serverFlowActive, null);

  store.destroy();
});

test("CIDR filters match network membership and normalize IPv6 address forms", () => {
  const source = makeFlow({ source_ip: "192.168.1.42", dest_ip: "2001:db8::1" });
  assert.equal(matchesFlow(source, parseQuickFilterToken("src:192.168.1.0/24")), true);
  assert.equal(matchesFlow(source, parseQuickFilterToken("-src:192.168.1.0/24")), false);
  assert.equal(matchesFlow(source, { source_ips: ["192.168.0.0/24"] }), false);
  assert.equal(matchesFlow(source, { dest_ips: ["2001:0DB8:0:0:0:0:0:1"] }), true);
  assert.equal(matchesFlow(source, { dest_ips: ["2001:db8::/32"] }), true);
  assert.equal(matchesFlow(source, { source_ips: ["::ffff:192.168.1.42"] }), true);
});

test("compound exclusions and topology selectors preserve identities", () => {
  const rule = { generation: 10, policy: "default", id: "1" };
  const flow = makeFlow({
    mac: "02:00:00:00:00:01",
    outbound: "direct",
    original_outbound: "proxy",
    verdict: "mitm",
    rule: { generation: 10, policy: "default", rule_id: "1" },
  });
  const otherDevice = { ...flow, mac: "02:00:00:00:00:02" };
  const outbound = { mitm_only: true, effective_outbounds: ["direct"] };
  const path = { macs: [flow.mac!], ...outbound };
  const params = encodeObserveParams({ filter: { exclude_paths: [path], rule } }, "topology");
  assert.deepEqual(decodeObserveParams(params, "topology").filter, { exclude_paths: [path], rule });
  const match = createFlowMatcher({ exclude_paths: [path], rule });
  assert.equal(match(flow), false);
  assert.equal(match(otherDevice), true);
  assert.equal(match({ ...otherDevice, rule: { ...flow.rule!, generation: 11 } }), false);
  assert.equal(matchesFlow({ ...flow, outbound: "proxy", original_outbound: "direct" }, outbound), false);
});

test("complete snapshots reconcile active flows while retaining closed records and newer events", async () => {
  let finishQuery: ((flows: unknown) => void) | undefined;
  const store = createObserveStoreCore({
    requestFn: <T>() => new Promise<T>(resolve => {
      finishQuery = result => resolve(result as T);
    }),
    batchIntervalMs: 0,
    createStream: () => ({ start: () => {}, stop: () => {}, setPaused: () => {} }),
  });
  const openTime = "2026-11-21T06:00:00Z";
  const closeTime = "2026-11-21T06:00:01Z";
  const oldFlow = makeFlow({ id: "old", state: "active", updated_at: openTime });
  const ended = makeFlow({ id: "finished", state: "active", updated_at: openTime });
  store.ingestEvent({ seq: 1, type: "flow_open", timestamp: openTime, flow: oldFlow });
  store.ingestEvent({ seq: 2, type: "flow_open", timestamp: openTime, flow: ended });
  const pending = store.queryFlows();
  store.ingestEvent({
    seq: 3, type: "flow_close", timestamp: closeTime,
    flow: { ...ended, state: "closed", updated_at: closeTime },
  });
  finishQuery!({ flows: [ended] });
  await pending;
  assert.equal(store.getState().flows.find(f => f.id === ended.id)?.state, "closed");
  store.ingestEvent({ seq: 4, type: "flow_snapshot", timestamp: closeTime });
  assert.equal(store.getState().flows.length, 2);
  store.ingestEvent({
    seq: 5, type: "flow_snapshot", timestamp: closeTime, flow_snapshot_active_complete: true,
  });
  assert.deepEqual(store.getState().flows.map(f => [f.id, f.state]), [["finished", "closed"]]);
  store.destroy();
});

test("a late close replaces a flow removed earlier in the same render batch", async () => {
  let frame = Promise.withResolvers<() => void>();
  const store = createObserveStoreCore({
    batchIntervalMs: 1,
    scheduleFrame(flush) { frame.resolve(flush); return () => {}; },
    requestFn: async () => { throw new Error("unused"); },
    createStream: () => ({ start() {}, stop() {}, setPaused() {} }),
  });
  try {
    const flow = makeFlow({ state: "active" });
    store.ingestEvent({ type: "flow_open", seq: 1, timestamp: flow.updated_at, flow });
    (await frame.promise)();
    frame = Promise.withResolvers<() => void>();
    store.ingestEvent({ type: "flow_snapshot", seq: 2, timestamp: flow.updated_at, flow_snapshot_active_complete: true });
    const closed = { ...flow, state: "closed" as const };
    store.ingestEvent({ type: "flow_close", seq: 3, timestamp: flow.updated_at, flow: closed });
    (await frame.promise)();
    assert.deepEqual(store.getState().flows, [closed]);
  } finally {
    store.destroy();
  }
});

test("a complete reconnect snapshot keeps a selected expired flow at its last seen state", () => {
  const history = new ObserveHistory();
  const store = createObserveStoreCore({
    requestFn: () => Promise.reject(new Error("unexpected HTTP request")),
    batchIntervalMs: 0,
    createStream: () => ({ start: () => {}, stop: () => {}, setPaused: () => {} }),
    history,
  });
  const active = makeFlow({ upload_rate_bps: 500, download_rate_bps: 800 });
  store.ingestEvent({ type: "flow_open", seq: 1, timestamp: active.updated_at, flow: active });
  store.selectFlow(active.id);
  store.ingestEvent({ type: "flow_snapshot", seq: 2, timestamp: active.updated_at, flow_snapshot_active_complete: true });
  assert.equal(store.getState().selectedFlowId, active.id);
  assert.deepEqual(store.getState().flows, [{ ...active, last_seen_only: true, upload_rate_bps: 0, download_rate_bps: 0 }]);
  store.destroy();
  history.close();
});

test("history pagination survives newer stream snapshots without resurrecting active flows", async () => {
  let finishQuery: ((flows: unknown) => void) | undefined;
  const requests: unknown[] = [];
  const store = createObserveStoreCore({
    requestFn: <T>(_path: string, _method?: string, body?: unknown) => new Promise<T>(resolve => {
      requests.push(body);
      finishQuery = result => resolve(result as T);
    }),
    batchIntervalMs: 0,
    createStream: () => ({ start: () => {}, stop: () => {}, setPaused: () => {} }),
  });
  const start = "2026-11-21T05:00:00Z";
  const snapshotTime = "2026-11-21T06:00:00Z";
  const gone = makeFlow({ id: "gone", state: "active" });
  const closed = makeFlow({ id: "closed", state: "closed" });
  const pending = store.queryFlows();
  store.ingestEvent({ seq: 1, type: "flow_snapshot", timestamp: snapshotTime, flow_snapshot_active_complete: true });
  finishQuery!({ flows: [gone, closed], observed_at: start, next_cursor: "closed" });
  await pending;
  assert.deepEqual(store.getState().flows.map(flow => flow.id), ["closed"]);
  assert.equal(store.getState().nextFlowCursor, "closed");
  const older = store.queryFlows({ cursor: store.getState().nextFlowCursor ?? undefined });
  store.ingestEvent({ seq: 2, type: "flow_snapshot", timestamp: snapshotTime });
  const incoming = makeFlow({ id: "live", state: "active" });
  store.ingestEvent({ seq: 3, type: "flow_open", timestamp: snapshotTime, flow: incoming });
  const historical = makeFlow({ id: "older", state: "closed" });
  finishQuery!({ flows: [closed, historical, historical, incoming] });
  assert.deepEqual((await older).appendedIds, ["older"]);
  assert.equal((requests[1] as { cursor?: string }).cursor, "closed");
  assert.equal(store.getState().nextFlowCursor, null);
  assert.deepEqual(store.getState().flows.map(flow => flow.id).sort(), ["closed", "live", "older"]);
  const stale = store.queryFlows({ cursor: "earlier-filter" });
  store.setFilter({ verdicts: ["block"] });
  finishQuery!({ flows: [historical], next_cursor: "stale-cursor" });
  assert.deepEqual((await stale).appendedIds, []);
  assert.equal(store.getState().nextFlowCursor, null);
  store.destroy();
});

test("flow pagination keeps the opaque cursor if live traffic fills the browser limit", async () => {
  const now = Date.now();
  const row = (id: string, offset: number) => makeFlow({
    id, state: "closed", started_at: new Date(now + offset).toISOString(), updated_at: new Date(now + offset).toISOString(),
  });
  const newer = row("newer", -1000), older = row("older", -2000), live = row("live", 0);
  const cursor = "opaque/page=first", next = "opaque/page=next";
  const gate = Promise.withResolvers<void>();
  const store = createObserveStoreCore({
    batchIntervalMs: 0, maxFlows: 2,
    createStream: () => ({ start() {}, stop() {}, setPaused() {} }),
    requestFn: async <T>(_path: string, _method?: string, body?: unknown) => {
      const page = body as { cursor?: string; limit: number };
      if (!page.cursor) return { flows: [newer], next_cursor: cursor } as T;
      assert.equal(page.cursor, cursor);
      assert.equal(page.limit, 1);
      await gate.promise;
      return { flows: [older], next_cursor: next } as T;
    },
  });
  await store.queryFlows();
  const pending = store.queryFlows({ cursor });
  store.ingestEvent({ type: "flow_close", seq: 1, timestamp: live.updated_at, flow: live });
  gate.resolve();
  assert.deepEqual((await pending).appendedIds, []);
  assert.deepEqual(store.getState().flows.map(flow => flow.id), [live.id, newer.id]);
  assert.equal(store.getState().nextFlowCursor, cursor);

  store.ingestEvent({ type: "flow_remove", seq: 2, timestamp: live.updated_at, flow_id: live.id });
  assert.deepEqual((await store.queryFlows({ cursor })).appendedIds, [older.id]);
  assert.equal(store.getState().nextFlowCursor, next);
  store.destroy();
});

test("server filter removal drops a corrected closed flow while merging an older HTTP page", async () => {
  let finishQuery!: (result: unknown) => void;
  const store = createObserveStoreCore({
    requestFn: <T>() => new Promise<T>(resolve => { finishQuery = result => resolve(result as T); }),
    batchIntervalMs: 0,
    createStream: () => ({ start: () => {}, stop: () => {}, setPaused: () => {} }),
  });
  const timestamp = "2026-11-21T06:00:00Z";
  const stale = makeFlow({ id: "123", domain: "shared-hint.example", state: "closed" });
  const other = makeFlow({ id: "124", domain: "shared-hint.example", state: "closed" });
  store.setFilter({ expr: "domain(full:shared-hint.example)" });
  store.ingestEvent({ seq: 1, type: "flow_snapshot", timestamp, flows: [stale] });
  store.selectFlow(stale.id);
  const pending = store.queryFlows({ cursor: "page" });
  store.ingestEvent({ seq: 2, type: "flow_remove", timestamp, flow_id: stale.id });
  assert.deepEqual(store.getState().flows, []);
  assert.equal(store.getState().selectedFlowId, null);
  finishQuery({ flows: [stale, other], total: 2, next_cursor: "next" });
  assert.deepEqual((await pending).appendedIds, [other.id]);
  assert.deepEqual(store.getState().flows.map(f => f.id), [other.id]);
  assert.equal(store.getState().nextFlowCursor, "next");
  assert.equal(store.getState().serverFlowTotal, null);
  const repair = store.queryFlows();
  store.ingestEvent({ seq: 3, type: "flow_remove", timestamp: other.updated_at, flow_id: stale.id });
  store.ingestEvent({ seq: 4, type: "flow_snapshot", timestamp: other.updated_at, flows: [] });
  finishQuery({ flows: [stale, other] });
  await repair;
  assert.deepEqual(store.getState().flows.map(f => f.id), [other.id]);
  store.destroy();
});

test("store queryFlows/fetchStats/fetchTopology ignore stale out-of-order responses", async () => {
  const resolvers: Array<() => void> = [];
  let statsCall = 0;
  let topoCall = 0;

  const store = createObserveStoreCore({
    requestFn: async <T = unknown>(path: string, _method?: "GET" | "POST" | "PUT" | "DELETE", body?: unknown): Promise<T> => {
      if (path === "/api/moon/stats") {
        const idx = ++statsCall;
        const win = (body as { window: string }).window;
        if (idx === 1) {
          await new Promise<void>(resolve => resolvers.push(resolve));
        }
        return {
          schema: 1,
          generation: idx,
          window: win,
          observed_at: "2026-11-21T06:00:00Z",
          step_seconds: 10,
          summary: {
            active_connections: idx,
            total_flows: idx,
            upload_bytes: 0,
            download_bytes: 0,
            upload_rate_bps: 0,
            download_rate_bps: 0,
            proxy_flows: 0,
            direct_flows: 0,
            blocked_flows: 0,
            mitm_flows: 0,
            active_devices: 0,
            countries: 0,
          },
          series: [],
          geo: [],
          arcs: [],
          node_locations: [],
          top_outbounds: [],
          top_nodes: [],
          top_devices: [],
          top_domains: [],
          top_processes: [],
        } as T;
      }
      if (path === "/api/moon/topology") {
        const idx = ++topoCall;
        const win = (body as { window: string }).window;
        if (idx === 1) {
          await new Promise<void>(resolve => resolvers.push(resolve));
        }
        return {
          schema: 1,
          generation: idx,
          window: win,
          observed_at: "2026-11-21T06:00:00Z",
          nodes: [],
          edges: [],
        } as T;
      }
      throw new Error(`unexpected path: ${path}`);
    },
    batchIntervalMs: 0,
    createStream: () => ({ start: () => {}, stop: () => {}, setPaused: () => {} }),
  });

  // Start slow 1m stats/topology requests, then faster 24h requests.
  const slowStats = store.fetchStats("1m");
  const fastStats = store.fetchStats("24h");
  await fastStats;
  assert.equal(store.getState().stats?.window, "24h");

  const slowTopo = store.fetchTopology("1m");
  const fastTopo = store.fetchTopology("24h");
  await fastTopo;
  assert.equal(store.getState().topology?.window, "24h");

  // Release stale 1m responses; state must remain on 24h.
  for (const resolve of resolvers) resolve();
  await Promise.all([slowStats, slowTopo]);
  assert.equal(store.getState().stats?.window, "24h");
  assert.equal(store.getState().topology?.window, "24h");
  store.destroy();
});

test("a queued or late topology frame cannot undo a newer refresh or a change of column limits", async () => {
  const topology = (second: number): TopologyResponse => ({
    schema: 1, generation: 1, window: "15m", nodes: [], edges: [],
    observed_at: new Date(1_700_000_000_000 + second * 1000).toISOString(),
  });
  const store = createObserveStoreCore({
    requestFn: async <T>() => topology(2) as T, batchIntervalMs: 10_000,
    createStream: () => ({ start() {}, stop() {}, setPaused() {} }),
  });
  const emit = (second: number) => store.ingestEvent({
    type: "topology", seq: second, timestamp: topology(second).observed_at, topology: topology(second),
  });
  try {
    store.startStream(["topology"]);
    emit(1);
    assert.deepEqual(store.getState().topology, topology(1), "the first frame is immediately visible");
    await store.fetchTopology();
    emit(1);
    store.setPaused(true); // Flush the queued frame just as the next paint would.
    assert.deepEqual(store.getState().topology, topology(2));
    store.setPaused(false);
    assert.equal(store.getState().topologyStreamStatus, "waiting");
    emit(2);
    emit(3);
    store.setTopologyLimits({ destination: 80 }, 120);
    assert.equal(store.getState().topologyStreamStatus, "waiting");
    store.setPaused(true);
    assert.deepEqual(store.getState().topology, topology(2));
    store.setPaused(false);
    emit(4);
    assert.deepEqual(store.getState().topology, topology(4), "new limits also receive their first frame immediately");
    assert.equal(store.getState().topologyStreamStatus, "live");
    store.clear();
    assert.equal(store.getState().topology, null);
  } finally { store.destroy(); }
});

test("ObserveStreamClient backs off exponentially on immediate HTTP 200 EOF with zero frames", async () => {
  const timestamps: number[] = [];
  const fakeFetch: typeof fetch = async () => {
    timestamps.push(Date.now());
    const empty = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.close();
      },
    });
    return new Response(empty, { status: 200, headers: { "Content-Type": "text/event-stream" } });
  };

  const client = new ObserveStreamClient({
    requestBody: { channels: ["flows"], snapshot: true },
    onEvent: () => {},
    fetchFn: fakeFetch,
    originFn: () => "https://192.168.1.1:9080",
    credentialsMode: "include",
    minBackoffMs: 25,
    maxBackoffMs: 400,
  });

  client.start();
  await new Promise(resolve => setTimeout(resolve, 140));
  client.stop();

  // With exponential backoff (25ms -> 50ms -> 100ms), <= 4 attempts fit in 140ms,
  // whereas resetting attempt=0 on 200 EOF would allow >= 5-6 tight attempts.
  assert.ok(timestamps.length >= 2 && timestamps.length <= 4, `expected backed-off reconnect count, got ${timestamps.length}`);
  if (timestamps.length >= 3) {
    const gap1 = timestamps[1]! - timestamps[0]!;
    const gap2 = timestamps[2]! - timestamps[1]!;
    assert.ok(gap2 > gap1, `expected increasing backoff gap (${gap1}ms -> ${gap2}ms)`);
  }
});

test("idle LAN devices use live MAC or IP traffic before the directory sample", () => {
  const device = { mac: "02:00:00:00:00:01", ips: ["10.0.0.1"], active: true };
  const other = { mac: "02:00:00:00:00:02", active: false };
  const counters = { active_flows: 0, total_flows: 4, upload_bytes: 100, download_bytes: 0,
    upload_rate_bps: 0, download_rate_bps: 0 };
  const source = { ...counters, column: "source" as const, kind: "device" as const, origin: "lan" as const,
    id: `src:dev:${device.mac}`, label: "NAS" };
  const edge = { ...counters, id: "old", source: source.id, target: "out:direct" };
  const snapshot: TopologyResponse = { schema: 1, generation: 1, observed_at: new Date().toISOString(),
    window: "1m", nodes: [source], edges: [edge], contracted_edges: [edge] };
  const run = (nodes: TopologyResponse["nodes"]) =>
    foldQuietLanSources({ ...snapshot, nodes }, [device, other], new Set());
  const addresses = (result: ReturnType<typeof run>) => result.foldedDevices.map(row => row.address);
  const folded = run([source]);
  assert.deepEqual(addresses(folded), [device.mac, other.mac]);
  assert.deepEqual(folded.topology?.nodes, []);
  assert.deepEqual(folded.topology?.edges, []);
  assert.deepEqual(folded.topology?.contracted_edges, []);
  const ipSource = { ...source, id: "src:ip:10.0.0.1", label: "10.0.0.1" };
  assert.deepEqual(addresses(run([{ ...ipSource, upload_rate_bps: 8 }])), [other.mac]);
  assert.deepEqual(addresses(run([{ ...source, active_flows: 1 }])), [other.mac]);
  const hidden = { ...source, id: "collapsed:source", kind: "collapsed" as const, active_flows: 1 };
  for (const nodes of [[hidden], [source, hidden]]) {
    const partial = run(nodes);
    assert.equal(partial.hiddenTraffic, true);
    assert.deepEqual(addresses(partial), [device.mac, other.mac]);
  }
  assert.equal(folded.hiddenTraffic, false);
  assert.deepEqual(addresses(run([{ ...hidden, id: "collapsed:inbound" }])), [device.mac, other.mac]);
  const shared = foldQuietLanSources({ ...snapshot, nodes: [{ ...ipSource, active_flows: 1 }] },
    [device, { ...other, ips: device.ips }], new Set());
  assert.deepEqual(shared.foldedDevices, []);
  assert.equal(shared.topology?.nodes[0]?.id, ipSource.id);
  const ipOnly = foldQuietLanSources({ ...snapshot, nodes: [ipSource] }, [], new Set([ipSource.id]));
  assert.deepEqual(addresses(ipOnly), ["10.0.0.1"]);
  assert.deepEqual(ipOnly.topology?.nodes, []);
  assert.equal(foldQuietLanSources(snapshot, undefined, new Set()).topology, snapshot);
});

test("extractObservedDevices aggregates live throughput/flows sorted by activity and syncs multi-device selection", () => {
  const flows: FlowRecord[] = [
    makeFlow({
      id: "f-a1",
      mac: "02:00:00:00:00:10",
      hostname: "laptop",
      source_ip: "192.168.1.10",
      state: "active",
      upload_rate_bps: 10_000,
      download_rate_bps: 200_000,
    }),
    makeFlow({
      id: "f-b1",
      mac: "02:00:00:00:00:20",
      hostname: "apple-tv",
      source_ip: "192.168.1.20",
      state: "active",
      upload_rate_bps: 20_000,
      download_rate_bps: 1_500_000,
    }),
    makeFlow({
      id: "f-c1",
      mac: undefined,
      hostname: undefined,
      source_ip: "192.168.1.99",
      state: "closed",
      upload_rate_bps: 0,
      download_rate_bps: 0,
    }),
  ];

  const devices = extractObservedDevices(flows);
  assert.equal(devices.length, 3);
  assert.equal(devices[0]!.label, "apple-tv", "highest live throughput device sorts first");
  assert.equal(devices[1]!.label, "laptop");
  assert.equal(devices[2]!.key, "ip:192.168.1.99");

  const multiFilter = applyDeviceSelectionToFilter(
    { verdicts: ["proxy"] },
    new Set(["mac:02:00:00:00:00:10", "ip:192.168.1.99"]),
  );
  assert.deepEqual(multiFilter, {
    verdicts: ["proxy"],
    device_ids: ["02:00:00:00:00:10", "192.168.1.99"],
  });
  assert.equal(matchesFlow(flows[0]!, multiFilter), true);
  assert.equal(matchesFlow(flows[2]!, multiFilter), true);
  const byDevice = createDeviceAddressMatcher(multiFilter);
  assert.equal(byDevice(flows[0]!.mac, flows[0]!.source_ip), true);
  assert.equal(byDevice(flows[2]!.mac, flows[2]!.source_ip), true);
  assert.equal(matchesFlow(flows[0]!, { macs: [flows[0]!.mac!], source_ips: [flows[2]!.source_ip] }), false);
  assert.deepEqual(
    [...selectedDeviceKeysFromFilter(multiFilter)].sort(),
    ["ip:192.168.1.99", "mac:02:00:00:00:00:10"],
  );

  const cleared = applyDeviceSelectionToFilter(multiFilter, new Set());
  assert.deepEqual(cleared, { verdicts: ["proxy"] });
  assert.deepEqual(applyDeviceSelectionToFilter({ source_ips: ["192.168.1.0/24"] }, new Set()), { source_ips: ["192.168.1.0/24"] });
});

test("Go-only selectors survive the stream without a second browser match", () => {
  const store = createObserveStoreCore({
    requestFn: async () => { throw new Error("unused"); },
    batchIntervalMs: 0,
    createStream: () => ({ start: () => {}, stop: () => {}, setPaused: () => {} }),
  });
  const flow = makeFlow({ source_port: 443, dest_port: 80 });
  assert.equal(matchesFlow(flow, parseQuickFilterToken("dport:443")), false);
  assert.equal(matchesFlow(flow, parseQuickFilterToken("port:443")), true);
  const regexp = String.raw`domain:regexp:^[[:alpha:]]+\.example\.com$`;
  const filter = parseQuickFilterToken(regexp);
  assert.equal(canMatchFlowLocally(filter), false);
  assert.equal(canMatchFlowLocally({ exclude_paths: [{ l7_protocols: ["grpc"] }] }), false);
  store.setFilter(filter);
  store.ingestEvent({ seq: 1, type: "flow_open", timestamp: flow.updated_at, flow });
  assert.deepEqual(store.getState().flows.map(item => item.id), [flow.id]);
  store.destroy();
});

test("Timeline default store order preserves row position on in-place flow_update/flow_close and supports Top Rate & Top Bytes sorting", () => {
  const store = createObserveStoreCore({
    requestFn: async () => { throw new Error("unused"); },
    batchIntervalMs: 0,
    maxFlows: 10,
    createStream: () => ({ start: () => {}, stop: () => {}, setPaused: () => {} }),
  });

  // Open 3 flows at t=1s, t=2s, t=3s.
  store.ingestEvent({
    seq: 1,
    type: "flow_open",
    timestamp: "2026-11-21T05:00:01Z",
    flow: makeFlow({
      id: "f-oldest",
      flow_id: "101",
      started_at: "2026-11-21T05:00:01Z",
      updated_at: "2026-11-21T05:00:01Z",
      upload_bytes: 100,
      download_bytes: 500,
      upload_rate_bps: 10,
      download_rate_bps: 50,
    }),
  });
  store.ingestEvent({
    seq: 2,
    type: "flow_open",
    timestamp: "2026-11-21T05:00:02Z",
    flow: makeFlow({
      id: "f-middle",
      flow_id: "102",
      started_at: "2026-11-21T05:00:02Z",
      updated_at: "2026-11-21T05:00:02Z",
      upload_bytes: 2_000,
      download_bytes: 10_000,
      upload_rate_bps: 100,
      download_rate_bps: 500,
    }),
  });
  store.ingestEvent({
    seq: 3,
    type: "flow_open",
    timestamp: "2026-11-21T05:00:03Z",
    flow: makeFlow({
      id: "f-newest",
      flow_id: "103",
      started_at: "2026-11-21T05:00:03Z",
      updated_at: "2026-11-21T05:00:03Z",
      state: "closed",
      upload_bytes: 50_000,
      download_bytes: 900_000,
      upload_rate_bps: 0,
      download_rate_bps: 0,
    }),
  });

  assert.deepEqual(store.getState().flows.map(f => f.id), ["f-newest", "f-middle", "f-oldest"]);

  // Live byte tick on the oldest flow (much newer updated_at + huge rate) must update IN PLACE without teleporting!
  store.ingestEvent({
    seq: 4,
    type: "flow_update",
    timestamp: "2026-11-21T05:00:45Z",
    flow: makeFlow({
      id: "f-oldest",
      flow_id: "101",
      started_at: "2026-11-21T05:00:01Z",
      updated_at: "2026-11-21T05:00:45Z",
      upload_bytes: 10_000,
      download_bytes: 250_000,
      upload_rate_bps: 50_000,
      download_rate_bps: 2_500_000,
    }),
  });

  const afterUpdate = store.getState().flows;
  assert.deepEqual(
    afterUpdate.map(f => f.id),
    ["f-newest", "f-middle", "f-oldest"],
    "flow_update must never teleport existing row to the top in Timeline order",
  );
  assert.equal(afterUpdate[2]!.download_bytes, 250_000, "bytes update in place");
  assert.equal(afterUpdate[2]!.download_rate_bps, 2_500_000, "rate updates in place");

  // sortFlows modes: Timeline, Top Rate (active first + rate desc), Top Bytes (total bytes desc).
  assert.deepEqual(sortFlows(afterUpdate, "timeline").map(f => f.id), ["f-newest", "f-middle", "f-oldest"]);
  assert.deepEqual(sortFlows(afterUpdate, "rate").map(f => f.id), ["f-oldest", "f-middle", "f-newest"]);
  assert.deepEqual(sortFlows(afterUpdate, "bytes").map(f => f.id), ["f-newest", "f-oldest", "f-middle"]);

  store.destroy();
});

test("DNS filter normalization, client-side matching, bounded DNS ring buffer, and queryDNS stale guard", async () => {
  assert.deepEqual(
    normalizeDNSFilter({ qname: " API.GitHub.COM ", qtype: "a", rcode: "nxdomain", mac: "02:00:00:00:00:AA", search: "  edge  " }),
    { qname: "api.github.com", qtype: "A", rcode: "NXDOMAIN", mac: "02:00:00:00:00:aa", search: "edge" },
  );

  const sample: DNSQueryRecord = {
    id: "dns-1",
    timestamp: "2026-11-21T05:00:01Z",
    duration_ms: 12.4,
    protocol: "doh",
    qname: "api.github.com",
    qtype: "A",
    rcode: "NOERROR",
    cnames: ["github-api.edge.net"],
    answers: [{ type: "A", value: "140.82.121.6", ttl: 60 }],
    answer_ips: ["140.82.121.6"],
    upstream: "cloudflare-doh",
    outbound: "proxy_jp",
    client_ip: "192.168.1.10",
    client_mac: "02:00:00:00:00:10",
  };
  assert.equal(matchesDNSQuery(sample, { qtype: "A", rcode: "NOERROR", ip: "140.82.121.6" }), true);
  assert.equal(matchesDNSQuery(sample, { search: "github-api.edge.net" }), true);
  const namedQuery = { ...sample, qname: "Ab.Example.COM.", cnames: ["Alias.EXAMPLE.org."], client_mac: "02-00-00-00-00-10", client_ip: "2001:0db8::abcd" };
  assert.equal(matchesDNSQuery(namedQuery, { qname: "full:ALIAS.example.org.", mac: "02:00:00:00:00:10", ip: "2001:db8::/32" }), true);
  assert.equal(matchesDNSQuery(namedQuery, { qname: "full:example.com" }), false);
  assert.equal(matchesDNSQuery(namedQuery, { qname: "keyword:AB." }), true);
  assert.equal(matchesDNSQuery(namedQuery, { ip: "::ffff:140.82.121.6" }), true);
  assert.equal(matchesDNSQuery(sample, { rcode: "NXDOMAIN" }), false);

  const resolvers: Array<() => void> = [];
  let callNum = 0;
  const store = createObserveStoreCore({
    requestFn: async <T = unknown>(path: string): Promise<T> => {
      assert.equal(path, "/api/moon/dns/query");
      const n = ++callNum;
      if (n === 1) {
        await new Promise<void>(resolve => { resolvers.push(resolve); });
      }
      return {
        schema: 1,
        observed_at: "2026-11-21T05:00:10Z",
        total: 1,
        queries: [{ ...sample, id: `dns-q-${n}`, timestamp: `2026-11-21T05:00:0${n}Z` }],
      } as T;
    },
    batchIntervalMs: 0,
    maxDNS: 2,
    createStream: () => ({ start: () => {}, stop: () => {}, setPaused: () => {} }),
  });

  // Ring bounded at maxDNS=2, sorted newest timestamp first.
  store.ingestEvent({ seq: 1, type: "dns", timestamp: "2026-11-21T05:00:01Z", dns: { ...sample, id: "d1", timestamp: "2026-11-21T05:00:01Z" } });
  store.ingestEvent({ seq: 2, type: "dns", timestamp: "2026-11-21T05:00:02Z", dns: { ...sample, id: "d2", timestamp: "2026-11-21T05:00:02Z" } });
  store.ingestEvent({ seq: 3, type: "dns", timestamp: "2026-11-21T05:00:03Z", dns: { ...sample, id: "d3", timestamp: "2026-11-21T05:00:03Z" } });
  assert.deepEqual(store.getState().dnsQueries.map(q => q.id), ["d3", "d2"]);

  // Stale out-of-order queryDNS response is discarded.
  const slow = store.queryDNS();
  const fast = store.queryDNS();
  await fast;
  assert.deepEqual(store.getState().dnsQueries.map(q => q.id), ["dns-q-2"]);
  for (const resolve of resolvers) resolve();
  await slow;
  assert.deepEqual(store.getState().dnsQueries.map(q => q.id), ["dns-q-2"]);

  const recover = store.queryDNS();
  store.ingestEvent({ seq: 4, type: "dns", timestamp: "2026-11-21T05:00:04Z", dns: { ...sample, id: "live", timestamp: "2026-11-21T05:00:04Z" } });
  await recover;
  assert.deepEqual(store.getState().dnsQueries.map(q => q.id), ["live", "dns-q-3"]);

  store.clear();
  assert.equal(store.getState().dnsQueries.length, 0);
  store.destroy();
});

test("flow sorting keeps adjacent 64-bit IDs distinct, including across decimal widths", () => {
  const flows = ["9223372036854775808", "10", "9223372036854775809", "9"].map(id =>
    makeFlow({ id, flow_id: id }),
  );
  assert.deepEqual(sortFlows(flows, "timeline").map(flow => flow.id),
    ["9223372036854775809", "9223372036854775808", "10", "9"]);
});

test("first-class filter exclusion: normalization, union matching, -/! tokens, chip invert, device & node exclude", () => {
  // Normalization preserves and deduplicates exclude fields; drops empty exclude.
  const norm = normalizeFilter({
    outbounds: ["proxy_jp"],
    exclude: {
      macs: ["02-00-00-00-00-AA", "02:00:00:00:00:aa"],
      countries: ["cn"],
      outbounds: ["direct"],
    },
  });
  assert.deepEqual(norm, {
    outbounds: ["proxy_jp"],
    exclude: {
      macs: ["02:00:00:00:00:aa"],
      countries: ["CN"],
      outbounds: ["direct"],
    },
  });
  assert.equal(isFilterEmpty({ exclude: { macs: ["02:00:00:00:00:aa"] } }), false);
  assert.equal(isFilterEmpty({ exclude: { macs: [] } }), true);

  // Quick-filter negation tokens (- and !).
  assert.deepEqual(parseQuickFilterToken("-outbound:direct"), { exclude: { outbounds: ["direct"] } });
  assert.deepEqual(parseQuickFilterToken("!country:cn"), { exclude: { countries: ["CN"] } });
  assert.deepEqual(parseQuickFilterToken("-mac:BC-24-11-22-33-44"), { exclude: { macs: ["bc:24:11:22:33:44"] } });
  assert.deepEqual(parseQuickFilterToken("-domain:apple.com"), { exclude: { domains: ["apple.com"] } });
  assert.deepEqual(parseQuickFilterToken("-port:53"), { exclude: { ports: [53] } });
  assert.deepEqual(parseQuickFilterToken("-process:mosdns"), { exclude: { processes: ["mosdns"] } });
  assert.deepEqual(parseQuickFilterToken("-kernel"), { exclude: { datapaths: ["kernel"] } });
  assert.deepEqual(parseQuickFilterToken("-blocked"), { exclude: { verdicts: ["block"] } });
  assert.deepEqual(parseQuickFilterToken("-mitm"), { exclude: { verdicts: ["mitm"], datapaths: ["mitm"] } });

  // Union-of-exclusions semantics: rejects if ANY populated exclude field matches.
  const nasFlow = makeFlow({ id: "nas", mac: "02:00:00:00:00:aa", outbound: "proxy_jp", dest_geo: { country_code: "US" } });
  const directFlow = makeFlow({ id: "dir", mac: "02:00:00:00:00:bb", outbound: "direct", dest_geo: { country_code: "US" } });
  const goodFlow = makeFlow({ id: "ok", mac: "02:00:00:00:00:bb", outbound: "proxy_jp", dest_geo: { country_code: "JP" } });
  const exMatcher = createFlowMatcher({ exclude: { macs: ["02:00:00:00:00:aa"], outbounds: ["direct"] } });
  assert.equal(exMatcher(nasFlow), false, "excludes NAS by MAC");
  assert.equal(exMatcher(directFlow), false, "excludes direct by outbound");
  assert.equal(exMatcher(goodFlow), true, "keeps non-excluded flow");

  // Merge preserves existing exclude fields and chip negation flips Include <-> Exclude cleanly.
  const mergedEx = mergeFilterPatch({ exclude: { macs: ["02:00:00:00:00:aa"] } }, { exclude: { outbounds: ["direct"] } });
  assert.deepEqual(mergedEx, { exclude: { macs: ["02:00:00:00:00:aa"], outbounds: ["direct"] } });

  const chips = filterToChips({ outbounds: ["direct"] });
  assert.equal(chips.length, 1);
  assert.equal(chips[0]!.negated, false);
  const flippedToExclude = toggleFilterChipNegation({ outbounds: ["direct"] }, chips[0]!);
  assert.deepEqual(flippedToExclude, { exclude: { outbounds: ["direct"] } });
  const exChips = filterToChips(flippedToExclude);
  assert.equal(exChips[0]!.negated, true);
  assert.equal(exChips[0]!.label, "≠ outbound:direct");
  const flippedBack = toggleFilterChipNegation(flippedToExclude, exChips[0]!);
  assert.deepEqual(flippedBack, { outbounds: ["direct"] });

  const exDev = toggleDeviceExclusionInFilter({ device_ids: ["02:00:00:00:00:10"] }, "mac:02:00:00:00:00:10");
  assert.deepEqual(exDev, { exclude: { device_ids: ["02:00:00:00:00:10"] } });
  assert.deepEqual([...excludedDeviceKeysFromFilter(exDev)], ["mac:02:00:00:00:00:10"]);
  const unExDev = toggleDeviceExclusionInFilter(exDev, "mac:02:00:00:00:00:10");
  assert.deepEqual(unExDev, {});

  // Topology node Alt+Click / Right-Click exclusion helper.
  const exNode = toggleExcludeFilterPatch({ domains: ["full:github.com"] }, { domains: ["full:github.com"] });
  assert.deepEqual(exNode, { exclude: { domains: ["full:github.com"] } });
  assert.deepEqual(toggleExcludeFilterPatch(exNode, { domains: ["full:github.com"] }), {});
});

test("unified liveWindow sends rolling window on queryFlows, queryL7, queryDNS, and preserves explicit since", async () => {
  const seenPayloads: Array<{ path: string; body: unknown }> = [];
  const streamBodies: unknown[] = [];
  const store = createObserveStoreCore({
    requestFn: async <T = unknown>(path: string, _method?: "GET" | "POST" | "PUT" | "DELETE", body?: unknown): Promise<T> => {
      seenPayloads.push({ path, body });
      if (path === "/api/moon/flows/query") {
        return { schema: 1, generation: 1, observed_at: new Date().toISOString(), total: 0, active: 0, flows: [] } as T;
      }
      if (path === "/api/moon/l7/query") {
        return { schema: 1, observed_at: new Date().toISOString(), total: 0, exchanges: [] } as T;
      }
      if (path === "/api/moon/topology") {
        return { schema: 1, generation: 1, window: "15m", observed_at: new Date().toISOString(), nodes: [], edges: [] } as T;
      }
      return { schema: 1, observed_at: new Date().toISOString(), total: 0, queries: [] } as T;
    },
    batchIntervalMs: 0,
    createStream: opts => {
      streamBodies.push(opts.requestBody);
      return { start: () => {}, stop: () => {}, setPaused: () => {} };
    },
  });

  // Default 15m sends rolling server-side `window: "15m"` (NOT a drifting static `since` ISO timestamp).
  assert.equal(store.getState().liveWindow, "15m");
  await store.queryFlows();
  await store.queryL7();
  await store.queryDNS();
  for (const item of seenPayloads) {
    const f = (item.body as { filter?: { since?: string; window?: string } }).filter;
    assert.equal(f?.window, "15m", `${item.path} should include rolling window=15m`);
    assert.equal(f?.since, undefined, `${item.path} should not inject static since when using rolling window`);
  }

  // Explicit `since` is preserved without overwriting it with rolling `window`.
  seenPayloads.length = 0;
  await store.queryFlows({ filter: { since: "2026-11-21T00:00:00Z" } });
  const explicitFilter = (seenPayloads[0]?.body as { filter?: { since?: string; window?: string } })?.filter;
  assert.equal(explicitFilter?.since, "2026-11-21T00:00:00Z");
  assert.equal(explicitFilter?.window, undefined);

  // Switching to "all" sends `window: "all"` on queries while keeping stats API window on "24h".
  seenPayloads.length = 0;
  store.setLiveWindow("all");
  assert.equal(store.getState().liveWindow, "all");
  assert.equal(store.getState().window, "15m");
  store.setWindow("24h");
  assert.equal(store.getState().liveWindow, "all");
  await store.queryFlows();
  await store.queryL7();
  await store.queryDNS();
  for (const item of seenPayloads) {
    const f = (item.body as { filter?: { since?: string; window?: string } }).filter;
    assert.equal(f?.window, "all", `${item.path} should include rolling window=all`);
    assert.equal(f?.since, undefined, `${item.path} should omit since when liveWindow === "all"`);
  }

  // Topology column limits propagate to both fetchTopology AND SSE topology_column_limits.
  store.startStream(["flows", "topology"]);
  store.setTopologyLimits({ destination: 40, source: 24 }, 128);
  const latestStream = streamBodies.at(-1) as {
    topology_column_limits?: Record<string, number>;
    topology_max_nodes?: number;
  };
  assert.deepEqual(latestStream.topology_column_limits, { destination: 40, source: 24 });
  assert.equal(latestStream.topology_max_nodes, 128);

  seenPayloads.length = 0;
  await store.fetchTopology("15m");
  const topoBody = seenPayloads[0]?.body as { column_limits?: Record<string, number>; max_nodes?: number };
  assert.deepEqual(topoBody.column_limits, { destination: 40, source: 24 });
  assert.equal(topoBody.max_nodes, 128);

  store.destroy();
});

test("extractObservedDevices groups multiple IPv4/IPv6 addresses under one MAC device and anti-jump row freeze stabilizes order", () => {
  const flows: FlowRecord[] = [
    makeFlow({
      id: "m-v4",
      mac: "02:00:00:00:00:10",
      hostname: "macbook-pro",
      source_ip: "192.168.1.10",
      upload_rate_bps: 1000,
      download_rate_bps: 5000,
    }),
    makeFlow({
      id: "m-v6",
      mac: "02:00:00:00:00:10",
      hostname: "macbook-pro",
      source_ip: "fd00::10",
      ip_version: 6,
      upload_rate_bps: 500,
      download_rate_bps: 2500,
    }),
    // The same source IP can be recorded with and without a MAC.
    makeFlow({
      id: "m-ip-only",
      mac: undefined,
      hostname: undefined,
      source_ip: "192.168.1.10",
      upload_rate_bps: 200,
      download_rate_bps: 800,
    }),
  ];

  const devices = extractObservedDevices(flows);
  const mac = devices.find(d => d.kind === "mac")!;
  const ipOnly = devices.find(d => d.kind === "ip")!;
  assert.deepEqual(mac.ips, ["192.168.1.10", "fd00::10"]);
  assert.equal(mac.totalFlows, 2);
  assert.equal(ipOnly.totalFlows, 2);
  assert.equal(ipOnly.label, "macbook-pro", "a unique observed owner can supply an alias");
  assert.equal(mac.ipStats["192.168.1.10"]?.totalFlows, 2);
  assert.equal(mac.ipStats["fd00::10"]?.totalFlows, 1);
  const shared = [...flows, makeFlow({ mac: "02:00:00:00:00:11", hostname: "visitor", source_ip: ipOnly.value })];
  const sharedDevices = extractObservedDevices(shared);
  assert.equal(sharedDevices.find(d => d.kind === "ip")?.label, ipOnly.value);
  for (const device of sharedDevices) {
    const scope = { device_ids: [device.value] };
    assert.equal(shared.filter(row => matchesFlow(row, scope)).length, device.totalFlows);
  }
  const rank = { source_ips: [ipOnly.value], has_mac: false };
  assert.deepEqual(shared.filter(row => matchesFlow(row, rank)).map(r => r.id), ["m-ip-only"]);
  assert.deepEqual(decodeObserveParams(encodeObserveParams({ filter: rank })).filter, rank);

  // applyFrozenRowOrder preserves key positions under hover while updating metrics in place.
  const liveFlipped = [
    { key: "b", totalBytes: 9999 },
    { key: "a", totalBytes: 100 },
    { key: "c", totalBytes: 500 },
  ];
  const frozen = applyFrozenRowOrder(liveFlipped, ["a", "b"]);
  assert.deepEqual(frozen.map(r => r.key), ["a", "b", "c"]);
  assert.equal(frozen[1]!.totalBytes, 9999);

  // Unified traffic series helpers handle both direction and datapath peaks + incomplete markers.
  const histPts = buildHistoryChartPoints({
    active_connections: 1,
    total_connections: 2,
    upload_bytes: 100,
    download_bytes: 200,
    history: { upload_bytes_per_second: [100, 300], download_bytes_per_second: [400, 900], incomplete_samples: [false, true] },
  });
  assert.equal(histPts.at(-1)?.download, null);
  assert.equal(peakSeriesRate(histPts, "direction"), 400);

  const apiPts = buildSeriesChartPoints(
    [
      {
        timestamp: "2026-11-21T06:00:00Z",
        upload_bps: 500,
        download_bps: 1500,
        proxy_upload_bps: 400,
        proxy_download_bps: 1200,
        direct_upload_bps: 100,
        direct_download_bps: 300,
        active_connections: 10,
      },
    ],
    "15m",
    "clock",
    30,
  );
  assert.equal(peakSeriesRate(apiPts, "direction"), 1500);
  assert.equal(peakSeriesRate(apiPts, "datapath"), 1600);
});

test("traffic series keeps a Unix epoch timestamp and skips invalid clock samples", () => {
  const sample = {
    active_connections: 1,
    upload_bps: 10,
    download_bps: 30,
    proxy_upload_bps: 10,
    proxy_download_bps: 30,
    direct_upload_bps: 0,
    direct_download_bps: 0,
  };
  const points = buildSeriesChartPoints([
    { timestamp: "invalid", ...sample },
    { timestamp: "1970-01-01T00:00:00Z", ...sample },
    { timestamp: "1970-01-01T00:00:05Z", ...sample },
  ], "1m");
  assert.deepEqual(points.map(point => point.x), [0, 5_000]);
});

test("formatRuleCompact condenses dae rule expressions cleanly without weird truncation", () => {
  assert.equal(formatRuleCompact('dip(geoip: "cn") -> direct'), "geoip:cn");
  assert.equal(formatRuleCompact("dip(geoip:cn)"), "geoip:cn");
  assert.equal(formatRuleCompact('domain(geosite: "github") -> proxy_jp'), "geosite:github");
  assert.equal(formatRuleCompact('domain(suffix: "cloudflare.com") -> proxy'), "*.cloudflare.com");
  assert.equal(formatRuleCompact('domain(full: "api.github.com")'), "api.github.com");
  assert.equal(formatRuleCompact('domain(keyword: "google") -> proxy'), "*google*");
  assert.equal(formatRuleCompact('pname("coredns") -> must_direct'), "pname:coredns");
  assert.equal(formatRuleCompact('mac("bc:24:11:92:65:fe")'), "mac:..65:fe");
  assert.equal(formatRuleCompact('sport("9179")'), "sport:9179");
  assert.equal(formatRuleCompact('l4proto("tcp")'), "tcp");
  assert.equal(
    formatRuleCompact('dip("111.170.163.248", "18.180.0.0/15", "52.192.0.0/11") -> proxy_jp'),
    "dip:111.170.163.248+2",
  );
  assert.equal(formatRuleCompact("fallback -> lightsail"), "fallback");
  assert.equal(
    formatRuleCompact('mac("bc:24:11:92:65:fe") && sport("9179") -> direct'),
    "mac:..65:fe & sport:9179",
  );
  assert.equal(formatRuleCompact('!dip(geoip: "cn") -> proxy'), "!geoip:cn");
  assert.equal(formatRuleCompact(""), "");
});

test("unified Filter+DSL input auto-detects dae predicate expressions and formats readable rules", () => {
  assert.equal(isDaePredicateExpression("domain(suffix: google.com)"), true);
  assert.equal(isDaePredicateExpression("!domain(suffix: google.com)"), true);
  assert.equal(isDaePredicateExpression("dip(geoip: cn) && dport(443)"), true);
  assert.equal(isDaePredicateExpression("(l4proto(udp) || sport(53))"), true);
  assert.equal(isDaePredicateExpression("expr: pname(curl)"), true);
  assert.equal(isDaePredicateExpression("outbound:proxy"), false);
  assert.equal(isDaePredicateExpression("-country:CN"), false);
  assert.equal(isDaePredicateExpression("cloudflare"), false);

  assert.deepEqual(parseQuickFilterToken("expr: l4proto(udp)"), { expr: "l4proto(udp)" });
  assert.deepEqual(parseQuickFilterToken("domain(suffix: bilibili.com)"), { expr: "domain(suffix: bilibili.com)" });
  assert.deepEqual(parseQuickFilterToken("!domain(suffix: google.com)"), { expr: "!domain(suffix: google.com)" });
  assert.deepEqual(parseQuickFilterToken("dip(geoip: cn) && dport(443)"), { expr: "dip(geoip: cn) && dport(443)" });
  assert.deepEqual(parseQuickFilterToken("sip(192.168.1.0/24)"), { expr: "sip(192.168.1.0/24)" });
  assert.deepEqual(parseQuickFilterToken("pname(curl) || qname(example.com)"), {
    expr: "pname(curl) || qname(example.com)",
  });
  assert.deepEqual(parseQuickFilterToken('mac("02:00:00:00:00:10")'), { expr: 'mac("02:00:00:00:00:10")' });

  // Structured tokens and exclusions continue to parse identically.
  assert.deepEqual(parseQuickFilterToken("-outbound:direct"), { exclude: { outbounds: ["direct"] } });
  assert.deepEqual(parseQuickFilterToken("!country:CN"), { exclude: { countries: ["CN"] } });

  // Readable rules preserve full dae matcher syntax without ugly truncation.
  assert.equal(formatRuleReadable('dip(geoip: "cn") -> direct'), "dip(geoip: cn)");
  assert.equal(formatRuleReadable('domain(suffix: "bilibili.com") -> direct'), "domain(suffix: bilibili.com)");
  assert.equal(formatRuleReadable('l4proto("udp") -> proxy'), "l4proto(udp)");
  assert.equal(formatRuleReadable("fallback -> lightsail"), "fallback");
  assert.equal(
    formatRuleReadable('mac("bc:24:11:92:65:fe") && sport("9179") -> direct'),
    "mac(bc:24:11:92:65:fe) && sport(9179)",
  );
});

test("append-only debug buffer enforces hard caps, NEVER evicts selected flows, and performs manual time-window trim", () => {
  assert.equal(MAX_FLOWS, 2000);
  assert.equal(MAX_L7_EXCHANGES, 1000);
  assert.equal(MAX_DNS_QUERIES, 2000);

  const store = createObserveStoreCore({
    requestFn: async () => { throw new Error("unused"); },
    batchIntervalMs: 0,
    maxFlows: 3,
    createStream: () => ({ start: () => {}, stop: () => {}, setPaused: () => {} }),
  });

  const baseNow = Date.parse("2026-11-24T12:00:00Z");
  const tenMinAgo = new Date(baseNow - 10 * 60_000).toISOString();
  const fiveMinAgo = new Date(baseNow - 5 * 60_000).toISOString();
  const tenSecAgo = new Date(baseNow - 10_000).toISOString();
  const twoSecAgo = new Date(baseNow - 2_000).toISOString();

  // Ingest an old closed flow and SELECT it.
  store.ingestEvent({
    seq: 1,
    type: "flow_open",
    timestamp: tenMinAgo,
    flow: makeFlow({ id: "selected-old-closed", flow_id: "1", state: "closed", started_at: tenMinAgo, updated_at: tenMinAgo }),
  });
  store.toggleSelectFlow("selected-old-closed");
  assert.equal(store.getState().selectedFlowIds.has("selected-old-closed"), true);

  // Fill past maxFlows=3 with unselected closed + active flows.
  store.ingestEvent({
    seq: 2,
    type: "flow_open",
    timestamp: fiveMinAgo,
    flow: makeFlow({ id: "unselected-old-closed", flow_id: "2", state: "closed", started_at: fiveMinAgo, updated_at: fiveMinAgo }),
  });
  store.ingestEvent({
    seq: 3,
    type: "flow_open",
    timestamp: tenSecAgo,
    flow: makeFlow({ id: "recent-active", flow_id: "3", state: "active", started_at: tenSecAgo, updated_at: tenSecAgo }),
  });
  store.ingestEvent({
    seq: 4,
    type: "flow_open",
    timestamp: twoSecAgo,
    flow: makeFlow({ id: "newest-closed", flow_id: "4", state: "closed", started_at: twoSecAgo, updated_at: twoSecAgo }),
  });

  // Unselected oldest closed flow must be evicted, while selected oldest closed flow is NEVER evicted!
  const idsAfterCap = store.getState().flows.map(f => f.id);
  assert.equal(idsAfterCap.includes("selected-old-closed"), true, "selected flow must NEVER be evicted");
  assert.equal(idsAfterCap.includes("unselected-old-closed"), false, "oldest unselected closed flow evicted first");
  assert.equal(idsAfterCap.length, 3);

  // Add another old unselected closed flow (bump cap with a fresh store for manual trim check).
  store.destroy();

  const trimStore = createObserveStoreCore({
    history: new ObserveHistory(),
    requestFn: async () => { throw new Error("unused"); },
    batchIntervalMs: 0,
    maxFlows: 10,
    createStream: () => ({ start: () => {}, stop: () => {}, setPaused: () => {} }),
  });

  trimStore.ingestEvent({
    seq: 1,
    type: "flow_open",
    timestamp: tenMinAgo,
    flow: makeFlow({ id: "old-selected", flow_id: "1", state: "closed", started_at: tenMinAgo, updated_at: tenMinAgo }),
  });
  trimStore.ingestEvent({
    seq: 2,
    type: "flow_open",
    timestamp: fiveMinAgo,
    flow: makeFlow({ id: "old-unselected", flow_id: "2", state: "closed", started_at: fiveMinAgo, updated_at: fiveMinAgo }),
  });
  trimStore.ingestEvent({
    seq: 3,
    type: "flow_open",
    timestamp: tenMinAgo,
    flow: makeFlow({ id: "old-active", flow_id: "3", state: "active", started_at: tenMinAgo, updated_at: tenMinAgo }),
  });
  trimStore.ingestEvent({
    seq: 4,
    type: "flow_open",
    timestamp: tenSecAgo,
    flow: makeFlow({ id: "recent-closed", flow_id: "4", state: "closed", started_at: tenSecAgo, updated_at: tenSecAgo }),
  });
  trimStore.toggleSelectFlow("old-selected");

  // Switching to "all" keeps everything captured (zero trimming).
  trimStore.applyTimeWindowTrim("all", baseNow);
  assert.equal(trimStore.getState().flows.length, 4);

  // Manual Apply / Trim to "1m" trims ONLY old unselected closed flows; keeps active, recent, and selected!
  trimStore.applyTimeWindowTrim("1m", baseNow);
  const remaining = trimStore.getState().flows.map(f => f.id);
  assert.equal(remaining.includes("old-unselected"), false, "old unselected closed flow trimmed by 1m");
  assert.equal(remaining.includes("old-selected"), true, "selected flow preserved across manual trim");
  assert.equal(remaining.includes("old-active"), true, "active flow preserved across manual trim");
  assert.equal(remaining.includes("recent-closed"), true, "recent closed flow inside 1m preserved");

  // Multi-select + range select + clearSelectedFlows.
  trimStore.toggleSelectFlow("recent-closed", { multi: true });
  assert.equal(trimStore.getState().selectedFlowIds.size, 2);
  trimStore.toggleSelectFlow("old-active", { rangeIds: ["recent-closed", "old-active"] });
  assert.equal(trimStore.getState().selectedFlowIds.size, 3);
  trimStore.clearSelectedFlows();
  assert.equal(trimStore.getState().selectedFlowIds.size, 0);
  assert.equal(trimStore.getState().selectedFlowId, null);

  trimStore.destroy();
});

test("expression completion uses the cursor and preserves the rest of the filter", () => {
  const middle = "expr: (meth(GET) || !sni(full:localhost)) && ipversion(6)";
  const method = filterCompletions(middle, middle.indexOf("(GET)")).find(c => c.label === "method()")!;
  assert.equal(method.value, middle.replace("meth(", "method("));
  assert.equal(method.caret, method.value.indexOf("GET"));

  const selected = "expr: verdict(direct) && sni(full:localhost)";
  const start = selected.indexOf("direct");
  assert.equal(filterCompletions(selected, start, start + 6).find(c => c.label === "proxy")?.value,
    selected.replace("direct", "proxy"));
  assert.deepEqual(filterCompletions(selected, start, selected.indexOf("localhost")), []);
  const between = "verdict(proxy) && !do || state(closed)";
  const domain = filterCompletions(between, between.indexOf(" ||"))[0]!;
  assert.equal(domain.value, between.replace("!do", "!domain()"));
  assert.equal(domain.value[domain.caret], ")");
});

test("expression completion offers only applicable function and argument forms", () => {
  const names = filterCompletions("expr:", 5).map(c => c.label);
  for (const allowed of ["sni()", "process()", "pname()", "proto()", "asn()", "node()", "status()"]) assert.ok(names.includes(allowed));
  for (const invalid of ["fallback()", "qtype()", "geoip()", "geosite()"]) assert.ok(!names.includes(invalid));
  const quoted = 'domain("regexp:a,(b)") && method(GET, "po")';
  assert.equal(filterCompletions(quoted, quoted.lastIndexOf('"')).at(0)?.value, quoted.replace('"po"', '"POST"'));
  const matcher = "sni(suf:example.com)";
  assert.equal(filterCompletions(matcher, matcher.indexOf(":"))[0]?.value, "sni(suffix:example.com)");
  assert.deepEqual(filterCompletions(matcher, matcher.indexOf(".com")), []);
  assert.equal(filterCompletions("verdict(pr", 10)[0]?.value, "verdict(proxy)");
  assert.deepEqual(filterCompletions("dip(", 4), []);
  for (const text of ["", "cloud api", "example.com", "proto:tcp", "state(active)", "dport(443)"]) {
    assert.deepEqual(filterCompletions(text, text.length), [], text);
  }
});

test("tab storage coalesces counters, excludes sensitive L7 fields and preserves uncertain final states", async () => {
  const data = new Map<string, string>();
  let writes = 0;
  const storage: Storage = {
    get length() { return data.size; },
    key: i => [...data.keys()][i] ?? null,
    getItem: key => data.get(key) ?? null,
    setItem: (key, value) => { writes++; data.set(key, value); },
    removeItem: key => { data.delete(key); },
    clear: () => data.clear(),
  };
  const history = new ObserveHistory(storage);
  const flow = makeFlow();
  history.put("flow", flow.id, flow);
  history.put("flow", flow.id, { ...flow, download_bytes: 222 });
  history.flush();
  assert.equal(writes, 1);
  const exchange = {
    ...makeL7(), url: "https://user:private@example.com/path?secret=1#frag", path: "/path?secret=1#frag",
    error: "private diagnostic", tls_client_random: "private marker",
    request_headers: [{ name: "Authorization", value: "private" }], body: "private", keylog: "private",
  };
  history.put("l7", exchange.id, exchange);
  history.flush();
  assert.equal(writes, 2, "unchanged flow not serialized again");
  const encoded = [...data.values()].join("");
  assert.doesNotMatch(encoded, /private|secret|#frag|request_headers|keylog|client_random/);
  assert.match(encoded, /https:\/\/example\.com\/path/);

  const closed = makeFlow({ id: "finished", state: "closed" });
  history.put("flow", closed.id, closed);
  history.record({ type: "flow_snapshot", seq: 5, timestamp: "2026-11-21T06:00:00Z", flow_snapshot_active_complete: true }, true);
  assert.equal(history.get("flow", flow.id)?.last_seen_only, true);
  assert.equal(matchesFlow(history.get("flow", flow.id)!, { active_only: true }), false);
  assert.equal(history.get("flow", closed.id)?.state, "closed");
  history.record({ type: "flow_remove", seq: 6, timestamp: flow.updated_at, flow_id: flow.id }, false);
  assert.ok(history.get("flow", flow.id), "a scoped removal cannot erase raw observations");
  history.flush();
  const hydrated = new ObserveHistory(storage);
  assert.equal(hydrated.hasUnread("flow"), true);
  assert.equal(hydrated.hasUnread("l7"), true);
  assert.equal(hydrated.get("flow", flow.id)?.download_bytes, 222);
  hydrated.flush();
  assert.equal(hydrated.hasUnread("l7"), true, "reading or flushing flows leaves cold L7 rows untouched");
  assert.equal(hydrated.get("l7", exchange.id)?.path, "/path");
  assert.equal(hydrated.get("l7", exchange.id)?.url, "https://example.com/path");
  const waiting = Promise.withResolvers<void>();
  const store = createObserveStoreCore({
    history: hydrated, batchIntervalMs: 0,
    createStream: () => ({ start() {}, stop() {}, setPaused() {} }),
    requestFn: async <T>() => { await waiting.promise; return { exchanges: [exchange] } as T; },
  });
  store.setLiveWindow("all");
  const first = store.queryL7();
  waiting.resolve();
  await first;
  assert.equal(store.getState().l7Exchanges[0]?.path, exchange.path);
  assert.equal(hydrated.get("l7", exchange.id)?.path, exchange.path);

  const inFlight = store.queryL7();
  const live = { ...exchange, path: "/updated?private=2" };
  store.ingestEvent({ type: "l7", l7: live, seq: 10, timestamp: exchange.started_at });
  await inFlight;
  assert.equal(hydrated.get("l7", exchange.id)?.path, live.path);
  assert.equal(store.getState().l7Exchanges[0]?.path, live.path);
  // Sampling is bounded and shares the serialized flow entry's existing quota.
  const stamp = Date.parse(flow.started_at);
  for (let i = 1; i <= 150; i++) {
    const row = makeFlow({ id: "sampled", updated_at: new Date(stamp + i * 1000).toISOString(),
      state: i === 150 ? "closed" : "active", download_bytes: i * 10 });
    hydrated.put("flow", row.id, row);
  }
  const daySamples = 24 * 60 * 60 / 5;
  for (let i = 0; i <= daySamples; i++) {
    const row = makeFlow({ id: "sampled-day", updated_at: new Date(stamp + i * 5000).toISOString(),
      state: i === daySamples ? "closed" : "active", upload_bytes: i * 100, download_bytes: i * 200 });
    hydrated.put("flow", row.id, row);
  }
  hydrated.flush();
  const refreshed = new ObserveHistory(storage);
  const restored = refreshed.get("flow", "sampled")!;
  assert.ok(refreshed.counterSamples(restored)!.length <= 80);
  assert.deepEqual(flowWindowBytes(restored, refreshed.counterSamples(restored), new Date(stamp + 149_000).toISOString()),
    { upload: 0, download: 10, incomplete: false });
  const originalDay = hydrated.get("flow", "sampled-day")!;
  const restoredDay = refreshed.get("flow", "sampled-day")!;
  const daySamplesBefore = hydrated.counterSamples(originalDay)!;
  const daySamplesAfter = refreshed.counterSamples(restoredDay);
  assert.equal(daySamplesBefore.length > 32 && daySamplesBefore.length <= 65, true);
  assert.deepEqual(daySamplesAfter, daySamplesBefore);
  const since = new Date(stamp + (daySamples - 180) * 5000).toISOString();
  assert.deepEqual(flowWindowBytes(restoredDay, daySamplesAfter, since),
    { upload: 18_000, download: 36_000, incomplete: false });
  refreshed.close();
  assert.doesNotMatch([...data.values()].join(""), /private|secret|#frag|request_headers|keylog|client_random/);
  store.destroy();
  history.close();
  hydrated.clear();
  assert.equal(data.size, 0);
  hydrated.close();
});

test("late flow and topology queries freeze on Pause and keep nanosecond ordering on Resume", async () => {
  const history = new ObserveHistory();
  const early = "2026-11-21T06:00:01.123000001Z", late = "2026-11-21T06:00:01.123999999Z";
  const older = makeFlow({ updated_at: early, download_bytes: 100 });
  const newer = { ...older, updated_at: late, download_bytes: 500 };
  const extra = makeFlow({ id: "next", flow_id: "2" });
  const removed = makeFlow({ id: "removed-during-pause" });
  const exchange = makeL7();
  const top: TopologyResponse = { schema: 1, observed_at: early, generation: 1, window: "all", nodes: [], edges: [] };
  const gate = Promise.withResolvers<void>();
  const store = createObserveStoreCore({
    history, batchIntervalMs: 0, createStream: () => ({ start() {}, stop() {}, setPaused() {} }),
    requestFn: async <T>(path: string) => {
      await gate.promise;
      if (path.endsWith("/l7/query")) return { exchanges: [exchange] } as T;
      return (path.endsWith("/query") ? { generation: 1, observed_at: early, flows: [older, extra, removed] } : top) as T;
    },
  });
  store.setLiveWindow("all");
  store.startStream(["flows", "topology"]);
  const queries = Promise.all([store.queryFlows(), store.fetchTopology(), store.queryL7()]);
  history.receive({ type: "flow_update", flow: newer, timestamp: late, seq: 1 });
  store.ingestEvent({ type: "topology", timestamp: late, seq: 2, topology: { ...top, observed_at: late } });
  store.setPaused(true);
  const frozen = store.getState();
  history.receive({ type: "l7", l7: { ...exchange, path: "/newer" }, seq: 3, timestamp: late });
  gate.resolve();
  await queries;
  assert.deepEqual(store.getState().flows, frozen.flows);
  assert.equal(store.getState().topology, frozen.topology);
  assert.equal(store.getState().l7Exchanges, frozen.l7Exchanges);
  history.receive({ type: "flow_remove", flow_id: removed.id, seq: 4, timestamp: late });
  store.setPaused(false);
  assert.equal(store.getState().l7Exchanges[0]?.path, "/newer");
  for (const [seq, started_at] of [late, early].entries()) {
    history.receive({ type: "l7", l7: { ...exchange, started_at }, seq: 10 + seq, timestamp: started_at });
  }
  assert.equal(store.getState().l7Exchanges[0]?.started_at, late);
  assert.equal(history.get("l7", exchange.id)?.started_at, late);
  assert.equal(history.get("flow", removed.id), undefined);
  assert.deepEqual(store.getState().flows.map(f => f.id).sort(), [older.id, extra.id].sort());
  assert.equal(store.getState().flows.find(f => f.id === older.id)?.download_bytes, 500);
  assert.equal(history.get("flow", older.id)?.download_bytes, 500);
  assert.equal(store.getState().topology?.observed_at, late);
  assert.equal([...history.rows("topology")][0]?.observed_at, late);
  store.destroy();
});

test("resuming Live keeps selected flows evicted from tab history and applies explicit removals", () => {
  const history = new ObserveHistory();
  const store = createObserveStoreCore({
    history, maxFlows: 3, batchIntervalMs: 0,
    createStream: () => ({ start() {}, stop() {}, setPaused() {} }),
    requestFn: async () => { throw new Error("unexpected query"); },
  });
  const timestamp = new Date().toISOString();
  const terminal = makeFlow({ id: "completed", state: "closed", updated_at: timestamp });
  const expired = makeFlow({ id: "expired", updated_at: timestamp });
  const removed = makeFlow({ id: "removed", updated_at: timestamp });
  store.startStream(["flows", "topology"]);
  history.receive({ type: "flow_batch", seq: 1, timestamp, flows: [terminal, expired, removed] });
  store.setSelectedFlowIds([terminal.id, expired.id, removed.id]);
  store.setPaused(true);
  for (let i = 0; i < MAX_FLOWS; i++) {
    const row = makeFlow({ id: `retained-${i}`, state: "closed", updated_at: timestamp });
    history.put("flow", row.id, row);
  }
  assert.equal(history.get("flow", terminal.id), undefined);
  assert.equal(history.get("flow", expired.id), undefined);
  history.receive({ type: "flow_batch", seq: 2, timestamp, removed_flow_ids: [removed.id] });
  history.receive({ type: "flow_snapshot", seq: 3, timestamp, flow_snapshot_active_complete: true });
  assert.equal(store.getState().flows.length, 3);
  store.setPaused(false);
  const state = store.getState();
  assert.deepEqual(state.selectedFlowIds, new Set([terminal.id, expired.id]));
  assert.equal(state.flows.find(flow => flow.id === terminal.id)?.state, "closed");
  assert.equal(state.flows.find(flow => flow.id === expired.id)?.last_seen_only, true);
  assert.equal(state.flows.some(flow => flow.id === removed.id), false);
  store.destroy();
  history.close();
});

test("zero-retention Top K, countries and routes add only unique terminal flows from this tab within the snapshot window", () => {
  const at = "2026-11-21T05:00:05.999999998Z";
  const stats: ObserveStatsResponse = {
    schema: 1, generation: 1, window: "1m", observed_at: at, step_seconds: 5, completed_through: 2,
    summary: { total_flows: 1, active_connections: 1, active_devices: 1, countries: 0, mitm_flows: 0,
      proxy_flows: 1, direct_flows: 0, blocked_flows: 0, upload_bytes: 7, download_bytes: 10,
      proxy_download_bytes: 10, proxy_upload_bytes: 7, direct_upload_bytes: 0, direct_download_bytes: 0,
      upload_rate_bps: 7, download_rate_bps: 10 },
    geo: [], node_locations: [], arcs: [], series: [], global_bytes: { upload_bytes: 20, download_bytes: 30 },
    top_domains: [], top_devices: [], top_outbounds: [], top_nodes: [], top_processes: [],
  };
  const history = new ObserveHistory();
  const a = makeFlow({ id: "active", domain: "active.example" });
  const b = makeFlow({ id: "closed", domain: "tab.example", state: "closed", verdict: "mitm", completion_seq: 2 });
  for (const flow of [a, b, b, { ...a, id: "unknown", last_seen_only: true as const },
    { ...b, id: "late-kernel-close", completion_seq: 3, updated_at: "2026-11-21T04:59:59Z" },
    { ...b, id: "without-boundary", completion_seq: undefined },
    { ...b, id: "future-timestamp", updated_at: "2026-11-21T05:00:05.999999999Z" },
    { ...b, id: "old", started_at: "2026-11-20T05:00:00Z", updated_at: "2026-11-20T05:00:06Z" },
    { ...b, id: "other-device", mac: "02:00:00:00:00:11" }]) history.put("flow", flow.id, flow);
  const project = () => withTabClosedFlows(stats, history, { macs: [b.mac!] }, 5);
  const retaining = { ...stats, completed_through: undefined };
  assert.equal(withTabClosedFlows(retaining, history, {}, 5), retaining);
  const projected = project();
  assert.equal(projected.tab_closed_flows, 1);
  assert.equal(projected.summary.total_flows, 2);
  assert.equal(projected.summary.mitm_flows, 1);
  assert.equal(projected.summary.active_connections, 1);
  assert.equal(projected.summary.download_rate_bps, 10);
  assert.equal(projected.summary.download_bytes, 10 + b.download_bytes);
  assert.deepEqual(projected.top_domains.map(d => [d.key, d.flows, d.download_bytes]), [["tab.example", 1, b.download_bytes]]);
  assert.equal(projected.arcs?.[0]?.verdict, "proxy");
  assert.equal(projected.geo[0]?.country_code, "US");
  assert.equal(projected.series, stats.series);
  assert.equal(projected.global_bytes, stats.global_bytes);
  assert.deepEqual(project(), projected);
  assert.equal(stats.summary.total_flows, 1);
  assert.equal(stats.top_domains.length, 0);
  assert.equal(withTabClosedFlows(stats, history, { expr: "rule(direct)" }, 5), stats);
  assert.equal(withTabClosedFlows(stats, history, { active_only: true }, 5), stats);

  const ashburn = { city: "Ashburn", latitude: 39.04, longitude: -77.49,
    flows: 1, active_flows: 1, upload_bytes: 0, download_bytes: 10 };
  const local = { city: "Shanghai", country_code: "CN", latitude: 31.22, longitude: 121.47 };
  const cityStats: ObserveStatsResponse = {
    ...stats, local_origin: local,
    geo: [{ country_code: "US", country_name: "United States", latitude: 40, longitude: -100,
      proxy_flows: 1, direct_flows: 0, blocked_flows: 0, flows: 1, active_flows: 1,
      upload_bytes: 0, download_bytes: 10, cities: [ashburn] }],
    arcs: [{ direction: "outbound", verdict: "proxy", via_node_id: b.node_id, source_country: "CN",
      source_city: local.city, source_lat: local.latitude, source_lon: local.longitude,
      dest_country: "US", dest_city: ashburn.city, dest_lat: ashburn.latitude, dest_lon: ashburn.longitude,
      flows: 1, active_flows: 1, upload_bytes: 0, download_bytes: 10 }],
  };
  const cityHistory = new ObserveHistory();
  cityHistory.put("flow", b.id, { ...b, dest_geo: {
    country_code: "US", city: " ashburn ", latitude: ashburn.latitude, longitude: ashburn.longitude,
  } });
  const cityProjection = withTabClosedFlows(cityStats, cityHistory, {}, 5);
  assert.equal(cityProjection.geo[0]?.latitude, 40);
  assert.deepEqual(cityProjection.geo[0]?.cities, [{
    ...ashburn, flows: 2, upload_bytes: b.upload_bytes, download_bytes: 10 + b.download_bytes,
  }]);
  assert.deepEqual(cityProjection.arcs, [{
    ...cityStats.arcs![0], flows: 2, upload_bytes: b.upload_bytes, download_bytes: 10 + b.download_bytes,
  }]);
  assert.equal(ashburn.flows, 1);
  cityHistory.put("flow", "namesake", { ...b, id: "namesake", dest_geo: {
    country_code: "US", city: "Ashburn", latitude: 31.71, longitude: -83.65,
  } });
  const namesakeProjection = withTabClosedFlows(cityStats, cityHistory, {}, 5);
  assert.deepEqual(namesakeProjection.geo[0]?.cities?.map(city => city.flows).sort(), [1, 2]);
  assert.deepEqual(namesakeProjection.arcs?.map(arc => arc.flows).sort(), [1, 2]);
  cityHistory.close();

  history.put("flow", "crossing", { ...b, id: "crossing", started_at: "2026-11-20T05:00:00Z" });
  const boundary = project();
  assert.equal(boundary.summary.total_flows, 3);
  assert.equal(boundary.window_bytes_incomplete, true);
  assert.equal(boundary.summary.download_bytes, projected.summary.download_bytes);
  const crossing = { ...b, id: "long-lived", started_at: "2026-11-20T05:00:00Z" };
  const observe = (updated_at: string, download_bytes: number, state: FlowRecord["state"]) =>
    history.put("flow", crossing.id, { ...crossing, updated_at, download_bytes, state });
  observe("2026-11-21T04:58:00Z", 100, "active");
  observe("2026-11-21T04:59:30Z", 450, "active");
  observe("2026-11-21T04:59:55Z", 720, "active");
  observe("2026-11-21T05:00:04Z", 900, "closed");
  const partial = project();
  assert.equal(partial.summary.download_bytes, projected.summary.download_bytes + 450);
  assert.equal(partial.top_domains[0]?.download_bytes, b.download_bytes + 450);
  assert.equal(partial.arcs?.[0]?.download_bytes, b.download_bytes + 450);
  assert.equal(partial.window_bytes_incomplete, true);
  const exact = withTabClosedFlows(stats, history, { since: "2026-11-21T04:59:30Z", until: "2026-11-21T04:59:55Z",
    search: "tab.example" }, 5);
  assert.equal(exact.summary.download_bytes, stats.summary.download_bytes + 270);
  assert.deepEqual(flowWindowBytes(history.get("flow", crossing.id)!, history.counterSamples(history.get("flow", crossing.id)!),
    "2026-11-21T04:59:30.000000010Z", "2026-11-21T04:59:55.000000010Z"),
    { upload: 0, download: 0, incomplete: true }, "an edge a few ns after a counter sample cannot claim the crossing delta");

  // Audit #17 & #18 + Checklist #13 & #14:
  // - close_reason === "error" with empty error text counts as error in both stats and filter.
  // - rule identity matches backend (generation + policy + rule_id, falling back to expression only when rule_id is absent).
  const errHistory = new ObserveHistory();
  const failedWithRule = makeFlow({
    id: "closed-err-rule",
    domain: "fail.example",
    state: "closed",
    completion_seq: 2,
    error: "",
    close_reason: "error",
    rule: { generation: 7, policy: "strict", rule_id: "r42", expression: "domain(fail.example) -> proxy" },
  });
  const nextGenSameRule = makeFlow({
    id: "closed-err-rule-gen8",
    domain: "fail.example",
    state: "closed",
    completion_seq: 3,
    error: "dial tcp timeout",
    rule: { generation: 8, policy: "strict", rule_id: "r42", expression: "domain(fail.example) -> proxy" },
  });
  errHistory.put("flow", failedWithRule.id, failedWithRule);
  errHistory.put("flow", nextGenSameRule.id, nextGenSameRule);
  const statsWithActiveRule: ObserveStatsResponse = {
    ...stats,
    completed_through: 3,
    top_rules: [
      {
        key: "strict:r42",
        label: "domain(fail.example) -> proxy",
        sublabel: "strict",
        flows: 1,
        active_flows: 1,
        upload_bytes: 100,
        download_bytes: 200,
        // Server row shares generation+policy+id without duplicating expression.
        rule: { generation: 7, policy: "strict", id: "r42" },
      },
    ],
  };
  const errProjected = withTabClosedFlows(statsWithActiveRule, errHistory, { macs: [failedWithRule.mac!] }, 5);
  assert.equal(errProjected.summary.total_flows, 3);
  assert.equal(errProjected.summary.error_flows, 2, "both empty-error close_reason=error and text-error flows count");
  assert.equal(errProjected.top_rules?.length, 2, "same rule_id+generation merges (count 2); generation 8 stays separate");
  const gen7Rule = errProjected.top_rules?.find(r => r.rule?.generation === 7);
  const gen8Rule = errProjected.top_rules?.find(r => r.rule?.generation === 8);
  assert.equal(gen7Rule?.flows, 2, "1 active server flow + 1 tab-closed flow for same rule_id merge into count 2");
  assert.equal(gen8Rule?.flows, 1, "different generation stays separate");
  assert.equal(matchesFlow(failedWithRule, { has_error: true }), true, "Errors filter matches close_reason=error with empty error text");
  assert.equal(matchesFlow(failedWithRule, { exclude: { has_error: true } }), false, "Exclude Errors matches close_reason=error");
});

test("buildTopRuleRows attaches exact FlowRuleSelector for policy-only and duplicate-expression rules (Audit #18)", async () => {
  const { buildTopRuleRows } = await import("../src/top-breakdown.tsx");
  const policyOnly = { generation: 3, policy: "fallback" };
  const policyA = { generation: 3, policy: "default", expression: "dip(1.1.1.1) -> proxy" };
  const policyB = { generation: 3, policy: "strict", expression: "dip(1.1.1.1) -> proxy" };
  const rows = buildTopRuleRows([
    { key: "fallback:", label: "fallback", flows: 4, active_flows: 0, upload_bytes: 10, download_bytes: 20, rule: policyOnly },
    { key: "default:dip(1.1.1.1) -> proxy", label: "dip(1.1.1.1) -> proxy", sublabel: "default", flows: 3, active_flows: 0, upload_bytes: 10, download_bytes: 20, rule: policyA },
    { key: "strict:dip(1.1.1.1) -> proxy", label: "dip(1.1.1.1) -> proxy", sublabel: "strict", flows: 2, active_flows: 0, upload_bytes: 10, download_bytes: 20, rule: policyB },
  ]);
  assert.deepEqual(rows[0]?.filterPatch, { rule: policyOnly });
  assert.deepEqual(rows[1]?.filterPatch, { rule: policyA });
  assert.deepEqual(rows[2]?.filterPatch, { rule: policyB });

  const flowDefault = makeFlow({ id: "f-def", rule: { generation: 3, policy: "default", expression: "dip(1.1.1.1) -> proxy" } });
  const flowStrict = makeFlow({ id: "f-str", rule: { generation: 3, policy: "strict", expression: "dip(1.1.1.1) -> proxy" } });
  const flowFallback = makeFlow({ id: "f-fb", rule: { generation: 3, policy: "fallback" } });
  const matchStrict = createFlowMatcher(rows[2]!.filterPatch!);
  assert.equal(matchStrict(flowStrict), true);
  assert.equal(matchStrict(flowDefault), false, "strict policy selector must not match identical expression in default policy");
  const matchFallback = createFlowMatcher(rows[0]!.filterPatch!);
  assert.equal(matchFallback(flowFallback), true, "policy-only selector matches fallback flow");
  assert.equal(matchFallback(flowStrict), false);
});

test("flow_batch events coalesce upserts and removals in store and ObserveHistory, and has_error/has_keylog filters match", () => {
  const history = new ObserveHistory();
  const store = createObserveStoreCore({
    history,
    requestFn: async () => { throw new Error("unused"); },
    batchIntervalMs: 0,
    createStream: () => ({ start() {}, stop() {}, setPaused() {} }),
  });

  const okFlow = makeFlow({ id: "batch-ok", flow_id: "1001", started_at: "2026-11-21T06:00:01Z", updated_at: "2026-11-21T06:00:01Z" });
  const errFlow = makeFlow({
    id: "batch-err",
    flow_id: "1002",
    started_at: "2026-11-21T06:00:02Z",
    updated_at: "2026-11-21T06:00:02Z",
    error: "dial tcp: i/o timeout",
    has_keylog: true,
    dial_ms: 42,
  });

  store.ingestEvent({
    seq: 1,
    type: "flow_batch",
    timestamp: "2026-11-21T06:00:02Z",
    flows: [okFlow, errFlow],
  });
  assert.deepEqual(store.getState().flows.map(f => f.id), ["batch-err", "batch-ok"]);
  assert.ok(history.get("flow", "batch-err"));

  // Removal inside flow_batch drops from both store and history.
  store.ingestEvent({
    seq: 2,
    type: "flow_batch",
    timestamp: "2026-11-21T06:00:03Z",
    flows: [],
    removed_flow_ids: ["batch-ok"],
  });
  assert.deepEqual(store.getState().flows.map(f => f.id), ["batch-err"]);
  assert.equal(history.get("flow", "batch-ok"), undefined);

  // has_error & has_keylog parsing, matching, chips, and negation.
  assert.deepEqual(parseQuickFilterToken("error:true"), { has_error: true });
  assert.deepEqual(parseQuickFilterToken("-error"), { exclude: { has_error: true } });
  assert.deepEqual(parseQuickFilterToken("keylog:true"), { has_keylog: true });
  assert.equal(matchesFlow(errFlow, { has_error: true }), true);
  assert.equal(matchesFlow(okFlow, { has_error: true }), false);
  assert.equal(matchesFlow(errFlow, { has_keylog: true }), true);
  assert.equal(matchesFlow(okFlow, { has_keylog: true }), false);
  assert.equal(matchesFlow(errFlow, { exclude: { has_error: true } }), false);
  const errChips = filterToChips({ has_error: true });
  assert.equal(errChips[0]?.label, "error:only");
  assert.deepEqual(toggleFilterChipNegation({ has_error: true }, errChips[0]!), { exclude: { has_error: true } });

  // QuotaExceededError during ObserveHistory.flush rolls back byte accounting so subsequent flows still persist.
  let throwOnce = true;
  const backing = new Map<string, string>();
  const flakyStorage: Storage = {
    get length() { return backing.size; },
    clear() { backing.clear(); },
    getItem(k) { return backing.get(k) ?? null; },
    key(i) { return [...backing.keys()][i] ?? null; },
    removeItem(k) { backing.delete(k); },
    setItem(k, v) {
      if (throwOnce && k.endsWith("/quota-fail")) {
        throwOnce = false;
        throw new Error("QuotaExceededError");
      }
      backing.set(k, v);
    },
  };
  const quotaHist = new ObserveHistory(flakyStorage);
  quotaHist.put("flow", "quota-fail", makeFlow({ id: "quota-fail", flow_id: "2001" }));
  quotaHist.put("flow", "quota-ok", makeFlow({ id: "quota-ok", flow_id: "2002" }));
  quotaHist.flush();
  assert.equal(backing.has("dae.observe.v1/flow/quota-fail"), false);
  assert.equal(backing.has("dae.observe.v1/flow/quota-ok"), true);
  // Retrying later after quota clears does not suffer leaked total bytes.
  quotaHist.put("flow", "quota-after", makeFlow({ id: "quota-after", flow_id: "2003" }));
  quotaHist.flush();
  assert.equal(backing.has("dae.observe.v1/flow/quota-after"), true);
  quotaHist.close();

  store.destroy();
  history.close();
});

test("Phase D direction/interface/bridge filters and inbound closed-flow stats", () => {
  const inboundFlow = makeFlow({
    id: "in-1",
    flow_id: "3001",
    direction: "inbound",
    origin: "wan",
    ingress_interface: "pppoe-wan",
    bridge_port: "wlan0",
    bridge_vlan: 20,
    egress_interface: "br-lan",
    nat_dest_ip: "192.168.1.50",
    nat_dest_port: 8443,
    source_ip: "203.0.113.10",
    dest_ip: "192.168.1.50",
    mac: undefined,
    hostname: "nas",
    verdict: "direct",
    outbound: "direct",
    node_id: undefined,
    node_name: undefined,
    dest_geo: { country_code: "US", country_name: "United States", city: "Ashburn", latitude: 39.04, longitude: -77.49 },
    upload_bytes: 1200,
    download_bytes: 3400,
    state: "closed",
    completion_seq: 1,
    started_at: "2026-10-09T00:00:10Z",
    updated_at: "2026-10-09T00:00:20Z",
  });
  const outboundFlow = makeFlow({
    id: "out-1",
    flow_id: "3002",
    direction: "outbound",
    ingress_interface: "br-lan",
    bridge_port: "lan1",
    egress_interface: "eth0",
  });

  assert.deepEqual(parseQuickFilterToken("direction:inbound"), { directions: ["inbound"] });
  assert.deepEqual(parseQuickFilterToken("-inbound"), { exclude: { directions: ["inbound"] } });
  assert.deepEqual(parseQuickFilterToken("in:pppoe-wan"), { ingress_interfaces: ["pppoe-wan"] });
  assert.deepEqual(parseQuickFilterToken("bridge_port:wlan0"), { bridge_ports: ["wlan0"] });
  assert.deepEqual(parseQuickFilterToken("egress:br-lan"), { egress_interfaces: ["br-lan"] });

  assert.equal(matchesFlow(inboundFlow, { directions: ["inbound"] }), true);
  assert.equal(matchesFlow(outboundFlow, { directions: ["inbound"] }), false);
  assert.equal(matchesFlow(inboundFlow, parseQuickFilterToken("inbound")), true);
  assert.equal(matchesFlow(outboundFlow, parseQuickFilterToken("inbound")), false);
  const legacyInboundFlow = { ...inboundFlow, direction: undefined };
  assert.equal(matchesFlow(legacyInboundFlow, { search: "inbound", directions: ["inbound"] }), true);
  assert.equal(matchesFlow(legacyInboundFlow, parseQuickFilterToken("-inbound")), false);
  assert.equal(matchesFlow({ ...outboundFlow, direction: undefined }, { search: "outbound" }), true);
  assert.equal(matchesFlow(inboundFlow, { ingress_interfaces: ["pppoe-wan"], bridge_ports: ["wlan0"], egress_interfaces: ["br-lan"] }), true);
  assert.equal(matchesFlow(inboundFlow, { exclude: { bridge_ports: ["wlan0"] } }), false);
  assert.equal(matchesFlow(inboundFlow, { device_ids: [inboundFlow.dest_ip] }), true);
  assert.equal(matchesFlow(inboundFlow, { device_ids: [inboundFlow.source_ip] }), false);
  assert.equal(matchesFlow(inboundFlow, { exclude: { device_ids: [inboundFlow.dest_ip] } }), false);
  assert.equal(matchesFlow(inboundFlow, { source_ips: [inboundFlow.source_ip] }), true);
  const mac = "02:00:00:00:00:50";
  const forwarded = { ...inboundFlow, mac };
  const local = { ...inboundFlow, id: "wan-local", dest_ip: "192.168.1.1", nat_dest_ip: undefined, nat_dest_port: undefined, egress_interface: undefined };
  assert.equal(matchesFlow(local, { device_ids: [local.source_ip, local.dest_ip] }), false);
  const devices = extractObservedDevices([forwarded, local]);
  assert.deepEqual(devices.map(({ label, ips }) => ({ label, ips })), [{ label: "nas", ips: [forwarded.dest_ip] }]);

  const dirChips = filterToChips({ directions: ["inbound"], ingress_interfaces: ["pppoe-wan"], bridge_ports: ["wlan0"], egress_interfaces: ["br-lan"] });
  assert.deepEqual(dirChips.map(c => c.label), ["direction:inbound", "in:pppoe-wan", "bridge_port:wlan0", "egress:br-lan"]);
  assert.deepEqual(toggleFilterChipNegation({ directions: ["inbound"] }, dirChips[0]!), { exclude: { directions: ["inbound"] } });

  // withTabClosedFlows accumulates inbound totals accurately.
  const hist = new ObserveHistory();
  hist.put("flow", legacyInboundFlow.id, legacyInboundFlow);
  const baseStats: ObserveStatsResponse = {
    schema: 1,
    generation: 1,
    observed_at: "2026-10-09T00:00:30Z",
    window: "15m",
    step_seconds: 5,
    completed_through: 5,
    summary: {
      total_flows: 0,
      active_connections: 0,
      active_devices: 0,
      countries: 0,
      proxy_flows: 0,
      direct_flows: 0,
      blocked_flows: 0,
      mitm_flows: 0,
      upload_bytes: 0,
      download_bytes: 0,
      proxy_upload_bytes: 0,
      proxy_download_bytes: 0,
      direct_upload_bytes: 0,
      direct_download_bytes: 0,
      upload_rate_bps: 0,
      download_rate_bps: 0,
    },
    series: [],
    top_devices: [],
    top_domains: [],
    top_nodes: [],
    top_outbounds: [],
    top_processes: [],
    top_rules: [],
    geo: [],
    arcs: [{ direction: "outbound", source_country: "CN", source_lat: 30, source_lon: 100,
      dest_country: "US", dest_lat: 40, dest_lon: -100, verdict: "direct", flows: 1, active_flows: 1, upload_bytes: 100, download_bytes: 200 }],
    local_origin: { country_code: "CN", country_name: "China", latitude: 30, longitude: 100 },
    node_locations: [],
  };
  const merged = withTabClosedFlows(baseStats, hist, {}, 5);
  assert.equal(merged.summary.inbound_flows, 1);
  assert.equal(merged.summary.inbound_upload_bytes, 1200);
  assert.equal(merged.summary.inbound_download_bytes, 3400);
  assert.deepEqual(merged.top_devices.map(device => device.key), [inboundFlow.dest_ip]);
  assert.deepEqual(merged.arcs?.map(arc => [arc.direction, arc.source_country, arc.dest_country, arc.download_bytes]), [
    ["inbound", "US", "CN", 3400], ["outbound", "CN", "US", 200],
  ]);
  assert.equal(merged.arcs?.[0]?.source_city, "Ashburn");
  assert.equal(merged.arcs?.[0]?.source_lon, -77.49);
  assert.equal(merged.geo[0]?.cities?.[0]?.city, "Ashburn");
  hist.close();
});

test("Device picker keeps separate MAC predicates when editing the IP selection", () => {
  const pin = {
    macs: ["02:00:00:00:00:aa"],
    device_ids: ["192.168.1.10"],
    exclude: { macs: ["02:00:00:00:00:bb"] },
  };
  const keys = selectedDeviceKeysFromFilter(pin);
  assert.deepEqual([...keys], ["ip:192.168.1.10"]);
  keys.add("ip:192.168.1.11");
  const edited = applyDeviceSelectionToFilter(pin, keys);
  assert.deepEqual(edited, { ...pin, device_ids: ["192.168.1.10", "192.168.1.11"] });
  assert.equal(matchesFlow(makeFlow({ mac: "02:00:00:00:00:cc", source_ip: "192.168.1.10" }), edited), false);
  assert.equal(matchesFlow(makeFlow({ mac: pin.macs[0], source_ip: "192.168.1.11" }), edited), true);
  assert.deepEqual([...excludedDeviceKeysFromFilter(edited)], []);
  assert.deepEqual(
    toggleDeviceExclusionInFilter(edited, "mac:02:00:00:00:00:bb").exclude,
    { macs: pin.exclude.macs, device_ids: ["02:00:00:00:00:bb"] },
  );
});
