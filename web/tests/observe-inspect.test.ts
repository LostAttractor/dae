import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { build, type Plugin } from "esbuild";
import { createDNSCorrelation } from "../src/observe/dns-correlation.ts";
import type { DNSQueryRecord, FlowRecord, L7BodyPayload, L7Exchange, L7Filter, L7Header, L7Timings } from "../src/observe/types.ts";

interface JsonToken {
  type: "key" | "string" | "number" | "boolean" | "null" | "punctuation" | "whitespace";
  value: string;
}

interface HexLine {
  offset: string;
  hexLeft: string;
  hexRight: string;
  ascii: string;
}

interface PayloadViewerModule {
  tryPrettyPrintJson(raw: string, maxLength?: number): { ok: true; formatted: string } | { ok: false };
  tokenizeJson(input: string): JsonToken[];
  isJsonContentType(contentType?: string): boolean;
  isBinaryContentType(contentType?: string): boolean;
  isUntrustedMarkupOrMedia(contentType?: string): boolean;
  decodePayloadBytes(payload: Pick<L7BodyPayload, "encoding" | "data">): Uint8Array;
  decodePayloadText(payload: Pick<L7BodyPayload, "encoding" | "data">): string;
  formatHexRows(data: Uint8Array, startRow: number, endRow: number, maxBytes?: number): HexLine[];
  formatHexDumpText(data: Uint8Array, maxBytes?: number): string;
}

interface InspectViewModule {
  classifyStatus(
    status: number,
    outcome?: L7Exchange["outcome"],
  ): { label: string; variant: string; warningText: boolean; statusClass: string };
  formatProtocolLabel(exchange: Pick<L7Exchange, "protocol" | "kind" | "alpn">): string;
  statusRangeForClass(statusClass: "all" | "2xx" | "3xx" | "4xx" | "5xx"): {
    status_min?: number;
    status_max?: number;
  };
  statusClassFromFilter(filter: L7Filter): "all" | "2xx" | "3xx" | "4xx" | "5xx";
  matchesL7Exchange(exchange: L7Exchange, filter: L7Filter): boolean;
  describeHeaderSecurity(header: L7Header): {
    redacted: boolean;
    sensitiveName: boolean;
    lengthHint: string | null;
  };
  parseHostsInput(raw: string): string[];
  parsePortsInput(raw: string): { ports: number[]; error?: string };
  computeTimingSegments(
    timings: L7Timings,
    totalMs: number,
  ): Array<{
    key: keyof L7Timings;
    label: string;
    ms: number;
    offsetPct: number;
    widthPct: number;
    fillClass: string;
  }>;
}

const BROWSER_STUB_PATTERN =
  /^(?:react(?:\/.*)?|@cloudflare\/kumo(?:\/.*)?|@phosphor-icons\/react|\.\.\/(?:api|notice|trace|use-request)\.(?:ts|tsx)|\.\/store\.(?:ts|tsx))$/;

const stubBrowserImports: Plugin = {
  name: "stub-browser-imports",
  setup(buildApi) {
    buildApi.onResolve({ filter: BROWSER_STUB_PATTERN }, args => ({
      path: args.path,
      namespace: "stub",
    }));
    buildApi.onLoad({ filter: /.*/, namespace: "stub" }, () => ({
      contents: "module.exports = new Proxy({}, { get: () => () => null });",
      loader: "js",
    }));
  },
};

async function loadObserveModule<T>(relativePath: string): Promise<T> {
  const entry = fileURLToPath(new URL(relativePath, import.meta.url));
  const { outputFiles } = await build({
    entryPoints: [entry],
    bundle: true,
    format: "cjs",
    target: "es2022",
    jsx: "automatic",
    write: false,
    plugins: [stubBrowserImports],
  });
  const module = { exports: {} as T };
  const evaluate = new Function("module", "exports", outputFiles[0]!.text) as (
    mod: { exports: T },
    exp: T,
  ) => void;
  evaluate(module, module.exports);
  return module.exports;
}

const payloadMod = await loadObserveModule<PayloadViewerModule>("../src/observe/payload-viewer.tsx");
const inspectMod = await loadObserveModule<InspectViewModule>("../src/observe/inspect-helpers.ts");

function makeExchange(overrides: Partial<L7Exchange> = {}): L7Exchange {
  return {
    id: "ex-1",
    flow_id: "42",
    started_at: "2026-11-21T06:00:00.123Z",
    duration_ms: 48.5,
    scheme: "https",
    protocol: "HTTP/2.0",
    kind: "http",
    alpn: "h2",
    sni: "api.example.com",
    method: "GET",
    url: "https://api.example.com/v1/items?limit=10",
    host: "api.example.com",
    path: "/v1/items?limit=10",
    status: 200,
    outcome: "ok",
    content_type: "application/json; charset=utf-8",
    request_bytes: 512,
    response_bytes: 2048,
    upstream: {
      outbound: "proxy",
      dialer: "hk-edge-1",
      target: "93.184.216.34:443",
    },
    ...overrides,
  };
}

test("JSON pretty-printer & tokenizer handle nested structures, escapes, numbers, booleans, and null losslessly", () => {
  const raw = JSON.stringify({
    name: 'quoted "value" \\ slash \u003cscript\u003e',
    count: -42,
    ratio: 3.14e-5,
    active: true,
    disabled: false,
    empty: null,
    nested: [{ ok: true }],
  });

  const pretty = payloadMod.tryPrettyPrintJson(raw);
  assert.equal(pretty.ok, true);
  if (!pretty.ok) return;

  const tokens = payloadMod.tokenizeJson(pretty.formatted);
  assert.equal(tokens.map(t => t.value).join(""), pretty.formatted);

  const keys = tokens.filter(t => t.type === "key").map(t => t.value);
  assert.deepEqual(keys, ['"name"', '"count"', '"ratio"', '"active"', '"disabled"', '"empty"', '"nested"', '"ok"']);

  const strings = tokens.filter(t => t.type === "string").map(t => t.value);
  assert.equal(strings.length, 1);
  assert.ok(strings[0]!.includes('\\"value\\"'));
  assert.ok(strings[0]!.includes("\\\\"));

  const numbers = tokens.filter(t => t.type === "number").map(t => t.value);
  assert.deepEqual(numbers, ["-42", "0.0000314"]);

  const booleans = tokens.filter(t => t.type === "boolean").map(t => t.value);
  assert.deepEqual(booleans, ["true", "false", "true"]);

  const nulls = tokens.filter(t => t.type === "null").map(t => t.value);
  assert.deepEqual(nulls, ["null"]);
});

test("JSON pretty-printer rejects invalid JSON, non-JSON text, and oversized payloads safely", () => {
  assert.equal(payloadMod.tryPrettyPrintJson("").ok, false);
  assert.equal(payloadMod.tryPrettyPrintJson("   ").ok, false);
  assert.equal(payloadMod.tryPrettyPrintJson("<html><body>hi</body></html>").ok, false);
  assert.equal(payloadMod.tryPrettyPrintJson("{broken: true}").ok, false);
  assert.equal(payloadMod.tryPrettyPrintJson('{"a": 1}', 4).ok, false);

  const primitive = payloadMod.tryPrettyPrintJson("true");
  assert.equal(primitive.ok, true);
  if (primitive.ok) assert.equal(primitive.formatted, "true");

  const sciTokens = payloadMod.tokenizeJson('{"n": -1.5e+10, "s": "unterminated');
  assert.equal(sciTokens.map(t => t.value).join(""), '{"n": -1.5e+10, "s": "unterminated');
  assert.equal(sciTokens.find(t => t.type === "number")?.value, "-1.5e+10");
});

test("16-byte Hex + ASCII formatter aligns offsets, halves, printable ASCII boundaries, and truncation", () => {
  const sample = new Uint8Array([
    0x00, 0x1f, 0x20, 0x41, 0x42, 0x43, 0x7e, 0x7f,
    0x80, 0xff, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35,
    0x68, 0x69, 0x0a, 0x21,
  ]);
  const dump = payloadMod.formatHexRows(sample, 0, 2);
  assert.equal(dump.length, 2);
  assert.equal(dump[0]!.offset, "00000000");
  assert.equal(dump[0]!.hexLeft, "00 1f 20 41 42 43 7e 7f");
  assert.equal(dump[0]!.hexRight, "80 ff 30 31 32 33 34 35");
  assert.equal(dump[0]!.ascii, ".. ABC~...012345");
  assert.equal(dump[1]!.offset, "00000010");
  assert.equal(dump[1]!.hexLeft.length, 23);
  assert.equal(dump[1]!.hexLeft.trimEnd(), "68 69 0a 21");
  assert.equal(dump[1]!.hexRight, " ".repeat(23));
  assert.equal(dump[1]!.ascii, "hi.!");
  assert.deepEqual(payloadMod.formatHexRows(sample, 0, 2, 16), [dump[0]]);
  assert.deepEqual(payloadMod.formatHexRows(sample, 1, 2), [dump[1]]);
  const large = new Uint8Array(4 << 20);
  assert.deepEqual(payloadMod.formatHexRows(large, 262141, 262144).map(line => line.offset),
    ["003fffd0", "003fffe0", "003ffff0"]);

  const textDump = payloadMod.formatHexDumpText(sample, 16);
  assert.ok(textDump.includes("00000000  00 1f 20 41 42 43 7e 7f  80 ff 30 31 32 33 34 35  |.. ABC~...012345|"));
  assert.ok(textDump.includes("truncated at 16 of 20 bytes"));
  const fullDump = payloadMod.formatHexDumpText(sample, 0);
  assert.ok(fullDump.endsWith(" |hi.!|"));
  assert.ok(!fullDump.includes("truncated"));

  const b64 = { encoding: "base64" as const, data: "SGVsbG8h" };
  assert.equal(payloadMod.decodePayloadText(b64), "Hello!");
  assert.deepEqual([...payloadMod.decodePayloadBytes(b64)], [0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21]);
});

test("Content-type classifiers flag JSON, binary, and untrusted HTML/SVG/image types", () => {
  assert.equal(payloadMod.isJsonContentType("application/json; charset=utf-8"), true);
  assert.equal(payloadMod.isJsonContentType("application/problem+json"), true);
  assert.equal(payloadMod.isJsonContentType("text/plain"), false);

  assert.equal(payloadMod.isBinaryContentType("application/octet-stream"), true);
  assert.equal(payloadMod.isBinaryContentType("application/grpc+proto"), true);
  assert.equal(payloadMod.isBinaryContentType("image/png"), true);
  assert.equal(payloadMod.isBinaryContentType("image/svg+xml"), false);

  assert.equal(payloadMod.isUntrustedMarkupOrMedia("text/html; charset=utf-8"), true);
  assert.equal(payloadMod.isUntrustedMarkupOrMedia("image/svg+xml"), true);
  assert.equal(payloadMod.isUntrustedMarkupOrMedia("image/webp"), true);
  assert.equal(payloadMod.isUntrustedMarkupOrMedia("application/json"), false);
});

test("Sensitive header security descriptor identifies redacted headers and original byte-length hints", () => {
  const redactedAuth: L7Header = {
    name: "Authorization",
    value: "[redacted]",
    redacted: true,
    length: 78,
  };
  assert.deepEqual(inspectMod.describeHeaderSecurity(redactedAuth), {
    redacted: true,
    sensitiveName: true,
    lengthHint: "78 bytes",
  });

  const singleByteCookie: L7Header = {
    name: "Set-Cookie",
    value: "",
    redacted: true,
    length: 1,
  };
  assert.deepEqual(inspectMod.describeHeaderSecurity(singleByteCookie), {
    redacted: true,
    sensitiveName: true,
    lengthHint: "1 byte",
  });

  const unredactedCookie: L7Header = {
    name: "cookie",
    value: "sid=abc",
    redacted: false,
  };
  assert.deepEqual(inspectMod.describeHeaderSecurity(unredactedCookie), {
    redacted: false,
    sensitiveName: true,
    lengthHint: null,
  });

  for (const name of [
    "X-Session-Token",
    "Sec-WebSocket-Key",
    "Api-Key",
    "APIKey",
    "X-Amz-Security-Token",
    "X-Goog-Api-Key",
    "Private-Token", "x-DeViCe-ToKeN", "X-Client-Secret", "Credential", "X-Vendor-Credential",
    "X-Ms-Copy-Source-Authorization", "X-Ms-Authorization-Auxiliary", "X-Ms-Encryption-Key", "DPoP",
    "X-Forwarded-Authorization",
  ]) {
    assert.equal(
      inspectMod.describeHeaderSecurity({ name, value: "tok", redacted: false }).sensitiveName,
      true,
      `${name} should be flagged sensitive`,
    );
  }

  for (const name of ["X-Ms-Request-Id", "X-Retoken", "X-Secret-Count"]) {
    assert.equal(inspectMod.describeHeaderSecurity({ name, value: "ok" }).sensitiveName, false);
  }
  const normalHeader: L7Header = {
    name: "Content-Type",
    value: "application/json",
  };
  assert.deepEqual(inspectMod.describeHeaderSecurity(normalHeader), {
    redacted: false,
    sensitiveName: false,
    lengthHint: null,
  });
});

test("L7 exchange filtering matches method, status class, protocol, host, mutation, flow_id, and search", () => {
  const h2Ok = makeExchange();
  const wsUpgraded = makeExchange({
    id: "ex-ws",
    flow_id: "99",
    method: "GET",
    protocol: "HTTP/1.1",
    kind: "websocket",
    alpn: "http/1.1",
    sni: "ws.chat.internal",
    host: "ws.chat.internal",
    path: "/stream",
    url: "wss://ws.chat.internal/stream",
    status: 101,
    outcome: "upgraded",
  });
  const grpcMutated = makeExchange({
    id: "ex-grpc",
    flow_id: "100",
    method: "POST",
    protocol: "HTTP/2.0",
    kind: "grpc",
    host: "rpc.example.com",
    path: "/pkg.Service/Call",
    url: "https://rpc.example.com/pkg.Service/Call",
    status: 503,
    plugin_mutated: true,
    upstream: { outbound: "direct" },
  });

  assert.equal(inspectMod.formatProtocolLabel(h2Ok), "H2");
  assert.equal(inspectMod.formatProtocolLabel(wsUpgraded), "WS");
  assert.equal(inspectMod.formatProtocolLabel(grpcMutated), "gRPC");
  assert.equal(inspectMod.formatProtocolLabel(makeExchange({ protocol: "HTTP/3.0", alpn: "h3" })), "H3");
  assert.equal(inspectMod.formatProtocolLabel(makeExchange({ protocol: "HTTP/1.1", alpn: "http/1.1" })), "HTTP/1.1");

  assert.equal(inspectMod.matchesL7Exchange(grpcMutated, { methods: ["POST"] }), true);
  assert.equal(inspectMod.matchesL7Exchange(h2Ok, { methods: ["POST"] }), false);

  const s2xx = inspectMod.statusRangeForClass("2xx");
  assert.equal(inspectMod.statusClassFromFilter(s2xx), "2xx");
  assert.equal(inspectMod.matchesL7Exchange(h2Ok, s2xx), true);
  assert.equal(inspectMod.matchesL7Exchange(grpcMutated, s2xx), false);
  assert.equal(inspectMod.matchesL7Exchange(grpcMutated, inspectMod.statusRangeForClass("5xx")), true);

  assert.equal(inspectMod.matchesL7Exchange(h2Ok, { protocols: ["h2"] }), true);
  assert.equal(inspectMod.matchesL7Exchange(wsUpgraded, { protocols: ["websocket"] }), true);
  assert.equal(inspectMod.matchesL7Exchange(grpcMutated, { protocols: ["grpc"] }), true);
  assert.equal(inspectMod.matchesL7Exchange(grpcMutated, { protocols: ["h2"] }), true);

  assert.equal(inspectMod.matchesL7Exchange(grpcMutated, { mutated_only: true }), true);
  assert.equal(inspectMod.matchesL7Exchange(h2Ok, { mutated_only: true }), false);
  assert.equal(inspectMod.matchesL7Exchange(makeExchange({ local_response: true }), { mutated_only: true }), false);

  assert.equal(inspectMod.matchesL7Exchange(h2Ok, { hosts: ["*.example.com"] }), true);
  assert.equal(inspectMod.matchesL7Exchange(wsUpgraded, { hosts: ["*.example.com"] }), false);
  assert.equal(inspectMod.matchesL7Exchange(grpcMutated, { hosts: ["full:RPC.Example.COM."] }), true);
  assert.equal(inspectMod.matchesL7Exchange(grpcMutated, { hosts: ["full:example.com"] }), false);
  assert.equal(inspectMod.matchesL7Exchange(grpcMutated, { hosts: ["keyword:rpc"] }), true);
  assert.equal(inspectMod.matchesL7Exchange(grpcMutated, { hosts: ["ample.com"] }), false);
  assert.equal(inspectMod.matchesL7Exchange(makeExchange({ upstream: { outbound: "fallback", original_outbound: "home" } }), { outbounds: ["home"] }), true);
  assert.equal(inspectMod.matchesL7Exchange(wsUpgraded, { flow_id: "99" }), true);
  assert.equal(inspectMod.matchesL7Exchange(wsUpgraded, { flow_id: "42" }), false);
  assert.equal(inspectMod.matchesL7Exchange(grpcMutated, { search: "pkg.service" }), true);
  assert.equal(inspectMod.matchesL7Exchange(h2Ok, { search: "nonexistent" }), false);

  assert.equal(inspectMod.classifyStatus(204).variant, "success");
  assert.equal(inspectMod.classifyStatus(302).variant, "info");
  assert.equal(inspectMod.classifyStatus(404).variant, "warning");
  assert.equal(inspectMod.classifyStatus(404).warningText, true);
  assert.equal(inspectMod.classifyStatus(502).variant, "error");
  assert.equal(inspectMod.classifyStatus(0, "aborted").label, "ABORT");
  assert.deepEqual(inspectMod.classifyStatus(200, "aborted"),
    { label: "200 ABORT", variant: "error", warningText: false, statusClass: "2xx" });
  assert.deepEqual(inspectMod.classifyStatus(200, "error"),
    { label: "200 ERR", variant: "error", warningText: false, statusClass: "2xx" });
});

test("Inspect config parsers and timing waterfall handle edge cases cleanly", () => {
  assert.deepEqual(inspectMod.parseHostsInput("api.example.com, *.internal.lan\nAPI.EXAMPLE.COM "), [
    "api.example.com",
    "*.internal.lan",
  ]);

  assert.deepEqual(inspectMod.parsePortsInput("80, 443 8443, 443"), { ports: [80, 443, 8443] });
  assert.deepEqual(inspectMod.parsePortsInput("   "), { ports: [] });
  assert.ok(inspectMod.parsePortsInput("0").error);
  assert.ok(inspectMod.parsePortsInput("70000").error);
  assert.ok(inspectMod.parsePortsInput("https").error);

  const segments = inspectMod.computeTimingSegments(
    { tls_ms: 10, plugin_req_ms: 5, dial_ms: 15, ttfb_ms: 40, transfer_ms: 30 },
    100,
  );
  assert.equal(segments.length, 5);
  assert.equal(segments[0]!.key, "tls_ms");
  assert.equal(segments[0]!.offsetPct, 0);
  assert.equal(segments[0]!.widthPct, 10);
  assert.equal(segments[4]!.key, "transfer_ms");
  assert.equal(segments[4]!.offsetPct, 70);
  assert.equal(segments[4]!.widthPct, 30);
});

test("DNS context combines validated tab answers and server matches for this client at flow open", () => {
  const flow = { source_ip: "192.0.2.10", dest_ip: "198.51.100.1", mac: "02:00:00:00:00:10",
    domain: "APP.example.", sni: "tls.example", started_at: "2026-01-01T00:00:02.000000200Z" };
  const correlate = createDNSCorrelation(flow);
  const query: DNSQueryRecord = { id: "dns-1", qtype: "A", qname: "app.example", rcode: "NOERROR",
    duration_ms: 1, protocol: "udp", client_ip: "::ffff:192.0.2.10", timestamp: "2026-01-01T00:00:00.500Z",
    answer_ips: [flow.dest_ip, "203.0.113.9"], correlation_ttls: { [flow.dest_ip]: 2 } };
  assert.equal(correlate.matches(query), true);
  for (const patch of [
    { correlation_ttls: undefined }, { correlation_ttls: { "203.0.113.9": 10 } }, { correlation_ttls: { [flow.dest_ip]: 0 } },
    { rcode: "SERVFAIL" }, { error: "truncated reply" }, { client_ip: "192.0.2.11" },
    { client_mac: "02:00:00:00:00:11" }, { timestamp: "2026-01-01T00:00:01.999000201Z" },
    { timestamp: "2025-12-31T23:59:59.999000200Z" },
  ]) assert.equal(correlate.matches({ ...query, ...patch }), false, JSON.stringify(patch));
  assert.equal(correlate.matches({ ...query, client_ip: "192.0.2.11", client_mac: "02-00-00-00-00-10" }), true);
  assert.equal(correlate.matches({ ...query, timestamp: "2026-01-01T00:00:01.999000200Z" }), true);
  const byName = { ...query, id: "dns-2", qname: "tls.example.", timestamp: "2026-01-01T00:00:01Z" };
  const byIP = { ...query, id: "dns-3", qname: "shared.example", timestamp: "2026-01-01T00:00:01.5Z" };
  const server = { ...query, correlation_ttls: undefined, upstream: "from-server" };
  const merged = correlate.merge([server], [query, byIP, byName, { ...query, id: "invalid", answer_ips: [], correlation_ttls: undefined }]);
  assert.deepEqual(merged.map(q => q.id), ["dns-2", "dns-1", "dns-3"]);
  assert.strictEqual(merged[1], server);
});

test("client flow CSV protects text while keeping numeric values and CSV quoting", async () => {
  const { formatClientFlowsCsv } = await loadObserveModule<{
    formatClientFlowsCsv(flows: readonly FlowRecord[]): string;
  }>("../src/observe/export-helpers.ts");
  const exported = formatClientFlowsCsv([{
    id: "flow-17", flow_id: "17", state: "active", verdict: "proxy", datapath: "userspace", protocol: "tcp",
    started_at: "2026-11-21T05:00:00Z", updated_at: "2026-11-21T05:00:00Z", ip_version: 4,
    source_ip: "192.0.2.1", source_port: 10001, dest_ip: "192.0.2.2", dest_port: 443,
    hostname: "  +router", node_name: "＠edge", duration_ms: -3, dial_ms: -1.25, upload_bytes: 0, download_bytes: 0,
    error: 'unexpected response, "host" missing',
  }]);
  assert.ok(exported.includes(",\'  +router,"));
  assert.ok(exported.includes(",\'＠edge,0,0,-3,-1.25,"));
  assert.ok(exported.endsWith(',"unexpected response, ""host"" missing"\n'));
});

test("buildCurlCommand and buildRawHttpRequest format headers, bodies, and shell quotes safely", async () => {
  const exportMod = await loadObserveModule<{
    buildCurlCommand: (ex: L7Exchange, headers?: readonly L7Header[], body?: L7BodyPayload) => string;
    buildRawHttpRequest: (ex: L7Exchange, headers?: readonly L7Header[], body?: L7BodyPayload) => string;
  }>("../src/observe/export-helpers.ts");

  const ex = makeExchange({
    method: "POST",
    host: "api.example.com",
    path: "/v1/items?q=a'b",
    url: "https://api.example.com/v1/items?q=a'b",
    protocol: "HTTP/2.0",
  });
  const headers: L7Header[] = [
    { name: ":method", value: "POST" },
    { name: "Host", value: "api.example.com" },
    { name: "Content-Type", value: "application/json" },
    { name: "Content-Length", value: "13" },
  ];
  const body: L7BodyPayload = {
    encoding: "utf8",
    data: '{"ok":true}',
    raw_bytes: 11,
    captured_bytes: 11,
  };

  const curl = exportMod.buildCurlCommand(ex, headers, body);
  assert.ok(curl.includes("--globoff"), "curl treats bracketed query values as one literal URL");
  assert.ok(curl.includes("--path-as-is"), "curl preserves dot segments in the target");
  assert.ok(curl.includes("-X \\\n  'POST'"), "shell-quotes POST method");
  assert.ok(curl.includes("'Content-Type: application/json'"), "includes standard headers");
  assert.ok(!curl.includes(":method"), "omits HTTP/2 pseudo-headers");
  assert.ok(!curl.includes("Content-Length"), "omits Content-Length");
  assert.ok(curl.includes("--data-binary"), "reads the request body from stdin");
  assert.ok(curl.endsWith("-- \\\n  'https://api.example.com/v1/items?q=a'\\''b'"), "places escaped URL after --");

  const raw = exportMod.buildRawHttpRequest(ex, headers, body);
  assert.ok(raw.startsWith("POST /v1/items?q=a'b HTTP/1.1\r\n"), "HTTP/2 source emits valid HTTP/1.1 request line");
  assert.ok(raw.includes("Host: api.example.com\r\n"));
  assert.ok(raw.includes("Content-Type: application/json\r\n"));
  assert.ok(raw.includes("Content-Length: 11\r\n"), "recomputes exact UTF-8 Content-Length instead of stale 13");
  assert.ok(!raw.includes("Content-Length: 13"), "drops stale Content-Length");
  assert.ok(raw.endsWith('\r\n\r\n{"ok":true}'));

  // Checklist #9: gzip JSON decompressed body strips Content-Encoding & Transfer-Encoding and updates Content-Length.
  const gzipHeaders: L7Header[] = [
    { name: ":authority", value: "gzip.example.com" },
    { name: ":path", value: "/v2/submit" },
    { name: "Content-Type", value: "application/json; charset=utf-8" },
    { name: "Content-Encoding", value: "gzip" },
    { name: "Transfer-Encoding", value: "chunked" },
    { name: "Content-Length", value: "99" },
  ];
  const gzipUtf8Body: L7BodyPayload = {
    encoding: "utf8",
    data: '{"msg":"你好"}',
    decoded: true,
    content_encoding: "gzip",
    raw_bytes: 99,
    captured_bytes: 16,
  };
  const h2GzipEx = makeExchange({
    method: "POST",
    protocol: "h2",
    host: "",
    path: "",
    url: "https://gzip.example.com/v2/submit",
  });
  const gzipCurl = exportMod.buildCurlCommand(h2GzipEx, gzipHeaders, gzipUtf8Body);
  assert.ok(!/content-encoding/i.test(gzipCurl), "curl strips Content-Encoding when emitting decompressed body");
  assert.ok(!/transfer-encoding/i.test(gzipCurl), "curl strips Transfer-Encoding");
  assert.ok(!/content-length/i.test(gzipCurl), "curl strips Content-Length");
  assert.deepEqual(execFileSync("sh", ["-c", `curl() { cat; }; ${gzipCurl}`]), Buffer.from(gzipUtf8Body.data!), "curl receives the decoded JSON bytes");

  const gzipRaw = exportMod.buildRawHttpRequest(h2GzipEx, gzipHeaders, gzipUtf8Body);
  assert.ok(gzipRaw.startsWith("POST /v2/submit HTTP/1.1\r\n"), "HTTP/2 source without exchange.path keeps its URL target and HTTP/1.1 framing");
  assert.ok(gzipRaw.includes("Host: gzip.example.com\r\n"), "HTTP/2 :authority populates Host header");
  assert.ok(!/content-encoding/i.test(gzipRaw), "raw HTTP strips Content-Encoding alongside decompressed body");
  assert.ok(!/transfer-encoding/i.test(gzipRaw), "raw HTTP strips Transfer-Encoding");
  assert.ok(!gzipRaw.includes(":authority") && !gzipRaw.includes(":path"), "raw HTTP strips HTTP/2 pseudo-headers");
  assert.ok(gzipRaw.includes("Content-Length: 16\r\n"), "raw HTTP emits exact UTF-8 byte Content-Length (16 bytes for 你好)");
  assert.ok(gzipRaw.endsWith('\r\n\r\n{"msg":"你好"}'));

  const rawHeaders = [{ name: "Content-Encoding", value: "custom" }];
  const undecoded = { ...gzipUtf8Body, decoded: false, content_encoding: "custom" };
  assert.ok(exportMod.buildCurlCommand(ex, rawHeaders, undecoded).includes("Content-Encoding: custom"));
  assert.ok(exportMod.buildRawHttpRequest(ex, rawHeaders, undecoded).includes("Content-Encoding: custom"));

  // Checklist #9: bodyless HTTP/1.1 request must end with trailing CRLF blank line (\r\n\r\n).
  const bodylessRaw = exportMod.buildRawHttpRequest(
    makeExchange({ method: "GET", protocol: "HTTP/2.0", host: "api.example.com", path: "/ping", url: "" }),
    [{ name: "Accept", value: "application/json" }],
  );
  assert.equal(bodylessRaw, "GET /ping HTTP/1.1\r\nHost: api.example.com\r\nAccept: application/json\r\n\r\n");

  // Audit #2 + #26: preserve method case, shell-quote method, keep GET with body as GET, and place URL after --.
  const getWithBody = exportMod.buildCurlCommand(
    makeExchange({ method: "GET", url: "-https://api.example.com/search" }),
    [],
    body,
  );
  assert.ok(getWithBody.includes("-X \\\n  'GET'"), "GET with request body stays explicit GET");
  assert.ok(getWithBody.includes("--data-binary"), "GET with body reads the captured bytes");
  assert.ok(getWithBody.endsWith("-- \\\n  '-https://api.example.com/search'"), "dash-prefixed URL stays safely after --");

  const customCaseMethod = exportMod.buildCurlCommand(
    makeExchange({ method: "pAtCh'$(id)", url: "https://api.example.com/custom" }),
    [],
  );
  assert.ok(customCaseMethod.includes("-X \\\n  'pAtCh'\\''$(id)'"), "preserves method case and safely shell-quotes metacharacters");
  assert.ok(exportMod.buildRawHttpRequest(makeExchange({ method: "pAtCh", path: "/custom", url: "" })).startsWith("pAtCh /custom HTTP/1.1\r\n"));

  const plainGet = exportMod.buildCurlCommand(
    makeExchange({ method: "GET", url: "https://api.example.com/ping" }),
    [],
  );
  assert.ok(!plainGet.includes("-X"), "plain GET without body omits -X");
  assert.ok(plainGet.endsWith("-- \\\n  'https://api.example.com/ping'"), "plain GET still puts URL after --");
});

test("request replay preserves escaped targets and binary body bytes", async () => {
  const { buildCurlCommand, buildRawHttpRequest } = await loadObserveModule<{
    buildCurlCommand(ex: L7Exchange, headers?: readonly L7Header[], body?: L7BodyPayload): string;
    buildRawHttpRequest(ex: L7Exchange, headers?: readonly L7Header[], body?: L7BodyPayload): string | Blob;
  }>("../src/observe/export-helpers.ts");
  const ex = makeExchange({ method: "POST", path: "/items/a/b", url: "https://api.example.com/items/a%2Fb?page=2#fragment" });
  const pseudo = [{ name: ":path", value: "/fallback?query=1" }];
  const expectedHead = "POST /items/a%2Fb?page=2 HTTP/1.1\r\nHost: api.example.com\r\n";
  assert.equal(buildRawHttpRequest(ex, pseudo), expectedHead + "\r\n");
  assert.match(String(buildRawHttpRequest({ ...ex, url: "" }, pseudo)), /^POST \/fallback\?query=1 /);
  for (const [encoding, data, expected] of [
    ["base64", "/wA=", Buffer.from([255, 0])],
    ["utf8", "A\0B'\\n你好", Buffer.from("A\0B'\\n你好")],
  ] as const) {
    const body = { encoding, data, raw_bytes: expected.length, captured_bytes: expected.length };
    const curl = buildCurlCommand(ex, pseudo, body);
    assert.match(curl, /--data-binary\s+\\\s+@-/);
    assert.deepEqual(execFileSync("sh", ["-c", `curl() { cat; }; ${curl}`]), expected);
    const raw = buildRawHttpRequest(ex, pseudo, body);
    assert.ok(raw instanceof Blob);
    assert.deepEqual(Buffer.from(await raw.arrayBuffer()), Buffer.concat([
      Buffer.from(expectedHead + `Content-Length: ${expected.length}\r\n\r\n`), expected,
    ]));
  }
});
