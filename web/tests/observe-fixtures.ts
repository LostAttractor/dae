import type { IncomingMessage, ServerResponse } from "node:http";
import { matchesDNSQuery, matchesFlow } from "../src/observe/filter.ts";
import type {
  DNSQueryRecord,
  DNSQueryRequest,
  DNSQueryResponse,
  FlowDetailResponse,
  FlowExplainResponse,
  FlowFilter,
  FlowQueryRequest,
  FlowQueryResponse,
  FlowRecord,
  InspectStatus,
  InspectUpdateRequest,
  KeylogStatus,
  KeylogUpdateRequest,
  L7BodyResponse,
  L7Exchange,
  L7ExchangeDetail,
  L7QueryRequest,
  L7QueryResponse,
  ObserveCapabilities,
  ObserveSettingsRequest,
  ObserveStatsRequest,
  ObserveStatsResponse,
  ObserveStreamEvent,
  ObserveStreamRequest,
  ObserveWindow,
  TopologyRequest,
  TopologyResponse,
} from "../src/observe/types.ts";

export interface ObserveMockState {
  capabilities: ObserveCapabilities;
  flows: FlowRecord[];
  statsObservedAt?: string;
  statsCompletedThrough?: number;
  statsSummary?: Partial<ObserveStatsResponse["summary"]>;
  deviceFlowCounts?: { mac: string; active: number; total: number };
  topology?: TopologyResponse;
  l7Exchanges: L7Exchange[];
  dnsQueries: DNSQueryRecord[];
  l7Details: Record<string, L7ExchangeDetail>;
  l7Bodies: Record<string, L7BodyResponse>;
  inspect: InspectStatus;
  keylog: KeylogStatus;
  requests: Array<{ method: string; path: string; body?: unknown }>;
  activeStreams: Set<ServerResponse>;
  holdL7Body?: { id: string; started: () => void; release: Promise<void> } | null;
  holdInspectRead?: { started: () => void; release: Promise<void> };
  holdDeviceStats?: { mac: string; started: () => void; release: Promise<void> };
}

const BASE_TIME = Date.parse("2026-11-21T06:00:00Z");

export function createObserveMockState(): ObserveMockState {
  const flows: FlowRecord[] = [
    {
      id: "flow-101",
      flow_id: "101",
      state: "active",
      datapath: "mitm",
      verdict: "mitm",
      protocol: "tcp",
      ip_version: 4,
      started_at: "2026-11-21T05:59:58Z",
      updated_at: "2026-11-21T06:00:01Z",
      duration_ms: 1420,
      source_ip: "192.168.1.10",
      source_port: 54312,
      dest_ip: "140.82.121.6",
      dest_port: 443,
      domain: "api.github.com",
      sni: "api.github.com",
      mac: "02:00:00:00:00:10",
      hostname: "macbook-pro",
      client_sets: ["dev-workstation"],
      process_name: "gh",
      pid: 4120,
      outbound: "proxy_jp",
      node_id: "node-tokyo",
      node_name: "Tokyo Edge 01",
      rule: {
        generation: 7,
        policy: "main",
        rule_id: "routing/12",
        expression: "domain(geosite:github) -> proxy_jp",
      },
      dest_geo: {
        country_code: "US",
        country_name: "United States",
        city: "San Francisco",
        latitude: 37.7749,
        longitude: -122.4194,
        asn: 36459,
        as_org: "GitHub, Inc.",
      },
      node_geo: {
        country_code: "JP",
        country_name: "Japan",
        city: "Tokyo",
        latitude: 35.6762,
        longitude: 139.6503,
        asn: 2497,
        as_org: "IIJ",
      },
      upload_bytes: 48_320,
      download_bytes: 612_480,
      upload_rate_bps: 18_400,
      download_rate_bps: 245_000,
      mitm: true,
      l7_protocol: "h2",
      l7_count: 2,
      has_keylog: true,
      dns_count: 2,
      dns_upstream: "cloudflare-doh",
      dns_rcode: "NOERROR",
    },
    {
      id: "flow-102",
      flow_id: "102",
      state: "active",
      datapath: "mitm",
      verdict: "mitm",
      protocol: "tcp",
      ip_version: 4,
      started_at: "2026-11-21T05:59:55Z",
      updated_at: "2026-11-21T06:00:00Z",
      duration_ms: 4860,
      source_ip: "192.168.1.10",
      source_port: 54328,
      dest_ip: "104.18.26.120",
      dest_port: 443,
      domain: "dash.cloudflare.com",
      sni: "dash.cloudflare.com",
      mac: "02:00:00:00:00:10",
      hostname: "macbook-pro",
      client_sets: ["dev-workstation"],
      process_name: "chromium",
      pid: 2890,
      outbound: "proxy_us",
      node_id: "node-sjc",
      node_name: "San Jose Core",
      rule: {
        generation: 7,
        policy: "main",
        rule_id: "routing/15",
        expression: "domain(suffix: cloudflare.com) -> proxy_us",
      },
      dest_geo: {
        country_code: "US",
        country_name: "United States",
        city: "San Jose",
        latitude: 37.3382,
        longitude: -121.8863,
        asn: 13335,
        as_org: "Cloudflare, Inc.",
      },
      node_geo: {
        country_code: "US",
        country_name: "United States",
        city: "San Jose",
        latitude: 37.3382,
        longitude: -121.8863,
        asn: 13335,
        as_org: "Cloudflare, Inc.",
      },
      upload_bytes: 18_400,
      download_bytes: 284_160,
      upload_rate_bps: 7_200,
      download_rate_bps: 112_000,
      mitm: true,
      l7_protocol: "ws",
      l7_count: 1,
      has_keylog: true,
      dns_count: 1,
      dns_upstream: "cloudflare-doh",
      dns_rcode: "NOERROR",
    },
    {
      id: "flow-103",
      flow_id: "103",
      state: "active",
      datapath: "userspace",
      verdict: "proxy",
      protocol: "tcp",
      ip_version: 4,
      started_at: "2026-11-21T05:59:42Z",
      updated_at: "2026-11-21T05:59:59Z",
      duration_ms: 17_400,
      source_ip: "192.168.1.24",
      source_port: 49210,
      dest_ip: "104.16.25.34",
      dest_port: 443,
      domain: "registry.npmjs.org",
      sni: "registry.npmjs.org",
      mac: "02:00:00:00:00:24",
      hostname: "workstation-linux",
      client_sets: ["dev-workstation"],
      process_name: "pnpm",
      pid: 9321,
      outbound: "proxy_jp",
      node_id: "node-tokyo",
      node_name: "Tokyo Edge 01",
      rule: {
        generation: 7,
        policy: "main",
        rule_id: "routing/18",
        expression: "domain(geosite:dev) -> proxy_jp",
      },
      dest_geo: {
        country_code: "US",
        country_name: "United States",
        city: "Los Angeles",
        latitude: 34.0522,
        longitude: -118.2437,
        asn: 13335,
        as_org: "Cloudflare, Inc.",
      },
      upload_bytes: 94_200,
      download_bytes: 4_820_000,
      upload_rate_bps: 22_000,
      download_rate_bps: 920_000,
      has_keylog: true,
    },
    {
      id: "flow-104",
      flow_id: "104",
      state: "active",
      datapath: "userspace",
      verdict: "proxy",
      protocol: "tcp",
      ip_version: 4,
      started_at: "2026-11-21T05:59:35Z",
      updated_at: "2026-11-21T05:59:58Z",
      duration_ms: 23_100,
      source_ip: "192.168.1.24",
      source_port: 49218,
      dest_ip: "151.101.194.132",
      dest_port: 443,
      domain: "deb.debian.org",
      sni: "deb.debian.org",
      mac: "02:00:00:00:00:24",
      hostname: "workstation-linux",
      client_sets: ["dev-workstation"],
      process_name: "apt",
      pid: 9512,
      outbound: "proxy_eu",
      node_id: "node-fra",
      node_name: "Frankfurt IX",
      rule: {
        generation: 7,
        policy: "main",
        rule_id: "routing/22",
        expression: "domain(suffix: debian.org) -> proxy_eu",
      },
      dest_geo: {
        country_code: "DE",
        country_name: "Germany",
        city: "Frankfurt",
        latitude: 50.1109,
        longitude: 8.6821,
        asn: 54113,
        as_org: "Fastly, Inc.",
      },
      upload_bytes: 12_800,
      download_bytes: 2_310_400,
      upload_rate_bps: 4_100,
      download_rate_bps: 480_000,
    },
    {
      id: "flow-105",
      flow_id: "105",
      state: "active",
      datapath: "kernel",
      verdict: "direct",
      protocol: "tcp",
      ip_version: 4,
      started_at: "2026-11-21T05:59:48Z",
      updated_at: "2026-11-21T05:59:59Z",
      duration_ms: 11_000,
      source_ip: "192.168.1.33",
      source_port: 61204,
      dest_ip: "104.16.86.20",
      dest_port: 443,
      domain: "cdn.jsdelivr.net",
      sni: "cdn.jsdelivr.net",
      mac: "02:00:00:00:00:33",
      hostname: "iphone-16",
      client_sets: ["mobile"],
      outbound: "direct",
      rule: {
        generation: 7,
        policy: "main",
        rule_id: "routing/04",
        expression: "dip(geoip:sg) -> direct",
      },
      dest_geo: {
        country_code: "SG",
        country_name: "Singapore",
        city: "Singapore",
        latitude: 1.3521,
        longitude: 103.8198,
        asn: 13335,
        as_org: "Cloudflare, Inc.",
      },
      upload_bytes: 6_400,
      download_bytes: 512_000,
      upload_rate_bps: 1_200,
      download_rate_bps: 96_000,
    },
    {
      id: "flow-106",
      flow_id: "106",
      state: "active",
      datapath: "userspace",
      verdict: "proxy",
      protocol: "udp",
      ip_version: 4,
      started_at: "2026-11-21T05:59:10Z",
      updated_at: "2026-11-21T06:00:00Z",
      duration_ms: 50_000,
      source_ip: "192.168.1.45",
      source_port: 55100,
      dest_ip: "103.21.244.8",
      dest_port: 443,
      domain: "stream.media.jp",
      sni: "stream.media.jp",
      mac: "02:00:00:00:00:45",
      hostname: "apple-tv",
      client_sets: ["media"],
      outbound: "proxy_jp",
      node_id: "node-tokyo",
      node_name: "Tokyo Edge 01",
      rule: {
        generation: 7,
        policy: "main",
        rule_id: "routing/25",
        expression: "client(media) -> proxy_jp",
      },
      dest_geo: {
        country_code: "JP",
        country_name: "Japan",
        city: "Tokyo",
        latitude: 35.6762,
        longitude: 139.6503,
        asn: 2914,
        as_org: "NTT Communications",
      },
      upload_bytes: 34_100,
      download_bytes: 12_480_000,
      upload_rate_bps: 14_500,
      download_rate_bps: 2_840_000,
    },
    {
      id: "flow-107",
      flow_id: "107",
      state: "blocked",
      datapath: "kernel",
      verdict: "block",
      protocol: "tcp",
      ip_version: 4,
      started_at: "2026-11-21T05:59:50Z",
      updated_at: "2026-11-21T05:59:50Z",
      closed_at: "2026-11-21T05:59:50Z",
      close_reason: "rst",
      duration_ms: 1,
      source_ip: "192.168.1.33",
      source_port: 61299,
      dest_ip: "198.51.100.77",
      dest_port: 443,
      domain: "ads.tracker.example",
      mac: "02:00:00:00:00:33",
      hostname: "iphone-16",
      client_sets: ["mobile"],
      outbound: "block",
      rule: {
        generation: 6,
        policy: "main",
        rule_id: "routing/02",
        expression: "domain(geosite:category-ads-all) -> block",
      },
      dest_geo: {
        country_code: "GB",
        country_name: "United Kingdom",
        city: "London",
        latitude: 51.5072,
        longitude: -0.1276,
        asn: 16509,
        as_org: "Amazon.com, Inc.",
      },
      upload_bytes: 512,
      download_bytes: 0,
      dns_count: 1,
      dns_upstream: "adblock-plugin",
      dns_rcode: "NXDOMAIN",
    },
    {
      id: "flow-108",
      flow_id: "108",
      state: "active",
      datapath: "mitm",
      verdict: "mitm",
      protocol: "tcp",
      ip_version: 4,
      started_at: "2026-11-21T05:59:57Z",
      updated_at: "2026-11-21T06:00:00Z",
      duration_ms: 2800,
      source_ip: "192.168.1.10",
      source_port: 54401,
      dest_ip: "34.117.59.81",
      dest_port: 443,
      domain: "grpc.internal.dev",
      sni: "grpc.internal.dev",
      mac: "02:00:00:00:00:10",
      hostname: "macbook-pro",
      client_sets: ["dev-workstation"],
      process_name: "grpcurl",
      pid: 4899,
      outbound: "proxy_us",
      node_id: "node-sjc",
      node_name: "San Jose Core",
      rule: {
        generation: 7,
        policy: "main",
        rule_id: "routing/19",
        expression: "domain(suffix: internal.dev) -> proxy_us",
      },
      dest_geo: {
        country_code: "US",
        country_name: "United States",
        city: "Mountain View",
        latitude: 37.3861,
        longitude: -122.0839,
        asn: 15169,
        as_org: "Google LLC",
      },
      upload_bytes: 22_000,
      download_bytes: 89_500,
      upload_rate_bps: 8_400,
      download_rate_bps: 31_200,
      mitm: true,
      l7_protocol: "grpc",
      l7_count: 1,
      has_keylog: true,
    },
    {
      id: "flow-109",
      flow_id: "109",
      state: "active",
      datapath: "userspace",
      verdict: "direct",
      protocol: "tcp",
      ip_version: 6,
      started_at: "2026-11-21T05:59:56Z",
      updated_at: "2026-11-21T06:00:00Z",
      duration_ms: 4000,
      source_ip: "fd00::10",
      source_port: 54499,
      dest_ip: "fd00::2",
      dest_port: 443,
      domain: "nas.internal.lan",
      sni: "nas.internal.lan",
      mac: "02:00:00:00:00:10",
      hostname: "macbook-pro",
      client_sets: ["dev-workstation"],
      outbound: "direct",
      rule: {
        generation: 7,
        policy: "main",
        rule_id: "routing/28",
        expression: "dip(geoip:private) -> direct",
      },
      upload_bytes: 8_192,
      download_bytes: 65_536,
      upload_rate_bps: 1_500,
      download_rate_bps: 12_000,
    },
  ];

  const l7Exchanges: L7Exchange[] = [
    {
      id: "l7-501",
      flow_id: "101",
      started_at: "2026-11-21T05:59:59.900Z",
      duration_ms: 48.6,
      scheme: "https",
      protocol: "HTTP/2.0",
      kind: "http",
      method: "POST",
      url: "https://api.github.com/repos/daeuniverse/dae/releases?per_page=5",
      host: "api.github.com",
      path: "/repos/daeuniverse/dae/releases?per_page=5",
      status: 200,
      outcome: "ok",
      content_type: "application/json; charset=utf-8",
      request_bytes: 428,
      response_bytes: 3_912,
      has_request_body: true,
      has_response_body: true,
      plugin_mutated: true,
      sni: "api.github.com",
      alpn: "h2",
      tls_client_random: "4f91c2a0b83e71d4e2058891ac4f02d11a7c9e64083f22b19d66e50134c8ab12",
      client: {
        hostname: "macbook-pro",
        mac: "02:00:00:00:00:10",
        source_ip: "192.168.1.10",
        source_port: 54312,
        process_name: "gh",
        pid: 4120,
      },
      upstream: {
        outbound: "proxy_jp",
        dialer: "Tokyo Edge 01",
        target: "140.82.121.6:443",
        reused: true,
      },
    },
    {
      id: "l7-502",
      flow_id: "101",
      started_at: "2026-11-21T05:59:59.480Z",
      duration_ms: 21.4,
      scheme: "https",
      protocol: "HTTP/2.0",
      kind: "http",
      method: "GET",
      url: "https://api.github.com/rate_limit",
      host: "api.github.com",
      path: "/rate_limit",
      status: 200,
      outcome: "ok",
      content_type: "application/json",
      request_bytes: 184,
      response_bytes: 942,
      has_response_body: true,
      sni: "api.github.com",
      alpn: "h2",
      tls_client_random: "4f91c2a0b83e71d4e2058891ac4f02d11a7c9e64083f22b19d66e50134c8ab12",
      client: { hostname: "macbook-pro", source_ip: "192.168.1.10", mac: "02:00:00:00:00:10" },
      upstream: { outbound: "proxy_jp", dialer: "Tokyo Edge 01", target: "140.82.121.6:443", reused: true },
    },
    {
      id: "l7-503",
      flow_id: "102",
      started_at: "2026-11-21T05:59:58.200Z",
      duration_ms: 1240.0,
      scheme: "wss",
      protocol: "WebSocket",
      kind: "websocket",
      method: "GET",
      url: "wss://dash.cloudflare.com/ws/telemetry",
      host: "dash.cloudflare.com",
      path: "/ws/telemetry",
      status: 101,
      outcome: "upgraded",
      request_bytes: 312,
      response_bytes: 2_440,
      sni: "dash.cloudflare.com",
      alpn: "http/1.1",
      tls_client_random: "8c21e0f491a73b00cd1266e8aa914012ff880291b64011d8a55c77e10293ab44",
      client: { hostname: "macbook-pro", source_ip: "192.168.1.10", mac: "02:00:00:00:00:10" },
      upstream: { outbound: "proxy_us", dialer: "San Jose Core", target: "104.18.26.120:443" },
    },
    {
      id: "l7-504",
      flow_id: "108",
      started_at: "2026-11-21T05:59:59.650Z",
      duration_ms: 34.2,
      scheme: "https",
      protocol: "gRPC",
      kind: "grpc",
      method: "POST",
      url: "https://grpc.internal.dev/dae.observe.v1.Telemetry/GetSnapshot",
      host: "grpc.internal.dev",
      path: "/dae.observe.v1.Telemetry/GetSnapshot",
      status: 200,
      outcome: "ok",
      content_type: "application/grpc",
      request_bytes: 256,
      response_bytes: 1_536,
      has_request_body: true,
      has_response_body: true,
      sni: "grpc.internal.dev",
      alpn: "h2",
      tls_client_random: "aa1408b2c79d1230f1249a8077bb12008941cc2055ff8812d019aa4402819c77",
      client: { hostname: "macbook-pro", source_ip: "192.168.1.10", mac: "02:00:00:00:00:10" },
      upstream: { outbound: "proxy_us", dialer: "San Jose Core", target: "34.117.59.81:443" },
    },
  ];

  const l7Details: Record<string, L7ExchangeDetail> = {
    "l7-501": {
      schema: 1,
      exchange: l7Exchanges[0]!,
      request_headers: [
        { name: "Host", value: "api.github.com" },
        { name: "Authorization", value: "[redacted]", redacted: true, length: 47 },
        { name: "Accept", value: "application/vnd.github+json" },
        { name: "Content-Type", value: "application/json" },
        { name: "X-Dae-Rewrite", value: "pancake-inspect/1" },
      ],
      response_headers: [
        { name: "Content-Type", value: "application/json; charset=utf-8" },
        { name: "X-RateLimit-Remaining", value: "4982" },
        { name: "Cache-Control", value: "private, max-age=60" },
        { name: "Set-Cookie", value: "[redacted]", redacted: true, length: 82 },
      ],
      plugin_steps: [
        {
          instance_id: "header-rewrite#1",
          type: "header_rewrite",
          action: "rewrite",
          duration_ms: 0.42,
          matched_scope: "api.github.com",
          header_changes: [{ side: "request", action: "add", name: "X-Dae-Rewrite" }],
          body_action: "none",
        },
        {
          instance_id: "telemetry-tap#0",
          type: "observe_tap",
          action: "pass",
          duration_ms: 0.18,
          matched_scope: "*.github.com",
          body_action: "none",
        },
      ],
      timings: {
        dial_ms: 11.4,
        tls_ms: 16.2,
        plugin_req_ms: 0.6,
        ttfb_ms: 18.8,
        plugin_resp_ms: 0.3,
        transfer_ms: 1.3,
      },
    },
    "l7-502": {
      schema: 1,
      exchange: l7Exchanges[1]!,
      request_headers: [
        { name: "Host", value: "api.github.com" },
        { name: "Accept", value: "application/json" },
      ],
      response_headers: [{ name: "Content-Type", value: "application/json" }],
      timings: { dial_ms: 0, tls_ms: 0, ttfb_ms: 19.2, transfer_ms: 2.2 },
    },
    "l7-503": {
      schema: 1,
      exchange: l7Exchanges[2]!,
      request_headers: [
        { name: "Host", value: "dash.cloudflare.com" },
        { name: "Upgrade", value: "websocket" },
        { name: "Cookie", value: "[redacted]", redacted: true, length: 128 },
      ],
      response_headers: [
        { name: "Upgrade", value: "websocket" },
        { name: "Connection", value: "Upgrade" },
      ],
      ws_tx_frames: 2,
      ws_rx_frames: 3,
      ws_tx_bytes: 180,
      ws_rx_bytes: 640,
      ws_frames: [
        {
          seq: 1,
          direction: "tx",
          opcode: "text",
          fin: true,
          payload_len: 44,
          encoding: "utf8",
          timestamp: "2026-11-21T05:59:58.250Z",
          preview: '{"op":"subscribe","channel":"edge-metrics"}',
        },
        {
          seq: 2,
          direction: "rx",
          opcode: "text",
          fin: true,
          payload_len: 92,
          encoding: "utf8",
          timestamp: "2026-11-21T05:59:58.410Z",
          preview: '{"channel":"edge-metrics","rps":1420,"p95_ms":14.2}',
        },
      ],
      timings: { dial_ms: 18.0, tls_ms: 24.5, ttfb_ms: 31.0, transfer_ms: 1166.5 },
    },
    "l7-504": {
      schema: 1,
      exchange: l7Exchanges[3]!,
      request_headers: [
        { name: "Content-Type", value: "application/grpc" },
        { name: "TE", value: "trailers" },
      ],
      response_headers: [{ name: "Content-Type", value: "application/grpc" }],
      response_trailers: [
        { name: "grpc-status", value: "0" },
        { name: "grpc-message", value: "OK" },
      ],
      grpc: {
        service: "dae.observe.v1.Telemetry",
        method: "GetSnapshot",
        status: "0",
        message: "OK",
        encoding: "identity",
        request_frames: 1,
        response_frames: 1,
        request_lengths: [64],
        response_lengths: [512],
      },
      timings: { dial_ms: 9.2, tls_ms: 12.1, ttfb_ms: 11.4, transfer_ms: 1.5 },
    },
  };

  const l7Bodies: Record<string, L7BodyResponse> = {
    "l7-501": {
      schema: 1,
      id: "l7-501",
      request: {
        encoding: "utf8",
        content_type: "application/json",
        raw_bytes: 112,
        captured_bytes: 112,
        decoded: true,
        data: JSON.stringify({
          repository: "daeuniverse/dae",
          branch: "moon-pancake",
          features: ["ebpf-flow-ringbuf", "world-map", "l7-inspector"],
        }),
      },
      response: {
        encoding: "utf8",
        content_type: "application/json; charset=utf-8",
        raw_bytes: 348,
        captured_bytes: 348,
        decoded: true,
        data: JSON.stringify({
          tag_name: "v1.2.0-pancake",
          status: "published",
          metrics: { active_flows: 142, mitm_inspected: 2140, keylog_legs: 3 },
          nodes: ["Tokyo Edge 01", "San Jose Core", "Frankfurt IX"],
        }),
      },
    },
    "l7-502": {
      schema: 1,
      id: "l7-502",
      response: {
        encoding: "utf8",
        content_type: "application/json",
        raw_bytes: 82,
        captured_bytes: 82,
        decoded: true,
        data: JSON.stringify({ core: { limit: 5000, remaining: 4982 } }),
      },
    },
    "l7-503": {
      schema: 1,
      id: "l7-503",
    },
    "l7-504": {
      schema: 1,
      id: "l7-504",
      request: {
        encoding: "base64",
        content_type: "application/grpc",
        raw_bytes: 16,
        captured_bytes: 16,
        data: Buffer.from("000000000b0a0974656c656d65747279", "hex").toString("base64"),
      },
      response: {
        encoding: "base64",
        content_type: "application/grpc",
        raw_bytes: 20,
        captured_bytes: 20,
        data: Buffer.from("000000000f0a0d6f6b3a70616e63616b652d7631", "hex").toString("base64"),
      },
    },
  };

  const dnsQueries: DNSQueryRecord[] = [
    {
      id: "dns-901",
      timestamp: "2026-11-21T05:59:57.820Z",
      duration_ms: 14.2,
      protocol: "doh",
      qname: "api.github.com",
      qtype: "A",
      rcode: "NOERROR",
      cnames: ["github-api.edge.net"],
      answers: [
        { type: "CNAME", value: "github-api.edge.net", ttl: 300 },
        { type: "A", value: "140.82.121.6", ttl: 60 },
        { type: "A", value: "140.82.121.7", ttl: 60 },
      ],
      answer_ips: ["140.82.121.6", "140.82.121.7"],
      upstream: "cloudflare-doh",
      outbound: "proxy_jp",
      cache_hit: false,
      client_ip: "192.168.1.10",
      client_mac: "02:00:00:00:00:10",
      hostname: "macbook-pro",
      rule_summary: "qname(geosite:github) -> cloudflare-doh",
    },
    {
      id: "dns-902",
      timestamp: "2026-11-21T05:59:57.905Z",
      duration_ms: 0.4,
      protocol: "doh",
      qname: "api.github.com",
      qtype: "HTTPS",
      rcode: "NOERROR",
      answers: [{ type: "HTTPS", value: '1 . alpn="h2,http/1.1"', ttl: 60 }],
      upstream: "cloudflare-doh",
      outbound: "proxy_jp",
      cache_hit: true,
      client_ip: "192.168.1.10",
      client_mac: "02:00:00:00:00:10",
      hostname: "macbook-pro",
    },
    {
      id: "dns-903",
      timestamp: "2026-11-21T05:59:54.610Z",
      duration_ms: 0.8,
      protocol: "doh",
      qname: "dash.cloudflare.com",
      qtype: "A",
      rcode: "NOERROR",
      answers: [{ type: "A", value: "104.18.26.120", ttl: 120 }],
      answer_ips: ["104.18.26.120"],
      upstream: "cloudflare-doh",
      outbound: "proxy_us",
      cache_hit: true,
      client_ip: "192.168.1.10",
      client_mac: "02:00:00:00:00:10",
      hostname: "macbook-pro",
    },
    {
      id: "dns-904",
      timestamp: "2026-11-21T05:59:49.900Z",
      duration_ms: 0.3,
      protocol: "plugin",
      qname: "ads.tracker.example",
      qtype: "A",
      rcode: "NXDOMAIN",
      upstream: "adblock-plugin",
      outbound: "block",
      cache_hit: false,
      client_ip: "192.168.1.33",
      client_mac: "02:00:00:00:00:33",
      hostname: "iphone-16",
      rule_summary: "qname(geosite:category-ads-all) -> reject",
    },
    {
      id: "dns-905",
      timestamp: "2026-11-21T05:59:41.500Z",
      duration_ms: 19.6,
      protocol: "dot",
      qname: "registry.npmjs.org",
      qtype: "A",
      rcode: "NOERROR",
      answers: [{ type: "A", value: "104.16.25.34", ttl: 180 }],
      answer_ips: ["104.16.25.34"],
      upstream: "quad9-dot",
      outbound: "proxy_jp",
      cache_hit: false,
      client_ip: "192.168.1.24",
      client_mac: "02:00:00:00:00:24",
      hostname: "workstation-linux",
    },
  ];

  // Shift mock fixture timestamps relative to current wall clock so live time windows (1m/15m/1h/24h/All) work accurately.
  const shiftNow = Date.now();
  const shiftIso = (iso: string) => {
    const ts = Date.parse(iso);
    if (!Number.isFinite(ts)) return iso;
    return new Date(shiftNow - (BASE_TIME - ts)).toISOString();
  };
  for (const f of flows) {
    f.started_at = shiftIso(f.started_at);
    f.updated_at = shiftIso(f.updated_at);
  }
  for (const ex of l7Exchanges) {
    ex.started_at = shiftIso(ex.started_at);
  }
  for (const dq of dnsQueries) {
    dq.timestamp = shiftIso(dq.timestamp);
  }

  return {
    capabilities: {
      schema: 1,
      generation: 7,
      kernel_flow_events_enabled: true,
      kernel_flow_events_configured: true,
      kernel_flow_events_supported: true,
      mitm_enabled: true,
      inspect_enabled: true,
      keylog_enabled: true,
      flow_history_size: 8192,
      windows: ["1m", "15m", "1h", "24h"],
      geoip: {
        available: true,
        source: "mmdb",
        database_type: "GeoLite2-City",
        has_city: true,
        has_coords: true,
        has_asn: true,
      },
    },
    flows,
    l7Exchanges,
    dnsQueries,
    l7Details,
    l7Bodies,
    inspect: {
      schema: 1,
      active: true,
      mitm_enabled: true,
      captured_count: 4,
      dropped_count: 0,
      budget_used: 28_416,
      budget_limit: 16_777_216,
      config: {
        enabled: true,
        hosts: ["*.github.com", "*.cloudflare.com", "*.internal.dev"],
        ports: [443, 8443],
        capture_body: true,
        max_body_bytes: 65_536,
        redact_headers: true,
      },
    },
    keylog: {
      schema: 1,
      enabled: true,
      file_configured: false,
      legs: ["mitm_downstream", "mitm_upstream", "proxy_outbound"],
      handshakes_total: 128,
      lines_total: 640,
      dropped_total: 0,
      ring_used: 96,
      ring_capacity: 2048,
      ring_bytes: 24_576,
      ring_max_bytes: 2_097_152,
    },
    requests: [],
    activeStreams: new Set(),
  };
}

function buildTopology(
  state: ObserveMockState,
  window: TopologyRequest["window"] = "15m",
  columnLimits?: Record<string, number>,
): TopologyResponse {
  if (state.topology) return state.topology;
  const dstLimit = columnLimits?.destination ?? 16;
  const longDipRule =
    'dip("111.170.163.248", "18.180.0.0/15", "52.192.0.0/11", "140.82.121.0/24", "104.16.0.0/12", "185.199.108.0/22") && l4proto(tcp) -> proxy_jp';

  const coreDestinations: TopologyResponse["nodes"] = [
    {
      id: "dst:dom:api.github.com",
      column: "destination",
      kind: "domain",
      label: "api.github.com",
      sublabel: "US · San Francisco",
      geo: { country_code: "US", asn: 36459, as_org: "GitHub" },
      ports: [
        { port: 443, protocol: "tcp", l7: "h2", flows: 24, active_flows: 1 },
        { port: 22, protocol: "tcp", l7: "ssh", flows: 2, active_flows: 0 },
      ],
      tags: ["rule: geosite:github", "AS36459 GitHub"],
      active_flows: 1,
      total_flows: 26,
      upload_bytes: 48_320,
      download_bytes: 612_480,
      upload_rate_bps: 18_400,
      download_rate_bps: 245_000,
      mitm_flows: 1,
    },
    {
      id: "dst:dom:registry.npmjs.org",
      column: "destination",
      kind: "domain",
      label: "registry.npmjs.org",
      sublabel: "US · Los Angeles",
      geo: { country_code: "US", asn: 13335, as_org: "Cloudflare" },
      ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 26, active_flows: 1 }],
      tags: ["rule: geosite:dev", "AS13335 Cloudflare"],
      active_flows: 1,
      total_flows: 26,
      upload_bytes: 94_200,
      download_bytes: 4_820_000,
      upload_rate_bps: 22_000,
      download_rate_bps: 920_000,
    },
    {
      id: "dst:dom:stream.media.jp",
      column: "destination",
      kind: "domain",
      label: "stream.media.jp",
      sublabel: "JP · Tokyo",
      geo: { country_code: "JP", asn: 2914, as_org: "NTT" },
      ports: [
        { port: 443, protocol: "udp", l7: "quic", flows: 12, active_flows: 1 },
        { port: 443, protocol: "tcp", l7: "https", flows: 2, active_flows: 0 },
      ],
      tags: ["rule: client(media)", "AS2914 NTT"],
      active_flows: 1,
      total_flows: 14,
      upload_bytes: 34_100,
      download_bytes: 12_480_000,
      upload_rate_bps: 14_500,
      download_rate_bps: 2_840_000,
    },
    {
      id: "dst:dom:dash.cloudflare.com",
      column: "destination",
      kind: "domain",
      label: "dash.cloudflare.com",
      sublabel: "US · San Jose",
      geo: { country_code: "US", asn: 13335, as_org: "Cloudflare" },
      ports: [
        { port: 443, protocol: "tcp", l7: "ws", flows: 16, active_flows: 1 },
        { port: 443, protocol: "tcp", l7: "h2", flows: 12, active_flows: 1 },
      ],
      tags: ["rule: suffix:cloudflare.com", "AS13335 Cloudflare"],
      active_flows: 2,
      total_flows: 28,
      upload_bytes: 40_400,
      download_bytes: 373_660,
      upload_rate_bps: 15_600,
      download_rate_bps: 143_200,
      mitm_flows: 2,
    },
    {
      id: "dst:dom:deb.debian.org",
      column: "destination",
      kind: "domain",
      label: "deb.debian.org",
      sublabel: "DE · Frankfurt",
      geo: { country_code: "DE", asn: 54113, as_org: "Fastly" },
      ports: [
        { port: 443, protocol: "tcp", l7: "https", flows: 9, active_flows: 1 },
        { port: 80, protocol: "tcp", l7: "http", flows: 3, active_flows: 0 },
      ],
      tags: ["rule: suffix:debian.org", "AS54113 Fastly"],
      active_flows: 1,
      total_flows: 12,
      upload_bytes: 12_800,
      download_bytes: 2_310_400,
      upload_rate_bps: 4_100,
      download_rate_bps: 480_000,
    },
    {
      id: "dst:dom:cdn.jsdelivr.net",
      column: "destination",
      kind: "domain",
      label: "cdn.jsdelivr.net",
      sublabel: "SG · Singapore",
      geo: { country_code: "SG", asn: 13335, as_org: "Cloudflare" },
      ports: [
        { port: 443, protocol: "tcp", l7: "https", flows: 18, active_flows: 1 },
        { port: 53, protocol: "udp", l7: "dns", flows: 19, active_flows: 1 },
      ],
      tags: ["rule: dip(geoip:sg)", "datapath: kernel"],
      active_flows: 2,
      total_flows: 37,
      upload_bytes: 11_200,
      download_bytes: 526_200,
      upload_rate_bps: 1_840,
      download_rate_bps: 98_100,
    },
    {
      id: "dst:dom:grpc.internal.dev",
      column: "destination",
      kind: "domain",
      label: "grpc.internal.dev",
      sublabel: "US · Mountain View",
      geo: { country_code: "US", asn: 15169, as_org: "Google" },
      ports: [{ port: 443, protocol: "tcp", l7: "grpc", flows: 14, active_flows: 1 }],
      tags: ["rule: suffix:internal.dev", "AS15169 Google"],
      active_flows: 1,
      total_flows: 14,
      upload_bytes: 22_000,
      download_bytes: 89_500,
      upload_rate_bps: 8_400,
      download_rate_bps: 31_200,
      mitm_flows: 1,
    },
    {
      id: "dst:dom:packages.docker.io",
      column: "destination",
      kind: "domain",
      label: "packages.docker.io",
      sublabel: "US · AS16509",
      ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 11, active_flows: 1 }],
      tags: ["AS16509 AWS"],
      active_flows: 1,
      total_flows: 11,
      upload_bytes: 11_400,
      download_bytes: 940_000,
      upload_rate_bps: 3_200,
      download_rate_bps: 184_000,
    },
    {
      id: "dst:dom:api.openai.com",
      column: "destination",
      kind: "domain",
      label: "api.openai.com",
      sublabel: "US · AS13335",
      ports: [{ port: 443, protocol: "tcp", l7: "h2", flows: 19, active_flows: 1 }],
      tags: ["AS13335 Cloudflare"],
      active_flows: 1,
      total_flows: 19,
      upload_bytes: 18_200,
      download_bytes: 420_000,
      upload_rate_bps: 5_100,
      download_rate_bps: 74_000,
    },
    {
      id: "dst:dom:fonts.gstatic.com",
      column: "destination",
      kind: "domain",
      label: "fonts.gstatic.com",
      sublabel: "SG · AS15169",
      ports: [{ port: 443, protocol: "udp", l7: "quic", flows: 9, active_flows: 1 }],
      tags: ["AS15169 Google"],
      active_flows: 1,
      total_flows: 9,
      upload_bytes: 2_800,
      download_bytes: 164_000,
      upload_rate_bps: 420,
      download_rate_bps: 28_000,
    },
    {
      id: "dst:dom:ads.tracker.example",
      column: "destination",
      kind: "domain",
      label: "ads.tracker.example",
      sublabel: "GB · Blocked",
      ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 6, active_flows: 0 }],
      tags: ["rule: category-ads-all"],
      active_flows: 0,
      total_flows: 6,
      upload_bytes: 512,
      download_bytes: 0,
      upload_rate_bps: 0,
      download_rate_bps: 0,
      blocked_flows: 6,
    },
  ];

  const poolExtraSpecs = [
    { host: "crates.io", out: "out:proxy_jp", verdict: "proxy" as const, dp: "userspace" as const, port: 443, proto: "tcp" as const, l7: "https", rule: "domain(geosite:dev) -> proxy_jp" },
    { host: "quay.io", out: "out:proxy_jp", verdict: "proxy" as const, dp: "userspace" as const, port: 443, proto: "tcp" as const, l7: "h2", rule: "domain(geosite:dev) -> proxy_jp" },
    { host: "cdn.discordapp.com", out: "out:proxy_us", verdict: "proxy" as const, dp: "userspace" as const, port: 443, proto: "udp" as const, l7: "quic", rule: "domain(geosite:discord) -> proxy_us" },
    { host: "mirror.hetzner.com", out: "out:proxy_eu", verdict: "proxy" as const, dp: "userspace" as const, port: 443, proto: "tcp" as const, l7: "https", rule: "domain(suffix:hetzner.com) -> proxy_eu" },
    { host: "dns.quad9.net", out: "out:direct", verdict: "direct" as const, dp: "kernel" as const, port: 853, proto: "tcp" as const, l7: "dot", rule: "dip(geoip:sg) -> direct" },
    ...Array.from({ length: 18 }, (_, i) => ({
      host: `edge-svc-${i + 1}.example.net`,
      out: i % 3 === 0 ? "out:proxy_jp" : i % 3 === 1 ? "out:proxy_us" : "out:direct",
      verdict: (i % 3 === 2 ? "direct" : "proxy") as "direct" | "proxy",
      dp: (i % 3 === 2 ? "kernel" : "userspace") as "kernel" | "userspace",
      port: i % 4 === 0 ? 8443 : 443,
      proto: (i % 5 === 0 ? "udp" : "tcp") as "tcp" | "udp",
      l7: i % 5 === 0 ? "quic" : "https",
      rule: i % 3 === 2 ? "dip(geoip:sg) -> direct" : "domain(geosite:dev) -> proxy_jp",
    })),
  ];

  const allPoolDestinations: TopologyResponse["nodes"] = [
    ...coreDestinations,
    ...poolExtraSpecs.map((spec, idx) => ({
      id: `dst:dom:${spec.host}`,
      column: "destination" as const,
      kind: "domain" as const,
      label: spec.host,
      sublabel: spec.verdict === "direct" ? "SG · Direct" : "US · AS13335",
      ports: [{ port: spec.port, protocol: spec.proto, l7: spec.l7, flows: 4 + (idx % 7), active_flows: idx < 8 ? 1 : 0 }],
      tags: [`rule: ${spec.rule.split(" -> ")[0]}`],
      active_flows: idx < 8 ? 1 : 0,
      total_flows: 4 + (idx % 7),
      upload_bytes: 2048 + idx * 512,
      download_bytes: 12_000 + idx * 4096,
      upload_rate_bps: idx < 8 ? 256 + idx * 64 : 0,
      download_rate_bps: idx < 8 ? 2048 + idx * 512 : 0,
    })),
  ];

  const needCollapse = dstLimit < allPoolDestinations.length;
  const keptDestCount = needCollapse ? Math.max(coreDestinations.length, dstLimit - 1) : allPoolDestinations.length;
  const visibleDestinations = allPoolDestinations.slice(0, keptDestCount);
  const hiddenDestCount = Math.max(0, allPoolDestinations.length - visibleDestinations.length);

  if (hiddenDestCount > 0) {
    visibleDestinations.push({
      id: "collapsed:destination:server",
      column: "destination",
      kind: "collapsed",
      label: `+${hiddenDestCount} more`,
      sublabel: "Click to expand",
      collapsed_count: hiddenDestCount,
      active_flows: 4,
      total_flows: hiddenDestCount * 5,
      upload_bytes: 16_384,
      download_bytes: 65_536,
      upload_rate_bps: 512,
      download_rate_bps: 2048,
    });
  }

  const extraEdges: TopologyResponse["edges"] = visibleDestinations
    .slice(coreDestinations.length)
    .map((dst, idx) => {
      if (dst.kind === "collapsed") {
        return {
          id: "e-collapsed-dst",
          source: "out:proxy_jp",
          target: dst.id,
          active_flows: dst.active_flows,
          total_flows: dst.total_flows,
          upload_bytes: dst.upload_bytes,
          download_bytes: dst.download_bytes,
          upload_rate_bps: dst.upload_rate_bps,
          download_rate_bps: dst.download_rate_bps,
          verdict: "proxy" as const,
          datapath: "userspace" as const,
          ports: [{ port: 443, protocol: "tcp" as const, l7: "https", flows: dst.total_flows, active_flows: dst.active_flows }],
          rules: ["domain(geosite:dev) -> proxy_jp"],
        };
      }
      const spec = poolExtraSpecs[idx]!;
      return {
        id: `e-extra-${idx + 1}`,
        source: spec.out,
        target: dst.id,
        active_flows: dst.active_flows,
        total_flows: dst.total_flows,
        upload_bytes: dst.upload_bytes,
        download_bytes: dst.download_bytes,
        upload_rate_bps: dst.upload_rate_bps,
        download_rate_bps: dst.download_rate_bps,
        verdict: spec.verdict,
        datapath: spec.dp,
        ports: [{ port: spec.port, protocol: spec.proto, l7: spec.l7, flows: dst.total_flows, active_flows: dst.active_flows }],
        rules: [spec.rule],
      };
    });

  const response: TopologyResponse = {
    schema: 1,
    generation: state.capabilities.generation,
    observed_at: "2026-11-21T06:00:00Z",
    window: window || "15m",
    nodes: [
      {
        id: "src:dev:02:00:00:00:00:10",
        column: "source",
        kind: "device",
        origin: "lan",
        label: "macbook-pro",
        sublabel: "192.168.1.10",
        tags: ["set: dev-workstation", "mitm: enabled"],
        active_flows: 3,
        total_flows: 48,
        upload_bytes: 88_720,
        download_bytes: 986_140,
        upload_rate_bps: 34_000,
        download_rate_bps: 388_200,
        mitm_flows: 3,
      },
      {
        id: "src:dev:02:00:00:00:00:24",
        column: "source",
        kind: "device",
        origin: "lan",
        label: "workstation-linux",
        sublabel: "192.168.1.24",
        tags: ["set: dev-workstation"],
        active_flows: 2,
        total_flows: 36,
        upload_bytes: 107_000,
        download_bytes: 7_130_400,
        upload_rate_bps: 26_100,
        download_rate_bps: 1_400_000,
      },
      {
        id: "src:dev:02:00:00:00:00:33",
        column: "source",
        kind: "device",
        origin: "lan",
        label: "iphone-16",
        sublabel: "192.168.1.33",
        tags: ["set: mobile"],
        active_flows: 1,
        total_flows: 24,
        upload_bytes: 6_912,
        download_bytes: 512_000,
        upload_rate_bps: 1_200,
        download_rate_bps: 96_000,
        blocked_flows: 1,
      },
      {
        id: "src:dev:02:00:00:00:00:45",
        column: "source",
        kind: "device",
        origin: "lan",
        label: "apple-tv",
        sublabel: "192.168.1.45",
        tags: ["set: media"],
        active_flows: 1,
        total_flows: 14,
        upload_bytes: 34_100,
        download_bytes: 12_480_000,
        upload_rate_bps: 14_500,
        download_rate_bps: 2_840_000,
      },
      {
        id: "src:dev:02:00:00:00:00:52",
        column: "source",
        kind: "device",
        origin: "lan",
        label: "nas-box",
        sublabel: "192.168.1.52",
        tags: ["set: storage"],
        active_flows: 2,
        total_flows: 31,
        upload_bytes: 18_400,
        download_bytes: 1_120_000,
        upload_rate_bps: 4_800,
        download_rate_bps: 180_000,
      },
      {
        id: "src:dev:02:00:00:00:00:61",
        column: "source",
        kind: "device",
        origin: "lan",
        label: "ipad-pro",
        sublabel: "192.168.1.61",
        tags: ["set: mobile"],
        active_flows: 1,
        total_flows: 12,
        upload_bytes: 4_200,
        download_bytes: 280_000,
        upload_rate_bps: 900,
        download_rate_bps: 42_000,
      },
      {
        id: "src:proc:coredns",
        column: "source",
        kind: "process",
        origin: "local",
        label: "coredns",
        sublabel: "127.0.0.1 · router",
        tags: ["origin: local"],
        active_flows: 1,
        total_flows: 19,
        upload_bytes: 4_800,
        download_bytes: 14_200,
        upload_rate_bps: 640,
        download_rate_bps: 2_100,
      },

      { id: "pol:geosite-dev", column: "policy", kind: "rule", label: "geosite:github / dev", sublabel: "routing/12", active_flows: 2, total_flows: 52, upload_bytes: 142_520, download_bytes: 5_432_480, upload_rate_bps: 40_400, download_rate_bps: 1_165_000, mitm_flows: 1 },
      { id: "pol:cloudflare-us", column: "policy", kind: "rule", label: "suffix: cloudflare / dev", sublabel: "routing/15", active_flows: 2, total_flows: 28, upload_bytes: 40_400, download_bytes: 373_660, upload_rate_bps: 15_600, download_rate_bps: 143_200, mitm_flows: 2 },
      { id: "pol:media-jp", column: "policy", kind: "rule", label: "client(media)", sublabel: "routing/25", active_flows: 1, total_flows: 14, upload_bytes: 34_100, download_bytes: 12_480_000, upload_rate_bps: 14_500, download_rate_bps: 2_840_000 },
      { id: "pol:direct-sg", column: "policy", kind: "rule", label: "dip(geoip:sg)", sublabel: "routing/04", active_flows: 2, total_flows: 37, upload_bytes: 11_200, download_bytes: 526_200, upload_rate_bps: 1_840, download_rate_bps: 98_100 },
      { id: "pol:block-ads", column: "policy", kind: "rule", label: "category-ads-all", sublabel: "routing/02", active_flows: 0, total_flows: 6, upload_bytes: 512, download_bytes: 0, upload_rate_bps: 0, download_rate_bps: 0, blocked_flows: 6 },

      {
        id: "out:proxy_jp",
        column: "outbound",
        kind: "outbound",
        label: "proxy_jp",
        sublabel: "JP · Tokyo Edge 01",
        health: "healthy",
        tags: ["datapath: userspace", "28.5 ms"],
        active_flows: 3,
        total_flows: 66,
        upload_bytes: 176_620,
        download_bytes: 17_912_480,
        upload_rate_bps: 54_900,
        download_rate_bps: 4_005_000,
        mitm_flows: 1,
      },
      {
        id: "out:proxy_us",
        column: "outbound",
        kind: "outbound",
        label: "proxy_us",
        sublabel: "US · San Jose Core",
        health: "healthy",
        tags: ["datapath: mitm", "118 ms"],
        active_flows: 2,
        total_flows: 28,
        upload_bytes: 40_400,
        download_bytes: 373_660,
        upload_rate_bps: 15_600,
        download_rate_bps: 143_200,
        mitm_flows: 2,
      },
      {
        id: "out:proxy_eu",
        column: "outbound",
        kind: "outbound",
        label: "proxy_eu",
        sublabel: "DE · Frankfurt IX",
        health: "healthy",
        tags: ["datapath: userspace", "146 ms"],
        active_flows: 1,
        total_flows: 12,
        upload_bytes: 12_800,
        download_bytes: 2_310_400,
        upload_rate_bps: 4_100,
        download_rate_bps: 480_000,
      },
      {
        id: "out:direct",
        column: "outbound",
        kind: "direct",
        label: "direct",
        sublabel: "eBPF fast path",
        health: "healthy",
        tags: ["datapath: kernel"],
        active_flows: 2,
        total_flows: 37,
        upload_bytes: 11_200,
        download_bytes: 526_200,
        upload_rate_bps: 1_840,
        download_rate_bps: 98_100,
      },
      {
        id: "out:block",
        column: "outbound",
        kind: "block",
        label: "block",
        sublabel: "Kernel drop",
        health: "degraded",
        tags: ["datapath: kernel"],
        active_flows: 0,
        total_flows: 6,
        upload_bytes: 512,
        download_bytes: 0,
        upload_rate_bps: 0,
        download_rate_bps: 0,
        blocked_flows: 6,
      },

      ...visibleDestinations,
    ],
    edges: [
      { id: "e-1", source: "src:dev:02:00:00:00:00:10", target: "pol:geosite-dev", active_flows: 1, total_flows: 26, upload_bytes: 48_320, download_bytes: 612_480, upload_rate_bps: 18_400, download_rate_bps: 245_000, verdict: "mitm", datapath: "mitm", mitm_flows: 1, ports: [{ port: 443, protocol: "tcp", l7: "h2", flows: 24, active_flows: 1 }, { port: 22, protocol: "tcp", l7: "ssh", flows: 2 }], rules: [longDipRule, "domain(geosite:github) -> proxy_jp"] },
      { id: "e-2", source: "src:dev:02:00:00:00:00:10", target: "pol:cloudflare-us", active_flows: 2, total_flows: 28, upload_bytes: 40_400, download_bytes: 373_660, upload_rate_bps: 15_600, download_rate_bps: 143_200, verdict: "mitm", datapath: "mitm", mitm_flows: 2, ports: [{ port: 443, protocol: "tcp", l7: "ws", flows: 16, active_flows: 1 }, { port: 443, protocol: "tcp", l7: "h2", flows: 12, active_flows: 1 }], rules: ["domain(suffix:cloudflare.com) -> proxy_us"] },
      { id: "e-3", source: "src:dev:02:00:00:00:00:24", target: "pol:geosite-dev", active_flows: 1, total_flows: 26, upload_bytes: 94_200, download_bytes: 4_820_000, upload_rate_bps: 22_000, download_rate_bps: 920_000, verdict: "proxy", datapath: "userspace", ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 26, active_flows: 1 }], rules: ["domain(geosite:dev) -> proxy_jp"] },
      { id: "e-4", source: "src:dev:02:00:00:00:00:24", target: "out:proxy_eu", active_flows: 1, total_flows: 12, upload_bytes: 12_800, download_bytes: 2_310_400, upload_rate_bps: 4_100, download_rate_bps: 480_000, verdict: "proxy", datapath: "userspace", ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 9, active_flows: 1 }, { port: 80, protocol: "tcp", l7: "http", flows: 3 }], rules: ["domain(suffix:debian.org) -> proxy_eu"] },
      { id: "e-5", source: "src:dev:02:00:00:00:00:33", target: "pol:direct-sg", active_flows: 1, total_flows: 18, upload_bytes: 6_400, download_bytes: 512_000, upload_rate_bps: 1_200, download_rate_bps: 96_000, verdict: "direct", datapath: "kernel", ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 18, active_flows: 1 }], rules: ["dip(geoip:sg) -> direct"] },
      { id: "e-6", source: "src:dev:02:00:00:00:00:33", target: "pol:block-ads", active_flows: 0, total_flows: 6, upload_bytes: 512, download_bytes: 0, upload_rate_bps: 0, download_rate_bps: 0, verdict: "block", datapath: "kernel", blocked_flows: 6, ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 6 }], rules: ["domain(geosite:category-ads-all) -> block"] },
      { id: "e-7", source: "src:dev:02:00:00:00:00:45", target: "pol:media-jp", active_flows: 1, total_flows: 14, upload_bytes: 34_100, download_bytes: 12_480_000, upload_rate_bps: 14_500, download_rate_bps: 2_840_000, verdict: "proxy", datapath: "userspace", ports: [{ port: 443, protocol: "udp", l7: "quic", flows: 12, active_flows: 1 }, { port: 443, protocol: "tcp", l7: "https", flows: 2 }], rules: ["client(media) -> proxy_jp"] },
      { id: "e-nas", source: "src:dev:02:00:00:00:00:52", target: "out:direct", active_flows: 2, total_flows: 31, upload_bytes: 18_400, download_bytes: 1_120_000, upload_rate_bps: 4_800, download_rate_bps: 180_000, verdict: "direct", datapath: "kernel", ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 24, active_flows: 2 }], rules: ["dip(geoip:sg) -> direct"] },
      { id: "e-ipad", source: "src:dev:02:00:00:00:00:61", target: "out:proxy_us", active_flows: 1, total_flows: 12, upload_bytes: 4_200, download_bytes: 280_000, upload_rate_bps: 900, download_rate_bps: 42_000, verdict: "proxy", datapath: "userspace", ports: [{ port: 443, protocol: "udp", l7: "quic", flows: 12, active_flows: 1 }], rules: ["domain(geosite:apple) -> proxy_us"] },
      { id: "e-local", source: "src:proc:coredns", target: "pol:direct-sg", active_flows: 1, total_flows: 19, upload_bytes: 4_800, download_bytes: 14_200, upload_rate_bps: 640, download_rate_bps: 2_100, verdict: "direct", datapath: "userspace", ports: [{ port: 53, protocol: "udp", l7: "dns", flows: 19, active_flows: 1 }], rules: ["pname(coredns) -> direct"] },

      { id: "e-8", source: "pol:geosite-dev", target: "out:proxy_jp", active_flows: 2, total_flows: 52, upload_bytes: 142_520, download_bytes: 5_432_480, upload_rate_bps: 40_400, download_rate_bps: 1_165_000, verdict: "proxy", datapath: "mixed", mitm_flows: 1, ports: [{ port: 443, protocol: "tcp", l7: "h2", flows: 50, active_flows: 2 }, { port: 22, protocol: "tcp", l7: "ssh", flows: 2 }], rules: ["domain(geosite:github) -> proxy_jp"] },
      { id: "e-9", source: "pol:media-jp", target: "out:proxy_jp", active_flows: 1, total_flows: 14, upload_bytes: 34_100, download_bytes: 12_480_000, upload_rate_bps: 14_500, download_rate_bps: 2_840_000, verdict: "proxy", datapath: "userspace", ports: [{ port: 443, protocol: "udp", l7: "quic", flows: 12, active_flows: 1 }], rules: ["client(media) -> proxy_jp"] },
      { id: "e-10", source: "pol:cloudflare-us", target: "out:proxy_us", active_flows: 2, total_flows: 28, upload_bytes: 40_400, download_bytes: 373_660, upload_rate_bps: 15_600, download_rate_bps: 143_200, verdict: "mitm", datapath: "mitm", mitm_flows: 2, ports: [{ port: 443, protocol: "tcp", l7: "ws", flows: 16, active_flows: 1 }], rules: ["domain(suffix:cloudflare.com) -> proxy_us"] },
      { id: "e-11", source: "pol:direct-sg", target: "out:direct", active_flows: 2, total_flows: 37, upload_bytes: 11_200, download_bytes: 526_200, upload_rate_bps: 1_840, download_rate_bps: 98_100, verdict: "direct", datapath: "kernel", ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 18, active_flows: 1 }, { port: 53, protocol: "udp", l7: "dns", flows: 19, active_flows: 1 }], rules: ["dip(geoip:sg) -> direct"] },
      { id: "e-12", source: "pol:block-ads", target: "out:block", active_flows: 0, total_flows: 6, upload_bytes: 512, download_bytes: 0, upload_rate_bps: 0, download_rate_bps: 0, verdict: "block", datapath: "kernel", blocked_flows: 6, ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 6 }], rules: ["domain(geosite:category-ads-all) -> block"] },

      { id: "e-13", source: "out:proxy_jp", target: "dst:dom:api.github.com", active_flows: 1, total_flows: 26, upload_bytes: 48_320, download_bytes: 612_480, upload_rate_bps: 18_400, download_rate_bps: 245_000, verdict: "mitm", datapath: "mitm", mitm_flows: 1, latency_ms: 28.5, ports: [{ port: 443, protocol: "tcp", l7: "h2", flows: 24, active_flows: 1 }, { port: 22, protocol: "tcp", l7: "ssh", flows: 2 }], rules: [longDipRule, "domain(geosite:github) -> proxy_jp"] },
      { id: "e-14", source: "out:proxy_jp", target: "dst:dom:registry.npmjs.org", active_flows: 1, total_flows: 26, upload_bytes: 94_200, download_bytes: 4_820_000, upload_rate_bps: 22_000, download_rate_bps: 920_000, verdict: "proxy", datapath: "userspace", latency_ms: 31.2, ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 26, active_flows: 1 }], rules: ["domain(geosite:dev) -> proxy_jp"] },
      { id: "e-15", source: "out:proxy_jp", target: "dst:dom:stream.media.jp", active_flows: 1, total_flows: 14, upload_bytes: 34_100, download_bytes: 12_480_000, upload_rate_bps: 14_500, download_rate_bps: 2_840_000, verdict: "proxy", datapath: "userspace", latency_ms: 24.0, ports: [{ port: 443, protocol: "udp", l7: "quic", flows: 12, active_flows: 1 }, { port: 443, protocol: "tcp", l7: "https", flows: 2 }], rules: ["client(media) -> proxy_jp"] },
      { id: "e-16", source: "out:proxy_us", target: "dst:dom:dash.cloudflare.com", active_flows: 2, total_flows: 28, upload_bytes: 40_400, download_bytes: 373_660, upload_rate_bps: 15_600, download_rate_bps: 143_200, verdict: "mitm", datapath: "mitm", mitm_flows: 2, latency_ms: 118.4, ports: [{ port: 443, protocol: "tcp", l7: "ws", flows: 16, active_flows: 1 }, { port: 443, protocol: "tcp", l7: "h2", flows: 12, active_flows: 1 }], rules: ["domain(suffix:cloudflare.com) -> proxy_us"] },
      { id: "e-17", source: "out:proxy_eu", target: "dst:dom:deb.debian.org", active_flows: 1, total_flows: 12, upload_bytes: 12_800, download_bytes: 2_310_400, upload_rate_bps: 4_100, download_rate_bps: 480_000, verdict: "proxy", datapath: "userspace", latency_ms: 146.0, ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 9, active_flows: 1 }, { port: 80, protocol: "tcp", l7: "http", flows: 3 }], rules: ["domain(suffix:debian.org) -> proxy_eu"] },
      { id: "e-18", source: "out:direct", target: "dst:dom:cdn.jsdelivr.net", active_flows: 2, total_flows: 37, upload_bytes: 11_200, download_bytes: 526_200, upload_rate_bps: 1_840, download_rate_bps: 98_100, verdict: "direct", datapath: "kernel", latency_ms: 12.1, ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 18, active_flows: 1 }, { port: 53, protocol: "udp", l7: "dns", flows: 19, active_flows: 1 }], rules: ["dip(geoip:sg) -> direct"] },
      { id: "e-19", source: "out:block", target: "dst:dom:ads.tracker.example", active_flows: 0, total_flows: 6, upload_bytes: 512, download_bytes: 0, upload_rate_bps: 0, download_rate_bps: 0, verdict: "block", datapath: "kernel", blocked_flows: 6, ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 6 }], rules: ["domain(geosite:category-ads-all) -> block"] },
      { id: "e-20", source: "out:proxy_us", target: "dst:dom:grpc.internal.dev", active_flows: 1, total_flows: 14, upload_bytes: 22_000, download_bytes: 89_500, upload_rate_bps: 8_400, download_rate_bps: 31_200, verdict: "mitm", datapath: "mitm", mitm_flows: 1, latency_ms: 112.0, ports: [{ port: 443, protocol: "tcp", l7: "grpc", flows: 14, active_flows: 1 }], rules: ["domain(suffix:internal.dev) -> proxy_us"] },
      { id: "e-21", source: "out:proxy_jp", target: "dst:dom:packages.docker.io", active_flows: 1, total_flows: 11, upload_bytes: 11_400, download_bytes: 940_000, upload_rate_bps: 3_200, download_rate_bps: 184_000, verdict: "proxy", datapath: "userspace", latency_ms: 36.4, ports: [{ port: 443, protocol: "tcp", l7: "https", flows: 11, active_flows: 1 }], rules: ["domain(geosite:docker) -> proxy_jp"] },
      { id: "e-22", source: "out:proxy_us", target: "dst:dom:api.openai.com", active_flows: 1, total_flows: 19, upload_bytes: 18_200, download_bytes: 420_000, upload_rate_bps: 5_100, download_rate_bps: 74_000, verdict: "proxy", datapath: "userspace", latency_ms: 109.2, ports: [{ port: 443, protocol: "tcp", l7: "h2", flows: 19, active_flows: 1 }], rules: ["domain(geosite:openai) -> proxy_us"] },
      { id: "e-23", source: "out:direct", target: "dst:dom:fonts.gstatic.com", active_flows: 1, total_flows: 9, upload_bytes: 2_800, download_bytes: 164_000, upload_rate_bps: 420, download_rate_bps: 28_000, verdict: "direct", datapath: "kernel", latency_ms: 14.5, ports: [{ port: 443, protocol: "udp", l7: "quic", flows: 9, active_flows: 1 }], rules: ["dip(geoip:sg) -> direct"] },
      ...extraEdges,
    ],
  };
  const contractedTargets: Record<string, string> = {
    "e-1": "out:proxy_jp",
    "e-2": "out:proxy_us",
    "e-3": "out:proxy_jp",
    "e-5": "out:direct",
    "e-6": "out:block",
    "e-7": "out:proxy_jp",
    "e-local": "out:direct",
  };
  response.contracted_edges = response.edges.flatMap(edge => {
    const target = contractedTargets[edge.id];
    return target ? [{ ...edge, id: `${edge.source}->${target}`, target }] : [];
  });
  return response;
}

function buildStats(
  state: ObserveMockState,
  window: ObserveStatsRequest["window"] = "15m",
  scoped = false,
): ObserveStatsResponse {
  const stepSeconds = window === "1m" ? 5 : window === "15m" ? 30 : window === "1h" ? 120 : 3600;
  const windowSeconds = window === "1m" ? 60 : window === "15m" ? 900 : window === "1h" ? 3600 : 86400;
  const count = 20;
  const series = Array.from({ length: count }, (_, idx) => {
    const wave = Math.sin(idx * 0.45) * 0.35 + 1;
    const proxyDown = Math.round(3_400_000 * wave);
    const directDown = Math.round(620_000 * (1.2 - 0.2 * Math.cos(idx * 0.5)));
    const proxyUp = Math.round(480_000 * wave);
    const directUp = Math.round(95_000 * (1.1 + 0.15 * Math.sin(idx * 0.3)));
    return {
      timestamp: new Date(BASE_TIME - (count - 1 - idx) * stepSeconds * 1000).toISOString(),
      upload_bps: proxyUp + directUp,
      download_bps: proxyDown + directDown,
      proxy_upload_bps: proxyUp,
      proxy_download_bps: proxyDown,
      direct_upload_bps: directUp,
      direct_download_bps: directDown,
      active_connections: 120 + Math.round(28 * wave),
      new_flows: 18 + Math.round(12 * wave),
      blocked_flows: idx % 3 === 0 ? 4 : 2,
    };
  });

  return {
    schema: 1,
    generation: state.capabilities.generation,
    observed_at: state.statsObservedAt ?? "2026-11-21T06:00:00Z",
    inbound_probes: state.topology?.inbound_probes,
    completed_through: state.capabilities.flow_history_size === 0 ? state.statsCompletedThrough ?? 0 : undefined,
    window: window || "15m",
    step_seconds: stepSeconds,
    ...(scoped ? { series_scoped: true } : {
      global_bytes: {
        upload_bytes: 2_000_000_000,
        download_bytes: 22_000_000_000,
        since: new Date(BASE_TIME - (windowSeconds - 5) * 1000).toISOString(),
        ...(window === "all" ? {} : { until: new Date(BASE_TIME).toISOString() }),
      },
    }),
    summary: {
      active_connections: 142,
      active_devices: 4,
      total_flows: 18_420,
      upload_bytes: 1_248_000_000,
      download_bytes: 18_960_000_000,
      upload_rate_bps: 575_000,
      download_rate_bps: 4_724_000,
      proxy_upload_bytes: 1_042_000_000,
      proxy_download_bytes: 16_280_000_000,
      direct_upload_bytes: 206_000_000,
      direct_download_bytes: 2_680_000_000,
      proxy_flows: 13_410,
      direct_flows: 4_692,
      blocked_flows: 318,
      mitm_flows: 2_140,
      countries: 10,
      ...state.statsSummary,
    },
    series,
    local_origin: {
      country_code: "HK",
      country_name: "Hong Kong",
      city: "Hong Kong",
      latitude: 22.3193,
      longitude: 114.1694,
    },
    geo: [
      { country_code: "US", country_name: "United States", continent_code: "NA", latitude: 37.0902, longitude: -95.7129, active_flows: 64, flows: 8_420, proxy_flows: 7_980, direct_flows: 310, blocked_flows: 130, upload_bytes: 540_000_000, download_bytes: 8_240_000_000 },
      { country_code: "JP", country_name: "Japan", continent_code: "AS", latitude: 36.2048, longitude: 138.2529, active_flows: 32, flows: 4_120, proxy_flows: 3_960, direct_flows: 140, blocked_flows: 20, upload_bytes: 260_000_000, download_bytes: 5_620_000_000 },
      { country_code: "DE", country_name: "Germany", continent_code: "EU", latitude: 51.1657, longitude: 10.4515, active_flows: 16, flows: 1_940, proxy_flows: 1_820, direct_flows: 100, blocked_flows: 20, upload_bytes: 112_000_000, download_bytes: 2_180_000_000 },
      { country_code: "SG", country_name: "Singapore", continent_code: "AS", latitude: 1.3521, longitude: 103.8198, active_flows: 14, flows: 1_680, proxy_flows: 420, direct_flows: 1_240, blocked_flows: 20, upload_bytes: 138_000_000, download_bytes: 1_460_000_000 },
      { country_code: "GB", country_name: "United Kingdom", continent_code: "EU", latitude: 55.3781, longitude: -3.436, active_flows: 6, flows: 820, proxy_flows: 640, direct_flows: 110, blocked_flows: 70, upload_bytes: 64_000_000, download_bytes: 610_000_000 },
      { country_code: "NL", country_name: "Netherlands", continent_code: "EU", latitude: 52.1326, longitude: 5.2913, active_flows: 4, flows: 490, proxy_flows: 450, direct_flows: 30, blocked_flows: 10, upload_bytes: 42_000_000, download_bytes: 340_000_000 },
      { country_code: "AU", country_name: "Australia", continent_code: "OC", latitude: -25.2744, longitude: 133.7751, active_flows: 2, flows: 310, proxy_flows: 220, direct_flows: 80, blocked_flows: 10, upload_bytes: 28_000_000, download_bytes: 210_000_000 },
      { country_code: "KR", country_name: "South Korea", continent_code: "AS", latitude: 35.9078, longitude: 127.7669, active_flows: 2, flows: 280, proxy_flows: 210, direct_flows: 60, blocked_flows: 10, upload_bytes: 24_000_000, download_bytes: 150_000_000 },
      { country_code: "FR", country_name: "France", continent_code: "EU", latitude: 46.2276, longitude: 2.2137, active_flows: 1, flows: 210, proxy_flows: 180, direct_flows: 20, blocked_flows: 10, upload_bytes: 22_000_000, download_bytes: 90_000_000 },
      { country_code: "CA", country_name: "Canada", continent_code: "NA", latitude: 56.1304, longitude: -106.3468, active_flows: 1, flows: 150, proxy_flows: 130, direct_flows: 12, blocked_flows: 8, upload_bytes: 18_000_000, download_bytes: 60_000_000 },
    ],
    node_locations: [
      { node_id: "node-tokyo", node_name: "Tokyo Edge 01", outbound: "proxy_jp", resolved_ip: "203.0.113.10", location: { country_code: "JP", country_name: "Japan", city: "Tokyo", latitude: 35.6762, longitude: 139.6503, asn: 2497, as_org: "IIJ" } },
      { node_id: "node-sjc", node_name: "San Jose Core", outbound: "proxy_us", resolved_ip: "203.0.113.20", location: { country_code: "US", country_name: "United States", city: "San Jose", latitude: 37.3382, longitude: -121.8863, asn: 13335, as_org: "Cloudflare" } },
      { node_id: "node-fra", node_name: "Frankfurt IX", outbound: "proxy_eu", resolved_ip: "203.0.113.30", location: { country_code: "DE", country_name: "Germany", city: "Frankfurt", latitude: 50.1109, longitude: 8.6821, asn: 24940, as_org: "Hetzner" } },
    ],
    arcs: [
      { direction: "outbound", source_country: "HK", source_lat: 22.3193, source_lon: 114.1694, via_country: "JP", via_lat: 35.6762, via_lon: 139.6503, via_node_id: "node-tokyo", via_node_name: "Tokyo Edge 01", dest_country: "US", dest_lat: 37.7749, dest_lon: -122.4194, verdict: "proxy", active_flows: 42, flows: 5_210, upload_bytes: 340_000_000, download_bytes: 6_120_000_000 },
      { direction: "outbound", source_country: "HK", source_lat: 22.3193, source_lon: 114.1694, via_country: "JP", via_lat: 35.6762, via_lon: 139.6503, via_node_id: "node-tokyo", via_node_name: "Tokyo Edge 01", dest_country: "JP", dest_lat: 35.6762, dest_lon: 139.6503, verdict: "proxy", active_flows: 32, flows: 4_120, upload_bytes: 260_000_000, download_bytes: 5_620_000_000 },
      { direction: "outbound", source_country: "HK", source_lat: 22.3193, source_lon: 114.1694, via_country: "US", via_lat: 37.3382, via_lon: -121.8863, via_node_id: "node-sjc", via_node_name: "San Jose Core", dest_country: "US", dest_lat: 37.3861, dest_lon: -122.0839, verdict: "proxy", active_flows: 22, flows: 3_210, upload_bytes: 200_000_000, download_bytes: 2_120_000_000 },
      { direction: "outbound", source_country: "HK", source_lat: 22.3193, source_lon: 114.1694, via_country: "DE", via_lat: 50.1109, via_lon: 8.6821, via_node_id: "node-fra", via_node_name: "Frankfurt IX", dest_country: "DE", dest_lat: 50.1109, dest_lon: 8.6821, verdict: "proxy", active_flows: 16, flows: 1_940, upload_bytes: 112_000_000, download_bytes: 2_180_000_000 },
      { direction: "outbound", source_country: "HK", source_lat: 22.3193, source_lon: 114.1694, dest_country: "SG", dest_lat: 1.3521, dest_lon: 103.8198, verdict: "direct", active_flows: 14, flows: 1_680, upload_bytes: 138_000_000, download_bytes: 1_460_000_000 },
      { direction: "outbound", source_country: "HK", source_lat: 22.3193, source_lon: 114.1694, dest_country: "GB", dest_lat: 51.5072, dest_lon: -0.1276, verdict: "block", active_flows: 0, flows: 70, upload_bytes: 512_000, download_bytes: 0 },
    ],
    top_outbounds: [
      { key: "proxy_jp", label: "proxy_jp", sublabel: "Tokyo Edge 01", active_flows: 74, flows: 9_330, upload_bytes: 600_000_000, download_bytes: 11_740_000_000 },
      { key: "proxy_us", label: "proxy_us", sublabel: "San Jose Core", active_flows: 36, flows: 3_810, upload_bytes: 250_000_000, download_bytes: 2_820_000_000 },
      { key: "proxy_eu", label: "proxy_eu", sublabel: "Frankfurt IX", active_flows: 18, flows: 2_270, upload_bytes: 192_000_000, download_bytes: 2_540_000_000 },
      { key: "direct", label: "direct", sublabel: "eBPF fast path", active_flows: 14, flows: 2_692, upload_bytes: 206_000_000, download_bytes: 1_860_000_000 },
    ],
    top_nodes: [
      { key: "node-tokyo", label: "Tokyo Edge 01", sublabel: "proxy_jp · Tokyo, JP", country_code: "JP", active_flows: 74, flows: 9_330, upload_bytes: 600_000_000, download_bytes: 11_740_000_000 },
      { key: "node-sjc", label: "San Jose Core", sublabel: "proxy_us · San Jose, US", country_code: "US", active_flows: 36, flows: 3_810, upload_bytes: 250_000_000, download_bytes: 2_820_000_000 },
      { key: "node-fra", label: "Frankfurt IX", sublabel: "proxy_eu · Frankfurt, DE", country_code: "DE", active_flows: 18, flows: 2_270, upload_bytes: 192_000_000, download_bytes: 2_540_000_000 },
    ],
    top_devices: [
      { key: "02:00:00:00:00:45", label: "apple-tv", sublabel: "192.168.1.45", active_flows: 18, flows: 2_120, upload_bytes: 94_000_000, download_bytes: 8_940_000_000 },
      { key: "02:00:00:00:00:24", label: "workstation-linux", sublabel: "192.168.1.24", active_flows: 52, flows: 7_420, upload_bytes: 612_000_000, download_bytes: 5_810_000_000 },
      { key: "02:00:00:00:00:10", label: "macbook-pro", sublabel: "192.168.1.10", active_flows: 48, flows: 6_180, upload_bytes: 428_000_000, download_bytes: 3_240_000_000 },
      { key: "02:00:00:00:00:33", label: "iphone-16", sublabel: "192.168.1.33", active_flows: 24, flows: 2_700, upload_bytes: 114_000_000, download_bytes: 970_000_000 },
    ],
    top_domains: [
      { key: "stream.media.jp", label: "stream.media.jp", sublabel: "JP · AS2914", country_code: "JP", active_flows: 14, flows: 1_240, upload_bytes: 72_000_000, download_bytes: 8_420_000_000 },
      { key: "registry.npmjs.org", label: "registry.npmjs.org", sublabel: "US · AS13335", country_code: "US", active_flows: 26, flows: 3_620, upload_bytes: 280_000_000, download_bytes: 3_860_000_000 },
      { key: "deb.debian.org", label: "deb.debian.org", sublabel: "DE · AS54113", country_code: "DE", active_flows: 12, flows: 1_510, upload_bytes: 84_000_000, download_bytes: 1_940_000_000 },
      { key: "api.github.com", label: "api.github.com", sublabel: "US · AS36459", country_code: "US", active_flows: 18, flows: 2_480, upload_bytes: 162_000_000, download_bytes: 1_120_000_000 },
    ],
    top_processes: [
      { key: "pnpm", label: "pnpm", active_flows: 26, flows: 3_620, upload_bytes: 280_000_000, download_bytes: 3_860_000_000 },
      { key: "gh", label: "gh", active_flows: 18, flows: 2_480, upload_bytes: 162_000_000, download_bytes: 1_120_000_000 },
    ],
  };
}

function buildFlowDetail(state: ObserveMockState, id: string): FlowDetailResponse | null {
  const flow = state.flows.find(f => f.id === id || String(f.flow_id) === id);
  if (!flow) return null;

  const correlatedDNS = state.dnsQueries.filter(
    q =>
      (flow.domain && q.qname.toLowerCase() === flow.domain.toLowerCase()) ||
      (q.answer_ips?.includes(flow.dest_ip) ?? false),
  );
  const relatedFlows = state.flows.filter(
    other =>
      other.id !== flow.id &&
      ((flow.mac && other.mac === flow.mac) ||
        (flow.domain && other.domain === flow.domain) ||
        other.dest_ip === flow.dest_ip),
  );
  const linkedL7 = state.l7Exchanges.filter(ex => ex.flow_id === flow.flow_id);

  return {
    schema: 1,
    generation: state.capabilities.generation,
    observed_at: "2026-11-21T06:00:00Z",
    flow,
    l7_exchanges: linkedL7,
    dns_queries: correlatedDNS,
    domain_evidence: [
      {
        domain: flow.domain || flow.sni || "edge.example.net",
        ip: flow.dest_ip,
        last_seen: "2026-11-21T05:59:58Z",
        ttl_seconds: 60,
        stale: false,
        sources: ["dns", "sni"],
      },
      ...(flow.flow_id === "101"
        ? [
            {
              domain: "uploads.github.com",
              ip: flow.dest_ip,
              last_seen: "2026-11-21T05:58:12Z",
              ttl_seconds: 300,
              stale: false,
              sources: ["dns"],
            },
          ]
        : []),
    ],
    network: {
      in_interface: "br-lan",
      phys_in_interface: "eth1",
      ifindex: 5,
      physinif: 2,
      mark: 0x100,
      dscp: 18,
      ip_version: flow.ip_version,
      origin: "lan",
      original_outbound: flow.flow_id === "101" ? "proxy_sg" : flow.outbound,
      dial_target: `${flow.dest_ip}:${flow.dest_port}`,
      failover: flow.flow_id === "101",
    },
    keylog: flow.has_keylog
      ? {
          available: true,
          handshake_count: 2,
          legs: ["mitm_downstream", "mitm_upstream", "proxy_outbound"],
          client_randoms: [
            "4f91c2a0b83e71d4e2058891ac4f02d11a7c9e64083f22b19d66e50134c8ab12",
          ],
        }
      : { available: false, handshake_count: 0 },
    related_flows: relatedFlows,
  };
}

function buildFlowExplain(state: ObserveMockState, id: string): FlowExplainResponse | null {
  const flow = state.flows.find(f => f.id === id || String(f.flow_id) === id);
  if (!flow) return null;
  const originalGeneration = flow.rule?.generation ?? state.capabilities.generation;
  const drifted = originalGeneration !== state.capabilities.generation;
  return {
    schema: 1,
    flow_id: flow.id,
    flow,
    original_generation: originalGeneration,
    current_generation: state.capabilities.generation,
    drifted,
    original_rule: flow.rule,
    l7_plugin_steps: flow.flow_id === "101" ? state.l7Details["l7-501"]?.plugin_steps : undefined,
    explain: {
      schema: 1,
      generation: state.capabilities.generation,
      observed_at: "2026-11-21T06:00:00Z",
      context: [
        { name: "mac", value: flow.mac || "02:00:00:00:00:10", source: "request" },
        { name: "source_ip", value: flow.source_ip, source: "request" },
        { name: "domain", value: flow.domain || flow.dest_ip, source: "request" },
      ],
      current: {
        decision: {
          complete: true,
          verdict: flow.verdict === "direct" ? "kernel_direct" : flow.verdict === "block" ? "block" : "userspace",
          outbound: flow.outbound || "proxy_jp",
          rule_id: flow.rule?.rule_id || "routing/12",
          policy: flow.rule?.policy || "main",
          targets: [`${flow.dest_ip}:${flow.dest_port}`],
          mark: 0,
          must: false,
        },
        steps: [
          {
            id: "routing/01",
            stage: "kernel",
            expression: "dip(224.0.0.0/3, 'ff00::/8') -> direct",
            status: "skipped",
            match: "no_match",
            reason: "predicate_false",
          },
          {
            id: flow.rule?.rule_id || "routing/12",
            stage: flow.datapath === "kernel" ? "kernel" : "userspace",
            expression: flow.rule?.expression || `domain(${flow.domain || flow.dest_ip}) -> ${flow.outbound}`,
            status: "selected",
            match: "match",
            reason: "terminal_decision",
          },
        ],
        domains: [],
        outbounds: [],
        notes: [drifted ? "Flow was routed under an earlier config generation." : "Live rule matches captured routing decision."],
      },
    },
  };
}

export async function handleObserveRequest(
  req: IncomingMessage,
  res: ServerResponse,
  state: ObserveMockState,
  access: { admin: boolean; loginRequired: boolean; denied: boolean; enabled: boolean },
  rawBody: string,
): Promise<boolean> {
  const url = req.url || "/";
  if (!url.startsWith("/api/moon")) return false;

  const json = (data: unknown, status = 200) => {
    res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    res.end(JSON.stringify(data));
  };

  const method = req.method || "GET";
  const body = rawBody ? JSON.parse(rawBody) : undefined;
  state.requests.push({ method, path: url, body });
  if (!access.enabled) {
    json({ error: "Not found" }, 404);
    return true;
  }
  if (access.denied) {
    json({ error: "Access denied" }, 403);
    return true;
  }
  if (access.loginRequired) {
    json({ error: "Administrator access required" }, 401);
    return true;
  }
  if (!access.admin) {
    json({ error: "Administrator access required" }, 403);
    return true;
  }

  if (method === "GET" && url === "/api/moon/capabilities") {
    json(state.capabilities);
    return true;
  }

  if (method === "PUT" && url === "/api/moon/settings") {
    const patch = (body || {}) as ObserveSettingsRequest;
    if (typeof patch.kernel_flow_events === "boolean") {
      state.capabilities = {
        ...state.capabilities,
        kernel_flow_events_configured: patch.kernel_flow_events,
        kernel_flow_events_enabled: patch.kernel_flow_events,
      };
    }
    json(state.capabilities);
    return true;
  }

  if (method === "POST" && url === "/api/moon/stream") {
    const streamReq = (body || {}) as ObserveStreamRequest;
    const channels = new Set(streamReq.channels?.length ? streamReq.channels : ["flows"]);
    res.writeHead(200, {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Accel-Buffering": "no",
    });
    let seq = 1;
    const send = (ev: Omit<ObserveStreamEvent, "seq" | "timestamp">) => {
      const frame: ObserveStreamEvent = { seq: seq++, timestamp: state.statsObservedAt ?? "2026-11-21T06:00:00Z", ...ev };
      res.write(`id: ${frame.seq}\ndata: ${JSON.stringify(frame)}\n\n`);
    };
    if (channels.has("flows")) {
      const filter = streamReq.filter as FlowFilter | undefined;
      for (const flow of state.flows) {
        if (!filter || matchesFlow(flow, filter)) {
          send({ type: "flow_open", flow });
        }
      }
    }
    if (channels.has("keylog_status")) send({ type: "keylog_status", keylog_status: state.keylog });
    if (channels.has("topology")) {
      send({
        type: "topology",
        topology: buildTopology(state, streamReq.window || "15m", streamReq.topology_column_limits),
      });
    }
    if (channels.has("stats") && !(state.holdDeviceStats && streamReq.filter?.macs?.includes(state.holdDeviceStats.mac))) {
      const hasFilter = Boolean(streamReq.filter && Object.keys(streamReq.filter).filter(k => k !== "window").length > 0);
      send({ type: "stats", stats: buildStats(state, streamReq.window || "15m", hasFilter) });
    }
    res.write(": keepalive\n\n");
    state.activeStreams.add(res);
    res.once("close", () => {
      state.activeStreams.delete(res);
    });
    return true;
  }

  if (method === "POST" && url === "/api/moon/flows/query") {
    const query = (body || {}) as FlowQueryRequest;
    const matched = query.filter ? state.flows.filter(f => matchesFlow(f, query.filter!)) : state.flows;
    const counts = state.deviceFlowCounts && query.filter?.macs?.includes(state.deviceFlowCounts.mac) ? state.deviceFlowCounts : undefined;
    const response: FlowQueryResponse = {
      schema: 1,
      generation: state.capabilities.generation,
      observed_at: "2026-11-21T06:00:00Z",
      total: counts?.total ?? matched.length,
      active: counts?.active ?? matched.filter(f => f.state === "active").length,
      flows: matched,
    };
    json(response);
    return true;
  }

  const explainMatch = url.match(/^\/api\/moon\/flows\/([^/]+)\/explain$/);
  if (method === "POST" && explainMatch) {
    const id = decodeURIComponent(explainMatch[1]!);
    const explained = buildFlowExplain(state, id);
    if (!explained) {
      json({ error: "Flow not found" }, 404);
      return true;
    }
    json(explained);
    return true;
  }

  const flowDetailMatch = url.match(/^\/api\/moon\/flows\/([^/]+)$/);
  if (method === "GET" && flowDetailMatch) {
    const id = decodeURIComponent(flowDetailMatch[1]!);
    const detail = buildFlowDetail(state, id);
    if (!detail) {
      json({ error: "Flow not found" }, 404);
      return true;
    }
    json(detail);
    return true;
  }

  if (method === "POST" && url === "/api/moon/dns/query") {
    const query = (body || {}) as DNSQueryRequest;
    const matched = query.filter
      ? state.dnsQueries.filter(q => matchesDNSQuery(q, query.filter!))
      : state.dnsQueries;
    const response: DNSQueryResponse = {
      schema: 1,
      observed_at: "2026-11-21T06:00:00Z",
      total: matched.length,
      queries: matched,
    };
    json(response);
    return true;
  }

  if (method === "POST" && url === "/api/moon/stats") {
    const reqBody = (body || {}) as ObserveStatsRequest;
    if (state.holdDeviceStats && reqBody.filter?.macs?.includes(state.holdDeviceStats.mac)) {
      const hold = state.holdDeviceStats;
      hold.started();
      await hold.release;
      json({ error: "Device statistics unavailable" }, 500);
      return true;
    }
    const hasFilter = Boolean(reqBody.filter && Object.keys(reqBody.filter).filter(k => k !== "window").length > 0);
    json(buildStats(state, reqBody.window || "15m", hasFilter));
    return true;
  }

  if (method === "POST" && url === "/api/moon/topology") {
    const reqBody = (body || {}) as TopologyRequest;
    json(buildTopology(state, reqBody.window || "15m", reqBody.column_limits));
    return true;
  }

  if (method === "POST" && url === "/api/moon/l7/query") {
    const query = (body || {}) as L7QueryRequest;
    let exchanges = state.l7Exchanges;
    if (query.filter?.flow_id) {
      exchanges = exchanges.filter(e => e.flow_id === query.filter!.flow_id);
    }
    const response: L7QueryResponse = {
      schema: 1,
      observed_at: "2026-11-21T06:00:00Z",
      total: exchanges.length,
      exchanges,
    };
    json(response);
    return true;
  }

  const l7BodyMatch = url.match(/^\/api\/moon\/l7\/([^/]+)\/body$/);
  if (method === "GET" && l7BodyMatch) {
    const id = decodeURIComponent(l7BodyMatch[1]!);
    if (state.holdL7Body && state.holdL7Body.id === id) {
      const hold = state.holdL7Body;
      state.holdL7Body = null;
      hold.started();
      await hold.release;
    }
    const payload = state.l7Bodies[id];
    if (!payload) {
      json({ error: "L7 body not found" }, 404);
      return true;
    }
    json(payload);
    return true;
  }

  const l7DetailMatch = url.match(/^\/api\/moon\/l7\/([^/]+)$/);
  if (method === "GET" && l7DetailMatch) {
    const id = decodeURIComponent(l7DetailMatch[1]!);
    const detail = state.l7Details[id];
    if (!detail) {
      json({ error: "L7 exchange not found" }, 404);
      return true;
    }
    json(detail);
    return true;
  }

  if (url === "/api/moon/inspect") {
    if (method === "GET") {
      const snapshot = state.inspect;
      if (state.holdInspectRead) {
        const hold = state.holdInspectRead;
        state.holdInspectRead = undefined;
        hold.started();
        await hold.release;
      }
      json(snapshot);
      return true;
    }
    if (method === "PUT") {
      const cfg = (body || {}) as InspectUpdateRequest;
      const nextEnabled = typeof cfg.enabled === "boolean" ? cfg.enabled : state.inspect.config.enabled;
      state.inspect = {
        ...state.inspect,
        active: Boolean(nextEnabled && state.inspect.mitm_enabled),
        config: { ...state.inspect.config, ...cfg, enabled: nextEnabled },
      };
      state.capabilities = { ...state.capabilities, inspect_enabled: state.inspect.active };
      json(state.inspect);
      return true;
    }
  }

  if (method === "POST" && url === "/api/moon/l7/export") {
    const reqBody = (body || {}) as {
      exchange_ids?: string[];
      filter?: { flow_id?: string; hosts?: string[] };
      format?: "har" | "jsonl";
      include_bodies?: boolean;
      limit?: number;
    };
    const idSet = reqBody.exchange_ids ? new Set(reqBody.exchange_ids) : null;
    const missingId = reqBody.exchange_ids?.find(id => !state.l7Exchanges.some(ex => ex.id === id));
    if (missingId) {
      json({ error: `selected L7 exchange "${missingId}" is no longer retained` }, 409);
      return true;
    }
    let items = state.l7Exchanges.filter(ex => {
      if (idSet) return idSet.has(ex.id);
      if (reqBody.filter?.flow_id && ex.flow_id !== reqBody.filter.flow_id) return false;
      if (reqBody.filter?.hosts?.length && !reqBody.filter.hosts.includes(ex.host)) return false;
      return true;
    });
    if (reqBody.limit && reqBody.limit > 0) items = items.slice(0, reqBody.limit);
    const format = reqBody.format ?? "har";
    if (format === "jsonl") {
      const lines = items.map(ex => JSON.stringify({
        exchange: ex,
        ...(reqBody.include_bodies && state.l7Bodies[ex.id] ? { body: state.l7Bodies[ex.id] } : {}),
      }));
      res.writeHead(200, { "Content-Type": "application/x-ndjson", "Cache-Control": "no-store" });
      res.end(lines.join("\n") + (lines.length ? "\n" : ""));
      return true;
    }
    const har = {
      log: {
        version: "1.2",
        entries: items.map(ex => ({
          _id: ex.id,
          _flow_id: ex.flow_id,
          request: {
            method: ex.method,
            url: ex.url || `${ex.scheme || "https"}://${ex.host}${ex.path || "/"}`,
            postData: reqBody.include_bodies && state.l7Bodies[ex.id]?.request
              ? { text: state.l7Bodies[ex.id]!.request!.data }
              : undefined,
          },
          response: {
            status: ex.status ?? 0,
            content: {
              text: reqBody.include_bodies && state.l7Bodies[ex.id]?.response
                ? state.l7Bodies[ex.id]!.response!.data
                : undefined,
            },
          },
        })),
      },
    };
    res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    res.end(JSON.stringify(har));
    return true;
  }

  if (url === "/api/moon/keylog") {
    if (method === "GET") {
      json(state.keylog);
      return true;
    }
    if (method === "PUT") {
      const patch = (body || {}) as KeylogUpdateRequest;
      if (patch.legs?.length === 0) {
        json({ error: "Select at least one keylog leg" }, 400);
        return true;
      }
      state.keylog = {
        ...state.keylog,
        ...(typeof patch.enabled === "boolean" ? { enabled: patch.enabled } : {}),
        ...(Array.isArray(patch.legs) ? { legs: patch.legs } : {}),
      };
      state.capabilities = { ...state.capabilities, keylog_enabled: state.keylog.enabled };
      json(state.keylog);
      return true;
    }
    if (method === "DELETE") {
      state.keylog = { ...state.keylog, ring_used: 0, ring_bytes: 0 };
      json(state.keylog);
      return true;
    }
  }

  if (method === "POST" && url === "/api/moon/keylog/export") {
    const content = [
      "# dae NSS SSLKEYLOG export (mock fixture)",
      "CLIENT_HANDSHAKE_TRAFFIC_SECRET 4f91c2a0b83e71d4e2058891ac4f02d11a7c9e64083f22b19d66e50134c8ab12 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "SERVER_HANDSHAKE_TRAFFIC_SECRET 4f91c2a0b83e71d4e2058891ac4f02d11a7c9e64083f22b19d66e50134c8ab12 fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
      "CLIENT_TRAFFIC_SECRET_0 4f91c2a0b83e71d4e2058891ac4f02d11a7c9e64083f22b19d66e50134c8ab12 aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
      "",
    ].join("\n");
    res.writeHead(200, {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Disposition": 'attachment; filename="dae-sslkeylog.txt"',
    });
    res.end(content);
    return true;
  }

  json({ error: "Not found" }, 404);
  return true;
}
