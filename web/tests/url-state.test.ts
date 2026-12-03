import { decodeOverviewParams, encodeOverviewParams, formatHashLocation, parseHashLocation } from "../src/shell-url.ts";
import assert from "node:assert/strict";
import test from "node:test";
import {
  DEFAULT_OBSERVE_LIVE_SETTINGS,
  DEFAULT_OBSERVE_TRAFFIC_SETTINGS,
  DEFAULT_OBSERVE_WINDOW,
  decodeObserveParams,
  encodeObserveParams,
  type ObserveURLState,
} from "../src/url-state.ts";

test("parseHashLocation and formatHashLocation preserve query params across routes and aliases", () => {
  assert.deepEqual(
    (() => {
      const parsed = parseHashLocation("");
      return {
        route: parsed.route,
        qs: parsed.params.toString(),
        canonicalize: parsed.canonicalize,
        invalid: parsed.invalid,
      };
    })(),
    { route: "overview", qs: "", canonicalize: false, invalid: false },
  );

  const alias = parseHashLocation("#observe?dp=userspace&w=1h");
  assert.equal(alias.route, "observe/topology");
  assert.equal(alias.canonicalize, true);
  assert.equal(alias.invalid, false);
  assert.equal(alias.params.get("dp"), "userspace");
  assert.equal(alias.params.get("w"), "1h");
  assert.equal(formatHashLocation(alias.route, alias.params), "#observe/topology?dp=userspace&w=1h");

  const valid = parseHashLocation("#observe/traffic?map=2d&arcs=top60");
  assert.equal(valid.route, "observe/traffic");
  assert.equal(valid.canonicalize, false);
  assert.equal(valid.invalid, false);
  assert.equal(valid.params.get("map"), "2d");
  assert.equal(valid.params.get("arcs"), "top60");

  const invalid = parseHashLocation("#does/not/exist?foo=bar");
  assert.equal(invalid.route, "overview");
  assert.equal(invalid.canonicalize, true);
  assert.equal(invalid.invalid, true);
  assert.equal(invalid.params.toString(), "");

  assert.equal(formatHashLocation("overview", new URLSearchParams()), "#overview");
  assert.equal(formatHashLocation("observe/topology", new URLSearchParams()), "#observe/topology");
  assert.equal(formatHashLocation("explain", new URLSearchParams()), "#explain");
  const explainRoute = parseHashLocation("#explain");
  assert.equal(explainRoute.route, "explain");
  assert.equal(explainRoute.canonicalize, false);
  assert.equal(explainRoute.invalid, false);
});

test("Overview URL codec omits defaults and round-trips non-default settings", () => {
  assert.equal(
    encodeOverviewParams({ scope: "device", window: "1m", chart: "direction" }).toString(),
    "",
  );
  assert.equal(
    encodeOverviewParams({ scope: "device", window: "1m", top: "domains", chart: "direction" }).toString(),
    "",
  );
  assert.equal(
    encodeOverviewParams({ scope: "device", window: "1m", top: "devices", chart: "direction" }).toString(),
    "",
  );
  assert.equal(
    encodeOverviewParams({ scope: "global", window: "1m", top: "devices", chart: "direction" }).toString(),
    "scope=global",
  );

  const encoded = encodeOverviewParams({
    scope: "global",
    window: "1h",
    top: "countries",
    chart: "datapath",
  });
  assert.equal(encoded.toString(), "scope=global&w=1h&top=countries&chart=datapath");
  assert.deepEqual(decodeOverviewParams(encoded), {
    scope: "global",
    window: "1h",
    top: "countries",
    chart: "datapath",
  });

  const deviceNodes = encodeOverviewParams({
    scope: "device",
    window: "24h",
    top: "nodes",
    chart: "direction",
  });
  assert.equal(deviceNodes.toString(), "w=24h&top=nodes");
  assert.deepEqual(decodeOverviewParams(deviceNodes), {
    scope: "device",
    window: "24h",
    top: "nodes",
    chart: "direction",
  });

  // Malformed parameters fall back cleanly to defaults.
  assert.deepEqual(
    decodeOverviewParams(new URLSearchParams("scope=bogus&w=99d&top=unknown&chart=pie")),
    { scope: "device", window: "1m", chart: "direction" },
  );
  assert.deepEqual(
    decodeOverviewParams(new URLSearchParams("scope=device&top=devices")),
    { scope: "device", window: "1m", chart: "direction" },
  );
});

test("Observe URL codec omits all defaults cleanly per section", () => {
  const defaultState: ObserveURLState = {
    window: DEFAULT_OBSERVE_WINDOW,
    filter: {},
    live: { ...DEFAULT_OBSERVE_LIVE_SETTINGS },
    traffic: { ...DEFAULT_OBSERVE_TRAFFIC_SETTINGS },
  };
  assert.equal(encodeObserveParams(defaultState).toString(), "");
  assert.equal(encodeObserveParams(defaultState, "topology").toString(), "");
  assert.equal(encodeObserveParams(defaultState, "flows").toString(), "");
  assert.equal(encodeObserveParams(defaultState, "traffic").toString(), "");
  // #observe/inspect defaults logMode to "l7", so mode=l7 must be omitted on inspect.
  assert.equal(
    encodeObserveParams(
      { ...defaultState, live: { ...DEFAULT_OBSERVE_LIVE_SETTINGS, logMode: "l7" } },
      "inspect",
    ).toString(),
    "",
  );
  assert.equal(decodeObserveParams(new URLSearchParams(), "inspect").live.logMode, "l7");
  assert.equal(decodeObserveParams(new URLSearchParams(), "topology").live.logMode, "all");
});

test("Observe shares pinned terms and predicates independently from an unfinished draft", () => {
  const filter = {
    search: "first phrase", search_terms: ["second & third"], exclude: { search: "one", search_terms: ["two"] },
    expr: "dport(443)", expressions: ["pname(Curl)", "pname(curl)"],
  };
  const draft = "  domain(suffix: 测试";
  for (const section of ["topology", "traffic"] as const) {
    const encoded = encodeObserveParams({ filter, draft }, section);
    assert.deepEqual(encoded.getAll("q"), ["first phrase", "second & third"]);
    assert.deepEqual(encoded.getAll("expr"), ["dport(443)", "pname(Curl)", "pname(curl)"]);
    assert.deepEqual(encoded.getAll("x_q"), ["one", "two"]);
    const decoded = decodeObserveParams(parseHashLocation(formatHashLocation(`observe/${section}`, encoded)).params, section);
    assert.deepEqual(decoded.filter, filter);
    assert.equal(decoded.draft, draft);
  }
  assert.deepEqual(decodeObserveParams(new URLSearchParams("q=legacy&expr=dport(53)")).filter,
    { search: "legacy", expr: "dport(53)" });
});

test("Observe URL codec losslessly round-trips ALL include & exclude dimensions, IPv6, full: domains, DSL expr, and view settings", () => {
  const fullState: ObserveURLState = {
    window: "1h",
    filter: {
      verdicts: ["proxy", "block"],
      datapaths: ["userspace", "mitm"],
      protocols: ["tcp", "udp"],
      outbounds: ["proxy_jp", "proxy,special"],
      nodes: ["Tokyo → IPv6", "SG-01"],
      device_ids: ["bc:24:11:92:65:fe", "fd00::3"],
      macs: ["bc:24:11:92:65:fe", "02:00:00:00:00:10"],
      source_ips: ["192.168.1.10", "fd00:1234::10"],
      dest_ips: ["1.1.1.1", "2606:4700:4700::1111"],
      ports: [443, 8443],
      dest_ports: [853],
      domains: ["full:api.github.com", "regexp:^edge-[0-9]+\\.example\\.com$", "cloudflare.com"],
      processes: ["curl", "systemd-resolved"],
      countries: ["US", "JP"],
      asns: [13335, 15169],
      l7_protocols: ["h2", "ws"],
      active_only: true,
      mitm_only: true,
      has_domain: false,
      search: "github api, v2",
      expr: 'domain(suffix: google.com) && !dip(geoip:cn) && l4proto(tcp)',
      since: "2026-11-21T05:00:00.000Z",
      until: "2026-11-21T06:00:00.000Z",
      exclude: {
        verdicts: ["direct"],
        datapaths: ["kernel"],
        protocols: ["udp"],
        outbounds: ["direct"],
        nodes: ["Backup Node"],
        device_ids: ["fe80::3"],
        macs: ["aa:bb:cc:dd:ee:ff"],
        source_ips: ["fe80::1"],
        dest_ips: ["224.0.0.251"],
        ports: [5353, 1900],
        dest_ports: [53],
        domains: ["full:telemetry.example.com", "suffix:local"],
        processes: ["avahi-daemon"],
        countries: ["CN"],
        asns: [4134],
        l7_protocols: ["grpc"],
        has_domain: true,
        search: "mdns noise",
      },
    },
    live: {
      showPolicy: true,
      destGroupBy: "geo",
      splitMode: "stack",
      logCollapsed: true,
      logMode: "dns",
      sortMode: "rate",
    },
    traffic: {
      mapMode: "2d",
      arcBudget: "top60",
      seriesMode: "datapath",
    },
  };

  const encoded = encodeObserveParams(fullState);
  const hash = formatHashLocation("observe/topology", encoded);
  const reparsed = parseHashLocation(hash);
  assert.equal(reparsed.route, "observe/topology");
  const decoded = decodeObserveParams(reparsed.params);
  assert.deepEqual(decoded, fullState);

  // Repeated params preserve values containing commas, colons, spaces, and regexes.
  assert.deepEqual(encoded.getAll("src"), ["192.168.1.10", "fd00:1234::10"]);
  assert.deepEqual(encoded.getAll("dom"), [
    "full:api.github.com",
    "regexp:^edge-[0-9]+\\.example\\.com$",
    "cloudflare.com",
  ]);
  assert.equal(encoded.get("has_dom"), "0");
  assert.equal(encoded.get("x_has_dom"), "1");
  assert.equal(encoded.get("rules"), "1");
  assert.equal(encoded.get("group"), "geo");
  assert.equal(encoded.get("split"), "stack");
  assert.equal(encoded.get("log"), "0");
  assert.equal(encoded.get("mode"), "dns");
  assert.equal(encoded.get("sort"), "rate");
  assert.equal(encoded.get("map"), "2d");
  assert.equal(encoded.get("arcs"), "top60");
  assert.equal(encoded.get("chart"), "datapath");

  // Section-scoped encoding keeps Live-only params out of Traffic & Map and vice versa.
  const liveOnly = encodeObserveParams(fullState, "topology");
  assert.equal(liveOnly.get("rules"), "1");
  assert.equal(liveOnly.get("group"), "geo");
  assert.equal(liveOnly.get("sort"), "rate");
  assert.equal(liveOnly.get("map"), null);
  assert.equal(liveOnly.get("arcs"), null);
  assert.equal(liveOnly.get("chart"), null);

  const trafficOnly = encodeObserveParams(fullState, "traffic");
  assert.equal(trafficOnly.get("map"), "2d");
  assert.equal(trafficOnly.get("arcs"), "top60");
  assert.equal(trafficOnly.get("chart"), "datapath");
  assert.equal(trafficOnly.get("rules"), null);
  assert.equal(trafficOnly.get("group"), null);
  assert.equal(trafficOnly.get("split"), null);
  assert.equal(trafficOnly.get("log"), null);
  assert.equal(trafficOnly.get("mode"), null);
  assert.equal(trafficOnly.get("sort"), null);
  // Shared window & filters remain intact across tabs!
  assert.equal(trafficOnly.get("w"), "1h");
  assert.deepEqual(trafficOnly.getAll("dp"), ["userspace", "mitm"]);
  assert.deepEqual(trafficOnly.getAll("x_mac"), ["aa:bb:cc:dd:ee:ff"]);

  // Window="all" on traffic section clamps to "24h" while remaining "all" on topology.
  assert.equal(encodeObserveParams({ window: "all" }, "topology").get("w"), "all");
  assert.equal(encodeObserveParams({ window: "all" }, "traffic").get("w"), "24h");
});

test("Observe URL decoder gracefully ignores invalid and corrupted query parameters", () => {
  const garbage = new URLSearchParams(
    [
      "w=999y",
      "v=bogus&v=PROXY&v=",
      "dp=invalid&dp=kernel",
      "proto=icmp&proto=tcp",
      "port=abc&port=0&port=70000&port=443.5&port=-1&port=443",
      "asn=notanumber&asn=-5&asn=13335",
      "l7=ftp&l7=h3",
      "active=maybe",
      "mitm=0",
      "has_dom=invalid",
      "since=not-a-timestamp",
      "until=invalid",
      "x_v=nope&x_dp=invalid&x_port=99999&x_asn=NaN&x_has_dom=wat",
      "rules=maybe&group=invalid&split=diagonal&log=yes&mode=bogus&sort=random",
      "map=3d&arcs=top999&chart=pie",
    ].join("&"),
  );

  const decoded = decodeObserveParams(garbage);
  assert.equal(decoded.window, "15m");
  assert.deepEqual(decoded.filter, {
    verdicts: ["proxy"],
    datapaths: ["kernel"],
    protocols: ["tcp"],
    ports: [443],
    asns: [13335],
    l7_protocols: ["h3"],
  });
  assert.deepEqual(decoded.live, DEFAULT_OBSERVE_LIVE_SETTINGS);
  assert.deepEqual(decoded.traffic, DEFAULT_OBSERVE_TRAFFIC_SETTINGS);
});

test("Observe URL codec round-trips has_error, has_keylog, and Phase D direction/interface/bridge filters", () => {
  const filter = {
    directions: ["inbound" as const],
    ingress_interfaces: ["pppoe-wan"],
    bridge_ports: ["wlan0"],
    egress_interfaces: ["br-lan"],
    has_error: true,
    has_keylog: true,
    exclude: {
      directions: ["outbound" as const],
      ingress_interfaces: ["eth1"],
      bridge_ports: ["lan2"],
      egress_interfaces: ["wg0"],
      has_error: false,
      has_keylog: false,
    },
  };
  const encoded = encodeObserveParams({ window: "15m", filter }, "topology");
  assert.deepEqual(encoded.getAll("dir"), ["inbound"]);
  assert.deepEqual(encoded.getAll("in"), ["pppoe-wan"]);
  assert.deepEqual(encoded.getAll("bport"), ["wlan0"]);
  assert.deepEqual(encoded.getAll("egress"), ["br-lan"]);
  assert.equal(encoded.get("err"), "1");
  assert.equal(encoded.get("kl"), "1");
  assert.equal(encoded.get("x_err"), "0");
  assert.equal(encoded.get("x_kl"), "0");

  const decoded = decodeObserveParams(encoded, "topology");
  assert.deepEqual(decoded.filter, filter);
});
