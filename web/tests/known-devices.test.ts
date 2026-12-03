import assert from "node:assert/strict";
import test from "node:test";
import {
  clearKnownDevicesCache,
  deviceDisplayName,
  devicePrimaryIP,
  filterKnownDevices,
  findKnownDeviceByMAC,
  formatDeviceTitle,
  isDeviceConfigured,
  isValidMAC,
  normalizeKnownDevice,
  normalizeMAC,
  refreshKnownDevices,
  sortKnownDevices,
  stripLocalHostnameSuffix,
  type KnownDevice,
  type KnownDevicesRequest,
} from "../src/known-devices.ts";

test("normalizeMAC and isValidMAC accept colon/dash formats and reject malformed strings", () => {
  assert.equal(normalizeMAC("BC:24:11:92:65:FE"), "bc:24:11:92:65:fe");
  assert.equal(normalizeMAC(" 02-00-00-00-00-10 "), "02:00:00:00:00:10");
  assert.equal(isValidMAC("02:00:00:00:00:10"), true);
  assert.equal(isValidMAC("02-00-00-00-00-10"), true);
  assert.equal(normalizeMAC("02:00:00:00:00"), null);
  assert.equal(normalizeMAC("02:00:00:00:00:zz"), null);
  assert.equal(normalizeMAC("not-a-mac"), null);
  assert.equal(normalizeMAC(""), null);
  assert.equal(isValidMAC(undefined), false);
});

test("stripLocalHostnameSuffix trims local DNS suffixes while preserving meaningful labels", () => {
  assert.equal(stripLocalHostnameSuffix("CADesktop.lan"), "CADesktop");
  assert.equal(stripLocalHostnameSuffix("NAS.home.arpa."), "NAS");
  assert.equal(stripLocalHostnameSuffix("MacBook-Pro.local"), "MacBook-Pro");
  assert.equal(stripLocalHostnameSuffix("printer.localdomain"), "printer");
  assert.equal(stripLocalHostnameSuffix("server.corp.internal"), "server");
  assert.equal(stripLocalHostnameSuffix("app.example.com."), "app.example.com");
  assert.equal(stripLocalHostnameSuffix("lan"), "lan");
  assert.equal(stripLocalHostnameSuffix("  "), "");
  assert.equal(stripLocalHostnameSuffix(undefined), "");
});

test("deviceDisplayName, devicePrimaryIP, and formatDeviceTitle prefer readable primary metadata", () => {
  const device: KnownDevice = {
    mac: "bc:24:11:92:65:fe",
    hostname: "NAS.home.arpa",
    ips: ["fe80::1", "10.0.18.202", "fd00::202"],
    client_sets: ["proxy_all", "media"],
    mitm_override: true,
  };
  assert.equal(deviceDisplayName(device), "NAS");
  assert.equal(deviceDisplayName({ mac: "02:00:00:00:00:10" }), "02:00:00:00:00:10");
  assert.equal(devicePrimaryIP(device), "10.0.18.202");
  assert.equal(devicePrimaryIP({ ips: ["fd00::10"] }), "fd00::10");
  assert.equal(devicePrimaryIP({ ips: [] }), undefined);

  const title = formatDeviceTitle(device);
  assert.match(title, /NAS\.home\.arpa/);
  assert.match(title, /bc:24:11:92:65:fe/);
  assert.match(title, /10\.0\.18\.202/);
  assert.match(title, /Rules: proxy_all, media/);
  assert.match(title, /HTTPS: On/);
});

test("sortKnownDevices ranks active, then configured, then flow count, then recency, then label", () => {
  const devices: KnownDevice[] = [
    { mac: "02:00:00:00:00:04", hostname: "Zeta.lan", active: false },
    { mac: "02:00:00:00:00:03", hostname: "OfflineConfigured.lan", active: false, client_sets: ["work"] },
    { mac: "02:00:00:00:00:02", hostname: "ActiveIdle.lan", active: true, active_flows: 1 },
    { mac: "02:00:00:00:00:01", hostname: "ActiveConfigured.lan", active: true, active_flows: 5, mitm_override: false },
    { mac: "02:00:00:00:00:05", hostname: "ActiveBusy.lan", active: true, active_flows: 20, client_sets: ["proxy"] },
  ];
  assert.equal(isDeviceConfigured(devices[0]!), false);
  assert.equal(isDeviceConfigured(devices[1]!), true);
  assert.equal(isDeviceConfigured(devices[3]!), true);

  const sorted = sortKnownDevices(devices);
  assert.deepEqual(
    sorted.map(d => d.mac),
    [
      "02:00:00:00:00:05", // active + configured + 20 flows
      "02:00:00:00:00:01", // active + configured + 5 flows
      "02:00:00:00:00:02", // active + unconfigured
      "02:00:00:00:00:03", // offline + configured
      "02:00:00:00:00:04", // offline + unconfigured
    ],
  );
});

test("filterKnownDevices matches hostname, MAC formats, IP, client sets, and multi-token queries", () => {
  const devices: KnownDevice[] = [
    normalizeKnownDevice({
      mac: "BC:24:11:92:65:FE",
      hostname: "NAS.home.arpa",
      ips: ["10.0.18.202", "fd00::202"],
      client_sets: ["proxy_all"],
      active: true,
    }),
    normalizeKnownDevice({
      mac: "02:00:00:00:00:10",
      hostname: "CADesktop.lan",
      ips: ["192.168.1.42"],
      client_sets: ["internal/work"],
      active: false,
    }),
  ];

  assert.equal(filterKnownDevices(devices, "").length, 2);
  assert.deepEqual(filterKnownDevices(devices, "nas").map(d => d.mac), ["bc:24:11:92:65:fe"]);
  assert.deepEqual(filterKnownDevices(devices, "home.arpa").map(d => d.mac), ["bc:24:11:92:65:fe"]);
  assert.deepEqual(filterKnownDevices(devices, "BC-24-11").map(d => d.mac), ["bc:24:11:92:65:fe"]);
  assert.deepEqual(filterKnownDevices(devices, "bc24119265fe").map(d => d.mac), ["bc:24:11:92:65:fe"]);
  assert.deepEqual(filterKnownDevices(devices, "192.168.1.42").map(d => d.mac), ["02:00:00:00:00:10"]);
  assert.deepEqual(filterKnownDevices(devices, "internal/work").map(d => d.mac), ["02:00:00:00:00:10"]);
  assert.deepEqual(filterKnownDevices(devices, "desktop 192.168").map(d => d.mac), ["02:00:00:00:00:10"]);
  assert.deepEqual(filterKnownDevices(devices, "nas 192.168"), []);

  assert.equal(findKnownDeviceByMAC(devices, "BC-24-11-92-65-FE")?.hostname, "NAS.home.arpa");
  assert.equal(findKnownDeviceByMAC(devices, "02:00:00:00:00:99"), undefined);
});

test("refreshKnownDevices deduplicates, normalizes, and gracefully falls back on API error", async () => {
  clearKnownDevicesCache();
  let calls = 0;
  const okRequest: KnownDevicesRequest = (async <T,>(path: string): Promise<T> => {
    calls++;
    assert.equal(path, "/api/devices");
    return {
      devices: [
        { mac: "BC:24:11:92:65:FE", hostname: "NAS.lan", active: true, active_flows: 12 },
        { mac: "bc:24:11:92:65:fe", hostname: "NAS.lan", active: true, active_flows: 12 },
        { mac: "02:00:00:00:00:10", hostname: "Desk.local", active: false, client_sets: ["work"] },
      ],
    } as T;
  }) as KnownDevicesRequest;

  const list = await refreshKnownDevices(okRequest);
  assert.equal(calls, 1);
  assert.equal(list.length, 2);
  assert.equal(list[0]?.mac, "bc:24:11:92:65:fe");
  assert.equal(list[1]?.mac, "02:00:00:00:00:10");

  const failingRequest: KnownDevicesRequest = (async () => {
    throw new Error("404 Not Found");
  }) as KnownDevicesRequest;

  const fallback = await refreshKnownDevices(failingRequest);
  assert.deepEqual(fallback, []);
  clearKnownDevicesCache();
});
