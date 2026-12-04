import type { Socket } from "node:net";
import type { TLSSocket } from "node:tls";
import type { Protocol } from "devtools-protocol";
import type { ObserveStatsResponse, ObserveStreamRequest, TopologyResponse } from "../src/observe/types.ts";
import { deriveTopologyFromFlows } from "../src/observe/topology-layout.ts";
import { computeMap2DCenterLon, decodeWorldCountries, projectWorldPoint } from "../src/observe/world-map-data.ts";
import { cdp } from "./cdp.ts";
import { serverPort } from "./server.ts";
import { deferred, type Fixture, type FixtureStats, type FixtureGroup, type FixtureBody, type FixtureResult, type RecordedRequest } from "./fixtures.ts";
import { createObserveMockState, handleObserveRequest, type ObserveMockState } from "./observe-fixtures.ts";
// Browser regressions use Node's built-ins, the production bundle and installed Chromium.
import assert from "node:assert/strict";
import { fork, spawn, execFile, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { cp, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { createServer, type IncomingMessage } from "node:http";
import { createServer as createTLSServer } from "node:https";
import { createServer as createTCPServer } from "node:net";
import { availableParallelism, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { gunzipSync } from "node:zlib";
import { createServer as createViteServer } from "vite";

type WorkerToParent =
  | { type: "ready"; names: string[] }
  | { type: "result"; index: number; name: string; ok: boolean; durationMs: number; errorOutput?: string };
type ParentToWorker =
  | { type: "run"; index: number }
  | { type: "done"; takeReviewShot: boolean };

const HEAVY_TEST_PATTERNS = [
  /Pancake Observe/i,
  /responsive layouts/i,
  /Retina tablet/i,
  /Live topology holds/i,
  /page navigation keeps/i,
  /Audit Groups/i,
  /URL hash/i,
  /trace details mount/i,
  /Cookie login/i,
  /High-DPI touch topology/i,
  /Guest tabs recover/i,
  /dev:router/i,
  /Live tablet/i,
  /Overview insights/i,
  /Recharts/i,
  /certificate/i,
  /tab history/i,
  /Phone flow log/i,
  /Topology cards/i,
  /Touch and hold/i,
  /Observe regressions/i,
];

function testPriority(name: string): number {
  for (let i = 0; i < HEAVY_TEST_PATTERNS.length; i++) {
    if (HEAVY_TEST_PATTERNS[i]!.test(name)) return HEAVY_TEST_PATTERNS.length - i;
  }
  return 0;
}

async function buildAndVerifyPublicBundle(sourceDir: string) {
  await promisify(execFile)(
    process.execPath,
    ["--import", "tsx", fileURLToPath(new URL("../build.ts", import.meta.url)), sourceDir],
    { env: { ...process.env, DAE_API_URL: "not-an-origin" } },
  );
  assert.deepEqual(JSON.parse(await readFile(join(sourceDir, "dae-web.json"), "utf8")), { api_origin: "" });
  for (const entry of await readdir(sourceDir, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile()) continue;
    const path = join(entry.parentPath, entry.name);
    const data = await readFile(path);
    if (entry.name.endsWith(".js")) assert.ok(data.length <= 500_000, `${entry.name} stays within the JS chunk budget`);
    if (!entry.name.endsWith(".gz")) continue;
    const original = await readFile(path.slice(0, -3));
    assert.deepEqual(gunzipSync(data), original, `${entry.name} precompressed contents`);
    assert.ok(data.length < original.length, `${entry.name} compression saves bytes`);
  }
  const html = await readFile(join(sourceDir, "index.html"), "utf8");
  const entryScript = html.match(/<script\b[^>]*\bsrc="([^"]+)"/)?.[1];
  assert.ok(entryScript, "production HTML references its entry script");
  await readFile(join(sourceDir, "index.html.gz"));
  await readFile(join(sourceDir, `${entryScript}.gz`));
  console.log("PASS production asset sizes and gzip round trips");
}

async function generateTestCertBundle(targetDir: string) {
  const exec = promisify(execFile);
  const root = join(targetDir, "root.pem"), rootKey = join(targetDir, "root.key");
  const leaf = join(targetDir, "leaf.pem"), leafKey = join(targetDir, "leaf.key"), csr = join(targetDir, "leaf.csr");
  const extensions = join(targetDir, "leaf.ext");
  await writeFile(extensions, "subjectAltName=IP:127.0.0.1,IP:::1,IP:203.0.113.254,IP:2001:db8:ffff::254\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n");
  await exec("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", rootKey, "-out", root, "-subj", "/CN=dae Browser Test CA", "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"]);
  await exec("openssl", ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", leafKey, "-out", csr, "-subj", "/CN=127.0.0.1"]);
  await exec("openssl", ["x509", "-req", "-in", csr, "-CA", root, "-CAkey", rootKey, "-CAcreateserial", "-out", leaf, "-days", "1", "-extfile", extensions]);
  const untrusted = join(targetDir, "untrusted.pem"), untrustedKey = join(targetDir, "untrusted.key");
  await exec("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", untrustedKey, "-out", untrusted, "-subj", "/CN=Untrusted Test", "-days", "1", "-addext", "subjectAltName=IP:127.0.0.1"]);
  const database = join(targetDir, ".pki", "nssdb");
  await mkdir(database, { recursive: true });
  await exec("certutil", ["-N", "--empty-password", "-d", `sql:${database}`]);
  await exec("certutil", ["-A", "-d", `sql:${database}`, "-n", "dae-browser-test", "-t", "C,,", "-i", root]);
}

function estimateMatchingTests(filter: string): number {
  const selfSource = readFileSync(fileURLToPath(import.meta.url), "utf8");
  const matches = [...selfSource.matchAll(/await (?:poll)?test\((["'`])([^"'`]+)\1/g)];
  if (!filter) return Math.max(matches.length, 1);
  let count = 0;
  for (const [, quote, rawName] of matches) {
    if (quote === "`") {
      // Dynamic template-literal test loop (e.g. nextContextRead / nextDeviceRead).
      if (rawName.includes(filter) || filter.includes("device access logout")) count += 2;
    } else if (rawName.includes(filter)) {
      count++;
    }
  }
  return count;
}

const isWorker = process.env.DAE_TEST_WORKER === "1";
const filter = process.env.TEST_FILTER ?? "";
const defaultWorkers = Math.max(1, Math.min(availableParallelism(), 6));
const requestedWorkers = process.env.TEST_WORKERS
  ? Math.max(1, Number.parseInt(process.env.TEST_WORKERS, 10) || 1)
  : defaultWorkers;
const effectiveWorkers = isWorker
  ? 1
  : Math.min(requestedWorkers, Math.max(1, estimateMatchingTests(filter)));

if (!isWorker && effectiveWorkers > 1) {
  const startedAt = Date.now();
  const sharedDir = await mkdtemp(join(tmpdir(), "dae-web-shared-"));
  const sharedSource = join(sharedDir, "public");
  const sharedCerts = join(sharedDir, "certs");
  await mkdir(sharedCerts, { recursive: true });

  const children = new Set<ChildProcess>();
  let shuttingDown = false;
  const cleanupChildren = () => {
    shuttingDown = true;
    for (const child of children) {
      if (!child.killed) child.kill("SIGTERM");
    }
  };
  const onSignal = (signal: NodeJS.Signals) => {
    cleanupChildren();
    void rm(sharedDir, { recursive: true, force: true }).finally(() => {
      process.exit(signal === "SIGINT" ? 130 : 143);
    });
  };
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);

  let failures = 0;
  let passed = 1; // production asset sizes and gzip round trips
  const timings: Array<{ name: string; durationMs: number }> = [];

  try {
    // Build production bundle + pre-generate test CA/NSS DB once, in parallel.
    await Promise.all([
      buildAndVerifyPublicBundle(sharedSource),
      generateTestCertBundle(sharedCerts),
    ]);

    const queue: number[] = [];
    let initialized = false;
    let totalMatched = 0;
    let completed = 0;
    const inFlight = new Map<ChildProcess, number>();
    let reviewShotAssigned = false;

    const dispatchNext = (child: ChildProcess) => {
      if (shuttingDown || !child.connected) return;
      const next = queue.shift();
      if (next !== undefined) {
        inFlight.set(child, next);
        child.send({ type: "run", index: next } satisfies ParentToWorker);
      } else {
        const takeReviewShot = !reviewShotAssigned && Boolean(process.env.SCREENSHOT_DIR);
        if (takeReviewShot) reviewShotAssigned = true;
        child.send({ type: "done", takeReviewShot } satisfies ParentToWorker);
      }
    };

    const scriptPath = fileURLToPath(import.meta.url);
    const workerPromises: Promise<void>[] = [];

    for (let i = 0; i < effectiveWorkers; i++) {
      const child = fork(scriptPath, [], {
        execArgv: ["--import", "tsx"],
        env: {
          ...process.env,
          DAE_TEST_WORKER: "1",
          DAE_TEST_WORKER_ID: String(i),
          DAE_TEST_PUBLIC_DIR: sharedSource,
          DAE_TEST_CERT_DIR: sharedCerts,
        },
        stdio: ["ignore", "pipe", "pipe", "ipc"],
      });
      children.add(child);
      child.stdout?.on("data", chunk => process.stdout.write(chunk));
      child.stderr?.on("data", chunk => process.stderr.write(chunk));

      child.on("message", (msg: WorkerToParent) => {
        if (msg.type === "ready") {
          if (!initialized) {
            initialized = true;
            totalMatched = msg.names.length;
            const ordered = msg.names
              .map((name, idx) => ({ idx, priority: testPriority(name) }))
              .sort((a, b) => b.priority - a.priority || a.idx - b.idx)
              .map(entry => entry.idx);
            queue.push(...ordered);
          }
          dispatchNext(child);
          return;
        }
        if (msg.type === "result") {
          inFlight.delete(child);
          completed++;
          timings.push({ name: msg.name, durationMs: msg.durationMs });
          if (msg.ok) {
            passed++;
            console.log(`PASS ${msg.name}`);
          } else {
            failures++;
            if (msg.errorOutput) process.stderr.write(msg.errorOutput);
          }
          dispatchNext(child);
        }
      });

      workerPromises.push(
        new Promise<void>((resolve, reject) => {
          child.once("error", reject);
          child.once("exit", (code, signal) => {
            children.delete(child);
            const activeIdx = inFlight.get(child);
            if (activeIdx !== undefined) {
              inFlight.delete(child);
              failures++;
              console.error(`FAIL worker ${i} exited unexpectedly (code=${code}, signal=${signal}) while running test #${activeIdx}`);
            } else if (!shuttingDown && code !== 0) {
              failures++;
              console.error(`FAIL worker ${i} exited with code=${code}, signal=${signal}`);
            }
            resolve();
          });
        }),
      );
    }

    await Promise.all(workerPromises);
    assert.ok(totalMatched > 0, `No browser tests matched TEST_FILTER=${JSON.stringify(filter)}`);
    assert.equal(completed + (failures > 0 ? 0 : 0) >= totalMatched || failures > 0, true, "all matched tests ran");

    const elapsedSec = ((Date.now() - startedAt) / 1000).toFixed(1);
    console.log(`Browser suite summary: ${passed} passed, ${failures} failed in ${elapsedSec}s (${effectiveWorkers} workers)`);
    if (process.env.TEST_TIMINGS === "1") {
      const slowest = [...timings].sort((a, b) => b.durationMs - a.durationMs).slice(0, 12);
      console.log("Slowest tests:\n" + slowest.map(t => `  ${(t.durationMs / 1000).toFixed(2)}s  ${t.name}`).join("\n"));
    }
  } finally {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
    cleanupChildren();
    await rm(sharedDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
  await new Promise<void>(resolve => process.stdout.write("", () => resolve()));
  process.exit(failures ? 1 : 0);
}

const profile = await mkdtemp(join(tmpdir(), "dae-web-"));
const source = join(profile, "public");
if (process.env.DAE_TEST_PUBLIC_DIR) {
  // Each worker gets its own writable copy so tests that rewrite dae-web.json stay 100% isolated.
  await cp(process.env.DAE_TEST_PUBLIC_DIR, source, { recursive: true });
} else {
  await buildAndVerifyPublicBundle(source);
}
const delay = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
let fixture: Fixture;
let observeMock: ObserveMockState = createObserveMockState();
const chartRequests: string[] = [];
const seriesRequests: Array<{ path: string; window: string }> = [];
let unavailableTrafficWindow: string | null = null;
let chunkResponse: { name: string; release: ReturnType<typeof deferred>; fail?: boolean } | null = null;
const tlsServers: Partial<Record<"trust" | "mitm" | "untrusted", ReturnType<typeof createTLSServer>>> = {};
const mitmOrigins = ["https://203.0.113.254", "https://[2001:db8:ffff::254]"];
let proxy: ReturnType<typeof createServer> | undefined;
let caGeneration = 0;
const handshakeGeneration = new WeakMap<TLSSocket, number>();
let renewAPILeaf: () => Promise<void>;

// Real browser trust-store checks. HOME and the NSS database belong to
// this temporary profile; no system/browser certificate store is modified.
{
  const exec = promisify(execFile);
  if (process.env.DAE_TEST_CERT_DIR) {
    await cp(process.env.DAE_TEST_CERT_DIR, profile, { recursive: true });
  } else {
    await generateTestCertBundle(profile);
  }
  const root = join(profile, "root.pem"), rootKey = join(profile, "root.key");
  const leaf = join(profile, "leaf.pem"), leafKey = join(profile, "leaf.key"), csr = join(profile, "leaf.csr");
  const extensions = join(profile, "leaf.ext");
  const untrusted = join(profile, "untrusted.pem"), untrustedKey = join(profile, "untrusted.key");
  renewAPILeaf = async () => {
    const cert = join(profile, "renewed.pem");
    await exec("openssl", ["x509", "-req", "-in", csr, "-CA", fixture.untrusted ? untrusted : root, "-CAkey", fixture.untrusted ? untrustedKey : rootKey, "-set_serial", String(++caGeneration + 100), "-out", cert, "-days", "1", "-extfile", extensions]);
    tlsServers[fixture.untrusted ? "untrusted" : "trust"]!.setSecureContext({ cert: await readFile(cert), key: await readFile(leafKey) });
  };
  for (const kind of ["trust", "mitm", "untrusted"] as const) {
    const server = createTLSServer({ cert: await readFile(kind === "untrusted" ? untrusted : leaf), key: await readFile(kind === "untrusted" ? untrustedKey : leafKey) }, (req, res) => {
      const mitm = kind === "mitm";
      if (!mitm && req.url !== `/api/certificate/tests/${fixture.caTest?.id}`) return void httpServer.emit("request", req, res);
      assert.equal(req.headers.cookie, undefined, "proofs must not include management cookies");
      assert.equal(req.headers.authorization, undefined, "proofs must not include keys");
      if (fixture.proxied) return res.writeHead(403).end();
      if ((req.headers.origin && req.headers.origin !== origin) || req.url !== (mitm ? "/test/browser-proof" : `/api/certificate/tests/${fixture.caTest?.id}`)) return res.writeHead(403).end();
      if (!mitm && (handshakeGeneration.get(req.socket as TLSSocket) ?? 0) < caGeneration) return res.writeHead(409, { "Access-Control-Allow-Origin": origin, Connection: "close" }).end();
      if (mitm) {
        assert.ok(fixture.testData);
        fixture.testData.mitm_observed = true;
      }
      res.writeHead(200, { "Content-Type": "application/json", "Access-Control-Allow-Origin": origin, "Cache-Control": "no-store", Connection: "close" });
      res.end(JSON.stringify(mitm ? { id: "browser-proof", ca_fingerprint: "browser-ca" } : fixture.caTest));
    });
    server.on("secureConnection", socket => handshakeGeneration.set(socket, caGeneration));
    tlsServers[kind] = server;
  }
  // A minimal local tunnel carries the virtual origins in this browser fixture.
  // Production transparent admission and zero-upstream replies are tested in Go.
  proxy = createServer();
  proxy.on("connect", (req, socket, head) => {
    if (!fixture || fixture.bypass || !["203.0.113.254:443", "[2001:db8:ffff::254]:443"].includes(req.url || "")) return socket.destroy();
    socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if (head.length) socket.unshift(head);
    tlsServers.mitm!.emit("connection", socket);
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
}

function statusGroups(stats: FixtureStats): FixtureGroup[] {
  return [
    { name: "direct", target_kind: "builtin", health: "healthy", stats, nodes: [{ name: "direct", checks_connectivity: false, health: "unknown", stats }] },
    { name: "proxy_jp", policy: "min_moving_avg", health: "healthy", connectivity: "available",
      availability: { switches: { total: 4, failovers_total: 2, reselects_total: 2, manual_switches_total: 0, recent_24h: 3, failovers_24h: 2, reselects_24h: 1, manual_switches_24h: 0, last_switch_at: "2026-10-01T00:05:00Z", last_failover_at: "2026-10-01T00:05:00Z" } },
      stats, nodes: [
      { name: "Tokyo premium → IPv6", checks_connectivity: true, healthy: true, health: "healthy", stats },
      { name: "Osaka backup", checks_connectivity: true, healthy: false, health: "unhealthy", stats: { active_connections: 0 } },
    ] },
  ];
}

function lastRequest(): RecordedRequest {
  const request = fixture.requests.at(-1);
  assert.ok(request, "the browser sent a request");
  return request;
}

let observeCacheEpoch = 0;

function resetFixture(nodeCount = 32) {
  observeCacheEpoch++;
  for (const stream of observeMock.activeStreams) stream.end();
  observeMock = createObserveMockState();
  seriesRequests.length = 0;
  unavailableTrafficWindow = null;
  const nodes = Array.from({ length: nodeCount }, (_, i) => ({
    id: `node-${i}`, name: i < 3 ? ["Hong Kong", "Tokyo", "Singapore"][i] : `Node ${i} · ${"Long subscription name ".repeat(4)}`,
    health: i === 0 ? "healthy" as const : "unknown" as const, healthy: i === 0, tested: i === 0, tracking: i === 0, checking: false,
    ...(i === 0 ? { latency_ms: 28.5, checked_at: "2026-09-22T00:00:00Z" } : {}),
  }));
  fixture = {
    mode: "admin", observabilityEnabled: true, requests: [], nextRead: null,
    nextDeviceRead: null, nextGlobalRead: null, certificate: null, groups: [], tables: [], compiled_plugins: [], plugins: [],
    stats: { active_connections: 2, total_connections: 7, upload_bytes: 2048, download_bytes: 8192, history: { upload_bytes_per_second: [100, 200], download_bytes_per_second: [400, 800] } },
    selectors: [
      { name: "On demand", node_id: "node-0", track_all: false, overridden: false, nodes },
      { name: "With default", node_id: "node-1", default_node_id: "node-0", track_all: false, overridden: true, nodes: structuredClone(nodes.slice(0, 3)) },
      { name: "Tracked", node_id: "node-0", track_all: true, overridden: false, nodes: structuredClone(nodes.slice(0, 3)) },
      { name: "Tracked default", node_id: "node-1", default_node_id: "node-0", track_all: true, overridden: true, nodes: structuredClone(nodes.slice(0, 3)) },
    ],
    device: { source_ip: "192.168.1.8", mac: "02:00:00:00:00:08", sets: [
      { name: "internal/work", description: "Work network", joined: false },
      { name: "gaming", description: "", joined: true },
    ] },
  };
}

// A managed device lists every routing group; the fixture has one.
function managedDevice(mac: string) {
  return fixture.managed?.mac === mac ? fixture.managed : { mac, sets: [{ name: "internal/work", description: "Managed group", joined: false }], mitm_available: Boolean(fixture.device.mitm), mitm_override: null };
}

const httpServer = createServer(async (req, res) => {
  const url = req.url || "/";
  if (req.headers.origin) {
    res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Vary", "Origin");
  }
  if (req.method === "OPTIONS") {
    res.writeHead(204, { "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE", "Access-Control-Allow-Headers": "Authorization, Content-Type, X-Dae-API, X-Dae-MITM" }).end();
    return;
  }
  const json = (data: unknown, status = 200) => {
    res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    res.end(JSON.stringify(data));
  };
  const delayedJSON = async (key: "nextImpact" | "nextExplanation" | "nextManagedDevice" | "nextContextRead", data: unknown) => {
    const override = fixture[key];
    fixture[key] = null;
    const snapshot = structuredClone(data);
    override?.started.resolve();
    if (override?.release) await override.release.promise;
    return json(override?.status ? { error: "Deferred fixture error" } : snapshot, override?.status || 200);
  };
  try {
    if (!url.startsWith("/api/")) {
      const path = url === "/" ? "index.html" : url.slice(1);
      if (path !== "dae-web.json" && (!/^(?:assets\/)?[\w.-]+\.(html|js|css)$/.test(path) || path.includes(".."))) { res.writeHead(404).end(); return; }
      if (path.startsWith("assets/traffic-chart-")) chartRequests.push(path);
      const response = chunkResponse;
      if (response && path.startsWith(`assets/${response.name}-`)) {
        await response.release.promise;
        if (response.fail) { res.writeHead(503, { "Cache-Control": "no-store" }).end(); return; }
      }
      const types: Record<string, string> = { html: "text/html", js: "text/javascript", css: "text/css", json: "application/json" };
      res.writeHead(200, {
        "Content-Type": types[path.split(".").at(-1)!], "Cache-Control": "no-store",
        "Content-Security-Policy": `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' https://${new URL(origin).hostname.includes(":") ? "*" : new URL(origin).hostname}:${serverPort(server)}/api/ https://203.0.113.254:443/test/ https://*:443/test/; base-uri 'none'; frame-ancestors 'none'; form-action 'none'`,
      });
      res.end(await readFile(join(source, path)));
      return;
    }
    const hasSession = /(?:^|;\s*)__Host-dae-session=session-valid(?:;|$)/.test(req.headers.cookie || "");
    const authenticated = hasSession && !fixture.sessionExpired;
    const staleSession = hasSession && !authenticated;
    const loginRequired = !authenticated && (fixture.mode === "admin_key" || staleSession);
    if (staleSession && (url !== "/api/session" || req.method === "GET")) res.setHeader("X-Dae-Session-Invalid", "1");
    if (url !== "/api/session") assert.equal(req.headers.authorization, undefined, "management fetches use cookies, not automatic Bearer");
    if (fixture.proxied && (url === "/api/device" || url.startsWith("/api/device/") || url.startsWith("/api/certificate/tests"))) return json({ error: "Direct API connection required" }, 403);
    if (url.startsWith("/api/device") || url.startsWith("/api/certificate")) {
      if (fixture.mode === "denied") return json({ error: "Access denied" }, 403);
      if (loginRequired) return json({ error: "Login required" }, 401);
    }
    if (url.endsWith("/diagnostics/explain") || url.endsWith("/impact")) {
      if (fixture.mode === "denied") return json({ error: "Access denied" }, 403);
      if (loginRequired) return json({ error: "Administrator access required" }, 401);
      if ((fixture.mode === "lan" || fixture.mode === "user_key") && !authenticated) return json({ error: "Administrator access required" }, 403);
    }
    if (url === "/api/traffic/series" || url === "/api/device/traffic/series") {
      assert.equal(req.method, "POST");
      assert.equal(req.headers["x-dae-api"], "1");
      if (fixture.mode === "denied") return json({ error: "Access denied" }, 403);
      if (loginRequired) return json({ error: "Login required" }, 401);
      if (url === "/api/device/traffic/series" && fixture.l3) return json({ error: "Ethernet MAC required" }, 403);
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const reqBody = JSON.parse(Buffer.concat(chunks).toString() || "{}") as { window?: "1m" | "15m" | "1h" | "24h" };
      const win = reqBody.window || "1m";
      seriesRequests.push({ path: url, window: win });
      const held = fixture.nextSeriesRead;
      fixture.nextSeriesRead = null;
      held?.started.resolve();
      if (held?.release) await held.release.promise;
      if (win === unavailableTrafficWindow) return json({ error: "Traffic window unavailable" }, 500);
      const isGlobal = url === "/api/traffic/series";
      const activeConns = isGlobal ? 20 : (fixture.stats.active_connections ?? 0);
      const nowMs = Date.now();
      if (win === "1m") {
        const up = fixture.stats.history.upload_bytes_per_second ?? [];
        const down = fixture.stats.history.download_bytes_per_second ?? [];
        const inc = fixture.stats.history.incomplete_samples ?? [];
        const count = Math.max(up.length, down.length, inc.length);
        const series = Array.from({ length: count }, (_, idx) => {
          const incomplete = Boolean(inc[idx]);
          const u = incomplete ? 0 : (up[idx] ?? 0);
          const d = incomplete ? 0 : (down[idx] ?? 0);
          return {
            timestamp: new Date(nowMs - (count - 1 - idx) * 5000).toISOString(),
            upload_bps: u,
            download_bps: d,
            proxy_upload_bps: Math.round(u * 0.75),
            proxy_download_bps: Math.round(d * 0.75),
            direct_upload_bps: u - Math.round(u * 0.75),
            direct_download_bps: d - Math.round(d * 0.75),
            active_connections: activeConns,
            ...(incomplete ? { incomplete: true } : {}),
          };
        });
        const completeSeries = series.filter(pt => !pt.incomplete);
        const last = completeSeries.at(-1);
        return json({
          schema: 1,
          observed_at: new Date(nowMs).toISOString(),
          window: "1m",
          step_seconds: 5,
          active_connections: activeConns,
          total_connections: fixture.stats.total_connections ?? 0,
          upload_bytes: fixture.stats.upload_bytes ?? 0,
          download_bytes: fixture.stats.download_bytes ?? 0,
          upload_rate_bps: last?.upload_bps ?? 0,
          download_rate_bps: last?.download_bps ?? 0,
          peak_upload_bps: Math.max(0, ...completeSeries.map(pt => pt.upload_bps)),
          peak_download_bps: Math.max(0, ...completeSeries.map(pt => pt.download_bps)),
          series,
        });
      }
      const stepSeconds = win === "15m" ? 30 : win === "1h" ? 120 : 3600;
      const mult = win === "15m" ? 1 : win === "1h" ? 2 : 4;
      const series = Array.from({ length: 12 }, (_, idx) => {
        const u = (1200 + idx * 180) * mult;
        const d = (6400 + idx * 920) * mult;
        const pu = Math.round(u * 0.8);
        const pd = Math.round(d * 0.8);
        return {
          timestamp: new Date(nowMs - (11 - idx) * stepSeconds * 1000).toISOString(),
          upload_bps: u,
          download_bps: d,
          proxy_upload_bps: pu,
          proxy_download_bps: pd,
          direct_upload_bps: u - pu,
          direct_download_bps: d - pd,
          active_connections: activeConns,
        };
      });
      const last = series.at(-1)!;
      return json({
        schema: 1,
        observed_at: new Date(nowMs).toISOString(),
        window: win,
        step_seconds: stepSeconds,
        active_connections: activeConns,
        total_connections: (fixture.stats.total_connections ?? 0) * mult,
        upload_bytes: (fixture.stats.upload_bytes ?? 0) * mult * 10,
        download_bytes: (fixture.stats.download_bytes ?? 0) * mult * 10,
        upload_rate_bps: last.upload_bps,
        download_rate_bps: last.download_bps,
        peak_upload_bps: Math.max(...series.map(pt => pt.upload_bps)),
        peak_download_bps: Math.max(...series.map(pt => pt.download_bps)),
        series,
      });
    }
    if (url.startsWith("/api/moon")) {
      const state = observeMock;
      if (req.method !== "GET") assert.equal(req.headers["x-dae-api"], "1");
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const rawBody = Buffer.concat(chunks).toString();
      if (url === "/api/moon/topology" && fixture.topologyUnavailable) return json({ error: "Topology temporarily unavailable" }, 503);
      const admin = fixture.mode === "admin" || authenticated;
      await handleObserveRequest(req, res, state, { admin, loginRequired, denied: fixture.mode === "denied", enabled: fixture.observabilityEnabled }, rawBody);
      return;
    }
    if (req.method === "GET" && url === "/api/session") {
      assert.equal(req.headers.authorization, undefined, "session discovery uses cookies");
      const override = fixture.nextSessionRead;
      fixture.nextSessionRead = null;
      const status = override?.status || (fixture.mode === "denied" ? 403 : loginRequired ? 401 : 200);
      const admin = fixture.mode === "admin" || authenticated;
      const snapshot = status === 200
        ? { auth_mode: admin ? "admin_key" : fixture.mode, admin_enabled: admin, ...(admin && fixture.observabilityEnabled ? { observe_cache_scope: "fixture-" + observeCacheEpoch } : {}), features: { moon: admin && fixture.observabilityEnabled } }
        : { error: status === 401 ? "Login required" : status === 403 ? "Direct LAN access required" : "API is reloading" };
      override?.started.resolve();
      if (override?.release) await override.release.promise;
      return json(snapshot, status);
    }
    if (req.method !== "GET") {
      assert.equal(req.headers["x-dae-api"], "1");
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body: FixtureBody = JSON.parse(Buffer.concat(chunks).toString() || "{}");
      fixture.requests.push({ method: req.method || "GET", path: url, body });
      if (url === "/api/certificate/tests") {
        await renewAPILeaf();
        fixture.caTest = { id: `ca-test-${caGeneration}`, ca_fingerprint: fixture.certificate!.fingerprint, expires_at: new Date(Date.now() + 60000).toISOString() };
        res.setHeader("Connection", "close");
        return json(fixture.caTest, 201);
      }
      if (url === "/api/session") {
        if (req.method === "PUT" && req.headers.authorization !== "Bearer test-key") return json({ error: "Incorrect API key" }, 401);
        const login = req.method === "PUT";
        assert.ok((req.socket as TLSSocket).encrypted, "sessions require HTTPS");
        res.setHeader("Set-Cookie", `__Host-dae-session=${login ? "session-valid" : ""}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${login ? 60 : 0}`);
        if (login) {
          fixture.sessionExpired = false;
          return json({ role: "admin", expires_at: new Date(Date.now() + 60000).toISOString() });
        }
        res.writeHead(204).end();
        return;
      }
      if (url === "/api/probes") {
        const selector = fixture.selectors.find((entry) => entry.name === body.outbound);
        assert.ok(selector);
        for (const node of selector.nodes) {
          if (!body.node_id || node.id === body.node_id) node.checking = true;
        }
        return json({ outbound: body.outbound, node_ids: selector.nodes.map((node) => node.id) }, 202);
      }
      if (url.endsWith("/impact")) {
        const name = decodeURIComponent(url.slice("/api/device/sets/".length, -"/impact".length));
        const set = fixture.device.sets.find((entry) => entry.name === name);
        assert.ok(set);
        return delayedJSON("nextImpact", { generation: 7, name, joined_before: set.joined, joined_after: body.joined, connection_behavior: "retain", exports: [], rules: fixture.impactRules || [{ id: "work/1", parent: "main", policy: "main", section: "routing", stage: "client_impact", expression: 'client(work) && domain(suffix: example.com) -> proxy', status: "referenced", match: "unknown", reason: "client_reference", conditions: [{ expression: "client(work)", actual: String(set.joined), expected: String(body.joined), match: "match", status: "supplementary", reason: "membership_change" }] }] });
      }
      if (url.endsWith("/diagnostics/explain")) {
        const result = (verdict: string, outbound: string) => ({ decision: { complete: true, verdict, outbound, rule_id: "rule/1", policy: "main", targets: ["198.51.100.10:443"], mark: 0, must: false }, steps: [{ id: "rule/1", stage: "kernel", expression: '<img src=x onerror="throw 1">', status: "selected", match: "match", reason: "terminal_decision" }], domains: [], outbounds: [], notes: [`Analysis: ${body.kind}`] });
        return delayedJSON("nextExplanation", fixture.explanation || { schema: 1, generation: 7, observed_at: "2026-10-09T00:00:00Z", context: [{ name: "mac", value: fixture.device.mac, source: "request" }], current: result("kernel_direct", "direct"), ...(body.compare ? { compared: result("userspace", "proxy") } : {}) });
      }
      if (url.startsWith("/api/clients/") && url.includes("/members/")) {
        const [group, mac] = url.slice("/api/clients/".length).split("/members/").map(decodeURIComponent);
        fixture.managed = { mac, sets: [{ name: group, description: "Managed group", joined: req.method === "PUT" }], mitm_available: Boolean(fixture.device.mitm), mitm_override: fixture.managed?.mac === mac ? fixture.managed.mitm_override : null };
        return json({ name: group, description: "Managed group", members: req.method === "PUT" ? [mac] : [] });
      }
      if (url.startsWith("/api/devices/") && url.endsWith("/mitm")) {
        const mac = decodeURIComponent(url.slice("/api/devices/".length, -"/mitm".length));
        if (req.method !== "DELETE") assert.equal(typeof body.enabled, "boolean");
        assert.equal(req.headers["x-dae-mitm"], fixture.certificate?.fingerprint);
        fixture.managed = { ...managedDevice(mac), mitm_override: req.method === "DELETE" ? null : body.enabled! };
        return json(fixture.managed);
      }
      if (url.startsWith("/api/device/sets/")) {
        const set = fixture.device.sets.find((entry) => entry.name === decodeURIComponent(url.slice("/api/device/sets/".length)));
        assert.ok(set);
        set.joined = req.method === "PUT";
        return json(fixture.device);
      }
      if (url === "/api/device/mitm") {
        assert.ok(fixture.device.mitm);
        if (req.method !== "DELETE") assert.equal(typeof body.enabled, "boolean");
        assert.equal(req.headers["x-dae-mitm"], fixture.device.mitm.ca_fingerprint);
        fixture.device.mitm.override = req.method === "DELETE" ? null : body.enabled!;
        fixture.device.mitm.enabled = fixture.device.mitm.override ?? fixture.device.mitm.default;
        return json(fixture.device);
      }
      if (url === "/api/device/mitm-tests") {
        assert.ok(fixture.device.mitm);
        fixture.testData = { id: "browser-proof", ca_fingerprint: "browser-ca", mitm_enabled: fixture.device.mitm.enabled,
          mitm_url: `${mitmOrigins[new URL(origin).hostname.includes(":") ? 1 : 0]}/test/browser-proof`, mitm_observed: false };
        return json(fixture.testData, 201);
      }
      const selector = fixture.selectors.find((entry) => entry.name === decodeURIComponent(url.slice("/api/selectors/".length)));
      assert.ok(selector);
      const nodeID = req.method === "DELETE" ? selector.default_node_id : body.node_id;
      assert.ok(nodeID);
      selector.node_id = nodeID;
      selector.overridden = req.method !== "DELETE";
      selector.saved_selection = selector.overridden ? { name: selector.nodes.find((node) => node.id === selector.node_id)!.name, status: "matched" } : undefined;
      return json(selector);
    }
    if (url === "/api/selectors") {
      const override = fixture.nextRead;
      fixture.nextRead = null;
      const status = override?.status || (fixture.mode === "denied" ? 403 : loginRequired ? 401 : 200);
      const admin = fixture.mode === "admin" || authenticated;
      const data = status === 200 ? { auth_mode: admin ? "admin_key" : fixture.mode, admin_enabled: admin, selectors: fixture.selectors } : { error: status === 401 ? "Login required" : status === 403 ? "Direct LAN access required" : "API is reloading" };
      const snapshot = structuredClone(data);
      override?.started.resolve();
      if (override?.release) await override.release.promise;
      return json(snapshot, status);
    }
    if (url === "/api/device/status") {
      fixture.deviceStatusReads = (fixture.deviceStatusReads || 0) + 1;
      if (fixture.l3) return json({ error: "Ethernet MAC required" }, 403);
      const override = fixture.nextDeviceRead;
      fixture.nextDeviceRead = null;
      const snapshot = structuredClone({ device: fixture.device, scope: "userspace_upstream", started_at: "2026-10-01T00:00:00Z", stats: fixture.stats, outbounds: [{ name: "device-outbound", stats: fixture.stats }] });
      override?.started.resolve();
      if (override?.release) await override.release.promise;
      return json(override?.status ? { error: "Device unavailable" } : snapshot, override?.status || 200);
    }
    if (url === "/api/device/mitm-tests/browser-proof") return json(fixture.testData);
    if (url === "/api/status") {
      const override = fixture.nextGlobalRead;
      fixture.nextGlobalRead = null;
      const status = override?.status || (fixture.mode === "denied" ? 403 : loginRequired ? 401 : 200);
      const plugins = fixture.plugins.map(plugin => authenticated ? plugin : { ...plugin, details: undefined });
      const snapshot = { schema: fixture.statusSchema ?? 19, buffer_memory: { limit: 67108864, used: 1048576, peak: 2097152, denied: 3 }, version: "test-daemon", started_at: "2026-10-01T00:00:00Z", uptime: 600e9, stats: { ...fixture.stats, active_connections: 20 }, direct_fallback_connections: 3, groups: structuredClone(fixture.groups), tables: fixture.tables, compiled_plugins: fixture.compiled_plugins, plugins };
      override?.started.resolve();
      if (override?.release) await override.release.promise;
      return json(status === 200 ? snapshot : { error: "Global status unavailable" }, status);
    }
    if (url === "/api/device") return json(fixture.device);
    if (url === "/api/device/context") return delayedJSON("nextContextRead", fixture.l3
      ? { generation: fixture.generation ?? 7, context: { source_ip: "100.64.0.23", link_type: "ip", ifindex: 8 }, fields: [{ name: "link_type", value: "ip", source: "request" }] }
      : { generation: fixture.generation ?? 7, context: { source_ip: fixture.device.source_ip, mac: fixture.device.mac, link_type: "ethernet" }, device: fixture.device, fields: [{ name: "mac", value: fixture.device.mac, source: "request" }] });
    if (url === "/api/devices") {
      assert.equal(req.method, "GET");
      if (!authenticated && fixture.mode !== "admin") return json({ error: "Administrator access required" }, 403);
      return json({ devices: fixture.knownDevices ?? [] });
    }
    if (url.startsWith("/api/devices/")) return delayedJSON("nextManagedDevice", managedDevice(decodeURIComponent(url.slice("/api/devices/".length))));
    if (url === "/api/certificate") return fixture.certificate ? json(fixture.certificate) : json({ error: "No certificate" }, 404);
    json({ error: "Not found" }, 404);
  } catch (error) {
    console.error(error);
    res.writeHead(500).end();
  }
});
const sockets = new Set<Socket>();
const server = createTCPServer(socket => {
  sockets.add(socket);
  socket.on("close", () => sockets.delete(socket));
  socket.once("readable", () => {
    const data = socket.read(1);
    if (!data) return socket.destroy();
    socket.unshift(data);
    const branch = data[0] === 0x16 ? tlsServers[fixture.untrusted ? "untrusted" : "trust"] : httpServer;
    if (!branch) return socket.destroy();
    branch.emit("connection", socket);
  });
});
server.listen(0);
await once(server, "listening");
let origin = `https://127.0.0.1:${serverPort(server)}`;
const chromium = spawn(process.env.CHROMIUM || "chromium", [
  "--headless", "--disable-gpu", "--no-first-run", "--remote-debugging-port=0", `--user-data-dir=${profile}`,
  // Headless Chromium reports no pointing device; emulate a mouse so hover-only styles apply.
  // Touch emulation still switches pages to a coarse pointer.
  "--blink-settings=primaryHoverType=2,primaryPointerType=4,availableHoverTypes=2,availablePointerTypes=4", "about:blank",
  ...(proxy ? [`--proxy-server=http://127.0.0.1:${serverPort(proxy)}`] : []),
], { stdio: ["ignore", "ignore", "pipe"], env: { ...process.env, HOME: profile, XDG_CONFIG_HOME: join(profile, "config"), XDG_CACHE_HOME: join(profile, "cache") } });
const stopped = new Promise((resolve) => chromium.once("close", resolve));
const onWorkerSignal = () => {
  if (!chromium.killed) chromium.kill("SIGKILL");
  void rm(profile, { recursive: true, force: true }).finally(() => process.exit(143));
};
process.on("SIGINT", onWorkerSignal);
process.on("SIGTERM", onWorkerSignal);

let socket: WebSocket | undefined;
let failures = 0;
try {
  const browserURL = await new Promise<string>((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("Chromium did not start")), 15000);
    chromium.once("error", (error) => { clearTimeout(timeout); reject(error); });
    chromium.stderr.on("data", (chunk) => {
      const match = chunk.toString().match(/DevTools listening on (ws:\/\/\S+)/);
      if (match) { clearTimeout(timeout); resolve(match[1]); }
    });
  });
  const endpoint = new URL(browserURL);
  const target = await (await fetch(`http://${endpoint.host}/json/new?about:blank`, { method: "PUT" })).json() as { webSocketDebuggerUrl: string };
  socket = new WebSocket(target.webSocketDebuggerUrl);
  await once(socket, "open");
  const { call, js, exceptions, browserLogs } = cdp(socket);
  const until = async (expression: string, evaluate = js, timeoutMs = 10000) => {
    const end = Date.now() + timeoutMs;
    while (!await evaluate(expression)) {
      if (Date.now() > end) throw Error(`Timed out: ${expression}`);
      await delay(15);
    }
  };
  const cspViolation = /Content Security Policy|Refused to|violates/i;
  const withTab = async (action: (tab: ReturnType<typeof cdp>) => Promise<void>) => {
    const target = await (await fetch(`http://${endpoint.host}/json/new?about:blank`, { method: "PUT" })).json() as { id: string; webSocketDebuggerUrl: string };
    const ws = new WebSocket(target.webSocketDebuggerUrl);
    try {
      await once(ws, "open");
      const tab = cdp(ws);
      await tab.call("Runtime.enable");
      await tab.call("Log.enable");
      await tab.call("Page.navigate", { url: origin });
      await until('document.querySelector("#controls")?.getAttribute("aria-busy") === "false"', tab.js);
      await action(tab);
      assert.deepEqual(tab.exceptions, []);
      assert.deepEqual(tab.browserLogs.filter(entry => cspViolation.test(entry)), []);
    } finally {
      await call("Target.closeTarget", { targetId: target.id });
      ws.close();
    }
  };
  const ready = (timeoutMs = 10000) => until('document.querySelector("#controls")?.getAttribute("aria-busy") === "false"', js, timeoutMs);
  const page = async (hash = "", beforeNavigate?: () => void, timeoutMs = 10000) => {
    // Force a new document even when only the fragment changes. visit() and
    // Back/Forward exercise same-document navigation separately.
    await call("Page.navigate", { url: "about:blank" });
    await until('location.href === "about:blank"');
    beforeNavigate?.();
    await call("Page.navigate", { url: origin + hash });
    await ready(timeoutMs);
  };
  const layoutSettled = (selector: string) =>
    `!document.querySelector(${JSON.stringify(selector)}).getAnimations({subtree: true})
      .some(a => a.playState === "running" && a.effect?.getTiming().iterations !== Infinity)`;
  const currentTopology = () => {
    const req = observeMock.requests.findLast(r => r.path === "/api/moon/stream" &&
      (r.body as ObserveStreamRequest).channels?.includes("topology"))?.body as ObserveStreamRequest | undefined;
    assert.ok(req?.topology_column_limits);
    const body = { window: req.window, filter: req.filter, column_limits: req.topology_column_limits, max_nodes: req.topology_max_nodes };
    return js<TopologyResponse>(`fetch("/api/moon/topology", { method: "POST",
      headers: { "Content-Type": "application/json", "X-Dae-API": "1" }, body: JSON.stringify(${JSON.stringify(body)})
    }).then(response => response.json())`);
  };
  const overviewMapStage = 'document.querySelector(".overview-mini-globe-stage")';
  const scrollToOverviewMap = async () => {
    await until(`Boolean(${overviewMapStage})`);
    await js(`${overviewMapStage}.scrollIntoView({block:"center",behavior:"instant"})`);
  };
  const visit = async (name: "overview" | "devices" | "selector" | "explain") => {
    if (name === "explain") {
      await js(`document.querySelector('.page-nav a[href="#explain"]').click()`);
      await until(`document.querySelector('#explain-page').checkVisibility()`);
    } else {
      const overviewLink = await js('Boolean(document.querySelector(\'.page-nav a[href="#overview"]\'))');
      if (overviewLink) await js(`document.querySelector('.page-nav a[href="#overview"]').click()`);
      else if (await js('location.hash !== "" && location.hash !== "#overview"')) await js('location.hash = "#overview"');
      await until(`document.querySelector('#overview-page').checkVisibility()`);
    }
  };
  const pickManagedDevice = async (mac: string) => {
    await visit("overview");
    await until('document.querySelector("#overview-device-picker-trigger") !== null');
    await js('document.querySelector("#overview-device-picker-trigger").click()');
    await until('document.querySelector(".known-device-popover .known-device-search input") !== null');
    await js('document.querySelector(".known-device-popover .known-device-search input").focus()');
    await call("Input.insertText", { text: mac });
    const norm = mac.toLowerCase();
    await until(`document.querySelector('.known-device-popover [data-device-option="${norm}"], .known-device-popover [data-device-option="manual-mac"]') !== null`);
    await js(`(document.querySelector('.known-device-popover [data-device-option="${norm}"]') ?? document.querySelector('.known-device-popover [data-device-option="manual-mac"]')).click()`);
  };
  const setDisclosure = async (selector: string, open = true) => {
    const trigger = JSON.stringify(`${selector} > .disclosure-trigger`);
    await js(`(() => { const button = document.querySelector(${trigger}); if (button.getAttribute('aria-expanded') !== '${open}') button.click(); })()`);
    await until(`document.querySelector(${trigger}).getAttribute('aria-expanded') === '${open}'`);
  };
  const fillSearch = async (value: string) => {
    await js('document.querySelector(".node-search input").focus(); document.querySelector(".node-search input").select()');
    if (value) await call("Input.insertText", { text: value });
    else {
      await key("Backspace", 8);
      await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 });
    }
  };
  const row = 'document.querySelector(".selector-row")';
  const openPicker = async (view: "overview" | "selector" = "selector") => {
    await visit(view);
    await js(`${row}.querySelector('.node-picker').focus(); ${row}.querySelector('.node-picker').click()`);
    await until(`document.querySelector('.node-popover') !== null && document.activeElement.matches('.node-search input')`);
  };
  // Kumo selects open a listbox from their trigger; closed listboxes stay mounted but hidden.
  const listbox = '[...document.querySelectorAll("[role=listbox]")].find(list => list.checkVisibility())';
  const openSelect = async (trigger: string) => {
    await js(`document.querySelector(${JSON.stringify(trigger)}).focus()`);
    await key("ArrowDown", 40);
    await until(`${listbox}?.querySelector("[role=option]") != null`);
  };
  const optionLabels = async (trigger: string) => {
    await openSelect(trigger);
    const labels = await js<string[]>(`[...${listbox}.querySelectorAll("[role=option]")].map(option => option.textContent.trim())`);
    await key("Escape", 27);
    await until(`${listbox} === undefined`);
    return labels;
  };
  const choose = async (trigger: string, label: string, { ignoreCount = false } = {}) => {
    await openSelect(trigger);
    const optionLabel = ignoreCount ? 'option.textContent.trim().replace(/ \\(\\d[\\d,]*\\)$/, "")' : "option.textContent.trim()";
    await js(`[...${listbox}.querySelectorAll("[role=option]")].find(option => ${optionLabel} === ${JSON.stringify(label)}).click()`);
    await until(`${listbox} === undefined && document.querySelector(${JSON.stringify(trigger)}).textContent.includes(${JSON.stringify(label)})`);
  };
  const toastRoot = 'document.querySelector("#message")?.closest("[role=dialog], [role=alertdialog]")';
  // Notice icons are centered on their text block, one line or several (DESIGN.md).
  const iconsCentered = (selector: string) => js<string[]>(`[...document.querySelectorAll(${JSON.stringify(selector)})].filter(notice => notice.checkVisibility()).flatMap(notice => {
    const icon = notice.querySelector(".notice-icon, .trace-outcome-icon");
    if (!icon) return [];
    const text = notice.matches(".status-banner") ? notice.lastElementChild.firstElementChild : icon.nextElementSibling;
    const middle = rect => (rect.top + rect.bottom) / 2, offset = middle(icon.getBoundingClientRect()) - middle(text.getBoundingClientRect());
    return Math.abs(offset) < 1 ? [] : [notice.className + " " + offset.toFixed(2)];
  })`);
  const readableText = async (selector: string, pseudo: "::placeholder" | null = null) => {
    const samples = await js<[string, number][]>(`(() => {
      const canvas = document.createElement('canvas'), context = canvas.getContext('2d');
      const color = value => { context.clearRect(0, 0, 1, 1); context.fillStyle = value; context.fillRect(0, 0, 1, 1); return [...context.getImageData(0, 0, 1, 1).data]; };
      const blend = (front, back) => front.slice(0, 3).map((channel, i) => channel * front[3] / 255 + back[i] * (1 - front[3] / 255));
      const luminance = rgb => rgb.map(channel => { const value = channel / 255; return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4; }).reduce((sum, value, i) => sum + value * [0.2126, 0.7152, 0.0722][i], 0);
      return [...document.querySelectorAll(${JSON.stringify(selector)})].map(element => {
        const parents = []; for (let node = element; node; node = node.parentElement) parents.unshift(node);
        const background = parents.reduce((back, node) => blend(color(getComputedStyle(node).backgroundColor), back), [255, 255, 255]);
        const style = getComputedStyle(element, ${JSON.stringify(pseudo)});
        const foreground = color(style.color);
        foreground[3] *= Number(style.opacity);
        const back = luminance(background), front = luminance(blend(foreground, background));
        return [element.getAttribute("placeholder") ?? element.textContent, (Math.max(front, back) + 0.05) / (Math.min(front, back) + 0.05)];
      });
    })()`);
    assert.ok(samples.length, `contrast samples exist: ${selector}`);
    for (const [label, ratio] of samples) assert.ok(ratio >= 4.5, `${label}: ${ratio.toFixed(3)}:1 text contrast`);
  };
  // Review screenshot of one element, scrolled into view so it is painted.
  const elementShot = async (selector: string, name: string) => {
    if (!process.env.SCREENSHOT_DIR) return;
    const rect = await js<{ x: number; y: number; width: number; height: number }>(`(() => { const element = document.querySelector(${JSON.stringify(selector)}); element.scrollIntoView({ block: "start" }); const r = element.getBoundingClientRect(); return { x: r.x + scrollX, y: r.y + scrollY, width: r.width, height: r.height }; })()`);
    const image = await call("Page.captureScreenshot", { clip: { ...rect, scale: 1 }, captureBeyondViewport: true });
    await writeFile(join(process.env.SCREENSHOT_DIR, `${name}.png`), Buffer.from(image.data, "base64"));
  };
  const tap = async (selector: string, { scrollIntoView = true } = {}) => {
    const point = await js<{ x: number; y: number }>(`(async () => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (${scrollIntoView}) el.scrollIntoView({ block: "center" });
      await new Promise(requestAnimationFrame);
      await new Promise(requestAnimationFrame);
      const rect = el.getBoundingClientRect();
      const x = rect.x + rect.width / 2, y = rect.y + rect.height / 2;
      if (!el.contains(document.elementFromPoint(x, y))) throw new Error("Touch target is obscured");
      return { x, y };
    })()`);
    await call("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [point] });
    await call("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
  };
  const key = (name: string, code: number) => call("Input.dispatchKeyEvent", { type: "keyDown", key: name, code: name, windowsVirtualKeyCode: code });
  const activateButton = async () => {
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
  };
  const registeredTests: Array<{
    name: string;
    run: () => Promise<{ ok: boolean; durationMs: number; errorOutput?: string }>;
  }> = [];
  const runRegisteredTest = async (
    name: string,
    action: () => Promise<void>,
    { nodeCount, init, observabilityEnabled = true }: { nodeCount?: number; init?: string; observabilityEnabled?: boolean } = {},
  ): Promise<{ ok: boolean; durationMs: number; errorOutput?: string }> => {
    const started = Date.now();
    await call("Network.clearBrowserCookies");
    await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 1000, deviceScaleFactor: 1, mobile: false });
    const script = init && await call("Page.addScriptToEvaluateOnNewDocument", { source: init });
    try {
      await page("", () => {
        // The previous document must stop polling before the next fixture starts counting requests.
        resetFixture(nodeCount);
        fixture.observabilityEnabled = observabilityEnabled;
        exceptions.length = 0;
        browserLogs.length = 0;
      });
      await action();
      assert.deepEqual(exceptions, []);
      assert.deepEqual(browserLogs.filter(entry => cspViolation.test(entry)), [], "no CSP violations");
      return { ok: true, durationMs: Date.now() - started };
    }
    catch (error) {
      failures++;
      const lines: string[] = [
        `FAIL ${name}: ${error instanceof Error ? error.stack : JSON.stringify(error)}`,
        ...(browserLogs.length ? [browserLogs.slice(-8).join("\n")] : []),
      ];
      try {
        const pageState = await js('({ message: document.querySelector("#message")?.textContent, tone: document.querySelector("#message")?.dataset.tone, busy: document.querySelector("#controls")?.getAttribute("aria-busy"), focused: document.activeElement?.id })');
        const viewport = await js('({ width: innerWidth, scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth })');
        const overflow = await js('[...document.querySelectorAll("body *")].filter(el => el.checkVisibility() && (el.getBoundingClientRect().right > innerWidth + 1 || el.clientWidth && el.scrollWidth > el.clientWidth + 1)).slice(0, 12).map(el => ({ tag: el.tagName, id: el.id, class: el.className, width: el.getBoundingClientRect().width }))');
        lines.push(`Page state: ${JSON.stringify(pageState)}`);
        lines.push(`Viewport: ${JSON.stringify(viewport)}`);
        lines.push(`Overflow: ${JSON.stringify(overflow)}`);
        if (process.env.SCREENSHOT_DIR) {
          const image = await call("Page.captureScreenshot", { captureBeyondViewport: true });
          await writeFile(join(process.env.SCREENSHOT_DIR, `failure-${name.replaceAll(/[^a-z0-9]+/gi, "-")}.png`), Buffer.from(image.data, "base64"));
        }
      } catch {
        // Ignore secondary diagnostic capture errors if the page crashed.
      }
      return { ok: false, durationMs: Date.now() - started, errorOutput: lines.join("\n") + "\n" };
    } finally {
      if (script) await call("Page.removeScriptToEvaluateOnNewDocument", script);
    }
  };
  const test = async (
    name: string,
    action: () => Promise<void>,
    options: { nodeCount?: number; init?: string; observabilityEnabled?: boolean } = {},
  ) => {
    if (!name.includes(filter)) return;
    registeredTests.push({ name, run: () => runRegisteredTest(name, action, options) });
  };
  // Drive the app's two-second background interval; all other browser timers stay native.
  const pollTest = (
    name: string,
    action: (poll: () => Promise<void>) => Promise<void>,
    options: { nodeCount?: number; observabilityEnabled?: boolean } = {},
  ) =>
    test(name, () => action(() => js<void>("window.pollNow()")), { ...options, init: `
      const interval = window.setInterval.bind(window);
      window.setInterval = (callback, ms, ...args) => {
        if (ms !== 2000) return interval(callback, ms, ...args);
        if (window.pollNow) throw new Error("Ambiguous 2000ms poll interval");
        window.pollNow = () => callback(...args);
        return 0;
      };
    ` });
  await call("Page.enable");
  await call("Runtime.enable");
  await call("Network.enable");
  await call("Log.enable");

  await pollTest("a slow traffic series read survives faster status polls", async poll => {
    const held = { started: deferred(), release: deferred() };
    fixture.nextSeriesRead = held;
    seriesRequests.length = 0;
    try {
      await js('document.querySelector("#status-window-15m").click()');
      await held.started.promise;
      for (let i = 0; i < 2; i++) await poll();
      held.release.resolve();
      await until('document.querySelector("#device-traffic .chart-caption")?.textContent.includes("15m") && document.querySelector("#device-traffic .recharts-surface") !== null');
      assert.equal(seriesRequests.filter(r => r.window === "15m").length, 1);
    } finally { held.release.resolve(); }
  });

  await test("Live tablet initial Fit keeps the closed legend and tools clear of every card", async () => {
    await call("Emulation.setTouchEmulationEnabled", { enabled: true, maxTouchPoints: 5 });
    try {
      for (const [width, height] of [[834, 1194], [834, 751], [1024, 768], [1024, 460]] as const) {
        await call("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 2, mobile: true });
        await page("#observe/topology");
        const map = 'document.querySelector(".topology-canvas-wrap")';
        await until(`${map}?.querySelector("[data-node-id]") && Number(${map}.dataset.scale) < 1`);
        await until(`!${map}.getAnimations({ subtree: true }).some(a => a.id === "topology-camera" || a.id === "topology-placement" || ["d", "cx", "cy", "width", "height"].includes(a.transitionProperty))`);
        assert.ok(await js(`(() => {
          const footer = ${map}.querySelector(".topology-view-controls").getBoundingClientRect();
          const legendButton = ${map}.querySelector(".topology-legend-toggle").getBoundingClientRect();
          const boxes = ${map}.querySelectorAll("[data-node-id], [data-zone-frame] > rect:first-child");
          const canvas = ${map}.getBoundingClientRect();
          const title = ${map}.querySelector("[data-node-id] .font-semibold.truncate").getBoundingClientRect();
          return title.height >= 7 && legendButton.height >= 44 && legendButton.top >= footer.top && legendButton.bottom <= footer.bottom &&
            [...boxes].every(item => {
              const b = item.getBoundingClientRect();
              return b.left >= canvas.left && b.right <= canvas.right && b.top >= canvas.top && b.bottom <= footer.top - 3;
            });
        })()`), `initial Fit keeps every frame and card clear of the closed legend and controls at ${width}px`);
        if (process.env.SCREENSHOT_DIR) {
          const shot = await call("Page.captureScreenshot", { captureBeyondViewport: false });
          await writeFile(join(process.env.SCREENSHOT_DIR, `tablet-topology-fit-${width}x${height}.png`), Buffer.from(shot.data, "base64"));
        }
      }
    } finally {
      await call("Emulation.setTouchEmulationEnabled", { enabled: false });
    }
  });

  await test("Live tablet search and topology controls fit their pane with touch targets", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 1366, height: 834, deviceScaleFactor: 2, mobile: true });
    await call("Emulation.setTouchEmulationEnabled", { enabled: true, maxTouchPoints: 5 });
    const toggle = '[aria-controls="live-topology-legend"]';
    try {
      await page("#observe/topology");
      await until('!!document.querySelector(".topology-canvas-wrap [data-node-id]")');
      await choose("#observe-trim-picker", "1h");
      await until('document.querySelector("#observe-window-1h").ariaPressed === "true"');
      assert.ok(await js('!document.querySelector("#observe-window-1h").checkVisibility()'), "touch tablets keep one visible trim control");
      assert.ok(await js('parseFloat(getComputedStyle(document.querySelector("#observe-filter-input")).fontSize) >= 16'), "search avoids mobile focus zoom");
      for (const selector of ["#observe-filter-input", "#observe-pause-toggle", ".topology-view-controls [aria-label='Zoom in']", toggle]) {
        assert.ok(await js(`(() => { const r = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect(); return r.width >= 44 && r.height >= 44 })()`), selector);
      }
      await tap(toggle);
      await until(`document.querySelector('${toggle}').ariaExpanded === 'true'`);
      assert.ok(await js(`(() => {
        const legend = document.querySelector(".topology-legend").getBoundingClientRect();
        const controls = document.querySelector(".topology-view-controls").getBoundingClientRect();
        return legend.width > 0 && legend.bottom < controls.top;
      })()`), "the open legend stays clear of its bottom toolbar");
      await tap("#observe-filter-input");
      assert.ok(await js('document.activeElement.id === "observe-filter-input" && visualViewport.scale === 1'));
      await tap("#topology-log-toggle");
      await until(`!document.querySelector(".topology-legend-toggle").checkVisibility() && ${layoutSettled(".topology-split")}`);
      await tap('.topology-view-controls [aria-label="Zoom in"]');
      await until('!!document.querySelector("#topology-reset-view")');
      assert.ok(await js(`(() => {
        const legend = document.querySelector(".topology-legend").getBoundingClientRect();
        const controls = document.querySelector(".topology-view-controls").getBoundingClientRect();
        return legend.width > 0 && legend.right < controls.left;
      })()`), "the wide pane fits the legend next to the expanded toolbar");
      await page("#observe/topology?device=02%3A00%3A00%3A00%3A00%3A10");
      const scope = '.observe-device-selector .observe-filter-chips';
      await until(`Boolean(document.querySelector('${scope} [data-chip-invert]'))`);
      assert.equal(await js('document.querySelectorAll(".observe-filter-chips").length'), 1);
      assert.equal(await js('Boolean(document.querySelector(\'[aria-label="Quick device focus"]\'))'), false);
      assert.ok(await js('document.querySelector(".observe-filter-bar").getBoundingClientRect().height < 120'), "a single device fits on the second toolbar row");
      await tap(scope + ' [aria-label^="Remove filter"]');
      await until('!document.querySelector(".observe-filter-chips") && !location.hash.includes("device=")');
    } finally {
      await call("Emulation.setTouchEmulationEnabled", { enabled: false });
    }
  });

  await test("Live tablet toolbar gives search and devices one row each", async () => {
    const view = '[aria-label="View options"]';
    try {
      for (const width of [640, 834, 1024]) {
        await call("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 2, mobile: true });
        await call("Emulation.setTouchEmulationEnabled", { enabled: true, maxTouchPoints: 5 });
        await page("#observe/topology");
        await until('document.querySelector("[data-compact-live] #observe-device-picker-trigger")?.checkVisibility() && !!document.querySelector(".topology-canvas-wrap [data-node-id]")');
        await js('window.scrollTo({top: 0, behavior: "instant"})');
        const bar = 'document.querySelector(".observe-filter-bar")';
        const height = await js<number>(`${bar}.offsetHeight`);
        assert.ok(height <= 120, `${width}px toolbar took ${height}px`);
        const unreachable = await js(`["#observe-filter-input", "#observe-filter-kernel", "#observe-device-picker-trigger", "#capture-settings-trigger", "#observe-pause-toggle", '${view}'].flatMap(s => {
          const el = ${bar}.querySelector(s), r = el.getBoundingClientRect(), hit = document.elementFromPoint(r.x + r.width/2, r.y + r.height/2);
          return el.offsetWidth >= 44 && el.offsetHeight >= 44 && el.contains(hit) ? [] : [{s, rect: r.toJSON(), hit: hit?.outerHTML.slice(0, 100)}];
        })`);
        assert.deepEqual(unreachable, [], `unreachable controls at ${width}px`);
        assert.ok(await js("document.documentElement.scrollWidth === innerWidth"), "the toolbar fits the page");
        assert.ok(await js('!document.querySelector("#observe-trim-picker").checkVisibility()'));
        await tap(view);
        await until('document.querySelector("#observe-trim-picker").checkVisibility()');
        await choose("#observe-trim-picker", "1h");
        await until('document.querySelector("#observe-window-1h").ariaPressed === "true"');
        await tap(view);
        await until(`${bar}.offsetHeight === ${height} && !document.querySelector("#observe-trim-picker").checkVisibility()`);
      }
    } finally {
      await call("Emulation.setTouchEmulationEnabled", { enabled: false });
    }
  });

  await test("Retry clears the topology error and keeps the requested column limits", async () => {
    observeCacheEpoch++;
    fixture.topologyUnavailable = true;
    observeMock.flows = [];
    await page("#observe/topology");
    await until('[...document.querySelectorAll(".topology-canvas-wrap *")].some(el => el.textContent === "Loading live topology…" && el.checkVisibility())');
    await js("window.releaseTopologyRead()");
    const retry = '[...document.querySelectorAll("#observe-live-workspace button")].find(b => b.textContent.trim() === "Retry")';
    await until(`Boolean(${retry})`);
    fixture.topologyUnavailable = false;
    await js(`(${retry}).click()`);
    await until(`!(${retry}) && Boolean(document.querySelector(".topology-canvas-wrap [data-node-id]"))`);
    const latest = observeMock.requests.filter(r => r.path === "/api/moon/topology").at(-1);
    assert.ok((latest?.body as { column_limits?: Record<string, number> })?.column_limits?.destination);
  }, { init: `(() => {
    const fetch = window.fetch;
    const gate = new Promise(resolve => { window.releaseTopologyRead = resolve; });
    window.fetch = function(url, options) {
      if (String(url).endsWith("/api/moon/topology")) return gate.then(() => fetch.call(this, url, options));
      if (String(url).endsWith("/api/moon/stream") && JSON.parse(options.body).channels.includes("topology")) {
        return Promise.resolve(new Response(new ReadableStream(), { headers: { "Content-Type": "text/event-stream" } }));
      }
      return fetch.call(this, url, options);
    };
  })()` });

  await test("Live waits for the initial fallback snapshot after a stream disconnect", async () => {
    await page("#observe/topology");
    const canvas = 'document.querySelector(".topology-canvas-wrap")';
    const world = `${canvas}.querySelector(".hubble-world")`;
    await until(`window.closedInitialStream && window.releaseSnapshot && ${canvas}?.textContent.includes("Loading live topology…") && !!${world}`);
    assert.equal(await js(`${world}.checkVisibility({ visibilityProperty: true })`), false,
      "flow rows alone cannot reveal a partial first scene while REST is pending");
    await js("window.releaseSnapshot()");
    await until(`${world}?.checkVisibility({ visibilityProperty: true })`);
  }, { init: `(() => {
    const fetch = window.fetch;
    window.fetch = function(url, options) {
      if (String(url).includes("/api/moon/topology")) {
        return new Promise(resolve => { window.releaseSnapshot = () => resolve(fetch.call(this, url, options)); });
      }
      if (String(url).endsWith("/api/moon/stream") && JSON.parse(options.body).channels.includes("topology")) {
        window.closedInitialStream = true;
        return Promise.resolve(new Response("", { headers: { "Content-Type": "text/event-stream" } }));
      }
      return fetch.call(this, url, options);
    };
  })()` });

  await test("Live topology waits for fresh rates after a disconnect and recovers from a failed fallback", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    await page("#observe/topology");
    const canvas = 'document.querySelector(".topology-canvas-wrap")';
    const animates = `${canvas}?.querySelector('[data-pulse-canvas="base"]')?.dataset.pulseAnimating === "true"`;
    const status = `${canvas}.querySelector('[role=status]').textContent`;
    const graphVisible = `${canvas}.querySelector(".hubble-world")?.checkVisibility({ visibilityProperty: true })`;
    const failed = 'document.querySelector("#observe-live-workspace").textContent.includes("Topology snapshot refresh failed")';
    await until(`${canvas}?.textContent.includes("Loading live topology…") && !!document.querySelector("tr[data-flow-id]")`);
    assert.equal(await js(`${canvas}.querySelectorAll('[data-node-id]').length`), 0);
    await until(`typeof window.releaseFirstRead === "function" && ${canvas}.querySelector('[data-node-id]') && ${canvas}.textContent.includes("Loading live topology…") && !${graphVisible}`);
    assert.equal(await js(animates), false, "cards derived from flow history cannot replay their cached rates");
    await js("window.releaseFirstRead(); window.openTopology()");
    await until(`(${animates}) && ${graphVisible}`);
    const topology = await currentTopology();
    await js(`${canvas}.querySelector('[aria-label="Zoom in"]').click()`);
    const zoom = await js<string>(`${canvas}.dataset.scale`);
    await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 866, deviceScaleFactor: 1, mobile: false });
    fixture.topologyUnavailable = true;
    await js("window.disconnectTopology()");
    await until(`${status} === "Live traffic disconnected" && !(${animates})`);
    await until("typeof window.sendTopologyFrame === 'function'");
    await js(`window.sendTopologyFrame({type: "heartbeat", seq: 9000, timestamp: new Date().toISOString()})`);
    await until(failed);
    assert.equal(await js(status), "Live traffic disconnected");
    assert.equal(await js(animates), false);
    assert.ok(await js(graphVisible), "the previous graph stays visible");
    assert.equal(await js(`${canvas}.dataset.scale`), zoom, "resizing and reconnection preserve manual zoom");
    const timestamp = new Date().toISOString();
    const recovered = { type: "topology", seq: 9001, timestamp, topology: { ...topology, observed_at: timestamp } };
    await js(`window.sendTopologyFrame(${JSON.stringify(recovered)})`);
    await until(`!${failed} && (${animates}) && ${status} === ""`);

    await js('Object.defineProperty(document, "hidden", { configurable: true, value: true }); document.dispatchEvent(new Event("visibilitychange"))');
    await until(`!(${animates})`);
    await js('delete window.sendTopologyFrame; delete document.hidden; document.dispatchEvent(new Event("visibilitychange"))');
    await until("typeof window.sendTopologyFrame === 'function'");
    await js('window.sendTopologyFrame({type: "heartbeat", seq: 9002, timestamp: new Date().toISOString()})');
    await until(failed);
    assert.equal(await js(animates), false, "returning to the tab waits for a new sample even after a heartbeat");
    const next = new Date().toISOString();
    await js(`window.sendTopologyFrame(${JSON.stringify({ ...recovered, seq: 9003, timestamp: next, topology: { ...topology, observed_at: next } })})`);
    await until(`!${failed} && (${animates})`);
    const empty = { ...topology, observed_at: new Date(Date.now() + 1).toISOString(), nodes: [], edges: [], contracted_edges: [] };
    await js(`window.sendTopologyFrame(${JSON.stringify({ ...recovered, seq: 9004, timestamp: empty.observed_at, topology: empty })})`);
    await until(`${canvas}.textContent.includes("No topology traffic yet") && !(${animates})`);
    assert.ok(await js('document.querySelector("tr[data-flow-id]") !== null'), "the traffic log keeps its own history");
    await js('document.querySelector("#observe-clear-flows").click()');
    await until('!document.querySelector("tr[data-flow-id]")');
    assert.ok(await js(`${canvas}.textContent.includes("No topology traffic yet")`), "clearing an idle graph needs no new sample");
  }, { init: `(() => {
    const fetch = window.fetch;
    window.fetch = function(url, options) {
      if (String(url).endsWith("/api/moon/topology") && !window.releaseFirstRead) {
        return new Promise(resolve => { window.releaseFirstRead = () => resolve(fetch.call(this, url, options)); });
      }
      if (!String(url).endsWith("/api/moon/stream") || !JSON.parse(options.body).channels.includes("topology")) {
        return fetch.call(this, url, options);
      }
      if (!window.disconnectTopology) {
        const connection = new AbortController();
        options.signal.addEventListener("abort", () => connection.abort(), { once: true });
        window.disconnectTopology = () => connection.abort();
        return new Promise(resolve => { window.openTopology = resolve; })
          .then(() => fetch.call(this, url, { ...options, signal: connection.signal }));
      }
      return Promise.resolve(new Response(new ReadableStream({ start(controller) {
        options.signal.addEventListener("abort", () => controller.close(), { once: true });
        window.sendTopologyFrame = event => controller.enqueue(new TextEncoder().encode("data: " + JSON.stringify(event) + "\\n\\n"));
      } }), { headers: { "Content-Type": "text/event-stream" } }));
    };
  })()` });

  await test("Live contains trackpad scrolling and pinch zoom within the graph", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    await page("#observe/topology");
    const graph = 'document.querySelector(".topology-canvas-wrap")';
    const scale = `Number(${graph}.dataset.scale)`;
    await until(`${graph}?.querySelector("[data-node-id]") && ${scale} < 1`);
    await js('document.body.style.minHeight = "240vh"; window.scrollTo(0, 60)');
    const point = await js<{ x: number; y: number }>(`(() => {
      const box = ${graph}.getBoundingClientRect();
      return { x: Math.round(box.left + box.width * 0.55), y: Math.round(box.top + box.height * 0.55) };
    })()`);
    const initial = await js<number>(scale);
    await call("Input.synthesizeScrollGesture", { ...point, yDistance: 150, speed: 160, gestureSourceType: "mouse", preventFling: true });
    await until(`${scale} > ${initial + 0.02}`);
    assert.equal(await js("scrollY"), 60);
    const zoomed = await js<number>(scale);
    await call("Input.synthesizePinchGesture", { ...point, scaleFactor: 1.25, relativeSpeed: 300, gestureSourceType: "mouse" });
    await until(`${scale} > ${zoomed + 0.01}`);
    assert.equal(await js("visualViewport.scale"), 1);
  });

  await test("Live pans cached edges with their hit targets on a high-DPI display", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1000, deviceScaleFactor: 5, mobile: false });
    await page("#observe/topology");
    const graph = 'document.querySelector(".topology-canvas-wrap")';
    const world = `${graph}.querySelector(".hubble-world")`;
    const cardLeft = `${world}.querySelector("[data-node-id]").getBoundingClientRect().left`;
    await until(`${graph}?.querySelector("[data-edge-hit]") && !${world}.getAnimations().some(a => a.id === "topology-camera")`);
    const start = await js<{ x: number; y: number }>(`(() => {
      const ctx = ${graph}.querySelector("[data-edge-canvas]").getContext("2d");
      const clear = ctx.clearRect.bind(ctx);
      window.edgeRedraws = 0;
      ctx.clearRect = (...args) => { window.edgeRedraws++; clear(...args); };
      const view = ${graph}.getBoundingClientRect();
      return { x: view.left + view.width / 4, y: view.bottom - 52 };
    })()`);
    const checkPixels = async () => {
      const samples = await js<boolean[]>(`(() => {
        const view = ${graph}.getBoundingClientRect(), canvas = ${graph}.querySelector("[data-edge-canvas]");
        const bounds = canvas.getBoundingClientRect(), ctx = canvas.getContext("2d"), samples = [];
        for (const path of ${graph}.querySelectorAll("[data-edge-hit], [data-trunk-hit]")) {
          const point = path.getPointAtLength(path.getTotalLength() * 0.46).matrixTransform(path.getScreenCTM());
          if (point.x < view.left + 4 || point.x > view.right - 4 || point.y < view.top + 4 || point.y > view.bottom - 4) continue;
          const x = Math.round((point.x - bounds.left) * canvas.width / bounds.width);
          const y = Math.round((point.y - bounds.top) * canvas.height / bounds.height);
          const pixels = ctx.getImageData(x - 4, y - 4, 9, 9).data;
          samples.push(pixels.some((value, i) => i % 4 === 3 && value > 14));
        }
        return samples;
      })()`);
      assert.ok(samples.length > 0 && samples.every(Boolean), "visible hit paths align with painted edge pixels");
    };
    const move = (dx: number, dy = 0) => call("Input.dispatchMouseEvent", {
      type: "mouseMoved", button: "middle", buttons: 4, x: start.x + dx, y: start.y + dy,
    });
    await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "middle", buttons: 4, clickCount: 1, ...start });
    await move(8);
    await until(`Boolean(${world}.style.transform)`);
    const left = await js<number>(cardLeft);
    const redraws = await js<number>("window.edgeRedraws");
    await move(50);
    await until(`${cardLeft} > ${left + 30}`);
    assert.equal(await js("window.edgeRedraws"), redraws, "a short pan reuses the bitmap");
    await checkPixels();
    await move(410, -130);
    await until(`${cardLeft} > ${left + 350} && window.edgeRedraws > ${redraws}`);
    await checkPixels();
    const scale = await js<number>(`Number(${graph}.dataset.scale)`);
    await call("Input.dispatchMouseEvent", { type: "mouseWheel", buttons: 4, x: start.x + 410, y: start.y - 130, deltaX: 0, deltaY: -100 });
    await until(`Number(${graph}.dataset.scale) > ${scale}`);
    const zoomedLeft = await js<number>(cardLeft);
    await move(420, -130);
    await until(`Math.abs(${cardLeft} - ${zoomedLeft + 10}) < 1`);
    await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "middle", clickCount: 1, x: start.x + 440, y: start.y - 130 });
    await until(`!${world}.style.transform && Math.abs(${cardLeft} - ${zoomedLeft + 30}) < 1`);
  });

  await test("Dense topology mounts newly visible cards while dragging and zooming", async () => {
    const flows = Array.from({ length: 110 }, (_, i) => ({
      ...observeMock.flows[0]!, id: `dense-${i}`, flow_id: String(1000 + i),
      source_ip: `192.168.9.${i + 1}`, domain: i === 0 ? "a-very-long-service-hostname-for-the-dense-overview.example" : `host${i}.example`,
      sni: undefined,
      mac: undefined, hostname: undefined, process_name: undefined, node_id: undefined, node_name: undefined,
      verdict: "direct" as const, datapath: "kernel" as const, mitm: false, outbound: "direct",
    }));
    await call("Emulation.setDeviceMetricsOverride", { width: 1800, height: 1200, deviceScaleFactor: 1, mobile: false });
    await page("#observe/topology", () => { observeMock.topology = deriveTopologyFromFlows(flows, "15m", 1); });
    const canvas = 'document.querySelector(".topology-canvas-wrap")';
    const expand = `${canvas}?.querySelector('[aria-label="Expand all hidden nodes"]')`;
    await until(`Boolean(${expand}) && ${canvas}.querySelector(".hubble-world")?.checkVisibility({ visibilityProperty: true })`);
    const recordProxyPaint = () => js(`(() => {
      const ctx = ${canvas}.querySelector("[data-edge-canvas]").getContext("2d");
      const clear = ctx.clearRect.bind(ctx), rect = ctx.roundRect.bind(ctx), text = ctx.fillText.bind(ctx);
      window.proxyPaint = { cards: 0, fonts: [], titles: [], ellipsized: false, overflow: false };
      ctx.clearRect = (...args) => { window.proxyPaint = { cards: 0, fonts: [], titles: [], ellipsized: false, overflow: false }; clear(...args); };
      ctx.roundRect = (...args) => { window.proxyPaint.cards++; window.proxyPaint.box = args.slice(0, 4); rect(...args); };
      ctx.fillText = (...args) => {
        const p = window.proxyPaint;
        p.fonts.push(ctx.font);
        p.ellipsized ||= args[0].endsWith("…");
        p.overflow ||= ctx.measureText(args[0]).width > p.box[2] - 26;
        if (ctx.font.startsWith("600 ")) p.titles.push({ label: args[0], box: p.box });
        text(...args);
      };
    })()`);
    await recordProxyPaint();
    await js(`${expand}.click()`);
    const world = `${canvas}.querySelector(".hubble-world")`;
    const zoom = `${canvas}.querySelector('[aria-label="Zoom in"]')`;
    const settled = `!${world}.style.transform && !${world}.getAnimations().some(a => a.id === "topology-camera")`;
    const visible = `(() => {
      const view = ${canvas}.getBoundingClientRect();
      return [...${canvas}.querySelectorAll('[data-node-id]')].filter(el => {
        const box = el.getBoundingClientRect();
        return box.left < view.right && box.right > view.left && box.top < view.bottom && box.bottom > view.top;
      }).map(el => el.dataset.nodeId).sort();
    })()`;
    // Expanded 221-node overview enters Canvas card proxy LOD (>100 visible cards) with lean DOM.
    await until(`${canvas}.dataset.cardLod === "canvas" && ${settled}`);
    assert.ok(await js<number>(`${canvas}.querySelectorAll('[data-node-id]').length`) <= 20, "Canvas LOD keeps dense overview DOM lean");
    assert.ok(await js(`(() => {
      const w = ${world}, scale = Number(${canvas}.dataset.scale);
      const edge = w.querySelector("[data-edge-canvas]");
      return Math.abs(Number(getComputedStyle(w).zoom) - scale) < 0.001 &&
        Math.abs(edge.getBoundingClientRect().width / parseFloat(edge.style.width) - scale) < 0.001;
    })()`), "the fitted overview paints at the same scale as its visible connectors");

    // Hovering & clicking a Canvas LOD proxy card inside the LAN frame mounts its interactive HTML card via AABB hit-testing.
    const lanHit = await js<{ x: number; y: number } | null>(`(() => {
      const r = document.querySelector('[data-zone-frame-id="zone:lan"] > rect')?.getBoundingClientRect();
      return r ? { x: r.left + r.width * 0.25, y: r.top + Math.min(r.height * 0.25, 42) } : null;
    })()`);
    assert.ok(lanHit, "LAN zone frame is visible in fitted Canvas LOD overview");
    await js(`(() => {
      const surface = ${world}.querySelector("[data-edge-canvas]");
      const bounds = surface.getBoundingClientRect(), ctx = surface.getContext("2d");
      const dx = surface.width / bounds.width, dy = surface.height / bounds.height;
      const pixels = ctx.getImageData(0, 0, surface.width, surface.height);
      window.proxyRowContrast = (card, top, bottom) => {
        const box = card.getBoundingClientRect();
        let min = 255, max = 0;
        for (let y = Math.ceil((box.top + box.height * top - bounds.top) * dy); y < (box.top + box.height * bottom - bounds.top) * dy; y++) {
          for (let x = Math.ceil((box.left + box.width * 0.12 - bounds.left) * dx); x < (box.left + box.width * 0.70 - bounds.left) * dx; x++) {
            const green = pixels.data[(y * pixels.width + x) * 4 + 1];
            min = Math.min(min, green); max = Math.max(max, green);
          }
        }
        return max - min;
      };
    })()`);
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: lanHit.x, y: lanHit.y });
    await until(`${canvas}.querySelectorAll('[data-node-id]').length >= 1`);
    await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "left", buttons: 1, clickCount: 1, x: lanHit.x, y: lanHit.y });
    await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", clickCount: 1, x: lanHit.x, y: lanHit.y });
    await until(`${canvas}.querySelector('[data-node-id][data-selected="true"]') !== null`);
    const selected = `${canvas}.querySelector('[data-node-id][data-selected="true"]')`;
    await until(`${selected}?.checkVisibility({ visibilityProperty: true }) && !${canvas}.textContent.includes("Loading live topology…")`);
    if (process.env.SCREENSHOT_DIR) {
      const shot = await call("Page.captureScreenshot", { captureBeyondViewport: false });
      await writeFile(join(process.env.SCREENSHOT_DIR, "dense-overview-selected-card.png"), Buffer.from(shot.data, "base64"));
    }
    assert.ok(await js(`(() => {
      const { cards, fonts } = window.proxyPaint;
      return cards > 100 && fonts.length === 2 * cards && new Set(fonts).size === 2 &&
        ${selected}.hasAttribute("data-canvas-face") && !${selected}.querySelector("span.flex-1.truncate");
    })()`), "every compact card retains its two painted labels when an interaction target mounts");
    assert.ok(await js("window.proxyPaint.ellipsized && !window.proxyPaint.overflow"), "long labels end in an ellipsis inside the card");
    assert.ok(await js(`window.proxyRowContrast(${selected}, 0.18, 0.47) > 12 && window.proxyRowContrast(${selected}, 0.50, 0.80) > 12`),
      "the fitted canvas paints a title and a summary inside the card before hover mounts its HTML");
    // Clear selection via Escape before zoom/pan test.
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape" });
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape" });
    await until(`${canvas}.querySelector('[data-node-id][data-selected="true"]') === null`);

    // Zooming in reduces visible cards <= 100, automatically switching back to rich HTML DOM cards.
    for (let i = 0; i < 10; i++) await js(`${zoom}.click()`);
    await until(`Number(${canvas}.dataset.scale) > 1 && ${canvas}.dataset.cardLod === "dom" && ${settled}`);
    assert.ok(await js(`Array.from(${world}.querySelectorAll('[data-node-id]:not([data-node-kind="collapsed"])')).every(el => el.querySelector("[data-traffic-basis]") && !el.hasAttribute("data-canvas-face"))`), "zoomed cards restore the full face across the viewport");
    const zoomed = await js<string[]>(visible);
    assert.ok(zoomed.length > 0 && zoomed.length <= 100, "zoomed-in region mounts crisp HTML cards while leaving offscreen cards culled");

    const start = await js<{ x: number; y: number }>(`(() => {
      const box = ${canvas}.getBoundingClientRect();
      return { x: box.left + box.width / 2, y: box.bottom - 65 };
    })()`);
    const end = { ...start, y: start.y - 820 };
    await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "middle", buttons: 4, clickCount: 1, ...start });
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", button: "middle", buttons: 4, ...end });
    await until(`Boolean(${world}.style.transform)`);
    const held = await js<string[]>(visible);
    await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "middle", clickCount: 1, ...end });
    await until(settled);
    assert.ok(held.some(id => !zoomed.includes(id)), "the held pointer reveals new cards");
    assert.deepEqual(held, await js<string[]>(visible), "releasing the pointer adds no missing cards");

    const wheel = await js<string[]>(`(async () => {
      for (let i = 0; i < 3; i++) ${canvas}.dispatchEvent(new WheelEvent("wheel", {
        deltaY: 100, clientX: ${start.x}, clientY: ${start.y}, bubbles: true, cancelable: true,
      }));
      await new Promise(requestAnimationFrame);
      return ${visible};
    })()`);
    await until(settled);
    assert.ok(wheel.some(id => !held.includes(id)), "zooming out brings new cards into view");
    assert.deepEqual(wheel, await js<string[]>(visible), "wheel zoom-out reveals cards before the gesture settles");

    const scaleBefore = await js<number>(`Number(${canvas}.dataset.scale)`);
    await js(`(() => {
      const wheel = deltaY => ${canvas}.dispatchEvent(new WheelEvent("wheel", {
        deltaY, clientX: ${start.x}, clientY: ${start.y}, bubbles: true, cancelable: true,
      }));
      for (let i = 0; i < 20; i++) wheel(-2.5);
      wheel(50);
      return new Promise(requestAnimationFrame);
    })()`);
    await until(settled);
    assert.equal(await js(`Number(${canvas}.dataset.scale)`), scaleBefore,
      "small trackpad deltas and one equal reverse wheel distance cancel out");

    // Fitting the full graph again switches distant cards back to canvas.
    await js(`${canvas}.querySelector('[aria-label="Fit graph to view"]').click()`);
    await until(`${canvas}.dataset.cardLod === "canvas" && ${settled}`);

    await js(`${canvas}.focus({ preventScroll: true })`);
    const focusedId = 'document.activeElement.closest("[data-node-id]")?.dataset.nodeId';
    const scroll = await js("window.scrollY");
    await key("ArrowDown", 40);
    const first = await js<string>(focusedId);
    assert.ok(first, "a canvas card gains native keyboard focus");
    await key("ArrowDown", 40);
    const second = await js<string>(focusedId);
    assert.ok(second && second !== first, "the next canvas card gains native keyboard focus");
    await key("ArrowUp", 38);
    assert.equal(await js(focusedId), first);
    assert.equal(await js("window.scrollY"), scroll);
    assert.ok(await js<number>(`${canvas}.querySelectorAll('[data-node-id]').length`) < 40);
    await key("ContextMenu", 93);
    await until('document.activeElement.matches("[data-context-action=inspect]")');
    await key("Escape", 27);
    await until(`${focusedId} === ${JSON.stringify(first)}`);
    await key("ContextMenu", 93);
    await until('document.activeElement.matches("[data-context-action=inspect]")');
    for (let i = 0; i < 4 && !await js('document.activeElement.matches("[data-context-action=copy]")'); i++) await key("Tab", 9);
    assert.ok(await js('document.activeElement.matches("[data-context-action=copy]")'));
    await activateButton();
    await until(`${focusedId} === ${JSON.stringify(first)}`);
    await key("Enter", 13);
    await until('document.activeElement.id === "observe-inspector-pane"');
    await key("Escape", 27);
    await until(`${focusedId} === ${JSON.stringify(first)}`);

    await call("Emulation.setDeviceMetricsOverride", { width: 1200, height: 700, deviceScaleFactor: 1, mobile: false });
    await call("Emulation.setTouchEmulationEnabled", { enabled: true });
    await page("#observe/topology");
    await until(`Boolean(${expand}) && ${canvas}.querySelector(".hubble-world")?.checkVisibility({ visibilityProperty: true })`);
    await recordProxyPaint();
    await js(`${expand}.click()`);
    await until(`Number(${canvas}.dataset.scale) < 0.27 && ${canvas}.dataset.cardLod === "canvas" && ${settled}`);
    await until(`window.proxyPaint.cards > 100 && window.proxyPaint.fonts.length === 2 * window.proxyPaint.cards`);
    await until(`${world}.checkVisibility({ visibilityProperty: true })`);
    const destinationCenters = () => js<{ label: string; x: number; y: number }[]>(`(() => {
      const graph = ${canvas}, world = graph.querySelector(".hubble-world");
      const canvas = world.querySelector("[data-edge-canvas]"), ctx = canvas.getContext("2d");
      const bounds = canvas.getBoundingClientRect(), matrix = ctx.getTransform(), viewport = graph.getBoundingClientRect();
      window.paintedCardAt = (x, y) => {
        const p = new DOMPoint((x - bounds.x) * canvas.width / bounds.width, (y - bounds.y) * canvas.height / bounds.height).matrixTransform(matrix.inverse());
        return window.proxyPaint.titles.findLast(({box: [l, t, w, h]}) => p.x >= l && p.y >= t && p.x <= l+w && p.y <= t+h)?.label;
      };
      return window.proxyPaint.titles.filter(t => /^host[0-9]+/.test(t.label)).map(({ label, box: [x,y,w,h] }) => {
        const pt = new DOMPoint(x + w/2, y + h/2).matrixTransform(matrix);
        return { label, x: bounds.x + pt.x * bounds.width / canvas.width, y: bounds.y + pt.y * bounds.height / canvas.height };
      }).filter(({ x, y }) => {
        if (x <= viewport.left || x >= viewport.right || y <= viewport.top || y >= viewport.bottom) return false;
        const hit = document.elementFromPoint(x, y);
        return (hit === graph || world.contains(hit)) && !hit?.closest("[data-node-id], button");
      }).slice(0, 2);
    })()`);
    try {
      await until(`${world}.checkVisibility({ visibilityProperty: true }) && ${settled} && ${layoutSettled(".topology-split")}`);
      const [touch] = await destinationCenters();
      assert.ok(touch, "a destination card is visible for first contact");
      assert.ok(await js(`!document.elementFromPoint(${touch.x}, ${touch.y})?.closest("[data-node-id]")`), "first contact starts on a painted card");
      await call("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x: touch.x, y: touch.y }] });
      await until(`${canvas}.querySelector("[data-topology-context-menu]")?.textContent.includes(${JSON.stringify(touch.label)})`);
      await call("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
      await key("Escape", 27);
    } finally {
      await call("Emulation.setTouchEmulationEnabled", { enabled: false });
    }
    // Overlap two resting destinations. The upper painted label must receive input.
    await until(`${world}.checkVisibility({ visibilityProperty: true }) && ${settled}`);
    const [from, to] = await destinationCenters();
    assert.ok(from && to, "two destination cards are visible");
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: from.x, y: from.y });
    await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "left", buttons: 1, clickCount: 1, x: from.x, y: from.y });
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", buttons: 1, x: to.x, y: to.y });
    try {
      await until(`${canvas}.dataset.dragging && window.paintedCardAt(${to.x}, ${to.y}) === ${JSON.stringify(from.label)} &&
        document.elementFromPoint(${to.x}, ${to.y})?.closest("[data-node-id]")?.dataset.nodeId === ${canvas}.dataset.dragging`);
      const move = (dx: number) => call("Input.dispatchMouseEvent", { type: "mouseMoved", buttons: 1, x: to.x + dx, y: to.y });
      await js(`(() => {
        const el = ${world}.querySelector("[data-edge-canvas]"), ctx = el.getContext("2d");
        window.readCardPixels = () => ctx.getImageData(0, 0, el.width, el.height).data;
        const draw = ctx.drawImage.bind(ctx);
        ctx.drawImage = (bitmap, ...args) => { window.dragBitmap = bitmap; draw(bitmap, ...args); };
      })()`);
      await move(3);
      await until("Boolean(window.dragBitmap)");
      await js(`window.cachedCardPixels = window.readCardPixels();
        window.dragBitmap.getContext("2d").isContextLost = () => true;
        window.proxyPaint.cards = 0;`);
      await move(0);
      await until("window.proxyPaint.cards > 100");
      await js("window.proxyPaint.cards = 0");
      await move(3);
      await until("window.proxyPaint.cards > 100");
      assert.ok(await js(`(() => {
        const cached = window.cachedCardPixels, direct = window.readCardPixels();
        if (cached.length !== direct.length) return false;
        for (let i = 0; i < cached.length; i += 4) {
          const a = cached[i+3], b = direct[i+3];
          if (Math.abs(a-b) > 2) return false;
          // Compositing a transparent 8-bit bitmap rounds premultiplied channels once more.
          for (let c = 0; c < 3; c++) if (Math.abs(cached[i+c]*a - direct[i+c]*b) > 3*255) return false;
        }
        return true;
      })()`), "stationary card pixels and the overlapping dragged card match a direct repaint after cache loss");
    } finally {
      await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", clickCount: 1, x: to.x, y: to.y });
    }
  });

  await test("Fitting a dense topology animates into its viewport and zoom paints at native resolution", async () => {
    await page("#observe/topology");
    const canvas = 'document.querySelector(".topology-canvas-wrap")';
    const world = `${canvas}.querySelector(".hubble-world")`;
    await until(`Boolean(${canvas}?.querySelector("[data-node-id]"))`);
    await js(`void Object.assign(${canvas}.style, {width:"300px", height:"280px", minHeight:"0", flex:"none"})`);
    await until(`${canvas}.getBoundingClientRect().width < 310`);
    const fit = () => js(`${canvas}.querySelector('[aria-label="Fit graph to view"]').click()`);
    const zoomIn = () => js(`${canvas}.querySelector('[aria-label="Zoom in"]').click()`);
    const settled = `!${world}.getAnimations().some(a => a.id === "topology-camera")`;
    const contained = `(() => {
      const r = ${canvas}.getBoundingClientRect();
      return [...${world}.querySelectorAll("[data-node-id], [data-zone-frame] > rect:first-child")].every(e => {
        const b = e.getBoundingClientRect();
        return b.left >= r.left - 1 && b.top >= r.top - 1 && b.right <= r.right + 1 && b.bottom <= r.bottom - 38;
      });
    })()`;
    await fit();
    await until(`${settled} && ${contained}`);
    const scale = await js<number>(`Number(${canvas}.dataset.scale)`);
    assert.ok(scale > 0 && scale < 0.45, `full extent must fit even below 45%, got ${scale}`);
    for (let i = 0; i < 20; i++) await zoomIn();
    await until(`Number(${canvas}.dataset.scale) > 2`);
    assert.ok(await js(`Math.abs(Number(getComputedStyle(${world}).zoom) - Number(${canvas}.dataset.scale)) < 0.001 &&
      getComputedStyle(${world}).transform === "none" && getComputedStyle(${world}).willChange === "auto"`),
      "text and SVG paint at the requested zoom after magnification");
    await fit();
    assert.ok(await js(`${world}.getAnimations().some(a => a.id === "topology-camera")`));
    await until(settled);
    assert.ok(await js(contained));
    await call("Emulation.setEmulatedMedia", { features: [{ name:"prefers-reduced-motion", value:"reduce" }] });
    try {
      await until(`!${canvas}.hasAttribute("data-transfer-motion")`);
      await js("new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(true))))");
      await zoomIn();
      await fit();
      assert.ok(await js(settled));
      assert.ok(await js(contained));
    } finally { await call("Emulation.setEmulatedMedia", { features: [] }); }
  });

  await test("Selecting an offscreen flow minimally reveals its path once", async () => {
    await page("#observe/topology");
    const canvas = 'document.querySelector(".topology-canvas-wrap")';
    const world = `${canvas}.querySelector(".hubble-world")`;
    const target = 'tr[data-flow-id="flow-101"]';
    await until(`Boolean(document.querySelector('${target}') && ${world})`);
    const zoom = () => js(`${canvas}.querySelector('[aria-label="Zoom in"]').click()`);
    for (let i = 0; i < 8; i++) await zoom();
    await until(`Number(${canvas}.dataset.scale) > 2`);
    await js(`document.querySelector('${target}').click()`);
    const visible = `(() => {
      const view = ${canvas}.getBoundingClientRect();
      const cards = [...${world}.querySelectorAll('[data-node-id]')].filter(el => !el.className.includes("opacity-[0.12]"));
      return cards.length >= 2 && cards.every(el => {const box = el.getBoundingClientRect();
        return box.x >= view.x && box.y >= view.y && box.right <= view.right && box.bottom <= view.bottom - 40;});
    })()`;
    await until(`${canvas}.dataset.spotlightActive === "true" && ${visible} && !${world}.getAnimations().length`);
    const adjusted = await js<number>(`Number(${canvas}.dataset.scale)`);
    assert.ok(adjusted < 2);
    await zoom();
    await delay(350);
    assert.ok(await js(`Number(${canvas}.dataset.scale) > ${adjusted}`), "the pinned selection leaves subsequent manual zoom alone");
  });

  await test("Live topology keeps destination cards separate through a refreshed layout", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 1800, height: 1100, deviceScaleFactor: 1, mobile: false });
    await page("#observe/topology");
    const target = "dst:dom:api.github.com";
    await until(`document.querySelector('[data-node-id="${target}"]') !== null`);
    const snapshot = await currentTopology();
    const node = snapshot.nodes.find(n => n.id === target);
    assert.ok(node?.geo);
    assert.equal(node.geo.country_code, "US");
    node.geo.country_code = "DE";
    await js(`(() => {
      const cards = () => [...document.querySelectorAll('[data-node-column="destination"]')];
      const initial = new Map(cards().map(el => [el.dataset.nodeId, el.style.transform]));
      window.repackFrames = new Promise(resolve => {
        const start = performance.now();
        let changedAt, overlapping = false;
        function sample(now) {
          const elements = cards(), boxes = elements.map(el => el.getBoundingClientRect());
          if (changedAt == null && elements.some(el => initial.has(el.dataset.nodeId) && initial.get(el.dataset.nodeId) !== el.style.transform)) changedAt = now;
          const hits = boxes.some((a, i) => boxes.slice(i + 1).some(b =>
            Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1));
          overlapping ||= hits;
          if ((changedAt != null && now - changedAt >= 400) || now - start > 4000) resolve({ moved: changedAt != null, overlapping, settledOverlap: hits });
          else requestAnimationFrame(sample);
        }
        requestAnimationFrame(sample);
      });
    })()`);
    const event = { seq: 9000, type: "topology", timestamp: new Date().toISOString(), topology: snapshot };
    for (const stream of observeMock.activeStreams) stream.write(`id: 9000\ndata: ${JSON.stringify(event)}\n\n`);
    assert.deepEqual(await js("window.repackFrames"), { moved: true, overlapping: false, settledOverlap: false });
  });

  await test("Live reveals the fitted graph only when the first traffic draw is ready", async () => {
    observeCacheEpoch++;
    await page("#observe/topology");
    const root = 'document.querySelector(".topology-canvas-wrap")';
    const world = `${root}.querySelector(".hubble-world")`;
    const visible = '.checkVisibility({ visibilityProperty: true, opacityProperty: true })';
    await until("window.waitedForTrafficDraw === true");
    await js(`(async () => {
      const edges = ${root}.querySelector("[data-edge-canvas]");
      edges.dispatchEvent(new Event("contextlost"));
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    })()`);
    assert.equal(await js(`${world}${visible}`), false, "a failed edge layer still waits for the traffic frame");
    await js(`${root}.querySelector("[data-edge-canvas]").dispatchEvent(new Event("contextrestored"))`);
    assert.ok(await js(`${root}.textContent.includes("Loading live topology…") && !${world}${visible} &&
      !${root}.querySelector("canvas[data-pulse-canvas=base]")${visible}`),
      "cards, wires and the traffic canvas stay hidden while the GPU is preparing the first frame");
    await elementShot(".topology-canvas-wrap", "live-first-frame-loading");
    await js("window.releaseTrafficDraw = true");
    await until("window.firstVisibleGraph !== undefined");
    assert.ok(await js("window.firstVisibleGraph"), "the first visible graph includes fitted cards, rasterized edges and measured traffic");
    await elementShot(".topology-canvas-wrap", "live-first-frame-complete");
    assert.equal(await js('document.querySelector("#status-view").childElementCount'), 0, "a direct Live visit defers the Overview panel");
    assert.equal(await js('document.querySelector("#diagnostic-view").childElementCount'), 0, "a direct Live visit defers the Explain form");
    await js(`document.querySelector('#page-navigation a[href="#overview"]').click()`);
    await until('document.getElementById("device-tab")?.checkVisibility()');
  }, { init: `(() => {
    const wait = WebGL2RenderingContext.prototype.clientWaitSync;
    WebGL2RenderingContext.prototype.clientWaitSync = function(...args) {
      if (this.canvas.dataset.pulseCanvas === "base" && !window.releaseTrafficDraw) {
        window.waitedForTrafficDraw = true;
        return this.TIMEOUT_EXPIRED;
      }
      return wait.apply(this, args);
    };
    function sample() {
      const root = document.querySelector(".topology-canvas-wrap");
      const visible = el => el?.checkVisibility({ opacityProperty: true, visibilityProperty: true });
      if (!visible(root?.querySelector("[data-node-id]"))) {
        requestAnimationFrame(sample);
        return;
      }
      const edges = root.querySelector("[data-edge-canvas]");
      const traffic = root.querySelector("[data-pulse-canvas=base]");
      window.firstVisibleGraph = window.releaseTrafficDraw === true && visible(traffic) &&
        traffic.dataset.renderer === "webgl2" && Number(traffic.dataset.pulseCount) > 0 &&
        visible(edges) && parseFloat(edges.style.width) > 0 && !root.textContent.includes("Loading live topology…");
    }
    requestAnimationFrame(sample);
    window.IntersectionObserver = class extends IntersectionObserver {
      observe(target) {
        if (!target.matches(".topology-canvas-wrap")) super.observe(target);
      }
    };
  })()` });

  await test("Live keeps the initial graph interactive when WebGL2 is unavailable", async () => {
    await page("#observe/topology");
    const canvas = 'document.querySelector(".topology-canvas-wrap")';
    await until(`${canvas}?.textContent.includes("Traffic drawing unavailable") &&
      ${canvas}.querySelector("[data-node-id]")?.checkVisibility({ visibilityProperty: true })`);
    const card = `${canvas}.querySelector('[data-node-id] button[aria-pressed]')`;
    await js(`${card}.click()`);
    await until(`Number(${canvas}.dataset.selectedNodesCount) > 0`);
  }, { init: `(() => {
    const get = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = function(type, ...args) {
      if (type === "webgl2" && this.dataset.pulseCanvas) return null;
      return get.call(this, type, ...args);
    };
  })()` });

  // Preserve the production framebuffer for pixel samples taken between animation frames.
  const sampleTrafficPixels = `(() => {
    const get = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = function(type, options, ...rest) {
      if (type === "webgl2" && this.dataset.pulseCanvas) options = {...options, preserveDrawingBuffer: true};
      return get.call(this, type, options, ...rest);
    };
    window.trafficAlpha = (canvas, points) => {
      const gl = canvas.getContext("webgl2"), bounds = canvas.getBoundingClientRect();
      const xy = points.map(([x, y]) => [
        Math.floor((x - bounds.left) * gl.drawingBufferWidth / bounds.width),
        gl.drawingBufferHeight - 1 - Math.floor((y - bounds.top) * gl.drawingBufferHeight / bounds.height),
      ]);
      const left = Math.min(...xy.map(p => p[0])), bottom = Math.min(...xy.map(p => p[1]));
      const w = Math.max(...xy.map(p => p[0])) - left + 1, h = Math.max(...xy.map(p => p[1])) - bottom + 1;
      const rgba = new Uint8Array(w * h * 4);
      gl.readPixels(left, bottom, w, h, gl.RGBA, gl.UNSIGNED_BYTE, rgba);
      return xy.map(([x,y]) => rgba[((y-bottom)*w + x-left)*4 + 3]);
    };
  })()`;

  await test("Live topology shows the first active pulse before the coalescing timer", async () => {
    const now = Date.now();
    const source = "src:ip:192.0.2.1";
    const target = "out:direct:kernel";
    const counters = { active_flows: 1, total_flows: 1, upload_bytes: 100, download_bytes: 0,
      upload_rate_bps: 0, download_rate_bps: 0 };
    const idle: TopologyResponse = {
      schema: 1, generation: observeMock.capabilities.generation,
      observed_at: new Date(now).toISOString(), window: "15m",
      nodes: [
        { id: source, column: "source", kind: "device", label: "Idle fixture", ...counters },
        { id: target, column: "outbound", kind: "direct", label: "Direct", ...counters },
      ],
      edges: [{ id: `${source}->${target}`, source, target, verdict: "direct", datapath: "kernel", ...counters }],
    };
    observeMock.topology = idle;
    observeMock.flows = [];
    await page("#observe/topology");
    const pulse = `document.querySelector('[data-pulse-canvas="base"]')?.dataset.pulseAnimating === "true"`;
    const refresh = `document.querySelector('[aria-label="Refresh topology"]')`;
    const label = (text: string) => `document.querySelector('[data-node-id="${source}"]')?.textContent.includes("${text}")`;
    await until(`${label("Idle fixture")} && document.querySelector(".hubble-world")?.checkVisibility({ visibilityProperty: true })
      && ${refresh} && !${refresh}.disabled && !(${pulse})`);
    const status = 'document.querySelector(".topology-canvas-wrap [role=status]")';
    assert.equal(await js(`${status}.textContent`), "No measured traffic on visible routes");
    await js("new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(true))))");

    const send = (seq: number, text: string, edge: Partial<TopologyResponse["edges"][number]>) => {
      const observedAt = new Date(now + seq).toISOString();
      const destination = edge.verdict === "block"
        ? { ...idle.nodes[1]!, id: "out:block", kind: "block" as const, label: "Blocked" }
        : idle.nodes[1]!;
      const snapshot = {
        ...idle, observed_at: observedAt,
        nodes: [{ ...idle.nodes[0]!, label: text }, destination],
        edges: [{ ...idle.edges[0]!, ...edge, id: `${source}->${destination.id}`, target: destination.id }],
      };
      const event = { seq, type: "topology", timestamp: observedAt, topology: snapshot };
      for (const stream of observeMock.activeStreams) stream.write(`id: ${seq}\ndata: ${JSON.stringify(event)}\n\n`);
    };
    const expectImmediatePulse = async (seq: number, text: string, edge: Partial<TopologyResponse["edges"][number]>) => {
      send(seq, text, edge);
      await until(`(${label(text)}) || window.topologyCoalesceTimers.size > 0`);
      assert.ok(await js(label(text)), `${text} first pulse bypasses coalescing`);
      await until(pulse);
    };
    const expectBuffered = async (seq: number, text: string, edge: Partial<TopologyResponse["edges"][number]>, animates: boolean) => {
      send(seq, text, edge);
      await until(`(${label(text)}) || window.topologyCoalesceTimers.size > 0`);
      assert.equal(await js(label(text)), false, "steady-state updates are buffered");
      await js(`(() => {
        for (const callback of window.topologyCoalesceTimers.values()) callback();
        window.topologyCoalesceTimers.clear();
      })()`);
      await until(`${label(text)} && (${pulse}) === ${animates}`);
    };

    const litWire = `[...document.querySelectorAll("[data-edge-hit],[data-trunk-hit]")].some(path => {
      const points = [0.3, 0.5, 0.7].map(t => path.getPointAtLength(path.getTotalLength() * t).matrixTransform(path.getScreenCTM()));
      const canvas = document.querySelector('[data-pulse-canvas="base"]');
      return window.trafficAlpha(canvas, points.map(p => [p.x, p.y])).some(a => a > 8);
    })`;
    await expectImmediatePulse(9000, "Active fixture", { upload_rate_bps: 1234 });
    await until(litWire);
    await until(`${status}.textContent === ""`);
    const edgeLayer = `document.querySelector('[data-edge-canvas="retained"]')`;
    await js(`${edgeLayer}.dispatchEvent(new Event("contextlost"))`);
    await until(`${status}.textContent === "Traffic drawing unavailable" && ${status}.checkVisibility()`);
    await js(`${edgeLayer}.dispatchEvent(new Event("contextrestored"))`);
    await until(`${status}.textContent === "" && (${pulse})`);
    await expectBuffered(9001, "Still active", { upload_rate_bps: 2345 }, true);
    await expectBuffered(9002, "Idle again", {}, false);
    assert.equal(await js(`${status}.textContent`), "No measured traffic on visible routes");
    await expectBuffered(9003, "Past block", { verdict: "block", blocked_flows: 1, active_flows: 0 }, false);
    assert.equal(await js(`${status}.textContent`), "No measured traffic on visible routes");
    await expectImmediatePulse(9004, "Blocked fixture", { verdict: "block", blocked_flows: 1 });
    await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
    try {
      await until(`${status}.textContent.includes("Reduced motion") && ${status}.checkVisibility() && !(${pulse})`);
    } finally { await call("Emulation.setEmulatedMedia", { features: [] }); }
    await until(`${status}.textContent === "" && (${pulse})`);
    await js(`(() => {
      const gl = document.querySelector('[data-pulse-canvas="base"]').getContext("webgl2");
      window.trafficContext = gl.getExtension("WEBGL_lose_context");
      window.trafficContext.loseContext();
    })()`);
    await until(`${status}.textContent === "Traffic drawing unavailable" && ${status}.checkVisibility() && !(${pulse})`);
    await js("window.trafficContext.restoreContext()");
    await until(`${status}.textContent === "" && (${pulse})`);
    await until(litWire);
    for (const stream of observeMock.activeStreams) stream.end();
    await until(`${status}.textContent.includes("disconnected") && ${status}.checkVisibility() && !(${pulse})`);
  }, { init: `${sampleTrafficPixels}; (() => {
    Object.defineProperty(performance, "now", { value: () => 1000 });
    const timers = window.topologyCoalesceTimers = new Map();
    const setTimer = window.setTimeout.bind(window), clearTimer = window.clearTimeout.bind(window);
    let token = 0;
    window.setTimeout = (callback, delay, ...args) => {
      if (delay !== 950 && delay !== 1800) return setTimer(callback, delay, ...args);
      timers.set(--token, () => callback(...args));
      return token;
    };
    window.clearTimeout = id => { if (!timers.delete(id)) clearTimer(id); };
  })()` });

  await test("Live folds idle LAN devices and restores their cards when traffic resumes", async () => {
    const mac = "02:00:00:00:00:45", printer = "02:00:00:00:00:ab";
    fixture.knownDevices = [mac, printer].map((mac, index) => ({
      mac, hostname: index ? "Printer" : "apple-tv", ips: [], client_sets: [], mitm_override: null,
      active: false, active_flows: 0, upload_rate_bps: 0, download_rate_bps: 0,
    }));
    await page("#observe/topology");
    const card = (id: string) => `document.querySelector('[data-node-id="src:dev:${id}"]')`;
    const active = `${card(mac)}?.querySelector('[title="1 active flows"]')`;
    const directory = 'document.querySelector("details[data-folded-lan-devices]")';
    const row = (mac: string) => `${directory}?.querySelector('[data-device-address="${mac}"]')`;
    const links = 'document.querySelector(".topology-canvas-wrap [data-edge-hit], .topology-canvas-wrap [data-trunk-hit]")';
    await until(`${active} && ${directory}?.querySelector("summary").textContent.includes("1") && !!${links}`);
    const accent = await js<string>(`${card(mac)}.dataset.endpointColor`);
    assert.ok(accent);
    assert.equal(await js(`${directory}.open`), false);
    await js(`${directory}.querySelector("summary").click()`);
    await until(`${row(printer)}?.checkVisibility() && ${row(printer)}.textContent.includes("Printer")`);
    assert.ok(await js(`!${row(mac)}`));
    const snapshot = await currentTopology();
    const send = (seq: number, topology: TopologyResponse) => {
      const timestamp = new Date(Date.now() + seq).toISOString();
      observeMock.topology = { ...topology, observed_at: timestamp };
      const event = { type: "topology", seq, timestamp, topology: observeMock.topology };
      for (const stream of observeMock.activeStreams) stream.write(`id: ${seq}\ndata: ${JSON.stringify(event)}\n\n`);
    };
    const deviceId = `src:dev:${mac}`;
    send(9000, { ...snapshot, nodes: snapshot.nodes.filter(node => node.id !== deviceId),
      edges: snapshot.edges.filter(edge => edge.source !== deviceId && edge.target !== deviceId),
      contracted_edges: snapshot.contracted_edges?.filter(edge => edge.source !== deviceId && edge.target !== deviceId) });
    await until(`${row(mac)} && !${card(mac)} && !!${links}`);
    const quiet = { ...snapshot.nodes.find(node => node.id === deviceId)!, active_flows: 0, upload_rate_bps: 0, download_rate_bps: 0 };
    send(9001, { ...snapshot, nodes: [quiet, { ...quiet, id: "collapsed:source", kind: "collapsed", active_flows: 1 }], edges: [], contracted_edges: [] });
    await until(`${row(mac)} && ${directory}.querySelector("summary").textContent.includes("Other LAN devices")`);
    const empty = { ...snapshot, nodes: [], edges: [], contracted_edges: [] };
    send(9002, empty);
    await until(`${directory}.querySelector("summary").textContent.includes("Idle LAN devices")`);
    await until(`${row(mac)}?.textContent.includes("apple-tv") && ${row(printer)} && !${card(mac)} && !${links}`);
    assert.ok(await js(`${row(mac)}.textContent.includes("${mac}")`));
    assert.equal(await js(`document.querySelector('[data-pulse-canvas="base"]')?.dataset.pulseAnimating === "true"`), false);
    send(9003, snapshot);
    await until(`${active} && ${links} && !${row(mac)} && !!${row(printer)}`);
    assert.equal(await js(`document.querySelectorAll('[data-node-id="src:dev:${mac}"]').length`), 1);
    assert.equal(await js(`${card(mac)}.dataset.endpointColor`), accent);

    observeMock.topology = empty;
    await js('document.querySelector("#observe-filter-errors").click()');
    await until(`location.hash.includes("err=1") && !${directory} && !${card(mac)}`);
  });

  await test("Live topology holds a spotlight and its source frame across consecutive SSE snapshots", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 1800, height: 1100, deviceScaleFactor: 1, mobile: false });
    await page("#observe/topology");
    const id = "src:dev:02:00:00:00:00:10";
    const card = `[data-node-id="${id}"]`;
    const frame = '[data-zone-frame-id="zone:lan"] > rect';
    await until(`Boolean(document.querySelector('${card}') && document.querySelector('${frame}'))`);
    const snapshot = await currentTopology();
    const read = () => js<{ card: number[]; frame: number[]; camera: string }>(`(() => {
      const rect = selector => { const r = document.querySelector(selector).getBoundingClientRect(); return [r.x, r.y, r.width, r.height]; };
      return { card: rect('${card}'), frame: rect('${frame}'), camera: ["left", "top", "zoom"].map(k => document.querySelector(".hubble-world").style[k]).join(" ") };
    })()`);
    const stationary = async (before: Awaited<ReturnType<typeof read>>) => {
      const after = await read();
      assert.equal(after.camera, before.camera);
      for (const part of ["card", "frame"] as const) {
        assert.ok(after[part].every((value, i) => Math.abs(value - before[part][i]!) <= 1),
          `${part} moved from ${before[part]} to ${after[part]}`);
      }
    };
    await js("document.fonts.ready.then(() => true)");
    await until('!document.querySelector(".hubble-world").getAnimations({subtree:true}).some(a => a.id === "topology-camera" || a.id === "topology-placement")');
    await until(`document.querySelector('${card}')?.checkVisibility({ visibilityProperty: true })`);
    const original = await read();
    const x = original.card[0]! + original.card[2]! / 2, y = original.card[1]! + original.card[3]! / 2;
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: 0, y: 0 });
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
    await until(`document.querySelector(".topology-canvas-wrap").dataset.hoverNode === '${id}'`);
    const template = snapshot.nodes.find(n => n.id === "dst:dom:api.github.com")!;
    const incoming = snapshot.edges.find(e => e.target === template.id)!;
    const refresh = async (step: number) => {
      const node = { ...template, id: `dst:dom:live-${step}.test`, label: `live-${step}.test`,
        upload_rate_bps: 1e9, geo: { ...template.geo, country_code: "DE" } };
      const edge = { ...incoming, id: `${incoming.source}->${node.id}`, target: node.id };
      snapshot.nodes.push(node);
      snapshot.edges.push(edge);
      const event = { seq: 9500 + step, type: "topology", timestamp: new Date().toISOString(), topology: snapshot };
      for (const stream of observeMock.activeStreams) stream.write(`id: ${event.seq}\ndata: ${JSON.stringify(event)}\n\n`);
      await until(`Boolean(document.querySelector('[data-node-id="${node.id}"]'))`);
    };
    await refresh(1);
    await stationary(original);
    assert.equal(await js('document.querySelector(".topology-canvas-wrap").dataset.hoverNode'), id);
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: 0, y: 0 });
    await key("Tab", 9);
    await js(`document.querySelector('${card} > button[aria-pressed]').focus()`);
    await refresh(2);
    await stationary(original);
    assert.equal(await js('document.activeElement.closest("[data-node-id]")?.dataset.nodeId'), id);
    await key(" ", 32);
    await until(`document.querySelector('${card}').dataset.selected === "true"`);
    await refresh(3);
    await stationary(original);
    // Keyboard selection reveals the exclude button. Start on an exposed part of the card.
    const dragStart = await js<{ x: number; y: number }>(`(() => {
      const el = document.querySelector('${card}');
      const r = el.getBoundingClientRect();
      for (const dy of [0.5, 0.75, 0.25]) for (const dx of [0.35, 0.5, 0.2, 0.7]) {
        const x = r.left + r.width * dx, y = r.top + r.height * dy;
        const hit = document.elementFromPoint(x, y);
        if (el.contains(hit) && !hit.closest("[data-card-action]")) return { x, y };
      }
      throw Error("Selected source card has no exposed drag target");
    })()`);
    const dragEnd = { x: dragStart.x + 27, y: dragStart.y + 31 };
    const wires = () => js('[...document.querySelectorAll("[data-edge-hit], [data-trunk-hit], [data-spotlight-arc] path")].map(p => p.getAttribute("d")).join(";")');
    const initialWires = await wires();
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", ...dragStart });
    await call("Input.dispatchMouseEvent", { type: "mousePressed", ...dragStart, button: "left", buttons: 1, clickCount: 1 });
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", ...dragEnd, buttons: 1 });
    await until(`document.querySelector('${card}').classList.contains("cursor-grabbing")`);
    await until(`Math.abs(document.querySelector('${card}').getBoundingClientRect().left - ${original.card[0]! + 27}) <= 1`);
    assert.notEqual(await wires(), initialWires, "attached wires follow the held card before the drop");
    await refresh(4);
    const finishZoomedDrag = async (point: { x: number; y: number }, selector: string) => {
      const scale = 'Number(document.querySelector(".topology-canvas-wrap").dataset.scale)';
      const before = await js<number>(scale);
      await call("Input.dispatchMouseEvent", { type: "mouseWheel", ...point, buttons: 1, deltaX: 0, deltaY: -100 });
      await until(`${scale} > ${before}`);
      const rect = `document.querySelector('${selector}').getBoundingClientRect()`;
      const held = await js<{x: number; y: number}>(`${rect}.toJSON()`);
      await call("Input.dispatchMouseEvent", { type: "mouseMoved", buttons: 1, x: point.x + 9, y: point.y + 7 });
      await until(`Math.abs(${rect}.x - ${held.x + 9}) <= 1 && Math.abs(${rect}.y - ${held.y + 7}) <= 1`);
      await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", clickCount: 1, x: point.x + 19, y: point.y + 15 });
      await until(`Math.abs(${rect}.x - ${held.x + 19}) <= 1 && Math.abs(${rect}.y - ${held.y + 15}) <= 1`);
    };
    await finishZoomedDrag(dragEnd, card);
    await until('document.querySelector(".topology-canvas-wrap").dataset.manualPositions === "true"');
    const dropped = await read();
    await refresh(5);
    await stationary(dropped);

    const handle = await js<{ x: number; y: number }>(`(() => {
      const r = document.querySelector('[data-zone-drag-handle="zone:lan"][height="28"]').getBoundingClientRect();
      const y = r.top + r.height / 2;
      for (let x = r.left + 8; x < r.right - 8; x += 8) {
        if (document.elementFromPoint(x, y)?.closest('[data-zone-drag-handle="zone:lan"]')) return { x, y };
      }
      throw Error("Frame header is covered by " + document.elementFromPoint(r.left + 16, y)?.outerHTML.slice(0, 320));
    })()`);
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", ...handle });
    await call("Input.dispatchMouseEvent", { type: "mousePressed", ...handle, button: "left", buttons: 1, clickCount: 1 });
    const moved = { x: handle.x + 18, y: handle.y + 23 };
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", ...moved, buttons: 1 });
    await until(`Math.abs(document.querySelector('${frame}').getBoundingClientRect().x - ${dropped.frame[0]! + 18}) <= 1`);
    const heldGroup = await read();
    await refresh(6);
    await stationary(heldGroup);
    await finishZoomedDrag(moved, frame);
    const afterGroupDrop = await read();
    await refresh(7);
    await stationary(afterGroupDrop);
    if (process.env.SCREENSHOT_DIR) {
      const shot = await call("Page.captureScreenshot", { captureBeyondViewport: false });
      await writeFile(join(process.env.SCREENSHOT_DIR, "live-anchored-group.png"), Buffer.from(shot.data, "base64"));
    }
  });

  await test("deployed API configuration takes effect on reload", async () => {
    const metadata = join(source, "dae-web.json");
    const api = origin;
    try {
      await writeFile(metadata, JSON.stringify({ api_origin: "http://invalid.example" }));
      await call("Page.reload");
      await until('document.querySelector("#app")?.textContent.includes("/dae-web.json")');
      assert.equal(await js('performance.getEntriesByType("resource").some(r => new URL(r.name).pathname.startsWith("/api/"))'), false);

      await writeFile(metadata, JSON.stringify({ api_origin: api }));
      origin = api.replace("https:", "http:");
      await page();
      assert.equal(await js('performance.getEntriesByType("resource").find(r => new URL(r.name).pathname === "/api/certificate")?.name'), api + "/api/certificate");
    } finally {
      origin = api;
      await writeFile(metadata, JSON.stringify({ api_origin: "" }));
    }
  });

  await test("review regression: initial access failures retry without a manual refresh", async () => {
    fixture.mode = "lan";
    fixture.nextSessionRead = { status: 503, started: deferred() };
    await page();
    assert.match(await js('document.querySelector("#access-description").textContent'), /Checking/);
    assert.equal(await js('document.querySelector("#login-form").checkVisibility() || document.querySelector("#logout").checkVisibility()'), false);
    await until('document.querySelector("#access-title").textContent === "LAN Access"');
    await until('document.querySelectorAll("#selectors .selector-row").length > 0');
  });

  await test("review regression: routing impact follows generation changes and rejects old replies", async () => {
    const held = { started: deferred(), release: deferred() };
    fixture.nextImpact = held;
    try {
      await setDisclosure('.set-row[data-name="internal/work"] .set-details');
      await held.started.promise;
      fixture.generation = 8;
      fixture.impactRules = [{ id: "new/1", stage: "client_impact", expression: "new generation rule", status: "referenced", match: "unknown", reason: "client_reference" }];
      await js('document.querySelector("#refresh").click()');
      await ready();
      await until('document.querySelector(".impact-content").textContent.includes("new generation rule")');
      held.release.resolve();
      await delay(100);
      assert.match(await js('document.querySelector(".impact-content").textContent'), /new generation rule/);
      fixture.generation = 9;
      fixture.impactRules[0].expression = "latest generation rule";
      await js('document.querySelector("#refresh").click()');
      await ready();
      await until('document.querySelector(".impact-content").textContent.includes("latest generation rule")');
      assert.equal(fixture.requests.filter(request => request.path.endsWith("/impact")).length, 3);
    } finally { held.release.resolve(); }
  });

  await test("review regression: advanced diagnostic fields preserve the rest of the form", async () => {
    await visit("explain");
    await setDisclosure(".diagnostic-advanced");
    await choose("#diagnostic-protocol", "UDP");
    await js(`document.querySelector('#diagnostic-target').value = '203.0.113.10:443';
      document.querySelector('#diagnostic-overrides').value = '{"flow":{"sni":"","destination":{"port":8443}},"context":{"dscp":0}}';
      document.querySelector('#diagnostic-form').requestSubmit()`);
    await until('document.querySelector(".trace-result") !== null');
    assert.deepEqual(lastRequest().body.flow, { destination: { ip: "203.0.113.10", port: 8443 }, protocol: "udp", sni: "" });
    assert.deepEqual(lastRequest().body.context, { dscp: 0 });
    await js(`document.querySelector('#diagnostic-overrides').value = '{"flow":{"destination":null},"__proto__":{"polluted":true}}'; document.querySelector('#diagnostic-form').requestSubmit()`);
    await until('!document.querySelector("#diagnostic-run").disabled');
    assert.equal(lastRequest().body.flow?.destination, null, "explicit null replaces a nested value");
    assert.equal(await js('({}).polluted'), undefined, "JSON keys cannot change object prototypes");
    const requests = fixture.requests.filter(entry => entry.path.endsWith("/diagnostics/explain")).length;
    await setDisclosure(".diagnostic-advanced", false);
    await js(`document.querySelector('#diagnostic-overrides').value = '[]'; document.querySelector('#diagnostic-form').requestSubmit()`);
    const focusedError = 'document.activeElement.getAttribute("aria-describedby")?.split(" ").map(id => document.getElementById(id)?.textContent).join(" ")';
    await until('document.activeElement.id === "diagnostic-overrides" && document.activeElement.getAttribute("aria-invalid") === "true"');
    assert.match(await js(focusedError), /Advanced request must be a JSON object/);
    assert.equal(await js('document.querySelector(".diagnostic-advanced .disclosure-trigger").getAttribute("aria-expanded")'), "true");
    await js(`document.querySelector('#diagnostic-overrides').value = '{}'; document.querySelector('#diagnostic-overrides').dispatchEvent(new Event("input", {bubbles:true}));
      document.querySelector('#diagnostic-target').value = 'https://[bad'; document.querySelector('#diagnostic-form').requestSubmit()`);
    await until('document.activeElement.id === "diagnostic-target" && document.activeElement.getAttribute("aria-invalid") === "true"');
    assert.match(await js(focusedError), /valid URL/);
    assert.notEqual(await js('document.querySelector("#diagnostic-overrides").getAttribute("aria-invalid")'), "true");
    assert.equal(fixture.requests.filter(entry => entry.path.endsWith("/diagnostics/explain")).length, requests, "invalid fields are rejected before sending");
    await js(`document.querySelector('#diagnostic-target').value = 'example.com'; document.querySelector('#diagnostic-target').dispatchEvent(new Event("input", {bubbles:true}));`);
    await until('document.querySelector("#diagnostic-target").getAttribute("aria-invalid") !== "true"');
    await js('document.querySelector("#diagnostic-form").requestSubmit()');
    await until('document.querySelector(".trace-result") !== null');
    for (const theme of ["light", "dark"]) {
      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
      await readableText("#diagnostic-form input[placeholder]", "::placeholder");
    }
  });

  await test("review regression: managed MITM saves use the authoritative mutation response", async () => {
    fixture.certificate = { name: "Test CA", fingerprint: "test-ca" };
    fixture.device.mitm = { enabled: false, override: null, default: false, ca_fingerprint: "test-ca" };
    await pickManagedDevice("02:00:00:00:00:99");
    await until('document.querySelector("#overview-managed-mitm-choice") !== null');
    const failedRead = { status: 503, started: deferred() };
    fixture.nextManagedDevice = failedRead;
    await choose("#overview-managed-mitm-choice", "On");
    await until('document.querySelector(".overview-managed-result").getAttribute("aria-busy") === "false"');
    assert.equal(fixture.managed?.mitm_override, true);
    assert.equal(fixture.nextManagedDevice, failedRead, "saving MITM does not depend on a second GET");
    assert.equal(await js('document.querySelector(".overview-managed-result .status-banner[data-tone=error]")'), null);
    await choose("#overview-managed-mitm-choice", "Off");
    await until('document.querySelector(".overview-managed-result").getAttribute("aria-busy") === "false"');
    assert.equal(fixture.managed?.mitm_override, false, "the updated selection can be reversed immediately");
    fixture.nextManagedDevice = null;
  });

  await test("review regression: saved membership with a failed reload cannot expose stale controls", async () => {
    await pickManagedDevice("02:00:00:00:00:99");
    await until('document.querySelector("#overview-managed-set-0") !== null');
    fixture.nextManagedDevice = { status: 503, started: deferred() };
    await js('document.querySelector("#overview-managed-set-0").click()');
    await until('document.querySelector(".overview-managed-result").textContent.includes("Changes were saved")');
    assert.equal(fixture.managed?.sets[0].joined, true);
    assert.equal(await js('document.querySelector(".managed-device-settings")'), null);
    await pickManagedDevice("02:00:00:00:00:99");
    await until('document.querySelector("#overview-managed-set-0")?.getAttribute("aria-checked") === "true"');
  });

  await test("review regression: Refresh updates the displayed managed device and reports failed reads", async () => {
    fixture.certificate = { name: "Test CA", fingerprint: "test-ca" };
    fixture.device.mitm = { enabled: false, override: null, default: false, ca_fingerprint: "test-ca" };
    await pickManagedDevice("02:00:00:00:00:99");
    await until('document.querySelector("#overview-managed-set-0") !== null');
    fixture.managed = { ...managedDevice("02:00:00:00:00:99"), mitm_override: true };
    fixture.managed.sets[0].joined = true;
    await js('document.querySelector("#refresh").focus(); document.querySelector("#refresh").click()');
    await ready();
    assert.equal(await js('document.querySelector("#overview-managed-set-0").getAttribute("aria-checked")'), "true");
    assert.equal(await js('document.querySelector("#overview-managed-mitm-choice").textContent'), "On");
    assert.equal(await js('document.activeElement.id'), "refresh");
    fixture.nextManagedDevice = { status: 503, started: deferred() };
    await js('document.querySelector("#refresh").click()');
    await ready();
    assert.match(await js('document.querySelector("#updated").textContent'), /Refresh incomplete/);
    assert.doesNotMatch(await js('document.querySelector("#message").textContent'), /Network state refreshed/);
    assert.equal(await js('document.querySelector(".managed-device-settings")'), null);
  });

  await test("review regression: managed HTTPS controls follow capability rather than CA presence", async () => {
    fixture.certificate = { name: "API-only CA", fingerprint: "test-ca" };
    await pickManagedDevice("02:00:00:00:00:99");
    await until('document.querySelector("#overview-managed-set-0") !== null');
    assert.equal(await js('document.querySelector("#overview-managed-mitm-choice")'), null);
    assert.match(await js('document.querySelector(".overview-managed-result").textContent'), /HTTPS modules are not enabled/);
    fixture.l3 = true;
    fixture.device.mitm = { enabled: false, override: null, default: false, ca_fingerprint: "test-ca" };
    await js('document.querySelector("#refresh").click()');
    await ready();
    assert.equal(await js('document.querySelector("#overview-managed-mitm-choice").checkVisibility()'), true, "IP-only administrators can still manage MITM-capable devices");
  });

  await test("review regression: local async actions preserve keyboard focus without stealing it", async () => {
    const enter = async () => {
      await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r", unmodifiedText: "\r" });
      await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
    };
    for (const status of [undefined, 503]) {
      await visit("explain");
      await setDisclosure(".diagnostic-advanced");
      for (const context of [false, true]) {
        const held = { started: deferred(), release: deferred(), status };
        if (context) fixture.nextContextRead = held; else fixture.nextExplanation = held;
        const id = context ? "diagnostic-context" : "diagnostic-run";
        try {
          await js(`document.querySelector('#diagnostic-target').value = '198.51.100.10:443'; document.querySelector('#${id}').focus()`);
          await enter();
          await held.started.promise;
          held.release.resolve();
          await until(`!document.querySelector('#${id}').disabled`);
          assert.equal(await js('document.activeElement.id'), id);
        } finally { held.release.resolve(); }
      }
    }
    const held = { started: deferred(), release: deferred() };
    fixture.nextExplanation = held;
    try {
      await js('document.querySelector("#diagnostic-run").focus()');
      await enter();
      await held.started.promise;
      await js('document.querySelector("#diagnostic-target").focus()');
      held.release.resolve();
      await until('!document.querySelector("#diagnostic-run").disabled');
      assert.equal(await js('document.activeElement.id'), "diagnostic-target", "completion must not steal focus after the user moves it");
    } finally { held.release.resolve(); }
  });

  await test("review regression: initial global read failures remain visible to authorized users", async () => {
    fixture.mode = "lan";
    fixture.nextGlobalRead = { status: 503, started: deferred() };
    await page();
    assert.equal(await js('document.querySelector("#access-title").textContent'), "LAN Access");
    await until('document.querySelector("#global-tab")?.textContent === "All devices (failed)"');
    assert.equal(await js('document.querySelector("#global-tab").checkVisibility()'), true, "global read failure is visible on the tab before switching scopes");
    assert.equal(await js('document.querySelector("#device-status").checkVisibility()'), true);
    assert.notEqual(await js('document.querySelector("#global-tab").getAttribute("aria-disabled")'), "true");
    await js('document.querySelector("#global-tab").click()');
    await until('document.querySelector("#global-status").checkVisibility()');
    assert.match(await js('document.querySelector("#global-status").textContent'), /Global update failed/);
    assert.doesNotMatch(await js('document.querySelector("#global-status").textContent'), /Login required/);
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 900, deviceScaleFactor: 1, mobile: true });
    await until('document.querySelector("#global-status").checkVisibility()');
    assert.match(await js('document.querySelector("#global-status").textContent'), /Global update failed/);
    await until('!document.querySelector("#global-status").textContent.includes("Global update failed")');
    assert.equal(await js('document.querySelector("#global-tab").textContent'), "All devices");
  });

  await test("review regression: uptime and failover ages use router time independently of the browser clock", async () => {
    fixture.groups = statusGroups(fixture.stats);
    await page();
    await js('document.querySelector("#global-tab").click()');
    await until('document.querySelector("#global-status").checkVisibility()');
    await setDisclosure("#global-status .connection-details");
    await setDisclosure("#global-status .outbounds-section");
    await setDisclosure('#global-groups .status-entry[data-name="proxy_jp"]');
    await js('window.realNow = Date.now');
    try {
      for (const offset of [-3600000, 3600000]) {
        await js(`Date.now = () => window.realNow() + ${offset}; document.querySelector('#refresh').click()`);
        await ready();
        assert.equal(await js('[...document.querySelectorAll("#global-status .status-facts > div")].find(row => row.querySelector("dt").textContent === "Uptime").querySelector("dd").textContent'), "0d 0h 10m");
        assert.match(await js<string>('document.querySelector(\'#global-groups .status-entry[data-name="proxy_jp"] .status-entry-switches\').textContent'), /last failover 5m ago/);
      }
    } finally { await js('Date.now = window.realNow; delete window.realNow'); }
  });

  await test("traffic chart loads only on demand and leaves controls usable while pending", async () => {
    await page("#explain");
    chartRequests.length = 0;
    await page("#explain");
    assert.deepEqual(chartRequests, [], "Explain does not request chart code");
    const response = { release: deferred() };
    chunkResponse = { name: "traffic-chart", ...response };
    try {
      await visit("overview");
      await until('document.querySelector(".traffic-empty")?.textContent === "Loading traffic chart…"');
      assert.match(await js('document.querySelector("#device-traffic .traffic-metrics").textContent'), /200 B\/s/);
      await js('document.querySelector("#refresh").click()');
      await ready();
      await visit("explain");
      assert.equal(await js('document.querySelector("#diagnostic-form").checkVisibility()'), true);
      response.release.resolve();
      await visit("overview");
      await until('document.querySelector("#device-traffic .recharts-surface") !== null');
      await visit("explain");
      await visit("overview");
      await until('document.querySelector("#device-traffic .recharts-surface") !== null');
      assert.equal(chartRequests.length, 1, "both scopes and repeat navigation share the chart module");
    } finally { response.release.resolve(); chunkResponse = null; }
  });

  await test("traffic chart waits for samples before downloading", async () => {
    fixture.stats.history = {};
    chartRequests.length = 0;
    await page();
    assert.deepEqual(chartRequests, []);
    assert.match(await js('document.querySelector(".traffic-empty").textContent'), /Waiting for the first traffic sample/);
    fixture.stats.history = { upload_bytes_per_second: [321] };
    await js('document.querySelector("#refresh").click()');
    await ready();
    await until('document.querySelector("#device-traffic .recharts-surface") !== null');
    assert.equal(chartRequests.length, 1);
  });

  await test("traffic chart download failure preserves statistics and navigation", async () => {
    await page("#explain");
    const response = { release: deferred(), fail: true };
    chunkResponse = { name: "traffic-chart", ...response };
    try {
      await visit("overview");
      response.release.resolve();
      await until('document.querySelector(".traffic-empty")?.textContent.includes("Traffic chart unavailable")');
      assert.match(await js('document.querySelector("#device-traffic .traffic-metrics").textContent'), /200 B\/s/);
      await visit("explain");
      assert.equal(await js('document.querySelector("#diagnostic-form").checkVisibility()'), true);
      await visit("overview");
      chunkResponse = null;
      await js('document.querySelector(".traffic-empty a").click()');
      await ready();
      await until('document.querySelector("#device-traffic .recharts-surface") !== null');
    } finally { response.release.resolve(); chunkResponse = null; }
  });

  await pollTest("L3 administrator retains management and diagnostics without device controls", async poll => {
    fixture.l3 = true;
    fixture.requests = [];
    fixture.deviceStatusReads = 0;
    await page();
    assert.equal(await js('document.querySelector("#access-title").textContent'), "Administrator");
    assert.equal(await js('document.querySelector("#identity").textContent'), "100.64.0.23");
    assert.match(await js('document.querySelector("#device-mac").textContent'), /Unavailable \(IP-only connection\)/);
    assert.match(await js('document.querySelector("#sets").textContent'), /no Ethernet MAC/);
    assert.equal(await js('document.querySelectorAll("#sets .status-banner[data-tone=warning] svg").length'), 1);
    assert.equal(await js('document.querySelectorAll("#device-traffic .status-banner[data-tone=warning] svg").length'), 1);
    assert.deepEqual(await iconsCentered(".inline-notice, .status-banner"), []);
    assert.doesNotMatch(await js('document.querySelector("#device-status").textContent'), /failed|Retrying/);
    for (const theme of ["dark", "light"]) {
      await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
      // Warning text keeps the readable default color; the shared warning icon color carries the tone.
      assert.equal(await js('(() => { const warning = document.querySelector("#sets .status-banner"); return getComputedStyle(warning.querySelector("svg")).color !== getComputedStyle(warning).color && getComputedStyle(warning).color === getComputedStyle(document.body).color; })()'), true);
      if (process.env.SCREENSHOT_DIR) {
        await delay(250);
        const image = await call("Page.captureScreenshot", { captureBeyondViewport: true });
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-web-warning-${theme}.png`), Buffer.from(image.data, "base64"));
      }
    }
    assert.equal(await js('document.querySelector("#test-certificate").disabled'), true);
    await poll();
    assert.equal(fixture.deviceStatusReads, 0);
    await visit("explain");
    assert.equal(await js('document.querySelector("#diagnostic-view").checkVisibility()'), true);
    fixture.l3 = false;
    await js('document.querySelector("#refresh").click()');
    await ready();
    assert.match(await js('document.querySelector("#device-mac").textContent'), /02:00:00:00:00:08/);
  });

  await pollTest("L3 context recovery clears a transient error with unchanged identity", async poll => {
    fixture.l3 = true;
    await page();
    fixture.nextContextRead = { started: deferred(), status: 500 };
    await poll();
    await until('document.querySelector("#device-status").textContent.includes("Device update failed")');
    await poll();
    await until('!document.querySelector("#device-status").textContent.includes("Device update failed")');
    assert.equal(await js('document.querySelector("#identity").textContent'), "100.64.0.23");
    assert.doesNotMatch(await js('document.querySelector("#device-status").textContent'), /failed|Retrying/);
  });

  await test("real browser TLS accepts the installed CA and rejects an untrusted certificate", async () => {
    await page();
    fixture.certificate = { name: "Browser CA", fingerprint: "browser-ca", mitm_test_generation: "browser-one", mitm_test_origins: mitmOrigins };
    fixture.device.mitm = { enabled: true, override: null, default: true, ca_fingerprint: "browser-ca" };
    await js('document.querySelector("#refresh").click()');
    await ready();
    // HTTPS modules are on, so the page tests the CA by itself and reports it beside the choice.
    await until('document.querySelector("#certificate-mitm-result").textContent === "Transparent MITM verified"');
    assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "CA trusted by this browser");
    assert.equal(await js('document.querySelector("#mitm .trust-notice").dataset.tone'), "success");
    assert.deepEqual(await iconsCentered("#mitm .trust-notice"), []);
    await elementShot(".device-settings", "dae-web-https-trusted");
    await js('document.querySelector("#test-certificate").click()');
    await ready();
    assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "CA trusted by this browser");
    assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "Transparent MITM verified");
    fixture.bypass = true;
    await js('document.querySelector("#test-certificate").click()');
    await ready();
    assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "Verification incomplete");
    fixture.untrusted = true;
    const previousTest = fixture.testData;
    await js('document.querySelector("#test-certificate").click()');
    await ready();
    assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "Verification incomplete");
    assert.ok(fixture.testData);
    assert.equal(fixture.testData.mitm_observed, false);
    assert.equal(fixture.testData, previousTest, "failed CA verification creates no MITM challenge");
    // An unverified CA breaks HTTPS while modules are on; before that it stays a warning.
    assert.equal(await js('document.querySelector("#mitm .status-banner")?.dataset.tone'), "error");
    assert.equal(await js('document.querySelector("#mitm .retest-certificate").textContent'), "Test again");
    assert.deepEqual(await iconsCentered("#mitm .status-banner"), [], "the alert icon is centered like its action");
    await elementShot(".device-settings", "dae-web-https-unverified");
    // The failed proof is cached. Restore the management certificate for the device refresh.
    fixture.untrusted = false;
    fixture.device.mitm.enabled = false;
    await js('document.querySelector("#refresh").click()');
    await ready();
    assert.equal(await js('document.querySelector("#mitm .status-banner").dataset.tone'), "warning");
    assert.equal(await js('document.querySelector("#mitm .retest-certificate")'), null);
    assert.deepEqual(await js('(() => { const heading = document.querySelector("#https-title").getBoundingClientRect(), banner = document.querySelector("#mitm .status-banner").getBoundingClientRect(), choice = document.querySelector("#mitm-choice").getBoundingClientRect(); return [Math.round(banner.top - heading.bottom), Math.round(choice.top - banner.bottom)]; })()'), [12, 12], "the warning keeps equal space to its heading and the choice");
    await elementShot(".device-settings", "dae-web-https-warning");
    // Turning modules on tests the CA again.
    fixture.device.mitm.enabled = true;
    await js('document.querySelector("#refresh").click()');
    await ready();
    await until('document.querySelector("#mitm .trust-notice")?.dataset.tone === "success"');
    const ipv4Origin = origin;
    try {
      origin = `https://[::1]:${serverPort(server)}`;
      fixture.untrusted = false;
      fixture.bypass = false;
      await page();
      await js('document.querySelector("#test-certificate").click()');
      await ready();
      assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "CA trusted by this browser", "IPv6 browser CA test");
      assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "Transparent MITM verified", "IPv6 virtual target test");
      origin = `https://127.0.0.1:${serverPort(server)}`;
      await page();
      await js('document.querySelector("#test-certificate").click()');
      await ready();
      assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "CA trusted by this browser", "HTTPS page CA test");
      assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "Transparent MITM verified", "HTTPS page MITM test");
      fixture.device.mitm.enabled = false;
      fixture.testData = undefined;
      await js('document.querySelector("#refresh").click()');
      await ready();
      await js('document.querySelector("#test-certificate").click()');
      await ready();
      assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "CA trusted by this browser");
      assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "MITM is disabled");
      assert.equal(fixture.testData, undefined, "disabled devices need no MITM challenge");
      fixture.certificate = { name: "Browser CA", fingerprint: "browser-ca" };
      fixture.device.mitm = undefined;
      fixture.l3 = true;
      await page();
      assert.equal(await js('document.querySelector("#test-certificate").disabled'), false, "HTTPS verification needs neither MITM nor device identity");
      await js('document.querySelector("#test-certificate").click()');
      await ready();
      assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "CA trusted by this browser");
      assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "MITM is unavailable");
      assert.equal(fixture.testData, undefined);
    } finally { origin = ipv4Origin; }
  });

  await test("real browser TLS warning does not establish CA trust", async () => {
    fixture.certificate = { name: "Browser CA", fingerprint: "browser-ca" };
    fixture.untrusted = true;
    // Switching this fixture's CA must retire pooled connections from earlier
    // cases, or navigation can still use their already trusted TLS handshake.
    for (const stream of observeMock.activeStreams) stream.end();
  for (const socket of sockets) socket.destroy();
    const previousOrigin = origin;
    const httpOrigin = origin.replace("https:", "http:");
    try {
      origin = origin.replace("http:", "https:");
      await call("Page.navigate", { url: "about:blank" });
      await call("Page.navigate", { url: origin });
      await until('document.querySelector("#details-button") !== null');
      await js('document.querySelector("#details-button").click()');
      await until('document.querySelector("#proceed-link")?.checkVisibility()');
      await js('document.querySelector("#proceed-link").click()');
      await ready();
      await js('document.querySelector("#test-certificate").click()');
      await ready();
      assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "Verification incomplete", "an HTTPS warning override is not CA trust");
      origin = httpOrigin;
      await page();
      await js('document.querySelector("#test-certificate").click()');
      await ready();
      assert.match(await js('document.querySelector("#certificate-trust-result").textContent'), /Could not verify browser trust.*test again/, "HTTP setup provides a recovery step after the TLS check fails");
    } finally { origin = previousOrigin; }
  });

  await pollTest("Recharts shows rate history, keyboard tooltips and stable live updates", async poll => {
    const chart = 'document.querySelector("#device-traffic .recharts-surface")';
    await until(`${chart} !== null`);
    await until('document.querySelectorAll("#device-traffic .recharts-line-curve").length === 2');
    assert.match(await js('document.querySelector("#device-traffic").textContent'), /800 B\/s/);
    await js(`window.trafficChart = ${chart}; trafficChart.focus()`);
    for (let i = 0; i < 12; i++) await key("ArrowRight", 39);
    await until('document.querySelector("#device-traffic .traffic-tooltip")?.textContent.includes("Latest sample")');
    assert.match(await js('document.querySelector("#device-traffic .traffic-tooltip").textContent'), /Upload200 B\/sDownload800 B\/s/);
    fixture.stats.history.download_bytes_per_second = [400, 1600];
    await poll();
    await until('document.querySelector("#device-traffic .traffic-tooltip")?.textContent.includes("1.6 KiB/s")');
    assert.equal(await js(`${chart} === trafficChart && document.activeElement === trafficChart`), true);
    await key("ArrowLeft", 37);
    await until('document.querySelector("#device-traffic .traffic-tooltip")?.textContent.includes("5s before latest")');
    assert.match(await js('document.querySelector("#device-traffic .traffic-tooltip").textContent'), /Upload100 B\/sDownload400 B\/s/);
  });

  await test("Overview and Explain have direct links, page transitions, and preserve browser navigation", async () => {
    assert.equal(await js('document.querySelector("#overview-page").checkVisibility()'), true);
    assert.equal(await js('document.querySelector("#diagnostics").checkVisibility()'), false);
    await openPicker();
    await visit("explain");
    assert.equal(await js('document.querySelector(".node-popover")'), null);
    assert.equal(await js('document.querySelector("#explain-page").classList.contains("ui-page-enter")'), true, "switching pages triggers smooth GPU enter animation");
    assert.equal(await js('document.querySelector(".page-nav [aria-current=page]").textContent'), "Explain");
    assert.equal(await js('document.querySelector(".traffic-chart")'), null);
    await js('document.querySelector("#diagnostic-target").value = "example.com:443"');
    await visit("overview");
    await js('history.back()');
    await until('document.querySelector("#explain-page").checkVisibility()');
    assert.equal(await js('document.querySelector("#diagnostic-target").value'), "example.com:443");
    await js('history.forward()');
    await until('document.querySelector("#overview-page").checkVisibility()');
    await page("#explain");
    assert.equal(await js('document.querySelector("#diagnostic-form").checkVisibility()'), true);
    assert.equal(await js('document.title'), "Network Panel · Explain");
    assert.equal(await js('document.querySelector("#diagnostics .setting-heading span[title]").textContent'), "Read-only");
    assert.match(await js('document.querySelector("#updated time").getAttribute("aria-label")'), /^Updated /);
    fixture.mode = "admin_key";
    await page("#explain");
    assert.equal(await js('document.querySelector("#diagnostic-form")'), null);
    assert.match(await js('document.querySelector("#diagnostic-view").textContent'), /Administrator access required/);
    await js('document.querySelector("#api-key").value = "test-key"; document.querySelector("#login-form").requestSubmit()');
    await ready();
    assert.equal(await js('document.querySelector("#diagnostic-form").checkVisibility()'), true);
    assert.equal(await js('location.hash'), "#explain");
    await page("#unknown");
    assert.equal(await js('location.hash'), "#overview");
    assert.equal(await js('document.querySelector("#sets").checkVisibility()'), true);
  });

  await test("High-DPI touch topology pinches around the fingers and keeps card taps distinct from drags", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 1024, height: 768, deviceScaleFactor: 2, mobile: true });
    await call("Emulation.setTouchEmulationEnabled", { enabled: true, maxTouchPoints: 5 });
    const canvas = 'document.querySelector(".topology-canvas-wrap")';
    const node = `${canvas}.querySelector('[data-node-column="outbound"]')`;
    const world = `${canvas}.querySelector('.hubble-world')`;
    const center = () => js<{x: number; y: number}>(`(() => {
      const r = ${node}.getBoundingClientRect(); return {x:r.left+r.width/2, y:r.top+r.height/2};
    })()`);
    const touch = (type: "touchStart" | "touchMove" | "touchEnd" | "touchCancel", points: Array<{id: number; x: number; y: number}>) =>
      call("Input.dispatchTouchEvent", { type, touchPoints: points });
    try {
      await page("#observe/topology");
      await until(`Boolean(${canvas}) && ${node}?.checkVisibility({ visibilityProperty: true }) && Number(${canvas}.dataset.scale) < 1 && Number(${canvas}.dataset.scale) >= 0.5`);
      await js(`${canvas}.scrollIntoView({block:"center"})`);
      await until(`!${world}.getAnimations({subtree:true}).some(a => a.id === "topology-camera" || a.id === "topology-placement")`);
      assert.ok(await js(`(() => {
        const el = ${node}, map = ${canvas}, scale = Number(map.dataset.scale);
        return devicePixelRatio === 2 && scale >= 0.5 && scale < 1 && Number(getComputedStyle(${world}).zoom) === 1 &&
          Math.abs(el.getBoundingClientRect().width / el.offsetWidth - scale) < 0.002 &&
          map.querySelector("[data-port-row]").checkVisibility();
      })()`), "fit shrinks the complete card, including its protocol label");
      const a = { id: 1, ...await center() };
      const b = { id: 2, x: a.x + 45, y: a.y };
      // A press that leaves before capture must release ownership for the next touch.
      await call("Input.dispatchMouseEvent", { type: "mousePressed", x: a.x, y: a.y, button: "left", buttons: 1, clickCount: 1 });
      await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: 1, y: 1, buttons: 1 });
      await call("Input.dispatchMouseEvent", { type: "mouseReleased", x: 1, y: 1, button: "left", clickCount: 1 });
      const before = await js<number>(`Number(${canvas}.dataset.scale)`);
      await touch("touchStart", [a]);
      await touch("touchStart", [a,b]);
      await delay(600);
      assert.equal(await js('document.querySelector("[data-topology-context-menu]")'), null, "two fingers cancel the hold");
      await touch("touchMove", [a,{...b,x:b.x+35}]);
      await touch("touchEnd", []);
      await until(`Number(${canvas}.dataset.scale) > ${before} * 1.6`);
      const anchored = await center();
      assert.ok(Math.hypot(anchored.x-a.x,anchored.y-a.y) < 3, "the card under the stationary finger stays put");
      assert.equal(await js('visualViewport.scale'), 1);
      assert.equal(await js(`${canvas}.dataset.selectedNodesCount`), "0");
      assert.equal(await js(`${canvas}.dataset.manualPositions`), "false");
      await touch("touchStart", [a]);
      await touch("touchEnd", []);
      await until(`${canvas}.dataset.selectedNode === ${node}.dataset.nodeId`);
      await touch("touchStart", [a]);
      await touch("touchMove", [{...a,x:a.x+25,y:a.y+12}]);
      await until(`Boolean(${canvas}.dataset.dragging)`);
      await js(`(() => {
        for (const type of ["pointerdown", "pointerup"]) {
          ${node}.dispatchEvent(new PointerEvent(type, {bubbles:true, cancelable:true, pointerType:"pen",
            pointerId:200, button:0, buttons:type === "pointerdown" ? 1 : 0}));
        }
      })()`);
      assert.equal(await js(`${canvas}.dataset.dragging`), await js(`${node}.dataset.nodeId`), "a pen tap preserves the active touch drag");
      await delay(600);
      assert.equal(await js('document.querySelector("[data-topology-context-menu]")'), null, "dragging cancels the hold");
      await touch("touchCancel", []);
      await until(`!${canvas}.dataset.dragging && ${canvas}.dataset.manualPositions === "false"`);
      await touch("touchStart", [a]);
      await touch("touchMove", [{...a,x:a.x+30,y:a.y+10}]);
      await touch("touchEnd", []);
      await until(`${canvas}.dataset.manualPositions === "true"`);
      const background = await js<{x: number; y: number}>(`(() => {
        const map = ${canvas}, r = map.getBoundingClientRect();
        for (let y = Math.max(0,r.top) + 36; y < Math.min(innerHeight, r.bottom) - 50; y += 15) {
          for (let x = r.left + 36; x < r.right - 50; x += 15) {
            if ([-25,0,25].every(dx => [-25,0,25].every(dy => document.elementFromPoint(x+dx,y+dy) === map))) return { x, y };
          }
        }
        throw new Error("No reachable map background");
      })()`);
      const camera = () => js<{x: number; y: number}>(`${world}.getBoundingClientRect().toJSON()`);
      const panStart = await camera();
      await touch("touchStart", [{id: 3, ...background}]);
      await touch("touchMove", [{id: 3, x: background.x+90, y: background.y+14}]);
      await touch("touchEnd", []);
      const panEnd = await camera();
      const zoomBeforeButton = await js<number>(`Number(${canvas}.dataset.scale)`);
      const zoomIn = await js<{x: number; y: number}>(`(() => {
        const button = ${canvas}.querySelector('[aria-label="Zoom in"]'), r = button.getBoundingClientRect();
        const x = r.x + r.width/2, y = r.y + r.height/2;
        if (!button.contains(document.elementFromPoint(x,y))) throw new Error("Zoom in is obscured");
        return { x, y };
      })()`);
      await touch("touchStart", [{id: 4, ...zoomIn}]);
      await touch("touchEnd", []);
      await until(`Number(${canvas}.dataset.scale) > ${zoomBeforeButton} * 1.2`);
      assert.ok(Math.abs(panEnd.x - panStart.x - 90) < 2 && Math.abs(panEnd.y - panStart.y - 14) < 2,
        `one finger on open space pans in screen pixels (${panEnd.x-panStart.x}, ${panEnd.y-panStart.y})`);
      const wire = await js<{x: number; y: number; id: string}>(`(() => {
        for (const path of ${world}.querySelectorAll("[data-edge-hit], [data-trunk-hit]")) {
          const point = path.getPointAtLength(path.getTotalLength() / 2).matrixTransform(path.getScreenCTM());
          if (document.elementFromPoint(point.x, point.y) === path)
            return {x: point.x, y: point.y, id: path.dataset.edgeHit ?? path.dataset.trunkHit};
        }
        throw new Error("No reachable wire");
      })()`);
      await touch("touchStart", [{id: 5, x: wire.x, y: wire.y}]);
      await touch("touchEnd", []);
      await until(`[${canvas}.dataset.selectedEdge, ${canvas}.dataset.selectedTrunk].includes(${JSON.stringify(wire.id)})`);
      await elementShot(".topology-canvas-wrap", "tablet-topology-pinch");
      await until(`!${world}.getAnimations({subtree:true}).some(a => a.id === "topology-camera" || a.id === "topology-placement")`);
      const visibleCard = await js<{x:number; y:number}>(`(() => {
        for (const el of ${world}.querySelectorAll('[data-node-id]')) {
          const r = el.getBoundingClientRect(), x = r.x + r.width/2, y = r.y + r.height/2;
          if (el.contains(document.elementFromPoint(x, y))) return {x, y};
        }
        throw new Error("No reachable card after panning and zooming");
      })()`);
      const held = {id: 6, ...visibleCard};
      await touch("touchStart", [held]);
      await until('Boolean(document.querySelector("[data-topology-context-menu]"))');
      await touch("touchEnd", []);
      assert.equal(await js(`${canvas}.dataset.selectedNodesCount`), "0", "releasing the menu does not tap the card");
      const nearEdges = await js(`(async () => {
        const root = ${canvas}, bounds = root.getBoundingClientRect();
        for (const x of [bounds.left + 1, bounds.right - 1]) for (const y of [bounds.top + 1, bounds.bottom - 1]) {
          root.querySelector("[data-node-id]").dispatchEvent(new MouseEvent("contextmenu", {clientX:x, clientY:y, bubbles:true, cancelable:true}));
          await new Promise(requestAnimationFrame);
          const menu = root.querySelector("[data-topology-context-menu]"), rect = menu.getBoundingClientRect();
          if (rect.left < bounds.left + 7 || rect.right > bounds.right - 7 || rect.top < bounds.top + 7 || rect.bottom > bounds.bottom - 7) return false;
          if (![...menu.querySelectorAll("button")].every(b => b.getBoundingClientRect().height >= 44)) return false;
        }
        return true;
      })()`);
      assert.ok(nearEdges, "the measured four-action touch menu fits at every edge and gives each action a full touch target");
      await tap('[data-context-action="inspect"]', { scrollIntoView: false });
      await until('Boolean(document.querySelector("#observe-inspector-pane"))');
    } finally {
      await call("Emulation.setTouchEmulationEnabled", { enabled: false });
    }
  });

  await test("Live lights the opposite hub port when a one-way packet leaves", async () => {
    await page("#observe/topology", () => {
      const flow = { ...observeMock.flows[0]!, upload_rate_bps: 100_000, download_rate_bps: 0 };
      observeMock.topology = deriveTopologyFromFlows([flow], "15m", observeMock.capabilities.generation);
    });
    await until(`document.querySelector('[data-pulse-canvas="base"]')?.dataset.pulseAnimating === "true"`);
    const frames = await js<number[][]>(`(async () => {
      const layer = document.querySelector('[data-pulse-canvas="base"]');
      const card = document.querySelector('[data-node-column="outbound"]');
      const start = performance.now(), frames = [];
      do {
        await new Promise(requestAnimationFrame);
        const r = card.getBoundingClientRect(), mid = r.top + r.height / 2;
        frames.push([performance.now(), ...window.trafficAlpha(layer, [
          [r.left + 3, mid], [r.right - 3, mid], [r.left + r.width / 2, r.top],
        ])]);
      } while (performance.now() - start < 3200);
      return frames;
    })()`);
    const transit = frames.some(([time, left, right], i) => {
      if (left! < 45 || left! <= right! + 20) return false;
      const near = frames.slice(i + 1).filter(f => f[0]! - time! <= 320);
      return near.some(([, l, r]) => r! > 45 && r! > l! + 20) && near.some(f => f[3]! > 35)
        && frames.slice(i + near.length + 1).some(f => f[3]! < 15);
    });
    assert.ok(transit, "upload lights the incoming port, crosses the card, lights the outgoing port and lets the rim fade");
  }, { init: sampleTrafficPixels });

  await test("destination transfer markers and keyboard traces follow the same endpoints in live and static views", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 1800, height: 1100, deviceScaleFactor: 1, mobile: false });
    await page("#observe/topology");
    const canvas = 'document.querySelector(".topology-canvas-wrap")';
    const basePulseLayer = `${canvas}.querySelector('[data-pulse-canvas="base"]')`;
    const spotlightPulseLayer = `${canvas}.querySelector('[data-pulse-canvas="spotlight"]')`;
    const activePulseTotal = `(Number(${basePulseLayer}?.dataset.pulseCount || 0) + Number(${spotlightPulseLayer}?.dataset.pulseCount || 0))`;
    await until(`Boolean(${canvas}) && ${basePulseLayer}?.dataset.pulseAnimating === "true" && ${activePulseTotal} > 0 && Boolean(${canvas}.querySelector('[data-trunk-hit="trunk:out:proxy_jp->cluster:out:proxy_jp"]'))`);
    const marks = await js(`(async () => {
      await new Promise(requestAnimationFrame);
      const trunk = "trunk:out:proxy_jp->cluster:out:proxy_jp";
      const hit = ${canvas}.querySelector('[data-trunk-hit="' + trunk + '"]');
      const length = hit.getTotalLength();
      const centerline = Array.from({ length: Math.ceil(length) + 1 }, (_, i) => hit.getPointAtLength(i));
      const arrows = [...hit.parentElement.querySelectorAll("[data-edge-arrow]")];
      const arrowsCentered = arrows.length === 2 && arrows.every(a => {
        const pt = new DOMPoint().matrixTransform(a.getCTM()).matrixTransform(hit.getCTM().inverse());
        return centerline.some(point => Math.hypot(point.x - pt.x, point.y - pt.y) <= 0.8);
      });
      const styles = getComputedStyle(document.documentElement);
      const arrow = direction => hit.parentElement.querySelector('[data-edge-arrow="' + direction + '"] path')?.getAttribute("fill");
      return {
        arrowsCentered,
        baseAnimating: ${basePulseLayer}?.dataset.pulseAnimating === "true",
        up: arrow("forward") === styles.getPropertyValue("--chart-upload").trim(),
        down: arrow("backward") === styles.getPropertyValue("--chart-download").trim(),
      };
    })()`);
    assert.deepEqual(marks, { arrowsCentered: true, baseAnimating: true, up: true, down: true });

    const id = "dst:dom:api.github.com";
    const card = `${canvas}.querySelector('[data-node-id="${id}"]')`;
    const button = `${card}.querySelector("button[aria-pressed]")`;
    const trace = `${canvas}.querySelector('path[data-spotlight-edge][data-destination-id="${id}"]')`;
    const described = 'document.getElementById(document.activeElement.getAttribute("aria-describedby"))';
    await js(`${canvas}.focus()`);
    await key("Tab", 9);
    await js(`${button}.focus()`);
    await until(`${trace}?.getAttribute("stroke") === ${card}.dataset.destinationColor && ${described}?.getAttribute("role") === "tooltip"`);
    await until(`Number(${spotlightPulseLayer}?.dataset.pulseCount || 0) >= 2 && ${spotlightPulseLayer}.dataset.pulseAnimating === "true"`);
    assert.notEqual(await js(`${basePulseLayer}.dataset.pulseAnimating`), "true", "an empty base layer stops drawing during a spotlight trace");
    const light = await js<number[][]>(`(async () => {
      const samples = [], start = performance.now(), line = ${trace};
      do {
        await new Promise(requestAnimationFrame);
        const p = line.getPointAtLength(line.getTotalLength() / 2).matrixTransform(line.getScreenCTM());
        const r = ${card}.getBoundingClientRect();
        samples.push(window.trafficAlpha(${spotlightPulseLayer}, [[p.x,p.y], [r.left + r.width/2, r.top], [r.left + r.width/2, r.top + r.height/2]]));
      } while (performance.now() - start < 2400);
      return samples;
    })()`);
    const range = (i: number) => Math.max(...light.map(f => f[i]!)) - Math.min(...light.map(f => f[i]!));
    assert.ok(range(0) > 10 && range(1) > 20 && range(2) > 4,
      `the focused fiber, destination rim and card interior all carry moving light: ${JSON.stringify(light)}`);

    assert.ok(await js(`(() => {
      const line = ${trace}, scale = line.getScreenCTM().a;
      return Number(line.getAttribute("stroke-width")) * scale >= 1.74 &&
        Number(line.previousElementSibling.getAttribute("stroke-width")) * scale >= 3.74;
    })()`), "the fitted canvas keeps both destination and route strokes legible in screen pixels");

    await js('document.querySelector("#observe-pause-toggle").click()');
    await until(`${activePulseTotal} === 0 && ${basePulseLayer}?.dataset.pulseAnimating !== "true" && ${spotlightPulseLayer}?.dataset.pulseAnimating !== "true" && Boolean(${trace})`);
    assert.ok(await js(`[${basePulseLayer}, ${spotlightPulseLayer}].every(canvas => {
      const gl = canvas.getContext("webgl2"), pixels = new Uint8Array(gl.drawingBufferWidth * gl.drawingBufferHeight * 4);
      gl.readPixels(0, 0, gl.drawingBufferWidth, gl.drawingBufferHeight, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
      return !pixels.some(v => v !== 0);
    })`), "pausing clears every packet and card highlight from both canvases");
    await js('document.querySelector("#observe-pause-toggle").click()');
    await until(`${spotlightPulseLayer}?.dataset.pulseAnimating === "true"`);

    await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
    try {
      await until(`${activePulseTotal} === 0 && Boolean(${trace})`);
      const trunk = `${canvas}.querySelector('[data-trunk-hit="trunk:out:proxy_jp->cluster:out:proxy_jp"]')`;
      await js(`${trunk}.focus()`);
      await until(`document.activeElement === ${trunk} && ${described}?.getAttribute("role") === "tooltip"`);
      await key("Escape", 27);
      await until(`${canvas}.dataset.spotlightActive === "false"`);
    } finally {
      await call("Emulation.setEmulatedMedia", { features: [] });
    }
    await until(`${activePulseTotal} > 0`);
    await js('Object.defineProperty(document, "hidden", {configurable: true, value: true}); document.dispatchEvent(new Event("visibilitychange"))');
    await until(`${activePulseTotal} === 0`);
    await js('delete document.hidden; document.dispatchEvent(new Event("visibilitychange"))');
    await until(`${activePulseTotal} > 0`);
    await js(`window.scrollRoom = document.body.appendChild(document.createElement("div"));
      scrollRoom.style.height = "200vh"; window.scrollTo(0, document.body.scrollHeight)`);
    await until(`${canvas}.getBoundingClientRect().bottom <= 0 && ${activePulseTotal} === 0`);
    await js("scrollRoom.remove(); window.scrollTo(0, 0)");
    await until(`${activePulseTotal} > 0 && ${basePulseLayer}?.dataset.pulseAnimating === "true"`);

    await js(`${canvas}.focus()`);
    const trunkId = "trunk:out:proxy_jp->cluster:out:proxy_jp";
    const trunk = `${canvas}.querySelector('[data-trunk-hit="${trunkId}"]')`;
    // Read the actual instance buffer and camera used for an orb draw. Project the head's
    // 2.15-radius tangent half-axis into CSS pixels while the viewport is moving.
    const sampleHead = `(minScale => new Promise(resolve => {
      const layer = ${basePulseLayer}, gl = layer.getContext("webgl2"), draw = gl.drawElementsInstanced;
      const capture = function(...args) {
        draw.apply(this, args);
        const program = gl.getParameter(gl.CURRENT_PROGRAM);
        if (gl.getAttribLocation(program, "aSpotlight") < 0) return;
        const matrix = gl.getUniform(program, gl.getUniformLocation(program, "projectionMatrix"));
        const scale = Math.abs(matrix[0]) * layer.clientWidth / 2;
        if (scale < minScale) return;
        const attr = gl.getAttribLocation(program, "aRadius"), radius = new Float32Array(1);
        const previous = gl.getParameter(gl.COPY_READ_BUFFER_BINDING);
        gl.bindBuffer(gl.COPY_READ_BUFFER, gl.getVertexAttrib(attr, gl.VERTEX_ATTRIB_ARRAY_BUFFER_BINDING));
        gl.getBufferSubData(gl.COPY_READ_BUFFER, 0, radius);
        gl.bindBuffer(gl.COPY_READ_BUFFER, previous);
        clearTimeout(timeout);
        gl.drawElementsInstanced = draw;
        resolve({ scale, width: radius[0] * scale * 4.3 });
      };
      const timeout = setTimeout(() => { gl.drawElementsInstanced = draw; resolve(null); }, 3000);
      gl.drawElementsInstanced = capture;
    }))`;
    const checkHead = (head: {scale: number; width: number} | null) => {
      assert.ok(head, "a visible packet head was drawn");
      const diameter = 4.3 * Math.max(4.5, Math.min(5.8, 5.1 * Math.sqrt(head.scale)));
      assert.ok(head.width >= diameter * 0.959 && head.width <= diameter * 1.121,
        `projected head spans ${head.width}px at zoom ${head.scale}, expected ${diameter}px scaled by transfer rate`);
    };
    const fit = await js<{scale: number; width: number}>(`${sampleHead}(0)`);
    checkHead(fit);
    assert.ok(fit.scale < 1, "the fitted overview exercises a zoomed-out head");
    const zoom = await js<{scale: number; width: number}>(`(() => {
      const sampled = ${sampleHead}(2);
      const path = ${trunk}, mid = path.getPointAtLength(path.getTotalLength()/2).matrixTransform(path.getScreenCTM());
      for (let i = 0; i < 7; i++) ${canvas}.dispatchEvent(new WheelEvent("wheel", {
        clientX: mid.x, clientY: mid.y, deltaY: -80, ctrlKey: true, cancelable: true
      }));
      return sampled;
    })()`);
    checkHead(zoom);

    await until(`Number(${canvas}.dataset.scale) > 2`);
    await delay(280);
    const largestArrow = await js<number>(`Math.max(...[...${canvas}.querySelectorAll("[data-edge-arrow]")].map(p => {
      const r = p.getBoundingClientRect();
      return Math.max(r.width, r.height);
    }))`);
    assert.ok(largestArrow > 4 && largestArrow < 36, "direction arrows remain legible and bounded at maximum zoom");
    assert.equal(await js(`${basePulseLayer}?.dataset.pulseAnimating`), "true", "traffic keeps animating at maximum zoom");
    checkHead(await js(`${sampleHead}(2)`));
    if (process.env.PANCAKE_SCREENSHOT_DIR) {
      const clip = await js<{x: number; y: number; width: number; height: number}>(`(() => {
        const root = ${canvas}.getBoundingClientRect(), path = ${trunk};
        const mid = path.getPointAtLength(path.getTotalLength()/2).matrixTransform(path.getScreenCTM());
        return {x: Math.round(Math.min(root.right - 450, Math.max(root.left, mid.x - 225))),
          y: Math.round(Math.min(root.bottom - 180, Math.max(root.top, mid.y - 90))), width: 450, height: 180};
      })()`);
      for (const theme of ["light", "dark"]) {
        await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
        await delay(180);
        const shot = await call("Page.captureScreenshot", { clip: { ...clip, scale: 1 }, captureBeyondViewport: false });
        await writeFile(join(process.env.PANCAKE_SCREENSHOT_DIR, `topology-transfer-zoom-${theme}.png`), Buffer.from(shot.data, "base64"));
      }
      await call("Emulation.setEmulatedMedia", { features: [] });
    }
  }, { init: sampleTrafficPixels });

  await test("Traffic Log double-click inspects without checking a flow and animates both pane sizes", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 1680, height: 960, deviceScaleFactor: 1, mobile: false });
    await page("#observe/topology");
    const row = (id: string) => `tr[data-flow-id="${id}"]`;
    const log = 'document.querySelector(".observe-flows-panel")';
    const detail = 'document.querySelector("#observe-inspector-pane")';
    const stage = 'document.querySelector(".topology-split").dataset.workspaceStage';
    await until(`Boolean(document.querySelector('${row("flow-101")}'))`);
    const field = `${row("flow-101")} [data-copy-field="destination endpoint"]`;
    const click = async (count: number) => {
      const point = await js<{x: number; y: number}>(`(() => {
        const el = document.querySelector('${field}'); el.scrollIntoView({ block: "nearest", behavior: "instant" });
        const r = el.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
      })()`);
      await call("Input.dispatchMouseEvent", { type: "mouseMoved", ...point });
      for (let clickCount = 1; clickCount <= count; clickCount++) {
        await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "left", clickCount, ...point });
        await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", clickCount, ...point });
      }
    };
    await click(1);
    await until(`document.querySelector('${row("flow-101")}').ariaCurrent === "true"`);
    assert.equal(await js(stage), "topology");
    assert.equal(await js('document.querySelector("[data-flow-selection-bar]")'), null);
    assert.equal(await js(`document.querySelector('${row("flow-101")} input').checked`), false);
    const initialWidth = await js<number>(`${log}.getBoundingClientRect().width`);
    const sampleWidths = () => js(`window.logWidths = []; (function sample(until) {
      logWidths.push(${log}.getBoundingClientRect().width);
      if (performance.now() < until) requestAnimationFrame(() => sample(until));
    })(performance.now() + 550)`);
    await sampleWidths();
    await click(2);
    await until(`${stage} === "inspector" && Boolean(${detail}.querySelector(".trace-result"))`);
    const settled = `!${log}.getAnimations().length && !${detail}.getAnimations().length`;
    await until(settled);
    const finalWidth = await js<number>(`${log}.getBoundingClientRect().width`);
    const hasIntermediateWidth = `logWidths.some(w => w > ${initialWidth} + 2 && w < ${finalWidth} - 2)`;
    assert.ok(finalWidth > initialWidth + 300 && await js(hasIntermediateWidth), "Traffic Log expands through intermediate widths");
    assert.equal(await js(`${log}.dataset.logLayout`), "wide");
    assert.ok(await js('document.querySelector("#flows-mode-dns").checkVisibility()'), "wide logs expose modes directly");
    assert.ok(await js(`Math.abs(${detail}.getBoundingClientRect().left - ${log}.getBoundingClientRect().right - 12) < 1`));
    const separator = `document.querySelector('[aria-label="Resize traffic log and inspector"]')`;
    const detailWidth = await js<number>(`${detail}.getBoundingClientRect().width`);
    assert.ok(finalWidth / (finalWidth + detailWidth) > 0.55 && finalWidth / (finalWidth + detailWidth) < 0.57);
    await js(`${separator}.focus()`);
    await key("ArrowLeft", 37);
    await until(`Math.abs(${log}.getBoundingClientRect().width - (${finalWidth} - 36)) < 2`);
    const handle = await js<{x: number; y: number}>(`(() => { const r=${separator}.getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2}; })()`);
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", ...handle });
    await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "left", buttons: 1, clickCount: 1, ...handle });
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", buttons: 1, x: handle.x + 85, y: handle.y });
    await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", buttons: 0, clickCount: 1, x: handle.x + 85, y: handle.y });
    await until(`Math.abs(${log}.getBoundingClientRect().width - (${finalWidth} + 49)) < 3`);
    await js(`${separator}.dispatchEvent(new MouseEvent("dblclick", {bubbles:true}))`);
    await until(`Math.abs(${log}.getBoundingClientRect().width - ${finalWidth}) < 2`);
    assert.equal(await js('document.querySelector("[data-flow-selection-bar]")'), null);
    await elementShot(".topology-split", "traffic-inspect-wide");
    await js(`document.querySelector('${row("flow-101")} input').click();
      document.querySelector('${row("flow-102")}').click()`);
    await until(`document.querySelector('${row("flow-102")}').ariaCurrent === "true"`);
    assert.deepEqual(await js('[...document.querySelectorAll("tr[data-flow-selected]")].map(r => r.dataset.flowId)'), ["flow-101"]);
    await sampleWidths();
    await key("Escape", 27);
    await until(`${stage} === "topology" && ${settled}`);
    assert.equal(await js(`${log}.getBoundingClientRect().width`), initialWidth);
    assert.ok(await js(hasIntermediateWidth), "closing the inspector restores the original width continuously");
    await js(`document.querySelector('${row("flow-102")}').dispatchEvent(new MouseEvent("click", {bubbles: true, ctrlKey: true}))`);
    assert.equal(await js('document.querySelectorAll("tr[data-flow-selected]").length'), 2);
    await js(`document.querySelector('${row("flow-103")}').dispatchEvent(new MouseEvent("click", {bubbles: true, shiftKey: true}))`);
    assert.ok(await js(`document.querySelector('${row("flow-103")} input').checked`));
    await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
    try {
      await js(`document.querySelector('${row("flow-103")}').click()`);
      await key("Enter", 13);
      await until(`${stage} === "inspector"`);
      assert.ok(await js(settled), "reduced motion applies the new layout immediately");
    } finally {
      await call("Emulation.setEmulatedMedia", { features: [] });
    }
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await until('Boolean(document.querySelector("#observe-flow-drawer"))');
    assert.equal(await js(detail), null);
    await key("Escape", 27);
    await until('!document.querySelector("#observe-flow-drawer")');
    await js('document.querySelector(".observe-flows-scroll").focus()');
    await key("ArrowDown", 40);
    assert.equal(await js('document.querySelector("#observe-flow-drawer")'), null, "phone keyboard navigation previews until Enter");
    await key("Enter", 13);
    await until('Boolean(document.querySelector("#observe-flow-drawer"))');
  });

  await test("Tab reveals offscreen graph controls without scrolling the viewport", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    await page("#observe/topology");
    const graph = 'document.querySelector(".topology-canvas-wrap")';
    await until(`!!${graph}?.querySelector("[data-edge-hit]")`);
    for (let i = 0; i < 6; i++) await js(`${graph}.querySelector('[aria-label="Zoom in"]').click()`);
    await until(`Number(${graph}.dataset.scale) > 1.4`);
    for (const selector of ["[data-edge-hit],[data-trunk-hit]", "[data-node-id] button"]) {
      const ready = await js(`(() => {
        const graph = ${graph}, view = graph.getBoundingClientRect();
        const tabs = [...graph.querySelectorAll("button, [tabindex]")].filter(e => e.tabIndex >= 0 && !e.disabled && e.checkVisibility());
        function midpoint(el) {
          if (el instanceof SVGGeometryElement) return el.getPointAtLength(el.getTotalLength() / 2).matrixTransform(el.getScreenCTM());
          const { left, top, width, height } = el.getBoundingClientRect();
          return { x: left + width / 2, y: top + height / 2 };
        }
        const visible = el => { const p = midpoint(el); return p.x > view.left && p.x < view.right && p.y > view.top && p.y < view.bottom; };
        const i = tabs.findIndex((el, i) => i > 0 && el.matches(${JSON.stringify(selector)}) && !visible(el) && visible(tabs[i - 1]));
        if (i < 0) return false;
        tabs[i - 1].focus({ preventScroll: true });
        window.graphFocusVisible = () => document.activeElement === tabs[i] && visible(tabs[i]) && !graph.scrollTop && !graph.scrollLeft;
        return true;
      })()`);
      assert.ok(ready, "fixture contains a visible control followed by an offscreen " + selector);
      await key("Tab", 9);
      await until("window.graphFocusVisible()");
    }
  });

  await test("Keyboard focus keeps actions mounted on a compact graph card", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    await page("#observe/topology");
    const graph = 'document.querySelector(".topology-canvas-wrap")';
    const button = `${graph}?.querySelector('[data-node-id] button[aria-pressed]')`;
    await until(`${button}?.checkVisibility({ visibilityProperty: true })`);
    for (let i = 0; i < 12 && await js(`Number(${graph}.dataset.scale) >= 0.52`); i++)
      await js(`${graph}.querySelector('[aria-label="Zoom out"]').click()`);
    await until(`Number(${graph}.dataset.scale) < 0.52`);
    await key("Tab", 9);
    await js(`${button}.focus({ preventScroll: true })`);
    await until('!!document.activeElement.closest("[data-node-id]")?.querySelector("[data-card-action=exclude]")');
    await key("Tab", 9);
    await js("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))");
    assert.ok(await js('document.activeElement.matches("[data-card-action=exclude]:focus-visible")'));
    const point = await js<{ x: number; y: number }>(`(() => {
      const rect = ${graph}.getBoundingClientRect(); return { x: rect.left + 8, y: rect.top + rect.height / 2 };
    })()`);
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", ...point });
    await until(`!${graph}.dataset.hoverNode`);
    assert.ok(await js('document.activeElement.matches("[data-card-action=exclude]:focus-visible")'));
  });

  await test("keyboard inspection restores the topology node", async () => {
    await page("#observe/topology");
    const node = '.topology-canvas-wrap [data-node-id="src:dev:02:00:00:00:00:10"] > button[aria-pressed]';
    await until(`document.querySelector(${JSON.stringify(node)})?.checkVisibility({ visibilityProperty: true })`);
    await js('document.querySelector(".topology-canvas-wrap").focus()');
    await key("Tab", 9);
    assert.equal(await js('document.activeElement.textContent'), "Jump to traffic log");
    await activateButton();
    await until('document.activeElement.matches(".observe-flows-panel")');
    await key("Tab", 9);
    assert.equal(await js('document.activeElement.textContent'), "Return to topology");
    await activateButton();
    await until('document.activeElement.matches(".topology-canvas-wrap")');
    await js(`document.querySelector(${JSON.stringify(node)}).focus()`);
    await key(" ", 32);
    await until(`document.querySelector(${JSON.stringify(node)})?.ariaPressed === "true"`);
    await key("Enter", 13);
    await until('document.activeElement?.id === "observe-inspector-pane"');
    assert.ok(await js('Boolean(document.querySelector(".topology-canvas-wrap")?.closest("[inert]"))'));
    await key("Escape", 27);
    await until(`document.querySelector(${JSON.stringify(node)}) === document.activeElement`);
  });

  await test("Flow batches preserve topology paths and inspection sees a newly opened flow", async () => {
    const timestamp = new Date().toISOString();
    const flow = { ...observeMock.flows[0]!, id: "new-inspect-flow", flow_id: "8901", started_at: timestamp, updated_at: timestamp };
    await page("#observe/topology", () => {
      observeMock.flows = [];
      observeMock.topology = deriveTopologyFromFlows([flow], "15m", 1);
    });
    const node = 'document.querySelector(\'[data-node-id="src:dev:02:00:00:00:00:10"] > button[aria-pressed]\')';
    await until(`Boolean(${node}) && document.querySelectorAll('[data-edge-hit], [data-trunk-hit]').length === 3`);
    for (let i = 0; i < 100 && observeMock.activeStreams.size === 0; i++) await delay(20);
    assert.ok(observeMock.activeStreams.size > 0);
    await js("document.fonts.ready.then(() => true)");
    await until(layoutSettled(".hubble-world"));
    await js(`window.newTopologyPaths = 0;
      window.Path2D = new Proxy(window.Path2D, {
        construct(target, args) {
          window.newTopologyPaths++;
          return Reflect.construct(target, args);
        },
      });`);
    observeMock.flows = [flow];
    for (const stream of observeMock.activeStreams) {
      stream.write(`id: 9000\ndata: ${JSON.stringify({ seq: 9000, type: "flow_batch", timestamp, flows: [flow] })}\n\n`);
    }
    await until('Boolean(document.querySelector(\'[data-flow-id="new-inspect-flow"]\'))');
    await js("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))");
    assert.equal(await js("window.newTopologyPaths"), 0, "an outbound flow batch retains the server topology geometry");

    await js(`${node}.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));`);
    await until('document.querySelector("#observe-inspector-pane")?.textContent.includes("api.github.com")');
  });

  // Read the router's filled, outlined core from the painted frame, independently of its zoom or size.
  const isBeacon = '(this.fillStyle === "#38bdf8" || this.fillStyle === "#0284c7") && (this.strokeStyle === "#ffffff" || this.strokeStyle === "#0b111c")';
  await test("traffic globe uploads only the written part of each WebGL pulse buffer", async () => {
    await page("#observe/traffic");
    const canvas = 'document.querySelector(".traffic-map-view [data-globe-webgl]")';
    await until(`Boolean(${canvas})`);
    await js(`${canvas}.scrollIntoView({ block: "center" })`);
    if (!await js('Boolean(document.createElement("canvas").getContext("webgl2"))')) return;
    await until(`${canvas}.parentElement.dataset.globeRenderer === "webgl2"`);
    await js(`(() => {
      const gl = ${canvas}.getContext("webgl2");
      const upload = gl.bufferSubData.bind(gl);
      window.pulseUploads = [];
      gl.bufferSubData = (...args) => {
        const [target, byteOffset, data, sourceOffset = 0, count] = args;
        if (target === gl.ARRAY_BUFFER && data instanceof Float32Array && [98_304, 196_608, 294_912].includes(data.byteLength)
            && pulseUploads.length < 4) {
          pulseUploads.push({ capacity: data.byteLength, bytes: (count ?? data.length) * data.BYTES_PER_ELEMENT, sourceOffset, byteOffset });
        }
        return upload(...args);
      };
    })()`);
    await until("window.pulseUploads.length === 4");
    const uploads = await js<{ capacity: number; bytes: number; sourceOffset: number; byteOffset: number }[]>("window.pulseUploads");
    assert.deepEqual(uploads.map(upload => upload.capacity).sort((a, b) => a - b), [98_304, 196_608, 294_912, 294_912]);
    for (const { capacity, bytes, sourceOffset, byteOffset } of uploads) {
      assert.equal(sourceOffset, 0);
      assert.equal(byteOffset, 0);
      assert.ok(bytes > 0 && bytes < capacity, `uploaded ${bytes} of ${capacity} pulse bytes`);
    }
    if (process.env.TEST_TIMINGS === "1") {
      console.log(`Globe pulse frame uploaded ${uploads.reduce((sum, upload) => sum + upload.bytes, 0)} of 884736 allocated bytes`);
    }
  });

  await test("traffic globe drag and Space respect the auto-rotation preference", async () => {
    await page("#observe/traffic");
    await until('Boolean(document.querySelector(".world-map-globe-stage canvas"))');
    const map = 'document.querySelector(".traffic-map-view .world-map-globe-stage canvas")';
    const rotate = '.traffic-map-view button[aria-label$="globe auto-rotation"]';
    const rotationEnabled = `document.querySelector('${rotate}')?.ariaPressed`;
    assert.equal(await js(rotationEnabled), "true");
    // Sample the router beacon as actually painted. Traffic pulses continue while the camera is still.
    await js(`(() => {
      const canvas = ${map}, ctx = canvas.getContext("2d"), arc = ctx.arc;
      canvas.scrollIntoView({ block: "center" });
      window.beacon = { frame: 0 };
      ctx.arc = function(x, y, r, ...args) {
        if (${isBeacon}) window.beacon = { x, y, radius: r, frame: beacon.frame + 1 };
        return arc.call(this, x, y, r, ...args);
      };
    })()`);
    await until("beacon.frame > 1");
    const rotationSample = await js<{ elapsed: number; cameraSteps: number }>(`new Promise(resolve => {
      let started = null;
      let lastX = beacon.x, cameraSteps = 0;
      const sample = now => {
        if (started === null) {
          started = now;
          lastX = beacon.x;
          requestAnimationFrame(sample);
          return;
        }
        if (beacon.x !== lastX) {
          cameraSteps++;
          lastX = beacon.x;
        }
        if (now - started < 750) requestAnimationFrame(sample);
        else resolve({ elapsed: now - started, cameraSteps });
      };
      requestAnimationFrame(sample);
    })`);
    assert.ok(rotationSample.cameraSteps > 0, "the default camera keeps moving");
    const globeRenderer = await js<string>('document.querySelector(".traffic-map-view .world-map-globe-stage")?.dataset.globeRenderer ?? "canvas2d"');
    if (globeRenderer !== "webgl2") {
      assert.ok(rotationSample.cameraSteps <= Math.ceil(rotationSample.elapsed * 0.03) + 1, "the Canvas 2D fallback reuses the base map between 30 Hz steps");
    }
    const initialX = await js<number>("beacon.x");
    await until(`beacon.x !== ${initialX}`);
    const { x, y, left, top } = await js<{ x: number; y: number; left: number; top: number }>(`(() => {
      const r = ${map}.getBoundingClientRect();
      return { x: r.left + beacon.x, y: r.top + beacon.y, left: r.left, top: r.top };
    })()`);
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
    await until('!!document.querySelector(".world-map-globe-stage [role=tooltip]")');
    const held = await js<{ x: number; frame: number }>("beacon");
    await until(`beacon.frame >= ${held.frame + 3}`);
    assert.equal(await js("beacon.x"), held.x, "hover holds the camera while traffic keeps drawing");
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: left + 4, y: top + 4 });
    await until(`beacon.x !== ${held.x}`);
    // Plain scroll wheel zooms the full Global Traffic Map directly (matching its "Scroll zoom" legend) and pauses auto-rotation.
    const initialRadius = await js<number>("beacon.radius");
    assert.equal(await js(`${map}.dispatchEvent(new WheelEvent("wheel", { bubbles: true, cancelable: true, deltaY: -80 }))`), false);
    await until(`${rotationEnabled} === "false"`);
    await until(`Number(${map}.parentElement.dataset.zoom) > 1.1 && beacon.radius > ${initialRadius * 1.05}`);
    // Ctrl+wheel (trackpad pinch) zooms out cleanly too.
    assert.equal(await js(`${map}.dispatchEvent(new WheelEvent("wheel", { bubbles: true, cancelable: true, deltaY: 120, ctrlKey: true }))`), false);
    await until(`Number(${map}.parentElement.dataset.zoom) < 1.0 && beacon.radius < ${initialRadius * 0.98}`);
    await js(`document.querySelector('.traffic-map-view [aria-label="Reset map view"]').click()`);
    await until(`${map}.parentElement.dataset.zoom === "1.00"`);
    await js(`document.querySelector('${rotate}').click()`);
    const beforeDragX = await js<number>("beacon.x");
    // Chromium can release capture before delivering the final move/up, even inside the canvas.
    await js(`window.globeCaptureID = null;
      ${map}.addEventListener("pointerdown", event => { window.globeCaptureID = event.pointerId; }, { once: true })`);
    await call("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", buttons: 1, clickCount: 1 });
    await js(`(() => {
      const canvas = ${map};
      if (canvas.hasPointerCapture(globeCaptureID)) canvas.releasePointerCapture(globeCaptureID);
      canvas.dispatchEvent(new PointerEvent("lostpointercapture", {
        pointerId: globeCaptureID, pointerType: "mouse", clientX: ${x}, clientY: ${y}, bubbles: true,
      }));
    })()`);
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: x + 40, y, buttons: 1 });
    await call("Input.dispatchMouseEvent", { type: "mouseReleased", x: x + 40, y, button: "left", clickCount: 1 });
    assert.equal(await js(rotationEnabled), "true", "dragging preserves the tab's rotation preference");
    const dropped = await js<number>("beacon.frame");
    await until(`beacon.frame >= ${dropped + 2}`);
    const adjusted = await js<{ x: number; frame: number }>("beacon");
    assert.ok(Math.abs(adjusted.x - beforeDragX) > 20, "the drag changes the camera angle after capture is lost");
    await until(`beacon.frame >= ${adjusted.frame + 3}`);
    assert.equal(await js("beacon.x"), adjusted.x, "the angle holds while the pointer stays on the globe");
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: left + 4, y: top + 4 });
    await until(`beacon.x !== ${adjusted.x}`);
    await call("Emulation.setTouchEmulationEnabled", { enabled: true });
    try {
      await call("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x, y }] });
      await call("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: x + 30, y }] });
      await call("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
      const released = await js<number>("beacon.frame");
      await until(`beacon.frame >= ${released + 2}`);
      const afterTouch = await js<number>("beacon.x");
      await until(`beacon.x !== ${afterTouch}`);
      assert.equal(await js(rotationEnabled), "true", "lifting the finger releases the camera");
    } finally {
      await call("Emulation.setTouchEmulationEnabled", { enabled: false });
    }
    await js(`${map}.focus()`);
    const scroll = await js<number>("scrollY");
    await key(" ", 32);
    await until(`${rotationEnabled} === "false"`);
    assert.equal(await js("scrollY"), scroll, "Space operates the focused globe without scrolling");
    await js(`${map}.dispatchEvent(new KeyboardEvent("keydown", { key: " ", repeat: true, bubbles: true, cancelable: true }))`);
    assert.equal(await js(rotationEnabled), "false", "holding Space cannot toggle repeatedly");
    await call("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", buttons: 1, clickCount: 1 });
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: x + 30, y, buttons: 1 });
    await call("Input.dispatchMouseEvent", { type: "mouseReleased", x: x + 30, y, button: "left", clickCount: 1 });
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: 1, y: 1 });
    assert.equal(await js(rotationEnabled), "false", "leaving after a drag preserves an explicit pause");
    await js('document.querySelector("#observe-live-tab").click()');
    await until('document.querySelector("#observe-live-workspace") !== null');
    await js('document.querySelector("#observe-traffic-tab").click()');
    await until(`document.querySelector('${rotate}')?.ariaPressed === "false"`);
    await page("#observe/traffic");
    await until(`${rotationEnabled} === "false"`);
    await js(`${map}.focus()`);
    await key(" ", 32);
    await until(`${rotationEnabled} === "true"`);
    await key("ArrowLeft", 37);
    await until(`${rotationEnabled} === "false"`);
    await js(`document.querySelector('${rotate}').click()`);
    await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
    try {
      await until(`!document.querySelector('${rotate}')`);
      assert.equal(await js(`${map}.dispatchEvent(new KeyboardEvent("keydown", { key: " ", bubbles: true, cancelable: true }))`), true);
    } finally {
      await call("Emulation.setEmulatedMedia", { features: [] });
    }
    await until(`document.querySelector('${rotate}')?.ariaPressed === "true"`);
  });

  await test("Global Traffic Map wheel, button and reset zoom work in both 3D Globe and 2D Map", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    await page("#observe/traffic");
    await until('Boolean(document.querySelector(".traffic-map-view .world-map-globe-stage canvas"))');

    for (const mode of ["Globe", "2D"] as const) {
      await js(`[...document.querySelectorAll('[aria-label="Map projection mode"] button')].find(b => b.textContent.includes('${mode}')).click()`);
      const stageSel = mode === "Globe" ? ".traffic-map-view .world-map-globe-stage" : ".traffic-map-view .world-map-2d [data-zoom]";
      await until(`Boolean(document.querySelector('${stageSel}'))`);
      const zoomVal = `Number(document.querySelector('${stageSel}').dataset.zoom)`;
      assert.equal(await js(zoomVal), 1, `${mode} starts at 1.00x`);

      // Plain wheel zoom-in & zoom-out on the full Global Traffic Map (no Ctrl required) without scrolling the page.
      const scrollBefore = await js<number>("window.scrollY");
      const notPreventedIn = await js<boolean>(`document.querySelector('${stageSel} canvas').dispatchEvent(new WheelEvent("wheel", { bubbles: true, cancelable: true, deltaY: -120 }))`);
      assert.equal(notPreventedIn, false, `${mode} wheel zoom-in prevents default page scroll`);
      await until(`${zoomVal} > 1.2`);
      const afterWheelIn = await js<number>(zoomVal);
      assert.equal(await js("window.scrollY"), scrollBefore, `${mode} wheel zoom-in leaves page scroll position alone`);

      // Line-mode mouse wheel (deltaMode = 1) zooms out smoothly.
      const notPreventedOut = await js<boolean>(`document.querySelector('${stageSel} canvas').dispatchEvent(new WheelEvent("wheel", { bubbles: true, cancelable: true, deltaY: 6, deltaMode: 1 }))`);
      assert.equal(notPreventedOut, false, `${mode} line-mode wheel zoom-out prevents default page scroll`);
      await until(`${zoomVal} < ${afterWheelIn - 0.05}`);

      // Toolbar + / - buttons visibly change zoom scale, and Reset restores 1.00.
      const beforeBtn = await js<number>(zoomVal);
      await js(`document.querySelector('${stageSel} [aria-label="Zoom in"]').click()`);
      await until(`${zoomVal} > ${beforeBtn + 0.1}`);
      const afterPlus = await js<number>(zoomVal);
      await js(`document.querySelector('${stageSel} [aria-label="Zoom out"]').click()`);
      await until(`${zoomVal} < ${afterPlus - 0.1}`);
      await js(`document.querySelector('${stageSel} [aria-label="Reset map view"]').click()`);
      await until(`document.querySelector('${stageSel}').dataset.zoom === "1.00"`);
    }

    // Compact Overview mini-globe still leaves plain page scroll alone when not fullscreen, while Ctrl+wheel zooms.
    await page("#overview");
    await scrollToOverviewMap();
    await until('Boolean(document.querySelector(".overview-mini-globe-card .world-map-globe-stage canvas"))');
    const miniCanvas = 'document.querySelector(".overview-mini-globe-card .world-map-globe-stage canvas")';
    assert.equal(await js(`${miniCanvas}.dispatchEvent(new WheelEvent("wheel", { bubbles: true, cancelable: true, deltaY: 40 }))`), true, "compact Overview mini-globe leaves plain wheel to page scroll");
    assert.equal(await js(`${miniCanvas}.dispatchEvent(new WheelEvent("wheel", { bubbles: true, cancelable: true, deltaY: -80, ctrlKey: true }))`), false, "compact Overview mini-globe zooms on Ctrl+wheel");
    await until(`Number(document.querySelector(".overview-mini-globe-card .world-map-globe-stage").dataset.zoom) > 1.1`);
  });

  await test("Traffic Map locates nodes and countries in 2D", async () => {
    await page("#observe/traffic");
    await until('Boolean(document.querySelector(\'[aria-label="Map projection mode"]\'))');
    await js(`[...document.querySelectorAll('[aria-label="Map projection mode"] button')].find(b => b.textContent.includes('2D')).click()`);
    const map = 'document.querySelector(".traffic-map-view .world-map-2d [data-zoom]")';
    await until(`${map}?.dataset.zoom === "1.00"`);
    const canvas = `${map}.querySelector("canvas")`;
    await js(`${canvas}.scrollIntoView({ block: "center" })`);
    const rect = await js<{ left: number; top: number; width: number; height: number }>(`${canvas}.getBoundingClientRect().toJSON()`);
    const countries = decodeWorldCountries(JSON.parse(readFileSync(new URL(import.meta.resolve("world-atlas/countries-110m.json")), "utf8")));
    const [x, y] = projectWorldPoint(countries, -98, 38, rect.width, rect.height, computeMap2DCenterLon(114.1694))!;
    const highlighted = 'document.querySelector(\'.traffic-map-view [data-breakdown-key="US"]\')?.classList.contains("ring-1")';
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: rect.left + x, y: rect.top + y });
    await until(`${map}.querySelector("[role=tooltip]")?.textContent.includes("United States")`);
    await until(highlighted);
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: 1, y: 1 });
    await until(`!${map}.querySelector("[role=tooltip]") && !${highlighted}`);
    const locateNode = 'document.querySelector(\'[aria-label="Locate Tokyo Edge 01 on map"]\')';
    await until(`Boolean(${locateNode})`);
    await js(`${locateNode}.click()`);
    await until(`${map}?.dataset.zoom === "1.80"`);

    await js(`${map}.querySelector('[aria-label="Reset map view"]').click()`);
    await until(`${map}?.dataset.zoom === "1.00"`);
    await js(`document.querySelector('[aria-label="Locate Japan on map"]').click()`);
    await until(`${map}?.dataset.zoom === "1.65" && location.hash.includes("JP")`);
  });

  await test("traffic globe clears a hovered route when live statistics remove it", async () => {
    await page("#observe/traffic");
    const canvasQuery = 'document.querySelector(".traffic-map-view .world-map-globe-stage canvas")';
    await until(`Boolean(${canvasQuery})`);
    await until('document.querySelector(".traffic-map-view .world-map-globe-stage").dataset.arcsTotal > 0');
    const stats = await js<Record<string, unknown>>(`fetch("/api/moon/stats", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Dae-API": "1" },
      body: JSON.stringify({ window: "15m" }),
    }).then(response => response.json())`);
    const route = {
      direction: "outbound",
      source_country: "GB", source_lon: 65, source_lat: 0,
      dest_country: "AU", dest_lon: 105, dest_lat: -20,
      verdict: "direct", active_flows: 3, flows: 12, upload_bytes: 100, download_bytes: 200,
    };
    const sendStats = (seq: number, arcs: typeof route[]) => {
      const event = {
        seq, type: "stats", timestamp: new Date().toISOString(),
        stats: {
          ...stats, arcs, geo: [], node_locations: [],
          local_origin: { country_code: "GB", country_name: "United Kingdom", latitude: 0, longitude: 1 },
        },
      };
      for (const stream of observeMock.activeStreams) stream.write(`id: ${seq}\ndata: ${JSON.stringify(event)}\n\n`);
    };
    sendStats(1000, []);
    await until('document.querySelector(".traffic-map-view .world-map-globe-stage").dataset.arcsTotal === "0"');
    await js(`(() => {
      const canvas = ${canvasQuery}, ctx = canvas.getContext("2d");
      canvas.scrollIntoView({ block: "center" });
      const lineTo = ctx.lineTo, arc = ctx.arc, clearRect = ctx.clearRect;
      ctx.clearRect = function(...args) {
        window.routePoint = null;
        clearRect.apply(this, args);
      };
      ctx.lineTo = function(x, y) {
        const cx = canvas.clientWidth / 2, cy = canvas.clientHeight / 2;
        const radius = 0.385 * Math.min(canvas.clientWidth, canvas.clientHeight);
        if (!window.routePoint && x > cx && this.globalAlpha >= 0.15 && Math.hypot(x - cx, y - cy) > radius + 6) {
          window.routePoint = { x, y };
        }
        lineTo.call(this, x, y);
      };
      ctx.arc = function(x, y, radius, ...args) {
        if (${isBeacon}) window.routerX = x;
        arc.call(this, x, y, radius, ...args);
      };
    })()`);
    sendStats(1001, [route]);
    await until('document.querySelector(".traffic-map-view .world-map-globe-stage").dataset.arcsTotal === "1" && Boolean(window.routePoint)');
    const point = await js<{ x: number; y: number }>(`(() => {
      const rect = ${canvasQuery}.getBoundingClientRect();
      return { x: rect.left + routePoint.x, y: rect.top + routePoint.y };
    })()`);
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", ...point });
    const tooltip = 'document.querySelector(".world-map-globe-stage [role=tooltip]")';
    await until(`${tooltip}?.textContent.includes("3 active / 12 total")`);
    sendStats(1002, [{ ...route, active_flows: 2 }]);
    await until(`${tooltip}?.textContent.includes("2 active / 12 total")`);
    const heldX = await js<number>("routerX");
    sendStats(1003, []);
    await until(`!${tooltip}`);
    await until(`routerX !== ${heldX}`);
    sendStats(1004, [route, {
      ...route, direction: "inbound",
      source_country: route.dest_country, source_lat: route.dest_lat, source_lon: route.dest_lon,
      dest_country: route.source_country, dest_lat: route.source_lat, dest_lon: route.source_lon,
    }]);
    const routeTicker = 'document.querySelector(".world-map-route-ticker")';
    await until(`${routeTicker}?.textContent.includes("Local → AU (Direct)") && ${routeTicker}.textContent.includes("AU → Local (Direct)")`);
  });

  await test("traffic maps stop painting outside the viewport and resume when scrolled back", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 640, deviceScaleFactor: 1, mobile: true });
    await page("#observe/traffic");
    await until(`Boolean(document.querySelector('[aria-label="Map projection mode"] button'))`);
    assert.equal(await js('document.querySelector(".traffic-map-view #observe-clear-flows")'), null);
    for (const mode of ["Globe", "2D"]) {
      const selector = mode === "Globe" ? ".world-map-globe-stage canvas" : ".world-map-2d canvas";
      await js(`[...document.querySelectorAll('[aria-label="Map projection mode"] button')].find(b => b.textContent.includes('${mode}')).click()`);
      await until(`Boolean(document.querySelector('.traffic-map-view ${selector}'))`);
      await js(`(() => {
        window.mapCanvas = document.querySelector('.traffic-map-view ${selector}');
        const ctx = mapCanvas.getContext("2d"), clear = ctx.clearRect;
        window.mapPaints = 0;
        ctx.clearRect = function(...args) { mapPaints++; return clear.apply(this, args); };
        mapCanvas.scrollIntoView({ block: "center", behavior: "instant" });
      })()`);
      await until("mapPaints >= 2");
      await js('window.scrollTo({ top: document.documentElement.scrollHeight, behavior: "instant" })');
      await until("mapCanvas.getBoundingClientRect().bottom < 0");
      // Allow the intersection notification and its React update to be delivered.
      await js("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))");
      const offscreen = await js<number>("mapPaints");
      await delay(250);
      assert.equal(await js("mapPaints"), offscreen, `${mode} paints while offscreen`);
      await js('mapCanvas.scrollIntoView({ block: "center", behavior: "instant" })');
      await until(`mapPaints >= ${offscreen + 2}`);
      assert.equal(await js('mapCanvas.dispatchEvent(new KeyboardEvent("keydown", { key: "r", ctrlKey: true, bubbles: true, cancelable: true }))'), true, "browser reload shortcut stays available");
      if (mode === "Globe") {
        await js("mapCanvas.focus()");
        await key("ArrowRight", 39);
        await until('mapCanvas.parentElement.querySelector("[role=status]")?.textContent.includes("Centered on")');
      }
      if (mode === "2D") {
        await js("mapCanvas.focus()");
        await key("=", 187);
        await until('Number(mapCanvas.parentElement.dataset.zoom) > 1');
        await js(`(() => {
          const ctx = mapCanvas.getContext("2d"), translate = ctx.translate;
          ctx.translate = function(x, y) { if (x < 0 && y < 0) window.mapPanX = x; return translate.call(this, x, y); };
        })()`);
        await until("Number.isFinite(window.mapPanX)");
        const pan = await js<number>("mapPanX");
        await key("ArrowRight", 39);
        await until(`mapPanX < ${pan}`);
        await key("r", 82);
        await until('mapCanvas.parentElement.dataset.zoom === "1.00"');
      }
    }
  });

  await test("Traffic map fallback fullscreen fits the viewport on a scrolled page", async () => {
    await page("#observe/traffic");
    const shell = 'document.querySelector(".traffic-map-view .world-map-globe")';
    await until(`${shell}?.checkVisibility()`);
    await js(`${shell}.scrollIntoView({block:"center",behavior:"instant"});
      ${shell}.requestFullscreen = () => Promise.reject(new DOMException("Unavailable", "NotAllowedError"));
      ${shell}.querySelector('[aria-label="Toggle fullscreen map"]').click()`);
    await until(`${shell}.dataset.mapFullscreen === "true" && ${shell}.getBoundingClientRect().top === 0 &&
      ${shell}.getBoundingClientRect().left === 0 && ${shell}.clientHeight === innerHeight &&
      ${shell}.querySelector("canvas").getBoundingClientRect().bottom <= innerHeight`);
    assert.equal(await js("document.fullscreenElement"), null);
    await key("Escape", 27);
    await until(`${shell}.dataset.mapFullscreen === "false"`);
  });

  await test("tablet traffic maps zoom with two fingers and preserve page scrolling", async () => {
    const metrics = { width: 820, height: 1180, deviceScaleFactor: 2, mobile: true };
    const initialRotation = await js<string | null>('sessionStorage.getItem("dae.globe.autoRotate")');
    await call("Emulation.setDeviceMetricsOverride", metrics);
    await call("Emulation.setTouchEmulationEnabled", { enabled: true, maxTouchPoints: 5 });
    await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
    try {
      const canvas = 'document.querySelector(".traffic-map-view canvas")';
      for (const mode of ["Globe", "2D"]) {
        await page("#observe/traffic");
        await until(`Boolean(${canvas})`);
        await js(`[...document.querySelectorAll('[aria-label="Map projection mode"] button')].find(b => b.textContent.includes('${mode}')).click()`);
        await until(`Boolean(document.querySelector(".traffic-map-view ${mode === "Globe" ? ".world-map-globe" : ".world-map-2d"} canvas"))`);
        const center = () => js<{ x: number; y: number }>(`(async () => {
          const c = ${canvas}; c.scrollIntoView({block:"center",behavior:"instant"});
          await new Promise(requestAnimationFrame); await new Promise(requestAnimationFrame);
          const r = c.getBoundingClientRect(); return {x: r.left + r.width / 2, y: r.top + r.height / 2};
        })()`);
        const { x, y } = await center();
        const fingers = (distance: number) => [{ x, y: y - distance, id: 1 }, { x, y: y + distance, id: 2 }];
        const zoom = `Number(${canvas}.parentElement.dataset.zoom)`;
        const scrollBefore = await js<number>("scrollY");
        const hash = await js<string>("location.hash");
        await js(`(() => {
          const ctx = ${canvas}.getContext("2d"), arc = ctx.arc;
          ctx.arc = function(x, y, r, ...args) {
            if (${isBeacon}) window.touchBeacon = {x,y};
            return arc.call(this, x, y, r, ...args);
          };
        })()`);
        await call("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: fingers(24) });
        await call("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: fingers(36) });
        await call("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: fingers(48) });
        await call("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
        await until(`${zoom} > 1.85 && ${zoom} < 2.15`);
        assert.equal(await js("visualViewport.scale"), 1, "only the map zooms");
        assert.equal(await js("scrollY"), scrollBefore, mode + " pinch leaves page position alone");
        assert.equal(await js("location.hash"), hash, "pinching cannot select a country");
        await until("Boolean(window.touchBeacon)");
        const originPoint = await js<{ x: number; y: number }>(`(() => {
          const rect = ${canvas}.getBoundingClientRect(); return {x: rect.x + touchBeacon.x, y: rect.y + touchBeacon.y};
        })()`);
        await call("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [originPoint] });
        await until(`${canvas}.parentElement.querySelector('[role=tooltip]')?.textContent.includes("Origin")`);
        await call("Input.dispatchTouchEvent", { type: "touchCancel", touchPoints: [] });
        await until(`!${canvas}.parentElement.querySelector('[role=tooltip]')`);
        const button = `${canvas}.parentElement.querySelector('[aria-label="Zoom in"]')`;
        assert.ok(await js(`${button}.getBoundingClientRect().width >= 44`));
        await call("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x, y }] });
        await call("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: x + 42, y }] });
        await call("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
        const fullscreen = '.traffic-map-view [aria-label="Toggle fullscreen map"]';
        // Exercise the in-page fullscreen controls used when element fullscreen is unavailable.
        await js(`${canvas}.closest('[data-map-fullscreen]').requestFullscreen = undefined`);
        await tap(fullscreen, { scrollIntoView: false });
        await until(`${canvas}.closest('[data-map-fullscreen]').dataset.mapFullscreen === "true" && ${canvas}.clientHeight > 700`);
        const point = await center();
        const paintedFrame = `(() => {
          const sample = document.createElement("canvas"); sample.width = 48; sample.height = 48;
          sample.getContext("2d").drawImage(${canvas}, 0, 0, 48, 48);
          return sample.toDataURL();
        })()`;
        const beforeDrag = await js<string>(paintedFrame);
        await call("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [point] });
        await call("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: point.x, y: point.y - 60 }] });
        await call("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
        await until(`${paintedFrame} !== ${JSON.stringify(beforeDrag)}`);
        assert.equal(await js("location.hash"), hash, "dragging and cancelling contacts leave the filter alone");
        await tap(fullscreen, { scrollIntoView: false });
        await until(`${canvas}.closest('[data-map-fullscreen]').dataset.mapFullscreen === "false"`);
        const scrollPoint = await center();
        const beforeSwipe = await js<number>("scrollY");
        await call("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [scrollPoint] });
        for (const dy of [18, 52, 100]) {
          await call("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: scrollPoint.x, y: scrollPoint.y - dy }] });
        }
        await call("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
        await until(`scrollY > ${beforeSwipe} + 10`);
        for (const display of [{ ...metrics, width: 1180, height: 820, deviceScaleFactor: 3 }, metrics]) {
          await call("Emulation.setDeviceMetricsOverride", display);
          await center();
          await until(`((c) => c.width === c.clientWidth * ${display.deviceScaleFactor} && c.height === c.clientHeight * ${display.deviceScaleFactor})(${canvas})`);
        }
      }
    } finally {
      if (initialRotation === null) await js('sessionStorage.removeItem("dae.globe.autoRotate")');
      else await js(`sessionStorage.setItem("dae.globe.autoRotate", ${JSON.stringify(initialRotation)})`);
      await call("Emulation.setTouchEmulationEnabled", { enabled: false });
      await call("Emulation.setEmulatedMedia", { features: [] });
    }
  });

  await test("Overview defers interactive map assets until the map enters the viewport", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 650, deviceScaleFactor: 1, mobile: true });
    await page("#overview?scope=global");
    const globe = `${overviewMapStage}?.querySelector(".world-map-globe-stage canvas")`;
    await until(`Boolean(${overviewMapStage} && document.querySelector(".overview-top-card [data-breakdown-key]"))`);
    assert.ok(await js(`${overviewMapStage}.getBoundingClientRect().top > innerHeight`), "the map starts below the first viewport");
    assert.equal(await js(`Boolean(${globe})`), false);
    assert.equal(await js('performance.getEntriesByType("resource").some(entry => /\\/(world-map(?:-data|-webgl)?|three(?:-core)?)-[^/]+\\.js$/.test(entry.name))'), false);
    const dimensions = (node: string) => `(() => { const {width,height} = ${node}.getBoundingClientRect(); return [width,height] })()`;
    const reserved = await js(dimensions(`${overviewMapStage}.firstElementChild`));
    await scrollToOverviewMap();
    await until(`Boolean(${globe}?.clientHeight)`);
    assert.deepEqual(await js(dimensions(globe)), reserved, "the placeholder preserves the globe dimensions");
    const projection = `document.querySelector('.overview-mini-globe-card [aria-label="Map projection"]')`;
    await js(`${projection}.querySelector("button:last-child").click()`);
    await until(`Boolean(${overviewMapStage}.querySelector(".world-map-2d canvas"))`);
    await js(`${projection}.querySelector("button:first-child").click()`);
    await until(`Boolean(${globe})`);
  });

  await test("compact and fullscreen maps draw at their displayed size", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 2560, height: 1440, deviceScaleFactor: 1, mobile: false });
    await page("#overview");
    await scrollToOverviewMap();
    const map = 'document.querySelector(".overview-mini-globe-card canvas")';
    await until(`Boolean(${map})`);
    await js(`${map}.scrollIntoView({block:"center"})`);
    const dimensions = `(() => {
      const canvas = ${map}, rect = canvas.getBoundingClientRect();
      return [canvas.width, canvas.height, Math.round(rect.width), Math.round(rect.height)];
    })()`;
    const checkSize = async () => {
      await until(`((d) => d[0] === d[2] && d[1] === d[3] && d[0] > 0)(${dimensions})`);
    };
    await checkSize();
    await js(`(() => {
      const canvas = ${map}, ctx = canvas.getContext("2d"), arc = ctx.arc, dash = ctx.setLineDash;
      ctx.arc = function(x, y, r, ...args) {
        if (${isBeacon}) Object.assign(window, { beaconRadius: r, beaconX: x, beaconY: y });
        return arc.call(this, x, y, r, ...args);
      };
      ctx.setLineDash = function(segments) {
        if (segments.length === 0 && this.lineCap === "round") window.routeWidth = this.lineWidth;
        return dash.call(this, segments);
      };
    })()`);
    await until("window.beaconRadius > 0 && window.routeWidth > 0");
    const symbols = () => js<{ beacon: number; route: number }>("({beacon:beaconRadius,route:routeWidth})");
    const compact = await symbols();
    await elementShot(".overview-mini-globe-card .world-map-globe-stage", "globe-compact");
    await js(`document.querySelector('.overview-mini-globe-card [aria-label="Toggle fullscreen map"]').click()`);
    await until('document.querySelector(".overview-mini-globe-card [data-map-fullscreen=true]") !== null');
    await checkSize();
    assert.ok(await js(`${map}.clientWidth > 1000`), "fullscreen expands the compact globe");
    assert.equal(await js(`document.activeElement === ${map}`), true, "fullscreen camera shortcuts work immediately");
    await until(`beaconRadius > ${compact.beacon * 1.8} && routeWidth > ${compact.route * 1.7}`);
    const full = await symbols();
    await elementShot(".overview-mini-globe-card .world-map-globe-stage", "globe-fullscreen");
    const rim = await js<{x: number; y: number}>(`(() => {
      const r = ${map}.getBoundingClientRect();
      return {x: r.left + beaconX + beaconRadius + 3, y: r.top + beaconY};
    })()`);
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", ...rim });
    await until('document.querySelector(".overview-mini-globe-card [role=tooltip]")?.textContent.includes("Origin")');
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: 0, y: 0 });
    await js(`document.querySelector('.overview-mini-globe-card [aria-label="Toggle fullscreen map"]').click()`);
    await checkSize();
    await until(`beaconRadius === ${compact.beacon}`);
    await call("Emulation.setDeviceMetricsOverride", { width: 320, height: 780, deviceScaleFactor: 1, mobile: true });
    await js(`${map}.scrollIntoView({block:"center"})`);
    await checkSize();
    await until(`beaconRadius < ${compact.beacon * 0.9}`);
    const phone = await symbols();
    console.log("Globe CSS pixels (beacon radius / route width):", { phone, compact, fullscreen: full });
    if (process.env.SCREENSHOT_DIR) {
      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
      try {
        await until('document.documentElement.dataset.mode === "dark"');
        await js(`${map}.scrollIntoView({block:"center",behavior:"instant"})`);
        const shot = await call("Page.captureScreenshot", { captureBeyondViewport: false });
        await writeFile(join(process.env.SCREENSHOT_DIR, "globe-phone.png"), Buffer.from(shot.data, "base64"));
      } finally {
        await call("Emulation.setEmulatedMedia", { features: [] });
      }
    }
  });

  await test("tablet header fits navigation, identity and session actions", async () => {
    fixture.device.source_ip = "2001:db8:abcd:1234:5678:90ab:cdef:1234";
    await call("Emulation.setTouchEmulationEnabled", { enabled: true, maxTouchPoints: 5 });
    try {
      await page("#observe/topology");
      await until('document.querySelector("#observe-traffic-tab")?.checkVisibility()');
      for (const width of [820, 1024, 1194, 1366]) {
        await call("Emulation.setDeviceMetricsOverride", { width, height: 820, deviceScaleFactor: 2, mobile: true });
        await call("Emulation.setTouchEmulationEnabled", { enabled: true, maxTouchPoints: 5 });
        const fields = { header: ".page-header", heading: ".page-heading", pages: "#page-navigation", views: "#observe-navigation",
          identity: "#device-identity", refresh: ".refresh-status", logout: "#logout" };
        type Box = { left: number; right: number; top: number; bottom: number; height: number };
        const { header, heading, pages, views, identity, refresh, logout } = await js<Record<keyof typeof fields, Box>>(`(async () => {
          await new Promise(requestAnimationFrame);
          return Object.fromEntries(Object.entries(${JSON.stringify(fields)}).map(([key, selector]) =>
            [key, document.querySelector(selector).getBoundingClientRect().toJSON()]));
        })()`);
        assert.ok(pages.right <= views.left && Math.abs(pages.top - views.top) < 1);
        assert.ok(refresh.left >= identity.right && logout.left >= refresh.right);
        assert.ok(header.height <= 66, `one row at ${width}px: ${JSON.stringify({header,heading,pages,views,identity,refresh,logout})}`);
        assert.ok(heading.right <= pages.left && views.right <= identity.left && identity.top < heading.bottom);
        assert.equal(await js('document.querySelector("#identity").textContent'), fixture.device.source_ip);
        assert.equal(await js('document.querySelector("#device-mac").textContent'), fixture.device.mac);
        if (width < 1024) {
          assert.ok(await js(`["#refresh", "#logout"].every(s => {
            const button = document.querySelector(s), r = button.getBoundingClientRect(), icon = button.querySelector("svg").getBoundingClientRect();
            return icon.width >= 12 && Math.abs((icon.left + icon.right - r.left - r.right) / 2) <= 1;
          })`), "both portrait session actions center visible icons");
          assert.equal(await js('document.querySelector("#logout-label").textContent'), "Log out");
        }
        assert.ok(await js(`[...document.querySelectorAll(".page-nav a, #observe-navigation a, #refresh, #logout")].every(el => {
          const r = el.getBoundingClientRect();
          return r.width >= 44 && r.height >= 44 && r.right <= innerWidth;
        })`), `touch navigation and session actions retain 44px targets at ${width}px`);
        console.log(`Tablet header at ${width}px: ${header.height}px`);
        await elementShot(".page-header", "header-tablet-" + width);
      }
    } finally {
      await call("Emulation.setTouchEmulationEnabled", { enabled: false });
    }
  });

  await test("page navigation keeps header controls in place and preserves native link behavior", async () => {
    fixture.device.source_ip = "2001:db8:abcd:1234:5678:90ab:cdef:1234";
    for (const width of [320, 390, 768, 1024, 1280, 1536, 2560]) {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 844, deviceScaleFactor: 1, mobile: width < 500 });
      await page("#explain");
      assert.equal(await js('document.querySelector("#page-navigation [role=tab], #page-navigation [role=tablist]")'), null, "page navigation has link semantics, not orphaned tabs");
      await js(`window.headerControls = [...document.querySelectorAll(".page-header, #page-title, .page-nav a, #device-identity, #refresh, #logout")];
        window.headerBounds = () => headerControls.map(el => {
          const { x, y, width, height } = el.getBoundingClientRect();
          return [x, y, width, height];
        });`);
      const headerBounds = await js("headerBounds()");
      if (width >= 1280) {
        const headerMetrics = await js<{ left: number; right: number; bodyRight: number; titleRight: number; navLeft: number; navRight: number; toolsLeft: number }>(`(() => {
          const h = document.querySelector(".page-header").getBoundingClientRect();
          const bodyRight = document.body.getBoundingClientRect().right;
          const title = document.querySelector(".page-title-row").getBoundingClientRect();
          const nav = document.querySelector("#page-navigation").getBoundingClientRect();
          const tools = document.querySelector(".page-tools").getBoundingClientRect();
          return { left: h.left, right: h.right, bodyRight, titleRight: title.right, navLeft: nav.left, navRight: nav.right, toolsLeft: tools.left };
        })()`);
        assert.ok(headerMetrics.left <= 24 && headerMetrics.bodyRight - headerMetrics.right <= 24, `full-bleed header has zero artificial side pillars at ${width}px (left=${headerMetrics.left}, right=${headerMetrics.right}, bodyRight=${headerMetrics.bodyRight})`);
        assert.ok(headerMetrics.navLeft >= headerMetrics.titleRight + 8 && headerMetrics.navRight <= headerMetrics.toolsLeft - 8, `centered desktop navigation sits cleanly between title and tools at ${width}px`);
      }
      for (const target of ["observe/topology", "overview", "explain"]) {
        await js(`document.querySelector('.page-nav a[href="#${target}"]').click()`);
        await until(`location.hash === "#${target}"`);
        if (target === "observe/topology") {
          await until('document.querySelector(".observe-flows-scroll")?.checkVisibility()');
          const subnavClickable = await js<boolean>(`(() => {
            const link = document.querySelector('#observe-navigation [aria-current="page"]');
            if (!link) return false;
            const rect = link.getBoundingClientRect(), x = rect.left + rect.width / 2, y = rect.top + rect.height / 2;
            const hit = document.elementFromPoint(x, y)?.closest("a");
            return hit === link && rect.height >= 28;
          })()`);
          assert.ok(subnavClickable, "the active Observe segmented view pill is visible and clickable");
          await until('[document.querySelector("#observe-page"), document.querySelector("#observe-live-workspace").parentElement].every(el => !el.getAnimations().some(animation => animation.playState === "running"))');
          const layout = await js<{ sameRow: boolean; aligned: boolean; gap: number; paneHeight: number; expectedHeight: number }>(`(() => {
            const rect = s => document.querySelector(s).getBoundingClientRect();
            const nav = rect("#page-navigation"), views = rect("#observe-navigation"), header = rect(".page-header");
            const workspace = rect("#observe-live-workspace"), pane = rect(".topology-split");
            const canvas = document.querySelector(".topology-canvas-wrap"), list = document.querySelector(".observe-flows-scroll");
            const stacked = canvas && document.querySelector(".topology-split").dataset.splitMode === "stack";
            const minimum = stacked ? parseFloat(getComputedStyle(canvas).minHeight) + list.getBoundingClientRect().top
              - canvas.getBoundingClientRect().bottom + parseFloat(getComputedStyle(list).minHeight) : 460;
            return {
              sameRow: nav.right <= views.left && Math.abs(nav.top - views.top) < 1,
              aligned: workspace.left === header.left && workspace.right === header.right,
              gap: workspace.top - header.bottom,
              paneHeight: pane.height, expectedHeight: Math.max(minimum, innerHeight - pane.top - 8),
            };
          })()`);
          assert.ok(layout.sameRow && layout.aligned, `navigation and workspace align at ${width}px`);
          assert.ok(layout.gap >= 0 && layout.gap <= 12, `filters follow the header at ${width}px`);
          assert.ok(Math.abs(layout.paneHeight - layout.expectedHeight) <= 1, `Live uses the remaining height at ${width}px`);
        } else {
          assert.equal(await js('document.querySelector("#observe-navigation").checkVisibility()'), false);
        }
        const edgeSelector =
          target === "overview" ? ".selectors-card" : target === "observe/topology" ? "#observe-live-workspace" : "#diagnostics";
        const edgeDelta = await js<number>(`(() => {
          const title = document.querySelector("#page-title").getBoundingClientRect();
          const content = document.querySelector(${JSON.stringify(edgeSelector)}).getBoundingClientRect();
          return Math.abs(title.left - content.left);
        })()`);
        assert.ok(edgeDelta <= 1, `#page-title left edge aligns with ${edgeSelector} on ${target} at ${width}px (delta=${edgeDelta.toFixed(2)}px)`);
        assert.ok(await js("headerControls.every(el => el.isConnected)"), "route changes reuse header controls");
        assert.deepEqual(await js("headerBounds()"), headerBounds, `header controls stay put on ${target} at ${width}px`);
      }
      assert.equal(await js('document.querySelector(".page-nav [aria-current=page]").textContent'), "Explain");
      assert.deepEqual(await js('[...document.querySelectorAll(".page-nav a")].map(link => link.tabIndex)'), [0, 0, 0]);
      for (const selector of ['.page-nav a[href="#overview"]']) {
        for (const modifiers of [2, 4]) {
          const before = await js('({ hash: location.hash, history: history.length })');
          // Observe application handling, then suppress browser tab creation only in the test.
          await js('window.modifiedPrevented = null; document.addEventListener("click", event => { window.modifiedPrevented = event.defaultPrevented; event.preventDefault(); }, { once: true })');
          const point = await js<{ x: number; y: number }>(`(() => { const link = document.querySelector(${JSON.stringify(selector)}); link.scrollIntoView({ block: 'center' }); const r = link.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`);
          await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "left", clickCount: 1, modifiers, ...point });
          await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", clickCount: 1, modifiers, ...point });
          assert.equal(await js('window.modifiedPrevented'), false, "Ctrl/Meta click retains the browser link action");
          assert.deepEqual(await js('({ hash: location.hash, history: history.length })'), before, `modified click keeps the current route at ${width}px`);
        }
      }
      await js('document.querySelector(".page-nav a").focus()');
      await key("Tab", 9);
      assert.equal(await js('document.activeElement.textContent'), "Observe");
      await key("Tab", 9);
      assert.equal(await js('document.activeElement.textContent'), "Explain");
      await js('document.querySelector(".page-nav a").focus()');
      await key("Enter", 13);
      await until('location.hash === "#overview"');
      assert.equal(await js('document.querySelector(".page-nav [aria-current=page]").textContent'), "Overview");
      assert.equal(await js('document.activeElement.id'), "page-title");
      for (const theme of ["light", "dark"]) {
        await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
        await readableText(".page-nav a");
      }
    }
  });

  await test("action notifications float, replace feedback and dismiss without moving content", async () => {
    await until('document.querySelector("#message") === null');
    const contentTop = await js('document.querySelector("#overview-page").getBoundingClientRect().top');
    await js('document.querySelector("#refresh").focus(); document.querySelector("#refresh").click()');
    await ready();
    assert.equal(await js('document.querySelector("#overview-page").getBoundingClientRect().top'), contentTop);
    assert.equal(await js('document.activeElement.id'), "refresh");
    assert.equal(await js('getComputedStyle(document.querySelector("#message").closest("[aria-live]")).position'), "fixed");
    assert.equal(await js(`${toastRoot}.getAttribute("role")`), "dialog");
    assert.equal(await js('document.querySelector("#message").closest("[aria-live]").getAttribute("aria-live")'), "polite");
    for (const [width, height, theme] of [[1280, 1000, "dark"], [390, 844, "light"]] as const) {
      await call("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: width < 500 });
      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
      await js('document.querySelector("#refresh").click()');
      await ready();
      assert.equal(await js('document.querySelectorAll("#message").length'), 1);
      await delay(600);
      const toast = await js<{ left: number; top: number; right: number; bottom: number }>(`${toastRoot}.getBoundingClientRect().toJSON()`);
      assert.deepEqual(await iconsCentered(".toast-message"), []);
      assert.equal(await js(`(() => { const middle = rect => (rect.top + rect.bottom) / 2, text = document.querySelector(".toast-message").getBoundingClientRect(), close = ${toastRoot}.querySelector("[aria-label=Close]").getBoundingClientRect(); return Math.abs(middle(text) - middle(close)) < 1; })()`), true, "the close button is centered on the message");
      assert.equal(await js(`(() => { const text = document.querySelector(".toast-message").lastElementChild.getBoundingClientRect(), close = ${toastRoot}.querySelector("[aria-label=Close]").getBoundingClientRect(); return text.right <= close.left || text.top >= close.bottom; })()`), true, `the message keeps clear of the close button at ${width}px`);
      assert.equal(toast.left >= 0 && toast.right <= width && toast.top >= 0 && toast.bottom <= height, true, `notification fits at ${width}px: ${JSON.stringify(toast)}`);
      if (process.env.SCREENSHOT_DIR) {
        const image = await call("Page.captureScreenshot", { captureBeyondViewport: true });
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-web-notification-${width}.png`), Buffer.from(image.data, "base64"));
      }
    }
    // F6 moves focus to the notification region; Tab reaches the notification and its close button.
    await key("F6", 117);
    assert.equal(await js('document.activeElement.contains(document.querySelector("#message"))'), true);
    await key("Tab", 9);
    await key("Tab", 9);
    assert.equal(await js('document.activeElement.getAttribute("aria-label")'), "Close");
    await js('document.activeElement.click()');
    await until('document.querySelector("#message") === null');
    assert.equal(await js('document.activeElement.id'), "refresh");

    fixture.mode = "admin_key";
    await page();
    await js('document.querySelector("#api-key").value = "wrong"; document.querySelector("#login-form").requestSubmit()');
    await ready();
    assert.equal(await js(`${toastRoot}.getAttribute("role")`), "alertdialog");
    assert.equal(await js(`${toastRoot}.querySelectorAll("svg").length`), 2, "the error notification has a status icon and a close icon");
    assert.equal(await js('document.querySelector("#message").getAttribute("data-tone")'), "error");
    if (process.env.SCREENSHOT_DIR) {
      await delay(250);
      const image = await call("Page.captureScreenshot", { captureBeyondViewport: false });
      await writeFile(join(process.env.SCREENSHOT_DIR, "dae-web-error-notice.png"), Buffer.from(image.data, "base64"));
    }
    assert.match(await js('document.querySelector("#message").textContent'), /Incorrect API key/);
    await key("F6", 117);
    await key("Tab", 9);
    await key("Tab", 9);
    await js('document.activeElement.click()');
    await until('document.querySelector("#message") === null');
    assert.equal(await js('document.activeElement.id'), "api-key");
  });

  await test("action notifications expire only on success", async () => {
    for (const tone of ["success", "error"] as const) {
      fixture.mode = tone === "success" ? "admin" : "admin_key";
      // Virtual time belongs to a disposable target; other cases keep the real browser clock.
      await withTab(async tab => {
        await tab.call("Page.bringToFront");
        await tab.call("Emulation.setVirtualTimePolicy", { policy: "pause" });
        await tab.js(tone === "success" ? 'document.querySelector("#refresh").click()' : 'document.querySelector("#api-key").value = "wrong"; document.querySelector("#login-form").requestSubmit()');
        await until(`document.querySelector("#message")?.dataset.tone === "${tone}" && document.hasFocus()`, tab.js);
        await tab.js(`
          window.samples = [];
          for (const ms of [4000, 5500]) setTimeout(() => {
            const message = document.querySelector("#message");
            samples.push(message && !message.closest("[data-ending-style]") ? message.dataset.tone : null);
          }, ms);
        `);
        await tab.call("Emulation.setVirtualTimePolicy", { policy: "pauseIfNetworkFetchesPending", budget: 6000 });
        await until("window.samples.length === 2", tab.js);
        assert.deepEqual(await tab.js("window.samples"), [tone, tone === "success" ? null : tone]);
        if (tone === "success") await until('!document.querySelector("#message")', tab.js);
      });
    }
  });

  await pollTest("small screens show live status before settings across navigation and resizing", async poll => {
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await page();
    await until('document.querySelector("#device-traffic .recharts-surface") !== null');
    assert.equal(await js('document.querySelector("#status-toggle")'), null);
    assert.equal(await js('document.querySelector("#traffic-content").checkVisibility()'), true);
    assert.equal(await js('document.querySelector("#status-view").getBoundingClientRect().bottom <= document.querySelector(".dashboard-main").getBoundingClientRect().top'), true);
    assert.equal(await js('document.querySelector("#traffic-title").getBoundingClientRect().top < innerHeight'), true);
    assert.equal(await js('document.querySelector("#diagnostics").checkVisibility()'), false);
    if (process.env.SCREENSHOT_DIR) {
      const image = await call("Page.captureScreenshot", { captureBeyondViewport: true });
      await writeFile(join(process.env.SCREENSHOT_DIR, "dae-web-overview-mobile-default.png"), Buffer.from(image.data, "base64"));
    }
    fixture.stats.upload_bytes = 65536;
    await poll();
    await until('document.querySelector("#device-traffic").textContent.includes("64 KiB")');
    await visit("explain");
    assert.equal(await js('document.querySelector(".traffic-chart")'), null);
    await visit("overview");
    assert.equal(await js('document.activeElement.id'), "page-title");
    await until('document.querySelector("#device-traffic .recharts-surface") !== null');
    await js('document.querySelector("#refresh").click()');
    await ready();
    assert.equal(await js('document.querySelector("#traffic-content").checkVisibility()'), true);
    await page();
    await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
    await until('document.querySelector("#status-view").getBoundingClientRect().left > document.querySelector(".dashboard-main").getBoundingClientRect().right && document.querySelectorAll(".traffic-chart").length === 1');
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await until('document.querySelectorAll(".traffic-chart").length === 1 && document.querySelector("#device-traffic .recharts-surface") !== null');
  });

  await test("Recharts distinguishes empty, single and zero samples and recovers after access loss", async () => {
    fixture.stats.history = {};
    await js('document.querySelector("#refresh").click()');
    await ready();
    await until('document.querySelector("#device-traffic .traffic-empty") !== null');
    assert.match(await js('document.querySelector("#device-traffic .traffic-metrics").textContent'), /Upload rate—Download rate—/);
    fixture.stats.history = { upload_bytes_per_second: [0], download_bytes_per_second: [0] };
    await js('document.querySelector("#refresh").click()');
    await ready();
    await until('document.querySelectorAll("#device-traffic .recharts-line-dot").length === 2');
    assert.match(await js('document.querySelector("#device-traffic .traffic-metrics").textContent'), /Upload rate0 B\/sDownload rate0 B\/s/);
    fixture.stats.history = { upload_bytes_per_second: [0, 9999], download_bytes_per_second: [0, 9999], incomplete_samples: [false, true] };
    await js('document.querySelector("#refresh").click()');
    await ready();
    await until('document.querySelector("#device-traffic .traffic-metrics").textContent.includes("Upload rate—Download rate—") && document.querySelectorAll("#device-traffic .recharts-line-dot").length === 2');
    fixture.nextDeviceRead = { status: 403, started: deferred() };
    await js('document.querySelector("#refresh").click()');
    await ready();
    await until('document.querySelector("#device-traffic").textContent.includes("Device unavailable") && !document.querySelector("#device-traffic .recharts-surface")');
    fixture.stats.history = { upload_bytes_per_second: [1024], download_bytes_per_second: [2048] };
    await js('document.querySelector("#refresh").click()');
    await ready();
    await until('document.querySelectorAll("#device-traffic .recharts-line-dot").length === 2');
    assert.match(await js('document.querySelector("#device-traffic .traffic-metrics").textContent'), /2 KiB\/s/);
  });

  await pollTest("LAN device statistics remain live after administrator logout", async poll => {
    await call("Emulation.setDeviceMetricsOverride", { width: 960, height: 1000, deviceScaleFactor: 1, mobile: false });
    fixture.mode = "lan";
    await page();
    assert.equal(await js('document.querySelector("#access-title").textContent'), "LAN Access");
    assert.equal(await js('document.querySelector("#global-tab").getAttribute("aria-disabled") === "true"'), false);
    assert.match(await js('document.querySelector("#device-traffic").textContent'), /2 KiB/);
    fixture.stats.upload_bytes = 4096;
    await poll();
    await until('document.querySelector("#device-traffic").textContent.includes("4 KiB")');
    await js('document.querySelector("#api-key").value = "test-key"; document.querySelector("#login-form").requestSubmit()');
    await ready();
    assert.equal(await js('document.querySelector("#global-tab").getAttribute("aria-disabled") === "true"'), false);
    assert.match(await js('document.querySelector("#daemon-version").textContent'), /test-daemon/);
    await js('document.querySelector("#global-tab").click()');
    await until('document.querySelector("#global-traffic .recharts-surface") !== null');
    await js('document.querySelector("#logout").click()');
    await ready();
    assert.equal(await js('document.querySelector("#access-title").textContent'), "LAN Access");
    assert.equal(await js('document.querySelector("#global-tab").getAttribute("aria-disabled") === "true"'), false);
    await js('document.querySelector("#device-tab").click()');
    assert.match(await js('document.querySelector("#device-traffic").textContent'), /4 KiB/);
    assert.equal(await js('document.querySelector("#device-tab").getAttribute("aria-selected")'), "true");
  });

  for (const readKey of ["nextContextRead", "nextDeviceRead"] as const) {
    await test(`device access logout clears protected data and discards late ${readKey}`, async () => {
      fixture.mode = "admin_key";
      await page();
      await js('document.querySelector("#api-key").value = "test-key"; document.querySelector("#login-form").requestSubmit()');
      await ready();
      await until('document.querySelector("#device-traffic .recharts-surface") !== null');
      assert.equal(await js('document.querySelector("#device-mac").textContent'), fixture.device.mac);
      const read = { started: deferred(), release: deferred() };
      fixture[readKey] = read;
      await read.started.promise;
      try {
        await js('document.querySelector("#logout").click()');
        await ready();
        assert.equal(await js('document.querySelector("#device-mac").textContent'), "Unavailable");
        read.release.resolve();
        await delay(200);
        assert.equal(await js('document.querySelector("#access-title").textContent'), "Guest");
        assert.equal(await js('document.querySelector("#identity").textContent'), "Unavailable");
        assert.equal(await js('document.querySelector("#device-mac").textContent'), "Unavailable");
        assert.equal(await js('document.querySelector("#device-traffic .traffic-metrics")'), null);
        assert.equal(await js('document.querySelector("#device-traffic .recharts-surface")'), null);
        assert.equal(await js('document.querySelectorAll("#sets .client-toggle").length'), 0);
      } finally { read.release.resolve(); }
    });
  }

  await pollTest("device access background 401 and 403 clear protected data and allow recovery", async poll => {
    for (const code of [401, 403]) {
      await until('document.querySelector("#device-traffic .recharts-surface") !== null');
      fixture.nextDeviceRead = { started: deferred(), status: code };
      await poll();
      assert.equal(fixture.nextDeviceRead, null, "poll consumed the queued device response");
      await until('document.querySelector("#device-mac").textContent === "Unavailable"');
      assert.equal(await js('document.querySelector("#device-traffic .traffic-metrics")'), null);
      assert.equal(await js('document.querySelector("#device-traffic .recharts-surface")'), null);
      assert.equal(await js('document.querySelectorAll("#sets .client-toggle").length'), 0);
      await poll();
      await until(`document.querySelector("#device-mac").textContent === ${JSON.stringify(fixture.device.mac)}`);
    }
  });

  await test("tablet Overview fits the shared time range and node actions on their own rows", async () => {
    fixture.selectors = fixture.selectors.slice(0, 1);
    fixture.certificate = {name: "Test CA", fingerprint: "test-ca", mitm_test_generation: "tablet"};
    try {
      for (const width of [834, 1044, 1194]) {
        await call("Emulation.setDeviceMetricsOverride", {width, height: 820, deviceScaleFactor: 2, mobile: true});
        await call("Emulation.setTouchEmulationEnabled", {enabled: true, maxTouchPoints: 5});
        await page();
        await until('document.querySelector("#selectors .test-all")?.checkVisibility() && !!document.querySelector("#device-traffic .traffic-metrics")');
        const boxes = await js<Record<string,{x:number; y:number; width:number; height:number}>>(`Object.fromEntries(["#device-tab", "#status-window-1m", ".selector-monitoring", ".test-all", ".traffic-metrics dt", ".selectors-card"].map(s => [s, document.querySelector(s).getBoundingClientRect().toJSON()]))`);
        assert.ok(Math.abs(boxes["#device-tab"]!.y - boxes["#status-window-1m"]!.y) <= 4, `time and scope share one row at ${width}px`);
        const monitoring = boxes[".selector-monitoring"]!, action = boxes[".test-all"]!;
        assert.ok(monitoring.y >= action.y - 1 && monitoring.y + monitoring.height <= action.y + action.height + 1 && action.height >= 44);
        assert.ok(boxes[".traffic-metrics dt"]!.height <= 28, "the connection label fits without breaking a word");
        assert.ok(boxes[".selectors-card"]!.height <= 230, "a single outbound has no extra frame or action row");
        for (const section of [".certificate-disclosure", "#device-status .outbounds-section", "#device-status .connection-details"]) {
          const button = section + " > .disclosure-trigger";
          assert.equal(await js(`document.querySelector(${JSON.stringify(button)}).ariaExpanded`), "false");
          await tap(button);
          await until(`document.querySelector(${JSON.stringify(button)}).ariaExpanded === "true"`);
        }
      }
    } finally {
      await call("Emulation.setTouchEmulationEnabled", {enabled: false});
    }
  });

  await test("Overview history controls span traffic panels and only change windowed data", async () => {
    await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
    try {
      await page("#overview?scope=global");
      await until('Boolean(document.querySelector("#overview-mini-flows-title") && document.querySelector(".overview-top-card [data-breakdown-key]"))');
      const history = '#overview-traffic-controls [aria-label="Traffic history window"]';
      const rect = (selector: string) => `document.querySelector('${selector}').getBoundingClientRect()`;
      for (const width of [2560, 1280, 390, 320]) {
        await call("Emulation.setDeviceMetricsOverride", { width, height: 850, deviceScaleFactor: 1, mobile: width < 500 });
        assert.ok(await js(`${rect(history)}.bottom <= ${rect("#status-view")}.top`), "history sits above Status");
        assert.ok(await js(`${rect(history)}.bottom <= ${rect("#overview-insights")}.top`), "history sits above Insights");
        if (width >= 1024) {
          assert.ok(await js(`${rect("#overview-traffic-controls")}.left > ${rect(".dashboard-main")}.right`), "configuration stays outside the shared strip");
          assert.ok(await js(`Math.abs(${rect("#overview-traffic-controls")}.top - ${rect(".dashboard-main")}.top) < 1`));
        }
        if (width === 2560) {
          assert.ok(await js(`Math.abs(${rect("#overview-insights")}.right - ${rect("#overview-traffic-controls")}.right) < 1
            && Math.abs(${rect("#overview-insights")}.top - ${rect("#status-view")}.top) < 1`));
          assert.ok(await js(`${rect("#overview-traffic-controls")}.height < 45`), "shared filters use one compact desktop row");
        } else if (width < 500) {
          assert.ok(await js(`${rect("#status-window-1h")}.height >= 44 && ${rect("#status-window-1h")}.width >= 44`));
        }
        assert.ok(await js("document.documentElement.scrollWidth <= document.documentElement.clientWidth"));
        if (process.env.SCREENSHOT_DIR && (width === 2560 || width === 390)) {
          await js('Promise.all(document.querySelector("#overview-traffic-controls").getAnimations({subtree: true}).map(animation => animation.finished))');
          const shot = await call("Page.captureScreenshot", { captureBeyondViewport: false });
          await writeFile(join(process.env.SCREENSHOT_DIR, `overview-history-${width}.png`), Buffer.from(shot.data, "base64"));
        }
      }
      const before = observeMock.requests.length;
      await js('document.querySelector("#status-window-1h").click()');
      await until('document.querySelector("#global-traffic .chart-caption")?.textContent.includes("1h") && document.querySelector(".overview-mini-globe-card a")?.hash.includes("w=1h") && document.querySelector(".overview-top-card a")?.hash.includes("w=1h")');
      assert.ok(seriesRequests.some(r => r.path === "/api/traffic/series" && r.window === "1h"));
      const requests = observeMock.requests.slice(before);
      assert.ok(requests.some(r => r.path === "/api/moon/stats" && (r.body as {window?: string}).window === "1h"));
      assert.ok(!requests.some(r => r.path === "/api/moon/flows/query"), "a history change keeps the current live feed");
      assert.ok(await js('document.querySelector(".overview-mini-flows-card a").hash.includes("w=1h")'), "drill-down carries the chosen window");
      await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 850, deviceScaleFactor: 1, mobile: false });
      for (const mode of ["lan", "admin_key"] as const) {
        await page("#overview", () => { fixture.mode = mode; observeMock.requests.length = 0; });
        assert.equal(await js('document.querySelector("#overview-insights").childElementCount'), 0);
        if (mode === "lan") {
          await js('document.querySelector("#status-window-15m").click()');
          await until('document.querySelector("#device-traffic .chart-caption")?.textContent.includes("15m")');
          assert.equal(await js(`document.querySelector('${history}').getAttribute("aria-description")`), "Sets the transfer history.");
        } else {
          assert.equal(await js('document.querySelector("#overview-traffic-controls").checkVisibility()'), false);
        }
        assert.equal(observeMock.requests.length, 0);
      }
    } finally {
      await call("Emulation.setEmulatedMedia", { features: [] });
    }
  });

  await test("traffic scopes switch by keyboard and device identity appears beside access", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 960, height: 1000, deviceScaleFactor: 1, mobile: false });
    await until('document.querySelector("#device-tab") !== null');
    assert.equal(await js('document.querySelector(".device-identity #identity").textContent'), fixture.device.source_ip);
    assert.equal(await js('document.querySelector("#device-mac").checkVisibility()'), true);
    assert.equal(await js('document.querySelector(".page-title-row #access-title").textContent'), "Administrator");
    assert.equal(await js('document.querySelector("#refresh").textContent'), "Refresh");
    assert.match(await js('document.querySelector("#device-mac").textContent'), /02:00:00:00:00:08/);
    assert.equal(await js('document.querySelectorAll("#status-view h2").length'), 1);
    assert.equal(await js('document.querySelector("#status-view").textContent.includes("test-daemon")'), false);
    await js('document.querySelector("#device-tab").focus()');
    await key("ArrowRight", 39);
    await until('document.querySelector("#global-traffic .recharts-surface") !== null');
    assert.equal(await js('document.activeElement.id'), "global-tab");
    assert.equal(await js('document.querySelector("#device-traffic .recharts-surface")'), null);
    assert.match(await js('document.querySelector("#global-traffic .traffic-metrics").textContent'), /Active connections20/);
    fixture.stats.upload_bytes = 65536;
    await until('document.querySelector("#global-traffic").textContent.includes("64 KiB")');
    assert.equal(await js('document.activeElement.id'), "global-tab");
    await key("Home", 36);
    await until('document.querySelector("#device-traffic .recharts-surface") !== null');
    assert.match(await js('document.querySelector("#device-traffic").textContent'), /64 KiB/);
    assert.equal(await js('document.querySelectorAll(".traffic-chart").length'), 1);
  });

  await test("late device and global reads cannot undo a refresh or logout", async () => {
    const device = { started: deferred(), release: deferred() };
    const global = { started: deferred(), release: deferred() };
    fixture.nextDeviceRead = device;
    fixture.nextGlobalRead = global;
    await Promise.all([device.started.promise, global.started.promise]);
    fixture.device.sets[0].joined = true;
    fixture.stats.upload_bytes = 16384;
    await js('document.querySelector("#refresh").click()');
    await ready();
    device.release.resolve();
    global.release.resolve();
    await delay(200);
    assert.equal(await js('document.querySelector(".set-state").textContent'), "On");
    assert.equal(await js('document.querySelector(".client-toggle [role=switch]").getAttribute("aria-checked") === "true"'), true);
    assert.match(await js('document.querySelector("#device-traffic").textContent'), /16 KiB/);
    fixture.mode = "admin_key";
    await js('document.querySelector("#refresh").click()');
    await ready();
    assert.equal(await js('document.querySelector("#global-traffic .recharts-surface")'), null);
    assert.equal(await js('document.querySelector("#daemon-version").textContent'), "");
  });

  await test("Overview aggregates outbound nodes and device settings while Explain is a focused top-level page", async () => {
    await until('document.querySelectorAll(".traffic-chart").length === 1');
    assert.deepEqual(await js('[...document.querySelectorAll(".page-nav a")].map(link => link.textContent)'), ["Overview", "Observe", "Explain"]);
    assert.equal(await js('document.querySelector("#page-title").textContent'), "Network Panel");
    assert.equal(await js('document.querySelector("#selectors").checkVisibility()'), true);
    assert.equal(await js('document.querySelector("#device-setting-title").textContent'), "Device Settings");
    assert.equal(await js('document.querySelector("#overview-traffic-controls #device-tab") !== null'), true, "scope controls are shared across traffic views");
    assert.match(await js('document.querySelector("#device-traffic .traffic-metrics").textContent'), /Active connections2/);
    await js('document.querySelector("#global-tab").click()');
    await until('document.querySelector("#global-traffic .recharts-surface") !== null');
    assert.match(await js('document.querySelector("#global-traffic .traffic-metrics").textContent'), /Active connections20/);
    assert.equal(await js('(() => { const settings = document.querySelector(".dashboard-main").getBoundingClientRect(), controls = document.querySelector("#overview-traffic-controls").getBoundingClientRect(); return settings.right < controls.left && Math.abs(settings.top - controls.top) < 1; })()'), true);
    await visit("explain");
    await until('document.querySelector("#diagnostic-form").checkVisibility()');
    assert.equal(await js('location.hash'), "#explain");
    assert.equal(await js('document.querySelectorAll(".traffic-chart").length'), 0);
    await visit("overview");
    await until('document.querySelectorAll(".traffic-chart").length === 1');
    fixture.mode = "admin_key";
    await js('document.querySelector("#refresh").click()');
    await ready();
    assert.equal(await js('document.querySelectorAll(".traffic-chart").length'), 0);
    assert.equal(await js('document.querySelector("#global-status").checkVisibility()'), false);
    assert.equal(await js('document.querySelector("#selectors-locked").checkVisibility()'), false);
    assert.equal(await js('document.querySelector("#api-key").checkVisibility()'), true);
    assert.equal(await js('document.querySelector("#device-identity").checkVisibility()'), false);
    await elementShot(".page-header", "dae-web-guest-login");
  });

  await test("Overview outbound selectors probe, save choices, and clear after access loss", async () => {
    await openPicker("overview");
    await delay(250);
    assert.equal(await js('(() => { const menu = document.querySelector(".node-popover").getBoundingClientRect(); return [0.25, 0.5, 0.9].every(y => document.elementFromPoint(menu.left + menu.width / 2, menu.top + menu.height * y)?.closest(".node-popover") !== null); })()'), true, "the node menu paints above the following cards");
    assert.equal(await js('document.querySelector(".node-popover .test-node").checkVisibility()'), true);
    assert.equal(await js('document.querySelector("#selectors .test-selected").checkVisibility()'), true);
    await js('document.querySelector(".node-popover .test-node").focus(); document.querySelector(".node-popover .test-node").click()');
    await ready();
    assert.deepEqual(lastRequest(), { method: "POST", path: "/api/probes", body: { outbound: "On demand", node_id: "node-0" } });
    assert.equal(fixture.requests.some(entry => entry.path.startsWith("/api/selectors/")), false, "testing a node does not change the saved choice");
    assert.equal(await js('document.querySelector("#popup-layer .node-popover") !== null'), true);
    assert.equal(await js('document.activeElement.matches(".select-node")'), true);
    assert.equal(await js('document.querySelector(".node-popover .test-node").disabled'), true, "a running test cannot be queued again");
    await js('document.querySelectorAll(".select-node")[1].click()');
    await ready();
    assert.equal(await js('document.querySelector("#selectors .selected-name").textContent'), "Tokyo");
    await openPicker("overview");
    await js('document.querySelectorAll(".select-node")[2].click()');
    await ready();
    assert.equal(await js('document.querySelector("#selectors .selected-name").textContent'), "Singapore");
    assert.deepEqual(fixture.requests.filter(entry => entry.path.startsWith("/api/selectors/")).map(entry => entry.body.node_id), ["node-1", "node-2"]);
    fixture.mode = "denied";
    await js('document.querySelector("#refresh").click()');
    await ready();
    assert.equal(await js('document.querySelectorAll(".selector-row").length'), 0);
    assert.equal(await js('document.querySelector("#access-required").textContent'), "Access denied");
  });

  await test("Guest certificate denials clear stale state without a refresh failure", async () => {
    fixture.certificate = { name: "Test CA", fingerprint: "test-ca", mitm_test_generation: "one", mitm_test_origins: mitmOrigins };
    for (const mode of ["admin_key", "denied"] as const) {
      fixture.mode = "admin";
      await page();
      assert.equal(await js('document.querySelector("#certificate-panel").hidden'), false);
      fixture.mode = mode;
      await js('document.querySelector("#refresh").click()');
      await ready();
      assert.equal(await js('document.querySelector("#access-title").textContent'), "Guest");
      assert.equal(await js('document.querySelector("#certificate-panel").hidden'), true);
      assert.equal(await js('document.querySelector("#certificate-fingerprint").textContent'), "");
      assert.equal(await js('document.querySelector("#test-certificate").disabled'), true);
      // Losing access is reported once; refreshing as a Guest is a normal state.
      await js('document.querySelector("#refresh").click()');
      await ready();
      assert.equal(await js('document.querySelector("#message").dataset.tone'), "success");
      assert.notEqual(await js('document.querySelector("#updated").textContent'), "Refresh incomplete");
    }
  });

  await test("manual certificate testing joins a blocked automatic challenge", async () => {
    fixture.certificate = { name: "Browser CA", fingerprint: "browser-ca", mitm_test_generation: "one", mitm_test_origins: mitmOrigins };
    fixture.device.mitm = { enabled: true, override: null, default: true, ca_fingerprint: "browser-ca" };
    await js(`
      window.certificateTestRequests = 0;
      const originalFetch = window.fetch;
      window.fetch = async (url, options) => {
        if (new URL(String(url), location.origin).pathname === "/api/certificate/tests") {
          certificateTestRequests++;
          if (certificateTestRequests === 1) await new Promise(resolve => { window.releaseCertificateTest = resolve; });
        }
        return originalFetch(url, options);
      };
    `);
    try {
      await js('document.querySelector("#refresh").click()');
      await ready();
      await until('typeof releaseCertificateTest === "function"');
      await js('document.querySelector("#test-certificate").click()');
      assert.equal(await js('document.querySelector("#controls").disabled'), true);
      assert.equal(await js('certificateTestRequests'), 1, "manual testing reuses the pending CA challenge");
      await js('releaseCertificateTest()');
      await ready();
      assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "Transparent MITM verified");
      assert.equal(fixture.requests.filter(request => request.path === "/api/certificate/tests").length, 1);
      assert.equal(fixture.requests.filter(request => request.path === "/api/device/mitm-tests").length, 1);
    } finally { await js('window.releaseCertificateTest?.()'); }
  });

  await test("login retires an automatic denial even when the access mode stays the same", async () => {
    fixture.certificate = { name: "Browser CA", fingerprint: "browser-ca", mitm_test_generation: "one", mitm_test_origins: mitmOrigins };
    fixture.device.mitm = { enabled: true, override: null, default: true, ca_fingerprint: "browser-ca" };
    await js(`
      window.certificateTestRequests = 0;
      const originalFetch = window.fetch;
      window.fetch = async (url, options) => {
        const path = new URL(String(url), location.origin).pathname;
        if (path === "/api/certificate/tests" && ++certificateTestRequests === 1) {
          return new Promise(resolve => {
            window.releaseCertificateTest = () => resolve(new Response(JSON.stringify({ error: "Previous access denied" }), {
              status: 403, headers: { "Content-Type": "application/json" },
            }));
          });
        }
        if (path === "/api/session" && options.method === "PUT") releaseCertificateTest();
        return originalFetch(url, options);
      };
    `);
    try {
      await js('document.querySelector("#refresh").click()');
      await ready();
      await until('typeof releaseCertificateTest === "function"');
      assert.equal(await js('document.querySelector("#access-title").textContent'), "Administrator");
      await js('document.querySelector("#api-key").value = "test-key"; document.querySelector("#login-form").requestSubmit()');
      await ready();
      await until('document.querySelector("#certificate-mitm-result").textContent === "Transparent MITM verified"');
      assert.equal(await js('certificateTestRequests'), 2, "a new session does not reuse the previous session's task");
      assert.equal(await js('document.querySelector("#access-title").textContent'), "Administrator");
      assert.equal(await js('document.querySelector("#test-certificate").disabled'), false);
    } finally { await js('window.releaseCertificateTest?.()'); }
  });

  await test("certificate verification recovers after login with the same CA", async () => {
    fixture.mode = "admin_key";
    fixture.certificate = { name: "Browser CA", fingerprint: "browser-ca", mitm_test_generation: "one", mitm_test_origins: mitmOrigins };
    fixture.device.mitm = { enabled: true, override: null, default: true, ca_fingerprint: "browser-ca" };
    // Keep the expired session's background polls from clearing the CA before login.
    const { identifier } = await call("Page.addScriptToEvaluateOnNewDocument", { source: "Object.defineProperty(document, 'hidden', { value: true });" });
    try {
      await page();
      await js('document.querySelector("#api-key").value = "test-key"; document.querySelector("#login-form").requestSubmit()');
      await ready();
      await until('document.querySelector("#certificate-mitm-result").textContent === "Transparent MITM verified"');
      const generation = caGeneration;
      fixture.sessionExpired = true;
      await js('document.querySelector("#test-certificate").click()');
      await ready();
      assert.equal(caGeneration, generation, "an expired session cannot create a CA challenge");
      assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "Verification unavailable");
      assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "Verification unavailable");
      assert.equal(await js('document.querySelector("#certificate-panel").hidden'), false);
      assert.equal(await js('document.querySelector("#certificate-fingerprint").textContent'), "browser-ca");
      await js('document.querySelector("#api-key").value = "test-key"; document.querySelector("#login-form").requestSubmit()');
      await ready();
      assert.equal(await js('document.querySelector("#access-title").textContent'), "Administrator");
      assert.equal(await js('document.querySelector("#certificate-fingerprint").textContent'), "browser-ca");
      assert.equal(await js('document.querySelector("#test-certificate").disabled'), false, "login restores retry without replacing the CA");
      assert.equal(caGeneration, generation, "unchanged metadata does not repeat the automatic test");
      await js('document.querySelector("#test-certificate").click()');
      await ready();
      assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "CA trusted by this browser");
      assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "Transparent MITM verified");
    } finally {
      await call("Page.removeScriptToEvaluateOnNewDocument", { identifier });
    }
  });

  await pollTest("proxy denials make device and browser verification unavailable, never trusted", async poll => {
    fixture.proxied = true;
    fixture.mode = "admin_key";
    fixture.certificate = { name: "Test CA", fingerprint: "browser-ca", mitm_test_generation: "one", mitm_test_origins: mitmOrigins };
    await page();
    await js('document.querySelector("#api-key").value = "test-key"; document.querySelector("#login-form").requestSubmit()');
    await ready();
    assert.equal(await js('document.querySelector("#access-title").textContent'), "Administrator");
    assert.equal(await js('document.querySelector("#identity").innerText'), "Unavailable");
    assert.equal(await js('document.querySelector("#device-identity").title'), "Direct API connection required");
    assert.equal(await js('document.querySelector("#certificate-panel").hidden'), false);
    assert.equal(await js('document.querySelector("#test-certificate").hidden'), false);
    await js(`
      window.certificateTestRequests = 0;
      const originalFetch = window.fetch;
      window.fetch = (url, options) => {
        if (new URL(String(url), location.origin).pathname === "/api/certificate/tests") certificateTestRequests++;
        return originalFetch(url, options);
      };
    `);
    const generation = caGeneration;
    await js('document.querySelector("#test-certificate").click()');
    await ready();
    assert.equal(caGeneration, generation, "proxy cannot start a certificate challenge");
    assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "Verification unavailable");
    assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "Verification unavailable");
    assert.equal(await js('document.querySelector("#test-certificate").disabled'), true);
    assert.equal(await js('document.querySelector("#certificate-http-setup").hidden'), true);
    assert.equal(await js('document.querySelector("#message").dataset.tone'), "warning");
    assert.match(await js('document.querySelector("#certificate-test-info").textContent'), /Proxy TLS trust is not browser trust/);
    await js('document.querySelector("#api-key").value = "test-key"; document.querySelector("#login-form").requestSubmit()');
    await ready();
    await js('document.querySelector("#refresh").click()');
    await ready();
    await poll();
    assert.equal(await js('document.querySelector("#certificate-fingerprint").textContent'), "browser-ca");
    assert.equal(await js('document.querySelector("#test-certificate").disabled'), true, "login and metadata polls do not undo a capability denial");
    assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "Verification unavailable");
    assert.equal(await js('certificateTestRequests'), 1, "proxy verification is not retried automatically");
  });

  await test("certificate UI requires both browser proof and interception observation", async () => {
    fixture.certificate = { name: "Test CA", fingerprint: "test-ca", mitm_test_generation: "one", mitm_test_origins: mitmOrigins };
    fixture.device.mitm = { enabled: true, override: null, default: true, ca_fingerprint: "test-ca" };
    await js('document.querySelector("#refresh").click()');
    await ready();
    // Enabled modules start a CA test on their own; let it finish before replacing fetch.
    await until('!["pending", undefined].includes(document.querySelector("#certificate-trust-result").dataset.tone) && document.querySelector("#certificate-mitm-result").dataset.tone !== "pending"');
    // One download action lists each format; the profile opens normally for Safari to install it.
    await js('document.querySelector("#certificate-download").click()');
    await until('document.querySelector(".certificate-downloads")?.checkVisibility()');
    assert.deepEqual(await js('[...document.querySelectorAll(".certificate-downloads a")].map(link => [link.getAttribute("href"), link.hasAttribute("download"), link.referrerPolicy])'), [[`${origin}/api/certificate/ca.mobileconfig`, false, "origin"], [`${origin}/api/certificate/ca.cer`, true, ""], [`${origin}/api/certificate/ca.pem`, true, ""]]);
    await elementShot(".device-settings", "dae-web-certificate-downloads");
    await key("Escape", 27);
    await until('!document.querySelector(".certificate-downloads")?.checkVisibility()');
    await js(`
      window.testMode = "mitm";
      const originalFetch = window.fetch;
      window.fetch = async (url, options) => {
        const address = String(url);
        const pathname = new URL(address, location.origin).pathname;
        const reply = data => new Response(JSON.stringify(data), { headers: { "Content-Type": "application/json" } });
        if (pathname === "/api/certificate/tests") return reply({ id: "ca-challenge", ca_fingerprint: "test-ca" });
        if (pathname === "/api/device/mitm-tests") {
          if (testMode === "unavailable") return new Response(JSON.stringify({ error: "Certificate testing unavailable" }), { status: 503 });
          if (testMode === "proxy-create") return new Response(JSON.stringify({ error: "Direct connection required" }), { status: 403 });
          return reply({ id: "challenge", ca_fingerprint: "test-ca", mitm_enabled: testMode !== "disabled", mitm_url: "https://203.0.113.254/test/challenge" });
        }
        if (pathname === "/api/device/mitm-tests/challenge") return testMode === "proxy-observe" ? new Response(JSON.stringify({ error: "Direct connection required" }), { status: 403 }) : reply({ mitm_observed: testMode === "mitm" });
        if (pathname.startsWith("/api/certificate/tests/") || pathname.startsWith("/test/")) {
          if (options.credentials !== "omit" || options.redirect !== "error" || options.mode !== "cors" || options.headers) throw Error("unsafe challenge request");
          if (pathname.startsWith("/test/") && testMode === "proxy-proof") return new Response(null, { status: 403 });
          if (testMode === "tls-error") throw new TypeError("Failed to fetch");
          if (testMode === "bypass" && address.includes("203.0.113.254")) throw new TypeError("Failed to fetch");
          return reply(address.includes("203.0.113.254") ? { id: "challenge", ca_fingerprint: "test-ca" } : { id: "ca-challenge", ca_fingerprint: testMode === "wrong-ca" ? "other-ca" : "test-ca" });
        }
        return originalFetch(url, options);
      };
    `);
    const feedback = async (tone: string, trust: string, mitm: string) => {
      assert.deepEqual(await js('["message", "certificate-trust-result", "certificate-mitm-result"].map(id => document.getElementById(id).dataset.tone)'), [tone, trust, mitm]);
      assert.equal(await js(`(() => {
        const colors = { success: '--text-color-kumo-success', warning: '--text-color-kumo-default', error: '--text-color-kumo-danger', neutral: '--text-color-kumo-subtle' };
        return ['certificate-trust-result', 'certificate-mitm-result'].every(id => {
          const node = document.getElementById(id), probe = document.createElement('span');
          probe.style.color = 'var(' + colors[node.dataset.tone] + ')';
          document.body.append(probe);
          const matches = getComputedStyle(node).color === getComputedStyle(probe).color;
          probe.remove(); return matches;
        });
      })()`), true, "result text uses the semantic theme colors");
      assert.equal(await js(`${toastRoot}.querySelectorAll("svg").length`), 2, "feedback includes a status icon beside the close icon");
    };
    for (const theme of ["light", "dark"] as const) {
      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
      await js('testMode = "mitm"; document.querySelector("#test-certificate").click()');
      await ready();
      assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "CA trusted by this browser");
      assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "Transparent MITM verified");
      assert.equal(await js('document.querySelector("#message").textContent'), "CA trust and interception verified.");
      await feedback("success", "success", "success");
      if (process.env.SCREENSHOT_DIR) {
        await js('document.querySelector("#certificate-test-panel").scrollIntoView({ block: "center" })');
        await delay(250);
        const image = await call("Page.captureScreenshot");
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-certificate-success-${theme}.png`), Buffer.from(image.data, "base64"));
      }
      await js('testMode = "bypass"; document.querySelector("#test-certificate").click()');
      await ready();
      assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "Verification incomplete");
      assert.match(await js('document.querySelector("#message").textContent'), /interception could not be verified/);
      await feedback("warning", "success", "warning");
      await readableText("#certificate-mitm-result");
      if (process.env.SCREENSHOT_DIR) {
        await delay(250);
        const image = await call("Page.captureScreenshot");
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-certificate-warning-${theme}.png`), Buffer.from(image.data, "base64"));
      }
      await js('testMode = "tls-error"; document.querySelector("#test-certificate").click()');
      await ready();
      assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "Verification incomplete");
      assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "CA trust test required");
      assert.equal(await js('document.querySelector("#certificate-http-setup").hidden'), false);
      assert.equal(await js('document.querySelector("#certificate-http-setup").getAttribute("href")'), `http://${new URL(origin).host}/`);
      await feedback("warning", "warning", "warning");
      await js('testMode = "disabled"; document.querySelector("#test-certificate").click()');
      await ready();
      assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "MITM is disabled");
      assert.match(await js('document.querySelector("#message").textContent'), /MITM is disabled/);
      await feedback("success", "success", "neutral");
      await js('testMode = "unavailable"; document.querySelector("#test-certificate").click()');
      await ready();
      assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "CA trusted by this browser");
      assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "Test unavailable");
      await feedback("error", "success", "error");
    }
    for (const mode of ["proxy-create", "proxy-proof", "proxy-observe"]) {
      await js(`testMode = ${JSON.stringify(mode)}; document.querySelector("#test-certificate").click()`);
      await ready();
      assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "Test unavailable");
      await feedback("warning", "success", "warning");
    }
    await js('testMode = "wrong-ca"; document.querySelector("#test-certificate").click()');
    await ready();
    assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "Verification incomplete");
    assert.equal(await js('document.querySelector("#certificate-mitm-result").textContent'), "CA trust test required");
    await js('testMode = "stale-generation"; document.querySelector("#test-certificate").click()');
    await ready();
    assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "CA trusted by this browser", "MITM generation does not determine HTTPS acceptance");
    await call("Emulation.setDeviceMetricsOverride", { width: 320, height: 568, deviceScaleFactor: 1, mobile: true });
    await until('document.querySelector(".certificate-disclosure > .disclosure-trigger").getAttribute("aria-expanded") === "false"');
    await setDisclosure(".certificate-disclosure");
    await js('testMode = "bypass"; document.querySelector("#test-certificate").click()');
    await ready();
    await feedback("warning", "success", "warning");
    assert.equal(await js('document.documentElement.scrollWidth <= document.documentElement.clientWidth'), true, "certificate results fit a narrow screen");
    if (process.env.SCREENSHOT_DIR) {
      await js('document.querySelector("#certificate-test-panel").scrollIntoView({ block: "center" })');
      await delay(250);
      const image = await call("Page.captureScreenshot");
      await writeFile(join(process.env.SCREENSHOT_DIR, "dae-certificate-warning-mobile.png"), Buffer.from(image.data, "base64"));
    }
    fixture.certificate.mitm_test_generation = "two";
    await until('document.querySelector("#certificate-mitm-result").textContent === "Not tested"');
    assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "CA trusted by this browser", "MITM reload preserves HTTPS result");
  });

  await test("certificate disclosure adapts to available space and preserves manual choices", async () => {
    fixture.certificate = { name: "Test CA", fingerprint: "test-ca", mitm_test_generation: "disclosure" };
    await js('document.querySelector("#refresh").click()');
    await ready();
    assert.equal(await js('document.querySelector("#certificate-name").textContent'), "Test CA");
    assert.equal(await js('document.querySelector("#certificate-fingerprint").textContent'), "test-ca");
    const resize = async (width: number, height: number, expanded: boolean) => {
      await call("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: width < 500 });
      await until(`(document.querySelector(".certificate-disclosure > .disclosure-trigger").getAttribute("aria-expanded") === "true") === ${expanded}`);
    };
    await resize(390, 844, false);
    await resize(844, 390, false);
    await resize(1280, 900, true);
    await js('document.querySelector(".certificate-disclosure > .disclosure-trigger").click()');
    await resize(390, 844, false);
    await resize(1280, 900, false);
    await js('document.querySelector("#refresh").click()');
    await ready();
    await visit("explain");
    await visit("overview");
    assert.equal(await js('(document.querySelector(".certificate-disclosure > .disclosure-trigger").getAttribute("aria-expanded") === "true")'), false, "manual collapse survives refresh and navigation");
    await page();
    assert.equal(await js('(document.querySelector(".certificate-disclosure > .disclosure-trigger").getAttribute("aria-expanded") === "true")'), true, "reload restores the desktop default");
    await resize(390, 844, false);
    await page();
    assert.equal(await js('(document.querySelector(".certificate-disclosure > .disclosure-trigger").getAttribute("aria-expanded") === "true")'), false, "a phone starts collapsed");
    await js('document.querySelector(".certificate-disclosure > .disclosure-trigger").focus()');
    assert.equal(await js('document.activeElement.matches(".certificate-disclosure > .disclosure-trigger")'), true);
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: " ", code: "Space", windowsVirtualKeyCode: 32 });
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: " ", code: "Space", windowsVirtualKeyCode: 32 });
    await until('(document.querySelector(".certificate-disclosure > .disclosure-trigger").getAttribute("aria-expanded") === "true")');
    await resize(1280, 900, true);
    await resize(390, 844, true);
    await js('document.querySelector("#refresh").click()');
    await ready();
    await visit("explain");
    await visit("overview");
    assert.equal(await js('(document.querySelector(".certificate-disclosure > .disclosure-trigger").getAttribute("aria-expanded") === "true")'), true, "manual expansion survives resize, refresh and navigation");
  });

  await test("late unauthorized poll cannot erase a successful refresh", async () => {
    const read = { status: 401, started: deferred(), release: deferred() };
    fixture.nextSessionRead = read;
    await read.started.promise;
    await js('document.querySelector("#refresh").click()');
    await ready();
    read.release.resolve();
    await delay(200);
    assert.equal(await js('document.querySelectorAll(".selector-row").length'), 4);
    assert.equal(await js('document.querySelector("#login-form").hidden'), true);
  });

  await test("late successful poll cannot undo a saved selection", async () => {
    const read = { started: deferred(), release: deferred() };
    fixture.nextRead = read;
    await read.started.promise;
    await openPicker();
    await js('document.querySelectorAll(".select-node")[1].click()');
    await ready();
    read.release.resolve();
    await delay(200);
    assert.equal(await js(`${row}.querySelector('.selected-name').textContent`), "Tokyo");
    assert.match(await js('document.querySelector("#message").textContent'), /selection saved/);
  });

  await pollTest("live node reordering follows the API and preserves focus", async poll => {
    await openPicker();
    await key("ArrowDown", 40);
    await js("window.focusedNode = document.activeElement; void 0");
    const nodes = fixture.selectors[0].nodes;
    [nodes[0], nodes[1]] = [nodes[1], nodes[0]];
    await poll();
    await until(`document.querySelector('.node-list .node-name').textContent === 'Tokyo'`);
    assert.equal(await js("document.activeElement === focusedNode"), true);
  });

  await pollTest("poll failure indicator clears after recovery", async poll => {
    await call("Emulation.setDeviceMetricsOverride", { width: 280, height: 844, deviceScaleFactor: 1, mobile: true });
    await page();
    fixture.nextRead = { status: 503, started: deferred() };
    await poll();
    await until('document.querySelector("#updated").textContent.includes("failed")');
    assert.equal(await js('document.querySelector("#updated").checkVisibility()'), true, "refresh errors remain visible on small screens");
    assert.equal(await js('document.querySelector("#page-navigation").getBoundingClientRect().bottom <= document.querySelector("#updated").getBoundingClientRect().top'), true, "a long status must not cover page links");
    await poll();
    await until('!document.querySelector("#updated").textContent.includes("failed")');
  });

  await pollTest("configuration modes, large dropdown, probes and selection", async poll => {
    await visit("selector");
    assert.equal(await js('document.querySelectorAll(".selector-node").length'), 0);
    for (const [i, tracked, defaults] of [[0, false, false], [1, false, true], [2, true, false], [3, true, true]]) {
      const target = `document.querySelectorAll('.selector-row')[${i}]`;
      assert.equal(await js(`${target}.querySelector('.test-selected').hidden`), tracked);
      assert.equal(await js(`${target}.querySelector('.test-all').hidden`), tracked);
      assert.equal(await js(`${target}.querySelector('.reset').hidden`), !defaults);
      assert.equal(await js(`${target}.querySelector('.selection-source').hidden`), !defaults);
    }
    await openPicker();
    assert.equal(await js('document.querySelectorAll(".selector-node").length'), 1000);
    await js(`window.searchInput = document.querySelector('.node-search input'); true`);
    await fillSearch("Tokyo");
    assert.equal(await js('document.querySelectorAll(".selector-node:not([hidden])").length'), 1);
    await js('document.querySelector(".selector-node:not([hidden]) .test-node").click()');
    await ready();
    assert.equal(await js('document.querySelector(".selector-node:not([hidden]) .node-latency").textContent'), "Testing…");
    assert.equal(await js('document.querySelector(".selector-node:not([hidden]) .node-health").textContent'), "Not tested");
    assert.equal(await js('document.querySelector(".node-search input") === searchInput && searchInput.value === "Tokyo"'), true);
    fixture.selectors[0].nodes[1].checking = false;
    fixture.selectors[0].nodes[1].tested = true;
    fixture.selectors[0].nodes[1].healthy = true;
    fixture.selectors[0].nodes[1].health = "healthy";
    await poll();
    await until('document.querySelector(".selector-node:not([hidden]) .node-health").textContent === "Healthy"');
    await js('document.querySelector(".selector-node:not([hidden]) .select-node").click()');
    await ready();
    await until('document.querySelectorAll(".selector-node").length === 0');
    assert.equal(await js(`${row}.querySelector('.selected-name').textContent`), "Tokyo");
    assert.equal(await js('document.activeElement.matches(".node-picker")'), true);
    await js(`${row}.querySelector('.test-all').click()`);
    await ready();
    const probes = fixture.requests.filter((entry) => entry.path === "/api/probes");
    assert.deepEqual(probes.map((entry) => entry.body), [{ outbound: "On demand", node_id: "node-1" }, { outbound: "On demand" }]);
    assert.ok(probes.every((entry) => entry.method === "POST"));
    await js('document.querySelectorAll(".selector-row")[1].querySelector(".reset").click()');
    await ready();
    assert.equal(await js('document.querySelectorAll(".selector-row")[1].querySelector(".reset").disabled'), true);
  }, { nodeCount: 1000 });

  await test("a missing saved choice is visible and the current fallback can be saved explicitly", async () => {
    fixture.selectors[0].overridden = true;
    fixture.selectors[0].saved_selection = { name: "Missing Hong Kong [IPv6]", status: "missing" };
    await js('document.querySelector("#refresh").click()');
    await ready();
    assert.equal(await js(`${row}.querySelector('.selection-source').hidden`), false);
    assert.match(await js(`${row}.querySelector('.selection-source').textContent`), /Temporary fallback/);
    assert.match(await js(`${row}.querySelector('.selection-source').title`), /Missing Hong Kong/);
    await openPicker();
    await js('document.querySelector(".select-node").click()');
    await ready();
    assert.deepEqual(lastRequest(), { method: "PUT", path: "/api/selectors/On%20demand", body: { node_id: "node-0" } });
    assert.equal(fixture.selectors[0].saved_selection?.status, "matched");
    assert.equal(await js(`${row}.querySelector('.selection-source').textContent`), "Custom");
  });

  await test("the initial selected node can be pinned without first selecting another node", async () => {
    await openPicker();
    await js('document.querySelector(".select-node").click()');
    await ready();
    assert.equal(fixture.selectors[0].saved_selection?.status, "matched");
    assert.equal(lastRequest().method, "PUT");
    const count = fixture.requests.length;
    await openPicker();
    await js('document.querySelector(".select-node").click()');
    assert.equal(fixture.requests.length, count);
  });

  await test("keyboard navigation skips disabled probe controls and preserves search editing", async () => {
    fixture.selectors[0].nodes[1].checking = true;
    await js('document.querySelector("#refresh").click()');
    await ready();
    await visit("selector");
    await js(`window.nodeVisibilityChecks = 0;
      const checkVisibility = Element.prototype.checkVisibility;
      Element.prototype.checkVisibility = function (...args) {
        if (this.matches(".select-node, .test-node")) window.nodeVisibilityChecks++;
        return checkVisibility.apply(this, args);
      };
      document.querySelector(".node-picker").focus();`);
    try {
      await call("Input.dispatchKeyEvent", { type: "keyDown", key: " ", code: "Space", windowsVirtualKeyCode: 32 });
      await call("Input.dispatchKeyEvent", { type: "keyUp", key: " ", code: "Space", windowsVirtualKeyCode: 32 });
      await until('document.activeElement.matches(".node-search input")');
      assert.equal(await js('window.nodeVisibilityChecks'), 0, "initial focus must not scan node buttons");
    } finally {
      await js('Element.prototype.checkVisibility = checkVisibility; void 0');
    }
    await fillSearch("test");
    await key("Home", 36);
    assert.equal(await js('document.activeElement.matches(".node-search input")'), true);
    await js('document.querySelector(".node-search button").click()');
    assert.equal(await js('document.activeElement.matches(".node-search input") && document.activeElement.value === ""'), true);
    assert.equal(await js('document.querySelectorAll(".selector-node:not([hidden])").length'), 1000);
    await js('document.querySelector(".test-node").focus()');
    await key("ArrowDown", 40);
    assert.equal(await js('document.activeElement.closest(".selector-node").querySelector(".node-name").textContent'), "Tokyo");
    assert.equal(await js('getComputedStyle(document.activeElement).outlineStyle'), "none", "node focus does not draw a separate frame around the text");
    assert.equal(await js('(() => { const row = document.activeElement.closest(".selector-node"); const style = getComputedStyle(row); const card = row.getBoundingClientRect(); const test = row.querySelector(".test-node").getBoundingClientRect(); return style.outlineStyle !== "none" && parseFloat(style.outlineWidth) > 0 && test.left > card.left && test.right < card.right && test.top > card.top && test.bottom < card.bottom; })()'), true, "the focused node frame also encloses its Test button");
    if (process.env.SCREENSHOT_DIR) {
      const image = await call("Page.captureScreenshot");
      await writeFile(join(process.env.SCREENSHOT_DIR, "dae-node-focus-frame.png"), Buffer.from(image.data, "base64"));
    }
    await key("End", 35);
    assert.match(await js('document.activeElement.querySelector(".node-name").textContent'), /^Node 999/);
    await key("Escape", 27);
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await until('document.querySelectorAll(".selector-node").length === 0');
    // The node rows unmount at once; the popover returns focus after its exit transition.
    await until('document.activeElement.matches(".node-picker")');
  }, { nodeCount: 1000 });

  await test("touch opens the node picker without focusing the search field", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await call("Emulation.setTouchEmulationEnabled", { enabled: true });
    try {
      await page();
      await until('document.querySelector("#device-traffic .recharts-surface")?.checkVisibility()');
      await tap(".node-picker");
      await until('document.activeElement.matches(".node-popover")');
    } finally {
      await call("Emulation.setTouchEmulationEnabled", { enabled: false });
    }
  });

  await pollTest("group order, removed nodes and empty results reflect live data", async poll => {
    fixture.selectors.reverse();
    await poll();
    await until(`${row}.dataset.group === 'Tracked default'`);
    await openPicker();
    await key("ArrowDown", 40);
    fixture.selectors[0].nodes.shift();
    await poll();
    await until(`document.querySelector('.node-list .node-name').textContent === 'Tokyo'`);
    assert.equal(await js('document.activeElement.matches(".node-search input")'), true);
    await fillSearch("missing node");
    assert.equal(await js('document.querySelector(".no-nodes").hidden'), false);
    await key("ArrowDown", 40);
    assert.equal(await js('document.activeElement.matches(".node-search input")'), true);
    fixture.selectors = [];
    await poll();
    await until('document.querySelectorAll("#selectors .selector-row").length === 0 && document.querySelector("#selectors").textContent.includes("No outbound groups")');
    assert.equal(await js('document.querySelector("#selector-count").textContent'), "0 groups");
  });

  await test("device descriptions hide configuration names but mutations use the name", async () => {
    assert.deepEqual(await js('[...document.querySelectorAll(".set-name")].map((entry) => entry.textContent)'), ["Work network", "gaming"]);
    assert.deepEqual(await js('[...document.querySelectorAll(".set-state")].map(state => state.textContent)'), ["Off", "On"]);
    await js('document.querySelector(".client-toggle [role=switch]").focus()');
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: " ", code: "Space", windowsVirtualKeyCode: 32 });
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: " ", code: "Space", windowsVirtualKeyCode: 32 });
    await ready();
    assert.deepEqual(fixture.requests[0], { method: "PUT", path: "/api/device/sets/internal%2Fwork", body: {} });
    assert.match(await js('document.querySelector("#message").textContent'), /Work network turned on/);
    assert.equal(await js('document.querySelector(".client-toggle [role=switch]").getAttribute("aria-label")'), "Work network");
    assert.deepEqual(await js('[...document.querySelectorAll(".client-toggle [role=switch]")].map(toggle => toggle.getAttribute("aria-checked") === "true")'), [true, true]);
    assert.deepEqual(await js('[...document.querySelectorAll(".set-state")].map(state => state.textContent)'), ["On", "On"]);
    await js('document.querySelector(".client-toggle [role=switch]").click()');
    await ready();
    assert.deepEqual(lastRequest(), { method: "DELETE", path: "/api/device/sets/internal%2Fwork", body: {} });
    assert.deepEqual(await js('[...document.querySelectorAll(".set-state")].map(state => state.textContent)'), ["Off", "On"]);
    assert.deepEqual(await js('[...document.querySelectorAll(".client-toggle [role=switch]")].map(toggle => toggle.getAttribute("aria-checked") === "true")'), [false, true]);
    // The switch's surrounding touch target toggles it once.
    const edge = await js<{ x: number; y: number }>('(() => { const rect = document.querySelector(".client-toggle").getBoundingClientRect(); return { x: rect.left + 2, y: rect.top + 2 }; })()');
    const count = fixture.requests.length;
    await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "left", clickCount: 1, ...edge });
    await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", clickCount: 1, ...edge });
    await ready();
    assert.deepEqual(fixture.requests.slice(count), [{ method: "PUT", path: "/api/device/sets/internal%2Fwork", body: {} }]);
    assert.equal(await js('document.querySelector(".client-toggle [role=switch]").getAttribute("aria-checked")'), "true");
  });

  await test("client routing impact is lazy and feeds a read-only target comparison", async () => {
    assert.equal(fixture.requests.length, 0);
    assert.equal(await js('document.querySelectorAll(".set-details").length'), 2);
    assert.equal(await js('document.querySelectorAll(".impact-content").length'), 0);
    await js('document.querySelector(".set-details > button").focus()');
    assert.equal(await js('document.activeElement.matches(".set-details > button")'), true);
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
    await until('document.querySelector(".impact-content")?.textContent.includes("Compare a target")');
    assert.deepEqual(fixture.requests[0], { method: "POST", path: "/api/device/sets/internal%2Fwork/impact", body: { joined: true, context: {} } });
    assert.equal(fixture.device.sets[0].joined, false);
    await js('document.querySelector(".impact-content .compare-target").click(); document.querySelector("#diagnostic-target").value = "198.51.100.10:443"; document.querySelector("#diagnostic-form").requestSubmit()');
    assert.equal(await js('location.hash'), "#explain");
    assert.equal(await js('document.activeElement.id'), "diagnostic-target");
    await until('document.querySelector("#diagnostic-result").textContent.includes("With proposed changes")');
    const sent = lastRequest();
    assert.equal(sent.path, "/api/device/diagnostics/explain");
    assert.deepEqual(sent.body.context, {});
    assert.deepEqual(sent.body.compare?.client_sets, { "internal/work": true });
    assert.match(await js('document.querySelector("#diagnostic-result").textContent'), /kernel_direct/);
    assert.equal(await js('document.querySelectorAll("#diagnostic-result img").length'), 0);
    assert.equal(fixture.device.sets[0].joined, false);
    for (const width of [320, 1280]) {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 1000, deviceScaleFactor: 1, mobile: width < 500 });
      assert.equal(await js('document.documentElement.scrollWidth <= innerWidth'), true, "comparison fits the viewport");
      assert.equal(await js('(() => { const [before, after] = [...document.querySelectorAll(".trace-result")].map(element => element.getBoundingClientRect()); return innerWidth >= 960 ? before.right < after.left : before.bottom < after.top; })()'), true);
      if (width === 1280) {
        assert.match(await js('document.querySelector(".trace-comparison-delta").textContent'), /Route changes/);
        assert.equal(await js(`(() => {
          return [...document.querySelectorAll(".trace-comparison .trace-outcome")].every(card => {
            const main = card.querySelector(".trace-outcome-main").getBoundingClientRect();
            const selected = card.querySelector(".trace-selected").getBoundingClientRect();
            return main.bottom < selected.top;
          });
        })()`), true, "comparison outcomes stack deciding rule below verdict inside narrow columns");
      }
      if (process.env.SCREENSHOT_DIR) {
        await js('window.scrollTo(0, 0)');
        const image = await call("Page.captureScreenshot", { captureBeyondViewport: true });
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-web-explanation-comparison-${width}.png`), Buffer.from(image.data, "base64"));
      }
    }
    await js('document.querySelector("#diagnostic-clear-comparison").click()');
    assert.equal(await js('document.querySelector("#diagnostic-comparison").textContent'), "Current settings");
  });

  await test("comparison reports destination target changes even when outbound and rule stay the same", async () => {
    fixture.explanation = {
      schema: 1, generation: 7, observed_at: "2026-10-01T00:10:00Z",
      context: [{ name: "destination.ip", value: "198.51.100.62", source: "input" }],
      current: {
        decision: { complete: true, verdict: "kernel_direct", outbound: "direct", policy: "main", rule_id: "main/0", targets: ["198.51.100.62:443"], original_target: "198.51.100.62:443", mark: 0, must: false },
        steps: [{ id: "main/0", stage: "routing", status: "selected", match: "match", expression: "dip(198.51.100.0/24) -> direct", outbound: "direct", reason: "rule_matched" }],
        outbounds: [], domains: [], notes: [],
      },
      compared: {
        decision: { complete: true, verdict: "kernel_direct", outbound: "direct", policy: "main", rule_id: "main/0", targets: ["198.51.100.61:443"], original_target: "198.51.100.62:443", mark: 0, must: false },
        steps: [{ id: "main/0", stage: "routing", status: "selected", match: "match", expression: "dip(198.51.100.0/24) -> direct", outbound: "direct", reason: "rule_matched" }],
        outbounds: [], domains: [], notes: [],
      },
    };
    try {
      await visit("explain");
      await js('document.querySelector("#diagnostic-target").value = "198.51.100.62:443"; document.querySelector("#diagnostic-form").requestSubmit()');
      await until('document.querySelector(".trace-comparison-delta") !== null');
      const delta = await js<string>('document.querySelector(".trace-comparison-delta").textContent');
      assert.match(delta, /Route changes/);
      assert.match(delta, /198\.51\.100\.62:443.*198\.51\.100\.61:443/);
      assert.doesNotMatch(delta, /No route change/);
    } finally { fixture.explanation = null; }
  });

  await test("routing reference labels show policy applicability and preserve text alignment", async () => {
    const reference = { stage: "client_impact", status: "referenced", match: "unknown", reason: "client_reference" };
    fixture.impactRules = [
      { ...reference, id: "main/rules/0", section: "rules", policy: "main", policy_match: "match", parent: "main", expression: 'client("work") && dport("53") -> dnat("127.0.0.54:53")' },
      { ...reference, id: "main/0", section: "routing", policy: "main", policy_match: "match", parent: "main", expression: 'client("work") -> direct', conditions: [{ expression: 'client("work")', actual: "false", expected: "true", match: "match", status: "supplementary", reason: "membership_change" }] },
      { ...reference, id: "tor/0", section: "routing", policy: "tor", policy_match: "miss", parent: "tor", expression: `client("work") && domain(${Array.from({ length: 24 }, (_, i) => `"service-${i}.example.com"`).join(", ")}) -> proxy` },
    ];
    await setDisclosure('.set-row[data-name="internal/work"] .set-details', true);
    await until('document.querySelectorAll(".impact-content .trace-step").length === 3');
    assert.deepEqual(await js('[...document.querySelectorAll(".trace-step-badges")].map(group => [...group.children].filter(badge => !badge.matches(".trace-policy-indicator")).map(badge => badge.textContent))'), [["Referenced"], ["Referenced"], ["Referenced"]]);
    assert.deepEqual(await js('[...document.querySelectorAll(".trace-policy-indicator")].map(dot => dot.getAttribute("aria-label"))'), ["Policy: main · Applies", "Policy: main · Applies", "Policy: tor · Does not apply"]);
    await setDisclosure('.impact-content .trace-step:first-child', true);
    assert.deepEqual(await js('[...document.querySelector(".impact-content .trace-step:first-child .trace-step-meta").children].map(badge => badge.textContent)'), ["Rules", "Policy: main · Applies"]);
    await setDisclosure('.impact-content .trace-step:first-child', false);
    assert.equal(await js('document.querySelector(".impact-content").textContent.includes("Uncertain")'), false);
    const shortRule = '.impact-content .trace-step:nth-child(2)';
    const longRule = '.impact-content .trace-step:nth-child(3)';
    const geometry = () => js<{ height: number; offset: number; textHeight: number; lineHeight: number; fits: boolean; glyphTop: number; glyphBottom: number }>(`(() => {
      const button = document.querySelector(${JSON.stringify(shortRule + ' > .disclosure-trigger')}), expression = button.querySelector('.trace-expression');
      const rect = button.getBoundingClientRect(), text = expression.getBoundingClientRect(), range = document.createRange();
      range.selectNodeContents(expression);
      const glyph = range.getBoundingClientRect();
      return { height: rect.height, offset: text.top - rect.top, textHeight: text.height, lineHeight: parseFloat(getComputedStyle(expression).lineHeight), fits: expression.scrollWidth <= expression.clientWidth, glyphTop: glyph.top - text.top, glyphBottom: text.bottom - glyph.bottom };
    })()`);
    for (const width of [1280, 320]) {
      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
      await call("Emulation.setDeviceMetricsOverride", { width, height: 1000, deviceScaleFactor: 1, mobile: width < 500 });
      await js('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))');
      if (width === 1280) assert.equal(await js('(() => { const el = document.querySelector(".impact-content .trace-step:first-child .trace-expression"); return el.scrollWidth <= el.clientWidth; })()'), true, "compact metadata leaves room for the full DNAT rule");
      const before = await geometry();
      await setDisclosure(shortRule, true);
      const after = await geometry();
      // A fallback monospace font can make even this short rule wrap at 320px.
      if (before.fits) {
        assert.ok(Math.abs(after.height - before.height) < 1, "a rule that fits keeps its title height");
        assert.ok(after.textHeight < after.lineHeight * 2, "an expression that fits still occupies one line");
      } else {
        assert.ok(after.textHeight > before.textHeight, "a clipped expression wraps when expanded");
        assert.ok(Math.abs((after.height - before.height) - (after.textHeight - before.textHeight)) < 1, "the title grows by the wrapped text height");
      }
      assert.ok(Math.abs(after.offset - before.offset) < 1, "the first line keeps its vertical position");
      assert.ok(after.fits, "the expanded expression fits without horizontal overflow");
      assert.ok(after.glyphTop >= 0 && after.glyphBottom >= 0, "the text box contains the entire font height");
      assert.match(await js(`document.querySelector(${JSON.stringify(shortRule + ' .trace-step-content')}).innerText`), /rule still depends on its conditions[\s\S]*Before: false\s+After: true/);
      await setDisclosure(longRule, true);
      assert.match(await js(`document.querySelector(${JSON.stringify(longRule + ' .trace-step-content')}).innerText`), /policy is not selected.*rule cannot apply/);
      assert.equal(await js(`(() => { const el = document.querySelector(${JSON.stringify(longRule + ' .trace-expression')}); return el.scrollWidth <= el.clientWidth && el.getBoundingClientRect().height > parseFloat(getComputedStyle(el).lineHeight) * 2; })()`), true, "the long expression wraps in full");
      assert.equal(await js('document.documentElement.scrollWidth <= document.documentElement.clientWidth'), true, "rule labels and expanded expressions fit the viewport");
      if (process.env.SCREENSHOT_DIR) {
        const rect = await js<{ x: number; y: number; width: number; height: number }>('(() => { const r = document.querySelector(".impact-content").getBoundingClientRect(); return {x:r.x + scrollX, y:r.y + scrollY, width:r.width, height:r.height}; })()');
        const image = await call("Page.captureScreenshot", { clip: { ...rect, scale: 1 }, captureBeyondViewport: true });
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-routing-references-${width}.png`), Buffer.from(image.data, "base64"));
      }
      await setDisclosure(shortRule, false);
      await setDisclosure(longRule, false);
    }
    await setDisclosure('.set-row[data-name="internal/work"] .set-details', false);
    fixture.impactRules = fixture.impactRules.map(rule => ({ ...rule, policy_match: "unknown" }));
    await setDisclosure('.set-row[data-name="internal/work"] .set-details', true);
    await until('document.querySelectorAll(".impact-content .trace-policy-indicator").length === 3');
    assert.deepEqual(await js('[...document.querySelectorAll(".trace-policy-indicator")].map(dot => dot.getAttribute("aria-label"))'), ["Policy: main · Unknown", "Policy: main · Unknown", "Policy: tor · Unknown"]);
    await setDisclosure(shortRule, true);
    assert.match(await js(`document.querySelector(${JSON.stringify(shortRule + ' .trace-step-content')}).innerText`), /ingress interface is unknown/);
  });

  await test("conditional use() rules expand by default in routing impact with transition status", async () => {
    const previousImpact = fixture.impactRules;
    await setDisclosure('.set-row[data-name="internal/work"] .set-details', false);
    const ref = { stage: "client_impact", policy: "main", policy_match: "match" as const, section: "routing", status: "referenced", match: "unknown" };
    fixture.impactRules = [
      {
        ...ref,
        id: "main/0/0",
        parent: "main",
        action: "use",
        reason: "client_reference",
        expression: '!client("steam") && dport("443") -> use("steam")',
        conditions: [{ expression: '!client("steam")', actual: "true", expected: "false", match: "miss", status: "supplementary", reason: "membership_change" }],
      },
      {
        ...ref,
        id: "main/1/1",
        parent: "main/0/0",
        action: "route",
        outbound: "direct",
        reason: "client_block_rule",
        expression: 'domain(geosite: "steam") -> direct',
      },
      {
        ...ref,
        id: "main/2/2",
        parent: "main/0/0",
        action: "use",
        reason: "client_block_rule",
        expression: 'l4proto("udp") -> use("steam_udp")',
      },
      {
        ...ref,
        id: "main/3/3",
        parent: "main/2/2",
        action: "route",
        outbound: "direct",
        reason: "client_block_rule",
        expression: 'dport("27015") -> direct',
      },
    ];
    await setDisclosure('.set-row[data-name="internal/work"] .set-details', true);
    await until('document.querySelectorAll(".impact-content .trace-use-node").length === 2');
    // Expanded by default: all 4 rules (outer use + 2 direct children + nested child) are visible immediately.
    assert.equal(await js('document.querySelectorAll(".impact-content .trace-step").length'), 4);
    assert.equal(await js('document.querySelector(".impact-content .trace-use-node").dataset.transition'), "deactivating");
    assert.match(await js('document.querySelector(".impact-content .trace-use-header").textContent'), /Membership condition: Match → Miss.*Rule set steam.*other conditions not evaluated/);
    assert.match(await js('document.querySelector(".impact-content .trace-use-children").textContent'), /domain\(geosite: "steam"\) -> direct/);
    assert.match(await js('document.querySelector(".impact-content .trace-use-children").textContent'), /dport\("27015"\) -> direct/);
    for (const scheme of ["light", "dark"]) {
      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: scheme }] });
      for (const width of [1280, 320]) {
        await call("Emulation.setDeviceMetricsOverride", { width, height: 1000, deviceScaleFactor: 1, mobile: width < 500 });
        await js('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))');
        assert.equal(await js('document.documentElement.scrollWidth <= document.documentElement.clientWidth'), true, `expanded use() block fits at ${width}px (${scheme})`);
        assert.equal(await js('[...document.querySelectorAll(".impact-content .trace-use-toggle")].every(btn => btn.getBoundingClientRect().height >= 36)'), true, `use() toggle meets 36px touch target at ${width}px (${scheme})`);
        if (width === 1280) {
          await readableText(".impact-content .trace-use-header > span > :first-child, .impact-content .trace-step-badges > :first-child");
        }
        if (process.env.SCREENSHOT_DIR && (width === 1280 || scheme === "dark")) {
          const rect = await js<{ x: number; y: number; width: number; height: number }>('(() => { const r = document.querySelector(".impact-content").getBoundingClientRect(); return {x:r.x + scrollX, y:r.y + scrollY, width:r.width, height:r.height}; })()');
          const image = await call("Page.captureScreenshot", { clip: { ...rect, scale: 1 }, captureBeyondViewport: true });
          await writeFile(join(process.env.SCREENSHOT_DIR, `dae-impact-use-${scheme}-${width}.png`), Buffer.from(image.data, "base64"));
        }
      }
    }
    // Collapsing the outer use() block hides its child rules; expanding restores them.
    await js('document.querySelector(".impact-content .trace-use-toggle").click()');
    await until('document.querySelectorAll(".impact-content .trace-step").length === 1');
    await js('document.querySelector(".impact-content .trace-use-toggle").click()');
    await until('document.querySelectorAll(".impact-content .trace-step").length === 4');
    fixture.impactRules = previousImpact;
    await setDisclosure('.set-row[data-name="internal/work"] .set-details', false);
  });

  await test("routing rows expand independently and retain the matching details after reordering", async () => {
    await setDisclosure('.set-row[data-name="internal/work"] .set-details', true);
    await setDisclosure('.set-row[data-name="gaming"] .set-details', true);
    await until('document.querySelectorAll(".impact-content .compare-target").length === 2');
    assert.deepEqual(fixture.requests.map(request => request.path).sort(), ["/api/device/sets/gaming/impact", "/api/device/sets/internal%2Fwork/impact"]);
    for (const width of [320, 1280]) {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 1000, deviceScaleFactor: 1, mobile: width < 500 });
      await js('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))');
      assert.equal(await js('document.documentElement.scrollWidth <= document.documentElement.clientWidth'), true, `expanded routing details fit at ${width}px`);
      assert.equal(await js('(() => { const rows = [...document.querySelectorAll(".set-row")]; return rows.every((row, index) => { const arrow = row.querySelector(".set-details > button").getBoundingClientRect(); const toggle = row.querySelector(".client-toggle").getBoundingClientRect(); const body = row.querySelector(".impact-content").getBoundingClientRect(); return arrow.width >= 36 && arrow.height >= 36 && toggle.width >= 48 && toggle.height >= 44 && arrow.left >= toggle.right && body.top >= arrow.bottom && (!index || row.getBoundingClientRect().top >= rows[index - 1].getBoundingClientRect().bottom); }); })()'), true, "arrows and switches stay separate, with details below their own row");
      if (process.env.SCREENSHOT_DIR) {
        await js('document.querySelector("#device-title").scrollIntoView()');
        const image = await call("Page.captureScreenshot");
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-web-routing-details-${width}.png`), Buffer.from(image.data, "base64"));
      }
    }
    await setDisclosure('.set-row[data-name="internal/work"] .set-details', false);
    fixture.device.sets.reverse();
    await js('document.querySelector("#refresh").click()');
    await ready();
    await until('document.querySelector(".set-row[data-name=gaming] .impact-content")?.textContent.includes("Change: On → Off")');
    assert.equal(await js('document.querySelectorAll(".impact-content").length'), 1);
    assert.equal(await js('document.querySelector(".set-row").dataset.name'), "gaming");
    assert.equal(await js('document.querySelector(".set-row[data-name=gaming] .client-toggle [role=switch]").getAttribute("aria-checked") === "true"'), true);
  });

  await test("closing a routing row discards its late reply without affecting another row", async () => {
    const held = { started: deferred(), release: deferred() };
    fixture.nextImpact = held;
    try {
      await setDisclosure('.set-row[data-name="internal/work"] .set-details', true);
      await held.started.promise;
      await setDisclosure('.set-row[data-name="internal/work"] .set-details', false);
      await setDisclosure('.set-row[data-name="gaming"] .set-details', true);
      await until('document.querySelector(".impact-content").textContent.includes("Change: On → Off")');
      assert.equal(lastRequest().path, "/api/device/sets/gaming/impact");
      held.release.resolve();
      await delay(100);
      assert.equal(await js('document.querySelectorAll(".impact-content").length'), 1);
      assert.equal(await js('document.querySelector(".set-row[data-name=gaming] .client-toggle [role=switch]").getAttribute("aria-checked") === "true"'), true);
      assert.match(await js('document.querySelector(".impact-content").textContent'), /Change: On → Off/);
      await js('document.querySelector(".impact-content .compare-target").click()');
      assert.equal(await js('document.querySelector("#diagnostic-comparison").textContent'), "Leave gaming");
      await setDisclosure('.set-row[data-name="gaming"] .set-details', false);
      await until('document.querySelector(".impact-content") === null');
    } finally { held.release.resolve(); }
  });

  await test("trace details mount on demand, wrap policies and label adjusted scores in milliseconds", async () => {
    const policy = `ingress-${"long-policy-name-".repeat(12)}`;
    fixture.selectors[0].nodes[0].health = "confirming";
    await page();
    for (const theme of ["light", "dark"]) {
      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
      await readableText("#selectors .selector-row:first-child .node-health");
    }
    fixture.explanation = { schema: 1, generation: 7, observed_at: "2026-10-09T00:00:00Z", context: [], current: {
      decision: { complete: true, verdict: "analysis", mark: 0, must: false },
      steps: Array.from({ length: 1000 }, (_, index) => ({ id: `rule/${index}`, stage: "kernel", section: "rules", expression: `domain(service-${index}.example.com) -> proxy`, policy, policy_match: index ? "unknown" : "match", status: "unknown", match: "unknown", reason: "missing_context",
        sources: [{ file: "config.dae", line: index + 1, column: 1, expression: "domain(example.com)" }],
        conditions: [{ expression: "domain(example.com)", match: "unknown", status: "unknown", reason: "missing_context", actual: "", expected: "example.com" }],
      })),
      domains: [], notes: [], outbounds: [{ name: "proxy", policy: "min_moving_avg", network: "tcp4", available: true, random: false,
        nodes: [50_000_000, -12_500_000].map((score, index) => ({ name: `Node ${index}`, selected: index === 0, usable: true, reason: "selected", selection: { score, priority: 0, degraded: false, tracking: "monitoring", recovery_elapsed: 0, failure_recovery: 0 } })),
      }],
    } };
    await visit("explain");
    assert.equal(await js('document.querySelector(".diagnostic-advanced > .disclosure-trigger").getAttribute("aria-expanded")'), "false");
    assert.deepEqual(await js('(() => { const form = new FormData(document.querySelector("#diagnostic-form")); return [form.get("sni"), form.get("overrides")]; })()'), ["", "{}"], "collapsed advanced fields still participate in FormData");
    await js('document.querySelector("#diagnostic-target").value = "198.51.100.10:443"; document.querySelector("#diagnostic-form").requestSubmit()');
    await until('document.querySelector(".trace-rule-list .count")?.textContent === "1000 rules"');
    assert.equal(await js('document.querySelectorAll(".trace-step").length'), 0, "collapsed Rule trace mounts no rule rows");
    assert.ok(await js<number>('document.querySelectorAll(".explanation *").length') < 300, "1000 collapsed rules do not create a rule wall in the DOM");
    assert.match(await js('document.querySelector(".explanation").textContent'), /adjusted score 50 ms/);
    assert.match(await js('document.querySelector(".explanation").textContent'), /adjusted score -12\.5 ms/);
    await setDisclosure(".trace-rule-list");
    assert.equal(await js('document.querySelectorAll(".trace-step").length'), 1000);
    assert.equal(await js('document.querySelectorAll(".trace-step-content > *").length'), 0, "collapsed rule rows mount no detail content");
    await setDisclosure(".trace-step:first-child");
    await setDisclosure(".trace-step:nth-child(2)");
    assert.equal(await js('document.querySelectorAll(".trace-condition").length'), 2, "only expanded rows mount conditions");
    for (const width of [390, 1280]) {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 844, deviceScaleFactor: 1, mobile: width < 500 });
      await until(`(() => { const badge = document.querySelector('.trace-step:first-child .trace-policy > *'), range = document.createRange(); range.selectNodeContents(badge); return [...range.getClientRects()].every(rect => { for (let node = badge; node; node = node.parentElement) { const style = getComputedStyle(node), bounds = node.getBoundingClientRect(); if (style.overflowX === 'hidden' && (rect.left < bounds.left - 1 || rect.right > bounds.right + 1)) return false; if (style.overflowY === 'hidden' && (rect.top < bounds.top - 1 || rect.bottom > bounds.bottom + 1)) return false; } return true; }); })()`);
      assert.match(await js('document.querySelector(".trace-step:first-child .trace-policy").textContent'), / · Applies$/);
      assert.equal(await js('document.querySelector(".trace-policy > *").scrollWidth <= document.querySelector(".trace-policy > *").clientWidth'), true, "the whole policy badge wraps within its available width");
      for (const theme of ["light", "dark"]) {
        await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
        await readableText(".trace-step:first-child .trace-step-badges > :first-child, .trace-step:nth-child(2) .trace-policy > *");
      }
    }
    await setDisclosure(".trace-step:first-child", false);
    assert.equal(await js('document.querySelectorAll(".trace-step:first-child .trace-step-content > *").length'), 0);
    await setDisclosure(".trace-rule-list", false);
    assert.equal(await js('document.querySelectorAll(".trace-step").length'), 0, "closing Rule trace releases all rule DOM");
    await setDisclosure(".trace-rule-list");
    assert.equal(await js('document.querySelectorAll(".trace-step").length'), 1000, "reopening restores the list");
    assert.equal(await js('document.querySelectorAll(".trace-step-content > *").length'), 0);
  });

  await test("diagnostics summarize missing context and make cached IPs actionable without a rule wall", async () => {
    fixture.explanation = {
      schema: 1, generation: 7, observed_at: "2026-10-09T00:00:00Z",
      context: [{ name: "source_ip", value: fixture.device.source_ip, source: "device" }],
      current: {
        decision: { complete: false, verdict: "unknown", policy: "main", original_target: "example.com:443", targets: [...Array.from({ length: 90 }, (_, i) => `198.51.100.${i + 1}:443`), "[2001:db8::1]:443"], mark: 0, must: false, missing: ["destination.ip", "domain_mapping"] },
        steps: Array.from({ length: 120 }, (_, i) => ({ id: `rule/${i}`, stage: "kernel", expression: `dip(${"198.51.100.0/24, ".repeat(40)}) -> proxy`, status: i < 60 ? "conditional" : "inactive", match: "unknown", reason: i < 60 ? "missing_context" : "different_ingress_policy" })),
        domains: [], outbounds: [], notes: [],
      },
    };
    await visit("explain");
    await js('document.querySelector("#diagnostic-target").value = "https://example.com"; document.querySelector("#diagnostic-form").requestSubmit()');
    await until('document.querySelector(".trace-missing") !== null');
    assert.equal(await js('document.querySelector(".trace-outcome h3").textContent'), "Destination IP needed");
    assert.deepEqual(await iconsCentered(".trace-outcome h3"), []);
    assert.match(await js('document.querySelector(".trace-missing").textContent'), /Entering a hostname or SNI does not create a mapping/);
    assert.equal((await optionLabels(".trace-candidates [data-kumo-part=trigger]")).length, 90, "exclude IPv6 candidates for the inherited IPv4 identity");
    assert.equal(await js('document.querySelector("#diagnostic-ip-candidates")'), null, "missing-context view avoids duplicating the cached IP picker");
    assert.equal(await js('document.querySelector(".check-candidate").disabled'), true);
    assert.equal(await js('document.querySelectorAll(".explanation .disclosure-trigger[aria-expanded=true]").length === 0'), true);
    assert.equal(await js('document.querySelector(".trace-outcome").textContent.includes("198.51.100.89")'), false, "large candidate lists are summarized");
    for (const [width, theme] of [[320, "light"], [390, "dark"], [768, "light"], [1280, "dark"], [1920, "dark"]] as const) {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 1000, deviceScaleFactor: 1, mobile: width < 500 });
      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
      assert.equal(await js('document.documentElement.scrollWidth <= innerWidth'), true, `explanation fits ${width}px`);
      if (width === 320) {
        const longHeight = await js<number>('document.querySelector(".explanation").getBoundingClientRect().height');
        const allSteps = fixture.explanation.current.steps;
        fixture.explanation.current.steps = allSteps.slice(0, 1);
        await js('document.querySelector("#diagnostic-form").requestSubmit()');
        await until('document.querySelector(".trace-rule-list .count")?.textContent === "1 rule"');
        const shortHeight = await js<number>('document.querySelector(".explanation").getBoundingClientRect().height');
        assert.ok(Math.abs(longHeight - shortHeight) < 2, "120 rules take no more default reading space than one rule");
        fixture.explanation.current.steps = allSteps;
        await js('document.querySelector("#diagnostic-form").requestSubmit()');
        await until('document.querySelector(".trace-rule-list .count")?.textContent === "120 rules"');
      }
      if (process.env.SCREENSHOT_DIR) {
        await js('window.scrollTo(0, 0)');
        const image = await call("Page.captureScreenshot", { captureBeyondViewport: true });
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-web-explanation-missing-${width}.png`), Buffer.from(image.data, "base64"));
      }
    }
    await setDisclosure(".trace-rule-list");
    await choose(".trace-filter [data-kumo-part=trigger]", "Uncertain (60)");
    assert.equal(await js('document.querySelectorAll(".trace-steps > .trace-step").length'), 60);
    await setDisclosure(".trace-steps .trace-step");
    assert.match(await js('document.querySelector(".trace-step p").textContent'), /More information/);
    assert.equal(await js('document.documentElement.scrollWidth <= innerWidth'), true);
    await js('document.querySelector(".trace-missing button").click()');
    assert.equal(await js('document.activeElement.id'), "diagnostic-ip");
    fixture.explanation = null;
    await choose(".trace-candidates [data-kumo-part=trigger]", "198.51.100.8");
    await js('document.querySelector(".check-candidate").click()');
    await until('document.querySelector(".trace-outcome h3")?.textContent === "Direct in the kernel"');
    assert.equal(lastRequest().body.flow?.destination.ip, "198.51.100.8");
    assert.equal(lastRequest().body.flow?.http?.url, "https://example.com");
    assert.equal(await js('document.querySelector("#diagnostic-ip").value'), "198.51.100.8");
    assert.match(await js('document.querySelector("#diagnostic-ip-candidates").textContent'), /Cached IPs \(90\)/, "completed check exposes the discovered cached IPs beside Destination IP");
    assert.equal(await js('document.querySelectorAll("#diagnostic-result img").length'), 0);
    await js('document.querySelector("#diagnostic-target").value = "other.example:443"; document.querySelector("#diagnostic-target").dispatchEvent(new Event("input", { bubbles: true }))');
    assert.equal(await js('document.querySelector("#diagnostic-result").textContent'), "", "editing inputs invalidates the previous conclusion");
    assert.equal(await js('document.querySelector("#diagnostic-ip").value'), "", "a cached IP for one hostname must not carry over to another target");
  });

  await test("diagnostics explain read-only QUIC classification without asking for input", async () => {
    const decision: FixtureResult["decision"] = { complete: false, verdict: "unknown", mark: 0, must: false, missing: ["quic"] };
    fixture.explanation = {
      schema: 1, generation: 7, observed_at: "2026-10-09T00:00:00Z", context: [],
      current: { decision, steps: [], domains: [], outbounds: [], notes: [] },
    };
    await visit("explain");
    await choose("#diagnostic-protocol", "UDP");
    await js('document.querySelector("#diagnostic-target").value = "198.51.100.10:443"; document.querySelector("#diagnostic-form").requestSubmit()');
    await until('document.querySelector(".trace-missing h4")?.textContent === "Runtime context needed"');
    assert.equal(lastRequest().body.flow?.protocol, "udp");
    assert.match(await js('document.querySelector(".trace-missing").textContent'), /The kernel determines whether a UDP packet carries QUIC/);
    assert.doesNotMatch(await js('document.querySelector(".trace-outcome").textContent'), /Complete it below/);
    assert.equal(await js('document.querySelector(".trace-missing button")'), null);

    decision.missing = ["quic", "destination.port"];
    await js('document.querySelector("#diagnostic-form").requestSubmit()');
    await until('document.querySelector(".trace-missing button")?.textContent === "Edit test context"');
    await js('document.querySelector(".trace-missing button").click()');
    assert.equal(await js('document.activeElement.id'), "diagnostic-target");
  });

  await test("diagnostics clear stale cached IP candidates when source address family changes", async () => {
    fixture.explanation = {
      schema: 1, generation: 7, observed_at: "2026-10-09T00:00:00Z",
      context: [
        { name: "source_ip", value: "192.168.1.10", source: "input" },
        { name: "destination.domain", value: "example.com", source: "input" },
        { name: "destination.ip", value: "198.51.100.10", source: "cache" },
      ],
      current: {
        decision: { complete: true, verdict: "kernel_direct", outbound: "direct", policy: "main", targets: ["198.51.100.10:443"], mark: 0, must: false },
        steps: [],
        domains: [
          { domain: "example.com", ip: "198.51.100.10", resident: true, source: "registry" },
          { domain: "example.com", ip: "198.51.100.20", resident: true, source: "registry" },
        ],
        outbounds: [], notes: [],
      },
    };
    try {
      await visit("explain");
      await setDisclosure(".diagnostic-advanced", true);
      await choose("#diagnostic-scope", "Custom identity");
      await js('document.querySelector("#diagnostic-source-ip").value = "192.168.1.10"; document.querySelector("#diagnostic-source-ip").dispatchEvent(new Event("input", { bubbles: true }))');
      await js('document.querySelector("#diagnostic-target").value = "example.com:443"; document.querySelector("#diagnostic-form").requestSubmit()');
      await until('document.querySelector("#diagnostic-ip-candidates") !== null');
      assert.equal(await js('document.querySelector("#diagnostic-ip").value'), "198.51.100.10");
      await js('document.querySelector("#diagnostic-ip-candidates").click()');
      await until('document.querySelectorAll(".diagnostic-ip-option").length === 2');
      await js('document.querySelectorAll(".diagnostic-ip-option")[1].click()');
      await until('document.querySelector("#diagnostic-ip").value === "198.51.100.20"');
      await js('document.querySelector("#diagnostic-source-ip").value = "2001:db8::10"; document.querySelector("#diagnostic-source-ip").dispatchEvent(new Event("input", { bubbles: true }))');
      assert.equal(await js('document.querySelector("#diagnostic-ip-candidates")'), null, "switching source IP family clears stale IPv4 candidates");
      assert.equal(await js('document.querySelector("#diagnostic-ip").value'), "", "switching source IP family clears destination IP filled from an old candidate");
    } finally { fixture.explanation = null; }
  });

  await test("diagnostics distinguish kernel direct, userspace direct, blocked and incomplete decisions", async () => {
    await visit("explain");
    await js('document.querySelector("#diagnostic-target").value = "https://198.51.100.10/"');
    for (const [verdict, outbound, complete, headline] of [
      ["kernel_direct", "direct", true, "Direct in the kernel"],
      ["userspace", "direct", true, "Direct through userspace"],
      ["userspace", "proxy", true, "Routed via proxy"],
      ["drop", "block", true, "Connection blocked"],
      ["local_response", "", true, "Answered locally"],
      ["userspace", "direct", false, "Cannot determine the result yet"],
    ] as const) {
      fixture.explanation = { schema: 1, generation: 7, observed_at: "2026-10-09T00:00:00Z", context: [], current: {
        decision: { verdict, outbound, complete, policy: "main", rule_id: "kernel/1", targets: ["198.51.100.10:443"], capture: verdict === "userspace" ? ["http"] : [], mark: 42, must: true },
        steps: [{ id: "kernel/1", stage: "kernel", expression: `dip(198.51.100.10) -> ${outbound || "direct"}`, status: "selected", match: "match", reason: "terminal_decision" }], domains: [], outbounds: [], notes: complete ? [] : ["A plugin requires runtime execution or additional context; subsequent routing is undetermined."],
      } };
      await js('document.querySelector("#diagnostic-form").requestSubmit()');
      await until('document.querySelector(".trace-outcome h3") !== null');
      assert.equal(await js('document.querySelector(".trace-outcome h3").textContent'), headline);
      assert.equal(lastRequest().body.flow?.destination.ip, "198.51.100.10", "IP URLs keep the destination address");
      assert.match(await js('document.querySelector(".trace-technical").textContent'), /Mark42Musttrue/);
      if (!complete) {
        assert.match(await js('document.querySelector(".trace-facts").textContent'), /provisional/);
        assert.equal(await js('document.querySelector(".trace-selected")'), null);
      }
      if (process.env.SCREENSHOT_DIR && verdict === "userspace" && outbound === "proxy") {
        const image = await call("Page.captureScreenshot", { captureBeyondViewport: true });
        await writeFile(join(process.env.SCREENSHOT_DIR, "dae-web-explanation-route-1280.png"), Buffer.from(image.data, "base64"));
      }
    }
  });

  await test("diagnostics accept bare domains with auto-resolve and render structured control-flow traces", async () => {
    await visit("explain");
    fixture.explanation = {
      schema: 1, generation: 7, observed_at: "2026-10-09T00:00:00Z",
      context: [
        { name: "source_ip", value: fixture.device.source_ip, source: "request" },
        { name: "destination.ip", value: "198.51.100.42", source: "dns" },
        { name: "destination.domain", value: "example.com", source: "input" },
      ],
      current: {
        decision: { complete: true, verdict: "userspace", policy: "main", rule_id: "userspace/1/2", original_target: "198.51.100.42:443", targets: ["[2001:db8:1234:5678:abcd:ef01:2345:6789]:8443"], outbound: "proxy", mark: 0, must: false },
        steps: [
          { id: "kernel/0/0", stage: "kernel", origin: "internal", parent: "main/api_bypass", policy: "main", policy_match: "match", expression: 'dip("<API addresses>") && dport("9080") && l4proto("tcp") -> direct', status: "evaluated", match: "miss", reason: "predicate_miss" },
          { id: "kernel/1/1", stage: "kernel", origin: "internal", parent: "main/flow_control", policy: "main", policy_match: "match", action: "capture", expression: 'l4proto("tcp", "udp") && dip("203.0.113.254") && dport("443") -> capture("http_request")', status: "skipped", match: "unknown", reason: "client_not_allowed" },
          { id: "kernel/2/2", stage: "kernel", origin: "internal", parent: "main/flow_control", policy: "main", policy_match: "match", action: "capture", expression: 'l4proto("tcp", "udp") && domain(full: "app.example.com") -> capture("http_request")', status: "skipped", match: "unknown", reason: "client_not_allowed" },
          { id: "kernel/3/3", stage: "kernel", policy: "main", policy_match: "match", expression: 'dip(geoip: "private") -> direct', status: "evaluated", match: "miss", reason: "predicate_miss" },
          { id: "kernel/4/4", stage: "kernel", policy: "main", policy_match: "match", expression: 'dip(geoip: "cn") -> direct', status: "evaluated", match: "miss", reason: "predicate_miss" },
          { id: "kernel/5/5", stage: "kernel", policy: "main", policy_match: "match", action: "use", expression: 'sip("10.0.0.0/8") -> use("office")', status: "evaluated", match: "miss", reason: "predicate_miss" },
          { id: "kernel/6/6", parent: "kernel/5/5", stage: "kernel", policy: "main", policy_match: "match", expression: 'dport("80") -> direct', status: "skipped", match: "unknown", reason: "condition_not_matched" },
          { id: "kernel/7/7", stage: "kernel", policy: "main", policy_match: "match", action: "use", expression: 'client("work") -> use("work_rules")', status: "evaluated", match: "match", reason: "predicate_match" },
          { id: "kernel/8/8", parent: "kernel/7/7", stage: "kernel", policy: "main", policy_match: "match", outbound: "proxy_us", expression: 'domain(geosite: "openai") -> proxy_us(skip_while_noalive)', status: "skipped", match: "match", reason: "outbound_unavailable" },
          { id: "kernel/9/9", parent: "kernel/7/7", stage: "kernel", policy: "main", policy_match: "match", outbound: "proxy", expression: 'domain(geosite: "google") -> proxy', status: "selected", match: "ambiguous", reason: "ambiguous_handoff" },
          { id: "kernel/10/10", parent: "kernel/7/7", stage: "kernel", policy: "main", policy_match: "match", expression: 'dport("8080") -> direct', status: "not_reached", match: "match", reason: "earlier_terminal_rule" },
          { id: "kernel/11/11", stage: "kernel", policy: "main", policy_match: "match", outbound: "direct", expression: "fallback -> direct", status: "not_reached", match: "match", reason: "earlier_terminal_rule" },
          { id: "userspace/0/1", stage: "userspace", policy: "main", policy_match: "match", expression: 'dip(geoip: "cn") -> direct', status: "evaluated", match: "miss", reason: "predicate_miss" },
          { id: "userspace/1/2", stage: "userspace", policy: "main", policy_match: "match", outbound: "proxy", expression: 'domain(geosite: "google") -> proxy', status: "selected", match: "match", reason: "terminal_decision",
            conditions: [{ expression: 'domain(geosite: "google")', match: "match", status: "evaluated", reason: "predicate_match", actual: "example.com", expected: 'domain(geosite: "google")' }] },
          { id: "inactive/0", stage: "configuration", parent: "guest", policy: "guest", policy_match: "miss", expression: "fallback -> block", status: "inactive", match: "unknown", reason: "different_ingress_policy" },
          { id: "inactive/1", stage: "configuration", parent: "policy/sandbox", policy: "sandbox", expression: 'dip(geoip: "cn") -> direct', status: "inactive", match: "unknown", reason: "not_bound_to_active_policy" },
          { id: "inactive/2", stage: "configuration", parent: "rule_set/legacy_rules", expression: 'dport("8080") -> proxy', status: "inactive", match: "unknown", reason: "not_bound_to_active_policy" },
        ],
        domains: [
          { domain: "example.com.", ip: "198.51.100.42", resident: false, source: "dns" },
          { domain: "example.com.", ip: "198.51.100.43", resident: false, source: "dns" },
        ],
        outbounds: [], notes: [],
      },
    };
    await js('document.querySelector("#diagnostic-target").value = "example.com"; document.querySelector("#diagnostic-form").requestSubmit()');
    await until('document.querySelector(".trace-pipeline") !== null');
    assert.equal(lastRequest().body.resolve, true, "empty destination IP enables auto-fill resolve");
    assert.equal(await js('document.querySelector("#diagnostic-ip").value'), "198.51.100.42", "auto-resolved destination IP is populated into the Destination IP field");
    assert.equal(lastRequest().body.flow?.http?.url, "https://example.com");
    assert.equal(lastRequest().body.flow?.destination.port, 443);
    assert.match(await js('document.querySelector(".trace-facts").textContent'), /resolved to 198\.51\.100\.42 via DNS/);
    assert.match(await js('document.querySelector(".trace-pipeline").textContent'), /Kernel routing.*Userspace routing/);
    assert.match(await js('document.querySelector(".trace-selected").textContent'), /domain\(geosite: "google"\) -> proxy/);
    assert.match(await js('document.querySelector(".trace-deciding-conditions").textContent'), /actual example\.com/);
    assert.equal(await js('document.querySelectorAll(".trace-stage").length'), 2, "completed flow opens structured stages by default");
    assert.equal(await js('document.querySelector(".trace-ip-switcher")'), null, "duplicate IP switcher is removed from outcome card");
    assert.equal(await js('document.querySelector("#diagnostic-ip-candidates")'), null, "a fresh DNS candidate cannot be rechecked as if it carried live mapping evidence");
    assert.equal(await js('document.querySelectorAll(".trace-stage .trace-policy-indicator").length'), 0, "evaluated rule trace rows omit redundant policy dots");
    assert.equal(await js(`(() => {
      const stages = [...document.querySelectorAll(".trace-stage")];
      return stages.every(stage => stage.querySelector(".trace-stage-header"))
        && stages[1].getBoundingClientRect().top > stages[0].getBoundingClientRect().bottom + 8;
    })()`), true, "stages render separated headers and distinct frames");
    // User no-match rules remain visible directly in execution flow; dae-injected rules and post-match rules fold.
    assert.match(await js('document.querySelector(".trace-stage").textContent'), /geoip: "private"/);
    assert.equal(await js('document.querySelectorAll(".trace-stage .trace-step[data-origin=internal]").length'), 0, "non-matching/skipped dae internal rules are folded by default");
    assert.equal(await js('document.querySelectorAll(".trace-folded-run[data-fold=injected]").length'), 1, "consecutive dae internal rules fold together");
    assert.equal(await js('document.querySelectorAll(".trace-folded-run[data-fold=not_reached]").length'), 2, "rules after deciding rule fold in place");
    assert.equal(await js('document.querySelectorAll(".trace-folded-run[data-fold=skipped]").length'), 1, "skipped children inside missed use() block fold");
    assert.equal(await js('document.querySelectorAll(".trace-children .trace-step").length'), 2, "entered use() block nests its key skipped and handoff children");
    assert.equal(await js('document.querySelectorAll(".trace-inactive-group").length'), 1, "inactive policies are separated from active stages");
    // Rule targets align across top-level and nested rows at desktop width.
    assert.equal(await js(`(() => {
      const targets = [...document.querySelectorAll(".trace-stage .trace-target")];
      const lefts = targets.map(el => el.getBoundingClientRect().left);
      return lefts.length >= 4
        && lefts.every(left => Math.abs(left - lefts[0]) < 1)
        && targets.every(el => getComputedStyle(el).borderLeftWidth === "1px");
    })()`), true, "rule targets align vertically with a column separator across top-level and nested rules");
    // Expanding a step with outbound and no mark omits redundant "mark 0"; Technical details also omits Mark when 0.
    await setDisclosure('.trace-stage:nth-of-type(2) .trace-step:nth-of-type(2)', true);
    const expandedStepText = await js<string>('document.querySelector(".trace-stage:nth-of-type(2) .trace-step:nth-of-type(2) .trace-step-content").textContent');
    assert.match(expandedStepText, /Outbound: proxy/);
    assert.doesNotMatch(expandedStepText, /mark 0/i);
    await setDisclosure('.trace-stage:nth-of-type(2) .trace-step:nth-of-type(2)', false);
    assert.doesNotMatch(await js('document.querySelector(".trace-technical").textContent'), /Mark0/);
    // Rule expression text can be drag-selected without accidentally expanding the step.
    const dragRect = await js<{ x1: number; x2: number; y: number }>(`(() => {
      const el = document.querySelector(".trace-stage .trace-expression");
      el.scrollIntoView({ block: "center" });
      const range = document.createRange();
      range.selectNodeContents(el);
      const r = range.getBoundingClientRect();
      return { x1: r.left + 2, x2: r.right - 2, y: (r.top + r.bottom) / 2 };
    })()`);
    await call("Input.dispatchMouseEvent", { type: "mousePressed", x: dragRect.x1, y: dragRect.y, button: "left", clickCount: 1 });
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: dragRect.x2, y: dragRect.y, button: "left", buttons: 1 });
    await call("Input.dispatchMouseEvent", { type: "mouseReleased", x: dragRect.x2, y: dragRect.y, button: "left", clickCount: 1 });
    assert.match(await js('window.getSelection().toString()'), /geoip: "private"/, "rule expressions can be drag-selected for copying");
    assert.equal(await js('document.querySelector(".trace-stage .trace-step > .disclosure-trigger").getAttribute("aria-expanded")'), "false", "drag-selecting rule text does not accidentally expand the row");
    await js('window.getSelection().removeAllRanges()');
    assert.equal(await js(`(() => {
      const outcome = document.querySelector(".trace-outcome").getBoundingClientRect();
      const disclosures = [...document.querySelectorAll(".trace-result > .trace-disclosure")].map(el => el.getBoundingClientRect());
      return disclosures[0].top - outcome.bottom >= 14
        && disclosures.slice(1).every((rect, i) => Math.abs(rect.top - disclosures[i].bottom) < 1);
    })()`), true, "outcome card keeps breathing room while consecutive disclosures sit flush");
    // Expanding the folded dae internal group reveals the capture rules on demand.
    await js('document.querySelector(".trace-folded-run[data-fold=injected] .trace-folded-toggle").click()');
    await until('document.querySelector(".trace-folded-run[data-fold=injected] .trace-step") !== null');
    assert.match(await js('document.querySelector(".trace-folded-run[data-fold=injected]").textContent'), /capture\("http_request"\)/);
    // Collapse it back before taking screenshots so screenshots show the clean default Execution flow.
    await js('document.querySelector(".trace-folded-run[data-fold=injected] .trace-folded-toggle").click()');
    await until('document.querySelector(".trace-folded-run[data-fold=injected] .trace-step") === null');
    for (const [width, theme] of [[390, "light"], [900, "light"], [940, "light"], [1280, "light"], [1280, "dark"]] as const) {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 1000, deviceScaleFactor: 1, mobile: width < 500 });
      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
      await until(`document.documentElement.dataset.mode === "${theme}" && ${layoutSettled(".trace-result")}`);
      assert.equal(await js('document.documentElement.scrollWidth <= innerWidth'), true, `structured trace fits ${width}px`);
      assert.equal(await js(`(() => {
        const endpoint = document.querySelector(".trace-facts > div:last-child .font-mono");
        const range = document.createRange();
        range.selectNodeContents(endpoint);
        const text = range.getBoundingClientRect();
        const main = document.querySelector(".trace-outcome-main").getBoundingClientRect();
        const rule = document.querySelector(".trace-selected").getBoundingClientRect();
        return endpoint.textContent.includes("2001:db8:") && text.right <= main.right + 1 &&
          (text.bottom <= rule.top + 1 || text.right <= rule.left + 1);
      })()`), true, `IPv6 destination fits before the deciding rule at ${width}px`);
      await readableText(".trace-stage .trace-step-badges > :first-child, .trace-stage-header h4, .trace-stage-verdict, .trace-stage .trace-target");
      assert.equal(await js('[...document.querySelectorAll(".trace-folded-toggle")].every(btn => btn.getBoundingClientRect().height >= 36)'), true, `folded rule toggles meet 36px touch target at ${width}px`);
      if (width === 1280) {
        assert.equal(await js(`(() => {
          const main = document.querySelector(".trace-outcome-main").getBoundingClientRect();
          const selected = document.querySelector(".trace-selected").getBoundingClientRect();
          return main.right < selected.left && Math.abs(main.top - selected.top) < 1;
        })()`), true, "single-result outcome splits verdict left of deciding rule on desktop");
      }
      if (width === 390) {
        assert.equal(await js(`(() => {
          const step = document.querySelector(".trace-children .trace-step");
          const target = step.querySelector(".trace-target").getBoundingClientRect();
          const hint = step.querySelector(".trace-step-hint").getBoundingClientRect();
          return target.bottom <= hint.top + 1;
        })()`), true, "on narrow screens target sits directly below condition above the hint");
      }
      if (process.env.SCREENSHOT_DIR) {
        await js('window.scrollTo(0, 0)');
        const image = await call("Page.captureScreenshot", { captureBeyondViewport: true });
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-web-explain-flow-${width}-${theme}.png`), Buffer.from(image.data, "base64"));
      }
    }
    // Inactive policies & rule sets group by kind and explain why each bucket did not apply.
    await setDisclosure(".trace-inactive-group", true);
    await until('document.querySelectorAll(".trace-inactive-bucket").length === 3');
    assert.deepEqual(await js('[...document.querySelectorAll(".trace-inactive-bucket")].map(el => el.dataset.kind)'), ["other_policy", "unbound_policy", "unused_rule_set"]);
    assert.match(await js('document.querySelector(".trace-inactive-bucket[data-kind=other_policy]").textContent'), /Other ingress policy.*guest.*used policy "main"/);
    assert.match(await js('document.querySelector(".trace-inactive-bucket[data-kind=unbound_policy]").textContent'), /Unbound policy.*sandbox.*not bound to any active interface/);
    assert.match(await js('document.querySelector(".trace-inactive-bucket[data-kind=unused_rule_set]").textContent'), /Unused rule set.*legacy_rules.*never referenced by use\(\)/);
    assert.equal(await js('document.querySelectorAll(".trace-inactive-group .trace-policy-indicator").length'), 0, "inactive buckets do not show misleading unknown policy dots");
    if (process.env.SCREENSHOT_DIR) {
      await delay(150);
      await elementShot(".trace-inactive-group", "dae-web-explain-inactive-1280-dark");
    }
    // Switching to manual lookup disables resolve on bare domains.
    await setDisclosure(".diagnostic-advanced", true);
    await choose("#diagnostic-resolve", "Manual only (no DNS lookup)");
    await js('document.querySelector("#diagnostic-form").requestSubmit()');
    await until('document.querySelector(".trace-pipeline") !== null');
    assert.equal(lastRequest().body.resolve, undefined);
    assert.equal(await js('document.querySelector("#diagnostic-ip-candidates")'), null, "a fresh DNS candidate cannot be rechecked as if it carried live mapping evidence");
    await setDisclosure(".trace-domain-evidence");
    const evidence = await js<string>('document.querySelector(".trace-domain-evidence").textContent');
    assert.match(evidence, /198\.51\.100\.42.*simulated DNS mapping.*198\.51\.100\.43.*DNS candidate, not evaluated/);
    assert.doesNotMatch(evidence, /present in kernel/);

    // Real retained mappings can still be rechecked by selecting a cached address next to Destination IP.
    await choose("#diagnostic-resolve", "Auto-fill from cache or DNS");
    fixture.explanation.context[1].source = "cache";
    fixture.explanation.current.domains = fixture.explanation.current.domains.map(entry => ({ ...entry, source: "registry" }));
    await js('document.querySelector("#diagnostic-form").requestSubmit()');
    await until('document.querySelector("#diagnostic-ip-candidates") !== null');
    assert.equal(await js('document.querySelector("#diagnostic-flow-fields #diagnostic-ip-candidates")?.checkVisibility()'), true);
    assert.match(await js('document.querySelector("#diagnostic-ip-candidates").textContent'), /Cached IPs \(2\)/);
    await js('document.querySelector("#diagnostic-ip-candidates").click()');
    await until('document.querySelector(".diagnostic-ip-menu") !== null');
    assert.deepEqual(await js('[...document.querySelectorAll(".diagnostic-ip-option")].map(el => el.querySelector(".font-mono").textContent)'), ["198.51.100.42", "198.51.100.43"]);
    assert.equal(await js('document.querySelectorAll(".diagnostic-ip-option [aria-label=Current]").length'), 1);
    assert.equal(await js('document.querySelector(".diagnostic-ip-auto")'), null);
    fixture.explanation.current.decision.targets = ["198.51.100.43:443"];
    fixture.explanation.context[1] = { name: "destination.ip", value: "198.51.100.43", source: "input" };
    await js('document.querySelectorAll(".diagnostic-ip-option")[1].click()');
    await until('document.querySelector(".trace-facts")?.textContent.includes("198.51.100.43:443")');
    assert.equal(lastRequest().body.flow?.destination.ip, "198.51.100.43");
    assert.equal(await js('document.querySelector("#diagnostic-ip").value'), "198.51.100.43");
    await js('document.querySelector("#diagnostic-ip-candidates").click()');
    await until('document.querySelector(".diagnostic-ip-auto") !== null');
    fixture.explanation.current.decision.targets = ["example.com:443"];
    fixture.explanation.context[1] = { name: "destination.ip", value: "198.51.100.42", source: "cache" };
    await js('document.querySelector(".diagnostic-ip-auto").click()');
    await until('document.querySelector(".trace-facts")?.textContent.includes("cached IP 198.51.100.42")');
    assert.equal(lastRequest().body.resolve, true);
    assert.equal(await js('document.querySelector("#diagnostic-ip").value'), "198.51.100.42", "returning to auto-fill populates the actually used cached IP");
    // Re-submitting without manually editing keeps auto-resolve active rather than pinning the IP as manual input.
    await js('document.querySelector("#diagnostic-form").requestSubmit()');
    await until('document.querySelector(".trace-facts")?.textContent.includes("cached IP 198.51.100.42")');
    assert.equal(lastRequest().body.resolve, true);
    assert.equal(lastRequest().body.flow?.destination.ip, undefined);
    // Changing the target clears the auto-filled IP so it never leaks to another hostname.
    await js('document.querySelector("#diagnostic-target").value = "other.example"; document.querySelector("#diagnostic-target").dispatchEvent(new Event("input", { bubbles: true }))');
    assert.equal(await js('document.querySelector("#diagnostic-ip").value'), "", "changing target clears auto-filled destination IP");
  });

  await test("advanced context exposes common flow, DNS, outbound and manual identity fields", async () => {
    await visit("explain");
    await setDisclosure(".diagnostic-advanced", true);
    await choose("#diagnostic-http-method", "POST");
    await choose("#diagnostic-scope", "Custom identity");
    await choose("#diagnostic-origin", "Local process (local)");
    await choose("#diagnostic-link-type", "Ethernet (ethernet)");
    await js(`document.querySelector("#diagnostic-target").value = "https://example.com/api";
      document.querySelector("#diagnostic-sni").value = "sni.example.com";
      document.querySelector("#diagnostic-http-host").value = "api.example.com";
      document.querySelector("#diagnostic-source-port").value = "40123";
      document.querySelector("#diagnostic-dscp").value = "46";
      document.querySelector("#diagnostic-policy").value = "main";
      document.querySelector("#diagnostic-source-ip").value = "192.0.2.50";
      document.querySelector("#diagnostic-mac").value = "02:00:00:00:00:50";
      document.querySelector("#diagnostic-interface").value = "br-lan";
      document.querySelector("#diagnostic-process-name").value = "curl";
      document.querySelector("#diagnostic-form").requestSubmit()`);
    await until('document.querySelector(".trace-result") !== null');
    assert.equal(lastRequest().path, "/api/diagnostics/explain");
    assert.deepEqual(lastRequest().body.context, {
      origin: "local",
      policy: "main",
      source_ip: "192.0.2.50",
      source_port: 40123,
      dscp: 46,
      link_type: "ethernet",
      mac: "02:00:00:00:00:50",
      interface: "br-lan",
      process_name: "curl",
    });
    assert.equal(lastRequest().body.flow?.sni, "sni.example.com");
    assert.equal(lastRequest().body.flow?.http?.method, "POST");
    assert.equal(lastRequest().body.flow?.http?.host, "api.example.com");
    assert.equal(await js('(() => { const scope = document.querySelector("#diagnostic-scope").getBoundingClientRect(); const origin = document.querySelector("#diagnostic-origin").getBoundingClientRect(); return Math.abs(scope.right - origin.right) < 1; })()'), true, "Test as aligns with the first column of Client identity");
    if (process.env.SCREENSHOT_DIR) {
      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
      await elementShot(".diagnostic-advanced", "dae-web-advanced-context-1280-dark");
    }
    // Switching to IP-only hides and omits MAC; switching to daemon hides and omits LAN/local fields.
    await choose("#diagnostic-link-type", "IP only (ip)");
    assert.equal(await js('document.querySelector("#diagnostic-mac-field").hidden'), true);
    await js('document.querySelector("#diagnostic-form").requestSubmit()');
    await until('document.querySelector(".trace-result") !== null');
    assert.equal(lastRequest().body.context?.mac, undefined);
    await choose("#diagnostic-origin", "Daemon (daemon)");
    assert.equal(await js('document.querySelector("#diagnostic-source-ip-field").hidden && document.querySelector("#diagnostic-process-name-field").hidden'), true);
    await js('document.querySelector("#diagnostic-form").requestSubmit()');
    await until('document.querySelector(".trace-result") !== null');
    assert.deepEqual(lastRequest().body.context, { origin: "daemon", policy: "main", source_port: 40123, dscp: 46 });
    // DNS and HTTP plugins modes expose their specific advanced fields.
    await choose("#diagnostic-kind", "DNS policy");
    await choose("#diagnostic-dns-class", "CH");
    await choose("#diagnostic-dns-rcode", "3 · NXDOMAIN");
    await js(`document.querySelector("#diagnostic-target").value = "example.com";
      document.querySelector("#diagnostic-dns-upstream").value = "alidns";
      document.querySelector("#diagnostic-dns-answer-ips").value = "203.0.113.10, 2001:db8::10";
      document.querySelector("#diagnostic-form").requestSubmit()`);
    await until('document.querySelector(".trace-result") !== null');
    assert.deepEqual(lastRequest().body.dns, { name: "example.com", type: "A", class: "CH", upstream: "alidns", answer_ips: ["203.0.113.10", "2001:db8::10"], rcode: 3 });
    await choose("#diagnostic-kind", "HTTP plugins");
    assert.equal(await js('document.querySelector("#diagnostic-resolve-field").hidden'), false, "HTTP plugins exposes destination IP lookup mode");
    await js('document.querySelector("#diagnostic-target").value = "https://example.com/path"; document.querySelector("#diagnostic-ip").value = ""; document.querySelector("#diagnostic-form").requestSubmit()');
    await until('document.querySelector(".trace-result") !== null');
    assert.equal(lastRequest().body.kind, "plugins");
    assert.equal(lastRequest().body.resolve, true, "HTTP plugins auto-resolves destination IP when blank in auto mode");
  });

  await test("diagnostics use analysis-specific summaries and expand primary details by default", async () => {
    await visit("explain");
    const cases: [string, string, Partial<FixtureResult>, string][] = [
      ["domain", "example.com", { domains: [{ domain: "example.com", ip: "198.51.100.10", resident: true, source: "registry" }, { domain: "example.com", ip: "198.51.100.11", resident: false, source: "registry" }] }, "2 cached domain records"],
      ["plugins", "https://example.com", {
        domains: [{ domain: "example.com", ip: "198.51.100.10", resident: true, source: "registry" }, { domain: "example.com", ip: "198.51.100.11", resident: false, source: "registry" }],
        steps: [{ id: "http/disabled", stage: "mitm", expression: "HTTP interception", status: "inactive", match: "miss", reason: "http_disabled" }],
      }, "HTTP interception is disabled."],
      ["dns", "example.com", { steps: [{ id: "dns/1", stage: "dns_request", expression: "domain(example.com) -> alidns", status: "selected", match: "match", reason: "rule_match" }] }, "DNS policy evaluated"],
    ];
    for (const [kind, value, extra, headline] of cases) {
      fixture.explanation = {
        schema: 1, generation: 7, observed_at: "2026-10-09T00:00:00Z",
        context: kind === "plugins" ? [{ name: "destination.domain", value: "example.com", source: "input" }, { name: "destination.ip", value: "198.51.100.10", source: "cache" }] : [],
        current: { decision: { complete: true, verdict: "analysis", mark: 0, must: false }, steps: [], domains: [], outbounds: [], notes: [], ...extra },
      };
      await choose("#diagnostic-kind", { domain: "Cached domain records", plugins: "HTTP plugins", dns: "DNS policy" }[kind]!);
      await js(`document.querySelector("#diagnostic-target").value = ${JSON.stringify(value)}; document.querySelector("#diagnostic-form").requestSubmit()`);
      await until('document.querySelector(".trace-outcome h3") !== null');
      assert.equal(await js('document.querySelector(".trace-outcome h3").textContent'), headline);
      if (kind === "domain") {
        assert.match(await js('document.querySelector(".trace-facts").textContent'), /Present in kernel1/);
        assert.equal(await js('document.querySelector(".trace-domain-evidence > .disclosure-trigger").getAttribute("aria-expanded")'), "true", "domain check expands cached records by default");
      }
      if (kind === "plugins") {
        assert.equal(await js('document.querySelector(".trace-rule-list > .disclosure-trigger").getAttribute("aria-expanded")'), "true", "HTTP plugins check expands rule trace by default");
        assert.equal(await js('document.querySelector(".trace-domain-evidence > .disclosure-trigger").getAttribute("aria-expanded")'), "false", "secondary domain evidence stays collapsed in HTTP plugins check");
        assert.match(await js('document.querySelector(".trace-facts").textContent'), /198\.51\.100\.10/);
        assert.match(await js('document.querySelector("#diagnostic-ip-candidates").textContent'), /Cached IPs \(2\)/, "HTTP plugins shares cached IP switcher beside Destination IP");
      }
      if (kind === "dns") {
        assert.equal(await js('document.querySelector(".trace-rule-list > .disclosure-trigger").getAttribute("aria-expanded")'), "true", "DNS policy check expands rule trace by default");
      }
      assert.equal(await js('[...document.querySelectorAll(".explanation .disclosure-trigger")].find(el => el.textContent.includes("Technical details")).getAttribute("aria-expanded")'), "false", "Technical details stays collapsed by default");
    }
  });

  await test("React diagnostics keep context reads independent and reject outdated explanations", async () => {
    await visit("explain");
    const held = { started: deferred(), release: deferred() };
    fixture.nextExplanation = held;
    try {
      await js('document.querySelector("#diagnostic-target").value = "198.51.100.10:443"; document.querySelector("#diagnostic-form").requestSubmit()');
      await held.started.promise;
      await setDisclosure(".diagnostic-advanced");
      await js('document.querySelector("#diagnostic-context").click()');
      await until('document.querySelector("#diagnostic-context-view").textContent.includes("[request]")');
      assert.equal(await js('document.querySelector("#diagnostic-run").disabled'), true);
      await choose("#diagnostic-kind", "DNS policy");
      await until('!document.querySelector("#diagnostic-run").disabled');
      await js('document.querySelector("#diagnostic-target").value = "example.com"; document.querySelector("#diagnostic-form").requestSubmit()');
      await until('document.querySelector("#diagnostic-result").textContent.includes("Analysis: dns")');
      held.release.resolve();
      await delay(100);
      assert.equal(await js('document.querySelector("#diagnostic-result").textContent.includes("Analysis: flow")'), false);
      assert.equal(await js('document.querySelector("#diagnostic-run").disabled'), false);
      assert.equal(await js('document.querySelector("#diagnostic-target").value'), "example.com");
    } finally { held.release.resolve(); }
  });

  await test("React diagnostics invalidate completed and pending results after runtime changes", async () => {
    await visit("explain");
    for (const change of ["mitm", "generation", "managed"] as const) {
      await js('document.querySelector("#diagnostic-target").value = "198.51.100.10:443"; document.querySelector("#diagnostic-form").requestSubmit()');
      await until('document.querySelector("#diagnostic-result").textContent.includes("Analysis: flow")');
      const apply = async () => {
        if (change === "mitm") fixture.device.mitm = { enabled: !fixture.device.mitm?.enabled, override: null, default: !fixture.device.mitm?.enabled, ca_fingerprint: "test-ca" };
        else if (change === "generation") fixture.generation = (fixture.generation ?? 7) + 1;
        else {
          await pickManagedDevice("02:00:00:00:00:99");
          await until('document.querySelector("#overview-managed-set-0") && document.querySelector(".overview-managed-result").ariaBusy === "false"');
          const joined = await js<string>('document.querySelector("#overview-managed-set-0").getAttribute("aria-checked")');
          await js('document.querySelector("#overview-managed-set-0").click()');
          await until(`document.querySelector("#overview-managed-set-0")?.getAttribute("aria-checked") === "${joined === "true" ? "false" : "true"}" && !document.querySelector(".overview-managed-result").ariaBusy?.includes("true")`);
          await visit("explain");
          return;
        }
        await js('document.querySelector("#refresh").click()');
        await ready();
      };
      await apply();
      await until('document.querySelector("#diagnostic-result").textContent === ""');
      const held = { started: deferred(), release: deferred() };
      fixture.nextExplanation = held;
      try {
        await js('document.querySelector("#diagnostic-form").requestSubmit()');
        await held.started.promise;
        await apply();
        held.release.resolve();
        await delay(100);
        assert.equal(await js('document.querySelector("#diagnostic-result").textContent'), "");
        assert.equal(await js('document.querySelector("#diagnostic-run").disabled'), false);
      } finally { held.release.resolve(); }
    }
  });

  await test("React diagnostics clear manual work and ignore late errors after access loss", async () => {
    await visit("explain");
    await setDisclosure(".diagnostic-advanced");
    await choose("#diagnostic-scope", "Custom identity");
    const held = { status: 500, started: deferred(), release: deferred() };
    fixture.nextExplanation = held;
    try {
      await js('document.querySelector("#diagnostic-target").value = "198.51.100.10:443"; document.querySelector("#diagnostic-form").requestSubmit()');
      await held.started.promise;
      assert.equal(lastRequest().path, "/api/diagnostics/explain");
      fixture.mode = "denied";
      await js('document.querySelector("#refresh").click()');
      await ready();
      assert.equal(await js('document.querySelector("#diagnostic-form")'), null);
      assert.equal(await js('document.querySelector(\'.page-nav a[href="#explain"]\')'), null);
      assert.match(await js('document.querySelector("#diagnostic-view").textContent'), /Administrator access required/);
      held.release.resolve();
      await delay(100);
      assert.equal(await js('document.querySelector("#diagnostic-result")'), null);
    } finally { held.release.resolve(); }
  });

  await test("LAN guests retain device controls without diagnostic entry points", async () => {
    fixture.mode = "lan";
    fixture.device.mitm = { enabled: false, override: null, default: false, ca_fingerprint: "test-ca" };
    await page("#explain");
    assert.equal(await js('document.querySelector("#diagnostic-form")'), null);
    assert.equal(await js('document.querySelector(\'.page-nav a[href="#explain"]\')'), null);
    assert.match(await js('document.querySelector("#diagnostic-view").textContent'), /Administrator access required/);
    await visit("overview");
    assert.equal(await js('document.querySelectorAll("#sets .client-toggle").length'), 2);
    assert.equal(await js('document.querySelectorAll("#sets .set-details").length'), 0);
    assert.equal(await js('document.querySelector("#sets .status-banner[data-tone=warning]")?.textContent'), "Changes may interrupt active connections.");
    assert.match(await js('document.querySelector("#mitm .status-banner[data-tone=warning]")?.textContent'), /Install and trust the CA certificate first/);
    for (const width of [280, 390, 1280]) {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: width < 500 });
      assert.equal(await js('document.querySelector("#jump-device-settings").checkVisibility()'), width < 500);
      if (width === 390) {
        assert.ok(await js('document.querySelector("#jump-device-settings").getBoundingClientRect().top < document.querySelector("#page-title").getBoundingClientRect().bottom'), "device settings shares the phone title row");
      }
      if (width < 500) {
        await js('document.querySelector("#jump-device-settings").click()');
        assert.equal(await js('document.activeElement.id'), "device-setting-title");
        assert.equal(await js('document.activeElement.getBoundingClientRect().top < innerHeight'), true);
      }
      assert.deepEqual(await js('[...document.querySelectorAll("#sets .set-row")].map(row => Math.round(row.getBoundingClientRect().right - row.querySelector(".client-toggle").getBoundingClientRect().right))'), [0, 0], `no empty details column at ${width}px`);
      await elementShot(".device-settings", `dae-web-guest-settings-${width}`);
    }
    assert.equal(await js('document.querySelector("#device-traffic").checkVisibility()'), true);
    await js('document.querySelector("#api-key").value = "test-key"; document.querySelector("#login-form").requestSubmit()');
    await ready();
    await until('document.querySelector("#access-title").textContent === "Administrator"');
    assert.equal(await js('document.querySelectorAll("#sets .set-details").length'), 2);
    await visit("explain");
    assert.equal(await js('document.querySelector("#diagnostic-form").checkVisibility()'), true);
  });

  await test("logout discards pending current-device explanations and routing impact", async () => {
    fixture.mode = "admin_key";
    await page();
    await js('document.querySelector("#api-key").value = "test-key"; document.querySelector("#login-form").requestSubmit()');
    await ready();
    await until('document.querySelector("#access-title").textContent === "Administrator"');
    const explanation = { started: deferred(), release: deferred() }, impact = { started: deferred(), release: deferred() };
    fixture.nextImpact = impact;
    fixture.nextExplanation = explanation;
    try {
      await setDisclosure('.set-row[data-name="internal/work"] .set-details', true);
      await impact.started.promise;
      await visit("explain");
      await js('document.querySelector("#diagnostic-target").value = "198.51.100.10:443"; document.querySelector("#diagnostic-form").requestSubmit()');
      await explanation.started.promise;
      assert.equal(lastRequest().path, "/api/device/diagnostics/explain");
      await js('document.querySelector("#logout").click()');
      await ready();
      assert.equal(await js('document.querySelector("#diagnostic-form")'), null);
      assert.equal(await js('document.querySelectorAll("#sets .set-details").length'), 0);
      explanation.release.resolve(); impact.release.resolve();
      await delay(100);
      assert.equal(await js('document.querySelector("#diagnostic-result")'), null);
      assert.equal(await js('document.querySelector(".impact-content")'), null);
      await js('document.querySelector("#api-key").value = "test-key"; document.querySelector("#login-form").requestSubmit()');
      await ready();
      await until('document.querySelector("#diagnostic-form") !== null');
      assert.equal(await js('document.querySelector("#diagnostic-result").textContent'), "");
      assert.equal(await js('document.querySelector(".impact-content")'), null);
    } finally { explanation.release.resolve(); impact.release.resolve(); }
  });

  await test("React client impact reloads changed membership and discards the old response", async () => {
    const held = { started: deferred(), release: deferred() };
    fixture.nextImpact = held;
    try {
      await setDisclosure('.set-row[data-name="internal/work"] .set-details', true);
      await held.started.promise;
      fixture.device.sets[0].joined = true;
      await js('document.querySelector("#refresh").click()');
      await ready();
      await until('document.querySelector(".impact-content").textContent.includes("Change: On → Off")');
      held.release.resolve();
      await delay(100);
      assert.match(await js('document.querySelector(".impact-content").textContent'), /Change: On → Off/);
      await js('document.querySelector(".impact-content .compare-target").click()');
      assert.equal(await js('document.querySelector("#diagnostic-comparison").textContent'), "Leave Work network");
      fixture.device.mac = "02:00:00:00:00:09";
      await js('document.querySelector("#refresh").click()');
      await ready();
      assert.equal(await js('document.querySelector(".set-details > .disclosure-trigger").getAttribute("aria-expanded")'), "false");
      assert.equal(await js('document.querySelector("#diagnostic-comparison").textContent'), "Current settings");
    } finally { held.release.resolve(); }
  });

  await test("React managed devices cannot restore data after access is revoked", async () => {
    const held = { started: deferred(), release: deferred() };
    fixture.nextManagedDevice = held;
    try {
      await pickManagedDevice("02:00:00:00:00:99");
      await held.started.promise;
      fixture.mode = "denied";
      await js('document.querySelector("#refresh").click()');
      await ready();
      assert.equal(await js('document.querySelector("#overview-device-picker-trigger")'), null);
      held.release.resolve();
      await delay(100);
      assert.equal(await js('document.querySelector(".overview-managed-result")'), null);
      fixture.mode = "admin";
      await js('document.querySelector("#refresh").click()');
      await ready();
      assert.equal(await js('document.querySelector(".overview-managed-result")'), null);
      assert.equal(await js('document.querySelector("#overview-device-picker-trigger").checkVisibility()'), true);
    } finally { held.release.resolve(); }
  });

  await test("actions restore keyboard focus after disabling or replacing controls", async () => {
    await openPicker();
    await js('document.querySelector(".test-node").focus(); document.querySelector(".test-node").click()');
    await ready();
    assert.equal(await js('document.querySelector(".node-popover").contains(document.activeElement)'), true, "Probe lost focus outside the popup");
    await key("Escape", 27);
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await visit("overview");
    await js('document.querySelector(".client-toggle [role=switch]").focus(); document.querySelector(".client-toggle [role=switch]").click()');
    await ready();
    assert.equal(await js('document.activeElement.getAttribute("aria-label")'), "Work network");
    fixture.device.mitm = { enabled: false, override: null, default: false, ca_fingerprint: "test-ca" };
    await js('document.querySelector("#refresh").focus(); document.querySelector("#refresh").click()');
    await ready();
    assert.equal(await js('document.activeElement.id'), "refresh");
    // The router default is one of three choices and shows its current value.
    assert.equal(await js('document.querySelector("#mitm-choice").textContent'), "Router default (Off)");
    assert.deepEqual(await optionLabels("#mitm-choice"), ["Router default (Off)", "On", "Off"]);
    await choose("#mitm-choice", "On");
    await ready();
    assert.deepEqual(lastRequest(), { method: "PUT", path: "/api/device/mitm", body: { enabled: true } });
    assert.equal(await js('document.activeElement.id'), "mitm-choice");
    assert.match(await js('document.querySelector("#message").textContent'), /HTTPS modules turned on/);
    await choose("#mitm-choice", "Router default (Off)");
    await ready();
    assert.deepEqual(lastRequest(), { method: "DELETE", path: "/api/device/mitm", body: {} });
    assert.equal(await js('document.activeElement.id'), "mitm-choice");
    assert.equal(fixture.device.mitm.override, null);
  });

  await test("managing a device requires a selection and keeps it when the directory reorders", async () => {
    fixture.l3 = true;
    fixture.certificate = { name: "Router CA", fingerprint: "test-ca" };
    const first = "02:00:00:00:00:aa", second = "02:00:00:00:00:bb";
    fixture.knownDevices = [first, second].map((mac, index) => ({
      mac, active: true, active_flows: 2 - index, ips: [], client_sets: [],
      mitm_override: null, upload_rate_bps: 0, download_rate_bps: 0,
    }));
    await page("#overview");
    await until('document.querySelector("#overview-managed-device").textContent.includes("Select a known device")');
    assert.equal(await js('document.querySelector(".overview-managed-result")'), null);
    assert.equal(await js('document.querySelector("#certificate-panel").checkVisibility()'), true);
    await pickManagedDevice(first);
    const selected = 'document.querySelector(".managed-device-header code")?.textContent';
    await until(selected + ' === "' + first + '"');
    assert.equal(await js('document.querySelector("#overview-device-picker [data-return-self]")'), null, "IP-only sessions have no local device to return to");
    fixture.knownDevices[1]!.active_flows = 10;
    await js('document.querySelector("#overview-device-picker-trigger").click()');
    await until(`document.querySelector(".known-device-popover [data-device-option]")?.dataset.deviceOption === "${second}"`);
    await key("Escape", 27);
    assert.equal(await js(selected), first);
    assert.equal(await js('document.querySelector("#certificate-panel").checkVisibility()'), true);
  });

  await test("restricted Observe deep links return to Overview and Explain keeps a visible back link", async () => {
    fixture.mode = "admin_key";
    await page("#observe/traffic");
    await until('location.hash === "#overview" && document.querySelector("#overview-page").checkVisibility()');
    assert.equal(await js('document.querySelector("#page-navigation").hidden'), true);
    await page("#explain");
    await until('document.querySelector(".page-nav a")?.checkVisibility()');
    assert.equal(await js('document.querySelectorAll(".page-nav a").length'), 1);
    await visit("overview");
    assert.equal(await js('document.querySelector("#page-navigation").hidden'), true);
  });

  await test("administrator device management uses the specified MAC", async () => {
    const configWrites = () => fixture.requests.filter(req => req.path !== "/api/certificate/tests");
    fixture.certificate = { name: "Test CA", fingerprint: "test-ca" };
    fixture.device.mitm = { enabled: true, override: null, default: true, ca_fingerprint: "test-ca" };
    await pickManagedDevice("02:00:00:00:00:99");
    await until('document.querySelector("#overview-managed-set-0") !== null');
    await elementShot(".device-settings", "dae-web-managed-device");
    assert.deepEqual(await js('[document.querySelector("#overview-managed-set-0").getAttribute("aria-checked"), document.querySelector(".managed-set-state").textContent, document.querySelector("#overview-managed-mitm-choice").textContent]'), ["false", "Off", "Router default"]);
    // A membership switch saves for the specified MAC and keeps focus on the switch.
    await js('document.querySelector("#overview-managed-set-0").focus(); document.querySelector("#overview-managed-set-0").click()');
    await until('document.querySelector("#overview-managed-set-0").getAttribute("aria-checked") === "true" && document.querySelector(".overview-managed-result").getAttribute("aria-busy") === "false"');
    assert.deepEqual(configWrites().at(-1), { method: "PUT", path: "/api/clients/internal%2Fwork/members/02%3A00%3A00%3A00%3A00%3A99", body: {} });
    assert.equal(fixture.device.sets[0].joined, false, "this device's own membership is unchanged");
    assert.equal(await js('document.activeElement.id'), "overview-managed-set-0");
    assert.equal(await js('document.querySelector(".managed-set-state").textContent'), "On");
    await js('document.querySelector("#overview-managed-set-0").click()');
    await until('document.querySelector("#overview-managed-set-0").getAttribute("aria-checked") === "false" && document.querySelector(".overview-managed-result").getAttribute("aria-busy") === "false"');
    assert.deepEqual(configWrites().at(-1), { method: "DELETE", path: "/api/clients/internal%2Fwork/members/02%3A00%3A00%3A00%3A00%3A99", body: {} });
    await call("Emulation.setDeviceMetricsOverride", { width: 320, height: 660, deviceScaleFactor: 1, mobile: true });
    await call("Emulation.setTouchEmulationEnabled", { enabled: true });
    try {
      // The HTTPS module choice sets or clears the device override with the CA fingerprint.
      await choose("#overview-managed-mitm-choice", "On");
      await until('document.querySelector(".overview-managed-result").getAttribute("aria-busy") === "false"');
      assert.deepEqual(configWrites().at(-1), { method: "PUT", path: "/api/devices/02%3A00%3A00%3A00%3A00%3A99/mitm", body: { enabled: true } });
      assert.equal(fixture.managed?.mitm_override, true);
      assert.equal(await js('document.activeElement.id'), "overview-managed-mitm-choice");
      await choose("#overview-managed-mitm-choice", "Router default");
      await until('document.querySelector(".overview-managed-result").getAttribute("aria-busy") === "false"');
      assert.deepEqual(configWrites().at(-1), { method: "DELETE", path: "/api/devices/02%3A00%3A00%3A00%3A00%3A99/mitm", body: {} });
      assert.equal(fixture.managed?.mitm_override, null);
      const back = "#overview-device-picker [data-return-self]";
      const target = await js<{left: number; right: number; height: number}>(`document.querySelector("${back}").getBoundingClientRect().toJSON()`);
      assert.ok(target.left >= 0 && target.right <= 320 && target.height >= 44, `return action fits a narrow touch screen: ${JSON.stringify(target)}`);
      if (process.env.SCREENSHOT_DIR) {
        await js(`document.querySelector("${back}").scrollIntoView({block: "center"})`);
        const shot = await call("Page.captureScreenshot", { captureBeyondViewport: false });
        await writeFile(join(process.env.SCREENSHOT_DIR, "dae-web-managed-device-return-mobile.png"), Buffer.from(shot.data, "base64"));
      }
      const mutations = configWrites().length;
      await tap(back);
      await until('document.querySelector("#overview-self-device").checkVisibility() && !document.querySelector(".overview-managed-result")');
      assert.equal(await js(`document.querySelector("${back}")`), null);
      assert.match(await js('document.querySelector("#overview-device-picker-trigger").textContent'), /This device/);
      assert.equal(await js('document.activeElement.id'), "overview-device-picker-trigger");
      assert.equal(configWrites().length, mutations, "returning changes only the displayed device");
    } finally {
      await call("Emulation.setTouchEmulationEnabled", { enabled: false });
    }
    fixture.mode = "denied";
    await js('document.querySelector("#refresh").click()');
    await ready();
    assert.equal(await js('document.querySelector("#overview-device-picker-trigger")'), null);
    assert.equal(await js('document.querySelector(".overview-managed-result")'), null);
  });

  await test("LAN and user access can read global status and browse candidates without administration", async () => {
    for (const role of ["lan", "user_key"] as const) {
      fixture.mode = role;
      fixture.proxied = role === "user_key";
      await page();
      await until('document.querySelector("#daemon-version").textContent.includes("test-daemon")');
      assert.equal(await js('document.querySelector("#access-title").textContent'), role === "lan" ? "LAN Access" : "User");
      assert.equal(await js('document.querySelector("#login-form").checkVisibility()'), role === "lan");
      assert.equal(await js('document.querySelector("#logout").checkVisibility()'), role === "user_key");
      assert.equal(await js('document.querySelector("#device-identity").checkVisibility()'), true);
      assert.equal(await js('document.querySelector("#identity").innerText'), role === "lan" ? fixture.device.source_ip : "Unavailable");
      assert.equal(await js('document.querySelector("#device-mac").innerText'), role === "lan" ? fixture.device.mac : "Unavailable");
      assert.equal(await js('document.querySelector("#page-navigation").hidden'), true, "non-admin hides single-item navigation pill");
      if (role === "user_key") {
        assert.equal(await js('document.querySelector("#refresh").innerText'), "Refresh");
        assert.equal(await js('document.querySelector("#logout").innerText'), "Log out");
        for (const [width, theme] of [[280, "light"], [320, "light"], [768, "light"], [1440, "dark"]] as const) {
          await call("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: width < 500 });
          await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
          assert.equal(await js(`(() => {
            const rect = selector => document.querySelector(selector).getBoundingClientRect();
            const refresh = rect("#refresh"), logout = rect("#logout");
            const title = rect("#access-title"), center = r => (r.top + r.bottom) / 2;
            return Math.abs(logout.right - rect(".page-header").right) < 1
              && (innerWidth < 768 ? logout.bottom < refresh.top && title.right < logout.left
                : refresh.right < logout.left && Math.abs(center(refresh) - center(logout)) < 1);
          })()`), true, `header actions align cleanly for non-admin user at ${width}px`);
          await elementShot(".page-header", `dae-web-user-${width}`);
        }
      }
      assert.match(await js('document.querySelector("#daemon-version").textContent'), /test-daemon/);
      assert.equal(await js('document.querySelector("#overview-device-picker-trigger")'), null);
      assert.equal(await js(`(() => {
        const row = document.querySelector("#selectors .selector-row");
        const control = row.querySelector(".selector-control").getBoundingClientRect();
        const picker = row.querySelector(".node-picker").getBoundingClientRect();
        return Math.abs(picker.right - control.right) < 1 && !row.querySelector(".selector-actions").checkVisibility();
      })()`), true, "non-admin selectors collapse empty action space and align full width");
      await js('document.querySelector("#selectors .node-picker").click()');
      await until('document.querySelector(".node-search input") !== null');
      assert.equal(await js('[...document.querySelectorAll(".select-node")].every(button => button.disabled)'), true);
      assert.equal(await js('[...document.querySelectorAll(".test-node, .test-all, .test-selected, .reset")].every(button => !button.checkVisibility())'), true);
      await key("Escape", 27);
    }
  });

  await test("HTTP pages have no key login or runtime API target switch", async () => {
    const savedOrigin = origin;
    origin = origin.replace("https:", "http:");
    fixture.mode = "admin_key";
    try {
      await page();
      assert.equal(await js('document.querySelector("#login-form, #api-key, #api-address-form, #mitm-choice")'), null);
      assert.match(await js('document.querySelector("main").textContent'), /Certificate setup/);
      assert.equal(await js('document.querySelector("main a").protocol'), "https:");
      assert.match(await js('document.querySelector("#controls").textContent'), /Could not load the router’s CA/);
      fixture.mode = "lan";
      fixture.certificate = { name: "Router CA", fingerprint: "browser-ca" };
      await js('document.querySelector("#controls button").click()');
      await ready();
      assert.match(await js('document.querySelector("#controls").textContent'), /SHA-256 fingerprint/);
      fixture.certificate.fingerprint = "rotated-ca";
      await js('document.querySelector("#test-certificate").click()');
      await ready();
      assert.match(await js('document.querySelector("#certificate-trust-result").textContent'), /different CA fingerprint.*verify the fingerprint on your router/);
      await page();
      await js('document.querySelector("#test-certificate").click()');
      await ready();
      assert.equal(await js('document.querySelector("#certificate-trust-result").textContent'), "CA trusted by this browser");
      await elementShot("main", "dae-web-http-setup");
    } finally {
      origin = savedOrigin;
    }
  });

  await test("API key login fits the LAN toolbar across viewport sizes", async () => {
    fixture.mode = "lan";
    await page();
    await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
    for (const width of [320, 768, 1024, 1280]) {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: width < 500 });
      assert.equal(await js('document.documentElement.scrollWidth <= document.documentElement.clientWidth'), true, `guest controls fit at ${width}px`);
      assert.equal(await js(`(() => {
        const rect = selector => document.querySelector(selector).getBoundingClientRect();
        const input = rect("#api-key"), login = rect("#login"), header = rect(".page-header"), refresh = rect("#refresh");
        const center = r => (r.top + r.bottom) / 2;
        return input.width > 0 && input.left >= header.left && input.right < login.left && Math.abs(login.right - header.right) < 1
          && Math.abs(center(input) - center(login)) < 1
          && (innerWidth < 768 ? input.top > rect(".device-identity").bottom
            : refresh.right < input.left && Math.abs(center(login) - center(refresh)) < 1);
      })()`), true, `login stays together at the toolbar edge at ${width}px`);
      await elementShot(".page-header", `dae-web-login-${width}`);
      if (width >= 768) {
        assert.equal(await js(`(() => {
          const el = document.querySelector("#access-description");
          return el.getBoundingClientRect().height < parseFloat(getComputedStyle(el).lineHeight) * 1.6;
        })()`), true, `access description stays on one line at ${width}px`);
      } else {
        assert.equal(await js(`(() => {
          const title = document.querySelector("#page-title").getBoundingClientRect();
          const badge = document.querySelector("#access-title").getBoundingClientRect();
          return Math.abs(title.top - badge.top) < 6;
        })()`), true, `title and access badge share one row at ${width}px`);
      }
    }
  });

  await test("Cookie login, expired session and delayed reads after logout", async () => {
    fixture.mode = "admin_key";
    await page();
    const localBefore = await js('Object.entries(localStorage).sort()');
    assert.equal(await js('document.querySelector("#login-form").hidden'), false);
    await js('document.querySelector("#api-key").value = "wrong"; document.querySelector("#login-form").requestSubmit()');
    await ready();
    assert.equal(await js('document.querySelector("#message").dataset.tone'), "error");
    assert.equal(await js('document.activeElement.id'), "api-key");
    await js('document.querySelector("#api-key").value = "test-key"; document.querySelector("#login-form").requestSubmit()');
    await ready();
    assert.equal(await js('document.querySelector("#access-title").textContent'), "Administrator");
    assert.equal(await js('document.querySelector("#api-key").value'), "");
    assert.equal(await js('document.querySelector("#login-form").checkVisibility()'), false);
    assert.equal(await js('document.querySelector("#logout").checkVisibility()'), true);
    assert.equal(await js('document.activeElement.id'), "refresh");
    assert.equal(await js('document.cookie'), "", "HttpOnly session is not script-readable");
    assert.deepEqual(await js('Object.entries(localStorage).sort()'), localBefore, "login leaves persistent preferences untouched");
    assert.equal(await js('Object.entries(sessionStorage).some(([key, value]) => !key.startsWith("dae.observe.v1/") || value.includes("session-valid") || value.includes("test-key"))'), false, "only scoped observation metadata enters the tab store");
    const cookies = await call("Network.getCookies", { urls: [origin] });
    const session = cookies.cookies.find(cookie => cookie.name === "__Host-dae-session");
    assert.ok(session?.httpOnly && session.secure && session.sameSite === "Strict" && session.path === "/");
    await page();
    assert.equal(await js('document.querySelectorAll(".selector-row").length'), 4);
    const read = { started: deferred(), release: deferred() };
    fixture.nextRead = read;
    await read.started.promise;
    await js('document.querySelector("#logout").click()');
    await ready();
    read.release.resolve();
    await delay(200);
    assert.ok(fixture.requests.some(request => request.path === "/api/session" && request.method === "DELETE"));
    assert.equal((await call("Network.getCookies", { urls: [origin] })).cookies.some(cookie => cookie.name === "__Host-dae-session"), false);
    assert.equal(await js('document.querySelectorAll(".selector-row").length'), 0);
    assert.equal(await js('document.querySelector("#login-form").hidden'), false);
    assert.equal(await js('document.activeElement.id'), "api-key");
    assert.equal(await js('document.querySelector("#logout").checkVisibility()'), false);
    assert.equal(await js('Object.keys(sessionStorage).some(key => key.startsWith("dae.observe."))'), false);
    await js('document.querySelector("#api-key").value = "test-key"; document.querySelector("#login-form").requestSubmit()');
    await ready();
    fixture.sessionExpired = true;
    await until('document.querySelector("#updated").textContent === "Login required"');
    assert.equal(await js('document.querySelectorAll(".selector-row").length'), 0);
    assert.equal(await js('document.querySelector("#selectors-locked").checkVisibility()'), false);
    assert.match(await js('document.querySelector("#access-description").textContent'), /saved session is no longer valid/);
    fixture.mode = "lan";
    await page();
    assert.equal(await js('document.querySelector("#logout").innerText'), "Clear session");
    await js('document.querySelector("#logout").click()');
    await ready();
    assert.equal(await js('document.querySelector("#access-title").textContent'), "LAN Access");
    assert.equal((await call("Network.getCookies", { urls: [origin] })).cookies.some(cookie => cookie.name === "__Host-dae-session"), false);
  });

  await test("Guest tabs recover after another tab logs in or renews the session", async () => {
    fixture.mode = "admin_key";
    await page();
    assert.equal(await js('document.querySelector("#access-title").textContent'), "Guest");
    assert.deepEqual(await js(`performance.getEntriesByType("resource").filter(entry =>
      /\\/(?:filter|stream|session-history|panel-metadata)-[^/]+\\.js$/.test(new URL(entry.name).pathname)).map(entry => entry.name)`), [],
      "guest startup leaves Observe filters, stream and history unloaded");
    await withTab(async other => {
      await call("Page.bringToFront");
      for (const method of ["PUT", "DELETE", "PUT"]) {
        const status = await other.js(`fetch("/api/session", { method: ${JSON.stringify(method)}, credentials: "include", headers: { "X-Dae-API": "1", Authorization: "Bearer test-key" } }).then(response => response.status)`);
        assert.equal(status, method === "PUT" ? 200 : 204);
        await until(`document.querySelector("#access-title").textContent === "${method === "PUT" ? "Administrator" : "Guest"}" && document.querySelectorAll(".selector-row").length === ${method === "PUT" ? 4 : 0}`);
      }
    });
  });

  await test("forbidden LAN access is not presented as a missing login", async () => {
    fixture.mode = "denied";
    await page();
    assert.equal(await js('document.querySelector("#access-description").textContent'), "Direct LAN access required");
    assert.equal(await js('document.querySelector("#access-required").textContent'), "Access denied");
    assert.equal(await js('document.querySelector("#selector-count").textContent'), "Access denied");
    assert.equal(await js('document.querySelectorAll(".selector-row").length'), 0);
  });

  await test("dev:router proxies explicit login and cookies over verified HTTPS", async () => {
    fixture.mode = "admin_key";
    fixture.proxied = true;
    const upstream = origin, previous = process.env;
    let vite;
    try {
      process.env = { ...previous, DAE_API_URL: upstream, DAE_API_CA: join(profile, "root.pem"),
        DAE_DEV_TLS_CERT: join(profile, "leaf.pem"), DAE_DEV_TLS_KEY: join(profile, "leaf.key") };
      vite = await createViteServer({ configFile: fileURLToPath(new URL("../vite.config.ts", import.meta.url)), mode: "router",
        cacheDir: join(profile, "vite-cache"), server: { port: 0 }, logLevel: "silent" });
    } finally { process.env = previous; }
    const headers: IncomingMessage["headers"][] = [];
    const record = (req: IncomingMessage) => { if (req.url === "/api/session" && req.method === "PUT") headers.push(req.headers); };
    httpServer.on("request", record);
    try {
      await vite.listen();
      assert.ok(vite.httpServer);
      origin = `https://127.0.0.1:${serverPort(vite.httpServer)}`;
      // Cold Vite pre-bundling of Kumo subpath chunks can take >10s under parallel worker CPU contention.
      await page("", undefined, 25000);
      assert.deepEqual(await js('fetch("/dae-web.json").then(r => r.json())'), { api_origin: "" });
      assert.equal(await js('fetch("/api/status").then(r => r.status)'), 401);
      await js('document.querySelector("#api-key").value = "test-key"; document.querySelector("#login-form").requestSubmit()');
      await until('document.querySelector("#access-title").textContent === "Administrator"');
      assert.equal(headers.length, 1);
      assert.equal(headers[0]!.host, new URL(upstream).host);
      assert.equal(headers[0]!.origin, origin);
      assert.equal(headers[0]!["sec-fetch-site"], "same-origin");
      assert.equal(headers[0]!["x-dae-proxy"], "1");
      assert.equal(headers[0]!.authorization, "Bearer test-key");
      await page();
      assert.equal(await js('fetch("/api/status").then(r => r.status)'), 200);
      assert.equal(await js('document.cookie'), "");
      await js('document.querySelector("#logout").click()');
      await ready();
      assert.equal(await js('fetch("/api/status").then(r => r.status)'), 401);
      fixture.untrusted = true;
      assert.equal(await js('fetch("/api/status").then(r => r.status)'), 502, "untrusted upstream TLS fails closed");
    } finally {
      origin = upstream;
      httpServer.off("request", record);
      await call("Page.navigate", { url: "about:blank" });
      await vite.close();
    }
  });

  await test("network timeout releases the controls", async () => {
    const read = { started: deferred(), release: deferred() };
    fixture.nextRead = read;
    await js('const timeout = AbortSignal.timeout; AbortSignal.timeout = () => timeout(50); document.querySelector("#refresh").click()');
    await ready();
    assert.equal(await js('document.querySelector("#message").dataset.tone'), "error");
    read.release.resolve();
  });

  await test("plugin status separates compiled types, enabled instances and HTTP activity", async () => {
    fixture.mode = "lan";
    fixture.compiled_plugins = ["http", "unused"];
    fixture.plugins = [
      { id: "paused", type: "http", enabled: true, state: "active", scopes: 0, declared_scopes: 2, destination_rules: 1, http_active: false, http_reason: "mitm_disabled" },
      { id: "future", type: "not-compiled", enabled: false, state: "disabled", scopes: 0, declared_scopes: 0, destination_rules: 0, http_active: false, http_reason: "disabled" },
      { id: "live", type: "http", enabled: true, state: "active", scopes: 1, declared_scopes: 1, destination_rules: 0, http_active: true, http_reason: "" },
    ];
    const read = { started: deferred(), release: deferred() };
    fixture.nextSessionRead = read;
    await js('document.querySelector("#refresh").click()');
    await read.started.promise;
    try {
      await js('window.dispatchEvent(new Event("dae-observe-access-denied")); void 0');
      await until('document.querySelector("#access-title").textContent === "LAN Access"');
    } finally {
      read.release.resolve();
    }
    await ready();
    await js('document.querySelector("#global-tab").click()');
    await until('document.querySelector("#global-status").checkVisibility()');
    await setDisclosure("#global-traffic .plugins-section");
    const text = await js<string>('document.querySelector("#global-traffic .plugins-section").textContent');
    for (const expected of ["Compiled plugins: http, unused", "Enabled; lifecycle: active", "Disabled; lifecycle: disabled", "HTTP: mitm_disabled; scopes (effective/declared): 0/2", "HTTP: active; scopes (effective/declared): 1/1", "future", "not-compiled"]) assert.ok(text.includes(expected), expected);
    fixture.plugins = [];
    await js('document.querySelector("#refresh").click()');
    await ready();
    assert.match(await js<string>('document.querySelector("#global-traffic .plugins-section").textContent'), /Compiled plugins: http, unused.*No plugins configured/s);
  });

  await test("capacity tables distinguish scopes, full behavior and unavailable usage", async () => {
    fixture.tables = [
      { name: "domain-registry", scope: "userspace", on_full: "omit", used: 1048576, limit: 67108864, breakdown: { pairs: 8, domains: 3, ips: 5, ipv4: 4, ipv6: 1, gc: 2, incomplete_buckets: 1, omitted_pairs: 4 } },
      { name: "domain-kernel", scope: "kernel", on_full: "omit", used: 2, limit: 4, candidates: 3, pending: 1 },
      { name: "tcp_flow_map", scope: "kernel", on_full: "evict", used: 16, limit: 16 },
      { name: "udp-sources", scope: "userspace", on_full: "reject", used: 0, limit: 8, error: "read pool: unavailable" },
    ];
    await js('document.querySelector("#refresh").click()');
    await ready();
    await setDisclosure("#global-traffic .tables-section");
    const records = await js<string[]>('[...document.querySelectorAll("#global-traffic .tables-section .status-records > div")].map(row => row.textContent)');
    for (const [index, expected] of [
      ["domain-registry", "Userspace", "Estimated memory: 1 MiB / 64 MiB (1.6%)", "On full: omit", "Pairs: 8", "Domains: 3", "IPs: 5", "IPv4: 4", "IPv6: 1", "GC (pairs): 2", "Incomplete buckets: 1", "Pair omissions: 4"],
      ["domain-kernel", "Kernel", "2 / 4 entries (50.0%)", "On full: omit", "Candidates: 3", "Omitted: 0", "Pending: 1"],
      ["tcp_flow_map", "Kernel", "16 / 16 entries (100.0%)", "On full: evict"],
      ["udp-sources", "Userspace", "Unavailable: read pool: unavailable; limit: 8", "On full: reject"],
    ].entries()) for (const value of expected) assert.ok(records[index].includes(value), value);
    assert.doesNotMatch(records[3], /0\.0%|0 \/ 8/);
    assert.equal(await js('document.querySelectorAll("#global-traffic .tables-section [data-tone=error]").length'), 1, "a full LRU table is not an error");
    fixture.tables[0].error = "read registry count failed";
    fixture.tables[1].error = "read map: permission denied";
    await js('document.querySelector("#refresh").click()');
    await ready();
    const failed = await js<string>('document.querySelectorAll("#global-traffic .tables-section .status-records > div")[1].textContent');
    assert.match(failed, /Unavailable: read map: permission denied/);
    assert.match(failed, /Omitted: unavailable/);
    assert.doesNotMatch(failed, /50\.0%|Omitted: 0/);
    const registry = await js<string>('document.querySelectorAll("#global-traffic .tables-section .status-records > div")[0].textContent');
    assert.match(registry, /Unavailable: read registry count failed; limit: 64 MiB/);
    assert.match(registry, /Domains: 3.*GC \(pairs\): 2/);
    assert.doesNotMatch(registry, /1\.6%|1 MiB \/ 64 MiB/);
    fixture.tables = [];
  });

  await test("global table alerts respect the API outside the collapsed table", async () => {
    fixture.mode = "lan";
    const detail = { pairs: 8, domains: 3, ips: 5, ipv4: 4, ipv6: 1, gc: 2, incomplete_buckets: 0, omitted_pairs: 4 };
    const registry: Fixture["tables"][number] = { name: "domain-registry", scope: "userspace", on_full: "omit", used: 1000, limit: 1000, breakdown: detail };
    const kernel: Fixture["tables"][number] = { name: "domain-kernel", scope: "kernel", on_full: "omit", used: 4, limit: 4, candidates: 5, pending: 1 };
    const pool: Fixture["tables"][number] = { name: "udp-sources", scope: "userspace", on_full: "reject", used: 1, limit: 8 };
    fixture.tables = [registry, kernel, pool];
    const notices = '[...document.querySelectorAll("#global-traffic .table-alert .status-banner")]';
    const refresh = async () => { await js('document.querySelector("#refresh").click()'); await ready(); };
    await page();
    assert.equal(await js('document.querySelector("#access-title").textContent'), "LAN Access");
    await js('document.querySelector("#global-tab").click()');
    await until('document.querySelector("#global-status").checkVisibility()');
    assert.equal(await js(`${notices}.length`), 0, "usage and fallback counters do not create client-side alerts");
    await setDisclosure("#global-traffic .tables-section", false);
    pool.alert = { level: "warning", message: "Pool warning from API" };
    kernel.alert = { level: "degraded", message: "Domain coverage reduced" };
    await refresh();
    assert.equal(await js('document.querySelector("#global-tab").textContent'), "All devices (2)");
    assert.deepEqual(await js(`${notices}.map(node => [node.dataset.tone, node.textContent])`), [
      ["error", "Degraded: domain-kernelDomain coverage reduced"],
      ["warning", "Warning: udp-sourcesPool warning from API"],
    ]);
    assert.equal(await js(`${notices}.every(node => node.checkVisibility() && !node.closest(".tables-section"))`), true);
    assert.equal(await js('document.querySelector("#device-traffic .table-alert") === null'), true);

    registry.error = "registry read failed";
    registry.alert = { level: "warning", message: "Registry usage unavailable" };
    await refresh();
    assert.deepEqual(await js(`${notices}.map(node => node.textContent)`), [
      "Warning: domain-registryRegistry usage unavailable",
      "Degraded: domain-kernelDomain coverage reduced",
      "Warning: udp-sourcesPool warning from API",
    ]);
    fixture.nextGlobalRead = { status: 503, started: deferred() };
    await refresh();
    assert.equal(await js('document.querySelector("#global-tab").textContent'), "All devices (failed)");
    assert.match(await js<string>('document.querySelector("#global-status").textContent'), /Global update failed/);
    assert.equal(await js(`${notices}.length`), 0, "stale warnings do not supersede refresh errors");

    delete registry.error;
    delete registry.alert;
    delete kernel.alert;
    delete pool.alert;
    await refresh();
    assert.equal(await js('document.querySelector("#global-tab").textContent'), "All devices");
    assert.equal(await js(`${notices}.length`), 0, "warnings clear with the authoritative alert");
  });

  await test("global status rejects the prior traffic schema", async () => {
    fixture.statusSchema = 18;
    await page();
    await until('document.querySelector("#global-tab")?.textContent === "All devices (failed)"');
    await js('document.querySelector("#global-tab").click()');
    await until('document.querySelector("#global-status").checkVisibility()');
    assert.match(await js('document.querySelector("#global-status").textContent'), /Global update failed/);
    fixture.statusSchema = 19;
    await js('document.querySelector("#refresh").click()');
    await until('!document.querySelector("#global-status").textContent.includes("Global update failed")');
    assert.equal(await js('document.querySelector("#global-tab").textContent'), "All devices");
  });

  await pollTest("expanded outbound details preserve focus and scrolling across polls", async poll => {
    fixture.groups = [
      { name: "proxy_jp", policy: "min_moving_avg", health: "healthy", connectivity: "available", stats: fixture.stats, nodes: Array.from({ length: 80 }, (_, index) => ({
        name: `Japan premium dedicated connection ${index + 1} → lightsail [IPv6]`, checks_connectivity: true, healthy: true, health: "healthy", stats: { active_connections: 0 },
      })) },
      { name: "direct", target_kind: "builtin", health: "healthy", stats: fixture.stats, nodes: [] },
    ];
    await call("Emulation.setDeviceMetricsOverride", { width: 1366, height: 1000, deviceScaleFactor: 1, mobile: false });
    await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
    await js('document.querySelector("#refresh").click()');
    await ready();
    await js('document.querySelector("#global-tab").click()');
    await until('document.querySelector("#global-status").checkVisibility()');
    assert.deepEqual(await js('[...document.querySelectorAll("#global-traffic .status-sections > .status-section > .disclosure-trigger .disclosure-title")].map(label => label.textContent)'), ["Connection statistics", "Outbounds", "Tables", "Plugins"]);
    assert.equal(await js('document.querySelector("#global-traffic .connection-details > .disclosure-trigger").getAttribute("aria-expanded")'), "true", "desktop widens with connection statistics expanded by default");
    assert.equal(await js('document.querySelector("#global-traffic .outbounds-section > .disclosure-trigger").getAttribute("aria-expanded")'), "true", "desktop widens with outbounds expanded by default");
    assert.equal(await js('document.querySelector("#global-traffic .tables-section > .disclosure-trigger").getAttribute("aria-expanded")'), "false", "tables stay collapsed by default");
    await setDisclosure("#global-traffic .connection-details", false);
    assert.equal(await js('document.querySelector("#global-traffic .outbounds-section > .disclosure-trigger").getAttribute("aria-expanded")'), "true", "outbounds open independently of connection totals");
    assert.equal(await js('document.querySelectorAll("#global-groups .status-nodes li").length'), 0);
    await js('window.openGroup = document.querySelector("#global-groups .status-entry"); openGroup.querySelector(".disclosure-trigger").click(); openGroup.querySelector(".disclosure-trigger").focus()');
    await until('openGroup.querySelectorAll(".status-nodes li").length === 80');
    assert.match(await js<string>('openGroup.querySelector(".connection-metrics").textContent'), /\(100%\)/, "group metrics display inline traffic share percentages");
    assert.equal(await js(`(() => {
      const row = openGroup.querySelector(".status-nodes li"), text = row.firstElementChild, count = row.querySelector(".status-node-count");
      const center = rect => (rect.top + rect.bottom) / 2;
      return Math.abs(center(text.getBoundingClientRect()) - center(count.getBoundingClientRect())) < 2;
    })()`), true, "active connection count is vertically centered on its node row");
    assert.equal(await js(`(() => {
      const items = [...openGroup.querySelectorAll(".status-nodes li")];
      return items.every(li => {
        const s = getComputedStyle(li);
        return s.borderTopWidth === "0px" && s.borderBottomWidth === "0px";
      });
    })()`), true, "scrollable node rows rely on vertical spacing so scroll clipping never leaves a stray hairline");
    assert.equal(await js(`(() => {
      const groups = [...document.querySelectorAll("#global-groups > .status-entry")];
      return getComputedStyle(groups[0]).borderTopWidth === "0px" && getComputedStyle(groups[1]).borderTopWidth === "1px";
    })()`), true, "grouped entries render top hairline separators between visible siblings");
    assert.equal(await js('(() => { const list = document.querySelector("#global-groups .status-nodes"); return list.scrollHeight > list.clientHeight && list.clientHeight <= 320; })()'), true);
    assert.equal(await js('(() => { const settings = document.querySelector(".dashboard-main").getBoundingClientRect(); const controls = document.querySelector("#overview-traffic-controls").getBoundingClientRect(); const status = document.querySelector("#status-view").getBoundingClientRect(); return settings.right < status.left && controls.bottom < status.top && Math.abs(settings.top - controls.top) < 1; })()'), true);
    await js('document.querySelector("#global-groups .status-nodes").scrollTop = 120');
    fixture.groups[0].nodes[0].health = "unknown";
    fixture.groups[0].nodes[1].health = "confirming";
    await poll();
    await until('openGroup.querySelectorAll(".status-node-state")[0].textContent === "Not tested"');
    assert.equal(await js('openGroup.querySelectorAll(".status-node-state")[1].textContent'), "Confirming failure");
    fixture.groups[0].nodes[20].stats.active_connections = 41;
    await poll();
    await until('openGroup.querySelectorAll(".status-nodes li")[20].textContent.includes("41 active")');
    assert.equal(await js('(openGroup.querySelector(".disclosure-trigger").getAttribute("aria-expanded") === "true") && document.activeElement === openGroup.querySelector(".disclosure-trigger")'), true);
    assert.equal(await js('document.querySelector("#global-groups .status-nodes").scrollTop'), 120);
    if (process.env.SCREENSHOT_DIR) {
      await js('document.querySelector("#global-groups .status-nodes").scrollTop = 0; window.scrollTo(0, 0)');
      const image = await call("Page.captureScreenshot", { captureBeyondViewport: true });
      await writeFile(join(process.env.SCREENSHOT_DIR, "dae-web-expanded-status.png"), Buffer.from(image.data, "base64"));
    }
    fixture.groups.reverse();
    await poll();
    await until('document.querySelector("#global-groups").firstElementChild.dataset.name === "direct"');
    assert.equal(await js('openGroup.isConnected && (openGroup.querySelector(".disclosure-trigger").getAttribute("aria-expanded") === "true") && document.activeElement === openGroup.querySelector(".disclosure-trigger")'), true);
    fixture.mode = "admin_key";
    await js('document.querySelector("#refresh").click()');
    await ready();
    assert.equal(await js('document.querySelector("#global-groups")'), null);
  });

  await test("responsive layouts and dark mode keep the popup usable", async () => {
    const checkNodeActions = async (view: string, width: number, height: number) => {
      const bounds = await js<{ visible: boolean; inset: boolean; sized: boolean; labelCentered: boolean; checkCentered: boolean }>(`(() => {
        const row = document.querySelector(".selector-node"), button = row.querySelector(".test-node");
        const card = row.getBoundingClientRect(), choice = row.querySelector(".select-node").getBoundingClientRect(), test = button.getBoundingClientRect();
        const range = document.createRange();
        range.selectNodeContents(button);
        const label = range.getBoundingClientRect();
        const selected = document.querySelector(".selector-node:has(.select-node[aria-pressed=true])");
        const selectedCard = selected?.getBoundingClientRect(), check = selected?.querySelector(".node-check svg")?.getBoundingClientRect();
        return { visible: button.checkVisibility(), sized: test.width >= 64 && test.height >= 36,
          inset: Math.abs((card.top + card.bottom) / 2 - (test.top + test.bottom) / 2) <= 1 &&
            test.top > card.top && test.bottom < card.bottom && test.right < card.right && choice.right <= test.left,
          labelCentered: Math.abs((test.left + test.right) / 2 - (label.left + label.right) / 2) <= 1 &&
            Math.abs((test.top + test.bottom) / 2 - (label.top + label.bottom) / 2) <= 1.5,
          checkCentered: !selectedCard || !check || Math.abs((selectedCard.top + selectedCard.bottom) / 2 - (check.top + check.bottom) / 2) <= 1 };
      })()`);
      assert.ok(bounds.visible, `${view} exposes node testing`);
      assert.ok(bounds.inset, `${view} centers the inset Test button without overlapping node selection at ${width}px`);
      assert.ok(bounds.sized, `${view} provides a Test target at Kumo control height at ${width}px`);
      assert.ok(bounds.labelCentered, `${view} centers the Test button label horizontally and vertically at ${width}px`);
      assert.ok(bounds.checkCentered, `${view} centers the selected node checkmark vertically at ${width}px`);
      if (width === 1280 && height === 960) {
        await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: 0, y: 0 });
        const resting = await js('getComputedStyle(document.querySelector(".selector-node[data-node=node-1]")).backgroundColor');
        const point = await js<{ x: number; y: number }>('(() => { const choice = document.querySelector(".selector-node[data-node=node-1] .select-node"); choice.scrollIntoView({ block: "nearest" }); const rect = choice.getBoundingClientRect(); return { x: rect.x + rect.width / 2, y: rect.y + rect.height / 2 }; })()');
        await call("Input.dispatchMouseEvent", { type: "mouseMoved", ...point });
        await until('document.querySelector(".selector-node[data-node=node-1] .select-node").matches(":hover")');
        assert.notEqual(await js('getComputedStyle(document.querySelector(".selector-node[data-node=node-1]")).backgroundColor'), resting, `${view} highlights the whole hovered row`);
        assert.deepEqual(await js('(() => { const style = getComputedStyle(document.querySelector(".selector-node[data-node=node-1] .select-node")); return [style.backgroundColor, style.backgroundImage]; })()'), ["rgba(0, 0, 0, 0)", "none"], `${view} has no separate partial highlight over the row`);
      }
      if (process.env.SCREENSHOT_DIR && (width === 320 && height === 568 || width === 1280 && height === 960)) {
        const image = await call("Page.captureScreenshot");
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-node-actions-${view}-${width}.png`), Buffer.from(image.data, "base64"));
      }
    };
    fixture.groups = statusGroups(fixture.stats);
    fixture.tables = [{ name: "domain-kernel", scope: "kernel", on_full: "omit", used: 128, limit: 4096, candidates: 130, pending: 1 }];
    fixture.compiled_plugins = ["http"];
    fixture.plugins = [{ id: "request_rules", type: "http", enabled: true, state: "active", scopes: 1, declared_scopes: 1, destination_rules: 0, http_active: true, http_reason: "" }];
    fixture.certificate = { name: "Test CA", fingerprint: "12:34:56:78:".repeat(7) + "12:34:56:78", mitm_test_generation: "layout" };
    fixture.device.mitm = { enabled: false, override: null, default: false, ca_fingerprint: fixture.certificate.fingerprint };
    fixture.selectors[0].name = "Long outbound group name · " + "subscription ".repeat(6);
    fixture.stats.history = {
      upload_bytes_per_second: [300, 500, 420, 1200, 850, 640, 760, 400, 1400, 1100, 900, 700].map(value => value * 1024),
      download_bytes_per_second: [1600, 2400, 1800, 3800, 2900, 3200, 2500, 4100, 3500, 2400, 3000, 3600].map(value => value * 1024),
    };
    await js('document.querySelector("#refresh").click()');
    await ready();
    assert.equal(await js('(document.querySelector(".certificate-disclosure > .disclosure-trigger").getAttribute("aria-expanded") === "true")'), true);
    await delay(250);
    await js(`${toastRoot}?.querySelector("[aria-label=Close]").click()`);
    await until('document.querySelector("#message") === null');
    const viewports: [number, number, "light" | "dark"][] = [
      // Phones, including a short viewport while a keyboard is open.
      [320, 568, "light"], [360, 800, "dark"], [390, 844, "light"], [430, 932, "dark"], [390, 220, "dark"], [844, 390, "dark"],
      // Square windows, foldable screens and portrait tablets.
      [600, 600, "light"], [768, 768, "dark"], [960, 900, "light"], [1024, 1024, "dark"], [1200, 1200, "light"], [768, 1024, "light"],
      // Both sides of the settings/status column boundary.
      [1023, 900, "light"], [1024, 900, "dark"],
      // 4:3 desktop windows and displays.
      [1024, 768, "light"], [1280, 960, "dark"], [1600, 1200, "light"], [1920, 1440, "dark"],
      // 16:9 laptops and desktop displays.
      [1280, 720, "light"], [1366, 768, "dark"], [1600, 900, "light"], [1680, 1050, "light"], [1920, 1080, "dark"], [2560, 1440, "dark"],
    ];
    for (const [width, height, theme] of viewports) {
      await call("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: width < 500 });
      await page();
      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
      const certificateExpanded = width >= 768 && height >= 600;
      await until(`(document.querySelector(".certificate-disclosure > .disclosure-trigger").getAttribute("aria-expanded") === "true") === ${certificateExpanded}`);
      const wideLayout = width >= 1024;
      await until('document.querySelector("#global-tab") !== null');
      await js('document.querySelector("#global-tab").click()');
      await until('document.querySelector("#global-traffic .recharts-surface") !== null');
      await until('document.querySelectorAll(".traffic-chart").length === 1');
      if (width === 390 && height === 844) {
        assert.equal(await js('(() => { const values = [...document.querySelectorAll("#global-traffic .traffic-metrics dd")].map(el => el.getBoundingClientRect()); return values.length === 3 && values.every(r => Math.abs(r.top - values[0].top) < 1); })()'), true, "mobile metric values align even when their labels wrap");
      }
      await until('[...document.querySelectorAll(".traffic-chart")].every(chart => { const svg = chart.querySelector(".recharts-surface"); return svg && Math.abs(svg.getBoundingClientRect().width - chart.clientWidth) <= 1; })');
      assert.equal(await js('[...document.querySelectorAll(".traffic-chart .recharts-line-curve")].every(line => !/NaN|Infinity/.test(line.getAttribute("d")))'), true);
      assert.equal(await js('[...document.querySelectorAll(".traffic-chart .recharts-cartesian-axis-tick")].every(tick => { const rect = tick.getBoundingClientRect(); const chart = tick.closest(".traffic-chart").getBoundingClientRect(); return rect.left >= chart.left - 1 && rect.right <= chart.right + 1 && rect.top >= chart.top - 1 && rect.bottom <= chart.bottom + 1; })'), true, `chart labels fit at ${width}px`);
      assert.equal(await js('[...document.querySelectorAll(".panel-card, .traffic-metrics, .diagnostic-fields, .selector-control")].every(element => element.scrollWidth <= element.clientWidth + 1)'), true, `panels fit at ${width}px`);
      if (height >= 600 && (width < 500 || width === 1280)) {
        // Touch emulation switches to a coarse pointer, which enlarges controls; measure afterwards.
        if (width < 500) await call("Emulation.setTouchEmulationEnabled", { enabled: true });
        const point = await js<{ x: number; y: number }>('(() => { const chart = document.querySelector("#global-traffic .traffic-chart"); chart.scrollIntoView({ block: "center" }); const dot = [...chart.querySelectorAll(".recharts-line-dot")].at(-1).getBoundingClientRect(); return { x: dot.x + dot.width / 2, y: dot.y + dot.height / 2 }; })()');
        if (width < 500) {
          await call("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [point] });
          await call("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
        } else {
          await call("Input.dispatchMouseEvent", { type: "mouseMoved", ...point });
        }
        await until('document.querySelector("#global-traffic .traffic-tooltip")?.textContent.includes("3.5 MiB/s")');
        assert.equal(await js('(() => { const tip = document.querySelector("#global-traffic .traffic-tooltip").getBoundingClientRect(); return tip.left >= 0 && tip.right <= innerWidth; })()'), true, `tooltip fits at ${width}px`);
        if (process.env.SCREENSHOT_DIR) {
          const image = await call("Page.captureScreenshot");
          await writeFile(join(process.env.SCREENSHOT_DIR, `dae-web-tooltip-${width}x${height}.png`), Buffer.from(image.data, "base64"));
        }
        await key("Escape", 27);
        // Disabling touch emulation also drops the emulated mouse until the next page load.
        if (width < 500) await call("Emulation.setTouchEmulationEnabled", { enabled: false });
      }
      await js("window.scrollTo(0, 0)");
      await openPicker();
      assert.equal(await js('document.documentElement.scrollWidth <= document.documentElement.clientWidth'), true, `outbounds fit the content viewport at ${width}x${height}`);
      assert.equal(await js('(() => { const menu = document.querySelector(".node-popover").getBoundingClientRect(); return menu.left >= 0 && menu.top >= 0 && menu.right <= innerWidth && menu.bottom <= innerHeight; })()'), true);
      assert.equal(await js('(() => { const list = document.querySelector(".node-list"); return list.clientHeight > 20 && list.scrollHeight > list.clientHeight; })()'), true, `node list remains scrollable at ${width}x${height}`);
      await checkNodeActions("setting", width, height);
      if (process.env.SCREENSHOT_DIR && width === 390 && height === 844) {
        const image = await call("Page.captureScreenshot", { captureBeyondViewport: true });
        await writeFile(join(process.env.SCREENSHOT_DIR, "dae-web-mobile-open.png"), Buffer.from(image.data, "base64"));
      }
      await js('document.querySelector(".node-search input").focus()');
      await key("Escape", 27);
      await until('document.querySelectorAll(".selector-node").length === 0');
      if (width === 1200 || (width === 1280 && height === 960) || width === 2560) {
        assert.equal(await js(`(() => {
          const rows = [...document.querySelectorAll("#selectors .selector-row")];
          const row = rows[1];
          const name = row.querySelector(".selector-name").getBoundingClientRect();
          const meta = row.querySelector(".selector-meta").getBoundingClientRect();
          const badge = row.querySelector(".selection-source [data-kumo-component=Badge]")?.getBoundingClientRect();
          const center = rect => (rect.top + rect.bottom) / 2;
          const sameRow = Math.abs(rows[0].getBoundingClientRect().top - rows[1].getBoundingClientRect().top) < 1;
          const footerAligned = !sameRow || Math.abs(rows[0].querySelector(".selector-actions").getBoundingClientRect().bottom - rows[1].querySelector(".selector-actions").getBoundingClientRect().bottom) <= 1;
          const headingAligned = Math.abs(center(name) - center(meta)) <= 1;
          const headingWrapped = meta.top >= name.bottom && Math.abs(meta.left - name.left) <= 1;
          return (headingAligned || (sameRow && headingWrapped))
            && (!badge || Math.abs(center(meta) - center(badge)) <= 1)
            && (${width} !== 2560 || sameRow)
            && footerAligned;
        })()`), true, `selector metadata aligns inline or wraps together, and paired tiles align their footers at ${width}px`);
      }
      if (process.env.SCREENSHOT_DIR && height >= 600) {
        await js('window.scrollTo(0, 0)');
        const image = await call("Page.captureScreenshot", { captureBeyondViewport: false });
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-web-selector-${width}x${height}.png`), Buffer.from(image.data, "base64"));
      }
      await openPicker("overview");
      assert.equal(await js('document.documentElement.scrollWidth <= document.documentElement.clientWidth'), true, `quick selector actions fit at ${width}px`);
      await checkNodeActions("overview", width, height);
      await js('document.querySelector(".node-search input").focus()');
      await key("Escape", 27);
      await until('document.querySelectorAll(".selector-node").length === 0');
      const overviewBounds = await js('(() => { const rect = document.querySelector(".workspace").getBoundingClientRect(); return { left: rect.left, width: rect.width, navWidth: document.querySelector(".page-nav").getBoundingClientRect().width }; })()');
      assert.equal(await js(`(() => { const box = document.querySelector(".device-identity").getBoundingClientRect(); const refresh = document.querySelector("#refresh").getBoundingClientRect(); return refresh.width >= (${width} >= 1280 ? 32 : 44) && refresh.height >= (${width} >= 1280 ? 32 : 36) && (box.right < refresh.left || box.bottom < refresh.top); })()`), true, `identity and refresh remain separate and readable at ${width}px`);
      assert.equal(await js(`document.querySelector("#identity").checkVisibility() && (${width} >= 1280 ? Boolean(document.querySelector("#device-mac").textContent.trim()) : document.querySelector("#device-mac").checkVisibility())`), true, `IP stays visible and MAC remains available at ${width}px`);
      assert.equal(await js('document.querySelector("#https-title").closest("section").getBoundingClientRect().top > document.querySelector("#device-title").closest("section").getBoundingClientRect().bottom'), true, "settings stack within their column");
      assert.equal(await js(`(() => { const settings = document.querySelector(".dashboard-main").getBoundingClientRect(); const controls = document.querySelector("#overview-traffic-controls").getBoundingClientRect(); const status = document.querySelector("#status-view").getBoundingClientRect(); return ${wideLayout} ? settings.right < controls.left && Math.abs(settings.top - controls.top) < 1 : status.bottom < settings.top; })()`), true, `settings and traffic form separate columns or stacked sections at ${width}px`);
      if (process.env.SCREENSHOT_DIR && height >= 600) {
        await js('window.scrollTo(0, 0)');
        const image = await call("Page.captureScreenshot", { captureBeyondViewport: true });
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-web-overview-${width}x${height}.png`), Buffer.from(image.data, "base64"));
        const viewportImage = await call("Page.captureScreenshot", { captureBeyondViewport: false });
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-web-overview-viewport-${width}x${height}.png`), Buffer.from(viewportImage.data, "base64"));
      }
      await setDisclosure(".certificate-disclosure");
      assert.equal(await js('document.documentElement.scrollWidth <= document.documentElement.clientWidth'), true, `expanded settings fit at ${width}px`);
      if (width === 1280 && height === 960) {
        assert.equal(await js(`(() => {
          const rect = selector => document.querySelector(selector).getBoundingClientRect();
          const center = r => (r.top + r.bottom) / 2;
          const name = rect("#certificate-name"), dl = rect("#certificate-download"), title = rect("#certificate-test-title"), test = rect("#test-certificate");
          return Math.abs(dl.right - test.right) < 1 && Math.abs(name.left - title.left) < 1 && Math.abs(center(title) - center(test)) < 2;
        })()`), true, "certificate heading and action buttons align on both edges");
      }
      if (process.env.SCREENSHOT_DIR && (width === 390 && height === 844 || width === 1280 && height === 960)) {
        const clip = await js<Protocol.Page.Viewport>('(() => { const rect = document.querySelector("#https-title").closest("section").getBoundingClientRect(); return { x: rect.x + scrollX, y: rect.y + scrollY, width: rect.width, height: rect.height, scale: 1 }; })()');
        const certificateImage = await call("Page.captureScreenshot", { captureBeyondViewport: true, clip });
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-web-certificate-${width}.png`), Buffer.from(certificateImage.data, "base64"));
      }
      await setDisclosure(".certificate-disclosure", certificateExpanded);
      await visit("explain");
      assert.deepEqual(await js('(() => { const rect = document.querySelector(".workspace").getBoundingClientRect(); return { left: rect.left, width: rect.width, navWidth: document.querySelector(".page-nav").getBoundingClientRect().width }; })()'), overviewBounds, `Explain keeps Overview width and alignment at ${width}px`);
      const fieldSizes = await js<{ inputHeight: number; selectHeight: number; inputWidth: number }>('(() => { const input = document.querySelector("#diagnostic-target").getBoundingClientRect(); const select = document.querySelector("#diagnostic-protocol").getBoundingClientRect(); return { inputHeight: input.height, selectHeight: select.height, inputWidth: input.width }; })()');
      assert.equal(fieldSizes.inputHeight === fieldSizes.selectHeight && fieldSizes.inputWidth >= 240, true, `aligned diagnostic inputs at ${width}px: ${JSON.stringify(fieldSizes)}`);
      if (width === 1280 && height === 960) {
        assert.equal(await js(`(() => {
          const kind = document.querySelector("#diagnostic-kind").getBoundingClientRect();
          const target = document.querySelector("#diagnostic-target").getBoundingClientRect();
          const protocol = document.querySelector("#diagnostic-protocol").getBoundingClientRect();
          return Math.abs(kind.top - target.top) < 1 && Math.abs(target.top - protocol.top) < 1 && kind.right < target.left && target.right < protocol.left;
        })()`), true, "Explain primary query controls share one horizontal row on desktop");
      }
      assert.equal(await js('document.documentElement.scrollWidth <= document.documentElement.clientWidth'), true, `testing fits at ${width}px`);
      assert.equal(await js('(() => { const content = document.querySelector("#explain-page").getBoundingClientRect(); const diag = document.querySelector("#diagnostics").getBoundingClientRect(); const footer = document.querySelector("footer").getBoundingClientRect(); return Math.abs(content.left - footer.left) < 1 && Math.abs(content.right - footer.right) < 1 && Math.abs(diag.left - footer.left) < 1 && Math.abs(diag.right - footer.right) < 1; })()'), true, `Explain fills the fluid workspace and aligns with footer edges at ${width}px`);
      assert.equal(await js('(() => { const nav = document.querySelector(".page-nav").getBoundingClientRect(); const heading = document.querySelector(".page-heading").getBoundingClientRect(); const refresh = document.querySelector("#refresh").getBoundingClientRect(); const links = [...document.querySelectorAll(".page-nav a")].map(link => link.getBoundingClientRect()); const center = rect => (rect.top + rect.bottom) / 2; return (innerWidth <= 760 ? nav.top > heading.bottom && nav.bottom <= refresh.top : nav.left > heading.right && (innerWidth < 1280 || Math.abs(center(nav) - center(refresh)) < 1)) && links.every(link => link.top === links[0].top && link.height >= 32); })()'), true, `page links stay together between the heading and session actions at ${width}px`);
      if (process.env.SCREENSHOT_DIR && height >= 600) {
        const image = await call("Page.captureScreenshot", { captureBeyondViewport: false });
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-web-explain-${width}x${height}.png`), Buffer.from(image.data, "base64"));
      }
      await visit("overview");
      for (const section of ["connection-details", "outbounds-section", "tables-section", "plugins-section"]) await setDisclosure(`#global-traffic .${section}`);
      await setDisclosure('#global-groups .status-entry[data-name="proxy_jp"]');
      assert.equal(await js('document.documentElement.scrollWidth <= document.documentElement.clientWidth'), true, `expanded status fits at ${width}px`);
      if (width === 1280 && height === 960) {
        await delay(250);
        assert.equal(await js(`(() => {
          const group = document.querySelector('#global-groups .status-entry[data-name="proxy_jp"]');
          const section = group.querySelector(".status-node-section").getBoundingClientRect();
          const row = group.querySelector(".status-nodes li"), text = row.firstElementChild.getBoundingClientRect(), count = row.querySelector(".status-node-count").getBoundingClientRect();
          const center = r => (r.top + r.bottom) / 2;
          const buffer = document.querySelector("#global-traffic .plugins-section .buffer-memory");
          const compiled = buffer.nextElementSibling;
          return Math.abs(section.right - count.right) < 2
            && Math.abs(center(text) - center(count)) < 2
            && getComputedStyle(buffer).fontSize === getComputedStyle(compiled).fontSize;
        })()`), true, "non-scrolling node rows align flush right and plugin summary lines match font sizes");
        assert.match(await js<string>('document.querySelector("#global-traffic .connection-details .status-facts").textContent'), /Node switches \(24h\)3 \(2 failovers\)/);
        assert.match(await js<string>('document.querySelector(\'#global-groups .status-entry[data-name="proxy_jp"] .status-entry-switches\').textContent'), /24h switches: 2 failovers, 1 reselect · last failover/);
      }
      if (process.env.SCREENSHOT_DIR && height >= 600) {
        await delay(250);
        await js('document.querySelector("#global-status").scrollIntoView({ block: "start" })');
        const clip = await js<Protocol.Page.Viewport>('(() => { const rect = document.querySelector("#global-status").getBoundingClientRect(); return { x: rect.left + scrollX, y: rect.top + scrollY, width: rect.width, height: rect.height, scale: 1 }; })()');
        const image = await call("Page.captureScreenshot", { captureBeyondViewport: true, clip });
        await writeFile(join(process.env.SCREENSHOT_DIR, `dae-web-status-expanded-${width}x${height}.png`), Buffer.from(image.data, "base64"));
      }
    }
    assert.match(await js<string>('document.querySelector("#global-traffic .buffer-memory").textContent'), /Body buffers \(process\):.*denied: 3/);
    await visit("explain");
    await choose("#diagnostic-kind", "DNS policy");
    assert.equal(await js('document.querySelector("#diagnostic-qtype").checkVisibility() && !document.querySelector("#diagnostic-sni").checkVisibility()'), true);
    await choose("#diagnostic-kind", "Connection routing");
    assert.equal(await js('!document.querySelector("#diagnostic-sni").checkVisibility() && !document.querySelector("#diagnostic-qtype").checkVisibility()'), true);
    await setDisclosure(".diagnostic-advanced", true);
    assert.equal(await js('document.querySelector("#diagnostic-sni").checkVisibility()'), true);
  });

  await test("tab history keeps authoritative Overview counts after unrelated device events", async () => {
    await page("#overview", () => {
      observeCacheEpoch++;
      observeMock.deviceFlowCounts = { mac: fixture.device.mac, active: 2100, total: 2300 };
    });
    await js('document.querySelector("#device-tab").click()');
    const card = 'document.querySelector(".overview-mini-flows-card")';
    await until(`${card}?.textContent.includes("2,100 active")`);
    const other = { ...observeMock.flows[0]!, id: "other-device-event", mac: "02:00:00:00:ff:01" };
    const frame = JSON.stringify({ seq: 800, timestamp: new Date().toISOString(), type: "flow_open", flow: other });
    for (const stream of observeMock.activeStreams) stream.write("data: " + frame + "\n\n");
    await until('Object.keys(sessionStorage).some(key => key.endsWith("/other-device-event"))');
    assert.match(await js<string>(`${card}.textContent`), /2,100 active · 2,300 recent/);
  });

  await pollTest("tab history survives empty router queries, filters and refresh, and clears on loss of access", async poll => {
    const flow = { ...observeMock.flows[0]!, id: "only-in-this-tab", flow_id: "447", completion_seq: 1, domain: "tab-only.example", state: "closed" as const,
      dest_geo: { country_code: "FI", country_name: "Finland", latitude: 60.2, longitude: 24.9 },
      started_at: new Date(Date.now() - 1000).toISOString(), updated_at: new Date().toISOString(), download_bytes: 10_000_000_000 };
    const dns = { ...observeMock.dnsQueries[0]!, id: "only-in-dns", qname: "tab-only.example", timestamp: flow.updated_at };
    const exchange = { ...observeMock.l7Exchanges[0]!, id: "only-in-l7", flow_id: flow.flow_id, started_at: flow.updated_at };
    const longExchange = { ...exchange, id: "long-lived-l7", duration_ms: 20 * 60_000,
      started_at: new Date(Date.parse(flow.updated_at) - 20 * 60_000).toISOString() };
    await page("#overview?scope=global", () => {
      observeCacheEpoch++;
      observeMock.flows = [];
      observeMock.capabilities.flow_history_size = 0;
      observeMock.statsObservedAt = flow.updated_at;
      observeMock.statsCompletedThrough = flow.completion_seq;
      observeMock.dnsQueries = [];
      observeMock.l7Exchanges = [];
    });
    const row = `Boolean(document.querySelector('[data-flow-id="only-in-this-tab"]'))`;
    await until('document.querySelector(".overview-mini-flows-card")?.textContent.includes("Live Traffic")');
    const metadataRequests = () => observeMock.requests.filter(req => req.path === "/api/moon/stream" && (req.body as { channels: string[] }).channels.includes("dns"));
    const beforeFilter = metadataRequests().length;
    const metadata = metadataRequests().at(-1)?.body as { channels: string[]; window: string; snapshot: boolean };
    assert.deepEqual(new Set(metadata.channels), new Set(["flows", "l7", "dns"]));
    assert.equal(metadata.window, "all");
    assert.equal(metadata.snapshot, true);
    let seq = 800;
    const send = (event: object) => {
      const message = JSON.stringify({ seq: seq++, timestamp: flow.updated_at, ...event });
      for (const stream of observeMock.activeStreams) stream.write("data: " + message + "\n\n");
    };
    await scrollToOverviewMap();
    await until('Boolean(document.querySelector(".overview-top-card [role=tab]") && document.querySelector(".overview-mini-globe-card [data-arcs-total]"))');
    const arcsBefore = await js<number>('Number(document.querySelector(".overview-mini-globe-card [data-arcs-total]").dataset.arcsTotal)');
    send({ type: "flow_close", flow });
    await until(`Boolean(document.querySelector('[data-overview-flow-id="only-in-this-tab"]'))`);
    await js('[...document.querySelectorAll(".overview-top-card [role=tab]")].find(b => b.textContent.includes("Domains")).click()');
    await until(`document.querySelector('.overview-top-card [data-breakdown-key="tab-only.example"]') !== null`);
    await until(`Number(document.querySelector(".overview-mini-globe-card [data-arcs-total]")?.dataset.arcsTotal) === ${arcsBefore + 1}`);
    await js('location.hash = "#observe/traffic"');
    await until('Boolean(document.querySelector("#traffic-map-title"))');
    await until(`document.querySelector('.traffic-map-view [data-breakdown-key="FI"]') !== null`);
    await until(`Number(document.querySelector(".traffic-map-view [data-arcs-total]")?.dataset.arcsTotal) === ${arcsBefore + 1}`);
    send({ type: "dns", dns });
    send({ type: "l7", l7: exchange });
    send({ type: "l7", l7: longExchange });
    await js('location.hash = "#observe/topology"');
    await until(row);
    await js('document.querySelector("#observe-pause-toggle").click()');
    const caughtUp = `Boolean(document.querySelector('[data-flow-id="received-while-frozen"]'))`;
    send({ type: "flow_close", flow: { ...flow, id: "received-while-frozen", flow_id: "448", completion_seq: 2 } });
    await until('Object.keys(sessionStorage).some(key => key.endsWith("/received-while-frozen"))');
    assert.equal(await js(caughtUp), false, "Pause freezes the rendered list");
    await js('document.querySelector("#observe-pause-toggle").click()');
    await until(caughtUp);
    await js('location.hash = "#observe/topology?q=unrelated.example"');
    await until('!'+row);
    await js('location.hash = "#observe/topology?q=tab-only.example"');
    await until(row);
    assert.equal(metadataRequests().length, beforeFilter, "filter changes leave raw collection running");
    await js('Object.defineProperty(document, "hidden", { configurable: true, value: true }); document.dispatchEvent(new Event("visibilitychange"))');
    for (let i = 0; i < 100 && observeMock.activeStreams.size; i++) await delay(20);
    assert.equal(observeMock.activeStreams.size, 0, "hidden tabs release raw and aggregate subscriptions");
    await js('delete document.hidden; document.dispatchEvent(new Event("visibilitychange"))');
    await until('document.querySelector(".observe-filter-bar")?.textContent.includes("Live")');
    await visit("explain");
    await until('!document.querySelector("#observe-view").checkVisibility()');
    for (let i = 0; i < 100 && observeMock.activeStreams.size; i++) await delay(20);
    assert.equal(observeMock.activeStreams.size, 0, "leaving the observation page releases its subscriptions");
    await js('location.hash = "#observe/topology"');
    await until(row);
    await call("Page.reload");
    await ready();
    await until(row);
    await choose("#flows-mode-picker", "DNS", { ignoreCount: true });
    await until(`Boolean(document.querySelector('[data-dns-id="only-in-dns"]'))`);
    await choose("#flows-mode-picker", "L7", { ignoreCount: true });
    await until(`Boolean(document.querySelector('[data-l7-id="only-in-l7"]'))`);
    const longL7Row = `Boolean(document.querySelector('[data-l7-id="long-lived-l7"]'))`;
    assert.equal(await js(longL7Row), false, "Live applies its own 15-minute range to shared exchanges");
    await js(`(() => {
      const hash = new URL(location.hash.slice(1), location.origin);
      hash.searchParams.set("w", "1h");
      location.hash = hash.pathname.slice(1) + hash.search;
    })()`);
    await until(longL7Row);

    const liveHash = await js<string>("location.hash");
    for (const read of [poll, () => call("Page.reload")]) {
      const denial = { status: 401, started: deferred(), release: deferred() };
      const confirmation = { status: 200, started: deferred(), release: deferred() };
      fixture.nextSessionRead = denial;
      const pendingRead = read();
      await denial.started.promise;
      fixture.nextSessionRead = confirmation;
      denial.release.resolve();
      try {
        await confirmation.started.promise;
        assert.equal(await js('document.querySelector("#access-title").textContent'), "Guest");
        assert.equal(await js<string>("location.hash"), liveHash, "the requested route stays pending until access is known");
        assert.equal(await js('Object.keys(sessionStorage).some(key => key.startsWith("dae.observe.v1/"))'), false);
      } finally {
        confirmation.release.resolve();
        await pendingRead;
      }
      await until(`location.hash === ${JSON.stringify(liveHash)} && ${longL7Row}`);
    }

    await withTab(async tab => {
      await tab.js('location.hash = "#observe/topology"');
      await until('document.querySelector(".observe-filter-bar")?.textContent.includes("Live")', tab.js);
      assert.equal(await tab.js(row), false, "a fresh tab starts with no received records");
    });
    await call("Page.bringToFront");
    observeCacheEpoch++;
    await poll();
    await until('!Object.keys(sessionStorage).some(k => k.endsWith("only-in-this-tab"))');
    await until(`!document.querySelector('[data-l7-id="only-in-l7"]')`);
    send({ type: "flow_close", flow });
    await until('Object.keys(sessionStorage).some(key => key.endsWith("/only-in-this-tab"))');
    fixture.mode = "denied";
    await poll();
    await until('location.hash.startsWith("#overview") && !Object.keys(sessionStorage).some(key => key.startsWith("dae.observe.v1/"))');
    fixture.mode = "admin";
    await poll();
    assert.equal(await js('Object.keys(sessionStorage).some(key => key.endsWith("/only-in-this-tab"))'), false,
      "confirmed access loss discards quarantined records even if the same identity later returns");
    fixture.mode = "lan";
    await poll();
    await until('!document.querySelector("#observe-view")?.childElementCount && !Object.keys(sessionStorage).some(k => k.startsWith("dae.observe."))');
  });

  await test("Overview Live Traffic uses its available height for records and fits a short snapshot", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 2285, height: 1398, deviceScaleFactor: 1, mobile: false });
    const flow = observeMock.flows[0]!;
    for (const count of [10, 1]) {
      observeCacheEpoch++; // Each geometry scenario starts with its own administrator session.
      observeMock.flows = Array.from({ length: count }, (_, i) => ({ ...flow, id: `recent-${i}` }));
      await page("#overview?scope=global");
      const card = 'document.querySelector(".overview-mini-flows-card")';
      await until(`${card}?.querySelectorAll("[data-overview-flow-id]").length === ${count}`);
      await scrollToOverviewMap();
      await until('document.querySelector(".overview-mini-globe-card canvas")?.clientHeight > 0');
      await js(`${card}.scrollIntoView({block: "center"})`);
      const geometry = await js<{ above: number; below: number; content: number; rows: number; footerSpace: number }>(`(() => {
        const card = document.querySelector(".overview-mini-flows-card");
        const list = card.querySelector("ul").closest(".overflow-y-auto").getBoundingClientRect();
        const status = card.querySelector("[role=status]").getBoundingClientRect();
        const footer = card.querySelector("ul").closest(".overflow-y-auto").nextElementSibling.getBoundingClientRect();
        const rows = [...card.querySelectorAll("li")].map(row => row.getBoundingClientRect());
        return { above: list.top - status.bottom, below: footer.top - Math.min(list.bottom, rows.at(-1).bottom),
          content: list.height, rows: rows.filter(row => row.top >= list.top && row.bottom <= list.bottom + 1).length,
          footerSpace: card.getBoundingClientRect().bottom - footer.bottom };
      })()`);
      assert.ok(geometry.above <= 16 && geometry.below <= 16 && geometry.footerSpace <= 24, `unexpected gaps for ${count} flows: ${JSON.stringify(geometry)}`);
      if (count === 10) assert.ok(geometry.content > 340 && geometry.rows >= 6, `tall card uses its height for records: ${JSON.stringify(geometry)}`);
    }
  });

  await test("Overview insights preserve snapshots, keyboard categories and scoped drilldown links", async () => {
    await page("#overview?scope=global&w=1h");
    const card = 'document.querySelector(".overview-mini-flows-card")';
    const status = `${card}?.querySelector("[role=status]")?.textContent`;
    const time = `${card}.querySelector("time").dateTime`;
    const ids = `[...${card}.querySelectorAll("[data-overview-flow-id]")].map(el => el.dataset.overviewFlowId)`;
    const toggle = (label: string) => js(`[...${card}.querySelectorAll("button")].find(b => b.textContent.trim() === ${JSON.stringify(label)}).click()`);
    await until(`${status} === "Live" && ${ids}.length > 0`);
    await toggle("Pause");
    const lastSuccess = await js(time);
    const retained = await js(ids);
    await js(`window.originalFlowsFetch = window.fetch; window.fetch = (url, options) =>
      (new URL(url, location.href).pathname === "/api/moon/flows/query" ||
       (new URL(url, location.href).pathname === "/api/moon/stream" && JSON.parse(options.body).channels.includes("flows")))
        ? Promise.resolve(new Response("temporarily unavailable", {status: 503}))
        : window.originalFlowsFetch(url, options)`);
    await toggle("Resume");
    await until(`${status} === "Snapshot is stale · Retrying…"`);
    assert.equal(await js(time), lastSuccess);
    assert.deepEqual(await js(ids), retained);
    await toggle("Pause");
    await until(`${status} === "Updates paused"`);
    await js("window.fetch = window.originalFlowsFetch");
    await toggle("Resume");
    await until(`${status} === "Live" && ${time} !== ${JSON.stringify(lastSuccess)}`);

    const tabs = 'document.querySelector(".overview-top-card [role=tablist]")';
    await until(`Boolean(${tabs}?.querySelector("[aria-selected=true]"))`);
    await js(`${tabs}.querySelector("[aria-selected=true]").focus()`);
    for (const [name, code, label] of [["ArrowRight", 39, "Domains"], ["End", 35, "Nodes"], ["Home", 36, "Devices"]] as const) {
      await key(name, code);
      await until(`document.activeElement === ${tabs}.querySelector("[aria-selected=true]") && document.activeElement.textContent.startsWith("${label}")`);
    }
    assert.equal(await js(`${tabs}.querySelectorAll('[tabindex="0"]').length`), 1);

    await js('document.querySelector("#device-tab").click()');
    await until('document.querySelector(".overview-mini-globe-card a")?.hash.includes("device=")');
    const headers = 'document.querySelectorAll("#overview-insights a")';
    const links = await js<string[]>(`[...${headers}].filter(link => link.textContent.startsWith("Open ")).map(link => link.hash)`);
    assert.equal(links.length, 3);
    for (const hash of links) {
      const params = new URLSearchParams(hash.split("?")[1]);
      assert.equal(params.get("w"), "1h");
      assert.equal(params.get("device"), fixture.device.mac);
    }
    const map = links.find(hash => hash.startsWith("#observe/traffic"))!;
    await withTab(async other => {
      await other.call("Page.navigate", { url: origin + map });
      await until('document.querySelector("#traffic-window-1h")?.getAttribute("aria-pressed") === "true"', other.js);
      assert.equal(await other.js("location.hash"), map);
    });
    await js('document.querySelector(".overview-mini-globe-card a").click()');
    await until('document.querySelector("#traffic-window-1h")?.getAttribute("aria-pressed") === "true"');
    await js('document.querySelector("#traffic-window-24h").click()');
    await js("history.back()");
    await until('document.querySelector("#overview-page").checkVisibility()');
    await js('document.querySelector(".overview-top-card a").click()');
    await until('document.querySelector("#traffic-window-1h")?.getAttribute("aria-pressed") === "true"');
    assert.equal(await js("location.hash"), map);

    // A fresh tab keeps Chromium's history limit from evicting the draft during this Back test.
    const draftEntry = "#observe/topology?q=earlier&draft=domain%28";
    const editor = 'document.querySelector("#observe-filter-input")';
    await withTab(async tab => {
      const liveLink = 'document.querySelector(".overview-mini-flows-card a")';
      await tab.call("Page.navigate", { url: origin + draftEntry });
      await until(`${editor}?.value === "domain("`, tab.js);
      await tab.js(`document.querySelector('.page-nav a[href="#overview"]').click()`);
      await until(`!!${liveLink}?.checkVisibility()`, tab.js);
      const freshLink = await tab.js<string>(`${liveLink}.hash`);
      await tab.js(`${liveLink}.click()`);
      await until(`location.hash === ${JSON.stringify(freshLink)} && ${editor}?.value === ""`, tab.js);
      await tab.js("history.back()");
      await until('document.querySelector("#overview-page").checkVisibility()', tab.js);
      await tab.js("history.back()");
      await until(`location.hash === ${JSON.stringify(draftEntry)} && ${editor}?.value === "domain("`, tab.js);
      assert.match(await tab.js('document.querySelector(".observe-filter-chips")?.textContent'), /earlier/);
    });
  });

  await test("Observe filters stay isolated from Overview global map and round-trip cleanly into FilterBar UI", async () => {
    await page("#overview?scope=global");
    await scrollToOverviewMap();
    await until('document.querySelector("#overview-insights .overview-mini-globe-card [data-arcs-total]") !== null');
    // Navigate to Observe -> Live and apply both a domain filter and the Errors quick toggle.
    await js('document.querySelector(".page-nav a[href^=\'#observe/\']").click()');
    await until('document.querySelector("#observe-filter-input")?.checkVisibility()');
    await js(`(() => {
      const input = document.querySelector("#observe-filter-input");
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
      setter.call(input, "domain:api.github.com");
      input.dispatchEvent(new Event("input", { bubbles: true }));
      input.closest("form").requestSubmit();
    })()`);
    await until('document.querySelector(".observe-filter-chips")?.textContent.includes("domain:api.github.com")');
    await js('document.querySelector("#observe-filter-errors")?.click()');
    await until('document.querySelector(".observe-filter-chips")?.textContent.includes("error:only") && location.hash.includes("dom=api.github.com") && location.hash.includes("err=1")');

    // Switch back to Overview via top nav: URL must keep scope=global with ZERO Observe filter params,
    // and Overview stats/stream requests must NOT include Observe's domain/error filters.
    const reqStart = observeMock.requests.length;
    await js('document.querySelector(".page-nav a[href=\'#overview\']").click()');
    await until('document.querySelector("#overview-page").checkVisibility()');
    await scrollToOverviewMap();
    await until('document.querySelector("#overview-insights .overview-mini-globe-card canvas") !== null');
    const overviewHash = await js<string>("location.hash");
    assert.equal(overviewHash.includes("dom="), false, `Overview hash must not leak Observe domain filter: ${overviewHash}`);
    assert.equal(overviewHash.includes("err="), false, `Overview hash must not leak Observe error filter: ${overviewHash}`);
    assert.equal(overviewHash.includes("scope=global"), true, `Overview hash must preserve scope=global across nav round-trip: ${overviewHash}`);
    for (let i = 0; i < 40 && !observeMock.requests.slice(reqStart).some(r => r.path === "/api/moon/stats"); i++) {
      await delay(50);
    }
    const overviewStatsReqs = observeMock.requests.slice(reqStart).filter(r => r.path === "/api/moon/stats");
    assert.ok(overviewStatsReqs.length > 0, "Overview requested global stats");
    for (const req of overviewStatsReqs) {
      const body = req.body as { filter?: unknown } | undefined;
      assert.equal(body?.filter, undefined, `Overview global stats request must be completely unfiltered: ${JSON.stringify(req.body)}`);
    }

    // Switch back to Observe via top nav: URL, applied filter, AND FilterBar UI chips must all be restored identically!
    await js('document.querySelector(".page-nav a[href^=\'#observe/\']").click()');
    await until('document.querySelector("#observe-page").checkVisibility() && document.querySelector(".observe-filter-chips") !== null');
    const restoredHash = await js<string>("location.hash");
    assert.match(restoredHash, /dom=api\.github\.com/, `Observe URL preserved domain filter: ${restoredHash}`);
    assert.match(restoredHash, /err=1/, `Observe URL preserved error filter: ${restoredHash}`);
    const restoredChips = await js<string>('document.querySelector(".observe-filter-chips")?.textContent ?? ""');
    assert.match(restoredChips, /domain:api\.github\.com/, `FilterBar UI visibly restored domain chip: ${restoredChips}`);
    assert.match(restoredChips, /error:only/, `FilterBar UI visibly restored error chip: ${restoredChips}`);
    assert.equal(await js('document.querySelector("#observe-filter-errors")?.getAttribute("aria-pressed")'), "true");

    // Traffic & Map includes the routing breakdowns.
    await js('document.querySelector("#observe-traffic-tab").click()');
    await until('document.querySelector(".traffic-map-view")?.textContent.includes("Route Mix")');
    assert.match(await js<string>('document.querySelector(".traffic-map-view").textContent'), /Top Proxy Nodes.*Top Outbounds.*Route Mix/s);
  });

  await pollTest("Observe loads the current tab while an earlier download is stalled or failed", async () => {
    const held = { name: "topology-view", release: deferred(), fail: true };
    chunkResponse = held;
    const loading = 'document.querySelector("#observe-loading")';
    try {
      await page("#observe/topology");
      await until(`${loading}.checkVisibility() && ${loading}.innerText.includes("Loading view")`);
      await until('document.querySelector("#observe-traffic-tab")?.checkVisibility()');
      await js('document.querySelector("#observe-traffic-tab").click()');
      await until('document.querySelector("#traffic-map-title")?.checkVisibility()');
      held.release.resolve();
      await js('document.querySelector("#observe-live-tab").click()');
      await until(`${loading}.checkVisibility() && ${loading}.querySelector("button").checkVisibility()`);
      await js('document.querySelector("#observe-traffic-tab").click()');
      await until('document.querySelector("#traffic-map-title")?.checkVisibility()');
      assert.equal(await js(`${loading}.checkVisibility()`), false);
      const loadedDevices = 'performance.getEntriesByType("resource").some(e => new URL(e.name).pathname === "/api/devices")';
      assert.equal(await js(loadedDevices), false);
      await js('document.querySelector("#observe-live-tab").click()');
      await until(`${loading}.querySelector("button").checkVisibility()`);
      chunkResponse = null;
      await js(`${loading}.querySelector("button").click()`);
      await until('document.querySelector("#observe-live-workspace")?.checkVisibility()');
      assert.equal(await js('location.hash'), "#observe/topology");
      await until(loadedDevices);
    } finally {
      held.release.resolve();
      chunkResponse = null;
    }
  });

  await pollTest("Moon availability gates Pancake, Overview insights, and the live stream", async poll => {
    fixture.knownDevices = [{ mac: "02:00:00:00:00:cc", active: false, active_flows: 0, ips: [], client_sets: [],
      mitm_override: null, upload_rate_bps: 0, download_rate_bps: 0 }];
    await page("#observe/topology");
    await until('location.hash === "#overview" && document.querySelector("#overview-page").checkVisibility()');
    assert.deepEqual(await js('[...document.querySelectorAll(".page-nav a")].map(a => a.textContent)'), ["Overview", "Explain"]);
    assert.equal(await js('document.querySelector("#overview-insights").childElementCount'), 0);
    assert.equal(await js('document.querySelector("#observe-view").childElementCount'), 0);
    assert.equal(observeMock.requests.length, 0);
    await js('document.querySelector("#overview-device-picker-trigger").click()');
    const knownDevice = 'document.querySelector(\'[data-device-option="02:00:00:00:00:cc"]\')';
    await until(`${knownDevice}?.checkVisibility()`);
    assert.equal(await js(`${knownDevice}.querySelector('[title="Offline"]')`), null);
    await key("Escape", 27);
    await visit("explain");
    await visit("overview");

    fixture.observabilityEnabled = true;
    await poll();
    await until('!!document.querySelector("#overview-mini-flows-title") && !!document.querySelector(".page-nav a[href^=\'#observe/\']")');
    await js('document.querySelector(".page-nav a[href^=\'#observe/\']").click()');
    await until('!!document.querySelector("#capture-settings-trigger")');
    await until('document.querySelector(".observe-filter-bar")?.textContent.includes("Live")');
    assert.ok(observeMock.requests.some(request => request.path === "/api/moon/stream"));
    fixture.observabilityEnabled = false;
    for (const active of observeMock.activeStreams) active.end();
    await until('document.querySelector(".observe-filter-bar")?.textContent.includes("Not found")');
    fixture.observabilityEnabled = true;
    await until('document.querySelector(".observe-filter-bar")?.textContent.includes("Live")');
    const stream = observeMock.activeStreams.values().next().value;
    assert.ok(stream, "opening Observe starts a Moon subscription");
    const closed = once(stream, "close");

    fixture.observabilityEnabled = false;
    await poll();
    await until('location.hash === "#overview" && document.querySelector("#observe-view").childElementCount === 0');
    await Promise.race([closed, delay(3000).then(() => { throw new Error("Moon subscription remained open"); })]);
    assert.equal(await js('document.querySelector("#overview-insights").childElementCount'), 0);
    assert.equal(observeMock.activeStreams.size, 0);
    const requestCount = observeMock.requests.length;
    await js('window.dispatchEvent(new FocusEvent("focus")); location.hash = "#observe/traffic"');
    await until('location.hash === "#overview"');
    await poll();
    assert.equal(observeMock.requests.length, requestCount);

    fixture.observabilityEnabled = true;
    await poll();
    await js('document.querySelector(".page-nav a[href^=\'#observe/\']").click()');
    await until('!!document.querySelector("#capture-settings-trigger")');
  }, { observabilityEnabled: false });

  await test("Pancake Observe workspace enforces Admin-only access and renders unified Live + Traffic & Map views cleanly", async () => {
    // Non-admin (LAN and unauthenticated admin_key) hides Observe nav and gates #observe/* routes,
    // while LAN still gets multi-window traffic charts via /api/device/traffic/series & /api/traffic/series with ZERO /api/moon/* calls!
    for (const mode of ["lan", "admin_key"] as const) {
      await page("#observe/topology", () => {
        fixture.mode = mode;
        observeMock = createObserveMockState();
        seriesRequests.length = 0;
      });
      await until('location.hash === "#overview" && document.querySelector("#overview-page").checkVisibility()');
      assert.equal(await js('document.querySelector("#observe-view").childElementCount'), 0);
      assert.equal(await js('document.querySelector("#page-navigation").hidden'), true);
      assert.equal(observeMock.requests.length, 0, `non-admin (${mode}) sends zero /api/moon/* requests`);
      if (mode === "lan") {
        await visit("overview");
        assert.deepEqual(
          await js('[...document.querySelectorAll(".page-nav a")].filter(a => a.checkVisibility()).map(a => a.textContent)'),
          [],
          "non-admin (lan) hides single-item nav bar on Overview",
        );
        await until('document.querySelector("#status-window-15m") !== null && document.querySelector("#device-traffic .recharts-surface") !== null');
        assert.equal(await js('document.querySelector("#overview-insights")?.children.length ?? 0'), 0, "LAN role renders NO Overview Live Insights cards");
        assert.equal(await js('document.querySelector(".overview-insights-deck")'), null, "LAN role mounts no OverviewInsights deck");
        await js('document.querySelector("#status-window-15m").click()');
        await until('document.querySelector("#status-window-15m")?.getAttribute("aria-pressed") === "true" && document.querySelector("#device-traffic .chart-caption")?.textContent.includes("15m")');
        assert.ok(
          seriesRequests.some(r => r.path === "/api/device/traffic/series" && r.window === "15m"),
          "LAN role fetches multi-window /api/device/traffic/series",
        );
        await js('document.querySelector("#global-tab").click()');
        await until('document.querySelector("#global-traffic .recharts-surface") !== null');
        assert.ok(
          seriesRequests.some(r => r.path === "/api/traffic/series" && r.window === "15m"),
          "LAN role fetches multi-window /api/traffic/series for All devices",
        );
        assert.equal(observeMock.requests.length, 0, "LAN role makes ZERO /api/moon/* requests while using multi-window charts");
      } else {
        await visit("overview");
        await delay(150);
        assert.equal(await js('document.querySelector("#overview-insights")?.children.length ?? 0'), 0, "Guest (unauthenticated admin_key) renders NO Overview Live Insights cards");
        assert.equal(observeMock.requests.length, 0, "Guest (unauthenticated admin_key) makes ZERO /api/moon/* requests on Overview");
      }
    }

    // Dynamic Overview Bento Dashboard + Overview -> Observe cross-page drill-down (Admin):
    // Admin renders #overview-insights with Mini Globe (Traffic Map), Mini Live Traffic Log (Live Traffic), Top Traffic, and Customize controls!
    fixture.mode = "admin";
    fixture.groups = statusGroups(fixture.stats);
    await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
    await page("#overview");
    await until('document.querySelector("#status-window-1h") !== null && document.querySelector("#overview-insights .overview-insights-deck") !== null');
    await until('document.querySelector("#overview-insights [data-insight-card=globe] .overview-mini-globe-card") !== null && document.querySelector("#overview-insights [data-insight-card=flows] .overview-mini-flows-card") !== null && document.querySelector("#overview-insights [data-insight-card=top] .overview-top-card [data-breakdown-key]") !== null');
    assert.match(await js('document.querySelector("#overview-insights .overview-mini-globe-card").textContent'), /Traffic Map/);
    assert.match(await js('document.querySelector("#overview-insights .overview-mini-flows-card").textContent'), /Live Traffic/);
    assert.match(await js('document.querySelector("#overview-insights .overview-top-card").textContent'), /Top Traffic/);
    // Bug C checks: Overview Mini Globe hides bottom-left Live Outbound Paths overlay, and OverviewTop category tabs never truncate!
    assert.equal(
      await js('document.querySelector("#overview-insights .overview-mini-globe-card .world-map-route-ticker")'),
      null,
      "Overview Mini Globe hides Live Outbound Paths overlay so sphere stays 100% unobstructed",
    );
    assert.equal(
      await js(`(() => {
        const tabs = [...document.querySelectorAll('#overview-insights .overview-top-card [role="tab"]')];
        return tabs.length >= 3 && tabs.every(t => t.scrollWidth <= t.clientWidth + 1);
      })()`),
      true,
      "Overview Top Traffic category tabs fit cleanly without truncating Countries",
    );
    // Customize popover: reorder, resize, hide/restore, and Reset layout cleanly!
    await js('document.querySelector("#overview-insights-customize").click()');
    await until('document.querySelector("#overview-insights-customize-panel") !== null');
    await js('document.querySelector(\'[data-customize-card="globe"] [aria-label="Move Global Traffic Map right"]\').click()');
    await until('[...document.querySelectorAll("#overview-insights [data-insight-card]")].map(el => el.dataset.insightCard).join(",") === "flows,globe,top"');
    await js('[...document.querySelectorAll(\'[data-customize-card="flows"] [role="group"] button\')].find(b => b.textContent.trim() === "wide").click()');
    await until('document.querySelector(\'#overview-insights [data-insight-card="flows"]\')?.dataset.insightSize === "wide"');
    await js('document.querySelector(\'[data-customize-card="top"] button[aria-pressed]\').click()');
    await until('document.querySelector(\'#overview-insights [data-insight-card="top"]\') === null');
    await js('[...document.querySelectorAll("#overview-insights-customize-panel button")].find(b => b.textContent.includes("Reset layout")).click()');
    await until('[...document.querySelectorAll("#overview-insights [data-insight-card]")].map(el => el.dataset.insightCard).join(",") === "globe,flows,top"');
    await key("Escape", 27);
    await until('document.querySelector("#overview-insights-customize-panel") === null');
    assert.equal(await js('document.documentElement.scrollWidth <= document.documentElement.clientWidth'), true, "Admin Overview Bento Dashboard has zero horizontal overflow at 1440x900");
    assert.equal(await js('document.querySelector(".overview-top-card [aria-label=\'Top traffic window\']")'), null, "duplicate OverviewTop window switcher removed");
    await js('document.querySelector("#status-window-1h").click()');
    await until('document.querySelector("#status-window-1h")?.getAttribute("aria-pressed") === "true"');
    await until('document.querySelector(".overview-top-card a")?.hash.includes("w=1h")');
    await until('document.querySelector(".overview-top-card [data-breakdown-key]") !== null');
    await js('document.querySelector(".overview-top-card [data-breakdown-key]").click()');
    await until('location.hash.startsWith("#observe/topology?") && location.hash.includes("w=1h") && document.querySelector(".observe-filter-chips") !== null');
    assert.equal(await js('document.querySelector("#observe-window-1h")?.getAttribute("aria-pressed")'), "true", "Overview drill-down carries selected 1h window into Observe");
    await js('[...document.querySelectorAll(".observe-filter-chips button")].find(b => b.textContent.trim() === "Reset all").click()');
    await until('document.querySelector(".observe-filter-chips") === null');
    await js('document.querySelector("#observe-window-15m").click()');
    await until('document.querySelector("#observe-window-15m")?.getAttribute("aria-pressed") === "true" && location.hash === "#observe/topology"');

    // Also verify Overview Admin All-devices Mini Live Traffic Log rows + Group/Node drill-down jump cleanly into Observe!
    await visit("overview");
    await js('document.querySelector("#global-tab").click()');
    await until('document.querySelector("#overview-insights .overview-mini-flows-card [data-overview-flow-id]") !== null');
    await until('document.querySelector("#global-groups .status-entry[data-name=\'proxy_jp\']") !== null');
    await setDisclosure('#global-groups .status-entry[data-name="proxy_jp"]');
    await until('document.querySelector(\'[data-observe-group="proxy_jp"]\') !== null');
    await js('document.querySelector(\'[data-observe-group="proxy_jp"]\').click()');
    await until('location.hash.startsWith("#observe/topology?") && location.hash.includes("out=proxy_jp") && document.querySelector(".observe-filter-chips")?.textContent.includes("outbound:proxy_jp")');
    await js('[...document.querySelectorAll(".observe-filter-chips button")].find(b => b.textContent.trim() === "Reset all")?.click()');
    await until('document.querySelector(".observe-filter-chips") === null');

    // Admin mode exposes unified 2-tab Observe workspace (Live + Traffic & Map) with hash aliases.
    await page("#observe/topology");
    assert.deepEqual(
      await js('[...document.querySelectorAll(".page-nav a")].map(a => a.textContent)'),
      ["Overview", "Observe", "Explain"],
    );
    assert.equal(await js('document.querySelector(".page-nav [aria-current=page]").textContent'), "Observe");
    assert.deepEqual(
      await js('[...document.querySelectorAll(".observe-subnav a")].map(a => a.textContent.trim())'),
      ["Live", "Traffic & Map"],
      "Observe uses streamlined 2-tab navigation (Live + Traffic & Map)",
    );

    // 1. Live view: 2D Hub-Clustered Free-Canvas (Single bold-arrow connectors, dashed zone frames, 68/32 desktop split, slim chrome).
    await until('document.querySelector(".topology-canvas-wrap svg") !== null && document.querySelector(".topology-canvas-wrap [data-node-id]") !== null && document.querySelector("#observe-page table tbody tr") !== null');
    await delay(350);
    assert.equal(await js('document.querySelector("#topology-device-select")'), null, "legacy clunky <select> removed");
    assert.equal(await js('document.querySelector("#topology-edge-mode-dual")'), null, "Dual edge mode toggle removed completely");
    assert.equal(await js('document.querySelector("#topology-edge-mode-single")'), null, "Single edge mode toggle removed completely");
    assert.equal(await js('document.querySelector("#topology-orient-horizontal")'), null, "Horizontal/Vertical orientation toggle removed completely");
    assert.equal(await js('document.querySelector("#topology-orient-vertical")'), null, "Horizontal/Vertical orientation toggle removed completely");
    assert.equal(await js('document.querySelector(".hubble-tier-headers")'), null, "column title strip removed in favor of dashed zone frames");
    assert.equal(await js('document.querySelector(".topology-canvas-wrap")?.dataset.columns'), "3", "Default 3-tier Hubble view shows rules on edges & cards");
    assert.equal(await js('document.querySelector(".topology-split")?.dataset.splitMode'), "side", "Left/Right split is the default desktop layout");
    assert.ok(
      await js('(() => { const s = Number(document.querySelector(".topology-canvas-wrap")?.dataset.scale); return s >= 0.45 && s <= 1.15; })()'),
      "initial auto-fit frames the 2D hub-clustered graph crisply inside the viewport",
    );
    assert.ok(
      await js('document.querySelector(".topology-canvas-wrap [data-zone-frame=lan]") !== null && document.querySelector(".topology-canvas-wrap [data-zone-frame=local]") !== null && document.querySelector(".topology-canvas-wrap [data-zone-frame=dest_cluster]") !== null && document.querySelector(".topology-canvas-wrap [data-zone-frame=outbound]") === null'),
      "Dashed LAN, Local, and Destination Cluster frames render cleanly with NO giant Outbounds box",
    );
    assert.ok(
      await js('document.querySelectorAll(".topology-canvas-wrap [data-hub-card=true]").length >= 3'),
      "Self-contained Outbound Hub cards render with semantic accent bar",
    );
    assert.ok(
      await js('document.querySelectorAll(".topology-canvas-wrap [data-trunk-hit]").length >= 1'),
      "High fan-out outbound connects to its Destination Cluster Frame via ONE bold Hubble Trunk Connector",
    );
    assert.ok(
      await js('document.querySelectorAll(".topology-canvas-wrap [data-edge-arrow]").length >= 6'),
      "Connectors and trunks render bold directional SVG arrowheads",
    );
    assert.equal(
      await js('document.querySelectorAll(".topology-canvas-wrap [data-trunk-pill], .topology-canvas-wrap [data-edge-pill]").length'),
      0,
      "Paradigm A resting canvas keeps zero floating trunk/edge pill clutter until spotlighted",
    );
    assert.ok(
      await js('document.querySelectorAll(".topology-canvas-wrap [data-port-row]").length >= 3'),
      "Destination service cards render compact inline port pills",
    );
    assert.ok(
      await js('document.querySelector(".observe-flows-panel .flow-rule-chip") !== null'),
      "Traffic Log renders matched rule attribution directly inside Route column",
    );
    assert.match(
      await js('document.querySelector(".topology-legend")?.textContent || ""'),
      /Proxy.*Kernel Direct.*Userspace Direct.*MITM.*Blocked.*Upload.*Download/,
      "Topology legend differentiates Proxy, Kernel Direct, Userspace Direct, MITM, Blocked, Upload, and Download",
    );
    assert.equal(
      await js('(() => { const c = document.querySelector(".topology-canvas-wrap").getBoundingClientRect(); const t = document.querySelector(".observe-flows-panel").getBoundingClientRect(); return c.right < t.left && Math.abs(c.top - t.top) < 4 && t.width >= 475 && t.width <= 605; })()'),
      true,
      "Topology canvas sits left of pixel-clamped Traffic Log on desktop (wide enough for full IPv6)",
    );
    assert.equal(await js('document.documentElement.scrollWidth <= document.documentElement.clientWidth'), true, "Live view has no horizontal overflow at 1440x900");

    // Hover a Hubble Trunk Connector carrying a long dip(...) rule + multiple ports and verify ZERO tooltip overflow!
    const trunkMidPt = await js<{ x: number; y: number } | null>(`(() => {
      const path = document.querySelector('.topology-canvas-wrap [data-trunk-hit="trunk:out:proxy_jp->cluster:out:proxy_jp"]');
      if (!path) return null;
      const mx = Number(path.getAttribute("data-trunk-mid-x"));
      const my = Number(path.getAttribute("data-trunk-mid-y"));
      const svg = path.ownerSVGElement;
      const ctm = svg.getScreenCTM();
      if (!ctm || !Number.isFinite(mx) || !Number.isFinite(my)) return null;
      const sx = mx * ctm.a + my * ctm.c + ctm.e;
      const sy = mx * ctm.b + my * ctm.d + ctm.f;
      return { x: Math.round(sx), y: Math.round(sy) };
    })()`);
    assert.ok(trunkMidPt, "Hubble trunk connector midpoint available for zero-overflow hover check");

    if (process.env.PANCAKE_SCREENSHOT_DIR) {
      await js("window.scrollTo(0, 0)");
      const shotDark = await call("Page.captureScreenshot", { captureBeyondViewport: false });
      await writeFile(join(process.env.PANCAKE_SCREENSHOT_DIR, "pancake-live-topology.png"), Buffer.from(shotDark.data, "base64"));
      await writeFile(join(process.env.PANCAKE_SCREENSHOT_DIR, "hubble-v2-dark.png"), Buffer.from(shotDark.data, "base64"));

      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "light" }] });
      await delay(200);
      const shotLight = await call("Page.captureScreenshot", { captureBeyondViewport: false });
      await writeFile(join(process.env.PANCAKE_SCREENSHOT_DIR, "hubble-v2-light.png"), Buffer.from(shotLight.data, "base64"));
      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
      await delay(120);
    }

    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: trunkMidPt.x, y: trunkMidPt.y });
    await until('document.querySelector(".topology-canvas-wrap")?.dataset.hoverTrunk === "trunk:out:proxy_jp->cluster:out:proxy_jp" && document.querySelector(".topology-canvas-wrap [role=tooltip]") !== null');
    const trunkTooltipCheck = await js<{ hasPorts: boolean; hasRules: boolean; samplesMatch: boolean; overflow: boolean; maxChildRightDiff: number }>(`(() => {
      const tip = document.querySelector(".topology-canvas-wrap [role=tooltip]");
      const canvas = tip.closest(".topology-canvas-wrap");
      const viewport = canvas.getBoundingClientRect();
      const rows = [...tip.querySelectorAll("[data-sample-destination]")];
      const baseLayer = canvas.querySelector('[data-pulse-canvas="base"]');
      const samplesMatch = rows.length > 0 && Number(baseLayer?.dataset.pulseCount || 0) >= rows.length && rows.every(row => {
        const id = row.dataset.sampleDestination;
        const card = canvas.querySelector('[data-node-id="' + CSS.escape(id) + '"]');
        const color = card?.dataset.destinationColor ?? card?.style.getPropertyValue("--node-route");
        return Boolean(color && row.querySelector("svg circle")?.getAttribute("fill") === color && (row.dataset.direction === "upload" || row.dataset.direction === "download"));
      });
      const tr = tip.getBoundingClientRect();
      let maxDiff = 0;
      for (const el of tip.querySelectorAll("*")) {
        const r = el.getBoundingClientRect();
        if (r.width <= 0) continue;
        const diff = r.right - tr.right;
        if (diff > maxDiff) maxDiff = diff;
      }
      return {
        hasPorts: tip.textContent.includes("443 TCP") && tip.textContent.includes("22 TCP"),
        hasRules: tip.textContent.includes("111.170.163.248"),
        samplesMatch,
        overflow: tip.scrollWidth > tip.clientWidth + 1 || maxDiff > 1 || tr.top < viewport.top || tr.bottom > viewport.bottom + 1,
        maxChildRightDiff: Number(maxDiff.toFixed(2)),
      };
    })()`);
    assert.equal(trunkTooltipCheck.hasPorts, true, "trunk tooltip lists top ports across trunk");
    assert.equal(trunkTooltipCheck.hasRules, true, "trunk tooltip lists matched routing rules");
    assert.equal(trunkTooltipCheck.samplesMatch, true, "each named sample has the destination color and direction shown by its moving dot");
    assert.equal(trunkTooltipCheck.overflow, false, `trunk tooltip must have ZERO overflow (maxChildRightDiff=${trunkTooltipCheck.maxChildRightDiff})`);

    if (process.env.PANCAKE_SCREENSHOT_DIR) {
      await delay(80);
      const shotTooltip = await call("Page.captureScreenshot", { captureBeyondViewport: false });
      await writeFile(join(process.env.PANCAKE_SCREENSHOT_DIR, "hubble-v2-edge-tooltip.png"), Buffer.from(shotTooltip.data, "base64"));
    }

    // Hovering a destination card shows floating tooltip WITHOUT hijacking/dimming Spotlight;
    // Left-clicking selects & spotlights the path, Ctrl+Click multi-selects, and empty-canvas click clears all!
    const clusteredDstPt = await js<{ x: number; y: number } | null>(`(() => {
      const card = document.querySelector('.topology-canvas-wrap [data-node-id="dst:dom:api.github.com"]');
      if (!card) return null;
      const r = card.getBoundingClientRect();
      return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
    })()`);
    assert.ok(clusteredDstPt, "clustered destination card rect available for hover & selection spotlight test");
    // 1. When nothing is selected, hovering a Topology card activates live Spotlight preview + tooltip!
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: clusteredDstPt.x, y: clusteredDstPt.y });
    await until('document.querySelector(".topology-canvas-wrap [role=tooltip]") !== null');
    await until('document.querySelector(".topology-canvas-wrap")?.dataset.spotlightActive === "true" && document.querySelector(\'.topology-canvas-wrap [data-spotlight-arc="out:proxy_jp->dst:dom:api.github.com"]\') !== null');
    assert.ok(await js(`(() => {
      const card = document.querySelector('[data-node-id="dst:dom:api.github.com"]');
      const mark = document.querySelector('[role=tooltip] [data-tooltip-destination-mark]');
      const trace = document.querySelector('path[data-spotlight-edge][data-destination-id="dst:dom:api.github.com"]');
      return !!mark && getComputedStyle(mark).backgroundColor === getComputedStyle(card.querySelector("[data-destination-mark]")).backgroundColor
        && trace?.getAttribute("stroke") === card.dataset.destinationColor;
    })()`), "hovering links the destination card, tooltip and static trace by color");
    assert.equal(
      await js('document.querySelector(".topology-canvas-wrap")?.dataset.selectedNodesCount'),
      "0",
      "hover spotlight preview does not mutate explicit selection count",
    );
    // Moving off to empty space clears hover Spotlight preview cleanly.
    const emptyCanvasPt = await js<{ x: number; y: number }>(`(() => {
      const r = document.querySelector(".topology-canvas-wrap").getBoundingClientRect();
      return { x: Math.round(r.left + 8), y: Math.round(r.top + 8) };
    })()`);
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: emptyCanvasPt.x, y: emptyCanvasPt.y });
    await until('document.querySelector(".topology-canvas-wrap")?.dataset.spotlightActive === "false"');

    // 2. When nothing is selected, hovering a Traffic Log row ALSO activates live Spotlight preview on Topology!
    const hoverFlowRowPt = await js<{ x: number; y: number } | null>(`(() => {
      const row = document.querySelector('.observe-flows-panel [data-flow-id="flow-101"]');
      if (!row) return null;
      const r = row.getBoundingClientRect();
      return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
    })()`);
    assert.ok(hoverFlowRowPt, "Traffic Log row flow-101 available for hover spotlight test");
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: hoverFlowRowPt.x, y: hoverFlowRowPt.y });
    await until('document.querySelector(".topology-canvas-wrap")?.dataset.spotlightActive === "true" && document.querySelector(\'.topology-canvas-wrap [data-spotlight-arc="out:proxy_jp->dst:dom:api.github.com"]\') !== null');
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: emptyCanvasPt.x, y: emptyCanvasPt.y });
    await until('document.querySelector(".topology-canvas-wrap")?.dataset.spotlightActive === "false"');

    // 3. Left-clicking locks selection Spotlight (hovering another card does NOT hijack locked selection!).
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: clusteredDstPt.x, y: clusteredDstPt.y });
    await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "left", clickCount: 1, x: clusteredDstPt.x, y: clusteredDstPt.y });
    await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", clickCount: 1, x: clusteredDstPt.x, y: clusteredDstPt.y });
    await until('document.querySelector(\'.topology-canvas-wrap [data-spotlight-arc="out:proxy_jp->dst:dom:api.github.com"]\') !== null');
    assert.equal(await js('document.querySelector(".topology-canvas-wrap")?.dataset.selectedNodesCount'), "1");
    // Hovering a different card keeps locked selection Spotlight intact; Ctrl+Click multi-selects BOTH cards!
    const secondCardPt = await js<{ x: number; y: number } | null>(`(() => {
      const card = document.querySelector('.topology-canvas-wrap [data-node-id="src:dev:02:00:00:00:00:10"]');
      if (!card) return null;
      const r = card.getBoundingClientRect();
      return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
    })()`);
    if (secondCardPt) {
      await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: secondCardPt.x, y: secondCardPt.y });
      await delay(80);
      assert.ok(
        await js('document.querySelector(\'.topology-canvas-wrap [data-spotlight-arc="out:proxy_jp->dst:dom:api.github.com"]\') !== null'),
        "hovering another card while locked must not hijack the selected Spotlight",
      );
      await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "left", modifiers: 2, clickCount: 1, x: secondCardPt.x, y: secondCardPt.y });
      await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", modifiers: 2, clickCount: 1, x: secondCardPt.x, y: secondCardPt.y });
      await until('document.querySelector(".topology-canvas-wrap")?.dataset.selectedNodesCount === "2"');
    }
    // 4. Clicking empty canvas space clears all selection & exits Spotlight!
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: emptyCanvasPt.x, y: emptyCanvasPt.y });
    await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "left", clickCount: 1, x: emptyCanvasPt.x, y: emptyCanvasPt.y });
    await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", clickCount: 1, x: emptyCanvasPt.x, y: emptyCanvasPt.y });
    await until('document.querySelector(".topology-canvas-wrap")?.dataset.spotlightActive === "false" && document.querySelector(".topology-canvas-wrap")?.dataset.selectedNodesCount === "0"');
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: 2, y: 2 });
    await delay(120);

    // The held card moves before the manual position is committed.
    const dragSrcRect = await js<{ x: number; y: number } | null>(`(() => {
      const card = document.querySelector('.topology-canvas-wrap [data-node-id="src:dev:02:00:00:00:00:10"]');
      if (!card) return null;
      const r = card.getBoundingClientRect();
      return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
    })()`);
    assert.ok(dragSrcRect, "source service card rect available for free-drag test");
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: dragSrcRect.x, y: dragSrcRect.y });
    await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "left", clickCount: 1, x: dragSrcRect.x, y: dragSrcRect.y });
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", button: "left", buttons: 1, x: dragSrcRect.x + 60, y: dragSrcRect.y + 30 });
    await until(`Math.abs(document.querySelector('[data-node-id="src:dev:02:00:00:00:00:10"]').getBoundingClientRect().x +
      document.querySelector('[data-node-id="src:dev:02:00:00:00:00:10"]').getBoundingClientRect().width / 2 - ${dragSrcRect.x + 60}) <= 1`);
    assert.equal(await js('document.querySelector(".topology-canvas-wrap").dataset.manualPositions'), "false");
    await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", clickCount: 1, x: dragSrcRect.x + 60, y: dragSrcRect.y + 30 });
    await until('document.querySelector(".topology-canvas-wrap")?.dataset.manualPositions === "true" && document.querySelector("#topology-auto-layout") !== null');
    await js('document.querySelector("#topology-auto-layout").click()');
    await until('document.querySelector(".topology-canvas-wrap")?.dataset.manualPositions === "false" && document.querySelector("#topology-auto-layout") === null');

    // Wheel zoom (plain mouse wheel + Ctrl/trackpad pinch) zooms topology canvas without leaking to page scroll.
    try {
      await js('document.querySelector(\'[aria-label="Reset zoom to 100%"]\').click()');
      await until('document.querySelector(".topology-canvas-wrap").dataset.scale === "1.000"');
      const wheelBefore = await js<{ x: number; y: number; scale: number; scrollY: number; scrollable: boolean }>(`(() => {
        const spacer = document.createElement("div");
        spacer.id = "__wheel-scroll-spacer";
        spacer.style.height = "1600px";
        document.body.appendChild(spacer);
        window.scrollTo(0, 0);
        const wrap = document.querySelector(".topology-canvas-wrap");
        const rect = wrap.getBoundingClientRect();
        return {
          x: Math.round(rect.left + rect.width / 2),
          y: Math.round(rect.top + rect.height / 2),
          scale: Number(wrap.dataset.scale),
          scrollY: window.scrollY,
          scrollable: document.documentElement.scrollHeight > window.innerHeight + 400,
        };
      })()`);
      assert.equal(wheelBefore.scrollable, true, "page must be vertically scrollable to prove wheel zoom does not leak");
      assert.equal(wheelBefore.scrollY, 0);
      assert.ok(Number.isFinite(wheelBefore.scale) && wheelBefore.scale > 0);
      // Wheel zoom transforms cleanly WITHOUT automatic re-layout or backend /api/moon/topology re-fetch,
      // and reveals contextual Re-layout / Reset view controls!
      const wheelTopoReqsBefore = observeMock.requests.filter(r => r.path === "/api/moon/topology").length;
      const graphScale = 'Number(document.querySelector(".topology-canvas-wrap").dataset.scale)';
      for (let i = 0; i < 3; i++) {
        const before = await js<number>(graphScale);
        await call("Input.dispatchMouseEvent", {
          type: "mouseWheel",
          x: wheelBefore.x,
          y: wheelBefore.y,
          deltaX: 0,
          deltaY: 120,
        });
        await until(`${graphScale} < ${before}`);
      }
      const wheelAfterOut = await js<{ scale: number; scrollY: number }>(`({
        scale: Number(document.querySelector(".topology-canvas-wrap").dataset.scale),
        scrollY: window.scrollY,
      })`);
      assert.equal(wheelAfterOut.scrollY, 0, "mouse wheel zoom-out on topology canvas must not scroll the page");
      assert.ok(wheelAfterOut.scale < wheelBefore.scale, `mouse wheel should zoom out (${wheelBefore.scale} -> ${wheelAfterOut.scale})`);
      assert.equal(Math.round(wheelAfterOut.scale * 100), 71);
      const githubCard = `document.querySelector('[data-node-id="dst:dom:api.github.com"]')`;
      const firstPort = `${githubCard}.querySelector("[data-port-row]")`;
      assert.equal(await js(`${firstPort}.checkVisibility()`), true);
      assert.match(await js<string>(`${githubCard}.innerText`), /1\s+live[\s\S]*443\/TCP[\s\S]*↓239\.3 KiB\/s/);
      const uploadShare = await js<number>(`(() => {
        const bar = ${githubCard}.querySelector("[data-traffic-basis=rate]");
        return bar.firstElementChild.getBoundingClientRect().width / bar.getBoundingClientRect().width;
      })()`);
      assert.ok(Math.abs(uploadShare - 18_400 / (18_400 + 245_000)) < 0.001);
      await call("Input.dispatchMouseEvent", { type: "mouseWheel", x: wheelBefore.x, y: wheelBefore.y, deltaX: 0, deltaY: 80, modifiers: 2 });
      await until('Number(document.querySelector(".topology-canvas-wrap").dataset.scale) < 0.6');
      assert.ok(await js(`(() => {
        const graph = document.querySelector(".topology-canvas-wrap"), scale = Number(graph.dataset.scale);
        const headings = [...graph.querySelectorAll("[data-zone-frame] foreignObject")];
        return headings.length > 0 && headings.every(heading => {
          const label = heading.querySelector("span.truncate"), rect = label.getBoundingClientRect();
          const box = heading.getBoundingClientRect();
          return parseFloat(getComputedStyle(label).fontSize) * scale >= 7 &&
            rect.left >= box.left - 1 && rect.right <= box.right + 1 && rect.top >= box.top - 1 && rect.bottom <= box.bottom + 1;
        });
      })()`), "group labels remain readable and fit their frames when zoomed out");
      assert.equal(await js(`${firstPort}.checkVisibility()`), true);
      assert.match(await js<string>(`${githubCard}.innerText`), /↓239\.3 KiB\/s/);
      assert.equal(
        observeMock.requests.filter(r => r.path === "/api/moon/topology").length,
        wheelTopoReqsBefore,
        "wheel zoom must transform canvas without auto-relayout or backend /api/moon/topology re-fetch",
      );
      await until('document.querySelector("#topology-reset-view") !== null');
      // Contextual Reset view restores centered fit-to-viewport cleanly.
      await js('document.querySelector("#topology-reset-view").click()');
      await until('document.querySelector("#topology-reset-view") === null');

      // Trackpad pinch (ctrlKey + wheel) zooms in cleanly without scrolling the page, and contextual Re-layout works!
      const pinchBaseScale = await js<number>('Number(document.querySelector(".topology-canvas-wrap").dataset.scale)');
      for (let i = 0; i < 4; i++) {
        await call("Input.dispatchMouseEvent", {
          type: "mouseWheel",
          x: wheelBefore.x,
          y: wheelBefore.y,
          deltaX: 0,
          deltaY: -80,
          modifiers: 2, // Ctrl
        });
      }
      await until(`Number(document.querySelector(".topology-canvas-wrap")?.dataset.scale) > ${pinchBaseScale} + 0.2`);
      await delay(80);
      const wheelAfterPinch = await js<{ scale: number; scrollY: number }>(`({
        scale: Number(document.querySelector(".topology-canvas-wrap").dataset.scale),
        scrollY: window.scrollY,
      })`);
      assert.equal(wheelAfterPinch.scrollY, 0, "Ctrl+wheel / trackpad pinch on topology canvas must not scroll the page");
      assert.ok(wheelAfterPinch.scale > pinchBaseScale, `Ctrl+wheel pinch should zoom in (${pinchBaseScale} -> ${wheelAfterPinch.scale})`);
      await until('document.querySelector("#topology-auto-layout") !== null');
      await js('document.querySelector("#topology-auto-layout").click()');
      await until('document.querySelector("#topology-auto-layout") === null');
    } finally {
      await js('document.querySelector("#__wheel-scroll-spacer")?.remove(); window.scrollTo(0, 0); document.querySelector(\'[aria-label="Fit graph to view"]\')?.click()');
      await until('!document.querySelector(".hubble-world").getAnimations({subtree:true}).some(a => a.id === "topology-camera" || a.id === "topology-placement")');
    }

    // Hover stability across live topology snapshot refreshes + clicked node filter parity with N live!
    const hoverTargetPt = await js<{ x: number; y: number } | null>(`(() => {
      const card = document.querySelector('.topology-canvas-wrap [data-node-id="src:dev:02:00:00:00:00:10"]');
      if (!card) return null;
      const rect = card.getBoundingClientRect();
      return { x: Math.round(rect.left + rect.width / 2), y: Math.round(rect.top + rect.height / 2) };
    })()`);
    assert.ok(hoverTargetPt, "topology source card rect available");
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: hoverTargetPt.x, y: hoverTargetPt.y });
    await until('Boolean(document.querySelector(".topology-canvas-wrap")?.dataset.hoverNode) && document.querySelector(".topology-canvas-wrap [role=tooltip]") !== null');
    const hoveredNodeId = await js<string>('document.querySelector(".topology-canvas-wrap").dataset.hoverNode');
    assert.ok(hoveredNodeId.startsWith("src:"), `expected hovered source node, got ${hoveredNodeId}`);
    // Trigger a live topology snapshot refresh while pointer remains stationary over the hovered card: hover must NOT flicker/reset!
    await js('document.querySelector(\'[aria-label="Refresh topology"]\')?.click()');
    await delay(220);
    assert.equal(
      await js<string | undefined>('document.querySelector(".topology-canvas-wrap")?.dataset.hoverNode'),
      hoveredNodeId,
      "hover state remains rock-steady across live topology refreshes",
    );
    assert.ok(
      await js('document.querySelector(".topology-canvas-wrap [role=tooltip]") !== null'),
      "floating hover tooltip remains visible without strobe flicker",
    );

    // Single click on topology card = Non-Destructive Selection & Cross-Highlight (NEVER hides other rows or mutates global filter!).
    const totalShownBeforeSelect = await js<number>('Number(document.querySelector(".observe-flows-counts")?.dataset.flowShown ?? 0)');
    await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "left", clickCount: 1, x: hoverTargetPt.x, y: hoverTargetPt.y });
    await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", clickCount: 1, x: hoverTargetPt.x, y: hoverTargetPt.y });
    await until('document.querySelector(".observe-flows-panel [data-selection-scope-chip]") !== null');
    assert.equal(await js('document.querySelector(".observe-filter-chips")'), null, "single-clicking a card must NOT mutate global FlowFilter");
    assert.equal(await js('document.querySelector(".topology-canvas-wrap")?.dataset.selectedNode'), hoveredNodeId);
    assert.equal(
      await js<number>('Number(document.querySelector(".observe-flows-counts")?.dataset.flowShown ?? 0)'),
      totalShownBeforeSelect,
      "single-clicking a topology card highlights matching flows WITHOUT hiding other Traffic Log rows",
    );
    assert.ok(
      await js<number>('document.querySelectorAll(\'[aria-label="Live flows table"] tbody tr[data-flow-highlighted="true"]\').length') >= 1,
      "matching Traffic Log rows are highlighted when a Topology card is selected",
    );
    // Selecting a topology card auto-hoists highlighted flows to the top of Traffic Log while keeping all rows accessible;
    // clicking `Selected ↑` (#flows-pin-selected) toggles between hoisted and raw timeline order.
    await until('document.querySelector("#flows-pin-selected")?.getAttribute("aria-pressed") === "true"');
    assert.equal(
      await js('document.querySelector(\'[aria-label="Live flows table"] tbody tr[data-flow-id]\')?.dataset.flowHighlighted'),
      "true",
      "selecting a topology card auto-hoists highlighted flows to the top of Traffic Log",
    );
    await js('document.querySelector("#flows-pin-selected").click()');
    await until('document.querySelector("#flows-pin-selected")?.getAttribute("aria-pressed") === "false"');
    await js('document.querySelector("#flows-pin-selected").click()');
    await until('document.querySelector("#flows-pin-selected")?.getAttribute("aria-pressed") === "true"');
    await js('document.querySelector("#flows-pin-selected").click()');
    await until('document.querySelector("#flows-pin-selected")?.getAttribute("aria-pressed") === "false"');

    // Right-click context menu on a card offers Inspect, Focus, Filter (Include), Exclude (NOT), Copy!
    await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "right", clickCount: 1, x: hoverTargetPt.x, y: hoverTargetPt.y });
    await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "right", clickCount: 1, x: hoverTargetPt.x, y: hoverTargetPt.y });
    await until('document.querySelector("[data-topology-context-menu]") !== null');
    await js('document.querySelector(\'[data-topology-context-menu] [data-context-action="include"]\').click()');
    await until('document.querySelector(".observe-filter-chips") !== null && document.querySelector("[data-topology-context-menu]") === null');
    await js(`document.querySelector('.observe-filter-chips [aria-label^="Remove filter"]').click()`);
    await until('document.querySelector(".observe-filter-chips") === null');
    await js('document.querySelector("[data-clear-selection-scope]")?.click()');
    await until('document.querySelector("[data-selection-scope-chip]") === null');

    // Right-click context menu on a Traffic Log row offers Inspect, Filter/Exclude by source/dest/outbound/rule, Copy!
    const flowRowPt = await js<{ x: number; y: number } | null>(`(() => {
      const row = document.querySelector('[aria-label="Live flows table"] tbody tr[data-flow-id="flow-101"]');
      if (!row) return null;
      const r = row.getBoundingClientRect();
      return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
    })()`);
    assert.ok(flowRowPt, "flow-101 row visible for context menu test");
    await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "right", clickCount: 1, x: flowRowPt.x, y: flowRowPt.y });
    await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "right", clickCount: 1, x: flowRowPt.x, y: flowRowPt.y });
    await until('document.querySelector("[data-flows-context-menu]") !== null');
    await js('document.querySelector(\'[data-flows-context-menu] [data-flow-context-action="include-dest"]\').click()');
    await until('document.querySelector(".observe-filter-chips")?.textContent.includes("api.github.com") && document.querySelector("[data-flows-context-menu]") === null');
    await js('[...document.querySelectorAll(".observe-filter-chips button")].find(b => b.textContent.trim() === "Reset all")?.click()');
    await until('document.querySelector(".observe-filter-chips") === null');

    // Double-click on a card glides straight into the Unified Inspector, and ← Topology returns with zero stuck hover!
    await js('document.querySelector(\'.topology-canvas-wrap [data-node-id="src:dev:02:00:00:00:00:10"]\').dispatchEvent(new MouseEvent("dblclick", { bubbles: true }))');
    await until('document.querySelector(".topology-split")?.dataset.workspaceStage === "inspector" && document.querySelector("#observe-inspector-pane") !== null');
    await js('document.querySelector("#inspector-back-topology")?.click()');
    await until('document.querySelector(".topology-split")?.dataset.workspaceStage === "topology"');
    assert.equal(await js('document.querySelector(".topology-canvas-wrap")?.dataset.hoverNode'), undefined, "returning from Inspector leaves zero stuck hover");
    await js('document.querySelector("[data-clear-selection-scope]")?.click()');
    await until('document.querySelector("[data-selection-scope-chip]") === null');
    await js('document.querySelector("#flows-clear-selected")?.click()');
    await until('document.querySelector("[data-flow-selection-bar]") === null');
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: 2, y: 2 });

    // Single-click previews the path without entering bulk selection.
    assert.equal(await js('document.querySelector(".topology-split")?.dataset.workspaceStage'), "topology");
    await js('document.querySelector(\'[aria-label="Live flows table"] tbody tr[data-flow-id="flow-101"]\').click()');
    await until('document.querySelector(\'tr[data-flow-id="flow-101"]\')?.ariaCurrent === "true" && document.querySelector("[data-flow-selection-bar]") === null');
    assert.equal(await js('document.querySelector(".topology-split")?.dataset.workspaceStage'), "topology", "preview keeps Topology visible");
    await until('!!document.querySelector(\'.topology-canvas-wrap [data-spotlight-edge="out:proxy_jp->dst:dom:api.github.com"]\')');
    assert.ok(
      await js('document.querySelector(".topology-canvas-wrap [data-spotlight-pill]")?.textContent?.includes("domain(") || document.querySelector(".topology-canvas-wrap [data-spotlight-pill]")?.textContent?.length > 0'),
      "selecting a Traffic Log row spotlights the exact path and readable matched rule pill on Topology",
    );
    await js('document.querySelector(\'tr[data-flow-id="flow-101"] input[type=checkbox]\').click()');
    // Clicking explicit Inspect button (#flows-inspect-selected) glides into Unified Inspector, and Esc returns cleanly.
    await js('document.querySelector("#flows-inspect-selected").click()');
    await until('document.querySelector(".topology-split")?.dataset.workspaceStage === "inspector" && document.querySelector("#observe-inspector-pane .trace-result") !== null');
    await key("Escape", 27);
    await until('document.querySelector(".topology-split")?.dataset.workspaceStage === "topology"');
    // Double-clicking a flow row also glides smoothly into Unified Inspector directly (no modal drawer!).
    await js('document.querySelector(\'[aria-label="Live flows table"] tbody tr[data-flow-id="flow-101"]\').dispatchEvent(new MouseEvent("dblclick", { bubbles: true }))');
    await until('document.querySelector(".topology-split")?.dataset.workspaceStage === "inspector" && document.querySelector("#observe-inspector-pane .trace-result") !== null');
    assert.equal(await js('document.querySelector("#observe-flow-drawer")'), null, "desktop uses seamless sliding Inspector pane, not a modal drawer");
    // Single prominent ← Topology return button (zero duplicate #topology-collapse-toggle or #inspector-toggle-split!).
    assert.ok(await js('document.querySelector("#inspector-back-topology")?.checkVisibility() === true'), "single prominent ← Topology button visible");
    assert.equal(await js('document.querySelector("#topology-collapse-toggle")'), null, "no duplicate Topology button in Row 2 while Inspector is open");
    assert.equal(await js('document.querySelector("#inspector-toggle-split")'), null, "no redundant Split/Topology button in Inspector header");
    await delay(260);
    assert.equal(
      await js('(() => { const log = document.querySelector(".observe-flows-panel").getBoundingClientRect(); const ins = document.querySelector("#observe-inspector-pane").getBoundingClientRect(); return log.width > 300 && ins.width > 400 && log.right <= ins.left + 2; })()'),
      true,
      "Traffic Log glides seamlessly to left pane beside right Inspector pane",
    );
    assert.match(await js('document.querySelector("#observe-inspector-pane").textContent'), /api\.github\.com|routing\//);
    assert.equal(await js('document.documentElement.scrollWidth <= document.documentElement.clientWidth'), true, "sliding inspector stage has no horizontal overflow at 1440x900");
    if (process.env.PANCAKE_SCREENSHOT_DIR) {
      await js("window.scrollTo(0, 0)");
      const shot = await call("Page.captureScreenshot", { captureBeyondViewport: false });
      await writeFile(join(process.env.PANCAKE_SCREENSHOT_DIR, "pancake-live-sliding-inspector.png"), Buffer.from(shot.data, "base64"));
    }

    // Switch to DNS & Context tab inside sliding Inspector pane + verify correlated DNS & Related Flow jump!
    await js('[...document.querySelectorAll("#observe-inspector-pane [role=tab], #observe-inspector-pane button")].find(el => el.textContent.includes("DNS & Context"))?.click()');
    await until('document.querySelector("#inspector-dns-context-panel") !== null && document.querySelector(\'#inspector-dns-context-panel [data-matched-dest="true"]\') !== null');
    const contextText = await js<string>('document.querySelector("#inspector-dns-context-panel").textContent');
    assert.match(contextText, /github-api\.edge\.net/, "DNS CNAME chain rendered");
    assert.match(contextText, /140\.82\.121\.6/, "correlated answer IP rendered");
    assert.match(contextText, /uploads\.github\.com/, "shared-IP DomainRegistry evidence rendered");
    assert.match(contextText, /br-lan/, "resolved ingress interface rendered");
    assert.match(contextText, /eth1/, "resolved bridge port rendered");
    assert.match(contextText, /Failover/, "failover badge rendered");
    assert.match(contextText, /4f91c2a0/, "keylog ClientRandom metadata rendered");
    if (process.env.PANCAKE_SCREENSHOT_DIR) {
      await delay(200);
      await js("window.scrollTo(0, 0)");
      const shot = await call("Page.captureScreenshot", { captureBeyondViewport: false });
      await writeFile(join(process.env.PANCAKE_SCREENSHOT_DIR, "pancake-flow-dns-context.png"), Buffer.from(shot.data, "base64"));
    }

    // 1-click jump to a Related Flow inside DNS & Context panel updates Inspector instantaneously.
    await js('document.querySelector(\'#inspector-dns-context-panel [data-related-flow-id="flow-102"]\')?.click()');
    await until('document.querySelector("#observe-inspector-pane")?.textContent.includes("dash.cloudflare.com")');

    // 1-click "← Topology" slides smoothly back to [Topology (Left) | Traffic Log (Right)].
    await js('document.querySelector("#inspector-back-topology")?.click()');
    await until('document.querySelector(".topology-split")?.dataset.workspaceStage === "topology"');
    await delay(260);
    assert.equal(
      await js('(() => { const c = document.querySelector(".topology-canvas-wrap").getBoundingClientRect(); const t = document.querySelector(".observe-flows-panel").getBoundingClientRect(); return c.width > 400 && c.right < t.left; })()'),
      true,
      "clicking ← Topology glides smoothly back to [Topology | Traffic Log]",
    );

    // Showing policies adds exactly one tier; an inspected MITM route can have its own gateway tier.
    const columns = 'Number(document.querySelector(".topology-canvas-wrap")?.dataset.columns)';
    const withoutPolicies = await js<number>(columns);
    await js('document.querySelector("#topology-policy-toggle").click()');
    await until(`${columns} === ${withoutPolicies + 1}`);
    await js('document.querySelector("#topology-policy-toggle").click()');
    await until(`${columns} === ${withoutPolicies}`);

    // Destination Geo grouping toggle (`By Outbound | By Geo`) renders Geo zone frames, persists in URL hash, and restores cleanly.
    assert.equal(await js('document.querySelector("#topology-group-outbound")?.getAttribute("aria-pressed")'), "true");
    await js('document.querySelector("#topology-group-geo").click()');
    await until('document.querySelector(".topology-canvas-wrap")?.dataset.destGroupBy === "geo" && document.querySelectorAll(".topology-canvas-wrap [data-zone-frame=dest_geo]").length >= 2');
    assert.ok(await js('location.hash.includes("group=geo")'), "By Geo persists group=geo in URL hash");
    await js('document.querySelector("#topology-group-outbound").click()');
    await until('document.querySelector(".topology-canvas-wrap")?.dataset.destGroupBy === "outbound" && document.querySelectorAll(".topology-canvas-wrap [data-zone-frame=dest_cluster]").length >= 1');

    // New arrivals stay accessible above the table while a row is selected.
    await js('if (!document.querySelector("[data-flow-selection-bar]")) document.querySelector(\'tr[data-flow-id="flow-101"] input[type=checkbox]\').click()');
    await until('document.querySelector("[data-flow-selection-bar]") !== null');
    const newBannerFlow = {
      ...observeMock.flows[0]!,
      id: "flow-banner-999",
      flow_id: "999",
      domain: "banner-check.example.com",
      started_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };
    const bannerPayload = `id: 999\ndata: ${JSON.stringify({ seq: 999, timestamp: new Date().toISOString(), type: "flow_open", flow: newBannerFlow })}\n\n`;
    for (const s of observeMock.activeStreams) s.write(bannerPayload);
    await until('document.querySelector("#flows-jump-latest") !== null');
    const bannerClear = await js<boolean>(`(() => {
      const bar = document.querySelector("#flows-jump-latest");
      const row1 = document.querySelector('[aria-label="Live flows table"] tbody tr[data-flow-id]');
      if (!bar || !row1) return false;
      return bar.getBoundingClientRect().bottom <= row1.getBoundingClientRect().top + 1;
    })()`);
    assert.equal(bannerClear, true, "the new flows action sits above the first row");
    await js('document.querySelector("#flows-jump-latest").click()');
    await until('document.querySelector("#flows-jump-latest") === null');
    await js('document.querySelector("#flows-clear-selected")?.click()');
    await until('document.querySelector("[data-flow-selection-bar]") === null');

    // The control can keep focus while the expanded snapshot arrives.
    await js('document.querySelector(\'[aria-label="Fit graph to view"]\')?.click()');
    const world = 'document.querySelector(".topology-canvas-wrap .hubble-world")';
    const settled = `!${world}.getAnimations({subtree:true}).some(a => a.id === "topology-camera" || a.id === "topology-placement")`;
    await until(settled);
    const destinations = `${world}.querySelectorAll('[data-node-column="destination"]:not([data-node-kind="collapsed"])').length`;
    const beforeExpand = await js<number>(destinations);
    await js(`${world}.querySelector('[data-node-column="source"] button').focus({preventScroll:true})`);
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: " ", code: "Space", windowsVirtualKeyCode: 32 });
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: " ", code: "Space", windowsVirtualKeyCode: 32 });
    await until(`${world}.closest('.topology-canvas-wrap').dataset.selectedNodesCount === '1'`);
    const moreCardRect = await js<{ x: number; y: number } | null>(`(() => {
      const card = document.querySelector('.topology-canvas-wrap [data-node-kind="collapsed"]');
      if (!card) return null;
      card.focus({preventScroll:true});
      const r = card.getBoundingClientRect();
      return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
    })()`);
    assert.ok(moreCardRect, "+N more collapsed card should be visible after Fit");
    const moreReqStart = observeMock.requests.length;
    await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "left", clickCount: 1, x: moreCardRect.x, y: moreCardRect.y });
    await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", clickCount: 1, x: moreCardRect.x, y: moreCardRect.y });
    await until(`${destinations} > ${beforeExpand} && ${settled} && (() => {
      const bounds = ${world}.closest('.topology-canvas-wrap').getBoundingClientRect();
      return [...${world}.querySelectorAll('[data-node-id], [data-zone-frame] > rect:first-child')].every(el => {
        const r = el.getBoundingClientRect();
        return r.left >= bounds.left - 1 && r.top >= bounds.top - 1 &&
          r.right <= bounds.right + 1 && r.bottom <= bounds.bottom - 38;
      });
    })()`);
    assert.equal(await js(`${world}.closest('.topology-canvas-wrap').dataset.selectedNodesCount`), "1");
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    const moreStream = observeMock.requests.slice(moreReqStart).find(r => r.path === "/api/moon/stream");
    assert.ok(((moreStream?.body as ObserveStreamRequest)?.topology_column_limits?.destination ?? 0) >= 18,
      "clicking +N more raises the destination subscription limit");

    await js('[...document.querySelectorAll(".topology-canvas-wrap button")].find(b => b.textContent.includes("Collapse"))?.click()');
    await delay(150);
    const expandReqStart = observeMock.requests.length;
    await js('[...document.querySelectorAll(".topology-canvas-wrap button")].find(b => b.textContent.includes("Expand"))?.click()');
    await delay(200);
    const expandedStreamReq = observeMock.requests.slice(expandReqStart).find(r => r.path === "/api/moon/stream");
    assert.ok(
      ((expandedStreamReq?.body as { topology_column_limits?: Record<string, number> })?.topology_column_limits?.destination ?? 0) > 16,
      "clicking Expand syncs topology_column_limits into SSE /api/moon/stream",
    );
    await js('[...document.querySelectorAll(".topology-canvas-wrap button")].find(b => b.textContent.includes("Collapse"))?.click()');
    await delay(150);

    // Userspace is available both as a flow filter and as a Traffic Log mode.
    await js('document.querySelector("#observe-filter-userspace").click()');
    await until('document.querySelector(".observe-filter-chips")?.textContent.includes("datapath:userspace")');
    await js('document.querySelector("#observe-filter-userspace").click()');
    await until('document.querySelector(".observe-filter-chips") === null');
    await choose("#flows-mode-picker", "Userspace");
    await choose("#flows-mode-picker", "All flows");

    // Dynamic Auto-Expansion: collapsing Traffic Log expands Topology canvas to ~100% width.
    const beforeCollapse = await js<{ width: number }>(
      '(() => { const el = document.querySelector(".topology-canvas-wrap"); return { width: el.getBoundingClientRect().width }; })()',
    );
    await js('document.querySelector("#topology-log-toggle").click()');
    await until('document.querySelector(".observe-flows-panel") === null');
    await delay(200);
    const afterCollapse = await js<{ width: number }>(
      '(() => { const el = document.querySelector(".topology-canvas-wrap"); return { width: el.getBoundingClientRect().width }; })()',
    );
    assert.ok(afterCollapse.width > beforeCollapse.width * 1.4, `collapsing log should expand canvas (${beforeCollapse.width} -> ${afterCollapse.width})`);
    // Re-expand Traffic Log.
    await js('document.querySelector("#topology-log-toggle").click()');
    await until('document.querySelector(".observe-flows-panel") !== null');
    // ResizeObserver repacks the graph after the pane reappears. Aim at its painted position.
    await until(`(async () => {
      const card = document.querySelector(".topology-canvas-wrap [data-node-id]");
      if (!card) return false;
      const before = card.getBoundingClientRect();
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      const after = card.getBoundingClientRect();
      return before.x === after.x && before.y === after.y && before.width === after.width
        && document.elementFromPoint(after.left + after.width / 2, after.top + after.height / 2)?.closest("[data-node-id]") === card;
    })()`);

    // Regression: moving pointer from a hovered Topology card onto empty canvas background immediately exits hover spotlight!
    const hoverPoints = await js<{ cardX: number; cardY: number; blankX: number; blankY: number } | null>(`(() => {
      const wrap = document.querySelector(".topology-canvas-wrap");
      const card = wrap?.querySelector("[data-node-id]");
      if (!wrap || !card) return null;
      const wr = wrap.getBoundingClientRect();
      const cr = card.getBoundingClientRect();
      return {
        cardX: Math.round(cr.left + cr.width / 2),
        cardY: Math.round(cr.top + cr.height / 2),
        blankX: Math.round(wr.left + 8),
        blankY: Math.round(wr.top + 8),
      };
    })()`);
    assert.ok(hoverPoints, "topology canvas renders interactive node card for hover spotlight check");
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: hoverPoints.blankX, y: hoverPoints.blankY });
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: hoverPoints.cardX, y: hoverPoints.cardY });
    await until('Boolean(document.querySelector(".topology-canvas-wrap")?.getAttribute("data-hover-node"))');
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: hoverPoints.blankX, y: hoverPoints.blankY });
    await until('!document.querySelector(".topology-canvas-wrap")?.getAttribute("data-hover-node")');

    // Regression: Traffic Log draggable column resizer adjusts Route width smoothly & double-click resets without overflow!
    const routeColResize = await js<{ handleX: number; handleY: number; beforeW: number; hit: string } | null>(`(() => {
      const handle = document.querySelector('.observe-flows-panel [data-col-resize="compact-src-dst"]');
      const routeTh = [...document.querySelectorAll(".observe-flows-panel thead th")].find(th => th.textContent?.includes("Route"));
      if (!handle || !routeTh) return null;
      handle.scrollIntoView({ block: "nearest", inline: "nearest" });
      const hr = handle.getBoundingClientRect();
      const hx = Math.round(hr.left + hr.width / 2);
      const hy = Math.round(hr.top + hr.height / 2);
      const hitEl = document.elementFromPoint(hx, hy);
      return {
        handleX: hx,
        handleY: hy,
        beforeW: Math.round(routeTh.getBoundingClientRect().width),
        hit: hitEl ? hitEl.tagName + ":" + (hitEl.getAttribute("data-col-resize") || hitEl.parentElement?.getAttribute("data-col-resize") || hitEl.className) : "null",
      };
    })()`);
    if (routeColResize) {
      assert.ok(routeColResize.beforeW >= 140, `Route column has generous default width >= 140px, got ${routeColResize.beforeW}px`);
      await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: routeColResize.handleX, y: routeColResize.handleY });
      await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "left", buttons: 1, clickCount: 1, x: routeColResize.handleX, y: routeColResize.handleY });
      await call("Input.dispatchMouseEvent", { type: "mouseMoved", button: "left", buttons: 1, x: routeColResize.handleX - 40, y: routeColResize.handleY });
      await delay(60);
      await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", clickCount: 1, x: routeColResize.handleX - 40, y: routeColResize.handleY });
      await delay(80);
      const widenedW = await js<number>('Math.round(([...document.querySelectorAll(".observe-flows-panel thead th")].find(th => th.textContent?.includes("Route"))?.getBoundingClientRect().width) ?? 0)');
      assert.ok(widenedW > routeColResize.beforeW + 15, `dragging divider left widens Route column (${routeColResize.beforeW} -> ${widenedW}, hit=${routeColResize.hit})`);
      assert.equal(await js("document.documentElement.scrollWidth <= document.documentElement.clientWidth"), true, "resizing flow column causes zero horizontal overflow");
      // Double-click resets back to default width.
      await js('document.querySelector(\'.observe-flows-panel [data-col-resize="compact-src-dst"]\')?.dispatchEvent(new MouseEvent("dblclick", { bubbles: true }))');
      await delay(80);
      const resetW = await js<number>('Math.round(([...document.querySelectorAll(".observe-flows-panel thead th")].find(th => th.textContent?.includes("Route"))?.getBoundingClientRect().width) ?? 0)');
      assert.ok(Math.abs(resetW - routeColResize.beforeW) <= 4, `double-click resets Route column width (${widenedW} -> ${resetW}, expected ~${routeColResize.beforeW})`);
    }

    // Traffic Log sort switch: Timeline | Top Rate | Top Bytes.
    assert.equal(await js('document.querySelector("#flows-sort-timeline")?.getAttribute("aria-pressed")'), "true");
    await js('document.querySelector("#flows-sort-rate").click()');
    await until('document.querySelector("#flows-sort-rate")?.getAttribute("aria-pressed") === "true"');
    await js('document.querySelector("#flows-sort-bytes").click()');
    await until('document.querySelector("#flows-sort-bytes")?.getAttribute("aria-pressed") === "true"');
    await js('document.querySelector("#flows-sort-timeline").click()');
    await until('document.querySelector("#flows-sort-timeline")?.getAttribute("aria-pressed") === "true"');

    // Redesigned Device Selector + FilterBar chip sync + reset (Focus button removed in favor of unified Selection/Spotlight!).
    assert.equal(await js('document.querySelector("#topology-focus-toggle")'), null, "redundant Focus button removed from Observe toolbar");
    await js('document.querySelector("#observe-device-picker-trigger").click()');
    await until('document.querySelector(".observe-device-popover") !== null && document.querySelector("#observe-device-search") !== null');
    await js('[...document.querySelectorAll(".observe-device-popover button")].find(b => b.textContent.includes("macbook-pro")).click()');
    await until('document.querySelector(".observe-filter-chips")?.textContent.includes("mac:02:00:00:00:00:10")');
    await js(`document.querySelector('.observe-device-selector [aria-label^="Remove filter"]').click()`);
    await until('document.querySelector(".observe-filter-chips") === null');

    // Unified Filter+DSL Input: single #observe-filter-input (NO separate DSL toggle button!) handles BOTH
    // structured tokens (`outbound:proxy_jp`, `-outbound:direct`) AND dae predicate expressions (`domain(suffix:example.com) && !country(CN)`).
    assert.equal(
      await js('[...document.querySelectorAll(".observe-filter-bar button")].some(b => /\\bDSL\\b/i.test(b.textContent || ""))'),
      false,
      "Unified FilterBar has NO separate DSL toggle button",
    );
    await js('document.querySelector("#observe-filter-input").focus()');
    await call("Input.insertText", { text: "outbound:proxy_jp" });
    await js('document.querySelector("#observe-filter-input").closest("form").requestSubmit()');
    await until('document.querySelector(".observe-filter-chips")?.textContent.includes("outbound:proxy_jp")');
    await js('document.querySelector("#observe-filter-input").focus()');
    await call("Input.insertText", { text: "domain(suffix:example.com) && !country(CN)" });
    await js('document.querySelector("#observe-filter-input").closest("form").requestSubmit()');
    await until('document.querySelector(\'.observe-filter-chips [data-chip-field="expr"]\')?.textContent.includes("domain(suffix:example.com) && !country(CN)")');
    assert.ok(
      observeMock.requests.some(
        r =>
          (r.path === "/api/moon/flows/query" || r.path === "/api/moon/topology") &&
          (r.body as { filter?: { expr?: string } })?.filter?.expr === "domain(suffix:example.com) && !country(CN)",
      ),
      "Unified Filter+DSL input submits raw predicate expression as filter.expr to backend",
    );
    // Clicking the expr chip populates #observe-filter-input for inline editing.
    await js('document.querySelector(\'.observe-filter-chips [data-chip-edit-expr="true"]\').click()');
    assert.equal(
      await js('document.querySelector("#observe-filter-input").value'),
      "domain(suffix:example.com) && !country(CN)",
      "clicking expr chip loads predicate back into #observe-filter-input",
    );
    await js('[...document.querySelectorAll(".observe-filter-chips button")].find(b => b.textContent.trim() === "Reset all")?.click()');
    await until('document.querySelector(".observe-filter-chips") === null');

    // First-class Filter Exclusion (反选): -outbound:direct token, 1-click chip Include <-> Exclude flip, and Device Picker 1-click exclude!
    await js('document.querySelector("#observe-filter-input").focus()');
    await call("Input.insertText", { text: "-outbound:direct" });
    await js('document.querySelector("#observe-filter-input").closest("form").requestSubmit()');
    await until('document.querySelector(\'.observe-filter-chips [data-negated="true"]\')?.textContent.includes("≠ outbound:direct")');
    // Flip exclude chip -> include chip in 1 click!
    await js('document.querySelector(\'.observe-filter-chips [data-chip-invert]\').click()');
    await until('document.querySelector(\'.observe-filter-chips [data-negated="true"]\') === null && document.querySelector(".observe-filter-chips")?.textContent.includes("outbound:direct")');
    // Flip back to exclude, then reset.
    await js('document.querySelector(\'.observe-filter-chips [data-chip-invert]\').click()');
    await until('document.querySelector(\'.observe-filter-chips [data-negated="true"]\')?.textContent.includes("≠ outbound:direct")');
    await js('[...document.querySelectorAll(".observe-filter-chips button")].find(b => b.textContent.trim() === "Reset all")?.click()');
    await until('document.querySelector(".observe-filter-chips") === null');

    // Device Picker MAC+IP sub-menu: expand macbook-pro (2 IPs: IPv4 + IPv6) and filter by individual IPv6!
    await js('document.querySelector("#observe-device-picker-trigger").click()');
    await until('document.querySelector(\'.observe-device-popover [data-device-expand="mac:02:00:00:00:00:10"]\') !== null');
    await js('document.querySelector(\'.observe-device-popover [data-device-expand="mac:02:00:00:00:00:10"]\').click()');
    await until('document.querySelector(\'.observe-device-popover [data-device-ip-select="fd00::10"]\') !== null');
    await js('document.querySelector(\'.observe-device-popover [data-device-ip-select="fd00::10"]\').click()');
    await until('document.querySelector(".observe-filter-chips")?.textContent.includes("src:fd00::10")');
    await js(`document.querySelector('.observe-device-selector [aria-label="Remove filter src:fd00::10"]').click()`);
    await until('document.querySelector(".observe-filter-chips") === null');

    // Device Picker 1-click Exclude button hides noisy device across Topology & Traffic Log.
    await js('document.querySelector("#observe-device-picker-trigger").click()');
    await until('document.querySelector(\'.observe-device-popover [data-device-exclude="mac:02:00:00:00:00:10"]\') !== null');
    await js('document.querySelector(\'.observe-device-popover [data-device-exclude="mac:02:00:00:00:00:10"]\').click()');
    await until('document.querySelector(\'.observe-filter-chips [data-negated="true"]\')?.textContent.includes("≠ mac:02:00:00:00:00:10")');
    await key("Escape", 27);
    await js('[...document.querySelectorAll(".observe-filter-chips button")].find(b => b.textContent.trim() === "Reset all")?.click()');
    await until('document.querySelector(".observe-filter-chips") === null');

    // Unified Time Window (1m | 15m | 1h | 24h | All) sends rolling server-side window to both Topology and Flows queries!
    const winReqStart = observeMock.requests.length;
    await js('document.querySelector("#observe-window-all").click()');
    await until('document.querySelector("#observe-window-all")?.getAttribute("aria-pressed") === "true"');
    await delay(150);
    const allFlowQuery = observeMock.requests.slice(winReqStart).find(r => r.path === "/api/moon/flows/query");
    assert.ok(allFlowQuery, "switching liveWindow to All triggers /api/moon/flows/query");
    assert.equal((allFlowQuery.body as { filter?: { window?: string; since?: string } })?.filter?.window, "all", "All window sends rolling window=all");
    assert.equal((allFlowQuery.body as { filter?: { window?: string; since?: string } })?.filter?.since, undefined, "All window omits static since cutoff");
    const win1mStart = observeMock.requests.length;
    await js('document.querySelector("#observe-window-1m").click()');
    await until('document.querySelector("#observe-window-1m")?.getAttribute("aria-pressed") === "true"');
    await delay(150);
    const oneMinFlowQuery = observeMock.requests.slice(win1mStart).find(r => r.path === "/api/moon/flows/query");
    assert.equal((oneMinFlowQuery?.body as { filter?: { window?: string; since?: string } })?.filter?.window, "1m", "1m window sends rolling filter.window=1m to /api/moon/flows/query");
    assert.equal((oneMinFlowQuery?.body as { filter?: { window?: string; since?: string } })?.filter?.since, undefined, "1m window does not inject static since ISO");
    await js('document.querySelector("#observe-window-15m").click()');
    await until('document.querySelector("#observe-window-15m")?.getAttribute("aria-pressed") === "true"');

    // Capture Detailed Settings Popover opens cleanly with L7 Inspect & TLS Keylog controls.
    await js('document.querySelector("#capture-settings-trigger").click()');
    await until('document.querySelector(".observe-capture-popover") !== null && document.querySelector("#inspect-hosts-input") !== null && document.querySelector("#keylog-download-session-button") !== null');
    await key("Escape", 27);
    await until('document.querySelector(".observe-capture-popover") === null');

    // Traffic Log DNS mode: switches to live DNS queries, searches, expands inline detail, and 1-click filters flows by domain.
    await choose("#flows-mode-picker", "DNS", { ignoreCount: true });
    await until('document.querySelector(\'[aria-label="Live DNS queries table"] tbody tr[data-dns-id]\') !== null');
    await js('document.querySelector(\'[aria-label="Live DNS queries table"] tbody tr[data-dns-id="dns-901"]\').click()');
    await until('document.querySelector("#observe-dns-detail-strip") !== null && document.querySelector("#observe-dns-detail-strip").textContent.includes("github-api.edge.net")');
    await js('document.querySelector("#dns-filter-flows-domain").click()');
    await until('document.querySelector(".observe-filter-chips")?.textContent.includes("domain:full:api.github.com") && document.querySelector("#flows-mode-picker")?.textContent.trim() === "All flows"');
    await js('[...document.querySelectorAll(".observe-filter-chips button")].find(b => b.textContent.trim() === "Reset all")?.click()');
    await until('document.querySelector(".observe-filter-chips") === null');

    // 2. Hash alias #observe/flows opens Live with Topology collapsed (Log expanded to 100%) + seamless right Inspector on double-click.
    await js('location.hash = "#observe/flows"');
    await until('location.hash === "#observe/flows" && document.querySelector(".topology-canvas-wrap") === null && document.querySelector(\'[aria-label="Live flows table"] tbody tr[data-flow-id="flow-101"]\') !== null');
    await js('document.querySelector(\'[aria-label="Live flows table"] tbody tr[data-flow-id="flow-101"]\').dispatchEvent(new MouseEvent("dblclick", { bubbles: true }))');
    await until('document.querySelector("#observe-inspector-pane .trace-result") !== null');
    assert.match(await js('document.querySelector("#observe-inspector-pane").textContent'), /api\.github\.com|routing\//);
    await js('document.querySelector(\'[aria-label="Close inspector"]\')?.click()');
    await until('document.querySelector(".topology-split")?.dataset.workspaceStage === "topology"');

    // 3. Hash alias #observe/inspect opens L7 mode directly in the sliding Inspector stage (mitmproxy mode).
    await js('location.hash = "#observe/inspect"');
    await until('location.hash === "#observe/inspect" && document.querySelector("#observe-inspect-view") !== null && document.querySelector(\'[aria-label="L7 exchanges list"] tbody tr\') !== null');
    await js('[...document.querySelectorAll(\'[aria-label="L7 exchanges list"] tbody tr\')].find(r => r.textContent.includes("api.github.com")).click()');
    await until('document.querySelector(\'[aria-label="L7 exchange inspector"]\')?.textContent.includes("api.github.com")');
    await until('document.querySelector(\'[aria-label="L7 exchange inspector"]\')?.textContent.includes("Redacted") || document.querySelector(\'[aria-label="L7 exchange inspector"]\')?.textContent.includes("redacted")');
    await delay(300);
    assert.equal(await js('document.documentElement.scrollWidth <= document.documentElement.clientWidth'), true, "Split L7 inspector has no horizontal overflow at 1440x900");
    if (process.env.PANCAKE_SCREENSHOT_DIR) {
      await js("window.scrollTo(0, 0)");
      const shot = await call("Page.captureScreenshot", { captureBeyondViewport: false });
      await writeFile(join(process.env.PANCAKE_SCREENSHOT_DIR, "pancake-live-split-inspector.png"), Buffer.from(shot.data, "base64"));
    }

    // Rapid switch from an exchange with an in-flight body (l7-502) to a WebSocket exchange without a body (l7-503):
    // stale l7-502 body must never bleed into l7-503 even when released late.
    const bodyHeld = { started: deferred(), release: deferred() };
    observeMock.holdL7Body = {
      id: "l7-502",
      started: () => bodyHeld.started.resolve(),
      release: bodyHeld.release.promise,
    };
    await js('[...document.querySelectorAll(\'[aria-label="L7 exchanges list"] tbody tr\')].find(r => r.textContent.includes("/rate_limit")).click()');
    await bodyHeld.started.promise;
    await js('[...document.querySelectorAll(\'[aria-label="L7 exchanges list"] tbody tr\')].find(r => r.textContent.includes("dash.cloudflare.com")).click()');
    await until('document.querySelector(\'[aria-label="L7 exchange inspector"]\')?.textContent.includes("dash.cloudflare.com")');
    bodyHeld.release.resolve();
    observeMock.holdL7Body = null;
    await delay(150);
    assert.equal(
      await js('document.querySelector(\'[aria-label="L7 exchange inspector"]\')?.textContent.includes("4982")'),
      false,
      "stale exchange A body must never bleed into exchange B after rapid switching",
    );

    // Switch back to api.github.com to exercise Response, Mutations, and TLS tabs.
    await js('[...document.querySelectorAll(\'[aria-label="L7 exchanges list"] tbody tr\')].find(r => r.textContent.includes("api.github.com")).click()');
    await until('document.querySelector(\'[aria-label="L7 exchange inspector"]\')?.textContent.includes("api.github.com")');
    for (const label of ["Response", "Mutations", "TLS"]) {
      await js(`[...document.querySelectorAll('[aria-label="L7 exchange inspector"] [role="tab"], [aria-label="L7 exchange inspector"] button')].find(el => el.textContent.trim().startsWith(${JSON.stringify(label)}))?.click()`);
      await delay(120);
    }
    await until('document.querySelector("#inspect-download-flow-keylog") !== null');
    assert.match(await js('document.querySelector(\'[aria-label="TLS and connection identity"]\').textContent'), /4f91c2a0/);

    // Escape glides Inspector smoothly back to Topology + Log.
    await key("Escape", 27);
    await until('document.querySelector(".topology-split")?.dataset.workspaceStage === "topology" && document.querySelector(".topology-canvas-wrap") !== null');

    // 4. Traffic & Map view: KPI strip + Interactive 3D Globe default + Live Route Ticker + 2D Map toggle.
    const trafficReqStart = observeMock.requests.length;
    await js('document.querySelector(\'.observe-subnav a[href="#observe/traffic"]\')?.click() || (location.hash = "#observe/traffic")');
    await until('location.hash === "#observe/traffic" && document.querySelector("#traffic-map-title") !== null && document.querySelector("#observe-page .recharts-surface") !== null');
    await until('document.querySelector(".world-map-globe canvas, .world-map-globe svg") !== null || document.querySelectorAll(\'[aria-label*="Interactive world traffic map"] path\').length > 20');
    await until('document.querySelector(".world-map-route-ticker") !== null');
    await delay(400);
    const trafficStreamReqs = observeMock.requests
      .slice(trafficReqStart)
      .filter(r => r.path === "/api/moon/stream");
    assert.equal(trafficStreamReqs.length, 1, "Traffic & Map opens a single SSE stream");
    assert.deepEqual((trafficStreamReqs[0]?.body as { channels?: string[] })?.channels, ["stats"], "Traffic & Map streams only stats channel");
    const globalBytesCard = await js<string>(`[...document.querySelectorAll(".traffic-map-view dt")]
      .find(dt => dt.textContent.trim() === "Sampled Global Bytes")?.parentElement.textContent ?? ""`);
    assert.match(globalBytesCard, /22\.4 GiB/, "global byte card uses Store bytes independently of retained flow totals");
    assert.equal(await js('document.documentElement.scrollWidth <= document.documentElement.clientWidth'), true, "traffic map has no horizontal overflow at 1440x900");
    if (process.env.PANCAKE_SCREENSHOT_DIR) {
      await js("window.scrollTo(0, 0)");
      const shot = await call("Page.captureScreenshot", { captureBeyondViewport: false });
      await writeFile(join(process.env.PANCAKE_SCREENSHOT_DIR, "pancake-traffic-map.png"), Buffer.from(shot.data, "base64"));
    }

    // Toggle 2D Map and back to 3D Globe, plus fullscreen map toggle (with Escape exit).
    await js('[...document.querySelectorAll(\'[aria-label="Map projection mode"] button\')].find(b => b.textContent.includes("2D")).click()');
    await until('document.querySelector(\'.world-map-2d canvas[aria-label="Interactive world traffic map"]\') !== null');
    await js('[...document.querySelectorAll(\'[aria-label="Map projection mode"] button\')].find(b => b.textContent.includes("Globe")).click()');
    await until('document.querySelector(".world-map-globe canvas, .world-map-globe svg") !== null');
    const fsBtn = await js<boolean>('document.querySelector(\'[aria-label="Toggle fullscreen map"]\') !== null');
    assert.equal(fsBtn, true, "map camera toolbar renders fullscreen toggle button");
    await js('document.querySelector(\'[aria-label="Toggle fullscreen map"]\').click()');
    await until('document.querySelector(\'.world-map-globe[data-map-fullscreen="true"]\') !== null');
    await js('document.querySelector(\'[aria-label="Toggle fullscreen map"]\').click()');
    await until('document.querySelector(\'.world-map-globe[data-map-fullscreen="false"]\') !== null');

    // Leaving a visible globe must stop its animation loop.
    await js(`(() => {
      document.querySelector(".world-map-globe-stage canvas").scrollIntoView({ block: "center", behavior: "instant" });
      window.__origRAF = window.requestAnimationFrame.bind(window);
      window.__rafCount = 0;
      window.requestAnimationFrame = cb => { window.__rafCount++; return window.__origRAF(cb); };
    })()`);
    await until("window.__rafCount >= 2");
    await js('document.querySelector(\'.page-nav a[href="#explain"]\').click()');
    await until('document.querySelector("#explain-page").checkVisibility()');
    const twoFrames = "new Promise(resolve => window.__origRAF(() => window.__origRAF(resolve)))";
    await js(twoFrames);
    await js("window.__rafCount = 0");
    await Promise.all([js(twoFrames), delay(180)]);
    assert.equal(await js("window.__rafCount"), 0, "hidden #observe page must not keep rAF loops spinning");
    await js('document.querySelector(\'.page-nav a[href^="#observe/"]\').click()');
    await until('document.querySelector("#observe-page").checkVisibility()');

    // Empty-to-populated FlowsView virtualizer attaches ResizeObserver cleanly on tall viewports.
    const savedFlows = observeMock.flows;
    try {
      observeCacheEpoch++; // Start the empty-to-populated fixture with a fresh tab history.
      observeMock.flows = [];
      await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1200, deviceScaleFactor: 1, mobile: false });
      await page("#observe/flows");
      await until('document.querySelector("#observe-page")?.textContent.includes("No matching flows")');
      observeMock.flows = Array.from({ length: 45 }, (_, idx) => ({
        ...savedFlows[0]!,
        id: `flow-virt-${idx + 1}`,
        flow_id: String(2000 + idx),
        domain: `service-${idx + 1}.example.com`,
      }));
      await js('[...document.querySelectorAll("#observe-page button")].find(b => b.textContent.trim() === "Snapshot")?.click()');
      await until('document.querySelectorAll(\'[aria-label="Live flows table"] tbody tr[data-flow-id]\').length > 20');
    } finally {
      observeMock.flows = savedFlows;
    }

    // Responsive & light/dark overflow sweep across 320px..2560px.
    const matrix: readonly [number, number, "light" | "dark", string][] = [
      [320, 740, "light", "#observe/flows"],
      [390, 844, "dark", "#observe/topology"],
      [768, 900, "light", "#observe/traffic"],
      [1280, 900, "light", "#observe/inspect"],
      [2560, 1440, "dark", "#observe/topology"],
    ];
    for (const [width, height, theme, hash] of matrix) {
      await call("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: width < 500 });
      await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
      await page(hash);
      await delay(250);
      assert.equal(
        await js("document.documentElement.scrollWidth <= document.documentElement.clientWidth"),
        true,
        `${hash} fits without horizontal overflow at ${width}x${height} (${theme})`,
      );
    }
  });

  await test("Live keyboard shortcuts pause and focus search without intercepting editing or other views", async () => {
    const pause = 'document.querySelector("#observe-pause-toggle")';
    const input = 'document.querySelector("#observe-filter-input")';
    await page("#observe/topology");
    await until(`${pause}?.textContent === "Pause"`);
    await js("document.activeElement.blur()");
    await key(" ", 32);
    await until(`${pause}.textContent === "Resume"`);
    await until('document.querySelector(".topology-canvas-wrap [role=status]")?.textContent === "Live traffic paused"');
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: " ", code: "Space", autoRepeat: true });
    assert.equal(await js(`${pause}.textContent`), "Resume");
    await key(" ", 32);
    await until(`${pause}.textContent === "Pause"`);

    await key("/", 191);
    await until(`document.activeElement === ${input}`);
    await call("Input.insertText", { text: "example" });
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: " ", code: "Space", text: " " });
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: "/", code: "Slash", text: "/" });
    await until(`${input}.value === "example /" && ${pause}.textContent === "Pause"`);
    await js(`${pause}.focus()`);
    await key(" ", 32);
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: " ", code: "Space", windowsVirtualKeyCode: 32 });
    await until(`${pause}.textContent === "Resume"`);
    await key("/", 191);
    await until(`document.activeElement === ${input} && ${input}.value === "example /"`);

    await js('document.querySelector("#observe-traffic-tab").click()');
    await until('document.querySelector(".traffic-map-view")?.checkVisibility()');
    await js("document.activeElement.blur()");
    await key("/", 191);
    await key(" ", 32);
    assert.equal(await js(`document.activeElement === ${input}`), false);
    await js('document.querySelector("#observe-live-tab").click()');
    await until(`${pause}.checkVisibility() && ${pause}.textContent === "Resume"`);
  });

  await test("Retina tablet traffic log fits and opens flow details with a single tap", async () => {
    const row = 'tr[data-flow-id="flow-101"]';
    const endpoint = row + ' [data-copy-field="destination endpoint"]';
    const base = observeMock.flows[0]!;
    observeMock.flows.push(...Array.from({ length: 40 }, (_, index) => ({
      ...base, id: `tablet-${index}`, flow_id: String(1000 + index),
      started_at: new Date(Date.parse(base.started_at) - (index + 1) * 1000).toISOString(),
    })));
    await call("Emulation.setTouchEmulationEnabled", { enabled: true, maxTouchPoints: 5 });
    try {
      for (const [width, height, dpr] of [[1044, 610, 2], [1024, 768, 3], [834, 1194, 2], [1194, 834, 2], [1366, 1024, 2]] as const) {
        await call("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: dpr, mobile: true });
        await page("#observe/topology");
        await until(`document.querySelector('${row} [data-copy-field="L7 status"]')?.checkVisibility()`);
        const dimensions = await js<{ table: number; page: number; graph: number; log: number; toolbar: number; endpoint: number; endpointText: number; row: number; logBottom: number }>(`(() => {
          const label = document.querySelector('${endpoint}');
          const log = document.querySelector(".observe-flows-scroll");
          return { table: log.scrollWidth - log.clientWidth, page: document.documentElement.scrollWidth,
            graph: document.querySelector(".topology-canvas-wrap").clientWidth, log: log.clientWidth,
            toolbar: document.querySelector(".flow-list-toolbar").offsetHeight,
            endpoint: label.clientWidth, endpointText: label.scrollWidth, row: label.closest("tr").clientHeight, logBottom: log.getBoundingClientRect().bottom };
        })()`);
        console.log(`Tablet traffic log at ${width}×${height} DPR ${dpr}: ${JSON.stringify(dimensions)}`);
        assert.ok(await js('[...document.querySelectorAll(".observe-flows-scroll tr[data-flow-id]")].every(row => Math.abs(row.offsetHeight - parseFloat(row.style.height)) <= 1)'),
          "rows containing DNS and L7 badges fit the virtual scroll geometry");
        assert.equal(dimensions.page, width);
        assert.ok(dimensions.table <= 1 && dimensions.logBottom <= height + 1);
        if (width === 1044) {
          const fit = await js<{ pageHeight: number; canvasBottom: number; canvasHeight: number }>(`(() => {
            const r = document.querySelector(".topology-canvas-wrap").getBoundingClientRect();
            return { pageHeight: document.documentElement.scrollHeight, canvasBottom: r.bottom, canvasHeight: r.height };
          })()`);
          console.log("Short tablet viewport", fit);
          assert.ok(fit.pageHeight <= height + 1 && fit.canvasBottom <= height + 1, "the topology footer and log share the visible viewport");
          const fitControl = `[...document.querySelectorAll('#topology-reset-view, #topology-fit-view')].find(el => el.checkVisibility())`;
          await until(`Boolean(${fitControl})`);
          assert.ok(await js(`(() => {
            const button = ${fitControl};
            const r = button.getBoundingClientRect();
            return r.bottom <= innerHeight && button.contains(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2));
          })()`), "the footer can receive a touch without scrolling the page");
        }
        assert.ok(dimensions.endpoint >= Math.min(100, dimensions.endpointText), "DNS and L7 badges leave the endpoint readable");
        assert.ok(dimensions.row >= 44, "a flow can be tapped without hitting the next record");
        assert.ok(dimensions.toolbar <= 62, "tablet log controls fit on one line");
        if (width >= 1024) {
          assert.ok(dimensions.graph > dimensions.log * 1.8, "the default tablet split gives the topology room");
          assert.ok(dimensions.endpoint >= 180, "the destination uses the available width of the connection column");
        }
        if (process.env.SCREENSHOT_DIR) {
          const shot = await call("Page.captureScreenshot", { captureBeyondViewport: false });
          await writeFile(join(process.env.SCREENSHOT_DIR, `retina-traffic-log-${width}.png`), Buffer.from(shot.data, "base64"));
        }
        if (width === 1024) {
          await tap("#flows-sort-picker");
          await until(`${listbox}?.querySelector("[role=option]") != null`);
          const option = await js<{ x: number; y: number }>(`(() => {
            const r = [...${listbox}.querySelectorAll('[role="option"]')].find(el => el.textContent.trim() === 'Top Bytes').getBoundingClientRect();
            return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
          })()`);
          await call("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [option] });
          await call("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
          await until('document.querySelector("#flows-sort-picker").textContent.includes("Top Bytes")');
          const grip = await js<{ x: number; y: number }>(`(() => {
            const r = document.querySelector('[aria-label="Resize topology graph and live traffic log"]').getBoundingClientRect();
            return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
          })()`);
          await call("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [grip] });
          for (const dx of [15, 30, 60]) {
            await call("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: grip.x - dx, y: grip.y }] });
          }
          await call("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
          const logWidth = 'document.querySelector(".observe-flows-panel").clientWidth';
          await until(`${logWidth} > ${dimensions.log} + 50`);
          const manualWidth = await js<number>(logWidth);
          await call("Emulation.setDeviceMetricsOverride", { width: 1194, height, deviceScaleFactor: dpr, mobile: true });
          await until('document.querySelector(".topology-split").clientWidth > 1100');
          assert.equal(await js<number>(logWidth), manualWidth, "an explicitly resized tablet log takes precedence over its proportional default");
          await call("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: dpr, mobile: true });
          await until('document.querySelector(".topology-split").clientWidth < 1000');
        }
        await tap(endpoint);
        const close = width < 1024 ? '[aria-label="Close flow drawer"]' : '#observe-inspector-pane:not([inert]) [aria-label="Close inspector"]';
        await until(`document.querySelector('${close}')?.checkVisibility()`);
        const activeTab = 'document.querySelector(":is(#observe-inspector-pane:not([inert]), #observe-flow-drawer) [role=tab][aria-selected=true]")?.textContent';
        const flowTab = await js<string>(activeTab);
        assert.match(flowTab, /Overview/, "tapping the endpoint opens its flow overview");
        const target = await js<{ width: number; height: number }>(`(() => {
          const button = document.querySelector('${close}'); return { width: button.offsetWidth, height: button.offsetHeight };
        })()`);
        assert.ok(target.width >= 44 && target.height >= 44, `close target occupies ${target.width}×${target.height} CSS pixels`);
        if (width === 1366) {
          const separator = '[aria-label="Resize traffic log and inspector"]';
          await until('[...document.querySelectorAll(".topology-split > div, .observe-flows-panel, #observe-inspector-pane")].every(el => !el.getAnimations().length)');
          const grip = await js<{ x: number; y: number; width: number }>(`(() => {
            const bar = document.querySelector('${separator}'), r = bar.getBoundingClientRect();
            const x = r.left - 5, y = r.top + r.height / 2;
            if (!bar.contains(document.elementFromPoint(x, y))) throw Error("Divider touch target is too narrow");
            return { x, y, width: document.querySelector(".observe-flows-panel").getBoundingClientRect().width };
          })()`);
          await call("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x: grip.x, y: grip.y }] });
          for (const dx of [20, 44, 72]) {
            await call("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: grip.x - dx, y: grip.y }] });
          }
          await until(`document.querySelector(".observe-flows-panel").getBoundingClientRect().width < ${grip.width} - 48`);
          await call("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
        }
        await tap(close);
        await until(`!document.querySelector('${close}')`);
        await until('[...document.querySelectorAll(".topology-split, .topology-split > div, .observe-flows-panel")].every(el => !el.getAnimations().length)');
        await tap(row + ' [data-copy-field="L7 status"]');
        await until(`document.querySelector('${close}')?.checkVisibility()`);
        assert.match(await js<string>(activeTab), /Request/, "tapping the L7 badge opens the exchange request");
        await tap(close);
        await until(`!document.querySelector('${close}')`);
        await until('[...document.querySelectorAll(".topology-split, .topology-split > div, .observe-flows-panel")].every(el => !el.getAnimations().length)');
        await tap(row + ' label');
        await until(`document.querySelector('${row} input').checked`);
        assert.equal(await js(`document.querySelector('${close}')`), null);
        const start = await js<{ x: number; y: number }>(`(() => {
          const r = document.querySelector(".observe-flows-scroll").getBoundingClientRect();
          return { x: r.left + r.width / 2, y: r.bottom - 24 };
        })()`);
        await call("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [start] });
        for (const dy of [15, 42, 84, 120]) {
          await call("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: start.x, y: start.y - dy }] });
        }
        await call("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
        await until('document.querySelector(".observe-flows-scroll").scrollTop > 24');
        assert.equal(await js(`document.querySelector('${close}')`), null, "scrolling the records does not open one");
      }
    } finally {
      await call("Emulation.setTouchEmulationEnabled", { enabled: false });
    }
  });

  await test("Touch and hold copies the full flow field without inspecting or interrupting scrolling", async () => {
    const host = "a-very-long-destination-hostname-for-touch-copying.example.net";
    const base = observeMock.flows[0]!;
    observeMock.flows[0] = { ...base, domain: host, sni: host };
    observeMock.flows.push(...Array.from({ length: 32 }, (_, index) => ({
      ...base, id: `touch-copy-${index}`, flow_id: String(5000 + index),
      started_at: new Date(Date.parse(base.started_at) - (index + 1) * 1000).toISOString(),
    })));
    await call("Emulation.setTouchEmulationEnabled", { enabled: true, maxTouchPoints: 5 });
    await call("Emulation.setDeviceMetricsOverride", { width: 1366, height: 1024, deviceScaleFactor: 2, mobile: true });
    await call("Browser.grantPermissions", { origin, permissions: ["clipboardReadWrite", "clipboardSanitizedWrite"] });
    try {
      await page("#observe/topology");
      const field = 'tr[data-flow-id="flow-101"] [data-copy-field="destination endpoint"]';
      const action = '[data-flow-context-action="copy-field"]';
      await until(`document.querySelector('${field}')?.textContent === "${host}:443"`);
      await until('[...document.querySelectorAll("#observe-page, #observe-page .ui-panel-enter")].every(el => !el.getAnimations().length)');
      const point = await js<{ x: number; y: number }>(`(async () => {
        document.querySelector('${field}').scrollIntoView({block:"nearest"});
        await new Promise(requestAnimationFrame); await new Promise(requestAnimationFrame);
        const el = document.querySelector('${field}'), r = el.getBoundingClientRect();
        if (el.scrollWidth <= el.clientWidth) throw Error("Fixture endpoint must be ellipsized");
        const x = r.x + r.width / 2, y = r.y + r.height / 2;
        if (!el.contains(document.elementFromPoint(x, y))) throw Error("Endpoint touch target is obscured");
        return { x, y, id: 1 };
      })()`);
      await js(`document.addEventListener("contextmenu", e => { e.preventDefault(); e.stopImmediatePropagation(); }, true)`);
      const start = () => call("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [point] });
      const end = () => call("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
      await start();
      try {
        await until(`document.querySelector('${action}')?.checkVisibility()`);
      } finally {
        await end();
      }
      assert.ok(await js(`!!document.querySelector('${action}')`), "releasing the finger keeps the menu open");
      await tap(action, { scrollIntoView: false });
      await until(`navigator.clipboard.readText().then(text => text === "${host}:443")`);
      const stage = 'document.querySelector(".topology-split").dataset.workspaceStage';
      assert.equal(await js(stage), "topology", "releasing the hold keeps the inspector closed");
      await start();
      await call("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [point, { x: point.x + 66, y: point.y, id: 2 }] });
      await js("new Promise(resolve => setTimeout(resolve, 680))");
      await end();
      assert.equal(await js(`document.querySelector('${action}')`), null, "a second contact cancels the hold");
      await start();
      for (const dy of [12, 24, 40]) {
        await call("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ ...point, y: point.y - dy }] });
      }
      await js("new Promise(resolve => setTimeout(resolve, 680))");
      await end();
      await until('document.querySelector(".observe-flows-scroll").scrollTop > 8');
      assert.equal(await js(`document.querySelector('${action}')`), null, "scrolling cancels the hold");
      assert.equal(await js(stage), "topology");
    } finally {
      await call("Browser.resetPermissions");
      await call("Emulation.setTouchEmulationEnabled", { enabled: false });
    }
  });

  await test("Flow field context menu copies full values and handles unavailable clipboard", async () => {
    await page("#observe/flows");
    const row = `document.querySelector('[data-flow-id="flow-101"]')`;
    await until(`Boolean(${row}?.querySelector('[data-copy-field="destination endpoint"]'))`);
    await js('void Object.defineProperty(navigator, "clipboard", {configurable: true, value: {writeText: async text => { window.__copied = text; }}})');
    const open = async (field: string) => {
      await js(`${row}.querySelector('[data-copy-field="${field}"]').dispatchEvent(new MouseEvent("contextmenu", {bubbles: true, clientX: 70, clientY: 90}))`);
      await until(`document.querySelector('[data-flow-context-action="copy-field"]')?.textContent.trim() === ${JSON.stringify("Copy " + field)}`);
    };
    const action = (id: string) => js(`document.querySelector('[data-flow-context-action="${id}"]').click()`);
    for (const [field, expected] of [["destination endpoint", "api.github.com:443"], ["rule", "domain(geosite:github) -> proxy_jp"]]) {
      await open(field);
      await action("copy-field");
      await until(`!document.querySelector("[data-flows-context-menu]") && window.__copied === ${JSON.stringify(expected)}`);
    }
    await open("destination endpoint");
    await action("copy-ip");
    await until('window.__copied === "140.82.121.6" && !document.querySelector("[data-flows-context-menu]")');
    await js('navigator.clipboard.writeText = async () => { throw new DOMException("Clipboard blocked", "NotAllowedError"); }');
    await open("start time");
    await action("copy-field");
    const fieldSelected = `document.activeElement.matches('input[aria-label="Select and copy the field value"]') && document.activeElement.selectionStart === 0 && document.activeElement.selectionEnd === document.activeElement.value.length`;
    await until(fieldSelected);
    const timestamp = await js<string>(`${row}.querySelector('[data-copy-field="start time"]').dataset.copyValue`);
    assert.match(timestamp, /^\d{4}-\d{2}-\d{2}T/);
    assert.equal(await js("document.activeElement.value"), timestamp);
    await js(`document.activeElement.setSelectionRange(0, 0); document.querySelector('[data-flow-context-action="copy-field"]').focus()`);
    await action("copy-field");
    await until(fieldSelected);
  });

  await test("Flow search previews drafts, restores them after reload and adds independent conditions", async () => {
    const input = 'document.querySelector("#observe-filter-input")';
    const searchChips = 'document.querySelectorAll(\'[data-chip-field="search"]\')';
    const rows = 'document.querySelectorAll(".observe-flows-panel tr[data-flow-id]")';
    const type = async (value: string) => {
      await js(`${input}.focus()`);
      await call("Input.insertText", { text: value });
    };
    await page("#observe/flows");
    await until(`${rows}.length > 1`);
    await type("macbook");
    await until(`location.hash.includes("draft=macbook") && ${rows}.length >= 2 && !document.querySelector('[data-flow-id="flow-103"]')`);
    assert.equal(await js(`${searchChips}.length`), 0);
    await js(`${input}.form.querySelector('[type="submit"]').click()`);
    await until(`${searchChips}.length === 1 && ${input}.value === ""`);

    await type("api.github.com");
    await until(`${rows}.length === 1 && ${rows}[0].dataset.flowId === "flow-101"`);
    await call("Page.reload");
    await ready();
    await until(`${input}?.value === "api.github.com" && ${searchChips}.length === 1 && ${rows}.length === 1`);
    await js('document.querySelector("#observe-traffic-tab").click()');
    await until(`document.querySelector(".traffic-map-view") && ${input}.value === "api.github.com"`);
    await js('document.querySelector("#observe-live-tab").click()');
    await until(`${rows}.length === 1 && ${input}.value === "api.github.com"`);
    await js(`${input}.focus()`);
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await until(`${input}.value === "" && ${searchChips}.length === 2`);
    assert.ok(observeMock.requests.some(r => {
      const f = (r.body as { filter?: { search?: string; search_terms?: string[] } })?.filter;
      return r.path === "/api/moon/stream" && f?.search === "macbook" && f.search_terms?.includes("api.github.com");
    }));
    await js('document.querySelector(\'[aria-label="Remove filter search:api.github.com"]\').click()');
    await until(`${searchChips}.length === 1 && ${rows}.length >= 2`);
    await type("no-such-flow.example");
    await until(`${rows}.length === 0`);
    await js('document.querySelector(\'[aria-label="Clear filter input"]\').click()');
    await until(`${rows}.length >= 2 && ${searchChips}.length === 1`);
  });

  await test("Flow expressions complete at the caret and pin separately", async () => {
    const input = 'document.querySelector("#observe-filter-input")';
    const exprChips = 'document.querySelectorAll(\'[data-chip-field="expr"]\')';
    await page("#observe/flows");
    await until(`!!${input}`);
    await js(`${input}.focus()`);
    await call("Input.insertText", { text: "expr:l4p" });
    await until(`${input}.getAttribute("aria-expanded") === "true"`);
    await key("Tab", 9);
    await until(`${input}.value === "expr:l4proto()" && ${input}.selectionStart === 13`);
    await call("Input.insertText", { text: "t" });
    await key("Tab", 9);
    await until(`${input}.value === "expr:l4proto(tcp)"`);
    await js(`${input}.form.requestSubmit()`);
    await until(`${exprChips}.length === 1 && ${input}.value === ""`);
    await call("Input.insertText", { text: "dport(443)" });
    await js(`${input}.form.requestSubmit()`);
    await until(`${exprChips}.length === 2 && ${input}.value === ""`);
    await js(`${exprChips}[1].querySelector("[data-chip-edit-expr]").click()`);
    await until(`${exprChips}.length === 1 && ${input}.value === "dport(443)"`);
    await js(`${input}.select()`);
    await call("Input.insertText", { text: "example.org" });
    await key("Tab", 9);
    await until(`document.activeElement !== ${input}`);
    assert.equal(await js(`${input}.value`), "example.org");
  });

  await test("Observe regressions preserve the selected traffic window on request failure", async () => {
    fixture.mode = "lan";
    unavailableTrafficWindow = "24h";
    await page("#overview");
    await until('document.querySelector("#device-traffic .recharts-surface") !== null');
    await js('document.querySelector("#status-window-24h").click()');
    await until('document.querySelector("#device-traffic .traffic-empty")?.textContent.includes("unavailable for the 24h window")');
    assert.equal(await js('document.querySelector("#device-traffic .recharts-surface")'), null);
    assert.equal(await js('document.querySelector("#device-traffic .traffic-ratio")'), null);
  });

  await test("Observe regressions keep global rankings out of a pending device scope", async () => {
    await page("#overview?scope=global", () => { observeCacheEpoch++; });
    await until('document.querySelector(".overview-top-card [data-breakdown-key]") !== null');
    await js('document.querySelector("#global-tab").click()');
    await until('document.querySelector("#global-tab")?.getAttribute("aria-selected") === "true" && document.querySelector(".overview-top-card [data-breakdown-key]") !== null');
    const gate = { started: deferred(), release: deferred() };
    observeMock.holdDeviceStats = { mac: fixture.device.mac, started: gate.started.resolve, release: gate.release.promise };
    try {
      await js('document.querySelector("#device-tab").click()');
      await Promise.race([gate.started.promise, delay(3000).then(() => { throw new Error("Device stats did not start"); })]);
      await until('document.querySelector(".overview-top-card")?.textContent.includes("Loading top traffic")');
      assert.equal(await js('document.querySelector(".overview-top-card [data-breakdown-key]")'), null);
      gate.release.resolve();
      await until('document.querySelector(".overview-top-card")?.textContent.includes("Top traffic is unavailable")');
      assert.equal(await js('document.querySelector(".overview-top-card [data-breakdown-key]")'), null);
    } finally {
      gate.release.resolve();
    }
  });

  await test("Observed HTTPS requests open in Explain with the captured target and identity", async () => {
    const exchange = observeMock.l7Details["l7-502"]!.exchange;
    const flow = observeMock.flows.find(row => row.flow_id === exchange.flow_id)!;
    await page("#observe/inspect");
    await until('!!document.querySelector("[data-l7-id=l7-502]")');
    await js('document.querySelector("[data-l7-id=l7-502]").click()');
    await until('!!document.querySelector("#observe-inspector-pane [role=tab]")');
    await js('[...document.querySelectorAll("#observe-inspector-pane [role=tab]")].find(tab => tab.textContent.includes("Overview")).click()');
    await until('[...document.querySelectorAll("#observe-inspector-pane button")].some(b => b.textContent.includes("Open in Explain"))');
    await js('[...document.querySelectorAll("#observe-inspector-pane button")].find(b => b.textContent.includes("Open in Explain")).click()');
    await until('location.hash === "#explain" && document.activeElement?.id === "diagnostic-target"');
    assert.equal(await js('document.querySelector("#diagnostic-target").value'), exchange.url);
    assert.equal(await js('document.querySelector("#diagnostic-source-ip").value'), flow.source_ip);
    await js('document.querySelector("#diagnostic-form").requestSubmit()');
    await until('!!document.querySelector(".trace-outcome, #diagnostic-result .trace-steps") || document.querySelector("#diagnostic-view")?.textContent.includes("Current settings")');
    const sent = fixture.requests.findLast(entry => entry.path === "/api/diagnostics/explain");
    assert.ok(sent?.body.flow?.http);
    assert.equal(sent.body.flow.http.method, exchange.method);
    assert.equal(sent.body.flow.http.url, exchange.url);
    assert.equal(sent.body.flow.sni, flow.sni);
    assert.equal(sent.body.flow.destination.ip, flow.dest_ip);
  });

  await test("HTTP request replay requires a complete request target and headers", async () => {
    const id = "l7-502";
    const target = "https://api.github.com/items/a%2Fb?page=2";
    for (const [url, incomplete] of [["", false], [target, true], [target, false]] as const) {
      await page("#observe/inspect", () => {
        const detail = observeMock.l7Details[id]!;
        detail.exchange = { ...detail.exchange, path: "/items/a/b", url, request_bytes: 0, has_request_body: false };
        detail.request_headers = [];
        detail.request_head_incomplete = incomplete;
      });
      await until('!!document.querySelector("[data-l7-id=l7-502]")');
      await js('document.querySelector("[data-l7-id=l7-502]").click()');
      const disabled = !url || incomplete;
      await until(disabled
        ? 'document.querySelector("#observe-inspector-pane")?.textContent.includes("not retained for replay")'
        : 'document.querySelector("#inspector-copy-curl")?.disabled === false');
      for (const button of ["inspector-copy-curl", "inspector-copy-raw"]) {
        assert.equal(await js(`document.getElementById("${button}").disabled`), disabled);
      }
    }
  });

  await test("gRPC request replay requires the original message frames", async () => {
    const request = observeMock.l7Bodies["l7-504"]!.request!;
    for (const decoded of [false, true]) {
      await page("#observe/inspect", () => {
        if (decoded) observeMock.l7Bodies["l7-504"]!.request = {
          ...request, decoded, data: Buffer.from("0a0974656c656d65747279", "hex").toString("base64"),
        };
      });
      await until('!!document.querySelector("[data-l7-id=l7-504]")');
      await js('document.querySelector("[data-l7-id=l7-504]").click()');
      await until('document.querySelector(\'[aria-label="Request Body hex and ASCII dump"]\')?.textContent.includes("telemetry")');
      for (const id of ["inspector-copy-curl", "inspector-copy-raw"]) {
        assert.equal(await js(`document.getElementById("${id}").disabled`), decoded, id);
      }
      assert.equal(await js('document.querySelector("#observe-inspector-pane").textContent.includes("original gRPC frames")'), decoded);
    }
  });

  await test("Traffic rankings pack unequal lists and keep narrow rows readable", async () => {
    await page("#observe/traffic");
    await until('!!document.querySelector(\'.traffic-map-view [data-breakdown-key="api.github.com"]\')');
    const stats = await js<ObserveStatsResponse>(`fetch("/api/moon/stats", {
      method: "POST", headers: {"Content-Type":"application/json","X-Dae-API":"1"}, body: JSON.stringify({window:"15m"})
    }).then(r => r.json())`);
    const domains = stats.top_domains!;
    const names = ["floway.example.net", "d.e.example.edu", "daily-cloudcode-pa.googleapis.example", "ab.chat.example",
      "aicode.example", "www.video.example", "mobile.events.data.example", "chat.example", "api.example", "play.example"];
    const snapshot = {
      ...stats, top_nodes: stats.top_nodes!.slice(0, 1), top_outbounds: stats.top_outbounds!.slice(0, 2),
      top_devices: stats.top_devices!.slice(0, 1), geo: stats.geo!.slice(0, 3),
      top_domains: names.map((name, i) => ({ ...domains[i % domains.length]!, key: name, label: name,
        sublabel: i % 2 === 0 ? "2001:db8:3034::6815:263e" : "192.0.2.12",
        download_bytes: Math.round(9_000_000 / (i + 1) ** 2), upload_bytes: 0 })),
      top_rules: ["fallback -> proxy", 'dip(geoip: "cn") -> direct', 'dip(geoip: "private") -> direct'].map((label, i) => ({
        ...domains[i]!, key: label, label, sublabel: "main",
      })),
    };
    const sendSnapshot = (seq: number) => {
      const timestamp = new Date(Date.now() + seq).toISOString();
      const frame = { seq, timestamp, type: "stats", stats: { ...snapshot, observed_at: timestamp } };
      assert.ok(observeMock.activeStreams.size);
      for (const stream of observeMock.activeStreams) stream.write(`id: ${seq}\ndata: ${JSON.stringify(frame)}\n\n`);
    };
    sendSnapshot(9000);
    const board = '[aria-label="Traffic rankings"]';
    await until(`document.querySelector('${board} [data-breakdown-key="play.example"]') != null`);
    for (const [width, columns] of [[320, 1], [820, 2], [1440, 3], [2560, 3]] as const) {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: width === 320 });
      assert.equal(await js("document.documentElement.scrollWidth <= document.documentElement.clientWidth"), true);
      const cards = await js<{ x: number; top: number; bottom: number; last: number }[]>(`[...document.querySelectorAll('${board} > section')].map(card => {
        const rect = card.getBoundingClientRect();
        return { x: rect.x, top: rect.top, bottom: rect.bottom, last: card.querySelector('li:last-child').getBoundingClientRect().bottom };
      })`);
      assert.equal(cards.length, 7);
      assert.equal(new Set(cards.map(card => card.x)).size, columns);
      for (const [i, card] of cards.entries()) {
        assert.ok(card.bottom - card.last < 18, "card ends at its last entry");
        const previous = cards.slice(0, i).findLast(other => other.x === card.x);
        if (previous) assert.ok(Math.abs(card.top - previous.bottom - 12) < 2, "next card fills the same column");
      }
      assert.equal(await js(`[...document.querySelectorAll('${board} [data-breakdown-key]')].every(row =>
        row.scrollWidth <= row.clientWidth + 1)`), true, `rows fit at ${width}px`);
      assert.ok(await js<number>(`document.querySelector('[data-breakdown-key="${names[2]}"] span[title]').clientWidth`) > 100,
        `a long name has readable space at ${width}px`);
      if (process.env.SCREENSHOT_DIR) {
        for (const theme of ["light", "dark"]) {
          await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
          await elementShot(board, `traffic-rankings-${width}-${theme}`);
        }
        await call("Emulation.setEmulatedMedia", { features: [] });
      }
    }
    const first = 'document.querySelector(\'[aria-label="Top Domains"] li [data-breakdown-key]\')';
    await call("Page.bringToFront");
    await js(`${first}.focus()`);
    const focusedFirst = `[${first}.dataset.breakdownKey, document.activeElement.dataset.breakdownKey]`;
    assert.deepEqual(await js(focusedFirst), [names[0], names[0]]);
    snapshot.top_domains.reverse();
    snapshot.top_domains[0]!.active_flows = 1234;
    sendSnapshot(9001);
    await until(`document.querySelector('[data-breakdown-key="play.example"]').textContent.includes("1,234 live")`);
    assert.deepEqual(await js(focusedFirst), [names[0], names[0]]);
    await key("Tab", 9);
    assert.equal(await js("document.activeElement.dataset.breakdownKey"), names[1]);
    await js("document.activeElement.blur()");
    await until(`${first}.dataset.breakdownKey === "play.example"`);
  });

  await test("Overview Live drills down to the exact displayed SNI", async () => {
    observeCacheEpoch++;
    const now = new Date().toISOString();
    const named = { ...observeMock.flows[0]!, id: "exact-sni", flow_id: "411", domain: "", sni: "API.Example.COM.", started_at: now, updated_at: now };
    const child = { ...named, id: "subdomain", flow_id: "412", sni: "cdn.api.example.com" };
    observeMock.flows = [named, child];
    await page("#overview?scope=global");
    await until('document.querySelector("[data-overview-flow-id=exact-sni]")?.textContent.includes("api.example.com")');
    await js('document.querySelector("[data-overview-flow-id=exact-sni]").click()');
    await until('document.querySelector(".observe-filter-chips")?.textContent.includes("domain:full:api.example.com")');
    await until('Boolean(document.querySelector("[data-flow-id=exact-sni]"))');
    assert.equal(await js('document.querySelector("[data-flow-id=subdomain]")'), null);
  });

  await test("Traffic rankings drill down using the identity that was counted", async () => {
    for (const [key, field, expected] of [
      ["node-tokyo", "nodes", "node-tokyo"],
      ["api.github.com", "domains", "full:api.github.com"],
      ["direct", "effective_outbounds", "direct"],
    ]) {
      await page("#observe/traffic");
      const selector = JSON.stringify(`.traffic-map-view [data-breakdown-key="${key}"]`);
      await until(`!!document.querySelector(${selector})`);
      const start = observeMock.requests.length;
      await js(`document.querySelector(${selector}).click()`);
      await until('!!document.querySelector(".observe-filter-chips")');
      const bodies = observeMock.requests.slice(start).map(row => row.body as { filter?: Record<string, string[]> } | null);
      assert.ok(bodies.some(body => body?.filter?.[field]?.includes(expected)), `${field} should include ${expected}`);
    }
  });

  await test("Topology cards highlight and inspect their own flows when two routes share a MAC, IP and outbound", async () => {
    observeCacheEpoch++;
    const now = new Date().toISOString();
    const lan = { ...observeMock.flows[0]!, id: "lan-domain", flow_id: "613", origin: "lan" as const,
      verdict: "proxy" as const, datapath: "userspace" as const, mitm: false, mac: "02:00:00:00:00:10",
      domain: "x.example", sni: "x.example", dest_ip: "192.0.2.20", started_at: now, updated_at: now };
    const local = { ...lan, id: "local-ip", flow_id: "612", origin: "local" as const, state: "closed" as const,
      process_name: "resolver", domain: "", sni: "" };
    observeMock.flows = [lan, local];
    observeMock.topology = deriveTopologyFromFlows(observeMock.flows, "15m", observeMock.capabilities.generation);
    await call("Emulation.setDeviceMetricsOverride", { width: 1920, height: 1000, deviceScaleFactor: 1, mobile: false });
    await page("#observe/topology");
    const highlighted = 'document.querySelectorAll("tr[data-flow-highlighted=true]")';
    const card = (id: string) => `document.querySelector('[data-node-id="${id}"] > button[aria-pressed]')`;
    const clickCard = async (id: string, clickCount = 1) => {
      await until(`${card(id)}?.checkVisibility({ visibilityProperty: true })`);
      const point = await js<{ x: number; y: number }>(`(() => {
        const el = ${card(id)}.parentElement, r = el.getBoundingClientRect();
        const x = r.left + r.width / 2, y = r.top + r.height / 2;
        if (!el.contains(document.elementFromPoint(x, y))) throw Error("Topology target is obscured: " + el.dataset.nodeId);
        return { x, y };
      })()`);
      await call("Input.dispatchMouseEvent", { type: "mousePressed", button: "left", clickCount, ...point });
      await call("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", clickCount, ...point });
    };
    await until(`!!${card("dst:ip:192.0.2.20")} && document.querySelectorAll("tr[data-flow-id]").length === 2`);
    for (const [id, flow] of [
      ["src:dev:02:00:00:00:00:10", lan], ["src:proc:resolver", local],
      ["dst:domain:x.example", lan], ["dst:ip:192.0.2.20", local],
    ] as const) {
      await clickCard(id);
      await until(`document.querySelector(".topology-split").dataset.workspaceStage === "topology" && ${card(id)}.ariaPressed === "true" && ${highlighted}.length === 1 && ${highlighted}[0].dataset.flowId === "${flow.id}"`);
    }
    // A broader destination-IP match would prefer the active, named LAN flow.
    await clickCard("dst:ip:192.0.2.20");
    await clickCard("dst:ip:192.0.2.20", 2);
    await until('document.querySelector(".topology-split").dataset.workspaceStage === "inspector" && document.querySelector("tr[aria-current=true]")?.dataset.flowId === "local-ip"');
    await until('document.querySelector("#observe-inspector-pane")?.textContent.includes("192.0.2.20")');
    await js('document.querySelector("#inspector-back-topology").click()');
    await until('document.querySelector(".topology-split").dataset.workspaceStage === "topology"');
    const row = (id: string) => `document.querySelector('tr[data-flow-id="${id}"]')`;
    const opacity = (id: string) => `Number(getComputedStyle(${card(id)}.parentElement).opacity)`;
    await until('!document.querySelector(".observe-flows-panel").getAnimations().length');
    await clickCard("src:dev:02:00:00:00:00:10");
    await js(`${row(lan.id)}.querySelector("input").click()`);
    await js(`${row(local.id)}.click()`);
    await until(`${row(local.id)}.ariaCurrent === "true" && ${opacity("dst:ip:192.0.2.20")} === 1 && ${opacity("dst:domain:x.example")} < 0.2`);
    assert.equal(await js(`${row(lan.id)}.querySelector("input").checked`), true, "preview preserves the existing batch");
    await js(`${row(local.id)}.querySelector("input").click()`);
    await until(`${opacity("dst:ip:192.0.2.20")} === 1 && ${opacity("dst:domain:x.example")} === 1 && !document.querySelector("tr[aria-current=true]")`);
  });

  await test("WAN probe counters stay visible on an empty graph and separate budget drops", async () => {
    const topology = deriveTopologyFromFlows([], "15m", 1);
    const badge = 'document.querySelector("[data-topology-inbound-probes]")';
    for (const section of ["topology", "traffic"] as const) {
      await page(`#observe/${section}`, () => {
        observeCacheEpoch++;
        observeMock.flows = [];
        observeMock.topology = { ...topology, inbound_probes: { tcp_syn_no_local_listener: 3 } };
      });
      await until(`${badge}?.textContent.includes("WAN no local socket 3")`);
      assert.match(await js<string>(`${badge}.title`), /Cumulative/);
      const type = section === "topology" ? "topology" : "stats";
      const snapshot = type === "topology" ? topology : await js<object>(`fetch("/api/moon/stats", {
        method: "POST", headers: {"Content-Type":"application/json","X-Dae-API":"1"}, body: JSON.stringify({window:"15m"})
      }).then(r => r.json())`);
      const timestamp = new Date(Date.now() + 1000).toISOString();
      const next = { ...snapshot, observed_at: timestamp, inbound_probes: { budget_dropped: 2, by_interface: { wan0: 2 } } };
      const event = { seq: 9000, type, timestamp, [type]: next };
      for (let i = 0; !observeMock.activeStreams.size && i < 100; i++) await delay(20);
      assert.ok(observeMock.activeStreams.size);
      for (const stream of observeMock.activeStreams) stream.write(`id: 9000\ndata: ${JSON.stringify(event)}\n\n`);
      await until(`${badge}?.textContent.includes("WAN no local socket 0 · Budget drops 2")`);
    }
  });

  await test("Inbound topology selects the matching flow and hides traffic only from the graph", async () => {
    observeCacheEpoch++;
    const now = new Date().toISOString();
    const local = {
      ...observeMock.flows[0]!, id: "wan-ssh", flow_id: "811", origin: "wan" as const, direction: "inbound" as const,
      verdict: "direct" as const, datapath: "kernel" as const, mitm: false, interface: "wan0", ingress_interface: "wan0", hostname: undefined,
      egress_interface: undefined, mac: undefined, domain: undefined, sni: undefined, process_name: "sshd",
      source_ip: "203.0.113.22", dest_ip: "198.51.100.1", dest_port: 22, started_at: now, updated_at: now,
    };
    const dnat = {
      ...local, id: "wan-https", flow_id: "812", process_name: undefined, egress_interface: "br-lan",
      hostname: "home-server", mac: "02:00:00:00:00:50", bridge_port: "wlan0",
      dest_ip: "192.168.1.50", dest_port: 8443, nat_dest_ip: "198.51.100.1", nat_dest_port: 443,
    };
    observeMock.flows = [local, dnat];
    observeMock.topology = deriveTopologyFromFlows(observeMock.flows, "15m", observeMock.capabilities.generation);
    await call("Emulation.setDeviceMetricsOverride", { width: 1920, height: 1000, deviceScaleFactor: 1, mobile: false });
    await page("#observe/topology");
    const wanPeer = '[data-node-id="in:wan:wan0/203.0.113.22"]';
    const sshdNode = '[data-node-id="src:proc:sshd"]';
    const rows = 'document.querySelectorAll("tr[data-flow-id]")';
    const highlighted = 'document.querySelectorAll("tr[data-flow-highlighted=true]")';
    await until(`!!document.querySelector('${wanPeer}') && !!document.querySelector('${sshdNode}') && ${rows}.length === 2`);
    assert.ok(
      await js<boolean>(`document.querySelector('${wanPeer}').getBoundingClientRect().left < document.querySelector('${sshdNode}').getBoundingClientRect().left`),
      "Col 0 inbound WAN peer sits strictly left of Col 1 unified LAN/Local target",
    );
    await js(`document.querySelector('${sshdNode} > button[aria-pressed]').click()`);
    await until(`${highlighted}.length === 1 && ${highlighted}[0].dataset.flowId === "wan-ssh"`);
    await key("Escape", 27);
    await js('document.querySelector("#topology-inbound-toggle").click()');
    await until(`!document.querySelector('${wanPeer}') && ${rows}.length === 2`);
    assert.equal(await js('document.querySelector("#topology-inbound-toggle").ariaPressed'), "false");
    const translation = "198.51.100.1:443 → 192.168.1.50:8443";
    for (const [mode, layout] of [["side", "compact"], ["stack", "wide"]]) {
      await js(`document.querySelector("#topology-split-${mode}").click()`);
      await until(`!!document.querySelector('[data-log-layout="${layout}"] tr[data-flow-id="wan-https"]')`);
      const row = `document.querySelector('tr[data-flow-id="wan-https"]')`;
      assert.equal(await js(`${row}.querySelector('[data-copy-field="DNAT translation"]').dataset.copyValue`), translation);
      assert.match(await js<string>(`${row}.innerText`), /home-server/);
      assert.equal(await js(`${row}.querySelector('[data-copy-field="interfaces"]')?.title`), "wan0 → br-lan/wlan0");
    }
    const inboundRow = 'document.querySelector(\'tr[data-flow-id="wan-https"]\')';
    await js(`${inboundRow}.querySelector('[data-copy-field="destination endpoint"]').dispatchEvent(new MouseEvent("contextmenu", { bubbles: true, clientX: 70, clientY: 90 }))`);
    const sourceAction = 'document.querySelector(\'[data-flow-context-action="include-source"]\')';
    await until(`${sourceAction}?.textContent.trim() === "Filter by source (203.0.113.22)"`);
    await js(`${sourceAction}.click()`);
    await until('new URLSearchParams(location.hash.split("?")[1]).get("src") === "203.0.113.22"');
    const pane = 'document.querySelector("#observe-inspector-pane")';
    for (const expired of [false, true]) {
      if (expired) observeMock.flows = [];
      for (const flow of [dnat, local]) {
        await js(`document.querySelector('tr[data-flow-id="${flow.id}"]').dispatchEvent(new MouseEvent("dblclick", {bubbles:true}))`);
        await until(`${pane}?.textContent.includes("Explain supports outbound traffic only")`);
        if (expired) await until(`${pane}.textContent.includes("captured snapshot of this expired flow")`);
        assert.doesNotMatch(await js<string>(`${pane}.textContent`), /Open in Explain|Replay Explain/);
        const endpoints = await js<string[]>(`[...document.querySelectorAll(".inspector-connection dl > div")].slice(0, 2).map(el => el.textContent)`);
        assert.match(endpoints[0]!, /203\.0\.113\.22/);
        assert.doesNotMatch(endpoints[0]!, /sshd|home-server/);
        assert.ok(endpoints[1]!.includes(flow.hostname || flow.process_name!));
        if (flow === dnat) {
          await js(`[...${pane}.querySelectorAll('[role=tab]')].find(el => el.textContent.includes("DNS & Context")).click()`);
          await until(`document.querySelector("#inspector-dns-context-panel")?.textContent.includes(${JSON.stringify(translation)})`);
        }
        await js('document.querySelector("#inspector-back-topology").click()');
        await until('document.querySelector(".topology-split").dataset.workspaceStage === "topology"');
      }
    }
    assert.ok(!observeMock.requests.some(r => r.path.endsWith("/explain")));
    assert.ok(!fixture.requests.some(r => r.path === "/api/diagnostics/explain"));
  });

  await test("A retained kernel flow reveals its exact missing destination on preview and selection", async () => {
    observeCacheEpoch++;
    const now = new Date().toISOString();
    const flow = {
      ...observeMock.flows[0]!, id: "kernel-trailing-dot", flow_id: "614", state: "closed" as const,
      datapath: "kernel" as const, verdict: "direct" as const, mitm: false, domain: "BAIDU.COM.", sni: undefined,
      node_id: undefined, node_name: undefined, outbound: "direct", dest_ip: "192.0.2.1", dest_port: 80,
      started_at: now, updated_at: now, download_bytes: 95, upload_bytes: 200,
    };
    observeMock.flows = [flow, ...observeMock.flows];
    await page("#observe/topology");
    const row = `document.querySelector('[data-flow-id="${flow.id}"]')`;
    const host = `document.querySelector('[data-node-id="dst:domain:baidu.com"]')`;
    await until(`!!${row} && !!document.querySelector('[data-node-id="out:proxy_jp"]')`);
    assert.equal(await js(`!!${host}`), false, "fixture snapshot omits this completed request");
    await js(`${row}.click()`);
    await until(`!!${host} && document.querySelector(".topology-canvas-wrap").dataset.spotlightActive === "true"`);
    assert.equal(await js(`${row}.querySelector('input[type=checkbox]').checked`), false);
    await js(`${row}.querySelector('input[type=checkbox]').click()`);
    await until(`${row}.querySelector('input[type=checkbox]').checked && !!${host}`);
    await key("Escape", 27);
    await until(`!${host}`);
  });

  await test("Traffic Log keeps the hovered path when a live exchange arrives under the pointer", async () => {
    await page("#observe/topology?mode=l7");
    const firstRow = '.observe-flows-scroll tr[data-l7-id]';
    await until(`!!document.querySelector('${firstRow}') && !!document.querySelector(".topology-canvas-wrap [data-node-id]")`);
    const point = await js<{ x: number; y: number; id: string }>(`(async () => {
      const row = document.querySelector('${firstRow}');
      row.scrollIntoView({ block: "nearest" });
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      const rect = row.getBoundingClientRect();
      return { x: Math.round(rect.left + rect.width / 2), y: Math.round(rect.top + rect.height / 2), id: row.dataset.l7Id };
    })()`);
    const original = observeMock.l7Details[point.id]!.exchange;
    const incoming = observeMock.l7Exchanges.find(ex => ex.host !== original.host)!;
    const pointedRow = `document.elementFromPoint(${point.x}, ${point.y})?.closest("tr")?.dataset.l7Id`;
    const spotlight = '.topology-canvas-wrap [data-spotlight-arc]';
    const showsHost = (host: string) => `[...document.querySelectorAll('${spotlight}')].some(el => el.dataset.spotlightArc.endsWith(${JSON.stringify(host)}))`;
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: point.x, y: point.y });
    await until(showsHost(original.host));

    const timestamp = new Date().toISOString();
    const l7 = { ...incoming, id: "l7-incoming", started_at: timestamp };
    for (const stream of observeMock.activeStreams) {
      stream.write(`id: 999\ndata: ${JSON.stringify({ seq: 999, type: "l7", timestamp, l7 })}\n\n`);
    }
    await until(`${pointedRow} === "l7-incoming"`);
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: point.x, y: point.y });
    assert.ok(await js(showsHost(original.host)), "layout changes and same-position events keep the original preview");
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: point.x + 3, y: point.y });
    await until(showsHost(incoming.host));
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: 1, y: 1 });
    await until(`!document.querySelector('${spotlight}')`);
  });

  await test("Desktop split Traffic Log keeps mode, counts, sorting and refresh on one line", async () => {
    observeCacheEpoch++;
    const base = observeMock.flows[0]!;
    observeMock.flows = Array.from({ length: 500 }, (_, i) => ({
      ...base, id: `flow-${1000 + i}`, flow_id: String(1000 + i), datapath: "userspace", state: i < 169 ? "active" : "closed",
    }));
    for (const [width, paneWidth] of [[1440, 480], [2560, 600]]) {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: false });
      await page("#observe/topology");
      await until(`document.querySelector(".observe-flows-panel")?.offsetWidth === ${paneWidth} && document.querySelector(".observe-flows-panel tr[data-flow-id]") !== null`);
      for (const mode of ["All flows", "Userspace"]) {
        if (mode === "Userspace") await choose("#flows-mode-picker", mode);
        const counts = mode === "All flows" ? ["500/12,345", "2,381 live"] : ["500", "169 active"];
        await until(`document.querySelector(".observe-flows-counts").dataset.flowActive === "${mode === "All flows" ? 2381 : 169}"`);
        assert.deepEqual(await js('[...document.querySelectorAll(".observe-flows-counts > span > span")].map(el => el.textContent)'), counts);
        assert.equal(await js(`(() => {
          const rect = selector => document.querySelector(selector).getBoundingClientRect();
          const mode = rect("#flows-mode-picker");
          const sorting = rect("#flows-pin-selected");
          const countLabels = [...document.querySelectorAll(".observe-flows-counts > span > span")];
          return rect(".observe-flows-panel > div").height <= 45
            && countLabels.every(el => el.getBoundingClientRect().left >= mode.right && el.getBoundingClientRect().right <= sorting.left && el.scrollWidth <= el.clientWidth)
            && [".observe-flows-counts", "#flows-pin-selected", '[aria-label="Sort flows"]', '[aria-label="Refresh traffic log snapshot"]']
              .map(rect).every(control => Math.max(mode.top, control.top) < Math.min(mode.bottom, control.bottom));
        })()`), true, `${mode} controls share a row at ${paneWidth}px`);
      }
    }
    await js('document.querySelector("#topology-split-stack").click()');
    await until('document.querySelector("#flows-mode-userspace")?.getAttribute("aria-pressed") === "true"');
    assert.equal(await js('document.querySelector("#flows-mode-picker")'), null, "the wider log exposes the individual mode buttons");
  }, { init: `const fetchOriginal = window.fetch;
    window.fetch = async (url, options) => {
      const response = await fetchOriginal(url, options);
      if (new URL(url, location.href).pathname !== "/api/moon/flows/query") return response;
      return Response.json({ ...await response.json(), total: 12345, active: 2381, next_cursor: "older" });
    };` });

  await test("Traffic Log filter hints, inactive modes and row badges have readable contrast", async () => {
    for (const width of [390, 1440]) {
      await call("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: width < 500 });
      for (const theme of ["light", "dark"]) {
        await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
        await page("#observe/flows");
        await until('!!document.querySelector(".observe-flows-panel tr[data-flow-id]")');
        await readableText("#observe-filter-input", "::placeholder");
        await readableText('#flows-pin-selected, #flows-sort-rate, #flows-mode-picker, #flows-mode-kernel, #flows-mode-l7 span');
        await readableText('.observe-flows-panel tbody span.bg-kumo-recessed');
        if (width === 1440) await readableText(".observe-flows-panel .flow-rule-chip");
      }
    }
  });

  await test("Phone flow log keeps selected topology paths while newer topology reaches the device picker", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await page("#observe/topology");
    const panes = '[aria-label="Live view"]';
    const showTopology = () => js(`document.querySelector('${panes} button:nth-child(2)').click()`);
    const showLog = () => js(`document.querySelector('${panes} button:first-child').click()`);
    await until(`!!document.querySelector('${panes}')`);
    await showTopology();
    const node = '[data-node-id="dst:dom:api.github.com"] button[aria-pressed]';
    // The phone overview folds long tiers. Reveal the underlying paths before
    // exercising selection across pane changes.
    await until('!!document.querySelector(".topology-canvas-wrap [data-node-id]")');
    await js('document.querySelector(\'.topology-view-controls [aria-label="Expand all hidden nodes"]\')?.click()');
    await until(`!!document.querySelector('${node}') && !!document.querySelector("[data-trunk-hit]")`);
    await js(`document.querySelector('${node}').click()`);
    for (const path of ["[data-edge-hit]", "[data-trunk-hit]"]) {
      await js(`document.querySelector('${path}').dispatchEvent(new MouseEvent("click", { bubbles: true, ctrlKey: true }))`);
    }
    const chip = 'document.querySelector("[data-selection-scope-chip]")';
    await until(`${chip}?.textContent.includes("+2")`);
    const selection = await js(`${chip}.textContent`);
    await showLog();
    await until('!document.querySelector(".topology-canvas-wrap")');
    const timestamp = new Date().toISOString();
    const device = {
      id: "src:dev:02:00:00:00:00:ee", column: "source", kind: "device", origin: "lan",
      label: "new-lan-peer", sublabel: "192.0.2.18", active_flows: 1, total_flows: 1,
      upload_bytes: 0, download_bytes: 0, upload_rate_bps: 0, download_rate_bps: 0,
    };
    const topology = { schema: 1, window: "15m", observed_at: timestamp, generation: 1, nodes: [device], edges: [] };
    for (const stream of observeMock.activeStreams) {
      stream.write(`id: 999\ndata: ${JSON.stringify({ seq: 999, type: "topology", timestamp, topology })}\n\n`);
    }
    await js('document.querySelector("#observe-device-picker-trigger").click()');
    await until('document.querySelector(".observe-device-popover")?.textContent.includes("new-lan-peer")');
    assert.equal(await js(`${chip}.textContent`), selection);
    await key("Escape", 27);
    await showTopology();
    await until(`!!document.querySelector('[data-node-id="${device.id}"]')`);
  });

  await test("Traffic Log paginates history at the reading position and through an empty mode", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    const base = observeMock.flows[0]!;
    observeMock.flows = Array.from({ length: 36 }, (_, i) => ({
      ...base, id: `initial-${i}`, flow_id: String(i), started_at: new Date(Date.parse(base.started_at) - i * 1000).toISOString(),
    }));
    const old = { ...base, id: "historical", state: "closed", started_at: "2026-11-21T05:57:00Z" };
    const live = { ...base, id: "live-during-page", started_at: new Date().toISOString(), updated_at: new Date().toISOString() };
    const blocked = { ...old, id: "old-block", verdict: "block" };
    await page("#explain", () => { observeCacheEpoch++; });
    await js(`(() => {
      const original = window.fetch;
      let attempts = 0;
      window.fetch = async (url, options) => {
        if (new URL(url, location.href).pathname !== "/api/moon/flows/query") return original(url, options);
        const { cursor } = JSON.parse(options.body);
        const result = await (await original(url, options)).json();
        if (!cursor) return Response.json({ ...result, next_cursor: "older" });
        if (cursor === "older") {
          if (++attempts === 1) return new Response("History temporarily unavailable", { status: 503 });
          await new Promise(resolve => { window.releaseHistory = resolve; });
          return Response.json({ ...result, flows: ${JSON.stringify([old, live])}, next_cursor: "oldest" });
        }
        if (cursor === "oldest") return Response.json({ ...result, flows: [${JSON.stringify(blocked)}], next_cursor: "end" });
        if (cursor === "end") return Response.json({ ...result, flows: [${JSON.stringify(blocked)}] });
        throw Error("Unexpected flow cursor: " + cursor);
      };
      location.hash = "#observe/flows";
    })()`);
    const list = 'document.querySelector(".observe-flows-scroll")';
    const load = 'document.querySelector("#flows-load-older")';
    const newFlows = 'document.querySelector("#flows-jump-latest")';
    await until(`${list}?.contains(${load}) && !!${list}.querySelector("tr[data-flow-id]")`);
    await until('[...document.querySelectorAll("#observe-page, #observe-page .ui-panel-enter")].every(el => !el.getAnimations().some(a => a.playState === "running"))');
    assert.ok(await js(`${load}.getBoundingClientRect().top >= ${list}.getBoundingClientRect().bottom`));
    assert.ok(await js(`${load}.getBoundingClientRect().height >= 44`));
    await call("Emulation.setTouchEmulationEnabled", { enabled: true });
    try {
      await tap("#flows-load-older");
      await until(`${list}.querySelector('[role=alert]')?.textContent === 'History temporarily unavailable'`);
      assert.equal(await js(`document.activeElement === ${load}`), true, "failed page keeps the retry action focused");
    } finally {
      await call("Emulation.setTouchEmulationEnabled", { enabled: false });
    }
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
    await until('typeof window.releaseHistory === "function"');
    const listTop = await js<number>(`${list}.getBoundingClientRect().top`);
    const frame = { seq: 999, type: "flow_open", timestamp: live.started_at, flow: live };
    for (const stream of observeMock.activeStreams) stream.write(`id: 999\ndata: ${JSON.stringify(frame)}\n\n`);
    await until(`${newFlows}?.getAttribute('aria-label') === "Show 1 new flow"`);
    assert.equal(await js(`${list}.getBoundingClientRect().top`), listTop, "live arrivals keep the table in place");
    const scroll = await js<number>(`${list}.scrollTop`);
    assert.ok(scroll > 24);
    await js('window.releaseHistory()');
    await until(`${list}.querySelector('tr[data-flow-id="historical"]') && ${load}.getAttribute("aria-disabled") !== "true"`);
    assert.equal(await js(`${list}.scrollTop`), scroll, "the old page appends below the reading position");
    assert.equal(await js(`${newFlows}?.getAttribute('aria-label')`), "Show 1 new flow");
    assert.equal(await js(`${list}.querySelector('tr[data-flow-id="live-during-page"]')`), null);
    assert.equal(await js(`document.activeElement === ${list}`), true);
    await js(`${newFlows}.click()`);
    await until(`!!${list}.querySelector('tr[data-flow-id="live-during-page"]')`);

    await choose("#flows-mode-picker", "Blocked");
    await until(`${list}.textContent.includes("No matching flows") && ${list}.contains(${load})`);
    await js(`${list}.focus()`);
    await key("Tab", 9);
    await until(`document.activeElement === ${load}`);
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
    await until(`!!${list}.querySelector('tr[data-flow-id="old-block"]')`);
    assert.equal(await js(`document.activeElement === ${list}`), true);
    await choose("#flows-mode-picker", "All flows");
    await js(`${list}.scrollTop = ${list}.scrollHeight`);
    await until(`${list}.scrollTop > 24 && !!${list}.querySelector('tr[data-flow-id="historical"]')`);
    const bottom = await js<number>(`${list}.scrollTop`);
    await js(`${load}.click()`);
    await until(`!${load} && ${list}.textContent.includes("End of history")`);
    assert.equal(await js(`${list}.scrollTop`), bottom, "a duplicate final page keeps the reading position");
  });

  await test("Phone flow log opens recent records and switches directly to topology and back", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await page("#observe/topology");
    await until('!!document.querySelector(".observe-flows-scroll [data-flow-inspect]")');
    await until('[...document.querySelectorAll("#observe-page, #observe-page .ui-panel-enter")].every(el => !el.getAnimations().some(a => a.playState === "running"))');
    assert.equal(await js('document.querySelector(".topology-canvas-wrap")'), null);
    const visibleRows = await js<{ top: number; bottom: number }[]>('[...document.querySelectorAll(".observe-flows-scroll tr[data-flow-id]")].map(row => row.getBoundingClientRect().toJSON()).filter(row => row.top >= 0 && row.bottom <= innerHeight)');
    assert.ok(visibleRows.length >= 3, "at least three whole records fit in the initial viewport");
    const phoneShot = async (name: string) => {
      if (!process.env.SCREENSHOT_DIR) return;
      const shot = await call("Page.captureScreenshot", { captureBeyondViewport: false });
      await writeFile(join(process.env.SCREENSHOT_DIR, `dae-phone-live-${name}.png`), Buffer.from(shot.data, "base64"));
    };
    await phoneShot("log");
    console.log(`390px Live: ${visibleRows.length} whole records, first row starts at ${Math.round(visibleRows[0]!.top)}px`);
    const panes = '[aria-label="Live view"]';
    await call("Emulation.setTouchEmulationEnabled", { enabled: true });
    try {
      await tap("#flows-pin-selected");
      await js('document.querySelector(".observe-flows-scroll").scrollTop = 60');
      await tap(`${panes} button:nth-child(2)`);
      await until('document.querySelector(".topology-canvas-wrap [data-port-row]") && !document.querySelector(".observe-flows-panel").checkVisibility()');
      await phoneShot("topology");
      assert.equal(await js('document.querySelector(".topology-legend").checkVisibility()'), false);
      await tap('[aria-controls="live-topology-legend"]');
      assert.equal(await js('document.querySelector(".topology-legend").checkVisibility()'), true);
      await tap('[aria-controls="live-topology-legend"]');
      assert.equal(await js('document.querySelector(".topology-canvas-wrap [data-port-row]").checkVisibility()'), true);
      await tap('[aria-label="Reset zoom to 100%"]');
      await until('document.querySelector(".topology-canvas-wrap [data-port-row]").checkVisibility()');
      await tap(`${panes} button:first-child`);
      await until('document.querySelector(".observe-flows-panel") && !document.querySelector(".topology-canvas-wrap")');
      assert.equal(await js('document.querySelector("#flows-pin-selected").ariaPressed'), "true");
      assert.equal(await js('document.querySelector(".observe-flows-scroll").scrollTop'), 60);
      await js('document.querySelector(".observe-flows-scroll").scrollTop = 0');
      assert.equal(await js('document.querySelector("#observe-window-15m").checkVisibility()'), false);
      await tap('[aria-controls~="live-context-tools"]');
      await call("Emulation.setDeviceMetricsOverride", { width: 320, height: 844, deviceScaleFactor: 1, mobile: true });
      assert.ok(await js('[...document.querySelectorAll("[id^=observe-window-]")].every(b => b.getBoundingClientRect().width >= 44 && b.getBoundingClientRect().height >= 44)'));
      await tap('[aria-controls~="live-context-tools"]');
      for (const flow of ["flow-101", "flow-106"]) {
        await js('window.scrollTo(0, document.documentElement.scrollHeight)');
        if (flow === "flow-106") {
          await js('const list = document.querySelector(".observe-flows-scroll"); list.scrollTop = list.scrollHeight');
        }
        await tap(`[data-flow-inspect="${flow}"]`, { scrollIntoView: false });
        const close = '[aria-label="Close flow drawer"]';
        await until(`document.querySelector('${close}')?.checkVisibility()`);
        await tap(close);
        await until('!document.querySelector("#observe-flow-drawer")');
      }
    } finally {
      await call("Emulation.setTouchEmulationEnabled", { enabled: false });
    }
    await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
    await page("#observe/flows?log=0");
    await until('document.querySelector(".topology-canvas-wrap")?.checkVisibility() && !document.querySelector(".observe-flows-panel")');
  });

  await test("Phone flow log keeps the endpoint and detail action visible and explains invalid filters", async () => {
    const inspect = '[data-flow-inspect="flow-101"]';
    for (const width of [320, 390]) {
      const height = width === 320 ? 568 : 844;
      await call("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: true });
      await page("#observe/flows");
      await until(`document.querySelector('${inspect}')?.getBoundingClientRect().width >= 44`);
      await until('document.querySelector("#flows-mode-picker")?.checkVisibility() && [...document.querySelectorAll("#observe-page, #observe-page .ui-panel-enter")].every(el => !el.getAnimations().some(a => a.playState === "running"))');
      const geometry = await js(`(() => {
        const action = document.querySelector('${inspect}'), row = action.closest("tr");
        const endpoint = [...row.querySelectorAll("span")].find(el => el.textContent === "api.github.com:443");
        const device = document.querySelector("#observe-device-picker-trigger").getBoundingClientRect();
        const pause = document.querySelector("#observe-pause-toggle").getBoundingClientRect();
        return { endpointReadable: endpoint.clientWidth >= endpoint.scrollWidth && endpoint.clientWidth > 0,
          rowHeights: [...new Set([...row.parentElement.querySelectorAll("tr[data-flow-id]")].map(el => el.offsetHeight))],
          actionOpacity: getComputedStyle(action).opacity, contextAligned: device.top === pause.top,
          touchTargets: [device, pause].every(r => r.width >= 44 && r.height >= 44) };
      })()`);
      assert.deepEqual(geometry, { endpointReadable: true, rowHeights: [68], actionOpacity: "1", contextAligned: true, touchTargets: true }, `phone log at ${width}px`);
      const secondBottom = await js<number>('document.querySelectorAll(".observe-flows-scroll tr[data-flow-id]")[1].getBoundingClientRect().bottom');
      assert.ok(secondBottom <= height, `second flow ends at ${secondBottom}px at ${width}px wide`);
      const picker = "#flows-mode-picker";
      const options = await optionLabels(picker);
      assert.equal(options.length, 7);
      assert.ok(options.includes("All flows") && options.includes("Userspace"));
      assert.equal(await js(`(() => {
        const rect = selector => document.querySelector(selector).getBoundingClientRect();
        const mode = rect("#flows-mode-picker"), refresh = rect('[aria-label="Refresh traffic log snapshot"]');
        return mode.left < refresh.left && Math.min(mode.bottom, refresh.bottom) > Math.max(mode.top, refresh.top);
      })()`), true, "mode and refresh share a toolbar row");
    }
    await elementShot(".observe-flows-panel", "dae-phone-flows");
    await call("Emulation.setTouchEmulationEnabled", { enabled: true });
    try {
      await tap(inspect);
      await until(`document.querySelector('[aria-label="Close flow drawer"]')?.checkVisibility()`);
      assert.equal(await js('document.querySelector("#inspector-toggle-split")'), null);
      await tap('[aria-label="Close flow drawer"]');
    } finally {
      await call("Emulation.setTouchEmulationEnabled", { enabled: false });
    }
    await js('document.querySelector("#observe-filter-input").focus()');
    await call("Input.insertText", { text: "dport:70000" });
    await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await until('document.querySelector("#observe-filter-input")?.getAttribute("aria-invalid") === "true"');
    assert.equal(await js('document.querySelector("#observe-filter-input").value'), "dport:70000");
    assert.match(await js<string>('document.querySelector("#observe-filter-error").textContent'), /1 to 65535/);
    assert.equal(await js('document.querySelector(".observe-filter-chips")'), null);
    await js('document.querySelector("#observe-filter-input").select()');
    await call("Input.insertText", { text: "dport:443" });
    await js('document.querySelector("#observe-filter-input").closest("form").querySelector("[type=submit]").click()');
    await until('document.querySelector(".observe-filter-chips")?.textContent.includes("443")');
    assert.equal(await js('document.querySelector("#observe-filter-error")'), null);
  });

  await test("Kernel capture notice explains filtered history and requires an explicit start", async () => {
    observeMock.capabilities.kernel_flow_events_configured = false;
    observeMock.capabilities.kernel_flow_events_enabled = false;
    const notice = 'document.querySelector("#kernel-capture-notice")';
    const writes = () => observeMock.requests.filter(r => r.method === "PUT" && r.path === "/api/moon/settings");
    await page("#observe/topology?dp=kernel");
    await until(`${notice}?.checkVisibility() && !!document.querySelector(".observe-flows-scroll tr[data-flow-id]")`);
    assert.match(await js<string>(`${notice}.textContent`), /is off.*new kernel connections/);
    const historyID = await js<string>('document.querySelector(".observe-flows-scroll tr[data-flow-id]").dataset.flowId');
    assert.equal(writes().length, 0);
    await readableText("#kernel-capture-notice .inline-notice, #kernel-capture-notice button");
    await elementShot(".observe-filter-bar", "kernel-capture-filter");

    await page("#observe/topology?dp=kernel&dp=userspace");
    await until(`${notice}?.checkVisibility()`);
    await page("#observe/topology?dp=userspace&x_dp=kernel");
    await until('document.querySelector(".observe-filter-chips")?.textContent.includes("userspace")');
    assert.equal(await js(`Boolean(${notice})`), false);

    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await page("#observe/topology?dp=kernel");
    await until(`${notice}?.querySelector("button")?.checkVisibility()`);
    await elementShot(".observe-filter-bar", "kernel-capture-filter-mobile");
    assert.equal(await js("document.documentElement.scrollWidth <= innerWidth"), true);
    assert.equal(writes().length, 0);
    fixture.mode = "denied";
    await js(`${notice}.querySelector("button").click()`);
    await until(`${notice}?.querySelector('[role=alert]')?.textContent.includes("Access denied")`);
    assert.equal(observeMock.capabilities.kernel_flow_events_enabled, false);
    fixture.mode = "admin";
    await js(`${notice}.querySelector("button").click()`);
    await until(`!${notice}`);
    assert.deepEqual(writes().map(r => r.body), [{ kernel_flow_events: true }, { kernel_flow_events: true }]);
    assert.equal(observeMock.capabilities.kernel_flow_events_enabled, true);
    await call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 1000, deviceScaleFactor: 1, mobile: false });
    await until(`!!document.querySelector('.observe-flows-scroll tr[data-flow-id="${historyID}"]')`);

    observeMock.capabilities.kernel_flow_events_supported = false;
    observeMock.capabilities.kernel_flow_events_enabled = false;
    observeMock.capabilities.kernel_flow_events_configured = false;
    await page("#observe/topology?dp=kernel");
    await until(`${notice}?.textContent.includes("does not support")`);
    assert.equal(await js(`${notice}.querySelector("button")`), null);
  });

  await test("Capture popover follows keylog counters without exporting any keys", async () => {
    await page("#observe/flows");
    const capture = 'document.querySelector("#capture-settings-trigger")';
    await until(`${capture}?.textContent.includes("TLS keys")`);
    const subscriptions = () => observeMock.requests.filter(r => r.path === "/api/moon/stream" && (r.body as { channels: string[] }).channels.includes("keylog_status"));
    const reads = (path: string) => observeMock.requests.filter(r => r.method === "GET" && r.path === "/api/moon/" + path).length;
    observeMock.capabilities.inspect_enabled = false;
    const focusReads = await js<number>(`(() => {
      const original = window.fetch;
      let reads = 0;
      window.fetch = (url, options) => {
        if (new URL(url, location.href).pathname === "/api/moon/capabilities") reads++;
        return original(url, options);
      };
      window.dispatchEvent(new Event("focus"));
      window.dispatchEvent(new Event("focus"));
      window.fetch = original;
      return reads;
    })()`);
    assert.equal(focusReads, 1, "a slower poll survives overlapping focus and timer refreshes");
    await until(`${capture}.textContent.includes("TLS keys") && !${capture}.textContent.includes("L7")`);
    assert.deepEqual([reads("inspect"), reads("keylog")], [0, 0], "the closed trigger uses the capability summary");
    assert.equal(subscriptions().length, 0);
    await key("c", 67);
    await until('document.querySelector("#keylog-clear-ring-button")?.disabled === false');
    assert.deepEqual([reads("inspect"), reads("keylog")], [1, 1]);
    await until('document.querySelector("#capture-inspect-toggle").getAttribute("aria-pressed") === "true"');
    for (let i = 0; i < 100 && !subscriptions().length; i++) await delay(20);
    assert.equal(subscriptions().length, 1);
    const updated = { ...observeMock.keylog, ring_used: 719 };
    const frame = `data: ${JSON.stringify({seq: 99, timestamp: new Date().toISOString(), type: "keylog_status", keylog_status: updated})}\n\n`;
    for (const stream of observeMock.activeStreams) stream.write(frame);
    await until('document.querySelector(".observe-capture-popover")?.textContent.includes("719 /")');
    assert.equal(observeMock.requests.filter(r => r.path === "/api/moon/keylog/export").length, 0);
    await key("Escape", 27);
  });

  await test("Capture settings close with Live and clearing buffered keys requires confirmation", async () => {
    await js('document.querySelector(".page-nav a[href^=\'#observe/\']").click()');
    const openCapture = async () => {
      await until('!!document.querySelector("#capture-settings-trigger")');
      await js('document.querySelector("#capture-settings-trigger").click()');
      await until('document.querySelector("#keylog-clear-ring-button")?.disabled === false');
    };
    const toggle = 'document.querySelector("#keylog-clear-ring-button")';
    const confirm = 'document.querySelector("#keylog-clear-confirmation button")';
    const deletes = () => observeMock.requests.filter(r => r.method === "DELETE" && r.path === "/api/moon/keylog").length;
    await openCapture();
    await js(`${toggle}.click()`);
    assert.match(await js<string>('document.querySelector("#keylog-clear-confirmation").textContent'), /96/);
    await js(`${toggle}.click()`);
    assert.equal(await js(confirm), null);
    await js(`${toggle}.click(); history.back()`);
    await until('document.querySelector("#overview-page").checkVisibility() && !document.querySelector(".observe-capture-popover")');
    assert.equal(await js('document.activeElement.id'), "page-title");
    await js('history.forward()');
    await openCapture();
    assert.equal(await js(confirm), null);
    assert.equal(deletes(), 0);
    await js(`${toggle}.click()`);
    await js(`${confirm}.click()`);
    await until(`${toggle}?.disabled === true && document.querySelector(".observe-capture-popover").textContent.includes("Cleared the router")`);
    assert.equal(deletes(), 1);
    assert.equal(observeMock.keylog.ring_used, 0);
  });

  await pollTest("Capture capabilities in Traffic & Map follow a reload while the previous read is pending", async poll => {
    await page("#observe/traffic?map=2d");
    const view = 'document.querySelector("#observe-view")';
    await until(`${view}.textContent.includes("GeoIP:")`);
    await js(`(() => {
      const original = window.fetch;
      window.fetch = async (url, options) => {
        if (new URL(url, location.href).pathname !== "/api/moon/capabilities") return original(url, options);
        window.fetch = original;
        const response = await original(url, options);
        await new Promise(resolve => { window.releaseCapabilities = resolve; });
        return response;
      };
    })()`);
    fixture.generation = observeMock.capabilities.generation = 8;
    await poll();
    await until("!!window.releaseCapabilities");
    fixture.generation = observeMock.capabilities.generation = 9;
    observeMock.capabilities.geoip.available = false;
    await poll();
    await until(`${view}.textContent.includes("GeoIP unavailable")`);
    await js("window.releaseCapabilities()");
    await delay(80);
    assert.ok(await js(`${view}.textContent.includes("GeoIP unavailable")`));
  });

  await test("Capture keeps failed actions visible and requires a loaded Inspect draft before saving", async () => {
    await page("#observe/flows", () => {
      observeMock.capabilities.keylog_enabled = observeMock.keylog.enabled = false;
    });
    const trigger = 'document.querySelector("#capture-settings-trigger")';
    const panel = 'document.querySelector(".observe-capture-popover")';
    const save = 'document.querySelector("#inspect-save-button")';
    await until(`${trigger}?.textContent.includes("L7")`);
    await js(`(() => {
      const original = window.fetch;
      window.failInspectRead = true;
      window.holdKeylogRead = true;
      window.inspectWrites = 0;
      window.fetch = async (url, options) => {
        if (new URL(url, location.href).pathname === "/api/moon/inspect") {
          if (options?.method === "PUT") {
            window.inspectWrites++;
            if (window.allowInspectWrite) return original(url, options);
            await new Promise(resolve => { window.releaseInspectWrite = resolve; });
            return Response.json({ error: "Save rejected" }, { status: 503 });
          }
          if (window.failInspectRead) return Response.json({ error: "Inspect unavailable" }, { status: 503 });
        }
        if (new URL(url, location.href).pathname === "/api/moon/keylog" && options?.method !== "PUT") {
          if (window.holdKeylogRead) await new Promise(resolve => { window.releaseKeylogRead = resolve; });
          if (window.failKeylogRead) return Response.json({ error: "Keylog unavailable" }, { status: 503 });
        }
        return original(url, options);
      };
    })()`);
    await js(`${trigger}.click()`);
    await until(`${panel}?.textContent.includes("Inspect unavailable")`);
    assert.ok(await js(`${save}.disabled && document.querySelector("#inspect-hosts-input").disabled`));
    await js(`${save}.form.requestSubmit()`);
    assert.equal(await js("window.inspectWrites"), 0);

    // A slow TLS read must leave Inspect free to recover on focus.
    await until("!!window.releaseKeylogRead");
    await js('window.failInspectRead = false; window.dispatchEvent(new Event("focus"))');
    await until(`!${save}.disabled && !${panel}.textContent.includes("Inspect unavailable")`);
    assert.ok(await js('document.querySelector("#keylog-enabled-switch").disabled'));
    await js("window.holdKeylogRead = false; window.releaseKeylogRead()");
    await until('!document.querySelector("#keylog-enabled-switch").disabled');
    await js(`${panel}.querySelector('[aria-label="Close capture settings"]').click()`);
    await until(`!${panel}`);
    observeMock.inspect.config.hosts = ["new-router-scope.example"];
    await js(`window.failInspectRead = window.failKeylogRead = true; ${trigger}.click()`);
    await until(`${panel}?.textContent.includes("Inspect unavailable")`);
    await until(`${panel}?.textContent.includes("Keylog unavailable")`);
    assert.ok(await js(`(() => {
      const legs = ${panel}.querySelectorAll('[aria-labelledby="capture-keylog-heading"] [role=checkbox]');
      return legs.length > 0 && [...legs].every(leg => leg.matches(':disabled,[aria-disabled=true],[data-disabled]'));
    })()`), "TLS legs cannot overwrite changes with a previous read");
    await js(`${save}.form.requestSubmit()`);
    assert.ok(await js(`${save}.disabled && window.inspectWrites === 0`), "previously loaded rules cannot overwrite another administrator's changes");
    await js('window.failInspectRead = false; window.dispatchEvent(new Event("focus"))');
    await until('document.querySelector("#inspect-hosts-input").value === "new-router-scope.example"');
    await js('document.querySelector("#capture-inspect-toggle").click()');
    await until('!!window.releaseInspectWrite');
    await js(`${panel}.querySelector('[aria-label="Close capture settings"]').click()`);
    await until(`!${panel}`);
    await js("window.releaseInspectWrite()");
    await until(`${panel} && !${save}.disabled && ${panel}.textContent.includes("Save rejected")`);
    await js(`${panel}.querySelector('[aria-label="Close capture settings"]').click()`);
    await until(`!${panel}`);
    await js(`window.failInspectRead = true; window.allowInspectWrite = true; ${trigger}.click()`);
    await until(`${panel}?.textContent.includes("Inspect unavailable")`);
    await js('document.querySelector("#capture-inspect-toggle").click()');
    await until(`${panel}.textContent.includes("L7 inspection paused.") && !${panel}.textContent.includes("Inspect unavailable")`);
  });

  await test("Observe regressions keep capture scope during a quick toggle with a late read", async () => {
    const gate = { started: deferred(), release: deferred() };
    const { hosts, ports, capture_body, max_body_bytes } = observeMock.inspect.config;
    observeMock.holdInspectRead = { started: gate.started.resolve, release: gate.release.promise };
    try {
      await page("#observe/topology");
      await until('!!document.querySelector("#capture-settings-trigger")');
      assert.equal(await js('document.querySelector("#capture-inspect-toggle")'), null);
      await js('document.querySelector("#capture-settings-trigger").click()');
      await until('document.querySelector("#capture-inspect-toggle")?.getAttribute("aria-pressed") === "true"');
      await Promise.race([gate.started.promise, delay(3000).then(() => { throw new Error("Inspect read did not start"); })]);
      await js('document.querySelector("#capture-inspect-toggle").click()');
      await until('document.querySelector("#capture-inspect-toggle")?.getAttribute("aria-pressed") === "false"');
      assert.deepEqual(
        observeMock.requests.find(r => r.method === "PUT" && r.path === "/api/moon/inspect")?.body,
        { enabled: false },
      );
      assert.deepEqual(observeMock.inspect.config, {
        enabled: false, hosts, ports, capture_body, max_body_bytes, redact_headers: true,
      });
      gate.release.resolve();
      await delay(150);
      assert.equal(await js('document.querySelector("#capture-inspect-toggle")?.getAttribute("aria-pressed")'), "false");
    } finally {
      gate.release.resolve();
    }
  });

  await test("Observe regressions refresh external capture changes without replacing a pending draft", async () => {
    await page("#observe/topology");
    await until('!!document.querySelector("#capture-settings-trigger")');
    await js('document.querySelector("#capture-settings-trigger").click()');
    await until('document.querySelector("#capture-inspect-toggle")?.getAttribute("aria-pressed") === "true"');
    await until('!document.querySelector("#inspect-hosts-input")?.disabled && !!document.querySelector("#inspect-hosts-input")');
    await js('document.querySelector("#inspect-hosts-input").focus(); document.querySelector("#inspect-hosts-input").select()');
    await call("Input.insertText", { text: "draft.example.com" });
    await until('document.querySelector("#inspect-hosts-input")?.value === "draft.example.com"');
    observeMock.capabilities.inspect_enabled = false;
    observeMock.inspect.active = false;
    observeMock.inspect.config.enabled = false;
    observeMock.inspect.config.hosts = ["other.example.com"];
    await js('window.dispatchEvent(new FocusEvent("focus"))');
    await until('document.querySelector("#capture-inspect-toggle")?.getAttribute("aria-pressed") === "false"');
    assert.equal(await js('document.querySelector("#inspect-hosts-input")?.value'), "draft.example.com");
  });

  await test("Observe regressions recover body data across Inspector tabs and select DNS rows with the keyboard", async () => {
    // This administrator never saw the parent before it expired.
    observeCacheEpoch++;
    observeMock.flows = observeMock.flows.filter(flow => flow.flow_id !== "101");
    await page("#observe/inspect");
    await until('document.querySelector(\'[data-l7-id="l7-502"]\') !== null');
    const gate = { started: deferred(), release: deferred() };
    observeMock.holdL7Body = { id: "l7-502", started: gate.started.resolve, release: gate.release.promise };
    try {
      await js('document.querySelector(\'[data-l7-id="l7-502"]\').click()');
      await Promise.race([gate.started.promise, delay(3000).then(() => { throw new Error("Body read did not start"); })]);
      await js('[...document.querySelectorAll("#observe-inspector-pane [role=tab]")].find(el => el.textContent.startsWith("Response")).click()');
      await until('document.querySelector("#observe-inspector-pane")?.textContent.includes("Response Body")');
      gate.release.resolve();
      await until('document.querySelector("#observe-inspector-pane")?.textContent.includes("4982")');
      assert.equal(observeMock.requests.filter(r => r.path === "/api/moon/l7/l7-502/body").length, 1);
    } finally {
      gate.release.resolve();
    }
    for (const tab of ["DNS & Context", "Overview & Explain"]) {
      await js(`[...document.querySelectorAll("#observe-inspector-pane [role=tab]")].find(el => el.textContent.startsWith(${JSON.stringify(tab)})).click()`);
      await until('document.querySelector("#observe-inspector-pane")?.textContent.includes("The parent flow is no longer in server history.")');
      assert.doesNotMatch(await js<string>('document.querySelector("#observe-inspector-pane").textContent'), /Could not load full flow correlation|Could not explain this flow/);
    }
    assert.ok(await js('document.querySelector("#flows-mode-dns").checkVisibility()'));
    await key("Escape", 27);
    await until('document.querySelector(".topology-split").dataset.workspaceStage === "topology" && document.querySelector("#flows-mode-picker")?.checkVisibility()');
    await choose("#flows-mode-picker", "DNS", { ignoreCount: true });
    await until('document.querySelector("tr[data-dns-id]") !== null');
    await js('document.querySelector(\'[aria-label="Scrollable DNS queries table"]\').focus()');
    await key("ArrowDown", 40);
    await key("Enter", 13);
    await until('document.querySelector("#observe-dns-detail-strip") !== null');
    assert.equal(await js('document.querySelector(".topology-split")?.dataset.workspaceStage'), "topology");
    await js('document.querySelector("#observe-pause-toggle").click()');
    observeMock.dnsQueries.unshift({
      ...observeMock.dnsQueries[0]!,
      id: "dns-during-pause",
      timestamp: new Date().toISOString(),
    });
    assert.equal(await js('document.querySelector(\'[data-dns-id="dns-during-pause"]\')'), null);
    await js('document.querySelector("#observe-pause-toggle").click()');
    await until('document.querySelector(\'[data-dns-id="dns-during-pause"]\') !== null');
  });

  await test("Observe regressions expose paused, unified FilterBar, square 3D globe, and country-scoped statistics on the map", async () => {
    await page("#observe/topology");
    await until('document.querySelector("#observe-pause-toggle") !== null');
    await js('document.querySelector("#observe-pause-toggle").click()');
    await js('document.querySelector("#observe-traffic-tab").click()');
    await until('document.querySelector(".traffic-map-view")?.textContent.includes("Paused")');
    await until('document.querySelector(".traffic-map-view #observe-filter-input") !== null && document.querySelector(".traffic-map-view #observe-device-picker-trigger") !== null');
    assert.equal(
      await js('document.querySelector(".traffic-map-view [data-map-layout]")?.getAttribute("data-map-layout")'),
      "globe-split",
      "Traffic & Map renders Square 3D Globe side-by-side with KPIs and Transfer Rate chart",
    );
    await until('document.querySelector(".world-map-route-ticker button") !== null');
    await js('document.querySelector(".world-map-route-ticker button").click()');
    await until('document.querySelector("#traffic-map-title")?.textContent === "Filtered Traffic Map"');
    assert.match(await js('document.querySelector(".traffic-map-view .observe-filter-chips").textContent'), /country:[A-Z]{2}/);
    await until('document.querySelector("#observe-page .recharts-surface") !== null');
    assert.ok(observeMock.requests.some(r => r.path === "/api/moon/stats" &&
      (r.body as { filter?: { countries?: string[] } }).filter?.countries?.length));
    // Verify typing a filter token works directly inside Traffic & Map's unified FilterBar!
    await js('document.querySelector(".traffic-map-view #observe-filter-input").focus()');
    await call("Input.insertText", { text: "outbound:proxy_jp" });
    await js('document.querySelector(".traffic-map-view #observe-filter-input").closest("form").requestSubmit()');
    await until('document.querySelector(".traffic-map-view .observe-filter-chips")?.textContent.includes("outbound:proxy_jp")');
    await js('document.querySelector(".traffic-map-view #observe-pause-toggle").click()');
    await until('[...document.querySelectorAll(".traffic-map-view span")].some(el => el.textContent === "Live")');
    await js('[...document.querySelectorAll(".traffic-map-view button")].find(el => el.textContent === "Reset all").click()');
    await until('document.querySelector("#traffic-map-title")?.textContent === "Global Traffic Map"');
  });

  await test("Observe regressions preserve the Live window, log state, and keyboard focus", async () => {
    await page("#observe/topology?w=all");
    await until('document.querySelector(".topology-split")?.dataset.splitMode === "side"');
    await js('document.querySelector("#flows-pin-selected").click()');
    await js('document.querySelector("#topology-split-stack").click()');
    await until('document.querySelector(".topology-split")?.dataset.splitMode === "stack"');
    assert.equal(await js('document.querySelector("#flows-pin-selected")?.getAttribute("aria-pressed")'), "true");

    await js('document.querySelector("#flows-mode-l7").click()');
    await until('document.querySelectorAll("tr[data-l7-id]").length >= 2');
    await js('document.querySelector(\'[aria-label="Scrollable L7 exchanges table"]\').focus()');
    await key("ArrowDown", 40);
    await key("ArrowDown", 40);
    assert.equal(await js('document.activeElement?.getAttribute("aria-label")'), "Scrollable L7 exchanges table");
    await key("Enter", 13);
    await until('document.activeElement?.id === "observe-inspector-pane"');

    await js('document.querySelector("#observe-traffic-tab").click()');
    await until('document.querySelector("#traffic-window-24h") !== null');
    await js('document.querySelector("#traffic-window-24h").click()');
    await js('document.querySelector("#observe-live-tab").click()');
    await until('document.querySelector("#observe-window-all")?.getAttribute("aria-pressed") === "true"');
    await js('history.back()');
    await until('location.hash.startsWith("#observe/traffic?w=24h") && document.querySelector(".traffic-map-view") !== null');
    await js('document.querySelector("#observe-live-tab").click()');
    await until('document.querySelector("#observe-window-all")?.getAttribute("aria-pressed") === "true"');
  });

  await test("Escape on Explain leaves the hidden Observe inspector open", async () => {
    await page("#observe/topology");
    await until('document.querySelector("button[data-flow-inspect]") !== null');
    await js('document.querySelector("button[data-flow-inspect]").click()');
    await until('document.querySelector(".topology-split")?.dataset.workspaceStage === "inspector"');

    await js('document.querySelector(\'.page-nav a[href="#explain"]\').click()');
    await until('location.hash === "#explain" && document.querySelector("#observe-page").hidden');
    await key("Escape", 27);
    await js('document.querySelector(\'.page-nav a[href="#observe/topology"]\').click()');
    await until('location.hash === "#observe/topology" && !document.querySelector("#observe-page").hidden');
    assert.equal(await js('document.querySelector(".topology-split")?.dataset.workspaceStage'), "inspector");

    await key("Escape", 27);
    await until('document.querySelector(".topology-split")?.dataset.workspaceStage === "topology"');
  });

  await test("Observe shortcut and command navigation preserve target view settings", async () => {
    await page("#observe/traffic?w=1h&dir=inbound&map=2d");
    await until('document.querySelector("#traffic-window-1h")?.ariaPressed === "true" && document.querySelector(".world-map-2d canvas") !== null');
    await js('document.querySelector("#observe-live-tab").click()');
    await until('document.querySelector("#observe-window-24h") !== null');
    await js('document.querySelector("#observe-window-24h").click()');
    await js('document.activeElement?.blur()');
    await key("g", 71);
    await key("m", 77);
    await until('document.querySelector("#traffic-window-1h")?.ariaPressed === "true" && document.querySelector(".world-map-2d canvas") !== null');
    assert.equal(await js("location.hash"), "#observe/traffic?w=1h&dir=inbound&map=2d");

    await js('window.dispatchEvent(new CustomEvent("dae-open-command-palette"))');
    await until('document.querySelector("#cmd-opt-nav-live") !== null');
    await js('document.querySelector("#cmd-opt-nav-live").click()');
    await until('document.querySelector("#observe-window-24h")?.ariaPressed === "true"');
    assert.equal(await js("location.hash"), "#observe/topology?w=24h&dir=inbound");

    await js('document.activeElement?.blur()');
    await key("g", 71);
    await key("i", 73);
    await until('location.hash === "#observe/inspect?w=24h&dir=inbound" && Boolean(document.querySelector(\'[aria-label="L7 exchanges list"]\'))');
    await js('location.hash = "#observe/topology?w=24h&dir=inbound&mode=dns&log=0"');
    await until('location.hash.includes("mode=dns") && document.querySelector(".topology-split")?.dataset.workspaceStage === "topology"');
    await js('window.dispatchEvent(new CustomEvent("dae-open-command-palette"))');
    await until('document.querySelector("#cmd-opt-nav-inspect") !== null');
    await js('document.querySelector("#cmd-opt-nav-inspect").click()');
    await until('location.hash === "#observe/inspect?w=24h&dir=inbound" && Boolean(document.querySelector(\'[aria-label="L7 exchanges list"]\'))');
  });

  await test("Observe Route Mix counts inbound once and offers only exact drilldowns", async () => {
    observeMock.statsSummary = {
      active_connections: 2,
      total_flows: 3,
      direct_flows: 1,
      proxy_flows: 1,
      blocked_flows: 1,
      mitm_flows: 1,
      direct_upload_bytes: 40,
      direct_download_bytes: 60,
      proxy_upload_bytes: 20,
      proxy_download_bytes: 30,
      inbound_flows: 1,
      inbound_upload_bytes: 40,
      inbound_download_bytes: 60,
    };
    await page("#observe/traffic");
    const mix = 'document.querySelector(\'[aria-label="Route Mix"]\')';
    await until(`${mix}?.querySelector('[title="Direct: 100 B (67%)"]') != null`);
    assert.equal(await js(`${mix}.querySelector('[data-breakdown-key="mix:inbound"]')`), null);
    assert.equal(await js(`document.querySelector('button[data-breakdown-key="mix:direct"], button[data-breakdown-key="mix:proxy"]') === null`), true);
    assert.equal(await js(`Boolean(document.querySelector('button[data-breakdown-key="mix:block"]'))`), true);
    await until('document.querySelector(\'button[title^="Open inbound flows"]\')?.textContent.trim() === "1 inbound · 100 B"');
    observeMock.statsSummary.mitm_flows = 0;
    await js('[...document.querySelectorAll(".traffic-map-view button")].find(button => button.textContent.trim() === "Refresh").click()');
    await until(`document.querySelectorAll('button[data-breakdown-key="mix:direct"], button[data-breakdown-key="mix:proxy"]').length === 2`);
    await js('document.querySelector(\'button[title^="Open inbound flows"]\').click()');
    await until('location.hash === "#observe/topology?dir=inbound"');
  });

  await test("URL hash state persists filters, windows, and view settings across reload", async () => {
    fixture.groups = statusGroups(fixture.stats);
    await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });

    // 1. Observe Live (#observe/topology): include + exclude + IPv6 + window + view settings.
    await page("#observe/topology");
    await until('document.querySelector("#observe-live-workspace") !== null && document.querySelector("#observe-filter-userspace") !== null');
    assert.equal(await js("location.search"), "", "URL state must never use location.search");
    assert.equal(await js("location.hash"), "#observe/topology", "default Observe Live URL has no noise");

    await js('document.querySelector("#observe-filter-userspace").click()');
    await until('document.querySelector(".observe-filter-chips")?.textContent.includes("datapath:userspace")');
    await js('document.querySelector("#observe-filter-input").focus()');
    await call("Input.insertText", { text: "-mac:02:00:00:00:00:10" });
    await js('document.querySelector("#observe-filter-input").closest("form").requestSubmit()');
    await until('document.querySelector(\'.observe-filter-chips [data-negated="true"]\')?.textContent.includes("≠ mac:02:00:00:00:00:10")');
    await js('document.querySelector("#observe-filter-input").focus()');
    await call("Input.insertText", { text: "src:fd00::10" });
    await js('document.querySelector("#observe-filter-input").closest("form").requestSubmit()');
    await until('document.querySelector(".observe-filter-chips")?.textContent.includes("src:fd00::10")');
    await js('document.querySelector("#observe-window-1h").click()');
    await until('document.querySelector("#observe-window-1h")?.getAttribute("aria-pressed") === "true"');
    await js('document.querySelector("#topology-policy-toggle").click()');
    await until('document.querySelector("#topology-policy-toggle")?.getAttribute("aria-pressed") === "true"');
    await js('document.querySelector("#topology-split-stack").click()');
    await until('document.querySelector("#topology-split-stack")?.getAttribute("aria-pressed") === "true"');
    await js('document.querySelector("#flows-sort-rate").click()');
    await until('document.querySelector("#flows-sort-rate")?.getAttribute("aria-pressed") === "true"');
    await js('document.querySelector("#flows-mode-userspace").click()');
    await until('document.querySelector("#flows-mode-userspace")?.getAttribute("aria-pressed") === "true"');

    const liveHash = await js<string>("location.hash");
    assert.equal(await js("location.search"), "", "Observe Live keeps query strictly in location.hash");
    assert.ok(liveHash.startsWith("#observe/topology?"), `expected query in hash, got ${liveHash}`);
    const liveParams = new URLSearchParams(liveHash.slice("#observe/topology?".length));
    assert.equal(liveParams.get("w"), "1h");
    assert.deepEqual(liveParams.getAll("dp"), ["userspace"]);
    assert.deepEqual(liveParams.getAll("src"), ["fd00::10"]);
    assert.deepEqual(liveParams.getAll("x_mac"), ["02:00:00:00:00:10"]);
    assert.equal(liveParams.get("rules"), "1");
    assert.equal(liveParams.get("split"), "stack");
    assert.equal(liveParams.get("mode"), "userspace");
    assert.equal(liveParams.get("sort"), "rate");

    // Reload and verify synchronous hydration (no unfiltered SSE/API requests) + full UI restoration.
    await until(`document.querySelector('[aria-label="Refresh topology"]')?.disabled === false`);
    await call("Page.reload");
    await ready();
    await until('document.querySelector("#observe-live-workspace") !== null && document.querySelector("#topology-policy-toggle")?.getAttribute("aria-pressed") === "true"');
    await delay(150);

    assert.equal(await js("location.search"), "");
    assert.equal(await js('document.querySelector("#observe-window-1h")?.getAttribute("aria-pressed")'), "true");
    assert.equal(await js('document.querySelector("#topology-policy-toggle")?.getAttribute("aria-pressed")'), "true");
    assert.equal(await js('document.querySelector("#topology-split-stack")?.getAttribute("aria-pressed")'), "true");
    assert.equal(await js('document.querySelector("#flows-sort-rate")?.getAttribute("aria-pressed")'), "true");
    assert.equal(await js('document.querySelector("#flows-mode-userspace")?.getAttribute("aria-pressed")'), "true");
    const restoredChips = await js<string>('document.querySelector(".observe-filter-chips")?.textContent ?? ""');
    assert.ok(restoredChips.includes("datapath:userspace"), `restored chips should include datapath:userspace: ${restoredChips}`);
    assert.ok(restoredChips.includes("src:fd00::10"), `restored chips should include src:fd00::10: ${restoredChips}`);
    assert.ok(restoredChips.includes("≠ mac:02:00:00:00:00:10"), `restored chips should include excluded mac: ${restoredChips}`);

    await until(`document.querySelector('[aria-label="Refresh topology"]')?.disabled === false`);
    const postReloadLiveReqs = await js<typeof observeMock.requests>("window.liveRequests");
    const liveStreamReqs = postReloadLiveReqs.filter(r => r.path === "/api/moon/stream");
    const liveTopoReqs = postReloadLiveReqs.filter(r => r.path === "/api/moon/topology");
    const liveFlowReqs = postReloadLiveReqs.filter(r => r.path === "/api/moon/flows/query");
    assert.ok(liveStreamReqs.length >= 1, "reloaded Live view opens SSE stream");
    assert.equal(liveTopoReqs.length, 0, "the reloaded document uses the first topology frame from its subscription");
    assert.ok(liveFlowReqs.length >= 1, "reloaded Live view queries flows");
    const viewStreams = liveStreamReqs.filter(req => (req.body as { channels: string[] }).channels.includes("topology"));
    assert.equal(viewStreams.length, 1, "open a single filtered topology subscription at the measured size");
    assert.ok((viewStreams[0]!.body as ObserveStreamRequest).topology_column_limits?.destination);
    for (const req of [...viewStreams, ...liveTopoReqs, ...liveFlowReqs]) {
      const body = req.body as { window?: string; filter?: { window?: string; datapaths?: string[]; exclude?: { macs?: string[] } } };
      assert.deepEqual(body.filter?.datapaths, ["userspace"], `${req.path} must hydrate dp=userspace before initial fetch`);
      assert.deepEqual(body.filter?.exclude?.macs, ["02:00:00:00:00:10"], `${req.path} must hydrate x_mac before initial fetch`);
      assert.equal(body.window ?? body.filter?.window, "1h", `${req.path} must hydrate w=1h before initial fetch`);
    }

    // 2. Switching views shares filters but keeps each view's window and chart settings.
    const mapLink = await js<string>('document.querySelector("#observe-traffic-tab").hash');
    await js('document.querySelector("#observe-traffic-tab").click()');
    await until('document.querySelector("#traffic-map-title") !== null && location.hash.startsWith("#observe/traffic?")');
    const carriedHash = await js<string>("location.hash");
    assert.equal(carriedHash, mapLink, "copying the Map link preserves the same scope as activating it");
    const carriedParams = new URLSearchParams(carriedHash.slice("#observe/traffic?".length));
    assert.equal(carriedParams.get("w"), null);
    assert.deepEqual(carriedParams.getAll("dp"), ["userspace"]);
    assert.deepEqual(carriedParams.getAll("x_mac"), ["02:00:00:00:00:10"]);
    assert.equal(carriedParams.get("rules"), null, "Live-only settings are omitted on Traffic & Map");
    assert.equal(carriedParams.get("sort"), null, "Live-only sort is omitted on Traffic & Map");
    const liveLink = await js<string>('document.querySelector("#observe-live-tab").hash');
    await withTab(async other => {
      await other.call("Page.navigate", { url: origin + liveLink });
      await until('document.querySelector("#observe-window-1h")?.ariaPressed === "true"', other.js);
      assert.equal(await other.js("location.hash"), liveLink);
      assert.equal(new URLSearchParams(liveLink.split("?")[1]).get("x_mac"), "02:00:00:00:00:10");
    });

    await js('document.querySelector("#traffic-window-1h").click()');
    await js('[...document.querySelectorAll(\'[aria-label="Map projection mode"] button\')].find(b => b.textContent.includes("2D")).click()');
    await until('document.querySelector(\'.world-map-2d canvas[aria-label="Interactive world traffic map"]\') !== null');
    await js('[...document.querySelectorAll(\'[aria-label="Visible route limit"] button\')].find(b => b.textContent.includes("Top 60")).click()');
    await js('[...document.querySelectorAll(\'[aria-label="Chart breakdown mode"] button\')].find(b => b.textContent.includes("Proxy vs Direct")).click()');
    await until('location.hash.includes("map=2d") && location.hash.includes("arcs=top60") && location.hash.includes("chart=datapath")');

    const trafficReloadReqStart = observeMock.requests.length;
    await call("Page.reload");
    await ready();
    await until('document.querySelector("#traffic-map-title") !== null && document.querySelector(\'.world-map-2d canvas[aria-label="Interactive world traffic map"]\') !== null');
    await delay(150);

    assert.equal(await js('document.querySelector("#traffic-window-1h")?.getAttribute("aria-pressed")'), "true");
    assert.equal(
      await js('[...document.querySelectorAll(\'[aria-label="Map projection mode"] button\')].find(b => b.textContent.includes("2D"))?.getAttribute("aria-pressed")'),
      "true",
    );
    assert.equal(
      await js('[...document.querySelectorAll(\'[aria-label="Visible route limit"] button\')].find(b => b.textContent.includes("Top 60"))?.getAttribute("aria-pressed")'),
      "true",
    );
    assert.equal(
      await js('[...document.querySelectorAll(\'[aria-label="Chart breakdown mode"] button\')].find(b => b.textContent.includes("Proxy vs Direct"))?.getAttribute("aria-pressed")'),
      "true",
    );
    const trafficFilterText = await js<string>('document.querySelector(".traffic-map-view .observe-filter-chips")?.textContent ?? ""');
    assert.ok(trafficFilterText.includes("datapath:userspace"));
    assert.ok(trafficFilterText.includes("≠ mac:02:00:00:00:00:10"));
    const postReloadTrafficReqs = observeMock.requests.slice(trafficReloadReqStart);
    const trafficStatsReqs = postReloadTrafficReqs.filter(r => r.path === "/api/moon/stats");
    assert.ok(trafficStatsReqs.length >= 1, "reloaded Traffic & Map fetches stats");
    for (const req of trafficStatsReqs) {
      const body = req.body as { window?: string; filter?: { datapaths?: string[] } };
      assert.equal(body.window, "1h", "reloaded Traffic & Map sends w=1h immediately");
      assert.deepEqual(body.filter?.datapaths, ["userspace"], "reloaded Traffic & Map sends hydrated filter immediately");
    }

    // Direct pasted hash URL / hashchange syncs Observe state without full reload.
    await js('location.hash = "#observe/topology?dp=kernel&w=24h&sort=bytes"');
    await until('document.querySelector("#observe-window-24h")?.getAttribute("aria-pressed") === "true" && document.querySelector("#flows-sort-bytes")?.getAttribute("aria-pressed") === "true" && document.querySelector(".observe-filter-chips")?.textContent.includes("datapath:kernel")');

    // 3. Overview (#overview): scope + window + chart breakdown + Top Traffic category persist across reload.
    await page("#overview");
    await until('document.querySelector("#global-tab") !== null && document.querySelector("#global-tab").getAttribute("aria-disabled") !== "true"');
    assert.equal(await js("location.hash"), "#overview", "default Overview URL has no noise");

    await js('document.querySelector("#global-tab").click()');
    await until('document.querySelector("#global-traffic .recharts-surface") !== null');
    await js('document.querySelector("#status-window-1h").click()');
    await until('document.querySelector("#status-window-1h")?.getAttribute("aria-pressed") === "true"');
    await js('[...document.querySelectorAll(\'#global-traffic [aria-label="Chart breakdown mode"] button\')].find(b => b.textContent.includes("Proxy / Direct")).click()');
    await until('document.querySelector(".overview-top-card [role=tab]") !== null');
    await js('[...document.querySelectorAll(".overview-top-card [role=tab]")].find(b => b.textContent.includes("Countries")).click()');
    await until('location.hash.includes("scope=global") && location.hash.includes("w=1h") && location.hash.includes("top=countries") && location.hash.includes("chart=datapath")');
    assert.equal(await js("location.search"), "");

    await call("Page.reload");
    await ready();
    await until('document.querySelector("#global-tab")?.getAttribute("aria-selected") === "true" && document.querySelector("#global-traffic .recharts-surface") !== null');
    await until('document.querySelector(".overview-top-card [role=tab]") !== null');
    assert.equal(await js('document.querySelector("#status-window-1h")?.getAttribute("aria-pressed")'), "true");
    assert.equal(
      await js('[...document.querySelectorAll(\'#global-traffic [aria-label="Chart breakdown mode"] button\')].find(b => b.textContent.includes("Proxy / Direct"))?.getAttribute("aria-pressed")'),
      "true",
    );
    assert.equal(
      await js('[...document.querySelectorAll(".overview-top-card [role=tab]")].find(b => b.textContent.includes("Countries"))?.getAttribute("aria-selected")'),
      "true",
    );

    // Resetting Overview back to defaults strips query params cleanly back to #overview.
    await js('document.querySelector("#device-tab").click()');
    await js('document.querySelector("#status-window-1m").click()');
    await js('[...document.querySelectorAll(".overview-top-card [role=tab]")].find(b => b.textContent.includes("Domains")).click()');
    await until('location.hash === "#overview"');
  }, { init: `{
    const originalFetch = window.fetch;
    window.liveRequests = [];
    window.fetch = function(url, options) {
      if (options?.method === "POST" && options.body && String(url).includes("/api/moon/")) {
        liveRequests.push({ path: new URL(url, location.href).pathname, body: JSON.parse(options.body) });
      }
      return originalFetch.call(this, url, options);
    };
  }` });

  await test("Observe filters and Clear history remain isolated from Overview across scopes", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    await page("#observe/topology?v=block&cc=US&dom=blocked.example");
    await until('document.querySelector(".observe-filter-chips")?.textContent.includes("verdict:block") && document.querySelector(".observe-filter-chips")?.textContent.includes("country:US") && document.querySelector(".observe-filter-chips")?.textContent.includes("domain:blocked.example")');

    // Clear history inside Observe must not wipe Overview stats snapshots or leak filters.
    await js('document.querySelector("#observe-clear-flows")?.click()');

    const overviewReqStart = observeMock.requests.length;
    await js('document.querySelector(\'#page-navigation a[href="#overview"]\').click()');
    await until('location.hash === "#overview" && document.querySelector(".overview-top-card [data-breakdown-key]") !== null');
    await delay(150);

    const deviceOverviewStats = observeMock.requests.slice(overviewReqStart).filter(r => r.path === "/api/moon/stats");
    assert.ok(deviceOverviewStats.length >= 1, "Overview (This device) fetches /api/moon/stats");
    for (const req of deviceOverviewStats) {
      const filterObj = (req.body as { filter?: { verdicts?: string[]; countries?: string[]; domains?: string[] } }).filter ?? {};
      assert.equal(filterObj.verdicts, undefined, "Overview (This device) must not inherit Observe verdict filter");
      assert.equal(filterObj.countries, undefined, "Overview (This device) must not inherit Observe country filter");
      assert.equal(filterObj.domains, undefined, "Overview (This device) must not inherit Observe domain filter");
    }

    const globalReqStart = observeMock.requests.length;
    await js('document.querySelector("#global-tab").click()');
    await until('document.querySelector("#global-tab")?.getAttribute("aria-selected") === "true" && document.querySelector(".overview-top-card [data-breakdown-key]") !== null');
    await delay(150);

    const globalOverviewStats = observeMock.requests.slice(globalReqStart).filter(r => r.path === "/api/moon/stats");
    assert.ok(globalOverviewStats.length >= 1, "Overview (All devices) fetches /api/moon/stats");
    for (const req of globalOverviewStats) {
      const filterObj = (req.body as { filter?: { verdicts?: string[]; countries?: string[]; domains?: string[]; macs?: string[] } }).filter ?? {};
      assert.equal(filterObj.verdicts, undefined, "Overview (All devices) must not inherit Observe verdict filter");
      assert.equal(filterObj.countries, undefined, "Overview (All devices) must not inherit Observe country filter");
      assert.equal(filterObj.domains, undefined, "Overview (All devices) must not inherit Observe domain filter");
      assert.equal(filterObj.macs, undefined, "Overview (All devices) must not inherit device MAC filter");
    }

    // Returning to Observe preserves its own saved filter state cleanly.
    await js('document.querySelector(\'#page-navigation a[href^="#observe"]\').click()');
    await until('location.hash.startsWith("#observe/topology") && document.querySelector(".observe-filter-chips")?.textContent.includes("verdict:block")');
  });

  await test("Audit Groups C/D/E & Kumo overlays: L7/L4 export scope, copy readiness, inspect form concurrency, and command palette flows", async () => {
    await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    const origExchanges = [...observeMock.l7Exchanges];
    const origDetails = { ...observeMock.l7Details };
    const origBodies = { ...observeMock.l7Bodies };
    const origInspect = structuredClone(observeMock.inspect);
    const origCaps = { ...observeMock.capabilities };
    const origFlows = [...observeMock.flows];

    try {
      // Seed 2 devices hitting the same host + 2 HTTP/2 requests sharing flow_id "h2-shared".
      const waitForHost = async (pred: () => boolean, timeoutMs = 4000) => {
        const deadline = Date.now() + timeoutMs;
        while (!pred()) {
          if (Date.now() > deadline) throw new Error("Timed out waiting for mock server condition");
          await delay(30);
        }
      };
      const baseEx = origExchanges[0]!;
      const sharedHost = "shared-export.example";
      const exDevA1 = {
        ...baseEx,
        id: "ex-dev-a-1", flow_id: "h2-shared", protocol: "h2" as const, kind: "http" as const,
        started_at: "2026-11-26T10:00:01Z", duration_ms: 22, method: "POST", scheme: "https",
        host: sharedHost, path: "/v1/a/b", url: `https://${sharedHost}/v1/a%2Fb?page=2`, status: 200,
        has_request_body: true, has_response_body: true,
        client: { source_ip: "192.168.1.10", mac: "aa:bb:cc:dd:ee:01", hostname: "laptop-a" },
      };
      const exDevA2 = {
        ...baseEx,
        id: "ex-dev-a-2", flow_id: "h2-shared", protocol: "h2" as const, kind: "http" as const,
        started_at: "2026-11-26T10:00:02Z", duration_ms: 19, method: "PUT", scheme: "https",
        host: sharedHost, path: "/v1/beta", url: `https://${sharedHost}/v1/beta`, status: 200,
        has_request_body: true, has_response_body: true,
        client: { source_ip: "192.168.1.10", mac: "aa:bb:cc:dd:ee:01", hostname: "laptop-a" },
      };
      const exDevB1 = {
        ...baseEx,
        id: "ex-dev-b-1", flow_id: "h2-other", protocol: "h2" as const, kind: "http" as const,
        started_at: "2026-11-26T10:00:03Z", duration_ms: 30, method: "POST", scheme: "https",
        host: sharedHost, path: "/v1/other-device", url: `https://${sharedHost}/v1/other-device`, status: 200,
        has_request_body: true, has_response_body: true,
        client: { source_ip: "192.168.1.20", mac: "aa:bb:cc:dd:ee:02", hostname: "phone-b" },
      };
      observeMock.l7Exchanges = [exDevA1, exDevA2, exDevB1, ...origExchanges];
      for (const ex of [exDevA1, exDevA2, exDevB1]) {
        observeMock.l7Details[ex.id] = {
          schema: 1,
          exchange: ex,
          timings: { ttfb_ms: ex.duration_ms },
          request_headers: [
            { name: "Host", value: sharedHost },
            { name: "X-Trace-Id", value: `trace-${ex.id}` },
          ],
          response_headers: [{ name: "Content-Type", value: "application/json" }],
        };
        observeMock.l7Bodies[ex.id] = {
          schema: 1,
          id: ex.id,
          request: ex.has_request_body
            ? { encoding: "utf8", data: `{"req":"${ex.id}"}`, raw_bytes: 20, captured_bytes: 20 }
            : undefined,
          response: { encoding: "utf8", data: `{"resp":"${ex.id}"}`, raw_bytes: 21, captured_bytes: 21 },
        };
      }

      // #1: Log L7 export restricts to visible exchange_ids (device A only, excluding device B on same host).
      await page("#observe/topology?mac=aa:bb:cc:dd:ee:01");
      await until('document.querySelector("#flows-mode-l7") !== null || document.querySelector("#flows-mode-picker") !== null');
      await js(`(() => {
        window.__capturedBlobs = [];
        const origCreate = URL.createObjectURL.bind(URL);
        URL.createObjectURL = (blob) => { window.__capturedBlobs.push(blob); return origCreate(blob); };
      })()`);
      const hasInlineL7 = await js<boolean>('document.querySelector("#flows-mode-l7")?.checkVisibility() ?? false');
      if (hasInlineL7) await js('document.querySelector("#flows-mode-l7").click()');
      else await choose("#flows-mode-picker", "L7", { ignoreCount: true });
      await until('document.querySelector(\'[data-l7-id="ex-dev-a-1"]\') !== null && document.querySelector(\'[data-l7-id="ex-dev-b-1"]\') === null');

      const l7ReqStart = observeMock.requests.length;
      await js('document.querySelector("#flows-export-trigger").click()');
      await until('[...document.querySelectorAll("[role=menuitem]")].some(el => el.textContent?.includes("Export HAR 1.2"))');
      await js('[...document.querySelectorAll("[role=menuitem]")].find(el => el.textContent?.includes("Export HAR 1.2")).click()');
      await until('window.__capturedBlobs.length >= 1');

      const logExportReq = observeMock.requests.slice(l7ReqStart).find(r => r.path === "/api/moon/l7/export");
      assert.ok(logExportReq, "Log L7 export sent POST /api/moon/l7/export");
      const logIds = (logExportReq.body as { exchange_ids?: string[] }).exchange_ids ?? [];
      assert.deepEqual([...logIds].sort(), ["ex-dev-a-1", "ex-dev-a-2"], "Log L7 export sends only device A visible exchange IDs");
      assert.equal((logExportReq.body as { filter?: unknown }).filter, undefined, "export keeps the visible selection fixed");
      const logHar = JSON.parse(await js<string>('window.__capturedBlobs.at(-1).text()')) as {
        log: { entries: { _id: string; request: { postData?: { text: string } }; response: { content: { text: string } } }[] };
      };
      assert.deepEqual(logHar.log.entries.map(e => e._id).sort(), ["ex-dev-a-1", "ex-dev-a-2"]);
      assert.ok(logHar.log.entries.every(e => !e.request.postData && !e.response.content.text),
        "L7 exports default to metadata even with retained bodies");

      // #1 + #2 + #26: Open Inspector on ex-dev-a-1 while holding /body -> Copy disabled until loaded, HAR exports ONLY ex-dev-a-1.
      const bodyGate = Promise.withResolvers<void>();
      const bodyStarted = Promise.withResolvers<void>();
      observeMock.l7Bodies[exDevA1.id]!.request = { encoding: "base64", data: "/w==", captured_bytes: 1, raw_bytes: 1 };
      observeMock.holdL7Body = { id: "ex-dev-a-1", started: () => bodyStarted.resolve(), release: bodyGate.promise };
      await js(`(() => {
        window.__copiedTexts = [];
        Object.defineProperty(navigator, "clipboard", {
          configurable: true,
          value: { writeText: async (t) => { window.__copiedTexts.push(t); } },
        });
      })()`);
      await js('document.querySelector(\'[data-l7-id="ex-dev-a-1"]\').click()');
      await Promise.race([bodyStarted.promise, delay(3000).then(() => { throw new Error("L7 body request did not start"); })]);
      await until('document.querySelector("#inspector-copy-curl") !== null');
      assert.equal(await js('document.querySelector("#inspector-copy-curl").disabled'), true, "Copy cURL disabled while body is loading");
      assert.equal(await js('document.querySelector("#inspector-copy-raw").disabled'), true, "Copy Raw HTTP disabled while body is loading");
      await js('document.querySelector("#inspector-copy-curl").click()');
      assert.equal(await js('window.__copiedTexts.length'), 0, "clicking disabled copy never writes clipboard");
      assert.ok(!(await js<string>('document.querySelector("#inspector-copy-curl").textContent')).includes("Copied"), "never flashes Copied while loading");

      bodyGate.resolve();
      await until('document.querySelector("#inspector-copy-curl")?.disabled === false');
      await js('document.querySelector("#inspector-copy-curl").click()');
      await until('window.__copiedTexts.length === 1');
      const copiedCurl = await js<string>('window.__copiedTexts[0]');
      assert.ok(copiedCurl.includes("-X \\\n  'POST'"), "copied cURL quotes method");
      assert.ok(copiedCurl.includes("X-Trace-Id: trace-ex-dev-a-1"), "copied cURL includes loaded headers");
      assert.ok(copiedCurl.includes("'/w==' | base64 -d | curl"), "copied cURL carries the captured binary body");
      assert.ok(copiedCurl.endsWith("-- \\\n  'https://shared-export.example/v1/a%2Fb?page=2'"), "copied cURL preserves the escaped URL");
      assert.equal(await js('document.querySelector("#inspector-copy-raw").textContent.trim()'), "Download Raw HTTP");
      await js('document.querySelector("#inspector-copy-raw").click()');
      await until('window.__capturedBlobs.length === 2');
      const raw = Buffer.from(await js<number[]>('window.__capturedBlobs[1].arrayBuffer().then(buf => Array.from(new Uint8Array(buf)))'));
      assert.match(raw.toString("latin1"), /^POST \/v1\/a%2Fb\?page=2 HTTP\/1\.1\r\n/);
      assert.ok(raw.subarray(0, -1).toString().endsWith("Content-Length: 1\r\n\r\n"));
      assert.equal(raw.at(-1), 255);
      assert.equal(await js("window.__copiedTexts.length"), 1);

      const inspExportStart = observeMock.requests.length;
      await js('document.querySelector("#inspector-export-har").parentElement.querySelector("input[type=checkbox]").click()');
      await js('document.querySelector("#inspector-export-har").click()');
      await until('window.__capturedBlobs.length === 3');
      const inspExportReq = observeMock.requests.slice(inspExportStart).find(r => r.path === "/api/moon/l7/export");
      assert.deepEqual((inspExportReq?.body as { exchange_ids?: string[] }).exchange_ids, ["ex-dev-a-1"], "Inspector HAR export restricts strictly to selected exchange ID");
      const inspHar = JSON.parse(await js<string>('window.__capturedBlobs.at(-1).text()')) as { log: { entries: { _id: string }[] } };
      assert.deepEqual(inspHar.log.entries.map(e => e._id), ["ex-dev-a-1"]);
      assert.equal((inspExportReq!.body as { include_bodies: boolean }).include_bodies, true);
      assert.equal(await js('document.querySelector("#inspector-export-har").parentElement.querySelector("input[type=checkbox]").checked'), false,
        "including bodies requires a fresh choice for the next export");
      const retainedExchanges = observeMock.l7Exchanges;
      observeMock.l7Exchanges = retainedExchanges.filter(ex => ex.id !== "ex-dev-a-1");
      await js('document.querySelector("#inspector-export-har").click()');
      await until('document.querySelector("#observe-inspector-pane")?.textContent.includes("HAR export failed") && document.querySelector("#observe-inspector-pane")?.textContent.includes("is no longer retained")');
      await js('document.querySelector(\'[aria-label="Close inspector"]\')?.click()');
      await until('document.querySelector(".topology-split")?.dataset.workspaceStage === "topology"');
      await js('document.querySelector("#flows-export-trigger").click()');
      await until('[...document.querySelectorAll("[role=menuitem]")].some(el => el.textContent?.includes("Export JSONL"))');
      await js('[...document.querySelectorAll("[role=menuitem]")].find(el => el.textContent?.includes("Export JSONL")).click()');
      await until('[...document.querySelectorAll(".observe-flows-panel [role=alert]")].some(el => el.checkVisibility() && el.textContent.includes("is no longer retained"))');
      assert.equal(await js("window.__capturedBlobs.length"), 3, "a missing exchange yields an error and no download in either view");
      observeMock.l7Exchanges = retainedExchanges;

      await js('document.querySelector("#flows-export-trigger").click()');
      await until('document.querySelector("[role=menuitemcheckbox]")?.getAttribute("aria-checked") === "false"');
      await js('document.querySelector("[role=menuitemcheckbox]").click()');
      await until('document.querySelector("[role=menuitemcheckbox]")?.getAttribute("aria-checked") === "true"');
      await js('[...document.querySelectorAll("[role=menuitem]")].find(el => el.textContent?.includes("Export JSONL")).click()');
      await until('window.__capturedBlobs.length === 4');
      const withBodies = await js<string>('window.__capturedBlobs.at(-1).text()');
      assert.equal(JSON.parse(withBodies.trim().split("\n").find(line => line.includes("ex-dev-a-1"))!).body.request.data, "/w==");

      const requestBody = observeMock.l7Bodies[exDevA1.id]!;
      observeMock.l7Bodies[exDevA2.id]!.request = { ...requestBody.request!, truncated: true };
      delete observeMock.l7Bodies[exDevA1.id];
      for (const [id, message] of [[exDevA2.id, "was truncated"], [exDevA1.id, "L7 body not found"]]) {
        await js(`document.querySelector('[data-l7-id="${id}"]').click()`);
        await until(`document.querySelector("#observe-inspector-pane")?.textContent.includes(${JSON.stringify(message)})`);
        assert.equal(await js('document.querySelector("#inspector-copy-curl").disabled && document.querySelector("#inspector-copy-raw").disabled'), true,
          "a truncated or missing request body cannot be replayed");
        await js(`document.querySelector('[aria-label="Close inspector"]')?.click()`);
        await until('document.querySelector(".topology-split")?.dataset.workspaceStage === "topology"');
      }
      observeMock.l7Bodies[exDevA1.id] = requestBody;

      // #12 (Web): Admin A pauses capture concurrently while Admin B saves open L7 form -> capture stays paused.
      observeMock.inspect = {
        ...origInspect,
        mitm_enabled: true,
        active: true,
        config: { ...origInspect.config, enabled: true, hosts: ["initial.example"] },
      };
      observeMock.capabilities = { ...origCaps, inspect_enabled: true };
      await js('document.querySelector("#capture-settings-trigger").click()');
      await until('document.querySelector("#inspect-hosts-input") !== null && document.querySelector("#inspect-save-button")?.disabled === false');
      // Concurrent Admin A pauses capture on server while Admin B's form is open.
      observeMock.inspect = {
        ...observeMock.inspect,
        active: false,
        config: { ...observeMock.inspect.config, enabled: false },
      };
      observeMock.capabilities = { ...observeMock.capabilities, inspect_enabled: false };
      const inspectPutStart = observeMock.requests.length;
      await js(`(() => {
        const input = document.querySelector("#inspect-hosts-input");
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
        setter.call(input, "updated.example");
        input.dispatchEvent(new Event("input", { bubbles: true }));
      })()`);
      await until('document.querySelector("#inspect-hosts-input")?.value === "updated.example"');
      await js('document.querySelector("#inspect-save-button").click()');
      await waitForHost(() => observeMock.requests.slice(inspectPutStart).some(r => r.method === "PUT" && r.path === "/api/moon/inspect"));
      const inspectPut = observeMock.requests.slice(inspectPutStart).find(r => r.method === "PUT" && r.path === "/api/moon/inspect")!;
      assert.equal("enabled" in (inspectPut.body as Record<string, unknown>), false, "saving L7 form omits enabled field");
      assert.equal(observeMock.inspect.active, false, "concurrent pause by Admin A stays paused after Admin B saves");
      await js('document.querySelector("#capture-settings-trigger").click()');

      // #13: L4 CSV/JSONL export uses current visible or selected rows (Block, Kernel, and browser-retained closed flows when flow_history_size=0).
      await page("#observe/topology");
      await until('document.querySelector("[data-flow-id]") !== null');
      await js(`(() => {
        window.__l4Blobs = [];
        const origCreate = URL.createObjectURL.bind(URL);
        URL.createObjectURL = (blob) => { window.__l4Blobs.push(blob); return origCreate(blob); };
      })()`);
      // Inject a zero-retention closed blocked flow over SSE so it lives only in browser history.
      const closedBlocked = {
        ...origFlows[0]!,
        id: "zero-ret-blocked-1",
        flow_id: "99001",
        state: "closed" as const,
        verdict: "block" as const,
        datapath: "userspace" as const,
        domain: "ads-zero-ret.example",
        started_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      const direct = { ...closedBlocked, id: "selection-direct", flow_id: "99002", verdict: "direct" };
      for (const stream of observeMock.activeStreams) {
        stream.write(`event: flow_close\ndata: ${JSON.stringify({ type: "flow_close", seq: 9901, timestamp: closedBlocked.updated_at, flow: closedBlocked })}\n\n`);
        stream.write(`event: flow_close\ndata: ${JSON.stringify({ type: "flow_close", seq: 9902, timestamp: direct.updated_at, flow: direct })}\n\n`);
      }
      await until('document.querySelector(\'[data-flow-id="zero-ret-blocked-1"]\') !== null');
      await js('document.querySelector("#topology-split-stack")?.click()');
      await until('document.querySelector("#flows-export-trigger") !== null');
      await until('document.querySelector(\'[data-flow-id="selection-direct"] input[type=checkbox]\') !== null');
      await js('document.querySelector(\'[data-flow-id="selection-direct"] input[type=checkbox]\').click()');
      await until('document.querySelector("[data-flow-selection-bar]")?.textContent.includes("1 selected")');
      const hasInlineBlock = await js<boolean>('document.querySelector("#flows-mode-block")?.checkVisibility() ?? false');
      if (hasInlineBlock) await js('document.querySelector("#flows-mode-block").click()');
      else await choose("#flows-mode-picker", "Blocked", { ignoreCount: true });
      await until('document.querySelector(\'[data-flow-id="zero-ret-blocked-1"]\') !== null');
      await until('document.querySelector("#flows-export-trigger")?.disabled === true');
      await js('document.querySelector(\'[data-flow-id="zero-ret-blocked-1"] input[type=checkbox]\').click()');
      await until('document.querySelector("#flows-export-trigger")?.disabled === false');
      await js('document.querySelector("#flows-export-trigger").click()');
      await until('[...document.querySelectorAll("[role=menuitem]")].some(el => el.textContent.includes("Selected (1) CSV"))');
      await js('[...document.querySelectorAll("[role=menuitem]")].find(el => el.textContent.includes("Selected (1) JSONL")).click()');
      await until('window.__l4Blobs.length === 1');
      assert.equal(JSON.parse(await js<string>('window.__l4Blobs[0].text()')).id, closedBlocked.id);
      await js('document.querySelector("#flows-clear-selected").click()');
      const flowExportReqsBefore = observeMock.requests.filter(r => r.path === "/api/moon/flows/export").length;
      await js('document.querySelector("#flows-export-trigger").click()');
      await until('[...document.querySelectorAll("[role=menuitem]")].some(el => el.textContent?.includes("Export JSONL"))');
      await js('[...document.querySelectorAll("[role=menuitem]")].find(el => el.textContent?.includes("Export JSONL")).click()');
      await until('window.__l4Blobs.length === 2');
      assert.equal(observeMock.requests.filter(r => r.path === "/api/moon/flows/export").length, flowExportReqsBefore, "L4 log export uses visible client rows rather than server-only export");
      const exportedBlocked = (await js<string>('window.__l4Blobs.at(-1).text()')).trim().split("\n").map(line => JSON.parse(line) as { id: string; verdict: string });
      assert.ok(exportedBlocked.some(f => f.id === "zero-ret-blocked-1"), "L4 Block export retains zero-retention browser closed flow");
      assert.ok(exportedBlocked.every(f => f.verdict === "block"), "L4 Block export contains only blocked rows");

      // #21 + Kumo CommandPalette & Dialog: Opening Capture from Traffic & Map switches to Live and mounts Capture popover.
      await page("#observe/topology");
      await until('document.querySelector(".flow-divider-grip") !== null');
      await js('window.dispatchEvent(new CustomEvent("dae-open-command-palette"))');
      await until('document.querySelector("#command-palette-input") !== null');
      // Verify #popup-layer stacks Kumo CommandPalette cleanly above Observe's split-pane resize divider (#98).
      assert.equal(
        await js<boolean>(`(() => {
          const grip = document.querySelector(".flow-divider-grip");
          const palette = document.querySelector("#command-palette-input")?.closest("[role=dialog]");
          if (!grip || !palette) return false;
          const gr = grip.getBoundingClientRect();
          const pr = palette.getBoundingClientRect();
          const x = Math.max(pr.left + 4, Math.min(pr.right - 4, gr.left + gr.width / 2));
          const y = Math.max(pr.top + 4, Math.min(pr.bottom - 4, gr.top + gr.height / 2));
          const hit = document.elementFromPoint(x, y);
          return Boolean(hit && palette.contains(hit) && !hit.closest('[role="separator"]'));
        })()`),
        true,
        "CommandPalette paints cleanly above Observe split-pane resize divider",
      );
      await js('window.dispatchEvent(new CustomEvent("dae-open-command-palette"))');
      await until('document.querySelector("#command-palette-input") === null');

      // Verify consecutive topology-matched hoisted rows have uniform highlight surface (no zebra-stripe barcode, #108).
      const hasInlineAll = await js<boolean>('document.querySelector("#flows-mode-all")?.checkVisibility() ?? false');
      if (hasInlineAll) await js('document.querySelector("#flows-mode-all").click()');
      else await choose("#flows-mode-picker", "All flows", { ignoreCount: true });
      const sourceButton = 'document.querySelector(\'.topology-canvas-wrap [data-node-id="src:dev:02:00:00:00:00:10"] > button[aria-pressed]\')';
      await until(`${sourceButton}?.checkVisibility({ visibilityProperty: true })`);
      await js(`${sourceButton}.focus({ preventScroll: true })`);
      await key(" ", 32);
      await until(`${sourceButton}.ariaPressed === "true"`);
      await until('document.querySelectorAll(\'.observe-flows-scroll tbody tr[data-flow-highlighted="true"]\').length >= 2');
      const highlightBgs = await js<string[]>(
        '[...document.querySelectorAll(\'.observe-flows-scroll tbody tr[data-flow-highlighted="true"]\')].slice(0, 4).map(r => getComputedStyle(r).backgroundColor)',
      );
      assert.ok(highlightBgs.length >= 2, "at least 2 consecutive highlighted flow rows rendered");
      assert.equal(new Set(highlightBgs).size, 1, `consecutive highlighted flow rows must share uniform background (got ${JSON.stringify(highlightBgs)})`);

      await page("#observe/traffic");
      await until('location.hash.startsWith("#observe/traffic") && document.querySelector("#traffic-map-title") !== null');
      await js('window.dispatchEvent(new CustomEvent("dae-open-command-palette"))');
      await until('document.querySelector("#command-palette-input") !== null');
      await js('document.querySelector("#cmd-opt-live-capture").click()');
      await until('location.hash.startsWith("#observe/topology") && document.querySelector(".observe-capture-popover") !== null');
      await js('document.querySelector("#capture-settings-trigger").click()');

      // Kumo Dialog for ShortcutsModal opens & closes cleanly under CSP.
      await js('window.dispatchEvent(new CustomEvent("dae-open-shortcuts"))');
      await until('document.querySelector("#shortcuts-help-dialog") !== null');
      await js('document.querySelector(\'[aria-label="Close keyboard shortcuts"]\').click()');
      await until('document.querySelector("#shortcuts-help-dialog") === null');

      // #20 + #16: On Overview first open (fresh tab before Observe mounts):
      // 1) Wait for exact persisted key `dae.observe.v1/flow/<id>`, clear history, and verify that exact key disappears.
      // 2) Trigger `Pause Live Stream` from Command Palette before Observe mounts and verify Live opens already paused.
      await withTab(async tab => {
        await until('document.querySelector("#overview-page")?.checkVisibility()', tab.js);
        await waitForHost(() => observeMock.activeStreams.size >= 1);
        // Push a flow into the Overview metadata SSE stream so tab history is populated before Observe mounts.
        const tabFlow = {
          ...origFlows[0]!,
          id: "overview-first-open-flow",
          flow_id: "99099",
          state: "closed" as const,
          domain: "clear-me-on-overview.example",
          started_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        };
        for (const stream of observeMock.activeStreams) {
          stream.write(`event: flow_close\ndata: ${JSON.stringify({ type: "flow_close", seq: 9909, timestamp: tabFlow.updated_at, flow: tabFlow })}\n\n`);
        }
        const persistKey = "dae.observe.v1/flow/overview-first-open-flow";
        await until(`sessionStorage.getItem(${JSON.stringify(persistKey)}) !== null`, tab.js);
        await tab.js('window.dispatchEvent(new CustomEvent("dae-open-command-palette"))');
        await until('document.querySelector("#cmd-opt-live-clear") !== null', tab.js);
        await tab.js('document.querySelector("#cmd-opt-live-clear").click()');
        await until('document.querySelector("#message")?.textContent?.includes("Cleared local traffic history")', tab.js);
        await until(`sessionStorage.getItem(${JSON.stringify(persistKey)}) === null`, tab.js);

        // #16: Pause Live Stream from Overview before Observe mounts -> Observe opens already paused.
        await tab.js('window.dispatchEvent(new CustomEvent("dae-open-command-palette"))');
        await until('document.querySelector("#cmd-opt-live-pause") !== null', tab.js);
        await tab.js('document.querySelector("#cmd-opt-live-pause").click()');
        await until('location.hash.startsWith("#observe/topology") && document.querySelector("#observe-pause-toggle") !== null', tab.js);
        await until('document.querySelector("#observe-pause-toggle")?.textContent?.includes("Resume")', tab.js);
      });
      await call("Page.bringToFront");
    } finally {
      observeMock.holdL7Body = null;
      observeMock.l7Exchanges = origExchanges;
      observeMock.l7Details = origDetails;
      observeMock.l7Bodies = origBodies;
      observeMock.inspect = origInspect;
      observeMock.capabilities = origCaps;
      observeMock.flows = origFlows;
    }
  });

  if (isWorker) {
    let takeReviewShot = false;
    await new Promise<void>((resolve, reject) => {
      const onMessage = (msg: ParentToWorker) => {
        if (msg.type === "done") {
          takeReviewShot = msg.takeReviewShot;
          process.off("message", onMessage);
          resolve();
          return;
        }
        if (msg.type === "run") {
          const entry = registeredTests[msg.index];
          if (!entry) {
            process.send?.({
              type: "result",
              index: msg.index,
              name: `#${msg.index}`,
              ok: false,
              durationMs: 0,
              errorOutput: `FAIL missing test index ${msg.index}\n`,
            } satisfies WorkerToParent);
            return;
          }
          entry.run().then(
            res => {
              process.send?.({
                type: "result",
                index: msg.index,
                name: entry.name,
                ok: res.ok,
                durationMs: res.durationMs,
                errorOutput: res.errorOutput,
              } satisfies WorkerToParent);
            },
            err => {
              failures++;
              process.send?.({
                type: "result",
                index: msg.index,
                name: entry.name,
                ok: false,
                durationMs: 0,
                errorOutput: `FAIL ${entry.name}: ${err instanceof Error ? err.stack : String(err)}\n`,
              } satisfies WorkerToParent);
            },
          );
        }
      };
      process.on("message", onMessage);
      process.once("disconnect", () => {
        process.off("message", onMessage);
        resolve();
      });
      if (!process.send) return reject(new Error("Worker IPC channel unavailable"));
      process.send({ type: "ready", names: registeredTests.map(entry => entry.name) } satisfies WorkerToParent);
    });
    if (takeReviewShot && process.env.SCREENSHOT_DIR) {
      const image = await call("Page.captureScreenshot", { captureBeyondViewport: true });
      await writeFile(join(process.env.SCREENSHOT_DIR, "dae-web-review.png"), Buffer.from(image.data, "base64"));
    }
  } else {
    assert.ok(registeredTests.length > 0, `No browser tests matched TEST_FILTER=${JSON.stringify(filter)}`);
    for (const entry of registeredTests) {
      const res = await entry.run();
      if (res.ok) console.log(`PASS ${entry.name}`);
      else if (res.errorOutput) process.stderr.write(res.errorOutput);
    }
    if (process.env.SCREENSHOT_DIR) {
      const image = await call("Page.captureScreenshot", { captureBeyondViewport: true });
      await writeFile(join(process.env.SCREENSHOT_DIR, "dae-web-review.png"), Buffer.from(image.data, "base64"));
    }
  }
} finally {
  process.off("SIGINT", onWorkerSignal);
  process.off("SIGTERM", onWorkerSignal);
  socket?.close();
  chromium.kill();
  await stopped;
  for (const stream of observeMock.activeStreams) stream.end();
  for (const socket of sockets) socket.destroy();
  httpServer.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
  for (const server of Object.values(tlsServers)) {
    server.closeAllConnections();
  }
  if (proxy) await new Promise(resolve => proxy.close(resolve));
  await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  if (isWorker && process.connected) process.disconnect?.();
}
if (failures && !isWorker) process.exitCode = 1;
