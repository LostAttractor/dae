import { activeHistoryScope, savedHistoryScope, setObserveIdentity } from "./observe/history-scope.ts";
import type { AuthMode, ObserveSection, Page, DeviceState, DeviceStatus, DeviceContext, SelectorsResponse, SelectorState, SessionContext, CertificateMetadata, GlobalStatus, FlowFilter, TimeWindowValue } from "./types.ts";
import { apiOrigin, request as apiRequest, errorMessage, errorStatus, HTTPError, type HTTPMethod, loginAvailable } from "./api.ts";
import { cycleColorMode } from "./color-mode.ts";
import type { ObserveViews } from "./observe/observe-app.tsx";
import { createCommandHost } from "./command-host.tsx";
import { byId } from "./dom.ts";
import { mountShell, setHeaderMeta } from "./shell.tsx";
import { bindGlobalShortcuts } from "./shortcuts.ts";
import { createNotifications } from "./notifications.tsx";
import { createMITM } from "./mitm.tsx";
import { createSelectors } from "./selectors.tsx";
import { createStatus } from "./status.tsx";
import { certificateAccessChanged, certificateDevice, certificateIdentity, testCertificate } from "./certificate.ts";
import { createDiagnostics } from "./diagnostics.tsx";
import { createClientSets } from "./clients.tsx";
import { createNavigation } from "./navigation.tsx";
import { createUpdatedLabel } from "./updated.tsx";

const accessDenied = (error: unknown) => errorStatus(error) === 401 || errorStatus(error) === 403;
const accessLabels = {
  admin_key: { title: "Administrator", description: "Full management access" },
  user_key: { title: "User", description: "Signed in with a user key" },
  lan: { title: "LAN Access", description: "Verified LAN ingress · User access without a key" },
  unix: { title: "Local access", description: "Authorized by local socket permissions" },
};
let authMode: AuthMode | null | undefined;
let sessionRequestVersion = 0;
let latestSessionRead: Promise<boolean>;
let authorizedObserveScope: string | undefined;
// A newly opened window can inherit a copy of its opener's sessionStorage.
const initialNavigation = performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming | undefined;
let allowObserveRestore = !window.opener || initialNavigation?.type === "reload" || initialNavigation?.type === "back_forward";
const sessionChanges = typeof BroadcastChannel === "function" ? new BroadcastChannel("dae.observe.session") : null;
if (sessionChanges) sessionChanges.onmessage = event => {
  if (typeof event.data !== "string" || !event.data) return;
  if (event.data !== authorizedObserveScope && savedHistoryScope() !== JSON.stringify([apiOrigin(), "admin_key", event.data])) return;
  ++sessionRequestVersion;
  setAccess(null);
  void loadSession({ allowGuest: true, background: true });
};
let selectorRequestVersion = 0;
let polling = false;
let deviceRequestVersion = 0;
let globalRequestVersion = 0;
let certificateRequestVersion = 0;
let deviceStateKey = "";

mountShell(byId("app"));
const message = createNotifications(byId("notifications"), byId("notification-layer"));
byId<HTMLButtonElement>("test-certificate").disabled = true;
const diagnostics = createDiagnostics(byId("diagnostic-view"));
const status = createStatus(byId("status-view"), { onOpenObserve: openObserve });
const mitm = createMITM(byId("mitm"), { run, request, update: renderDevice, retest: () => byId<HTMLButtonElement>("test-certificate").click() });
const updatedLabel = createUpdatedLabel(byId("updated"));
const selectors = createSelectors(byId("selectors"), { run, request: adminRequest, refresh: loadSelectors });

async function request<T = unknown>(path: string, method?: HTTPMethod, body?: unknown, headers?: Record<string, string>): Promise<T> {
  const value = await apiRequest<T>(path, method, body, headers);
  if (method === "PUT" || method === "DELETE") diagnostics.invalidate();
  return value;
}
type ObserveController = ReturnType<typeof import("./observe/index.tsx").createObserve>;
let observeController: ObserveController | null = null;
let observeLoading: { traffic: boolean } | null = null;
let observeViews: ObserveViews = {};
let pendingObservePaused: boolean | null = null;
let currentAdmin = false;
let moonAvailable = false;
let currentGeneration = 0;
let latestSelectors: SelectorState[] = [];
let commandHost: ReturnType<typeof createCommandHost> | null = null;

let activePage: Page = "overview", observeSection: ObserveSection = "topology";
let metadataScope: ReturnType<typeof activeHistoryScope>;
let metadataStream: { stop(): void } | undefined;
function syncPanelMetadata() {
  const scope = moonAvailable && (activePage === "overview" || activePage === "observe") ? activeHistoryScope() : undefined;
  if (scope === metadataScope) return;
  metadataStream?.stop();
  metadataStream = undefined;
  metadataScope = scope;
  if (scope) void import("./observe/panel-metadata.ts").then(({ startPanelMetadata }) => {
    if (scope === metadataScope && !metadataStream) metadataStream = startPanelMetadata();
  }).catch(() => {
    if (scope === metadataScope) metadataScope = undefined;
  });
}
async function openObserve(section: ObserveSection, filterPatch?: Partial<FlowFilter>, window?: TimeWindowValue) {
  if (!moonAvailable) return;
  if (observeController) {
    observeController.applyDrilldown(section, filterPatch, window);
    navigation.show(`observe/${section}`, true, observeController.getHashParams(section));
  } else {
    const scope = activeHistoryScope(), hash = location.hash;
    const { encodeObserveParams } = await import("./url-state.ts");
    if (scope !== activeHistoryScope() || hash !== location.hash) return;
    navigation.show(`observe/${section}`, true, encodeObserveParams({ window, filter: filterPatch ?? {} }, section));
  }
}
function ensureObserveMounted() {
  if (!moonAvailable) return;
  const traffic = observeSection === "traffic";
  const loadedView = traffic ? observeViews.TrafficMapView : observeViews.TopologyView;
  if (observeController && loadedView) {
    observeLoading = null;
    return;
  }
  if (observeLoading?.traffic === traffic) return;
  const loading = observeLoading = { traffic };
  const status = byId("observe-loading");
  status.removeAttribute("data-failed");
  const failed = () => {
    if (observeLoading === loading) status.setAttribute("data-failed", "");
  };
  if (!observeController) {
    void import("./observe/index.tsx").then(({ createObserve }) => {
      if (observeLoading !== loading) return;
      observeController = createObserve(byId("observe-view"), {
        views: observeViews,
        generation: currentGeneration,
        navigation: byId("observe-navigation"),
        onNavigate: (route, params) => navigation.show(route, false, params),
        onOpenExplain: observed => {
          navigation.show("explain");
          if (observed) diagnostics.openObserved(observed);
        },
      });
      observeController.setSection(observeSection);
      if (pendingObservePaused !== null) {
        observeController.getStore().setPaused(pendingObservePaused);
        pendingObservePaused = null;
      }
      observeController.setActive(true);
      commandHost?.update();
    }).catch(failed);
  }
  if (loadedView) return;
  const view = traffic
    ? import("./observe/traffic-map-view.tsx").then(({ default: TrafficMapView }) => ({ TrafficMapView }))
    : import("./observe/topology-view.tsx").then(({ default: TopologyView }) => ({ TopologyView }));
  void view.then(loaded => {
    if (observeLoading !== loading) return;
    observeViews = { ...observeViews, ...loaded };
    observeController?.setViews(observeViews);
  }).catch(failed);
}
function updateVisibility() {
  syncPanelMetadata();
  if (activePage === "overview") clientSets.mount();
  if (activePage === "explain") diagnostics.mount();
  status.setView(activePage);
  selectors.setView(activePage);
  if (activePage === "observe") {
    ensureObserveMounted();
  } else {
    observeLoading = null;
  }
  observeController?.setSection(observeSection);
  observeController?.setActive(activePage === "observe");
  commandHost?.update();
}
const clientSets = createClientSets(byId("sets"), { run, request, update: renderDevice, onCompare: (set) => {
  navigation.show("explain");
  diagnostics.compare(set);
} });
const navigation = createNavigation((page, nextObserve, params, fromHistory) => {
  activePage = page;
  if (nextObserve) observeSection = nextObserve;
  if (params) {
    if (fromHistory && page === "overview") status.syncFromHash(params);
    if (page === "observe" && nextObserve) observeController?.syncFromHash(params, nextObserve);
  }
  updateVisibility();
}, section => observeController?.getHashParams(section));
function updated() {
  updatedLabel.refresh();
}

// User actions supersede any pending poll, including its errors. Disabling the
// fieldset also preserves each control's individual disabled state.
async function run(action: () => Promise<unknown>, success = "", pending = "Saving changes…") {
  const controls = byId<HTMLFieldSetElement>("controls");
  if (controls.disabled) return false;
  const focused = document.activeElement;
  controls.disabled = true;
  controls.setAttribute("aria-busy", "true");
  sessionRequestVersion++;
  selectorRequestVersion++;
  deviceRequestVersion++;
  globalRequestVersion++;
  certificateRequestVersion++;
  message(pending, "pending");
  try {
    await action();
    message(success);
    return true;
  } catch (error) {
    message(errorMessage(error), "error");
    return false;
  } finally {
    controls.disabled = false;
    controls.setAttribute("aria-busy", "false");
    if (document.activeElement === document.body && focused instanceof HTMLElement && focused.isConnected && !focused.matches(":disabled") && focused.checkVisibility()) {
      focused.focus({ preventScroll: true });
    }
  }
}

function setAccess(session: SessionContext | null, error?: unknown, confirming = false) {
  const mode = session?.auth_mode ?? null;
  const authorized = mode !== null;
  const admin = session?.admin_enabled === true;
  moonAvailable = admin && session.features.moon;
  const cacheScope = session?.observe_cache_scope;
  if (!confirming) authorizedObserveScope = moonAvailable ? cacheScope : undefined;
  const identity = moonAvailable ? JSON.stringify([apiOrigin(), mode, cacheScope ?? null]) : null;
  const scopeChanged = setObserveIdentity(identity, Boolean(cacheScope), allowObserveRestore, confirming);
  allowObserveRestore = true;
  syncPanelMetadata();
  const signedIn = mode === "user_key" || mode === "admin_key";
  const { title, description } = authorized ? accessLabels[mode] : { title: "Guest", description: loginAvailable ? "Log in with your API key to manage the network." : "HTTPS is required to log in. HTTP supports anonymous setup only." };
  const denied = errorStatus(error) === 403;
  const invalidSession = error instanceof HTTPError && error.invalidSession;
  byId("controls").toggleAttribute("data-login-required", errorStatus(error) === 401);
  byId("controls").toggleAttribute("data-lan", mode === "lan");
  if (authMode !== mode || currentAdmin !== admin) {
    certificateAccessChanged();
    selectorRequestVersion++;
    globalRequestVersion++;
    if (authMode && authorized) {
      selectors.clear();
      status.clearGlobal("Loading traffic…");
    }
  }
  authMode = mode;
  currentAdmin = admin;
  if ((!moonAvailable || scopeChanged) && observeController) {
    observeController.destroy();
    observeController = null;
  }
  if (!moonAvailable || scopeChanged) {
    observeLoading = null;
    pendingObservePaused = null;
  }
  status.setAccess(admin, moonAvailable, identity);
  clientSets.setAccess(admin);
  navigation.setAccess(admin, confirming ? undefined : moonAvailable);
  if (activePage === "observe") ensureObserveMounted();
  diagnostics.setAccess(admin);
  byId("login-form").hidden = !loginAvailable || signedIn || mode === "unix";
  if (authorized) status.allowGlobal();
  byId("access-title").textContent = title;
  byId("access-description").textContent = denied ? errorMessage(error) : invalidSession ? "Your saved session is no longer valid. Log in again or clear it." : description;
  byId("access-description").hidden = signedIn;
  const logout = byId("logout");
  logout.title = signedIn ? "Log out" : "Clear session";
  byId("logout-label").textContent = logout.title;
  logout.hidden = !signedIn && !(loginAvailable && invalidSession);
  byId("selectors-locked").hidden = authorized;
  byId("selectors").hidden = !authorized;
  byId("selector-count").hidden = !authorized;
  byId("access-required").textContent = denied ? "Access denied" : "Login required";
  byId("access-required").dataset.tone = denied ? "error" : "neutral";
  byId("login-hint").textContent = denied ? errorMessage(error) : loginAvailable ? "Enter your API key above to view outbound groups and switch nodes." : "Open this page over HTTPS to log in and view outbound groups.";
  if (!authorized) {
    globalRequestVersion++;
    latestSelectors = [];
    status.clearGlobal(denied ? "Access denied." : "Login required to view all devices.");
    byId("daemon-version").textContent = "";
    byId("daemon-version").hidden = true;
    byId("page-title").title = "";
    setHeaderMeta({ version: "" });
    selectors.clear();
    byId("selector-count").textContent = denied ? "Access denied" : "Login required";
  }
  commandHost?.update();
}

function setDeviceIdentity(ip: string, mac: string, reason = "") {
  byId("identity").textContent = ip || "Unavailable";
  byId("device-mac").textContent = mac || "Unavailable";
  byId("device-identity").title = reason;
  setHeaderMeta({ ip: ip || "Unavailable", mac: mac || "Unavailable", reason });
  byId("jump-device-settings").hidden = !mac || Boolean(reason);
}

function renderDevice(device: DeviceState) {
  certificateDevice(device);
  const key = JSON.stringify(device);
  if (key === deviceStateKey) return;
  deviceStateKey = key;
  diagnostics.setDevice(JSON.stringify([device.mac, device.source_ip, device.sets, device.mitm]));
  setDeviceIdentity(device.source_ip, device.mac);
  clientSets.show(device);
  mitm.show(device.mitm);
}

function clearDevice(reason: string) {
  deviceRequestVersion++;
  deviceStateKey = "";
  status.deviceError(reason, true);
  diagnostics.setDevice("");
  certificateDevice(null);
  setDeviceIdentity("", "", reason);
  clientSets.unavailable(reason);
  mitm.unavailable();
}

// Mutations run serially. Reads check their version before applying any state,
// so a stale 401 cannot clear access granted by a more recent request.
async function adminRequest<T = unknown>(path: string, method?: HTTPMethod, body?: unknown, headers?: Record<string, string>): Promise<T> {
  try {
    return await request<T>(path, method, body, headers);
  } catch (error) {
    if (accessDenied(error)) void loadSession({ allowGuest: true, background: true });
    throw error;
  }
}

function renderSelectors(data: SelectorsResponse) {
  latestSelectors = data.selectors;
  byId("selector-count").textContent = `${data.selectors.length} group${data.selectors.length === 1 ? "" : "s"}`;
  selectors.show(data.selectors, currentAdmin);
  commandHost?.update();
}

function loadSession({ allowGuest = false, background = false } = {}) {
  return latestSessionRead = readSession(++sessionRequestVersion, allowGuest, background);
}

async function readSession(version: number, allowGuest: boolean, background: boolean, confirm = true): Promise<boolean> {
  try {
    const session = await request<SessionContext>("/api/session");
    if (version !== sessionRequestVersion) return false;
    setAccess(session);
    return true;
  } catch (error) {
    if (version !== sessionRequestVersion) return false;
    if (accessDenied(error)) {
      if (confirm && error instanceof HTTPError && !error.invalidSession &&
          (currentAdmin && authorizedObserveScope || authMode === undefined && allowObserveRestore && savedHistoryScope())) {
        setAccess(null, error, true);
        return readSession(version, allowGuest, background, false);
      }
      setAccess(null, error);
      updatedLabel.message(errorStatus(error) === 401 ? "Login required" : "Access denied");
      if (background && !allowGuest) message(errorMessage(error), "error");
      if (allowGuest || background) return false;
    } else if (background) {
      updatedLabel.message("Live update failed · Retrying");
      if (byId("controls").hasAttribute("data-login-required")) byId("access-description").textContent = "Could not check access to the router. Retrying…";
      return false;
    }
    throw error;
  }
}

async function loadSelectors({ background = false } = {}) {
  const version = ++selectorRequestVersion;
  try {
    const data = await request<SelectorsResponse>("/api/selectors");
    if (version !== selectorRequestVersion) return;
    renderSelectors(data);
    updated();
  } catch (error) {
    if (version !== selectorRequestVersion) return;
    if (background) {
      updatedLabel.message("Live update failed · Retrying");
      return;
    } else {
      byId("selector-count").textContent = "Unavailable";
      byId("selector-count").hidden = true;
      selectors.error("Could not load selectors. Try refreshing.");
    }
    throw error;
  }
}

async function loadDevice({ background = false } = {}) {
  const version = ++deviceRequestVersion;
  try {
    const connection = await request<DeviceContext>("/api/device/context");
    if (version !== deviceRequestVersion) return;
    currentGeneration = connection.generation;
    diagnostics.setGeneration(connection.generation);
    clientSets.setGeneration(connection.generation);
    observeController?.setGeneration(connection.generation);
    if (!connection.device) {
      const reason = "This connection has no Ethernet MAC. Device traffic, client sets and HTTPS module preferences are unavailable.";
      status.deviceUnavailable(reason);
      const key = JSON.stringify(connection.context);
      if (deviceStateKey !== key) {
        deviceStateKey = key;
        diagnostics.setDevice(key);
        certificateDevice(null);
        const ip = connection.context.source_ip;
        setDeviceIdentity(ip || "", ip ? "Unavailable (IP-only connection)" : "", reason);
        clientSets.unavailable(reason, "warning");
        mitm.unavailable();
      }
      return;
    }
    const snapshot = await request<DeviceStatus>("/api/device/status");
    if (version !== deviceRequestVersion) return;
    renderDevice(snapshot.device);
    status.setDevice(snapshot);
  } catch (error) {
    if (version !== deviceRequestVersion) return;
    if (accessDenied(error) || !background) clearDevice(errorMessage(error));
    else status.deviceError(errorMessage(error), false);
    if (!accessDenied(error) && !background) throw error;
  }
}

async function loadCertificate({ background = false } = {}) {
  const version = ++certificateRequestVersion;
  try {
    const certificate = await request<CertificateMetadata>("/api/certificate");
    if (version !== certificateRequestVersion) return;
    certificateIdentity(certificate);
    byId("certificate-name").textContent = certificate.name;
    byId("certificate-fingerprint").textContent = certificate.fingerprint;
    byId("certificate-panel").hidden = false;
  } catch (error) {
    if (version !== certificateRequestVersion) return;
    if (accessDenied(error) || errorStatus(error) === 404) {
      certificateIdentity(null);
      byId("certificate-name").textContent = "";
      byId("certificate-fingerprint").textContent = "";
      byId("certificate-panel").hidden = true;
    } else if (!background) throw error;
  }
}

async function loadGlobalStatus({ background = false } = {}) {
  const version = ++globalRequestVersion;
  try {
    const snapshot = await request<GlobalStatus>("/api/status");
    if (version !== globalRequestVersion || authMode == null) return;
    if (snapshot.schema !== 19) throw new Error("Unsupported daemon status schema. Use matching Web and daemon versions.");
    status.setGlobal(snapshot);
    byId("daemon-version").textContent = `dae · ${snapshot.version}`;
    byId("daemon-version").hidden = !snapshot.version;
    byId("page-title").title = snapshot.version ? `dae · ${snapshot.version}` : "";
    setHeaderMeta({ version: snapshot.version || "" });
  } catch (error) {
    if (version !== globalRequestVersion) return;
    status.globalError();
    if (!background) throw error;
  }
}

async function loadManagement(options = {}) {
  let check = loadSession(options);
  // A stream denial can start a newer session check in the middle of Refresh.
  while (!await check) {
    if (check === latestSessionRead) return;
    check = latestSessionRead;
  }
  const results = await Promise.allSettled([loadSelectors(options), loadGlobalStatus(options)]);
  const error = results.find(result => result.status === "rejected");
  if (error) throw error.reason;
}

async function refresh() {
  const results = await Promise.allSettled([
    loadDevice(),
    loadManagement({ allowGuest: authMode == null }).then(() => clientSets.refresh()),
    loadCertificate(),
  ]);
  const errors = results.filter((result) => result.status === "rejected");
  if (errors.length) {
    updatedLabel.message("Refresh incomplete");
    throw new Error(errors.map((result) => errorMessage(result.reason)).join("\n"));
  }
  updated();
}

byId<HTMLFormElement>("login-form").onsubmit = async (event) => {
  event.preventDefault();
  if (!loginAvailable) return;
  const signedIn = await run(async () => {
    const key = byId<HTMLInputElement>("api-key").value;
    byId<HTMLInputElement>("api-key").value = "";
    certificateAccessChanged();
    await request("/api/session", "PUT", undefined, { Authorization: `Bearer ${key}` });
    await loadManagement();
    await Promise.all([loadDevice(), loadCertificate()]);
  }, "Access verified. Outbound groups and traffic for all devices are now available.", "Logging in…");
  byId(signedIn ? "refresh" : "api-key").focus();
};
byId("logout").onclick = async () => {
  const signedOut = await run(async () => {
    certificateAccessChanged();
    const previousScope = authorizedObserveScope;
    await request("/api/session", "DELETE");
    if (previousScope) sessionChanges?.postMessage(previousScope);
    ++sessionRequestVersion;
    setAccess(null);
    clearDevice("Login required to view this device.");
    certificateIdentity(null);
    byId("certificate-panel").hidden = true;
    await Promise.all([loadManagement({ allowGuest: true }), loadDevice(), loadCertificate()]);
  }, "Browser login session cleared.", "Logging out…");
  if (signedOut) byId(authMode === null ? "api-key" : "refresh").focus();
};
byId("refresh").addEventListener("click", () => run(refresh, "Network state refreshed.", "Refreshing network state…"));
byId("jump-device-settings").onclick = () => {
  const heading = byId("device-setting-title");
  heading.focus({ preventScroll: true });
  heading.scrollIntoView({ block: "start" });
};
byId<HTMLButtonElement>("test-certificate").onclick = async () => {
  let result: Awaited<ReturnType<typeof testCertificate>>;
  await run(async () => { result = await testCertificate(); }, "", "Testing this browser’s certificate and MITM connection…");
  if (result) message(result.text, result.tone);
};
setInterval(async () => {
  if (document.hidden || polling || byId<HTMLFieldSetElement>("controls").disabled) return;
  polling = true;
  try {
    await Promise.allSettled([
      loadDevice({ background: true }), loadCertificate({ background: true }),
      loadManagement({ background: true, allowGuest: authMode === null }),
    ]);
  } finally {
    polling = false;
  }
}, 2000);
// Reveal Overview atomically once initial session/selectors/status settle (or after a short cap on slow links)
// so header nav, Outbound Nodes, Device Settings, and Status paint together with minimal CLS.
const revealOverview = () => {
  delete byId("overview-page").dataset.booting;
};
const revealTimer = setTimeout(revealOverview, 320);
// Initial loading is already shown by the page's placeholders and busy state.
// A fast cached startup can finish before a transient toast's first paint.
void run(refresh, "", "").finally(() => {
  clearTimeout(revealTimer);
  revealOverview();
});

const flushObserveHistory = () => activeHistoryScope()?.history?.flush();
window.addEventListener("pagehide", flushObserveHistory);
document.addEventListener("visibilitychange", () => {
  if (document.hidden) flushObserveHistory();
});
window.addEventListener("dae-observe-access-denied", () => {
  if (moonAvailable) void loadSession({ allowGuest: true, background: true });
});
window.addEventListener("pageshow", event => {
  if (event.persisted) location.reload();
});

let cancelPendingCaptureOpen: (() => void) | null = null;
function openCaptureSettings() {
  cancelPendingCaptureOpen?.();
  cancelPendingCaptureOpen = null;
  const needsLiveSwitch = activePage !== "observe" || observeSection !== "topology";
  if (needsLiveSwitch) navigation.show("observe/topology");
  const dispatchOpen = () => {
    const ev = new CustomEvent("dae-open-capture", { detail: { handled: false } });
    window.dispatchEvent(ev);
    return Boolean(ev.detail.handled);
  };
  if (!needsLiveSwitch && dispatchOpen()) return;
  let finished = false;
  const cleanup = () => {
    if (finished) return;
    finished = true;
    window.removeEventListener("dae-capture-ready", onReady);
    clearTimeout(timer);
    if (cancelPendingCaptureOpen === cleanup) cancelPendingCaptureOpen = null;
  };
  const onReady = () => {
    if (activePage === "observe" && observeSection === "topology" && dispatchOpen()) cleanup();
  };
  cancelPendingCaptureOpen = cleanup;
  window.addEventListener("dae-capture-ready", onReady);
  const timer = setTimeout(cleanup, 10_000);
  requestAnimationFrame(() => {
    if (!finished && activePage === "observe" && observeSection === "topology" && dispatchOpen()) {
      cleanup();
    }
  });
}

function navigateFromShortcut(route: Parameters<typeof navigation.show>[0]) {
  const params = route === "observe/inspect" ? observeController?.getHashParams("inspect") : undefined;
  params?.delete("mode");
  params?.delete("log");
  navigation.show(route, true, params);
}

function buildCommandContext() {
  const obsStore = observeController?.getStore();
  return {
    admin: currentAdmin,
    moonAvailable,
    activePage,
    livePaused: obsStore ? obsStore.getState().paused : (pendingObservePaused ?? undefined),
    selectors: latestSelectors,
    onNavigate: navigateFromShortcut,
    onRefresh: () => void run(refresh, "Network state refreshed.", "Refreshing network state…"),
    onTogglePause: moonAvailable
      ? () => {
          if (activePage !== "observe" || observeSection !== "topology") navigation.show("observe/topology");
          const st = observeController?.getStore();
          if (st) {
            pendingObservePaused = null;
            st.setPaused(!st.getState().paused);
          } else {
            pendingObservePaused = !(pendingObservePaused ?? false);
          }
          commandHost?.update();
        }
      : undefined,
    onOpenCapture: moonAvailable ? openCaptureSettings : undefined,
    onClearHistory: moonAvailable
      ? () => {
          if (observeController) observeController.getStore().clear();
          else {
            const scope = activeHistoryScope();
            void import("./observe/session-history.ts").then(({ currentObserveHistory }) => {
              if (scope === activeHistoryScope()) currentObserveHistory()?.clearObserve();
            });
          }
          message("Cleared local traffic history.");
        }
      : undefined,
    onApplyLiveFilter: moonAvailable
      ? (preset: "active" | "mitm" | "block" | "kernel" | "userspace" | "reset") => {
          if (preset === "reset") {
            if (observeController) observeController.getStore().resetFilter();
            else openObserve("topology", {});
            return;
          }
          const patch: Partial<FlowFilter> =
            preset === "active"
              ? { active_only: true }
              : preset === "mitm"
                ? { mitm_only: true }
                : preset === "block"
                  ? { verdicts: ["block"] }
                  : preset === "kernel"
                    ? { datapaths: ["kernel"] }
                    : { datapaths: ["userspace"] };
          openObserve("topology", patch);
        }
      : undefined,
    onSelectNode: currentAdmin
      ? (groupName: string, nodeId: string, nodeName: string) => {
          void run(async () => {
            await adminRequest(`/api/selectors/${encodeURIComponent(groupName)}`, "PUT", { node_id: nodeId });
            await loadSelectors();
          }, `${groupName}: switched to ${nodeName}.`, `Switching ${groupName}…`);
        }
      : undefined,
    onOpenShortcuts: () => commandHost?.toggleShortcuts(),
  };
}

commandHost = createCommandHost(byId("command-overlay-root"), buildCommandContext);

bindGlobalShortcuts({
  onTogglePalette: () => commandHost?.togglePalette(),
  onToggleShortcutsHelp: () => commandHost?.toggleShortcuts(),
  onNavigate: navigateFromShortcut,
  onRefresh: () => void run(refresh, "Network state refreshed.", "Refreshing network state…"),
  onCycleTheme: () => {
    const next = cycleColorMode();
    message(`Theme switched to ${next}.`);
  },
  isMoonAvailable: () => moonAvailable,
  isAdmin: () => currentAdmin,
});
