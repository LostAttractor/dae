import { Badge, KUMO_BADGE_BASE_STYLES } from "@cloudflare/kumo/components/badge";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { Input } from "@cloudflare/kumo/components/input";
import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import { Tooltip, TooltipProvider } from "@cloudflare/kumo/components/tooltip";
import { ArrowsClockwiseIcon, SignOutIcon } from "@phosphor-icons/react";
import { useSyncExternalStore } from "react";
import { createView } from "./react-view.ts";
import { loginAvailable } from "./api.ts";
import { CertificateDownload, CertificatePanel } from "./certificate-panel.tsx";
import { CommandPaletteTrigger, ThemeToggle } from "./primitives.tsx";
import { cardTitle, codeBlock, framed, framedOutline, groupLabel } from "./ui.ts";

interface HeaderMeta {
  ip: string;
  mac: string;
  reason: string;
  version: string;
  updatedLabel: string;
}

let headerMeta: HeaderMeta = { ip: "", mac: "", reason: "", version: "", updatedLabel: "" };
const headerMetaListeners = new Set<() => void>();

export function setHeaderMeta(patch: Partial<HeaderMeta>) {
  let changed = false;
  for (const [k, v] of Object.entries(patch) as Array<[keyof HeaderMeta, string | undefined]>) {
    if (v !== undefined && headerMeta[k] !== v) {
      changed = true;
      break;
    }
  }
  if (!changed) return;
  headerMeta = { ...headerMeta, ...patch };
  for (const listener of headerMetaListeners) listener();
}

function subscribeHeaderMeta(listener: () => void) {
  headerMetaListeners.add(listener);
  return () => headerMetaListeners.delete(listener);
}

function useHeaderMeta() {
  return useSyncExternalStore(subscribeHeaderMeta, () => headerMeta, () => headerMeta);
}

export const frame = "w-full";
const overviewFrame = "";
const gutter = "px-3 md:px-5";
// Native controllers set each result's text and data-tone.
const result = `verification-result ${KUMO_BADGE_BASE_STYLES} bg-kumo-fill text-kumo-subtle data-[tone=pending]:bg-kumo-info-tint data-[tone=pending]:text-kumo-info data-[tone=success]:bg-kumo-success-tint data-[tone=success]:text-kumo-success data-[tone=warning]:bg-kumo-warning-tint data-[tone=warning]:text-kumo-default data-[tone=error]:bg-kumo-danger-tint data-[tone=error]:text-kumo-danger`;

export function mountShell(container: HTMLElement) {
  createView(container)(
    <>
      <NetworkControls />
      {/* Outside the fieldset, so notifications stay dismissible while an action runs. */}
      <div id="notifications"></div>
      <div id="notification-layer" className="[&_[aria-label=Close]]:top-1/2 [&_[aria-label=Close]]:-translate-y-1/2"></div>
    </>,
  );
}

function NetworkControls() {
  const meta = useHeaderMeta();
  const popupLayer = typeof document !== "undefined" ? document.getElementById("popup-layer") ?? undefined : undefined;
  const deviceTooltip = meta.reason
    ? meta.reason
    : [meta.ip, meta.mac, meta.version ? `dae · ${meta.version}` : ""].filter(Boolean).join(" · ") || "This device";
  const refreshTooltip = meta.updatedLabel ? `Refresh (r) · ${meta.updatedLabel}` : "Refresh (r)";

  return (
    <fieldset id="controls" className="min-w-0" aria-label="Network controls">
      <div className="shell group/shell flex min-h-dvh flex-col data-[view=observe]:h-dvh" data-view="overview">
        <div className={`shrink-0 border-b border-kumo-line bg-kumo-base ${gutter}`}>
          <header className={`page-header group/header ${frame} grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1.5 py-2 md:flex md:min-h-[52px] md:flex-wrap lg:flex-nowrap lg:gap-x-3`}>
            <div className="page-heading col-start-1 row-start-1 col-span-2 group-has-[#logout:not([hidden])]/header:col-span-1 min-w-0 md:col-span-1 md:flex-none">
              <div className="page-title-row flex min-h-9 flex-wrap items-center gap-x-2 gap-y-1 md:w-max md:flex-nowrap">
                <h1 id="page-title" className="text-base font-semibold leading-none tracking-tight outline-none sm:text-[17px]" tabIndex={-1}>Network Panel</h1>
                <Badge variant="secondary"><span id="access-title">Guest</span></Badge>
                <span id="daemon-version" hidden className="sr-only"></span>
                <Button id="jump-device-settings" type="button" size="sm" variant="ghost" className="ml-auto min-h-9" hidden>Device settings</Button>
              </div>
              <div className="mt-0.5 flex min-w-0 items-baseline gap-x-1.5 text-xs text-kumo-subtle has-[#access-description[hidden]]:hidden">
                <p id="access-description" hidden className="min-w-0 2xl:whitespace-nowrap">Checking access…</p>
              </div>
              {!loginAvailable && <p className="mt-3 text-sm text-kumo-subtle">Open this page over HTTPS to log in. HTTP only supports anonymous setup.</p>}
            </div>
            <span aria-hidden="true" className="hidden h-4 w-px shrink-0 bg-kumo-line/80 lg:group-has-[#page-navigation:not([hidden])]/header:block" />
            <div className="col-span-2 row-start-2 flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-1 has-[#page-navigation[hidden]]:hidden sm:gap-x-2.5 lg:flex-nowrap lg:shrink-0">
              <nav id="page-navigation" className="min-w-0 max-w-full" aria-label="Pages"></nav>
              <nav id="observe-navigation" aria-label="Observe views" className="observe-subnav w-fit max-w-full empty:hidden sm:border-l sm:border-kumo-line/70 sm:pl-2.5"></nav>
            </div>
            <div className="page-tools contents md:flex md:min-w-0 md:max-w-full md:flex-1 md:items-center md:justify-end md:gap-x-1.5 md:gap-y-1.5 md:max-xl:basis-full md:max-xl:flex-wrap lg:ml-auto lg:flex-nowrap">
              <TooltipProvider>
                <Tooltip
                  content={deviceTooltip}
                  side="bottom"
                  container={popupLayer}
                  render={
                    <dl
                      id="device-identity"
                      tabIndex={0}
                      className="device-identity col-start-1 flex min-w-0 max-w-full flex-col items-stretch gap-y-0 text-xs leading-tight outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand sm:flex-row sm:flex-wrap sm:items-baseline sm:gap-x-3 sm:gap-y-1 md:max-xl:mr-auto xl:h-8 xl:flex-nowrap xl:items-center xl:gap-x-1.5 xl:rounded-md xl:px-2 xl:text-kumo-subtle xl:transition-colors xl:hover:bg-kumo-tint/70 xl:hover:text-kumo-default"
                      aria-label="This device"
                    />
                  }
                >
                  <div className="flex min-w-0 items-baseline gap-1.5"><dt className="whitespace-nowrap text-kumo-subtle xl:sr-only">IP</dt><dd id="identity" className="min-w-0 break-all font-mono xl:max-w-40 xl:truncate">Identifying…</dd></div>
                  <div className="flex min-w-0 items-baseline gap-1.5 xl:sr-only"><dt className="whitespace-nowrap text-kumo-subtle">MAC</dt><dd id="device-mac" className="min-w-0 font-mono text-kumo-subtle">Identifying…</dd></div>
                </Tooltip>
                <div className="refresh-status col-start-2 flex min-w-0 max-w-full items-center justify-end gap-1">
                  <span id="updated" className="min-w-0 max-w-20 text-right text-xs text-kumo-subtle empty:hidden md:max-w-44"></span>
                  <Tooltip
                    content={refreshTooltip}
                    side="bottom"
                    container={popupLayer}
                    render={
                      <Button
                        id="refresh"
                        type="button"
                        variant="ghost"
                        aria-label="Refresh"
                        className="h-9 cursor-pointer rounded-lg px-2 text-sm text-kumo-subtle hover:text-kumo-default max-sm:w-11 max-sm:justify-center max-sm:px-0 xl:size-8 xl:justify-center xl:px-0"
                      />
                    }
                  >
                    <ArrowsClockwiseIcon className="size-4" aria-hidden />
                    <span id="refresh-label" className="max-sm:sr-only xl:sr-only">Refresh</span>
                  </Tooltip>
                  <ThemeToggle />
                  <CommandPaletteTrigger
                    className="order-last xl:order-first"
                    onOpenPalette={() => window.dispatchEvent(new CustomEvent("dae-open-command-palette"))}
                    onOpenShortcuts={() => window.dispatchEvent(new CustomEvent("dae-open-shortcuts"))}
                  />
                </div>
              </TooltipProvider>
              <span aria-hidden="true" className="hidden h-4 w-px shrink-0 bg-kumo-line/80 md:group-has-[#login-form:not([hidden])]/header:block md:group-has-[#logout:not([hidden])]/header:block" />
              <Button id="logout" type="button" variant="ghost" aria-labelledby="logout-label" className="col-start-2 row-start-1 h-8 cursor-pointer rounded-lg px-2.5 text-sm font-medium text-kumo-subtle hover:text-kumo-default justify-self-end" hidden>
                <SignOutIcon aria-hidden className="hidden size-4" /><span id="logout-label">Log out</span>
              </Button>
              <form id="login-form" aria-describedby="access-description" className="col-span-2 flex w-full min-w-0 items-center gap-2 md:w-56 2xl:w-64" hidden>
                <Input id="api-key" name="api-key" type="password" aria-label="API key" placeholder="API key" autoComplete="current-password" spellCheck={false} required disabled={!loginAvailable} className="min-w-0 flex-1" />
                <Button id="login" type="submit" variant="primary" disabled={!loginAvailable}>Log in</Button>
              </form>
            </div>
          </header>
        </div>

        <main
          className={`workspace page-content min-h-0 min-w-0 pt-3 md:pt-4 ${gutter} group-data-[view=observe]/shell:flex group-data-[view=observe]/shell:flex-1 group-data-[view=observe]/shell:flex-col group-data-[view=observe]/shell:py-2`}
          aria-labelledby="page-title"
        >
          <div
            id="overview-page"
            data-booting="true"
            className={`${frame} ${overviewFrame} grid items-start gap-3 data-[booting=true]:hidden lg:grid-cols-[minmax(0,1.25fr)_minmax(340px,1fr)] lg:grid-rows-[max-content_minmax(0,1fr)] min-[1680px]:has-[#overview-insights:not(:empty)]:grid-cols-[minmax(var(--settings-min-width,340px),0.84fr)_minmax(420px,1.04fr)_minmax(620px,1.62fr)] min-[2100px]:[--settings-min-width:42rem]`}
            data-page="overview"
          >
            <div id="overview-traffic-controls" className="min-h-[92px] min-w-0 empty:hidden sm:min-h-[41px] lg:col-start-2 lg:col-end-[-1] lg:row-start-1"></div>
            <div id="status-view" className="min-w-0 lg:col-start-2 lg:row-start-2"></div>
            <div className="dashboard-main grid min-w-0 items-start gap-3 lg:col-start-1 lg:row-span-2 lg:row-start-1">
              <LayerCard render={<section aria-labelledby="selectors-title" />} className="selectors-card min-w-0">
                <LayerCard.Secondary className="justify-between">
                  <h2 id="selectors-title" className={cardTitle}>Outbound Nodes</h2>
                  <span id="selector-count" className="count text-sm font-normal text-kumo-default tabular-nums" hidden>Login required</span>
                </LayerCard.Secondary>
                <LayerCard.Primary className="min-h-[164px] gap-0 p-4 md:p-5">
                  <div id="selectors-locked" className={`${framed} flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1`}>
                    <p id="access-required" className="access-required font-semibold data-[tone=error]:text-kumo-danger">Login required</p>
                    <p id="login-hint" className="text-sm text-kumo-subtle">Enter your API key above to view outbound groups and switch nodes.</p>
                  </div>
                  <div id="selectors" className="selector-list grid grid-cols-[repeat(auto-fit,minmax(min(100%,19rem),1fr))] gap-3" hidden></div>
                </LayerCard.Primary>
              </LayerCard>

              <LayerCard render={<section aria-labelledby="device-setting-title" />} className="device-settings min-w-0">
                <LayerCard.Secondary className="flex-wrap justify-between gap-2">
                  <h2 id="device-setting-title" tabIndex={-1} className={cardTitle}>Device Settings</h2>
                  <div id="overview-device-picker" className="min-w-0 empty:hidden"></div>
                </LayerCard.Secondary>
                <LayerCard.Primary className="min-h-[164px] gap-0 p-4 md:p-5">
                  <div id="overview-self-device">
                    <section aria-labelledby="device-title">
                      <h3 id="device-title" className={groupLabel}>Routing Rules</h3>
                      <div id="sets" className="set-list @container"></div>
                    </section>

                    {/* The routing rows' 44px touch targets already leave space below the last row. */}
                    <section className="mt-2 border-t border-kumo-hairline pt-5" aria-labelledby="https-title">
                      <h3 id="https-title" className={groupLabel}>HTTPS Modules</h3>
                      <div id="mitm" className="mitm-state"></div>
                    </section>
                  </div>
                  <div id="overview-managed-device" className="min-w-0 empty:hidden"></div>
                  {/* The disclosure trigger's own 8px padding completes the 20px below the divider. */}
                  <section id="certificate-panel" className="certificate-panel mt-5 border-t border-kumo-hairline pt-3" hidden>
                    <CertificatePanel>
                      <div className={`certificate-content ${framedOutline}`}>
                        <section className="certificate-install grid gap-3 p-4" aria-label="Certificate installation">
                          <div className="flex flex-wrap items-center justify-between gap-3">
                            <strong id="certificate-name" className="min-w-0 text-base font-semibold"></strong>
                            <CertificateDownload />
                          </div>
                          <div id="certificate" className="certificate-identity grid min-w-0 gap-1.5">
                            <span className="certificate-fingerprint-label text-sm text-kumo-subtle">SHA-256 fingerprint</span>
                            <code id="certificate-fingerprint" className={`${codeBlock} break-all empty:hidden`}></code>
                            <p className="text-sm text-kumo-subtle">Verify this fingerprint on your router, then install and trust the local CA for API HTTPS and enabled HTTPS modules.</p>
                          </div>
                        </section>
                        <section id="certificate-test-panel" className="grid gap-3 border-t border-kumo-hairline p-4" aria-labelledby="certificate-test-title" hidden>
                          <div className="grid gap-1.5">
                            <div className="flex flex-wrap items-center justify-between gap-3">
                              <h4 id="certificate-test-title" className="min-w-0 text-base font-semibold">Browser verification</h4>
                              <Button id="test-certificate" type="button">Test certificate</Button>
                            </div>
                            <p className="text-sm text-kumo-subtle">Verification requires a direct API connection; a proxy’s TLS connection does not prove this browser trusts the dae CA.</p>
                          </div>
                          <dl className="certificate-results grid grid-cols-[repeat(auto-fit,minmax(min(100%,12rem),1fr))] gap-x-6 gap-y-3" aria-live="polite">
                            <div className="min-w-0"><dt className="text-sm text-kumo-subtle">CA trust</dt><dd className="mt-1.5"><span id="certificate-trust-result" className={result}>Not tested</span></dd></div>
                            <div className="min-w-0"><dt className="text-sm text-kumo-subtle">HTTPS interception</dt><dd className="mt-1.5"><span id="certificate-mitm-result" className={result}>Not tested</span></dd></div>
                          </dl>
                          <p id="certificate-test-info" className="text-sm whitespace-pre-line text-kumo-subtle">Results apply to this browser only.</p>
                          <a id="certificate-http-setup" className="text-sm text-kumo-link" hidden>Return to HTTP setup to install and trust the CA</a>
                        </section>
                      </div>
                    </CertificatePanel>
                  </section>
                </LayerCard.Primary>
              </LayerCard>
            </div>
            <div id="overview-insights" className="min-w-0 empty:hidden lg:max-[1679px]:col-span-2 lg:max-[1679px]:row-start-3 min-[1680px]:col-start-3 min-[1680px]:row-start-2"></div>
          </div>

          <div id="observe-page" className={`${frame} min-h-0 flex-1 flex-col [&:not([hidden])]:flex`} data-page="observe" hidden>
            <div id="observe-view" className="peer flex min-h-0 min-w-0 flex-1 flex-col empty:hidden"></div>
            <div id="observe-loading" role="status" className="group hidden min-h-64 flex-1 place-items-center text-sm text-kumo-subtle peer-empty:grid">
              <span className="group-data-failed:hidden">Loading view…</span>
              <span className="hidden group-data-failed:block">Could not load this view.{" "}
                <button type="button" className="text-kumo-link underline" onClick={() => location.reload()}>Reload page</button>
              </span>
            </div>
          </div>

          <div id="explain-page" className={`${frame} grid items-start gap-4`} data-page="explain" hidden>
            <LayerCard id="diagnostics" render={<section aria-labelledby="diagnostics-title" />} className="diagnostics-card w-full">
              <LayerCard.Secondary className="setting-heading justify-between">
                <h2 id="diagnostics-title" className={cardTitle}>Explain a request</h2>
                <span className="inline-flex items-center" title="No test traffic is sent and no settings are changed."><Badge variant="secondary">Read-only</Badge></span>
              </LayerCard.Secondary>
              <LayerCard.Primary id="diagnostic-view" className="gap-0 p-4 md:p-5"></LayerCard.Primary>
            </LayerCard>
          </div>
        </main>
        <div className={`mt-auto ${gutter} group-data-[view=observe]/shell:hidden`}>
          <footer className={`${frame} ${overviewFrame} h-2`} aria-hidden="true"></footer>
        </div>
      </div>
      {/* Popups paint above the cards, and the fieldset also disables their controls. */}
      <div id="popup-layer" className="relative z-50"></div>
      <div id="command-overlay-root"></div>
    </fieldset>
  );
}
