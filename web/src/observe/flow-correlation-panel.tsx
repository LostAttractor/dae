import { Badge, type BadgeVariant } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { Empty } from "@cloudflare/kumo/components/empty";
import { InlineCopyText } from "@cloudflare/kumo/components/inline-copy-text";
import {
  ArrowRightIcon,
  FunnelIcon,
  GlobeIcon,
  KeyIcon,
  NetworkIcon,
  WarningIcon,
} from "@phosphor-icons/react";
import { useEffect, useMemo, useReducer } from "react";
import { createDNSCorrelation } from "./dns-correlation.ts";
import { currentObserveHistory } from "./session-history.ts";
import { InlineNotice, StatusBanner } from "../notice.tsx";
import { bytes } from "../traffic-data.ts";
import { framed, groupLabel } from "../ui.ts";
import { exactDomainFilter, formatDnatTranslation, formatDuration, formatEndpoint } from "./filter.ts";
import { formatMs } from "./inspect-helpers.ts";
import { flowEgressInterface, flowIngressInterface, isLocalOrigin } from "./types.ts";
import type {
  DNSQueryRecord,
  FlowDetailResponse,
  FlowFilter,
  FlowRecord,
} from "./types.ts";
import { formatClock, VERDICT_BADGE_META } from "./ui-shared.ts";

export function dnsRcodeBadgeMeta(rcode: string): { variant: BadgeVariant; warningText: boolean } {
  const upper = rcode.trim().toUpperCase();
  if (upper === "NOERROR" || upper === "OK") return { variant: "success", warningText: false };
  if (upper === "NXDOMAIN" || upper === "SERVFAIL" || upper === "REFUSED" || upper === "FORMERR") {
    return { variant: "error", warningText: false };
  }
  return { variant: "warning", warningText: true };
}

export interface FlowCorrelationPanelProps {
  flow: FlowRecord | null;
  detail: FlowDetailResponse | null;
  loading: boolean;
  error: string | null;
  keylogBusy: boolean;
  onDownloadKeylog: () => void;
  onSelectFlow?: (flow: FlowRecord) => void;
  onFilterPatch: (patch: Partial<FlowFilter>) => void;
  onCloseIfDrawer?: () => void;
}

export function FlowCorrelationPanel({
  flow,
  detail,
  loading,
  error,
  keylogBusy,
  onDownloadKeylog,
  onSelectFlow,
  onFilterPatch,
  onCloseIfDrawer,
}: FlowCorrelationPanelProps) {
  const effectiveFlow = detail?.flow ?? flow;
  const { started_at = "", dest_ip = "", source_ip = "", mac, domain, sni } = effectiveFlow ?? {};
  const correlation = useMemo(() => createDNSCorrelation({ started_at, dest_ip, source_ip, mac, domain, sni }),
    [started_at, dest_ip, source_ip, mac, domain, sni]);
  const history = currentObserveHistory();
  const [dnsRevision, refreshDNS] = useReducer(value => value + 1, 0);
  useEffect(() => history?.subscribe(event => {
    if (event.dns && correlation.matches(event.dns)) refreshDNS();
  }, () => {}), [history, correlation]);
  const dnsQueries = useMemo(() => correlation.merge(detail?.dns_queries ?? [], history?.rows("dns")),
    [detail?.dns_queries, history, correlation, dnsRevision]);
  const domainEvidence = detail?.domain_evidence ?? [];
  const network = detail?.network;
  const ingress = network?.in_interface || (effectiveFlow && flowIngressInterface(effectiveFlow));
  const ingressIndex = network?.ifindex || effectiveFlow?.ingress_ifindex || (effectiveFlow && !isLocalOrigin(effectiveFlow) && effectiveFlow.ifindex);
  const egress = network?.egress_interface || (effectiveFlow && flowEgressInterface(effectiveFlow));
  const egressIndex = network?.egress_ifindex || effectiveFlow?.egress_ifindex || (effectiveFlow && isLocalOrigin(effectiveFlow) && effectiveFlow.ifindex);
  const translation = effectiveFlow && formatDnatTranslation(effectiveFlow);
  const keylog = detail?.keylog;
  const canExport = detail ? keylog?.available : effectiveFlow?.has_keylog;
  const relatedFlows = detail?.related_flows ?? [];
  const destIP = effectiveFlow?.dest_ip ?? "";

  if (loading && !detail) {
    return <p className="text-xs text-kumo-subtle">Loading correlated DNS & flow context…</p>;
  }

  return (
    <div id="inspector-dns-context-panel" className="grid gap-4">
      {error && (
        <StatusBanner
          tone="warning"
          title="Could not load full flow correlation"
          description={error}
        />
      )}

      {/* 1. Correlated DNS Queries */}
      <section className={framed} aria-label="Correlated DNS queries">
        <div className="mb-2.5 flex items-center justify-between gap-2">
          <h4 className={`inline-flex items-center gap-1.5 ${groupLabel}`}>
            <GlobeIcon size={13} aria-hidden />
            Correlated DNS Queries
          </h4>
          <span className="font-mono text-xs text-kumo-subtle tabular-nums">{dnsQueries.length}</span>
        </div>

        {dnsQueries.length === 0 ? (
          <Empty
            size="sm"
            title="No correlated DNS queries"
            description="No DNS answer seen by this tab or retained by dae linked this client to the destination IP when the flow opened."
          />
        ) : (
          <ul className="grid gap-2.5">
            {dnsQueries.map(q => (
              <CorrelatedDNSCard
                key={q.id}
                query={q}
                destIP={destIP}
                onFilterPatch={onFilterPatch}
                onCloseIfDrawer={onCloseIfDrawer}
              />
            ))}
          </ul>
        )}
      </section>

      {/* 2. Domain Registry Evidence (Shared-IP CDN Attribution) */}
      <section className={framed} aria-label="Domain registry evidence">
        <div className="mb-2.5 flex items-center justify-between gap-2">
          <h4 className={groupLabel}>Domain Registry Evidence (Shared-IP CDN)</h4>
          <span className="font-mono text-xs text-kumo-subtle tabular-nums">{domainEvidence.length}</span>
        </div>

        {domainEvidence.length === 0 ? (
          <p className="text-xs text-kumo-subtle">
            No cached domain-to-IP mappings recorded for {destIP || "this destination"}.
          </p>
        ) : (
          <ul className="grid gap-1.5">
            {domainEvidence.map((ev, idx) => (
              <li
                key={`${ev.domain}:${ev.ip}:${idx}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-kumo-recessed/60 px-2.5 py-1.5 text-xs ring ring-kumo-hairline"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="truncate font-mono font-medium text-kumo-default">{ev.domain}</span>
                    <Badge variant={ev.stale ? "warning" : "success"} className={ev.stale ? "text-kumo-default" : undefined}>
                      {ev.stale ? "Stale" : "Fresh"}
                    </Badge>
                    {(ev.sources ?? []).map(src => (
                      <Badge key={src} variant="outline" className="font-mono text-[10px]">
                        {src}
                      </Badge>
                    ))}
                  </div>
                  <p className="mt-0.5 font-mono text-[10.5px] text-kumo-subtle tabular-nums">
                    {ev.ip} · TTL {ev.ttl_seconds}s · seen {formatClock(ev.last_seen)}
                  </p>
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    onFilterPatch({ domains: [exactDomainFilter(ev.domain)] });
                    onCloseIfDrawer?.();
                  }}
                >
                  <FunnelIcon size={11} aria-hidden />
                  Filter
                </Button>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* 3. Network & Routing Context */}
      <section className={framed} aria-label="Network and routing context">
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
          <h4 className={`inline-flex items-center gap-1.5 ${groupLabel}`}>
            <NetworkIcon size={13} aria-hidden />
            Network & Routing Context
          </h4>
          {network?.failover && (
            <Badge variant="warning" className="text-kumo-default">
              <WarningIcon size={11} weight="bold" aria-hidden />
              Failover
            </Badge>
          )}
        </div>

        <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 text-xs sm:grid-cols-3">
          {(network?.direction || effectiveFlow?.direction) && (
            <div className="min-w-0">
              <dt className="text-kumo-subtle">Direction</dt>
              <dd className="mt-0.5 flex items-center gap-1.5 font-mono text-kumo-default">
                <Badge variant={(network?.direction || effectiveFlow?.direction) === "inbound" ? "info" : "secondary"}>
                  {(network?.direction || effectiveFlow?.direction) === "inbound" ? "Inbound" : "Outbound"}
                </Badge>
              </dd>
            </div>
          )}
          <div className="min-w-0">
            <dt className="text-kumo-subtle">Ingress Interface</dt>
            <dd className="mt-0.5 flex flex-wrap items-center gap-1 font-mono text-kumo-default">
              <span>{ingress || "—"}</span>
              {ingressIndex ? (
                <span className="text-[10.5px] text-kumo-subtle">
                  (ifindex {ingressIndex})
                </span>
              ) : null}
            </dd>
          </div>
          <div className="min-w-0">
            <dt className="text-kumo-subtle">Bridge Port (Phys)</dt>
            <dd className="mt-0.5 flex flex-wrap items-center gap-1 font-mono text-kumo-default">
              <span>{network?.bridge_port || effectiveFlow?.bridge_port || network?.phys_in_interface || "—"}</span>
              {(network?.bridge_vlan ?? effectiveFlow?.bridge_vlan) ? (
                <span className="text-[10.5px] text-kumo-subtle">
                  VLAN {network?.bridge_vlan ?? effectiveFlow?.bridge_vlan}
                </span>
              ) : null}
              {(network?.bridge_port_ifindex ?? effectiveFlow?.bridge_port_ifindex ?? network?.physinif ?? effectiveFlow?.physical_ifindex) ? (
                <span className="text-[10.5px] text-kumo-subtle">
                  (physinif {network?.bridge_port_ifindex ?? effectiveFlow?.bridge_port_ifindex ?? network?.physinif ?? effectiveFlow?.physical_ifindex})
                </span>
              ) : null}
            </dd>
          </div>
          {egress && (
            <div className="min-w-0">
              <dt className="text-kumo-subtle">Egress Interface</dt>
              <dd className="mt-0.5 flex flex-wrap items-center gap-1 font-mono text-kumo-default">
                <span>{egress}</span>
                {egressIndex ? (
                  <span className="text-[10.5px] text-kumo-subtle">
                    (ifindex {egressIndex})
                  </span>
                ) : null}
              </dd>
            </div>
          )}
          {translation && (
            <div className="col-span-2 min-w-0">
              <dt className="text-kumo-subtle">DNAT Translation</dt>
              <dd className="mt-0.5 font-mono text-kumo-default">{translation}</dd>
            </div>
          )}
          <div className="min-w-0">
            <dt className="text-kumo-subtle">Origin / IP</dt>
            <dd className="mt-0.5 font-mono text-kumo-default">
              {network?.origin || effectiveFlow?.origin || "—"}
              {" · "}IPv{network?.ip_version || effectiveFlow?.ip_version || 4}
            </dd>
          </div>
          <div className="min-w-0">
            <dt className="text-kumo-subtle">DSCP / Mark</dt>
            <dd className="mt-0.5 font-mono tabular-nums text-kumo-default">
              DSCP {network?.dscp ?? effectiveFlow?.dscp ?? 0}
              {" · "}
              {(() => {
                const mk = network?.mark ?? effectiveFlow?.mark ?? 0;
                return mk ? `0x${mk.toString(16)} (${mk})` : "mark 0";
              })()}
            </dd>
          </div>
          <div className="col-span-2 min-w-0">
            <dt className="text-kumo-subtle">Outbound Path</dt>
            <dd className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-kumo-default">
              {(network?.original_outbound || effectiveFlow?.original_outbound) &&
              (network?.original_outbound || effectiveFlow?.original_outbound) !== effectiveFlow?.outbound ? (
                <>
                  <span className="text-kumo-subtle">
                    {network?.original_outbound || effectiveFlow?.original_outbound}
                  </span>
                  <ArrowRightIcon size={11} className="shrink-0 text-kumo-warning" aria-hidden />
                  <span className="font-semibold">{effectiveFlow?.outbound || "—"}</span>
                  {network?.failover && (
                    <Badge variant="warning" className="text-kumo-default">
                      Failover
                    </Badge>
                  )}
                </>
              ) : (
                <span>{effectiveFlow?.outbound || "—"}</span>
              )}
            </dd>
          </div>
          {network?.dial_target && (
            <div className="col-span-2 min-w-0 sm:col-span-3">
              <dt className="text-kumo-subtle">Dial Target</dt>
              <dd className="mt-0.5 min-w-0">
                <InlineCopyText
                  truncate
                  value={network.dial_target}
                  labels={{ copyAction: "Copy dial target", copied: "Copied dial target" }}
                >
                  {network.dial_target}
                </InlineCopyText>
              </dd>
            </div>
          )}
        </dl>
      </section>

      {/* 4. TLS Keylog Metadata Summary (metadata-only, zero secrets) */}
      <section className={framed} aria-label="TLS keylog metadata summary">
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
          <h4 className={`inline-flex items-center gap-1.5 ${groupLabel}`}>
            <KeyIcon size={13} aria-hidden />
            TLS Keylog Summary
          </h4>
          {canExport && (
            <Button
              type="button"
              size="sm"
              variant="secondary"
              disabled={keylogBusy}
              onClick={onDownloadKeylog}
            >
              <KeyIcon size={12} aria-hidden />
              {keylogBusy ? "Exporting…" : "Download .keylog"}
            </Button>
          )}
        </div>

        {!keylog || !keylog.available ? (
          <p className="text-xs text-kumo-subtle">
            {canExport
              ? "Keylog handshakes available for export."
              : "No TLS keylog handshakes captured for this flow."}
          </p>
        ) : (
          <div className="grid gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="success" className="tabular-nums">
                {keylog.handshake_count} {keylog.handshake_count === 1 ? "handshake" : "handshakes"}
              </Badge>
              {(keylog.legs ?? []).map(leg => (
                <Badge key={leg} variant="outline" className="font-mono text-[10.5px]">
                  {leg}
                </Badge>
              ))}
            </div>
            {keylog.client_randoms && keylog.client_randoms.length > 0 && (
              <div className="grid gap-1">
                <span className="text-[11px] text-kumo-subtle">ClientRandoms (metadata only, zero secrets)</span>
                {keylog.client_randoms.map(cr => (
                  <div key={cr} className="min-w-0">
                    <InlineCopyText
                      truncate
                      value={cr}
                      labels={{ copyAction: "Copy ClientRandom", copied: "Copied ClientRandom" }}
                    >
                      {cr}
                    </InlineCopyText>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>

      {/* 5. Related Flows (1-click sibling jump) */}
      <section className={framed} aria-label="Related sibling flows">
        <div className="mb-2.5 flex items-center justify-between gap-2">
          <h4 className={groupLabel}>Related Flows</h4>
          <span className="font-mono text-xs text-kumo-subtle tabular-nums">{relatedFlows.length}</span>
        </div>

        {relatedFlows.length === 0 ? (
          <p className="text-xs text-kumo-subtle">No recent sibling flows observed on this device and target.</p>
        ) : (
          <ul className="grid gap-1.5">
            {relatedFlows.map(rel => {
              const verdictMeta = VERDICT_BADGE_META[rel.verdict];
              const target = formatEndpoint(rel.dest_ip, rel.dest_port, rel.domain || rel.sni);
              return (
                <li key={rel.id}>
                  <button
                    type="button"
                    data-related-flow-id={rel.id}
                    onClick={() => onSelectFlow?.(rel)}
                    className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-md bg-kumo-recessed/60 px-2.5 py-1.5 text-left text-xs ring ring-kumo-hairline transition-colors hover:bg-kumo-tint focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span
                          className={`inline-block size-1.5 shrink-0 rounded-full ${
                            rel.state === "active"
                              ? "bg-kumo-success"
                              : rel.state === "blocked"
                                ? "bg-kumo-danger"
                                : "bg-kumo-badge-neutral"
                          }`}
                          aria-hidden
                        />
                        <span className="truncate font-mono font-medium text-kumo-default">{target}</span>
                        <Badge
                          variant={verdictMeta.variant}
                          className={verdictMeta.warningText ? "text-kumo-default" : undefined}
                        >
                          {rel.verdict}
                        </Badge>
                      </div>
                      <p className="mt-0.5 truncate pl-3 font-mono text-[10.5px] text-kumo-subtle tabular-nums">
                        #{rel.flow_id} · {rel.datapath} · {rel.outbound || "direct"} · {formatClock(rel.started_at)}
                      </p>
                    </div>
                    <div className="shrink-0 text-right font-mono text-[10.5px] text-kumo-subtle tabular-nums">
                      <div>{bytes(rel.upload_bytes + rel.download_bytes)}</div>
                      <div>{formatDuration(rel.duration_ms)}</div>
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}

function CorrelatedDNSCard({
  query,
  destIP,
  onFilterPatch,
  onCloseIfDrawer,
}: {
  query: DNSQueryRecord;
  destIP: string;
  onFilterPatch: (patch: Partial<FlowFilter>) => void;
  onCloseIfDrawer?: () => void;
}) {
  const rcodeMeta = dnsRcodeBadgeMeta(query.rcode);
  const answers = query.answers ?? [];

  return (
    <li className="grid gap-2 rounded-lg bg-kumo-recessed/50 p-2.5 text-xs ring ring-kumo-hairline">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge variant="outline" className="font-mono">
              {query.qtype}
            </Badge>
            <span className="break-all font-mono font-semibold text-kumo-default">{query.qname}</span>
            <Badge
              variant={rcodeMeta.variant}
              className={`font-mono ${rcodeMeta.warningText ? "text-kumo-default" : ""}`}
            >
              {query.rcode}
            </Badge>
            {query.cache_hit && <Badge variant="info">Cache hit</Badge>}
          </div>
          <p className="mt-1 font-mono text-[10.5px] text-kumo-subtle tabular-nums">
            {formatClock(query.timestamp)} · {query.protocol.toUpperCase()}
            {query.upstream ? ` · ${query.upstream}` : ""}
            {query.outbound ? ` via ${query.outbound}` : ""}
            {" · "}
            {formatMs(query.duration_ms)}
          </p>
        </div>
        <Button
          type="button"
          size="sm"
          variant="ghost"
          onClick={() => {
            onFilterPatch({ domains: [exactDomainFilter(query.qname)] });
            onCloseIfDrawer?.();
          }}
          title="Filter flows by this domain"
        >
          <FunnelIcon size={11} aria-hidden />
        </Button>
      </div>

      {/* CNAME Chain */}
      {query.cnames && query.cnames.length > 0 && (
        <div className="flex flex-wrap items-center gap-1 rounded bg-kumo-base px-2 py-1 font-mono text-[11px] text-kumo-subtle ring ring-kumo-hairline">
          <span className="font-semibold text-kumo-default">CNAME:</span>
          <span>{query.qname}</span>
          {query.cnames.map((cname, idx) => (
            <span key={`${cname}:${idx}`} className="inline-flex items-center gap-1">
              <ArrowRightIcon size={10} aria-hidden />
              <span className="text-kumo-default">{cname}</span>
            </span>
          ))}
        </div>
      )}

      {/* Answers (visually highlight answer IP matching flow.dest_ip!) */}
      {answers.length > 0 && (
        <div className="grid gap-1">
          <span className="text-[10.5px] font-medium text-kumo-subtle">Answers</span>
          <div className="flex flex-wrap gap-1.5">
            {answers.map((ans, idx) => {
              const isMatch = Boolean(destIP && ans.value === destIP);
              return (
                <span
                  key={`${ans.type}:${ans.value}:${idx}`}
                  data-matched-dest={isMatch ? "true" : undefined}
                  className={`inline-flex items-center gap-1.5 rounded px-2 py-0.5 font-mono text-[11px] ring ${
                    isMatch
                      ? "bg-kumo-info-tint font-semibold text-kumo-info ring-kumo-brand/50"
                      : "bg-kumo-base text-kumo-default ring-kumo-hairline"
                  }`}
                >
                  <span className="text-[10px] opacity-75">{ans.type}</span>
                  <span>{ans.value}</span>
                  <span className="text-[10px] opacity-70 tabular-nums">TTL {ans.ttl}s</span>
                  {isMatch && (
                    <span className="rounded bg-kumo-brand px-1 text-[9.5px] font-semibold text-white">
                      flow IP
                    </span>
                  )}
                </span>
              );
            })}
          </div>
        </div>
      )}

      {query.rule_summary && (
        <p className="font-mono text-[10.5px] text-kumo-subtle">Rule: {query.rule_summary}</p>
      )}
      {query.error && (
        <InlineNotice tone="error" className="text-xs">
          {query.error}
        </InlineNotice>
      )}
    </li>
  );
}
