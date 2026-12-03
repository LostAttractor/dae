import type { OpenExplain } from "../types.ts";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Badge, type BadgeVariant } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { Empty } from "@cloudflare/kumo/components/empty";
import { InlineCopyText } from "@cloudflare/kumo/components/inline-copy-text";
import { Table } from "@cloudflare/kumo/components/table";
import { Tabs } from "@cloudflare/kumo/components/tabs";
import { Drawer } from "@cloudflare/kumo/primitives/drawer";
import {
  ArrowDownIcon,
  ArrowRightIcon,
  ArrowSquareOutIcon,
  ArrowsClockwiseIcon,
  ArrowUpIcon,
  CheckIcon,
  CopyIcon,
  DownloadSimpleIcon,
  EyeIcon,
  FunnelIcon,
  KeyIcon,
  LockSimpleIcon,
  TerminalWindowIcon,
  XIcon,
} from "@phosphor-icons/react";
import { errorMessage, errorStatus, request } from "../api.ts";
import { InlineNotice, StatusBanner } from "../notice.tsx";
import { Explanation } from "../trace.tsx";
import { bytes, rate } from "../traffic-data.ts";
import type { ExplainResponse } from "../types.ts";
import { codeBlock, framed, groupLabel } from "../ui.ts";
import { useRequest } from "../use-request.ts";
import { exactDomainFilter, formatDuration, formatEndpoint } from "./filter.ts";
import {
  buildCurlCommand,
  buildRawHttpRequest,
  downloadKeylog,
  downloadServerL7Export,
  needsBinaryRequestDownload,
  triggerBlobDownload,
  updateInspectHost,
} from "./export-helpers.ts";
import {
  observedExplainRequest,
  classifyStatus,
  computeTimingSegments,
  describeHeaderSecurity,
  formatMs,
  formatProtocolLabel,
  pluginActionVariant,
} from "./inspect-helpers.ts";
import { FlowCorrelationPanel } from "./flow-correlation-panel.tsx";
import { PayloadViewer } from "./payload-viewer.tsx";
import { isInboundFlow } from "./types.ts";
import type {
  FlowDetailResponse,
  FlowExplainResponse,
  FlowFilter,
  FlowRecord,
  L7BodyResponse,
  L7Exchange,
  L7ExchangeDetail,
  L7Header,
  L7PluginStep,
  L7Timings,
  L7WSFrame,
} from "./types.ts";
import { formatTimeMs, VERDICT_BADGE_META } from "./ui-shared.ts";

export type InspectorTab = "overview" | "context" | "request" | "response" | "mutations" | "frames" | "tls";

function HeaderTable({
  title,
  headers,
  emptyLabel = "No headers recorded.",
}: {
  title: string;
  headers: L7Header[];
  emptyLabel?: string;
}) {
  return (
    <section className="grid gap-2" aria-label={title}>
      <div className="flex items-center justify-between gap-2">
        <h4 className="text-xs font-semibold text-kumo-default">{title}</h4>
        <span className="text-xs text-kumo-subtle tabular-nums">{headers.length}</span>
      </div>
      {headers.length === 0 ? (
        <p className="text-xs text-kumo-subtle">{emptyLabel}</p>
      ) : (
        <div className="overflow-x-auto rounded-lg ring ring-kumo-hairline">
          <Table className="text-xs [&_td]:px-2.5 [&_td]:py-1.5 [&_th]:px-2.5 [&_th]:py-1.5">
            <Table.Header variant="compact">
              <Table.Row>
                <Table.Head className="w-[34%] min-w-28">Header</Table.Head>
                <Table.Head>Value</Table.Head>
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {headers.map((header, idx) => {
                const sec = describeHeaderSecurity(header);
                return (
                  <Table.Row key={`${header.name}:${idx}`}>
                    <Table.Cell className="align-top font-mono font-medium text-kumo-default">
                      <span className="inline-flex items-center gap-1.5 break-all">
                        {(sec.redacted || sec.sensitiveName) && (
                          <LockSimpleIcon
                            size={12}
                            weight="fill"
                            className={sec.redacted ? "shrink-0 text-kumo-warning" : "shrink-0 text-kumo-subtle"}
                            aria-hidden
                          />
                        )}
                        <span>{header.name}</span>
                      </span>
                    </Table.Cell>
                    <Table.Cell className="align-top font-mono break-all text-kumo-default">
                      {sec.redacted ? (
                        <span className="inline-flex flex-wrap items-center gap-1.5">
                          <Badge variant="warning" className="text-kumo-default">
                            <LockSimpleIcon size={11} weight="fill" aria-hidden />
                            Redacted
                          </Badge>
                          {sec.lengthHint && (
                            <span className="text-xs text-kumo-subtle tabular-nums">({sec.lengthHint})</span>
                          )}
                        </span>
                      ) : (
                        header.value || <span className="text-kumo-subtle">(empty)</span>
                      )}
                    </Table.Cell>
                  </Table.Row>
                );
              })}
            </Table.Body>
          </Table>
        </div>
      )}
    </section>
  );
}

function MutationsTimeline({ steps, originalUrl }: { steps: L7PluginStep[]; originalUrl: string }) {
  if (!steps.length) {
    return (
      <Empty
        size="sm"
        title="No plugin mutations"
        description="This exchange passed through without active Surge or HTTP plugin steps."
      />
    );
  }
  return (
    <ol className="observe-mutations-timeline grid gap-3" aria-label="Plugin mutation timeline">
      {steps.map((step, index) => {
        const badge = pluginActionVariant(step.action);
        return (
          <li
            key={`${step.instance_id}:${index}`}
            className="relative grid gap-2 rounded-lg bg-kumo-base p-3 ring ring-kumo-line"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="inline-flex size-5 items-center justify-center rounded-full bg-kumo-fill font-mono text-[11px] font-semibold text-kumo-default tabular-nums">
                  {index + 1}
                </span>
                <span className="font-mono text-xs font-semibold text-kumo-default">{step.instance_id}</span>
                <Badge variant="outline">{step.type}</Badge>
                <Badge variant={badge.variant} className={badge.warningText ? "text-kumo-default" : undefined}>
                  {step.action.replaceAll("_", " ")}
                </Badge>
                {step.local_status ? (
                  <Badge variant="secondary" className="font-mono tabular-nums">
                    HTTP {step.local_status}
                  </Badge>
                ) : null}
                {step.body_action && step.body_action !== "none" && (
                  <Badge variant="info">body {step.body_action}</Badge>
                )}
              </div>
              <span className="font-mono text-xs text-kumo-subtle tabular-nums">{formatMs(step.duration_ms)}</span>
            </div>

            {step.matched_scope && (
              <p className="text-xs text-kumo-subtle">
                Scope: <span className="font-mono text-kumo-default">{step.matched_scope}</span>
              </p>
            )}

            {step.rewritten_url && (
              <div className={`grid gap-1 ${codeBlock}`}>
                <div className="flex items-start gap-1.5 text-kumo-subtle">
                  <span className="shrink-0 font-semibold">Before:</span>
                  <span className="break-all">{originalUrl}</span>
                </div>
                <div className="flex items-start gap-1.5 text-kumo-default">
                  <ArrowRightIcon size={12} className="mt-0.5 shrink-0 text-kumo-info" aria-hidden />
                  <span className="break-all">{step.rewritten_url}</span>
                </div>
              </div>
            )}

            {step.header_changes && step.header_changes.length > 0 && (
              <div className="grid gap-1 border-t border-kumo-hairline pt-2">
                <span className="text-[11px] font-medium text-kumo-subtle">Header changes</span>
                <ul className="grid gap-1">
                  {step.header_changes.map((diff, diffIdx) => {
                    const diffVariant: BadgeVariant =
                      diff.action === "add" ? "success" : diff.action === "remove" ? "error" : "info";
                    const prefix = diff.action === "add" ? "+" : diff.action === "remove" ? "-" : "~";
                    return (
                      <li key={`${diff.side}:${diff.name}:${diffIdx}`} className="flex flex-wrap items-center gap-1.5 text-xs">
                        <Badge variant="secondary">{diff.side}</Badge>
                        <Badge variant={diffVariant} className="font-mono">
                          {prefix} {diff.action}
                        </Badge>
                        <span className="font-mono text-kumo-default">{diff.name}</span>
                      </li>
                    );
                  })}
                </ul>
              </div>
            )}

            {step.error && (
              <InlineNotice tone="error" className="text-xs">
                {step.error}
              </InlineNotice>
            )}
          </li>
        );
      })}
    </ol>
  );
}

function WebSocketGrpcPanel({ detail }: { detail: L7ExchangeDetail }) {
  const [selectedFrame, setSelectedFrame] = useState<L7WSFrame | null>(null);
  const frames = detail.ws_frames ?? [];
  const grpc = detail.grpc;

  useEffect(() => {
    setSelectedFrame(null);
  }, [detail.exchange.id]);

  return (
    <div className="grid gap-4">
      {grpc && (
        <section className={framed} aria-label="gRPC call details">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h4 className={groupLabel}>gRPC Metadata</h4>
            {grpc.status !== undefined && (
              <Badge
                variant={grpc.status === "0" || grpc.status.toUpperCase() === "OK" ? "success" : "error"}
                className="font-mono"
              >
                Grpc-Status: {grpc.status}
              </Badge>
            )}
          </div>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 text-xs sm:grid-cols-3">
            <div>
              <dt className="text-kumo-subtle">Service</dt>
              <dd className="mt-0.5 break-all font-mono font-medium">{grpc.service || "—"}</dd>
            </div>
            <div>
              <dt className="text-kumo-subtle">Method</dt>
              <dd className="mt-0.5 break-all font-mono font-medium">{grpc.method || "—"}</dd>
            </div>
            <div>
              <dt className="text-kumo-subtle">Encoding</dt>
              <dd className="mt-0.5 font-mono">{grpc.encoding || "identity"}</dd>
            </div>
            <div className="col-span-2 sm:col-span-3">
              <dt className="text-kumo-subtle">Grpc-Message</dt>
              <dd className="mt-0.5 break-all font-mono">{grpc.message || "—"}</dd>
            </div>
            <div>
              <dt className="text-kumo-subtle">Request frames</dt>
              <dd className="mt-0.5 font-mono tabular-nums">{grpc.request_frames.toLocaleString()}</dd>
            </div>
            <div>
              <dt className="text-kumo-subtle">Response frames</dt>
              <dd className="mt-0.5 font-mono tabular-nums">{grpc.response_frames.toLocaleString()}</dd>
            </div>
          </dl>
        </section>
      )}

      {(detail.exchange.kind === "websocket" || frames.length > 0) && (
        <section className="grid gap-3" aria-label="WebSocket frame timeline">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs tabular-nums">
            <span className={groupLabel}>WebSocket Frames</span>
            <span className="font-mono text-kumo-subtle">
              ↑ {(detail.ws_tx_frames ?? 0).toLocaleString()} ({bytes(detail.ws_tx_bytes ?? 0)}) · ↓{" "}
              {(detail.ws_rx_frames ?? 0).toLocaleString()} ({bytes(detail.ws_rx_bytes ?? 0)})
            </span>
          </div>
          {frames.length === 0 ? (
            <Empty size="sm" title="No frames captured" description="WebSocket upgraded, no frame metadata stored." />
          ) : (
            <div className="max-h-72 overflow-auto rounded-lg ring ring-kumo-hairline">
              <Table className="text-xs [&_td]:px-2.5 [&_td]:py-1.5 [&_th]:whitespace-nowrap [&_th]:px-2.5 [&_th]:py-1.5">
                <Table.Header variant="compact" sticky>
                  <Table.Row>
                    <Table.Head className="w-12">#</Table.Head>
                    <Table.Head className="w-16">Dir</Table.Head>
                    <Table.Head className="w-24">Time</Table.Head>
                    <Table.Head className="w-20">Opcode</Table.Head>
                    <Table.Head className="w-20 text-right">Length</Table.Head>
                    <Table.Head>Preview</Table.Head>
                  </Table.Row>
                </Table.Header>
                <Table.Body>
                  {frames.map(frame => {
                    const isSelected = selectedFrame?.seq === frame.seq && selectedFrame.direction === frame.direction;
                    return (
                      <Table.Row
                        key={`${frame.direction}:${frame.seq}`}
                        variant={isSelected ? "selected" : "default"}
                        className="cursor-pointer hover:bg-kumo-tint"
                        onClick={() => setSelectedFrame(isSelected ? null : frame)}
                      >
                        <Table.Cell className="font-mono tabular-nums text-kumo-subtle">{frame.seq}</Table.Cell>
                        <Table.Cell>
                          <span className="inline-flex items-center gap-1 font-mono font-medium">
                            {frame.direction === "tx" ? (
                              <ArrowUpIcon size={11} className="text-kumo-info" aria-hidden />
                            ) : (
                              <ArrowDownIcon size={11} className="text-kumo-success" aria-hidden />
                            )}
                            {frame.direction === "tx" ? "TX" : "RX"}
                          </span>
                        </Table.Cell>
                        <Table.Cell className="whitespace-nowrap font-mono tabular-nums text-kumo-subtle">
                          {formatTimeMs(frame.timestamp)}
                        </Table.Cell>
                        <Table.Cell>
                          <Badge variant="outline" className="font-mono">
                            {frame.opcode}
                          </Badge>
                        </Table.Cell>
                        <Table.Cell className="whitespace-nowrap text-right font-mono tabular-nums">
                          {bytes(frame.payload_len)}
                        </Table.Cell>
                        <Table.Cell className="max-w-xs truncate font-mono text-kumo-subtle">
                          {frame.preview || "—"}
                          {frame.truncated ? " …" : ""}
                        </Table.Cell>
                      </Table.Row>
                    );
                  })}
                </Table.Body>
              </Table>
            </div>
          )}

          {selectedFrame && selectedFrame.preview && (
            <PayloadViewer
              title={`Frame #${selectedFrame.seq} (${selectedFrame.direction.toUpperCase()} · ${selectedFrame.opcode})`}
              payload={{
                encoding: selectedFrame.encoding ?? "utf8",
                data: selectedFrame.preview,
                raw_bytes: selectedFrame.payload_len,
                captured_bytes: selectedFrame.preview.length,
                truncated: selectedFrame.truncated,
              }}
            />
          )}
        </section>
      )}
    </div>
  );
}

function TimingWaterfall({ timings, totalMs }: { timings: L7Timings; totalMs: number }) {
  const segments = useMemo(() => computeTimingSegments(timings, totalMs), [timings, totalMs]);
  if (!segments.length) {
    return <p className="text-xs text-kumo-subtle">No stage timing breakdown recorded.</p>;
  }
  return (
    <div className="grid gap-2">
      {segments.map(seg => (
        <div key={seg.key} className="grid grid-cols-[7.5rem_minmax(0,1fr)_4.75rem] items-center gap-2 text-xs">
          <span className="truncate text-kumo-subtle">{seg.label}</span>
          <svg
            viewBox="0 0 100 8"
            preserveAspectRatio="none"
            className="h-2.5 w-full overflow-hidden rounded-full bg-kumo-recessed"
            role="img"
            aria-label={`${seg.label}: ${formatMs(seg.ms)}`}
          >
            <rect x={seg.offsetPct} y={0} width={seg.widthPct} height={8} rx={2} className={seg.fillClass} />
          </svg>
          <span className="text-right font-mono tabular-nums text-kumo-default">{formatMs(seg.ms)}</span>
        </div>
      ))}
      <div className="flex items-center justify-between border-t border-kumo-hairline pt-2 text-xs">
        <span className="font-medium text-kumo-subtle">Total exchange duration</span>
        <span className="font-mono font-semibold tabular-nums text-kumo-default">{formatMs(totalMs)}</span>
      </div>
    </div>
  );
}

export interface UnifiedInspectorContentProps {
  flow: FlowRecord | null;
  exchange: L7Exchange | null;
  relatedExchanges: readonly L7Exchange[];
  mode: "drawer" | "split";
  initialTab?: InspectorTab;
  noMatchingFlow?: boolean;
  onSelectFlow?: (flow: FlowRecord) => void;
  onSelectExchange: (exchange: L7Exchange) => void;
  onFilterPatch: (patch: Partial<FlowFilter>) => void;
  onOpenExplain: OpenExplain;
  onClose: () => void;
}

export function UnifiedInspectorContent({
  flow,
  exchange,
  relatedExchanges,
  mode,
  initialTab,
  noMatchingFlow,
  onSelectFlow,
  onSelectExchange,
  onFilterPatch,
  onOpenExplain,
  onClose,
}: UnifiedInspectorContentProps) {
  const effectiveExchange = exchange ?? relatedExchanges[0] ?? null;
  const exchangeId = effectiveExchange?.id ?? null;
  const requestBodyAvailable = Boolean(effectiveExchange?.has_request_body);
  const responseBodyAvailable = Boolean(effectiveExchange?.has_response_body);
  const candidateFlowID = flow?.flow_id ?? effectiveExchange?.flow_id;
  const flowID = candidateFlowID === "0" ? null : candidateFlowID;
  const flowTargetKey = flow?.id ?? flowID;

  const [activeTab, setActiveTab] = useState<InspectorTab>(() =>
    initialTab ?? (exchange ? "request" : "overview"),
  );

  // Sync preferred tab when switching between flow-first vs L7-first selection.
  const prevSelectionKeyRef = useRef<string>("");
  useEffect(() => {
    const key = `${flow?.id ?? ""}|${exchange?.id ?? ""}|${initialTab ?? ""}`;
    if (key === prevSelectionKeyRef.current) return;
    prevSelectionKeyRef.current = key;
    if (initialTab) {
      setActiveTab(initialTab);
    } else if (exchange && !flow) {
      setActiveTab("request");
    } else if (!effectiveExchange) {
      setActiveTab("overview");
    }
  }, [flow, exchange, effectiveExchange, initialTab]);

  const detailReq = useRequest<L7ExchangeDetail>();
  const bodyReq = useRequest<L7BodyResponse>();
  const explainReq = useRequest<FlowExplainResponse>();
  const flowDetailReq = useRequest<FlowDetailResponse>();
  const [flowAgedOut, setFlowAgedOut] = useState(false);
  const [summaryOnlyId, setSummaryOnlyId] = useState<string | null>(null);
  const [keylogBusy, setKeylogBusy] = useState(false);
  const [exportError, setExportError] = useState<{ title: string; description: string } | null>(null);
  const [inspectHostBusy, setInspectHostBusy] = useState(false);
  const [inspectHostFeedback, setInspectHostFeedback] = useState<{ tone: "success" | "error"; text: string } | null>(null);
  const [copiedAction, setCopiedAction] = useState<"curl" | "raw" | null>(null);
  const [harBusy, setHarBusy] = useState(false);
  const [includeHarBodies, setIncludeHarBodies] = useState(false);
  const loadedBodyIdRef = useRef<string | null>(null);
  const loadedExplainKeyRef = useRef<string | null>(null);
  const flowSnapshotRef = useRef<FlowRecord | null>(flow);
  flowSnapshotRef.current = flow;
  const exchangeSnapshotRef = useRef(effectiveExchange);
  exchangeSnapshotRef.current = effectiveExchange;

  // Fetch L7 exchange detail whenever selected exchange ID changes.
  useEffect(() => {
    loadedBodyIdRef.current = null;
    setSummaryOnlyId(null);
    setExportError(null);
    setCopiedAction(null);
    setIncludeHarBodies(false);
    bodyReq.reset();
    if (!exchangeId) {
      detailReq.reset();
      return;
    }
    const op = detailReq.start();
    request<L7ExchangeDetail>(`/api/moon/l7/${encodeURIComponent(exchangeId)}`).then(op.resolve, err => {
      if (errorStatus(err) === 404 && op.current()) {
        setSummaryOnlyId(exchangeId);
        detailReq.reset();
      } else op.reject(err);
    });
    return op.cancel;
  }, [exchangeId, requestBodyAvailable, responseBodyAvailable, detailReq.start, detailReq.reset, bodyReq.reset]);

  // An exchange may outlive its parent flow in server history.
  useEffect(() => {
    loadedExplainKeyRef.current = null;
    explainReq.reset();
    setFlowAgedOut(false);
    if (!flowTargetKey) {
      flowDetailReq.reset();
      return;
    }
    const op = flowDetailReq.start();
    request<FlowDetailResponse>(`/api/moon/flows/${encodeURIComponent(flowTargetKey)}`).then(
      val => {
        if (op.current()) setFlowAgedOut(false);
        op.resolve(val);
      },
      err => {
        if (errorStatus(err) === 404) {
          if (op.current()) {
            setFlowAgedOut(true);
            flowDetailReq.reset();
          }
          return;
        }
        op.reject(err);
      },
    );
    return op.cancel;
  }, [flowTargetKey, explainReq.reset, flowDetailReq.start, flowDetailReq.reset]);

  const detail = detailReq.value && detailReq.value.exchange.id === exchangeId ? detailReq.value : null;
  const activeExchange = detail?.exchange ?? effectiveExchange;
  const bodyData = bodyReq.value && bodyReq.value.id === exchangeId ? bodyReq.value : null;
  const hasAnyBody = requestBodyAvailable || responseBodyAvailable || Boolean(activeExchange?.has_request_body || activeExchange?.has_response_body);

  const flowDetailData =
    flowDetailReq.value &&
    ((flow && flowDetailReq.value.flow?.id === flow.id) ||
      (flowID && flowDetailReq.value.flow?.flow_id === flowID))
      ? flowDetailReq.value
      : null;

  const explainData =
    explainReq.value &&
    ((flow && explainReq.value.flow?.id === flow.id) ||
      (flowID && (!explainReq.value.flow || explainReq.value.flow.flow_id === flowID)))
      ? explainReq.value
      : null;

  const activeFlow = [flow, flowDetailData?.flow, explainData?.flow].reduce<FlowRecord | null>(
    (latest, candidate) =>
      candidate && (!latest || Date.parse(candidate.updated_at) > Date.parse(latest.updated_at))
        ? candidate
        : latest,
    null,
  );
  const filterDomain = activeFlow?.domain?.trim() || activeFlow?.sni?.trim() || activeExchange?.host?.trim() || activeExchange?.sni?.trim();
  const hasFlowKeylog = activeFlow?.has_keylog || flowDetailData?.keylog?.available;
  const inbound = !!activeFlow && isInboundFlow(activeFlow);
  const canReplay = !!activeFlow && !inbound;
  const missingParent = flowAgedOut && !activeFlow;
  const keylogFilter = flowID && hasFlowKeylog ? { flow_id: flowID }
    : detail?.exchange.tls_client_random ? { client_random: detail.exchange.tls_client_random } : null;
  const hasFramesTab = Boolean(
    activeExchange?.kind === "websocket" ||
      activeExchange?.kind === "grpc" ||
      detail?.grpc ||
      (detail?.ws_frames && detail.ws_frames.length > 0),
  );

  useEffect(() => {
    if (activeTab === "frames" && !hasFramesTab) setActiveTab(activeExchange ? "request" : "overview");
    if (!activeExchange && activeTab !== "overview" && activeTab !== "context") setActiveTab("overview");
  }, [activeTab, hasFramesTab, activeExchange]);

  // Lazy-fetch body when Request/Response tab is active.
  const loadExchangeBody = useCallback(
    (id: string, force = false) => {
      if (!force && loadedBodyIdRef.current === id) return;
      loadedBodyIdRef.current = id;
      const op = bodyReq.start();
      request<L7BodyResponse>(`/api/moon/l7/${encodeURIComponent(id)}/body`).then(op.resolve, err => {
        if (op.current()) loadedBodyIdRef.current = null;
        op.reject(err);
      });
    },
    [bodyReq.start],
  );

  useEffect(() => {
    if (!exchangeId || activeExchange?.id !== exchangeId) return;
    if (activeTab !== "request" && activeTab !== "response") return;
    if (!hasAnyBody || summaryOnlyId === exchangeId) return;
    if (loadedBodyIdRef.current === exchangeId) return;
    loadExchangeBody(exchangeId);
  }, [exchangeId, requestBodyAvailable, responseBodyAvailable, activeExchange?.id, hasAnyBody, summaryOnlyId, activeTab, loadExchangeBody]);

  // Lazy-fetch flow explain when Overview tab is active.
  // If /api/moon/flows/<id>/explain returns 404 (evicted while paused), automatically fall back
  // to POST /api/diagnostics/explain populated from the captured flow snapshot!
  const runFlowExplain = useCallback(
    (target: string, force = false) => {
      if (!force && loadedExplainKeyRef.current === target) return;
      loadedExplainKeyRef.current = target;
      const op = explainReq.start();
      request<FlowExplainResponse>(`/api/moon/flows/${encodeURIComponent(target)}/explain`, "POST", {
        detail: "predicates",
      }).then(op.resolve, err => {
        const snap = flowSnapshotRef.current;
        if (!op.current()) return;
        if (errorStatus(err) === 404) {
          setFlowAgedOut(true);
          const fallbackReq = observedExplainRequest(snap, exchangeSnapshotRef.current, false);
          if (!snap || !fallbackReq) {
            explainReq.reset();
            return;
          }
          request<ExplainResponse>("/api/diagnostics/explain", "POST", fallbackReq).then(
            diag => {
              const origGen = snap.rule?.generation ?? diag.generation;
              op.resolve({
                schema: 1,
                flow_id: snap.id,
                flow: snap,
                original_generation: origGen,
                current_generation: diag.generation,
                drifted: origGen !== diag.generation,
                original_rule: snap.rule,
                explain: diag,
              });
            },
            fallbackErr => {
              if (op.current()) loadedExplainKeyRef.current = null;
              op.reject(fallbackErr);
            },
          );
          return;
        }
        loadedExplainKeyRef.current = null;
        op.reject(err);
      });
    },
    [explainReq.start, explainReq.reset],
  );

  useEffect(() => {
    if (!flowTargetKey || !canReplay || activeTab !== "overview") return;
    runFlowExplain(flowTargetKey);
  }, [flowTargetKey, canReplay, activeTab, runFlowExplain]);

  function openObservedExplain(field?: string, ip?: string) {
    const request = observedExplainRequest(activeFlow, activeExchange ?? flowDetailData?.l7_exchanges?.[0], !explainData?.drifted);
    if (!request) return;
    if (mode === "drawer") onClose();
    onOpenExplain({ request, field, ip });
  }

  async function handleDownloadKeylog() {
    if (keylogBusy) return;
    if (!keylogFilter) return;
    setKeylogBusy(true);
    setExportError(null);
    try {
      const filename = keylogFilter.flow_id ? `dae-flow-${flowID}.keylog` : `dae-exchange-${exchangeId}.keylog`;
      await downloadKeylog(keylogFilter, filename);
    } catch (err) {
      setExportError({ title: "Keylog export failed", description: errorMessage(err) });
    } finally {
      setKeylogBusy(false);
    }
  }

  async function handleInspectHost() {
    if (!filterDomain || inspectHostBusy) return;
    setInspectHostBusy(true);
    setInspectHostFeedback(null);
    try {
      const updated = await updateInspectHost(filterDomain, "add", true);
      setInspectHostFeedback({
        tone: "success",
        text: updated.active
          ? `Added ${filterDomain} to L7 Inspect.`
          : `Added ${filterDomain} to L7 Inspect rules (MITM inactive).`,
      });
    } catch (err) {
      setInspectHostFeedback({ tone: "error", text: errorMessage(err) });
    } finally {
      setInspectHostBusy(false);
    }
  }

  const requestBody = bodyData?.request;
  // WebSocket byte counts include messages sent after the HTTP upgrade.
  const needsRequestBody = activeExchange?.has_request_body ||
    (activeExchange && activeExchange.kind !== "websocket" && activeExchange.request_bytes > 0);
  const copyLoading = detailReq.pending || (activeExchange?.has_request_body && bodyReq.pending);
  const decodedGrpcRequest = activeExchange?.kind === "grpc" && requestBody?.decoded;
  const incompleteHead = detail && (!detail.exchange.url || detail.request_head_incomplete);
  const copyReady = detail && !incompleteHead && !copyLoading && !decodedGrpcRequest &&
    !detail.request_body_truncated && !detail.request_body_omitted && !requestBody?.truncated &&
    (!needsRequestBody || Boolean(requestBody?.data));
  const copyHint = copyLoading ? "Waiting for request headers and body to finish loading…"
    : copyReady ? undefined : "Copy requires the complete captured request target, headers, and body.";
  const downloadRaw = useMemo(() => needsBinaryRequestDownload(bodyData?.request), [bodyData?.request]);

  async function handleCopyExchange(kind: "curl" | "raw") {
    if (!activeExchange || !copyReady) return;
    const message =
      kind === "curl"
        ? buildCurlCommand(activeExchange, detail?.request_headers ?? [], bodyData?.request)
        : buildRawHttpRequest(activeExchange, detail?.request_headers ?? [], bodyData?.request);
    try {
      if (message instanceof Blob) {
        triggerBlobDownload(message, `dae-request-${activeExchange.id}.http`);
        return;
      }
      await navigator.clipboard.writeText(message);
      setCopiedAction(kind);
      setTimeout(() => setCopiedAction(prev => (prev === kind ? null : prev)), 1800);
    } catch {
      // Clipboard may be unavailable in restricted contexts.
    }
  }

  async function handleExportHar() {
    if (!activeExchange || harBusy) return;
    setHarBusy(true);
    setIncludeHarBodies(false);
    setExportError(null);
    try {
      await downloadServerL7Export([activeExchange.id], "har", includeHarBodies);
    } catch (err) {
      setExportError({ title: "HAR export failed", description: errorMessage(err) });
    } finally {
      setHarBusy(false);
    }
  }

  const tabs = useMemo(() => {
    const items: { value: InspectorTab; label: string }[] = [
      { value: "overview", label: "Overview & Explain" },
    ];
    if (flowTargetKey) {
      items.push({
        value: "context",
        label: "DNS & Context",
      });
    }
    if (activeExchange) {
      const pluginCount = detail?.plugin_steps?.length ?? 0;
      items.push(
        { value: "request", label: "Request" },
        { value: "response", label: "Response" },
        { value: "mutations", label: pluginCount > 0 ? `Mutations (${pluginCount})` : "Mutations" },
      );
      if (hasFramesTab) {
        items.push({
          value: "frames",
          label: activeExchange.kind === "grpc" || detail?.grpc ? "gRPC" : "WebSocket",
        });
      }
      items.push({ value: "tls", label: "TLS" });
    }
    return items;
  }, [flowTargetKey, activeExchange, detail?.plugin_steps?.length, detail?.grpc, hasFramesTab]);

  // Cycle inspector tabs with [ and ] when not typing in an input.
  useEffect(() => {
    if (tabs.length < 2) return;
    const onKey = (e: KeyboardEvent) => {
      if ((e.key !== "[" && e.key !== "]") || e.metaKey || e.ctrlKey || e.altKey || e.isComposing) return;
      const target = e.target;
      if (target instanceof Element && target.closest("input, textarea, select, [contenteditable]")) return;
      const idx = tabs.findIndex(t => t.value === activeTab);
      if (idx < 0) return;
      e.preventDefault();
      const next = tabs[(idx + (e.key === "]" ? 1 : -1) + tabs.length) % tabs.length]!;
      setActiveTab(next.value);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [tabs, activeTab]);

  useEffect(() => {
    setInspectHostFeedback(null);
    setCopiedAction(null);
  }, [flowTargetKey, exchangeId]);

  if (!activeFlow && !activeExchange) {
    return (
      <div className="grid flex-1 place-content-center justify-items-center gap-3 p-6">
        <Empty
          size="sm"
          title={noMatchingFlow ? "No matching flow in the traffic log" : "Select a flow or L7 exchange"}
          description={noMatchingFlow
            ? "Select a captured row or continue collecting traffic."
            : "Select a traffic row or L7 exchange to inspect its routing and captured details."}
        />
        <Button type="button" size="sm" variant="secondary" onClick={onClose}>Close inspector</Button>
      </div>
    );
  }

  const destDisplay = activeFlow
    ? formatEndpoint(activeFlow.dest_ip, activeFlow.dest_port, activeFlow.domain || activeFlow.sni)
    : activeExchange?.host ?? "";
  const verdictMeta = activeFlow ? VERDICT_BADGE_META[activeFlow.verdict] : null;
  const statusInfo = activeExchange ? classifyStatus(activeExchange.status, activeExchange.outcome) : null;
  const fallbackExchange = activeExchange ?? flowDetailData?.l7_exchanges?.[0] ?? null;
  const resolvedOutbound =
    activeFlow?.outbound ||
    fallbackExchange?.upstream?.outbound ||
    (fallbackExchange?.upstream?.direct ? "direct" : undefined) ||
    (fallbackExchange?.local_response ? "Local response (plugin)" : undefined);
  const resolvedNode = activeFlow?.node_name || fallbackExchange?.upstream?.dialer || undefined;
  const upstreamTarget = fallbackExchange?.upstream?.target?.trim() || undefined;
  const destIPEndpoint = activeFlow ? formatEndpoint(activeFlow.dest_ip, activeFlow.dest_port) : "";
  const showViaTarget =
    Boolean(upstreamTarget) &&
    upstreamTarget !== destDisplay &&
    upstreamTarget !== destIPEndpoint;
  const matchedRule = explainData?.original_rule ?? activeFlow?.rule;
  const isMitmRuntimeRule =
    Boolean(matchedRule?.policy) &&
    !matchedRule?.expression &&
    (activeFlow?.verdict === "mitm" || Boolean(fallbackExchange?.plugin_mutated));

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {/* Header */}
      <div className="grid gap-2 border-b border-kumo-hairline px-4 py-3">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5">
              {activeExchange ? (
                <>
                  <span className="font-mono text-xs font-bold text-kumo-default">{activeExchange.method}</span>
                  {statusInfo && (
                    <Badge
                      variant={statusInfo.variant}
                      className={`font-mono tabular-nums ${statusInfo.warningText ? "text-kumo-default" : ""}`}
                    >
                      {statusInfo.label}
                    </Badge>
                  )}
                  <Badge variant="outline" className="font-mono">
                    {formatProtocolLabel(activeExchange)}
                  </Badge>
                  <span className="truncate font-mono text-sm font-semibold text-kumo-default">
                    {activeExchange.host}
                  </span>
                </>
              ) : (
                <span className="truncate font-mono text-sm font-semibold text-kumo-default">{destDisplay}</span>
              )}
              {activeFlow && verdictMeta && (
                <Badge
                  variant={verdictMeta.variant}
                  className={verdictMeta.warningText ? "text-kumo-default" : undefined}
                >
                  {activeFlow.verdict}
                </Badge>
              )}
              {activeFlow && <Badge variant="secondary">{activeFlow.datapath}</Badge>}
            </div>

            <p className="mt-1 font-mono text-[11px] text-kumo-subtle tabular-nums">
              {flowID && `Flow #${flowID}`}
              {activeFlow && ` · ${activeFlow.protocol.toUpperCase()}v${activeFlow.ip_version} · ${activeFlow.last_seen_only ? "last seen · final state unknown" : activeFlow.state}`}
              {activeExchange && ` · ${formatMs(activeExchange.duration_ms)}`}
            </p>
          </div>

          <div className="flex shrink-0 items-center gap-1">
            <Button
              type="button"
              size="sm"
              variant="ghost"
              aria-label={mode === "drawer" ? "Close flow drawer" : "Close inspector"}
              className="any-pointer-coarse:min-h-11 any-pointer-coarse:min-w-11"
              onClick={onClose}
            >
              <XIcon size={15} aria-hidden />
            </Button>
          </div>
        </div>

        {activeExchange && (
          <div className="min-w-0">
            <InlineCopyText
              truncate
              value={activeExchange.url || `${activeExchange.scheme}://${activeExchange.host}${activeExchange.path}`}
              labels={{ copyAction: "Copy request URL", copied: "Copied URL" }}
            >
              {activeExchange.url || `${activeExchange.scheme}://${activeExchange.host}${activeExchange.path}`}
            </InlineCopyText>
          </div>
        )}

        {/* Linked L7 exchanges switcher when a flow has multiple HTTP/WS/gRPC exchanges */}
        {relatedExchanges.length > 1 && (
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            <span className="shrink-0 text-kumo-subtle">L7 ({relatedExchanges.length}):</span>
            {relatedExchanges.slice(0, 6).map(item => {
              const isCur = item.id === activeExchange?.id;
              const st = classifyStatus(item.status, item.outcome);
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelectExchange(item)}
                  className={`inline-flex max-w-56 cursor-pointer items-center gap-1.5 rounded px-2 py-0.5 font-mono whitespace-nowrap transition-colors ${
                    isCur
                      ? "bg-kumo-brand text-white"
                      : "bg-kumo-recessed text-kumo-default hover:bg-kumo-tint"
                  }`}
                >
                  <span className="shrink-0 font-semibold">{item.method}</span>
                  <span className="shrink-0 opacity-85">{st.label}</span>
                  <span className="min-w-0 truncate opacity-85">{item.path}</span>
                </button>
              );
            })}
          </div>
        )}

        <Tabs
          variant="underline"
          size="sm"
          value={activeTab}
          onValueChange={next => setActiveTab(next as InspectorTab)}
          tabs={tabs}
        />
      </div>

      {/* Scrollable Body */}
      <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-4">
        {exportError && (
          <div className="mb-3">
            <StatusBanner tone="error" title={exportError.title} description={exportError.description} />
          </div>
        )}

        {flowAgedOut && (activeTab === "overview" || activeTab === "context") && (
          <p className="mb-3 rounded-md bg-kumo-recessed/70 px-2.5 py-1.5 text-xs text-kumo-subtle ring-1 ring-kumo-hairline">
            {missingParent ? "The parent flow is no longer in server history." : "Showing the captured snapshot of this expired flow."}
          </p>
        )}

        {activeTab === "overview" && (
          <div className="inspector-overview grid gap-4">
            {/* Quick action buttons */}
            <div className="flex flex-wrap gap-2">
              {activeFlow && (activeFlow.mac || activeFlow.source_ip) && (
                <Button
                  type="button"
                  size="sm"
                  onClick={() => {
                    onFilterPatch({ device_ids: [activeFlow.mac || activeFlow.source_ip] });
                    if (mode === "drawer") onClose();
                  }}
                >
                  <FunnelIcon size={13} aria-hidden />
                  Filter device
                </Button>
              )}
              {filterDomain && (
                <>
                  <Button
                    type="button"
                    size="sm"
                    onClick={() => {
                      onFilterPatch({
                        domains: [exactDomainFilter(filterDomain)],
                      });
                      if (mode === "drawer") onClose();
                    }}
                  >
                    <FunnelIcon size={13} aria-hidden />
                    Filter domain
                  </Button>
                  <Button
                    id="inspector-inspect-host"
                    type="button"
                    size="sm"
                    variant="secondary"
                    disabled={inspectHostBusy}
                    onClick={() => void handleInspectHost()}
                    title={`Add ${filterDomain} to runtime L7 inspection`}
                  >
                    <EyeIcon size={13} aria-hidden />
                    {inspectHostBusy ? "Adding…" : "Inspect L7"}
                  </Button>
                </>
              )}
              {keylogFilter && (
                <Button type="button" size="sm" disabled={keylogBusy} onClick={() => void handleDownloadKeylog()}>
                  <KeyIcon size={13} aria-hidden />
                  {keylogBusy ? "Exporting…" : "Download .keylog"}
                </Button>
              )}
              {flowTargetKey && canReplay && (
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  disabled={explainReq.pending}
                  onClick={() => runFlowExplain(flowTargetKey, true)}
                >
                  <ArrowsClockwiseIcon size={13} aria-hidden />
                  Replay Explain
                </Button>
              )}
              {(canReplay || !flowTargetKey) && (
                <Button type="button" size="sm" variant="secondary" onClick={() => openObservedExplain()}>
                  <ArrowSquareOutIcon size={13} aria-hidden />
                  Open in Explain
                </Button>
              )}
            </div>

            {inspectHostFeedback && (
              <InlineNotice tone={inspectHostFeedback.tone} className="text-xs">
                {inspectHostFeedback.text}
              </InlineNotice>
            )}

            {activeFlow?.error && (
              <StatusBanner
                tone="error"
                title="Connection error"
                description={activeFlow.error}
              />
            )}

            {activeFlow && (
              <section className={`${framed} inspector-connection`} aria-label="Connection metadata">
                <h3 className={`mb-2.5 ${groupLabel}`}>Connection</h3>
                <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs sm:grid-cols-3">
                  <div className="min-w-0">
                    <dt className="text-kumo-subtle">Source</dt>
                    <dd className="truncate font-mono">{formatEndpoint(activeFlow.source_ip, activeFlow.source_port)}</dd>
                    {!inbound && activeFlow.hostname && <dd className="truncate text-kumo-subtle">{activeFlow.hostname}</dd>}
                  </div>
                  <div className="min-w-0">
                    <dt className="text-kumo-subtle">Destination</dt>
                    <dd className="truncate font-mono">{formatEndpoint(activeFlow.dest_ip, activeFlow.dest_port)}</dd>
                    {inbound && (activeFlow.hostname || activeFlow.process_name) && <dd className="truncate text-kumo-subtle">{activeFlow.hostname || activeFlow.process_name}</dd>}
                    {(activeFlow.domain || activeFlow.sni) && (
                      <dd className="truncate font-mono text-kumo-subtle">{activeFlow.domain || activeFlow.sni}</dd>
                    )}
                  </div>
                  <div className="min-w-0">
                    <dt className="text-kumo-subtle">Outbound / Node</dt>
                    <dd className="truncate font-medium">{resolvedOutbound || "—"}</dd>
                    {resolvedNode && <dd className="truncate text-kumo-subtle">{resolvedNode}</dd>}
                    {showViaTarget && (
                      <dd className="truncate font-mono text-kumo-subtle" title={upstreamTarget}>
                        via {upstreamTarget}
                      </dd>
                    )}
                  </div>
                  <div className="min-w-0">
                    <dt className="text-kumo-subtle">Identity</dt>
                    <dd className="truncate font-mono">
                      {activeFlow.mac ||
                        (activeFlow.process_name ? `${activeFlow.process_name} (${activeFlow.pid ?? 0})` : activeFlow.origin || "—")}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-kumo-subtle">GeoIP</dt>
                    <dd className="truncate">
                      {activeFlow.dest_geo?.country_name || activeFlow.dest_geo?.country_code || "—"}
                      {activeFlow.dest_geo?.city ? ` · ${activeFlow.dest_geo.city}` : ""}
                    </dd>
                    {activeFlow.dest_geo?.asn && (
                      <dd className="truncate text-kumo-subtle">
                        AS{activeFlow.dest_geo.asn} {activeFlow.dest_geo.as_org || ""}
                      </dd>
                    )}
                  </div>
                  <div className="min-w-0">
                    <dt className="text-kumo-subtle">Transfer & Duration</dt>
                    <dd className="font-mono tabular-nums">
                      ↑ {bytes(activeFlow.upload_bytes)} · ↓ {bytes(activeFlow.download_bytes)}
                    </dd>
                    <dd className="font-mono tabular-nums text-kumo-subtle">
                      {formatDuration(activeFlow.duration_ms)}
                      {(activeFlow.upload_rate_bps ?? 0) + (activeFlow.download_rate_bps ?? 0) > 0
                        ? ` · ${rate((activeFlow.upload_rate_bps ?? 0) + (activeFlow.download_rate_bps ?? 0))}`
                        : ""}
                    </dd>
                  </div>
                  {(activeFlow.dial_ms != null || activeFlow.dns_ms != null || activeFlow.ttfb_ms != null) && (
                    <div className="min-w-0">
                      <dt className="text-kumo-subtle">Latency</dt>
                      <dd className="font-mono tabular-nums text-kumo-default">
                        {[
                          activeFlow.dns_ms != null ? `DNS ${formatMs(activeFlow.dns_ms)}` : "",
                          activeFlow.dial_ms != null ? `Dial ${formatMs(activeFlow.dial_ms)}` : "",
                          activeFlow.ttfb_ms != null ? `TTFB ${formatMs(activeFlow.ttfb_ms)}` : "",
                        ]
                          .filter(Boolean)
                          .join(" · ")}
                      </dd>
                    </div>
                  )}
                  {(activeFlow.tls_version || activeFlow.tls_cipher) && (
                    <div className="min-w-0 sm:col-span-2">
                      <dt className="text-kumo-subtle">TLS</dt>
                      <dd className="truncate font-mono text-kumo-default">
                        {[activeFlow.tls_version, activeFlow.tls_cipher].filter(Boolean).join(" · ")}
                      </dd>
                    </div>
                  )}
                </dl>
              </section>
            )}

            {explainData?.drifted && (
              <StatusBanner
                tone="warning"
                title="Configuration reloaded since this flow started"
                description={`Flow matched under generation ${explainData.original_generation}; live policy replay reflects generation ${explainData.current_generation}.`}
              />
            )}

            {matchedRule && (
              <section className={`${framed} inspector-captured-rule`} aria-label="Captured rule at decision time">
                <h3 className={`mb-1.5 ${groupLabel}`}>Matched rule at decision time</h3>
                <p className="mb-1.5 text-xs text-kumo-subtle">
                  Policy:{" "}
                  <span className="font-mono text-kumo-default">
                    {matchedRule.policy || "—"}
                  </span>
                  {matchedRule.rule_id && (
                    <>
                      {" · "}Rule ID:{" "}
                      <span className="font-mono text-kumo-default">
                        {matchedRule.rule_id}
                      </span>
                    </>
                  )}
                </p>
                {matchedRule.expression ? (
                  <code className={`block break-all whitespace-pre-wrap ${codeBlock}`}>
                    {matchedRule.expression}
                  </code>
                ) : isMitmRuntimeRule ? (
                  <p className="text-xs text-kumo-subtle">
                    Intercepted by MITM plugin before static route selection; upstream is decided per request at runtime.
                  </p>
                ) : null}
              </section>
            )}

            {inbound && <p className="text-xs text-kumo-subtle">Explain supports outbound traffic only. This view shows the recorded inbound path.</p>}
            {canReplay && (
              <section aria-label="Policy explanation" className="grid gap-2 border-t border-kumo-line/70 pt-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className={groupLabel}>Live Policy Replay (Static Dry-Run)</h3>
                </div>
                {explainReq.pending && <p className="text-xs text-kumo-subtle">Running live rule explanation…</p>}
                {explainReq.error && (
                  <StatusBanner tone="error" title="Could not explain this flow" description={explainReq.error} />
                )}
                {explainData?.explain && (
                  <>
                    {(!explainData.explain.current.decision.complete ||
                      explainData.explain.current.decision.verdict === "undetermined") && (
                      <p className="rounded-md bg-kumo-recessed/75 px-2.5 py-1.5 text-xs text-kumo-subtle ring-1 ring-kumo-hairline">
                        Static dry-run does not execute runtime MITM/script plugins or dynamic sniffing — the actual runtime route taken by this flow is shown in Connection above.
                      </p>
                    )}
                    <Explanation
                      response={explainData.explain}
                      kind="flow"
                      target={destDisplay}
                      onEdit={field => openObservedExplain(field)}
                      onUseIP={ip => openObservedExplain("ip", ip)}
                    />
                  </>
                )}
              </section>
            )}
          </div>
        )}

        {activeTab === "context" && flowTargetKey && !missingParent && (
          <FlowCorrelationPanel
            flow={activeFlow}
            detail={flowDetailData}
            loading={flowDetailReq.pending}
            error={flowDetailReq.error}
            keylogBusy={keylogBusy}
            onDownloadKeylog={() => void handleDownloadKeylog()}
            onSelectFlow={onSelectFlow}
            onFilterPatch={onFilterPatch}
            onCloseIfDrawer={mode === "drawer" ? onClose : undefined}
          />
        )}

        {exchangeId && summaryOnlyId === exchangeId && (activeTab === "request" || activeTab === "response") && (
          <p className="text-xs text-kumo-subtle">This tab has the exchange summary. The router has no stored capture for this exchange.</p>
        )}
        {activeTab === "request" && activeExchange && (
          <div className="grid gap-4">
            <div className="flex flex-wrap items-center gap-1.5">
              <Button
                id="inspector-copy-curl"
                type="button"
                size="sm"
                variant="secondary"
                disabled={!copyReady}
                title={copyHint}
                onClick={() => void handleCopyExchange("curl")}
              >
                {copiedAction === "curl" ? <CheckIcon size={13} aria-hidden /> : <TerminalWindowIcon size={13} aria-hidden />}
                {copiedAction === "curl" ? "Copied cURL" : copyLoading ? "Loading cURL…" : "Copy cURL"}
              </Button>
              <Button
                id="inspector-copy-raw"
                type="button"
                size="sm"
                variant="secondary"
                disabled={!copyReady}
                title={copyHint}
                onClick={() => void handleCopyExchange("raw")}
              >
                {downloadRaw ? <DownloadSimpleIcon size={13} aria-hidden /> : copiedAction === "raw" ? <CheckIcon size={13} aria-hidden /> : <CopyIcon size={13} aria-hidden />}
                {copyLoading ? "Loading HTTP…" : downloadRaw ? "Download Raw HTTP" : copiedAction === "raw" ? "Copied HTTP" : "Copy Raw HTTP"}
              </Button>
              <Button
                id="inspector-export-har"
                type="button"
                size="sm"
                variant="ghost"
                disabled={harBusy}
                onClick={() => void handleExportHar()}
              >
                <DownloadSimpleIcon size={13} aria-hidden />
                {harBusy ? "Exporting…" : "Export HAR"}
              </Button>
              <label className="inline-flex items-center gap-1.5 text-xs text-kumo-subtle">
                <input type="checkbox" checked={includeHarBodies} onChange={event => setIncludeHarBodies(event.target.checked)} disabled={harBusy} />
                Include captured bodies
              </label>
            </div>
            {incompleteHead && <p className="text-xs text-kumo-subtle">The full request target and headers were not retained for replay.</p>}
            {decodedGrpcRequest && <p className="text-xs text-kumo-subtle">Request replay requires the original gRPC frames. This capture provides decoded messages only.</p>}
            {detailReq.pending && !detail && <p className="text-xs text-kumo-subtle">Loading exchange details…</p>}
            {detailReq.error && (
              <StatusBanner tone="error" title="Could not load exchange details" description={detailReq.error} />
            )}
            <HeaderTable
              title="Request Headers"
              headers={detail?.request_headers ?? []}
              emptyLabel={detailReq.pending ? "Loading headers…" : "No request headers recorded."}
            />
            <PayloadViewer
              title="Request Body"
              payload={bodyData?.request}
              loading={bodyReq.pending}
              error={bodyReq.error}
              truncated={detail?.request_body_truncated}
              omittedReason={detail?.request_body_omitted}
              hasBody={activeExchange.has_request_body}
              onLoadBody={() => loadExchangeBody(activeExchange.id, true)}
            />
          </div>
        )}

        {activeTab === "response" && activeExchange && (
          <div className="grid gap-4">
            {activeExchange.error && (
              <StatusBanner tone="error" title="Exchange error" description={activeExchange.error} />
            )}
            <HeaderTable
              title="Response Headers"
              headers={detail?.response_headers ?? []}
              emptyLabel={detailReq.pending ? "Loading headers…" : "No response headers recorded."}
            />
            {detail?.response_trailers && detail.response_trailers.length > 0 && (
              <HeaderTable title="Response Trailers" headers={detail.response_trailers} />
            )}
            <PayloadViewer
              title="Response Body"
              payload={bodyData?.response}
              loading={bodyReq.pending}
              error={bodyReq.error}
              truncated={detail?.response_body_truncated}
              omittedReason={detail?.response_body_omitted}
              hasBody={activeExchange.has_response_body}
              onLoadBody={() => loadExchangeBody(activeExchange.id, true)}
            />
          </div>
        )}

        {activeTab === "mutations" && activeExchange && (
          <MutationsTimeline steps={detail?.plugin_steps ?? []} originalUrl={activeExchange.url} />
        )}

        {activeTab === "frames" && detail && <WebSocketGrpcPanel detail={detail} />}

        {activeTab === "tls" && activeExchange && (
          <div className="grid gap-4">
            <section className={framed} aria-label="TLS and connection identity">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <h4 className={groupLabel}>TLS & Authority</h4>
                <Button
                  id="inspect-download-flow-keylog"
                  type="button"
                  size="sm"
                  variant="secondary"
                  disabled={keylogBusy || !keylogFilter}
                  onClick={() => void handleDownloadKeylog()}
                >
                  <KeyIcon size={13} aria-hidden />
                  {keylogBusy ? "Exporting…" : "Download Flow .keylog"}
                </Button>
              </div>
              <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 text-xs">
                <div className="min-w-0">
                  <dt className="text-kumo-subtle">SNI</dt>
                  <dd className="mt-0.5 truncate font-mono text-kumo-default">{activeExchange.sni || "—"}</dd>
                </div>
                <div className="min-w-0">
                  <dt className="text-kumo-subtle">ALPN</dt>
                  <dd className="mt-0.5 font-mono text-kumo-default">{activeExchange.alpn || "—"}</dd>
                </div>
                <div className="min-w-0">
                  <dt className="text-kumo-subtle">Connection Host</dt>
                  <dd className="mt-0.5 truncate font-mono text-kumo-default">
                    {activeExchange.connection_host || activeExchange.host || "—"}
                  </dd>
                </div>
                <div className="min-w-0">
                  <dt className="text-kumo-subtle">Request Authority</dt>
                  <dd className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-kumo-default">
                    <span className="truncate">{activeExchange.request_authority || activeExchange.host || "—"}</span>
                    {activeExchange.coalesced && <Badge variant="info">Coalesced</Badge>}
                  </dd>
                </div>
                <div className="col-span-2 min-w-0">
                  <dt className="text-kumo-subtle">TLS ClientRandom</dt>
                  <dd className="mt-0.5 min-w-0">
                    {activeExchange.tls_client_random ? (
                      <InlineCopyText
                        truncate
                        value={activeExchange.tls_client_random}
                        labels={{ copyAction: "Copy TLS ClientRandom", copied: "Copied ClientRandom" }}
                      >
                        {activeExchange.tls_client_random}
                      </InlineCopyText>
                    ) : (
                      <span className="font-mono text-kumo-subtle">—</span>
                    )}
                  </dd>
                </div>
              </dl>
            </section>

            {activeExchange.upstream && (
              <section className={framed} aria-label="Upstream routing">
                <h4 className={`mb-2.5 ${groupLabel}`}>Upstream</h4>
                <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 text-xs">
                  <div className="min-w-0">
                    <dt className="text-kumo-subtle">Outbound</dt>
                    <dd className="mt-0.5 flex flex-wrap items-center gap-1.5 font-medium text-kumo-default">
                      <span>{activeExchange.upstream.outbound || "—"}</span>
                      {activeExchange.upstream.direct && <Badge variant="secondary">Direct</Badge>}
                      {activeExchange.upstream.reused && <Badge variant="outline">Reused</Badge>}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-kumo-subtle">Dialer</dt>
                    <dd className="mt-0.5 truncate font-mono text-kumo-default">
                      {activeExchange.upstream.dialer || "—"}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-kumo-subtle">Target</dt>
                    <dd className="mt-0.5 truncate font-mono text-kumo-default">
                      {activeExchange.upstream.target || "—"}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-kumo-subtle">Policy / Mark</dt>
                    <dd className="mt-0.5 font-mono text-kumo-default">
                      {activeExchange.upstream.policy || "—"}
                      {activeExchange.upstream.mark ? ` · mark ${activeExchange.upstream.mark}` : ""}
                    </dd>
                  </div>
                </dl>
              </section>
            )}

            <section className={framed} aria-label="Timing waterfall">
              <h4 className={`mb-2.5 ${groupLabel}`}>Timing Waterfall</h4>
              <TimingWaterfall timings={detail?.timings ?? {}} totalMs={activeExchange.duration_ms} />
            </section>
          </div>
        )}
      </div>
    </div>
  );
}

export interface UnifiedInspectorDrawerProps extends Omit<UnifiedInspectorContentProps, "mode"> {
  open: boolean;
}

export function UnifiedInspectorDrawer({ open, ...props }: UnifiedInspectorDrawerProps) {
  return (
    <Drawer.Root
      open={open}
      onOpenChange={next => {
        if (!next) props.onClose();
      }}
      swipeDirection="right"
    >
      <Drawer.Portal>
        <Drawer.Backdrop className="fixed inset-0 z-40 bg-black/35 transition-opacity duration-150 data-ending-style:opacity-0 data-starting-style:opacity-0" />
        <Drawer.Viewport className="fixed inset-0 z-50 flex justify-end">
          <Drawer.Popup
            id="observe-flow-drawer"
            aria-label="Traffic and L7 quick inspector"
            className="flex h-dvh w-full max-w-2xl flex-col bg-kumo-base text-kumo-default shadow-2xl ring ring-kumo-line outline-none transition-transform duration-150 data-ending-style:translate-x-full data-starting-style:translate-x-full"
          >
            <Drawer.Title className="sr-only">Traffic and L7 inspector</Drawer.Title>
            <UnifiedInspectorContent {...props} mode="drawer" />
          </Drawer.Popup>
        </Drawer.Viewport>
      </Drawer.Portal>
    </Drawer.Root>
  );
}
