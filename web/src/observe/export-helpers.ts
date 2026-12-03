import { apiOrigin, HTTPError, loginAvailable, request } from "../api.ts";
import type {
  FlowRecord,
  InspectStatus,
  KeylogExportRequest,
  L7BodyPayload,
  L7Exchange,
  L7Header,
} from "./types.ts";
import { decodePayloadBytes } from "./payload-viewer.tsx";

export function triggerBlobDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

async function postExportDownload(path: string, body: unknown, filename: string): Promise<void> {
  const origin = apiOrigin();
  const url = new URL(path, origin);
  if (url.origin !== origin || !url.pathname.startsWith("/api/moon/")) {
    throw new Error("Invalid export URL");
  }
  const controller = new AbortController();
  const abortStalled = () => controller.abort(new DOMException("Export download stalled", "TimeoutError"));
  let timer: ReturnType<typeof setTimeout> | undefined;
  const refreshDeadline = () => {
    clearTimeout(timer);
    timer = setTimeout(abortStalled, 30_000);
  };
  refreshDeadline();
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: body === undefined ? { "X-Dae-API": "1" } : { "X-Dae-API": "1", "Content-Type": "application/json" },
      body: JSON.stringify(body),
      cache: "no-store",
      credentials: loginAvailable ? "include" : "omit",
      redirect: "error",
      signal: controller.signal,
    });
    if (!response.ok) {
      const detail = response.headers.get("Content-Type")?.startsWith("application/json")
        ? (await response.json()).error
        : await response.text();
      throw new HTTPError(detail || `Export failed (${response.status}).`, response.status);
    }
    refreshDeadline();
    const bodyStream = response.body?.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, output) {
        refreshDeadline();
        output.enqueue(chunk);
      },
    }));
    triggerBlobDownload(await new Response(bodyStream, { headers: response.headers }).blob(), filename);
  } finally {
    clearTimeout(timer);
  }
}

export function downloadKeylog(filter: KeylogExportRequest = {}, filename = "dae-sslkeylog.txt"): Promise<void> {
  return postExportDownload("/api/moon/keylog/export", Object.keys(filter).length ? filter : undefined, filename);
}

/** Export exactly these retained exchanges. Bodies require an explicit choice per download. */
export async function downloadServerL7Export(
  exchangeIds: readonly string[],
  format: "har" | "jsonl",
  includeBodies: boolean,
): Promise<void> {
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  await postExportDownload(
    "/api/moon/l7/export",
    { exchange_ids: exchangeIds, format, include_bodies: includeBodies },
    `dae-l7-${stamp}.${format}`,
  );
}

/** Instant client-side export for selected or buffered flows (zero network round-trip). */
export function downloadClientFlowsExport(flows: readonly FlowRecord[], format: "jsonl" | "csv"): void {
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  if (format === "jsonl") {
    const content = flows.map(flow => JSON.stringify(flow)).join("\n") + (flows.length ? "\n" : "");
    triggerBlobDownload(new Blob([content], { type: "application/x-ndjson" }), `dae-flows-${stamp}.jsonl`);
    return;
  }
  triggerBlobDownload(new Blob([formatClientFlowsCsv(flows)], { type: "text/csv;charset=utf-8" }), `dae-flows-${stamp}.csv`);
}

export function formatClientFlowsCsv(flows: readonly FlowRecord[]): string {
  const escapeCsv = (val: string | number | null | undefined): string => {
    let str = val == null ? "" : String(val);
    if (typeof val === "string" && /^(?:[\t\r\n]|[\p{White_Space}\uFEFF]*[=+@＝＋－＠-])/u.test(val)) str = "'" + str;
    return /[",\n\r]/.test(str) ? `"${str.replaceAll('"', '""')}"` : str;
  };
  const header = [
    "id",
    "started_at",
    "state",
    "verdict",
    "datapath",
    "protocol",
    "source_ip",
    "source_port",
    "hostname",
    "mac",
    "dest_ip",
    "dest_port",
    "domain",
    "outbound",
    "node_name",
    "upload_bytes",
    "download_bytes",
    "duration_ms",
    "dial_ms",
    "error",
  ];
  const rows = flows.map(f =>
    [
      f.id,
      f.started_at,
      f.state,
      f.verdict,
      f.datapath,
      f.protocol,
      f.source_ip,
      f.source_port,
      f.hostname ?? "",
      f.mac ?? "",
      f.dest_ip,
      f.dest_port,
      f.domain || f.sni || "",
      f.outbound ?? "",
      f.node_name ?? "",
      f.upload_bytes,
      f.download_bytes,
      f.duration_ms,
      f.dial_ms ?? "",
      f.error ?? "",
    ]
      .map(escapeCsv)
      .join(","),
  );
  return [header.join(","), ...rows].join("\n") + "\n";
}

function shellQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

export function needsBinaryRequestDownload(body?: L7BodyPayload): boolean {
  return Boolean(body?.data && (body.encoding === "base64" || body.data.includes("\0")));
}

/** Build a safe, paste-ready cURL command for an inspected HTTP exchange. */
export function buildCurlCommand(
  exchange: L7Exchange,
  headers: readonly L7Header[] = [],
  requestBody?: L7BodyPayload,
): string {
  const url = exchange.url || `${exchange.scheme || "https"}://${exchange.host}${exchange.path || "/"}`;
  const parts: string[] = ["curl", "--globoff", "--path-as-is"];
  const method = exchange.method || "GET";
  if (method !== "GET" || requestBody?.data) parts.push("-X", shellQuote(method));

  for (const h of headers) {
    if (!h.name || h.name.startsWith(":")) continue;
    const lower = h.name.toLowerCase();
    if (lower === "content-length" || lower === "transfer-encoding" || lower === "host") continue;
    if (requestBody?.decoded && lower === "content-encoding") continue;
    parts.push("-H", shellQuote(`${h.name}: ${h.value}`));
  }

  let input = "";
  if (requestBody?.data) {
    input = requestBody.encoding === "base64"
      ? `printf '%s' ${shellQuote(requestBody.data)} | base64 -d | `
      : `printf '%b' ${shellQuote(requestBody.data.replaceAll("\\", "\\\\").replaceAll("\0", "\\0000"))} | `;
    parts.push("--data-binary", "@-");
  }
  parts.push("--", shellQuote(url));
  return input + parts.join(" \\\n  ");
}

/** Text requests can be copied. Binary messages must be downloaded to preserve their bytes. */
export function buildRawHttpRequest(
  exchange: L7Exchange,
  headers: readonly L7Header[] = [],
  requestBody?: L7BodyPayload,
): string | Blob {
  const method = exchange.method || "GET";
  const pseudoPath = headers.find(h => h.name === ":path")?.value;
  // Keep the captured escapes and query, including an empty query or encoded dot segments.
  const target = exchange.url?.match(/^(?:https?|wss?):\/\/[^/?#]+([^#]*)/i)?.[1];
  const path = target === undefined ? pseudoPath || exchange.path || "/" : target.startsWith("/") ? target : "/" + target;

  // Always emit valid HTTP/1.1 framing even when the captured wire protocol was HTTP/2 or HTTP/3.
  const lines: string[] = [`${method} ${path} HTTP/1.1`];
  const explicitHost = headers.find(h => h.name.toLowerCase() === "host")?.value;
  const authority = headers.find(h => h.name === ":authority")?.value;
  const hostValue = explicitHost || authority || exchange.host;
  if (hostValue) lines.push(`Host: ${hostValue}`);

  for (const h of headers) {
    if (!h.name || h.name.startsWith(":")) continue;
    const lower = h.name.toLowerCase();
    if (lower === "host" || lower === "content-length" || lower === "transfer-encoding") continue;
    if (requestBody?.decoded && lower === "content-encoding") continue;
    lines.push(`${h.name}: ${h.value}`);
  }

  if (requestBody?.data) {
    const bytes = decodePayloadBytes(requestBody);
    lines.push(`Content-Length: ${bytes.byteLength}`, "", "");
    const head = lines.join("\r\n");
    return needsBinaryRequestDownload(requestBody)
      ? new Blob([head, bytes], { type: "application/octet-stream" })
      : head + requestBody.data;
  }
  // Bodyless HTTP/1.1 requests must still terminate the header block with a trailing CRLF blank line.
  lines.push("", "");
  return lines.join("\r\n");
}

/** Atomically add or remove a host from runtime L7 inspection via PUT /api/moon/inspect. */
export async function updateInspectHost(
  host: string,
  action: "add" | "remove",
  enableIfAdding = true,
): Promise<InspectStatus> {
  const clean = host.trim().toLowerCase().replace(/\.$/, "");
  if (!clean) throw new Error("No host available to inspect");
  const body =
    action === "add"
      ? { ...(enableIfAdding ? { enabled: true } : {}), add_hosts: [clean] }
      : { remove_hosts: [clean] };
  return request<InspectStatus>("/api/moon/inspect", "PUT", body);
}

/** Clear captured L7 exchanges buffer on the router via DELETE /api/moon/l7. */
export async function clearServerL7(): Promise<InspectStatus> {
  return request<InspectStatus>("/api/moon/l7", "DELETE");
}

/** Clear completed flow history & DNS store on the router via DELETE /api/moon/flows. */
export async function clearServerFlows(): Promise<{ cleared_flows?: number; cleared_dns?: number }> {
  return request<{ cleared_flows?: number; cleared_dns?: number }>("/api/moon/flows", "DELETE");
}
