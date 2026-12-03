import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { Tabs } from "@cloudflare/kumo/components/tabs";
import { CheckIcon, CopyIcon, MagnifyingGlassIcon, XIcon } from "@phosphor-icons/react";
import { InlineNotice, StatusBanner } from "../notice.tsx";
import { bytes } from "../traffic-data.ts";
import type { L7BodyPayload } from "./types.ts";

export type JsonTokenType =
  | "key"
  | "string"
  | "number"
  | "boolean"
  | "null"
  | "punctuation"
  | "whitespace";

export interface JsonToken {
  type: JsonTokenType;
  value: string;
}

export interface HexLine {
  offset: string;
  hexLeft: string;
  hexRight: string;
  ascii: string;
}

const DEFAULT_JSON_MAX_CHARS = 512 * 1024;
const MAX_JSON_HIGHLIGHT_CHARS = 64 * 1024;
const MAX_JSON_HIGHLIGHT_TOKENS = 8_000;
const DEFAULT_HEX_MAX_BYTES = 64 * 1024;
const HEX_BYTES_PER_ROW = 16;
const HEX_ROW_HEIGHT = 20;
const HEX_OVERSCAN = 15;
const HEX_BYTES = Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, "0"));

const JSON_TOKEN_CLASSES: Record<JsonTokenType, string> = {
  key: "font-medium text-kumo-link",
  string: "text-kumo-success",
  number: "text-kumo-info",
  boolean: "font-medium text-kumo-danger",
  null: "italic text-kumo-subtle",
  punctuation: "text-kumo-subtle",
  whitespace: "",
};

/**
 * Attempt to parse and pretty-print a JSON string with 2-space indentation.
 * Rejects payloads larger than maxLength to keep pure-React rendering fast.
 */
export function tryPrettyPrintJson(
  raw: string,
  maxLength = DEFAULT_JSON_MAX_CHARS,
): { ok: true; formatted: string } | { ok: false } {
  if (!raw || raw.length > maxLength) return { ok: false };
  const trimmed = raw.trim();
  if (!trimmed) return { ok: false };
  const first = trimmed[0];
  if (
    first !== "{" &&
    first !== "[" &&
    first !== '"' &&
    first !== "-" &&
    !(first >= "0" && first <= "9") &&
    first !== "t" &&
    first !== "f" &&
    first !== "n"
  ) {
    return { ok: false };
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    const formatted = JSON.stringify(parsed, null, 2);
    if (formatted === undefined || formatted.length > maxLength * 2) return { ok: false };
    return { ok: true, formatted };
  } catch {
    return { ok: false };
  }
}

/**
 * Pure single-pass JSON tokenizer producing React-safe tokens.
 * Concatenating all token values reproduces the exact input string.
 */
export function tokenizeJson(input: string): JsonToken[] {
  const tokens: JsonToken[] = [];
  const len = input.length;
  let i = 0;

  while (i < len) {
    const ch = input[i]!;

    // Whitespace run
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      const start = i;
      while (i < len) {
        const c = input[i]!;
        if (c !== " " && c !== "\t" && c !== "\n" && c !== "\r") break;
        i++;
      }
      tokens.push({ type: "whitespace", value: input.slice(start, i) });
      continue;
    }

    // String or object key
    if (ch === '"') {
      const start = i;
      i++; // opening quote
      while (i < len) {
        const c = input[i]!;
        if (c === "\\") {
          i += Math.min(2, len - i);
          continue;
        }
        if (c === '"') {
          i++;
          break;
        }
        i++;
      }
      const value = input.slice(start, i);
      // Look ahead past whitespace for ":" to classify as object key.
      let look = i;
      while (
        look < len &&
        (input[look] === " " ||
          input[look] === "\t" ||
          input[look] === "\n" ||
          input[look] === "\r")
      ) {
        look++;
      }
      const isKey = look < len && input[look] === ":";
      tokens.push({ type: isKey ? "key" : "string", value });
      continue;
    }

    // Number: -?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?
    if (ch === "-" || (ch >= "0" && ch <= "9")) {
      const start = i;
      if (ch === "-") i++;
      while (i < len && input[i]! >= "0" && input[i]! <= "9") i++;
      if (i < len && input[i] === ".") {
        i++;
        while (i < len && input[i]! >= "0" && input[i]! <= "9") i++;
      }
      if (i < len && (input[i] === "e" || input[i] === "E")) {
        i++;
        if (i < len && (input[i] === "+" || input[i] === "-")) i++;
        while (i < len && input[i]! >= "0" && input[i]! <= "9") i++;
      }
      tokens.push({ type: "number", value: input.slice(start, i) });
      continue;
    }

    // Literals: true, false, null
    if (input.startsWith("true", i)) {
      tokens.push({ type: "boolean", value: "true" });
      i += 4;
      continue;
    }
    if (input.startsWith("false", i)) {
      tokens.push({ type: "boolean", value: "false" });
      i += 5;
      continue;
    }
    if (input.startsWith("null", i)) {
      tokens.push({ type: "null", value: "null" });
      i += 4;
      continue;
    }

    // Punctuation or fallback single character
    tokens.push({ type: "punctuation", value: ch });
    i++;
  }

  return tokens;
}

export function isJsonContentType(contentType?: string): boolean {
  if (!contentType) return false;
  const media = contentType.split(";")[0]!.trim().toLowerCase();
  return media === "application/json" || media === "text/json" || media.endsWith("+json");
}

export function isBinaryContentType(contentType?: string): boolean {
  if (!contentType) return false;
  const media = contentType.split(";")[0]!.trim().toLowerCase();
  if (media === "image/svg+xml") return false;
  return (
    media.startsWith("image/") ||
    media.startsWith("audio/") ||
    media.startsWith("video/") ||
    media.startsWith("font/") ||
    media === "application/octet-stream" ||
    media === "application/pdf" ||
    media === "application/zip" ||
    media === "application/gzip" ||
    media === "application/grpc" ||
    media.startsWith("application/grpc+") ||
    media === "application/protobuf" ||
    media === "application/x-protobuf"
  );
}

export function isUntrustedMarkupOrMedia(contentType?: string): boolean {
  if (!contentType) return false;
  const media = contentType.split(";")[0]!.trim().toLowerCase();
  return (
    media === "text/html" ||
    media === "application/xhtml+xml" ||
    media === "image/svg+xml" ||
    media.startsWith("image/")
  );
}

/** Decode an L7BodyPayload into raw bytes without throwing on malformed base64. */
export function decodePayloadBytes(payload: Pick<L7BodyPayload, "encoding" | "data">): Uint8Array<ArrayBuffer> {
  if (!payload.data) return new Uint8Array(0);
  if (payload.encoding === "base64") {
    const cleaned = payload.data.replace(/\s+/g, "");
    try {
      const binary = atob(cleaned);
      const out = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) {
        out[i] = binary.charCodeAt(i);
      }
      return out;
    } catch {
      return new TextEncoder().encode(payload.data);
    }
  }
  return new TextEncoder().encode(payload.data);
}

/** Decode an L7BodyPayload into a UTF-8 text string (replacement characters for binary bytes). */
export function decodePayloadText(payload: Pick<L7BodyPayload, "encoding" | "data">): string {
  if (!payload.data) return "";
  if (payload.encoding === "utf8") return payload.data;
  const raw = decodePayloadBytes(payload);
  return new TextDecoder("utf-8", { fatal: false }).decode(raw);
}

/** Format a row into 8-byte hex halves and an ASCII gutter. */
function formatHexRow(
  data: Uint8Array, offset: number, limit: number,
  row: HexLine = { offset: "", hexLeft: "", hexRight: "", ascii: "" },
): HexLine {
  const count = Math.min(HEX_BYTES_PER_ROW, limit - offset);
  let left = "", right = "", ascii = "";
  for (let i = 0; i < count; i++) {
    const byte = data[offset + i]!;
    const hex = HEX_BYTES[byte]!;
    if (i < 8) left += (i === 0 ? "" : " ") + hex;
    else right += (i === 8 ? "" : " ") + hex;
    ascii += byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : ".";
  }
  row.offset = offset.toString(16).padStart(8, "0");
  row.hexLeft = left.padEnd(23, " ");
  row.hexRight = right.padEnd(23, " ");
  row.ascii = ascii;
  return row;
}

export function formatHexRows(data: Uint8Array, startRow: number, endRow: number, maxBytes = data.length): HexLine[] {
  const limit = Math.min(data.length, maxBytes);
  const end = Math.min(endRow * HEX_BYTES_PER_ROW, limit);
  const rows: HexLine[] = [];
  for (let offset = startRow * HEX_BYTES_PER_ROW; offset < end; offset += HEX_BYTES_PER_ROW) {
    rows.push(formatHexRow(data, offset, limit));
  }
  return rows;
}

/** Format a byte buffer into a copyable plain-text 16-byte hex+ASCII dump. */
export function formatHexDumpText(data: Uint8Array, maxBytes = DEFAULT_HEX_MAX_BYTES): string {
  const limit = maxBytes > 0 ? Math.min(data.length, maxBytes) : data.length;
  const lines: string[] = [];
  const row: HexLine = { offset: "", hexLeft: "", hexRight: "", ascii: "" };
  for (let offset = 0; offset < limit; offset += HEX_BYTES_PER_ROW) {
    formatHexRow(data, offset, limit, row);
    lines.push(`${row.offset}  ${row.hexLeft}  ${row.hexRight}  |${row.ascii}|`);
  }
  if (limit < data.length) lines.push(`… truncated at ${limit} of ${data.length} bytes`);
  return lines.join("\n");
}

function renderHighlightedText(text: string, query: string): { nodes: ReactNode[]; count: number } {
  const needle = query.trim().toLowerCase();
  if (!needle) return { nodes: [text], count: 0 };
  const lower = text.toLowerCase();
  const nodes: ReactNode[] = [];
  let count = 0;
  let cursor = 0;
  while (cursor < text.length) {
    const idx = lower.indexOf(needle, cursor);
    if (idx === -1) {
      nodes.push(text.slice(cursor));
      break;
    }
    if (idx > cursor) nodes.push(text.slice(cursor, idx));
    const end = idx + needle.length;
    nodes.push(
      <mark key={idx} className="rounded-xs bg-kumo-warning/35 px-0.5 text-kumo-default">
        {text.slice(idx, end)}
      </mark>,
    );
    count++;
    cursor = end;
    if (count >= 500) {
      if (cursor < text.length) nodes.push(text.slice(cursor));
      break;
    }
  }
  return { nodes, count };
}

type ViewerMode = "json" | "raw" | "hex";

export interface PayloadViewerProps {
  title?: string;
  payload?: L7BodyPayload | null;
  loading?: boolean;
  error?: string | null;
  omittedReason?: string;
  truncated?: boolean;
  hasBody?: boolean;
  onLoadBody?: () => void;
}

export function PayloadViewer({
  title = "Payload",
  payload,
  loading = false,
  error = null,
  omittedReason,
  truncated = false,
  hasBody = false,
  onLoadBody,
}: PayloadViewerProps) {
  // Decode base64 bytes at most once; avoid eager TextEncoder pass for UTF-8 payloads until Hex mode is active.
  const base64Bytes = useMemo(
    () => (payload && payload.encoding === "base64" && payload.data ? decodePayloadBytes(payload) : null),
    [payload],
  );
  const decodedText = useMemo(() => {
    if (!payload?.data) return "";
    if (payload.encoding === "utf8") return payload.data;
    return base64Bytes ? new TextDecoder("utf-8", { fatal: false }).decode(base64Bytes) : "";
  }, [payload, base64Bytes]);

  const hasContent = Boolean(
    payload && (payload.encoding === "base64" ? (base64Bytes?.length ?? 0) > 0 : payload.data.length > 0),
  );

  const prettyJson = useMemo(() => {
    if (!payload || !decodedText) return { ok: false as const };
    if (payload.encoding === "base64" && isBinaryContentType(payload.content_type)) {
      return { ok: false as const };
    }
    return tryPrettyPrintJson(decodedText);
  }, [payload, decodedText]);

  const defaultMode: ViewerMode = useMemo(() => {
    if (prettyJson.ok) return "json";
    if (payload && (payload.encoding === "base64" || isBinaryContentType(payload.content_type))) {
      return "hex";
    }
    return "raw";
  }, [prettyJson.ok, payload]);

  const [mode, setMode] = useState<ViewerMode>(defaultMode);
  const [searchQuery, setSearchQuery] = useState("");
  const [showAllHex, setShowAllHex] = useState(false);
  const [copied, setCopied] = useState(false);
  const [hexScrollTop, setHexScrollTop] = useState(0);
  const [hexViewportHeight, setHexViewportHeight] = useState(384);
  const hexScrollRef = useRef<HTMLDivElement>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    setMode(defaultMode);
    setSearchQuery("");
    setShowAllHex(false);
    setCopied(false);
    setHexScrollTop(0);
    if (copyTimerRef.current !== null) {
      clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
  }, [payload, defaultMode]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
    };
  }, []);

  // Only tokenize JSON when below the React-span threshold; larger pretty JSON renders as instant plain <pre>.
  const jsonTokens = useMemo(() => {
    if (mode !== "json" || !prettyJson.ok || searchQuery.trim()) return null;
    if (prettyJson.formatted.length > MAX_JSON_HIGHLIGHT_CHARS) return null;
    const tokens = tokenizeJson(prettyJson.formatted);
    return tokens.length <= MAX_JSON_HIGHLIGHT_TOKENS ? tokens : null;
  }, [mode, prettyJson, searchQuery]);

  const activeTextForSearch = mode === "json" && prettyJson.ok ? prettyJson.formatted : decodedText;
  const searchHighlight = useMemo(() => {
    if (mode === "hex" || !searchQuery.trim() || !activeTextForSearch) return null;
    return renderHighlightedText(activeTextForSearch, searchQuery);
  }, [mode, searchQuery, activeTextForSearch]);

  // Lazily encode UTF-8 bytes only when Hex mode is selected.
  const hexBytes = useMemo(() => {
    if (mode !== "hex" || !payload?.data) return null;
    return base64Bytes ?? decodePayloadBytes(payload);
  }, [mode, payload, base64Bytes]);

  const hexDisplayedBytes = Math.min(hexBytes?.length ?? 0, showAllHex ? Infinity : DEFAULT_HEX_MAX_BYTES);
  const hexRowCount = Math.ceil(hexDisplayedBytes / HEX_BYTES_PER_ROW);
  const hasHexLines = hexRowCount > 0;
  useEffect(() => {
    if (!hasHexLines) return;
    const el = hexScrollRef.current;
    if (!el) return;
    const update = () => {
      if (el.clientHeight > 0) setHexViewportHeight(Math.max(120, el.clientHeight));
    };
    update();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, [hasHexLines]);

  const hexTotalHeight = hexRowCount * HEX_ROW_HEIGHT;
  const hexStart = Math.max(0, Math.floor(hexScrollTop / HEX_ROW_HEIGHT) - HEX_OVERSCAN);
  const hexEnd = Math.min(
    hexRowCount,
    Math.ceil((hexScrollTop + hexViewportHeight) / HEX_ROW_HEIGHT) + HEX_OVERSCAN,
  );
  const hexTopSpacer = hexStart * HEX_ROW_HEIGHT;
  const hexBottomSpacer = Math.max(0, hexTotalHeight - hexEnd * HEX_ROW_HEIGHT);
  const visibleHexLines = useMemo(() => hexBytes ? formatHexRows(hexBytes, hexStart, hexEnd, hexDisplayedBytes) : [],
    [hexBytes, hexStart, hexEnd, hexDisplayedBytes]);

  const effectiveOmitted = payload?.omitted_reason || omittedReason;
  const effectiveTruncated = Boolean(payload?.truncated || truncated);
  const isMarkupOrMedia = isUntrustedMarkupOrMedia(payload?.content_type);

  async function handleCopy() {
    if (!payload) return;
    let textToCopy = decodedText;
    if (mode === "json" && prettyJson.ok) {
      textToCopy = prettyJson.formatted;
    } else if (mode === "hex") {
      const bytesForCopy = hexBytes ?? base64Bytes ?? decodePayloadBytes(payload);
      textToCopy = formatHexDumpText(bytesForCopy, showAllHex ? 0 : DEFAULT_HEX_MAX_BYTES);
    }
    try {
      await navigator.clipboard.writeText(textToCopy);
      setCopied(true);
      if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = setTimeout(() => {
        copyTimerRef.current = null;
        setCopied(false);
      }, 1800);
    } catch {
      // Clipboard may be unavailable in restricted contexts.
    }
  }

  return (
    <section className="observe-payload-viewer grid gap-2.5" aria-label={title}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <h4 className="text-xs font-semibold text-kumo-default">{title}</h4>
          {payload?.content_type && (
            <Badge variant="outline" className="font-mono">
              {payload.content_type.split(";")[0]!.trim()}
            </Badge>
          )}
          {payload?.content_encoding && (
            <Badge variant="secondary" className="font-mono">
              {payload.content_encoding}
              {payload.decoded ? " (decoded)" : ""}
            </Badge>
          )}
          {payload && (
            <span className="font-mono text-xs text-kumo-subtle tabular-nums">
              {bytes(payload.captured_bytes)}
              {payload.raw_bytes > 0 && payload.raw_bytes !== payload.captured_bytes
                ? ` captured / ${bytes(payload.raw_bytes)} wire`
                : ""}
            </span>
          )}
        </div>

        {payload && hasContent && (
          <div className="flex flex-wrap items-center gap-1.5">
            <Tabs
              variant="segmented"
              size="sm"
              value={mode}
              onValueChange={next => {
                if (next === "json" || next === "raw" || next === "hex") setMode(next);
              }}
              tabs={[
                ...(prettyJson.ok ? [{ value: "json", label: "Pretty JSON" }] : []),
                { value: "raw", label: "Raw Text" },
                { value: "hex", label: "Hex + ASCII" },
              ]}
            />
            <Button
              type="button"
              size="sm"
              variant="secondary"
              onClick={() => void handleCopy()}
              aria-label={`Copy ${title.toLowerCase()}`}
            >
              {copied ? <CheckIcon size={13} aria-hidden /> : <CopyIcon size={13} aria-hidden />}
              {copied ? "Copied" : "Copy"}
            </Button>
          </div>
        )}
      </div>

      {loading && <p className="text-xs text-kumo-subtle">Loading captured body…</p>}

      {error && <StatusBanner tone="error" title="Could not load body" description={error} />}

      {effectiveOmitted && (
        <InlineNotice tone="warning" className="text-xs">
          Body omitted: {effectiveOmitted}
        </InlineNotice>
      )}

      {effectiveTruncated && (
        <InlineNotice tone="warning" className="text-xs">
          Captured body was truncated to fit the configured max body size or memory budget.
        </InlineNotice>
      )}

      {payload && isMarkupOrMedia && hasContent && (
        <InlineNotice tone="info" className="text-xs">
          Active markup and media are never rendered; shown strictly as plain text or hex.
        </InlineNotice>
      )}

      {!loading && !error && !payload && hasBody && onLoadBody && (
        <div className="flex items-center justify-between gap-2 rounded-lg bg-kumo-recessed px-3 py-2.5 text-xs text-kumo-subtle">
          <span>Body bytes were captured and can be loaded on demand.</span>
          <Button type="button" size="sm" onClick={onLoadBody}>
            Load body
          </Button>
        </div>
      )}

      {!loading && !error && !payload && !hasBody && !effectiveOmitted && (
        <p className="text-xs text-kumo-subtle">No body captured for this message.</p>
      )}

      {!loading && payload && !hasContent && !effectiveOmitted && (
        <p className="text-xs text-kumo-subtle">Empty body (0 B).</p>
      )}

      {!loading && payload && hasContent && mode !== "hex" && (
        <div className="flex items-center gap-1.5 rounded-md bg-kumo-recessed/70 px-2 py-1 ring-1 ring-inset ring-kumo-hairline">
          <MagnifyingGlassIcon size={12} className="shrink-0 text-kumo-subtle" aria-hidden />
          <input
            type="search"
            value={searchQuery}
            onChange={e => setSearchQuery(e.target.value)}
            placeholder={`Search ${title.toLowerCase()}…`}
            aria-label={`Search ${title.toLowerCase()}`}
            spellCheck={false}
            className="min-w-0 flex-1 bg-transparent font-mono text-xs text-kumo-default placeholder:text-kumo-subtle focus:outline-none"
          />
          {searchQuery.trim() && (
            <>
              <span className="shrink-0 font-mono text-[10.5px] text-kumo-subtle tabular-nums">
                {searchHighlight?.count ?? 0} {(searchHighlight?.count ?? 0) === 1 ? "match" : "matches"}
              </span>
              <button
                type="button"
                aria-label="Clear payload search"
                onClick={() => setSearchQuery("")}
                className="inline-flex size-4 shrink-0 cursor-pointer items-center justify-center rounded text-kumo-subtle hover:text-kumo-default"
              >
                <XIcon size={10} weight="bold" aria-hidden />
              </button>
            </>
          )}
        </div>
      )}

      {!loading && payload && hasContent && mode === "json" && prettyJson.ok && (
        <pre
          className="observe-payload-json max-h-96 overflow-auto overscroll-contain rounded-lg bg-kumo-recessed p-3 font-mono text-xs leading-relaxed text-kumo-default ring ring-kumo-hairline"
          tabIndex={0}
          aria-label={`${title} formatted JSON`}
        >
          <code>
            {searchHighlight
              ? searchHighlight.nodes
              : jsonTokens
                ? jsonTokens.map((token, idx) =>
                    token.type === "whitespace" ? (
                      token.value
                    ) : (
                      <span key={idx} className={JSON_TOKEN_CLASSES[token.type]}>
                        {token.value}
                      </span>
                    ),
                  )
                : prettyJson.formatted}
          </code>
        </pre>
      )}

      {!loading && payload && hasContent && (mode === "raw" || (mode === "json" && !prettyJson.ok)) && (
        <pre
          className="observe-payload-raw max-h-96 overflow-auto overscroll-contain whitespace-pre-wrap break-all rounded-lg bg-kumo-recessed p-3 font-mono text-xs leading-relaxed text-kumo-default ring ring-kumo-hairline"
          tabIndex={0}
          aria-label={`${title} raw text`}
        >
          {searchHighlight ? searchHighlight.nodes : decodedText}
        </pre>
      )}

      {!loading && payload && hasContent && mode === "hex" && hexBytes && (
        <div className="grid gap-1.5">
          <div
            ref={hexScrollRef}
            onScroll={e => setHexScrollTop(e.currentTarget.scrollTop)}
            className="observe-payload-hex max-h-96 overflow-auto overscroll-contain rounded-lg bg-kumo-recessed p-3 font-mono text-xs leading-5 tabular-nums ring ring-kumo-hairline"
            tabIndex={0}
            role="region"
            aria-label={`${title} hex and ASCII dump`}
          >
            <div className="min-w-[44rem]">
              {hexTopSpacer > 0 && <div aria-hidden="true" style={{ height: hexTopSpacer }} />}
              {visibleHexLines.map(line => (
                <div key={line.offset} className="flex whitespace-pre" style={{ height: HEX_ROW_HEIGHT }}>
                  <span className="select-none pr-3 text-kumo-subtle">{line.offset}</span>
                  <span className="pr-3 text-kumo-default">{line.hexLeft}</span>
                  <span className="pr-3 text-kumo-default">{line.hexRight}</span>
                  <span className="border-l border-kumo-hairline pl-3 text-kumo-info">
                    {line.ascii}
                  </span>
                </div>
              ))}
              {hexBottomSpacer > 0 && <div aria-hidden="true" style={{ height: hexBottomSpacer }} />}
            </div>
          </div>
          {hexDisplayedBytes < hexBytes.length && (
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-kumo-subtle">
              <span>
                Showing first {bytes(hexDisplayedBytes)} of {bytes(hexBytes.length)} in hex view.
              </span>
              <Button type="button" size="sm" variant="ghost" onClick={() => setShowAllHex(true)}>
                Show all bytes
              </Button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
