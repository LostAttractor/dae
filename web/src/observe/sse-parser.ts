import type { ObserveStreamEvent, ObserveStreamRequest, StreamStatus } from "./types.ts";

export interface SSEFrame {
  id?: string;
  event?: string;
  data: string;
  retry?: number;
}

const maxSSEBytes = 16 << 20;

// Capacity follows bytes received, including when a line arrives one byte at a time.
class SSEBuffer {
  private bytes = new Uint8Array(0);
  length = 0;

  append(part: Uint8Array, newline = false) {
    const end = this.length + Number(newline) + part.length;
    if (end > maxSSEBytes) throw new StreamEventError("Observe stream protocol error: SSE line or event exceeds 16 MiB.");
    if (end > this.bytes.length) {
      const grown = new Uint8Array(Math.min(maxSSEBytes, Math.max(end, this.bytes.length * 2, 256)));
      grown.set(this.bytes.subarray(0, this.length));
      this.bytes = grown;
    }
    if (newline) this.bytes[this.length++] = 10;
    this.bytes.set(part, this.length);
    this.length = end;
  }

  take() {
    const result = this.bytes.subarray(0, this.length);
    this.length = 0;
    if (this.bytes.length > 64 * 1024) this.bytes = new Uint8Array(0);
    return result;
  }
}

/** Only a blank line commits a frame; an unfinished frame dies with its connection. */
export function createSSEParser(
  onFrame: (frame: SSEFrame) => void,
  onControl?: (control: Pick<SSEFrame, "id" | "retry">) => void,
) {
  const decoder = new TextDecoder("utf-8", { ignoreBOM: true });
  const partialLine = new SSEBuffer();
  const data = new SSEBuffer();
  let firstLine = true, skipLF = false, hasData = false;
  let eventName = "";
  let frameId: string | undefined;
  let retry: number | undefined;

  function processLine(line: Uint8Array) {
    if (firstLine) {
      firstLine = false;
      if (line[0] === 0xef && line[1] === 0xbb && line[2] === 0xbf) line = line.subarray(3);
    }
    if (!line.length) {
      if (hasData) {
        onFrame({
          data: decoder.decode(data.take()),
          ...(frameId !== undefined ? { id: frameId } : {}),
          ...(eventName ? { event: eventName } : {}),
          ...(retry !== undefined ? { retry } : {}),
        });
      } else if (frameId !== undefined || retry !== undefined) {
        onControl?.({ id: frameId, retry });
      }
      hasData = false;
      eventName = "";
      frameId = retry = undefined;
      return;
    }
    if (line[0] === 58) return; // Keepalive comment.
    const colon = line.indexOf(58);
    const field = decoder.decode(colon < 0 ? line : line.subarray(0, colon));
    const value = line.subarray(colon < 0 ? line.length : colon + (line[colon + 1] === 32 ? 2 : 1));
    switch (field) {
      case "data":
        data.append(value, hasData);
        hasData = true;
        break;
      case "event":
        eventName = decoder.decode(value);
        break;
      case "id":
        if (!value.includes(0)) frameId = decoder.decode(value);
        break;
      case "retry": {
        const millis = decoder.decode(value);
        if (/^\d+$/.test(millis)) retry = Number(millis);
        break;
      }
    }
  }

  return {
    feed(chunk: Uint8Array) {
      if (!chunk.length) return;
      let start = skipLF && chunk[0] === 10 ? 1 : 0;
      // Advance each delimiter search once across the chunk, including mixed line endings.
      let cr = chunk.indexOf(13, start);
      let lf = chunk.indexOf(10, start);
      while (cr >= 0 || lf >= 0) {
        const i = lf < 0 || (cr >= 0 && cr < lf) ? cr : lf;
        const part = chunk.subarray(start, i);
        if (partialLine.length) {
          partialLine.append(part);
          processLine(partialLine.take());
        } else {
          if (part.length > maxSSEBytes) throw new StreamEventError("Observe stream protocol error: SSE line exceeds 16 MiB.");
          processLine(part);
        }
        start = i + (i === cr && lf === i + 1 ? 2 : 1);
        if (cr >= 0 && cr < start) cr = chunk.indexOf(13, start);
        if (lf >= 0 && lf < start) lf = chunk.indexOf(10, start);
      }
      if (start < chunk.length) partialLine.append(chunk.subarray(start));
      skipLF = chunk[chunk.length - 1] === 13;
    },
  };
}

export type StreamCredentials = "include" | "omit" | "same-origin";

export interface ObserveStreamOptions {
  requestBody: ObserveStreamRequest;
  onEvent: (event: ObserveStreamEvent) => void;
  onAccessDenied?: () => void;
  onStatus?: (status: StreamStatus, error?: string | null) => void;
  fetchFn?: typeof fetch;
  originFn: () => string;
  credentialsMode?: StreamCredentials;
  isHiddenFn?: () => boolean;
  subscribeVisibility?: (listener: () => void) => () => void;
  minBackoffMs?: number;
  maxBackoffMs?: number;
}

// A Moon reload can briefly return 404 between session capability polls.
const FATAL_STATUSES = new Set([400, 405, 413, 415]);

class StreamEventError extends Error {}

function streamURL(origin: string): URL {
  const url = new URL("/api/moon/stream", origin);
  if (url.origin !== origin || url.pathname !== "/api/moon/stream" || url.username || url.password || url.hash || url.search) {
    throw new Error("Invalid observe stream URL");
  }
  return url;
}

/**
 * Resilient POST SSE client using fetch() + ReadableStream.
 * Handles X-Dae-API: 1, HttpOnly session cookies, reconnection with
 * exponential backoff, and visibility-based suspension.
 */
export class ObserveStreamClient {
  private readonly options: ObserveStreamOptions;
  private controller: AbortController | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private stopped = true;
  private paused = false;
  private lastEventId = "";
  private attempt = 0;
  private unsubscribeVisibility: (() => void) | null = null;

  constructor(options: ObserveStreamOptions) {
    this.options = options;
  }

  start() {
    if (!this.stopped) return;
    this.stopped = false;
    this.attempt = 0;
    if (this.options.subscribeVisibility && !this.unsubscribeVisibility) {
      this.unsubscribeVisibility = this.options.subscribeVisibility(() => this.handleVisibilityChange());
    }
    if (!this.paused && !this.isHidden()) {
      void this.connect();
    } else if (this.paused) {
      this.options.onStatus?.("paused", null);
    }
  }

  stop() {
    this.stopped = true;
    this.clearTimer();
    this.abortCurrent();
    if (this.unsubscribeVisibility) {
      this.unsubscribeVisibility();
      this.unsubscribeVisibility = null;
    }
    this.options.onStatus?.("idle", null);
  }

  setPaused(paused: boolean) {
    if (this.paused === paused) return;
    this.paused = paused;
    if (this.stopped) return;
    if (paused) {
      this.clearTimer();
      this.abortCurrent();
      this.options.onStatus?.("paused", null);
    } else if (!this.isHidden()) {
      this.attempt = 0;
      void this.connect();
    }
  }

  private isHidden(): boolean {
    return this.options.isHiddenFn ? this.options.isHiddenFn() : false;
  }

  private handleVisibilityChange() {
    if (this.stopped || this.paused) return;
    if (this.isHidden()) {
      this.clearTimer();
      this.abortCurrent();
    } else {
      this.attempt = 0;
      void this.connect();
    }
  }

  private clearTimer() {
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  private abortCurrent() {
    if (this.controller) {
      this.controller.abort();
      this.controller = null;
    }
  }

  private scheduleReconnect(reason: string, retryDelay?: number) {
    if (this.stopped || this.paused || this.isHidden()) return;
    const minMs = this.options.minBackoffMs ?? 500;
    const maxMs = this.options.maxBackoffMs ?? 15_000;
    const base = retryDelay ?? Math.min(maxMs, minMs * Math.pow(2, Math.min(this.attempt, 6)));
    this.attempt++;
    const jitter = Math.round(base * (0.85 + Math.random() * 0.3));
    this.options.onStatus?.("reconnecting", reason ?? null);
    this.clearTimer();
    this.timer = setTimeout(() => {
      this.timer = null;
      if (!this.stopped && !this.paused && !this.isHidden()) {
        void this.connect();
      }
    }, jitter);
  }

  private async connect() {
    if (this.stopped || this.paused || this.isHidden()) return;
    this.clearTimer();
    this.abortCurrent();

    let retryDelay: number | undefined;
    const controller = new AbortController();
    this.controller = controller;
    if (this.attempt === 0) this.options.onStatus?.("connecting", null);

    const fetchFn = this.options.fetchFn ?? fetch;
    const origin = this.options.originFn();
    const credentials = this.options.credentialsMode ?? "omit";
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "text/event-stream",
      "X-Dae-API": "1",
    };
    if (this.lastEventId) {
      headers["Last-Event-ID"] = this.lastEventId;
    }

    try {
      const response = await fetchFn(streamURL(origin), {
        method: "POST",
        headers,
        body: JSON.stringify(this.options.requestBody),
        cache: "no-store",
        credentials,
        redirect: "error",
        signal: controller.signal,
      });

      if (controller.signal.aborted || this.stopped || this.paused) return;

      if (!response.ok) {
        let detail = `Stream request failed (${response.status}).`;
        try {
          const contentType = response.headers.get("Content-Type") || "";
          if (contentType.startsWith("application/json")) {
            const parsed = (await response.json()) as { error?: unknown } | null;
            if (parsed && typeof parsed.error === "string" && parsed.error) detail = parsed.error;
          } else {
            const text = (await response.text()).trim();
            if (text) detail = text;
          }
        } catch {
          // Keep default status detail.
        }
        if (controller.signal.aborted || this.stopped) return;
        if (response.status === 401 || response.status === 403) this.options.onAccessDenied?.();
        if (FATAL_STATUSES.has(response.status)) {
          this.options.onStatus?.("error", detail);
          return;
        }
        this.scheduleReconnect(detail);
        return;
      }

      const contentType = response.headers.get("Content-Type")?.split(";", 1)[0]?.trim().toLowerCase();
      if (contentType !== "text/event-stream" || !response.body) {
        void response.body?.cancel().catch(() => {});
        throw new Error("Observe stream protocol error: expected an event stream response.");
      }

      const connectedAt = Date.now();
      let live = this.attempt === 0;
      if (live) this.options.onStatus?.("live", null);

      const applyControl = ({ id, retry }: Pick<SSEFrame, "id" | "retry">) => {
        if (id !== undefined) this.lastEventId = id;
        if (retry !== undefined) retryDelay = Math.max(250, Math.min(30_000, retry));
      };
      const parser = createSSEParser(frame => {
        if (controller.signal.aborted || this.stopped || this.paused) return;
        let parsed: ObserveStreamEvent | null;
        try {
          parsed = JSON.parse(frame.data);
        } catch (cause) {
          throw new StreamEventError("Observe stream protocol error: invalid event JSON.", { cause });
        }
        if (!parsed || typeof parsed.type !== "string" || !parsed.type ||
          !Number.isInteger(parsed.seq) || parsed.seq < 0 || typeof parsed.timestamp !== "string") {
          throw new StreamEventError("Observe stream protocol error: invalid event envelope.");
        }
        try {
          this.options.onEvent(parsed);
        } catch (cause) {
          throw new StreamEventError("Observe stream consumer could not apply an event.", { cause });
        }
        applyControl(frame);
        this.attempt = 0;
        if (!live && !controller.signal.aborted && !this.stopped && !this.paused) {
          live = true;
          this.options.onStatus?.("live", null);
        }
      }, control => {
        if (!controller.signal.aborted && !this.stopped && !this.paused) applyControl(control);
      });

      const reader = response.body.getReader();
      try {
        while (!controller.signal.aborted && !this.stopped && !this.paused) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) parser.feed(value);
        }
      } catch (error) {
        void reader.cancel().catch(() => {});
        throw error;
      } finally {
        reader.releaseLock();
      }

      if (!controller.signal.aborted && !this.stopped && !this.paused) {
        if (Date.now() - connectedAt >= 5000) {
          this.attempt = 0;
        }
        this.scheduleReconnect("Stream ended; reconnecting…", retryDelay);
      }
    } catch (error) {
      if (controller.signal.aborted || this.stopped || this.paused) return;
      const message = error instanceof Error ? error.message : String(error);
      this.scheduleReconnect(message, error instanceof StreamEventError ? undefined : retryDelay);
    } finally {
      if (this.controller === controller) {
        this.controller = null;
      }
    }
  }
}
