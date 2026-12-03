import type { ObserveStreamEvent, ObserveStreamRequest, StreamStatus } from "./types.ts";

export interface SSEFrame {
  id?: string;
  event?: string;
  data: string;
  retry?: number;
}

/** Parse incremental SSE data and control blocks. */
export function createSSEParser(
  onFrame: (frame: SSEFrame) => void,
  onControl?: (control: Pick<SSEFrame, "id" | "retry">) => void,
) {
  const lineParts: string[] = [];
  const lineEnd = /\r\n|[\r\n]/g;
  let skipLF = false;
  let eventName = "";
  let dataLines: string[] = [];
  let frameId: string | undefined;
  let retry: number | undefined;

  function dispatch() {
    if (!dataLines.length) {
      if (frameId !== undefined || retry !== undefined) onControl?.({ id: frameId, retry });
      eventName = "";
      frameId = undefined;
      retry = undefined;
      return;
    }
    const frame: SSEFrame = {
      data: dataLines.join("\n"),
      ...(frameId !== undefined ? { id: frameId } : {}),
      ...(eventName ? { event: eventName } : {}),
      ...(retry !== undefined ? { retry } : {}),
    };
    eventName = "";
    dataLines = [];
    frameId = undefined;
    retry = undefined;
    onFrame(frame);
  }

  function processLine(line: string) {
    if (line === "") {
      dispatch();
      return;
    }
    if (line.startsWith(":")) return; // Keepalive comment.
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    switch (field) {
      case "data":
        dataLines.push(value);
        break;
      case "event":
        eventName = value;
        break;
      case "id":
        if (!value.includes("\0")) frameId = value;
        break;
      case "retry":
        if (/^\d+$/.test(value)) retry = Number(value);
        break;
    }
  }

  return {
    feed(chunk: string) {
      if (!chunk) return;
      let start = skipLF && chunk[0] === "\n" ? 1 : 0;
      lineEnd.lastIndex = start;
      for (let match = lineEnd.exec(chunk); match; match = lineEnd.exec(chunk)) {
        const part = chunk.slice(start, match.index);
        if (lineParts.length) {
          lineParts.push(part);
          processLine(lineParts.join(""));
          lineParts.length = 0;
        } else {
          processLine(part);
        }
        start = lineEnd.lastIndex;
      }
      if (start < chunk.length) lineParts.push(chunk.slice(start));
      skipLF = chunk.endsWith("\r");
    },
    flush() {
      if (lineParts.length) {
        processLine(lineParts.join(""));
        lineParts.length = 0;
      }
      skipLF = false;
      dispatch();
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
const FATAL_STATUSES = new Set([400, 401, 403, 405, 413, 415]);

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
  private retryDelayOverride: number | null = null;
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

  private scheduleReconnect(reason?: string) {
    if (this.stopped || this.paused || this.isHidden()) return;
    const minMs = this.options.minBackoffMs ?? 500;
    const maxMs = this.options.maxBackoffMs ?? 15_000;
    const base = this.retryDelayOverride ?? Math.min(maxMs, minMs * Math.pow(2, Math.min(this.attempt, 6)));
    this.retryDelayOverride = null;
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

      const decoder = new TextDecoder();
      const applyControl = ({ id, retry }: Pick<SSEFrame, "id" | "retry">) => {
        if (id !== undefined) this.lastEventId = id;
        if (retry !== undefined) this.retryDelayOverride = Math.max(250, Math.min(30_000, retry));
      };
      const parser = createSSEParser(frame => {
        if (controller.signal.aborted || this.stopped || this.paused) return;
        let parsed: ObserveStreamEvent | null;
        try {
          parsed = JSON.parse(frame.data);
        } catch (cause) {
          throw new Error("Observe stream protocol error: invalid event JSON.", { cause });
        }
        if (!parsed || typeof parsed.type !== "string" || !parsed.type ||
          !Number.isInteger(parsed.seq) || parsed.seq < 0 || typeof parsed.timestamp !== "string") {
          throw new Error("Observe stream protocol error: invalid event envelope.");
        }
        try {
          this.options.onEvent(parsed);
        } catch (cause) {
          throw new Error("Observe stream consumer could not apply an event.", { cause });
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
          if (value) parser.feed(decoder.decode(value, { stream: true }));
        }
        parser.feed(decoder.decode());
        parser.flush();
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
        this.scheduleReconnect("Stream ended; reconnecting…");
      }
    } catch (error) {
      if (controller.signal.aborted || this.stopped || this.paused) return;
      const message = error instanceof Error ? error.message : String(error);
      this.scheduleReconnect(message);
    } finally {
      if (this.controller === controller) {
        this.controller = null;
      }
    }
  }
}
