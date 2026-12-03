import { apiOrigin, loginAvailable } from "../api.ts";
import { createSSEParser, ObserveStreamClient, type ObserveStreamOptions, type SSEFrame } from "./sse-parser.ts";

export { createSSEParser, ObserveStreamClient, type ObserveStreamOptions, type SSEFrame };

export type BrowserStreamOptions = Omit<ObserveStreamOptions, "originFn" | "credentialsMode" | "isHiddenFn" | "subscribeVisibility"> & {
  originFn?: () => string;
  credentialsMode?: ObserveStreamOptions["credentialsMode"];
};

export function createBrowserObserveStream(options: BrowserStreamOptions): ObserveStreamClient {
  return new ObserveStreamClient({
    onAccessDenied: () => window.dispatchEvent(new Event("dae-observe-access-denied")),
    ...options,
    originFn: options.originFn ?? apiOrigin,
    credentialsMode: options.credentialsMode ?? (loginAvailable ? "include" : "omit"),
    isHiddenFn: () => typeof document !== "undefined" && document.hidden,
    subscribeVisibility: listener => {
      if (typeof document === "undefined") return () => {};
      document.addEventListener("visibilitychange", listener);
      return () => document.removeEventListener("visibilitychange", listener);
    },
  });
}
