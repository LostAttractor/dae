import { currentObserveHistory } from "./session-history.ts";
import { useCallback, useRef, useSyncExternalStore } from "react";
import { request } from "../api.ts";
import { createBrowserObserveStream } from "./stream.ts";
import {
  createObserveStoreCore,
  MAX_DNS_QUERIES,
  MAX_FLOWS,
  MAX_L7_EXCHANGES,
  type CreateObserveStoreCoreOptions,
} from "./store-core.ts";
import type { ObserveStore, ObserveStoreState } from "./types.ts";

export { MAX_DNS_QUERIES, MAX_FLOWS, MAX_L7_EXCHANGES };

export type CreateObserveStoreOptions = Partial<CreateObserveStoreCoreOptions>;

export function createObserveStore(options: CreateObserveStoreOptions = {}): ObserveStore {
  return createObserveStoreCore({
    history: options.history ?? currentObserveHistory(),
    requestFn: options.requestFn ?? request,
    createStream: options.createStream ?? (opts => createBrowserObserveStream(opts)),
    scheduleFrame:
      options.scheduleFrame ??
      (callback => {
        if (typeof requestAnimationFrame === "function") {
          const id = requestAnimationFrame(callback);
          return () => cancelAnimationFrame(id);
        }
        callback();
        return () => {};
      }),
    batchIntervalMs: options.batchIntervalMs,
    maxFlows: options.maxFlows,
    maxL7: options.maxL7,
    maxDNS: options.maxDNS,
  });
}

export function shallowEqual<T>(a: T, b: T): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== "object" || a === null || typeof b !== "object" || b === null) return false;
  const keysA = Object.keys(a as Record<string, unknown>);
  const keysB = Object.keys(b as Record<string, unknown>);
  if (keysA.length !== keysB.length) return false;
  for (let i = 0; i < keysA.length; i++) {
    const key = keysA[i]!;
    if (!Object.prototype.hasOwnProperty.call(b, key) || !Object.is((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key])) {
      return false;
    }
  }
  return true;
}

/**
 * Subscribe to a derived slice of ObserveStoreState so components ONLY re-render
 * when their own slice changes (eliminates 4x/sec whole-tree React reconciliation).
 */
export function useObserveSelector<T>(
  store: ObserveStore,
  selector: (state: ObserveStoreState) => T,
  isEqual: (a: T, b: T) => boolean = shallowEqual,
): T {
  const selectorRef = useRef(selector);
  const equalRef = useRef(isEqual);
  selectorRef.current = selector;
  equalRef.current = isEqual;

  const cacheRef = useRef<{ store: ObserveStore; state: ObserveStoreState; value: T } | null>(null);

  const getSnapshot = useCallback((): T => {
    const nextState = store.getState();
    const cached = cacheRef.current;
    if (cached && cached.store === store && cached.state === nextState) {
      return cached.value;
    }
    const nextValue = selectorRef.current(nextState);
    if (cached && cached.store === store && equalRef.current(cached.value, nextValue)) {
      cached.state = nextState;
      return cached.value;
    }
    cacheRef.current = { store, state: nextState, value: nextValue };
    return nextValue;
  }, [store]);

  return useSyncExternalStore(store.subscribe, getSnapshot, getSnapshot);
}
