import type { ObserveHistory } from "./session-history.ts";

export const PREFIX = "dae.observe.v1/";
export const SCOPE_KEY = PREFIX + "scope";

export function storageKeys(storage: Storage) {
  const keys: string[] = [];
  for (let i = 0; i < storage.length; i++) {
    const key = storage.key(i);
    if (key?.startsWith(PREFIX)) keys.push(key);
  }
  return keys;
}

interface HistoryScope {
  key: string;
  history?: ObserveHistory;
  storage?: Storage;
}
let scope: HistoryScope | null | undefined;
let held: { key: string; entries: [string, string][] } | undefined;

export function activeHistoryScope() { return scope; }
export function savedHistoryScope() {
  if (held) return held.key;
  try { return globalThis.sessionStorage.getItem(SCOPE_KEY); }
  catch { return null; }
}

// A single unconfirmed denial locks the view and clears browser storage immediately.
// Only the same verified session can recover its sanitized metadata on the confirming read.
export function setObserveIdentity(next: string | null, persistent: boolean, allowRestore: boolean, confirming = false) {
  if (scope?.key === next || scope === null && next === null) {
    if (!confirming) held = undefined;
    return false;
  }
  if (confirming) {
    try {
      scope?.history?.flush();
      const storage = globalThis.sessionStorage;
      const key = storage.getItem(SCOPE_KEY);
      if (key) held = { key, entries: storageKeys(storage).map(name => [name, storage.getItem(name)!]) };
    } catch { held = undefined; }
  }
  scope?.history?.close();
  scope = next ? { key: next } : null;
  try {
    const storage = globalThis.sessionStorage;
    if (!allowRestore || !persistent || !next || storage.getItem(SCOPE_KEY) !== next) {
      for (const key of storageKeys(storage)) storage.removeItem(key);
      if (persistent && next) {
        storage.setItem(SCOPE_KEY, next);
        if (allowRestore && held?.key === next) {
          for (const [key, value] of held.entries) storage.setItem(key, value);
        }
      }
    }
    if (scope && persistent) scope.storage = storage;
  } catch { /* Storage can be unavailable in private browsing. */ }
  if (!confirming) held = undefined;
  return true;
}
