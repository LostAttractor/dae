// Go emits RFC 3339 timestamps with nanosecond precision. Date.parse alone
// would accept a response delivered just after a flow opened within the same millisecond.
export function nanoseconds(value: string): bigint | null {
  const millis = Date.parse(value);
  if (!Number.isFinite(millis)) return null;
  const fraction = /\.(\d{1,9})(?:Z|[+-]\d\d:\d\d)$/.exec(value)?.[1] ?? "";
  return BigInt(millis) * 1_000_000n + BigInt(fraction.padEnd(9, "0").slice(3));
}

// Date.parse is sufficient for chart axes. Snapshot and record ordering also need
// the sub-millisecond fraction when newer SSE and older HTTP responses race.
export function compareObserveTimes(a: string, b: string): number {
  if (a === b) return 0;
  const millis = Date.parse(a) - Date.parse(b);
  if (millis !== 0) return millis;
  return Number((nanoseconds(a) ?? 0n) - (nanoseconds(b) ?? 0n));
}
