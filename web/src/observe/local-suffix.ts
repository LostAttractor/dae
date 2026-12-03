const MAC_PATTERN = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
const IPV4_PATTERN = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const IPV6_PATTERN = /^[0-9a-f:]+$/i;
const KNOWN_LOCAL_SUFFIX_PATTERN =
  /(\.(?:home\.arpa|local|lan|internal|home\.[a-z0-9-]+\.[a-z]{2,}))$/i;

export function isIpLiteral(value: string): boolean {
  const trimmed = value.trim().replace(/^\[|\]$/g, "");
  if (!trimmed) return false;
  if (IPV4_PATTERN.test(trimmed)) return true;
  return trimmed.includes(":") && IPV6_PATTERN.test(trimmed);
}

/** Detect the longest local DNS domain suffix shared by >= 2 hostnames (e.g. `.home.arpa`). */
export function detectCommonLocalSuffix(labels: readonly string[]): string | undefined {
  const counts = new Map<string, number>();
  for (const raw of labels) {
    const label = raw.trim().replace(/\.$/, "");
    if (!label || isIpLiteral(label) || MAC_PATTERN.test(label)) continue;
    const parts = label.split(".");
    if (parts.length < 2) continue;
    const lowerParts = parts.map(p => p.toLowerCase());
    for (let i = 1; i < lowerParts.length; i++) {
      const segCount = lowerParts.length - i;
      const suffix = `.${lowerParts.slice(i).join(".")}`;
      if (segCount >= 2 || suffix === ".local" || suffix === ".lan" || suffix === ".internal") {
        counts.set(suffix, (counts.get(suffix) ?? 0) + 1);
      }
    }
  }
  let bestSuffix: string | undefined;
  let bestLen = 0;
  for (const [suffix, count] of counts) {
    if (count < 2) continue;
    if (suffix.length > bestLen) {
      bestLen = suffix.length;
      bestSuffix = suffix;
    }
  }
  return bestSuffix;
}

/** Strip a shared or well-known local DNS suffix from a host label gracefully. */
export function stripLocalDnsSuffix(
  label: string,
  sharedSuffix?: string,
): { compact: string; strippedSuffix?: string } {
  const trimmed = label.trim().replace(/\.$/, "");
  if (!trimmed || isIpLiteral(trimmed) || MAC_PATTERN.test(trimmed)) {
    return { compact: trimmed || label };
  }
  if (sharedSuffix && trimmed.toLowerCase().endsWith(sharedSuffix.toLowerCase())) {
    const prefix = trimmed.slice(0, trimmed.length - sharedSuffix.length);
    if (prefix.length > 0) {
      return { compact: prefix, strippedSuffix: trimmed.slice(prefix.length) };
    }
  }
  const match = trimmed.match(KNOWN_LOCAL_SUFFIX_PATTERN);
  if (match && match[1]) {
    const prefix = trimmed.slice(0, trimmed.length - match[1].length);
    if (prefix.length > 0) {
      return { compact: prefix, strippedSuffix: match[1] };
    }
  }
  return { compact: trimmed };
}
