import type { TopologyNode } from "./types.ts";

// Fixed sRGB pairs (light / dark). Adjacent hues also vary in lightness; the
// closest two colors in either theme are at least 0.12 apart in OKLab.
export const endpointPalette = [
  ["#aa1a0d", "#f86955"], ["#ba6300", "#ffb70f"], ["#6e5d00", "#afa100"],
  ["#3b9302", "#8fe96f"], ["#007966", "#00bfa7"], ["#0094b6", "#00ebff"],
  ["#2551bf", "#6297ff"], ["#7635aa", "#b97af4"], ["#b14cb2", "#ffa0ff"],
  ["#9e1c6e", "#ea67b0"],
] as const;

type Endpoint = Pick<TopologyNode, "id" | "column" | "kind">;

export function endpointKey(node: Endpoint): string | undefined {
  if (node.column === "destination") {
    if (node.kind === "ip" && node.id.startsWith("dst:ip:") && node.id !== "dst:ip:unknown" && node.id.length > 7) return node.id;
    if (node.kind !== "domain") return;
    const domain = /^dst:(?:domain|dom|site):(.+)$/.exec(node.id)?.[1]?.split("@")[0]?.toLowerCase().replace(/\.$/, "");
    if (domain) return "dst:domain:" + domain;
  } else if (node.column === "source") {
    const match = /^src:(dev|ip|proc):(.+)$/.exec(node.id);
    if (match && match[2] !== "unknown" && node.kind === (match[1] === "proc" ? "process" : "device")) return node.id;
  }
}

export function identityAccentColor(key: string, isDark: boolean): string {
  let hash = 2166136261;
  for (let i = 0; i < key.length; i++) hash = Math.imul(hash ^ key.charCodeAt(i), 16777619);
  return endpointPalette[(hash >>> 0) % endpointPalette.length]![isDark ? 1 : 0];
}

export function selectEndpointColors(
  nodes: readonly Endpoint[],
  isDark: boolean,
  tracked?: ReadonlySet<string>,
  sampled?: ReadonlySet<string>,
  previous?: ReadonlyMap<string, string>,
): Map<string, string> {
  const candidates: { id: string; key: string; priority: number; retained: boolean }[] = [];
  for (const node of nodes) {
    const key = endpointKey(node);
    if (!key) continue;
    const retained = previous?.has(node.id) ?? false;
    const priority = tracked?.has(node.id) ? 0 : sampled?.has(node.id) ? 1
      : retained && tracked?.size ? 2 : node.column === "source" ? 3 : 4;
    candidates.push({ id: node.id, key, priority, retained });
  }
  candidates.sort((a, b) => a.priority - b.priority || Number(b.retained) - Number(a.retained) ||
    a.key.localeCompare(b.key) || a.id.localeCompare(b.id));
  return new Map(candidates.slice(0, endpointPalette.length).map(({ id, key }) => [id, identityAccentColor(key, isDark)]));
}
