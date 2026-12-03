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

export function allocateEndpointSlots(
  nodes: readonly Endpoint[],
  tracked: ReadonlySet<string>,
  sampled: ReadonlySet<string>,
  previous: ReadonlyMap<string, number>,
): Map<string, number> {
  const candidates: { id: string; key: string; priority: number; retained: boolean }[] = [];
  for (const node of nodes) {
    const key = endpointKey(node);
    if (!key) continue;
    const retained = previous.has(node.id);
    const priority = tracked.has(node.id) ? 0 : sampled.has(node.id) ? 1
      : retained && tracked.size > 0 ? 2 : node.column === "source" ? 3 : 4;
    candidates.push({ id: node.id, key, priority, retained });
  }
  // The same visible graph has the same initial assignment regardless of rate or layout ordering.
  candidates.sort((a, b) => a.priority - b.priority || Number(b.retained) - Number(a.retained) ||
    a.key.localeCompare(b.key) || a.id.localeCompare(b.id));
  const winners = candidates.slice(0, endpointPalette.length);
  const next = new Map<string, number>();
  const occupied = new Set<number>();
  for (const { id } of winners) {
    const slot = previous.get(id);
    if (slot !== undefined) {
      next.set(id, slot);
      occupied.add(slot);
    }
  }
  for (const { id, key } of winners) {
    if (next.has(id)) continue;
    let hash = 2166136261;
    for (let i = 0; i < key.length; i++) hash = Math.imul(hash ^ key.charCodeAt(i), 16777619);
    let slot = (hash >>> 0) % endpointPalette.length;
    while (occupied.has(slot)) slot = (slot + 1) % endpointPalette.length;
    next.set(id, slot);
    occupied.add(slot);
  }
  return next;
}

export function endpointColor(slots: ReadonlyMap<string, number>, id: string, isDark: boolean): string | undefined {
  const slot = slots.get(id);
  return slot === undefined ? undefined : endpointPalette[slot]?.[isDark ? 1 : 0];
}
