import { classifyEdgeVisualStyle, type EdgeVisualStyle, type LayoutEdge } from "./topology-layout.ts";

export const routeNames: Record<EdgeVisualStyle, string> = {
  proxy: "Proxy",
  kernel_direct: "Kernel Direct",
  userspace_direct: "Userspace Direct",
  mitm: "MITM",
  block: "Blocked",
  mixed: "Mixed",
};

export interface CardRoutes {
  incoming: boolean;
  styles: EdgeVisualStyle[];
  activity: "transferring" | "connected" | "idle";
}

// Use the same logical links as the spotlight, including the members of bundled trunks.
export function collectCardRoutes(edges: readonly Pick<LayoutEdge, "edge">[]): Map<string, CardRoutes> {
  const targets = new Set(edges.map(({ edge }) => edge.target));
  const totals = new Map<string, Map<EdgeVisualStyle, { rate: number; active: number; bytes: number; flows: number }>>();
  for (const { edge } of edges) {
    const style = classifyEdgeVisualStyle(edge);
    // An unclassified link has no evidence for a particular card color.
    if (style === "mixed" && edge.verdict !== "mixed" && edge.datapath !== "mixed") continue;
    const endpoints = targets.has(edge.source) ? [edge.target] : [edge.target, edge.source];
    for (const id of endpoints) {
      let node = totals.get(id);
      if (!node) {
        node = new Map();
        totals.set(id, node);
      }
      let path = node.get(style);
      if (!path) {
        path = { rate: 0, active: 0, bytes: 0, flows: 0 };
        node.set(style, path);
      }
      path.rate += edge.upload_rate_bps + edge.download_rate_bps;
      path.active += edge.active_flows;
      path.bytes += edge.upload_bytes + edge.download_bytes;
      path.flows += edge.total_flows;
    }
  }
  const result = new Map<string, CardRoutes>();
  for (const [id, node] of totals) {
    // Current traffic leads. Idle paths use active flows, then recorded traffic.
    const ranked = [...node].sort(([keyA, a], [keyB, b]) =>
      b.rate - a.rate || b.active - a.active || b.bytes - a.bytes || b.flows - a.flows || keyA.localeCompare(keyB)
    );
    const [primary, counters] = ranked[0]!;
    const activity = primary === "block" ? "idle" : counters.rate > 0 ? "transferring" : counters.active > 0 ? "connected" : "idle";
    result.set(id, { incoming: targets.has(id), styles: ranked.map(([style]) => style), activity });
  }
  return result;
}
