import { ShieldWarningIcon } from "@phosphor-icons/react";
import type { TopologyResponse } from "./types.ts";

export function InboundProbes({ probes }: { probes: TopologyResponse["inbound_probes"] }) {
  if (!probes) return null;
  const tcp = probes.tcp_syn_no_local_listener ?? 0;
  const udp = probes.udp_no_local_listener ?? 0;
  const drops = probes.budget_dropped ?? 0;
  if (!tcp && !udp && !drops) return null;

  const interfaces = Object.entries(probes.by_interface ?? {}).filter(([, count]) => count > 0)
    .sort(([a, x], [b, y]) => y - x || a.localeCompare(b))
    .map(([iface, count]) => `${iface}=${count}`).join(", ");
  const title = `Cumulative WAN counters · No local socket before NAT, TCP SYN: ${tcp}, UDP: ${udp} · Observation budget drops: ${drops}`;
  return (
    <span data-topology-inbound-probes="true" title={interfaces ? `${title} · By interface (all counters): ${interfaces}` : title}
      className="inline-flex h-7 items-center gap-1 rounded-md border border-sky-500/30 bg-sky-500/10 px-2 font-mono text-[11px] font-medium text-sky-700 tabular-nums dark:border-sky-400/35 dark:text-sky-300">
      <ShieldWarningIcon size={13} aria-hidden className="shrink-0" />
      <span>WAN no local socket {(tcp + udp).toLocaleString()}{drops > 0 && ` · Budget drops ${drops.toLocaleString()}`}</span>
    </span>
  );
}
