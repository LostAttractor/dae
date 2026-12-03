import { useEffect, useMemo, useState } from "react";
import { currentObserveHistory } from "./session-history.ts";
import { withTabClosedFlows } from "./session-stats.ts";
import { isActiveFlow, type FlowFilter, type ObserveStatsResponse } from "./types.ts";

const TAB_STATS_THROTTLE_MS = 1200;

export function useTabStats(
  server: ObserveStatsResponse | null, filter: FlowFilter, historySize: number | undefined,
  topK: number, active: boolean,
) {
  const history = historySize === 0 ? currentObserveHistory() : undefined;
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    if (!active || !history) return;
    setRevision(r => r + 1);
    let timer: ReturnType<typeof setTimeout> | undefined;
    let dirtyWhileHidden = false;
    const bump = () => {
      if (typeof document !== "undefined" && document.hidden) {
        dirtyWhileHidden = true;
        return;
      }
      setRevision(r => r + 1);
    };
    const schedule = () => {
      if (typeof document !== "undefined" && document.hidden) {
        dirtyWhileHidden = true;
        return;
      }
      timer ??= setTimeout(() => {
        timer = undefined;
        bump();
      }, TAB_STATS_THROTTLE_MS);
    };
    const onVisibility = () => {
      if (typeof document !== "undefined" && !document.hidden && dirtyWhileHidden) {
        dirtyWhileHidden = false;
        setRevision(r => r + 1);
      }
    };
    const unsubscribe = history.subscribe(event => {
      if (event.type === "flow_close" || event.type === "flow_remove" || event.type === "flow_snapshot" ||
          (event.flow && !isActiveFlow(event.flow)) || event.removed_flow_ids?.length ||
          event.flows?.some(flow => !isActiveFlow(flow))) schedule();
    }, () => {}, schedule);
    if (typeof document !== "undefined") document.addEventListener("visibilitychange", onVisibility);
    return () => {
      clearTimeout(timer);
      unsubscribe();
      if (typeof document !== "undefined") document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [active, history]);
  return useMemo(() => server && history ? withTabClosedFlows(server, history, filter, topK) : server,
    [server, history, filter, topK, revision]);
}
