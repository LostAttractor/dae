import { currentObserveHistory } from "./session-history.ts";
import { createBrowserObserveStream } from "./stream.ts";

export function startPanelMetadata() {
  const owner = currentObserveHistory();
  if (!owner) return;
  const stream = createBrowserObserveStream({
    requestBody: { channels: ["flows", "dns", "l7"], window: "all", throttle_ms: 1500, batch_ms: 1000, snapshot: true },
    onEvent: event => owner.receive(event),
    onStatus: (status, error) => owner.setStatus(status, error),
  });
  stream.start();
  return stream;
}
