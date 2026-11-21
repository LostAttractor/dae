import { apiTarget } from "../tooling/api-target.ts";

const response = await fetch("/dae-web.json", {
  mode: "same-origin", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(10000),
});
if (!response.ok) throw new Error(`Cannot load /dae-web.json (HTTP ${response.status})`);
const config = await response.json();
const target = config?.api_origin;
if (typeof target !== "string" || Object.keys(config).length !== 1 || apiTarget(target) !== target) {
  throw new Error("Invalid API origin in /dae-web.json");
}
export const origin = target || location.origin;
