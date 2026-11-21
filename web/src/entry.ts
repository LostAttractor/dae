import "./style.css";
import { followColorScheme } from "./color-mode.ts";

followColorScheme();
const api = await import("./api.ts").catch(() => {
  document.getElementById("app")!.textContent = "Unable to load the API configuration. Check /dae-web.json and reload.";
});
if (api) {
  if (api.loginAvailable) void import("./app.ts");
  else void import("./setup.tsx");
}
