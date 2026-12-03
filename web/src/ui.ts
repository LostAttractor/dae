// Shared visual roles; web/DESIGN.md describes when to use each.

// Text roles on Kumo's type scale (12, 13, 14 and 16px). Card titles lead their card;
// group labels sit quietly above the controls they name.
export const cardTitle = "text-base font-semibold text-kumo-default";
export const groupLabel = "text-sm font-medium text-kumo-subtle";

// A block framed inside a card uses the same outline as Kumo's cards and controls.
// Subtle text keeps 4.5:1 contrast only on the base surface, so frames are not filled.
const outline = "rounded-lg ring ring-kumo-line";
export const framedOutline = outline;
export const framed = `${framedOutline} p-4`;
// One frame around a list; rows are divided by top hairlines between visible siblings.
export const framedList = `${framedOutline} [&>:not([hidden])~*:not([hidden])]:border-t [&>:not([hidden])~*:not([hidden])]:border-kumo-hairline`;
// Details that belong to the row above, ruled like Kumo's nested collapsible panel.
export const nested = "border-l-2 border-kumo-fill pl-4";

// Code, fingerprints and raw values.
export const codeBlock = "rounded-lg bg-kumo-recessed px-3 py-2.5 font-mono text-xs/relaxed";

// The tab list clips overflow, so focus rings are drawn inside each tab.
export const inset = "focus-visible:ring-inset";

// Floating layers follow Kumo's menus: a control surface lifted by a shadow. Dark mode
// barely shows shadows, so the control surface is one step lighter than cards there.
export const floating = "rounded-lg bg-kumo-control shadow-lg ring ring-kumo-line";

/** Convert an ISO-3166 alpha-2 country code (e.g. "CN", "US") to its Unicode flag emoji. */
export function countryCodeToFlag(code: string | undefined): string {
  if (!code) return "";
  const cc = code.trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(cc) || cc === "ZZ" || cc === "XX") return "";
  return String.fromCodePoint(0x1f1e6 + cc.charCodeAt(0) - 65, 0x1f1e6 + cc.charCodeAt(1) - 65);
}

/** Format a 2-letter ISO country code with its flag emoji prefix (e.g. "🇨🇳 CN"). */
export function formatCountryBadge(code: string | undefined): string {
  if (!code) return "";
  const trimmed = code.trim();
  const flag = countryCodeToFlag(trimmed);
  return flag ? `${flag} ${trimmed.toUpperCase()}` : trimmed;
}
