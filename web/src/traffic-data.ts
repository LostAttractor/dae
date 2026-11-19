export function bytes(value = 0) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++; }
  return `${value.toLocaleString(undefined, { maximumFractionDigits: unit ? 1 : 0 })} ${units[unit]}`;
}

export function share(value = 0, total = 0) {
  if (value <= 0 || total <= 0) return "";
  const pct = (value * 100) / total;
  if (pct < 0.05) return "<0.1%";
  if (pct < 10) return `${pct.toFixed(1)}%`;
  return `${Math.round(pct)}%`;
}

export const rate = (value = 0) => `${bytes(value)}/s`;

export const series = [
  { key: "upload", name: "Upload", color: "var(--chart-upload)", dash: "5 4" },
  { key: "download", name: "Download", color: "var(--chart-download)" },
];
