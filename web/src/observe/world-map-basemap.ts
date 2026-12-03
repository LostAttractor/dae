import { geoGraticule10, geoOrthographic, geoPath, type GeoPermissibleObjects, type GeoProjection } from "d3-geo";
import type { DecodedCountryFeature } from "./world-map-data.ts";

const graticule = geoGraticule10();

interface CountryPaint {
  countries: readonly DecodedCountryFeature[];
  isDark: boolean;
}

export function paintGlobeBase(
  octx: CanvasRenderingContext2D,
  { width, height, countries, isDark, selectedCountry, hoveredCountryCode }: CountryPaint & {
    width: number; height: number; selectedCountry?: string | null; hoveredCountryCode?: string | null;
  },
  effectiveFills: ReadonlyMap<string, string>, areaColor: string, originColor: string,
  rot: [number, number, number], radius: number, dpr: number,
) {
  const cx = width / 2, cy = height / 2;
  octx.save();
  octx.setTransform(dpr, 0, 0, dpr, 0, 0);
  octx.clearRect(0, 0, width, height);

  // Atmospheric outer rim halo.
  const haloOuter = radius * 1.18;
  const halo = octx.createRadialGradient(cx, cy, radius * 0.88, cx, cy, haloOuter);
  if (isDark) {
    halo.addColorStop(0, "rgba(56, 189, 248, 0.24)");
    halo.addColorStop(0.42, "rgba(66, 144, 240, 0.1)");
    halo.addColorStop(1, "rgba(15, 23, 42, 0)");
  } else {
    halo.addColorStop(0, "rgba(2, 132, 199, 0.14)");
    halo.addColorStop(0.48, "rgba(66, 144, 240, 0.05)");
    halo.addColorStop(1, "rgba(255, 255, 255, 0)");
  }
  octx.fillStyle = halo;
  octx.beginPath();
  octx.arc(cx, cy, haloOuter, 0, Math.PI * 2);
  octx.fill();

  // Clipped ocean sphere + graticule + countries.
  octx.save();
  octx.beginPath();
  octx.arc(cx, cy, radius, 0, Math.PI * 2);
  octx.clip();

  // Offset 3D spherical ocean gradient.
  const ocean = octx.createRadialGradient(
    cx - radius * 0.3,
    cy - radius * 0.3,
    radius * 0.08,
    cx,
    cy,
    radius * 1.08,
  );
  if (isDark) {
    ocean.addColorStop(0, "#1c273a");
    ocean.addColorStop(0.6, "#111826");
    ocean.addColorStop(1, "#0a0f18");
  } else {
    ocean.addColorStop(0, "#f9fcff");
    ocean.addColorStop(0.62, "#eaf2fc");
    ocean.addColorStop(1, "#d5e4f6");
  }
  octx.fillStyle = ocean;
  octx.fillRect(cx - radius - 2, cy - radius - 2, radius * 2 + 4, radius * 2 + 4);

  const proj = geoOrthographic()
    .translate([cx, cy])
    .scale(radius)
    .clipAngle(90)
    .rotate(rot);
  const path = geoPath(proj, octx);

  // Subtle spherical graticule.
  octx.beginPath();
  path(graticule);
  octx.strokeStyle = isDark ? "rgba(148, 163, 184, 0.085)" : "rgba(15, 23, 42, 0.065)";
  octx.lineWidth = 0.65;
  octx.stroke();

  // Country choropleth polygons.
  const borderColor = isDark ? "rgba(15, 23, 42, 0.72)" : "rgba(255, 255, 255, 0.9)";
  let hoveredFeature: DecodedCountryFeature | null = null;
  let selectedFeature: DecodedCountryFeature | null = null;

  for (let i = 0; i < countries.length; i++) {
    const c = countries[i]!;
    const fill = effectiveFills.get(c.id) ?? areaColor;
    octx.beginPath();
    path(c.geometry as GeoPermissibleObjects);
    octx.fillStyle = fill;
    octx.fill();
    octx.strokeStyle = borderColor;
    octx.lineWidth = 0.55;
    octx.stroke();
    if (hoveredCountryCode && c.alpha2 === hoveredCountryCode) hoveredFeature = c;
    if (selectedCountry && c.alpha2 === selectedCountry) selectedFeature = c;
  }

  // Bright highlight border on hovered & selected countries.
  if (hoveredFeature) {
    octx.beginPath();
    path(hoveredFeature.geometry as GeoPermissibleObjects);
    octx.fillStyle = isDark ? "rgba(56, 189, 248, 0.16)" : "rgba(37, 99, 235, 0.12)";
    octx.fill();
    octx.strokeStyle = originColor;
    octx.lineWidth = 1.7;
    octx.stroke();
  }
  if (selectedFeature) {
    octx.beginPath();
    path(selectedFeature.geometry as GeoPermissibleObjects);
    octx.strokeStyle = isDark ? "#38bdf8" : "#0051c3";
    octx.lineWidth = 2.0;
    octx.stroke();
  }

  // Subtle inner limb shading to give true 3D spherical curvature.
  const limb = octx.createRadialGradient(cx, cy, radius * 0.74, cx, cy, radius);
  limb.addColorStop(0, "rgba(0, 0, 0, 0)");
  limb.addColorStop(1, isDark ? "rgba(4, 8, 16, 0.45)" : "rgba(15, 23, 42, 0.1)");
  octx.fillStyle = limb;
  octx.fillRect(cx - radius - 2, cy - radius - 2, radius * 2 + 4, radius * 2 + 4);

  octx.restore();

  // Crisp atmospheric horizon rim stroke.
  octx.beginPath();
  octx.arc(cx, cy, radius, 0, Math.PI * 2);
  octx.strokeStyle = isDark ? "rgba(125, 211, 252, 0.28)" : "rgba(2, 132, 199, 0.26)";
  octx.lineWidth = 1.25;
  octx.stroke();

  octx.restore();
}

export function paintFlatBase(
  octx: CanvasRenderingContext2D, { countries, countryFills, areaColor, isDark }: CountryPaint & {
    countryFills: ReadonlyMap<string, string>; areaColor: string;
  }, projection: GeoProjection, invSqrtZoom: number,
) {
  const path = geoPath(projection, octx);
  octx.beginPath();
  path(graticule);
  octx.strokeStyle = isDark ? "rgba(255, 255, 255, 0.06)" : "rgba(15, 23, 42, 0.06)";
  octx.lineWidth = 0.75 * invSqrtZoom;
  octx.stroke();

  const borderColor = isDark ? "#28364c" : "#ffffff";
  const activeCoastColor = isDark ? "rgba(56, 189, 248, 0.50)" : "rgba(37, 99, 235, 0.36)";
  const active2DCountries: DecodedCountryFeature[] = [];

  for (let i = 0; i < countries.length; i++) {
    const c = countries[i]!;
    const fill = countryFills.get(c.id) ?? areaColor;
    octx.beginPath();
    path(c.geometry as GeoPermissibleObjects);
    octx.fillStyle = fill;
    octx.fill();
    octx.strokeStyle = borderColor;
    octx.lineWidth = 0.6 * invSqrtZoom;
    octx.stroke();
    if (fill !== areaColor) active2DCountries.push(c);
  }

  if (active2DCountries.length > 0) {
    octx.beginPath();
    for (let i = 0; i < active2DCountries.length; i++) {
      path(active2DCountries[i]!.geometry as GeoPermissibleObjects);
    }
    octx.strokeStyle = activeCoastColor;
    octx.lineWidth = 0.95 * invSqrtZoom;
    octx.stroke();
  }
}
