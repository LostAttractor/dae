import { geoBounds, geoContains, geoDistance, geoInterpolate, geoNaturalEarth1, geoStream, type GeoPermissibleObjects } from "d3-geo";
import { feature } from "topojson-client";
import { geoCityKey, trafficArcKey, trafficArcPeerCity, trafficArcPeerCountry } from "./types.ts";
import type { GeoLocation, NodeGeo, ObserveGeoStat, ObserveTopEntry, ObserveTrafficArc } from "./types.ts";

/** Complete ISO 3166-1 numeric -> alpha-2 table covering Natural Earth 110m countries. */
export const ISO_NUMERIC_TO_ALPHA2: Readonly<Record<string, string>> = {
  "004": "AF", "008": "AL", "010": "AQ", "012": "DZ", "024": "AO", "031": "AZ", "032": "AR",
  "036": "AU", "040": "AT", "044": "BS", "050": "BD", "051": "AM", "056": "BE", "064": "BT",
  "068": "BO", "070": "BA", "072": "BW", "076": "BR", "084": "BZ", "090": "SB", "096": "BN",
  "100": "BG", "104": "MM", "108": "BI", "112": "BY", "116": "KH", "120": "CM", "124": "CA",
  "140": "CF", "144": "LK", "148": "TD", "152": "CL", "156": "CN", "158": "TW", "170": "CO",
  "178": "CG", "180": "CD", "188": "CR", "191": "HR", "192": "CU", "196": "CY", "203": "CZ",
  "204": "BJ", "208": "DK", "214": "DO", "218": "EC", "222": "SV", "226": "GQ", "231": "ET",
  "232": "ER", "233": "EE", "238": "FK", "242": "FJ", "246": "FI", "250": "FR", "260": "TF",
  "262": "DJ", "266": "GA", "268": "GE", "270": "GM", "275": "PS", "276": "DE", "288": "GH",
  "300": "GR", "304": "GL", "320": "GT", "324": "GN", "328": "GY", "332": "HT", "340": "HN",
  "344": "HK", "348": "HU", "352": "IS", "356": "IN", "360": "ID", "364": "IR", "368": "IQ",
  "372": "IE", "376": "IL", "380": "IT", "384": "CI", "388": "JM", "392": "JP", "398": "KZ",
  "400": "JO", "404": "KE", "408": "KP", "410": "KR", "414": "KW", "417": "KG", "418": "LA",
  "422": "LB", "426": "LS", "428": "LV", "430": "LR", "434": "LY", "440": "LT", "442": "LU",
  "446": "MO", "450": "MG", "454": "MW", "458": "MY", "466": "ML", "478": "MR", "484": "MX",
  "496": "MN", "498": "MD", "499": "ME", "504": "MA", "508": "MZ", "512": "OM", "516": "NA",
  "524": "NP", "528": "NL", "540": "NC", "548": "VU", "554": "NZ", "558": "NI", "562": "NE",
  "566": "NG", "578": "NO", "586": "PK", "591": "PA", "598": "PG", "600": "PY", "604": "PE",
  "608": "PH", "616": "PL", "620": "PT", "624": "GW", "626": "TL", "630": "PR", "634": "QA",
  "642": "RO", "643": "RU", "646": "RW", "682": "SA", "686": "SN", "688": "RS", "694": "SL",
  "702": "SG", "703": "SK", "704": "VN", "705": "SI", "706": "SO", "710": "ZA", "716": "ZW",
  "724": "ES", "728": "SS", "729": "SD", "732": "EH", "740": "SR", "748": "SZ", "752": "SE",
  "756": "CH", "760": "SY", "762": "TJ", "764": "TH", "768": "TG", "780": "TT", "784": "AE",
  "788": "TN", "792": "TR", "795": "TM", "800": "UG", "804": "UA", "807": "MK", "818": "EG",
  "826": "GB", "834": "TZ", "840": "US", "854": "BF", "858": "UY", "860": "UZ", "862": "VE",
  "887": "YE", "894": "ZM",
};

export type ArcBudgetMode = "top24" | "top60" | "all";

export const GLOBE_MIN_ZOOM = 0.85;
export const GLOBE_MAX_ZOOM = 4.5;
export const GLOBE_MAX_LAT = 70;
export const MAP2D_MIN_ZOOM = 1;
export const MAP2D_MAX_ZOOM = 5;
/** Shared unit-sphere anchor radius for WebGL2 land surface markers, needles, rings, arc roots, and 2D HUD projection. */
export const SURFACE_ANCHOR_RADIUS = 1.002;

const DEG2RAD = Math.PI / 180;

export interface DecodedCountryFeature {
  id: string;
  alpha2: string;
  name: string;
  geometry: GeoJSON.GeometryObject;
  bounds: ReturnType<typeof geoBounds>;
}

export interface LocalRouterOrigin {
  lat: number;
  lon: number;
  label: string;
  city?: string;
  countryCode?: string;
  available: boolean;
}

export interface GlobeArcPoint3D {
  x: number;
  y: number;
  depth: number;
  rho: number;
  visible: boolean;
  alpha: number;
  t: number;
}

/** Symbol sizes follow the projected radius in CSS pixels, with readable bounds for distant and close views. */
export function globeSymbolScale(projectedRadius: number): number {
  return Math.max(0.55, Math.min(2.8, (projectedRadius / 235) ** 0.85));
}

export function hitsGlobeArc(points: readonly GlobeArcPoint3D[], x: number, y: number, tolerance = 4): boolean {
  for (let i = 1; i < points.length; i++) {
    const a = points[i - 1]!, b = points[i]!;
    if (!a.visible || !b.visible || Math.min(a.alpha, b.alpha) <= 0.02) continue;
    if (x < Math.min(a.x, b.x) - tolerance || x > Math.max(a.x, b.x) + tolerance ||
        y < Math.min(a.y, b.y) - tolerance || y > Math.max(a.y, b.y) + tolerance) continue;
    const dx = b.x - a.x, dy = b.y - a.y;
    const lengthSquared = dx * dx + dy * dy;
    const t = lengthSquared ? Math.max(0, Math.min(1, ((x - a.x) * dx + (y - a.y) * dy) / lengthSquared)) : 0;
    if (Math.hypot(x - a.x - t * dx, y - a.y - t * dy) <= tolerance) return true;
  }
  return false;
}

export interface RankedArcSelection {
  visible: ObserveTrafficArc[];
  totalCount: number;
  hoveredAdded: boolean;
}

export function normalizeLon(lon: number): number {
  if (!Number.isFinite(lon)) return 0;
  let wrapped = ((lon + 180) % 360 + 360) % 360 - 180;
  if (wrapped <= -180) wrapped = 180;
  return wrapped;
}

export function clampZoom(zoom: number, min: number, max: number): number {
  if (!Number.isFinite(zoom)) return min;
  return Math.max(min, Math.min(max, zoom));
}

export function clampGlobeLat(lat: number): number {
  if (!Number.isFinite(lat)) return 0;
  return Math.max(-GLOBE_MAX_LAT, Math.min(GLOBE_MAX_LAT, lat));
}

/** Center the 3D orthographic globe cleanly on the user's local router. */
export function computeInitialGlobeRotation(
  origin: Pick<LocalRouterOrigin, "lon" | "lat">,
): [number, number, number] {
  const rotLon = -normalizeLon(origin.lon);
  const clampedTilt = Math.max(-35, Math.min(35, origin.lat * 0.65));
  const rotLat = Number.isFinite(clampedTilt) ? -clampedTilt : 0;
  return [rotLon, rotLat, 0];
}

/**
 * Choose a clean 2D central meridian near the local router longitude whose antimeridian cut
 * falls in open ocean (avoiding sliced continents while keeping origin routes radiating left & right).
 */
export function computeMap2DCenterLon(originLon: number): number {
  if (!Number.isFinite(originLon)) return 0;
  const lon = normalizeLon(originLon);
  // Asia / Oceania: Pacific-centered (cut at -30° mid-Atlantic) keeps Eurasia, Africa & Americas intact.
  if (lon >= 60 || lon <= -150) return 150;
  // Europe / Africa / Middle East: Atlantic-Eurasia centered (cut at -170° mid-Pacific).
  if (lon >= -30 && lon < 60) return 10;
  // Americas: Western-hemisphere friendly cut in open Pacific (+160°).
  return -20;
}

/** Clamp 2D pan offsets so the map remains framed inside the viewport at any zoom level. */
export function clampMap2DPan(
  panX: number,
  panY: number,
  width: number,
  height: number,
  zoom: number,
): [number, number] {
  if (!Number.isFinite(zoom) || zoom <= 1) return [0, 0];
  const minX = width * (1 - zoom);
  const minY = height * (1 - zoom);
  const clampedX = Math.max(minX, Math.min(0, Number.isFinite(panX) ? panX : 0));
  const clampedY = Math.max(minY, Math.min(0, Number.isFinite(panY) ? panY : 0));
  return [clampedX, clampedY];
}

/** Compute cursor-anchored zoom + pan for the 2D map. */
export function computeZoomAroundPoint(
  currentZoom: number,
  targetZoom: number,
  panX: number,
  panY: number,
  focusX: number,
  focusY: number,
  width: number,
  height: number,
): { zoom: number; panX: number; panY: number } {
  const nextZoom = clampZoom(targetZoom, MAP2D_MIN_ZOOM, MAP2D_MAX_ZOOM);
  const safeCurrent = Math.max(MAP2D_MIN_ZOOM, currentZoom);
  const worldX = (focusX - panX) / safeCurrent;
  const worldY = (focusY - panY) / safeCurrent;
  const rawPanX = focusX - worldX * nextZoom;
  const rawPanY = focusY - worldY * nextZoom;
  const [clampedX, clampedY] = clampMap2DPan(rawPanX, rawPanY, width, height, nextZoom);
  return { zoom: nextZoom, panX: clampedX, panY: clampedY };
}

export function arcBudgetLimit(mode: ArcBudgetMode): number {
  if (mode === "top24") return 24;
  if (mode === "top60") return 60;
  return Number.POSITIVE_INFINITY;
}

/** Score an arc by traffic volume + live activity for deterministic Top-N budgeting. */
export function rankTrafficArcScore(arc: ObserveTrafficArc): number {
  const totalBytes = Math.max(0, (arc.upload_bytes || 0) + (arc.download_bytes || 0));
  const active = Math.max(0, arc.active_flows || 0);
  const flows = Math.max(0, arc.flows || 0);
  return totalBytes + active * 32_768 + flows * 1_024;
}

function compareTrafficArcs(a: ObserveTrafficArc, b: ObserveTrafficArc): number {
  const scoreDiff = rankTrafficArcScore(b) - rankTrafficArcScore(a);
  if (scoreDiff !== 0) return scoreDiff;
  const activeDiff = (b.active_flows || 0) - (a.active_flows || 0);
  if (activeDiff !== 0) return activeDiff;
  const flowDiff = (b.flows || 0) - (a.flows || 0);
  if (flowDiff !== 0) return flowDiff;
  const peerDiff = trafficArcPeerCountry(a).localeCompare(trafficArcPeerCountry(b));
  if (peerDiff !== 0) return peerDiff;
  return (a.via_node_name ?? "").localeCompare(b.via_node_name ?? "");
}

function matchesCountryCode(arc: ObserveTrafficArc, upperCode: string): boolean {
  return (
    trafficArcPeerCountry(arc) === upperCode ||
    (arc.via_country ? arc.via_country.toUpperCase() === upperCode : false)
  );
}

/**
 * Select the visible subset of arcs according to budget (`Top 24 | Top 60 | All`),
 * optional country selection filter, and hover-reveal (always surfaces hovered country's arcs).
 */
export function selectVisibleArcs(
  arcs: readonly ObserveTrafficArc[],
  options: {
    budget: ArcBudgetMode;
    selectedCountry?: string | null;
    hoveredCountry?: string | null;
  },
): RankedArcSelection {
  const selectedUpper = options.selectedCountry ? options.selectedCountry.toUpperCase() : null;
  const hoveredUpper = options.hoveredCountry ? options.hoveredCountry.toUpperCase() : null;

  const pool = selectedUpper ? arcs.filter(arc => matchesCountryCode(arc, selectedUpper)) : [...arcs];
  pool.sort(compareTrafficArcs);

  const limit = arcBudgetLimit(options.budget);
  const visible = Number.isFinite(limit) ? pool.slice(0, limit) : pool;
  let hoveredAdded = false;

  if (hoveredUpper && visible.length < pool.length) {
    const included = new Set<ObserveTrafficArc>(visible);
    let extraCount = 0;
    for (const arc of pool) {
      if (included.has(arc)) continue;
      if (!matchesCountryCode(arc, hoveredUpper)) continue;
      visible.push(arc);
      included.add(arc);
      hoveredAdded = true;
      extraCount++;
      if (extraCount >= 12) break;
    }
  }

  return {
    visible,
    totalCount: pool.length,
    hoveredAdded,
  };
}

/** Logarithmic destination pinpoint radius in [2.0px, 4.5px] — avoids clutter at 100+ countries. */
export function computeDestinationPinRadius(metric: number, maxMetric: number): number {
  if (!Number.isFinite(metric) || !Number.isFinite(maxMetric) || metric <= 0 || maxMetric <= 0) {
    return 2;
  }
  const ratio = Math.max(0, Math.min(1, Math.log1p(metric) / Math.log1p(maxMetric)));
  return 2 + ratio * 2.5;
}

export function isValidGeoCoord(lat?: number, lon?: number): boolean {
  return (
    typeof lat === "number" &&
    typeof lon === "number" &&
    Number.isFinite(lat) &&
    Number.isFinite(lon) &&
    (Math.abs(lat) > 0.001 || Math.abs(lon) > 0.001) &&
    lat >= -90 &&
    lat <= 90 &&
    lon >= -180 &&
    lon <= 180
  );
}

export function isoNumericToAlpha2(id: string | number | undefined, fallbackName?: string): string {
  if (id !== undefined && id !== null) {
    const padded = String(id).padStart(3, "0");
    const mapped = ISO_NUMERIC_TO_ALPHA2[padded];
    if (mapped) return mapped;
  }
  if (fallbackName) {
    const lower = fallbackName.toLowerCase();
    if (lower === "kosovo") return "XK";
    if (lower === "somaliland") return "SO";
    if (lower === "n. cyprus") return "CY";
  }
  return "";
}

type TopoArg = Parameters<typeof feature>[0];
type TopoCountriesObject = Parameters<typeof feature>[1];

interface WorldFeatureCollection {
  type: "FeatureCollection";
  features: Array<{
    id?: string | number;
    properties?: { name?: string } | null;
    geometry: GeoJSON.GeometryObject;
  }>;
}

/** Decode Natural Earth 110m countries from a TopoJSON object (excluding Antarctica). */
export function decodeWorldCountries(atlas: unknown): DecodedCountryFeature[] {
  const topology = atlas as TopoArg & { objects: { countries: TopoCountriesObject } };
  const collection = feature(topology, topology.objects.countries) as unknown as WorldFeatureCollection;
  return collection.features
    .filter(f => String(f.id ?? "").padStart(3, "0") !== "010")
    .map((f, idx) => {
      const id = String(f.id ?? idx).padStart(3, "0");
      const name = String(f.properties?.name ?? id);
      return {
        id,
        alpha2: isoNumericToAlpha2(id, name),
        name,
        geometry: f.geometry,
        bounds: geoBounds(f.geometry as GeoPermissibleObjects),
      };
    });
}

/**
 * Create a Natural Earth 2D projection fitted to the viewport.
 * Optional `centerLon` rotates the central meridian dynamically near the local router
 * so arcs radiate coherently left & right without tearing across the date line.
 */
export function createWorldProjection(
  countries: readonly DecodedCountryFeature[],
  width: number,
  height: number,
  centerLon = 0,
) {
  const fc: GeoJSON.FeatureCollection = {
    type: "FeatureCollection",
    features: countries.map(c => ({
      type: "Feature",
      properties: { name: c.name },
      geometry: c.geometry,
    })),
  };
  const proj = geoNaturalEarth1();
  if (Number.isFinite(centerLon) && Math.abs(centerLon) > 0.001) {
    proj.rotate([-normalizeLon(centerLon), 0]);
  }
  return proj.fitExtent(
    [
      [14, 14],
      [Math.max(60, width - 14), Math.max(60, height - 14)],
    ],
    fc,
  );
}

/** Project a [longitude, latitude] coordinate into 2D map viewport pixels. */
export function projectWorldPoint(
  countries: readonly DecodedCountryFeature[],
  lon: number,
  lat: number,
  width: number,
  height: number,
  centerLon = 0,
): [number, number] | null {
  if (!Number.isFinite(lon) || !Number.isFinite(lat)) return null;
  if (lon < -180 || lon > 180 || lat < -90 || lat > 90) return null;
  const projection = createWorldProjection(countries, width, height, centerLon);
  const projected = projection([lon, lat]);
  if (!projected || !Number.isFinite(projected[0]) || !Number.isFinite(projected[1])) return null;
  return [projected[0], projected[1]];
}

/** Hit-test a geographic [lon, lat] against Natural Earth country polygons. */
export function findCountryAtLonLat(
  countries: readonly DecodedCountryFeature[],
  lon: number,
  lat: number,
): DecodedCountryFeature | null {
  if (!Number.isFinite(lon) || !Number.isFinite(lat)) return null;
  if (lat < -90 || lat > 90) return null;
  const pt: [number, number] = [normalizeLon(lon), lat];
  const tolerance = 1e-6; // Keep boundary points despite floating-point projection round-off.
  for (const country of countries) {
    const [[west, south], [east, north]] = country.bounds;
    if (lat < south - tolerance || lat > north + tolerance) continue;
    // Measure east from west so wrapped bounds and both signs of 180° share the same check.
    const offset = pt[0] - west + (pt[0] < west ? 360 : 0);
    const span = east - west + (east < west ? 360 : 0);
    if (offset > span + tolerance && offset < 360 - tolerance) continue;
    if (geoContains(country.geometry as GeoPermissibleObjects, pt)) {
      return country;
    }
  }
  return null;
}

/** Scale 3D orbital arc altitude smoothly in [0.05, 0.15] so arcs hug Earth's curvature cleanly. */
export function computeGlobeArcAltitude(distanceRad: number): number {
  if (!Number.isFinite(distanceRad) || distanceRad <= 0) return 0.05;
  const norm = Math.max(0, Math.min(1, distanceRad / Math.PI));
  return 0.05 + Math.pow(norm, 0.78) * 0.1;
}

/**
 * Project a geographic point at radial altitude `elevationRadius` (>= 1) onto 2D orthographic
 * canvas coordinates matching `d3-geo`'s `geoOrthographic().rotate(rotation).translate([cx, cy]).scale(globeRadius)`.
 * Performs exact opaque-sphere occlusion: elevated points behind the center plane (`x < 0`)
 * remain visible while clearing Earth's silhouette (`rho >= 1`) and vanish behind the limb (`rho < 1`).
 */
export function projectGlobePoint3D(
  lon: number,
  lat: number,
  elevationRadius: number,
  rotation: readonly [number, number, number],
  cx: number,
  cy: number,
  globeRadius: number,
): GlobeArcPoint3D {
  const lam = (lon + rotation[0]) * DEG2RAD;
  const phi = lat * DEG2RAD;
  const rotPhi = rotation[1] * DEG2RAD;
  const rotGamma = (rotation[2] || 0) * DEG2RAD;

  const cosPhi = Math.cos(phi);
  const x0 = cosPhi * Math.cos(lam);
  const y0 = cosPhi * Math.sin(lam);
  const z0 = Math.sin(phi);

  const cosRotPhi = Math.cos(rotPhi);
  const sinRotPhi = Math.sin(rotPhi);
  const x1 = x0 * cosRotPhi - z0 * sinRotPhi;
  const y1 = y0;
  const z1 = x0 * sinRotPhi + z0 * cosRotPhi;

  let y2 = y1;
  let z2 = z1;
  if (rotGamma !== 0) {
    const cosG = Math.cos(rotGamma);
    const sinG = Math.sin(rotGamma);
    y2 = y1 * cosG - z1 * sinG;
    z2 = y1 * sinG + z1 * cosG;
  }

  const r = Math.max(1, elevationRadius);
  const depth = r * x1;
  const rho = r * Math.hypot(y2, z2);
  // Hide elevated points behind the opaque unit sphere, or past the shallow limb margin so arcs hug Earth smoothly.
  const occluded = x1 < 0 && (rho < 1 || x1 < -0.14);

  let alpha = 1;
  if (occluded) {
    alpha = 0;
  } else if (x1 < 0) {
    // Smooth atmospheric dissolve as the elevated arc curves gently behind Earth's horizon.
    const limbClearance = Math.min(1, (rho - 1) * 6);
    const horizonT = Math.max(0, 1 + x1 / 0.14);
    alpha = Math.max(0, Math.min(1, limbClearance * horizonT * horizonT * 0.55));
  } else if (x1 < 0.24) {
    // Soft horizon taper as `depth` approaches 0 so far-side routes melt smoothly into the rim.
    const t = x1 / 0.24;
    const smooth = t * t * (3 - 2 * t);
    alpha = r <= 1.0001 ? 0.2 + smooth * 0.8 : 0.35 + smooth * 0.65;
  }

  return {
    x: cx + globeRadius * r * y2,
    y: cy - globeRadius * r * z2,
    depth,
    rho,
    visible: !occluded,
    alpha,
    t: 0,
  };
}

export interface ElevatedArcOptions {
  /** Extra radial altitude offset (e.g., to separate parallel routes into the same country). */
  altitudeOffset?: number;
  /** Gentle perpendicular great-circle spread in degrees (0 at endpoints, peak at midpoint). */
  lateralSpreadDeg?: number;
}

/**
 * Sample a continuous true-3D elevated great-circle flight arc above the unit sphere:
 * `r(t) = 1 + altitude * sin(pi * t)`, independent of the current camera.
 * Supports optional altitude & lateral spread so parallel routes to the same country stay distinct.
 */
export function sampleElevatedGlobeArc(
  from: [number, number],
  to: [number, number],
  steps?: number,
  options?: ElevatedArcOptions,
): [number, number, number][] {
  if (
    !Number.isFinite(from[0]) ||
    !Number.isFinite(from[1]) ||
    !Number.isFinite(to[0]) ||
    !Number.isFinite(to[1])
  ) {
    return [];
  }
  const dist = geoDistance(from, to);
  if (!Number.isFinite(dist) || dist < 0.001) return [];

  const altitude = Math.max(0.03, computeGlobeArcAltitude(dist) + (options?.altitudeOffset ?? 0));
  const lateralRad = ((options?.lateralSpreadDeg ?? 0) * DEG2RAD);
  const sampleCount =
    steps ?? Math.max(24, Math.min(56, Math.round(24 + (dist / Math.PI) * 32)));
  const interp = geoInterpolate(from, to);
  const points: [number, number, number][] = new Array(sampleCount + 1);

  // Precompute unit normal to the great-circle plane for smooth lateral separation when requested.
  let nx = 0;
  let ny = 0;
  let nz = 0;
  let hasLateral = false;
  if (Math.abs(lateralRad) > 1e-5) {
    const fLam = from[0] * DEG2RAD;
    const fPhi = from[1] * DEG2RAD;
    const tLam = to[0] * DEG2RAD;
    const tPhi = to[1] * DEG2RAD;
    const ax = Math.cos(fPhi) * Math.cos(fLam);
    const ay = Math.cos(fPhi) * Math.sin(fLam);
    const az = Math.sin(fPhi);
    const bx = Math.cos(tPhi) * Math.cos(tLam);
    const by = Math.cos(tPhi) * Math.sin(tLam);
    const bz = Math.sin(tPhi);
    nx = ay * bz - az * by;
    ny = az * bx - ax * bz;
    nz = ax * by - ay * bx;
    const nLen = Math.hypot(nx, ny, nz);
    if (nLen > 1e-5) {
      nx /= nLen;
      ny /= nLen;
      nz /= nLen;
      hasLateral = true;
    }
  }

  for (let i = 0; i <= sampleCount; i++) {
    const t = i / sampleCount;
    const sinArc = Math.sin(Math.PI * t);
    let [lon, lat] = interp(t);
    if (hasLateral && sinArc > 1e-4) {
      const lam = lon * DEG2RAD;
      const phi = lat * DEG2RAD;
      const cosPhi = Math.cos(phi);
      const px = cosPhi * Math.cos(lam);
      const py = cosPhi * Math.sin(lam);
      const pz = Math.sin(phi);
      const bend = lateralRad * sinArc;
      const cosB = Math.cos(bend);
      const sinB = Math.sin(bend);
      const sx = px * cosB + nx * sinB;
      const sy = py * cosB + ny * sinB;
      const sz = pz * cosB + nz * sinB;
      const sLen = Math.hypot(sx, sy, sz) || 1;
      lon = Math.atan2(sy, sx) / DEG2RAD;
      lat = Math.asin(Math.max(-1, Math.min(1, sz / sLen))) / DEG2RAD;
    }
    const elevation = 1 + altitude * sinArc;
    points[i] = [lon, lat, elevation];
  }
  return points;
}

/**
 * Zero-allocation in-place 3D orthographic projection for an elevated great-circle arc.
 * Precomputes camera rotation trig once per arc (instead of per sample) and reuses existing
 * `GlobeArcPoint3D` slots inside `out` so 120Hz RAF loops allocate zero per-frame heap objects.
 */
export function projectGlobeArcInto(
  samples: readonly [number, number, number][],
  rotation: readonly [number, number, number],
  cx: number,
  cy: number,
  radius: number,
  out: GlobeArcPoint3D[],
): GlobeArcPoint3D[] {
  const n = samples.length;
  out.length = n;
  if (n === 0) return out;

  const rotLamDeg = rotation[0];
  const rotPhi = rotation[1] * DEG2RAD;
  const rotGamma = (rotation[2] || 0) * DEG2RAD;
  const cosRotPhi = Math.cos(rotPhi);
  const sinRotPhi = Math.sin(rotPhi);
  const hasRoll = rotGamma !== 0;
  const cosG = hasRoll ? Math.cos(rotGamma) : 1;
  const sinG = hasRoll ? Math.sin(rotGamma) : 0;
  const invDenom = n > 1 ? 1 / (n - 1) : 0;

  for (let i = 0; i < n; i++) {
    const sample = samples[i]!;
    const lam = (sample[0] + rotLamDeg) * DEG2RAD;
    const phi = sample[1] * DEG2RAD;
    const cosPhi = Math.cos(phi);
    const x0 = cosPhi * Math.cos(lam);
    const y0 = cosPhi * Math.sin(lam);
    const z0 = Math.sin(phi);

    const x1 = x0 * cosRotPhi - z0 * sinRotPhi;
    const y1 = y0;
    const z1 = x0 * sinRotPhi + z0 * cosRotPhi;

    const y2 = hasRoll ? y1 * cosG - z1 * sinG : y1;
    const z2 = hasRoll ? y1 * sinG + z1 * cosG : z1;

    const r = sample[2] > 1 ? sample[2] : 1;
    const depth = r * x1;
    const rho = r * Math.hypot(y2, z2);
    const occluded = x1 < 0 && (rho < 1 || x1 < -0.14);

    let alpha = 1;
    if (occluded) {
      alpha = 0;
    } else if (x1 < 0) {
      const limbClearance = Math.min(1, (rho - 1) * 6);
      const horizonT = Math.max(0, 1 + x1 / 0.14);
      alpha = Math.max(0, Math.min(1, limbClearance * horizonT * horizonT * 0.55));
    } else if (x1 < 0.24) {
      const t = x1 / 0.24;
      const smooth = t * t * (3 - 2 * t);
      alpha = r <= 1.0001 ? 0.2 + smooth * 0.8 : 0.35 + smooth * 0.65;
    }

    const px = cx + radius * r * y2;
    const py = cy - radius * r * z2;
    const tVal = i * invDenom;
    const existing = out[i];
    if (existing) {
      existing.x = px;
      existing.y = py;
      existing.depth = depth;
      existing.rho = rho;
      existing.visible = !occluded;
      existing.alpha = alpha;
      existing.t = tVal;
    } else {
      out[i] = { x: px, y: py, depth, rho, visible: !occluded, alpha, t: tVal };
    }
  }
  return out;
}

export function projectGlobeArc(
  samples: readonly [number, number, number][],
  rotation: readonly [number, number, number],
  cx: number,
  cy: number,
  radius: number,
): GlobeArcPoint3D[] {
  return projectGlobeArcInto(samples, rotation, cx, cy, radius, []);
}

interface MapArcSegment {
  points: [number, number][];
  length: number;
}

export interface MapArcLeg {
  segments: MapArcSegment[];
  length: number;
}

export function buildMapArcLeg(
  from: [number, number],
  to: [number, number],
  project: ReturnType<typeof createWorldProjection>,
  height: number,
  steps: number,
): MapArcLeg | null {
  let first: [number, number] | undefined;
  let last: [number, number] | undefined;
  const projected: Array<[[number, number], [number, number]]> = [];
  // The projection stream clips at its rotated antimeridian and emits each side as a separate line.
  geoStream({ type: "LineString", coordinates: [from, to] }, project.stream({
    point(x, y) {
      last = [x, y];
      first ??= last;
    },
    lineStart() {
      first = last = undefined;
    },
    lineEnd() {
      if (first && last) projected.push([first, last]);
    },
    polygonStart() {},
    polygonEnd() {},
    sphere() {},
  }));
  const segments: MapArcSegment[] = [];
  let length = 0;
  for (const [start, end] of projected) {
    const points = buildScreenQuadraticArcPoints(start, end, height, steps);
    if (points.length < 2 && projected.length > 1) points.push(start, end);
    let segmentLength = 0;
    for (let i = 1; i < points.length; i++) {
      const [x0, y0] = points[i - 1]!;
      const [x1, y1] = points[i]!;
      segmentLength += Math.hypot(x1 - x0, y1 - y0);
    }
    if (segmentLength <= 0) continue;
    segments.push({ points, length: segmentLength });
    length += segmentLength;
  }
  return segments.length ? { segments, length } : null;
}

export function sampleMapArcLeg(
  leg: MapArcLeg, t: number,
): { x: number; y: number; dx: number; dy: number; segment: MapArcSegment } | null {
  let distance = Math.max(0, Math.min(1, t)) * leg.length;
  for (const [i, segment] of leg.segments.entries()) {
    if (distance <= segment.length || i === leg.segments.length - 1) {
      const points = segment.points;
      const index = Math.min(1, distance / segment.length) * (points.length - 1);
      const low = Math.min(Math.floor(index), points.length - 2);
      const frac = index - low;
      const [x0, y0] = points[low]!;
      const [x1, y1] = points[low + 1]!;
      const dx = x1 - x0, dy = y1 - y0;
      return { x: x0 + dx * frac, y: y0 + dy * frac, dx, dy, segment };
    }
    distance -= segment.length;
  }
  return null;
}

/**
 * Sample a smooth screen-space elevated quadratic Bezier arc for the coherent 2D map.
 * Never excursions over the North Pole and clamps control height inside `[padding, height - padding]`.
 */
function buildScreenQuadraticArcPoints(
  fromPt: [number, number],
  toPt: [number, number],
  viewportHeight: number,
  steps = 32,
): [number, number][] {
  if (
    !Number.isFinite(fromPt[0]) ||
    !Number.isFinite(fromPt[1]) ||
    !Number.isFinite(toPt[0]) ||
    !Number.isFinite(toPt[1])
  ) {
    return [];
  }
  const dx = toPt[0] - fromPt[0];
  const dy = toPt[1] - fromPt[1];
  const chord = Math.hypot(dx, dy);
  if (chord < 2) return [];

  const mx = (fromPt[0] + toPt[0]) * 0.5;
  const my = (fromPt[1] + toPt[1]) * 0.5;
  const lift = Math.min(68, Math.max(12, chord * 0.17));
  const padding = 12;
  const safeH = Math.max(padding * 2 + 1, viewportHeight);
  // Lift upward in screen space, softly clamped away from the top viewport edge.
  const cy = Math.max(padding, Math.min(safeH - padding, my - lift));

  const out: [number, number][] = new Array(steps + 1);
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    const inv = 1 - t;
    const x = inv * inv * fromPt[0] + 2 * inv * t * mx + t * t * toPt[0];
    const y = inv * inv * fromPt[1] + 2 * inv * t * cy + t * t * toPt[1];
    out[i] = [x, y];
  }
  return out;
}

export function resolveLocalRouterOrigin(location?: GeoLocation | null): LocalRouterOrigin {
  if (!location || !isValidGeoCoord(location.latitude, location.longitude)) {
    return { lat: 0, lon: 0, label: "Router location unknown", available: false };
  }
  const city = location.city?.trim() || undefined;
  const place = [city, location.country_code].filter(Boolean).join(", ");
  return {
    lat: location.latitude!,
    lon: location.longitude!,
    label: place ? `This Router · ${place}` : "This Router",
    city,
    countryCode: location.country_code?.toUpperCase(),
    available: true,
  };
}

/** Map a positive metric onto Kumo's choropleth ramp using log scaling. */
export function pickChoroplethColor(
  value: number,
  maxValue: number,
  scale: readonly string[],
  emptyColor: string,
): string {
  if (value <= 0 || maxValue <= 0 || scale.length === 0) return emptyColor;
  const ratio = Math.min(1, Math.log1p(value) / Math.log1p(maxValue));
  const idx = Math.min(scale.length - 1, Math.floor(ratio * scale.length));
  return scale[idx] ?? emptyColor;
}

function parseHexRgb(hex: string): [number, number, number] {
  const clean = hex.replace("#", "").trim();
  if (clean.length === 3) {
    return [
      parseInt(clean[0]! + clean[0]!, 16),
      parseInt(clean[1]! + clean[1]!, 16),
      parseInt(clean[2]! + clean[2]!, 16),
    ];
  }
  if (clean.length >= 6) {
    return [
      parseInt(clean.slice(0, 2), 16),
      parseInt(clean.slice(2, 4), 16),
      parseInt(clean.slice(4, 6), 16),
    ];
  }
  return [66, 144, 240];
}

/** Normalized log-scale traffic intensity in [0, 1] for smooth per-country color damping. */
export function computeCountryTrafficIntensity(value: number, maxValue: number): number {
  if (!Number.isFinite(value) || !Number.isFinite(maxValue) || value <= 0 || maxValue <= 0) return 0;
  return Math.max(0, Math.min(1, Math.log1p(value) / Math.log1p(maxValue)));
}

/** Smoothly interpolate a continuous intensity in [0, 1] across `[emptyColor, ...scale]`. */
export function interpolateChoroplethColor(
  intensity: number,
  scale: readonly string[],
  emptyColor: string,
): string {
  if (!Number.isFinite(intensity) || intensity <= 0.002 || scale.length === 0) return emptyColor;
  const clamped = Math.max(0, Math.min(1, intensity));
  const stops = [emptyColor, ...scale];
  const pos = clamped * (stops.length - 1);
  const idx = Math.min(stops.length - 2, Math.floor(pos));
  const frac = pos - idx;
  const a = parseHexRgb(stops[idx]!);
  const b = parseHexRgb(stops[idx + 1]!);
  const r = Math.round(a[0] + (b[0] - a[0]) * frac);
  const g = Math.round(a[1] + (b[1] - a[1]) * frac);
  const bl = Math.round(a[2] + (b[2] - a[2]) * frac);
  return `rgb(${r}, ${g}, ${bl})`;
}

/** Ease-out cubic curve for graceful progressive arc draw-in and beacon arrival bloom. */
export function easeOutCubic(t: number): number {
  const c = Math.max(0, Math.min(1, t));
  const inv = 1 - c;
  return 1 - inv * inv * inv;
}

/** Deterministic FNV-1a hash in [0, 1) so animation phases never jump when live arrays reorder. */
export function stableHashPhase(key: string): number {
  let h = 2166136261;
  for (let i = 0; i < key.length; i++) {
    h ^= key.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0) / 4294967296;
}

/** Proportional split point in [0.25, 0.75] for a continuous 2-hop journey (Origin -> Proxy -> Dest). */
export function computeJourneySplit(len1: number, len2: number): number {
  const total = len1 + len2;
  if (!Number.isFinite(total) || total <= 1e-6) return 0.5;
  return Math.max(0.25, Math.min(0.75, len1 / total));
}

/** Smooth edge fade ONLY at journey start (< 0.06) and final destination (> 0.94); never fades at relay midpoint. */
export function computeContinuousEdgeFade(rawPhase: number): number {
  if (rawPhase < 0.06) return Math.max(0, rawPhase / 0.06);
  if (rawPhase > 0.94) return Math.max(0, (1 - rawPhase) / 0.06);
  return 1;
}

/** Normalize WheelEvent.deltaY across pixel (0), line (1), and page (2) delta modes and clamp spikes. */
export function normalizeWheelDeltaY(deltaY: number, deltaMode = 0): number {
  if (!Number.isFinite(deltaY)) return 0;
  const scaled = deltaMode === 1 ? deltaY * 16 : deltaMode === 2 ? deltaY * 120 : deltaY;
  return Math.max(-240, Math.min(240, scaled));
}

export interface ParallelArcOffset {
  altitudeOffset: number;
  lateralSpreadDeg: number;
  slotIndex: number;
  slotCount: number;
}

/**
 * Assign symmetric vertical + lateral separation to parallel routes sharing the same
 * endpoint pair so Direct, Proxy-via-A, Proxy-via-B, and Inbound arcs into one country stay visually distinct.
 */
export function assignParallelArcOffsets(
  arcs: readonly ObserveTrafficArc[],
): Map<string, ParallelArcOffset> {
  const buckets = new Map<string, string[]>();
  for (const arc of arcs) {
    const key = trafficArcKey(arc);
    const peerCC = trafficArcPeerCountry(arc);
    const peerLat = arc.direction === "inbound" ? arc.source_lat : arc.dest_lat;
    const peerLon = arc.direction === "inbound" ? arc.source_lon : arc.dest_lon;
    const peerCity = geoCityKey(trafficArcPeerCity(arc), peerLat, peerLon);
    const viaCC = (arc.via_country ?? "").toUpperCase();
    // Group routes that share the same visual corridor (same endpoint pair).
    const corridor = `${peerCC}:${peerCity}:${viaCC}`;
    let list = buckets.get(corridor);
    if (!list) {
      list = [];
      buckets.set(corridor, list);
    }
    list.push(key);
  }

  const out = new Map<string, ParallelArcOffset>();
  for (const keys of buckets.values()) {
    const count = keys.length;
    if (count <= 1) {
      out.set(keys[0]!, { altitudeOffset: 0, lateralSpreadDeg: 0, slotIndex: 0, slotCount: 1 });
      continue;
    }
    // Sort deterministically by canonical arc key so live traffic rank swaps never flip corridor offsets.
    keys.sort();
    const center = (count - 1) / 2;
    for (let i = 0; i < count; i++) {
      const offset = i - center;
      out.set(keys[i]!, {
        altitudeOffset: Math.min(0.055, Math.abs(offset) * 0.018),
        lateralSpreadDeg: Math.max(-3.6, Math.min(3.6, offset * 1.45)),
        slotIndex: i,
        slotCount: count,
      });
    }
  }
  return out;
}

/** Smooth continuous density attenuation (eliminates sudden step cliffs at 32/55 legs). */
export function computeContinuousDenseScale(totalLegs: number): number {
  if (!Number.isFinite(totalLegs) || totalLegs <= 22) return 1;
  return Math.max(0.62, Math.min(1, 1 - (totalLegs - 22) * 0.0085));
}

export interface UnifiedArcTimeline {
  /** Fraction in [0, 1] of the optical fiber track revealed behind the launching light comet. */
  drawLimit: number;
  /** Head position in (0, 1 + tailSpan) of the initial launching comet while still transiting/absorbing, else null. */
  leadCometHeadPos: number | null;
  /** Continuous normalized phases in [0, 1) for steady periodic waves anchored to `bornSec` (zero mid-air pop-in). */
  steadyPhases: number[];
}

/**
 * Unify arc entry and steady-state light pulses onto ONE continuous timeline anchored at `bornSec`:
 * - During `0 < elapsedSec < flightDurationSec`, the launching comet glides smoothly from 0 -> 1 and
 *   draws the optical fiber track directly behind its head (`drawLimit === leadCometHeadPos`).
 * - Once `elapsedSec >= flightDurationSec`, the launch comet's tail finishes absorbing past `u = 1`
 *   while steady periodic waves depart smoothly from `u = 0` (`phase = 0`), with wave 1 following half a cycle later.
 */
export function computeUnifiedArcTimeline(
  elapsedSec: number,
  flightDurationSec: number,
  steadySpeed: number,
  tailSpan: number,
  multiWave: boolean,
): UnifiedArcTimeline {
  if (!Number.isFinite(elapsedSec) || elapsedSec <= 0) {
    return { drawLimit: 0, leadCometHeadPos: null, steadyPhases: [] };
  }
  const dur = Math.max(0.05, flightDurationSec);
  if (elapsedSec < dur) {
    // Calm velocity-matched draw-in curve (initial slope 1.6x instead of 3.0x) so new routes glide out gracefully without firework rockets.
    const u = Math.max(0, Math.min(1, elapsedSec / dur));
    const quadOut = 1 - (1 - u) * (1 - u);
    const head = 0.4 * u + 0.6 * quadOut;
    return { drawLimit: head, leadCometHeadPos: head, steadyPhases: [] };
  }

  const afterSec = elapsedSec - dur;
  const maxHead = 1 + tailSpan;
  const absorbHead = 1 + afterSec * steadySpeed * maxHead;
  const leadCometHeadPos = absorbHead < maxHead ? absorbHead : null;

  const basePhase = afterSec * steadySpeed;
  const steadyPhases: number[] = [basePhase % 1];
  if (multiWave && basePhase >= 0.5) {
    steadyPhases.push((basePhase - 0.5) % 1);
  }
  return { drawLimit: 1, leadCometHeadPos, steadyPhases };
}

/**
 * Clamp a pulse capsule `[headPos - tailSpan, headPos]` strictly inside `[0, 1]` without dropping
 * discrete interior samples (eliminates hard square cliff cut-offs and discrete stepping near endpoints).
 */
export function clampPulseInterval(
  headPos: number,
  tailSpan: number,
  reverse: boolean,
): { u0: number; u1: number; tailPos: number } | null {
  const tailPos = headPos - tailSpan;
  const clampedStart = Math.max(0, tailPos);
  const clampedEnd = Math.min(1, headPos);
  if (clampedEnd - clampedStart < 0.004) return null;
  if (reverse) {
    return { u0: 1 - clampedStart, u1: 1 - clampedEnd, tailPos };
  }
  return { u0: clampedStart, u1: clampedEnd, tailPos };
}

/** Smooth cubic Hermite endpoint envelope (0 at exact arc endpoints, 1 across interior [0.055, 0.945]). */
export function computeEndpointSmoothFade(u: number): number {
  const smoothstep = (edge0: number, edge1: number, x: number) => {
    const t = Math.max(0, Math.min(1, (x - edge0) / (edge1 - edge0)));
    return t * t * (3 - 2 * t);
  };
  return smoothstep(0, 0.055, u) * smoothstep(1, 0.945, u);
}

/**
 * Compute grounded arc track opacity so inactive/historical routes remain unmistakably legible
 * across dark ocean and bright active countries (~0.40-0.48), while active routes read richer.
 */
export function computeArcTrackAlpha(
  liveAlpha: number,
  isDark: boolean,
  denseScale: number,
  focusBoost: number,
  dimmedByFilter = false,
): number {
  const inactiveBase = isDark ? 0.44 : 0.48;
  const activeBase = isDark ? 0.86 : 0.80;
  const blended = (inactiveBase + (activeBase - inactiveBase) * Math.max(0, Math.min(1, liveAlpha))) * Math.max(0.72, denseScale) * focusBoost;
  if (dimmedByFilter) {
    return Math.max(0.14, Math.min(0.95, blended));
  }
  const floor = isDark ? 0.38 : 0.42;
  return Math.max(floor, Math.min(0.95, blended));
}

/** Smooth exponential damping step for inspect/focus fade-out & fade-in transitions (instant when dtSec <= 0). */
export function stepDampedAlpha(
  current: number,
  target: number,
  dtSec: number,
  tauSec = 0.26,
): number {
  const clampedTarget = Math.max(0, Math.min(1, target));
  if (!Number.isFinite(dtSec) || dtSec <= 0 || tauSec <= 0) return clampedTarget;
  const clampedCurrent = Math.max(0, Math.min(1, Number.isFinite(current) ? current : clampedTarget));
  const diff = clampedTarget - clampedCurrent;
  if (Math.abs(diff) <= 0.004) return clampedTarget;
  const step = 1 - Math.exp(-dtSec / tauSec);
  return clampedCurrent + diff * step;
}

export interface ArcArrivalSchedule {
  /** True when the route was seen recently within cooldownSec and should fade in smoothly instead of re-firing a draw-in rocket. */
  skipDrawIn: boolean;
  /** Deterministic staggered delay in seconds before a genuinely new route begins its calm draw-in glide. */
  delaySec: number;
}

/**
 * Schedule calm arrival choreography for newly appearing live arcs:
 * - Routes seen within `cooldownSec` (e.g. brief pause, Top-N flicker, or un-inspect restore) skip draw-in and fade in smoothly.
 * - Genuinely brand-new routes arriving in the same stats batch are deterministically staggered (`+stepSec` apart, capped at `maxStaggerSec`)
 *   so multiple routes glide out gracefully instead of exploding simultaneously from This Router.
 */
export function scheduleArcArrivalStagger(
  newKeys: readonly string[],
  recentSeenAtSec: ReadonlyMap<string, number>,
  nowSec: number,
  cooldownSec = 20,
  stepSec = 0.13,
  maxStaggerSec = 1.8,
): Map<string, ArcArrivalSchedule> {
  const out = new Map<string, ArcArrivalSchedule>();
  const brandNew: string[] = [];
  for (let i = 0; i < newKeys.length; i++) {
    const key = newKeys[i]!;
    const lastSeen = recentSeenAtSec.get(key);
    if (lastSeen !== undefined && nowSec - lastSeen <= cooldownSec) {
      out.set(key, { skipDrawIn: true, delaySec: 0 });
    } else {
      brandNew.push(key);
    }
  }
  brandNew.sort();
  for (let i = 0; i < brandNew.length; i++) {
    out.set(brandNew[i]!, {
      skipDrawIn: false,
      delaySec: Math.min(i * stepSec, maxStaggerSec),
    });
  }
  return out;
}

export interface FlatBackdropStars {
  /** Normalized viewport X coordinates uniformly distributed across [-1, +1] (zero polar/ring concentration). */
  x: Float32Array;
  /** Normalized viewport Y coordinates uniformly distributed across [-1, +1]. */
  y: Float32Array;
  size: Float32Array;
  phase: Float32Array;
  colorIdx: Uint8Array;
}

/**
 * Generate a deterministic 2D R2 low-discrepancy starfield uniformly filling a flat viewport plane [-1, 1]^2.
 * Uses algebraically independent plastic-constant reciprocals (a1 = 1/g, a2 = 1/g^2) so stars scatter naturally
 * across deep space with zero circular ring, spiral, or spherical-shell artifacts.
 */
export function generateFlatBackdropStars(count: number, paletteLength = 7): FlatBackdropStars {
  const safeCount = Math.max(0, Math.floor(count));
  const safePalette = Math.max(1, Math.floor(paletteLength));
  const x = new Float32Array(safeCount);
  const y = new Float32Array(safeCount);
  const size = new Float32Array(safeCount);
  const phase = new Float32Array(safeCount);
  const colorIdx = new Uint8Array(safeCount);

  // 2D R2 quasirandom sequence based on the plastic constant g ≈ 1.324717957244746.
  const a1 = 0.7548776662466927;
  const a2 = 0.5698402909980532;
  const a3 = 0.4301597090019468;

  for (let i = 0; i < safeCount; i++) {
    const n = i + 1;
    const u = (0.5 + n * a1) % 1;
    const v = (0.5 + n * a2) % 1;
    const w = (0.37 + n * a3) % 1;
    x[i] = u * 2 - 1;
    y[i] = v * 2 - 1;
    size[i] = i % 15 === 0 ? 2.8 + w * 1.4 : 1.05 + Math.pow(w, 2.3) * 1.95;
    phase[i] = ((i * 0.2718281828) % 1 + 1) % 1;
    colorIdx[i] = i % safePalette;
  }

  return { x, y, size, phase, colorIdx };
}

/**
 * Bounded `${font}\0${text}` width cache so 120Hz HUD rendering measures each unique label once
 * instead of invoking Canvas2D `measureText()` hundreds/thousands of times per second.
 */
export function measureCachedTextWidth(
  measureFn: (text: string) => number,
  fontKey: string,
  text: string,
  cache: Map<string, number>,
  maxEntries = 512,
): number {
  const key = `${fontKey}\0${text}`;
  const hit = cache.get(key);
  if (hit !== undefined) return hit;
  const width = measureFn(text);
  if (cache.size >= maxEntries) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(key, width);
  return width;
}

/** Prune expired one-shot shockwaves in-place; returns true if any entry was removed. */
export function pruneExpiredShockwaves<T extends { bornSec: number }>(
  shockwaves: T[],
  nowSec: number,
  maxAgeSec = 2.2,
): boolean {
  let removed = false;
  for (let i = shockwaves.length - 1; i >= 0; i--) {
    if (nowSec - shockwaves[i]!.bornSec > maxAgeSec) {
      shockwaves.splice(i, 1);
      removed = true;
    }
  }
  return removed;
}

/** Prune stale beacon-birth timestamps so multi-day router sessions never leak unbounded Map entries. */
export function pruneStaleBeaconBirths(
  births: Map<string, number>,
  nowMs: number,
  maxAgeMs = 5_000,
  cap = 256,
): number {
  if (births.size <= cap) return 0;
  let removed = 0;
  for (const [k, born] of births) {
    if (nowMs - born > maxAgeMs) {
      births.delete(k);
      removed++;
    }
  }
  if (births.size > cap) {
    for (const k of births.keys()) {
      if (births.size <= cap) break;
      births.delete(k);
      removed++;
    }
  }
  return removed;
}

/** True when a label string is empty or a raw lat/lon coordinate (e.g. "34.8°, 113.7°") that must never float on the map. */
export function isRawCoordinateLabel(label: string | undefined | null): boolean {
  const trimmed = label?.trim() ?? "";
  if (!trimmed) return true;
  if (/\d\s*°/.test(trimmed)) return true;
  if (/^-?\d+(?:\.\d+)?\s*,\s*-?\d+(?:\.\d+)?$/.test(trimmed)) return true;
  return false;
}

export interface LabelRect {
  left: number;
  top: number;
  right: number;
  bottom: number;
}

export interface LabelCandidate {
  key: string;
  text: string;
  anchorX: number;
  anchorY: number;
  width: number;
  height: number;
  priority: number;
  alwaysKeep?: boolean;
}

export interface PlacedLabel {
  key: string;
  text: string;
  x: number;
  y: number;
  rect: LabelRect;
}

function rectsOverlap(a: LabelRect, b: LabelRect): boolean {
  return a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top;
}

/**
 * Greedy screen-space bounding-box collision avoidance for floating map labels:
 * - Strips empty and raw coordinate labels (e.g. "34.8°, 113.7°")
 * - Sorts strictly by priority descending (hovered/selected -> proxy nodes -> active-arc cities -> remaining)
 * - Tries 4 clean cartographic anchor offsets around each dot and skips any label that collides with
 *   an already-placed label or reserved HUD exclusion rect.
 */
export function placeNonOverlappingLabels(
  candidates: readonly LabelCandidate[],
  exclusionRects: readonly LabelRect[],
  viewport: { width: number; height: number },
  maxLabels: number,
  initialSeenTexts?: readonly string[],
): PlacedLabel[] {
  const valid = candidates
    .filter(c => !isRawCoordinateLabel(c.text) && Number.isFinite(c.anchorX) && Number.isFinite(c.anchorY))
    .slice()
    .sort((a, b) => b.priority - a.priority || a.key.localeCompare(b.key));

  const occupied: LabelRect[] = exclusionRects.slice();
  const seenTexts = new Set<string>();
  if (initialSeenTexts) {
    for (let i = 0; i < initialSeenTexts.length; i++) {
      const norm = initialSeenTexts[i]!.trim().toLowerCase();
      if (norm) seenTexts.add(norm);
    }
  }
  const placed: PlacedLabel[] = [];
  const padX = 4;
  const padY = 3;
  const margin = 8;

  for (let i = 0; i < valid.length; i++) {
    const cand = valid[i]!;
    if (!cand.alwaysKeep && placed.length >= maxLabels) continue;
    const normText = cand.text.trim().toLowerCase();
    if (!cand.alwaysKeep && seenTexts.has(normText)) continue;

    const w = Math.max(12, cand.width);
    const h = Math.max(10, cand.height);
    const positions: readonly [number, number][] = [
      [cand.anchorX + 7, cand.anchorY - h * 0.5],
      [cand.anchorX - 7 - w, cand.anchorY - h * 0.5],
      [cand.anchorX + 5, cand.anchorY - h - 6],
      [cand.anchorX + 5, cand.anchorY + 6],
    ];

    for (let p = 0; p < positions.length; p++) {
      const [lx, ly] = positions[p]!;
      const rect: LabelRect = {
        left: lx - padX,
        top: ly - padY,
        right: lx + w + padX,
        bottom: ly + h + padY,
      };
      if (
        rect.left < margin ||
        rect.top < margin ||
        rect.right > viewport.width - margin ||
        rect.bottom > viewport.height - margin
      ) {
        continue;
      }
      let collides = false;
      if (!cand.alwaysKeep) {
        for (let j = 0; j < occupied.length; j++) {
          if (rectsOverlap(rect, occupied[j]!)) {
            collides = true;
            break;
          }
        }
      }
      if (!collides) {
        occupied.push(rect);
        seenTexts.add(normText);
        placed.push({ key: cand.key, text: cand.text, x: lx, y: ly + h * 0.5, rect });
        break;
      }
    }
  }

  return placed;
}

/** De-clutter dense overlapping screen-space beacons while always keeping the higher-priority point. */
export function declutterScreenPoints<T extends { x: number; y: number; priority: number; alwaysKeep?: boolean }>(
  points: readonly T[],
  minDistPx = 9,
): T[] {
  const ordered = points.slice().sort((a, b) => b.priority - a.priority);
  const kept: T[] = [];
  const minSq = minDistPx * minDistPx;
  for (let i = 0; i < ordered.length; i++) {
    const pt = ordered[i]!;
    if (!pt.alwaysKeep) {
      let tooClose = false;
      for (let j = 0; j < kept.length; j++) {
        const dx = kept[j]!.x - pt.x;
        const dy = kept[j]!.y - pt.y;
        if (dx * dx + dy * dy < minSq) {
          tooClose = true;
          break;
        }
      }
      if (tooClose) continue;
    }
    kept.push(pt);
  }
  return kept;
}

/**
 * Keep displayed country & city beacons in strict 1:1 lockstep with currently visible arcs
 * (respecting Top 24 / Top 60 / All) plus the explicitly hovered/selected country so zero
 * orphan disconnected city dots float without connecting arcs.
 */
export function filterPinsForVisibleArcs<
  TCity extends { city: CountryCityPoint },
  TDest extends { cc: string },
>(
  visibleArcs: readonly ObserveTrafficArc[],
  cityPins: readonly TCity[],
  destPins: readonly TDest[],
  focusCountryCode: string | null = null,
): { visibleCityPins: TCity[]; visibleDestPins: TDest[] } {
  const focusCC = focusCountryCode?.toUpperCase() || null;
  const arcCountries = new Set<string>();
  const arcEndpoints: Array<{ cc: string; lat: number; lon: number }> = [];

  for (let i = 0; i < visibleArcs.length; i++) {
    const arc = visibleArcs[i]!;
    const peerCC = trafficArcPeerCountry(arc);
    if (peerCC) arcCountries.add(peerCC);
    const viaCC = arc.via_country?.toUpperCase();
    if (viaCC) arcCountries.add(viaCC);

    const peerLat = arc.direction === "inbound" ? arc.source_lat : arc.dest_lat;
    const peerLon = arc.direction === "inbound" ? arc.source_lon : arc.dest_lon;
    if (peerCC && isValidGeoCoord(peerLat, peerLon)) {
      arcEndpoints.push({ cc: peerCC, lat: peerLat, lon: peerLon });
    }
  }

  const visibleCityPins: TCity[] = [];
  const countriesCoveredByCity = new Set<string>();

  for (let i = 0; i < cityPins.length; i++) {
    const pin = cityPins[i]!;
    const cc = pin.city.countryCode.toUpperCase();
    const isFocused = focusCC !== null && cc === focusCC;
    let connected = isFocused;
    if (!connected && arcCountries.has(cc)) {
      for (let j = 0; j < arcEndpoints.length; j++) {
        const ep = arcEndpoints[j]!;
        if (ep.cc !== cc) continue;
        const dLat = Math.abs(ep.lat - pin.city.lat);
        const dLon = Math.min(Math.abs(ep.lon - pin.city.lon), 360 - Math.abs(ep.lon - pin.city.lon));
        if (dLat <= 0.35 && dLon <= 0.35) {
          connected = true;
          break;
        }
      }
    }
    if (connected) {
      visibleCityPins.push(pin);
      countriesCoveredByCity.add(cc);
    }
  }

  // Sort city pins by priority: focused country -> active flows -> traffic volume.
  visibleCityPins.sort((a, b) => {
    const aFocus = focusCC !== null && a.city.countryCode.toUpperCase() === focusCC ? 1 : 0;
    const bFocus = focusCC !== null && b.city.countryCode.toUpperCase() === focusCC ? 1 : 0;
    if (aFocus !== bFocus) return bFocus - aFocus;
    if (a.city.activeFlows !== b.city.activeFlows) return b.city.activeFlows - a.city.activeFlows;
    return (
      b.city.uploadBytes + b.city.downloadBytes + b.city.flows * 1024 -
      (a.city.uploadBytes + a.city.downloadBytes + a.city.flows * 1024)
    );
  });

  const visibleDestPins: TDest[] = [];
  for (let i = 0; i < destPins.length; i++) {
    const pin = destPins[i]!;
    const cc = pin.cc.toUpperCase();
    if (countriesCoveredByCity.has(cc)) continue;
    if (arcCountries.has(cc) || (focusCC !== null && cc === focusCC)) {
      visibleDestPins.push(pin);
    }
  }

  return { visibleCityPins, visibleDestPins };
}

export interface CountrySubTarget {
  label: string;
  kind: "target" | "node" | "route" | "city";
  flows: number;
  activeFlows: number;
  bytes: number;
  verdict?: string;
}

export interface CountryCityPoint {
  key: string;
  city: string;
  countryCode: string;
  countryName: string;
  lat: number;
  lon: number;
  flows: number;
  activeFlows: number;
  uploadBytes: number;
  downloadBytes: number;
  targetCount: number;
  topTargets: CountrySubTarget[];
  /** True when the coordinate comes from real city/node GeoIP rather than a fanned sub-target micro-dot. */
  isRealCity: boolean;
}

export interface CountryTargetCluster {
  countryCode: string;
  countryName: string;
  targetCount: number;
  routeCount: number;
  cityCount: number;
  subTargets: CountrySubTarget[];
  cityPoints: CountryCityPoint[];
  /** Deterministic micro-dot coordinates around the country centroid when zoomed in on a multi-target country without distinct city coords. */
  fanOffsets: Array<{ lon: number; lat: number; target: CountrySubTarget }>;
}

/**
 * Group distinct cities, targets (domains/IPs), proxy nodes, and route paths per country so the
 * 3D WebGL2 Globe and 2D Map can express multiple targets within one country immediately (even on
 * country-only GeoIP) AND render true city pins & arcs automatically when City MMDB data is present.
 */
export function buildCountryTargetClusters(
  geo: readonly ObserveGeoStat[],
  arcs: readonly ObserveTrafficArc[],
  nodeLocations: readonly NodeGeo[],
  topDomains: readonly ObserveTopEntry[] = [],
  countries: readonly DecodedCountryFeature[] = [],
): Map<string, CountryTargetCluster> {
  const boundsByCC = new Map<string, ReturnType<typeof geoBounds>>();
  for (const c of countries) {
    if (c.alpha2) boundsByCC.set(c.alpha2.toUpperCase(), c.bounds);
  }

  const arcsByCC = new Map<string, ObserveTrafficArc[]>();
  for (const arc of arcs) {
    const cc = trafficArcPeerCountry(arc);
    if (!cc) continue;
    let list = arcsByCC.get(cc);
    if (!list) {
      list = [];
      arcsByCC.set(cc, list);
    }
    list.push(arc);
  }

  const nodesByCC = new Map<string, NodeGeo[]>();
  for (const node of nodeLocations) {
    const cc = node.location?.country_code?.toUpperCase();
    if (!cc) continue;
    let list = nodesByCC.get(cc);
    if (!list) {
      list = [];
      nodesByCC.set(cc, list);
    }
    list.push(node);
  }

  const domainsByCC = new Map<string, ObserveTopEntry[]>();
  for (const entry of topDomains) {
    const cc = entry.country_code?.toUpperCase();
    if (!cc) continue;
    let list = domainsByCC.get(cc);
    if (!list) {
      list = [];
      domainsByCC.set(cc, list);
    }
    list.push(entry);
  }

  const clusters = new Map<string, CountryTargetCluster>();

  for (const stat of geo) {
    const cc = stat.country_code.toUpperCase();
    if (!cc) continue;
    const countryName = stat.country_name || cc;
    const countryArcs = arcsByCC.get(cc) ?? [];
    const countryNodes = nodesByCC.get(cc) ?? [];
    const countryDomains = domainsByCC.get(cc) ?? [];

    // 1. Collect distinct sub-targets (backend top_targets > top_domains > proxy nodes > distinct route paths).
    const subMap = new Map<string, CountrySubTarget>();
    const addSub = (item: CountrySubTarget) => {
      const key = `${item.kind}:${item.label.toLowerCase()}`;
      const existing = subMap.get(key);
      if (!existing) {
        subMap.set(key, item);
      } else {
        existing.flows = Math.max(existing.flows, item.flows);
        existing.activeFlows = Math.max(existing.activeFlows, item.activeFlows);
        existing.bytes = Math.max(existing.bytes, item.bytes);
      }
    };

    for (const t of stat.top_targets ?? []) {
      if (!t.label) continue;
      addSub({
        label: t.label,
        kind: "target",
        flows: t.flows,
        activeFlows: t.active_flows ?? 0,
        bytes: t.bytes ?? 0,
        verdict: t.verdict,
      });
    }
    for (const arc of countryArcs) {
      for (const t of arc.top_targets ?? []) {
        if (!t.label) continue;
        addSub({
          label: t.label,
          kind: "target",
          flows: t.flows,
          activeFlows: t.active_flows ?? 0,
          bytes: t.bytes ?? 0,
          verdict: t.verdict ?? arc.verdict,
        });
      }
    }
    for (const dom of countryDomains) {
      if (!dom.label) continue;
      addSub({
        label: dom.label,
        kind: "target",
        flows: dom.flows,
        activeFlows: dom.active_flows,
        bytes: dom.upload_bytes + dom.download_bytes,
      });
    }
    for (const node of countryNodes) {
      addSub({
        label: node.location.city ? `${node.node_name} (${node.location.city})` : node.node_name,
        kind: "node",
        flows: 0,
        activeFlows: 0,
        bytes: 0,
        verdict: "proxy",
      });
    }
    if (subMap.size < 2 && countryArcs.length > 1) {
      for (const arc of countryArcs) {
        const peerCity = trafficArcPeerCity(arc);
        const routeLabel = arc.via_node_name
          ? `${peerCity ? `${peerCity} ` : ""}via ${arc.via_node_name}`
          : arc.direction === "inbound"
            ? `${peerCity ? `${peerCity} ` : ""}Inbound (${arc.verdict})`
            : `${peerCity ? `${peerCity} ` : ""}${arc.verdict === "direct" ? "Direct" : arc.verdict}`;
        addSub({
          label: routeLabel,
          kind: "route",
          flows: arc.flows,
          activeFlows: arc.active_flows,
          bytes: arc.upload_bytes + arc.download_bytes,
          verdict: arc.verdict,
        });
      }
    }

    const subTargets = [...subMap.values()]
      .sort((a, b) => b.bytes - a.bytes || b.activeFlows - a.activeFlows || b.flows - a.flows || a.label.localeCompare(b.label))
      .slice(0, 6);

    // 2. Collect real city-level points when backend `stat.cities` or city-bearing arcs provide distinct coords.
    const cityMap = new Map<string, CountryCityPoint>();
    for (const city of stat.cities ?? []) {
      if (!isValidGeoCoord(city.latitude, city.longitude)) continue;
      const rawName = city.city?.trim() ?? "";
      const cityName = isRawCoordinateLabel(rawName) ? "" : rawName;
      const cityKey = `${cc}:${geoCityKey(cityName, city.latitude, city.longitude)}`;
      cityMap.set(cityKey, {
        key: cityKey,
        city: cityName,
        countryCode: cc,
        countryName,
        lat: city.latitude,
        lon: city.longitude,
        flows: city.flows,
        activeFlows: city.active_flows,
        uploadBytes: city.upload_bytes,
        downloadBytes: city.download_bytes,
        targetCount: Math.max(city.target_count ?? 0, city.top_targets?.length ?? 0, 1),
        topTargets: (city.top_targets ?? []).map(t => ({
          label: t.label,
          kind: "target" as const,
          flows: t.flows,
          activeFlows: t.active_flows ?? 0,
          bytes: t.bytes ?? 0,
          verdict: t.verdict,
        })),
        isRealCity: true,
      });
    }
    if (cityMap.size === 0) {
      for (const arc of countryArcs) {
        const peerCity = trafficArcPeerCity(arc);
        const lat = arc.direction === "inbound" ? arc.source_lat : arc.dest_lat;
        const lon = arc.direction === "inbound" ? arc.source_lon : arc.dest_lon;
        if (!peerCity || !isValidGeoCoord(lat, lon)) continue;
        const cityKey = `${cc}:${geoCityKey(peerCity, lat, lon)}`;
        const prev = cityMap.get(cityKey);
        if (prev) {
          prev.flows += arc.flows;
          prev.activeFlows += arc.active_flows;
          prev.uploadBytes += arc.upload_bytes;
          prev.downloadBytes += arc.download_bytes;
          prev.targetCount = Math.max(prev.targetCount, arc.target_count ?? 1);
        } else {
          cityMap.set(cityKey, {
            key: cityKey,
            city: peerCity,
            countryCode: cc,
            countryName,
            lat,
            lon,
            flows: arc.flows,
            activeFlows: arc.active_flows,
            uploadBytes: arc.upload_bytes,
            downloadBytes: arc.download_bytes,
            targetCount: Math.max(arc.target_count ?? 0, arc.top_targets?.length ?? 0, 1),
            topTargets: (arc.top_targets ?? []).map(t => ({
              label: t.label,
              kind: "target" as const,
              flows: t.flows,
              activeFlows: t.active_flows ?? 0,
              bytes: t.bytes ?? 0,
              verdict: t.verdict ?? arc.verdict,
            })),
            isRealCity: true,
          });
        }
      }
    }

    const cityPoints = [...cityMap.values()].sort(
      (a, b) =>
        b.uploadBytes + b.downloadBytes - (a.uploadBytes + a.downloadBytes) ||
        b.activeFlows - a.activeFlows ||
        b.flows - a.flows,
    );

    const routeCount = countryArcs.length;
    const explicitTargetCount = Math.max(
      stat.target_count ?? 0,
      countryArcs.reduce((sum, a) => sum + (a.target_count ?? 0), 0),
    );
    const targetCount = Math.max(explicitTargetCount, subTargets.length, cityPoints.length, routeCount, 1);

    // 3. Deterministic zoomed-in sub-target micro-dots around country centroid when no distinct city coords exist.
    const fanOffsets: Array<{ lon: number; lat: number; target: CountrySubTarget }> = [];
    if (cityPoints.length <= 1 && targetCount > 1 && isValidGeoCoord(stat.latitude, stat.longitude)) {
      const bounds = boundsByCC.get(cc);
      let maxSpreadLon = 2.4;
      let maxSpreadLat = 1.8;
      if (bounds) {
        const [[west, south], [east, north]] = bounds;
        const spanLon = east >= west ? east - west : east + 360 - west;
        const spanLat = Math.max(0.5, north - south);
        maxSpreadLon = Math.max(0.9, Math.min(5.5, spanLon * 0.16));
        maxSpreadLat = Math.max(0.7, Math.min(3.8, spanLat * 0.18));
      }
      const fanCount = Math.min(5, Math.max(2, subTargets.length || Math.min(targetCount, 4)));
      const golden = 2.399963229728653;
      const baseAngle = stableHashPhase(cc) * Math.PI * 2;
      for (let i = 0; i < fanCount; i++) {
        const angle = baseAngle + i * golden;
        const radiusFrac = 0.45 + 0.55 * Math.sqrt((i + 1) / fanCount);
        const lon = normalizeLon(stat.longitude + Math.cos(angle) * maxSpreadLon * radiusFrac);
        const lat = Math.max(-84, Math.min(84, stat.latitude + Math.sin(angle) * maxSpreadLat * radiusFrac));
        const target = subTargets[i] ?? {
          label: `${countryName} target #${i + 1}`,
          kind: "target" as const,
          flows: 0,
          activeFlows: 0,
          bytes: 0,
        };
        fanOffsets.push({ lon, lat, target });
      }
    }

    clusters.set(cc, {
      countryCode: cc,
      countryName,
      targetCount,
      routeCount,
      cityCount: cityPoints.length,
      subTargets,
      cityPoints,
      fanOffsets,
    });
  }

  return clusters;
}
