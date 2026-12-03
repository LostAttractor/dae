import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { describe, it } from "node:test";
import { geoContains, geoInterpolate, geoOrthographic } from "d3-geo";
import { trafficArcKey, type ObserveTrafficArc } from "../src/observe/types.ts";
import {
  GLOBE_MAX_LAT,
  GLOBE_MAX_ZOOM,
  GLOBE_MIN_ZOOM,
  MAP2D_MAX_ZOOM,
  MAP2D_MIN_ZOOM,
  assignParallelArcOffsets,
  buildCountryTargetClusters,
  buildMapArcLeg,
  sampleElevatedGlobeArc,
  projectGlobeArc,
  clampGlobeLat,
  clampMap2DPan,
  clampPulseInterval,
  clampZoom,
  computeArcTrackAlpha,
  computeContinuousDenseScale,
  computeContinuousEdgeFade,
  computeCountryTrafficIntensity,
  computeDestinationPinRadius,
  computeEndpointSmoothFade,
  computeGlobeArcAltitude,
  computeInitialGlobeRotation,
  computeJourneySplit,
  computeMap2DCenterLon,
  computeUnifiedArcTimeline,
  computeZoomAroundPoint,
  createWorldProjection,
  declutterScreenPoints,
  decodeWorldCountries,
  easeOutCubic,
  filterPinsForVisibleArcs,
  findCountryAtLonLat,
  generateFlatBackdropStars,
  globeSymbolScale,
  hitsGlobeArc,
  interpolateChoroplethColor,
  isRawCoordinateLabel,
  isoNumericToAlpha2,
  measureCachedTextWidth,
  normalizeWheelDeltaY,
  pickChoroplethColor,
  placeNonOverlappingLabels,
  projectGlobeArcInto,
  projectGlobePoint3D,
  projectWorldPoint,
  pruneExpiredShockwaves,
  pruneStaleBeaconBirths,
  resolveLocalRouterOrigin,
  sampleMapArcLeg,
  scheduleArcArrivalStagger,
  selectVisibleArcs,
  stableHashPhase,
  stepDampedAlpha,
} from "../src/observe/world-map-data.ts";

const require = createRequire(import.meta.url);
const countriesAtlas: unknown = JSON.parse(
  readFileSync(require.resolve("world-atlas/countries-110m.json"), "utf8"),
);

function makeArc(idx: number, overrides: Partial<ObserveTrafficArc> = {}): ObserveTrafficArc {
  const cc = `C${String(idx).padStart(2, "0")}`;
  return {
    direction: "outbound",
    source_country: "CN",
    source_lat: 31.2304,
    source_lon: 121.4737,
    dest_country: cc,
    dest_lat: -40 + ((idx * 17) % 90),
    dest_lon: -170 + ((idx * 29) % 340),
    verdict: idx % 3 === 0 ? "direct" : "proxy",
    active_flows: idx < 10 ? 10 - idx : 0,
    flows: 200 - idx,
    upload_bytes: (120 - idx) * 1024,
    download_bytes: (120 - idx) * 4096,
    ...overrides,
  };
}

describe("observe-map: 3D Globe projection, elevated arcs, horizon occlusion & camera math", () => {
  it("hits visible route strokes between samples and ignores the hidden hemisphere", () => {
    const a = { x: 0, y: 0, depth: 1, rho: 1, visible: true, alpha: 1, t: 0 };
    const b = { ...a, x: 30, y: 30, t: 1 };
    assert.ok(hitsGlobeArc([a, b], 15, 17));
    assert.ok(!hitsGlobeArc([a, b], 5, 22));
    assert.ok(hitsGlobeArc([a, b], 10, 18, 8));
    assert.ok(!hitsGlobeArc([a, b], 10, 18, 4));
    assert.ok(!hitsGlobeArc([a, { ...b, visible: false }], 15, 15));
    assert.ok(!hitsGlobeArc([a, { ...b, alpha: 0 }], 15, 15));
  });

  it("scales map symbols between compact, default and fullscreen projections while bounding extreme zoom", () => {
    assert.ok(globeSymbolScale(110) < globeSymbolScale(165));
    assert.equal(globeSymbolScale(235), 1);
    assert.ok(globeSymbolScale(590) > 2);
    assert.ok(globeSymbolScale(10) > 0.5 && globeSymbolScale(5000) < 3);
  });

  it("aligns GPU markers with HUD positions and depth for tilted, rolled and polar views", async () => {
    const { Euler, Vector3 } = await import("three");
    const { geoToVec3, setGlobeRotation } = await import("../src/observe/world-map-globe-coordinates.ts");
    for (const rotation of [[0, 0, 0], [-122, 25, 18], [179, -80, -32]] as const) {
      const euler = new Euler();
      setGlobeRotation(euler, rotation);
      for (const [lon, lat, r] of [[120, 31, 1], [-179, -20, 1.1], [0, 89, 1.03]] as const) {
        const gpu = geoToVec3(lon, lat, r, new Vector3()).applyEuler(euler);
        const hud = projectGlobePoint3D(lon, lat, r, rotation, 440, 240, 190);
        assert.ok(Math.abs(hud.x - (440 + 190 * gpu.x)) < 1e-9);
        assert.ok(Math.abs(hud.y - (240 - 190 * gpu.y)) < 1e-9);
        assert.ok(Math.abs(hud.depth - gpu.z) < 1e-9);
      }
    }
  });

  it("matches d3-geo geoOrthographic projection exactly on the unit sphere surface (r = 1)", () => {
    const rotation: [number, number, number] = [-121.47, -20.3, 0];
    const cx = 440;
    const cy = 240;
    const radius = 190;
    const d3Proj = geoOrthographic().translate([cx, cy]).scale(radius).clipAngle(90).rotate(rotation);

    const testCoords: [number, number][] = [
      [121.4737, 31.2304], // Shanghai (front center)
      [139.6917, 35.6895], // Tokyo
      [103.8198, 1.3521],  // Singapore
      [77.209, 28.6139],   // Delhi
      [151.2093, -33.8688], // Sydney
    ];

    for (const [lon, lat] of testCoords) {
      const expected = d3Proj([lon, lat]);
      assert.ok(expected, `front hemisphere point [${lon}, ${lat}] should project in d3-geo`);
      const actual = projectGlobePoint3D(lon, lat, 1, rotation, cx, cy, radius);
      assert.equal(actual.visible, true);
      assert.ok(Math.abs(actual.x - expected[0]) < 1e-6, `x mismatch: ${actual.x} vs ${expected[0]}`);
      assert.ok(Math.abs(actual.y - expected[1]) < 1e-6, `y mismatch: ${actual.y} vs ${expected[1]}`);
      assert.ok(actual.depth > 0);
    }

    // Antipodal point (Argentina, ~-58.5, -31.2) is strictly occluded on the back hemisphere at r=1.
    const back = projectGlobePoint3D(-58.5, -31.2, 1, rotation, cx, cy, radius);
    assert.equal(back.visible, false);
    assert.equal(back.alpha, 0);
    assert.ok(back.depth < 0);
  });

  it("elevates 3D great-circle arcs smoothly above the sphere and hides occluded back-hemisphere segments", () => {
    // Altitude scales strictly within [0.05, 0.15] so arcs hug Earth's curvature smoothly.
    assert.equal(computeGlobeArcAltitude(0), 0.05);
    assert.ok(Math.abs(computeGlobeArcAltitude(Math.PI) - 0.15) < 1e-6);
    assert.ok(computeGlobeArcAltitude(0.3) < computeGlobeArcAltitude(1.5));
    assert.ok(computeGlobeArcAltitude(1.5) < computeGlobeArcAltitude(2.8));

    const rotation = computeInitialGlobeRotation({ lon: 121.4737, lat: 31.2304 });
    const cx = 440;
    const cy = 240;
    const radius = 190;

    // 1) Front-hemisphere arc (Shanghai -> Tokyo): all points visible, midpoint elevated > surface radius.
    const shortArc = projectGlobeArc(
      sampleElevatedGlobeArc([121.4737, 31.2304], [139.6917, 35.6895], 30),
      rotation,
      cx,
      cy,
      radius,
    );
    assert.equal(shortArc.length, 31);
    assert.ok(shortArc.every(p => p.visible), "short front-hemisphere arc should be 100% visible");
    // Endpoints lie on the sphere (depth <= 1), midpoint arches above sphere (higher radius).
    const midShort = shortArc[15]!;
    const surfaceMid = projectGlobePoint3D(130.58, 33.46, 1, rotation, cx, cy, radius);
    assert.ok(midShort.depth > surfaceMid.depth, "elevated arc midpoint should project higher than surface");

    // 2) Cross-hemisphere transpolar/transpacific arc (Shanghai -> New York):
    //    Starts visible in front hemisphere, transitions cleanly behind the opaque globe without polar tearing or NaN jumps.
    const longArc = projectGlobeArc(
      sampleElevatedGlobeArc([121.4737, 31.2304], [-74.006, 40.7128], 48),
      rotation,
      cx,
      cy,
      radius,
    );
    assert.equal(longArc.length, 49);
    assert.equal(longArc[0]!.visible, true, "Shanghai origin is visible on front hemisphere");
    assert.equal(longArc[48]!.visible, false, "New York endpoint is occluded on far hemisphere");
    assert.ok(
      longArc.some(p => p.visible) && longArc.some(p => !p.visible),
      "cross-hemisphere arc cleanly splits between visible and occluded",
    );

    // Every consecutive visible pair must be continuous (no broken polar/antimeridian teleports).
    for (let i = 1; i < longArc.length; i++) {
      const prev = longArc[i - 1]!;
      const curr = longArc[i]!;
      if (prev.visible && curr.visible) {
        const stepDist = Math.hypot(curr.x - prev.x, curr.y - prev.y);
        assert.ok(stepDist < 40, `visible arc step ${i} must stay continuous, got jump ${stepDist.toFixed(1)}px`);
      }
    }

    // Elevated point just past the limb (x1 in (-0.14, 0), rho >= 1) remains visible with smooth fade.
    const overLimb = projectGlobePoint3D(28, 0, 1.14, [-121.47, 0, 0], cx, cy, radius);
    assert.ok(overLimb.depth < 0 && overLimb.rho >= 1, "point sits slightly behind center plane but clears unit sphere");
    assert.equal(overLimb.visible, true, "elevated arc peeking over Earth limb stays visible");
    assert.ok(overLimb.alpha > 0 && overLimb.alpha < 0.6, "horizon-crossing elevated point dissolves smoothly");

    // Near-horizon front-hemisphere point tapers smoothly as depth approaches 0.
    const nearHorizon = projectGlobePoint3D(35, 0, 1.12, [-121.47, 0, 0], cx, cy, radius);
    assert.equal(nearHorizon.visible, true);
    assert.ok(nearHorizon.alpha > 0.35 && nearHorizon.alpha < 1, "front-hemisphere horizon point fades gently");

    // Deep far-hemisphere elevated point (x1 < -0.14) is cleanly occluded so antipodal arcs never spike past the limb.
    const deepBack = projectGlobePoint3D(10, 0, 1.14, [-121.47, 0, 0], cx, cy, radius);
    assert.equal(deepBack.visible, false);
    assert.equal(deepBack.alpha, 0);
  });

  it("centers initial globe rotation on local router and clamps zoom/latitude/2D-pan bounds", () => {
    const shanghaiRot = computeInitialGlobeRotation({ lon: 121.4737, lat: 31.2304 });
    assert.ok(Math.abs(shanghaiRot[0] - -121.4737) < 1e-4);
    assert.ok(Math.abs(shanghaiRot[1] - -(31.2304 * 0.65)) < 1e-4);
    assert.equal(shanghaiRot[2], 0);

    // Extreme polar origin clamps tilt to +-35 deg.
    const arcticRot = computeInitialGlobeRotation({ lon: 20, lat: 80 });
    assert.equal(arcticRot[1], -35);

    // Latitude drag clamping [-70, +70].
    assert.equal(clampGlobeLat(95), GLOBE_MAX_LAT);
    assert.equal(clampGlobeLat(-95), -GLOBE_MAX_LAT);
    assert.equal(clampGlobeLat(25), 25);

    // Zoom clamping for 3D globe and 2D map.
    assert.equal(clampZoom(0.2, GLOBE_MIN_ZOOM, GLOBE_MAX_ZOOM), GLOBE_MIN_ZOOM);
    assert.equal(clampZoom(9.0, GLOBE_MIN_ZOOM, GLOBE_MAX_ZOOM), GLOBE_MAX_ZOOM);
    assert.equal(clampZoom(0.5, MAP2D_MIN_ZOOM, MAP2D_MAX_ZOOM), MAP2D_MIN_ZOOM);
    assert.equal(clampZoom(8.0, MAP2D_MIN_ZOOM, MAP2D_MAX_ZOOM), MAP2D_MAX_ZOOM);

    // 2D cursor-anchored zoom & pan clamping.
    assert.deepEqual(clampMap2DPan(-50, -50, 800, 400, 1), [0, 0]);
    const zoomed = computeZoomAroundPoint(1, 2, 0, 0, 400, 200, 800, 400);
    assert.equal(zoomed.zoom, 2);
    assert.equal(zoomed.panX, -400);
    assert.equal(zoomed.panY, -200);
  });
});

describe("observe-map: 100+ country clutter control (Top-N arc budget & pinpoint sizing)", () => {
  it("focuses both connection directions by the remote country", () => {
    const outbound = makeArc(0, { source_country: "CN", dest_country: "US" });
    const inbound = makeArc(0, { direction: "inbound", source_country: "US", dest_country: "CN" });
    const other = makeArc(1, { dest_country: "JP" });
    const selected = selectVisibleArcs([outbound, inbound, other], { budget: "all", selectedCountry: "US" });
    assert.deepEqual(new Set(selected.visible), new Set([outbound, inbound]));
  });

  it("ranks 120 arcs deterministically, enforces Top 24 / Top 60 / All budgets, and reveals hovered countries outside Top 24", () => {
    const arcs = Array.from({ length: 120 }, (_, i) => makeArc(i));
    // Give index 95 a tiny score so it sits well outside Top 24.
    arcs[95] = makeArc(95, {
      dest_country: "IS",
      active_flows: 0,
      flows: 1,
      upload_bytes: 64,
      download_bytes: 128,
    });

    const top24 = selectVisibleArcs(arcs, { budget: "top24" });
    assert.equal(top24.totalCount, 120);
    assert.equal(top24.visible.length, 24);
    assert.equal(top24.hoveredAdded, false);
    assert.equal(top24.visible[0]!.dest_country, "C00", "highest-traffic active arc ranks first");
    assert.equal(top24.visible.some(a => a.dest_country === "IS"), false, "low-traffic IS excluded from Top 24");

    // Hovering Iceland immediately surfaces its arc even under Top 24 budget!
    const top24WithHover = selectVisibleArcs(arcs, { budget: "top24", hoveredCountry: "is" });
    assert.equal(top24WithHover.hoveredAdded, true);
    assert.equal(top24WithHover.visible.length, 25);
    assert.equal(top24WithHover.visible.some(a => a.dest_country === "IS"), true);

    const top60 = selectVisibleArcs(arcs, { budget: "top60" });
    assert.equal(top60.visible.length, 60);

    const all = selectVisibleArcs(arcs, { budget: "all" });
    assert.equal(all.visible.length, 120);

    // Country selection filters down cleanly.
    const selectedOnly = selectVisibleArcs(arcs, { budget: "top24", selectedCountry: "IS" });
    assert.equal(selectedOnly.totalCount, 1);
    assert.equal(selectedOnly.visible.length, 1);
    assert.equal(selectedOnly.visible[0]!.dest_country, "IS");
  });

  it("keeps destination pinpoint radii crisp and compact in [2.0px, 4.5px]", () => {
    assert.equal(computeDestinationPinRadius(0, 1_000_000), 2);
    assert.equal(computeDestinationPinRadius(1_000_000, 1_000_000), 4.5);
    const mid = computeDestinationPinRadius(1_000, 1_000_000);
    assert.ok(mid > 2 && mid < 4.5, `mid pinpoint radius should be strictly in (2, 4.5), got ${mid}`);
  });
});

describe("world-map: offline TopoJSON decoding, projection & arc sanity", () => {
  it("decodes static world-atlas countries-110m.json and maps ISO numeric codes to alpha-2", () => {
    const countries = decodeWorldCountries(countriesAtlas);
    assert.ok(countries.length >= 160, `expected >= 160 countries (excluding Antarctica), got ${countries.length}`);
    assert.equal(countries.some(c => c.id === "010"), false, "Antarctica should be excluded");

    assert.equal(isoNumericToAlpha2("840"), "US");
    assert.equal(isoNumericToAlpha2("156"), "CN");
    assert.equal(isoNumericToAlpha2("392"), "JP");
    assert.equal(isoNumericToAlpha2("276"), "DE");
    assert.equal(isoNumericToAlpha2("826"), "GB");
    assert.equal(isoNumericToAlpha2(undefined, "Kosovo"), "XK");

    const byAlpha2 = new Set(countries.map(c => c.alpha2).filter(Boolean));
    for (const code of ["US", "CN", "JP", "DE", "GB", "FR", "AU", "BR"]) {
      assert.ok(byAlpha2.has(code), `decoded world countries should contain ${code}`);
    }
  });

  it("projects valid world coordinates inside viewport bounds", () => {
    const countries = decodeWorldCountries(countriesAtlas);
    const width = 900;
    const height = 440;
    const tokyo = projectWorldPoint(countries, 139.6917, 35.6895, width, height);
    const sf = projectWorldPoint(countries, -122.4194, 37.7749, width, height);
    const london = projectWorldPoint(countries, -0.1276, 51.5072, width, height);

    assert.ok(tokyo && sf && london, "major cities must project cleanly");
    for (const [x, y] of [tokyo, sf, london]) {
      assert.ok(x >= 0 && x <= width, `x=${x} within [0, ${width}]`);
      assert.ok(y >= 0 && y <= height, `y=${y} within [0, ${height}]`);
    }
    assert.ok(sf[0] < london[0] && london[0] < tokyo[0], "west-to-east longitude ordering must hold");
    assert.equal(projectWorldPoint(countries, 250, 0, width, height), null, "out-of-range longitude returns null");

    const scale = ["#dbeafe", "#93c5fd", "#3b82f6", "#1d4ed8"];
    assert.equal(pickChoroplethColor(0, 1000, scale, "#e5e7eb"), "#e5e7eb");
    assert.equal(pickChoroplethColor(1000, 1000, scale, "#e5e7eb"), "#1d4ed8");
    assert.equal(pickChoroplethColor(10, 1000, scale, "#e5e7eb"), "#93c5fd");

    const explicitOrigin = resolveLocalRouterOrigin({
      country_code: "HK",
      city: "Hong Kong",
      latitude: 22.3193,
      longitude: 114.1694,
    });
    assert.equal(explicitOrigin.available, true);
    assert.equal(explicitOrigin.countryCode, "HK");
    assert.match(explicitOrigin.label, /This Router/);

    const unknownOrigin = resolveLocalRouterOrigin({ country_code: "US" });
    assert.equal(unknownOrigin.available, false);
    assert.equal(unknownOrigin.countryCode, undefined);
    assert.equal(unknownOrigin.label, "Router location unknown");
  });
});

describe("observe-map: coherent 2D projection centering, Bezier arcs & country hit-testing", () => {
  it("centers 2D Natural Earth projection around CN so Europe radiates left and North America radiates right", () => {
    const countries = decodeWorldCountries(countriesAtlas);
    const centerLon = computeMap2DCenterLon(121.4737);
    const proj = createWorldProjection(countries, 900, 440, centerLon);

    const shanghai = proj([121.4737, 31.2304]);
    const frankfurt = proj([8.6821, 50.1109]);
    const sanFrancisco = proj([-122.4194, 37.7749]);
    assert.ok(shanghai && frankfurt && sanFrancisco);

    assert.ok(frankfurt[0] < shanghai[0], `Europe (${frankfurt[0]}) should sit LEFT of CN (${shanghai[0]})`);
    assert.ok(sanFrancisco[0] > shanghai[0], `North America (${sanFrancisco[0]}) should sit RIGHT of CN (${shanghai[0]})`);

    // Screen-space quadratic Bezier arc stays strictly inside vertical bounds (zero polar clipping!).
    const leg = buildMapArcLeg([121.4737, 31.2304], [-122.4194, 37.7749], proj, 440, 32);
    assert.ok(leg);
    assert.equal(leg.segments.length, 1);
    const bezier = leg.segments[0]!.points;
    assert.equal(bezier.length, 33);
    for (const [x, y] of bezier) {
      assert.ok(Number.isFinite(x) && Number.isFinite(y));
      assert.ok(y >= 10 && y <= 430, `Bezier arc y=${y} must stay cleanly inside viewport`);
    }
    const linearMidY = (shanghai[1] + sanFrancisco[1]) / 2;
    assert.ok(bezier[16]![1] < linearMidY, "2D quadratic Bezier arc arches gracefully upward");
  });

  it("splits a 2D relay leg at the rotated map seam, keeping motion on each side", () => {
    const width = 1200;
    const height = 600;
    const projection = createWorldProjection(decodeWorldCountries(countriesAtlas), width, height, computeMap2DCenterLon(121.47));
    const via: [number, number] = [-31.132, 39.454];
    const peer: [number, number] = [-28.628, 38.536];
    const leg = buildMapArcLeg(via, peer, projection, height, 34);
    assert.ok(leg);
    assert.equal(leg.segments.length, 2);
    assert.ok(leg.length < 50);
    assert.deepEqual(leg.segments[0]!.points[0], projection(via));
    assert.deepEqual(leg.segments[1]!.points.at(-1), projection(peer));
    for (let step = 0; step <= 20; step++) {
      const sample: NonNullable<ReturnType<typeof sampleMapArcLeg>> = sampleMapArcLeg(leg, step / 20)!;
      assert.ok(sample.x < 50 || sample.x > 1100, "pulse travels only on the clipped parts");
      assert.ok(sample.dx > 0, "arrow tangent follows its segment across the seam");
    }
    const reverse = buildMapArcLeg(peer, via, projection, height, 34)!;
    assert.ok(sampleMapArcLeg(reverse, 0.25)!.x < 50);
    assert.ok(sampleMapArcLeg(reverse, 0.75)!.x > 1100);
  });

  it("distinguishes namesake city routes and shows the pin on the visible route", () => {
    const illinois = makeArc(1, { dest_country: "US", dest_city: "Springfield", dest_lat: 39.78, dest_lon: -89.65 });
    const massachusetts = { ...illinois, dest_lat: 42.10, dest_lon: -72.59 };
    assert.notEqual(trafficArcKey(illinois), trafficArcKey(massachusetts));
    assert.equal(trafficArcKey(illinois), trafficArcKey({ ...illinois, dest_city: " springfield ", dest_lat: 39.79 }));
    const pins = [illinois, massachusetts].map((arc, i) => ({
      city: { key: String(i), city: "Springfield", countryCode: "US", countryName: "United States", lat: arc.dest_lat,
        lon: arc.dest_lon, flows: 1, activeFlows: 1, uploadBytes: 0, downloadBytes: 0, targetCount: 1, topTargets: [], isRealCity: true },
    }));
    assert.deepEqual(filterPinsForVisibleArcs([illinois], pins, []).visibleCityPins, [pins[0]]);
  });

  it("hit-tests geographic coordinates accurately against decoded world country polygons", () => {
    const countries = decodeWorldCountries(countriesAtlas);

    assert.equal(findCountryAtLonLat(countries, 116.4, 39.9)?.alpha2, "CN");
    assert.equal(findCountryAtLonLat(countries, -98.5, 39.8)?.alpha2, "US");
    assert.equal(findCountryAtLonLat(countries, 10.4, 51.1)?.alpha2, "DE");
    assert.equal(findCountryAtLonLat(countries, 139.7, 35.7)?.alpha2, "JP");
    assert.equal(findCountryAtLonLat(countries, -47.9, -15.8)?.alpha2, "BR");
    assert.equal(findCountryAtLonLat(countries, 133.7, -25.2)?.alpha2, "AU");
    // Open Pacific Ocean returns null.
    assert.equal(findCountryAtLonLat(countries, -150, 0), null);
  });

  it("keeps country hits across the antimeridian, poles, and shared borders", () => {
    const countries = decodeWorldCountries(countriesAtlas);

    assert.equal(findCountryAtLonLat(countries, 179.95, -16.5)?.alpha2, "FJ");
    assert.equal(findCountryAtLonLat(countries, -179.9, -16.3)?.alpha2, "FJ");
    for (const lon of [-180, 180, 540]) {
      assert.equal(findCountryAtLonLat(countries, lon, 65.5)?.alpha2, "RU");
    }
    assert.equal(findCountryAtLonLat(countries, 0, -90), null);
    assert.equal(findCountryAtLonLat(countries, 0, 90), null);

    // The geodesic between these shared atlas vertices bows north of the 49th parallel.
    const border = geoInterpolate([-122.83862838628386, 49.000147948397085], [-119.99819998199982, 49.000147948397085])(0.5);
    assert.equal(findCountryAtLonLat(countries, border[0], border[1] + 0.001)?.alpha2, "CA");
    assert.equal(findCountryAtLonLat(countries, border[0], border[1] - 0.001)?.alpha2, "US");
    const firstMatch = countries.find(country => geoContains(country.geometry, border)) ?? null;
    assert.equal(findCountryAtLonLat(countries, ...border), firstMatch);
  });

  it("derives deterministic anti-flicker phases and continuous 2-hop relay splits without midpoint fadeout", () => {
    const p1 = stableHashPhase("proxy:JP:US");
    const p2 = stableHashPhase("proxy:JP:US");
    const p3 = stableHashPhase("direct::CN");
    assert.equal(p1, p2, "identical arc identity always maps to exact same animation phase");
    assert.ok(p1 >= 0 && p1 < 1 && p3 >= 0 && p3 < 1);
    assert.notEqual(p1, p3, "distinct arcs spread across distinct animation phases");

    // Proportional 2-hop split clamps cleanly within [0.25, 0.75] for uniform perceived velocity across hops.
    assert.equal(computeJourneySplit(1, 1), 0.5);
    assert.equal(computeJourneySplit(10, 1000), 0.25);
    assert.equal(computeJourneySplit(1000, 10), 0.75);
    assert.ok(Math.abs(computeJourneySplit(30, 70) - 0.3) < 1e-6);

    // Continuous edge fade only ramps at endpoints (< 0.06 / > 0.94), NEVER at intermediate proxy relay (0.25..0.75).
    assert.equal(computeContinuousEdgeFade(0), 0);
    assert.ok(Math.abs(computeContinuousEdgeFade(0.03) - 0.5) < 1e-6);
    assert.equal(computeContinuousEdgeFade(0.25), 1);
    assert.equal(computeContinuousEdgeFade(0.5), 1);
    assert.equal(computeContinuousEdgeFade(0.75), 1);
    assert.ok(Math.abs(computeContinuousEdgeFade(0.97) - 0.5) < 1e-6);
    assert.equal(computeContinuousEdgeFade(1), 0);
  });

  it("normalizes wheel deltas across pixel/line/page modes and interpolates choropleth colors smoothly", () => {
    assert.equal(normalizeWheelDeltaY(40, 0), 40);
    assert.equal(normalizeWheelDeltaY(3, 1), 48);
    assert.equal(normalizeWheelDeltaY(2, 2), 240);
    assert.equal(normalizeWheelDeltaY(-999, 0), -240);
    assert.equal(normalizeWheelDeltaY(Number.NaN, 0), 0);

    const scale = ["#233D60", "#3B82F6", "#B3D1FC"];
    assert.equal(interpolateChoroplethColor(0, scale, "#252A36"), "#252A36");
    const midColor = interpolateChoroplethColor(0.5, scale, "#252A36");
    assert.match(midColor, /^rgb\(\d+, \d+, \d+\)$/);
    assert.ok(computeCountryTrafficIntensity(500, 1000) > 0.8 && computeCountryTrafficIntensity(500, 1000) < 1);
    assert.equal(easeOutCubic(0), 0);
    assert.equal(easeOutCubic(1), 1);
    assert.ok(easeOutCubic(0.5) > 0.8);
  });

  it("separates parallel routes into the same country and clusters multi-city & multi-target destinations", () => {
    const directUS = makeArc(1, { dest_country: "US", dest_lat: 37.33, dest_lon: -121.89, verdict: "direct" });
    const proxyUS = makeArc(2, {
      dest_country: "US",
      dest_lat: 37.33,
      dest_lon: -121.89,
      verdict: "proxy",
      via_node_id: "jp-1",
      via_node_name: "JP-01",
    });
    const offsets = assignParallelArcOffsets([directUS, proxyUS]);
    const offA = [...offsets.values()][0]!;
    const offB = [...offsets.values()][1]!;
    assert.equal(offA.slotCount, 2);
    assert.notEqual(offA.lateralSpreadDeg, offB.lateralSpreadDeg);

    const arcBase = sampleElevatedGlobeArc([121.47, 31.23], [-121.89, 37.33], 20);
    const arcSpread = sampleElevatedGlobeArc([121.47, 31.23], [-121.89, 37.33], 20, {
      altitudeOffset: 0.03,
      lateralSpreadDeg: 2.5,
    });
    assert.ok(arcSpread[10]![2] > arcBase[10]![2], "altitudeOffset elevates parallel arc cleanly");
    assert.notEqual(arcSpread[10]![1].toFixed(3), arcBase[10]![1].toFixed(3), "lateralSpreadDeg curves arc away from midpoint");

    const countries = decodeWorldCountries(countriesAtlas);
    const clusters = buildCountryTargetClusters(
      [
        {
          country_code: "US",
          country_name: "United States",
          latitude: 39.8,
          longitude: -98.5,
          flows: 42,
          active_flows: 8,
          direct_flows: 10,
          proxy_flows: 32,
          blocked_flows: 0,
          upload_bytes: 1000,
          download_bytes: 5000,
          target_count: 5,
          top_targets: [
            { label: "api.github.com", flows: 20, active_flows: 4, bytes: 3000, verdict: "proxy" },
            { label: "cloudflare.com", flows: 12, active_flows: 2, bytes: 1800, verdict: "direct" },
          ],
          cities: [
            { city: "San Jose", latitude: 37.33, longitude: -121.89, flows: 25, active_flows: 5, upload_bytes: 600, download_bytes: 3000, target_count: 3 },
            { city: "Ashburn", latitude: 39.04, longitude: -77.49, flows: 17, active_flows: 3, upload_bytes: 400, download_bytes: 2000, target_count: 2 },
          ],
        },
        {
          country_code: "DE",
          country_name: "Germany",
          latitude: 51.1,
          longitude: 10.4,
          flows: 18,
          active_flows: 3,
          direct_flows: 0,
          proxy_flows: 18,
          blocked_flows: 0,
          upload_bytes: 400,
          download_bytes: 2200,
          target_count: 4,
          top_targets: [
            { label: "de-mirror.archlinux.org", flows: 10, active_flows: 2, bytes: 1500, verdict: "proxy" },
            { label: "hetzner.com", flows: 8, active_flows: 1, bytes: 1100, verdict: "proxy" },
          ],
        },
      ],
      [directUS, proxyUS],
      [],
      [],
      countries,
    );

    const us = clusters.get("US")!;
    assert.equal(us.cityCount, 2);
    assert.equal(us.targetCount, 5);
    assert.equal(us.cityPoints[0]!.city, "San Jose");
    assert.equal(us.cityPoints[1]!.city, "Ashburn");
    assert.equal(us.fanOffsets.length, 0, "multi-city countries use real city coordinates rather than synthetic fan offsets");

    const de = clusters.get("DE")!;
    assert.equal(de.cityCount, 0);
    assert.equal(de.targetCount, 4);
    assert.ok(de.fanOffsets.length >= 2, "country-only multi-target countries generate zoomed-in sub-target fan offsets");
  });

  it("keeps parallel corridor offsets deterministic, density continuous, and entry-to-steady pulse timelines seamless", () => {
    const directUS = makeArc(1, { dest_country: "US", dest_lat: 37.33, dest_lon: -121.89, verdict: "direct" });
    const proxyUS = makeArc(2, {
      dest_country: "US",
      dest_lat: 37.33,
      dest_lon: -121.89,
      verdict: "proxy",
      via_node_id: "jp-1",
      via_node_name: "JP-01",
    });
    const forward = assignParallelArcOffsets([directUS, proxyUS]);
    const reversed = assignParallelArcOffsets([proxyUS, directUS]);
    for (const [k, off] of forward) {
      assert.deepEqual(reversed.get(k), off, "reordering sibling arcs never flips corridor offsets");
    }

    assert.equal(computeContinuousDenseScale(10), 1);
    assert.ok(Math.abs(computeContinuousDenseScale(32) - computeContinuousDenseScale(33)) < 0.01);
    assert.ok(Math.abs(computeContinuousDenseScale(55) - computeContinuousDenseScale(56)) < 0.01);
    assert.ok(computeContinuousDenseScale(100) >= 0.62);

    const t0 = computeUnifiedArcTimeline(0, 1.25, 0.13, 0.30, true);
    assert.equal(t0.drawLimit, 0);
    assert.equal(t0.leadCometHeadPos, null);
    assert.deepEqual(t0.steadyPhases, []);

    const mid = computeUnifiedArcTimeline(0.5, 1.25, 0.13, 0.30, true);
    assert.ok(mid.drawLimit > 0.5 && mid.drawLimit < 1);
    assert.equal(mid.leadCometHeadPos, mid.drawLimit, "leading comet draws optical fiber right behind its head");
    assert.deepEqual(mid.steadyPhases, []);

    const touchdown = computeUnifiedArcTimeline(1.25, 1.25, 0.13, 0.30, true);
    assert.equal(touchdown.drawLimit, 1);
    assert.equal(touchdown.leadCometHeadPos, 1, "launch comet continues absorbing seamlessly at touchdown");
    assert.deepEqual(touchdown.steadyPhases, [0], "steady wave 0 departs from origin (0.0), never mid-air");

    const later = computeUnifiedArcTimeline(1.25 + 4.0, 1.25, 0.13, 0.30, true);
    assert.equal(later.leadCometHeadPos, null);
    assert.equal(later.steadyPhases.length, 2, "second steady wave enters cleanly once basePhase >= 0.5");

    const departing = clampPulseInterval(0.08, 0.30, false);
    assert.ok(departing && departing.u0 === 0 && departing.u1 === 0.08 && Math.abs(departing.tailPos - -0.22) < 1e-9);
    const arrivingRev = clampPulseInterval(1.15, 0.30, true);
    assert.ok(arrivingRev && Math.abs(arrivingRev.u0 - 0.15) < 1e-6 && arrivingRev.u1 === 0);
    assert.equal(computeEndpointSmoothFade(0), 0);
    assert.equal(computeEndpointSmoothFade(1), 0);
    assert.equal(computeEndpointSmoothFade(0.5), 1);
    assert.ok(computeEndpointSmoothFade(0.025) > 0 && computeEndpointSmoothFade(0.025) < 1);
  });

  it("avoids label overlaps, strips raw coordinate labels, locks city pins 1:1 to visible arcs, and keeps inactive arcs legible", () => {
    // (a) Raw coordinate detection & greedy bounding-box label collision avoidance.
    assert.equal(isRawCoordinateLabel("34.8°, 113.7°"), true);
    assert.equal(isRawCoordinateLabel("22.0°, 79.0°"), true);
    assert.equal(isRawCoordinateLabel("1.0°, 38.0°"), true);
    assert.equal(isRawCoordinateLabel(""), true);
    assert.equal(isRawCoordinateLabel("Shanghai"), false);
    assert.equal(isRawCoordinateLabel("Tokyo"), false);

    const exclusions = [{ left: 0, top: 470, right: 244, bottom: 600 }];
    const placed = placeNonOverlappingLabels(
      [
        { key: "coord", text: "34.8°, 113.7°", anchorX: 300, anchorY: 200, width: 70, height: 12, priority: 9999 },
        { key: "shanghai", text: "Shanghai", anchorX: 400, anchorY: 260, width: 52, height: 12, priority: 5000 },
        { key: "suzhou", text: "Suzhou", anchorX: 402, anchorY: 261, width: 44, height: 12, priority: 4000 },
        { key: "wuxi", text: "Wuxi", anchorX: 403, anchorY: 262, width: 32, height: 12, priority: 3000 },
        { key: "nanjing", text: "Nanjing", anchorX: 404, anchorY: 262, width: 46, height: 12, priority: 2000 },
        { key: "hangzhou", text: "Hangzhou", anchorX: 405, anchorY: 263, width: 56, height: 12, priority: 1000 },
        { key: "tokyo-node", text: "Tokyo", anchorX: 600, anchorY: 220, width: 38, height: 12, priority: 5000 },
        { key: "tokyo-city", text: "Tokyo", anchorX: 600, anchorY: 220, width: 38, height: 12, priority: 3500 },
        { key: "hud-covered", text: "HiddenByTicker", anchorX: 60, anchorY: 540, width: 80, height: 12, priority: 4500 },
      ],
      exclusions,
      { width: 900, height: 600 },
      10,
      ["Shanghai"],
    );
    assert.equal(placed.some(p => p.text.includes("°")), false, "never renders raw coordinate strings as labels");
    assert.equal(placed.some(p => p.key === "hud-covered"), false, "respects HUD exclusion rects");
    assert.equal(placed.some(p => p.text === "Shanghai"), false, "suppresses redundant router-origin city label");
    assert.equal(placed.filter(p => p.text === "Tokyo").length, 1, "deduplicates identical proxy+city label text (no 'Tokyo ◆ Tokyo')");
    assert.equal(placed[0]?.key, "tokyo-node", "highest priority non-duplicate city wins primary placement");
    for (let i = 0; i < placed.length; i++) {
      for (let j = i + 1; j < placed.length; j++) {
        const a = placed[i]!.rect;
        const b = placed[j]!.rect;
        const overlaps = a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top;
        assert.equal(overlaps, false, `placed labels ${placed[i]!.key} and ${placed[j]!.key} must never overlap`);
      }
    }

    const keptDots = declutterScreenPoints(
      [
        { id: "high", x: 100, y: 100, priority: 100 },
        { id: "near", x: 104, y: 103, priority: 50 },
        { id: "far", x: 130, y: 100, priority: 10 },
      ],
      9,
    );
    assert.deepEqual(keptDots.map(d => d.id), ["high", "far"]);

    // (b) 1:1 lockstep city-pin & country-pin filtering against visible arcs (zero orphan disconnected beacons under Top 24).
    const arcTokyo = makeArc(1, { dest_country: "JP", dest_city: "Tokyo", dest_lat: 35.69, dest_lon: 139.69, active_flows: 5 });
    const arcShanghai = makeArc(2, { dest_country: "CN", dest_city: "Wuxi", dest_lat: 31.57, dest_lon: 120.30, active_flows: 3 });
    const cityPins = [
      { city: { key: "JP:tokyo", city: "Tokyo", countryCode: "JP", countryName: "Japan", lat: 35.69, lon: 139.69, flows: 20, activeFlows: 5, uploadBytes: 100, downloadBytes: 500, targetCount: 2, topTargets: [], isRealCity: true } },
      { city: { key: "CN:wuxi", city: "Wuxi", countryCode: "CN", countryName: "China", lat: 31.57, lon: 120.30, flows: 15, activeFlows: 3, uploadBytes: 100, downloadBytes: 400, targetCount: 1, topTargets: [], isRealCity: true } },
      { city: { key: "IN:mumbai", city: "Mumbai", countryCode: "IN", countryName: "India", lat: 19.07, lon: 72.87, flows: 8, activeFlows: 0, uploadBytes: 50, downloadBytes: 100, targetCount: 1, topTargets: [], isRealCity: true } },
      { city: { key: "KE:nairobi", city: "Nairobi", countryCode: "KE", countryName: "Kenya", lat: -1.29, lon: 36.82, flows: 4, activeFlows: 0, uploadBytes: 20, downloadBytes: 40, targetCount: 1, topTargets: [], isRealCity: true } },
    ];
    const destPins = [{ cc: "JP" }, { cc: "CN" }, { cc: "IN" }, { cc: "KE" }, { cc: "EG" }];
    const filtered = filterPinsForVisibleArcs([arcTokyo, arcShanghai], cityPins, destPins, null);
    assert.deepEqual(filtered.visibleCityPins.map(p => p.city.city), ["Tokyo", "Wuxi"], "orphan disconnected city dots are excluded");
    assert.deepEqual(filtered.visibleDestPins, [], "countries without visible arcs or already covered by city pins are excluded");

    const withFocus = filterPinsForVisibleArcs([arcTokyo, arcShanghai], cityPins, destPins, "IN");
    assert.equal(withFocus.visibleCityPins.some(p => p.city.city === "Mumbai"), true, "hovered/selected country reveals its cities");

    // (c) Inactive/historical arc visibility floor keeps historical arcs clearly legible in Dark & Light modes.
    const darkInactive = computeArcTrackAlpha(0, true, 0.65, 1, false);
    const lightInactive = computeArcTrackAlpha(0, false, 0.65, 1, false);
    const darkActive = computeArcTrackAlpha(1, true, 0.65, 1, false);
    assert.ok(darkInactive >= 0.38, `dark inactive arc alpha ${darkInactive} must stay >= 0.38`);
    assert.ok(lightInactive >= 0.42, `light inactive arc alpha ${lightInactive} must stay >= 0.42`);
    assert.ok(darkActive > darkInactive + 0.15, "active live arcs remain distinctly brighter than inactive historical arcs");
  });

  it("staggers live-arriving arcs, suppresses cooldown re-fire bursts, damps inspect focus smoothly, and distributes flat backdrop stars without ring concentration", () => {
    // (a) Live-batch arc arrival staggering + 20s grace cooldown preventing firework re-launches.
    const recentSeen = new Map<string, number>([
      ["route:recent-a", 92.0],
      ["route:expired-b", 55.0],
    ]);
    const schedule = scheduleArcArrivalStagger(
      ["route:new-3", "route:recent-a", "route:new-1", "route:expired-b", "route:new-2"],
      recentSeen,
      100.0,
      20,
      0.13,
      1.8,
    );
    assert.deepEqual(schedule.get("route:recent-a"), { skipDrawIn: true, delaySec: 0 }, "recently seen route fades in without re-firing a draw-in rocket");
    const brandNewKeys = ["route:expired-b", "route:new-1", "route:new-2", "route:new-3"];
    for (let i = 0; i < brandNewKeys.length; i++) {
      const entry = schedule.get(brandNewKeys[i]!);
      assert.ok(entry && !entry.skipDrawIn, "genuinely new or expired routes draw in calmly");
      assert.ok(Math.abs(entry.delaySec - i * 0.13) < 1e-6, `brand-new route ${i} staggered by +130ms`);
    }

    // (b) Smooth inspect/focus fade-out & fade-in transitions (respecting staticMode instant jump).
    assert.equal(stepDampedAlpha(1, 0, 0, 0.26), 0, "static/reduced-motion jumps immediately to target");
    let alpha = 1;
    for (let f = 0; f < 10; f++) {
      const next = stepDampedAlpha(alpha, 0, 0.016, 0.26);
      assert.ok(next < alpha && next > 0, "fade-out decays smoothly across frames without snapping in 1 frame");
      alpha = next;
    }
    assert.ok(alpha > 0.3 && alpha < 0.7, `after 160ms fade-out should be mid-transition (got ${alpha.toFixed(3)})`);
    let rising = alpha;
    for (let f = 0; f < 30; f++) {
      const next = stepDampedAlpha(rising, 1, 0.016, 0.26);
      assert.ok(next >= rising && next <= 1, "fade-in blooms smoothly back toward 1");
      rising = next;
    }
    assert.ok(rising > 0.85, "after ~480ms fade-in approaches full visibility");

    // (c) Flat 2D deep-space starfield distribution has uniform quadrant & radial coverage (ZERO circular ring artifact!).
    const stars = generateFlatBackdropStars(260, 7);
    assert.equal(stars.x.length, 260);
    const quads = [0, 0, 0, 0];
    const radialBuckets = [0, 0, 0, 0]; // [0..0.35, 0.35..0.7, 0.7..1.05, 1.05..1.42]
    for (let i = 0; i < stars.x.length; i++) {
      const x = stars.x[i]!;
      const y = stars.y[i]!;
      assert.ok(x >= -1 && x <= 1 && y >= -1 && y <= 1, "all stars lie inside flat normalized viewport [-1, 1]^2");
      const q = (x >= 0 ? 1 : 0) + (y >= 0 ? 2 : 0);
      quads[q]!++;
      const r = Math.hypot(x, y);
      const b = r < 0.35 ? 0 : r < 0.70 ? 1 : r < 1.05 ? 2 : 3;
      radialBuckets[b]!++;
    }
    for (const qCount of quads) {
      assert.ok(qCount >= 55 && qCount <= 75, `quadrant star count ${qCount} must be balanced (~65)`);
    }
    // Verify stars fill the interior and outer corners naturally rather than piling into a single ring shell.
    assert.ok(radialBuckets[0]! >= 15, `inner region must contain stars (got ${radialBuckets[0]})`);
    assert.ok(radialBuckets[1]! >= 60, `mid region must contain stars (got ${radialBuckets[1]})`);
    assert.ok(radialBuckets[2]! >= 80, `outer-mid region must contain stars (got ${radialBuckets[2]})`);
    assert.ok(radialBuckets[3]! >= 25, `outer corners must contain stars (got ${radialBuckets[3]})`);
  });

  it("caches label text measurements, pools arc projections zero-alloc, and prunes shockwaves & beacon births", () => {
    // (a) Bounded font+text width cache eliminates per-frame measureText() calls.
    const cache = new Map<string, number>();
    let calls = 0;
    const measure = (text: string) => {
      calls++;
      return text.length * 6.5;
    };
    assert.equal(measureCachedTextWidth(measure, "500 10.2px", "Shanghai", cache, 4), 52);
    assert.equal(measureCachedTextWidth(measure, "500 10.2px", "Shanghai", cache, 4), 52);
    assert.equal(calls, 1, "repeat measurement for same font+text hits cache without calling measureText");
    assert.equal(measureCachedTextWidth(measure, "600 10.5px", "Shanghai", cache, 4), 52);
    assert.equal(calls, 2, "distinct font key measures separately");
    for (const name of ["Tokyo", "Singapore", "London", "Frankfurt"]) {
      measureCachedTextWidth(measure, "500 10.2px", name, cache, 4);
    }
    assert.ok(cache.size <= 4, "width cache enforces bounded capacity");

    // (b) projectGlobeArcInto matches projectGlobeArc numerically while reusing existing element objects in-place.
    const arcSamples = sampleElevatedGlobeArc([121.47, 31.23], [139.69, 35.69], 16);
    const expected = projectGlobeArc(arcSamples, [-120, -20, 0], 400, 300, 220);
    const pool: ReturnType<typeof projectGlobeArc> = [];
    const first = projectGlobeArcInto(arcSamples, [-120, -20, 0], 400, 300, 220, pool);
    assert.deepEqual(first, expected);
    const firstSlot0 = first[0];
    const second = projectGlobeArcInto(arcSamples, [-122, -20, 0], 400, 300, 220, pool);
    assert.equal(second, pool, "reuses the caller-provided output array");
    assert.equal(second[0], firstSlot0, "reuses existing GlobeArcPoint3D element objects with 0 heap allocations");
    assert.notEqual(second[0]!.x, expected[0]!.x, "updates projected coordinates in-place for the new rotation");

    // (c) Shockwave & beacon birth pruning cleans up stale entries even below 16 items.
    const shockwaves = [
      { lon: 139.69, lat: 35.69, bornSec: 1.0 },
      { lon: 121.47, lat: 31.23, bornSec: 4.5 },
    ];
    assert.equal(pruneExpiredShockwaves(shockwaves, 5.0, 2.2), true);
    assert.equal(shockwaves.length, 1);
    assert.equal(shockwaves[0]!.bornSec, 4.5);
    assert.equal(pruneExpiredShockwaves(shockwaves, 5.1, 2.2), false);

    const births = new Map<string, number>([
      ["city:old-1", 100],
      ["city:old-2", 200],
      ["city:fresh-1", 9_500],
      ["city:fresh-2", 9_800],
    ]);
    const removed = pruneStaleBeaconBirths(births, 10_000, 5_000, 2);
    assert.equal(removed, 2);
    assert.deepEqual([...births.keys()], ["city:fresh-1", "city:fresh-2"]);
  });
});
