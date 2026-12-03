import { type Euler, Vector3 } from "three";

const DEG2RAD = Math.PI / 180;
const geometryPoint = new Vector3();

/**
 * Convert geographic [lon, lat, radius] into Three.js right-handed world space:
 * X = right, Y = up, Z = toward viewer at lon=0, lat=0.
 * Matches `projectGlobePoint3D` in `world-map-data.ts` identically when rotated by qZ * qX * qY.
 */
export function geoToVec3(lon: number, lat: number, radius: number, out: Vector3): Vector3 {
  const lam = lon * DEG2RAD;
  const phi = lat * DEG2RAD;
  const cosPhi = Math.cos(phi);
  return out.set(
    radius * cosPhi * Math.sin(lam),
    radius * Math.sin(phi),
    radius * cosPhi * Math.cos(lam),
  );
}

export function setGlobeRotation(euler: Euler, [lon, lat, roll]: readonly [number, number, number]) {
  euler.set(-lat * DEG2RAD, lon * DEG2RAD, roll * DEG2RAD, "ZXY");
}

export function geoToXYZ(lon: number, lat: number, radius: number): [number, number, number] {
  return geoToVec3(lon, lat, radius, geometryPoint).toArray();
}
