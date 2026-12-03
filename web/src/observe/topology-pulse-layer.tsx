import { memo, useLayoutEffect, useRef, type CSSProperties } from "react";
import { cubicBezierPoint, type LayoutEdge, type LayoutTrunk, type Point2D } from "./topology-layout.ts";
import { HUB_TRANSIT_MS, recordContinuousPulsePhase, resolveContinuousPulsePhase, type DatapathPulse } from "./topology-pulses.ts";

interface PathSample extends Point2D {
  distance: number;
  angle: number;
}

const pathSamples = new WeakMap<LayoutEdge | LayoutTrunk, PathSample[]>();

function samplePath(geom: LayoutEdge | LayoutTrunk) {
  const cached = pathSamples.get(geom);
  if (cached) return cached;
  const points: PathSample[] = [{ x: geom.x1, y: geom.y1, distance: 0, angle: 0 }];
  for (const s of geom.segments) {
    const horizontal = s.y1 === s.y2 && s.y1 === s.cy1 && s.y1 === s.cy2;
    const vertical = s.x1 === s.x2 && s.x1 === s.cx1 && s.x1 === s.cx2;
    const steps = horizontal || vertical ? 1 : 12;
    for (let i = 1; i <= steps; i++) {
      const { x, y } = cubicBezierPoint(s.x1, s.y1, s.cx1, s.cy1, s.cx2, s.cy2, s.x2, s.y2, i / steps);
      const last = points.at(-1)!;
      const length = Math.hypot(x - last.x, y - last.y);
      if (length > 0) points.push({ x, y, distance: last.distance + length, angle: 0 });
    }
  }
  for (let i = 0; i < points.length; i++) {
    const a = points[Math.max(0, i - 1)]!;
    const b = points[Math.min(i + 1, points.length - 1)]!;
    points[i]!.angle = Math.atan2(b.y - a.y, b.x - a.x);
  }
  pathSamples.set(geom, points);
  return points;
}

function hopDuration(pulse: DatapathPulse) {
  const load = Math.min(1, Math.log10(1 + pulse.rateBps / 1024) / 3.5);
  return pulse.blocked ? 340 : Math.round(350 - 130 * load);
}

// Only the sprite's transform and opacity change during playback. The browser can
// composite the entire trip, including the pass through each intermediate card.
function packetMotion(pulse: DatapathPulse) {
  const frames: Keyframe[] = [];
  const hopMs = hopDuration(pulse);
  let elapsed = 0;
  let lastAngle = pulse.reverse ? Math.PI : 0;
  let lastTransform = "";
  const hops = pulse.reverse ? [...pulse.hops].reverse() : pulse.hops;
  for (const hop of hops) {
    const points = samplePath(hop.geom);
    const length = points.at(-1)!.distance;
    if (!Number.isFinite(length) || length < 1) continue;
    if (frames.length > 0) elapsed += HUB_TRANSIT_MS;
    for (let i = 0; i < points.length; i++) {
      const point = points[pulse.reverse ? points.length - 1 - i : i]!;
      const angle = point.angle + (pulse.reverse ? Math.PI : 0);
      // Preserve the short turn when crossing the -pi/pi boundary.
      lastAngle = angle + 2 * Math.PI * Math.round((lastAngle - angle) / (2 * Math.PI));
      const x = point.x - Math.sin(angle) * 2.5;
      const y = point.y + Math.cos(angle) * 2.5;
      const fraction = pulse.reverse ? 1 - point.distance / length : point.distance / length;
      lastTransform = `translate3d(${x.toFixed(2)}px,${y.toFixed(2)}px,0) rotate(${lastAngle.toFixed(4)}rad)`;
      frames.push({ transform: lastTransform, offset: elapsed + hopMs * fraction });
    }
    elapsed += hopMs;
  }
  if (frames.length === 0) return;
  // Hold full opacity across the trip with one interval, independent of the path samples.
  frames[0]!.opacity = 1;
  frames.at(-1)!.opacity = 1;
  // Gather the trail into a flash at the receiving port, then let it dissipate.
  frames.push({ transform: lastTransform + " scale(0.48,1.45)", offset: elapsed + 36, opacity: 0.92 });
  elapsed += 80;
  frames.push({ transform: lastTransform + " scale(0.25,1.8)", offset: elapsed, opacity: 0 });
  for (const frame of frames) frame.offset = Number(frame.offset) / elapsed;
  return { frames, duration: elapsed };
}

interface Track {
  pulse: DatapathPulse;
  animation: Animation;
  element: HTMLSpanElement;
}

function sameMotion(previous: DatapathPulse, pulse: DatapathPulse) {
  return previous === pulse || (hopDuration(previous) === hopDuration(pulse) &&
    previous.reverse === pulse.reverse && previous.hops.length === pulse.hops.length &&
    previous.hops.every((hop, index) => hop.geom.centerPath === pulse.hops[index]!.geom.centerPath));
}

interface Props {
  shouldAnimate: boolean;
  pulses: readonly DatapathPulse[];
  isDark: boolean;
  scale: number;
  spotlightLayer?: boolean;
  onUnavailableChange: (unavailable: boolean) => void;
}

export const TopologyPulseLayer = memo(function TopologyPulseLayer({
  shouldAnimate, pulses, isDark, scale, spotlightLayer = false, onUnavailableChange,
}: Props) {
  const host = useRef<HTMLDivElement>(null);
  const tracks = useRef(new Map<string, Track>());
  useLayoutEffect(() => {
    const layer = host.current!;
    const visible = shouldAnimate ? pulses.filter(pulse => pulse.spotlight === spotlightLayer) : [];
    const previous = tracks.current;
    const byKey = new Map<string, number>();
    const byRoute = new Map<string, number>();
    for (const track of previous.values()) {
      const progress = track.animation.effect?.getComputedTiming().progress;
      if (typeof progress === "number") recordContinuousPulsePhase(track.pulse, progress, byKey, byRoute);
    }

    const next = new Map<string, Track>();
    for (const pulse of visible) {
      const old = previous.get(pulse.key);
      const element = old?.element ?? document.createElement("span");
      if (!old || old.pulse.color !== pulse.color) element.style.setProperty("--packet-head", pulse.color);
      if (!old || old.pulse.tailColor !== pulse.tailColor || old.pulse.color !== pulse.color) {
        element.style.setProperty("--packet-tail", pulse.tailColor ?? pulse.color);
      }
      if (old && sameMotion(old.pulse, pulse)) {
        old.pulse = pulse;
        next.set(pulse.key, old);
        continue;
      }
      const motion = packetMotion(pulse);
      if (!motion || typeof element.animate !== "function") continue;
      element.className = "topology-packet";
      const phase = resolveContinuousPulsePhase(pulse, byKey, byRoute) ?? pulse.phaseOffset;
      try {
        const animation = old?.animation ?? element.animate(motion.frames, { duration: motion.duration, iterations: Infinity });
        if (old) {
          const effect = animation.effect as KeyframeEffect;
          effect.setKeyframes(motion.frames);
          effect.updateTiming({ duration: motion.duration });
        } else {
          layer.appendChild(element);
        }
        animation.currentTime = phase * motion.duration;
        next.set(pulse.key, { pulse, animation, element });
      } catch {
        // Other routes can continue if the browser rejects this animation.
        element.remove();
      }
    }
    for (const [key, track] of previous) {
      if (next.has(key)) continue;
      track.animation.cancel();
      track.element.remove();
    }
    tracks.current = next;
    layer.dataset.pulseCount = String(next.size);
    layer.dataset.pulseAnimating = String(next.size > 0);
    onUnavailableChange(next.size < visible.length);
  }, [pulses, shouldAnimate, spotlightLayer, onUnavailableChange]);

  useLayoutEffect(() => () => {
    for (const track of tracks.current.values()) {
      track.animation.cancel();
      track.element.remove();
    }
    tracks.current.clear();
  }, []);

  return <div ref={host} aria-hidden="true"
    className={`pointer-events-none absolute inset-0 ${spotlightLayer ? "z-[26]" : "z-[21]"}`}
    data-pulse-layer={spotlightLayer ? "spotlight" : "base"}
    style={{
      "--packet-size": `${Math.min(3.5, Math.max(0.45, 1 / scale)) * (spotlightLayer ? 1.22 : 1)}px`,
      "--packet-opacity": isDark ? 1 : 0.92,
    } as CSSProperties} />;
});
