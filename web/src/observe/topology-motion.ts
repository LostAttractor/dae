import type { LayoutNode, TopologyLayout } from "./topology-layout.ts";
import { evaluateReflowEase } from "./topology-placement.ts";

// Calm, eye-trackable glide duration (540ms) with smooth deceleration so users can easily
// follow where cards settle during live compaction or arrival updates.
export const REFLOW_DURATION_MS = 540;
export const ENTER_DURATION_MS = 320;
export const EXIT_DURATION_MS = 360;
const timing = { duration: REFLOW_DURATION_MS, easing: "cubic-bezier(0.22, 1, 0.36, 1)" };
const enterTiming = { duration: ENTER_DURATION_MS, easing: "cubic-bezier(0.22, 1, 0.36, 1)" };
const MAX_ANIMATED_REFLOW_NODES = 48;
const MAX_ANIMATED_ENTER_NODES = 24;
const MAX_REFLOW_GRAPH_NODES = 100;
const MAX_CLEARANCE_PASSES = 3;

interface ActiveCardGlide {
  fromX: number;
  fromY: number;
  toX: number;
  toY: number;
  startMs: number;
  durationMs: number;
}

// Track active topology reflow WAAPI animations without calling `el.getAnimations()`
// across 200+ DOM nodes (which forced ~14.5s of synchronous Blink RecalcStyle per minute).
const activeReflowAnimations = new WeakMap<Element, Animation>();
const activeAnimatedElements = new Set<Element>();
// Mirror active card glides purely mathematically so the WebGL2 card-tint & port-warmth
// layer stays locked 0.00px to gliding HTML cards with ZERO DOM reads per frame.
const activeCardGlides = new Map<string, ActiveCardGlide>();

export function resolveAnimatedCardPosition(
  nodeId: string,
  targetX: number,
  targetY: number,
  nowMs: number,
  out: { x: number; y: number },
): void {
  const track = activeCardGlides.get(nodeId);
  if (!track) {
    out.x = targetX;
    out.y = targetY;
    return;
  }
  const rawT = (nowMs - track.startMs) / track.durationMs;
  if (rawT >= 1 || Math.abs(track.toX - targetX) > 2 || Math.abs(track.toY - targetY) > 2) {
    if (rawT >= 1) activeCardGlides.delete(nodeId);
    out.x = targetX;
    out.y = targetY;
    return;
  }
  const p = evaluateReflowEase(Math.max(0, rawT));
  out.x = track.fromX + (track.toX - track.fromX) * p;
  out.y = track.fromY + (track.toY - track.fromY) * p;
}

export function cancelTopologyReflowAnimations(world: HTMLElement) {
  if (activeCardGlides.size > 0) activeCardGlides.clear();
  if (activeAnimatedElements.size === 0) return;
  for (const el of activeAnimatedElements) {
    if (!world.contains(el)) continue;
    const anim = activeReflowAnimations.get(el);
    if (anim) {
      anim.cancel();
      activeReflowAnimations.delete(el);
    }
    activeAnimatedElements.delete(el);
  }
}

// Linear interpolation preserves a separating axis shared by both layouts.
function staysApart(a: LayoutNode, b: LayoutNode, endA: LayoutNode, endB: LayoutNode) {
  return (
    (a.x + a.width <= b.x && endA.x + endA.width <= endB.x) ||
    (b.x + b.width <= a.x && endB.x + endB.width <= endA.x) ||
    (a.y + a.height <= b.y && endA.y + endA.height <= endB.y) ||
    (b.y + b.height <= a.y && endB.y + endB.height <= endA.y)
  );
}

/**
 * Per-element GPU-composited FLIP reflow.
 * Cards with a clear non-overlapping path glide smoothly via translate3d;
 * only cards whose trajectories actually cross another card use a gentle fade-in
 * instead of blinking the entire canvas.
 * Skips bulk reshuffles (>30 moved nodes), tracks WAAPI handles in a WeakMap
 * (zero `el.getAnimations()` Blink flushes), and batches all DOM reads before writes.
 */
export function animateTopologyReflow(world: HTMLElement, before: TopologyLayout, after: TopologyLayout) {
  // Dense expanded topologies (>100 nodes) snap cleanly in 1 frame with ZERO DOM queries or WAAPI overhead.
  if (after.nodes.length > MAX_REFLOW_GRAPH_NODES || before.nodes.length > MAX_REFLOW_GRAPH_NODES) {
    cancelTopologyReflowAnimations(world);
    return;
  }

  const movedNodes = new Map<string, LayoutNode>();
  const addedNodes = new Map<string, LayoutNode>();
  for (const node of after.nodes) {
    const old = before.nodeById.get(node.node.id);
    if (!old) {
      if (node.node.kind !== "collapsed") addedNodes.set(node.node.id, node);
    } else if (Math.abs(old.x - node.x) > 1 || Math.abs(old.y - node.y) > 1) {
      movedNodes.set(node.node.id, node);
    }
  }
  const animateEntries =
    addedNodes.size > 0 &&
    addedNodes.size <= MAX_ANIMATED_ENTER_NODES &&
    before.destGroupBy === after.destGroupBy &&
    before.showPolicy === after.showPolicy;
  const oldFrames = new Map(before.groups.map(frame => [frame.id, frame]));
  const newFrames = new Map(after.groups.map(frame => [frame.id, frame]));
  const hasMovedFrame = after.groups.some(frame => {
    const prev = oldFrames.get(frame.id);
    return prev && (Math.abs(prev.x - frame.x) > 1 || Math.abs(prev.y - frame.y) > 1);
  });
  if (movedNodes.size === 0 && !hasMovedFrame && !animateEntries) return;

  // Bulk layout shift (e.g. filter/mode/zoom burst): cancel stale animations and snap cleanly in 1 frame.
  if (movedNodes.size > MAX_ANIMATED_REFLOW_NODES) {
    cancelTopologyReflowAnimations(world);
    return;
  }

  // Bounded fixed-point clearance check: a card may glide via translate3d only if its
  // linear path stays strictly disjoint from every other card's actual trajectory.
  const clearTravelIds = new Set<string>(movedNodes.keys());
  for (let pass = 0; pass < MAX_CLEARANCE_PASSES; pass++) {
    let changed = false;
    for (const id of clearTravelIds) {
      const node = movedNodes.get(id)!;
      const old = before.nodeById.get(id)!;
      const clear = after.nodes.every(other => {
        if (other === node) return true;
        const otherStart = clearTravelIds.has(other.node.id)
          ? (before.nodeById.get(other.node.id) ?? other)
          : other;
        return staysApart(old, otherStart, node, other);
      });
      if (!clear) {
        clearTravelIds.delete(id);
        changed = true;
      }
    }
    if (!changed) break;
  }

  // Phase 1 (DOM READS ONLY): collect moved & newly entering elements before any animation writes.
  interface PendingAnimation {
    el: HTMLElement | SVGElement;
    nodeId?: string;
    fromX: number;
    fromY: number;
    toX: number;
    toY: number;
    canSlide: boolean;
    isEntering: boolean;
    fadeTargetOpacity: number | null;
  }
  const pending: PendingAnimation[] = [];

  for (const el of world.querySelectorAll<HTMLElement | SVGElement>("[data-node-id], [data-zone-frame-id]")) {
    if (el.dataset.exitingCard === "true") continue;
    const frameId = el.dataset.zoneFrameId;
    const nodeId = el.dataset.nodeId;
    const from = frameId ? oldFrames.get(frameId) : nodeId ? before.nodeById.get(nodeId) : undefined;
    const to = frameId ? newFrames.get(frameId) : nodeId ? after.nodeById.get(nodeId) : undefined;
    if (!to) continue;
    if (!from) {
      if (animateEntries && nodeId && addedNodes.has(nodeId)) {
        const isDimmed = el.dataset.dimmed === "true";
        const isCooling = el.dataset.cooling === "true";
        pending.push({
          el,
          nodeId,
          fromX: to.x,
          fromY: to.y,
          toX: to.x,
          toY: to.y,
          canSlide: false,
          isEntering: true,
          fadeTargetOpacity: isDimmed ? 0.12 : isCooling ? 0.58 : 1,
        });
      }
      continue;
    }
    if (Math.abs(from.x - to.x) <= 1 && Math.abs(from.y - to.y) <= 1) continue;

    // Slide smoothly via translate3d whenever the linear path stays disjoint from every sibling card
    // (guarantees zero mid-flight card-over-card collisions while keeping reflow glides eye-trackable).
    // Never call `getComputedStyle(el).opacity` here: reading computed style inside `useLayoutEffect`
    // right after React mutates card transforms triggers a massive synchronous Blink reflow!
    const canSlide = frameId ? true : Boolean(nodeId && clearTravelIds.has(nodeId));
    const isCooling = el.dataset.cooling === "true";
    const fadeTargetOpacity = !canSlide && el.dataset.dimmed !== "true" ? (isCooling ? 0.58 : 1) : null;
    pending.push({
      el,
      nodeId,
      fromX: from.x,
      fromY: from.y,
      toX: to.x,
      toY: to.y,
      canSlide,
      isEntering: false,
      fadeTargetOpacity,
    });
  }

  // Phase 2 (DOM WRITES ONLY): cancel prior WeakMap-tracked animation and start new GPU-composited animation.
  const nowMs = typeof performance !== "undefined" ? performance.now() : Date.now();
  for (const item of pending) {
    const prevAnim = activeReflowAnimations.get(item.el);
    if (prevAnim) {
      prevAnim.cancel();
      activeReflowAnimations.delete(item.el);
      activeAnimatedElements.delete(item.el);
    }
    if (item.nodeId) activeCardGlides.delete(item.nodeId);

    let anim: Animation | undefined;
    let glideEntry: ActiveCardGlide | undefined;
    if (item.isEntering) {
      const targetOpacity = item.fadeTargetOpacity ?? 1;
      anim = item.el.animate(
        [
          { opacity: 0, transform: `translate3d(${item.toX}px, ${item.toY}px, 0) scale(0.94)` },
          { opacity: targetOpacity, transform: `translate3d(${item.toX}px, ${item.toY}px, 0) scale(1)` },
        ],
        { ...enterTiming, id: "topology-enter" },
      );
    } else if (item.canSlide) {
      anim = item.el.animate(
        [
          { transform: `translate3d(${item.fromX}px, ${item.fromY}px, 0)` },
          { transform: `translate3d(${item.toX}px, ${item.toY}px, 0)` },
        ],
        { ...timing, id: "topology-placement" },
      );
      if (item.nodeId) {
        glideEntry = {
          fromX: item.fromX,
          fromY: item.fromY,
          toX: item.toX,
          toY: item.toY,
          startMs: nowMs,
          durationMs: REFLOW_DURATION_MS,
        };
        activeCardGlides.set(item.nodeId, glideEntry);
      }
    } else if (item.fadeTargetOpacity !== null) {
      anim = item.el.animate([{ opacity: 0.55 }, { opacity: item.fadeTargetOpacity }], {
        ...timing,
        id: "topology-placement",
      });
    }

    if (anim) {
      activeReflowAnimations.set(item.el, anim);
      activeAnimatedElements.add(item.el);
      const tracked = anim;
      const trackedNodeId = item.nodeId;
      const trackedGlide = glideEntry;
      const clearTracked = () => {
        if (activeReflowAnimations.get(item.el) === tracked) {
          activeReflowAnimations.delete(item.el);
          activeAnimatedElements.delete(item.el);
        }
        if (trackedNodeId && trackedGlide && activeCardGlides.get(trackedNodeId) === trackedGlide) {
          activeCardGlides.delete(trackedNodeId);
        }
      };
      tracked.onfinish = clearTracked;
      tracked.oncancel = clearTracked;
    }
  }
}
