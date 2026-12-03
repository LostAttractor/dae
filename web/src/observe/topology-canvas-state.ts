import { useLayoutEffect, useRef } from "react";

// Canvas callbacks and animation frames outlive a render. Publish their inputs
// only after React commits the scene that they belong to.
export function useCommittedRef<T>(value: T) {
  const ref = useRef(value);
  useLayoutEffect(() => { ref.current = value; }, [value]);
  return ref;
}

export function watchTopologyPixelRatio(view: {
  devicePixelRatio: number;
  matchMedia(query: string): EventTarget;
}, onChange: () => void) {
  const query = () => view.matchMedia(`(resolution: ${view.devicePixelRatio}dppx)`);
  let resolution = query();
  const changed = () => {
    resolution = query();
    resolution.addEventListener("change", changed, { once: true });
    onChange();
  };
  resolution.addEventListener("change", changed, { once: true });
  return () => resolution.removeEventListener("change", changed);
}
