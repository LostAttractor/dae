// Native contextmenu on ordinary elements varies between touch browsers.
export function bindTouchHold(
  surface: HTMLElement,
  selector: string,
  onHold: (target: Element, clientX: number, clientY: number) => boolean,
): () => void {
  const listeners = new AbortController();
  const { signal } = listeners;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let origin: { x: number; y: number } | null = null;
  let handled = false;
  function cancel() {
    clearTimeout(timer);
    origin = null;
  }

  // Observe all contacts: a second finger may land outside this surface.
  document.addEventListener("touchstart", event => {
    cancel();
    handled = false;
    if (event.touches.length !== 1 || !(event.target instanceof Element) || !surface.contains(event.target)) return;
    const { clientX: x, clientY: y } = event.touches[0]!;
    // A browser can retarget a fingertip to a nearby button, even in the next field.
    const target = document.elementFromPoint(x, y)?.closest(selector);
    if (!target || !surface.contains(target)) return;
    origin = { x, y };
    timer = setTimeout(() => {
      // A live update or a scroll may have replaced the item under a stationary finger.
      if (target.contains(document.elementFromPoint(x, y))) handled = onHold(target, x, y);
    }, 500);
  }, { capture: true, passive: true, signal });
  surface.addEventListener("touchmove", event => {
    if (!origin) return;
    const touch = event.touches[0];
    if (!touch || Math.hypot(touch.clientX - origin.x, touch.clientY - origin.y) >= 8) cancel();
  }, { passive: true, signal });
  surface.addEventListener("touchend", event => {
    cancel();
    if (handled && event.cancelable) event.preventDefault();
    handled = false;
  }, { passive: false, signal });
  surface.addEventListener("touchcancel", cancel, { passive: true, signal });
  surface.addEventListener("scroll", cancel, { capture: true, passive: true, signal });
  surface.addEventListener("contextmenu", event => {
    if (origin || (event.pointerType === "touch" && event.target instanceof Element && event.target.closest(selector))) {
      event.preventDefault();
      event.stopPropagation();
    }
  }, { capture: true, signal });
  return () => { cancel(); listeners.abort(); };
}
