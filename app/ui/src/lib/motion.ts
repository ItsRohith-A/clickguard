/**
 * Motion helpers shared by every page (the CSS lives in index.css, "motion" section).
 *
 * - useReveal: cards on a newly shown page rise in, in reading order.
 * - useCountUp: a figure counts up to its value the first time it appears.
 * - useTick: a figure that changes later flashes the direction it moved.
 *
 * All of them do nothing when the user asked the system for reduced motion.
 */
import { useEffect, useLayoutEffect, useRef, useState, type RefObject } from "react";

export const reducedMotion = () =>
  typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches === true;

/** Cards: everything marked `.glass` or `[data-reveal]` inside `ref`. */
const REVEAL_SELECTOR = ".glass, [data-reveal]";

/**
 * Stagger the cards of a page as it appears. Runs again whenever `key` changes (page switch).
 * Elements added later (data arriving) get the animation too, without the long delay.
 */
export function useReveal(ref: RefObject<HTMLElement | null>, key: unknown) {
  useLayoutEffect(() => {
    const root = ref.current;
    if (!root || reducedMotion()) return;
    const tag = (els: Element[], start: number) => {
      els.forEach((el, n) => {
        const h = el as HTMLElement;
        if (h.dataset.revealed) return;
        h.dataset.revealed = "1";
        // Cards nested in a card move with their parent.
        const parentCard = h.parentElement?.closest(REVEAL_SELECTOR);
        if (parentCard && root.contains(parentCard)) return;
        h.style.setProperty("--i", String(start + n));
        h.classList.add("reveal");
        const end = (e: AnimationEvent) => {
          if (e.target !== h) return; // a child's animation bubbling up
          h.classList.remove("reveal");
          h.removeEventListener("animationend", end);
        };
        h.addEventListener("animationend", end);
      });
    };
    tag([...root.querySelectorAll(REVEAL_SELECTOR)], 0);

    // Cards that render after data loads: short delay, still in order.
    const mo = new MutationObserver(() => tag([...root.querySelectorAll(`:is(${REVEAL_SELECTOR}):not([data-revealed])`)], 0));
    mo.observe(root, { childList: true, subtree: true });
    const stop = window.setTimeout(() => mo.disconnect(), 4000);
    return () => {
      mo.disconnect();
      window.clearTimeout(stop);
    };
  }, [ref, key]);
}

const easeOutExpo = (t: number) => (t >= 1 ? 1 : 1 - Math.pow(2, -10 * t));

/** Count from 0 to `target` once (900 ms, expo-out); later changes jump straight to the value. */
export function useCountUp(target: number, duration = 900): number {
  const [shown, setShown] = useState(() => (reducedMotion() ? target : 0));
  const done = useRef(reducedMotion());
  useEffect(() => {
    if (done.current) {
      setShown(target);
      return;
    }
    let raf = 0;
    const t0 = performance.now();
    const step = (now: number) => {
      const p = Math.min(1, (now - t0) / duration);
      setShown(target * easeOutExpo(p));
      if (p < 1) raf = requestAnimationFrame(step);
      else done.current = true;
    };
    raf = requestAnimationFrame(step);
    // Frames don't run in a hidden window: never leave the figure stuck part-way.
    const settle = window.setTimeout(() => {
      cancelAnimationFrame(raf);
      setShown(target);
      done.current = true;
    }, duration + 150);
    return () => {
      cancelAnimationFrame(raf);
      window.clearTimeout(settle);
    };
  }, [target, duration]);
  return shown;
}

/**
 * "tick-up" (good) / "tick-down" (bad) for a moment after `value` changes (not on first
 * render). `higherIsBetter: false` for counts of problems, where a rise is bad news.
 */
export function useTick(value: number | null | undefined, higherIsBetter = true): string {
  const prev = useRef(value);
  const [cls, setCls] = useState("");
  useEffect(() => {
    const before = prev.current;
    prev.current = value;
    if (before == null || value == null || before === value || reducedMotion()) return;
    setCls(value > before === higherIsBetter ? "tick-up" : "tick-down");
    const id = window.setTimeout(() => setCls(""), 1400);
    return () => window.clearTimeout(id);
  }, [value, higherIsBetter]);
  return cls;
}
