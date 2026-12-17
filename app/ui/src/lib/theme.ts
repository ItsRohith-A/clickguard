import { useSyncExternalStore } from "react";
import { flushSync } from "react-dom";

import { DEFAULT_THEME, THEMES, type ThemeId } from "../themes";

export type ThemePref = "system" | "light" | "dark";
export { THEMES, type ThemeId };

const MODE_KEY = "clickguard.theme";
const THEME_KEY = "clickguard.palette";
const media = () => window.matchMedia("(prefers-color-scheme: dark)");
const listeners = new Set<() => void>();

function get(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}
function put(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Storage blocked: the choice still applies until the window closes.
  }
}

function readMode(): ThemePref {
  const v = get(MODE_KEY);
  return v === "light" || v === "system" ? v : "dark";
}

/** Bumped when the default theme changes: older saved picks switch to the new default once. */
const DEFAULT_KEY = "clickguard.palette.default";

function readTheme(): ThemeId {
  if (get(DEFAULT_KEY) !== DEFAULT_THEME) {
    put(DEFAULT_KEY, DEFAULT_THEME);
    put(THEME_KEY, DEFAULT_THEME);
  }
  const v = get(THEME_KEY);
  return THEMES.some((t) => t.id === v) ? (v as ThemeId) : DEFAULT_THEME;
}

function resolve(pref: ThemePref): "light" | "dark" {
  return pref === "system" ? (media().matches ? "dark" : "light") : pref;
}

function apply() {
  const root = document.documentElement;
  const dark = resolve(readMode()) === "dark";
  root.dataset.theme = readTheme();
  root.classList.toggle("dark", dark);
  root.style.colorScheme = dark ? "dark" : "light";
  for (const l of listeners) l();
}

/** Call once before the first render, so the window never flashes the wrong theme. */
export function installTheme() {
  // Dev preview: ?theme=<id>&mode=light|dark (screenshots, design review).
  if (import.meta.env.DEV) {
    const q = new URLSearchParams(location.search);
    const t = q.get("theme");
    const m = q.get("mode");
    if (t && THEMES.some((x) => x.id === t)) {
      put(DEFAULT_KEY, DEFAULT_THEME); // the one-time default migration must not undo the preview
      put(THEME_KEY, t);
    }
    if (m === "light" || m === "dark" || m === "system") put(MODE_KEY, m);
  }
  apply();
  media().addEventListener("change", apply);
}

// Where the last click/tap happened: a theme change grows out of that point.
let lastPointer: { x: number; y: number; at: number } | null = null;
if (typeof window !== "undefined") {
  window.addEventListener(
    "pointerdown",
    (e) => {
      lastPointer = { x: e.clientX, y: e.clientY, at: performance.now() };
    },
    { capture: true, passive: true },
  );
}

type ViewTransitionDoc = Document & {
  startViewTransition?: (update: () => void) => { ready: Promise<void>; finished: Promise<void> };
};

/**
 * Apply a theme change as a circle that expands from the control that was pressed
 * (View Transitions API; WebView2 supports it). Falls back to an instant swap when the API is
 * missing, motion is reduced, or nothing visible changes.
 */
function applyAnimated() {
  const doc = document as ViewTransitionDoc;
  const root = document.documentElement;
  const before = `${root.dataset.theme}|${root.classList.contains("dark")}`;
  const after = `${readTheme()}|${resolve(readMode()) === "dark"}`;
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!doc.startViewTransition || reduce || before === after) {
    apply();
    return;
  }
  const recent = lastPointer && performance.now() - lastPointer.at < 1500;
  const x = recent ? lastPointer!.x : window.innerWidth / 2;
  const y = recent ? lastPointer!.y : window.innerHeight / 2;
  const r = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));

  // Colour transitions on buttons etc. would fade a second time inside the circle: pause them.
  root.classList.add("theme-switching");
  const t = doc.startViewTransition(() => flushSync(apply));
  t.ready
    .then(() => {
      root.animate(
        { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${r}px at ${x}px ${y}px)`] },
        { duration: 700, easing: "cubic-bezier(0.22, 1, 0.36, 1)", pseudoElement: "::view-transition-new(root)" },
      );
    })
    .catch(() => {});
  t.finished.finally(() => root.classList.remove("theme-switching"));
}

export function setThemePref(pref: ThemePref) {
  put(MODE_KEY, pref);
  applyAnimated();
}

export function setThemeId(id: ThemeId) {
  put(THEME_KEY, id);
  applyAnimated();
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}

export function useThemePref(): ThemePref {
  return useSyncExternalStore(subscribe, readMode);
}

export function useResolvedTheme(): "light" | "dark" {
  return useSyncExternalStore(subscribe, () => resolve(readMode()));
}

export function useThemeId(): ThemeId {
  return useSyncExternalStore(subscribe, readTheme);
}
