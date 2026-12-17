import { useSyncExternalStore } from "react";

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
    if (t && THEMES.some((x) => x.id === t)) put(THEME_KEY, t);
    if (m === "light" || m === "dark" || m === "system") put(MODE_KEY, m);
  }
  apply();
  media().addEventListener("change", apply);
}

export function setThemePref(pref: ThemePref) {
  put(MODE_KEY, pref);
  apply();
}

export function setThemeId(id: ThemeId) {
  put(THEME_KEY, id);
  apply();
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
