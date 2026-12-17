import { beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_THEME } from "../themes";
import { installTheme, setThemeId, setThemePref, THEMES } from "./theme";

describe("theme management", () => {
  beforeEach(() => {
    localStorage.clear();
    document.documentElement.dataset.theme = "";
    document.documentElement.className = "";
    window.matchMedia = vi.fn().mockImplementation((q: string) => ({
      matches: q.includes("dark"),
      media: q,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    })) as unknown as typeof window.matchMedia;
  });

  it("defaults to the default theme in dark mode and applies attributes", () => {
    installTheme();
    expect(document.documentElement.dataset.theme).toBe(DEFAULT_THEME);
    expect(document.documentElement.classList.contains("dark")).toBe(true);
  });

  it("switches light/dark mode and theme ids", () => {
    installTheme();
    setThemePref("light");
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    setThemePref("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    const alt = THEMES.find((t) => t.id !== DEFAULT_THEME)?.id ?? DEFAULT_THEME;
    setThemeId(alt);
    expect(document.documentElement.dataset.theme).toBe(alt);
  });
});
