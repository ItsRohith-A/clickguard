import { Check, Monitor, Moon, Palette, Sun } from "lucide-react";

import { cx } from "../lib/format";
import { THEMES, setThemeId, setThemePref, useThemeId, useThemePref, type ThemePref } from "../lib/theme";
import { Panel } from "./ui";

const MODES: Array<{ id: ThemePref; label: string; icon: typeof Sun }> = [
  { id: "dark", label: "Dark", icon: Moon },
  { id: "light", label: "Light", icon: Sun },
  { id: "system", label: "System", icon: Monitor },
];

/** Theme + light/dark picker. New themes from themes/index.ts show up here on their own. */
export function AppearancePanel({ className }: { className?: string }) {
  return (
    <Panel className={className} eyebrow="Appearance" title="Theme" icon={Palette}>
      <ThemePicker columns={3} />
    </Panel>
  );
}

export function ThemePicker({ columns }: { columns: 1 | 3 }) {
  const themeId = useThemeId();
  const mode = useThemePref();

  return (
    <div className={cx("flex", columns === 1 ? "flex-col-reverse gap-5" : "flex-col gap-4")}>
      <div role="radiogroup" aria-label="Colour theme" className={cx("grid grid-cols-1 gap-2.5", columns === 3 && "sm:grid-cols-2 lg:grid-cols-4")}>
        {THEMES.map((t) => {
          const active = t.id === themeId;
          return (
            <button
              key={t.id}
              type="button"
              role="radio"
              aria-checked={active}
              onClick={() => setThemeId(t.id)}
              className={cx(
                "group relative flex cursor-pointer flex-col gap-2.5 rounded-xl border p-3 text-left transition-colors duration-150",
                active ? "border-primary/60 bg-primary/[0.07]" : "border-border hover:border-border-strong hover:bg-fg/[0.03]",
              )}
            >
              {/* Mini preview: surface with brand bar, accent dot and danger dot. */}
              <span className="relative block h-14 overflow-hidden rounded-lg ring-1 ring-fg/10" style={{ background: t.swatch[0] }} aria-hidden>
                <span className="absolute top-2.5 left-2.5 h-1.5 w-12 rounded-full" style={{ background: `linear-gradient(90deg, ${t.swatch[1]}, ${t.swatch[2]})` }} />
                <span className="absolute top-6 left-2.5 h-1 w-8 rounded-full opacity-40" style={{ background: t.swatch[1] }} />
                <span className="absolute right-2.5 bottom-2.5 size-2.5 rounded-full" style={{ background: t.swatch[3], boxShadow: `0 0 10px ${t.swatch[3]}` }} />
                <span className="absolute bottom-2.5 left-2.5 size-2.5 rounded-full" style={{ background: t.swatch[1], boxShadow: `0 0 10px ${t.swatch[1]}` }} />
              </span>
              <span className="flex items-center justify-between gap-2">
                <span className="text-[13px] font-semibold">{t.label}</span>
                {active ? <Check className="size-4 text-primary" aria-hidden /> : null}
              </span>
              <span className="text-[11.5px] leading-snug text-muted-foreground">{t.description}</span>
            </button>
          );
        })}
      </div>

      <div role="radiogroup" aria-label="Light or dark" className="inline-flex self-start rounded-xl border border-border p-1">
        {MODES.map((m) => (
          <button
            key={m.id}
            type="button"
            role="radio"
            aria-checked={mode === m.id}
            onClick={() => setThemePref(m.id)}
            className={cx(
              "flex cursor-pointer items-center gap-1.5 rounded-lg px-3 py-1.5 text-[12.5px] font-medium transition-colors",
              mode === m.id ? "bg-fg/[0.08] text-foreground" : "text-muted-foreground hover:text-foreground",
            )}
          >
            <m.icon className="size-3.5" aria-hidden />
            {m.label}
          </button>
        ))}
      </div>
    </div>
  );
}
