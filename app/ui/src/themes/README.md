# Themes

The UI's look is split in two:

- **Structure** (`src/index.css`): radius, fonts, the backdrop, glass panels, animations, and the
  `@theme inline` map that turns tokens into Tailwind classes (`bg-primary`, `text-sev-critical`…).
- **Colour** (`src/themes/<id>.css`): one file per theme, two blocks each:
  `[data-theme="<id>"]` (light) and `[data-theme="<id>"].dark` (dark).

`src/lib/theme.ts` puts `data-theme` and the `dark` class on `<html>` and remembers the choice.
Components never use raw hex, so a theme file restyles every page.

## Add a theme

1. Copy `sentra.css` to `<id>.css`, replace `sentra` with `<id>` in both selectors, change values.
2. In `index.ts`: `import "./<id>.css";` and add an entry to `THEMES` (id, label, description,
   four dark-mode swatch colours for the picker).

## Tokens every theme sets (both blocks)

| Token | Use |
| --- | --- |
| `--background`, `--sidebar`, `--card`, `--popover`, `--input` | surfaces |
| `--foreground`, `--muted`, `--muted-foreground` | text and quiet fills |
| `--border`, `--border-strong` | lines |
| `--primary`, `--primary-foreground`, `--brand-2` | brand (buttons, active nav, gradient) |
| `--ok`, `--info` | safe / contained, neutral info |
| `--sev-low`, `--sev-medium`, `--sev-high`, `--sev-critical` | severity scale |
| `--danger`, `--danger-foreground` | destructive buttons |
| `--shade` | modal backdrop |
| `--glass`, `--glass-border`, `--highlight` | panel fill, edge, top sheen |
| `--grid-line`, `--glow-1`, `--glow-2` | app backdrop grid and the two aurora glows |
| `--elev-1`, `--elev-2` | shadows |

Rules: red means danger only; keep `--ok` clearly green/mint and `--sev-critical` clearly red;
text tokens need 4.5:1 contrast on `--background` and `--card`.

Optional per theme: `--radius`, `--font-sans-stack`, `--font-mono-stack` (defaults in
`index.css`; a new font must also be bundled in `main.tsx`).

## Optional structure tokens

A theme may also override shape and component styling. Defaults live in `index.css`
(`:where(:root)`, zero specificity), so setting them on `[data-theme="<id>"]` always wins.

| Token | Used for | Default |
|---|---|---|
| `--radius` | cards and panels | `0.875rem` |
| `--radius-ctl`, `--radius-ctl-inner` | buttons, inputs, segmented control and its thumb | `0.5rem`, `0.375rem` |
| `--font-sans-stack` | body font | Manrope |
| `--btn-primary-bg/-fg/-border/-icon/-shadow` | `Button variant="primary"` | neutral card button, icon in `--primary` |
| `--nav-active-bg/-fg/-ring` | active sidebar item | faint foreground tint |
| `--seg-thumb`, `--seg-thumb-shadow` | sliding thumb in `Segmented` | faint foreground tint |
| `--ink-card`, `--ink-card-fg/-muted/-line` | `.ink-card` headline card (Dashboard "System Health") | same as a normal card |

Stone (`stone.css`) uses all of them: pill controls, an ink primary button and nav item, and an
ink headline card. Inside `.ink-card`, Stone swaps in its dark-mode status colours so severity
stays readable on black.

## Motion

Shared by every theme (`index.css`, "motion" section, and `lib/motion.ts`):

- **Page reveal:** `useReveal` (in `App.tsx`) staggers every `.glass` / `[data-reveal]` card of a
  newly shown page: rise 18 px, slight un-tilt and un-blur, 700 ms expo-out, 55 ms apart.
  Cards that appear later (data loading) reveal too; refreshes never re-animate.
- **Chrome:** sidebar items (`rail-in`) and top-bar tools (`chrome-in`) arrive once at start-up.
- **Numbers:** `<CountUp>` counts up on first show (900 ms) and flashes `tick-up`/`tick-down`
  when the value later moves (`higherIsBetter={false}` for counts of problems).
- **Controls:** `Segmented` slides its thumb; interactive cards use `.lift`; the bell swings and
  its badge pops when unread alerts increase; the page title rises out of a mask.
- **Theme switch:** `setThemePref` / `setThemeId` swap themes inside a View Transition; the new
  look grows as a circle from the last click (`lib/theme.ts`).
- **Performance rule:** animate only `transform` and `opacity`. Animated `filter`, `box-shadow`,
  `left`/`width` or a `backdrop-filter` under moving cards repaint every frame and stutter.
- `prefers-reduced-motion` turns all of it into instant changes (delays included).

