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
