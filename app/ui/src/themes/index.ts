/**
 * Theme registry. Each theme is one CSS file of colour tokens (see README.md).
 *
 * Add a theme:  1. copy sentra.css to <id>.css and change the values
 *               2. import it below and add one entry to THEMES
 * That's all: the switcher in Tools > Appearance and the command palette pick it up.
 */
import "./stone.css";
import "./exon.css";
import "./sentra.css";
import "./cyber.css";
import "./midnight.css";

export interface ThemeDef {
  id: string;
  label: string;
  description: string;
  /** Swatches for the picker: [background, primary, accent, danger] in dark mode. */
  swatch: [string, string, string, string];
}

export const THEMES = [
  {
    id: "stone",
    label: "Stone",
    description: "Warm stone and ink, soft cards and pill controls; colour only where it means something",
    swatch: ["#0c0c0c", "#e6e5e1", "#9db8de", "#f08a80"],
  },
  {
    id: "exon",
    label: "Exon",
    description: "Pitch-charcoal obsidian console with luminous emerald telemetry",
    swatch: ["#07080a", "#22c55e", "#60a5fa", "#ef4444"],
  },
  {
    id: "sentra",
    label: "Sentra",
    description: "Teal-black console, mint for safe, coral for danger",
    swatch: ["#070b0a", "#5eead4", "#2dd4bf", "#f87171"],
  },
  {
    id: "cyber",
    label: "Cyber",
    description: "Ink blue with an electric cyan to violet brand",
    swatch: ["#07090d", "#22d3ee", "#a78bfa", "#fb7185"],
  },
  {
    id: "midnight",
    label: "Midnight",
    description: "Neutral graphite with an indigo accent",
    swatch: ["#09090b", "#818cf8", "#c084fc", "#f87171"],
  },
] as const satisfies readonly ThemeDef[];

export type ThemeId = (typeof THEMES)[number]["id"];
export const DEFAULT_THEME: ThemeId = "stone";
