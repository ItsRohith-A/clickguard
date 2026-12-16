import babel from "@rolldown/plugin-babel";
import tailwindcss from "@tailwindcss/vite";
import react, { reactCompilerPreset } from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

// The UI lives in app/ui and is built into app/dist, which Tauri embeds. The app crate forces
// the `custom-protocol` feature (the elevated relaunch needs embedded assets, not a dev server),
// so `pnpm dev` builds the bundle first; `pnpm web:dev` serves it in a browser for styling work.
export default defineConfig({
  root: fileURLToPath(new URL("./app/ui", import.meta.url)),
  plugins: [react(), babel({ presets: [reactCompilerPreset()] }), tailwindcss()],
  clearScreen: false,
  server: { port: 1420, strictPort: true },
  build: {
    outDir: fileURLToPath(new URL("./app/dist", import.meta.url)),
    emptyOutDir: true,
    target: "chrome110",
    minify: process.env.TAURI_ENV_DEBUG ? false : "oxc",
    sourcemap: !!process.env.TAURI_ENV_DEBUG,
  },
});
