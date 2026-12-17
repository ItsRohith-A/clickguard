import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests/e2e",
  timeout: 30_000,
  retries: 0,
  use: {
    baseURL: "http://127.0.0.1:1425",
    channel: "msedge",
    headless: true,
    viewport: { width: 1280, height: 820 },
  },
  webServer: {
    command: "node node_modules/vite/bin/vite.js --host 127.0.0.1 --port 1425 --strictPort --bypass-lock",
    url: "http://127.0.0.1:1425",
    reuseExistingServer: true,
    timeout: 20_000,
  },
});
