# ClickGuard Roadmap — Phase 4 Completion Report

**Scope covered:** `#8` Browser extension and cookie-theft watch, `#19` First-run setup wizard, `#23` Accessibility pass, `#24` Frontend unit & end-to-end tests.

## Summary of Changes

1. **Browser extension and cookie-theft watch (`#8`)**
   - Added `src/browsers.rs` performing read-only inspection of Chrome, Edge, Brave, Vivaldi, and Firefox extension manifests without touching cookie/password databases.
   - Flags extensions using `cookies`/`debugger`/`webRequest` with broad host permissions (`<all_urls>`, `*://*/*`), sideloaded extensions outside official webstores, and newly installed extensions compared against `extensions-seen.json`.
   - Added `--remote-debugging-port`/`--remote-debugging-pipe`/`--load-extension` detection in `src/procscan.rs`, high-risk browser extension reporting in `src/scan.rs`, `browser_extensions_scan` / `browser_extensions_open` Tauri commands, and a **Browser extensions watch** panel in `Protection.tsx` with direct browser extension settings links.

2. **First-run setup wizard (`#19`)**
   - Added `app/ui/src/components/OnboardingWizard.tsx` walking new users through 5 clear, reversible steps (`Windows hardening & autostart`, `Install clickguard CLI command`, `Secret discovery scan`, `Decoys & ransomware canaries`, and `Optional Administrator elevation`), showing *"What this step changes"* and supporting Undo/Skip.
   - Backed first-run completion via `onboarded` in `app-settings.json` (`app_prefs_get` / `app_prefs_set` + `install_cli_now`), reopenable anytime from **Settings → Open wizard**.

3. **Accessibility pass (`#23`)**
   - Updated `themes/exon.css` light `--primary` (`#15803d`) so white primary-button labels exceed WCAG AA `>= 4.5:1` contrast.
   - Added `ArrowUp`/`ArrowDown` keyboard navigation on Incident queue items (`Incidents.tsx`) and Persistence table rows (`Persistence.tsx`), plus `sr-only` text alternatives on Dashboard network map & Incident attack paths (`Overview.tsx`, `Incidents.tsx`), paired with global `:focus-visible` outlines and `prefers-reduced-motion` animation rules (`index.css`).

4. **Frontend unit & Playwright E2E tests (`#24`)**
   - Added Vitest suite (`vitest.config.ts`, `app/ui/src/lib/format.test.ts`, `theme.test.ts`, `store.test.ts`).
   - Added Playwright E2E smoke suite (`playwright.config.ts`, `tests/e2e/smoke.spec.ts`) verifying all 11 pages in Exon dark and light modes with zero console/page errors, plus interactive containment dialog, vault key reveal, and onboarding wizard flows.
   - Added `test:unit` / `test:e2e` scripts to `package.json` and `.github/workflows/ci.yml`.

## Verification Results

- `cargo test -p clickguard`: 70 passed, 0 failed, 1 ignored (`net::tests::debug_live_sockets`), including `browsers::tests::*`.
- `cargo clippy -p clickguard -- -D warnings`: 0 warnings.
- `pnpm check` (`tsc --noEmit -p app/ui`): passed.
- `pnpm test:unit` (Vitest): 3 files, 9 tests passed.
- `pnpm test:e2e` (Playwright): 5 tests passed across all pages (dark + light Exon) plus Contain, Vault Reveal, and Onboarding Wizard flows.
- `pnpm web:build` and `cargo build -p clickguard-app --target-dir target\app-verify`: verified cleanly.
- Visual verification: inspected Exon dark and light renders of Protection and the Onboarding Wizard modal.
