# Changelog

All notable changes, newest first. Dates are commit dates. Version `0.1.0` has not been
released yet.

## Unreleased

- **App Internet (per-app internet control):** new page and `clickguard apps [list|block|allow|files]`
  (`src/appnet.rs`). Lists programs from Start Menu shortcuts, the Uninstall registry, programs
  online right now and existing ClickGuard rules, plus Windows download tools attackers abuse
  (PowerShell, PowerShell ISE, mshta, wscript, cscript, certutil, bitsadmin, regsvr32). One switch
  cuts an app off the internet: inbound + outbound Windows Firewall block rules for the program
  and, when the app has its own folder, every helper .exe in it (Squirrel/Electron updaters,
  versioned sub-folders; max 64 files), plus both System32/SysWOW64 copies of Windows tools. Live
  IPv4 connections are cut at once (`SetTcpEntry` DELETE_TCB); IPv6 ones end when the app
  restarts. "Partly blocked" flags new files after an app update. Core Windows, Defender and
  ClickGuard can't be blocked. Rules use the `ClickGuard block:` name, so uninstall removes them.
  Needs Administrator to change rules.
- **Stone theme (new default) and a motion system:** warm stone light mode and near-black dark
  mode with ink accents, large soft cards, pill buttons and controls, an ink headline card on
  the Dashboard, and the Outfit font. Every theme now has page reveals (cards rise in order),
  start-up chrome entrance, counting numbers with change flashes, a sliding segmented thumb,
  card lift on hover, and an alert bell that swings on new alerts. Reduced motion is respected.
- Smoother motion: all animations now move only transform and opacity (no animated blur, shadow
  or layout), and cards no longer use a backdrop blur, so reveals run at a steady 60 fps.
- Light/dark and theme changes now grow as a circle from the button that was pressed.
- Fixed: the `?theme=` dev preview was overwritten by the one-time default-theme migration.

- **Review fixes (roadmap phases 1–4):**
  - Elevated process guard (ETW) checks new processes against the full process table again, so the Win+R ClickFix and malicious-parent rules fire and whole trees are stopped.
  - The PowerShell hook no longer defines wrapper functions (they broke `node -e`, `npm -v` and dropped `--` in every folder); it rewrites the typed line instead. Profiles in UTF-16 or other encodings are read correctly, backed up with a timestamp, and never overwritten when unreadable.
  - Uninstall keeps the data folder when a vault restore fails, and removes ransomware canaries; the NSIS hook skips updates (`$UpdateMode`).
  - Persistence Disable/Delete only act on entries that exist right now, never on Windows-folder programs, Microsoft tasks or ClickGuard itself.
  - Canary alerts ignore ClickGuard planting its own files and temp files, and count different files, not events. Canaries and the profile hook follow OneDrive-redirected folders.
  - Toast notifications use PowerShell's registered app id and `-EncodedCommand`; the toast action listener has a timeout and size cap.
  - CI pins pnpm 10.22.0; `test-results/` is git-ignored.

- **Browser extension & cookie-theft watch (#8):** `browsers.rs` audits Chrome, Edge, Brave, Vivaldi, and Firefox extensions (read-only) for `cookies`/`debugger` + broad host permissions and sideloading, `procscan.rs` flags `--remote-debugging-port`/`--load-extension`, and **Protection** adds a Browser Extensions Watch panel with one-click browser settings launch.
- **First-run setup wizard (#19):** 5-step guided modal (`OnboardingWizard.tsx`, tracked via `onboarded` in `app-settings.json`, reopenable in Settings) walking users through Win+R hardening/autostart, `install-cli`, secret scan roots, decoys/canaries, and optional admin elevation.
- **Accessibility pass (#23):** arrow-key navigation on tables and the Incident queue, `sr-only` summaries on Dashboard telemetry charts and Incident attack paths, high-contrast Exon light primary buttons (`#15803d`), global `:focus-visible` rings, and `prefers-reduced-motion` support.
- **Frontend unit & Playwright E2E tests (#24):** `vitest` suite (`format.test.ts`, `theme.test.ts`, `store.test.ts`) and Playwright E2E smoke suite (`tests/e2e/smoke.spec.ts`) wired into `package.json` and `.github/workflows/ci.yml`.
- **Shell & editor integration (#14):** `secrets/shell.rs` installs a reversible, backed-up PowerShell `$PROFILE` hook (`clickguard secrets shell install|remove|status|snippet`) that rewrites typed `npm`/`pnpm`/`yarn`/`node`/`python`/`docker` lines to `clickguard run -- …` inside folders with `.clickguard.json`, plus VS Code `tasks.json` snippets in Settings.
- **Vault profiles v2 & multi-file import (#15):** `VaultPayload` upgraded to v2 named profiles with seamless v1 migration, `--profile` support on `run`/`get`/`set`/`rm`/`list`/`restore` and multi-file `secrets import`, plus profile tabs & switcher in the Secrets project drawer.
- **Git-history secret scan (#16):** bounded `git log -p -n 500 --since=2.years` scan (`clickguard secrets scan --history` and Secrets UI panel) detecting previously committed secrets without storing plaintext values and feeding leaked keys into incident rotation checklists.
- **Key rotation helpers (#17):** static provider console links (`GitHub`, `Stripe`, `AWS`, `OpenAI`, `Anthropic`, `Google Cloud`, `Slack`, `GitLab`, `npm`, `SendGrid`, `Twilio`) with one-click **Rotate at &lt;provider&gt;** and **Update value** jump in Incidents and Secrets.
- **ETW process-start monitoring (#7):** `procwatch.rs` subscribes to `Microsoft-Windows-Kernel-Process` (`EventID 1`) via `ferrisetw` when running elevated, sharing `(pid, start_time)` deduplication with the 300 ms poller fallback and surfacing `Kernel ETW` / `300ms Poll` status in Protection.
- **Local program reputation (#9):** `reputation.rs` stores SHA-256 hashes (capped at 20,000 entries, evicted by oldest `last_seen`, 2 MB/s read budget) and surfaces `first_seen` labels in Processes, Network, and Incidents plus fresh unsigned scoring (`+15`).
- **Ransomware canaries & burst detection (#10):** `canary.rs` plants hidden+system `Budget 2025.xlsx` and `Passport scan.pdf` decoys in Documents, Desktop, and Pictures and watches folders with `ReadDirectoryChangesW` for canary edits, high-entropy writes (`> 7.5`), and bursts (more than 20 different files in 10 s, temp files ignored), mapped to MITRE `T1486`.
- **Persistence page (#11):** `persistence.rs` captures daily snapshots in `persistence/<YYYY-MM-DD>.json`, diffs `Added` ("New"), `Changed`, `Removed`, and `Unchanged` entries with Authenticode signer and `first_seen`, and powers the new **Persistence** page with backed-up Disable/Delete actions.
- **Actionable notifications (#12):** Windows toast notifications support `Open` (and `Contain` when an incident id is known) buttons over the HKCU `clickguard:` URI scheme forwarded to the single-instance desktop app, always opening a confirmation prompt before containment.
- **Event-log rotation (#5):** automatic rotation of `events.jsonl` at 20 MB or 30 days into `logs/events-YYYYMMDD-HHMMSS.jsonl` with configurable retention (default 90 days) in Settings.
- **Continuous integration (#6):** GitHub Actions workflow `.github/workflows/ci.yml` running `pnpm check`, `pnpm web:build`, `cargo clippy -p clickguard -- -D warnings`, `cargo test -p clickguard`, and `cargo build -p clickguard-app` on `windows-latest`.
- **Complete uninstall clean-up (#3):** `clickguard uninstall`, NSIS pre-uninstall hook (`--uninstall-cleanup`), and Settings "Remove ClickGuard's changes" action.
- **Vault backup and recovery (#4):** per-vault generated offline recovery phrases (`wrapped_recovery`), `clickguard secrets export` / `import-backup`, warning banner for unprotected vaults, and UI setup/backup/restore flows.
- **Honest Dashboard scores and Run Sense (#20):** signal-weighted process trust scores (`procscan::SCORE_WEIGHTS`), vault risk scores, and a live `sense_run` Tauri command driving the **Run Sense** button.
- **Incident report export (#21):** `clickguard incidents --export <id> --format md|json` and UI **Export** / **JSON** buttons producing profile/username/machine-redacted reports.
- **Exon theme is the default.** Users who had picked another theme are moved to it once.
- Every page restyled to match the Dashboard: section headers, stat tiles, flat buttons, module icons.
- **Incidents page redesigned:** queue with today's alert summary on the left; incident header with
  lifecycle and stats, attack path map, automated triage and affected-items table on the right.
  The decorative 3D orb and rings were removed.
- Dashboard telemetry uses real history (no invented baseline) and shows suspicious flows.
- New **Settings** page (vault, startup, privilege, data folder, appearance).
- Fixed: durations over a day read `1d 1h`; "1 nodes" plural; attack-path labels clipped at the edge.
- Documentation: user guide, architecture, security model, development guide, roadmap, changelog.

## 2026-12-16

- `c0648b0` **Secret Vault:** plaintext secret discovery, encrypted per-project vaults
  (XChaCha20-Poly1305 + DPAPI, Strict passphrase, Windows Hello), `clickguard run`, approval broker,
  decoy files and secret-read watch, rotation checklist, pre-commit hook, `clickguard install-cli`.
- `3c07fb1` **Incidents**, running-process scanner (`clickguard ps`), structured event metadata,
  React 19 + Vite + Tailwind UI with a theme system and collapsible sidebar.

## 2026-12-15

- `91eea57` Clean-up report shown before the Defender scan starts.
- `479ec84` Desktop UI redesign and review fixes.
- `d0207af` Fewer false positives in tamper watch and the network monitor.
- `6f866a5` App UI embedded in dev builds so the elevated relaunch works.
- `bdbe35d` Retired URLhaus feed replaced with Feodo, IPsum and HaGeZi threat intel.
- `7b3d0ac` Network monitor, credential tripwire, tamper watch and clipper detection.
- `04565ea` ClickGuard CLI and desktop app: clipboard and process guards, scan, clean, Defender, hardening.
- `b8d4518` Initial commit.
