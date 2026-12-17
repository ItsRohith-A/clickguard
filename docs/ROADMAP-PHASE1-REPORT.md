# Roadmap Phase 1 Report — Release Basics

## Done

### 1.1 Event-log rotation (Roadmap #5)
- **Engine (`src/store.rs`, `src/guard.rs`, `src/incidents.rs`):**
  - Added size (`> 20 MB`) and first-line age (`> 30 days`) log rotation before appends under a process-wide `LOG_LOCK` mutex, moving `events.jsonl` atomically (`MoveFileExW` / `fs::rename`) into `logs/events-YYYYMMDD-HHMMSS.jsonl` while keeping appending on rename errors.
  - Added retention cleanup configured by `log_retention_days` (default `90`, clamped `7..=365`) in `app-settings.json`, executed after rotation, when changing retention, and once at guard startup (`guard::start`).
  - Added `store::read_events(since)` spanning `logs/events-*.jsonl` (date >= `since`) + live `events.jsonl`, updated `incidents::read_events()` to use it for its 14-day window, and updated `store::recent_events(limit)` to read live logs first then newest rotated files.
- **Tauri & UI (`app/src-tauri/src/main.rs`, `app/ui/src/pages/Settings.tsx`, `lib/types.ts`, `lib/ipc.ts`, `lib/mock.ts`):**
  - Added `log_settings_get` and `log_settings_set` commands (updating `save_settings` so guard toggles never overwrite `log_retention_days` in `app-settings.json`).
  - Added **Log retention** (`30` / `90` / `180` / `365 days`) and current live + rotated log size readout on the Settings page.
- **Tests added:** `store::tests::rotation_splits_large_log_and_read_events_spans_rotated_files`, `store::tests::retention_deletes_only_old_rotated_logs`.

### 1.2 Continuous integration (Roadmap #6)
- **Added `.github/workflows/ci.yml`:** triggers on push and pull request to `main` on `windows-latest`, running Rust stable + clippy (`dtolnay/rust-toolchain@stable`), `Swatinem/rust-cache@v2`, `pnpm/action-setup@v4` + Node 20, `pnpm install --frozen-lockfile`, `pnpm check`, `pnpm web:build`, `cargo clippy -p clickguard -- -D warnings`, `cargo test -p clickguard`, and `cargo build -p clickguard-app`.
- **Existing clippy cleanups fixed (`clippy -D warnings`):**
  - Mechanical replacements in [harden.rs](file:///d:/Project/clickguard/src/harden.rs) & [rules.rs](file:///d:/Project/clickguard/src/rules.rs) (`chunks_exact(2)` -> `as_chunks::<2>()`), [scan.rs](file:///d:/Project/clickguard/src/scan.rs) & [incidents.rs](file:///d:/Project/clickguard/src/incidents.rs) (`sort_by` -> `sort_by_key`), and [tamper.rs](file:///d:/Project/clickguard/src/tamper.rs) (`map_or` -> `is_none_or` and a `type HostsGroup` alias).
- **CI runner compatibility:** `net::tests::debug_live_sockets` is already marked `#[ignore]`; all 56 unit tests pass without admin or Windows Hello.

### 1.3 Complete uninstall clean-up (Roadmap #3)
- **Engine (`src/uninstall.rs`, `src/lib.rs`, `src/guard.rs`):**
  - Implemented `uninstall::plan(opts)` (dry-run preview; refuses when vaults exist without `--restore-env` or `--yes`) and `uninstall::run(opts)` executing in order: (1) disarm local guard threads (`guard::stop_local()`, never killing external processes), (2) `harden::revert(true, true, true)`, (3) `harden::remove_cli_command()`, (4) remove `ClickGuard block:` Windows Firewall rules (skipped when non-admin), (5) `tripwire::disable()` (skipped when non-admin), (6) `secrets::watch::set_decoys(false)`, (7) optional `.env` restore across all vaults, (8) purge `%LOCALAPPDATA%\clickguard` preserving `backup\` and `quarantine\`.
- **CLI & NSIS & UI (`src/main.rs`, `app/src-tauri/src/main.rs`, `app/src-tauri/installer-hooks.nsh`, `app/src-tauri/tauri.conf.json`, `Settings.tsx`):**
  - Added `clickguard uninstall [--keep-data] [--restore-env] [--yes]`.
  - Added `NSIS_HOOK_PREUNINSTALL` calling the bundled desktop executable with `--uninstall-cleanup` (keeping data intact per NSIS user choice; avoids bundling `clickguard.exe` via `externalBin`).
  - Added `uninstall_plan` / `uninstall_cleanup` Tauri commands and **Remove ClickGuard's changes** danger zone in Settings with a step-preview confirmation dialog.
- **Tests added:** `uninstall::tests::plan_without_vaults_succeeds`, `uninstall::tests::plan_with_vaults_requires_restore_or_yes`.

### 1.4 Vault backup and recovery (Roadmap #4)
- **Engine (`src/secrets/vault.rs`):**
  - Added `wrapped_recovery: Option<WrappedPass>` to `VaultFile` (XChaCha20-Poly1305 with AAD `clickguard-vault-recovery-v1:<project_id>` under Argon2id). ClickGuard generates an offline 20-char Base32 code (`XXXX-XXXX-XXXX-XXXX-XXXX`), shown once and zeroized.
  - Added `set_recovery`, `clear_recovery`, `unwrap_with_recovery`, `export_backup` (strips `wrapped_dpapi` and refuses vaults without recovery keys), `inspect_backup`, and `import_backup` (re-wraps under local DPAPI + Strict passphrase without overwriting existing vaults unless `replace = true`).
- **CLI & UI (`src/main.rs`, `Secrets.tsx`, `Settings.tsx`):**
  - Added `clickguard secrets recovery <project> [--clear]`, `clickguard secrets export <file> [--project <id>]`, and `clickguard secrets import-backup <file> [--replace]`.
  - Added warning banners in **Secrets Vault** and **Settings** when vaults lack a recovery key, a **Recovery key** setup/replace/remove flow inside `ProjectDrawer` (with 30 s auto-clearing Copy and "I saved it"), and **Back up vaults** / **Restore from backup** cards in **Settings**.
- **Tests added:** `secrets::vault::tests::recovery_key_unwrap_and_export_import_round_trip`.

### 1.5 Honest Dashboard scores and real "Run Sense" (Roadmap #20)
- **Engine & Tauri (`src/procscan.rs`, `src/secrets/vault.rs`, `src/incidents.rs`, `app/src-tauri/src/main.rs`):**
  - Added documented `procscan::SCORE_WEIGHTS` (`rule_critical: 50`, `rule_high: 35`, `rule_medium: 15`, `masquerading: 40`, `lookalike: 30`, `unsigned_user_folder: 20`, `deleted_binary: 25`, `user_script_host: 15`, `office_spawned_shell: 25`, `net_high_or_crit: 30`) and `ProcEntry.score`.
  - Added `vault::project_score(mode, has_recovery, secret_read_incident_open)` populated dynamically in `secrets_projects`.
  - Added `sense_run` Tauri command performing a blocking process scan, configured-roots secret scan, and incident correlation, returning `{ new_findings, new_incidents, duration_ms, procs, secrets, incidents }`.
- **UI (`app/ui/src/pages/Overview.tsx`, `app/ui/src/lib/store.ts`, `app/ui/src/components/Shell.tsx`):**
  - Replaced hard-coded Dashboard workload scores with `p.score`, vault `score`, and secret file ACL/git risk computation.
  - Wired **Run Sense** to `store.runSense()` with busy spinner, result toast (`Sense: N finding(s), M new incident(s) · X.X s`), and automatic navigation to **Alerts & Incidents** only when new open incidents appear.
- **Tests added:** `procscan::tests::process_score_table`.

### 1.6 Incident report export (Roadmap #21)
- **Engine (`src/incidents.rs`), CLI (`src/main.rs`), Tauri & UI (`Incidents.tsx`):**
  - Added `incidents::format_incident_report` & `export_report(id, format)` generating sanitized Markdown (title, severity, status, timestamps, summary, MITRE IDs, attack path edges, affected assets table, timeline, actions taken, recommendation, key-names-only rotation checklist) or JSON, replacing user profile paths with `%USERPROFILE%` and scrubbing username/machine name.
  - Added `clickguard incidents --export <id> --format md|json`, Tauri `incident_export` (writing to `%USERPROFILE%\Documents\ClickGuard reports\`), and **Export** / **JSON** buttons in `Incidents.tsx` header with **Show in folder**.
- **Tests added:** `incidents::tests::markdown_export_has_title_mitre_and_no_profile_or_secret`.

### Docs updated
- [USER-GUIDE.md](file:///d:/Project/clickguard/docs/USER-GUIDE.md), [ARCHITECTURE.md](file:///d:/Project/clickguard/docs/ARCHITECTURE.md), [CHANGELOG.md](file:///d:/Project/clickguard/CHANGELOG.md), and [ROADMAP.md](file:///d:/Project/clickguard/docs/ROADMAP.md).

---

## Deviations

1. **Pre-uninstall hook target binary (#3):** Used `"$INSTDIR\ClickGuard.exe" --uninstall-cleanup` (with `clickguard-app.exe` fallback) rather than adding `clickguard.exe` as a Tauri `externalBin` sidecar, avoiding bundle size increase.
2. **Recovery key format (#4):** Used an OS-CSPRNG 20-character unambiguous Base32 phrase (`XXXX-XXXX-XXXX-XXXX-XXXX`, ~98 bits entropy) instead of embedding an EFF wordlist.
3. **Backup & report save destination (#4, #21):** Saves directly to default `%USERPROFILE%\Documents\...` paths (with optional custom destination path input on Settings backup/restore) because `tauri-plugin-dialog` is not installed in `app/src-tauri/Cargo.toml`.

## Not done / blocked

- None within Phase 1 scope. (Phases 2–4 intentionally not started pending owner review.)

## Checks

- `cargo test -p clickguard`: **56 passed, 0 failed, 1 ignored** (`net::tests::debug_live_sockets`).
- `cargo clippy -p clickguard -- -D warnings`: **0 warnings, exit 0**.
- `pnpm check` (`tsc --noEmit -p app/ui`): **exit 0**.
- `cargo build -p clickguard-app`: **exit 0**.
- Visually inspected Exon dark & light renders (`overview`, `incidents`, `secrets`, `settings`) via headless Edge against `pnpm web:dev`.

## Manual test steps

1. **Event-log rotation (#5):** Go to **Settings → Endpoint & Logs → Log retention**, switch between `30 days` and `90 days`, and confirm retention + current log size persist across restart in `%LOCALAPPDATA%\clickguard\app-settings.json`.
2. **Uninstall clean-up (#3):**
   - Non-admin CLI preview: `cargo run --bin clickguard -- uninstall` (verify step plan prints, press Ctrl+C/N unless ready to strip settings).
   - App UI: **Settings → Danger zone → Remove ClickGuard's changes** -> confirm the step preview modal opens showing Win+R/PATH/firewall/tripwire/decoy cleanup (`Firewall` and `Tripwire` show `[skip]` when non-admin; run elevated to verify `[ok]`).
3. **Vault recovery & backup (#4):**
   - Open **Secrets Vault**, select a project without a recovery key, click **Set up**, copy the phrase (`I saved it`), then verify the warning banner clears once all vaults have recovery keys.
   - In **Settings → Backup & Recovery**, click **Back up vaults**, inspect the generated JSON in `Documents\` to confirm no `wrapped_dpapi` or plaintext secrets appear, and test **Inspect** + **Restore vaults** on a temporary backup (passphrase required if Strict).
4. **Honest scores & Run Sense (#20):** On **Dashboard**, check **Monitored Workloads & Vaults** for distinct signal-based scores (`svchost.exe` vs `deno.exe` vs `billing-service`), then click **Run Sense** in the top bar and confirm toast timing/counts appear.
5. **Incident export (#21):** On **Alerts & Incidents**, click **Export** or **JSON**, click **Show in folder**, and verify the saved report in `Documents\ClickGuard reports\` uses `%USERPROFILE%\...` and omits username/machine name and secret values.

## Risks

- **Uninstall (#3):** If `--restore-env` is run while a Strict-mode vault is locked in the CLI without being unlocked first, that project's restore step logs `[fail]` so the encrypted `.cgv` file isn't lost unless data deletion is also requested. On Tauri `uninstall_cleanup` and NSIS pre-uninstall, `keep_data` stays `true` by default to prevent accidental vault loss.
- **Vault compatibility (#4):** `wrapped_recovery` uses `#[serde(default)]`, so existing v1 `.cgv` vaults open unchanged; `wrapped_dpapi` uses `skip_serializing_if = "String::is_empty"` and rejects empty strings during `unwrap_data_key` so stripped export bundles can never be misused as active vault headers without running `import_backup`.
- **`app-settings.json` (#5):** Updated `save_settings` in `app/src-tauri/src/main.rs` to merge keys rather than overwrite the file, preventing guard toggle saves from erasing `log_retention_days`.
