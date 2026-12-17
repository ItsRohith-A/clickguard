# Task: implement the roadmap (`docs/ROADMAP.md`), one phase at a time

You are working on **ClickGuard**, a Windows protection app: a Rust library + CLI (`src/`) and a
Tauri 2 desktop app with a React 19 / Vite / Tailwind v4 UI (`app/`). Read these first:

1. `docs/HANDOFF.md`: project memory and owner rules
2. `docs/ARCHITECTURE.md`: modules, threads, storage
3. `docs/DEVELOPMENT.md`: commands, conventions, "Adding a feature, end to end"
4. `docs/ROADMAP.md`: the 24 features; this prompt turns them into work

**Work in phases. Finish one phase, run the checks, write the phase report (section 6), then
STOP and wait for review.** Do not start the next phase until the owner says so.

| Phase | Roadmap items | Theme |
|---|---|---|
| **1** | 5, 6, 3, 4, 20, 21 | Release basics that need no outside account |
| **2** | 7, 9, 11, 12, 10 | Stronger protection |
| **3** | 14, 15, 16, 17 | Secret Vault |
| **4** | 19, 23, 24, 8 | App experience and tests |
| **Not in scope** | 1, 2, 13, 18, 22 | Need owner decisions (certificate, service design, browser store, update keys). Do not start them. |

---

## 0. Rules (apply to every phase)

- **Do not commit or push.** The owner commits after review.
- **Never revert or reformat** code you were not asked to change. Keep diffs focused.
- **No network** except the existing threat-intel downloads. No telemetry, no new outside services.
- **Never log, print, return or store secret values** outside the encrypted vault. Use
  `Zeroizing` / `SensitiveText`. Events carry key names only.
- **Test strings:** never put a real malicious URL together with a download-and-run command
  (`irm`/`iwr` piped into `iex`, `powershell -w h`, "I am not a robot") in code, tests, files or
  terminal commands. Defender quarantines them. Use `evil-captcha.example` / `test.invalid`, and
  build fake tokens at runtime.
- **Every console child process uses `util::quiet()`** (no visible windows).
- **Log through `store::log_event_meta`** with a filled `EventMeta`.
- **Anything that kills, blocks, deletes or quarantines** must re-check the target (PID still runs
  the same file; path inside the expected folder), back up first where possible, and never touch
  Windows, Program Files or ClickGuard's own files.
- **UI:**
  - theme tokens only, never raw hex colours
  - severity always shown as a word, not by colour alone
  - untrusted text rendered as React text, never as HTML
  - use the kit in `components/ui.tsx` (`Panel`, `StatTile`, `Segmented`, `IconChip`, `Button`, `SevBadge`)
  - flat style: no 3D orbs, glows or gradients on buttons
- **Every new Tauri command** needs:
  - a wrapper in `lib/ipc.ts` with types in `lib/types.ts`
  - a realistic mock in `lib/mock.ts`, so `pnpm web:dev` still works
- **Tests:** add Rust unit tests for every engine function. Tests use the temp data dir
  (`cfg(test)` in `store::data_dir`) and `discover::TEST_STATE_LOCK` when they touch state.
- **Docs:** for each feature you finish, update `docs/USER-GUIDE.md`, `docs/ARCHITECTURE.md` (if
  modules change), the `Unreleased` section of `CHANGELOG.md`, and mark it in `docs/ROADMAP.md`
  (add `**Status: done (phase N)**` under its heading).

## 1. Checks (run at the end of every phase; all must pass)

```powershell
cargo test -p clickguard
cargo clippy -p clickguard -- -D warnings
pnpm check
cargo build -p clickguard-app      # quit any running ClickGuard tray app first
```

Also open `pnpm web:dev` and check every page you touched in the Exon theme, dark and light,
using `?page=<id>&theme=exon&mode=dark|light`.

---

## 2. Phase 1: release basics

### 1.1 Event-log rotation (roadmap #5)

**Where:** `src/store.rs` (`log_event_meta`, `recent_events`), `src/incidents.rs` (~line 261
reads `events.jsonl`), `src/main.rs`, Settings page.

- Before appending in `log_event_meta`, rotate when `events.jsonl` is over **20 MB** or its first
  line is older than **30 days**:
  - Rename it to `logs/events-YYYYMMDD-HHMMSS.jsonl`, then start a new file.
  - Use a process-wide `Mutex` so two threads never rotate at once.
  - Use `MoveFileExW` / `fs::rename`; on failure keep appending (never lose an event).
  - Plain text is fine; gzip is optional (`flate2`) if you keep reading simple.
- Retention: delete rotated files older than `log_retention_days` (default **90**, setting in
  `app-settings.json`, range 7–365). Run the clean-up after rotation and once at guard start.
- New `store::read_events(since: DateTime<Local>) -> Vec<Value>`, which reads rotated files whose
  name date ≥ `since` plus the live file. `incidents.rs` uses it for its 14-day window, so a
  rotation never drops open incidents. `recent_events(limit)` keeps reading the live file first
  and continues into the newest rotated files until `limit` is reached.
- Tauri: `log_settings_get`, `log_settings_set({ retentionDays })`. Settings page: a "Log
  retention" row (Segmented: 30 / 90 / 180 / 365 days) and the current log size.
- **Tests:** rotation at the size limit (use a small limit through a `cfg(test)` const); events
  across a rotation are all returned by `read_events`; retention deletes only old
  `logs/events-*.jsonl` files and nothing else.

### 1.2 Continuous integration (roadmap #6)

**Where:** new `.github/workflows/ci.yml`.

- Trigger on push and pull request to `main`. Runner `windows-latest`.
- Steps:
  1. checkout
  2. Rust stable with clippy (`dtolnay/rust-toolchain@stable`)
  3. `Swatinem/rust-cache@v2`
  4. pnpm (`pnpm/action-setup@v4`) and Node 20 with pnpm cache
  5. `pnpm install --frozen-lockfile`, `pnpm check`, `pnpm web:build` (builds `app/dist`; `pnpm build` is the full Tauri installer build, too slow for CI)
  6. `cargo clippy -p clickguard -- -D warnings`
  7. `cargo test -p clickguard`
  8. `cargo build -p clickguard-app`
- Tests that need admin, live sockets or Windows Hello must already be `#[ignore]`; check and
  mark any that fail on a clean runner (explain each in the report).
- No secrets, no deploy, no signing in this workflow.
- If `clippy -D warnings` fails on existing code, fix warnings that are mechanical (unused imports,
  needless borrows). For anything else, add a targeted `#[allow(...)]` with a comment and list it in the report.

### 1.3 Complete uninstall clean-up (roadmap #3)

**Where:** new `clickguard uninstall` in `src/main.rs`; helpers in `src/harden.rs`,
`src/firewall.rs`, `src/tripwire.rs`, `src/secrets/watch.rs`, `src/secrets/import.rs`;
`app/src-tauri/tauri.conf.json`; new `app/src-tauri/installer-hooks.nsh`.

- `clickguard uninstall [--keep-data] [--restore-env] [--yes]` does, in order, and prints one line
  per step (OK / skipped / failed + reason):
  1. Stop the guard if this process holds it (do not kill other processes by name).
  2. `harden::revert(true, true, true)` (Win+R, PowerShell logging, autostart).
  3. `harden::remove_cli_command()` (PATH entry and WindowsApps link).
  4. Remove every firewall rule from `firewall::list()` (only rules whose name starts with
     `ClickGuard block:`).
  5. `tripwire::disable()` (admin; skipped with a clear note when not elevated).
  6. `secrets::watch::set_decoys(false)` (deletes only files that are ClickGuard decoys).
  7. With `--restore-env`: `import::restore_project` for every vault project. Without it, if
     vaults exist, refuse to continue unless `--yes`, and warn that the encrypted values will be
     unreadable once the data folder is deleted.
  8. Unless `--keep-data`, delete `%LOCALAPPDATA%\clickguard\` **except** `backup\` and
     `quarantine\` (the user may still need them; say where they are).
- Without `--yes`, list the steps first and ask for `YES` (same pattern as `clean`).
- NSIS: add an uninstall hook (`bundle.windows.nsis.installerHooks`, macro
  `NSIS_HOOK_PREUNINSTALL`) that runs `"$INSTDIR\clickguard.exe" uninstall --yes --keep-data`
  only if you add the CLI to the bundle (`bundle.externalBin`; it is **not** bundled today), or
  the app binary with a hidden `--uninstall-cleanup` flag that calls the same library function
  (preferred: no bundle change). Explain the choice in the report. Data deletion stays
  user-driven (the NSIS "delete app data" checkbox), so do not pass `--restore-env` silently.
- Tauri: a "Remove ClickGuard's changes" button in Settings (danger zone) that calls a
  `uninstall_cleanup({ restoreEnv, keepData: true })` command after a confirm dialog that lists
  the steps.
- **Tests:** dry-run planning (a `plan()` that returns the steps without doing them) for: no
  vaults, vaults without `--restore-env` (refused), and with it.

### 1.4 Vault backup and recovery (roadmap #4)

**Where:** `src/secrets/vault.rs` (`VaultFile` ~line 48, `unwrap_data_key` ~line 414),
`src/main.rs` (`secrets` subcommands), `app/src-tauri/src/main.rs`, `pages/Secrets.tsx`, Settings.

Background: the data key is DPAPI-wrapped. In Strict mode the DPAPI blob holds
`data_key XOR pass_key`. A new PC or Windows profile cannot open either form.

- **Recovery key per vault:**
  - Add `#[serde(default)] pub wrapped_recovery: Option<WrappedPass>` to `VaultFile`: the real
    32-byte data key, AEAD-encrypted (XChaCha20-Poly1305, AAD `clickguard-vault-recovery-v1:<id>`)
    under `Argon2id(recovery_phrase, salt)` with the same parameters as Strict.
  - `vault::set_recovery(project, phrase, passphrase_if_strict)` unwraps the data key normally,
    then writes `wrapped_recovery`. `vault::clear_recovery(project)` removes it.
  - `vault::unwrap_with_recovery(vf, phrase)` returns the data key without DPAPI.
  - **Recovery phrase:** generated by ClickGuard, never chosen by the user. 8 words from a fixed
    embedded wordlist (EFF short list, 1296 words, about 82 bits) or 20 base32 characters in
    groups of 4. Shown once, never stored.
- **Export / import:**
  - `clickguard secrets export <file> [--project <id>]` writes a JSON bundle: the `.cgv` files'
    contents with `wrapped_dpapi` **removed** and only projects that have `wrapped_recovery`.
    Refuse projects without a recovery key and say which.
  - `clickguard secrets import-backup <file>` asks for each project's recovery phrase (hidden
    prompt), unwraps, re-wraps with this PC's DPAPI (and the passphrase for Strict), and writes
    the vault. Existing projects with the same id are never overwritten without `--replace`.
- **UI:**
  - In the project drawer, a "Recovery key" row: Set up / Replace / Remove. Setup shows the
    phrase once with Copy (30 s clear, like Reveal) and a "I saved it" confirmation.
  - Settings: "Back up vaults" (export to a file chosen with the Tauri dialog plugin, or the
    Documents folder if the plugin isn't present) and "Restore from backup".
  - A warning banner on the Secrets page when vaults exist without a recovery key.
- Never log the phrase. Zeroize it after use.
- **Tests:** set recovery, then unwrap with the phrase (Standard and Strict); wrong phrase fails;
  export contains no `wrapped_dpapi` and no plaintext; export → import round trip restores
  identical key/value pairs; import refuses to overwrite without `--replace`.

### 1.5 Honest Dashboard scores and a real "Run Sense" (roadmap #20)

**Where:** `app/ui/src/pages/Overview.tsx` (~line 107, workload rows with fixed scores 22/42/64/94
and vault 94/90), `app/ui/src/components/Shell.tsx` (~line 425, Run Sense only refreshes
incidents), `src/procscan.rs`, new Tauri command.

- Engine: add `score: u8` (0–100, 100 = safe) to each process in `procscan`, computed from real
  signals: rule hits (−50 Critical, −35 High), masquerading (−40), unsigned in a user folder (−20),
  deleted file (−25), script host on a user script (−15), High+ network verdict (−30), valid
  signature from a known vendor (+0, floor 0, cap 100). Put the weights in one `const` table with
  a doc comment.
- Vault rows: score from real state: Strict 100 / Standard 85; −15 if no recovery key; −20 if a
  secret-read incident for that project is open.
- Overview uses those scores; remove the hard-coded numbers.
- **Run Sense** (`sense_run` Tauri command, run in `blocking()`):
  1. process scan
  2. secret scan of configured roots
  3. incident re-correlation
  4. return a summary `{ new_findings, new_incidents, duration_ms }`
  
  The button shows a spinner while running, then a toast ("Sense: 2 new findings, 0 new
  incidents · 6.1 s") and opens Incidents only if a new incident appeared. Disable it while running.
- **Tests:** score table (masquerading + network High gives ≤ 30; signed clean gives 100).

### 1.6 Incident report export (roadmap #21)

**Where:** `src/incidents.rs`, `src/main.rs` (`incidents --export <id> --format md|json`),
Tauri `incident_export({ id, format })`, `pages/Incidents.tsx` header (an "Export" button next to
Mark resolved).

- Markdown report: title, severity, status, opened/contained/resolved times, summary, MITRE IDs,
  attack path as a list (`A --launched--> B`), affected assets table, timeline, actions taken,
  recommendation, rotation checklist (key names only).
- JSON: the incident struct as served to the UI.
- No secret values, no user name, no machine name. Paths under the user profile are shown as
  `%USERPROFILE%\…`.
- UI: save through the Tauri dialog plugin if present, else to `Documents\ClickGuard reports\`
  and show the path with "Show in folder" (`reveal_path`).
- **Tests:** markdown contains the title and MITRE IDs, and no profile path or secret marker.

---

## 3. Phase 2: stronger protection (start only when told)

Specs are in `docs/ROADMAP.md`. Extra requirements:

- **#7 ETW process start:**
  - Subscribe to `Microsoft-Windows-Kernel-Process` (keyword `WINEVENT_KEYWORD_PROCESS`, event
    id 1) with `ferrisetw` when elevated. Session name `ClickGuard-Proc`; stop a stale session
    first, as `net.rs` does for DNS.
  - Feed the same check as the poller and de-duplicate by (pid, create time).
  - Keep the 300 ms poller as the fallback when not elevated. Log which mode is active.
- **#9 Reputation:**
  - `reputation.json` (or SQLite through `rusqlite` if you justify it) keyed by SHA-256 of the
    file, with path, signer, first_seen, last_seen and launch_count. Cap it at 20,000 entries,
    dropping the oldest last_seen first.
  - Hash lazily: only programs that reach a verdict step, with a 2 MB/s budget.
  - Expose `first_seen` to procscan, net and incidents ("first seen 3 minutes ago").
- **#11 Persistence page:**
  - Reuse the collectors in `scan.rs`. Each snapshot goes to `persistence/<date>.json`.
  - The diff marks entries added, removed or changed.
  - Page `pages/Persistence.tsx` with a table, a signer column, a "New" badge and
    Disable/Delete actions. Back up with the same mechanism as `clean`.
  - Add the page to the sidebar under Protection.
- **#12 Actionable toasts:**
  - Use `notify-rust` actions or a Windows App SDK toast with `launch` arguments
    (`clickguard-app.exe --action contain:<incident>`).
  - The single-instance app receives the action and asks for confirmation before acting. A
    toast click must never kill anything without that in-app confirmation.
- **#10 Ransomware canaries:**
  - Decoy documents named like real files (`Budget 2025.xlsx`, `Passport scan.pdf`) in Documents,
    Desktop and Pictures, hidden + system attributes, tracked in `secrets.json` like the `.env`
    decoys.
  - `ReadDirectoryChangesW` on those folders. Any write, rename or delete of a canary is
    Critical. More than 20 renames or rewrites by one process in 10 s is High. A Shannon entropy
    of the first 4 KB above 7.5 adds weight.
  - Contain with the usual safety rules.

## 4. Phase 3: Secret Vault (start only when told)

- **#14 Shell integration:**
  - `clickguard secrets shell install|remove|status` writes a clearly marked block
    (`# >>> clickguard >>>` … `# <<< clickguard <<<`) into the PowerShell profile. The block
    defines wrapper functions for `npm`, `pnpm`, `yarn`, `node`, `python` and `docker`. Each
    wrapper calls `clickguard run --` only when a `.clickguard.json` exists in the current folder
    or a parent, and runs the real command otherwise.
  - Back up the profile before editing; `remove` deletes only the marked block.
  - Optional: VS Code `tasks.json` snippet generator.
- **#15 Profiles:**
  - Vault payload v2: `{ profiles: { default: {...}, production: {...} } }`. Read v1 as
    `default` and write v2 on save. Use `"v": 2` in `VaultFile`.
  - `--profile` on `run`, `get`, `set`, `rm` and `import`.
  - Import `.env.local`, `.env.production`, etc. into matching profiles in one go.
  - Profile tabs in the project drawer.
- **#16 Git history scan:**
  - `git log -p --no-color -n 500 --since=<2 years>` per repository, run through `util::quiet`
    with a 30 s budget per repository. Match the same patterns, mask values in the output, and
    report commit + file + key name.
  - Add the keys to the incident rotation checklist with source "git history".
- **#17 Rotation helpers:**
  - A table of key families (prefix or name regex) with provider name and console URL, as a
    static list in `patterns.rs`.
  - Show "Rotate at <provider>" links in the rotation checklist and the project drawer.
  - After rotation, an "Update value" action that opens the edit dialog.

## 5. Phase 4: experience and tests (start only when told)

- **#19 First-run wizard:**
  - Shown when `app-settings.json` has no `onboarded: true`. Five steps:
    1. Protection layers
    2. Harden
    3. Command line (`install-cli`)
    4. Secret scan roots and the vault
    5. Admin features
  - Each step says exactly what it changes and has Skip. It can be re-run from Settings.
- **#23 Accessibility:**
  - Visible focus rings on every interactive element.
  - Arrow-key navigation in tables and the incident queue.
  - `aria-label`s on icon-only buttons.
  - Text alternatives for charts and the attack path (a hidden list of edges).
  - `prefers-reduced-motion` turns off `edge-flow`, the radar sweep and pulses.
  - Contrast at least 4.5:1 in every theme; list any token you had to change.
- **#24 Tests:**
  - Vitest for `lib/format.ts`, `lib/store.ts` (guard change queue) and `lib/theme.ts`
    (default-theme migration).
  - Playwright against `pnpm web:dev`: every page in every theme (dark and light) renders with
    no console errors, plus a click-through of Contain (mock) and the vault Reveal timer.
  - Add both to CI.
- **#8 Browser extensions:**
  - Read the Chromium `Preferences` / `Secure Preferences` extension lists and Firefox
    `extensions.json` read-only.
  - Flag sideloaded extensions, extensions not from the store, `<all_urls>` + `cookies`
    permissions, and extensions installed in the last 7 days.
  - Flag browsers started with `--remote-debugging-port` or `--load-extension` (procscan rule).
  - Never modify browser files; the action is "Open the browser's extensions page".

---

## 6. Phase report (write at the end of each phase)

Write the report in `docs/ROADMAP-PHASE<N>-REPORT.md` with these sections:

- **Done:** each item with the files changed and the tests added.
- **Deviations:** anything you did differently from this prompt, and why.
- **Not done / blocked:** with the reason.
- **Checks:** output summary of the four commands in section 1 (pass counts, no long logs).
- **Manual test steps** for the owner: exact clicks or commands to verify each item, including
  which ones need admin.
- **Risks:** anything that could break existing behaviour or data, especially for #3 (uninstall)
  and #4 (vault format).

Then stop and wait for review.
