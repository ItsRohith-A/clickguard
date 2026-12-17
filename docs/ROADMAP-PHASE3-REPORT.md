# ClickGuard Roadmap — Phase 3 Completion Report

**Scope covered:** `#14` Shell and editor integration, `#15` Multiple env files and profiles per project, `#16` Git-history secret scan, `#17` Key rotation helpers.

## Summary of Changes

1. **Shell and editor integration (`#14`)**
   - Added `src/secrets/shell.rs` inserting and removing an idempotent `# >>> clickguard-shell-hook >>>` block into PowerShell `$PROFILE` files with `.bak` backups prior to edit, wrapping `npm`, `pnpm`, `node`, `python`, and `docker` through `clickguard run --` when `.clickguard.json` exists unless `CLICKGUARD_NO_HOOK=1`.
   - Added `vscode_tasks_snippet()` and `clickguard secrets shell install|remove|status|snippet`, Tauri commands (`secrets_shell_status`, `secrets_shell_set`, `secrets_vscode_snippet`), uninstall cleanup in `src/uninstall.rs`, and a **Shell & editor integration** card on `Settings.tsx`.

2. **Multiple env files and profiles (`#15`)**
   - Upgraded `VaultPayload` in `src/secrets/vault.rs` to v2 named profiles (`v: 2`, `profiles: BTreeMap<String, VaultProfile>`) with seamless in-memory migration when decrypting v1 payloads, plus profile-scoped `keys`, `reveal`, `copy`, `set`, and `delete` operations.
   - Added `--profile` to `clickguard run`, `secrets list/get/set/rm/restore/import`, multi-file `secrets import`, profile selection in `broker.rs`, profile inference from `.env.<name>`, and profile switcher tabs inside the `ProjectDrawer` and `ImportModal` on `Secrets.tsx`.

3. **Git-history secret scan (`#16`)**
   - Added `GitHistoryFinding`, `parse_git_log_patch`, and bounded `scan_git_history` (`git log -p --no-color -n 500 --since=2.years`, 30 s budget) in `src/secrets/discover.rs`, caching masked findings without plaintext values.
   - Added `clickguard secrets scan --history`, Tauri commands (`secrets_git_history_cached`, `secrets_git_history_scan`), a **Git commit history scan** section in `Secrets.tsx`, and `"git history"` entries merged into `incidents.rs` rotation checklists.

4. **Key rotation helpers (`#17`)**
   - Added `RotationTarget` and `rotation_target()` in `src/secrets/patterns.rs` mapping key families/prefixes (`GitHub`, `GitLab`, `Stripe`, `OpenAI`, `Anthropic`, `AWS IAM`, `Google Cloud`, `Slack`, `npm`, `SendGrid`, `Twilio`) to official provider console URLs.
   - Enriched `RotationItem` in `src/incidents.rs` and added **Rotate at &lt;provider&gt;** (calling `open_external_url` restricted to `https://` URLs) and **Update value** (jumping directly into `Secrets.tsx` project key editor) in `Incidents.tsx`.

## Verification Results

- `cargo test -p clickguard`: 67 passed, 0 failed, 1 ignored (`net::tests::debug_live_sockets`), including new tests for v1→v2 migration & profile isolation (`vault_v1_migrates_to_v2_and_isolates_profiles`), shell hook idempotency & VS Code snippet (`strip_and_insert_hook_is_idempotent`, `vscode_snippet_contains_clickguard_run`), and git log patch scanning (`parse_git_log_patch_extracts_masked_leaked_key`).
- `cargo clippy -p clickguard -- -D warnings`: 0 warnings.
- `pnpm check` (`tsc --noEmit -p app/ui`): passed.
- `pnpm web:build`: passed.
- `cargo build -p clickguard-app --target-dir target\app-verify`: compiled cleanly (exit code 0).
- Visual verification: inspected **Incidents**, **Secrets**, and **Settings** in Exon dark and light modes.
