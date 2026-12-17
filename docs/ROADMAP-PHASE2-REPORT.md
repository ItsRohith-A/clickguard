# ClickGuard Roadmap — Phase 2 Completion Report

**Scope covered:** `#7` ETW process-start monitoring, `#9` Local program reputation, `#10` Ransomware canaries, `#11` Persistence page, `#12` Actionable notifications.

## Summary of Changes

1. **ETW process-start monitoring (`#7`)**
   - Updated `src/procwatch.rs` to subscribe to `Microsoft-Windows-Kernel-Process` (`{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}`, `EventID 1`) via `ferrisetw` when running elevated, sharing `(pid, start_time)` deduplication (`SEEN_START`) with the 300 ms poller fallback and exposing `PROC_ETW_ACTIVE` in `get_status`.
   - `pages/Protection.tsx` shows `Kernel ETW` / `300ms Poll` directly on the Process guard row.

2. **Local program reputation (`#9`)**
   - Added `src/reputation.rs` storing local SHA-256 binary history in `reputation.json`, bounded to 20,000 entries with oldest `last_seen` eviction and a 2 MB/s `HashBudget` read limiter.
   - Wired `first_seen` labels and fresh-binary scoring (`+15` in `procscan::SCORE_WEIGHTS`) into `src/procscan.rs`, `src/procwatch.rs`, `src/net.rs`, `src/persistence.rs`, and `src/incidents.rs` (`Assets` process note), and surfaced `first_seen_label` in `Processes.tsx` and `Network.tsx`.

3. **Ransomware canaries & burst detection (`#10`)**
   - Added `src/canary.rs` planting hidden + system decoy files (`Budget 2025.xlsx`, `Passport scan.pdf`) in Documents, Desktop, and Pictures without overwriting user files, plus `ReadDirectoryChangesW` folder watching for canary modifications, high-entropy writes (`> 7.5` bits/byte), and burst writes/renames (`> 20` ops in `10s`).
   - Added `guard.canary` toggle in `src/guard.rs`, `canary_status` / `canary_set` Tauri commands, Protection page layer toggle, and MITRE `T1486` incident correlation in `src/incidents.rs`.

4. **Persistence page (`#11`)**
   - Added `src/persistence.rs` saving daily snapshots to `persistence/<YYYY-MM-DD>.json`, diffing `Added`, `Changed`, `Removed`, and `Unchanged` entries enriched with Authenticode signer and `first_seen`, and providing backed-up Disable/Delete actions via `clean::execute`.
   - Added `persistence_list`, `persistence_disable`, and `persistence_delete` Tauri commands and the new `app/ui/src/pages/Persistence.tsx` page under **Protection** in the sidebar.

5. **Actionable notifications (`#12`)**
   - Added `store::notify_with_action` and HKCU `clickguard:` protocol handler registration (`harden::register_protocol_handler` / `remove_protocol_handler` on uninstall).
   - Added single-instance `--action` forwarding over `127.0.0.1:47914` and `take_pending_action` / `action-request` listener in `app/src-tauri/src/main.rs` and `App.tsx`. `contain:<id>` opens a confirmation dialog before calling `incidentContain`.

## Verification Results

- `cargo test -p clickguard`: 63 passed, 0 failed, 1 ignored (`net::tests::debug_live_sockets`), including 3 canary unit tests, 3 reputation unit tests, and 1 persistence snapshot diff test.
- `cargo clippy -p clickguard -- -D warnings`: 0 warnings.
- `pnpm check` (`tsc --noEmit -p app/ui`): passed.
- `pnpm web:build`: passed.
- `cargo build -p clickguard-app`: compiled cleanly.
- Visual verification: verified **Protection** and **Persistence** views in Exon dark and light modes.
