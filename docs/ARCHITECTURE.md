# Architecture

ClickGuard is one Rust library (`src/lib.rs`) used by two front ends: the `clickguard` CLI
(`src/main.rs`) and the Tauri desktop app (`app/src-tauri`), whose React UI lives in `app/ui`.

```
                 ┌──────────────────────── clickguard (library) ────────────────────────┐
 clickguard.exe ─┤ rules  clipboard  procwatch  procscan  net  tripwire  tamper  intel   │
   (CLI, clap)   │ guard  scan  clean  defender  firewall  harden  incidents  store util │
                 │ secrets/ patterns discover dotenv vault import run watch broker       │
 clickguard-app ─┤                                                                       │
 (Tauri 2) ──────┴───────────────────────────────────────────────────────────────────────┘
      │ invoke (JSON)                     │ files                        │ Win32 / PowerShell / ETW
 React UI (app/ui) ◄── zustand store   %LOCALAPPDATA%\clickguard\    Defender, firewall, event log
```

## Engine modules (`src/`)

| Module | Responsibility |
|---|---|
| `rules.rs` | Pasted-command detection. `normalize()` strips carets, quotes and backticks, then rules such as `download-and-execute`, `fake-verification-comment`, `mshta-remote`, `deno-loader-install`, `hidden-powershell-network`, `lolbin-download`, `encoded-payload` (decodes `-EncodedCommand`). `Severity` is Low < Medium < High < Critical. `Allowlist` of trusted installer domains. |
| `clipboard.rs` | Polls the clipboard sequence number every 100 ms. Blocks ClickFix text (original saved to `last_blocked.txt`) and detects crypto clippers (address swapped within 1.5 s). Ignores vault copies. |
| `procwatch.rs` | Subscribes to `Microsoft-Windows-Kernel-Process` (EventID 1) via `ferrisetw` when elevated, falling back to 300 ms polling with `(pid, start_time)` dedup. Checks shells, script hosts, user-folder programs, Win+R shells and children of malicious processes; kills the tree when auto-kill is on. |
| `reputation.rs` | Local `reputation.json` SHA-256 cache (20,000 cap, oldest `last_seen` eviction, 2 MB/s hash budget) surfacing `first_seen` in `procscan.rs`, `net.rs`, `persistence.rs` and `incidents.rs`. |
| `browsers.rs` | Read-only extension manifest analyzer for Chrome, Edge, Brave, Vivaldi and Firefox (`cookies`/`debugger` + broad host permissions, sideloaded extensions), plus `extensions-seen.json` new-extension tracking and direct browser extensions-page launcher. |
| `canary.rs` | Plants hidden+system `Budget 2025.xlsx` / `Passport scan.pdf` decoys in Documents, Desktop and Pictures and monitors folders via `ReadDirectoryChangesW` for canary edits, high-entropy (`> 7.5`) rewrites, and bursts (`> 20` ops / `10s`). |
| `persistence.rs` | Daily Run/Task/Startup snapshots (`persistence/<YYYY-MM-DD>.json`), signer & `first_seen` enrichment, `Added`/`Changed`/`Removed` diffing, and backed-up Disable/Delete actions. |
| `procscan.rs` | On-demand scan of every running process (rules, browser `--remote-debugging`/`--load-extension` cookie-theft flags, masquerading names, unsigned user-folder programs, deleted files, script hosts, Office-spawned shells, network verdicts). |
| `net.rs` | Outbound connection monitor (netstat2 every ~1.5 s), live DNS names via ETW (`ferrisetw`, admin) or the DNS cache, scoring against exfiltration channels, tunnels, ports and threat intel. Intel refresh every 6 h. |
| `intel.rs` | abuse.ch Feodo, IPsum level 3 and HaGeZi TIF lists, cached in `intel/`. |
| `firewall.rs` | Windows Firewall rules named `ClickGuard block: …` (program or IP). |
| `tripwire.rs` | Enables SACL auditing on credential stores, browser files, secret files and decoys, and reads Security event 4663. Readers are trusted by exact name + valid vendor signature + folder. Secret and decoy reads go to `secrets::watch`. |
| `tamper.rs` | Every 2 min compares proxy/PAC, hosts file, root certificates, DNS servers, Defender exclusions and services against `baseline.json`. |
| `guard.rs` | Starts and stops the real-time threads. Atomic flags (`CLIPBOARD`, `PROCESS`, `KILL`, `NETWORK`, `AUTOBLOCK`, `TRIPWIRE`, `PERSISTENCE`, `CANARY`). A localhost port lock (47913) ensures one guard per user. Starts the vault broker. |
| `scan.rs` / `clean.rs` | Infection-trace scan (Defender, processes, autoruns, tasks, startup, Deno loader, histories, 4104 logs, temp scripts, proxy, hosts, certificates, DNS, connections, secrets) and backed-up removal. |
| `defender.rs` | Defender status, signature update, quick/full/offline scan, cancel, `Remove-MpThreat`. |
| `harden.rs` | Win+R block, PowerShell script-block logging, autostart, `install-cli` (PATH + WindowsApps hard link), `clickguard:` HKCU notification protocol handler. |
| `incidents.rs` | Correlation of High/Critical events (last 14 days) into incidents; see below. |
| `store.rs` | Data folder, `app-settings.json`, size/age-rotating event log (`log_event_meta`, `read_events`, `recent_events`, retention cleanup), notifications, allowlist, clipboard quarantine. |
| `uninstall.rs` | Dry-run planning and ordered clean-up (`clickguard uninstall`, NSIS pre-uninstall `--uninstall-cleanup`, Settings danger zone). |
| `util.rs` | `quiet()` (CREATE_NO_WINDOW for every console child), cached parallel Authenticode `signatures`, folder helpers, `is_clickguard_binary`. |

### Secret Vault (`src/secrets/`)

| Module | Responsibility |
|---|---|
| `patterns.rs` | Secret patterns, Shannon entropy, placeholder filter, masking, `SensitiveText` (zeroized, `Debug` = `***`), static provider `RotationTarget` console URLs. |
| `discover.rs` | Walks configured roots (depth 8, <= 1 MiB files, 20 s budget), decodes UTF-8/UTF-16, batches `git ls-files`, scans bounded git commit history (`scan_git_history`), inspects DACLs by SID, restricts/unrestricts with backups, pre-commit hook. 24 h scan cache for `scan.rs`. |
| `dotenv.rs` | Lossless `.env` parser and writer (unedited lines stay byte-identical). |
| `vault.rs` | `<id>.cgv` files: XChaCha20-Poly1305 payload (v2 named profiles with seamless v1 migration), AAD `clickguard-vault-v1:<id>`. Data key wrapped by DPAPI (Standard), DPAPI + Argon2id passphrase (Strict), Windows Hello, or an Argon2id offline recovery key (`wrapped_recovery`). Portable backup export/import without DPAPI blobs, atomic writes, idle auto-lock, lock on session lock/sleep, clipboard-hygiene copy. |
| `import.rs` | Import one or more `.env*` files into named vault profiles -> vault + stub + `.gitignore` + `.clickguard.json`; restore per profile. |
| `shell.rs` | Reversible PowerShell `$PROFILE` hook (`# >>> clickguard-shell-hook >>>` block with `.bak` backup) wrapping common dev tools + VS Code `tasks.json` snippet generator. |
| `run.rs` | `clickguard run`: resolves the project, asks the broker (or unlocks locally), injects env vars or a temporary user-only `--mount` file, cleans stale mounts. |
| `watch.rs` | Decoy files, tripwire targets, reader policy (system readers, trusted dev tools, sync/backup clients), sweep detection, containment rules. |
| `broker.rs` | Named pipe `\\.\pipe\clickguard-vault-<SID>` (user-only DACL, first instance, no remote clients). Serves only ClickGuard's own CLI, asks the user to approve each command, remembers "Always" approvals. |

## Threads in a running guard

`guard::start(config)` spawns, depending on the switches:

- clipboard poller
- process watcher
- network monitor (+ ETW DNS session when admin) and the 6-hourly intel refresh
- tripwire event reader (admin)
- tamper/persistence watcher
- vault broker listener; the app also starts the auto-lock ticker and the session-lock window

Every detector writes one line to `events.jsonl` through `store::log_event_meta` and may show a
toast. Nothing else is shared between threads except the atomic flags.

## Incidents pipeline

1. Read events from the last 14 days; Low/Medium count as noise.
2. Group High/Critical events per program (path, else name; settings tampering per day) with a
   60-minute gap rule. A blocked ClickFix paste joins the shell that ran within 5 minutes.
3. Build the incident: title, summary, MITRE techniques, attack-path nodes and edges, affected
   assets with risk, timeline (alerts + responses), recommendation, confidence.
4. Merge the saved status from `incidents.json` (open / contained / resolved, rotation checklist).
5. `contain(id)` stops the program (only if the PID still runs the same file), firewall-blocks it,
   quarantines it from user folders and blocks its High+ remote IPs.

Old events without `meta` are back-filled from their summaries.

## Desktop app

- `app/src-tauri/src/main.rs`: Tauri commands (each blocking call wrapped in `blocking()`), the
  tray menu, `relaunch_admin`, and startup of the guard, broker, auto-lock and CLI link refresh.
  The UI calls commands with camelCase arguments; Tauri maps them to snake_case.
- `app/ui/src` (React 19, Vite 8, Tailwind v4, zustand):
  - `lib/ipc.ts`: typed `invoke` wrappers. `lib/mock.ts` serves demo data in `pnpm web:dev` only.
  - `lib/store.ts`: app state, polling (status every 3 s, 30 s when hidden; incidents every 20 s, 10 s on the Incidents page), queued guard changes.
  - `components/ui.tsx` (kit), `Shell.tsx` (sidebar, top bar, palette, toasts, approvals),
    `Appearance.tsx` (theme picker), `pages/*` (one file per page).
  - `themes/<id>.css`: colours per theme; `index.css`: structure and the Tailwind token map.
- Release builds embed `app/dist` (`custom-protocol` is forced on so the elevated relaunch never
  depends on a dev server).

## Storage

All state is per Windows user under `%LOCALAPPDATA%\clickguard\` (see the
[user guide](USER-GUIDE.md#data-folder)). There is no database and no network service; the only
outbound requests are the three public threat-intel downloads.
