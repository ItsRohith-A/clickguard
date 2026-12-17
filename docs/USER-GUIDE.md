# User guide

ClickGuard runs as a desktop app with a tray icon, or as a command-line guard. Both use the
same engine and share one guard: only one of them can run it at a time.

- [Running ClickGuard](#running-clickguard)
- [App pages](#app-pages)
- [Secret Vault workflow](#secret-vault-workflow)
- [Command-line reference](#command-line-reference)
- [Data folder](#data-folder)
- [If you were infected](#if-you-were-infected)

## Running ClickGuard

- **Desktop app:** start `clickguard-app.exe`. Closing the window keeps protection running in
  the tray. **Quit (stops protection)** in the tray menu stops it.
- **Administrator features:** live DNS names, the credential tripwire, firewall blocking,
  auto-block, hosts-file and Defender-exclusion fixes, and PowerShell logging need admin.
  Click **Run as admin** in the top bar; the app restarts elevated.
- **Headless:** `clickguard watch` runs the guard in a terminal; `clickguard harden --autostart`
  starts it hidden at login.
- **The `clickguard` command:** run `clickguard install-cli` once. It adds the CLI to your PATH
  and links it into `%LOCALAPPDATA%\Microsoft\WindowsApps`, so it works even in terminals and
  editors that were already open.

## App pages

| Page | What you do there |
|---|---|
| **Dashboard** | System health score (what is switched on), guard layers, live telemetry chart, workloads table (risky processes, vaults, exposed secrets scored from real signals) and an outbound connection map. Top-bar **Run Sense** runs a live process scan, secret scan and incident re-correlation. |
| **Alerts & Incidents** | Incident queue (open / contained / resolved) with today's alert summary. Each incident shows its lifecycle, attack path, triage timeline, affected items and the recommended response. **Contain** stops the program, blocks it from the internet, quarantines it if it lives in a user folder and blocks its bad IPs. **Export** saves a redacted Markdown or JSON report (without secret values, user name or machine name). **Mark resolved** closes the case. |
| **Processes** | Every running process with its risk, reasons, signature, first-seen time and network use. Open one to stop it, block it from the internet, quarantine its file or show it in Explorer. |
| **Network** | Live outbound connections by program (with program first-seen history), filters, grouping, threat-intel feeds and ClickGuard's firewall blocks. |
| **Secrets Vault** | Plaintext secret files found on disk, encrypted vault projects, decoy files, read auditing and `clickguard run` approvals. |
| **Scan & Clean** | Deep scan for infection traces; select findings and clean them (backed up first). Microsoft Defender status and quick / full / offline scans. |
| **Protection** | Switch each real-time layer on or off (including Ransomware Canaries & Kernel ETW status), inspect Chrome/Edge/Brave/Vivaldi/Firefox extensions for cookie/debugger risks, arm the credential tripwire, apply or undo hardening, accept the current system settings as the tamper baseline. |
| **Persistence** | Daily diff of Run keys, scheduled tasks and Startup shortcuts (`New`, `Modified`, `Removed`), with signer, first-seen time and backed-up Disable / Delete actions. |
| **Activity Logs** | Every block, kill, clean-up and vault action, by day, with filters. |
| **Tools** | Check whether a command is safe (checked locally, never run), put back the last blocked paste, manage trusted installer domains, open the data folder. |
| **Settings** | Vault auto-lock, vault backup/restore across PCs, log retention & current log size, decoys, scan roots, startup, privilege level, data folder, cleanup/uninstall danger zone, theme and light/dark mode. |

Shortcuts: **Ctrl+K** opens the command palette (pages, actions, themes), **Ctrl+B** collapses
the sidebar. The bell lists new incidents.

## Secret Vault workflow

The vault keeps `.env` files encrypted on disk and gives your app its values only while it runs.

1. **Find exposed secrets.** Secrets Vault page, or `clickguard secrets scan`. Files tracked by
   Git are Critical: rotate those keys, Git history keeps them.
2. **Protect a project.** Click **Protect with Vault** on a finding, or run
   `clickguard secrets import <path-to-.env>`. The values move into an encrypted vault, the `.env`
   becomes a stub, and `.gitignore` and `.clickguard.json` are updated.
   - **Standard mode:** decrypts for your Windows account without a prompt.
   - **Strict mode** (`--strict`): also needs a passphrase (or Windows Hello once enabled).
3. **Run your app with its secrets:**
   ```powershell
   clickguard run -- npm run dev
   clickguard run --only DATABASE_URL -- node server.js
   clickguard run --mount .env -- docker compose up   # temporary user-only file, restored on exit
   ```
   While the app is open, the first run of a command asks for approval (**Allow once**,
   **Always**, **Deny**).
4. **Edit keys:** in the project drawer, or `clickguard secrets set|get|rm <project> <key>`.
   `set` reads the value from a hidden prompt or stdin, never from the command line.
5. **Undo:** `clickguard secrets restore [<project>] [--delete-vault]` writes the original file
   back byte for byte.

Decoy files (`Documents\dev-backup\.env`, `source\old-api\.env.production`) contain fake keys.
Any non-system program that opens them raises a Critical alert. Unsigned or user-folder programs
are stopped and firewall-blocked when **Stop malicious processes** is on; trusted dev tools and
sync/backup clients are never stopped.

`clickguard secrets hook install` adds a Git pre-commit hook that blocks commits containing secrets.

## Command-line reference

| Command | What it does |
|---|---|
| `watch [--no-kill] [--autoblock] …` | Run the real-time guard (toasts + log). |
| `scan` | Read-only report of infection traces. |
| `clean [--include-medium] [--remove-deno]` | Remove them; lists everything and asks `YES` first. |
| `ps [--all] [--json]` | Scan running processes. |
| `incidents [--export ID --format md\|json]` | Alerts correlated into incidents (last 14 days), or export one sanitized report. |
| `net --seconds N [--all]` | Watch outbound connections for N seconds. |
| `firewall list` | ClickGuard's firewall blocks. |
| `intel` | Refresh the threat-intel lists now (the guard refreshes them every 6 h). |
| `tripwire on\|off` | Arm the credential tripwire (admin). |
| `baseline` | Accept current proxy, certificates, services and Defender exclusions as known-good. |
| `defender [--full] [--offline]` | Update Defender signatures and scan. |
| `check` | Test a command against the rules. Pipe it in: `"<text>" \| clickguard check`. |
| `release` | Put the last blocked clipboard text back (asks first). |
| `allow <domain>` | Trust an installer domain, e.g. `get.scoop.sh`. |
| `harden [--run-dialog] [--logging] [--autostart]` / `unharden` | Apply or undo hardening. |
| `install-cli [--remove]` | Make `clickguard` available in every terminal. |
| `secrets scan\|hook\|shell\|import\|restore\|list\|get\|set\|rm\|lock\|recovery\|export\|import-backup` | Secret discovery (`--history`, `--staged`), git hooks, PowerShell `$PROFILE` hook that rewrites typed dev commands to `clickguard run --` in vault folders (`shell install\|remove\|snippet`), multi-profile vaults, offline recovery keys and portable backups. |
| `uninstall [--keep-data] [--restore-env] [--yes]` | Revert hardening, PATH/link, firewall rules, tripwire SACLs and decoys cleanly. |
| `run [--project <id>] [--profile <name>] [--only K1,K2] [--mount <file>] -- <cmd>` | Run a command with a vault profile's secrets injected. |

`clickguard <command> --help` shows every flag.

> Pipe test strings into `check` instead of passing them as arguments. Defender flags process
> command lines that contain download-and-run commands, and will correctly report the test as a Trojan.

### What `scan` / `clean` cover

- **Microsoft Defender:** active threats removed, real-time protection turned back on, quick scan after cleaning.
- **Running payloads** killed with their children.
- **Autoruns** (HKCU/HKLM Run/RunOnce) launching script interpreters, temp programs or malicious commands.
- **Scheduled tasks** with malicious actions (exported to XML, then deleted).
- **Startup folder** scripts and programs (quarantined).
- **Deno loader:** the winget package, its PATH entry and `%TEMP%\deno-*.ts` payloads (Deno itself only with proof of abuse or `--remove-deno`).
- **Win+R and PowerShell history:** the malicious command is removed.
- **Plaintext secrets** are reported, never changed by `clean`.
- **PowerShell event log 4104** is reported as evidence, not deleted.

Every change is backed up to `%LOCALAPPDATA%\clickguard\backup\<timestamp>\`.

## Data folder

Everything lives in `%LOCALAPPDATA%\clickguard\` (Tools → Open folder):

| File / folder | Contents |
|---|---|
| `events.jsonl`, `logs/` | Live event log (`events.jsonl`) and rotated logs (`logs/events-*.jsonl`, rotated at 20 MB or 30 days) |
| `reputation.json` | Local executable SHA-256 first-seen and launch-count cache |
| `persistence/` | Daily persistence snapshots (`persistence/<YYYY-MM-DD>.json`) |
| `incidents.json` | Incident status and rotation checklists |
| `app-settings.json` | Guard switches saved by the app |
| `allowlist.txt`, `baseline.json`, `tripwire.json`, `last_blocked.txt` | Allowlist, tamper baseline, tripwire marker, last blocked paste |
| `secrets.json` | Secret scan roots, ignored paths, mounts, approvals, vault settings |
| `vault/` | Encrypted vault projects (`<id>.cgv`), user-only folder |
| `secrets-acl/` | ACL backups made before restricting a file |
| `intel/` | Threat-intel caches |
| `quarantine/`, `backup/` | Quarantined files and per-clean backups |
| `bin/` | Installed CLI copy |

## If you were infected

Cleaning removes what malware left behind. It cannot undo theft. From a clean device:

1. Change passwords, starting with email, then banking, then everything saved in the browser.
2. Sign out every session (Google, Microsoft, Discord, Telegram, GitHub) and revoke app tokens.
3. Rotate API keys and cloud credentials (Incidents shows a rotation checklist for secret reads).
4. Move crypto to a new wallet.
5. Consider reinstalling Windows if a stealer ran with admin rights.
