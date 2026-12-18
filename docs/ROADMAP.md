# Roadmap: missing features that can be built

Each item names the gap in the current code, what to build, where it goes, and a rough size
(**S** ≤ 1 day, **M** 2–5 days, **L** 1–3 weeks). Priorities: **P0** blocks a real release,
**P1** adds protection, **P2** improves the Secret Vault, **P3** improves the app experience,
**P4** is engineering health, **P5** brings Windows to macOS-level security.

## Summary

| # | Feature | Priority | Size |
|---|---|---|---|
| 1 | Code signing and a release pipeline | P0 | M |
| 2 | Privileged background service (admin features without "Run as admin") | P0 | L |
| 3 | Complete uninstall clean-up | P0 | S |
| 4 | Vault backup and recovery | P0 | M |
| 5 | Event-log rotation | P0 | S |
| 6 | Continuous integration | P0 | S |
| 7 | ETW process-start monitoring instead of polling | P1 | M |
| 8 | Browser extension and cookie-theft watch | P1 | M |
| 9 | Local program reputation (first seen, prevalence) | P1 | M |
| 10 | Ransomware canaries | P1 | M |
| 11 | Persistence page (autoruns and tasks diff) | P1 | M |
| 12 | Actionable notifications | P1 | S |
| 13 | ClickFix browser companion | P1 | L |
| 14 | Shell and editor integration for `clickguard run` | P2 | M |
| 15 | Multiple env files and profiles per project | P2 | M |
| 16 | Git-history secret scan | P2 | M |
| 17 | Key rotation helpers | P2 | S |
| 18 | SSH and cloud credential protection | P2 | L |
| 19 | First-run setup wizard | P3 | M |
| 20 | Honest Dashboard scores and a real "Run Sense" | P3 | S |
| 21 | Incident report export | P3 | S |
| 22 | Auto-update | P3 | M |
| 23 | Accessibility and translation | P3 | M |
| 24 | Frontend and end-to-end tests | P4 | M |
| 25 | Security audit page with one-click fixes | P5 | M |
| 26 | Block unknown programs (WDAC / AppLocker) | P5 | L |
| 27 | First-run prompt for new programs | P5 | M |
| 28 | Attack Surface Reduction rules | P5 | S |
| 29 | Camera, microphone and location monitor | P5 | M |
| 30 | Keylogger and screen-capture detection | P5 | M |
| 31 | Clipboard read alerts | P5 | S |
| 32 | Ask on first connection | P5 | L |
| 33 | Outbound lockdown mode | P5 | M |
| 34 | Microsoft Store app blocking | P5 | S |
| 35 | DNS protection (DoH + filtering) | P5 | M |
| 36 | Network stealth (SMBv1, LLMNR, NetBIOS, WPAD, RDP) | P5 | S |
| 37 | Hardware security status and enable | P5 | M |
| 38 | Controlled Folder Access | P5 | S |
| 39 | Shadow-copy and backup protection | P5 | S |
| 40 | Standard-user guidance | P5 | M |
| 41 | UAC and AutoPlay hardening | P5 | S |
| 42 | Script hardening | P5 | S |
| 43 | BitLocker status and enable | P5 | S |
| 44 | Windows Update and vulnerable software | P5 | M |
| 45 | USB device control | P5 | M |
| 46 | Remote-access tool detection | P5 | S |
| 47 | Hardening profiles | P5 | S |
| 48 | Lockdown Mode | P5 | M |

---

## P0: release blockers

### 1. Code signing and a release pipeline (M)
**Gap:** `clickguard.exe` and `clickguard-app.exe` are unsigned. SmartScreen warns on first run,
Defender reputation is low, and ClickGuard identifies its own binaries only by folder
(`util::is_clickguard_binary`).
**Build:** an Authenticode certificate (or Azure Trusted Signing), signing in the release build,
and a GitHub Actions job that builds the NSIS installer on a tag. Then let the broker and the
reader policy also require ClickGuard's own valid signature.
**Where:** `app/src-tauri/tauri.conf.json` (`bundle.windows.signCommand`), `.github/workflows/release.yml`, `src/util.rs`.

### 2. Privileged background service (L)
**Gap:** the credential tripwire, live DNS, firewall blocking, auto-block and HKLM fixes only
work while the app runs elevated, so most users never get them.
**Build:** a small Windows service (LocalSystem) that owns ETW, Security-log reading, SACLs and
firewall rules, and talks to the unelevated app over a named pipe with a user-SID DACL. The app
keeps the UI, clipboard guard and vault. Install and remove it from the NSIS installer.
**Where:** new `src/service.rs` (`windows-service` crate), pipe protocol beside `secrets/broker.rs`, `guard.rs` split into user and service halves.

### 3. Complete uninstall clean-up (S)
**Status: done (phase 1)**
**Gap:** uninstalling the app leaves hardening (Win+R block, PowerShell logging, autostart),
the PATH entry and WindowsApps link, firewall rules, audit SACLs and decoy files behind.
**Build:** an NSIS uninstall hook that runs `clickguard unharden`, `install-cli --remove`,
`tripwire off`, removes `ClickGuard block:` firewall rules and decoys, and offers to restore every
vault project's `.env` before deleting the data folder.
**Where:** `app/src-tauri/tauri.conf.json` (`nsis.installerHooks`), a new `clickguard uninstall` CLI command.

### 4. Vault backup and recovery (M)
**Status: done (phase 1)**
**Gap:** Standard vault keys are wrapped only by DPAPI, which is tied to the Windows profile.
A Windows reinstall, a new PC or a lost profile makes every vault unreadable.
**Build:** an optional recovery passphrase per vault (a second wrapped copy of the data key,
Argon2id), `clickguard secrets export` / `import-backup` for an encrypted bundle, and a Settings
reminder when vaults exist without a recovery key.
**Where:** `src/secrets/vault.rs` (`wrapped_recovery`), `src/main.rs`, Settings page.

### 5. Event-log rotation (S)
**Status: done (phase 1)**
**Gap:** `events.jsonl` grows forever; incidents only read the last 14 days.
**Build:** rotate at 20 MB or 30 days into `events-YYYYMMDD.jsonl.gz`, keep 90 days, make
retention a setting, and let Activity read rotated files on demand.
**Where:** `src/store.rs`, `src/incidents.rs`, Settings page.

### 6. Continuous integration (S)
**Status: done (phase 1)**
**Gap:** there is no CI; tests and type checks only run by hand.
**Build:** a `windows-latest` workflow running `cargo test`, `cargo clippy -D warnings`,
`pnpm check` and `cargo build -p clickguard-app` on every push and pull request.
**Where:** `.github/workflows/ci.yml`.

## P1: protection

### 7. ETW process-start monitoring (M)
**Status: done (phase 2)**
**Gap:** `procwatch.rs` polls every 300 ms, so a payload that starts and exits faster can be missed,
and command lines can change before they are read.
**Build:** subscribe to `Microsoft-Windows-Kernel-Process` (event 1, ProcessStart) with
`ferrisetw` when elevated (or in the service, item 2), feeding the same rules; keep polling as a
fallback.
**Where:** `src/procwatch.rs`, `src/net.rs` (shares the ETW session code).

### 8. Browser extension and cookie-theft watch (M)
**Status: done (phase 4)**
**Gap:** malicious or hijacked browser extensions steal cookies and sessions without touching the
files the tripwire watches.
**Build:** scan Chrome, Edge, Brave and Firefox profiles for installed extensions, flag new ones,
sideloaded ones and those with broad host plus cookie permissions; watch for remote-debugging
ports (`--remote-debugging-port`), a common cookie-theft trick.
**Where:** new `src/browsers.rs`, `scan.rs`, `procscan.rs` rule, a section on the Protection page.

### 9. Local program reputation (M)
**Status: done (phase 2)**
**Gap:** each detection looks at one moment; there is no memory of what is normal on this PC.
**Build:** a local store of every executable hash seen (first seen, signer, path, launch count).
"First seen today + unsigned + user folder + network" becomes a strong signal for procscan, the
network monitor and incidents.
**Where:** new `src/reputation.rs` (JSON or SQLite), used by `procscan.rs`, `net.rs`, `incidents.rs`.

### 10. Ransomware canaries (M)
**Status: done (phase 2)**
**Gap:** nothing watches for mass file encryption.
**Build:** decoy documents in Documents, Desktop and Pictures (reusing `secrets::watch` decoys),
plus a `ReadDirectoryChangesW` watcher that alerts and contains when one process renames or
rewrites many files with high entropy in a short window.
**Where:** new `src/canary.rs`, `guard.rs`, Protection page.

### 11. Persistence page (M)
**Status: done (phase 2)**
**Gap:** the persistence watcher only sends notifications; there is no view of autoruns,
scheduled tasks, services and startup items, or of what changed.
**Build:** a snapshot per run, a diff against the last one, and a page listing each entry with
its signer, first seen date and Disable / Delete (backed up) actions.
**Where:** `src/scan.rs` (collectors already exist), new Tauri commands, `pages/Persistence.tsx`.

### 12. Actionable notifications (S)
**Status: done (phase 2)**
**Gap:** toasts only inform; acting needs opening the app.
**Build:** toast buttons ("Contain", "Allow once", "Open") that call back into the app through a
protocol activation or the tray process.
**Where:** `src/store.rs` (`notify`), `app/src-tauri/src/main.rs`.

### 13. ClickFix browser companion (L)
**Gap:** ClickGuard only sees the attack once text reaches the clipboard.
**Build:** a small browser extension that flags pages which write to the clipboard from script
and show "Win+R" / "Ctrl+V" instructions, warns the user on the page, and tells the app over
native messaging so the following paste is blocked with context.
**Where:** new `extension/` folder, native-messaging host in the CLI.

## P2: Secret Vault

### 14. Shell and editor integration (M)
**Status: done (phase 3)**
**Gap:** users must remember to type `clickguard run --`.
**Build:** an optional PowerShell profile hook that wraps common dev commands in folders with a
`.clickguard.json` (`npm`, `pnpm`, `node`, `python`, `docker compose`), and a VS Code task /
launch snippet generator.
**Where:** `src/secrets/run.rs`, a new `clickguard secrets shell install` command, Settings page.

### 15. Multiple env files and profiles (M)
**Status: done (phase 3)**
**Gap:** one vault holds one `.env`; projects often have `.env.local`, `.env.production`, etc.
**Build:** named profiles per vault (`--profile production`), import of several files at once,
and profile selection in `run` and the project drawer.
**Where:** `src/secrets/vault.rs` (payload format v2), `import.rs`, `run.rs`, `Secrets.tsx`.

### 16. Git-history secret scan (M)
**Status: done (phase 3)**
**Gap:** discovery and the pre-commit hook see the working tree and staged files, not secrets
that were committed earlier and are still in history.
**Build:** scan `git log -p` (bounded) for the same patterns, report the commit and file, and
add the affected keys to the incident rotation checklist.
**Where:** `src/secrets/discover.rs`, `incidents.rs`.

### 17. Key rotation helpers (S)
**Status: done (phase 3)**
**Gap:** the rotation checklist says "rotate" but not how.
**Build:** recognise key families by prefix or name (Stripe, GitHub, AWS, Google, OpenAI,
Anthropic, Slack, Twilio, database URLs) and link to the right console page, then update the
vault entry in one step.
**Where:** `src/secrets/patterns.rs`, `Incidents.tsx`, `Secrets.tsx`.

### 18. SSH and cloud credential protection (L)
**Gap:** `~/.ssh/id_*`, `~/.aws/credentials`, `~/.azure`, `gcloud` and `kube` configs are only
watched, not protected.
**Build:** move them into the vault and serve them on demand (an SSH agent backed by the vault,
`credential_process` for AWS, short-lived mounts for the rest).
**Where:** new `src/secrets/agents.rs`.

## P3: app experience

### 19. First-run setup wizard (M)
**Status: done (phase 4)**
Walk a new user through hardening, `install-cli`, secret scan roots, the vault, decoys and
"Run as admin", with a clear "what each step changes" and undo.

### 20. Honest Dashboard scores and a real "Run Sense" (S)
**Status: done (phase 1)**
The Workloads "Security Score" is a fixed number per severity, and **Run Sense** only refreshes
incidents. Derive the score from real signals (signature, rule hits, network verdicts,
reputation) and make Run Sense run a process scan, a secret scan and re-correlation, then show
what changed.

### 21. Incident report export (S)
**Status: done (phase 1)**
Export an incident (timeline, attack path, assets, actions taken) as Markdown or JSON for
sharing with IT or a bank. Secret values are never included.

### 22. Auto-update (M)
`tauri-plugin-updater` with signed update manifests (needs item 1), checking at most daily, with
release notes shown before installing.

### 23. Accessibility and translation (M)
**Status: done (phase 4 — a11y pass)**
Keyboard navigation through tables and the attack path, visible focus everywhere, screen-reader
labels for charts, a reduced-motion pass, then string extraction for translation.

## P4: engineering health

### 24. Frontend and end-to-end tests (M)
**Status: done (phase 4)**
Vitest for `lib/store.ts` and `lib/format.ts`, Playwright smoke tests against `pnpm web:dev`
(every page renders in every theme, no console errors), and a Windows VM test that runs the
guard against harmless ClickFix-style samples (`test.invalid` only).

## P5: Windows as secure as macOS

The goal: give a Windows PC the protections macOS has by default (Gatekeeper, SIP, TCC privacy
prompts, FileVault, Lockdown Mode) plus the Linux model (no daily admin, trusted software,
default-deny firewall). Kali Linux is a pentest toolkit, not a hardened OS, so macOS and a
hardened Linux are the reference. Already built and counted toward this goal: per-app internet
control (`appnet.rs`), outbound monitor + threat intel, tamper watch, ClickFix paste block,
Win+R block, PowerShell logging, Secret Vault, ransomware canaries, credential tripwire,
browser extension watch, program reputation, persistence diff.

**Suggested order:** 2 (privileged service) → 25 → 26 + 27 → 32 + 33 → 37 + 38 → 48.

### 25. Security audit page with one-click fixes (M)
**Gap:** hardening is scattered; there is no single checklist of what a well-configured PC has.
**Build:** a CIS-benchmark-style audit: each check returns pass / fail / unknown, why it matters,
and a reversible Fix (backed up like `clean.rs`). Feeds an honest Dashboard score. Most items
below (28–31, 34–36, 41–44) plug into it as checks.
**Where:** new `src/audit.rs` (`Check { id, group, status, fix }`), `app/ui/src/pages/Audit.tsx`, score in `Overview.tsx`.

### Application trust (Gatekeeper)

### 26. Block unknown programs (L)
**Gap:** any unsigned program in Downloads, Temp or AppData can run; reputation only reports.
**Build:** an allowlist mode: programs from user-writable folders must be validly signed or
approved before they run. Prefer WDAC / App Control policies (kernel-enforced) generated from
the PC's installed software; fall back to AppLocker, or to Smart App Control status when on.
Include an audit-only stage first and a safe revert.
**Where:** new `src/appcontrol.rs` (policy XML + `CiTool.exe`), `reputation.rs`, service (#2).

### 27. First-run prompt for new programs (M)
**Gap:** the first launch of a new program is silent.
**Build:** with ETW process-start events (#7), pause/alert on a first-seen program: signer,
Mark-of-the-Web origin (Zone.Identifier `HostUrl`), reputation, Allow / Block / Allow once.
Blocked programs get suspended and quarantined.
**Where:** `procwatch.rs`, `reputation.rs`, approval modal like the vault broker's.

### 28. Attack Surface Reduction rules (S)
**Gap:** Defender's ASR rules are off on home PCs.
**Build:** read and enable the key rules (Office child processes, obfuscated scripts, LSASS
credential theft, executables from email/web, USB untrusted processes) via `Set-MpPreference`,
audit mode first.
**Where:** `defender.rs`, audit check in `audit.rs`.

### Privacy permissions (TCC)

### 29. Camera, microphone and location monitor (M)
**Gap:** no view of which apps use the camera, mic or location.
**Build:** read `HKCU\...\CapabilityAccessManager\ConsentStore\{webcam,microphone,location}`
(`LastUsedTimeStart/Stop` per app, NonPackaged entries by path) to show "in use now" and history,
alert on unknown or unsigned apps, and per-app Deny switches.
**Where:** new `src/privacy.rs`, `pages/Privacy.tsx`, incidents for unsigned users.

### 30. Keylogger and screen-capture detection (M)
**Gap:** keyboard hooks and screen recording by stealers are not detected.
**Build:** detect global low-level keyboard hooks and raw-input keyboard sinks owned by
unsigned / user-folder programs; flag Desktop Duplication / screenshot use by them; correlate
with network sends.
**Where:** new `src/spyware.rs`, `procscan.rs` rule, ETW where available.

### 31. Clipboard read alerts (S)
**Gap:** clipboard guard covers ClickFix and clippers, not silent readers.
**Build:** log which process owns / reads the clipboard after sensitive copies (vault, password
managers); alert on unsigned readers.
**Where:** `clipboard.rs`.

### Network (Little Snitch / Linux firewall)

### 32. Ask on first connection (L)
**Gap:** per-app blocking is manual; new apps go online silently.
**Build:** when a program with no rule makes its first connection, prompt Allow / Block / Allow
once (remember per path + signer). Needs default-deny-outbound (33) or a WFP callout for true
pre-connection prompts; v1 can cut the connection and prompt.
**Where:** `net.rs`, `appnet.rs`, notification actions (#12).

### 33. Outbound lockdown mode (M)
**Gap:** Windows Firewall allows all outbound by default.
**Build:** switch the profile to default-block outbound with allow rules for Windows services,
Defender, Windows Update, ClickGuard and the apps the user allows; one-click revert.
**Where:** `appnet.rs` (`Set-NetFirewallProfile -DefaultOutboundAction Block`), service (#2).

### 34. Microsoft Store app blocking (S)
**Gap:** Store / UWP apps are not listed and can't be blocked by path.
**Build:** list packages (`Get-AppxPackage`), block by package SID (`New-NetFirewallRule -Package`).
**Where:** `appnet.rs`, Apps page source "store".

### 35. DNS protection (M)
**Gap:** DNS is plain and unfiltered.
**Build:** set encrypted DNS (DoH templates on Windows 11) with a filtering resolver choice
(Quad9, Cloudflare Families, NextDNS), and local blocking of HaGeZi domains already downloaded
by `intel.rs`; tamper alert if DNS changes.
**Where:** new `src/dns.rs`, `tamper.rs`.

### 36. Network stealth (S)
**Gap:** legacy protocols stay on.
**Build:** checks + fixes: block unsolicited inbound on all profiles, disable SMBv1, LLMNR,
NetBIOS over TCP, WPAD auto-proxy, Remote Desktop and Remote Assistance when unused.
**Where:** `audit.rs`.

### System integrity (SIP)

### 37. Hardware security status and enable (M)
**Gap:** no view of the platform protections Windows already has.
**Build:** show and (where possible) enable Secure Boot, TPM, Memory Integrity (HVCI),
VBS, LSA protection (RunAsPPL), Credential Guard, the vulnerable-driver blocklist, Defender
Tamper Protection and cloud protection.
**Where:** `audit.rs` (`Win32_DeviceGuard`, `Confirm-SecureBootUEFI`, registry), `defender.rs`.

### 38. Controlled Folder Access (S)
**Gap:** ransomware can write to Documents and Pictures.
**Build:** enable Defender Controlled Folder Access with allowed apps picked from installed
software; surface its block events as incidents.
**Where:** `defender.rs`, `incidents.rs`.

### 39. Shadow-copy and backup protection (S)
**Gap:** ransomware deletes restore points first.
**Build:** detect `vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete`,
`bcdedit /set recoveryenabled no`; kill and Critical incident. Check that restore points exist.
**Where:** `rules.rs`, `procwatch.rs`.

### Least privilege (Linux model)

### 40. Standard-user guidance (M)
**Gap:** most people use an admin account every day.
**Build:** detect it, explain, and guide creating a separate admin account so the daily one
can be standard; keep ClickGuard working through the service (#2).
**Where:** `audit.rs`, onboarding wizard.

### 41. UAC and AutoPlay hardening (S)
**Build:** UAC "Always notify" + secure desktop, tamper alert when lowered; AutoPlay/AutoRun off.
**Where:** `harden.rs`, `tamper.rs`.

### Scripts and macros

### 42. Script hardening (S)
**Build:** open `.js .jse .vbs .vbe .hta .wsf .wsh` in Notepad instead of running them; optional
PowerShell Constrained Language Mode for the user; Office macros blocked in files from the internet.
**Where:** `harden.rs` (file associations, `HKCU\...\Office\...\Security\blockcontentexecutionfrominternet`).

### Data protection (FileVault)

### 43. BitLocker status and enable (S)
**Build:** show encryption state per drive, enable with TPM, make sure the recovery key is saved
(Microsoft account or a file the user keeps offline).
**Where:** `audit.rs` (`Get-BitLockerVolume`, `manage-bde`).

### Updates

### 44. Windows Update and vulnerable software (M)
**Build:** last update time and pending updates; outdated apps from `winget upgrade` with known
vulnerable versions flagged; update in one click.
**Where:** new `src/updates.rs`, `pages/Audit.tsx`.

### Devices and remote access

### 45. USB device control (M)
**Build:** alert on new USB storage and on new keyboards ("BadUSB" typing within seconds);
optional block of unknown USB storage via device-install policy.
**Where:** new `src/devices.rs` (WM_DEVICECHANGE / SetupAPI).

### 46. Remote-access tool detection (S)
**Build:** flag AnyDesk, TeamViewer, ScreenConnect, RustDesk, Atera and similar when installed,
running or newly started, especially right after a phone-scam pattern; one-click block via `appnet.rs`.
**Where:** `procscan.rs` rule list, `appnet.rs`.

### Profiles

### 47. Hardening profiles (S)
**Build:** Basic / Recommended / Strict presets that select audit fixes; export and import.
**Where:** `audit.rs`, Settings.

### 48. Lockdown Mode (M)
**Gap:** no single "maximum protection" switch like macOS Lockdown Mode.
**Build:** one switch that applies Strict: block unknown programs (26), outbound lockdown (33),
all download tools blocked (`appnet.rs`), ASR in block mode, scripts to Notepad, USB storage
blocked; full revert from a saved snapshot.
**Where:** new `src/lockdown.rs`, Dashboard switch.
