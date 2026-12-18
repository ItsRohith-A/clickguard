# Pending features

Last updated: **2026-12-18**. Everything not built yet, in build order. Full details (gap, what
to build, files) for each numbered item are in [ROADMAP.md](ROADMAP.md); this file is the
tracker. When an item is done: tick it here, add `**Status: done**` under it in ROADMAP.md and
add it to [CHANGELOG.md](../CHANGELOG.md).

Size: **S** ≤ 1 day, **M** 2–5 days, **L** 1–3 weeks.

**Goal:** make a Windows PC as secure as macOS (Gatekeeper, SIP, TCC privacy prompts, FileVault,
Lockdown Mode) and a hardened Linux (no daily admin, trusted software, default-deny firewall).

## Summary

| Status | Count |
|---|---|
| Built (roadmap items 3–12, 14–17, 19–21, 23–24, App Internet) | 20 |
| Pending features | 29 |
| Built but not verified | 6 |
| Total pending effort | about 4–5 months for one developer |

---

## Phase A: foundation (do first)

Most protections below need Administrator. Without the service, users must "Restart as
administrator" every time.

| Done | # | Feature | Size | Why first |
|---|---|---|---|---|
| [ ] | 2 | Privileged background service | L | Firewall, ETW, audit fixes and lockdown all need admin |
| [ ] | 1 | Code signing and a release pipeline | M | SmartScreen warnings, Defender trust, needed by auto-update |
| [ ] | 25 | Security audit page with one-click fixes | M | Home for most P5 checks (28, 34–44) |

## Phase B: application trust (Gatekeeper)

| Done | # | Feature | Size | Summary |
|---|---|---|---|---|
| [ ] | 26 | Block unknown programs | L | WDAC / AppLocker allowlist for user-writable folders, audit stage first |
| [ ] | 27 | First-run prompt for new programs | M | Signer, download origin, reputation; Allow / Block / Once |
| [ ] | 28 | Attack Surface Reduction rules | S | Defender ASR: Office children, obfuscated scripts, LSASS theft |

## Phase C: network (Little Snitch / Linux firewall)

| Done | # | Feature | Size | Summary |
|---|---|---|---|---|
| [x] | — | Per-app internet control (App Internet page) | — | Built 2026-12-18 (`src/appnet.rs`); needs admin verification |
| [ ] | 32 | Ask on first connection | L | Prompt when an app goes online for the first time |
| [ ] | 33 | Outbound lockdown mode | M | Default-block outbound, allow Windows + chosen apps |
| [ ] | 34 | Microsoft Store app blocking | S | Block UWP apps by package SID |
| [ ] | 35 | DNS protection | M | Encrypted DNS (DoH) + malware-domain filtering |
| [ ] | 36 | Network stealth | S | Block inbound; turn off SMBv1, LLMNR, NetBIOS, WPAD, RDP |

## Phase D: system integrity (SIP) and data (FileVault)

| Done | # | Feature | Size | Summary |
|---|---|---|---|---|
| [ ] | 37 | Hardware security status and enable | M | Secure Boot, TPM, HVCI, LSA protection, Credential Guard, driver blocklist |
| [ ] | 38 | Controlled Folder Access | S | Ransomware can't write to Documents |
| [ ] | 39 | Shadow-copy and backup protection | S | Catch `vssadmin delete shadows` and similar |
| [ ] | 43 | BitLocker status and enable | S | Drive encryption with a saved recovery key |

## Phase E: privacy permissions (TCC)

| Done | # | Feature | Size | Summary |
|---|---|---|---|---|
| [ ] | 29 | Camera, microphone and location monitor | M | Who uses them now and before, per-app deny |
| [ ] | 30 | Keylogger and screen-capture detection | M | Keyboard hooks and screen grabs by unsigned programs |
| [ ] | 31 | Clipboard read alerts | S | Unsigned programs reading sensitive copies |

## Phase F: least privilege, scripts and updates

| Done | # | Feature | Size | Summary |
|---|---|---|---|---|
| [ ] | 40 | Standard-user guidance | M | Daily account as standard user, separate admin |
| [ ] | 41 | UAC and AutoPlay hardening | S | UAC "Always notify", AutoPlay off, tamper alert |
| [ ] | 42 | Script hardening | S | .js/.vbs/.hta open in Notepad; macros from the internet blocked |
| [ ] | 44 | Windows Update and vulnerable software | M | Missed patches, outdated apps via `winget upgrade` |

## Phase G: devices, remote access and profiles

| Done | # | Feature | Size | Summary |
|---|---|---|---|---|
| [ ] | 45 | USB device control | M | New USB storage alerts, BadUSB keyboard detection |
| [ ] | 46 | Remote-access tool detection | S | AnyDesk, TeamViewer, ScreenConnect, RustDesk… |
| [ ] | 47 | Hardening profiles | S | Basic / Recommended / Strict presets |
| [ ] | 48 | Lockdown Mode | M | One switch for every strict setting, full revert |

## Phase H: other pending items (from earlier roadmap)

| Done | # | Feature | Size | Summary |
|---|---|---|---|---|
| [ ] | 13 | ClickFix browser companion | L | Extension warns on fake-CAPTCHA pages before the paste |
| [ ] | 18 | SSH and cloud credential protection | L | Vault-backed SSH agent, AWS `credential_process`, short mounts |
| [ ] | 22 | Auto-update | M | `tauri-plugin-updater` with signed manifests (needs 1) |

---

## Built but not verified

These exist in the code but have not been tested end to end on a real PC. See
[HANDOFF.md](HANDOFF.md) section 9.

| Done | Item | How to verify |
|---|---|---|
| [ ] | App Internet blocking as admin | `pnpm tauri dev` elevated; turn Chrome off → pages fail; on → pages load; check `clickguard firewall list` |
| [ ] | Credential tripwire end to end | Arm it as admin, read Chrome `Login Data` from a non-browser process, expect Critical + kill + block |
| [ ] | Firewall block / remove and auto-block from the UI | As admin, from the Network page |
| [ ] | ETW DNS after a reboot | Live domains on the Network page as admin |
| [ ] | Windows Hello vault unlock | Signing prompt on real hardware |
| [ ] | Release installer | `pnpm tauri build`, install, autostart `--hidden`, tray on a clean account |
