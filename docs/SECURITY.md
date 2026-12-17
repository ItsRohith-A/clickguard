# Security model

## What ClickGuard defends against

| Threat | Where it is stopped |
|---|---|
| **ClickFix / fake CAPTCHA**: a page copies a download-and-run command and asks the user to paste it into Win+R or a terminal | Clipboard guard replaces the text; Win+R can be disabled; the process guard kills the shell if it runs anyway |
| **Living-off-the-land loaders** (mshta, rundll32, regsvr32, certutil, bitsadmin, msiexec with URLs, encoded PowerShell) | Rules in `rules.rs`, applied to clipboard text and process command lines |
| **Signed-runtime stealers** (Deno with FFI, Node, Python dropped into Temp) | Deno loader rules, user-folder program checks, credential and secret-file read auditing |
| **Credential theft** (browser passwords and cookies, Discord/Telegram sessions, wallets, `.env` files, SSH and cloud keys) | Tripwire on those files, decoy honeytokens, sweep detection, Secret Vault (no plaintext on disk) |
| **Exfiltration** (Telegram bot API, Discord webhooks, paste and file-drop sites, tunnels, dynamic DNS, Tor, RAT ports, known-bad IPs) | Network monitor, threat intel, firewall block / auto-block |
| **Crypto clippers** | Address-swap detection and restore |
| **Persistence and tampering** (autoruns, tasks, startup items, proxy, hosts, root certificates, DNS, Defender exclusions, services) | Persistence watch, tamper baseline, Scan & Clean |

## Trust boundaries

- **ClickGuard runs as your user.** Most protection works unelevated. Auditing file reads,
  live DNS, firewall changes and HKLM fixes need an elevated app (**Run as admin**).
- **Malware running as the same user can do anything you can.** ClickGuard raises the cost and
  the noise, but it is not a sandbox. In particular:
  - **Standard vaults** are DPAPI-protected for your account: same-user code can decrypt them.
    They protect against file copies, backups, sync, Git commits and other accounts.
  - **Strict vaults** need a passphrase (Argon2id, 64 MiB) or Windows Hello (a TPM-held key
    signs a per-vault challenge); same-user code cannot open them without that.
  - Remembered "Always" approvals live in `secrets.json` and can be edited by same-user code.
- **The vault broker** (`\\.\pipe\clickguard-vault-<SID>`) accepts only local clients of the same
  user, serves only ClickGuard's own CLI binaries, and is created as the first pipe instance (a
  squatter is logged as tampering). Requests carry the command's file name, never its arguments.
- **Untrusted text:** process names, paths, command lines, domains and evidence can be written
  by malware. The UI renders them as text only (React escaping), never as HTML.

## Data handling

- **No telemetry.** The only network requests are downloads of public threat-intel lists
  (abuse.ch Feodo, IPsum, HaGeZi).
- Secret values are never written to `events.jsonl`, toasts, the console or broker logs. Only
  key names and masked previews leave the vault; **Reveal** shows a value for 20 s, **Copy**
  clears the clipboard after 30 s and hides the copy from clipboard history and cloud clipboard.
- Decrypted keys live in zeroized buffers, in the app's memory only while unlocked; they are
  wiped on idle timeout, lock, Windows session lock, logoff and sleep.
- Every clean-up action is backed up before it changes anything.

## Containment safety

Automatic kill and firewall block happen only for Critical detections with **Stop malicious
processes** on, and never for:

- ClickGuard's own programs
- system readers (Defender, search indexer, backup services) in Windows folders with a Microsoft signature
- trusted, validly signed developer tools for secret reads (an editor's project-wide search is only a High alert)
- signed cloud-sync and backup clients (OneDrive, Dropbox, Google Drive, iCloud, Backblaze, Veeam, Macrium)
- Windows and Defender program files (their remote IPs can still be blocked)

## Known limits

- User-mode only: no kernel driver, no rootkit visibility, no protection against an attacker with admin rights who disables ClickGuard first.
- Processes and connections are polled; something that lives for a few hundred milliseconds can be missed.
- Encrypted traffic is not inspected; detection uses destinations, programs and behaviour.
- SSDs, backups and sync services may keep older plaintext copies of a `.env` after import. Rotate any key that was ever committed or synced.
- The binaries are not code-signed yet, so SmartScreen warns on first run (see [Roadmap](ROADMAP.md)).
- Windows Hello vault unlock has not yet been verified on real hardware.

## Reporting a vulnerability

Open a private security advisory on the GitHub repository (Security → Report a vulnerability)
rather than a public issue. Include the Windows version, the ClickGuard commit and steps to
reproduce. Never attach real malware URLs or live payloads; use `test.invalid` placeholders.
