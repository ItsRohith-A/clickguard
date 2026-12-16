# Task: Secret Vault — protect local `.env` files and developer secrets from infostealers

Build a **local** "Doppler-like" secret manager inside ClickGuard. Doppler keeps secrets on its
server and injects them into apps. ClickGuard has **no server and no cloud**: the goal is to stop
malware on *this PC* (infostealers, malicious npm/pip packages, ClickFix payloads) from finding and
stealing plaintext secrets: `.env` files, cloud CLI credentials, tokens and keys.

Read `docs/HANDOFF.md` first (sections 2, 4, 5, 7). It describes the engine, the event log, the
incident system, the tripwire, the Tauri commands and the React UI you will extend.

---

## 0. Rules (must follow)

| Rule | Detail |
|---|---|
| **No network** | The vault never talks to any server. No telemetry, no sync, no cloud backup. |
| **Never log secret values** | Not in `events.jsonl`, notifications, toasts, panics, `Debug` output, IPC payloads or test snapshots. Log **key names, file paths and a short hash** only. Implement `Debug` by hand for every type that holds a value (print `"***"`). |
| **Memory hygiene** | Hold decrypted values in `zeroize::Zeroizing<String>` / `SecretString`-style wrappers. Drop them as soon as the child process is spawned or the reveal is sent. |
| **UI gets masked values** | Only one Tauri command returns a real value (`secrets_reveal`), for one key, after unlock. Every other payload carries masks like `sk_l••••••••9f2a`. |
| **Untrusted text** | File paths, key names and process names may come from malware. React text only, never `dangerouslySetInnerHTML`. |
| **Fake test secrets** | Never write a real-looking token as a literal in any file: GitHub push protection and Defender scan the repo. Build test tokens at runtime, for example `format!("{}{}", "ghp_", "A".repeat(36))`, and use AWS's documented example `AKIAIOSFODNN7EXAMPLE`. |
| **Command lines** | Never pass secret values, or malware test strings, as command-line arguments to any process (they show up in process lists and event logs). Use env vars, stdin or files with a user-only ACL. |
| **Console programs** | Every `Command` for a console program uses `crate::util::quiet` (no popping windows). |
| **Honesty in the UI** | Don't claim the impossible: malware running as the same user *can* read whatever that user can read. Explain what each protection actually stops (section 1). |
| **Style** | Follow the existing code: `anyhow` errors, `store::log_event_meta` with `EventMeta`, severity enums from `rules.rs`, UI tokens only (no raw hex), severity never colour-only, theme files untouched. |
| **Git** | Do not commit or push. The owner reviews first. |

---

## 1. Threat model (what we defend against, and how)

| Attack | What happens today | Defense |
|---|---|---|
| Stealer sweeps the disk for `.env`, `*.pem`, `id_rsa`, `.aws/credentials`, `.npmrc`, `.docker/config.json`, `gh/hosts.yml`, `.kube/config`, `.git-credentials` and uploads them | Plaintext is just sitting there | **Discovery** finds these files. **Vault import** removes the plaintext. **Decoy files** catch the sweep. **Read tripwire** + **mass-read detection** raise a Critical incident and recommend which keys to rotate. |
| Malicious package `postinstall` reads `.env` in the project folder | The file is readable | With the vault, `.env` is a stub without values; secrets exist only in the env of processes started through `clickguard run`, and only after approval. |
| Disk stolen / other Windows user / backup copied | Plaintext readable offline | Vault files are encrypted: data key wrapped with DPAPI (user scope) and, in strict mode, with a passphrase-derived key. |
| Same-user malware calls DPAPI to decrypt the vault | Possible in principle | Strict mode needs a passphrase (or Windows Hello). In standard mode, decrypt requests go through the approval broker (phase 4), which shows which program is asking. Say this limit plainly in the UI. |
| Secrets committed to git by accident | Leaks forever | Discovery flags git-tracked secret files; optional pre-commit hook (phase 4). |

**MITRE:** T1552.001 (Credentials In Files), T1552.004 (Private Keys), T1555 (Credentials from
Password Stores). Add them to `incidents::technique()`.

---

## 2. Phases

Deliver phase by phase. Each phase must build, pass tests and be usable on its own. Stop after
each phase and write a short summary of what changed (files, commands, how to try it).

### Phase 1 — Discovery and Secrets page (read-only plus ACL fix)

**Engine: new `src/secrets/` module** (`mod.rs`, `discover.rs`, `patterns.rs`).

- **Scan roots** (configurable, saved in `secrets.json` in `store::data_dir()`):
  - Default: the user profile's `source`, `repos`, `Projects`, `projects`, `dev`, `code`, `Desktop`, `Documents`, `Downloads`.
  - Plus every fixed drive's top-level folders named like `Project*`, `dev`, `src`, `code`, `repos`.
  - The user can add or remove roots.
- **Skip** `node_modules`, `.git` (but read `.git/config` to know if a folder is a repo), `target`, `dist`, `build`, `.next`, `.venv`, `venv`, `__pycache__`, `vendor`, `AppData` (except the known credential paths below), and Windows/Program Files.
- **Limits:** depth 8, files ≤ 1 MiB, and a time budget (stop after about 20 s, report "partial").
- **Files of interest:**
  - **Project files:** `.env`, `.env.*` (except `.env.example`, `.env.sample`, `.env.template`, which are reported only if they contain real-looking secrets), `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa`, `id_ed25519` (private keys without a passphrase are High), `credentials.json`, `service-account*.json`, `terraform.tfvars`, `secrets.*`, `appsettings.*.json` with connection strings, `local.settings.json`.
  - **Well-known user files:** `%USERPROFILE%\.aws\credentials`, `.azure\`, `.config\gcloud\` (application default credentials), `.docker\config.json` (inline `auths`), `.npmrc` / `.yarnrc.yml` (`_authToken`), `.pypirc`, `.git-credentials`, `.config\gh\hosts.yml`, `.kube\config`, `.ssh\` private keys, `.netrc`.
- **Secret patterns (`patterns.rs`):** a table of `{id, name, regex, severity}`:
  - AWS access key `AKIA…`/`ASIA…` plus a secret near it
  - GitHub `ghp_`/`gho_`/`ghs_`/`github_pat_`
  - GitLab `glpat-`
  - Slack `xox[abpr]-`
  - Stripe `sk_live_` / `rk_live_` (`sk_test_` is Low)
  - OpenAI `sk-` / `sk-proj-`
  - Anthropic `sk-ant-`
  - Google API `AIza…`
  - Twilio `SK…`
  - SendGrid `SG.`
  - npm `npm_`
  - private key blocks (`-----BEGIN … PRIVATE KEY-----`)
  - JWTs
  - DB URLs with a password (`postgres://user:pass@`, `mongodb+srv://…:…@`, `mysql://`, `redis://:pass@`)
  - Generic `*_SECRET`/`*_TOKEN`/`*_KEY`/`PASSWORD` = high-entropy value (Shannon entropy ≥ 3.5, length ≥ 16) as Medium

  Never report placeholders (`changeme`, `xxx`, `your-key-here`, `<…>`, `${…}`, empty values).
- **Per file:** path, project root (nearest folder with `.git`/`package.json`/`Cargo.toml`/`pyproject.toml`), kind, list of `{key_name, pattern_id, severity, masked}`, whether git **tracks** it (`git ls-files --error-unmatch`, via `util::quiet`) and whether `.gitignore` covers it (`git check-ignore`), last modified, ACL state (inherits broad access?), and an overall risk.
  - **Critical:** tracked by git with a live secret.
  - **High:** a live cloud/payment key or an unprotected private key.
  - **Medium:** everything else.
- **Restrict access:** set the file's ACL to the current user + SYSTEM + Administrators only, with no inheritance (`icacls <file> /inheritance:r /grant:r "%USERNAME%:F" SYSTEM:F Administrators:F` via `util::quiet`, or the Win32 API). Back up the old ACL (`icacls /save`) so it can be undone. The UI must say this stops other accounts and some sandboxed apps, **not** malware running as you.
- **Events:** log one `secrets` event per scan (counts only). Do not create incidents for discovery findings. They show on the Secrets page and in `scan.rs` findings as `area: "secrets"` (Medium/High, fix = "Protect with ClickGuard Vault" link, not auto-fixed by `clean`).
- **CLI:** `clickguard secrets scan [--json] [--root <dir>]`.
- **Tauri:** `secrets_scan`, `secrets_roots_get`, `secrets_roots_set({roots})`, `secrets_restrict({path})`, `secrets_unrestrict({path})`, `secrets_ignore({path})` (stored in `secrets.json`).

**UI: new page `Secrets`** (`app/ui/src/pages/Secrets.tsx`):
- Nav entry with lucide `KeyRound`, placed after Network; badge = Critical + High files.
- **Stat tiles:** plaintext secret files, Critical (git-tracked), protected projects (0 in phase 1), last scan.
- **Findings table** (same patterns as Processes):
  - Columns: risk badge, file (path in mono with project name), kind, secrets found (count + first key names), git state chip (Tracked / Ignored / Not ignored), ACL chip.
  - Filters (Needs action / All / Git-tracked / Keys), search, sort.
- **Row drawer:** key list with masked values and pattern names, "Why this is risky" in plain words, actions:
  - Restrict access
  - Show file (`reveal_path`)
  - Ignore
  - Protect with Vault (disabled until phase 2, with a "coming in phase 2" note only in dev)
- **Settings panel:** scan roots list with add/remove.
- Mock data in `lib/mock.ts` for `pnpm web:dev`, with fake masked values only.

**Tests:** pattern hits and misses (placeholders, examples, `${VAR}`), entropy rule, skip dirs, `.env.example` handling, masking (never more than the first 4 and last 4 chars, and never more than 25% of the value).

### Phase 2 — Encrypted vault and `clickguard run`

**Crypto** (`src/secrets/vault.rs`):
- Crates: `chacha20poly1305` (XChaCha20-Poly1305), `argon2` (Argon2id; m=64 MiB, t=3, p=1), `zeroize`, `rand_core`/`getrandom`.
- DPAPI: `windows-sys` features `Win32_Security_Cryptography` (`CryptProtectData`/`CryptUnprotectData`, user scope, `CRYPTPROTECT_UI_FORBIDDEN`, with a fixed app entropy blob).
- Each project has a random 32-byte **data key**. Vault file `%LOCALAPPDATA%\clickguard\vault\<project_id>.cgv` holds:
  ```json
  {
    "v": 1,
    "project_id": "…",
    "name": "…",
    "root": "…",
    "mode": "standard|strict",
    "wrapped_dpapi": "…",
    "wrapped_pass": null | { "salt": "…", "nonce": "…", "ct": "…" },
    "nonce": "…",
    "ct": "…",
    "created": "…",
    "updated": "…"
  }
  ```
  `ct` = AEAD of the JSON map `{KEY: value, …}` plus the original file layout (comments, order) so restore is exact. AAD = `project_id` + `v`. Write atomically (temp file + rename) with a user-only ACL on the vault folder.
- **standard** mode: the DPAPI-wrapped key is enough. **strict** mode: both wraps are needed (unwrap the DPAPI layer, then the passphrase layer), so a same-user process can't decrypt without the passphrase.
- Unlocked data keys live **only** in the process that unlocked them, with an idle auto-lock (default 15 min, configurable 5/15/60/never-in-session) and lock on Windows lock (`WTSRegisterSessionNotification`; optional, may come in phase 4).

**Import** (`clickguard secrets import <path> [--strict]`, UI "Protect with Vault"):
1. Parse the `.env` (dotenv syntax: `KEY=value`, quotes, `export `, multiline quoted values, comments).
2. Encrypt it into a new project vault (or merge into an existing project for the same root, asking about conflicting keys).
3. Replace the file with a **stub**:
   ```
   # This project's secrets are protected by ClickGuard Vault.
   # Start your app with:  clickguard run -- <command>
   # Restore the plaintext file: clickguard secrets restore
   ```
   No values. Keep the file name so tools that require the file still find it.
4. Ensure `.env*` is in the project's `.gitignore` (append if missing, and tell the user).
5. Overwrite-then-delete the old plaintext. The UI note says SSDs and backups may keep copies, so rotate keys that were ever committed or synced.
6. Write `.clickguard.json` in the project root: `{ "project_id": "…" }` (no secrets). Add it to `.gitignore` too.
7. Log a `secrets` event (key names only).

**Restore** (`clickguard secrets restore [<project>]`): write the original file back exactly and keep the vault (or `--delete-vault`).

**Run** (`clickguard run [--project <id>] [--only K1,K2] [--mount .env] -- <cmd> [args]`):
- Find the project from `.clickguard.json` in the cwd or its parents.
- Unlock: standard = DPAPI; strict = prompt for the passphrase on the console (no echo), unless the app broker is unlocked (phase 4).
- Spawn `<cmd>` with the secrets added to its environment (do **not** use `util::quiet` here: the user wants to see the program; inherit stdio). Pass through the exit code and Ctrl+C.
- `--mount <file>`: for tools that insist on reading a file (docker compose `env_file`, some frameworks):
  - write a dotenv file with a user-only ACL to that path for the life of the child, then delete it;
  - delete leftovers from crashed runs on the next start (track mounts in `secrets.json`);
  - say in the docs that this reopens a short window.
- Log one `secrets` event per run: project, command name (not args), key count, pid.

**Manage** (CLI + Tauri): `secrets_projects`, `secrets_keys({project})` (names + masks), `secrets_reveal({project, key})` (one value, needs unlocked, logged), `secrets_set({project, key, value})`, `secrets_delete({project, key})`, `secrets_import({path, strict})`, `secrets_restore({project, deleteVault})`, `secrets_lock`, `secrets_unlock({project, passphrase?})`, `secrets_settings_get/set` (auto-lock minutes).

**UI:**
- "Vault" section on the Secrets page: project cards (name, root, mode chip Standard/Strict, key count, last used, locked/unlocked with countdown).
- Project drawer:
  - key table with masked values; Reveal (eye) shows the value for 20 s; Copy puts it on the clipboard and clears it after 30 s (only if the clipboard still holds it); add/edit/delete key
  - the "How to run" snippet `clickguard run -- npm run dev` with a copy button
  - access log (recent runs and reveals)
  - Restore plaintext (confirm dialog, danger)
- Unlock dialog for strict projects.
- "Protect with Vault" on discovery rows becomes live: confirm dialog explains the stub, `.gitignore` and rotation advice.
- A top-bar pill "Vault unlocked · 12:34" only while something is unlocked, with a Lock-now button.

**Tests:**
- vault round trip
- wrong passphrase
- tampered ciphertext / AAD → error
- dotenv parse/serialize round trip (comments, quotes, multiline, `export`)
- stub detection (importing a stub is refused)
- `run` env injection (spawn a tiny test child that prints whether a var is set, never its value)
- masks
- no value appears in `Debug`/log output (assert on a captured log line)

### Phase 3 — Watch: decoys, read tripwire, mass-read detection, incidents

- **Decoy (honeytoken) files** (opt-in, on by default when the vault has been used once):
  - Create believable bait such as `%USERPROFILE%\Documents\dev-backup\.env` and `%USERPROFILE%\source\old-api\.env.production`, holding obviously fake values built at runtime (the AWS example key, `sk_live_` + a ClickGuard marker).
  - No legitimate program has a reason to open these. Track them in `secrets.json`.
- **Read tripwire on secret files**, reusing `tripwire.rs` (SACL audit, Security event 4663, admin only):
  - Add `tripwire::Target`s for decoys, discovered plaintext secret files (Critical/High only, capped at 200) and well-known credential files.
  - Keep the existing tripwire targets separate: add a `kind` field (`browser` | `secret` | `decoy`).
- **Reader policy for `secret` targets** (decoys: any non-system reader is Critical):
  - **Ignore:** verified-signed editors/IDEs/dev tools in trusted locations: VS Code, Visual Studio, JetBrains, Notepad++, git, node/npm/pnpm/yarn, python, cargo, docker, the aws/az/gcloud/gh CLIs. Use exact name + valid signature + signer substring, the same as `owner_ok`. Also ignore Windows Search indexer, Defender and backup agents (`SYSTEM_READERS` rules).
  - **High:** an unsigned reader, a reader from a user-writable folder (Temp/Downloads/AppData), a script host (`wscript`, `cscript`, `mshta`, `powershell` with a hidden window or encoded command), or any process with a High+ network verdict in `net::recent` within ±2 min.
  - **Critical (stealer sweep):** one process reads ≥ 3 distinct secret files from ≥ 2 different projects within 60 s, **or** touches any decoy. This holds even when the reader is a signed tool such as node: a sweep is malicious no matter what runs it. Kill and block it if `guard::KILL` is on, the same as the browser tripwire.
- **Events:** `log_event_meta("secrets", sev, …, EventMeta { kind: "secret-read", pid, process, path, target: "<file> (<key names>)", action, … })`.
- **Incidents** (`incidents.rs`):
  - map `secret-read` to T1552.001 (T1552.004 for key files) in `technique()`;
  - title "Secret files read by <program>";
  - attack-path targets show the file names;
  - asset kind `secret` with a note "Treat these keys as exposed";
  - recommendation steps add **"Rotate: AWS_SECRET_ACCESS_KEY, STRIPE_KEY …"** (names from the read files; vault projects list their key names too). Add a "Rotation checklist" card on the incident with one checkbox per key, kept in `incidents.json`.
- **UI:**
  - Secrets page "Watch" panel: decoys on/off, watched files count, last secret read, a "Needs admin" banner.
  - The Protection page lists "Secret files" as a protection layer.

**Tests:** reader policy table, sweep detector (synthetic events), decoy content generation
(no real-looking literals in source), technique mapping, rotation list built from key names.

### Phase 4 — Hardening extras (each optional; do them in this order)

1. **Approval broker:**
   - The running app (guard process) serves a named pipe `\\.\pipe\clickguard-vault-<user SID>`, with a DACL for the current user only and `PIPE_REJECT_REMOTE_CLIENTS`.
   - `clickguard run` asks the broker for secrets instead of decrypting itself.
   - The broker identifies the client (`GetNamedPipeClientProcessId` → path, signature, parent chain) and the command to be run, then shows an approval toast/dialog: "`npm run dev` in `my-api` wants 12 secrets — Allow once / Always for this command / Deny".
   - Remembered approvals are keyed by (project, command path + args hash, parent program). Denials are logged as Medium.
   - If the broker isn't running, fall back to phase 2 behaviour.
2. **Windows Hello unlock** for strict projects: `windows` crate `Security::Credentials::UI::UserConsentVerifier`. Fall back to the passphrase.
3. **Lock on Windows lock/sleep** (`WTSRegisterSessionNotification`, power events).
4. **Pre-commit hook:** `clickguard secrets hook install` writes `.git/hooks/pre-commit`, which runs `clickguard secrets scan --staged` and blocks commits containing live secret patterns (bypass with `git commit --no-verify`, said in the message).
5. **Clipboard hygiene** for vault copies: set the `ExcludeClipboardContentFromMonitorProcessing` and `CanIncludeInClipboardHistory = 0` formats so Windows clipboard history and cloud clipboard don't keep secrets. Our own clipboard guard must ignore copies made by the vault.

---

## 3. Where things go

| Area | Files |
|---|---|
| Engine | `src/secrets/{mod,discover,patterns,vault,dotenv,run,watch,broker}.rs`; `pub mod secrets;` in `src/lib.rs` |
| CLI | `src/main.rs`: `Secrets { scan, import, restore, list, get, set, rm, lock, hook }` and a top-level `Run { project, only, mount, cmd }` (`clickguard run -- …`) |
| Integration | `scan.rs` (area `secrets` findings), `tripwire.rs` (target kinds), `incidents.rs` (technique, titles, rotation), `guard.rs` (start the watch and broker threads) |
| Tauri | `app/src-tauri/src/main.rs`: new commands registered in `generate_handler!` |
| UI | `pages/Secrets.tsx`, `lib/types.ts`, `lib/ipc.ts`, `lib/mock.ts`, `components/Shell.tsx` (NAV + vault pill), `pages/Incidents.tsx` (rotation checklist), `pages/Protection.tsx` (layer) |
| Docs | Update `docs/HANDOFF.md`: section 3 (state), section 5 (new module), section 6 (CLI), section 7 (commands, page). |

## 4. Acceptance checklist (run before you say you're done)

- [ ] `cargo test -p clickguard` passes. New tests cover every item listed under each phase.
- [ ] `cargo clippy -p clickguard` adds no new warnings. `pnpm check` and `pnpm web:build` pass.
- [ ] `rg -n "sk_live_[A-Za-z0-9]{10}|ghp_[A-Za-z0-9]{30}|AKIA[A-Z0-9]{16}" --glob '!*.md'` finds nothing except `AKIAIOSFODNN7EXAMPLE`.
- [ ] Manual, in a throwaway folder `C:\cg-test\demo-api` holding a `.env` with fake values:
  1. `clickguard secrets scan` lists it.
  2. Import turns it into a stub and writes the vault file.
  3. `clickguard run -- node -e "console.log(!!process.env.DEMO_KEY)"` prints `true`.
  4. `type .env` shows the stub only.
  5. Restore gives back the identical file (compare hashes).
- [ ] `events.jsonl` contains key names but no values (search the file for each fake value).
- [ ] Phase 3, as admin with decoys on: `type "%USERPROFILE%\Documents\dev-backup\.env"` from a script in `%TEMP%` creates a Critical incident with the rotation checklist.
- [ ] The UI works in dark and light mode, in all three themes, at 1040×680 and 1280×820, keyboard reachable, with no value visible without Reveal.

Report at the end: files changed, new commands, test count, anything skipped or not verified, and
known limits.
