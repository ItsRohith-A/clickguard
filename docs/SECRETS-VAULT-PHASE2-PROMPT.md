# Task: Secret Vault — phase 1 review fixes, then phase 2 (encrypted vault + `clickguard run`)

Phase 1 (discovery and the Secrets page) was reviewed. It works: 31 tests pass, no secret values leak
into output, JSON or logs, and the UI follows the rules. Do the fixes in **Part A** first, then
build **Part B**.

The full design is still `docs/SECRETS-VAULT-PROMPT.md`. Its **section 0 (Rules)** applies to all
of this work: no network, never log or return secret values, fake test tokens built at runtime,
no secrets on command lines, `util::quiet` for console programs, theme tokens only, and **do not
commit or push**.

---

## Part A — Phase 1 fixes (do these first)

### A1. Restrict/unrestrict/ignore accept any path (medium, security)

**Where:**
- `app/src-tauri/src/main.rs`: `secrets_restrict`, `secrets_unrestrict`, `secrets_ignore`
- `src/secrets/discover.rs`: `restrict_file` (~line 798), `unrestrict_file` (~839), `ignore_path` (~222)

**Problem:** these commands take any path from the UI. When the app runs as administrator, they
can strip the inherited ACL from, or `icacls /reset`, any file on the PC (system files included).

**Fix:**
- Keep the set of file paths from the most recent scan in a process-wide
  `static LAST_SCAN: LazyLock<Mutex<HashSet<String>>>` (lowercased), filled at the end of
  `scan_with_options`. Also persist it in `secrets.json` (`last_scan_paths`), so it survives an
  app restart.
- `restrict_file`, `unrestrict_file` and `ignore_path` must:
  1. canonicalize the path;
  2. reject paths that aren't in that set (`"not a file from the last secret scan"`);
  3. reject anything under the Windows folder or Program Files (`util::windows_dir`,
     `util::program_files_dirs`, `util::under`).
- `unrestrict_file` may also accept a path that has an entry in `acl_backups`.
- **Tests:**
  - a path outside the scan set is refused;
  - `C:\Windows\win.ini` is refused even if injected into the set;
  - a scanned temp file is accepted.

### A2. Unbounded parallel `icacls` (medium)

**Where:** `scan_with_options`, the `std::thread::scope` block (~line 994).

**Problem:** one thread and one `icacls.exe` process per found file, all at once. With hundreds of
files that is hundreds of processes in parallel.

**Fix:** process files in chunks of at most 8 concurrent `inspect_acl` calls (the same pattern as
`util::signatures`, which uses 4 workers). Keep result order aligned with `found`.

### A3. Scan & Clean slowed down (low)

**Where:** `src/scan.rs` `fn secrets` (~line 75).

**Problem:**
- It runs a fresh 5 s discovery on every full scan.
- After the walk budget, the git and ACL checks run with no time limit, so Scan & Clean gets
  noticeably slower.
- A full default scan on the owner's PC takes 20 s and hits the budget.

**Fix:**
- Cache the last full `SecretScan` in `secrets.json` (`last_scan`, without masked values is fine;
  key names, risk, git state and path are enough), with its timestamp.
- `scan.rs` uses the cached result if it is newer than 24 h. Otherwise it runs
  `scan_with_options(None, 5 s, false)` with `skip_acl: true` (add that option; ACL isn't needed
  for findings).
- If the cached or new result is partial, add one Low finding: "Secret scan was partial; open
  Secrets for a full scan".
- Make the total budget cover git and ACL too: stop starting new git/icacls work after the budget
  and mark those files `AclState::Unknown` / `GitState::NotGit` with `partial = true`.

### A4. Skip list too broad (low)

**Where:** `SKIP_DIRS` (~line 25).

**Problem:** `windows`, `program files`, `program files (x86)`, `programdata`, `$recycle.bin` and
`system volume information` are skipped at **every** depth. Flutter, Electron and React Native
projects have a `windows\` folder, so their secrets are never scanned.

**Fix:** split the list:
- `SKIP_ANYWHERE`: the build and dependency dirs.
- `SKIP_AT_DRIVE_ROOT`: the system dirs. These are skipped only when the parent is a drive root
  (`C:\`).

Keep `appdata` skipped anywhere except the well-known files. **Test:** `proj\windows\.env` is found,
`C:\Windows` is skipped.

### A5. Locale-dependent ACL logic (low)

**Where:** `inspect_acl` (~line 718), `current_user_identities`, `unrestrict_file`.

**Problem:**
- Principals are matched by English names (`nt authority\system`, `builtin\administrators`). On a
  German or French Windows every file shows **Broad access**.
- `unrestrict_file` checks for the English text "Successfully processed 1 files". On other
  languages it always falls back to `/reset`, which loses the user's original ACL.

**Fix:**
- Read the ACL with the Win32 API instead of parsing `icacls` text:
  - `GetNamedSecurityInfoW` (`windows-sys` features `Win32_Security`,
    `Win32_Security_Authorization`);
  - walk the DACL;
  - compare SIDs: `S-1-5-18` (SYSTEM), `S-1-5-32-544` (Administrators) and the current user's SID
    from `GetTokenInformation(TokenUser)`;
  - read the `INHERITED_ACE` flag;
  - treat `S-1-1-0` Everyone, `S-1-5-11` Authenticated Users, `S-1-5-32-545` Users and other
    users' SIDs as broad. `S-1-3-0` CREATOR OWNER is not broad.
- Grant the current user by SID in `restrict_file`: `*S-1-5-21-…:F`, so the `whoami` text isn't
  needed.
- In `unrestrict_file`, judge `/restore` success by the exit code only.

### A6. UTF-16 files skipped silently (low)

**Where:** `read_sensitive_file` (~line 385).

**Problem:** Windows tools (PowerShell `Out-File`, Notepad "Unicode") save `.env` as UTF-16, and
these files are dropped.

**Fix:** if the bytes start with a BOM `FF FE` or `FE FF`, decode them as UTF-16 LE/BE. Strip a
UTF-8 BOM `EF BB BF`. Run the NUL check only for files without a UTF-16 BOM. **Test:** a UTF-16 LE
`.env` with a fake secret is found.

### A7. "Inherited" shown as a warning (low)

**Where:** `app/ui/src/pages/Secrets.tsx` ACL chip, `case "inherited"` (~line 441).

**Problem:** inherited permissions that contain only you, SYSTEM and Administrators are normal, but
the chip is amber. Broad access is the only real warning.

**Fix:** show Inherited as a neutral chip (`bg-fg/[0.06] text-muted-foreground`), with a tooltip
"Same permissions as its folder: you, SYSTEM and Administrators".

### A8. Handoff not updated

Add phase 1 and Part A to `docs/HANDOFF.md`:
- section 3: uncommitted work
- section 5: new `secrets` module
- section 6: CLI `secrets scan`
- section 7: Tauri commands and the Secrets page

Update the test count.

---

## Part B — Phase 2: encrypted vault and `clickguard run`

Build **Phase 2** exactly as described in `docs/SECRETS-VAULT-PROMPT.md` → section 2 → "Phase 2".
Summary and extra details:

### B1. Crates and features
- **New crates:** `chacha20poly1305` (XChaCha20-Poly1305), `argon2` (Argon2id: m=64 MiB, t=3, p=1),
  `zeroize` (with `derive`), `rand_core` with `getrandom` (OS RNG).
- **Replace** the hand-written `SensitiveText` zeroing with `zeroize::Zeroizing<String>`. Keep the
  `Debug` = `"***"` behaviour, for example a newtype around `Zeroizing<String>`.
- **windows-sys features:** `Win32_Security_Cryptography` (`CryptProtectData`,
  `CryptUnprotectData`, `CRYPTPROTECT_UI_FORBIDDEN`), plus `Win32_System_Memory` for `LocalFree` of
  DPAPI output.
- **Console passphrase prompt:** `rpassword` (no echo).

### B2. Modules
Create these under `src/secrets/`:

| File | Contents |
|---|---|
| `dotenv.rs` | Parse and serialize that keeps comments, blank lines, order, `export `, single/double quotes, escaped `\n` in double quotes, and multiline double-quoted values. Round trip must be byte-identical for files ClickGuard didn't edit. |
| `vault.rs` | Vault file format, key wrapping, encrypt/decrypt, atomic write, unlock cache with idle auto-lock. |
| `run.rs` | `clickguard run`. |
| `import.rs` | Import, stub writing, `.gitignore` update, `.clickguard.json`, restore. |

### B3. Vault file
Path: `%LOCALAPPDATA%\clickguard\vault\<project_id>.cgv`. The format is in the main prompt.

- `project_id` = 16 random bytes, hex.
- Plaintext inside the AEAD: `{ "entries": [{key, value}], "layout": <dotenv layout>, "source_name": ".env" }`.
- AAD = `"clickguard-vault-v1:" + project_id`.
- **Vault folder:** create it with a user-only DACL (reuse the A5 SID helpers).
- **Writes:** temp file in the same folder, `FlushFileBuffers`, `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`.
- **Modes:**
  - **standard:** data key wrapped by DPAPI (user scope, entropy `b"clickguard-vault-v1"`).
  - **strict:** DPAPI wrap of `(data key XOR Argon2id(passphrase, salt))`, plus a verifier, so a
    wrong passphrase gives "wrong passphrase", not garbage.

### B4. Import / stub / restore
- **Import** (`secrets_import({path, strict, passphrase?})`; CLI `clickguard secrets import <path> [--strict]`):
  - Accepted files: `.env` and `.env.*` (not examples).
  - Refuse stubs (`STUB_MARKER`), files over 1 MiB, and paths that aren't in the last scan set
    (A1) unless the CLI is given the path explicitly.
- **Project root:** reuse `find_roots`. If a vault already exists for this root (`.clickguard.json`
  present), merge into it. On conflicting keys the UI asks "Keep vault / Use file" per key (CLI:
  `--prefer file|vault`, default vault).
- **Stub:** the text from the main prompt. Then:
  - append `.env*` (keeping `!.env.example`) and `.clickguard.json` to `.gitignore` if git is
    used and they aren't ignored;
  - report what was added.
- **Delete the old plaintext:** overwrite it once with zeros of the same length, flush, then write
  the stub. The UI states the SSD/backup caveat and tells the user to rotate keys if the file was
  git-tracked (the scan knows).
- **Restore** (`secrets_restore({project, deleteVault})`; CLI `clickguard secrets restore [--delete-vault]`):
  - writes the original layout back, byte-identical if unchanged since import;
  - requires unlock in strict mode.

### B5. `clickguard run`
`clickguard run [--project <id>] [--only K1,K2] [--mount <file>] -- <cmd> [args…]`

- **Project lookup:** `.clickguard.json` in the current folder or a parent, else `--project`, else a
  clear error.
- **Unlock:**
  - standard: DPAPI;
  - strict: `rpassword` prompt; three wrong tries exit with code 1 and log a Medium `secrets`
    event.
- **Spawn:** use `std::process::Command::new(cmd)` with inherited stdio (not `quiet`), then
  `envs(...)`. Resolve `npm`/`pnpm`/`yarn` `.cmd` shims on Windows (try `cmd`, then `cmd.cmd`,
  `cmd.exe` on PATH). Forward Ctrl+C (`SetConsoleCtrlHandler` that ignores it in the parent;
  the child gets it from the console). Exit with the child's exit code.
- **Process env wins over the file:** frameworks such as Next.js and Vite read `.env` themselves,
  but the stub has no values and real env vars take precedence, so it works. Say so in the
  Secrets page "How to run" text.
- **`--mount <file>`:**
  - Refuse if the target exists and isn't a ClickGuard stub or mount.
  - Write the dotenv with a user-only DACL. Record it in `secrets.json` (`mounts: [{path, pid, started}]`).
  - On child exit, put the stub back.
  - On every `run` and at guard start, restore stubs for mounts whose pid is gone.
- **Event:** one `secrets` event per run (`kind: "secret-use"`, process = command file name,
  target = project name, `rules` = key names). Never the args, never values.

### B6. Unlock cache and auto-lock (app side)
- The Tauri app keeps unlocked data keys in a `Mutex<HashMap<project_id, (Zeroizing<[u8;32]>, Instant)>>`.
- Idle timeout from settings (5/15/60 min, default 15) is checked by a 30 s ticker; locking
  zeroizes the key.
- `secrets_lock` locks everything.
- The CLI doesn't share this cache yet (that's phase 4's broker). The CLI unlocks per run.

### B7. Tauri commands
`secrets_projects`, `secrets_keys({project})` (names + masks + updated time), `secrets_reveal({project, key})`, `secrets_set({project, key, value})`, `secrets_delete({project, key})`, `secrets_import({path, strict, passphrase})`, `secrets_restore({project, deleteVault})`, `secrets_unlock({project, passphrase})`, `secrets_lock`, `secrets_settings_get`, `secrets_settings_set({autoLockMinutes})`.

- `secrets_reveal` is the **only** command that returns a value. It logs a `secrets` event (key
  name only) and works only while unlocked.
- Passphrases arrive as strings from the webview. Move them into `Zeroizing` immediately and never
  log them.

### B8. UI (`pages/Secrets.tsx`)
- **"Vault" section above the findings:**
  - project cards: name, root, Standard/Strict chip, key count, last used, and a Locked/Unlocked
    chip with an icon + word and the countdown;
  - an empty state explaining the vault, with a "Protect a file" hint.
- **Project drawer:**
  - key table with masked values;
  - Reveal (eye icon) shows the value for 20 s, then re-masks;
  - Copy puts it on the clipboard and clears it after 30 s, only if the clipboard still holds that
    value (use the existing clipboard path in Rust, or `navigator.clipboard` plus a backend clear
    command);
  - add/edit/delete key (the value input is `type="password"` with a show toggle);
  - "How to run" snippet with a copy button;
  - access log (from `recent_events`, filtered to this project);
  - Restore plaintext (danger confirm).
- **"Protect with Vault"** on discovery rows and in the Scan & Clean finding becomes live. The
  confirm dialog explains the stub, the `.gitignore` change, Standard vs Strict (with a passphrase
  field and its confirmation for strict) and the rotation advice.
- **Top bar:** a pill "Vault unlocked · mm:ss" with Lock now, shown only while something is
  unlocked.
- **`lib/mock.ts`:** add demo projects and fake masked keys.

### B9. Tests (Rust)
- Vault round trip in standard and strict mode.
- Wrong passphrase gives a clear error.
- A flipped ciphertext byte fails; a changed `project_id` (AAD) fails.
- dotenv round trip (comments, quotes, `export`, multiline, CRLF); `.gitignore` append idempotent.
- Importing a stub is refused.
- `run`: spawn the test binary's helper mode (or `cmd /c if defined DEMO_KEY (echo set)`) and assert
  "set" without ever printing the value; `--only` filters.
- Mount cleanup restores the stub after a simulated dead pid.
- Capture a log line around a `reveal` and assert the value isn't in it.
- Masks never exceed 25% / 8 characters.

## Acceptance checklist
- [ ] All Part A fixes done, each with its test where listed.
- [ ] `cargo test -p clickguard`, `cargo clippy -p clickguard` (no new warnings), `pnpm check` and
      `pnpm web:build` all pass.
- [ ] `rg -n "sk_live_[A-Za-z0-9]{10}|ghp_[A-Za-z0-9]{30}|AKIA[A-Z0-9]{16}" --glob '!*.md'`
      finds only `AKIAIOSFODNN7EXAMPLE`.
- [ ] Manual, in `C:\cg-test\demo-api`, holding a `package.json` and a `.env` with fake values:
  1. Run `clickguard secrets scan --root C:\cg-test`.
  2. `clickguard secrets import C:\cg-test\demo-api\.env`: `.env` becomes the stub, `.gitignore`
     is updated and the vault file exists.
  3. `clickguard run -- node -e "console.log(!!process.env.DEMO_KEY)"` prints `true`.
  4. `--mount .env -- cmd /c type .env` shows the values, and afterwards `.env` is the stub again.
  5. `clickguard secrets restore`: the original file is byte-identical (compare `certutil -hashfile`
     before and after).
  6. Repeat in strict mode: a wrong passphrase is refused.
- [ ] `events.jsonl` contains key names but none of the fake values (search for each one).
- [ ] UI: dark/light, all three themes, 1040×680 and 1280×820, keyboard reachable, no value
      visible without Reveal, and the pill disappears after Lock now.

Report at the end: files changed, new commands, test count, anything skipped or not verified, and
known limits.
