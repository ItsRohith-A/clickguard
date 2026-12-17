# Development

## Requirements

- Windows 10/11 (the engine uses Win32, DPAPI, ETW, Windows Firewall and Defender)
- Rust stable (MSVC toolchain)
- Node.js 20+ and pnpm
- WebView2 runtime (ships with Windows 11)

## Commands

```powershell
pnpm install                     # once
cargo test -p clickguard         # engine tests
cargo clippy -p clickguard       # lint
pnpm check                       # TypeScript
pnpm web:dev                     # UI in a browser with demo data (lib/mock.ts)
pnpm tauri dev                   # builds app/dist, then runs the desktop app
cargo build --release            # target\release\clickguard.exe
pnpm tauri build                 # NSIS installer in target\release\bundle\nsis\
```

`pnpm tauri dev` fails with "failed to remove file … clickguard-app.exe" while an older instance
is still in the tray: quit it first (tray → Quit). An elevated instance can only be closed from
an elevated shell.

## Repository layout

```
src/                 engine + CLI (see ARCHITECTURE.md)
src/secrets/         Secret Vault
app/src-tauri/       Tauri shell: commands, tray, capabilities, icons
app/ui/              React UI (Vite root); built into app/dist (git-ignored)
  src/lib/           ipc.ts, types.ts, store.ts, theme.ts, format.ts, mock.ts (dev only)
  src/components/    ui.tsx (kit), Shell.tsx, Appearance.tsx
  src/pages/         one file per page
  src/themes/        <id>.css colour tokens + index.ts registry + README.md
docs/                project documents and agent prompts
```

## Conventions

### Engine

- **Every console child process uses `util::quiet()`** (CREATE_NO_WINDOW). Without it, the app
  opens a visible PowerShell window per call.
- **Log through `store::log_event_meta`** with an `EventMeta` (kind, pid, process, path, target,
  rules, action). Incidents read `meta`, not summary text.
- **Never log secret values.** Use `SensitiveText` / `Zeroizing`, and only key names in events.
- Anything that kills or blocks must re-check that the PID still runs the same file.
- Tests that touch state use `discover::TEST_STATE_LOCK`; under `cfg(test)` the data folder is a
  temp directory, never the real `%LOCALAPPDATA%\clickguard`.

### Test strings

Never put a real malicious URL together with a download-and-run command on a command line, in
tests or in files: Defender quarantines them (`Trojan:Win32/SuspIex`, `ClickFix`). Use
`evil-captcha.example` or `test.invalid`, build fake tokens at runtime (only the official
`AKIAIOSFODNN7EXAMPLE` literal is allowed), and pipe samples into `clickguard check` through
stdin. If Defender flags a test string, choose **Remove**, never Allow.

### UI

- Components use theme tokens (`bg-card`, `text-muted-foreground`, `text-sev-critical`, …),
  never raw hex colours.
- Severity is never colour-only: badges always carry the word (`SevBadge`). Red means danger.
- Untrusted text (process names, paths, domains, commands) is rendered as React text, never
  through `dangerouslySetInnerHTML`.
- Page sections use `Panel` (`eyebrow` = section name, `title` = its current state); stats use
  `StatTile`; filters use `Segmented`; module icons use `IconChip`.
- Every Tauri command used by the UI gets a typed wrapper in `lib/ipc.ts` and a mock in
  `lib/mock.ts`, so `pnpm web:dev` keeps working.
- Dev URL parameters: `?page=<id>` opens a page; `?theme=<id>&mode=light|dark` previews a theme.

### Themes

Colours live in `app/ui/src/themes/<id>.css` (`[data-theme="<id>"]` for light,
`[data-theme="<id>"].dark` for dark). To add one, copy an existing file, rename the id, change
the values, and add an import and an entry in `themes/index.ts`. `DEFAULT_THEME` (currently
`exon`) is applied once to users who had picked another theme before the default changed.
Token reference: `app/ui/src/themes/README.md`.

## Adding a feature, end to end

1. Engine function in `src/` with unit tests.
2. CLI subcommand in `src/main.rs` if it is useful headless.
3. Tauri command in `app/src-tauri/src/main.rs` (wrap blocking work in `blocking()`), registered
   in `generate_handler!`.
4. Type in `lib/types.ts`, wrapper in `lib/ipc.ts`, mock in `lib/mock.ts`.
5. UI in the relevant page; screenshot it with `pnpm web:dev` in dark and light.
6. Update `docs/USER-GUIDE.md` and, for design changes, `docs/ARCHITECTURE.md`.

## Checks before a commit

- `cargo test -p clickguard` and `pnpm check` pass.
- `cargo build -p clickguard-app` builds.
- No secret values or private paths in the diff.
- Commit messages have no AI attribution trailer and end with the last line of real content.

## Releasing

1. Bump `version` in `Cargo.toml`, `app/src-tauri/Cargo.toml` and `app/src-tauri/tauri.conf.json`.
2. `pnpm tauri build`; test the NSIS installer on a clean account (tray, autostart `--hidden`,
   Run as admin, uninstall).
3. Add a `CHANGELOG.md` entry and tag the commit.
4. Code signing is not set up yet; see [Roadmap](ROADMAP.md).
