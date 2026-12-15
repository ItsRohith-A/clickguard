# Task: Complete UI revamp of the ClickGuard desktop app

Rebuild the frontend of **ClickGuard**, a Windows security app (Tauri 2 + Rust backend), from scratch. Use the **same frontend stack and design language as the Overlay project** at `D:\New folder (2)\overlay\apps\desktop`. Read that project first; it is the reference for structure, components and visual style. **Do not change the Rust code in `src/` or `app/src-tauri/src/`.** The backend API below is fixed.

## What the app is

ClickGuard sits on top of Microsoft Defender and closes gaps it leaves open:

- **Clipboard guard**: blocks "fake CAPTCHA / ClickFix" attacks, where a website tells you to paste a command into Win+R or PowerShell. It also detects crypto-address swapping (clippers).
- **Process guard**: kills malicious PowerShell, mshta, Deno and similar chains as they start.
- **Network monitor**: shows every outbound connection by program, with domain names. It flags data being sent to Telegram bots, Discord webhooks, paste sites, tunnels and Tor, and IPs on threat-intel lists. It can block a program or IP in Windows Firewall.
- **Credential tripwire**: alerts when anything other than the owning app reads browser passwords or cookies, Discord or Telegram sessions, or crypto wallets.
- **Tamper watch**: watches proxy settings, the hosts file, root certificates, DNS servers, Defender exclusions and new services.
- **Scan & Clean**: finds traces of infection and fixes them, with a backup first.
- **Hardening**: disables the Win+R dialog, turns on PowerShell logging, and starts the app at login.

Users are ordinary people who may have just been attacked, so they may be anxious. The UI must be **calm, clear and trustworthy**: plain language, no jargon without explanation, and an obvious next action.

## Stack (copy it from Overlay)

Match the versions in `D:\New folder (2)\overlay\apps\desktop\package.json`:

- **React 19 + TypeScript (strict)**, built with **Vite 8**, using `@vitejs/plugin-react` and the React Compiler (`babel-plugin-react-compiler` through `@rolldown/plugin-babel`, exactly as in Overlay's `vite.config.ts`).
- **Tailwind CSS v4** through `@tailwindcss/vite`. Design tokens are CSS variables in `index.css`, mapped with `@theme inline`, and dark mode uses `@custom-variant dark (&:where(.dark, .dark *))`.
- **lucide-react** for icons.
- **zustand** for shared state (status polling, the guard config, the admin flag).
- **@fontsource-variable/manrope** (UI) and **@fontsource-variable/jetbrains-mono** (paths, IPs, commands, evidence, eyebrow labels). Bundle them locally; never load fonts from a CDN.
- **@tauri-apps/api** v2: `import { invoke } from "@tauri-apps/api/core"`. Do not use `window.__TAURI__`.
- Skip `streamdown` and `@streamdown/code`, since ClickGuard does not render markdown.
- `tsc --noEmit` must pass (`"check"` script), using Overlay's `tsconfig.json` options (`strict`, `noUncheckedIndexedAccess`, and so on).

### Project layout

Turn `app/` into the frontend package, mirroring Overlay's `apps/desktop`:

```
app/
  package.json          # name "clickguard-ui"; scripts dev/build/check/tauri; deps above + @tauri-apps/cli
  index.html            # <div id="root"> + /src/main.tsx
  vite.config.ts        # copy Overlay's (port 1420, strictPort, chrome110 target on Windows)
  tsconfig.json         # copy Overlay's
  src/
    main.tsx            # installTheme() before first render, then <App/>
    index.css           # tokens + surfaces (adapt Overlay's index.css)
    App.tsx             # sidebar + pages
    components/         # ui.tsx (Button, IconButton, TextInput, TextArea, Toggle), Brand.tsx (LogoMark, ThemeSwitch), Dialog.tsx, Toast.tsx, Table.tsx
    kit.tsx             # PageHeader, IconTile, Section, Row, Switch, ToggleRow, Badge, Callout, Segmented, EmptyState, Page (adapt Overlay's settings/kit.tsx)
    lib/ipc.ts          # the ONLY module that calls invoke(); typed wrappers for every command below + errorMessage()
    lib/types.ts        # hand-written TS types for every payload below
    lib/store.ts        # zustand: status, polling (3 s, paused while document.hidden), actions
    lib/theme.ts        # copy Overlay's (system/light/dark in localStorage, key "clickguard.theme")
    lib/format.ts       # local time from RFC3339, counts, severity helpers
    pages/              # Overview, Network, Scan, Protection, Activity, Tools
  src-tauri/            # unchanged except tauri.conf.json and Cargo.toml as below
```

- Delete the old `app/ui/` folder when the new UI works.
- Root `package.json`: remove `@tauri-apps/cli` and make the scripts delegate: `"dev": "pnpm --dir app tauri dev"`, `"build": "pnpm --dir app tauri build"`, `"check": "pnpm --dir app check"`, `"tauri": "pnpm --dir app tauri"`. Root `.gitignore`: add `/app/node_modules` and `/app/dist`.

### Tauri config changes (the only allowed edits under `app/src-tauri/`)

`app/src-tauri/tauri.conf.json`:
- `build`: `"beforeDevCommand": "pnpm dev"`, `"devUrl": "http://localhost:1420"`, `"beforeBuildCommand": "pnpm build"`, `"frontendDist": "../dist"`. Remove `withGlobalTauri`.
- Keep the window (`label: "main"`, 1120×760, `visible: false`; Rust shows it) and add `"minWidth": 900, "minHeight": 600`.
- CSP: `default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; script-src 'self'; connect-src 'self' ipc: http://ipc.localhost`

`app/src-tauri/Cargo.toml`: remove `"custom-protocol"` from the `tauri` features. It was forced on so the old no-build UI survived the "Restart as administrator" relaunch. With Vite, `tauri build` adds it automatically, and dev needs the dev server for HMR. Because of this, in dev the elevated relaunch has no dev server, so **test admin features by running `pnpm dev` from an elevated terminal**, or with a `pnpm tauri build --debug` exe.

## Design language (follow Overlay, adapted for security)

Study these Overlay files and reuse their patterns and quality bar:
- `src/index.css`: token system, light `:root` and `.dark`, `surface-card`, `surface-sidebar`, `eyebrow`, elevation, the `--highlight` inset, `animate-fade-up`, the in-page `[data-tip]` tooltips, `prefers-reduced-motion`.
- `src/settings/Settings.tsx`: sidebar with a logo, grouped nav with eyebrow group labels, the active item as a raised card with a coloured icon, and a status area at the bottom.
- `src/settings/kit.tsx` and `src/components/ui.tsx`: PageHeader with IconTile, Section cards with hairline-divided Rows, Switch, Badge, Callout, Segmented, EmptyState and Button variants.

Rules carried over from Overlay:
- Components never use raw hex, white or black. Use tokens only (`bg-card`, `text-muted-foreground`, `fg/5` tints, `shade/N` wells).
- Light and dark themes, plus "system". The theme switch goes in the sidebar footer, and the theme is applied before first paint so the window never flashes the wrong theme.
- Use no `title` attributes or native tooltips, `<select>` or `confirm()`. Use in-page tooltips (`data-tip`), a custom `Segmented`/`ChoiceList`/dropdown and a custom `Dialog` component. Native popups look out of place in this design.
- Manrope for the UI. JetBrains Mono for paths, IPs, ports, PIDs, commands and evidence.
- Tabular numbers for stats and times.

**Change for ClickGuard:**
- **Brand colours.** Overlay's primary is ember red, but in a security app red must mean danger only. Make `--primary` a confident shield green/teal (for example `#0f8f6a` light / `#2dd4a7` dark; tune for AA contrast) and keep a warm secondary accent. Define these semantic tokens and use them everywhere severity appears:
  - `--sev-critical` red
  - `--sev-high` orange
  - `--sev-medium` amber
  - `--sev-low` slate/blue
  - `--ok` green

  Severity must never rely on colour alone. Pair it with a label or icon.
- **Logo.** Replace Overlay's mark with a ClickGuard shield (`LogoMark`). The Overlay name, logo and website copy must not appear anywhere.
- **Window background.** The radial glow behind the window uses the primary green instead of ember.

## Hard constraints

1. **Escape all backend strings by rendering them as React text.** Process names, paths, domains, command text and event details come from untrusted sources, including malware. Never use `dangerouslySetInnerHTML`.
2. All backend calls go through `lib/ipc.ts`. Every command can reject with a plain string; show it in a toast or inline, and never fail silently. Errors that mention "Administrator" should offer **Restart as administrator**.
3. Poll `get_status` every ~3 s only while `!document.hidden`. Poll `net_connections` only while the Network page is open and not paused.
4. Closing the window hides it to the tray (Rust). Nothing to do in the UI.
5. Long actions (scan, clean, Defender scans, intel update, firewall changes) show progress and disable their button until done.
6. Keyboard accessible, with visible focus rings (`focus-visible:outline-primary`), labelled switches and WCAG AA contrast in both themes.

## Backend API (Tauri commands): exact names and argument keys

Arguments are passed as `invoke("name", { key: value })`. Severity values are always the strings `"Low" | "Medium" | "High" | "Critical"`.

### Status and guard
- `get_status()` returns:
  ```ts
  {
    guard: { running, clipboard, process, kill, network, autoblock, tripwire },   // all booleans
    guard_error: string | null,           // e.g. "another ClickGuard is already running"
    harden: { run_dialog_blocked, script_logging, autostart: string | null, is_admin },
    data_dir: string,
    last_blocked: string | null,          // last blocked clipboard command
    net: { total, suspicious, critical, processes },
    dns_live: boolean,                    // true only when running as admin
    intel: { bad_ips, bad_domains, updated: string | null, sources: { name, entries, updated: string | null, error: string | null }[] }
  }
  ```
- `set_guard({ config: { clipboard, process, kill, network, autoblock, tripwire } })` returns the guard object. Always send all six booleans. `kill` means "stop threats" as opposed to alert-only. `autoblock` means firewall-block critical connections automatically. `tripwire` needs admin.
- `relaunch_admin()` restarts the app elevated (UAC prompt).
- `open_data_dir()`

### Network
- `net_connections({ min: "Low" | "Medium" | "High" | "Critical" | null, limit: number })` returns the newest connections first:
  `{ time /*RFC3339*/, pid, process, path, remote_ip, remote_port, domain: string | null, severity: Severity | null, reasons: string[], signed: boolean | null, action: string | null }[]`
  A null severity means a normal connection. `action` is set when ClickGuard blocked or killed something.
- `firewall_list()` returns `{ n: string /*display name*/, i: string /*rule id*/ }[]`
- `firewall_block({ program: string | null, ip: string | null })` returns the rule name. Needs admin.
- `firewall_remove({ id })`
- `intel_update()` returns an object with the same shape as `status.intel`. It can take ~30 s. Show each source's `error` if it has one.

### Scan & Clean
- `run_scan()` can take 20–60 s. Returns:
  `{ malware_ran: boolean, findings: { idx, severity, area, location, reason, evidence, fix: string | null, recommended: boolean }[] }`
  - `area` is one of: `process`, `autorun`, `runmru`, `task`, `startup`, `history`, `eventlog`, `deno`, `temp`, `defender`, `tamper`, `network`.
  - `fix: null` means evidence only, with nothing to clean.
  - Pre-select the findings where `recommended` is true.
- `run_clean({ indices: number[], defender_scan: boolean })` returns:
  `{ results: { action, location, ok, error: string | null }[], backup_dir, defender_scan_ran, defender_scan_error: string | null, defender_remaining: string[], malware_ran }`
  A scan must run first (otherwise it errors with "Run a scan first.").
- `defender_status()` returns `{ status: { Av: boolean, Rtp: boolean, Age: number /*signature age in days*/ } | null, threats: { Id, Name, Sev, Ran, Res }[] }`
- `defender_scan({ kind: "quick" | "full" })` returns the threats array. This takes minutes.
- `defender_offline()` reboots the PC immediately. Danger dialog: "Defender Offline scan RESTARTS this PC immediately and scans for about 15 minutes before Windows loads. Save your work first."

### Hardening, tripwire, baseline
- `apply_harden({ run_dialog, logging, autostart })` and `revert_harden({ run_dialog, logging, autostart })` return `{ name, status: "ok" | "skip" | "fail", detail }[]`. Show a result per step.
- `tripwire_status()` returns `{ status: { enabled, admin, targets }, targets: { path, what, is_dir, owners: string[] }[] }`
- `tripwire_set({ on: boolean })` returns the number of armed stores. Needs admin.
- `accept_baseline()` saves the current proxy, root certificates, services and exclusions as known-good.

### Activity, testing, allowlist
- `recent_events({ limit })` returns the newest events first: `{ time, source, severity, summary, detail }[]`. `source` is clipboard, process, network, tripwire, tamper, clean, etc.
- `check_text({ text })` returns `{ rule, severity, why }[]`. An empty array means safe.
- `release_blocked()` puts the last blocked command back on the clipboard. Danger dialog: "Only do this if YOU wrote this command or it comes from documentation you trust. Websites that ask you to paste commands to 'verify you are human' are ALWAYS malware."
- `allowlist_get()` returns `string[]`. `allowlist_add({ domain })` and `allowlist_remove({ domain })` both return the updated list. These are trusted domains for the clipboard rules.

## Information architecture

1. **Overview**: a hero card with one big protection state ("Protected", "Partially protected" or "Not protected"), the reason and a single fix button. Then:
   - Layer cards with switches for Clipboard, Process, Network, Tripwire and Tamper.
   - "Stop threats automatically" (`kill`) and "Auto-block critical connections" (`autoblock`).
   - Defender health.
   - Network stats for this session.
   - The last 5 events.
   - A Callout when not running as admin, saying what admin unlocks (live domain names, tripwire, firewall blocks, hosts fixes) with a **Restart as administrator** button.
2. **Network**: a live connection table (time, severity badge, program, domain plus mono IP:port, reasons, actions). Include:
   - A severity Segmented filter, search, a "group by program" toggle and a pause/resume live control with a pulsing live dot.
   - Expandable rows showing the full path, signed status and PID.
   - Block program and Block IP actions, through a confirmation Dialog.
   - A firewall blocks list with Remove.
   - A threat intel card with one row per source and its own error.
   - A note when `dns_live` is false: this PC uses encrypted DNS, so domain names need admin.
3. **Scan & Clean**:
   - Empty state with a big "Scan now" button.
   - Findings grouped by severity, with checkboxes, expandable mono evidence and the fix description.
   - Clean selected, with an option to run a Defender quick scan afterwards.
   - A per-action results view with the backup folder.
   - When `malware_ran` is true, a prominent "what to do now" checklist: rotate passwords from a different device, log out all sessions, revoke API keys and tokens, and run a Defender Offline scan.
   - Defender quick, full and offline scans.
4. **Protection** (hardening): Section/Row layout for the Win+R block, PowerShell logging and start at login (apply/revert with per-step results), the tripwire (arm or disarm, with the list of protected stores) and "Accept current system as known-good".
5. **Activity**: an event timeline with source and severity filters and expandable details.
6. **Tools**: "Test a command" (a TextArea, then the verdict and the matched rules), trusted domains (add and remove), release the last blocked command, and open the data folder.

Group the sidebar like Overlay does, for example:
- "Protection": Overview, Network, Scan & Clean
- "Settings": Protection, Activity
- "Help": Tools

Show a compact protection-status pill and the admin state in the sidebar footer, next to the theme switch.

## How to run and verify

```powershell
cd D:\Project\clickguard
pnpm install --dir app
pnpm --dir app check          # tsc must pass
pnpm dev                      # = tauri dev with Vite HMR
```
- Quit any running ClickGuard from the tray first. Only one instance can run (port 47913).
- For admin features, start the terminal "Run as administrator", then `pnpm dev`.
- `pnpm build` must produce a working installer whose UI loads with no dev server.
- Check both themes, admin and non-admin, and a 900px-wide window. Long paths and domains must truncate with an in-page tooltip or wrap.
- Open devtools (right-click, then Inspect, in dev) and confirm there are no console errors or CSP violations.
- Test ugly data: a 300-character command, a path with spaces and unicode, 300 network rows, 0 findings and 40 findings.

## Done means

- Every backend command above is reachable from the UI, and none is missing compared with the old `app/ui`.
- `tsc --noEmit` is clean, there are no CSP errors, and the codebase has no `dangerouslySetInnerHTML`, `confirm()`, `<select>` or `title=`.
- It looks and feels like a sibling of the Overlay settings window (same craft, components and typography) but with ClickGuard's own green shield brand.
