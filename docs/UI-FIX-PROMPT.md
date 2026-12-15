# Task: Fix review findings in the ClickGuard UI (`app/ui/`)

A code review of the new plain-JS UI in `D:\Project\clickguard\app\ui\` found the problems below. Fix all of them.

Rules:
- Stay in plain HTML/CSS/vanilla JS. Do not change any Rust code (`src/`, `app/src-tauri/`).
- Keep escaping every backend string with `esc()` or `textContent`.
- Keep the existing look and design.

## 1. Remove the fake "Tamper watch" switch (critical: misleading security control)

**Where:** `js/dashboard.js`, the `layers` array and the `l.key === "tamper"` branch in the change handler.

**Problem:** The backend has no on/off setting for tamper watch. It always runs while the guard is running (`src/guard.rs`, `tamper_watch` thread). The current switch:
- turns off the Clipboard, Process and Network guards when switched off,
- leaves tamper watch running,
- tells the user it is paused.

**Fix:**
- Make the Tamper card status-only, with no checkbox.
- Show "Active" when `guard.running` is true and "Stopped" otherwise.
- Use the description "Checks proxy, hosts file, root certificates, DNS servers, Defender exclusions and new services every 2 minutes. Runs whenever ClickGuard is on."
- Delete the "Pause Tamper watch?" dialog.

## 2. Don't let users firewall-block Windows system programs (high)

**Where:** `js/network.js`: `renderConnectionTable` ("Block app" button), `renderGroupedConnections` ("Block program" button) and `handleFirewallBlock`.

**Problem:** One click can block `svchost.exe` (which breaks Windows Update, DNS and time sync), `MsMpEng.exe` (which stops Defender updating), `explorer.exe`, `lsass.exe` and similar programs.

**Fix:**
- Add `isProtectedSystemPath(path)`. It returns true when the lowercased path starts with `c:\windows\` or contains `\windows defender\` or `\microsoft\windows defender\`. Normalise `/` to `\` first.
- For those paths, don't render the Block program/app button. Show a muted "System program" label instead.
- "Block IP" stays available for every row.
- Also guard inside `handleFirewallBlock`, so a program block is refused when `isProtectedSystemPath(program)` is true.

## 3. The Tripwire switch must reflect real protection (high)

**Where:** `js/dashboard.js` (Tripwire layer) and `js/protect.js` (`loadTripwire`, arm/disarm).

**Problem:** There are two separate backend pieces:
- `guard.tripwire`: the guard watches Security event 4663 for alerts.
- `tripwire_set({ on })`: arms the audit rules on the credential files.

Today the Overview switch only sets `guard.tripwire`. It can show "on" while nothing is armed, so no alerts can ever fire.

**Fix:**
- Fetch `tripwire_status()` on the Overview: on load, then every ~30 s, and after any change. Treat the tripwire as **protected** only when `guard.running && guard.tripwire && status.enabled`.
- Turning the Overview switch **on** (as admin): call `tripwire_set({ on: true })` if `status.enabled` is false, then `set_guard` with `tripwire: true`.
- Turning it **off**: call `set_guard` with `tripwire: false`, then `tripwire_set({ on: false })`.
- If only one half is on, the card shows a warning state:
  - Armed but the guard is off: "Armed, but alerts are off".
  - Guard on but not armed: "Not armed, so files are not watched".
  - Include a one-click "Fix" button.
- The Protection page's Arm/Disarm buttons do the same two calls, so both places stay in sync.
- Not admin: keep the current "needs administrator" toast with a Restart action. Don't flip the switch.

## 4. Stop rebuilding interactive elements on every 3-second poll (medium)

**Where:**
- `js/dashboard.js`: the hero action button (`heroAction.innerHTML = ""` and a new button each poll), the admin banner and the guard-error banner.
- `js/network.js`: `updateNetworkStatus` (the DNS banner `innerHTML` each poll).

**Problem:**
- A button that is mid-action ("Starting…") is replaced by a fresh one, so the user can click twice.
- Keyboard focus is lost.
- Listeners are rebuilt each time.

**Fix:**
- Build these elements once.
- After that, only update text and classes when the computed state changes. Keep a `lastKey` string per element, as `renderHardening` already does.
- Never replace a button while its `setBusy` is running.

## 5. Keep focus stable in the live network table (medium)

**Where:** `js/network.js`, `renderConnections` and `renderConnectionTable`.

**Problem:** Each data change replaces the whole table with `innerHTML`. If a Block button or an expanded row has focus, focus is lost.

**Fix:**
- Before re-rendering, remember `document.activeElement`'s row key (`rowKey(c)`) and its action type. Restore focus to the same element afterwards.
- Make rows keyboard-operable: `tabindex="0"`, Enter or Space toggles the details, `aria-expanded` is updated.
- Don't re-render while the pointer is pressed or while the confirmation dialog is open.

## 6. No theme flash on startup (low)

**Where:** `app.js`, `initTheme`, which runs after first paint.

**Fix:**
- Add `app/ui/theme-init.js`, a classic (non-module) script loaded in `<head>` **before** `style.css`.
- It reads `localStorage["clickguard-theme"]` and sets `document.documentElement.dataset.theme = "light"` when it is light.
- No inline script: the CSP forbids it.
- `app.js` then only wires up the toggle button.

## 7. Small fixes

- **`js/api.js` `isAdminError`:** don't treat every "access is denied" as an admin problem when the app is already admin. `showError` already receives `isAdmin`; make sure every caller passes the current value (`tools.js` calls `showError(err)` without it).
- **`js/dashboard.js` `refreshDashboardEvents`:** add a `lastKey` check so the list isn't rebuilt every 3 s when nothing changed.
- **`js/scan.js`:** `initScanPage.onCleaned` stores state on the function object. Replace it with a module-level `let onCleanedCb`. Do the same for `initProtectPage.onStatusChanged` and `initToolsPage.onStatusChanged`.
- **Long values:** paths, domains and commands must wrap or truncate everywhere, with no horizontal overflow at a 900px window width. Check the finding cards, group cards and the tripwire target list.

## How to verify

```powershell
cd D:\Project\clickguard
pnpm dev
```
- Quit any running ClickGuard from the tray first.
- Test as a normal user, then use "Restart as administrator" and test again.
- **Overview:** the Tamper card has no switch. Arm the Tripwire from the Overview, and the Protection page shows "Armed". Disarm it on the Protection page, and the Overview card updates.
- **Network:** with "All connections", rows for `svchost.exe` and `MsMpEng.exe` have no Block program button, but they do have Block IP.
- **Hero button:** click "Turn on protection" and keep watching for 5 s. The button stays in its busy state until the action finishes, and it is never duplicated.
- **Keyboard:** Tab into the network table, expand a row with Enter, and wait 10 s. Focus stays on that row.
- **Light theme:** restart the app. There is no dark flash before the page appears.
- **Console:** devtools (right-click, then Inspect) shows no errors and no CSP violations.
- Run `node --check` on every `.js` file in `app/ui`.
