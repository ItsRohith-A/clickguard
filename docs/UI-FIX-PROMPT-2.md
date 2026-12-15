# Task: Second round of ClickGuard UI fixes (`app/ui/`)

The first round of fixes from `docs/UI-FIX-PROMPT.md` is done and reviewed. Three issues remain. Fix them.

Rules:
- Plain HTML/CSS/vanilla JS only. Do not change any Rust code.
- Keep escaping all backend text.

## 1. Rapid switch changes can undo each other (high)

**Where:** `js/api.js` `buildGuardPayload`, every `api.setGuard(...)` caller (`js/dashboard.js` lines ~39, 349, 352; `js/protect.js` lines ~38, 52), and `app.js` `refreshStatus`.

**Problem:** Each switch sends all six guard settings, built from `latestDashStatus` (or `latestStatus` in protect.js). That status is refreshed only every 3 s, and `refreshStatus()` returns early while a refresh is already running. So if the user turns Clipboard off and then Process off within a few seconds:
1. The second request is built from the old status, where Clipboard is still on.
2. That turns Clipboard back on.
3. Protection ends up different from what the switches showed.

**Fix:**
- Keep one shared, authoritative guard config in `js/api.js`: `let guardConfig = null`, with `getGuardConfig()` and `setGuardConfig()`.
- `refreshStatus` stores `status.guard` into it.
- `api.setGuard(overrides)` builds the payload from `guardConfig` plus the overrides and calls `invoke("set_guard", { config })`. The backend returns the new guard state; store it into `guardConfig` immediately.
- Run `set_guard` calls one at a time with a small promise queue, so two clicks can't race.
- Remove the `status` argument from `buildGuardPayload` and from all callers.
- `refreshStatus`: if a refresh is in flight, queue one more refresh after it instead of returning stale data. A "refresh again when done" flag is enough.

**Verify:** on the Overview, quickly toggle Clipboard off, then Process off, then Network off, within 2 seconds. After 5 s, all three are off and stay off. Repeat with turning them back on.

## 2. A live table update can swallow a click (medium)

**Where:** `js/network.js` `initNetworkPage`, the `releasePointer` handler.

**Problem:**
1. A poll arrives while the mouse button is held on "Block IP", "Block app" or a row, which sets `pendingRender`.
2. On `pointerup`, `releasePointer` re-renders the table synchronously, which replaces the button **before** the browser fires `click`.
3. The click lands on a detached element. The user's click silently does nothing.

**Fix:** in `releasePointer`, defer the pending render until after the click has been dispatched:
```js
setTimeout(() => {
  if (pendingRender && !pointerDown && !isModalOpen()) {
    pendingRender = false;
    renderConnections();
  }
}, 0);
```

**Verify:** on the Network page with "All connections", click "Block IP" repeatedly while the table is updating. The confirm dialog opens on every click.

## 3. System-program check only covers drive C: (low)

**Where:** `js/network.js` `isProtectedSystemPath`.

**Problem:** Windows can be installed on another drive.

**Fix:** treat a path as a protected system path when, after normalising, it matches `^[a-z]:\\windows\\` (any drive letter) or contains `\windows defender\`. Keep the guard in `handleFirewallBlock`.

## How to verify

- Run `node --check` on every `.js` file in `app/ui`.
- Run `pnpm dev`, quit any running ClickGuard from the tray first, and run the checks above as a normal user and as admin.
- Devtools console: no errors and no CSP violations.
