import { $, api, esc } from "./api.js";
import { setBusy, showError, skeletonLines, statusPill, toast, triggerAdminRestart } from "./ui.js";

const HARDEN_ITEMS = [
  {
    key: "run_dialog",
    title: "Disable the Win+R Run dialog",
    desc: "Blocks the #1 shortcut fake CAPTCHAs ask you to open. Takes effect after you sign out; you can still open PowerShell or apps from Start.",
    needsAdmin: false,
  },
  {
    key: "logging",
    title: "PowerShell script block logging",
    desc: "Records every PowerShell script that runs so Scan & Clean can uncover hidden payloads. Requires administrator.",
    needsAdmin: true,
  },
  {
    key: "autostart",
    title: "Start ClickGuard at login",
    desc: "Launches ClickGuard quietly in the system tray as soon as you sign in to Windows.",
    needsAdmin: false,
  },
];

let latestStatus = null;
let lastHardenKey = "";
let hardenBusy = false;
let onStatusChangedCb = null;

export function initProtectPage({ onStatusChanged } = {}) {
  onStatusChangedCb = onStatusChanged || null;

  $("#btn-tw-arm").addEventListener("click", (ev) => {
    setBusy(ev.currentTarget, "Arming…", async () => {
      try {
        const count = await api.tripwireSet(true);
        await api.setGuard({ tripwire: true });
        toast(`Credential tripwire armed on ${count} store(s).`, { type: "ok" });
        await loadTripwire();
        if (typeof onStatusChangedCb === "function") await onStatusChangedCb();
      } catch (err) {
        showError(err, latestStatus?.harden?.is_admin);
      }
    });
  });

  $("#btn-tw-disarm").addEventListener("click", (ev) => {
    setBusy(ev.currentTarget, "Disarming…", async () => {
      try {
        await api.setGuard({ tripwire: false });
        await api.tripwireSet(false);
        toast("Credential tripwire disarmed.", { type: "ok" });
        await loadTripwire();
        if (typeof onStatusChangedCb === "function") await onStatusChangedCb();
      } catch (err) {
        showError(err, latestStatus?.harden?.is_admin);
      }
    });
  });

  $("#btn-baseline-accept").addEventListener("click", (ev) => {
    setBusy(ev.currentTarget, "Saving baseline…", async () => {
      try {
        await api.acceptBaseline();
        toast("Current proxy, root certs, services, and exclusions saved as known-good.", {
          type: "ok",
        });
      } catch (err) {
        showError(err, latestStatus?.harden?.is_admin);
      }
    });
  });
}

export function renderHardening(status) {
  latestStatus = status;
  if (!status || hardenBusy) return;
  const h = status.harden;
  const key = `${!!h.run_dialog_blocked}|${!!h.script_logging}|${!!h.autostart}|${!!h.is_admin}`;
  if (key === lastHardenKey) return;
  lastHardenKey = key;

  const activeMap = {
    run_dialog: !!h.run_dialog_blocked,
    logging: !!h.script_logging,
    autostart: !!h.autostart,
  };

  const list = $("#harden-list");
  list.innerHTML = HARDEN_ITEMS.map((item) => {
    const isOn = activeMap[item.key];
    return `
      <div class="card harden-card">
        <div class="row-between">
          <div class="stack" style="gap:4px;flex:1;min-width:240px;">
            <div class="row" style="gap:8px;">
              <strong>${esc(item.title)}</strong>
              ${isOn ? statusPill("ok", "Enabled") : statusPill("neutral", "Off")}
              ${item.needsAdmin && !h.is_admin ? `<span class="pill warn">Needs admin</span>` : ""}
            </div>
            <p class="muted small">${esc(item.desc)}</p>
          </div>
          <div class="row">
            <button type="button" class="btn sm ${isOn ? "" : "primary"}" data-harden-apply="${item.key}">Apply</button>
            <button type="button" class="btn sm ghost" data-harden-revert="${item.key}">Undo</button>
          </div>
        </div>
      </div>
    `;
  }).join("");

  list.querySelectorAll("[data-harden-apply]").forEach((btn) => {
    btn.addEventListener("click", () => runHarden("apply", btn.dataset.hardenApply, btn));
  });
  list.querySelectorAll("[data-harden-revert]").forEach((btn) => {
    btn.addEventListener("click", () => runHarden("revert", btn.dataset.hardenRevert, btn));
  });
}

async function runHarden(mode, key, btn) {
  const args = [key === "run_dialog", key === "logging", key === "autostart"];
  hardenBusy = true;
  await setBusy(btn, mode === "apply" ? "Applying…" : "Undoing…", async () => {
    try {
      const steps =
        mode === "apply" ? await api.applyHarden(...args) : await api.revertHarden(...args);
      renderHardenSteps(steps);
      if (steps.some((s) => s.status === "skip") && !latestStatus?.harden?.is_admin) {
        toast("That step requires administrator rights.", {
          type: "err",
          actionLabel: "Restart as administrator",
          onAction: triggerAdminRestart,
        });
      }
      lastHardenKey = "";
      if (typeof onStatusChangedCb === "function") await onStatusChangedCb();
    } catch (err) {
      showError(err, latestStatus?.harden?.is_admin);
    } finally {
      hardenBusy = false;
      renderHardening(latestStatus);
    }
  });
}

function renderHardenSteps(steps) {
  const box = $("#harden-steps");
  if (!steps || !steps.length) {
    box.classList.add("hidden");
    return;
  }
  box.innerHTML = `
    <div class="card">
      <h2>Last hardening result</h2>
      <ul class="item-list">
        ${steps
          .map((s) => {
            const kind = s.status === "ok" ? "ok" : s.status === "skip" ? "warn" : "bad";
            const label = s.status === "ok" ? "Done" : s.status === "skip" ? "Skipped" : "Failed";
            return `
              <li class="item-row">
                <div class="item-row-main">
                  <strong>${esc(s.name)}</strong>
                  <div class="muted small">${esc(s.detail)}</div>
                </div>
                ${statusPill(kind, label)}
              </li>`;
          })
          .join("")}
      </ul>
    </div>
  `;
  box.classList.remove("hidden");
}

export async function loadTripwire() {
  const area = $("#tw-targets-area");
  const badge = $("#tw-badge");
  area.innerHTML = skeletonLines(3);

  try {
    const data = await api.tripwireStatus();
    const st = data.status || {};
    const targets = data.targets || [];

    if (st.enabled) {
      badge.className = "pill ok";
      badge.textContent = `Armed (${st.targets ?? targets.length} targets)`;
    } else {
      badge.className = "pill warn";
      badge.textContent = st.admin === false ? "Off · Needs admin" : "Disarmed";
    }

    if (!targets.length) {
      area.innerHTML = `<div class="empty-box">No browser, chat, or crypto wallet credential stores detected on this profile.</div>`;
      return;
    }

    area.innerHTML = `
      <div class="stack" style="gap:6px;">
        <span class="muted small">Protected credential stores (${targets.length})</span>
        <ul class="item-list">
          ${targets
            .map(
              (t) => `
              <li class="item-row">
                <div class="item-row-main">
                  <div class="row" style="gap:8px;">
                    <strong>${esc(t.what)}</strong>
                    <span class="pill neutral">${t.is_dir ? "Folder" : "File"}</span>
                  </div>
                  <div class="mono muted small tw-path" title="${esc(t.path)}">${esc(t.path)}</div>
                </div>
                ${st.enabled ? statusPill("ok", "Watched") : statusPill("neutral", "Idle")}
              </li>`
            )
            .join("")}
        </ul>
      </div>
    `;
  } catch (err) {
    badge.className = "pill bad";
    badge.textContent = "Error";
    area.innerHTML = `<div class="empty-box">${esc(err)}</div>`;
  }
}
