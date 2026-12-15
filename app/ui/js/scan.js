import { icons } from "../icons.js";
import { $, $$, api, esc } from "./api.js";
import {
  confirmModal,
  setBusy,
  severityPill,
  showError,
  skeletonLines,
  statusPill,
  toast,
  triggerAdminRestart,
} from "./ui.js";

const AREA_LABELS = {
  process: "Running process",
  autorun: "Startup autorun",
  runmru: "Win+R history",
  task: "Scheduled task",
  startup: "Startup folder",
  history: "PowerShell history",
  eventlog: "Event log",
  deno: "Deno loader",
  temp: "Temp / Downloads",
  defender: "Defender alert",
  tamper: "System tamper",
  network: "Network",
};

const SEV_ORDER = ["Critical", "High", "Medium", "Low"];

let lastScanResult = null;
let isAdminState = false;
let onCleanedCb = null;

export function setScanAdminState(isAdmin) {
  isAdminState = !!isAdmin;
}

export function initScanPage({ onCleaned } = {}) {
  renderScanEmpty();
  refreshScanDefender();

  $("#btn-scan-run").addEventListener("click", () => runScanFlow());
  $("#btn-def-refresh").addEventListener("click", () => refreshScanDefender());

  $("#btn-def-quick").addEventListener("click", (ev) =>
    runDefenderScanFlow(ev.currentTarget, "quick", "Quick scan…")
  );
  $("#btn-def-full").addEventListener("click", (ev) =>
    runDefenderScanFlow(ev.currentTarget, "full", "Full scan…")
  );
  $("#btn-def-offline").addEventListener("click", () => triggerOfflineScan());

  // Store callback for refreshing dashboard after clean
  onCleanedCb = onCleaned || null;
}

function renderScanEmpty() {
  $("#scan-malware-banner").classList.add("hidden");
  const content = $("#scan-content");
  content.innerHTML = `
    <div class="card scan-empty-card">
      <div class="scan-empty-icon" aria-hidden="true">${icons.scan}</div>
      <div class="stack" style="gap:6px;max-width:480px;">
        <h3>Ready to check this PC</h3>
        <p class="muted small">Scans running scripts, startup entries, scheduled tasks, Win+R and PowerShell history, Deno payloads, Defender alerts, and system settings. Typically takes 20–60 seconds.</p>
      </div>
      <button type="button" class="btn primary lg" id="btn-scan-empty-start">Scan now</button>
    </div>
  `;
  $("#btn-scan-empty-start").addEventListener("click", () => runScanFlow());
}

async function runScanFlow() {
  const topBtn = $("#btn-scan-run");
  const emptyBtn = $("#btn-scan-empty-start");
  const content = $("#scan-content");
  const reportArea = $("#clean-report-area");

  reportArea.classList.add("hidden");
  $("#scan-malware-banner").classList.add("hidden");

  if (emptyBtn) emptyBtn.disabled = true;
  await setBusy(topBtn, "Scanning (20–60s)…", async () => {
    content.innerHTML = `
      <div class="card">
        <div class="row" style="gap:10px;">
          <span class="spinner" aria-hidden="true"></span>
          <strong>Scanning this PC for ClickFix and post-compromise traces…</strong>
        </div>
        <p class="muted small">Inspecting active processes, autoruns, scheduled tasks, PowerShell history, event logs, Defender detections, and tamper indicators. Please keep this window open.</p>
        ${skeletonLines(4)}
      </div>
    `;
    try {
      const res = await api.runScan();
      lastScanResult = res;
      renderScanResults(res);
    } catch (err) {
      content.innerHTML = `<div class="banner danger" role="alert"><div class="banner-body">${icons.alertOctagon}<div><strong>Scan failed</strong><div class="small">${esc(err)}</div></div></div></div>`;
      showError(err, isAdminState);
    }
  });
}

function renderMalwareRanPanel(show) {
  const banner = $("#scan-malware-banner");
  if (!show) {
    banner.classList.add("hidden");
    banner.innerHTML = "";
    return;
  }
  banner.innerHTML = `
    <div class="row-between">
      <div class="row" style="gap:10px;">
        ${icons.alertOctagon}
        <strong style="font-size:15px;">Evidence shows malware already ran on this PC</strong>
      </div>
      <button type="button" class="btn danger sm" id="btn-banner-offline">Run Defender Offline scan…</button>
    </div>
    <p class="small">Cleaning removes leftover files and persistence, but it cannot undo data that may already have been copied. Take these steps calmly in order:</p>
    <ol class="malware-steps">
      <li><strong>Rotate passwords from a different, trusted device</strong> (email, banking, password manager, cloud accounts).</li>
      <li><strong>Log out all active sessions</strong> on your browser, email, Discord, Telegram, and work accounts.</li>
      <li><strong>Revoke API keys, SSH keys, and personal access tokens</strong> if you develop or manage servers.</li>
      <li><strong>Run a Microsoft Defender Offline scan</strong> below to check before Windows loads.</li>
    </ol>
  `;
  banner.classList.remove("hidden");
  $("#btn-banner-offline").addEventListener("click", () => triggerOfflineScan());
}

function renderScanResults({ findings = [], malware_ran = false }) {
  renderMalwareRanPanel(malware_ran);
  const content = $("#scan-content");

  if (!findings.length) {
    content.innerHTML = `
      <div class="banner ok">
        <div class="banner-body">
          ${icons.checkCircle}
          <div>
            <strong>No ClickFix traces found</strong>
            <div class="small muted">Checked processes, autoruns, scheduled tasks, history, logs, and system settings. This PC looks clean.</div>
          </div>
        </div>
        <button type="button" class="btn sm" id="btn-rescan">Scan again</button>
      </div>
    `;
    $("#btn-rescan").addEventListener("click", () => runScanFlow());
    return;
  }

  const groups = SEV_ORDER.map((sev) => ({
    sev,
    items: findings.filter((f) => String(f.severity) === sev),
  })).filter((g) => g.items.length > 0);

  const fixableCount = findings.filter((f) => f.fix).length;

  const groupsHtml = groups
    .map(
      (g) => `
      <section class="sev-group">
        <div class="sev-group-head">
          <div class="row" style="gap:8px;">
            ${severityPill(g.sev)}
            <span class="muted small tabular">${g.items.length} finding(s)</span>
          </div>
        </div>
        <div class="stack">
          ${g.items
            .map((f) => {
              const areaLabel = AREA_LABELS[f.area] || f.area;
              const checkHtml = f.fix
                ? `<input type="checkbox" class="finding-check" value="${f.idx}" ${f.recommended ? "checked" : ""} aria-label="Select finding for cleaning: ${esc(f.location)}" />`
                : `<span class="pill neutral" title="Evidence only — nothing to remove">Info</span>`;
              const evHtml = f.evidence
                ? `<details class="evidence-box"><summary>Show evidence</summary><pre class="evidence-pre">${esc(f.evidence)}</pre></details>`
                : "";
              const fixHtml = f.fix
                ? `<div class="finding-fix"><strong>Clean action:</strong> ${esc(f.fix)}</div>`
                : `<div class="finding-fix">Evidence only — shows what ran; nothing to clean here.</div>`;

              return `
                <div class="finding-card">
                  ${checkHtml}
                  <div class="finding-body">
                    <div class="finding-meta">
                      ${severityPill(f.severity)}
                      <span class="pill neutral">${esc(areaLabel)}</span>
                    </div>
                    <div class="finding-loc">${esc(f.location)}</div>
                    <div class="finding-reason">${esc(f.reason)}</div>
                    ${fixHtml}
                    ${evHtml}
                  </div>
                </div>
              `;
            })
            .join("")}
        </div>
      </section>`
    )
    .join("");

  const cleanBarHtml = fixableCount
    ? `
      <div class="clean-bar" id="clean-bar">
        <div class="row" style="gap:14px;">
          <button type="button" class="btn sm ghost" id="btn-pick-rec">Select recommended</button>
          <button type="button" class="btn sm ghost" id="btn-pick-none">Clear selection</button>
          <label class="row small" style="cursor:pointer;">
            <input type="checkbox" id="c-defender-after" checked />
            <span>Run a Defender quick scan afterwards</span>
          </label>
        </div>
        <div class="row" style="gap:12px;">
          <span class="muted small" id="clean-selected-count"></span>
          <span class="muted small">Backed up before changes</span>
          <button type="button" class="btn danger" id="btn-clean-selected">Clean selected</button>
        </div>
      </div>
    `
    : "";

  content.innerHTML = `<div class="stack">${groupsHtml}</div>${cleanBarHtml}`;

  if (fixableCount) {
    const updateCount = () => {
      const selected = $$(".finding-check:checked", content).length;
      $("#clean-selected-count").textContent = `${selected} selected`;
      $("#btn-clean-selected").disabled = selected === 0;
    };
    updateCount();

    $$(".finding-check", content).forEach((box) => box.addEventListener("change", updateCount));
    $("#btn-pick-rec").addEventListener("click", () => {
      const recSet = new Set(findings.filter((f) => f.recommended).map((f) => String(f.idx)));
      $$(".finding-check", content).forEach((box) => {
        box.checked = recSet.has(box.value);
      });
      updateCount();
    });
    $("#btn-pick-none").addEventListener("click", () => {
      $$(".finding-check", content).forEach((box) => {
        box.checked = false;
      });
      updateCount();
    });

    $("#btn-clean-selected").addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      const indices = $$(".finding-check:checked", content).map((c) => Number(c.value));
      if (!indices.length) return;
      const ok = await confirmModal({
        title: `Clean ${indices.length} selected item(s)?`,
        message:
          "ClickGuard will back up every item before removing or reverting it.\n\nProceed with cleaning the selected findings?",
        confirmLabel: "Clean selected",
        danger: true,
      });
      if (!ok) return;

      const withDefender = $("#c-defender-after").checked;
      let cleaned = false;
      // Clean first (seconds) and show the report; the Defender scan (minutes) runs after,
      // with its own progress line, so the button never spins for the whole scan.
      await setBusy(btn, "Cleaning…", async () => {
        try {
          const report = await api.runClean(indices, false);
          renderCleanReport(report, withDefender);
          cleaned = true;
          if (typeof onCleanedCb === "function") {
            onCleanedCb();
          }
        } catch (err) {
          showError(err, isAdminState);
        }
      });
      if (cleaned && withDefender) runPostCleanDefenderScan();
    });
  }
}

let defenderScanRunning = false;

function setDefenderScanButtons(disabled) {
  for (const id of ["#btn-def-quick", "#btn-def-full"]) {
    const b = $(id);
    if (b) b.disabled = disabled;
  }
}

async function runPostCleanDefenderScan() {
  const box = $("#clean-def-progress");
  if (!box) return;
  if (defenderScanRunning) {
    box.innerHTML = `<div class="banner info"><div class="banner-body">${icons.infoCircle}<div>A Defender scan is already running. Its result will appear under Microsoft Defender scans.</div></div></div>`;
    return;
  }
  defenderScanRunning = true;
  setDefenderScanButtons(true);
  const started = Date.now();
  const render = () => {
    const mins = Math.floor((Date.now() - started) / 60000);
    box.innerHTML = `<div class="banner info"><div class="banner-body"><span class="spinner" aria-hidden="true"></span><div><strong>Defender quick scan running${mins ? ` (${mins} min)` : ""}…</strong><div class="small muted">Clean-up is already done. The scan usually takes 5–15 minutes; you can keep using the PC or leave this page.</div></div></div></div>`;
  };
  render();
  const timer = setInterval(render, 30000);
  try {
    const threats = await api.defenderScan("quick");
    const el = $("#clean-def-progress");
    if (el) {
      el.innerHTML = threats.length
        ? `<div class="banner danger"><div class="banner-body">${icons.alertOctagon}<div><strong>Defender still lists active threats:</strong> ${esc(threats.map((t) => t.Name).join("; "))}</div></div></div>`
        : `<div class="banner ok"><div class="banner-body">${icons.checkCircle}<div><strong>Defender quick scan finished:</strong> no active threats.</div></div></div>`;
    }
    toast(threats.length ? `Defender found ${threats.length} active threat(s).` : "Defender quick scan finished: no threats.", {
      type: threats.length ? "err" : "ok",
    });
  } catch (err) {
    const el = $("#clean-def-progress");
    if (el) el.innerHTML = `<div class="banner warn"><div class="banner-body">${icons.alertTriangle}<div><strong>Defender scan note:</strong> ${esc(err)}</div></div></div>`;
    showError(err, isAdminState);
  } finally {
    clearInterval(timer);
    defenderScanRunning = false;
    setDefenderScanButtons(false);
    refreshScanDefender();
  }
}

function renderCleanReport(report, defenderPending = false) {
  renderMalwareRanPanel(report.malware_ran);
  $("#scan-content").innerHTML = "";
  const area = $("#clean-report-area");
  const failed = (report.results || []).filter((r) => !r.ok).length;

  const itemsHtml = (report.results || [])
    .map(
      (r) => `
      <li class="item-row">
        <div class="item-row-main">
          <div><strong>${esc(r.action)}</strong></div>
          <div class="muted small">${esc(r.location)}${r.error ? ` — ${esc(r.error)}` : ""}</div>
        </div>
        ${r.ok ? statusPill("ok", "Cleaned") : statusPill("bad", "Failed")}
      </li>`
    )
    .join("");

  const adminRetryHtml =
    failed && !isAdminState
      ? `<div class="banner danger"><div class="banner-body">${icons.alertOctagon}<div><strong>${failed} item(s) could not be cleaned</strong><div class="small">Administrator rights are usually needed for hosts, Defender exclusions, or system tasks.</div></div></div><button type="button" class="btn sm" id="btn-clean-admin">Restart as administrator</button></div>`
      : "";

  let defHtml = "";
  if (report.defender_scan_ran) {
    defHtml = report.defender_remaining?.length
      ? `<div class="banner danger"><div class="banner-body">${icons.alertOctagon}<div><strong>Defender still lists active threats:</strong> ${esc(report.defender_remaining.join("; "))}</div></div></div>`
      : `<div class="banner ok"><div class="banner-body">${icons.checkCircle}<div><strong>Defender quick scan finished:</strong> no active threats remaining.</div></div></div>`;
  }
  if (report.defender_scan_error) {
    defHtml += `<div class="banner warn"><div class="banner-body">${icons.alertTriangle}<div><strong>Defender scan note:</strong> ${esc(report.defender_scan_error)}</div></div></div>`;
  }

  area.innerHTML = `
    <section class="card">
      <div class="card-head">
        <h2>Clean-up report</h2>
        <button type="button" class="btn sm" id="btn-report-rescan">Run another scan</button>
      </div>
      ${adminRetryHtml}
      <ul class="item-list">${itemsHtml || '<li class="muted small">No actions executed.</li>'}</ul>
      ${defHtml}
      ${defenderPending ? '<div id="clean-def-progress"></div>' : ""}
      <div class="stack" style="gap:4px;">
        <span class="muted small">Backup saved to:</span>
        <code class="small" style="word-break:break-all;">${esc(report.backup_dir)}</code>
      </div>
    </section>
  `;
  area.classList.remove("hidden");
  $("#btn-report-rescan").addEventListener("click", () => runScanFlow());
  const adminBtn = $("#btn-clean-admin");
  if (adminBtn) adminBtn.addEventListener("click", triggerAdminRestart);
}

export async function refreshScanDefender() {
  const box = $("#scan-defender-status");
  box.innerHTML = skeletonLines(2);
  try {
    const d = await api.defenderStatus();
    const s = d.status;
    const threats = d.threats || [];
    const statusHtml = s
      ? `
        <div class="kv-list">
          <span class="kv-label">Antivirus</span>
          <span>${s.Av ? statusPill("ok", "On") : statusPill("bad", "Off")}</span>
          <span class="kv-label">Real-time protection</span>
          <span>${s.Rtp ? statusPill("ok", "On") : statusPill("bad", "Off")}</span>
          <span class="kv-label">Virus definitions</span>
          <span class="tabular">${s.Age === 0 ? "Up to date (today)" : `${s.Age} day(s) old`}</span>
        </div>`
      : `<p class="muted small">Defender status unavailable.</p>`;

    const threatHtml = threats.length
      ? `<div class="banner danger"><div class="banner-body">${icons.alertOctagon}<div><strong>${threats.length} active threat(s):</strong> ${esc(threats.map((t) => t.Name).join(", "))}</div></div></div>`
      : "";

    box.innerHTML = `<div class="stack">${statusHtml}${threatHtml}</div>`;
  } catch (err) {
    box.innerHTML = `<div class="empty-box">${esc(err)}</div>`;
  }
}

async function runDefenderScanFlow(btn, kind, label) {
  const msg = $("#scan-defender-msg");
  if (defenderScanRunning) {
    toast("A Defender scan is already running.", { type: "info" });
    return;
  }
  defenderScanRunning = true;
  try {
  await setBusy(btn, label, async () => {
    msg.textContent = "Updating virus definitions and running Microsoft Defender scan. This can take several minutes…";
    try {
      const threats = await api.defenderScan(kind);
      if (threats.length) {
        msg.textContent = `Defender found ${threats.length} active threat(s). Run Scan & Clean above to inspect and remove them.`;
        toast(`Defender found ${threats.length} active threat(s).`, { type: "err" });
      } else {
        msg.textContent = "Defender scan completed: no active threats found.";
        toast("Defender scan finished: no threats found.", { type: "ok" });
      }
      await refreshScanDefender();
      if (typeof onCleanedCb === "function") {
        onCleanedCb();
      }
    } catch (err) {
      msg.textContent = "";
      showError(err, isAdminState);
    }
  });
  } finally {
    defenderScanRunning = false;
  }
}

async function triggerOfflineScan() {
  const ok = await confirmModal({
    title: "Restart for Defender Offline scan?",
    message:
      "Defender Offline scan RESTARTS this PC immediately and scans for about 15 minutes before Windows loads. Save your work first.",
    confirmLabel: "Restart & scan now",
    danger: true,
  });
  if (!ok) return;
  try {
    await api.defenderOffline();
  } catch (err) {
    showError(err, isAdminState);
  }
}
