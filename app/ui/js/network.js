import { icons } from "../icons.js";
import { $, api, esc, fmtDateTime, fmtTime } from "./api.js";
import {
  confirmModal,
  isModalOpen,
  setBusy,
  severityPill,
  showError,
  skeletonLines,
  statusPill,
  toast,
  triggerAdminRestart,
} from "./ui.js";

let paused = false;
let latestConns = [];
let hasLoadedConns = false;
let lastRenderKey = "";
let latestStatus = null;
let lastDnsBannerKey = null;
let lastNetStatsKey = null;
let lastIntelKey = null;
let pointerDown = false;
let pendingRender = false;
const expandedRows = new Set();

const SEV_RANK = { Critical: 4, High: 3, Medium: 2, Low: 1 };

function rowKey(c) {
  return `${c.time}|${c.pid}|${c.remote_ip}|${c.remote_port}`;
}

function isProtectedSystemPath(path) {
  if (!path) return false;
  const norm = String(path).trim().replaceAll("/", "\\").toLowerCase();
  return /^[a-z]:\\windows\\/.test(norm) || norm.includes("\\windows defender\\");
}

export function isNetworkPaused() {
  return paused;
}

export function initNetworkPage() {
  $("#net-search-icon").innerHTML = icons.search;
  updatePauseUi();

  const area = $("#net-connections-area");
  area.addEventListener("pointerdown", () => {
    pointerDown = true;
  });
  const releasePointer = () => {
    if (!pointerDown) return;
    pointerDown = false;
    setTimeout(() => {
      if (pendingRender && !pointerDown && !isModalOpen()) {
        pendingRender = false;
        renderConnections();
      }
    }, 0);
  };
  window.addEventListener("pointerup", releasePointer);
  window.addEventListener("pointercancel", releasePointer);

  $("#btn-net-pause").addEventListener("click", () => {
    paused = !paused;
    updatePauseUi();
    if (!paused) loadNetworkConnections();
  });

  $("#net-severity-filter").addEventListener("change", () => loadNetworkConnections());
  $("#net-search").addEventListener("input", () => renderConnections());
  $("#net-group-toggle").addEventListener("change", () => renderConnections());
  $("#btn-fw-refresh").addEventListener("click", () => loadFirewall());

  $("#btn-intel-update").addEventListener("click", (ev) => {
    setBusy(ev.currentTarget, "Updating feeds (~30s)…", async () => {
      try {
        const intel = await api.intelUpdate();
        renderIntel(intel);
        const failed = (intel.sources || []).filter((s) => s.error);
        if (failed.length) {
          toast(
            `Updated with warnings: ${failed.map((s) => `${s.name} (${s.error})`).join("; ")}`,
            { type: "err", duration: 7000 }
          );
        } else {
          toast(
            `Threat lists updated: ${intel.bad_ips.toLocaleString()} bad IPs, ${intel.bad_domains.toLocaleString()} bad domains.`,
            { type: "ok" }
          );
        }
      } catch (err) {
        showError(err, latestStatus?.harden?.is_admin);
      }
    });
  });
}

function updatePauseUi() {
  const badge = $("#net-live-badge");
  const text = $("#net-live-text");
  const btn = $("#btn-net-pause");
  badge.classList.toggle("paused", paused);
  text.textContent = paused ? "Paused" : "Live";
  btn.innerHTML = paused
    ? `${icons.play}<span>Resume updates</span>`
    : `${icons.pause}<span>Pause updates</span>`;
}

function ensureDnsBanner() {
  const el = $("#net-dns-banner");
  if (el.dataset.initialized) return el;
  el.innerHTML = `
    <div class="banner-body">
      ${icons.infoCircle}
      <div>
        <strong>Live domain names are limited</strong>
        <div class="small muted">This PC uses encrypted DNS, so Windows does not share lookups with standard users. Restart as administrator to capture live domain names and flag stolen-data drops by domain.</div>
      </div>
    </div>
    <button type="button" class="btn sm" data-action="relaunch-admin">Restart as administrator</button>
  `;
  el.querySelector('[data-action="relaunch-admin"]').addEventListener("click", triggerAdminRestart);
  el.dataset.initialized = "1";
  return el;
}

export function updateNetworkStatus(status) {
  latestStatus = status;
  if (!status) return;
  const n = status.net || { total: 0, suspicious: 0, critical: 0, processes: 0 };

  const statsKey = `${n.total}|${n.suspicious}|${n.critical}|${n.processes}`;
  if (statsKey !== lastNetStatsKey) {
    lastNetStatsKey = statsKey;
    $("#net-stats").innerHTML = `
      <div class="stat-box">
        <span class="stat-value">${n.total.toLocaleString()}</span>
        <span class="stat-label">Connections seen</span>
      </div>
      <div class="stat-box ${n.suspicious ? "warn" : ""}">
        <span class="stat-value">${n.suspicious.toLocaleString()}</span>
        <span class="stat-label">Suspicious</span>
      </div>
      <div class="stat-box ${n.critical ? "bad" : ""}">
        <span class="stat-value">${n.critical.toLocaleString()}</span>
        <span class="stat-label">Critical</span>
      </div>
      <div class="stat-box">
        <span class="stat-value">${n.processes.toLocaleString()}</span>
        <span class="stat-label">Programs online</span>
      </div>
    `;
  }

  const dnsBanner = ensureDnsBanner();
  const dnsKey = `${!!status.dns_live}|${!!status.harden?.is_admin}`;
  if (dnsKey !== lastDnsBannerKey) {
    lastDnsBannerKey = dnsKey;
    dnsBanner.classList.toggle("hidden", !!status.dns_live);
    dnsBanner
      .querySelector('[data-action="relaunch-admin"]')
      .classList.toggle("hidden", !!status.harden?.is_admin);
  }

  if (status.intel) renderIntel(status.intel);
}

export async function loadNetworkConnections() {
  const area = $("#net-connections-area");
  if (!hasLoadedConns) {
    area.innerHTML = `<div class="card">${skeletonLines(4)}</div>`;
  }
  const filterVal = $("#net-severity-filter").value;
  const apiMin =
    filterVal === "all" ? null : filterVal === "critical" ? "high" : filterVal;

  try {
    latestConns = await api.netConnections(apiMin, 300);
    hasLoadedConns = true;
  } catch (err) {
    area.innerHTML = `<div class="empty-box">${esc(err)}</div>`;
    return;
  }
  renderConnections();
}

function filteredConns() {
  const filterVal = $("#net-severity-filter").value;
  const query = $("#net-search").value.trim().toLowerCase();

  return latestConns.filter((c) => {
    if (filterVal === "critical" && c.severity !== "Critical") return false;
    if (!query) return true;
    const hay = `${c.process || ""} ${c.path || ""} ${c.domain || ""} ${c.remote_ip || ""} ${(c.reasons || []).join(" ")}`.toLowerCase();
    return hay.includes(query);
  });
}

function captureFocusTarget(area) {
  const active = document.activeElement;
  if (!active || !area.contains(active)) return null;

  const rowEl = active.closest("[data-row-key]");
  if (rowEl) {
    const rk = rowEl.dataset.rowKey;
    if (active.hasAttribute("data-block-prog")) {
      return { kind: "table", rowKey: rk, action: "block-prog" };
    }
    if (active.hasAttribute("data-block-ip")) {
      return { kind: "table", rowKey: rk, action: "block-ip" };
    }
    if (active.classList.contains("conn-row")) {
      return { kind: "table", rowKey: rk, action: "row" };
    }
  }

  if (active.hasAttribute("data-group-block") && active.dataset.groupKey) {
    return { kind: "group", groupKey: active.dataset.groupKey, action: "group-block" };
  }
  if (active.hasAttribute("data-group-ip") && active.dataset.groupItemKey) {
    return { kind: "group", itemKey: active.dataset.groupItemKey, action: "group-ip" };
  }

  return null;
}

function restoreFocusTarget(area, target) {
  if (!target) return;
  let nextEl = null;
  if (target.kind === "table") {
    const rk = CSS.escape(target.rowKey);
    if (target.action === "row") {
      nextEl = area.querySelector(`tr.conn-row[data-row-key="${rk}"]`);
    } else if (target.action === "block-prog") {
      nextEl = area.querySelector(`tr.conn-row[data-row-key="${rk}"] [data-block-prog]`);
    } else if (target.action === "block-ip") {
      nextEl = area.querySelector(`tr.conn-row[data-row-key="${rk}"] [data-block-ip]`);
    }
  } else if (target.kind === "group") {
    if (target.action === "group-block") {
      nextEl = area.querySelector(`[data-group-block][data-group-key="${CSS.escape(target.groupKey)}"]`);
    } else if (target.action === "group-ip") {
      nextEl = area.querySelector(`[data-group-ip][data-group-item-key="${CSS.escape(target.itemKey)}"]`);
    }
  }
  if (nextEl) {
    nextEl.focus({ preventScroll: true });
  }
}

function toggleExpandedRow(c) {
  const key = rowKey(c);
  if (expandedRows.has(key)) expandedRows.delete(key);
  else expandedRows.add(key);
  renderConnections();
}

function renderConnections() {
  if (pointerDown || isModalOpen()) {
    pendingRender = true;
    return;
  }
  pendingRender = false;

  const area = $("#net-connections-area");
  const rows = filteredConns();
  const grouped = $("#net-group-toggle").checked;
  const filterVal = $("#net-severity-filter").value;
  const query = $("#net-search").value.trim();

  const renderKey = JSON.stringify({
    grouped,
    filterVal,
    query,
    expanded: [...expandedRows],
    rows: rows.map((c) => `${rowKey(c)}|${c.severity || ""}|${c.action || ""}`),
  });
  if (renderKey === lastRenderKey) return;
  lastRenderKey = renderKey;

  const focusTarget = captureFocusTarget(area);

  if (!rows.length) {
    const msg = query
      ? `No connections match "${query}".`
      : filterVal === "all"
        ? "No outbound connections recorded yet."
        : "Nothing suspicious for this filter. Switch to “All connections” to inspect normal traffic.";
    area.innerHTML = `<div class="empty-box">${esc(msg)}</div>`;
    return;
  }

  if (grouped) {
    renderGroupedConnections(area, rows);
  } else {
    renderConnectionTable(area, rows);
  }

  restoreFocusTarget(area, focusTarget);
}

function renderConnectionTable(area, rows) {
  area.innerHTML = `
    <div class="table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            <th style="width:78px;">Time</th>
            <th style="width:98px;">Severity</th>
            <th style="width:22%;">Program</th>
            <th style="width:24%;">Destination</th>
            <th>Why flagged</th>
            <th style="width:116px;">Actions</th>
          </tr>
        </thead>
        <tbody id="net-tbody"></tbody>
      </table>
    </div>
  `;

  const tbody = $("#net-tbody", area);
  const html = rows
    .map((c, idx) => {
      const key = rowKey(c);
      const isOpen = expandedRows.has(key);
      const initial = esc((c.process || "?").trim().charAt(0).toUpperCase() || "?");
      const sevHtml = c.severity ? severityPill(c.severity) : `<span class="muted small">Normal</span>`;
      const sigNote = c.signed === false ? " · Unsigned" : c.signed === true ? " · Signed" : "";
      const destHtml = c.domain
        ? `<div class="dest-domain" title="${esc(c.domain)}">${esc(c.domain)}</div><div class="dest-ip" title="${esc(c.remote_ip)}:${c.remote_port}">${esc(c.remote_ip)}:${c.remote_port}</div>`
        : `<div class="dest-ip" title="${esc(c.remote_ip)}:${c.remote_port}">${esc(c.remote_ip)}:${c.remote_port}</div>`;
      const reasons = c.reasons || [];
      const whyHtml = reasons.length
        ? `<div class="small">${esc(reasons[0])}${reasons.length > 1 ? ` <span class="muted">(+${reasons.length - 1} more)</span>` : ""}</div>`
        : `<span class="muted small">—</span>`;
      const actionBadge = c.action ? `<div style="margin-top:4px;">${statusPill("bad", c.action)}</div>` : "";

      const progActionHtml = !c.path
        ? ""
        : isProtectedSystemPath(c.path)
          ? `<span class="muted small">System program</span>`
          : `<button type="button" class="btn sm ghost" data-block-prog="${idx}">Block app</button>`;

      const detailRow = isOpen
        ? `<tr class="detail-row">
            <td colspan="6">
              <div class="detail-grid">
                <div>
                  <span class="detail-item-label">Full executable path</span>
                  <code class="small" style="word-break:break-all;">${esc(c.path || "Unknown path")}</code>
                </div>
                <div>
                  <span class="detail-item-label">Process &amp; signature</span>
                  <div>PID <span class="tabular">${c.pid}</span> · ${c.signed === true ? "Digitally signed" : c.signed === false ? "Unsigned binary" : "Signature unknown"}</div>
                </div>
                <div>
                  <span class="detail-item-label">All detection reasons</span>
                  ${
                    reasons.length
                      ? `<ul class="reason-list">${reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>`
                      : `<span class="muted">No suspicious indicators</span>`
                  }
                </div>
                ${
                  c.action
                    ? `<div><span class="detail-item-label">Action taken</span><strong>${esc(c.action)}</strong></div>`
                    : ""
                }
              </div>
            </td>
          </tr>`
        : "";

      return `
        <tr class="conn-row" tabindex="0" data-idx="${idx}" data-row-key="${esc(key)}" aria-expanded="${isOpen}">
          <td class="muted small tabular">${esc(fmtTime(c.time))}</td>
          <td>${sevHtml}</td>
          <td>
            <div class="proc-cell">
              <span class="proc-avatar" aria-hidden="true">${initial}</span>
              <div class="proc-meta">
                <span class="proc-name" title="${esc(c.path || c.process)}">${esc(c.process)}</span>
                <span class="muted small tabular">PID ${c.pid}${esc(sigNote)}</span>
              </div>
            </div>
          </td>
          <td>${destHtml}</td>
          <td>${whyHtml}${actionBadge}</td>
          <td>
            <div class="net-actions">
              ${progActionHtml}
              <button type="button" class="btn sm ghost" data-block-ip="${idx}">Block IP</button>
            </div>
          </td>
        </tr>
        ${detailRow}
      `;
    })
    .join("");

  tbody.innerHTML = html;

  tbody.querySelectorAll("tr.conn-row").forEach((tr) => {
    tr.addEventListener("click", (ev) => {
      if (ev.target.closest("button")) return;
      toggleExpandedRow(rows[Number(tr.dataset.idx)]);
    });
    tr.addEventListener("keydown", (ev) => {
      if (ev.target !== tr) return;
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        toggleExpandedRow(rows[Number(tr.dataset.idx)]);
      }
    });
  });

  tbody.querySelectorAll("[data-block-prog]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const c = rows[Number(btn.dataset.blockProg)];
      handleFirewallBlock({ program: c.path, label: c.process }, btn);
    });
  });

  tbody.querySelectorAll("[data-block-ip]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const c = rows[Number(btn.dataset.blockIp)];
      handleFirewallBlock({ ip: c.remote_ip, label: c.remote_ip }, btn);
    });
  });
}

function renderGroupedConnections(area, rows) {
  const groups = new Map();
  for (const c of rows) {
    const key = c.path || c.process || "Unknown";
    if (!groups.has(key)) {
      groups.set(key, {
        key,
        process: c.process,
        path: c.path,
        signed: c.signed,
        maxRank: 0,
        maxSev: null,
        items: [],
      });
    }
    const g = groups.get(key);
    g.items.push(c);
    const rank = SEV_RANK[c.severity] || 0;
    if (rank > g.maxRank) {
      g.maxRank = rank;
      g.maxSev = c.severity;
    }
  }

  const sorted = [...groups.values()].sort((a, b) => b.maxRank - a.maxRank || b.items.length - a.items.length);

  area.innerHTML = `<div class="stack">${sorted
    .map((g, idx) => {
      const groupActionHtml = !g.path
        ? ""
        : isProtectedSystemPath(g.path)
          ? `<span class="muted small">System program</span>`
          : `<button type="button" class="btn sm" data-group-block="${idx}" data-group-key="${esc(g.key)}">Block program</button>`;

      return `
      <div class="group-card">
        <div class="group-head">
          <div class="proc-cell group-proc">
            <span class="proc-avatar" aria-hidden="true">${esc((g.process || "?").charAt(0).toUpperCase())}</span>
            <div class="proc-meta">
              <div class="row" style="gap:8px;">
                <strong class="wrap-anywhere">${esc(g.process)}</strong>
                ${g.maxSev ? severityPill(g.maxSev) : `<span class="pill neutral">Normal</span>`}
                <span class="muted small tabular">${g.items.length} connection(s)</span>
              </div>
              <span class="muted small wrap-anywhere" title="${esc(g.path)}">${esc(g.path || "Path unavailable")}${g.signed === false ? " · Unsigned" : ""}</span>
            </div>
          </div>
          ${groupActionHtml}
        </div>
        <div class="group-items">
          ${g.items
            .slice(0, 12)
            .map(
              (c) => `
              <div class="group-item">
                <div class="wrap-anywhere" style="min-width:0;flex:1;">
                  <div>
                    ${c.domain ? `<strong>${esc(c.domain)}</strong> <span class="mono muted">(${esc(c.remote_ip)}:${c.remote_port})</span>` : `<span class="mono">${esc(c.remote_ip)}:${c.remote_port}</span>`}
                    ${c.severity ? severityPill(c.severity) : ""}
                  </div>
                  ${c.reasons?.length ? `<div class="muted small">${esc(c.reasons.join(" · "))}</div>` : ""}
                </div>
                <div class="row" style="gap:8px;flex:none;">
                  <span class="muted small tabular">${esc(fmtTime(c.time))}</span>
                  <button type="button" class="btn sm ghost" data-group-ip="${esc(c.remote_ip)}" data-group-item-key="${esc(rowKey(c))}">Block IP</button>
                </div>
              </div>`
            )
            .join("")}
          ${g.items.length > 12 ? `<div class="group-item muted small">Showing 12 of ${g.items.length} connections for this program.</div>` : ""}
        </div>
      </div>`;
    })
    .join("")}</div>`;

  area.querySelectorAll("[data-group-block]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const g = sorted[Number(btn.dataset.groupBlock)];
      handleFirewallBlock({ program: g.path, label: g.process }, btn);
    });
  });

  area.querySelectorAll("[data-group-ip]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const ip = btn.dataset.groupIp;
      handleFirewallBlock({ ip, label: ip }, btn);
    });
  });
}

async function handleFirewallBlock({ program = null, ip = null, label }, btn) {
  if (program && isProtectedSystemPath(program)) {
    toast("Windows system programs cannot be blocked in the firewall.", { type: "err" });
    return;
  }

  const targetDesc = program ? `${label}\n(${program})` : ip;
  const ok = await confirmModal({
    title: "Add Windows Firewall block?",
    message: `Block ${targetDesc} from the internet with Windows Firewall?\n\nYou can remove this rule anytime under “Firewall blocks”.`,
    confirmLabel: "Block outbound traffic",
    danger: true,
  });

  if (!ok) {
    if (pendingRender && !pointerDown && !isModalOpen()) {
      pendingRender = false;
      renderConnections();
    }
    return;
  }

  await setBusy(btn, "Blocking…", async () => {
    try {
      const ruleName = await api.firewallBlock(program, ip);
      toast(`Firewall rule added: ${ruleName}`, { type: "ok" });
      await loadFirewall();
    } catch (err) {
      showError(err, latestStatus?.harden?.is_admin);
    } finally {
      if (pendingRender && !pointerDown && !isModalOpen()) {
        pendingRender = false;
        renderConnections();
      }
    }
  });
}

export async function loadFirewall() {
  const area = $("#fw-list-area");
  area.innerHTML = skeletonLines(2);
  try {
    const rules = await api.firewallList();
    if (!rules.length) {
      area.innerHTML = `<div class="empty-box">No ClickGuard firewall blocks are active.</div>`;
      return;
    }
    area.innerHTML = `<ul class="item-list">${rules
      .map(
        (r) => `
        <li class="item-row">
          <span class="item-row-main small" title="${esc(r.n)}">${esc(r.n)}</span>
          <button type="button" class="btn sm ghost" data-fw-remove="${esc(r.i)}">Remove</button>
        </li>`
      )
      .join("")}</ul>`;

    area.querySelectorAll("[data-fw-remove]").forEach((btn) => {
      btn.addEventListener("click", () => {
        setBusy(btn, "Removing…", async () => {
          try {
            await api.firewallRemove(btn.dataset.fwRemove);
            toast("Firewall rule removed.", { type: "ok" });
            await loadFirewall();
          } catch (err) {
            showError(err, latestStatus?.harden?.is_admin);
          }
        });
      });
    });
  } catch (err) {
    area.innerHTML = `<div class="empty-box">${esc(err)}</div>`;
  }
}

export function renderIntel(intel) {
  const body = $("#intel-body");
  if (!intel) {
    body.innerHTML = skeletonLines(3);
    return;
  }

  const sources = intel.sources || [];
  const intelKey = JSON.stringify({
    bad_ips: intel.bad_ips,
    bad_domains: intel.bad_domains,
    updated: intel.updated,
    sources: sources.map((s) => [s.name, s.error, s.updated, s.entries]),
  });
  if (intelKey === lastIntelKey) return;
  lastIntelKey = intelKey;

  body.innerHTML = `
    <div class="kv-list">
      <span class="kv-label">Loaded indicators</span>
      <span class="tabular"><strong>${(intel.bad_ips || 0).toLocaleString()}</strong> bad IPs · <strong>${(intel.bad_domains || 0).toLocaleString()}</strong> bad domains</span>
      <span class="kv-label">Last updated</span>
      <span>${esc(fmtDateTime(intel.updated))}</span>
    </div>
    <ul class="item-list">
      ${sources
        .map(
          (s) => `
          <li class="item-row">
            <div class="item-row-main">
              <strong>${esc(s.name)}</strong>
              <div class="muted small">${s.error ? esc(s.error) : `Updated ${esc(fmtDateTime(s.updated))}`}</div>
            </div>
            ${
              s.error
                ? `<span title="${esc(s.error)}">${statusPill("bad", "Failed")}</span>`
                : `<span class="muted small tabular">${(s.entries || 0).toLocaleString()} entries</span>`
            }
          </li>`
        )
        .join("")}
    </ul>
  `;
}
