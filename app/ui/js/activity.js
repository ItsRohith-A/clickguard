import { icons } from "../icons.js";
import { $, api, esc, fmtDateTime } from "./api.js";
import { severityPill, skeletonLines } from "./ui.js";

let cachedEvents = [];

export function initActivityPage() {
  $("#act-search-icon").innerHTML = icons.search;
  $("#btn-activity-refresh").addEventListener("click", () => loadActivity());
  $("#act-source-filter").addEventListener("change", () => renderActivity());
  $("#act-sev-filter").addEventListener("change", () => renderActivity());
  $("#act-search").addEventListener("input", () => renderActivity());
}

export async function loadActivity() {
  const list = $("#activity-list");
  if (!cachedEvents.length) {
    list.innerHTML = `<div class="card">${skeletonLines(4)}</div>`;
  }
  try {
    cachedEvents = await api.recentEvents(200);
    syncSourceFilterOptions(cachedEvents);
    renderActivity();
  } catch (err) {
    list.innerHTML = `<div class="empty-box">${esc(err)}</div>`;
  }
}

function syncSourceFilterOptions(events) {
  const select = $("#act-source-filter");
  const current = select.value;
  const known = new Set(["clipboard", "process", "network", "tripwire", "tamper", "persistence", "clean"]);
  for (const ev of events) {
    if (ev.source) known.add(String(ev.source).toLowerCase());
  }
  select.innerHTML =
    `<option value="all">All sources</option>` +
    [...known]
      .sort()
      .map((s) => `<option value="${esc(s)}">${esc(s.charAt(0).toUpperCase() + s.slice(1))}</option>`)
      .join("");
  if ([...select.options].some((o) => o.value === current)) {
    select.value = current;
  }
}

function renderActivity() {
  const list = $("#activity-list");
  const srcFilter = $("#act-source-filter").value;
  const sevFilter = $("#act-sev-filter").value;
  const q = $("#act-search").value.trim().toLowerCase();

  const filtered = cachedEvents.filter((ev) => {
    const src = String(ev.source || "").toLowerCase();
    const sev = String(ev.severity || "").toLowerCase();
    if (srcFilter !== "all" && src !== srcFilter) return false;
    if (sevFilter !== "all" && sev !== sevFilter) return false;
    if (q) {
      const hay = `${ev.source || ""} ${ev.summary || ""} ${ev.detail || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (!filtered.length) {
    const msg = cachedEvents.length
      ? "No events match your current filters."
      : "No activity recorded yet. Blocks, alerts, and clean-ups will appear here.";
    list.innerHTML = `<div class="empty-box">${esc(msg)}</div>`;
    return;
  }

  list.innerHTML = `<div class="stack">${filtered
    .map((ev) => {
      const detail = ev.detail ? String(ev.detail).trim() : "";
      const hasDetail = detail && detail !== String(ev.summary || "").trim();
      return `
        <article class="event-card">
          <div class="event-top">
            <span class="muted small tabular" title="${esc(ev.time)}">${esc(fmtDateTime(ev.time))}</span>
            <span>${severityPill(ev.severity)}</span>
            <span class="pill neutral" style="text-transform:capitalize;justify-self:start;">${esc(ev.source || "system")}</span>
            <div class="event-summary">${esc(ev.summary)}</div>
          </div>
          ${
            hasDetail
              ? `<details class="evidence-box"><summary>Details</summary><pre class="evidence-pre">${esc(detail)}</pre></details>`
              : ""
          }
        </article>
      `;
    })
    .join("")}</div>`;
}
