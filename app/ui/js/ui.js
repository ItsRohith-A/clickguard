import { icons, severityMeta } from "../icons.js";
import { $, api, esc, isAdminError } from "./api.js";

export function severityPill(sev) {
  const m = severityMeta(sev);
  return `<span class="pill sev-${m.key}">${m.icon}<span>${esc(m.label)}</span></span>`;
}

export function statusPill(kind, label) {
  const icon =
    kind === "ok"
      ? icons.checkCircle
      : kind === "bad"
        ? icons.alertOctagon
        : kind === "warn"
          ? icons.alertTriangle
          : icons.infoCircle;
  return `<span class="pill ${esc(kind)}">${icon}<span>${esc(label)}</span></span>`;
}

export function skeletonLines(count = 3) {
  return `<div class="stack">${Array.from({ length: count }, () => `<div class="skeleton"></div>`).join("")}</div>`;
}

export function adminBannerHtml(reason) {
  return `
    <div class="banner-body">
      ${icons.userShield}
      <div>
        <strong>Administrator rights unlock full protection</strong>
        <div class="small muted">${esc(reason)}</div>
      </div>
    </div>
    <button type="button" class="btn sm" data-action="relaunch-admin">Restart as administrator</button>
  `;
}

export async function triggerAdminRestart() {
  try {
    await api.relaunchAdmin();
  } catch (err) {
    toast(String(err), { type: "err" });
  }
}

export function toast(message, opts = {}) {
  const { type = "info", duration = 5500, actionLabel = null, onAction = null } = opts;
  const stack = $("#toast-stack");
  const el = document.createElement("div");
  el.className = `toast ${type === "err" ? "err" : type === "ok" ? "ok" : ""}`;
  el.setAttribute("role", type === "err" ? "alert" : "status");

  const iconHtml =
    type === "err" ? icons.alertOctagon : type === "ok" ? icons.checkCircle : icons.infoCircle;

  el.innerHTML = `
    <span aria-hidden="true">${iconHtml}</span>
    <div class="toast-msg">
      <div>${esc(message)}</div>
    </div>
    <button type="button" class="toast-close" aria-label="Dismiss notification">${icons.x}</button>
  `;

  if (actionLabel && typeof onAction === "function") {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn sm";
    btn.style.marginTop = "8px";
    btn.textContent = actionLabel;
    btn.addEventListener("click", () => {
      dismiss();
      onAction();
    });
    el.querySelector(".toast-msg").appendChild(btn);
  }

  let timer = null;
  const dismiss = () => {
    if (timer) clearTimeout(timer);
    el.remove();
  };

  el.querySelector(".toast-close").addEventListener("click", dismiss);
  stack.appendChild(el);
  if (duration > 0) {
    timer = setTimeout(dismiss, duration);
  }
}

export function showError(err, isAdmin = false) {
  const msg = String(err || "An unexpected error occurred.");
  if (isAdminError(msg, isAdmin)) {
    toast(msg, {
      type: "err",
      duration: 8000,
      actionLabel: "Restart as administrator",
      onAction: triggerAdminRestart,
    });
  } else {
    toast(msg, { type: "err" });
  }
}

export async function setBusy(btn, busyLabel, fn) {
  if (!btn || btn.disabled) return;
  const prevHtml = btn.innerHTML;
  const prevDisabled = btn.disabled;
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner" aria-hidden="true"></span><span>${esc(busyLabel)}</span>`;
  try {
    return await fn();
  } finally {
    btn.disabled = prevDisabled;
    btn.innerHTML = prevHtml;
  }
}

let activeModalResolve = null;
let previousFocus = null;

export function isModalOpen() {
  return activeModalResolve !== null || !$("#modal-backdrop").classList.contains("hidden");
}

export function closeModal(result = false) {
  const backdrop = $("#modal-backdrop");
  if (backdrop.classList.contains("hidden")) return;
  backdrop.classList.add("hidden");
  if (previousFocus && typeof previousFocus.focus === "function") {
    previousFocus.focus();
  }
  previousFocus = null;
  if (activeModalResolve) {
    const resolve = activeModalResolve;
    activeModalResolve = null;
    resolve(result);
  }
}

export function confirmModal({
  title = "Confirm action",
  message = "",
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  danger = false,
}) {
  if (activeModalResolve) closeModal(false);

  previousFocus = document.activeElement;
  const backdrop = $("#modal-backdrop");
  const card = $("#modal-card");
  const icon = $("#modal-icon");
  const titleEl = $("#modal-title");
  const bodyEl = $("#modal-body");
  const confirmBtn = $("#modal-confirm");
  const cancelBtn = $("#modal-cancel");

  card.className = `modal-card${danger ? " danger" : ""}`;
  icon.innerHTML = danger ? icons.alertOctagon : icons.alertTriangle;
  titleEl.textContent = title;
  bodyEl.textContent = message;
  confirmBtn.textContent = confirmLabel;
  confirmBtn.className = `btn ${danger ? "danger" : "primary"}`;
  cancelBtn.textContent = cancelLabel;

  backdrop.classList.remove("hidden");
  confirmBtn.focus();

  return new Promise((resolve) => {
    activeModalResolve = resolve;
  });
}

export function initModalListeners() {
  $("#modal-cancel").addEventListener("click", () => closeModal(false));
  $("#modal-confirm").addEventListener("click", () => closeModal(true));
  $("#modal-backdrop").addEventListener("click", (ev) => {
    if (ev.target === $("#modal-backdrop")) closeModal(false);
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && !$("#modal-backdrop").classList.contains("hidden")) {
      ev.preventDefault();
      closeModal(false);
    }
  });
}
