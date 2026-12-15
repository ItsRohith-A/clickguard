import { icons } from "./icons.js";
import {
  $,
  $$,
  api,
  esc,
  getGuardGeneration,
  hasPendingGuardUpdates,
  setGuardConfig,
  waitForGuardQueue,
} from "./js/api.js";
import {
  initModalListeners,
  showError,
  triggerAdminRestart,
} from "./js/ui.js";
import {
  refreshDashboardDefender,
  refreshDashboardEvents,
  refreshDashboardTripwire,
  renderDashboardStatus,
} from "./js/dashboard.js";
import {
  initNetworkPage,
  isNetworkPaused,
  loadFirewall,
  loadNetworkConnections,
  updateNetworkStatus,
} from "./js/network.js";
import {
  initScanPage,
  refreshScanDefender,
  setScanAdminState,
} from "./js/scan.js";
import {
  initProtectPage,
  loadTripwire,
  renderHardening,
} from "./js/protect.js";
import { initActivityPage, loadActivity } from "./js/activity.js";
import { initToolsPage, loadAllowlist, updateToolsStatus } from "./js/tools.js";

const NAV_ITEMS = [
  { id: "dashboard", label: "Overview", icon: icons.overview },
  { id: "network", label: "Network", icon: icons.network },
  { id: "scan", label: "Scan & Clean", icon: icons.scan },
  { id: "protect", label: "Protection", icon: icons.protect },
  { id: "activity", label: "Activity", icon: icons.activity },
  { id: "tools", label: "Tools", icon: icons.tools },
];

let currentPage = "dashboard";
let latestStatus = null;
let statusInFlight = false;
let statusRefreshQueued = false;
let statusWaiters = [];
let pollCount = 0;

function syncThemeButton() {
  const isLight = document.documentElement.dataset.theme === "light";
  $("#theme-icon").innerHTML = isLight ? icons.moon : icons.sun;
  $("#theme-label").textContent = isLight ? "Dark mode" : "Light mode";
}

function initTheme() {
  syncThemeButton();
  $("#btn-theme").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    localStorage.setItem("clickguard-theme", next);
    if (next === "light") {
      document.documentElement.dataset.theme = "light";
    } else {
      delete document.documentElement.dataset.theme;
    }
    syncThemeButton();
  });
}

function initNav() {
  for (const item of NAV_ITEMS) {
    const btn = $(`#nav-${item.id}`);
    btn.innerHTML = `${item.icon}<span>${esc(item.label)}</span>`;
    btn.addEventListener("click", () => showPage(item.id));
  }

  $$("[data-goto]").forEach((el) => {
    el.addEventListener("click", () => showPage(el.dataset.goto));
  });

  $("#sidebar-status").addEventListener("click", () => showPage("dashboard"));
  $("#btn-dash-scan").addEventListener("click", () => showPage("scan"));
  $("#btn-sidebar-admin").addEventListener("click", triggerAdminRestart);
}

export function showPage(name) {
  const normalized = name === "test" || name === "settings" ? "tools" : name;
  const target = NAV_ITEMS.some((i) => i.id === normalized) ? normalized : "dashboard";
  currentPage = target;

  $$(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.page === target));
  $$(".page").forEach((p) => p.classList.toggle("active", p.id === `page-${target}`));

  if (target === "dashboard") {
    refreshDashboardEvents();
    refreshDashboardDefender();
    refreshDashboardTripwire();
  } else if (target === "network") {
    loadNetworkConnections();
    loadFirewall();
  } else if (target === "scan") {
    refreshScanDefender();
  } else if (target === "protect") {
    renderHardening(latestStatus);
    loadTripwire();
  } else if (target === "activity") {
    loadActivity();
  } else if (target === "tools") {
    loadAllowlist();
    updateToolsStatus(latestStatus);
  }
}

window.showPage = showPage;

function updateSidebar(status) {
  if (!status) return;
  const g = status.guard;
  const h = status.harden;
  const n = status.net || {};

  const coreOn = g.running && g.clipboard && g.process && g.network;
  const anyOn = g.running && (g.clipboard || g.process || g.network);
  const pill = $("#sidebar-status");
  const title = $("#sidebar-status-title");
  const sub = $("#sidebar-status-sub");

  if (status.guard_error || !anyOn) {
    pill.className = "sidebar-status bad";
    title.textContent = "Not protected";
    sub.textContent = status.guard_error ? "Guard start error" : "Core guards are off";
  } else if (coreOn) {
    pill.className = "sidebar-status ok";
    title.textContent = "Protected";
    sub.textContent = g.kill ? "Active blocking on" : "Alert-only mode";
  } else {
    pill.className = "sidebar-status warn";
    title.textContent = "Partially protected";
    sub.textContent = "Some layers paused";
  }

  // Network critical badge in sidebar
  const netBtn = $("#nav-network");
  const existingBadge = netBtn.querySelector(".nav-badge");
  if (n.critical > 0) {
    if (existingBadge) {
      existingBadge.textContent = String(n.critical);
    } else {
      const b = document.createElement("span");
      b.className = "nav-badge";
      b.textContent = String(n.critical);
      netBtn.appendChild(b);
    }
  } else if (existingBadge) {
    existingBadge.remove();
  }

  // Admin indicator
  const adminPill = $("#admin-pill");
  const adminIcon = $("#admin-pill-icon");
  const adminText = $("#admin-pill-text");
  const adminBtn = $("#btn-sidebar-admin");

  adminIcon.innerHTML = icons.userShield;
  if (h.is_admin) {
    adminPill.className = "admin-pill is-admin";
    adminText.textContent = "Administrator";
    adminBtn.classList.add("hidden");
  } else {
    adminPill.className = "admin-pill";
    adminText.textContent = "Standard user";
    adminBtn.classList.remove("hidden");
  }
}

async function refreshStatus() {
  if (statusInFlight) {
    statusRefreshQueued = true;
    return new Promise((resolve) => statusWaiters.push(resolve));
  }
  statusInFlight = true;
  try {
    do {
      statusRefreshQueued = false;
      await waitForGuardQueue();
      const gen = getGuardGeneration();
      const fetched = await api.getStatus();
      if (getGuardGeneration() !== gen || hasPendingGuardUpdates()) {
        statusRefreshQueued = true;
        continue;
      }
      latestStatus = fetched;
      setGuardConfig(latestStatus.guard);
      setScanAdminState(latestStatus.harden?.is_admin);
      updateSidebar(latestStatus);
      renderDashboardStatus(latestStatus, refreshStatus);
      updateNetworkStatus(latestStatus);
      updateToolsStatus(latestStatus);
      if (currentPage === "protect") {
        renderHardening(latestStatus);
      }
    } while (statusRefreshQueued);
    return latestStatus;
  } catch (err) {
    showError(err, latestStatus?.harden?.is_admin);
    return null;
  } finally {
    statusInFlight = false;
    const waiters = statusWaiters.splice(0);
    for (const resolve of waiters) resolve(latestStatus);
  }
}

async function pollTick() {
  if (document.hidden) return;
  pollCount += 1;
  await refreshStatus();
  if (currentPage === "dashboard") {
    refreshDashboardEvents();
    if (pollCount % 10 === 0) {
      refreshDashboardTripwire();
    }
  } else if (currentPage === "network" && !isNetworkPaused()) {
    loadNetworkConnections();
  }
}

function boot() {
  initTheme();
  initNav();
  initModalListeners();

  initNetworkPage();
  initScanPage({
    onCleaned: () => {
      refreshStatus();
      refreshDashboardDefender();
      refreshDashboardEvents();
    },
  });
  initProtectPage({
    onStatusChanged: async () => {
      await refreshStatus();
      await refreshDashboardTripwire();
    },
  });
  initActivityPage();
  initToolsPage({ onStatusChanged: refreshStatus });

  refreshStatus().then(() => {
    refreshDashboardDefender();
    refreshDashboardEvents();
    refreshDashboardTripwire();
  });

  setInterval(pollTick, 3000);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) pollTick();
  });
}

boot();
