// Tauri IPC wrapper, safe HTML escaping, and shared formatting helpers

const { invoke } = window.__TAURI__.core;

export const esc = (value) =>
  String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[ch]));

export const $ = (selector, root = document) => root.querySelector(selector);
export const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

export function fmtTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function fmtDateTime(iso) {
  if (!iso) return "Never";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function isAdminError(err, isAdmin = false) {
  if (isAdmin) return false;
  const msg = String(err || "").toLowerCase();
  return (
    msg.includes("administrator") ||
    msg.includes("elevation") ||
    msg.includes("access is denied") ||
    msg.includes("needs admin")
  );
}

let guardConfig = null;
let guardGeneration = 0;
let pendingSetGuardCount = 0;
let setGuardQueue = Promise.resolve();

export function getGuardConfig() {
  return guardConfig ? { ...guardConfig } : null;
}

export function setGuardConfig(next) {
  if (!next) return;
  guardConfig = {
    clipboard: next.clipboard ?? true,
    process: next.process ?? true,
    kill: next.kill ?? true,
    network: next.network ?? true,
    autoblock: next.autoblock ?? false,
    tripwire: next.tripwire ?? false,
  };
}

export function getGuardGeneration() {
  return guardGeneration;
}

export function hasPendingGuardUpdates() {
  return pendingSetGuardCount > 0;
}

export function waitForGuardQueue() {
  return setGuardQueue;
}

export function buildGuardPayload(overrides = {}) {
  const g = guardConfig || {};
  return {
    clipboard: g.clipboard ?? true,
    process: g.process ?? true,
    kill: g.kill ?? true,
    network: g.network ?? true,
    autoblock: g.autoblock ?? false,
    tripwire: g.tripwire ?? false,
    ...overrides,
  };
}

export const api = {
  getStatus: () => invoke("get_status"),
  setGuard: (overrides = {}) => {
    guardGeneration += 1;
    pendingSetGuardCount += 1;
    const run = async () => {
      try {
        // Before the first status load, read the real config instead of sending defaults.
        if (!guardConfig) setGuardConfig((await invoke("get_status")).guard);
        const config = buildGuardPayload(overrides);
        const next = await invoke("set_guard", { config });
        setGuardConfig(next);
        guardGeneration += 1;
        return next;
      } finally {
        pendingSetGuardCount -= 1;
      }
    };
    const p = setGuardQueue.then(run, run);
    setGuardQueue = p.catch(() => {});
    return p;
  },
  relaunchAdmin: () => invoke("relaunch_admin"),
  openDataDir: () => invoke("open_data_dir"),

  netConnections: (min, limit = 300) => invoke("net_connections", { min, limit }),
  firewallList: () => invoke("firewall_list"),
  firewallBlock: (program, ip) => invoke("firewall_block", { program: program ?? null, ip: ip ?? null }),
  firewallRemove: (id) => invoke("firewall_remove", { id }),
  intelUpdate: () => invoke("intel_update"),

  runScan: () => invoke("run_scan"),
  runClean: (indices, defenderScan) => invoke("run_clean", { indices, defenderScan }),
  defenderStatus: () => invoke("defender_status"),
  defenderScan: (kind) => invoke("defender_scan", { kind }),
  defenderOffline: () => invoke("defender_offline"),

  applyHarden: (runDialog, logging, autostart) =>
    invoke("apply_harden", { runDialog, logging, autostart }),
  revertHarden: (runDialog, logging, autostart) =>
    invoke("revert_harden", { runDialog, logging, autostart }),
  tripwireStatus: () => invoke("tripwire_status"),
  tripwireSet: (on) => invoke("tripwire_set", { on }),
  acceptBaseline: () => invoke("accept_baseline"),

  recentEvents: (limit = 200) => invoke("recent_events", { limit }),
  checkText: (text) => invoke("check_text", { text }),
  releaseBlocked: () => invoke("release_blocked"),
  allowlistGet: () => invoke("allowlist_get"),
  allowlistAdd: (domain) => invoke("allowlist_add", { domain }),
  allowlistRemove: (domain) => invoke("allowlist_remove", { domain }),
};
