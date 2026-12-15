import { icons } from "../icons.js";
import { $, api, esc, fmtTime } from "./api.js";
import {
  adminBannerHtml,
  setBusy,
  severityPill,
  showError,
  skeletonLines,
  statusPill,
  toast,
  triggerAdminRestart,
} from "./ui.js";

const TAMPER_DESC =
  "Checks proxy, hosts file, root certificates, DNS servers, Defender exclusions and new services every 2 minutes. Runs whenever ClickGuard is on.";

let lastDefender = null;
let lastDefenderErr = null;
let lastEvents = null;
let lastEventsKey = null;
let latestDashStatus = null;
let dashStatusCallback = null;

let latestTripwireStatus = null;
let tripwireLoaded = false;
let tripwireBusy = false;

let heroActionBusy = false;
let currentHeroMode = "";
let lastHeroKey = null;
let lastHeroActionKey = null;
let lastGuardErrKey = null;
let lastAdminBannerKey = null;
let lastNetSummaryKey = null;
let lastTamperBadgeKey = null;

async function applyGuardUpdate(overrides, isAdmin) {
  try {
    await api.setGuard(overrides);
    return true;
  } catch (err) {
    showError(err, isAdmin);
    return false;
  }
}

export async function refreshDashboardTripwire() {
  try {
    const data = await api.tripwireStatus();
    latestTripwireStatus = data?.status || null;
  } catch {
    // Keep prior status if transient failure, but stop showing initial loading text
  } finally {
    tripwireLoaded = true;
  }
  if (latestDashStatus) {
    renderLayerCards(latestDashStatus);
  }
}

function ensureGuardErrorBanner() {
  const el = $("#dash-guard-error");
  if (el.dataset.initialized) return el;
  el.innerHTML = `
    <div class="banner-body">
      ${icons.alertOctagon}
      <div>
        <strong>Real-time guard could not start</strong>
        <div class="small" data-guard-error-msg></div>
      </div>
    </div>
  `;
  el.dataset.initialized = "1";
  return el;
}

function ensureDashAdminBanner() {
  const el = $("#dash-admin-banner");
  if (el.dataset.initialized) return el;
  el.innerHTML = adminBannerHtml(
    "Running as administrator unlocks live domain names (over encrypted DNS), the credential-theft tripwire, Windows Firewall blocks, and hosts/Defender fixes."
  );
  el.querySelector('[data-action="relaunch-admin"]')?.addEventListener("click", triggerAdminRestart);
  el.dataset.initialized = "1";
  return el;
}

function ensureHeroActionButton() {
  const container = $("#dash-hero-action");
  let btn = container.querySelector("#btn-hero-action");
  if (btn) return btn;

  btn = document.createElement("button");
  btn.type = "button";
  btn.id = "btn-hero-action";
  btn.className = "btn";
  container.appendChild(btn);

  btn.addEventListener("click", async () => {
    if (heroActionBusy) return;
    if (currentHeroMode === "quick_scan") {
      window.showPage("scan");
      return;
    }

    const status = latestDashStatus;
    const isAdmin = !!status?.harden?.is_admin;
    const mode = currentHeroMode;
    const busyLabel = mode === "enable_core" ? "Starting…" : "Updating…";

    heroActionBusy = true;
    try {
      await setBusy(btn, busyLabel, async () => {
        if (mode === "enable_core") {
          const ok = await applyGuardUpdate(
            { clipboard: true, process: true, network: true },
            isAdmin
          );
          if (ok) toast("Core protection layers are now active.", { type: "ok" });
        } else if (mode === "enable_kill") {
          const ok = await applyGuardUpdate({ kill: true }, isAdmin);
          if (ok) toast("ClickGuard will now stop critical threats automatically.", { type: "ok" });
        }
        await dashStatusCallback?.();
      });
    } finally {
      heroActionBusy = false;
      if (latestDashStatus) {
        updateHeroAction(latestDashStatus);
      }
    }
  });

  return btn;
}

function updateHeroAction(status) {
  const btn = ensureHeroActionButton();
  if (heroActionBusy) return;

  const g = status.guard;
  const coreOn = g.running && g.clipboard && g.process && g.network;

  let mode = "quick_scan";
  let btnClass = "btn";
  let label = "Run a quick scan";

  if (!coreOn) {
    mode = "enable_core";
    btnClass = "btn primary";
    label = g.running ? "Enable all core guards" : "Turn on protection";
  } else if (!g.kill) {
    mode = "enable_kill";
    btnClass = "btn";
    label = "Enable automatic threat stopping";
  }

  const key = `${mode}|${label}`;
  if (key === lastHeroActionKey) return;
  lastHeroActionKey = key;
  currentHeroMode = mode;
  btn.className = btnClass;
  btn.textContent = label;
}

function getTripwireLayerState(g, isAdmin) {
  if (!tripwireLoaded) {
    return {
      on: false,
      warn: false,
      checked: false,
      desc: "Checking tripwire status…",
      fixMode: null,
    };
  }

  const guardHalf = !!(g.running && g.tripwire);
  const armedHalf = !!latestTripwireStatus?.enabled;

  if (guardHalf && armedHalf) {
    return {
      on: true,
      warn: false,
      checked: true,
      desc: "Watching browser logins, cookies, chats & wallets.",
      fixMode: null,
    };
  }
  if (armedHalf && !guardHalf) {
    return {
      on: false,
      warn: true,
      checked: false,
      desc: "Armed, but alerts are off",
      fixMode: "enable_guard",
    };
  }
  if (guardHalf && !armedHalf) {
    return {
      on: false,
      warn: true,
      checked: false,
      desc: "Not armed, so files are not watched",
      fixMode: "arm_files",
    };
  }
  return {
    on: false,
    warn: false,
    checked: false,
    desc: !isAdmin
      ? "Needs administrator — arm on Protection settings."
      : "Off — arm or enable to guard credential stores.",
    fixMode: null,
  };
}

function buildLayersModel(status) {
  const g = status.guard;
  const isAdmin = !!status.harden?.is_admin;
  const tw = getTripwireLayerState(g, isAdmin);

  return [
    {
      key: "clipboard",
      title: "Clipboard guard",
      icon: icons.clipboard,
      on: !!(g.running && g.clipboard),
      checked: !!(g.running && g.clipboard),
      desc:
        g.running && g.clipboard
          ? "Blocking fake CAPTCHA paste traps & crypto clippers."
          : "Paused — malicious copied commands will not be replaced.",
    },
    {
      key: "process",
      title: "Process guard",
      icon: icons.process,
      on: !!(g.running && g.process),
      checked: !!(g.running && g.process),
      desc:
        g.running && g.process
          ? "Watching PowerShell, cmd, mshta & Deno launches."
          : "Paused — risky script chains are not monitored.",
    },
    {
      key: "network",
      title: "Network monitor",
      icon: icons.network,
      on: !!(g.running && g.network),
      checked: !!(g.running && g.network),
      desc:
        g.running && g.network
          ? status.dns_live
            ? "Live domain & threat-intel inspection active."
            : "Active (IP/port scoring; live domains need admin)."
          : "Paused — outbound data drops are not tracked.",
    },
    {
      key: "tripwire",
      title: "Credential tripwire",
      icon: icons.tripwire,
      on: tw.on,
      warn: tw.warn,
      checked: tw.checked,
      desc: tw.desc,
      fixMode: tw.fixMode,
    },
    {
      key: "tamper",
      title: "Tamper watch",
      icon: icons.tamper,
      statusOnly: true,
      on: !!g.running,
      desc: TAMPER_DESC,
    },
  ];
}

function initLayerCards(layersEl, initialLayers) {
  layersEl.innerHTML = initialLayers
    .map((l) => {
      const rightControl = l.statusOnly
        ? `<span class="layer-badge" data-layer-badge="${esc(l.key)}"></span>`
        : `<label class="switch-control">
            <input type="checkbox" data-layer="${esc(l.key)}" aria-label="Toggle ${esc(l.title)}" />
            <span class="switch-track"></span>
          </label>`;
      const fixControl =
        l.key === "tripwire"
          ? `<div class="layer-actions hidden" data-layer-actions="tripwire">
              <button type="button" class="btn sm" data-layer-fix="tripwire">Fix</button>
            </div>`
          : "";
      return `
        <div class="layer-card" data-layer-card="${esc(l.key)}">
          <div class="layer-top">
            <div class="layer-title-wrap">
              <span class="layer-icon" aria-hidden="true">${l.icon}</span>
              <span class="layer-title">${esc(l.title)}</span>
            </div>
            ${rightControl}
          </div>
          <div class="layer-status" data-layer-status="${esc(l.key)}"></div>
          ${fixControl}
        </div>`;
    })
    .join("");
  layersEl.dataset.initialized = "1";

  for (const key of ["clipboard", "process", "network"]) {
    const input = layersEl.querySelector(`input[data-layer="${key}"]`);
    input.addEventListener("change", () => {
      const cur = latestDashStatus;
      const curAdmin = !!cur?.harden?.is_admin;
      applyGuardUpdate({ [key]: input.checked }, curAdmin).then(() => dashStatusCallback?.());
    });
  }

  const twInput = layersEl.querySelector('input[data-layer="tripwire"]');
  twInput.addEventListener("change", async () => {
    const cur = latestDashStatus;
    const curAdmin = !!cur?.harden?.is_admin;
    const wantOn = twInput.checked;

    if (wantOn && !curAdmin) {
      twInput.checked = false;
      toast("Credential tripwire needs administrator rights.", {
        type: "err",
        actionLabel: "Restart as administrator",
        onAction: triggerAdminRestart,
      });
      return;
    }

    if (tripwireBusy) {
      twInput.checked = !wantOn;
      return;
    }

    tripwireBusy = true;
    twInput.disabled = true;
    try {
      if (wantOn) {
        if (!latestTripwireStatus?.enabled) {
          await api.tripwireSet(true);
        }
        await api.setGuard({ tripwire: true });
        toast("Credential tripwire enabled and armed.", { type: "ok" });
      } else {
        await api.setGuard({ tripwire: false });
        await api.tripwireSet(false);
        toast("Credential tripwire disabled.", { type: "ok" });
      }
    } catch (err) {
      showError(err, curAdmin);
    } finally {
      tripwireBusy = false;
      twInput.disabled = false;
      await refreshDashboardTripwire();
      await dashStatusCallback?.();
    }
  });

  const fixBtn = layersEl.querySelector('[data-layer-fix="tripwire"]');
  fixBtn.addEventListener("click", async () => {
    const cur = latestDashStatus;
    const curAdmin = !!cur?.harden?.is_admin;
    if (!curAdmin) {
      toast("Credential tripwire needs administrator rights.", {
        type: "err",
        actionLabel: "Restart as administrator",
        onAction: triggerAdminRestart,
      });
      return;
    }
    if (tripwireBusy) return;

    const tw = getTripwireLayerState(cur?.guard || {}, curAdmin);
    tripwireBusy = true;
    try {
      await setBusy(fixBtn, "Fixing…", async () => {
        try {
          if (tw.fixMode === "arm_files") {
            await api.tripwireSet(true);
            toast("Credential tripwire armed.", { type: "ok" });
          } else if (tw.fixMode === "enable_guard") {
            const ok = await applyGuardUpdate({ tripwire: true }, curAdmin);
            if (ok) toast("Credential tripwire alerts enabled.", { type: "ok" });
          }
        } catch (err) {
          showError(err, curAdmin);
        }
        await refreshDashboardTripwire();
        await dashStatusCallback?.();
      });
    } finally {
      tripwireBusy = false;
      if (latestDashStatus) {
        renderLayerCards(latestDashStatus);
      }
    }
  });
}

function renderLayerCards(status) {
  if (!status) return;
  const layers = buildLayersModel(status);
  const layersEl = $("#dash-layers");
  if (!layersEl.dataset.initialized) {
    initLayerCards(layersEl, layers);
  }

  for (const l of layers) {
    const card = layersEl.querySelector(`[data-layer-card="${l.key}"]`);
    const descEl = layersEl.querySelector(`[data-layer-status="${l.key}"]`);
    card.classList.toggle("is-on", !!l.on);
    card.classList.toggle("is-warn", !!l.warn);
    descEl.textContent = l.desc;

    if (l.statusOnly) {
      const badgeKey = l.on ? "active" : "stopped";
      if (badgeKey !== lastTamperBadgeKey) {
        lastTamperBadgeKey = badgeKey;
        const badgeEl = layersEl.querySelector(`[data-layer-badge="${l.key}"]`);
        badgeEl.innerHTML = l.on ? statusPill("ok", "Active") : statusPill("neutral", "Stopped");
      }
    } else {
      if (l.key === "tripwire" && tripwireBusy) continue;
      const input = layersEl.querySelector(`input[data-layer="${l.key}"]`);
      input.checked = !!l.checked;
      if (l.key === "tripwire") {
        const actionsEl = layersEl.querySelector('[data-layer-actions="tripwire"]');
        actionsEl.classList.toggle("hidden", !l.warn);
      }
    }
  }
}

export function renderDashboardStatus(status, onStatusChanged) {
  if (!status) return;
  latestDashStatus = status;
  dashStatusCallback = onStatusChanged;
  const g = status.guard;
  const h = status.harden;
  const n = status.net;
  const isAdmin = !!h.is_admin;

  // Guard error banner
  const errEl = ensureGuardErrorBanner();
  const guardErrKey = status.guard_error ? String(status.guard_error) : "";
  if (guardErrKey !== lastGuardErrKey) {
    lastGuardErrKey = guardErrKey;
    if (guardErrKey) {
      errEl.querySelector("[data-guard-error-msg]").textContent = guardErrKey;
      errEl.classList.remove("hidden");
    } else {
      errEl.classList.add("hidden");
    }
  }

  // Admin banner
  const adminBanner = ensureDashAdminBanner();
  const adminBannerKey = isAdmin ? "admin" : "user";
  if (adminBannerKey !== lastAdminBannerKey) {
    lastAdminBannerKey = adminBannerKey;
    adminBanner.classList.toggle("hidden", isAdmin);
  }

  // Hero state
  const coreOn = g.running && g.clipboard && g.process && g.network;
  const anyOn = g.running && (g.clipboard || g.process || g.network);
  const hero = $("#dash-hero");
  const heroIcon = $("#dash-hero-icon");
  const heroTitle = $("#dash-hero-title");
  const heroSub = $("#dash-hero-sub");

  let stateClass = "bad";
  let titleText = "Not protected";
  let subText =
    "All core protection layers are currently turned off. Turn them on to block paste-and-run attacks and suspicious traffic.";
  let iconKey = "shieldOff";

  if (status.guard_error) {
    stateClass = "bad";
    titleText = "Not protected";
    subText =
      "The background guard could not start. Quit any other ClickGuard instance, then turn protection on.";
    iconKey = "shieldOff";
  } else if (coreOn) {
    stateClass = "ok";
    titleText = "Protected";
    const missingExtras = [];
    if (!g.kill) missingExtras.push("alert-only mode is on");
    if (!isAdmin) missingExtras.push("tripwire & live DNS need administrator");
    subText = missingExtras.length
      ? `Clipboard, Process, Network, and Tamper Watch are active (${missingExtras.join("; ")}).`
      : "Clipboard, Process, Network, and Tamper Watch are active and stopping threats automatically.";
    iconKey = "shieldCheck";
  } else if (anyOn) {
    stateClass = "warn";
    titleText = "Partially protected";
    const offLayers = [];
    if (!g.clipboard) offLayers.push("Clipboard");
    if (!g.process) offLayers.push("Process");
    if (!g.network) offLayers.push("Network");
    subText = `${offLayers.join(", ")} guard${offLayers.length > 1 ? "s are" : " is"} turned off. Enable all core layers for full coverage.`;
    iconKey = "shieldAlert";
  }

  const heroKey = `${stateClass}|${titleText}|${subText}|${iconKey}`;
  if (heroKey !== lastHeroKey) {
    lastHeroKey = heroKey;
    hero.className = `hero ${stateClass}`;
    heroIcon.innerHTML = icons[iconKey];
    heroTitle.textContent = titleText;
    heroSub.textContent = subText;
  }

  updateHeroAction(status);

  // Layer cards: Clipboard, Process, Network, Tripwire, Tamper
  renderLayerCards(status);

  // Response switches
  const respEl = $("#dash-response-switches");
  if (!respEl.dataset.initialized) {
    respEl.innerHTML = `
      <label class="switch-row">
        <div class="switch-row-copy">
          <span class="switch-row-title">Stop threats automatically</span>
          <span class="switch-row-desc">Terminates critical malicious processes and child chains immediately. Off = alert only.</span>
        </div>
        <span class="switch-control">
          <input type="checkbox" id="sw-kill" />
          <span class="switch-track"></span>
        </span>
      </label>
      <label class="switch-row">
        <div class="switch-row-copy">
          <span class="switch-row-title">Auto-block critical connections</span>
          <span class="switch-row-desc" id="sw-autoblock-desc"></span>
        </div>
        <span class="switch-control">
          <input type="checkbox" id="sw-autoblock" />
          <span class="switch-track"></span>
        </span>
      </label>
    `;
    respEl.dataset.initialized = "1";

    $("#sw-kill").addEventListener("change", async (ev) => {
      const cur = latestDashStatus;
      await applyGuardUpdate({ kill: ev.target.checked }, !!cur?.harden?.is_admin);
      await dashStatusCallback?.();
    });
    $("#sw-autoblock").addEventListener("change", async (ev) => {
      const cur = latestDashStatus;
      const curAdmin = !!cur?.harden?.is_admin;
      if (ev.target.checked && !curAdmin) {
        toast("Auto-blocking in Windows Firewall requires administrator rights.", {
          type: "err",
          actionLabel: "Restart as administrator",
          onAction: triggerAdminRestart,
        });
      }
      await applyGuardUpdate({ autoblock: ev.target.checked }, curAdmin);
      await dashStatusCallback?.();
    });
  }

  $("#sw-kill").checked = !!g.kill;
  $("#sw-autoblock").checked = !!g.autoblock;
  $("#sw-autoblock-desc").textContent = `Adds a Windows Firewall block when a program contacts a critical exfiltration target${isAdmin ? "" : " (requires administrator)"}.`;

  // Network summary card
  const netSummaryKey = `${n.total}|${n.processes}|${n.suspicious}|${n.critical}|${!!status.dns_live}`;
  if (netSummaryKey !== lastNetSummaryKey) {
    lastNetSummaryKey = netSummaryKey;
    $("#dash-net-body").innerHTML = `
      <div class="kv-list">
        <span class="kv-label">Connections seen</span>
        <span class="tabular"><strong>${n.total.toLocaleString()}</strong> across ${n.processes.toLocaleString()} program(s)</span>
        <span class="kv-label">Suspicious</span>
        <span class="tabular">${n.suspicious ? statusPill("warn", `${n.suspicious.toLocaleString()} flagged`) : "0"}</span>
        <span class="kv-label">Critical</span>
        <span class="tabular">${n.critical ? statusPill("bad", `${n.critical.toLocaleString()} critical`) : "0"}</span>
        <span class="kv-label">Domain visibility</span>
        <span>${status.dns_live ? statusPill("ok", "Live DNS") : statusPill("warn", "Limited (needs admin)")}</span>
      </div>
    `;
  }
}

export async function refreshDashboardDefender() {
  const container = $("#dash-defender-body");
  if (!lastDefender && !lastDefenderErr) {
    container.innerHTML = skeletonLines(3);
  }
  try {
    lastDefender = await api.defenderStatus();
    lastDefenderErr = null;
  } catch (err) {
    lastDefenderErr = String(err);
  }
  renderDashboardDefender();
  return { data: lastDefender, error: lastDefenderErr };
}

function renderDashboardDefender() {
  const container = $("#dash-defender-body");
  if (lastDefenderErr) {
    container.innerHTML = `<div class="empty-box">${esc(lastDefenderErr)}</div>`;
    return;
  }
  const s = lastDefender?.status;
  const threats = lastDefender?.threats || [];

  const statusHtml = s
    ? `
      <div class="kv-list">
        <span class="kv-label">Antivirus</span>
        <span>${s.Av ? statusPill("ok", "On") : statusPill("bad", "Off")}</span>
        <span class="kv-label">Real-time protection</span>
        <span>${s.Rtp ? statusPill("ok", "On") : statusPill("bad", "Off")}</span>
        <span class="kv-label">Definitions age</span>
        <span class="tabular">${s.Age === 0 ? "Up to date (today)" : `${s.Age} day(s) old`}</span>
      </div>
    `
    : `<p class="muted small">Defender status unavailable on this system.</p>`;

  const threatHtml = threats.length
    ? `<div class="banner danger" role="alert"><div class="banner-body">${icons.alertOctagon}<div><strong>${threats.length} active threat(s)</strong><div class="small">${threats.map((t) => esc(t.Name)).join(", ")}</div></div></div></div>`
    : "";

  container.innerHTML = `${statusHtml}${threatHtml}`;
}

export async function refreshDashboardEvents() {
  const container = $("#dash-events-body");
  if (!lastEvents) {
    container.innerHTML = skeletonLines(3);
  }
  try {
    const events = await api.recentEvents(5);
    const key = JSON.stringify(
      (events || []).slice(0, 5).map((ev) => [ev.time, ev.severity, ev.source, ev.summary, ev.detail])
    );
    lastEvents = events;
    if (key === lastEventsKey) return;
    lastEventsKey = key;
  } catch (err) {
    const errKey = `err:${err}`;
    if (errKey === lastEventsKey) return;
    lastEventsKey = errKey;
    container.innerHTML = `<div class="empty-box">${esc(err)}</div>`;
    return;
  }

  if (!lastEvents.length) {
    container.innerHTML = `<div class="empty-box">No security events recorded yet. ClickGuard is monitoring quietly in the background.</div>`;
    return;
  }

  container.innerHTML = lastEvents
    .slice(0, 5)
    .map(
      (ev) => `
      <div class="event-compact-row">
        <span class="muted small tabular">${esc(fmtTime(ev.time))}</span>
        <span>${severityPill(ev.severity)}</span>
        <span class="event-summary" title="${esc(ev.detail || ev.summary)}">
          <strong style="text-transform:capitalize;">${esc(ev.source)}</strong>: ${esc(ev.summary)}
        </span>
      </div>`
    )
    .join("");
}
