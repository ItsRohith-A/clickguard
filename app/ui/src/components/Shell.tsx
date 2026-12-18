import {
  Activity,
  AlertOctagon,
  AppWindow,
  Bell,
  CheckCircle2,
  ChevronRight,
  Cpu,
  Globe2,
  History,
  Info,
  KeyRound,
  LayoutDashboard,
  Monitor,
  type LucideIcon,
  Moon,
  Palette,
  PanelLeftClose,
  PanelLeftOpen,
  Radar,
  Search,
  Settings,
  ShieldHalf,
  Siren,
  Sparkles,
  Sun,
  TriangleAlert,
  Wrench,
  X,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

import { api } from "../lib/ipc";
import { cx, fmtTime } from "../lib/format";
import { type Page, useApp } from "../lib/store";
import { THEMES, setThemeId, setThemePref, useResolvedTheme } from "../lib/theme";
import type { ApprovalDecision, PendingApproval } from "../lib/types";
import { ThemePicker } from "./Appearance";
import { Button, Drawer, IconButton, Kbd } from "./ui";

export const NAV: Array<{ id: Page; label: string; icon: LucideIcon; hint: string }> = [
  { id: "overview", label: "Dashboard", icon: LayoutDashboard, hint: "System health, threat forecast, and workloads" },
  { id: "incidents", label: "Alerts & Incidents", icon: Siren, hint: "Alerts correlated into attack-path cases" },
  { id: "processes", label: "Processes", icon: Cpu, hint: "Scan every running process" },
  { id: "network", label: "Network", icon: Globe2, hint: "Outbound connections, ETW DNS, and firewall" },
  { id: "apps", label: "App Internet", icon: AppWindow, hint: "Cut any installed app off the internet" },
  { id: "secrets", label: "Secrets Vault", icon: KeyRound, hint: "DPAPI encrypted vaults, .env stubs & decoys" },
  { id: "scan", label: "Scan & Clean", icon: Radar, hint: "Find and remove infection traces" },
  { id: "protection", label: "Protection", icon: ShieldHalf, hint: "Layers, tripwire, hardening" },
  { id: "persistence", label: "Persistence", icon: History, hint: "Autoruns, scheduled tasks & startup snapshot diff" },
  { id: "activity", label: "Activity Logs", icon: Activity, hint: "Everything ClickGuard did" },
  { id: "tools", label: "Tools", icon: Wrench, hint: "Command analyzer, blocked paste, allowlist" },
];

const ALL_NAV: Array<{ id: Page; label: string; icon: LucideIcon; hint: string }> = [
  ...NAV,
  { id: "settings", label: "Settings", icon: Settings, hint: "Vault auto-lock, appearance, startup & data folder" },
];

export function Logo({ compact }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-2.5">
      <span className="grid grid-cols-3 gap-[3px] p-1" aria-hidden>
        {Array.from({ length: 9 }).map((_, i) => (
          <span
            key={i}
            className={cx(
              "size-[4px] rounded-full",
              i === 4 ? "bg-primary shadow-[0_0_8px_var(--primary)]" : "bg-foreground/85",
            )}
          />
        ))}
      </span>
      {compact ? <span className="sr-only">clickguard</span> : <span className="text-[16px] font-bold tracking-tight lowercase">clickguard</span>}
    </div>
  );
}

/**
 * Sidebar: expanded (icons + labels + guard card) or collapsed to an icon rail (labels become
 * tooltips). Toggle with the button at the bottom or Ctrl+B; the choice is remembered.
 */
export function Sidebar() {
  const page = useApp((s) => s.page);
  const setPage = useApp((s) => s.setPage);
  const status = useApp((s) => s.status);
  const incidents = useApp((s) => s.incidents);
  const procScan = useApp((s) => s.procScan);
  const secretsScan = useApp((s) => s.secretsScan);
  const open = useApp((s) => s.sidebarOpen);
  const setOpen = useApp((s) => s.setSidebarOpen);
  const setGuard = useApp((s) => s.setGuard);
  const lockVault = useApp((s) => s.lockVault);
  const running = status?.guard.running ?? false;
  const vault = status?.vault;
  const isAdmin = status?.harden.is_admin ?? false;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "b") {
        e.preventDefault();
        const s = useApp.getState();
        s.setSidebarOpen(!s.sidebarOpen);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const badges: Partial<Record<Page, number>> = {
    incidents: incidents?.summary.open ?? 0,
    processes: procScan?.suspicious ?? 0,
    secrets: secretsScan ? secretsScan.critical + secretsScan.high : 0,
  };
  const g = status?.guard;
  const layers = g ? [g.clipboard, g.process, g.network, g.tripwire].filter(Boolean).length : 0;

  const item = "group relative flex h-10 w-full cursor-pointer items-center rounded-[var(--radius-ctl)] transition-[background-color,color,box-shadow] duration-300 ease-[var(--ease-out)]";
  const tooltip =
    "pointer-events-none absolute left-[calc(100%+12px)] z-50 rounded-lg border border-border bg-popover px-2.5 py-1.5 text-[12px] font-medium whitespace-nowrap text-foreground opacity-0 shadow-[var(--elev-2)] transition-opacity duration-150 group-hover:opacity-100 group-focus-visible:opacity-100";

  return (
    <aside
      aria-label="Sidebar"
      className={cx(
        "relative z-30 flex shrink-0 flex-col gap-3 border-r border-border bg-sidebar py-4 transition-[width] duration-200 ease-out",
        open ? "w-[228px] px-3" : "w-[68px] items-center px-0",
      )}
    >
      <div className={cx("flex h-9 items-center justify-between", open ? "px-1.5" : "justify-center")}>
        <Logo compact={!open} />
        {open ? (
          <IconButton
            label="Collapse sidebar (Ctrl+B)"
            icon={PanelLeftClose}
            className="size-7 text-muted-foreground"
            onClick={() => setOpen(false)}
          />
        ) : null}
      </div>

      <nav aria-label="Main" className={cx("flex flex-col gap-0.5", open ? "" : "w-11 items-center")}>
        {NAV.map((n, idx) => {
          const active = page === n.id;
          const badge = badges[n.id] ?? 0;
          const isNetLive = n.id === "network" && (g?.running ?? false);
          return (
            <button
              key={n.id}
              type="button"
              onClick={() => setPage(n.id)}
              aria-current={active ? "page" : undefined}
              aria-label={badge ? `${n.label}, ${badge} need attention` : n.label}
              style={{ "--i": idx } as React.CSSProperties}
              className={cx(
                item,
                "rail-in",
                open ? "gap-2.5 px-2.5" : "justify-center",
                active ? "nav-active" : "text-muted-foreground hover:bg-fg/[0.05] hover:text-foreground",
              )}
            >
              <n.icon className={cx("size-[17px] shrink-0", active ? "text-current" : "text-muted-foreground")} aria-hidden />
              {open ? (
                <>
                  <span className={cx("flex-1 truncate text-left text-[13px]", active ? "font-semibold" : "font-medium")}>{n.label}</span>
                  {isNetLive ? (
                    <span className="rounded-full bg-ok/15 px-2 py-0.5 text-[10px] font-semibold text-ok">Live</span>
                  ) : badge > 0 ? (
                    n.id === "incidents" ? (
                      <span className="size-2 rounded-full bg-sev-medium" title={`${badge} open`} aria-hidden />
                    ) : (
                      <span className="nav-badge tabular rounded-full bg-sev-medium/15 px-1.5 py-0.5 font-mono text-[10.5px] font-semibold text-sev-medium">{badge}</span>
                    )
                  ) : null}
                </>
              ) : (
                <>
                  {badge > 0 ? <span className="absolute top-1.5 right-1.5 size-2 rounded-full bg-sev-critical ring-2 ring-sidebar" aria-hidden /> : null}
                  <span role="tooltip" className={tooltip}>
                    {n.label}
                    {badge ? <span className="ml-1.5 text-sev-critical">{badge}</span> : null}
                  </span>
                </>
              )}
            </button>
          );
        })}
      </nav>

      <div className={cx("mt-auto flex flex-col gap-1", open ? "" : "w-11 items-center")}>
        <button
          type="button"
          onClick={() => setPage("settings")}
          aria-current={page === "settings" ? "page" : undefined}
          aria-label="Settings"
          className={cx(
            item,
            open ? "gap-2.5 px-2.5" : "justify-center",
            page === "settings" ? "nav-active" : "text-muted-foreground hover:bg-fg/[0.05] hover:text-foreground",
          )}
        >
          <Settings className="size-[17px] shrink-0" aria-hidden />
          {open ? <span className="flex-1 text-left text-[13px] font-medium">Settings</span> : <span role="tooltip" className={tooltip}>Settings</span>}
        </button>

        {!open ? (
          <button
            type="button"
            onClick={() => setOpen(true)}
            aria-label="Expand sidebar"
            className={cx(item, "justify-center text-muted-foreground hover:bg-fg/[0.045] hover:text-foreground")}
          >
            <PanelLeftOpen className="size-[17px] shrink-0" aria-hidden />
            <span role="tooltip" className={tooltip}>Expand Ctrl B</span>
          </button>
        ) : null}

        {open ? (
          <div className="my-1.5 rounded-xl border border-info/25 bg-[linear-gradient(145deg,color-mix(in_oklab,var(--info)_30%,var(--card))_0%,color-mix(in_oklab,var(--info)_14%,var(--card))_60%,var(--card)_100%)] p-3 text-foreground shadow-[var(--elev-1)]">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12.5px] font-bold">{running ? "Vault & Guard Active" : "Guard Paused"}</span>
              <span className={cx("live-dot", running ? "text-ok" : "text-sev-critical")} aria-hidden />
            </div>
            <p className="mt-1 text-[11px] leading-snug text-muted-foreground">
              {running ? `${layers}/4 real-time layers armed${vault?.any_unlocked ? " · Vault session unlocked" : ""}` : "Real-time clipboard and process shields off"}
            </p>
            <button
              type="button"
              onClick={() => {
                if (vault?.any_unlocked) {
                  void lockVault();
                } else if (!running) {
                  void setGuard({ clipboard: true, process: true, network: true });
                } else {
                  setPage("protection");
                }
              }}
              className="mt-2.5 flex h-7 w-full cursor-pointer items-center justify-center rounded-lg border border-fg/15 bg-fg/[0.07] text-[11.5px] font-semibold text-foreground transition-colors hover:bg-fg/[0.12]"
            >
              {vault?.any_unlocked ? "Lock Vault Now" : running ? "Manage Protection" : "Arm Real-Time Guard"}
            </button>
          </div>
        ) : null}

        {open ? (
          <div className="flex items-center gap-2.5 px-1.5 pt-1">
            <span className="grid size-7 shrink-0 place-items-center rounded-full border border-border bg-card text-[10.5px] font-bold text-primary">
              PC
            </span>
            <div className="min-w-0 leading-tight">
              <div className="truncate text-[12px] font-semibold text-foreground">This PC</div>
              <div className="truncate text-[10.5px] text-muted-foreground">{isAdmin ? "Administrator · UAC Elevated" : "Standard User"}</div>
            </div>
          </div>
        ) : (
          <span
            className={cx("mt-1 grid size-9 place-items-center rounded-full ring-1", running ? "bg-ok/10 ring-ok/30" : "bg-sev-critical/10 ring-sev-critical/30")}
            title={running ? "Guard active" : "Guard stopped"}
          >
            <span className={cx("live-dot", running ? "text-ok" : "text-sev-critical")} aria-hidden />
          </span>
        )}
      </div>
    </aside>
  );
}

/** Slide-in theme panel (sidebar "Theme" button, Ctrl+K "Theme panel"). */
export function ThemePanel() {
  const open = useApp((s) => s.themePanelOpen);
  const setOpen = useApp((s) => s.setThemePanelOpen);
  return (
    <Drawer
      open={open}
      onClose={() => setOpen(false)}
      title={
        <span className="flex items-center gap-2.5">
          <Palette className="size-4 text-primary" aria-hidden />
          <span className="text-[15px] font-bold">Theme</span>
        </span>
      }
    >
      <ThemePicker columns={1} />
    </Drawer>
  );
}

function NotificationBell() {
  const incidents = useApp((s) => s.incidents);
  const seenUntil = useApp((s) => s.seenUntil);
  const markSeen = useApp((s) => s.markSeen);
  const setPage = useApp((s) => s.setPage);
  const selectIncident = useApp((s) => s.selectIncident);
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  const items = useMemo(
    () =>
      (incidents?.incidents ?? [])
        .flatMap((i) => i.alerts.map((a) => ({ ...a, incident: i.id })))
        .sort((a, b) => (a.time < b.time ? 1 : -1))
        .slice(0, 12),
    [incidents],
  );
  const unread = items.filter((a) => a.time > seenUntil).length;

  // Swing the bell whenever the unread count goes up (not on first render).
  const [swing, setSwing] = useState(0);
  const lastUnread = useRef(unread);
  useEffect(() => {
    if (unread > lastUnread.current) setSwing((n) => n + 1);
    lastUnread.current = unread;
  }, [unread]);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey);
    };
  }, [open]);

  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        aria-label={unread ? `Notifications, ${unread} new` : "Notifications"}
        aria-expanded={open}
        onClick={() => {
          setOpen((o) => !o);
          if (!open) markSeen();
        }}
        style={{ "--i": 3 } as React.CSSProperties}
        className="chrome-in relative grid size-8 cursor-pointer place-items-center rounded-[var(--radius-ctl)] border border-border bg-card text-muted-foreground transition-colors hover:bg-fg/[0.06] hover:text-foreground"
      >
        <Bell key={`bell-${swing}`} className={cx("size-4", swing > 0 && "bell-swing")} aria-hidden />
        {unread ? (
          <span
            key={`badge-${unread}`}
            className="badge-pop absolute -top-1 -right-1 grid h-4 min-w-4 place-items-center rounded-full bg-sev-critical px-1 text-[9.5px] font-bold text-danger-foreground ring-2 ring-background"
            aria-hidden
          >
            {unread > 9 ? "9+" : unread}
          </span>
        ) : null}
      </button>
      {open ? (
        <div className="rise-in absolute top-11 right-0 z-50 w-[380px] overflow-hidden rounded-2xl border border-border bg-popover shadow-[var(--elev-2)]">
          <div className="flex items-center justify-between border-b border-border px-4 py-3">
            <span className="text-[13px] font-semibold">Alerts</span>
            <span className="eyebrow">{items.length} recent</span>
          </div>
          <ul className="max-h-96 overflow-y-auto py-1">
            {items.map((a, i) => (
              <li key={i}>
                <button
                  type="button"
                  onClick={() => {
                    selectIncident(a.incident);
                    setPage("incidents");
                    setOpen(false);
                  }}
                  className="flex w-full cursor-pointer items-start gap-3 px-4 py-2.5 text-left hover:bg-fg/[0.04]"
                >
                  <span className={cx("mt-1.5 size-2 shrink-0 rounded-full", a.severity === "Critical" ? "bg-sev-critical" : "bg-sev-high")} aria-hidden />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-[12.5px] font-medium">{a.summary}</span>
                    <span className="mt-0.5 block font-mono text-[10.5px] text-muted-foreground">
                      {a.incident} · {fmtTime(a.time)} · {a.severity}
                    </span>
                  </span>
                </button>
              </li>
            ))}
            {items.length === 0 ? <li className="px-4 py-6 text-center text-[12.5px] text-muted-foreground">No alerts. All quiet.</li> : null}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

export function TopBar() {
  const page = useApp((s) => s.page);
  const status = useApp((s) => s.status);
  const incidents = useApp((s) => s.incidents);
  const selected = useApp((s) => s.selectedIncident);
  const fail = useApp((s) => s.fail);
  const setPaletteOpen = useApp((s) => s.setPaletteOpen);
  const lockVault = useApp((s) => s.lockVault);
  const setPage = useApp((s) => s.setPage);
  const runSense = useApp((s) => s.runSense);
  const senseRunning = useApp((s) => s.senseRunning);
  const theme = useResolvedTheme();
  const nav = ALL_NAV.find((n) => n.id === page);
  const isAdmin = status?.harden.is_admin ?? false;
  const showInc = page === "incidents" && selected && incidents?.incidents.some((i) => i.id === selected);
  const vault = status?.vault;
  const fmtMMSS = (secs: number | null | undefined) => {
    if (secs === null || secs === undefined) return "session";
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  };

  return (
    <header className="flex h-14 shrink-0 items-center gap-3 border-b border-border px-6">
      <nav aria-label="Breadcrumb" className="flex min-w-[140px] flex-1 items-center gap-2 text-[14px] whitespace-nowrap">
        {nav ? <nav.icon className="size-4 text-muted-foreground" aria-hidden /> : null}
        <span key={nav?.label} className={cx("title-mask shrink-0", showInc ? "text-muted-foreground" : "font-semibold")}>
          <span>{nav?.label}</span>
        </span>
        {showInc ? (
          <>
            <ChevronRight className="size-3.5 text-muted-foreground" aria-hidden />
            <span className="font-mono text-[13px] font-semibold">{selected}</span>
          </>
        ) : null}
        {vault?.any_unlocked ? (
          <span className="ml-2 inline-flex h-6 shrink-0 items-center gap-1.5 rounded-full bg-ok/12 pr-1.5 pl-2.5 text-[11px] font-semibold text-ok ring-1 ring-ok/25">
            <button type="button" onClick={() => setPage("secrets")} className="inline-flex cursor-pointer items-center gap-1.5 whitespace-nowrap hover:underline">
              <span className="size-1.5 rounded-full bg-ok" aria-hidden />
              <span className="tabular font-mono">Vault Unlocked · {fmtMMSS(vault.remaining_secs)}</span>
            </button>
            <button
              type="button"
              onClick={() => void lockVault()}
              className="inline-flex h-4 cursor-pointer items-center rounded-full bg-ok/20 px-1.5 text-[10px] font-semibold text-ok hover:bg-ok/30"
            >
              Lock
            </button>
          </span>
        ) : null}
      </nav>

      <button
        type="button"
        onClick={() => setPaletteOpen(true)}
        style={{ "--i": 1 } as React.CSSProperties}
        className="chrome-in hidden h-8 w-[220px] shrink cursor-pointer items-center gap-2 rounded-[var(--radius-ctl)] border border-border bg-card px-3 text-[12px] text-muted-foreground transition-colors hover:border-border-strong min-[1500px]:w-[280px] lg:flex"
      >
        <Search className="size-3.5" aria-hidden />
        <span className="flex-1 truncate text-left">Search anything…</span>
        <Kbd>Ctrl K</Kbd>
      </button>

      <Button
        size="sm"
        variant="primary"
        icon={Sparkles}
        className="chrome-in"
        style={{ "--i": 2 } as React.CSSProperties}
        busy={senseRunning}
        onClick={() => void runSense()}
      >
        {senseRunning ? "Sensing…" : "Run Sense"}
      </Button>

      <NotificationBell />
      <IconButton
        label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
        icon={theme === "dark" ? Sun : Moon}
        className="chrome-in size-8 border border-border bg-card"
        style={{ "--i": 4 } as React.CSSProperties}
        onClick={() => setThemePref(theme === "dark" ? "light" : "dark")}
      />
      {!isAdmin ? (
        <Button size="sm" variant="outline" icon={ShieldHalf} onClick={() => api.relaunchAdmin().catch((e) => fail("Could not restart as administrator", e))}>
          Run as admin
        </Button>
      ) : null}
    </header>
  );
}

export function Toasts() {
  const toasts = useApp((s) => s.toasts);
  const dismiss = useApp((s) => s.dismissToast);
  const fail = useApp((s) => s.fail);
  return (
    <div className="pointer-events-none fixed right-5 bottom-5 z-50 flex w-[380px] flex-col gap-2" aria-live="polite">
      {toasts.map((t) => {
        const Icon = { ok: CheckCircle2, error: AlertOctagon, info: Info, warn: TriangleAlert }[t.kind];
        const tone = { ok: "text-ok", error: "text-sev-critical", info: "text-info", warn: "text-sev-medium" }[t.kind];
        return (
          <div key={t.id} className="rise-in pointer-events-auto flex gap-3 rounded-xl border border-border bg-popover/95 p-3.5 shadow-[var(--elev-2)] backdrop-blur-xl">
            <Icon className={cx("mt-0.5 size-4 shrink-0", tone)} aria-hidden />
            <div className="min-w-0 flex-1">
              <div className="text-[13px] font-semibold">{t.title}</div>
              {t.body ? <div className="selectable mt-0.5 text-[12px] leading-relaxed break-words text-muted-foreground">{t.body}</div> : null}
              {t.admin ? (
                <Button
                  size="sm"
                  variant="primary"
                  className="mt-2"
                  icon={ShieldHalf}
                  onClick={() => api.relaunchAdmin().catch((e) => fail("Could not restart as administrator", e))}
                >
                  Restart as administrator
                </Button>
              ) : null}
            </div>
            <IconButton label="Dismiss" icon={X} className="-mt-1 -mr-1 size-7" onClick={() => dismiss(t.id)} />
          </div>
        );
      })}
    </div>
  );
}

export function ConfirmDialog() {
  const req = useApp((s) => s.confirmReq);
  const close = useApp((s) => s.closeConfirm);
  const okRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!req) return;
    okRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") close(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [req, close]);
  if (!req) return null;
  return (
    <div className="fixed inset-0 z-50 grid place-items-center p-6">
      <div className="fade-in absolute inset-0 bg-black/55 backdrop-blur-sm" onClick={() => close(false)} aria-hidden />
      <div role="alertdialog" aria-modal="true" aria-labelledby="confirm-title" className="rise-in relative w-full max-w-md rounded-2xl border border-border bg-popover p-6 shadow-[var(--elev-2)]">
        <div className="flex items-start gap-3">
          <span className={cx("grid size-10 shrink-0 place-items-center rounded-xl ring-1", req.danger ? "bg-sev-critical/10 text-sev-critical ring-sev-critical/25" : "bg-primary/10 text-primary ring-primary/25")}>
            {req.danger ? <TriangleAlert className="size-5" aria-hidden /> : <Info className="size-5" aria-hidden />}
          </span>
          <div className="min-w-0">
            <h2 id="confirm-title" className="text-[15px] font-bold tracking-tight">
              {req.title}
            </h2>
            <div className="mt-1.5 text-[13px] leading-relaxed text-muted-foreground">{req.body}</div>
          </div>
        </div>
        <div className="mt-6 flex justify-end gap-2">
          <Button variant="ghost" onClick={() => close(false)}>
            Cancel
          </Button>
          <Button ref={okRef} variant={req.danger ? "danger" : "primary"} onClick={() => close(true)}>
            {req.confirm}
          </Button>
        </div>
      </div>
    </div>
  );
}

/** Ctrl+K: jump to a page or run a common action. */
export function CommandPalette() {
  const open = useApp((s) => s.paletteOpen);
  const setOpen = useApp((s) => s.setPaletteOpen);
  const setPage = useApp((s) => s.setPage);
  const runScan = useApp((s) => s.runScan);
  const scanProcesses = useApp((s) => s.scanProcesses);
  const scanSecrets = useApp((s) => s.scanSecrets);
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen(!useApp.getState().paletteOpen);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [setOpen]);

  useEffect(() => {
    if (open) {
      setQ("");
      setSel(0);
      window.setTimeout(() => inputRef.current?.focus(), 10);
    }
  }, [open]);

  const items = useMemo(() => {
    const all: Array<{ id: string; label: string; hint: string; icon: LucideIcon; run: () => void }> = [
      ...ALL_NAV.map((n) => ({ id: n.id, label: n.label, hint: n.hint, icon: n.icon, run: () => setPage(n.id) })),
      { id: "a-scan", label: "Run full system scan", hint: "Scan & Clean", icon: Radar, run: () => { setPage("scan"); void runScan(); } },
      { id: "a-proc", label: "Scan running processes", hint: "Processes", icon: Cpu, run: () => { setPage("processes"); void scanProcesses(); } },
      { id: "a-secrets", label: "Scan for plaintext secrets", hint: "Secrets", icon: KeyRound, run: () => { setPage("secrets"); void scanSecrets(); } },
      { id: "t-panel", label: "Open theme panel", hint: "Appearance", icon: Palette, run: () => useApp.getState().setThemePanelOpen(true) },
      { id: "t-side", label: "Collapse or expand sidebar", hint: "Ctrl B", icon: PanelLeftClose, run: () => { const st = useApp.getState(); st.setSidebarOpen(!st.sidebarOpen); } },
      ...THEMES.map((t) => ({ id: `t-${t.id}`, label: `Theme: ${t.label}`, hint: "Appearance", icon: Palette, run: () => setThemeId(t.id) })),
      { id: "m-dark", label: "Dark mode", hint: "Appearance", icon: Moon, run: () => setThemePref("dark") },
      { id: "m-light", label: "Light mode", hint: "Appearance", icon: Sun, run: () => setThemePref("light") },
      { id: "m-system", label: "Match Windows light/dark", hint: "Appearance", icon: Monitor, run: () => setThemePref("system") },
    ];
    const s = q.trim().toLowerCase();
    return s ? all.filter((i) => i.label.toLowerCase().includes(s) || i.hint.toLowerCase().includes(s)) : all;
  }, [q, setPage, runScan, scanProcesses, scanSecrets]);

  if (!open) return null;
  const choose = (i: number) => {
    const it = items[i];
    if (it) {
      setOpen(false);
      it.run();
    }
  };
  return (
    <div className="fixed inset-0 z-50 flex justify-center pt-[14vh]">
      <div className="fade-in absolute inset-0 bg-black/50 backdrop-blur-sm" onClick={() => setOpen(false)} aria-hidden />
      <div role="dialog" aria-modal="true" aria-label="Command palette" className="rise-in relative h-fit w-full max-w-lg overflow-hidden rounded-2xl border border-border bg-popover shadow-[var(--elev-2)]">
        <input
          ref={inputRef}
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setSel(0);
          }}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") {
              e.preventDefault();
              setSel((v) => Math.min(items.length - 1, v + 1));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              setSel((v) => Math.max(0, v - 1));
            } else if (e.key === "Enter") {
              choose(sel);
            } else if (e.key === "Escape") {
              setOpen(false);
            }
          }}
          placeholder="Search pages and actions…"
          aria-label="Search pages and actions"
          className="h-14 w-full border-b border-border bg-transparent px-5 text-[14px] outline-none placeholder:text-muted-foreground"
        />
        <ul className="max-h-80 overflow-y-auto p-2" role="listbox">
          {items.map((it, i) => (
            <li key={it.id} role="option" aria-selected={i === sel}>
              <button
                type="button"
                onMouseEnter={() => setSel(i)}
                onClick={() => choose(i)}
                className={cx("flex w-full cursor-pointer items-center gap-3 rounded-lg px-3 py-2.5 text-left", i === sel ? "bg-primary/10" : "")}
              >
                <it.icon className={cx("size-4", i === sel ? "text-primary" : "text-muted-foreground")} aria-hidden />
                <span className="flex-1 text-[13px] font-medium">{it.label}</span>
                <span className="text-[11.5px] text-muted-foreground">{it.hint}</span>
              </button>
            </li>
          ))}
          {items.length === 0 ? <li className="px-3 py-6 text-center text-[12.5px] text-muted-foreground">No matches</li> : null}
        </ul>
      </div>
    </div>
  );
}

/** Approval broker modal for `clickguard run` requests. */
export function ApprovalDialog() {
  const status = useApp((s) => s.status);
  const fail = useApp((s) => s.fail);
  const toast = useApp((s) => s.toast);
  const [queue, setQueue] = useState<PendingApproval[]>([]);
  const [busy, setBusy] = useState(false);

  const poll = () => {
    api.secretsApprovals().then(setQueue).catch(() => {});
  };

  useEffect(() => {
    poll();
    const id = window.setInterval(poll, status?.pending_approvals ? 800 : 2000);
    return () => window.clearInterval(id);
  }, [status?.pending_approvals]);

  const req = queue[0];
  if (!req) return null;

  const decide = async (decision: ApprovalDecision) => {
    setBusy(true);
    try {
      await api.secretsApprove(req.id, decision);
      setQueue((q) => q.filter((x) => x.id !== req.id));
      toast({
        kind: decision === "deny" ? "warn" : "ok",
        title: decision === "deny" ? `Denied ${req.command_name}` : `Approved ${req.command_name}`,
      });
    } catch (err) {
      fail("Approval decision failed", err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 grid place-items-center p-6">
      <div className="fade-in absolute inset-0 bg-black/55 backdrop-blur-sm" aria-hidden />
      <div
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="broker-approval-title"
        className="rise-in relative w-full max-w-lg rounded-2xl border border-border bg-popover p-6 shadow-[var(--elev-2)]"
      >
        <div className="flex items-start gap-3">
          <span className="grid size-10 shrink-0 place-items-center rounded-xl bg-primary/10 text-primary ring-1 ring-primary/25">
            <KeyRound className="size-5" aria-hidden />
          </span>
          <div className="min-w-0 flex-1">
            <div className="eyebrow">Vault access request</div>
            <h2 id="broker-approval-title" className="mt-0.5 text-[15px] font-bold tracking-tight">
              <span className="font-mono">{req.command_name}</span> in <span className="font-mono">{req.project_name}</span> wants {req.key_count} secret(s)
            </h2>
            <div className="mt-2 space-y-1 text-[12px] text-muted-foreground">
              <div className="truncate font-mono" title={req.client_exe || req.command_path}>
                Program: {req.client_exe || req.command_path} (PID {req.client_pid})
              </div>
              <div>
                Parent: <span className="font-mono">{req.parent_name}</span> · Signature:{" "}
                <span className={req.client_signed ? "text-ok" : "text-sev-medium"}>{req.client_signed ? "Valid" : "Unsigned"}</span>
              </div>
            </div>
          </div>
        </div>
        <div className="mt-6 flex flex-wrap justify-end gap-2">
          <Button variant="danger" busy={busy} onClick={() => void decide("deny")}>
            Deny
          </Button>
          <Button variant="subtle" busy={busy} onClick={() => void decide("always")}>
            Always for this command
          </Button>
          <Button variant="primary" busy={busy} onClick={() => void decide("once")}>
            Allow once
          </Button>
        </div>
      </div>
    </div>
  );
}
