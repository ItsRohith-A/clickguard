import type { ReactNode } from "react";
import { create } from "zustand";

import { api, errText, isAdminError } from "./ipc";
import type { AclInfo, CleanReport, GuardConfig, IncidentList, ProcScan, ScanResult, SecretScan, Status, UnlockState, VaultProject } from "./types";

export type Page = "overview" | "incidents" | "processes" | "network" | "apps" | "secrets" | "persistence" | "scan" | "protection" | "activity" | "tools" | "settings";

export interface Toast {
  id: number;
  kind: "ok" | "error" | "info" | "warn";
  title: string;
  body?: string;
  /** Offer "Restart as administrator" on the toast. */
  admin?: boolean;
}

export interface ConfirmRequest {
  title: string;
  body: ReactNode;
  confirm: string;
  danger?: boolean;
  resolve: (ok: boolean) => void;
}

interface Sample {
  t: number;
  total: number;
  suspicious: number;
}

interface AppStore {
  page: Page;
  setPage: (p: Page) => void;
  paletteOpen: boolean;
  setPaletteOpen: (open: boolean) => void;
  /** Sidebar expanded (labels) or collapsed (icon rail). Remembered. */
  sidebarOpen: boolean;
  setSidebarOpen: (open: boolean) => void;
  /** Slide-in theme panel. */
  themePanelOpen: boolean;
  setThemePanelOpen: (open: boolean) => void;
  /** First-run onboarding wizard modal. */
  wizardOpen: boolean;
  setWizardOpen: (open: boolean) => void;

  status: Status | null;
  statusError: string | null;
  history: Sample[];
  refreshStatus: () => Promise<void>;

  /** Guard toggles: queued so quick clicks never undo each other. */
  setGuard: (overrides: Partial<GuardConfig>) => Promise<void>;

  toasts: Toast[];
  toast: (t: Omit<Toast, "id">) => void;
  dismissToast: (id: number) => void;
  /** Show an error toast; offers a restart as admin when that is the cause. */
  fail: (title: string, err: unknown) => void;

  confirmReq: ConfirmRequest | null;
  confirm: (req: Omit<ConfirmRequest, "resolve">) => Promise<boolean>;
  closeConfirm: (ok: boolean) => void;

  incidents: IncidentList | null;
  refreshIncidents: () => Promise<void>;
  selectedIncident: string | null;
  selectIncident: (id: string | null) => void;
  /** Search text handed to the Processes page by "Investigate". */
  procQuery: string;
  investigate: (q: string) => void;
  /** Newest alert time the user has seen in the notification panel. */
  seenUntil: string;
  markSeen: () => void;

  // Shared across pages so switching tabs keeps results and running work.
  procScan: ProcScan | null;
  procScanning: boolean;
  scanProcesses: () => Promise<void>;

  senseRunning: boolean;
  runSense: () => Promise<void>;

  secretsScan: SecretScan | null;
  secretsScanning: boolean;
  scanSecrets: () => Promise<void>;
  updateSecretAcl: (path: string, acl: AclInfo) => void;
  removeSecretFile: (path: string) => void;

  vaultProjects: VaultProject[];
  refreshVaultProjects: () => Promise<void>;
  setVaultUnlockState: (v: UnlockState) => void;
  lockVault: () => Promise<void>;
  editVaultTarget: { projectId: string; key: string } | null;
  setEditVaultTarget: (t: { projectId: string; key: string } | null) => void;

  scan: ScanResult | null;
  scanning: boolean;
  cleanReport: CleanReport | null;
  runScan: () => Promise<void>;
  setCleanReport: (r: CleanReport | null) => void;

  /** Defender scan running from this window, and whether the user pressed Stop. */
  defenderScan: { kind: "quick" | "full" | "post-clean"; started: number } | null;
  defenderStopRequested: boolean;
  setDefenderScan: (s: AppStore["defenderScan"]) => void;
  setDefenderStopRequested: (v: boolean) => void;
}

const PAGES: Page[] = ["overview", "incidents", "processes", "network", "apps", "secrets", "persistence", "scan", "protection", "activity", "tools", "settings"];

/** `?page=processes` opens on that page (deep link; also used for UI previews). */
function initialPage(): Page {
  const p = new URLSearchParams(window.location.search).get("page");
  return PAGES.includes(p as Page) ? (p as Page) : "overview";
}

let toastId = 0;
let guardQueue: Promise<unknown> = Promise.resolve();

export const useApp = create<AppStore>((set, get) => ({
  page: initialPage(),
  setPage: (page) => set({ page, paletteOpen: false }),
  paletteOpen: false,
  setPaletteOpen: (paletteOpen) => set({ paletteOpen }),
  sidebarOpen: (() => {
    try {
      return localStorage.getItem("clickguard.sidebar") !== "closed";
    } catch {
      return true;
    }
  })(),
  setSidebarOpen: (sidebarOpen) => {
    try {
      localStorage.setItem("clickguard.sidebar", sidebarOpen ? "open" : "closed");
    } catch {
      // ignore
    }
    set({ sidebarOpen });
  },
  themePanelOpen: false,
  setThemePanelOpen: (themePanelOpen) => set({ themePanelOpen, paletteOpen: false }),
  wizardOpen: false,
  setWizardOpen: (wizardOpen) => set({ wizardOpen }),

  status: null,
  statusError: null,
  history: [],
  refreshStatus: async () => {
    try {
      const status = await api.getStatus();
      const sample = { t: Date.now(), total: status.net.total, suspicious: status.net.suspicious };
      set((s) => ({ status, statusError: null, history: [...s.history.slice(-59), sample] }));
    } catch (err) {
      set({ statusError: errText(err) });
    }
  },

  setGuard: (overrides) => {
    // Optimistic: flip the switch now, then apply in order on the backend.
    const current = get().status;
    if (current) {
      set({ status: { ...current, guard: { ...current.guard, ...overrides } } });
    }
    const run = async () => {
      const base = get().status?.guard ?? (await api.getStatus()).guard;
      const config: GuardConfig = {
        clipboard: base.clipboard,
        process: base.process,
        kill: base.kill,
        network: base.network,
        autoblock: base.autoblock,
        tripwire: base.tripwire,
        ...overrides,
      };
      try {
        const next = await api.setGuard(config);
        const st = get().status;
        if (st) set({ status: { ...st, guard: next, guard_error: null } });
      } catch (err) {
        get().fail("Could not change protection", err);
        await get().refreshStatus();
      }
    };
    const p = guardQueue.then(run, run);
    guardQueue = p.catch(() => {});
    return p;
  },

  toasts: [],
  toast: (t) => {
    const id = ++toastId;
    set((s) => ({ toasts: [...s.toasts.slice(-3), { ...t, id }] }));
    const ttl = t.kind === "error" ? 9000 : 5000;
    window.setTimeout(() => get().dismissToast(id), ttl);
  },
  dismissToast: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
  fail: (title, err) => {
    const admin = isAdminError(err) && !get().status?.harden.is_admin;
    get().toast({ kind: "error", title, body: errText(err), admin });
  },

  confirmReq: null,
  confirm: (req) =>
    new Promise<boolean>((resolve) => {
      set({ confirmReq: { ...req, resolve } });
    }),
  closeConfirm: (ok) => {
    const req = get().confirmReq;
    set({ confirmReq: null });
    req?.resolve(ok);
  },

  incidents: null,
  refreshIncidents: async () => {
    try {
      const incidents = await api.incidentsList();
      const sel = get().selectedIncident;
      const keep = sel && incidents.incidents.some((i) => i.id === sel);
      set({ incidents, selectedIncident: keep ? sel : (incidents.incidents[0]?.id ?? null) });
    } catch (err) {
      get().fail("Could not load incidents", err);
    }
  },
  selectedIncident: null,
  selectIncident: (selectedIncident) => set({ selectedIncident }),
  procQuery: "",
  investigate: (procQuery) => set({ procQuery, page: "processes" }),
  seenUntil: (() => {
    try {
      return localStorage.getItem("clickguard.seenUntil") ?? "";
    } catch {
      return "";
    }
  })(),
  markSeen: () => {
    const t = new Date().toISOString();
    try {
      localStorage.setItem("clickguard.seenUntil", t);
    } catch {
      // ignore
    }
    set({ seenUntil: t });
  },

  procScan: null,
  procScanning: false,
  scanProcesses: async () => {
    if (get().procScanning) return;
    set({ procScanning: true });
    try {
      set({ procScan: await api.processScan() });
    } catch (err) {
      get().fail("Process scan failed", err);
    } finally {
      set({ procScanning: false });
    }
  },

  senseRunning: false,
  runSense: async () => {
    if (get().senseRunning) return;
    const prevOpen = get().incidents?.summary.open ?? 0;
    set({ senseRunning: true });
    try {
      const res = await api.senseRun();
      const secs = (res.duration_ms / 1000).toFixed(1);
      const sel = get().selectedIncident;
      const keep = sel && res.incidents.incidents.some((i) => i.id === sel);
      set({
        procScan: res.procs,
        secretsScan: res.secrets,
        incidents: res.incidents,
        selectedIncident: keep ? sel : (res.incidents.incidents[0]?.id ?? null),
      });
      await get().refreshVaultProjects();
      const newCount = Math.max(0, res.incidents.summary.open - prevOpen);
      get().toast({
        kind: newCount > 0 ? "warn" : "ok",
        title: `Sense: ${res.new_findings} finding(s), ${newCount} new incident(s) · ${secs} s`,
      });
      if (newCount > 0) {
        get().setPage("incidents");
      }
    } catch (err) {
      get().fail("Sense scan failed", err);
    } finally {
      set({ senseRunning: false });
    }
  },

  secretsScan: null,
  secretsScanning: false,
  scanSecrets: async () => {
    if (get().secretsScanning) return;
    set({ secretsScanning: true });
    try {
      set({ secretsScan: await api.secretsScan() });
    } catch (err) {
      get().fail("Secret scan failed", err);
    } finally {
      set({ secretsScanning: false });
    }
  },
  updateSecretAcl: (path, acl) =>
    set((s) => {
      if (!s.secretsScan) return s;
      return {
        secretsScan: {
          ...s.secretsScan,
          files: s.secretsScan.files.map((f) => (f.path === path ? { ...f, acl } : f)),
        },
      };
    }),
  removeSecretFile: (path) =>
    set((s) => {
      if (!s.secretsScan) return s;
      const files = s.secretsScan.files.filter((f) => f.path !== path);
      return {
        secretsScan: {
          ...s.secretsScan,
          files,
          total: files.length,
          critical: files.filter((f) => f.risk === "Critical").length,
          high: files.filter((f) => f.risk === "High").length,
          medium: files.filter((f) => f.risk === "Medium").length,
        },
      };
    }),

  vaultProjects: [],
  refreshVaultProjects: async () => {
    try {
      const vaultProjects = await api.secretsProjects();
      set({ vaultProjects });
    } catch {
      // ignore if unavailable
    }
  },
  setVaultUnlockState: (vault) =>
    set((s) => (s.status ? { status: { ...s.status, vault } } : s)),
  lockVault: async () => {
    try {
      const vault = await api.secretsLock();
      get().setVaultUnlockState(vault);
      await get().refreshVaultProjects();
      get().toast({ kind: "info", title: "Vault locked" });
    } catch (err) {
      get().fail("Could not lock vault", err);
    }
  },
  editVaultTarget: null,
  setEditVaultTarget: (editVaultTarget) => set({ editVaultTarget }),

  scan: null,
  scanning: false,
  cleanReport: null,
  runScan: async () => {
    if (get().scanning) return;
    set({ scanning: true, cleanReport: null });
    try {
      set({ scan: await api.runScan() });
    } catch (err) {
      get().fail("Scan failed", err);
    } finally {
      set({ scanning: false });
    }
  },
  setCleanReport: (cleanReport) => set({ cleanReport }),

  defenderScan: null,
  defenderStopRequested: false,
  setDefenderScan: (defenderScan) => set({ defenderScan }),
  setDefenderStopRequested: (defenderStopRequested) => set({ defenderStopRequested }),
}));
