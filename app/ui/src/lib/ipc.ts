// The only module that talks to the Rust backend.
import { invoke as tauriInvoke } from "@tauri-apps/api/core";

import type {
  CleanReport,
  Conn,
  DefenderInfo,
  DefenderThreat,
  EventItem,
  FirewallRule,
  GuardConfig,
  GuardState,
  HardenStep,
  Hit,
  IncidentList,
  IncidentStatus,
  StepResult,
  IntelStatus,
  ProcScan,
  ScanResult,
  Status,
  TripwireInfo,
} from "./types";

// `pnpm web:dev` in a plain browser has no Tauri backend: serve demo data so the UI can be
// styled there. The import is dev-only, so the mock never ships in the app bundle.
const inTauri = "__TAURI_INTERNALS__" in window;
async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!inTauri && import.meta.env.DEV) {
    const { mockInvoke } = await import("./mock");
    return (await mockInvoke(cmd, args)) as T;
  }
  return tauriInvoke<T>(cmd, args);
}

/** Text of any error the backend returns (it rejects with plain strings). */
export function errText(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err ?? "Unknown error");
}

/** True when an error means "run as administrator". */
export function isAdminError(err: unknown): boolean {
  const msg = errText(err).toLowerCase();
  return ["administrator", "elevation", "access is denied", "needs admin", "0x80070005"].some((m) => msg.includes(m));
}

export const api = {
  getStatus: () => invoke<Status>("get_status"),
  setGuard: (config: GuardConfig) => invoke<GuardState>("set_guard", { config }),
  relaunchAdmin: () => invoke<void>("relaunch_admin"),
  openDataDir: () => invoke<void>("open_data_dir"),

  netConnections: (min: "low" | "medium" | "high" | null, limit = 400) =>
    invoke<Conn[]>("net_connections", { min, limit }),
  firewallList: () => invoke<FirewallRule[]>("firewall_list"),
  firewallBlock: (program: string | null, ip: string | null) => invoke<string>("firewall_block", { program, ip }),
  firewallRemove: (id: string) => invoke<void>("firewall_remove", { id }),
  intelUpdate: () => invoke<IntelStatus>("intel_update"),

  incidentsList: () => invoke<IncidentList>("incidents_list"),
  incidentContain: (id: string) => invoke<StepResult[]>("incident_contain", { id }),
  incidentSetStatus: (id: string, status: IncidentStatus) => invoke<void>("incident_set_status", { id, status }),

  processScan: () => invoke<ProcScan>("process_scan"),
  processKill: (pid: number) => invoke<void>("process_kill", { pid }),
  processQuarantine: (pid: number, path: string) => invoke<string>("process_quarantine", { pid, path }),
  revealPath: (path: string) => invoke<void>("reveal_path", { path }),

  runScan: () => invoke<ScanResult>("run_scan"),
  runClean: (indices: number[], defenderScan: boolean) => invoke<CleanReport>("run_clean", { indices, defenderScan }),
  defenderStatus: () => invoke<DefenderInfo>("defender_status"),
  defenderScan: (kind: "quick" | "full") => invoke<DefenderThreat[]>("defender_scan", { kind }),
  defenderCancel: () => invoke<void>("defender_cancel"),
  defenderOffline: () => invoke<void>("defender_offline"),

  applyHarden: (runDialog: boolean, logging: boolean, autostart: boolean) =>
    invoke<HardenStep[]>("apply_harden", { runDialog, logging, autostart }),
  revertHarden: (runDialog: boolean, logging: boolean, autostart: boolean) =>
    invoke<HardenStep[]>("revert_harden", { runDialog, logging, autostart }),
  tripwireStatus: () => invoke<TripwireInfo>("tripwire_status"),
  tripwireSet: (on: boolean) => invoke<number>("tripwire_set", { on }),
  acceptBaseline: () => invoke<void>("accept_baseline"),

  recentEvents: (limit = 300) => invoke<EventItem[]>("recent_events", { limit }),
  checkText: (text: string) => invoke<Hit[]>("check_text", { text }),
  releaseBlocked: () => invoke<string>("release_blocked"),
  allowlistGet: () => invoke<string[]>("allowlist_get"),
  allowlistAdd: (domain: string) => invoke<string[]>("allowlist_add", { domain }),
  allowlistRemove: (domain: string) => invoke<string[]>("allowlist_remove", { domain }),
};
