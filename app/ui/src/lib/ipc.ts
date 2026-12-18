// The only module that talks to the Rust backend.
import { invoke as tauriInvoke } from "@tauri-apps/api/core";

import type {
  AclInfo,
  AppNetList,
  AppNetResult,
  AppPrefs,
  ApprovalDecision,
  ApprovedCommand,
  BackupExportResult,
  BackupProjectInfo,
  BrowserScanResult,
  CanaryStatus,
  CleanReport,
  Conn,
  DefenderInfo,
  DefenderThreat,
  EventItem,
  FirewallRule,
  GitHistoryFinding,
  GuardConfig,
  GuardState,
  HardenStep,
  Hit,
  ImportResult,
  IncidentExportResult,
  IncidentList,
  IncidentStatus,
  IntelStatus,
  LogSettings,
  MaskedKey,
  PendingApproval,
  PersistenceEntry,
  ProcScan,
  ScanResult,
  SecretScan,
  SecretsSettings,
  SenseSummary,
  ShellIntegrationStatus,
  Status,
  StepResult,
  TripwireInfo,
  UninstallPlan,
  UninstallStep,
  UnlockState,
  VaultProject,
  WatchStatus,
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
  takePendingAction: () => invoke<string | null>("take_pending_action"),

  persistenceList: () => invoke<PersistenceEntry[]>("persistence_list"),
  persistenceDisable: (id: string) => invoke<string>("persistence_disable", { id }),
  persistenceDelete: (id: string) => invoke<string>("persistence_delete", { id }),
  canaryStatus: () => invoke<CanaryStatus>("canary_status"),
  canarySet: (enabled: boolean) => invoke<CanaryStatus>("canary_set", { enabled }),

  netConnections: (min: "low" | "medium" | "high" | null, limit = 400) =>
    invoke<Conn[]>("net_connections", { min, limit }),
  appsList: () => invoke<AppNetList>("apps_list"),
  appsFiles: (path: string) => invoke<string[]>("apps_files", { path }),
  appsSetBlocked: (path: string, blocked: boolean) => invoke<AppNetResult>("apps_set_blocked", { path, blocked }),
  firewallList: () => invoke<FirewallRule[]>("firewall_list"),
  firewallBlock: (program: string | null, ip: string | null) => invoke<string>("firewall_block", { program, ip }),
  firewallRemove: (id: string) => invoke<void>("firewall_remove", { id }),
  intelUpdate: () => invoke<IntelStatus>("intel_update"),

  incidentsList: () => invoke<IncidentList>("incidents_list"),
  incidentContain: (id: string) => invoke<StepResult[]>("incident_contain", { id }),
  incidentSetStatus: (id: string, status: IncidentStatus) => invoke<void>("incident_set_status", { id, status }),
  incidentSetRotated: (id: string, key: string, rotated: boolean) => invoke<void>("incident_set_rotated", { id, key, rotated }),
  incidentExport: (id: string, format: "md" | "json", dest?: string | null) =>
    invoke<IncidentExportResult>("incident_export", { id, format, dest: dest ?? null }),
  senseRun: () => invoke<SenseSummary>("sense_run"),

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

  secretsScan: () => invoke<SecretScan>("secrets_scan"),
  secretsRootsGet: () => invoke<string[]>("secrets_roots_get"),
  secretsRootsSet: (roots: string[]) => invoke<string[]>("secrets_roots_set", { roots }),
  secretsRestrict: (path: string) => invoke<AclInfo>("secrets_restrict", { path }),
  secretsUnrestrict: (path: string) => invoke<AclInfo>("secrets_unrestrict", { path }),
  secretsIgnore: (path: string) => invoke<void>("secrets_ignore", { path }),

  secretsProjects: () => invoke<VaultProject[]>("secrets_projects"),
  secretsKeys: (project: string, profile?: string | null) =>
    invoke<MaskedKey[]>("secrets_keys", { project, profile: profile ?? null }),
  secretsReveal: (project: string, key: string, profile?: string | null) =>
    invoke<string>("secrets_reveal", { project, key, profile: profile ?? null }),
  secretsCopy: (project: string, key: string, profile?: string | null) =>
    invoke<void>("secrets_copy", { project, key, profile: profile ?? null }),
  secretsSet: (project: string, key: string, value: string, profile?: string | null) =>
    invoke<void>("secrets_set", { project, key, value, profile: profile ?? null }),
  secretsDelete: (project: string, key: string, profile?: string | null) =>
    invoke<void>("secrets_delete", { project, key, profile: profile ?? null }),
  secretsImport: (
    path: string,
    strict: boolean,
    passphrase: string | null,
    resolutions?: Record<string, "vault" | "file">,
    profile?: string | null,
  ) => invoke<ImportResult>("secrets_import", { path, profile: profile ?? null, strict, passphrase, resolutions: resolutions ?? null }),
  secretsRestore: (project: string, deleteVault: boolean, passphrase?: string | null, profile?: string | null) =>
    invoke<string>("secrets_restore", { project, profile: profile ?? null, deleteVault, passphrase: passphrase ?? null }),
  secretsGitHistoryCached: () => invoke<GitHistoryFinding[]>("secrets_git_history_cached"),
  secretsGitHistoryScan: () => invoke<GitHistoryFinding[]>("secrets_git_history_scan"),
  secretsShellStatus: () => invoke<ShellIntegrationStatus>("secrets_shell_status"),
  secretsShellSet: (install: boolean) => invoke<ShellIntegrationStatus>("secrets_shell_set", { install }),
  secretsVscodeSnippet: (profile?: string | null) => invoke<string>("secrets_vscode_snippet", { profile: profile ?? null }),
  openExternalUrl: (url: string) => invoke<void>("open_external_url", { url }),
  secretsUnlock: (project: string, passphrase?: string | null) => invoke<UnlockState>("secrets_unlock", { project, passphrase: passphrase ?? null }),
  secretsLock: () => invoke<UnlockState>("secrets_lock"),
  secretsSettingsGet: () => invoke<SecretsSettings>("secrets_settings_get"),
  secretsSettingsSet: (autoLockMinutes: number) => invoke<SecretsSettings>("secrets_settings_set", { autoLockMinutes }),
  secretsWatchStatus: () => invoke<WatchStatus>("secrets_watch_status"),
  secretsDecoysSet: (on: boolean) => invoke<WatchStatus>("secrets_decoys_set", { on }),
  secretsApprovals: () => invoke<PendingApproval[]>("secrets_approvals"),
  secretsApprove: (id: string, decision: ApprovalDecision) => invoke<void>("secrets_approve", { id, decision }),
  secretsApprovedList: () => invoke<ApprovedCommand[]>("secrets_approved_list"),
  secretsApprovedClear: (project?: string | null) => invoke<void>("secrets_approved_clear", { project: project ?? null }),
  secretsHelloAvailable: () => invoke<boolean>("secrets_hello_available"),
  secretsHelloEnable: (project: string) => invoke<void>("secrets_hello_enable", { project }),
  secretsUnlockHello: (project: string) => invoke<UnlockState>("secrets_unlock_hello", { project }),
  secretsRecoverySet: (project: string, passphrase?: string | null) =>
    invoke<string>("secrets_recovery_set", { project, passphrase: passphrase ?? null }),
  secretsRecoveryClear: (project: string) => invoke<void>("secrets_recovery_clear", { project }),
  secretsExportBackup: (dest?: string | null, project?: string | null) =>
    invoke<BackupExportResult>("secrets_export_backup", { dest: dest ?? null, project: project ?? null }),
  secretsInspectBackup: (src: string) => invoke<BackupProjectInfo[]>("secrets_inspect_backup", { src }),
  secretsImportBackup: (
    src: string,
    phrases: Record<string, string>,
    strictPassphrases: Record<string, string>,
    replace: boolean,
  ) => invoke<string[]>("secrets_import_backup", { src, phrases, strictPassphrases, replace }),

  logSettingsGet: () => invoke<LogSettings>("log_settings_get"),
  logSettingsSet: (retentionDays: number) => invoke<LogSettings>("log_settings_set", { retentionDays }),
  uninstallPlan: (restoreEnv: boolean, keepData = true) =>
    invoke<UninstallPlan>("uninstall_plan", { restoreEnv, keepData }),
  uninstallCleanup: (restoreEnv: boolean, keepData = true) =>
    invoke<UninstallStep[]>("uninstall_cleanup", { restoreEnv, keepData }),
  browserExtensionsScan: () => invoke<BrowserScanResult>("browser_extensions_scan"),
  browserExtensionsOpen: (browser: string) => invoke<void>("browser_extensions_open", { browser }),
  appPrefsGet: () => invoke<AppPrefs>("app_prefs_get"),
  appPrefsSet: (onboarded: boolean) => invoke<void>("app_prefs_set", { onboarded }),
  installCliNow: () => invoke<HardenStep[]>("install_cli_now"),
};
