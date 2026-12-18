// Payloads of the Rust commands in app/src-tauri/src/main.rs. Every string in them can come
// from malware (process names, paths, domains, command lines): React escapes text, so never
// feed them to dangerouslySetInnerHTML.

export type Severity = "Low" | "Medium" | "High" | "Critical";

export interface GuardConfig {
  clipboard: boolean;
  process: boolean;
  kill: boolean;
  network: boolean;
  autoblock: boolean;
  tripwire: boolean;
  canary?: boolean;
}
export interface GuardState extends GuardConfig {
  running: boolean;
}

export interface HardenState {
  run_dialog_blocked: boolean;
  script_logging: boolean;
  autostart: string | null;
  is_admin: boolean;
}

export interface NetStats {
  total: number;
  suspicious: number;
  critical: number;
  processes: number;
}

export interface SourceStatus {
  name: string;
  entries: number;
  updated: string | null;
  error: string | null;
}
export interface IntelStatus {
  bad_ips: number;
  bad_domains: number;
  updated: string | null;
  sources: SourceStatus[];
}

export interface CanaryFile {
  path: string;
  project: string;
  key_names: string[];
}

export interface CanaryStatus {
  enabled: boolean;
  count: number;
  canaries: CanaryFile[];
}

export interface Status {
  guard: GuardState;
  guard_error: string | null;
  harden: HardenState;
  data_dir: string;
  last_blocked: string | null;
  net: NetStats;
  dns_live: boolean;
  proc_etw?: boolean;
  canary?: CanaryStatus;
  intel: IntelStatus;
  vault?: UnlockState;
  pending_approvals?: number;
}

export interface Conn {
  time: string;
  pid: number;
  process: string;
  path: string;
  remote_ip: string;
  remote_port: number;
  domain: string | null;
  severity: Severity | null;
  reasons: string[];
  signed: boolean | null;
  action: string | null;
  first_seen?: string | null;
  first_seen_label?: string | null;
}

/** One program in the per-app internet control list (`apps_list`). Names and paths are untrusted. */
export interface AppNetEntry {
  id: string;
  name: string;
  path: string;
  /** Folder blocked with the app; empty = main program only. */
  folder: string;
  publisher: string;
  source: "start-menu" | "installed" | "windows-tool" | "online" | "rule";
  state: "allowed" | "blocked" | "partial";
  rules: number;
  missing: number;
  online: number;
  remotes: string[];
  protected: string | null;
  hint: string | null;
  exists: boolean;
}

export interface AppNetList {
  apps: AppNetEntry[];
  admin: boolean;
}

export interface AppNetResult {
  state: "allowed" | "blocked";
  added: number;
  removed: number;
  dropped: number;
  still_online: number;
}

export interface FirewallRule {
  n: string;
  i: string;
}

export interface FindingView {
  idx: number;
  severity: Severity;
  area: string;
  location: string;
  reason: string;
  evidence: string;
  fix: string | null;
  recommended: boolean;
}
export interface ScanResult {
  findings: FindingView[];
  malware_ran: boolean;
}

export interface ActionResult {
  action: string;
  location: string;
  ok: boolean;
  error: string | null;
}
export interface CleanReport {
  results: ActionResult[];
  backup_dir: string;
  defender_scan_ran: boolean;
  defender_scan_error: string | null;
  defender_remaining: string[];
  malware_ran: boolean;
}

export interface DefenderThreat {
  Id: number;
  Name: string;
  Sev: number;
  Ran: boolean;
  Res: string;
}
export interface DefenderInfo {
  status: { Av: boolean; Rtp: boolean; Age: number } | null;
  threats: DefenderThreat[];
}

export interface HardenStep {
  name: string;
  status: string;
  detail: string;
}

export interface TripwireTarget {
  path: string;
  what: string;
  is_dir: boolean;
}
export interface TripwireInfo {
  status: { enabled: boolean; admin: boolean; targets: number };
  targets: TripwireTarget[];
}

export interface Hit {
  rule: string;
  severity: Severity;
  why: string;
}

export interface EventItem {
  time: string;
  source: string;
  severity: Severity;
  summary: string;
  detail: string;
  meta?: {
    kind?: string;
    target?: string;
    process?: string;
    rules?: string[];
  };
}

export interface ProcEntry {
  pid: number;
  ppid: number | null;
  name: string;
  parent_name: string;
  path: string;
  cmdline: string;
  memory: number;
  cpu: number;
  started: number;
  signed: boolean | null;
  signer: string;
  system: boolean;
  user_folder: boolean;
  connections: number;
  risk: Severity | null;
  reasons: string[];
  score: number;
  first_seen?: string | null;
  first_seen_label?: string | null;
}
export interface ProcScan {
  processes: ProcEntry[];
  total: number;
  suspicious: number;
  critical: number;
  unsigned_user: number;
  scanned_at: string;
}

// ---------------------------------------------------------------- incidents

export type IncidentStatus = "open" | "contained" | "resolved";

export interface IncidentAlert {
  time: string;
  source: string;
  severity: Severity;
  summary: string;
  detail: string;
  kind: string;
  action: string | null;
}
export interface Technique {
  id: string;
  name: string;
}
export interface PathNode {
  id: string;
  kind: "remote" | "process" | "parent" | "target" | "clipboard" | "setting";
  label: string;
  sub: string;
  state: "attacker" | "asset" | "contained";
  col: number;
}
export interface PathEdge {
  from: string;
  to: string;
  label: string;
}
export interface IncidentAsset {
  kind: "process" | "credential" | "setting" | "endpoint" | "secret";
  name: string;
  sub: string;
  path: string | null;
  pid: number | null;
  alive: boolean;
  risk: number;
  tags: string[];
  state: "compromised" | "targeted" | "contained" | "safe";
  note: string;
}
export interface RotationItem {
  key: string;
  rotated: boolean;
  provider?: string | null;
  console_url?: string | null;
  source?: string | null;
}
export interface Recommendation {
  title: string;
  detail: string;
  steps: string[];
  action: "contain" | "block-ip" | "review" | "resolve";
}
export interface Incident {
  id: string;
  title: string;
  summary: string;
  severity: Severity;
  status: IncidentStatus;
  auto_contained: boolean;
  first: string;
  last: string;
  contained_at: string | null;
  resolved_at: string | null;
  alerts: IncidentAlert[];
  responses: IncidentAlert[];
  sources: string[];
  techniques: Technique[];
  nodes: PathNode[];
  edges: PathEdge[];
  assets: IncidentAsset[];
  recommendation: Recommendation | null;
  rotation_keys?: RotationItem[];
  confidence: number;
}
export interface IncidentSummary {
  alerts_today: number;
  noise_today: number;
  grouped_today: number;
  incidents_today: number;
  open: number;
  needs_you: number;
  resolved: number;
  threat_level: "calm" | "elevated" | "critical";
  last_critical: string | null;
  auto_closed_pct: number;
}
export interface IncidentList {
  summary: IncidentSummary;
  incidents: Incident[];
}
export interface StepResult {
  name: string;
  ok: boolean;
  detail: string;
}

// ---------------------------------------------------------------- secrets

export type GitState = "tracked" | "ignored" | "unignored" | "not_git";
export type AclState = "broad" | "inherited" | "restricted" | "unknown";

export interface AclInfo {
  state: AclState;
  detail: string;
  can_undo: boolean;
}

export interface SecretHit {
  key_name: string;
  pattern_id: string;
  pattern_name: string;
  severity: Severity;
  masked: string;
}

export interface SecretFile {
  path: string;
  project_root: string | null;
  project_name: string;
  kind: string;
  secrets: SecretHit[];
  git_tracked: boolean;
  git_ignored: boolean;
  git_state: GitState;
  modified: string | null;
  acl: AclInfo;
  risk: Severity;
}

export interface SecretScan {
  files: SecretFile[];
  total: number;
  critical: number;
  high: number;
  medium: number;
  protected_projects: number;
  roots: string[];
  partial: boolean;
  scanned_at: string;
  duration_ms: number;
}

export type VaultMode = "standard" | "strict";
export type ConflictPrefer = "vault" | "file";

export interface VaultProject {
  project_id: string;
  name: string;
  root: string;
  mode: VaultMode;
  key_count: number;
  key_names: string[];
  profiles?: string[];
  created: string;
  updated: string;
  last_used: string | null;
  unlocked: boolean;
  remaining_secs: number | null;
  hello_enabled?: boolean;
  has_recovery?: boolean;
  score?: number;
}

export interface MaskedKey {
  key: string;
  masked: string;
  updated: string;
}

export interface UnlockState {
  any_unlocked: boolean;
  remaining_secs: number | null;
  auto_lock_minutes: number;
}

export interface ImportResult {
  needs_resolution: boolean;
  conflicts: string[];
  project_id: string;
  project_name: string;
  project_root: string;
  key_count: number;
  merged: boolean;
  gitignore_added: string[];
}

export interface SecretsSettings {
  auto_lock_minutes: number;
}

export interface DecoyFile {
  path: string;
  project: string;
  key_names: string[];
}

export interface LastSecretRead {
  time: string;
  process: string;
  target: string;
  severity: Severity;
  action: string | null;
}

export interface WatchStatus {
  decoys_enabled: boolean;
  decoy_count: number;
  watched_secrets: number;
  tripwire_armed: boolean;
  guard_tripwire: boolean;
  admin: boolean;
  last_read: LastSecretRead | null;
  decoys: DecoyFile[];
}

export type ApprovalDecision = "once" | "always" | "deny";

export interface PendingApproval {
  id: string;
  project_id: string;
  project_name: string;
  command_name: string;
  command_path: string;
  client_pid: number;
  client_exe: string;
  client_signed: boolean;
  parent_name: string;
  key_count: number;
  created: string;
}

export interface ApprovedCommand {
  project_id: string;
  cmd_key: string;
  parent: string;
  command_label: string;
  created: string;
}

export interface LogSettings {
  retention_days: number;
  live_bytes: number;
  rotated_bytes: number;
  rotated_files: number;
}

export interface UninstallStep {
  name: string;
  status: "ok" | "skip" | "fail";
  detail: string;
}

export interface UninstallPlan {
  steps: UninstallStep[];
  vault_count: number;
}

export interface BackupProjectInfo {
  project_id: string;
  name: string;
  root: string;
  mode: VaultMode;
  key_count: number;
  exists_locally: boolean;
}

export interface BackupExportResult {
  path: string;
  projects: string[];
}

export interface IncidentExportResult {
  path: string;
  content: string;
}

export interface SenseSummary {
  new_findings: number;
  new_incidents: number;
  duration_ms: number;
  procs: ProcScan;
  secrets: SecretScan;
  incidents: IncidentList;
}

export type PersistenceDiff = "added" | "changed" | "removed" | "unchanged";

export interface PersistenceEntry {
  id: string;
  category: string;
  name: string;
  location: string;
  command: string;
  exe_path: string;
  signed: boolean | null;
  signer: string;
  first_seen: string;
  change: PersistenceDiff;
  removable: boolean;
}

export interface GitHistoryFinding {
  repo_root: string;
  commit: string;
  date: string;
  file: string;
  key_name: string;
  pattern_name: string;
  severity: Severity;
  masked: string;
}

export interface ShellIntegrationStatus {
  installed: boolean;
  profile_paths: string[];
  active_profiles: string[];
}

export interface ExtensionEntry {
  browser: string;
  profile: string;
  id: string;
  name: string;
  version: string;
  sideloaded: boolean;
  is_new: boolean;
  permissions: string[];
  host_permissions: string[];
  reasons: string[];
  risk: Severity;
  path: string;
}

export interface BrowserScanResult {
  extensions: ExtensionEntry[];
  total: number;
  risky: number;
  new_count: number;
  scanned_at: string;
}

export interface AppPrefs {
  onboarded: boolean;
}
