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

export interface Status {
  guard: GuardState;
  guard_error: string | null;
  harden: HardenState;
  data_dir: string;
  last_blocked: string | null;
  net: NetStats;
  dns_live: boolean;
  intel: IntelStatus;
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
  kind: "process" | "credential" | "setting" | "endpoint";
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
