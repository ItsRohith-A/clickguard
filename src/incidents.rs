//! Incidents: alerts correlated into one case each.
//!
//! The event log has one line per alert. An attack produces many (a blocked paste, the shell it
//! started, the stealer's connection to Telegram, its reads of browser passwords). This module
//! groups High/Critical alerts that share a program (or, for system tampering, a day) and sit
//! close together in time, ties a ClickFix paste to the shell that followed it, and gives each
//! incident a title, MITRE ATT&CK techniques, an attack path, affected assets, a triage timeline
//! and a recommended response. Lower alerts are counted as noise.
//!
//! Incident status (open / contained / resolved) is kept in `incidents.json`. Incidents whose
//! every attacker step was already stopped (paste blocked, process killed) start as contained.

use crate::rules::Severity;
use crate::store::{self, EventMeta};
use crate::util;
use chrono::{DateTime, Duration as ChronoDuration, Local};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

/// Two alerts of one program further apart than this start a new incident.
const GAP_MINUTES: i64 = 60;
/// A ClickFix paste and a malicious shell this close together are one attack.
const PASTE_TO_EXEC_MINUTES: i64 = 5;
/// How far back incidents are built.
const LOOKBACK_DAYS: i64 = 14;

#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub time: String,
    pub source: String,
    pub severity: Severity,
    pub summary: String,
    pub detail: String,
    pub kind: String,
    pub action: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Technique {
    pub id: &'static str,
    pub name: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct Node {
    pub id: String,
    /// remote, process, parent, target, clipboard, setting
    pub kind: &'static str,
    pub label: String,
    pub sub: String,
    /// attacker, asset, contained
    pub state: &'static str,
    /// Column in the attack path (0 = left).
    pub col: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Asset {
    /// process, credential, setting, endpoint
    pub kind: &'static str,
    pub name: String,
    pub sub: String,
    pub path: Option<String>,
    pub pid: Option<u32>,
    pub alive: bool,
    pub risk: u8,
    pub tags: Vec<String>,
    /// compromised, targeted, contained, safe
    pub state: &'static str,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Recommendation {
    pub title: String,
    pub detail: String,
    pub steps: Vec<String>,
    /// contain, block-ip, review, resolve
    pub action: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Open,
    Contained,
    Resolved,
}

#[derive(Debug, Clone, Serialize)]
pub struct RotationItem {
    pub key: String,
    pub rotated: bool,
    pub provider: Option<String>,
    pub console_url: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Incident {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub severity: Severity,
    pub status: Status,
    /// True when ClickGuard itself already stopped every step (no human needed).
    pub auto_contained: bool,
    pub first: String,
    pub last: String,
    pub contained_at: Option<String>,
    pub resolved_at: Option<String>,
    pub alerts: Vec<Alert>,
    pub responses: Vec<Alert>,
    pub sources: Vec<String>,
    pub techniques: Vec<Technique>,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub assets: Vec<Asset>,
    pub recommendation: Option<Recommendation>,
    pub rotation_keys: Vec<RotationItem>,
    /// How sure the rules are that this is malicious (0–100).
    pub confidence: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub alerts_today: usize,
    pub noise_today: usize,
    pub grouped_today: usize,
    pub incidents_today: usize,
    pub open: usize,
    pub needs_you: usize,
    pub resolved: usize,
    /// calm, elevated, critical
    pub threat_level: &'static str,
    pub last_critical: Option<String>,
    /// Share of today's alerts that needed no person (0–100).
    pub auto_closed_pct: f32,
}

#[derive(Debug, Clone, Serialize)]
pub struct IncidentList {
    pub summary: Summary,
    pub incidents: Vec<Incident>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StepResult {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

// ------------------------------------------------------------------ state file

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Saved {
    status: Option<Status>,
    contained_at: Option<String>,
    resolved_at: Option<String>,
    #[serde(default)]
    rotated: HashMap<String, bool>,
}

fn state_path() -> std::path::PathBuf {
    store::data_dir().join("incidents.json")
}

fn load_state() -> HashMap<String, Saved> {
    std::fs::read_to_string(state_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save_state(m: &HashMap<String, Saved>) -> anyhow::Result<()> {
    std::fs::write(state_path(), serde_json::to_string_pretty(m)?)?;
    Ok(())
}

// ------------------------------------------------------------------ reading events

#[derive(Debug, Clone)]
struct Ev {
    time: DateTime<Local>,
    time_raw: String,
    source: String,
    severity: Severity,
    summary: String,
    detail: String,
    meta: EventMeta,
}

fn parse_sev(v: &serde_json::Value) -> Option<Severity> {
    match v.as_str()? {
        "Low" => Some(Severity::Low),
        "Medium" => Some(Severity::Medium),
        "High" => Some(Severity::High),
        "Critical" => Some(Severity::Critical),
        _ => None,
    }
}

/// Events written before `meta` existed: pull the program name and PID out of the summary.
static OLD_PROC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b([\w.\-]+?\.exe)\s*(?:\(pid (\d+)\)|pid (\d+))").unwrap());

fn backfill(e: &mut Ev) {
    if e.meta.kind.is_none() {
        e.meta.kind = Some(
            match e.source.as_str() {
                "clipboard" if e.summary.contains("BLOCKED") => "clickfix-paste",
                "clipboard" => "clipper",
                "process" if e.summary.starts_with("user stopped") => "response",
                "process" => "exec",
                "network" => "network",
                "tripwire" => "cred-read",
                "tamper" => "tamper",
                "persistence" => "persistence",
                "clean" => "response",
                "guard" => "evasion",
                _ => "other",
            }
            .to_string(),
        );
    }
    if e.meta.process.is_none() {
        if let Some(c) = OLD_PROC.captures(&e.summary) {
            e.meta.process = Some(c[1].trim().to_lowercase());
            e.meta.pid = c.get(2).or_else(|| c.get(3)).and_then(|m| m.as_str().parse().ok());
        }
    }
    if e.meta.rules.is_empty() {
        // "... [rule-a, rule-b]" in old process / clipboard summaries.
        if let (Some(i), Some(j)) = (e.summary.rfind('['), e.summary.rfind(']')) {
            if i < j {
                e.meta.rules = e.summary[i + 1..j].split(',').map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
            }
        }
        if e.meta.rules.is_empty() && matches!(e.meta.kind.as_deref(), Some("tamper" | "persistence")) {
            e.meta.rules = vec![e.summary.clone()];
        }
    }
    if e.meta.target.is_none() && matches!(e.meta.kind.as_deref(), Some("tamper" | "persistence")) {
        // Summary is "<area> <location>".
        e.meta.target = e.summary.split_once(' ').map(|(_, loc)| loc.trim().to_string());
    }
    if e.meta.path.is_none() && e.source == "network" {
        // Old network detail: "reasons | path".
        if let Some((_, p)) = e.detail.rsplit_once(" | ") {
            if p.contains('\\') {
                e.meta.path = Some(p.trim().to_string());
            }
        }
    }
}

fn read_events() -> Vec<Ev> {
    let since = Local::now() - ChronoDuration::days(LOOKBACK_DAYS);
    let mut out = Vec::new();
    for v in store::read_events(since) {
        let Some(time_raw) = v["time"].as_str() else { continue };
        let Ok(t) = DateTime::parse_from_rfc3339(time_raw) else { continue };
        let time = t.with_timezone(&Local);
        if time < since {
            continue;
        }
        let Some(severity) = parse_sev(&v["severity"]) else { continue };
        let mut e = Ev {
            time,
            time_raw: time_raw.to_string(),
            source: v["source"].as_str().unwrap_or("").to_string(),
            severity,
            summary: v["summary"].as_str().unwrap_or("").to_string(),
            detail: v["detail"].as_str().unwrap_or("").to_string(),
            meta: serde_json::from_value(v["meta"].clone()).unwrap_or_default(),
        };
        backfill(&mut e);
        out.push(e);
    }
    out.sort_by_key(|e| e.time);
    out
}

fn kind(e: &Ev) -> &str {
    e.meta.kind.as_deref().unwrap_or("other")
}

fn is_response(e: &Ev) -> bool {
    kind(e) == "response" || e.source == "clean"
}

/// Correlation key: the program behind the alert, else a per-kind bucket.
fn key_of(e: &Ev) -> String {
    if let Some(p) = e.meta.path.as_deref().filter(|p| !p.is_empty()) {
        return format!("p:{}", p.to_lowercase());
    }
    if let Some(n) = e.meta.process.as_deref().filter(|n| !n.is_empty() && *n != "unknown") {
        return format!("n:{n}");
    }
    match kind(e) {
        "clickfix-paste" => "clipboard".into(),
        "tamper" => format!("tamper:{}", e.time.format("%Y-%m-%d")),
        "persistence" => format!("persist:{}", e.meta.target.clone().unwrap_or_default().to_lowercase()),
        k => format!("s:{}:{k}", e.source),
    }
}

// ------------------------------------------------------------------ building

fn technique(rule_or_kind: &str) -> Option<Technique> {
    let r = rule_or_kind.to_lowercase();
    let t = |id, name| Some(Technique { id, name });
    if r == "clickfix-paste" || r.contains("fake-verification") {
        return t("T1204.004", "User Execution: Malicious Copy and Paste");
    }
    if r.contains("download-and-execute") || r.contains("hidden-powershell") || r.contains("shell-from-run-dialog") {
        return t("T1059.001", "Command and Scripting Interpreter: PowerShell");
    }
    if r.contains("mshta") {
        return t("T1218.005", "System Binary Proxy Execution: Mshta");
    }
    if r.contains("rundll") {
        return t("T1218.011", "System Binary Proxy Execution: Rundll32");
    }
    if r.contains("msiexec") {
        return t("T1218.007", "System Binary Proxy Execution: Msiexec");
    }
    if r.contains("lolbin") {
        return t("T1105", "Ingress Tool Transfer");
    }
    if r.contains("child-of-malicious") {
        return t("T1059", "Command and Scripting Interpreter");
    }
    if r.contains("encoded") {
        return t("T1027", "Obfuscated Files or Information");
    }
    if r.contains("deno") {
        return t("T1059.007", "Command and Scripting Interpreter: JavaScript");
    }
    if r == "cred-read" {
        return t("T1555.003", "Credentials from Web Browsers");
    }
    if r == "secret-read-key" || r.contains("private-key") {
        return t("T1552.004", "Unsecured Credentials: Private Keys");
    }
    if r == "secret-read" || r.contains("secret-file") {
        return t("T1552.001", "Unsecured Credentials: Credentials In Files");
    }
    if r.contains("password-store") {
        return t("T1555", "Credentials from Password Stores");
    }
    if r == "clipper" {
        return t("T1115", "Clipboard Data");
    }
    if r.contains("ransomware") {
        return t("T1486", "Data Encrypted for Impact");
    }
    if r.contains("telegram") || r.contains("discord") || r.contains("paste") || r.contains("file drop") || r.contains("webhook") {
        return t("T1567", "Exfiltration Over Web Service");
    }
    if r.contains("tor") {
        return t("T1090.003", "Proxy: Multi-hop Proxy");
    }
    if r.contains("threat intel") || r.contains("feodo") || r.contains("ipsum") || r.contains("rat port") || r.contains("hagezi") {
        return t("T1071", "Application Layer Protocol (C2)");
    }
    if r.contains("public-ip") || r.contains("ip lookup") {
        return t("T1016", "System Network Configuration Discovery");
    }
    if r == "network" {
        return t("T1071", "Application Layer Protocol (C2)");
    }
    if r == "evasion" || r.contains("exclusion") {
        return t("T1562.001", "Impair Defenses: Disable or Modify Tools");
    }
    if r.contains("proxy") {
        return t("T1090", "Proxy");
    }
    if r.contains("certificate") {
        return t("T1553.004", "Subvert Trust Controls: Install Root Certificate");
    }
    if r.contains("hosts") || r.contains("dns") {
        return t("T1565.001", "Data Manipulation: Stored Data Manipulation");
    }
    if r.contains("service") {
        return t("T1543.003", "Create or Modify System Process: Windows Service");
    }
    if r.contains("task") {
        return t("T1053.005", "Scheduled Task/Job: Scheduled Task");
    }
    if r == "persistence" || r.contains("run key") || r.contains("autorun") || r.contains("startup") {
        return t("T1547.001", "Boot or Logon Autostart: Registry Run Keys / Startup Folder");
    }
    None
}

fn sev_risk(s: Severity) -> u8 {
    match s {
        Severity::Critical => 92,
        Severity::High => 74,
        Severity::Medium => 45,
        Severity::Low => 15,
    }
}

fn stable_id(key: &str, first: &str) -> String {
    let h = store::text_hash(&format!("{key}|{first}"));
    format!("INC-{}", 1000 + (h % 9000))
}

fn short_path_folder(path: &str) -> String {
    let p = path.to_lowercase();
    for (needle, label) in [
        ("\\appdata\\local\\temp\\", "Temp folder"),
        ("\\downloads\\", "Downloads"),
        ("\\desktop\\", "Desktop"),
        ("\\appdata\\roaming\\", "AppData\\Roaming"),
        ("\\appdata\\local\\", "AppData\\Local"),
        ("\\program files", "Program Files"),
        ("\\windows\\", "Windows"),
        ("\\users\\public\\", "Public folder"),
    ] {
        if p.contains(needle) {
            return label.into();
        }
    }
    "program".into()
}

fn display_name(path: &Option<String>, process: &Option<String>) -> String {
    if let Some(p) = path.as_deref().filter(|p| !p.is_empty()) {
        if let Some(n) = std::path::Path::new(p).file_name() {
            return n.to_string_lossy().to_string();
        }
    }
    process.clone().unwrap_or_else(|| "unknown program".into())
}

fn build(id_key: &str, evs: &[&Ev], responses: &[&Ev], saved: Option<&Saved>) -> Incident {
    let first = evs.first().map(|e| e.time_raw.clone()).unwrap_or_default();
    let last = evs.last().map(|e| e.time_raw.clone()).unwrap_or_default();
    let severity = evs.iter().map(|e| e.severity).max().unwrap_or(Severity::High);
    let kinds: BTreeSet<&str> = evs.iter().map(|e| kind(e)).collect();
    let has = |k: &str| kinds.contains(k);

    // The attacking program (first one that names a process).
    let prog_ev = evs.iter().find(|e| e.meta.process.is_some() || e.meta.path.is_some());
    let prog_path = prog_ev.and_then(|e| e.meta.path.clone());
    let prog_name = display_name(&prog_path, &prog_ev.and_then(|e| e.meta.process.clone()));
    let prog_pid = evs.iter().rev().find_map(|e| e.meta.pid);
    let parent = evs.iter().find_map(|e| e.meta.parent.clone());

    // Is the program still running (same PID, same file)?
    let alive = match prog_pid {
        Some(pid) => crate::procwatch::process_info(pid)
            .map(|(name, path)| {
                prog_path.as_deref().map(|p| p.eq_ignore_ascii_case(&path)).unwrap_or(name == prog_name.to_lowercase())
            })
            .unwrap_or(false),
        None => false,
    };

    // ---------------- title + summary
    let n = evs.len();
    let (title, summary) = if has("secret-read") {
        let what: BTreeSet<String> = evs.iter().filter(|e| kind(e) == "secret-read").filter_map(|e| e.meta.target.clone()).collect();
        (
            format!("Secret files read by {prog_name}"),
            format!("{prog_name} read {} — treat these keys as exposed.", what.into_iter().take(3).collect::<Vec<_>>().join(", ")),
        )
    } else if has("cred-read") {
        let what: BTreeSet<String> = evs.iter().filter(|e| kind(e) == "cred-read").filter_map(|e| e.meta.target.clone()).collect();
        (
            format!("Credential theft attempt by {prog_name}"),
            format!("{prog_name} read {} — files infostealers go after.", what.into_iter().take(3).collect::<Vec<_>>().join(", ")),
        )
    } else if has("network") && evs.iter().any(|e| e.meta.rules.iter().any(|r| {
        let r = r.to_lowercase();
        r.contains("telegram") || r.contains("discord") || r.contains("paste") || r.contains("webhook") || r.contains("file drop")
    })) {
        let dest = evs.iter().find_map(|e| e.meta.domain.clone().or(e.meta.remote_ip.clone())).unwrap_or_default();
        (format!("Possible data theft by {prog_name}"), format!("{prog_name} sent data to {dest}, a channel stealers use to upload what they took."))
    } else if has("exec") && has("clickfix-paste") {
        (format!("ClickFix attack via {prog_name}"), "A web page put a command on the clipboard and a shell ran it from Win+R.".to_string())
    } else if has("exec") {
        let how = if parent.as_deref() == Some("explorer.exe") { " from Win+R / Explorer" } else { "" };
        (format!("Malicious command run by {prog_name}"), format!("{prog_name} started{how} with a download-and-run command line."))
    } else if has("network") {
        let dest = evs.iter().find_map(|e| e.meta.domain.clone().or(e.meta.remote_ip.clone())).unwrap_or_default();
        (format!("Suspicious connections from {prog_name}"), format!("{prog_name} talked to {dest}."))
    } else if has("clipper") {
        (format!("Crypto address hijack by {prog_name}"), "A wallet address on the clipboard was swapped or set by a background program.".to_string())
    } else if has("clickfix-paste") {
        let host = evs.iter().find_map(|e| e.meta.target.clone());
        (
            "ClickFix paste blocked".to_string(),
            format!(
                "A web page put a malware command on the clipboard{}. It was swapped for a warning before it could run.",
                host.map(|h| format!(" (downloading from {h})")).unwrap_or_default()
            ),
        )
    } else if has("tamper") {
        ("System settings tampered".to_string(), format!("{n} change(s) to proxy, hosts, certificates, DNS, services or Defender exclusions."))
    } else if has("persistence") {
        let t = evs.iter().find_map(|e| e.meta.target.clone()).unwrap_or_default();
        ("Malware persistence found".to_string(), format!("Something set itself to start automatically: {t}."))
    } else if has("ransomware-canary") || has("ransomware-burst") {
        let target = evs.iter().find_map(|e| e.meta.target.clone()).unwrap_or_else(|| "personal folders".into());
        (
            "Possible ransomware activity detected".to_string(),
            if has("ransomware-canary") {
                format!("A program modified or encrypted decoy canary file {target}.")
            } else {
                format!("Rapid burst of high-entropy file writes/renames detected in {target}.")
            },
        )
    } else if has("evasion") {
        (format!("Protection blocked by {prog_name}"), "A program tried to stop ClickGuard from starting.".to_string())
    } else {
        (evs.first().map(|e| e.summary.clone()).unwrap_or_default(), String::new())
    };

    // ---------------- techniques
    let mut techniques: Vec<Technique> = Vec::new();
    let mut push_t = |t: Option<Technique>| {
        if let Some(t) = t {
            if !techniques.iter().any(|x| x.id == t.id) {
                techniques.push(t);
            }
        }
    };
    for e in evs {
        push_t(technique(kind(e)));
        for r in &e.meta.rules {
            push_t(technique(r));
        }
    }

    // ---------------- status
    let killed = evs.iter().any(|e| e.meta.action.as_deref().map(|a| a.contains("kill")).unwrap_or(false))
        || responses.iter().any(|e| e.meta.action.as_deref().map(|a| a.contains("kill") || a.contains("quarantin")).unwrap_or(false));
    let only_prevented = kinds.iter().all(|k| *k == "clickfix-paste")
        || (has("clipper") && evs.iter().all(|e| kind(e) != "clipper" || e.meta.action.as_deref() == Some("restored")));
    let auto_contained = only_prevented || (killed && !alive);
    let saved_status = saved.and_then(|s| s.status.clone());
    let status = saved_status.unwrap_or(if auto_contained { Status::Contained } else { Status::Open });
    let contained_at = saved.and_then(|s| s.contained_at.clone()).or_else(|| {
        if !auto_contained {
            return None;
        }
        if only_prevented {
            return Some(first.clone());
        }
        evs.iter()
            .chain(responses.iter())
            .filter(|e| e.meta.action.as_deref().map(|a| a.contains("kill") || a.contains("quarantin")).unwrap_or(false))
            .map(|e| e.time_raw.clone())
            .next()
    });
    let resolved_at = saved.and_then(|s| s.resolved_at.clone());
    let contained = status != Status::Open;

    // ---------------- attack path
    let mut nodes: Vec<Node> = Vec::new();
    let mut edges: Vec<Edge> = Vec::new();
    let proc_id = "proc".to_string();
    let has_proc = prog_ev.is_some();
    if has("clickfix-paste") {
        let host = evs.iter().find_map(|e| (kind(e) == "clickfix-paste").then(|| e.meta.target.clone()).flatten());
        nodes.push(Node {
            id: "paste".into(),
            kind: "clipboard",
            label: host.clone().unwrap_or_else(|| "web page".into()),
            sub: "fake CAPTCHA paste".into(),
            state: "attacker",
            col: 0,
        });
        if has_proc {
            edges.push(Edge { from: "paste".into(), to: proc_id.clone(), label: "Win+R paste".into() });
        }
    }
    if let Some(p) = parent.as_deref().filter(|_| has_proc && !has("clickfix-paste")) {
        nodes.push(Node { id: "parent".into(), kind: "parent", label: p.to_string(), sub: "started it".into(), state: "asset", col: 0 });
        edges.push(Edge { from: "parent".into(), to: proc_id.clone(), label: "launched".into() });
    }
    if has_proc {
        nodes.push(Node {
            id: proc_id.clone(),
            kind: "process",
            label: prog_name.clone(),
            sub: prog_path.as_deref().map(short_path_folder).unwrap_or_else(|| "process".into()),
            state: if contained { "contained" } else { "attacker" },
            col: 1,
        });
    }
    // Remote endpoints (deduped, most-contacted first).
    let mut remotes: Vec<(String, String, u16, usize, Severity)> = Vec::new();
    for e in evs.iter().filter(|e| kind(e) == "network") {
        let ip = e.meta.remote_ip.clone().unwrap_or_default();
        let label = e.meta.domain.clone().unwrap_or_else(|| ip.clone());
        let port = e.meta.port.unwrap_or(0);
        match remotes.iter_mut().find(|r| r.0 == label) {
            Some(r) => {
                r.3 += 1;
                r.4 = r.4.max(e.severity);
            }
            None => remotes.push((label, ip, port, 1, e.severity)),
        }
    }
    remotes.sort_by_key(|a| std::cmp::Reverse(a.3));
    for (i, (label, ip, port, count, _)) in remotes.iter().take(3).enumerate() {
        let id = format!("remote{i}");
        nodes.push(Node {
            id: id.clone(),
            kind: "remote",
            label: label.clone(),
            sub: if ip != label { format!("{ip} · port {port}") } else { format!("port {port}") },
            state: if contained { "contained" } else { "attacker" },
            col: 2,
        });
        if has_proc {
            edges.push(Edge { from: proc_id.clone(), to: id, label: if *count > 1 { format!("connects ×{count}") } else { "connects".into() } });
        }
    }
    // Credential stores / secret files / tampered settings / persistence targets.
    let mut targets: Vec<(String, &'static str, usize)> = Vec::new();
    for e in evs.iter().filter(|e| matches!(kind(e), "cred-read" | "secret-read" | "tamper" | "persistence" | "clipper" | "evasion" | "ransomware-canary" | "ransomware-burst")) {
        let Some(raw_t) = e.meta.target.clone() else { continue };
        let t = if kind(e) == "secret-read" {
            raw_t.split(" (").next().unwrap_or(&raw_t).to_string()
        } else {
            raw_t
        };
        let k = match kind(e) {
            "secret-read" => "secret",
            "cred-read" | "clipper" => "target",
            _ => "setting",
        };
        match targets.iter_mut().find(|x| x.0 == t) {
            Some(x) => x.2 += 1,
            None => targets.push((t, k, 1)),
        }
    }
    for (i, (t, k, count)) in targets.iter().take(4).enumerate() {
        let id = format!("target{i}");
        let verb = match *k {
            "target" if has("clipper") => "swapped",
            "target" | "secret" => "read",
            _ => "changed",
        };
        nodes.push(Node {
            id: id.clone(),
            kind: if *k == "secret" { "target" } else { k },
            label: t.clone(),
            sub: if *count > 1 { format!("{verb} ×{count}") } else { verb.to_string() },
            state: "asset",
            col: 3,
        });
        if has_proc {
            edges.push(Edge { from: proc_id.clone(), to: id, label: verb.to_string() });
        }
    }

    // ---------------- assets
    let mut assets: Vec<Asset> = Vec::new();
    if has_proc {
        let mut tags: Vec<String> = Vec::new();
        let count = |k: &str| evs.iter().filter(|e| kind(e) == k).count();
        if has("clickfix-paste") {
            tags.push("clipboard paste".into());
        }
        if count("exec") > 0 {
            tags.push(evs.iter().flat_map(|e| e.meta.rules.iter()).find(|r| !r.contains(' ')).cloned().unwrap_or_else(|| "malicious command".into()));
        }
        if count("cred-read") > 0 {
            tags.push(format!("credential read ×{}", count("cred-read")));
        }
        if count("network") > 0 {
            tags.push(format!("outbound ×{}", count("network")));
        }
        if count("clipper") > 0 {
            tags.push("wallet swap".into());
        }
        let user_folder = prog_path.as_deref().map(crate::net::user_writable).unwrap_or(false);
        let rep_suffix = prog_path
            .as_deref()
            .and_then(crate::reputation::lookup_path)
            .map(|r| format!(" First seen {}.", crate::reputation::first_seen_label(&r.first_seen)))
            .unwrap_or_default();
        assets.push(Asset {
            kind: "process",
            name: prog_name.clone(),
            sub: prog_path.as_deref().map(short_path_folder).unwrap_or_else(|| "".into()),
            path: prog_path.clone(),
            pid: prog_pid,
            alive,
            risk: if contained { 8 } else { sev_risk(severity) },
            tags,
            state: if contained { "contained" } else { "compromised" },
            note: if contained {
                format!("Stopped. It can no longer act on this PC.{rep_suffix}")
            } else if alive {
                format!(
                    "Running now as PID {}.{}{}",
                    prog_pid.unwrap_or(0),
                    if user_folder { " Its file is in a user-writable folder." } else { "" },
                    rep_suffix
                )
            } else {
                format!("Not running right now.{rep_suffix}")
            },
        });
    }
    for (t, k, count) in &targets {
        assets.push(Asset {
            kind: match *k {
                "secret" => "secret",
                "target" => "credential",
                _ => "setting",
            },
            name: t.clone(),
            sub: match *k {
                "secret" => "secret file".into(),
                "target" => "credential store".into(),
                _ => "system setting".into(),
            },
            path: None,
            pid: None,
            alive: false,
            risk: if contained { 10 } else if *k == "target" || *k == "secret" { 75 } else { 55 },
            tags: vec![format!("touched ×{count}")],
            state: if contained { "safe" } else { "targeted" },
            note: match *k {
                "secret" => "Treat these keys as exposed".into(),
                "target" => "Treat what's stored here as exposed: change those passwords from another device.".into(),
                _ => "Review the change in Scan & Clean and undo it if you didn't make it.".into(),
            },
        });
    }
    for (label, ip, port, count, _) in remotes.iter().take(3) {
        assets.push(Asset {
            kind: "endpoint",
            name: label.clone(),
            sub: format!("{ip}:{port}"),
            path: None,
            pid: None,
            alive: false,
            risk: if contained { 6 } else { 60 },
            tags: vec![format!("connections ×{count}")],
            state: if contained { "contained" } else { "targeted" },
            note: "Remote server the program talked to.".into(),
        });
    }

    // ---------------- rotation keys (from secret-read events + matching/active vault projects + git history)
    let mut rot_sources: std::collections::BTreeMap<String, &'static str> = std::collections::BTreeMap::new();
    for e in evs.iter().filter(|e| kind(e) == "secret-read") {
        for k in &e.meta.keys {
            if !k.trim().is_empty() {
                rot_sources.entry(k.clone()).or_insert("secret read");
            }
        }
    }
    if has("secret-read") {
        let vaults = crate::secrets::vault::list_vault_files();
        for vf in &vaults {
            let matches_proj = evs.iter().any(|e| {
                e.detail.to_lowercase().contains(&vf.root.to_lowercase())
                    || e.meta.target.as_deref().is_some_and(|t| t.to_lowercase().contains(&vf.name.to_lowercase()))
            });
            if matches_proj || rot_sources.is_empty() {
                for k in &vf.key_names {
                    rot_sources.entry(k.clone()).or_insert("secret read");
                }
            }
        }
        let git_hist = crate::secrets::discover::cached_git_history();
        for gh in git_hist {
            let matches_root = evs.iter().any(|e| {
                e.detail.to_lowercase().contains(&gh.repo_root.to_lowercase())
                    || e.meta.target.as_deref().is_some_and(|t| gh.repo_root.to_lowercase().contains(&t.to_lowercase()))
            });
            if matches_root || rot_sources.contains_key(&gh.key_name) {
                rot_sources.entry(gh.key_name).or_insert("git history");
            }
        }
    }
    let rotation_keys: Vec<RotationItem> = rot_sources
        .into_iter()
        .map(|(k, src)| {
            let rotated = saved.and_then(|s| s.rotated.get(&k).copied()).unwrap_or(false);
            let target = crate::secrets::patterns::rotation_target(&k);
            RotationItem {
                key: k,
                rotated,
                provider: target.as_ref().map(|t| t.provider.clone()),
                console_url: target.map(|t| t.console_url),
                source: Some(src.to_string()),
            }
        })
        .collect();
    let rotate_step = (!rotation_keys.is_empty()).then(|| {
        let list = rotation_keys
            .iter()
            .take(8)
            .map(|r| r.key.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let suffix = if rotation_keys.len() > 8 {
            format!(" (+{} more)", rotation_keys.len() - 8)
        } else {
            String::new()
        };
        format!("Rotate: {list}{suffix}")
    });

    // ---------------- recommendation
    let mut recommendation = match status {
        Status::Resolved => None,
        Status::Contained => Some(Recommendation {
            title: "Mark as resolved".into(),
            detail: if killed || only_prevented {
                "ClickGuard already stopped this. Resolve it once you've checked nothing else is affected.".into()
            } else {
                "Contained. Resolve it once you've checked nothing else is affected.".into()
            },
            steps: vec![],
            action: "resolve",
        }),
        Status::Open => {
            if has_proc && (alive || prog_path.is_some()) {
                let mut steps = Vec::new();
                if alive {
                    steps.push(format!("Stop {prog_name} and every process it started"));
                }
                if let Some(p) = &prog_path {
                    if !protected(p) {
                        steps.push(format!("Block {prog_name} from the internet (Windows Firewall)"));
                        if crate::net::user_writable(p) {
                            steps.push("Move its program file to quarantine".into());
                        }
                    }
                }
                for (_, ip, _, _, sev) in remotes.iter().take(3) {
                    if *sev >= Severity::High && ip.parse::<std::net::IpAddr>().is_ok() {
                        steps.push(format!("Block all traffic to {ip}"));
                    }
                }
                Some(Recommendation {
                    title: format!("Contain {prog_name}"),
                    detail: if has("cred-read") {
                        "Cuts it off before it can upload what it read. Change your passwords from another device afterwards.".into()
                    } else {
                        "Stops it and cuts its connections. Everything is backed up and logged.".into()
                    },
                    steps,
                    action: "contain",
                })
            } else if !remotes.is_empty() {
                Some(Recommendation {
                    title: format!("Block {}", remotes[0].0),
                    detail: "The program is gone; block the server it talked to.".into(),
                    steps: remotes.iter().filter(|r| r.1.parse::<std::net::IpAddr>().is_ok()).map(|r| format!("Block all traffic to {}", r.1)).collect(),
                    action: "contain",
                })
            } else {
                Some(Recommendation {
                    title: "Review in Scan & Clean".into(),
                    detail: "Run a scan to see and undo what changed, then mark this incident resolved.".into(),
                    steps: vec![],
                    action: "review",
                })
            }
        }
    };
    if let Some(step) = rotate_step {
        if let Some(rec) = recommendation.as_mut() {
            rec.steps.push(step);
        }
    }

    // ---------------- confidence
    let distinct = kinds.len() + techniques.len();
    let base = match severity {
        Severity::Critical => 78,
        Severity::High => 60,
        _ => 40,
    };
    let confidence = (base + 4 * distinct as u32 + if n > 1 { 3 } else { 0 }).min(99) as u8;

    let mut sources: Vec<String> = evs.iter().map(|e| e.source.clone()).collect::<BTreeSet<_>>().into_iter().collect();
    sources.sort();

    let to_alert = |e: &&Ev| Alert {
        time: e.time_raw.clone(),
        source: e.source.clone(),
        severity: e.severity,
        summary: e.summary.clone(),
        detail: e.detail.clone(),
        kind: kind(e).to_string(),
        action: e.meta.action.clone(),
    };

    Incident {
        id: stable_id(id_key, &first),
        title,
        summary,
        severity,
        status,
        auto_contained,
        first,
        last,
        contained_at,
        resolved_at,
        alerts: evs.iter().map(to_alert).collect(),
        responses: responses.iter().map(to_alert).collect(),
        sources,
        techniques,
        nodes,
        edges,
        assets,
        recommendation,
        rotation_keys,
        confidence,
    }
}

fn protected(path: &str) -> bool {
    let p = path.to_lowercase();
    util::under(&p, &util::windows_dir()) || p.contains("\\windows defender\\")
}

/// Build every incident from the event log, newest first, plus today's summary.
pub fn list() -> IncidentList {
    let events = read_events();
    let state = load_state();

    // Group High/Critical alerts by key, splitting on long gaps.
    let mut groups: Vec<(String, Vec<&Ev>)> = Vec::new();
    let mut open_by_key: HashMap<String, usize> = HashMap::new();
    for e in events.iter().filter(|e| e.severity >= Severity::High && !is_response(e) && kind(e) != "secret-scan") {
        let key = key_of(e);
        if let Some(&gi) = open_by_key.get(&key) {
            let last = groups[gi].1.last().map(|x| x.time).unwrap_or(e.time);
            if e.time - last <= ChronoDuration::minutes(GAP_MINUTES) {
                groups[gi].1.push(e);
                continue;
            }
        }
        open_by_key.insert(key.clone(), groups.len());
        groups.push((key, vec![e]));
    }

    // Tie a ClickFix paste to the malicious shell that followed it.
    let mut merged_into: HashMap<usize, usize> = HashMap::new();
    for (pi, (pk, pev)) in groups.iter().enumerate() {
        if pk != "clipboard" {
            continue;
        }
        let Some(paste_time) = pev.last().map(|e| e.time) else { continue };
        if let Some((gi, _)) = groups.iter().enumerate().find(|(gi, (_, gev))| {
            *gi != pi
                && gev.iter().any(|e| {
                    kind(e) == "exec" && e.time >= paste_time && e.time - paste_time <= ChronoDuration::minutes(PASTE_TO_EXEC_MINUTES)
                })
        }) {
            merged_into.insert(pi, gi);
        }
    }
    let mut extra: HashMap<usize, Vec<&Ev>> = HashMap::new();
    for (from, to) in &merged_into {
        extra.entry(*to).or_default().extend(groups[*from].1.iter().copied());
    }

    let responses: Vec<&Ev> = events.iter().filter(|e| is_response(e)).collect();
    let mut incidents = Vec::new();
    for (gi, (key, evs)) in groups.iter().enumerate() {
        if merged_into.contains_key(&gi) {
            continue;
        }
        let mut all: Vec<&Ev> = evs.clone();
        if let Some(x) = extra.get(&gi) {
            all.extend(x.iter().copied());
            all.sort_by_key(|e| e.time);
        }
        let first_t = all.first().map(|e| e.time).unwrap_or_else(Local::now);
        let path = all.iter().find_map(|e| e.meta.path.clone()).map(|p| p.to_lowercase());
        let pid = all.iter().find_map(|e| e.meta.pid);
        let resp: Vec<&Ev> = responses
            .iter()
            .filter(|r| r.time >= first_t)
            .filter(|r| {
                r.meta.path.as_deref().map(|p| Some(p.to_lowercase()) == path).unwrap_or(false)
                    || (r.meta.pid.is_some() && r.meta.pid == pid)
            })
            .copied()
            .collect();
        let first_raw = all.first().map(|e| e.time_raw.clone()).unwrap_or_default();
        let saved = state.get(&stable_id(key, &first_raw));
        incidents.push(build(key, &all, &resp, saved));
    }
    incidents.sort_by(|a, b| {
        let open = |i: &Incident| (i.status == Status::Open) as u8;
        open(b).cmp(&open(a)).then(b.severity.cmp(&a.severity)).then(b.last.cmp(&a.last))
    });

    // Today's numbers.
    let today = Local::now().date_naive();
    let today_evs: Vec<&Ev> = events.iter().filter(|e| e.time.date_naive() == today && !is_response(e)).collect();
    let alerts_today = today_evs.len();
    let noise_today = today_evs.iter().filter(|e| e.severity < Severity::High).count();
    let grouped_today = alerts_today - noise_today;
    let incidents_today = incidents
        .iter()
        .filter(|i| DateTime::parse_from_rfc3339(&i.first).map(|t| t.with_timezone(&Local).date_naive() == today).unwrap_or(false))
        .count();
    let open = incidents.iter().filter(|i| i.status == Status::Open).count();
    let needs_you = open;
    let resolved = incidents.iter().filter(|i| i.status == Status::Resolved).count();
    let threat_level = if incidents.iter().any(|i| i.status == Status::Open && i.severity == Severity::Critical) {
        "critical"
    } else if open > 0 {
        "elevated"
    } else {
        "calm"
    };
    let last_critical = events.iter().rev().find(|e| e.severity == Severity::Critical && !is_response(e)).map(|e| e.time_raw.clone());
    let auto_closed_pct = if alerts_today == 0 {
        100.0
    } else {
        let needing = incidents
            .iter()
            .filter(|i| i.status == Status::Open)
            .flat_map(|i| i.alerts.iter())
            .filter(|a| DateTime::parse_from_rfc3339(&a.time).map(|t| t.with_timezone(&Local).date_naive() == today).unwrap_or(false))
            .count();
        ((alerts_today - needing.min(alerts_today)) as f32 / alerts_today as f32 * 1000.0).round() / 10.0
    };

    IncidentList {
        summary: Summary {
            alerts_today,
            noise_today,
            grouped_today,
            incidents_today,
            open,
            needs_you,
            resolved,
            threat_level,
            last_critical,
            auto_closed_pct,
        },
        incidents,
    }
}

/// Set an incident's status by hand (contained / resolved / reopened).
pub fn set_status(id: &str, status: Status) -> anyhow::Result<()> {
    let mut state = load_state();
    let now = Local::now().to_rfc3339();
    let e = state.entry(id.to_string()).or_default();
    match status {
        Status::Open => {
            e.contained_at = None;
            e.resolved_at = None;
        }
        Status::Contained => {
            e.contained_at.get_or_insert(now);
            e.resolved_at = None;
        }
        Status::Resolved => {
            e.resolved_at = Some(now.clone());
            e.contained_at.get_or_insert(now);
        }
    }
    e.status = Some(status.clone());
    save_state(&state)?;
    store::log_event_meta(
        "incident",
        Severity::Low,
        &format!("{id} marked {}", match status { Status::Open => "open", Status::Contained => "contained", Status::Resolved => "resolved" }),
        "",
        EventMeta { kind: Some("response".into()), ..Default::default() },
    );
    Ok(())
}

/// Toggle whether an exposed key on an incident has been rotated (persisted in `incidents.json`).
pub fn set_rotated(id: &str, key: &str, rotated: bool) -> anyhow::Result<()> {
    let mut state = load_state();
    let entry = state.entry(id.to_string()).or_default();
    entry.rotated.insert(key.to_string(), rotated);
    save_state(&state)?;
    Ok(())
}

/// One-click containment: stop the program (if it is still the same one), block it and its
/// high-risk servers in the firewall, quarantine its file when it lives in a user folder.
pub fn contain(id: &str) -> anyhow::Result<Vec<StepResult>> {
    let list = list();
    let inc = list.incidents.into_iter().find(|i| i.id == id).ok_or_else(|| anyhow::anyhow!("incident {id} not found"))?;
    let mut steps = Vec::new();
    let mut push = |name: String, r: anyhow::Result<String>| {
        let ok = r.is_ok();
        steps.push(StepResult { name, ok, detail: r.unwrap_or_else(|e| e.to_string()) });
    };

    if let Some(a) = inc.assets.iter().find(|a| a.kind == "process") {
        let path = a.path.clone().unwrap_or_default();
        if let (Some(pid), true) = (a.pid, a.alive) {
            push(
                format!("Stop {} (PID {pid}) and its children", a.name),
                if crate::procwatch::kill_pid_tree(pid) { Ok("stopped".into()) } else { Err(anyhow::anyhow!("process not found or access denied")) },
            );
            std::thread::sleep(std::time::Duration::from_millis(600));
        }
        if !path.is_empty() && !protected(&path) {
            push(format!("Block {} from the internet", a.name), crate::firewall::block_program(&path));
            if crate::net::user_writable(&path) && std::path::Path::new(&path).is_file() {
                push(format!("Quarantine {}", a.name), crate::clean::quarantine_now(std::path::Path::new(&path)).map(|d| format!("backup: {d}")));
            }
        }
    }
    let mut blocked = BTreeSet::new();
    for n in inc.nodes.iter().filter(|n| n.kind == "remote") {
        let ip = n.sub.split(' ').next().unwrap_or("");
        let ip = if ip.parse::<std::net::IpAddr>().is_ok() { ip.to_string() } else { n.label.clone() };
        if ip.parse::<std::net::IpAddr>().is_ok() && blocked.insert(ip.clone()) {
            push(format!("Block all traffic to {ip}"), crate::firewall::block_ip(&ip));
        }
    }
    if steps.is_empty() {
        anyhow::bail!("nothing to contain: the program isn't running and there's nothing to block");
    }
    let any_ok = steps.iter().any(|s| s.ok);
    if any_ok {
        set_status(&inc.id, Status::Contained)?;
    }
    for s in &steps {
        store::log_event_meta(
            "incident",
            Severity::Low,
            &format!("{}: {} -> {}", inc.id, s.name, if s.ok { "ok" } else { "failed" }),
            &s.detail,
            EventMeta { kind: Some("response".into()), action: Some(if s.ok { "contained".into() } else { "failed".into() }), ..Default::default() },
        );
    }
    Ok(steps)
}

/// CLI: `clickguard incidents`.
pub fn command() -> anyhow::Result<()> {
    let l = list();
    let s = &l.summary;
    println!(
        "Today: {} alerts, {} closed as noise, {} grouped into incidents. Threat level: {}. Open: {}.\n",
        s.alerts_today, s.noise_today, s.grouped_today, s.threat_level, s.open
    );
    for i in &l.incidents {
        println!("[{:<8}] {} {:<9} {}", i.severity, i.id, format!("{:?}", i.status).to_lowercase(), i.title);
        println!("            {} alert(s) · {} · {}", i.alerts.len(), i.sources.join(", "), i.techniques.iter().map(|t| t.id).collect::<Vec<_>>().join(", "));
    }
    if l.incidents.is_empty() {
        println!("No incidents in the last {LOOKBACK_DAYS} days.");
    }
    Ok(())
}

/// Sanitize exported text so user profile paths become `%USERPROFILE%\...` and
/// usernames / machine names do not leak.
fn sanitize_export_with_env(s: &str, profile: Option<&str>, user: Option<&str>, host: Option<&str>) -> String {
    let mut out = s.to_string();
    fn replace_ci(haystack: &str, needle: &str, with: &str) -> String {
        if needle.is_empty() {
            return haystack.to_string();
        }
        let low_h = haystack.to_lowercase();
        let low_n = needle.to_lowercase();
        let mut res = String::with_capacity(haystack.len());
        let mut start = 0usize;
        while let Some(pos) = low_h[start..].find(&low_n) {
            let abs = start + pos;
            res.push_str(&haystack[start..abs]);
            res.push_str(with);
            start = abs + needle.len();
        }
        res.push_str(&haystack[start..]);
        res
    }

    if let Some(p) = profile.filter(|x| x.len() >= 4) {
        out = replace_ci(&out, p, "%USERPROFILE%");
    }
    if let Some(u) = user.filter(|x| x.len() >= 2) {
        out = replace_ci(&out, u, "<user>");
    }
    if let Some(h) = host.filter(|x| x.len() >= 2) {
        out = replace_ci(&out, h, "<host>");
    }
    out
}

fn sanitize_export(s: &str) -> String {
    let profile = std::env::var("USERPROFILE").ok();
    let user = std::env::var("USERNAME").ok();
    let host = std::env::var("COMPUTERNAME").ok();
    sanitize_export_with_env(s, profile.as_deref(), user.as_deref(), host.as_deref())
}

/// Format one incident as sanitized Markdown or JSON (never includes raw secret values,
/// user names, machine names, or unredacted user profile paths).
pub fn format_incident_report(inc: &Incident, format: &str) -> anyhow::Result<String> {
    if format.eq_ignore_ascii_case("json") {
        let raw = serde_json::to_string_pretty(inc)?;
        return Ok(sanitize_export(&raw));
    }
    anyhow::ensure!(
        format.eq_ignore_ascii_case("md") || format.eq_ignore_ascii_case("markdown"),
        "unsupported format '{format}': expected md or json"
    );

    let mut md = String::new();
    let _ = std::fmt::Write::write_fmt(
        &mut md,
        format_args!("# {} — {}\n\n", inc.id, inc.title),
    );
    let _ = std::fmt::Write::write_fmt(
        &mut md,
        format_args!(
            "- **Severity:** {}\n- **Status:** {:?}\n- **Confidence:** {}%\n- **Opened:** {}\n",
            inc.severity, inc.status, inc.confidence, inc.first
        ),
    );
    if let Some(c) = &inc.contained_at {
        let _ = std::fmt::Write::write_fmt(&mut md, format_args!("- **Contained:** {c}\n"));
    }
    if let Some(r) = &inc.resolved_at {
        let _ = std::fmt::Write::write_fmt(&mut md, format_args!("- **Resolved:** {r}\n"));
    }

    md.push_str("\n## Summary\n\n");
    md.push_str(&inc.summary);
    md.push('\n');

    md.push_str("\n## MITRE ATT&CK Techniques\n\n");
    if inc.techniques.is_empty() {
        md.push_str("_None mapped._\n");
    } else {
        for t in &inc.techniques {
            let _ = std::fmt::Write::write_fmt(&mut md, format_args!("- `{}` — {}\n", t.id, t.name));
        }
    }

    md.push_str("\n## Attack Path\n\n");
    if inc.edges.is_empty() {
        for n in &inc.nodes {
            let _ = std::fmt::Write::write_fmt(&mut md, format_args!("- **{}** ({})\n", n.label, n.sub));
        }
    } else {
        for e in &inc.edges {
            let from = inc.nodes.iter().find(|n| n.id == e.from).map(|n| n.label.as_str()).unwrap_or(&e.from);
            let to = inc.nodes.iter().find(|n| n.id == e.to).map(|n| n.label.as_str()).unwrap_or(&e.to);
            let _ = std::fmt::Write::write_fmt(&mut md, format_args!("- `{from}` --{}--> `{to}`\n", e.label));
        }
    }

    md.push_str("\n## Affected Assets\n\n");
    if inc.assets.is_empty() {
        md.push_str("_None recorded._\n");
    } else {
        md.push_str("| Asset | Kind | Risk | State | Location / Detail |\n|---|---|---|---|---|\n");
        for a in &inc.assets {
            let loc = a.path.as_deref().unwrap_or(a.sub.as_str());
            let _ = std::fmt::Write::write_fmt(
                &mut md,
                format_args!("| {} | {} | {} | {} | `{}` |\n", a.name, a.kind, a.risk, a.state, loc.replace('|', "\\|")),
            );
        }
    }

    md.push_str("\n## Timeline\n\n");
    for ev in &inc.alerts {
        let _ = std::fmt::Write::write_fmt(
            &mut md,
            format_args!("- `{}` [{}] ({}) {}\n", ev.time, ev.severity, ev.source, ev.summary),
        );
    }

    md.push_str("\n## Actions Taken\n\n");
    if inc.responses.is_empty() {
        md.push_str("_No containment actions logged yet._\n");
    } else {
        for r in &inc.responses {
            let _ = std::fmt::Write::write_fmt(&mut md, format_args!("- `{}` ({}) {}\n", r.time, r.source, r.summary));
        }
    }

    if let Some(rec) = &inc.recommendation {
        md.push_str("\n## Recommendation\n\n");
        let _ = std::fmt::Write::write_fmt(&mut md, format_args!("**{}** — {}\n\n", rec.title, rec.detail));
        for s in &rec.steps {
            let _ = std::fmt::Write::write_fmt(&mut md, format_args!("- {s}\n"));
        }
    }

    if !inc.rotation_keys.is_empty() {
        md.push_str("\n## Credential Rotation Checklist (Key Names Only)\n\n");
        for k in &inc.rotation_keys {
            let mark = if k.rotated { "x" } else { " " };
            let _ = std::fmt::Write::write_fmt(&mut md, format_args!("- [{mark}] `{}`\n", k.key));
        }
    }

    Ok(sanitize_export(&md))
}

pub fn export_report(id: &str, format: &str) -> anyhow::Result<String> {
    let l = list();
    let inc = l
        .incidents
        .iter()
        .find(|i| i.id.eq_ignore_ascii_case(id.trim()))
        .ok_or_else(|| anyhow::anyhow!("incident '{id}' not found"))?;
    format_incident_report(inc, format)
}

/// Set of lowercase project names/substrings currently tied to an open secret-read incident.
pub fn open_secret_incident_targets() -> Vec<String> {
    list()
        .incidents
        .into_iter()
        .filter(|i| i.status == Status::Open)
        .filter(|i| {
            i.sources.iter().any(|s| s == "secrets")
                || i.alerts.iter().any(|a| a.kind == "secret-read")
        })
        .flat_map(|i| {
            i.assets
                .into_iter()
                .filter(|a| a.kind == "secret")
                .map(|a| format!("{} {} {}", a.name, a.sub, a.path.unwrap_or_default()).to_lowercase())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(min: i64, source: &str, sev: Severity, meta: EventMeta) -> Ev {
        let time = Local::now() - ChronoDuration::minutes(100 - min);
        Ev { time, time_raw: time.to_rfc3339(), source: source.into(), severity: sev, summary: format!("{source} event"), detail: String::new(), meta }
    }

    #[test]
    fn stealer_chain_is_one_incident_with_path() {
        let path = Some(r"C:\Users\x\AppData\Roaming\svchost.exe".to_string());
        let m = |kind: &str| EventMeta { kind: Some(kind.into()), process: Some("svchost.exe".into()), path: path.clone(), pid: Some(4242), ..Default::default() };
        let evs = [
            ev(0, "tripwire", Severity::Critical, EventMeta { target: Some("Chrome saved passwords".into()), ..m("cred-read") }),
            ev(1, "network", Severity::Critical, EventMeta {
                remote_ip: Some("149.154.167.220".into()),
                domain: Some("api.telegram.org".into()),
                port: Some(443),
                rules: vec!["Telegram bot API".into()],
                ..m("network")
            }),
        ];
        let refs: Vec<&Ev> = evs.iter().collect();
        let inc = build("p:x", &refs, &[], None);
        assert!(inc.title.starts_with("Credential theft attempt by svchost.exe"), "{}", inc.title);
        assert_eq!(inc.status, Status::Open);
        assert!(inc.techniques.iter().any(|t| t.id == "T1555.003"));
        assert!(inc.techniques.iter().any(|t| t.id == "T1567"));
        assert!(inc.nodes.iter().any(|n| n.kind == "remote" && n.label == "api.telegram.org"));
        assert!(inc.edges.iter().any(|e| e.label == "read"));
        assert_eq!(inc.recommendation.as_ref().map(|r| r.action), Some("contain"));
    }

    #[test]
    fn blocked_paste_is_auto_contained() {
        let evs = [ev(0, "clipboard", Severity::Critical, EventMeta { kind: Some("clickfix-paste".into()), action: Some("blocked".into()), ..Default::default() })];
        let refs: Vec<&Ev> = evs.iter().collect();
        let inc = build("clipboard", &refs, &[], None);
        assert_eq!(inc.status, Status::Contained);
        assert!(inc.auto_contained);
        assert!(inc.techniques.iter().any(|t| t.id == "T1204.004"));
    }

    #[test]
    fn old_events_are_backfilled() {
        let mut e = ev(0, "process", Severity::Critical, EventMeta::default());
        e.summary = "KILLED powershell.exe pid 8812 (parent explorer.exe) [shell-from-run-dialog]".into();
        backfill(&mut e);
        assert_eq!(e.meta.kind.as_deref(), Some("exec"));
        assert_eq!(e.meta.process.as_deref(), Some("powershell.exe"));
        assert_eq!(e.meta.pid, Some(8812));
    }

    #[test]
    fn secret_read_incident_maps_techniques_and_rotation_list() {
        let evs = [
            ev(
                0,
                "secrets",
                Severity::Critical,
                EventMeta {
                    kind: Some("secret-read".into()),
                    process: Some("stealer.exe".into()),
                    path: Some(r"C:\Users\x\AppData\Local\Temp\stealer.exe".into()),
                    pid: Some(7777),
                    target: Some(".env (AWS_SECRET_ACCESS_KEY, STRIPE_KEY)".into()),
                    rules: vec!["secret-file".into(), "secret-read-key".into()],
                    keys: vec!["AWS_SECRET_ACCESS_KEY".into(), "STRIPE_KEY".into()],
                    ..Default::default()
                },
            ),
        ];
        let refs: Vec<&Ev> = evs.iter().collect();
        let inc = build("p:stealer", &refs, &[], None);
        assert_eq!(inc.title, "Secret files read by stealer.exe");
        assert!(inc.techniques.iter().any(|t| t.id == "T1552.001"));
        assert!(inc.techniques.iter().any(|t| t.id == "T1552.004"));
        assert!(inc.assets.iter().any(|a| a.kind == "secret" && a.note == "Treat these keys as exposed"));
        let steps = &inc.recommendation.as_ref().unwrap().steps;
        assert!(steps.iter().any(|s| s.starts_with("Rotate: AWS_SECRET_ACCESS_KEY, STRIPE_KEY")));
        assert_eq!(inc.rotation_keys.len(), 2);
        assert!(!inc.rotation_keys[0].rotated);
    }

    #[test]
    fn markdown_export_has_title_mitre_and_no_profile_or_secret() {
        let evs = [
            ev(
                0,
                "tripwire",
                Severity::Critical,
                EventMeta {
                    kind: Some("cred-read".into()),
                    process: Some("stealer.exe".into()),
                    path: Some(r"C:\Users\AliceDev\AppData\Local\Temp\stealer.exe".into()),
                    pid: Some(4242),
                    target: Some(".env".into()),
                    keys: vec!["STRIPE_SECRET_KEY".into()],
                    ..Default::default()
                },
            ),
            ev(
                1,
                "network",
                Severity::Critical,
                EventMeta {
                    kind: Some("network".into()),
                    process: Some("stealer.exe".into()),
                    remote_ip: Some("149.154.167.220".into()),
                    domain: Some("api.telegram.org".into()),
                    port: Some(443),
                    ..Default::default()
                },
            ),
        ];
        let refs: Vec<&Ev> = evs.iter().collect();
        let inc = build("p:alice", &refs, &[], None);
        let raw_md = format_incident_report(&inc, "md").unwrap();
        let clean = sanitize_export_with_env(
            &raw_md,
            Some(r"C:\Users\AliceDev"),
            Some("AliceDev"),
            Some("WORKSTATION-99"),
        );
        assert!(clean.contains(&inc.title));
        assert!(clean.contains("T1555.003") || clean.contains("T1567"));
        assert!(clean.contains("%USERPROFILE%"));
        assert!(!clean.contains("AliceDev"), "username leaked into report: {clean}");
        assert!(!clean.contains("sk_live_"));
    }
}
