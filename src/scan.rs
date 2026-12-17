//! Scan for traces of a ClickFix infection: running payloads, autoruns, scheduled tasks,
//! Win+R history, PowerShell history and logs, Deno loader leftovers, temp scripts.
//! Each finding carries the `Fix` that `clickguard clean` applies.

use crate::rules::{self, Severity};
use crate::store;
use regex::Regex;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use winreg::types::FromRegValue;
use winreg::RegKey;

#[derive(Debug, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub area: &'static str,
    pub location: String,
    pub reason: String,
    pub evidence: String,
    pub fix: Option<Fix>,
}

/// How `clickguard clean` removes a finding. Every fix is backed up first.
#[derive(Debug, Clone, Serialize)]
pub enum Fix {
    DeleteRegValue { hive: &'static str, path: String, name: String },
    DeleteRunMru { name: String },
    DeleteTask { full_name: String },
    Quarantine { path: PathBuf },
    RemoveUserPathEntry { entry: String },
    DeleteDir { path: PathBuf },
    RemoveHistoryLine { file: PathBuf, line: String },
    KillTree { pid: u32 },
    DefenderRemoveThreats,
    DefenderEnableRealtime,
    ResetProxy,
    CommentHostsLines { lines: Vec<String> },
    RemoveDefenderExclusion { kind: String, value: String },
    BlockProgram { path: String },
}

pub const RUN_MRU: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU";

static INTERPRETER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(powershell|pwsh|mshta|wscript|cscript|deno|bun)(\.exe)?\b").unwrap()
});
static SCRIPT_HOST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(cmd|node|python|pythonw)(\.exe)?\b.*\.(js|jse|py|ps1|vbs|vbe|bat|cmd|ts|hta|wsf)\b").unwrap()
});

/// Collect all findings, most severe first.
pub fn collect() -> Vec<Finding> {
    let allow = store::load_allowlist();
    let mut f: Vec<Finding> = Vec::new();
    defender(&mut f);
    running_processes(&allow, &mut f);
    autoruns(&allow, &mut f);
    run_mru(&allow, &mut f);
    scheduled_tasks(&allow, &mut f);
    startup_folders(&mut f);
    ps_history(&allow, &mut f);
    ps_event_log(&allow, &mut f);
    deno_leftovers(&mut f);
    temp_scripts(&mut f);
    crate::tamper::check(&mut f);
    network_now(&mut f);
    secrets(&mut f);
    browser_extensions(&mut f);
    f.sort_by_key(|a| std::cmp::Reverse(a.severity));
    f
}

fn browser_extensions(f: &mut Vec<Finding>) {
    let scan = crate::browsers::scan_extensions();
    for ext in scan.extensions.into_iter().filter(|e| e.risk >= Severity::High).take(15) {
        f.push(Finding {
            severity: ext.risk,
            area: "browser",
            location: format!("{} ({}) · {}", ext.browser, ext.profile, ext.name),
            reason: ext.reasons.join("; "),
            evidence: ext.id,
            fix: None,
        });
    }
}

fn secrets(f: &mut Vec<Finding>) {
    let report = crate::secrets::discover::cached_or_scan_for_system_scan();
    for sf in report.files.iter().take(25) {
        let keys: Vec<String> = sf.key_names.iter().take(5).cloned().collect();
        let sev = if sf.risk >= Severity::High { Severity::High } else { Severity::Medium };
        let git_note = if sf.git_tracked { " (tracked by git)" } else { "" };
        f.push(Finding {
            severity: sev,
            area: "secrets",
            location: sf.path.clone(),
            reason: format!("{} plaintext secret(s) found{git_note}", sf.key_names.len()),
            evidence: format!("kind: {} · keys: {}", sf.kind, keys.join(", ")),
            fix: None,
        });
    }
    if report.partial {
        f.push(Finding {
            severity: Severity::Low,
            area: "secrets",
            location: "Secret scan".into(),
            reason: "Secret scan was partial; open Secrets for a full scan".into(),
            evidence: String::new(),
            fix: None,
        });
    }
}

/// Suspicious connections the network monitor has seen (when the guard runs in this process).
fn network_now(f: &mut Vec<Finding>) {
    let mut seen = std::collections::HashSet::new();
    for c in crate::net::recent(Some(Severity::High), 200) {
        if !seen.insert(c.path.clone()) {
            continue;
        }
        let target = c.domain.clone().unwrap_or_else(|| c.remote_ip.clone());
        f.push(Finding {
            severity: c.severity.unwrap_or(Severity::High),
            area: "network",
            location: format!("{} → {target}:{}", c.process, c.remote_port),
            reason: c.reasons.join("; "),
            evidence: c.path.clone(),
            fix: (!c.path.is_empty()).then(|| Fix::BlockProgram { path: c.path.clone() }),
        });
    }
}

pub fn print(f: &[Finding]) {
    for x in f {
        println!("[{:<8}] {:<13} {}", x.severity, x.area, x.location);
        println!("            reason:   {}", x.reason);
        if !x.evidence.is_empty() {
            let ev: String = x.evidence.chars().take(300).collect();
            println!("            evidence: {ev}");
        }
        if x.fix.is_some() {
            println!("            fixable:  yes (clickguard clean)");
        }
        println!();
    }
}

pub fn run(json: bool) -> anyhow::Result<i32> {
    let f = collect();
    if json {
        println!("{}", serde_json::to_string_pretty(&f)?);
    } else if f.is_empty() {
        println!("No ClickFix traces found.");
    } else {
        print(&f);
        let fixable = f.iter().filter(|x| x.fix.is_some()).count();
        println!("{} finding(s), {fixable} fixable. Run `clickguard clean` to remove them.", f.len());
    }
    Ok(exit_code(&f))
}

pub fn exit_code(f: &[Finding]) -> i32 {
    match f.iter().map(|x| x.severity).max() {
        Some(Severity::Critical) => 2,
        Some(Severity::High) => 1,
        _ => 0,
    }
}

fn reasons(hits: &[rules::Hit]) -> String {
    hits.iter().map(|h| h.why).collect::<Vec<_>>().join("; ")
}

/// Push a finding if the rules flag `text` at `min` or above. Returns true if pushed.
fn add_rule_hits(
    f: &mut Vec<Finding>,
    area: &'static str,
    location: String,
    text: &str,
    allow: &rules::Allowlist,
    min: Severity,
    fix: Option<Fix>,
) -> bool {
    let hits = rules::analyze(text, allow);
    match rules::max_severity(&hits) {
        Some(max) if max >= min => {
            f.push(Finding { severity: max, area, location, reason: reasons(&hits), evidence: text.to_string(), fix });
            true
        }
        _ => false,
    }
}

fn persistence_heuristic(cmd: &str) -> Option<(Severity, &'static str)> {
    let n = rules::normalize(cmd);
    if INTERPRETER.is_match(&n) {
        return Some((Severity::High, "script interpreter launched automatically"));
    }
    if ["\\appdata\\local\\temp\\", "\\users\\public\\", "\\windows\\temp\\"].iter().any(|p| n.contains(p)) {
        return Some((Severity::High, "autostart program lives in a temp/public folder"));
    }
    if SCRIPT_HOST.is_match(&n) {
        return Some((Severity::Medium, "script file launched automatically"));
    }
    None
}

fn reg_values(root: &RegKey, path: &str) -> Vec<(String, String)> {
    let Ok(key) = root.open_subkey(path) else { return vec![] };
    key.enum_values()
        .filter_map(Result::ok)
        .map(|(name, v)| (name, String::from_reg_value(&v).unwrap_or_default()))
        .collect()
}

fn defender(f: &mut Vec<Finding>) {
    for t in crate::defender::active_threats() {
        let mut reason = "Microsoft Defender detected an active threat that has not been removed".to_string();
        if t.executed {
            reason.push_str(" — it already RAN");
        }
        f.push(Finding {
            severity: t.severity(),
            area: "defender",
            location: format!("{} (id {})", t.name, t.id),
            reason,
            evidence: t.resources,
            fix: Some(Fix::DefenderRemoveThreats),
        });
    }
    if let Some(s) = crate::defender::status() {
        if !s.realtime_enabled {
            f.push(Finding {
                severity: Severity::High,
                area: "defender",
                location: "Defender real-time protection".into(),
                reason: "real-time protection is OFF (malware often disables it)".into(),
                evidence: String::new(),
                fix: Some(Fix::DefenderEnableRealtime),
            });
        }
        if s.signature_age_days > 3 {
            f.push(Finding {
                severity: Severity::Medium,
                area: "defender",
                location: "Defender signatures".into(),
                reason: format!("virus definitions are {} days old", s.signature_age_days),
                evidence: String::new(),
                fix: None,
            });
        }
    }
}

fn running_processes(allow: &rules::Allowlist, f: &mut Vec<Finding>) {
    // Full process scan (rules, masquerading names, unsigned user-folder programs, deleted
    // images, Office-spawned shells, flagged connections). Only command-line rule hits and
    // Windows-name masquerades keep their High/Critical rating here, so `clean` never
    // pre-selects killing an app just because it is unsigned: those are capped at Medium.
    for p in crate::procscan::scan().processes {
        let Some(risk) = p.risk else { continue };
        if risk < Severity::Medium {
            continue;
        }
        let strong = p.reasons.iter().any(|r| {
            r.contains("Windows name") || r.contains("look-alike") || r.contains("shell started by") || r.starts_with("connected to")
        }) || rules::max_severity(&rules::analyze(&p.cmdline, allow)) >= Some(Severity::High);
        let severity = if strong { risk } else { risk.min(Severity::Medium) };
        f.push(Finding {
            severity,
            area: "process",
            location: format!("{} pid {} (running now)", p.name.to_lowercase(), p.pid),
            reason: p.reasons.join("; "),
            evidence: if p.cmdline.is_empty() { p.path.clone() } else { p.cmdline.clone() },
            fix: Some(Fix::KillTree { pid: p.pid }),
        });
    }
}

fn autoruns(allow: &rules::Allowlist, f: &mut Vec<Finding>) {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let keys: [(&RegKey, &'static str, &str); 6] = [
        (&hkcu, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (&hkcu, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (&hkcu, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
        (&hklm, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (&hklm, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (&hklm, "HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ];
    for (root, hive, path) in keys {
        for (name, data) in reg_values(root, path) {
            if name == "ClickGuard" {
                continue;
            }
            let loc = format!(r"{hive}\{path}\{name}");
            let fix = Some(Fix::DeleteRegValue { hive, path: path.to_string(), name: name.clone() });
            if !add_rule_hits(f, "autorun", loc.clone(), &data, allow, Severity::Medium, fix.clone()) {
                if let Some((sev, why)) = persistence_heuristic(&data) {
                    f.push(Finding { severity: sev, area: "autorun", location: loc, reason: why.into(), evidence: data, fix });
                }
            }
        }
    }
}

fn run_mru(allow: &rules::Allowlist, f: &mut Vec<Finding>) {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    for (name, data) in reg_values(&hkcu, RUN_MRU) {
        if name == "MRUList" {
            continue;
        }
        let cmd = data.strip_suffix("\\1").unwrap_or(&data);
        let fix = Some(Fix::DeleteRunMru { name: name.clone() });
        add_rule_hits(f, "win+r-history", format!("Win+R history entry '{name}'"), cmd, allow, Severity::High, fix);
    }
}

pub use crate::util::{powershell, quiet};

fn powershell_json(script: &str) -> Vec<serde_json::Value> {
    let Ok(out) = powershell(script) else { return vec![] };
    match serde_json::from_slice::<serde_json::Value>(&out.stdout) {
        Ok(serde_json::Value::Array(a)) => a,
        Ok(v @ serde_json::Value::Object(_)) => vec![v],
        _ => vec![],
    }
}

fn scheduled_tasks(allow: &rules::Allowlist, f: &mut Vec<Finding>) {
    let script = r#"Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object { [pscustomobject]@{ n = $_.TaskPath + $_.TaskName; c = (($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; ') } } | ConvertTo-Json -Compress"#;
    for t in powershell_json(script) {
        let name = t["n"].as_str().unwrap_or("?").to_string();
        let cmd = t["c"].as_str().unwrap_or("").to_string();
        let loc = format!("Task {name}");
        let fix = Some(Fix::DeleteTask { full_name: name.clone() });
        if !add_rule_hits(f, "sched-task", loc.clone(), &cmd, allow, Severity::Medium, fix.clone()) {
            if let Some((sev, why)) = persistence_heuristic(&cmd) {
                f.push(Finding { severity: sev, area: "sched-task", location: loc, reason: why.into(), evidence: cmd, fix });
            }
        }
    }
}

fn startup_folders(f: &mut Vec<Finding>) {
    let mut dirs = Vec::new();
    if let Some(a) = std::env::var_os("APPDATA") {
        dirs.push(PathBuf::from(a).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    if let Some(p) = std::env::var_os("ProgramData") {
        dirs.push(PathBuf::from(p).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let (sev, fix) = match ext_of(&p).as_str() {
                "ini" => continue,
                "vbs" | "vbe" | "js" | "jse" | "ps1" | "bat" | "cmd" | "hta" | "wsf" | "ts" | "exe" | "scr" => {
                    (Severity::High, Some(Fix::Quarantine { path: p.clone() }))
                }
                _ => (Severity::Low, None), // shortcuts: list for review, never auto-remove
            };
            f.push(Finding {
                severity: sev,
                area: "startup",
                location: p.display().to_string(),
                reason: "program/script placed in the Startup folder".into(),
                evidence: String::new(),
                fix,
            });
        }
    }
}

pub fn ps_history_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA")
        .map(|a| PathBuf::from(a).join(r"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"))
}

fn ps_history(allow: &rules::Allowlist, f: &mut Vec<Finding>) {
    let Some(path) = ps_history_path() else { return };
    let Ok(text) = std::fs::read_to_string(&path) else { return };
    for (i, line) in text.lines().enumerate() {
        let fix = Some(Fix::RemoveHistoryLine { file: path.clone(), line: line.to_string() });
        add_rule_hits(f, "ps-history", format!("PowerShell history line {}", i + 1), line, allow, Severity::High, fix);
    }
}

fn ps_event_log(allow: &rules::Allowlist, f: &mut Vec<Finding>) {
    let script = r#"$s=(Get-Date).AddDays(-14); Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime=$s} -MaxEvents 20000 -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'irm|iwr|iex|invoke-webrequest|invoke-restmethod|downloadstring|mshta|deno|winget' } | Select-Object -First 400 | ForEach-Object { [pscustomobject]@{ t = $_.TimeCreated.ToString('s'); m = $_.Message.Substring(0, [Math]::Min(6000, $_.Message.Length)) } } | ConvertTo-Json -Compress"#;
    let mut seen = std::collections::HashSet::new();
    for e in powershell_json(script) {
        let t = e["t"].as_str().unwrap_or("?");
        let m = e["m"].as_str().unwrap_or("");
        let body = m.strip_prefix("Creating Scriptblock text (1 of 1):").unwrap_or(m);
        let body = body.split("ScriptBlock ID:").next().unwrap_or(body).trim();
        if !seen.insert(store::text_hash(body)) {
            continue;
        }
        // Evidence only: the log is the record of what ran, not something to delete.
        add_rule_hits(f, "ps-eventlog", format!("PowerShell ran this at {t}"), body, allow, Severity::High, None);
    }
}

fn deno_leftovers(f: &mut Vec<Finding>) {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let user_path: String = hkcu
        .open_subkey("Environment")
        .and_then(|k| k.get_value("Path"))
        .unwrap_or_default();
    for entry in user_path.split(';').filter(|p| p.to_lowercase().contains("denoland.deno")) {
        f.push(Finding {
            severity: Severity::Medium,
            area: "deno",
            location: "user PATH".into(),
            reason: "Deno added to PATH by winget — the ClickFix loader does this; fine only if YOU installed Deno".into(),
            evidence: entry.to_string(),
            fix: Some(Fix::RemoveUserPathEntry { entry: entry.to_string() }),
        });
    }
    if let Some(la) = std::env::var_os("LOCALAPPDATA") {
        let pkgs = PathBuf::from(la).join(r"Microsoft\WinGet\Packages");
        if let Ok(rd) = std::fs::read_dir(&pkgs) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().to_lowercase().starts_with("denoland.deno") {
                    f.push(Finding {
                        severity: Severity::Medium,
                        area: "deno",
                        location: e.path().display().to_string(),
                        reason: "Deno runtime installed by winget (the ClickFix loader); fine only if YOU installed it".into(),
                        evidence: String::new(),
                        fix: Some(Fix::DeleteDir { path: e.path() }),
                    });
                }
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir(std::env::temp_dir()) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_lowercase();
            if n.starts_with("deno-") && (n.ends_with(".ts") || n.ends_with(".js")) {
                f.push(Finding {
                    severity: Severity::Critical,
                    area: "deno",
                    location: e.path().display().to_string(),
                    reason: "Deno payload script in %TEMP% (ClickFix stage 2)".into(),
                    evidence: String::new(),
                    fix: Some(Fix::Quarantine { path: e.path() }),
                });
            }
        }
    }
}

fn temp_scripts(f: &mut Vec<Finding>) {
    let week = SystemTime::now() - Duration::from_secs(7 * 24 * 3600);
    let Ok(rd) = std::fs::read_dir(std::env::temp_dir()) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        let n = e.file_name().to_string_lossy().to_lowercase();
        if n.starts_with("deno-") {
            continue; // already reported as critical
        }
        // PowerShell writes these itself on every start (AppLocker / execution-policy probe:
        // a one-line "1" script). Skip only the real ones: a few bytes long. Anything bigger
        // with that name is a payload trying to hide behind it.
        if n.starts_with("__psscriptpolicytest_") && e.metadata().map(|m| m.len() <= 64).unwrap_or(false) {
            continue;
        }
        let recent = e.metadata().and_then(|m| m.modified()).map(|t| t > week).unwrap_or(false);
        if recent && matches!(ext_of(&p).as_str(), "ps1" | "vbs" | "vbe" | "js" | "jse" | "hta" | "wsf" | "ts" | "bat" | "cmd") {
            f.push(Finding {
                severity: Severity::Medium,
                area: "temp",
                location: p.display().to_string(),
                reason: "script dropped in %TEMP% in the last 7 days".into(),
                evidence: String::new(),
                fix: Some(Fix::Quarantine { path: p }),
            });
        }
    }
}

fn ext_of(p: &Path) -> String {
    p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default()
}
