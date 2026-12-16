//! Remove an existing ClickFix infection: kill running payloads, delete malicious
//! autoruns/tasks, quarantine dropped files, strip the Deno loader, scrub the
//! malicious command from Win+R and PowerShell history.
//!
//! Every change is backed up to %LOCALAPPDATA%\clickguard\backup\<timestamp>\
//! and listed in actions.jsonl there, so anything can be restored by hand.

use crate::rules::Severity;
use crate::scan::{self, Finding, Fix};
use crate::store;
use chrono::Local;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE};
use winreg::RegKey;

/// Result of one fix, for the app / CLI report.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ActionResult {
    pub action: String,
    pub location: String,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CleanReport {
    pub results: Vec<ActionResult>,
    pub backup_dir: String,
    pub defender_scan_ran: bool,
    pub defender_scan_error: Option<String>,
    pub defender_remaining: Vec<String>,
    pub malware_ran: bool,
}

/// Deno is a legitimate tool: treat it as malicious only with evidence it was used as a loader.
pub fn deno_evidence(findings: &[Finding]) -> bool {
    findings.iter().any(|f| {
        f.severity == Severity::Critical && (f.area == "deno" || f.evidence.to_lowercase().contains("deno"))
    })
}

/// True when logs/Defender show a payload actually executed (cleaning can't undo theft).
pub fn malware_ran(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.area != "secrets" && f.fix.is_none() && f.severity >= Severity::High)
        || deno_evidence(findings)
}

/// Indices of findings that should be cleaned by default.
pub fn recommended(findings: &[Finding], include_medium: bool, remove_deno: bool) -> Vec<usize> {
    let deno = deno_evidence(findings);
    let mut defender_once = false;
    findings
        .iter()
        .enumerate()
        .filter(|(_, f)| f.fix.is_some())
        // Remove-MpThreat handles every active threat at once: apply it a single time.
        .filter(|(_, f)| {
            if matches!(f.fix, Some(Fix::DefenderRemoveThreats)) {
                if defender_once {
                    return false;
                }
                defender_once = true;
            }
            true
        })
        .filter(|(_, f)| {
            if f.area == "deno" && f.severity == Severity::Medium {
                return remove_deno || deno || include_medium;
            }
            f.severity >= Severity::High || (include_medium && f.severity == Severity::Medium)
        })
        .map(|(i, _)| i)
        .collect()
}

/// Apply the fixes for the chosen findings (backed up first), then optionally have Defender scan.
pub fn execute(findings: &[Finding], indices: &[usize], defender_scan: bool) -> anyhow::Result<CleanReport> {
    let backup = store::data_dir().join("backup").join(Local::now().format("%Y%m%d-%H%M%S").to_string());
    fs::create_dir_all(&backup)?;

    let mut chosen: Vec<&Finding> = Vec::new();
    let mut defender_once = false;
    for &i in indices {
        let Some(f) = findings.get(i) else { continue };
        if f.fix.is_none() {
            continue;
        }
        if matches!(f.fix, Some(Fix::DefenderRemoveThreats)) {
            if defender_once {
                continue;
            }
            defender_once = true;
        }
        chosen.push(f);
    }
    // Kill processes first so they cannot recreate what we remove.
    chosen.sort_by_key(|f| !matches!(f.fix, Some(Fix::KillTree { .. })));

    let mut results = Vec::new();
    for f in chosen {
        let fix = f.fix.as_ref().unwrap();
        let res = apply(fix, &backup);
        let status = match &res {
            Ok(()) => "ok".to_string(),
            Err(e) => format!("FAILED: {e}"),
        };
        record(&backup, f, &status);
        store::log_event("clean", f.severity, &format!("{} -> {status}", describe(fix)), &f.evidence);
        results.push(ActionResult {
            action: describe(fix),
            location: f.location.clone(),
            ok: res.is_ok(),
            error: res.err().map(|e| e.to_string()),
        });
    }

    let mut report = CleanReport {
        results,
        backup_dir: backup.display().to_string(),
        defender_scan_ran: false,
        defender_scan_error: None,
        defender_remaining: vec![],
        malware_ran: malware_ran(findings),
    };
    if defender_scan {
        match crate::defender::update_signatures().and_then(|_| crate::defender::scan("QuickScan")) {
            Ok(()) => {
                report.defender_scan_ran = true;
                report.defender_remaining = crate::defender::active_threats()
                    .iter()
                    .map(|t| format!("{} ({})", t.name, t.resources))
                    .collect();
            }
            Err(e) => report.defender_scan_error = Some(e.to_string()),
        }
    }
    Ok(report)
}

/// Quarantine one file right now (Processes page). Backed up like any clean. Returns the backup dir.
pub fn quarantine_now(path: &Path) -> anyhow::Result<String> {
    anyhow::ensure!(path.is_file(), "file not found: {}", path.display());
    let backup = store::data_dir().join("backup").join(Local::now().format("%Y%m%d-%H%M%S").to_string());
    fs::create_dir_all(&backup)?;
    let fix = Fix::Quarantine { path: path.to_path_buf() };
    let res = apply(&fix, &backup);
    let status = match &res {
        Ok(()) => "ok".to_string(),
        Err(e) => format!("FAILED: {e}"),
    };
    store::log_event_meta(
        "clean",
        Severity::Low,
        &format!("{} -> {status}", describe(&fix)),
        &path.display().to_string(),
        store::EventMeta {
            kind: Some("response".into()),
            path: Some(path.display().to_string()),
            action: Some("quarantined".into()),
            ..Default::default()
        },
    );
    res?;
    Ok(backup.display().to_string())
}

/// CLI: scan, show the plan, confirm, clean, print the report.
pub fn run(yes: bool, include_medium: bool, remove_deno: bool, defender_scan: bool) -> anyhow::Result<i32> {
    println!("Scanning...\n");
    let findings = scan::collect();
    let idx = recommended(&findings, include_medium, remove_deno);
    let selected: Vec<&Finding> = idx.iter().map(|&i| &findings[i]).collect();

    if selected.is_empty() {
        if findings.is_empty() {
            println!("Nothing found. System looks clean of ClickFix traces.");
        } else {
            scan::print(&findings);
            println!("Nothing to remove automatically (use --include-medium to also clean medium findings).");
        }
        return Ok(scan::exit_code(&findings));
    }

    println!("Will clean {} item(s):\n", selected.len());
    for f in &selected {
        println!("  [{:<8}] {:<13} {}", f.severity, f.area, f.location);
        println!("             -> {}", describe(f.fix.as_ref().unwrap()));
    }
    println!();
    if !yes {
        print!("Type YES to clean these (everything is backed up first): ");
        std::io::stdout().flush()?;
        let mut a = String::new();
        std::io::stdin().read_line(&mut a)?;
        if a.trim() != "YES" {
            println!("Cancelled. Nothing changed.");
            return Ok(scan::exit_code(&findings));
        }
    }

    if defender_scan {
        println!("Cleaning, then Microsoft Defender update + quick scan (can take a few minutes)...");
    }
    let report = execute(&findings, &idx, defender_scan)?;
    let failed = report.results.iter().filter(|r| !r.ok).count();
    for r in &report.results {
        match &r.error {
            None => println!("  [ok] {}", r.action),
            Some(e) => println!("  [FAILED] {} — {e}", r.action),
        }
    }
    println!("\nCleaned {}, failed {failed}. Backup: {}", report.results.len() - failed, report.backup_dir);

    if report.defender_scan_ran {
        if report.defender_remaining.is_empty() {
            println!("Defender quick scan: no active threats.");
        } else {
            println!("Defender still lists {} active threat(s):", report.defender_remaining.len());
            for t in &report.defender_remaining {
                println!("  {t}");
            }
            println!("Rerun `clickguard clean` as Administrator, or use Windows Security > Start actions.");
        }
    }
    if let Some(e) = &report.defender_scan_error {
        println!("Defender scan failed: {e}");
    }
    if failed > 0 {
        println!("Some fixes need an Administrator terminal (HKLM keys, system tasks). Rerun `clickguard clean` as admin.");
    }
    if report.malware_ran {
        println!();
        println!("IMPORTANT: the logs show malware already RAN on this PC.");
        println!("Cleaning removes what it left behind, but anything it stole is already gone:");
        println!("  1. From another device: change passwords, sign out all sessions, enable 2FA.");
        println!("  2. Rotate API keys / tokens / .env secrets and GitHub tokens / SSH keys.");
        println!("  3. Run a Defender Offline scan:  clickguard defender --offline");
        println!("  4. Safest: reinstall Windows.");
    }
    Ok(if failed > 0 { 1 } else { 0 })
}

pub fn describe(fix: &Fix) -> String {
    match fix {
        Fix::DeleteRegValue { hive, path, name } => format!(r"delete registry value {hive}\{path}\{name}"),
        Fix::DeleteRunMru { name } => format!("remove Win+R history entry '{name}'"),
        Fix::DeleteTask { full_name } => format!("delete scheduled task {full_name}"),
        Fix::Quarantine { path } => format!("move {} to quarantine", path.display()),
        Fix::RemoveUserPathEntry { entry } => format!("remove '{entry}' from user PATH"),
        Fix::DeleteDir { path } => format!("delete folder {}", path.display()),
        Fix::RemoveHistoryLine { .. } => "remove malicious line from PowerShell history".to_string(),
        Fix::KillTree { pid } => format!("kill process {pid} and its children"),
        Fix::DefenderRemoveThreats => "have Microsoft Defender remove all active threats".to_string(),
        Fix::DefenderEnableRealtime => "turn Defender real-time protection back on".to_string(),
        Fix::ResetProxy => "turn off the web proxy / proxy script".to_string(),
        Fix::CommentHostsLines { lines } => format!("disable {} hosts file entr{}", lines.len(), if lines.len() == 1 { "y" } else { "ies" }),
        Fix::RemoveDefenderExclusion { kind, value } => format!("remove Defender {kind} exclusion {value}"),
        Fix::BlockProgram { path } => format!("block {path} from the internet (firewall)"),
    }
}

fn record(backup: &Path, f: &Finding, status: &str) {
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(backup.join("actions.jsonl")) {
        let line = serde_json::json!({ "finding": f, "status": status });
        let _ = writeln!(file, "{line}");
    }
}

fn apply(fix: &Fix, backup: &Path) -> anyhow::Result<()> {
    match fix {
        Fix::DefenderRemoveThreats => crate::defender::remove_threats()?,
        Fix::DefenderEnableRealtime => crate::defender::enable_realtime()?,
        Fix::ResetProxy => {
            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let key = hkcu.open_subkey_with_flags(crate::tamper::INTERNET_SETTINGS, KEY_READ | KEY_SET_VALUE)?;
            for v in ["ProxyEnable", "ProxyServer", "AutoConfigURL"] {
                let _ = backup_reg_value(&key, "HKCU", crate::tamper::INTERNET_SETTINGS, v, backup);
            }
            key.set_value("ProxyEnable", &0u32)?;
            let _ = key.delete_value("AutoConfigURL");
        }
        Fix::CommentHostsLines { lines } => {
            let path = crate::tamper::HOSTS;
            let text = fs::read_to_string(path)?;
            let bak = backup.join("hosts");
            if !bak.exists() {
                fs::write(&bak, &text)?;
            }
            let new: Vec<String> = text
                .lines()
                .map(|l| if lines.iter().any(|x| x == l) { format!("# disabled by ClickGuard: {l}") } else { l.to_string() })
                .collect();
            fs::write(path, new.join("\r\n") + "\r\n").map_err(|e| {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    anyhow::anyhow!("needs Administrator")
                } else {
                    e.into()
                }
            })?;
        }
        Fix::RemoveDefenderExclusion { kind, value } => {
            let param = match kind.as_str() {
                "process" => "ExclusionProcess",
                "extension" => "ExclusionExtension",
                _ => "ExclusionPath",
            };
            fs::write(backup.join(format!("defender-exclusion-{}.txt", sanitize(value))), format!("{kind}:{value}"))?;
            let out = scan::powershell(&format!(
                "$ErrorActionPreference='Stop'; Remove-MpPreference -{param} '{}'",
                value.replace('\'', "''")
            ))?;
            anyhow::ensure!(out.status.success(), "needs Administrator");
        }
        Fix::BlockProgram { path } => {
            crate::firewall::block_program(path)?;
        }
        Fix::KillTree { pid } => {
            anyhow::ensure!(crate::procwatch::kill_pid_tree(*pid), "process not found or access denied");
        }
        Fix::DeleteRegValue { hive, path, name } => {
            let root = RegKey::predef(if *hive == "HKLM" { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER });
            let key = root.open_subkey_with_flags(path, KEY_READ | KEY_SET_VALUE)?;
            backup_reg_value(&key, hive, path, name, backup)?;
            key.delete_value(name)?;
        }
        Fix::DeleteRunMru { name } => {
            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let key = hkcu.open_subkey_with_flags(scan::RUN_MRU, KEY_READ | KEY_SET_VALUE)?;
            backup_reg_value(&key, "HKCU", scan::RUN_MRU, name, backup)?;
            key.delete_value(name)?;
            if let Ok(list) = key.get_value::<String, _>("MRUList") {
                let _ = key.set_value("MRUList", &list.replace(name.as_str(), ""));
            }
        }
        Fix::DeleteTask { full_name } => {
            let (path, name) = match full_name.rfind('\\') {
                Some(i) => (&full_name[..=i], &full_name[i + 1..]),
                None => ("\\", full_name.as_str()),
            };
            let q = |s: &str| s.replace('\'', "''");
            let xml = backup.join(format!("task-{}.xml", sanitize(name)));
            let script = format!(
                "$ErrorActionPreference='Stop'; Export-ScheduledTask -TaskPath '{p}' -TaskName '{n}' | Out-File -Encoding utf8 -LiteralPath '{x}'; Unregister-ScheduledTask -TaskPath '{p}' -TaskName '{n}' -Confirm:$false",
                p = q(path),
                n = q(name),
                x = q(&xml.display().to_string())
            );
            let out = scan::powershell(&script)?;
            anyhow::ensure!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr).lines().next().unwrap_or("unknown error"));
        }
        Fix::Quarantine { path } => {
            let dst = backup.join(format!("quarantined-{}", sanitize(&path.file_name().unwrap_or_default().to_string_lossy())));
            move_file(path, &dst)?;
            // Defang: the copy can't be double-clicked by accident.
            let mut defanged = dst.clone().into_os_string();
            defanged.push(".quarantined");
            fs::rename(&dst, PathBuf::from(defanged))?;
        }
        Fix::RemoveUserPathEntry { entry } => {
            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let env = hkcu.open_subkey_with_flags("Environment", KEY_READ | KEY_SET_VALUE)?;
            let cur: String = env.get_value("Path")?;
            fs::write(backup.join("user-PATH.txt"), &cur)?;
            let new: Vec<&str> = cur.split(';').filter(|p| !p.is_empty() && *p != entry).collect();
            env.set_value("Path", &new.join(";"))?;
        }
        Fix::DeleteDir { path } => {
            fs::write(backup.join(format!("deleted-dir-{}.txt", sanitize(&path.display().to_string()))), list_dir(path))?;
            fs::remove_dir_all(path)?;
        }
        Fix::RemoveHistoryLine { file, line } => {
            let text = fs::read_to_string(file)?;
            let bak = backup.join("ConsoleHost_history.txt");
            if !bak.exists() {
                fs::write(&bak, &text)?;
            }
            let kept: Vec<&str> = text.lines().filter(|l| l != line).collect();
            fs::write(file, kept.join("\r\n") + "\r\n")?;
        }
    }
    Ok(())
}

fn backup_reg_value(key: &RegKey, hive: &str, path: &str, name: &str, backup: &Path) -> anyhow::Result<()> {
    let v = key.get_raw_value(name)?;
    let rec = serde_json::json!({
        "key": format!(r"{hive}\{path}"),
        "name": name,
        "type": format!("{:?}", v.vtype),
        "bytes": v.bytes,
        "text": winreg::types::FromRegValue::from_reg_value(&v).unwrap_or_else(|_: std::io::Error| String::new()),
    });
    let mut f = OpenOptions::new().create(true).append(true).open(backup.join("registry.jsonl"))?;
    writeln!(f, "{rec}")?;
    Ok(())
}

fn move_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    if fs::rename(src, dst).is_err() {
        fs::copy(src, dst)?;
        fs::remove_file(src)?;
    }
    Ok(())
}

fn list_dir(p: &Path) -> String {
    let mut out = String::new();
    if let Ok(rd) = fs::read_dir(p) {
        for e in rd.flatten() {
            let len = e.metadata().map(|m| m.len()).unwrap_or(0);
            out.push_str(&format!("{}\t{len}\n", e.path().display()));
        }
    }
    out
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).take(80).collect()
}
