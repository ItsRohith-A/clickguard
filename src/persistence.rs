//! Persistence snapshotter & diff view (Autoruns, Scheduled Tasks, Startup folders).
//!
//! Snapshots save to `%LOCALAPPDATA%\clickguard\persistence\<YYYY-MM-DD>.json`.
//! Changes against the prior snapshot are surfaced as Added ("New"), Changed, Removed or Unchanged.

use crate::clean;
use crate::reputation;
use crate::scan::{self, Finding, Fix};
use crate::store;
use crate::util;
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use winreg::types::FromRegValue;
use winreg::RegKey;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DiffState {
    Added,
    Changed,
    Removed,
    Unchanged,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceEntry {
    pub id: String,
    pub category: String,
    pub name: String,
    pub location: String,
    pub command: String,
    pub exe_path: String,
    pub signed: Option<bool>,
    pub signer: String,
    pub first_seen: String,
    pub change: DiffState,
    pub removable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotFile {
    date: String,
    captured_at: String,
    entries: Vec<SnapshotRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotRecord {
    id: String,
    category: String,
    name: String,
    location: String,
    command: String,
    exe_path: String,
    first_seen: String,
}

fn snap_dir() -> PathBuf {
    let dir = store::data_dir().join("persistence");
    let _ = fs::create_dir_all(&dir);
    dir
}

/// Extract the likely executable path from a Windows Run command line.
fn extract_exe_path(cmd: &str) -> String {
    let t = cmd.trim();
    if t.is_empty() {
        return String::new();
    }
    let first = if let Some(rest) = t.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        // Handle unquoted paths with spaces up to .exe if possible.
        if let Some(idx) = t.to_lowercase().find(".exe") {
            &t[..idx + 4]
        } else {
            t.split_whitespace().next().unwrap_or("")
        }
    };
    let candidate = first.trim();
    if std::path::Path::new(candidate).is_file() {
        candidate.to_string()
    } else {
        String::new()
    }
}

fn collect_live_records() -> Vec<SnapshotRecord> {
    let mut out = Vec::new();
    let now = Local::now().to_rfc3339();

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let keys: [(&RegKey, &str, &str); 6] = [
        (&hkcu, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (&hkcu, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (&hkcu, "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
        (&hklm, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (&hklm, "HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (&hklm, "HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ];
    for (root, hive, sub) in keys {
        let Ok(k) = root.open_subkey(sub) else { continue };
        for (name, v) in k.enum_values().filter_map(Result::ok) {
            let command = String::from_reg_value(&v).unwrap_or_default();
            let loc = format!(r"{hive}\{sub}\{name}");
            let exe_path = extract_exe_path(&command);
            out.push(SnapshotRecord {
                id: format!("reg|{loc}"),
                category: "Autorun".into(),
                name,
                location: loc,
                command,
                exe_path,
                first_seen: now.clone(),
            });
        }
    }

    // Scheduled tasks (non-Microsoft) reusing PowerShell pattern from scan.rs.
    let script = r#"Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object { [pscustomobject]@{ n = $_.TaskPath + $_.TaskName; s = [string]$_.State; c = (($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; ') } } | ConvertTo-Json -Compress"#;
    if let Ok(resp) = scan::powershell(script) {
        let v: serde_json::Value = serde_json::from_slice(&resp.stdout).unwrap_or_default();
        let arr = match v {
            serde_json::Value::Array(a) => a,
            o @ serde_json::Value::Object(_) => vec![o],
            _ => Vec::new(),
        };
        for t in arr {
            let full_name = t["n"].as_str().unwrap_or("?").to_string();
            let command = t["c"].as_str().unwrap_or("").trim().to_string();
            let state = t["s"].as_str().unwrap_or("");
            let exe_path = extract_exe_path(&command);
            out.push(SnapshotRecord {
                id: format!("task|{full_name}"),
                category: "Scheduled Task".into(),
                name: full_name.rsplit('\\').next().unwrap_or(&full_name).to_string(),
                location: format!("{full_name} ({state})"),
                command,
                exe_path,
                first_seen: now.clone(),
            });
        }
    }

    // Startup folders (user + all users).
    let mut dirs = Vec::new();
    if let Some(a) = std::env::var_os("APPDATA") {
        dirs.push(PathBuf::from(a).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    if let Some(p) = std::env::var_os("ProgramData") {
        dirs.push(PathBuf::from(p).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    for d in dirs {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let fname = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            if fname.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let loc = p.display().to_string();
            out.push(SnapshotRecord {
                id: format!("startup|{loc}"),
                category: "Startup".into(),
                name: fname,
                location: loc.clone(),
                command: loc.clone(),
                exe_path: if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) { loc } else { String::new() },
                first_seen: now.clone(),
            });
        }
    }

    out
}

fn load_previous_snapshot(today: &str) -> Option<SnapshotFile> {
    let dir = snap_dir();
    let mut files: Vec<String> = fs::read_dir(&dir)
        .ok()?
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            if name.ends_with(".json") && !name.starts_with(today) {
                Some(name)
            } else {
                None
            }
        })
        .collect();
    files.sort();
    let prev_name = files.pop()?;
    let txt = fs::read_to_string(dir.join(prev_name)).ok()?;
    serde_json::from_str(&txt).ok()
}

/// Diff current live items against a prior snapshot and preserve `first_seen`.
fn compute_diff(prev: Option<&SnapshotFile>, current: &[SnapshotRecord]) -> Vec<PersistenceEntry> {
    let prev_map: HashMap<&str, &SnapshotRecord> = prev
        .map(|p| p.entries.iter().map(|e| (e.id.as_str(), e)).collect())
        .unwrap_or_default();

    let paths: Vec<String> = current
        .iter()
        .map(|r| r.exe_path.clone())
        .filter(|p| !p.is_empty())
        .collect();
    let sigs = util::signatures(&paths);

    let mut result = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();

    for r in current {
        seen_ids.insert(r.id.as_str());
        let (change, first_seen) = match prev_map.get(r.id.as_str()) {
            None if prev.is_some() => (DiffState::Added, r.first_seen.clone()),
            None => (DiffState::Unchanged, r.first_seen.clone()),
            Some(old) if old.command != r.command => (DiffState::Changed, old.first_seen.clone()),
            Some(old) => (DiffState::Unchanged, old.first_seen.clone()),
        };
        let sig = sigs.get(&r.exe_path);
        let rep = reputation::lookup_path(&r.exe_path);
        let fs_str = rep.map(|x| x.first_seen).unwrap_or(first_seen);
        let protected = protected_reason(r).is_some();
        result.push(PersistenceEntry {
            id: r.id.clone(),
            category: r.category.clone(),
            name: r.name.clone(),
            location: r.location.clone(),
            command: r.command.clone(),
            exe_path: r.exe_path.clone(),
            signed: sig.map(|s| s.valid),
            signer: sig.map(|s| s.subject.clone()).unwrap_or_default(),
            first_seen: fs_str,
            change,
            removable: !protected,
        });
    }

    if let Some(p) = prev {
        for old in &p.entries {
            if !seen_ids.contains(old.id.as_str()) {
                result.push(PersistenceEntry {
                    id: old.id.clone(),
                    category: old.category.clone(),
                    name: old.name.clone(),
                    location: old.location.clone(),
                    command: old.command.clone(),
                    exe_path: old.exe_path.clone(),
                    signed: None,
                    signer: String::new(),
                    first_seen: old.first_seen.clone(),
                    change: DiffState::Removed,
                    removable: false,
                });
            }
        }
    }

    result.sort_by_key(|e| match e.change {
        DiffState::Added => 0,
        DiffState::Changed => 1,
        DiffState::Removed => 2,
        DiffState::Unchanged => 3,
    });
    result
}

/// Capture today's persistence snapshot (`persistence/<YYYY-MM-DD>.json`) and return diffed entries.
pub fn scan_and_snapshot() -> Vec<PersistenceEntry> {
    let today = Local::now().format("%Y-%m-%d").to_string();
    let prev = load_previous_snapshot(&today);
    let mut records = collect_live_records();

    if let Some(p) = &prev {
        let prev_seen: HashMap<&str, &str> = p.entries.iter().map(|e| (e.id.as_str(), e.first_seen.as_str())).collect();
        for r in &mut records {
            if let Some(old_fs) = prev_seen.get(r.id.as_str()) {
                r.first_seen = (*old_fs).to_string();
            }
        }
    }

    let snap = SnapshotFile {
        date: today.clone(),
        captured_at: Local::now().to_rfc3339(),
        entries: records.clone(),
    };
    if let Ok(json) = serde_json::to_string_pretty(&snap) {
        let _ = fs::write(snap_dir().join(format!("{today}.json")), json);
    }

    compute_diff(prev.as_ref(), &records)
}

/// Entries the Persistence page must never disable or delete: ClickGuard's own autostart,
/// and anything that launches a program from the Windows folder (Windows Security tray, etc.).
fn protected_reason(r: &SnapshotRecord) -> Option<&'static str> {
    if r.name == "ClickGuard" || (!r.exe_path.is_empty() && util::is_clickguard_binary(&r.exe_path)) {
        return Some("ClickGuard's own entry");
    }
    if !r.exe_path.is_empty() && util::under(&r.exe_path, &util::windows_dir()) {
        return Some("starts a program from the Windows folder");
    }
    if r.id.starts_with("task|\\Microsoft\\") {
        return Some("Windows scheduled task");
    }
    None
}

/// Only an entry that exists right now (re-read from the system, not from the UI) and is not
/// protected may be changed. The id is otherwise untrusted input from the webview.
fn live_record(id: &str) -> anyhow::Result<SnapshotRecord> {
    let rec = collect_live_records()
        .into_iter()
        .find(|r| r.id == id)
        .ok_or_else(|| anyhow::anyhow!("'{id}' is not a current autorun, scheduled task or startup item"))?;
    if let Some(why) = protected_reason(&rec) {
        anyhow::bail!("refusing to change {}: {why}", rec.name);
    }
    Ok(rec)
}

fn find_fix_for_id(id: &str) -> anyhow::Result<Finding> {
    live_record(id)?;
    if let Some(loc) = id.strip_prefix("reg|") {
        let (hive_s, rest) = loc
            .split_once('\\')
            .ok_or_else(|| anyhow::anyhow!("malformed registry id"))?;
        let (path, name) = rest
            .rsplit_once('\\')
            .ok_or_else(|| anyhow::anyhow!("malformed registry key path"))?;
        anyhow::ensure!(name != "ClickGuard", "cannot remove ClickGuard autostart here");
        let hive: &'static str = match hive_s {
            "HKCU" => "HKCU",
            "HKLM" => "HKLM",
            _ => anyhow::bail!("unsupported hive {hive_s}"),
        };
        return Ok(Finding {
            severity: crate::rules::Severity::Medium,
            area: "autorun",
            location: loc.to_string(),
            reason: "Removed from Persistence page".into(),
            evidence: String::new(),
            fix: Some(Fix::DeleteRegValue {
                hive,
                path: path.to_string(),
                name: name.to_string(),
            }),
        });
    }
    if let Some(full_name) = id.strip_prefix("task|") {
        return Ok(Finding {
            severity: crate::rules::Severity::Medium,
            area: "sched-task",
            location: full_name.to_string(),
            reason: "Removed from Persistence page".into(),
            evidence: String::new(),
            fix: Some(Fix::DeleteTask {
                full_name: full_name.to_string(),
            }),
        });
    }
    if let Some(path) = id.strip_prefix("startup|") {
        let p = PathBuf::from(path);
        return Ok(Finding {
            severity: crate::rules::Severity::Medium,
            area: "startup",
            location: path.to_string(),
            reason: "Removed from Persistence page".into(),
            evidence: String::new(),
            fix: Some(Fix::Quarantine { path: p }),
        });
    }
    anyhow::bail!("unknown persistence entry id '{id}'")
}

/// Delete a persistence entry safely using the same backed-up `clean::execute` path.
pub fn delete_entry(id: &str) -> anyhow::Result<String> {
    let finding = find_fix_for_id(id)?;
    let report = clean::execute(&[finding], &[0], false)?;
    if let Some(err) = report.results.first().and_then(|r| r.error.as_ref()) {
        anyhow::bail!("{err}");
    }
    Ok(report.backup_dir)
}

/// Disable a scheduled task (backed up via XML first) or fall back to backed-up removal for Run/Startup.
pub fn disable_entry(id: &str) -> anyhow::Result<String> {
    live_record(id)?;
    if let Some(full_name) = id.strip_prefix("task|") {
        let q = full_name.replace('\'', "''");
        let (folder, task) = match full_name.rsplit_once('\\') {
            Some((f, t)) => (format!("{f}\\"), t.to_string()),
            None => ("\\".into(), full_name.to_string()),
        };
        let out = scan::powershell(&format!(
            "$ErrorActionPreference='Stop'; Disable-ScheduledTask -TaskPath '{}' -TaskName '{}' | Out-Null",
            folder.replace('\'', "''"),
            task.replace('\'', "''"),
        ))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            anyhow::bail!("Disable-ScheduledTask failed for {q}: {err}");
        }
        return Ok("Disabled scheduled task".into());
    }
    delete_entry(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: &str, name: &str, exe: &str) -> SnapshotRecord {
        SnapshotRecord {
            id: id.into(),
            category: "Autorun".into(),
            name: name.into(),
            location: String::new(),
            command: exe.into(),
            exe_path: exe.into(),
            first_seen: String::new(),
        }
    }

    #[test]
    fn windows_and_clickguard_entries_are_protected() {
        let win = format!("{}\\System32\\SecurityHealthSystray.exe", util::windows_dir());
        assert!(protected_reason(&rec("reg|HKLM\\x\\SecurityHealth", "SecurityHealth", &win)).is_some());
        assert!(protected_reason(&rec("reg|HKCU\\x\\ClickGuard", "ClickGuard", "")).is_some());
        assert!(protected_reason(&rec("task|\\Microsoft\\Windows\\Defrag\\ScheduledDefrag", "ScheduledDefrag", "")).is_some());
        assert!(protected_reason(&rec("reg|HKCU\\x\\Updater", "Updater", "C:\\Users\\u\\AppData\\Local\\up.exe")).is_none());
    }

    #[test]
    fn snapshot_diff_marks_added_changed_and_removed() {
        let prev = SnapshotFile {
            date: "2026-12-15".into(),
            captured_at: "2026-12-15T10:00:00+00:00".into(),
            entries: vec![
                SnapshotRecord {
                    id: "reg|same".into(),
                    category: "Autorun".into(),
                    name: "Same".into(),
                    location: "HKCU\\Run\\Same".into(),
                    command: "same.exe".into(),
                    exe_path: String::new(),
                    first_seen: "2026-12-10T00:00:00+00:00".into(),
                },
                SnapshotRecord {
                    id: "reg|mod".into(),
                    category: "Autorun".into(),
                    name: "Mod".into(),
                    location: "HKCU\\Run\\Mod".into(),
                    command: "old.exe".into(),
                    exe_path: String::new(),
                    first_seen: "2026-12-10T00:00:00+00:00".into(),
                },
                SnapshotRecord {
                    id: "reg|gone".into(),
                    category: "Autorun".into(),
                    name: "Gone".into(),
                    location: "HKCU\\Run\\Gone".into(),
                    command: "gone.exe".into(),
                    exe_path: String::new(),
                    first_seen: "2026-12-10T00:00:00+00:00".into(),
                },
            ],
        };
        let cur = vec![
            SnapshotRecord {
                id: "reg|same".into(),
                category: "Autorun".into(),
                name: "Same".into(),
                location: "HKCU\\Run\\Same".into(),
                command: "same.exe".into(),
                exe_path: String::new(),
                first_seen: "2026-12-16T00:00:00+00:00".into(),
            },
            SnapshotRecord {
                id: "reg|mod".into(),
                category: "Autorun".into(),
                name: "Mod".into(),
                location: "HKCU\\Run\\Mod".into(),
                command: "new.exe".into(),
                exe_path: String::new(),
                first_seen: "2026-12-16T00:00:00+00:00".into(),
            },
            SnapshotRecord {
                id: "reg|new".into(),
                category: "Autorun".into(),
                name: "Fresh".into(),
                location: "HKCU\\Run\\Fresh".into(),
                command: "fresh.exe".into(),
                exe_path: String::new(),
                first_seen: "2026-12-16T00:00:00+00:00".into(),
            },
        ];

        let diff = compute_diff(Some(&prev), &cur);
        assert_eq!(diff.iter().find(|e| e.id == "reg|new").unwrap().change, DiffState::Added);
        assert_eq!(diff.iter().find(|e| e.id == "reg|mod").unwrap().change, DiffState::Changed);
        assert_eq!(diff.iter().find(|e| e.id == "reg|gone").unwrap().change, DiffState::Removed);
        assert_eq!(diff.iter().find(|e| e.id == "reg|same").unwrap().change, DiffState::Unchanged);
        assert_eq!(
            diff.iter().find(|e| e.id == "reg|same").unwrap().first_seen,
            "2026-12-10T00:00:00+00:00"
        );
    }
}
