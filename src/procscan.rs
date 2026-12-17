//! Running-process scanner: every process on the PC with a risk verdict.
//!
//! What makes a process suspicious here:
//! - its command line matches a ClickFix / loader rule (`rules.rs`)
//! - it pretends to be a Windows process (svchost.exe, lsass.exe…) but runs from elsewhere,
//!   or uses a look-alike name (svch0st.exe, scvhost.exe…)
//! - it runs from a user-writable folder (Temp, Downloads, AppData…) without a valid signature
//! - its program file was deleted after it started (a classic dropper trick)
//! - a script host (wscript, mshta, deno, node, python…) runs a script from a user folder
//! - an Office / PDF app started a shell (macro or exploit)
//! - the network monitor saw it make a High / Critical connection
//!
//! Signatures are checked for programs outside the Windows folder only, and cached.

use crate::net;
use crate::reputation;
use crate::rules::{self, Severity};
use crate::store;
use crate::util;
use serde::Serialize;
use std::collections::HashMap;
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[derive(Debug, Clone, Serialize)]
pub struct ProcEntry {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub parent_name: String,
    pub path: String,
    pub cmdline: String,
    /// Resident memory in bytes.
    pub memory: u64,
    /// CPU use in percent of the whole machine (0–100).
    pub cpu: f32,
    /// Start time, Unix seconds.
    pub started: u64,
    /// `None` when not checked (Windows folder programs and processes without a path).
    pub signed: Option<bool>,
    pub signer: String,
    /// Program lives in the Windows folder.
    pub system: bool,
    /// Program lives in a user-writable folder.
    pub user_folder: bool,
    /// Live remote TCP connections right now.
    pub connections: usize,
    pub risk: Option<Severity>,
    pub reasons: Vec<String>,
    /// Honest 0-100 safety score derived from `SCORE_WEIGHTS` (100 = clean).
    pub score: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen_label: Option<String>,
}

/// Risk-signal penalties deducted from a baseline score of 100 (clamped 0..=100).
/// Every process starts at 100; valid vendor signatures add 0 (clean baseline).
#[derive(Debug, Clone, Copy)]
pub struct ScoreWeights {
    pub rule_critical: i32,
    pub rule_high: i32,
    pub rule_medium: i32,
    pub masquerading: i32,
    pub lookalike: i32,
    pub unsigned_user_folder: i32,
    pub fresh_unsigned_user: i32,
    pub deleted_binary: i32,
    pub user_script_host: i32,
    pub office_spawned_shell: i32,
    pub net_high_or_crit: i32,
}

pub const SCORE_WEIGHTS: ScoreWeights = ScoreWeights {
    rule_critical: 50,
    rule_high: 35,
    rule_medium: 15,
    masquerading: 40,
    lookalike: 30,
    unsigned_user_folder: 20,
    fresh_unsigned_user: 15,
    deleted_binary: 25,
    user_script_host: 15,
    office_spawned_shell: 25,
    net_high_or_crit: 30,
};

#[derive(Debug, Clone, Copy, Default)]
pub struct ScoreSignals {
    pub rule_max: Option<Severity>,
    pub masquerading: bool,
    pub lookalike: bool,
    pub unsigned_user_folder: bool,
    pub fresh_unsigned_user: bool,
    pub deleted_binary: bool,
    pub user_script_host: bool,
    pub office_spawned_shell: bool,
    pub net_high_or_crit: bool,
}

pub fn compute_score(sig: ScoreSignals) -> u8 {
    let mut score: i32 = 100;
    match sig.rule_max {
        Some(Severity::Critical) => score -= SCORE_WEIGHTS.rule_critical,
        Some(Severity::High) => score -= SCORE_WEIGHTS.rule_high,
        Some(Severity::Medium) => score -= SCORE_WEIGHTS.rule_medium,
        _ => {}
    }
    if sig.masquerading {
        score -= SCORE_WEIGHTS.masquerading;
    }
    if sig.lookalike {
        score -= SCORE_WEIGHTS.lookalike;
    }
    if sig.unsigned_user_folder {
        score -= SCORE_WEIGHTS.unsigned_user_folder;
    }
    if sig.fresh_unsigned_user {
        score -= SCORE_WEIGHTS.fresh_unsigned_user;
    }
    if sig.deleted_binary {
        score -= SCORE_WEIGHTS.deleted_binary;
    }
    if sig.user_script_host {
        score -= SCORE_WEIGHTS.user_script_host;
    }
    if sig.office_spawned_shell {
        score -= SCORE_WEIGHTS.office_spawned_shell;
    }
    if sig.net_high_or_crit {
        score -= SCORE_WEIGHTS.net_high_or_crit;
    }
    score.clamp(0, 100) as u8
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcScan {
    pub processes: Vec<ProcEntry>,
    pub total: usize,
    pub suspicious: usize,
    pub critical: usize,
    pub unsigned_user: usize,
    pub scanned_at: String,
}

/// Windows process names malware likes to borrow, and where the real ones live.
const SYSTEM_NAMES: &[&str] = &[
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
    "wininit.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "rundll32.exe", "conhost.exe",
    "runtimebroker.exe", "explorer.exe", "lsm.exe", "searchindexer.exe", "sihost.exe",
    "ctfmon.exe", "dwm.exe", "fontdrvhost.exe", "audiodg.exe", "wmiprvse.exe",
];
/// Look-alike names (typosquats) of the above.
const LOOKALIKES: &[&str] = &[
    "svch0st.exe", "scvhost.exe", "svhost.exe", "svchosts.exe", "svchost32.exe", "lsas.exe",
    "lssas.exe", "isass.exe", "csrs.exe", "cssrs.exe", "winlogin.exe", "explore.exe",
    "expl0rer.exe", "explorer32.exe", "taskhost32.exe", "rundl32.exe", "rundll.exe",
    "dllhst.exe", "spoolsvc.exe", "smsss.exe", "servises.exe", "wininit32.exe", "conhost32.exe",
];
const SCRIPT_HOSTS: &[&str] = &[
    "wscript.exe", "cscript.exe", "mshta.exe", "deno.exe", "bun.exe", "node.exe",
    "python.exe", "pythonw.exe", "powershell.exe", "pwsh.exe", "cmd.exe",
];
const SHELLS: &[&str] = &[
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
];
const DOC_APPS: &[&str] = &[
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe",
    "mspub.exe", "acrord32.exe", "acrobat.exe", "foxitpdfreader.exe",
];

fn bump(risk: &mut Option<Severity>, s: Severity) {
    if risk.map(|r| s > r).unwrap_or(true) {
        *risk = Some(s);
    }
}

/// Live remote TCP connections per PID.
fn connections_by_pid() -> HashMap<u32, usize> {
    use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
    let mut m = HashMap::new();
    let Ok(socks) = get_sockets_info(AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6, ProtocolFlags::TCP) else {
        return m;
    };
    for s in socks {
        if let ProtocolSocketInfo::Tcp(t) = &s.protocol_socket_info {
            if t.state == TcpState::Established && !t.remote_addr.is_loopback() {
                for pid in &s.associated_pids {
                    *m.entry(*pid).or_insert(0) += 1;
                }
            }
        }
    }
    m
}

/// Scan every running process. Takes about a second (two CPU samples), plus signature checks
/// the first time a program is seen.
pub fn scan() -> ProcScan {
    let me = std::process::id();
    let refresh = ProcessRefreshKind::nothing()
        .with_cpu()
        .with_memory()
        .with_cmd(UpdateKind::Always)
        .with_exe(UpdateKind::Always);
    let Ok(mut sys) = System::new() else {
        return empty();
    };
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
    std::thread::sleep(Duration::from_millis(400));
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as f32;

    let allow = store::load_allowlist();
    let windows = util::windows_dir();
    let conns = connections_by_pid();

    // Network verdicts the monitor already made (when the guard runs in this process).
    let mut net_flags: HashMap<u32, (Severity, Vec<String>)> = HashMap::new();
    for c in net::recent(Some(Severity::High), 500) {
        let Some(sev) = c.severity else { continue };
        let e = net_flags.entry(c.pid).or_insert((sev, vec![]));
        if sev > e.0 {
            e.0 = sev;
        }
        let target = c.domain.clone().unwrap_or_else(|| c.remote_ip.clone());
        let r = format!("connected to {target}:{} ({})", c.remote_port, c.reasons.join("; "));
        if e.1.len() < 3 && !e.1.contains(&r) {
            e.1.push(r);
        }
    }

    // Signatures only where they change the verdict: programs in user-writable folders.
    // (Hashing every large program under Program Files would take a minute.)
    let paths: Vec<String> = sys
        .processes()
        .values()
        .filter_map(|p| p.exe().map(|e| e.display().to_string()))
        .filter(|p| !p.is_empty() && net::user_writable(p) && std::path::Path::new(p).exists())
        .collect();
    let sigs = util::signatures(&paths);

    let mut out = Vec::new();
    for (pid, p) in sys.processes() {
        let pid_u = pid.as_u32();
        if pid_u == 0 || pid_u == me {
            continue;
        }
        let name = p.name().to_string_lossy().to_string();
        let lname = name.to_lowercase();
        let path = p.exe().map(|e| e.display().to_string()).unwrap_or_default();
        let cmd = p.cmd().iter().map(|s| s.to_string_lossy()).collect::<Vec<_>>().join(" ");
        let parent = p.parent().and_then(|pp| sys.process(pp));
        let parent_name = parent.map(|pp| pp.name().to_string_lossy().to_lowercase()).unwrap_or_default();
        let system = !path.is_empty() && util::under(&path, &windows);
        let user_folder = !path.is_empty() && net::user_writable(&path);
        let sig = sigs.get(&path);

        let mut risk: Option<Severity> = None;
        let mut reasons: Vec<String> = Vec::new();
        let mut sig_flags = ScoreSignals::default();

        // 1. Command line rules.
        if !cmd.is_empty() {
            let hits = rules::analyze(&cmd, &allow);
            for h in hits.iter().filter(|h| h.severity >= Severity::Medium) {
                bump(&mut risk, h.severity);
                if sig_flags.rule_max.is_none_or(|prev| h.severity > prev) {
                    sig_flags.rule_max = Some(h.severity);
                }
                reasons.push(h.why.to_string());
            }
        }

        // 1b. Browser remote-debugging or sideloaded extension cookie-theft flags.
        if !cmd.is_empty() {
            let lc_cmd = cmd.to_lowercase();
            if lc_cmd.contains("--remote-debugging-port") || lc_cmd.contains("--remote-debugging-pipe") {
                bump(&mut risk, Severity::High);
                if sig_flags.rule_max.is_none_or(|prev| Severity::High > prev) {
                    sig_flags.rule_max = Some(Severity::High);
                }
                reasons.push("browser started with --remote-debugging flag (can expose cookies and sessions)".into());
            }
            if lc_cmd.contains("--load-extension") {
                bump(&mut risk, Severity::High);
                if sig_flags.rule_max.is_none_or(|prev| Severity::High > prev) {
                    sig_flags.rule_max = Some(Severity::High);
                }
                reasons.push("browser launched with --load-extension (sideloaded unpacked extension)".into());
            }
        }

        // 2. Windows name outside Windows, or a look-alike name.
        if SYSTEM_NAMES.contains(&lname.as_str()) && !path.is_empty() && !system {
            bump(&mut risk, Severity::Critical);
            sig_flags.masquerading = true;
            reasons.push(format!("uses the Windows name {lname} but runs from outside the Windows folder"));
        }
        if LOOKALIKES.contains(&lname.as_str()) {
            bump(&mut risk, Severity::High);
            sig_flags.lookalike = true;
            reasons.push(format!("{lname} is a look-alike of a Windows process name"));
        }

        let exists = !path.is_empty() && std::path::Path::new(&path).exists();

        // 3. Unsigned program from a user-writable folder.
        if user_folder && exists {
            match sig {
                Some(s) if s.valid => {}
                _ => {
                    bump(&mut risk, Severity::High);
                    sig_flags.unsigned_user_folder = true;
                    reasons.push("unsigned program running from a user-writable folder (Temp, Downloads, AppData…)".into());
                }
            }
        }

        // 4. Program file deleted after start. Self-updating apps do this too, so on its own it
        //    is only worth a look; from a user folder it is a dropper pattern.
        if !path.is_empty() && path.contains('\\') && !exists {
            bump(&mut risk, if user_folder && !path.to_lowercase().contains(".old") { Severity::High } else { Severity::Medium });
            sig_flags.deleted_binary = true;
            reasons.push("its program file no longer exists on disk (deleted after starting)".into());
        }

        // 5. Script host running a script from a user folder.
        if SCRIPT_HOSTS.contains(&lname.as_str()) && net::user_writable(&cmd) {
            let script_ext = [".js", ".jse", ".vbs", ".vbe", ".hta", ".ps1", ".ts", ".py", ".bat", ".cmd", ".wsf"];
            let lc = cmd.to_lowercase();
            if script_ext.iter().any(|e| lc.contains(e)) {
                // Classic Windows script hosts are rare in normal use; node/python/shells are not.
                let classic = matches!(lname.as_str(), "wscript.exe" | "cscript.exe" | "mshta.exe" | "deno.exe" | "bun.exe");
                bump(&mut risk, if classic { Severity::Medium } else { Severity::Low });
                sig_flags.user_script_host = true;
                reasons.push("script host is running a script from a user-writable folder".into());
            }
        }

        // 6. Office / PDF app spawned a shell.
        if SHELLS.contains(&lname.as_str()) && DOC_APPS.contains(&parent_name.as_str()) {
            bump(&mut risk, Severity::High);
            sig_flags.office_spawned_shell = true;
            reasons.push(format!("shell started by {parent_name} (macro or document exploit pattern)"));
        }

        // 7. Network monitor verdicts.
        if let Some((sev, rs)) = net_flags.get(&pid_u) {
            bump(&mut risk, *sev);
            if *sev >= Severity::High {
                sig_flags.net_high_or_crit = true;
            }
            reasons.extend(rs.iter().cloned());
        }

        // Lazy reputation hashing only for processes reaching a verdict step (2 MB/s capped).
        let rep = if risk.is_some() || user_folder {
            let signer_str = sig.map(|s| signer_name(&s.subject)).unwrap_or_default();
            reputation::record_if_budgeted(&path, Some(&signer_str))
        } else {
            reputation::lookup_path(&path)
        };
        if let Some(ref info) = rep {
            if info.is_fresh_24h && sig_flags.unsigned_user_folder {
                sig_flags.fresh_unsigned_user = true;
                reasons.push(format!("newly seen binary in user folder ({})", info.first_seen_label));
            }
        }

        out.push(ProcEntry {
            pid: pid_u,
            ppid: p.parent().map(|x: Pid| x.as_u32()),
            name,
            parent_name,
            path,
            cmdline: cmd,
            memory: p.memory(),
            cpu: (p.cpu_usage() / cores).clamp(0.0, 100.0),
            started: p.start_time(),
            signed: sig.map(|s| s.valid),
            signer: sig.map(|s| signer_name(&s.subject)).unwrap_or_default(),
            system,
            user_folder,
            connections: conns.get(&pid_u).copied().unwrap_or(0),
            risk,
            reasons,
            score: compute_score(sig_flags),
            first_seen: rep.as_ref().map(|r| r.first_seen.clone()),
            first_seen_label: rep.map(|r| r.first_seen_label),
        });
    }
    out.sort_by(|a, b| b.risk.cmp(&a.risk).then(b.cpu.total_cmp(&a.cpu)).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));

    ProcScan {
        total: out.len(),
        suspicious: out.iter().filter(|p| p.risk >= Some(Severity::High)).count(),
        critical: out.iter().filter(|p| p.risk == Some(Severity::Critical)).count(),
        unsigned_user: out.iter().filter(|p| p.user_folder && p.signed != Some(true)).count(),
        scanned_at: chrono::Local::now().to_rfc3339(),
        processes: out,
    }
}

fn empty() -> ProcScan {
    ProcScan { processes: vec![], total: 0, suspicious: 0, critical: 0, unsigned_user: 0, scanned_at: chrono::Local::now().to_rfc3339() }
}

/// `cn=google llc, o=google llc, …` -> `google llc`.
fn signer_name(subject: &str) -> String {
    subject
        .split(',')
        .map(str::trim)
        .find_map(|part| part.strip_prefix("cn="))
        .unwrap_or("")
        .trim_matches('"')
        .to_string()
}

/// Kill a process and its children (logged).
pub fn kill(pid: u32) -> anyhow::Result<()> {
    anyhow::ensure!(pid > 4 && pid != std::process::id(), "this process can't be stopped");
    let info = crate::procwatch::process_info(pid);
    anyhow::ensure!(crate::procwatch::kill_pid_tree(pid), "process not found or access denied (try as administrator)");
    let (name, path) = info.unwrap_or_default();
    store::log_event_meta(
        "process",
        Severity::Low,
        &format!("user stopped {name} (pid {pid}) and its children"),
        &path,
        store::EventMeta {
            kind: Some("response".into()),
            pid: Some(pid),
            process: Some(name.clone()),
            path: (!path.is_empty()).then(|| path.clone()),
            action: Some("killed".into()),
            ..Default::default()
        },
    );
    Ok(())
}

/// Stop the process, then move its program file to quarantine (backed up, defanged).
pub fn quarantine(pid: u32, path: &str) -> anyhow::Result<String> {
    anyhow::ensure!(!path.is_empty(), "this process has no program file");
    let windows = util::windows_dir();
    anyhow::ensure!(!util::under(path, &windows), "Windows system files are never quarantined");
    if crate::procwatch::process_info(pid).is_some() {
        let _ = crate::procwatch::kill_pid_tree(pid);
        std::thread::sleep(Duration::from_millis(600));
    }
    crate::clean::quarantine_now(std::path::Path::new(path))
}

/// CLI: `clickguard ps`.
pub fn command(all: bool, json: bool) -> anyhow::Result<i32> {
    let r = scan();
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        let list: Vec<&ProcEntry> = r.processes.iter().filter(|p| all || p.risk >= Some(Severity::Medium)).collect();
        if list.is_empty() {
            println!("{} processes running, none suspicious.", r.total);
        }
        for p in &list {
            let sev = p.risk.map(|s| s.to_string()).unwrap_or_else(|| "ok".into());
            println!("[{sev:<8}] {:<28} pid {:<6} cpu {:>5.1}%  {}", p.name, p.pid, p.cpu, p.path);
            for reason in &p.reasons {
                println!("            - {reason}");
            }
        }
        println!("\n{} processes, {} suspicious ({} critical).", r.total, r.suspicious, r.critical);
    }
    Ok(match r.processes.first().and_then(|p| p.risk) {
        Some(Severity::Critical) => 2,
        Some(Severity::High) => 1,
        _ => 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signer_cn() {
        assert_eq!(signer_name("cn=google llc, o=google llc, l=mountain view, c=us"), "google llc");
        assert_eq!(signer_name(""), "");
    }

    #[test]
    fn process_score_table() {
        assert_eq!(compute_score(ScoreSignals::default()), 100);
        let masq_net = compute_score(ScoreSignals {
            masquerading: true,
            net_high_or_crit: true,
            ..Default::default()
        });
        assert!(masq_net <= 30, "masquerading + network High must score <= 30, got {masq_net}");

        let all_bad = compute_score(ScoreSignals {
            rule_max: Some(Severity::Critical),
            masquerading: true,
            unsigned_user_folder: true,
            deleted_binary: true,
            net_high_or_crit: true,
            ..Default::default()
        });
        assert_eq!(all_bad, 0);
    }
}
