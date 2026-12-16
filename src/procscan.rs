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

        // 1. Command line rules.
        if !cmd.is_empty() {
            let hits = rules::analyze(&cmd, &allow);
            for h in hits.iter().filter(|h| h.severity >= Severity::Medium) {
                bump(&mut risk, h.severity);
                reasons.push(h.why.to_string());
            }
        }

        // 2. Windows name outside Windows, or a look-alike name.
        if SYSTEM_NAMES.contains(&lname.as_str()) && !path.is_empty() && !system {
            bump(&mut risk, Severity::Critical);
            reasons.push(format!("uses the Windows name {lname} but runs from outside the Windows folder"));
        }
        if LOOKALIKES.contains(&lname.as_str()) {
            bump(&mut risk, Severity::High);
            reasons.push(format!("{lname} is a look-alike of a Windows process name"));
        }

        let exists = !path.is_empty() && std::path::Path::new(&path).exists();

        // 3. Unsigned program from a user-writable folder.
        if user_folder && exists {
            match sig {
                Some(s) if s.valid => {}
                _ => {
                    bump(&mut risk, Severity::High);
                    reasons.push("unsigned program running from a user-writable folder (Temp, Downloads, AppData…)".into());
                }
            }
        }

        // 4. Program file deleted after start. Self-updating apps do this too, so on its own it
        //    is only worth a look; from a user folder it is a dropper pattern.
        if !path.is_empty() && path.contains('\\') && !exists {
            bump(&mut risk, if user_folder && !path.to_lowercase().contains(".old") { Severity::High } else { Severity::Medium });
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
                reasons.push("script host is running a script from a user-writable folder".into());
            }
        }

        // 6. Office / PDF app spawned a shell.
        if SHELLS.contains(&lname.as_str()) && DOC_APPS.contains(&parent_name.as_str()) {
            bump(&mut risk, Severity::High);
            reasons.push(format!("shell started by {parent_name} (macro or document exploit pattern)"));
        }

        // 7. Network monitor verdicts.
        if let Some((sev, rs)) = net_flags.get(&pid_u) {
            bump(&mut risk, *sev);
            reasons.extend(rs.iter().cloned());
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
    use super::signer_name;

    #[test]
    fn signer_cn() {
        assert_eq!(signer_name("cn=google llc, o=google llc, l=mountain view, c=us"), "google llc");
        assert_eq!(signer_name(""), "");
    }
}
