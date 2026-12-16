//! Process guard: if a malicious command slips past the clipboard (typed by hand,
//! clipboard guard off, etc.) we catch the process itself and kill its whole tree.

use crate::rules::{self, Hit, Severity};
use crate::store;
use std::collections::HashSet;
use std::{thread, time::Duration};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

const WATCHED: &[&str] = &[
    "powershell.exe", "pwsh.exe", "cmd.exe", "conhost.exe", "mshta.exe", "wscript.exe",
    "cscript.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
    "msiexec.exe", "curl.exe", "winget.exe", "deno.exe", "bun.exe", "node.exe",
    "python.exe", "pythonw.exe",
];
/// Programs a Win+R paste would launch directly (parent = explorer.exe).
const RUN_DIALOG_TARGETS: &[&str] = &[
    "powershell.exe", "pwsh.exe", "cmd.exe", "conhost.exe", "mshta.exe", "msiexec.exe",
    "wscript.exe", "cscript.exe", "curl.exe",
];

pub fn run() {
    use std::sync::atomic::Ordering::Relaxed;
    let me = Pid::from_u32(std::process::id());
    let refresh = ProcessRefreshKind::nothing()
        .with_cmd(UpdateKind::OnlyIfNotSet)
        .with_exe(UpdateKind::OnlyIfNotSet);
    let mut sys = match System::new() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("process guard could not start: {e}");
            return;
        }
    };
    let mut seen: HashSet<Pid> = HashSet::new();
    let mut first_pass = true;

    loop {
        if !crate::guard::PROCESS.load(Relaxed) {
            // Paused: forget state so re-enabling treats running processes as pre-existing.
            seen.clear();
            first_pass = true;
            thread::sleep(Duration::from_millis(500));
            continue;
        }
        let kill = crate::guard::KILL.load(Relaxed);
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
        let mut to_kill = Vec::new();

        for (pid, p) in sys.processes() {
            if !seen.insert(*pid) || *pid == me {
                continue;
            }
            let name = p.name().to_string_lossy().to_lowercase();
            let exe = p.exe().map(|e| e.display().to_string()).unwrap_or_default();
            // Known shells by name, plus anything running from a user-writable folder: a copy of
            // powershell.exe renamed to %TEMP%\x.exe must not slip past a name list.
            if !WATCHED.contains(&name.as_str()) && !crate::net::user_writable(&exe) {
                continue;
            }
            let cmd = cmdline(p);
            if cmd.is_empty() {
                continue;
            }

            let allow = store::load_allowlist();
            let mut hits = rules::analyze(&cmd, &allow);
            let parent = p
                .parent()
                .and_then(|pp| sys.process(pp))
                .map(|pp| pp.name().to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if parent == "explorer.exe"
                && RUN_DIALOG_TARGETS.contains(&name.as_str())
                && rules::has_url(&cmd)
                && !rules::all_hosts_allowed(&cmd, &allow)
            {
                hits.push(Hit {
                    rule: "shell-from-run-dialog",
                    severity: Severity::Critical,
                    why: "shell launched from Win+R / Explorer with an internet address (ClickFix pattern)",
                });
            }

            // A child (winget, deno, hidden powershell) of a malicious parent is malicious too.
            // conhost.exe is the console window Windows attaches to every console program, not
            // something the parent chose to run: flagging it is noise.
            if rules::max_severity(&hits) < Some(Severity::Critical) && name != "conhost.exe" {
                if let Some(pp) = p.parent().and_then(|pp| sys.process(pp)) {
                    let pcmd = cmdline(pp);
                    if rules::max_severity(&rules::analyze(&pcmd, &allow)) == Some(Severity::Critical) {
                        hits.push(Hit {
                            rule: "child-of-malicious-process",
                            severity: Severity::Critical,
                            why: "started by a process running a malicious command",
                        });
                    }
                }
            }

            let Some(max) = rules::max_severity(&hits) else { continue };
            if max < Severity::High {
                continue;
            }
            // Processes already running when the guard starts are reported, never killed.
            let killing = kill && !first_pass && max == Severity::Critical;
            let ids: Vec<&str> = hits.iter().map(|h| h.rule).collect();
            let action = if killing { "KILLED" } else { "DETECTED" };
            store::log_event_meta(
                "process",
                max,
                &format!("{action} {name} pid {pid} (parent {parent}) [{}]", ids.join(", ")),
                &cmd,
                store::EventMeta {
                    kind: Some("exec".into()),
                    pid: Some(pid.as_u32()),
                    process: Some(name.clone()),
                    path: (!exe.is_empty()).then(|| exe.clone()),
                    parent: (!parent.is_empty()).then(|| parent.clone()),
                    rules: ids.iter().map(|r| r.to_string()).collect(),
                    action: Some(if killing { "killed".into() } else { "detected".into() }),
                    ..Default::default()
                },
            );
            store::notify(
                &format!("ClickGuard {} {name}", action.to_lowercase()),
                &format!("{} — {}", hits[0].why, if killing { "process tree terminated." } else { "review it now." }),
            );
            if killing {
                to_kill.push(*pid);
            }
        }

        for pid in to_kill {
            kill_tree(&sys, pid);
        }
        let live: HashSet<Pid> = sys.processes().keys().copied().collect();
        seen.retain(|p| live.contains(p));
        first_pass = false;
        thread::sleep(Duration::from_millis(300));
    }
}

fn cmdline(p: &sysinfo::Process) -> String {
    p.cmd().iter().map(|s| s.to_string_lossy()).collect::<Vec<_>>().join(" ")
}

fn snapshot() -> Option<System> {
    let mut sys = System::new().ok()?;
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always).with_exe(UpdateKind::Always),
    );
    Some(sys)
}

/// Processes running right now whose command line is High/Critical. Used by scan/clean.
pub fn find_running(allow: &rules::Allowlist) -> Vec<(u32, String, String, Vec<Hit>)> {
    let me = Pid::from_u32(std::process::id());
    let Some(sys) = snapshot() else { return vec![] };
    let mut out = Vec::new();
    for (pid, p) in sys.processes() {
        let name = p.name().to_string_lossy().to_lowercase();
        let exe = p.exe().map(|e| e.display().to_string()).unwrap_or_default();
        if *pid == me || (!WATCHED.contains(&name.as_str()) && !crate::net::user_writable(&exe)) {
            continue;
        }
        let cmd = cmdline(p);
        let hits = rules::analyze(&cmd, allow);
        if rules::max_severity(&hits) >= Some(Severity::High) {
            out.push((pid.as_u32(), name, cmd, hits));
        }
    }
    out
}

/// (lowercase exe name, full path) of a running process.
pub fn process_info(pid: u32) -> Option<(String, String)> {
    if pid == 0 {
        return None;
    }
    let mut sys = System::new().ok()?;
    let p = Pid::from_u32(pid);
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[p]), true, ProcessRefreshKind::nothing().with_exe(UpdateKind::Always));
    sys.process(p).map(|pr| {
        (
            pr.name().to_string_lossy().to_lowercase(),
            pr.exe().map(|e| e.display().to_string()).unwrap_or_default(),
        )
    })
}

pub fn cmdline_for_pid(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let mut sys = System::new().ok()?;
    let p = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[p]),
        true,
        ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always),
    );
    sys.process(p).map(cmdline).filter(|s| !s.is_empty())
}

/// Return `(pid, name, exe_path)` for `pid` and up to 4 ancestors (for broker inspection).
pub fn parent_chain_for_pid(pid: u32) -> Vec<(u32, String, String)> {
    let Some(sys) = snapshot() else { return vec![] };
    let mut chain = Vec::new();
    let mut cur = Some(Pid::from_u32(pid));
    let mut seen = HashSet::new();
    while let Some(p) = cur {
        if chain.len() >= 5 || !seen.insert(p) {
            break;
        }
        let Some(pr) = sys.process(p) else { break };
        chain.push((
            p.as_u32(),
            pr.name().to_string_lossy().to_string(),
            pr.exe().map(|e| e.display().to_string()).unwrap_or_default(),
        ));
        cur = pr.parent();
    }
    chain
}

pub fn kill_pid_tree(pid: u32) -> bool {
    let Some(sys) = snapshot() else { return false };
    let pid = Pid::from_u32(pid);
    if sys.process(pid).is_none() {
        return false;
    }
    kill_tree(&sys, pid);
    true
}

/// Kill a process and every descendant (hidden child PowerShell, deno, etc.), children first.
/// Windows reuses PIDs: a "child" that started before its parent is an unrelated process that
/// inherited a dead parent's PID, so it is skipped.
fn kill_tree(sys: &System, root: Pid) {
    let mut order = vec![root];
    let mut i = 0;
    while i < order.len() {
        let cur = order[i];
        let cur_start = sys.process(cur).map(|p| p.start_time()).unwrap_or(0);
        for (cpid, c) in sys.processes() {
            if c.parent() == Some(cur) && c.start_time() >= cur_start && !order.contains(cpid) {
                order.push(*cpid);
            }
        }
        i += 1;
    }
    for pid in order.iter().rev() {
        if let Some(p) = sys.process(*pid) {
            p.kill();
        }
    }
}
