//! Process guard: if a malicious command slips past the clipboard (typed by hand,
//! clipboard guard off, etc.) we catch the process itself and kill its whole tree.

use crate::reputation;
use crate::rules::{self, Hit, Severity};
use crate::store;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{LazyLock, Mutex};
use std::{thread, time::Duration};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

pub static PROC_ETW_ACTIVE: AtomicBool = AtomicBool::new(false);
static SEEN_START: LazyLock<Mutex<HashSet<(u32, u64)>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

const KERNEL_PROCESS_PROVIDER: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
const WINEVENT_KEYWORD_PROCESS: u64 = 0x10;
const PROC_ETW_SESSION: &str = "ClickGuard-Proc";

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

    let etw = crate::harden::is_admin() && start_proc_etw(me.as_u32());
    PROC_ETW_ACTIVE.store(etw, Relaxed);
    store::log_event_meta(
        "process",
        Severity::Low,
        if etw {
            "Process guard mode: ETW ProcessStart active"
        } else {
            "Process guard mode: 300 ms poller fallback (not elevated)"
        },
        "",
        store::EventMeta { kind: Some("guard-mode".into()), ..Default::default() },
    );

    loop {
        if !crate::guard::PROCESS.load(Relaxed) {
            // Paused: forget state so re-enabling treats running processes as pre-existing.
            seen.clear();
            SEEN_START.lock().unwrap_or_else(|e| e.into_inner()).clear();
            first_pass = true;
            thread::sleep(Duration::from_millis(500));
            continue;
        }
        let kill = crate::guard::KILL.load(Relaxed);
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
        let mut to_kill = Vec::new();

        for (pid, p) in sys.processes() {
            let start_ts = p.start_time();
            if !seen.insert(*pid) || *pid == me || !mark_seen_pid_start(pid.as_u32(), start_ts) {
                continue;
            }
            if let Some(kill_pid) = inspect_process(&sys, *pid, p, kill && !first_pass) {
                to_kill.push(kill_pid);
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

fn mark_seen_pid_start(pid: u32, start_time: u64) -> bool {
    let mut set = SEEN_START.lock().unwrap_or_else(|e| e.into_inner());
    if set.len() > 20_000 {
        set.clear();
    }
    set.insert((pid, start_time))
}

fn start_proc_etw(self_pid: u32) -> bool {
    use ferrisetw::parser::Parser;
    use ferrisetw::provider::Provider;
    use ferrisetw::schema_locator::SchemaLocator;
    use ferrisetw::trace::UserTrace;
    use ferrisetw::EventRecord;

    let _ = crate::util::quiet("logman").args(["stop", PROC_ETW_SESSION, "-ets"]).output();
    let (tx, rx) = std::sync::mpsc::sync_channel::<u32>(512);

    std::thread::spawn(move || {
        // OnlyIfNotSet: command lines are read once per process, so refreshing the whole
        // table per batch stays cheap (same as the poller).
        let refresh = ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::OnlyIfNotSet)
            .with_exe(UpdateKind::OnlyIfNotSet);
        let Ok(mut sys) = System::new() else { return };
        while let Ok(first) = rx.recv() {
            // Batch every start that queued up meanwhile, then refresh the whole table once:
            // the checks need the parent (Win+R / malicious-parent rules) and kill_tree needs
            // the children, so refreshing only the new PID would miss both.
            let mut batch = vec![first];
            while let Ok(more) = rx.try_recv() {
                batch.push(more);
            }
            if !crate::guard::PROCESS.load(Relaxed) {
                continue;
            }
            sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
            let kill = crate::guard::KILL.load(Relaxed);
            let mut to_kill = Vec::new();
            for pid_u in batch {
                if pid_u == 0 || pid_u == self_pid {
                    continue;
                }
                let pid = Pid::from_u32(pid_u);
                let Some(p) = sys.process(pid) else { continue };
                if !mark_seen_pid_start(pid_u, p.start_time()) {
                    continue;
                }
                if let Some(k) = inspect_process(&sys, pid, p, kill) {
                    to_kill.push(k);
                }
            }
            for pid in to_kill {
                kill_tree(&sys, pid);
            }
        }
    });

    let callback = move |rec: &EventRecord, locator: &SchemaLocator| {
        if rec.event_id() != 1 || !crate::guard::PROCESS.load(Relaxed) {
            return;
        }
        let Ok(schema) = locator.event_schema(rec) else { return };
        let parser = Parser::create(rec, &schema);
        if let Ok(pid) = parser.try_parse::<u32>("ProcessID") {
            let _ = tx.try_send(pid);
        }
    };

    let provider = Provider::by_guid(KERNEL_PROCESS_PROVIDER)
        .any(WINEVENT_KEYWORD_PROCESS)
        .add_callback(callback)
        .build();
    match UserTrace::new().named(PROC_ETW_SESSION.to_string()).enable(provider).start_and_process() {
        Ok(trace) => {
            std::mem::forget(trace);
            true
        }
        Err(_) => false,
    }
}

fn inspect_process(sys: &System, pid: Pid, p: &sysinfo::Process, allow_kill: bool) -> Option<Pid> {
    let name = p.name().to_string_lossy().to_lowercase();
    let exe = p.exe().map(|e| e.display().to_string()).unwrap_or_default();
    if !WATCHED.contains(&name.as_str()) && !crate::net::user_writable(&exe) {
        return None;
    }
    let cmd = cmdline(p);
    if cmd.is_empty() {
        return None;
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

    let max = rules::max_severity(&hits)?;
    if max < Severity::High {
        return None;
    }
    if !exe.is_empty() {
        let _ = reputation::record_if_budgeted(&exe, None);
    }
    let killing = allow_kill && max == Severity::Critical;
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
    store::notify_with_action(
        &format!("ClickGuard {} {name}", action.to_lowercase()),
        &format!("{} — {}", hits[0].why, if killing { "process tree terminated." } else { "review it now." }),
        (!killing).then_some("open:incidents"),
    );
    killing.then_some(pid)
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
