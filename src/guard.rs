//! Real-time guard runtime. Threads start once per process; each layer is switched
//! on/off at runtime through atomic flags (used by the app's toggles).

use crate::rules::Severity;
use crate::{clipboard, net, procwatch, scan, store, tamper, tripwire};
use serde::{Deserialize, Serialize};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::OnceLock;
use std::time::Duration;

pub static CLIPBOARD: AtomicBool = AtomicBool::new(false);
pub static PROCESS: AtomicBool = AtomicBool::new(false);
pub static KILL: AtomicBool = AtomicBool::new(true);
pub static NETWORK: AtomicBool = AtomicBool::new(false);
pub static AUTOBLOCK: AtomicBool = AtomicBool::new(false);
pub static TRIPWIRE: AtomicBool = AtomicBool::new(false);
pub static PERSISTENCE: AtomicBool = AtomicBool::new(false);
pub static CANARY: AtomicBool = AtomicBool::new(false);

/// Holding this local port = being the one guard on this PC (CLI or app).
static LOCK: OnceLock<TcpListener> = OnceLock::new();
/// Set when the guard threads run in this process (with or without the port).
static STARTED: OnceLock<()> = OnceLock::new();
const LOCK_PORT: u16 = 47913;
const LOCK_ADDR: &str = "127.0.0.1:47913";

/// Who holds the guard port right now: (pid, lowercase exe name).
fn lock_holder() -> Option<(u32, String)> {
    use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
    let socks = get_sockets_info(AddressFamilyFlags::IPV4, ProtocolFlags::TCP).ok()?;
    let pid = socks.into_iter().find_map(|s| match &s.protocol_socket_info {
        ProtocolSocketInfo::Tcp(t) if t.local_port == LOCK_PORT && t.state == TcpState::Listen => {
            s.associated_pids.first().copied()
        }
        _ => None,
    })?;
    let name = crate::procwatch::process_info(pid).map(|i| i.0).unwrap_or_default();
    Some((pid, name))
}

fn default_true() -> bool {
    true
}

/// Which protection layers are on.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub clipboard: bool,
    pub process: bool,
    pub kill: bool,
    pub network: bool,
    pub autoblock: bool,
    pub tripwire: bool,
    #[serde(default = "default_true")]
    pub canary: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config { clipboard: true, process: true, kill: true, network: true, autoblock: false, tripwire: true, canary: true }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GuardState {
    pub running: bool,
    #[serde(flatten)]
    pub config: Config,
}

pub fn start(cfg: Config) -> anyhow::Result<()> {
    if STARTED.get().is_none() {
        // Retry briefly: an app relaunching itself as admin needs the old instance to exit first.
        let mut listener = None;
        for _ in 0..20 {
            if let Ok(l) = TcpListener::bind(LOCK_ADDR) {
                listener = Some(l);
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        match listener {
            Some(l) => {
                let _ = LOCK.set(l);
            }
            None => {
                // Only a real ClickGuard holding the port means "already running". Anything else
                // squatting on it must not be able to switch protection off: run without the lock.
                let holder = lock_holder();
                let is_clickguard = holder
                    .as_ref()
                    .map(|(_, n)| n == "clickguard.exe" || n == "clickguard-app.exe")
                    .unwrap_or(false);
                if is_clickguard || holder.is_none() {
                    anyhow::bail!("another ClickGuard guard is already running (the app or `clickguard watch`)");
                }
                let (pid, name) = holder.unwrap_or_default();
                store::log_event_meta(
                    "guard",
                    Severity::High,
                    &format!("guard port {LOCK_PORT} is held by {name} (pid {pid}); starting the guard anyway"),
                    "A program that is not ClickGuard took ClickGuard's single-instance port. Malware does this to keep protection off.",
                    store::EventMeta {
                        kind: Some("evasion".into()),
                        pid: Some(pid),
                        process: Some(name.clone()),
                        target: Some(format!("ClickGuard port {LOCK_PORT}")),
                        ..Default::default()
                    },
                );
                store::notify(
                    "ClickGuard: something tried to block protection",
                    &format!("{name} (pid {pid}) took ClickGuard's port. The guard started anyway; check that program."),
                );
            }
        }
        if STARTED.set(()).is_ok() {
            std::thread::spawn(clipboard::run);
            std::thread::spawn(procwatch::run);
            std::thread::spawn(net::run);
            std::thread::spawn(tripwire::run);
            std::thread::spawn(tamper_watch);
            std::thread::spawn(persistence_watch);
            std::thread::spawn(crate::canary::run);
            crate::secrets::broker::start();
            std::thread::spawn(|| {
                store::cleanup_rotated_logs();
                let _ = crate::secrets::run::cleanup_stale_mounts();
            });
        }
    }
    set(cfg);
    Ok(())
}

pub fn set(c: Config) {
    CLIPBOARD.store(c.clipboard, Relaxed);
    PROCESS.store(c.process, Relaxed);
    KILL.store(c.kill, Relaxed);
    NETWORK.store(c.network, Relaxed);
    AUTOBLOCK.store(c.autoblock, Relaxed);
    TRIPWIRE.store(c.tripwire, Relaxed);
    CANARY.store(c.canary, Relaxed);
    PERSISTENCE.store(c.clipboard || c.process || c.network, Relaxed);
}

/// Disarm every guard layer in this process without touching external processes.
pub fn stop_local() -> bool {
    let held = STARTED.get().is_some();
    if held {
        set(Config {
            clipboard: false,
            process: false,
            kill: false,
            network: false,
            autoblock: false,
            tripwire: false,
            canary: false,
        });
    }
    held
}

pub fn state() -> GuardState {
    GuardState {
        running: STARTED.get().is_some(),
        config: Config {
            clipboard: CLIPBOARD.load(Relaxed),
            process: PROCESS.load(Relaxed),
            kill: KILL.load(Relaxed),
            network: NETWORK.load(Relaxed),
            autoblock: AUTOBLOCK.load(Relaxed),
            tripwire: TRIPWIRE.load(Relaxed),
            canary: CANARY.load(Relaxed),
        },
    }
}

fn alert_new(known: &mut std::collections::HashSet<String>, f: &scan::Finding, source: &str, title: &str) {
    if known.insert(format!("{}|{}", f.area, f.location)) {
        let path = match &f.fix {
            Some(scan::Fix::Quarantine { path }) => Some(path.display().to_string()),
            Some(scan::Fix::BlockProgram { path }) => Some(path.clone()),
            _ => None,
        };
        store::log_event_meta(
            source,
            f.severity,
            &format!("{} {}", f.area, f.location),
            &f.evidence,
            store::EventMeta {
                kind: Some(if source == "tamper" { "tamper".into() } else { "persistence".into() }),
                target: Some(f.location.clone()),
                path,
                rules: vec![f.reason.clone()],
                ..Default::default()
            },
        );
        store::notify(title, &format!("{}: {}. Open ClickGuard > Scan & Clean.", f.location, f.reason));
    }
}

/// Every 2 minutes: proxy / hosts / root certs / Defender exclusions / services.
fn tamper_watch() {
    let mut known = std::collections::HashSet::new();
    std::thread::sleep(Duration::from_secs(20));
    loop {
        if PERSISTENCE.load(Relaxed) {
            let mut f = Vec::new();
            tamper::check(&mut f);
            for x in f.iter().filter(|x| x.severity >= Severity::High) {
                alert_new(&mut known, x, "tamper", "ClickGuard: system setting tampered");
            }
        }
        std::thread::sleep(Duration::from_secs(120));
    }
}

/// Every 15 minutes, re-scan for new persistence (autoruns, tasks, dropped payloads,
/// Defender alerts) and alert once per new finding. Cleaning stays a user decision.
fn persistence_watch() {
    let mut known = std::collections::HashSet::new();
    std::thread::sleep(Duration::from_secs(60));
    loop {
        if PERSISTENCE.load(Relaxed) {
            for f in scan::collect() {
                if f.severity < Severity::High || f.fix.is_none() || f.area == "process" || f.area == "tamper" {
                    continue;
                }
                alert_new(&mut known, &f, "persistence", "ClickGuard found malware traces");
            }
        }
        std::thread::sleep(Duration::from_secs(15 * 60));
    }
}
