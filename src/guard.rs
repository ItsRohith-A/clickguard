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

/// Holding this local port = being the one guard on this PC (CLI or app).
static LOCK: OnceLock<TcpListener> = OnceLock::new();
const LOCK_ADDR: &str = "127.0.0.1:47913";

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
}

impl Default for Config {
    fn default() -> Self {
        Config { clipboard: true, process: true, kill: true, network: true, autoblock: false, tripwire: true }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GuardState {
    pub running: bool,
    #[serde(flatten)]
    pub config: Config,
}

pub fn start(cfg: Config) -> anyhow::Result<()> {
    if LOCK.get().is_none() {
        // Retry briefly: an app relaunching itself as admin needs the old instance to exit first.
        let mut listener = None;
        for _ in 0..20 {
            if let Ok(l) = TcpListener::bind(LOCK_ADDR) {
                listener = Some(l);
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        let listener = listener.ok_or_else(|| {
            anyhow::anyhow!("another ClickGuard guard is already running (the app or `clickguard watch`)")
        })?;
        if LOCK.set(listener).is_ok() {
            std::thread::spawn(clipboard::run);
            std::thread::spawn(procwatch::run);
            std::thread::spawn(net::run);
            std::thread::spawn(tripwire::run);
            std::thread::spawn(tamper_watch);
            std::thread::spawn(persistence_watch);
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
    PERSISTENCE.store(c.clipboard || c.process || c.network, Relaxed);
}

pub fn state() -> GuardState {
    GuardState {
        running: LOCK.get().is_some(),
        config: Config {
            clipboard: CLIPBOARD.load(Relaxed),
            process: PROCESS.load(Relaxed),
            kill: KILL.load(Relaxed),
            network: NETWORK.load(Relaxed),
            autoblock: AUTOBLOCK.load(Relaxed),
            tripwire: TRIPWIRE.load(Relaxed),
        },
    }
}

fn alert_new(known: &mut std::collections::HashSet<String>, f: &scan::Finding, source: &str, title: &str) {
    if known.insert(format!("{}|{}", f.area, f.location)) {
        store::log_event(source, f.severity, &format!("{} {}", f.area, f.location), &f.evidence);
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
