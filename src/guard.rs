//! Real-time guard runtime. Threads start once per process; each layer is switched
//! on/off at runtime through atomic flags (used by the app's toggles).

use crate::rules::Severity;
use crate::{clipboard, procwatch, scan, store};
use serde::Serialize;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::OnceLock;
use std::time::Duration;

pub static CLIPBOARD: AtomicBool = AtomicBool::new(false);
pub static PROCESS: AtomicBool = AtomicBool::new(false);
pub static KILL: AtomicBool = AtomicBool::new(true);
pub static PERSISTENCE: AtomicBool = AtomicBool::new(false);

/// Holding this local port = being the one guard on this PC (CLI or app).
static LOCK: OnceLock<TcpListener> = OnceLock::new();
const LOCK_ADDR: &str = "127.0.0.1:47913";

#[derive(Debug, Clone, Serialize)]
pub struct GuardState {
    pub running: bool,
    pub clipboard: bool,
    pub process: bool,
    pub kill: bool,
}

pub fn start(clipboard_on: bool, process_on: bool, kill: bool) -> anyhow::Result<()> {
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
            std::thread::spawn(persistence_watch);
        }
    }
    set(clipboard_on, process_on, kill);
    Ok(())
}

pub fn set(clipboard_on: bool, process_on: bool, kill: bool) {
    CLIPBOARD.store(clipboard_on, Relaxed);
    PROCESS.store(process_on, Relaxed);
    KILL.store(kill, Relaxed);
    PERSISTENCE.store(clipboard_on || process_on, Relaxed);
}

pub fn state() -> GuardState {
    GuardState {
        running: LOCK.get().is_some(),
        clipboard: CLIPBOARD.load(Relaxed),
        process: PROCESS.load(Relaxed),
        kill: KILL.load(Relaxed),
    }
}

/// Every 15 minutes, re-scan for new persistence (autoruns, tasks, dropped payloads,
/// Defender alerts) and alert once per new finding. Cleaning stays a user decision.
fn persistence_watch() {
    let mut known = std::collections::HashSet::new();
    loop {
        if PERSISTENCE.load(Relaxed) {
            for f in scan::collect() {
                if f.severity < Severity::High || f.fix.is_none() || f.area == "process" {
                    continue;
                }
                if known.insert(format!("{}|{}", f.area, f.location)) {
                    store::log_event("persistence", f.severity, &format!("{} {}", f.area, f.location), &f.evidence);
                    store::notify(
                        "ClickGuard found malware traces",
                        &format!("{}: {}. Open ClickGuard > Scan & Clean to remove.", f.location, f.reason),
                    );
                }
            }
        }
        std::thread::sleep(Duration::from_secs(15 * 60));
    }
}
