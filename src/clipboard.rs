//! Clipboard guard: ClickFix pages silently copy a command to your clipboard and then
//! tell you to press Win+R, Ctrl+V, Enter. We catch it at copy time and swap it out.

use crate::rules::{self, Severity};
use crate::store;
use std::{thread, time::Duration};

/// Single line starting with '#': a comment in PowerShell/bash, a harmless
/// "cannot find" error in Win+R and cmd. Nothing in it executes.
pub const WARNING: &str = "# CLICKGUARD BLOCKED THIS PASTE: a web page put a malware command on your clipboard (ClickFix / fake CAPTCHA scam). Real websites never ask you to paste commands into Win+R, PowerShell or Terminal. If you are sure it is safe, run: clickguard release";

pub fn run() {
    let mut last = 0u64;
    let mut clip: Option<arboard::Clipboard> = None;
    loop {
        thread::sleep(Duration::from_millis(200));
        if !crate::guard::CLIPBOARD.load(std::sync::atomic::Ordering::Relaxed) {
            clip = None;
            continue;
        }
        if clip.is_none() {
            clip = arboard::Clipboard::new().ok();
        }
        let Some(cb) = clip.as_mut() else { continue };
        let text = match cb.get_text() {
            Ok(t) => t,
            Err(arboard::Error::ContentNotAvailable) => continue,
            Err(_) => {
                clip = None; // clipboard busy/locked by another app: reopen next tick
                continue;
            }
        };
        let h = store::text_hash(&text);
        if h == last {
            continue;
        }
        last = h;
        if text.len() > 32_768 || text == WARNING {
            continue;
        }

        let hits = rules::analyze(&text, &store::load_allowlist());
        let Some(max) = rules::max_severity(&hits) else { continue };
        if max < Severity::High {
            store::log_event("clipboard", max, "suspicious text copied (not blocked)", &text);
            continue;
        }
        if store::is_released(h) {
            continue;
        }

        store::quarantine(&text);
        if cb.set_text(WARNING.to_string()).is_ok() {
            last = store::text_hash(WARNING);
        }
        let ids: Vec<&str> = hits.iter().map(|h| h.rule).collect();
        store::log_event("clipboard", max, &format!("BLOCKED clipboard command [{}]", ids.join(", ")), &text);
        store::notify(
            "ClickGuard blocked a malicious paste",
            &format!(
                "A web page copied a dangerous command to your clipboard ({}). Do NOT press Win+R / paste into PowerShell. Clipboard was cleaned.",
                hits[0].why
            ),
        );
    }
}
