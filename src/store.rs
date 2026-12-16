//! Local state: event log, allowlist, clipboard quarantine, notifications.
//! Everything lives in %LOCALAPPDATA%\clickguard.

use crate::rules::{Allowlist, Severity};
use chrono::Local;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

pub fn data_dir() -> PathBuf {
    // Unit tests never touch the real %LOCALAPPDATA%\clickguard (vaults, event log, config).
    #[cfg(test)]
    {
        let dir = std::env::temp_dir().join(format!("clickguard-test-data-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        return dir;
    }
    #[allow(unreachable_code)]
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("clickguard");
    let _ = fs::create_dir_all(&dir);
    dir
}

/// Structured facts about an event, so `incidents.rs` can correlate alerts without parsing text.
/// Every field is optional; values can come from malware (names, paths, domains).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct EventMeta {
    /// clickfix-paste, clipper, exec, network, cred-read, tamper, persistence, evasion, response
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Lowercase program name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// What was touched: credential store, setting, file, persistence location.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    /// Key names affected by a secret-read / vault event (never secret values).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
    /// What ClickGuard did: killed, blocked, restored, quarantined…
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

pub fn log_event(source: &str, severity: Severity, summary: &str, detail: &str) {
    log_event_meta(source, severity, summary, detail, EventMeta::default());
}

pub fn log_event_meta(source: &str, severity: Severity, summary: &str, detail: &str, meta: EventMeta) {
    let now = Local::now();
    let line = serde_json::json!({
        "time": now.to_rfc3339(),
        "source": source,
        "severity": severity,
        "summary": summary,
        "detail": detail,
        "meta": meta,
    });
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(data_dir().join("events.jsonl"))
    {
        let _ = writeln!(f, "{line}");
    }
    eprintln!("[{}] {severity:<8} {source}: {summary}", now.format("%H:%M:%S"));
}

/// Desktop toast. Runs on its own thread so it never blocks detection.
pub fn notify(title: &str, body: &str) {
    let title = title.to_owned();
    let body: String = body.chars().take(240).collect();
    std::thread::spawn(move || {
        let _ = notify_rust::Notification::new()
            .summary(&title)
            .body(&body)
            .timeout(notify_rust::Timeout::Milliseconds(15_000))
            .show();
    });
}

fn allowlist_path() -> PathBuf {
    data_dir().join("allowlist.txt")
}

pub fn load_allowlist() -> Allowlist {
    let domains = fs::read_to_string(allowlist_path())
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_lowercase())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    Allowlist { domains }
}

pub fn add_allow(domain: &str) -> anyhow::Result<()> {
    let d = domain
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_lowercase();
    anyhow::ensure!(!d.is_empty() && !d.contains('/'), "give a bare domain, e.g. get.scoop.sh");
    let mut f = OpenOptions::new().create(true).append(true).open(allowlist_path())?;
    writeln!(f, "{d}")?;
    println!("Trusted: {d}  (file: {})", allowlist_path().display());
    Ok(())
}

/// Stable FNV-1a hash, used to remember released clipboard texts across runs.
pub fn text_hash(s: &str) -> u64 {
    s.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3))
}

pub fn quarantine(text: &str) {
    let dir = data_dir().join("quarantine");
    let _ = fs::create_dir_all(&dir);
    let _ = fs::write(dir.join(format!("{}.txt", Local::now().format("%Y%m%d-%H%M%S"))), text);
    let _ = fs::write(data_dir().join("last_blocked.txt"), text);
}

pub fn is_released(hash: u64) -> bool {
    fs::read_to_string(data_dir().join("released.txt"))
        .unwrap_or_default()
        .lines()
        .any(|l| l.trim() == hash.to_string())
}

/// Last `limit` events, newest first.
pub fn recent_events(limit: usize) -> Vec<serde_json::Value> {
    let text = fs::read_to_string(data_dir().join("events.jsonl")).unwrap_or_default();
    text.lines()
        .rev()
        .filter_map(|l| serde_json::from_str(l).ok())
        .take(limit)
        .collect()
}

pub fn remove_allow(domain: &str) -> anyhow::Result<()> {
    let d = domain.trim().to_lowercase();
    let kept: Vec<String> = load_allowlist().domains.into_iter().filter(|x| *x != d).collect();
    fs::write(allowlist_path(), kept.join("\n") + if kept.is_empty() { "" } else { "\n" })?;
    Ok(())
}

pub fn last_blocked() -> Option<String> {
    fs::read_to_string(data_dir().join("last_blocked.txt")).ok()
}

/// Put the last blocked text back on the clipboard (no prompt) and let it through from now on.
pub fn release_now() -> anyhow::Result<String> {
    let text = last_blocked().ok_or_else(|| anyhow::anyhow!("nothing has been blocked yet"))?;
    let mut f = OpenOptions::new().create(true).append(true).open(data_dir().join("released.txt"))?;
    writeln!(f, "{}", text_hash(&text))?;
    arboard::Clipboard::new()?.set_text(text.clone())?;
    Ok(text)
}

/// CLI: show the last blocked text, confirm, then release it.
pub fn release() -> anyhow::Result<()> {
    let text = last_blocked().ok_or_else(|| anyhow::anyhow!("nothing has been blocked yet"))?;
    println!("Last blocked clipboard text:\n\n{text}\n");
    println!("WARNING: only paste this if YOU wrote it or got it from documentation you trust.");
    println!("Websites that ask you to paste commands to 'verify you are human' are ALWAYS malware.\n");
    print!("Type YES to put it back on the clipboard: ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if answer.trim() != "YES" {
        println!("Not released.");
        return Ok(());
    }
    release_now()?;
    println!("Released to clipboard.");
    Ok(())
}
