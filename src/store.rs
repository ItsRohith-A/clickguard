//! Local state: event log, allowlist, clipboard quarantine, notifications.
//! Everything lives in %LOCALAPPDATA%\clickguard.

use crate::rules::{Allowlist, Severity};
use chrono::{DateTime, Duration as ChronoDuration, Local, NaiveDate, NaiveDateTime};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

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

static LOG_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

const ROTATE_MAX_BYTES: u64 = 20 * 1024 * 1024;
const ROTATE_MAX_DAYS: i64 = 30;
const DEFAULT_LOG_RETENTION_DAYS: u64 = 90;
const MIN_LOG_RETENTION_DAYS: u64 = 7;
const MAX_LOG_RETENTION_DAYS: u64 = 365;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub log_retention_days: u64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            log_retention_days: DEFAULT_LOG_RETENTION_DAYS,
            extra: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LogSettingsView {
    pub retention_days: u64,
    pub live_bytes: u64,
    pub rotated_bytes: u64,
    pub rotated_files: usize,
}

fn app_settings_path() -> PathBuf {
    data_dir().join("app-settings.json")
}

pub fn load_app_settings() -> AppSettings {
    let mut s = fs::read_to_string(app_settings_path())
        .ok()
        .and_then(|txt| serde_json::from_str::<AppSettings>(&txt).ok())
        .unwrap_or_default();
    s.log_retention_days = s.log_retention_days.clamp(MIN_LOG_RETENTION_DAYS, MAX_LOG_RETENTION_DAYS);
    s
}

pub fn save_app_settings(mut s: AppSettings) -> anyhow::Result<AppSettings> {
    s.log_retention_days = s.log_retention_days.clamp(MIN_LOG_RETENTION_DAYS, MAX_LOG_RETENTION_DAYS);
    let json = serde_json::to_string_pretty(&s)?;
    fs::write(app_settings_path(), json)?;
    Ok(s)
}

pub fn log_settings_get() -> LogSettingsView {
    let _g = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let settings = load_app_settings();
    let live_bytes = fs::metadata(data_dir().join("events.jsonl")).map(|m| m.len()).unwrap_or(0);
    let mut rotated_bytes = 0u64;
    let mut rotated_files = 0usize;
    for (_, path) in list_rotated_logs() {
        rotated_files += 1;
        rotated_bytes = rotated_bytes.saturating_add(fs::metadata(&path).map(|m| m.len()).unwrap_or(0));
    }
    LogSettingsView {
        retention_days: settings.log_retention_days,
        live_bytes,
        rotated_bytes,
        rotated_files,
    }
}

pub fn log_settings_set(retention_days: u64) -> anyhow::Result<LogSettingsView> {
    {
        let _g = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut s = load_app_settings();
        s.log_retention_days = retention_days.clamp(MIN_LOG_RETENTION_DAYS, MAX_LOG_RETENTION_DAYS);
        save_app_settings(s)?;
        cleanup_rotated_logs_locked(Local::now());
    }
    Ok(log_settings_get())
}

fn logs_dir() -> PathBuf {
    data_dir().join("logs")
}

/// Parse date/time from `events-YYYYMMDD-HHMMSS.jsonl` (or `events-YYYYMMDD-HHMMSS-N.jsonl`).
fn parse_rotated_name_dt(name: &str) -> Option<(NaiveDate, NaiveDateTime)> {
    let stem = name.strip_prefix("events-")?.strip_suffix(".jsonl")?;
    if stem.len() < 15 {
        return None;
    }
    let ts = &stem[..15];
    let ndt = NaiveDateTime::parse_from_str(ts, "%Y%m%d-%H%M%S").ok()?;
    Some((ndt.date(), ndt))
}

/// Returns `(date, path)` sorted oldest-first by filename.
fn list_rotated_logs() -> Vec<(NaiveDate, PathBuf)> {
    let dir = logs_dir();
    let Ok(rd) = fs::read_dir(&dir) else { return Vec::new() };
    let mut items: Vec<(String, NaiveDate, PathBuf)> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let path = e.path();
            if !path.is_file() {
                return None;
            }
            let name = path.file_name()?.to_string_lossy().to_string();
            let (d, _) = parse_rotated_name_dt(&name)?;
            Some((name, d, path))
        })
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items.into_iter().map(|(_, d, p)| (d, p)).collect()
}

fn first_event_time(path: &Path) -> Option<DateTime<Local>> {
    let f = fs::File::open(path).ok()?;
    let mut reader = BufReader::new(f);
    let mut line = String::new();
    while reader.read_line(&mut line).ok()? > 0 {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            let v: serde_json::Value = serde_json::from_str(trimmed).ok()?;
            let raw = v["time"].as_str()?;
            return DateTime::parse_from_rfc3339(raw).ok().map(|dt| dt.with_timezone(&Local));
        }
        line.clear();
    }
    None
}

fn rename_file_replace(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};
        let s: Vec<u16> = src.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let d: Vec<u16> = dst.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let ok = unsafe { MoveFileExW(s.as_ptr(), d.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) };
        if ok != 0 {
            return Ok(());
        }
    }
    fs::rename(src, dst)
}

fn cleanup_rotated_logs_locked(now: DateTime<Local>) {
    let retention_days = load_app_settings().log_retention_days as i64;
    let cutoff = (now - ChronoDuration::days(retention_days)).date_naive();
    for (file_date, path) in list_rotated_logs() {
        if file_date < cutoff {
            let _ = fs::remove_file(path);
        }
    }
}

pub fn cleanup_rotated_logs() {
    let _g = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    cleanup_rotated_logs_locked(Local::now());
}

fn rotate_if_needed_locked(now: DateTime<Local>, max_bytes: u64, max_days: i64) {
    let live = data_dir().join("events.jsonl");
    let Ok(meta) = fs::metadata(&live) else { return };
    if meta.len() == 0 {
        return;
    }
    let over_size = meta.len() > max_bytes;
    let over_age = first_event_time(&live)
        .is_some_and(|first| first < now - ChronoDuration::days(max_days));
    if !over_size && !over_age {
        return;
    }
    let logs = logs_dir();
    if fs::create_dir_all(&logs).is_err() {
        return;
    }
    let base = now.format("%Y%m%d-%H%M%S").to_string();
    let mut target = logs.join(format!("events-{base}.jsonl"));
    if target.exists() {
        for suffix in 1u32..1000 {
            let candidate = logs.join(format!("events-{base}-{suffix}.jsonl"));
            if !candidate.exists() {
                target = candidate;
                break;
            }
        }
    }
    if rename_file_replace(&live, &target).is_ok() {
        cleanup_rotated_logs_locked(now);
    }
}

pub fn log_event(source: &str, severity: Severity, summary: &str, detail: &str) {
    log_event_meta(source, severity, summary, detail, EventMeta::default());
}

pub fn log_event_meta(source: &str, severity: Severity, summary: &str, detail: &str, meta: EventMeta) {
    let now = Local::now();
    log_event_meta_with_limits(now, source, severity, summary, detail, meta, (ROTATE_MAX_BYTES, ROTATE_MAX_DAYS));
}

fn log_event_meta_with_limits(
    now: DateTime<Local>,
    source: &str,
    severity: Severity,
    summary: &str,
    detail: &str,
    meta: EventMeta,
    (max_bytes, max_days): (u64, i64),
) {
    let line = serde_json::json!({
        "time": now.to_rfc3339(),
        "source": source,
        "severity": severity,
        "summary": summary,
        "detail": detail,
        "meta": meta,
    });
    {
        let _g = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        rotate_if_needed_locked(now, max_bytes, max_days);
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(data_dir().join("events.jsonl"))
        {
            let _ = writeln!(f, "{line}");
        }
    }
    eprintln!("[{}] {severity:<8} {source}: {summary}", now.format("%H:%M:%S"));
}

/// Read all events whose timestamp is `>= since` across rotated logs (name date `>= since.date_naive()`)
/// and the live `events.jsonl` file.
pub fn read_events(since: DateTime<Local>) -> Vec<serde_json::Value> {
    // Hold the log lock only while reading the files (so a rotation can't move one away
    // mid-read); parsing happens after it is released, so detectors are not blocked.
    let texts: Vec<String> = {
        let _g = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let since_date = since.date_naive();
        let mut files: Vec<PathBuf> = list_rotated_logs()
            .into_iter()
            .filter(|(d, _)| *d >= since_date)
            .map(|(_, p)| p)
            .collect();
        files.push(data_dir().join("events.jsonl"));
        files.iter().filter_map(|p| fs::read_to_string(p).ok()).collect()
    };

    let mut out = Vec::new();
    for text in texts {
        for line in text.lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
            let Some(raw) = v["time"].as_str() else { continue };
            let Ok(dt) = DateTime::parse_from_rfc3339(raw) else { continue };
            if dt.with_timezone(&Local) >= since {
                out.push(v);
            }
        }
    }
    out
}

/// Desktop toast. Runs on its own thread so it never blocks detection.
pub fn notify(title: &str, body: &str) {
    notify_with_action(title, body, None);
}

/// Actionable desktop toast: when `action` (e.g. `"contain:INC-4127"` or `"open:INC-4127"`) is
/// supplied, emits a Windows Toast with Contain / Open buttons using `clickguard:` protocol
/// activation (falls back to `notify-rust` plain toast when running headless / outside app).
pub fn notify_with_action(title: &str, body: &str, action: Option<&str>) {
    let title = title.to_owned();
    let body: String = body.chars().take(240).collect();
    let action = action.map(str::to_string);
    std::thread::spawn(move || {
        #[cfg(windows)]
        if let Some(act) = action {
            if send_windows_action_toast(&title, &body, &act) {
                return;
            }
        }
        let _ = notify_rust::Notification::new()
            .summary(&title)
            .body(&body)
            .timeout(notify_rust::Timeout::Milliseconds(15_000))
            .show();
    });
}

#[cfg(windows)]
fn send_windows_action_toast(title: &str, body: &str, action: &str) -> bool {
    fn xml_esc(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }
    // `contain:<incident id>`: Contain + Open buttons. `open:<page>`: Open only. Detectors
    // don't know the incident id yet (incidents are correlated later), so they send
    // `open:incidents`; a Contain button there would have no incident to act on.
    let (contain_uri, open_uri) = match action.split_once(':') {
        Some(("contain", id)) if !id.trim().is_empty() => {
            (Some(format!("clickguard:contain:{}", id.trim())), "clickguard:open:incidents".to_string())
        }
        Some(("open", page)) if !page.trim().is_empty() => (None, format!("clickguard:open:{}", page.trim())),
        _ => (None, "clickguard:open:incidents".to_string()),
    };
    let mut actions = String::new();
    if let Some(c) = &contain_uri {
        actions.push_str(&format!(
            "<action content=\"Contain\" arguments=\"{}\" activationType=\"protocol\"/>",
            xml_esc(c)
        ));
    }
    actions.push_str(&format!(
        "<action content=\"Open\" arguments=\"{}\" activationType=\"protocol\"/>",
        xml_esc(&open_uri)
    ));
    let xml = format!(
        "<toast activationType=\"protocol\" launch=\"{}\"><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual><actions>{actions}</actions></toast>",
        xml_esc(&open_uri),
        xml_esc(title),
        xml_esc(body),
    );
    let ps_xml = xml.replace('\'', "''");
    // PowerShell's registered AppUserModelID (the one notify-rust uses): a toast from an
    // unregistered id like "ClickGuard" may be dropped silently.
    let script = format!(
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; \
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; \
$doc = [Windows.Data.Xml.Dom.XmlDocument]::new(); $doc.LoadXml('{ps_xml}'); \
$t = [Windows.UI.Notifications.ToastNotification]::new($doc); \
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}}\\WindowsPowerShell\\v1.0\\powershell.exe').Show($t)"
    );
    // -EncodedCommand: the XML is full of double quotes, which -Command argument parsing mangles.
    use base64::Engine as _;
    let utf16: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
    crate::util::quiet("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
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

/// Last `limit` events, newest first (live `events.jsonl` first, then newest rotated files).
pub fn recent_events(limit: usize) -> Vec<serde_json::Value> {
    if limit == 0 {
        return Vec::new();
    }
    let _g = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut files = vec![data_dir().join("events.jsonl")];
    let mut rotated: Vec<PathBuf> = list_rotated_logs().into_iter().map(|(_, p)| p).collect();
    rotated.reverse();
    files.extend(rotated);

    let mut out = Vec::with_capacity(limit.min(512));
    for path in files {
        if out.len() >= limit {
            break;
        }
        let Ok(text) = fs::read_to_string(&path) else { continue };
        for line in text.lines().rev() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                out.push(v);
                if out.len() >= limit {
                    break;
                }
            }
        }
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    fn clear_logs() {
        let _ = fs::remove_file(data_dir().join("events.jsonl"));
        let _ = fs::remove_dir_all(logs_dir());
        let _ = fs::remove_file(app_settings_path());
    }

    #[test]
    fn rotation_splits_large_log_and_read_events_spans_rotated_files() {
        let _lk = crate::secrets::discover::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_logs();

        let t0 = Local::now();
        // Append enough lines to cross a 400-byte test limit so the next append rotates.
        for i in 0..5 {
            log_event_meta_with_limits(
                t0 + ChronoDuration::seconds(i),
                "test",
                Severity::Low,
                &format!("first-batch-{i} padding padding padding padding padding"),
                "",
                EventMeta::default(),
                (400, ROTATE_MAX_DAYS),
            );
        }
        let rotated_before = list_rotated_logs();
        assert!(!rotated_before.is_empty(), "expected rotated file in logs/");

        log_event_meta_with_limits(
            t0 + ChronoDuration::seconds(10),
            "test",
            Severity::High,
            "after-rotation",
            "",
            EventMeta::default(),
            (400, ROTATE_MAX_DAYS),
        );

        let all = read_events(t0 - ChronoDuration::minutes(1));
        let summaries: Vec<&str> = all.iter().filter_map(|v| v["summary"].as_str()).collect();
        assert!(summaries.iter().any(|s| s.starts_with("first-batch-0")));
        assert!(summaries.iter().any(|s| *s == "after-rotation"));

        let recent = recent_events(10);
        assert!(recent.len() >= 6);
        assert_eq!(recent[0]["summary"].as_str(), Some("after-rotation"));
        clear_logs();
    }

    #[test]
    fn retention_deletes_only_old_rotated_logs() {
        let _lk = crate::secrets::discover::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_logs();
        fs::create_dir_all(logs_dir()).unwrap();

        let now = Local::now();
        let old_name = format!("events-{}.jsonl", (now - ChronoDuration::days(120)).format("%Y%m%d-%H%M%S"));
        let keep_name = format!("events-{}.jsonl", (now - ChronoDuration::days(10)).format("%Y%m%d-%H%M%S"));
        let unrelated_name = "other-notes.txt";

        fs::write(logs_dir().join(&old_name), "{}\n").unwrap();
        fs::write(logs_dir().join(&keep_name), "{}\n").unwrap();
        fs::write(logs_dir().join(unrelated_name), "keep me").unwrap();

        save_app_settings(AppSettings { log_retention_days: 90, ..Default::default() }).unwrap();
        cleanup_rotated_logs();

        assert!(!logs_dir().join(&old_name).exists(), "old rotated log must be deleted");
        assert!(logs_dir().join(&keep_name).exists(), "recent rotated log must stay");
        assert!(logs_dir().join(unrelated_name).exists(), "non-event files must not be deleted");
        clear_logs();
    }
}
