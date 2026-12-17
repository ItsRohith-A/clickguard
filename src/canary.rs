//! Ransomware canary decoys and ReadDirectoryChangesW folder monitor.
//!
//! Plants hidden + system decoy documents (`Budget 2025.xlsx`, `Passport scan.pdf`) in
//! Documents, Desktop and Pictures, watches those folders for rapid renames/rewrites (> 20
//! in 10 s), and scores the Shannon entropy of the first 4 KB (> 7.5 bits/byte indicates
//! encrypted output).

use crate::rules::Severity;
use crate::secrets::discover::{self, DecoyFile};
use crate::{guard, store};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const ENTROPY_THRESHOLD: f64 = 7.5;
const BURST_WINDOW: Duration = Duration::from_secs(10);
const BURST_LIMIT: usize = 20;
const CANARY_MAGIC: &[u8] = b"%ClickGuard-Canary-Decoy-v1\nAccount Reference: Demo Record (never contains real data)\n";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryStatus {
    pub enabled: bool,
    pub count: usize,
    pub canaries: Vec<DecoyFile>,
}

/// The folder Windows really uses (OneDrive Known Folder Move redirects all three).
fn user_folder(sub: &str) -> Option<PathBuf> {
    let reg_name = match sub {
        "Documents" => "Personal",
        "Pictures" => "My Pictures",
        other => other,
    };
    crate::util::user_shell_folder(reg_name, sub)
}

fn canary_specs() -> Vec<(PathBuf, &'static str)> {
    let mut out = Vec::new();
    for dir_name in ["Documents", "Desktop", "Pictures"] {
        if let Some(dir) = user_folder(dir_name) {
            out.push((dir.join("Budget 2025.xlsx"), "canary-budget"));
            out.push((dir.join("Passport scan.pdf"), "canary-passport"));
        }
    }
    out
}

fn set_hidden_system(path: &Path, hidden: bool) {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_SYSTEM,
        };
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let attrs = if hidden { FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM } else { FILE_ATTRIBUTE_NORMAL };
        unsafe {
            SetFileAttributesW(wide.as_ptr(), attrs);
        }
    }
}

pub fn create_canaries_at(specs: &[(PathBuf, &str)]) -> anyhow::Result<Vec<DecoyFile>> {
    let mut created = Vec::new();
    for (p, label) in specs {
        if p.exists() && fs::read(p).map(|b| b != CANARY_MAGIC).unwrap_or(true) {
            // Never overwrite a real document belonging to the user.
            continue;
        }
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, CANARY_MAGIC)?;
        set_hidden_system(p, true);
        created.push(DecoyFile {
            path: p.display().to_string(),
            project: (*label).to_string(),
            key_names: vec!["ransomware-canary".into()],
        });
    }
    Ok(created)
}

pub fn status() -> CanaryStatus {
    let cfg = discover::load_config();
    let enabled = cfg.canaries_enabled.unwrap_or(!cfg.canaries.is_empty());
    CanaryStatus {
        enabled,
        count: cfg.canaries.len(),
        canaries: cfg.canaries,
    }
}

pub fn set_canaries(on: bool) -> anyhow::Result<CanaryStatus> {
    let mut cfg = discover::load_config();
    cfg.canaries_enabled = Some(on);
    if on {
        let specs = canary_specs();
        let created = create_canaries_at(&specs)?;
        cfg.canaries = created;
        discover::save_config(&cfg)?;
    } else {
        let old = std::mem::take(&mut cfg.canaries);
        discover::save_config(&cfg)?;
        for c in old {
            let p = PathBuf::from(&c.path);
            if fs::read(&p).map(|b| b == CANARY_MAGIC).unwrap_or(false) {
                set_hidden_system(&p, false);
                let _ = fs::remove_file(&p);
            }
        }
    }
    Ok(status())
}

/// Shannon entropy in bits/byte over `bytes` (0.0 ..= 8.0). Encrypted data is typically > 7.5.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            h -= p * p.log2();
        }
    }
    h
}

pub fn first_4kb_entropy(path: &Path) -> Option<f64> {
    let mut f = File::open(path).ok()?;
    let mut buf = vec![0u8; 4096];
    let n = f.read(&mut buf).ok()?;
    if n == 0 {
        return Some(0.0);
    }
    Some(shannon_entropy(&buf[..n]))
}

#[derive(Default)]
pub struct BurstTracker {
    events: VecDeque<(Instant, String)>,
    last_alert: Option<Instant>,
}

impl BurstTracker {
    /// Record a write/rename/delete path event. Returns `Some(count)` when more than 20
    /// *different* files change within 10 s. One save produces several events for the same
    /// file (write, size, rename of a temp file), so counting raw events raised false alarms.
    pub fn record(&mut self, path: &str, now: Instant) -> Option<usize> {
        self.events.push_back((now, path.to_lowercase()));
        while let Some((t, _)) = self.events.front() {
            if now.duration_since(*t) > BURST_WINDOW {
                self.events.pop_front();
            } else {
                break;
            }
        }
        let count = self
            .events
            .iter()
            .map(|(_, p)| p.as_str())
            .collect::<std::collections::HashSet<_>>()
            .len();
        if count > BURST_LIMIT {
            if let Some(prev) = self.last_alert {
                if now.duration_since(prev) < BURST_WINDOW {
                    return None;
                }
            }
            self.last_alert = Some(now);
            return Some(count);
        }
        None
    }
}

/// Editor and download temp files (Office `~$x.docx`, `~WRL0001.tmp`, browser partial
/// downloads) churn during ordinary saves; they never count toward a burst.
fn is_noise_file(name: &str) -> bool {
    let n = name.rsplit('\\').next().unwrap_or(name).to_lowercase();
    n.starts_with('~')
        || n == "desktop.ini"
        || n == "thumbs.db"
        || [".tmp", ".temp", ".crdownload", ".partial", ".part", ".download"].iter().any(|e| n.ends_with(e))
}

/// A canary that still holds exactly what ClickGuard wrote is untouched: this filters the
/// events from planting it (create + write) and attribute-only noise.
fn canary_intact(path: &Path) -> bool {
    fs::read(path).map(|b| b == CANARY_MAGIC).unwrap_or(false)
}

static BURST: LazyLock<Mutex<BurstTracker>> = LazyLock::new(|| Mutex::new(BurstTracker::default()));

fn watch_folder(folder: PathBuf) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadDirectoryChangesW, FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY,
        FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
        FILE_NOTIFY_INFORMATION, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide: Vec<u16> = folder.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return;
    }

    let mut buf = vec![0u8; 32 * 1024];
    loop {
        if !guard::PROCESS.load(Relaxed) && !guard::CANARY.load(Relaxed) {
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }
        let mut returned = 0u32;
        let ok = unsafe {
            ReadDirectoryChangesW(
                handle,
                buf.as_mut_ptr() as *mut _,
                buf.len() as u32,
                0, // top folder where canaries sit
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
                &mut returned,
                std::ptr::null_mut(),
                None,
            )
        };
        if ok == 0 || returned == 0 {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        if !guard::CANARY.load(Relaxed) {
            continue;
        }

        let cfg = discover::load_config();
        let canary_paths: Vec<String> = cfg.canaries.iter().map(|c| c.path.to_lowercase()).collect();
        let mut offset = 0usize;
        while offset + std::mem::size_of::<FILE_NOTIFY_INFORMATION>() <= returned as usize {
            let info = unsafe { &*(buf.as_ptr().add(offset) as *const FILE_NOTIFY_INFORMATION) };
            let chars = (info.FileNameLength as usize) / 2;
            let name_slice = unsafe { std::slice::from_raw_parts(info.FileName.as_ptr(), chars) };
            let name = String::from_utf16_lossy(name_slice);
            let full = folder.join(&name);
            let full_l = full.display().to_string().to_lowercase();

            if canary_paths.contains(&full_l) {
                if canary_intact(&full) {
                    if info.NextEntryOffset == 0 {
                        break;
                    }
                    offset += info.NextEntryOffset as usize;
                    continue;
                }
                let ent = first_4kb_entropy(&full).unwrap_or(0.0);
                store::log_event_meta(
                    "canary",
                    Severity::Critical,
                    &format!("Ransomware canary touched: {}", full.display()),
                    &format!("action={} entropy={ent:.2}", info.Action),
                    store::EventMeta {
                        kind: Some("ransomware-canary".into()),
                        path: Some(full.display().to_string()),
                        target: Some(name.clone()),
                        rules: vec!["canary-modified".into()],
                        action: Some("alerted".into()),
                        ..Default::default()
                    },
                );
                store::notify(
                    "ClickGuard: Ransomware canary modified",
                    &format!("{} was modified/renamed ({ent:.2} bits entropy).", name),
                );
            } else if is_noise_file(&name) {
                // ignored: temp/partial files from ordinary saves and downloads
            } else if let Some(count) = BURST.lock().unwrap_or_else(|e| e.into_inner()).record(&full_l, Instant::now()) {
                let ent = first_4kb_entropy(&full).unwrap_or(0.0);
                let high_ent = ent > ENTROPY_THRESHOLD;
                let sev = if high_ent { Severity::Critical } else { Severity::High };
                store::log_event_meta(
                    "canary",
                    sev,
                    &format!("Rapid file rewrite/rename burst in {} ({count} ops in 10s)", folder.display()),
                    &format!("latest: {} · first 4KB entropy {ent:.2}", full.display()),
                    store::EventMeta {
                        kind: Some("ransomware-burst".into()),
                        path: Some(full.display().to_string()),
                        target: Some(folder.display().to_string()),
                        rules: if high_ent {
                            vec!["rapid-writes".into(), "high-entropy".into()]
                        } else {
                            vec!["rapid-writes".into()]
                        },
                        ..Default::default()
                    },
                );
                store::notify(
                    "ClickGuard: Rapid file modification detected",
                    &format!("{count} writes/renames in {} within 10s (entropy {ent:.2}).", folder.display()),
                );
            }

            if info.NextEntryOffset == 0 {
                break;
            }
            offset += info.NextEntryOffset as usize;
        }
    }
    #[allow(unreachable_code)]
    unsafe {
        let _ = CloseHandle(handle);
    }
}

pub fn run() {
    let mut dirs = Vec::new();
    for sub in ["Documents", "Desktop", "Pictures"] {
        if let Some(d) = user_folder(sub) {
            dirs.push(d);
        }
    }
    if dirs.is_empty() {
        return;
    }
    for d in dirs {
        std::thread::spawn(move || watch_folder(d));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_counts_distinct_files_not_events() {
        let mut t = BurstTracker::default();
        let now = Instant::now();
        // 60 events on 3 files (repeated saves) must not alert.
        for i in 0..60 {
            assert!(t.record(&format!("c:\\docs\\file{}.docx", i % 3), now).is_none());
        }
        // 21 different files within the window do.
        let mut fired = false;
        for i in 0..21 {
            fired |= t.record(&format!("c:\\docs\\enc{i}.locked"), now).is_some();
        }
        assert!(fired);
    }

    #[test]
    fn temp_files_are_noise() {
        assert!(is_noise_file("~$Budget.xlsx"));
        assert!(is_noise_file("~WRL0001.tmp"));
        assert!(is_noise_file("photo.jpg.crdownload"));
        assert!(!is_noise_file("Budget.xlsx"));
    }

    #[test]
    fn shannon_entropy_distinguishes_text_and_random_bytes() {
        let low = shannon_entropy(&vec![b'A'; 4096]);
        assert!(low < 0.1, "constant bytes entropy should be ~0, got {low}");

        // Spread every byte 0..=255 uniformly across 4096 bytes -> maximum 8.0 bits/byte entropy.
        let mut uniform = Vec::with_capacity(4096);
        for _ in 0..16 {
            for b in 0u8..=255 {
                uniform.push(b);
            }
        }
        let high = shannon_entropy(&uniform);
        assert!(high > 7.5, "uniform 4KB entropy should be > 7.5, got {high}");
    }

    #[test]
    fn burst_tracker_flags_over_20_ops_in_10s() {
        let mut tracker = BurstTracker::default();
        let t0 = Instant::now();
        for i in 0..20 {
            assert!(tracker.record(&format!("f{i}.txt"), t0).is_none());
        }
        // 21st event in 10s crosses > 20 threshold.
        assert_eq!(tracker.record("f20.txt", t0 + Duration::from_secs(2)), Some(21));
    }

    #[test]
    fn canary_create_and_remove_preserves_real_files() {
        let _lk = discover::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = store::data_dir().join("canary-test-docs");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let real_doc = dir.join("Budget 2025.xlsx");
        fs::write(&real_doc, b"my real spreadsheet data").unwrap();
        let canary_doc = dir.join("Passport scan.pdf");

        let created = create_canaries_at(&[
            (real_doc.clone(), "real"),
            (canary_doc.clone(), "canary"),
        ])
        .unwrap();
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].path, canary_doc.display().to_string());
        assert_eq!(fs::read(&real_doc).unwrap(), b"my real spreadsheet data");
        assert!(canary_doc.is_file());

        set_hidden_system(&canary_doc, false);
        let _ = fs::remove_dir_all(&dir);
    }
}
