//! Read-only browser extension & cookie-theft analyzer (#8).
//!
//! Scans Chrome, Edge, Brave, Vivaldi, and Firefox extension manifests without
//! reading cookies, passwords, or history. Flags extensions with `cookies` + broad
//! host permissions (`<all_urls>` / `*://*/*`), sideloaded extensions, and newly
//! installed extensions compared against `extensions-seen.json`.

use crate::rules::Severity;
use crate::store;
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionEntry {
    pub browser: String,
    pub profile: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub sideloaded: bool,
    pub is_new: bool,
    pub permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub reasons: Vec<String>,
    pub risk: Severity,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserScanResult {
    pub extensions: Vec<ExtensionEntry>,
    pub total: usize,
    pub risky: usize,
    pub new_count: usize,
    pub scanned_at: String,
}

fn seen_path() -> PathBuf {
    store::data_dir().join("extensions-seen.json")
}

fn load_seen() -> HashSet<String> {
    fs::read_to_string(seen_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_seen(seen: &HashSet<String>) {
    if let Ok(json) = serde_json::to_string_pretty(seen) {
        let _ = fs::write(seen_path(), json);
    }
}

pub fn has_broad_host_perm(hosts: &[String]) -> bool {
    hosts.iter().any(|h| {
        let l = h.trim().to_lowercase();
        l == "<all_urls>" || l == "*://*/*" || l == "http://*/*" || l == "https://*/*"
    })
}

pub fn classify_extension(
    perms: &[String],
    host_perms: &[String],
    sideloaded: bool,
    is_new: bool,
) -> (Severity, Vec<String>) {
    let perm_set: HashSet<String> = perms.iter().map(|s| s.to_lowercase()).collect();
    let broad_hosts = has_broad_host_perm(host_perms) || has_broad_host_perm(perms);
    let has_cookies = perm_set.contains("cookies");
    let has_debugger = perm_set.contains("debugger");
    let has_web_req = perm_set.contains("webrequest") || perm_set.contains("webrequestblocking");

    let mut reasons = Vec::new();
    let mut sev = Severity::Low;

    if has_debugger {
        reasons.push("Uses Chrome debugger permission (full page & cookie access)".into());
        sev = Severity::Critical;
    }
    if has_cookies && broad_hosts {
        reasons.push("Reads cookies across all websites (<all_urls> / *://*/*)".into());
        if sev < Severity::High {
            sev = Severity::High;
        }
    }
    if has_web_req && broad_hosts {
        reasons.push("Intercepts web requests across all websites".into());
        if sev < Severity::High {
            sev = Severity::High;
        }
    }
    if sideloaded {
        reasons.push("Sideloaded or missing official store update URL".into());
        if sev < Severity::Medium {
            sev = Severity::Medium;
        }
    }
    if is_new && (has_cookies || broad_hosts || sideloaded || has_debugger) {
        reasons.push("Newly seen extension".into());
        if sev < Severity::Medium {
            sev = Severity::Medium;
        }
    }
    (sev, reasons)
}

fn resolve_manifest_name(ext_ver_dir: &Path, raw_name: &str) -> String {
    if let Some(rest) = raw_name.strip_prefix("__MSG_").and_then(|s| s.strip_suffix("__")) {
        for loc in ["en", "en_US", "en_GB"] {
            let msg_file = ext_ver_dir.join("_locales").join(loc).join("messages.json");
            if let Ok(txt) = fs::read_to_string(&msg_file) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
                    if let Some(m) = v
                        .get(rest)
                        .or_else(|| v.as_object()?.iter().find(|(k, _)| k.eq_ignore_ascii_case(rest)).map(|(_, val)| val))
                        .and_then(|o| o.get("message"))
                        .and_then(|m| m.as_str())
                    {
                        return m.to_string();
                    }
                }
            }
        }
    }
    raw_name.to_string()
}

fn is_official_store_update(url: Option<&str>) -> bool {
    let Some(u) = url.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let l = u.to_lowercase();
    l.contains("clients2.google.com/service/update2/crx")
        || l.contains("edge.microsoft.com/extensionwebstorebase/v1/crx")
        || l.contains("chromewebstore.google.com")
}

pub fn parse_chromium_manifest(
    browser: &str,
    profile: &str,
    id: &str,
    ext_ver_dir: &Path,
    manifest_json: &str,
    seen: &HashSet<String>,
) -> Option<ExtensionEntry> {
    let v: serde_json::Value = serde_json::from_str(manifest_json).ok()?;
    let raw_name = v.get("name").and_then(|x| x.as_str()).unwrap_or(id);
    let name = resolve_manifest_name(ext_ver_dir, raw_name);
    let version = v.get("version").and_then(|x| x.as_str()).unwrap_or("0.0").to_string();

    let mut perms = Vec::new();
    let mut host_perms = Vec::new();
    if let Some(arr) = v.get("permissions").and_then(|x| x.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                if s.contains("://") || s == "<all_urls>" {
                    host_perms.push(s.to_string());
                } else {
                    perms.push(s.to_string());
                }
            }
        }
    }
    if let Some(arr) = v.get("host_permissions").and_then(|x| x.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                host_perms.push(s.to_string());
            }
        }
    }

    let update_url = v.get("update_url").and_then(|x| x.as_str());
    // Chromium built-in component extensions won't be in user Profiles\Extensions unless sideloaded or store-installed.
    let sideloaded = update_url.is_some() && !is_official_store_update(update_url) || update_url.is_none();
    let seen_key = format!("{}|{}|{}", browser.to_lowercase(), profile.to_lowercase(), id);
    let is_new = !seen.is_empty() && !seen.contains(&seen_key);
    let (risk, reasons) = classify_extension(&perms, &host_perms, sideloaded, is_new);

    Some(ExtensionEntry {
        browser: browser.to_string(),
        profile: profile.to_string(),
        id: id.to_string(),
        name,
        version,
        sideloaded,
        is_new,
        permissions: perms,
        host_permissions: host_perms,
        reasons,
        risk,
        path: ext_ver_dir.display().to_string(),
    })
}

pub fn parse_firefox_extensions_json(
    profile: &str,
    json_text: &str,
    seen: &HashSet<String>,
) -> Vec<ExtensionEntry> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json_text) else {
        return vec![];
    };
    let Some(addons) = v.get("addons").and_then(|x| x.as_array()) else {
        return vec![];
    };
    let mut out = Vec::new();
    for a in addons {
        if a.get("type").and_then(|t| t.as_str()) != Some("extension") {
            continue;
        }
        if a.get("active").and_then(|b| b.as_bool()) == Some(false) {
            continue;
        }
        let loc = a.get("location").and_then(|l| l.as_str()).unwrap_or("");
        if loc == "app-builtin" || loc == "app-system-defaults" {
            continue;
        }
        let id = a.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if id.is_empty() {
            continue;
        }
        let name = a
            .pointer("/defaultLocale/name")
            .and_then(|x| x.as_str())
            .unwrap_or(&id)
            .to_string();
        let version = a.get("version").and_then(|x| x.as_str()).unwrap_or("0").to_string();

        let perms: Vec<String> = a
            .pointer("/userPermissions/permissions")
            .and_then(|x| x.as_array())
            .map(|arr| arr.iter().filter_map(|i| i.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let hosts: Vec<String> = a
            .pointer("/userPermissions/origins")
            .and_then(|x| x.as_array())
            .map(|arr| arr.iter().filter_map(|i| i.as_str().map(String::from)).collect())
            .unwrap_or_default();

        let signed_state = a.get("signedState").and_then(|s| s.as_i64()).unwrap_or(0);
        let sideloaded = signed_state != 2 && loc != "app-profile";
        let seen_key = format!("firefox|{}|{}", profile.to_lowercase(), id);
        let is_new = !seen.is_empty() && !seen.contains(&seen_key);
        let (risk, reasons) = classify_extension(&perms, &hosts, sideloaded, is_new);
        let path = a.get("path").and_then(|x| x.as_str()).unwrap_or("").to_string();

        out.push(ExtensionEntry {
            browser: "Firefox".into(),
            profile: profile.to_string(),
            id,
            name,
            version,
            sideloaded,
            is_new,
            permissions: perms,
            host_permissions: hosts,
            reasons,
            risk,
            path,
        });
    }
    out
}

pub fn scan_extensions() -> BrowserScanResult {
    let seen = load_seen();
    let mut entries = Vec::new();
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let roaming = std::env::var_os("APPDATA").map(PathBuf::from);

    if let Some(la) = local {
        let roots: &[(&str, PathBuf)] = &[
            ("Chrome", la.join(r"Google\Chrome\User Data")),
            ("Edge", la.join(r"Microsoft\Edge\User Data")),
            ("Brave", la.join(r"BraveSoftware\Brave-Browser\User Data")),
            ("Vivaldi", la.join(r"Vivaldi\User Data")),
        ];
        for (browser, user_data) in roots {
            let Ok(prof_dirs) = fs::read_dir(user_data) else { continue };
            for p_ent in prof_dirs.flatten() {
                let p_path = p_ent.path();
                if !p_path.is_dir() {
                    continue;
                }
                let ext_root = p_path.join("Extensions");
                if !ext_root.is_dir() {
                    continue;
                }
                let profile = p_path.file_name().and_then(|n| n.to_str()).unwrap_or("Default").to_string();
                let Ok(exts) = fs::read_dir(&ext_root) else { continue };
                for e_ent in exts.flatten() {
                    let eid_dir = e_ent.path();
                    if !eid_dir.is_dir() {
                        continue;
                    }
                    let id = eid_dir.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
                    let Ok(vers) = fs::read_dir(&eid_dir) else { continue };
                    // Take newest version directory lexicographically.
                    let mut ver_dirs: Vec<PathBuf> = vers.flatten().map(|v| v.path()).filter(|p| p.is_dir()).collect();
                    ver_dirs.sort();
                    let Some(ver_dir) = ver_dirs.pop() else { continue };
                    let manifest_p = ver_dir.join("manifest.json");
                    let Ok(txt) = fs::read_to_string(&manifest_p) else { continue };
                    if let Some(item) = parse_chromium_manifest(browser, &profile, &id, &ver_dir, &txt, &seen) {
                        entries.push(item);
                    }
                }
            }
        }
    }

    if let Some(ap) = roaming {
        let ff_root = ap.join(r"Mozilla\Firefox\Profiles");
        if let Ok(profs) = fs::read_dir(ff_root) {
            for p_ent in profs.flatten() {
                let p_path = p_ent.path();
                let ext_json = p_path.join("extensions.json");
                let Ok(txt) = fs::read_to_string(&ext_json) else { continue };
                let profile = p_path.file_name().and_then(|n| n.to_str()).unwrap_or("default").to_string();
                entries.extend(parse_firefox_extensions_json(&profile, &txt, &seen));
            }
        }
    }

    // Update baseline seen set.
    let mut next_seen = seen;
    for e in &entries {
        next_seen.insert(format!("{}|{}|{}", e.browser.to_lowercase(), e.profile.to_lowercase(), e.id));
    }
    save_seen(&next_seen);

    // Deduplicate identical browser/profile/id if needed and sort risky first.
    let mut by_key: HashMap<String, ExtensionEntry> = HashMap::new();
    for e in entries {
        by_key.insert(format!("{}|{}|{}", e.browser, e.profile, e.id), e);
    }
    let mut out: Vec<ExtensionEntry> = by_key.into_values().collect();
    out.sort_by(|a, b| b.risk.cmp(&a.risk).then_with(|| a.name.cmp(&b.name)));

    let total = out.len();
    let risky = out.iter().filter(|e| e.risk >= Severity::Medium).count();
    let new_count = out.iter().filter(|e| e.is_new).count();
    BrowserScanResult {
        extensions: out,
        total,
        risky,
        new_count,
        scanned_at: Local::now().to_rfc3339(),
    }
}

/// Open the extensions settings page inside the corresponding installed browser (no generic URL execution).
pub fn open_extensions_page(browser: &str) -> anyhow::Result<()> {
    let b = browser.trim().to_lowercase();
    let pf = std::env::var_os("ProgramFiles").map(PathBuf::from);
    let pfx86 = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from);
    let la = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);

    let (candidates, arg): (Vec<Option<PathBuf>>, &str) = match b.as_str() {
        "chrome" => (
            vec![
                pf.as_ref().map(|d| d.join(r"Google\Chrome\Application\chrome.exe")),
                pfx86.as_ref().map(|d| d.join(r"Google\Chrome\Application\chrome.exe")),
                la.as_ref().map(|d| d.join(r"Google\Chrome\Application\chrome.exe")),
            ],
            "chrome://extensions",
        ),
        "edge" => (
            vec![
                pfx86.as_ref().map(|d| d.join(r"Microsoft\Edge\Application\msedge.exe")),
                pf.as_ref().map(|d| d.join(r"Microsoft\Edge\Application\msedge.exe")),
            ],
            "edge://extensions",
        ),
        "brave" => (
            vec![
                pf.as_ref().map(|d| d.join(r"BraveSoftware\Brave-Browser\Application\brave.exe")),
                la.as_ref().map(|d| d.join(r"BraveSoftware\Brave-Browser\Application\brave.exe")),
            ],
            "brave://extensions",
        ),
        "vivaldi" => (
            vec![
                la.as_ref().map(|d| d.join(r"Vivaldi\Application\vivaldi.exe")),
                pf.as_ref().map(|d| d.join(r"Vivaldi\Application\vivaldi.exe")),
            ],
            "vivaldi://extensions",
        ),
        "firefox" => (
            vec![
                pf.as_ref().map(|d| d.join(r"Mozilla Firefox\firefox.exe")),
                pfx86.as_ref().map(|d| d.join(r"Mozilla Firefox\firefox.exe")),
            ],
            "about:addons",
        ),
        _ => anyhow::bail!("unsupported browser '{browser}'"),
    };

    let exe = candidates
        .into_iter()
        .flatten()
        .find(|p| p.is_file())
        .ok_or_else(|| anyhow::anyhow!("could not locate {browser} executable on this PC"))?;

    std::process::Command::new(exe).arg(arg).spawn()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broad_cookies_extension_is_flagged_high() {
        let manifest = r#"{
            "name": "Suspicious Helper",
            "version": "1.0.2",
            "permissions": ["cookies", "storage"],
            "host_permissions": ["<all_urls>"],
            "update_url": "https://clients2.google.com/service/update2/crx"
        }"#;
        let seen = HashSet::new();
        let e = parse_chromium_manifest("Chrome", "Default", "ext123", Path::new("."), manifest, &seen).unwrap();
        assert_eq!(e.risk, Severity::High);
        assert!(!e.sideloaded);
        assert!(e.reasons.iter().any(|r| r.contains("cookies")));
    }

    #[test]
    fn sideloaded_store_url_missing_is_medium() {
        let manifest = r#"{
            "name": "Local Unpacked",
            "version": "0.1",
            "permissions": ["storage"]
        }"#;
        let seen = HashSet::new();
        let e = parse_chromium_manifest("Edge", "Default", "ext456", Path::new("."), manifest, &seen).unwrap();
        assert_eq!(e.risk, Severity::Medium);
        assert!(e.sideloaded);
    }

    #[test]
    fn firefox_addons_parsed_and_flagged() {
        let json = r#"{
            "addons": [
                {
                    "id": "stealer@example.invalid",
                    "type": "extension",
                    "active": true,
                    "location": "winregistry",
                    "signedState": 0,
                    "version": "1.0",
                    "defaultLocale": { "name": "Grabber" },
                    "userPermissions": {
                        "permissions": ["cookies", "debugger"],
                        "origins": ["*://*/*"]
                    }
                }
            ]
        }"#;
        let seen = HashSet::new();
        let list = parse_firefox_extensions_json("abc.default", json, &seen);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].risk, Severity::Critical);
        assert!(list[0].sideloaded);
    }
}
