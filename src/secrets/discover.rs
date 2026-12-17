//! Filesystem discovery of plaintext secret files, git tracking checks, and Win32 SID-based ACLs.

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::rules::Severity;
use crate::secrets::patterns::{
    is_placeholder, is_secret_key_name, mask_value, parse_kv_line, scan_text, SecretHit,
    SensitiveText,
};
use crate::store::{self, EventMeta};
use crate::util;

const MAX_DEPTH: usize = 8;
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const DEFAULT_BUDGET: Duration = Duration::from_secs(20);
const MAX_ACL_WORKERS: usize = 8;
pub const STUB_MARKER: &str = "This project's secrets are protected by ClickGuard Vault.";

const SKIP_ANYWHERE: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    "dist",
    "build",
    ".next",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
    "appdata",
];

const SKIP_AT_DRIVE_ROOT: &[&str] = &[
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "$recycle.bin",
    "system volume information",
];

static LAST_SCAN: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

#[cfg(test)]
pub(crate) static TEST_STATE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GitState {
    Tracked,
    Ignored,
    Unignored,
    NotGit,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AclState {
    Broad,
    Inherited,
    Restricted,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclInfo {
    pub state: AclState,
    pub detail: String,
    pub can_undo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretFile {
    pub path: String,
    pub project_root: Option<String>,
    pub project_name: String,
    pub kind: String,
    pub secrets: Vec<SecretHit>,
    pub git_tracked: bool,
    pub git_ignored: bool,
    pub git_state: GitState,
    pub modified: Option<String>,
    pub acl: AclInfo,
    pub risk: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretScan {
    pub files: Vec<SecretFile>,
    pub total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub protected_projects: usize,
    pub roots: Vec<String>,
    pub partial: bool,
    pub scanned_at: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedSecretFile {
    pub path: String,
    pub project_name: String,
    pub kind: String,
    pub key_names: Vec<String>,
    pub git_tracked: bool,
    pub risk: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedSecretScan {
    pub scanned_at: String,
    pub partial: bool,
    pub files: Vec<CachedSecretFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveMount {
    pub path: String,
    pub pid: u32,
    pub started: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoyFile {
    pub path: String,
    pub project: String,
    pub key_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovedCommand {
    pub project_id: String,
    pub cmd_key: String,
    pub parent: String,
    pub command_label: String,
    pub created: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHistoryFinding {
    pub repo_root: String,
    pub commit: String,
    pub date: String,
    pub file: String,
    pub key_name: String,
    pub pattern_name: String,
    pub severity: Severity,
    pub masked: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SecretsConfig {
    pub roots: Option<Vec<String>>,
    pub ignored: Vec<String>,
    pub acl_backups: HashMap<String, String>,
    pub last_scan_at: Option<String>,
    pub last_scan_paths: Vec<String>,
    pub last_scan: Option<CachedSecretScan>,
    pub git_history: Vec<GitHistoryFinding>,
    pub mounts: Vec<ActiveMount>,
    pub auto_lock_minutes: Option<u64>,
    pub decoys_enabled: Option<bool>,
    pub decoys: Vec<DecoyFile>,
    #[serde(default)]
    pub canaries_enabled: Option<bool>,
    #[serde(default)]
    pub canaries: Vec<DecoyFile>,
    pub approved_commands: Vec<ApprovedCommand>,
}

pub fn config_path() -> PathBuf {
    store::data_dir().join("secrets.json")
}

pub fn load_config() -> SecretsConfig {
    fs::read_to_string(config_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_config(cfg: &SecretsConfig) -> anyhow::Result<()> {
    let json = serde_json::to_string_pretty(cfg)?;
    fs::write(config_path(), json)?;
    Ok(())
}

/// Canonicalize a path and strip Windows `\\?\` extended-length prefix for consistent comparisons.
pub fn normalize_canon(p: &Path) -> anyhow::Result<PathBuf> {
    let c = fs::canonicalize(p)?;
    let s = c.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        Ok(PathBuf::from(format!(r"\\{rest}")))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        Ok(PathBuf::from(rest))
    } else {
        Ok(c)
    }
}

pub fn canon_key(p: &Path) -> anyhow::Result<String> {
    Ok(normalize_canon(p)?.to_string_lossy().to_lowercase())
}

fn is_protected_system_path(key: &str) -> bool {
    let win = util::windows_dir();
    if key.eq_ignore_ascii_case(&win) || util::under(key, &win) {
        return true;
    }
    util::program_files_dirs()
        .iter()
        .any(|d| key.eq_ignore_ascii_case(d) || util::under(key, d))
}

fn is_in_last_scan(key: &str, cfg: &SecretsConfig) -> bool {
    if LAST_SCAN.lock().unwrap().contains(key) {
        return true;
    }
    cfg.last_scan_paths.iter().any(|p| p.eq_ignore_ascii_case(key))
}

/// Validate a file path against the last scan set and system-folder exclusions.
pub fn validate_scanned_path(path: &Path) -> anyhow::Result<(PathBuf, String, SecretsConfig)> {
    let canon = normalize_canon(path)?;
    let key = canon.to_string_lossy().to_lowercase();
    anyhow::ensure!(
        !is_protected_system_path(&key),
        "refusing to touch files in Windows or Program Files"
    );
    let cfg = load_config();
    anyhow::ensure!(
        is_in_last_scan(&key, &cfg),
        "not a file from the last secret scan"
    );
    Ok((canon, key, cfg))
}

/// Fixed drive roots (e.g. `C:\`, `D:\`) on Windows.
fn fixed_drives() -> Vec<PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    const DRIVE_FIXED: u32 = 3;

    let mut out = Vec::new();
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if (mask & (1 << i)) == 0 {
            continue;
        }
        let letter = char::from(b'A' + i as u8);
        let root_str = format!("{letter}:\\");
        let wide: Vec<u16> = root_str.encode_utf16().chain(std::iter::once(0)).collect();
        let dtype = unsafe { GetDriveTypeW(wide.as_ptr()) };
        if dtype == DRIVE_FIXED {
            out.push(PathBuf::from(root_str));
        }
    }
    out
}

/// Default discovery roots: user profile dev/doc folders + top-level dev folders on fixed drives.
pub fn default_roots() -> Vec<String> {
    let mut roots: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_if_exists = |p: PathBuf| {
        if p.is_dir() {
            let s = p.display().to_string();
            let key = s.to_lowercase();
            if seen.insert(key) {
                roots.push(s);
            }
        }
    };

    if let Some(up) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
        for sub in [
            "source",
            "repos",
            "Projects",
            "projects",
            "dev",
            "code",
            "Desktop",
            "Documents",
            "Downloads",
        ] {
            push_if_exists(up.join(sub));
        }
    }

    for drive in fixed_drives() {
        let Ok(rd) = fs::read_dir(&drive) else { continue };
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if name.starts_with("project") || matches!(name.as_str(), "dev" | "src" | "code" | "repos") {
                push_if_exists(p);
            }
        }
    }

    roots
}

pub fn get_roots() -> Vec<String> {
    load_config().roots.unwrap_or_else(default_roots)
}

pub fn set_roots(roots: Vec<String>) -> anyhow::Result<Vec<String>> {
    let mut cfg = load_config();
    let mut clean = Vec::new();
    let mut seen = HashSet::new();
    for r in roots {
        let trimmed = r.trim().trim_end_matches(['\\', '/']).to_string();
        if trimmed.is_empty() {
            continue;
        }
        let norm = if trimmed.len() == 2 && trimmed.ends_with(':') {
            format!("{trimmed}\\")
        } else {
            trimmed
        };
        if seen.insert(norm.to_lowercase()) {
            clean.push(norm);
        }
    }
    cfg.roots = Some(clean.clone());
    save_config(&cfg)?;
    Ok(clean)
}

pub fn ignore_path(path: &str) -> anyhow::Result<()> {
    let (_, key, mut cfg) = validate_scanned_path(Path::new(path.trim()))?;
    if !cfg.ignored.iter().any(|p| p.eq_ignore_ascii_case(&key)) {
        cfg.ignored.push(key);
        save_config(&cfg)?;
    }
    Ok(())
}

fn is_drive_root(dir: &Path) -> bool {
    if dir.parent().is_none() {
        return true;
    }
    let s = dir.to_string_lossy();
    let b = s.as_bytes();
    b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

/// Should directory `name` inside `parent` be skipped during traversal?
pub fn should_skip_dir(parent: &Path, name: &str) -> bool {
    let lower = name.to_lowercase();
    if SKIP_ANYWHERE.contains(&lower.as_str()) {
        return true;
    }
    is_drive_root(parent) && SKIP_AT_DRIVE_ROOT.contains(&lower.as_str())
}

fn is_env_example(lower_name: &str) -> bool {
    matches!(
        lower_name,
        ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
    ) || lower_name.ends_with(".example")
        || lower_name.ends_with(".sample")
        || lower_name.ends_with(".template")
}

/// Classify a candidate project file by name, returning `(kind, is_example)`.
fn classify_project_file(path: &Path) -> Option<(&'static str, bool)> {
    let name = path.file_name()?.to_string_lossy().to_lowercase();
    if name == ".env" || name.starts_with(".env.") {
        return Some(("dotenv", is_env_example(&name)));
    }
    if matches!(name.as_str(), "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa") {
        return Some(("private-key", false));
    }
    if name.ends_with(".pub") {
        return None;
    }
    if name.ends_with(".pem") || name.ends_with(".key") || name.ends_with(".p12") || name.ends_with(".pfx") {
        return Some(("private-key", false));
    }
    if name == "credentials.json" || (name.starts_with("service-account") && name.ends_with(".json")) {
        return Some(("cloud-cred", false));
    }
    if name == "terraform.tfvars" || name == "terraform.tfvars.json" || name.ends_with(".auto.tfvars") {
        return Some(("terraform", false));
    }
    if name.starts_with("secrets.") {
        let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
        if matches!(
            ext.as_str(),
            "json" | "yml" | "yaml" | "toml" | "ini" | "env" | "txt" | "properties" | "conf" | "cfg" | "xml" | ""
        ) {
            return Some(("config", false));
        }
        return None;
    }
    if (name.starts_with("appsettings.") && name.ends_with(".json")) || name == "local.settings.json" {
        return Some(("config", false));
    }
    None
}

/// Well-known user credential files outside project folders.
pub(crate) fn well_known_user_files() -> Vec<(PathBuf, &'static str)> {
    let mut out = Vec::new();
    let up = std::env::var_os("USERPROFILE").map(PathBuf::from);
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);

    if let Some(up) = &up {
        out.push((up.join(r".aws\credentials"), "cloud-cred"));
        out.push((up.join(r".config\gcloud\application_default_credentials.json"), "cloud-cred"));
        out.push((up.join(r".docker\config.json"), "package-token"));
        out.push((up.join(".npmrc"), "package-token"));
        out.push((up.join(".yarnrc.yml"), "package-token"));
        out.push((up.join(".pypirc"), "package-token"));
        out.push((up.join(".git-credentials"), "git-cred"));
        out.push((up.join(r".config\gh\hosts.yml"), "git-cred"));
        out.push((up.join(r".kube\config"), "cloud-cred"));
        out.push((up.join(".netrc"), "git-cred"));
        out.push((up.join("_netrc"), "git-cred"));

        let az = up.join(".azure");
        if az.is_dir() {
            for name in [
                "accessTokens.json",
                "azureProfile.json",
                "service_principal_entries.json",
            ] {
                out.push((az.join(name), "cloud-cred"));
            }
            if let Ok(rd) = fs::read_dir(&az) {
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().to_lowercase();
                    if n.starts_with("msal_token_cache") && e.path().is_file() {
                        out.push((e.path(), "cloud-cred"));
                    }
                }
            }
        }

        let ssh = up.join(".ssh");
        if ssh.is_dir() {
            if let Ok(rd) = fs::read_dir(&ssh) {
                for e in rd.flatten() {
                    let p = e.path();
                    if !p.is_file() {
                        continue;
                    }
                    let n = e.file_name().to_string_lossy().to_lowercase();
                    if n.ends_with(".pub")
                        || n.starts_with("known_hosts")
                        || n == "authorized_keys"
                        || n == "config"
                    {
                        continue;
                    }
                    if matches!(n.as_str(), "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa")
                        || n.ends_with(".pem")
                        || n.ends_with(".key")
                    {
                        out.push((p, "private-key"));
                    }
                }
            }
        }
    }

    if let Some(ad) = &appdata {
        out.push((ad.join(r"gcloud\application_default_credentials.json"), "cloud-cred"));
        out.push((ad.join(r"GitHub CLI\hosts.yml"), "git-cred"));
    }

    out.into_iter().filter(|(p, _)| p.is_file()).collect()
}

/// Nearest ancestor directory containing `.git`, `package.json`, `Cargo.toml`, or `pyproject.toml`,
/// plus the nearest `.git` repository root.
pub fn find_roots(file: &Path) -> (Option<PathBuf>, Option<PathBuf>) {
    let mut proj: Option<PathBuf> = None;
    let mut git_repo: Option<PathBuf> = None;
    let mut cur = file.parent();
    while let Some(dir) = cur {
        let has_git = dir.join(".git").exists();
        if has_git && git_repo.is_none() {
            git_repo = Some(dir.to_path_buf());
        }
        if proj.is_none()
            && (has_git
                || dir.join("package.json").exists()
                || dir.join("Cargo.toml").exists()
                || dir.join("pyproject.toml").exists())
        {
            proj = Some(dir.to_path_buf());
        }
        if proj.is_some() && git_repo.is_some() {
            break;
        }
        cur = dir.parent();
    }
    (proj, git_repo)
}

/// Read text file into zeroizing memory, supporting UTF-8 (with optional BOM), UTF-16 LE, and UTF-16 BE.
pub fn read_sensitive_file(path: &Path) -> Option<SensitiveText> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;

    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let text = String::from_utf16(&units).ok()?;
        return Some(SensitiveText::new(text));
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        let text = String::from_utf16(&units).ok()?;
        return Some(SensitiveText::new(text));
    }

    let utf8_bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    if utf8_bytes.iter().take(512).any(|&b| b == 0) {
        return None;
    }
    let text = std::str::from_utf8(utf8_bytes).ok()?.to_string();
    Some(SensitiveText::new(text))
}

fn inspect_file_contents(path: &Path, kind: &str, is_example: bool, well_known: bool) -> Option<Vec<SecretHit>> {
    let name = path.file_name()?.to_string_lossy().to_lowercase();
    if name.ends_with(".p12") || name.ends_with(".pfx") {
        return Some(vec![SecretHit {
            key_name: path.file_name()?.to_string_lossy().to_string(),
            pattern_id: "pkcs12-bundle".into(),
            pattern_name: "PKCS#12 certificate/key bundle".into(),
            severity: Severity::Medium,
            masked: "••••••••".into(),
        }]);
    }

    let text = read_sensitive_file(path)?;
    let s = text.as_str();
    if s.contains(STUB_MARKER) {
        return None;
    }

    let mut hits = scan_text(s);

    if is_example {
        hits.retain(|h| h.severity >= Severity::Medium);
        return (!hits.is_empty()).then_some(hits);
    }

    if kind == "private-key" {
        return (!hits.is_empty()).then_some(hits);
    }

    if name == "config.json" && path.to_string_lossy().to_lowercase().contains(".docker") {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(s) {
            if let Some(auths) = v.get("auths").and_then(|a| a.as_object()) {
                for (reg, entry) in auths {
                    for field in ["auth", "password", "identitytoken"] {
                        if let Some(val) = entry.get(field).and_then(|x| x.as_str()) {
                            if !val.trim().is_empty() && !is_placeholder(val) {
                                hits.push(SecretHit {
                                    key_name: format!("{reg}.{field}"),
                                    pattern_id: "docker-auth".into(),
                                    pattern_name: "Docker registry inline credential".into(),
                                    severity: Severity::High,
                                    masked: mask_value(val),
                                });
                            }
                        }
                    }
                }
            }
        }
        return (!hits.is_empty()).then_some(hits);
    }

    if name == ".npmrc" || name == ".yarnrc.yml" {
        for line in s.lines() {
            if let Some((k, v)) = parse_kv_line(line) {
                let kl = k.to_lowercase();
                if (kl.contains("_authtoken") || kl.contains("npmauthtoken") || kl.contains("_password"))
                    && !is_placeholder(&v)
                    && hits.iter().all(|h| h.key_name != k)
                {
                    hits.push(SecretHit {
                        key_name: k,
                        pattern_id: "package-auth-token".into(),
                        pattern_name: "Package registry auth token".into(),
                        severity: Severity::High,
                        masked: mask_value(&v),
                    });
                }
            }
        }
        return (!hits.is_empty()).then_some(hits);
    }

    if name == ".git-credentials" || name == ".netrc" || name == "_netrc" {
        for (i, line) in s.lines().enumerate() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if t.contains("://") && t.contains('@') && hits.is_empty() {
                hits.push(SecretHit {
                    key_name: format!("entry:{}", i + 1),
                    pattern_id: "git-credential".into(),
                    pattern_name: "Plaintext git/netrc credential".into(),
                    severity: Severity::High,
                    masked: mask_value(t),
                });
            } else if name.ends_with("netrc") && t.to_lowercase().contains("password") {
                let parts: Vec<&str> = t.split_whitespace().collect();
                if let Some(pos) = parts.iter().position(|p| p.eq_ignore_ascii_case("password")) {
                    if let Some(pw) = parts.get(pos + 1) {
                        if !is_placeholder(pw) {
                            hits.push(SecretHit {
                                key_name: format!("netrc:{}", i + 1),
                                pattern_id: "netrc-password".into(),
                                pattern_name: "Plaintext netrc password".into(),
                                severity: Severity::High,
                                masked: mask_value(pw),
                            });
                        }
                    }
                }
            }
        }
        return (!hits.is_empty()).then_some(hits);
    }

    if name == "hosts.yml" {
        for line in s.lines() {
            if let Some((k, v)) = parse_kv_line(line) {
                if k.eq_ignore_ascii_case("oauth_token") && !is_placeholder(&v) && hits.iter().all(|h| h.key_name != k) {
                    hits.push(SecretHit {
                        key_name: k,
                        pattern_id: "gh-oauth-token".into(),
                        pattern_name: "GitHub CLI OAuth token".into(),
                        severity: Severity::High,
                        masked: mask_value(&v),
                    });
                }
            }
        }
        return (!hits.is_empty()).then_some(hits);
    }

    if path.to_string_lossy().to_lowercase().ends_with(r"\.kube\config") {
        for line in s.lines() {
            if let Some((k, v)) = parse_kv_line(line) {
                let kl = k.to_lowercase();
                if matches!(kl.as_str(), "token" | "client-key-data" | "password")
                    && !is_placeholder(&v)
                    && hits.iter().all(|h| h.key_name != k)
                {
                    hits.push(SecretHit {
                        key_name: k,
                        pattern_id: "kube-credential".into(),
                        pattern_name: "Kubernetes credential".into(),
                        severity: Severity::High,
                        masked: mask_value(&v),
                    });
                }
            }
        }
        return (!hits.is_empty()).then_some(hits);
    }

    if name.starts_with("appsettings.") {
        for line in s.lines() {
            if let Some((k, v)) = parse_kv_line(line) {
                let vl = v.to_lowercase();
                if (vl.contains("password=") || vl.contains("pwd=") || vl.contains("accountkey=") || vl.contains("sharedaccesskey="))
                    && !is_placeholder(&v)
                    && hits.iter().all(|h| h.key_name != k)
                {
                    hits.push(SecretHit {
                        key_name: k,
                        pattern_id: "connection-string".into(),
                        pattern_name: "Connection string with credentials".into(),
                        severity: Severity::Medium,
                        masked: mask_value(&v),
                    });
                }
            }
        }
        return (!hits.is_empty()).then_some(hits);
    }

    if kind == "dotenv" {
        for line in s.lines() {
            if let Some((k, v)) = parse_kv_line(line) {
                if is_secret_key_name(&k) && !is_placeholder(&v) && hits.iter().all(|h| h.key_name != k) {
                    hits.push(SecretHit {
                        key_name: k,
                        pattern_id: "dotenv-secret".into(),
                        pattern_name: "Plaintext .env secret".into(),
                        severity: Severity::Medium,
                        masked: mask_value(&v),
                    });
                }
            }
        }
        return (!hits.is_empty()).then_some(hits);
    }

    if kind == "cloud-cred" || kind == "terraform" || kind == "config" || well_known {
        for line in s.lines() {
            if let Some((k, v)) = parse_kv_line(line) {
                if is_secret_key_name(&k) && !is_placeholder(&v) && hits.iter().all(|h| h.key_name != k) {
                    let sev = if kind == "cloud-cred"
                        && matches!(
                            k.to_lowercase().as_str(),
                            "aws_secret_access_key" | "private_key" | "refresh_token" | "client_secret"
                        ) {
                        Severity::High
                    } else {
                        Severity::Medium
                    };
                    hits.push(SecretHit {
                        key_name: k,
                        pattern_id: "config-secret".into(),
                        pattern_name: "Plaintext credential field".into(),
                        severity: sev,
                        masked: mask_value(&v),
                    });
                }
            }
        }
    }

    (!hits.is_empty()).then_some(hits)
}

/// Batched git tracked / ignored lookup per repo root, bounded by `deadline`.
fn git_states_for_repos(
    entries: &[(PathBuf, Option<PathBuf>)],
    deadline: Instant,
) -> (HashMap<String, (bool, bool)>, bool) {
    let mut by_repo: HashMap<PathBuf, Vec<PathBuf>> = HashMap::new();
    for (file, repo) in entries {
        if let Some(r) = repo {
            by_repo.entry(r.clone()).or_default().push(file.clone());
        }
    }

    let mut result: HashMap<String, (bool, bool)> = HashMap::new();
    let mut hit_budget = false;

    for (repo, files) in by_repo {
        if Instant::now() >= deadline {
            hit_budget = true;
            break;
        }
        let rels: Vec<String> = files
            .iter()
            .filter_map(|f| f.strip_prefix(&repo).ok())
            .map(|r| r.to_string_lossy().replace('\\', "/"))
            .collect();
        if rels.is_empty() {
            continue;
        }

        let mut tracked: HashSet<String> = HashSet::new();
        if let Ok(out) = util::quiet("git")
            .arg("-C")
            .arg(&repo)
            .args(["ls-files", "-z", "--"])
            .args(&rels)
            .output()
        {
            if out.status.success() {
                for chunk in out.stdout.split(|&b| b == 0) {
                    if !chunk.is_empty() {
                        tracked.insert(String::from_utf8_lossy(chunk).to_lowercase());
                    }
                }
            }
        }

        if Instant::now() >= deadline {
            hit_budget = true;
            for f in files {
                if let Ok(rel) = f.strip_prefix(&repo) {
                    let rel_norm = rel.to_string_lossy().replace('\\', "/").to_lowercase();
                    result.insert(f.to_string_lossy().to_lowercase(), (tracked.contains(&rel_norm), false));
                }
            }
            break;
        }

        let mut ignored: HashSet<String> = HashSet::new();
        if let Ok(mut child) = util::quiet("git")
            .arg("-C")
            .arg(&repo)
            .args(["check-ignore", "-z", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                for r in &rels {
                    let _ = stdin.write_all(r.as_bytes());
                    let _ = stdin.write_all(&[0]);
                }
            }
            if let Ok(out) = child.wait_with_output() {
                for chunk in out.stdout.split(|&b| b == 0) {
                    if !chunk.is_empty() {
                        ignored.insert(String::from_utf8_lossy(chunk).to_lowercase());
                    }
                }
            }
        }

        for f in files {
            if let Ok(rel) = f.strip_prefix(&repo) {
                let rel_norm = rel.to_string_lossy().replace('\\', "/").to_lowercase();
                let is_t = tracked.contains(&rel_norm);
                let is_i = !is_t && ignored.contains(&rel_norm);
                result.insert(f.to_string_lossy().to_lowercase(), (is_t, is_i));
            }
        }
    }
    (result, hit_budget)
}

/// Convert a Win32 PSID to its string representation (e.g. `S-1-5-21-...`).
unsafe fn sid_to_string(sid: *mut c_void) -> Option<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;

    if sid.is_null() {
        return None;
    }
    let mut ptr: *mut u16 = std::ptr::null_mut();
    if ConvertSidToStringSidW(sid, &mut ptr) == 0 || ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
    LocalFree(ptr as _);
    Some(s)
}

/// Return the current process user's Windows SID string (e.g. `S-1-5-21-...`).
pub fn current_user_sid_string() -> anyhow::Result<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = std::ptr::null_mut();
        anyhow::ensure!(
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0,
            "OpenProcessToken failed: {}",
            std::io::Error::last_os_error()
        );

        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        let mut buf = vec![0u8; needed.max(64) as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut needed,
        );
        CloseHandle(token);
        anyhow::ensure!(
            ok != 0,
            "GetTokenInformation(TokenUser) failed: {}",
            std::io::Error::last_os_error()
        );

        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        sid_to_string(user.User.Sid).ok_or_else(|| anyhow::anyhow!("ConvertSidToStringSidW failed"))
    }
}

/// Apply a strict user-only DACL (no inheritance, only the current user SID) to a file or folder.
pub fn apply_user_only_dacl(path: &Path) -> anyhow::Result<()> {
    let user_sid = current_user_sid_string()?;
    let user_grant = format!("*{user_sid}:F");
    let out = util::quiet("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &user_grant])
        .output()?;
    anyhow::ensure!(
        out.status.success(),
        "icacls user-only DACL failed: {}{}",
        String::from_utf8_lossy(&out.stdout).trim(),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

fn sid_friendly_name(sid: &str) -> String {
    match sid {
        "S-1-1-0" => "Everyone".into(),
        "S-1-5-11" => "Authenticated Users".into(),
        "S-1-5-32-545" => "Users".into(),
        "S-1-5-32-546" => "Guests".into(),
        other => other.to_string(),
    }
}

/// Inspect a file's Windows DACL using Win32 security APIs and SIDs (locale-independent).
pub fn inspect_acl(path: &Path, user_sid: &str, has_backup: bool) -> AclInfo {
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        AclSizeInformation, GetAce, GetAclInformation, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
    };

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const INHERITED_ACE_FLAG: u8 = 0x10;

    let wide: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut p_dacl: *mut ACL = std::ptr::null_mut();
        let mut p_sd: *mut c_void = std::ptr::null_mut();
        let rc = GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut p_dacl,
            std::ptr::null_mut(),
            &mut p_sd,
        );
        if rc != ERROR_SUCCESS {
            return AclInfo {
                state: AclState::Unknown,
                detail: format!("Win32 GetNamedSecurityInfoW error {rc}"),
                can_undo: has_backup,
            };
        }

        struct SdGuard(*mut c_void);
        impl Drop for SdGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe { LocalFree(self.0) };
                }
            }
        }
        let _guard = SdGuard(p_sd);

        if p_dacl.is_null() {
            return AclInfo {
                state: AclState::Broad,
                detail: "Null DACL (Everyone has full access)".into(),
                can_undo: has_backup,
            };
        }

        let mut size_info = ACL_SIZE_INFORMATION {
            AceCount: 0,
            AclBytesInUse: 0,
            AclBytesFree: 0,
        };
        if GetAclInformation(
            p_dacl,
            &mut size_info as *mut _ as *mut c_void,
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        ) == 0
        {
            return AclInfo {
                state: AclState::Unknown,
                detail: "Could not read DACL info".into(),
                can_undo: has_backup,
            };
        }

        let mut inherited = false;
        let mut broad_sids: Vec<String> = Vec::new();
        let mut ace_count = 0usize;

        for i in 0..size_info.AceCount {
            let mut p_ace: *mut c_void = std::ptr::null_mut();
            if GetAce(p_dacl, i, &mut p_ace) == 0 || p_ace.is_null() {
                continue;
            }
            let header = &*(p_ace as *const ACE_HEADER);
            if (header.AceFlags & INHERITED_ACE_FLAG) != 0 {
                inherited = true;
            }
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE {
                continue;
            }
            ace_count += 1;
            let ace = &*(p_ace as *const ACCESS_ALLOWED_ACE);
            let psid = &ace.SidStart as *const u32 as *mut c_void;
            let Some(sid) = sid_to_string(psid) else { continue };

            let allowed = sid == "S-1-5-18"
                || sid == "S-1-5-32-544"
                || sid == "S-1-3-0"
                || (!user_sid.is_empty() && sid.eq_ignore_ascii_case(user_sid));
            if !allowed {
                let label = sid_friendly_name(&sid);
                if !broad_sids.contains(&label) {
                    broad_sids.push(label);
                }
            }
        }

        if ace_count == 0 {
            return AclInfo {
                state: AclState::Unknown,
                detail: "No allow ACE entries in DACL".into(),
                can_undo: has_backup,
            };
        }

        if !broad_sids.is_empty() {
            AclInfo {
                state: AclState::Broad,
                detail: format!("Accessible to {}", broad_sids.join(", ")),
                can_undo: has_backup,
            }
        } else if inherited {
            AclInfo {
                state: AclState::Inherited,
                detail: "Same permissions as its folder: you, SYSTEM and Administrators".into(),
                can_undo: has_backup,
            }
        } else {
            AclInfo {
                state: AclState::Restricted,
                detail: "Restricted to you, SYSTEM, and Administrators (inheritance disabled)".into(),
                can_undo: has_backup,
            }
        }
    }
}

/// Restrict a file's ACL to the current user SID + SYSTEM + Administrators only, backing up the old ACL first.
pub fn restrict_file(path: &Path) -> anyhow::Result<AclInfo> {
    anyhow::ensure!(path.is_file(), "file not found: {}", path.display());
    let (canon, key, mut cfg) = validate_scanned_path(path)?;

    let acl_dir = store::data_dir().join("secrets-acl");
    fs::create_dir_all(&acl_dir)?;
    let bak = acl_dir.join(format!("{:016x}.acl", store::text_hash(&key)));
    if !bak.exists() {
        let save_out = util::quiet("icacls")
            .arg(&canon)
            .arg("/save")
            .arg(&bak)
            .output()?;
        anyhow::ensure!(
            save_out.status.success(),
            "ACL backup failed: {}",
            String::from_utf8_lossy(&save_out.stderr).trim()
        );
    }
    cfg.acl_backups.insert(key, bak.display().to_string());
    save_config(&cfg)?;

    let user_sid = current_user_sid_string()?;
    let user_grant = format!("*{user_sid}:F");
    let out = util::quiet("icacls")
        .arg(&canon)
        .args(["/inheritance:r", "/grant:r", &user_grant, "*S-1-5-18:F", "*S-1-5-32-544:F"])
        .output()?;
    anyhow::ensure!(
        out.status.success(),
        "icacls restrict failed: {}{}",
        String::from_utf8_lossy(&out.stdout).trim(),
        String::from_utf8_lossy(&out.stderr).trim()
    );

    Ok(inspect_acl(&canon, &user_sid, true))
}

/// Restore a previously restricted file's ACL (via `icacls /restore` checked by exit code, falling back to `/reset`).
pub fn unrestrict_file(path: &Path) -> anyhow::Result<AclInfo> {
    anyhow::ensure!(path.is_file(), "file not found: {}", path.display());
    let canon = normalize_canon(path)?;
    let key = canon.to_string_lossy().to_lowercase();
    anyhow::ensure!(
        !is_protected_system_path(&key),
        "refusing to touch files in Windows or Program Files"
    );
    let mut cfg = load_config();
    anyhow::ensure!(
        is_in_last_scan(&key, &cfg) || cfg.acl_backups.contains_key(&key),
        "not a file from the last secret scan"
    );

    let mut restored = false;
    if let Some(bak_str) = cfg.acl_backups.get(&key).cloned() {
        let bak = PathBuf::from(&bak_str);
        if bak.is_file() {
            if let Some(parent) = canon.parent() {
                if let Ok(out) = util::quiet("icacls").arg(parent).arg("/restore").arg(&bak).output() {
                    if out.status.success() {
                        restored = true;
                    }
                }
            }
        }
    }

    if !restored {
        let out = util::quiet("icacls").arg(&canon).arg("/reset").output()?;
        anyhow::ensure!(
            out.status.success(),
            "icacls restore/reset failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    cfg.acl_backups.remove(&key);
    save_config(&cfg)?;
    let user_sid = current_user_sid_string().unwrap_or_default();
    Ok(inspect_acl(&canon, &user_sid, false))
}

/// Walk configured roots and well-known user credential locations.
pub fn scan(override_roots: Option<Vec<String>>) -> SecretScan {
    scan_with_options(override_roots, DEFAULT_BUDGET, true, false)
}

/// Scan with an explicit time budget, optional persistence/event logging, and optional ACL skip.
pub fn scan_with_options(
    override_roots: Option<Vec<String>>,
    budget: Duration,
    log_event: bool,
    skip_acl: bool,
) -> SecretScan {
    let started = Instant::now();
    let deadline = started + budget;
    let cfg = load_config();
    let is_override = override_roots.is_some();
    let roots = override_roots.unwrap_or_else(get_roots);
    // Ignored paths plus ClickGuard's own decoy files (bait, not real secrets; reading them from
    // a ClickGuard scan must not look like a finding).
    let ignored_set: HashSet<String> = cfg
        .ignored
        .iter()
        .map(|s| s.to_lowercase())
        .chain(cfg.decoys.iter().map(|d| d.path.to_lowercase()))
        .collect();

    let mut candidates: Vec<(PathBuf, &'static str, bool, bool)> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut partial = false;

    if !is_override {
        for (p, kind) in well_known_user_files() {
            let key = p.to_string_lossy().to_lowercase();
            if !ignored_set.contains(&key) && seen_paths.insert(key) {
                candidates.push((p, kind, false, true));
            }
        }
    }

    for root in &roots {
        if Instant::now() >= deadline {
            partial = true;
            break;
        }
        let root_path = PathBuf::from(root);
        if !root_path.is_dir() {
            continue;
        }
        let mut stack: Vec<(PathBuf, usize)> = vec![(root_path, 0)];
        while let Some((dir, depth)) = stack.pop() {
            if Instant::now() >= deadline {
                partial = true;
                break;
            }
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for entry in rd.flatten() {
                let Ok(ft) = entry.file_type() else { continue };
                if ft.is_symlink() {
                    continue;
                }
                let p = entry.path();
                if ft.is_dir() {
                    if depth < MAX_DEPTH {
                        let name = entry.file_name().to_string_lossy().to_string();
                        if !should_skip_dir(&dir, &name) {
                            stack.push((p, depth + 1));
                        }
                    }
                    continue;
                }
                if !ft.is_file() {
                    continue;
                }
                if let Some((kind, is_example)) = classify_project_file(&p) {
                    let key = p.to_string_lossy().to_lowercase();
                    if !ignored_set.contains(&key) && seen_paths.insert(key) {
                        candidates.push((p, kind, is_example, false));
                    }
                }
            }
        }
    }

    struct RawFound {
        path: PathBuf,
        kind: &'static str,
        well_known: bool,
        proj_root: Option<PathBuf>,
        git_repo: Option<PathBuf>,
        secrets: Vec<SecretHit>,
        modified: Option<String>,
    }

    let mut found = Vec::new();
    for (p, kind, is_example, well_known) in candidates {
        if Instant::now() >= deadline {
            partial = true;
            break;
        }
        let Some(secrets) = inspect_file_contents(&p, kind, is_example, well_known) else {
            continue;
        };
        let (proj_root, git_repo) = if well_known {
            (None, None)
        } else {
            find_roots(&p)
        };
        let modified = fs::metadata(&p)
            .and_then(|m| m.modified())
            .ok()
            .map(|st| DateTime::<Local>::from(st).to_rfc3339());
        found.push(RawFound {
            path: p,
            kind,
            well_known,
            proj_root,
            git_repo,
            secrets,
            modified,
        });
    }

    // Batched git checks bounded by total deadline.
    let repo_pairs: Vec<(PathBuf, Option<PathBuf>)> = found
        .iter()
        .map(|f| (f.path.clone(), f.git_repo.clone()))
        .collect();
    let (git_map, git_partial) = if Instant::now() >= deadline {
        (HashMap::new(), !repo_pairs.iter().all(|(_, r)| r.is_none()))
    } else {
        git_states_for_repos(&repo_pairs, deadline)
    };
    if git_partial {
        partial = true;
    }

    // Bounded (<= 8 concurrent) Win32 ACL checks, bounded by total deadline.
    let user_sid = current_user_sid_string().unwrap_or_default();
    let acl_partial = std::sync::atomic::AtomicBool::new(false);
    let acls: Vec<AclInfo> = if skip_acl || found.is_empty() {
        found
            .iter()
            .map(|f| AclInfo {
                state: AclState::Unknown,
                detail: "ACL check skipped".into(),
                can_undo: cfg.acl_backups.contains_key(&f.path.to_string_lossy().to_lowercase()),
            })
            .collect()
    } else {
        let chunk_size = found.len().div_ceil(MAX_ACL_WORKERS).max(1);
        std::thread::scope(|scope| {
            let handles: Vec<_> = found
                .chunks(chunk_size)
                .map(|chunk| {
                    let uid = &user_sid;
                    let backups = &cfg.acl_backups;
                    let ap = &acl_partial;
                    scope.spawn(move || {
                        chunk
                            .iter()
                            .map(|f| {
                                let has_bak = backups.contains_key(&f.path.to_string_lossy().to_lowercase());
                                if Instant::now() >= deadline {
                                    ap.store(true, std::sync::atomic::Ordering::Relaxed);
                                    return AclInfo {
                                        state: AclState::Unknown,
                                        detail: "Skipped (time budget reached)".into(),
                                        can_undo: has_bak,
                                    };
                                }
                                inspect_acl(&f.path, uid, has_bak)
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap_or_default())
                .collect()
        })
    };
    if acl_partial.load(std::sync::atomic::Ordering::Relaxed) {
        partial = true;
    }

    let mut files: Vec<SecretFile> = found
        .into_iter()
        .zip(acls)
        .map(|(f, acl)| {
            let path_str = f.path.display().to_string();
            let path_key = path_str.to_lowercase();
            let (git_tracked, git_ignored) = git_map.get(&path_key).copied().unwrap_or((false, false));
            let git_state = if git_tracked {
                GitState::Tracked
            } else if git_ignored {
                GitState::Ignored
            } else if f.git_repo.is_some() && !git_partial {
                GitState::Unignored
            } else {
                GitState::NotGit
            };

            let max_hit_sev = f.secrets.iter().map(|h| h.severity).max().unwrap_or(Severity::Medium);
            let risk = if git_tracked && max_hit_sev >= Severity::Medium {
                Severity::Critical
            } else if max_hit_sev >= Severity::High {
                Severity::High
            } else {
                Severity::Medium
            };

            let project_name = if f.well_known {
                "User credentials".into()
            } else {
                f.proj_root
                    .as_ref()
                    .and_then(|r| r.file_name())
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| {
                        f.path
                            .parent()
                            .and_then(|d| d.file_name())
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "Standalone".into())
                    })
            };

            SecretFile {
                path: path_str,
                project_root: f.proj_root.map(|r| r.display().to_string()),
                project_name,
                kind: f.kind.to_string(),
                secrets: f.secrets,
                git_tracked,
                git_ignored,
                git_state,
                modified: f.modified,
                acl,
                risk,
            }
        })
        .collect();

    files.sort_by(|a, b| b.risk.cmp(&a.risk).then_with(|| a.path.cmp(&b.path)));

    let scan_keys: Vec<String> = files
        .iter()
        .map(|f| canon_key(Path::new(&f.path)).unwrap_or_else(|_| f.path.to_lowercase()))
        .collect();
    {
        let mut last = LAST_SCAN.lock().unwrap();
        last.clear();
        for k in &scan_keys {
            last.insert(k.clone());
        }
    }

    let critical = files.iter().filter(|f| f.risk == Severity::Critical).count();
    let high = files.iter().filter(|f| f.risk == Severity::High).count();
    let medium = files.iter().filter(|f| f.risk == Severity::Medium).count();
    let total = files.len();
    let now = Local::now().to_rfc3339();
    let cached = CachedSecretScan {
        scanned_at: now.clone(),
        partial,
        files: files
            .iter()
            .map(|f| CachedSecretFile {
                path: f.path.clone(),
                project_name: f.project_name.clone(),
                kind: f.kind.clone(),
                key_names: f.secrets.iter().map(|s| s.key_name.clone()).collect(),
                git_tracked: f.git_tracked,
                risk: f.risk,
            })
            .collect(),
    };

    if log_event {
        let mut cfg_mut = load_config();
        cfg_mut.last_scan_at = Some(now.clone());
        cfg_mut.last_scan_paths = scan_keys;
        cfg_mut.last_scan = Some(cached);
        let _ = save_config(&cfg_mut);

        let sev = if total > 0 { Severity::Medium } else { Severity::Low };
        store::log_event_meta(
            "secrets",
            sev,
            &format!("Secret scan found {total} plaintext file(s) ({critical} critical, {high} high, {medium} medium)"),
            &format!("roots: {}{}", roots.len(), if partial { " (partial)" } else { "" }),
            EventMeta {
                kind: Some("secret-scan".into()),
                target: Some(format!("{total} file(s)")),
                ..Default::default()
            },
        );
    }

    let protected_projects = count_vault_projects();

    SecretScan {
        files,
        total,
        critical,
        high,
        medium,
        protected_projects,
        roots,
        partial,
        scanned_at: now,
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

fn count_vault_projects() -> usize {
    let dir = store::data_dir().join("vault");
    let Ok(rd) = fs::read_dir(dir) else { return 0 };
    rd.flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "cgv"))
        .count()
}

/// Used by `scan.rs`: reuse cached discovery scan if under 24 h old, else run a bounded 5 s ACL-skipped scan.
pub fn cached_or_scan_for_system_scan() -> CachedSecretScan {
    let cfg = load_config();
    if let Some(cached) = cfg.last_scan {
        if let Ok(dt) = DateTime::parse_from_rfc3339(&cached.scanned_at) {
            if Local::now().signed_duration_since(dt.with_timezone(&Local)) < chrono::Duration::hours(24) {
                return cached;
            }
        }
    }
    let fresh = scan_with_options(None, Duration::from_secs(5), false, true);
    CachedSecretScan {
        scanned_at: fresh.scanned_at,
        partial: fresh.partial,
        files: fresh
            .files
            .into_iter()
            .map(|f| CachedSecretFile {
                path: f.path,
                project_name: f.project_name,
                kind: f.kind,
                key_names: f.secrets.into_iter().map(|s| s.key_name).collect(),
                git_tracked: f.git_tracked,
                risk: f.risk,
            })
            .collect(),
    }
}

pub fn run_cli(json: bool, roots: Vec<String>, staged: bool) -> anyhow::Result<()> {
    if staged {
        return run_staged_cli(json);
    }
    let override_roots = (!roots.is_empty()).then_some(roots);
    let report = scan(override_roots);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    if report.files.is_empty() {
        println!("No plaintext secret files found across {} root(s).", report.roots.len());
        return Ok(());
    }
    for f in &report.files {
        let keys: Vec<&str> = f.secrets.iter().map(|s| s.key_name.as_str()).take(4).collect();
        let git_lbl = match f.git_state {
            GitState::Tracked => "git:TRACKED",
            GitState::Ignored => "git:ignored",
            GitState::Unignored => "git:unignored",
            GitState::NotGit => "not-git",
        };
        let acl_lbl = match f.acl.state {
            AclState::Broad => "acl:broad",
            AclState::Inherited => "acl:inherited",
            AclState::Restricted => "acl:restricted",
            AclState::Unknown => "acl:unknown",
        };
        println!("[{:<8}] {} ({})", f.risk, f.path, f.kind);
        println!(
            "           project: {}  |  {git_lbl}  |  {acl_lbl}  |  {} key(s): {}",
            f.project_name,
            f.secrets.len(),
            keys.join(", ")
        );
    }
    println!(
        "\n{} file(s) ({} critical, {} high, {} medium){} in {} ms.",
        report.total,
        report.critical,
        report.high,
        report.medium,
        if report.partial { " [partial]" } else { "" },
        report.duration_ms
    );
    Ok(())
}

fn decode_sensitive_bytes(bytes: &[u8]) -> Option<SensitiveText> {
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return None;
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16(&units).ok().map(SensitiveText::new);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16(&units).ok().map(SensitiveText::new);
    }
    let utf8 = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if utf8.iter().take(512).any(|&b| b == 0) {
        return None;
    }
    std::str::from_utf8(utf8).ok().map(|s| SensitiveText::new(s.to_string()))
}

#[derive(Debug, Serialize)]
pub struct StagedFinding {
    pub file: String,
    pub hits: Vec<SecretHit>,
}

pub fn scan_staged_in_repo(repo: &Path) -> anyhow::Result<Vec<StagedFinding>> {
    let out = util::quiet("git")
        .arg("-C")
        .arg(repo)
        .args(["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"])
        .output()?;
    anyhow::ensure!(out.status.success(), "git diff --cached failed");

    let mut findings = Vec::new();
    for chunk in out.stdout.split(|&b| b == 0) {
        if chunk.is_empty() {
            continue;
        }
        let rel = String::from_utf8_lossy(chunk).to_string();
        let spec = format!(":{rel}");
        let show = util::quiet("git").arg("-C").arg(repo).args(["show", &spec]).output()?;
        if !show.status.success() {
            continue;
        }
        let Some(text) = decode_sensitive_bytes(&show.stdout) else { continue };
        if text.as_str().contains(STUB_MARKER) {
            continue;
        }
        let mut hits = scan_text(text.as_str());
        let lower_name = Path::new(&rel)
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let min_sev = if is_env_example(&lower_name) {
            Severity::High
        } else {
            Severity::Medium
        };
        hits.retain(|h| h.severity >= min_sev);
        if !hits.is_empty() {
            findings.push(StagedFinding { file: rel, hits });
        }
    }
    Ok(findings)
}

fn run_staged_cli(json: bool) -> anyhow::Result<()> {
    let top = util::quiet("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()?;
    anyhow::ensure!(top.status.success(), "not inside a Git repository");
    let repo = PathBuf::from(String::from_utf8_lossy(&top.stdout).trim());
    let findings = scan_staged_in_repo(&repo)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&findings)?);
    } else if !findings.is_empty() {
        for f in &findings {
            println!("[BLOCKED] {}", f.file);
            for h in &f.hits {
                println!("  {:<8} {} ({})  {}", h.severity, h.key_name, h.pattern_name, h.masked);
            }
        }
        eprintln!("\nCommit blocked: staged files contain live secret patterns.");
        eprintln!("Remove the secret or bypass with: git commit --no-verify");
    }
    if !findings.is_empty() {
        std::process::exit(1);
    }
    Ok(())
}

const HOOK_MARKER: &str = "# ClickGuard Secrets pre-commit hook";

pub fn hook_command(action: &str) -> anyhow::Result<()> {
    let top = util::quiet("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()?;
    anyhow::ensure!(top.status.success(), "not inside a Git repository");
    let repo = PathBuf::from(String::from_utf8_lossy(&top.stdout).trim());
    let hook_path = repo.join(".git").join("hooks").join("pre-commit");

    match action {
        "install" => {
            if hook_path.exists() {
                let existing = fs::read_to_string(&hook_path).unwrap_or_default();
                anyhow::ensure!(
                    existing.contains(HOOK_MARKER),
                    "a custom pre-commit hook already exists at {}",
                    hook_path.display()
                );
            }
            if let Some(parent) = hook_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let exe = std::env::current_exe()
                .ok()
                .map(|p| p.display().to_string().replace('\\', "/"))
                .unwrap_or_else(|| "clickguard".into());
            let script = format!(
                "#!/bin/sh\n{HOOK_MARKER}\n\"{exe}\" secrets scan --staged\n"
            );
            fs::write(&hook_path, script)?;
            println!("Installed pre-commit hook at {}", hook_path.display());
            println!("Commits containing live secrets will be blocked (bypass with: git commit --no-verify).");
        }
        "remove" => {
            if hook_path.exists() {
                let existing = fs::read_to_string(&hook_path).unwrap_or_default();
                anyhow::ensure!(
                    existing.contains(HOOK_MARKER),
                    "hook at {} was not installed by ClickGuard",
                    hook_path.display()
                );
                fs::remove_file(&hook_path)?;
                println!("Removed ClickGuard pre-commit hook.");
            } else {
                println!("No pre-commit hook installed.");
            }
        }
        _ => {
            let installed = hook_path
                .exists()
                && fs::read_to_string(&hook_path)
                    .map(|s| s.contains(HOOK_MARKER))
                    .unwrap_or(false);
            println!(
                "pre-commit hook: {} ({})",
                if installed { "installed" } else { "not installed" },
                hook_path.display()
            );
        }
    }
    Ok(())
}

/// Parse `git log -p --no-color` output into masked git-history secret findings.
pub fn parse_git_log_patch(repo_root: &Path, patch: &str) -> Vec<GitHistoryFinding> {
    let mut findings = Vec::new();
    let mut seen: HashSet<(String, String, String, String)> = HashSet::new();
    let repo_s = repo_root.display().to_string();
    let mut cur_commit = String::new();
    let mut cur_date = String::new();
    let mut cur_file = String::new();

    for line in patch.lines() {
        if let Some(rest) = line.strip_prefix("commit ") {
            let hash = rest.split_whitespace().next().unwrap_or("");
            if hash.len() >= 7 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
                cur_commit = hash.chars().take(12).collect();
                cur_date.clear();
                cur_file.clear();
                continue;
            }
        }
        if let Some(rest) = line.strip_prefix("Date:") {
            if cur_date.is_empty() {
                cur_date = rest.trim().to_string();
                continue;
            }
        }
        if let Some(f) = line.strip_prefix("+++ b/") {
            cur_file = f.trim().to_string();
            continue;
        }
        if let Some(added) = line.strip_prefix('+') {
            if line.starts_with("+++") || cur_file.is_empty() {
                continue;
            }
            for hit in scan_text(added) {
                if hit.severity < Severity::Medium {
                    continue;
                }
                let dedup = (
                    cur_commit.clone(),
                    cur_file.clone(),
                    hit.key_name.clone(),
                    hit.masked.clone(),
                );
                if seen.insert(dedup) {
                    findings.push(GitHistoryFinding {
                        repo_root: repo_s.clone(),
                        commit: cur_commit.clone(),
                        date: cur_date.clone(),
                        file: cur_file.clone(),
                        key_name: hit.key_name,
                        pattern_name: hit.pattern_name,
                        severity: hit.severity,
                        masked: hit.masked,
                    });
                }
            }
        }
    }
    findings
}

fn collect_git_repos(dir: &Path, depth: usize, out: &mut Vec<PathBuf>, deadline: Instant) {
    if depth > 4 || Instant::now() >= deadline || out.len() >= 32 {
        return;
    }
    if dir.join(".git").exists() {
        out.push(dir.to_path_buf());
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if should_skip_dir(dir, name) {
            continue;
        }
        collect_git_repos(&p, depth + 1, out, deadline);
    }
}

/// Bounded scan of Git commit history (`git log -p -n 500 --since=2.years`) across discovered repos.
pub fn scan_git_history(roots_override: Option<Vec<String>>, budget_secs: u64) -> Vec<GitHistoryFinding> {
    let deadline = Instant::now() + Duration::from_secs(budget_secs.clamp(3, 60));
    let roots: Vec<PathBuf> = roots_override
        .unwrap_or_else(get_roots)
        .into_iter()
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .collect();
    let mut repos = Vec::new();
    for r in roots {
        collect_git_repos(&r, 0, &mut repos, deadline);
    }
    let mut all = Vec::new();
    for repo in repos {
        if Instant::now() >= deadline {
            break;
        }
        let Ok(out) = util::quiet("git")
            .args([
                "-C",
                &repo.display().to_string(),
                "log",
                "-p",
                "--no-color",
                "-n",
                "500",
                "--since=2.years",
            ])
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        all.extend(parse_git_log_patch(&repo, &text));
    }
    let mut cfg = load_config();
    cfg.git_history = all.clone();
    let _ = save_config(&cfg);
    all
}

pub fn cached_git_history() -> Vec<GitHistoryFinding> {
    load_config().git_history
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("cg-sec-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn skips_node_modules_and_handles_env_example() {
        let _lk = TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = temp_dir("discover");
        let nm = root.join("node_modules").join("pkg");
        fs::create_dir_all(&nm).unwrap();
        let gh = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0".repeat(2));
        fs::write(nm.join(".env"), format!("GITHUB_TOKEN={gh}\n")).unwrap();

        fs::write(
            root.join(".env.example"),
            "GITHUB_TOKEN=your-key-here\nAPI_SECRET=changeme\nDB_URL=${DATABASE_URL}\n",
        )
        .unwrap();

        let sub = root.join("subapp");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join(".env.example"), format!("GITHUB_TOKEN={gh}\n")).unwrap();
        fs::write(sub.join(".env"), "DEMO_KEY=super_secret_demo_val_12345\n").unwrap();

        let res = scan_with_options(
            Some(vec![root.display().to_string()]),
            Duration::from_secs(10),
            false,
            true,
        );
        let paths: Vec<String> = res.files.iter().map(|f| f.path.to_lowercase()).collect();

        assert!(!paths.iter().any(|p| p.contains("node_modules")), "node_modules should be skipped: {paths:?}");
        assert!(
            !paths.iter().any(|p| p == &root.join(".env.example").display().to_string().to_lowercase()),
            "placeholder .env.example should be skipped"
        );
        assert!(paths.iter().any(|p| p.ends_with(r"subapp\.env.example")), "real secret in .env.example should be reported");
        assert!(paths.iter().any(|p| p.ends_with(r"subapp\.env")), ".env should be reported");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn skip_dir_names_respects_drive_root() {
        let _lk = TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert!(should_skip_dir(Path::new(r"D:\proj"), "node_modules"));
        assert!(should_skip_dir(Path::new(r"D:\proj"), ".git"));
        assert!(should_skip_dir(Path::new(r"D:\proj"), "Target"));
        assert!(should_skip_dir(Path::new(r"D:\proj"), "__pycache__"));
        assert!(!should_skip_dir(Path::new(r"D:\proj"), "src"));
        assert!(should_skip_dir(Path::new(r"C:\"), "Windows"));
        assert!(should_skip_dir(Path::new(r"C:\"), "Program Files"));
        assert!(!should_skip_dir(Path::new(r"D:\proj"), "windows"));

        let root = temp_dir("winfolder");
        let win_sub = root.join("proj").join("windows");
        fs::create_dir_all(&win_sub).unwrap();
        fs::write(win_sub.join(".env"), "DEMO_KEY=super_secret_demo_val_12345\n").unwrap();
        let res = scan_with_options(
            Some(vec![root.display().to_string()]),
            Duration::from_secs(10),
            false,
            true,
        );
        assert!(res.files.iter().any(|f| f.path.to_lowercase().ends_with(r"proj\windows\.env")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn utf16_le_env_is_detected() {
        let _lk = TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = temp_dir("utf16");
        let env_path = root.join(".env");
        let content = "DEMO_KEY=utf16_secret_value_123456\r\n";
        let mut bytes = vec![0xFFu8, 0xFE];
        for u in content.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(&env_path, &bytes).unwrap();

        let res = scan_with_options(
            Some(vec![root.display().to_string()]),
            Duration::from_secs(10),
            false,
            true,
        );
        assert_eq!(res.files.len(), 1);
        assert_eq!(res.files[0].secrets[0].key_name, "DEMO_KEY");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn acl_ops_enforce_scan_set_and_system_exclusions() {
        let _lk = TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg_file = config_path();
        let orig_cfg = fs::read(&cfg_file).ok();

        let root = temp_dir("acl-guard");
        let scanned_env = root.join(".env");
        fs::write(&scanned_env, "DEMO_KEY=super_secret_demo_val_12345\n").unwrap();

        let other_dir = temp_dir("acl-outside");
        let outside = other_dir.join(".env");
        fs::write(&outside, "DEMO_KEY=other_secret_demo_val_12345\n").unwrap();

        let _ = scan_with_options(
            Some(vec![root.display().to_string()]),
            Duration::from_secs(10),
            false,
            true,
        );

        // 1. Path outside the scan set is refused.
        assert!(restrict_file(&outside).is_err());
        assert!(unrestrict_file(&outside).is_err());
        assert!(ignore_path(&outside.display().to_string()).is_err());

        // 2. C:\Windows\win.ini is refused even if injected into LAST_SCAN.
        let win_ini = PathBuf::from(r"C:\Windows\win.ini");
        if win_ini.exists() {
            if let Ok(k) = canon_key(&win_ini) {
                LAST_SCAN.lock().unwrap().insert(k);
            }
            assert!(restrict_file(&win_ini).is_err());
            assert!(unrestrict_file(&win_ini).is_err());
            assert!(ignore_path(&win_ini.display().to_string()).is_err());
        }

        // 3. Scanned temp file is accepted (restrict + unrestrict).
        let acl_after = restrict_file(&scanned_env).expect("scanned file should restrict");
        assert_eq!(acl_after.state, AclState::Restricted);
        let restored = unrestrict_file(&scanned_env).expect("scanned file should unrestrict");
        assert_ne!(restored.state, AclState::Restricted);

        if let Ok(k) = canon_key(&scanned_env) {
            let bak = store::data_dir().join("secrets-acl").join(format!("{:016x}.acl", store::text_hash(&k)));
            let _ = fs::remove_file(bak);
        }
        match orig_cfg {
            Some(b) => { let _ = fs::write(&cfg_file, b); }
            None => { let _ = fs::remove_file(&cfg_file); }
        }
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&other_dir);
    }

    #[test]
    fn parse_git_log_patch_extracts_masked_leaked_key() {
        let gh = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0".repeat(2));
        let patch = format!(
            "commit 0123456789abcdef0123456789abcdef01234567\n\
             Author: Test <test@example.invalid>\n\
             Date:   Mon Dec 16 12:00:00 2026 +0000\n\
             \n\
                 add env\n\
             \n\
             diff --git a/.env b/.env\n\
             --- /dev/null\n\
             +++ b/.env\n\
             @@ -0,0 +1,2 @@\n\
             +GITHUB_TOKEN={gh}\n\
             +APP_ENV=prod\n"
        );
        let findings = parse_git_log_patch(Path::new(r"D:\Project\demo"), &patch);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].commit, "0123456789ab");
        assert_eq!(findings[0].file, ".env");
        assert_eq!(findings[0].key_name, "GITHUB_TOKEN");
        assert!(!findings[0].masked.contains(&gh));
    }
}
