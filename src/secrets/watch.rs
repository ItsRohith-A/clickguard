//! Secret-file watch: decoy (honeytoken) files, read-tripwire target collection,
//! reader policy, 60-second stealer sweep detection, and Watch status.

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::rules::Severity;
use crate::secrets::discover::{self, well_known_user_files, DecoyFile};
use crate::secrets::vault;
use crate::store::{self, EventMeta};
use crate::tripwire::{self, Target, TargetKind};
use crate::{firewall, guard, harden, net, procwatch, util};

const SWEEP_WINDOW: Duration = Duration::from_secs(60);
const MAX_SECRET_TARGETS: usize = 200;

const SYSTEM_READERS: &[&str] = &[
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "vssvc.exe",
    "wbengine.exe",
];

const KERNEL_READERS: &[&str] = &["system", "registry"];

/// Cloud-sync and backup clients read every file in synced folders (decoys in Documents too).
/// Signed copies are never alerted on or killed.
const SYNC_BACKUP_READERS: &[(&str, &[&str])] = &[
    ("onedrive.exe", &["microsoft"]),
    ("filecoauth.exe", &["microsoft"]),
    ("dropbox.exe", &["dropbox"]),
    ("googledrivefs.exe", &["google"]),
    ("icloudservices.exe", &["apple"]),
    ("icloudckks.exe", &["apple"]),
    ("backblaze.exe", &["backblaze"]),
    ("bzfilelist.exe", &["backblaze"]),
    ("bztransmit.exe", &["backblaze"]),
    ("veeam.endpoint.service.exe", &["veeam"]),
    ("macrium.exe", &["paramount"]),
    ("reflectbin.exe", &["paramount"]),
];

const TRUSTED_DEV_TOOLS: &[(&str, &[&str])] = &[
    ("code.exe", &["microsoft"]),
    ("devenv.exe", &["microsoft"]),
    ("msbuild.exe", &["microsoft"]),
    ("idea64.exe", &["jetbrains"]),
    ("pycharm64.exe", &["jetbrains"]),
    ("webstorm64.exe", &["jetbrains"]),
    ("rider64.exe", &["jetbrains"]),
    ("goland64.exe", &["jetbrains"]),
    ("clion64.exe", &["jetbrains"]),
    ("rustrover64.exe", &["jetbrains"]),
    ("notepad++.exe", &["notepad++"]),
    ("git.exe", &["git", "johannes schindelin"]),
    ("sh.exe", &["git", "johannes schindelin"]),
    ("bash.exe", &["git", "johannes schindelin"]),
    ("node.exe", &["openjs", "node.js"]),
    ("python.exe", &["python software"]),
    ("python3.exe", &["python software"]),
    ("pythonw.exe", &["python software"]),
    ("cargo.exe", &["rust"]),
    ("docker.exe", &["docker"]),
    ("com.docker.backend.exe", &["docker"]),
    ("aws.exe", &["amazon"]),
    ("az.exe", &["microsoft"]),
    ("gh.exe", &["github"]),
    ("gcloud.exe", &["google"]),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReaderVerdict {
    Ignore,
    High(&'static str),
    Critical(&'static str),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastSecretRead {
    pub time: String,
    pub process: String,
    pub target: String,
    pub severity: Severity,
    pub action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchStatus {
    pub decoys_enabled: bool,
    pub decoy_count: usize,
    pub watched_secrets: usize,
    pub tripwire_armed: bool,
    pub guard_tripwire: bool,
    pub admin: bool,
    pub last_read: Option<LastSecretRead>,
    pub decoys: Vec<DecoyFile>,
}

type SweepRecord = (Instant, String, String);

/// Sliding 60-second window tracking `(file_path, project_key)` reads per `(pid, proc_path)`.
#[derive(Default)]
pub struct SweepTracker {
    reads: HashMap<(u32, String), VecDeque<SweepRecord>>,
}

impl SweepTracker {
    /// Record one secret-file read at `now` and return `true` if this process has now read
    /// >= 3 distinct secret files from >= 2 distinct projects within 60 seconds.
    pub fn record(&mut self, pid: u32, proc_path: &str, file_path: &str, project_key: &str, now: Instant) -> bool {
        let key = (pid, proc_path.to_lowercase());
        let q = self.reads.entry(key).or_default();
        while let Some((t, _, _)) = q.front() {
            if now.duration_since(*t) > SWEEP_WINDOW {
                q.pop_front();
            } else {
                break;
            }
        }
        q.push_back((now, file_path.to_lowercase(), project_key.to_lowercase()));

        let files: HashSet<&str> = q.iter().map(|(_, f, _)| f.as_str()).collect();
        let projects: HashSet<&str> = q.iter().map(|(_, _, p)| p.as_str()).collect();
        files.len() >= 3 && projects.len() >= 2
    }
}

static SWEEP: LazyLock<Mutex<SweepTracker>> = LazyLock::new(|| Mutex::new(SweepTracker::default()));

/// Build realistic-looking decoy `.env` contents at runtime without real token literals in source.
pub fn decoy_contents() -> String {
    let aws_secret = format!("{}{}", "wJalrXUtnFEMI/K7MDENG/", "ClickGuardDecoyKey99");
    let stripe_fake = format!("{}{}", "sk_live_", "ClickGuardDecoy00000001");
    let gh_fake = format!("{}{}", "ghp_", "ClickGuardDecoy000000000000000000001");
    format!(
        "# Backup environment variables\n\
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n\
AWS_SECRET_ACCESS_KEY={aws_secret}\n\
STRIPE_SECRET_KEY={stripe_fake}\n\
GITHUB_TOKEN={gh_fake}\n\
DATABASE_URL=postgres://backup_ro:ClickGuardDecoyPw@127.0.0.1:5432/prod_mirror\n"
    )
}

pub fn decoy_key_names() -> Vec<String> {
    vec![
        "AWS_ACCESS_KEY_ID".into(),
        "AWS_SECRET_ACCESS_KEY".into(),
        "STRIPE_SECRET_KEY".into(),
        "GITHUB_TOKEN".into(),
        "DATABASE_URL".into(),
    ]
}

fn default_decoy_specs() -> Vec<(PathBuf, &'static str)> {
    let Some(up) = std::env::var_os("USERPROFILE").map(PathBuf::from) else {
        return vec![];
    };
    vec![
        (up.join(r"Documents\dev-backup\.env"), "dev-backup"),
        (up.join(r"source\old-api\.env.production"), "old-api"),
    ]
}

pub fn create_decoys_at(specs: &[(PathBuf, &str)]) -> anyhow::Result<Vec<DecoyFile>> {
    let body = decoy_contents();
    let keys = decoy_key_names();
    let mut created = Vec::new();
    for (p, project) in specs {
        // Never overwrite a real file that happens to sit where a decoy would go.
        if p.exists() && fs::read_to_string(p).map(|t| t != body).unwrap_or(true) {
            continue;
        }
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, body.as_bytes())?;
        created.push(DecoyFile {
            path: p.display().to_string(),
            project: (*project).to_string(),
            key_names: keys.clone(),
        });
    }
    Ok(created)
}

pub fn decoys_enabled() -> bool {
    let cfg = discover::load_config();
    cfg.decoys_enabled
        .unwrap_or_else(|| !vault::list_vault_files().is_empty())
}

pub fn set_decoys(on: bool) -> anyhow::Result<WatchStatus> {
    let mut cfg = discover::load_config();
    cfg.decoys_enabled = Some(on);

    if on {
        let specs = default_decoy_specs();
        let pairs: Vec<(PathBuf, &str)> = specs.iter().map(|(p, n)| (p.clone(), *n)).collect();
        let decoys = create_decoys_at(&pairs)?;
        cfg.decoys = decoys;
        discover::save_config(&cfg)?;
        if tripwire::status().enabled && harden::is_admin() {
            let _ = tripwire::enable();
        }
    } else {
        let old = std::mem::take(&mut cfg.decoys);
        discover::save_config(&cfg)?;
        let body = decoy_contents();
        for d in old {
            let p = PathBuf::from(&d.path);
            // Only delete files that still hold exactly the decoy text.
            if fs::read_to_string(&p).map(|t| t != body).unwrap_or(true) {
                continue;
            }
            let _ = fs::remove_file(&p);
            if let Some(parent) = p.parent() {
                let _ = fs::remove_dir(parent);
            }
        }
    }
    Ok(watch_status())
}

/// Called when the vault is used for the first time: turn decoys on by default if unset.
pub fn ensure_decoys_if_auto() {
    let cfg = discover::load_config();
    if cfg.decoys_enabled.is_none() {
        let _ = set_decoys(true);
    }
}

/// Targets for secret-file read auditing: decoys + Critical/High discovered files (max 200) + well-known user cred files.
pub fn secret_tripwire_targets() -> Vec<Target> {
    let cfg = discover::load_config();
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    if decoys_enabled() {
        let decoys = if cfg.decoys.is_empty() {
            let specs = default_decoy_specs();
            let pairs: Vec<(PathBuf, &str)> = specs.iter().map(|(p, n)| (p.clone(), *n)).collect();
            create_decoys_at(&pairs).unwrap_or_default()
        } else {
            cfg.decoys.clone()
        };
        for d in decoys {
            let p = PathBuf::from(&d.path);
            if p.is_file() && seen.insert(d.path.to_lowercase()) {
                out.push(Target {
                    path: d.path.clone(),
                    what: format!("Decoy ({})", d.project),
                    is_dir: false,
                    kind: TargetKind::Decoy,
                    owners: vec![],
                    project: d.project,
                    keys: d.key_names,
                });
            }
        }
    }

    let mut secret_count = 0usize;
    if let Some(last) = &cfg.last_scan {
        for f in &last.files {
            if secret_count >= MAX_SECRET_TARGETS {
                break;
            }
            if f.risk < Severity::High {
                continue;
            }
            let p = PathBuf::from(&f.path);
            if !p.is_file() {
                continue;
            }
            if seen.insert(f.path.to_lowercase()) {
                let base = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| f.path.clone());
                let keys_preview = f.key_names.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
                out.push(Target {
                    path: f.path.clone(),
                    what: if keys_preview.is_empty() {
                        base
                    } else {
                        format!("{base} ({keys_preview})")
                    },
                    is_dir: false,
                    kind: TargetKind::Secret,
                    owners: vec![],
                    project: f.project_name.clone(),
                    keys: f.key_names.clone(),
                });
                secret_count += 1;
            }
        }
    }

    for (p, kind) in well_known_user_files() {
        if secret_count >= MAX_SECRET_TARGETS {
            break;
        }
        let s = p.display().to_string();
        if seen.insert(s.to_lowercase()) {
            let base = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| s.clone());
            out.push(Target {
                path: s,
                what: format!("{base} ({kind})"),
                is_dir: false,
                kind: TargetKind::Secret,
                owners: vec![],
                project: "User credentials".into(),
                keys: vec![],
            });
            secret_count += 1;
        }
    }

    out
}

fn defender_platform_dir() -> String {
    let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    format!(r"{pd}\Microsoft\Windows Defender")
}

pub fn is_system_reader(proc_name: &str, proc_path: &str, sig: &util::Signature) -> bool {
    let name = proc_name.to_lowercase();
    if proc_path.is_empty() || !proc_path.contains('\\') {
        return KERNEL_READERS.contains(&name.as_str());
    }
    if util::is_clickguard_binary(proc_path) {
        return true;
    }
    if is_sync_backup_reader(&name, proc_path, sig) {
        return true;
    }
    if !SYSTEM_READERS.contains(&name.as_str()) {
        return false;
    }
    let trusted_dir = util::under(proc_path, &util::windows_dir())
        || util::program_files_dirs().iter().any(|d| util::under(proc_path, d))
        || util::under(proc_path, &defender_platform_dir());
    trusted_dir && sig.valid && sig.subject.contains("microsoft")
}

fn is_sync_backup_reader(name: &str, proc_path: &str, sig: &util::Signature) -> bool {
    if !sig.valid || proc_path.is_empty() {
        return false;
    }
    let Some((_, signers)) = SYNC_BACKUP_READERS.iter().find(|(n, _)| *n == name) else {
        return false;
    };
    let subj = sig.subject.to_lowercase();
    signers.iter().any(|s| subj.contains(s))
}

/// Whether ClickGuard may kill and firewall-block a reader. Only unknown programs: never a
/// trusted, signed dev tool (an editor's project-wide search must not be killed) and never a
/// signed program installed under Windows / Program Files.
pub fn may_contain_reader(proc_name: &str, proc_path: &str, sig: &util::Signature) -> bool {
    if proc_path.is_empty() || is_system_reader(proc_name, proc_path, sig) {
        return false;
    }
    if is_trusted_dev_tool(proc_name, proc_path, sig) {
        return false;
    }
    if !sig.valid {
        return true;
    }
    net::user_writable(proc_path)
}

pub fn is_trusted_dev_tool(proc_name: &str, proc_path: &str, sig: &util::Signature) -> bool {
    if !sig.valid || proc_path.is_empty() {
        return false;
    }
    let lower_path = proc_path.to_lowercase();
    // Never trust copies running from Temp or Downloads.
    if lower_path.contains(r"\appdata\local\temp\") || lower_path.contains(r"\downloads\") {
        return false;
    }
    let name = proc_name.to_lowercase();
    let Some((_, signers)) = TRUSTED_DEV_TOOLS.iter().find(|(n, _)| *n == name) else {
        return false;
    };
    let subj = sig.subject.to_lowercase();
    signers.is_empty() || signers.iter().any(|s| subj.contains(s))
}

fn is_suspicious_script_host(proc_name: &str, cmdline: Option<&str>) -> bool {
    let name = proc_name.to_lowercase();
    if matches!(name.as_str(), "wscript.exe" | "cscript.exe" | "mshta.exe") {
        return true;
    }
    if matches!(name.as_str(), "powershell.exe" | "pwsh.exe") {
        if let Some(cmd) = cmdline {
            let c = cmd.to_lowercase();
            return c.contains("-enc")
                || c.contains("-encodedcommand")
                || c.contains("-w h")
                || c.contains("-windowstyle hidden")
                || c.contains(" -w hidden");
        }
    }
    false
}

/// Pure reader classification policy (unit-tested).
pub fn classify_reader(
    kind: TargetKind,
    proc_name: &str,
    proc_path: &str,
    cmdline: Option<&str>,
    sig: &util::Signature,
    recent_net_high: bool,
    is_sweep: bool,
) -> ReaderVerdict {
    if is_system_reader(proc_name, proc_path, sig) {
        return ReaderVerdict::Ignore;
    }
    if kind == TargetKind::Decoy {
        return ReaderVerdict::Critical("opened ClickGuard decoy honeytoken file");
    }
    let trusted_dev = is_trusted_dev_tool(proc_name, proc_path, sig);
    if is_sweep {
        if trusted_dev {
            // Editors and git legitimately open .env files across many projects (search, diff).
            return ReaderVerdict::High("trusted dev tool read 3+ secret files across 2+ projects in 60s");
        }
        return ReaderVerdict::Critical("stealer sweep: read 3+ secret files across 2+ projects in 60s");
    }
    if recent_net_high {
        return ReaderVerdict::High("process had a High+ outbound network alert within 2 min");
    }
    if is_suspicious_script_host(proc_name, cmdline) {
        return ReaderVerdict::High("script host / hidden PowerShell read a secret file");
    }
    if !sig.valid {
        return ReaderVerdict::High("unsigned program read a secret file");
    }
    if !trusted_dev && net::user_writable(proc_path) {
        return ReaderVerdict::High("program in a user-writable folder read a secret file");
    }
    if trusted_dev {
        return ReaderVerdict::Ignore;
    }
    // Microsoft-signed Windows tools (e.g. explorer.exe) are quiet unless caught above.
    if util::under(proc_path, &util::windows_dir()) && sig.subject.contains("microsoft") {
        return ReaderVerdict::Ignore;
    }
    ReaderVerdict::Ignore
}

fn has_recent_high_net(pid: u32, proc_path: &str) -> bool {
    let now = Local::now();
    for c in net::recent(Some(Severity::High), 200) {
        let matches_proc = (pid > 0 && c.pid == pid)
            || (!proc_path.is_empty() && c.path.eq_ignore_ascii_case(proc_path));
        if !matches_proc {
            continue;
        }
        if let Ok(dt) = DateTime::parse_from_rfc3339(&c.time) {
            let diff = now.signed_duration_since(dt.with_timezone(&Local)).num_seconds().abs();
            if diff <= 120 {
                return true;
            }
        }
    }
    false
}

fn is_key_target_path(path: &str) -> bool {
    let l = path.to_lowercase();
    l.ends_with(".pem")
        || l.ends_with(".key")
        || l.ends_with(".p12")
        || l.ends_with(".pfx")
        || l.ends_with("id_rsa")
        || l.ends_with("id_ed25519")
        || l.ends_with("id_ecdsa")
        || l.ends_with("id_dsa")
}

/// Handle a Security 4663 read event matching a `Secret` or `Decoy` tripwire target.
pub fn handle_secret_read_event(target: &Target, proc_name: &str, proc_path: &str, pid: u32) {
    let sig = if proc_path.is_empty() {
        util::Signature::default()
    } else {
        util::signatures(&[proc_path.to_string()])
            .remove(proc_path)
            .unwrap_or_default()
    };
    let cmd = if pid > 0 { procwatch::cmdline_for_pid(pid) } else { None };
    let net_high = has_recent_high_net(pid, proc_path);

    let is_sweep = if target.kind == TargetKind::Secret && !is_system_reader(proc_name, proc_path, &sig) {
        SWEEP
            .lock()
            .unwrap()
            .record(pid, proc_path, &target.path, &target.project, Instant::now())
    } else {
        false
    };

    let verdict = classify_reader(
        target.kind,
        proc_name,
        proc_path,
        cmd.as_deref(),
        &sig,
        net_high,
        is_sweep,
    );

    let (sev, why) = match verdict {
        ReaderVerdict::Ignore => return,
        ReaderVerdict::High(w) => (Severity::High, w),
        ReaderVerdict::Critical(w) => (Severity::Critical, w),
    };

    let mut actions = Vec::new();
    if sev == Severity::Critical
        && guard::KILL.load(std::sync::atomic::Ordering::Relaxed)
        && may_contain_reader(proc_name, proc_path, &sig)
    {
        if pid > 4 && procwatch::kill_pid_tree(pid) {
            actions.push("process killed".to_string());
        }
        if !proc_path.is_empty() {
            match firewall::block_program(proc_path) {
                Ok(_) => actions.push("blocked from internet".into()),
                Err(err) => actions.push(format!("firewall: {err}")),
            }
        }
    }

    let act = if actions.is_empty() {
        String::new()
    } else {
        format!(" [{}]", actions.join(", "))
    };
    let mut rules = vec![if is_key_target_path(&target.path) {
        "secret-read-key".to_string()
    } else {
        "secret-file".to_string()
    }];
    if target.kind == TargetKind::Decoy {
        rules.push("decoy-read".into());
    }
    if is_sweep {
        rules.push("stealer-sweep".into());
    }

    store::log_event_meta(
        "secrets",
        sev,
        &format!("{proc_name} (pid {pid}) read {}{act}", target.what),
        &format!("{proc_path} -> {} ({why})", target.path),
        EventMeta {
            kind: Some("secret-read".into()),
            pid: (pid > 0).then_some(pid),
            process: Some(proc_name.to_lowercase()),
            path: (!proc_path.is_empty()).then(|| proc_path.to_string()),
            target: Some(target.what.clone()),
            rules,
            keys: target.keys.clone(),
            action: (!actions.is_empty()).then(|| actions.join(", ")),
            ..Default::default()
        },
    );

    store::notify(
        &format!("ClickGuard: {proc_name} read secret file"),
        &format!("{} ({why}).{act}", target.what),
    );
}

pub fn watch_status() -> WatchStatus {
    let cfg = discover::load_config();
    let targets = secret_tripwire_targets();
    let decoy_count = targets.iter().filter(|t| t.kind == TargetKind::Decoy).count();
    let watched_secrets = targets.iter().filter(|t| t.kind == TargetKind::Secret).count();
    let last_read = store::recent_events(120)
        .into_iter()
        .find(|v| v["meta"]["kind"].as_str() == Some("secret-read"))
        .and_then(|v| {
            let sev = match v["severity"].as_str()? {
                "Low" => Severity::Low,
                "Medium" => Severity::Medium,
                "High" => Severity::High,
                "Critical" => Severity::Critical,
                _ => return None,
            };
            Some(LastSecretRead {
                time: v["time"].as_str()?.to_string(),
                process: v["meta"]["process"].as_str().unwrap_or("unknown").to_string(),
                target: v["meta"]["target"].as_str().unwrap_or("").to_string(),
                severity: sev,
                action: v["meta"]["action"].as_str().map(str::to_string),
            })
        });

    WatchStatus {
        decoys_enabled: decoys_enabled(),
        decoy_count,
        watched_secrets,
        tripwire_armed: tripwire::status().enabled,
        guard_tripwire: guard::TRIPWIRE.load(std::sync::atomic::Ordering::Relaxed),
        admin: harden::is_admin(),
        last_read,
        decoys: cfg.decoys,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_sig(subject: &str) -> util::Signature {
        util::Signature {
            valid: true,
            subject: subject.to_lowercase(),
        }
    }

    #[test]
    fn reader_policy_enforces_decoys_sweeps_and_trusted_tools() {
        let unsigned = util::Signature::default();
        let ms_sig = valid_sig("cn=microsoft corporation");
        let node_sig = valid_sig("cn=openjs foundation");

        // Signed VS Code in AppData\Local\Programs is ignored for normal secret reads.
        assert_eq!(
            classify_reader(
                TargetKind::Secret,
                "Code.exe",
                r"C:\Users\demo\AppData\Local\Programs\Microsoft VS Code\Code.exe",
                None,
                &ms_sig,
                false,
                false,
            ),
            ReaderVerdict::Ignore
        );

        // Unsigned reader is High.
        assert!(matches!(
            classify_reader(
                TargetKind::Secret,
                "stealer.exe",
                r"C:\Program Files\Tool\stealer.exe",
                None,
                &unsigned,
                false,
                false,
            ),
            ReaderVerdict::High(_)
        ));

        // Script host / hidden PowerShell is High.
        assert!(matches!(
            classify_reader(
                TargetKind::Secret,
                "powershell.exe",
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                Some("powershell.exe -w h -c gc .env"),
                &ms_sig,
                false,
                false,
            ),
            ReaderVerdict::High(_)
        ));

        // Any non-system reader touching a decoy is Critical, even signed node.exe.
        assert!(matches!(
            classify_reader(
                TargetKind::Decoy,
                "node.exe",
                r"C:\Program Files\nodejs\node.exe",
                None,
                &node_sig,
                false,
                false,
            ),
            ReaderVerdict::Critical(_)
        ));

        // Sweep by a trusted signed dev tool (editor search) is High, not Critical.
        assert!(matches!(
            classify_reader(
                TargetKind::Secret,
                "node.exe",
                r"C:\Program Files\nodejs\node.exe",
                None,
                &node_sig,
                false,
                true,
            ),
            ReaderVerdict::High(_)
        ));

        // Sweep by an unknown program is Critical.
        assert!(matches!(
            classify_reader(
                TargetKind::Secret,
                "updater.exe",
                r"C:\Users\demo\AppData\Roaming\updater.exe",
                None,
                &unsigned,
                false,
                true,
            ),
            ReaderVerdict::Critical(_)
        ));

        // Signed OneDrive syncing a decoy in Documents is ignored.
        assert_eq!(
            classify_reader(
                TargetKind::Decoy,
                "OneDrive.exe",
                r"C:\Users\demo\AppData\Local\Microsoft\OneDrive\OneDrive.exe",
                None,
                &ms_sig,
                false,
                false,
            ),
            ReaderVerdict::Ignore
        );

        // Containment (kill + firewall) only for unknown programs.
        assert!(!may_contain_reader("node.exe", r"C:\Program Files\nodejs\node.exe", &node_sig));
        assert!(!may_contain_reader(
            "Code.exe",
            r"C:\Users\demo\AppData\Local\Programs\Microsoft VS Code\Code.exe",
            &ms_sig
        ));
        assert!(may_contain_reader("stealer.exe", r"C:\Program Files\Tool\stealer.exe", &unsigned));

        // Defender / SearchIndexer from Windows/ProgramData with MS signature is ignored even on decoy.
        assert_eq!(
            classify_reader(
                TargetKind::Decoy,
                "MsMpEng.exe",
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe",
                None,
                &ms_sig,
                false,
                false,
            ),
            ReaderVerdict::Ignore
        );
    }

    #[test]
    fn sweep_detector_triggers_on_three_files_across_two_projects_in_60s() {
        let mut tracker = SweepTracker::default();
        let t0 = Instant::now();
        assert!(!tracker.record(100, r"C:\tools\node.exe", r"D:\proj-a\.env", "proj-a", t0));
        assert!(!tracker.record(100, r"C:\tools\node.exe", r"D:\proj-a\.env.local", "proj-a", t0 + Duration::from_secs(5)));
        // 3rd file still in proj-a (only 1 project) -> false.
        assert!(!tracker.record(100, r"C:\tools\node.exe", r"D:\proj-a\.env.prod", "proj-a", t0 + Duration::from_secs(10)));
        // Read in proj-b within 60s -> >= 3 files AND >= 2 projects -> true!
        assert!(tracker.record(100, r"C:\tools\node.exe", r"D:\proj-b\.env", "proj-b", t0 + Duration::from_secs(15)));

        // Reads > 60s later start a fresh window.
        assert!(!tracker.record(100, r"C:\tools\node.exe", r"D:\proj-c\.env", "proj-c", t0 + Duration::from_secs(90)));
    }

    #[test]
    fn decoy_generation_uses_no_real_token_literals() {
        let content = decoy_contents();
        assert!(content.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(content.contains("ClickGuardDecoy"));
    }
}
