//! Credential-theft tripwire.
//!
//! Infostealers all do the same thing: read browser password / cookie databases,
//! Discord & Telegram sessions, and crypto wallets. Signed tools (Deno, Python...)
//! doing it don't look like malware to antivirus. Windows can audit exactly those
//! files: we add "read" auditing (SACL) and watch the Security log (event 4663).
//! A read by anything other than the owning app is an alarm; with auto-kill on, the
//! reader is killed and blocked from the internet before it can upload.
//!
//! Needs Administrator (auditing policy, SACLs and the Security log are admin-only).

use crate::rules::Severity;
use crate::scan::powershell;
use crate::{firewall, guard, harden, procwatch, store};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

/// Windows audit subcategory "File System" (GUID works in every language).
const FILE_SYSTEM_AUDIT: &str = "{0CCE921D-69AE-11D9-BED3-505054503030}";

/// Processes allowed to read anything (Windows search & Defender scanning).
const SYSTEM_READERS: &[&str] = &[
    "msmpeng.exe", "mpdefendercoreservice.exe", "searchindexer.exe", "searchprotocolhost.exe",
    "searchfilterhost.exe", "system", "registry", "clickguard.exe", "clickguard-app.exe",
];

#[derive(Debug, Clone, Serialize)]
pub struct Target {
    pub path: String,
    pub what: String,
    pub is_dir: bool,
    #[serde(skip)]
    pub owners: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TripwireStatus {
    pub enabled: bool,
    pub admin: bool,
    pub targets: usize,
}

fn marker() -> PathBuf {
    store::data_dir().join("tripwire.json")
}

fn env_dir(var: &str) -> Option<PathBuf> {
    std::env::var_os(var).map(PathBuf::from)
}

/// Every credential store present on this PC.
pub fn targets() -> Vec<Target> {
    let mut t = Vec::new();
    let mut add = |p: PathBuf, what: &str, owners: &[&'static str]| {
        if p.exists() {
            t.push(Target { path: p.display().to_string(), what: what.to_string(), is_dir: p.is_dir(), owners: owners.to_vec() });
        }
    };
    let local = env_dir("LOCALAPPDATA");
    let roaming = env_dir("APPDATA");

    let chromium: &[(&str, &str, &[&'static str])] = &[
        (r"Google\Chrome\User Data", "Chrome", &["chrome.exe"]),
        (r"Microsoft\Edge\User Data", "Edge", &["msedge.exe", "msedgewebview2.exe"]),
        (r"BraveSoftware\Brave-Browser\User Data", "Brave", &["brave.exe"]),
        (r"Vivaldi\User Data", "Vivaldi", &["vivaldi.exe"]),
        (r"Chromium\User Data", "Chromium", &["chromium.exe", "chrome.exe"]),
    ];
    if let Some(local) = &local {
        for (rel, name, owners) in chromium {
            let ud = local.join(rel);
            if !ud.exists() {
                continue;
            }
            add(ud.join("Local State"), &format!("{name} encryption key"), owners);
            let Ok(rd) = std::fs::read_dir(&ud) else { continue };
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if n != "Default" && !n.starts_with("Profile ") {
                    continue;
                }
                let p = e.path();
                add(p.join("Login Data"), &format!("{name} saved passwords ({n})"), owners);
                add(p.join("Network").join("Cookies"), &format!("{name} cookies ({n})"), owners);
                add(p.join("Web Data"), &format!("{name} saved cards & autofill ({n})"), owners);
                add(
                    p.join("Local Extension Settings").join("nkbihfbeogaeaoehlefnkodbefgpgknn"),
                    &format!("MetaMask wallet in {name} ({n})"),
                    owners,
                );
            }
        }
    }
    if let Some(roaming) = &roaming {
        for (rel, name) in [(r"Opera Software\Opera Stable", "Opera"), (r"Opera Software\Opera GX Stable", "Opera GX")] {
            let p = roaming.join(rel);
            add(p.join("Login Data"), &format!("{name} saved passwords"), &["opera.exe"]);
            add(p.join("Network").join("Cookies"), &format!("{name} cookies"), &["opera.exe"]);
            add(p.join("Local State"), &format!("{name} encryption key"), &["opera.exe"]);
        }
        if let Ok(rd) = std::fs::read_dir(roaming.join(r"Mozilla\Firefox\Profiles")) {
            for e in rd.flatten() {
                let p = e.path();
                for f in ["logins.json", "key4.db", "cookies.sqlite"] {
                    add(p.join(f), &format!("Firefox {f}"), &["firefox.exe"]);
                }
            }
        }
        for (rel, what, owners) in [
            (r"discord\Local Storage\leveldb", "Discord login token", &["discord.exe"][..]),
            (r"discordcanary\Local Storage\leveldb", "Discord Canary login token", &["discordcanary.exe"][..]),
            (r"Telegram Desktop\tdata", "Telegram session", &["telegram.exe"][..]),
            (r"Exodus\exodus.wallet", "Exodus wallet", &["exodus.exe"][..]),
            (r"Electrum\wallets", "Electrum wallet", &["electrum"][..]),
            (r"atomic\Local Storage\leveldb", "Atomic wallet", &["atomic wallet.exe"][..]),
        ] {
            add(roaming.join(rel), what, owners);
        }
    }
    t
}

pub fn status() -> TripwireStatus {
    TripwireStatus { enabled: marker().exists(), admin: harden::is_admin(), targets: targets().len() }
}

fn q(s: &str) -> String {
    s.replace('\'', "''")
}

fn set_audit(add: bool) -> anyhow::Result<usize> {
    anyhow::ensure!(harden::is_admin(), "needs Administrator (use 'Restart as administrator')");
    let ts = targets();
    let mut script = String::from("$ErrorActionPreference='Continue'; $n=0;\n");
    if add {
        script.push_str(&format!("auditpol /set /subcategory:\"{FILE_SYSTEM_AUDIT}\" /success:enable | Out-Null;\n"));
    }
    for t in &ts {
        let inherit = if t.is_dir { "'ContainerInherit,ObjectInherit'" } else { "'None'" };
        script.push_str(&format!(
            "try {{ $a = Get-Acl -LiteralPath '{p}' -Audit; $r = New-Object System.Security.AccessControl.FileSystemAuditRule('Everyone','ReadData',{inherit},'None','Success'); {op}; Set-Acl -LiteralPath '{p}' -AclObject $a; $n++ }} catch {{}}\n",
            p = q(&t.path),
            op = if add { "$a.AddAuditRule($r)" } else { "[void]$a.RemoveAuditRule($r)" },
        ));
    }
    script.push_str("$n");
    let out = powershell(&script)?;
    let n: usize = String::from_utf8_lossy(&out.stdout).trim().lines().last().unwrap_or("0").trim().parse().unwrap_or(0);
    Ok(n)
}

/// Turn auditing on for every credential store. Returns how many were armed.
pub fn enable() -> anyhow::Result<usize> {
    let n = set_audit(true)?;
    anyhow::ensure!(n > 0, "could not set auditing on any file");
    std::fs::write(marker(), serde_json::json!({ "armed": n, "at": chrono::Local::now().to_rfc3339() }).to_string())?;
    guard::TRIPWIRE.store(true, Relaxed);
    Ok(n)
}

pub fn disable() -> anyhow::Result<usize> {
    let n = set_audit(false)?;
    let _ = std::fs::remove_file(marker());
    Ok(n)
}

fn owner_ok(proc_name: &str, owners: &[&str]) -> bool {
    let p = proc_name.to_lowercase();
    SYSTEM_READERS.contains(&p.as_str()) || owners.iter().any(|o| p == *o || p.starts_with(o.trim_end_matches(".exe")))
}

/// Guard thread: watch the Security log for reads of armed files.
pub fn run() {
    let mut since = chrono::Local::now();
    loop {
        std::thread::sleep(Duration::from_secs(5));
        if !guard::TRIPWIRE.load(Relaxed) || !marker().exists() || !harden::is_admin() {
            since = chrono::Local::now();
            continue;
        }
        let script = format!(
            "@(Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4663; StartTime=[datetime]'{}'}} -ErrorAction SilentlyContinue | ForEach-Object {{ $x = [xml]$_.ToXml(); $d = @{{}}; $x.Event.EventData.Data | ForEach-Object {{ $d[$_.Name] = $_.'#text' }}; [pscustomobject]@{{ t = $_.TimeCreated.ToString('o'); o = $d.ObjectName; p = $d.ProcessName; i = $d.ProcessId }} }}) | ConvertTo-Json -Compress",
            since.format("%Y-%m-%dT%H:%M:%S")
        );
        let checked_at = chrono::Local::now();
        let Ok(out) = powershell(&script) else { continue };
        since = checked_at;
        let items = match serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap_or_default() {
            serde_json::Value::Array(a) => a,
            o @ serde_json::Value::Object(_) => vec![o],
            _ => vec![],
        };
        if items.is_empty() {
            continue;
        }
        let ts = targets();
        let mut alerted = std::collections::HashSet::new();
        for e in items {
            let object = e["o"].as_str().unwrap_or("").to_lowercase();
            let proc_path = e["p"].as_str().unwrap_or("").to_string();
            let proc_name = std::path::Path::new(&proc_path).file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
            let pid = e["i"].as_str().and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
            let Some(t) = ts.iter().find(|t| object.starts_with(&t.path.to_lowercase())) else { continue };
            if owner_ok(&proc_name, &t.owners) || !alerted.insert((pid, t.what.clone())) {
                continue;
            }
            let sev = if proc_name == "explorer.exe" { Severity::Medium } else { Severity::Critical };
            let mut actions = Vec::new();
            if sev == Severity::Critical && guard::KILL.load(Relaxed) {
                if pid > 4 && procwatch::kill_pid_tree(pid) {
                    actions.push("process killed".to_string());
                }
                match firewall::block_program(&proc_path) {
                    Ok(_) => actions.push("blocked from internet".into()),
                    Err(err) => actions.push(format!("firewall: {err}")),
                }
            }
            let act = if actions.is_empty() { String::new() } else { format!(" [{}]", actions.join(", ")) };
            store::log_event(
                "tripwire",
                sev,
                &format!("{proc_name} (pid {pid}) read {}{act}", t.what),
                &format!("{proc_path} -> {object}"),
            );
            store::notify(
                &format!("ClickGuard: {proc_name} touched your {}", t.what),
                &format!("Possible password/cookie theft by {proc_path}.{act}"),
            );
        }
    }
}
