//! Per-application internet control ("app firewall"): list the programs installed on this PC
//! and cut any of them off the internet with Windows Firewall rules, in and out.
//!
//! Programs come from Start Menu shortcuts, the Uninstall registry, a short list of Windows
//! tools attackers use to download malware (PowerShell, mshta, certutil, …), programs that are
//! online right now and programs that already have ClickGuard rules.
//!
//! Blocking an app adds one outbound and one inbound block rule per program file, in the
//! "ClickGuard" firewall group with a `ClickGuard block:` name (so `clickguard uninstall`
//! removes them). An app in its own folder also gets its helper programs blocked (Electron and
//! Squirrel apps such as Discord run the real program from a versioned sub-folder). After
//! blocking, live IPv4 connections of the app are cut so the block takes effect at once.
//! Creating and removing rules needs Administrator; reading them does not.

use crate::firewall::{q, run};
use crate::util::{program_files_dirs, under, windows_dir};
use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

const GROUP: &str = "ClickGuard";
/// Marks rules made for an app; the rest of the description is the app id.
const DESC_PREFIX: &str = "ClickGuard app:";
/// Most program files one app may expand to; beyond this only the main program is blocked.
const MAX_FILES: usize = 64;

/// Windows programs that are worth cutting off: each is a common ClickFix / malware download
/// tool. (file name, why). Both the System32 and SysWOW64 copies are blocked.
const WINDOWS_TOOLS: &[(&str, &str, &str)] = &[
    ("Windows PowerShell", r"System32\WindowsPowerShell\v1.0\powershell.exe", "ClickFix pastes run 'irm … | iex' in PowerShell to download malware. Blocking it stops that download; local scripts still run."),
    ("PowerShell ISE", r"System32\WindowsPowerShell\v1.0\powershell_ise.exe", "Script editor that can download and run code."),
    ("mshta", r"System32\mshta.exe", "Runs remote HTA pages; a classic fake-CAPTCHA payload launcher. Almost nothing legitimate needs it online."),
    ("Windows Script Host (wscript)", r"System32\wscript.exe", "Runs .js / .vbs files; malware droppers use it to fetch payloads."),
    ("Console Script Host (cscript)", r"System32\cscript.exe", "Command-line .js / .vbs host used by malware droppers."),
    ("certutil", r"System32\certutil.exe", "Certificate tool abused to download files ('certutil -urlcache')."),
    ("bitsadmin", r"System32\bitsadmin.exe", "Background transfer tool abused to download payloads."),
    ("regsvr32", r"System32\regsvr32.exe", "Can load remote scriptlets ('Squiblydoo'). Some old installers need it online."),
];

#[derive(Debug, Clone, Serialize)]
pub struct AppEntry {
    /// Lowercase main program path: the app's id.
    pub id: String,
    pub name: String,
    pub path: String,
    /// Folder whose programs are blocked with the app (empty = main program only).
    pub folder: String,
    pub publisher: String,
    /// "start-menu" | "installed" | "windows-tool" | "online" | "rule"
    pub source: String,
    /// "allowed" | "blocked" | "partial"
    pub state: String,
    /// ClickGuard firewall rules that belong to this app.
    pub rules: usize,
    /// Program files of a blocked app that have no rule yet (new after an update).
    pub missing: usize,
    /// Live internet connections right now.
    pub online: usize,
    /// Up to 5 live remote endpoints (ip:port).
    pub remotes: Vec<String>,
    /// Why this program can't be blocked, if it can't.
    pub protected: Option<String>,
    pub hint: Option<String>,
    pub exists: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppList {
    pub apps: Vec<AppEntry>,
    pub admin: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyResult {
    pub state: String,
    pub added: usize,
    pub removed: usize,
    /// Live connections cut right after blocking.
    pub dropped: usize,
    /// Still online after the cut (IPv6, or no admin): restart the app to end them.
    pub still_online: usize,
}

#[derive(Debug, Clone, Deserialize)]
struct FwRule {
    #[serde(rename = "i")]
    id: String,
    #[serde(rename = "d", default)]
    desc: String,
    #[serde(rename = "dir", default)]
    direction: String,
    #[serde(rename = "p", default)]
    program: String,
}

/// An app before firewall / live state is attached.
#[derive(Debug, Clone)]
struct Candidate {
    name: String,
    path: String,
    publisher: String,
    source: &'static str,
    hint: Option<String>,
}

// ------------------------------------------------------------------ discovery

static SHORTCUTS: LazyLock<Mutex<Option<(Instant, Vec<(String, String)>)>>> = LazyLock::new(|| Mutex::new(None));

/// (shortcut name, target .exe) for every Start Menu shortcut (cached for 2 minutes).
fn start_menu() -> Vec<(String, String)> {
    if let Some((t, v)) = SHORTCUTS.lock().unwrap().as_ref() {
        if t.elapsed() < Duration::from_secs(120) {
            return v.clone();
        }
    }
    let script = r#"[Console]::OutputEncoding=[Text.Encoding]::UTF8
$sh = New-Object -ComObject WScript.Shell
$dirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs", "$env:APPDATA\Microsoft\Windows\Start Menu\Programs")
$out = foreach ($d in $dirs) { if (Test-Path -LiteralPath $d) { Get-ChildItem -LiteralPath $d -Recurse -Filter *.lnk -ErrorAction SilentlyContinue | ForEach-Object { try { $t = $sh.CreateShortcut($_.FullName).TargetPath; if ($t -and $t.ToLower().EndsWith('.exe')) { [pscustomobject]@{ n = $_.BaseName; p = $t } } } catch {} } } }
ConvertTo-Json -Compress -InputObject @($out)"#;
    let mut list = Vec::new();
    if let Ok(out) = crate::util::powershell(script) {
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        for it in v.as_array().cloned().unwrap_or_default() {
            if let (Some(n), Some(p)) = (it["n"].as_str(), it["p"].as_str()) {
                list.push((n.to_string(), p.to_string()));
            }
        }
    }
    *SHORTCUTS.lock().unwrap() = Some((Instant::now(), list.clone()));
    list
}

/// `"C:\x\app.exe",0` → `C:\x\app.exe`.
fn icon_exe(raw: &str) -> Option<String> {
    let s = raw.trim();
    let s = match s.rfind(',') {
        Some(i) if s[i + 1..].trim().trim_start_matches('-').chars().all(|c| c.is_ascii_digit()) => &s[..i],
        _ => s,
    };
    let s = s.trim().trim_matches('"').trim();
    (s.to_lowercase().ends_with(".exe")).then(|| s.to_string())
}

/// Uninstallers, installers and redistributable packages: not apps anyone runs.
fn is_uninstaller(name: &str, path: &str) -> bool {
    let n = name.to_lowercase();
    let p = path.to_lowercase();
    let f = Path::new(&p).file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
    n.contains("uninstall")
        || n.contains("redistributable")
        || f.starts_with("unins")
        || ["uninstall", "installer", "setup", "redist"].iter().any(|w| f.contains(w))
        || f == "update-helper.exe"
        || p.contains("\\package cache\\")
        || p.contains("\\uninstall\\")
        || p.contains("\\installer\\")
}

/// (name, publisher, exe, install folder) from the Uninstall registry keys.
fn installed() -> Vec<(String, String, Option<String>, String)> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
    use winreg::RegKey;
    const KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    let roots = [
        (RegKey::predef(HKEY_LOCAL_MACHINE), KEY_READ | KEY_WOW64_64KEY),
        (RegKey::predef(HKEY_LOCAL_MACHINE), KEY_READ | KEY_WOW64_32KEY),
        (RegKey::predef(HKEY_CURRENT_USER), KEY_READ),
    ];
    let mut out = Vec::new();
    for (root, flags) in roots {
        let Ok(key) = root.open_subkey_with_flags(KEY, flags) else { continue };
        for sub in key.enum_keys().flatten() {
            let Ok(k) = key.open_subkey_with_flags(&sub, flags) else { continue };
            let get = |v: &str| k.get_value::<String, _>(v).unwrap_or_default();
            let name = get("DisplayName");
            if name.trim().is_empty() || k.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1 || !get("ParentKeyName").is_empty() {
                continue;
            }
            let exe = icon_exe(&get("DisplayIcon")).filter(|p| !is_uninstaller(&name, p) && Path::new(p).is_file());
            out.push((name, get("Publisher"), exe, get("InstallLocation").trim().trim_matches('"').trim_end_matches('\\').to_string()));
        }
    }
    out
}

fn sys32_to_wow(path: &str) -> Option<String> {
    let win = windows_dir();
    let sys32 = format!("{win}\\system32\\");
    path.to_lowercase()
        .starts_with(&sys32)
        .then(|| format!("{}\\SysWOW64\\{}", std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()), &path[sys32.len()..]))
        .filter(|p| Path::new(p).is_file())
}

fn candidates() -> Vec<Candidate> {
    let mut by_path: HashMap<String, Candidate> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut add = |c: Candidate, by_path: &mut HashMap<String, Candidate>| {
        let key = c.path.to_lowercase();
        if let Some(have) = by_path.get_mut(&key) {
            // Several shortcuts to one program ("VLC", "VLC - reset preferences"): keep the plainest name.
            if have.source == c.source && c.name.len() < have.name.len() {
                have.name = c.name;
            }
        } else {
            order.push(key.clone());
            by_path.insert(key, c);
        }
    };

    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    for (name, rel, why) in WINDOWS_TOOLS {
        let path = format!("{root}\\{rel}");
        if Path::new(&path).is_file() {
            add(
                Candidate { name: name.to_string(), path, publisher: "Microsoft Windows".into(), source: "windows-tool", hint: Some(why.to_string()) },
                &mut by_path,
            );
        }
    }

    let reg = installed();
    let publisher_for = |path: &str| -> String {
        reg.iter()
            .filter(|(_, p, _, loc)| !p.is_empty() && loc.len() > 3 && under(path, loc))
            .max_by_key(|(_, _, _, loc)| loc.len())
            .map(|(_, p, _, _)| p.clone())
            .unwrap_or_default()
    };

    let win = windows_dir();
    for (name, path) in start_menu() {
        if is_uninstaller(&name, &path) || under(&path, &win) || !Path::new(&path).is_file() {
            continue;
        }
        let publisher = publisher_for(&path);
        add(Candidate { name, path, publisher, source: "start-menu", hint: None }, &mut by_path);
    }
    for (name, publisher, exe, _) in &reg {
        let Some(path) = exe else { continue };
        if under(path, &win) {
            continue;
        }
        add(Candidate { name: name.clone(), path: path.clone(), publisher: publisher.clone(), source: "installed", hint: None }, &mut by_path);
    }
    order.into_iter().filter_map(|k| by_path.remove(&k)).collect()
}

// ------------------------------------------------------------------ which files an app covers

/// Folders that hold many unrelated programs: an app living directly in one of them is blocked
/// by its own program file only.
fn shared_folder(dir: &str) -> bool {
    let d = dir.trim_end_matches('\\').to_lowercase();
    let win = windows_dir();
    if d.len() <= 3 || d == win || under(&d, &win) {
        return true;
    }
    let mut shared: Vec<String> = program_files_dirs();
    for v in ["USERPROFILE", "LOCALAPPDATA", "APPDATA", "ProgramData", "PUBLIC", "TEMP", "TMP"] {
        if let Ok(p) = std::env::var(v) {
            shared.push(p.trim_end_matches('\\').to_lowercase());
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        for sub in ["Programs", r"Microsoft\WindowsApps", "Temp", "Microsoft"] {
            shared.push(format!("{}\\{}", local.trim_end_matches('\\'), sub).to_lowercase());
        }
    }
    if let Ok(home) = std::env::var("USERPROFILE") {
        for sub in ["Desktop", "Downloads", "Documents", "AppData"] {
            shared.push(format!("{}\\{}", home.trim_end_matches('\\'), sub).to_lowercase());
        }
    }
    for f in [("Desktop", "Desktop"), ("Personal", "Documents")] {
        if let Some(p) = crate::util::user_shell_folder(f.0, f.1) {
            shared.push(p.display().to_string().trim_end_matches('\\').to_lowercase());
        }
    }
    shared.iter().any(|s| *s == d) || d.ends_with("\\bin") && Path::new(&d).parent().is_some_and(|p| shared_folder(&p.display().to_string()))
}

/// The folder blocked together with `path`, or None when only the program itself is blocked.
/// `siblings` = how many listed apps live under the same folder.
fn app_folder(path: &str, siblings: usize) -> Option<String> {
    if under(path, &windows_dir()) || siblings > 1 {
        return None;
    }
    let dir = Path::new(path).parent()?.display().to_string();
    (!shared_folder(&dir)).then_some(dir)
}

fn walk_exes(dir: &Path, depth: usize, out: &mut Vec<String>) {
    if out.len() > MAX_FILES || depth > 3 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        let p = e.path();
        if ft.is_dir() && !ft.is_symlink() {
            walk_exes(&p, depth + 1, out);
        } else if ft.is_file() && p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")) {
            out.push(p.display().to_string());
        }
        if out.len() > MAX_FILES {
            return;
        }
    }
}

/// Every program file blocked for an app: the main program, its SysWOW64 twin, and for an app
/// in its own folder every .exe in that folder (up to `MAX_FILES`; past that, the main one only).
fn files_for(path: &str, folder: Option<&str>) -> Vec<String> {
    let mut files = vec![path.to_string()];
    if let Some(w) = sys32_to_wow(path) {
        files.push(w);
    }
    if let Some(dir) = folder {
        let mut found = Vec::new();
        walk_exes(Path::new(dir), 0, &mut found);
        if found.len() <= MAX_FILES {
            files.extend(found);
        }
    }
    let mut seen = HashSet::new();
    files.retain(|f| seen.insert(f.to_lowercase()));
    files
}

// ------------------------------------------------------------------ protection

/// Programs that must never be cut off: core Windows, Defender and ClickGuard itself.
pub fn protected_reason(path: &str) -> Option<&'static str> {
    let p = path.to_lowercase();
    if crate::util::is_clickguard_binary(path) {
        return Some("ClickGuard itself");
    }
    if p.contains("\\windows defender") || p.contains("\\microsoft\\windows defender") || p.contains("\\windows defender advanced threat protection") {
        return Some("Microsoft Defender");
    }
    if under(path, &windows_dir()) {
        let file = Path::new(&p).file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
        let tool = WINDOWS_TOOLS.iter().any(|(_, rel, _)| rel.to_lowercase().ends_with(&format!("\\{file}")));
        if !tool {
            return Some("Windows system program (blocking it can break Windows)");
        }
    }
    None
}

// ------------------------------------------------------------------ firewall state

fn fw_rules() -> Vec<FwRule> {
    let script = format!(
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $r = @(Get-NetFirewallRule -Group '{GROUP}' -ErrorAction SilentlyContinue); $m = @{{}}; if ($r.Count) {{ $r | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue | ForEach-Object {{ $m[$_.InstanceID] = [string]$_.Program }} }}; ConvertTo-Json -Compress -InputObject @($r | ForEach-Object {{ [pscustomobject]@{{ i = $_.Name; d = [string]$_.Description; dir = [string]$_.Direction; p = [string]$m[$_.Name] }} }})"
    );
    let Ok(out) = run(&script) else { return vec![] };
    serde_json::from_str::<Vec<FwRule>>(&out).unwrap_or_default()
}

fn expand_vars(p: &str) -> String {
    let mut s = p.to_string();
    for v in ["SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "APPDATA", "USERPROFILE", "ProgramData"] {
        if let Ok(val) = std::env::var(v) {
            let pat = format!("%{v}%");
            if let Some(i) = s.to_lowercase().find(&pat.to_lowercase()) {
                s.replace_range(i..i + pat.len(), &val);
            }
        }
    }
    s
}

/// Lowercase program path → its block rules (only rules that name a program).
fn rules_by_program(rules: &[FwRule]) -> HashMap<String, Vec<&FwRule>> {
    let mut m: HashMap<String, Vec<&FwRule>> = HashMap::new();
    for r in rules {
        if r.program.is_empty() || r.program.eq_ignore_ascii_case("any") {
            continue;
        }
        m.entry(expand_vars(&r.program).to_lowercase()).or_default().push(r);
    }
    m
}

// ------------------------------------------------------------------ live connections

/// Lowercase program path → (pid, local, remote) of live, non-local TCP connections.
fn live_connections() -> HashMap<String, Vec<(u32, std::net::SocketAddr, std::net::SocketAddr)>> {
    let mut out: HashMap<String, Vec<_>> = HashMap::new();
    let Ok(sockets) = get_sockets_info(AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6, ProtocolFlags::TCP) else { return out };
    let Ok(mut sys) = System::new() else { return out };
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet));
    for s in sockets {
        let ProtocolSocketInfo::Tcp(t) = s.protocol_socket_info else { continue };
        if !matches!(t.state, TcpState::Established | TcpState::SynSent | TcpState::CloseWait) || is_local(&t.remote_addr) {
            continue;
        }
        let pid = s.associated_pids.first().copied().unwrap_or(0);
        if pid <= 4 {
            continue;
        }
        let Some(exe) = sys.process(sysinfo::Pid::from_u32(pid)).and_then(|p| p.exe()) else { continue };
        out.entry(exe.display().to_string().to_lowercase()).or_default().push((
            pid,
            std::net::SocketAddr::new(t.local_addr, t.local_port),
            std::net::SocketAddr::new(t.remote_addr, t.remote_port),
        ));
    }
    out
}

fn is_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified(),
        IpAddr::V6(v) => {
            v.is_loopback() || v.is_unspecified() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80
                || v.to_ipv4_mapped().is_some_and(|m| is_local(&IpAddr::V4(m)))
        }
    }
}

/// Cut live IPv4 TCP connections of these programs (needs Administrator). Returns how many.
/// Windows has no API to reset an IPv6 connection; those end when the app reconnects.
fn drop_connections(files: &HashSet<String>) -> usize {
    use windows_sys::Win32::NetworkManagement::IpHelper::{SetTcpEntry, MIB_TCPROW_LH, MIB_TCPROW_LH_0};
    const MIB_TCP_STATE_DELETE_TCB: u32 = 12;
    let mut n = 0;
    for (path, conns) in live_connections() {
        if !files.contains(&path) {
            continue;
        }
        for (_, local, remote) in conns {
            let (IpAddr::V4(l), IpAddr::V4(r)) = (local.ip(), remote.ip()) else { continue };
            let row = MIB_TCPROW_LH {
                Anonymous: MIB_TCPROW_LH_0 { dwState: MIB_TCP_STATE_DELETE_TCB },
                dwLocalAddr: u32::from_ne_bytes(l.octets()),
                dwLocalPort: u32::from(local.port().to_be()),
                dwRemoteAddr: u32::from_ne_bytes(r.octets()),
                dwRemotePort: u32::from(remote.port().to_be()),
            };
            // SAFETY: `row` is a fully initialised MIB_TCPROW that lives for the call.
            if unsafe { SetTcpEntry(&row) } == 0 {
                n += 1;
            }
        }
    }
    n
}

// ------------------------------------------------------------------ listing

struct Resolved {
    cand: Candidate,
    folder: Option<String>,
}

/// Resolve folders and drop entries already covered by another app's folder (Squirrel apps list
/// both `Update.exe` and `app-1.2\\App.exe`; Edge lists two msedge.exe copies).
fn resolve(cands: Vec<Candidate>) -> Vec<Resolved> {
    let all = resolve_raw(cands);
    let keep: Vec<bool> = all
        .iter()
        .enumerate()
        .map(|(i, a)| {
            !all.iter().enumerate().any(|(j, b)| {
                j != i
                    && b.folder.as_deref().is_some_and(|f| {
                        under(&a.cand.path, f) && a.folder.as_deref().is_none_or(|af| af.len() > f.len() || (af.len() == f.len() && j < i))
                    })
            })
        })
        .collect();
    all.into_iter().zip(keep).filter_map(|(a, k)| k.then_some(a)).collect()
}

fn resolve_raw(cands: Vec<Candidate>) -> Vec<Resolved> {
    let mut per_dir: HashMap<String, usize> = HashMap::new();
    for c in &cands {
        if let Some(d) = Path::new(&c.path).parent() {
            *per_dir.entry(d.display().to_string().to_lowercase()).or_default() += 1;
        }
    }
    cands
        .into_iter()
        .map(|c| {
            let dir = Path::new(&c.path).parent().map(|d| d.display().to_string().to_lowercase()).unwrap_or_default();
            let folder = app_folder(&c.path, per_dir.get(&dir).copied().unwrap_or(0));
            Resolved { cand: c, folder }
        })
        .collect()
}

fn covers(r: &Resolved, path_lc: &str) -> bool {
    r.cand.path.eq_ignore_ascii_case(path_lc)
        || sys32_to_wow(&r.cand.path).is_some_and(|w| w.eq_ignore_ascii_case(path_lc))
        || r.folder.as_deref().is_some_and(|f| under(path_lc, f))
}

fn display_name(path: &str) -> String {
    Path::new(path).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| path.to_string())
}

/// Every app ClickGuard can control, with its block state and live connections.
pub fn list() -> AppList {
    let (rules, live, cands) = std::thread::scope(|s| {
        let r = s.spawn(fw_rules);
        let l = s.spawn(live_connections);
        let c = candidates();
        (r.join().unwrap_or_default(), l.join().unwrap_or_default(), c)
    });
    let by_prog = rules_by_program(&rules);
    let mut apps = resolve(cands);

    // Programs online right now, or with ClickGuard rules, that aren't listed yet.
    let win = windows_dir();
    let mut extra: Vec<(String, &'static str)> = Vec::new();
    for p in live.keys() {
        if !under(p, &win) && !apps.iter().any(|a| covers(a, p)) {
            extra.push((p.clone(), "online"));
        }
    }
    for p in by_prog.keys() {
        if !apps.iter().any(|a| covers(a, p)) && !extra.iter().any(|(e, _)| e == p) {
            extra.push((p.clone(), "rule"));
        }
    }
    let mut seen_extra = HashSet::new();
    for (p_lc, source) in extra {
        // Keep the original case from the live table or the rule when we can.
        let path = rules
            .iter()
            .map(|r| expand_vars(&r.program))
            .find(|r| r.eq_ignore_ascii_case(&p_lc))
            .or_else(|| find_case(&p_lc))
            .unwrap_or(p_lc.clone());
        if !seen_extra.insert(p_lc) {
            continue;
        }
        apps.push(Resolved {
            cand: Candidate { name: display_name(&path), path, publisher: String::new(), source, hint: None },
            folder: None,
        });
    }

    let mut out: Vec<AppEntry> = apps
        .iter()
        .map(|a| {
            let main_lc = a.cand.path.to_lowercase();
            let mine: Vec<&FwRule> = rules
                .iter()
                .filter(|r| {
                    r.desc.strip_prefix(DESC_PREFIX).is_some_and(|id| id.trim() == main_lc)
                        || (!r.program.is_empty() && covers(a, &expand_vars(&r.program).to_lowercase()))
                })
                .collect();
            let (state, missing) = if mine.is_empty() {
                ("allowed", 0)
            } else {
                let files = files_for(&a.cand.path, a.folder.as_deref());
                let missing = files
                    .iter()
                    .filter(|f| !by_prog.get(&f.to_lowercase()).is_some_and(|rs| rs.iter().any(|r| r.direction.eq_ignore_ascii_case("outbound"))))
                    .count();
                (if missing == 0 { "blocked" } else { "partial" }, missing)
            };
            let conns: Vec<&(u32, std::net::SocketAddr, std::net::SocketAddr)> =
                live.iter().filter(|(p, _)| covers(a, p)).flat_map(|(_, c)| c.iter()).collect();
            let mut remotes: Vec<String> = conns.iter().map(|c| c.2.to_string()).collect();
            remotes.sort();
            remotes.dedup();
            remotes.truncate(5);
            AppEntry {
                id: main_lc,
                name: a.cand.name.clone(),
                path: a.cand.path.clone(),
                folder: a.folder.clone().unwrap_or_default(),
                publisher: a.cand.publisher.clone(),
                source: a.cand.source.to_string(),
                state: state.to_string(),
                rules: mine.len(),
                missing,
                online: conns.len(),
                remotes,
                protected: protected_reason(&a.cand.path).map(str::to_string),
                hint: a.cand.hint.clone(),
                exists: Path::new(&a.cand.path).is_file(),
            }
        })
        .collect();
    out.sort_by(|a, b| {
        let rank = |e: &AppEntry| if e.state != "allowed" { 0 } else if e.online > 0 { 1 } else { 2 };
        rank(a).cmp(&rank(b)).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    AppList { apps: out, admin: crate::harden::is_admin() }
}

/// The real-case spelling of a lowercase path, from the file system.
fn find_case(p_lc: &str) -> Option<String> {
    let pb = PathBuf::from(p_lc);
    std::fs::canonicalize(&pb).ok().map(|c| c.display().to_string().trim_start_matches(r"\\?\").to_string())
}

/// The files that `set_blocked(path, true)` would block, for the UI to show first.
pub fn files(path: &str) -> Vec<String> {
    let r = locate(path);
    files_for(&r.cand.path, r.folder.as_deref())
}

/// The listed app for `path` (with its folder rule), or the bare program.
fn locate(path: &str) -> Resolved {
    resolve(candidates())
        .into_iter()
        .find(|r| r.cand.path.eq_ignore_ascii_case(path))
        .unwrap_or_else(|| Resolved {
            cand: Candidate { name: display_name(path), path: path.to_string(), publisher: String::new(), source: "rule", hint: None },
            folder: None,
        })
}

// ------------------------------------------------------------------ block / allow

/// Cut an app off the internet (`blocked = true`) or give it back (`false`).
/// Blocking again fills in rules for program files that appeared since (app updates).
pub fn set_blocked(path: &str, blocked: bool) -> anyhow::Result<ApplyResult> {
    let path = path.trim().trim_matches('"');
    anyhow::ensure!(Path::new(path).is_absolute(), "need the program's full path");
    anyhow::ensure!(path.to_lowercase().ends_with(".exe"), "pick a program file (.exe)");
    let app = locate(path);
    let id = app.cand.path.to_lowercase();
    let rules = fw_rules();
    let files = files_for(&app.cand.path, app.folder.as_deref());
    let file_set: HashSet<String> = files.iter().map(|f| f.to_lowercase()).collect();

    if !blocked {
        let ids: Vec<&str> = rules
            .iter()
            .filter(|r| {
                r.desc.strip_prefix(DESC_PREFIX).is_some_and(|d| d.trim() == id)
                    || (!r.program.is_empty() && {
                        let p = expand_vars(&r.program).to_lowercase();
                        file_set.contains(&p) || covers(&app, &p)
                    })
            })
            .map(|r| r.id.as_str())
            .collect();
        if !ids.is_empty() {
            let list = ids.iter().map(|i| format!("'{}'", q(i))).collect::<Vec<_>>().join(",");
            run(&format!("Remove-NetFirewallRule -Name @({list})"))?;
        }
        crate::store::log_event(
            "firewall",
            crate::rules::Severity::Low,
            &format!("Internet allowed again for {} ({} firewall rules removed)", app.cand.name, ids.len()),
            &app.cand.path,
        );
        return Ok(ApplyResult { state: "allowed".into(), added: 0, removed: ids.len(), dropped: 0, still_online: 0 });
    }

    anyhow::ensure!(Path::new(path).is_file(), "program not found: {path}");
    if let Some(why) = protected_reason(path) {
        anyhow::bail!("can't block {}: {why}", display_name(path));
    }
    let by_prog = rules_by_program(&rules);
    let name: String = app.cand.name.chars().filter(|c| !c.is_control()).take(60).collect();
    let mut script = String::new();
    let mut added = 0;
    for f in &files {
        if protected_reason(f).is_some() {
            continue;
        }
        let have = by_prog.get(&f.to_lowercase());
        let exe = Path::new(f).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        for dir in ["Outbound", "Inbound"] {
            if have.is_some_and(|rs| rs.iter().any(|r| r.direction.eq_ignore_ascii_case(dir))) {
                continue;
            }
            let arrow = if dir == "Outbound" { "out" } else { "in" };
            script.push_str(&format!(
                "New-NetFirewallRule -DisplayName '{}' -Description '{}' -Group '{GROUP}' -Direction {dir} -Action Block -Program '{}' -Profile Any | Out-Null; ",
                q(&format!("ClickGuard block: {name} ({exe}, {arrow})")),
                q(&format!("{DESC_PREFIX}{id}")),
                q(f)
            ));
            added += 1;
        }
    }
    if !script.is_empty() {
        run(&script)?;
    }
    let dropped = drop_connections(&file_set);
    std::thread::sleep(Duration::from_millis(300));
    let still_online = live_connections().iter().filter(|(p, _)| file_set.contains(*p)).map(|(_, c)| c.len()).sum();
    crate::store::log_event(
        "firewall",
        crate::rules::Severity::Low,
        &format!("Internet blocked for {} ({added} firewall rules, {dropped} live connections cut)", app.cand.name),
        &app.cand.path,
    );
    Ok(ApplyResult { state: "blocked".into(), added, removed: 0, dropped, still_online })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_icon_parsing() {
        assert_eq!(icon_exe(r#""C:\Program Files\App\app.exe",0"#).as_deref(), Some(r"C:\Program Files\App\app.exe"));
        assert_eq!(icon_exe(r"C:\App\app.exe,-101").as_deref(), Some(r"C:\App\app.exe"));
        assert_eq!(icon_exe(r"C:\App\app.ico"), None);
        assert_eq!(icon_exe(r"C:\Some,Folder\app.exe").as_deref(), Some(r"C:\Some,Folder\app.exe"));
    }

    #[test]
    fn uninstallers_are_skipped() {
        assert!(is_uninstaller("Uninstall Foo", r"C:\Foo\foo.exe"));
        assert!(is_uninstaller("Foo", r"C:\Foo\unins000.exe"));
        assert!(!is_uninstaller("Foo", r"C:\Foo\foo.exe"));
    }

    #[test]
    fn shared_folders_block_only_the_program() {
        let pf = std::env::var("ProgramFiles").unwrap();
        assert!(shared_folder(&pf));
        assert!(shared_folder(r"C:\"));
        assert!(shared_folder(&windows_dir()));
        assert!(shared_folder(&format!("{}\\System32", windows_dir())));
        assert!(!shared_folder(&format!("{pf}\\SomeVendor\\App")));
        assert_eq!(app_folder(&format!("{pf}\\Vendor\\App\\app.exe"), 1).as_deref(), Some(format!("{pf}\\Vendor\\App").as_str()));
        assert_eq!(app_folder(&format!("{pf}\\Vendor\\App\\app.exe"), 2), None);
        assert_eq!(app_folder(&format!("{pf}\\app.exe"), 1), None);
    }

    #[test]
    fn core_windows_is_protected_but_download_tools_are_not() {
        let win = std::env::var("SystemRoot").unwrap();
        assert!(protected_reason(&format!(r"{win}\System32\svchost.exe")).is_some());
        assert!(protected_reason(&format!(r"{win}\System32\WindowsPowerShell\v1.0\powershell.exe")).is_none());
        assert!(protected_reason(&format!(r"{win}\SysWOW64\mshta.exe")).is_none());
        assert!(protected_reason(r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe").is_some());
        assert!(protected_reason(r"C:\Program Files\Vendor\app.exe").is_none());
    }

    #[test]
    fn powershell_has_a_wow64_twin() {
        let win = std::env::var("SystemRoot").unwrap();
        let p = format!(r"{win}\System32\WindowsPowerShell\v1.0\powershell.exe");
        let f = files_for(&p, None);
        assert!(f.len() == 2 && f[1].to_lowercase().contains("syswow64"), "{f:?}");
    }
}
