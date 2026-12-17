//! Outbound connection monitor: who on this PC talks to what on the internet.
//!
//! Polls the TCP table (with owning PID), maps IPs to domains via the Windows DNS
//! cache, scores each new connection, and keeps a live list for the app. High/Critical
//! connections are alerted; Critical ones can be auto-blocked (firewall) and killed.
//!
//! What it looks for: data-exfiltration channels used by infostealers (Telegram bot API,
//! Discord webhooks, paste / file-drop sites, tunnels), IP-lookup recon, Tor / RAT ports,
//! script hosts and unsigned programs from Temp/Downloads going online, and abuse.ch
//! threat-intel matches.

use crate::rules::Severity;
use crate::{firewall, guard, intel, procwatch, scan, store};
use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[derive(Debug, Clone, Serialize)]
pub struct Conn {
    pub time: String,
    pub pid: u32,
    pub process: String,
    pub path: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub domain: Option<String>,
    pub severity: Option<Severity>,
    pub reasons: Vec<String>,
    pub signed: Option<bool>,
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen_label: Option<String>,
}

static RECENT: LazyLock<Mutex<VecDeque<Conn>>> = LazyLock::new(|| Mutex::new(VecDeque::new()));
/// True when live ETW DNS attribution is running (admin).
pub static ETW_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
const MAX_RECENT: usize = 2000;

/// Newest first. `min` filters by severity (None = everything).
pub fn recent(min: Option<Severity>, limit: usize) -> Vec<Conn> {
    RECENT
        .lock()
        .unwrap()
        .iter()
        .rev()
        .filter(|c| min.is_none() || c.severity >= min)
        .take(limit)
        .cloned()
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct NetStats {
    pub total: usize,
    pub suspicious: usize,
    pub critical: usize,
    pub processes: usize,
}

pub fn stats() -> NetStats {
    let r = RECENT.lock().unwrap();
    NetStats {
        total: r.len(),
        suspicious: r.iter().filter(|c| c.severity >= Some(Severity::Medium)).count(),
        critical: r.iter().filter(|c| c.severity == Some(Severity::Critical)).count(),
        processes: r.iter().map(|c| c.process.as_str()).collect::<HashSet<_>>().len(),
    }
}

// ---------------- classification ----------------

const BROWSERS: &[&str] = &[
    "chrome.exe", "msedge.exe", "brave.exe", "firefox.exe", "opera.exe", "vivaldi.exe",
    "arc.exe", "msedgewebview2.exe", "librewolf.exe", "waterfox.exe", "chromium.exe",
];

const SCRIPT_HOSTS: &[&str] = &[
    "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
    "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "deno.exe", "bun.exe", "msbuild.exe",
    "installutil.exe", "regasm.exe", "regsvcs.exe", "cmstp.exe",
];

struct Channel {
    suffix: &'static str,
    what: &'static str,
    /// Programs that legitimately talk to it (besides browsers).
    owners: &'static [&'static str],
    recon: bool,
}

const fn ch(suffix: &'static str, what: &'static str, owners: &'static [&'static str]) -> Channel {
    Channel { suffix, what, owners, recon: false }
}
const fn recon(suffix: &'static str) -> Channel {
    Channel { suffix, what: "public-IP lookup (stealers do this before sending data)", owners: &[], recon: true }
}

const CHANNELS: &[Channel] = &[
    ch("api.telegram.org", "Telegram bot API — infostealers upload stolen data here", &["telegram.exe"]),
    ch("discord.com", "Discord — webhooks are a common stolen-data drop", &["discord.exe", "discordcanary.exe", "discordptb.exe"]),
    ch("discordapp.com", "Discord — webhooks are a common stolen-data drop", &["discord.exe", "discordcanary.exe", "discordptb.exe"]),
    ch("pastebin.com", "paste site — used to stage payloads / drop data", &[]),
    ch("paste.ee", "paste site", &[]),
    ch("rentry.co", "paste site", &[]),
    ch("hastebin.com", "paste site", &[]),
    ch("transfer.sh", "anonymous file drop", &[]),
    ch("gofile.io", "anonymous file drop", &[]),
    ch("file.io", "anonymous file drop", &[]),
    ch("0x0.st", "anonymous file drop", &[]),
    ch("tmpfiles.org", "anonymous file drop", &[]),
    ch("catbox.moe", "anonymous file drop", &[]),
    ch("temp.sh", "anonymous file drop", &[]),
    ch("bashupload.com", "anonymous file drop", &[]),
    ch("ufile.io", "anonymous file drop", &[]),
    ch("anonfiles.com", "anonymous file drop", &[]),
    ch("mega.nz", "MEGA file sharing", &["megasync.exe"]),
    ch("ngrok.io", "ngrok tunnel — attackers hide C2 behind it", &["ngrok.exe"]),
    ch("ngrok-free.app", "ngrok tunnel — attackers hide C2 behind it", &["ngrok.exe"]),
    ch("ngrok.app", "ngrok tunnel", &["ngrok.exe"]),
    ch("trycloudflare.com", "Cloudflare quick tunnel — used by ClickFix campaigns", &["cloudflared.exe"]),
    ch("duckdns.org", "dynamic DNS — common for RAT command servers", &[]),
    ch("ddns.net", "dynamic DNS — common for RAT command servers", &[]),
    ch("hopto.org", "dynamic DNS — common for RAT command servers", &[]),
    ch("serveo.net", "SSH tunnel service", &[]),
    ch("loca.lt", "localtunnel", &[]),
    ch("webhook.site", "request catcher — used for exfiltration", &[]),
    ch("pipedream.net", "request catcher — used for exfiltration", &[]),
    recon("ipinfo.io"),
    recon("ip-api.com"),
    recon("api.ipify.org"),
    recon("icanhazip.com"),
    recon("ifconfig.me"),
    recon("checkip.amazonaws.com"),
    recon("ipwho.is"),
];

const TOR_PORTS: &[u16] = &[9001, 9030, 9050, 9051, 9150];
const RAT_PORTS: &[u16] = &[1337, 31337, 4444, 4782, 5552, 6606, 7707, 8808, 6666, 6667, 6697];

fn channel_for(domain: &str) -> Option<&'static Channel> {
    let d = domain.to_lowercase();
    CHANNELS.iter().find(|c| d == c.suffix || d.ends_with(&format!(".{}", c.suffix)))
}

pub fn user_writable(path: &str) -> bool {
    let p = path.to_lowercase();
    [
        "\\appdata\\local\\temp\\",
        "\\windows\\temp\\",
        "\\downloads\\",
        "\\desktop\\",
        "\\users\\public\\",
        "\\appdata\\roaming\\",
    ]
    .iter()
    .any(|x| p.contains(x))
        || (p.starts_with("c:\\programdata\\") && p.matches('\\').count() <= 3)
}

fn is_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified() || v.is_broadcast() || v.octets()[0] == 100 && (64..128).contains(&v.octets()[1]),
        IpAddr::V6(v) => {
            v.is_loopback() || v.is_unspecified() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80
                || v.to_ipv4_mapped().map(|m| is_local(&IpAddr::V4(m))).unwrap_or(false)
        }
    }
}

/// Score one connection. Returns (severity, reasons).
pub fn classify(name: &str, path: &str, ip: &IpAddr, port: u16, domain: Option<&str>, signed: Option<bool>) -> (Option<Severity>, Vec<String>) {
    let mut sev: Option<Severity> = None;
    let mut why = Vec::new();
    let bump = |s: Severity, r: String, sev: &mut Option<Severity>, why: &mut Vec<String>| {
        *sev = (*sev).max(Some(s));
        why.push(r);
    };

    let name = name.to_lowercase();
    let browser = BROWSERS.contains(&name.as_str());
    let script = SCRIPT_HOSTS.contains(&name.as_str());
    let writable = user_writable(path);
    let untrusted = writable && signed != Some(true);

    if let Some((source, s)) = intel::ip_hit(ip) {
        bump(s, format!("IP is on the {source} threat list"), &mut sev, &mut why);
    }
    if let Some(d) = domain {
        if intel::is_bad_domain(d) {
            bump(Severity::Critical, format!("{d} is on a malware/phishing threat list"), &mut sev, &mut why);
        }
        if let Some(c) = channel_for(d) {
            if !browser && !c.owners.contains(&name.as_str()) {
                let s = if script || untrusted {
                    Severity::Critical
                } else if c.recon {
                    Severity::Medium
                } else {
                    Severity::High
                };
                bump(s, format!("{d}: {}", c.what), &mut sev, &mut why);
            }
        }
    }
    if TOR_PORTS.contains(&port) && !name.starts_with("tor") {
        bump(Severity::High, format!("port {port} is used by Tor"), &mut sev, &mut why);
    }
    if RAT_PORTS.contains(&port) {
        let s = if script || untrusted { Severity::High } else { Severity::Medium };
        bump(s, format!("port {port} is common for remote-access trojans"), &mut sev, &mut why);
    }
    if script {
        if domain.is_none() {
            bump(Severity::High, format!("{name} connected to a bare IP address"), &mut sev, &mut why);
        } else {
            bump(Severity::Medium, format!("{name} (script host) went online"), &mut sev, &mut why);
        }
    }
    if writable {
        // Validly signed apps in AppData (VS Code, Discord, Claude, Teams...) are normal;
        // abused signed tools like deno.exe are caught as script hosts above.
        // `None` = the program file is gone, so it can't be checked. Self-updating apps (Claude
        // Code, VS Code, Discord) rename the running exe to `*.old*` and delete it: that is not
        // "unsigned". A file deleted any other way while it runs is still worth a look.
        let self_update = path.to_lowercase().contains(".old");
        match signed {
            Some(true) => {}
            Some(false) => bump(Severity::High, "unsigned program from Temp/Downloads/AppData went online".into(), &mut sev, &mut why),
            None if self_update => {}
            None => bump(Severity::Medium, "program from Temp/Downloads/AppData went online, and its file was deleted while running".into(), &mut sev, &mut why),
        }
    }
    if !browser && domain.is_none() && port != 443 && port != 80 && sev.is_none() {
        bump(Severity::Low, "bare IP on an unusual port".into(), &mut sev, &mut why);
    }
    (sev, why)
}

// ---------------- IP -> domain ----------------
//
// Best source: live ETW events from Microsoft-Windows-DNS-Client (every lookup, even
// with DNS-over-HTTPS) — needs admin. Fallback: polling the Windows DNS cache.

static DNS_MAP: LazyLock<Mutex<HashMap<IpAddr, String>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
const DNS_CLIENT_PROVIDER: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";
const ETW_SESSION: &str = "ClickGuard-DNS";

fn remember(ip: IpAddr, name: &str) {
    let mut m = DNS_MAP.lock().unwrap();
    if m.len() > 100_000 {
        m.clear();
    }
    m.insert(ip, name.to_lowercase());
}

fn domain_of(ip: &IpAddr) -> Option<String> {
    DNS_MAP.lock().unwrap().get(ip).cloned()
}

/// Start the ETW DNS listener. Returns false when not admin / unavailable.
fn start_etw_dns() -> bool {
    use ferrisetw::parser::Parser;
    use ferrisetw::provider::Provider;
    use ferrisetw::schema_locator::SchemaLocator;
    use ferrisetw::trace::UserTrace;
    use ferrisetw::EventRecord;

    // A crashed previous run may have left the session behind.
    let _ = crate::scan::quiet("logman").args(["stop", ETW_SESSION, "-ets"]).output();

    let callback = |rec: &EventRecord, locator: &SchemaLocator| {
        if rec.event_id() != 3008 {
            return;
        }
        let Ok(schema) = locator.event_schema(rec) else { return };
        let parser = Parser::create(rec, &schema);
        let Ok(name) = parser.try_parse::<String>("QueryName") else { return };
        let results: String = parser.try_parse("QueryResults").unwrap_or_default();
        for tok in results.split(';') {
            let t = tok.trim().trim_start_matches("::ffff:");
            if let Ok(ip) = t.parse::<IpAddr>() {
                remember(ip, &name);
            }
        }
    };
    let provider = Provider::by_guid(DNS_CLIENT_PROVIDER).add_callback(callback).build();
    match UserTrace::new().named(ETW_SESSION.to_string()).enable(provider).start_and_process() {
        Ok(trace) => {
            // Keep the session alive for the life of the process.
            std::mem::forget(trace);
            true
        }
        Err(_) => false,
    }
}

#[derive(Default)]
struct DnsCache {
    last: Option<Instant>,
}

impl DnsCache {
    fn refresh_if_older(&mut self, age: Duration) {
        if self.last.map(|t| t.elapsed() < age).unwrap_or(false) {
            return;
        }
        self.last = Some(Instant::now());
        let script = "@(Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 1 -or $_.Type -eq 28 } | ForEach-Object { [pscustomobject]@{ e = $_.Entry; d = $_.Data } }) | ConvertTo-Json -Compress";
        let Ok(out) = scan::powershell(script) else { return };
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        let items = match v {
            serde_json::Value::Array(a) => a,
            o @ serde_json::Value::Object(_) => vec![o],
            _ => vec![],
        };
        for it in items {
            if let (Some(e), Some(d)) = (it["e"].as_str(), it["d"].as_str()) {
                if let Ok(ip) = d.parse::<IpAddr>() {
                    remember(ip, e);
                }
            }
        }
    }
}

// ---------------- signature cache ----------------

fn check_signatures(paths: &[String], cache: &mut HashMap<String, Option<bool>>) {
    let todo: Vec<&String> = paths.iter().filter(|p| !p.is_empty() && !cache.contains_key(*p)).collect();
    if todo.is_empty() {
        return;
    }
    let list = todo.iter().map(|p| format!("'{}'", p.replace('\'', "''"))).collect::<Vec<_>>().join(",");
    let script = format!(
        "@({list}) | ForEach-Object {{ [pscustomobject]@{{ p = $_; s = [string](Get-AuthenticodeSignature -LiteralPath $_ -ErrorAction SilentlyContinue).Status }} }} | ConvertTo-Json -Compress"
    );
    let mut got = HashMap::new();
    if let Ok(out) = scan::powershell(&script) {
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        let items = match v {
            serde_json::Value::Array(a) => a,
            o @ serde_json::Value::Object(_) => vec![o],
            _ => vec![],
        };
        for it in items {
            if let (Some(p), Some(s)) = (it["p"].as_str(), it["s"].as_str()) {
                got.insert(p.to_string(), Some(s == "Valid"));
            }
        }
    }
    for p in todo {
        // A file that no longer exists can't be checked: unknown, not unsigned.
        let v = if std::path::Path::new(p).exists() { Some(got.get(p).copied().flatten().unwrap_or(false)) } else { None };
        cache.insert(p.clone(), v);
    }
}

// ---------------- monitor loop ----------------

pub fn run() {
    // Threat-intel refresh in the background (download only).
    std::thread::spawn(|| loop {
        intel::ensure_fresh();
        std::thread::sleep(Duration::from_secs(6 * 3600));
    });

    let etw = crate::harden::is_admin() && start_etw_dns();
    ETW_ACTIVE.store(etw, Relaxed);

    let me = std::process::id();
    let Ok(mut sys) = System::new() else { return };
    let mut dns = DnsCache::default();
    let mut sigs: HashMap<String, Option<bool>> = HashMap::new();
    let mut seen: HashSet<(u32, IpAddr, u16)> = HashSet::new();
    let mut first_pass = true;

    loop {
        if !guard::NETWORK.load(Relaxed) {
            seen.clear();
            first_pass = true;
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        let sockets = match get_sockets_info(AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6, ProtocolFlags::TCP) {
            Ok(s) => s,
            Err(_) => {
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
        };

        let mut live = HashSet::new();
        let mut fresh = Vec::new();
        for s in sockets {
            let ProtocolSocketInfo::Tcp(t) = s.protocol_socket_info else { continue };
            if !matches!(t.state, TcpState::Established | TcpState::SynSent) || is_local(&t.remote_addr) {
                continue;
            }
            let pid = s.associated_pids.first().copied().unwrap_or(0);
            if pid <= 4 || pid == me {
                continue;
            }
            let key = (pid, t.remote_addr, t.remote_port);
            live.insert(key);
            if seen.insert(key) {
                fresh.push(key);
            }
        }
        seen.retain(|k| live.contains(k));

        if !fresh.is_empty() {
            if !etw && fresh.iter().any(|(_, ip, _)| domain_of(ip).is_none()) {
                dns.refresh_if_older(Duration::from_secs(3));
            }
            let pids: Vec<Pid> = fresh.iter().map(|k| Pid::from_u32(k.0)).collect();
            sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&pids),
                true,
                ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
            );
            let info = |pid: u32| -> (String, String) {
                sys.process(Pid::from_u32(pid))
                    .map(|p| {
                        (
                            p.name().to_string_lossy().to_lowercase(),
                            p.exe().map(|e| e.display().to_string()).unwrap_or_default(),
                        )
                    })
                    .unwrap_or_else(|| ("?".into(), String::new()))
            };
            let writable_paths: Vec<String> = fresh
                .iter()
                .map(|k| info(k.0).1)
                .filter(|p| user_writable(p))
                .collect();
            check_signatures(&writable_paths, &mut sigs);

            for (pid, ip, port) in fresh {
                let (name, path) = info(pid);
                let domain = domain_of(&ip);
                let signed = sigs.get(&path).copied().flatten();
                let (severity, mut reasons) = classify(&name, &path, &ip, port, domain.as_deref(), signed);
                let rep = if severity >= Some(Severity::Medium) {
                    crate::reputation::record_if_budgeted(&path, None)
                } else {
                    crate::reputation::lookup_path(&path)
                };
                if let Some(ref info) = rep {
                    if info.is_fresh_24h && signed == Some(false) && user_writable(&path) {
                        reasons.push(format!("fresh program ({})", info.first_seen_label));
                    }
                }
                let mut c = Conn {
                    time: chrono::Local::now().to_rfc3339(),
                    pid,
                    process: name,
                    path,
                    remote_ip: ip.to_string(),
                    remote_port: port,
                    domain,
                    severity,
                    reasons,
                    signed,
                    action: None,
                    first_seen: rep.as_ref().map(|r| r.first_seen.clone()),
                    first_seen_label: rep.map(|r| r.first_seen_label),
                };
                respond(&mut c, first_pass);
                let mut r = RECENT.lock().unwrap();
                r.push_back(c);
                while r.len() > MAX_RECENT {
                    r.pop_front();
                }
            }
        }
        first_pass = false;
        std::thread::sleep(Duration::from_millis(1500));
    }
}

fn respond(c: &mut Conn, first_pass: bool) {
    let Some(sev) = c.severity else { return };
    if sev < Severity::High {
        return;
    }
    let target = c.domain.clone().unwrap_or_else(|| c.remote_ip.clone());
    let mut actions = Vec::new();
    if sev == Severity::Critical && !first_pass {
        if guard::AUTOBLOCK.load(Relaxed) && !c.path.is_empty() {
            match firewall::block_program(&c.path) {
                Ok(_) => actions.push("blocked in firewall".to_string()),
                Err(e) => actions.push(format!("firewall block failed: {e}")),
            }
        }
        if guard::KILL.load(Relaxed) && procwatch::kill_pid_tree(c.pid) {
            actions.push("process killed".into());
        }
    }
    if !actions.is_empty() {
        c.action = Some(actions.join(", "));
    }
    store::log_event_meta(
        "network",
        sev,
        &format!(
            "{} (pid {}) -> {target}:{}{}",
            c.process,
            c.pid,
            c.remote_port,
            c.action.as_ref().map(|a| format!(" [{a}]")).unwrap_or_default()
        ),
        &format!("{} | {}", c.reasons.join("; "), c.path),
        store::EventMeta {
            kind: Some("network".into()),
            pid: Some(c.pid),
            process: Some(c.process.to_lowercase()),
            path: (!c.path.is_empty()).then(|| c.path.clone()),
            remote_ip: Some(c.remote_ip.clone()),
            domain: c.domain.clone(),
            port: Some(c.remote_port),
            rules: c.reasons.clone(),
            action: c.action.clone(),
            ..Default::default()
        },
    );
    store::notify_with_action(
        &format!("ClickGuard: suspicious connection by {}", c.process),
        &format!("{} → {target}. {}", c.process, c.reasons.first().cloned().unwrap_or_default()),
        Some("open:incidents"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sev(name: &str, path: &str, domain: Option<&str>, port: u16, signed: Option<bool>) -> Option<Severity> {
        classify(name, path, &"93.184.216.34".parse().unwrap(), port, domain, signed).0
    }

    #[test]
    fn stealer_to_telegram_is_critical() {
        assert_eq!(
            sev("deno.exe", r"C:\Users\x\AppData\Local\Microsoft\WinGet\Packages\Deno\deno.exe", Some("api.telegram.org"), 443, None),
            Some(Severity::Critical)
        );
        assert_eq!(
            sev("update.exe", r"C:\Users\x\AppData\Local\Temp\update.exe", Some("discord.com"), 443, Some(false)),
            Some(Severity::Critical)
        );
    }

    #[test]
    fn legit_apps_are_quiet() {
        assert_eq!(sev("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe", Some("api.telegram.org"), 443, None), None);
        assert_eq!(sev("discord.exe", r"C:\Users\x\AppData\Local\Discord\app-1\Discord.exe", Some("discord.com"), 443, Some(true)), None);
        assert_eq!(sev("code.exe", r"C:\Users\x\AppData\Local\Programs\Microsoft VS Code\Code.exe", Some("github.com"), 443, Some(true)), None);
    }

    #[test]
    fn unsigned_downloads_program_online_is_high() {
        assert_eq!(sev("setup.exe", r"C:\Users\x\Downloads\setup.exe", Some("example.com"), 443, Some(false)), Some(Severity::High));
    }

    #[test]
    fn self_updated_app_is_not_unsigned() {
        // Claude Code renames its running exe to claude.exe.old.<n> when it updates itself.
        let p = r"C:\Users\x\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe.old.1797398184276";
        assert_eq!(sev("claude.exe", p, None, 443, None), None);
        // Gone for another reason: a look, not an alarm.
        assert_eq!(sev("x.exe", r"C:\Users\x\AppData\Roaming\x.exe", Some("example.com"), 443, None), Some(Severity::Medium));
    }

    #[test]
    #[ignore]
    fn debug_live_sockets() {
        let s = get_sockets_info(AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6, ProtocolFlags::TCP).unwrap();
        let mut n = 0;
        for x in &s {
            if let ProtocolSocketInfo::Tcp(t) = &x.protocol_socket_info {
                if n < 15 {
                    println!("{:?} {}:{} pids={:?} local={}", t.state, t.remote_addr, t.remote_port, x.associated_pids, is_local(&t.remote_addr));
                }
                n += 1;
            }
        }
        println!("total tcp {n}; System::new ok = {}", System::new().is_ok());
    }

    #[test]
    fn local_ranges() {
        for ip in ["127.0.0.1", "192.168.0.5", "10.1.2.3", "::1", "fe80::1", "100.64.0.1"] {
            assert!(is_local(&ip.parse().unwrap()), "{ip}");
        }
        assert!(!is_local(&"8.8.8.8".parse().unwrap()));
    }
}
