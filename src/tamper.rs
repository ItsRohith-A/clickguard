//! Tamper watch: settings malware quietly changes to spy on or protect itself.
//!
//! - Web proxy / PAC hijack (routes your browsing through the attacker)
//! - hosts file redirects (block security sites, or send banks to a fake IP)
//! - New trusted root certificates (lets an attacker read HTTPS traffic)
//! - Rogue public DNS servers
//! - Microsoft Defender exclusions (malware hides its folder from scans)
//! - New Windows services (persistence)
//!
//! Change-based checks compare with a baseline saved on first run
//! (%LOCALAPPDATA%\clickguard\baseline.json); `accept_baseline` re-saves it.

use crate::rules::Severity;
use crate::scan::{powershell, Finding, Fix};
use crate::store;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use winreg::enums::HKEY_CURRENT_USER;
use winreg::RegKey;

pub const INTERNET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
pub const HOSTS: &str = r"C:\Windows\System32\drivers\etc\hosts";

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Baseline {
    pub proxy: String,
    pub root_certs: Vec<String>,
    pub services: Vec<String>,
    /// None = baseline was taken without admin, so exclusions were never seen.
    #[serde(default)]
    pub defender_exclusions: Option<Vec<String>>,
}

#[derive(Debug, Default, Clone)]
struct Current {
    proxy: String,
    proxy_enabled: bool,
    pac: String,
    root_certs: Vec<(String, String, bool)>, // thumbprint, subject, current-user store
    services: Vec<(String, String)>,         // name, path
    defender_exclusions: Option<Vec<String>>, // None = not admin
    dns_servers: Vec<(String, String)>,       // interface, server
}

fn baseline_path() -> std::path::PathBuf {
    store::data_dir().join("baseline.json")
}

fn ps_items(script: &str) -> Vec<serde_json::Value> {
    let Ok(out) = powershell(script) else { return vec![] };
    match serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap_or_default() {
        serde_json::Value::Array(a) => a,
        o @ serde_json::Value::Object(_) => vec![o],
        _ => vec![],
    }
}

fn read_current() -> Current {
    let mut c = Current::default();
    if let Ok(k) = RegKey::predef(HKEY_CURRENT_USER).open_subkey(INTERNET_SETTINGS) {
        c.proxy_enabled = k.get_value::<u32, _>("ProxyEnable").map(|v| v == 1).unwrap_or(false);
        c.proxy = k.get_value::<String, _>("ProxyServer").unwrap_or_default();
        c.pac = k.get_value::<String, _>("AutoConfigURL").unwrap_or_default();
    }
    for it in ps_items(
        r#"@(Get-ChildItem Cert:\CurrentUser\Root, Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ t = $_.Thumbprint; s = $_.Subject; u = ($_.PSParentPath -like '*CurrentUser*') } }) | ConvertTo-Json -Compress"#,
    ) {
        if let Some(t) = it["t"].as_str() {
            c.root_certs.push((t.to_string(), it["s"].as_str().unwrap_or("").to_string(), it["u"].as_bool().unwrap_or(false)));
        }
    }
    for it in ps_items(
        r#"@(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ n = $_.Name; p = [string]$_.PathName } }) | ConvertTo-Json -Compress"#,
    ) {
        if let Some(n) = it["n"].as_str() {
            c.services.push((n.to_string(), it["p"].as_str().unwrap_or("").to_string()));
        }
    }
    let ex = ps_items(
        r#"$p = Get-MpPreference -ErrorAction SilentlyContinue; if ($p) { @(@($p.ExclusionPath | ForEach-Object { "path:$_" }) + @($p.ExclusionProcess | ForEach-Object { "process:$_" }) + @($p.ExclusionExtension | ForEach-Object { "extension:$_" })) | Where-Object { $_ -and $_ -notmatch ':$' } | ForEach-Object { [pscustomobject]@{ v = $_ } } | ConvertTo-Json -Compress }"#,
    );
    let ex: Vec<String> = ex.iter().filter_map(|i| i["v"].as_str().map(String::from)).collect();
    c.defender_exclusions = if ex.iter().any(|e| e.contains("N/A")) { None } else { Some(ex) };
    for it in ps_items(
        r#"@(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses } | ForEach-Object { $a = $_.InterfaceAlias; $_.ServerAddresses | ForEach-Object { [pscustomobject]@{ i = $a; s = $_ } } }) | ConvertTo-Json -Compress"#,
    ) {
        if let (Some(i), Some(s)) = (it["i"].as_str(), it["s"].as_str()) {
            c.dns_servers.push((i.to_string(), s.to_string()));
        }
    }
    c
}

fn proxy_sig(c: &Current) -> String {
    format!("{}|{}|{}", c.proxy_enabled, c.proxy, c.pac)
}

fn to_baseline(c: &Current) -> Baseline {
    Baseline {
        proxy: proxy_sig(c),
        root_certs: c.root_certs.iter().map(|r| r.0.clone()).collect(),
        services: c.services.iter().map(|s| s.0.clone()).collect(),
        defender_exclusions: c.defender_exclusions.clone(),
    }
}

/// Save the current state as "known good".
pub fn accept_baseline() -> anyhow::Result<()> {
    let b = to_baseline(&read_current());
    std::fs::write(baseline_path(), serde_json::to_string_pretty(&b)?)?;
    Ok(())
}

fn load_or_create_baseline(c: &Current) -> (Baseline, bool) {
    if let Some(mut b) = std::fs::read_to_string(baseline_path()).ok().and_then(|s| serde_json::from_str::<Baseline>(&s).ok()) {
        // Baseline from a non-admin run never saw Defender exclusions: adopt the
        // current ones instead of calling every old exclusion "NEW".
        // (Older baselines stored [] for "not seen".)
        if b.defender_exclusions.as_ref().is_none_or(|v| v.is_empty()) && c.defender_exclusions.is_some() {
            b.defender_exclusions = c.defender_exclusions.clone();
            let _ = std::fs::write(baseline_path(), serde_json::to_string_pretty(&b).unwrap_or_default());
        }
        return (b, false);
    }
    let b = to_baseline(c);
    let _ = std::fs::write(baseline_path(), serde_json::to_string_pretty(&b).unwrap_or_default());
    (b, true)
}

const SECURITY_SITES: &[&str] = &[
    "microsoft.com", "windowsupdate.com", "windows.com", "live.com", "virustotal.com", "malwarebytes.com",
    "kaspersky.com", "eset.com", "avast.com", "avg.com", "bitdefender.com", "norton.com", "mcafee.com",
    "sophos.com", "trendmicro.com", "f-secure.com", "crowdstrike.com", "sentinelone.com", "github.com",
    "google.com", "googleapis.com", "abuse.ch",
];
const PHISH_TARGETS: &[&str] = &[
    "paypal.com", "google.com", "facebook.com", "instagram.com", "apple.com", "amazon.com",
    "binance.com", "coinbase.com", "metamask.io", "steamcommunity.com", "outlook.com", "office.com",
];
const KNOWN_DNS: &[&str] = &[
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222",
    "208.67.220.220", "94.140.14.14", "94.140.15.15", "76.76.2.0", "76.76.10.0", "185.228.168.9",
];

fn matches_site(host: &str, sites: &[&str]) -> bool {
    sites.iter().any(|s| host == *s || host.ends_with(&format!(".{s}")))
}

fn is_private_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>()
        .map(|ip| match ip {
            std::net::IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified(),
            std::net::IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
        })
        .unwrap_or(false)
}

fn hosts_findings(f: &mut Vec<Finding>) {
    let Ok(text) = std::fs::read_to_string(HOSTS) else { return };
    // Group by (severity, reason, target IP) so 50 lines of one redirect list = 1 finding.
    type HostsGroup = (Severity, &'static str, String, Vec<String>, Vec<String>);
    let mut groups: Vec<HostsGroup> = Vec::new();
    for line in text.lines() {
        let t = line.trim().trim_start_matches('\u{feff}').trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut parts = t.split_whitespace();
        let Some(ip) = parts.next() else { continue };
        if ip.parse::<std::net::IpAddr>().is_err() {
            continue;
        }
        let hosts: Vec<String> = parts.take_while(|h| !h.starts_with('#')).map(|h| h.to_lowercase()).collect();
        let sinkhole = ip == "0.0.0.0" || ip == "127.0.0.1" || ip == "::1";
        let Some((sev, why, host)) = hosts.iter().find_map(|h| {
            if matches_site(h, SECURITY_SITES) && sinkhole {
                Some((Severity::High, "hosts file blocks security/update sites (malware does this to stop removal)", h))
            } else if matches_site(h, PHISH_TARGETS) && !sinkhole {
                Some((Severity::Critical, "hosts file sends login/payment sites to a different IP (phishing redirect)", h))
            } else if !sinkhole && !is_private_ip(ip) {
                Some((Severity::Medium, "hosts file redirects domains to an external IP", h))
            } else {
                None
            }
        }) else {
            continue;
        };
        match groups.iter_mut().find(|g| g.0 == sev && g.1 == why && g.2 == ip) {
            Some(g) => {
                g.3.push(host.clone());
                g.4.push(line.to_string());
            }
            None => groups.push((sev, why, ip.to_string(), vec![host.clone()], vec![line.to_string()])),
        }
    }
    for (sev, why, ip, hosts, lines) in groups {
        let shown = if hosts.len() > 3 { format!("{} and {} more", hosts[..3].join(", "), hosts.len() - 3) } else { hosts.join(", ") };
        f.push(Finding {
            severity: sev,
            area: "tamper",
            location: format!("hosts: {shown} -> {ip}"),
            reason: why.into(),
            evidence: lines.join("\n"),
            fix: Some(Fix::CommentHostsLines { lines }),
        });
    }
}

/// All tamper findings (used by scan). Change-based checks are skipped on the very first run.
pub fn check(f: &mut Vec<Finding>) {
    let c = read_current();
    let (base, fresh) = load_or_create_baseline(&c);

    // Proxy / PAC
    if c.proxy_enabled || !c.pac.is_empty() {
        let changed = !fresh && proxy_sig(&c) != base.proxy;
        f.push(Finding {
            severity: if changed { Severity::High } else { Severity::Medium },
            area: "tamper",
            location: if c.pac.is_empty() { format!("Web proxy {}", c.proxy) } else { format!("Proxy script {}", c.pac) },
            reason: if changed {
                "web proxy was turned on/changed since the baseline: all browsing can be intercepted".into()
            } else {
                "a web proxy is configured: fine at work, suspicious at home".into()
            },
            evidence: format!("ProxyEnable={} ProxyServer={} AutoConfigURL={}", c.proxy_enabled, c.proxy, c.pac),
            fix: Some(Fix::ResetProxy),
        });
    }

    hosts_findings(f);

    // Root certificates
    if !fresh {
        let known: HashSet<&String> = base.root_certs.iter().collect();
        for (thumb, subject, current_user) in &c.root_certs {
            if !known.contains(thumb) {
                f.push(Finding {
                    severity: if *current_user { Severity::High } else { Severity::Medium },
                    area: "tamper",
                    location: format!("New trusted root certificate: {subject}"),
                    reason: if *current_user {
                        "a root certificate was added to YOUR store: lets someone read your HTTPS traffic. Remove it in certmgr.msc unless you added it.".into()
                    } else {
                        "new machine root certificate (Windows Update adds some; check the name)".into()
                    },
                    evidence: format!("thumbprint {thumb}"),
                    fix: None,
                });
            }
        }
    }

    // DNS servers
    for (iface, srv) in &c.dns_servers {
        if !is_private_ip(srv) && !KNOWN_DNS.contains(&srv.as_str()) {
            f.push(Finding {
                severity: Severity::Medium,
                area: "tamper",
                location: format!("DNS server {srv} on {iface}"),
                reason: "unknown public DNS server: malware sets one to redirect sites. Fine if your ISP/VPN set it.".into(),
                evidence: String::new(),
                fix: None,
            });
        }
    }

    // Defender exclusions (visible only as admin)
    if let Some(ex) = &c.defender_exclusions {
        let known: HashSet<&String> = base.defender_exclusions.iter().flatten().collect();
        for e in ex {
            let new = !fresh && !known.contains(e);
            let (kind, value) = e.split_once(':').unwrap_or(("path", e));
            f.push(Finding {
                severity: if new { Severity::High } else { Severity::Medium },
                area: "tamper",
                location: format!("Defender exclusion ({kind}): {value}"),
                reason: if new {
                    "NEW Defender exclusion: malware adds these to hide from scans".into()
                } else {
                    "Defender skips this; make sure you added it on purpose".into()
                },
                evidence: String::new(),
                fix: Some(Fix::RemoveDefenderExclusion { kind: kind.to_string(), value: value.to_string() }),
            });
        }
    }

    // New services
    if !fresh {
        let known: HashSet<&String> = base.services.iter().collect();
        for (name, path) in &c.services {
            if known.contains(name) {
                continue;
            }
            let p = path.to_lowercase();
            let bad = crate::net::user_writable(&p)
                || ["powershell", "cmd.exe /c", "mshta", "wscript", "cscript", "rundll32", "deno"].iter().any(|x| p.contains(x));
            // Windows Update adds built-in services (svchost groups, System32 drivers) regularly.
            let windows = p.starts_with(r"c:\windows\system32\svchost.exe")
                || p.starts_with(r"\systemroot\system32\")
                || p.starts_with(r"system32\drivers\");
            if !bad && windows {
                continue;
            }
            f.push(Finding {
                severity: if bad { Severity::High } else { Severity::Low },
                area: "tamper",
                location: format!("New service: {name}"),
                reason: if bad {
                    "new service runs a script or a program from a user folder (persistence)".into()
                } else {
                    "new service installed since the baseline".into()
                },
                evidence: path.clone(),
                fix: None,
            });
        }
    }
}
