//! Threat intelligence from free, open feeds (no account needed). Cached in
//! %LOCALAPPDATA%\clickguard\intel and refreshed every 24h. Only the lists are
//! downloaded; nothing about this PC is sent.
//!
//! - abuse.ch Feodo Tracker: confirmed botnet command-and-control IPs (critical)
//! - IPsum level 3 (stamparm): IPs listed on 3+ public blocklists (high)
//! - HaGeZi Threat Intelligence Feed (medium): malware / phishing / scam domains (critical)
//!
//! (abuse.ch URLhaus/ThreatFox exports need an Auth-Key since Oct 2026, so they are not used.)

use crate::rules::Severity;
use crate::store;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, SystemTime};

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Ip,
    Domain,
}

struct Source {
    id: &'static str,
    name: &'static str,
    url: &'static str,
    kind: Kind,
    severity: Severity,
}

const SOURCES: &[Source] = &[
    Source {
        id: "feodo",
        name: "abuse.ch Feodo botnet C2",
        url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        kind: Kind::Ip,
        severity: Severity::Critical,
    },
    Source {
        id: "ipsum3",
        name: "IPsum (on 3+ blocklists)",
        url: "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
        kind: Kind::Ip,
        severity: Severity::High,
    },
    Source {
        id: "hagezi-tif",
        name: "HaGeZi threat-intel domains",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",
        kind: Kind::Domain,
        severity: Severity::Critical,
    },
];

/// ip -> index into SOURCES
static BAD_IPS: LazyLock<RwLock<HashMap<IpAddr, usize>>> = LazyLock::new(|| RwLock::new(HashMap::new()));
static BAD_DOMAINS: LazyLock<RwLock<HashSet<String>>> = LazyLock::new(|| RwLock::new(HashSet::new()));

#[derive(Debug, Clone, Serialize)]
pub struct IntelStatus {
    pub bad_ips: usize,
    pub bad_domains: usize,
    pub updated: Option<String>,
    pub sources: Vec<SourceStatus>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceStatus {
    pub name: String,
    pub entries: usize,
    pub updated: Option<String>,
    pub error: Option<String>,
}

fn dir() -> PathBuf {
    let d = store::data_dir().join("intel");
    let _ = std::fs::create_dir_all(&d);
    d
}

fn file(s: &Source) -> PathBuf {
    dir().join(format!("{}.txt", s.id))
}

fn modified(p: &PathBuf) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

fn fmt_time(t: SystemTime) -> String {
    chrono::DateTime::<chrono::Local>::from(t).format("%Y-%m-%d %H:%M").to_string()
}

fn entries(s: &Source) -> Vec<String> {
    std::fs::read_to_string(file(s))
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        // IPsum lines are "ip<TAB>count"; hosts-style lines are "0.0.0.0 domain".
        .filter_map(|l| {
            let mut parts = l.split_whitespace();
            let first = parts.next()?;
            Some(match (s.kind, parts.next()) {
                (Kind::Domain, Some(second)) if first.parse::<IpAddr>().is_ok() => second.to_lowercase(),
                (Kind::Domain, _) => first.trim_start_matches("*.").to_lowercase(),
                (Kind::Ip, _) => first.to_string(),
            })
        })
        .collect()
}

/// Load cached lists into memory.
pub fn load() {
    let mut ips = HashMap::new();
    let mut domains = HashSet::new();
    for (i, s) in SOURCES.iter().enumerate() {
        for e in entries(s) {
            match s.kind {
                Kind::Ip => {
                    if let Ok(ip) = e.parse::<IpAddr>() {
                        // Keep the most severe source when lists overlap.
                        let cur = ips.get(&ip).map(|&j: &usize| SOURCES[j].severity);
                        if cur.map(|c| s.severity > c).unwrap_or(true) {
                            ips.insert(ip, i);
                        }
                    }
                }
                Kind::Domain => {
                    if e.contains('.') {
                        domains.insert(e);
                    }
                }
            }
        }
    }
    *BAD_IPS.write().unwrap() = ips;
    *BAD_DOMAINS.write().unwrap() = domains;
}

fn download(url: &str, to: &PathBuf) -> anyhow::Result<()> {
    let tmp = to.with_extension("tmp");
    let out = Command::new("curl.exe")
        .args(["-fsSL", "--max-time", "120", "-A", "ClickGuard", "-o"])
        .arg(&tmp)
        .arg(url)
        .output()?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp);
        anyhow::bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    std::fs::rename(&tmp, to)?;
    Ok(())
}

/// Download every feed (each independently), reload, and report per-source results.
pub fn update() -> anyhow::Result<IntelStatus> {
    let mut errors = HashMap::new();
    for s in SOURCES {
        if let Err(e) = download(s.url, &file(s)) {
            errors.insert(s.id, e.to_string());
        }
    }
    // Retired feed from older versions.
    let _ = std::fs::remove_file(dir().join("urlhaus_hosts.txt"));
    let _ = std::fs::remove_file(dir().join("feodo_ips.txt"));
    load();
    let mut st = status();
    for (s, ss) in SOURCES.iter().zip(st.sources.iter_mut()) {
        ss.error = errors.get(s.id).cloned();
    }
    if errors.len() == SOURCES.len() {
        anyhow::bail!("all threat feeds failed: {}", errors.values().next().cloned().unwrap_or_default());
    }
    Ok(st)
}

/// Update if any cache is missing or older than 24h. Errors are ignored (offline is fine).
pub fn ensure_fresh() {
    let stale = SOURCES.iter().any(|s| {
        modified(&file(s))
            .map(|t| SystemTime::now().duration_since(t).unwrap_or_default() > Duration::from_secs(24 * 3600))
            .unwrap_or(true)
    });
    if stale {
        let _ = update();
    } else if BAD_IPS.read().unwrap().is_empty() {
        load();
    }
}

pub fn status() -> IntelStatus {
    let ips = BAD_IPS.read().unwrap();
    let sources: Vec<SourceStatus> = SOURCES
        .iter()
        .enumerate()
        .map(|(i, s)| SourceStatus {
            name: s.name.to_string(),
            entries: match s.kind {
                Kind::Ip => ips.values().filter(|&&j| j == i).count(),
                Kind::Domain => BAD_DOMAINS.read().unwrap().len(),
            },
            updated: modified(&file(s)).map(fmt_time),
            error: None,
        })
        .collect();
    IntelStatus {
        bad_ips: ips.len(),
        bad_domains: BAD_DOMAINS.read().unwrap().len(),
        updated: SOURCES.iter().filter_map(|s| modified(&file(s))).min().map(fmt_time),
        sources,
    }
}

/// (source name, severity) when the IP is on a feed.
pub fn ip_hit(ip: &IpAddr) -> Option<(&'static str, Severity)> {
    BAD_IPS.read().unwrap().get(ip).map(|&i| (SOURCES[i].name, SOURCES[i].severity))
}

/// Exact match or any parent domain listed.
pub fn is_bad_domain(domain: &str) -> bool {
    let set = BAD_DOMAINS.read().unwrap();
    let d = domain.to_lowercase();
    let mut cur = d.as_str();
    loop {
        if set.contains(cur) {
            return true;
        }
        match cur.find('.') {
            Some(i) if cur[i + 1..].contains('.') => cur = &cur[i + 1..],
            _ => return false,
        }
    }
}
