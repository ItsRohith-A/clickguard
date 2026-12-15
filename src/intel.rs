//! Threat intelligence from abuse.ch (free, no account): Feodo Tracker botnet C2 IPs
//! and URLhaus malware-distribution hosts. Cached in %LOCALAPPDATA%\clickguard\intel,
//! refreshed every 24h. Only downloads lists; nothing about this PC is sent.

use crate::store;
use serde::Serialize;
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, SystemTime};

const FEODO_URL: &str = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt";
const URLHAUS_URL: &str = "https://urlhaus.abuse.ch/downloads/hostfile/";

static BAD_IPS: LazyLock<RwLock<HashSet<IpAddr>>> = LazyLock::new(|| RwLock::new(HashSet::new()));
static BAD_DOMAINS: LazyLock<RwLock<HashSet<String>>> = LazyLock::new(|| RwLock::new(HashSet::new()));

#[derive(Debug, Clone, Serialize)]
pub struct IntelStatus {
    pub bad_ips: usize,
    pub bad_domains: usize,
    pub updated: Option<String>,
}

fn dir() -> PathBuf {
    let d = store::data_dir().join("intel");
    let _ = std::fs::create_dir_all(&d);
    d
}

fn ip_file() -> PathBuf {
    dir().join("feodo_ips.txt")
}

fn host_file() -> PathBuf {
    dir().join("urlhaus_hosts.txt")
}

/// Load cached lists into memory.
pub fn load() {
    let ips: HashSet<IpAddr> = std::fs::read_to_string(ip_file())
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.trim().parse().ok())
        .collect();
    let domains: HashSet<String> = std::fs::read_to_string(host_file())
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_whitespace().nth(1))
        .map(|d| d.trim().to_lowercase())
        .filter(|d| !d.is_empty() && d != "localhost")
        .collect();
    *BAD_IPS.write().unwrap() = ips;
    *BAD_DOMAINS.write().unwrap() = domains;
}

fn download(url: &str, to: &PathBuf) -> anyhow::Result<()> {
    let tmp = to.with_extension("tmp");
    let out = Command::new("curl.exe")
        .args(["-fsSL", "--max-time", "60", "-A", "ClickGuard", "-o"])
        .arg(&tmp)
        .arg(url)
        .output()?;
    anyhow::ensure!(out.status.success(), "download failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    std::fs::rename(&tmp, to)?;
    Ok(())
}

/// Download fresh lists and reload.
pub fn update() -> anyhow::Result<IntelStatus> {
    download(FEODO_URL, &ip_file())?;
    download(URLHAUS_URL, &host_file())?;
    load();
    Ok(status())
}

/// Update if the cache is missing or older than 24h. Errors are ignored (offline is fine).
pub fn ensure_fresh() {
    let stale = std::fs::metadata(ip_file())
        .and_then(|m| m.modified())
        .map(|t| SystemTime::now().duration_since(t).unwrap_or_default() > Duration::from_secs(24 * 3600))
        .unwrap_or(true);
    if stale {
        let _ = update();
    } else if BAD_IPS.read().unwrap().is_empty() {
        load();
    }
}

pub fn status() -> IntelStatus {
    let updated = std::fs::metadata(ip_file())
        .and_then(|m| m.modified())
        .ok()
        .map(|t| chrono::DateTime::<chrono::Local>::from(t).format("%Y-%m-%d %H:%M").to_string());
    IntelStatus {
        bad_ips: BAD_IPS.read().unwrap().len(),
        bad_domains: BAD_DOMAINS.read().unwrap().len(),
        updated,
    }
}

pub fn is_bad_ip(ip: &IpAddr) -> bool {
    BAD_IPS.read().unwrap().contains(ip)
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
