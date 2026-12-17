//! Local executable reputation store (`reputation.json`).
//!
//! Hashes lazily (only binaries that reach a verdict step), throttled to a 2 MB/s read budget,
//! storing up to 20,000 entries keyed by lowercase hex SHA-256 (evicting oldest `last_seen`).

use crate::store;
use chrono::{DateTime, Duration as ChronoDuration, Local};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const MAX_ENTRIES: usize = 20_000;
const BUDGET_BYTES_PER_SEC: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepEntry {
    pub sha256: String,
    pub path: String,
    pub signer: String,
    pub first_seen: String,
    pub last_seen: String,
    pub launch_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepInfo {
    pub sha256: String,
    pub first_seen: String,
    pub first_seen_label: String,
    pub is_fresh_24h: bool,
    pub launch_count: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RepDb {
    entries: HashMap<String, RepEntry>,
}

struct HashBudget {
    window_start: Instant,
    bytes_used: u64,
}

impl Default for HashBudget {
    fn default() -> Self {
        Self {
            window_start: Instant::now(),
            bytes_used: 0,
        }
    }
}

impl HashBudget {
    fn try_consume(&mut self, bytes: u64, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.bytes_used = 0;
        }
        if bytes > BUDGET_BYTES_PER_SEC || self.bytes_used.saturating_add(bytes) > BUDGET_BYTES_PER_SEC {
            return false;
        }
        self.bytes_used += bytes;
        true
    }
}

static STATE: LazyLock<Mutex<(Option<RepDb>, HashBudget)>> = LazyLock::new(|| Mutex::new((None, HashBudget::default())));

fn db_path() -> std::path::PathBuf {
    store::data_dir().join("reputation.json")
}

fn load_locked(cache: &mut Option<RepDb>) -> &mut RepDb {
    if cache.is_none() {
        let db = fs::read_to_string(db_path())
            .ok()
            .and_then(|s| serde_json::from_str::<RepDb>(&s).ok())
            .unwrap_or_default();
        *cache = Some(db);
    }
    cache.as_mut().expect("rep db initialized")
}

fn save_db(db: &RepDb) {
    if let Ok(json) = serde_json::to_string_pretty(db) {
        let _ = fs::write(db_path(), json);
    }
}

/// Format `"first seen 3m ago"` / `"first seen 2d ago"` from an RFC 3339 timestamp.
pub fn first_seen_label(rfc3339: &str) -> String {
    let Ok(dt) = DateTime::parse_from_rfc3339(rfc3339) else {
        return "first seen unknown".into();
    };
    let mins = (Local::now() - dt.with_timezone(&Local)).num_minutes().max(0);
    if mins < 1 {
        "first seen just now".into()
    } else if mins < 60 {
        format!("first seen {mins}m ago")
    } else if mins < 60 * 24 {
        format!("first seen {}h ago", mins / 60)
    } else {
        format!("first seen {}d ago", mins / (60 * 24))
    }
}

pub fn is_fresh_within_24h(rfc3339: &str) -> bool {
    let Ok(dt) = DateTime::parse_from_rfc3339(rfc3339) else {
        return false;
    };
    Local::now() - dt.with_timezone(&Local) < ChronoDuration::hours(24)
}

/// Record or update reputation for an executable on disk (respecting the 2 MB/s hash budget).
/// Returns `None` if the file does not exist or exceeds the current 2 MB/s budget window.
pub fn record_if_budgeted(path: &str, signer: Option<&str>) -> Option<RepInfo> {
    if path.is_empty() {
        return None;
    }
    let p = Path::new(path);
    let meta = fs::metadata(p).ok()?;
    if !meta.is_file() {
        return None;
    }
    let size = meta.len();
    {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        if !st.1.try_consume(size, Instant::now()) {
            // Return cached entry by path if already recorded earlier without re-hashing.
            let db = load_locked(&mut st.0);
            if let Some(existing) = db.entries.values().find(|e| e.path.eq_ignore_ascii_case(path)) {
                return Some(RepInfo {
                    sha256: existing.sha256.clone(),
                    first_seen: existing.first_seen.clone(),
                    first_seen_label: first_seen_label(&existing.first_seen),
                    is_fresh_24h: is_fresh_within_24h(&existing.first_seen),
                    launch_count: existing.launch_count,
                });
            }
            return None;
        }
    }

    let hash = sha256_file(p).ok()?;
    let now = Local::now().to_rfc3339();
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let db = load_locked(&mut st.0);
    let info = {
        let entry = db.entries.entry(hash.clone()).or_insert_with(|| RepEntry {
            sha256: hash.clone(),
            path: path.to_string(),
            signer: signer.unwrap_or("").to_string(),
            first_seen: now.clone(),
            last_seen: now.clone(),
            launch_count: 0,
        });
        entry.last_seen = now;
        entry.path = path.to_string();
        if entry.signer.is_empty() {
            if let Some(s) = signer.filter(|x| !x.is_empty()) {
                entry.signer = s.to_string();
            }
        }
        entry.launch_count = entry.launch_count.saturating_add(1);
        RepInfo {
            sha256: entry.sha256.clone(),
            first_seen: entry.first_seen.clone(),
            first_seen_label: first_seen_label(&entry.first_seen),
            is_fresh_24h: is_fresh_within_24h(&entry.first_seen),
            launch_count: entry.launch_count,
        }
    };
    evict_if_needed(db, MAX_ENTRIES);
    save_db(db);
    Some(info)
}

/// Fast non-hashing lookup by normalized file path (uses existing cached database only).
pub fn lookup_path(path: &str) -> Option<RepInfo> {
    if path.is_empty() {
        return None;
    }
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let db = load_locked(&mut st.0);
    db.entries
        .values()
        .find(|e| e.path.eq_ignore_ascii_case(path))
        .map(|e| RepInfo {
            sha256: e.sha256.clone(),
            first_seen: e.first_seen.clone(),
            first_seen_label: first_seen_label(&e.first_seen),
            is_fresh_24h: is_fresh_within_24h(&e.first_seen),
            launch_count: e.launch_count,
        })
}

fn evict_if_needed(db: &mut RepDb, cap: usize) {
    if db.entries.len() <= cap {
        return;
    }
    let mut items: Vec<(String, String)> = db
        .entries
        .iter()
        .map(|(k, v)| (v.last_seen.clone(), k.clone()))
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    let drop_count = db.entries.len() - cap;
    for (_, k) in items.into_iter().take(drop_count) {
        db.entries.remove(&k);
    }
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finish_hex())
}

// Compact FIPS 180-4 SHA-256 implementation so reputation hashing needs no new dependency.
struct Sha256 {
    state: [u32; 8],
    len_bits: u64,
    buf: [u8; 64],
    pos: usize,
}

impl Sha256 {
    const H0: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    fn new() -> Self {
        Self { state: Self::H0, len_bits: 0, buf: [0u8; 64], pos: 0 }
    }

    fn compress(s: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *s;
        for (i, &wi) in w.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(Self::K[i]).wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        s[0] = s[0].wrapping_add(a);
        s[1] = s[1].wrapping_add(b);
        s[2] = s[2].wrapping_add(c);
        s[3] = s[3].wrapping_add(d);
        s[4] = s[4].wrapping_add(e);
        s[5] = s[5].wrapping_add(f);
        s[6] = s[6].wrapping_add(g);
        s[7] = s[7].wrapping_add(h);
    }

    fn update(&mut self, data: &[u8]) {
        self.len_bits = self.len_bits.wrapping_add((data.len() as u64) * 8);
        let mut idx = 0usize;
        while idx < data.len() {
            let take = (64 - self.pos).min(data.len() - idx);
            self.buf[self.pos..self.pos + take].copy_from_slice(&data[idx..idx + take]);
            self.pos += take;
            idx += take;
            if self.pos == 64 {
                Self::compress(&mut self.state, &self.buf);
                self.pos = 0;
            }
        }
    }

    fn finish_hex(mut self) -> String {
        let len_bits = self.len_bits;
        self.buf[self.pos] = 0x80;
        self.pos += 1;
        if self.pos > 56 {
            self.buf[self.pos..64].fill(0);
            Self::compress(&mut self.state, &self.buf);
            self.pos = 0;
        }
        self.buf[self.pos..56].fill(0);
        self.buf[56..64].copy_from_slice(&len_bits.to_be_bytes());
        Self::compress(&mut self.state, &self.buf);
        let mut hex = String::with_capacity(64);
        for word in self.state {
            for b in word.to_be_bytes() {
                let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}"));
            }
        }
        hex
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vector() {
        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(
            h.finish_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hash_budget_enforces_2mb_per_sec() {
        let mut b = HashBudget::default();
        let t0 = b.window_start;
        assert!(b.try_consume(1_500_000, t0));
        assert!(!b.try_consume(1_000_000, t0)); // exceeds 2 MB in same second
        assert!(b.try_consume(1_000_000, t0 + Duration::from_secs(2))); // refills after 1s
    }

    #[test]
    fn eviction_drops_oldest_last_seen_at_cap() {
        let mut db = RepDb::default();
        for i in 0..5 {
            db.entries.insert(
                format!("h{i}"),
                RepEntry {
                    sha256: format!("h{i}"),
                    path: format!("p{i}"),
                    signer: String::new(),
                    first_seen: format!("2026-01-0{}T00:00:00+00:00", i + 1),
                    last_seen: format!("2026-01-0{}T00:00:00+00:00", i + 1),
                    launch_count: 1,
                },
            );
        }
        evict_if_needed(&mut db, 3);
        assert_eq!(db.entries.len(), 3);
        assert!(!db.entries.contains_key("h0"));
        assert!(!db.entries.contains_key("h1"));
        assert!(db.entries.contains_key("h4"));
    }
}
