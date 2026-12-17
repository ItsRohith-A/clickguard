//! Encrypted per-project secret vault (XChaCha20-Poly1305 + DPAPI + Argon2id strict mode)
//! and process-local unlock cache with idle auto-lock.
//!
//! Secret values and keys live in `Zeroizing` wrappers and print `"***"` in `Debug`.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use chrono::Local;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, Once};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

use crate::rules::Severity;
use crate::secrets::discover::{self, apply_user_only_dacl};
use crate::secrets::dotenv::{DotenvDoc, DotenvEntry, DotenvLayout};
use crate::secrets::patterns::mask_value;
use crate::store::{self, EventMeta};

const APP_ENTROPY: &[u8] = b"clickguard-vault-v1";
const STRICT_VERIFY_MSG: &[u8] = b"clickguard-strict-verify";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum VaultMode {
    Standard,
    Strict,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedPass {
    pub salt: String,
    pub nonce: String,
    pub ct: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub v: u32,
    pub project_id: String,
    pub name: String,
    pub root: String,
    pub mode: VaultMode,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub wrapped_dpapi: String,
    pub wrapped_pass: Option<WrappedPass>,
    #[serde(default)]
    pub wrapped_hello: Option<String>,
    #[serde(default)]
    pub wrapped_recovery: Option<WrappedPass>,
    pub nonce: String,
    pub ct: String,
    #[serde(default)]
    pub key_count: usize,
    #[serde(default)]
    pub key_names: Vec<String>,
    #[serde(default = "default_profiles_vec")]
    pub profiles: Vec<String>,
    pub created: String,
    pub updated: String,
    #[serde(default)]
    pub last_used: Option<String>,
}

fn default_profiles_vec() -> Vec<String> {
    vec!["default".into()]
}

#[derive(Clone, Serialize, Deserialize)]
pub struct VaultProfile {
    pub entries: Vec<DotenvEntry>,
    pub layout: DotenvLayout,
    pub source_name: String,
}

impl fmt::Debug for VaultProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultProfile")
            .field("source_name", &self.source_name)
            .field("keys", &self.entries.iter().map(|e| &e.key).collect::<Vec<_>>())
            .finish()
    }
}

#[derive(Clone, Deserialize)]
struct VaultPayloadV1 {
    pub entries: Vec<DotenvEntry>,
    pub layout: DotenvLayout,
    pub source_name: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct VaultPayload {
    pub v: u32,
    pub profiles: BTreeMap<String, VaultProfile>,
}

impl VaultPayload {
    pub fn normalize_profile(name: Option<&str>) -> String {
        let t = name.unwrap_or("default").trim().to_lowercase();
        if t.is_empty() { "default".into() } else { t }
    }

    pub fn single(entries: Vec<DotenvEntry>, layout: DotenvLayout, source_name: String) -> Self {
        let mut profiles = BTreeMap::new();
        profiles.insert("default".into(), VaultProfile { entries, layout, source_name });
        Self { v: 2, profiles }
    }

    pub fn profile_names(&self) -> Vec<String> {
        let mut out: Vec<String> = self.profiles.keys().cloned().collect();
        out.sort_by(|a, b| match (a == "default", b == "default") {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => a.cmp(b),
        });
        out
    }

    pub fn profile(&self, name: Option<&str>) -> anyhow::Result<&VaultProfile> {
        let key = Self::normalize_profile(name);
        self.profiles
            .get(&key)
            .ok_or_else(|| anyhow::anyhow!("profile '{key}' not found in this vault"))
    }

    pub fn profile_mut(&mut self, name: Option<&str>, source_fallback: &str) -> &mut VaultProfile {
        let key = Self::normalize_profile(name);
        self.profiles.entry(key).or_insert_with(|| VaultProfile {
            entries: Vec::new(),
            layout: DotenvLayout { bom: false, default_eol: "\n".into(), items: Vec::new() },
            source_name: source_fallback.to_string(),
        })
    }

    pub fn default_entries(&self) -> &[DotenvEntry] {
        self.profiles
            .get("default")
            .or_else(|| self.profiles.values().next())
            .map(|p| p.entries.as_slice())
            .unwrap_or(&[])
    }

    pub fn total_key_count(&self) -> usize {
        self.all_key_names().len()
    }

    pub fn all_key_names(&self) -> Vec<String> {
        let set: BTreeSet<String> = self
            .profiles
            .values()
            .flat_map(|p| p.entries.iter().map(|e| e.key.clone()))
            .collect();
        set.into_iter().collect()
    }
}

impl fmt::Debug for VaultPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPayload")
            .field("v", &self.v)
            .field("profiles", &self.profiles)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultProjectSummary {
    pub project_id: String,
    pub name: String,
    pub root: String,
    pub mode: VaultMode,
    pub key_count: usize,
    pub key_names: Vec<String>,
    pub profiles: Vec<String>,
    pub created: String,
    pub updated: String,
    pub last_used: Option<String>,
    pub unlocked: bool,
    pub remaining_secs: Option<u64>,
    pub hello_enabled: bool,
    pub has_recovery: bool,
    pub score: u8,
}

/// Score a vault project from real state (0-100, 100 = strongest).
/// Strict = 100, Standard = 85; -15 without recovery key; -20 if a secret-read incident for it is open.
pub fn project_score(mode: VaultMode, has_recovery: bool, secret_read_incident_open: bool) -> u8 {
    let base: i32 = match mode {
        VaultMode::Strict => 100,
        VaultMode::Standard => 85,
    };
    let mut s = base;
    if !has_recovery {
        s -= 15;
    }
    if secret_read_incident_open {
        s -= 20;
    }
    s.clamp(0, 100) as u8
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaskedKeyView {
    pub key: String,
    pub masked: String,
    pub updated: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockState {
    pub any_unlocked: bool,
    pub remaining_secs: Option<u64>,
    pub auto_lock_minutes: u64,
}

struct UnlockedEntry {
    key: Zeroizing<[u8; 32]>,
    last_used: Instant,
}

impl fmt::Debug for UnlockedEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedEntry").field("key", &"***").finish()
    }
}

static UNLOCKED: LazyLock<Mutex<HashMap<String, UnlockedEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static TICKER_STARTED: Once = Once::new();

pub fn start_auto_lock_ticker() {
    TICKER_STARTED.call_once(|| {
        std::thread::spawn(|| loop {
            std::thread::sleep(Duration::from_secs(30));
            purge_expired_locks();
        });
    });
}

pub fn get_auto_lock_minutes() -> u64 {
    discover::load_config().auto_lock_minutes.unwrap_or(15)
}

pub fn set_auto_lock_minutes(mins: u64) -> anyhow::Result<u64> {
    anyhow::ensure!(
        matches!(mins, 0 | 5 | 15 | 60),
        "auto-lock minutes must be 5, 15, 60, or 0 (never)"
    );
    let mut cfg = discover::load_config();
    cfg.auto_lock_minutes = Some(mins);
    discover::save_config(&cfg)?;
    purge_expired_locks();
    Ok(mins)
}

pub fn purge_expired_locks() {
    let mins = get_auto_lock_minutes();
    if mins == 0 {
        return;
    }
    let limit = Duration::from_secs(mins * 60);
    let mut map = UNLOCKED.lock().unwrap();
    map.retain(|_, v| v.last_used.elapsed() < limit);
}

pub fn lock_all() {
    UNLOCKED.lock().unwrap().clear();
}

pub fn unlock_state() -> UnlockState {
    purge_expired_locks();
    let mins = get_auto_lock_minutes();
    let map = UNLOCKED.lock().unwrap();
    if map.is_empty() {
        return UnlockState {
            any_unlocked: false,
            remaining_secs: None,
            auto_lock_minutes: mins,
        };
    }
    let remaining_secs = if mins == 0 {
        None
    } else {
        let limit = mins * 60;
        map.values()
            .map(|e| limit.saturating_sub(e.last_used.elapsed().as_secs()))
            .min()
    };
    UnlockState {
        any_unlocked: true,
        remaining_secs,
        auto_lock_minutes: mins,
    }
}

pub fn vault_dir() -> anyhow::Result<PathBuf> {
    let dir = store::data_dir().join("vault");
    if !dir.exists() {
        fs::create_dir_all(&dir)?;
        let _ = apply_user_only_dacl(&dir);
    }
    Ok(dir)
}

pub fn vault_path(project_id: &str) -> anyhow::Result<PathBuf> {
    anyhow::ensure!(
        !project_id.is_empty() && project_id.chars().all(|c| c.is_ascii_hexdigit()),
        "invalid project_id"
    );
    Ok(vault_dir()?.join(format!("{project_id}.cgv")))
}

fn aad(project_id: &str) -> Vec<u8> {
    format!("clickguard-vault-v1:{project_id}").into_bytes()
}

fn recovery_aad(project_id: &str) -> Vec<u8> {
    format!("clickguard-vault-recovery-v1:{project_id}").into_bytes()
}

const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTVWXYZ23456789";

/// Generate a 20-character un-ambiguous Base32 recovery code formatted as XXXX-XXXX-XXXX-XXXX-XXXX.
fn generate_recovery_phrase() -> Zeroizing<String> {
    let rnd = random_bytes::<20>();
    let mut raw = Zeroizing::new(String::with_capacity(24));
    for (i, b) in rnd.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            raw.push('-');
        }
        let idx = (*b as usize) % RECOVERY_ALPHABET.len();
        raw.push(RECOVERY_ALPHABET[idx] as char);
    }
    raw
}

fn normalize_recovery_phrase(phrase: &str) -> Zeroizing<String> {
    let cleaned: String = phrase
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(|c| c.to_uppercase())
        .collect();
    Zeroizing::new(cleaned)
}

fn random_bytes<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut buf = Zeroizing::new([0u8; N]);
    OsRng.fill_bytes(&mut *buf);
    buf
}

pub fn new_project_id() -> String {
    let bytes = random_bytes::<16>();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// DPAPI CryptProtectData (user scope, UI forbidden, app entropy).
fn dpapi_protect(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let entropy = CRYPT_INTEGER_BLOB {
            cbData: APP_ENTROPY.len() as u32,
            pbData: APP_ENTROPY.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptProtectData(
            &in_blob,
            std::ptr::null(),
            &entropy,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        );
        anyhow::ensure!(
            ok != 0,
            "CryptProtectData failed: {}",
            std::io::Error::last_os_error()
        );
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let out = slice.to_vec();
        LocalFree(out_blob.pbData as _);
        Ok(out)
    }
}

/// DPAPI CryptUnprotectData into a `Zeroizing<Vec<u8>>`.
fn dpapi_unprotect(cipher: &[u8]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: cipher.len() as u32,
            pbData: cipher.as_ptr() as *mut u8,
        };
        let entropy = CRYPT_INTEGER_BLOB {
            cbData: APP_ENTROPY.len() as u32,
            pbData: APP_ENTROPY.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            &entropy,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        );
        anyhow::ensure!(
            ok != 0,
            "DPAPI decrypt failed (must be unlocked under the same Windows user): {}",
            std::io::Error::last_os_error()
        );
        let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
        let out = Zeroizing::new(slice.to_vec());
        slice.zeroize();
        LocalFree(out_blob.pbData as _);
        Ok(out)
    }
}

fn derive_pass_key(passphrase: &str, salt: &[u8]) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(65_536, 3, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("Argon2 params error: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut *out)
        .map_err(|e| anyhow::anyhow!("Argon2 derivation failed: {e}"))?;
    Ok(out)
}

fn aead_encrypt(key: &[u8; 32], plaintext: &[u8], aad_bytes: &[u8]) -> anyhow::Result<(String, String)> {
    let nonce_bytes = random_bytes::<24>();
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(&*nonce_bytes);
    let ct = cipher
        .encrypt(nonce, Payload { msg: plaintext, aad: aad_bytes })
        .map_err(|_| anyhow::anyhow!("AEAD encryption failed"))?;
    Ok((B64.encode(*nonce_bytes), B64.encode(ct)))
}

fn aead_decrypt(key: &[u8; 32], nonce_b64: &str, ct_b64: &str, aad_bytes: &[u8]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let nonce_bytes = B64.decode(nonce_b64)?;
    anyhow::ensure!(nonce_bytes.len() == 24, "invalid nonce length");
    let ct = B64.decode(ct_b64)?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(&nonce_bytes);
    let pt = cipher
        .decrypt(nonce, Payload { msg: &ct, aad: aad_bytes })
        .map_err(|_| anyhow::anyhow!("vault authentication failed (tampered or wrong key)"))?;
    Ok(Zeroizing::new(pt))
}

/// Atomic file write: write temp file in same dir, FlushFileBuffers (`sync_all`), `MoveFileExW`.
pub fn atomic_write(dest: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let parent = dest.parent().ok_or_else(|| anyhow::anyhow!("no parent dir"))?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        "{}.tmp.{}",
        dest.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    let tmp_w: Vec<u16> = tmp.as_os_str().to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
    let dst_w: Vec<u16> = dest.as_os_str().to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
    let ok = unsafe {
        MoveFileExW(
            tmp_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        let _ = fs::remove_file(&tmp);
        return Err(anyhow::anyhow!("MoveFileExW failed: {err}"));
    }
    Ok(())
}

fn wrap_data_key(
    project_id: &str,
    data_key: &[u8; 32],
    mode: VaultMode,
    passphrase: Option<&str>,
) -> anyhow::Result<(String, Option<WrappedPass>)> {
    match mode {
        VaultMode::Standard => {
            let wrapped = dpapi_protect(data_key)?;
            Ok((B64.encode(wrapped), None))
        }
        VaultMode::Strict => {
            let pass = passphrase.filter(|p| !p.is_empty()).ok_or_else(|| {
                anyhow::anyhow!("strict mode requires a passphrase")
            })?;
            let salt = random_bytes::<16>();
            let pass_key = derive_pass_key(pass, &*salt)?;
            let mut masked = Zeroizing::new([0u8; 32]);
            for i in 0..32 {
                masked[i] = data_key[i] ^ pass_key[i];
            }
            let wrapped = dpapi_protect(&*masked)?;
            let (v_nonce, v_ct) = aead_encrypt(&pass_key, STRICT_VERIFY_MSG, &aad(project_id))?;
            Ok((
                B64.encode(wrapped),
                Some(WrappedPass {
                    salt: B64.encode(*salt),
                    nonce: v_nonce,
                    ct: v_ct,
                }),
            ))
        }
    }
}

pub fn unwrap_data_key(vf: &VaultFile, passphrase: Option<&str>) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    anyhow::ensure!(!vf.wrapped_dpapi.is_empty(), "missing DPAPI wrapped key — restore from recovery phrase");
    let dpapi_bytes = B64.decode(&vf.wrapped_dpapi)?;
    let unwrapped = dpapi_unprotect(&dpapi_bytes)?;
    anyhow::ensure!(unwrapped.len() == 32, "corrupt wrapped data key");
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    key_bytes.copy_from_slice(&unwrapped);

    match vf.mode {
        VaultMode::Standard => Ok(key_bytes),
        VaultMode::Strict => {
            let pass = passphrase.filter(|p| !p.is_empty()).ok_or_else(|| {
                anyhow::anyhow!("this project is locked in strict mode — passphrase required")
            })?;
            let wp = vf
                .wrapped_pass
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("corrupt strict vault header"))?;
            let salt = B64.decode(&wp.salt)?;
            let pass_key = derive_pass_key(pass, &salt)?;
            let verify_pt = aead_decrypt(&pass_key, &wp.nonce, &wp.ct, &aad(&vf.project_id))
                .map_err(|_| anyhow::anyhow!("wrong passphrase"))?;
            anyhow::ensure!(verify_pt.as_slice() == STRICT_VERIFY_MSG, "wrong passphrase");
            for i in 0..32 {
                key_bytes[i] ^= pass_key[i];
            }
            Ok(key_bytes)
        }
    }
}

pub fn load_vault_file(project_id: &str) -> anyhow::Result<VaultFile> {
    let path = vault_path(project_id)?;
    let bytes = fs::read(&path)
        .map_err(|e| anyhow::anyhow!("vault project {project_id} not found: {e}"))?;
    let mut vf: VaultFile = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(vf.v == 1, "unsupported vault version {}", vf.v);
    anyhow::ensure!(vf.project_id == project_id, "project_id mismatch in vault file");
    // Early builds stored the Strict data key under plain DPAPI for Windows Hello, which let any
    // same-user process skip the passphrase. Drop such wraps; the user re-enables Hello.
    if vf.wrapped_hello.as_deref().is_some_and(|w| !w.starts_with(HELLO_PREFIX)) {
        vf.wrapped_hello = None;
        let _ = save_vault_file(&vf);
    }
    Ok(vf)
}

pub fn save_vault_file(vf: &VaultFile) -> anyhow::Result<()> {
    let path = vault_path(&vf.project_id)?;
    let json = serde_json::to_vec_pretty(vf)?;
    atomic_write(&path, &json)
}

pub fn decrypt_with_key(vf: &VaultFile, data_key: &[u8; 32]) -> anyhow::Result<VaultPayload> {
    let pt = aead_decrypt(data_key, &vf.nonce, &vf.ct, &aad(&vf.project_id))?;
    let s = Zeroizing::new(String::from_utf8(pt.to_vec())?);
    if let Ok(mut v2) = serde_json::from_str::<VaultPayload>(&s) {
        if v2.v >= 2 && !v2.profiles.is_empty() {
            v2.v = 2;
            return Ok(v2);
        }
    }
    let v1: VaultPayloadV1 = serde_json::from_str(&s)?;
    Ok(VaultPayload::single(v1.entries, v1.layout, v1.source_name))
}

pub fn encrypt_and_save(
    mut vf: VaultFile,
    data_key: &[u8; 32],
    payload: &VaultPayload,
) -> anyhow::Result<VaultFile> {
    let pt_json = Zeroizing::new(serde_json::to_vec(payload)?);
    let (nonce, ct) = aead_encrypt(data_key, &pt_json, &aad(&vf.project_id))?;
    vf.nonce = nonce;
    vf.ct = ct;
    vf.key_count = payload.total_key_count();
    vf.key_names = payload.all_key_names();
    vf.profiles = payload.profile_names();
    vf.updated = Local::now().to_rfc3339();
    save_vault_file(&vf)?;
    Ok(vf)
}

pub fn create_vault(
    name: String,
    root: String,
    mode: VaultMode,
    passphrase: Option<Zeroizing<String>>,
    payload: &VaultPayload,
) -> anyhow::Result<(VaultFile, Zeroizing<[u8; 32]>)> {
    let project_id = new_project_id();
    let data_key = random_bytes::<32>();
    let (wrapped_dpapi, wrapped_pass) =
        wrap_data_key(&project_id, &data_key, mode, passphrase.as_deref().map(|s| s.as_str()))?;
    let pt_json = Zeroizing::new(serde_json::to_vec(payload)?);
    let (nonce, ct) = aead_encrypt(&data_key, &pt_json, &aad(&project_id))?;
    let now = Local::now().to_rfc3339();
    let vf = VaultFile {
        v: 1,
        project_id,
        name,
        root,
        mode,
        wrapped_dpapi,
        wrapped_pass,
        wrapped_hello: None,
        wrapped_recovery: None,
        nonce,
        ct,
        key_count: payload.total_key_count(),
        key_names: payload.all_key_names(),
        profiles: payload.profile_names(),
        created: now.clone(),
        updated: now,
        last_used: None,
    };
    save_vault_file(&vf)?;
    Ok((vf, data_key))
}

pub fn list_vault_files() -> Vec<VaultFile> {
    let Ok(dir) = vault_dir() else { return vec![] };
    let Ok(rd) = fs::read_dir(dir) else { return vec![] };
    let mut list = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().is_some_and(|e| e == "cgv") {
            if let Ok(bytes) = fs::read(&p) {
                if let Ok(vf) = serde_json::from_slice::<VaultFile>(&bytes) {
                    list.push(vf);
                }
            }
        }
    }
    list.sort_by(|a, b| b.updated.cmp(&a.updated));
    list
}

pub fn list_projects() -> Vec<VaultProjectSummary> {
    purge_expired_locks();
    let mins = get_auto_lock_minutes();
    let map = UNLOCKED.lock().unwrap();
    list_vault_files()
        .into_iter()
        .map(|vf| {
            let entry = map.get(&vf.project_id);
            let unlocked = entry.is_some();
            let remaining_secs = entry.and_then(|e| {
                if mins == 0 {
                    None
                } else {
                    Some((mins * 60).saturating_sub(e.last_used.elapsed().as_secs()))
                }
            });
            let has_recovery = vf.wrapped_recovery.is_some();
            let mode = vf.mode;
            VaultProjectSummary {
                project_id: vf.project_id,
                name: vf.name,
                root: vf.root,
                mode,
                key_count: vf.key_count,
                key_names: vf.key_names,
                profiles: if vf.profiles.is_empty() { default_profiles_vec() } else { vf.profiles },
                created: vf.created,
                updated: vf.updated,
                last_used: vf.last_used,
                unlocked,
                remaining_secs,
                hello_enabled: vf.wrapped_hello.is_some(),
                has_recovery,
                score: project_score(mode, has_recovery, false),
            }
        })
        .collect()
}

pub fn cache_unlocked_key(project_id: &str, data_key: Zeroizing<[u8; 32]>) {
    start_auto_lock_ticker();
    UNLOCKED.lock().unwrap().insert(
        project_id.to_string(),
        UnlockedEntry {
            key: data_key,
            last_used: Instant::now(),
        },
    );
}

pub fn unlock_project(project_id: &str, passphrase: Option<Zeroizing<String>>) -> anyhow::Result<UnlockState> {
    let vf = load_vault_file(project_id)?;
    let key = unwrap_data_key(&vf, passphrase.as_deref().map(|s| s.as_str()))?;
    // Verify payload decrypts cleanly.
    let _ = decrypt_with_key(&vf, &key)?;
    cache_unlocked_key(project_id, key);
    Ok(unlock_state())
}

pub fn get_cached_key(project_id: &str) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    purge_expired_locks();
    let mut map = UNLOCKED.lock().unwrap();
    let entry = map
        .get_mut(project_id)
        .ok_or_else(|| anyhow::anyhow!("vault project is locked — unlock it first"))?;
    entry.last_used = Instant::now();
    Ok(entry.key.clone())
}

pub fn keys_for_project_profile(project_id: &str, profile: Option<&str>) -> anyhow::Result<Vec<MaskedKeyView>> {
    let vf = load_vault_file(project_id)?;
    let key = get_cached_key(project_id)?;
    let payload = decrypt_with_key(&vf, &key)?;
    let prof = payload.profile(profile)?;
    Ok(prof
        .entries
        .iter()
        .map(|e| MaskedKeyView {
            key: e.key.clone(),
            masked: mask_value(e.value.as_str()),
            updated: vf.updated.clone(),
        })
        .collect())
}

pub fn keys_for_project(project_id: &str) -> anyhow::Result<Vec<MaskedKeyView>> {
    keys_for_project_profile(project_id, None)
}

/// Reveal ONE key's plaintext value while unlocked, logging the key name only.
pub fn reveal_key_profile(project_id: &str, profile: Option<&str>, key_name: &str) -> anyhow::Result<Zeroizing<String>> {
    let vf = load_vault_file(project_id)?;
    let data_key = get_cached_key(project_id)?;
    let payload = decrypt_with_key(&vf, &data_key)?;
    let prof = payload.profile(profile)?;
    let entry = prof
        .entries
        .iter()
        .find(|e| e.key == key_name)
        .ok_or_else(|| anyhow::anyhow!("key '{key_name}' not found"))?;

    store::log_event_meta(
        "secrets",
        Severity::Low,
        &format!("Revealed key {key_name} in {}", vf.name),
        &format!("project: {}", vf.project_id),
        EventMeta {
            kind: Some("secret-reveal".into()),
            target: Some(vf.name.clone()),
            rules: vec![key_name.to_string()],
            ..Default::default()
        },
    );
    Ok(entry.value.clone())
}

pub fn reveal_key(project_id: &str, key_name: &str) -> anyhow::Result<Zeroizing<String>> {
    reveal_key_profile(project_id, None, key_name)
}

pub fn set_key_profile(
    project_id: &str,
    profile: Option<&str>,
    key_name: &str,
    value: Zeroizing<String>,
) -> anyhow::Result<()> {
    let key_trimmed = key_name.trim();
    anyhow::ensure!(
        !key_trimmed.is_empty() && !key_trimmed.contains('=') && !key_trimmed.contains('\n'),
        "invalid key name"
    );
    let vf = load_vault_file(project_id)?;
    let data_key = get_cached_key(project_id)?;
    let mut payload = decrypt_with_key(&vf, &data_key)?;
    let p_name = VaultPayload::normalize_profile(profile);
    let src_fallback = if p_name == "default" { ".env".into() } else { format!(".env.{p_name}") };
    let prof = payload.profile_mut(Some(&p_name), &src_fallback);
    let mut doc = DotenvDoc::from_parts(std::mem::take(&mut prof.entries), prof.layout.clone());
    doc.set(key_trimmed, value.to_string());
    prof.entries = doc.entries;
    prof.layout = doc.layout;
    encrypt_and_save(vf, &data_key, &payload)?;

    store::log_event_meta(
        "secrets",
        Severity::Low,
        &format!("Updated key {key_trimmed} in vault"),
        &format!("project: {project_id}"),
        EventMeta {
            kind: Some("secret-edit".into()),
            target: Some(project_id.to_string()),
            rules: vec![key_trimmed.to_string()],
            ..Default::default()
        },
    );
    Ok(())
}

pub fn set_key(project_id: &str, key_name: &str, value: Zeroizing<String>) -> anyhow::Result<()> {
    set_key_profile(project_id, None, key_name, value)
}

pub fn delete_key_profile(project_id: &str, profile: Option<&str>, key_name: &str) -> anyhow::Result<()> {
    let vf = load_vault_file(project_id)?;
    let data_key = get_cached_key(project_id)?;
    let mut payload = decrypt_with_key(&vf, &data_key)?;
    let p_name = VaultPayload::normalize_profile(profile);
    let prof = payload
        .profiles
        .get_mut(&p_name)
        .ok_or_else(|| anyhow::anyhow!("profile '{p_name}' not found"))?;
    let mut doc = DotenvDoc::from_parts(std::mem::take(&mut prof.entries), prof.layout.clone());
    anyhow::ensure!(doc.delete(key_name), "key '{key_name}' not found");
    prof.entries = doc.entries;
    prof.layout = doc.layout;
    encrypt_and_save(vf, &data_key, &payload)?;

    store::log_event_meta(
        "secrets",
        Severity::Low,
        &format!("Deleted key {key_name} from vault"),
        &format!("project: {project_id}"),
        EventMeta {
            kind: Some("secret-edit".into()),
            target: Some(project_id.to_string()),
            rules: vec![key_name.to_string()],
            ..Default::default()
        },
    );
    Ok(())
}

pub fn delete_key(project_id: &str, key_name: &str) -> anyhow::Result<()> {
    delete_key_profile(project_id, None, key_name)
}

pub fn touch_last_used(vf: &mut VaultFile) {
    vf.last_used = Some(Local::now().to_rfc3339());
    let _ = save_vault_file(vf);
}

/// True when Windows Hello (`UserConsentVerifier`) is available on this device.
pub fn hello_available() -> bool {
    use windows::Security::Credentials::UI::{
        UserConsentVerifier, UserConsentVerifierAvailability,
    };
    UserConsentVerifier::CheckAvailabilityAsync()
        .and_then(|op| op.get())
        .map(|a| a == UserConsentVerifierAvailability::Available)
        .unwrap_or(false)
}

/// `wrapped_hello` format: `hello2:<salt b64>:<nonce b64>:<ct b64>`.
const HELLO_PREFIX: &str = "hello2:";
const HELLO_KEY_NAME: &str = "ClickGuardVault";

fn hello_aad(project_id: &str) -> Vec<u8> {
    format!("clickguard-hello-v2:{project_id}").into_bytes()
}

/// Ask Windows Hello to sign `challenge` with this user's TPM-backed ClickGuard key (created on
/// first use). The signature is RSA PKCS#1 v1.5, so it is the same every time for the same
/// challenge, and it can only be produced after the user passes the Hello prompt. The private
/// key never leaves the TPM / Windows Hello container, so plain DPAPI access is not enough.
fn hello_sign(challenge: &[u8]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    use windows::core::HSTRING;
    use windows::Security::Credentials::{
        KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
    };
    use windows::Security::Cryptography::CryptographicBuffer;

    anyhow::ensure!(hello_available(), "Windows Hello is not available on this PC");
    let name = HSTRING::from(HELLO_KEY_NAME);
    let opened = KeyCredentialManager::OpenAsync(&name)?.get()?;
    let cred = match opened.Status()? {
        KeyCredentialStatus::Success => opened.Credential()?,
        KeyCredentialStatus::NotFound => {
            let created = KeyCredentialManager::RequestCreateAsync(
                &name,
                KeyCredentialCreationOption::FailIfExists,
            )?
            .get()?;
            anyhow::ensure!(
                created.Status()? == KeyCredentialStatus::Success,
                "Windows Hello key creation did not complete ({:?})",
                created.Status()?
            );
            created.Credential()?
        }
        other => anyhow::bail!("Windows Hello key unavailable ({other:?})"),
    };
    let buf = CryptographicBuffer::CreateFromByteArray(challenge)?;
    let signed = cred.RequestSignAsync(&buf)?.get()?;
    anyhow::ensure!(
        signed.Status()? == KeyCredentialStatus::Success,
        "Windows Hello verification did not complete ({:?})",
        signed.Status()?
    );
    let mut out = windows::core::Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&signed.Result()?, &mut out)?;
    let sig = Zeroizing::new(out.to_vec());
    anyhow::ensure!(sig.len() >= 128, "unexpected Windows Hello signature size");
    Ok(sig)
}

fn hello_kek(project_id: &str, salt: &[u8]) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let mut challenge = hello_aad(project_id);
    challenge.extend_from_slice(salt);
    let sig = hello_sign(&challenge)?;
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("Argon2 params error: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(&sig, salt, &mut *out)
        .map_err(|e| anyhow::anyhow!("Argon2 derivation failed: {e}"))?;
    Ok(out)
}

/// Enable Windows Hello unlock on a Strict project (requires the project to be unlocked in memory).
/// The data key is wrapped with a key derived from a Windows Hello signature, not with DPAPI.
pub fn enable_hello(project_id: &str) -> anyhow::Result<()> {
    let mut vf = load_vault_file(project_id)?;
    anyhow::ensure!(vf.mode == VaultMode::Strict, "Windows Hello unlock is for Strict vaults");
    let data_key = get_cached_key(project_id)?;
    let salt = random_bytes::<32>();
    let kek = hello_kek(project_id, &*salt)?;
    let (nonce, ct) = aead_encrypt(&kek, &*data_key, &hello_aad(project_id))?;
    vf.wrapped_hello = Some(format!("{HELLO_PREFIX}{}:{nonce}:{ct}", B64.encode(*salt)));
    save_vault_file(&vf)?;
    Ok(())
}

/// Unlock a Strict project via Windows Hello (if enabled); callers fall back to passphrase on Err.
pub fn unlock_with_hello(project_id: &str) -> anyhow::Result<UnlockState> {
    let vf = load_vault_file(project_id)?;
    let wrapped = vf
        .wrapped_hello
        .as_deref()
        .and_then(|w| w.strip_prefix(HELLO_PREFIX))
        .ok_or_else(|| anyhow::anyhow!("Windows Hello is not enabled for '{}'", vf.name))?;
    let mut parts = wrapped.split(':');
    let (Some(salt_b64), Some(nonce), Some(ct), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        anyhow::bail!("corrupt Windows Hello wrapped key");
    };
    let salt = B64.decode(salt_b64)?;
    let kek = hello_kek(project_id, &salt)?;
    let unwrapped = aead_decrypt(&kek, nonce, ct, &hello_aad(project_id))
        .map_err(|_| anyhow::anyhow!("Windows Hello key did not match; unlock with the passphrase"))?;
    anyhow::ensure!(unwrapped.len() == 32, "corrupt Windows Hello wrapped key");
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    key_bytes.copy_from_slice(&unwrapped);
    let _ = decrypt_with_key(&vf, &key_bytes)?;
    cache_unlocked_key(project_id, key_bytes);
    Ok(unlock_state())
}

/// Copy one secret to the Windows clipboard with clipboard-history & monitor exclusion flags,
/// mark it so ClickGuard's clipboard guard ignores it, and clear it after 30 s if unchanged.
pub fn copy_secret_with_hygiene(project_id: &str, key_name: &str) -> anyhow::Result<()> {
    copy_secret_with_hygiene_profile(project_id, None, key_name)
}

pub fn copy_secret_with_hygiene_profile(
    project_id: &str,
    profile: Option<&str>,
    key_name: &str,
) -> anyhow::Result<()> {
    let val = reveal_key_profile(project_id, profile, key_name)?;
    let hash = store::text_hash(val.as_str());
    crate::clipboard::mark_vault_copy(hash);
    set_clipboard_secret(val.as_str())?;
    drop(val);

    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(30));
        if let Ok(mut cb) = arboard::Clipboard::new() {
            if let Ok(cur) = cb.get_text() {
                if store::text_hash(&cur) == hash {
                    let _ = cb.clear();
                }
            }
        }
    });
    Ok(())
}

fn set_clipboard_secret(text: &str) -> anyhow::Result<()> {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock};

    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;

    unsafe fn alloc_bytes(bytes: &[u8]) -> anyhow::Result<*mut std::ffi::c_void> {
        let h = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
        anyhow::ensure!(!h.is_null(), "GlobalAlloc failed");
        let ptr = GlobalLock(h) as *mut u8;
        if ptr.is_null() {
            GlobalFree(h);
            anyhow::bail!("GlobalLock failed");
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        GlobalUnlock(h);
        Ok(h)
    }

    let mut utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let utf16_bytes =
        unsafe { std::slice::from_raw_parts(utf16.as_ptr() as *const u8, utf16.len() * 2) };

    let fmt_names: &[(&str, u32)] = &[
        ("ExcludeClipboardContentFromMonitorProcessing", 1),
        ("CanIncludeInClipboardHistory", 0),
        ("CanUploadClipboardContent", 0),
    ];

    unsafe {
        anyhow::ensure!(
            OpenClipboard(std::ptr::null_mut()) != 0,
            "OpenClipboard failed: {}",
            std::io::Error::last_os_error()
        );
        struct ClipGuard;
        impl Drop for ClipGuard {
            fn drop(&mut self) {
                unsafe { CloseClipboard() };
            }
        }
        let _cg = ClipGuard;
        EmptyClipboard();

        let h_text = alloc_bytes(utf16_bytes)?;
        if SetClipboardData(CF_UNICODETEXT, h_text).is_null() {
            GlobalFree(h_text);
            anyhow::bail!("SetClipboardData(CF_UNICODETEXT) failed");
        }

        for (name, val) in fmt_names {
            let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let fmt = RegisterClipboardFormatW(name_w.as_ptr());
            if fmt != 0 {
                if let Ok(h) = alloc_bytes(&val.to_le_bytes()) {
                    if SetClipboardData(fmt, h).is_null() {
                        GlobalFree(h);
                    }
                }
            }
        }
    }
    utf16.zeroize();
    Ok(())
}

const WM_POWERBROADCAST: u32 = 0x0218;
const WM_WTSSESSION_CHANGE: u32 = 0x02B1;
const PBT_APMSUSPEND: usize = 0x0004;
const WTS_SESSION_LOGOFF: usize = 0x6;
const WTS_SESSION_LOCK: usize = 0x7;

/// True for the window messages that must lock every vault (session lock / logoff, sleep).
fn is_lock_message(msg: u32, wparam: usize) -> bool {
    (msg == WM_WTSSESSION_CHANGE && (wparam == WTS_SESSION_LOCK || wparam == WTS_SESSION_LOGOFF))
        || (msg == WM_POWERBROADCAST && wparam == PBT_APMSUSPEND)
}

unsafe extern "system" fn session_wndproc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    msg: u32,
    wparam: windows_sys::Win32::Foundation::WPARAM,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::LRESULT {
    // Both messages are *sent* to the window procedure; they never come out of GetMessageW.
    if is_lock_message(msg, wparam) {
        lock_all();
    }
    windows_sys::Win32::UI::WindowsAndMessaging::DefWindowProcW(hwnd, msg, wparam, lparam)
}

/// Lock the vault automatically on Windows session lock (`WTS_SESSION_LOCK`) or sleep (`PBT_APMSUSPEND`).
///
/// Uses a hidden top-level window: `WM_POWERBROADCAST` is only broadcast to top-level windows,
/// not to message-only (`HWND_MESSAGE`) windows.
pub fn start_session_lock_watcher() {
    static WATCHER: Once = Once::new();
    WATCHER.call_once(|| {
        std::thread::Builder::new()
            .name("vault-session-watch".into())
            .spawn(|| {
                use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
                use windows_sys::Win32::System::RemoteDesktop::{
                    WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
                };
                use windows_sys::Win32::UI::WindowsAndMessaging::{
                    CreateWindowExW, DispatchMessageW, GetMessageW, RegisterClassW,
                    TranslateMessage, MSG, WNDCLASSW, WS_EX_TOOLWINDOW, WS_POPUP,
                };

                let cls: Vec<u16> = "ClickGuardVaultSessionWnd"
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();

                unsafe {
                    let hinst = GetModuleHandleW(std::ptr::null());
                    let mut wc: WNDCLASSW = std::mem::zeroed();
                    wc.lpfnWndProc = Some(session_wndproc);
                    wc.hInstance = hinst;
                    wc.lpszClassName = cls.as_ptr();
                    if RegisterClassW(&wc) == 0 {
                        return;
                    }
                    // Never shown (no WS_VISIBLE); tool window keeps it off the taskbar / Alt+Tab.
                    let hwnd = CreateWindowExW(
                        WS_EX_TOOLWINDOW,
                        cls.as_ptr(),
                        cls.as_ptr(),
                        WS_POPUP,
                        0,
                        0,
                        0,
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        hinst,
                        std::ptr::null(),
                    );
                    if hwnd.is_null() {
                        return;
                    }
                    let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
                    let mut msg: MSG = std::mem::zeroed();
                    while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }
            })
            .ok();
    });
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultBackupBundle {
    pub v: u32,
    pub exported_at: String,
    pub projects: Vec<VaultFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupProjectInfo {
    pub project_id: String,
    pub name: String,
    pub root: String,
    pub mode: VaultMode,
    pub key_count: usize,
    pub exists_locally: bool,
}

/// Generate a fresh ClickGuard recovery phrase, wrap the project's data key under it
/// (XChaCha20-Poly1305 + Argon2id), save the header, and return the phrase once.
pub fn set_recovery(
    project_id: &str,
    passphrase_if_strict: Option<Zeroizing<String>>,
) -> anyhow::Result<Zeroizing<String>> {
    let mut vf = load_vault_file(project_id)?;
    let data_key = match get_cached_key(project_id) {
        Ok(k) => k,
        Err(_) => unwrap_data_key(&vf, passphrase_if_strict.as_deref().map(|s| s.as_str()))?,
    };
    let phrase = generate_recovery_phrase();
    let norm = normalize_recovery_phrase(phrase.as_str());
    let salt = random_bytes::<16>();
    let rec_key = derive_pass_key(norm.as_str(), &*salt)?;
    let (nonce, ct) = aead_encrypt(&rec_key, &*data_key, &recovery_aad(&vf.project_id))?;

    vf.wrapped_recovery = Some(WrappedPass {
        salt: B64.encode(*salt),
        nonce,
        ct,
    });
    vf.updated = Local::now().to_rfc3339();
    save_vault_file(&vf)?;

    store::log_event_meta(
        "secrets",
        Severity::Low,
        &format!("Configured recovery key for {}", vf.name),
        &format!("project: {}", vf.project_id),
        EventMeta {
            kind: Some("secret-recovery-set".into()),
            target: Some(vf.name),
            ..Default::default()
        },
    );
    Ok(phrase)
}

pub fn clear_recovery(project_id: &str) -> anyhow::Result<()> {
    let mut vf = load_vault_file(project_id)?;
    vf.wrapped_recovery = None;
    vf.updated = Local::now().to_rfc3339();
    save_vault_file(&vf)?;

    store::log_event_meta(
        "secrets",
        Severity::Medium,
        &format!("Removed recovery key from {}", vf.name),
        &format!("project: {}", vf.project_id),
        EventMeta {
            kind: Some("secret-recovery-clear".into()),
            target: Some(vf.name),
            ..Default::default()
        },
    );
    Ok(())
}

/// Unwrap the 32-byte data key using only the recovery phrase (no Windows DPAPI needed).
pub fn unwrap_with_recovery(vf: &VaultFile, phrase: &str) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let wr = vf
        .wrapped_recovery
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("vault '{}' does not have a recovery key", vf.name))?;
    let norm = normalize_recovery_phrase(phrase);
    anyhow::ensure!(!norm.is_empty(), "recovery phrase cannot be empty");
    let salt = B64.decode(&wr.salt)?;
    let rec_key = derive_pass_key(norm.as_str(), &salt)?;
    let pt = aead_decrypt(&rec_key, &wr.nonce, &wr.ct, &recovery_aad(&vf.project_id))
        .map_err(|_| anyhow::anyhow!("wrong recovery phrase for '{}'", vf.name))?;
    anyhow::ensure!(pt.len() == 32, "corrupt recovery payload");
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&pt);
    Ok(out)
}

pub fn default_backup_filename() -> String {
    format!("clickguard-vault-backup-{}.json", Local::now().format("%Y%m%d-%H%M%S"))
}

/// Export vault projects that have recovery keys into a JSON backup with `wrapped_dpapi` removed.
pub fn export_backup(dest: &Path, project_filter: Option<&str>) -> anyhow::Result<Vec<String>> {
    let mut list = list_vault_files();
    if let Some(f) = project_filter.map(str::trim).filter(|s| !s.is_empty()) {
        list.retain(|v| v.project_id == f || v.name.eq_ignore_ascii_case(f));
        anyhow::ensure!(!list.is_empty(), "vault project '{f}' not found");
    } else {
        anyhow::ensure!(!list.is_empty(), "no vault projects found to export");
    }

    let missing: Vec<String> = list
        .iter()
        .filter(|v| v.wrapped_recovery.is_none())
        .map(|v| v.name.clone())
        .collect();
    if !missing.is_empty() {
        anyhow::bail!(
            "cannot export project(s) without a recovery key: {} — set a recovery key first",
            missing.join(", ")
        );
    }

    let mut names = Vec::with_capacity(list.len());
    for vf in &mut list {
        names.push(vf.name.clone());
        vf.wrapped_dpapi.clear();
        vf.wrapped_hello = None;
    }

    let bundle = VaultBackupBundle {
        v: 1,
        exported_at: Local::now().to_rfc3339(),
        projects: list,
    };
    let json = serde_json::to_vec_pretty(&bundle)?;
    atomic_write(dest, &json)?;

    store::log_event_meta(
        "secrets",
        Severity::Low,
        &format!("Exported {} vault backup(s)", names.len()),
        &dest.display().to_string(),
        EventMeta {
            kind: Some("secret-backup-export".into()),
            path: Some(dest.display().to_string()),
            keys: names.clone(),
            ..Default::default()
        },
    );
    Ok(names)
}

/// Inspect a backup bundle without decrypting it.
pub fn inspect_backup(src: &Path) -> anyhow::Result<Vec<BackupProjectInfo>> {
    let bytes = fs::read(src)?;
    let bundle: VaultBackupBundle = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(bundle.v == 1, "unsupported backup bundle version {}", bundle.v);
    Ok(bundle
        .projects
        .into_iter()
        .map(|v| {
            let exists_locally = vault_path(&v.project_id).map(|p| p.is_file()).unwrap_or(false);
            BackupProjectInfo {
                project_id: v.project_id,
                name: v.name,
                root: v.root,
                mode: v.mode,
                key_count: v.key_count,
                exists_locally,
            }
        })
        .collect())
}

/// Import vaults from a backup bundle: unwrap with each project's recovery phrase,
/// verify the encrypted payload, re-wrap for this Windows user DPAPI (and passphrase if Strict),
/// and save locally. Never overwrites existing projects unless `replace` is true.
pub fn import_backup(
    src: &Path,
    phrases: &HashMap<String, Zeroizing<String>>,
    strict_passphrases: &HashMap<String, Zeroizing<String>>,
    replace: bool,
) -> anyhow::Result<Vec<String>> {
    let bytes = fs::read(src)?;
    let bundle: VaultBackupBundle = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(bundle.v == 1, "unsupported backup bundle version {}", bundle.v);
    anyhow::ensure!(!bundle.projects.is_empty(), "backup file contains no projects");

    let mut prepared: Vec<VaultFile> = Vec::with_capacity(bundle.projects.len());
    for mut vf in bundle.projects {
        anyhow::ensure!(vf.v == 1, "unsupported vault version {} in backup", vf.v);
        let dest_path = vault_path(&vf.project_id)?;
        if dest_path.is_file() && !replace {
            anyhow::bail!(
                "vault '{}' ({}) already exists locally — pass --replace (or confirm overwrite) to replace it",
                vf.name,
                vf.project_id
            );
        }

        let phrase = phrases
            .get(&vf.project_id)
            .or_else(|| phrases.get(&vf.name))
            .ok_or_else(|| anyhow::anyhow!("missing recovery phrase for '{}'", vf.name))?;
        let data_key = unwrap_with_recovery(&vf, phrase.as_str())?;
        // Verify payload authenticates cleanly under the recovered key.
        let _ = decrypt_with_key(&vf, &data_key)?;

        let strict_pass = strict_passphrases
            .get(&vf.project_id)
            .or_else(|| strict_passphrases.get(&vf.name))
            .map(|s| s.as_str());
        let (wrapped_dpapi, wrapped_pass) = wrap_data_key(&vf.project_id, &data_key, vf.mode, strict_pass)?;
        vf.wrapped_dpapi = wrapped_dpapi;
        vf.wrapped_pass = wrapped_pass;
        vf.wrapped_hello = None;
        vf.updated = Local::now().to_rfc3339();
        prepared.push(vf);
    }

    let mut imported = Vec::with_capacity(prepared.len());
    for vf in prepared {
        imported.push(vf.name.clone());
        save_vault_file(&vf)?;
    }

    store::log_event_meta(
        "secrets",
        Severity::Low,
        &format!("Imported {} vault backup(s)", imported.len()),
        &src.display().to_string(),
        EventMeta {
            kind: Some("secret-backup-import".into()),
            path: Some(src.display().to_string()),
            keys: imported.clone(),
            ..Default::default()
        },
    );
    Ok(imported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::dotenv::DotenvDoc;

    #[test]
    fn session_lock_messages_are_recognised() {
        assert!(is_lock_message(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK));
        assert!(is_lock_message(WM_WTSSESSION_CHANGE, WTS_SESSION_LOGOFF));
        assert!(is_lock_message(WM_POWERBROADCAST, PBT_APMSUSPEND));
        assert!(!is_lock_message(WM_WTSSESSION_CHANGE, 0x8)); // unlock
        assert!(!is_lock_message(WM_POWERBROADCAST, 0x12)); // resume
    }

    #[test]
    fn session_watcher_window_locks_cached_keys() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowExW, GetWindowThreadProcessId, SendMessageW};
        let _lk = crate::secrets::discover::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let pid = "ab12cd34ab12cd34ab12cd34ab12cd34";
        cache_unlocked_key(pid, Zeroizing::new([7u8; 32]));
        assert!(get_cached_key(pid).is_ok());

        start_session_lock_watcher();
        let cls: Vec<u16> = "ClickGuardVaultSessionWnd".encode_utf16().chain(std::iter::once(0)).collect();
        let mut hwnd = std::ptr::null_mut();
        for _ in 0..50 {
            // A running ClickGuard app has a window with the same class: pick this process's own.
            let mut cur = std::ptr::null_mut();
            loop {
                cur = unsafe { FindWindowExW(std::ptr::null_mut(), cur, cls.as_ptr(), std::ptr::null()) };
                if cur.is_null() {
                    break;
                }
                let mut owner = 0u32;
                unsafe { GetWindowThreadProcessId(cur, &mut owner) };
                if owner == std::process::id() {
                    hwnd = cur;
                    break;
                }
            }
            if !hwnd.is_null() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!hwnd.is_null(), "session watcher window was not created");
        unsafe { SendMessageW(hwnd, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK, 0) };
        assert!(get_cached_key(pid).is_err(), "session lock did not clear cached keys");
    }

    #[test]
    fn vault_round_trip_standard_and_strict() {
        let doc = DotenvDoc::parse("DEMO_KEY=super_secret_demo_val_12345\n");
        let payload = VaultPayload::single(doc.entries, doc.layout, ".env".into());

        // Standard mode round trip.
        let (vf_std, _) = create_vault(
            "test-std".into(),
            r"C:\cg-test\std".into(),
            VaultMode::Standard,
            None,
            &payload,
        )
        .unwrap();
        let dk_std = unwrap_data_key(&vf_std, None).unwrap();
        let dec_std = decrypt_with_key(&vf_std, &dk_std).unwrap();
        assert_eq!(dec_std.default_entries()[0].key, "DEMO_KEY");
        assert_eq!(dec_std.default_entries()[0].value.as_str(), "super_secret_demo_val_12345");
        let _ = fs::remove_file(vault_path(&vf_std.project_id).unwrap());

        // Strict mode round trip + wrong passphrase + tampered ciphertext + tampered AAD.
        let pass = Zeroizing::new("correct-horse-battery-staple".to_string());
        let (vf_strict, _) = create_vault(
            "test-strict".into(),
            r"C:\cg-test\strict".into(),
            VaultMode::Strict,
            Some(pass.clone()),
            &payload,
        )
        .unwrap();

        let dk = unwrap_data_key(&vf_strict, Some(pass.as_str())).unwrap();
        let dec = decrypt_with_key(&vf_strict, &dk).unwrap();
        assert_eq!(dec.default_entries()[0].value.as_str(), "super_secret_demo_val_12345");

        // Wrong passphrase -> clear error.
        let wrong = unwrap_data_key(&vf_strict, Some("wrong-passphrase")).unwrap_err();
        assert!(wrong.to_string().contains("wrong passphrase"), "got {wrong}");

        // Tampered ciphertext byte -> AEAD failure.
        let mut tampered = vf_strict.clone();
        let mut ct_raw = B64.decode(&tampered.ct).unwrap();
        ct_raw[0] ^= 0xFF;
        tampered.ct = B64.encode(ct_raw);
        assert!(decrypt_with_key(&tampered, &dk).is_err());

        // Tampered project_id (AAD) -> AEAD failure.
        let mut bad_aad = vf_strict.clone();
        bad_aad.project_id = new_project_id();
        assert!(decrypt_with_key(&bad_aad, &dk).is_err());

        let _ = fs::remove_file(vault_path(&vf_strict.project_id).unwrap());
    }

    #[test]
    fn reveal_never_logs_secret_value() {
        let _lk = crate::secrets::discover::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let log_file = store::data_dir().join("events.jsonl");
        let before_len = fs::metadata(&log_file).map(|m| m.len()).unwrap_or(0);

        let secret_val = format!("{}SecretValueForLogTest99", "cg_test_");
        let doc = DotenvDoc::parse(&format!("LOG_TEST_KEY={secret_val}\n"));
        let payload = VaultPayload::single(doc.entries, doc.layout, ".env".into());
        let (vf, dk) = create_vault(
            "test-log".into(),
            r"C:\cg-test\log".into(),
            VaultMode::Standard,
            None,
            &payload,
        )
        .unwrap();
        cache_unlocked_key(&vf.project_id, dk);

        let revealed = reveal_key(&vf.project_id, "LOG_TEST_KEY").unwrap();
        assert_eq!(revealed.as_str(), secret_val);

        let all = fs::read_to_string(&log_file).unwrap_or_default();
        let new_slice = &all[before_len as usize..];
        assert!(new_slice.contains("LOG_TEST_KEY"));
        assert!(!new_slice.contains(&secret_val), "secret value leaked into events.jsonl!");

        lock_all();
        let _ = fs::remove_file(vault_path(&vf.project_id).unwrap());
    }

    #[test]
    fn recovery_key_unwrap_and_export_import_round_trip() {
        let _lk = crate::secrets::discover::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let log_file = store::data_dir().join("events.jsonl");
        let before_len = fs::metadata(&log_file).map(|m| m.len()).unwrap_or(0);

        let val_a = format!("{}alpha_rec_secret", "cg_test_");
        let val_b = format!("{}beta_strict_secret", "cg_test_");
        let doc_a = DotenvDoc::parse(&format!("API_KEY={val_a}\n"));
        let doc_b = DotenvDoc::parse(&format!("DB_PASS={val_b}\n"));
        let pass = Zeroizing::new("strict-recovery-pass-99".to_string());

        let (vf_a, _) = create_vault(
            "rec-std".into(),
            r"C:\cg-test\rec-std".into(),
            VaultMode::Standard,
            None,
            &VaultPayload::single(doc_a.entries, doc_a.layout, ".env".into()),
        )
        .unwrap();
        let (vf_b, _) = create_vault(
            "rec-strict".into(),
            r"C:\cg-test\rec-strict".into(),
            VaultMode::Strict,
            Some(pass.clone()),
            &VaultPayload::single(doc_b.entries, doc_b.layout, ".env".into()),
        )
        .unwrap();

        let bundle_path = store::data_dir().join("test-backup.json");
        // Refuses export while recovery keys are missing.
        let missing_err = export_backup(&bundle_path, None).unwrap_err();
        assert!(missing_err.to_string().contains("rec-std"));

        let phrase_a = set_recovery(&vf_a.project_id, None).unwrap();
        let phrase_b = set_recovery(&vf_b.project_id, Some(pass.clone())).unwrap();

        // Wrong recovery phrase fails cleanly.
        let loaded_a = load_vault_file(&vf_a.project_id).unwrap();
        assert!(unwrap_with_recovery(&loaded_a, "WRONG-CODE-0000-0000-0000").is_err());

        // Right recovery phrases unwrap both Standard and Strict without DPAPI.
        let k_a = unwrap_with_recovery(&loaded_a, phrase_a.as_str()).unwrap();
        assert_eq!(decrypt_with_key(&loaded_a, &k_a).unwrap().default_entries()[0].value.as_str(), val_a);
        let loaded_b = load_vault_file(&vf_b.project_id).unwrap();
        let k_b = unwrap_with_recovery(&loaded_b, phrase_b.as_str()).unwrap();
        assert_eq!(decrypt_with_key(&loaded_b, &k_b).unwrap().default_entries()[0].value.as_str(), val_b);

        // Export contains neither wrapped_dpapi nor any plaintext secret/phrase.
        let exported = export_backup(&bundle_path, None).unwrap();
        assert_eq!(exported.len(), 2);
        let raw_bundle = fs::read_to_string(&bundle_path).unwrap();
        assert!(!raw_bundle.contains("wrapped_dpapi"), "backup must strip wrapped_dpapi");
        assert!(!raw_bundle.contains(&val_a) && !raw_bundle.contains(&val_b));
        assert!(!raw_bundle.contains(phrase_a.as_str()) && !raw_bundle.contains(phrase_b.as_str()));

        let mut phrases = HashMap::new();
        phrases.insert(vf_a.project_id.clone(), phrase_a.clone());
        phrases.insert(vf_b.project_id.clone(), phrase_b.clone());
        let mut passes = HashMap::new();
        let new_pass = Zeroizing::new("restored-strict-pass-42".to_string());
        passes.insert(vf_b.project_id.clone(), new_pass.clone());

        // Import refuses overwrite when replace = false.
        let err_exists = import_backup(&bundle_path, &phrases, &passes, false).unwrap_err();
        assert!(err_exists.to_string().contains("already exists"));

        // Delete originals, import cleanly, and verify identical decrypted values.
        let _ = fs::remove_file(vault_path(&vf_a.project_id).unwrap());
        let _ = fs::remove_file(vault_path(&vf_b.project_id).unwrap());
        let imported = import_backup(&bundle_path, &phrases, &passes, false).unwrap();
        assert_eq!(imported.len(), 2);

        let re_a = load_vault_file(&vf_a.project_id).unwrap();
        let dk_re_a = unwrap_data_key(&re_a, None).unwrap();
        assert_eq!(decrypt_with_key(&re_a, &dk_re_a).unwrap().default_entries()[0].value.as_str(), val_a);

        let re_b = load_vault_file(&vf_b.project_id).unwrap();
        let dk_re_b = unwrap_data_key(&re_b, Some(new_pass.as_str())).unwrap();
        assert_eq!(decrypt_with_key(&re_b, &dk_re_b).unwrap().default_entries()[0].value.as_str(), val_b);

        // No recovery phrase ever leaked into events.jsonl.
        let all_logs = fs::read_to_string(&log_file).unwrap_or_default();
        let new_slice = &all_logs[before_len as usize..];
        assert!(!new_slice.contains(phrase_a.as_str()) && !new_slice.contains(phrase_b.as_str()));

        let _ = fs::remove_file(&bundle_path);
        let _ = fs::remove_file(vault_path(&vf_a.project_id).unwrap());
        let _ = fs::remove_file(vault_path(&vf_b.project_id).unwrap());
    }

    #[test]
    fn vault_v1_migrates_to_v2_and_isolates_profiles() {
        let doc = DotenvDoc::parse("DB_HOST=dev.local\n");
        let (mut vf, dk) = create_vault(
            "prof-test".into(),
            r"C:\cg-test\prof".into(),
            VaultMode::Standard,
            None,
            &VaultPayload::single(doc.entries.clone(), doc.layout.clone(), ".env".into()),
        )
        .unwrap();

        // Manually write a v1 ciphertext JSON (no `v` or `profiles` field) and verify clean migration.
        let v1_json = serde_json::json!({
            "entries": doc.entries,
            "layout": doc.layout,
            "source_name": ".env",
        });
        let pt = Zeroizing::new(serde_json::to_vec(&v1_json).unwrap());
        let (nonce, ct) = aead_encrypt(&dk, &pt, &aad(&vf.project_id)).unwrap();
        vf.nonce = nonce;
        vf.ct = ct;
        save_vault_file(&vf).unwrap();

        let loaded = load_vault_file(&vf.project_id).unwrap();
        let mut migrated = decrypt_with_key(&loaded, &dk).unwrap();
        assert_eq!(migrated.v, 2);
        assert_eq!(migrated.profile(Some("default")).unwrap().entries[0].value.as_str(), "dev.local");

        // Add production profile without altering default profile.
        let prod_doc = DotenvDoc::parse("DB_HOST=prod.internal\nSTRIPE_KEY=prod_123456\n");
        let prod_prof = migrated.profile_mut(Some("production"), ".env.production");
        prod_prof.entries = prod_doc.entries;
        prod_prof.layout = prod_doc.layout;
        let saved = encrypt_and_save(loaded, &dk, &migrated).unwrap();
        assert_eq!(saved.profiles, vec!["default".to_string(), "production".to_string()]);

        let dec2 = decrypt_with_key(&saved, &dk).unwrap();
        assert_eq!(dec2.profile(Some("default")).unwrap().entries[0].value.as_str(), "dev.local");
        assert_eq!(dec2.profile(Some("production")).unwrap().entries[0].value.as_str(), "prod.internal");
        assert_eq!(dec2.profile(Some("production")).unwrap().entries.len(), 2);

        let _ = fs::remove_file(vault_path(&vf.project_id).unwrap());
    }
}
