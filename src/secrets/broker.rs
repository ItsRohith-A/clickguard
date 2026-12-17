//! Named-pipe approval broker (`\\.\pipe\clickguard-vault-<user SID>`).
//!
//! Runs inside the guard / app process with a current-user-only DACL and
//! `PIPE_REJECT_REMOTE_CLIENTS`. `clickguard run` asks the broker for secrets;
//! the broker identifies the client PID/path/parent chain and waits for user
//! approval (or matches a remembered approval) before releasing decrypted entries.

use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::c_void;
use std::fmt;
use std::sync::{Condvar, LazyLock, Mutex, Once};
use std::time::{Duration, Instant};

use crate::rules::Severity;
use crate::secrets::discover::{self, current_user_sid_string, ApprovedCommand};
use crate::secrets::dotenv::DotenvEntry;
use crate::secrets::vault::{decrypt_with_key, get_cached_key, load_vault_file, touch_last_used, unwrap_data_key, VaultMode};
use crate::store::{self, EventMeta};
use crate::{procwatch, util};

const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerRequest {
    pub project_id: String,
    pub command_path: String,
    pub command_name: String,
    pub args_hash: String,
    pub key_count: usize,
    pub only: Option<Vec<String>>,
    #[serde(default)]
    pub profile: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BrokerResponse {
    Allowed {
        project_name: String,
        entries: Vec<DotenvEntry>,
    },
    Denied {
        reason: String,
    },
    Fallback {
        reason: String,
    },
}

impl fmt::Debug for BrokerResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BrokerResponse::Allowed { project_name, entries } => f
                .debug_struct("Allowed")
                .field("project_name", project_name)
                .field("entries_count", &entries.len())
                .finish(),
            BrokerResponse::Denied { reason } => f.debug_struct("Denied").field("reason", reason).finish(),
            BrokerResponse::Fallback { reason } => f.debug_struct("Fallback").field("reason", reason).finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Once,
    Always,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApproval {
    pub id: String,
    pub project_id: String,
    pub project_name: String,
    pub command_name: String,
    pub command_path: String,
    pub client_pid: u32,
    pub client_exe: String,
    pub client_signed: bool,
    pub parent_name: String,
    pub key_count: usize,
    pub created: String,
}

struct PendingWaiter {
    info: PendingApproval,
    decision: Option<Decision>,
    expires: Instant,
}

struct BrokerState {
    pending: HashMap<String, PendingWaiter>,
    seq: u64,
}

static BROKER_STATE: LazyLock<(Mutex<BrokerState>, Condvar)> = LazyLock::new(|| {
    (
        Mutex::new(BrokerState {
            pending: HashMap::new(),
            seq: 0,
        }),
        Condvar::new(),
    )
});
static STARTED: Once = Once::new();

pub fn pipe_name() -> anyhow::Result<String> {
    let sid = current_user_sid_string()?;
    Ok(format!(r"\\.\pipe\clickguard-vault-{sid}"))
}

pub fn list_pending() -> Vec<PendingApproval> {
    let (lock, _) = &*BROKER_STATE;
    let mut state = lock.lock().unwrap();
    let now = Instant::now();
    state.pending.retain(|_, w| w.expires > now && w.decision.is_none());
    state.pending.values().map(|w| w.info.clone()).collect()
}

pub fn resolve_approval(id: &str, decision: Decision) -> anyhow::Result<()> {
    let (lock, cvar) = &*BROKER_STATE;
    let mut state = lock.lock().unwrap();
    let waiter = state
        .pending
        .get_mut(id)
        .ok_or_else(|| anyhow::anyhow!("approval request '{id}' not found or expired"))?;
    waiter.decision = Some(decision);
    cvar.notify_all();
    Ok(())
}

pub fn list_remembered() -> Vec<ApprovedCommand> {
    discover::load_config().approved_commands
}

pub fn clear_remembered(project_id: Option<&str>) -> anyhow::Result<()> {
    let mut cfg = discover::load_config();
    match project_id {
        Some(pid) => cfg.approved_commands.retain(|a| a.project_id != pid),
        None => cfg.approved_commands.clear(),
    }
    discover::save_config(&cfg)
}

fn cmd_key(command_path: &str, args_hash: &str) -> String {
    format!("{}|{}", command_path.to_lowercase(), args_hash)
}

pub fn is_remembered(project_id: &str, command_path: &str, args_hash: &str, parent_name: &str) -> bool {
    let cfg = discover::load_config();
    let ck = cmd_key(command_path, args_hash);
    let par = parent_name.to_lowercase();
    cfg.approved_commands
        .iter()
        .any(|a| a.project_id == project_id && a.cmd_key == ck && a.parent == par)
}

fn remember_approval(
    project_id: &str,
    command_path: &str,
    args_hash: &str,
    parent_name: &str,
    command_label: &str,
) {
    let mut cfg = discover::load_config();
    let ck = cmd_key(command_path, args_hash);
    let par = parent_name.to_lowercase();
    if !cfg
        .approved_commands
        .iter()
        .any(|a| a.project_id == project_id && a.cmd_key == ck && a.parent == par)
    {
        cfg.approved_commands.push(ApprovedCommand {
            project_id: project_id.to_string(),
            cmd_key: ck,
            parent: par,
            command_label: command_label.to_string(),
            created: Local::now().to_rfc3339(),
        });
        let _ = discover::save_config(&cfg);
    }
}

/// Start the broker listener thread (idempotent).
pub fn start() {
    STARTED.call_once(|| {
        std::thread::Builder::new()
            .name("vault-broker".into())
            .spawn(serve_loop)
            .ok();
    });
}

fn serve_loop() {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_MESSAGE, PIPE_WAIT,
    };
    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;

    let Ok(pipe) = pipe_name() else { return };
    let Ok(sid) = current_user_sid_string() else { return };
    let pipe_w: Vec<u16> = pipe.encode_utf16().chain(std::iter::once(0)).collect();
    let sddl = format!("D:P(A;;GA;;;{sid})");
    let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    // The first instance must be ours: if another process already owns the name, it could be
    // squatting to collect requests, so refuse to serve and record it.
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    let mut first = true;

    loop {
        let mut p_sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let sd_ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                1, // SDDL_REVISION_1
                &mut p_sd,
                std::ptr::null_mut(),
            )
        };
        if sd_ok == 0 {
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: p_sd,
            bInheritHandle: 0,
        };
        let handle = unsafe {
            CreateNamedPipeW(
                pipe_w.as_ptr(),
                PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 },
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                16,
                65_536,
                65_536,
                0,
                &sa,
            )
        };
        unsafe { LocalFree(p_sd) };

        if handle == INVALID_HANDLE_VALUE {
            if first && std::io::Error::last_os_error().raw_os_error() == Some(5) {
                store::log_event_meta(
                    "secrets",
                    Severity::High,
                    "Vault broker pipe name is already taken by another process",
                    &pipe,
                    EventMeta {
                        kind: Some("tamper".into()),
                        target: Some("vault broker".into()),
                        ..Default::default()
                    },
                );
                return;
            }
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }
        first = false;

        let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) } != 0
            || std::io::Error::last_os_error().raw_os_error() == Some(535); // ERROR_PIPE_CONNECTED
        if !connected {
            unsafe { CloseHandle(handle) };
            continue;
        }

        let raw_handle = handle as usize;
        std::thread::spawn(move || {
            handle_client(raw_handle as _);
        });
    }
}

fn handle_client(handle: windows_sys::Win32::Foundation::HANDLE) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, ReadFile, WriteFile};
    use windows_sys::Win32::System::Pipes::{DisconnectNamedPipe, GetNamedPipeClientProcessId};

    let mut client_pid = 0u32;
    unsafe {
        GetNamedPipeClientProcessId(handle, &mut client_pid);
    }

    let mut buf = vec![0u8; 65_536];
    let mut read_n = 0u32;
    let ok = unsafe {
        ReadFile(
            handle,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut read_n,
            std::ptr::null_mut(),
        )
    };
    let resp = if ok != 0 && read_n > 0 {
        match serde_json::from_slice::<BrokerRequest>(&buf[..read_n as usize]) {
            Ok(req) => process_request(client_pid, req),
            Err(e) => BrokerResponse::Fallback {
                reason: format!("invalid broker request: {e}"),
            },
        }
    } else {
        BrokerResponse::Fallback {
            reason: "empty pipe read".into(),
        }
    };

    if let Ok(bytes) = serde_json::to_vec(&resp) {
        let mut written = 0u32;
        unsafe {
            WriteFile(
                handle,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut written,
                std::ptr::null_mut(),
            );
            FlushFileBuffers(handle);
        }
    }
    unsafe {
        DisconnectNamedPipe(handle);
        CloseHandle(handle);
    }
}

fn process_request(client_pid: u32, req: BrokerRequest) -> BrokerResponse {
    // Only ClickGuard's own CLI may ask. Its request fields (command path, args hash) are then
    // computed by our code, not chosen by an arbitrary same-user program on the pipe.
    let client_exe_path = procwatch::process_info(client_pid)
        .map(|(_, p)| p)
        .unwrap_or_default();
    if client_pid == 0 || !util::is_clickguard_binary(&client_exe_path) {
        store::log_event_meta(
            "secrets",
            Severity::Medium,
            "Refused broker request from a program that is not ClickGuard",
            &format!("pid: {client_pid}, path: {client_exe_path}"),
            EventMeta {
                kind: Some("secret-approval-denied".into()),
                pid: (client_pid > 0).then_some(client_pid),
                path: (!client_exe_path.is_empty()).then(|| client_exe_path.clone()),
                action: Some("blocked".into()),
                ..Default::default()
            },
        );
        // Fallback reveals nothing: the caller must unlock locally (DPAPI / passphrase) itself.
        return BrokerResponse::Fallback {
            reason: "only clickguard run next to the ClickGuard app may use the broker".into(),
        };
    }

    let mut vf = match load_vault_file(&req.project_id) {
        Ok(v) => v,
        Err(e) => {
            return BrokerResponse::Fallback {
                reason: e.to_string(),
            }
        }
    };

    let client_exe = client_exe_path;
    let client_signed = if client_exe.is_empty() {
        false
    } else {
        util::signatures(std::slice::from_ref(&client_exe))
            .get(&client_exe)
            .map(|s| s.valid)
            .unwrap_or(false)
    };
    let chain = procwatch::parent_chain_for_pid(client_pid);
    let parent_name = chain
        .get(1)
        .map(|(_, n, _)| n.to_lowercase())
        .unwrap_or_else(|| "unknown".into());

    let approved = if is_remembered(&req.project_id, &req.command_path, &req.args_hash, &parent_name) {
        true
    } else {
        let (lock, cvar) = &*BROKER_STATE;
        let id = {
            let mut st = lock.lock().unwrap();
            st.seq += 1;
            let id = format!("APR-{}", st.seq);
            st.pending.insert(
                id.clone(),
                PendingWaiter {
                    info: PendingApproval {
                        id: id.clone(),
                        project_id: vf.project_id.clone(),
                        project_name: vf.name.clone(),
                        command_name: req.command_name.clone(),
                        command_path: req.command_path.clone(),
                        client_pid,
                        client_exe: client_exe.clone(),
                        client_signed,
                        parent_name: parent_name.clone(),
                        key_count: req.key_count.max(vf.key_count),
                        created: Local::now().to_rfc3339(),
                    },
                    decision: None,
                    expires: Instant::now() + APPROVAL_TIMEOUT,
                },
            );
            id
        };

        store::notify(
            &format!("ClickGuard Vault approval: {}", req.command_name),
            &format!(
                "{} in {} wants {} secret(s) (parent: {parent_name}). Open ClickGuard to allow or deny.",
                req.command_name,
                vf.name,
                req.key_count.max(vf.key_count)
            ),
        );

        let mut st = lock.lock().unwrap();
        let deadline = Instant::now() + APPROVAL_TIMEOUT;
        let decision = loop {
            if let Some(w) = st.pending.get(&id) {
                if let Some(d) = w.decision {
                    break Some(d);
                }
            } else {
                break None;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break None;
            }
            let (guard, timeout) = cvar.wait_timeout(st, rem).unwrap();
            st = guard;
            if timeout.timed_out() {
                break st.pending.get(&id).and_then(|w| w.decision);
            }
        };
        st.pending.remove(&id);

        match decision {
            Some(Decision::Once) => true,
            Some(Decision::Always) => {
                remember_approval(
                    &req.project_id,
                    &req.command_path,
                    &req.args_hash,
                    &parent_name,
                    &req.command_name,
                );
                true
            }
            Some(Decision::Deny) => {
                store::log_event_meta(
                    "secrets",
                    Severity::Medium,
                    &format!("Denied vault request from {} in {}", req.command_name, vf.name),
                    &format!("pid: {client_pid}, parent: {parent_name}"),
                    EventMeta {
                        kind: Some("secret-approval-denied".into()),
                        pid: (client_pid > 0).then_some(client_pid),
                        process: Some(req.command_name.to_lowercase()),
                        path: (!client_exe.is_empty()).then_some(client_exe),
                        parent: Some(parent_name),
                        target: Some(vf.name),
                        action: Some("denied".into()),
                        ..Default::default()
                    },
                );
                return BrokerResponse::Denied {
                    reason: "denied by user".into(),
                };
            }
            None => {
                store::log_event_meta(
                    "secrets",
                    Severity::Medium,
                    &format!("Timed out vault approval for {} in {}", req.command_name, vf.name),
                    &format!("pid: {client_pid}, parent: {parent_name}"),
                    EventMeta {
                        kind: Some("secret-approval-denied".into()),
                        pid: (client_pid > 0).then_some(client_pid),
                        process: Some(req.command_name.to_lowercase()),
                        target: Some(vf.name),
                        action: Some("timed-out".into()),
                        ..Default::default()
                    },
                );
                return BrokerResponse::Denied {
                    reason: "approval timed out".into(),
                };
            }
        }
    };

    if !approved {
        return BrokerResponse::Denied {
            reason: "not approved".into(),
        };
    }

    let data_key = match get_cached_key(&req.project_id) {
        Ok(k) => k,
        Err(_) => match vf.mode {
            VaultMode::Standard => match unwrap_data_key(&vf, None) {
                Ok(k) => k,
                Err(e) => {
                    return BrokerResponse::Fallback {
                        reason: e.to_string(),
                    }
                }
            },
            VaultMode::Strict => {
                return BrokerResponse::Fallback {
                    reason: "strict vault is locked in app".into(),
                }
            }
        },
    };

    let payload = match decrypt_with_key(&vf, &data_key) {
        Ok(p) => p,
        Err(e) => {
            return BrokerResponse::Fallback {
                reason: e.to_string(),
            }
        }
    };
    let prof = match payload.profile(req.profile.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            return BrokerResponse::Fallback {
                reason: e.to_string(),
            }
        }
    };
    let entries = crate::secrets::run::filter_entries(prof.entries.clone(), req.only.as_deref());
    touch_last_used(&mut vf);

    BrokerResponse::Allowed {
        project_name: vf.name,
        entries,
    }
}

/// Client helper called by `clickguard run`. Returns `Ok(None)` when no broker pipe is running
/// (so the caller falls back to Phase 2 local unlock). Returns `Err` if explicitly denied.
pub fn request_secrets(req: &BrokerRequest) -> anyhow::Result<Option<Vec<DotenvEntry>>> {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

    let pipe = pipe_name()?;
    let pipe_w: Vec<u16> = pipe.encode_utf16().chain(std::iter::once(0)).collect();

    let mut handle = unsafe {
        CreateFileW(
            pipe_w.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) {
            unsafe { WaitNamedPipeW(pipe_w.as_ptr(), 500) };
            handle = unsafe {
                CreateFileW(
                    pipe_w.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    std::ptr::null_mut(),
                )
            };
        } else if err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
            return Ok(None);
        }
    }
    if handle == INVALID_HANDLE_VALUE {
        return Ok(None);
    }

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    let _hg = HandleGuard(handle);

    // Never send a request to a pipe that is not served by ClickGuard (name squatting).
    let mut server_pid = 0u32;
    let server_ok = unsafe {
        windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId(handle, &mut server_pid)
    } != 0;
    let server_exe = procwatch::process_info(server_pid)
        .map(|(_, p)| p)
        .unwrap_or_default();
    if !server_ok || !util::is_clickguard_binary(&server_exe) {
        // A dev build (target\debug) is not next to the installed CLI either; say where it runs
        // so that case is recognisable, and that secrets still load locally.
        let who = if server_exe.is_empty() { format!("pid {server_pid}") } else { format!("{server_exe}, pid {server_pid}") };
        eprintln!(
            "Note: the vault approval pipe is served by a program that is not the installed ClickGuard ({who}); \
             not asking it. Secrets are decrypted locally instead."
        );
        return Ok(None);
    }

    let req_bytes = serde_json::to_vec(req)?;
    let mut written = 0u32;
    let w_ok = unsafe {
        WriteFile(
            handle,
            req_bytes.as_ptr(),
            req_bytes.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        )
    };
    if w_ok == 0 {
        return Ok(None);
    }
    unsafe { FlushFileBuffers(handle) };

    let mut buf = vec![0u8; 256 * 1024];
    let mut read_n = 0u32;
    let r_ok = unsafe {
        ReadFile(
            handle,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut read_n,
            std::ptr::null_mut(),
        )
    };
    if r_ok == 0 || read_n == 0 {
        return Ok(None);
    }

    let resp: BrokerResponse = serde_json::from_slice(&buf[..read_n as usize])?;
    match resp {
        BrokerResponse::Allowed { entries, .. } => Ok(Some(entries)),
        BrokerResponse::Denied { reason } => anyhow::bail!("Vault access denied: {reason}"),
        BrokerResponse::Fallback { .. } => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_response_debug_never_prints_values() {
        let secret = format!("{}BrokerSecretValue999", "cg_brk_");
        let resp = BrokerResponse::Allowed {
            project_name: "demo".into(),
            entries: vec![DotenvEntry {
                key: "DEMO_KEY".into(),
                value: zeroize::Zeroizing::new(secret.clone()),
            }],
        };
        let dbg = format!("{resp:?}");
        assert!(!dbg.contains(&secret));
    }

    #[test]
    fn remembered_approval_key_matches_project_cmd_and_parent() {
        let _lk = discover::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg_file = discover::config_path();
        let orig = std::fs::read(&cfg_file).ok();

        remember_approval("proj123", r"C:\Program Files\nodejs\node.exe", "abcd1234", "cmd.exe", "node");
        assert!(is_remembered("proj123", r"c:\program files\nodejs\node.exe", "abcd1234", "CMD.EXE"));
        assert!(!is_remembered("proj123", r"c:\program files\nodejs\node.exe", "different", "cmd.exe"));
        assert!(!is_remembered("proj123", r"c:\program files\nodejs\node.exe", "abcd1234", "powershell.exe"));

        match orig {
            Some(b) => { let _ = std::fs::write(&cfg_file, b); }
            None => { let _ = std::fs::remove_file(&cfg_file); }
        }
    }
}
