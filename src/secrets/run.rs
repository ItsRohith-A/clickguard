//! `clickguard run`: inject decrypted vault secrets into a child process environment
//! (or temporary user-only `--mount` file) without leaving plaintext on disk.

use chrono::Local;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroize::Zeroizing;

use crate::procwatch;
use crate::rules::Severity;
use crate::secrets::discover::{
    self, apply_user_only_dacl, normalize_canon, ActiveMount, STUB_MARKER,
};
use crate::secrets::dotenv::DotenvEntry;
use crate::secrets::import::{
    find_project_id_from_dir, format_entries_as_dotenv, prompt_passphrase, STUB_CONTENT,
};
use crate::secrets::vault::{
    self, decrypt_with_key, list_vault_files, load_vault_file, touch_last_used, unwrap_data_key,
    VaultFile, VaultMode,
};
use crate::store::{self, EventMeta};

/// Resolve a project from `.clickguard.json` in `cwd` (or ancestors), else `--project <id|name>`.
pub fn resolve_project(project_opt: Option<&str>) -> anyhow::Result<VaultFile> {
    if let Some(id_or_name) = project_opt.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(vf) = load_vault_file(id_or_name) {
            return Ok(vf);
        }
        let matches: Vec<VaultFile> = list_vault_files()
            .into_iter()
            .filter(|v| v.name.eq_ignore_ascii_case(id_or_name))
            .collect();
        match matches.len() {
            1 => return Ok(matches.into_iter().next().unwrap()),
            n if n > 1 => anyhow::bail!("multiple vault projects match '{id_or_name}'; pass the project id"),
            _ => {}
        }
    }

    let cwd = std::env::current_dir()?;
    if let Some((pid, _)) = find_project_id_from_dir(&cwd) {
        return load_vault_file(&pid);
    }

    if let Some(p) = project_opt {
        anyhow::bail!("vault project '{p}' not found");
    }
    anyhow::bail!(
        "no .clickguard.json found in {} or its parents; pass --project <id> or import a .env first",
        cwd.display()
    )
}

/// Restore stubs for any active mounts whose recorded PID is no longer alive.
pub fn cleanup_stale_mounts() -> usize {
    let mut cfg = discover::load_config();
    if cfg.mounts.is_empty() {
        return 0;
    }
    let mut restored = 0usize;
    let mut still_active = Vec::new();
    for m in cfg.mounts.drain(..) {
        if procwatch::process_info(m.pid).is_some() {
            still_active.push(m);
            continue;
        }
        let p = PathBuf::from(&m.path);
        let key = p.to_string_lossy().to_lowercase();
        let win = crate::util::windows_dir();
        if !crate::util::under(&key, &win)
            && !crate::util::program_files_dirs()
                .iter()
                .any(|d| crate::util::under(&key, d))
        {
            if let Ok(mut f) = fs::File::create(&p) {
                use std::io::Write;
                let _ = f.write_all(STUB_CONTENT.as_bytes());
                let _ = f.sync_all();
                restored += 1;
            }
        }
    }
    cfg.mounts = still_active;
    let _ = discover::save_config(&cfg);
    restored
}

fn resolve_executable(cmd: &str) -> PathBuf {
    let p = Path::new(cmd);
    if p.components().count() > 1 || p.extension().is_some() {
        return p.to_path_buf();
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for ext in ["exe", "cmd", "bat"] {
                let cand = dir.join(format!("{cmd}.{ext}"));
                if cand.is_file() {
                    return cand;
                }
            }
            let raw = dir.join(cmd);
            if raw.is_file() {
                return raw;
            }
        }
    }
    p.to_path_buf()
}

unsafe extern "system" fn ignore_ctrl_c(_ctrl_type: u32) -> i32 {
    1 // TRUE: keep parent alive while child handles Ctrl+C
}

struct CtrlGuard;
impl CtrlGuard {
    fn install() -> Self {
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(ignore_ctrl_c), 1);
        }
        Self
    }
}
impl Drop for CtrlGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(ignore_ctrl_c), 0);
        }
    }
}

struct MountGuard {
    path: PathBuf,
    pid: u32,
}

impl MountGuard {
    fn create(target: &Path, entries: &[DotenvEntry]) -> anyhow::Result<Self> {
        let abs = if target.is_absolute() {
            target.to_path_buf()
        } else {
            std::env::current_dir()?.join(target)
        };
        let parent = abs
            .parent()
            .ok_or_else(|| anyhow::anyhow!("invalid mount path"))?;
        let canon_parent = normalize_canon(parent)?;
        let file_name = abs
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("invalid mount filename"))?;
        let mount_path = canon_parent.join(file_name);
        let key = mount_path.to_string_lossy().to_lowercase();

        let win = crate::util::windows_dir();
        anyhow::ensure!(
            !crate::util::under(&key, &win)
                && !crate::util::program_files_dirs()
                    .iter()
                    .any(|d| crate::util::under(&key, d)),
            "refusing to mount into Windows or Program Files"
        );

        let mut cfg = discover::load_config();
        if mount_path.exists() {
            let existing = fs::read_to_string(&mount_path).unwrap_or_default();
            let tracked = cfg.mounts.iter().any(|m| m.path.eq_ignore_ascii_case(&key));
            anyhow::ensure!(
                existing.contains(STUB_MARKER) || tracked,
                "refusing to overwrite existing non-stub file at {}",
                mount_path.display()
            );
        }

        let content = format_entries_as_dotenv(entries);
        vault::atomic_write(&mount_path, content.as_bytes())?;
        let _ = apply_user_only_dacl(&mount_path);

        let pid = std::process::id();
        cfg.mounts.retain(|m| !m.path.eq_ignore_ascii_case(&key));
        cfg.mounts.push(ActiveMount {
            path: mount_path.display().to_string(),
            pid,
            started: Local::now().to_rfc3339(),
        });
        discover::save_config(&cfg)?;

        Ok(Self {
            path: mount_path,
            pid,
        })
    }

    fn set_child_pid(&mut self, child_pid: u32) {
        let mut cfg = discover::load_config();
        let target = self.path.to_string_lossy().to_string();
        for m in &mut cfg.mounts {
            if m.path.eq_ignore_ascii_case(&target) && m.pid == self.pid {
                m.pid = child_pid;
            }
        }
        self.pid = child_pid;
        let _ = discover::save_config(&cfg);
    }
}

impl Drop for MountGuard {
    fn drop(&mut self) {
        if let Ok(mut f) = fs::File::create(&self.path) {
            use std::io::Write;
            let _ = f.write_all(STUB_CONTENT.as_bytes());
            let _ = f.sync_all();
        }
        let mut cfg = discover::load_config();
        let target = self.path.to_string_lossy().to_string();
        cfg.mounts
            .retain(|m| !(m.path.eq_ignore_ascii_case(&target) && m.pid == self.pid));
        let _ = discover::save_config(&cfg);
    }
}

fn unlock_for_cli(vf: &VaultFile) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    match vf.mode {
        VaultMode::Standard => unwrap_data_key(vf, None),
        VaultMode::Strict => {
            for attempt in 1..=3 {
                let pass = prompt_passphrase(&format!("Passphrase for '{}' (attempt {attempt}/3): ", vf.name))?;
                match unwrap_data_key(vf, Some(pass.as_str())) {
                    Ok(k) => return Ok(k),
                    Err(e) => {
                        if attempt == 3 {
                            store::log_event_meta(
                                "secrets",
                                Severity::Medium,
                                &format!("3 failed vault unlock attempts for {}", vf.name),
                                &format!("project: {}", vf.project_id),
                                EventMeta {
                                    kind: Some("secret-unlock-failed".into()),
                                    target: Some(vf.name.clone()),
                                    ..Default::default()
                                },
                            );
                            anyhow::bail!("{e}");
                        }
                        eprintln!("Wrong passphrase.");
                    }
                }
            }
            unreachable!()
        }
    }
}

/// Filter entries by `--only` list, keeping order.
pub fn filter_entries(entries: Vec<DotenvEntry>, only: Option<&[String]>) -> Vec<DotenvEntry> {
    match only {
        None | Some([]) => entries,
        Some(list) => {
            let set: HashSet<&str> = list.iter().map(String::as_str).collect();
            entries.into_iter().filter(|e| set.contains(e.key.as_str())).collect()
        }
    }
}

/// Execute `clickguard run` and return the child exit code.
pub fn run_command(
    project: Option<String>,
    only: Option<Vec<String>>,
    mount: Option<PathBuf>,
    cmd_and_args: Vec<String>,
) -> anyhow::Result<i32> {
    run_command_profile(project, None, only, mount, cmd_and_args)
}

/// Execute `clickguard run --profile <name>` and return the child exit code.
pub fn run_command_profile(
    project: Option<String>,
    profile: Option<String>,
    only: Option<Vec<String>>,
    mount: Option<PathBuf>,
    cmd_and_args: Vec<String>,
) -> anyhow::Result<i32> {
    cleanup_stale_mounts();
    anyhow::ensure!(!cmd_and_args.is_empty(), "give a command after --, e.g. clickguard run -- npm run dev");

    let raw_cmd = &cmd_and_args[0];
    let args = &cmd_and_args[1..];
    let resolved = resolve_executable(raw_cmd);
    let cmd_file_name = Path::new(raw_cmd)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| raw_cmd.clone());

    let mut vf = resolve_project(project.as_deref())?;
    let args_hash = format!("{:016x}", store::text_hash(&args.join("\0")));
    let broker_req = crate::secrets::broker::BrokerRequest {
        project_id: vf.project_id.clone(),
        command_path: resolved.display().to_string(),
        // File name only: arguments can carry secrets and must not be shown or logged.
        command_name: cmd_file_name.clone(),
        args_hash,
        key_count: only.as_ref().map(|v| v.len()).unwrap_or(vf.key_count),
        only: only.clone(),
        profile: profile.clone(),
    };

    let selected = match crate::secrets::broker::request_secrets(&broker_req) {
        Ok(Some(entries)) => entries,
        Ok(None) => {
            let data_key = match unlock_for_cli(&vf) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("Error: {e}");
                    return Ok(1);
                }
            };
            let payload = decrypt_with_key(&vf, &data_key)?;
            let prof = payload.profile(profile.as_deref())?;
            filter_entries(prof.entries.clone(), only.as_deref())
        }
        Err(e) => {
            eprintln!("Error: {e}");
            return Ok(1);
        }
    };
    let key_names: Vec<String> = selected.iter().map(|e| e.key.clone()).collect();

    let mut _mount_guard = match mount {
        Some(ref path) => Some(MountGuard::create(path, &selected)?),
        None => None,
    };

    let mut cmd = Command::new(&resolved);
    cmd.args(args);
    for e in &selected {
        cmd.env(&e.key, e.value.as_str());
    }

    let _ctrl = CtrlGuard::install();
    let mut child = cmd
        .spawn()
        .map_err(|e| anyhow::anyhow!("failed to start '{}': {e}", resolved.display()))?;
    let child_pid = child.id();
    if let Some(mg) = _mount_guard.as_mut() {
        mg.set_child_pid(child_pid);
    }

    touch_last_used(&mut vf);
    store::log_event_meta(
        "secrets",
        Severity::Low,
        &format!("Injected {} secret(s) into {} ({})", key_names.len(), cmd_file_name, vf.name),
        &format!("pid: {child_pid}"),
        EventMeta {
            kind: Some("secret-use".into()),
            pid: Some(child_pid),
            process: Some(cmd_file_name.to_lowercase()),
            target: Some(vf.name.clone()),
            rules: key_names,
            ..Default::default()
        },
    );

    let status = child.wait()?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::dotenv::DotenvDoc;
    use crate::secrets::vault::{create_vault, vault_path, VaultPayload};

    fn temp_dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("cg-run-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn env_injection_and_only_filter_never_print_secret() {
        let proj = temp_dir("inject");
        let secret_a = format!("{}SecretValueA123", "cg_run_");
        let secret_b = format!("{}SecretValueB456", "cg_run_");
        let doc = DotenvDoc::parse(&format!("DEMO_KEY={secret_a}\nOTHER_KEY={secret_b}\n"));
        let payload = VaultPayload::single(doc.entries, doc.layout, ".env".into());
        let (vf, dk) = create_vault(
            "run-test".into(),
            proj.display().to_string(),
            VaultMode::Standard,
            None,
            &payload,
        )
        .unwrap();
        let dec = decrypt_with_key(&vf, &dk).unwrap();
        let filtered = filter_entries(dec.profile(None).unwrap().entries.clone(), Some(&["DEMO_KEY".to_string()]));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].key, "DEMO_KEY");

        let mut cmd = Command::new("cmd.exe");
        cmd.args(["/c", "if defined DEMO_KEY (if not defined OTHER_KEY (echo set))"]);
        for e in &filtered {
            cmd.env(&e.key, e.value.as_str());
        }
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(stdout.trim(), "set");
        assert!(!stdout.contains(&secret_a));

        let _ = fs::remove_file(vault_path(&vf.project_id).unwrap());
        let _ = fs::remove_dir_all(&proj);
    }

    #[test]
    fn mount_cleanup_restores_stub_for_dead_pid() {
        let _lk = discover::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg_file = discover::config_path();
        let orig_cfg = fs::read(&cfg_file).ok();

        let dir = temp_dir("mount-clean");
        let env_path = dir.join(".env");
        let secret = format!("{}MountSecret999", "cg_mnt_");
        fs::write(&env_path, format!("DEMO_KEY={secret}\n")).unwrap();

        let mut cfg = discover::load_config();
        cfg.mounts.push(ActiveMount {
            path: env_path.display().to_string(),
            pid: 999_999_999, // simulated dead PID
            started: Local::now().to_rfc3339(),
        });
        discover::save_config(&cfg).unwrap();

        let restored = cleanup_stale_mounts();
        assert!(restored >= 1);
        let text = fs::read_to_string(&env_path).unwrap();
        assert!(text.contains(STUB_MARKER));
        assert!(!text.contains(&secret));

        match orig_cfg {
            Some(b) => { let _ = fs::write(&cfg_file, b); }
            None => { let _ = fs::remove_file(&cfg_file); }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
