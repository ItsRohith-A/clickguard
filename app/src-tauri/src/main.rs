// Release builds: no console window.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use clickguard::{appnet, browsers, canary, clean, defender, firewall, guard, harden, incidents, intel, net, persistence, procscan, rules, scan, secrets, store, tamper, tripwire, uninstall};
use serde::Serialize;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Mutex;
use std::time::Duration;
use zeroize::Zeroizing;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

#[derive(Default)]
struct AppState {
    last_scan: Mutex<Vec<scan::Finding>>,
    guard_error: Mutex<Option<String>>,
    pending_action: Mutex<Option<String>>,
}

const ACTION_PORT: &str = "127.0.0.1:47914";

fn normalize_action_arg(raw: &str) -> String {
    let t = raw.trim().trim_matches('"').trim();
    t.strip_prefix("clickguard://")
        .or_else(|| t.strip_prefix("clickguard:"))
        .unwrap_or(t)
        .trim_end_matches('/')
        .to_string()
}

fn parse_cli_action() -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.windows(2)
        .find(|w| w[0] == "--action")
        .map(|w| normalize_action_arg(&w[1]))
        .filter(|s| !s.is_empty())
}

/// Guard toggles are persisted between runs.
fn settings_path() -> std::path::PathBuf {
    store::data_dir().join("app-settings.json")
}

fn load_settings() -> guard::Config {
    std::fs::read_to_string(settings_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_settings(s: guard::Config) {
    let mut existing = std::fs::read_to_string(settings_path())
        .ok()
        .and_then(|txt| serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&txt).ok())
        .unwrap_or_default();
    if let Ok(serde_json::Value::Object(cfg_map)) = serde_json::to_value(s) {
        for (k, v) in cfg_map {
            existing.insert(k, v);
        }
    }
    if let Ok(j) = serde_json::to_string_pretty(&existing) {
        let _ = std::fs::write(settings_path(), j);
    }
}

fn user_documents_dir() -> std::path::PathBuf {
    std::env::var_os("USERPROFILE")
        .map(|p| std::path::PathBuf::from(p).join("Documents"))
        .unwrap_or_else(store::data_dir)
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())
}

// ---------- status / guard ----------

#[tauri::command]
fn get_status(state: State<'_, AppState>) -> serde_json::Value {
    serde_json::json!({
        "guard": guard::state(),
        "guard_error": *state.guard_error.lock().unwrap(),
        "harden": harden::state(),
        "data_dir": store::data_dir(),
        "last_blocked": store::last_blocked(),
        "net": net::stats(),
        "dns_live": net::ETW_ACTIVE.load(std::sync::atomic::Ordering::Relaxed),
        "proc_etw": clickguard::procwatch::PROC_ETW_ACTIVE.load(std::sync::atomic::Ordering::Relaxed),
        "canary": canary::status(),
        "intel": intel::status(),
        "vault": secrets::vault::unlock_state(),
        "pending_approvals": secrets::broker::list_pending().len(),
    })
}

#[tauri::command]
fn take_pending_action(state: State<'_, AppState>) -> Option<String> {
    state.pending_action.lock().unwrap().take()
}

#[tauri::command]
async fn persistence_list() -> Result<Vec<persistence::PersistenceEntry>, String> {
    blocking(persistence::scan_and_snapshot).await
}

#[tauri::command]
async fn persistence_disable(id: String) -> Result<String, String> {
    blocking(move || persistence::disable_entry(&id))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn persistence_delete(id: String) -> Result<String, String> {
    blocking(move || persistence::delete_entry(&id))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn canary_status() -> canary::CanaryStatus {
    canary::status()
}

#[tauri::command]
async fn canary_set(enabled: bool) -> Result<canary::CanaryStatus, String> {
    blocking(move || canary::set_canaries(enabled))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn set_guard(config: guard::Config, state: State<'_, AppState>) -> Result<guard::GuardState, String> {
    save_settings(config);
    if guard::state().running {
        guard::set(config);
    } else {
        guard::start(config).map_err(|e| e.to_string())?;
        *state.guard_error.lock().unwrap() = None;
    }
    Ok(guard::state())
}

// ---------- network ----------

#[tauri::command]
fn net_connections(min: Option<String>, limit: usize) -> Vec<net::Conn> {
    let min = match min.as_deref() {
        Some("low") => Some(rules::Severity::Low),
        Some("medium") => Some(rules::Severity::Medium),
        Some("high") => Some(rules::Severity::High),
        _ => None,
    };
    net::recent(min, limit)
}

#[tauri::command]
async fn firewall_list() -> Result<Vec<firewall::Rule>, String> {
    blocking(firewall::list).await
}

#[tauri::command]
async fn firewall_block(program: Option<String>, ip: Option<String>) -> Result<String, String> {
    blocking(move || match (program, ip) {
        (Some(p), _) => firewall::block_program(&p),
        (None, Some(i)) => firewall::block_ip(&i),
        _ => Err(anyhow::anyhow!("nothing to block")),
    })
    .await?
    .map_err(|e| e.to_string())
}

// ---------- per-app internet control ----------

#[tauri::command]
async fn apps_list() -> Result<appnet::AppList, String> {
    blocking(appnet::list).await
}

#[tauri::command]
async fn apps_files(path: String) -> Result<Vec<String>, String> {
    blocking(move || appnet::files(&path)).await
}

#[tauri::command]
async fn apps_set_blocked(path: String, blocked: bool) -> Result<appnet::ApplyResult, String> {
    blocking(move || appnet::set_blocked(&path, blocked)).await?.map_err(|e| e.to_string())
}

#[tauri::command]
async fn firewall_remove(id: String) -> Result<(), String> {
    blocking(move || firewall::remove(&id)).await?.map_err(|e| e.to_string())
}

#[tauri::command]
async fn intel_update() -> Result<intel::IntelStatus, String> {
    blocking(intel::update).await?.map_err(|e| e.to_string())
}

// ---------- tripwire / tamper ----------

#[tauri::command]
async fn tripwire_status() -> Result<serde_json::Value, String> {
    blocking(|| serde_json::json!({ "status": tripwire::status(), "targets": tripwire::targets() })).await
}

#[tauri::command]
async fn tripwire_set(on: bool) -> Result<usize, String> {
    blocking(move || if on { tripwire::enable() } else { tripwire::disable() }).await?.map_err(|e| e.to_string())
}

#[tauri::command]
async fn accept_baseline() -> Result<(), String> {
    blocking(tamper::accept_baseline).await?.map_err(|e| e.to_string())
}

// ---------- defender ----------

#[tauri::command]
async fn defender_status() -> Result<serde_json::Value, String> {
    blocking(|| serde_json::json!({ "status": defender::status(), "threats": defender::active_threats() })).await
}

#[tauri::command]
async fn defender_scan(kind: String) -> Result<Vec<defender::Threat>, String> {
    let kind = match kind.as_str() {
        "full" => "FullScan",
        _ => "QuickScan",
    };
    blocking(move || {
        let _ = defender::update_signatures();
        defender::scan(kind).map_err(|e| e.to_string())?;
        Ok(defender::active_threats())
    })
    .await?
}

#[tauri::command]
async fn defender_cancel() -> Result<(), String> {
    blocking(|| defender::cancel_scan().map_err(|e| e.to_string())).await?
}

#[tauri::command]
fn defender_offline() -> Result<(), String> {
    defender::offline_scan().map_err(|e| e.to_string())
}

// ---------- scan / clean ----------

#[derive(Serialize)]
struct FindingView {
    idx: usize,
    severity: rules::Severity,
    area: &'static str,
    location: String,
    reason: String,
    evidence: String,
    fix: Option<String>,
    recommended: bool,
}

#[tauri::command]
async fn run_scan(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let findings = blocking(scan::collect).await?;
    let rec = clean::recommended(&findings, false, false);
    let views: Vec<FindingView> = findings
        .iter()
        .enumerate()
        .map(|(i, f)| FindingView {
            idx: i,
            severity: f.severity,
            area: f.area,
            location: f.location.clone(),
            reason: f.reason.clone(),
            evidence: f.evidence.clone(),
            fix: f.fix.as_ref().map(clean::describe),
            recommended: rec.contains(&i),
        })
        .collect();
    let ran = clean::malware_ran(&findings);
    *state.last_scan.lock().unwrap() = findings;
    Ok(serde_json::json!({ "findings": views, "malware_ran": ran }))
}

#[tauri::command]
async fn run_clean(indices: Vec<usize>, defender_scan: bool, state: State<'_, AppState>) -> Result<clean::CleanReport, String> {
    let findings = std::mem::take(&mut *state.last_scan.lock().unwrap());
    if findings.is_empty() {
        return Err("Run a scan first.".into());
    }
    blocking(move || clean::execute(&findings, &indices, defender_scan).map_err(|e| e.to_string())).await?
}

// ---------- incidents ----------

#[tauri::command]
async fn incidents_list() -> Result<clickguard::incidents::IncidentList, String> {
    blocking(clickguard::incidents::list).await
}

#[tauri::command]
async fn incident_contain(id: String) -> Result<Vec<clickguard::incidents::StepResult>, String> {
    blocking(move || clickguard::incidents::contain(&id)).await?.map_err(|e| e.to_string())
}

#[tauri::command]
async fn incident_set_status(id: String, status: clickguard::incidents::Status) -> Result<(), String> {
    blocking(move || clickguard::incidents::set_status(&id, status)).await?.map_err(|e| e.to_string())
}

#[tauri::command]
async fn incident_set_rotated(id: String, key: String, rotated: bool) -> Result<(), String> {
    blocking(move || clickguard::incidents::set_rotated(&id, &key, rotated))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn incident_export(id: String, format: String, dest: Option<String>) -> Result<serde_json::Value, String> {
    blocking(move || -> anyhow::Result<serde_json::Value> {
        let content = incidents::export_report(&id, &format)?;
        let ext = if format.eq_ignore_ascii_case("json") { "json" } else { "md" };
        let path = match dest.map(|d| d.trim().to_string()).filter(|d| !d.is_empty()) {
            Some(p) => std::path::PathBuf::from(p),
            None => {
                let safe_id: String = id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
                let dir = user_documents_dir().join("ClickGuard reports");
                std::fs::create_dir_all(&dir)?;
                dir.join(format!("{safe_id}.{ext}"))
            }
        };
        secrets::vault::atomic_write(&path, content.as_bytes())?;
        Ok(serde_json::json!({
            "path": path.display().to_string(),
            "content": content,
        }))
    })
    .await?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn sense_run() -> Result<serde_json::Value, String> {
    blocking(move || {
        let t0 = std::time::Instant::now();
        let procs = procscan::scan();
        let secrets = secrets::discover::scan(None);
        let inc = incidents::list();
        let new_findings = procs.suspicious + secrets.critical + secrets.high;
        let new_incidents = inc.summary.open;
        let duration_ms = t0.elapsed().as_millis() as u64;
        serde_json::json!({
            "new_findings": new_findings,
            "new_incidents": new_incidents,
            "duration_ms": duration_ms,
            "procs": procs,
            "secrets": secrets,
            "incidents": inc,
        })
    })
    .await
}

// ---------- processes ----------

#[tauri::command]
async fn process_scan() -> Result<clickguard::procscan::ProcScan, String> {
    blocking(clickguard::procscan::scan).await
}

#[tauri::command]
async fn process_kill(pid: u32) -> Result<(), String> {
    blocking(move || clickguard::procscan::kill(pid)).await?.map_err(|e| e.to_string())
}

#[tauri::command]
async fn process_quarantine(pid: u32, path: String) -> Result<String, String> {
    blocking(move || clickguard::procscan::quarantine(pid, &path)).await?.map_err(|e| e.to_string())
}

/// Show a file in Explorer (selected). The path comes from the process list.
#[tauri::command]
fn reveal_path(path: String) -> Result<(), String> {
    let p = std::path::Path::new(&path);
    if !p.is_absolute() || !p.exists() {
        return Err("file not found".into());
    }
    std::process::Command::new("explorer.exe")
        .arg(format!("/select,{}", p.display()))
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

// ---------- secrets ----------

#[tauri::command]
async fn secrets_scan() -> Result<secrets::discover::SecretScan, String> {
    blocking(|| secrets::discover::scan(None)).await
}

#[tauri::command]
fn secrets_roots_get() -> Vec<String> {
    secrets::discover::get_roots()
}

#[tauri::command]
fn secrets_roots_set(roots: Vec<String>) -> Result<Vec<String>, String> {
    secrets::discover::set_roots(roots).map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_restrict(path: String) -> Result<secrets::discover::AclInfo, String> {
    blocking(move || secrets::discover::restrict_file(std::path::Path::new(&path)))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_unrestrict(path: String) -> Result<secrets::discover::AclInfo, String> {
    blocking(move || secrets::discover::unrestrict_file(std::path::Path::new(&path)))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn secrets_ignore(path: String) -> Result<(), String> {
    secrets::discover::ignore_path(&path).map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_projects() -> Result<Vec<secrets::vault::VaultProjectSummary>, String> {
    blocking(|| {
        let mut projects = secrets::vault::list_projects();
        let open_targets = incidents::open_secret_incident_targets();
        for p in &mut projects {
            let nl = p.name.to_lowercase();
            let hit = open_targets.iter().any(|t| t.contains(&nl));
            p.score = secrets::vault::project_score(p.mode, p.has_recovery, hit);
        }
        projects
    })
    .await
}

#[tauri::command]
async fn secrets_keys(project: String, profile: Option<String>) -> Result<Vec<secrets::vault::MaskedKeyView>, String> {
    blocking(move || secrets::vault::keys_for_project_profile(&project, profile.as_deref()))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_reveal(project: String, key: String, profile: Option<String>) -> Result<String, String> {
    let val = blocking(move || secrets::vault::reveal_key_profile(&project, profile.as_deref(), &key))
        .await?
        .map_err(|e| e.to_string())?;
    Ok(val.to_string())
}

#[tauri::command]
async fn secrets_copy(project: String, key: String, profile: Option<String>) -> Result<(), String> {
    blocking(move || secrets::vault::copy_secret_with_hygiene_profile(&project, profile.as_deref(), &key))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_set(project: String, key: String, value: String, profile: Option<String>) -> Result<(), String> {
    let z = Zeroizing::new(value);
    blocking(move || secrets::vault::set_key_profile(&project, profile.as_deref(), &key, z))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_delete(project: String, key: String, profile: Option<String>) -> Result<(), String> {
    blocking(move || secrets::vault::delete_key_profile(&project, profile.as_deref(), &key))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_import(
    path: String,
    profile: Option<String>,
    strict: bool,
    passphrase: Option<String>,
    resolutions: Option<HashMap<String, secrets::import::ConflictPrefer>>,
) -> Result<secrets::import::ImportResult, String> {
    let zpass = passphrase.map(Zeroizing::new);
    let mode = if strict {
        secrets::vault::VaultMode::Strict
    } else {
        secrets::vault::VaultMode::Standard
    };
    blocking(move || {
        secrets::import::import_env_profile(
            std::path::Path::new(&path),
            profile.as_deref(),
            mode,
            zpass,
            None,
            resolutions,
            true,
            true,
        )
    })
    .await?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_restore(
    project: String,
    profile: Option<String>,
    delete_vault: bool,
    passphrase: Option<String>,
) -> Result<String, String> {
    let zpass = passphrase.map(Zeroizing::new);
    blocking(move || secrets::import::restore_project_profile(Some(&project), profile.as_deref(), zpass, delete_vault))
        .await?
        .map(|p| p.display().to_string())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_unlock(project: String, passphrase: Option<String>) -> Result<secrets::vault::UnlockState, String> {
    let zpass = passphrase.map(Zeroizing::new);
    blocking(move || secrets::vault::unlock_project(&project, zpass))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn secrets_lock() -> secrets::vault::UnlockState {
    secrets::vault::lock_all();
    secrets::vault::unlock_state()
}

#[tauri::command]
fn secrets_settings_get() -> serde_json::Value {
    serde_json::json!({
        "auto_lock_minutes": secrets::vault::get_auto_lock_minutes(),
    })
}

#[tauri::command]
fn secrets_settings_set(auto_lock_minutes: u64) -> Result<serde_json::Value, String> {
    let mins = secrets::vault::set_auto_lock_minutes(auto_lock_minutes).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "auto_lock_minutes": mins }))
}

#[tauri::command]
async fn secrets_watch_status() -> Result<secrets::watch::WatchStatus, String> {
    blocking(secrets::watch::watch_status).await
}

#[tauri::command]
async fn secrets_decoys_set(on: bool) -> Result<secrets::watch::WatchStatus, String> {
    blocking(move || secrets::watch::set_decoys(on))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn secrets_approvals() -> Vec<secrets::broker::PendingApproval> {
    secrets::broker::list_pending()
}

#[tauri::command]
fn secrets_approve(id: String, decision: secrets::broker::Decision) -> Result<(), String> {
    secrets::broker::resolve_approval(&id, decision).map_err(|e| e.to_string())
}

#[tauri::command]
fn secrets_approved_list() -> Vec<secrets::discover::ApprovedCommand> {
    secrets::broker::list_remembered()
}

#[tauri::command]
fn secrets_approved_clear(project: Option<String>) -> Result<(), String> {
    secrets::broker::clear_remembered(project.as_deref()).map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_hello_available() -> Result<bool, String> {
    blocking(secrets::vault::hello_available).await
}

#[tauri::command]
async fn secrets_hello_enable(project: String) -> Result<(), String> {
    blocking(move || secrets::vault::enable_hello(&project))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_unlock_hello(project: String) -> Result<secrets::vault::UnlockState, String> {
    blocking(move || secrets::vault::unlock_with_hello(&project))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_recovery_set(project: String, passphrase: Option<String>) -> Result<String, String> {
    let zpass = passphrase.map(Zeroizing::new);
    let phrase = blocking(move || secrets::vault::set_recovery(&project, zpass))
        .await?
        .map_err(|e| e.to_string())?;
    Ok(phrase.to_string())
}

#[tauri::command]
async fn secrets_recovery_clear(project: String) -> Result<(), String> {
    blocking(move || secrets::vault::clear_recovery(&project))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn secrets_git_history_cached() -> Vec<secrets::discover::GitHistoryFinding> {
    secrets::discover::cached_git_history()
}

#[tauri::command]
async fn secrets_git_history_scan() -> Result<Vec<secrets::discover::GitHistoryFinding>, String> {
    blocking(|| secrets::discover::scan_git_history(None, 30)).await
}

#[tauri::command]
fn secrets_shell_status() -> secrets::shell::ShellIntegrationStatus {
    secrets::shell::status()
}

#[tauri::command]
async fn secrets_shell_set(install: bool) -> Result<secrets::shell::ShellIntegrationStatus, String> {
    blocking(move || if install { secrets::shell::install() } else { secrets::shell::remove() })
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn secrets_vscode_snippet(profile: Option<String>) -> String {
    secrets::shell::vscode_tasks_snippet(profile.as_deref())
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    let t = url.trim();
    if !t.starts_with("https://") && !t.starts_with("http://localhost") && !t.starts_with("chrome://") && !t.starts_with("edge://") {
        return Err("only https or browser settings URLs are allowed".into());
    }
    std::process::Command::new("explorer.exe")
        .arg(t)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn browser_extensions_scan() -> Result<browsers::BrowserScanResult, String> {
    blocking(browsers::scan_extensions).await
}

#[tauri::command]
fn browser_extensions_open(browser: String) -> Result<(), String> {
    browsers::open_extensions_page(&browser).map_err(|e| e.to_string())
}

#[tauri::command]
fn app_prefs_get() -> serde_json::Value {
    let map = std::fs::read_to_string(settings_path())
        .ok()
        .and_then(|txt| serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&txt).ok())
        .unwrap_or_default();
    let onboarded = map.get("onboarded").and_then(|v| v.as_bool()).unwrap_or(false);
    serde_json::json!({ "onboarded": onboarded })
}

#[tauri::command]
fn app_prefs_set(onboarded: bool) -> Result<(), String> {
    let mut existing = std::fs::read_to_string(settings_path())
        .ok()
        .and_then(|txt| serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&txt).ok())
        .unwrap_or_default();
    existing.insert("onboarded".into(), serde_json::Value::Bool(onboarded));
    if let Ok(j) = serde_json::to_string_pretty(&existing) {
        std::fs::write(settings_path(), j).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn install_cli_now() -> Result<Vec<harden::Step>, String> {
    blocking(harden::install_cli_command)
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_export_backup(dest: Option<String>, project: Option<String>) -> Result<serde_json::Value, String> {
    blocking(move || -> anyhow::Result<serde_json::Value> {
        let path = match dest.map(|d| d.trim().to_string()).filter(|d| !d.is_empty()) {
            Some(p) => std::path::PathBuf::from(p),
            None => {
                let dir = user_documents_dir();
                let _ = std::fs::create_dir_all(&dir);
                dir.join(secrets::vault::default_backup_filename())
            }
        };
        let projects = secrets::vault::export_backup(&path, project.as_deref())?;
        Ok(serde_json::json!({
            "path": path.display().to_string(),
            "projects": projects,
        }))
    })
    .await?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_inspect_backup(src: String) -> Result<Vec<secrets::vault::BackupProjectInfo>, String> {
    blocking(move || secrets::vault::inspect_backup(std::path::Path::new(&src)))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_import_backup(
    src: String,
    phrases: HashMap<String, String>,
    strict_passphrases: HashMap<String, String>,
    replace: bool,
) -> Result<Vec<String>, String> {
    blocking(move || {
        let zphrases: HashMap<String, Zeroizing<String>> = phrases.into_iter().map(|(k, v)| (k, Zeroizing::new(v))).collect();
        let zpasses: HashMap<String, Zeroizing<String>> = strict_passphrases.into_iter().map(|(k, v)| (k, Zeroizing::new(v))).collect();
        secrets::vault::import_backup(std::path::Path::new(&src), &zphrases, &zpasses, replace)
    })
    .await?
    .map_err(|e| e.to_string())
}

// ---------- logs & uninstall ----------

#[tauri::command]
fn log_settings_get() -> store::LogSettingsView {
    store::log_settings_get()
}

#[tauri::command]
async fn log_settings_set(retention_days: u64) -> Result<store::LogSettingsView, String> {
    blocking(move || store::log_settings_set(retention_days))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn uninstall_plan(restore_env: bool, keep_data: bool) -> Result<uninstall::UninstallPlan, String> {
    blocking(move || uninstall::plan(&uninstall::UninstallOpts { keep_data, restore_env, yes: true }))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn uninstall_cleanup(restore_env: bool, keep_data: bool) -> Result<Vec<uninstall::UninstallStep>, String> {
    blocking(move || uninstall::run(&uninstall::UninstallOpts { keep_data, restore_env, yes: true }))
        .await?
        .map_err(|e| e.to_string())
}

// ---------- hardening ----------

fn autostart_cmd() -> Option<String> {
    std::env::current_exe().ok().map(|p| format!("\"{}\" --hidden", p.display()))
}

#[tauri::command]
fn apply_harden(run_dialog: bool, logging: bool, autostart: bool) -> Vec<harden::Step> {
    harden::apply(run_dialog, logging, if autostart { autostart_cmd() } else { None })
}

#[tauri::command]
fn revert_harden(run_dialog: bool, logging: bool, autostart: bool) -> Vec<harden::Step> {
    harden::revert(run_dialog, logging, autostart)
}

// ---------- tools ----------

#[tauri::command]
fn check_text(text: String) -> Vec<rules::Hit> {
    rules::analyze(&text, &store::load_allowlist())
}

#[tauri::command]
fn recent_events(limit: usize) -> Vec<serde_json::Value> {
    store::recent_events(limit)
}

#[tauri::command]
fn allowlist_get() -> Vec<String> {
    store::load_allowlist().domains
}

#[tauri::command]
fn allowlist_add(domain: String) -> Result<Vec<String>, String> {
    store::add_allow(&domain).map_err(|e| e.to_string())?;
    Ok(allowlist_get())
}

#[tauri::command]
fn allowlist_remove(domain: String) -> Result<Vec<String>, String> {
    store::remove_allow(&domain).map_err(|e| e.to_string())?;
    Ok(allowlist_get())
}

#[tauri::command]
fn release_blocked() -> Result<String, String> {
    store::release_now().map_err(|e| e.to_string())
}

#[tauri::command]
fn open_data_dir() -> Result<(), String> {
    std::process::Command::new("explorer.exe").arg(store::data_dir()).spawn().map(|_| ()).map_err(|e| e.to_string())
}

/// Restart this app elevated (UAC prompt). The new instance takes over the guard.
#[tauri::command]
fn relaunch_admin(app: AppHandle) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // Debug builds are console programs: an elevated relaunch would get its own console window,
    // and closing that window kills the app. --elevated makes the new instance detach from it.
    let script = format!(
        "Start-Process -FilePath '{}' -ArgumentList '--elevated' -Verb RunAs",
        exe.display().to_string().replace('\'', "''")
    );
    let status = clickguard::scan::quiet("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err("Administrator restart was cancelled.".into());
    }
    app.exit(0);
    Ok(())
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn main() {
    // Invoked silently by the NSIS uninstaller hook before files are removed.
    if std::env::args().any(|a| a == "--uninstall-cleanup") {
        let _ = uninstall::run(&uninstall::UninstallOpts {
            keep_data: true,
            restore_env: false,
            yes: true,
        });
        return;
    }

    // Invoked from a toast notification button (`clickguard:contain:<id>` / `clickguard:open:...`).
    // Forward to an already-running GUI instance if one is listening; otherwise keep it for startup.
    let startup_action = parse_cli_action();
    if let Some(ref act) = startup_action {
        if let Ok(addr) = ACTION_PORT.parse() {
            if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) {
                let _ = writeln!(stream, "{act}");
                let _ = stream.flush();
                return;
            }
        }
    }

    // Elevated relaunch of a debug (console) build: drop the console window it was given,
    // so closing that window can no longer kill the app. Release builds have no console.
    #[cfg(debug_assertions)]
    if std::env::args().any(|a| a == "--elevated") {
        unsafe {
            windows_sys::Win32::System::Console::FreeConsole();
        }
    }

    let initial_state = AppState {
        pending_action: Mutex::new(startup_action),
        ..Default::default()
    };

    tauri::Builder::default()
        .manage(initial_state)
        .invoke_handler(tauri::generate_handler![
            get_status,
            set_guard,
            take_pending_action,
            persistence_list,
            persistence_disable,
            persistence_delete,
            canary_status,
            canary_set,
            defender_status,
            defender_scan,
            defender_offline,
            defender_cancel,
            incidents_list,
            incident_contain,
            incident_set_status,
            incident_set_rotated,
            incident_export,
            sense_run,
            process_scan,
            process_kill,
            process_quarantine,
            reveal_path,
            run_scan,
            run_clean,
            apply_harden,
            revert_harden,
            check_text,
            recent_events,
            allowlist_get,
            allowlist_add,
            allowlist_remove,
            release_blocked,
            open_data_dir,
            relaunch_admin,
            net_connections,
            apps_list,
            apps_files,
            apps_set_blocked,
            firewall_list,
            firewall_block,
            firewall_remove,
            intel_update,
            tripwire_status,
            tripwire_set,
            accept_baseline,
            secrets_scan,
            secrets_roots_get,
            secrets_roots_set,
            secrets_restrict,
            secrets_unrestrict,
            secrets_ignore,
            secrets_projects,
            secrets_keys,
            secrets_reveal,
            secrets_copy,
            secrets_set,
            secrets_delete,
            secrets_import,
            secrets_restore,
            secrets_unlock,
            secrets_lock,
            secrets_settings_get,
            secrets_settings_set,
            secrets_watch_status,
            secrets_decoys_set,
            secrets_approvals,
            secrets_approve,
            secrets_approved_list,
            secrets_approved_clear,
            secrets_hello_available,
            secrets_hello_enable,
            secrets_unlock_hello,
            secrets_recovery_set,
            secrets_recovery_clear,
            secrets_export_backup,
            secrets_inspect_backup,
            secrets_import_backup,
            secrets_git_history_cached,
            secrets_git_history_scan,
            secrets_shell_status,
            secrets_shell_set,
            secrets_vscode_snippet,
            open_external_url,
            browser_extensions_scan,
            browser_extensions_open,
            app_prefs_get,
            app_prefs_set,
            install_cli_now,
            log_settings_get,
            log_settings_set,
            uninstall_plan,
            uninstall_cleanup,
        ])
        .setup(|app| {
            secrets::vault::start_auto_lock_ticker();
            secrets::vault::start_session_lock_watcher();
            secrets::broker::start();
            // Keep the `clickguard` command reachable from every terminal (refreshes the link
            // after CLI updates). No-op until the CLI has been installed once.
            std::thread::spawn(|| {
                if let Ok(exe) = std::env::current_exe() {
                    let _ = harden::register_protocol_handler(&exe.display().to_string());
                }
                if clickguard::harden::installed_cli_path().is_file() {
                    let _ = clickguard::harden::install_cli_command();
                }
            });
            let handle_for_actions = app.handle().clone();
            std::thread::spawn(move || {
                if let Ok(listener) = TcpListener::bind(ACTION_PORT) {
                    for conn in listener.incoming().flatten() {
                        // One idle or endless client must not block later toast actions:
                        // short timeout, and at most one 256-byte line.
                        let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut line = String::new();
                        let mut reader = BufReader::new(std::io::Read::take(conn, 256));
                        if reader.read_line(&mut line).is_ok() {
                            let act = normalize_action_arg(&line);
                            if !act.is_empty() {
                                *handle_for_actions.state::<AppState>().pending_action.lock().unwrap() = Some(act.clone());
                                let _ = handle_for_actions.emit("action-request", act);
                                show_main(&handle_for_actions);
                            }
                        }
                    }
                }
            });
            // Start the real-time guard with the saved toggles.
            if let Err(e) = guard::start(load_settings()) {
                *app.state::<AppState>().guard_error.lock().unwrap() = Some(e.to_string());
            }

            let open = MenuItem::with_id(app, "open", "Open ClickGuard", true, None::<&str>)?;
            let scan_i = MenuItem::with_id(app, "scan", "Scan & Clean…", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let quit = MenuItem::with_id(app, "quit", "Quit (stops protection)", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &scan_i, &sep, &quit])?;

            TrayIconBuilder::with_id("tray")
                .icon(app.default_window_icon().cloned().expect("app icon"))
                .tooltip("ClickGuard — protecting this PC")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => show_main(app),
                    "scan" => {
                        show_main(app);
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.eval("window.showPage && window.showPage('scan')");
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                        show_main(tray.app_handle());
                    }
                })
                .build(app)?;

            // Started at login with --hidden: stay in the tray.
            if !std::env::args().any(|a| a == "--hidden") {
                show_main(app.handle());
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window keeps protection running in the tray.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running ClickGuard");
}
    