// Release builds: no console window.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use clickguard::{clean, defender, firewall, guard, harden, intel, net, rules, scan, secrets, store, tamper, tripwire};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Mutex;
use zeroize::Zeroizing;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, State, WindowEvent};

#[derive(Default)]
struct AppState {
    last_scan: Mutex<Vec<scan::Finding>>,
    guard_error: Mutex<Option<String>>,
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
    if let Ok(j) = serde_json::to_string_pretty(&s) {
        let _ = std::fs::write(settings_path(), j);
    }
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
        "intel": intel::status(),
        "vault": secrets::vault::unlock_state(),
        "pending_approvals": secrets::broker::list_pending().len(),
    })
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
    blocking(secrets::vault::list_projects).await
}

#[tauri::command]
async fn secrets_keys(project: String) -> Result<Vec<secrets::vault::MaskedKeyView>, String> {
    blocking(move || secrets::vault::keys_for_project(&project))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_reveal(project: String, key: String) -> Result<String, String> {
    let val = blocking(move || secrets::vault::reveal_key(&project, &key))
        .await?
        .map_err(|e| e.to_string())?;
    Ok(val.to_string())
}

#[tauri::command]
async fn secrets_copy(project: String, key: String) -> Result<(), String> {
    blocking(move || secrets::vault::copy_secret_with_hygiene(&project, &key))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_set(project: String, key: String, value: String) -> Result<(), String> {
    let z = Zeroizing::new(value);
    blocking(move || secrets::vault::set_key(&project, &key, z))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_delete(project: String, key: String) -> Result<(), String> {
    blocking(move || secrets::vault::delete_key(&project, &key))
        .await?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn secrets_import(
    path: String,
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
        secrets::import::import_env(
            std::path::Path::new(&path),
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
    delete_vault: bool,
    passphrase: Option<String>,
) -> Result<String, String> {
    let zpass = passphrase.map(Zeroizing::new);
    blocking(move || secrets::import::restore_project(Some(&project), zpass, delete_vault))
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
    // Elevated relaunch of a debug (console) build: drop the console window it was given,
    // so closing that window can no longer kill the app. Release builds have no console.
    #[cfg(debug_assertions)]
    if std::env::args().any(|a| a == "--elevated") {
        unsafe {
            windows_sys::Win32::System::Console::FreeConsole();
        }
    }

    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            get_status,
            set_guard,
            defender_status,
            defender_scan,
            defender_offline,
            defender_cancel,
            incidents_list,
            incident_contain,
            incident_set_status,
            incident_set_rotated,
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
        ])
        .setup(|app| {
            secrets::vault::start_auto_lock_ticker();
            secrets::vault::start_session_lock_watcher();
            secrets::broker::start();
            // Keep the `clickguard` command reachable from every terminal (refreshes the link
            // after CLI updates). No-op until the CLI has been installed once.
            std::thread::spawn(|| {
                if clickguard::harden::installed_cli_path().is_file() {
                    let _ = clickguard::harden::install_cli_command();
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
    