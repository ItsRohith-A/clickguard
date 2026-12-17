//! System hardening against paste-and-run attacks. Every change is undone by `unharden`.
//! Each step runs independently: one failing (e.g. needs admin) never blocks the others.

use crate::store;
use serde::Serialize;
use std::io::ErrorKind;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_SET_VALUE};
use winreg::RegKey;

const EXPLORER_POLICY: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
const SCRIPT_BLOCK_LOGGING: &str = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "ClickGuard";

#[derive(Debug, Clone, Serialize)]
pub struct Step {
    pub name: String,
    /// "ok" | "skip" (needs admin) | "fail"
    pub status: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HardenState {
    pub run_dialog_blocked: bool,
    pub script_logging: bool,
    pub autostart: Option<String>,
    pub is_admin: bool,
}

pub fn state() -> HardenState {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    HardenState {
        run_dialog_blocked: hkcu.open_subkey(EXPLORER_POLICY).and_then(|k| k.get_value::<u32, _>("NoRun")).map(|v| v == 1).unwrap_or(false),
        script_logging: hklm
            .open_subkey(SCRIPT_BLOCK_LOGGING)
            .and_then(|k| k.get_value::<u32, _>("EnableScriptBlockLogging"))
            .map(|v| v == 1)
            .unwrap_or(false),
        autostart: hkcu.open_subkey(RUN_KEY).and_then(|k| k.get_value::<String, _>(RUN_VALUE)).ok(),
        is_admin: is_admin(),
    }
}

/// Elevated token? (Writing HKLM needs it.)
pub fn is_admin() -> bool {
    // Opening a machine-wide key for writing only succeeds when elevated.
    RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags("SOFTWARE", KEY_SET_VALUE).is_ok()
}

/// Apply hardening. `autostart` is the command to register at login (None = skip that step).
pub fn apply(run_dialog: bool, logging: bool, autostart: Option<String>) -> Vec<Step> {
    let mut steps = Vec::new();
    if let Some(cmd) = autostart {
        steps.push(step("Start the guard at login", || set_string(HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE, &cmd).map(|_| cmd.clone())));
    }
    if run_dialog {
        steps.push(step("Disable the Win+R Run dialog", || {
            set_dword(HKEY_CURRENT_USER, EXPLORER_POLICY, "NoRun", 1)
                .map(|_| "takes effect after sign-out or Explorer restart".to_string())
        }));
    }
    if logging {
        steps.push(step("Enable PowerShell script block logging", || {
            set_dword(HKEY_LOCAL_MACHINE, SCRIPT_BLOCK_LOGGING, "EnableScriptBlockLogging", 1)
                .map(|_| "event 4104 records every script that runs".to_string())
        }));
    }
    steps
}

/// Undo hardening steps.
pub fn revert(run_dialog: bool, logging: bool, autostart: bool) -> Vec<Step> {
    let mut steps = Vec::new();
    if autostart {
        steps.push(step("Remove login autostart", || delete_value(HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE)));
    }
    if run_dialog {
        steps.push(step("Re-enable the Win+R Run dialog", || delete_value(HKEY_CURRENT_USER, EXPLORER_POLICY, "NoRun")));
    }
    if logging {
        steps.push(step("Disable PowerShell script block logging", || {
            delete_value(HKEY_LOCAL_MACHINE, SCRIPT_BLOCK_LOGGING, "EnableScriptBlockLogging")
        }));
    }
    steps
}

fn step(name: &str, f: impl FnOnce() -> std::io::Result<String>) -> Step {
    match f() {
        Ok(detail) => Step { name: name.into(), status: "ok", detail },
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            Step { name: name.into(), status: "skip", detail: "needs Administrator".into() }
        }
        Err(e) => Step { name: name.into(), status: "fail", detail: e.to_string() },
    }
}

/// Open (or create) a key asking only for write access: policy keys often deny full access.
fn open_for_write(hive: winreg::HKEY, path: &str) -> std::io::Result<RegKey> {
    let root = RegKey::predef(hive);
    match root.open_subkey_with_flags(path, KEY_SET_VALUE) {
        Ok(k) => Ok(k),
        Err(e) if e.kind() == ErrorKind::NotFound => root.create_subkey_with_flags(path, KEY_SET_VALUE).map(|(k, _)| k),
        Err(e) => Err(e),
    }
}

fn set_dword(hive: winreg::HKEY, path: &str, name: &str, v: u32) -> std::io::Result<()> {
    open_for_write(hive, path)?.set_value(name, &v)
}

fn set_string(hive: winreg::HKEY, path: &str, name: &str, v: &str) -> std::io::Result<()> {
    open_for_write(hive, path)?.set_value(name, &v)
}

fn delete_value(hive: winreg::HKEY, path: &str, name: &str) -> std::io::Result<String> {
    match RegKey::predef(hive).open_subkey_with_flags(path, KEY_SET_VALUE).and_then(|k| k.delete_value(name)) {
        Ok(()) => Ok("removed".into()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok("was not set".into()),
        Err(e) => Err(e),
    }
}

/// Copy the CLI binary to %LOCALAPPDATA%\clickguard\bin so autostart survives `cargo clean`.
pub fn install_cli_copy() -> anyhow::Result<std::path::PathBuf> {
    let src = std::env::current_exe()?;
    let dir = store::data_dir().join("bin");
    std::fs::create_dir_all(&dir)?;
    let dst = dir.join("clickguard.exe");
    if src != dst {
        if let Err(e) = replace_busy_file(&dst, |d| std::fs::copy(&src, d).map(|_| ())) {
            if !dst.exists() {
                return Err(e.into());
            }
            eprintln!("[warn] could not update {} ({e}). Keeping existing copy.", dst.display());
        }
    }
    Ok(dst)
}

/// Write `dst` with `make`. When `dst` is busy (a running `clickguard run` keeps its exe open,
/// so it can't be overwritten or deleted), rename it aside first: Windows allows renaming a
/// running program, and the old process keeps running from the renamed file. Leftovers from
/// earlier updates are removed once nothing uses them.
fn replace_busy_file(
    dst: &std::path::Path,
    make: impl Fn(&std::path::Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    remove_stale_copies(dst);
    match make(dst) {
        Ok(()) => Ok(()),
        Err(first) if dst.exists() => {
            let stamp = chrono::Local::now().format("%Y%m%d%H%M%S");
            let aside = dst.with_file_name(format!(
                "{}.old-{stamp}-{}",
                dst.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
                std::process::id()
            ));
            std::fs::rename(dst, &aside).map_err(|_| first)?;
            make(dst).inspect_err(|_| {
                // Put the old copy back so the command keeps working.
                let _ = std::fs::rename(&aside, dst);
            })
        }
        Err(e) => Err(e),
    }
}

/// Delete `<name>.old-*` files next to `dst` (ignored while a process still runs from one).
fn remove_stale_copies(dst: &std::path::Path) {
    let (Some(dir), Some(name)) = (dst.parent(), dst.file_name()) else { return };
    let prefix = format!("{}.old-", name.to_string_lossy()).to_lowercase();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().to_lowercase().starts_with(&prefix) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

/// `%LOCALAPPDATA%\clickguard\bin\clickguard.exe`, the installed CLI.
pub fn installed_cli_path() -> std::path::PathBuf {
    store::data_dir().join("bin").join("clickguard.exe")
}

/// `%LOCALAPPDATA%\Microsoft\WindowsApps`: on every user's PATH by default, so terminals and
/// editors that are already open find a command placed there without a restart.
fn windows_apps_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|l| std::path::PathBuf::from(l).join(r"Microsoft\WindowsApps"))
}

pub fn windows_apps_link() -> Option<std::path::PathBuf> {
    windows_apps_dir().map(|d| d.join("clickguard.exe"))
}

/// True when two paths are the same file on disk (hard links included).
pub fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
    fn id(p: &std::path::Path) -> Option<(u32, u32, u32)> {
        let f = std::fs::File::open(p).ok()?;
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut info) } != 0;
        ok.then_some((info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow))
    }
    matches!((id(a), id(b)), (Some(x), Some(y)) if x == y)
}

fn broadcast_environment_change() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
    };
    let env: Vec<u16> = "Environment".encode_utf16().chain(std::iter::once(0)).collect();
    let mut result = 0usize;
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            env.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            3000,
            &mut result,
        );
    }
}

/// Add or remove `dir` in the user PATH, keeping the value's registry type (REG_EXPAND_SZ stays
/// expandable). Returns true when the value changed.
fn edit_user_path(dir: &str, add: bool) -> std::io::Result<bool> {
    use winreg::enums::{KEY_READ, REG_EXPAND_SZ};
    use winreg::RegValue;
    let env = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags("Environment", KEY_READ | KEY_SET_VALUE)?;
    let (current, vtype) = match env.get_raw_value("Path") {
        Ok(v) => {
            let words: Vec<u16> = v.bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
            let s = String::from_utf16_lossy(&words).trim_end_matches('\0').to_string();
            (s, v.vtype)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (String::new(), REG_EXPAND_SZ),
        Err(e) => return Err(e),
    };
    let mut parts: Vec<String> = current.split(';').filter(|p| !p.trim().is_empty()).map(str::to_string).collect();
    let has = parts.iter().any(|p| p.trim_end_matches('\\').eq_ignore_ascii_case(dir.trim_end_matches('\\')));
    if add == has {
        return Ok(false);
    }
    if add {
        parts.push(dir.to_string());
    } else {
        parts.retain(|p| !p.trim_end_matches('\\').eq_ignore_ascii_case(dir.trim_end_matches('\\')));
    }
    let joined = parts.join(";");
    let bytes: Vec<u8> = joined.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect();
    env.set_raw_value("Path", &RegValue { bytes: bytes.into(), vtype })?;
    Ok(true)
}

/// Make the `clickguard` command work in every terminal, including ones already open:
/// copy the CLI to `bin` (when run from the CLI), add `bin` to the user PATH, and hard-link it into
/// WindowsApps. Safe to call repeatedly (the app calls it at startup to refresh the link).
pub fn install_cli_command() -> anyhow::Result<Vec<Step>> {
    let mut steps = Vec::new();
    let me = std::env::current_exe()?;
    let is_cli = me
        .file_name()
        .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("clickguard.exe"));
    // Never copy the installed file onto itself (it may be running via the WindowsApps link).
    let installed = if is_cli && !same_file(&me, &installed_cli_path()) {
        install_cli_copy()?
    } else {
        installed_cli_path()
    };
    anyhow::ensure!(
        installed.is_file(),
        "{} not found; run `clickguard install-cli` from the CLI once",
        installed.display()
    );
    steps.push(Step { name: "CLI copy".into(), status: "ok", detail: installed.display().to_string() });

    let bin = installed.parent().map(|p| p.display().to_string()).unwrap_or_default();
    match edit_user_path(&bin, true) {
        Ok(changed) => {
            if changed {
                broadcast_environment_change();
            }
            steps.push(Step {
                name: "User PATH".into(),
                status: "ok",
                detail: if changed { format!("added {bin}") } else { "already set".into() },
            });
        }
        Err(e) => steps.push(Step { name: "User PATH".into(), status: "fail", detail: e.to_string() }),
    }

    match windows_apps_link() {
        Some(link) if link.parent().is_some_and(|d| d.is_dir()) => {
            let detail = if same_file(&installed, &link) {
                Ok("up to date".to_string())
            } else {
                replace_busy_file(&link, |l| {
                    if l.exists() {
                        std::fs::remove_file(l)?;
                    }
                    std::fs::hard_link(&installed, l)
                })
                .map(|_| format!("linked {}", link.display()))
            };
            match detail {
                Ok(d) => steps.push(Step { name: "Command in open terminals".into(), status: "ok", detail: d }),
                Err(e) => steps.push(Step {
                    name: "Command in open terminals".into(),
                    status: "fail",
                    detail: format!("{e} (restart your editor/terminal instead)"),
                }),
            }
        }
        _ => steps.push(Step {
            name: "Command in open terminals".into(),
            status: "skip",
            detail: "WindowsApps folder not found; restart your editor/terminal".into(),
        }),
    }
    Ok(steps)
}

/// Undo `install_cli_command` (PATH entry and WindowsApps link; the bin copy stays for autostart).
pub fn remove_cli_command() -> Vec<Step> {
    let mut steps = Vec::new();
    let installed = installed_cli_path();
    if let Some(link) = windows_apps_link() {
        if link.exists() && same_file(&installed, &link) {
            let r = std::fs::remove_file(&link);
            steps.push(Step {
                name: "Command link".into(),
                status: if r.is_ok() { "ok" } else { "fail" },
                detail: r.map(|_| "removed".to_string()).unwrap_or_else(|e| e.to_string()),
            });
        }
    }
    let bin = installed.parent().map(|p| p.display().to_string()).unwrap_or_default();
    match edit_user_path(&bin, false) {
        Ok(changed) => {
            if changed {
                broadcast_environment_change();
            }
            steps.push(Step {
                name: "User PATH".into(),
                status: "ok",
                detail: if changed { "removed".into() } else { "was not set".into() },
            });
        }
        Err(e) => steps.push(Step { name: "User PATH".into(), status: "fail", detail: e.to_string() }),
    }
    steps
}

/// Register the `clickguard:` URI scheme under HKCU so clickable notification buttons invoke the app.
pub fn register_protocol_handler(exe_path: &str) -> std::io::Result<()> {
    let classes = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(r"Software\Classes", KEY_SET_VALUE)?;
    let (key, _) = classes.create_subkey("clickguard")?;
    key.set_value("", &"URL:ClickGuard Action")?;
    key.set_value("URL Protocol", &"")?;
    let (cmd, _) = key.create_subkey(r"shell\open\command")?;
    cmd.set_value("", &format!("\"{exe_path}\" --action \"%1\""))?;
    Ok(())
}

/// Remove the `clickguard:` protocol handler on uninstall.
pub fn remove_protocol_handler() -> Step {
    let classes = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(r"Software\Classes", KEY_SET_VALUE);
    match classes {
        Ok(c) => match c.delete_subkey_all("clickguard") {
            Ok(()) => Step { name: "Notification protocol".into(), status: "ok", detail: "removed clickguard: handler".into() },
            Err(e) if e.kind() == ErrorKind::NotFound => Step { name: "Notification protocol".into(), status: "ok", detail: "was not registered".into() },
            Err(e) => Step { name: "Notification protocol".into(), status: "fail", detail: e.to_string() },
        },
        Err(e) => Step { name: "Notification protocol".into(), status: "fail", detail: e.to_string() },
    }
}

pub fn print_steps(steps: &[Step]) {
    for s in steps {
        let tag = match s.status {
            "ok" => "[ok]  ",
            "skip" => "[skip]",
            _ => "[fail]",
        };
        println!("{tag} {}: {}", s.name, s.detail);
    }
    if steps.iter().any(|s| s.status == "skip") {
        println!("\nSkipped steps need Administrator: open PowerShell with 'Run as administrator' and run the same command.");
    }
}
