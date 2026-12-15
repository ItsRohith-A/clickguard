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
        if let Err(e) = std::fs::copy(&src, &dst) {
            if !dst.exists() {
                return Err(e.into());
            }
            eprintln!("[warn] could not update {} ({e}); is the guard running from there? Keeping existing copy.", dst.display());
        }
    }
    Ok(dst)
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
