//! Small shared helpers: windowless child processes and a cached Authenticode lookup.

use serde::Serialize;
use std::collections::HashMap;
use std::process::Command;
use std::sync::{LazyLock, Mutex};

/// A console-program `Command` that never opens a window. The desktop app has no console
/// (release build, or a debug build after `FreeConsole`), so without this every helper
/// (powershell, curl, logman, MpCmdRun) would pop up its own console window.
/// Every new `Command` for a console program must be built with this.
pub fn quiet(program: impl AsRef<std::ffi::OsStr>) -> Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

pub fn powershell(script: &str) -> std::io::Result<std::process::Output> {
    quiet("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .output()
}

/// Authenticode result for one file.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Signature {
    /// Signature is present and valid.
    pub valid: bool,
    /// Signer certificate subject (CN=..., O=...), lowercase. Empty when unsigned.
    pub subject: String,
}

static SIG_CACHE: LazyLock<Mutex<HashMap<String, Signature>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Authenticode signatures for `paths` (cached per path for the life of the process).
/// Files that can't be checked come back as `Signature::default()` (not valid).
pub fn signatures(paths: &[String]) -> HashMap<String, Signature> {
    let mut todo: Vec<String> = {
        let cache = SIG_CACHE.lock().unwrap();
        paths.iter().filter(|p| !p.is_empty() && !cache.contains_key(*p)).cloned().collect()
    };
    todo.sort();
    todo.dedup();
    // A few PowerShell workers in parallel: each Get-AuthenticodeSignature hashes the whole file.
    let per = todo.len().div_ceil(4).max(1);
    std::thread::scope(|scope| {
        for chunk in todo.chunks(per) {
            scope.spawn(move || check_chunk(chunk));
        }
    });
    let cache = SIG_CACHE.lock().unwrap();
    paths.iter().filter_map(|p| cache.get(p).map(|s| (p.clone(), s.clone()))).collect()
}

fn check_chunk(chunk: &[String]) {
    {
        let list = chunk.iter().map(|p| format!("'{}'", p.replace('\'', "''"))).collect::<Vec<_>>().join(",");
        let script = format!(
            "@(@({list}) | ForEach-Object {{ $s = Get-AuthenticodeSignature -LiteralPath $_ -ErrorAction SilentlyContinue; [pscustomobject]@{{ p = $_; s = [string]$s.Status; c = [string]$s.SignerCertificate.Subject }} }}) | ConvertTo-Json -Compress"
        );
        let mut got: HashMap<String, Signature> = HashMap::new();
        if let Ok(out) = powershell(&script) {
            let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
            let items = match v {
                serde_json::Value::Array(a) => a,
                o @ serde_json::Value::Object(_) => vec![o],
                _ => vec![],
            };
            for it in items {
                if let Some(p) = it["p"].as_str() {
                    got.insert(
                        p.to_string(),
                        Signature {
                            valid: it["s"].as_str() == Some("Valid"),
                            subject: it["c"].as_str().unwrap_or("").to_lowercase(),
                        },
                    );
                }
            }
        }
        let mut cache = SIG_CACHE.lock().unwrap();
        for p in chunk {
            cache.insert(p.clone(), got.remove(p).unwrap_or_default());
        }
    }
}

/// `%SystemRoot%` (lowercase, no trailing slash).
pub fn windows_dir() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).trim_end_matches('\\').to_lowercase()
}

/// Program Files folders (lowercase).
pub fn program_files_dirs() -> Vec<String> {
    ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .map(|s| s.trim_end_matches('\\').to_lowercase())
        .collect()
}

/// A user shell folder as Windows actually resolves it, so folders redirected by OneDrive
/// ("Known Folder Move") or Group Policy are found. `value` is the name under
/// `HKCU\...\Explorer\User Shell Folders`: `Personal` (Documents), `Desktop`, `My Pictures`.
/// Falls back to `%USERPROFILE%\<fallback>`.
pub fn user_shell_folder(value: &str, fallback: &str) -> Option<std::path::PathBuf> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let from_reg = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")
        .and_then(|k| k.get_value::<String, _>(value))
        .ok()
        .map(|raw| expand_env(&raw))
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_dir());
    from_reg.or_else(|| {
        std::env::var_os("USERPROFILE")
            .map(|p| std::path::PathBuf::from(p).join(fallback))
            .filter(|p| p.is_dir())
    })
}

/// Expand `%VAR%` references (REG_EXPAND_SZ values read as plain strings).
fn expand_env(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let name = &after[..end];
                match std::env::var(name) {
                    Ok(v) if !name.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// True when `path` is inside `dir` (both compared lowercase).
pub fn under(path: &str, dir: &str) -> bool {
    let p = path.to_lowercase();
    let d = dir.trim_end_matches('\\').to_lowercase();
    !d.is_empty() && p.starts_with(&format!("{d}\\"))
}

/// ClickGuard's own executables (CLI, app, guard): same folder as the running binary, its `bin`
/// subfolder (installed CLI), or the parent of `bin` (the app, seen from the installed CLI).
pub fn is_clickguard_binary(proc_path: &str) -> bool {
    let Ok(me) = std::env::current_exe() else { return false };
    if me.display().to_string().eq_ignore_ascii_case(proc_path) {
        return true;
    }
    let p = std::path::Path::new(proc_path);
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if !(name.starts_with("clickguard") && name.ends_with(".exe")) {
        return false;
    }
    let (Some(their_dir), Some(my_dir)) = (p.parent(), me.parent()) else {
        return false;
    };
    // The WindowsApps command link is accepted only if it is the very same file as the installed CLI.
    if let Some(link) = crate::harden::windows_apps_link() {
        if their_dir.display().to_string().eq_ignore_ascii_case(&link.parent().unwrap_or(&link).display().to_string()) {
            return name == "clickguard.exe" && crate::harden::same_file(p, &crate::harden::installed_cli_path());
        }
    }
    let data = crate::store::data_dir();
    let mut allowed = vec![my_dir.to_path_buf(), my_dir.join("bin"), data.clone(), data.join("bin")];
    if my_dir
        .file_name()
        .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("bin"))
    {
        if let Some(up) = my_dir.parent() {
            allowed.push(up.to_path_buf());
        }
    }
    let theirs = their_dir.display().to_string();
    allowed
        .iter()
        .any(|d| d.display().to_string().eq_ignore_ascii_case(&theirs))
}
