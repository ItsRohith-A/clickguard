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

/// True when `path` is inside `dir` (both compared lowercase).
pub fn under(path: &str, dir: &str) -> bool {
    let p = path.to_lowercase();
    let d = dir.trim_end_matches('\\').to_lowercase();
    !d.is_empty() && p.starts_with(&format!("{d}\\"))
}
