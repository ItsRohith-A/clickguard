//! PowerShell profile hook & editor (VS Code) integration for `clickguard run` (#14).
//!
//! Adds a marked, reversible block to the PowerShell profiles (Windows PowerShell 5.1 and
//! PowerShell 7) with a PSReadLine Enter handler: in folders containing `.clickguard.json`, a
//! typed `npm`/`pnpm`/`yarn`/`node`/`python`/`docker` line is rewritten to
//! `clickguard run -- <line>` unless `CLICKGUARD_NO_HOOK=1`. Profiles are read in their own
//! encoding (UTF-8, UTF-8 BOM, UTF-16), backed up byte for byte before every edit, and never
//! rewritten when they cannot be decoded.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const START_MARK: &str = "# >>> clickguard-shell-hook >>>";
const END_MARK: &str = "# <<< clickguard-shell-hook <<<";

// Rewrites the typed line (PSReadLine Enter handler) instead of wrapping the tools in
// functions: PowerShell binds `-x` arguments and drops `--` for any function, which broke
// `node -e`, `npm -v` and `npm run dev -- --port 3000` everywhere. The rewritten line is
// visible in the prompt and history, and native argument passing stays untouched.
const HOOK_BLOCK: &str = r#"# >>> clickguard-shell-hook >>>
# In folders with .clickguard.json (here or above), `npm`/`pnpm`/`yarn`/`node`/`python`/`docker`
# lines typed at the prompt are rewritten to `clickguard run -- <line>`. Set CLICKGUARD_NO_HOOK=1 to skip.
if ((Get-Module PSReadLine) -and $Host.Name -eq 'ConsoleHost') {
    Set-PSReadLineKeyHandler -Key Enter -BriefDescription 'ClickGuardRun' -Description 'Run dev tools with ClickGuard vault secrets' -ScriptBlock {
        $line = $null; $cursor = $null
        [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref]$line, [ref]$cursor)
        if (-not $env:CLICKGUARD_NO_HOOK -and $line -match '^\s*(npm|pnpm|yarn|node|python|docker)(\.exe|\.cmd)?(\s|$)') {
            $dir = (Get-Location).ProviderPath
            $found = $false
            while ($dir) {
                if (Test-Path -LiteralPath (Join-Path $dir '.clickguard.json')) { $found = $true; break }
                $parent = Split-Path $dir -Parent
                if (-not $parent -or $parent -eq $dir) { break }
                $dir = $parent
            }
            if ($found) {
                $prefix = 'clickguard run '
                if ($env:CLICKGUARD_PROFILE) { $prefix += "--profile '" + ($env:CLICKGUARD_PROFILE -replace "'", "''") + "' " }
                [Microsoft.PowerShell.PSConsoleReadLine]::Replace(0, $line.Length, $prefix + '-- ' + $line.TrimStart())
            }
        }
        [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
    }
}
# <<< clickguard-shell-hook <<<"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellIntegrationStatus {
    pub installed: bool,
    pub profile_paths: Vec<String>,
    pub active_profiles: Vec<String>,
}

fn candidate_profiles() -> Vec<PathBuf> {
    let Some(docs) = crate::util::user_shell_folder("Personal", "Documents") else {
        return vec![];
    };
    vec![
        docs.join("PowerShell").join("Microsoft.PowerShell_profile.ps1"),
        docs.join("WindowsPowerShell").join("Microsoft.PowerShell_profile.ps1"),
    ]
}

fn strip_hook_block(text: &str) -> (String, bool) {
    let Some(s_idx) = text.find(START_MARK) else {
        return (text.to_string(), false);
    };
    let Some(e_rel) = text[s_idx..].find(END_MARK) else {
        return (text.to_string(), false);
    };
    let e_idx = s_idx + e_rel + END_MARK.len();
    let before = text[..s_idx].trim_end_matches(&['\r', '\n'][..]);
    let after = text[e_idx..].trim_start_matches(&['\r', '\n'][..]);
    let merged = match (before.is_empty(), after.is_empty()) {
        (true, true) => String::new(),
        (true, false) => format!("{after}\r\n"),
        (false, true) => format!("{before}\r\n"),
        (false, false) => format!("{before}\r\n\r\n{after}\r\n"),
    };
    (merged, true)
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum ProfileEncoding {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
}

struct ProfileText {
    text: String,
    encoding: ProfileEncoding,
}

/// Read a profile in whatever encoding PowerShell wrote it. `Ok(None)` only when the file does
/// not exist. Any other failure is an error, so a profile we cannot decode is never rewritten.
fn read_profile(p: &Path) -> anyhow::Result<Option<ProfileText>> {
    let bytes = match fs::read(p) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => anyhow::bail!("cannot read {}: {e}", p.display()),
    };
    let decoded = decode_profile(&bytes)
        .ok_or_else(|| anyhow::anyhow!("{} is not valid UTF-8 or UTF-16; left unchanged", p.display()))?;
    Ok(Some(decoded))
}

fn decode_profile(bytes: &[u8]) -> Option<ProfileText> {
    let utf16 = |body: &[u8], le: bool| -> Option<String> {
        let (pairs, rest) = body.as_chunks::<2>();
        if !rest.is_empty() {
            return None;
        }
        let units: Vec<u16> = pairs
            .iter()
            .map(|&c| if le { u16::from_le_bytes(c) } else { u16::from_be_bytes(c) })
            .collect();
        String::from_utf16(&units).ok()
    };
    if let Some(body) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return Some(ProfileText { text: String::from_utf8(body.to_vec()).ok()?, encoding: ProfileEncoding::Utf8Bom });
    }
    if let Some(body) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return Some(ProfileText { text: utf16(body, true)?, encoding: ProfileEncoding::Utf16Le });
    }
    if let Some(body) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return Some(ProfileText { text: utf16(body, false)?, encoding: ProfileEncoding::Utf16Be });
    }
    Some(ProfileText { text: String::from_utf8(bytes.to_vec()).ok()?, encoding: ProfileEncoding::Utf8 })
}

fn encode_profile(text: &str, enc: ProfileEncoding) -> Vec<u8> {
    match enc {
        // A new or plain profile gets a BOM: Windows PowerShell 5.1 reads BOM-less files as ANSI.
        ProfileEncoding::Utf8 | ProfileEncoding::Utf8Bom => {
            let mut v = vec![0xEF, 0xBB, 0xBF];
            v.extend_from_slice(text.as_bytes());
            v
        }
        ProfileEncoding::Utf16Le => {
            let mut v = vec![0xFF, 0xFE];
            v.extend(text.encode_utf16().flat_map(|u| u.to_le_bytes()));
            v
        }
        ProfileEncoding::Utf16Be => {
            let mut v = vec![0xFE, 0xFF];
            v.extend(text.encode_utf16().flat_map(|u| u.to_be_bytes()));
            v
        }
    }
}

fn write_profile(p: &Path, text: &str, enc: ProfileEncoding) -> anyhow::Result<()> {
    fs::write(p, encode_profile(text, enc))?;
    Ok(())
}

/// Byte-for-byte copy of the current profile, timestamped so earlier backups are never lost.
fn backup_profile(p: &Path) -> anyhow::Result<()> {
    if !p.is_file() {
        return Ok(());
    }
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let bak = p.with_extension(format!("ps1.clickguard-{stamp}.bak"));
    fs::copy(p, &bak).map_err(|e| anyhow::anyhow!("could not back up {}: {e}", p.display()))?;
    Ok(())
}

/// No profile yet: create one that holds only the hook.
fn continue_install(p: &Path) -> anyhow::Result<()> {
    write_profile(p, &format!("{HOOK_BLOCK}\r\n"), ProfileEncoding::Utf8)
}

pub fn status() -> ShellIntegrationStatus {
    let profiles = candidate_profiles();
    let mut profile_paths = Vec::new();
    let mut active_profiles = Vec::new();
    for p in profiles {
        let disp = p.display().to_string();
        if let Ok(Some(profile)) = read_profile(&p) {
            if profile.text.contains(START_MARK) {
                active_profiles.push(disp.clone());
            }
        }
        profile_paths.push(disp);
    }
    ShellIntegrationStatus {
        installed: !active_profiles.is_empty(),
        profile_paths,
        active_profiles,
    }
}

pub fn install() -> anyhow::Result<ShellIntegrationStatus> {
    let profiles = candidate_profiles();
    anyhow::ensure!(!profiles.is_empty(), "could not locate USERPROFILE Documents folder");
    for p in &profiles {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        let Some(profile) = read_profile(p)? else { continue_install(p)?; continue };
        backup_profile(p)?;
        let (stripped, _) = strip_hook_block(&profile.text);
        let mut next = stripped;
        if !next.is_empty() && !next.ends_with('\n') {
            next.push_str("\r\n");
        }
        next.push_str(HOOK_BLOCK);
        next.push_str("\r\n");
        write_profile(p, &next, profile.encoding)?;
    }
    Ok(status())
}

pub fn remove() -> anyhow::Result<ShellIntegrationStatus> {
    for p in candidate_profiles() {
        let Some(profile) = read_profile(&p)? else { continue };
        let (stripped, changed) = strip_hook_block(&profile.text);
        if changed {
            backup_profile(&p)?;
            write_profile(&p, &stripped, profile.encoding)?;
        }
    }
    Ok(status())
}

/// Ready-to-paste VS Code `tasks.json` snippet running dev tasks under `clickguard run`.
pub fn vscode_tasks_snippet(profile: Option<&str>) -> String {
    let prof_flag = match profile.map(str::trim).filter(|s| !s.is_empty() && *s != "default") {
        Some(p) => format!("\"--profile\", \"{p}\", "),
        None => String::new(),
    };
    format!(
        r#"{{
  "version": "2.0.0",
  "tasks": [
    {{
      "label": "dev (ClickGuard Vault)",
      "type": "shell",
      "command": "clickguard",
      "args": ["run", {prof_flag}"--", "npm", "run", "dev"],
      "problemMatcher": []
    }}
  ]
}}"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_and_insert_hook_is_idempotent() {
        let base = "# my prompt\nWrite-Host 'hi'\n";
        let inserted = format!("{base}\r\n{HOOK_BLOCK}\r\n");
        let (clean, changed) = strip_hook_block(&inserted);
        assert!(changed);
        assert_eq!(clean.trim(), base.trim());
        let (clean2, changed2) = strip_hook_block(&clean);
        assert!(!changed2);
        assert_eq!(clean2, clean);
    }

    #[test]
    fn utf16_profile_round_trips_and_keeps_encoding() {
        let original = "Set-Alias ll Get-ChildItem\r\n# caf\u{e9}\r\n";
        let bytes = encode_profile(original, ProfileEncoding::Utf16Le);
        assert_eq!(&bytes[..2], &[0xFF, 0xFE]);
        let decoded = decode_profile(&bytes).expect("UTF-16 LE profile must decode");
        assert_eq!(decoded.encoding, ProfileEncoding::Utf16Le);
        assert_eq!(decoded.text, original);
    }

    #[test]
    fn undecodable_profile_is_refused_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("cg-shell-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("Microsoft.PowerShell_profile.ps1");
        fs::write(&p, [0xC3, 0x28, 0xA0, 0xA1]).unwrap(); // invalid UTF-8, no BOM
        assert!(read_profile(&p).is_err());
        assert!(read_profile(&dir.join("missing.ps1")).unwrap().is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hook_rewrites_lines_instead_of_wrapping_functions() {
        // Functions break `node -e`, `npm -v` and drop `--`; the hook must not define any.
        assert!(!HOOK_BLOCK.contains("function "));
        assert!(!HOOK_BLOCK.contains("Function:"));
        assert!(HOOK_BLOCK.contains("Set-PSReadLineKeyHandler"));
    }

    #[test]
    fn vscode_snippet_contains_clickguard_run() {
        let s = vscode_tasks_snippet(Some("production"));
        assert!(s.contains("\"clickguard\""));
        assert!(s.contains("\"--profile\", \"production\""));
    }
}
