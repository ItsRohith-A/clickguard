//! Outbound blocking through Windows Firewall. Rules live in the "ClickGuard" group
//! so they are easy to find and remove. Creating/removing rules needs Administrator.

use crate::scan::powershell;
use serde::{Deserialize, Serialize};

const GROUP: &str = "ClickGuard";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    #[serde(rename = "n")]
    pub display_name: String,
    #[serde(rename = "i")]
    pub id: String,
}

pub(crate) fn q(s: &str) -> String {
    s.replace('\'', "''")
}

pub(crate) fn run(script: &str) -> anyhow::Result<String> {
    let out = powershell(&format!("$ErrorActionPreference='Stop'; {script}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let msg = err.lines().find(|l| !l.trim().is_empty()).unwrap_or("failed");
        if msg.contains("Access is denied") || msg.contains("0x80070005") {
            anyhow::bail!("needs Administrator (use 'Restart as administrator')");
        }
        anyhow::bail!("{msg}");
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Block every outbound connection of one program.
pub fn block_program(path: &str) -> anyhow::Result<String> {
    anyhow::ensure!(std::path::Path::new(path).is_absolute(), "need the program's full path");
    let exe = std::path::Path::new(path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let name = format!("ClickGuard block: {exe}");
    run(&format!(
        "New-NetFirewallRule -DisplayName '{}' -Group '{GROUP}' -Direction Outbound -Action Block -Program '{}' -Profile Any | Out-Null",
        q(&name),
        q(path)
    ))?;
    Ok(name)
}

/// Block all outbound traffic to one IP address.
pub fn block_ip(ip: &str) -> anyhow::Result<String> {
    let ip: std::net::IpAddr = ip.parse()?;
    let name = format!("ClickGuard block: {ip}");
    run(&format!(
        "New-NetFirewallRule -DisplayName '{}' -Group '{GROUP}' -Direction Outbound -Action Block -RemoteAddress '{ip}' -Profile Any | Out-Null",
        q(&name)
    ))?;
    Ok(name)
}

pub fn list() -> Vec<Rule> {
    let script = format!(
        "@(Get-NetFirewallRule -Group '{GROUP}' -ErrorAction SilentlyContinue | ForEach-Object {{ [pscustomobject]@{{ n = $_.DisplayName; i = $_.Name }} }}) | ConvertTo-Json -Compress"
    );
    let Ok(out) = run(&script) else { return vec![] };
    if out.is_empty() {
        return vec![];
    }
    serde_json::from_str::<Vec<Rule>>(&out)
        .or_else(|_| serde_json::from_str::<Rule>(&out).map(|r| vec![r]))
        .unwrap_or_default()
}

pub fn remove(id: &str) -> anyhow::Result<()> {
    run(&format!("Remove-NetFirewallRule -Name '{}'", q(id)))?;
    Ok(())
}
