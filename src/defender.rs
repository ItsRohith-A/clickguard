//! Microsoft Defender integration: read active threats / protection state,
//! remove threats, re-enable protection, update signatures, run scans.

use crate::rules::Severity;
use crate::scan::powershell;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
pub struct Threat {
    #[serde(rename = "Id")]
    pub id: i64,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Sev")]
    pub severity_id: i64,
    #[serde(rename = "Ran", default)]
    pub executed: bool,
    #[serde(rename = "Res", default)]
    pub resources: String,
}

impl Threat {
    pub fn severity(&self) -> Severity {
        match self.severity_id {
            5 => Severity::Critical,
            4 => Severity::High,
            2 | 3 => Severity::Medium,
            _ => Severity::Low,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Status {
    #[serde(rename = "Av", default)]
    pub antivirus_enabled: bool,
    #[serde(rename = "Rtp", default)]
    pub realtime_enabled: bool,
    #[serde(rename = "Age", default)]
    pub signature_age_days: i64,
}

fn ps_json<T: for<'de> Deserialize<'de>>(script: &str) -> Vec<T> {
    let Ok(out) = powershell(script) else { return vec![] };
    let text = String::from_utf8_lossy(&out.stdout);
    let text = text.trim();
    if text.is_empty() {
        return vec![];
    }
    if text.starts_with('[') {
        serde_json::from_str(text).unwrap_or_default()
    } else {
        serde_json::from_str(text).map(|v| vec![v]).unwrap_or_default()
    }
}

/// Threats Defender currently lists as active (not yet removed), with the files/command lines involved.
pub fn active_threats() -> Vec<Threat> {
    ps_json(
        r#"$d = @(Get-MpThreatDetection -ErrorAction SilentlyContinue); Get-MpThreat -ErrorAction SilentlyContinue | Where-Object IsActive | ForEach-Object { $id = $_.ThreatID; $r = ($d | Where-Object ThreatID -eq $id | ForEach-Object { $_.Resources }) -join ' | '; [pscustomobject]@{ Id = [int64]$id; Name = [string]$_.ThreatName; Sev = [int64]$_.SeverityID; Ran = [bool]$_.DidThreatExecute; Res = [string]$r } } | ConvertTo-Json -Compress"#,
    )
}

pub fn status() -> Option<Status> {
    ps_json(
        r#"$s = Get-MpComputerStatus -ErrorAction SilentlyContinue; if ($s) { [pscustomobject]@{ Av = [bool]$s.AntivirusEnabled; Rtp = [bool]$s.RealTimeProtectionEnabled; Age = [int64]$s.AntivirusSignatureAge } | ConvertTo-Json -Compress }"#,
    )
    .into_iter()
    .next()
}

fn run(script: &str) -> anyhow::Result<()> {
    let out = powershell(&format!("$ErrorActionPreference='Stop'; {script}"))?;
    anyhow::ensure!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr).lines().find(|l| !l.trim().is_empty()).unwrap_or("failed (try an Administrator terminal)")
    );
    Ok(())
}

/// Tell Defender to carry out its recommended action (remove/quarantine) on all active threats.
pub fn remove_threats() -> anyhow::Result<()> {
    run("Remove-MpThreat")
}

pub fn enable_realtime() -> anyhow::Result<()> {
    run("Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false")
}

pub fn update_signatures() -> anyhow::Result<()> {
    run("Update-MpSignature")
}

pub fn scan(kind: &str) -> anyhow::Result<()> {
    run(&format!("Start-MpScan -ScanType {kind}"))
}

/// Cancel a running quick/full scan. Needs admin when the scan was started elevated.
pub fn cancel_scan() -> anyhow::Result<()> {
    let exe = std::path::Path::new(&std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()))
        .join(r"Windows Defender\MpCmdRun.exe");
    let out = crate::scan::quiet(exe).args(["-Scan", "-Cancel"]).output()?;
    if !out.status.success() {
        let text = format!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        if text.contains("0x80070005") {
            anyhow::bail!("Stopping this scan needs Administrator (it was started elevated). Cancel it in Windows Security, or restart ClickGuard as administrator.");
        }
        let last = text.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("no scan is running");
        anyhow::bail!("Defender could not cancel the scan: {last}");
    }
    Ok(())
}

/// Defender Offline scan: reboots the PC and scans before Windows (and any rootkit) loads.
pub fn offline_scan() -> anyhow::Result<()> {
    run("Start-MpWDOScan")
}

/// `clickguard defender` command.
pub fn command(full: bool, offline: bool) -> anyhow::Result<()> {
    if offline {
        println!("Defender Offline scan RESTARTS this PC right away and scans for ~15 minutes before Windows loads.");
        println!("Save your work first.");
        print!("Type YES to restart and scan now: ");
        use std::io::Write;
        std::io::stdout().flush()?;
        let mut a = String::new();
        std::io::stdin().read_line(&mut a)?;
        if a.trim() != "YES" {
            println!("Cancelled.");
            return Ok(());
        }
        return offline_scan();
    }
    if let Some(s) = status() {
        println!(
            "Defender: antivirus {}, real-time protection {}, signatures {} day(s) old",
            on(s.antivirus_enabled),
            on(s.realtime_enabled),
            s.signature_age_days
        );
    }
    print!("Updating signatures... ");
    report(update_signatures());
    let kind = if full { "FullScan" } else { "QuickScan" };
    println!("Running {kind} (this can take a while)...");
    report(scan(kind));
    let threats = active_threats();
    if threats.is_empty() {
        println!("No active threats.");
    } else {
        for t in &threats {
            println!("[{:<8}] {}  ran: {}  {}", t.severity(), t.name, t.executed, t.resources);
        }
        println!("Run `clickguard clean` to remove them.");
    }
    Ok(())
}

fn report(r: anyhow::Result<()>) {
    match r {
        Ok(()) => println!("ok"),
        Err(e) => println!("failed: {e}"),
    }
}

fn on(b: bool) -> &'static str {
    if b { "ON" } else { "OFF" }
}
