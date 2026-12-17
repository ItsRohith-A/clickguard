//! Complete removal of every change ClickGuard made to Windows and the user profile.
//! Used by `clickguard uninstall`, the NSIS pre-uninstall hook (`--uninstall-cleanup`), and
//! the Settings danger-zone action.

use crate::{canary, firewall, guard, harden, secrets, store, tripwire};
use serde::Serialize;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct UninstallOpts {
    pub keep_data: bool,
    pub restore_env: bool,
    pub yes: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UninstallStep {
    pub name: String,
    /// "ok" | "skip" | "fail"
    pub status: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UninstallPlan {
    pub steps: Vec<UninstallStep>,
    pub vault_count: usize,
}

/// Build a dry-run plan without modifying anything on the system.
/// Refuses when vaults exist and neither `restore_env` nor `yes` was chosen.
pub fn plan(opts: &UninstallOpts) -> anyhow::Result<UninstallPlan> {
    let vaults = secrets::vault::list_vault_files();
    if !vaults.is_empty() && !opts.restore_env && !opts.yes {
        let names: Vec<String> = vaults.iter().map(|v| v.name.clone()).collect();
        anyhow::bail!(
            "encrypted vault(s) exist ({}): pass --restore-env to restore .env files or --yes to proceed (encrypted values in the data folder will become unreadable if deleted)",
            names.join(", ")
        );
    }

    let admin = harden::is_admin();
    let hs = harden::state();
    let data = store::data_dir();
    let mut steps = Vec::new();

    steps.push(UninstallStep {
        name: "Real-time guard".into(),
        status: if guard::state().running { "ok" } else { "skip" },
        detail: if guard::state().running {
            "stop guard layers held by this process".into()
        } else {
            "not running in this process".into()
        },
    });

    steps.push(UninstallStep {
        name: "System hardening".into(),
        status: "ok",
        detail: format!(
            "revert Win+R block ({}), autostart ({}), and PS script logging ({})",
            if hs.run_dialog_blocked { "on" } else { "off" },
            if hs.autostart.is_some() { "on" } else { "off" },
            if hs.script_logging { "on" } else { "off" },
        ),
    });

    steps.push(UninstallStep {
        name: "CLI command & PATH".into(),
        status: "ok",
        detail: "remove user PATH entry and WindowsApps clickguard.exe link".into(),
    });

    let rules: Vec<_> = if admin {
        firewall::list()
            .into_iter()
            .filter(|r| r.display_name.starts_with("ClickGuard block:"))
            .collect()
    } else {
        Vec::new()
    };
    steps.push(UninstallStep {
        name: "Firewall rules".into(),
        status: if admin { "ok" } else { "skip" },
        detail: if admin {
            format!("remove {} ClickGuard block rule(s)", rules.len())
        } else {
            "needs Administrator".into()
        },
    });

    let trip_on = tripwire::status().enabled;
    steps.push(UninstallStep {
        name: "Credential tripwire SACLs".into(),
        status: if !trip_on {
            "skip"
        } else if admin {
            "ok"
        } else {
            "skip"
        },
        detail: if !trip_on {
            "tripwire is not armed".into()
        } else if admin {
            "remove audit SACLs and marker".into()
        } else {
            "needs Administrator".into()
        },
    });

    steps.push(UninstallStep {
        name: "Decoy credential files".into(),
        status: "ok",
        detail: "remove ClickGuard decoy files only".into(),
    });

    let canaries = canary::status().count;
    steps.push(UninstallStep {
        name: "Ransomware canary files".into(),
        status: if canaries > 0 { "ok" } else { "skip" },
        detail: if canaries > 0 {
            format!("remove {canaries} hidden canary document(s) from Documents, Desktop and Pictures")
        } else {
            "no canaries planted".into()
        },
    });

    if opts.restore_env {
        steps.push(UninstallStep {
            name: "Restore vault .env files".into(),
            status: if vaults.is_empty() { "skip" } else { "ok" },
            detail: if vaults.is_empty() {
                "no vault projects found".into()
            } else {
                let names: Vec<String> = vaults.iter().map(|v| v.name.clone()).collect();
                format!("restore plaintext .env for: {}", names.join(", "))
            },
        });
    } else if !vaults.is_empty() {
        steps.push(UninstallStep {
            name: "Vault warning".into(),
            status: "skip",
            detail: format!("{} encrypted vault(s) left without --restore-env", vaults.len()),
        });
    }

    steps.push(UninstallStep {
        name: "Data folder".into(),
        status: if opts.keep_data { "skip" } else { "ok" },
        detail: if opts.keep_data {
            format!("keep {}", data.display())
        } else {
            format!("delete {} except backup\\ and quarantine\\", data.display())
        },
    });

    Ok(UninstallPlan {
        steps,
        vault_count: vaults.len(),
    })
}

/// Remove every ClickGuard Windows integration cleanly and return per-step results.
pub fn run(opts: &UninstallOpts) -> anyhow::Result<Vec<UninstallStep>> {
    // Validate pre-conditions (e.g. vault safety) via plan() before changing anything.
    let _ = plan(opts)?;

    let mut out = Vec::new();
    let admin = harden::is_admin();

    // 1. Stop guard if this process holds it (never kill other processes by name).
    let stopped_here = guard::stop_local();
    out.push(UninstallStep {
        name: "Real-time guard".into(),
        status: if stopped_here { "ok" } else { "skip" },
        detail: if stopped_here {
            "stopped guard threads in this process".into()
        } else {
            "not held by this process".into()
        },
    });

    // 2. Revert Win+R block, PowerShell logging, and login autostart.
    for s in harden::revert(true, true, true) {
        out.push(UninstallStep { name: s.name, status: s.status, detail: s.detail });
    }

    // 3. Remove PATH entry, WindowsApps hard link, and notification protocol handler.
    for s in harden::remove_cli_command() {
        out.push(UninstallStep { name: s.name, status: s.status, detail: s.detail });
    }
    let proto = harden::remove_protocol_handler();
    out.push(UninstallStep { name: proto.name, status: proto.status, detail: proto.detail });
    if secrets::shell::status().installed {
        let r = secrets::shell::remove();
        out.push(UninstallStep {
            name: "PowerShell shell hook".into(),
            status: if r.is_ok() { "ok" } else { "fail" },
            detail: r.map(|_| "removed hook block (backup kept)".into()).unwrap_or_else(|e| e.to_string()),
        });
    }

    // 4. Remove ClickGuard firewall rules only.
    if admin {
        let rules: Vec<_> = firewall::list()
            .into_iter()
            .filter(|r| r.display_name.starts_with("ClickGuard block:"))
            .collect();
        if rules.is_empty() {
            out.push(UninstallStep {
                name: "Firewall rules".into(),
                status: "skip",
                detail: "no ClickGuard rules present".into(),
            });
        } else {
            let mut removed = 0usize;
            let mut errors = Vec::new();
            for r in rules {
                match firewall::remove(&r.id) {
                    Ok(()) => removed += 1,
                    Err(e) => errors.push(format!("{}: {e}", r.display_name)),
                }
            }
            out.push(UninstallStep {
                name: "Firewall rules".into(),
                status: if errors.is_empty() { "ok" } else { "fail" },
                detail: if errors.is_empty() {
                    format!("removed {removed} rule(s)")
                } else {
                    format!("removed {removed}; errors: {}", errors.join("; "))
                },
            });
        }
    } else {
        out.push(UninstallStep {
            name: "Firewall rules".into(),
            status: "skip",
            detail: "needs Administrator".into(),
        });
    }

    // 5. Disable credential tripwire SACLs.
    if admin {
        if tripwire::status().enabled {
            match tripwire::disable() {
                Ok(n) => out.push(UninstallStep {
                    name: "Credential tripwire".into(),
                    status: "ok",
                    detail: format!("removed SACL auditing from {n} target(s)"),
                }),
                Err(e) => out.push(UninstallStep {
                    name: "Credential tripwire".into(),
                    status: "fail",
                    detail: e.to_string(),
                }),
            }
        } else {
            out.push(UninstallStep {
                name: "Credential tripwire".into(),
                status: "skip",
                detail: "was not enabled".into(),
            });
        }
    } else {
        out.push(UninstallStep {
            name: "Credential tripwire".into(),
            status: "skip",
            detail: "needs Administrator".into(),
        });
    }

    // 6. Remove decoy files only.
    match secrets::watch::set_decoys(false) {
        Ok(_) => out.push(UninstallStep {
            name: "Decoy credential files".into(),
            status: "ok",
            detail: "removed ClickGuard decoy files".into(),
        }),
        Err(e) => out.push(UninstallStep {
            name: "Decoy credential files".into(),
            status: "fail",
            detail: e.to_string(),
        }),
    }

    // 6b. Remove ransomware canaries (only files that still hold ClickGuard's canary content).
    if canary::status().count > 0 {
        match canary::set_canaries(false) {
            Ok(_) => out.push(UninstallStep {
                name: "Ransomware canary files".into(),
                status: "ok",
                detail: "removed hidden canary documents".into(),
            }),
            Err(e) => out.push(UninstallStep {
                name: "Ransomware canary files".into(),
                status: "fail",
                detail: e.to_string(),
            }),
        }
    }

    // 7. Restore vault .env files when requested.
    let mut restore_failed = false;
    if opts.restore_env {
        let vaults = secrets::vault::list_vault_files();
        if vaults.is_empty() {
            out.push(UninstallStep {
                name: "Restore vault .env files".into(),
                status: "skip",
                detail: "no vault projects found".into(),
            });
        } else {
            for vf in vaults {
                match secrets::import::restore_project(Some(&vf.project_id), None, false) {
                    Ok(dest) => out.push(UninstallStep {
                        name: format!("Restore {}", vf.name),
                        status: "ok",
                        detail: dest.display().to_string(),
                    }),
                    Err(e) => {
                        restore_failed = true;
                        out.push(UninstallStep {
                            name: format!("Restore {}", vf.name),
                            status: "fail",
                            detail: e.to_string(),
                        });
                    }
                }
            }
        }
    } else {
        out.push(UninstallStep {
            name: "Restore vault .env files".into(),
            status: "skip",
            detail: "not requested (--restore-env omitted)".into(),
        });
    }

    // 8. Delete data folder except backup\ and quarantine\. Never when a restore failed: the
    //    vault is then the only copy of those secrets (the project's .env is still a stub).
    if restore_failed && !opts.keep_data {
        out.push(UninstallStep {
            name: "Data folder".into(),
            status: "skip",
            detail: format!(
                "kept {}: a vault could not be restored, so its encrypted secrets are the only copy. Restore it (`clickguard secrets restore`), then delete the folder",
                store::data_dir().display()
            ),
        });
    } else if opts.keep_data {
        out.push(UninstallStep {
            name: "Data folder".into(),
            status: "skip",
            detail: format!("kept {}", store::data_dir().display()),
        });
    } else {
        let data = store::data_dir();
        let detail = purge_data_dir_preserving_backups(&data);
        out.push(UninstallStep {
            name: "Data folder".into(),
            status: "ok",
            detail,
        });
    }

    Ok(out)
}

fn purge_data_dir_preserving_backups(dir: &Path) -> String {
    let mut kept = Vec::new();
    let mut errs = 0usize;
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if name == "backup" || name == "quarantine" {
                kept.push(path.display().to_string());
                continue;
            }
            let r = if path.is_dir() { fs::remove_dir_all(&path) } else { fs::remove_file(&path) };
            if r.is_err() {
                errs += 1;
            }
        }
    }
    if kept.is_empty() {
        if errs == 0 {
            format!("cleaned {}", dir.display())
        } else {
            format!("cleaned {} ({errs} locked file(s) remaining)", dir.display())
        }
    } else {
        format!("cleaned {} (kept backups/quarantine at: {})", dir.display(), kept.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::dotenv::DotenvDoc;
    use crate::secrets::vault::{create_vault, vault_dir, VaultMode, VaultPayload};

    fn clear_vaults() {
        if let Ok(d) = vault_dir() {
            let _ = fs::remove_dir_all(d);
        }
    }

    #[test]
    fn plan_without_vaults_succeeds() {
        let _lk = crate::secrets::discover::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_vaults();
        let p = plan(&UninstallOpts::default()).expect("plan without vaults must succeed");
        assert_eq!(p.vault_count, 0);
        assert!(p.steps.iter().any(|s| s.name == "System hardening"));
        assert!(p.steps.iter().any(|s| s.name == "Data folder"));
    }

    #[test]
    fn plan_with_vaults_requires_restore_or_yes() {
        let _lk = crate::secrets::discover::TEST_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_vaults();
        let doc = DotenvDoc::parse("DEMO_KEY=abc\n");
        let payload = VaultPayload::single(doc.entries, doc.layout, ".env".into());
        let _ = create_vault("sample-proj".into(), store::data_dir().display().to_string(), VaultMode::Standard, None, &payload).unwrap();

        let err = plan(&UninstallOpts { keep_data: false, restore_env: false, yes: false }).unwrap_err();
        assert!(err.to_string().contains("sample-proj"), "error should name vault project: {err}");

        let ok = plan(&UninstallOpts { keep_data: false, restore_env: true, yes: false }).unwrap();
        assert_eq!(ok.vault_count, 1);
        assert!(ok.steps.iter().any(|s| s.name == "Restore vault .env files" && s.detail.contains("sample-proj")));

        let ok_yes = plan(&UninstallOpts { keep_data: true, restore_env: false, yes: true }).unwrap();
        assert_eq!(ok_yes.vault_count, 1);
        clear_vaults();
    }
}
