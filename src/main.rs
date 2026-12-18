use clap::{Parser, Subcommand};
use clickguard::rules::{self, Severity};
use clickguard::{appnet, clean, defender, firewall, guard, harden, intel, net, scan, secrets, store, tamper, tripwire, uninstall};
use std::collections::HashMap;
use std::io::Write as _;
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "clickguard", version, about = "Protects Windows against ClickFix / fake-CAPTCHA paste-and-run malware")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the real-time guard: clipboard guard + process guard + persistence watch
    Watch {
        /// Only alert; never kill malicious processes
        #[arg(long)]
        no_kill: bool,
        /// Disable the clipboard guard
        #[arg(long)]
        no_clipboard: bool,
        /// Disable the process guard
        #[arg(long)]
        no_process: bool,
        /// Disable the outbound network monitor
        #[arg(long)]
        no_network: bool,
        /// Firewall-block programs behind critical connections (needs admin)
        #[arg(long)]
        autoblock: bool,
        /// Disable the credential-theft tripwire watcher
        #[arg(long)]
        no_tripwire: bool,
    },
    /// Show outbound connections seen by the network monitor (runs it for N seconds)
    Net {
        #[arg(long, default_value_t = 20)]
        seconds: u64,
        /// Show every connection, not only suspicious ones
        #[arg(long)]
        all: bool,
    },
    /// Credential-theft tripwire: audit reads of browser passwords/cookies & wallets (admin)
    Tripwire {
        #[arg(value_parser = ["on", "off", "status"])]
        action: String,
    },
    /// Firewall blocks made by ClickGuard
    Firewall {
        #[arg(value_parser = ["list", "block-program", "block-ip", "remove"])]
        action: String,
        /// Program path, IP, or rule id (for remove)
        target: Option<String>,
    },
    /// Per-app internet control: list apps, or cut one off the internet (needs Administrator)
    Apps {
        #[arg(value_parser = ["list", "block", "allow", "files"], default_value = "list")]
        action: String,
        /// Program path (.exe) for block / allow / files
        path: Option<String>,
        /// Print JSON (list)
        #[arg(long)]
        json: bool,
    },
    /// Update abuse.ch threat-intel lists now
    Intel,
    /// Accept current proxy / certificates / services / Defender exclusions as known-good
    Baseline,
    /// Scan this PC for traces of a past ClickFix infection
    Scan {
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Alerts correlated into incidents (last 14 days), or export one incident report
    Incidents {
        /// Export one incident report by id (e.g. INC-4127)
        #[arg(long)]
        export: Option<String>,
        /// Export format: md or json
        #[arg(long, value_parser = ["md", "json"], default_value = "md")]
        format: String,
    },
    /// Remove ClickGuard settings, paths, firewall rules, tripwire SACLs and decoys
    Uninstall {
        /// Keep the %LOCALAPPDATA%\clickguard data folder
        #[arg(long)]
        keep_data: bool,
        /// Restore plaintext .env files from all encrypted vaults before removing data
        #[arg(long)]
        restore_env: bool,
        /// Skip interactive YES confirmation prompt
        #[arg(long)]
        yes: bool,
    },
    /// Scan every running process (rules, masquerading names, unsigned user-folder programs…)
    Ps {
        /// List every process, not only suspicious ones
        #[arg(long)]
        all: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove an existing infection: kill payloads, delete malicious autoruns/tasks,
    /// quarantine dropped files, strip the Deno loader, scrub history (backed up first)
    Clean {
        /// Do not ask for confirmation
        #[arg(long)]
        yes: bool,
        /// Also clean MEDIUM findings (recent temp scripts, etc.)
        #[arg(long)]
        include_medium: bool,
        /// Remove winget-installed Deno even without proof it was abused
        #[arg(long)]
        remove_deno: bool,
        /// Skip the Microsoft Defender quick scan after cleaning
        #[arg(long)]
        no_defender_scan: bool,
    },
    /// Microsoft Defender: update signatures and scan (quick by default)
    Defender {
        /// Full scan instead of quick
        #[arg(long)]
        full: bool,
        /// Defender Offline scan (restarts the PC, catches rootkits)
        #[arg(long)]
        offline: bool,
    },
    /// Test a command against the detection rules. Pass `-` (or nothing) to read it from stdin,
    /// which keeps malicious test strings off the command line (Defender flags those).
    Check {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        text: Vec<String>,
    },
    /// Put the last blocked clipboard text back (asks for confirmation)
    Release,
    /// Trust a domain for download-and-run installers, e.g. get.scoop.sh
    Allow { domain: String },
    /// Apply protections (no flags = all): block Win+R, PowerShell logging, autostart guard
    Harden {
        #[arg(long)]
        run_dialog: bool,
        #[arg(long)]
        logging: bool,
        #[arg(long)]
        autostart: bool,
    },
    /// Make the `clickguard` command available in every terminal (also ones already open)
    InstallCli {
        /// Remove the PATH entry and command link instead
        #[arg(long)]
        remove: bool,
    },
    /// Undo `harden` (PowerShell logging is kept unless --logging is given)
    Unharden {
        #[arg(long)]
        logging: bool,
    },
    /// Discover and protect plaintext secret files (.env, keys, cloud credentials)
    Secrets {
        #[command(subcommand)]
        cmd: SecretsCmd,
    },
    /// Run a command with decrypted vault secrets injected into its environment
    Run {
        /// Vault project id or name (defaults to .clickguard.json in cwd or parents)
        #[arg(long)]
        project: Option<String>,
        /// Vault profile name (defaults to 'default')
        #[arg(long)]
        profile: Option<String>,
        /// Comma-separated list of key names to inject
        #[arg(long, value_delimiter = ',')]
        only: Option<Vec<String>>,
        /// Temporarily mount a user-only .env file for tools that require a file on disk
        #[arg(long)]
        mount: Option<PathBuf>,
        /// Command and arguments to run (after `--`)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
}

#[derive(Subcommand)]
enum SecretsCmd {
    /// Scan configured roots (or --root, --staged, or --history for past git commits)
    Scan {
        /// Output JSON
        #[arg(long)]
        json: bool,
        /// Scan a specific folder instead of configured roots (repeatable)
        #[arg(long)]
        root: Vec<String>,
        /// Scan staged git changes in the current repository (for pre-commit hook)
        #[arg(long)]
        staged: bool,
        /// Scan git commit history across configured roots
        #[arg(long)]
        history: bool,
    },
    /// Manage the git pre-commit secret-scanning hook
    Hook {
        #[arg(value_parser = ["install", "remove", "status"])]
        action: String,
    },
    /// Manage the PowerShell dev-tool hook and print editor snippets
    Shell {
        #[arg(value_parser = ["install", "remove", "status", "snippet"])]
        action: String,
        /// Profile name used when generating the VS Code tasks.json snippet
        #[arg(long)]
        profile: Option<String>,
    },
    /// Import one or more .env* files into the encrypted vault and replace them with stubs
    Import {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Vault profile name (defaults to 'default' for .env or suffix for .env.<name>)
        #[arg(long)]
        profile: Option<String>,
        /// Require a passphrase in addition to Windows DPAPI
        #[arg(long)]
        strict: bool,
        /// Conflict resolution when merging into an existing project vault (vault or file)
        #[arg(long, value_parser = ["vault", "file"], default_value = "vault")]
        prefer: String,
    },
    /// Restore the plaintext .env file from the vault
    Restore {
        /// Vault project id or name (defaults to .clickguard.json in cwd or parents)
        project: Option<String>,
        /// Profile to restore (defaults to 'default')
        #[arg(long)]
        profile: Option<String>,
        /// Delete the encrypted vault file and .clickguard.json after restoring
        #[arg(long)]
        delete_vault: bool,
    },
    /// List vault projects (or masked keys for --project)
    List {
        #[arg(long)]
        project: Option<String>,
        /// Profile to inspect when --project is set (defaults to 'default')
        #[arg(long)]
        profile: Option<String>,
    },
    /// Decrypt and print one key value (prompts for passphrase in strict mode)
    Get {
        project: String,
        key: String,
        /// Profile name (defaults to 'default')
        #[arg(long)]
        profile: Option<String>,
    },
    /// Set or update one key in the vault (reads value from stdin or hidden prompt)
    Set {
        project: String,
        key: String,
        /// Profile name (defaults to 'default')
        #[arg(long)]
        profile: Option<String>,
        /// Read the secret value from stdin instead of prompting interactively
        #[arg(long)]
        stdin: bool,
    },
    /// Delete a key from a vault project
    Rm {
        project: String,
        key: String,
        /// Profile name (defaults to 'default')
        #[arg(long)]
        profile: Option<String>,
    },
    /// Clear in-memory unlocked keys (note: GUI unlock cache is locked from the app)
    Lock,
    /// Set up, replace, or remove a project's offline recovery phrase
    Recovery {
        project: String,
        /// Remove the recovery key instead of generating a new one
        #[arg(long)]
        clear: bool,
    },
    /// Export encrypted vaults that have recovery keys into a portable JSON backup
    Export {
        file: PathBuf,
        /// Export only one project id or name
        #[arg(long)]
        project: Option<String>,
    },
    /// Import vaults from a portable JSON backup using their recovery phrases
    ImportBackup {
        file: PathBuf,
        /// Replace existing local vault projects with the same id
        #[arg(long)]
        replace: bool,
    },
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().cmd {
        Cmd::Watch { no_kill, no_clipboard, no_process, no_network, autoblock, no_tripwire } => watch(guard::Config {
            clipboard: !no_clipboard,
            process: !no_process,
            kill: !no_kill,
            network: !no_network,
            autoblock,
            tripwire: !no_tripwire,
            canary: !no_process,
        }),
        Cmd::Net { seconds, all } => {
            guard::start(guard::Config { clipboard: false, process: false, network: true, autoblock: false, tripwire: false, kill: false, canary: false })?;
            eprintln!("Watching outbound connections for {seconds}s...");
            std::thread::sleep(std::time::Duration::from_secs(seconds));
            let min = if all { None } else { Some(Severity::Low) };
            for c in net::recent(min, 500).iter().rev() {
                let sev = c.severity.map(|s| s.to_string()).unwrap_or_else(|| "-".into());
                let target = c.domain.clone().unwrap_or_else(|| c.remote_ip.clone());
                println!("[{sev:<8}] {:<22} pid {:<6} -> {target}:{}  {}", c.process, c.pid, c.remote_port, c.reasons.join("; "));
            }
            let s = net::stats();
            println!("\n{} connection(s), {} suspicious, {} critical, {} program(s).", s.total, s.suspicious, s.critical, s.processes);
            Ok(())
        }
        Cmd::Tripwire { action } => {
            match action.as_str() {
                "on" => println!("Tripwire armed on {} credential store(s).", tripwire::enable()?),
                "off" => println!("Tripwire removed from {} store(s).", tripwire::disable()?),
                _ => {
                    let s = tripwire::status();
                    println!("enabled: {}  admin: {}  stores found: {}", s.enabled, s.admin, s.targets);
                    for t in tripwire::targets() {
                        println!("  {}  ({})", t.what, t.path);
                    }
                }
            }
            Ok(())
        }
        Cmd::Firewall { action, target } => {
            let t = || target.clone().ok_or_else(|| anyhow::anyhow!("give a target"));
            match action.as_str() {
                "block-program" => println!("added: {}", firewall::block_program(&t()?)?),
                "block-ip" => println!("added: {}", firewall::block_ip(&t()?)?),
                "remove" => {
                    firewall::remove(&t()?)?;
                    println!("removed");
                }
                _ => {
                    for r in firewall::list() {
                        println!("{}  (id {})", r.display_name, r.id);
                    }
                }
            }
            Ok(())
        }
        Cmd::Apps { action, path, json } => {
            let p = || path.clone().ok_or_else(|| anyhow::anyhow!("give the program's full path"));
            match action.as_str() {
                "block" | "allow" => {
                    let r = appnet::set_blocked(&p()?, action == "block")?;
                    if action == "block" {
                        println!("Blocked: {} rule(s) added, {} live connection(s) cut.", r.added, r.dropped);
                        if r.still_online > 0 {
                            println!("{} connection(s) still open (IPv6 or not elevated): restart the app to end them.", r.still_online);
                        }
                    } else {
                        println!("Allowed: {} rule(s) removed.", r.removed);
                    }
                }
                "files" => {
                    for f in appnet::files(&p()?) {
                        println!("{f}");
                    }
                }
                _ => {
                    let l = appnet::list();
                    if json {
                        println!("{}", serde_json::to_string_pretty(&l)?);
                    } else {
                        for a in &l.apps {
                            let state = match a.state.as_str() {
                                "blocked" => "BLOCKED",
                                "partial" => "PARTIAL",
                                _ => "allowed",
                            };
                            let online = if a.online > 0 { format!("  [{} online]", a.online) } else { String::new() };
                            println!("{state:8} {}{online}\n         {}", a.name, a.path);
                        }
                        if !l.admin {
                            println!("\nNot elevated: block / allow need an Administrator terminal.");
                        }
                    }
                }
            }
            Ok(())
        }
        Cmd::Intel => {
            let s = intel::update()?;
            for src in &s.sources {
                match &src.error {
                    Some(e) => println!("[FAILED] {}: {e}", src.name),
                    None => println!("[ok]     {}: {} entries", src.name, src.entries),
                }
            }
            println!("Total: {} bad IPs, {} bad domains.", s.bad_ips, s.bad_domains);
            Ok(())
        }
        Cmd::Baseline => {
            tamper::accept_baseline()?;
            println!("Current system state saved as the known-good baseline.");
            Ok(())
        }
        Cmd::Scan { json } => std::process::exit(scan::run(json)?),
        Cmd::Incidents { export, format } => {
            if let Some(id) = export {
                let text = clickguard::incidents::export_report(&id, &format)?;
                print!("{text}");
                Ok(())
            } else {
                clickguard::incidents::command()
            }
        }
        Cmd::Uninstall { keep_data, restore_env, yes } => handle_uninstall(keep_data, restore_env, yes),
        Cmd::Ps { all, json } => std::process::exit(clickguard::procscan::command(all, json)?),
        Cmd::Clean { yes, include_medium, remove_deno, no_defender_scan } => {
            std::process::exit(clean::run(yes, include_medium, remove_deno, !no_defender_scan)?)
        }
        Cmd::Defender { full, offline } => defender::command(full, offline),
        Cmd::Check { text } => {
            let text = if text.is_empty() || text == ["-"] {
                std::io::read_to_string(std::io::stdin())?
            } else {
                text.join(" ")
            };
            let hits = rules::analyze(&text, &store::load_allowlist());
            if hits.is_empty() {
                println!("clean");
            }
            for h in &hits {
                println!("[{:<8}] {:<28} {}", h.severity, h.rule, h.why);
            }
            std::process::exit(match rules::max_severity(&hits) {
                Some(Severity::Critical) => 2,
                Some(Severity::High) => 1,
                _ => 0,
            })
        }
        Cmd::Release => store::release(),
        Cmd::Allow { domain } => store::add_allow(&domain),
        Cmd::Harden { run_dialog, logging, autostart } => {
            let all = !(run_dialog || logging || autostart);
            let auto_cmd = if all || autostart {
                let exe = harden::install_cli_copy()?;
                let _ = harden::install_cli_command();
                // conhost --headless keeps the guard running without a console window.
                Some(format!("conhost.exe --headless \"{}\" watch", exe.display()))
            } else {
                None
            };
            harden::print_steps(&harden::apply(all || run_dialog, all || logging, auto_cmd));
            Ok(())
        }
        Cmd::InstallCli { remove } => {
            if remove {
                harden::print_steps(&harden::remove_cli_command());
            } else {
                harden::print_steps(&harden::install_cli_command()?);
                println!("Try it in any terminal:  clickguard run -- npm run dev");
            }
            Ok(())
        }
        Cmd::Unharden { logging } => {
            harden::print_steps(&harden::revert(true, logging, true));
            Ok(())
        }
        Cmd::Secrets { cmd } => handle_secrets_cmd(cmd),
        Cmd::Run { project, profile, only, mount, cmd } => {
            std::process::exit(secrets::run::run_command_profile(project, profile, only, mount, cmd)?)
        }
    }
}

fn watch(cfg: guard::Config) -> anyhow::Result<()> {
    guard::start(cfg)?;
    eprintln!(
        "ClickGuard running — clipboard: {}, process: {} (kill: {}), network: {} (autoblock: {}), tripwire: {}. Log: {}",
        on(cfg.clipboard),
        on(cfg.process),
        on(cfg.kill),
        on(cfg.network),
        on(cfg.autoblock),
        on(cfg.tripwire),
        store::data_dir().join("events.jsonl").display()
    );
    loop {
        std::thread::park();
    }
}

fn on(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

fn cli_unlock(vf: &secrets::vault::VaultFile) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    match vf.mode {
        secrets::vault::VaultMode::Standard => secrets::vault::unwrap_data_key(vf, None),
        secrets::vault::VaultMode::Strict => {
            let pass = secrets::import::prompt_passphrase(&format!("Passphrase for '{}': ", vf.name))?;
            secrets::vault::unwrap_data_key(vf, Some(pass.as_str()))
        }
    }
}

fn handle_secrets_cmd(cmd: SecretsCmd) -> anyhow::Result<()> {
    match cmd {
        SecretsCmd::Scan { json, root, staged, history } => {
            if history {
                let roots_opt = if root.is_empty() { None } else { Some(root) };
                let findings = secrets::discover::scan_git_history(roots_opt, 30);
                if json {
                    println!("{}", serde_json::to_string_pretty(&findings)?);
                } else if findings.is_empty() {
                    println!("No leaked secrets found in Git history.");
                } else {
                    for f in &findings {
                        println!(
                            "{}  {}  {}  {}  {} ({})  {}",
                            f.severity, f.commit, f.file, f.key_name, f.masked, f.pattern_name, f.repo_root
                        );
                    }
                }
                return Ok(());
            }
            secrets::discover::run_cli(json, root, staged)
        }
        SecretsCmd::Hook { action } => secrets::discover::hook_command(&action),
        SecretsCmd::Shell { action, profile } => match action.as_str() {
            "install" => {
                let st = secrets::shell::install()?;
                println!("Installed ClickGuard PowerShell hook into: {}", st.active_profiles.join(", "));
                println!("\nVS Code tasks.json snippet:\n{}", secrets::shell::vscode_tasks_snippet(profile.as_deref()));
                Ok(())
            }
            "remove" => {
                let _ = secrets::shell::remove()?;
                println!("Removed ClickGuard shell hook from PowerShell profiles (backups kept as .ps1.clickguard.bak).");
                Ok(())
            }
            "snippet" => {
                println!("{}", secrets::shell::vscode_tasks_snippet(profile.as_deref()));
                Ok(())
            }
            _ => {
                let st = secrets::shell::status();
                println!("Shell hook: {}", if st.installed { "installed" } else { "not installed" });
                for p in st.profile_paths {
                    println!("  {p}");
                }
                Ok(())
            }
        },
        SecretsCmd::Import { paths, profile, strict, prefer } => {
            let mode = if strict {
                secrets::vault::VaultMode::Strict
            } else {
                secrets::vault::VaultMode::Standard
            };
            let pass = if strict {
                let p1 = secrets::import::prompt_passphrase("New vault passphrase: ")?;
                anyhow::ensure!(!p1.is_empty(), "passphrase cannot be empty");
                let p2 = secrets::import::prompt_passphrase("Confirm passphrase: ")?;
                anyhow::ensure!(p1.as_str() == p2.as_str(), "passphrases did not match");
                Some(p1)
            } else {
                None
            };
            let pref = if prefer == "file" {
                secrets::import::ConflictPrefer::File
            } else {
                secrets::import::ConflictPrefer::Vault
            };
            for path in &paths {
                let res = secrets::import::import_env_profile(
                    path,
                    profile.as_deref(),
                    mode,
                    pass.clone(),
                    Some(pref),
                    None,
                    false,
                    false,
                )?;
                println!(
                    "{} {} key(s) into vault '{}' ({}) [profile: {}] at {}",
                    if res.merged { "Merged" } else { "Protected" },
                    res.key_count,
                    res.project_name,
                    res.project_id,
                    profile.as_deref().unwrap_or("auto"),
                    res.project_root
                );
                println!("Replaced {} with a ClickGuard stub.", path.display());
                if !res.gitignore_added.is_empty() {
                    println!("Added to .gitignore: {}", res.gitignore_added.join(", "));
                }
            }
            println!("Note: SSDs and backups may retain prior copies. Rotate keys that were ever committed or synced.");
            Ok(())
        }
        SecretsCmd::Restore { project, profile, delete_vault } => {
            let vf = secrets::run::resolve_project(project.as_deref())?;
            let pass = if vf.mode == secrets::vault::VaultMode::Strict {
                Some(secrets::import::prompt_passphrase(&format!("Passphrase for '{}': ", vf.name))?)
            } else {
                None
            };
            let dest = secrets::import::restore_project_profile(
                Some(&vf.project_id),
                profile.as_deref(),
                pass,
                delete_vault,
            )?;
            println!(
                "Restored plaintext file: {}{}",
                dest.display(),
                if delete_vault { " (vault deleted)" } else { " (vault kept)" }
            );
            Ok(())
        }
        SecretsCmd::List { project, profile } => {
            if let Some(p) = project {
                let vf = secrets::run::resolve_project(Some(&p))?;
                let dk = cli_unlock(&vf)?;
                let payload = secrets::vault::decrypt_with_key(&vf, &dk)?;
                let prof_name = secrets::vault::VaultPayload::normalize_profile(profile.as_deref());
                let prof = payload.profile(Some(&prof_name))?;
                println!(
                    "{} ({}, {:?}, profile '{}', profiles: [{}]):",
                    vf.name,
                    vf.project_id,
                    vf.mode,
                    prof_name,
                    payload.profile_names().join(", ")
                );
                for e in &prof.entries {
                    println!("  {:<28} {}", e.key, secrets::patterns::mask_value(e.value.as_str()));
                }
            } else {
                let projects = secrets::vault::list_projects();
                if projects.is_empty() {
                    println!("No vault projects yet. Run `clickguard secrets import <path>` to protect a .env file.");
                    return Ok(());
                }
                for p in projects {
                    println!(
                        "{}  {:<18} {:?}  {} key(s)  profiles:[{}]  {}",
                        p.project_id, p.name, p.mode, p.key_count, p.profiles.join(","), p.root
                    );
                }
            }
            Ok(())
        }
        SecretsCmd::Get { project, key, profile } => {
            let vf = secrets::run::resolve_project(Some(&project))?;
            let dk = cli_unlock(&vf)?;
            let payload = secrets::vault::decrypt_with_key(&vf, &dk)?;
            let prof = payload.profile(profile.as_deref())?;
            let entry = prof
                .entries
                .iter()
                .find(|e| e.key == key)
                .ok_or_else(|| anyhow::anyhow!("key '{key}' not found"))?;
            println!("{}", entry.value.as_str());
            Ok(())
        }
        SecretsCmd::Set { project, key, profile, stdin } => {
            let vf = secrets::run::resolve_project(Some(&project))?;
            let dk = cli_unlock(&vf)?;
            let val = if stdin {
                let mut raw = Zeroizing::new(String::new());
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut raw)?;
                Zeroizing::new(raw.trim_end_matches(['\r', '\n']).to_string())
            } else {
                secrets::import::prompt_passphrase(&format!("Value for {key}: "))?
            };
            secrets::vault::cache_unlocked_key(&vf.project_id, dk);
            secrets::vault::set_key_profile(&vf.project_id, profile.as_deref(), &key, val)?;
            secrets::vault::lock_all();
            println!("Updated {key} in '{}'.", vf.name);
            Ok(())
        }
        SecretsCmd::Rm { project, key, profile } => {
            let vf = secrets::run::resolve_project(Some(&project))?;
            let dk = cli_unlock(&vf)?;
            secrets::vault::cache_unlocked_key(&vf.project_id, dk);
            secrets::vault::delete_key_profile(&vf.project_id, profile.as_deref(), &key)?;
            secrets::vault::lock_all();
            println!("Removed {key} from '{}'.", vf.name);
            Ok(())
        }
        SecretsCmd::Lock => {
            secrets::vault::lock_all();
            println!("Vault keys cleared.");
            Ok(())
        }
        SecretsCmd::Recovery { project, clear } => {
            let vf = secrets::run::resolve_project(Some(&project))?;
            if clear {
                secrets::vault::clear_recovery(&vf.project_id)?;
                println!("Removed recovery key from '{}'.", vf.name);
            } else {
                let pass = if vf.mode == secrets::vault::VaultMode::Strict {
                    Some(secrets::import::prompt_passphrase(&format!("Passphrase for '{}': ", vf.name))?)
                } else {
                    None
                };
                let phrase = secrets::vault::set_recovery(&vf.project_id, pass)?;
                println!("Recovery phrase for '{}' (shown ONCE — store this offline):", vf.name);
                println!("\n  {}\n", phrase.as_str());
            }
            Ok(())
        }
        SecretsCmd::Export { file, project } => {
            let names = secrets::vault::export_backup(&file, project.as_deref())?;
            println!("Exported {} project(s) to {}: {}", names.len(), file.display(), names.join(", "));
            Ok(())
        }
        SecretsCmd::ImportBackup { file, replace } => {
            let infos = secrets::vault::inspect_backup(&file)?;
            let mut phrases = HashMap::new();
            let mut strict_passes = HashMap::new();
            for info in infos {
                let phrase = secrets::import::prompt_passphrase(&format!("Recovery phrase for '{}': ", info.name))?;
                phrases.insert(info.project_id.clone(), phrase);
                if info.mode == secrets::vault::VaultMode::Strict {
                    let p1 = secrets::import::prompt_passphrase(&format!("Strict passphrase for '{}' on this PC: ", info.name))?;
                    let p2 = secrets::import::prompt_passphrase("Confirm passphrase: ")?;
                    anyhow::ensure!(p1.as_str() == p2.as_str(), "passphrases did not match");
                    strict_passes.insert(info.project_id, p1);
                }
            }
            let names = secrets::vault::import_backup(&file, &phrases, &strict_passes, replace)?;
            println!("Imported {} project(s): {}", names.len(), names.join(", "));
            Ok(())
        }
    }
}

fn handle_uninstall(keep_data: bool, restore_env: bool, yes: bool) -> anyhow::Result<()> {
    let opts = uninstall::UninstallOpts { keep_data, restore_env, yes };
    let preview = uninstall::plan(&opts)?;
    if !yes {
        println!("ClickGuard uninstall plan:");
        for s in &preview.steps {
            println!("  [{:<4}] {}: {}", s.status, s.name, s.detail);
        }
        print!("\nType YES to remove ClickGuard's changes: ");
        std::io::stdout().flush()?;
        let mut ans = String::new();
        std::io::stdin().read_line(&mut ans)?;
        if ans.trim() != "YES" {
            println!("Cancelled.");
            return Ok(());
        }
    }
    let results = uninstall::run(&uninstall::UninstallOpts { keep_data, restore_env, yes: true })?;
    for s in results {
        println!("[{:<4}] {}: {}", s.status, s.name, s.detail);
    }
    Ok(())
}
