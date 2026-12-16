use clap::{Parser, Subcommand};
use clickguard::rules::{self, Severity};
use clickguard::{clean, defender, firewall, guard, harden, intel, net, scan, store, tamper, tripwire};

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
    /// Alerts correlated into incidents (last 14 days)
    Incidents,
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
    /// Undo `harden` (PowerShell logging is kept unless --logging is given)
    Unharden {
        #[arg(long)]
        logging: bool,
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
        }),
        Cmd::Net { seconds, all } => {
            guard::start(guard::Config { clipboard: false, process: false, network: true, autoblock: false, tripwire: false, kill: false })?;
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
        Cmd::Incidents => clickguard::incidents::command(),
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
                // conhost --headless keeps the guard running without a console window.
                Some(format!("conhost.exe --headless \"{}\" watch", exe.display()))
            } else {
                None
            };
            harden::print_steps(&harden::apply(all || run_dialog, all || logging, auto_cmd));
            Ok(())
        }
        Cmd::Unharden { logging } => {
            harden::print_steps(&harden::revert(true, logging, true));
            Ok(())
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
