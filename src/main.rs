use clap::{Parser, Subcommand};
use clickguard::rules::{self, Severity};
use clickguard::{clean, defender, guard, harden, scan, store};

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
    },
    /// Scan this PC for traces of a past ClickFix infection
    Scan {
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
        Cmd::Watch { no_kill, no_clipboard, no_process } => watch(!no_kill, !no_clipboard, !no_process),
        Cmd::Scan { json } => std::process::exit(scan::run(json)?),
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

fn watch(kill: bool, clip: bool, procs: bool) -> anyhow::Result<()> {
    anyhow::ensure!(clip || procs, "both guards disabled; nothing to do");
    guard::start(clip, procs, kill)?;
    eprintln!(
        "ClickGuard running — clipboard guard: {}, process guard: {} (kill: {}). Log: {}",
        on(clip),
        on(procs),
        on(kill),
        store::data_dir().join("events.jsonl").display()
    );
    loop {
        std::thread::park();
    }
}

fn on(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}
