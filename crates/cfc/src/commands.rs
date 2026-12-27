//! The command line: its clap definition, parsing, exit codes and the
//! dispatch to each subcommand.

use crate::error::{self, CliResult};
use crate::output::{self, OutputFormat};
use crate::{blocked, confinement, events, humantime, inbound, live, prompts, rules, status};
use anyhow::Context;
use cfc_client::Client;
use clap::{CommandFactory, Parser, Subcommand};
use std::io::Write;
use std::path::PathBuf;

const LONG_ABOUT: &str = "\
Control the Colony Firewall daemon.

Exit codes:
  0  success
  1  runtime or RPC error (including an ambiguous rule reference, and an
     answer of no)
  2  usage error (bad or missing flags or arguments)
  3  not found (no rule, blocked program or listening program matches the
     given id, id prefix, name or port)
  4  daemon unreachable (not running, stale socket, or no socket permission)

Anywhere a rule id is accepted you may also pass a unique id prefix or the
rule's name.

Changing the firewall (adding, editing, removing or importing rules, pause and
resume, answering prompts, settling a blocked program, switching the filtering
of incoming connections) needs root: run cfc with sudo, or use the Colony
Firewall app or tray. As a regular user cfc is read-only and the daemon answers
a change with the reason it refused it (exit 1).";

#[derive(Debug, Parser)]
#[command(
    name = "cfc",
    version,
    about = "Control the Colony Firewall daemon",
    long_about = LONG_ABOUT
)]
struct Cli {
    #[arg(long, global = true, default_value = cfc_proto::DEFAULT_SOCKET_PATH)]
    socket: PathBuf,

    /// Output format. `json` is machine-readable; streaming commands emit
    /// NDJSON (one object per line).
    #[arg(short = 'o', long, value_enum, global = true)]
    output: Option<OutputFormat>,

    /// Shorthand for `--output json`.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    cmd: Command,
}

impl Cli {
    fn format(&self) -> OutputFormat {
        if self.json {
            OutputFormat::Json
        } else {
            self.output.unwrap_or(OutputFormat::Human)
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Launch or stop an explicitly confined application tree (administrator only).
    Applications {
        #[command(subcommand)]
        cmd: ApplicationsCmd,
    },
    /// Show daemon status.
    Status,
    /// Rules CRUD (changes need sudo).
    Rules {
        #[command(subcommand)]
        cmd: RulesCmd,
    },
    /// Answer connection prompts from this terminal (needs sudo).
    ///
    /// Without a subscriber the daemon applies its no-UI action to every
    /// prompt, so this is how a headless machine gets a say: run it as
    /// `sudo cfc prompts`. As a regular user the daemon neither counts it as
    /// a UI nor accepts its answers: it still asks, and the first refused
    /// answer turns the session into a watcher. An answer that cannot reach
    /// the daemon, for example during a restart, is reported and the
    /// session goes on.
    ///
    /// One prompt stands for one program: connections it opens while the
    /// prompt waits are held behind it, and the prompt says how many.
    ///
    /// Keys: a=allow, d=deny, r=reject, b=block for now, s=skip (let it time
    /// out), q=quit. After a, d or r comes a duration (1=once, 2=until
    /// restart, 3=always) and, for the last two, a scope (1=this app + port,
    /// 2=this app, 3=this destination). "Once" writes no rule and covers the
    /// connection shown; what no rule decides among the others is asked
    /// about next. "Block for now" refuses everything that waits and raises
    /// no prompt about the program for the daemon's quiet period
    /// (`cfc status` shows it); `cfc blocked` lists such programs. When the
    /// daemon cannot tell which program asks, both the prompt and "block for
    /// now" are about one destination, and `cfc blocked` does not list it.
    ///
    /// When another machine connects to a program here, the prompt says who
    /// connects and to which port. After a comes who is let in: 1=this
    /// connection only, 2=the local network (Wi-Fi or cable, without VPNs, and
    /// the virtual machines and containers of this computer), 3=anywhere. The
    /// last two store a rule for the program on all its ports,
    /// or for the port when no rule can name the program. After d or r, 3
    /// stores a rule that refuses everybody. What b blocks stays blocked until
    /// the program restarts, and for the quiet period at least. No answer is a
    /// refusal, whatever the policy says about outgoing connections.
    ///
    /// On a terminal each key takes effect immediately, except in the first
    /// second of a prompt that follows a "b" or a prompt that ended by
    /// itself: keys are ignored then, because they may have been meant for
    /// the one before. When stdin is a pipe there is no raw mode, so answers
    /// are read a line at a time and must be confirmed with Enter. They are
    /// for outgoing connections only: incoming ones are asked about on a
    /// terminal, for the keys and for the screen.
    ///
    /// With --json no questions are asked: prompts are printed as NDJSON and
    /// only --auto-allow / --auto-deny answer them. Without those, a line
    /// with "event":"updated" repeats a prompt that more connections joined,
    /// and one with "event":"resolved" says a prompt is over.
    ///
    /// --auto-allow, --auto-deny and --json never answer about an incoming
    /// connection and are not asked: with nobody else to ask, it is refused.
    Prompts(prompts::PromptArgs),
    /// List the programs refused without a rule, and settle one.
    ///
    /// A program lands here when you chose "block for now", when its prompt
    /// was not answered in time, or when nobody was there to ask. Without a
    /// subcommand the list is printed, last refused first: a regular user
    /// sees its own programs, root sees all. The list lives in the daemon's
    /// memory and is empty after a restart; a program leaves it once a rule
    /// decides it.
    ///
    /// `allow` and `block` store a rule about the whole program, and end its
    /// quiet period and its open prompt. A program marked "block only" cannot
    /// be allowed here: its file could not be identified, so allow its
    /// connections one at a time when it asks.
    ///
    /// An entry marked "in" is about other machines that were refused here.
    /// System services are among them, which are never asked about. Allowing
    /// one takes `--from local` or `--from anywhere`. Where the list says "by
    /// port", the rule is about that port, whatever program listens there.
    Blocked {
        #[command(subcommand)]
        cmd: Option<blocked::BlockedCmd>,
    },
    /// Show what other machines can reach here, and switch the filtering of
    /// incoming connections.
    ///
    /// Without a subcommand: whether they are filtered, as the kernel says,
    /// what listens for other machines and whom your rules let in, who is
    /// connected now, and what stays open without a rule. A regular user sees
    /// its own programs in full, services by name, and of another person's
    /// programs the ports only.
    Inbound {
        #[command(subcommand)]
        cmd: Option<inbound::InboundCmd>,
    },
    /// Stream live connections to the terminal.
    Live {
        /// Reconnect automatically when the daemon restarts. Without it,
        /// losing the stream is an error (exit 1).
        #[arg(short, long)]
        follow: bool,

        #[command(flatten)]
        filters: live::LiveFilters,
    },
    /// Query the persisted verdict log ("what did this app contact?", and who
    /// connected to it).
    Log(events::LogArgs),
    /// Stop asking for a while (needs sudo; the app and tray ask for an
    /// administrator password instead).
    ///
    /// Outgoing connections that no rule decides go through meanwhile. Your
    /// rules still apply, and a pause opens nothing to other machines.
    Pause {
        /// How long to stay paused, e.g. 30m, 2h, at least 1s. Omitted
        /// means the daemon's configured default; the daemon clamps the
        /// maximum.
        #[arg(long = "for", value_name = "DURATION", value_parser = pause_duration)]
        duration: Option<std::time::Duration>,
    },
    /// Resume normal filtering immediately (needs sudo).
    Resume,
    /// Print a shell completion script.
    #[command(hide = true)]
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Print the roff man page to stdout.
    #[command(hide = true)]
    Man {
        /// Write one page per (sub)command into this directory instead:
        /// cfc.1, cfc-rules.1, cfc-rules-list.1, ... This is what the
        /// SUBCOMMANDS cross references in cfc.1 point at.
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
    },
}

/// `--for`: zero is a usage error, because on the wire 0 asks for the
/// daemon's default pause, which an explicit `--for 0` must not become.
fn pause_duration(input: &str) -> Result<std::time::Duration, String> {
    let duration = humantime::parse_duration(input)?;
    if duration.is_zero() {
        return Err("must be at least 1s; omit --for for the daemon's default".into());
    }
    Ok(duration)
}

#[derive(Debug, Subcommand)]
enum RulesCmd {
    /// List all persistent rules.
    List,
    /// Show every field of one rule.
    Show { id: String },
    /// Delete a rule (needs sudo).
    Remove { id: String },
    /// Flip a rule's enabled state (needs sudo).
    Toggle { id: String },
    /// Enable a rule (idempotent; needs sudo).
    Enable { id: String },
    /// Disable a rule (idempotent; needs sudo).
    Disable { id: String },
    /// Add a new rule (needs sudo).
    Add(rules::AddArgs),
    /// Export all rules as JSON to stdout.
    Export {
        /// Write to a file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Import rules from a JSON file, or stdin if omitted (needs sudo).
    Import {
        /// File to read; reads stdin if omitted.
        file: Option<PathBuf>,
        /// Replace mode: make the rule set match the source in one atomic batch. Every source rule must validate before anything changes.
        #[arg(long)]
        replace: bool,
    },
    /// Import rules from an opensnitch rules directory or single JSON file (needs sudo).
    ///
    /// Rules with no faithful equivalent here (hostnames, regexps, unknown
    /// operands) cannot be converted. By default one of them stops the import
    /// before anything changes, because dropping a narrow deny while importing
    /// a broad allow imports a wider policy than the source.
    ImportOpensnitch {
        /// Path to opensnitch rules dir (e.g. /etc/opensnitchd/rules) or a single .json.
        path: PathBuf,
        /// Replace mode: make the rule set match the source in one atomic batch. Every source rule must validate before anything changes.
        #[arg(long)]
        replace: bool,
        /// Import the rules that convert and skip, with a reason, those that do not.
        #[arg(long, conflicts_with = "replace")]
        skip_unconvertible: bool,
    },
    /// Install a small set of sensible starter rules (needs sudo): system DNS, NTP
    /// (timesyncd/chrony), DHCP clients (dhcpcd/NetworkManager/networkd),
    /// package managers (pacman, paru, dnf, apt), the SSH client, and the
    /// answers of avahi-daemon for .local names.
    BootstrapDefaults {
        /// List what would be installed without writing anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Install or remove a named set of allow rules (needs sudo).
    ///
    /// Every outbound rule in a bundle names an executable - there is no way
    /// to write "allow tcp/443" here, because a payload phoning home uses 443
    /// exactly like a browser does and a port-shaped rule cannot tell them
    /// apart. Inbound entries name a port and a private network instead: a
    /// port opened by its number stays open while the daemon is down, which is
    /// what SSH needs, and keeps working when another program takes over the
    /// service. An inbound entry without a port is refused.
    ///
    /// Entries whose program is not installed on this machine are skipped and
    /// reported, so "4 added, 3 skipped" is a normal outcome.
    Bundle {
        #[command(subcommand)]
        cmd: BundleCmd,
    },
}

#[derive(Subcommand, Debug)]
enum BundleCmd {
    /// Show the bundles, how many of their entries apply here, and how many
    /// are already installed.
    List,
    /// Install a bundle's rules.
    Add {
        /// Bundle name (see `cfc rules bundle list`).
        name: String,
        /// Show what would be installed without writing anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove the rules a bundle installed.
    ///
    /// Matches the ids the bundle gave its rules, never a name or a prefix,
    /// so a rule you wrote yourself is never caught by it. Rules seeded
    /// before 0.7.0 are removed only while identical to what the entry
    /// installs now or installed then.
    /// A bundle rule you edited into a deny or reject is kept.
    Remove {
        /// Bundle name (see `cfc rules bundle list`).
        name: String,
        /// Show what would be removed without deleting anything.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ApplicationsCmd {
    /// Start a fresh headless application with no network permission by default.
    Run {
        /// Administrator-owned runtime containing only sealed directories and regular files.
        #[arg(long)]
        runtime: PathBuf,
        /// Authorize an exact numeric peer IP across TCP/UDP ports for the whole tree.
        /// Ordinary CFC rules remain an additional restriction on new flows.
        #[arg(long = "allow", value_name = "IP")]
        allow: Vec<std::net::IpAddr>,
        /// Absolute executable inside the runtime, followed by its arguments.
        #[arg(last = true, required = true, num_args = 1..)]
        command: Vec<String>,
    },
    /// Stop every process in a confined tree before releasing its permissions.
    Stop { id: String },
}

#[tokio::main]
pub async fn cli_main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    // Parsing is handled by hand so the usage exit code is part of the
    // documented contract rather than a clap default that could drift.
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            // `--help` / `--version` are successes printed to stdout.
            std::process::exit(if e.use_stderr() {
                error::EXIT_USAGE
            } else {
                error::EXIT_OK
            });
        }
    };
    let code = match run(cli).await {
        Ok(()) => error::EXIT_OK,
        Err(e) => {
            eprintln!("cfc: {}", output::terminal_safe(&e.to_string()));
            e.exit_code()
        }
    };
    // stdout is block-buffered when piped; process::exit skips the
    // destructors that would otherwise flush it.
    let _ = std::io::stdout().flush();
    std::process::exit(code);
}

async fn run(cli: Cli) -> CliResult {
    let format = cli.format();
    let socket = cli.socket;

    match cli.cmd {
        Command::Applications { cmd } => confinement::run(cmd, format).await.map_err(Into::into),
        // Commands that must work with no daemon at all (packaging, docs).
        Command::Completions { shell } => {
            let mut cmd = Cli::command();
            let bin = cmd.get_name().to_string();
            clap_complete::generate(shell, &mut cmd, bin, &mut std::io::stdout());
            Ok(())
        }
        Command::Man { dir } => match dir {
            Some(dir) => {
                std::fs::create_dir_all(&dir)
                    .with_context(|| format!("creating {}", dir.display()))?;
                clap_mangen::generate_to(Cli::command(), &dir)
                    .with_context(|| format!("writing man pages to {}", dir.display()))?;
                Ok(())
            }
            None => {
                let man = clap_mangen::Man::new(Cli::command());
                man.render(&mut std::io::stdout())
                    .context("rendering the man page")?;
                Ok(())
            }
        },
        // `live --follow` owns its own (re)connection, so it must not fail
        // just because the daemon is not up yet.
        Command::Live {
            follow: true,
            filters,
        } => live::run_follow(&socket, filters, format).await,
        // The daemon may take 10 s to read the program's file and 10 s more
        // to write the rule: past the ordinary 5 s deadline, a rule it did
        // store would be reported as a failure. So would a rule that it
        // removes, or refuses to, once the kernel has answered.
        // Naming what listens can take the daemon longer than 5 s as well, and
        // the switch waits for systemd.
        cmd @ (Command::Blocked { cmd: Some(_) }
        | Command::Inbound { .. }
        | Command::Prompts(_)
        | Command::Rules {
            cmd:
                RulesCmd::Add(_)
                | RulesCmd::Remove { .. }
                | RulesCmd::Toggle { .. }
                | RulesCmd::Enable { .. }
                | RulesCmd::Disable { .. }
                | RulesCmd::Import { .. }
                | RulesCmd::ImportOpensnitch { .. }
                | RulesCmd::Bundle { .. }
                | RulesCmd::BootstrapDefaults { .. },
        }) => {
            let mut client = Client::connect_interactive(&socket).await?;
            dispatch(cmd, &mut client, &socket, format).await
        }
        cmd => {
            let mut client = Client::connect(&socket).await?;
            dispatch(cmd, &mut client, &socket, format).await
        }
    }
}

async fn dispatch(
    cmd: Command,
    client: &mut Client,
    socket: &std::path::Path,
    format: OutputFormat,
) -> CliResult {
    let client = &mut *client;
    match cmd {
        Command::Status => status::cmd_status(client, format).await,
        Command::Rules { cmd } => match cmd {
            RulesCmd::List => rules::list(client, format).await,
            RulesCmd::Show { id } => rules::show(client, &id, format).await,
            RulesCmd::Remove { id } => rules::remove(client, &id, format).await,
            RulesCmd::Toggle { id } => rules::set_enabled(client, &id, None, format).await,
            RulesCmd::Enable { id } => rules::set_enabled(client, &id, Some(true), format).await,
            RulesCmd::Disable { id } => rules::set_enabled(client, &id, Some(false), format).await,
            RulesCmd::Add(args) => rules::add(client, args, format).await,
            RulesCmd::Export { out } => rules::export(client, out).await,
            RulesCmd::Import { file, replace } => {
                rules::import(client, file, replace, format).await
            }
            RulesCmd::ImportOpensnitch {
                path,
                replace,
                skip_unconvertible,
            } => rules::import_opensnitch(client, path, replace, skip_unconvertible, format).await,
            RulesCmd::Bundle { cmd } => match cmd {
                BundleCmd::List => rules::bundle_list(client, format).await,
                BundleCmd::Add { name, dry_run } => {
                    rules::bundle_add(client, &name, dry_run, format).await
                }
                BundleCmd::Remove { name, dry_run } => {
                    rules::bundle_remove(client, &name, dry_run, format).await
                }
            },
            RulesCmd::BootstrapDefaults { dry_run } => {
                rules::bootstrap_defaults(client, dry_run, format).await
            }
        },
        Command::Prompts(args) => prompts::run(socket, client, args, format).await,
        Command::Blocked { cmd: None } => blocked::list(client, format).await,
        Command::Blocked { cmd: Some(cmd) } => blocked::decide(client, cmd, format).await,
        Command::Inbound { cmd: None } => inbound::show(client, format).await,
        Command::Inbound { cmd: Some(cmd) } => inbound::switch(client, cmd, format).await,
        Command::Live { filters, .. } => live::run_once(client, filters, format).await,
        Command::Log(args) => events::run(client, args, format).await,
        Command::Pause { duration } => status::cmd_pause(client, duration, format).await,
        Command::Resume => status::cmd_resume(client, format).await,
        Command::Applications { .. } | Command::Completions { .. } | Command::Man { .. } => {
            unreachable!("handled by run()")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn clap_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn json_is_a_shorthand_for_output_json() {
        let cli = Cli::parse_from(["cfc", "--json", "status"]);
        assert!(cli.format().is_json());
        let cli = Cli::parse_from(["cfc", "-o", "json", "status"]);
        assert!(cli.format().is_json());
        let cli = Cli::parse_from(["cfc", "status"]);
        assert!(!cli.format().is_json());
        // --json wins over an explicit human, so `--json` always means JSON.
        let cli = Cli::parse_from(["cfc", "-o", "human", "--json", "status"]);
        assert!(cli.format().is_json());
    }

    #[test]
    fn global_flags_work_after_the_subcommand() {
        let cli = Cli::parse_from(["cfc", "rules", "list", "--json", "--socket", "/tmp/x.sock"]);
        assert!(cli.format().is_json());
        assert_eq!(cli.socket, PathBuf::from("/tmp/x.sock"));
    }

    #[test]
    fn confined_payload_arguments_cannot_become_launcher_permissions() {
        let cli = Cli::try_parse_from([
            "cfc",
            "applications",
            "run",
            "--runtime",
            "/sealed/runtime",
            "--",
            "/app/program",
            "--allow",
            "203.0.113.7",
            "--json",
        ])
        .unwrap();
        assert!(!cli.format().is_json());
        match cli.cmd {
            Command::Applications {
                cmd: ApplicationsCmd::Run { allow, command, .. },
            } => {
                assert!(allow.is_empty());
                assert_eq!(
                    command,
                    ["/app/program", "--allow", "203.0.113.7", "--json"]
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(Cli::try_parse_from([
            "cfc",
            "applications",
            "run",
            "--runtime",
            "/sealed/runtime",
            "--allow",
            "example.com",
            "--",
            "/app/program",
        ])
        .is_err());
    }

    #[test]
    fn socket_defaults_to_the_shared_constant() {
        let cli = Cli::parse_from(["cfc", "status"]);
        assert_eq!(cli.socket, PathBuf::from(cfc_proto::DEFAULT_SOCKET_PATH));
    }

    #[test]
    fn pause_for_accepts_humantime() {
        let cli = Cli::parse_from(["cfc", "pause", "--for", "30m"]);
        match cli.cmd {
            Command::Pause { duration } => {
                assert_eq!(duration, Some(std::time::Duration::from_secs(1800)))
            }
            other => panic!("expected pause, got {other:?}"),
        }
        assert!(Cli::try_parse_from(["cfc", "pause", "--for", "banana"]).is_err());
    }

    // 0 on the wire means "the daemon's default", up to 24 hours without prompts.
    #[test]
    fn pause_for_zero_is_a_usage_error() {
        for zero in ["0", "0s", "0m", "0h0s"] {
            let error = Cli::try_parse_from(["cfc", "pause", "--for", zero]).unwrap_err();
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{zero}"
            );
        }
        assert!(Cli::try_parse_from(["cfc", "pause", "--for", "1s"]).is_ok());
    }

    #[test]
    fn blocked_lists_without_a_subcommand_and_takes_one_lifetime() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(["cfc", "blocked"].iter().chain(args)).map(|cli| cli.cmd)
        };
        assert!(matches!(parse(&[]), Ok(Command::Blocked { cmd: None })));
        for good in [
            &["allow", "1f0a"][..],
            &["block", "1f0a", "--for", "2h"],
            &["allow", "1f0a", "--duration", "until-restart"],
            &["allow", "1f0a", "--from", "local"],
            &["allow", "1f0a", "--from", "anywhere", "--for", "2h"],
        ] {
            assert!(parse(good).is_ok(), "{good:?}");
        }
        for bad in [
            &["allow"][..],
            &["allow", "1f0a", "--for", "0"],
            &["allow", "1f0a", "--for", "31d"],
            &["allow", "1f0a", "--duration", "once"],
            &["block", "1f0a", "--duration", "always", "--for", "1h"],
            &["allow", "1f0a", "--from", "192.168.1.0/24"],
            // A refusal is for everybody.
            &["block", "1f0a", "--from", "local"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn inbound_takes_what_stays_open_by_port_or_by_name() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(["cfc", "inbound"].iter().chain(args)).map(|cli| cli.cmd)
        };
        assert!(matches!(parse(&[]), Ok(Command::Inbound { cmd: None })));
        for good in [
            &["on"][..],
            &["on", "--keep", "22", "--keep", "jellyfin=anywhere", "--yes"],
            &["on", "--no-default-keep", "--accept-loss", "ssh-22", "-y"],
            &["off"],
        ] {
            assert!(parse(good).is_ok(), "{good:?}");
        }
        for bad in [
            &["on", "--keep", "0"][..],
            &["on", "--keep", "99999"],
            &["on", "--keep", "22=everybody"],
            &["on", "--keep", "=local"],
            &["on", "--keep", ""],
            &["off", "--keep", "22"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    // Packaging generates both from the clap definition.
    #[test]
    fn man_page_and_completions_know_the_blocked_command() {
        let mut man = Vec::new();
        clap_mangen::Man::new(Cli::command())
            .render(&mut man)
            .unwrap();
        assert!(String::from_utf8(man).unwrap().contains("cfc\\-blocked(1)"));
        let mut script = Vec::new();
        clap_complete::generate(
            clap_complete::Shell::Bash,
            &mut Cli::command(),
            "cfc",
            &mut script,
        );
        assert!(String::from_utf8(script)
            .unwrap()
            .contains("cfc__subcmd__blocked__subcmd__allow"));
    }

    #[test]
    fn auto_allow_and_auto_deny_are_mutually_exclusive() {
        assert!(Cli::try_parse_from(["cfc", "prompts", "--auto-deny", "--auto-allow"]).is_err());
        assert!(Cli::try_parse_from(["cfc", "prompts", "--auto-deny"]).is_ok());
    }

    #[test]
    fn exit_code_contract_is_documented_in_the_long_help() {
        for line in [
            "0  success",
            "1  runtime",
            "2  usage",
            "3  not found",
            "4  daemon unreachable",
        ] {
            assert!(LONG_ABOUT.contains(line), "missing {line:?} from --help");
        }
    }
}
