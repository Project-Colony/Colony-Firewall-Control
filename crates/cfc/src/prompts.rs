//! `cfc prompts`: answer connection prompts from a terminal.
//!
//! Without this, a headless box has no subscriber at all and the daemon
//! short-circuits every prompt to its `no_ui_action`. With it, ssh is a
//! first-class front-end for the firewall.

use crate::blocked::{targets_json, TargetJson};
use crate::error::{CliError, CliResult};
use crate::humantime;
use crate::inbound;
use crate::output::{self, opt, OutputFormat};
use crate::tty::{self, Key, RawMode};
use anyhow::Context;
use cfc_client::incoming::{is_by_port, is_inbound};
use cfc_client::{convert, proto, Client, ClientError, StreamItem};
use futures::{Stream, StreamExt};
use owo_colors::{OwoColorize, Stream::Stdout};
use std::collections::{HashSet, VecDeque};
use std::io::{IsTerminal, Write};
use std::path::Path;
use tokio::sync::mpsc::UnboundedReceiver;

#[derive(Debug, clap::Args)]
pub struct PromptArgs {
    /// Answer every prompt raised from now on with deny, no questions asked.
    /// For scripts and headless boxes that want a hard default without a GUI.
    #[arg(long, conflicts_with = "auto_allow")]
    pub auto_deny: bool,

    /// Answer every prompt raised from now on with allow. Dangerous; useful
    /// for a bounded window (e.g. during an install) or in tests.
    #[arg(long)]
    pub auto_allow: bool,

    /// Exit after this many prompts. A prompt whose answer could not reach
    /// the daemon does not count, nor does one that --auto-* leaves alone
    /// because it was raised before the command started and no connection
    /// has joined it since. 0 means run until interrupted.
    #[arg(long, default_value_t = 0)]
    pub count: u32,
}

impl PromptArgs {
    fn auto(&self) -> Option<proto::Action> {
        if self.auto_deny {
            Some(proto::Action::Deny)
        } else if self.auto_allow {
            Some(proto::Action::Allow)
        } else {
            None
        }
    }
}

/// Which flows a persisted rule should cover. Mirrors the GUI's buttons so
/// the two front-ends create the same rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// This executable talking to this port over this protocol.
    ExeAndPort,
    /// This executable, anywhere.
    Exe,
    /// This numeric endpoint IP, from any executable.
    Destination,
}

/// Builds the rule scope for a prompt, or `None` when the event lacks the
/// fields that scope needs (an unattributed process has no exe to pin).
///
/// The exe test is [`convert::exe_is_rule_scopable`] - the same predicate the
/// GUI and the tray use - not a bare emptiness check. An unattributed process
/// arrives with the non-empty `<unknown>` placeholder as its exe, and this
/// function used to pin that string into the rule: the doc above promised
/// `None`, the daemon persisted the rule, the CLI reported success, and the
/// rule could never fire because the matcher refuses the placeholder. The
/// user was told a standing allow existed while the prompts kept coming.
pub fn build_scope(
    scope: Scope,
    process: Option<&proto::ProcessInfo>,
    conn: Option<&proto::ConnectionInfo>,
) -> Option<proto::RuleScope> {
    let scopable_exe =
        |p: &proto::ProcessInfo| convert::exe_is_rule_scopable(&p.exe).then(|| p.exe.clone());
    let mut out = proto::RuleScope::default();
    match scope {
        Scope::Exe => {
            out.exe_path = process.and_then(scopable_exe)?;
        }
        Scope::ExeAndPort => {
            let exe = process.and_then(scopable_exe)?;
            let c = conn?;
            out.exe_path = exe;
            out.dst_port = c.dst_port;
            out.has_dst_port = true;
            out.protocol = c.protocol;
            out.has_protocol = true;
        }
        Scope::Destination => {
            let c = conn?;
            let ip = c.dst_ip.parse::<std::net::IpAddr>().ok()?;
            out.dst_net = ipnet::IpNet::from(ip).to_string();
        }
    }
    Some(out)
}

/// What the daemon does by itself when nobody answers. No policy lets an
/// incoming connection in.
fn on_timeout(ev: &proto::PromptEvent, status: &proto::StatusResponse) -> &'static str {
    if !is_inbound(ev) {
        return convert::action_label(status.timeout_action);
    }
    let inbound = status.inbound.as_ref();
    let rejects = inbound.is_some_and(|i| i.unmatched_action() == proto::Action::Reject);
    if rejects {
        "reject"
    } else {
        "deny"
    }
}

#[derive(Debug, serde::Serialize)]
struct PromptJson<'a> {
    /// "updated" when the line repeats a prompt that more connections joined.
    #[serde(skip_serializing_if = "Option::is_none")]
    event: Option<&'a str>,
    prompt_id: &'a str,
    deadline_unix_ms: i64,
    /// "in" when another machine connects to the program.
    direction: Option<&'a str>,
    protocol: Option<&'a str>,
    exe: Option<&'a str>,
    pid: Option<u32>,
    uid: Option<u32>,
    cmdline: Option<String>,
    sha256: Option<&'a str>,
    /// Owning package as "<name> <version>", null when none/unknown.
    package: Option<&'a str>,
    /// One of "verified" | "modified" | "unpackaged" | "unknown".
    provenance: Option<&'a str>,
    /// The systemd service of a program that receives a connection.
    service: Option<&'a str>,
    src_ip: Option<&'a str>,
    src_port: u32,
    /// Whether `src_ip` is on the local network, for an incoming connection.
    peer_is_local: Option<bool>,
    /// The same: it is a container or a virtual machine on this computer.
    peer_is_guest: Option<bool>,
    dst_ip: Option<&'a str>,
    dst_port: u32,
    dst_host: Option<&'a str>,
    binds_to_hash: bool,
    /// A rule that may apply but could not be decided because the program
    /// is only partly identified; null when no rule is about the flow.
    undecided_rule_id: Option<&'a str>,
    /// Distinct connections that asked, the one above included; 0 when the
    /// daemon asks per destination.
    waiting_connections: u32,
    /// Where the others were going, newest first, at most 5.
    other_targets: Vec<TargetJson<'a>>,
    process_count: u32,
    command_lines: &'a [String],
    last_joined_unix_ms: i64,
    cannot_allow_program: bool,
    cannot_block_program: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    verdict: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accepted: Option<bool>,
}

fn to_json<'a>(
    ev: &'a proto::PromptEvent,
    verdict: Option<&'a str>,
    accepted: Option<bool>,
) -> PromptJson<'a> {
    let proc = ev.process.as_ref();
    let conn = ev.connection.as_ref();
    let peer = conn.filter(|_| is_inbound(ev));
    PromptJson {
        event: None,
        prompt_id: &ev.prompt_id,
        deadline_unix_ms: ev.deadline_unix_ms,
        direction: conn.map(|c| convert::direction_label(c.direction)),
        protocol: conn.map(|c| convert::protocol_label(c.protocol)),
        exe: proc.and_then(|p| opt(&p.exe)),
        pid: proc.map(|p| p.pid),
        uid: proc.and_then(|p| p.uid),
        cmdline: proc
            .filter(|p| !p.cmdline.is_empty())
            .map(|p| p.cmdline.join(" ")),
        sha256: proc.and_then(|p| opt(&p.sha256)),
        package: proc.and_then(|p| opt(&p.package)),
        provenance: proc.map(|p| convert::provenance_token(p.provenance)),
        service: proc.and_then(|p| opt(&p.service)),
        src_ip: conn.and_then(|c| opt(&c.src_ip)),
        src_port: conn.map(|c| c.src_port).unwrap_or(0),
        peer_is_local: peer.map(|c| c.peer_is_local),
        peer_is_guest: peer.map(|c| c.peer_is_guest),
        dst_ip: conn.and_then(|c| opt(&c.dst_ip)),
        dst_port: conn.map(|c| c.dst_port).unwrap_or(0),
        dst_host: conn.and_then(|c| opt(&c.dst_host)),
        binds_to_hash: ev.binds_to_hash,
        undecided_rule_id: opt(&ev.undecided_rule_id),
        waiting_connections: ev.waiting_connections,
        other_targets: targets_json(&ev.other_targets, is_inbound(ev)),
        process_count: ev.process_count,
        command_lines: &ev.command_lines,
        last_joined_unix_ms: ev.last_joined_unix_ms,
        cannot_allow_program: ev.cannot_allow_program,
        cannot_block_program: ev.cannot_block_program,
        verdict,
        accepted,
    }
}

/// The human line for a prompt about a flow a rule may cover but could not
/// decide, because the program is only partly identified. A grouped prompt can
/// be answered for the whole program.
fn undecided_line(ev: &proto::PromptEvent) -> Option<String> {
    let covers = if ev.waiting_connections > 0 {
        ""
    } else {
        "; the answer applies to this connection"
    };
    opt(&ev.undecided_rule_id).map(|id| {
        format!(
            "  rule     {} may apply, but the program could not be fully identified{covers}",
            output::terminal_safe(id)
        )
    })
}

/// The human line for what waits behind the connection shown. `None` when
/// nothing else does, and for a daemon that asks per destination.
fn waiting_line(ev: &proto::PromptEvent) -> Option<String> {
    let others = ev.waiting_connections.saturating_sub(1);
    if others == 0 {
        return None;
    }
    let plural = if others == 1 { "" } else { "s" };
    let processes = if ev.process_count > 1 {
        format!(", {} processes", ev.process_count)
    } else {
        String::new()
    };
    Some(format!(
        "  waiting  +{others} other connection{plural}{processes}"
    ))
}

/// The destination line: hostname when known, otherwise the IP, always
/// with the port and protocol.
pub fn describe_destination(conn: Option<&proto::ConnectionInfo>) -> String {
    let Some(c) = conn else {
        return "unknown destination".to_string();
    };
    let proto_label = convert::protocol_label(c.protocol);
    if c.dst_host.is_empty() {
        format!(
            "{proto_label} {}:{}",
            output::terminal_safe(&c.dst_ip),
            c.dst_port
        )
    } else {
        format!(
            "{proto_label} {}:{} ({}; {} hostname)",
            output::terminal_safe(&c.dst_host),
            c.dst_port,
            output::terminal_safe(&c.dst_ip),
            if c.dst_host_verified {
                "verified"
            } else {
                "unverified"
            }
        )
    }
}

/// The process line: exe, pid and uid, with "unknown" rather than a
/// misleading uid 0 when the flow could not be attributed.
pub fn describe_process(proc: Option<&proto::ProcessInfo>) -> String {
    match proc {
        None => "unknown process".to_string(),
        Some(p) => {
            let exe = if p.exe.is_empty() {
                "?"
            } else {
                p.exe.as_str()
            };
            format!(
                "{} (pid {}, uid {})",
                output::terminal_safe(exe),
                p.pid,
                convert::uid_label(p.uid)
            )
        }
    }
}

/// First 12 hex characters: enough to eyeball, short enough to read.
pub fn short_sha(sha: &str) -> Option<String> {
    if sha.is_empty() {
        return None;
    }
    Some(sha.chars().take(12).collect())
}

/// Whether the daemon raised `ev` before `started_unix_ms`. It sets a
/// prompt's deadline to the moment it raised it plus `prompt_timeout_secs`.
///
/// shortcut: assumes `prompt_timeout_secs` did not change since the oldest
/// pending prompt was raised. A reload after the command started that
/// shortens it makes the first prompts after it look older than they are,
/// so they are left alone. A reload before the command started that shortens
/// it while older prompts were still pending makes those look newer, so they
/// are answered. Upgrade by sending the raise time in `PromptEvent`.
fn raised_before(ev: &proto::PromptEvent, started_unix_ms: i64, timeout_ms: i64) -> bool {
    ev.deadline_unix_ms - timeout_ms < started_unix_ms
}

/// Whether an unattended run leaves `ev` to whoever was there before it. A
/// program's connections all join its open prompt, so once one opened after
/// the start has joined, leaving the prompt alone would leave that one
/// unanswered too.
fn left_alone(ev: &proto::PromptEvent, started_unix_ms: i64, timeout_ms: i64) -> bool {
    raised_before(ev, started_unix_ms, timeout_ms) && ev.last_joined_unix_ms < started_unix_ms
}

fn secs_left(deadline_unix_ms: i64, now_unix_ms: i64) -> i64 {
    if deadline_unix_ms <= 0 {
        return i64::MAX;
    }
    (deadline_unix_ms - now_unix_ms).div_euclid(1000).max(0)
}

// ---------------------------------------------------------------------------
// The feed
// ---------------------------------------------------------------------------

/// The prompts the daemon sent that still wait for their turn here.
struct Prompts<S> {
    feed: S,
    /// Oldest first, without the one being dealt with.
    open: VecDeque<proto::PromptEvent>,
    /// Prompts --auto-* left alone and prompts whose answer did not reach the
    /// daemon. The next update about one puts it back in `open`.
    unanswered: HashSet<String>,
    connected_once: bool,
    format: OutputFormat,
    /// `--json` without --auto-*: print each update and each end as a line.
    print_changes: bool,
}

/// What an item of the feed did to the prompt being dealt with.
#[derive(Debug, PartialEq, Eq)]
enum Change {
    None,
    Updated,
    /// Answered elsewhere, or timed out.
    Over,
    /// The subscription was replaced, and its end may have been missed. If it
    /// is still open the daemon sends it again.
    Lost,
}

impl<S: Stream<Item = StreamItem<proto::PromptEvent>> + Unpin> Prompts<S> {
    fn file(
        &mut self,
        item: StreamItem<proto::PromptEvent>,
        current: Option<&mut proto::PromptEvent>,
    ) -> CliResult<Change> {
        let ev = match item {
            StreamItem::Connected => {
                if !std::mem::replace(&mut self.connected_once, true) {
                    return Ok(Change::None);
                }
                if !self.format.is_json() {
                    println!("-- reconnected --");
                }
                self.open.clear();
                self.unanswered.clear();
                return Ok(Change::Lost);
            }
            StreamItem::Disconnected(err) => {
                if self.format.is_json() {
                    output::print_ndjson(
                        &serde_json::json!({"event": "disconnected", "error": err.to_string()}),
                    )?;
                } else {
                    eprintln!("-- disconnected: {err} (retrying) --");
                }
                return Ok(Change::None);
            }
            StreamItem::Event(ev) => ev,
        };
        let over = ev.state() == proto::PromptState::Resolved;
        if let Some(current) = current.filter(|c| c.prompt_id == ev.prompt_id) {
            if over {
                return Ok(Change::Over);
            }
            *current = ev;
            return Ok(Change::Updated);
        }
        let waiting = self.open.iter().position(|p| p.prompt_id == ev.prompt_id);
        let unanswered = self.unanswered.remove(&ev.prompt_id);
        match waiting {
            Some(at) if over => {
                self.open.remove(at);
            }
            Some(at) => self.open[at] = ev,
            None if unanswered && !over || ev.state() == proto::PromptState::Open => {
                self.open.push_back(ev)
            }
            None if !self.print_changes => {}
            None if over => output::print_ndjson(
                &serde_json::json!({"event": "resolved", "prompt_id": ev.prompt_id}),
            )?,
            None => output::print_ndjson(&PromptJson {
                event: Some("updated"),
                ..to_json(&ev, None, None)
            })?,
        }
        Ok(Change::None)
    }
}

// ---------------------------------------------------------------------------
// Terminal interaction
// ---------------------------------------------------------------------------

struct Term {
    keys: UnboundedReceiver<u8>,
    /// True when stdin is not a terminal: input arrives a line at a time
    /// and must be confirmed with Enter.
    line_mode: bool,
    /// True when stdout is a terminal and an in-place countdown is useful.
    countdown: bool,
    raw: Option<RawMode>,
    /// The next prompt starts deaf: a key meant for the last one may still be
    /// on its way.
    deafen_next: bool,
    /// Keys are ignored until then (see [`Term::discard_typeahead`]).
    deaf_until: Option<tokio::time::Instant>,
}

/// How long keys are ignored on a prompt that follows one that ended by itself
/// or on `b`: `b` alone blocks a program, and one pressed too late, or twice,
/// would block the next. As long as the app holds its buttons.
const DEAF_FOR: std::time::Duration = std::time::Duration::from_secs(1);

enum Input {
    Key(char),
    TimedOut,
    Interrupted,
    Closed,
    /// The prompt ended before it was answered here.
    Over,
    Lost,
}

/// How one step of an answer ends.
enum Step {
    Key(char),
    /// Without an answer: what became of the prompt.
    End(Handled),
}

/// The signals that must end the session cleanly.
///
/// Raw mode is undone by `Drop`, which only runs if the loop unwinds, so a
/// SIGTERM that killed the process outright would leave the user's shell
/// with no echo. Catching it here keeps the terminal sane either way.
struct Signals {
    int: tokio::signal::unix::Signal,
    term: tokio::signal::unix::Signal,
}

impl Signals {
    fn install() -> anyhow::Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};
        Ok(Self {
            int: signal(SignalKind::interrupt()).context("installing the SIGINT handler")?,
            term: signal(SignalKind::terminate()).context("installing the SIGTERM handler")?,
        })
    }

    async fn wait(&mut self) {
        tokio::select! {
            _ = self.int.recv() => {}
            _ = self.term.recv() => {}
        }
    }
}

impl Term {
    /// Whether somebody reads the question before the answer. Lines from a
    /// pipe or a file were written before: "a", "3" allowed a program to
    /// connect out, always, and would let every address in here.
    fn has_a_reader(&self) -> bool {
        !self.line_mode && self.countdown
    }

    fn open() -> anyhow::Result<Self> {
        let raw = RawMode::enable().context("switching the terminal to raw mode")?;
        Ok(Self {
            keys: tty::spawn_key_reader(),
            line_mode: raw.is_none(),
            // An in-place countdown (`\r`) needs a terminal.
            countdown: std::io::stdout().is_terminal(),
            raw,
            deafen_next: false,
            deaf_until: None,
        })
    }

    /// Drops keys typed while no prompt was on screen, and what is left of
    /// an escape sequence, so they cannot answer a prompt nobody has read
    /// yet. After a prompt that sets `deafen_next`, those of the next second
    /// go too. Line mode keeps them: piped input answers prompts in order.
    fn discard_typeahead(&mut self) {
        if self.line_mode {
            return;
        }
        if std::mem::take(&mut self.deafen_next) {
            self.deaf_until = Some(tokio::time::Instant::now() + DEAF_FOR);
        }
        if let Some(raw) = &self.raw {
            raw.discard_input();
        }
        while self.keys.try_recv().is_ok() {}
    }

    /// Asks one question about `ev` and says what ended it without an answer.
    async fn ask<S: Stream<Item = StreamItem<proto::PromptEvent>> + Unpin>(
        &mut self,
        signals: &mut Signals,
        prompts: &mut Prompts<S>,
        ev: &mut proto::PromptEvent,
        label: &str,
        valid: &[char],
        timeout_action: &str,
    ) -> CliResult<Step> {
        self.announce(label);
        let input = self.choose(signals, prompts, ev, label, valid).await?;
        self.deafen_next = matches!(
            input,
            Input::TimedOut | Input::Over | Input::Lost | Input::Key('b')
        );
        let handled = match input {
            // Escape, which an arrow key also starts, reads as s.
            Input::Key('s') => {
                println!("  skipped (the daemon will apply {timeout_action} at the deadline)");
                Handled::Done
            }
            Input::Key('q') | Input::Interrupted | Input::Closed => Handled::Quit,
            Input::Key(key) => return Ok(Step::Key(key)),
            Input::TimedOut => {
                println!("  expired (daemon applied {timeout_action})");
                Handled::Done
            }
            Input::Over => {
                println!("  closed: answered elsewhere or expired");
                Handled::Done
            }
            Input::Lost => Handled::StillOpen,
        };
        Ok(Step::End(handled))
    }

    /// Waits for one of `valid` keys, redrawing a countdown until the
    /// prompt's deadline passes, and follows the prompt meanwhile.
    async fn choose<S: Stream<Item = StreamItem<proto::PromptEvent>> + Unpin>(
        &mut self,
        signals: &mut Signals,
        prompts: &mut Prompts<S>,
        ev: &mut proto::PromptEvent,
        label: &str,
        valid: &[char],
    ) -> CliResult<Input> {
        let mut pending: Option<char> = None;
        loop {
            let now = chrono::Utc::now().timestamp_millis();
            let left = secs_left(ev.deadline_unix_ms, now);
            // A daemon that groups prompts says when one is over. Its timer
            // stops while the machine sleeps and this clock does not: after a
            // suspend the prompt is still open.
            if left == 0 && ev.waiting_connections == 0 {
                self.clear_line();
                return Ok(Input::TimedOut);
            }
            self.draw(label, left);

            let tick = tokio::time::sleep(std::time::Duration::from_millis(500));
            tokio::select! {
                _ = signals.wait() => {
                    self.clear_line();
                    return Ok(Input::Interrupted);
                }
                _ = tick => continue,
                Some(item) = prompts.feed.next() => {
                    self.clear_line();
                    match prompts.file(item, Some(ev))? {
                        Change::None => {}
                        Change::Updated => {
                            if let Some(line) = waiting_line(ev) {
                                println!("{line}");
                            }
                        }
                        Change::Over if left == 0 => return Ok(Input::TimedOut),
                        Change::Over => return Ok(Input::Over),
                        Change::Lost => return Ok(Input::Lost),
                    }
                }
                byte = self.keys.recv() => {
                    let Some(byte) = byte else {
                        self.clear_line();
                        return Ok(Input::Closed);
                    };
                    if self.deaf_until.is_some_and(|t| tokio::time::Instant::now() < t) {
                        continue;
                    }
                    match tty::classify(byte) {
                        Key::Char(c) if self.line_mode => {
                            // Remember the first character of the line and
                            // act on it when Enter arrives.
                            if pending.is_none() && valid.contains(&c) {
                                pending = Some(c);
                            }
                        }
                        Key::Char(c) => {
                            if valid.contains(&c) {
                                self.clear_line();
                                return Ok(Input::Key(c));
                            }
                        }
                        Key::Enter if self.line_mode => {
                            if let Some(c) = pending.take() {
                                self.clear_line();
                                return Ok(Input::Key(c));
                            }
                        }
                        Key::Escape => {
                            self.clear_line();
                            return Ok(Input::Key('s'));
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn draw(&self, label: &str, secs_left: i64) {
        if !self.countdown {
            return;
        }
        let countdown = if secs_left == i64::MAX {
            String::new()
        } else {
            format!("  [{secs_left}s]")
        };
        print!("\r\x1b[K{label}{countdown} ");
        let _ = std::io::stdout().flush();
    }

    fn clear_line(&self) {
        if self.countdown {
            print!("\r\x1b[K");
            let _ = std::io::stdout().flush();
        }
    }

    /// Prints the one-shot question used in line mode, where there is no
    /// countdown to carry the instructions.
    fn announce(&self, label: &str) {
        if !self.countdown {
            println!("{label}");
        }
    }
}

// ---------------------------------------------------------------------------
// Command
// ---------------------------------------------------------------------------

pub async fn run(
    socket: &Path,
    client: &mut Client,
    args: PromptArgs,
    format: OutputFormat,
) -> CliResult {
    let started_unix_ms = chrono::Utc::now().timestamp_millis();
    // The daemon's own defaults, used to explain what happened when a
    // prompt expires under the user's fingers.
    let status = client.status().await?;
    let prompt_timeout_ms = i64::from(status.prompt_timeout_secs) * 1000;

    let auto = args.auto();
    let interactive = auto.is_none() && !format.is_json();

    let mut term = if interactive {
        Some(Term::open().map_err(CliError::Runtime)?)
    } else {
        None
    };
    let mut signals = Signals::install()?;
    // Only a person lets another machine in, and the daemon holds a connection
    // open for whoever says so. One that only watches would keep it waiting.
    let asks_incoming = term.as_ref().is_some_and(Term::has_a_reader);

    if !format.is_json() {
        match auto {
            Some(a) => println!(
                "answering every new prompt with {} (Ctrl-C to stop)",
                convert::action_label(a as i32)
            ),
            None if interactive => println!(
                "waiting for prompts; a=allow d=deny r=reject {}s=skip q=quit (Ctrl-C to stop)",
                if status.groups_prompts {
                    "b=block for now "
                } else {
                    ""
                }
            ),
            None => println!("watching prompts (no --auto-* given: prompts will time out)"),
        }
        if interactive && !asks_incoming && status.inbound.is_some() {
            println!("incoming connections are not asked about here: that takes a terminal");
        }
    }

    let mut prompts = Prompts {
        feed: cfc_client::stream_resilient_with::<proto::PromptEvent>(
            socket,
            proto::SubscribeRequest {
                updates: true,
                unattended: auto.is_some(),
                inbound: asks_incoming,
            },
        ),
        open: VecDeque::new(),
        unanswered: HashSet::new(),
        connected_once: false,
        format,
        print_changes: format.is_json() && auto.is_none(),
    };
    let mut seen = 0u32;

    loop {
        let Some(mut ev) = prompts.open.pop_front() else {
            let item = tokio::select! {
                _ = signals.wait() => break,
                item = prompts.feed.next() => item,
            };
            let Some(item) = item else { break };
            prompts.file(item, None)?;
            continue;
        };
        // A subscriber is also sent the prompts still pending, which a user
        // may be reading in the app right now. An unattended answer is for
        // the connections opened while it runs.
        // Never one that lets another machine in, which was not asked for.
        let not_ours = is_inbound(&ev) && !asks_incoming
            || auto.is_some() && left_alone(&ev, started_unix_ms, prompt_timeout_ms);
        if not_ours {
            if !format.is_json() && ev.state() == proto::PromptState::Open {
                println!(
                    "  left alone: prompt {} {}",
                    ev.prompt_id,
                    if is_inbound(&ev) {
                        "is about an incoming connection"
                    } else {
                        "was raised before this command started"
                    }
                );
            }
            prompts.unanswered.insert(ev.prompt_id);
            continue;
        }
        match handle_prompt(
            client,
            &mut ev,
            auto,
            &mut term,
            &mut signals,
            &mut prompts,
            &status,
        )
        .await?
        {
            Handled::Quit => break,
            Handled::StillOpen => {
                prompts.unanswered.insert(ev.prompt_id);
            }
            Handled::AskAgain => prompts.open.push_front(ev),
            Handled::Done => {
                seen += 1;
                if args.count > 0 && seen >= args.count {
                    break;
                }
            }
        }
    }

    if !format.is_json() {
        println!();
    }
    Ok(())
}

/// What became of one prompt.
#[derive(PartialEq, Eq)]
enum Handled {
    /// Answered, skipped or only shown.
    Done,
    /// The user asked to quit.
    Quit,
    /// The answer could not reach the daemon, or the subscription was
    /// replaced before one was given. Does not count toward `--count`.
    StillOpen,
    /// The daemon refused this answer with a reason and waits for another.
    AskAgain,
}

/// Handles one prompt.
async fn handle_prompt<S: Stream<Item = StreamItem<proto::PromptEvent>> + Unpin>(
    client: &mut Client,
    ev: &mut proto::PromptEvent,
    auto: Option<proto::Action>,
    terminal: &mut Option<Term>,
    signals: &mut Signals,
    prompts: &mut Prompts<S>,
    status: &proto::StatusResponse,
) -> Result<Handled, CliError> {
    let format = prompts.format;
    let mut answer = proto::VerdictRequest {
        prompt_id: ev.prompt_id.clone(),
        duration: proto::Duration::Once as i32,
        ..Default::default()
    };
    // Automated modes answer immediately and never persist a rule: an
    // unattended process should not be writing firewall policy.
    if let Some(action) = auto {
        answer.action = action as i32;
        return deliver(client, signals, answer, ev, status, format, terminal).await;
    }

    if format.is_json() {
        output::print_ndjson(&to_json(ev, None, None))?;
        return Ok(Handled::Done);
    }

    let Some(term) = terminal.as_mut() else {
        // No terminal and no --auto-*: show it and let it time out.
        print_prompt(ev);
        return Ok(Handled::Done);
    };

    term.discard_typeahead();
    print_prompt(ev);

    // What an expired or skipped prompt gets from the daemon.
    let timeout_action = on_timeout(ev, status);
    if is_inbound(ev) {
        let step = ask_who_may_connect(term, signals, prompts, ev, timeout_action, &mut answer);
        return match step.await? {
            Some(handled) => Ok(handled),
            None => deliver(client, signals, answer, ev, status, format, terminal).await,
        };
    }
    // An older daemon takes keep_quiet for a plain deny of one connection.
    let (label, keys): (_, &[char]) = if status.groups_prompts {
        (
            answer_label(status.quiet_seconds),
            &['a', 'd', 'r', 'b', 's', 'q'],
        )
    } else {
        (
            "answer: [a]llow [d]eny [r]eject [s]kip [q]uit".to_string(),
            &['a', 'd', 'r', 's', 'q'],
        )
    };
    let action = match term
        .ask(signals, prompts, ev, &label, keys, timeout_action)
        .await?
    {
        Step::Key('a') => proto::Action::Allow,
        Step::Key('r') => proto::Action::Reject,
        Step::Key('b') => {
            answer.keep_quiet = true;
            proto::Action::Deny
        }
        Step::Key(_) => proto::Action::Deny,
        Step::End(handled) => return Ok(handled),
    };
    answer.action = action as i32;
    if answer.keep_quiet {
        return deliver(client, signals, answer, ev, status, format, terminal).await;
    }

    // Duration. "Once" answers this prompt only and persists nothing: the
    // daemon rejects DURATION_ONCE for a persisted rule, so a scope
    // necessarily implies until-restart or always.
    let duration = match term
        .ask(
            signals,
            prompts,
            ev,
            "duration: [1] once (no rule) [2] until restart [3] always [s]kip",
            &['1', '2', '3', 's', 'q'],
            timeout_action,
        )
        .await?
    {
        Step::Key('2') => Some(proto::Duration::UntilRestart),
        Step::Key('3') => Some(proto::Duration::Always),
        Step::Key(_) => None,
        Step::End(handled) => return Ok(handled),
    };

    if let Some(duration) = duration {
        let picked = match term
            .ask(
                signals,
                prompts,
                ev,
                "scope: [1] this app + port [2] this app [3] this endpoint IP (/32 or /128)",
                &['1', '2', '3', 'q'],
                timeout_action,
            )
            .await?
        {
            Step::Key('1') => Scope::ExeAndPort,
            Step::Key('2') => Scope::Exe,
            Step::Key(_) => Scope::Destination,
            Step::End(handled) => return Ok(handled),
        };
        answer.persist_scope = build_scope(picked, ev.process.as_ref(), ev.connection.as_ref());
        if answer.persist_scope.is_some() {
            answer.duration = duration as i32;
        } else {
            // Nothing to pin the rule to; answer this prompt only rather
            // than writing a rule that matches everything.
            println!("  (not enough process/destination detail for a rule; answering once)");
        }
    }

    deliver(client, signals, answer, ev, status, format, terminal).await
}

/// The questions about an incoming connection. Fills in `answer`, or returns
/// how the prompt ended without one. Two keys let a machine in, never one.
async fn ask_who_may_connect<S: Stream<Item = StreamItem<proto::PromptEvent>> + Unpin>(
    term: &mut Term,
    signals: &mut Signals,
    prompts: &mut Prompts<S>,
    ev: &mut proto::PromptEvent,
    timeout_action: &str,
    answer: &mut proto::VerdictRequest,
) -> CliResult<Option<Handled>> {
    use proto::{Action, Duration, InboundFrom};
    let label = "answer: [a]llow [d]eny [r]eject [b]lock until restart [s]kip [q]uit";
    let keys = &['a', 'd', 'r', 'b', 's', 'q'];
    let action = match term
        .ask(signals, prompts, ev, label, keys, timeout_action)
        .await?
    {
        Step::Key('a') => Action::Allow,
        Step::Key('r') => Action::Reject,
        Step::Key(key) => {
            answer.keep_quiet = key == 'b';
            Action::Deny
        }
        Step::End(handled) => return Ok(Some(handled)),
    };
    answer.action = action as i32;
    if answer.keep_quiet {
        return Ok(None);
    }
    let (label, keys): (_, &[char]) = if action == Action::Allow {
        (
            "let in: [1] once [2] local network, always [3] anywhere, always [s]kip",
            &['1', '2', '3', 's', 'q'],
        )
    } else {
        (
            "refuse: [1] once (no rule) [3] always [s]kip",
            &['1', '3', 's', 'q'],
        )
    };
    let from = match term
        .ask(signals, prompts, ev, label, keys, timeout_action)
        .await?
    {
        Step::Key('2') => InboundFrom::LocalNetwork,
        Step::Key('3') => InboundFrom::Anywhere,
        Step::Key(_) => InboundFrom::Unspecified,
        Step::End(handled) => return Ok(Some(handled)),
    };
    if from != InboundFrom::Unspecified {
        answer.duration = Duration::Always as i32;
        answer.inbound_from = from as i32;
    }
    Ok(None)
}

/// Sends an answer and reports what became of it. The daemon may take 10 s to
/// store its rule, so Ctrl-C still ends the session meanwhile.
async fn deliver(
    client: &mut Client,
    signals: &mut Signals,
    answer: proto::VerdictRequest,
    ev: &proto::PromptEvent,
    status: &proto::StatusResponse,
    format: OutputFormat,
    terminal: &mut Option<Term>,
) -> Result<Handled, CliError> {
    let action = answer.action;
    let answered = tokio::select! {
        answered = submit(client, answer, ev, status) => answered,
        _ = signals.wait() => {
            eprintln!("  interrupted before the daemon confirmed the answer");
            return Ok(Handled::Quit);
        }
    };
    settle(answered, ev, action, format, terminal)
}

/// The first question, with how long "block for now" lasts. With quiet
/// periods off it still refuses everything that waits.
fn answer_label(quiet_seconds: u32) -> String {
    let period = if quiet_seconds == 0 {
        String::new()
    } else {
        format!(" ({})", humantime::format_secs(quiet_seconds.into()))
    };
    format!("answer: [a]llow [d]eny [r]eject [b]lock for now{period} [s]kip [q]uit")
}

/// Reports what became of a submitted answer.
///
/// An authorization refusal means every later answer is refused too: it
/// turns an interactive session (`terminal` set) into a watcher and ends an
/// --auto-* one. An answer that could not reach the daemon, for example
/// while it restarts, is reported and the session goes on; the prompt stream
/// reconnects by itself.
fn settle(
    answer: Result<Applied, ClientError>,
    ev: &proto::PromptEvent,
    action: i32,
    format: OutputFormat,
    terminal: &mut Option<Term>,
) -> Result<Handled, CliError> {
    match answer {
        // The reason is on screen already.
        Ok(Applied::NobodyLetIn) => {}
        Ok(applied) => report(ev, action, applied == Applied::Yes, format)?,
        // Refused for this prompt only; the next one may be answered.
        Err(ClientError::Denied(reason)) if reason == cfc_client::PROMPT_NOT_DELIVERED_DENIAL => {
            eprintln!("  refused: {reason}");
            report(ev, action, false, format)?;
        }
        Err(ClientError::Denied(reason)) if terminal.is_some() => {
            println!("  refused: {reason}");
            println!("  this session cannot answer prompts; watching only from now on");
            *terminal = None;
        }
        Err(error) if terminal.is_some() && error.refused_because().is_some() => {
            println!("  refused: {}", error.refused_because().unwrap_or_default());
            return Ok(Handled::AskAgain);
        }
        Err(error) if error.is_unreachable() => {
            eprintln!(
                "  answer not delivered: {}",
                output::terminal_safe(&error.to_string())
            );
            if format.is_json() {
                output::print_ndjson(&serde_json::json!({
                    "event": "not_delivered",
                    "prompt_id": ev.prompt_id,
                    "error": error.to_string(),
                }))?;
            }
            return Ok(Handled::StillOpen);
        }
        Err(error) if terminal.is_some() => {
            eprintln!(
                "  answer failed: {}",
                output::terminal_safe(&error.to_string())
            );
        }
        Err(error) => return Err(error.into()),
    }
    Ok(Handled::Done)
}

/// What an answer did to the connection on screen.
#[derive(Debug, PartialEq, Eq)]
enum Applied {
    Yes,
    /// The prompt was over.
    TooLate,
    /// Somebody was to be let in by a rule, and there is no rule.
    NobodyLetIn,
}

async fn submit(
    client: &mut Client,
    answer: proto::VerdictRequest,
    ev: &proto::PromptEvent,
    status: &proto::StatusResponse,
) -> Result<Applied, ClientError> {
    let from = answer.inbound_from();
    let lets_in =
        from != proto::InboundFrom::Unspecified && answer.action() == proto::Action::Allow;
    let wanted_rule = answer.persist_scope.is_some() || from != proto::InboundFrom::Unspecified;
    let keep_quiet = answer.keep_quiet;
    let outcome = client.answer_prompt(answer).await?;
    // Said out loud rather than folded into the boolean: `accepted` is about
    // the connection, not about the rule, and an operator answering prompts
    // needs to know a standing answer did not stick.
    if outcome.accepted && wanted_rule && outcome.rule_persisted == Some(false) {
        eprintln!(
            "warning: {}",
            outcome
                .persist_error
                .as_deref()
                .unwrap_or("the answer applied, but no lasting rule was saved")
        );
        if lets_in {
            return Ok(Applied::NobodyLetIn);
        }
    }
    // A fact about the stored rule (hash-bound, or a binding that fell
    // through), never a failure - those took the branch above.
    if let Some(note) = outcome.persist_note.as_deref() {
        println!("  note: {note}");
    }
    if outcome.accepted && lets_in {
        let outside = ev.connection.as_ref().filter(|c| !c.peer_is_local);
        if let Some(c) = outside.filter(|_| from == proto::InboundFrom::LocalNetwork) {
            println!(
                "  note: {} is not on the local network, so it stays refused",
                output::terminal_safe(&c.src_ip)
            );
        }
        inbound::print_other_firewalls(client).await;
    }
    if outcome.accepted && keep_quiet && is_inbound(ev) {
        // A minute at least, even with quiet periods switched off.
        let period = humantime::format_secs(status.quiet_seconds.max(60).into());
        println!(
            "  blocked for now: no new prompt about it until it restarts, and for {period} at \
             least (cfc blocked lists it)"
        );
    } else if outcome.accepted && keep_quiet && status.quiet_seconds > 0 {
        let period = humantime::format_secs(status.quiet_seconds.into());
        // The daemon keeps an unidentified program quiet towards this
        // destination only, and has no name to list it under.
        if ev.cannot_block_program {
            println!("  blocked for now: no new prompt about this destination for {period}");
        } else {
            println!(
                "  blocked for now: no new prompt about it for {period} \
                 (cfc blocked lists such programs)"
            );
        }
    }
    Ok(if outcome.accepted {
        Applied::Yes
    } else {
        Applied::TooLate
    })
}

/// The lines that stand in the place of the target when another machine
/// connects: from where, to which port, and what a lasting answer is about
/// when no rule can name the program.
fn peer_lines(ev: &proto::PromptEvent) -> Vec<String> {
    let Some(c) = ev.connection.as_ref().filter(|_| is_inbound(ev)) else {
        return Vec::new();
    };
    let place = match (c.peer_is_guest, c.peer_is_local) {
        (true, _) => "VM or container",
        (false, true) => "on the local network",
        (false, false) => "not on the local network",
    };
    let service = ev.process.as_ref().and_then(|p| opt(&p.service));
    let service = service.map(|s| format!("  service  {}", output::terminal_safe(s)));
    let covers = if is_by_port(ev, false) {
        format!(
            "  covers   no rule can name it: \"always\" is about port {}, whatever program \
             listens there",
            c.dst_port
        )
    } else if is_by_port(ev, true) {
        format!(
            "  covers   its file could not be identified: \"always\" opens port {}, whatever \
             program listens there; a refusal is about the program",
            c.dst_port
        )
    } else {
        "  covers   \"always\" is about all its ports and everything it runs (scripts, games)"
            .to_string()
    };
    service
        .into_iter()
        .chain([
            format!("  from     {} ({place})", output::terminal_safe(&c.src_ip)),
            format!(
                "  to port  {} {}",
                c.dst_port,
                convert::protocol_label(c.protocol)
            ),
        ])
        .chain([covers])
        .collect()
}

fn report(ev: &proto::PromptEvent, action: i32, accepted: bool, format: OutputFormat) -> CliResult {
    let label = convert::action_label(action);
    if format.is_json() {
        return output::print_ndjson(&to_json(ev, Some(label), Some(accepted)));
    }
    if accepted {
        println!("  {label} -> {}", ev.prompt_id);
    } else {
        // Every UI gets the prompt, so another one may have answered first;
        // the timeout action is not necessarily what was applied.
        println!(
            "  not applied: the prompt was already resolved (answered elsewhere or \
             expired); no rule was saved"
        );
    }
    Ok(())
}

fn print_prompt(ev: &proto::PromptEvent) {
    let proc = ev.process.as_ref();
    println!();
    if is_inbound(ev) {
        let named = proc.filter(|p| convert::exe_is_rule_scopable(&p.exe));
        let name = named.map(convert::process_display);
        println!(
            "prompt {}: {} is receiving a connection",
            ev.prompt_id,
            name.as_deref().unwrap_or("an unknown program")
        );
    } else {
        println!("prompt {}", ev.prompt_id);
    }
    println!("  process  {}", describe_process(proc));
    if let Some(p) = proc {
        if !p.cmdline.is_empty() {
            println!("  cmdline  {}", output::terminal_safe(&p.cmdline.join(" ")));
        }
        if let Some(sha) = short_sha(&p.sha256) {
            println!("  sha256   {sha}");
        }
        // Skipped entirely on hosts with no package database, where it
        // would be a permanent "unknown" on every prompt.
        if convert::has_provenance(p) {
            let label = convert::provenance_label(p);
            if p.provenance == proto::Provenance::Modified as i32 {
                // Same red as a deny: a binary that no longer matches its
                // package is a genuine red flag, not a footnote.
                println!(
                    "  package  {}",
                    output::terminal_safe(&label).if_supports_color(Stdout, |s| s.red())
                );
            } else {
                println!("  package  {}", output::terminal_safe(&label));
            }
        }
    }
    if is_inbound(ev) {
        for line in peer_lines(ev) {
            println!("{line}");
        }
    } else {
        println!(
            "  target   {}",
            describe_destination(ev.connection.as_ref())
        );
    }
    // Before the user answers, because it changes what answering means: the
    // daemon judged this executable's path rewritable by a non-root user, so
    // an allow-always that names this program will bind to the binary's
    // current hash rather than follow whatever bytes sit at the path next.
    // An allow for the endpoint IP names no program and is not pinned.
    if ev.binds_to_hash {
        if ev.process.as_ref().is_some_and(|p| !p.sha256.is_empty()) {
            println!("  binding  an allow for this app will pin to this binary's sha256");
        } else {
            println!("  binding  image hash unavailable; an allow for this app cannot be saved");
        }
    }
    if let Some(line) = undecided_line(ev) {
        println!("{line}");
    }
    if let Some(line) = waiting_line(ev) {
        println!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn term(keys: UnboundedReceiver<u8>, line_mode: bool) -> Term {
        Term {
            keys,
            line_mode,
            countdown: false,
            raw: None,
            deafen_next: false,
            deaf_until: None,
        }
    }

    // Keys typed while no prompt was shown, such as "a32" after one expired or
    // the "[A" an Up arrow leaves, must not answer the next prompt.
    #[test]
    fn typeahead_is_dropped_before_a_new_prompt_in_raw_mode_only() {
        for line_mode in [false, true] {
            let (tx, keys) = tokio::sync::mpsc::unbounded_channel();
            for byte in *b"a32[A" {
                tx.send(byte).unwrap();
            }
            let mut term = term(keys, line_mode);
            term.discard_typeahead();
            assert_eq!(term.keys.try_recv().is_ok(), line_mode);
        }
    }

    fn process() -> proto::ProcessInfo {
        proto::ProcessInfo {
            pid: 4242,
            ppid: 1,
            uid: Some(1000),
            gid: Some(1000),
            exe: "/usr/bin/curl".into(),
            cmdline: vec!["curl".into(), "https://example.com".into()],
            cwd: "/home/u".into(),
            sha256: "9f2c1a3b4d5e6f708192a3b4c5d6e7f8".into(),
            package: "curl 8.21.0-1".into(),
            provenance: proto::Provenance::Verified as i32,
            ..Default::default()
        }
    }

    fn conn() -> proto::ConnectionInfo {
        proto::ConnectionInfo {
            id: "c1".into(),
            timestamp_unix_ms: 1_700_000_000_000,
            protocol: proto::Protocol::Tcp as i32,
            direction: proto::Direction::Outbound as i32,
            src_ip: "192.0.2.10".into(),
            src_port: 5555,
            dst_ip: "93.184.216.34".into(),
            dst_port: 443,
            dst_host: "example.com".into(),
            dst_host_verified: false,
            ..Default::default()
        }
    }

    type NoFeed = futures::stream::Empty<StreamItem<proto::PromptEvent>>;

    fn prompts<S>(feed: S) -> Prompts<S> {
        Prompts {
            feed,
            open: VecDeque::new(),
            unanswered: HashSet::new(),
            connected_once: true,
            format: OutputFormat::Human,
            print_changes: false,
        }
    }

    fn event(id: &str, state: proto::PromptState, connections: u32) -> proto::PromptEvent {
        proto::PromptEvent {
            prompt_id: id.into(),
            state: state as i32,
            waiting_connections: connections,
            ..Default::default()
        }
    }

    fn open_ids<S>(prompts: &Prompts<S>) -> Vec<(&str, u32)> {
        prompts
            .open
            .iter()
            .map(|p| (p.prompt_id.as_str(), p.waiting_connections))
            .collect()
    }

    #[test]
    fn a_prompt_waiting_its_turn_is_updated_in_place_and_removed_when_over() {
        use proto::PromptState::{Open, Resolved, Updated};
        let mut p: Prompts<NoFeed> = prompts(futures::stream::empty());
        let mut file = |ev| p.file(StreamItem::Event(ev), None).unwrap();
        for ev in [
            event("1", Open, 1),
            event("2", Open, 1),
            event("1", Updated, 7),
            // Skipped here earlier: its updates must not ask about it again.
            event("9", Updated, 3),
            event("9", Resolved, 0),
        ] {
            assert_eq!(file(ev), Change::None);
        }
        assert_eq!(open_ids(&p), [("1", 7), ("2", 1)]);
        p.file(StreamItem::Event(event("1", Resolved, 0)), None)
            .unwrap();
        assert_eq!(open_ids(&p), [("2", 1)]);
    }

    #[test]
    fn an_unanswered_prompt_comes_back_with_its_next_update_only() {
        use proto::PromptState::{Resolved, Updated};
        let mut p: Prompts<NoFeed> = prompts(futures::stream::empty());
        p.unanswered.extend(["1".to_string(), "2".to_string()]);
        p.file(StreamItem::Event(event("1", Updated, 2)), None)
            .unwrap();
        p.file(StreamItem::Event(event("2", Resolved, 0)), None)
            .unwrap();
        assert_eq!(open_ids(&p), [("1", 2)]);
        assert!(p.unanswered.is_empty());
    }

    // The end of a prompt can be lost with the connection, so what was known
    // is dropped; the daemon sends again what is still open.
    #[test]
    fn a_reconnect_drops_the_prompts_known_so_far() {
        let mut p: Prompts<NoFeed> = prompts(futures::stream::empty());
        p.open.push_back(event("1", proto::PromptState::Open, 1));
        let mut current = event("2", proto::PromptState::Open, 1);
        let change = p.file(StreamItem::Connected, Some(&mut current)).unwrap();
        assert_eq!(change, Change::Lost);
        assert!(p.open.is_empty());
    }

    #[tokio::test]
    async fn the_prompt_on_screen_follows_its_updates_and_closes_when_answered_elsewhere() {
        use proto::PromptState::{Open, Resolved, Updated};
        let mut p = prompts(futures::stream::iter(
            [
                event("1", Updated, 6),
                event("2", Open, 1),
                event("1", Resolved, 0),
            ]
            .map(StreamItem::Event),
        ));
        // Held open: a closed keyboard would end the session instead.
        let (_keyboard, keys) = tokio::sync::mpsc::unbounded_channel();
        let mut term = term(keys, false);
        let mut signals = Signals::install().unwrap();
        let mut ev = event("1", Open, 1);
        let input = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            term.choose(&mut signals, &mut p, &mut ev, "", &['a']),
        )
        .await
        .expect("the prompt is over, so nothing is left to wait for")
        .unwrap();
        assert!(matches!(input, Input::Over));
        assert_eq!(ev.waiting_connections, 6);
        assert_eq!(open_ids(&p), [("2", 1)]);
    }

    // `b` pressed for one program as its prompt ended blocked the program
    // whose prompt came up in its place.
    #[tokio::test]
    async fn a_key_meant_for_a_prompt_that_just_ended_does_not_answer_the_next() {
        // How the first prompt ends, and whether the second then waits.
        for (line_mode, first, ignored) in [
            (false, "resolved", true),
            (false, "b", true),
            (false, "a", false),
            (true, "resolved", false),
        ] {
            let resolved = event("1", proto::PromptState::Resolved, 0);
            let feed = (first == "resolved").then_some(StreamItem::Event(resolved));
            let mut p = prompts(futures::stream::iter(feed));
            let (keyboard, keys) = tokio::sync::mpsc::unbounded_channel();
            let mut term = term(keys, line_mode);
            let mut signals = Signals::install().unwrap();
            let mut ev = event("1", proto::PromptState::Open, 1);
            if first != "resolved" {
                keyboard.send(first.as_bytes()[0]).unwrap();
            }
            let step = term
                .ask(&mut signals, &mut p, &mut ev, "", &['a', 'b'], "deny")
                .await
                .unwrap();
            let answered = matches!(step, Step::Key(_));
            assert_eq!(answered, first != "resolved");

            let mut p: Prompts<NoFeed> = prompts(futures::stream::empty());
            let mut ev = event("2", proto::PromptState::Open, 1);
            term.discard_typeahead();
            for byte in *b"b\n" {
                keyboard.send(byte).unwrap();
            }
            let answer = tokio::time::timeout(
                std::time::Duration::from_millis(200),
                term.choose(&mut signals, &mut p, &mut ev, "", &['b']),
            )
            .await;
            assert_eq!(answer.is_err(), ignored, "{line_mode} {first}");
            if !ignored {
                continue;
            }
            // The prompt can be answered once the user has had time to see it.
            tokio::time::sleep_until(term.deaf_until.unwrap()).await;
            keyboard.send(b'b').unwrap();
            let answer = term.choose(&mut signals, &mut p, &mut ev, "", &['b']);
            assert!(matches!(answer.await.unwrap(), Input::Key('b')));
        }
    }

    // The daemon's timer stands still while the machine sleeps. The prompt was
    // called expired on waking up, and its updates were then ignored.
    #[tokio::test]
    async fn a_grouped_prompt_past_its_deadline_waits_for_the_daemon_to_end_it() {
        use proto::PromptState::{Open, Resolved, Updated};
        let past = |state, connections| proto::PromptEvent {
            deadline_unix_ms: 1,
            ..event("1", state, connections)
        };
        let feed = [past(Updated, 6), event("1", Resolved, 0)].map(StreamItem::Event);
        let mut p = prompts(futures::stream::iter(feed));
        let (_keyboard, keys) = tokio::sync::mpsc::unbounded_channel();
        let mut term = term(keys, false);
        let mut signals = Signals::install().unwrap();
        let mut ev = past(Open, 1);
        let input = term.choose(&mut signals, &mut p, &mut ev, "", &['a']);
        assert!(matches!(input.await.unwrap(), Input::TimedOut));
        assert_eq!(ev.waiting_connections, 6, "it was followed to its end");

        // An older daemon never says that a prompt is over.
        let mut p: Prompts<NoFeed> = prompts(futures::stream::empty());
        let mut ev = past(Open, 0);
        let input = term.choose(&mut signals, &mut p, &mut ev, "", &['a']);
        assert!(matches!(input.await.unwrap(), Input::TimedOut));
    }

    #[test]
    fn the_waiting_line_counts_the_others() {
        let line = |waiting_connections, process_count| {
            waiting_line(&proto::PromptEvent {
                waiting_connections,
                process_count,
                ..Default::default()
            })
        };
        // 0: a daemon that asks per destination.
        assert_eq!(line(0, 0), None);
        assert_eq!(line(1, 1), None);
        assert_eq!(line(2, 1).unwrap(), "  waiting  +1 other connection");
        assert_eq!(
            line(50, 3).unwrap(),
            "  waiting  +49 other connections, 3 processes"
        );
    }

    #[test]
    fn an_old_prompt_is_left_alone_until_a_new_connection_joins_it() {
        let start = 1_700_000_000_000;
        let ev = |raised: i64, joined: i64| proto::PromptEvent {
            deadline_unix_ms: raised + 30_000,
            last_joined_unix_ms: joined,
            ..Default::default()
        };
        let left = |raised, joined| left_alone(&ev(raised, joined), start, 30_000);
        assert!(left(start - 5_000, start - 5_000));
        assert!(left(start - 5_000, start - 1));
        assert!(!left(start - 5_000, start));
        assert!(!left(start, start));
        // A daemon that predates grouping sends no join time.
        assert!(left(start - 5_000, 0));
        assert!(!left(start + 1, 0));
    }

    #[test]
    fn block_for_now_says_how_long_it_lasts() {
        assert!(answer_label(600).contains("[b]lock for now (10m) "));
        assert!(answer_label(0).contains("[b]lock for now [s]kip"));
    }

    #[test]
    fn exe_and_port_scope_mirrors_the_gui() {
        let s = build_scope(Scope::ExeAndPort, Some(&process()), Some(&conn())).unwrap();
        assert_eq!(s.exe_path, "/usr/bin/curl");
        assert_eq!(s.dst_port, 443);
        assert!(s.has_dst_port);
        assert_eq!(s.protocol, proto::Protocol::Tcp as i32);
        assert!(s.has_protocol);
        assert!(s.dst_host.is_empty());
        assert!(!s.has_uid);
    }

    #[test]
    fn exe_scope_is_only_the_exe() {
        let s = build_scope(Scope::Exe, Some(&process()), Some(&conn())).unwrap();
        assert_eq!(s.exe_path, "/usr/bin/curl");
        assert!(!s.has_dst_port);
        assert!(!s.has_protocol);
        assert!(s.dst_net.is_empty());
    }

    #[test]
    fn destination_scope_pins_the_numeric_endpoint_even_with_a_hostname() {
        let s = build_scope(Scope::Destination, Some(&process()), Some(&conn())).unwrap();
        assert!(s.dst_host.is_empty());
        assert!(s.exe_path.is_empty());
        assert_eq!(s.dst_net, "93.184.216.34/32");
    }

    #[test]
    fn destination_scope_falls_back_to_a_host_cidr() {
        let mut c = conn();
        c.dst_host = String::new();
        let s = build_scope(Scope::Destination, None, Some(&c)).unwrap();
        assert_eq!(s.dst_net, "93.184.216.34/32");

        c.dst_ip = "2001:db8::1".into();
        let s = build_scope(Scope::Destination, None, Some(&c)).unwrap();
        assert_eq!(s.dst_net, "2001:db8::1/128");
    }

    #[test]
    fn scopes_need_the_fields_they_pin() {
        // No process -> no exe-based rule; refusing beats writing a rule
        // that matches every process on the box.
        assert!(build_scope(Scope::Exe, None, Some(&conn())).is_none());
        assert!(build_scope(Scope::ExeAndPort, None, Some(&conn())).is_none());
        assert!(build_scope(Scope::Destination, Some(&process()), None).is_none());

        let mut p = process();
        p.exe = String::new();
        assert!(build_scope(Scope::Exe, Some(&p), Some(&conn())).is_none());

        let mut c = conn();
        c.dst_host = String::new();
        c.dst_ip = String::new();
        assert!(build_scope(Scope::Destination, None, Some(&c)).is_none());
    }

    #[test]
    fn an_unscopable_exe_pins_no_rule() {
        // `<unknown>` is what the daemon shows for a process it could not
        // identify - a non-empty string, so the old `!is_empty()` filter let
        // it through and "always allow / this app" persisted a rule that
        // reads as one program and can never fire (the matcher refuses the
        // placeholder). The GUI and the tray already gate on
        // `exe_is_rule_scopable`; the CLI must use the same predicate.
        let mut p = process();
        p.exe = convert::UNKNOWN_EXE.to_string();
        assert!(build_scope(Scope::Exe, Some(&p), Some(&conn())).is_none());
        assert!(build_scope(Scope::ExeAndPort, Some(&p), Some(&conn())).is_none());

        // A relative execve-fallback path can never match /proc's absolute
        // one either; same predicate, same refusal.
        p.exe = "curl".to_string();
        assert!(build_scope(Scope::Exe, Some(&p), Some(&conn())).is_none());

        // The destination scope needs no exe, so it still works for an
        // unattributed flow - that is the rule shape such prompts should use.
        p.exe = convert::UNKNOWN_EXE.to_string();
        let s = build_scope(Scope::Destination, Some(&p), Some(&conn())).unwrap();
        assert!(s.dst_host.is_empty());
        assert_eq!(s.dst_net, "93.184.216.34/32");
        assert!(s.exe_path.is_empty());
    }

    #[test]
    fn descriptions_never_invent_a_root_uid() {
        let mut p = process();
        p.uid = None;
        assert!(describe_process(Some(&p)).contains("uid unknown"));
        assert_eq!(describe_process(None), "unknown process");
        assert!(describe_process(Some(&process())).contains("uid 1000"));
    }

    #[test]
    fn destination_description_includes_protocol_and_host() {
        assert_eq!(
            describe_destination(Some(&conn())),
            "tcp example.com:443 (93.184.216.34; unverified hostname)"
        );
        let mut c = conn();
        c.dst_host = String::new();
        assert_eq!(describe_destination(Some(&c)), "tcp 93.184.216.34:443");
        assert_eq!(describe_destination(None), "unknown destination");
    }

    #[test]
    fn sha_is_shortened_but_not_invented() {
        assert_eq!(short_sha("").as_deref(), None);
        assert_eq!(
            short_sha("9f2c1a3b4d5e6f70").as_deref(),
            Some("9f2c1a3b4d5e")
        );
        assert_eq!(short_sha("abc").as_deref(), Some("abc"));
    }

    #[test]
    fn countdown_never_goes_negative_and_zero_deadlines_never_expire() {
        let now = 1_700_000_000_000;
        assert_eq!(secs_left(now + 10_000, now), 10);
        assert_eq!(secs_left(now - 10_000, now), 0);
        assert_eq!(secs_left(now, now), 0);
        // deadline 0 means the daemon did not set one: never time out.
        assert_eq!(secs_left(0, now), i64::MAX);
    }

    #[test]
    fn auto_flags_select_one_action() {
        let deny = PromptArgs {
            auto_deny: true,
            auto_allow: false,
            count: 0,
        };
        assert_eq!(deny.auto(), Some(proto::Action::Deny));
        let allow = PromptArgs {
            auto_deny: false,
            auto_allow: true,
            count: 0,
        };
        assert_eq!(allow.auto(), Some(proto::Action::Allow));
        let interactive = PromptArgs {
            auto_deny: false,
            auto_allow: false,
            count: 0,
        };
        assert_eq!(interactive.auto(), None);
    }

    #[test]
    fn json_keeps_command_arguments_for_machine_consumers() {
        let mut event = proto::PromptEvent {
            process: Some(process()),
            ..Default::default()
        };
        event.process.as_mut().unwrap().cmdline = vec!["line\nnext".into()];
        let value = serde_json::to_value(to_json(&event, None, None)).unwrap();
        assert_eq!(value["cmdline"], "line\nnext");
    }

    #[test]
    fn json_prompt_shape_carries_process_and_verdict() {
        let ev = proto::PromptEvent {
            prompt_id: "17".into(),
            connection: Some(conn()),
            process: Some(process()),
            deadline_unix_ms: 1_700_000_030_000,
            binds_to_hash: false,
            undecided_rule_id: String::new(),
            waiting_connections: 3,
            other_targets: vec![proto::PromptTarget {
                ip: "192.0.2.7".into(),
                port: 53,
                protocol: proto::Protocol::Udp as i32,
                ..Default::default()
            }],
            process_count: 2,
            command_lines: vec!["curl".into(), "curl -v".into()],
            last_joined_unix_ms: 1_700_000_001_000,
            cannot_allow_program: true,
            ..Default::default()
        };
        let v = serde_json::to_value(to_json(&ev, None, None)).unwrap();
        assert_eq!(v["undecided_rule_id"], serde_json::Value::Null);
        assert_eq!(undecided_line(&ev), None);
        let undecided = proto::PromptEvent {
            undecided_rule_id: "r1".into(),
            ..ev.clone()
        };
        let u = serde_json::to_value(to_json(&undecided, None, None)).unwrap();
        assert_eq!(u["undecided_rule_id"], "r1");
        let line = undecided_line(&undecided).unwrap();
        assert!(line.contains("r1 may apply"), "{line}");
        assert!(line.ends_with("could not be fully identified"), "{line}");
        let one_connection = proto::PromptEvent {
            waiting_connections: 0,
            ..undecided
        };
        let line = undecided_line(&one_connection).unwrap();
        assert!(line.ends_with("applies to this connection"), "{line}");
        assert_eq!(v["prompt_id"], "17");
        assert_eq!(v["exe"], "/usr/bin/curl");
        assert_eq!(v["uid"], 1000);
        assert_eq!(v["dst_host"], "example.com");
        assert_eq!(v["cmdline"], "curl https://example.com");
        assert_eq!(v["package"], "curl 8.21.0-1");
        assert_eq!(v["provenance"], "verified");
        assert_eq!(v["waiting_connections"], 3);
        assert_eq!(v["process_count"], 2);
        assert_eq!(v["command_lines"], serde_json::json!(["curl", "curl -v"]));
        assert_eq!(v["last_joined_unix_ms"], 1_700_000_001_000i64);
        assert_eq!(v["cannot_allow_program"], true);
        assert_eq!(v["cannot_block_program"], false);
        assert_eq!(
            v["other_targets"],
            serde_json::json!([{
                "ip": "192.0.2.7",
                "port": 53,
                "protocol": "udp",
                "host": null,
                "host_verified": false,
            }])
        );
        assert!(v.get("event").is_none(), "only a repeated prompt has one");
        assert!(
            v.get("verdict").is_none(),
            "verdict omitted when unanswered"
        );

        let v = serde_json::to_value(to_json(&ev, Some("deny"), Some(true))).unwrap();
        assert_eq!(v["verdict"], "deny");
        assert_eq!(v["accepted"], true);
    }
}
