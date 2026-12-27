//! `cfc inbound`: what other machines can reach here, and the switch that
//! filters it.

mod state;
mod switch;

pub use state::{
    kernel_lines, not_refused, other_firewalls, print_other_firewalls, state_cell, state_json,
    state_word, warnings, StateJson,
};

use crate::error::{CliError, CliResult};
use crate::output::{self, opt, OutputFormat};
use cfc_client::incoming::{
    filters, in_order, is_late, is_open_in_part, is_published, is_temporary,
};
use cfc_client::{convert, proto, Client, ClientError};
use proto::{InboundFrom, InboundListener, InboundLoss, InboundState};

#[derive(Debug, clap::Subcommand)]
pub enum InboundCmd {
    /// Refuse incoming connections that no rule allows, now and at every boot
    /// (needs sudo).
    ///
    /// Lists what stays open, then asks. What the daemon proposes stays open:
    /// SSH to everybody and `.local` names to the local network, unless a rule
    /// says already who may connect. Everything else is blocked until you
    /// allow it, here with --keep or later. Open connections stay up.
    ///
    /// Without a terminal, or with --json, nobody can be asked: it changes
    /// nothing without --yes.
    On(switch::OnArgs),
    /// Let every incoming connection in again, now and at every boot (needs
    /// sudo).
    ///
    /// Another firewall on this computer may still refuse some. Your rules
    /// stay, and count again once it is switched on.
    Off,
}

const TOO_OLD: &str = "this daemon is older than cfc and has no switch for incoming connections; \
                       restart it (sudo systemctl restart colony-firewalld)";

/// Of a daemon that leaves incoming connections out of its status.
const SAYS_NOTHING: &str =
    "this daemon says nothing about incoming connections: it runs with --dry-run, or it is older \
     than 0.12 and has to be restarted (sudo systemctl restart colony-firewalld)";

const PUBLISHED: &str = "Ports published by Docker, or by Podman run as root, are not filtered by \
                         Colony Firewall. Containers run without root are: they appear as \
                         rootlessport or pasta, and one rule covers them all.";

pub async fn switch(client: &mut Client, cmd: InboundCmd, format: OutputFormat) -> CliResult {
    match cmd {
        InboundCmd::On(args) => switch::on(client, args, format).await,
        InboundCmd::Off => switch::off(client, format).await,
    }
}

pub async fn show(client: &mut Client, format: OutputFormat) -> CliResult {
    let status = client.status().await?;
    let inbound = status
        .inbound
        .as_ref()
        .ok_or_else(|| CliError::runtime(SAYS_NOTHING))?;
    let list = client.list_inbound().await.map_err(explain)?;
    let rules = client.list_rules().await?;
    if format.is_json() {
        return output::print_json(&ListJson {
            state: state_json(inbound),
            incomplete: list.incomplete,
            listeners: list
                .listeners
                .iter()
                .map(|l| listener_json(l, &rules))
                .collect(),
            sessions: list
                .sessions
                .iter()
                .map(|s| SessionJson {
                    peer_ip: &s.peer_ip,
                    peer_port: s.peer_port,
                    peer_is_local: s.peer_is_local,
                    port: s.port,
                    listener_id: opt(&s.listener_id),
                })
                .collect(),
            losses: losses_json(&list.losses),
        });
    }

    println!("incoming connections: {}", state_cell(Some(inbound)));
    for line in warnings(inbound) {
        println!("  {line}");
    }
    if filters(inbound) && status.paused {
        println!("  paused: nobody is asked, and what no rule allows is still refused");
    }
    for line in other_firewalls(Some(inbound)) {
        println!("  {line}");
    }

    println!("\nwhat listens here for other machines:");
    print_listeners(&list, |l| {
        if is_published(l) {
            "not filtered"
        } else if is_open_in_part(l, &rules) {
            "in part"
        } else {
            from_cell(l.allowed_from())
        }
    });
    if list.incomplete {
        println!("  the list could not be read in full; more may listen");
    }
    let has_no_rule = |l: &InboundListener| {
        l.allowed_from() == InboundFrom::Unspecified
            && !(is_open_in_part(l, &rules) || is_published(l) || is_temporary(l))
    };
    if filters(inbound) && list.listeners.iter().any(has_no_rule) {
        println!(
            "  to open one that has \"-\": sudo cfc inbound on --no-default-keep --keep \
             NAME=anywhere (or =local)"
        );
    }

    if !list.sessions.is_empty() {
        println!("\nconnected from another machine now:");
        for session in &list.sessions {
            println!("  {}", session_line(session, &list));
        }
    }
    // With an open computer these would read as if the rest was closed, and
    // without the daemon's own rules in the kernel they are refused as well.
    if inbound.state() == InboundState::On && inbound.kernel_filter {
        println!(
            "\nopen without a rule, and no rule can close it:\n  \
             answers from the network to this computer's own questions (printers, screens), for \
             6 to 30 seconds\n  \
             DHCP answers, which give this computer its address\n  \
             DNS and DHCP for the virtual machines and containers of this computer: libvirt, \
             LXC, Incus, Waydroid, and Podman for DNS only"
        );
    }
    if !list.losses.is_empty() && inbound.state() != InboundState::On {
        println!("\nsudo cfc inbound on would close these ways in, and refuses until you accept:");
        print_losses(&list.losses);
    }
    println!();
    if inbound.closed_ports_refused > 0 {
        println!(
            "{} connections to closed ports refused by the kernel, not listed",
            inbound.closed_ports_refused
        );
    }
    println!("{PUBLISHED}");
    Ok(())
}

/// The table of listeners, with whom the rules let in in front of each.
fn print_listeners(
    list: &proto::ListInboundResponse,
    allowed: impl Fn(&InboundListener) -> &'static str,
) {
    let listeners = in_order(list);
    if listeners.is_empty() {
        println!("  no program listens for other machines");
        return;
    }
    let ports_w = listeners
        .iter()
        .map(|l| ports(l, false).chars().count())
        .max()
        .unwrap_or(5)
        .clamp(5, 40);
    let row = |allowed: &str, uid: &str, ports: &str, program: &str| {
        println!("  {allowed:<13}  {uid:<7}  {ports:<ports_w$}  {program}");
    };
    row("rules let in", "uid", "ports", "program");
    let mut titled = false;
    for listener in listeners {
        if is_temporary(listener) && !titled {
            titled = true;
            println!("  other UDP ports, possibly temporary:");
        }
        row(
            allowed(listener),
            &uid(listener),
            &ports(listener, false),
            &program(listener),
        );
    }
}

fn uid(listener: &InboundListener) -> String {
    convert::uid_label(listener.process.as_ref().and_then(|p| p.uid))
}

fn session_line(session: &proto::InboundSession, list: &proto::ListInboundResponse) -> String {
    let listener = list.listeners.iter().find(|l| l.id == session.listener_id);
    format!(
        "{} -> :{}  {}",
        output::terminal_safe(&session.peer_ip),
        session.port,
        listener.map_or_else(|| "nothing listens there any more".into(), program)
    )
}

pub fn from_word(from: InboundFrom) -> Option<&'static str> {
    match from {
        InboundFrom::Unspecified => None,
        InboundFrom::LocalNetwork => Some("local"),
        InboundFrom::Anywhere => Some("anywhere"),
    }
}

/// Whom the rules let in, for the table of listeners. Without a rule there is
/// a dash and no word: while nothing is filtered, everybody gets in.
fn from_cell(from: InboundFrom) -> &'static str {
    match from {
        InboundFrom::Unspecified => "-",
        InboundFrom::LocalNetwork => "local network",
        InboundFrom::Anywhere => "anywhere",
    }
}

/// Whom `from` lets in, in a sentence.
pub fn whom(from: InboundFrom) -> &'static str {
    match from {
        InboundFrom::Unspecified => "nobody",
        InboundFrom::LocalNetwork => "the local network",
        InboundFrom::Anywhere => "any address (the internet included)",
    }
}

/// The program other machines reach or were refused, safe to print. The uid
/// stands beside it.
pub fn receiver(process: Option<&proto::ProcessInfo>, owner: proto::ListenerOwner) -> String {
    output::terminal_safe(&raw_receiver(process, owner))
}

fn raw_receiver(process: Option<&proto::ProcessInfo>, owner: proto::ListenerOwner) -> String {
    let named = process.filter(|p| convert::exe_is_rule_scopable(&p.exe));
    // Whoever may not know the program is told nothing instead of this.
    let is_unknown = process.is_some_and(|p| p.exe == convert::UNKNOWN_EXE);
    // The kernel opens its own sockets as root.
    let may_be_the_kernel = process.and_then(|p| p.uid).unwrap_or(0) == 0;
    let name = match (named, owner) {
        (Some(process), _) => process.exe.as_str(),
        (None, proto::ListenerOwner::OtherUser) if !is_unknown => "a program of another user",
        (None, _) if may_be_the_kernel => {
            "no program found (not identified, or a part of the kernel like WireGuard)"
        }
        (None, _) => "a program that could not be identified",
    };
    match process.and_then(|p| opt(&p.service)) {
        Some(service) => format!("{name} ({service})"),
        None => name.into(),
    }
}

fn program(listener: &InboundListener) -> String {
    receiver(listener.process.as_ref(), listener.owner())
}

/// [`program`] for an error, which is made safe as a whole where it is
/// printed. Twice would show another name.
fn raw_program(listener: &InboundListener) -> String {
    raw_receiver(listener.process.as_ref(), listener.owner())
}

/// Temporary ports named for one listener; the others are counted.
const TEMPORARY_NAMED: usize = 4;

/// `"22000 tcp, 21027 udp, +3 temporary"`, the ports that stay first. `all`
/// names every one: a rule is about to be stored for each.
fn ports(listener: &InboundListener, all: bool) -> String {
    let mut ports: Vec<_> = listener.ports.iter().collect();
    ports.sort_by_key(|p| (p.maybe_temporary, p.port, p.protocol));
    let fixed = ports.iter().filter(|p| !p.maybe_temporary).count();
    let shown = if all {
        ports.len()
    } else {
        ports.len().min(fixed + TEMPORARY_NAMED)
    };
    let mut named: Vec<String> = ports[..shown]
        .iter()
        .map(|p| format!("{} {}", p.port, convert::protocol_label(p.protocol)))
        .collect();
    if shown < ports.len() {
        named.push(format!("+{} temporary", ports.len() - shown));
    }
    named.join(", ")
}

/// What a client agrees to with one loss.
fn loss_text(loss: &InboundLoss) -> String {
    if loss.kind() != proto::InboundLossKind::Tunnel && loss.port == 0 {
        "SSH is in use, but its port was not found: the service is enabled, and nothing listens \
         for other machines. Start it first (sudo systemctl start sshd, or ssh on Debian and \
         Ubuntu), and its port stays open. If the loss is accepted instead, nobody gets in over \
         SSH until a rule opens its port: sudo cfc rules add --name ssh --direction in --protocol \
         tcp --dst-port PORT --src-net any. Where it listens on 127.0.0.1 only, nothing closes"
            .to_string()
    } else if loss.kind() == proto::InboundLossKind::Tunnel {
        format!(
            "SSH through {} may be lost: the rules are not known to open its port, or they let \
             nobody behind it in to SSH. An open session stays up. Through a VPN it is lost when \
             the VPN is silent for two minutes, or when the other machine changes address or \
             port. With WireGuard, a server such as ocserv, or a program that passes SSH on, such \
             as sslh, a rule for each of its ports avoids it: sudo cfc rules add --direction in \
             --protocol udp --dst-port PORT --src-net any (--protocol tcp for a TCP port). A VPN \
             needs SSH open to its addresses too. With another VPN, such as IPsec, Tailscale, \
             OpenVPN or PPTP, the loss has to be accepted",
            output::terminal_safe(&loss.interface)
        )
    } else {
        let what = if is_late(loss) {
            "it was not in the list above, and no rule lets anybody in".to_string()
        } else {
            format!(
                "whoever no rule lets in cannot connect again. Connected now: {}. An open session \
                 stays up",
                loss.sessions
            )
        };
        format!(
            "SSH on port {}: {what}. This keeps it open to every address: {}",
            loss.port,
            rule_for_ssh(loss.port)
        )
    }
}

/// The command that keeps `port` open. Not --keep: sshd can listen on several
/// ports, and keeping one of them that way is refused.
fn rule_for_ssh(port: u32) -> String {
    format!(
        "sudo cfc rules add --name ssh-{port} --direction in --protocol tcp --dst-port {port} \
         --src-net any"
    )
}

fn print_losses(losses: &[InboundLoss]) {
    for loss in losses {
        println!(
            "  {:<12}  {}",
            output::terminal_safe(&loss.id),
            loss_text(loss)
        );
    }
}

/// Whether the daemon says why it changed nothing.
fn is_refusal(error: &ClientError) -> bool {
    use tonic::Code::{FailedPrecondition, InvalidArgument, ResourceExhausted};
    match error {
        ClientError::Denied(_) => true,
        ClientError::Rpc(status) => matches!(
            status.code(),
            FailedPrecondition | InvalidArgument | ResourceExhausted
        ),
        _ => false,
    }
}

/// The daemon's reason for a refusal in its own words.
fn explain(error: ClientError) -> CliError {
    match &error {
        _ if error.is_unimplemented() => CliError::runtime(TOO_OLD),
        ClientError::Rpc(status) if is_refusal(&error) => CliError::runtime(status.message()),
        _ => error.into(),
    }
}

#[derive(Debug, serde::Serialize)]
struct ListJson<'a> {
    #[serde(flatten)]
    state: StateJson<'a>,
    /// Something could not be read, so more may listen.
    incomplete: bool,
    listeners: Vec<ListenerJson<'a>>,
    sessions: Vec<SessionJson<'a>>,
    /// What `cfc inbound on` without options would refuse for.
    losses: Vec<LossJson<'a>>,
}

#[derive(Debug, serde::Serialize)]
struct ListenerJson<'a> {
    id: &'a str,
    /// One of "self" | "system" | "other_user" | "none".
    owner: Option<&'static str>,
    exe: Option<&'a str>,
    service: Option<&'a str>,
    uid: Option<u32>,
    ports: Vec<PortJson>,
    /// Keeping it open is about its ports, whatever program listens there.
    by_port: bool,
    allowed_from: Option<&'static str>,
    /// The rule ends, or needs the daemon where SSH or a VPN comes in.
    allowed_for_now: bool,
    /// A rule lets in some addresses, or on some of the ports.
    allowed_in_part: bool,
    /// By Docker, past this firewall: other machines reach it in any case.
    published: bool,
    suggested: Option<&'static str>,
}

#[derive(Debug, serde::Serialize)]
struct PortJson {
    protocol: &'static str,
    port: u32,
    maybe_temporary: bool,
}

#[derive(Debug, serde::Serialize)]
struct SessionJson<'a> {
    peer_ip: &'a str,
    peer_port: u32,
    peer_is_local: bool,
    port: u32,
    listener_id: Option<&'a str>,
}

#[derive(Debug, serde::Serialize)]
struct LossJson<'a> {
    id: &'a str,
    /// One of "ssh_port" | "tunnel".
    kind: Option<&'static str>,
    /// Of SSH, when it was found.
    port: Option<u32>,
    interface: Option<&'a str>,
    sessions: u32,
}

fn losses_json(losses: &[InboundLoss]) -> Vec<LossJson<'_>> {
    losses
        .iter()
        .map(|loss| LossJson {
            id: &loss.id,
            kind: match loss.kind() {
                proto::InboundLossKind::Unspecified => None,
                proto::InboundLossKind::SshPort => Some("ssh_port"),
                proto::InboundLossKind::Tunnel => Some("tunnel"),
            },
            port: (loss.port != 0).then_some(loss.port),
            interface: opt(&loss.interface),
            sessions: loss.sessions,
        })
        .collect()
}

fn listener_json<'a>(l: &'a InboundListener, rules: &[proto::RuleInfo]) -> ListenerJson<'a> {
    let process = l.process.as_ref();
    ListenerJson {
        id: &l.id,
        owner: match l.owner() {
            proto::ListenerOwner::Unspecified => None,
            proto::ListenerOwner::Self_ => Some("self"),
            proto::ListenerOwner::System => Some("system"),
            proto::ListenerOwner::OtherUser => Some("other_user"),
            proto::ListenerOwner::None => Some("none"),
        },
        exe: process
            .map(|p| p.exe.as_str())
            .filter(|exe| convert::exe_is_rule_scopable(exe)),
        service: process.and_then(|p| opt(&p.service)),
        uid: process.and_then(|p| p.uid),
        ports: l
            .ports
            .iter()
            .map(|p| PortJson {
                protocol: convert::protocol_label(p.protocol),
                port: p.port,
                maybe_temporary: p.maybe_temporary,
            })
            .collect(),
        by_port: l.by_port,
        allowed_from: from_word(l.allowed_from()),
        allowed_for_now: l.allowed_for_now,
        published: is_published(l),
        allowed_in_part: is_open_in_part(l, rules),
        suggested: from_word(l.suggested()),
    }
}
