//! `cfc inbound on` and `cfc inbound off`.
//!
//! Nothing is opened that the user did not name or the daemon did not propose,
//! and the plan is on screen before the switch is asked for.

use super::state::{other_firewalls, state_cell, state_json, warnings};
use super::{
    explain, is_refusal, losses_json, ports, print_losses, program, raw_program, rule_for_ssh,
    session_line, uid, whom, PUBLISHED, SAYS_NOTHING,
};
use crate::error::{CliError, CliResult};
use crate::output::{self, OutputFormat};
use anyhow::Context;
use cfc_client::incoming::{
    comes_back, in_order, is_late, is_open_in_part, is_published, is_temporary, is_to_last, keep,
    proposed, refusal_that_wins, refused, shown_tcp_ports, Refused,
};
use cfc_client::{convert, proto, Client, ClientError};
use proto::{InboundFrom, InboundListener, InboundState, InboundStatus};
use std::collections::{HashMap, HashSet};
use std::io::{IsTerminal, Write};
use std::path::Path;

#[derive(Debug, clap::Args)]
pub struct OnArgs {
    /// Keep a listening program or port reachable: `22`, `53/udp`, `jellyfin`,
    /// `/usr/bin/jellyfin` or `smb.service`, as `cfc inbound` lists them.
    /// Can be given several times.
    ///
    /// `=local` lets the local network in (Wi-Fi or cable, without VPNs, and
    /// the virtual machines and containers of this computer), `=anywhere` any
    /// address, the internet included. With neither, nobody is added where a
    /// rule says already who may connect. Elsewhere it is what the daemon
    /// proposes, or `local` where it proposes nothing.
    ///
    /// A program of a person gets one rule for all its ports. A service gets
    /// one for each port it listens on, whatever program listens there.
    #[arg(long, value_name = "PORT|PROGRAM[=local|anywhere]", value_parser = parse_keep)]
    pub keep: Vec<Keep>,

    /// Do not keep open what the daemon proposes (SSH, `.local` names), only
    /// what --keep names and what your rules allow.
    #[arg(long)]
    pub no_default_keep: bool,

    /// Switch on although this way in would close, by the id that is printed
    /// when it is refused: `ssh-22`, `tunnel-wg0`. Can be given several times.
    #[arg(long, value_name = "ID")]
    pub accept_loss: Vec<String>,

    /// Do not ask. A way in that would close still needs --accept-loss.
    #[arg(short, long)]
    pub yes: bool,
}

/// One `--keep`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keep {
    what: What,
    from: Option<InboundFrom>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum What {
    Port(u32, Option<proto::Protocol>),
    Program(String),
}

impl std::fmt::Display for What {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            What::Port(port, None) => write!(f, "port {port}"),
            What::Port(port, Some(protocol)) => {
                write!(
                    f,
                    "port {port} {}",
                    convert::protocol_label(*protocol as i32)
                )
            }
            What::Program(name) => f.write_str(name),
        }
    }
}

fn parse_keep(input: &str) -> Result<Keep, String> {
    let (what, from) = match input.rsplit_once('=') {
        None => (input, None),
        Some((what, "local")) => (what, Some(InboundFrom::LocalNetwork)),
        Some((what, "anywhere")) => (what, Some(InboundFrom::Anywhere)),
        Some((_, other)) => {
            return Err(format!("`={other}` is not one of `=local` and `=anywhere`"))
        }
    };
    let (number, protocol) = match what.split_once('/') {
        Some((number, "tcp")) => (number, Some(proto::Protocol::Tcp)),
        Some((number, "udp")) => (number, Some(proto::Protocol::Udp)),
        _ => (what, None),
    };
    let what = if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) {
        match number.parse::<u16>() {
            Ok(port @ 1..) => What::Port(port.into(), protocol),
            _ => return Err(format!("`{number}` is not a port")),
        }
    } else if what.is_empty() {
        return Err("name a port or a program".into());
    } else {
        What::Program(what.to_string())
    };
    Ok(Keep { what, from })
}

/// Who may reach each listener once it is on.
#[derive(Debug)]
struct Plan {
    /// By the id of the listener.
    from: HashMap<String, InboundFrom>,
    /// The ids that --keep names, and of the ways in that are open for now
    /// only. Their rule is stored although another one lets the same machines
    /// in: that one can be about to end, or name the program, which keeps
    /// nothing open while the daemon is down.
    named: HashSet<String>,
}

impl Plan {
    fn new(
        args: &OnArgs,
        list: &proto::ListInboundResponse,
        rules: &[proto::RuleInfo],
    ) -> CliResult<Self> {
        let mut plan = Self {
            from: HashMap::new(),
            named: HashSet::new(),
        };
        for listener in &list.listeners {
            let from = if args.no_default_keep {
                listener.allowed_from()
            } else {
                proposed(listener, rules)
            };
            if !args.no_default_keep && is_to_last(listener, rules) {
                plan.named.insert(listener.id.clone());
            }
            plan.from.insert(listener.id.clone(), from);
        }
        let mut said: HashMap<&str, Option<InboundFrom>> = HashMap::new();
        for keep in &args.keep {
            for listener in named(keep, list)? {
                let before = said.entry(&listener.id).or_default();
                if before.is_some() && keep.from.is_some() && *before != keep.from {
                    return Err(CliError::usage(format!(
                        "nothing was changed: one --keep says =local and another =anywhere for {}",
                        raw_program(listener)
                    )));
                }
                *before = before.or(keep.from);
            }
        }
        for listener in &list.listeners {
            let Some(said) = said.get(listener.id.as_str()) else {
                continue;
            };
            let from = said.unwrap_or_else(|| unless_said(listener, rules));
            if from != InboundFrom::Unspecified && refused(listener, rules) == Refused::Everywhere {
                return Err(refused_all_the_same(listener, rules));
            }
            plan.named.insert(listener.id.clone());
            plan.from.insert(listener.id.clone(), from);
        }
        Ok(plan)
    }

    /// Not less than the rules say already: this only adds rules.
    fn from(&self, listener: &InboundListener) -> InboundFrom {
        let planned = self.from.get(&listener.id).copied();
        let planned = planned.unwrap_or(InboundFrom::Unspecified);
        if listener.allowed_from > planned as i32 {
            listener.allowed_from()
        } else {
            planned
        }
    }

    /// Whether a rule is stored for it.
    fn adds(&self, listener: &InboundListener) -> bool {
        let planned = self.from.get(&listener.id).copied().unwrap_or_default();
        let as_wide = planned != InboundFrom::Unspecified
            && planned as i32 == listener.allowed_from
            && self.named.contains(&listener.id);
        planned as i32 > listener.allowed_from || as_wide
    }

    fn request(
        &self,
        list: &proto::ListInboundResponse,
        accept_loss: Vec<String>,
    ) -> proto::SetInboundRequest {
        let kept = list.listeners.iter().filter(|l| self.adds(l));
        proto::SetInboundRequest {
            on: true,
            keep: kept.map(|l| keep(l, self.from(l))).collect(),
            accept_loss,
            shown_tcp_ports: shown_tcp_ports(list),
        }
    }

    fn print(&self, list: &proto::ListInboundResponse, rules: &[proto::RuleInfo]) {
        let listeners = in_order(list);
        println!("what stays open once incoming connections are filtered:");
        let mut any = false;
        for listener in listeners.iter().filter(|l| self.adds(l)) {
            any = true;
            let covers = if listener.by_port {
                "new rule for each port, whatever program listens there"
            } else {
                "new rule for all its ports"
            };
            let except = match refused(listener, rules) {
                Refused::SomePorts => ", except where your own rules refuse",
                _ => "",
            };
            let why = if listener.allowed_for_now {
                "; the rule it has ends, or needs Colony Firewall to run"
            } else {
                ""
            };
            println!(
                "  {}, uid {}, {}: open to {}{except} ({covers}{why})",
                program(listener),
                uid(listener),
                ports(listener, listener.by_port),
                whom(self.from(listener)),
            );
        }
        for listener in listeners.iter().filter(|l| !self.adds(l)) {
            let open = if is_open_in_part(listener, rules) {
                "in part".to_string()
            } else if listener.allowed_from() == InboundFrom::Unspecified {
                continue;
            } else {
                format!("to {}", whom(listener.allowed_from()))
            };
            any = true;
            println!(
                "  {}, uid {}, {}: open {open} (by your rules)",
                program(listener),
                uid(listener),
                ports(listener, false),
            );
        }
        if !any {
            println!("  nothing");
        }
        let (published, closed): (Vec<_>, Vec<_>) = listeners
            .iter()
            .filter(|l| self.from(l) == InboundFrom::Unspecified && !is_open_in_part(l, rules))
            .partition(|l| is_published(l));
        if !closed.is_empty() {
            println!("what is blocked until you allow it:");
            for listener in closed {
                let by_a_rule = match refused(listener, rules) {
                    Refused::No => "",
                    Refused::SomePorts => ": your own rules refuse some of its ports",
                    Refused::Everywhere | Refused::UntilKept => ": your own rules refuse it",
                };
                println!(
                    "  {}, uid {}, {}{by_a_rule}",
                    program(listener),
                    uid(listener),
                    ports(listener, false)
                );
            }
        }
        if !published.is_empty() {
            println!("what other machines still reach, because Docker publishes it:");
            for listener in published {
                println!("  {}, {}", program(listener), ports(listener, false));
            }
        }
        println!("{PUBLISHED}");
        let lost: Vec<_> = list
            .sessions
            .iter()
            .filter(|session| !comes_back(session, &list.listeners, |l| self.from(l), rules))
            .collect();
        if !lost.is_empty() {
            println!("connected now, stays connected, but could not connect again:");
            for session in lost {
                println!("  {}", session_line(session, list));
            }
        }
        let ssh_local = listeners.iter().any(|l| {
            l.suggested() == InboundFrom::Anywhere
                && self.adds(l)
                && self.from(l) == InboundFrom::LocalNetwork
        });
        if ssh_local {
            println!(
                "note: with SSH open to the local network only, nobody gets in through a VPN, \
                 and a return to version 0.11.1 closes it"
            );
        }
    }
}

/// Who a bare `--keep` lets in. It names no address, so it adds none to those
/// that a rule names, and opens nothing to everybody that a rule refuses.
fn unless_said(listener: &InboundListener, rules: &[proto::RuleInfo]) -> InboundFrom {
    let allowed = listener.allowed_from();
    if allowed != InboundFrom::Unspecified || is_open_in_part(listener, rules) {
        return allowed;
    }
    match (listener.suggested(), refused(listener, rules)) {
        (InboundFrom::Unspecified, _) | (_, Refused::Everywhere | Refused::UntilKept) => {
            InboundFrom::LocalNetwork
        }
        (suggested, _) => suggested,
    }
}

/// `--keep` would store a rule that opens nothing.
fn refused_all_the_same(listener: &InboundListener, rules: &[proto::RuleInfo]) -> CliError {
    let mut ports = listener.ports.iter();
    let rule = ports.find_map(|port| refusal_that_wins(listener, port, rules));
    let (name, id) = rule.map_or(("", ""), |rule| (&rule.name, &rule.id));
    CliError::runtime(format!(
        "nothing was changed: your rule {name:?} refuses connections to {}, and wins over what \
         --keep would store. Disable it first (sudo cfc rules disable {id}), or leave this \
         --keep out",
        raw_program(listener)
    ))
}

/// The listeners `keep` names. Keeping one open covers every port it listens
/// on, so the number of one port is not enough to open several.
fn named<'a>(
    keep: &Keep,
    list: &'a proto::ListInboundResponse,
) -> CliResult<Vec<&'a InboundListener>> {
    let found: Vec<_> = match &keep.what {
        What::Port(port, protocol) => {
            let asked = |p: &proto::ListeningPort| {
                p.port == *port && protocol.is_none_or(|protocol| p.protocol() == protocol)
            };
            let listeners = list.listeners.iter();
            let found: Vec<_> = listeners.filter(|l| l.ports.iter().any(asked)).collect();
            for listener in &found {
                // What comes and goes is not worth a refusal, unless it would
                // get a rule of its own.
                let more = |p: &proto::ListeningPort| {
                    !asked(p) && (listener.by_port || !p.maybe_temporary)
                };
                if listener.ports.iter().any(more) {
                    let port = listener.ports.iter().find(|p| asked(p));
                    let port = port.copied().unwrap_or_default();
                    return Err(more_than_asked(keep, &port, listener));
                }
            }
            found
        }
        What::Program(name) => {
            let listeners = list.listeners.iter();
            let mut found: Vec<_> = listeners.filter(|l| is_called(l, name)).collect();
            // A service can hold several programs, and a program can be that
            // of several services.
            let of = |l: &InboundListener| {
                let process = l.process.clone().unwrap_or_default();
                let exe = (!is_service(&process, name)).then_some(process.exe);
                (exe, process.uid, process.service)
            };
            if found.iter().any(|l| of(l) != of(found[0])) {
                // On one line, as every error is printed.
                let names = found
                    .iter()
                    .map(|l| format!("{}, uid {}", raw_program(l), uid(l)));
                let names = names.collect::<Vec<_>>().join("; ");
                return Err(CliError::runtime(format!(
                    "nothing was changed: {name:?} is the name of several programs: {names}. Give \
                     the whole path or the name of the service, or allow the one you mean first: \
                     sudo cfc rules add --direction in --exe PATH --uid UID --src-net local"
                )));
            }
            // A rule about a port that the kernel handed out would soon be
            // about nothing, or about another program.
            if found.iter().any(|l| !is_temporary(l)) {
                found.retain(|l| !l.by_port || !is_temporary(l));
            }
            found
        }
    };
    if found.is_empty() {
        return Err(CliError::not_found(format!(
            "nothing was changed: {} (see cfc inbound)",
            match &keep.what {
                What::Port(..) => format!("nothing listens on {}", keep.what),
                What::Program(name) => {
                    format!("no program or service called {name:?} listens for other machines")
                }
            }
        )));
    }
    Ok(found)
}

/// `keep` names one port of an entry that has others.
fn more_than_asked(keep: &Keep, port: &proto::ListeningPort, l: &InboundListener) -> CliError {
    let (what, all) = (&keep.what, ports(l, true));
    let process = l.process.as_ref();
    let named = process.filter(|p| convert::exe_is_rule_scopable(&p.exe));
    let why = match named {
        Some(p) => format!(
            "{what} belongs to {}, which listens on {all}, and all of it would be kept open. \
             Write --keep {} if that is what you want, or open this port alone first",
            raw_program(l),
            p.exe
        ),
        None => format!(
            "{what} is listed with others that have no program ({all}), and all of them would be \
             kept open. Open this port alone first"
        ),
    };
    let from = match keep.from {
        Some(InboundFrom::Anywhere) => "any",
        _ => "local",
    };
    CliError::runtime(format!(
        "nothing was changed: {why}: sudo cfc rules add --direction in --protocol {} --dst-port \
         {} --src-net {from}",
        convert::protocol_label(port.protocol),
        port.port
    ))
}

/// Whether `name` is the path of the program, its file or its service.
fn is_called(listener: &InboundListener, name: &str) -> bool {
    let Some(process) = &listener.process else {
        return false;
    };
    let file = Path::new(&process.exe).file_name();
    let is_program = process.exe == name || file.is_some_and(|file| file == name);
    convert::exe_is_rule_scopable(&process.exe) && is_program || is_service(process, name)
}

fn is_service(process: &proto::ProcessInfo, name: &str) -> bool {
    process.service == name || process.service.strip_suffix(".service") == Some(name)
}

pub(super) async fn on(client: &mut Client, args: OnArgs, format: OutputFormat) -> CliResult {
    // The list and the questions go to stdout: in a file nobody reads them.
    let can_ask =
        !format.is_json() && std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if !args.yes && !can_ask {
        return Err(CliError::usage(
            "nothing was changed: there is nobody to ask here. Read what `cfc inbound` lists, \
             then use --yes",
        ));
    }
    if client.status().await?.inbound.is_none() {
        return Err(CliError::runtime(SAYS_NOTHING));
    }
    let list = client.list_inbound().await.map_err(explain)?;
    if list.incomplete {
        return Err(CliError::runtime(
            "nothing was changed: what listens here could not be read in full \
             (journalctl -u colony-firewalld says why)",
        ));
    }
    let rules = client.list_rules().await?;
    let plan = Plan::new(&args, &list, &rules)?;
    if !format.is_json() {
        plan.print(&list, &rules);
    }
    if !args.yes && !confirm("Switch on?")? {
        return Err(CliError::runtime("nothing was changed"));
    }

    let mut accepted = args.accept_loss;
    let done = loop {
        let request = plan.request(&list, accepted.clone());
        let answer = client.set_inbound(request).await.map_err(switch_failed)?;
        if answer.losses.is_empty() {
            break answer;
        }
        if format.is_json() {
            output::print_json(&serde_json::json!({
                "changed": false,
                "inbound": answer.inbound.as_ref().map(state_json),
                "rule_ids": answer.rule_ids,
                "losses": losses_json(&answer.losses),
            }))?;
        } else {
            println!("nothing was changed yet, because these ways in would close:");
            print_losses(&answer.losses);
        }
        // `--yes` answers the question above, not this one: it can lock
        // somebody out of a computer they cannot walk up to.
        if args.yes || !confirm("Switch on anyway?")? {
            let ids = answer.losses.iter();
            let ids: String = ids
                .map(|loss| format!(" --accept-loss {}", loss.id))
                .collect();
            let mut late = answer.losses.iter().filter(|loss| is_late(loss));
            let again: String = if args.yes {
                // Not "again": the next list has the port, nobody is asked about
                // it, and what is not proposed there closes.
                let rule = |loss: &proto::InboundLoss| {
                    format!(
                        " SSH on port {} was not in the list. To keep it open, add its rule first \
                         ({}).",
                        loss.port,
                        rule_for_ssh(loss.port)
                    )
                };
                late.map(rule).collect()
            } else if late.next().is_some() {
                " Run the same command again to have the port in the list.".into()
            } else {
                String::new()
            };
            return Err(CliError::runtime(format!(
                "nothing was changed.{again} To switch on anyway, add{ids}"
            )));
        }
        accepted.extend(answer.losses.into_iter().map(|loss| loss.id));
    };

    let inbound = done.inbound.unwrap_or_default();
    if format.is_json() {
        output::print_json(&serde_json::json!({
            "changed": true,
            "inbound": state_json(&inbound),
            "rule_ids": done.rule_ids,
            "losses": [],
        }))?;
    }
    if inbound.state() != InboundState::On {
        return Err(not_as_asked(&inbound));
    }
    if !format.is_json() {
        println!("incoming connections are now blocked unless a rule allows them");
        for line in warnings(&inbound) {
            println!("warning: {line}");
        }
        for line in other_firewalls(Some(&inbound)) {
            println!("note: {line}");
        }
    }
    if in_ssh_session(Path::new("/proc"), std::process::id()) {
        eprintln!(
            "You are connected through SSH. Open a second connection before you close this one: \
             if it does not work, `sudo cfc inbound off` still does from here."
        );
    }
    Ok(())
}

pub(super) async fn off(client: &mut Client, format: OutputFormat) -> CliResult {
    let request = proto::SetInboundRequest::default();
    let answer = client.set_inbound(request).await;
    if let Some(why) = answer.as_ref().err().and_then(ClientError::off_until_boot) {
        if format.is_json() {
            let now = client.status().await?.inbound.unwrap_or_default();
            output::print_json(&serde_json::json!({
                "changed": true,
                "inbound": state_json(&now),
            }))?;
        }
        return Err(CliError::runtime(format!(
            "incoming connections are no longer filtered, but the next boot may filter them \
             again: {why}"
        )));
    }
    let inbound = answer.map_err(switch_failed)?.inbound.unwrap_or_default();
    if format.is_json() {
        output::print_json(&serde_json::json!({
            "changed": true,
            "inbound": state_json(&inbound),
        }))?;
    }
    if inbound.state() != InboundState::Off {
        return Err(not_as_asked(&inbound));
    }
    if !format.is_json() {
        println!("incoming connections are no longer filtered");
        for line in warnings(&inbound) {
            println!("warning: {line}");
        }
    }
    Ok(())
}

/// The daemon reported no error, and the kernel does something else.
fn not_as_asked(inbound: &InboundStatus) -> CliError {
    CliError::runtime(format!(
        "the daemon has switched, but incoming connections are now: {} (see cfc inbound)",
        state_cell(Some(inbound))
    ))
}

/// Asks on the terminal. Only `y` and `yes` agree.
fn confirm(question: &str) -> CliResult<bool> {
    print!("{question} [y/N] ");
    std::io::stdout().flush().context("writing stdout")?;
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .context("reading the answer")?;
    let answer = answer.trim();
    Ok(answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"))
}

/// Whether process `pid` was started from an SSH session. sudo drops
/// `SSH_CONNECTION`, so the processes it was started from are asked as well.
fn in_ssh_session(proc: &Path, mut pid: u32) -> bool {
    // The chain ends at process 1. The limit is for one that changes meanwhile.
    for _ in 0..64 {
        let dir = proc.join(pid.to_string());
        let environ = std::fs::read(dir.join("environ")).unwrap_or_default();
        let mut variables = environ.split(|b| *b == 0);
        if variables.any(|v| v.starts_with(b"SSH_CONNECTION=")) {
            return true;
        }
        let stat = std::fs::read(dir.join("stat")).unwrap_or_default();
        // The name stands in parentheses and can hold any character; the
        // state and the parent come after the last one.
        let stat = String::from_utf8_lossy(&stat).into_owned();
        let parent = stat.rsplit_once(')').and_then(|(_, rest)| {
            let parent = rest.split_ascii_whitespace().nth(1)?;
            parent.parse::<u32>().ok()
        });
        match parent {
            Some(parent @ 1..) => pid = parent,
            _ => return false,
        }
    }
    false
}

/// [`explain`] about the switch. After anything but a refusal, such as a lost
/// connection, the daemon may have switched all the same.
fn switch_failed(error: ClientError) -> CliError {
    if error.is_unimplemented() || is_refusal(&error) {
        return explain(error);
    }
    let why = match &error {
        // Its own words, without those of the protocol around them.
        ClientError::Rpc(status) if !status.message().is_empty() => status.message().to_string(),
        _ => error.to_string(),
    };
    let said = format!(
        "the switch for incoming connections failed: {why}; cfc inbound says what is in force now"
    );
    if error.is_unreachable() {
        CliError::Unreachable(said)
    } else {
        CliError::runtime(said)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kept_name_is_a_port_only_when_it_is_a_number() {
        let port = |port, protocol, from| Keep {
            what: What::Port(port, protocol),
            from,
        };
        let program = |name: &str, from| Keep {
            what: What::Program(name.into()),
            from,
        };
        let (local, anywhere) = (Some(InboundFrom::LocalNetwork), Some(InboundFrom::Anywhere));
        for (input, keep) in [
            ("22", port(22, None, None)),
            ("22=anywhere", port(22, None, anywhere)),
            ("53/udp=local", port(53, Some(proto::Protocol::Udp), local)),
            ("jellyfin", program("jellyfin", None)),
            ("7zz", program("7zz", None)),
            ("/opt/a=b/srv=local", program("/opt/a=b/srv", local)),
            ("smb.service=anywhere", program("smb.service", anywhere)),
        ] {
            assert_eq!(parse_keep(input), Ok(keep), "{input}");
        }
        for bad in [
            "",
            "=local",
            "0",
            "65536",
            "0/udp",
            "22=lan",
            "/opt/a=b/srv",
        ] {
            assert!(parse_keep(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_name_covers_one_service_or_one_program_of_one_user() {
        let listener = |id: &str, exe: &str, uid: u32, service: &str| InboundListener {
            id: id.into(),
            process: Some(proto::ProcessInfo {
                exe: exe.into(),
                uid: Some(uid),
                service: service.into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let list = proto::ListInboundResponse {
            listeners: vec![
                listener("a", "/usr/bin/python3", 0, "a.service"),
                listener("b", "/usr/bin/python3", 0, "b.service"),
                listener("smb", "/usr/bin/smbd", 0, "smb.service"),
                listener("smb-helper", "/usr/bin/samba-dcerpcd", 0, "smb.service"),
                listener("ssh", "/usr/bin/sshd", 0, "sshd.service"),
                listener("ssh-2222", "/usr/bin/sshd", 0, "sshd.service"),
                listener("nobody", convert::UNKNOWN_EXE, 0, ""),
            ],
            ..Default::default()
        };
        let named = |name: &str| {
            let keep = parse_keep(name).unwrap();
            let found = super::named(&keep, &list).map_err(|e| e.exit_code())?;
            Ok(found.iter().map(|l| l.id.as_str()).collect::<Vec<_>>())
        };
        assert_eq!(named("python3"), Err(1));
        assert_eq!(named("b"), Ok(vec!["b"]));
        assert_eq!(named("smb.service"), Ok(vec!["smb", "smb-helper"]));
        assert_eq!(named("sshd"), Ok(vec!["ssh", "ssh-2222"]));
        for nothing in ["<unknown>", ".service", "python"] {
            assert_eq!(named(nothing), Err(3), "{nothing}");
        }
    }

    // `sudo cfc inbound on`: sudo passes on nothing of the session.
    #[test]
    fn an_ssh_session_is_found_through_sudo() {
        let proc = std::env::temp_dir().join(format!("cfc-test-proc-{}", std::process::id()));
        let process = |pid: u32, name: &str, parent: u32, environ: &str| {
            let dir = proc.join(pid.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("stat"), format!("{pid} ({name}) S {parent} 1 1")).unwrap();
            std::fs::write(dir.join("environ"), environ).unwrap();
        };
        process(1, "systemd", 0, "");
        process(10, "sshd", 1, "");
        process(
            11,
            "zsh) S 1 (",
            10,
            "TERM=xterm\0SSH_CONNECTION=192.0.2.1 1 2 22\0",
        );
        process(12, "sudo", 11, "TERM=xterm\0");
        process(20, "konsole", 1, "NOT_SSH_CONNECTION=1\0");
        // A chain that never ends.
        process(30, "a", 31, "");
        process(31, "b", 30, "");
        let found = [12, 11, 10, 20, 30, 99].map(|pid| in_ssh_session(&proc, pid));
        std::fs::remove_dir_all(&proc).unwrap();
        assert_eq!(found, [true, true, false, false, false, false]);
    }
}
