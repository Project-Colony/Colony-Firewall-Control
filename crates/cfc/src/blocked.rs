//! `cfc blocked`: the programs refused without a rule, and settling one.

use crate::error::{CliError, CliResult};
use crate::humantime;
use crate::inbound;
use crate::output::{self, opt, OutputFormat};
use crate::rules::DurationArg;
use cfc_client::incoming::{is_entry_by_port, temporary_ports};
use cfc_client::{convert, proto, Client, ClientError};
use std::time::Duration;

#[derive(Debug, clap::Subcommand)]
pub enum BlockedCmd {
    /// Store a rule that allows the program (needs sudo).
    ///
    /// For an entry marked "in", say who may connect with --from.
    Allow(AllowArgs),
    /// Store a rule that blocks the program (needs sudo).
    Block(DecideArgs),
}

#[derive(Debug, clap::Args)]
pub struct AllowArgs {
    #[command(flatten)]
    pub decide: DecideArgs,

    /// Who may connect, for an entry about incoming connections: the local
    /// network (Wi-Fi or cable, without VPNs), or any address, the internet
    /// included.
    #[arg(long, value_enum)]
    pub from: Option<FromArg>,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum FromArg {
    Local,
    Anywhere,
}

impl FromArg {
    fn to_proto(self) -> proto::InboundFrom {
        match self {
            FromArg::Local => proto::InboundFrom::LocalNetwork,
            FromArg::Anywhere => proto::InboundFrom::Anywhere,
        }
    }
}

#[derive(Debug, clap::Args)]
pub struct DecideArgs {
    /// Id shown by `cfc blocked`, or a unique prefix of it.
    pub id: String,

    /// How long to keep the rule.
    #[arg(long, value_enum, default_value_t = DurationArg::Always)]
    pub duration: DurationArg,

    /// Keep the rule for this long instead, e.g. 30m, 2h, 7d. At most 30d.
    #[arg(
        long = "for",
        value_name = "DURATION",
        value_parser = rule_lifetime,
        conflicts_with = "duration"
    )]
    pub lifetime: Option<Duration>,
}

/// `--for`, within what the daemon accepts, so that a bad value is a usage
/// error naming the flag.
fn rule_lifetime(input: &str) -> Result<Duration, String> {
    let lifetime = humantime::parse_duration(input)?;
    if lifetime.is_zero() || lifetime > Duration::from_secs(30 * 86_400) {
        return Err("must be between 1s and 30d".into());
    }
    Ok(lifetime)
}

#[derive(Debug, serde::Serialize)]
pub struct TargetJson<'a> {
    ip: &'a str,
    port: u32,
    protocol: &'static str,
    host: Option<&'a str>,
    host_verified: bool,
    /// Only for a peer, whose `port` is the one it asked for here.
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_is_local: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_is_guest: Option<bool>,
}

/// `inbound`: the targets are peers.
pub fn targets_json(targets: &[proto::PromptTarget], inbound: bool) -> Vec<TargetJson<'_>> {
    targets
        .iter()
        .map(|t| TargetJson {
            ip: &t.ip,
            port: t.port,
            protocol: convert::protocol_label(t.protocol),
            host: opt(&t.host),
            host_verified: t.host_verified,
            peer_is_local: inbound.then_some(t.peer_is_local),
            peer_is_guest: inbound.then_some(t.peer_is_guest),
        })
        .collect()
}

#[derive(Debug, serde::Serialize)]
struct BlockedJson<'a> {
    id: &'a str,
    exe: Option<&'a str>,
    /// Of the last process refused.
    pid: Option<u32>,
    uid: Option<u32>,
    cmdline: Option<String>,
    sha256: Option<&'a str>,
    package: Option<&'a str>,
    provenance: Option<&'a str>,
    direction: &'static str,
    /// The systemd service, for an incoming entry.
    service: Option<&'a str>,
    /// One of "for_now" | "unanswered" | "no_ui" | "never_asked" |
    /// "outside_rule" | "unknown".
    reason: &'static str,
    refused: u64,
    first_unix_ms: i64,
    first: Option<String>,
    last_unix_ms: i64,
    last: Option<String>,
    /// Newest first, at most 5.
    targets: Vec<TargetJson<'a>>,
    /// 0 when the program's next connection raises a prompt.
    quiet_until_unix_ms: i64,
    quiet_until: Option<String>,
    /// Refused without a question until the program restarts, and at least
    /// until `quiet_until`.
    quiet_until_restart: bool,
    /// For an incoming entry, an Allow is about the port then.
    cannot_allow_program: bool,
    /// Incoming entries only: a Block is about the port too.
    cannot_block_program: bool,
}

fn to_json(b: &proto::BlockedProgram) -> BlockedJson<'_> {
    let proc = b.process.as_ref();
    BlockedJson {
        id: &b.id,
        exe: proc.and_then(|p| opt(&p.exe)),
        pid: proc.map(|p| p.pid),
        uid: proc.and_then(|p| p.uid),
        cmdline: proc
            .filter(|p| !p.cmdline.is_empty())
            .map(|p| p.cmdline.join(" ")),
        sha256: proc.and_then(|p| opt(&p.sha256)),
        package: proc.and_then(|p| opt(&p.package)),
        provenance: proc.map(|p| convert::provenance_token(p.provenance)),
        direction: convert::direction_label(b.direction),
        service: proc.and_then(|p| opt(&p.service)),
        reason: match b.reason() {
            proto::BlockedReason::ForNow => "for_now",
            proto::BlockedReason::Unanswered => "unanswered",
            proto::BlockedReason::NoUi => "no_ui",
            proto::BlockedReason::NeverAsked => "never_asked",
            proto::BlockedReason::OutsideRule => "outside_rule",
            proto::BlockedReason::Unspecified => "unknown",
        },
        refused: b.refused,
        first_unix_ms: b.first_unix_ms,
        first: output::rfc3339(b.first_unix_ms),
        last_unix_ms: b.last_unix_ms,
        last: output::rfc3339(b.last_unix_ms),
        targets: targets_json(&b.targets, is_inbound(b)),
        quiet_until_unix_ms: b.quiet_until_unix_ms,
        quiet_until: output::rfc3339(b.quiet_until_unix_ms),
        quiet_until_restart: b.quiet_until_restart,
        cannot_allow_program: b.cannot_allow_program,
        cannot_block_program: b.cannot_block_program,
    }
}

fn reason_label(reason: proto::BlockedReason) -> &'static str {
    match reason {
        proto::BlockedReason::ForNow => "blocked for now",
        proto::BlockedReason::Unanswered => "not answered",
        proto::BlockedReason::NoUi => "nobody to ask",
        proto::BlockedReason::NeverAsked => "never asked",
        proto::BlockedReason::OutsideRule => "outside its rule",
        proto::BlockedReason::Unspecified => "?",
    }
}

fn is_inbound(b: &proto::BlockedProgram) -> bool {
    b.direction() == proto::Direction::Inbound
}

/// What the entry is about, and what the user has to know before settling it.
fn subject(b: &proto::BlockedProgram) -> String {
    if !is_inbound(b) {
        let block_only = if b.cannot_allow_program {
            " (block only: its file could not be identified)"
        } else {
            ""
        };
        return format!("{}{block_only}", exe(b));
    }
    let by_port = if is_entry_by_port(b, false) {
        " (by port)"
    } else if is_entry_by_port(b, true) {
        " (allow by port: its file could not be identified)"
    } else {
        ""
    };
    let leftover = b.reason() == proto::BlockedReason::NeverAsked
        && b.targets.first().is_some_and(|t| {
            t.protocol() == proto::Protocol::Udp && temporary_ports().contains(&t.port)
        });
    let leftover = if leftover {
        " (usually a leftover of a call or a web page: nothing to allow unless you run a server \
         on this port)"
    } else {
        ""
    };
    let receiver = inbound::receiver(b.process.as_ref(), b.owner());
    format!("{receiver}{by_port}{leftover}")
}

/// Where the program was going, or who was refused here. The port comes first
/// then: it is what a rule by port is about, and an address can be cut.
fn last_target(b: &proto::BlockedProgram) -> String {
    let Some(t) = b.targets.first() else {
        return "?".into();
    };
    let protocol = convert::protocol_label(t.protocol);
    if is_inbound(b) {
        return format!("{protocol} :{} from {}", t.port, t.ip);
    }
    format!("{protocol} {}:{}", opt(&t.host).unwrap_or(&t.ip), t.port)
}

fn exe(b: &proto::BlockedProgram) -> String {
    match b.process.as_ref().and_then(|p| opt(&p.exe)) {
        Some(exe) => output::terminal_safe(exe),
        None => "?".into(),
    }
}

/// The daemon's reason for a refusal in its own words, which already say what
/// to do.
fn explain(error: ClientError) -> CliError {
    let ClientError::Rpc(status) = &error else {
        return error.into();
    };
    match status.code() {
        tonic::Code::Unimplemented => CliError::runtime(
            "this daemon does not keep a list of blocked programs; if cfc was just \
             upgraded, restart it (sudo systemctl restart colony-firewalld)",
        ),
        tonic::Code::FailedPrecondition | tonic::Code::InvalidArgument => {
            CliError::runtime(status.message())
        }
        _ => error.into(),
    }
}

pub async fn list(client: &mut Client, format: OutputFormat) -> CliResult {
    let programs = client.list_blocked_programs(true).await.map_err(explain)?;
    if format.is_json() {
        return output::print_json(&programs.iter().map(to_json).collect::<Vec<_>>());
    }
    if programs.is_empty() {
        println!("(no blocked programs)");
        return Ok(());
    }
    // The daemon keeps these entries when the filtering ends.
    if programs.iter().any(is_inbound) {
        let status = client.status().await?;
        if let Some(why) = inbound::not_refused(status.inbound.as_ref()) {
            println!("the entries marked \"in\" were refused before: {why}\n");
        }
    }
    println!(
        "{:<8}  {:<3}  {:<5}  {:>7}  {:<19}  {:<16}  {:<11}  {:<28}  program",
        "id", "dir", "uid", "refused", "last refused", "reason", "quiet until", "last target"
    );
    for b in &programs {
        println!(
            "{:<8}  {:<3}  {:<5}  {:>7}  {:<19}  {:<16}  {:<11}  {:<28}  {}",
            b.id.chars().take(8).collect::<String>(),
            convert::direction_label(b.direction),
            convert::uid_label(b.process.as_ref().and_then(|p| p.uid)),
            b.refused,
            output::local_datetime(b.last_unix_ms),
            reason_label(b.reason()),
            if b.quiet_until_restart {
                "its restart".into()
            } else if b.quiet_until_unix_ms > 0 {
                output::local_time(b.quiet_until_unix_ms)
            } else {
                "-".into()
            },
            output::truncate(&last_target(b), 28),
            subject(b),
        );
    }
    Ok(())
}

/// The one entry whose id starts with `needle`.
fn find<'a>(
    programs: &'a [proto::BlockedProgram],
    needle: &str,
) -> Result<&'a proto::BlockedProgram, CliError> {
    let matching: Vec<_> = programs
        .iter()
        .filter(|b| !needle.is_empty() && b.id.starts_with(needle))
        .collect();
    match matching[..] {
        [one] => Ok(one),
        [] => Err(CliError::not_found(format!(
            "no blocked program with an id starting with {needle:?} (see cfc blocked)"
        ))),
        ref several => Err(CliError::runtime(format!(
            "{needle:?} matches {} blocked programs; type more of the id",
            several.len()
        ))),
    }
}

/// Who a rule about `program` lets in. A refusal is for everybody, and an
/// Allow takes `--from`, which nobody but the user can choose.
fn who_may_connect(
    program: &proto::BlockedProgram,
    action: proto::Action,
    from: Option<FromArg>,
) -> CliResult<proto::InboundFrom> {
    match (is_inbound(program), action, from) {
        (false, _, None) => Ok(proto::InboundFrom::Unspecified),
        (false, _, Some(_)) => Err(CliError::usage(
            "--from is for an entry about incoming connections, and this one is outgoing",
        )),
        (true, proto::Action::Allow, None) => Err(CliError::usage(
            "other machines were refused here: say who may connect with --from local or --from \
             anywhere",
        )),
        (true, proto::Action::Allow, Some(from)) => Ok(from.to_proto()),
        (true, ..) => Ok(proto::InboundFrom::Anywhere),
    }
}

pub async fn decide(client: &mut Client, cmd: BlockedCmd, format: OutputFormat) -> CliResult {
    let (action, args, from) = match cmd {
        BlockedCmd::Allow(args) => (proto::Action::Allow, args.decide, args.from),
        BlockedCmd::Block(args) => (proto::Action::Deny, args, None),
    };
    let programs = client.list_blocked_programs(true).await.map_err(explain)?;
    let program = find(&programs, &args.id)?;
    let from = who_may_connect(program, action, from)?;
    let (duration, duration_seconds) = match args.lifetime {
        // At most 30 days, checked by `rule_lifetime`.
        Some(lifetime) => (proto::Duration::Seconds, lifetime.as_secs() as u32),
        None => (args.duration.to_proto(), 0),
    };
    let decided = client
        .decide_blocked_program(proto::DecideBlockedProgramRequest {
            id: program.id.clone(),
            action: action as i32,
            duration: duration as i32,
            duration_seconds,
            inbound_from: from as i32,
        })
        .await
        .map_err(explain)?;

    let allowed = action == proto::Action::Allow;
    let by_port = is_entry_by_port(program, allowed);
    // The rule is stored whether or not the daemon answers this.
    let status = match is_inbound(program) {
        true => client.status().await.ok(),
        false => None,
    };
    let state = status.as_ref().and_then(|s| s.inbound.as_ref());
    if format.is_json() {
        return output::print_json(&serde_json::json!({
            "rule_id": decided.rule_id,
            "action": convert::action_label(action as i32),
            "exe": program.process.as_ref().and_then(|p| opt(&p.exe)),
            "from": if allowed { inbound::from_word(from) } else { None },
            "by_port": by_port,
            "inbound_state": inbound::state_word(state),
            "note": opt(&decided.note),
        }));
    }
    let what = match program.targets.first().filter(|_| by_port) {
        Some(target) => format!(
            "port {} {}, whatever program listens there",
            target.port,
            convert::protocol_label(target.protocol)
        ),
        None => exe(program),
    };
    let open = is_inbound(program).then(|| inbound::not_refused(state));
    let open = open.flatten();
    let done = match (is_inbound(program), allowed) {
        (false, true) => format!("allowed {what}"),
        (false, false) => format!("blocked {what}"),
        (true, true) => format!("{} can reach {what}", inbound::whom(from)),
        (true, false) if open.is_some() => format!("stored a rule that refuses {what}"),
        (true, false) => format!("no other machine can reach {what}"),
    };
    println!("{done} (rule {})", decided.rule_id);
    output::print_note(&decided.note);
    if let Some(open) = open {
        println!("warning: {open}");
    }
    if is_inbound(program) && allowed {
        for line in inbound::other_firewalls(state) {
            println!("note: {line}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program(id: &str) -> proto::BlockedProgram {
        proto::BlockedProgram {
            id: id.into(),
            process: Some(proto::ProcessInfo {
                pid: 4242,
                uid: Some(1000),
                exe: "/usr/bin/curl".into(),
                cmdline: vec!["curl".into(), "https://example.com".into()],
                ..Default::default()
            }),
            direction: proto::Direction::Outbound as i32,
            refused: 12,
            first_unix_ms: 1_700_000_000_000,
            last_unix_ms: 1_700_000_060_000,
            targets: vec![proto::PromptTarget {
                ip: "93.184.216.34".into(),
                port: 443,
                protocol: proto::Protocol::Tcp as i32,
                host: String::new(),
                host_verified: false,
                ..Default::default()
            }],
            reason: proto::BlockedReason::ForNow as i32,
            quiet_until_unix_ms: 1_700_000_600_000,
            cannot_allow_program: true,
            path_sealed: false,
            ..Default::default()
        }
    }

    #[test]
    fn json_shape_is_stable() {
        let v = serde_json::to_value(to_json(&program("1f0a"))).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "id": "1f0a",
                "exe": "/usr/bin/curl",
                "pid": 4242,
                "uid": 1000,
                "cmdline": "curl https://example.com",
                "sha256": null,
                "package": null,
                "provenance": "unknown",
                "direction": "out",
                "service": null,
                "reason": "for_now",
                "refused": 12,
                "first_unix_ms": 1_700_000_000_000i64,
                "first": "2023-11-14T22:13:20+00:00",
                "last_unix_ms": 1_700_000_060_000i64,
                "last": "2023-11-14T22:14:20+00:00",
                "targets": [{
                    "ip": "93.184.216.34",
                    "port": 443,
                    "protocol": "tcp",
                    "host": null,
                    "host_verified": false,
                }],
                "quiet_until_unix_ms": 1_700_000_600_000i64,
                "quiet_until": "2023-11-14T22:23:20+00:00",
                "quiet_until_restart": false,
                "cannot_allow_program": true,
                "cannot_block_program": false,
            })
        );
        // No quiet period is null, not 1970.
        let asked_again = proto::BlockedProgram {
            quiet_until_unix_ms: 0,
            ..program("1f0a")
        };
        let v = serde_json::to_value(to_json(&asked_again)).unwrap();
        assert_eq!(v["quiet_until"], serde_json::Value::Null);
    }

    /// A web page for the local network, refused to 192.168.1.20.
    fn incoming(owner: proto::ListenerOwner, exe: &str, port: u32) -> proto::BlockedProgram {
        proto::BlockedProgram {
            direction: proto::Direction::Inbound as i32,
            owner: owner as i32,
            process: Some(proto::ProcessInfo {
                uid: Some(1000),
                exe: exe.into(),
                ..Default::default()
            }),
            targets: vec![proto::PromptTarget {
                ip: "192.168.1.20".into(),
                port,
                protocol: proto::Protocol::Tcp as i32,
                peer_is_local: true,
                ..Default::default()
            }],
            cannot_allow_program: false,
            ..program("1f0a")
        }
    }

    #[test]
    fn an_incoming_entry_names_its_port_first_and_says_what_a_rule_would_be_about() {
        use proto::ListenerOwner::{None as Nobody, OtherUser, Self_, System};
        let mine = incoming(Self_, "/usr/bin/jellyfin", 8096);
        assert_eq!(last_target(&mine), "tcp :8096 from 192.168.1.20");
        assert_eq!(subject(&mine), "/usr/bin/jellyfin");

        let mut service = incoming(System, "/usr/bin/smbd", 445);
        service.cannot_allow_program = true;
        service.cannot_block_program = true;
        service.process.as_mut().unwrap().service = "smb.service".into();
        assert_eq!(subject(&service), "/usr/bin/smbd (smb.service) (by port)");

        // A file over 64 MiB: the refusal can name it.
        let mut image = incoming(Self_, "/tmp/.mount_x/app", 9000);
        image.cannot_allow_program = true;
        assert!(subject(&image).contains("(allow by port: "));
        for owner in [Self_, OtherUser, Nobody] {
            let mut unknown = incoming(owner, convert::UNKNOWN_EXE, 9000);
            unknown.cannot_block_program = true;
            assert!(subject(&unknown).ends_with(" (by port)"));
            assert!(!subject(&unknown).contains('<'), "{}", subject(&unknown));
        }

        // The search failed. Only what root holds may be the kernel, and only
        // who may not know a program reads that it is somebody else's.
        for (exe, uid, says) in [
            ("", 1000, "a program of another user"),
            (
                convert::UNKNOWN_EXE,
                1000,
                "a program that could not be identified",
            ),
            (convert::UNKNOWN_EXE, 0, "no program found (not identified"),
        ] {
            let mut nameless = incoming(OtherUser, exe, 9000);
            nameless.process.as_mut().unwrap().uid = Some(uid);
            let subject = subject(&nameless);
            assert!(subject.starts_with(says), "{subject}");
        }

        // The other end of a call that is over.
        let mut leftover = incoming(Self_, "/usr/lib/firefox/firefox", 0);
        leftover.reason = proto::BlockedReason::NeverAsked as i32;
        leftover.targets[0].port = *temporary_ports().start();
        assert!(!subject(&leftover).contains("leftover"), "tcp");
        leftover.targets[0].protocol = proto::Protocol::Udp as i32;
        assert!(subject(&leftover).contains("leftover"));

        let v = serde_json::to_value(to_json(&service)).unwrap();
        assert_eq!(v["direction"], "in");
        assert_eq!(v["service"], "smb.service");
        assert_eq!(v["targets"][0]["peer_is_local"], true);
        assert_eq!(v["targets"][0]["peer_is_guest"], false);
    }

    // A program that an old habit would let anybody into.
    #[test]
    fn letting_another_machine_in_always_takes_the_word_of_the_user() {
        use proto::Action::{Allow, Deny};
        use proto::InboundFrom::{Anywhere, LocalNetwork, Unspecified};
        let inbound = incoming(proto::ListenerOwner::Self_, "/usr/bin/jellyfin", 8096);
        let outbound = program("1f0a");
        let who = |p, action, from| who_may_connect(p, action, from).map_err(|e| e.exit_code());
        assert_eq!(who(&inbound, Allow, None), Err(2));
        assert_eq!(who(&inbound, Allow, Some(FromArg::Local)), Ok(LocalNetwork));
        assert_eq!(who(&inbound, Allow, Some(FromArg::Anywhere)), Ok(Anywhere));
        assert_eq!(who(&inbound, Deny, None), Ok(Anywhere));
        assert_eq!(who(&outbound, Allow, None), Ok(Unspecified));
        assert_eq!(who(&outbound, Allow, Some(FromArg::Local)), Err(2));
    }

    #[test]
    fn an_id_prefix_must_name_one_program() {
        let listed = [program("1f0a5c7e"), program("1f0a9999"), program("abcd")];
        assert_eq!(find(&listed, "abcd").unwrap().id, "abcd");
        assert_eq!(find(&listed, "1f0a5").unwrap().id, "1f0a5c7e");
        assert_eq!(find(&listed, "1f0a").unwrap_err().exit_code(), 1);
        for nothing in ["zzz", ""] {
            assert_eq!(find(&listed, nothing).unwrap_err().exit_code(), 3);
        }
    }

    #[test]
    fn a_lifetime_stays_within_what_the_daemon_stores() {
        assert_eq!(rule_lifetime("1h"), Ok(Duration::from_secs(3600)));
        assert_eq!(rule_lifetime("30d"), Ok(Duration::from_secs(2_592_000)));
        for bad in ["0", "31d", "99999999999d"] {
            assert!(rule_lifetime(bad).is_err(), "{bad}");
        }
    }
}
