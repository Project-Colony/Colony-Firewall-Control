//! `cfc blocked`: the programs refused without a rule, and settling one.

use crate::error::{CliError, CliResult};
use crate::humantime;
use crate::output::{self, opt, OutputFormat};
use crate::rules::DurationArg;
use cfc_client::{convert, proto, Client, ClientError};
use std::time::Duration;

#[derive(Debug, clap::Subcommand)]
pub enum BlockedCmd {
    /// Store a rule that allows the program (needs sudo).
    Allow(DecideArgs),
    /// Store a rule that blocks the program (needs sudo).
    Block(DecideArgs),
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
}

pub fn targets_json(targets: &[proto::PromptTarget]) -> Vec<TargetJson<'_>> {
    targets
        .iter()
        .map(|t| TargetJson {
            ip: &t.ip,
            port: t.port,
            protocol: convert::protocol_label(t.protocol),
            host: opt(&t.host),
            host_verified: t.host_verified,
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
    /// One of "for_now" | "unanswered" | "no_ui" | "unknown".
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
    cannot_allow_program: bool,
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
        targets: targets_json(&b.targets),
        quiet_until_unix_ms: b.quiet_until_unix_ms,
        quiet_until: output::rfc3339(b.quiet_until_unix_ms),
        cannot_allow_program: b.cannot_allow_program,
    }
}

fn reason_label(reason: proto::BlockedReason) -> &'static str {
    match reason {
        proto::BlockedReason::ForNow => "blocked for now",
        proto::BlockedReason::Unanswered => "not answered",
        proto::BlockedReason::NoUi => "nobody to ask",
        proto::BlockedReason::NeverAsked => "refused without asking",
        proto::BlockedReason::OutsideRule => "not covered by its rule",
        proto::BlockedReason::Unspecified => "?",
    }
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
    let programs = client.list_blocked_programs().await.map_err(explain)?;
    if format.is_json() {
        return output::print_json(&programs.iter().map(to_json).collect::<Vec<_>>());
    }
    if programs.is_empty() {
        println!("(no blocked programs)");
        return Ok(());
    }
    println!(
        "{:<8}  {:<5}  {:>7}  {:<19}  {:<15}  {:<11}  {:<28}  program",
        "id", "uid", "refused", "last refused", "reason", "quiet until", "last target"
    );
    for b in &programs {
        println!(
            "{:<8}  {:<5}  {:>7}  {:<19}  {:<15}  {:<11}  {:<28}  {}{}",
            b.id.chars().take(8).collect::<String>(),
            convert::uid_label(b.process.as_ref().and_then(|p| p.uid)),
            b.refused,
            output::local_datetime(b.last_unix_ms),
            reason_label(b.reason()),
            if b.quiet_until_unix_ms > 0 {
                output::local_time(b.quiet_until_unix_ms)
            } else {
                "-".into()
            },
            b.targets.first().map_or("?".into(), |t| {
                let host = opt(&t.host).unwrap_or(&t.ip);
                let protocol = convert::protocol_label(t.protocol);
                output::truncate(&format!("{protocol} {host}:{}", t.port), 28)
            }),
            exe(b),
            if b.cannot_allow_program {
                " (block only: its file could not be identified)"
            } else {
                ""
            },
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

pub async fn decide(client: &mut Client, cmd: BlockedCmd, format: OutputFormat) -> CliResult {
    let (action, args) = match cmd {
        BlockedCmd::Allow(args) => (proto::Action::Allow, args),
        BlockedCmd::Block(args) => (proto::Action::Deny, args),
    };
    let programs = client.list_blocked_programs().await.map_err(explain)?;
    let program = find(&programs, &args.id)?;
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
            ..Default::default()
        })
        .await
        .map_err(explain)?;

    if format.is_json() {
        return output::print_json(&serde_json::json!({
            "rule_id": decided.rule_id,
            "action": convert::action_label(action as i32),
            "exe": program.process.as_ref().and_then(|p| opt(&p.exe)),
            "note": opt(&decided.note),
        }));
    }
    let done = if action == proto::Action::Allow {
        "allowed"
    } else {
        "blocked"
    };
    println!("{done} {} (rule {})", exe(program), decided.rule_id);
    if let Some(note) = opt(&decided.note) {
        println!("note: {note}");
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
                "cannot_allow_program": true,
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
