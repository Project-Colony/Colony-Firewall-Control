//! Incoming connections: what the app, the tray and the command line have to
//! agree on, about a question, about what was refused, and before the filtering
//! is switched on.

use crate::{convert, proto};
use cfc_core::{RuleScope, SrcNet};
use proto::{InboundFrom, InboundListener, InboundSession, InboundState};
use std::collections::BTreeSet;
use std::ops::RangeInclusive;
use std::path::Path;
use std::sync::LazyLock;

/// Whether another machine connects to a program here. The address of the
/// question is the peer's then, and the port is one of this computer.
pub fn is_inbound(ev: &proto::PromptEvent) -> bool {
    let connection = ev.connection.as_ref();
    connection.is_some_and(|c| c.direction() == proto::Direction::Inbound)
}

/// Whether a lasting answer about an incoming connection is about the port of
/// the question, whatever program listens there: no rule can name the program.
/// A refusal can name some that an Allow (`allow`) cannot.
pub fn is_by_port(ev: &proto::PromptEvent, allow: bool) -> bool {
    let process = ev.process.as_ref();
    let named = process.is_some_and(|p| convert::exe_is_rule_scopable(&p.exe));
    is_inbound(ev) && (!named || ev.cannot_block_program || allow && ev.cannot_allow_program)
}

/// Whether the kernel refuses anything at the moment. False also when nobody
/// could read it: what is not known must not be called refused.
pub fn filters(inbound: &proto::InboundStatus) -> bool {
    matches!(inbound.state(), InboundState::On | InboundState::DropsAll)
}

/// How many programs are refused without a rule: those on their way out, and
/// of those other machines were refused the ones that probably need the user.
/// The daemon keeps the second list when the filtering ends, and everybody
/// reaches those programs then.
pub fn blocked_programs(status: &proto::StatusResponse) -> u64 {
    let inbound = status.inbound.as_ref().filter(|i| filters(i));
    status.blocked_programs + inbound.map_or(0, |i| i.blocked)
}

/// The same about an entry of the blocked list.
pub fn is_entry_by_port(p: &proto::BlockedProgram, allow: bool) -> bool {
    p.direction() == proto::Direction::Inbound
        && (p.cannot_block_program || allow && p.cannot_allow_program)
}

/// The UDP ports the kernel hands out by itself, which belong to programs that
/// called out. Read here because the daemon does not say it of a refusal.
pub fn temporary_ports() -> &'static RangeInclusive<u32> {
    static PORTS: LazyLock<RangeInclusive<u32>> = LazyLock::new(|| {
        let text = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range");
        let text = text.unwrap_or_default();
        let mut ports = text.split_whitespace().map(|port| port.parse().ok());
        match (ports.next().flatten(), ports.next().flatten()) {
            (Some(first), Some(last)) => first..=last,
            // What the kernel starts with.
            _ => 32_768..=60_999,
        }
    });
    &PORTS
}

/// Whether all its ports may be gone soon: a client's, not a server's.
pub fn is_temporary(listener: &InboundListener) -> bool {
    !listener.ports.is_empty() && listener.ports.iter().all(|p| p.maybe_temporary)
}

/// The listeners in the order they are shown: what is proposed, then what
/// somebody is connected to, then the others as the daemon sorted them. The
/// temporary ones come last, under a title of their own.
pub fn in_order(list: &proto::ListInboundResponse) -> Vec<&InboundListener> {
    let mut listeners: Vec<_> = list.listeners.iter().collect();
    listeners.sort_by_key(|l| {
        let connected = list.sessions.iter().any(|s| s.listener_id == l.id);
        let proposed = l.suggested() != InboundFrom::Unspecified;
        (is_temporary(l), !proposed, !connected)
    });
    listeners
}

/// Who `listener` stays open to unless the user says otherwise: what the daemon
/// proposes, and nothing else is ever proposed. Not even that where a rule says
/// already who may connect: "SSH from my office" would become "from anywhere",
/// and a refusal of everybody would lose to the new rule, or win over it while
/// the user reads that SSH stays open. Nor for a port that Docker publishes: a
/// rule closes and opens nothing there, and stays when the container is gone.
pub fn proposed(listener: &InboundListener, rules: &[proto::RuleInfo]) -> InboundFrom {
    if is_published(listener) {
        return InboundFrom::Unspecified;
    }
    let decided = listener.allowed_from() != InboundFrom::Unspecified
        || is_open_in_part(listener, rules)
        || matches!(
            refused(listener, rules),
            Refused::Everywhere | Refused::UntilKept
        );
    if decided {
        listener.allowed_from()
    } else {
        listener.suggested()
    }
}

/// Whether [`proposed`] is worth a rule although as many get in already. They do
/// for now only: SSH would close when a rule ends, or with the daemon. Not where
/// a lasting rule lets in fewer, whether it names the port or sshd: "from my
/// office, and from anywhere for an hour" would become "from anywhere".
pub fn is_to_last(listener: &InboundListener, rules: &[proto::RuleInfo]) -> bool {
    let is_narrower = |rule: &proto::RuleInfo| {
        let scope = opens(rule, listener).filter(|_| rule.duration() == proto::Duration::Always);
        let from = scope.map(|scope| match scope.src_net.parse() {
            _ if scope.src_net.is_empty() => InboundFrom::Anywhere,
            Ok(SrcNet::Any) => InboundFrom::Anywhere,
            Ok(SrcNet::Local) => InboundFrom::LocalNetwork,
            Ok(SrcNet::Net(_)) | Err(_) => InboundFrom::Unspecified,
        });
        from.is_some_and(|from| (from as i32) < listener.allowed_from)
    };
    // SSH, and not `.local` names: nobody is locked out without those.
    listener.allowed_for_now
        && listener.suggested() == InboundFrom::Anywhere
        && !is_published(listener)
        && !rules.iter().any(is_narrower)
}

/// Whether Docker publishes the port of `listener`. Connections from other
/// machines then go to the container and past this firewall, whatever the rules
/// say. `docker-proxy` only takes the others, such as those from this computer.
pub fn is_published(listener: &InboundListener) -> bool {
    let process = listener.process.as_ref().filter(|p| p.uid == Some(0));
    process.is_some_and(|p| Path::new(&p.exe).file_name() == Some("docker-proxy".as_ref()))
}

/// Keeps `listener` open to `from`, on the ports it has in the list.
pub fn keep(listener: &InboundListener, from: InboundFrom) -> proto::KeepOpen {
    proto::KeepOpen {
        listener_id: listener.id.clone(),
        from: from as i32,
        ports: listener.ports.clone(),
    }
}

/// For [`proto::SetInboundRequest`]: what a choice made from `list` has seen.
pub fn shown_tcp_ports(list: &proto::ListInboundResponse) -> Vec<u32> {
    let ports = list.listeners.iter().flat_map(|l| &l.ports);
    let tcp = ports.filter(|port| port.protocol() == proto::Protocol::Tcp);
    let ports: BTreeSet<u32> = tcp.map(|port| port.port).collect();
    ports.into_iter().collect()
}

/// Whether a port of SSH is lost because the list did not have it: the next
/// list does.
pub fn is_late(loss: &proto::InboundLoss) -> bool {
    loss.kind() != proto::InboundLossKind::Tunnel && loss.port != 0 && loss.sessions == 0
}

/// Whether the other end of `session` can connect again once each listener is
/// open to whom `from` says, besides what `rules` say.
pub fn comes_back(
    session: &InboundSession,
    listeners: &[InboundListener],
    from: impl Fn(&InboundListener) -> InboundFrom,
    rules: &[proto::RuleInfo],
) -> bool {
    listeners.iter().any(|listener| {
        let mut next = session.clone();
        if session.listener_id.is_empty() {
            // One of SSH, whose server has moved: it can come back on any port
            // the server has now.
            let moved = listener.ports.first();
            let moved = moved.filter(|_| listener.suggested() == InboundFrom::Anywhere);
            let Some(port) = moved else {
                return false;
            };
            next.port = port.port;
        } else if session.listener_id != listener.id {
            return false;
        }
        let_in_again(&next, listener, from(listener), rules)
    })
}

/// The same for one that is connected to `listener`.
fn let_in_again(
    session: &InboundSession,
    listener: &InboundListener,
    from: InboundFrom,
    rules: &[proto::RuleInfo],
) -> bool {
    let kept = match from {
        InboundFrom::Anywhere => true,
        InboundFrom::LocalNetwork => session.peer_is_local,
        InboundFrom::Unspecified => false,
    };
    let port = proto::ListeningPort {
        protocol: proto::Protocol::Tcp as i32,
        port: session.port,
        ..Default::default()
    };
    kept && refusal_that_wins(listener, &port, rules).is_none()
        || rules.iter().any(|rule| lets_in(rule, session, listener))
}

/// The scope of `rule` when it is about somebody reaching `listener` on this
/// port.
fn about<'a>(
    rule: &'a proto::RuleInfo,
    listener: &InboundListener,
    port: &proto::ListeningPort,
) -> Option<&'a proto::RuleScope> {
    let scope = rule.scope.as_ref()?;
    let process = listener.process.as_ref();
    // The daemon does not read the digest of every program it lists.
    let is_this_file = |p: &proto::ProcessInfo| {
        p.sha256 == scope.exe_sha256 || p.sha256.is_empty() && !scope.exe_path.is_empty()
    };
    let is_about = rule.enabled
        && scope.has_direction
        && scope.direction() == proto::Direction::Inbound
        && !scope.has_src_port
        && (scope.exe_path.is_empty() || process.is_some_and(|p| p.exe == scope.exe_path))
        && (scope.exe_sha256.is_empty() || process.is_some_and(is_this_file))
        && (!scope.has_uid || process.and_then(|p| p.uid) == Some(scope.uid))
        && (!scope.has_dst_port || scope.dst_port == port.port)
        && (!scope.has_protocol || scope.protocol == port.protocol);
    is_about.then_some(scope)
}

/// The scope of `rule` when it lets somebody reach `listener` on one of its
/// ports at least.
fn opens<'a>(
    rule: &'a proto::RuleInfo,
    listener: &InboundListener,
) -> Option<&'a proto::RuleScope> {
    let mut ports = listener.ports.iter();
    let scope = ports.find_map(|port| about(rule, listener, port))?;
    (rule.action() == proto::Action::Allow).then_some(scope)
}

/// The scope of `rule` when it refuses everybody on this port of `listener`.
/// One that names a network leaves the others to the rest of the rules.
fn refuses<'a>(
    rule: &'a proto::RuleInfo,
    listener: &InboundListener,
    port: &proto::ListeningPort,
) -> Option<&'a proto::RuleScope> {
    let refusal = matches!(rule.action(), proto::Action::Deny | proto::Action::Reject);
    let for_everybody =
        |scope: &&proto::RuleScope| !matches!(scope.src_net.parse(), Ok(SrcNet::Net(_)));
    about(rule, listener, port).filter(|scope| refusal && for_everybody(scope))
}

/// What the user's own refusals of everybody leave of `listener` once a rule
/// keeps it open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    No,
    /// They close some of its ports, and the rest can be kept open.
    SomePorts,
    /// They close all of it, whatever is kept.
    Everywhere,
    /// They close it now, and would lose to the rule that keeps it open.
    UntilKept,
}

pub fn refused(listener: &InboundListener, rules: &[proto::RuleInfo]) -> Refused {
    let closed = |port: &&proto::ListeningPort| {
        let mut rules = rules.iter();
        rules.any(|rule| refuses(rule, listener, port).is_some())
    };
    let stays_closed =
        |port: &proto::ListeningPort| refusal_that_wins(listener, port, rules).is_some();
    let closed: Vec<_> = listener.ports.iter().filter(closed).collect();
    if closed.is_empty() {
        Refused::No
    } else if !closed.iter().all(|port| stays_closed(port)) {
        Refused::UntilKept
    } else if closed.len() < listener.ports.len() {
        Refused::SomePorts
    } else {
        Refused::Everywhere
    }
}

/// The rule that refuses everybody on this port of `listener` even after the
/// one that keeps it open is stored: by the ranks of [`cfc_core::RuleSet`], and
/// unless the daemon puts the new rule in its place.
pub fn refusal_that_wins<'a>(
    listener: &InboundListener,
    port: &proto::ListeningPort,
    rules: &'a [proto::RuleInfo],
) -> Option<&'a proto::RuleInfo> {
    // A program and its user, or a protocol and its port. A digest would add
    // one, which the list does not tell: the refusal then only wins here.
    const RANK_OF_THE_NEW: u8 = 2;
    let protocol = convert::protocol_label(port.protocol);
    let button = format!("button-in-{protocol}-{}", port.port);
    // What the daemon proposes has a rule with a name of its own.
    let proposed = match listener.suggested() {
        InboundFrom::Unspecified => button.clone(),
        InboundFrom::LocalNetwork => "inbound-mdns".into(),
        InboundFrom::Anywhere => format!("inbound-ssh-{}", port.port),
    };
    let wins = |rule: &proto::RuleInfo, scope: &proto::RuleScope| {
        let filled = |text: &String| (!text.is_empty()).then(|| text.clone());
        let ranked = RuleScope {
            exe_path: filled(&scope.exe_path).map(Into::into),
            exe_sha256: filled(&scope.exe_sha256),
            uid: scope.has_uid.then_some(scope.uid),
            dst_port: scope.has_dst_port.then_some(port.port as u16),
            protocol: scope.has_protocol.then_some(cfc_core::Protocol::Tcp),
            ..RuleScope::any()
        };
        let names_program = ranked.names_program();
        let on_a_port = scope.has_dst_port || scope.has_protocol;
        let replaced = if listener.by_port {
            !ranked.names_owner() && [&button, &proposed].contains(&&rule.name)
        } else {
            ranked.exe_path.is_some() && scope.has_uid && !on_a_port
        };
        !replaced && (names_program && listener.by_port || ranked.specificity() >= RANK_OF_THE_NEW)
    };
    let mut rules = rules.iter();
    rules.find(|rule| refuses(rule, listener, port).is_some_and(|scope| wins(rule, scope)))
}

/// Whether a rule lets some machines reach `listener`, or on some of its ports,
/// which the daemon's list does not tell: it only knows of the local network
/// and of everybody.
pub fn is_open_in_part(listener: &InboundListener, rules: &[proto::RuleInfo]) -> bool {
    listener.allowed_from() == InboundFrom::Unspecified
        && rules.iter().any(|rule| opens(rule, listener).is_some())
}

/// Whether `rule` would let the other end of `session`, which is connected to
/// `listener`, in again.
fn lets_in(rule: &proto::RuleInfo, session: &InboundSession, listener: &InboundListener) -> bool {
    let Some(scope) = opens(rule, listener) else {
        return false;
    };
    let on_port = (!scope.has_dst_port || scope.dst_port == session.port)
        && (!scope.has_protocol || scope.protocol() == proto::Protocol::Tcp);
    on_port
        && (scope.src_net.is_empty()
            || match scope.src_net.parse() {
                Ok(SrcNet::Any) => true,
                Ok(SrcNet::Local) => session.peer_is_local,
                Ok(SrcNet::Net(net)) => {
                    let peer = session.peer_ip.parse::<std::net::IpAddr>();
                    peer.is_ok_and(|peer| net.contains(&peer))
                }
                Err(_) => false,
            })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::Action::{Deny, Reject};
    use proto::Protocol::Tcp;

    fn sshd() -> InboundListener {
        let port = |port| proto::ListeningPort {
            protocol: Tcp as i32,
            port,
            ..Default::default()
        };
        InboundListener {
            process: Some(proto::ProcessInfo {
                exe: "/usr/bin/sshd".into(),
                uid: Some(0),
                ..Default::default()
            }),
            ports: vec![port(22), port(2222)],
            by_port: true,
            suggested: InboundFrom::Anywhere as i32,
            ..Default::default()
        }
    }

    /// An inbound rule for every program, port and address, then `edit`.
    fn rule(action: proto::Action, edit: fn(&mut proto::RuleScope)) -> proto::RuleInfo {
        let mut scope = proto::RuleScope {
            direction: proto::Direction::Inbound as i32,
            has_direction: true,
            ..Default::default()
        };
        edit(&mut scope);
        proto::RuleInfo {
            enabled: true,
            action: action as i32,
            scope: Some(scope),
            ..Default::default()
        }
    }

    fn tcp(scope: &mut proto::RuleScope, port: u32) {
        (scope.has_protocol, scope.protocol) = (true, Tcp as i32);
        (scope.has_dst_port, scope.dst_port) = (true, port);
    }

    fn of_sshd(scope: &mut proto::RuleScope) {
        scope.exe_path = "/usr/bin/sshd".into();
        (scope.has_uid, scope.uid) = (true, 0);
    }

    // "Refuse everything" ranks below the rule that is proposed, so SSH opened
    // to every address against the user's own rule.
    #[test]
    fn nothing_is_proposed_where_a_rule_refuses_everybody() {
        let from = |rules: &[proto::RuleInfo]| (refused(&sshd(), rules), proposed(&sshd(), rules));
        let nothing = InboundFrom::Unspecified;
        assert_eq!(from(&[]), (Refused::No, InboundFrom::Anywhere));
        let both_ports = [rule(Reject, |s| tcp(s, 22)), rule(Deny, |s| tcp(s, 2222))];
        assert_eq!(from(&both_ports), (Refused::Everywhere, nothing));
        assert_eq!(from(&[rule(Deny, of_sshd)]), (Refused::Everywhere, nothing));
        for loses in [
            rule(Deny, |_| {}),
            rule(Deny, |s| s.src_net = "any".into()),
            // Without a protocol it says less than the rule to come.
            rule(Deny, |s| (s.has_dst_port, s.dst_port) = (true, 2222)),
        ] {
            assert_eq!(from(&[loses]), (Refused::UntilKept, nothing));
        }
        // The other port is no less needed for it.
        assert_eq!(
            from(&both_ports[1..]),
            (Refused::SomePorts, InboundFrom::Anywhere)
        );
        for other in [
            rule(Deny, |s| tcp(s, 23)),
            rule(Deny, |s| s.exe_path = "/usr/bin/smbd".into()),
            rule(Deny, |s| s.exe_sha256 = "ab".repeat(32)),
            // It keeps out one network, not everybody.
            rule(Deny, |s| s.src_net = "198.51.100.0/24".into()),
            rule(Deny, |s| s.direction = proto::Direction::Outbound as i32),
            proto::RuleInfo {
                enabled: false,
                ..rule(Deny, |_| {})
            },
        ] {
            assert_eq!(from(&[other]), (Refused::No, InboundFrom::Anywhere));
        }
    }

    /// SSH was open for an hour, and nothing said that it would close then.
    #[test]
    fn a_way_in_that_is_open_for_now_is_kept_unless_a_lasting_rule_is_narrower() {
        let open = |duration: proto::Duration, edit| proto::RuleInfo {
            duration: duration as i32,
            ..rule(proto::Action::Allow, edit)
        };
        use proto::Duration::{Always, Seconds};
        let mut ssh = sshd();
        ssh.allowed_from = InboundFrom::Anywhere as i32;
        ssh.allowed_for_now = true;
        let hour = open(Seconds, |s| tcp(s, 22));
        let program = open(Always, of_sshd);
        assert!(is_to_last(&ssh, &[hour.clone(), program]));
        assert_eq!(
            proposed(&ssh, std::slice::from_ref(&hour)),
            InboundFrom::Anywhere
        );
        // Whom the lasting one lets in, by the port or by the name of sshd.
        let offices: [fn(&mut proto::RuleScope); 2] = [|s| tcp(s, 22), of_sshd];
        for office in offices {
            for (net, is_kept) in [("203.0.113.0/24", false), ("local", false), ("any", true)] {
                let mut lasting = open(Always, office);
                lasting.scope.as_mut().unwrap().src_net = net.into();
                let rules = [hour.clone(), lasting];
                assert_eq!(is_to_last(&ssh, &rules), is_kept, "{net}");
            }
        }
        // For the local network, by the name of sshd: as many, for good.
        let mut local = open(Always, of_sshd);
        local.scope.as_mut().unwrap().src_net = "local".into();
        ssh.allowed_from = InboundFrom::LocalNetwork as i32;
        assert!(is_to_last(&ssh, std::slice::from_ref(&local)));
        ssh.allowed_from = InboundFrom::Anywhere as i32;
        let other = open(Always, |s| tcp(s, 80));
        assert!(is_to_last(&ssh, &[hour.clone(), other]));
        // A program whose rule ends, or `.local` names: somebody wanted that.
        for other in [InboundFrom::Unspecified, InboundFrom::LocalNetwork] {
            ssh.suggested = other as i32;
            assert!(!is_to_last(&ssh, std::slice::from_ref(&hour)));
        }
        ssh.suggested = InboundFrom::Anywhere as i32;
        ssh.allowed_for_now = false;
        assert!(!is_to_last(&ssh, &[hour]));
    }

    #[test]
    fn a_port_of_docker_is_known_by_the_program_of_root() {
        let held_by = |exe: &str, uid| {
            let mut listener = sshd();
            let process = listener.process.as_mut().unwrap();
            (process.exe, process.uid) = (exe.into(), uid);
            // No rule is stored for one, also where a container answers local
            // names or SSH.
            let proposal = proposed(&listener, &[]);
            listener.allowed_from = InboundFrom::Anywhere as i32;
            listener.allowed_for_now = true;
            let is_offered = proposal != InboundFrom::Unspecified;
            assert_eq!(is_to_last(&listener, &[]), is_offered);
            assert_eq!(is_published(&listener), !is_offered);
            !is_offered
        };
        assert!(held_by("/usr/bin/docker-proxy", Some(0)));
        assert!(held_by("/usr/libexec/docker/docker-proxy", Some(0)));
        assert!(
            !held_by("/usr/bin/docker-proxy", Some(1000)),
            "anybody can call one so"
        );
        assert!(!held_by("/usr/bin/docker-proxy", None));
        assert!(!held_by("/usr/bin/dockerd", Some(0)));
    }

    #[test]
    fn a_refusal_wins_by_its_rank_unless_the_new_rule_takes_its_place() {
        let wins = |listener: &InboundListener, refusal: &proto::RuleInfo| {
            let rules = std::slice::from_ref(refusal);
            refusal_that_wins(listener, &listener.ports[0], rules).is_some()
        };
        let mut program = sshd();
        program.by_port = false;
        let everything = rule(Deny, |_| {});
        let port = rule(Deny, |s| tcp(s, 22));
        let whole_program = rule(Deny, of_sshd);
        for (listener, refusal, expected) in [
            (sshd(), &everything, false),
            (sshd(), &port, true),
            // It names a program, and a rule about a port does not.
            (sshd(), &whole_program, true),
            (program.clone(), &port, true),
            (program.clone(), &whole_program, false),
            (program, &everything, false),
        ] {
            assert_eq!(wins(&listener, refusal), expected, "{refusal:?}");
        }
        // The names of the daemon's own rules, also when somebody has turned
        // one into a refusal.
        for name in ["button-in-tcp-22", "inbound-ssh-22"] {
            let named = proto::RuleInfo {
                name: name.into(),
                ..port.clone()
            };
            assert!(!wins(&sshd(), &named), "{name}");
        }

        // Whoever is connected cannot come back past it.
        let session = InboundSession {
            peer_ip: "203.0.113.9".into(),
            port: 22,
            ..Default::default()
        };
        let again = |rules: &[proto::RuleInfo]| {
            let_in_again(&session, &sshd(), InboundFrom::Anywhere, rules)
        };
        assert!(again(&[everything]));
        assert!(!again(&[whole_program]));
    }

    #[test]
    fn what_was_refused_counts_only_while_something_is_filtered() {
        let count = |state: Option<InboundState>| {
            blocked_programs(&proto::StatusResponse {
                blocked_programs: 1,
                inbound: state.map(|state| proto::InboundStatus {
                    state: state as i32,
                    blocked: 3,
                    ..Default::default()
                }),
                ..Default::default()
            })
        };
        for state in [InboundState::On, InboundState::DropsAll] {
            assert_eq!(count(Some(state)), 4);
        }
        for state in [None, Some(InboundState::Off), Some(InboundState::Unknown)] {
            assert_eq!(count(state), 1);
        }
    }

    #[test]
    fn an_entry_says_which_of_its_answers_are_about_the_port() {
        let mut entry = proto::BlockedProgram {
            direction: proto::Direction::Inbound as i32,
            ..Default::default()
        };
        let by_port = |p: &proto::BlockedProgram| [true, false].map(|a| is_entry_by_port(p, a));
        assert_eq!(by_port(&entry), [false, false]);
        entry.cannot_allow_program = true;
        assert_eq!(by_port(&entry), [true, false]);
        entry.cannot_block_program = true;
        assert_eq!(by_port(&entry), [true, true]);
        entry.direction = proto::Direction::Outbound as i32;
        assert_eq!(by_port(&entry), [false, false]);
    }
}
