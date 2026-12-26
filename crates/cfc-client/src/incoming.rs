//! Incoming connections: what the app, the tray and the command line have to
//! agree on, about a question and before the filtering is switched on.

use crate::{convert, proto};
use cfc_core::SrcNet;
use proto::{InboundFrom, InboundListener, InboundSession};
use std::ops::RangeInclusive;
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
/// already who may connect, or "SSH from my office" would become "from
/// anywhere".
pub fn proposed(listener: &InboundListener, rules: &[proto::RuleInfo]) -> InboundFrom {
    let decided =
        listener.allowed_from() != InboundFrom::Unspecified || is_open_in_part(listener, rules);
    if decided {
        listener.allowed_from()
    } else {
        listener.suggested()
    }
}

/// Whether the other end of `session`, which is connected to `listener`, can
/// connect again once `listener` is open to `from` besides what `rules` say.
pub fn let_in_again(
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
    kept || rules.iter().any(|rule| lets_in(rule, session, listener))
}

/// The scope of `rule` when it lets somebody reach `listener` on one of its
/// ports at least.
fn opens<'a>(
    rule: &'a proto::RuleInfo,
    listener: &InboundListener,
) -> Option<&'a proto::RuleScope> {
    let scope = rule.scope.as_ref()?;
    let process = listener.process.as_ref();
    let on_port = |p: &proto::ListeningPort| {
        (!scope.has_dst_port || scope.dst_port == p.port)
            && (!scope.has_protocol || scope.protocol == p.protocol)
    };
    let opens = rule.enabled
        && rule.action() == proto::Action::Allow
        && scope.has_direction
        && scope.direction() == proto::Direction::Inbound
        && !scope.has_src_port
        && (scope.exe_path.is_empty() || process.is_some_and(|p| p.exe == scope.exe_path))
        && (!scope.has_uid || process.and_then(|p| p.uid) == Some(scope.uid))
        && listener.ports.iter().any(on_port);
    opens.then_some(scope)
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
