//! Which ports the kernel lets in by itself when it cannot ask the daemon.
//!
//! A lasting rule that opens a port by its number has said yes already: SSH
//! must not close because the daemon is dead, or because somebody floods the
//! port. The kernel gets those ports in sets, and accepts from them what the
//! daemon could not judge. A port and a source may only be in the sets when
//! the daemon would accept them for any program that can be behind the port;
//! in doubt they stay out, and the port closes with the daemon.

use crate::sock_diag::LocalSocket;
use cfc_core::{Action, Direction, Duration, Protocol, Rule, SrcNet};
use ipnet::IpNet;
use std::collections::BTreeSet;

/// The protocols whose ports a rule can open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    pub(super) fn protocol(self) -> Protocol {
        match self {
            Self::Tcp => Protocol::Tcp,
            Self::Udp => Protocol::Udp,
        }
    }

    /// Its name in nft.
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// A port of one protocol.
pub type Port = (Transport, u16);
/// A port, and the uid of a socket on it.
pub type Holder = (Port, u32);
/// A port, and the network it is open or closed to.
pub type PortFrom = (Transport, u16, IpNet);

/// The content of the five sets of the inbound table. The table keeps IPv4
/// and IPv6 networks apart; here they are together.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sets {
    /// Open to everyone.
    pub open: BTreeSet<Port>,
    /// Open to one network.
    pub open_from: BTreeSet<PortFrom>,
    /// Closed to one network, on that port only. Wins over the other two.
    pub shut: BTreeSet<PortFrom>,
}

/// What the sets depend on besides the rules.
#[derive(Debug, Clone, Default)]
pub struct Host {
    /// [`crate::local_net::networks`].
    pub networks: Vec<IpNet>,
    /// Those of them that a peer of a VPN can have an address of, see
    /// [`crate::local_net::shared_networks`]. The kernel's sets do not know
    /// the interface, so for them these are nobody's.
    pub shared: Vec<IpNet>,
    /// [`crate::sock_diag::listeners`]. `None` when it could not be read:
    /// then every refusal counts.
    pub sockets: Option<Vec<LocalSocket>>,
    /// Who held a port before they left it. Empty for the computer as it is
    /// now: see [`super::remembered`].
    pub left_by: BTreeSet<Holder>,
    /// `net.ipv4.ip_unprivileged_port_start`: only root opens a port below.
    pub unprivileged_from: u16,
    /// `net.ipv4.ip_local_port_range`, for the text of the table.
    pub ephemeral: (u16, u16),
}

impl Host {
    /// Who has a socket on which port. Root only with one that takes packets
    /// from anyone: only that says that the port is root's.
    pub(super) fn holders(&self) -> impl Iterator<Item = Holder> + '_ {
        let sockets = self.sockets.iter().flatten();
        let counts = |s: &&LocalSocket| s.info.uid != 0 || s.is_open();
        sockets.filter(counts).filter_map(|s| {
            let transport = match s.protocol {
                Protocol::Tcp => Transport::Tcp,
                Protocol::Udp => Transport::Udp,
                _ => return None,
            };
            Some(((transport, s.local.1), s.info.uid))
        })
    }
}

impl Sets {
    /// The sets for `rules`.
    pub fn of(rules: &[Rule], host: &Host, now_unix_ms: i64) -> Self {
        let (allows, refusals): (Vec<&Rule>, Vec<&Rule>) = rules
            .iter()
            .filter(|r| r.enabled && !r.is_expired(now_unix_ms))
            .filter(|r| r.scope.direction == Some(Direction::Inbound))
            .partition(|r| r.action == Action::Allow);
        let mut sets = Self::default();
        for allow in allows {
            let Some((port, sources)) = opened_by_number(allow, host) else {
                continue;
            };
            for source in sources {
                let counts = |refusal: &&&Rule| {
                    could_win(refusal, allow)
                        && is_about(refusal, port, source)
                        && !is_harmless(refusal, port, host)
                };
                // The networks refused, or `None` when one of the refusals
                // cannot be told by its source.
                let shut: Option<Vec<IpNet>> = refusals
                    .iter()
                    .filter(counts)
                    .map(|refusal| match refusal.scope.src_net {
                        Some(SrcNet::Net(net)) => Some(net.trunc()),
                        _ => None,
                    })
                    .collect();
                let Some(shut) = shut else {
                    continue;
                };
                let (transport, number) = port;
                match source {
                    None => {
                        sets.open.insert(port);
                    }
                    Some(net) => {
                        sets.open_from.insert((transport, number, net));
                    }
                }
                sets.shut
                    .extend(shut.into_iter().map(|net| (transport, number, net)));
            }
        }
        sets.open_from = without_contained(sets.open_from);
        sets.shut = without_contained(sets.shut);
        sets
    }

    /// Whether the port is open to somebody.
    pub fn opens(&self, transport: Transport, port: u16) -> bool {
        let mut from = self.open_from.iter();
        self.open.contains(&(transport, port))
            || from.any(|(t, p, _)| (*t, *p) == (transport, port))
    }

    /// The ports that a rule opens to the local network, of which a part is
    /// left out here because it is [`Host::shared`].
    pub fn half_open(&self, rules: &[Rule], host: &Host, now_unix_ms: i64) -> BTreeSet<Port> {
        if host.shared.is_empty() {
            return BTreeSet::new();
        }
        let counts = |r: &&Rule| {
            r.enabled
                && !r.is_expired(now_unix_ms)
                && r.action == Action::Allow
                && r.scope.direction == Some(Direction::Inbound)
                && r.scope.src_net == Some(SrcNet::Local)
        };
        let ports = rules.iter().filter(counts);
        let ports = ports.filter_map(|r| opened_by_number(r, host).map(|(port, _)| port));
        ports.filter(|port| !self.open.contains(port)).collect()
    }

    /// Whether `next` closes something that these sets open.
    pub fn closes(&self, next: &Self) -> bool {
        !(self.open.is_subset(&next.open)
            && self.open_from.is_subset(&next.open_from)
            && next.shut.is_subset(&self.shut))
    }
}

/// The port a lasting rule opens by its number. `None` for one that says
/// anything more besides a source, or less: it needs the daemon.
pub(crate) fn port_opened_for_good(allow: &Rule) -> Option<Port> {
    let scope = &allow.scope;
    let nothing_else = !scope.names_owner()
        && scope.parent_exe.is_none()
        && scope.dst_host.is_none()
        && scope.dst_net.is_none()
        && scope.src_port.is_none();
    if !nothing_else || allow.duration != Duration::Always {
        return None;
    }
    let transport = match scope.protocol? {
        Protocol::Tcp => Transport::Tcp,
        Protocol::Udp => Transport::Udp,
        _ => return None,
    };
    Some((transport, scope.dst_port?))
}

/// The same with the networks it opens the port to: `None` for everyone.
fn opened_by_number(allow: &Rule, host: &Host) -> Option<(Port, Vec<Option<IpNet>>)> {
    let port = port_opened_for_good(allow)?;
    let sources = match allow.scope.src_net {
        None | Some(SrcNet::Any) => vec![None],
        Some(SrcNet::Net(net)) => vec![Some(net.trunc())],
        // The answer to a forged source leaves by the local card, so it opens
        // no TCP connection. One forged UDP datagram is enough, and the sets
        // do not know the interface: such a rule needs the daemon.
        Some(SrcNet::Local) if port.0 == Transport::Udp => return None,
        // Not from a network whose answers can leave by a VPN.
        Some(SrcNet::Local) => {
            let own = host.networks.iter().filter(|n| !host.shared.contains(n));
            own.map(|net| Some(net.trunc())).collect()
        }
    };
    Some((port, sources))
}

/// Whether `refusal` can win against `allow`, which names no program, where
/// both match. The precedence of [`cfc_core::RuleSet::lookup`].
fn could_win(refusal: &Rule, allow: &Rule) -> bool {
    refusal.scope.names_program() || refusal.scope.specificity() >= allow.scope.specificity()
}

/// Whether `refusal` can match a packet to `port` from `source`.
fn is_about(refusal: &Rule, (transport, port): Port, source: Option<IpNet>) -> bool {
    let scope = &refusal.scope;
    let same_protocol = match scope.protocol {
        None => true,
        // The matcher lets such a legacy rule stand for any protocol.
        Some(Protocol::Other(_)) => scope.dst_host.is_some(),
        Some(protocol) => protocol == transport.protocol(),
    };
    let same_source = match (scope.src_net, source) {
        (Some(SrcNet::Net(refused)), Some(net)) => refused.contains(&net) || net.contains(&refused),
        _ => true,
    };
    same_protocol && same_source && scope.dst_port.is_none_or(|refused| refused == port)
}

/// Whether `refusal` is about a user whose programs cannot be behind `port`:
/// only root can open it, or root holds it, and that user has no socket on
/// it. Without this, one click on "Block" for any program would close SSH
/// when the daemon dies.
///
/// Known limits: the sets are computed again every minute, so a blocked
/// program that starts to listen is reachable until then when the daemon
/// cannot be asked, and one that takes the port of a stopped root service
/// stays so while the daemon is dead.
fn is_harmless(refusal: &Rule, port: Port, host: &Host) -> bool {
    let Some(uid) = refusal.scope.uid.filter(|uid| *uid != 0) else {
        return false;
    };
    if host.sockets.is_none() {
        return false;
    }
    let now: Vec<u32> = host
        .holders()
        .filter(|h| h.0 == port)
        .map(|h| h.1)
        .collect();
    let left_by = |uid| host.left_by.contains(&(port, uid));
    let of_root =
        port.1 < host.unprivileged_from || now.contains(&0) || now.is_empty() && left_by(0);
    of_root && !now.contains(&uid) && !left_by(uid)
}

/// Drops the networks that another one contains, for the same port. nft
/// refuses the whole text otherwise, in most orders and in all of them for
/// the shut sets.
fn without_contained(nets: BTreeSet<PortFrom>) -> BTreeSet<PortFrom> {
    let mut kept = BTreeSet::new();
    let mut last: Option<PortFrom> = None;
    // Sorted by address, then by prefix length: a network comes before those
    // it contains, and nothing else lies between them.
    for (transport, port, net) in nets {
        let inside =
            last.is_some_and(|(t, p, outer)| (t, p) == (transport, port) && outer.contains(&net));
        if !inside {
            last = Some((transport, port, net));
            kept.insert((transport, port, net));
        }
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbound::testing::{allow_port, deny, socket};
    use cfc_core::{Connection, Process, RuleScope, RuleSet};
    use proptest::option::weighted;
    use proptest::prelude::*;
    use proptest::sample::{select, subsequence};
    use std::net::IpAddr;
    use Transport::{Tcp, Udp};

    fn net(text: &str) -> IpNet {
        text.parse().unwrap()
    }

    fn host() -> Host {
        Host {
            networks: vec![net("192.168.1.0/24"), net("fd00:1::/64")],
            sockets: Some(vec![socket(Tcp, 22, 0)]),
            unprivileged_from: 1024,
            ephemeral: (32768, 60999),
            ..Host::default()
        }
    }

    fn sets(rules: &[Rule]) -> Sets {
        Sets::of(rules, &host(), 0)
    }

    fn ports(open: &[(Transport, u16)]) -> BTreeSet<Port> {
        open.iter().copied().collect()
    }

    fn nets(open: &[(Transport, u16, &str)]) -> BTreeSet<PortFrom> {
        open.iter().map(|(t, p, n)| (*t, *p, net(n))).collect()
    }

    /// `rule` with another scope.
    fn with(mut rule: Rule, change: impl FnOnce(&mut RuleScope)) -> Rule {
        change(&mut rule.scope);
        rule
    }

    /// A refusal of one program of a user, as "Block" stores it.
    fn block(uid: u32) -> Rule {
        with(deny(), |s| {
            s.exe_path = Some("/home/u/server".into());
            s.uid = Some(uid);
        })
    }

    #[test]
    fn a_lasting_rule_opens_its_port_by_number() {
        let found = sets(&[
            allow_port(Tcp, 22, None),
            allow_port(Udp, 53, Some("any")),
            allow_port(Tcp, 80, Some("192.0.2.77/24")),
            allow_port(Udp, 81, Some("2001:db8::/32")),
        ]);
        assert_eq!(found.open, ports(&[(Tcp, 22), (Udp, 53)]));
        assert_eq!(
            found.open_from,
            nets(&[(Tcp, 80, "192.0.2.0/24"), (Udp, 81, "2001:db8::/32")])
        );
        assert!(found.shut.is_empty());
    }

    #[test]
    fn a_rule_that_says_more_or_less_needs_the_daemon() {
        let ssh = || allow_port(Tcp, 22, None);
        let mut rules = vec![
            with(ssh(), |s| s.uid = Some(0)),
            with(ssh(), |s| s.exe_path = Some("/usr/bin/sshd".into())),
            with(ssh(), |s| s.exe_sha256 = Some("ab".repeat(32))),
            with(ssh(), |s| s.src_port = Some(5000)),
            with(ssh(), |s| s.dst_port = None),
            with(ssh(), |s| s.protocol = None),
            with(ssh(), |s| s.protocol = Some(Protocol::Icmp)),
            with(ssh(), |s| s.direction = None),
            with(ssh(), |s| s.direction = Some(Direction::Outbound)),
        ];
        rules.push(Rule {
            enabled: false,
            ..ssh()
        });
        for duration in [
            Duration::Once,
            Duration::UntilRestart,
            Duration::Seconds(u32::MAX),
        ] {
            rules.push(Rule { duration, ..ssh() });
        }
        for rule in rules {
            assert_eq!(
                sets(std::slice::from_ref(&rule)),
                Sets::default(),
                "{rule:?}"
            );
        }
    }

    /// sshd on a high port has stopped before the daemon. "Block" for some
    /// program of a user says nothing about its port until such a program is
    /// there.
    #[test]
    fn a_port_root_has_left_is_still_roots() {
        let rules = [allow_port(Tcp, 2222, None), block(1000)];
        let opens = |left_by: &[Holder], held: Vec<LocalSocket>| {
            let host = Host {
                sockets: Some(held),
                left_by: left_by.iter().copied().collect(),
                ..host()
            };
            !Sets::of(&rules, &host, 0).open.is_empty()
        };
        let by = |uid| ((Tcp, 2222), uid);
        assert!(!opens(&[], vec![]));
        assert!(opens(&[by(0)], vec![]));
        assert!(!opens(&[((Udp, 2222), 0)], vec![]));
        assert!(!opens(&[by(0)], vec![socket(Tcp, 2222, 1000)]));
        assert!(!opens(&[by(0)], vec![socket(Tcp, 2222, 1001)]));
        // The blocked user had it too, and somebody else did.
        assert!(!opens(&[by(0), by(1000)], vec![]));
        assert!(!opens(&[by(0), by(1000)], vec![socket(Tcp, 2222, 0)]));
        assert!(opens(&[by(0), by(1001)], vec![]));
    }

    /// SSH set to "local network" stays reachable from there when the daemon
    /// dies. A UDP port does not: one datagram with a forged source is enough.
    #[test]
    fn local_opens_tcp_to_the_networks_of_the_moment() {
        let rules = [
            allow_port(Tcp, 22, Some("local")),
            allow_port(Udp, 34197, Some("local")),
        ];
        let found = sets(&rules);
        assert_eq!(
            found.open_from,
            nets(&[(Tcp, 22, "192.168.1.0/24"), (Tcp, 22, "fd00:1::/64")])
        );
        assert!(found.open.is_empty());
        // A VPN has some addresses of the first.
        let with_vpn = Host {
            shared: vec![net("192.168.1.0/24")],
            ..host()
        };
        let found = Sets::of(&rules, &with_vpn, 0);
        assert_eq!(found.open_from, nets(&[(Tcp, 22, "fd00:1::/64")]));
        let half = |rules: &[Rule], host: &Host| found.half_open(rules, host, 0);
        assert_eq!(half(&rules, &with_vpn), ports(&[(Tcp, 22)]));
        assert!(half(&rules, &host()).is_empty());
        let by_number = [allow_port(Tcp, 22, Some("192.168.1.0/24"))];
        assert!(half(&by_number, &with_vpn).is_empty());
        let before_the_network = Host {
            networks: Vec::new(),
            ..host()
        };
        assert_eq!(Sets::of(&rules, &before_the_network, 0), Sets::default());
    }

    #[test]
    fn a_banned_network_is_shut_out_of_that_port_only() {
        let ban = with(deny(), |s| {
            s.src_net = Some("203.0.113.0/24".parse().unwrap());
            s.dst_port = Some(443);
        });
        let found = sets(&[allow_port(Tcp, 22, None), allow_port(Tcp, 443, None), ban]);
        assert_eq!(found.open, ports(&[(Tcp, 22), (Tcp, 443)]));
        assert_eq!(found.shut, nets(&[(Tcp, 443, "203.0.113.0/24")]));
    }

    /// One predicate against two: the ban never wins, with the daemon alive
    /// either.
    #[test]
    fn a_less_specific_refusal_changes_nothing() {
        let ssh = allow_port(Tcp, 22, None);
        let ban = with(deny(), |s| {
            s.src_net = Some("203.0.113.0/24".parse().unwrap())
        });
        let all_tcp = with(deny(), |s| s.protocol = Some(Protocol::Tcp));
        assert_eq!(sets(&[ssh.clone(), ban, all_tcp]), sets(&[ssh]));
    }

    /// The administrators' own network keeps SSH when a wider one is refused
    /// on every port.
    #[test]
    fn a_narrower_allow_beats_the_refusal_of_a_wider_network() {
        let refused = with(deny(), |s| {
            s.src_net = Some("10.0.0.0/8".parse().unwrap());
            s.protocol = Some(Protocol::Tcp);
        });
        let found = sets(&[
            allow_port(Tcp, 443, None),
            allow_port(Tcp, 22, Some("10.0.0.0/25")),
            refused,
        ]);
        assert_eq!(found.open_from, nets(&[(Tcp, 22, "10.0.0.0/25")]));
        assert_eq!(found.shut, nets(&[(Tcp, 443, "10.0.0.0/8")]));
    }

    #[test]
    fn blocking_a_users_program_leaves_the_ports_of_root_open() {
        let (ssh, game) = (allow_port(Tcp, 22, None), allow_port(Tcp, 34197, None));
        let both = [ssh.clone(), game.clone(), block(1000)];
        assert_eq!(sets(&both).open, ports(&[(Tcp, 22)]));
        // With a source as well.
        let from_lan = with(block(1000), |s| {
            s.src_net = Some("192.168.1.0/24".parse().unwrap())
        });
        let found = sets(&[ssh.clone(), game.clone(), from_lan]);
        assert_eq!(found.open, ports(&[(Tcp, 22), (Tcp, 34197)]));
        assert_eq!(found.shut, nets(&[(Tcp, 34197, "192.168.1.0/24")]));
        // A root service on a high port, then the user's own socket beside it.
        let mut busy = host();
        busy.sockets = Some(vec![socket(Tcp, 34197, 0)]);
        assert_eq!(
            Sets::of(&both, &busy, 0).open,
            ports(&[(Tcp, 22), (Tcp, 34197)])
        );
        busy.sockets = Some(vec![socket(Tcp, 34197, 0), socket(Tcp, 34197, 1000)]);
        assert_eq!(Sets::of(&both, &busy, 0).open, ports(&[(Tcp, 22)]));
        busy.sockets = Some(vec![socket(Tcp, 22, 0), socket(Tcp, 22, 1000)]);
        assert!(Sets::of(&both, &busy, 0).open.is_empty());
        // Nobody can tell who listens.
        busy.sockets = None;
        assert!(Sets::of(&both, &busy, 0).open.is_empty());
        // A program of root can be behind any port.
        assert!(sets(&[ssh, game, block(0)]).open.is_empty());
    }

    #[test]
    fn a_disabled_or_expired_refusal_does_not_count() {
        let ssh = allow_port(Tcp, 22, None);
        let refusal = with(deny(), |s| s.dst_port = Some(22));
        let refusal = with(refusal, |s| s.protocol = Some(Protocol::Tcp));
        assert!(sets(&[ssh.clone(), refusal.clone()]).open.is_empty());
        let mut off = refusal.clone();
        off.enabled = false;
        let mut over = refusal;
        over.duration = Duration::Seconds(60);
        assert!(sets(&[ssh.clone(), over.clone()]).open.is_empty());
        let later = over.created_at.timestamp_millis() + 60_000;
        assert_eq!(
            Sets::of(&[ssh, off, over], &host(), later).open,
            ports(&[(Tcp, 22)])
        );
    }

    #[test]
    fn a_network_inside_another_is_dropped() {
        let given = nets(&[
            (Tcp, 22, "10.0.0.0/8"),
            (Tcp, 22, "10.0.0.0/16"),
            (Tcp, 22, "10.5.0.0/16"),
            (Tcp, 22, "10.5.1.0/24"),
            (Tcp, 22, "11.0.0.0/8"),
            (Tcp, 23, "10.5.0.0/16"),
            (Udp, 22, "10.5.0.0/16"),
            (Tcp, 22, "fd00::/8"),
            (Tcp, 22, "fd00:1::/64"),
        ]);
        let kept = nets(&[
            (Tcp, 22, "10.0.0.0/8"),
            (Tcp, 22, "11.0.0.0/8"),
            (Tcp, 23, "10.5.0.0/16"),
            (Udp, 22, "10.5.0.0/16"),
            (Tcp, 22, "fd00::/8"),
        ]);
        assert_eq!(without_contained(given), kept);
    }

    #[test]
    fn closing_is_told_from_opening() {
        let ssh = sets(&[allow_port(Tcp, 22, None)]);
        let both = sets(&[allow_port(Tcp, 22, None), allow_port(Tcp, 80, None)]);
        assert!(!ssh.closes(&both) && both.closes(&ssh));
        assert!(!ssh.closes(&ssh));
        let banned = Sets {
            shut: nets(&[(Tcp, 22, "10.0.0.0/8")]),
            ..ssh.clone()
        };
        assert!(ssh.closes(&banned) && !banned.closes(&ssh));
    }

    const PORTS: [u16; 3] = [22, 8080, 40_000];
    const NETS: [&str; 8] = [
        "10.0.0.0/8",
        "10.1.0.0/16",
        "10.1.2.3/32",
        "0.0.0.0/0",
        "fd00::/8",
        "fd00:1::/64",
        "::/0",
        "192.168.1.0/24",
    ];
    const SOURCES: [&str; 7] = [
        "10.9.9.9",
        "10.1.9.9",
        "10.1.2.3",
        "192.168.1.5",
        "203.0.113.1",
        "fd00:1::5",
        "2001:db8::1",
    ];
    const UIDS: [u32; 3] = [0, 1000, 1001];
    const PROGRAMS: [&str; 2] = ["/usr/bin/a", "/home/u/b"];

    /// Any inbound rule the store could hold, valid or not, and more often
    /// than not one that opens a port by its number.
    fn any_rule() -> impl Strategy<Value = Rule> {
        let source = prop_oneof![
            6 => select(&NETS[..]).prop_map(|n| Some(n.parse().unwrap())),
            2 => Just(Some(SrcNet::Local)),
            1 => Just(Some(SrcNet::Any)),
            4 => Just(None),
        ];
        let owner = (
            weighted(0.25, select(&PROGRAMS[..])),
            weighted(0.1, select(&["aa", "bb"][..])),
            weighted(0.3, select(&UIDS[..])),
        );
        let flow = (
            weighted(0.7, select(&PORTS[..])),
            weighted(
                0.7,
                prop_oneof![
                    10 => Just(Protocol::Tcp),
                    5 => Just(Protocol::Udp),
                    3 => Just(Protocol::Icmp),
                    1 => Just(Protocol::Other(99)),
                ],
            ),
            weighted(0.05, Just(5000u16)),
            weighted(0.06, Just("me.example".to_string())),
            weighted(0.03, Just(net("198.51.100.0/24"))),
        );
        let kind = (
            select(&[Action::Allow, Action::Allow, Action::Deny, Action::Reject][..]),
            select(
                &[
                    Duration::Always,
                    Duration::Always,
                    Duration::Always,
                    Duration::UntilRestart,
                    Duration::Seconds(1),
                    Duration::Seconds(u32::MAX),
                ][..],
            ),
            prop::bool::weighted(0.9),
            0i64..4,
        );
        (source, owner, flow, kind).prop_map(
            |(
                src_net,
                (exe, sha, uid),
                (dst_port, protocol, src_port, dst_host, dst_net),
                kind,
            )| {
                let (action, duration, enabled, second) = kind;
                let scope = RuleScope {
                    direction: Some(Direction::Inbound),
                    exe_path: exe.map(Into::into),
                    exe_sha256: sha.map(Into::into),
                    uid,
                    dst_port,
                    protocol,
                    src_net,
                    src_port,
                    dst_host,
                    dst_net,
                    ..RuleScope::any()
                };
                let mut rule = Rule::new("", action, scope);
                rule.duration = duration;
                rule.enabled = enabled;
                rule.created_at = chrono::DateTime::from_timestamp(second, 0).unwrap();
                rule
            },
        )
    }

    fn any_host() -> impl Strategy<Value = Host> {
        let sockets = prop::collection::vec(
            (
                select(&[Tcp, Udp][..]),
                select(&PORTS[..]),
                select(&UIDS[..]),
            ),
            0..5,
        );
        let networks = vec![
            net("10.1.0.0/16"),
            net("192.168.1.0/24"),
            net("fd00:1::/64"),
        ];
        (
            subsequence(networks.clone(), 0..=3),
            weighted(0.3, subsequence(networks, 1..=2)),
            weighted(0.9, sockets),
            select(&[0, 1024, 8081][..]),
        )
            .prop_map(|(networks, shared, sockets, unprivileged_from)| Host {
                networks,
                shared: shared.unwrap_or_default(),
                sockets: sockets
                    .map(|s| s.into_iter().map(|(t, p, uid)| socket(t, p, uid)).collect()),
                unprivileged_from,
                ephemeral: (32768, 60999),
                ..Host::default()
            })
    }

    /// Late enough for `Seconds(1)` to be over.
    const NOW: i64 = 60_000;

    proptest! {
        #![proptest_config(ProptestConfig { cases: 20_000, ..ProptestConfig::default() })]

        /// What the kernel lets in by itself is what the daemon would let in,
        /// whoever is behind the port: a program of a user who has a socket
        /// there now, root's, or anybody's on a port that anybody can take.
        /// Also when the caller comes through a VPN with an address of a
        /// network that is shared with it.
        #[test]
        fn the_kernel_opens_nothing_the_daemon_would_refuse(
            rules in prop::collection::vec(any_rule(), 1..8),
            host in any_host(),
        ) {
            let sets = Sets::of(&rules, &host, NOW);
            let mut set = RuleSet { rules };
            set.sort_deterministic();

            for list in [&sets.open_from, &sets.shut] {
                for a in list {
                    for b in list {
                        let apart = (a.0, a.1) != (b.0, b.1) || !a.2.contains(&b.2);
                        prop_assert!(a == b || apart, "{a:?} contains {b:?}");
                    }
                }
            }

            for transport in [Tcp, Udp] {
                for port in PORTS {
                    let mut behind: Vec<u32> = host.sockets.iter().flatten()
                        .filter(|s| s.protocol == transport.protocol() && s.local.1 == port)
                        .map(|s| s.info.uid)
                        .collect();
                    if port >= host.unprivileged_from && !behind.contains(&0) {
                        // Nobody of root keeps the others off it.
                        behind.extend(UIDS);
                    }
                    behind.push(0);
                    for source in SOURCES {
                        let source: IpAddr = source.parse().unwrap();
                        let holds = |list: &BTreeSet<PortFrom>| list.iter()
                            .any(|(t, p, n)| (*t, *p) == (transport, port) && n.contains(&source));
                        let open = sets.open.contains(&(transport, port)) || holds(&sets.open_from);
                        if !open || holds(&sets.shut) {
                            continue;
                        }
                        let contains = |nets: &[IpNet]| nets.iter().any(|n| n.contains(&source));
                        let by_card = contains(&host.networks);
                        let ways = [by_card, by_card && !contains(&host.shared)];
                        for (local_port, src_local) in [(5000, ways[0]), (5001, ways[0]), (5000, ways[1])] {
                            let mut packet = Connection::new(
                                transport.protocol(),
                                Direction::Inbound,
                                source,
                                local_port,
                                "198.51.100.7".parse().unwrap(),
                                port,
                            );
                            packet.src_local = src_local;
                            for uid in &behind {
                                for exe in PROGRAMS {
                                    let program = Process {
                                        exe: exe.into(),
                                        exe_confirmed: true,
                                        uid: Some(*uid),
                                        sha256: Some("aa".into()),
                                        ..Process::unknown(1)
                                    };
                                    let answer = set.lookup(&packet, &program, NOW);
                                    prop_assert!(
                                        answer.rule().is_some_and(|r| r.action == Action::Allow),
                                        "{packet:?}\n{program:?}\n{answer:?}\n{sets:?}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
