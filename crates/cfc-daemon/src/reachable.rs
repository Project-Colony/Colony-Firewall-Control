//! What other machines can reach on this one: the programs that listen, the
//! connections they have open here now, and the ways in that filtering would
//! close.
//!
//! [`Machine::reachable`] reads all of it from the kernel at one moment. The
//! rest of this file is about what was read and touches nothing: whom the
//! rules let in ([`allowed_from`]), which ways in they close ([`losses`]) and
//! which SSH ports they forget ([`ssh_ports_without_rule`]).

use crate::inbound::sets::port_opened_for_good;
use crate::local_net::{self, Peer};
use crate::process_resolve::policy_exe_path;
use crate::question::is_person;
use crate::receivers::{Receiver, Scan, Who};
use crate::sock_diag::{self, LocalSocket};
use crate::ssh_ports::{self, is_server, SshPorts};
use cfc_core::rule::Match;
use cfc_core::{Action, Connection, Direction, Duration, Process, Protocol, Rule, RuleScope};
use cfc_core::{RuleSet, SrcNet};
use ipnet::IpNet;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub type Port = (Protocol, u16);

/// The port of `.local` names, multicast DNS.
const MDNS: Port = (Protocol::Udp, 5353);

/// The UDP ports of Tailscale and of WireGuard. The kernel hands them out too,
/// but a relay that has one is taken for a program that carries such a VPN by
/// itself.
const VPN_DEFAULTS: [u16; 2] = [41641, 51820];

/// How long the programs of one pass may take to be named. Not measured. A
/// program that is left without a name is listed by its ports.
const NAMING_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

/// VPN servers that make an interface for each client, and have none while
/// nobody is connected: the names of their programs and of their units.
const VPN_SERVERS: [&str; 6] = [
    "accel-ppp",
    "accel-pppd",
    "ocserv",
    "pptpd",
    "vpnserver",
    "xl2tpd",
];

/// Of a PPTP server, whose clients then send GRE. No rule about a port lets
/// that in.
const PPTP: Port = (Protocol::Tcp, 1723);

/// How well what listens is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Programs,
    /// The service manager, for a service it has not started.
    Manager,
    /// A socket the kernel opened for itself: WireGuard, NFS.
    Kernel,
    /// It could not be found out.
    Unknown,
}

/// One program that listens, or one port no program could be named for.
#[derive(Debug, Clone)]
pub struct Listener {
    /// Of the sockets, whoever runs the programs.
    pub uid: u32,
    pub kind: Kind,
    /// See [`Receiver::programs`].
    pub programs: Vec<Process>,
    /// Each once, in the order they were found.
    pub ports: Vec<Port>,
}

impl Listener {
    fn new(receiver: &Receiver, port: Port) -> Self {
        let programs = receiver.programs();
        let kind = match receiver.who {
            Who::Programs(_) if programs.iter().all(Process::exe_is_known) => Kind::Programs,
            Who::Manager(_) => Kind::Manager,
            Who::Kernel => Kind::Kernel,
            Who::Programs(_) | Who::Unidentified(_) => Kind::Unknown,
        };
        Self {
            uid: receiver.uid,
            kind,
            programs,
            ports: vec![port],
        }
    }

    fn is_named(&self) -> bool {
        matches!(self.kind, Kind::Programs | Kind::Manager)
    }

    /// The same for two sockets of the same program, or of the service the
    /// manager keeps them for.
    fn identity(&self) -> (u32, Kind, Option<String>, Vec<PathBuf>) {
        let mut names: Vec<_> = self.programs.iter().map(|p| p.exe.clone()).collect();
        names.sort_unstable();
        (self.uid, self.kind, self.programs[0].service.clone(), names)
    }

    /// Whether one of its programs runs the file `exe`.
    pub fn runs(&self, exe: &Path) -> bool {
        self.programs.iter().any(|program| program.exe == exe)
    }
}

/// A TCP connection another machine opened to this one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub peer: (IpAddr, u16),
    /// See [`local_net::peer_of_connection`].
    pub peer_is_local: bool,
    /// On this machine.
    pub port: u16,
    /// Which of [`Reachable::listeners`] it was opened to. `None` for one of
    /// SSH on a port that the server has left since.
    pub listener: Option<usize>,
    /// For a session of SSH, the tunnel it goes through.
    pub tunnel: Option<String>,
}

/// See [`local_net::tunnels`], [`vpn_servers`] and [`relays`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tunnel {
    pub name: String,
    /// The ports that carry it, all of them needed. Empty when that is not
    /// known.
    pub ports: Vec<Port>,
    /// The SSH sessions that a program of this computer passes on, when this
    /// is one. sshd sees an address of this computer at their other end.
    pub passed_on: u32,
    /// The networks behind it. Empty when nobody knows them.
    pub networks: Vec<IpNet>,
}

/// Everything read at one moment.
#[derive(Debug, Clone)]
pub struct Reachable {
    pub listeners: Vec<Listener>,
    pub sessions: Vec<Session>,
    pub ssh: SshPorts,
    pub tunnels: Vec<Tunnel>,
    /// See [`local_net::networks`].
    pub networks: Vec<IpNet>,
    /// See [`local_net::temporary_ports`].
    pub temporary: RangeInclusive<u16>,
    /// What could not be read, for the user. More may listen when it is not
    /// empty, and nothing may be switched on the strength of this.
    pub problems: Vec<String>,
}

impl Reachable {
    /// When nothing at all could be read.
    pub fn nothing(problem: String) -> Self {
        Self {
            listeners: Vec::new(),
            sessions: Vec::new(),
            ssh: SshPorts {
                unknown: true,
                ..Default::default()
            },
            tunnels: Vec::new(),
            networks: Vec::new(),
            temporary: 0..=u16::MAX,
            problems: vec![problem],
        }
    }

    /// A UDP port the kernel handed out: probably a client's, and gone soon.
    /// Not that of `.local` names, whatever the range: programs ask for it.
    pub fn is_temporary(&self, port: Port) -> bool {
        is_handed_out(port, &self.temporary)
    }

    /// Whom to propose for `listener` before filtering is switched on: SSH for
    /// everyone, `.local` names for the local network. Nothing else, not even
    /// a port in use: the connection can be an attacker's.
    pub fn suggested(&self, listener: &Listener) -> Option<SrcNet> {
        if listener.ports == [MDNS] {
            return Some(SrcNet::Local);
        }
        let is_ssh = listener.ports.iter().all(|port| self.is_ssh(*port));
        (is_ssh && listener.uid == 0).then_some(SrcNet::Any)
    }

    fn is_ssh(&self, (protocol, port): Port) -> bool {
        protocol == Protocol::Tcp && self.ssh.ports.contains(&port)
    }

    /// Whether `session` is one of SSH.
    pub fn is_login(&self, session: &Session) -> bool {
        session.listener.is_none() || self.ssh.has(session.port)
    }

    /// Whether anybody is connected to SSH, by whatever way.
    pub fn has_logins(&self) -> bool {
        let passed_on = self.tunnels.iter().any(|tunnel| tunnel.passed_on > 0);
        passed_on || self.sessions.iter().any(|session| self.is_login(session))
    }

    /// The rule that keeps `port` of `listener` open to `from`, whatever
    /// program listens there.
    pub fn rule_to_keep(&self, listener: &Listener, port: Port, from: SrcNet) -> Rule {
        let name = match self.suggested(listener) {
            Some(_) if port == MDNS => MDNS_RULE.into(),
            Some(_) => ssh_rule_name(port.1),
            None => port_rule_name(port),
        };
        port_rule(name, port, (from != SrcNet::Any).then_some(from))
    }
}

fn is_handed_out(port: Port, temporary: &RangeInclusive<u16>) -> bool {
    port.0 == Protocol::Udp && port != MDNS && temporary.contains(&port.1)
}

/// Reads this computer; a stub in the tests. Both may block for seconds.
pub trait Machine: Send + Sync {
    /// Everything other machines can reach. `uid` is whom it is for: their
    /// programs are looked at before other people's.
    fn reachable(&self, uid: u32) -> Reachable;
    /// The listeners alone, without the search for SSH and for tunnels.
    fn listeners(&self, uid: u32) -> io::Result<Vec<Listener>>;
    /// The ports of SSH alone.
    fn ssh(&self) -> io::Result<SshPorts>;
}

pub struct System;

impl Machine for System {
    fn reachable(&self, uid: u32) -> Reachable {
        on_its_own_thread(move || Ok(read(uid)))
            .unwrap_or_else(|e| Reachable::nothing(format!("the search did not run: {e}")))
    }

    fn listeners(&self, uid: u32) -> io::Result<Vec<Listener>> {
        on_its_own_thread(move || {
            let scan = Scan::read(&[uid])?;
            Ok(group(&open_sockets(&scan), |_, _| false).0)
        })
    }

    fn ssh(&self) -> io::Result<SshPorts> {
        on_its_own_thread(|| ssh_ports::find().map_err(io::Error::other))
    }
}

/// Whether this computer has any TCP connection with another one, opened by
/// either. Cheap, and asks nobody but the kernel: at boot there is none.
pub fn is_connected() -> io::Result<bool> {
    let connections = sock_diag::connections()?;
    Ok(connections
        .iter()
        .any(|c| is_from_elsewhere(c, local_net::is_own)))
}

pub(crate) fn is_from_elsewhere(connection: &LocalSocket, is_own: impl Fn(IpAddr) -> bool) -> bool {
    let peer = connection.remote.0.to_canonical();
    !peer.is_loopback() && !is_own(peer)
}

/// Runs `work` as a packet thread would run it: files are read within a
/// budget, and not again and again while somebody changes them.
fn on_its_own_thread<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    std::thread::Builder::new()
        .name("cfc-reachable".into())
        .spawn(move || {
            crate::provenance::mark_datapath_thread();
            work()
        })?
        .join()
        .map_err(|_| io::Error::other("it panicked"))?
}

fn read(uid: u32) -> Reachable {
    let mut problems = Vec::new();
    let connections = sock_diag::connections().unwrap_or_else(|e| {
        problems.push(format!("the open connections could not be read: {e}"));
        Vec::new()
    });
    // Those SSH can have: sshd is root's, and a program that passes a session
    // on connects to it from here.
    let (within, from_elsewhere): (Vec<LocalSocket>, Vec<_>) = connections
        .iter()
        .partition(|c| !is_from_elsewhere(c, local_net::is_own));
    let of_root = from_elsewhere.into_iter().filter(|c| c.info.uid == 0);
    let watched: Vec<LocalSocket> = within.iter().copied().chain(of_root).collect();
    // Root first: SSH is root's.
    let scan = match Scan::read_also(&[0, uid], &watched) {
        Ok(scan) => scan,
        Err(e) => {
            return Reachable::nothing(format!("the listening sockets could not be read: {e}"))
        }
    };
    let ssh = ssh_ports::find_in(&scan, &connections).unwrap_or_else(|e| {
        problems.push(format!("the ports of SSH could not be looked for: {e:#}"));
        SshPorts {
            unknown: true,
            ..Default::default()
        }
    });
    let sockets = open_sockets(&scan);
    let temporary = local_net::temporary_ports();
    let alone = |listener: &Listener, port: Port| {
        let is_ssh = port.0 == Protocol::Tcp && ssh.ports.contains(&port.1);
        port == MDNS || is_ssh && listener.uid == 0
    };
    let (listeners, holders) = group(&sockets, alone);
    let mut sessions = sessions(&connections, &sockets, &holders, &ssh, local_net::is_own);
    let interfaces = local_net::tunnels().unwrap_or_else(|e| {
        problems.push(format!("the network interfaces could not be read: {e}"));
        Vec::new()
    });
    let in_use: HashSet<u16> = sessions.iter().map(|(session, _)| session.port).collect();
    let callers = callers(&scan, &within, &ssh);
    let relays = relays(callers, &sockets, &in_use, &ssh, &temporary);
    let tunnels = tunnels(interfaces, local_net::wireguard_port, &sockets, relays);
    if !tunnels.is_empty() {
        for (session, local) in &mut sessions {
            if session.listener.is_none() || ssh.has(session.port) {
                // An error is a session whose route is gone. Its tunnel is
                // listed all the same.
                session.tunnel = local_net::tunnel_of(*local, session.peer.0).ok().flatten();
            }
        }
    }
    for problem in &problems {
        tracing::warn!("what other machines can reach is not known in full: {problem}");
    }
    Reachable {
        listeners,
        sessions: sessions.into_iter().map(|(session, _)| session).collect(),
        ssh,
        tunnels,
        networks: local_net::networks(),
        temporary,
        problems,
    }
}

/// Every VPN of this computer: its `interfaces`, see [`local_net::tunnels`],
/// and the servers that have none yet. Then the `relays`, see [`relays`].
/// `wireguard_port`: see [`local_net::wireguard_port`].
fn tunnels(
    interfaces: Vec<(String, Vec<IpNet>)>,
    wireguard_port: impl Fn(&str) -> Option<Option<u16>>,
    sockets: &[Open],
    relays: Vec<Tunnel>,
) -> Vec<Tunnel> {
    let udp = |port| (Protocol::Udp, port);
    let of_interface = |(name, networks): (String, _)| Tunnel {
        ports: match wireguard_port(&name) {
            Some(Some(port)) => vec![udp(port)],
            // One of the kernel's own, so all of them have to be open.
            Some(None) => {
                let of_kernel = sockets.iter().filter(|s| s.receiver.who == Who::Kernel);
                let ports: BTreeSet<u16> = of_kernel
                    .filter(|s| s.port.0 == Protocol::Udp)
                    .map(|s| s.port.1)
                    .collect();
                ports.into_iter().map(udp).collect()
            }
            None => local_net::vpn_ports(&name).map(udp).collect(),
        },
        name,
        passed_on: 0,
        networks,
    };
    let interfaces = interfaces.into_iter().map(of_interface);
    let servers = vpn_servers(sockets).into_iter();
    interfaces.chain(servers).chain(relays).collect()
}

/// A socket that takes packets from other machines, and who holds it.
struct Open {
    ip: IpAddr,
    port: Port,
    receiver: Receiver,
}

fn open_sockets(scan: &Scan) -> Vec<Open> {
    let deadline = Instant::now() + NAMING_BUDGET;
    let reachable = |s: &&LocalSocket| s.is_open() && !s.local.0.to_canonical().is_loopback();
    scan.sockets
        .iter()
        .filter(reachable)
        // The kernel numbers every socket it lists.
        .filter_map(|s| {
            let (receiver, _) = scan.describe(s.info.cookie?, s.info.uid, deadline);
            Some(Open {
                ip: s.local.0,
                port: (s.protocol, s.local.1),
                receiver,
            })
        })
        .collect()
}

/// The [`VPN_SERVERS`] behind `sockets`, each once with all its ports. SSH may
/// only be reached through one, and no interface says so before a client is
/// connected. Only a service counts: any user can call a program `ocserv`.
fn vpn_servers(sockets: &[Open]) -> Vec<Tunnel> {
    let mut found: Vec<Tunnel> = Vec::new();
    for Open { port, receiver, .. } in sockets {
        if is_person(receiver.uid) {
            continue;
        }
        let programs = receiver.programs();
        let files = programs.iter().filter_map(|p| p.exe.file_name()?.to_str());
        // The service manager can hold the socket.
        let unit = receiver.unit.iter().filter(|unit| unit.system);
        let units = unit.filter_map(|unit| unit.name.split(['.', '@']).next());
        let Some(name) = files.chain(units).find(|name| VPN_SERVERS.contains(name)) else {
            continue;
        };
        match found.iter_mut().find(|tunnel| tunnel.name == name) {
            Some(known) if known.ports.contains(port) => {}
            Some(known) => known.ports.push(*port),
            None => found.push(Tunnel {
                name: name.into(),
                ports: vec![*port],
                ..Tunnel::default()
            }),
        }
    }
    for tunnel in &mut found {
        if tunnel.ports.contains(&PPTP) {
            tunnel.ports.clear();
        }
    }
    found
}

/// The program behind each connection from this computer to its own sshd.
/// `within`: the connections that have both ends here.
fn callers<'a>(
    scan: &'a Scan,
    within: &'a [LocalSocket],
    ssh: &'a SshPorts,
) -> impl Iterator<Item = PathBuf> + 'a {
    let runs = |pid: u32| std::fs::read_link(format!("/proc/{pid}/exe")).ok();
    let to_ssh = within.iter().filter(|c| ssh.has(c.remote.1));
    to_ssh.filter_map(move |c| scan.pids(c).find_map(runs))
}

/// The services that pass SSH on from a port of their own, such as sslh,
/// haproxy or stunnel. `callers`: see [`callers`]. One that other machines
/// cannot reach is somebody's client, and so is a program of a person: any user
/// can connect to sshd from here, and would keep the filter off. A UDP port in
/// the range `temporary` is a client's as well: cloudflared calls out from one,
/// and the answers get in without a rule.
///
/// `in_use`: the TCP ports that another machine is connected to. SSH comes by
/// one of those, and the statistics page of haproxy need not be open for it.
fn relays(
    callers: impl IntoIterator<Item = PathBuf>,
    sockets: &[Open],
    in_use: &HashSet<u16>,
    ssh: &SshPorts,
    temporary: &RangeInclusive<u16>,
) -> Vec<Tunnel> {
    // Of one that was upgraded and not restarted, either can say "(deleted)".
    let file = |exe: PathBuf| policy_exe_path(exe, true);
    let mut found: BTreeMap<PathBuf, u32> = BTreeMap::new();
    for caller in callers {
        *found.entry(file(caller)).or_default() += 1;
    }
    let relay = |(exe, passed_on): (PathBuf, u32)| {
        let mut ports: Vec<Port> = Vec::new();
        for Open { port, receiver, .. } in sockets {
            // A jump over this computer: sshd calls itself.
            let is_ssh = port.0 == Protocol::Tcp && ssh.has(port.1);
            let is_client = is_handed_out(*port, temporary) && !VPN_DEFAULTS.contains(&port.1);
            let is_service = !is_person(receiver.uid) && !is_client;
            let is_its = || receiver.programs().into_iter().any(|p| file(p.exe) == exe);
            if is_service && !is_ssh && !ports.contains(port) && is_its() {
                ports.push(*port);
            }
        }
        let is_in_use = |port: &Port| port.0 == Protocol::Tcp && in_use.contains(&port.1);
        if ports.iter().any(is_in_use) {
            ports.retain(is_in_use);
        }
        (!ports.is_empty()).then(|| Tunnel {
            name: exe.file_name().unwrap_or_default().to_string_lossy().into(),
            ports,
            passed_on,
            networks: Vec::new(),
        })
    };
    found.into_iter().filter_map(relay).collect()
}

/// The listeners behind `sockets`, and which of them each socket belongs to.
///
/// A program is one listener with all its ports, except those `alone` picks,
/// which are one each: there is something to propose for them and not for the
/// others. A port no program could be named for is a listener of its own.
fn group(sockets: &[Open], alone: impl Fn(&Listener, Port) -> bool) -> (Vec<Listener>, Vec<usize>) {
    let mut listeners: Vec<Listener> = Vec::new();
    let mut holders = Vec::with_capacity(sockets.len());
    // Maps, because one user can have 60,000 sockets.
    let mut known = HashMap::new();
    let mut listed = HashSet::new();
    for Open { port, receiver, .. } in sockets {
        let new = Listener::new(receiver, *port);
        let single = alone(&new, *port) || !new.is_named();
        let key = (new.identity(), single.then_some(*port));
        let at = *known.entry(key).or_insert_with(|| {
            listeners.push(Listener {
                ports: Vec::new(),
                ..new
            });
            listeners.len() - 1
        });
        if listed.insert((at, *port)) {
            listeners[at].ports.push(*port);
        }
        holders.push(at);
    }
    (listeners, holders)
}

/// The connections that were opened to one of `sockets` from another machine,
/// each with our address. `holders` is what [`group`] says of the sockets.
/// `connections` also has those opened from here, and those within this
/// computer.
///
/// One whose listener is gone is left out: nothing tells it from a connection
/// this computer opened, and it could not come back with or without a filter.
/// Except those of SSH, whose server can have moved: see [`SshPorts::left`].
fn sessions(
    connections: &[LocalSocket],
    sockets: &[Open],
    holders: &[usize],
    ssh: &SshPorts,
    is_own: impl Fn(IpAddr) -> bool,
) -> Vec<(Session, IpAddr)> {
    connections
        .iter()
        .filter_map(|connection| {
            let (local, port) = (connection.local.0.to_canonical(), connection.local.1);
            let (peer, peer_port) = (connection.remote.0.to_canonical(), connection.remote.1);
            if !is_from_elsewhere(connection, &is_own) {
                return None;
            }
            let opened_to = sockets.iter().position(|open| {
                open.port == (Protocol::Tcp, port)
                    && (open.ip.is_unspecified() || open.ip.to_canonical() == local)
            });
            if opened_to.is_none() && !ssh.left.contains(&port) {
                return None;
            }
            let session = Session {
                peer: (peer, peer_port),
                peer_is_local: local_net::peer_of_connection(local, peer) != Peer::Outside,
                port,
                listener: opened_to.map(|at| holders[at]),
                tunnel: None,
            };
            Some((session, local))
        })
        .collect()
}

// ---- What the rules say about it ----

/// Addresses kept for examples (RFC 5737 and 3849), for "a machine anywhere".
/// The last of their networks, which no machine has in a lab either.
const STRANGERS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 255)),
    IpAddr::V6(Ipv6Addr::new(
        0x2001, 0xdb8, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
    )),
];

/// Whether `net` has one address in 256 or fewer, and is not half of the
/// internet.
fn is_small(net: &IpNet) -> bool {
    net.prefix_len() >= 8
}

/// Whether `rule` refuses a few addresses only. That says nothing about "a
/// machine anywhere", and lists of bogus networks have those of [`STRANGERS`].
fn refuses_few(rule: &Rule) -> bool {
    let names_few = matches!(&rule.scope.src_net, Some(SrcNet::Net(net)) if is_small(net));
    names_few && rule.action != Action::Allow
}

/// The next connection from `peer` to `port`. Its source port is 0, which no
/// connection has: nobody knows the next one, so a rule that asks for some
/// source port must not count.
fn next_call((protocol, port): Port, peer: IpAddr, peer_is_local: bool) -> Connection {
    let here = match peer {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let mut call = Connection::new(protocol, Direction::Inbound, peer, 0, here, port);
    call.src_local = peer_is_local;
    call
}

/// Whether `rules` let `call` in, whichever of `programs` takes it. In doubt,
/// no.
fn let_in<'a>(
    rules: &RuleSet,
    call: &Connection,
    programs: impl IntoIterator<Item = &'a Process>,
    considered: impl Fn(&Rule) -> bool,
) -> bool {
    let now = chrono::Utc::now().timestamp_millis();
    let is_anybody = STRANGERS.contains(&call.src_ip);
    let considered = |rule: &Rule| considered(rule) && !(is_anybody && refuses_few(rule));
    programs.into_iter().all(|program| {
        let answer = rules.lookup_among(call, program, now, considered);
        matches!(answer, Match::Rule(rule) if rule.action == Action::Allow)
    })
}

/// A socket of root whose program nobody could tell. Every rule about a
/// program of root may be about it.
fn some_root_program() -> Process {
    Process {
        uid: Some(0),
        ..Process::unknown(0)
    }
}

/// Whether `rules` let `call` in to SSH on its port. Asked about the programs
/// that listen there: a refusal of another program of root says nothing.
fn lets_in_to_ssh(
    rules: &RuleSet,
    ssh: &SshPorts,
    call: &Connection,
    considered: impl Fn(&Rule) -> bool,
) -> bool {
    match ssh.programs.get(&call.dst_port) {
        Some(programs) => let_in(rules, call, programs, considered),
        None => let_in(rules, call, [&some_root_program()], considered),
    }
}

/// Whether `rules` let `call` in to `listener`.
fn lets_in_to(
    rules: &RuleSet,
    listener: &Listener,
    call: &Connection,
    considered: impl Fn(&Rule) -> bool,
) -> bool {
    // Known to be no program, so no rule about one is open.
    let kernel = listener.kind == Kind::Kernel;
    let_in(rules, call, &listener.programs, |rule| {
        considered(rule) && !(kernel && rule.scope.names_program())
    })
}

/// Whether the rules `considered` keeps open `port` to `peer`, whoever listens
/// on it. `peer`: see [`named_by`].
fn opens_to(
    rules: &RuleSet,
    seen: &Reachable,
    port: Port,
    (peer, is_local): (IpAddr, bool),
    considered: impl Fn(&Rule) -> bool,
) -> bool {
    let call = next_call(port, peer, is_local);
    let on_port = |listener: &&Listener| listener.ports.contains(&port);
    let mut behind = seen.listeners.iter().filter(on_port).peekable();
    if behind.peek().is_none() {
        return let_in(rules, &call, [&some_root_program()], considered);
    }
    behind.all(|listener| lets_in_to(rules, listener, &call, &considered))
}

/// Keeps what still holds tomorrow, with a daemon that does not run: a way in
/// must not close when an Allow runs out, nor when only the daemon could judge
/// by it. A refusal counts whatever it names and however long it lasts.
fn is_lasting(rule: &Rule) -> bool {
    rule.action != Action::Allow || port_opened_for_good(rule).is_some()
}

/// Whom the rules let reach `listener` on every one of `ports`:
/// [`SrcNet::Any`], [`SrcNet::Local`], or `None` for fewer than the local
/// network, which has no name here.
pub fn allowed_from(
    rules: &RuleSet,
    listener: &Listener,
    ports: &[Port],
    networks: &[IpNet],
) -> Option<SrcNet> {
    allowed_among(rules, listener, ports, networks, |_| true)
}

/// The same tomorrow: without the Allows that end, and for a way in to SSH
/// without those that need the daemon.
pub fn allowed_for_good(
    rules: &RuleSet,
    listener: &Listener,
    ports: &[Port],
    seen: &Reachable,
) -> Option<SrcNet> {
    // Not that of `.local` names, which are proposed as well.
    let is_way_in = seen.suggested(listener) == Some(SrcNet::Any)
        || ports.iter().any(|port| {
            seen.tunnels
                .iter()
                .any(|tunnel| tunnel.ports.contains(port))
        });
    allowed_among(rules, listener, ports, &seen.networks, |rule| {
        let ends = rule.action == Action::Allow && rule.duration != Duration::Always;
        !ends && (!is_way_in || is_lasting(rule))
    })
}

fn allowed_among(
    rules: &RuleSet,
    listener: &Listener,
    ports: &[Port],
    networks: &[IpNet],
    considered: impl Fn(&Rule) -> bool,
) -> Option<SrcNet> {
    let admits = |peer: IpAddr, is_local: bool| {
        ports.iter().all(|port| {
            let call = next_call(*port, peer, is_local);
            lets_in_to(rules, listener, &call, &considered)
        })
    };
    if ports.is_empty() {
        return None;
    }
    if STRANGERS.iter().all(|stranger| admits(*stranger, false)) {
        return Some(SrcNet::Any);
    }
    // Both ends of each network: a rule for a smaller one misses one of them.
    let ends = networks
        .iter()
        .flat_map(|net| [net.network(), net.broadcast()]);
    let mut neighbours: Vec<IpAddr> = ends.collect();
    if neighbours.is_empty() {
        neighbours.push(Ipv4Addr::new(169, 254, 0, 1).into());
    }
    let local = neighbours.iter().all(|neighbour| admits(*neighbour, true));
    local.then_some(SrcNet::Local)
}

/// A way into this machine that filtering would close.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LossKind {
    /// Somebody is connected to SSH on this port, and the rules would not let
    /// them in again.
    SshPort(u16),
    /// SSH is in use, and nothing was seen that listens for it: a server that
    /// is stopped at this moment, or on loopback only.
    SshNotFound,
    /// SSH may be reached through this tunnel, and no rule is known to open
    /// the port that carries it, or SSH to whoever is behind it.
    Tunnel(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loss {
    pub kind: LossKind,
    /// The SSH sessions that use it now. May be 0 for a tunnel: a server that
    /// is only reached through its VPN has nobody connected when it starts.
    pub sessions: u32,
}

impl Loss {
    /// What the user accepts. It names no session: strangers connect to port
    /// 22 all day, and one who came after the list was read would refuse every
    /// attempt to switch filtering on.
    pub fn id(&self) -> String {
        match &self.kind {
            LossKind::SshPort(port) => format!("ssh-{port}"),
            LossKind::SshNotFound => "ssh-unknown".into(),
            LossKind::Tunnel(name) => format!("tunnel-{name}"),
        }
    }
}

/// The ways in that `rules` would close if incoming connections were filtered.
///
/// `rules` are those that would be there then: the stored ones, and the ones
/// about to be added. Only lasting Allows count, and none that names a
/// program: those need a daemon that runs and finds the program.
pub fn losses(rules: &RuleSet, seen: &Reachable) -> Vec<Loss> {
    losses_among(rules, seen, is_lasting)
}

/// [`losses`] by the rules that `considered` keeps.
fn losses_among(
    rules: &RuleSet,
    seen: &Reachable,
    considered: impl Fn(&Rule) -> bool,
) -> Vec<Loss> {
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    let mut losses = Vec::new();
    let ports: Vec<u16> = seen.ssh.all().collect();
    let comes_back = |session: &Session, port: u16| {
        let port = (Protocol::Tcp, port);
        let call = next_call(port, session.peer.0, session.peer_is_local);
        lets_in_to_ssh(rules, &seen.ssh, &call, &considered)
    };
    for port in &ports {
        let is_lost = |session: &&Session| match session.listener {
            Some(_) => session.port == *port && !comes_back(session, *port),
            // They come back on any port of now. Named with the first.
            None => port == &ports[0] && !ports.iter().any(|port| comes_back(session, *port)),
        };
        let lost = count(seen.sessions.iter().filter(is_lost).count());
        if lost > 0 {
            losses.push(Loss {
                kind: LossKind::SshPort(*port),
                sessions: lost,
            });
        }
    }
    if seen.ssh.unknown && seen.ssh.suspected.is_empty() {
        losses.push(Loss {
            kind: LossKind::SshNotFound,
            sessions: 0,
        });
    }
    if seen.ssh.ports.is_empty() && !seen.ssh.unknown {
        return losses;
    }
    for tunnel in &seen.tunnels {
        let everyone = STRANGERS.map(|ip| (ip, false));
        let is_open = |port: &Port| {
            let mut peers = everyone.into_iter();
            peers.all(|peer| opens_to(rules, seen, *port, peer, &considered))
        };
        let is_open = !tunnel.ports.is_empty() && tunnel.ports.iter().all(is_open);
        // sshd sees no address from behind a relay, and without a port of SSH
        // there is nothing to ask about.
        let ends_here = tunnel.passed_on > 0 || ports.is_empty();
        if is_open && (ends_here || lets_in_from_behind(tunnel, rules, seen, &considered)) {
            continue;
        }
        let through = |s: &&Session| s.tunnel.as_ref() == Some(&tunnel.name);
        let through = count(seen.sessions.iter().filter(through).count());
        losses.push(Loss {
            kind: LossKind::Tunnel(tunnel.name.clone()),
            sessions: through.saturating_add(tunnel.passed_on),
        });
    }
    losses
}

/// Whether the rules `considered` keeps let anybody in to SSH who is behind
/// `tunnel`. They have an address of a network there, never a local one.
fn lets_in_from_behind(
    tunnel: &Tunnel,
    rules: &RuleSet,
    seen: &Reachable,
    considered: impl Fn(&Rule) -> bool,
) -> bool {
    // The smallest network around an address says where it is: 10.8.0.0/24 of
    // a VPN, on a card with 10.0.0.0/8.
    let smallest = |networks: &[IpNet], net: &IpNet| {
        let around = networks.iter().filter(|other| other.contains(net));
        around.map(IpNet::prefix_len).max()
    };
    // The ends of `net`, without one that is nearer on a card. `vpn`: the length
    // of the network behind the VPN that `net` is in.
    let behind = |net: &IpNet, vpn: Option<u8>| -> Vec<(IpAddr, bool)> {
        let near = |ip: &IpAddr| smallest(&seen.networks, &IpNet::from(*ip));
        let ends = [net.network(), net.broadcast()].into_iter();
        let ends = ends.filter(|ip| vpn.is_some() && vpn >= near(ip));
        ends.map(|ip| (ip, false)).collect()
    };
    let small: Vec<&IpNet> = tunnel.networks.iter().filter(|net| is_small(net)).collect();
    let own = match small.is_empty() {
        // Nothing is known, or no more than that the internet is there.
        true => named_by(None),
        false => {
            let ends = |net: &&IpNet| behind(net, Some(net.prefix_len()));
            small.iter().flat_map(ends).collect()
        }
    };
    let peers = |from| {
        let named = match from {
            Some(SrcNet::Net(net)) if is_small(&net) => {
                // Any address but a local one, where nobody knows better.
                let anywhere = tunnel.networks.is_empty().then_some(0);
                behind(&net, anywhere.or_else(|| smallest(&tunnel.networks, &net)))
            }
            _ => Vec::new(),
        };
        [&own[..], &named].concat()
    };
    let mut ports = seen.ssh.all();
    ports.any(|port| {
        let mut allows = let_in_to_ssh(rules, &seen.ssh, port, peers, &considered);
        allows.next().is_some()
    })
}

/// Whom the Allows that `considered` keeps let in to SSH on `port`, each by
/// itself: the source each of them names. `peers`: the addresses to ask about
/// for a source, as [`named_by`] gives them.
fn let_in_to_ssh<'a>(
    rules: &'a RuleSet,
    ssh: &'a SshPorts,
    port: u16,
    peers: impl Fn(Option<SrcNet>) -> Vec<(IpAddr, bool)> + 'a,
    considered: impl Fn(&Rule) -> bool + 'a,
) -> impl Iterator<Item = Option<SrcNet>> + 'a {
    let is_inbound = |rule: &&Rule| rule.scope.direction == Some(Direction::Inbound);
    let allows = rules.rules.iter().filter(is_inbound);
    let allows = allows.filter(|rule| rule.action == Action::Allow);
    allows.filter_map(move |allow| {
        let alone =
            |rule: &Rule| considered(rule) && (rule.action != Action::Allow || rule.id == allow.id);
        let from = allow.scope.src_net;
        let gets_in = peers(from).into_iter().any(|(peer, is_local)| {
            let call = next_call((Protocol::Tcp, port), peer, is_local);
            lets_in_to_ssh(rules, ssh, &call, alone)
        });
        gets_in.then_some(from)
    })
}

/// Addresses that a rule with the source `from` is about, and whether they are
/// on the local network.
fn named_by(from: Option<SrcNet>) -> Vec<(IpAddr, bool)> {
    match from {
        None | Some(SrcNet::Any) => STRANGERS.map(|ip| (ip, false)).into(),
        Some(SrcNet::Local) => vec![(STRANGERS[0], true)],
        // Both ends: a refusal of one part of it has one of them.
        Some(SrcNet::Net(net)) if is_small(&net) => {
            vec![(net.network(), false), (net.broadcast(), false)]
        }
        // Lists of bogus networks have 0.0.0.0, the first of 0.0.0.0/0.
        Some(SrcNet::Net(net)) => {
            let stranger = STRANGERS.into_iter().find(|ip| net.contains(ip));
            vec![(stranger.unwrap_or(net.addr()), false)]
        }
    }
}

/// The ports of `ssh` that no rule lets anybody in on. One that is open to a
/// network or to the local network only has a rule: somebody chose that. Not
/// where there is no local network, and nobody gets in by that choice.
pub fn ssh_ports_without_rule(rules: &RuleSet, ssh: &SshPorts) -> Vec<u16> {
    let is_somebody = |from| !(ssh.nobody_near && from == Some(SrcNet::Local));
    ssh.all()
        .filter(|port| !let_in_to_ssh(rules, ssh, *port, named_by, |_| true).any(is_somebody))
        .collect()
}

/// The ways in to SSH that a change of the rules from `before` to `after`
/// closes, one clause for each. `filters`: whether anybody is refused now, or
/// only when the filtering is on again.
///
/// A rule that ends counts: this is about the next connection.
pub fn closed_by_change(
    before: &RuleSet,
    after: &RuleSet,
    seen: &Reachable,
    filters: bool,
) -> Vec<String> {
    let had_none = ssh_ports_without_rule(before, &seen.ssh);
    let mut left_out = ssh_ports_without_rule(after, &seen.ssh);
    left_out.retain(|port| !had_none.contains(port));
    let mut closed: Vec<String> = left_out.iter().copied().map(ssh_left_out).collect();
    if !filters {
        return closed;
    }
    let lost_before = losses_among(before, seen, |_| true);
    for Loss { kind, sessions } in losses_among(after, seen, |_| true) {
        let earlier = lost_before.iter().find(|loss| loss.kind == kind);
        let more = sessions.saturating_sub(earlier.map_or(0, |loss| loss.sessions));
        match kind {
            LossKind::SshPort(port) if more > 0 && !left_out.contains(&port) => {
                let sessions = if more == 1 { "session" } else { "sessions" };
                closed.push(format!(
                    "{more} open SSH {sessions} on port {port} could not connect again"
                ));
            }
            LossKind::Tunnel(name) if earlier.is_none() => closed.push(format!(
                "SSH through {name} may be lost: the rules do not open its port any more, or SSH \
                 to its addresses"
            )),
            // It was one already, for a port that nobody knows. Not without a
            // session: a laptop with Tailscale would hear it at every change.
            LossKind::Tunnel(name) if sessions > 0 => {
                let mut tunnels = seen.tunnels.iter().filter(|tunnel| tunnel.name == name);
                if tunnels.any(|tunnel| may_close(before, after, seen, tunnel)) {
                    closed.push(format!(
                        "SSH through {name} may be lost if this closes what carries it"
                    ));
                }
            }
            _ => {}
        }
    }
    // A rule for everybody and a refusal of 0.0.0.0/0. Nobody has to be
    // connected, and the other half of the internet still gets in.
    for port in seen.ssh.all().filter(|port| !left_out.contains(port)) {
        let is_closed = STRANGERS.map(|stranger| {
            let call = next_call((Protocol::Tcp, port), stranger, false);
            let gets_in = |rules| lets_in_to_ssh(rules, &seen.ssh, &call, |_| true);
            (gets_in(before) && !gets_in(after), gets_in(after))
        });
        let family = match is_closed {
            [(true, _), (_, true)] => "IPv4",
            [(_, true), (true, _)] => "IPv6",
            _ => continue,
        };
        closed.push(format!(
            "SSH on port {port} is closed to {family} addresses that no narrower rule lets in"
        ));
    }
    closed
}

/// Whether the change shuts out somebody whom an Allow of `before` names, on a
/// port that carries `tunnel`: any but those of SSH where it is not known. An
/// Allow about an address alone lets in ESP too, which has no port.
fn may_close(before: &RuleSet, after: &RuleSet, seen: &Reachable, tunnel: &Tunnel) -> bool {
    const ESP: Protocol = Protocol::Other(50);
    let mut allows = before.rules.iter().filter(|rule| {
        rule.action == Action::Allow && rule.scope.direction == Some(Direction::Inbound)
    });
    allows.any(|Rule { scope, .. }| {
        let port = (scope.protocol.unwrap_or(ESP), scope.dst_port.unwrap_or(0));
        let carries = match &tunnel.ports[..] {
            [] => !seen.is_ssh(port),
            known => known.contains(&port),
        };
        let gets_in = |rules, peer| opens_to(rules, seen, port, peer, |_| true);
        let mut peers = named_by(scope.src_net).into_iter();
        carries && peers.any(|peer| gets_in(before, peer) && !gets_in(after, peer))
    })
}

/// What to tell the user about one of them.
pub fn ssh_left_out(port: u16) -> String {
    format!("sshd listens on port {port} and no rule lets it in")
}

/// A lasting rule that opens a port by its number, whatever program listens
/// there. `from`: `None` for everyone, which every version can read.
pub fn port_rule(name: String, (protocol, port): Port, from: Option<SrcNet>) -> Rule {
    let scope = RuleScope {
        direction: Some(Direction::Inbound),
        protocol: Some(protocol),
        dst_port: Some(port),
        src_net: from,
        ..RuleScope::any()
    };
    Rule::new(name, Action::Allow, scope)
}

/// The name of the rule a button stores for a port. Always the same, so that
/// a later answer finds it.
pub fn port_rule_name((protocol, port): Port) -> String {
    let protocol = crate::convert::protocol_db_str(protocol);
    format!("button-in-{protocol}-{port}")
}

const MDNS_RULE: &str = "inbound-mdns";

fn ssh_rule_name(port: u16) -> String {
    format!("inbound-ssh-{port}")
}

/// The rules behind [`Reachable::suggested`], named by their purpose. The same
/// on every machine with these SSH ports.
fn suggested_rules(ssh: &SshPorts) -> Vec<Rule> {
    let ssh = ssh
        .ports
        .iter()
        .map(|port| port_rule(ssh_rule_name(*port), (Protocol::Tcp, *port), None));
    let names = port_rule(MDNS_RULE.into(), MDNS, Some(SrcNet::Local));
    ssh.chain([names]).collect()
}

/// Whether `rule` is an Allow about SSH on `port`, whomever it lets in. Not
/// whether a refusal wins over it: the user has said who may connect, and that
/// nobody gets in is no reason to let in others.
fn allows_ssh(rule: &Rule, ssh: &SshPorts, port: u16) -> bool {
    let now = chrono::Utc::now().timestamp_millis();
    if rule.action != Action::Allow || !rule.enabled || rule.is_expired(now) {
        return false;
    }
    let for_everybody = RuleScope {
        src_net: None,
        ..rule.scope.clone()
    };
    // systemd holds the port of ssh.socket until somebody logs in.
    let server = rule.scope.exe_path.clone().filter(|exe| is_server(exe));
    let server = server.map(|exe| Process {
        exe,
        sha256: rule.scope.exe_sha256.clone(),
        ..some_root_program()
    });
    let listening = ssh.programs.get(&port).cloned();
    let mut programs = listening.unwrap_or_else(|| vec![some_root_program()]);
    programs.extend(server);
    let call = next_call((Protocol::Tcp, port), STRANGERS[0], false);
    programs.iter().any(|p| for_everybody.matches(&call, p))
}

/// [`suggested_rules`] for a computer that has `rules` already and nobody to
/// ask. A port of SSH that a lasting Allow is about gets none, and one that
/// another Allow is about gets it for the same addresses: "from the office"
/// must not become "from anywhere".
pub fn suggested_beside(rules: &RuleSet, ssh: &SshPorts) -> Vec<Rule> {
    let beside = |new: Rule| {
        let port = new.scope.dst_port.filter(|port| ssh.ports.contains(port));
        let Some(port) = port.filter(|_| new.scope.protocol == Some(Protocol::Tcp)) else {
            return vec![new];
        };
        let mut allows: Vec<&Rule> = rules.rules.iter().collect();
        allows.retain(|rule| allows_ssh(rule, ssh, port));
        if allows.iter().any(|rule| is_lasting(rule)) {
            return Vec::new();
        }
        // One that names sshd, before one that ends.
        let stays = |rule: &&Rule| rule.duration == Duration::Always;
        if allows.iter().any(stays) {
            allows.retain(stays);
        }
        let everybody = |rule: &&Rule| matches!(rule.scope.src_net, None | Some(SrcNet::Any));
        if allows.is_empty() || allows.iter().any(everybody) {
            return vec![new];
        }
        let mut rules: Vec<Rule> = Vec::new();
        for from in allows.iter().map(|rule| rule.scope.src_net) {
            if !rules.iter().any(|rule| rule.scope.src_net == from) {
                rules.push(port_rule(new.name.clone(), (Protocol::Tcp, port), from));
            }
        }
        rules
    };
    suggested_rules(ssh).into_iter().flat_map(beside).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::receivers::Why;
    use crate::sock_diag::SockInfo;
    use Protocol::{Tcp, Udp};

    pub(crate) fn program(exe: &str) -> Process {
        Process {
            exe: PathBuf::from(exe),
            exe_confirmed: true,
            cmdline: vec![exe.into(), "--secret".into()],
            ..Process::unknown(77)
        }
    }

    fn open(ip: &str, port: Port, uid: u32, who: Who) -> Open {
        Open {
            ip: ip.parse().unwrap(),
            port,
            receiver: Receiver::for_test(uid, &[1], who, Vec::new()),
        }
    }

    fn one(exe: &str) -> Who {
        Who::Programs(vec![program(exe)])
    }

    /// What this computer looks like in the tests: sshd on 22, reached from
    /// the local network 192.168.1.0/24.
    pub(crate) fn seen(listeners: Vec<Listener>) -> Reachable {
        Reachable {
            listeners,
            ssh: SshPorts {
                ports: [22].into(),
                ..Default::default()
            },
            networks: vec![
                "192.168.1.0/24".parse().unwrap(),
                "fd00:1::/64".parse().unwrap(),
            ],
            temporary: 32768..=60999,
            problems: Vec::new(),
            ..Reachable::nothing(String::new())
        }
    }

    pub(crate) fn listener(kind: Kind, uid: u32, exe: &str, ports: &[Port]) -> Listener {
        let who = match kind {
            Kind::Programs => one(exe),
            Kind::Manager => Who::Manager(program(exe)),
            Kind::Kernel => Who::Kernel,
            Kind::Unknown => Who::Unidentified(Why::Hidden),
        };
        let receiver = Receiver::for_test(uid, &[1], who, Vec::new());
        Listener {
            ports: ports.to_vec(),
            ..Listener::new(&receiver, ports[0])
        }
    }

    pub(crate) fn session(peer: &str, port: u16, listener: usize) -> Session {
        let ip: IpAddr = peer.parse().unwrap();
        Session {
            peer: (ip, 50_000),
            peer_is_local: peer.starts_with("192.168.1."),
            port,
            listener: Some(listener),
            tunnel: None,
        }
    }

    pub(crate) fn rule(action: Action, change: impl FnOnce(&mut RuleScope)) -> Rule {
        let mut scope = RuleScope {
            direction: Some(Direction::Inbound),
            ..RuleScope::any()
        };
        change(&mut scope);
        let rule = Rule::new("in", action, scope);
        rule.reject_invalid_inbound()
            .expect("a rule somebody could store");
        rule
    }

    fn set(rules: Vec<Rule>) -> RuleSet {
        let mut set = RuleSet { rules };
        set.sort_deterministic();
        set
    }

    fn from(net: &str) -> Option<SrcNet> {
        Some(net.parse().unwrap())
    }

    const LAN: &str = "192.168.1.20";
    const STRANGER: &str = "203.0.113.9";
    const SERVER: &str = "/home/u/server";

    #[test]
    fn a_program_is_one_listener_and_a_nameless_port_is_another() {
        let any = "0.0.0.0";
        let unknown = || Who::Unidentified(Why::Hidden);
        let two = Who::Programs(vec![program(SERVER), Process::unknown(8)]);
        let sockets = [
            open(any, (Tcp, 8000), 1000, one(SERVER)),
            open("::", (Tcp, 8000), 1000, one(SERVER)),
            open(any, (Udp, 8001), 1000, one(SERVER)),
            // The same file, run by somebody else.
            open(any, (Tcp, 8002), 1001, one(SERVER)),
            open(any, (Tcp, 9000), 1000, unknown()),
            open("::", (Tcp, 9000), 1000, unknown()),
            open(any, (Tcp, 9001), 1000, unknown()),
            // One of its programs could not be told.
            open(any, (Tcp, 9002), 1000, two),
            open(any, (Udp, 51820), 0, Who::Kernel),
            // What is proposed for these is not for the rest of the program.
            open(
                any,
                (Udp, 5353),
                978,
                one("/usr/lib/systemd/systemd-resolved"),
            ),
            open(
                any,
                (Udp, 5355),
                978,
                one("/usr/lib/systemd/systemd-resolved"),
            ),
            open(
                any,
                (Tcp, 5355),
                978,
                one("/usr/lib/systemd/systemd-resolved"),
            ),
        ];
        let (listeners, holders) = group(&sockets, |_, port| port == MDNS);
        let ports: Vec<_> = listeners
            .iter()
            .map(|l| (l.uid, l.kind, l.ports.as_slice()))
            .collect();
        let expected: [(u32, Kind, &[Port]); 8] = [
            (1000, Kind::Programs, &[(Tcp, 8000), (Udp, 8001)]),
            (1001, Kind::Programs, &[(Tcp, 8002)]),
            (1000, Kind::Unknown, &[(Tcp, 9000)]),
            (1000, Kind::Unknown, &[(Tcp, 9001)]),
            (1000, Kind::Unknown, &[(Tcp, 9002)]),
            (0, Kind::Kernel, &[(Udp, 51820)]),
            (978, Kind::Programs, &[(Udp, 5353)]),
            (978, Kind::Programs, &[(Udp, 5355), (Tcp, 5355)]),
        ];
        assert_eq!(ports, expected);
        assert_eq!(holders, [0, 0, 0, 1, 2, 2, 3, 4, 5, 6, 7, 7]);
        assert!(listeners[0].runs(Path::new(SERVER)));
        assert_eq!(listeners[0].programs[0].uid, Some(1000));
    }

    #[test]
    fn only_what_another_machine_opened_is_a_session() {
        let connection = |local: (&str, u16), remote: (&str, u16)| LocalSocket {
            protocol: Tcp,
            local: (local.0.parse().unwrap(), local.1),
            remote: (remote.0.parse().unwrap(), remote.1),
            v6only: false,
            info: SockInfo {
                inode: 1,
                cookie: Some(1),
                uid: 0,
                state: 1,
                device: 0,
                cgroup: None,
            },
        };
        let sockets = [
            open("0.0.0.0", (Tcp, 22), 0, one("/usr/bin/sshd")),
            open("192.168.1.10", (Tcp, 80), 0, one("/usr/bin/httpd")),
            open("::", (Udp, 443), 0, one("/usr/bin/httpd")),
        ];
        let (_, holders) = group(&sockets, |_, _| false);
        let connections = [
            connection(("192.168.1.10", 22), (STRANGER, 5000)),
            connection(("::ffff:192.168.1.10", 80), ("::ffff:192.168.1.20", 5001)),
            // On another address than the server's.
            connection(("10.0.0.1", 80), (STRANGER, 5002)),
            // Opened from here.
            connection(("192.168.1.10", 40_000), (STRANGER, 443)),
            connection(("192.168.1.10", 443), (STRANGER, 443)),
            // Within this computer.
            connection(("127.0.0.1", 22), ("127.0.0.1", 5003)),
            connection(("192.168.1.10", 22), ("192.168.1.10", 5004)),
        ];
        let own = |ip: IpAddr| ip == "192.168.1.10".parse::<IpAddr>().unwrap();
        let elsewhere = connections.iter().map(|c| is_from_elsewhere(c, own));
        let expected = [true, true, true, true, true, false, false];
        assert_eq!(elsewhere.collect::<Vec<_>>(), expected);
        let mut ssh = SshPorts::default();
        let found = |ssh: &SshPorts| -> Vec<_> {
            let found = sessions(&connections, &sockets, &holders, ssh, own).into_iter();
            found
                .map(|(s, local)| {
                    assert_eq!(local, "192.168.1.10".parse::<IpAddr>().unwrap());
                    (s.peer.0.to_string(), s.peer.1, s.port, s.listener)
                })
                .collect()
        };
        let expected = [
            (STRANGER.to_string(), 5000, 22, Some(0)),
            (LAN.to_string(), 5001, 80, Some(1)),
        ];
        assert_eq!(found(&ssh), expected);
        // sshd listened on 443 until a moment ago.
        ssh.left = [443].into();
        let logged_in = (STRANGER.to_string(), 443, 443, None);
        assert_eq!(found(&ssh)[2..], [logged_in]);
    }

    #[test]
    fn only_ssh_and_local_names_are_proposed() {
        let sshd = |uid| listener(Kind::Programs, uid, "/usr/bin/sshd", &[(Tcp, 22)]);
        let web = listener(Kind::Programs, 0, "/usr/bin/httpd", &[(Tcp, 80), (Tcp, 22)]);
        let names = listener(Kind::Programs, 978, "/usr/bin/avahi", &[MDNS]);
        let mut seen = seen(vec![]);
        // A port in use from outside now is no reason.
        seen.sessions = vec![session(STRANGER, 80, 0)];
        assert_eq!(seen.suggested(&sshd(0)), Some(SrcNet::Any));
        assert_eq!(seen.suggested(&sshd(1000)), None, "never a user's");
        assert_eq!(seen.suggested(&web), None);
        assert_eq!(seen.suggested(&names), Some(SrcNet::Local));
        let udp = listener(Kind::Kernel, 0, "", &[(Udp, 22)]);
        assert_eq!(seen.suggested(&udp), None);

        let rules = suggested_rules(&SshPorts {
            ports: [22, 2222].into(),
            suspected: [2200].into(),
            unknown: true,
            ..Default::default()
        });
        let summary: Vec<_> = rules
            .iter()
            .map(|r| (r.name.as_str(), r.scope.dst_port, r.scope.src_net))
            .collect();
        assert_eq!(
            summary,
            [
                ("inbound-ssh-22", Some(22), None),
                ("inbound-ssh-2222", Some(2222), None),
                ("inbound-mdns", Some(5353), Some(SrcNet::Local))
            ]
        );
        for rule in &rules {
            assert!(rule.enabled && rule.action == Action::Allow);
            assert_eq!(rule.duration, Duration::Always);
            assert!(!rule.scope.names_owner());
            assert!(rule.reject_invalid_inbound().is_ok());
        }
    }

    #[test]
    fn whom_the_rules_let_in_has_two_names() {
        let ports: &[Port] = &[(Tcp, 8000), (Udp, 8001)];
        let server = listener(Kind::Programs, 1000, SERVER, ports);
        let networks = seen(vec![]).networks;
        let says = |listener: &Listener, rules: Vec<Rule>| {
            allowed_from(&set(rules), listener, &listener.ports, &networks)
        };
        let to_program = |action, net: Option<SrcNet>| {
            rule(action, |scope| {
                scope.exe_path = Some(SERVER.into());
                scope.uid = Some(1000);
                scope.src_net = net;
            })
        };
        let allow = |net: &str| to_program(Action::Allow, from(net));
        assert_eq!(says(&server, vec![]), None);
        assert_eq!(says(&server, vec![allow("any")]), Some(SrcNet::Any));
        assert_eq!(says(&server, vec![allow("local")]), Some(SrcNet::Local));
        // The whole network of here, by number, and a part of it.
        let by_number = |net: &str| vec![allow(net), allow("fd00:1::/64")];
        assert_eq!(
            says(&server, by_number("192.168.1.0/24")),
            Some(SrcNet::Local)
        );
        assert_eq!(says(&server, by_number("192.168.1.0/25")), None);
        assert_eq!(says(&server, vec![allow("203.0.113.0/24")]), None);
        // Everybody, but only on one of the two internets.
        assert_eq!(says(&server, vec![allow("0.0.0.0/0")]), None);
        // One of its ports only.
        let one_port = port_rule("x".into(), (Tcp, 8000), None);
        assert_eq!(says(&server, vec![one_port.clone()]), None);
        // Refused as a program, whatever its port says.
        let block = to_program(Action::Deny, None);
        assert_eq!(says(&server, vec![block.clone(), one_port]), None);

        // The kernel's own socket is no program, and an unnamed one may be
        // the blocked one.
        let open = port_rule("wg".into(), (Udp, 51820), None);
        let block_root = rule(Action::Deny, |scope| {
            scope.exe_path = Some("/usr/bin/x".into());
            scope.uid = Some(0);
        });
        let rules = vec![open, block_root];
        let kernel = listener(Kind::Kernel, 0, "", &[(Udp, 51820)]);
        assert_eq!(says(&kernel, rules.clone()), Some(SrcNet::Any));
        let unknown = listener(Kind::Unknown, 0, "", &[(Udp, 51820)]);
        assert_eq!(says(&unknown, rules), None);
        // Without a network there is still a local one.
        let none = allowed_from(&set(vec![allow("local")]), &server, ports, &[]);
        assert_eq!(none, Some(SrcNet::Local));
    }

    #[test]
    fn a_way_in_is_lost_when_a_lasting_rule_would_not_open_it_again() {
        let ssh = |net| port_rule("ssh".into(), (Tcp, 22), net);
        let mut here = seen(vec![]);
        let ids = |rules: Vec<Rule>, seen: &Reachable| {
            let found = losses(&set(rules), seen);
            let found: Vec<_> = found.iter().map(|l| (l.id(), l.sessions)).collect();
            found
        };
        let none: [(String, u32); 0] = [];
        assert_eq!(ids(vec![], &here), none, "nobody is connected");
        here.sessions = vec![
            session(LAN, 22, 0),
            session(STRANGER, 22, 0),
            session("2001:db8::9", 22, 0),
            session(STRANGER, 80, 1),
        ];
        let lost = |n| [("ssh-22".to_string(), n)];
        assert_eq!(ids(vec![], &here), lost(3), "one entry for the port");
        assert_eq!(ids(suggested_rules(&here.ssh), &here), none);
        assert_eq!(ids(vec![ssh(None)], &here), none);
        assert_eq!(ids(vec![ssh(Some(SrcNet::Local))], &here), lost(2));
        assert_eq!(ids(vec![ssh(from("203.0.113.0/24"))], &here), lost(2));
        // These do not hold tomorrow, or need a daemon that runs: the kernel
        // only knows a protocol with a port.
        let mut other = Vec::new();
        for duration in [Duration::UntilRestart, Duration::Seconds(9999)] {
            other.push(Rule {
                duration,
                ..ssh(None)
            });
        }
        other.push(Rule {
            enabled: false,
            ..ssh(None)
        });
        other.push(rule(Action::Allow, |scope| {
            scope.exe_path = Some("/usr/bin/sshd".into());
            scope.uid = Some(0);
            scope.src_net = Some(SrcNet::Any);
        }));
        let to_ssh = |change: fn(&mut RuleScope)| {
            let mut rule = ssh(None);
            change(&mut rule.scope);
            rule
        };
        other.push(to_ssh(|scope| scope.uid = Some(0)));
        other.push(to_ssh(|scope| scope.protocol = None));
        other.push(to_ssh(|scope| scope.dst_port = None));
        // Nor does anybody know the next source port.
        other.push(to_ssh(|scope| scope.src_port = Some(50_000)));
        let mut named = here.clone();
        let sshd = Process {
            uid: Some(0),
            ..program("/usr/bin/sshd")
        };
        named.ssh.programs = [(22, vec![sshd])].into();
        for rule in other {
            assert_eq!(ids(vec![rule.clone()], &here), lost(3), "{rule:?}");
            assert_eq!(ids(vec![rule.clone()], &named), lost(3), "{rule:?}");
        }
        // A refusal counts even when it will end. One about a user's program
        // has nothing to do with a socket of root.
        let refuse = |change: fn(&mut RuleScope)| Rule {
            duration: Duration::Seconds(9999),
            ..rule(Action::Deny, change)
        };
        let banned = refuse(|scope| scope.src_net = from("203.0.113.0/24"));
        assert_eq!(ids(vec![ssh(None), banned], &here), none, "less precise");
        let banned = refuse(|scope| {
            scope.src_net = from("203.0.113.0/24");
            scope.dst_port = Some(22);
        });
        assert_eq!(ids(vec![ssh(None), banned], &here), lost(1));
        let block = refuse(|scope| {
            scope.exe_path = Some(SERVER.into());
            scope.uid = Some(1000);
        });
        assert_eq!(ids(vec![ssh(None), block], &here), none);
    }

    /// `sshd -p 2222` started by hand, or one whose file was replaced. Whoever
    /// is connected to it has to come back too. And a server that is enabled
    /// and silent is no reason to say that nothing is lost.
    #[test]
    fn a_port_that_only_looks_like_ssh_is_a_way_in_too() {
        let mut here = seen(vec![]);
        here.ssh = SshPorts {
            suspected: [2222].into(),
            unknown: true,
            ..Default::default()
        };
        let ids = |rules: Vec<Rule>, seen: &Reachable| -> Vec<(String, u32)> {
            let found = losses(&set(rules), seen);
            found.iter().map(|l| (l.id(), l.sessions)).collect()
        };
        assert!(ids(vec![], &here).is_empty(), "nobody is connected");
        here.sessions = vec![session(STRANGER, 2222, 0), session(LAN, 80, 0)];
        assert_eq!(
            ids(suggested_rules(&here.ssh), &here),
            [("ssh-2222".into(), 1)]
        );
        let open = port_rule("x".into(), (Tcp, 2222), None);
        assert!(ids(vec![open.clone()], &here).is_empty());
        let web = listener(Kind::Programs, 0, "/usr/bin/sshd", &[(Tcp, 2222)]);
        assert_eq!(here.suggested(&web), None, "nobody vouches for it");
        assert_eq!(ssh_ports_without_rule(&set(vec![]), &here.ssh), [2222]);
        assert!(ssh_ports_without_rule(&set(vec![open]), &here.ssh).is_empty());

        here.ssh.suspected.clear();
        assert_eq!(ids(vec![], &here), [("ssh-unknown".into(), 0)]);
    }

    /// A refusal somebody wrote about another program of root. The daemon
    /// finds out that sshd is not that program, and so does this.
    #[test]
    fn a_refusal_of_another_program_of_root_takes_no_way_in() {
        let refuse = |exe: &str| {
            rule(Action::Deny, |scope| {
                scope.exe_path = Some(exe.into());
                scope.uid = Some(0);
            })
        };
        let of_root = |exe: &str| Process {
            uid: Some(0),
            ..program(exe)
        };
        let mut here = seen(vec![
            listener(Kind::Kernel, 0, "", &[(Udp, 51820)]),
            listener(Kind::Programs, 0, "/usr/lib/ipsec/charon", &[(Udp, 500)]),
        ]);
        here.listeners[1].programs[0].uid = Some(0);
        here.sessions = vec![session(STRANGER, 22, 0)];
        here.tunnels = [("wg0", 51820), ("IPsec", 500), ("tun0", 1195)]
            .map(|(name, port)| Tunnel {
                name: name.into(),
                ports: vec![(Udp, port)],
                ..Tunnel::default()
            })
            .into();
        let udp = |port| port_rule("x".into(), (Udp, port), None);
        let ssh = port_rule("ssh".into(), (Tcp, 22), None);
        let open = [ssh, udp(51820), udp(500), udp(1195)];
        let lost = |refused: &str, seen: &Reachable| -> Vec<String> {
            let rules = set([&open[..], &[refuse(refused)]].concat());
            let without = ssh_ports_without_rule(&rules, &seen.ssh);
            let lost = losses(&rules, seen);
            assert_eq!(without == [22], lost.iter().any(|l| l.id() == "ssh-22"));
            lost.iter().map(Loss::id).collect()
        };
        // Nobody could tell which program listens: it may be the refused one.
        // Then nobody gets in to SSH through a VPN either.
        let all = ["ssh-22", "tunnel-wg0", "tunnel-IPsec", "tunnel-tun0"];
        assert_eq!(lost("/usr/bin/cupsd", &here), all);
        here.ssh.programs = [(22, vec![of_root("/usr/bin/sshd")])].into();
        assert_eq!(lost("/usr/bin/cupsd", &here), ["tunnel-tun0"]);
        assert_eq!(lost("/usr/bin/sshd", &here), all);
        let of_charon = lost("/usr/lib/ipsec/charon", &here);
        assert_eq!(of_charon, ["tunnel-IPsec", "tunnel-tun0"]);
        // One of two programs that share the port can take the next call.
        let both = [of_root("/usr/bin/sshd"), of_root("/usr/bin/cupsd")];
        here.ssh.programs = [(22, both.into())].into();
        assert_eq!(lost("/usr/bin/cupsd", &here), all);

        // An Allow for the program needs a daemon that finds it.
        let named = rule(Action::Allow, |scope| {
            scope.exe_path = Some("/usr/lib/ipsec/charon".into());
            scope.uid = Some(0);
            scope.src_net = Some(SrcNet::Any);
        });
        let rules = set([&open[..2], &[named]].concat());
        let stranger = (STRANGERS[0], false);
        assert!(!opens_to(&rules, &here, (Udp, 500), stranger, is_lasting));
        assert!(opens_to(&rules, &here, (Udp, 51820), stranger, is_lasting));
    }

    #[test]
    fn a_tunnel_is_a_way_in_until_a_rule_opens_the_port_that_carries_it() {
        let tunnel = |name: &str, ports: &[u16]| Tunnel {
            name: name.into(),
            ports: ports.iter().map(|port| (Udp, *port)).collect(),
            ..Tunnel::default()
        };
        let mut here = seen(vec![]);
        here.tunnels = vec![
            tunnel("wg0", &[51820]),
            tunnel("tailscale0", &[]),
            tunnel("wg1", &[51820, 51821]),
        ];
        let udp = |port, net| port_rule("x".into(), (Udp, port), net);
        let ssh = || port_rule("ssh".into(), (Tcp, 22), None);
        let ids = |rules: Vec<Rule>, seen: &Reachable| -> Vec<(String, u32)> {
            let found = losses(&set(rules), seen);
            found.iter().map(|l| (l.id(), l.sessions)).collect()
        };
        let lost = |names: &[(&str, u32)]| -> Vec<(String, u32)> {
            let named = names.iter();
            named.map(|(n, s)| (format!("tunnel-{n}"), *s)).collect()
        };
        // Nobody has to be connected.
        let all = [("wg0", 0), ("tailscale0", 0), ("wg1", 0)];
        assert_eq!(ids(suggested_rules(&here.ssh), &here), lost(&all));
        assert_eq!(ids(vec![ssh(), udp(51820, None)], &here), lost(&all[1..]));
        let one = vec![ssh(), udp(51821, None)];
        assert_eq!(ids(one, &here), lost(&all), "51820 too");
        let both = [udp(51820, None), udp(51821, None)];
        let with = |ssh: &[Rule]| [ssh, &both].concat();
        assert_eq!(ids(with(&[ssh()]), &here), lost(&all[1..2]));
        // The other end can be anywhere.
        let local = vec![ssh(), udp(51820, Some(SrcNet::Local))];
        assert_eq!(ids(local, &here), lost(&all));
        // It comes with an address of the VPN, which is no local one.
        let from_near = [None, from("local"), from("192.168.1.0/24")];
        for near in from_near {
            let ssh: Vec<Rule> = near
                .map(|net| port_rule("ssh".into(), (Tcp, 22), Some(net)))
                .into_iter()
                .collect();
            assert_eq!(ids(with(&ssh), &here), lost(&all), "{near:?}");
        }
        // An office, while nobody knows what is behind the VPN.
        let office = port_rule("ssh".into(), (Tcp, 22), from("198.51.100.7/32"));
        assert_eq!(ids(with(&[office]), &here), lost(&all[1..2]));
        // The network of the VPN, also where the card has a network around it,
        // and one of its peers. Not another part of what the card has, nor an
        // office that does not come through the VPN.
        for (card, vpn, net, is_open) in [
            ("192.168.1.0/24", "10.8.0.0/24", "10.8.0.0/24", true),
            ("10.0.0.0/8", "10.8.0.0/24", "10.8.0.0/24", true),
            ("10.0.0.0/8", "10.8.0.0/24", "10.8.0.2/32", true),
            ("10.0.0.0/8", "10.8.0.0/24", "10.0.0.0/8", true),
            ("10.0.0.0/8", "10.8.0.0/24", "10.9.0.0/24", false),
            ("192.168.1.0/24", "10.8.0.0/24", "10.9.0.0/24", false),
            ("192.168.1.0/24", "10.8.0.0/24", "198.51.100.7/32", false),
            // A route leads there, around the network of the card.
            ("192.168.1.0/24", "192.168.0.0/16", "192.168.50.0/24", true),
            ("192.168.1.0/24", "192.168.0.0/16", "192.168.1.0/25", false),
            // Everybody comes back by it.
            ("192.168.1.0/24", "0.0.0.0/0", "198.51.100.7/32", true),
            ("192.168.1.0/24", "0.0.0.0/0", "192.168.1.0/24", false),
        ] {
            here.networks = vec![card.parse().unwrap()];
            for tunnel in &mut here.tunnels {
                tunnel.networks = vec![vpn.parse().unwrap()];
            }
            let ssh = port_rule("ssh".into(), (Tcp, 22), from(net));
            let expected = if is_open { &all[1..2] } else { &all };
            assert_eq!(
                ids(with(&[ssh]), &here),
                lost(expected),
                "{net}, {vpn}, {card}"
            );
        }
        // A session through one of them is counted there.
        let mut through = session("10.8.0.2", 22, 0);
        through.tunnel = Some("wg0".into());
        here.sessions = vec![through];
        let counted = [("wg0", 1), ("tailscale0", 0), ("wg1", 0)];
        assert_eq!(ids(suggested_rules(&here.ssh), &here), lost(&counted));
        // In use on a port nobody found, and not in use at all.
        here.ssh = SshPorts {
            unknown: true,
            ..Default::default()
        };
        assert_eq!(ids(vec![], &here).len(), 4);
        assert_eq!(ids(both.to_vec(), &here).len(), 2, "tailscale0");
        here.ssh.unknown = false;
        assert!(ids(vec![], &here).is_empty());
    }

    /// SSH was open to everybody and refused to bogus networks, 10.0.0.0/8 among
    /// them. Whoever came in through the VPN had an address of that one.
    #[test]
    fn a_refusal_of_the_network_of_a_vpn_takes_its_way_in() {
        let refuse = |net: &&str| {
            rule(Action::Deny, |scope| {
                scope.protocol = Some(Tcp);
                scope.dst_port = Some(22);
                scope.src_net = from(net);
            })
        };
        let lost = |ssh: &str, networks: &[&str], refused: &[&str]| -> Vec<String> {
            let mut here = seen(vec![]);
            here.tunnels = vec![Tunnel {
                name: "wg0".into(),
                ports: vec![(Udp, 51820)],
                networks: networks.iter().map(|net| net.parse().unwrap()).collect(),
                ..Tunnel::default()
            }];
            let mut rules = vec![
                port_rule("ssh".into(), (Tcp, 22), from(ssh)),
                port_rule("wg".into(), (Udp, 51820), None),
            ];
            let before = set(rules.clone());
            assert!(losses(&before, &here).is_empty());
            rules.extend(refused.iter().map(refuse));
            let after = set(rules);
            let lost: Vec<_> = losses(&after, &here).iter().map(Loss::id).collect();
            let said = closed_by_change(&before, &after, &here, true);
            assert_eq!(said.len(), lost.len(), "{said:?}, {lost:?}");
            lost
        };
        let bogus = &["10.0.0.0/8", "192.0.2.0/24", "0.0.0.0/8", "240.0.0.0/4"][..];
        let wg = &["10.8.0.0/24"][..];
        // The internet comes through it too. wg-quick can write that as halves.
        let everything = &["10.8.0.2/32", "0.0.0.0/0"][..];
        let halves = &["10.8.0.2/32", "0.0.0.0/1", "128.0.0.0/1"][..];
        for (ssh, networks, refused) in [
            ("any", wg, bogus),
            ("any", wg, &["10.8.0.0/24"][..]),
            ("any", everything, bogus),
            ("any", halves, bogus),
            ("0.0.0.0/0", everything, &["10.0.0.0/8"]),
        ] {
            let lost = lost(ssh, networks, refused);
            assert_eq!(lost, ["tunnel-wg0"], "{ssh}, {networks:?}, {refused:?}");
        }
        // Somebody still gets in through it: a guest is refused, a part of the
        // network, one of two networks. Or nobody knows who comes.
        for (networks, refused) in [
            (wg, &["10.8.0.2/32"][..]),
            (wg, &["10.8.0.0/25"]),
            (wg, &["10.8.0.128/25"]),
            (&["10.8.0.0/24", "fd01::/64"], bogus),
            (&["0.0.0.0/0"], bogus),
            (&[], bogus),
        ] {
            let lost = lost("any", networks, refused);
            assert!(lost.is_empty(), "{networks:?}, {refused:?}: {lost:?}");
        }
    }

    /// "SSH from 10.9.0.0/24" is for whoever comes through wg1. Nobody heard
    /// that it leaves out those behind wg0.
    #[test]
    fn the_network_of_one_vpn_says_nothing_about_another() {
        let tunnel = |name: &str, port: Port, networks: &[&str]| Tunnel {
            name: name.into(),
            ports: vec![port],
            networks: networks.iter().map(|net| net.parse().unwrap()).collect(),
            ..Tunnel::default()
        };
        let mut here = seen(vec![]);
        here.tunnels = vec![
            tunnel("wg0", (Udp, 51820), &["10.8.0.0/24"]),
            tunnel("wg1", (Udp, 51821), &["10.9.0.0/24"]),
            // Has no interface before a client connects.
            tunnel("ocserv", (Tcp, 443), &[]),
        ];
        let lost = |net: &str| -> Vec<String> {
            let ports = [(Udp, 51820), (Udp, 51821), (Tcp, 443)];
            let mut rules = ports.map(|port| port_rule("x".into(), port, None)).to_vec();
            rules.push(port_rule("ssh".into(), (Tcp, 22), from(net)));
            let lost = losses(&set(rules), &here);
            lost.iter().map(Loss::id).collect()
        };
        assert!(lost("any").is_empty());
        assert_eq!(lost("10.9.0.0/24"), ["tunnel-wg0"]);
        assert_eq!(lost("10.8.0.0/24"), ["tunnel-wg1"]);
        // Its clients can have any address but a local one.
        for net in ["192.168.77.0/24", "198.51.100.7/32"] {
            assert_eq!(lost(net), ["tunnel-wg0", "tunnel-wg1"], "{net}");
        }
        let all = ["tunnel-wg0", "tunnel-wg1", "tunnel-ocserv"];
        assert_eq!(lost("192.168.1.0/24"), all);
    }

    /// Without NAT, IPsec sends ESP, which no rule about a port lets in: SSH
    /// was gone although both of its ports were open.
    #[test]
    fn what_carries_a_vpn_is_told_by_its_interface_or_its_server() {
        let any = "0.0.0.0";
        let sockets = [
            open(any, (Udp, 51820), 0, Who::Kernel),
            open("::", (Udp, 51820), 0, Who::Kernel),
            // VXLAN, which carries no WireGuard.
            open(any, (Udp, 8472), 0, Who::Kernel),
            open(any, (Tcp, 2049), 0, Who::Kernel),
            open(any, (Udp, 500), 0, one("/usr/lib/ipsec/charon")),
            open(any, (Tcp, 443), 0, one("/usr/bin/ocserv")),
        ];
        let interfaces = ["wg0", "wg1", "tun0", "IPsec", "OpenVPN"].map(|name| {
            let networks: &[&str] = match name {
                "wg0" => &["10.8.0.0/24"],
                "wg1" => &["10.9.0.0/24", "172.30.0.0/16"],
                _ => &[],
            };
            let networks = networks.iter().map(|net| net.parse().unwrap());
            (name.to_string(), networks.collect())
        });
        let wireguard_port = |name: &str| match name {
            "wg0" => Some(Some(51820)),
            // The kernel does not tell.
            "wg1" => Some(None),
            _ => None,
        };
        let sslh = Tunnel {
            name: "sslh".into(),
            ports: vec![(Tcp, 8443)],
            passed_on: 1,
            networks: Vec::new(),
        };
        let found = tunnels(interfaces.into(), wireguard_port, &sockets, vec![sslh]);
        let named: Vec<_> = found
            .iter()
            .map(|t| (t.name.as_str(), t.ports.as_slice()))
            .collect();
        let expected: [(&str, &[Port]); 7] = [
            ("wg0", &[(Udp, 51820)]),
            ("wg1", &[(Udp, 8472), (Udp, 51820)]),
            ("tun0", &[]),
            ("IPsec", &[]),
            ("OpenVPN", &[(Udp, 1194)]),
            ("ocserv", &[(Tcp, 443)]),
            ("sslh", &[(Tcp, 8443)]),
        ];
        assert_eq!(named, expected);
        let behind = found.iter().map(|t| t.networks.len());
        assert_eq!(behind.collect::<Vec<_>>(), [1, 2, 0, 0, 0, 0, 0]);
        let mut here = seen(vec![]);
        here.tunnels = found;
        let opened = [(Tcp, 22), (Udp, 500), (Udp, 4500), (Udp, 51820)];
        let rules = opened.map(|port| port_rule("x".into(), port, None));
        let lost = losses(&set(rules.into()), &here);
        let lost: Vec<_> = lost.iter().map(Loss::id).collect();
        let expected = ["wg1", "tun0", "IPsec", "OpenVPN", "ocserv", "sslh"];
        let expected = expected.map(|name| format!("tunnel-{name}"));
        assert_eq!(lost, expected);
    }

    /// sslh on port 443 connects to sshd from this computer. The port of sshd
    /// had its rule, and the one everybody used closed.
    #[test]
    fn a_program_that_passes_ssh_on_is_a_way_in() {
        let any = "0.0.0.0";
        let sockets = [
            open(any, (Tcp, 22), 0, one("/usr/bin/sshd")),
            open(any, (Tcp, 443), 990, one("/usr/bin/sslh")),
            open("::", (Tcp, 443), 990, one("/usr/bin/sslh")),
            open(any, (Tcp, 80), 33, one("/usr/bin/httpd")),
            // It asks whether sshd answers, and anybody can start one.
            open(any, (Tcp, 9999), 1000, one("/home/u/watch")),
        ];
        let mut here = seen(vec![]);
        // Two through sslh, one jump over sshd, and `ssh localhost`.
        let callers = [
            "/usr/bin/sslh",
            "/usr/bin/sshd",
            "/usr/bin/ssh",
            "/usr/bin/sslh",
            "/home/u/watch",
        ];
        let callers = callers.map(PathBuf::from);
        here.tunnels = relays(callers, &sockets, &[443].into(), &here.ssh, &here.temporary);
        let sslh = Tunnel {
            name: "sslh".into(),
            ports: vec![(Tcp, 443)],
            passed_on: 2,
            networks: Vec::new(),
        };
        assert_eq!(here.tunnels, [sslh]);
        assert!(here.has_logins());
        // Of a unit with DynamicUser=true, as Debian's for sslh, and of nobody.
        for uid in [61184, 65519, 65534] {
            let sockets = [open(any, (Tcp, 443), uid, one("/usr/bin/sslh"))];
            let callers = [PathBuf::from("/usr/bin/sslh")];
            let found = relays(callers, &sockets, &[443].into(), &here.ssh, &here.temporary);
            assert_eq!(found.len(), 1, "{uid}");
        }
        let lost = |rules: Vec<Rule>| -> Vec<_> {
            let lost = losses(&set(rules), &here);
            lost.iter().map(|l| (l.id(), l.sessions)).collect()
        };
        let https = port_rule("https".into(), (Tcp, 443), None);
        assert_eq!(
            lost(suggested_rules(&here.ssh)),
            [("tunnel-sslh".into(), 2)]
        );
        // Whatever the rules say of port 22: sshd is called from here.
        assert!(lost(vec![https]).is_empty());
        here.tunnels.clear();
        assert!(!here.has_logins());
    }

    /// cloudflared has no port that others come in by: it calls out over QUIC.
    /// The one it called from was named as the way to SSH, and opening it to
    /// everybody was the advice.
    #[test]
    fn a_relay_that_only_calls_out_is_no_way_in() {
        let mut here = seen(vec![]);
        let exe = "/usr/bin/cloudflared";
        for (port, is_way_in) in [
            ((Udp, 48211), false),
            // It listens there, or asked for that port.
            ((Tcp, 48211), true),
            ((Udp, 443), true),
            // Tailscale and WireGuard inside a program of a service.
            ((Udp, 41641), true),
            ((Udp, 51820), true),
        ] {
            for uid in [0, 990, 61184] {
                let sockets = [open("::", port, uid, one(exe))];
                let callers = [PathBuf::from(exe)];
                let in_use = HashSet::new();
                here.tunnels = relays(callers, &sockets, &in_use, &here.ssh, &here.temporary);
                let lost = losses(&set(suggested_rules(&here.ssh)), &here);
                assert_eq!(lost.len(), usize::from(is_way_in), "{port:?} of {uid}");
            }
        }
    }

    /// haproxy passes SSH on from 443, and has a page about itself on 8404. That
    /// one had to be open to everybody before the switch took SSH for safe.
    #[test]
    fn only_the_port_that_ssh_comes_by_has_to_be_open_on_a_relay() {
        let ports = |exe: &str, in_use: &[u16]| {
            let sockets = [(Tcp, 443), (Tcp, 80), (Tcp, 8404), (Udp, 443)]
                .map(|port| open("0.0.0.0", port, 99, one(exe)));
            // Its processes run a file that an upgrade has replaced.
            let callers = [PathBuf::from("/usr/bin/haproxy (deleted)")];
            let in_use = in_use.iter().copied().collect();
            let found = relays(
                callers,
                &sockets,
                &in_use,
                &SshPorts::default(),
                &(32768..=60999),
            );
            assert_eq!((found.len(), &*found[0].name), (1, "haproxy"));
            found[0].ports.clone()
        };
        let all = [(Tcp, 443), (Tcp, 80), (Tcp, 8404), (Udp, 443)];
        for exe in ["/usr/bin/haproxy", "/usr/bin/haproxy (deleted)"] {
            assert_eq!(ports(exe, &[443, 22]), [(Tcp, 443)]);
            assert_eq!(ports(exe, &[22]), all, "SSH came by UDP, for all we know");
        }
    }

    /// The administrator has moved sshd from 22 to 2222, and their session is
    /// still open on 22, where nothing listens and a rule lets everybody in.
    #[test]
    fn a_session_on_the_port_that_sshd_has_left_comes_back_on_another() {
        let mut here = seen(vec![]);
        here.ssh.ports = [2222, 2223].into();
        here.sessions = vec![Session {
            listener: None,
            ..session(STRANGER, 22, 0)
        }];
        assert!(here.has_logins());
        let lost = |open: &[(u16, Option<SrcNet>)]| -> Vec<_> {
            let rules = open.iter();
            let rules = rules.map(|(port, net)| port_rule("x".into(), (Tcp, *port), *net));
            let lost = losses(&set(rules.collect()), &here);
            lost.iter().map(|l| (l.id(), l.sessions)).collect()
        };
        let named = [("ssh-2222".to_string(), 1)];
        assert_eq!(lost(&[(22, None)]), named);
        assert_eq!(lost(&[(2222, from("local"))]), named);
        assert!(lost(&[(2222, None)]).is_empty());
        assert!(lost(&[(2223, from("203.0.113.0/24"))]).is_empty());
    }

    /// ocserv and the PPP servers make an interface when a client logs in. The
    /// port is all there is to see of the only way to SSH.
    #[test]
    fn a_vpn_server_without_an_interface_is_a_way_in() {
        let any = "0.0.0.0";
        let of_unit = |unit: &str, system, open: Open| {
            let mut open = open;
            open.receiver.unit = Some(crate::receivers::Unit {
                name: unit.into(),
                system,
            });
            open
        };
        let manager = || Who::Manager(program("/usr/lib/systemd/systemd"));
        let hidden = || Who::Unidentified(Why::Hidden);
        let sockets = [
            open(any, (Tcp, 443), 0, one("/usr/bin/ocserv")),
            open("::", (Tcp, 443), 0, one("/usr/bin/ocserv")),
            open(any, (Udp, 443), 0, one("/usr/bin/ocserv")),
            open(any, (Tcp, 1723), 61184, one("/usr/bin/pptpd")),
            of_unit("xl2tpd.service", true, open(any, (Udp, 1701), 0, hidden())),
            of_unit(
                "accel-ppp.socket",
                true,
                open(any, (Tcp, 444), 0, manager()),
            ),
            // Not a service, not of this system, and no VPN.
            open(any, (Tcp, 4443), 1000, one("/home/u/ocserv")),
            of_unit("ocserv.service", false, open(any, (Tcp, 4444), 0, hidden())),
            open(any, (Tcp, 80), 0, one("/usr/bin/httpd")),
        ];
        let found = vpn_servers(&sockets);
        let named: Vec<_> = found
            .iter()
            .map(|t| (t.name.as_str(), t.ports.as_slice()))
            .collect();
        let expected: [(&str, &[Port]); 4] = [
            ("ocserv", &[(Tcp, 443), (Udp, 443)]),
            ("pptpd", &[]),
            ("xl2tpd", &[(Udp, 1701)]),
            ("accel-ppp", &[(Tcp, 444)]),
        ];
        assert_eq!(named, expected);

        // Lost, with nobody connected, until both ports are open.
        let mut here = seen(vec![]);
        here.tunnels = vec![found[0].clone(), found[1].clone()];
        let open = |port: Port| port_rule("x".into(), port, None);
        let lost = |mut rules: Vec<Rule>| -> Vec<String> {
            rules.extend(suggested_rules(&here.ssh));
            let lost = losses(&set(rules), &here);
            lost.iter().map(Loss::id).collect()
        };
        assert_eq!(lost(vec![]), ["tunnel-ocserv", "tunnel-pptpd"]);
        assert_eq!(lost(vec![open((Tcp, 443))]).len(), 2);
        let all = [(Tcp, 443), (Udp, 443), (Tcp, 1723)].map(open);
        assert_eq!(lost(all.into()), ["tunnel-pptpd"], "GRE has no port");
    }

    #[test]
    fn a_port_of_ssh_nobody_can_use_is_named() {
        let ssh = SshPorts {
            ports: [22, 2222].into(),
            ..Default::default()
        };
        let without = |rules: Vec<Rule>| ssh_ports_without_rule(&set(rules), &ssh);
        let open = |port, net| port_rule("ssh".into(), (Tcp, port), net);
        assert_eq!(without(vec![]), [22, 2222]);
        for net in [None, from("local"), from("10.0.0.0/8"), from("fd00::/8")] {
            assert_eq!(without(vec![open(22, net)]), [2222], "{net:?}");
        }
        // For everyone, for an hour: it is a rule.
        let hour = Rule {
            duration: Duration::Seconds(3600),
            ..open(22, None)
        };
        assert_eq!(without(vec![hour]), [2222]);
        let off = Rule {
            enabled: false,
            ..open(22, None)
        };
        let refused = rule(Action::Deny, |scope| {
            scope.protocol = Some(Tcp);
            scope.dst_port = Some(22);
        });
        assert_eq!(without(vec![off]), [22, 2222]);
        assert_eq!(without(vec![open(22, None), refused]), [22, 2222]);
        assert!(without(vec![open(22, None), open(2222, None)]).is_empty());

        // A rented server: its local network has nobody in it.
        let rented = SshPorts {
            nobody_near: true,
            ..ssh.clone()
        };
        let rules = set(vec![
            open(22, from("local")),
            open(2222, from("10.0.0.0/8")),
        ]);
        assert_eq!(ssh_ports_without_rule(&rules, &rented), [22]);
    }

    /// Lists of bogus networks have the example ones, and our "machine anywhere"
    /// has an address of those: SSH was said to be closed to everybody.
    #[test]
    fn a_refusal_of_the_example_networks_closes_ssh_to_nobody() {
        let refuse = |net: &str| {
            rule(Action::Deny, |scope| {
                scope.protocol = Some(Tcp);
                scope.dst_port = Some(22);
                scope.src_net = from(net);
            })
        };
        let mut here = seen(vec![]);
        here.sessions = vec![session("198.51.100.77", 22, 0)];
        let open = port_rule("ssh".into(), (Tcp, 22), None);
        let before = set(vec![open.clone()]);
        let closes = |refused: &[&str]| {
            let mut rules = vec![open.clone()];
            rules.extend(refused.iter().map(|net| refuse(net)));
            let after = set(rules);
            let without = ssh_ports_without_rule(&after, &here.ssh);
            (without, closed_by_change(&before, &after, &here, true))
        };
        let bogus = ["192.0.2.0/24", "2001:db8::/32", "192.0.0.0/8", "2001::/16"];
        assert_eq!(closes(&bogus), (vec![], vec![]));
        // All of the internet, or half of it.
        for (net, family) in [("128.0.0.0/1", "IPv4"), ("2000::/3", "IPv6")] {
            let (without, closed) = closes(&[net]);
            assert!(without.is_empty());
            let said = format!("closed to {family} addresses");
            assert!(closed.iter().any(|c| c.contains(&said)), "{closed:?}");
        }
        let (without, _) = closes(&["0.0.0.0/0", "2000::/3"]);
        assert_eq!(without, [22]);
        // The local network is part of IPv4.
        let of_local = port_rule("ssh".into(), (Tcp, 22), from("local"));
        let and_none = set(vec![of_local, refuse("0.0.0.0/0")]);
        assert_eq!(ssh_ports_without_rule(&and_none, &here.ssh), [22]);
        // Open to all of IPv4, which 0.0.0.0 stands for as little. Nor does the
        // first address of a network stand for all of it.
        for (open, refused) in [
            ("0.0.0.0/0", ["0.0.0.0/8", "192.0.2.0/24"]),
            ("10.0.0.0/16", ["10.0.0.0/24", "10.0.7.0/24"]),
            ("local", ["169.254.0.0/16", "192.0.2.0/24"]),
        ] {
            let open = port_rule("ssh".into(), (Tcp, 22), from(open));
            let before = set(vec![open.clone()]);
            let after = set([vec![open], refused.map(refuse).into()].concat());
            assert!(ssh_ports_without_rule(&after, &here.ssh).is_empty());
            let said = closed_by_change(&before, &after, &here, false);
            assert!(said.is_empty(), "{said:?}");
        }
    }

    /// This process in the place of sshd and of sslh.
    #[test]
    fn a_relay_is_found_by_its_connection_to_the_port_of_ssh() {
        let bind = || std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = |s: &std::net::TcpListener| s.local_addr().unwrap().port();
        let (sshd, relay) = (bind(), bind());
        let _client = std::net::TcpStream::connect(("127.0.0.1", port(&sshd))).unwrap();
        let _served = sshd.accept().unwrap();
        let connections = match sock_diag::connections() {
            Ok(connections) => connections,
            Err(e) => {
                eprintln!("skipped: sock_diag unavailable here ({e})");
                return;
            }
        };
        let ssh = SshPorts {
            ports: [port(&sshd)].into(),
            ..Default::default()
        };
        // SAFETY: getuid has no preconditions.
        let scan = Scan::read_also(&[unsafe { libc::getuid() }], &connections).unwrap();
        let me = std::env::current_exe().unwrap();
        let callers: Vec<_> = callers(&scan, &connections, &ssh).collect();
        assert_eq!(callers, std::slice::from_ref(&me));
        let runs_me = Who::Programs(vec![program(me.to_str().unwrap())]);
        let sockets = [&sshd, &relay].map(|s| open("0.0.0.0", (Tcp, port(s)), 0, runs_me.clone()));
        let found = relays(callers, &sockets, &HashSet::new(), &ssh, &(32768..=60999));
        assert_eq!(found.len(), 1);
        assert_eq!(
            (&*found[0].ports, found[0].passed_on),
            (&[(Tcp, port(&relay))][..], 1)
        );
    }

    /// Our own listener among the real ones, without root.
    #[test]
    fn this_process_is_found_by_the_port_it_listens_on() {
        let server = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let inside = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        let listeners = match System.listeners(uid) {
            Ok(listeners) => listeners,
            Err(e) => {
                eprintln!("skipped: sock_diag unavailable here ({e})");
                return;
            }
        };
        let port = |s: &std::net::TcpListener| (Tcp, s.local_addr().unwrap().port());
        let on = |port| listeners.iter().find(|l| l.ports.contains(&port));
        let found = on(port(&server)).expect("listed");
        assert_eq!(found.uid, uid);
        assert!(on(port(&inside)).is_none(), "nobody reaches loopback");
        // Another test's child can hold a copy, or a process of this user be
        // unreadable: then the port has no program.
        if found.kind == Kind::Programs {
            assert!(found.runs(&std::env::current_exe().unwrap()));
        }
    }

    /// Runs systemctl. As root in a VM with sshd on port 22 and somebody
    /// connected to it, and again with a WireGuard interface.
    #[test]
    #[ignore = "needs root, systemd and sshd: run it in a VM"]
    fn a_real_machine_is_read_in_full() {
        let seen = System.reachable(0);
        assert!(seen.problems.is_empty(), "{:?}", seen.problems);
        assert!(seen.ssh.ports.contains(&22));
        let sshd = seen.listeners.iter().find(|l| l.ports == [(Tcp, 22)]);
        assert_eq!(seen.suggested(sshd.unwrap()), Some(SrcNet::Any));
        assert!(seen.sessions.iter().any(|s| s.port == 22));
        println!("{:?}", seen.tunnels);
        println!("{:?}", losses(&RuleSet { rules: vec![] }, &seen));
    }
}
