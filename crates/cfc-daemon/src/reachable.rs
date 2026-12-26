//! What other machines can reach on this one: the programs that listen, the
//! connections they have open here now, and the ways in that filtering would
//! close.
//!
//! [`Machine::reachable`] reads all of it from the kernel at one moment. The
//! rest of this file is about what was read and touches nothing: whom the
//! rules let in ([`allowed_from`]), which ways in they close ([`losses`]) and
//! which SSH ports they forget ([`ssh_ports_without_rule`]).

use crate::local_net::{self, Peer};
use crate::receivers::{Receiver, Scan, Who};
use crate::sock_diag::{self, LocalSocket};
use crate::ssh_ports::{self, SshPorts};
use cfc_core::rule::Match;
use cfc_core::{Action, Connection, Direction, Duration, Process, Protocol, Rule, RuleScope};
use cfc_core::{RuleSet, SrcNet};
use ipnet::IpNet;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub type Port = (Protocol, u16);

/// The port of `.local` names, multicast DNS.
const MDNS: Port = (Protocol::Udp, 5353);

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
    /// Which of [`Reachable::listeners`] it was opened to.
    pub listener: usize,
    /// For a session of SSH, the tunnel it goes through.
    pub tunnel: Option<String>,
}

/// See [`local_net::tunnels`] and [`vpn_servers`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tunnel {
    pub name: String,
    /// The ports that carry it, all of them needed. Empty when that is not
    /// known.
    pub ports: Vec<Port>,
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
        port.0 == Protocol::Udp && port != MDNS && self.temporary.contains(&port.1)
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

fn is_from_elsewhere(connection: &LocalSocket, is_own: impl Fn(IpAddr) -> bool) -> bool {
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
    // Root first: SSH is root's.
    let scan = match Scan::read(&[0, uid]) {
        Ok(scan) => scan,
        Err(e) => {
            return Reachable::nothing(format!("the listening sockets could not be read: {e}"))
        }
    };
    let mut problems = Vec::new();
    let ssh = ssh_ports::find_in(&scan).unwrap_or_else(|e| {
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
    let connections = sock_diag::connections().unwrap_or_else(|e| {
        problems.push(format!("the open connections could not be read: {e}"));
        Vec::new()
    });
    let mut sessions = sessions(&connections, &sockets, &holders, local_net::is_own);
    let kernel_ports: Vec<Port> = listeners
        .iter()
        .filter(|l| l.kind == Kind::Kernel)
        .flat_map(|l| &l.ports)
        .filter(|(protocol, _)| *protocol == Protocol::Udp)
        .copied()
        .collect();
    let tunnels: Vec<Tunnel> = local_net::tunnels()
        .unwrap_or_else(|e| {
            problems.push(format!("the network interfaces could not be read: {e}"));
            Vec::new()
        })
        .into_iter()
        .map(|name| Tunnel {
            // Which of the kernel's sockets is that of one interface is not
            // shown, so all of them have to be open.
            ports: match local_net::is_wireguard(&name) {
                true => kernel_ports.clone(),
                false => local_net::vpn_ports(&name)
                    .map(|port| (Protocol::Udp, port))
                    .collect(),
            },
            name,
        })
        .chain(vpn_servers(&sockets))
        .collect();
    if !tunnels.is_empty() {
        for (session, local) in &mut sessions {
            if ssh.has(session.port) {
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
        if receiver.uid >= local_net::FIRST_PERSON {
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
fn sessions(
    connections: &[LocalSocket],
    sockets: &[Open],
    holders: &[usize],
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
            })?;
            let session = Session {
                peer: (peer, peer_port),
                peer_is_local: local_net::peer_of_connection(local, peer) != Peer::Outside,
                port,
                listener: holders[opened_to],
                tunnel: None,
            };
            Some((session, local))
        })
        .collect()
}

// ---- What the rules say about it ----

/// Addresses kept for examples (RFC 5737 and 3849), for "a machine anywhere".
const STRANGERS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
];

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
    programs.into_iter().all(|program| {
        let answer = rules.lookup_among(call, program, now, &considered);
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

/// Whether `rules` open `port` to everyone, for as long as they are there,
/// whoever listens on it.
fn opens_to_everyone(rules: &RuleSet, seen: &Reachable, port: Port) -> bool {
    let on_port = |listener: &&Listener| listener.ports.contains(&port);
    let behind: Vec<&Listener> = seen.listeners.iter().filter(on_port).collect();
    STRANGERS.iter().all(|stranger| {
        let call = next_call(port, *stranger, false);
        if behind.is_empty() {
            return let_in(rules, &call, [&some_root_program()], is_lasting);
        }
        let mut behind = behind.iter();
        behind.all(|listener| lets_in_to(rules, listener, &call, is_lasting))
    })
}

/// Keeps what still holds tomorrow, with a daemon that does not run: a way in
/// must not close when an Allow runs out, nor when nobody is there to find the
/// program that an Allow names. A refusal counts whatever it names and however
/// long it lasts.
fn is_lasting(rule: &Rule) -> bool {
    rule.action != Action::Allow || rule.duration == Duration::Always && !rule.scope.names_program()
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
    let admits = |peer: IpAddr, is_local: bool| {
        ports.iter().all(|port| {
            let call = next_call(*port, peer, is_local);
            lets_in_to(rules, listener, &call, |_| true)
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
    /// the port that carries it.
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
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    let mut losses = Vec::new();
    for port in seen.ssh.all() {
        let on_port = seen.sessions.iter().filter(|s| s.port == port);
        let lost = on_port.filter(|session| {
            let port = (Protocol::Tcp, port);
            let call = next_call(port, session.peer.0, session.peer_is_local);
            !lets_in_to_ssh(rules, &seen.ssh, &call, is_lasting)
        });
        let lost = count(lost.count());
        if lost > 0 {
            losses.push(Loss {
                kind: LossKind::SshPort(port),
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
    for Tunnel { name, ports } in &seen.tunnels {
        if !ports.is_empty()
            && ports
                .iter()
                .all(|port| opens_to_everyone(rules, seen, *port))
        {
            continue;
        }
        let through = |s: &&Session| s.tunnel.as_ref() == Some(name);
        losses.push(Loss {
            kind: LossKind::Tunnel(name.clone()),
            sessions: count(seen.sessions.iter().filter(through).count()),
        });
    }
    losses
}

/// The ports of `ssh` that no rule lets anybody in on. One that is open to a
/// network or to the local network only has a rule: somebody chose that.
pub fn ssh_ports_without_rule(rules: &RuleSet, ssh: &SshPorts) -> Vec<u16> {
    let peers = |rule: &Rule| match rule.scope.src_net {
        None | Some(SrcNet::Any) => STRANGERS.map(|ip| (ip, false)).to_vec(),
        Some(SrcNet::Local) => vec![(Ipv4Addr::new(169, 254, 0, 1).into(), true)],
        Some(SrcNet::Net(net)) => vec![(net.addr(), false)],
    };
    let has_rule = |port: u16| {
        let allows = rules.rules.iter().filter(|r| r.action == Action::Allow);
        allows.flat_map(peers).any(|(peer, is_local)| {
            let call = next_call((Protocol::Tcp, port), peer, is_local);
            lets_in_to_ssh(rules, ssh, &call, |_| true)
        })
    };
    ssh.all().filter(|port| !has_rule(*port)).collect()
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
pub fn suggested_rules(ssh: &SshPorts) -> Vec<Rule> {
    let ssh = ssh
        .ports
        .iter()
        .map(|port| port_rule(ssh_rule_name(*port), (Protocol::Tcp, *port), None));
    let names = port_rule(MDNS_RULE.into(), MDNS, Some(SrcNet::Local));
    ssh.chain([names]).collect()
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
            listener,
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
        let found = sessions(&connections, &sockets, &holders, own);
        let found: Vec<_> = found
            .iter()
            .map(|(s, local)| (s.peer.0.to_string(), s.peer.1, s.port, s.listener, local))
            .collect();
        let here = &"192.168.1.10".parse().unwrap();
        assert_eq!(
            found,
            [
                (STRANGER.into(), 5000, 22, 0, here),
                (LAN.into(), 5001, 80, 1, here)
            ]
        );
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
        // These do not hold tomorrow, or need a daemon that runs, or the
        // source port of a connection nobody knows yet.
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
        other.push(rule(Action::Allow, |scope| {
            scope.dst_port = Some(22);
            scope.src_port = Some(50_000);
        }));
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
        assert_eq!(lost("/usr/bin/cupsd", &here), ["ssh-22", "tunnel-tun0"]);
        here.ssh.programs = [(22, vec![of_root("/usr/bin/sshd")])].into();
        assert_eq!(lost("/usr/bin/cupsd", &here), ["tunnel-tun0"]);
        assert_eq!(lost("/usr/bin/sshd", &here), ["ssh-22", "tunnel-tun0"]);
        let of_charon = lost("/usr/lib/ipsec/charon", &here);
        assert_eq!(of_charon, ["tunnel-IPsec", "tunnel-tun0"]);
        // One of two programs that share the port can take the next call.
        let both = [of_root("/usr/bin/sshd"), of_root("/usr/bin/cupsd")];
        here.ssh.programs = [(22, both.into())].into();
        assert_eq!(lost("/usr/bin/cupsd", &here), ["ssh-22", "tunnel-tun0"]);

        // An Allow for the program needs a daemon that finds it.
        let named = rule(Action::Allow, |scope| {
            scope.exe_path = Some("/usr/lib/ipsec/charon".into());
            scope.uid = Some(0);
            scope.src_net = Some(SrcNet::Any);
        });
        let rules = set([&open[..2], &[named]].concat());
        assert!(!opens_to_everyone(&rules, &here, (Udp, 500)));
        assert!(opens_to_everyone(&rules, &here, (Udp, 51820)));
    }

    #[test]
    fn a_tunnel_is_a_way_in_until_a_rule_opens_the_port_that_carries_it() {
        let tunnel = |name: &str, ports: &[u16]| Tunnel {
            name: name.into(),
            ports: ports.iter().map(|port| (Udp, *port)).collect(),
        };
        let mut here = seen(vec![]);
        here.tunnels = vec![
            tunnel("wg0", &[51820]),
            tunnel("tailscale0", &[]),
            tunnel("IPsec", &[500, 4500]),
        ];
        let udp = |port, net| port_rule("x".into(), (Udp, port), net);
        let ids = |rules: Vec<Rule>, seen: &Reachable| -> Vec<(String, u32)> {
            let found = losses(&set(rules), seen);
            found.iter().map(|l| (l.id(), l.sessions)).collect()
        };
        let lost = |names: &[(&str, u32)]| -> Vec<(String, u32)> {
            let named = names.iter();
            named.map(|(n, s)| (format!("tunnel-{n}"), *s)).collect()
        };
        // Nobody has to be connected.
        let all = [("wg0", 0), ("tailscale0", 0), ("IPsec", 0)];
        assert_eq!(ids(suggested_rules(&here.ssh), &here), lost(&all));
        assert_eq!(ids(vec![udp(51820, None)], &here), lost(&all[1..]));
        assert_eq!(ids(vec![udp(500, None)], &here), lost(&all), "4500 too");
        let both = vec![udp(500, None), udp(4500, None)];
        assert_eq!(ids(both, &here), lost(&all[..2]));
        // The other end can be anywhere.
        assert_eq!(
            ids(vec![udp(51820, Some(SrcNet::Local))], &here),
            lost(&all)
        );
        // A session through one of them is counted there.
        let mut through = session("10.8.0.2", 22, 0);
        through.tunnel = Some("wg0".into());
        here.sessions = vec![through];
        let counted = [("wg0", 1), ("tailscale0", 0), ("IPsec", 0)];
        assert_eq!(ids(suggested_rules(&here.ssh), &here), lost(&counted));
        // In use on a port nobody found, and not in use at all.
        here.ssh = SshPorts {
            unknown: true,
            ..Default::default()
        };
        assert_eq!(ids(vec![], &here).len(), 4);
        here.ssh.unknown = false;
        assert!(ids(vec![], &here).is_empty());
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
            open(any, (Tcp, 1723), 0, one("/usr/bin/pptpd")),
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
        let lost = |rules: Vec<Rule>| -> Vec<String> {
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
        println!("{:?}", losses(&RuleSet { rules: vec![] }, &seen));
    }
}
