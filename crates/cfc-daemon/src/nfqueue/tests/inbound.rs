//! The worker for incoming connections, and what the first queue does with
//! one. The kernel, the interfaces and the search for programs are a [`World`].

use super::super::inbound::{hears, Holders, Inbound, Network, CAPS, SEARCH_TIME};
use super::*;
use crate::inbound::writer::tests::Bench;
use crate::process_resolve::{Holder, Running};
use crate::prompts::{run_router_task, PromptRouter, PromptSubscription, Workers};
use crate::question::Origin;
use crate::receivers::{Unit, Who, Why};
use crate::rule_change::Change;
use crate::sock_diag::{LocalSocket, Lookup, SockInfo};
use cfc_proto::v1::{PromptState, SubscribeRequest};
use std::ops::{Deref, DerefMut, RangeInclusive};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

/// This computer, on 192.168.1.0/24 behind interface 2.
const HERE: &str = "192.168.1.10";
const LAN: &str = "192.168.1.20";
const STRANGER: &str = "203.0.113.9";
const SERVER: &str = "/home/u/server";
const PORT: u16 = 8000;

/// What a stub says about the kernel. Shared with the worker that asks it.
#[derive(Clone, Default)]
pub(super) struct World(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    /// The other end of an established session.
    session: Option<(IpAddr, u16)>,
    /// How often somebody asked about one.
    session_queries: usize,
    /// Our ports, each with the socket behind it.
    listening: HashMap<u16, SockInfo>,
    /// The kernel does not answer sock_diag.
    no_diag: bool,
    /// The uid /proc/net shows then.
    uid_in_tables: Option<u32>,
    /// What the helper thread has found, by cookie.
    found: HashMap<u64, Arc<SocketReceiver>>,
    udp: Vec<LocalSocket>,
    /// `found` is from before anybody's answer, and nothing newer is there.
    is_old: bool,
    /// Some holder runs something else by now, or is gone.
    holders_changed: bool,
    /// The interfaces receivers were asked for with.
    indevs: Vec<u32>,
    looks: usize,
}

impl World {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    /// `who` listens on `port` with a socket of `uid`, whose cookie is the
    /// port. Already searched for.
    fn listen(&self, port: u16, uid: u32, who: Who) {
        self.open(port, uid);
        let cookie = u64::from(port);
        let receiver = SocketReceiver::for_test(uid, &[cookie], who, Vec::new());
        self.state().found.insert(cookie, Arc::new(receiver));
    }

    /// The same, before the processes of other users have been read.
    fn listen_so_far(&self, port: u16, uid: u32, who: Who) {
        self.open(port, uid);
        let cookie = u64::from(port);
        let mut receiver = SocketReceiver::for_test(uid, &[cookie], who, Vec::new());
        receiver.partial = true;
        self.state().found.insert(cookie, Arc::new(receiver));
    }

    /// A socket nobody has searched for yet.
    fn open(&self, port: u16, uid: u32) {
        let socket = socket(uid, u64::from(port));
        self.state().listening.insert(port, socket);
    }

    /// The same for a UDP socket that hears what is sent to many.
    fn hears(&self, port: u16, cookie: u64, uid: u32, who: Option<Who>) {
        let mut state = self.state();
        state.udp.push(LocalSocket {
            protocol: Protocol::Udp,
            local: (Ipv4Addr::UNSPECIFIED.into(), port),
            remote: (Ipv4Addr::UNSPECIFIED.into(), 0),
            v6only: false,
            info: SockInfo {
                state: 7,
                ..socket(uid, cookie)
            },
        });
        if let Some(who) = who {
            let receiver = SocketReceiver::for_test(uid, &[cookie], who, Vec::new());
            state.found.insert(cookie, Arc::new(receiver));
        }
    }
}

impl Network for World {
    fn locate(&self, conn: &mut Connection, _: u32) {
        let lan: ipnet::IpNet = "192.168.1.0/24".parse().unwrap();
        conn.src_local = lan.contains(&conn.src_ip);
        conn.dst_broadcast = conn.dst_ip == ip("192.168.1.255");
    }

    fn is_own(&self, address: IpAddr) -> bool {
        address == ip(HERE)
    }

    fn is_established(&self, conn: &Connection, _: u32) -> bool {
        let mut state = self.state();
        state.session_queries += 1;
        let peer = match conn.direction {
            Direction::Outbound => (conn.dst_ip, conn.dst_port),
            Direction::Inbound => (conn.src_ip, conn.src_port),
        };
        state.session == Some(peer)
    }

    fn receiver(&self, conn: &Connection, indev: u32) -> Lookup {
        let mut state = self.state();
        state.indevs.push(indev);
        if state.no_diag || !matches!(conn.protocol, Protocol::Tcp | Protocol::Udp) {
            return Lookup::Failed;
        }
        let socket = state.listening.get(&conn.dst_port);
        socket.map_or(Lookup::NoSocket, |socket| Lookup::Found(*socket))
    }

    fn receiver_uid(&self, _: &Connection) -> Option<u32> {
        self.state().uid_in_tables
    }
}

impl Holders for World {
    fn look(&self, socket: &SockInfo, since: Option<Instant>) -> Option<Arc<SocketReceiver>> {
        let mut state = self.state();
        state.looks += 1;
        if state.is_old && since.is_some() {
            return None;
        }
        state.found.get(&socket.cookie?).cloned()
    }

    fn still_receives(&self, receiver: &SocketReceiver, now: &SockInfo) -> bool {
        !self.state().holders_changed && receiver.still_receives(now)
    }

    fn udp_sockets(&self) -> Arc<Vec<LocalSocket>> {
        Arc::new(self.state().udp.clone())
    }

    fn temporary_ports(&self) -> RangeInclusive<u16> {
        32768..=60999
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn socket(uid: u32, cookie: u64) -> SockInfo {
    SockInfo {
        inode: cookie + 1,
        cookie: Some(cookie),
        uid,
        state: 10,
        device: 0,
        cgroup: None,
    }
}

fn one(exe: &str) -> Who {
    Who::Programs(vec![test_process(77, exe)])
}

/// A packet to `dst`, a TCP one with `flags` or a UDP one without.
fn packet(src: &str, src_port: u16, dst: &str, dst_port: u16, flags: Option<u8>) -> Vec<u8> {
    let octets = |address: &str| address.parse::<Ipv4Addr>().unwrap().octets();
    let mut pkt = match flags {
        Some(_) => tcp_packet(dst_port),
        None => udp_packet(dst_port),
    };
    pkt[12..16].copy_from_slice(&octets(src));
    pkt[16..20].copy_from_slice(&octets(dst));
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    if let Some(flags) = flags {
        pkt[33] = flags;
    }
    pkt
}

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

fn call(src: &str, src_port: u16, port: u16) -> Vec<u8> {
    packet(src, src_port, HERE, port, Some(SYN))
}

fn incoming(id: u32, payload: Vec<u8>) -> FakeMsg {
    FakeMsg {
        hook: NF_INET_LOCAL_IN,
        indev: 2,
        ..FakeMsg::new(id, payload)
    }
}

fn rule(action: Action, change: impl FnOnce(&mut RuleScope)) -> Rule {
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

fn port_rule(action: Action, port: u16) -> Rule {
    rule(action, |scope| scope.dst_port = Some(port))
}

/// What a button of the prompt stores.
fn program_rule(action: Action, exe: &str, uid: u32, src: Option<&str>) -> Rule {
    rule(action, |scope| {
        scope.exe_path = Some(exe.into());
        scope.uid = Some(uid);
        scope.src_net = src.map(|src| src.parse().unwrap());
    })
}

/// Every setting that lets something pass without a rule, at its most open.
/// `inbound_action` cannot be Allow in a configuration file.
fn everything_open() -> DefaultPolicy {
    DefaultPolicy {
        inbound_action: Action::Allow,
        ..dp_allow()
    }
}

fn shows_inbound() -> SubscribeRequest {
    SubscribeRequest {
        inbound: true,
        ..Default::default()
    }
}

/// The inbound worker, not started.
struct Gate {
    h: LoopHarness,
    world: World,
    /// The app of uid 1000.
    app: Option<PromptSubscription>,
}

impl Deref for Gate {
    type Target = LoopHarness;
    fn deref(&self) -> &LoopHarness {
        &self.h
    }
}

impl DerefMut for Gate {
    fn deref_mut(&mut self) -> &mut LoopHarness {
        &mut self.h
    }
}

impl Gate {
    fn new(rules: Vec<Rule>, policy: DefaultPolicy) -> Self {
        let mut h = LoopHarness::new(vec![], rules, policy);
        let world = World::default();
        let worker = h.worker();
        worker.caps = CAPS;
        worker.inbound = Some(Inbound::new(world.clone()));
        worker.net = Box::new(world.clone());
        let app = Some(h.router.subscribe_as(1000, true, shows_inbound()));
        Self { h, world, app }
    }

    /// With a server of uid 1000 on [`PORT`].
    fn with_server(rules: Vec<Rule>, policy: DefaultPolicy) -> Self {
        let gate = Self::new(rules, policy);
        gate.world.listen(PORT, 1000, one(SERVER));
        gate
    }

    fn receive(&mut self, id: u32, payload: Vec<u8>) {
        self.worker().handle_message(incoming(id, payload)).unwrap();
    }

    /// The next beat of the loop.
    fn beat(&mut self) {
        let worker = self.worker();
        worker.inbound.as_mut().unwrap().next_look = Instant::now();
        worker.judge_searched().unwrap();
    }

    fn searching(&mut self) -> usize {
        self.worker().inbound.as_ref().unwrap().searching.len()
    }

    /// The helper thread has found out who holds `port`.
    fn found(&mut self, port: u16, uid: u32, who: Who) {
        self.world.listen(port, uid, who);
        self.world.state().is_old = false;
        self.beat();
    }

    fn reported(&mut self) -> Vec<(ProgramKey, BlockedReason)> {
        let reports = std::iter::from_fn(|| self.blocked_rx.try_recv().ok());
        reports.map(|refused| refused.for_test()).collect()
    }

    fn accepted(&self) -> Vec<u32> {
        self.answered(NfqVerdict::Accept)
    }

    fn dropped(&self) -> Vec<u32> {
        self.answered(NfqVerdict::Drop)
    }

    fn answered(&self, wanted: NfqVerdict) -> Vec<u32> {
        let verdicts = self.verdicts().into_iter();
        verdicts
            .filter(|(_, v)| *v == wanted)
            .map(|(id, _)| id)
            .collect()
    }

    fn assert_not_asked(&mut self) {
        assert!(self.prompt_rx.try_recv().is_err(), "nobody is to be asked");
        self.assert_nothing_waits();
        assert_eq!(self.searching(), 0);
    }
}

/// `person`: whose it is, when it is no service.
fn by_port(person: Option<u32>, protocol: Protocol, port: u16) -> ProgramKey {
    ProgramKey {
        direction: Direction::Inbound,
        uid: person,
        origin: Origin::Port { protocol, port },
    }
}

// ---- What gets in, and what does not ----

#[test]
fn a_program_nobody_decided_about_is_asked_about_once() {
    let mut gate = Gate::with_server(vec![], dp_deny());
    gate.receive(1, call(LAN, 40_000, PORT));
    let req = gate.only_prompt();
    assert_eq!(req.program.direction, Direction::Inbound);
    assert_eq!(req.program.uid, Some(1000));
    assert_eq!(req.process.exe, PathBuf::from(SERVER));
    let conn = &req.connection;
    assert_eq!((conn.src_ip, conn.dst_port), (ip(LAN), PORT));
    assert!(conn.src_local);
    assert_eq!((conn.uid, conn.pid), (Some(1000), Some(77)));
    let shown = crate::question::Target::of(conn).to_pb();
    assert_eq!((shown.ip.as_str(), shown.port), (LAN, u32::from(PORT)));
    assert!(gate.verdicts().is_empty(), "the packet waits");

    // Its own answer, and only for this connection.
    gate.receive(2, call(STRANGER, 40_000, PORT));
    assert_eq!(asking(&req).waiting_connections, 2);
    gate.end(
        req.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Allow)),
    );
    assert_eq!(gate.accepted(), [1]);
    assert!(gate.dropped().is_empty());
    let again = gate.only_prompt();
    assert_eq!(again.connection.src_ip, ip(STRANGER));
}

/// A caller sends its SYN again after a second, and the question about it came
/// back each time.
#[test]
fn a_caller_refused_once_is_not_asked_about_again() {
    let mut gate = Gate::with_server(vec![], dp_deny());
    gate.receive(1, call(LAN, 40_000, PORT));
    let refused = PromptOutcome::ReleaseShown(user(Action::Deny));
    let prompt_id = gate.only_prompt().prompt_id;
    gate.end(prompt_id, refused);
    gate.receive(2, call(LAN, 40_000, PORT));
    assert_eq!(gate.dropped(), [1, 2]);
    gate.assert_not_asked();
    assert!(gate.reported().is_empty());
    // The same caller again, and another one from the same port.
    gate.receive(3, call(LAN, 40_001, PORT));
    gate.receive(4, call(STRANGER, 40_000, PORT));
    assert_eq!(asking(&gate.only_prompt()).waiting_connections, 2);
    // A rule wins over the answer to a question of before.
    let allow = program_rule(Action::Allow, SERVER, 1000, Some("any"));
    gate.worker().engine.upsert_rule(allow);
    gate.receive(5, call(LAN, 40_000, PORT));
    assert_eq!(gate.accepted(), [5]);
}

/// Allow was pressed, and the password dialog closed by mistake.
#[test]
fn an_allow_without_its_password_can_be_tried_again() {
    let mut gate = Gate::with_server(vec![], dp_deny());
    gate.receive(1, call(LAN, 40_000, PORT));
    let prompt_id = gate.only_prompt().prompt_id;
    let verdict = Verdict::from_policy(Action::Deny);
    let quiet = false;
    gate.end(prompt_id, PromptOutcome::RefuseAll { verdict, quiet });
    gate.receive(2, call(LAN, 40_000, PORT));
    assert_eq!(gate.dropped(), [1]);
    gate.only_prompt();
}

#[test]
fn a_port_rule_lets_ssh_in_without_a_search_or_a_question() {
    let ssh = || port_rule(Action::Allow, 22);
    // Alone, beside rules about programs, and with nothing that could tell
    // who listens.
    let block = program_rule(Action::Deny, SERVER, 1000, None);
    let allow = program_rule(Action::Allow, SERVER, 1000, Some("any"));
    for (rules, uid) in [
        (vec![ssh()], None),
        (vec![ssh(), allow.clone()], None),
        (vec![ssh(), block.clone()], Some(0)),
        (vec![ssh(), block, allow], Some(0)),
    ] {
        for no_diag in [false, true] {
            let mut gate = Gate::new(rules.clone(), dp_deny());
            gate.app = None;
            if let Some(uid) = uid {
                gate.world.open(22, uid);
                gate.world.state().uid_in_tables = Some(uid);
            }
            gate.world.state().no_diag = no_diag;
            gate.receive(1, call(STRANGER, 40_000, 22));
            assert_eq!(gate.accepted(), [1], "{} rules, {no_diag}", rules.len());
            assert_eq!(gate.world.state().looks, 0);
            gate.assert_not_asked();
        }
    }
}

/// The guide gives this rule for ESP (IPsec without NAT), OSPF and VRRP. A rule
/// about a port is not about them, and nothing lists what was refused.
#[test]
fn a_protocol_without_ports_gets_in_by_a_rule_about_its_network() {
    let without_ports = |protocol: u8, to: &str| {
        let mut pkt = packet(STRANGER, 0, to, 0, None);
        pkt[9] = protocol;
        pkt
    };
    let send = |gate: &mut Gate| {
        for (id, (protocol, to)) in [(50, HERE), (89, "224.0.0.5"), (112, "224.0.0.18")]
            .into_iter()
            .enumerate()
        {
            gate.receive(id as u32, without_ports(protocol, to));
        }
    };
    let network = rule(Action::Allow, |scope| {
        scope.src_net = Some(format!("{STRANGER}/32").parse().unwrap());
    });
    let mut gate = Gate::new(vec![network], dp_deny());
    send(&mut gate);
    assert_eq!(gate.accepted(), [0, 1, 2]);
    let ports = [500, 4500].map(|port| {
        rule(Action::Allow, |scope| {
            scope.protocol = Some(Protocol::Udp);
            scope.dst_port = Some(port);
        })
    });
    let mut gate = Gate::new(ports.into(), dp_deny());
    send(&mut gate);
    assert_eq!(gate.dropped(), [0, 1, 2]);
    assert!(gate.reported().is_empty());
}

/// Every way an incoming packet could end on a setting meant for outgoing
/// ones, with those settings at Allow.
#[test]
fn no_setting_lets_anybody_in() {
    // Nobody to ask.
    let mut gate = Gate::with_server(vec![], everything_open());
    gate.app = None;
    gate.receive(1, call(STRANGER, 1, PORT));
    assert_eq!(gate.dropped(), [1]);
    assert_eq!(gate.reported()[0].1, BlockedReason::NoUi);
    gate.assert_not_asked();

    // The router is gone: before the question, and while it waits.
    let mut gate = Gate::with_server(vec![], everything_open());
    gate.prompt_rx.close();
    gate.receive(1, call(STRANGER, 1, PORT));
    assert_eq!(gate.dropped(), [1]);
    let mut gate = Gate::with_server(vec![], everything_open());
    gate.receive(1, call(STRANGER, 1, PORT));
    gate.worker().close_verdict_channel().unwrap();
    assert_eq!(gate.dropped(), [1]);
    gate.assert_nothing_waits();

    // Whatever the router says on behalf of a setting.
    let policy = Verdict::default_allow();
    for outcome in [
        PromptOutcome::NoUi(policy),
        PromptOutcome::TimedOut(policy),
        PromptOutcome::ReleaseShown(policy),
        PromptOutcome::Rejudge {
            shown: Some(policy),
        },
        PromptOutcome::RefuseAll {
            verdict: policy,
            quiet: false,
        },
    ] {
        let mut gate = Gate::with_server(vec![], everything_open());
        gate.receive(1, call(STRANGER, 1, PORT));
        let req = gate.only_prompt();
        gate.end(req.prompt_id, outcome);
        assert_eq!(gate.dropped(), [1], "{outcome:?}");
        assert!(gate.accepted().is_empty());
    }

    // Unparseable, for another hook, and a stray segment.
    let mut gate = Gate::with_server(vec![], everything_open());
    gate.receive(1, vec![0x45, 0]);
    let forwarded = FakeMsg {
        hook: 2,
        ..incoming(2, call(STRANGER, 1, PORT))
    };
    gate.worker().handle_message(forwarded).unwrap();
    gate.receive(3, packet(STRANGER, 1, HERE, PORT, Some(ACK)));
    assert_eq!(gate.dropped(), [1, 2, 3]);
    gate.assert_not_asked();

    // The daemon's own socket, over which its own traffic passes outbound.
    let mut gate = Gate::new(vec![], everything_open());
    let me = std::process::id();
    gate.worker().dns = Box::new(StubDns {
        self_pid: Some(me),
        ..Default::default()
    });
    let own = Who::Programs(vec![test_process(me, "/usr/bin/colony-firewalld")]);
    gate.world.listen(PORT, 0, own);
    gate.receive(1, call(STRANGER, 1, PORT));
    assert_eq!(gate.dropped(), [1]);
    gate.assert_not_asked();
}

/// Outgoing connections to this machine itself pass without a question. An
/// incoming packet that claims to come over lo does not: the kernel's rules
/// have let the real ones through before the queue.
#[test]
fn loopback_is_no_way_in() {
    let over_lo = |id, src: &str| FakeMsg {
        indev: 1,
        outdev: 1,
        ..incoming(id, call(src, id as u16, PORT))
    };
    let mut gate = Gate::with_server(vec![], everything_open());
    for (id, src) in [(1, "127.0.0.1"), (2, LAN)] {
        let msg = over_lo(id, src);
        gate.worker().handle_message(msg).unwrap();
    }
    let req = gate.only_prompt();
    assert!(gate.accepted().is_empty());
    // Nor does one that is left over from a question.
    gate.app = None;
    gate.end(
        req.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Deny)),
    );
    assert_eq!(gate.dropped(), [1, 2]);
    gate.assert_not_asked();
}

/// The router itself, with every setting open and nobody there.
#[tokio::test]
async fn an_empty_room_lets_nobody_in() {
    let mut gate = Gate::with_server(vec![], everything_open());
    gate.receive(1, call(STRANGER, 1, PORT));
    let req = gate.only_prompt();
    ask_an_empty_room(&mut gate.h, everything_open(), req).await;
    assert_eq!(gate.dropped(), [1]);
    gate.assert_nothing_waits();
}

#[test]
fn a_pause_asks_nothing_and_opens_nothing() {
    // A new connection.
    let mut gate = Gate::with_server(vec![], everything_open());
    gate.stats.set_paused(true);
    gate.receive(1, call(LAN, 1, PORT));
    assert_eq!(gate.dropped(), [1]);
    gate.assert_not_asked();
    assert_eq!(gate.worker().quiet.len(), 0);
    // A rule still decides.
    let allow = program_rule(Action::Allow, SERVER, 1000, Some("local"));
    gate.worker().engine.upsert_rule(allow);
    gate.receive(2, call(LAN, 1, PORT));
    assert_eq!(gate.accepted(), [2]);

    // One whose program was still looked for.
    let mut gate = Gate::new(vec![], everything_open());
    gate.world.open(PORT, 1000);
    gate.receive(1, call(LAN, 1, PORT));
    assert_eq!(gate.searching(), 1);
    gate.stats.set_paused(true);
    gate.found(PORT, 1000, one(SERVER));
    assert_eq!(gate.dropped(), [1]);
    gate.assert_not_asked();

    // Two behind an open question: it stays open, one more joins it, and what
    // its answer leaves over is refused instead of asked about.
    let mut gate = Gate::with_server(vec![], everything_open());
    gate.receive(1, call(LAN, 1, PORT));
    gate.receive(2, call(LAN, 2, PORT));
    let req = gate.only_prompt();
    gate.stats.set_paused(true);
    gate.receive(3, call(LAN, 3, PORT));
    assert!(gate.verdicts().is_empty());
    gate.end(
        req.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Allow)),
    );
    assert_eq!(gate.accepted(), [1]);
    assert_eq!(gate.dropped(), [2, 3]);
    gate.assert_not_asked();
}

/// "Local network" is stored while a stranger is on the card.
#[test]
fn an_answer_for_the_local_network_leaves_the_stranger_outside() {
    let mut gate = Gate::with_server(vec![], everything_open());
    gate.receive(1, call(STRANGER, 1, PORT));
    gate.receive(2, call(LAN, 1, PORT));
    let req = gate.only_prompt();
    let local = program_rule(Action::Allow, SERVER, 1000, Some("local"));
    let id = local.id;
    gate.worker().engine.upsert_rule(local);
    gate.end(req.prompt_id, PromptOutcome::Rejudge { shown: None });
    assert_eq!((gate.accepted(), gate.dropped()), (vec![2], vec![1]));
    gate.assert_not_asked();
    let program = req.program;
    assert_eq!(
        gate.reported(),
        [(program.clone(), BlockedReason::OutsideRule)]
    );
    let hits = gate.worker().engine.snapshot().rules[0].hit_count;
    assert_eq!((hits, gate.audited().len()), (1, 1), "{id}");

    // The next one is not asked about either.
    gate.receive(3, call(STRANGER, 2, PORT));
    assert_eq!(gate.dropped(), [1, 3]);
    gate.assert_not_asked();
    assert_eq!(gate.reported(), [(program, BlockedReason::OutsideRule)]);
}

/// The same for a program that no Allow can name, one over 64 MiB for example:
/// its answer is stored as a rule about the port.
#[test]
fn an_answer_about_the_port_leaves_the_stranger_outside_too() {
    let mut unnamed = test_process(77, SERVER);
    unnamed.sha256 = None;
    let mut odd_path = test_process(77, SERVER);
    let name = std::ffi::OsStr::from_bytes(b"/home/u/\xff");
    odd_path.exe = name.into();
    for process in [unnamed, odd_path] {
        let mut gate = Gate::new(vec![], everything_open());
        gate.world
            .listen(PORT, 1000, Who::Programs(vec![process.clone()]));
        gate.receive(1, call(STRANGER, 1, PORT));
        gate.receive(2, call(LAN, 1, PORT));
        let req = gate.only_prompt();
        let mut local = port_rule(Action::Allow, PORT);
        local.scope.protocol = Some(Protocol::Tcp);
        local.scope.src_net = Some(cfc_core::SrcNet::Local);
        gate.worker().engine.upsert_rule(local);
        gate.end(req.prompt_id, PromptOutcome::Rejudge { shown: None });
        assert_eq!((gate.accepted(), gate.dropped()), (vec![2], vec![1]));
        gate.assert_not_asked();
        gate.receive(3, call(STRANGER, 2, PORT));
        gate.assert_not_asked();
        let reasons = gate.reported().into_iter().map(|(_, reason)| reason);
        assert_eq!(
            reasons.collect::<Vec<_>>(),
            [BlockedReason::OutsideRule; 2],
            "{process:?}"
        );
    }
    // One that can be named has had no answer: the rule is somebody else's.
    let mut local = port_rule(Action::Allow, PORT);
    local.scope.src_net = Some(cfc_core::SrcNet::Local);
    let mut gate = Gate::with_server(vec![local], dp_deny());
    gate.receive(1, call(STRANGER, 1, PORT));
    gate.only_prompt();
}

/// No answer replaces a rule that arrived meanwhile and may be against it.
#[test]
fn a_click_does_not_override_a_rule_that_cannot_be_decided() {
    let mut gate = Gate::new(vec![], everything_open());
    let mut process = test_process(77, SERVER);
    process.sha256 = None;
    let who = Who::Programs(vec![process]);
    gate.world.listen(PORT, 1000, who);
    gate.receive(1, call(LAN, 1, PORT));
    let req = gate.only_prompt();
    let pinned = rule(Action::Deny, |scope| {
        scope.exe_sha256 = Some("bb".repeat(32));
        scope.uid = Some(1000);
    });
    let id = pinned.id;
    gate.worker().engine.upsert_rule(pinned);
    gate.end(
        req.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Allow)),
    );
    assert_eq!(gate.dropped(), [1]);
    assert_eq!(gate.audited()[0].rule_id, Some(id.to_string()));

    // Nor is anybody asked while there is such a rule.
    gate.receive(2, call(LAN, 2, PORT));
    assert_eq!(gate.dropped(), [1, 2]);
    gate.assert_not_asked();
}

// ---- Who receives ----

#[test]
fn a_packet_waits_until_its_programs_are_found() {
    let mut gate = Gate::new(vec![], dp_deny());
    gate.world.open(PORT, 1000);
    gate.receive(1, call(LAN, 1, PORT));
    gate.beat();
    assert_eq!(gate.searching(), 1);
    assert!(gate.verdicts().is_empty());
    // A retransmit takes its place and its deadline.
    let due = |gate: &mut Gate| gate.worker().inbound.as_ref().unwrap().searching[0].due;
    let first = due(&mut gate);
    gate.receive(2, call(LAN, 1, PORT));
    assert_eq!((gate.searching(), due(&mut gate)), (1, first));
    assert_eq!(gate.dropped(), [1]);
    gate.assert_nothing_recorded();

    gate.found(PORT, 1000, one(SERVER));
    assert_eq!(gate.searching(), 0);
    let req = gate.only_prompt();
    gate.end(
        req.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Allow)),
    );
    assert_eq!(gate.accepted(), [2]);
}

#[test]
fn a_search_that_takes_too_long_refuses() {
    let mut gate = Gate::new(vec![], everything_open());
    gate.world.open(PORT, 1000);
    gate.receive(1, call(LAN, 1, PORT));
    let worker = gate.worker();
    let search = &mut worker.inbound.as_mut().unwrap().searching[0];
    search.due -= SEARCH_TIME;
    gate.beat();
    assert_eq!(gate.dropped(), [1]);
    gate.assert_not_asked();
    assert_eq!(
        gate.reported(),
        [(
            by_port(Some(1000), Protocol::Tcp, PORT),
            BlockedReason::NeverAsked
        )]
    );
    assert_eq!(gate.audited()[0].uid, Some(1000));
}

/// The loop looks for the answer by itself.
#[test]
fn the_loop_asks_once_the_programs_are_found() {
    let mut gate = Gate::new(vec![], dp_deny());
    gate.world.open(PORT, 1000);
    let script = &mut gate.worker().queue.script;
    script.push_back(Ok(incoming(1, call(LAN, 1, PORT))));
    let done = gate.start();
    assert!(wait_until(|| gate.world.state().looks > 3));
    gate.world.listen(PORT, 1000, one(SERVER));
    let req = next_prompt(&mut gate.prompt_rx).expect("a question");
    gate.send_verdict(req.prompt_id, user(Action::Allow));
    assert!(wait_until(|| !gate.verdicts().is_empty()));
    gate.stop_and_expect_ok(&done);
    assert_eq!(gate.accepted(), [1]);
}

/// The answer was about the programs on the card. One that took the port
/// while it was open, or one of them that runs something else now, gets
/// nothing. Nothing is recorded either: the caller tries again.
#[test]
fn an_answer_goes_to_nobody_else() {
    type Change = fn(&World);
    let changes: [(&str, Change); 3] = [
        ("another socket", |world| {
            let taken = socket(1000, 4242);
            world.state().listening.insert(PORT, taken);
        }),
        ("another program", |world| {
            world.state().holders_changed = true;
        }),
        ("closed", |world| {
            world.state().listening.clear();
        }),
    ];
    for (what, change) in changes {
        let mut gate = Gate::with_server(vec![], dp_deny());
        gate.receive(1, call(LAN, 1, PORT));
        let req = gate.only_prompt();
        change(&gate.world);
        let allow = program_rule(Action::Allow, SERVER, 1000, Some("local"));
        gate.worker().engine.upsert_rule(allow);
        gate.end(req.prompt_id, PromptOutcome::Rejudge { shown: None });
        assert_eq!(gate.dropped(), [1], "{what}");
        gate.assert_nothing_recorded();
        let hits = gate.worker().engine.snapshot().rules[0].hit_count;
        assert_eq!(hits, 0, "{what}");
    }
    // The same for a rule that lets a packet in after a search.
    let allow = program_rule(Action::Allow, SERVER, 1000, Some("local"));
    let mut gate = Gate::new(vec![allow], dp_deny());
    gate.world.open(PORT, 1000);
    gate.receive(1, call(LAN, 1, PORT));
    gate.world.state().holders_changed = true;
    gate.found(PORT, 1000, one(SERVER));
    assert_eq!(gate.dropped(), [1]);
    gate.assert_nothing_recorded();
    gate.world.state().holders_changed = false;
    gate.receive(2, call(LAN, 1, PORT));
    assert_eq!(gate.accepted(), [2]);
}

/// The program on the card starts another one, which inherits the listening
/// socket, while the question is open. The holders that were judged are all
/// still there, and the new one is found by a later search.
#[test]
fn an_answer_does_not_let_in_what_a_later_search_refuses() {
    const CHILD: &str = "/home/u/child";
    let both = || Who::Programs(vec![test_process(77, SERVER), test_process(78, CHILD)]);
    let once = || PromptOutcome::ReleaseShown(user(Action::Allow));
    let by_rule = || PromptOutcome::Rejudge { shown: None };
    let block = || program_rule(Action::Deny, CHILD, 1000, None);
    let cases = [
        (vec![], once()),
        (vec![], by_rule()),
        (vec![block()], once()),
        (vec![block()], by_rule()),
    ];
    for (rules, outcome) in cases {
        // The caller sent its packet again, and that one was judged by the
        // new answer. Or it did not, and nobody has looked since.
        for known in [true, false] {
            let mut gate = Gate::with_server(rules.clone(), everything_open());
            gate.receive(1, call(LAN, 1, PORT));
            let req = gate.only_prompt();
            if known {
                gate.world.listen(PORT, 1000, both());
                gate.receive(2, call(LAN, 1, PORT));
                assert_eq!(gate.dropped(), [2]);
            } else {
                gate.world.state().found.clear();
            }
            if let PromptOutcome::Rejudge { .. } = outcome {
                let allow = program_rule(Action::Allow, SERVER, 1000, Some("any"));
                gate.worker().engine.upsert_rule(allow);
            }
            gate.end(req.prompt_id, outcome);
            if !known {
                assert_eq!(gate.searching(), 1, "looked up again");
                gate.found(PORT, 1000, both());
            }
            assert!(gate.accepted().is_empty(), "{outcome:?}");
            assert_eq!(gate.dropped().last(), Some(&1));
            assert_eq!(gate.stats.connections_allowed(), 0);
            gate.assert_not_asked();
        }
    }
}

/// What was found before the question is good for ten seconds. The program on
/// the card can have handed the socket on within them.
#[test]
fn an_answer_waits_for_a_search_that_starts_after_it() {
    const CHILD: &str = "/home/u/child";
    for (by_rule, protocol) in [(false, SYN), (true, SYN), (false, 0)] {
        let call = |id: u16| match protocol {
            SYN => call(LAN, 1, PORT),
            _ => {
                let mut datagram = packet(LAN, 1, HERE, PORT, None);
                datagram.extend(id.to_be_bytes());
                datagram
            }
        };
        for handed_on in [false, true] {
            let mut gate = Gate::with_server(vec![], everything_open());
            gate.receive(1, call(1));
            let req = gate.only_prompt();
            gate.world.state().is_old = true;
            if by_rule {
                let allow = program_rule(Action::Allow, SERVER, 1000, Some("any"));
                gate.worker().engine.upsert_rule(allow);
                gate.end(req.prompt_id, PromptOutcome::Rejudge { shown: None });
            } else {
                let once = PromptOutcome::ReleaseShown(user(Action::Allow));
                gate.end(req.prompt_id, once);
            }
            gate.beat();
            assert!(gate.accepted().is_empty() && gate.searching() == 1);
            // The caller sends it again: no second question, and no way round.
            gate.receive(2, call(2));
            gate.beat();
            assert!(gate.accepted().is_empty());
            assert!(gate.prompt_rx.try_recv().is_err());
            let mut holders = vec![test_process(77, SERVER)];
            holders.extend(handed_on.then(|| test_process(78, CHILD)));
            gate.found(PORT, 1000, Who::Programs(holders));
            assert_eq!(gate.accepted().contains(&2), !handed_on);
            assert_eq!(gate.accepted().is_empty(), handed_on);
            gate.assert_not_asked();
        }
    }
}

/// The same program is found again: the packet gets in, on the rule or on the
/// click, and a retransmit that comes during the search does not have to be
/// asked about.
#[test]
fn an_answered_packet_gets_in_once_its_programs_are_found_again() {
    for by_rule in [false, true] {
        let mut gate = Gate::with_server(vec![], dp_deny());
        gate.receive(1, call(LAN, 1, PORT));
        let req = gate.only_prompt();
        gate.world.state().found.clear();
        if by_rule {
            let allow = program_rule(Action::Allow, SERVER, 1000, Some("local"));
            gate.worker().engine.upsert_rule(allow);
            gate.end(req.prompt_id, PromptOutcome::Rejudge { shown: None });
        } else {
            let once = PromptOutcome::ReleaseShown(user(Action::Allow));
            gate.end(req.prompt_id, once);
        }
        gate.receive(2, call(LAN, 1, PORT));
        assert_eq!((gate.searching(), gate.dropped()), (1, vec![1]));
        gate.found(PORT, 1000, one(SERVER));
        assert_eq!(gate.accepted(), [2]);
        assert_eq!(gate.stats.connections_allowed(), 1);
        gate.assert_not_asked();
    }
    // Nobody can say any more who holds it.
    let mut gate = Gate::with_server(vec![], everything_open());
    gate.receive(1, call(LAN, 1, PORT));
    let req = gate.only_prompt();
    gate.world.state().found.clear();
    let once = PromptOutcome::ReleaseShown(user(Action::Allow));
    gate.end(req.prompt_id, once);
    gate.worker().inbound.as_mut().unwrap().searching[0].due -= SEARCH_TIME;
    gate.beat();
    assert_eq!(gate.dropped(), [1]);
}

/// Any of them can take the connection.
#[test]
fn every_program_that_holds_the_socket_must_be_allowed() {
    const HELPER: &str = "/usr/bin/helper";
    let both = || Who::Programs(vec![test_process(77, SERVER), test_process(78, HELPER)]);
    let allow = |exe| program_rule(Action::Allow, exe, 1000, Some("any"));
    let block = |exe| program_rule(Action::Deny, exe, 1000, None);
    let judged = |rules: Vec<Rule>, who| {
        let mut gate = Gate::new(rules, everything_open());
        gate.world.listen(PORT, 1000, who);
        gate.receive(1, call(LAN, 1, PORT));
        gate.assert_not_asked();
        (gate.accepted().len(), gate.reported())
    };
    assert_eq!(judged(vec![allow(SERVER), allow(HELPER)], both()).0, 1);
    let listed = by_port(Some(1000), Protocol::Tcp, PORT);
    let unasked = vec![(listed, BlockedReason::NeverAsked)];
    // One is refused by a rule, one is not decided, one cannot be told.
    assert_eq!(
        judged(vec![allow(SERVER), block(HELPER)], both()),
        (0, vec![])
    );
    assert_eq!(judged(vec![allow(SERVER)], both()), (0, unasked.clone()));
    assert_eq!(judged(vec![], both()), (0, unasked.clone()));
    let with_unknown = Who::Programs(vec![test_process(77, SERVER), Process::unknown(78)]);
    assert_eq!(judged(vec![allow(SERVER)], with_unknown), (0, unasked));
}

/// A root master listens, and a worker that runs as another user has
/// inherited the socket. The processes of root are read first, and what is
/// known then lets nobody in.
#[test]
fn a_program_of_another_user_is_waited_for_before_anybody_gets_in() {
    const MASTER: &str = "/usr/bin/master";
    const WORKER: &str = "/usr/bin/smtpd";
    let both = || Who::Programs(vec![test_process(77, MASTER), test_process(78, WORKER)]);
    let open_port = || port_rule(Action::Allow, 25);
    let allow = |exe| program_rule(Action::Allow, exe, 0, Some("any"));
    let block = |exe| program_rule(Action::Deny, exe, 0, None);
    for (rules, gets_in) in [
        (vec![open_port(), block(WORKER)], false),
        (vec![allow(MASTER)], false),
        (vec![allow(MASTER), allow(WORKER)], true),
    ] {
        let mut gate = Gate::new(rules, everything_open());
        gate.world.listen_so_far(25, 0, one(MASTER));
        gate.receive(1, call(STRANGER, 1, 25));
        gate.beat();
        assert!(gate.verdicts().is_empty(), "not known yet");
        gate.found(25, 0, both());
        assert_eq!((gate.accepted().len(), gate.dropped().len()), {
            let let_in = usize::from(gets_in);
            (let_in, 1 - let_in)
        });
    }

    // The search ends without the rest: refused.
    let mut gate = Gate::new(vec![open_port(), block(WORKER)], everything_open());
    gate.world.listen_so_far(25, 0, one(MASTER));
    gate.receive(1, call(STRANGER, 1, 25));
    gate.worker().inbound.as_mut().unwrap().searching[0].due -= SEARCH_TIME;
    gate.beat();
    assert_eq!(gate.dropped(), [1]);

    // A refusal does not have to wait: no other program can turn it.
    let mut gate = Gate::new(vec![open_port(), block(MASTER)], everything_open());
    gate.world.listen_so_far(25, 0, one(MASTER));
    gate.receive(1, call(STRANGER, 1, 25));
    assert_eq!(gate.dropped(), [1]);

    // Nor is a person asked about one program of two.
    let mut gate = Gate::new(vec![], dp_deny());
    gate.world.listen_so_far(PORT, 1000, one(SERVER));
    gate.receive(1, call(LAN, 1, PORT));
    assert!(gate.prompt_rx.try_recv().is_err());
    let two = Who::Programs(vec![test_process(77, SERVER), test_process(78, WORKER)]);
    gate.found(PORT, 1000, two);
    assert_eq!(gate.dropped(), [1]);
    gate.assert_not_asked();
}

/// Nobody is asked about these, and only a rule about the port could let
/// them in, so that is what they are listed under.
#[test]
fn services_and_sockets_without_a_program_are_never_asked_about() {
    let unidentified = |why| Who::Unidentified(why);
    let systemd = || test_process(1, "/usr/lib/systemd/systemd");
    for (uid, who) in [
        (0, one("/usr/bin/httpd")),
        (33, one("/usr/bin/httpd")),
        (61_500, one("/usr/bin/httpd")),
        (65_534, one("/usr/bin/httpd")),
        (0, Who::Kernel),
        (0, Who::Manager(systemd())),
        (1000, Who::Manager(systemd())),
        (1000, unidentified(Why::Hidden)),
        (1000, unidentified(Why::Remote)),
        // The helper thread is dead or stuck: at once, nothing waits for it.
        (1000, unidentified(Why::Failed)),
        (1000, Who::Programs(vec![Process::unknown(77)])),
    ] {
        let mut gate = Gate::new(vec![], everything_open());
        let _root = gate.router.subscribe_as(0, true, shows_inbound());
        gate.world.listen(PORT, uid, who.clone());
        gate.receive(1, call(LAN, 1, PORT));
        assert_eq!(gate.dropped(), [1], "{uid} {who:?}");
        gate.assert_not_asked();
        let person = (uid == 1000).then_some(uid);
        assert_eq!(
            gate.reported(),
            [(
                by_port(person, Protocol::Tcp, PORT),
                BlockedReason::NeverAsked
            )]
        );
        // The rule the list would store.
        let open = port_rule(Action::Allow, PORT);
        gate.worker().engine.upsert_rule(open);
        gate.receive(2, call(LAN, 1, PORT));
        assert_eq!(gate.accepted(), [2]);
    }
}

/// WireGuard beside a refusal somebody wrote about a program of root: known
/// to be no program, so the rule about its port decides.
#[test]
fn a_kernel_socket_is_no_blocked_program() {
    let rules = || {
        vec![
            port_rule(Action::Allow, 51820),
            program_rule(Action::Deny, "/usr/bin/x", 0, None),
        ]
    };
    let judged = |who| {
        let mut gate = Gate::new(rules(), dp_deny());
        gate.world.listen(51820, 0, who);
        gate.receive(1, packet(STRANGER, 1, HERE, 51820, None));
        gate.assert_not_asked();
        gate.accepted().len()
    };
    assert_eq!(judged(Who::Kernel), 1);
    assert_eq!(judged(one("/usr/bin/httpd")), 1);
    assert_eq!(judged(Who::Unidentified(Why::Incomplete)), 0);
    assert_eq!(judged(one("/usr/bin/x")), 0);
}

#[test]
fn a_service_is_named_for_display_only_when_the_system_runs_it() {
    for (system, expected) in [(true, Some("httpd.service")), (false, None)] {
        let mut gate = Gate::new(vec![], dp_deny());
        gate.world.open(PORT, 33);
        let httpd = one("/usr/bin/httpd");
        let mut receiver = SocketReceiver::for_test(33, &[PORT.into()], httpd, vec![]);
        receiver.unit = Some(Unit {
            name: "httpd.service".into(),
            system,
        });
        let found = Arc::new(receiver);
        gate.world.state().found.insert(PORT.into(), found);
        gate.receive(1, call(LAN, 1, PORT));
        let seen = gate.observed_rx.try_recv().unwrap();
        assert_eq!(seen.process.service.as_deref(), expected);
        assert_eq!(seen.process.uid, Some(33), "the uid of the socket");
        assert_eq!(seen.caller(), Some(format!("{LAN}:1")));
    }
}

/// Without sock_diag nobody can say which socket, and a closed port looks
/// open. The uid /proc shows still tells whose refusals are not about it.
#[test]
fn a_kernel_that_does_not_answer_leaves_the_rules_about_ports() {
    let mut gate = Gate::with_server(vec![], everything_open());
    gate.world.state().no_diag = true;
    gate.receive(1, call(LAN, 1, PORT));
    assert_eq!(gate.dropped(), [1]);
    gate.assert_not_asked();
    assert_eq!(gate.reported()[0].0, by_port(None, Protocol::Tcp, PORT));

    let rules = vec![
        port_rule(Action::Allow, 22),
        program_rule(Action::Deny, SERVER, 1000, None),
    ];
    for (uid, accepted) in [(Some(0), 1), (Some(1000), 0), (None, 0)] {
        let mut gate = Gate::new(rules.clone(), dp_deny());
        gate.world.state().no_diag = true;
        gate.world.state().uid_in_tables = uid;
        gate.receive(1, call(LAN, 1, 22));
        assert_eq!(gate.accepted().len(), accepted, "{uid:?}");
    }
}

#[test]
fn a_closed_port_takes_only_what_a_rule_about_ports_says() {
    let program = program_rule(Action::Allow, SERVER, 1000, Some("any"));
    let user = rule(Action::Allow, |scope| {
        scope.uid = Some(1000);
        scope.dst_port = Some(PORT);
    });
    let block = program_rule(Action::Deny, SERVER, 1000, None);
    let open = port_rule(Action::Allow, PORT);
    for (rules, accepted) in [
        (vec![], 0),
        (vec![program, user], 0),
        // IPVS hands the connection on: no program here gets it.
        (vec![block, open], 1),
    ] {
        let mut gate = Gate::new(rules, everything_open());
        gate.receive(1, call(LAN, 1, PORT));
        assert_eq!(gate.accepted().len(), accepted);
        gate.assert_not_asked();
        assert!(gate.reported().is_empty(), "nothing listens there");
        assert_eq!(gate.world.state().looks, 0);
    }
}

/// A listener bound to a device or to an fe80:: address is found only with
/// the interface the packet came in on, now and when it is released.
#[test]
fn the_receiver_is_looked_up_with_the_interface_of_the_packet() {
    let mut gate = Gate::with_server(vec![], dp_deny());
    gate.receive(1, call(LAN, 1, PORT));
    let req = gate.only_prompt();
    gate.end(
        req.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Allow)),
    );
    // For the packet, then before and after the last look for its programs.
    assert_eq!(gate.world.state().indevs, [2, 2, 2]);
}

#[test]
fn a_confined_application_answers_to_its_manifest() {
    let peer = "192.168.1.30";
    // Our own address is on the list too: outbound it is a peer like another.
    let tree = |approved: &[&str]| {
        Some(Arc::new(confinement::Tree {
            id: "0".repeat(32),
            allow: approved.iter().map(|a| ip(a)).collect(),
        }))
    };
    for (approved, src, accepted) in [
        (vec![HERE], STRANGER, 0),
        (vec![HERE, peer], peer, 1),
        (vec![HERE, peer], LAN, 0),
        (vec![], peer, 0),
    ] {
        let mut gate = Gate::new(vec![], everything_open());
        gate.world.listen(PORT, 61_500, one(SERVER));
        gate.worker().resolver = Box::new(StubResolver {
            tree: tree(&approved),
            ..StubResolver::just_changed(Duration::ZERO, None)
        });
        gate.receive(1, call(src, 1, PORT));
        assert_eq!(gate.accepted().len(), accepted, "{approved:?} {src}");
        gate.assert_not_asked();
        assert!(gate.reported().is_empty(), "no rule could settle it");
    }
}

// ---- UDP ----

/// A server that connects one socket per client, and one on a port the
/// kernel picked.
#[test]
fn udp_is_asked_about_on_a_port_a_program_chose() {
    let mut gate = Gate::with_server(vec![], dp_deny());
    gate.world.state().listening.insert(
        PORT,
        SockInfo {
            state: 1,
            ..socket(1000, PORT.into())
        },
    );
    gate.receive(1, packet(LAN, 1, HERE, PORT, None));
    let program = gate.only_prompt().program;

    // The same program: listed under its name, with nothing to answer.
    gate.world.listen(40_000, 1000, one(SERVER));
    gate.receive(2, packet(LAN, 1, HERE, 40_000, None));
    assert_eq!(gate.dropped(), [2]);
    assert_eq!(gate.reported(), [(program, BlockedReason::NeverAsked)]);
    assert!(gate.prompt_rx.try_recv().is_err());
    // TCP has no such ports: a program listens because it wants to.
    let mut gate = Gate::new(vec![], dp_deny());
    gate.world.listen(40_000, 1000, one(SERVER));
    gate.receive(1, call(LAN, 1, 40_000));
    gate.only_prompt();
}

#[test]
fn an_announcement_gets_in_when_one_listener_may_have_it() {
    const MDNS: &str = "224.0.0.251";
    const AVAHI: &str = "/usr/bin/avahi";
    let announce = || packet(LAN, 5353, MDNS, 5353, None);
    let block = || program_rule(Action::Deny, SERVER, 1000, None);
    let allow = |exe| program_rule(Action::Allow, exe, 1000, Some("local"));
    let mdns = || {
        rule(Action::Allow, |scope| {
            scope.protocol = Some(Protocol::Udp);
            scope.dst_port = Some(5353);
            scope.src_net = Some(cfc_core::SrcNet::Local);
        })
    };
    let heard = |rules: Vec<Rule>| {
        let mut gate = Gate::new(rules, everything_open());
        gate.world.hears(5353, 1, 1000, Some(one(SERVER)));
        gate.world.hears(5353, 2, 1000, Some(one(AVAHI)));
        gate.world.hears(9999, 3, 1000, Some(one("/usr/bin/other")));
        gate.receive(1, announce());
        gate.assert_not_asked();
        assert!(gate.reported().is_empty());
        if gate.accepted().is_empty() {
            assert_eq!(gate.stats.connections_denied(), 1, "counted");
            assert!(gate.audited().is_empty(), "and nothing else");
        }
        let looks = gate.world.state().looks;
        (gate.accepted().len(), looks)
    };
    // No rule, and one that refuses: nothing to search for.
    assert_eq!(heard(vec![]), (0, 0));
    assert_eq!(heard(vec![block()]), (0, 0));
    // The rule for `.local` names, whatever else is blocked.
    assert_eq!(heard(vec![mdns()]), (1, 0));
    assert_eq!(heard(vec![mdns(), block()]), (1, 0));
    // One program may have it.
    assert_eq!(heard(vec![allow(AVAHI)]).0, 1);
    assert_eq!(heard(vec![allow(AVAHI), block()]).0, 1);
    // A program that does not listen here, and one that is blocked itself.
    assert_eq!(heard(vec![allow("/usr/bin/other")]).0, 0);
    assert_eq!(heard(vec![allow(SERVER), block()]).0, 0);
}

#[test]
fn an_announcement_waits_only_while_a_listener_that_may_have_it_is_unknown() {
    let allow = program_rule(Action::Allow, SERVER, 1000, Some("local"));
    let discovery = || packet(LAN, 21027, "192.168.1.255", 21027, None);
    let gate = |known: bool| {
        let mut gate = Gate::new(vec![allow.clone()], dp_deny());
        gate.world.hears(21027, 1, 1000, None);
        gate.world.hears(21027, 2, 1000, known.then(|| one(SERVER)));
        gate.receive(1, discovery());
        gate
    };
    assert_eq!(gate(true).accepted(), [1], "the other does not matter");

    let mut waits = gate(false);
    assert_eq!(waits.searching(), 1);
    let found = |gate: &mut Gate, cookie, exe, partial| {
        let mut receiver = SocketReceiver::for_test(1000, &[cookie], one(exe), vec![]);
        receiver.partial = partial;
        let mut state = gate.world.state();
        state.found.insert(cookie, Arc::new(receiver));
        drop(state);
        gate.beat();
    };
    found(&mut waits, 1, "/usr/bin/other", false);
    assert_eq!(waits.searching(), 1, "one is not known yet");
    found(&mut waits, 2, SERVER, true);
    assert_eq!(waits.searching(), 1, "another user may hold it as well");
    found(&mut waits, 2, SERVER, false);
    assert_eq!(waits.accepted(), [1]);

    let mut nobody = gate(false);
    found(&mut nobody, 1, "/usr/bin/other", false);
    found(&mut nobody, 2, "/usr/bin/other", false);
    assert_eq!(nobody.dropped(), [1]);
    assert!(nobody.reported().is_empty());

    let mut changed = gate(false);
    changed.world.state().holders_changed = true;
    found(&mut changed, 2, SERVER, false);
    assert_eq!(changed.dropped(), [1]);
    changed.assert_nothing_recorded();
}

/// Wi-Fi sharing without a rule: nobody would find out why it fails.
#[test]
fn a_refused_request_for_an_address_is_listed_under_its_port() {
    let discover = packet("0.0.0.0", 68, "255.255.255.255", 67, None);
    let mut gate = Gate::new(vec![], dp_deny());
    gate.world.hears(67, 1, 0, None);
    gate.receive(1, discover.clone());
    assert_eq!(gate.searching(), 1, "looked for although no rule needs it");
    let dnsmasq = SocketReceiver::for_test(0, &[1], one("/usr/bin/dnsmasq"), vec![]);
    gate.world.state().found.insert(1, Arc::new(dnsmasq));
    gate.beat();
    assert_eq!(gate.dropped(), [1]);
    let seen = gate.observed_rx.try_recv().unwrap();
    assert_eq!(seen.process.exe, PathBuf::from("/usr/bin/dnsmasq"));
    assert_eq!(
        gate.reported(),
        [(by_port(None, Protocol::Udp, 67), BlockedReason::NeverAsked)]
    );
    // Nobody listens: nothing to say.
    let mut gate = Gate::new(vec![], dp_deny());
    gate.receive(1, discover);
    assert_eq!(gate.dropped(), [1]);
    gate.assert_not_asked();
    assert!(gate.reported().is_empty() && gate.audited().is_empty());
}

#[test]
fn a_listener_hears_what_the_kernel_copies_to_it() {
    let conn = |src: &str, dst: &str| {
        let mut conn = conn_to(5353, 5353);
        conn.protocol = Protocol::Udp;
        (conn.src_ip, conn.dst_ip) = (ip(src), ip(dst));
        conn
    };
    let world = World::default();
    world.hears(5353, 1, 1000, None);
    let any = world.state().udp[0];
    let mdns = conn(LAN, "224.0.0.251");
    let mdns6 = conn("fe80::1", "ff02::fb");
    assert!(hears(&any, &mdns, 2) && !hears(&any, &mdns6, 2));

    let on = |local: &str| LocalSocket {
        local: (ip(local), 5353),
        ..any
    };
    assert!(hears(&on("224.0.0.251"), &mdns, 2));
    assert!(hears(&on("::ffff:224.0.0.251"), &mdns, 2));
    assert!(!hears(&on("127.0.0.1"), &mdns, 2));
    assert!(!hears(&on(HERE), &mdns, 2));
    let six = on("::");
    assert!(hears(&six, &mdns, 2) && hears(&six, &mdns6, 2));
    let only_six = LocalSocket {
        v6only: true,
        ..six
    };
    assert!(!hears(&only_six, &mdns, 2) && hears(&only_six, &mdns6, 2));

    let mut card = any;
    card.info.device = 3;
    assert!(!hears(&card, &mdns, 2) && hears(&card, &mdns, 3));
    // A connected socket hears its peer only.
    let mut connected = any;
    connected.info.state = 1;
    connected.remote = (ip(LAN), 5353);
    assert!(hears(&connected, &mdns, 2));
    connected.remote = (ip(STRANGER), 5353);
    assert!(!hears(&connected, &mdns, 2));
    let mut other_port = any;
    other_port.local.1 = 5355;
    assert!(!hears(&other_port, &mdns, 2));
}

/// Our own announcements come back from the network, and a packet can claim
/// to be from us. The rules apply; the rest is only counted.
#[test]
fn what_comes_from_our_own_address_is_never_asked_about_nor_recorded() {
    let mut gate = Gate::with_server(vec![], everything_open());
    gate.receive(1, call(HERE, 1, PORT));
    gate.receive(2, packet(HERE, 5353, "224.0.0.251", 5353, None));
    let deny = port_rule(Action::Deny, 9000);
    gate.worker().engine.upsert_rule(deny);
    gate.receive(3, call(HERE, 1, 9000));
    assert_eq!(gate.dropped(), [1, 2, 3]);
    assert_eq!(gate.stats.connections_denied(), 3);
    gate.assert_not_asked();
    assert!(gate.audited().is_empty() && gate.reported().is_empty());
    assert_eq!(gate.world.state().looks, 0);

    let allow = program_rule(Action::Allow, SERVER, 1000, Some("local"));
    gate.worker().engine.upsert_rule(allow);
    gate.receive(4, call(HERE, 1, PORT));
    assert_eq!(gate.accepted(), [4]);
    assert_eq!(gate.stats.connections_allowed(), 1);
}

// ---- Questions ----

#[test]
fn a_client_from_before_incoming_questions_is_no_audience() {
    let mut gate = Gate::with_server(vec![], everything_open());
    gate.app = None;
    let old = gate.router.subscribe(1000, true);
    let watcher = gate.router.subscribe_as(1000, false, shows_inbound());
    let stranger = gate.router.subscribe_as(1001, true, shows_inbound());
    gate.receive(1, call(LAN, 1, PORT));
    assert_eq!(gate.dropped(), [1]);
    assert_eq!(gate.reported()[0].1, BlockedReason::NoUi);
    gate.assert_not_asked();
    drop((old, watcher, stranger));
    let _root = gate.router.subscribe_as(0, true, shows_inbound());
    gate.receive(2, call(LAN, 1, PORT));
    gate.only_prompt();
}

#[test]
fn one_question_at_a_time_per_user() {
    let mut gate = Gate::with_server(vec![], dp_deny());
    let _root = gate.router.subscribe_as(0, true, shows_inbound());
    gate.world.listen(9000, 1000, one("/usr/bin/other"));
    gate.world.listen(9001, 1001, one(SERVER));
    gate.receive(1, call(LAN, 1, PORT));
    let first = gate.only_prompt();
    gate.receive(2, call(LAN, 1, 9000));
    assert_eq!(gate.dropped(), [2]);
    gate.assert_nothing_recorded();
    assert!(gate.reported().is_empty());
    assert!(gate.prompt_rx.try_recv().is_err());
    // Another user has one of their own.
    gate.receive(3, call(LAN, 1, 9001));
    assert_eq!(gate.only_prompt().program.uid, Some(1001));

    gate.end(
        first.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Deny)),
    );
    gate.receive(4, call(LAN, 1, 9000));
    assert_eq!(gate.only_prompt().connection.dst_port, 9000);
}

#[test]
fn a_question_holds_a_few_connections_and_counts_the_rest() {
    let mut gate = Gate::with_server(vec![], dp_deny());
    for n in 1..=6 {
        gate.receive(n, call(LAN, n as u16, PORT));
    }
    let req = gate.only_prompt();
    assert_eq!(gate.dropped(), [5, 6]);
    gate.assert_nothing_recorded();
    assert_eq!(asking(&req).waiting_connections, 6);
    // The latest copy replaces the one held: the kernel may have let go of
    // the older one.
    gate.receive(7, call(LAN, 1, PORT));
    assert_eq!(gate.dropped(), [5, 6, 1]);
    let allow = program_rule(Action::Allow, SERVER, 1000, Some("any"));
    gate.worker().engine.upsert_rule(allow);
    gate.end(req.prompt_id, PromptOutcome::Rejudge { shown: None });
    assert_eq!(gate.accepted(), [7, 2, 3, 4]);
}

/// Searching and asking share what one user, and everybody, may hold.
#[test]
fn held_packets_are_capped_per_user_and_in_total() {
    let mut gate = Gate::new(vec![], dp_deny());
    let mut id = 0;
    for uid in 1000..1005 {
        let port = 8000 + (uid - 1000) as u16;
        gate.world.open(port, uid);
        for n in 0..=CAPS.packets_per_uid as u16 {
            id += 1;
            gate.receive(id, call(LAN, 1000 + n, port));
        }
        let users = (uid - 999) as usize;
        let expected = (users * CAPS.packets_per_uid).min(CAPS.packets);
        assert_eq!(gate.searching(), expected);
        assert_eq!(gate.dropped().len(), id as usize - expected);
    }
    gate.assert_nothing_recorded();
    // At the cap a retransmit still replaces its copy.
    let before = gate.searching();
    gate.receive(9999, call(LAN, 1000, 8000));
    assert_eq!(gate.searching(), before);
    assert_eq!(gate.dropped().last(), Some(&1));

    // From the search to a question: no packet is counted twice on the way.
    gate.found(8000, 1000, one(SERVER));
    gate.only_prompt();
    let held: usize = gate
        .worker()
        .waiters
        .values()
        .map(|p| p.packets.len())
        .sum();
    assert_eq!(held, CAPS.connections_per_prompt);
}

/// A process that lives until it is told not to.
struct Sleeper(std::process::Child);

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Sleeper {
    fn start() -> Self {
        let child = std::process::Command::new("/bin/sh")
            .args(crate::process_resolve::SH_WAITS)
            .stdin(std::process::Stdio::piped())
            .spawn();
        Self(child.unwrap())
    }

    fn holder(&self) -> Holder {
        let pid = self.0.id();
        let dir = format!("/proc/{pid}");
        let running = Running::read(Path::new(&dir), pid, &mut HashMap::new());
        running.expect("it runs").holding(0, 1)
    }
}

#[test]
fn not_now_lasts_until_the_program_is_started_again() {
    for quiet_secs in [0, 600] {
        let policy = DefaultPolicy {
            quiet_secs,
            ..everything_open()
        };
        let mut gate = Gate::new(vec![], policy);
        let server = Sleeper::start();
        gate.world.open(PORT, 1000);
        let serve = |gate: &Gate, digest: &str, holders| {
            let process = Process {
                sha256: Some(digest.repeat(32)),
                ..test_process(77, SERVER)
            };
            let who = Who::Programs(vec![process]);
            let found = SocketReceiver::for_test(1000, &[PORT.into()], who, holders);
            gate.world
                .state()
                .found
                .insert(PORT.into(), Arc::new(found));
        };
        serve(&gate, "aa", vec![server.holder()]);
        gate.receive(1, call(LAN, 1, PORT));
        gate.receive(2, call(LAN, 2, PORT));
        let req = gate.only_prompt();
        let not_now = PromptOutcome::RefuseAll {
            verdict: user(Action::Deny),
            quiet: true,
        };
        gate.end(req.prompt_id, not_now);
        assert_eq!(gate.dropped(), [1, 2]);
        let mut now = || {
            let quiet = &mut gate.worker().quiet;
            let left = quiet.active(&req.program, Instant::now(), unix_ms());
            left.map(|q| (q.until_unix_ms - unix_ms() + 999) / 1000)
        };
        let least = i64::from(quiet_secs.max(60));
        assert_eq!(now(), Some(least), "a minute at least");

        // The time is over and the server still runs. A file built again is
        // the same program here.
        gate.worker().quiet.expire_all();
        serve(&gate, "bb", vec![server.holder()]);
        gate.receive(3, call(LAN, 3, PORT));
        assert_eq!(gate.dropped(), [1, 2, 3]);
        gate.assert_not_asked();
        let list = crate::blocked::BlockedPrograms::default();
        while let Ok(refused) = gate.blocked_rx.try_recv() {
            assert_eq!(refused.for_test().1, BlockedReason::ForNow);
            list.file(refused);
        }
        let engine = gate.worker().engine.clone();
        let listed = || {
            let viewer = crate::blocked::Viewer::Uid(1000);
            let mut seen = list.list(viewer, &engine, true);
            assert_eq!(seen.len(), 1, "one entry for one program");
            seen.remove(0)
        };
        assert_eq!(listed().refused, 3);
        assert!(listed().quiet_until_restart);

        drop(server);
        assert!(!listed().quiet_until_restart, "it will be asked about");
        gate.receive(4, call(LAN, 4, PORT));
        gate.only_prompt();
    }
}

#[test]
fn an_unanswered_question_is_quiet_for_a_minute_at_least() {
    for (quiet_secs, second) in [(0, 60), (20, 60), (600, 600)] {
        let policy = DefaultPolicy {
            quiet_secs,
            ..everything_open()
        };
        let mut gate = Gate::with_server(vec![], policy);
        for (id, expected) in [(1, 60), (2, second)] {
            gate.receive(id, call(LAN, 1, PORT));
            let req = gate.only_prompt();
            let missed = PromptOutcome::TimedOut(Verdict::default_allow());
            gate.end(req.prompt_id, missed);
            let worker = gate.worker();
            let quiet = worker
                .quiet
                .active(&req.program, Instant::now(), unix_ms())
                .expect("quiet");
            let left = (quiet.until_unix_ms - unix_ms() + 999) / 1000;
            assert_eq!(left, expected, "{quiet_secs}, question {id}");
            worker.quiet.expire_all();
        }
        assert_eq!(gate.dropped(), [1, 2]);
        // A late answer, or a rule, ends it.
        gate.receive(3, call(LAN, 1, PORT));
        let req = gate.only_prompt();
        let deny = Verdict::from_policy(Action::Deny);
        gate.end(req.prompt_id, PromptOutcome::TimedOut(deny));
        gate.receive(4, call(LAN, 1, PORT));
        assert_eq!(gate.dropped(), [1, 2, 3, 4]);
        let late = RouterMessage::AnsweredLate(req.program);
        gate.worker().hear(late).unwrap();
        gate.receive(5, call(LAN, 1, PORT));
        gate.only_prompt();
    }
}

/// What the router sends back goes to the worker that asked, and a flood of
/// questions about one direction leaves the other alone.
#[tokio::test]
async fn outgoing_questions_are_asked_while_every_inbound_cap_is_full() {
    let mut out = LoopHarness::new(vec![], vec![], dp_deny());
    let mut gate = Gate::new(vec![], dp_deny());
    let policy = DefaultPolicy {
        prompt_timeout_secs: 3600,
        ..dp_deny()
    };
    let router = PromptRouter::new(
        Arc::new(parking_lot::RwLock::new(policy)),
        Stats::new(),
        Workers {
            outbound: out.verdict_tx.take().unwrap(),
            inbound: gate.verdict_tx.take().unwrap(),
        },
    );
    let (tx, rx) = mpsc::channel(256);
    out.worker().prompt_tx = tx;
    out.worker().census = router.census();
    gate.worker().prompt_tx = router.spawn_inbound_pump();
    gate.worker().census = router.census();
    let ids = out.worker().next_prompt_id.clone();
    gate.worker().next_prompt_id = ids;
    let _root = router.subscribe_as(0, true, shows_inbound());
    let mut app = router.subscribe_as(1000, true, shows_inbound());

    // Nothing has drained the inbound channel yet: 16 questions fill it.
    for uid in 1000..1040u32 {
        let port = uid as u16;
        gate.world.listen(port, uid, one(SERVER));
        gate.receive(uid, call(LAN, 1, port));
    }
    assert_eq!(gate.worker().waiters.len(), 16);
    for n in 0..200u16 {
        gate.world.open(9000, 2000);
        gate.receive(5000 + u32::from(n), call(LAN, 1000 + n, 9000));
    }
    assert_eq!(gate.searching(), CAPS.packets_per_uid);

    tokio::spawn(run_router_task(rx, router.clone()));
    out.worker()
        .handle_message(FakeMsg {
            uid: Some(1000),
            ..FakeMsg::new(1, tcp_packet(443))
        })
        .unwrap();
    let mut asked = HashMap::new();
    while asked.len() < 2 {
        let next = tokio::time::timeout(Duration::from_secs(10), app.recv());
        let event = next.await.expect("both are asked").unwrap();
        if event.is_for(1000, true) && event.event.state() == PromptState::Open {
            asked.insert(event.direction, event.event.prompt_id);
        }
    }
    let allow = user(Action::Allow);
    for direction in [Direction::Outbound, Direction::Inbound] {
        router.submit(&asked[&direction], allow).expect("open");
        out.worker().drain_verdicts().unwrap();
        gate.worker().drain_verdicts().unwrap();
        assert_eq!(out.verdicts(), [(1, NfqVerdict::Accept)]);
        let inbound = usize::from(direction == Direction::Inbound);
        assert_eq!(gate.accepted().len(), inbound);
    }
    assert_eq!(gate.accepted(), [1000]);
}

// ---- What is recorded ----

/// The two budgets of incoming connections, and that of outgoing refusals,
/// take nothing from each other.
#[test]
fn a_scan_hides_neither_who_got_in_nor_what_was_refused_here() {
    use Action::{Allow, Deny, Reject};
    let t0 = Instant::now();
    let mut log = RefusalLog::new(t0);
    let refused = (0..1000).filter(|n| {
        let action = if n % 2 == 0 { Deny } else { Reject };
        log.admit_incoming(action, t0)
    });
    assert_eq!(refused.count(), 20);
    let allowed = (0..300).filter(|_| log.admit_incoming(Allow, t0));
    assert_eq!(allowed.count(), 200);
    assert!(log.admit(t0), "outgoing refusals have their own");
    let left = LeftOut {
        outgoing: 0,
        incoming_refused: 980,
        incoming_allowed: 100,
        put_off: 0,
    };
    assert_eq!(log.roll(t0 + REFUSAL_LOG_WINDOW), left);
    let later = t0 + REFUSAL_LOG_WINDOW;
    assert!(log.admit_incoming(Deny, later) && log.admit_incoming(Allow, later));
}

/// Whatever other machines send, the queues that outgoing connections share
/// stay almost empty, on both workers, and every packet is still counted.
#[test]
fn a_flood_leaves_room_in_the_event_queue_and_the_live_feed() {
    let rules = || vec![port_rule(Action::Allow, 22), port_rule(Action::Deny, 23)];
    let started = Instant::now();
    let gate = Gate::new(rules(), dp_deny());
    let (first, _) = first_queue(rules(), dp_deny());
    for mut h in [gate.h, first] {
        let (observed_tx, mut feed) = broadcast::channel(4096);
        h.worker().observed_tx = observed_tx;
        for n in 0..600u16 {
            for (id, port) in [(0, 22), (1, 23)] {
                let packet = incoming(2 * u32::from(n) + id, call(STRANGER, n, port));
                h.worker().handle_message(packet).unwrap();
            }
        }
        let windows = started.elapsed().as_secs() as usize + 2;
        let refusals = h.audited().len();
        assert!((20..=20 * windows).contains(&refusals), "{refusals} rows");
        let mut live = [0, 0];
        while let Ok(obs) = feed.try_recv() {
            live[usize::from(obs.verdict.action == Action::Allow)] += 1;
        }
        assert_eq!(live[0], refusals, "one row for each entry");
        assert!(
            (200..=200 * windows).contains(&live[1]),
            "{} let in",
            live[1]
        );
        assert_eq!(h.stats.connections_denied(), 600);
        assert_eq!(h.stats.connections_allowed(), 600);
    }
}

// ---- The kernel queue ----

/// A reload of some firewall has flushed the packet while its question was
/// open. The kernel says so behind the packets already queued, and the Allow
/// is not recorded: nobody got in.
#[test]
fn an_allow_for_a_packet_the_kernel_let_go_of_is_not_recorded() {
    for flushed in [false, true] {
        let allow = program_rule(Action::Allow, SERVER, 1000, Some("any"));
        let mut gate = Gate::with_server(vec![], dp_deny());
        gate.receive(1, call(LAN, 1, PORT));
        let req = gate.only_prompt();
        gate.worker().engine.upsert_rule(allow);
        if flushed {
            gate.log.lock().unwrap().flushed.push(1);
        }
        // An older verdict's answer is not about this one.
        let script = &mut gate.worker().queue.script;
        let stale = std::io::Error::from_raw_os_error(libc::ENOENT);
        script.push_back(Err(stale));
        script.push_back(Ok(incoming(2, call(LAN, 2, PORT))));
        gate.end(req.prompt_id, PromptOutcome::Rejudge { shown: None });
        let recorded = u64::from(!flushed);
        assert_eq!(gate.stats.connections_allowed(), recorded);
        assert_eq!(gate.observed_rx.try_recv().is_ok(), !flushed);
        let hits = gate.worker().engine.snapshot().rules[0].hit_count;
        assert_eq!(hits, recorded);
        assert_eq!(gate.worker().stale_verdicts, 1 + u64::from(flushed));

        // The packet read ahead is not lost.
        let done = gate.start();
        assert!(wait_until(|| gate.accepted().contains(&2)));
        gate.stop_and_expect_ok(&done);
    }
}

/// The answer to an older verdict lies too far behind what waits to be told
/// from the answer to this one. Somebody got in, and that leaves a trace.
#[test]
fn an_allow_behind_a_long_queue_is_recorded() {
    let mut gate = Gate::with_server(vec![], dp_deny());
    gate.receive(1, call(LAN, 1, PORT));
    let req = gate.only_prompt();
    let waiting = (0..600).map(|n| Ok(incoming(1000 + n, call(STRANGER, 1, 9999))));
    let script = &mut gate.worker().queue.script;
    script.extend(waiting);
    let stale = std::io::Error::from_raw_os_error(libc::ENOENT);
    script.push_back(Err(stale));
    let once = PromptOutcome::ReleaseShown(user(Action::Allow));
    gate.end(req.prompt_id, once);
    assert_eq!(gate.accepted(), [1]);
    assert_eq!(gate.worker().stale_verdicts, 1, "read with the second look");
    assert_eq!(gate.stats.connections_allowed(), 1);
    assert!(gate.observed_rx.try_recv().is_ok());
    let kept = gate.worker().inbound.as_ref().unwrap().backlog.len();
    assert_eq!(kept, 600, "nothing is lost");
}

#[tokio::test]
async fn one_dead_worker_ends_both() {
    // The first queue is broken, the second one, and none.
    for broken in [Some(0), Some(1), None] {
        let out = LoopHarness::new(vec![], vec![], dp_deny());
        let gate = Gate::new(vec![], dp_deny());
        let mut workers = vec![out.worker.unwrap(), gate.h.worker.unwrap()];
        let stop = Arc::new(AtomicBool::new(broken.is_none()));
        for (n, worker) in workers.iter_mut().enumerate() {
            worker.stop = stop.clone();
            if broken == Some(n) {
                let errors = (0..3).map(|_| Err(recv_error()));
                worker.queue.script.extend(errors);
            }
        }
        let (token, running) = mpsc::channel(1);
        let mut handles = NfqHandles {
            running,
            stop,
            ..NfqHandles::inert(tokio::spawn(run_workers(workers, token)))
        };
        let ended = tokio::time::timeout(Duration::from_secs(10), &mut handles.task);
        let ended = ended.await.expect("does not wait for the other one");
        assert_eq!(ended.unwrap().is_err(), broken.is_some(), "{broken:?}");
        // The other one still turns, until it is told to stop.
        let left = handles.running.try_recv();
        assert!(broken.is_none() || left == Err(mpsc::error::TryRecvError::Empty));
        let stopped = tokio::time::timeout(Duration::from_secs(10), handles.stop());
        stopped.await.expect("both have left");
        let left = handles.running.try_recv();
        assert_eq!(left, Err(mpsc::error::TryRecvError::Disconnected));
    }
}

#[test]
fn the_watchdog_sees_the_worker_that_stands_still() {
    let stamps = [500, 100, 900].map(|ms| Arc::new(AtomicI64::new(ms)));
    let activity = Activity(stamps.to_vec());
    assert_eq!(activity.oldest(), 100);
    stamps[1].store(1000, Ordering::Relaxed);
    assert_eq!(activity.oldest(), 500);
    let dry_run = Activity(Vec::new());
    assert!(unix_ms() - dry_run.oldest() < 60_000);
}

/// The real lookups, on a connection of this process to itself: which end is
/// ours depends on the direction.
#[test]
fn the_system_is_asked_about_our_end_of_a_connection() {
    use super::super::inbound::System;
    if crate::sock_diag::listeners().is_err() {
        eprintln!("skipped: sock_diag unavailable here");
        return;
    }
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
    let _accepted = server.accept().unwrap();
    // SAFETY: the name is terminated; getuid has no preconditions.
    let (lo, uid) = unsafe { (libc::if_nametoindex(c"lo".as_ptr()), libc::getuid()) };
    let (from, to) = (client.local_addr().unwrap(), client.peer_addr().unwrap());
    let conn = |direction, port| {
        let (src, dst) = (from.ip(), to.ip());
        Connection::new(Protocol::Tcp, direction, src, port, dst, to.port())
    };
    let call = conn(Direction::Inbound, from.port());
    assert!(System.is_established(&call, lo));
    assert!(System.is_established(&conn(Direction::Outbound, from.port()), lo));
    assert!(!System.is_established(&conn(Direction::Inbound, 1), lo));
    let Lookup::Found(socket) = System.receiver(&call, lo) else {
        panic!("the listener is not found");
    };
    assert_eq!((socket.uid, socket.state), (uid, 10));
    assert_eq!(System.receiver_uid(&call), Some(uid));
}

// ---- The first queue ----

/// The worker for outgoing connections, with a [`World`] around it.
fn first_queue(rules: Vec<Rule>, policy: DefaultPolicy) -> (LoopHarness, World) {
    let mut h = LoopHarness::new(vec![], rules, policy);
    let world = World::default();
    h.worker().net = Box::new(world.clone());
    (h, world)
}

#[test]
fn the_first_queue_judges_incoming_packets_by_rules_alone() {
    let ssh = || port_rule(Action::Allow, 22);
    let block = |uid| program_rule(Action::Deny, SERVER, uid, None);
    let allow = |uid| program_rule(Action::Allow, SERVER, uid, Some("any"));
    let user = rule(Action::Allow, |scope| scope.uid = Some(1000));
    // The rules, the uid of the socket on port 22, and what they let in.
    let cases: [(Vec<Rule>, Option<u32>, bool); 11] = [
        (vec![], Some(0), false),
        (vec![ssh()], Some(0), true),
        (vec![ssh()], None, true),
        // sshd beside a blocked program of a person, and one of root.
        (vec![ssh(), block(1000)], Some(0), true),
        (vec![ssh(), block(0)], Some(0), true),
        // Nobody can tell whether this is the blocked program.
        (vec![ssh(), block(1000)], Some(1000), false),
        // A closed port, which IPVS may serve.
        (vec![ssh(), block(1000)], None, true),
        // A rule that names a program lets nothing in here.
        (vec![allow(1000)], Some(1000), false),
        (vec![allow(0)], Some(0), false),
        // One that names a user does.
        (vec![user.clone()], Some(1000), true),
        (vec![user], Some(0), false),
    ];
    for (n, (rules, uid, accepted)) in cases.into_iter().enumerate() {
        for no_diag in [false, true] {
            if no_diag && uid.is_none() {
                continue;
            }
            let (mut h, world) = first_queue(rules.clone(), everything_open());
            h.stats.set_paused(true);
            if let Some(uid) = uid {
                world.open(22, uid);
            }
            world.state().no_diag = no_diag;
            world.state().uid_in_tables = uid;
            let msg = incoming(1, call(STRANGER, 1, 22));
            h.worker().handle_message(msg).unwrap();
            let expected = match accepted {
                true => NfqVerdict::Accept,
                false => NfqVerdict::Drop,
            };
            assert_eq!(h.verdicts(), [(1, expected)], "case {n}, {no_diag}");
            assert!(h.prompt_rx.try_recv().is_err());
            h.assert_nothing_waits();
        }
    }
}

/// Somebody loaded the shipped file again, so everything arrives there.
#[tokio::test(flavor = "multi_thread")]
async fn an_incoming_packet_on_the_first_queue_has_the_kernel_rules_written_again() {
    let (mut h, _) = first_queue(vec![], dp_deny());
    let store = crate::storage::RuleStore::open_in_memory().unwrap();
    let bench = Bench::wired_over(&h.worker().engine, &store).await;
    bench.load_the_shipped_file();
    // Neither an outgoing packet nor a forwarded one says anything about it.
    let outgoing = FakeMsg::new(1, tcp_packet(443));
    let forwarded = FakeMsg {
        hook: 2,
        ..incoming(2, call(LAN, 1, 22))
    };
    for msg in [outgoing, forwarded] {
        h.worker().handle_message(msg).unwrap();
    }
    bench.quiet().await;
    assert!(!bench.sends_to_the_inbound_queue());
    let msg = incoming(3, call(LAN, 1, 22));
    h.worker().handle_message(msg).unwrap();
    bench.quiet().await;
    assert!(bench.sends_to_the_inbound_queue());
}

/// From a packet to a stored rule, and back to the packets and the kernel.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_of_the_rules_reaches_what_waits_and_the_kernel() {
    let mut gate = Gate::with_server(vec![], dp_deny());
    let store = crate::storage::RuleStore::open_in_memory().unwrap();
    let bench = Bench::wired_over(&gate.worker().engine, &store).await;
    let before = bench.quiet().await.len();
    gate.receive(1, call(LAN, 1, PORT));
    let req = gate.only_prompt();
    let allow = program_rule(Action::Allow, SERVER, 1000, Some("local"));
    let settled = Change::Settle {
        stored: vec![allow.clone()],
        deleted: vec![],
    };
    bench.change(settled).await.unwrap();
    gate.end(req.prompt_id, PromptOutcome::Rejudge { shown: None });
    assert_eq!(gate.accepted(), [1]);
    assert_eq!(
        store.snapshot().unwrap().rules,
        std::slice::from_ref(&allow)
    );
    // No port opened by its number, and the text is written all the same: it
    // ends the UDP streams that the old rules let in.
    assert_eq!(bench.quiet().await.len(), before + 1);

    // This one arrives under the rule, and is judged without it.
    gate.world.state().found.clear();
    gate.receive(2, call(LAN, 2, PORT));
    assert_eq!(gate.searching(), 1);
    bench.change(Change::Delete(allow.id)).await.unwrap();
    gate.found(PORT, 1000, one(SERVER));
    assert_eq!(gate.accepted(), [1]);
    assert_eq!(gate.only_prompt().program, req.program);
    assert_eq!(bench.quiet().await.len(), before + 2);
}

#[test]
fn nobody_is_asked_while_everything_arrives_on_the_first_queue() {
    let side = InboundSide::none("queue 3324 is taken");
    assert_eq!(side.queue(), None);
    let why = side.cannot_ask(true).unwrap();
    assert!(why.starts_with("queue 3324 is taken. A rule"), "{why}");
    // Bound, and a copy of the kernel's rules that does not name it.
    let bound = InboundSide {
        queue: Ok(3324),
        ..side
    };
    let why = bound.cannot_ask(true).unwrap();
    assert!(why.contains("does not block the programs of root"), "{why}");
}

/// A session older than the kernel tables, seen in both directions: the first
/// packet after CFC starts looks like a new connection.
#[test]
fn packets_of_an_established_session_pass_in_both_directions() {
    let peer = (ip(STRANGER), 40_000);
    let from_us = |flags| FakeMsg::new(1, packet(HERE, 22, STRANGER, 40_000, Some(flags)));
    let to_us = |flags| incoming(1, packet(STRANGER, 40_000, HERE, 22, Some(flags)));
    // Under a rule against it, to show that no rule was asked.
    let deny = |direction| {
        let mut deny = deny_port_rule(match direction {
            Direction::Inbound => 22,
            Direction::Outbound => 40_000,
        });
        deny.scope.direction = Some(direction);
        deny
    };
    let rules = || vec![deny(Direction::Inbound), deny(Direction::Outbound)];
    for (session, flags, expected) in [
        (Some(peer), ACK, NfqVerdict::Accept),
        (Some(peer), ACK | 0x08, NfqVerdict::Accept),
        (None, ACK, NfqVerdict::Drop),
        (Some((ip(LAN), 1)), ACK, NfqVerdict::Drop),
        // A new connection is one, whatever else is open.
        (Some(peer), SYN, NfqVerdict::Drop),
    ] {
        for inbound in [false, true] {
            for msg in [from_us(flags), to_us(flags)] {
                if inbound && msg.hook == NF_INET_LOCAL_OUT {
                    continue;
                }
                let mut gate = Gate::new(rules(), dp_deny());
                if !inbound {
                    let (h, world) = first_queue(rules(), dp_deny());
                    gate = Gate {
                        h,
                        world,
                        app: None,
                    };
                }
                gate.world.state().session = session;
                gate.worker().handle_message(msg).unwrap();
                assert_eq!(gate.verdicts(), [(1, expected)], "{flags:#x} {inbound}");
                if expected == NfqVerdict::Accept {
                    gate.assert_nothing_recorded();
                }
                let asked = gate.world.state().session_queries;
                assert_eq!(asked, usize::from(flags != SYN), "a SYN costs nothing");
            }
        }
    }
}

/// `deliver` asks for the name of who we talk to. Inbound that would be us.
#[test]
fn an_incoming_connection_starts_no_reverse_lookup() {
    let lookups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut gate = Gate::new(vec![port_rule(Action::Allow, 22)], dp_deny());
    gate.worker().dns = Box::new(CountingDns(lookups.clone()));
    gate.receive(1, call(LAN, 1, 22));
    assert_eq!(gate.accepted(), [1]);
    assert_eq!(lookups.load(Ordering::Relaxed), 0);
}
