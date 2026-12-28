//! Incoming connections.
//!
//! They have a kernel queue, a thread and a [`Worker`] of their own, so that
//! a flood from outside takes nothing from outgoing ones. This file is what
//! that worker does with a packet, up to the point where a question is asked.
//! The loop, the questions and the quiet periods are those of [`super`].
//!
//! Everything fails closed. A packet gets in through a rule or the user's own
//! click. A missing answer, a dead helper, a pause, `no_ui_action = "Allow"`
//! and `timeout_action = "Allow"` all end in `inbound_action`, which cannot be
//! Allow.
//!
//! [`Worker::receive_incoming`] takes the first step that decides:
//!
//! 1. Not a new connection to this computer: refused, unless it belongs to one
//!    that is established and older than the kernel tables.
//! 2. The rules, with nothing known about the receiver. SSH on a rule about
//!    its port never waits for a search.
//! 3. Sent to many: accepted when the rules let one of the listeners have it.
//! 4. The rules, with the owner of the socket.
//! 5. The rules, with every program that holds the socket. Finding them takes
//!    a helper thread tens of milliseconds, and the packet waits in
//!    [`Inbound::searching`] meanwhile.
//! 6. A question, for one program of a person who can be asked.
//!
//! The first queue still gets incoming packets from a ruleset that names no
//! other. There, [`Worker::judge_by_rules`] asks the rules and nobody else.

use super::*;
use crate::local_net::{self, Peer};
use crate::prompts::can_be_named;
use crate::question::{is_person, Origin};
use crate::receivers::{Receiver, Receivers, Who, TWO_PASSES};
use crate::sock_diag::{self, LocalSocket, Lookup, SockInfo};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::ops::RangeInclusive;

// None of the numbers below comes from a measurement. Each one refuses the
// connection when it is too small.

/// How long a packet waits until the programs that hold its socket are found.
/// Longer than the 2 s a file that has just changed needs to settle, and than
/// the passes that another user makes last as long as they can.
pub(super) const SEARCH_TIME: Duration = TWO_PASSES.saturating_add(Duration::from_secs(1));
const _: () = assert!(SEARCH_TIME.as_millis() > TWO_PASSES.as_millis());

/// The least time a program is quiet after a question, whatever
/// `[prompts] quiet_secs` says. Other machines choose when the next
/// connection comes, so 0 cannot mean "ask every time" here.
pub(super) const MIN_QUIET_SECS: u32 = 60;

/// How many listeners of a packet sent to many are looked at.
const MAX_HEARERS: usize = 64;

/// How long the list of UDP sockets is kept. Announcements come in bursts,
/// and reading the list takes the kernel up to a millisecond.
const UDP_SOCKETS_TTL: Duration = Duration::from_secs(1);

/// How many packets may be read ahead while the worker waits for what the
/// kernel says about a verdict.
///
/// shortcut: with more packets than this in front, an Allow the kernel could
/// not apply is recorded as if it had been. The opposite, somebody who got in
/// without a trace, would be possible as well when an older answer is behind
/// them, so then the record is made in any case. Matching the answer by
/// sequence number needs a change in `nfq`.
const MAX_BACKLOG: usize = 512;

/// The inbound worker's own caps. One question at a time per user: strangers
/// choose when to connect, and must not cover the screen with cards.
pub(super) const CAPS: Caps = Caps {
    prompts: 128,
    prompts_per_uid: 1,
    connections_per_prompt: 4,
    packets: 128,
    packets_per_uid: 32,
};

/// What became of the inbound queue, for the rest of the daemon.
#[derive(Clone)]
pub struct InboundSide {
    /// The number bound, or why there is none.
    pub(super) queue: Result<u16, Arc<str>>,
    pub(super) receivers: Option<Arc<Receivers>>,
}

impl InboundSide {
    /// A daemon without an inbound worker.
    pub(super) fn none(why: impl Into<Arc<str>>) -> Self {
        Self {
            queue: Err(why.into()),
            receivers: None,
        }
    }

    /// A bound queue, and a helper that nobody asks anything.
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self {
            queue: Ok(inbound_queue(0)),
            receivers: Some(Arc::new(Receivers::spawn().unwrap())),
        }
    }

    /// The number of the bound queue, `None` when the kernel's rules must
    /// send everything to the first one.
    pub fn queue(&self) -> Option<u16> {
        self.queue.as_ref().ok().copied()
    }

    /// Why nobody can be asked about an incoming connection, if so. A rule
    /// that names a program then lets nothing in. `on_first_queue`: the kernel
    /// sends them there although this queue is bound, see
    /// [`crate::inbound::writer::Report::on_first_queue`].
    pub fn cannot_ask(&self, on_first_queue: bool) -> Option<String> {
        let rules_only = |why: &str| {
            Some(format!(
                "{why}. A rule that names a program lets nothing in, and does not block the \
                 programs of root"
            ))
        };
        match (&self.queue, &self.receivers) {
            (Err(why), _) => rules_only(why),
            (Ok(_), _) if on_first_queue => {
                rules_only("the kernel's rules send incoming connections to the first queue")
            }
            (Ok(_), Some(receivers)) if receivers.works() => None,
            (Ok(_), _) => Some(
                "the programs that listen cannot be identified at the moment. A rule that names \
                 a program lets nothing in"
                    .into(),
            ),
        }
    }
}

/// What the kernel and the interfaces say about a packet; a stub in the tests.
pub(super) trait Network {
    /// Fills in what only the interfaces tell about an incoming connection.
    fn locate(&self, conn: &mut Connection, indev: u32);
    /// Whether `ip` is an address of this computer.
    fn is_own(&self, ip: IpAddr) -> bool;
    /// Whether the packet belongs to an established TCP connection. `device`
    /// is the interface it uses.
    fn is_established(&self, conn: &Connection, device: u32) -> bool;
    /// See [`sock_diag::receiver`].
    fn receiver(&self, conn: &Connection, indev: u32) -> Lookup;
    /// See [`process_resolve::receiver_uid`].
    fn receiver_uid(&self, conn: &Connection) -> Option<u32>;
}

pub(super) struct System;

impl Network for System {
    fn locate(&self, conn: &mut Connection, indev: u32) {
        let peer = local_net::peer(indev, conn.src_ip, conn.protocol, conn.dst_port);
        conn.src_local = peer != Peer::Outside;
        conn.src_guest = peer == Peer::Guest;
        conn.dst_broadcast = local_net::is_broadcast(conn.dst_ip);
    }

    fn is_own(&self, ip: IpAddr) -> bool {
        local_net::is_own(ip)
    }

    fn is_established(&self, conn: &Connection, device: u32) -> bool {
        let (src, dst) = ((conn.src_ip, conn.src_port), (conn.dst_ip, conn.dst_port));
        match conn.direction {
            Direction::Outbound => sock_diag::is_established(src, dst, device),
            Direction::Inbound => sock_diag::is_established(dst, src, device),
        }
    }

    fn receiver(&self, conn: &Connection, indev: u32) -> Lookup {
        let (src, dst) = ((conn.src_ip, conn.src_port), (conn.dst_ip, conn.dst_port));
        sock_diag::receiver(conn.protocol, dst, src, indev)
    }

    fn receiver_uid(&self, conn: &Connection) -> Option<u32> {
        let (src, dst) = ((conn.src_ip, conn.src_port), (conn.dst_ip, conn.dst_port));
        process_resolve::receiver_uid(conn.protocol, dst, src)
    }
}

/// Who holds the sockets of this computer; a stub in the tests.
pub(super) trait Holders {
    /// See [`Receivers::look`].
    fn look(&self, socket: &SockInfo, since: Option<Instant>) -> Option<Arc<Receiver>>;
    /// See [`Receiver::still_receives`].
    fn still_receives(&self, receiver: &Receiver, now: &SockInfo) -> bool;
    /// Every UDP socket, as of [`UDP_SOCKETS_TTL`] ago at most. Empty when
    /// the kernel does not list them.
    fn udp_sockets(&self) -> Arc<Vec<LocalSocket>>;
    /// See [`local_net::temporary_ports`].
    fn temporary_ports(&self) -> RangeInclusive<u16>;
}

pub(super) struct Searcher {
    receivers: Arc<Receivers>,
    udp: RefCell<Option<(Instant, Arc<Vec<LocalSocket>>)>>,
}

impl Searcher {
    pub(super) fn new(receivers: Arc<Receivers>) -> Self {
        Self {
            receivers,
            udp: RefCell::new(None),
        }
    }
}

impl Holders for Searcher {
    fn look(&self, socket: &SockInfo, since: Option<Instant>) -> Option<Arc<Receiver>> {
        self.receivers.look(socket, since)
    }

    fn still_receives(&self, receiver: &Receiver, now: &SockInfo) -> bool {
        receiver.still_receives(now)
    }

    fn udp_sockets(&self) -> Arc<Vec<LocalSocket>> {
        let mut kept = self.udp.borrow_mut();
        match &*kept {
            Some((at, sockets)) if at.elapsed() < UDP_SOCKETS_TTL => sockets.clone(),
            _ => {
                let mut sockets = sock_diag::listeners().unwrap_or_default();
                sockets.retain(|s| s.protocol == Protocol::Udp);
                let sockets = Arc::new(sockets);
                *kept = Some((Instant::now(), sockets.clone()));
                sockets
            }
        }
    }

    fn temporary_ports(&self) -> RangeInclusive<u16> {
        local_net::temporary_ports()
    }
}

/// What the inbound worker has and the other does not.
pub(super) struct Inbound<M> {
    holders: Box<dyn Holders + Send>,
    /// Packets whose receiving programs are looked for, oldest first.
    pub(super) searching: Vec<Searching<M>>,
    pub(super) next_look: Instant,
    /// Packets read ahead by [`Worker::read_answers`].
    pub(super) backlog: VecDeque<M>,
}

impl<M> Inbound<M> {
    pub(super) fn new(holders: impl Holders + Send + 'static) -> Self {
        Self {
            holders: Box::new(holders),
            searching: Vec::new(),
            next_look: Instant::now(),
            backlog: VecDeque::new(),
        }
    }
}

pub(super) struct Searching<M> {
    message: M,
    connection: Connection,
    /// The socket the packet is for, or all that get a copy of it.
    sockets: Vec<SockInfo>,
    pub(super) due: Instant,
    /// When an answer let the packet in: nothing found before counts.
    since: Option<Instant>,
    /// "Just this connection", for the program it was said about. The answer
    /// came first and the packet waits to be let in.
    answer: Option<(ProgramKey, Verdict)>,
}

impl<M> Searching<M> {
    /// Whose share of the caps it takes.
    pub(super) fn uid(&self) -> Option<u32> {
        self.sockets.first().map(|s| s.uid)
    }
}

impl<M> ParkedPacket<M> {
    /// A packet whose receiver is known, seen as one for `process`.
    fn incoming(
        message: M,
        mut connection: Connection,
        process: Process,
        receiver: Arc<Receiver>,
    ) -> Self {
        connection.uid = process.uid;
        connection.pid = process.exe_is_known().then_some(process.pid);
        Self {
            flow: FlowKey::for_flow(&connection, &process),
            message,
            connection,
            process,
            receiver: Some(receiver),
        }
    }

    /// Whether an Allow for the program is a rule about its port: the answer
    /// of [`crate::prompts::PromptBinding::cannot_allow`].
    fn is_allowed_by_port(&self) -> bool {
        matches!(self.flow.program.origin, Origin::Process { .. })
            || !can_be_named(&self.process.exe)
    }

    /// Whether `program` is all there is behind the socket. Its digest may
    /// have become known since the question.
    fn is_only_for(&self, program: &ProgramKey) -> bool {
        let receiver = self.receiver.as_ref();
        let now = receiver.and_then(|r| program_of_a_person(&self.connection, r));
        now.is_some_and(|now| now.quiet_key() == program.quiet_key())
    }
}

/// What is known of the receiver when only the owner of its socket is.
fn owned_by(uid: Option<u32>) -> Process {
    Process {
        uid,
        ..Process::unknown(0)
    }
}

/// The program `receiver` stands for, when it is a single one of a person.
/// Nobody is asked about anything else, and only a rule about the port can
/// let it in.
fn program_of_a_person(conn: &Connection, receiver: &Receiver) -> Option<ProgramKey> {
    if !is_person(receiver.uid) || !matches!(receiver.who, Who::Programs(_)) {
        return None;
    }
    let mut keys = receiver
        .programs()
        .into_iter()
        .map(|process| FlowKey::for_flow(conn, &process).program);
    let key = keys.next()?;
    let known = !matches!(key.origin, Origin::Unknown { .. });
    (known && keys.all(|other| other == key)).then_some(key)
}

/// Whether `socket` gets a copy of a UDP packet that was sent to many.
pub(super) fn hears(socket: &LocalSocket, conn: &Connection, indev: u32) -> bool {
    let (ip, port) = socket.local;
    let same_family = ip.is_ipv4() == conn.dst_ip.is_ipv4();
    let dual_stack = ip.is_ipv6() && !socket.v6only;
    let bound_to_it = ip.to_canonical() == conn.dst_ip
        || ip.is_unspecified() && (same_family || dual_stack && conn.dst_ip.is_ipv4());
    let (peer, peer_port) = socket.remote;
    let from_its_peer = (peer.to_canonical(), peer_port) == (conn.src_ip, conn.src_port);
    socket.protocol == Protocol::Udp
        && port == conn.dst_port
        && bound_to_it
        && (socket.is_open() || from_its_peer)
        && (socket.info.device == 0 || socket.info.device == indev)
        && socket.info.inode != 0
        && socket.info.cookie.is_some()
}

/// A device that asks for an address, or anything else sent to every DHCP
/// server at once.
fn asks_for_address(conn: &Connection) -> bool {
    conn.protocol == Protocol::Udp && conn.dst_port == 67 && !conn.dst_ip.is_multicast()
}

/// How to make sure, before an Allow, that a packet still goes to the
/// programs that were judged. Somebody can have stopped the server while it
/// waited, and another user taken its port.
enum Recheck {
    /// It has not waited.
    Never,
    /// Ask the kernel again which socket the packet is for.
    ByPacket,
    /// This socket, one of all that get the packet.
    Socket(SockInfo),
}

/// See [`Worker::read_answers`].
#[derive(Default)]
struct Answers {
    /// The kernel no longer held a packet it was given a verdict for.
    failed: bool,
    /// Nothing is left to read.
    were_all: bool,
}

/// Whether a rule may be about the packet and not enough is known to say.
fn is_undecidable(decision: &Decision) -> bool {
    matches!(
        decision,
        Decision::NeedsPrompt {
            undecided: Some(_),
            ..
        }
    )
}

/// How much a decision about one of several programs weighs: one refusal
/// refuses for all of them, and one that has no Allow keeps the others' from
/// counting.
fn weight(decision: &Decision) -> u8 {
    match decision {
        Decision::Resolved(verdict) if verdict.action == Action::Allow => 0,
        Decision::NeedsPrompt {
            undecided: None, ..
        } => 1,
        Decision::NeedsPrompt { .. } => 2,
        Decision::Resolved(_) => 3,
    }
}

impl<Q: PacketQueue> Worker<Q> {
    /// What an incoming connection gets when nothing lets it in:
    /// `inbound_action`, and Deny should that ever say Allow.
    pub(super) fn inbound_refusal(&self) -> Verdict {
        refusal(Verdict::from_policy(self.engine.inbound_default()))
    }

    /// The connection an incoming packet is about. `Err` for one that asks
    /// for none, with what becomes of it.
    ///
    /// A session older than the kernel tables looks new to them. Without the
    /// exception, starting CFC over SSH on a machine that never tracked
    /// connections froze the open session.
    fn read_incoming(&self, msg: &Q::Msg) -> Result<Connection, NfqVerdict> {
        let mut conn = packet::parse(msg.payload(), Direction::Inbound).map_err(|e| {
            debug!("unparseable incoming packet: {e}; refusing it");
            NfqVerdict::Drop
        })?;
        if conn.protocol == Protocol::Tcp
            && !packet::is_clean_syn(msg.payload())
            && self.net.is_established(&conn, msg.indev())
        {
            return Err(NfqVerdict::Accept);
        }
        self.net.locate(&mut conn, msg.indev());
        Ok(conn)
    }

    /// An incoming packet on the first queue: rules only, no search and no
    /// question, because outgoing connections wait behind it.
    pub(super) fn judge_by_rules(&mut self, msg: Q::Msg) -> anyhow::Result<()> {
        let conn = match self.read_incoming(&msg) {
            Ok(conn) => conn,
            Err(verdict) => return self.send_verdict(msg, verdict),
        };
        let mut process = Process::unknown(0);
        let mut decision = self.engine.peek(&conn, &process);
        if is_undecidable(&decision) {
            decision = match self.net.receiver(&conn, msg.indev()) {
                // No program gets this packet: see `receive_incoming`.
                Lookup::NoSocket => self
                    .engine
                    .peek_among(&conn, &process, |rule| !rule.scope.names_owner()),
                found => {
                    process.uid = match found {
                        Lookup::Found(socket) => Some(socket.uid),
                        _ => self.net.receiver_uid(&conn),
                    };
                    self.engine.peek(&conn, &process)
                }
            };
        }
        // A rule somebody wrote about a program of root must not close the
        // port of sshd here, where nobody can tell the two apart.
        if process.uid == Some(0) && is_undecidable(&decision) {
            decision = self
                .engine
                .peek_among(&conn, &process, |rule| !rule.scope.names_program());
        }
        let (verdict, undecided) = match decision {
            Decision::Resolved(verdict) => (verdict, None),
            Decision::NeedsPrompt { undecided, .. } => (self.inbound_refusal(), undecided),
        };
        self.deliver_incoming(msg, conn, process, verdict, undecided)
    }

    /// A packet of the inbound queue. See the module docs.
    pub(super) fn receive_incoming(&mut self, msg: Q::Msg) -> anyhow::Result<()> {
        // A `forward` rule somebody wrote by hand, for example.
        if msg.hook() != NF_INET_LOCAL_IN {
            return self.send_verdict(msg, NfqVerdict::Drop);
        }
        let conn = match self.read_incoming(&msg) {
            Ok(conn) => conn,
            Err(verdict) => return self.send_verdict(msg, verdict),
        };
        if conn.protocol == Protocol::Tcp && !packet::is_clean_syn(msg.payload()) {
            return self.send_verdict(msg, NfqVerdict::Drop);
        }
        let nobody = Process::unknown(0);
        let undecided = match self.engine.peek(&conn, &nobody) {
            Decision::Resolved(verdict) => {
                return self.deliver_incoming(msg, conn, nobody, verdict, None);
            }
            Decision::NeedsPrompt { undecided, .. } => undecided,
        };
        if conn.is_to_many() {
            return self.receive_for_many(msg, conn, undecided.is_some());
        }
        // Our own packet back from the network, or a forged one. The rules
        // apply, and nobody is asked, so without a rule there is nothing to
        // find out.
        if undecided.is_none() && self.net.is_own(conn.src_ip) {
            return self.refuse_counted(msg);
        }
        let socket = match self.net.receiver(&conn, msg.indev()) {
            Lookup::Found(socket) => socket,
            // No program gets this packet, so a rule about one says nothing.
            // One about the port may: IPVS hands connections on without a
            // socket here.
            Lookup::NoSocket => {
                let decision = self
                    .engine
                    .peek_among(&conn, &nobody, |rule| !rule.scope.names_owner());
                let verdict = match decision {
                    Decision::Resolved(verdict) => verdict,
                    Decision::NeedsPrompt { .. } => self.inbound_refusal(),
                };
                return self.deliver_incoming(msg, conn, nobody, verdict, None);
            }
            Lookup::Failed => {
                let process = owned_by(self.net.receiver_uid(&conn));
                return match self.engine.peek(&conn, &process) {
                    Decision::Resolved(verdict) => {
                        self.deliver_incoming(msg, conn, process, verdict, None)
                    }
                    Decision::NeedsPrompt { undecided, .. } => {
                        self.refuse_unidentified(msg, conn, process, undecided)
                    }
                };
            }
        };

        let process = owned_by(Some(socket.uid));
        // Its manifest decides, and nobody is asked. A rule about the port has
        // let the packet in above; the cgroup filter of the application's unit
        // then holds it to the same list of peers.
        if confinement::DYNAMIC_UIDS.contains(&socket.uid) {
            if let Some(tree) = self.resolver.confined_tree(None, socket.uid) {
                let (verdict, undecided) =
                    confined_verdict(&tree, &conn, &process, false, &self.engine);
                return self.deliver_incoming(msg, conn, process, verdict, undecided);
            }
        }
        if let Decision::Resolved(verdict) = self.engine.peek(&conn, &process) {
            return self.deliver_incoming(msg, conn, process, verdict, None);
        }
        let search = Searching {
            message: msg,
            connection: conn,
            sockets: vec![socket],
            due: Instant::now() + SEARCH_TIME,
            since: None,
            answer: None,
        };
        self.look_for_programs(search, false)
    }

    /// A packet sent to a multicast or broadcast address, which no rule that
    /// names nobody decides. Every listener gets a copy, so nobody is asked
    /// about it. `some_rule`: an Allow for one of them could be about it.
    fn receive_for_many(
        &mut self,
        msg: Q::Msg,
        conn: Connection,
        some_rule: bool,
    ) -> anyhow::Result<()> {
        if conn.protocol != Protocol::Udp || !some_rule && !asks_for_address(&conn) {
            return self.refuse_counted(msg);
        }
        let Some(inbound) = &self.inbound else {
            return self.drop_unrecorded(msg);
        };
        let indev = msg.indev();
        let sockets: Vec<SockInfo> = inbound
            .holders
            .udp_sockets()
            .iter()
            .filter(|socket| hears(socket, &conn, indev))
            .take(MAX_HEARERS)
            .map(|socket| socket.info)
            .collect();
        if sockets.is_empty() {
            return self.refuse_counted(msg);
        }
        let search = Searching {
            message: msg,
            connection: conn,
            sockets,
            due: Instant::now() + SEARCH_TIME,
            since: None,
            answer: None,
        };
        self.look_for_programs(search, false)
    }

    /// Judges a packet, or keeps it until the programs that hold its sockets
    /// are known. `held`: see [`Self::judge_found`].
    fn look_for_programs(&mut self, search: Searching<Q::Msg>, held: bool) -> anyhow::Result<()> {
        // A retransmit of one that waits here waits with it. The answer that
        // lets that one in is about both, and nobody is to be asked again.
        let tuple = socket_tuple(&search.connection);
        let waits = |other: &Searching<Q::Msg>| socket_tuple(&other.connection) == tuple;
        let searching = self.inbound.as_ref().map(|inbound| &inbound.searching);
        if !held && searching.is_some_and(|searching| searching.iter().any(waits)) {
            return self.keep_searching(search);
        }
        match self.judge_found(search, held)? {
            Some(search) => self.keep_searching(search),
            None => Ok(()),
        }
    }

    /// Judges the packets whose programs have been found meanwhile, and
    /// refuses those that have waited too long. Called on every turn of the
    /// loop; looks once per beat, however many packets come in between.
    pub(super) fn judge_searched(&mut self) -> anyhow::Result<()> {
        let now = Instant::now();
        let searching = match &mut self.inbound {
            Some(inbound) if !inbound.searching.is_empty() && inbound.next_look <= now => {
                inbound.next_look = now + self.tuning.poll_interval;
                std::mem::take(&mut inbound.searching)
            }
            _ => return Ok(()),
        };
        for search in searching {
            let still = self.judge_found(search, true)?;
            if let Some(inbound) = &mut self.inbound {
                inbound.searching.extend(still);
            }
        }
        Ok(())
    }

    /// Judges a packet by the programs that hold its sockets. Gives it back
    /// while one that could matter is being looked for. `held`: it has waited,
    /// so what was found is checked again before an Allow.
    fn judge_found(
        &mut self,
        search: Searching<Q::Msg>,
        held: bool,
    ) -> anyhow::Result<Option<Searching<Q::Msg>>> {
        let waits = Instant::now() < search.due;
        if search.connection.is_to_many() {
            return self.judge_for_many(search, held, waits);
        }
        let found = match (&self.inbound, search.sockets.first()) {
            (Some(inbound), Some(socket)) => inbound.holders.look(socket, search.since),
            _ => None,
        };
        let judged = found.map(|receiver| {
            let (process, decision) = self.judge_holders(&search.connection, &receiver);
            (receiver, process, decision)
        });
        // One more program can only make the answer stricter, so a refusal
        // stands before all of them are found, and nothing else does.
        let judged =
            judged.filter(|(receiver, _, decision)| !receiver.partial || weight(decision) > 1);
        let Some((receiver, process, decision)) = judged else {
            if waits {
                return Ok(Some(search));
            }
            let owner = owned_by(search.uid());
            self.refuse_unidentified(search.message, search.connection, owner, None)?;
            return Ok(None);
        };
        let packet = ParkedPacket::incoming(search.message, search.connection, process, receiver);
        match decision {
            Decision::Resolved(verdict) if held => {
                self.let_in(packet, verdict, Recheck::ByPacket)?;
            }
            Decision::Resolved(verdict) => self.deliver_incoming(
                packet.message,
                packet.connection,
                packet.process,
                verdict,
                None,
            )?,
            Decision::NeedsPrompt {
                undecided: None, ..
            } => match search.answer {
                None => self.ask_incoming(packet)?,
                Some((program, verdict)) if packet.is_only_for(&program) => {
                    self.let_in(packet, verdict, Recheck::ByPacket)?;
                }
                // The click was not about whoever else holds the socket now.
                Some(_) => self.drop_unrecorded(packet.message)?,
            },
            // A rule may be against one of the programs, and an answer about
            // the other would let the connection reach it.
            Decision::NeedsPrompt { undecided, .. } => {
                self.refuse_unasked(packet, BlockedReason::NeverAsked, undecided)?;
            }
        }
        Ok(None)
    }

    /// [`Self::judge_found`] for a packet that every listener on the port gets
    /// a copy of: one that the rules let have it is enough. A blocked program
    /// that shares the port hears it too.
    fn judge_for_many(
        &mut self,
        search: Searching<Q::Msg>,
        held: bool,
        waits: bool,
    ) -> anyhow::Result<Option<Searching<Q::Msg>>> {
        let mut first = None;
        let mut some_unknown = false;
        for socket in &search.sockets {
            let found = self.inbound.as_ref();
            let found = found.and_then(|i| i.holders.look(socket, search.since));
            let Some(receiver) = found.filter(|receiver| !receiver.partial) else {
                some_unknown = true;
                continue;
            };
            let (process, decision) = self.judge_holders(&search.connection, &receiver);
            match decision {
                Decision::Resolved(verdict) if verdict.action == Action::Allow => {
                    let recheck = match held {
                        true => Recheck::Socket(*socket),
                        false => Recheck::Never,
                    };
                    let packet = ParkedPacket::incoming(
                        search.message,
                        search.connection,
                        process,
                        receiver,
                    );
                    self.let_in(packet, verdict, recheck)?;
                    return Ok(None);
                }
                _ => first = first.or(Some(process)),
            }
        }
        if some_unknown && waits {
            return Ok(Some(search));
        }
        let Searching {
            message,
            connection,
            ..
        } = search;
        // Wi-Fi sharing fails without a word when this is refused, so it is
        // listed under the program that would have answered.
        if asks_for_address(&connection) {
            let process = first.unwrap_or_else(|| owned_by(None));
            self.refuse_unidentified(message, connection, process, None)?;
        } else {
            self.refuse_counted(message)?;
        }
        Ok(None)
    }

    /// Keeps a packet whose programs are being looked for. A retransmit takes
    /// the place of the copy before it, its deadline and its answer.
    fn keep_searching(&mut self, mut search: Searching<Q::Msg>) -> anyhow::Result<()> {
        let room = self.has_packet_room(search.uid());
        let Some(inbound) = &mut self.inbound else {
            return self.drop_unrecorded(search.message);
        };
        let tuple = socket_tuple(&search.connection);
        let mut copies = (0..inbound.searching.len())
            .filter(|n| socket_tuple(&inbound.searching[*n].connection) == tuple);
        let oldest = copies.next();
        let held = usize::from(oldest.is_some()) + copies.count();
        if let Some(old) = oldest.map(|n| &inbound.searching[n]) {
            search.since = search.since.max(old.since);
            search.answer = search.answer.or_else(|| old.answer.clone());
        }
        if held < packets_per_connection(search.connection.protocol) && room {
            inbound.searching.push(search);
            return Ok(());
        }
        let Some(oldest) = oldest else {
            trace!("no room to look for a program; refusing a connection");
            return self.drop_unrecorded(search.message);
        };
        let old = inbound.searching.remove(oldest);
        search.due = search.due.min(old.due);
        inbound.searching.push(search);
        self.drop_unrecorded(old.message)
    }

    /// What the rules say about a connection to a socket all these programs
    /// hold, and the program that makes the difference. Any of them can take
    /// the connection, so all must be allowed and none refused.
    fn judge_holders(&self, conn: &Connection, receiver: &Receiver) -> (Process, Decision) {
        let decide = |process: Process| {
            let decision = match receiver.who {
                // Known to be no program, so no rule about one is open.
                Who::Kernel => self
                    .engine
                    .peek_among(conn, &process, |rule| !rule.scope.names_program()),
                _ => self.engine.peek(conn, &process),
            };
            (process, decision)
        };
        let mut programs = receiver.programs().into_iter().map(decide);
        let first = programs
            .next()
            .unwrap_or_else(|| decide(owned_by(Some(receiver.uid))));
        programs.fold(first, |strictest, next| {
            if weight(&next.1) > weight(&strictest.1) {
                next
            } else {
                strictest
            }
        })
    }

    /// Asks about a packet no rule decides, or refuses it when nobody is to
    /// be asked. Also for one left over from a question that has ended, so a
    /// pause opens nothing here either.
    pub(super) fn ask_incoming(&mut self, packet: ParkedPacket<Q::Msg>) -> anyhow::Result<()> {
        let (Some(receiver), Some(inbound)) = (&packet.receiver, &self.inbound) else {
            return self.drop_unrecorded(packet.message);
        };
        let conn = &packet.connection;
        if self.net.is_own(conn.src_ip) {
            return self.refuse_counted(packet.message);
        }
        // The user has said who may reach this program, and this is somebody
        // else. When no rule can name it, the answer was about its port, and
        // asking again would only bring the same answer.
        let answered = receiver
            .programs()
            .iter()
            .any(|program| self.engine.admits_other_peers(conn, program))
            || packet.is_allowed_by_port() && self.engine.opens_port_to_others(conn);
        if answered {
            return self.refuse_unasked(packet, BlockedReason::OutsideRule, None);
        }
        // On a port the kernel picked, usually what is left of a call.
        let is_temporary = conn.protocol == Protocol::Udp
            && inbound.holders.temporary_ports().contains(&conn.dst_port);
        if is_temporary || conn.is_to_many() || program_of_a_person(conn, receiver).is_none() {
            return self.refuse_unasked(packet, BlockedReason::NeverAsked, None);
        }
        // One that belongs to an open question joins it, paused or not.
        let program = &packet.flow.program;
        let can_ask =
            !self.stats.is_paused() && self.census.has_audience(Direction::Inbound, program.uid);
        if !can_ask && !self.pending_programs.contains_key(program) {
            return self.refuse_unasked(packet, BlockedReason::NoUi, None);
        }
        let fallback = self.inbound_refusal();
        self.park(packet, fallback, None)
    }

    /// Refuses a packet nobody is asked about, and reports it for the blocked
    /// list: under its program when that is known, else by port.
    pub(super) fn refuse_unasked(
        &mut self,
        packet: ParkedPacket<Q::Msg>,
        reason: BlockedReason,
        undecided: Option<uuid::Uuid>,
    ) -> anyhow::Result<()> {
        let conn = &packet.connection;
        let program = packet
            .receiver
            .as_ref()
            .and_then(|receiver| program_of_a_person(conn, receiver))
            .unwrap_or_else(|| ProgramKey::of_port(conn));
        self.report_refused(program, &packet.process, conn, reason);
        let verdict = self.inbound_refusal();
        self.deliver_incoming(
            packet.message,
            packet.connection,
            packet.process,
            verdict,
            undecided,
        )
    }

    /// The same for a packet whose programs are not known.
    fn refuse_unidentified(
        &mut self,
        msg: Q::Msg,
        mut conn: Connection,
        process: Process,
        undecided: Option<uuid::Uuid>,
    ) -> anyhow::Result<()> {
        conn.uid = process.uid;
        let program = ProgramKey::of_port(&conn);
        self.report_refused(program, &process, &conn, BlockedReason::NeverAsked);
        let verdict = self.inbound_refusal();
        self.deliver_incoming(msg, conn, process, verdict, undecided)
    }

    fn report_refused(
        &self,
        program: ProgramKey,
        process: &Process,
        conn: &Connection,
        reason: BlockedReason,
    ) {
        // Without a port there is no rule to offer, and nobody can settle
        // what this computer sends itself.
        let has_port = matches!(conn.protocol, Protocol::Tcp | Protocol::Udp);
        if has_port && !self.net.is_own(conn.src_ip) {
            self.blocked.push(Refused::new(
                program,
                process.clone(),
                conn.clone(),
                reason,
                0,
            ));
        }
    }

    /// Answers a packet that did not wait, and records it. What this computer
    /// sent itself is not worth a line each time: its own announcements come
    /// back from the network.
    fn deliver_incoming(
        &mut self,
        msg: Q::Msg,
        connection: Connection,
        process: Process,
        verdict: Verdict,
        undecided: Option<uuid::Uuid>,
    ) -> anyhow::Result<()> {
        if verdict.action != Action::Allow && self.net.is_own(connection.src_ip) {
            return self.refuse_counted(msg);
        }
        if let VerdictSource::Rule(id) = verdict.source {
            self.engine.count_hit(id);
        }
        self.deliver(
            msg,
            ObservedConnection {
                connection,
                process,
                verdict,
                undecided,
            },
        )
    }

    /// Refuses a packet that only the count of refusals is to show.
    fn refuse_counted(&mut self, msg: Q::Msg) -> anyhow::Result<()> {
        record(&self.stats, Action::Deny);
        self.send_verdict(msg, NfqVerdict::Drop)
    }

    /// Answers a packet that has waited behind a question. An Allow has the
    /// holders of the socket searched for once more, and waits for that: a
    /// program that has been handed the socket since the search before the
    /// question would get the connection. The daemon may have refused the
    /// caller's next packet because of it already.
    pub(super) fn release_incoming(
        &mut self,
        packet: ParkedPacket<Q::Msg>,
        verdict: Verdict,
        undecided: Option<uuid::Uuid>,
    ) -> anyhow::Result<()> {
        let ParkedPacket {
            message,
            connection,
            process,
            flow,
            receiver,
        } = packet;
        if verdict.action != Action::Allow {
            return self.deliver_incoming(message, connection, process, verdict, undecided);
        }
        let socket = self.socket_of(&message, &connection);
        let Some(socket) = socket.filter(|now| self.still_receives(receiver.as_deref(), now))
        else {
            return self.drop_changed(message, &connection);
        };
        // A rule's Allow is judged again with the rest of the rules.
        let by_click = verdict.source == VerdictSource::UserPrompt;
        let search = Searching {
            message,
            connection,
            sockets: vec![socket],
            due: Instant::now() + SEARCH_TIME,
            since: Some(Instant::now()),
            answer: by_click.then_some((flow.program, verdict)),
        };
        self.look_for_programs(search, true)
    }

    /// The socket the kernel names for a packet at this moment.
    fn socket_of(&self, message: &Q::Msg, conn: &Connection) -> Option<SockInfo> {
        match self.net.receiver(conn, message.indev()) {
            Lookup::Found(socket) => Some(socket),
            _ => None,
        }
    }

    fn still_receives(&self, receiver: Option<&Receiver>, now: &SockInfo) -> bool {
        match (&self.inbound, receiver) {
            (Some(inbound), Some(receiver)) => inbound.holders.still_receives(receiver, now),
            _ => false,
        }
    }

    /// Drops a packet that does not go to the same programs any more, without
    /// a record. The caller's next one is judged afresh.
    fn drop_changed(&mut self, message: Q::Msg, conn: &Connection) -> anyhow::Result<()> {
        debug!(
            port = conn.dst_port,
            "the socket or its programs changed while the connection waited; dropping it"
        );
        self.drop_unrecorded(message)
    }

    /// Answers and records a packet whose programs have just been found. It
    /// may have waited for that.
    fn let_in(
        &mut self,
        packet: ParkedPacket<Q::Msg>,
        verdict: Verdict,
        recheck: Recheck,
    ) -> anyhow::Result<()> {
        let ParkedPacket {
            message,
            connection,
            process,
            receiver,
            ..
        } = packet;
        let now = match recheck {
            Recheck::ByPacket if verdict.action == Action::Allow => {
                self.socket_of(&message, &connection)
            }
            Recheck::Socket(socket) if verdict.action == Action::Allow => Some(socket),
            _ => return self.deliver_incoming(message, connection, process, verdict, None),
        };
        if !now.is_some_and(|now| self.still_receives(receiver.as_deref(), &now)) {
            return self.drop_changed(message, &connection);
        }
        // What is left from earlier verdicts says nothing about this one.
        let before = self.read_answers();
        self.apply_action(message, &connection, verdict.action)?;
        if self.read_answers().failed && before.were_all {
            // A reload of some ruleset has dropped it. Nobody got in.
            return Ok(());
        }
        if let VerdictSource::Rule(id) = verdict.source {
            self.engine.count_hit(id);
        }
        self.record_delivery(ObservedConnection {
            connection,
            process,
            verdict,
            undecided: None,
        });
        Ok(())
    }

    /// Reads what the kernel has said about verdicts. It answers one for a
    /// packet it no longer held before the verdict's system call returns,
    /// behind the packets already queued, which are kept for the loop.
    fn read_answers(&mut self) -> Answers {
        let mut stale = 0;
        let mut were_all = false;
        let Some(inbound) = &mut self.inbound else {
            return Answers::default();
        };
        for _ in 0..MAX_BACKLOG {
            match self.queue.recv() {
                Ok(msg) => inbound.backlog.push_back(msg),
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => stale += 1,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    // Any other error is one the loop will meet again.
                    were_all = e.kind() == std::io::ErrorKind::WouldBlock;
                    break;
                }
            }
        }
        for _ in 0..stale {
            self.note_stale_verdict();
        }
        Answers {
            failed: stale > 0,
            were_all,
        }
    }

    /// Makes the quiet period of "not now" last for as long as a process that
    /// held the socket at this moment. Returns those processes.
    pub(super) fn quiet_until_restart(
        &mut self,
        program: &ProgramKey,
        packets: &[ParkedPacket<Q::Msg>],
    ) -> Vec<(u32, u64)> {
        let receivers = packets.iter().filter_map(|packet| packet.receiver.as_ref());
        let mut processes: Vec<_> = receivers.flat_map(|r| r.processes()).collect();
        processes.sort_unstable();
        processes.dedup();
        self.quiet.outlast(program, processes.clone());
        processes
    }
}
