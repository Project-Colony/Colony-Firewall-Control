//! NFQUEUE intercept workers.
//!
//! Outgoing connections and incoming ones have a kernel queue each. A
//! dedicated blocking thread owns each queue exclusively and runs
//! [`Worker::run`]. What the second one does with a packet is in [`inbound`];
//! the rest of this page is about the first, and about what they share.
//! Neither hands a packet to the other: a verdict has to go back through the
//! socket the packet came from.
//!
//! Per-packet decision logic lives in the pure
//! [`handle_packet`] pipeline (parse -> self-DNS bypass -> process
//! attribution -> hostname attach -> rule evaluation), which is unit-tested
//! without root through the [`ProcessResolver`] / [`HostCache`] seams; the
//! loop wrapped around it -- prompt dedup, verdict fan-out, recv error
//! budget, shutdown -- is unit-tested through the [`PacketQueue`] seam.
//!
//! Prompting is asynchronous: packets awaiting a user verdict are parked in
//! the worker's `waiters` table while the rest of the datapath keeps
//! verdicting, so a single unanswered prompt no longer stalls every flow
//! behind it.
//!
//! A prompt stands for a program ([`ProgramKey`]), not for a destination:
//! every connection the program opens meanwhile waits behind the same prompt,
//! up to [`MAX_CONNECTIONS_PER_PROMPT`] of them; past that, extra ones are
//! refused rather than given a kernel queue slot (see [`overflow_refusal`]).
//! The prompt shows one flow, and an answer without a rule covers that flow
//! only ([`FlowKey`]). When the prompt ends, [`Worker::resolve_prompt`] has
//! the rules judge the rest, and what no rule decides is asked about again,
//! or passes while the firewall is paused, as a new connection would.
//!
//! Channel topology:
//!
//! ```text
//! worker --PromptRequest (tokio mpsc)--> prompt router (async)
//! worker <--RouterMessage (std mpsc)---- prompt router
//! worker --Refused (tokio mpsc)--------> blocked programs list
//! ```
//!
//! # Recv mode, and why the worker never parks indefinitely
//!
//! The queue is kept in NONBLOCKING mode for the worker's whole life and
//! every idle iteration waits at most [`RECV_POLL_INTERVAL`] on the verdict
//! channel. That is a deliberate change from the earlier design, where an
//! idle worker parked in a blocking kernel `recv()`:
//!
//! - A thread parked in a blocking `recv()` cannot be woken from outside.
//!   `nfq` kept the netlink socket's descriptor private when this was
//!   written, so the queue could neither be `poll()`ed with a timeout nor
//!   shut down; and closing a descriptor another thread is blocked on is
//!   unsound anyway (the number is free for reuse the moment it is closed).
//! - A worker that cannot be woken never observes [`Worker::stop`], never
//!   returns, and tokio's blocking pool then refuses to shut down -- which
//!   is precisely the 90-second `TimeoutStopSec` hang on every daemon stop
//!   that this replaces.
//!
//! The price is that while the worker is idle the first packet of an
//! intercepted flow waits in the kernel queue for the rest of the current
//! beat, and that the idle worker wakes at that cadence.
//!
//! "Mean: half of one interval" is what this comment used to claim, and it
//! is only true of arrivals that are independent of the beat. A client that
//! connects in series is not: each connect lands just after the worker
//! observed an empty queue and committed to a fresh wait, so it pays close
//! to a whole interval, every time. Measured in `scripts/vm-bench` by
//! building this file with the constant at 200 us and running both daemons
//! in one guest - 4.90 ms of 5.67 at 300 flows, 5.24 ms of 7.61 at 3000 -
//! rather than inferred from the shape of a distribution, which is how this
//! path has been misread before.
//!
//! It remains a far better trade than a minute and a half on every restart.
//! Every intercepted flow pays it, including one from a process a lasting
//! rule allows: Fast Allow, which kept such processes out of the queue, has
//! been off since 0.7.0 and is gone. `nfq` exposes the netlink fd now, so the
//! idle wait can move to a `poll()` on it: that buys back the added latency
//! *and* keeps the bounded stop.

use crate::blocked::{BlockedSink, Refused};
use crate::config::NfqConfig;
use crate::confinement;
use crate::decision::{Decision, Engine};
use crate::dns::DnsCache;
use crate::inbound::inbound_queue;
use crate::ipc::EventSink;
use crate::packet;
use crate::process_resolve;
use crate::prompts::Census;
use crate::question::{socket_tuple, FlowKey, ProgramKey, SocketTuple, Waiting};
use crate::quiet::{Cause, QuietTable};
use crate::receivers::{Receiver as SocketReceiver, Receivers};
use crate::reject::Rejecter;
use crate::stats::Stats;
use anyhow::Context as _;
use cfc_core::{Action, Connection, Direction, Process, Protocol, Verdict, VerdictSource};
use cfc_proto::v1::BlockedReason;
use nfq::{Message, Queue, Verdict as NfqVerdict};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, trace, warn};

mod inbound;

pub use inbound::InboundSide;

/// Room for the packets the kernel has queued and the worker has not read.
/// The default holds 221 of them, whatever `queue_max_len` says, and the rest
/// were lost.
const RECEIVE_BUFFER: usize = 8 * 1024 * 1024;

/// Consecutive hard `recv` errors tolerated before the worker gives up and
/// the daemon exits non-zero. Only a received packet resets the count.
const MAX_CONSECUTIVE_RECV_ERRORS: u32 = 100;

/// How often a stale verdict ack is logged at info: the first one, then every
/// this many. See [`Worker::note_stale_verdict`].
const STALE_VERDICT_LOG_EVERY: u64 = 256;

/// Backoff after a hard `recv` error, so a permanently broken socket drains
/// the error budget over ~25s instead of spinning a core.
const RECV_ERROR_BACKOFF: Duration = Duration::from_millis(250);

/// How long an idle iteration waits on the verdict channel before trying
/// the queue again. Bounds both the worker's shutdown latency and the extra
/// latency an intercepted packet can pick up; see the module docs.
const RECV_POLL_INTERVAL: Duration = Duration::from_millis(5);

/// How many prompts may be waiting for an answer at once.
///
/// Not a UI limit, and not a memory limit on its own: a prompt holds up to
/// [`MAX_CONNECTIONS_PER_PROMPT`] connections, so [`MAX_PARKED_PACKETS`] is
/// what bounds the packets.
const MAX_PARKED_PROMPTS: usize = 512;

/// How many distinct connections one prompt may hold parked, the shown one
/// included.
///
/// Counted in connections (5-tuples) and not in packets: a browser restoring
/// its session opens a few dozen at once and resends the QUIC packets nobody
/// answers, and four packets per destination would use the room of sixteen
/// real connections. How many packets each one may hold is
/// [`packets_per_connection`].
const MAX_CONNECTIONS_PER_PROMPT: usize = 64;

/// How many packets may be parked at once, over all prompts, and how many of
/// them for one owner uid.
///
/// The scarce resource is the kernel queue: an enqueued packet keeps one of
/// the `queue_max_len` slots (4096 by default, set at bind time in [`spawn`])
/// until its verdict. Without a bound, one unanswered prompt over a chatty
/// flow - unreplied UDP is conntrack-NEW on every datagram, so each one is
/// queued - filled the whole queue inside a single prompt timeout, and the
/// kernel then dropped every ct-state-new packet machine-wide, inbound
/// included. Half the default queue is left for live packets. Every parked
/// packet also pins the 68 KiB buffer it arrived in, so 2048 of them are
/// ~136 MB of worst-case residency inside the packet worker. A quarter per
/// uid keeps one user's programs from using it all up.
const MAX_PARKED_PACKETS: usize = 2048;
const MAX_PARKED_PACKETS_PER_UID: usize = MAX_PARKED_PACKETS / 4;

/// How much one worker may hold. Each has its own, so that a user whose
/// programs strangers call all day can still answer about their own.
#[derive(Debug, Clone, Copy)]
struct Caps {
    prompts: usize,
    prompts_per_uid: usize,
    connections_per_prompt: usize,
    packets: usize,
    packets_per_uid: usize,
}

const OUTBOUND_CAPS: Caps = Caps {
    prompts: MAX_PARKED_PROMPTS,
    prompts_per_uid: MAX_PARKED_PROMPTS_PER_UID,
    connections_per_prompt: MAX_CONNECTIONS_PER_PROMPT,
    packets: MAX_PARKED_PACKETS,
    packets_per_uid: MAX_PARKED_PACKETS_PER_UID,
};

/// How many packets of one connection are held. A further one (a retransmit)
/// takes the place of the oldest, which is dropped. Two for UDP, where one
/// socket's packets are not copies of each other: glibc sends its A and AAAA
/// queries from the same port.
fn packets_per_connection(protocol: Protocol) -> usize {
    if protocol == Protocol::Udp {
        2
    } else {
        1
    }
}

/// Added to the time a changed image still needs to settle, for a wall clock
/// that is slewed while a packet waits for it.
const SETTLE_MARGIN: Duration = Duration::from_millis(10);

/// How many of the [`MAX_PARKED_PROMPTS`] one owner uid may hold.
///
/// Without a share, one user's flood (a scan, a torrent client, a loop over
/// distinct ports) filled the whole backlog, and every other user's new
/// flows were refused without a prompt until those prompts timed out. A
/// quarter keeps one uid from silencing the others while leaving a single
/// desktop user far more open prompts than anyone answers. Flows with no
/// known uid share one bucket.
const MAX_PARKED_PROMPTS_PER_UID: usize = MAX_PARKED_PROMPTS / 4;

/// Connections refused past a prompt's caps that are remembered, so that a
/// retransmit is not counted on the prompt as one more connection. Past the
/// cap the oldest is forgotten, and its next retransmit counts again.
const COUNTED_CAP: usize = 1024;
const COUNTED_TTL: Duration = Duration::from_secs(120);

/// For how long the copies of a connection that the user has refused are
/// refused without a question. The last copy of a SYN leaves Linux 67 s after
/// the first, and macOS gives a connect 75 s. Past the cap the oldest is
/// forgotten, and its next copy asks again.
const REFUSED_TTL: Duration = Duration::from_secs(75);
const REFUSED_CAP: usize = 1024;

/// The verdict for a packet that cannot park while a prompt may be on
/// screen: a prompt or a uid at its cap, the backlog at its cap, or a router
/// whose channel is full.
///
/// Always Deny, never the configured policy. `no_ui_action` answers "nobody
/// can be asked" and `timeout_action` answers "nobody answered", and an
/// operator may set either to Allow. Neither is true here: a user may be
/// looking at the prompt for this very flow, and an Allow here would let a
/// program's fifth parallel connection through before the user answered for
/// the first four.
fn overflow_refusal() -> Verdict {
    Verdict::from_policy(Action::Deny)
}

/// How long a fileless socket's 5-tuple whose owner the search did not find
/// is not searched again. Covers a SYN's retransmits (1, 3, 7, 15 and 31 s
/// after it) and kernel WireGuard's handshake retries every 5 s.
const UNOWNED_TTL: Duration = Duration::from_secs(60);
const UNOWNED_CAP: usize = 1024;

/// How often a connection may wait for its next packet because the search for
/// its program ran out of time. TCP sends the first packet again after 1, 3
/// and 7 seconds, so the fourth one is judged in any case.
pub(crate) const PUT_OFF_TIMES: u8 = 3;
const PUT_OFF_TTL: Duration = Duration::from_secs(30);
const PUT_OFF_CAP: usize = 1024;

/// `NF_INET_LOCAL_IN` - a packet addressed to this machine.
const NF_INET_LOCAL_IN: u8 = 1;
/// `NF_INET_LOCAL_OUT` - a packet this machine is sending.
const NF_INET_LOCAL_OUT: u8 = 3;

/// Which way a packet is going, from the hook that queued it.
///
/// Only `LOCAL_OUT` is outbound; everything else is treated as inbound. That
/// asymmetry is the fail-closed direction, and it is worth being explicit
/// about why, because the obvious reading is backwards: inbound is the
/// *stricter* policy here, not the looser one. An outbound flow can prompt the
/// user and can be allowed by an outbound rule. A packet on this queue that is
/// not outbound does neither: it matches an inbound rule or it takes
/// `inbound_action`, which cannot be Allow. So an unexpected hook (someone
/// added a `forward` rule by hand) lands on default-deny rather than on the
/// path that can end in Allow.
///
/// This cannot black-hole ordinary traffic by mistake: the hook number comes
/// from `nfqnl_msg_packet_hdr`, which the kernel sends with every packet and
/// which nfq asserts is present before handing us a message. It is never a
/// zero default, so locally-generated packets are always hook 3 and always
/// read as outbound.
fn direction_for_hook(hook: u8) -> Direction {
    match hook {
        NF_INET_LOCAL_OUT => Direction::Outbound,
        NF_INET_LOCAL_IN => Direction::Inbound,
        // Not one of the two local hooks, so not something the shipped
        // ruleset produces. Same answer as LOCAL_IN, different reason: this
        // arm is the fail-closed default, not a classification.
        _ => Direction::Inbound,
    }
}

/// Coarse wall-clock unix milliseconds for the watchdog stamps. Only
/// differences are compared, so occasional NTP steps are harmless at the
/// minute-scale staleness threshold.
pub fn unix_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

pub type PromptTx = mpsc::Sender<PromptRequest>;

/// Sender half of the verdict back-channel (async prompt router -> worker
/// thread). std mpsc: unbounded, so `send` never blocks an async task.
pub type VerdictTx = Sender<RouterMessage>;
/// Receiver half of the verdict back-channel, owned by the worker thread.
pub type VerdictRx = Receiver<RouterMessage>;

pub use crate::question::{PromptOutcome, PromptRequest, RouterMessage};

/// Observed connection (post-decision) broadcast to the live feed.
#[derive(Debug, Clone)]
pub struct ObservedConnection {
    pub connection: Connection,
    pub process: Process,
    pub verdict: Verdict,
    /// The rule that could not be decided for this flow, when that is why it
    /// was prompted. See [`Decision::NeedsPrompt`].
    pub undecided: Option<uuid::Uuid>,
}

impl ObservedConnection {
    /// The rule recorded with this flow: the one that answered, or else the
    /// one that could not be decided. A rule id with a source other than
    /// `rule` therefore means "this rule could not be decided".
    pub fn rule_id(&self) -> Option<uuid::Uuid> {
        match self.verdict.source {
            cfc_core::VerdictSource::Rule(id) => Some(id),
            _ => self.undecided,
        }
    }

    fn caller(&self) -> Option<String> {
        let conn = &self.connection;
        (conn.direction == Direction::Inbound).then(|| format!("{}:{}", conn.src_ip, conn.src_port))
    }
}

/// The "connection blocked" journal line for one refusal, at `$level`.
macro_rules! refusal_line {
    ($level:ident, $obs:expr) => {
        $level!(
            action = ?$obs.verdict.action,
            source = crate::convert::verdict_source_db_str(&$obs.verdict.source),
            exe = ?$obs.process.exe,
            pid = $obs.process.pid,
            uid = ?$obs.process.uid,
            // Who called, for an incoming connection. Its destination is us.
            src = $obs.caller(),
            dst = %format_args!("{}:{}", $obs.connection.dst_ip, $obs.connection.dst_port),
            undecided_rule = ?$obs.undecided,
            "connection blocked"
        )
    };
}

/// "connection blocked" lines written at info per [`REFUSAL_LOG_WINDOW`], for
/// outgoing connections.
///
/// Each line is a synchronous write to journald from a datapath thread, and a
/// local loop against a Deny rule chooses how many there are. Past the budget
/// a refusal is logged at debug and counted, and one summary line per window
/// says how many. 20 a second is about 600 per 30 s, far under journald's
/// default per-unit limit of 10000, so a flood can no longer push the
/// control-plane audit lines ("rule upserted", "authorized") out of the
/// journal. Every refusal is still queued for the event log; rows a full
/// queue could not take are counted in EventSink's own "events were not
/// persisted" warning.
const REFUSAL_LINES_PER_WINDOW: u32 = 20;
const REFUSAL_LOG_WINDOW: Duration = Duration::from_secs(1);

/// Refused incoming connections recorded per [`REFUSAL_LOG_WINDOW`], each with
/// its journal line, its event row and its entry in the live feed. Other
/// machines choose how many there are, and the event log and the live feed are
/// shared with outgoing connections. Past the budget one is only counted.
const INCOMING_REFUSED_PER_WINDOW: u32 = 20;

/// The same for incoming connections that were let in. Never shared with the
/// refused ones, so that a scan cannot hide who got in.
const INCOMING_ALLOWED_PER_WINDOW: u32 = 200;

/// Records of one kind in the current window.
#[derive(Debug)]
struct Budget {
    per_window: u32,
    used: u32,
    left_out: u64,
}

impl Budget {
    fn new(per_window: u32) -> Self {
        Self {
            per_window,
            used: 0,
            left_out: 0,
        }
    }

    fn admit(&mut self) -> bool {
        let fits = self.used < self.per_window;
        if fits {
            self.used += 1;
        } else {
            self.left_out += 1;
        }
        fits
    }

    /// Starts a new window. Returns how many the last one left out.
    fn renew(&mut self) -> u64 {
        self.used = 0;
        std::mem::take(&mut self.left_out)
    }
}

/// What one window left out.
#[derive(Debug, Default, PartialEq, Eq)]
struct LeftOut {
    outgoing: u64,
    incoming_refused: u64,
    incoming_allowed: u64,
    /// Connections that waited for their next packet; see [`PUT_OFF_TIMES`].
    put_off: u64,
}

/// The worker's budgets for what it writes about connections; see
/// [`REFUSAL_LINES_PER_WINDOW`] and [`INCOMING_REFUSED_PER_WINDOW`]. Owned by
/// the worker thread, so no lock.
#[derive(Debug)]
struct RefusalLog {
    window_start: Instant,
    outgoing: Budget,
    incoming_refused: Budget,
    incoming_allowed: Budget,
    put_off: u64,
}

impl RefusalLog {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            outgoing: Budget::new(REFUSAL_LINES_PER_WINDOW),
            incoming_refused: Budget::new(INCOMING_REFUSED_PER_WINDOW),
            incoming_allowed: Budget::new(INCOMING_ALLOWED_PER_WINDOW),
            put_off: 0,
        }
    }

    /// Whether this refusal of an outgoing connection gets its own info line.
    fn admit(&mut self, now: Instant) -> bool {
        self.roll(now);
        self.outgoing.admit()
    }

    /// Whether this incoming connection is recorded at all.
    fn admit_incoming(&mut self, action: Action, now: Instant) -> bool {
        self.roll(now);
        match action {
            Action::Allow => self.incoming_allowed.admit(),
            Action::Deny | Action::Reject => self.incoming_refused.admit(),
        }
    }

    /// Closes the window once it has run its length, writing a summary line
    /// for each direction if anything was held back. Returns how many were.
    /// Called on every loop turn too, so the summary comes out when a flood
    /// stops.
    fn roll(&mut self, now: Instant) -> LeftOut {
        if now.saturating_duration_since(self.window_start) < REFUSAL_LOG_WINDOW {
            return LeftOut::default();
        }
        self.window_start = now;
        let left = LeftOut {
            outgoing: self.outgoing.renew(),
            incoming_refused: self.incoming_refused.renew(),
            incoming_allowed: self.incoming_allowed.renew(),
            put_off: std::mem::take(&mut self.put_off),
        };
        if left.outgoing > 0 {
            info!(
                suppressed = left.outgoing,
                "connection blocked: {} more refused packets were counted but not logged one by one (journal budget); each was queued for the event log, and rows the queue could not take are reported as \"events were not persisted\"",
                left.outgoing
            );
        }
        if left.incoming_refused + left.incoming_allowed > 0 {
            info!(
                refused = left.incoming_refused,
                allowed = left.incoming_allowed,
                "incoming connections: {} more refused and {} more allowed packets were counted, with no line here, in the event log or in the live feed",
                left.incoming_refused,
                left.incoming_allowed
            );
        }
        if left.put_off > 0 {
            info!(
                connections = left.put_off,
                "{} connections started late: finding their program took longer than one packet \
                 may wait, so the search went on when the packet came again. That happens on a \
                 computer with very many processes or open files, mostly when the eBPF programs \
                 are not loaded",
                left.put_off
            );
        }
        left
    }
}

fn prompt_session_seed() -> u64 {
    uuid::Uuid::new_v4().as_u128() as u64 & (u64::MAX >> 1)
}

/// One packet taken off the queue, as the worker needs to see it.
///
/// Deliberately borrow-based: `payload` hands back the buffer the message
/// already owns, so the datapath never copies packet bytes.
trait PacketMessage {
    fn payload(&self) -> &[u8];
    /// Socket owner from NFQA_UID, when the kernel reported it.
    fn uid(&self) -> Option<u32>;
    /// Socket group from NFQA_GID, when the kernel reported it.
    fn gid(&self) -> Option<u32>;
    /// Which netfilter hook queued this packet, as `NF_INET_*`.
    ///
    /// The kernel tells us, so the daemon does not have to guess from the
    /// addresses - and guessing would be wrong on a multi-homed or routed
    /// host. This is what makes one queue able to serve both chains.
    fn hook(&self) -> u8;
    /// Kernel output interface index; zero means it was not reported.
    fn outdev(&self) -> u32;
    /// Kernel input interface index; zero means it was not reported.
    fn indev(&self) -> u32;
    fn set_verdict(&mut self, verdict: NfqVerdict);
}

/// The worker's view of the kernel queue.
///
/// Implemented for [`nfq::Queue`] as a pure forwarding impl with no
/// behaviour of its own, and by a scripted fake in the tests -- which is
/// what makes [`Worker::run`], the prompt-dedup state machine and the recv
/// error budget testable without root or a live NFQUEUE.
trait PacketQueue {
    type Msg: PacketMessage;

    /// `true` puts the queue in nonblocking mode: `recv` then reports
    /// [`std::io::ErrorKind::WouldBlock`] instead of parking when the queue
    /// is empty.
    fn set_nonblocking(&mut self, nonblocking: bool);
    fn recv(&mut self) -> std::io::Result<Self::Msg>;
    /// Hands the message's verdict back to the kernel, consuming it.
    fn verdict(&mut self, msg: Self::Msg) -> std::io::Result<()>;
}

impl PacketMessage for Message {
    fn payload(&self) -> &[u8] {
        self.get_payload()
    }

    fn uid(&self) -> Option<u32> {
        self.get_uid()
    }

    fn gid(&self) -> Option<u32> {
        self.get_gid()
    }

    fn hook(&self) -> u8 {
        self.get_hook()
    }

    fn outdev(&self) -> u32 {
        self.get_outdev()
    }

    fn indev(&self) -> u32 {
        self.get_indev()
    }

    fn set_verdict(&mut self, verdict: NfqVerdict) {
        Message::set_verdict(self, verdict);
    }
}

impl PacketQueue for Queue {
    type Msg = Message;

    fn set_nonblocking(&mut self, nonblocking: bool) {
        Queue::set_nonblocking(self, nonblocking);
    }

    fn recv(&mut self) -> std::io::Result<Message> {
        Queue::recv(self)
    }

    fn verdict(&mut self, msg: Message) -> std::io::Result<()> {
        Queue::verdict(self, msg)
    }
}

/// What [`spawn`] hands back to `main`.
pub struct NfqHandles {
    /// Resolves when the first worker leaves its loop: `Ok` on a requested
    /// stop, `Err` once a recv error budget is exhausted. One dead worker is
    /// a dead daemon: the kernel would go on sending packets to it.
    pub task: JoinHandle<anyhow::Result<()>>,
    /// Watchdog liveness of the workers, for main's WATCHDOG=1 heartbeat task.
    pub activity: Activity,
    /// Whether incoming connections have a queue of their own.
    pub inbound: InboundSide,
    /// Shutdown request, observed by every worker at the top of every loop
    /// iteration.
    stop: Arc<AtomicBool>,
    /// Closed once no worker has a queue any more. Nothing is ever sent.
    running: mpsc::Receiver<Infallible>,
}

/// When each worker last turned its loop (see [`Worker::last_activity`]). One
/// stamp each: a shared one would let the live worker hide a stuck one.
#[derive(Debug, Clone)]
pub struct Activity(Vec<Arc<AtomicI64>>);

impl Activity {
    /// The stamp of the worker that has not turned for the longest time, in
    /// unix milliseconds.
    pub fn oldest(&self) -> i64 {
        let stamps = self.0.iter().map(|stamp| stamp.load(Ordering::Relaxed));
        stamps.min().unwrap_or_else(unix_ms)
    }
}

/// A worker's ends of the channels to the prompt router. Each worker has its
/// own, so that a flood of incoming connections fills none that outgoing ones
/// need.
pub struct RouterEnds {
    pub prompts: PromptTx,
    pub verdicts: VerdictRx,
    /// Where refusals no rule decided are reported.
    pub blocked: BlockedSink,
}

impl NfqHandles {
    /// Handles for a daemon that never bound a queue (`--dry-run`): the
    /// caller supplies whatever task stands in for the datapath, and the
    /// liveness stamp is fixed at startup (main skips the staleness check
    /// entirely in dry-run mode).
    pub fn inert(task: JoinHandle<anyhow::Result<()>>) -> Self {
        Self {
            task,
            activity: Activity(Vec::new()),
            inbound: InboundSide::none("no queue is bound (--dry-run)"),
            stop: Arc::new(AtomicBool::new(false)),
            running: mpsc::channel(1).1,
        }
    }

    /// Asks the workers to leave their loops, and waits until each has closed
    /// its queue and lets nothing in any more. Each notices within one
    /// [`RECV_POLL_INTERVAL`] plus whatever packet it is mid-way through. The
    /// request stands when the caller stops waiting.
    ///
    /// `Relaxed` is enough: the flag carries no data, and the only thing
    /// that must happen-before anything is the worker's own return.
    pub async fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.running.recv().await;
    }
}

/// A netlink socket for one queue, with room for a burst.
///
/// One socket per queue: two queues on one share its buffer, and a flood of
/// incoming packets then loses outgoing ones.
fn open_queue() -> std::io::Result<Queue> {
    use nix::sys::socket::{setsockopt, sockopt};
    let queue = Queue::open()?;
    if let Err(e) = setsockopt(&queue, sockopt::RcvBufForce, &RECEIVE_BUFFER) {
        warn!(
            "enlarging the NFQUEUE receive buffer failed, a burst of connections can be lost: {e}"
        );
    }
    Ok(queue)
}

/// Sets up a queue that has just been bound. Returns whether the kernel
/// reports socket owners.
///
/// Best-effort: older kernels reject some of these config messages, which is
/// no reason not to filter at all.
fn tune_queue(queue: &mut Queue, queue_num: u16, max_len: u32) -> bool {
    if let Err(e) = queue.set_queue_max_len(queue_num, max_len) {
        warn!(
            len = max_len,
            "setting NFQUEUE max length failed (older kernel?): {e}"
        );
    }
    // Fail-closed, always: config refuses `fail_open = true` at load, and
    // this asks the kernel for the same thing whatever `cfg` holds.
    if let Err(e) = queue.set_fail_open(queue_num, false) {
        warn!("clearing NFQUEUE fail-open failed (older kernel?): {e}");
    }
    // Recorded, not only logged: once the kernel reports socket owners, a
    // packet without one comes from a socket that has no file, and a failed
    // owner search for it is not repeated (see `handle_packet`).
    match queue.set_recv_uid_gid(queue_num, true) {
        Ok(()) => true,
        Err(e) => {
            warn!("enabling NFQUEUE uid/gid reporting failed (older kernel?): {e}");
            false
        }
    }
}

/// The queue for incoming connections and the search for the programs they
/// reach. Failing is not fatal: the kernel's rules then keep sending
/// everything to the first queue.
///
/// Nothing slow comes after the bind. Until the kernel has been told to copy
/// packets, which [`Queue::bind`] does right away, it drops what arrives.
fn open_inbound(queue_num: u16, max_len: u32) -> Result<(Queue, Arc<Receivers>), String> {
    let receivers = Receivers::spawn()
        .map_err(|e| format!("the search for listening programs did not start: {e}"))?;
    let open = || {
        let mut queue = open_queue()?;
        queue.bind(queue_num)?;
        tune_queue(&mut queue, queue_num, max_len);
        Ok(queue)
    };
    open()
        .map(|queue| (queue, Arc::new(receivers)))
        .map_err(|e: std::io::Error| format!("queue {queue_num} could not be bound: {e}"))
}

/// Binds the queues and starts a worker thread for each.
#[allow(clippy::too_many_arguments)] // shared daemon handles; no new runtime wrapper
pub fn spawn(
    cfg: &NfqConfig,
    engine: Engine,
    outbound: RouterEnds,
    inbound: RouterEnds,
    observed_tx: broadcast::Sender<ObservedConnection>,
    stats: Stats,
    events: EventSink,
    dns_cache: DnsCache,
    census: Arc<Census>,
) -> anyhow::Result<NfqHandles> {
    // Interface metadata, rather than destination addresses, includes every
    // local host address routed over lo. A missing index cannot grant access.
    // SAFETY: the C string is terminated and valid for this read-only query.
    let loopback_ifindex = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    anyhow::ensure!(
        loopback_ifindex != 0,
        "resolving loopback output interface: {}",
        std::io::Error::last_os_error()
    );
    let queue_num = cfg.queue_num;
    info!(queue_num, "opening NFQUEUE");

    let mut queue = match open_queue() {
        Ok(q) => q,
        Err(e) => {
            error!("failed to open NFQUEUE socket: {e}");
            error!("hint: NFQUEUE needs CAP_NET_ADMIN. Run as root or via the");
            error!("hint: bundled colony-firewalld.service systemd unit. If both");
            error!("hint: are in place, check that the nfnetlink_queue kernel");
            error!("hint: module is loaded:  modprobe nfnetlink_queue");
            error!("hint: to test the gRPC/UI surface without root, use --dry-run");
            return Err(anyhow::Error::from(e).context("opening NFQUEUE socket"));
        }
    };
    if let Err(e) = queue.bind(queue_num) {
        error!(queue_num, "failed to bind NFQUEUE {queue_num}: {e}");
        error!("hint: another process may already own this queue number.");
        error!("hint: list owners with:  ss -f netlink | grep nfqueue");
        error!("hint: or pick a different number in /etc/colony-firewall/daemon.toml");
        error!("hint: under [nfqueue] queue_num = N, and update the matching nft rule.");
        return Err(anyhow::Error::from(e).context(format!("binding NFQUEUE {queue_num}")));
    }

    let uid_reported = tune_queue(&mut queue, queue_num, cfg.queue_max_len);
    info!(
        queue_num,
        queue_max_len = cfg.queue_max_len,
        "NFQUEUE bound, entering recv loop"
    );

    let stop = Arc::new(AtomicBool::new(false));
    // One counter: an id names one question, whichever worker asks it.
    let next_prompt_id = Arc::new(AtomicU64::new(prompt_session_seed()));
    let worker = |queue, uid_reported, ends: RouterEnds, inbound: Option<_>| Worker {
        queue,
        loopback_ifindex,
        uid_reported,
        engine: engine.clone(),
        // Opened once here (never per packet) so a missing CAP_NET_RAW is
        // reported at startup; see [`Rejecter`].
        rejecter: Rejecter::open(),
        prompt_tx: ends.prompts,
        verdict_rx: ends.verdicts,
        observed_tx: observed_tx.clone(),
        stats: stats.clone(),
        events: events.clone(),
        dns: Box::new(dns_cache.clone()),
        resolver: Box::new(ProcfsResolver::default()),
        net: Box::new(inbound::System),
        waiters: HashMap::new(),
        pending_programs: HashMap::new(),
        settling: Vec::new(),
        counted: process_resolve::TtlCache::new(COUNTED_TTL, COUNTED_CAP),
        refused: process_resolve::TtlCache::new(REFUSED_TTL, REFUSED_CAP),
        quiet: QuietTable::default(),
        census: census.clone(),
        blocked: ends.blocked,
        next_prompt_id: next_prompt_id.clone(),
        verdict_channel_open: true,
        tuning: Tuning::default(),
        stale_verdicts: 0,
        refusal_log: RefusalLog::new(Instant::now()),
        unowned: unowned_cache(),
        put_off: put_off_cache(),
        stop: stop.clone(),
        last_activity: Arc::new(AtomicI64::new(unix_ms())),
        caps: match inbound {
            Some(_) => inbound::CAPS,
            None => OUTBOUND_CAPS,
        },
        inbound,
    };

    let mut workers = vec![worker(queue, uid_reported, outbound, None)];
    let inbound_num = inbound_queue(queue_num);
    let inbound = match open_inbound(inbound_num, cfg.queue_max_len) {
        Ok((queue, receivers)) => {
            let searcher = inbound::Searcher::new(receivers.clone());
            let side = inbound::Inbound::new(searcher);
            // The kernel names no socket owner for a new incoming packet.
            workers.push(worker(queue, false, inbound, Some(side)));
            info!(
                queue_num = inbound_num,
                "NFQUEUE bound for incoming connections"
            );
            InboundSide {
                queue: Ok(inbound_num),
                receivers: Some(receivers),
            }
        }
        Err(why) => {
            warn!("nobody will be asked about incoming connections, only rules let them in: {why}");
            InboundSide::none(why)
        }
    };

    let activity = Activity(workers.iter().map(|w| w.last_activity.clone()).collect());
    let (token, running) = mpsc::channel(1);
    Ok(NfqHandles {
        task: tokio::spawn(run_workers(workers, token)),
        activity,
        inbound,
        stop,
        running,
    })
}

/// Runs each worker on a thread of its own until the first one ends. Each has
/// a copy of `token` for as long as it has its queue.
async fn run_workers<Q>(
    workers: Vec<Worker<Q>>,
    token: mpsc::Sender<Infallible>,
) -> anyhow::Result<()>
where
    Q: PacketQueue + Send + 'static,
    Q::Msg: Send,
{
    let mut running = tokio::task::JoinSet::new();
    for worker in workers {
        let token = token.clone();
        running.spawn_blocking(move || {
            let ended = worker.run();
            drop(token);
            ended
        });
    }
    drop(token);
    match running.join_next().await {
        Some(Ok(result)) => result,
        Some(Err(e)) => Err(anyhow::anyhow!("NFQUEUE blocking task panicked: {e}")),
        None => Ok(()),
    }
}

/// Per-prompt bookkeeping on the worker thread.
struct PendingPrompt<M> {
    program: ProgramKey,
    /// The flow the prompt shows, which an answer without a rule covers.
    shown: FlowKey,
    /// Current closed policy is checked separately for every parked packet.
    /// Empty only while an answer whose rule waits on a password has already
    /// released the shown flow.
    packets: Vec<ParkedPacket<M>>,
    /// Applied if the router disappears before answering. Never an Allow when
    /// the packets already waited behind an earlier prompt.
    fallback: Verdict,
    /// What the router shows about everything waiting here.
    waiting: Arc<Waiting>,
}

struct ParkedPacket<M> {
    message: M,
    connection: Connection,
    process: Process,
    flow: FlowKey,
    /// Who holds the socket the packet is for. Of incoming ones only.
    receiver: Option<Arc<SocketReceiver>>,
}

impl<M> ParkedPacket<M> {
    /// Another process that has the port next is not the one that was refused.
    fn connection_of_process(&self) -> (FlowKey, SocketTuple) {
        (self.flow.clone(), socket_tuple(&self.connection))
    }
}

/// A packet no rule decides, from a program whose file has just changed; see
/// [`Worker::hold`].
struct SettlingPacket<M> {
    packet: ParkedPacket<M>,
    owner: process_resolve::SocketOwner,
    unsettled: process_resolve::Unsettled,
    due: Instant,
}

/// Loop timings. Constant in production; the tests shrink them so that
/// draining a hundred-error budget or waiting out a poll cadence costs no
/// wall-clock.
#[derive(Debug, Clone, Copy)]
struct Tuning {
    poll_interval: Duration,
    error_backoff: Duration,
    max_consecutive_recv_errors: u32,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            poll_interval: RECV_POLL_INTERVAL,
            error_backoff: RECV_ERROR_BACKOFF,
            max_consecutive_recv_errors: MAX_CONSECUTIVE_RECV_ERRORS,
        }
    }
}

/// State owned by the NFQUEUE worker thread.
///
/// Invariants:
///
/// - `waiters.len()` == number of outstanding prompts. An entry leaves only
///   through [`Worker::resolve_prompt`], which answers or re-parks every
///   packet it holds.
/// - `pending_programs` and `waiters` form a bijection: each waiter's
///   `program` maps back to its prompt id and vice versa. Both entries are
///   created together in [`Worker::open_prompt`] and removed together in
///   [`Worker::resolve_prompt`]. A violation is repaired and logged, never
///   panicked on: this state machine runs *on* the datapath.
/// - The queue socket is nonblocking for the worker's whole life, so no
///   iteration can park for longer than `tuning.poll_interval` and the
///   stop flag is always observed within that bound (see the module docs
///   for why the earlier blocking-when-idle mode had to go).
struct Worker<Q: PacketQueue> {
    queue: Q,
    loopback_ifindex: u32,
    /// The kernel accepted NFQA_CFG_F_UID_GID at bind time, so NFQA_UID is
    /// absent only for a socket with no file. See [`PacketMeta::uid_reported`].
    uid_reported: bool,
    engine: Engine,
    /// Injects the TCP RST / ICMP port-unreachable that makes
    /// [`Action::Reject`] differ from [`Action::Deny`]. Inert (drop-only)
    /// when raw sockets are unavailable.
    rejecter: Rejecter,
    prompt_tx: PromptTx,
    verdict_rx: VerdictRx,
    observed_tx: broadcast::Sender<ObservedConnection>,
    stats: Stats,
    /// Refusal rows go here, after the verdict; see [`Worker::deliver`].
    events: EventSink,
    /// Reverse-DNS / self-identification seam; [`DnsCache`] in production.
    dns: Box<dyn HostCache + Send>,
    /// Process attribution seam; [`ProcfsResolver`] in production.
    resolver: Box<dyn ProcessResolver + Send>,
    /// Sockets and interfaces seam; [`inbound::System`] in production.
    net: Box<dyn inbound::Network + Send>,
    waiters: HashMap<u64, PendingPrompt<Q::Msg>>,
    pending_programs: HashMap<ProgramKey, u64>,
    /// Packets to ask about once their program can be identified, oldest
    /// first. Each waits once, for about 2 s at most.
    settling: Vec<SettlingPacket<Q::Msg>>,
    /// Connections already counted on a prompt that could not hold them.
    counted: process_resolve::TtlCache<(u64, SocketTuple), ()>,
    /// Connections the user has refused and that no rule or quiet period
    /// covers, with the answer. Each asked again a second later.
    refused: process_resolve::TtlCache<(FlowKey, SocketTuple), Action>,
    /// Programs refused without a question for a while.
    quiet: QuietTable,
    /// Who is listening for prompts, shared with the router.
    census: Arc<Census>,
    /// Where refusals no rule decided are reported.
    blocked: BlockedSink,
    /// Shared by the workers.
    next_prompt_id: Arc<AtomicU64>,
    /// Cleared once the router hangs up. The idle path must stop calling
    /// `recv_timeout` after that: a disconnected channel returns instantly,
    /// which would turn the idle wait into a busy loop.
    verdict_channel_open: bool,
    tuning: Tuning,
    /// Verdicts the kernel answered with ENOENT; see
    /// [`Worker::note_stale_verdict`].
    stale_verdicts: u64,
    refusal_log: RefusalLog,
    /// Fileless sockets whose owner was not found; see [`handle_packet`].
    unowned: std::cell::RefCell<process_resolve::TtlCache<SocketTuple, ()>>,
    /// See [`PUT_OFF_TIMES`].
    put_off: std::cell::RefCell<process_resolve::TtlCache<SocketTuple, u8>>,
    /// Set by main's shutdown path; observed at the top of every iteration.
    stop: Arc<AtomicBool>,
    /// Watchdog liveness cell shared with main's heartbeat task: the
    /// unix-ms at which the loop last turned. The idle wait is bounded and
    /// nothing on this thread waits for storage. A stale stamp means main
    /// must withhold the WATCHDOG=1 heartbeat.
    last_activity: Arc<AtomicI64>,
    caps: Caps,
    /// What the worker for incoming connections has besides. `None` in the
    /// worker of the first queue.
    inbound: Option<inbound::Inbound<Q::Msg>>,
}

impl<Q: PacketQueue> Worker<Q> {
    fn run(mut self) -> anyhow::Result<()> {
        // Everything below assumes recv never parks indefinitely; establish
        // that here rather than trusting the caller to have done it.
        self.queue.set_nonblocking(true);

        // This thread is the datapath of its direction. Saying so once here
        // covers everything reached from it, however deep: in particular
        // a provenance lookup that finds the package index stale or being
        // rebuilt answers "not ready" rather than rebuilding it or waiting
        // for the rebuild, which reads every installed package's file list.
        // Measured cold on the owner's machine, that rebuild took 123 ms -
        // and since this loop is a single thread, that
        // is not one slow packet, it is every flow on the machine stopping
        // together. `provenance::warm` does the build off this thread.
        crate::provenance::mark_datapath_thread();

        let mut consecutive_errors: u32 = 0;
        loop {
            if self.stop.load(Ordering::Relaxed) {
                info!("stop requested; NFQUEUE worker leaving its recv loop");
                return Ok(());
            }
            // Watchdog heartbeat source: one stamp per iteration. main's
            // heartbeat task withholds WATCHDOG=1 once this goes stale.
            self.stamp_activity();
            self.refusal_log.roll(Instant::now());
            self.drain_verdicts()?;
            self.ask_about_settled()?;
            self.judge_searched()?;

            let read_ahead = self.inbound.as_mut().and_then(|i| i.backlog.pop_front());
            match read_ahead.map_or_else(|| self.queue.recv(), Ok) {
                Ok(msg) => {
                    consecutive_errors = 0;
                    self.handle_message(msg)?;
                }
                // No packet ready: spend the beat waiting for a verdict.
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => self.idle_wait()?,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                // The kernel's answer to a verdict for a packet it no longer
                // holds. Not a socket failure: no backoff, and the error
                // budget is neither spent nor reset.
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => self.note_stale_verdict(),
                Err(e) => {
                    consecutive_errors += 1;
                    error!("NFQUEUE recv error ({consecutive_errors} consecutive): {e}");
                    if consecutive_errors >= self.tuning.max_consecutive_recv_errors {
                        return Err(e).context(format!(
                            "NFQUEUE recv failed {consecutive_errors} times in a row"
                        ));
                    }
                    std::thread::sleep(self.tuning.error_backoff);
                }
            }
        }
    }

    /// Counts a verdict the kernel answered with ENOENT.
    ///
    /// nfq sends verdicts without NLM_F_ACK, but the kernel acks every
    /// verdict that fails, and `nfqnl_recv_verdict` fails with ENOENT when the
    /// packet id is gone. That happens when the kernel flushed its queue
    /// entries without a verdict: a base chain was deleted (`systemctl reload
    /// colony-firewall-nft`, a firewalld reload) or a parked packet's device
    /// went down. The packet was already dropped, so nothing here can open a
    /// flow. A recv on a netlink socket has no other source of ENOENT. Logged
    /// at info on the first one and every [`STALE_VERDICT_LOG_EVERY`] after
    /// it, so a real packet-id bug stays visible without a line per packet.
    fn note_stale_verdict(&mut self) {
        self.stale_verdicts += 1;
        if self.stale_verdicts == 1 || self.stale_verdicts.is_multiple_of(STALE_VERDICT_LOG_EVERY) {
            info!(
                total = self.stale_verdicts,
                "verdict for a packet the kernel no longer held (a ruleset reload or a device going down flushed it)"
            );
        } else {
            debug!(
                total = self.stale_verdicts,
                "verdict for a packet the kernel already dropped"
            );
        }
    }

    /// Stamps the watchdog cell with "the loop turned just now".
    fn stamp_activity(&self) {
        self.last_activity.store(unix_ms(), Ordering::Relaxed);
    }

    /// The queue had nothing ready. Wait a short beat on the verdict
    /// channel instead of spinning; this is also what bounds how long the
    /// stop flag can go unobserved.
    fn idle_wait(&mut self) -> anyhow::Result<()> {
        if !self.verdict_channel_open {
            // Nothing left to wait for, and `recv_timeout` on a hung-up
            // channel returns instantly: pace the loop by hand.
            std::thread::sleep(self.tuning.poll_interval);
            return Ok(());
        }
        match self.verdict_rx.recv_timeout(self.tuning.poll_interval) {
            Ok(message) => self.hear(message)?,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => self.close_verdict_channel()?,
        }
        Ok(())
    }

    /// Drains every verdict the router has produced so far.
    fn drain_verdicts(&mut self) -> anyhow::Result<()> {
        if !self.verdict_channel_open {
            return Ok(());
        }
        loop {
            match self.verdict_rx.try_recv() {
                Ok(message) => self.hear(message)?,
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => {
                    return self.close_verdict_channel();
                }
            }
        }
    }

    /// The router is gone for good: remember it (so the idle path stops
    /// polling a dead channel) and unstrand whatever was parked.
    fn close_verdict_channel(&mut self) -> anyhow::Result<()> {
        self.verdict_channel_open = false;
        self.flush_waiters_disconnected()
    }

    fn hear(&mut self, message: RouterMessage) -> anyhow::Result<()> {
        match message {
            RouterMessage::Outcome { prompt_id, outcome } => {
                self.resolve_prompt(prompt_id, outcome)
            }
            RouterMessage::AnsweredLate(program) => {
                self.answered(&program);
                Ok(())
            }
            RouterMessage::LiftQuiet(program) => {
                self.quiet.forget(&program);
                Ok(())
            }
        }
    }

    /// See [`QuietTable::answered`].
    fn answered(&mut self, program: &ProgramKey) {
        self.quiet.answered(program, Instant::now(), unix_ms());
    }

    /// The router side of the verdict channel is gone; no pending prompt
    /// can ever resolve. Apply each prompt's fallback so its parked packets
    /// aren't stranded until the kernel times them out.
    fn flush_waiters_disconnected(&mut self) -> anyhow::Result<()> {
        if self.waiters.is_empty() {
            return Ok(());
        }
        warn!(
            count = self.waiters.len(),
            "verdict channel disconnected; applying fallback to outstanding prompts"
        );
        let ids: Vec<u64> = self.waiters.keys().copied().collect();
        for prompt_id in ids {
            let fallback = self.waiters[&prompt_id].fallback;
            self.resolve_prompt(prompt_id, PromptOutcome::NoUi(fallback))?;
        }
        Ok(())
    }

    /// Applies the end of a prompt: answers each parked packet or asks about
    /// it again, and drops the waiters + pending_programs entries.
    ///
    /// The rules are read again for every packet, so a rule stored just
    /// before this message covers what waits. Asking again ends: a prompt
    /// that is answered loses its shown flow. Only an incoming connection for
    /// which the user wrote a rule about something else is asked about again,
    /// once for each such answer.
    fn resolve_prompt(&mut self, prompt_id: u64, outcome: PromptOutcome) -> anyhow::Result<()> {
        let outcome = match self.inbound {
            Some(_) => outcome.closed(),
            None => outcome,
        };
        if let PromptOutcome::AnswerShown(answer) = outcome {
            return self.answer_shown(prompt_id, answer);
        }
        let Some(pending) = self.waiters.remove(&prompt_id) else {
            // Late duplicate (the prompt already resolved another way);
            // the first resolution won.
            trace!(prompt_id, "outcome for already-resolved prompt, ignoring");
            return Ok(());
        };
        self.pending_programs.remove(&pending.program);
        let program = pending.program;

        // `shown` answers the shown flow, `others` the rest. Without one, a
        // packet no rule decides is asked about again.
        let mut report = None;
        let mut quiet_processes = Vec::new();
        let (shown, others) = match outcome {
            PromptOutcome::AnswerShown(answer) | PromptOutcome::ReleaseShown(answer) => {
                self.answered(&program);
                (Some(answer), None)
            }
            PromptOutcome::Rejudge { shown } => {
                self.answered(&program);
                (shown, None)
            }
            PromptOutcome::RefuseAll { verdict, quiet } => {
                let verdict = refusal(verdict);
                self.answered(&program);
                if quiet {
                    let until = self.start_quiet(&program, verdict, Cause::ForNow);
                    if self.inbound.is_some() {
                        quiet_processes = self.quiet_until_restart(&program, &pending.packets);
                    }
                    report = Some((BlockedReason::ForNow, until));
                }
                (Some(verdict), Some(verdict))
            }
            PromptOutcome::TimedOut(verdict) => {
                if verdict.action != Action::Allow {
                    let until = self.start_quiet(&program, verdict, Cause::Unanswered);
                    report = Some((BlockedReason::Unanswered, until));
                }
                (Some(verdict), Some(verdict))
            }
            PromptOutcome::NoUi(verdict) => {
                // `no_ui_action = "Allow"` is for connections nobody could be
                // asked about. These may have been on somebody's screen.
                let verdict = if pending.fallback.action == Action::Allow {
                    verdict
                } else {
                    refusal(verdict)
                };
                if verdict.action != Action::Allow {
                    report = Some((BlockedReason::NoUi, 0));
                }
                (Some(verdict), Some(verdict))
            }
        };

        let mut refused: Vec<Refused> = Vec::new();
        let mut counted = HashSet::new();
        let mut ask_again = Vec::new();
        for packet in pending.packets {
            let is_shown = packet.flow == pending.shown;
            let answer = if is_shown { shown } else { others };
            match self.judge(&packet, answer, is_shown) {
                Judged::Verdict {
                    verdict,
                    undecided,
                    by_answer,
                } => {
                    // One report for each entry of the blocked list, which is
                    // one for the whole prompt in most cases, counting
                    // connections.
                    if let (true, Some((reason, until))) = (by_answer, report) {
                        if counted.insert(socket_tuple(&packet.connection)) {
                            let (process, conn) =
                                (packet.process.clone(), packet.connection.clone());
                            match refused.iter_mut().find(|r| r.covers(&conn)) {
                                Some(refused) => refused.and(process, conn),
                                None => refused.push(
                                    Refused::new(program.clone(), process, conn, reason, until)
                                        .until_these_end(quiet_processes.clone()),
                                ),
                            }
                        }
                    }
                    // A quiet period has the copies too, and counts them.
                    if report.is_none_or(|(_, until)| until == 0) {
                        self.remember_refused(&packet, verdict);
                    }
                    self.release(packet, verdict, undecided)?;
                }
                Judged::Undecided {
                    fallback,
                    undecided,
                } => ask_again.push((packet, fallback, undecided)),
            }
        }
        for refused in refused {
            self.blocked.push(refused);
        }
        // Last, so the old prompt no longer counts against the caps. The
        // first of these opens the new prompt and the others join it.
        for (packet, fallback, undecided) in ask_again {
            self.ask_or_pass(packet, refusal(fallback), undecided)?;
        }
        Ok(())
    }

    /// Releases the shown flow and leaves the prompt with the rest.
    fn answer_shown(&mut self, prompt_id: u64, answer: Verdict) -> anyhow::Result<()> {
        let Some(pending) = self.waiters.get_mut(&prompt_id) else {
            trace!(prompt_id, "answer for already-resolved prompt, ignoring");
            return Ok(());
        };
        let (answered, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut pending.packets)
            .into_iter()
            .partition(|packet| packet.flow == pending.shown);
        pending.packets = waiting;
        let program = pending.program.clone();
        self.answered(&program);
        for packet in answered {
            if let Judged::Verdict {
                verdict, undecided, ..
            } = self.judge(&packet, Some(answer), true)
            {
                self.remember_refused(&packet, verdict);
                self.release(packet, verdict, undecided)?;
            }
        }
        Ok(())
    }

    /// See [`REFUSED_TTL`]. Not what a rule or the policy has refused, nor a
    /// ping or another packet without ports: its copy looks like a new one.
    fn remember_refused(&mut self, packet: &ParkedPacket<Q::Msg>, verdict: Verdict) {
        let by_the_user =
            verdict.action != Action::Allow && verdict.source == VerdictSource::UserPrompt;
        let has_ports = matches!(packet.connection.protocol, Protocol::Tcp | Protocol::Udp);
        if by_the_user && has_ports {
            let connection = packet.connection_of_process();
            self.refused
                .insert(connection, verdict.action, Instant::now());
        }
    }

    /// The verdict for a parked packet, from the current rules and `answer`,
    /// what the end of its prompt says about it. `is_shown`: the prompt
    /// showed this very flow.
    fn judge(
        &self,
        packet: &ParkedPacket<Q::Msg>,
        answer: Option<Verdict>,
        is_shown: bool,
    ) -> Judged {
        match self.engine.peek(&packet.connection, &packet.process) {
            Decision::Resolved(current) => {
                // A refusal decided since the prompt opened always wins. So
                // does a rule's Allow over a fallback nobody chose: a rule
                // added while this prompt waited must not lose to the timeout
                // Deny. A user's own refusal of the flow on screen stands.
                let own_refusal = answer.filter(|answer| {
                    is_shown
                        && current.action == Action::Allow
                        && answer.action != Action::Allow
                        && answer.source == VerdictSource::UserPrompt
                });
                Judged::Verdict {
                    verdict: own_refusal.unwrap_or(current),
                    undecided: None,
                    by_answer: own_refusal.is_some(),
                }
            }
            // The user's answer applies to a flow whose identity is
            // incomplete: no rule can decide it, that is why it was asked.
            Decision::NeedsPrompt {
                fallback,
                undecided,
                ..
            } => match answer {
                // Of an incoming connection, no answer replaces a rule that
                // may be against it.
                Some(verdict)
                    if self.inbound.is_some()
                        && undecided.is_some()
                        && verdict.action == Action::Allow =>
                {
                    Judged::Verdict {
                        verdict: self.inbound_refusal(),
                        undecided,
                        by_answer: false,
                    }
                }
                Some(verdict) => Judged::Verdict {
                    verdict,
                    undecided,
                    by_answer: true,
                },
                None => Judged::Undecided {
                    fallback,
                    undecided,
                },
            },
        }
    }

    /// Verdicts and records a parked packet.
    fn release(
        &mut self,
        packet: ParkedPacket<Q::Msg>,
        verdict: Verdict,
        undecided: Option<uuid::Uuid>,
    ) -> anyhow::Result<()> {
        if self.inbound.is_some() {
            return self.release_incoming(packet, verdict, undecided);
        }
        // Only a rule whose answer was applied gets the hit.
        if let VerdictSource::Rule(id) = verdict.source {
            self.engine.count_hit(id);
        }
        self.deliver(
            packet.message,
            ObservedConnection {
                connection: packet.connection,
                process: packet.process,
                verdict,
                undecided,
            },
        )
    }

    /// Returns when the period ends in unix milliseconds, 0 for none.
    fn start_quiet(&mut self, program: &ProgramKey, verdict: Verdict, cause: Cause) -> i64 {
        self.quiet.start(
            program,
            verdict,
            cause,
            self.quiet_secs(),
            Instant::now(),
            unix_ms(),
        )
    }

    fn quiet_secs(&self) -> u32 {
        let secs = self.engine.quiet_secs();
        match self.inbound {
            Some(_) => secs.max(inbound::MIN_QUIET_SECS),
            None => secs,
        }
    }

    /// The packet leaves through lo, whatever its addresses.
    fn is_loopback(&self, msg: &Q::Msg) -> bool {
        msg.hook() == NF_INET_LOCAL_OUT
            && self.loopback_ifindex != 0
            && msg.outdev() == self.loopback_ifindex
    }

    fn handle_message(&mut self, msg: Q::Msg) -> anyhow::Result<()> {
        if self.inbound.is_some() {
            return self.receive_incoming(msg);
        }
        if msg.hook() == NF_INET_LOCAL_IN {
            // The kernel's rules do not name the inbound queue, yet or any
            // more: somebody loaded the shipped file again.
            if let Some(writer) = self.engine.inbound_writer() {
                writer.arrived_on_first_queue();
            }
            return self.judge_by_rules(msg);
        }
        let meta = PacketMeta {
            uid: msg.uid(),
            uid_reported: self.uid_reported,
            gid: msg.gid(),
            direction: direction_for_hook(msg.hook()),
            loopback: self.is_loopback(&msg),
            outdev: msg.outdev(),
        };
        let deps = PipelineDeps {
            engine: &self.engine,
            stats: &self.stats,
            dns: self.dns.as_ref(),
            resolver: self.resolver.as_ref(),
            net: self.net.as_ref(),
            unowned: &self.unowned,
            put_off: &self.put_off,
        };
        match handle_packet(msg.payload(), &meta, &deps) {
            PacketOutcome::Silent(verdict) => self.send_verdict(msg, verdict),
            PacketOutcome::PutOff { is_first } => {
                self.refusal_log.put_off += u64::from(is_first);
                self.send_verdict(msg, NfqVerdict::Drop)
            }
            PacketOutcome::Deliver {
                connection,
                process,
                verdict,
                undecided,
            } => self.deliver(
                msg,
                ObservedConnection {
                    connection,
                    process,
                    verdict,
                    undecided,
                },
            ),
            PacketOutcome::Prompt {
                connection,
                process,
                fallback,
                undecided,
                unsettled,
            } => {
                if let Some((owner, unsettled)) = unsettled {
                    let flow = FlowKey::for_flow(&connection, &process);
                    if self.can_hold(&flow.program, &connection) {
                        let packet = ParkedPacket {
                            message: msg,
                            connection,
                            process,
                            flow,
                            receiver: None,
                        };
                        return self.hold(packet, owner, unsettled);
                    }
                }
                self.park_for_prompt(msg, connection, process, fallback, undecided)
            }
        }
    }

    /// Whether to wait for the program's digest before asking about it. Not
    /// when it is being asked about without one already: its file keeps
    /// changing, and waiting has not helped.
    fn can_hold(&self, program: &ProgramKey, connection: &Connection) -> bool {
        let tuple = socket_tuple(connection);
        let waits = |held: &SettlingPacket<Q::Msg>| socket_tuple(&held.packet.connection) == tuple;
        !self.pending_programs.contains_key(program)
            && (self.has_packet_room(program.uid) || self.settling.iter().any(waits))
    }

    /// Keeps a packet until the changed file of its program has settled.
    ///
    /// A file has no digest for 2 s after a change (`Unsettled`). Asked about
    /// right away, a program just built, copied or updated was a process
    /// without an identity: a rule pinned to its digest could not decide, no
    /// lasting Allow could be stored, and the retransmit a second later came
    /// from what looked like another program. That one was asked about again
    /// in spite of a "block for now", or let through by the rule.
    ///
    /// One program may have as many connections wait here as behind a prompt.
    /// A further one, like a replaced copy, is dropped without a record: it
    /// comes back when the program retries, and is judged then.
    fn hold(
        &mut self,
        packet: ParkedPacket<Q::Msg>,
        owner: process_resolve::SocketOwner,
        unsettled: process_resolve::Unsettled,
    ) -> anyhow::Result<()> {
        let tuple = socket_tuple(&packet.connection);
        let mut connections = HashSet::new();
        let mut copies = Vec::new();
        for (n, held) in self.settling.iter().enumerate() {
            let other = socket_tuple(&held.packet.connection);
            if other == tuple {
                copies.push(n);
            }
            if held.packet.flow.program == packet.flow.program {
                connections.insert(other);
            }
        }
        if copies.is_empty() && connections.len() >= MAX_CONNECTIONS_PER_PROMPT {
            return self.drop_unrecorded(packet.message);
        }
        let room = copies.len() < packets_per_connection(packet.connection.protocol)
            && self.has_packet_room(packet.flow.program.uid);
        // A retransmit takes the place of the oldest copy, as it does behind
        // a prompt, and its deadline: a file that keeps changing must not put
        // the question off for ever.
        let oldest = copies.first().filter(|_| !room);
        let replaced = oldest.map(|&oldest| self.settling.remove(oldest));
        let due = Instant::now() + unsettled.left + SETTLE_MARGIN;
        self.settling.push(SettlingPacket {
            packet,
            owner,
            unsettled,
            due: replaced.as_ref().map_or(due, |old| old.due.min(due)),
        });
        match replaced {
            Some(old) => self.drop_unrecorded(old.packet.message),
            None => Ok(()),
        }
    }

    /// Decides the held packets whose wait is over, by the current rules or
    /// by asking. Each waits once: without a digest even now, the program is
    /// asked about as it was first seen.
    fn ask_about_settled(&mut self) -> anyhow::Result<()> {
        let now = Instant::now();
        let due: Vec<_> = self
            .settling
            .extract_if(.., |held| held.due <= now)
            .collect();
        for SettlingPacket {
            mut packet,
            owner,
            unsettled,
            ..
        } in due
        {
            if let Some(process) = self.resolver.resolve_same(&owner, &unsettled) {
                // The uid and gid stay those of the packet.
                packet.process = Process {
                    uid: packet.process.uid,
                    gid: packet.process.gid,
                    ..process
                };
                packet.flow = FlowKey::for_flow(&packet.connection, &packet.process);
            }
            match self.judge(&packet, None, false) {
                Judged::Verdict {
                    verdict, undecided, ..
                } => self.release(packet, verdict, undecided)?,
                Judged::Undecided {
                    fallback,
                    undecided,
                } => self.ask_or_pass(packet, fallback, undecided)?,
            }
        }
        Ok(())
    }

    /// Asks about a packet that has waited, or lets it through where
    /// `handle_packet` lets a new connection through: while paused, and to
    /// this machine, unless a rule may be about it. An incoming one is never
    /// let through here.
    fn ask_or_pass(
        &mut self,
        packet: ParkedPacket<Q::Msg>,
        fallback: Verdict,
        undecided: Option<uuid::Uuid>,
    ) -> anyhow::Result<()> {
        if self.inbound.is_some() {
            return match undecided {
                None => self.ask_incoming(packet),
                some_rule => self.refuse_unasked(packet, BlockedReason::NeverAsked, some_rule),
            };
        }
        let passes = self.stats.is_paused() || self.is_loopback(&packet.message);
        if passes && undecided.is_none() {
            self.release(packet, Verdict::default_allow(), None)
        } else {
            self.park(packet, fallback, undecided)
        }
    }

    /// Parks a packet that just came off the queue, or answers it if it
    /// cannot wait.
    fn park_for_prompt(
        &mut self,
        msg: Q::Msg,
        connection: Connection,
        process: Process,
        fallback: Verdict,
        undecided: Option<uuid::Uuid>,
    ) -> anyhow::Result<()> {
        let packet = ParkedPacket {
            flow: FlowKey::for_flow(&connection, &process),
            message: msg,
            connection,
            process,
            receiver: None,
        };
        self.park(packet, fallback, undecided)
    }

    /// Parks a packet awaiting a user verdict: behind its program's
    /// outstanding prompt if there is one, else behind a new one. A copy of a
    /// connection the user has just refused gets the same answer and no record:
    /// the refusal has one.
    fn park(
        &mut self,
        packet: ParkedPacket<Q::Msg>,
        fallback: Verdict,
        undecided: Option<uuid::Uuid>,
    ) -> anyhow::Result<()> {
        let connection = packet.connection_of_process();
        if let Some(action) = self.refused.get(&connection, Instant::now()) {
            return self.apply_action(packet.message, &packet.connection, action);
        }
        if let Some(&prompt_id) = self.pending_programs.get(&packet.flow.program) {
            if self.waiters.contains_key(&prompt_id) {
                return self.join_prompt(prompt_id, packet);
            }
            // The waiters/pending_programs bijection documented on
            // [`Worker`] was violated: a program points at a prompt that no
            // longer exists. Killing the worker thread over it would take
            // the whole datapath down, so drop the stale mapping and let the
            // packet open a fresh prompt below.
            error!(
                prompt_id,
                "pending_programs entry without matching waiters entry; re-prompting"
            );
            self.pending_programs.remove(&packet.flow.program);
        }
        self.open_prompt(packet, fallback, undecided)
    }

    /// Adds a packet to an outstanding prompt, or refuses it past the caps.
    ///
    /// A retransmit replaces the copy already held. The kernel may have
    /// flushed that one (see [`Self::note_stale_verdict`]), and an answer
    /// given to it would release nothing.
    ///
    /// Neither the replaced copy nor an overflow is recorded as a blocked
    /// connection: the first is still waiting, and the second is counted on
    /// the prompt the user is looking at. Both come back when the program
    /// retries, and meet whatever the answer produced.
    fn join_prompt(&mut self, prompt_id: u64, packet: ParkedPacket<Q::Msg>) -> anyhow::Result<()> {
        let tuple = socket_tuple(&packet.connection);
        let room = self.has_packet_room(packet.flow.program.uid);
        let Some(pending) = self.waiters.get_mut(&prompt_id) else {
            return self.drop_unrecorded(packet.message);
        };
        let mut connections = HashSet::new();
        let mut held = 0;
        for parked in &pending.packets {
            let other = socket_tuple(&parked.connection);
            held += usize::from(other == tuple);
            connections.insert(other);
        }
        if held > 0 {
            if held < packets_per_connection(packet.connection.protocol) && room {
                pending.packets.push(packet);
                return Ok(());
            }
            trace!(
                prompt_id,
                "connection already waits; keeping its last packet"
            );
            // Newest to oldest, each takes the place of the one before it,
            // and the oldest is left over.
            let mut left_over = packet;
            for parked in pending.packets.iter_mut().rev() {
                if socket_tuple(&parked.connection) == tuple {
                    std::mem::swap(parked, &mut left_over);
                }
            }
            return self.drop_unrecorded(left_over.message);
        }
        if connections.len() < self.caps.connections_per_prompt && room {
            trace!(prompt_id, "program already prompting; parking behind it");
            pending.waiting.join(&packet.connection, &packet.process);
            pending.packets.push(packet);
            return Ok(());
        }
        trace!(
            prompt_id,
            "no room behind the prompt; refusing a connection"
        );
        let now = Instant::now();
        if self.counted.get(&(prompt_id, tuple), now).is_none() {
            pending.waiting.join(&packet.connection, &packet.process);
            self.counted.insert((prompt_id, tuple), (), now);
        }
        self.drop_unrecorded(packet.message)
    }

    /// Whether one more packet of `uid` may be parked. A linear count: at
    /// most 512 prompts and [`MAX_PARKED_PACKETS`] held packets, and only for
    /// a packet that would park.
    fn has_packet_room(&self, uid: Option<u32>) -> bool {
        let mut all = self.settling.len();
        let held = |held: &&SettlingPacket<Q::Msg>| held.packet.flow.program.uid == uid;
        let mut mine = self.settling.iter().filter(held).count();
        if let Some(inbound) = &self.inbound {
            all += inbound.searching.len();
            mine += inbound.searching.iter().filter(|s| s.uid() == uid).count();
        }
        for pending in self.waiters.values() {
            all += pending.packets.len();
            if pending.program.uid == uid {
                mine += pending.packets.len();
            }
        }
        all < self.caps.packets && mine < self.caps.packets_per_uid
    }

    /// Asks the router about a new program and parks the packet, unless the
    /// program is in a quiet period or a cap is reached. A packet that cannot
    /// park is answered now: with the quiet period's refusal, with
    /// [`overflow_refusal`] while a prompt may be on screen, or with
    /// `fallback` (`no_ui_action`) when the router is gone.
    fn open_prompt(
        &mut self,
        packet: ParkedPacket<Q::Msg>,
        fallback: Verdict,
        undecided: Option<uuid::Uuid>,
    ) -> anyhow::Result<()> {
        let program = packet.flow.program.clone();

        // No rule decided this packet, or it would not be here. The refusal
        // applies whether or not somebody is listening: with nobody there and
        // `no_ui_action = "Allow"`, closing the app would otherwise open what
        // its user had just blocked for now.
        if self.quiet_secs() > 0 {
            if let Some(quiet) = self.quiet.active(&program, Instant::now(), unix_ms()) {
                // No program answers for a person about incoming connections.
                if self.inbound.is_some() || !self.census.is_unattended(program.uid) {
                    let reason = match quiet.cause {
                        Cause::ForNow => BlockedReason::ForNow,
                        Cause::Unanswered => BlockedReason::Unanswered,
                    };
                    let holders = packet
                        .receiver
                        .as_ref()
                        .filter(|_| reason == BlockedReason::ForNow);
                    let refused = Refused::new(
                        program,
                        packet.process.clone(),
                        packet.connection.clone(),
                        reason,
                        quiet.until_unix_ms,
                    );
                    self.blocked.push(refused.until_these_end(
                        holders.map(|h| h.processes().collect()).unwrap_or_default(),
                    ));
                    return self.deliver_unparked(packet, quiet.verdict, undecided);
                }
            }
        }

        // A parked packet is not free. Each one holds the nfq `Message` it
        // arrived in, and that owns the 68 KiB netlink receive buffer the
        // kernel copied it into. A process that starts new programs faster
        // than a human answers prompts reaches any bound in seconds.
        //
        // Over a cap, refuse, like a saturated router below. That
        // replaces an out-of-memory path with a verdict.
        //
        // A linear count: at most 512 entries, and only when a new prompt
        // would open.
        let owned = self
            .waiters
            .values()
            .filter(|p| p.program.uid == program.uid)
            .count();
        if self.waiters.len() >= self.caps.prompts
            || owned >= self.caps.prompts_per_uid
            || !self.has_packet_room(program.uid)
        {
            trace!(
                uid = ?program.uid,
                parked = self.waiters.len(),
                owned,
                "prompt backlog or packets at a cap; refusing rather than parking"
            );
            return self.refuse_overflow(packet, undecided);
        }

        // Starts in the lower half of its range, so it never wraps.
        let prompt_id = self.next_prompt_id.fetch_add(1, Ordering::Relaxed);
        let req = PromptRequest::about(
            program.clone(),
            prompt_id,
            packet.connection.clone(),
            packet.process.clone(),
            undecided,
        );
        let waiting = req.waiting.clone();
        match self.prompt_tx.try_send(req) {
            Ok(()) => {
                self.pending_programs.insert(program.clone(), prompt_id);
                self.waiters.insert(
                    prompt_id,
                    PendingPrompt {
                        program,
                        shown: packet.flow.clone(),
                        packets: vec![packet],
                        fallback,
                        waiting,
                    },
                );
                Ok(())
            }
            // Saturated: the router is alive and a UI may be answering.
            Err(mpsc::error::TrySendError::Full(_)) => {
                trace!("prompt channel full; refusing rather than parking");
                self.refuse_overflow(packet, undecided)
            }
            // Gone: nobody can be asked, which is what `no_ui_action` is for.
            Err(mpsc::error::TrySendError::Closed(_)) => {
                trace!("prompt router gone; applying no_ui_action");
                self.deliver_unparked(packet, fallback, undecided)
            }
        }
    }

    /// Refuses a packet for which there is no room to ask. An incoming one
    /// leaves no trace: its user has another question on screen, and the
    /// caller's next packet is asked about after that.
    fn refuse_overflow(
        &mut self,
        packet: ParkedPacket<Q::Msg>,
        undecided: Option<uuid::Uuid>,
    ) -> anyhow::Result<()> {
        match self.inbound {
            Some(_) => self.drop_unrecorded(packet.message),
            None => self.deliver_unparked(packet, overflow_refusal(), undecided),
        }
    }

    /// Refuses a packet with no event row, stats count, feed entry or journal
    /// line. See [`Self::join_prompt`].
    fn drop_unrecorded(&mut self, msg: Q::Msg) -> anyhow::Result<()> {
        self.send_verdict(msg, nfq_verdict_for(overflow_refusal().action))
    }

    /// Answers a packet that cannot park right now, with everything a
    /// resolved prompt would have produced: the verdict, the stats count
    /// and the feed entry. Every path that opens no prompt - a quiet period,
    /// the prompt backlog or an owner's share of it at its cap, a saturated
    /// or vanished router - comes through here, because the backlog-cap
    /// branch once applied only the verdict: the flood it existed for was
    /// denied with nothing in the stats, nothing in the feed, and only a
    /// trace line to say so.
    fn deliver_unparked(
        &mut self,
        packet: ParkedPacket<Q::Msg>,
        verdict: Verdict,
        undecided: Option<uuid::Uuid>,
    ) -> anyhow::Result<()> {
        self.deliver(
            packet.message,
            ObservedConnection {
                connection: packet.connection,
                process: packet.process,
                verdict,
                undecided,
            },
        )
    }

    /// Verdicts the packet, then records it. A refusal row goes straight
    /// into the event writer's bounded queue rather than through the lossy
    /// live feed. Nothing here waits for storage: an fsync per refusal on
    /// this single thread let a deny flood stall every new flow on the
    /// machine, and a failed commit used to end the worker, which took all
    /// networking down until systemd restarted the daemon. A row the queue
    /// cannot take is counted and logged by [`EventSink`]. The refusal is
    /// also written to the journal as "connection blocked", within the
    /// budget of [`RefusalLog`], then published to the lossy live feed.
    fn deliver(&mut self, msg: Q::Msg, obs: ObservedConnection) -> anyhow::Result<()> {
        self.apply_action(msg, &obs.connection, obs.verdict.action)?;
        self.record_delivery(obs);
        Ok(())
    }

    /// The second half of [`Self::deliver`], once the packet has its verdict.
    /// An incoming connection past its budget is counted and nothing else.
    fn record_delivery(&mut self, obs: ObservedConnection) {
        let action = obs.verdict.action;
        record(&self.stats, action);
        let incoming = obs.connection.direction == Direction::Inbound;
        if incoming && !self.refusal_log.admit_incoming(action, Instant::now()) {
            return;
        }
        if action == Action::Allow {
            // An incoming one has our own address there.
            if !incoming {
                self.dns.enqueue(obs.connection.dst_ip);
            }
        } else {
            self.events
                .push(crate::convert::event_row_from_observed(&obs));
            if incoming || self.refusal_log.admit(Instant::now()) {
                refusal_line!(info, obs);
            } else {
                refusal_line!(debug, obs);
            }
        }
        let _ = self.observed_tx.send(obs);
    }

    /// Applies a policy action to a queued packet.
    ///
    /// Deny and Reject both hand the kernel the same verdict (Drop) - they
    /// differ only in what the application sees. Reject additionally
    /// injects the refusal the peer would have sent (TCP RST / ICMP port
    /// unreachable) so the app fails immediately instead of retransmitting
    /// until its own timeout. The injection is best-effort: if it can't be
    /// sent the packet is still dropped, i.e. Reject degrades to Deny.
    ///
    /// `conn` is this packet's own parse, so the addresses and ports are
    /// this segment's; the per-segment fields (TCP sequence numbers, the
    /// bytes an ICMP error quotes) come from the payload itself.
    fn apply_action(
        &mut self,
        msg: Q::Msg,
        conn: &Connection,
        action: Action,
    ) -> anyhow::Result<()> {
        if action == Action::Reject {
            let outcome = self.rejecter.reject(conn, msg.payload());
            trace!(?outcome, dst = %conn.dst_ip, "reject response");
        }
        self.send_verdict(msg, nfq_verdict_for(action))
    }

    fn send_verdict(&mut self, mut msg: Q::Msg, verdict: NfqVerdict) -> anyhow::Result<()> {
        msg.set_verdict(verdict);
        self.queue.verdict(msg).context("setting NFQUEUE verdict")
    }
}

/// What [`Worker::judge`] says about one parked packet.
enum Judged {
    Verdict {
        verdict: Verdict,
        /// A rule that may be about the flow and could not be decided.
        undecided: Option<uuid::Uuid>,
        /// The verdict came from the prompt's end, not from a rule.
        by_answer: bool,
    },
    /// No rule decides and nobody answered for this flow: ask.
    Undecided {
        fallback: Verdict,
        undecided: Option<uuid::Uuid>,
    },
}

/// `verdict`, or Deny if it was an Allow: what refuses everything that waits
/// must not be able to open it.
fn refusal(verdict: Verdict) -> Verdict {
    if verdict.action == Action::Allow {
        Verdict::from_policy(Action::Deny)
    } else {
        verdict
    }
}

/// Process attribution seam so [`handle_packet`] is testable without a
/// live /proc.
trait ProcessResolver {
    #[allow(clippy::too_many_arguments)] // socket tuple plus kernel UID attribution
    fn socket_owner(
        &self,
        protocol: Protocol,
        direction: Direction,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        uid: Option<u32>,
    ) -> process_resolve::Search;
    /// See [`process_resolve::is_given_up`].
    fn is_given_up(&self, src_ip: IpAddr, src_port: u16) -> bool;
    /// See [`process_resolve::SocketOwner::resolve`].
    fn resolve(
        &self,
        owner: &process_resolve::SocketOwner,
    ) -> (Process, Option<process_resolve::Unsettled>);
    /// See [`process_resolve::SocketOwner::resolve_same`].
    fn resolve_same(
        &self,
        owner: &process_resolve::SocketOwner,
        was: &process_resolve::Unsettled,
    ) -> Option<Process>;
    /// The `cfc applications run` tree the flow belongs to, if any: by the
    /// cgroup of `pid`, else by the processes running as `uid`.
    fn confined_tree(&self, pid: Option<u32>, uid: u32) -> Option<Arc<confinement::Tree>>;
}

/// Production resolver backed by /proc.
#[derive(Default)]
struct ProcfsResolver {
    trees: confinement::Trees,
}

impl ProcessResolver for ProcfsResolver {
    fn socket_owner(
        &self,
        protocol: Protocol,
        direction: Direction,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        uid: Option<u32>,
    ) -> process_resolve::Search {
        process_resolve::socket_owner(protocol, direction, src_ip, src_port, dst_ip, dst_port, uid)
    }

    fn is_given_up(&self, src_ip: IpAddr, src_port: u16) -> bool {
        process_resolve::is_given_up(src_ip, src_port)
    }

    fn resolve(
        &self,
        owner: &process_resolve::SocketOwner,
    ) -> (Process, Option<process_resolve::Unsettled>) {
        owner.resolve()
    }

    fn resolve_same(
        &self,
        owner: &process_resolve::SocketOwner,
        was: &process_resolve::Unsettled,
    ) -> Option<Process> {
        owner.resolve_same(was)
    }

    fn confined_tree(&self, pid: Option<u32>, uid: u32) -> Option<Arc<confinement::Tree>> {
        pid.and_then(|pid| self.trees.of_pid(pid))
            .or_else(|| self.trees.of_uid(uid))
    }
}

/// Reverse-DNS / self-identification seam, backed by [`DnsCache`] in
/// production.
trait HostCache {
    fn is_self(&self, pid: u32) -> bool;
    /// The name for this address, and whether a forward-confirmed PTR lookup
    /// vouches for it (`false` for a name only observed in a DNS answer).
    /// Both label the flow; no rule decides on them. One call, because asking
    /// twice would race.
    fn cached_host(&self, ip: IpAddr) -> Option<(String, bool)>;
    fn enqueue(&self, ip: IpAddr);
}

impl HostCache for DnsCache {
    fn is_self(&self, pid: u32) -> bool {
        DnsCache::is_self(self, pid)
    }

    fn cached_host(&self, ip: IpAddr) -> Option<(String, bool)> {
        self.cached_named(ip)
    }

    fn enqueue(&self, ip: IpAddr) {
        self.enqueue_lookup(ip)
    }
}

/// Kernel-provided metadata accompanying a queued packet.
#[derive(Debug, Clone, Copy)]
struct PacketMeta {
    /// Socket owner from NFQA_UID; authoritative when present.
    uid: Option<u32>,
    /// The queue was bound with uid reporting on. The kernel then omits
    /// NFQA_UID only when the socket has no file (`sk_socket->file` is
    /// NULL): a socket the kernel opened for itself (NFS, Ceph, kernel
    /// WireGuard, VXLAN), or an MPTCP subflow, which reports the inode of
    /// the MPTCP socket its process holds.
    uid_reported: bool,
    /// Socket group from NFQA_GID; authoritative when present.
    gid: Option<u32>,
    /// Which way this packet is going, from the netfilter hook.
    direction: Direction,
    /// Kernel OUTPUT interface is lo; includes local non-loopback addresses.
    loopback: bool,
    /// Kernel output interface index, 0 when it was not reported.
    outdev: u32,
}

/// Environment for [`handle_packet`].
struct PipelineDeps<'a> {
    engine: &'a Engine,
    stats: &'a Stats,
    dns: &'a dyn HostCache,
    resolver: &'a dyn ProcessResolver,
    net: &'a dyn inbound::Network,
    unowned: &'a std::cell::RefCell<process_resolve::TtlCache<SocketTuple, ()>>,
    put_off: &'a std::cell::RefCell<process_resolve::TtlCache<SocketTuple, u8>>,
}

fn unowned_cache() -> std::cell::RefCell<process_resolve::TtlCache<SocketTuple, ()>> {
    std::cell::RefCell::new(process_resolve::TtlCache::new(UNOWNED_TTL, UNOWNED_CAP))
}

fn put_off_cache() -> std::cell::RefCell<process_resolve::TtlCache<SocketTuple, u8>> {
    std::cell::RefCell::new(process_resolve::TtlCache::new(PUT_OFF_TTL, PUT_OFF_CAP))
}

/// Outcome of the pure per-packet decision pipeline.
#[derive(Debug)]
enum PacketOutcome {
    /// Immediate verdict with nothing to observe (self traffic, packets we
    /// can't parse). Not counted in stats.
    Silent(NfqVerdict),
    /// The search for the program ran out of time and what happens to the
    /// packet depends on it. Dropped without an answer, a question or a
    /// record: the sender sends it again, and the search goes on then.
    /// `is_first` for the first such packet of a connection.
    PutOff { is_first: bool },
    /// Parsed decision, verdicted, recorded and counted by [`Worker::deliver`].
    /// `undecided` names a rule that may apply but could not be decided.
    Deliver {
        connection: Connection,
        process: Process,
        verdict: Verdict,
        undecided: Option<uuid::Uuid>,
    },
    /// No rule answered and prompting is enabled: ask the user, applying
    /// `fallback` if the prompt router is gone (a packet that cannot park
    /// for any other reason is refused). Stats are recorded when
    /// the prompt resolves. `undecided` names the rule that may apply but
    /// could not be decided, if that is why. `unsettled` when the program has
    /// no digest yet and will have one soon; see [`Worker::hold`].
    Prompt {
        connection: Connection,
        process: Process,
        fallback: Verdict,
        undecided: Option<uuid::Uuid>,
        unsettled: Option<(process_resolve::SocketOwner, process_resolve::Unsettled)>,
    },
}

/// Pure per-packet decision pipeline: parse -> self-DNS bypass -> process
/// attribution -> hostname attach -> rule evaluation -> outcome. No queue
/// I/O and no channel sends; the worker loop translates the outcome.
fn handle_packet(payload: &[u8], meta: &PacketMeta, deps: &PipelineDeps) -> PacketOutcome {
    match judge_or_put_off(payload, meta, deps) {
        // The process was found and has ended since, with its connection.
        PacketOutcome::Prompt {
            connection: c,
            process,
            ..
        } if !process.exe_is_known()
            && c.pid.is_some()
            && c.protocol == Protocol::Tcp
            && deps.resolver.is_given_up(c.src_ip, c.src_port) =>
        {
            PacketOutcome::Silent(NfqVerdict::Drop)
        }
        // No process was found. The question would name nobody, and its answer
        // could be about one address only: a browser that was missed brought
        // one for each. Decided as a question that nobody answers. Where no
        // search can find a process, a question is all there is: a ping has no
        // port, and a socket of the kernel (WireGuard, NFS) no process. So it
        // is for a process whose file can't be read, as SELinux has it on
        // Fedora for an AppImage.
        PacketOutcome::Prompt {
            connection,
            process,
            fallback,
            undecided,
            ..
        } if connection.pid.is_none()
            && !is_fileless(meta)
            && matches!(connection.protocol, Protocol::Tcp | Protocol::Udp) =>
        {
            PacketOutcome::Deliver {
                connection,
                process,
                verdict: fallback,
                undecided,
            }
        }
        outcome => outcome,
    }
}

/// The kernel reports the owner of every socket of a program.
fn is_fileless(meta: &PacketMeta) -> bool {
    meta.uid_reported && meta.uid.is_none()
}

/// [`handle_packet`] for a process that may not be found.
fn judge_or_put_off(payload: &[u8], meta: &PacketMeta, deps: &PipelineDeps) -> PacketOutcome {
    let mut missed = None;
    let outcome = judge_packet(payload, meta, deps, &mut missed);
    let Some(Missed { tuple, goes_on }) = missed else {
        return outcome;
    };
    // What the program cannot change is not put off: a rule that decides
    // without knowing it, or an Allow that holds for all of them.
    let needs_program = match &outcome {
        PacketOutcome::Prompt { .. } => true,
        PacketOutcome::Deliver { verdict, .. } => {
            verdict.action != Action::Allow && !matches!(verdict.source, VerdictSource::Rule(_))
        }
        PacketOutcome::Silent(_) | PacketOutcome::PutOff { .. } => false,
    };
    if !needs_program {
        return outcome;
    }
    // Nobody waits for this connection any more: a question about it would
    // name no program, and no answer would change anything.
    let (protocol, src_ip, src_port, ..) = tuple;
    if protocol == Protocol::Tcp && deps.resolver.is_given_up(src_ip, src_port) {
        debug!(?tuple, "dropped: its program has closed the socket");
        return PacketOutcome::Silent(NfqVerdict::Drop);
    }
    let now = Instant::now();
    let mut put_off = deps.put_off.borrow_mut();
    let times = put_off.get(&tuple, now).unwrap_or(0);
    if !goes_on || times >= PUT_OFF_TIMES {
        return outcome;
    }
    put_off.insert(tuple, times + 1, now);
    PacketOutcome::PutOff {
        is_first: times == 0,
    }
}

/// A connection whose program was not found.
struct Missed {
    tuple: SocketTuple,
    /// The search ran out of time and goes on with the next packet.
    goes_on: bool,
}

/// [`handle_packet`] for this one packet. Sets `missed` when the search found
/// no program; it is unknown then.
fn judge_packet(
    payload: &[u8],
    meta: &PacketMeta,
    deps: &PipelineDeps,
    missed: &mut Option<Missed>,
) -> PacketOutcome {
    let mut conn = match packet::parse(payload, meta.direction) {
        Ok(c) => c,
        Err(e) => {
            // An unparseable packet can't be attributed or matched against
            // rules, and there is nothing meaningful to prompt about;
            // apply the configured default policy instead of blindly
            // accepting.
            // The direction is known even when the bytes are not, and the two
            // defaults are not interchangeable: `no_ui_action` may be Allow,
            // while `inbound_action` cannot be - config refuses it precisely so
            // inbound can never default-permit. A crafted inbound packet that
            // fails to parse must not be the way round that.
            let action = if meta.direction == Direction::Inbound {
                deps.engine.inbound_default()
            } else {
                deps.engine.fallback_verdict().action
            };
            debug!(?meta.direction, "unparseable packet: {e}; applying the default for its direction");
            return PacketOutcome::Silent(nfq_verdict_for(action));
        }
    };

    // A session older than the kernel tables looks new to them, and the first
    // packet of it that this machine sends came here: starting CFC over SSH on
    // a machine that never tracked connections froze the open session. Asked
    // only about a packet that opens nothing, so an ordinary connection pays
    // for a look at its flags.
    if conn.direction == Direction::Outbound
        && conn.protocol == Protocol::Tcp
        && !packet::is_clean_syn(payload)
        && deps.net.is_established(&conn, meta.outdev)
    {
        return PacketOutcome::Silent(NfqVerdict::Accept);
    }

    // What follows sees an inbound packet only from a hook no shipped ruleset
    // uses: `Worker::handle_message` has taken those addressed to this
    // machine.
    //
    // Inbound is not asked, rather than asked and told nothing.
    //
    // `socket_owner` searches for a socket already holding this 4-tuple.
    // An inbound SYN has none - nothing has accepted it yet - so the search
    // could only ever miss, and missing meant reading /proc/net/tcp and
    // /proc/net/tcp6: 2.40 ms per packet for an answer of `None`.
    //
    // The resolver refuses inbound too. Two locks for one hole, because this
    // one is silent: the verdict is identical either way, so nothing would
    // have failed - the firewall would just be fourteen times slower on the
    // inbound side and say nothing about it.
    //
    // A packet queued without NFQA_UID, while uid reporting is on, has a
    // socket with no file. Mostly the kernel opened it (NFS, Ceph, kernel
    // WireGuard); no fd table holds it, and the search walked every
    // process's fds until its 50 ms budget ran out. An MPTCP subflow is
    // fileless too, but it carries its owner socket's inode, which the
    // search does find. So the search runs once per 5-tuple, and a miss is
    // remembered: retransmits and handshake retries do not pay again.
    let fileless = is_fileless(meta);
    let tuple = socket_tuple(&conn);
    let now = Instant::now();
    let owner = if conn.direction == Direction::Inbound
        || (fileless && deps.unowned.borrow_mut().get(&tuple, now).is_some())
    {
        None
    } else {
        let search = deps.resolver.socket_owner(
            conn.protocol,
            conn.direction,
            conn.src_ip,
            conn.src_port,
            conn.dst_ip,
            conn.dst_port,
            meta.uid,
        );
        match search {
            process_resolve::Search::Found(owner) => Some(owner),
            // Mostly a socket of the kernel, which no search finds. It is not
            // worth a wait.
            _ if fileless => {
                deps.unowned.borrow_mut().insert(tuple, (), now);
                None
            }
            search => {
                let goes_on = search == process_resolve::Search::PutOff;
                *missed = Some(Missed { tuple, goes_on });
                None
            }
        }
    };
    let pid_hint = owner.as_ref().map(process_resolve::SocketOwner::pid);

    // Always allow our own traffic: the daemon's reverse DNS lookups (with
    // `[dns] reverse_lookups` on) would otherwise be judged like any
    // program's, and with no rule for them be prompted or refused. The
    // lookups run off this thread, so nothing here waits for them either way.
    if let Some(pid) = pid_hint {
        if deps.dns.is_self(pid) && meta.uid == Some(0) {
            return PacketOutcome::Silent(NfqVerdict::Accept);
        }
    }

    let (mut proc, unsettled) = match owner.as_ref() {
        Some(owner) => deps.resolver.resolve(owner),
        None => (Process::unknown(0), None),
    };
    // The kernel-reported socket uid/gid come from the sk_buff itself and
    // are authoritative; they override anything the racy /proc walk found
    // (or failed to find).
    if let Some(uid) = meta.uid {
        proc.uid = Some(uid);
    }
    if let Some(gid) = meta.gid {
        proc.gid = Some(gid);
    }

    if let Some(pid) = pid_hint {
        // proc.uid is None when attribution failed entirely; keep it None
        // on the connection too instead of fabricating uid 0.
        conn = conn.with_process(pid, proc.uid);
    } else {
        // No pid, but the kernel may still have told us the uid.
        conn.uid = proc.uid;
    }

    // Cached names never cause network work for a refused flow.
    if let Some((host, verified)) = deps.dns.cached_host(conn.dst_ip) {
        conn = conn.with_host_verified(host, verified);
    }

    // A confined tree always runs as a DynamicUser uid, so no other flow
    // pays for the cgroup read.
    let tree = match proc.uid {
        Some(uid) if confinement::DYNAMIC_UIDS.contains(&uid) => {
            deps.resolver.confined_tree(pid_hint, uid)
        }
        _ => None,
    };
    if let Some(tree) = tree {
        let (verdict, undecided) =
            confined_verdict(&tree, &conn, &proc, meta.loopback, deps.engine);
        if let VerdictSource::Rule(id) = verdict.source {
            deps.engine.count_hit(id);
        }
        return PacketOutcome::Deliver {
            connection: conn,
            process: proc,
            verdict,
            undecided,
        };
    }

    match deps.engine.evaluate(&conn, &proc) {
        Decision::Resolved(verdict) => PacketOutcome::Deliver {
            connection: conn,
            process: proc,
            verdict,
            undecided: None,
        },
        Decision::NeedsPrompt {
            fallback,
            undecided,
            may_refuse,
        } => {
            // A packet of another hook is never asked about: it is not for a
            // program of this machine, so there is nobody to name.
            //
            // `pause` deliberately does not lift this either: pause means
            // "stop asking me", and there is nothing here to ask.
            if conn.direction == Direction::Inbound {
                let verdict = Verdict::from_policy(deps.engine.inbound_default());
                debug!(
                    src = %conn.src_ip,
                    port = conn.dst_port,
                    action = ?verdict.action,
                    "inbound flow matched no rule; applying the inbound default"
                );
                return PacketOutcome::Deliver {
                    connection: conn,
                    process: proc,
                    verdict,
                    undecided: None,
                };
            }
            // Preserve desktop IPC for unmatched local flows after explicit
            // policy has had its say. Neither this nor pause lifts a flow a
            // rule may be about: its identity is incomplete, so it is asked.
            // Without a name nobody is asked, and only a refusal matters.
            let is_open = undecided.is_none() || (!may_refuse && !proc.exe_is_known());
            if meta.loopback && is_open {
                return PacketOutcome::Deliver {
                    connection: conn,
                    process: proc,
                    verdict: Verdict::default_allow(),
                    undecided: None,
                };
            }
            if deps.stats.is_paused() && is_open {
                // Paused means "stop prompting", not "stop filtering":
                // rules above still applied; only unmatched flows pass
                // without a prompt.
                debug!(dst = %conn.dst_ip, "paused: allowing unmatched flow without prompting");
                let verdict = Verdict::default_allow();
                return PacketOutcome::Deliver {
                    connection: conn,
                    process: proc,
                    verdict,
                    undecided: None,
                };
            }
            PacketOutcome::Prompt {
                connection: conn,
                process: proc,
                fallback,
                undecided,
                unsettled: owner.zip(unsettled),
            }
        }
    }
}

/// The verdict for a flow from a confined application tree, and the rule
/// that could not be decided for it, if any.
///
/// The tree's manifest decides, and an ordinary rule can only narrow it: a
/// rule's refusal applies, a rule's Allow only to an approved peer. Nothing
/// here prompts or falls to the default policy. No desktop UI can see a
/// prompt about a DynamicUser uid, so a prompt resolved to `no_ui_action`,
/// which refused the approved peers too; and pause does not widen a tree. A
/// route over lo is refused even to an approved address, as the unit's
/// `RestrictNetworkInterfaces=~lo` refuses it. Rules that may apply but
/// cannot be decided refuse the flow when they could end on a refusal (a
/// hash-pinned Deny over an unhashed image), since a tree cannot be asked.
/// When they could not, the manifest decides: a rule's Allow reaches no peer
/// the manifest does not already allow.
fn confined_verdict(
    tree: &confinement::Tree,
    conn: &Connection,
    proc: &Process,
    loopback: bool,
    engine: &Engine,
) -> (Verdict, Option<uuid::Uuid>) {
    let peer = match conn.direction {
        Direction::Outbound => conn.dst_ip,
        // The destination is an address of this machine.
        Direction::Inbound => conn.src_ip,
    };
    let approved = tree.approves(peer) && !loopback;
    match engine.peek(conn, proc) {
        Decision::Resolved(rule) if rule.action != Action::Allow || approved => (rule, None),
        Decision::NeedsPrompt {
            undecided: Some(id),
            may_refuse: true,
            ..
        } => (Verdict::from_policy(Action::Deny), Some(id)),
        _ => (
            Verdict::from_policy(if approved {
                Action::Allow
            } else {
                Action::Deny
            }),
            None,
        ),
    }
}

/// Maps a policy action onto the kernel verdict. Reject shares Drop with
/// Deny: the difference is the refusal [`Worker::apply_action`] injects
/// alongside it, not the verdict itself.
fn nfq_verdict_for(action: Action) -> NfqVerdict {
    match action {
        Action::Allow => NfqVerdict::Accept,
        Action::Deny | Action::Reject => NfqVerdict::Drop,
    }
}

fn record(stats: &Stats, action: Action) {
    match action {
        Action::Allow => stats.record_allow(),
        Action::Deny | Action::Reject => stats.record_deny(),
    }
}

#[cfg(test)]
mod tests;
