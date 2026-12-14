//! NFQUEUE intercept worker.
//!
//! A dedicated blocking thread owns the packet queue exclusively and runs
//! [`Worker::run`]. Per-packet decision logic lives in the pure
//! [`handle_packet`] pipeline (parse -> self-DNS bypass -> process
//! attribution -> hostname attach -> rule evaluation), which is unit-tested
//! without root through the [`ProcessResolver`] / [`HostCache`] seams; the
//! loop wrapped around it -- prompt dedup, verdict fan-out, recv error
//! budget, shutdown -- is unit-tested through the [`PacketQueue`] seam.
//!
//! Prompting is asynchronous: packets awaiting a user verdict are parked in
//! the worker's `waiters` table while the rest of the datapath keeps
//! verdicting, so a single unanswered prompt no longer stalls every flow
//! behind it. Repeat SYNs and parallel connections of the same flow attach
//! to the already-outstanding prompt instead of re-prompting -- up to
//! [`MAX_PACKETS_PER_PROMPT`] of them; past that, extra packets are refused
//! rather than given a kernel queue slot (see [`overflow_refusal`]).
//!
//! Channel topology:
//!
//! ```text
//! worker --PromptRequest (tokio mpsc)--> prompt router (async)
//! worker <--PromptVerdict (std mpsc)---- prompt router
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
//!   `nfq` 0.2 keeps the netlink socket's descriptor private (no
//!   `AsRawFd`, no `SO_RCVTIMEO` setter), so the queue can neither be
//!   `poll()`ed with a timeout nor shut down; and closing a descriptor
//!   another thread is blocked on is unsound anyway (the number is free
//!   for reuse the moment it is closed).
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
//! been off since 0.7.0 and is gone. If `nfq` ever exposes the netlink fd,
//! move the idle wait to a `poll()` on it: that buys back the added latency
//! *and* keeps the bounded stop.

use crate::config::NfqConfig;
use crate::confinement;
use crate::decision::{Decision, Engine};
use crate::dns::DnsCache;
use crate::ipc::EventSink;
use crate::packet;
use crate::process_resolve;
use crate::reject::Rejecter;
use crate::stats::Stats;
use anyhow::Context as _;
use cfc_core::{Action, Connection, Direction, Process, Protocol, Verdict, VerdictSource};
use nfq::{Message, Queue, Verdict as NfqVerdict};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, trace, warn};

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
/// Not a UI limit - it is one axis of a residency bound, and it is worth
/// being explicit that it is only one: this caps how many prompts hold
/// packets, [`MAX_PACKETS_PER_PROMPT`] caps how many packets each of them
/// holds. Every parked packet pins the 68 KiB buffer it arrived in *and* a
/// slot in the kernel queue, so the two caps together are worth
/// 512 x 4 = 2048 packets: ~136 MB of worst-case residency inside the
/// packet worker, and half the default 4096-slot queue. Neither cap bounds
/// anything alone - this one sat at 1 while a single chatty flow parked
/// packets without limit, because [`FlowKey`] folds a whole flow onto one
/// prompt.
const MAX_PARKED_PROMPTS: usize = 512;

/// How many packets one prompt may hold parked at once, first one included.
///
/// The scarce resource is not daemon memory but the kernel queue: an
/// enqueued packet keeps one of the `queue_max_len` slots (4096 by default,
/// set at bind time in [`spawn`]) until its verdict, and [`FlowKey`]
/// deliberately folds every packet of a flow onto one prompt. Without this
/// bound, one unanswered prompt over a chatty flow - unreplied UDP is
/// conntrack-NEW on every datagram, so each one is queued - filled the
/// whole queue inside a single prompt timeout, and the kernel then dropped
/// every ct-state-new packet machine-wide, inbound included.
/// [`MAX_PARKED_PROMPTS`] never fired against it: `waiters.len()` sat at 1.
///
/// Four covers what riding exists for - the first packet plus a retransmit
/// or a couple of parallel connections - and it is chosen against the
/// queue: one prompt pins at most 4 of 4096 slots, and even all 512
/// prompts at this cap pin 2048, half the default queue, so parked packets
/// can never starve live ones. Overflow is refused instead of given a slot
/// ([`overflow_refusal`]); a dropped SYN is retransmitted, and the retry
/// lands on whatever the answer produced.
const MAX_PACKETS_PER_PROMPT: usize = 4;

/// How many of the [`MAX_PARKED_PROMPTS`] one owner uid may hold.
///
/// Without a share, one user's flood (a scan, a torrent client, a loop over
/// distinct ports) filled the whole backlog, and every other user's new
/// flows were refused without a prompt until those prompts timed out. A
/// quarter keeps one uid from silencing the others while leaving a single
/// desktop user far more open prompts than anyone answers. Flows with no
/// known uid share one bucket.
const MAX_PARKED_PROMPTS_PER_UID: usize = MAX_PARKED_PROMPTS / 4;

/// The verdict for a packet that cannot park while a prompt may be on
/// screen: a prompt at its packet cap, the backlog at its cap, an owner at
/// its share, or a router whose channel is full.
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

/// A flow's protocol, local address and port, remote address and port.
type SocketTuple = (Protocol, IpAddr, u16, IpAddr, u16);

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
/// user and can be allowed by an outbound rule; an inbound flow does neither -
/// it matches a rule or it takes `inbound_action`, which cannot be Allow. So
/// an unexpected hook (someone added a `forward` rule by hand) lands on
/// default-deny rather than on the path that can end in Allow.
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
pub type VerdictTx = Sender<PromptVerdict>;
/// Receiver half of the verdict back-channel, owned by the worker thread.
pub type VerdictRx = Receiver<PromptVerdict>;

/// A request from the NFQUEUE worker to the prompt router asking for a
/// user verdict on a flow.
pub struct PromptRequest {
    /// Worker-allocated id; the router echoes it back in [`PromptVerdict`].
    pub prompt_id: u64,
    pub connection: Connection,
    pub process: Process,
    /// A rule that may apply but cannot be decided, because the process
    /// identity is incomplete. See [`Decision::NeedsPrompt`].
    pub undecided: Option<uuid::Uuid>,
}

/// A resolved prompt flowing back from the router to the worker.
#[derive(Debug, Clone, Copy)]
pub struct PromptVerdict {
    pub prompt_id: u64,
    pub verdict: Verdict,
}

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
            dst = %format_args!("{}:{}", $obs.connection.dst_ip, $obs.connection.dst_port),
            undecided_rule = ?$obs.undecided,
            "connection blocked"
        )
    };
}

/// "connection blocked" lines written at info per [`REFUSAL_LOG_WINDOW`].
///
/// Each line is a synchronous write to journald from the only datapath
/// thread, and a remote scan against the inbound chain or a local loop
/// against a Deny rule chooses how many there are. Past the budget a
/// refusal is logged at debug and counted, and one summary line per window
/// says how many. 20 a second is about 600 per 30 s, far under journald's
/// default per-unit limit of 10000, so a flood can no longer push the
/// control-plane audit lines ("rule upserted", "authorized") out of the
/// journal. Every refusal is still queued for the event log; rows a full
/// queue could not take are counted in EventSink's own "events were not
/// persisted" warning.
const REFUSAL_LINES_PER_WINDOW: u32 = 20;
const REFUSAL_LOG_WINDOW: Duration = Duration::from_secs(1);

/// The worker's budget for "connection blocked" lines; see
/// [`REFUSAL_LINES_PER_WINDOW`]. Owned by the worker thread, so no lock.
#[derive(Debug)]
struct RefusalLog {
    window_start: Instant,
    logged: u32,
    suppressed: u64,
}

impl RefusalLog {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            logged: 0,
            suppressed: 0,
        }
    }

    /// Whether this refusal gets its own info line.
    fn admit(&mut self, now: Instant) -> bool {
        self.roll(now);
        if self.logged < REFUSAL_LINES_PER_WINDOW {
            self.logged += 1;
            true
        } else {
            self.suppressed += 1;
            false
        }
    }

    /// Closes the window once it has run its length, writing the summary
    /// line if anything was held back. Returns how many were. Called on
    /// every loop turn too, so the summary comes out when a flood stops.
    fn roll(&mut self, now: Instant) -> u64 {
        if now.saturating_duration_since(self.window_start) < REFUSAL_LOG_WINDOW {
            return 0;
        }
        let suppressed = std::mem::take(&mut self.suppressed);
        if suppressed > 0 {
            info!(
                suppressed,
                "connection blocked: {suppressed} more refused packets were counted but not logged one by one (journal budget); each was queued for the event log, and rows the queue could not take are reported as \"events were not persisted\""
            );
        }
        self.window_start = now;
        self.logged = 0;
        suppressed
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
    /// Resolves when the worker leaves its loop: `Ok` on a requested stop,
    /// `Err` once the recv error budget is exhausted.
    pub task: JoinHandle<anyhow::Result<()>>,
    /// Watchdog liveness cell (see [`Worker::last_activity`]) for main's
    /// WATCHDOG=1 heartbeat task.
    pub last_activity: Arc<AtomicI64>,
    /// Shutdown request, observed at the top of every loop iteration.
    stop: Arc<AtomicBool>,
}

impl NfqHandles {
    /// Handles for a daemon that never bound a queue (`--dry-run`): the
    /// caller supplies whatever task stands in for the datapath, and the
    /// liveness stamp is fixed at startup (main skips the staleness check
    /// entirely in dry-run mode).
    pub fn inert(task: JoinHandle<anyhow::Result<()>>) -> Self {
        Self {
            task,
            last_activity: Arc::new(AtomicI64::new(unix_ms())),
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Asks the worker to leave its loop. Returns immediately; the worker
    /// notices within one [`RECV_POLL_INTERVAL`] plus whatever packet it is
    /// mid-way through.
    ///
    /// `Relaxed` is enough: the flag carries no data, and the only thing
    /// that must happen-before anything is the worker's own return.
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Binds the queue and starts the worker thread.
#[allow(clippy::too_many_arguments)] // shared daemon handles; no new runtime wrapper
pub fn spawn(
    cfg: &NfqConfig,
    engine: Engine,
    prompt_tx: PromptTx,
    verdict_rx: VerdictRx,
    observed_tx: broadcast::Sender<ObservedConnection>,
    stats: Stats,
    events: EventSink,
    dns_cache: DnsCache,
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

    let mut queue = match Queue::open() {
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

    // Queue tuning is best-effort: older kernels reject some of these
    // config messages, which is no reason not to filter at all.
    if let Err(e) = queue.set_queue_max_len(queue_num, cfg.queue_max_len) {
        warn!(
            len = cfg.queue_max_len,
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
    let uid_reported = match queue.set_recv_uid_gid(queue_num, true) {
        Ok(()) => true,
        Err(e) => {
            warn!("enabling NFQUEUE uid/gid reporting failed (older kernel?): {e}");
            false
        }
    };

    info!(
        queue_num,
        queue_max_len = cfg.queue_max_len,
        "NFQUEUE bound, entering recv loop"
    );

    // Opened once here (never per packet) so a missing CAP_NET_RAW is
    // reported exactly once at startup; see [`Rejecter`].
    let rejecter = Rejecter::open();

    let last_activity = Arc::new(AtomicI64::new(unix_ms()));
    let stop = Arc::new(AtomicBool::new(false));
    let worker = Worker {
        queue,
        loopback_ifindex,
        uid_reported,
        engine,
        rejecter,
        prompt_tx,
        verdict_rx,
        observed_tx,
        stats,
        events,
        dns: Box::new(dns_cache),
        resolver: Box::new(ProcfsResolver::default()),
        waiters: HashMap::new(),
        pending_flows: HashMap::new(),
        next_prompt_id: prompt_session_seed(),
        verdict_channel_open: true,
        tuning: Tuning::default(),
        stale_verdicts: 0,
        refusal_log: RefusalLog::new(Instant::now()),
        unowned: unowned_cache(),
        stop: stop.clone(),
        last_activity: last_activity.clone(),
    };
    let blocking = tokio::task::spawn_blocking(move || worker.run());

    let task = tokio::spawn(async move {
        match blocking.await {
            Ok(result) => result,
            Err(e) => Err(anyhow::anyhow!("NFQUEUE blocking task panicked: {e}")),
        }
    });
    Ok(NfqHandles {
        task,
        last_activity,
        stop,
    })
}

/// Identity of a flow for prompt dedup: one outstanding prompt per
/// (UID, process, executable image, destination, protocol). The source port
/// is deliberately not part of the key so SYN retransmits *and* parallel
/// connections from one process to the same destination share a single
/// prompt.
///
/// The process (pid and start time) is part of the key because the prompt
/// shows one process: its command line, working directory and pid. A user's
/// answer is released to every packet parked on the prompt, so a packet
/// from another process of the same image, which the user never saw, must
/// not park there. Another process gets its own prompt.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    origin: FlowOrigin,
    uid: Option<u32>,
    dst_ip: IpAddr,
    dst_port: u16,
    protocol: Protocol,
}

/// Only one process of a known image may share a prompt; uncertain
/// identities never do.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum FlowOrigin {
    /// `sha256` is `None` only for a confirmed root-sealed path. `started_at`
    /// tells a reused pid from the process the prompt showed.
    Exe {
        path: PathBuf,
        sha256: Option<String>,
        pid: u32,
        started_at: chrono::DateTime<chrono::Utc>,
    },
    Unattributed(uuid::Uuid),
}

impl FlowKey {
    fn for_flow(conn: &Connection, proc: &Process) -> Self {
        let origin = match (&proc.sha256, proc.exe_is_known(), proc.uid, proc.started_at) {
            (Some(sha256), true, Some(_), Some(started_at)) => FlowOrigin::Exe {
                path: proc.exe.clone(),
                sha256: Some(sha256.clone()),
                pid: proc.pid,
                started_at,
            },
            // Images over 64 MiB (Chromium, Electron, VS Code) have no
            // digest. A root-sealed image (on a mount no user made) still
            // names one file only root can change, which is why a standing
            // Allow for it is path-only - but only when the path is
            // confirmed to name the mapped file here. A process in another
            // mount namespace can report a host path that names a different
            // file in its own. Without this every packet, retransmits
            // included, opened its own prompt. The test is the prompt
            // binding's, so the two agree on which paths identify an image.
            (None, true, Some(_), Some(started_at))
                if proc.exe_confirmed
                    && cfc_core::exe_path::is_root_sealed_image(&proc.exe).unwrap_or(false) =>
            {
                FlowOrigin::Exe {
                    path: proc.exe.clone(),
                    sha256: None,
                    pid: proc.pid,
                    started_at,
                }
            }
            // Neither a PID without its start time nor a path identifies an
            // unknown execution. Such packets must receive independent
            // authorization.
            _ => FlowOrigin::Unattributed(uuid::Uuid::new_v4()),
        };
        Self {
            origin,
            uid: proc.uid,
            dst_ip: conn.dst_ip,
            dst_port: conn.dst_port,
            protocol: conn.protocol,
        }
    }
}

/// Per-prompt bookkeeping on the worker thread.
struct PendingPrompt<M> {
    flow: FlowKey,
    /// Current closed policy is checked separately for every parked packet.
    packets: Vec<ParkedPacket<M>>,
    /// Applied if the router disappears before answering.
    fallback: Verdict,
}

struct ParkedPacket<M> {
    message: M,
    connection: Connection,
    process: Process,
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
/// - `waiters.len()` == number of outstanding prompts, and every entry
///   holds at least one parked packet.
/// - `pending_flows` and `waiters` form a bijection: each waiter's `flow`
///   maps back to its prompt id and vice versa. Both entries are created
///   together in [`Worker::park_for_prompt`] and removed together in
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
    waiters: HashMap<u64, PendingPrompt<Q::Msg>>,
    pending_flows: HashMap<FlowKey, u64>,
    next_prompt_id: u64,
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
    /// Set by main's shutdown path; observed at the top of every iteration.
    stop: Arc<AtomicBool>,
    /// Watchdog liveness cell shared with main's heartbeat task: the
    /// unix-ms at which the loop last turned. The idle wait is bounded and
    /// nothing on this thread waits for storage. A stale stamp means main
    /// must withhold the WATCHDOG=1 heartbeat.
    last_activity: Arc<AtomicI64>,
}

impl<Q: PacketQueue> Worker<Q> {
    fn run(mut self) -> anyhow::Result<()> {
        // Everything below assumes recv never parks indefinitely; establish
        // that here rather than trusting the caller to have done it.
        self.queue.set_nonblocking(true);

        // This thread is the datapath, and it is the only one. Saying so once
        // here covers everything reached from it, however deep: in particular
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

            match self.queue.recv() {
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
            Ok(pv) => self.resolve_prompt(pv)?,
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
                Ok(pv) => self.resolve_prompt(pv)?,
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
            let verdict = self.waiters[&prompt_id].fallback;
            self.resolve_prompt(PromptVerdict { prompt_id, verdict })?;
        }
        Ok(())
    }

    /// Applies a resolved prompt: verdicts every parked packet, drops the
    /// waiters + pending_flows entries, and records each actual verdict.
    fn resolve_prompt(&mut self, pv: PromptVerdict) -> anyhow::Result<()> {
        let Some(pending) = self.waiters.remove(&pv.prompt_id) else {
            // Late duplicate (the prompt already resolved another way);
            // the first resolution won.
            trace!(
                prompt_id = pv.prompt_id,
                "verdict for already-resolved prompt, ignoring"
            );
            return Ok(());
        };
        self.pending_flows.remove(&pending.flow);

        for packet in pending.packets {
            // Per packet, not per prompt: a Reject response is derived from
            // the individual segment (its sequence numbers, its source
            // port), and parallel connections share one prompt.
            let mut undecided = None;
            let verdict = match self.engine.peek(&packet.connection, &packet.process) {
                // A refusal decided since the prompt opened always wins.
                Decision::Resolved(current) if current.action != Action::Allow => current,
                // So does a rule's Allow over a fallback nobody chose: a rule
                // added while this prompt waited (another prompt's "Allow
                // always" for the same program) must not lose to the timeout
                // Deny. A user's own answer stands.
                Decision::Resolved(current)
                    if matches!(current.source, VerdictSource::Rule(_))
                        && pv.verdict.source == VerdictSource::DefaultPolicy =>
                {
                    current
                }
                // The user's answer applies to a flow whose identity is
                // incomplete: no rule can decide it, that is why it was asked.
                Decision::NeedsPrompt { undecided: u, .. } => {
                    undecided = u;
                    pv.verdict
                }
                _ => pv.verdict,
            };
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
            )?;
        }
        Ok(())
    }

    fn handle_message(&mut self, msg: Q::Msg) -> anyhow::Result<()> {
        let meta = PacketMeta {
            uid: msg.uid(),
            uid_reported: self.uid_reported,
            gid: msg.gid(),
            direction: direction_for_hook(msg.hook()),
            loopback: msg.hook() == NF_INET_LOCAL_OUT
                && self.loopback_ifindex != 0
                && msg.outdev() == self.loopback_ifindex,
        };
        let deps = PipelineDeps {
            engine: &self.engine,
            stats: &self.stats,
            dns: self.dns.as_ref(),
            resolver: self.resolver.as_ref(),
            unowned: &self.unowned,
        };
        match handle_packet(msg.payload(), &meta, &deps) {
            PacketOutcome::Silent(verdict) => self.send_verdict(msg, verdict),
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
            } => self.park_for_prompt(msg, connection, process, fallback, undecided),
        }
    }

    /// Parks a packet awaiting a user verdict. If the flow already has an
    /// outstanding prompt the packet rides it; otherwise a new prompt is
    /// dispatched to the router. A packet that cannot park is answered now:
    /// with [`overflow_refusal`] while a prompt may be on screen, or with
    /// `fallback` (`no_ui_action`) when the router is gone.
    fn park_for_prompt(
        &mut self,
        msg: Q::Msg,
        connection: Connection,
        process: Process,
        fallback: Verdict,
        undecided: Option<uuid::Uuid>,
    ) -> anyhow::Result<()> {
        let flow = FlowKey::for_flow(&connection, &process);
        if let Some(&prompt_id) = self.pending_flows.get(&flow) {
            if let Some(pending) = self.waiters.get_mut(&prompt_id) {
                // Riding is bounded per prompt, not just per table: the cap
                // on `waiters` below counts prompts, and counting prompts
                // bounds nothing when every packet of a flood shares one -
                // which is exactly what `FlowKey` makes them do. Each packet
                // parked here keeps a kernel queue slot until the verdict,
                // so an unbounded ride let one unanswered prompt fill the
                // queue and blackhole every new flow on the machine. Past
                // the cap, overflow is refused.
                if pending.packets.len() >= MAX_PACKETS_PER_PROMPT {
                    trace!(
                        prompt_id,
                        parked = pending.packets.len(),
                        "prompt already holds its packet cap; refusing the overflow"
                    );
                    return self.deliver_unparked(
                        msg,
                        connection,
                        process,
                        overflow_refusal(),
                        undecided,
                    );
                }
                trace!(
                    prompt_id,
                    "flow already prompting; parking packet on existing prompt"
                );
                pending.packets.push(ParkedPacket {
                    message: msg,
                    connection,
                    process,
                });
                return Ok(());
            }
            // The waiters/pending_flows bijection documented on [`Worker`]
            // was violated: a flow points at a prompt that no longer
            // exists. Killing the worker thread over it would take the
            // whole datapath down, so drop the stale mapping and let the
            // packet open a fresh prompt below.
            error!(
                prompt_id,
                "pending_flows entry without matching waiters entry; re-prompting flow"
            );
            self.pending_flows.remove(&flow);
        }

        // A parked packet is not free. Each one holds the nfq `Message` it
        // arrived in, and that owns the 68 KiB netlink receive buffer the
        // kernel copied it into - so 512 unanswered prompts is at least
        // ~34 MB pinned inside the packet worker, and nothing bounded the
        // prompt count. A process opening new flows faster than a human
        // answers bubbles - a torrent client reaching for peers, a scan -
        // reaches that in seconds.
        //
        // Over the cap, refuse, like a saturated router below. That
        // replaces an out-of-memory path with a verdict.
        if self.waiters.len() >= MAX_PARKED_PROMPTS {
            trace!(
                parked = self.waiters.len(),
                "prompt backlog at its cap; refusing rather than parking"
            );
            return self.deliver_unparked(msg, connection, process, overflow_refusal(), undecided);
        }
        // A linear count: at most 512 entries, and only when a new prompt
        // would open.
        let owned = self
            .waiters
            .values()
            .filter(|p| p.flow.uid == flow.uid)
            .count();
        if owned >= MAX_PARKED_PROMPTS_PER_UID {
            trace!(
                uid = ?flow.uid,
                parked = owned,
                "this owner holds its share of the prompt backlog; refusing rather than parking"
            );
            return self.deliver_unparked(msg, connection, process, overflow_refusal(), undecided);
        }

        let prompt_id = self.next_prompt_id;
        self.next_prompt_id = self
            .next_prompt_id
            .checked_add(1)
            .unwrap_or_else(prompt_session_seed);
        let req = PromptRequest {
            prompt_id,
            connection: connection.clone(),
            process: process.clone(),
            undecided,
        };
        match self.prompt_tx.try_send(req) {
            Ok(()) => {
                self.pending_flows.insert(flow.clone(), prompt_id);
                self.waiters.insert(
                    prompt_id,
                    PendingPrompt {
                        flow,
                        packets: vec![ParkedPacket {
                            message: msg,
                            connection,
                            process,
                        }],
                        fallback,
                    },
                );
            }
            // Saturated: the router is alive and a UI may be answering.
            Err(mpsc::error::TrySendError::Full(_)) => {
                trace!("prompt channel full; refusing rather than parking");
                return self.deliver_unparked(
                    msg,
                    connection,
                    process,
                    overflow_refusal(),
                    undecided,
                );
            }
            // Gone: nobody can be asked, which is what `no_ui_action` is for.
            Err(mpsc::error::TrySendError::Closed(_)) => {
                trace!("prompt router gone; applying no_ui_action");
                return self.deliver_unparked(msg, connection, process, fallback, undecided);
            }
        }
        Ok(())
    }

    /// Answers a packet that cannot park right now, with everything a
    /// resolved prompt would have produced: the verdict, the stats count
    /// and the feed entry. Every path that cannot park - a prompt at its
    /// packet cap, the prompt backlog or an owner's share of it at its cap,
    /// a saturated or vanished router - comes through here, because the
    /// backlog-cap branch once applied only the verdict: the flood it
    /// existed for was denied with nothing in the stats, nothing in the
    /// feed, and only a trace line to say so.
    fn deliver_unparked(
        &mut self,
        msg: Q::Msg,
        connection: Connection,
        process: Process,
        verdict: Verdict,
        undecided: Option<uuid::Uuid>,
    ) -> anyhow::Result<()> {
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
        if obs.verdict.action == Action::Allow {
            self.dns.enqueue(obs.connection.dst_ip);
        } else {
            self.events
                .push(crate::convert::event_row_from_observed(&obs));
            if self.refusal_log.admit(Instant::now()) {
                refusal_line!(info, obs);
            } else {
                refusal_line!(debug, obs);
            }
        }
        record(&self.stats, obs.verdict.action);
        let _ = self.observed_tx.send(obs);
        Ok(())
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
    ) -> Option<process_resolve::SocketOwner>;
    fn resolve(&self, owner: &process_resolve::SocketOwner) -> Process;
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
    ) -> Option<process_resolve::SocketOwner> {
        process_resolve::socket_owner(protocol, direction, src_ip, src_port, dst_ip, dst_port, uid)
    }

    fn resolve(&self, owner: &process_resolve::SocketOwner) -> Process {
        owner.resolve()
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
}

/// Environment for [`handle_packet`].
struct PipelineDeps<'a> {
    engine: &'a Engine,
    stats: &'a Stats,
    dns: &'a dyn HostCache,
    resolver: &'a dyn ProcessResolver,
    unowned: &'a std::cell::RefCell<process_resolve::TtlCache<SocketTuple, ()>>,
}

fn unowned_cache() -> std::cell::RefCell<process_resolve::TtlCache<SocketTuple, ()>> {
    std::cell::RefCell::new(process_resolve::TtlCache::new(UNOWNED_TTL, UNOWNED_CAP))
}

/// Outcome of the pure per-packet decision pipeline.
#[derive(Debug)]
enum PacketOutcome {
    /// Immediate verdict with nothing to observe (self traffic, packets we
    /// can't parse). Not counted in stats.
    Silent(NfqVerdict),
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
    /// could not be decided, if that is why.
    Prompt {
        connection: Connection,
        process: Process,
        fallback: Verdict,
        undecided: Option<uuid::Uuid>,
    },
}

/// Pure per-packet decision pipeline: parse -> self-DNS bypass -> process
/// attribution -> hostname attach -> rule evaluation -> outcome. No queue
/// I/O and no channel sends; the worker loop translates the outcome.
fn handle_packet(payload: &[u8], meta: &PacketMeta, deps: &PipelineDeps) -> PacketOutcome {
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
    let fileless = meta.uid_reported && meta.uid.is_none();
    let tuple = (
        conn.protocol,
        conn.src_ip,
        conn.src_port,
        conn.dst_ip,
        conn.dst_port,
    );
    let now = Instant::now();
    let owner = if conn.direction == Direction::Inbound
        || (fileless && deps.unowned.borrow_mut().get(&tuple, now).is_some())
    {
        None
    } else {
        let owner = deps.resolver.socket_owner(
            conn.protocol,
            conn.direction,
            conn.src_ip,
            conn.src_port,
            conn.dst_ip,
            conn.dst_port,
            meta.uid,
        );
        if fileless && owner.is_none() {
            deps.unowned.borrow_mut().insert(tuple, (), now);
        }
        owner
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

    let mut proc = match owner.as_ref() {
        Some(owner) => deps.resolver.resolve(owner),
        None => Process::unknown(0),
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
            ..
        } => {
            // Inbound never asks.
            //
            // The decision the owner took, and it is not a shortcut: nothing
            // comes in without having been authorised, and authorising happens
            // by writing a rule, not by answering a bubble. A prompt per
            // inbound SYN would be a denial of service on the user's attention
            // - an exposed machine is scanned continuously, and the traffic is
            // not caused by anything they did - and prompt fatigue is already
            // in this project's own threat model as a way it gets defeated.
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
            if meta.loopback && undecided.is_none() {
                return PacketOutcome::Deliver {
                    connection: conn,
                    process: proc,
                    verdict: Verdict::default_allow(),
                    undecided: None,
                };
            }
            if deps.stats.is_paused() && undecided.is_none() {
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
    let approved = tree.approves(conn.dst_ip) && !loopback;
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
