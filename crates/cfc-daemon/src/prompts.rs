//! Prompt router.
//!
//! Bridges the sync NFQUEUE worker (which produces `PromptRequest`s through
//! a bounded tokio mpsc) with async UI subscribers (which receive
//! `PromptEvent`s via a broadcast channel). Outcomes travel back to the
//! worker over the std-mpsc channel as [`RouterMessage`]s.
//!
//! # Exactly-once resolution
//!
//! A question is open, then being answered, then gone. The `pending` map is
//! the arbiter: the timeout sweeper takes only an open question, and
//! [`PromptRouter::claim`] moves one from open to being answered, after which
//! nobody else can answer it and it cannot time out. The holder of the
//! [`Claim`] stores the rule first and releases the packets second. A claim
//! dropped without an outcome (a panic, an aborted task) refuses everything
//! that waits.
//!
//! # Updates
//!
//! One prompt stands for a program, and connections keep joining it. The
//! worker notes them in [`Waiting`]; one task per question publishes the new
//! numbers at most once per [`UPDATE_EVERY`], and [`RouterInner::close`]
//! publishes the end. Every event about a question is sent under the
//! `pending` lock, so a subscriber sees them in order.
//!
//! # Uid-scoped delivery
//!
//! The transport is still a single broadcast, but a prompt is *addressed*:
//! [`should_deliver`] decides, per subscriber, whether it may see a given
//! prompt. `ipc.rs` applies it when handing events to a client stream; the
//! router applies the very same predicate over its [`Census`] of live
//! subscriber uids so the "nobody is listening, answer with `no_ui_action`
//! now" fast path stays truthful. One predicate, two call sites: they cannot
//! drift into a state where a prompt is broadcast that no stream will ever
//! deliver. A prompt about an incoming connection also needs a subscriber
//! that said it can show one ([`reaches`]).
//!
//! # Two packet workers
//!
//! Outgoing and incoming connections have a worker each ([`Workers`]). Every
//! message goes to the one the question came from, told by the direction in
//! its [`ProgramKey`]. The other would ignore it, and the packets would wait
//! for ever.

use crate::blocked::{self, BlockedPrograms, BlockedSink};
use crate::config::DefaultPolicy;
use crate::convert;
use crate::decision::SharedPolicy;
use crate::nfqueue::{PromptTx, VerdictTx};
use crate::question::{ProgramKey, PromptOutcome, PromptRequest, RouterMessage, Waiting};
use crate::stats::Stats;
use cfc_core::{Action, Connection, Direction, Process, Verdict};
use cfc_proto::v1 as pb;
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, trace, warn};

/// May the `StreamPrompts` subscriber running as `subscriber_uid` be shown
/// a prompt about a process owned by `process_uid`?
///
/// Three cases, in the order they matter:
///
/// 1. **Root sees everything.** uid 0 already controls the machine, and the
///    root CLI is the recovery path when no desktop session is up.
/// 2. **Same owner.** A prompt about uid 1000's browser belongs to uid
///    1000's session and nobody else's. This is the actual isolation:
///    another logged-in user's UI is not handed the event at all, so it
///    never learns the prompt id, and `SubmitVerdict`'s audience check
///    refuses it even if the id were guessed.
/// 3. **Unowned traffic is the system's.** `process_uid == None` on an
///    outbound packet means the kernel reported no socket owner (NFQA_UID):
///    the socket has no file, so it is an in-kernel client (the WireGuard,
///    VXLAN or L2TP underlay, SUNRPC/NFS, CIFS, Ceph). A user socket keeps
///    its uid even when the process exits before /proc is read. Kernel
///    traffic belongs to no session, so like a root daemon's it is offered
///    to root only.
///
/// Note the consequence of (2) and (3) with no (1): on a host where the only
/// UI runs as an ordinary user, prompts for *root-owned* processes (system
/// daemons) and for kernel sockets are not delivered to it. They resolve by
/// policy instead - see the fast path in [`PromptRouter::enqueue`]. Run a
/// root subscriber (the CLI) if you want to be asked about them.
pub fn should_deliver(process_uid: Option<u32>, subscriber_uid: u32) -> bool {
    subscriber_uid == 0 || process_uid == Some(subscriber_uid)
}

/// [`should_deliver`], for a prompt about a connection going `direction`.
/// `shows_inbound`: the subscriber said it can show incoming ones. A client
/// from before 0.12 would present the caller as a destination.
fn reaches(
    direction: Direction,
    process_uid: Option<u32>,
    subscriber_uid: u32,
    shows_inbound: bool,
) -> bool {
    (shows_inbound || direction == Direction::Outbound)
        && should_deliver(process_uid, subscriber_uid)
}

/// The way back to each packet worker.
#[derive(Clone)]
pub struct Workers {
    pub outbound: VerdictTx,
    pub inbound: VerdictTx,
}

impl Workers {
    /// A worker that is gone has nothing waiting.
    fn tell(&self, direction: Direction, message: RouterMessage) {
        let worker = match direction {
            Direction::Outbound => &self.outbound,
            Direction::Inbound => &self.inbound,
        };
        let _ = worker.send(message);
    }
}

/// One channel for both, for a daemon without a packet worker or a test that
/// reads both.
impl From<VerdictTx> for Workers {
    fn from(worker: VerdictTx) -> Self {
        Self {
            outbound: worker.clone(),
            inbound: worker,
        }
    }
}

#[derive(Clone)]
pub struct PromptRouter {
    inner: Arc<RouterInner>,
}

/// What the daemon remembers about a prompt between showing it and hearing
/// the answer.
///
/// The router used to keep only the id, which made `SubmitVerdict` decide
/// about a process it could no longer see. The binding restores exactly the
/// two facts the persist path needs: which executable the prompt was about
/// (so a scope the user edited away from it is left alone), and the sha256
/// of the *running image* when that executable lives somewhere a non-root
/// user could rewrite. The hash is computed at prompt time, from
/// `/proc/<pid>/exe` - the bytes the human is actually deciding about - not
/// at submit time, when the process may be gone or may have exec'd into
/// something else, and not from the on-disk path, which can be swapped in
/// the window between exec and prompt.
#[derive(Debug, Clone, Default)]
pub struct PromptBinding {
    /// The resolved executable the prompt was about, when known.
    pub exe: Option<std::path::PathBuf>,
    /// True when the path was judged rewritable by a non-root user at prompt
    /// time, i.e. a persisted allow *should* be hash-bound. Carried so the
    /// submit path can tell "never promised" from "promised and the hash
    /// below is missing" without re-judging a path whose file may have
    /// changed since the judgment that mattered.
    pub hash_expected: bool,
    /// The running image's digest, present only when `hash_expected` and the
    /// bytes could be read within the shared size cap.
    pub sha256: Option<String>,
}

/// Whether a rule can carry this path: the wire holds UTF-8 only, and
/// `reject_unmatchable_exe` has the rest.
pub(crate) fn can_be_named(exe: &Path) -> bool {
    let scope = cfc_core::RuleScope {
        exe_path: Some(exe.to_path_buf()),
        ..cfc_core::RuleScope::any()
    };
    exe.to_str().is_some() && scope.reject_unmatchable_exe().is_ok()
}

impl PromptBinding {
    /// No rule can name the program.
    pub fn cannot_block(&self) -> bool {
        !self.exe.as_ref().is_some_and(|exe| can_be_named(exe))
    }

    /// No standing Allow can be stored for the program: it cannot be named,
    /// or it needs a digest that is missing.
    pub fn cannot_allow(&self) -> bool {
        self.cannot_block() || (self.hash_expected && self.sha256.is_none())
    }
}

/// New questions about incoming connections that may wait for the router.
/// Other machines raise them, so they never share the slots of outgoing ones.
const INBOUND_PROMPTS: usize = 16;

/// Slots in the prompt broadcast: the worker's cap on parked prompts
/// (`nfqueue::MAX_PARKED_PROMPTS`), so a burst the worker accepts fits.
const FEED_CAPACITY: usize = 512;

/// The least time between two events about one question that is still open.
/// A browser opening fifty connections is one update, not fifty.
const UPDATE_EVERY: Duration = Duration::from_secs(1);

/// Prompt ids remembered after a timeout, for an answer that comes too late.
/// See [`PromptRouter::late_answer`].
const TIMED_OUT_KEPT: usize = 512;

/// Who is listening for prompts and may answer them (root, or the official
/// app and tray): peer uid -> its open streams. Read-only watchers are not
/// counted. Maintained by [`PromptSubscription`], which registers on creation
/// and deregisters on drop. The stream task in the `ipc` module drops its
/// subscription as soon as its client hangs up. Shared with the packet
/// worker, which holds the lock only for a lookup.
#[derive(Debug, Default)]
pub struct Census {
    by_uid: Mutex<HashMap<u32, Streams>>,
}

#[derive(Debug, Default, Clone, Copy)]
struct Streams {
    open: usize,
    /// How many of them said that no person is watching.
    unattended: usize,
    /// How many of them can show a question about an incoming connection.
    inbound: usize,
}

impl Census {
    fn register(&self, uid: u32, options: &pb::SubscribeRequest) {
        let mut by_uid = self.by_uid.lock();
        let streams = by_uid.entry(uid).or_default();
        streams.open += 1;
        streams.unattended += usize::from(options.unattended);
        streams.inbound += usize::from(options.inbound);
    }

    fn unregister(&self, uid: u32, options: &pb::SubscribeRequest) {
        let mut by_uid = self.by_uid.lock();
        if let Some(streams) = by_uid.get_mut(&uid) {
            streams.open -= 1;
            streams.unattended -= usize::from(options.unattended);
            streams.inbound -= usize::from(options.inbound);
            if streams.open == 0 {
                by_uid.remove(&uid);
            }
        }
    }

    /// True when at least one live subscriber would actually be handed a
    /// prompt about a process owned by `process_uid` and a connection going
    /// `direction`. Same predicate as the per-stream filter, so "the router
    /// broadcast it" and "some stream will deliver it" mean the same thing.
    pub fn has_audience(&self, direction: Direction, process_uid: Option<u32>) -> bool {
        self.by_uid
            .lock()
            .iter()
            .any(|(&uid, streams)| reaches(direction, process_uid, uid, streams.inbound > 0))
    }

    /// True when a program rather than a person would answer such a prompt.
    /// It is not tired of questions, so quiet periods do not apply.
    pub fn is_unattended(&self, process_uid: Option<u32>) -> bool {
        self.by_uid
            .lock()
            .iter()
            .any(|(&uid, streams)| streams.unattended > 0 && should_deliver(process_uid, uid))
    }
}

/// One event of the prompt feed, with the owner of the process it is about.
/// A `RESOLVED` event names no process, and must still reach only the
/// sessions that were shown the question.
#[derive(Debug, Clone)]
pub struct FeedEvent {
    pub direction: Direction,
    pub owner: Option<u32>,
    pub event: pb::PromptEvent,
}

impl FeedEvent {
    /// Whether it is for a subscriber running as `uid`. `shows_inbound` is
    /// its `SubscribeRequest.inbound`.
    pub fn is_for(&self, uid: u32, shows_inbound: bool) -> bool {
        reaches(self.direction, self.owner, uid, shows_inbound)
    }
}

/// A question that is not over: what the persist path needs, and the event
/// as last published, so a UI that subscribes later (or fell behind the
/// broadcast) can still be shown it with its original deadline.
struct Pending {
    binding: PromptBinding,
    program: ProgramKey,
    /// The shown flow.
    connection: Connection,
    process: Process,
    waiting: Arc<Waiting>,
    /// State OPEN, with the latest numbers and revision.
    event: pb::PromptEvent,
    /// Claimed: nobody else can answer it, and it cannot time out.
    answering: bool,
}

/// What an open question is about, for whoever is about to answer it.
#[derive(Debug, Clone)]
pub struct Question {
    pub program: ProgramKey,
    pub binding: PromptBinding,
    /// The flow the prompt shows.
    pub connection: Connection,
    pub process: Process,
}

impl Pending {
    fn feed(&self, event: pb::PromptEvent) -> FeedEvent {
        FeedEvent {
            direction: self.program.direction,
            owner: self.program.uid,
            event,
        }
    }
}

struct RouterInner {
    /// Questions broadcast to the UI and not yet over. See the module docs.
    pending: Mutex<HashMap<u64, Pending>>,
    /// The last [`TIMED_OUT_KEPT`] prompts that timed out, oldest first.
    timed_out: Mutex<VecDeque<(u64, ProgramKey)>>,
    broadcast_tx: broadcast::Sender<FeedEvent>,
    census: Arc<Census>,
    blocked: Arc<BlockedPrograms>,
    default_policy: SharedPolicy,
    stats: Stats,
    /// Response path back to the NFQUEUE worker threads. std mpsc is
    /// unbounded, so sending from async context never blocks.
    workers: Workers,
}

impl RouterInner {
    /// Copies the current shared policy. SIGHUP swaps it at runtime, so
    /// each read observes the latest reload.
    fn policy(&self) -> DefaultPolicy {
        *self.default_policy.read()
    }

    /// Verbatim, so a policy of `reject` genuinely rejects rather than
    /// quietly dropping (see `Verdict::from_policy`).
    ///
    /// `no_ui_action` and `timeout_action` may be Allow and are about outgoing
    /// connections. An incoming one gets `inbound_action`, which cannot be.
    fn no_ui_verdict(&self, direction: Direction) -> Verdict {
        let policy = self.policy();
        Verdict::from_policy(match direction {
            Direction::Outbound => policy.no_ui_action,
            Direction::Inbound => policy.inbound_action,
        })
    }

    fn timeout_verdict(&self, direction: Direction) -> Verdict {
        let policy = self.policy();
        Verdict::from_policy(match direction {
            Direction::Outbound => policy.timeout_action,
            Direction::Inbound => policy.inbound_action,
        })
    }

    fn tell_worker(&self, direction: Direction, prompt_id: u64, outcome: PromptOutcome) {
        self.workers
            .tell(direction, RouterMessage::Outcome { prompt_id, outcome });
    }

    /// Ends a question for the clients. The packets are the caller's part.
    fn close(&self, pending: &mut HashMap<u64, Pending>, prompt_id: u64) -> Option<Pending> {
        let gone = pending.remove(&prompt_id)?;
        self.stats.prompts_dec();
        let _ = self
            .broadcast_tx
            .send(gone.feed(resolved_event(prompt_id, gone.event.revision + 1)));
        gone.waiting.wake();
        Some(gone)
    }

    /// Applies `timeout_action` to a question nobody answered. One being
    /// answered is left to its [`Claim`].
    fn time_out(&self, prompt_id: u64) {
        let mut pending = self.pending.lock();
        let Some(question) = pending.get(&prompt_id).filter(|p| !p.answering) else {
            return;
        };
        debug!(prompt_id, "prompt timed out");
        let direction = question.program.direction;
        self.tell_worker(
            direction,
            prompt_id,
            PromptOutcome::TimedOut(self.timeout_verdict(direction)),
        );
        if let Some(gone) = self.close(&mut pending, prompt_id) {
            let mut timed_out = self.timed_out.lock();
            if timed_out.len() >= TIMED_OUT_KEPT {
                timed_out.pop_front();
            }
            timed_out.push_back((prompt_id, gone.program));
        }
    }

    /// Publishes what joined the question since its last event, if anything.
    fn publish_update(&self, prompt_id: u64) {
        let mut pending = self.pending.lock();
        let Some(question) = pending.get_mut(&prompt_id) else {
            return;
        };
        if !question.waiting.publish_into(&mut question.event) {
            return;
        }
        question.event.revision += 1;
        let mut event = question.event.clone();
        event.set_state(pb::PromptState::Updated);
        let _ = self.broadcast_tx.send(question.feed(event));
    }

    /// Follows one question until it is over: its updates and its timeout.
    async fn follow(self: Arc<Self>, prompt_id: u64, waiting: Arc<Waiting>, timeout: Duration) {
        let opened = tokio::time::Instant::now();
        let deadline = opened + timeout;
        let mut last_event = opened;
        let mut update_due = None;
        let mut timed_out = false;
        while self.pending.lock().contains_key(&prompt_id) {
            tokio::select! {
                () = tokio::time::sleep_until(deadline), if !timed_out => {
                    timed_out = true;
                    self.time_out(prompt_id);
                }
                () = waiting.changed(), if update_due.is_none() => {
                    update_due = Some(last_event + UPDATE_EVERY);
                }
                // The branch is disabled while nothing is due, so the
                // fallback instant is never slept on.
                () = tokio::time::sleep_until(update_due.unwrap_or(deadline)), if update_due.is_some() => {
                    self.publish_update(prompt_id);
                    last_event = tokio::time::Instant::now();
                    update_due = None;
                }
            }
        }
    }
}

/// "Take this question down": the id, the state and the revision, no more.
pub fn resolved_event(prompt_id: u64, revision: u32) -> pb::PromptEvent {
    pb::PromptEvent {
        prompt_id: prompt_id.to_string(),
        state: pb::PromptState::Resolved as i32,
        revision,
        ..Default::default()
    }
}

impl PromptRouter {
    pub fn new(default_policy: SharedPolicy, stats: Stats, workers: impl Into<Workers>) -> Self {
        let (broadcast_tx, _) = broadcast::channel(FEED_CAPACITY);
        Self {
            inner: Arc::new(RouterInner {
                pending: Mutex::new(HashMap::new()),
                timed_out: Mutex::new(VecDeque::new()),
                broadcast_tx,
                census: Arc::default(),
                blocked: Arc::default(),
                default_policy,
                stats,
                workers: workers.into(),
            }),
        }
    }

    /// Who is listening, for the packet worker.
    pub fn census(&self) -> Arc<Census> {
        self.inner.census.clone()
    }

    /// The programs refused without a rule.
    pub fn blocked(&self) -> &BlockedPrograms {
        &self.inner.blocked
    }

    /// Starts a task that files refused programs, and returns the end of one
    /// packet worker: each needs a task of its own. Needs a running tokio
    /// runtime.
    pub fn spawn_blocked_list(&self) -> BlockedSink {
        let (sink, reports) = BlockedSink::channel();
        tokio::spawn(blocked::run(reports, self.inner.blocked.clone()));
        sink
    }

    /// Starts the pump for questions about incoming connections, and returns
    /// the inbound worker's end of it. Needs a running tokio runtime.
    pub fn spawn_inbound_pump(&self) -> PromptTx {
        let (tx, rx) = mpsc::channel(INBOUND_PROMPTS);
        tokio::spawn(run_router_task(rx, self.clone()));
        tx
    }

    /// Subscribes the peer running as `peer_uid` to the prompt feed.
    ///
    /// The uid is the kernel-reported `SO_PEERCRED` uid of the client, not
    /// anything the client said about itself; it decides which prompts the
    /// subscription may see (see [`should_deliver`]).
    ///
    /// `answering` says whether this peer may answer what it is shown (root,
    /// or the official app and tray). Only such a subscription is counted in
    /// the router's census, until the returned value is dropped: a read-only
    /// watcher sees prompts but is not a UI, so it must not hold a prompt for
    /// `prompt_timeout_secs` that nobody can answer instead of letting
    /// `no_ui_action` apply now.
    pub fn subscribe(&self, peer_uid: u32, answering: bool) -> PromptSubscription {
        self.subscribe_as(peer_uid, answering, pb::SubscribeRequest::default())
    }

    /// [`Self::subscribe`], for a client that said that a program answers its
    /// prompts, or that it can show incoming connections.
    pub fn subscribe_as(
        &self,
        peer_uid: u32,
        answering: bool,
        options: pb::SubscribeRequest,
    ) -> PromptSubscription {
        if answering {
            self.inner.census.register(peer_uid, &options);
        }
        PromptSubscription {
            rx: self.inner.broadcast_tx.subscribe(),
            census: self.inner.census.clone(),
            uid: answering.then_some(peer_uid),
            options,
        }
    }

    /// Whether an answering subscriber may see a prompt about `uid`'s
    /// process.
    #[cfg(test)]
    pub(crate) fn has_answering_ui(&self, uid: u32) -> bool {
        self.inner
            .census
            .has_audience(Direction::Outbound, Some(uid))
    }

    /// What an open question is about, without claiming it.
    pub fn question(&self, prompt_id: &str) -> Option<Question> {
        let prompt_id = prompt_id.parse::<u64>().ok()?;
        let pending = self.inner.pending.lock();
        pending.get(&prompt_id).map(|p| Question {
            program: p.program.clone(),
            binding: p.binding.clone(),
            connection: p.connection.clone(),
            process: p.process.clone(),
        })
    }

    /// Reserves an open question for the caller to answer. `None` if the id
    /// is unknown, already being answered, or over (e.g. it timed out first).
    pub fn claim(&self, prompt_id: &str) -> Option<Claim> {
        let prompt_id = prompt_id.parse::<u64>().ok()?;
        let mut pending = self.inner.pending.lock();
        let question = pending.get_mut(&prompt_id).filter(|p| !p.answering)?;
        question.answering = true;
        Some(Claim {
            inner: self.inner.clone(),
            prompt_id,
            direction: question.program.direction,
            binding: question.binding.clone(),
            settled: false,
        })
    }

    /// Answers the shown flow of an open question, once.
    #[cfg(test)]
    pub(crate) fn submit(&self, prompt_id: &str, verdict: Verdict) -> Option<PromptBinding> {
        let mut claim = self.claim(prompt_id)?;
        claim.send(PromptOutcome::ReleaseShown(verdict));
        Some(claim.binding().clone())
    }

    /// Somebody answered `prompt_id` after it timed out. The answer
    /// authorizes nothing, but a person is there now, so the program is asked
    /// about again at its next connection instead of staying quiet.
    pub fn late_answer(&self, prompt_id: u64) {
        let program = {
            let mut timed_out = self.inner.timed_out.lock();
            let Some(at) = timed_out.iter().position(|(id, _)| *id == prompt_id) else {
                return;
            };
            timed_out.remove(at).map(|(_, program)| program)
        };
        if let Some(program) = program {
            self.inner.blocked.answered_late(&program);
            let direction = program.direction;
            self.inner
                .workers
                .tell(direction, RouterMessage::AnsweredLate(program));
        }
    }

    /// A rule about `program` was stored outside of a prompt. Its open
    /// question, if it has one, ends with the rules judging what waits, and
    /// so does its quiet period. A question somebody is answering is left to
    /// its [`Claim`], whose outcome reads the rules again too.
    pub fn rule_stored(&self, program: ProgramKey) {
        let open = self
            .inner
            .pending
            .lock()
            .iter()
            .find(|(_, question)| question.program == program)
            .map(|(id, _)| id.to_string());
        if let Some(mut claim) = open.and_then(|id| self.claim(&id)) {
            claim.send(PromptOutcome::Rejudge { shown: None });
        }
        let direction = program.direction;
        self.inner
            .workers
            .tell(direction, RouterMessage::LiftQuiet(program));
    }

    /// Incoming connections are not filtered any more, so every open question
    /// about one ends. What waits is refused: the kernel has dropped it with
    /// its table, and the caller tries again. A question somebody is answering
    /// is left to its [`Claim`].
    pub fn close_incoming(&self) {
        let open: Vec<String> = {
            let pending = self.inner.pending.lock();
            let incoming = pending
                .iter()
                .filter(|(_, question)| question.program.direction == Direction::Inbound);
            incoming.map(|(id, _)| id.to_string()).collect()
        };
        for mut claim in open.iter().filter_map(|id| self.claim(id)) {
            claim.send(PromptOutcome::RefuseAll {
                verdict: Verdict::from_policy(Action::Deny),
                quiet: false,
            });
        }
    }

    /// Every question still open, oldest first, as last published. A
    /// subscriber filters it like the live feed. One being answered is left
    /// out: nobody could answer it.
    pub fn open_events(&self) -> Vec<FeedEvent> {
        let pending = self.inner.pending.lock();
        let mut open: Vec<_> = pending.iter().filter(|(_, p)| !p.answering).collect();
        open.sort_unstable_by_key(|(id, _)| **id);
        open.into_iter()
            .map(|(_, p)| p.feed(p.event.clone()))
            .collect()
    }

    /// Whether `prompt_id` is not over: open, or being answered.
    pub fn is_pending(&self, prompt_id: u64) -> bool {
        self.inner.pending.lock().contains_key(&prompt_id)
    }

    fn enqueue(&self, req: PromptRequest, binding: PromptBinding) {
        let prompt_id = req.prompt_id;
        let owner_uid = req.process.uid;
        let direction = req.program.direction;
        // Read the shared policy at prompt-creation time so a SIGHUP
        // reload affects every subsequent prompt without a restart.
        let timeout = Duration::from_secs(self.inner.policy().prompt_timeout_secs as u64);

        // If no UI *that may see this prompt* is subscribed, the prompt
        // would just expire to default. Cut the round-trip: answer
        // immediately with no_ui_action. Asking the census rather than
        // `broadcast_tx.receiver_count()` is what keeps that honest now
        // that delivery is uid-scoped: a prompt for uid 1001's process
        // with only uid 1000's UI connected has no audience, and saying
        // "no UI" is the truth for it - waiting out prompt_timeout_secs
        // would stall the packet for nothing and then answer with the
        // wrong knob (timeout_action instead of no_ui_action).
        if !self.inner.census.has_audience(direction, owner_uid) {
            trace!(
                prompt_id,
                owner_uid = ?owner_uid,
                "no UI subscriber may see this prompt; answering with no_ui_action"
            );
            let outcome = PromptOutcome::NoUi(self.inner.no_ui_verdict(direction));
            self.inner.tell_worker(direction, prompt_id, outcome);
            return;
        }

        let mut event = pb::PromptEvent {
            prompt_id: prompt_id.to_string(),
            connection: Some(convert::connection_to_pb(&req.connection)),
            // The binding's digest, when there is one, is this process's own.
            process: Some(convert::process_to_pb(&req.process)),
            deadline_unix_ms: chrono::Utc::now().timestamp_millis() + timeout.as_millis() as i64,
            // Said before the user answers, because "your allow will follow
            // the hash, not the path" changes what clicking Allow means.
            binds_to_hash: binding.hash_expected,
            undecided_rule_id: req.undecided.map(|id| id.to_string()).unwrap_or_default(),
            state: pb::PromptState::Open as i32,
            revision: 1,
            cannot_allow_program: binding.cannot_allow(),
            cannot_block_program: binding.cannot_block(),
            ..Default::default()
        };
        req.waiting.publish_into(&mut event);
        let question = Pending {
            binding,
            program: req.program,
            connection: req.connection,
            process: req.process,
            waiting: req.waiting.clone(),
            event: event.clone(),
            answering: false,
        };
        let opening = question.feed(event);

        {
            let mut pending = self.inner.pending.lock();
            pending.insert(prompt_id, question);
            self.inner.stats.prompts_inc();
            if self.inner.broadcast_tx.send(opening).is_err() {
                // All receivers vanished between the census check and the
                // send. Reclaim and fall back.
                self.inner.close(&mut pending, prompt_id);
                let outcome = PromptOutcome::NoUi(self.inner.no_ui_verdict(direction));
                self.inner.tell_worker(direction, prompt_id, outcome);
                return;
            }
        }
        tokio::spawn(self.inner.clone().follow(prompt_id, req.waiting, timeout));
    }
}

/// The right to answer one question, held by one caller at a time.
///
/// [`Claim::send`] tells the worker what to do with the packets; dropping the
/// claim ends the question for the clients. Dropped before an outcome that
/// closes the question was sent, it refuses everything that waits: no packet
/// is left behind a question nobody can answer any more.
pub struct Claim {
    inner: Arc<RouterInner>,
    prompt_id: u64,
    direction: Direction,
    binding: PromptBinding,
    settled: bool,
}

impl Claim {
    /// What the prompt remembered about its process.
    pub fn binding(&self) -> &PromptBinding {
        &self.binding
    }

    pub fn send(&mut self, outcome: PromptOutcome) {
        self.settled |= outcome.closes();
        self.inner
            .tell_worker(self.direction, self.prompt_id, outcome);
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if !self.settled {
            warn!(
                prompt_id = self.prompt_id,
                "a prompt's answer ended without an outcome; refusing what waited"
            );
            self.send(PromptOutcome::RefuseAll {
                verdict: Verdict::from_policy(Action::Deny),
                quiet: false,
            });
        }
        let mut pending = self.inner.pending.lock();
        self.inner.close(&mut pending, self.prompt_id);
    }
}

/// One client's view of the prompt feed.
///
/// Wraps the broadcast receiver together with the peer uid it belongs to,
/// and keeps that uid in the router's [`Census`] for exactly as long
/// as it lives - so the router's "can anyone see this prompt?" question and
/// the stream's "may I show this prompt?" answer are always about the same
/// set of subscribers.
pub struct PromptSubscription {
    rx: broadcast::Receiver<FeedEvent>,
    census: Arc<Census>,
    /// The census entry this subscription holds; `None` for a read-only one.
    uid: Option<u32>,
    options: pb::SubscribeRequest,
}

impl PromptSubscription {
    /// Next event on the feed - including ones this subscriber may not
    /// see. Filtering is the caller's job ([`FeedEvent::is_for`]); the
    /// broadcast is shared, so every subscriber observes every event and
    /// drops what is not addressed to it.
    pub async fn recv(&mut self) -> Result<FeedEvent, broadcast::error::RecvError> {
        self.rx.recv().await
    }
}

impl Drop for PromptSubscription {
    fn drop(&mut self) {
        if let Some(uid) = self.uid {
            self.census.unregister(uid, &self.options);
        }
    }
}

/// Pumps `PromptRequest`s from the NFQUEUE worker into the router.
pub async fn run_router_task(mut prompt_rx: mpsc::Receiver<PromptRequest>, router: PromptRouter) {
    while let Some(req) = prompt_rx.recv().await {
        // Filesystem ownership checks stay off the async threads. The digest
        // belongs to the queued process snapshot, not a later image at its PID.
        let process = req.process.clone();
        let binding = tokio::task::spawn_blocking(move || compute_binding(&process))
            .await
            .unwrap_or_default();
        router.enqueue(req, binding);
    }
    warn!("prompt router channel closed");
}

/// Preserve the identity snapshot recorded for the queued packet.
///
/// The resolver's digest binds an unsealed or unconfirmed path to that
/// snapshot. A sealed path (root-owned, unwritable ancestors all the way up,
/// on a host mount no user made) that the resolver confirmed names the
/// running image keeps path-keyed rules meaningful. An unsealed one means
/// anyone who can write the file inherits every allow its path has earned,
/// which is what binding exists to stop; an unconfirmed one may name a host
/// file the process never ran. Denies never bind
/// (see the persist path): a hash-bound deny is one file swap away from not
/// applying, while the path-bound one covers whatever bytes sit there next.
pub(crate) fn compute_binding(process: &cfc_core::Process) -> PromptBinding {
    if !process.exe_is_known() || !process.exe.is_absolute() {
        return PromptBinding::default();
    }
    let exe = process.exe.clone();
    // Stat failure reads as unsealed: a path that cannot even be examined is
    // certainly not root-sealed. Never re-read a PID here: it may have exec'd
    // or been recycled since the worker recorded this process.
    // The sealed check rejects symlinks instead of re-resolving this snapshot.
    // A sealed path is the host file that was running only when the resolver
    // confirmed the path names the mapped image; an unconfirmed path (another
    // mount namespace) may name a sealed host file the process never ran, so
    // its Allow is bound to the digest of the image it did run.
    if process.exe_confirmed && cfc_core::exe_path::is_root_sealed_image(&exe).unwrap_or(false) {
        return PromptBinding {
            exe: Some(exe),
            hash_expected: false,
            sha256: None,
        };
    }
    let sha256 = process.sha256.clone();
    if sha256.is_none() {
        debug!(
            pid = process.pid,
            exe = %exe.display(),
            "executable is user-writable or its path is unconfirmed, and could not \
             be hashed; an allow cannot be persisted without its image hash"
        );
    }
    PromptBinding {
        exe: Some(exe),
        hash_expected: true,
        sha256,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cfc_core::{Connection, Direction, Process, Protocol, VerdictSource};
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn a_queued_prompt_keeps_its_original_image_digest() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("tool");
        std::fs::write(&exe, b"original image").unwrap();
        let original =
            crate::process_resolve::sha256_file(&exe, cfc_core::rule::SHA256_MAX_LEN).unwrap();
        let process = Process {
            exe: exe.clone(),
            exe_confirmed: true,
            sha256: Some(original.clone()),
            ..Process::unknown(4242)
        };
        std::fs::write(&exe, b"later image").unwrap();
        let binding = compute_binding(&process);
        assert_eq!(binding.exe.as_ref(), Some(&exe));
        assert_eq!(binding.sha256.as_ref(), Some(&original));
    }

    #[test]
    fn a_retargeted_prompt_path_keeps_its_hash_binding() {
        let sealed = std::path::Path::new("/usr/bin/env");
        if !cfc_core::exe_path::is_root_sealed(sealed).unwrap_or(false) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("tool");
        std::os::unix::fs::symlink(sealed, &exe).unwrap();
        let process = Process {
            exe: exe.clone(),
            exe_confirmed: true,
            sha256: Some("ab".repeat(32)),
            ..Process::unknown(4242)
        };
        let binding = compute_binding(&process);
        assert!(binding.hash_expected);
        assert_eq!(binding.exe.as_ref(), Some(&exe));
        assert_eq!(binding.sha256, process.sha256);
    }

    fn dp(prompt_timeout_secs: u32) -> DefaultPolicy {
        DefaultPolicy {
            no_ui_action: Action::Deny,
            timeout_action: Action::Deny,
            inbound_action: Action::Deny,
            prompt_timeout_secs,
            quiet_secs: 600,
        }
    }

    fn shared(dp: DefaultPolicy) -> SharedPolicy {
        Arc::new(parking_lot::RwLock::new(dp))
    }

    /// A prompt about an *unattributed* process (uid `None`), which only a
    /// root subscriber may see.
    fn req(prompt_id: u64) -> PromptRequest {
        req_about(prompt_id, Process::unknown(1))
    }

    fn connection(last_octet: u8) -> Connection {
        Connection::new(
            Protocol::Tcp,
            Direction::Outbound,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            1234,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, last_octet)),
            443,
        )
    }

    fn req_about(prompt_id: u64, process: Process) -> PromptRequest {
        PromptRequest::new(prompt_id, connection(1), process, None)
    }

    /// A prompt about a process owned by `uid`.
    fn req_owned_by(prompt_id: u64, uid: u32) -> PromptRequest {
        req_about(
            prompt_id,
            Process {
                uid: Some(uid),
                ..Process::unknown(1)
            },
        )
    }

    /// One outcome the router sent the worker.
    #[derive(Debug)]
    struct Told {
        prompt_id: u64,
        outcome: PromptOutcome,
        verdict: Verdict,
    }

    /// The next outcome on the worker's channel, if any.
    fn told(rx: &std::sync::mpsc::Receiver<RouterMessage>) -> Option<Told> {
        match rx.try_recv().ok()? {
            RouterMessage::Outcome { prompt_id, outcome } => Some(Told {
                prompt_id,
                outcome,
                verdict: match outcome {
                    PromptOutcome::AnswerShown(v)
                    | PromptOutcome::ReleaseShown(v)
                    | PromptOutcome::TimedOut(v)
                    | PromptOutcome::NoUi(v)
                    | PromptOutcome::RefuseAll { verdict: v, .. } => v,
                    PromptOutcome::Rejudge { .. } => panic!("carries no verdict"),
                },
            }),
            other => panic!("not an outcome: {other:?}"),
        }
    }

    fn user_allow() -> Verdict {
        Verdict {
            action: Action::Allow,
            source: VerdictSource::UserPrompt,
        }
    }

    // -- delivery filter ----------------------------------------------------

    #[test]
    fn a_prompt_goes_to_the_session_that_owns_the_process() {
        assert!(should_deliver(Some(1000), 1000));
        assert!(!should_deliver(Some(1000), 1001));
        assert!(!should_deliver(Some(1001), 1000));
    }

    #[test]
    fn root_sees_every_prompt() {
        for owner in [None, Some(0), Some(1000), Some(u32::MAX)] {
            assert!(should_deliver(owner, 0), "root must see {owner:?}");
        }
    }

    #[test]
    fn a_root_owned_process_is_not_shown_to_an_ordinary_session() {
        // The flip side of "root sees everything": a system daemon's
        // prompt is not another user's business, so only a root subscriber
        // is offered it. With no root UI it resolves by policy.
        assert!(!should_deliver(Some(0), 1000));
        assert!(should_deliver(Some(0), 0));
    }

    #[test]
    fn kernel_socket_traffic_is_offered_to_root_only() {
        // No socket owner means an in-kernel client: system traffic, which
        // no ordinary session may answer for the whole host.
        assert!(should_deliver(None, 0));
        assert!(!should_deliver(None, 1000));
        assert!(!should_deliver(None, 65534));
    }

    #[tokio::test]
    async fn an_unowned_prompt_with_only_a_user_ui_takes_no_ui_action() {
        let (tx, rx) = std::sync::mpsc::channel();
        let stats = Stats::new();
        let router = PromptRouter::new(shared(dp(3600)), stats.clone(), tx);
        let _user_ui = router.subscribe(1000, true);
        router.enqueue(req(12), PromptBinding::default());
        let pv = told(&rx).expect("no_ui_action applies at once");
        assert_eq!(pv.prompt_id, 12);
        assert_eq!(pv.verdict.source, VerdictSource::DefaultPolicy);
        assert_eq!(stats.prompts_pending(), 0);

        let mut root_ui = router.subscribe(0, true);
        router.enqueue(req(13), PromptBinding::default());
        assert!(told(&rx).is_none(), "root's UI owes an answer");
        assert_eq!(root_ui.recv().await.unwrap().event.prompt_id, "13");
    }

    #[tokio::test]
    async fn a_prompt_no_subscriber_may_see_is_answered_immediately() {
        // The fast path must key off "can anyone see this?", not "is
        // anyone connected?" - otherwise this prompt would stall for the
        // whole timeout and then answer with the wrong policy knob.
        let (tx, rx) = std::sync::mpsc::channel();
        let stats = Stats::new();
        let router = PromptRouter::new(shared(dp(3600)), stats.clone(), tx);
        let _sub = router.subscribe(1000, true);

        router.enqueue(req_owned_by(5, 1001), PromptBinding::default());

        let pv = told(&rx).expect("verdict should already be queued");
        assert_eq!(pv.prompt_id, 5);
        assert_eq!(pv.verdict.action, Action::Deny); // no_ui_action
        assert_eq!(pv.verdict.source, VerdictSource::DefaultPolicy);
        // It never became pending, so nothing can answer it late.
        assert_eq!(stats.prompts_pending(), 0);
        assert!(router.submit("5", user_allow()).is_none());
    }

    #[tokio::test]
    async fn a_read_only_subscriber_does_not_count_as_a_ui() {
        let (tx, rx) = std::sync::mpsc::channel();
        let stats = Stats::new();
        let router = PromptRouter::new(shared(dp(3600)), stats.clone(), tx);
        let mut watcher = router.subscribe(1000, false);

        // Only a watcher: no_ui_action now, nothing held for the timeout.
        router.enqueue(req_owned_by(1, 1000), PromptBinding::default());
        let pv = told(&rx).expect("no_ui_action applies immediately");
        assert_eq!(pv.verdict.source, VerdictSource::DefaultPolicy);
        assert_eq!(stats.prompts_pending(), 0);

        // With an answering UI it waits, and the watcher sees it too.
        let _ui = router.subscribe(1000, true);
        router.enqueue(req_owned_by(2, 1000), PromptBinding::default());
        assert!(told(&rx).is_none(), "an answering UI makes the prompt wait");
        assert_eq!(watcher.recv().await.unwrap().event.prompt_id, "2");
    }

    #[tokio::test]
    async fn a_prompt_a_subscriber_may_see_is_broadcast() {
        let (tx, rx) = std::sync::mpsc::channel();
        let stats = Stats::new();
        let router = PromptRouter::new(shared(dp(3600)), stats.clone(), tx);
        let mut sub = router.subscribe(1000, true);

        router.enqueue(req_owned_by(6, 1000), PromptBinding::default());

        assert_eq!(sub.recv().await.unwrap().event.prompt_id, "6");
        assert_eq!(stats.prompts_pending(), 1);
        assert!(told(&rx).is_none(), "the UI owes us an answer");
    }

    #[tokio::test]
    async fn a_root_subscriber_is_an_audience_for_every_prompt() {
        let (tx, rx) = std::sync::mpsc::channel();
        let router = PromptRouter::new(shared(dp(3600)), Stats::new(), tx);
        let mut sub = router.subscribe(0, true);

        router.enqueue(req_owned_by(8, 1001), PromptBinding::default());

        assert_eq!(sub.recv().await.unwrap().event.prompt_id, "8");
        assert!(told(&rx).is_none(), "root's UI owes us an answer");
    }

    #[tokio::test]
    async fn dropping_the_last_subscription_restores_the_no_ui_fast_path() {
        let (tx, rx) = std::sync::mpsc::channel();
        let router = PromptRouter::new(shared(dp(3600)), Stats::new(), tx);

        // Two windows for the same uid: the first drop must not deregister
        // the session.
        let sub_a = router.subscribe(1000, true);
        let sub_b = router.subscribe(1000, true);
        drop(sub_a);
        router.enqueue(req_owned_by(1, 1000), PromptBinding::default());
        assert!(told(&rx).is_none(), "uid 1000 still has a UI open");

        drop(sub_b);
        router.enqueue(req_owned_by(2, 1000), PromptBinding::default());
        assert_eq!(
            told(&rx).expect("no UI left; answer now").prompt_id,
            2,
            "the census must forget a closed subscription"
        );
    }

    // -- resolution paths ---------------------------------------------------

    #[tokio::test]
    async fn no_ui_reject_policy_stays_reject() {
        // A `no_ui_action = "reject"` policy must reach the worker as
        // Reject so the refusal is injected; collapsing it to Deny would
        // make the configured policy a lie.
        let policy = DefaultPolicy {
            no_ui_action: Action::Reject,
            timeout_action: Action::Reject,
            inbound_action: Action::Deny,
            prompt_timeout_secs: 15,
            quiet_secs: 600,
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let router = PromptRouter::new(shared(policy), Stats::new(), tx);
        router.enqueue(req(11), PromptBinding::default());
        let pv = told(&rx).expect("verdict should already be queued");
        assert_eq!(pv.verdict.action, Action::Reject);
        assert_eq!(pv.verdict.source, VerdictSource::DefaultPolicy);
    }

    #[tokio::test]
    async fn no_ui_answers_immediately_with_no_ui_action() {
        let (tx, rx) = std::sync::mpsc::channel();
        let router = PromptRouter::new(shared(dp(15)), Stats::new(), tx);
        router.enqueue(req(7), PromptBinding::default());
        let pv = told(&rx).expect("verdict should already be queued");
        assert_eq!(pv.prompt_id, 7);
        assert_eq!(pv.verdict.action, Action::Deny);
        // Nothing is pending: a late submit is rejected.
        assert!(router.submit("7", user_allow()).is_none());
    }

    #[tokio::test]
    async fn an_undecided_prompt_carries_its_rule_id() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let router = PromptRouter::new(shared(dp(3600)), Stats::new(), tx);
        let mut ui = router.subscribe(1000, true);
        let rule = uuid::Uuid::new_v4();
        router.enqueue(
            PromptRequest {
                undecided: Some(rule),
                ..req_owned_by(3, 1000)
            },
            PromptBinding::default(),
        );
        router.enqueue(req_owned_by(4, 1000), PromptBinding::default());
        assert_eq!(
            ui.recv().await.unwrap().event.undecided_rule_id,
            rule.to_string()
        );
        assert_eq!(ui.recv().await.unwrap().event.undecided_rule_id, "");
    }

    #[tokio::test]
    async fn with_no_answering_ui_an_undecided_prompt_gets_no_ui_action() {
        let (tx, rx) = std::sync::mpsc::channel();
        let router = PromptRouter::new(shared(dp(3600)), Stats::new(), tx);
        let _watcher = router.subscribe(1000, false);
        router.enqueue(
            PromptRequest {
                undecided: Some(uuid::Uuid::new_v4()),
                ..req(9)
            },
            PromptBinding::default(),
        );
        let pv = told(&rx).expect("no_ui_action applies immediately");
        assert_eq!(pv.prompt_id, 9);
        assert_eq!(pv.verdict.source, VerdictSource::DefaultPolicy);
    }

    #[tokio::test]
    async fn user_answer_resolves_exactly_once() {
        let (tx, rx) = std::sync::mpsc::channel();
        let stats = Stats::new();
        let router = PromptRouter::new(shared(dp(3600)), stats.clone(), tx);
        let mut sub = router.subscribe(1000, true);

        router.enqueue(req_owned_by(1, 1000), PromptBinding::default());
        let event = sub.recv().await.unwrap().event;
        assert_eq!(event.prompt_id, "1");
        assert_eq!(stats.prompts_pending(), 1);

        assert!(router.submit("1", user_allow()).is_some());
        assert_eq!(stats.prompts_pending(), 0);
        let pv = told(&rx).unwrap();
        assert_eq!(pv.prompt_id, 1);
        assert_eq!(pv.verdict.action, Action::Allow);

        // A second answer loses: rejected, no duplicate verdict.
        assert!(router.submit("1", user_allow()).is_none());
        assert!(told(&rx).is_none());
    }

    #[tokio::test]
    async fn unknown_or_malformed_prompt_id_rejected() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let router = PromptRouter::new(shared(dp(15)), Stats::new(), tx);
        assert!(router.submit("12345", user_allow()).is_none());
        assert!(router.submit("not-a-number", user_allow()).is_none());
    }

    #[tokio::test]
    async fn policy_reload_applies_to_subsequent_prompts() {
        let (tx, rx) = std::sync::mpsc::channel();
        let policy = shared(dp(15)); // no_ui_action: Deny
        let router = PromptRouter::new(policy.clone(), Stats::new(), tx);

        // No UI subscribed: the fast path answers with no_ui_action.
        router.enqueue(req(1), PromptBinding::default());
        assert_eq!(told(&rx).unwrap().verdict.action, Action::Deny);

        // Swap the shared policy in place (what SIGHUP does in main).
        policy.write().no_ui_action = Action::Allow;

        router.enqueue(req(2), PromptBinding::default());
        assert_eq!(told(&rx).unwrap().verdict.action, Action::Allow);
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_resolves_with_timeout_action() {
        let (tx, rx) = std::sync::mpsc::channel();
        let stats = Stats::new();
        let router = PromptRouter::new(shared(dp(1)), stats.clone(), tx);
        let _sub = router.subscribe(1000, true); // keep a UI "connected"

        router.enqueue(req_owned_by(9, 1000), PromptBinding::default());
        assert_eq!(stats.prompts_pending(), 1);

        // Paused time auto-advances past the sweeper's deadline.
        tokio::time::sleep(Duration::from_secs(2)).await;

        let pv = told(&rx).expect("timeout verdict should be queued");
        assert_eq!(pv.prompt_id, 9);
        assert_eq!(pv.verdict.action, Action::Deny);
        assert_eq!(stats.prompts_pending(), 0);
        // The user answering afterwards is a no-op.
        assert!(router.submit("9", user_allow()).is_none());
        assert!(told(&rx).is_none());
    }

    #[test]
    fn a_user_writable_binary_earns_a_hash_binding() {
        // A file of the test's own making stands in for both the rule path
        // and the running image - the ~/.local/bin shape binding exists for.
        // Under root the ancestry judgment flips, so the test skips rather
        // than asserts a coin toss.
        let dir = tempfile::tempdir().expect("tempdir");
        let exe = dir.path().join("tool");
        std::fs::write(&exe, b"#!/bin/sh\nexit 0\n").expect("write");
        if cfc_core::exe_path::is_root_sealed_image(&exe).unwrap_or(false) {
            return;
        }
        let proc = Process {
            pid: 4242,
            exe: exe.clone(),
            exe_confirmed: true,
            sha256: crate::process_resolve::sha256_file(&exe, cfc_core::rule::SHA256_MAX_LEN),
            ..Process::unknown(4242)
        };
        let binding = compute_binding(&proc);
        assert!(
            binding.hash_expected,
            "a user-writable path must expect a hash"
        );
        let sha = binding
            .sha256
            .expect("the image is readable and under the cap");
        assert_eq!(sha.len(), 64);
        assert!(sha.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(binding.exe.as_deref(), Some(exe.as_path()));
    }

    #[test]
    fn an_unavailable_snapshot_digest_cannot_be_recovered_from_a_later_file() {
        // The over-the-cap path: hash_expected stays true - the persist
        // side turns that into a spoken note instead of a silent
        // path-keyed allow - but no digest is produced. A readable later file
        // must not fill in the snapshot's missing identity.
        let dir = tempfile::tempdir().expect("tempdir");
        let exe = dir.path().join("tool");
        std::fs::write(&exe, b"x").expect("write");
        if cfc_core::exe_path::is_root_sealed_image(&exe).unwrap_or(false) {
            return;
        }
        let proc = Process {
            pid: 4242,
            exe: exe.clone(),
            exe_confirmed: true,
            ..Process::unknown(4242)
        };
        let binding = compute_binding(&proc);
        assert!(binding.hash_expected);
        assert!(binding.sha256.is_none());
    }

    #[test]
    fn a_root_sealed_binary_is_left_path_keyed() {
        // /usr/bin/env is root-owned 0755 under root-owned ancestors on any
        // machine these tests run on; if this one is somehow not, the test
        // has nothing true to assert.
        let sealed = std::path::Path::new("/usr/bin/env");
        if !cfc_core::exe_path::is_root_sealed_image(sealed).unwrap_or(false) {
            return;
        }
        let proc = Process {
            pid: std::process::id(),
            exe: sealed.to_path_buf(),
            exe_confirmed: true,
            ..Process::unknown(std::process::id())
        };
        let binding = compute_binding(&proc);
        assert!(!binding.hash_expected);
        assert!(binding.sha256.is_none(), "sealed paths never hash");
    }

    #[test]
    fn an_unconfirmed_sealed_path_is_hash_bound() {
        // A process in its own mount namespace can report /usr/bin/env while
        // running other bytes. The host file being sealed says nothing about
        // that image, so a persisted Allow must carry the image's digest.
        let sealed = std::path::Path::new("/usr/bin/env");
        if !cfc_core::exe_path::is_root_sealed(sealed).unwrap_or(false) {
            return;
        }
        let proc = Process {
            exe: sealed.to_path_buf(),
            exe_confirmed: false,
            sha256: Some("cd".repeat(32)),
            ..Process::unknown(4242)
        };
        let binding = compute_binding(&proc);
        assert!(binding.hash_expected);
        assert_eq!(binding.sha256, proc.sha256);
        assert_eq!(binding.exe.as_deref(), Some(sealed));
    }

    #[test]
    fn an_unattributed_process_earns_no_binding() {
        let binding = compute_binding(&Process::unknown(1));
        assert!(!binding.hash_expected);
        assert!(binding.sha256.is_none());
        assert!(binding.exe.is_none());
    }

    #[tokio::test]
    async fn submit_returns_the_binding_the_prompt_stored() {
        // What travels: enqueue remembers, the event announces, submit
        // returns - the three legs the persist path stands on.
        let (tx, _rx) = std::sync::mpsc::channel();
        let router = PromptRouter::new(shared(dp(3600)), Stats::new(), tx);
        let mut sub = router.subscribe(1000, true);

        let binding = PromptBinding {
            exe: Some(std::path::PathBuf::from("/home/u/.local/bin/tool")),
            hash_expected: true,
            sha256: Some("ab".repeat(32)),
        };
        router.enqueue(req_owned_by(9, 1000), binding);

        let event = sub.recv().await.unwrap().event;
        assert!(event.binds_to_hash, "the prompt must announce the binding");

        let got = router.submit("9", user_allow()).expect("pending");
        assert_eq!(got.sha256.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(
            got.exe.as_deref(),
            Some(std::path::Path::new("/home/u/.local/bin/tool"))
        );
    }

    #[tokio::test]
    async fn a_sealed_prompt_does_not_announce_a_binding() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let router = PromptRouter::new(shared(dp(3600)), Stats::new(), tx);
        let mut sub = router.subscribe(1000, true);
        router.enqueue(req_owned_by(10, 1000), PromptBinding::default());
        let event = sub.recv().await.unwrap().event;
        assert!(!event.binds_to_hash);
    }

    // -- answering ----------------------------------------------------------

    fn user_deny() -> Verdict {
        Verdict {
            action: Action::Deny,
            ..user_allow()
        }
    }

    fn owned_by_1000() -> Process {
        Process {
            uid: Some(1000),
            ..Process::unknown(1)
        }
    }

    /// Question 1 about uid 1000's process, open for `timeout_secs`, with the
    /// worker's end of the channel and that user's app listening.
    fn open_question(
        timeout_secs: u32,
    ) -> (
        PromptRouter,
        std::sync::mpsc::Receiver<RouterMessage>,
        PromptSubscription,
        Arc<Waiting>,
    ) {
        let (tx, rx) = std::sync::mpsc::channel();
        let router = PromptRouter::new(shared(dp(timeout_secs)), Stats::new(), tx);
        let sub = router.subscribe(1000, true);
        let req = req_owned_by(1, 1000);
        let waiting = req.waiting.clone();
        router.enqueue(req, PromptBinding::default());
        (router, rx, sub, waiting)
    }

    #[tokio::test(start_paused = true)]
    async fn a_claimed_question_has_one_answer_and_no_timeout() {
        let (router, rx, _sub, _) = open_question(1);
        let mut claim = router.claim("1").expect("open");
        assert!(router.claim("1").is_none(), "already being answered");
        assert!(router.open_events().is_empty(), "not offered to a late UI");
        assert!(router.is_pending(1), "but not over either");
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(told(&rx).is_none(), "the sweeper left it alone");

        claim.send(PromptOutcome::RefuseAll {
            verdict: user_deny(),
            quiet: true,
        });
        drop(claim);
        let sent = told(&rx).expect("the claim's own outcome");
        assert_eq!(sent.prompt_id, 1);
        assert_eq!(sent.verdict, user_deny());
        assert!(rx.try_recv().is_err(), "and nothing after it");
        assert!(!router.is_pending(1));
    }

    #[tokio::test]
    async fn a_claim_dropped_without_an_outcome_refuses_everything() {
        // Both ways to end early: before anything was sent, and after the
        // shown flow alone was answered.
        for answered in [false, true] {
            let (router, rx, _sub, _) = open_question(3600);
            let mut claim = router.claim("1").unwrap();
            let task = tokio::spawn(async move {
                if answered {
                    claim.send(PromptOutcome::AnswerShown(user_allow()));
                }
                panic!("the answer task died");
            });
            assert!(task.await.is_err());
            if answered {
                assert_eq!(
                    told(&rx).unwrap().outcome,
                    PromptOutcome::AnswerShown(user_allow())
                );
            }
            assert_eq!(
                told(&rx).expect("refused").outcome,
                PromptOutcome::RefuseAll {
                    verdict: Verdict::from_policy(Action::Deny),
                    quiet: false
                }
            );
            assert!(!router.is_pending(1), "and the card goes away");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_an_answer_that_came_too_late_lifts_a_quiet_period() {
        let (router, rx, _sub, _) = open_question(1);
        router.late_answer(1);
        assert!(rx.try_recv().is_err(), "the question is still open");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(matches!(
            told(&rx).unwrap().outcome,
            PromptOutcome::TimedOut(_)
        ));
        router.late_answer(2);
        assert!(rx.try_recv().is_err(), "an id nobody knows");
        router.late_answer(1);
        assert_eq!(
            rx.try_recv().unwrap(),
            RouterMessage::AnsweredLate(req_owned_by(1, 1000).program)
        );
        router.late_answer(1);
        assert!(rx.try_recv().is_err(), "once");
    }

    #[tokio::test]
    async fn a_rule_stored_elsewhere_ends_the_programs_open_question() {
        let (router, rx, _sub, _) = open_question(3600);
        let program = req_owned_by(1, 1000).program;
        let other = req(3).program;
        router.rule_stored(other.clone());
        assert_eq!(rx.try_recv().unwrap(), RouterMessage::LiftQuiet(other));
        assert!(router.is_pending(1), "not about this program");

        router.rule_stored(program.clone());
        assert_eq!(
            rx.try_recv().unwrap(),
            RouterMessage::Outcome {
                prompt_id: 1,
                outcome: PromptOutcome::Rejudge { shown: None }
            }
        );
        let lift = RouterMessage::LiftQuiet(program.clone());
        assert_eq!(rx.try_recv().unwrap(), lift);
        assert!(!router.is_pending(1));

        // One somebody is answering keeps that answer.
        let (router, rx, _sub, _) = open_question(3600);
        let claim = router.claim("1").unwrap();
        router.rule_stored(program);
        assert_eq!(rx.try_recv().unwrap(), lift);
        assert!(rx.try_recv().is_err() && router.is_pending(1));
        drop(claim);
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_prompts_are_remembered_up_to_a_bound() {
        let (tx, rx) = std::sync::mpsc::channel();
        let router = PromptRouter::new(shared(dp(1)), Stats::new(), tx);
        let _sub = router.subscribe(1000, true);
        for id in 0..=TIMED_OUT_KEPT as u64 {
            router.enqueue(req_owned_by(id, 1000), PromptBinding::default());
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        assert_eq!(router.inner.timed_out.lock().len(), TIMED_OUT_KEPT);
        while told(&rx).is_some() {}
        router.late_answer(0);
        assert!(rx.try_recv().is_err(), "the oldest was forgotten");
        router.late_answer(1);
        assert!(rx.try_recv().is_ok());
    }

    // -- updates ------------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn joining_connections_are_published_at_most_once_a_second() {
        let (router, _rx, mut sub, waiting) = open_question(3600);
        let opened = tokio::time::Instant::now();
        let open = sub.recv().await.unwrap().event;
        assert_eq!(open.state(), pb::PromptState::Open);
        assert_eq!((open.revision, open.waiting_connections), (1, 1));
        assert!(open.cannot_allow_program && open.cannot_block_program);

        // A connection every 10 ms for two and a half seconds.
        tokio::spawn(async move {
            for _ in 0..250 {
                tokio::time::sleep(Duration::from_millis(10)).await;
                waiting.join(&connection(2), &owned_by_1000());
            }
        });
        let mut last = (1, 1);
        for second in 1..=3 {
            let update = sub.recv().await.unwrap().event;
            assert_eq!(update.state(), pb::PromptState::Updated);
            assert_eq!(update.prompt_id, "1");
            assert!(opened.elapsed() >= UPDATE_EVERY * second);
            assert!(update.revision > last.0 && update.waiting_connections > last.1);
            assert_eq!(update.deadline_unix_ms, open.deadline_unix_ms);
            last = (update.revision, update.waiting_connections);
        }
        assert_eq!(last, (4, 251), "the last update has them all");
        let quiet = tokio::time::timeout(Duration::from_secs(30), sub.recv());
        assert!(quiet.await.is_err(), "nothing joined, nothing sent");

        // A UI that comes now is shown the current numbers.
        let late = router.open_events().remove(0).event;
        assert_eq!(late.state(), pb::PromptState::Open);
        assert_eq!((late.revision, late.waiting_connections), last);
    }

    #[tokio::test(start_paused = true)]
    async fn the_end_of_a_question_is_published_once_and_to_its_owner() {
        // Answered, and timed out.
        for answer in [true, false] {
            let (router, _rx, mut sub, waiting) = open_question(5);
            sub.recv().await.unwrap();
            if answer {
                let mut claim = router.claim("1").unwrap();
                claim.send(PromptOutcome::Rejudge { shown: None });
                let not_yet = tokio::time::timeout(Duration::from_secs(1), sub.recv());
                assert!(not_yet.await.is_err(), "the claim is still held");
                drop(claim);
            }
            let end = sub.recv().await.unwrap();
            assert_eq!(end.owner, Some(1000));
            assert_eq!(end.event, resolved_event(1, 2));
            // Something the worker noted too late changes nothing.
            waiting.join(&connection(3), &owned_by_1000());
            let after = tokio::time::timeout(Duration::from_secs(60), sub.recv());
            assert!(after.await.is_err());
        }
    }

    #[test]
    fn the_census_tells_programs_from_people() {
        let census = Census::default();
        let person = pb::SubscribeRequest::default();
        let program = pb::SubscribeRequest {
            unattended: true,
            ..person
        };
        let has_audience = || census.has_audience(Direction::Outbound, Some(1000));
        census.register(1000, &person);
        assert!(has_audience() && !census.is_unattended(Some(1000)));
        census.register(1000, &program);
        census.register(0, &program);
        assert!(census.is_unattended(Some(1000)) && census.is_unattended(None));
        census.unregister(0, &program);
        assert!(!census.is_unattended(None) && !census.is_unattended(Some(1001)));
        census.unregister(1000, &program);
        assert!(has_audience() && !census.is_unattended(Some(1000)));
        census.unregister(1000, &person);
        assert!(!has_audience());
    }

    // -- incoming connections -------------------------------------------------

    fn shows_inbound() -> pb::SubscribeRequest {
        pb::SubscribeRequest {
            inbound: true,
            ..Default::default()
        }
    }

    /// Somebody connects to uid 1000's program.
    fn call(prompt_id: u64) -> PromptRequest {
        let conn = Connection {
            direction: Direction::Inbound,
            ..connection(1)
        };
        PromptRequest::new(prompt_id, conn, owned_by_1000(), None)
    }

    #[tokio::test]
    async fn a_client_that_cannot_show_incoming_connections_is_not_asked() {
        let policy = DefaultPolicy {
            no_ui_action: Action::Allow,
            timeout_action: Action::Allow,
            ..dp(3600)
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let router = PromptRouter::new(shared(policy), Stats::new(), tx);
        let mut old = router.subscribe(1000, true);
        let watcher = router.subscribe_as(1000, false, shows_inbound());
        let stranger = router.subscribe_as(1001, true, shows_inbound());
        router.enqueue(call(1), PromptBinding::default());
        let refused = told(&rx).expect("nobody could be asked");
        assert_eq!(
            refused.verdict,
            Verdict::from_policy(Action::Deny),
            "inbound_action, not no_ui_action"
        );
        // It is still asked about outgoing connections.
        router.enqueue(req_owned_by(2, 1000), PromptBinding::default());
        let event = old.recv().await.unwrap();
        assert_eq!(event.event.prompt_id, "2");
        assert!(event.is_for(1000, false) && !event.is_for(1001, true));
        drop((watcher, stranger));

        let mut new = router.subscribe_as(1000, true, shows_inbound());
        router.enqueue(call(3), PromptBinding::default());
        assert!(told(&rx).is_none(), "somebody owes an answer");
        let event = new.recv().await.unwrap();
        assert_eq!(event.event.prompt_id, "3");
        assert!(event.is_for(1000, true) && event.is_for(0, true));
        assert!(!event.is_for(1000, false) && !event.is_for(0, false));
        assert!(!event.is_for(1001, true));
        drop(new);
        router.enqueue(call(4), PromptBinding::default());
        assert_eq!(told(&rx).expect("it has left").prompt_id, 4);
    }

    #[tokio::test(start_paused = true)]
    async fn every_message_goes_to_the_worker_that_asked() {
        let policy = DefaultPolicy {
            timeout_action: Action::Allow,
            ..dp(1)
        };
        let (outbound, out_rx) = std::sync::mpsc::channel();
        let (inbound, in_rx) = std::sync::mpsc::channel();
        let workers = Workers { outbound, inbound };
        let router = PromptRouter::new(shared(policy), Stats::new(), workers);
        let _ui = router.subscribe_as(1000, true, shows_inbound());
        let caller = |id| router.enqueue(call(id), PromptBinding::default());
        let program = call(1).program;

        // Answered, dropped without an answer, and ended by a rule.
        caller(1);
        assert_eq!(router.question("1").unwrap().program, program);
        router.submit("1", user_allow()).unwrap();
        assert_eq!(told(&in_rx).unwrap().prompt_id, 1);
        caller(2);
        drop(router.claim("2"));
        assert!(matches!(
            told(&in_rx).unwrap().outcome,
            PromptOutcome::RefuseAll { .. }
        ));
        caller(3);
        router.rule_stored(program.clone());
        assert!(matches!(
            in_rx.try_recv().unwrap(),
            RouterMessage::Outcome { prompt_id: 3, .. }
        ));
        assert_eq!(
            in_rx.try_recv().unwrap(),
            RouterMessage::LiftQuiet(program.clone())
        );
        // Not answered in time, whatever `timeout_action` says, then too late.
        caller(4);
        tokio::time::sleep(Duration::from_secs(2)).await;
        let missed = told(&in_rx).unwrap();
        assert!(matches!(missed.outcome, PromptOutcome::TimedOut(_)));
        assert_eq!(missed.verdict, Verdict::from_policy(Action::Deny));
        router.late_answer(4);
        assert_eq!(
            in_rx.try_recv().unwrap(),
            RouterMessage::AnsweredLate(program)
        );
        assert!(in_rx.try_recv().is_err() && out_rx.try_recv().is_err());

        router.enqueue(req_owned_by(5, 1000), PromptBinding::default());
        router.submit("5", user_allow()).unwrap();
        assert_eq!(told(&out_rx).unwrap().prompt_id, 5);
        assert!(in_rx.try_recv().is_err());
    }

    #[test]
    fn a_binding_says_which_rules_it_can_carry() {
        let binding = |exe: &str, hash_expected, sha256: Option<&str>| PromptBinding {
            exe: Some(exe.into()),
            hash_expected,
            sha256: sha256.map(str::to_string),
        };
        for (binding, allow, block) in [
            (binding("/usr/bin/curl", false, None), true, true),
            (binding("/home/u/x", true, Some("ab")), true, true),
            (binding("/home/u/electron", true, None), false, true),
            (binding(cfc_core::UNKNOWN_EXE, false, None), false, false),
            (PromptBinding::default(), false, false),
        ] {
            assert_eq!(binding.cannot_allow(), !allow, "{binding:?}");
            assert_eq!(binding.cannot_block(), !block, "{binding:?}");
        }
    }
}
