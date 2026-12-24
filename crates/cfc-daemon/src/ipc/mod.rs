//! gRPC server over a Unix domain socket.
//!
//! # Trust model
//!
//! The daemon runs as root and controls the machine's packet filter, so the
//! control socket is the whole attack surface. Access is gated in two
//! layers:
//!
//! 1. **The socket file.** After bind, the daemon chowns the socket to
//!    `root:<[ipc] group>` and chmods it `0660`. The kernel therefore
//!    refuses `connect(2)` to anyone outside that group. If the group
//!    cannot be resolved (package installed without the sysusers fragment)
//!    the daemon logs a prominent warning, leaves the socket `0600`
//!    (root-only) and keeps running, so a root CLI still works.
//!
//! 2. **Per-RPC peer identity.** Reading (status, rules, the live feed,
//!    the event log, receiving prompts) is open to every peer that could
//!    connect. In the live feed and the event log a non-root peer sees its
//!    own uid's flows in full and other flows without what the kernel hides
//!    from it ([`convert::redact_connection_event`]).
//!    Changing the firewall (answering a prompt, writing or deleting
//!    rules, pause and resume, importing rules) is open to:
//!    - **root**, and the daemon's own uid (root in production; a process
//!      with the daemon's uid could ptrace it anyway);
//!    - **the official app and tray**: a proved member of the group (the
//!      kernel peer gid, or `/proc/<pid>/status` read between two matching
//!      start-time reads) whose process passes [`crate::official::check`]:
//!      it runs one of the installed, root-sealed `[ipc] official_clients`
//!      binaries, ran their sealing prologue, holds this very connection, is
//!      not traced, runs under no seccomp filter and mapped no executable
//!      file from outside sealed directories. `require_group = false` waives the group proof for
//!      official clients only.
//!
//!    Pause, resume and `ApplyRules` change the whole firewall at once, and
//!    an Allow rule that names no program opens it for every program, so an
//!    official client also needs a polkit authorization for them
//!    ([`crate::polkit`]); root does not. Answering a prompt and editing a
//!    rule that names a program (or denies) never ask for a password.
//!
//!    Every other peer is read-only: its change RPCs get PERMISSION_DENIED
//!    with the reason, its prompt subscription does not count as a UI (so
//!    `no_ui_action` still applies), and it never enters a prompt's audience.
//!
//! Consequence worth stating plainly: group membership alone no longer
//! changes anything. It lets the desktop session read the daemon's state and
//! lets the installed app and tray connect; changes come from those two
//! programs or from `sudo cfc`. Code running *inside* the official app (a
//! preloaded payload that moved itself to anonymous memory, synthetic X11
//! input) is still trusted; see docs/guide/hardening.md.
//!
//! # Prompt ownership
//!
//! Prompts travel on one broadcast, but they are *addressed*. Two steps:
//!
//! 1. **Delivery is uid-scoped.** Each subscriber stream drops events it is
//!    not entitled to see ([`should_deliver`]): a prompt goes to the
//!    session that owns the process it is about, plus root (which sees
//!    everything). A flow with no socket owner (an in-kernel client) goes to
//!    root only. So another user's UI never even learns the prompt id.
//! 2. **Answers are checked against who was told.** A stream records
//!    `prompt_id -> peer uid` as it hands an event to its client
//!    ([`PromptAudience`]) - only for a stream that may answer; `SubmitVerdict`
//!    requires the caller's uid to appear in that prompt's audience. Root may
//!    always answer.
//!
//! Step 2 alone was bookkeeping without teeth - every subscriber received
//! every prompt, so every subscriber was in every audience. Step 1 is what
//! makes the recorded audience mean "the sessions this prompt was for".

use crate::config::IpcConfig;
use crate::convert;
use crate::decision::{Engine, SharedPolicy};
use crate::nfqueue::{ObservedConnection, PromptRequest, PromptTx};
use crate::prompts::{should_deliver, PromptRouter, PromptSubscription};
use crate::stats::Stats;
use crate::storage::{EventFilter, EventRow, RuleStore};
use anyhow::Context;
use futures::StreamExt;
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::ControlFlow;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;
use tonic::transport::server::Connected;
use tonic::{Request, Response, Status};
use tracing::{info, warn};

/// Validates a rule's explicit executable target without blocking IPC.
///
/// `canonicalize` is a synchronous syscall on a path a client supplies, and
/// this runs inside a `#[tonic::async_trait]`
/// handler on the shared runtime. A path under a hung NFS mount or an
/// unreachable autofs trigger would otherwise park a worker thread with no
/// timeout; enough concurrent calls and the prompt-delivery tasks stall, which
/// resolves every waiting connection to `no_ui_action` - Deny. The same
/// reasoning already puts `dns.rs` and `nfqueue.rs`'s blocking calls on the
/// blocking pool.
///
/// Missing canonical targets support preinstallation; aliases, other lookup
/// failures and worker failures refuse the policy write.
///
/// Advisory for paths the unit's sandbox hides: under `ProtectHome` and
/// `PrivateTmp` an alias in `/home` or `/tmp` looks like a target that is not
/// installed yet and is accepted. The CLI and GUI run the same check in the
/// caller's namespace first. The stored path is still matched literally, so
/// such a rule never applies to the alias's target.
async fn resolve_exe_off_thread(scope: &mut cfc_core::RuleScope) -> Result<(), Status> {
    let Some(current) = scope.exe_path.clone() else {
        return Ok(());
    };
    let outcome = tokio::task::spawn_blocking(move || cfc_core::exe_path::resolve_policy(&current))
        .await
        .map_err(|error| {
            Status::internal(format!(
                "executable policy validation worker failed: {error}"
            ))
        })?
        .map_err(Status::invalid_argument)?;
    if let Some(note) = outcome.note() {
        info!("rule exe path: {note}");
    }
    scope.exe_path = Some(outcome.into_path());
    Ok(())
}

/// Whether `rule` sends back the executable path already stored under its id.
///
/// That path was validated when it was written, or predates validation, and
/// sending it back changes nothing about what the rule matches. Validating it
/// again refused every edit of a rule whose target had since become an alias
/// (a package update turned it into a symlink, or a legacy `/bin/curl`), so
/// disabling, renaming or re-importing it failed and only delete was left. A
/// new rule or a changed path is still validated.
fn keeps_stored_exe(stored: &cfc_core::RuleSet, rule: &cfc_core::Rule) -> bool {
    rule.scope.exe_path.is_some()
        && stored
            .rules
            .iter()
            .any(|old| old.id == rule.id && old.scope.exe_path == rule.scope.exe_path)
}

/// Refuses to turn a stored timed rule into an `Always` one under the same
/// id.
fn refuse_timed_to_always(
    existing: &cfc_core::RuleSet,
    rule: &cfc_core::Rule,
) -> Result<(), Status> {
    let was_timed = existing
        .rules
        .iter()
        .any(|old| old.id == rule.id && matches!(old.duration, cfc_core::Duration::Seconds(_)));
    if rule.duration == cfc_core::Duration::Always && was_timed {
        return Err(Status::invalid_argument(
            "a timed rule cannot become Always in place; delete it and create a new rule",
        ));
    }
    Ok(())
}

/// Logs a rule write the daemon refused, with its reason.
///
/// Without it the journal held only successful writes and authorization
/// refusals, so "the client never sent it" and "the daemon refused it" looked
/// the same (issue #46). Authorization refusals are logged by `authorize`.
fn log_refusal(rpc: &'static str, peer: PeerId, status: &Status) {
    warn!(
        rpc,
        peer_uid = peer.uid,
        peer_pid = ?peer.pid,
        code = ?status.code(),
        reason = status.message(),
        outcome = "refused",
        "rule write refused"
    );
}

/// An enabled Allow that names no program: wherever it matches, every
/// program gets through without a prompt, which is a pause for that much of
/// the traffic. One `allow --protocol tcp` is most of one.
fn opens_for_every_program(rule: &cfc_core::Rule) -> bool {
    rule.enabled && rule.action == cfc_core::Action::Allow && !rule.scope.names_program()
}

/// Pins a prompt's Allow to the prompted image when the prompt promised a
/// hash binding; `Ok(true)` when it did. An Allow that names no program is
/// not about the image: [`opens_for_every_program`] gates it instead.
fn bind_prompt_allow(
    rule: &mut cfc_core::Rule,
    binding: &crate::prompts::PromptBinding,
) -> Result<bool, String> {
    if rule.action != cfc_core::Action::Allow
        || !binding.hash_expected
        || !rule.scope.names_program()
    {
        return Ok(false);
    }
    if rule.scope.exe_path != binding.exe || binding.exe.is_none() {
        return Err(
            "the persisted Allow must name the prompted image; its executable path changed".into(),
        );
    }
    let hash = binding
        .sha256
        .as_ref()
        .ok_or("the prompted executable requires a hash, but its image could not be hashed")?;
    if rule
        .scope
        .exe_sha256
        .as_ref()
        .is_some_and(|existing| existing != hash)
    {
        return Err("the persisted Allow hash differs from the prompted image".into());
    }
    rule.scope.exe_sha256 = Some(hash.clone());
    Ok(true)
}

use cfc_proto::v1::{
    firewall_server::{Firewall, FirewallServer},
    ApplyRulesRequest, ApplyRulesResponse, ConnectionEvent, DeleteRuleRequest, DeleteRuleResponse,
    ListEventsRequest, ListEventsResponse, ListRulesRequest, ListRulesResponse, PromptEvent,
    RuleInfo, SetPausedRequest, SetPausedResponse, StatusRequest, StatusResponse, SubscribeRequest,
    UpsertRuleRequest, UpsertRuleResponse, VerdictRequest, VerdictResponse,
};

/// Hard ceiling on a pause, regardless of what a client asks for. A pause
/// is "stop filtering", so it must always end by itself.
const MAX_PAUSE_SECS: u64 = 24 * 60 * 60;

/// How often a running pause compares the wall clock with its deadline.
const PAUSE_CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// How long the daemon may see zero packets before `enforcing` flips false.
const ENFORCING_GRACE_SECS: u64 = 60;

/// Page size used when a client asks for `limit = 0`, and the ceiling on
/// what it may ask for.
const DEFAULT_EVENT_PAGE: u32 = 100;
const MAX_EVENT_PAGE: u32 = 1000;

/// Largest `offset` a `ListEvents` request may skip to.
///
/// `limit` was clamped and `offset` was not, and sqlite pays for a skipped row
/// much as it pays for a returned one: `OFFSET n` steps and discards n rows,
/// applying the `instr(exe, ?)` filter to each, with no index to help. The
/// event table is capped at `[events] max_rows`, so any offset past this can
/// only ever return nothing - clamping it removes no reachable page.
const MAX_EVENT_OFFSET: u32 = 1_000_000;

/// Depth of the datapath -> event-writer queue. The writer batches, so this
/// only needs to absorb a burst, never sustained throughput.
const EVENT_QUEUE_DEPTH: usize = 4096;
/// Rows per database transaction, and the maximum time a row waits for one.
const EVENT_BATCH_ROWS: usize = 256;
const EVENT_BATCH_INTERVAL_SECS: u64 = 1;
/// How often the writer trims the events table to `[events] max_rows`.
const EVENT_PRUNE_INTERVAL_SECS: u64 = 60;
/// Emit a warning every N dropped events rather than once per drop.
const EVENT_DROP_LOG_EVERY: u64 = 1000;

/// Bound on remembered prompt audiences. An answer drops its prompt's entry;
/// a prompt that timed out keeps it until this FIFO cap evicts it (one that
/// took `no_ui_action` was never shown, so it has none). That is on purpose: the owner's late click on an expired
/// card then reads as "too late" (`accepted = false`), while a session that
/// was never told the id still gets PERMISSION_DENIED and so cannot tell a
/// pending id from a resolved one.
const AUDIENCE_CAP: usize = 4096;

/// Open control connections one non-root uid may hold, and all non-root uids
/// together. The unit runs with the default soft limit of 1024 descriptors;
/// the total leaves most of them to the datapath, the store and `/proc`
/// reads. An app, a tray and a few `cfc` calls need well under ten.
const MAX_CONNECTIONS_PER_UID: usize = 32;
const MAX_CONNECTIONS: usize = 256;
/// Open `StreamPrompts` and `StreamConnections` subscriptions one non-root
/// uid may hold, and all non-root uids together. Each holds a task, a queue
/// of up to 256 events and an HTTP/2 send buffer.
const MAX_STREAMS_PER_UID: usize = 16;
const MAX_STREAMS: usize = 256;
/// `ListEvents` calls one non-root uid may have waiting or running, and all
/// non-root uids together. A query that matches nothing scans the whole
/// table (about 20 ms at the default 100 000 rows).
const MAX_EVENT_QUERIES_PER_UID: usize = 2;
const MAX_EVENT_QUERIES: usize = 32;
/// `ListEvents` queries running at once, on the blocking pool. The pool
/// (16 threads) also serves the packet worker, DNS and rule validation.
const EVENT_READERS: usize = 2;
/// Concurrent HTTP/2 streams on one connection. tonic leaves it unlimited.
const MAX_STREAMS_PER_CONNECTION: u32 = 32;
/// A client must send the HTTP/2 connection preface (24 bytes) within this
/// time, or its connection is closed. Otherwise a socket that connects and
/// says nothing holds a descriptor and a slot for good.
const GREETING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const GREETING_BYTES: usize = 24;
/// Pause before accepting again when the daemon is out of descriptors. The
/// listener stays readable while connections wait in the backlog, so an
/// immediate retry fails at once and spins a worker.
const ACCEPT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(100);

// ---------------------------------------------------------------------------
// Per-uid resource caps
// ---------------------------------------------------------------------------

/// Counts something the daemon holds for its peers (connections, streams),
/// capped per uid and in total. Callers do not take a slot for root or the
/// daemon's own uid (see [`privileged`]), so the root CLI always gets in.
///
/// The caps bound the daemon's descriptors and memory. The per-uid share
/// keeps one uid from locking other users out, but that uid can still use
/// up its own share and lock its user's app out. Someone who controls
/// several uids (rootless containers whose subuids keep the socket group,
/// for example) can use up the totals and lock out every other non-root
/// user; root stays reachable.
struct Quota {
    what: &'static str,
    per_uid: usize,
    total: usize,
    /// Slots held per uid, and their sum.
    held: Mutex<(HashMap<u32, usize>, usize)>,
    refused: AtomicU64,
}

impl Quota {
    fn new(what: &'static str, per_uid: usize, total: usize) -> Arc<Self> {
        Arc::new(Self {
            what,
            per_uid,
            total,
            held: Mutex::new((HashMap::new(), 0)),
            refused: AtomicU64::new(0),
        })
    }

    /// A slot for `uid`, or `None` (logged) when its share or the total is
    /// used up.
    fn acquire(self: &Arc<Self>, uid: u32) -> Option<QuotaSlot> {
        let mut held = self.held.lock();
        let (by_uid, total) = &mut *held;
        let mine = by_uid.get(&uid).copied().unwrap_or(0);
        if mine >= self.per_uid || *total >= self.total {
            drop(held);
            // Every 100th, not every one: a refusal loop must not flood the
            // journal.
            let refused = self.refused.fetch_add(1, Ordering::Relaxed);
            if refused.is_multiple_of(100) {
                warn!(
                    peer_uid = uid,
                    held_by_uid = mine,
                    per_uid = self.per_uid,
                    total = self.total,
                    refused = refused + 1,
                    "refusing a {}: the cap is reached",
                    self.what
                );
            }
            return None;
        }
        by_uid.insert(uid, mine + 1);
        *total += 1;
        Some(QuotaSlot {
            quota: self.clone(),
            uid,
        })
    }
}

/// One slot of a [`Quota`], given back on drop.
struct QuotaSlot {
    quota: Arc<Quota>,
    uid: u32,
}

impl Drop for QuotaSlot {
    fn drop(&mut self) {
        let mut held = self.quota.held.lock();
        let (by_uid, total) = &mut *held;
        if let Some(n) = by_uid.get_mut(&self.uid) {
            *n -= 1;
            if *n == 0 {
                by_uid.remove(&self.uid);
            }
        }
        *total -= 1;
    }
}

// ---------------------------------------------------------------------------
// Peer identity and authorization
// ---------------------------------------------------------------------------

/// Credentials of the process on the other end of the connection, as
/// reported by the kernel (`SO_PEERCRED`) - unforgeable by the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerId {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
    pub starttime: Option<u64>,
    /// Inode of the daemon's end of this connection, which names the
    /// client's end through sock_diag. `None` means "never official".
    pub sock_ino: Option<u64>,
}

/// Privilege an RPC requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    /// Observing daemon state: any peer that could connect.
    ReadOnly,
    /// Changing the firewall's behaviour: root, or the official app or tray.
    Control,
    /// A change to the whole firewall at once: as `Control`, and an official
    /// client must also get this polkit action authorized (root need not).
    Elevated(&'static str),
}

/// Where a peer stands for [`Access::Control`], before its image is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gate {
    /// Root, or the daemon's own uid (root in production; a process of the
    /// daemon's uid could ptrace it anyway).
    Privileged,
    /// A group member (or anyone, with `require_group = false`): allowed
    /// only when it is the installed app or tray.
    NeedOfficial,
    /// Not a proved member of the configured group.
    DenyGroup,
}

fn gate(peer_uid: u32, own_uid: u32, group_ok: bool) -> Gate {
    if privileged(peer_uid, own_uid) {
        Gate::Privileged
    } else if group_ok {
        Gate::NeedOfficial
    } else {
        Gate::DenyGroup
    }
}

/// Root, or the daemon's own uid: see [`Gate::Privileged`].
fn privileged(peer_uid: u32, own_uid: u32) -> bool {
    peer_uid == 0 || peer_uid == own_uid
}

/// The official-client check: `official::check` in production, a stub in
/// unit tests. Not reachable from config or from any client.
type OfficialCheck = fn(&PeerId, &[PathBuf]) -> Result<PathBuf, String>;

/// The polkit check: `polkit::check` in production, a stub in unit tests.
type PolkitCheck =
    fn(PeerId, &'static str) -> futures::future::BoxFuture<'static, Result<(), String>>;

/// Outcome of securing the socket file, and the policy knobs that decide
/// what it implies for callers.
#[derive(Debug, Clone)]
struct SocketAuth {
    group: String,
    group_gid: Option<u32>,
    require_group: bool,
}

/// Extracts kernel-reported peer credentials from a request. The server
/// only serves [`PeerStream`], whose connect info is the [`PeerId`] read at
/// accept.
fn peer_of<T>(req: &Request<T>) -> Result<PeerId, Status> {
    req.extensions()
        .get::<PeerId>()
        .copied()
        .ok_or_else(|| Status::permission_denied("connection carries no peer credentials"))
}

struct PeerStream {
    stream: tokio::net::UnixStream,
    peer: PeerId,
    /// This connection's share of [`MAX_CONNECTIONS_PER_UID`]; `None` for a
    /// privileged peer.
    _slot: Option<QuotaSlot>,
    /// Runs until the client has sent [`GREETING_BYTES`]; `None` after.
    greeting: Option<Pin<Box<tokio::time::Sleep>>>,
    received: usize,
}

impl PeerStream {
    /// `Ok(None)` when the peer's uid has used up its connections.
    fn new(
        stream: tokio::net::UnixStream,
        connections: &Arc<Quota>,
        own_uid: u32,
    ) -> std::io::Result<Option<Self>> {
        let credentials = stream.peer_cred()?;
        let uid = credentials.uid();
        let slot = if privileged(uid, own_uid) {
            None
        } else {
            match connections.acquire(uid) {
                Some(slot) => Some(slot),
                None => return Ok(None),
            }
        };
        let pid = credentials.pid();
        let starttime = pid
            .and_then(|pid| u32::try_from(pid).ok())
            .and_then(crate::process_resolve::read_starttime);
        Ok(Some(Self {
            peer: PeerId {
                uid,
                gid: credentials.gid(),
                pid,
                starttime,
                sock_ino: socket_inode(&stream),
            },
            stream,
            _slot: slot,
            greeting: Some(Box::pin(tokio::time::sleep(GREETING_TIMEOUT))),
            received: 0,
        }))
    }
}

/// One accepted connection, as the server should see it: served, dropped
/// (cap reached, or out of descriptors after a pause), or an error to skip.
async fn admit(
    accepted: std::io::Result<tokio::net::UnixStream>,
    connections: &Arc<Quota>,
    own_uid: u32,
) -> Option<std::io::Result<PeerStream>> {
    match accepted {
        Ok(stream) => PeerStream::new(stream, connections, own_uid).transpose(),
        Err(error) if matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
            static STARVED: AtomicU64 = AtomicU64::new(0);
            if STARVED.fetch_add(1, Ordering::Relaxed).is_multiple_of(100) {
                warn!("control socket accept failed ({error}); pausing accepts briefly");
            }
            tokio::time::sleep(ACCEPT_BACKOFF).await;
            None
        }
        Err(error) => Some(Err(error)),
    }
}
fn socket_inode(stream: &tokio::net::UnixStream) -> Option<u64> {
    use std::os::fd::AsRawFd;
    // SAFETY: zeroed stat is valid out-param storage; the fd is open for
    // the duration of the call.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    (unsafe { libc::fstat(stream.as_raw_fd(), &mut st) } == 0).then_some(st.st_ino)
}

impl Connected for PeerStream {
    type ConnectInfo = PeerId;
    fn connect_info(&self) -> PeerId {
        self.peer
    }
}
impl AsyncRead for PeerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        let before = buffer.filled().len();
        let read = Pin::new(&mut this.stream).poll_read(context, buffer);
        if this.greeting.is_some() {
            match &read {
                Poll::Ready(Ok(())) => {
                    this.received += buffer.filled().len() - before;
                    if this.received >= GREETING_BYTES {
                        this.greeting = None;
                    }
                }
                Poll::Pending => {
                    if let Some(deadline) = this.greeting.as_mut() {
                        if std::future::Future::poll(deadline.as_mut(), context).is_ready() {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "the client sent no HTTP/2 preface in time",
                            )));
                        }
                    }
                }
                Poll::Ready(Err(_)) => {}
            }
        }
        read
    }
}
impl AsyncWrite for PeerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

fn peer_is_group_member(peer: PeerId, gid: Option<u32>) -> bool {
    let Some(gid) = gid else {
        return false;
    };
    if peer.gid == gid {
        return true;
    }
    let Some(pid) = peer.pid.filter(|pid| *pid > 0) else {
        return false;
    };
    if peer.starttime.is_none()
        || crate::process_resolve::read_starttime(pid as u32) != peer.starttime
    {
        return false;
    }
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    status_proves_group(&status, peer.uid, gid)
        && crate::process_resolve::read_starttime(pid as u32) == peer.starttime
}

fn status_proves_group(status: &str, uid: u32, gid: u32) -> bool {
    let effective_uid = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|values| values.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u32>().ok());
    effective_uid == Some(uid)
        && status
            .lines()
            .find_map(|line| line.strip_prefix("Groups:"))
            .is_some_and(|groups| {
                groups
                    .split_whitespace()
                    .any(|value| value.parse::<u32>().ok() == Some(gid))
            })
}

// ---------------------------------------------------------------------------
// Prompt ownership
// ---------------------------------------------------------------------------

/// Which peers actually received a given prompt. See the module docs.
#[derive(Default)]
struct PromptAudience {
    inner: Mutex<AudienceInner>,
}

#[derive(Default)]
struct AudienceInner {
    by_prompt: HashMap<u64, HashSet<u32>>,
    /// Insertion order, for FIFO eviction once `AUDIENCE_CAP` is reached.
    order: VecDeque<u64>,
}

impl PromptAudience {
    /// Notes that `uid` was handed `prompt_id`.
    fn record(&self, prompt_id: u64, uid: u32) {
        let mut g = self.inner.lock();
        let first_sighting = !g.by_prompt.contains_key(&prompt_id);
        g.by_prompt.entry(prompt_id).or_default().insert(uid);
        if first_sighting {
            g.order.push_back(prompt_id);
        }
        while g.order.len() > AUDIENCE_CAP {
            if let Some(old) = g.order.pop_front() {
                g.by_prompt.remove(&old);
            }
        }
    }

    /// True when `uid` is entitled to answer `prompt_id`.
    fn allows(&self, prompt_id: u64, uid: u32) -> bool {
        self.inner
            .lock()
            .by_prompt
            .get(&prompt_id)
            .is_some_and(|s| s.contains(&uid))
    }

    /// Drops the bookkeeping for a resolved prompt.
    fn forget(&self, prompt_id: u64) {
        let mut g = self.inner.lock();
        if g.by_prompt.remove(&prompt_id).is_some() {
            g.order.retain(|id| *id != prompt_id);
        }
    }
}

/// How long an answering prompt stream trusts its last official-client
/// check. The full check reads `/proc` and stats every mapped library, and
/// a burst of prompts paid it once each; an upgrade is caught at the first
/// prompt after this interval, and `SubmitVerdict` still checks every
/// answer in full.
const PROMPT_RECHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// A prompt stream forgets the ids it has shown once it remembers this
/// many, keeping the ones still pending.
const SHOWN_PRUNE_AT: usize = 1024;

/// One client's `StreamPrompts` task.
///
/// Besides the live broadcast it shows the client every prompt still
/// pending when an answering client subscribes (a GUI opened from a tray
/// bubble) and again after the client fell behind the broadcast, so a
/// prompt is not lost to the timeout because the UI was late. `shown`
/// keeps the client from getting the same prompt twice.
struct PromptStream {
    peer: PeerId,
    answering: bool,
    /// The control check to repeat and when it last passed; `None` for a
    /// read-only stream.
    recheck: Option<(Control, Option<std::time::Instant>)>,
    shown: HashSet<u64>,
    audience: Arc<PromptAudience>,
    router: PromptRouter,
    tx: mpsc::Sender<Result<PromptEvent, Status>>,
    _slot: Option<QuotaSlot>,
}

impl PromptStream {
    async fn run(mut self, mut sub: PromptSubscription) {
        if self.answering && self.replay().await.is_break() {
            return;
        }
        loop {
            // A client that hung up must leave the census now, not at the
            // next prompt: that prompt would otherwise wait out the timeout
            // for a UI that is gone instead of taking `no_ui_action`.
            let received = tokio::select! {
                () = self.tx.closed() => break,
                received = sub.recv() => received,
            };
            let flow = match received {
                Ok(event) => self.offer(event).await,
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    warn!(
                        peer_uid = self.peer.uid,
                        "prompt stream client lagged by {n} prompts; resending the pending ones"
                    );
                    if self.answering {
                        self.replay().await
                    } else {
                        ControlFlow::Continue(())
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            };
            if flow.is_break() {
                break;
            }
        }
    }

    /// Offers every prompt still pending, oldest first.
    async fn replay(&mut self) -> ControlFlow<()> {
        for event in self.router.pending_events() {
            self.offer(event).await?;
        }
        ControlFlow::Continue(())
    }

    /// Hands `event` to the client when this peer may see it and has not
    /// been shown it yet. `Break` ends the stream.
    async fn offer(&mut self, event: PromptEvent) -> ControlFlow<()> {
        // Addressing: the feed is shared, this stream is not. Skip prompts
        // about another session's process, so this peer never learns the id
        // and never enters the prompt's audience. A prompt with no process
        // info at all (the router always fills it in, so: never) counts as
        // unowned and reaches root only.
        let owner_uid = event.process.as_ref().and_then(|p| p.uid);
        if !should_deliver(owner_uid, self.peer.uid) {
            return ControlFlow::Continue(());
        }
        // The router's ids are always numeric.
        let Ok(id) = event.prompt_id.parse::<u64>() else {
            return ControlFlow::Continue(());
        };
        if self.shown.contains(&id) {
            return ControlFlow::Continue(());
        }
        if let Some((control, checked_at)) = &mut self.recheck {
            if checked_at.is_none_or(|at| at.elapsed() >= PROMPT_RECHECK_EVERY) {
                if let Err(status) = control.standing(self.peer).await {
                    // Ending the stream drops this census entry; the client
                    // resubscribes read-only and is told why.
                    let _ = self.tx.send(Err(status)).await;
                    return ControlFlow::Break(());
                }
                *checked_at = Some(std::time::Instant::now());
            }
        }
        // Record before handing the event over: this subscriber is about to
        // learn the prompt id, so it must be entitled to answer it by the
        // time it can.
        if self.answering {
            self.audience.record(id, self.peer.uid);
        }
        if self.tx.send(Ok(event)).await.is_err() {
            return ControlFlow::Break(());
        }
        self.shown.insert(id);
        if self.shown.len() > SHOWN_PRUNE_AT {
            let router = &self.router;
            self.shown.retain(|id| router.is_pending(*id));
        }
        ControlFlow::Continue(())
    }
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

/// Who may change the firewall: what [`Control::standing`] needs, apart from
/// the service so a prompt stream can ask again while it runs.
#[derive(Clone)]
struct Control {
    auth: SocketAuth,
    /// The daemon's effective uid; see [`Gate::Privileged`].
    own_uid: u32,
    /// `[ipc] official_clients`, bound at startup.
    official_clients: Arc<[PathBuf]>,
    official: OfficialCheck,
}

impl Control {
    /// May `peer` change the firewall? `Ok(None)` for a privileged peer,
    /// `Ok(Some(exe))` for the official app or tray, `Err` (with the reason
    /// the client shows) for everyone else, who is read-only.
    async fn standing(&self, peer: PeerId) -> Result<Option<PathBuf>, Status> {
        let group_ok = !self.auth.require_group || peer_is_group_member(peer, self.auth.group_gid);
        match gate(peer.uid, self.own_uid, group_ok) {
            Gate::Privileged => Ok(None),
            Gate::DenyGroup => Err(Status::permission_denied(format!(
                "firewall changes require root, or the installed Colony Firewall app or \
                 tray run by a member of group '{}'",
                self.auth.group
            ))),
            Gate::NeedOfficial => {
                let (check, list) = (self.official, self.official_clients.clone());
                tokio::task::spawn_blocking(move || check(&peer, &list))
                    .await
                    .unwrap_or_else(|error| Err(format!("the identity check failed ({error})")))
                    .map(Some)
                    .map_err(|reason| {
                        Status::permission_denied(format!(
                            "{}: {reason}. Firewall changes are accepted only from the \
                             installed Colony Firewall app and tray, or from root \
                             (sudo cfc ...).",
                            cfc_proto::READ_ONLY_DENIAL
                        ))
                    })
            }
        }
    }
}

struct FirewallService {
    engine: Engine,
    store: RuleStore,
    observed_tx: broadcast::Sender<ObservedConnection>,
    router: PromptRouter,
    stats: Stats,
    /// Live default policy; SIGHUP swaps it, so status reflects reloads.
    policy: SharedPolicy,
    control: Control,
    polkit: PolkitCheck,
    audience: Arc<PromptAudience>,
    /// Open subscriptions per non-root uid ([`MAX_STREAMS_PER_UID`]).
    streams: Arc<Quota>,
    /// `ListEvents` calls per non-root uid ([`MAX_EVENT_QUERIES_PER_UID`]).
    event_queries: Arc<Quota>,
    /// Permits to run an event query ([`EVENT_READERS`]).
    event_readers: Arc<tokio::sync::Semaphore>,
    /// Wall-clock deadline of the current pause, 0 when not paused. Held
    /// here rather than in `Stats` so the pause timer and `GetStatus` agree.
    resume_at_ms: Arc<AtomicI64>,
    pause_default_secs: u64,
    dry_run: bool,
}

impl FirewallService {
    /// A subscription slot for `peer`: `Ok(None)` for a privileged peer,
    /// RESOURCE_EXHAUSTED once its uid holds [`MAX_STREAMS_PER_UID`].
    fn stream_slot(&self, peer: PeerId) -> Result<Option<QuotaSlot>, Status> {
        if privileged(peer.uid, self.control.own_uid) {
            return Ok(None);
        }
        self.streams.acquire(peer.uid).map(Some).ok_or_else(|| {
            Status::resource_exhausted(format!(
                "uid {} already holds {MAX_STREAMS_PER_UID} prompt and connection \
                 subscriptions (or the daemon holds {MAX_STREAMS}); close one first",
                peer.uid
            ))
        })
    }

    /// Resolves the caller of `rpc` and checks it may perform `level`.
    async fn authorize<T>(
        &self,
        req: &Request<T>,
        rpc: &'static str,
        level: Access,
    ) -> Result<PeerId, Status> {
        let peer = peer_of(req)?;
        if level == Access::ReadOnly {
            return Ok(peer);
        }
        let outcome = match self.control.standing(peer).await {
            // Only an official client is asked; root never is.
            Ok(Some(exe)) => match level {
                Access::Elevated(action) => (self.polkit)(peer, action)
                    .await
                    .map(|()| (Some(exe), Some(action)))
                    .map_err(|reason| {
                        Status::permission_denied(format!("{reason} (polkit action {action})"))
                    }),
                _ => Ok((Some(exe), None)),
            },
            Ok(None) => Ok((None, None)),
            Err(status) => Err(status),
        };
        match outcome {
            Ok((official, polkit)) => {
                info!(
                    rpc,
                    peer_uid = peer.uid,
                    peer_pid = ?peer.pid,
                    auth = if official.is_some() { "official" } else { "privileged" },
                    official_exe = ?official,
                    polkit = ?polkit,
                    "authorized"
                );
                Ok(peer)
            }
            Err(status) => {
                warn!(
                    rpc,
                    peer_uid = peer.uid,
                    peer_pid = ?peer.pid,
                    reason = status.message(),
                    outcome = "permission_denied",
                    "refusing a firewall change"
                );
                Err(status)
            }
        }
    }

    async fn upsert_rule_checked(
        &self,
        peer: PeerId,
        req: UpsertRuleRequest,
    ) -> Result<UpsertRuleResponse, Status> {
        let proto = req
            .rule
            .ok_or_else(|| Status::invalid_argument("rule required"))?;
        let mut rule = convert::rule_from_pb(&proto).map_err(Status::invalid_argument)?;
        self.confirm_generic_allow(peer, &rule)
            .await
            .map_err(Status::permission_denied)?;
        // Every caller must select the canonical mapped target explicitly.
        // Missing targets with unchanged ancestry remain valid for preinstallation.
        if !keeps_stored_exe(&self.engine.snapshot(), &rule) {
            resolve_exe_off_thread(&mut rule.scope).await?;
        }
        self.mutate(move |engine, store| {
            // hit_count and created_at belong to the daemon: a client editing
            // a rule must not be able to rewrite its history, deliberately or
            // (as every read-modify-write client did) by echoing back a count
            // that already included an unflushed delta.
            refuse_timed_to_always(&engine.snapshot(), &rule)?;
            engine.preserve_server_owned(&mut rule);
            store
                .upsert(&rule)
                .map_err(|e| Status::internal(format!("storage: {e}")))?;
            let id = rule.id.to_string();
            info!(
                rpc = "UpsertRule",
                peer_uid = peer.uid,
                peer_pid = ?peer.pid,
                rule_id = %id,
                action = ?rule.action,
                duration = ?rule.duration,
                enabled = rule.enabled,
                outcome = "ok",
                "rule upserted"
            );
            engine.upsert_rule(rule);
            Ok(UpsertRuleResponse { id })
        })
        .await
    }

    async fn apply_rules_checked(
        &self,
        peer: PeerId,
        req: ApplyRulesRequest,
    ) -> Result<ApplyRulesResponse, Status> {
        if req.replace && req.rules.is_empty() {
            return Err(Status::invalid_argument("refusing an empty replacement"));
        }
        let mut pending = Vec::with_capacity(req.rules.len());
        let mut ids = HashSet::new();
        let stored = self.engine.snapshot();
        for proto in req.rules {
            let mut rule = convert::rule_from_pb(&proto).map_err(Status::invalid_argument)?;
            if !ids.insert(rule.id) {
                return Err(Status::invalid_argument("duplicate rule id"));
            }
            if !keeps_stored_exe(&stored, &rule) {
                resolve_exe_off_thread(&mut rule.scope).await?;
            }
            pending.push(rule);
        }
        let replace = req.replace;
        self.mutate(move |engine, store| {
            let existing = engine.snapshot();
            for rule in &mut pending {
                refuse_timed_to_always(&existing, rule)?;
                engine.preserve_server_owned(rule);
            }
            let removed = store
                .apply_rules(&pending, replace)
                .map_err(|e| Status::internal(format!("storage: {e}")))?;
            let assigned: Vec<String> = pending.iter().map(|rule| rule.id.to_string()).collect();
            info!(
                rpc = "ApplyRules",
                peer_uid = peer.uid,
                peer_pid = ?peer.pid,
                replace,
                applied = assigned.len(),
                removed,
                rule_ids = ?assigned,
                outcome = "ok",
                "rules applied"
            );
            let mut final_rules = if replace {
                Vec::new()
            } else {
                engine.snapshot().rules
            };
            final_rules.retain(|rule| !ids.contains(&rule.id));
            final_rules.extend(pending);
            engine.replace_rules(final_rules);
            Ok(ApplyRulesResponse {
                ids: assigned,
                removed: u32::try_from(removed).unwrap_or(u32::MAX),
            })
        })
        .await
    }

    /// Runs a rule-set change on the blocking pool, under the engine's
    /// mutation lock.
    ///
    /// The store commits with `synchronous=FULL`, and a rule change resyncs
    /// the in-kernel layer, which reads `/proc` for every live process.
    /// Neither belongs on the four runtime workers, and a worker waiting for
    /// a parking_lot lock is a worker lost to prompt delivery.
    async fn mutate<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Engine, &RuleStore) -> Result<T, Status> + Send + 'static,
    ) -> Result<T, Status> {
        let (engine, store) = (self.engine.clone(), self.store.clone());
        tokio::task::spawn_blocking(move || {
            let _mutation = engine.lock_mutations();
            work(&engine, &store)
        })
        .await
        .map_err(|error| Status::internal(format!("rule write worker failed: {error}")))?
    }

    /// Stores the standing rule a prompt answer asked for. `Ok` carries the
    /// rule id and a note for the user, `Err` the reason no rule was stored.
    /// The verdict itself has already been applied either way.
    async fn persist_prompt_rule(
        &self,
        peer: PeerId,
        req: &VerdictRequest,
        scope: cfc_proto::v1::RuleScope,
        binding: &crate::prompts::PromptBinding,
    ) -> Result<(uuid::Uuid, String), String> {
        // One authority on what a storable rule is: `rule_from_pb`, the same
        // conversion the UpsertRule path runs, gates and all. This path used
        // to replicate a single gate of the list by hand (`reject_unscoped`),
        // so the *higher volume* of the two paths - every "Allow always"
        // click in the tray, every prompt answered in the GUI - happily
        // persisted scopes UpsertRule refuses: a parent_exe-only scope that
        // matches every process, or the `<unknown>` placeholder as an exe. A
        // copied gate list would just drift again the next time one is added.
        let rule_pb = RuleInfo {
            id: String::new(),
            name: format!("user prompt {}", req.prompt_id),
            enabled: true,
            action: req.action,
            duration: req.duration,
            scope: Some(scope),
            created_at_unix_ms: 0,
            hit_count: 0,
            duration_seconds: 0,
        };
        let mut rule = convert::rule_from_pb(&rule_pb)?;
        // Persist only an explicit mapped target. Checked first, so a
        // refusal here never costs the user a polkit dialog.
        let bound = bind_prompt_allow(&mut rule, binding)?;
        // "Customize" in the app can turn the answer into a rule for every
        // program; that needs what UpsertRule needs.
        self.confirm_generic_allow(peer, &rule).await?;
        resolve_exe_off_thread(&mut rule.scope)
            .await
            .map_err(|status| status.message().to_string())?;
        let note = if bound {
            "the allow is bound to the prompted binary's sha256; a changed file will prompt again"
                .to_string()
        } else {
            String::new()
        };
        let id = rule.id;
        let prompt_id = req.prompt_id.clone();
        self.mutate(move |engine, store| {
            store
                .upsert(&rule)
                .map_err(|e| Status::internal(e.to_string()))?;
            // Logged with the write: a client that hangs up now drops the
            // handler, not this blocking task.
            info!(
                rpc = "SubmitVerdict",
                peer_uid = peer.uid,
                peer_pid = ?peer.pid,
                prompt_id = %prompt_id,
                rule_id = %rule.id,
                action = ?rule.action,
                duration = ?rule.duration,
                "prompt rule stored"
            );
            engine.upsert_rule(rule);
            Ok(())
        })
        .await
        .map_err(|status| status.message().to_string())?;
        Ok((id, note))
    }

    /// From the app or tray, an Allow that applies to every program needs
    /// polkit's [`crate::polkit::GENERIC_ALLOW`]; root never does. `Err` is
    /// the reason to show.
    async fn confirm_generic_allow(
        &self,
        peer: PeerId,
        rule: &cfc_core::Rule,
    ) -> Result<(), String> {
        if !opens_for_every_program(rule)
            || gate(peer.uid, self.control.own_uid, true) == Gate::Privileged
        {
            return Ok(());
        }
        let action = crate::polkit::GENERIC_ALLOW;
        (self.polkit)(peer, action)
            .await
            .map_err(|reason| format!("{reason} (polkit action {action})"))
    }

    fn policy(&self) -> crate::config::DefaultPolicy {
        *self.policy.read()
    }
}

#[tonic::async_trait]
impl Firewall for FirewallService {
    type StreamPromptsStream = tokio_stream::wrappers::ReceiverStream<Result<PromptEvent, Status>>;

    async fn stream_prompts(
        &self,
        req: Request<SubscribeRequest>,
    ) -> Result<Response<Self::StreamPromptsStream>, Status> {
        let peer = self
            .authorize(&req, "StreamPrompts", Access::ReadOnly)
            .await?;
        let slot = self.stream_slot(peer)?;
        // Every peer is shown the prompts addressed to it; only one that may
        // answer them is counted as a UI and enters their audience.
        let answering = match self.control.standing(peer).await {
            Ok(_) => true,
            Err(status) => {
                tracing::debug!(
                    peer_uid = peer.uid,
                    peer_pid = ?peer.pid,
                    reason = status.message(),
                    "read-only prompt subscriber"
                );
                false
            }
        };
        let (tx, rx) = mpsc::channel(64);
        // Subscribed before the replay reads the pending set, so a prompt
        // enqueued in between arrives one way or the other.
        let sub = self.router.subscribe(peer.uid, answering);
        let stream = PromptStream {
            peer,
            answering,
            // Asked again before prompts: an upgrade replaces the binary
            // under a running app or tray, whose answers are then refused.
            // Left counted as a UI, it would hold every prompt for the full
            // timeout.
            recheck: answering.then(|| (self.control.clone(), None)),
            shown: HashSet::new(),
            audience: self.audience.clone(),
            router: self.router.clone(),
            tx,
            _slot: slot,
        };
        tokio::spawn(stream.run(sub));
        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
            rx,
        )))
    }

    async fn submit_verdict(
        &self,
        req: Request<VerdictRequest>,
    ) -> Result<Response<VerdictResponse>, Status> {
        let peer = self
            .authorize(&req, "SubmitVerdict", Access::Control)
            .await?;
        let mut req = req.into_inner();

        // Ownership: only a peer this prompt was actually delivered to may
        // answer it. Root is exempt (it can do everything anyway).
        let numeric_id = req.prompt_id.parse::<u64>().ok();
        if peer.uid != 0 {
            let owned = numeric_id.is_some_and(|id| self.audience.allows(id, peer.uid));
            if !owned {
                warn!(
                    rpc = "SubmitVerdict",
                    peer_uid = peer.uid,
                    peer_pid = ?peer.pid,
                    prompt_id = %req.prompt_id,
                    outcome = "permission_denied",
                    "verdict rejected: prompt was not delivered to this peer"
                );
                return Err(Status::permission_denied(
                    cfc_proto::PROMPT_NOT_DELIVERED_DENIAL,
                ));
            }
        }

        let action = convert::action_from_pb(req.action).map_err(Status::invalid_argument)?;
        let verdict = cfc_core::Verdict {
            action,
            source: cfc_core::VerdictSource::UserPrompt,
        };

        // The prompt is answered FIRST, and the standing rule only follows if
        // the answer landed.
        //
        // The other order persisted unconditionally and then discovered the
        // prompt was gone - so a click on a card whose prompt had already timed
        // out created a permanent rule while every client said "too late". For
        // "Allow always" that is standing network access granted by a click the
        // user was told did nothing. Prompt ids start from a random seed each
        // session (`nfqueue::prompt_session_seed`), which makes a stale card
        // naming a live id unlikely, not impossible. A verdict that reached
        // nothing should leave nothing behind.
        let binding = self.router.submit(&req.prompt_id, verdict);
        let accepted = binding.is_some();
        if let Some(id) = numeric_id {
            self.audience.forget(id);
        }
        // Logged before any await: the persist below can wait minutes on a
        // polkit dialog, and a client that hangs up meanwhile drops this
        // handler. The standing rule gets its own line.
        info!(
            rpc = "SubmitVerdict",
            peer_uid = peer.uid,
            peer_pid = ?peer.pid,
            prompt_id = %req.prompt_id,
            action = ?action,
            persist_requested = req.persist_scope.is_some(),
            outcome = if accepted { "accepted" } else { "no-such-prompt" },
            "verdict submitted"
        );

        let persisted = match (binding, req.persist_scope.take()) {
            (Some(binding), Some(scope)) => {
                Some(self.persist_prompt_rule(peer, &req, scope, &binding).await)
            }
            _ => None,
        };
        // NOT a Status error when the rule fails: the verdict was already
        // submitted above and reached the waiting connection, so failing the
        // RPC now would tell the client nothing happened when half of it did -
        // and the client would invite a retry of a prompt that no longer
        // exists. The rule degrades to a one-shot answer instead, and the
        // reason travels back so the client can say why no standing rule
        // exists. Nor may it turn into `accepted = false`: a client that says
        // "Rule created" on the strength of `accepted` alone is telling the
        // user something untrue, which for a firewall is the worst kind of
        // wrong.
        let (persisted_rule, persist_note, persist_error) = match persisted {
            Some(Ok((id, note))) => (Some(id), note, String::new()),
            Some(Err(error)) => {
                warn!(
                    rpc = "SubmitVerdict",
                    peer_uid = peer.uid,
                    peer_pid = ?peer.pid,
                    prompt_id = %req.prompt_id,
                    persist_error = error.as_str(),
                    "prompt rule not stored"
                );
                (
                    None,
                    String::new(),
                    format!(
                        "the verdict was applied, but the standing rule could not be saved: {error}"
                    ),
                )
            }
            None => (None, String::new(), String::new()),
        };

        Ok(Response::new(VerdictResponse {
            accepted,
            persisted_rule_id: persisted_rule.map(|id| id.to_string()).unwrap_or_default(),
            persist_error,
            persist_note,
        }))
    }

    async fn list_rules(
        &self,
        req: Request<ListRulesRequest>,
    ) -> Result<Response<ListRulesResponse>, Status> {
        self.authorize(&req, "ListRules", Access::ReadOnly).await?;
        let snapshot = self.engine.snapshot();
        let rules = snapshot.rules.iter().map(convert::rule_to_pb).collect();
        Ok(Response::new(ListRulesResponse { rules }))
    }

    async fn upsert_rule(
        &self,
        req: Request<UpsertRuleRequest>,
    ) -> Result<Response<UpsertRuleResponse>, Status> {
        let peer = self.authorize(&req, "UpsertRule", Access::Control).await?;
        self.upsert_rule_checked(peer, req.into_inner())
            .await
            .map(Response::new)
            .inspect_err(|status| log_refusal("UpsertRule", peer, status))
    }

    async fn apply_rules(
        &self,
        req: Request<ApplyRulesRequest>,
    ) -> Result<Response<ApplyRulesResponse>, Status> {
        let peer = self
            .authorize(
                &req,
                "ApplyRules",
                Access::Elevated(crate::polkit::IMPORT_RULES),
            )
            .await?;
        self.apply_rules_checked(peer, req.into_inner())
            .await
            .map(Response::new)
            .inspect_err(|status| log_refusal("ApplyRules", peer, status))
    }

    async fn delete_rule(
        &self,
        req: Request<DeleteRuleRequest>,
    ) -> Result<Response<DeleteRuleResponse>, Status> {
        let peer = self.authorize(&req, "DeleteRule", Access::Control).await?;
        let id_str = req.into_inner().id;
        let id = uuid::Uuid::parse_str(&id_str)
            .map_err(|e| Status::invalid_argument(format!("bad uuid: {e}")))?;
        let deleted = self
            .mutate(move |engine, store| {
                let deleted = store
                    .delete(id)
                    .map_err(|e| Status::internal(format!("storage: {e}")))?;
                if deleted {
                    engine.remove_rule(id);
                }
                // Logged with the write: a client that hangs up now drops the
                // handler, not this blocking task.
                info!(
                    rpc = "DeleteRule",
                    peer_uid = peer.uid,
                    peer_pid = ?peer.pid,
                    rule_id = %id_str,
                    outcome = if deleted { "deleted" } else { "not-found" },
                    "rule delete"
                );
                Ok(deleted)
            })
            .await?;
        Ok(Response::new(DeleteRuleResponse { deleted }))
    }

    type StreamConnectionsStream =
        tokio_stream::wrappers::ReceiverStream<Result<ConnectionEvent, Status>>;

    async fn stream_connections(
        &self,
        req: Request<SubscribeRequest>,
    ) -> Result<Response<Self::StreamConnectionsStream>, Status> {
        let peer = self
            .authorize(&req, "StreamConnections", Access::ReadOnly)
            .await?;
        let slot = self.stream_slot(peer)?;
        // Root sees every flow in full; any other peer sees its own uid's
        // flows in full and the rest as the kernel shows them to it.
        let sees_all = privileged(peer.uid, self.control.own_uid);
        let (tx, rx) = mpsc::channel(256);
        let mut sub = self.observed_tx.subscribe();
        tokio::spawn(async move {
            let _slot = slot;
            loop {
                // Leave as soon as the client hangs up, which frees the slot.
                let received = tokio::select! {
                    () = tx.closed() => break,
                    received = sub.recv() => received,
                };
                match received {
                    Ok(obs) => {
                        let mut ev = ConnectionEvent {
                            connection: Some(convert::connection_to_pb(&obs.connection)),
                            process: Some(convert::process_to_pb(&obs.process)),
                            verdict: convert::action_to_pb(obs.verdict.action) as i32,
                            rule_id: obs.rule_id().map(|id| id.to_string()).unwrap_or_default(),
                        };
                        if !sees_all && obs.process.uid != Some(peer.uid) {
                            convert::redact_connection_event(&mut ev);
                        }
                        if tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!("connection stream client lagged by {n} events");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
            rx,
        )))
    }

    async fn list_blocked_programs(
        &self,
        _: Request<cfc_proto::v1::ListBlockedProgramsRequest>,
    ) -> Result<Response<cfc_proto::v1::ListBlockedProgramsResponse>, Status> {
        Err(Status::unimplemented("ListBlockedPrograms"))
    }

    async fn decide_blocked_program(
        &self,
        _: Request<cfc_proto::v1::DecideBlockedProgramRequest>,
    ) -> Result<Response<cfc_proto::v1::DecideBlockedProgramResponse>, Status> {
        Err(Status::unimplemented("DecideBlockedProgram"))
    }

    async fn get_status(
        &self,
        req: Request<StatusRequest>,
    ) -> Result<Response<StatusResponse>, Status> {
        self.authorize(&req, "GetStatus", Access::ReadOnly).await?;
        let rules_count = self.engine.rule_count() as u64;
        let policy = self.policy();
        let paused = self.stats.is_paused();
        let uptime_seconds = self.stats.uptime_seconds();
        let connections_seen = self.stats.connections_total();
        Ok(Response::new(StatusResponse {
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_seconds,
            rules_count,
            prompts_pending: self.stats.prompts_pending(),
            connections_seen,
            connections_allowed: self.stats.connections_allowed(),
            connections_denied: self.stats.connections_denied(),
            paused,
            resume_at_unix_ms: if paused {
                self.resume_at_ms.load(Ordering::Relaxed)
            } else {
                0
            },
            timeout_action: convert::action_to_pb(policy.timeout_action) as i32,
            no_ui_action: convert::action_to_pb(policy.no_ui_action) as i32,
            prompt_timeout_secs: policy.prompt_timeout_secs,
            skipped_rules: self.store.skipped_rules() as u64,
            enforcing: enforcing_heuristic(
                self.dry_run,
                connections_seen,
                uptime_seconds,
                self.stats.nft_table(),
            ),
            enforcement: crate::ebpf::enforcement_level()
                .map_or("starting", |l| l.as_str())
                .to_string(),
            // Grouping is not built yet.
            quiet_seconds: 0,
            blocked_programs: 0,
            groups_prompts: false,
        }))
    }

    async fn set_paused(
        &self,
        req: Request<SetPausedRequest>,
    ) -> Result<Response<SetPausedResponse>, Status> {
        // Both directions: resuming is as much "the firewall now behaves
        // differently" as pausing.
        let peer = self
            .authorize(&req, "SetPaused", Access::Elevated(crate::polkit::PAUSE))
            .await?;
        let msg = req.into_inner();

        if !msg.paused {
            let generation = self.stats.set_paused(false);
            self.resume_at_ms.store(0, Ordering::Relaxed);
            info!(
                rpc = "SetPaused",
                peer_uid = peer.uid,
                peer_pid = ?peer.pid,
                paused = false,
                generation,
                outcome = "ok",
                "resumed enforcing"
            );
            return Ok(Response::new(SetPausedResponse {
                paused: false,
                resume_at_unix_ms: 0,
            }));
        }

        let requested = requested_pause_secs(msg.duration_secs, self.pause_default_secs);
        let secs = resolve_pause_secs(msg.duration_secs, self.pause_default_secs);
        if requested > secs {
            warn!(
                requested_secs = requested,
                capped_secs = secs,
                "pause duration exceeds the {MAX_PAUSE_SECS}s maximum; clamping"
            );
        }

        let resume_at = chrono::Utc::now().timestamp_millis() + (secs as i64) * 1000;
        let generation = self.stats.set_paused(true);
        self.resume_at_ms.store(resume_at, Ordering::Relaxed);
        info!(
            rpc = "SetPaused",
            peer_uid = peer.uid,
            peer_pid = ?peer.pid,
            paused = true,
            duration_secs = secs,
            resume_at_unix_ms = resume_at,
            generation,
            outcome = "ok",
            "paused; will auto-resume"
        );

        // Safety net: a pause must always end. The generation check makes
        // this a no-op if the user toggles again before the timer fires.
        //
        // tokio's clock stops while the machine is suspended, so one sleep
        // for the whole pause outlived the deadline clients were shown by
        // the time spent asleep: a laptop closed two minutes into a ten
        // minute pause woke up still paused. The timer wakes every second
        // and ends the pause at the wall-clock deadline, or once the granted
        // awake time has passed, which bounds a wall clock set back.
        let stats = self.stats.clone();
        let resume_cell = self.resume_at_ms.clone();
        tokio::spawn(async move {
            let started = tokio::time::Instant::now();
            let granted = std::time::Duration::from_secs(secs);
            loop {
                let left = granted.saturating_sub(started.elapsed());
                tokio::time::sleep(left.min(PAUSE_CHECK_EVERY)).await;
                if stats.pause_generation() != generation || !stats.is_paused() {
                    return;
                }
                let now_ms = chrono::Utc::now().timestamp_millis();
                let deadline_ms = resume_cell.load(Ordering::Relaxed);
                if pause_is_over(now_ms, deadline_ms, started.elapsed(), granted) {
                    // One compare-and-swap: a pause or resume that lands
                    // between the check above and here keeps its own state.
                    if stats.resume_if_current(generation) {
                        resume_cell.store(0, Ordering::Relaxed);
                        info!(
                            after_secs = secs,
                            generation, "auto-resumed enforcing after pause expired"
                        );
                    }
                    return;
                }
            }
        });

        Ok(Response::new(SetPausedResponse {
            paused: true,
            resume_at_unix_ms: resume_at,
        }))
    }

    async fn list_events(
        &self,
        req: Request<ListEventsRequest>,
    ) -> Result<Response<ListEventsResponse>, Status> {
        let peer = self.authorize(&req, "ListEvents", Access::ReadOnly).await?;
        let (limit, offset, mut filter) =
            event_query_from_pb(&req.into_inner()).map_err(Status::invalid_argument)?;
        // As the live feed: root sees every row in full, any other peer its
        // own uid's rows in full and the rest without the fields the kernel
        // hides from it. A search by executable would tell which hidden rows
        // match, so it only looks at the peer's own rows.
        let sees_all = privileged(peer.uid, self.control.own_uid);
        if !sees_all && filter.exe_contains.is_some() {
            filter.uid = Some(peer.uid);
        }
        // The scan runs on the blocking pool, at most EVENT_READERS at a time,
        // and one uid can only queue a couple: a flood of slow queries from a
        // read-only peer must not hold the runtime workers or the pool.
        let _queued = if sees_all {
            None
        } else {
            Some(self.event_queries.acquire(peer.uid).ok_or_else(|| {
                Status::resource_exhausted(format!(
                    "uid {} already has {MAX_EVENT_QUERIES_PER_UID} event queries in flight \
                     (or the daemon has {MAX_EVENT_QUERIES}); retry when one returns",
                    peer.uid
                ))
            })?)
        };
        let reader = self
            .event_readers
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Status::unavailable("the event log is shutting down"))?;
        let store = self.store.clone();
        let rows = tokio::task::spawn_blocking(move || {
            let _reader = reader;
            store.query_events(limit, offset, filter)
        })
        .await
        .map_err(|error| Status::internal(format!("event query worker failed: {error}")))?
        .map_err(|e| Status::internal(format!("storage: {e}")))?;
        let events: Vec<_> = rows
            .iter()
            .map(|row| {
                let mut event = convert::event_row_to_pb(row);
                if !sees_all && row.uid != Some(peer.uid) {
                    convert::redact_event(&mut event);
                }
                event
            })
            .collect();
        Ok(Response::new(ListEventsResponse { events }))
    }
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

/// What the client effectively asked for, before clamping: an explicit
/// `duration_secs`, or the daemon default when it sent 0.
fn requested_pause_secs(duration_secs: u32, default_secs: u64) -> u64 {
    if duration_secs == 0 {
        default_secs
    } else {
        duration_secs as u64
    }
}

/// Whether a pause has ended: its wall-clock deadline has passed, or it has
/// had all the awake time it was granted.
fn pause_is_over(
    now_ms: i64,
    deadline_ms: i64,
    awake: std::time::Duration,
    granted: std::time::Duration,
) -> bool {
    now_ms >= deadline_ms || awake >= granted
}

/// Effective pause length. 0 means "daemon default"; a zero or absurd
/// default is clamped into `1..=MAX_PAUSE_SECS` so a pause always ends.
fn resolve_pause_secs(duration_secs: u32, default_secs: u64) -> u64 {
    requested_pause_secs(duration_secs, default_secs).clamp(1, MAX_PAUSE_SECS)
}

/// Best-effort "are we actually in the packet path?".
///
/// `--dry-run` never binds NFQUEUE, so it reports false unconditionally:
/// nothing is being filtered and saying otherwise would be a lie. Outside
/// dry-run, seeing no packet at all after the grace period almost always
/// means the nftables/iptables rule that feeds NFQUEUE is not loaded.
fn enforcing_heuristic(
    dry_run: bool,
    packets_seen: u64,
    uptime_secs: u64,
    table: crate::stats::TablePresence,
) -> bool {
    use crate::stats::TablePresence;
    if dry_run {
        return false;
    }
    let starting = uptime_secs <= ENFORCING_GRACE_SECS;
    match table {
        // Evidence, not a guess, so it decides. The packet counter below
        // never decreases, so on its own it could only ever answer "yes, once
        // upon a time" - exactly wrong in the case that matters, a ruleset
        // removed under a running daemon.
        TablePresence::Present => true,
        // Also evidence, but only once the machine has had time to load it.
        // The shipped unit ordering starts this daemon *first* and
        // `colony-firewall-nft.service` after it, so an absent table is the
        // expected state for the first moments of every boot - and saying
        // "not enforcing" then would be a false alarm on every start, in the
        // field people are told to read.
        TablePresence::Absent => starting,
        // The probe has not run yet, or could not run at all - no nft binary,
        // no permission, the transaction lock held. Fall back to what the
        // daemon can see for itself.
        TablePresence::Unknown => packets_seen > 0 || starting,
    }
}

/// Maps a `ListEvents` request onto the storage query. Rejects an
/// unrecognised action filter rather than silently ignoring it.
fn event_query_from_pb(req: &ListEventsRequest) -> Result<(u32, u32, EventFilter), String> {
    let limit = if req.limit == 0 {
        DEFAULT_EVENT_PAGE
    } else {
        req.limit.min(MAX_EVENT_PAGE)
    };
    let action = if req.action_filter == cfc_proto::v1::Action::Unspecified as i32 {
        None
    } else {
        Some(convert::action_db_str(convert::action_from_pb(req.action_filter)?).to_string())
    };
    let filter = EventFilter {
        exe_contains: (!req.exe_contains.is_empty()).then(|| req.exe_contains.clone()),
        action,
        since_ts_unix_ms: (req.since_unix_ms > 0).then_some(req.since_unix_ms),
        uid: None,
    };
    Ok((limit, req.offset.min(MAX_EVENT_OFFSET), filter))
}

// ---------------------------------------------------------------------------
// Socket access control
// ---------------------------------------------------------------------------

/// Looks up a group by name. Returns `Ok(None)` when the group simply does
/// not exist (the common "sysusers fragment not installed" case), `Err` for
/// a genuine lookup failure. Never panics.
fn resolve_group_gid(name: &str) -> Result<Option<u32>, String> {
    match nix::unistd::Group::from_name(name) {
        Ok(Some(g)) => Ok(Some(g.gid.as_raw())),
        Ok(None) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// Chowns the freshly-bound socket to `root:<group>` and chmods it 0660.
///
/// Never fails startup: if the group is missing or the daemon is not root,
/// it warns loudly and retains owner-only socket access (0600). RPC
/// authorization independently verifies the individual peer's group credentials.
fn secure_socket(path: &Path, ipc: &IpcConfig) -> SocketAuth {
    let mut auth = SocketAuth {
        group: ipc.group.clone(),
        group_gid: None,
        require_group: ipc.require_group,
    };
    // True only when the socket really is `root:<group>` mode 0660, i.e. the
    // kernel is enforcing group membership on `connect(2)`.
    let mut group_gated = false;

    let gid = match resolve_group_gid(&ipc.group) {
        Ok(Some(gid)) => Some(gid),
        Ok(None) => {
            warn!(
                group = %ipc.group,
                socket = %path.display(),
                "group '{}' does not exist: leaving the control socket root-only. \
                 The UI and non-root CLI cannot connect. Install the sysusers fragment \
                 (packaging/systemd/colony-firewall.sysusers -> /usr/lib/sysusers.d/colony-firewall.conf, \
                 then `systemd-sysusers`) or create it with \
                 `groupadd -r {}`, then add your desktop user with \
                 `usermod -aG {} <user>` and restart the daemon.",
                ipc.group, ipc.group, ipc.group
            );
            None
        }
        Err(e) => {
            warn!(
                group = %ipc.group,
                "group lookup failed ({e}); leaving the control socket root-only"
            );
            None
        }
    };

    auth.group_gid = gid;
    if let Some(gid) = gid {
        match std::os::unix::fs::chown(path, Some(0), Some(gid)) {
            Ok(()) => group_gated = true,
            Err(e) => warn!(
                group = %ipc.group,
                gid,
                "chown of the control socket failed ({e}); leaving it root-only"
            ),
        }
    }

    // chmod after chown so the socket is never group-readable by the wrong
    // group, not even briefly.
    let mode = if group_gated { 0o660 } else { 0o600 };
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)) {
        warn!(
            socket = %path.display(),
            "chmod {mode:o} of the control socket failed: {e}"
        );
        // The mode is unknown now; do not claim the kernel is gating access.
        group_gated = false;
    }

    if group_gated {
        info!(
            socket = %path.display(),
            group = %ipc.group,
            "control socket secured root:{} 0660", ipc.group
        );
    }
    auth
}

// ---------------------------------------------------------------------------
// Event persistence pipeline
// ---------------------------------------------------------------------------

/// The bounded queue into the event writer.
///
/// `push` never waits. The packet worker delivers its verdict first and
/// records it second, so a slow fsync, a long `ListEvents` holding the store
/// mutex or a full disk costs audit rows - counted and logged - and never
/// stalls or ends the datapath. Refusals are also logged to the journal as
/// "connection blocked", one line each up to a per-second budget and counted
/// past it (see `nfqueue::REFUSAL_LINES_PER_WINDOW`).
#[derive(Clone)]
pub struct EventSink {
    tx: mpsc::Sender<EventRow>,
    dropped: Arc<AtomicU64>,
}

impl EventSink {
    pub(crate) fn channel(depth: usize) -> (Self, mpsc::Receiver<EventRow>) {
        let (tx, rx) = mpsc::channel(depth);
        let sink = Self {
            tx,
            dropped: Arc::new(AtomicU64::new(0)),
        };
        (sink, rx)
    }

    /// Queues one row for the writer, or counts it as dropped.
    pub fn push(&self, row: EventRow) {
        if self.tx.try_send(row).is_err() {
            count_dropped(&self.dropped, 1, "event log queue full");
        }
    }

    #[cfg(test)]
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// Adds `n` to the drop counter and warns on the first drop and every
/// `EVENT_DROP_LOG_EVERY` after it, rather than once per row.
fn count_dropped(dropped: &AtomicU64, n: u64, why: &str) {
    let before = dropped.fetch_add(n, Ordering::Relaxed);
    let total = before + n;
    if before == 0 || before / EVENT_DROP_LOG_EVERY != total / EVENT_DROP_LOG_EVERY {
        warn!(
            dropped = total,
            "{why}; events were not persisted (the packet path never waits for persistence)"
        );
    }
}

/// Starts the event persistence pipeline and returns the sink the packet
/// worker queues its refusals into.
///
/// - Refusals are pushed straight into the bounded queue by the worker, so
///   they never depend on the lossy live feed.
/// - A *feeder* converts Allow observations from the live feed to
///   [`EventRow`]s and pushes them the same way.
/// - A *writer* drains the queue in batches of `EVENT_BATCH_ROWS` or every
///   second, whichever comes first, and trims the table to `max_rows` once a
///   minute.
///
/// Every row lost on the way (queue full, feeder lag, failed batch commit)
/// is counted in one counter and logged.
pub fn spawn_event_pipeline(
    store: RuleStore,
    observed_tx: &broadcast::Sender<ObservedConnection>,
    max_rows: u32,
) -> EventSink {
    let (sink, rx) = EventSink::channel(EVENT_QUEUE_DEPTH);
    let mut sub = observed_tx.subscribe();

    let feeder = sink.clone();
    tokio::spawn(async move {
        loop {
            match sub.recv().await {
                Ok(obs) => {
                    if obs.verdict.action != cfc_core::Action::Allow {
                        continue;
                    }
                    feeder.push(convert::event_row_from_observed(&obs));
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    count_dropped(
                        &feeder.dropped,
                        n,
                        "event log feeder lagged behind the live feed",
                    );
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
        info!("event log feeder stopped: live feed closed");
    });

    tokio::spawn(event_writer_task(store, rx, sink.dropped.clone(), max_rows));
    sink
}

async fn event_writer_task(
    store: RuleStore,
    mut rx: mpsc::Receiver<EventRow>,
    dropped: Arc<AtomicU64>,
    max_rows: u32,
) {
    let mut batch: Vec<EventRow> = Vec::with_capacity(EVENT_BATCH_ROWS);
    let mut flush =
        tokio::time::interval(std::time::Duration::from_secs(EVENT_BATCH_INTERVAL_SECS));
    flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut prune =
        tokio::time::interval(std::time::Duration::from_secs(EVENT_PRUNE_INTERVAL_SECS));
    prune.tick().await; // skip the immediate fire

    loop {
        tokio::select! {
            row = rx.recv() => match row {
                Some(row) => {
                    batch.push(row);
                    if batch.len() >= EVENT_BATCH_ROWS {
                        write_batch(&store, &mut batch, &dropped).await;
                    }
                }
                None => {
                    write_batch(&store, &mut batch, &dropped).await;
                    info!("event log writer stopped: queue closed");
                    return;
                }
            },
            _ = flush.tick() => write_batch(&store, &mut batch, &dropped).await,
            _ = prune.tick() => {
                let store = store.clone();
                match tokio::task::spawn_blocking(move || store.prune_events(max_rows)).await {
                    Ok(Ok(n)) if n > 0 => {
                        tracing::debug!(removed = n, cap = max_rows, "pruned old events");
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => warn!("event prune failed: {e}"),
                    Err(e) => warn!("event prune worker failed: {e}"),
                }
            }
        }
    }
}

/// Commits `batch` on the blocking pool (a FULL-sync sqlite transaction has
/// no place on a runtime worker) and empties it. A failed commit counts its
/// rows as dropped.
async fn write_batch(store: &RuleStore, batch: &mut Vec<EventRow>, dropped: &Arc<AtomicU64>) {
    if batch.is_empty() {
        return;
    }
    let rows = std::mem::replace(batch, Vec::with_capacity(EVENT_BATCH_ROWS));
    let count = rows.len() as u64;
    let store = store.clone();
    let failure = match tokio::task::spawn_blocking(move || store.insert_events(&rows)).await {
        Ok(Ok(())) => return,
        Ok(Err(e)) => format!("{e:#}"),
        Err(e) => format!("worker failed: {e}"),
    };
    let total = dropped.fetch_add(count, Ordering::Relaxed) + count;
    warn!(
        rows = count,
        dropped = total,
        "event log write failed: {failure}"
    );
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

/// Everything `spawn` needs that is not a shared runtime handle.
pub struct IpcOptions {
    pub socket_path: PathBuf,
    pub ipc: IpcConfig,
    /// `[pause] default_secs`, used when a client sends `duration_secs = 0`.
    pub pause_default_secs: u64,
    /// Whether the daemon was started with `--dry-run` (affects the
    /// `enforcing` field in status).
    pub dry_run: bool,
}

pub async fn spawn(
    opts: IpcOptions,
    engine: Engine,
    store: RuleStore,
    observed_tx: broadcast::Sender<ObservedConnection>,
    router: PromptRouter,
    stats: Stats,
    policy: SharedPolicy,
) -> anyhow::Result<(JoinHandle<()>, PromptTx)> {
    let socket_path = opts.socket_path;
    if let Some(parent) = socket_path.parent() {
        // An explicit mode: the umask is only tightened below, and a daemon
        // started by hand under umask 000 made this directory world-writable,
        // so any local user could swap the socket for one of their own.
        // Systemd's RuntimeDirectoryMode creates it 0755 before we get here.
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(parent)
            .ok();
    }
    let _ = std::fs::remove_file(&socket_path);

    let (prompt_tx, prompt_rx) = mpsc::channel::<PromptRequest>(256);

    let router_for_pump = router.clone();
    tokio::spawn(async move {
        crate::prompts::run_router_task(prompt_rx, router_for_pump).await;
    });

    // Establish restrictive creation permissions before the listening inode
    // exists. The umask is process-wide and stays: whatever the daemon
    // creates later without an explicit mode is private to root too.
    // SAFETY: umask(2) takes a plain mode value, cannot fail and touches no
    // memory of ours.
    unsafe {
        libc::umask(0o077);
    }
    let uds = tokio::net::UnixListener::bind(&socket_path)
        .with_context(|| format!("binding {}", socket_path.display()))?;
    // Tighten ownership/mode before the first client can connect.
    let auth = secure_socket(&socket_path, &opts.ipc);
    for warning in opts.ipc.official_client_warnings() {
        warn!("{warning}");
    }
    if !opts.ipc.official_clients.is_empty() {
        let scope = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").ok();
        if let Some(warning) = crate::official::ptrace_scope_warning(scope.as_deref()) {
            warn!("{warning}");
        }
    }
    let own_uid = nix::unistd::geteuid().as_raw();
    let connections = Quota::new("connection", MAX_CONNECTIONS_PER_UID, MAX_CONNECTIONS);
    let incoming =
        tokio_stream::wrappers::UnixListenerStream::new(uds).filter_map(move |accepted| {
            let connections = connections.clone();
            async move { admit(accepted, &connections, own_uid).await }
        });

    let service = FirewallService {
        engine,
        store,
        observed_tx,
        router,
        stats,
        policy,
        control: Control {
            auth,
            own_uid,
            official_clients: opts.ipc.official_clients.clone().into(),
            official: crate::official::check,
        },
        polkit: |peer, action| Box::pin(crate::polkit::check(peer, action)),
        audience: Arc::new(PromptAudience::default()),
        streams: Quota::new("subscription", MAX_STREAMS_PER_UID, MAX_STREAMS),
        event_queries: Quota::new(
            "ListEvents call",
            MAX_EVENT_QUERIES_PER_UID,
            MAX_EVENT_QUERIES,
        ),
        event_readers: Arc::new(tokio::sync::Semaphore::new(EVENT_READERS)),
        resume_at_ms: Arc::new(AtomicI64::new(0)),
        pause_default_secs: opts.pause_default_secs,
        dry_run: opts.dry_run,
    };

    info!(socket = %socket_path.display(), "IPC listening");

    let handle = tokio::spawn(async move {
        let result = tonic::transport::Server::builder()
            .max_concurrent_streams(MAX_STREAMS_PER_CONNECTION)
            .add_service(FirewallServer::new(service))
            .serve_with_incoming(incoming)
            .await;
        if let Err(e) = result {
            tracing::error!("IPC server exited: {e}");
        }
    });

    Ok((handle, prompt_tx))
}

#[cfg(test)]
mod tests;
