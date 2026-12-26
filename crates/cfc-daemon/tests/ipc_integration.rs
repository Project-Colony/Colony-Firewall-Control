//! End-to-end tests for the daemon's control plane.
//!
//! These assemble the daemon's **real** internals - `RuleStore` on a temp
//! sqlite file, `Engine` over a `SharedPolicy`, `Stats`, `PromptRouter`
//! with its worker-side verdict channel, the observed-connection broadcast
//! and `ipc::spawn` on a socket inside the temp dir - and drive them
//! through the same `cfc_client::Client` the UI and CLI use. Nothing here
//! needs root or NFQUEUE: the packet datapath is replaced by pushing
//! `PromptRequest`s / `ObservedConnection`s directly, which is exactly what
//! the worker thread does.
//!
//! What that buys over `scripts/smoke-test.sh` (which drives the real
//! binary but can do neither): the prompt round-trip needs a
//! `StreamPrompts` subscriber that answers, and pause auto-resume needs
//! control over time.
//!
//! # Socket access control in tests
//!
//! The tests run unprivileged, so the socket in the temp dir can be neither
//! `root:colony-firewall` nor mode 0660: `secure_socket` leaves it 0600, so
//! the kernel gates nothing by group. Fixtures therefore set `require_group =
//! false` (exactly what `scripts/smoke-test.sh` does) so mutating RPCs are
//! reachable. [`require_group_refuses_non_root_mutation`] covers the
//! opposite, production-shaped case.
//!
//! # Time
//!
//! Everything the daemon schedules (prompt timeout, pause auto-resume,
//! event batching) is a `tokio::time` timer, so the tests advance the
//! runtime clock instead of sleeping - see [`advance_until`]. No test waits
//! a real second.
//!
//! Every fixture uses a fresh temp dir (unique db + socket), so tests are
//! hermetic and can run in parallel.

use cfc_client::{proto as pb, Client, ClientError};
use cfc_core::{Action, Connection, Direction, Process, Protocol, Verdict, VerdictSource};
use cfc_daemon::blocked::{BlockedSink, Refused};
use cfc_daemon::config::{DefaultPolicy, IpcConfig};
use cfc_daemon::decision::{Decision, Engine, SharedPolicy};
use cfc_daemon::ipc::{self, IpcOptions};
use cfc_daemon::nfqueue::{
    ObservedConnection, PromptOutcome, PromptRequest, PromptTx, RouterMessage,
};
use cfc_daemon::prompts::PromptRouter;
use cfc_daemon::question::FlowKey;
use cfc_daemon::stats::Stats;
use cfc_daemon::storage::{EventFilter, EventRow, RuleStore};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

/// Real-time budget for "this should already have happened". Long enough
/// that a loaded CI box never trips it, short enough that a genuine hang
/// fails loudly instead of wedging the suite.
const SETTLE: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

struct TestDaemonBuilder {
    policy: DefaultPolicy,
    require_group: bool,
    pause_default_secs: u64,
    /// `Some(max_rows)` also spawns the event-persistence pipeline, the way
    /// `main` does.
    event_pipeline: Option<u32>,
    /// Whether another program had the database open first, which the daemon
    /// then shares.
    has_shell: bool,
}

impl TestDaemonBuilder {
    fn beside_a_shell(mut self) -> Self {
        self.has_shell = true;
        self
    }

    fn policy(mut self, policy: DefaultPolicy) -> Self {
        self.policy = policy;
        self
    }

    fn require_group(mut self, require: bool) -> Self {
        self.require_group = require;
        self
    }

    fn pause_default_secs(mut self, secs: u64) -> Self {
        self.pause_default_secs = secs;
        self
    }

    fn event_pipeline(mut self, max_rows: u32) -> Self {
        self.event_pipeline = Some(max_rows);
        self
    }

    async fn build(self) -> TestDaemon {
        let dir = tempfile::Builder::new()
            .prefix("cfc-it-")
            .tempdir()
            .expect("creating temp dir");
        let db = dir.path().join("rules.db");
        let socket = dir.path().join("cfc.sock");

        let shell = self.has_shell.then(|| {
            drop(RuleStore::open(&db).expect("making the database"));
            let shell = rusqlite::Connection::open(&db).expect("opening it directly");
            let rules = shell.query_row("SELECT COUNT(*) FROM rules", [], |r| r.get::<_, i64>(0));
            assert_eq!(rules, Ok(0));
            shell
        });
        let store = RuleStore::open(&db).expect("opening rule store");
        let policy: SharedPolicy = Arc::new(parking_lot::RwLock::new(self.policy));
        let engine = Engine::new(store.snapshot().expect("initial snapshot"), policy.clone());
        let (observed_tx, _) = broadcast::channel(256);
        let stats = Stats::new();
        // Worker side of the prompt round-trip: the NFQUEUE thread owns this
        // receiver in production.
        let (verdict_tx, verdicts) = std::sync::mpsc::channel();
        let router = PromptRouter::new(policy.clone(), stats.clone(), verdict_tx);
        let blocked = router.spawn_blocked_list();

        if let Some(max_rows) = self.event_pipeline {
            ipc::spawn_event_pipeline(store.clone(), &observed_tx, max_rows);
        }

        let (handle, prompt_tx) = ipc::spawn(
            IpcOptions {
                socket_path: socket.clone(),
                ipc: IpcConfig {
                    // A group that cannot exist: `secure_socket` then never
                    // chowns, so the socket is ungated whether or not these
                    // tests happen to run as root. That keeps the
                    // authorization assertions deterministic.
                    group: format!("cfc-absent-{}", uuid::Uuid::new_v4()),
                    require_group: self.require_group,
                    ..IpcConfig::default()
                },
                pause_default_secs: self.pause_default_secs,
                dry_run: false,
                switch: None,
            },
            engine,
            store.clone(),
            observed_tx.clone(),
            router,
            stats.clone(),
            policy.clone(),
        )
        .await
        .expect("starting IPC server");

        wait_for_socket(&socket).await;

        TestDaemon {
            socket,
            db,
            store,
            stats,
            policy,
            observed_tx,
            prompt_tx,
            blocked,
            verdicts,
            ipc: handle,
            shell,
            _dir: dir,
        }
    }
}

struct TestDaemon {
    socket: PathBuf,
    db: PathBuf,
    store: RuleStore,
    stats: Stats,
    policy: SharedPolicy,
    observed_tx: broadcast::Sender<ObservedConnection>,
    prompt_tx: PromptTx,
    blocked: BlockedSink,
    verdicts: Receiver<RouterMessage>,
    ipc: JoinHandle<()>,
    shell: Option<rusqlite::Connection>,
    /// Deleted last, when the fixture drops.
    _dir: TempDir,
}

/// One outcome the router sent the packet worker, with the verdict in it.
#[derive(Debug)]
struct Told {
    prompt_id: u64,
    outcome: PromptOutcome,
    verdict: Verdict,
}

impl TestDaemon {
    /// The store that a daemon would open after this one was killed. This one
    /// lets nobody else read its files.
    fn as_after_a_crash(&self) -> RuleStore {
        let copy = self.db.with_file_name("copy.db");
        std::fs::copy(&self.db, &copy).expect("copying the database");
        let wal = |db: &Path| PathBuf::from(format!("{}-wal", db.display()));
        std::fs::copy(wal(&self.db), wal(&copy)).expect("copying its log");
        RuleStore::open(&copy).expect("opening the copy")
    }

    fn builder() -> TestDaemonBuilder {
        TestDaemonBuilder {
            // Deny/Deny makes an accidental fallback obvious; the long
            // prompt timeout keeps the sweeper out of the way of tests that
            // are not about timing out.
            policy: DefaultPolicy {
                no_ui_action: Action::Deny,
                timeout_action: Action::Deny,
                inbound_action: cfc_core::Action::Deny,
                prompt_timeout_secs: 3600,
                quiet_secs: 600,
            },
            require_group: false,
            pause_default_secs: 600,
            event_pipeline: None,
            has_shell: false,
        }
    }

    async fn build() -> Self {
        Self::builder().build().await
    }

    async fn client(&self) -> Client {
        Client::connect(&self.socket)
            .await
            .expect("connecting to the test daemon")
    }

    /// Hands the router a prompt exactly as the NFQUEUE worker would, about
    /// a process this uid owns - so a subscriber from this process is
    /// entitled to see it.
    async fn push_prompt(&self, prompt_id: u64) {
        self.push_prompt_for(prompt_id, own_process()).await;
    }

    /// As [`push_prompt`](Self::push_prompt), but for a caller-chosen
    /// process (i.e. a caller-chosen owner uid).
    async fn push_prompt_for(&self, prompt_id: u64, process: Process) {
        self.prompt_tx
            .send(PromptRequest::new(
                prompt_id,
                connection(443),
                process,
                None,
            ))
            .await
            .expect("prompt channel closed");
    }

    /// Next verdict handed back to the worker thread. Used where an RPC
    /// produced the verdict synchronously, so it is already queued; the
    /// poll is only slack for a loaded machine.
    async fn next_verdict(&self) -> Told {
        let deadline = std::time::Instant::now() + SETTLE;
        loop {
            match self.try_verdict() {
                Some(v) => return v,
                None => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "no verdict reached the worker within {SETTLE:?}"
                    );
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        }
    }

    /// Like [`next_verdict`](Self::next_verdict), but for a verdict only a
    /// timer can produce: advances the clock in one-second hops (spending
    /// no real time) until it appears or `budget` of simulated time is up.
    async fn next_verdict_within(&self, budget: Duration) -> Told {
        let step = Duration::from_secs(1);
        let mut spent = Duration::ZERO;
        loop {
            if let Some(v) = self.try_verdict() {
                return v;
            }
            assert!(
                spent < budget,
                "no verdict after {budget:?} of simulated time"
            );
            jump(step).await;
            spent += step;
        }
    }

    fn try_verdict(&self) -> Option<Told> {
        match self.verdicts.try_recv() {
            Ok(RouterMessage::Outcome { prompt_id, outcome }) => Some(Told {
                prompt_id,
                outcome,
                verdict: match outcome {
                    PromptOutcome::AnswerShown(v)
                    | PromptOutcome::ReleaseShown(v)
                    | PromptOutcome::TimedOut(v)
                    | PromptOutcome::NoUi(v)
                    | PromptOutcome::RefuseAll { verdict: v, .. }
                    | PromptOutcome::Rejudge { shown: Some(v) } => v,
                    PromptOutcome::Rejudge { shown: None } => panic!("no verdict: {outcome:?}"),
                },
            }),
            Ok(other) => panic!("not an outcome: {other:?}"),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => panic!("verdict channel disconnected"),
        }
    }

    fn assert_no_verdict(&self) {
        assert!(
            self.try_verdict().is_none(),
            "unexpected extra verdict on the worker channel"
        );
    }

    fn event_count(&self) -> usize {
        self.store
            .query_events(100, 0, EventFilter::default())
            .expect("querying events")
            .len()
    }
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        self.ipc.abort();
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Awaits readiness rather than sleeping: returns as soon as the socket
/// accepts a connection. `ipc::spawn` binds before it returns, so this is
/// normally a single successful connect.
async fn wait_for_socket(path: &Path) {
    let deadline = std::time::Instant::now() + SETTLE;
    loop {
        match tokio::net::UnixStream::connect(path).await {
            Ok(_) => return,
            Err(e) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "{} never accepted connections: {e}",
                    path.display()
                );
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    }
}

/// Moves the tokio clock forward by `d` with no real waiting.
///
/// The clock is frozen only for the jump and resumed immediately: a paused
/// clock auto-advances to the next deadline whenever the runtime idles, so
/// awaiting a gRPC round-trip (or a millisecond poll) while paused could
/// fire timers the test never asked for - including the client's own
/// request timeout. Nothing here awaits anything but `yield_now`, which
/// always leaves a ready task and therefore never lets the runtime idle.
async fn jump(d: Duration) {
    settle().await;
    tokio::time::pause();
    tokio::time::advance(d).await;
    tokio::time::resume();
    settle().await;
}

/// Lets already-woken tasks (timer callbacks, the event feeder) run.
async fn settle() {
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
}

/// Advances the clock in `step` hops until `cond` holds, spending no real
/// time.
///
/// Hops rather than one big jump because the daemon arms its timers inside
/// spawned tasks: a timer whose task has not been polled yet is not
/// registered, and an interval that has just fired schedules its next
/// deadline from the instant it fired. Stepping makes the test independent
/// of *when* a task happened to be polled; one big jump is not.
async fn advance_until(what: &str, step: Duration, max_steps: u32, mut cond: impl FnMut() -> bool) {
    for _ in 0..max_steps {
        if cond() {
            return;
        }
        jump(step).await;
    }
    assert!(
        cond(),
        "{what} did not happen within {:?} of simulated time",
        step * max_steps
    );
}

async fn next_message<T>(stream: &mut tonic::Streaming<T>) -> T {
    tokio::time::timeout(SETTLE, stream.message())
        .await
        .expect("stream produced nothing in time")
        .expect("stream failed")
        .expect("stream closed by the daemon")
}

fn status_of(err: ClientError) -> tonic::Status {
    match err {
        ClientError::Rpc(status) => status,
        ClientError::Denied(message) => tonic::Status::permission_denied(message),
        other => panic!("expected an RPC status, got: {other}"),
    }
}

/// True when this test process is root, in which case peer-credential
/// checks are bypassed by design (root may do everything).
fn running_as_root() -> bool {
    nix::unistd::Uid::effective().is_root()
}

fn connection(dst_port: u16) -> Connection {
    Connection::new(
        Protocol::Tcp,
        Direction::Outbound,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        54321,
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        dst_port,
    )
}

fn process() -> Process {
    let mut p = Process::unknown(4242);
    p.exe = PathBuf::from("/usr/bin/curl");
    // A host process: the resolver confirmed its path names its image.
    p.exe_confirmed = true;
    p.uid = Some(1000);
    p
}

/// Uid this test process runs as - which is also the uid every client here
/// connects with, since they are all this process.
fn self_uid() -> u32 {
    nix::unistd::Uid::current().as_raw()
}

/// A process owned by whoever is running the suite. Prompt delivery is
/// uid-scoped, so a prompt that the harness expects a subscriber to
/// *receive* must be about a process this uid owns - the normal
/// single-desktop-session shape.
fn own_process() -> Process {
    let mut p = process();
    p.uid = Some(self_uid());
    p
}

fn observed(dst_port: u16, action: Action) -> ObservedConnection {
    ObservedConnection {
        connection: connection(dst_port),
        process: process(),
        verdict: Verdict {
            action,
            source: VerdictSource::DefaultPolicy,
        },
        undecided: None,
    }
}

fn scope_port(port: u32) -> pb::RuleScope {
    pb::RuleScope {
        dst_port: port,
        has_dst_port: true,
        ..Default::default()
    }
}

fn rule_pb(name: &str, action: pb::Action, scope: pb::RuleScope) -> pb::RuleInfo {
    pb::RuleInfo {
        duration_seconds: 0,
        id: String::new(),
        name: name.to_string(),
        enabled: true,
        action: action as i32,
        duration: pb::Duration::Always as i32,
        scope: Some(scope),
        created_at_unix_ms: 0,
        hit_count: 0,
    }
}

fn event_row(ts: i64, exe: &str, action: &str) -> EventRow {
    EventRow {
        id: 0,
        ts_unix_ms: ts,
        proto: Some("tcp".into()),
        src_ip: Some("10.0.0.5".into()),
        src_port: Some(54321),
        dst_ip: Some("1.1.1.1".into()),
        dst_port: Some(443),
        dst_host: Some("example.com".into()),
        exe: Some(exe.into()),
        pid: Some(4242),
        uid: Some(1000),
        action: action.into(),
        source: "rule".into(),
        rule_id: None,
        direction: Some("out".into()),
    }
}

// ---------------------------------------------------------------------------
// 1. Prompt round-trip
// ---------------------------------------------------------------------------

#[tokio::test]
async fn prompt_round_trip_answers_the_worker_and_persists_the_rule() {
    let d = TestDaemon::build().await;
    let mut client = d.client().await;

    // Subscribing first matters: with no subscriber the router short-circuits
    // to no_ui_action instead of broadcasting. `stream_prompts` returns only
    // after the server handler has subscribed, so this ordering is enough.
    let mut prompts = client
        .stream_prompts()
        .await
        .expect("subscribing to prompts");

    d.push_prompt(42).await;

    let event = next_message(&mut prompts).await;
    assert_eq!(event.prompt_id, "42");
    assert_eq!(event.connection.expect("connection").dst_port, 443);
    assert_eq!(event.process.expect("process").exe, "/usr/bin/curl");
    assert!(event.deadline_unix_ms > chrono::Utc::now().timestamp_millis());
    // The router counts a prompt as pending before it broadcasts it.
    assert_eq!(d.stats.prompts_pending(), 1);

    let accepted = client
        .submit_verdict(
            "42",
            pb::Action::Allow,
            pb::Duration::Always,
            Some(scope_port(443)),
        )
        .await
        .expect("submitting the verdict")
        .accepted;
    assert!(accepted, "the prompt was pending, so the answer must land");

    // (a) the worker gets exactly the verdict the user picked...
    let verdict = d.next_verdict().await;
    assert_eq!(verdict.prompt_id, 42);
    assert_eq!(verdict.verdict.action, Action::Allow);
    assert_eq!(verdict.verdict.source, VerdictSource::UserPrompt);
    assert!(
        matches!(verdict.outcome, PromptOutcome::Rejudge { .. }),
        "a stored rule judges everything that waits: {:?}",
        verdict.outcome
    );
    // ...once.
    d.assert_no_verdict();
    assert_eq!(d.stats.prompts_pending(), 0);

    // (c) and the persist scope became a real rule.
    let rules = client.list_rules().await.expect("listing rules");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].name, "user prompt 42");
    assert_eq!(rules[0].action, pb::Action::Allow as i32);
    assert_eq!(rules[0].scope.as_ref().expect("scope").dst_port, 443);
    // Persisted, not just held in the engine: a reopened store sees it too.
    let reopened = d.as_after_a_crash();
    assert_eq!(reopened.snapshot().expect("snapshot").rules.len(), 1);
}

/// The tray holds a prompt and the user opens the GUI from its bubble: the
/// GUI subscribes after the broadcast and must still be shown the prompt,
/// and be allowed to answer it.
#[tokio::test]
async fn a_ui_that_subscribes_late_is_shown_the_pending_prompt() {
    let d = TestDaemon::build().await;
    let mut tray = d.client().await;
    let mut tray_prompts = tray.stream_prompts().await.expect("subscribing to prompts");
    d.push_prompt(43).await;
    let held = next_message(&mut tray_prompts).await;

    let mut gui = d.client().await;
    let mut gui_prompts = gui.stream_prompts().await.expect("subscribing to prompts");
    let shown = next_message(&mut gui_prompts).await;
    assert_eq!(shown.prompt_id, "43");
    assert_eq!(shown.deadline_unix_ms, held.deadline_unix_ms);

    assert!(
        gui.submit_verdict("43", pb::Action::Deny, pb::Duration::Once, None)
            .await
            .expect("submitting the verdict")
            .accepted
    );
    assert_eq!(d.next_verdict().await.verdict.action, Action::Deny);
}

#[tokio::test]
async fn prompt_answered_without_a_scope_persists_nothing() {
    let d = TestDaemon::build().await;
    let mut client = d.client().await;
    let mut prompts = client
        .stream_prompts()
        .await
        .expect("subscribing to prompts");

    d.push_prompt(7).await;
    assert_eq!(next_message(&mut prompts).await.prompt_id, "7");

    let accepted = client
        .submit_verdict("7", pb::Action::Deny, pb::Duration::Once, None)
        .await
        .expect("submitting the verdict")
        .accepted;
    assert!(accepted);

    assert_eq!(d.next_verdict().await.verdict.action, Action::Deny);
    // Duration::Once is legal for a one-shot answer; it is rejected only
    // when it would have to be persisted as a rule.
    assert!(client.list_rules().await.expect("listing rules").is_empty());
}

#[tokio::test]
async fn a_persist_scope_the_boundary_refuses_degrades_to_a_one_shot_verdict() {
    // The persist path used to replicate exactly one of `rule_from_pb`'s
    // gates by hand, so a verdict carrying persist_scope { parent_exe } - a
    // predicate `matches_process` never evaluates - passed `reject_unscoped`
    // (specificity counts the field) and persisted a rule that matches every
    // outbound flow from every process, surviving restarts. The path now runs
    // the same conversion UpsertRule does, and a refused scope must degrade
    // rather than fail the RPC: the verdict already reached the waiting
    // connection, and un-reporting it would invite a retry of a prompt that
    // no longer exists.
    let d = TestDaemon::build().await;
    let mut client = d.client().await;
    let mut prompts = client
        .stream_prompts()
        .await
        .expect("subscribing to prompts");

    d.push_prompt(43).await;
    assert_eq!(next_message(&mut prompts).await.prompt_id, "43");

    let scope = pb::RuleScope {
        parent_exe: "/usr/bin/bash".into(),
        ..Default::default()
    };
    let outcome = client
        .submit_verdict("43", pb::Action::Allow, pb::Duration::Always, Some(scope))
        .await
        .expect("the verdict must not fail whole: it already reached the connection");
    assert!(outcome.accepted, "the one-shot answer still lands");
    assert_eq!(
        outcome.rule_persisted,
        Some(false),
        "the client must be able to say no standing rule exists"
    );
    let why = outcome.persist_error.expect("the reason must travel back");
    assert!(
        why.contains("parent_exe"),
        "the reason names the gate: {why}"
    );

    // The verdict reached the worker exactly once...
    assert_eq!(d.next_verdict().await.verdict.action, Action::Allow);
    d.assert_no_verdict();
    // ...and nothing was persisted, in memory or on disk.
    assert!(client.list_rules().await.expect("listing rules").is_empty());
    let reopened = d.as_after_a_crash();
    assert!(reopened.snapshot().expect("snapshot").rules.is_empty());
}

#[tokio::test]
async fn a_placeholder_exe_persist_scope_is_refused_with_the_reason() {
    // What the CLI's prompt flow used to send for "always allow / this app"
    // on an unattributed prompt: exe_path = "<unknown>", a non-empty string,
    // so it slid past the single replicated gate and persisted a rule that
    // lists, ranks, and can never fire - while the user was told a standing
    // allow existed.
    let d = TestDaemon::build().await;
    let mut client = d.client().await;
    let mut prompts = client
        .stream_prompts()
        .await
        .expect("subscribing to prompts");

    d.push_prompt(44).await;
    assert_eq!(next_message(&mut prompts).await.prompt_id, "44");

    let scope = pb::RuleScope {
        exe_path: cfc_core::UNKNOWN_EXE.into(),
        ..Default::default()
    };
    let outcome = client
        .submit_verdict("44", pb::Action::Allow, pb::Duration::Always, Some(scope))
        .await
        .expect("the verdict must not fail whole");
    assert!(outcome.accepted);
    assert_eq!(outcome.rule_persisted, Some(false));
    assert!(outcome
        .persist_error
        .expect("reason")
        .contains(cfc_core::UNKNOWN_EXE));
    assert_eq!(d.next_verdict().await.verdict.action, Action::Allow);
    assert!(client.list_rules().await.expect("listing rules").is_empty());
}

/// "Block for now" from a client that follows its prompts: the worker is told
/// to refuse everything that waits and to stay quiet, and the client is told
/// that the question is over.
#[tokio::test]
async fn a_client_with_updates_follows_a_question_to_its_end() {
    let d = TestDaemon::build().await;
    let mut client = d.client().await;
    let status = client.status().await.expect("status");
    assert!(status.groups_prompts);
    assert_eq!(status.quiet_seconds, 600);
    let mut prompts = client
        .stream_prompts_with(pb::SubscribeRequest {
            updates: true,
            unattended: false,
            inbound: false,
        })
        .await
        .expect("subscribing to prompts");
    let request = PromptRequest::new(45, connection(443), own_process(), None);
    let waiting = request.waiting.clone();
    d.prompt_tx.send(request).await.expect("prompt channel");

    let open = next_message(&mut prompts).await;
    assert_eq!(open.state(), pb::PromptState::Open);
    assert_eq!(open.waiting_connections, 1);
    waiting.join(&connection(8443), &own_process());
    let update = next_message(&mut prompts).await;
    assert_eq!(update.state(), pb::PromptState::Updated);
    assert_eq!(update.waiting_connections, 2);
    assert_eq!(update.other_targets[0].port, 8443);

    let outcome = client
        .answer_prompt(pb::VerdictRequest {
            prompt_id: "45".into(),
            action: pb::Action::Deny as i32,
            duration: pb::Duration::Once as i32,
            keep_quiet: true,
            ..Default::default()
        })
        .await
        .expect("blocking for now");
    assert!(outcome.accepted);
    assert!(matches!(
        d.next_verdict().await.outcome,
        PromptOutcome::RefuseAll { quiet: true, .. }
    ));
    let end = next_message(&mut prompts).await;
    assert_eq!(end.state(), pb::PromptState::Resolved);
    assert_eq!((end.prompt_id.as_str(), end.revision), ("45", 3));
    assert!(end.process.is_none());
}

/// Another machine calls a program of ours: the question reaches a client that
/// can show it, the click names no rule, and the daemon stores one that lets
/// the caller in and nothing out. The rule outlives the daemon.
#[tokio::test]
async fn an_incoming_connection_is_asked_about_and_let_in_over_the_socket() {
    let d = TestDaemon::build().await;
    let mut client = d.client().await;
    let mut prompts = client
        .stream_prompts_with(pb::SubscribeRequest {
            inbound: true,
            ..Default::default()
        })
        .await
        .expect("subscribing to prompts");
    let mut server = own_process();
    server.exe = PathBuf::from("/home/u/bin/server");
    server.sha256 = Some("ab".repeat(32));
    server.started_at = chrono::DateTime::from_timestamp(1_700_000_000, 0);
    let mut call = connection(8000);
    call.direction = Direction::Inbound;
    call.src_local = true;
    d.prompt_tx
        .send(PromptRequest::new(46, call.clone(), server.clone(), None))
        .await
        .expect("prompt channel");
    let open = next_message(&mut prompts).await;
    let shown = open.connection.expect("connection");
    assert_eq!(shown.direction(), pb::Direction::Inbound);
    assert!(shown.peer_is_local);

    let outcome = client
        .answer_prompt(pb::VerdictRequest {
            prompt_id: "46".into(),
            action: pb::Action::Allow as i32,
            duration: pb::Duration::Always as i32,
            inbound_from: pb::InboundFrom::LocalNetwork as i32,
            ..Default::default()
        })
        .await
        .expect("allowing the local network");
    assert_eq!(outcome.rule_persisted, Some(true));
    let told = d.verdicts.recv_timeout(SETTLE).expect("an outcome");
    let by_the_rules = RouterMessage::Outcome {
        prompt_id: 46,
        outcome: PromptOutcome::Rejudge { shown: None },
    };
    assert_eq!(told, by_the_rules);

    let rules = client.list_rules().await.expect("listing rules");
    let scope = rules[0].scope.as_ref().expect("scope");
    assert_eq!(scope.direction(), pb::Direction::Inbound);
    assert_eq!((scope.src_net.as_str(), scope.has_uid), ("local", true));
    let reopened = d.as_after_a_crash();
    let engine = Engine::new(reopened.snapshot().expect("snapshot"), d.policy.clone());
    let gets_in = |conn: &Connection| {
        matches!(
            engine.peek(conn, &server),
            Decision::Resolved(v) if v.action == Action::Allow
        )
    };
    assert!(gets_in(&call));
    call.src_local = false;
    assert!(!gets_in(&call), "a stranger");
    assert!(!gets_in(&connection(8000)), "nor out");
}

/// A program the worker refused without a rule is listed, and settling it
/// stores the rule, empties the list and lifts the quiet period.
#[tokio::test]
async fn a_blocked_program_is_listed_and_settled_over_the_socket() {
    let d = TestDaemon::build().await;
    let mut client = d.client().await;
    let mut process = own_process();
    process.exe = PathBuf::from("/home/u/bin/tool");
    process.sha256 = Some("ab".repeat(32));
    process.started_at = chrono::DateTime::from_timestamp(1_700_000_000, 0);
    let conn = connection(443);
    let program = FlowKey::for_flow(&conn, &process).program;
    let until = chrono::Utc::now().timestamp_millis() + 60_000;
    d.blocked.push(Refused::new(
        program.clone(),
        process,
        conn,
        pb::BlockedReason::ForNow,
        until,
    ));
    let mut listed = Vec::new();
    for _ in 0..1000 {
        listed = client.list_blocked_programs(false).await.expect("listing");
        if !listed.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].reason(), pb::BlockedReason::ForNow);
    assert_eq!(listed[0].quiet_until_unix_ms, until);
    assert_eq!(listed[0].targets[0].ip, "1.1.1.1");
    assert_eq!(client.status().await.expect("status").blocked_programs, 1);

    let decided = client
        .decide_blocked_program(pb::DecideBlockedProgramRequest {
            id: listed[0].id.clone(),
            action: pb::Action::Allow as i32,
            duration: pb::Duration::Always as i32,
            duration_seconds: 0,
            ..Default::default()
        })
        .await
        .expect("allowing the program");
    let rules = client.list_rules().await.expect("listing rules");
    assert_eq!(rules[0].id, decided.rule_id);
    assert_eq!(rules[0].name, "blocked program tool");
    assert_eq!(
        rules[0].scope.as_ref().expect("scope").exe_sha256,
        "ab".repeat(32)
    );
    assert!(client
        .list_blocked_programs(false)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(d.verdicts.try_recv(), Ok(RouterMessage::LiftQuiet(program)));
    let again = client
        .decide_blocked_program(pb::DecideBlockedProgramRequest {
            id: listed[0].id.clone(),
            action: pb::Action::Deny as i32,
            duration: pb::Duration::Always as i32,
            duration_seconds: 0,
            ..Default::default()
        })
        .await
        .expect_err("settled already");
    assert_eq!(status_of(again).code(), tonic::Code::NotFound);
}

// ---------------------------------------------------------------------------
// 2. Prompt timeout
// ---------------------------------------------------------------------------

#[tokio::test]
async fn prompt_timeout_falls_back_and_makes_a_late_answer_a_no_op() {
    // The router's sweeper is a tokio::time::sleep, so a 30s timeout is
    // reachable without waiting 30 real seconds.
    let d = TestDaemon::builder()
        .policy(DefaultPolicy {
            no_ui_action: Action::Allow,
            timeout_action: Action::Deny,
            inbound_action: cfc_core::Action::Deny,
            prompt_timeout_secs: 30,
            quiet_secs: 600,
        })
        .build()
        .await;
    let mut client = d.client().await;
    let mut prompts = client
        .stream_prompts()
        .await
        .expect("subscribing to prompts");

    d.push_prompt(9).await;
    assert_eq!(next_message(&mut prompts).await.prompt_id, "9");
    assert_eq!(d.stats.prompts_pending(), 1);

    // Nobody answers.
    let verdict = d.next_verdict_within(Duration::from_secs(60)).await;
    assert_eq!(verdict.prompt_id, 9);
    assert_eq!(
        verdict.verdict.action,
        Action::Deny,
        "a timeout must apply timeout_action, not no_ui_action"
    );
    assert_eq!(d.stats.prompts_pending(), 0);

    // The user answering afterwards must not produce a second verdict.
    let accepted = client
        .submit_verdict("9", pb::Action::Allow, pb::Duration::Always, None)
        .await
        .expect("submitting a late verdict")
        .accepted;
    assert!(!accepted, "a resolved prompt cannot be answered again");
    // It says that somebody is there again, and nothing more.
    assert!(matches!(
        d.verdicts.try_recv(),
        Ok(RouterMessage::AnsweredLate(_))
    ));
    d.assert_no_verdict();
}

// ---------------------------------------------------------------------------
// 3. Prompt ownership (wave 3)
// ---------------------------------------------------------------------------

/// The full guarantee - peer A cannot answer peer B's prompt - needs two
/// *client* peers with different uids, which a single-uid test process
/// cannot produce: a second connection from this same process is
/// indistinguishable from the first. What is reachable end-to-end is
/// everything that does not need a second client: a prompt this uid was
/// never handed is refused ([`verdict_for_an_undelivered_prompt_is_refused`]),
/// a prompt about a process this uid owns *is* delivered
/// ([`prompt_round_trip_answers_the_worker_and_persists_the_rule`], whose
/// prompt is owned by `self_uid()`), a prompt owned by a *different* uid is
/// not ([`prompt_for_another_uid_is_not_delivered`]), and one with no socket
/// owner reaches root only ([`unowned_prompt_is_delivered_to_root_only`]).
/// The uid-vs-uid predicate itself is covered by the `should_deliver` unit
/// tests in `src/prompts.rs`.
#[tokio::test]
async fn verdict_for_an_undelivered_prompt_is_refused() {
    let d = TestDaemon::build().await;
    let mut client = d.client().await;
    // A subscriber exists, but this prompt id was never broadcast to it.
    let _prompts = client
        .stream_prompts()
        .await
        .expect("subscribing to prompts");

    let result = client
        .submit_verdict("999999", pb::Action::Allow, pb::Duration::Always, None)
        .await;

    if running_as_root() {
        // Root is exempt from the ownership check, so it gets as far as the
        // router, which has no such prompt.
        assert!(!result.expect("root may submit").accepted, "no such prompt");
    } else {
        let status = status_of(result.expect_err("the ownership check must refuse"));
        assert_eq!(status.code(), tonic::Code::PermissionDenied);
        assert!(
            status.message().contains("not delivered to you"),
            "unexpected message: {}",
            status.message()
        );
    }
    d.assert_no_verdict();
}

/// A prompt about another user's process is never handed to this session,
/// and - because no subscriber may see it - it resolves immediately with
/// `no_ui_action` instead of stalling the packet until `timeout_action`.
#[tokio::test]
async fn prompt_for_another_uid_is_not_delivered() {
    if running_as_root() {
        // uid 0 is entitled to every prompt by design, so there is no
        // "another uid" this process could fail to be shown.
        return;
    }
    // Two distinguishable outcomes: Allow can only have come from the
    // no-audience fast path, Deny only from the timeout sweeper.
    let d = TestDaemon::builder()
        .policy(DefaultPolicy {
            no_ui_action: Action::Allow,
            timeout_action: Action::Deny,
            inbound_action: cfc_core::Action::Deny,
            prompt_timeout_secs: 30,
            quiet_secs: 600,
        })
        .build()
        .await;
    let mut client = d.client().await;
    let mut prompts = client
        .stream_prompts()
        .await
        .expect("subscribing to prompts");

    let mut foreign = process();
    foreign.uid = Some(self_uid().wrapping_add(1));
    d.push_prompt_for(77, foreign).await;

    let verdict = d.next_verdict().await;
    assert_eq!(verdict.prompt_id, 77);
    assert_eq!(
        verdict.verdict.action,
        Action::Allow,
        "a prompt no session may see must take the no_ui_action fast path, \
         not wait out prompt_timeout_secs"
    );
    assert_eq!(d.stats.prompts_pending(), 0, "it never became pending");

    // And the stream really saw nothing: the verdict above is already the
    // whole story, so a short budget is enough to prove the absence.
    assert!(
        tokio::time::timeout(Duration::from_millis(100), prompts.message())
            .await
            .is_err(),
        "another session's prompt must not reach this stream"
    );

    // Not delivered means not answerable, either.
    let result = client
        .submit_verdict("77", pb::Action::Deny, pb::Duration::Once, None)
        .await;
    let status = status_of(result.expect_err("the ownership check must refuse"));
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    d.assert_no_verdict();
}

/// A flow with no socket owner comes from an in-kernel client (NFS, the
/// WireGuard underlay): system traffic. Only root is offered it; an ordinary
/// session never learns the prompt, and it takes `no_ui_action` at once.
#[tokio::test]
async fn unowned_prompt_is_delivered_to_root_only() {
    let d = TestDaemon::builder()
        .policy(DefaultPolicy {
            no_ui_action: Action::Allow,
            timeout_action: Action::Deny,
            inbound_action: cfc_core::Action::Deny,
            prompt_timeout_secs: 30,
            quiet_secs: 600,
        })
        .build()
        .await;
    let mut client = d.client().await;
    let mut prompts = client
        .stream_prompts()
        .await
        .expect("subscribing to prompts");

    let mut orphan = process();
    orphan.uid = None;
    d.push_prompt_for(78, orphan).await;

    if running_as_root() {
        let event = next_message(&mut prompts).await;
        assert_eq!(event.prompt_id, "78");
        assert_eq!(
            event.process.expect("process").uid,
            None,
            "the wire must keep 'unknown owner' distinct from uid 0"
        );
        assert!(
            client
                .submit_verdict("78", pb::Action::Deny, pb::Duration::Once, None)
                .await
                .expect("submitting the verdict")
                .accepted
        );
        assert_eq!(d.next_verdict().await.verdict.action, Action::Deny);
        return;
    }

    let verdict = d.next_verdict().await;
    assert_eq!(verdict.prompt_id, 78);
    assert_eq!(
        verdict.verdict.action,
        Action::Allow,
        "no session may see it, so no_ui_action applies at once"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), prompts.message())
            .await
            .is_err(),
        "a kernel socket's prompt must not reach an ordinary session"
    );
    let status = status_of(
        client
            .submit_verdict("78", pb::Action::Allow, pb::Duration::Once, None)
            .await
            .expect_err("never delivered, so not answerable"),
    );
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    d.assert_no_verdict();
}

// ---------------------------------------------------------------------------
// Peer-credential authorization (wave 3)
// ---------------------------------------------------------------------------

/// A client with the daemon's own uid has full control, with
/// `require_group = true` and a socket the daemon could not gate. In
/// production the daemon is root, so this is root; here it is what lets every
/// other round trip in this file run unprivileged. Who else may change what
/// (the official app and tray, read-only peers, polkit) is pinned by the
/// `authorization_table` unit test in `src/ipc/tests.rs`, which can fake peers this
/// single-uid process cannot be.
#[tokio::test]
async fn the_daemons_own_uid_has_full_control() {
    let d = TestDaemon::builder().require_group(true).build().await;
    let mut client = d.client().await;

    client.status().await.expect("status is read-only");
    let id = client
        .upsert_rule(rule_pb("blocked", pb::Action::Deny, scope_port(25)))
        .await
        .expect("the daemon's own uid may change rules")
        .id;
    assert!(
        client
            .delete_rule(&id)
            .await
            .expect("and delete them")
            .deleted
    );
    assert!(client.set_paused(true, 60).await.expect("and pause").paused);
    assert!(
        !client
            .set_paused(false, 0)
            .await
            .expect("and resume")
            .paused
    );
}

// ---------------------------------------------------------------------------
// 4. Rules CRUD
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rules_crud_round_trip_and_deterministic_order() {
    let d = TestDaemon::build().await;
    let mut client = d.client().await;

    // Inserted in an order that does *not* match the precedence order, so
    // the assertion below can only pass if the daemon sorts.
    let broad_allow = client
        .upsert_rule(rule_pb("broad-allow", pb::Action::Allow, scope_port(443)))
        .await
        .expect("upserting broad-allow")
        .id;
    let specific_allow = client
        .upsert_rule(rule_pb(
            "specific-allow",
            pb::Action::Allow,
            pb::RuleScope {
                exe_path: "/usr/bin/curl".into(),
                protocol: pb::Protocol::Tcp as i32,
                has_protocol: true,
                ..scope_port(443)
            },
        ))
        .await
        .expect("upserting specific-allow")
        .id;
    let broad_deny = client
        .upsert_rule(rule_pb("broad-deny", pb::Action::Deny, scope_port(443)))
        .await
        .expect("upserting broad-deny")
        .id;

    // specificity DESC, then Deny before Allow on ties (see
    // RuleSet::sort_deterministic).
    let names: Vec<String> = client
        .list_rules()
        .await
        .expect("listing rules")
        .into_iter()
        .map(|r| r.name)
        .collect();
    assert_eq!(names, ["specific-allow", "broad-deny", "broad-allow"]);

    // An upsert carrying an existing id replaces in place rather than adding.
    let mut renamed = rule_pb("broad-deny-renamed", pb::Action::Deny, scope_port(443));
    renamed.id.clone_from(&broad_deny);
    let same_id = client.upsert_rule(renamed).await.expect("re-upserting");
    assert_eq!(same_id.id, broad_deny);
    let rules = client.list_rules().await.expect("listing rules");
    assert_eq!(rules.len(), 3);
    assert!(rules.iter().any(|r| r.name == "broad-deny-renamed"));

    // Delete: a known id once, then not again.
    assert!(
        client
            .delete_rule(&broad_allow)
            .await
            .expect("deleting a known rule")
            .deleted
    );
    assert!(
        !client
            .delete_rule(&broad_allow)
            .await
            .expect("deleting twice")
            .deleted,
        "a second delete reports not-found rather than failing"
    );
    // An unknown but well-formed id is simply not found.
    assert!(
        !client
            .delete_rule(&uuid::Uuid::new_v4().to_string())
            .await
            .expect("deleting an unknown id")
            .deleted
    );
    // A malformed id is a client error.
    let status = status_of(
        client
            .delete_rule("not-a-uuid")
            .await
            .expect_err("a malformed id must be rejected"),
    );
    assert_eq!(status.code(), tonic::Code::InvalidArgument);

    let left: Vec<String> = client
        .list_rules()
        .await
        .expect("listing rules")
        .into_iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(left.len(), 2);
    assert!(left.contains(&specific_allow));
    assert!(left.contains(&broad_deny));
    // The deletion reached sqlite, not just the engine.
    let reopened = d.as_after_a_crash();
    assert_eq!(reopened.snapshot().expect("snapshot").rules.len(), 2);
}

#[tokio::test]
async fn a_rejected_batch_preserves_the_complete_policy() {
    let d = TestDaemon::build().await;
    let mut client = d.client().await;
    let old = client
        .upsert_rule(rule_pb("old-deny", pb::Action::Deny, scope_port(443)))
        .await
        .unwrap();
    let valid = rule_pb("new-allow", pb::Action::Allow, scope_port(80));
    let mut invalid = rule_pb("invalid", pb::Action::Allow, scope_port(22));
    invalid.action = pb::Action::Unspecified as i32;
    for replace in [false, true] {
        let err = client
            .apply_rules(vec![valid.clone(), invalid.clone()], replace)
            .await
            .unwrap_err();
        assert_eq!(status_of(err).code(), tonic::Code::InvalidArgument);
        let rules = client.list_rules().await.unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, old.id);
        assert_eq!(d.store.snapshot().unwrap().rules.len(), 1);
    }
    let response = client.apply_rules(vec![valid], true).await.unwrap();
    assert_eq!(response.removed, 1);
    let rules = client.list_rules().await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].name, "new-allow");
    assert_eq!(d.store.snapshot().unwrap().rules[0].name, "new-allow");
}

#[tokio::test]
async fn a_timed_rule_keeps_its_lifetime_across_toggle_and_batch_import() {
    let d = TestDaemon::build().await;
    let mut client = d.client().await;
    let mut timed = rule_pb("temporary-allow", pb::Action::Allow, scope_port(443));
    timed.duration = pb::Duration::Seconds as i32;
    timed.duration_seconds = 90;
    let id = client.upsert_rule(timed).await.unwrap().id;
    let mut read_back = client.list_rules().await.unwrap().remove(0);
    assert_eq!(read_back.duration, pb::Duration::Seconds as i32);
    assert_eq!(read_back.duration_seconds, 90);
    let created_at = read_back.created_at_unix_ms;
    read_back.enabled = false;
    client.upsert_rule(read_back.clone()).await.unwrap();
    read_back.enabled = true;
    client
        .apply_rules(vec![read_back.clone()], true)
        .await
        .unwrap();
    let saved = client.list_rules().await.unwrap().remove(0);
    assert_eq!(saved.id, id);
    assert_eq!(saved.duration_seconds, 90);
    assert_eq!(saved.created_at_unix_ms, created_at);
    read_back.duration = pb::Duration::Always as i32;
    read_back.duration_seconds = 0;
    assert_eq!(
        status_of(client.upsert_rule(read_back.clone()).await.unwrap_err()).code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        status_of(client.apply_rules(vec![read_back], true).await.unwrap_err()).code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        client.list_rules().await.unwrap()[0].duration,
        pb::Duration::Seconds as i32
    );
}

/// Wave-3 fail-closed conversions: nothing a default-initialized or
/// version-skewed client can send may be silently interpreted.
#[tokio::test]
async fn rules_upsert_rejects_unpersistable_and_unspecified_input() {
    let d = TestDaemon::build().await;
    let mut client = d.client().await;

    let cases: Vec<(&str, pb::RuleInfo)> = vec![
        ("Once cannot be persisted", {
            let mut r = rule_pb("once", pb::Action::Deny, scope_port(25));
            r.duration = pb::Duration::Once as i32;
            r
        }),
        ("unspecified action", {
            let mut r = rule_pb("no-action", pb::Action::Deny, scope_port(25));
            r.action = pb::Action::Unspecified as i32;
            r
        }),
        ("unspecified duration", {
            let mut r = rule_pb("no-duration", pb::Action::Deny, scope_port(25));
            r.duration = pb::Duration::Unspecified as i32;
            r
        }),
        ("out-of-range action", {
            let mut r = rule_pb("bad-action", pb::Action::Deny, scope_port(25));
            r.action = 99;
            r
        }),
    ];

    for (what, rule) in cases {
        let err = client
            .upsert_rule(rule)
            .await
            .err()
            .unwrap_or_else(|| panic!("{what} must be rejected"));
        assert_eq!(
            status_of(err).code(),
            tonic::Code::InvalidArgument,
            "{what}"
        );
    }

    // A request with no rule at all is equally a client error.
    let status = client
        .raw()
        .upsert_rule(pb::UpsertRuleRequest { rule: None })
        .await
        .expect_err("a missing rule must be rejected");
    assert_eq!(status.code(), tonic::Code::InvalidArgument);

    assert!(
        client.list_rules().await.expect("listing rules").is_empty(),
        "a rejected upsert must not persist anything"
    );
}

// ---------------------------------------------------------------------------
// 5. Pause
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pause_reports_its_deadline_and_auto_resumes() {
    let d = TestDaemon::build().await;
    let mut client = d.client().await;

    let before = chrono::Utc::now().timestamp_millis();
    let resp = client.set_paused(true, 60).await.expect("pausing");
    let after = chrono::Utc::now().timestamp_millis();
    assert!(resp.paused);
    assert!(
        resp.resume_at_unix_ms >= before + 60_000 && resp.resume_at_unix_ms <= after + 60_000,
        "resume_at {} outside [{}, {}]",
        resp.resume_at_unix_ms,
        before + 60_000,
        after + 60_000
    );

    let status = client.status().await.expect("status");
    assert!(status.paused);
    assert_eq!(status.resume_at_unix_ms, resp.resume_at_unix_ms);
    assert!(d.stats.is_paused());

    // The auto-resume timer is tokio-based, so this costs no real time.
    advance_until("auto-resume", Duration::from_secs(10), 12, || {
        !d.stats.is_paused()
    })
    .await;

    let status = client.status().await.expect("status");
    assert!(!status.paused);
    assert_eq!(
        status.resume_at_unix_ms, 0,
        "a daemon that is not paused has no deadline"
    );
}

#[tokio::test]
async fn pause_without_a_duration_uses_the_configured_default() {
    let d = TestDaemon::builder().pause_default_secs(120).build().await;
    let mut client = d.client().await;

    let before = chrono::Utc::now().timestamp_millis();
    let resp = client.set_paused(true, 0).await.expect("pausing");
    assert!(resp.resume_at_unix_ms >= before + 120_000);
    assert!(resp.resume_at_unix_ms <= chrono::Utc::now().timestamp_millis() + 120_000);

    // Still paused long after a shorter default would have expired...
    jump(Duration::from_secs(30)).await;
    assert!(d.stats.is_paused(), "the pause is 120s, not 30s");
    // ...and resumed once the configured default elapses.
    advance_until(
        "auto-resume at the default",
        Duration::from_secs(15),
        12,
        || !d.stats.is_paused(),
    )
    .await;
}

/// Generation-counter semantics: an explicit resume invalidates the pending
/// auto-resume, so it cannot later end a *newer* pause.
#[tokio::test]
async fn explicit_resume_invalidates_the_pending_auto_resume() {
    let d = TestDaemon::build().await;
    let mut client = d.client().await;

    client.set_paused(true, 60).await.expect("pausing"); // timer A, +60s
    let resumed = client.set_paused(false, 0).await.expect("resuming");
    assert!(!resumed.paused);
    assert_eq!(resumed.resume_at_unix_ms, 0);
    assert!(!d.stats.is_paused());

    let second = client.set_paused(true, 3600).await.expect("re-pausing"); // timer B

    // Timer A fires somewhere in here. Its generation is stale, so it must
    // do nothing at all.
    jump(Duration::from_secs(120)).await;

    let status = client.status().await.expect("status");
    assert!(
        status.paused,
        "a stale auto-resume must not end a newer pause"
    );
    assert_eq!(status.resume_at_unix_ms, second.resume_at_unix_ms);

    // Timer B still works.
    advance_until(
        "the live timer to auto-resume",
        Duration::from_secs(300),
        15,
        || !d.stats.is_paused(),
    )
    .await;
    assert!(!client.status().await.expect("status").paused);
}

// ---------------------------------------------------------------------------
// 6. ListEvents
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_events_filters_and_pages() {
    let d = TestDaemon::build().await;
    let mut client = d.client().await;

    // Fixed timestamps keep the ordering assertions exact.
    d.store
        .insert_events(&[
            event_row(1000, "/usr/bin/curl", "Allow"),
            event_row(2000, "/usr/bin/wget", "Deny"),
            event_row(3000, "/usr/bin/curl", "Deny"),
            event_row(4000, "/usr/bin/firefox", "Allow"),
        ])
        .expect("seeding events");

    // Newest first, and limit = 0 means the daemon's default page size.
    let all = client
        .list_events(pb::ListEventsRequest::default())
        .await
        .expect("listing events");
    assert_eq!(all.len(), 4);
    assert_eq!(all[0].ts_unix_ms, 4000);
    assert_eq!(all[3].ts_unix_ms, 1000);
    assert_eq!(all[0].dst_host, "example.com");
    assert_eq!(all[0].uid, Some(1000));
    assert_eq!(all[3].action, pb::Action::Allow as i32);

    // Paging.
    let page = client
        .list_events(pb::ListEventsRequest {
            limit: 2,
            offset: 1,
            ..Default::default()
        })
        .await
        .expect("listing page 2");
    assert_eq!(
        page.iter().map(|e| e.ts_unix_ms).collect::<Vec<_>>(),
        [3000, 2000]
    );

    // exe substring.
    let curls = client
        .list_events(pb::ListEventsRequest {
            exe_contains: "curl".into(),
            ..Default::default()
        })
        .await
        .expect("filtering by exe");
    assert_eq!(curls.len(), 2);
    assert!(curls.iter().all(|e| e.exe == "/usr/bin/curl"));

    // action.
    let denies = client
        .list_events(pb::ListEventsRequest {
            action_filter: pb::Action::Deny as i32,
            ..Default::default()
        })
        .await
        .expect("filtering by action");
    assert_eq!(denies.len(), 2);
    assert!(denies.iter().all(|e| e.action == pb::Action::Deny as i32));

    // since.
    let recent = client
        .list_events(pb::ListEventsRequest {
            since_unix_ms: 3000,
            ..Default::default()
        })
        .await
        .expect("filtering by since");
    assert_eq!(recent.len(), 2);

    // Filters AND together.
    let combined = client
        .list_events(pb::ListEventsRequest {
            limit: 10,
            exe_contains: "curl".into(),
            action_filter: pb::Action::Deny as i32,
            since_unix_ms: 2000,
            ..Default::default()
        })
        .await
        .expect("combined filter");
    assert_eq!(combined.len(), 1);
    assert_eq!(combined[0].ts_unix_ms, 3000);

    // An unrecognised action filter is rejected rather than ignored.
    let status = client
        .raw()
        .list_events(pb::ListEventsRequest {
            action_filter: 99,
            ..Default::default()
        })
        .await
        .expect_err("an unknown action filter must be rejected");
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
}

/// Allows use the async pipeline; refusals are committed before publication.
#[tokio::test]
async fn observed_connections_reach_list_events_through_the_pipeline() {
    let d = TestDaemon::builder().event_pipeline(1000).build().await;
    let mut client = d.client().await;

    d.observed_tx
        .send(observed(443, Action::Allow))
        .expect("the pipeline is subscribed");
    let blocked = observed(25, Action::Deny);
    d.store
        .insert_events(&[cfc_daemon::convert::event_row_from_observed(&blocked)])
        .expect("committing refusal before publication");
    d.observed_tx
        .send(blocked)
        .expect("the pipeline is subscribed");

    // The writer batches for a second before it touches sqlite, then commits
    // on the blocking pool. That is a real thread, which simulated time does
    // not wait for, so each hop also gives it a few real milliseconds.
    let deadline = std::time::Instant::now() + SETTLE;
    while d.event_count() != 2 {
        assert!(
            std::time::Instant::now() < deadline,
            "events were not written within {SETTLE:?}"
        );
        jump(Duration::from_secs(1)).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let events = client
        .list_events(pb::ListEventsRequest::default())
        .await
        .expect("listing events");
    assert_eq!(events.len(), 2);
    assert!(events
        .iter()
        .any(|e| e.dst_port == 443 && e.action == pb::Action::Allow as i32));
    assert!(events
        .iter()
        .any(|e| e.dst_port == 25 && e.action == pb::Action::Deny as i32));
    assert!(events.iter().all(|e| e.exe == "/usr/bin/curl"));
}

// ---------------------------------------------------------------------------
// 7. GetStatus
// ---------------------------------------------------------------------------

#[tokio::test]
async fn status_reports_rules_policy_and_skipped_rows() {
    let d = TestDaemon::builder()
        .beside_a_shell()
        .policy(DefaultPolicy {
            no_ui_action: Action::Allow,
            timeout_action: Action::Reject,
            inbound_action: cfc_core::Action::Deny,
            prompt_timeout_secs: 42,
            quiet_secs: 600,
        })
        .build()
        .await;
    let mut client = d.client().await;

    let status = client.status().await.expect("status");
    assert_eq!(status.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(status.rules_count, 0);
    assert_eq!(status.prompts_pending, 0);
    assert_eq!(status.connections_seen, 0);
    assert!(!status.paused);
    assert_eq!(status.resume_at_unix_ms, 0);
    assert_eq!(status.skipped_rules, 0);
    // The live SharedPolicy, not a copy taken at startup.
    assert_eq!(status.no_ui_action, pb::Action::Allow as i32);
    assert_eq!(status.timeout_action, pb::Action::Reject as i32);
    assert_eq!(status.prompt_timeout_secs, 42);
    // Nothing has been seen yet, but we are inside the grace period, so the
    // daemon does not yet claim to be out of the packet path.
    assert!(status.enforcing);
    // `Stats` measures uptime with std::time::Instant - real time, immune to
    // tokio's clock - so a sub-second test can only assert that it is sane.
    // Asserting "nonzero" would mean sleeping a real second for nothing.
    assert!(status.uptime_seconds < 60);

    client
        .upsert_rule(rule_pb("counted", pb::Action::Deny, scope_port(25)))
        .await
        .expect("upserting");
    assert_eq!(client.status().await.expect("status").rules_count, 1);

    // A SIGHUP-style policy swap is visible without a restart.
    *d.policy.write() = DefaultPolicy {
        no_ui_action: Action::Deny,
        timeout_action: Action::Deny,
        inbound_action: cfc_core::Action::Deny,
        prompt_timeout_secs: 7,
        quiet_secs: 600,
    };
    let status = client.status().await.expect("status");
    assert_eq!(status.no_ui_action, pb::Action::Deny as i32);
    assert_eq!(status.prompt_timeout_secs, 7);

    // A rule row that no longer deserializes must be *counted*, not hidden:
    // it means rules exist on disk that are not being enforced.
    d.shell
        .as_ref()
        .expect("a shell")
        .execute(
            "INSERT INTO rules(id, enabled, data) VALUES('bad-row', 1, '{\"not\":\"a rule\"}')",
            [],
        )
        .expect("inserting a corrupt row");
    // The counter is refreshed by a load, exactly as at daemon start.
    let snapshot = d.store.snapshot().expect("snapshot");
    assert_eq!(snapshot.rules.len(), 1, "the corrupt row is skipped");

    let status = client.status().await.expect("status");
    assert_eq!(status.skipped_rules, 1);
    assert_eq!(status.rules_count, 1, "skipped rows are not enforced");
}

// ---------------------------------------------------------------------------
// 8. StreamConnections
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stream_connections_maps_the_live_feed() {
    let d = TestDaemon::build().await;
    let mut client = d.client().await;

    let mut stream = client
        .stream_connections()
        .await
        .expect("subscribing to connections");

    let rule_id = uuid::Uuid::new_v4();
    let mut conn = connection(443);
    conn.dst_host = Some("example.com".into());
    d.observed_tx
        .send(ObservedConnection {
            connection: conn,
            process: process(),
            verdict: Verdict::deny_from_rule(rule_id),
            undecided: None,
        })
        .expect("a subscriber exists");

    let event = next_message(&mut stream).await;
    assert_eq!(event.verdict, pb::Action::Deny as i32);
    assert_eq!(event.rule_id, rule_id.to_string());

    let c = event.connection.expect("connection");
    assert_eq!(c.src_ip, "10.0.0.5");
    assert_eq!(c.src_port, 54321);
    assert_eq!(c.dst_ip, "1.1.1.1");
    assert_eq!(c.dst_port, 443);
    assert_eq!(c.dst_host, "example.com");
    assert_eq!(c.protocol, pb::Protocol::Tcp as i32);
    assert_eq!(c.direction, pb::Direction::Outbound as i32);

    let p = event.process.expect("process");
    assert_eq!(p.pid, 4242);
    assert_eq!(p.exe, "/usr/bin/curl");
    assert_eq!(p.uid, Some(1000));

    // A verdict with no rule behind it leaves rule_id empty rather than
    // inventing one.
    d.observed_tx
        .send(observed(80, Action::Allow))
        .expect("a subscriber exists");
    let event = next_message(&mut stream).await;
    assert_eq!(event.verdict, pb::Action::Allow as i32);
    assert!(event.rule_id.is_empty());

    // A prompted flow whose rule could not be decided names that rule.
    let undecided = uuid::Uuid::new_v4();
    d.observed_tx
        .send(ObservedConnection {
            undecided: Some(undecided),
            ..observed(53, Action::Allow)
        })
        .expect("a subscriber exists");
    let event = next_message(&mut stream).await;
    assert_eq!(event.rule_id, undecided.to_string());
}

/// Copies /bin/sh into a tempdir and starts it, waiting on its stdin: the
/// ~/.local/bin shape the hash-binding tests need - user-owned, small, alive
/// long enough to hash. Not sleep: where the coreutils are uutils (Ubuntu
/// 26.04), a renamed copy of it exits at once.
///
/// `None` when the test has nothing true to assert here: running as root (the
/// seal judgment legitimately flips).
///
/// Copy and spawn happen under one process-wide lock, and the lock is the
/// point. Tests share one address space and therefore one fd table; `fork`
/// snapshots all of it. When test B forked while test A's copy still held its
/// destination open for writing, B's child carried A's write fd until its own
/// exec - and if A exec'd its copy inside that window the kernel answered
/// ETXTBSY ("Text file busy"). Rust opens files O_CLOEXEC, so the window is
/// fork-to-exec in the *other* test's child: microseconds, and it fired on CI
/// (the same race as rust-lang/cargo#5088). Serialising copy+spawn across the
/// tests that do it removes the overlap instead of retrying past it.
fn spawn_user_writable_copy() -> Option<(tempfile::TempDir, std::path::PathBuf, std::process::Child)>
{
    static EXEC_A_FRESH_COPY: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _gate = EXEC_A_FRESH_COPY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempfile::tempdir().expect("tempdir");
    let tool = dir.path().join("tool");
    std::fs::copy("/bin/sh", &tool).expect("copying sh");
    if cfc_core::exe_path::is_root_sealed_image(&tool).unwrap_or(false) {
        return None;
    }
    let child = std::process::Command::new(&tool)
        .args(["-c", "read _"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("spawning the tool");
    Some((dir, tool, child))
}

#[tokio::test]
async fn a_required_hash_failure_refuses_a_standing_allow() {
    let d = TestDaemon::build().await;
    let mut client = d.client().await;
    let mut prompts = client.stream_prompts().await.unwrap();
    let tool = d._dir.path().join("unavailable-image");
    let process = Process {
        pid: 0,
        exe: tool.clone(),
        exe_confirmed: true,
        uid: Some(self_uid()),
        ..Process::unknown(0)
    };
    d.push_prompt_for(63, process).await;
    let event = next_message(&mut prompts).await;
    assert!(event.binds_to_hash);
    assert!(event.process.unwrap().sha256.is_empty());
    let scope = pb::RuleScope {
        exe_path: tool.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let outcome = client
        .submit_verdict("63", pb::Action::Allow, pb::Duration::Always, Some(scope))
        .await
        .unwrap();
    assert!(
        outcome.accepted,
        "the explicit verdict is still a one-time answer"
    );
    assert_eq!(outcome.rule_persisted, Some(false));
    assert!(outcome
        .persist_error
        .unwrap()
        .contains("could not be hashed"));
    assert!(client.list_rules().await.unwrap().is_empty());
    assert!(d.store.snapshot().unwrap().rules.is_empty());
}

#[tokio::test]
async fn a_user_writable_binary_gets_its_allow_hash_bound() {
    // End to end, with a real process: a copy of /bin/sh in a
    // tempdir is exactly the ~/.local/bin shape - user-owned, small, alive
    // long enough to be hashed. The prompt must announce the binding, the
    // persisted allow must carry the image's digest, and the note must say
    // so; a deny through the same prompt shape stays path-keyed (a
    // hash-bound deny is one file swap away from covering nothing).
    let Some((_dir, tool, mut child)) = spawn_user_writable_copy() else {
        return;
    };

    let d = TestDaemon::build().await;
    let mut client = d.client().await;
    let mut prompts = client
        .stream_prompts()
        .await
        .expect("subscribing to prompts");

    let process = cfc_daemon::process_resolve::resolve(child.id());
    assert_eq!(process.exe, std::fs::canonicalize(&tool).unwrap());
    assert!(
        process.sha256.is_some(),
        "the queued image snapshot is hashed"
    );
    d.push_prompt_for(61, process.clone()).await;
    let ev = next_message(&mut prompts).await;
    assert_eq!(ev.prompt_id, "61");
    assert!(
        ev.binds_to_hash,
        "the prompt must say the allow will pin before the user answers"
    );

    let scope = pb::RuleScope {
        exe_path: process.exe.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let outcome = client
        .submit_verdict("61", pb::Action::Allow, pb::Duration::Always, Some(scope))
        .await
        .expect("submitting the verdict");
    assert!(outcome.accepted);
    assert_eq!(outcome.rule_persisted, Some(true));
    let note = outcome.persist_note.expect("the binding must be spoken");
    assert!(note.contains("sha256"), "{note}");

    let rules = client.list_rules().await.expect("listing rules");
    assert_eq!(rules.len(), 1);
    let stored = rules[0].scope.as_ref().expect("scope");
    assert_eq!(stored.exe_sha256.len(), 64, "the allow is hash-bound");
    assert_eq!(Some(stored.exe_sha256.as_str()), process.sha256.as_deref());
    assert!(stored.exe_sha256.bytes().all(|b| b.is_ascii_hexdigit()));

    let _ = child.kill();
    let _ = child.wait();
}

#[tokio::test]
async fn a_deny_on_a_user_writable_binary_stays_path_keyed() {
    // Same shape, opposite action: binding a deny to a hash would let a
    // file swap escape it, so the daemon must leave the deny on the path.
    let Some((_dir, tool, mut child)) = spawn_user_writable_copy() else {
        return;
    };

    let d = TestDaemon::build().await;
    let mut client = d.client().await;
    let mut prompts = client
        .stream_prompts()
        .await
        .expect("subscribing to prompts");

    let process = Process {
        pid: child.id(),
        exe: std::fs::canonicalize(&tool).expect("canonical tool path"),
        exe_confirmed: true,
        uid: Some(self_uid()),
        ..Process::unknown(child.id())
    };
    d.push_prompt_for(62, process.clone()).await;
    assert_eq!(next_message(&mut prompts).await.prompt_id, "62");

    let scope = pb::RuleScope {
        exe_path: process.exe.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let outcome = client
        .submit_verdict("62", pb::Action::Deny, pb::Duration::Always, Some(scope))
        .await
        .expect("submitting the verdict");
    assert!(outcome.accepted);
    assert_eq!(outcome.rule_persisted, Some(true));

    let rules = client.list_rules().await.expect("listing rules");
    assert_eq!(rules.len(), 1);
    let stored = rules[0].scope.as_ref().expect("scope");
    assert!(
        stored.exe_sha256.is_empty(),
        "a deny must follow the path, not the bytes"
    );

    let _ = child.kill();
    let _ = child.wait();
}
