use super::*;
use crate::question::{PromptOutcome, RouterMessage};
use crate::stats::TablePresence;

#[tokio::test]
async fn executable_policy_validation_refuses_alias_without_rewriting_scope() {
    let directory = tempfile::tempdir().unwrap();
    let target = std::fs::canonicalize(directory.path())
        .unwrap()
        .join("target");
    std::fs::write(&target, b"local policy test data").unwrap();
    let alias = target.with_file_name("alias");
    std::os::unix::fs::symlink(&target, &alias).unwrap();
    let mut scope = cfc_core::RuleScope::any();
    scope.exe_path = Some(alias.clone());
    let error = resolve_exe_off_thread(&mut scope).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::InvalidArgument);
    assert_eq!(scope.exe_path, Some(alias));
    scope.exe_path = Some(target.clone());
    resolve_exe_off_thread(&mut scope).await.unwrap();
    assert_eq!(scope.exe_path, Some(target));
}

#[test]
fn only_an_unchanged_stored_exe_skips_validation() {
    let mut scope = cfc_core::RuleScope::any();
    scope.exe_path = Some(PathBuf::from("/bin/curl"));
    let old = cfc_core::Rule::new("legacy", cfc_core::Action::Deny, scope);
    let stored = cfc_core::RuleSet {
        rules: vec![old.clone()],
    };
    let mut toggled = old.clone();
    toggled.enabled = false;
    assert!(keeps_stored_exe(&stored, &toggled));
    let mut moved = old.clone();
    moved.scope.exe_path = Some(PathBuf::from("/bin/wget"));
    assert!(!keeps_stored_exe(&stored, &moved));
    let mut fresh = old.clone();
    fresh.id = uuid::Uuid::new_v4();
    assert!(!keeps_stored_exe(&stored, &fresh));
}

// -- authorization ------------------------------------------------------

#[test]
fn gate_table() {
    // (peer uid, daemon uid, group proved) -> standing
    let cases = [
        (0, 0, false, Gate::Privileged),
        (0, 0, true, Gate::Privileged),
        (1000, 1000, false, Gate::Privileged),
        (0, 1000, false, Gate::Privileged),
        (1000, 0, true, Gate::NeedOfficial),
        (1000, 0, false, Gate::DenyGroup),
    ];
    for (peer, own, group_ok, want) in cases {
        assert_eq!(gate(peer, own, group_ok), want, "{peer} {own} {group_ok}");
    }
}

// -- the service's authorization table ---------------------------------

const OWN_UID: u32 = 999;
const GROUP_GID: u32 = 4242;
/// The pid the stub official check accepts.
const OFFICIAL_PID: i32 = 77;

/// An official client whose binary is replaced after its first check.
const UPGRADED_PID: i32 = 4243;
/// An official client whose checks are counted in [`COUNTED_CHECKS`].
const COUNTED_PID: i32 = 4244;
static COUNTED_CHECKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn stub_official(peer: &PeerId, _: &[PathBuf]) -> Result<PathBuf, String> {
    static UPGRADED_CHECKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    if peer.pid == Some(COUNTED_PID) {
        COUNTED_CHECKS.fetch_add(1, Ordering::Relaxed);
        return Ok(PathBuf::from("/usr/bin/colony-firewall"));
    }
    if peer.pid == Some(UPGRADED_PID) {
        return if UPGRADED_CHECKS.fetch_add(1, Ordering::Relaxed) == 0 {
            Ok(PathBuf::from("/usr/bin/colony-firewall-tray"))
        } else {
            Err(
                "this colony-firewall-tray is not the installed one (restart it after an upgrade)"
                    .into(),
            )
        };
    }
    if peer.pid == Some(OFFICIAL_PID) {
        Ok(PathBuf::from("/usr/bin/colony-firewall"))
    } else {
        Err("not the installed app".into())
    }
}

fn polkit_allows(
    _: PeerId,
    _: &'static str,
) -> futures::future::BoxFuture<'static, Result<(), String>> {
    Box::pin(async { Ok(()) })
}

fn polkit_denies(
    _: PeerId,
    _: &'static str,
) -> futures::future::BoxFuture<'static, Result<(), String>> {
    Box::pin(async { Err("authorization dialog dismissed".to_string()) })
}

fn polkit_must_not_be_asked(
    _: PeerId,
    action: &'static str,
) -> futures::future::BoxFuture<'static, Result<(), String>> {
    panic!("polkit was asked for {action}")
}

fn service(require_group: bool) -> FirewallService {
    service_with(require_group, polkit_allows)
}

fn service_with(require_group: bool, polkit: PolkitCheck) -> FirewallService {
    let (svc, verdicts) = service_parts(require_group, polkit);
    // Outcomes are not asserted here; keep the receiver alive.
    std::mem::forget(verdicts);
    svc
}

/// A service and the packet worker's end of its channel.
fn service_and_worker(
    polkit: PolkitCheck,
) -> (FirewallService, std::sync::mpsc::Receiver<RouterMessage>) {
    service_parts(true, polkit)
}

fn service_parts(
    require_group: bool,
    polkit: PolkitCheck,
) -> (FirewallService, std::sync::mpsc::Receiver<RouterMessage>) {
    let store = RuleStore::open_in_memory().unwrap();
    let policy: SharedPolicy = Arc::new(parking_lot::RwLock::new(crate::config::DefaultPolicy {
        no_ui_action: cfc_core::Action::Deny,
        timeout_action: cfc_core::Action::Deny,
        inbound_action: cfc_core::Action::Deny,
        prompt_timeout_secs: 3600,
        quiet_secs: 600,
    }));
    let engine = Engine::new(store.snapshot().unwrap(), policy.clone());
    let stats = Stats::new();
    let (verdict_tx, verdicts) = std::sync::mpsc::channel();
    let svc = FirewallService {
        router: PromptRouter::new(policy.clone(), stats.clone(), verdict_tx),
        engine,
        store,
        observed_tx: broadcast::channel(16).0,
        stats,
        policy,
        control: Control {
            auth: SocketAuth {
                group: "cfc-test".into(),
                group_gid: Some(GROUP_GID),
                require_group,
            },
            own_uid: OWN_UID,
            official_clients: Arc::from(Vec::new()),
            official: stub_official,
        },
        polkit,
        audience: Arc::new(PromptAudience::default()),
        streams: Quota::new("subscription", MAX_STREAMS_PER_UID, MAX_STREAMS),
        event_queries: Quota::new(
            "ListEvents call",
            MAX_EVENT_QUERIES_PER_UID,
            MAX_EVENT_QUERIES,
        ),
        event_readers: Arc::new(tokio::sync::Semaphore::new(EVENT_READERS)),
        resume_at_ms: Arc::new(AtomicI64::new(0)),
        pause_default_secs: 600,
        dry_run: true,
    };
    (svc, verdicts)
}

// -- resource caps -------------------------------------------------------

#[test]
fn a_quota_caps_each_uid_and_the_total_and_frees_on_drop() {
    let quota = Quota::new("test slot", 2, 3);
    let a1 = quota.acquire(1000).unwrap();
    let _a2 = quota.acquire(1000).unwrap();
    assert!(quota.acquire(1000).is_none(), "uid 1000's share is used");
    let _b1 = quota.acquire(1001).unwrap();
    assert!(quota.acquire(1002).is_none(), "the total is used");
    drop(a1);
    assert!(
        quota.acquire(1002).is_some(),
        "a dropped slot is free again"
    );
    assert_eq!(quota.held.lock().0.get(&1002), None, "and that one too");
}

#[tokio::test]
async fn subscriptions_are_capped_per_uid_but_never_for_root() {
    let svc = service(true);
    let watcher = peer(1000, GROUP_GID, 5);
    let mut open = Vec::new();
    for _ in 0..MAX_STREAMS_PER_UID {
        open.push(
            svc.stream_connections(request(SubscribeRequest::default(), watcher))
                .await
                .unwrap()
                .into_inner(),
        );
    }
    for status in [
        svc.stream_connections(request(SubscribeRequest::default(), watcher))
            .await
            .unwrap_err(),
        svc.stream_prompts(request(SubscribeRequest::default(), watcher))
            .await
            .unwrap_err(),
    ] {
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
    }
    for who in [peer(0, 0, 1), peer(OWN_UID, OWN_UID, 2)] {
        svc.stream_prompts(request(SubscribeRequest::default(), who))
            .await
            .unwrap();
    }

    // A client that hangs up gives its slot back without waiting for an
    // event.
    drop(open.pop());
    let mut reopened = None;
    for _ in 0..1000 {
        if let Ok(stream) = svc
            .stream_connections(request(SubscribeRequest::default(), watcher))
            .await
        {
            reopened = Some(stream);
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(reopened.is_some());
}

/// A uid that is neither root nor the test's own, so the connection cap
/// applies to the test process.
const CAPPED_OWN_UID: u32 = 4_000_000_000;

#[tokio::test]
async fn connections_past_the_uid_cap_are_dropped() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let connections = Quota::new("connection", 2, 8);
    let mut clients = Vec::new();
    let mut admitted = Vec::new();
    for _ in 0..3 {
        let (server, client) = tokio::net::UnixStream::pair().unwrap();
        clients.push(client);
        admitted.push(admit(Ok(server), &connections, CAPPED_OWN_UID).await);
    }
    assert!(admitted[0].as_ref().is_some_and(Result::is_ok));
    assert!(admitted[1].as_ref().is_some_and(Result::is_ok));
    assert!(admitted[2].is_none(), "the third connection is dropped");

    // Privileged: the daemon's own uid is never counted.
    let (server, _client) = tokio::net::UnixStream::pair().unwrap();
    let own = nix::unistd::geteuid().as_raw();
    assert!(admit(Ok(server), &connections, own)
        .await
        .is_some_and(|r| r.is_ok()));
}

#[tokio::test(start_paused = true)]
async fn running_out_of_descriptors_pauses_accepts() {
    let connections = Quota::new("connection", 2, 8);
    let started = tokio::time::Instant::now();
    let starved = std::io::Error::from_raw_os_error(libc::EMFILE);
    assert!(admit(Err(starved), &connections, 0).await.is_none());
    assert!(started.elapsed() >= ACCEPT_BACKOFF);
    let other = std::io::Error::from_raw_os_error(libc::ECONNABORTED);
    assert!(admit(Err(other), &connections, 0)
        .await
        .is_some_and(|r| r.is_err()));
}

#[tokio::test(start_paused = true)]
async fn a_client_that_never_speaks_is_disconnected() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let connections = Quota::new("connection", 2, 8);
    let own = nix::unistd::geteuid().as_raw();

    let (server, _silent) = tokio::net::UnixStream::pair().unwrap();
    let mut stream = PeerStream::new(server, &connections, own).unwrap().unwrap();
    let error = stream.read(&mut [0; 64]).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);

    // A client that sent its preface is never timed out.
    let (server, mut speaking) = tokio::net::UnixStream::pair().unwrap();
    let mut stream = PeerStream::new(server, &connections, own).unwrap().unwrap();
    speaking.write_all(&[b'P'; GREETING_BYTES]).await.unwrap();
    let mut preface = [0; GREETING_BYTES];
    stream.read_exact(&mut preface).await.unwrap();
    let idle = tokio::time::timeout(GREETING_TIMEOUT * 6, stream.read(&mut [0; 64])).await;
    assert!(idle.is_err(), "still waiting for data, not timed out");
}

fn peer(uid: u32, gid: u32, pid: i32) -> PeerId {
    PeerId {
        uid,
        gid,
        pid: Some(pid),
        starttime: None,
        sock_ino: None,
    }
}

fn request<T>(message: T, peer: PeerId) -> Request<T> {
    let mut req = Request::new(message);
    req.extensions_mut().insert(peer);
    req
}

fn rule_pb() -> RuleInfo {
    let mut rule = cfc_core::Rule::new(
        "smtp",
        cfc_core::Action::Deny,
        cfc_core::RuleScope {
            dst_port: Some(25),
            ..cfc_core::RuleScope::any()
        },
    );
    rule.name = "smtp".into();
    convert::rule_to_pb(&rule)
}

/// Which change RPCs `peer` got through, in the order UpsertRule,
/// DeleteRule, SetPaused, ApplyRules. A refusal must be
/// PERMISSION_DENIED; any other error fails the test.
async fn changes(svc: &FirewallService, peer: PeerId) -> [bool; 4] {
    fn passed<T>(result: Result<T, Status>) -> bool {
        match result {
            Ok(_) => true,
            Err(status) => {
                assert_eq!(status.code(), tonic::Code::PermissionDenied, "{status:?}");
                false
            }
        }
    }
    let upsert = svc
        .upsert_rule(request(
            UpsertRuleRequest {
                rule: Some(rule_pb()),
            },
            peer,
        ))
        .await;
    let delete = svc
        .delete_rule(request(
            DeleteRuleRequest {
                id: uuid::Uuid::new_v4().to_string(),
            },
            peer,
        ))
        .await;
    let pause = svc
        .set_paused(request(
            SetPausedRequest {
                paused: false,
                duration_secs: 0,
            },
            peer,
        ))
        .await;
    let apply = svc
        .apply_rules(request(
            ApplyRulesRequest {
                rules: vec![rule_pb()],
                replace: false,
            },
            peer,
        ))
        .await;
    [passed(upsert), passed(delete), passed(pause), passed(apply)]
}

async fn reads(svc: &FirewallService, peer: PeerId) {
    svc.list_rules(request(ListRulesRequest {}, peer))
        .await
        .unwrap();
    svc.get_status(request(StatusRequest {}, peer))
        .await
        .unwrap();
    svc.list_events(request(ListEventsRequest::default(), peer))
        .await
        .unwrap();
    svc.stream_connections(request(SubscribeRequest::default(), peer))
        .await
        .unwrap();
    svc.stream_prompts(request(SubscribeRequest::default(), peer))
        .await
        .unwrap();
}

#[tokio::test]
async fn authorization_table() {
    let root = peer(0, 0, 1);
    let own = peer(OWN_UID, OWN_UID, 2);
    let official_member = peer(1000, GROUP_GID, OFFICIAL_PID);
    let official_outsider = peer(1001, 1001, OFFICIAL_PID);
    let read_only_member = peer(1000, GROUP_GID, 5);
    let all = [true; 4];
    let none = [false; 4];

    let svc = service(true);
    for (who, want) in [
        (root, all),
        (own, all),
        (official_member, all),
        (official_outsider, none),
        (read_only_member, none),
    ] {
        reads(&svc, who).await;
        assert_eq!(changes(&svc, who).await, want, "{who:?}");
    }

    // require_group = false waives the group check, never the image check.
    let svc = service(false);
    assert_eq!(changes(&svc, official_outsider).await, all);
    assert_eq!(changes(&svc, read_only_member).await, none);
    assert_eq!(changes(&svc, peer(1002, 1002, 6)).await, none);

    // Pause and import need polkit from the official client, and only
    // from it: a refusal there leaves the single-rule edits alone.
    let svc = service_with(true, polkit_denies);
    assert_eq!(
        changes(&svc, official_member).await,
        [true, true, false, false]
    );
    assert_eq!(changes(&svc, root).await, all);
    assert_eq!(changes(&svc, own).await, all);
}

#[tokio::test]
async fn polkit_is_never_asked_for_root_or_for_prompt_answers() {
    let svc = service_with(true, polkit_must_not_be_asked);
    for who in [peer(0, 0, 1), peer(OWN_UID, OWN_UID, 2)] {
        assert_eq!(changes(&svc, who).await, [true; 4]);
    }
    let official = peer(1000, GROUP_GID, OFFICIAL_PID);
    let [upsert, delete, ..] = changes_without_elevation(&svc, official).await;
    assert!(upsert && delete);
    let _ui = pending_prompt(&svc).await;
    assert!(
        svc.submit_verdict(answer(official))
            .await
            .unwrap()
            .into_inner()
            .accepted
    );
}

/// UpsertRule and DeleteRule only.
async fn changes_without_elevation(svc: &FirewallService, peer: PeerId) -> [bool; 2] {
    let upsert = svc
        .upsert_rule(request(
            UpsertRuleRequest {
                rule: Some(rule_pb()),
            },
            peer,
        ))
        .await
        .is_ok();
    let delete = svc
        .delete_rule(request(
            DeleteRuleRequest {
                id: uuid::Uuid::new_v4().to_string(),
            },
            peer,
        ))
        .await
        .is_ok();
    [upsert, delete]
}

#[tokio::test]
async fn a_denied_polkit_leaves_the_firewall_unpaused() {
    let svc = service_with(true, polkit_denies);
    let official = peer(1000, GROUP_GID, OFFICIAL_PID);
    let status = svc
        .set_paused(request(
            SetPausedRequest {
                paused: true,
                duration_secs: 60,
            },
            official,
        ))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert!(
        status.message().contains("dismissed"),
        "{}",
        status.message()
    );
    assert!(status.message().contains(crate::polkit::PAUSE));
    assert!(!svc.stats.is_paused());

    let status = svc
        .apply_rules(request(
            ApplyRulesRequest {
                rules: vec![rule_pb()],
                replace: true,
            },
            official,
        ))
        .await
        .unwrap_err();
    assert!(status.message().contains(crate::polkit::IMPORT_RULES));
    assert_eq!(svc.engine.rule_count(), 0, "the store is unchanged");
}

#[tokio::test]
async fn resume_also_requires_polkit() {
    let svc = service_with(true, polkit_denies);
    svc.set_paused(request(
        SetPausedRequest {
            paused: true,
            duration_secs: 60,
        },
        peer(0, 0, 1),
    ))
    .await
    .unwrap();
    let status = svc
        .set_paused(request(
            SetPausedRequest {
                paused: false,
                duration_secs: 0,
            },
            peer(1000, GROUP_GID, OFFICIAL_PID),
        ))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert!(svc.stats.is_paused(), "still paused");
}

#[tokio::test]
async fn a_read_only_refusal_says_why_and_what_to_use_instead() {
    let svc = service(true);
    let status = svc
        .set_paused(request(
            SetPausedRequest::default(),
            peer(1000, GROUP_GID, 5),
        ))
        .await
        .unwrap_err();
    assert!(status
        .message()
        .starts_with("read-only access: not the installed app."));
    assert!(
        status.message().contains("sudo cfc"),
        "{}",
        status.message()
    );
    assert!(!svc.stats.is_paused());

    let status = svc
        .set_paused(request(
            SetPausedRequest::default(),
            peer(1001, 1001, OFFICIAL_PID),
        ))
        .await
        .unwrap_err();
    assert!(
        status.message().contains("member of group 'cfc-test'"),
        "{}",
        status.message()
    );
}

/// A pending prompt about uid 1000's process, with an answering UI so it
/// waits, and uid 1000 in its audience.
async fn pending_prompt(svc: &FirewallService) -> crate::prompts::PromptSubscription {
    let ui = queued_prompt(svc).await;
    svc.audience.record(5, 1000);
    ui
}

/// Prompt 5 about uid 1000's process, held for the returned answering
/// subscription, which no stream has shown yet.
async fn queued_prompt(svc: &FirewallService) -> crate::prompts::PromptSubscription {
    queue(svc, prompt_request(5, Some(1000))).await
}

/// Like [`pending_prompt`], about a program at an unconfirmed path, so a
/// persisted Allow for it must be bound to the image's digest.
async fn hash_bound_prompt(svc: &FirewallService) -> crate::prompts::PromptSubscription {
    let process = cfc_core::Process {
        uid: Some(1000),
        exe: "/home/u/.local/bin/tool".into(),
        sha256: Some("ab".repeat(32)),
        ..cfc_core::Process::unknown(4321)
    };
    let ui = queue(svc, prompt_about(5, process)).await;
    svc.audience.record(5, 1000);
    ui
}

async fn queue(svc: &FirewallService, req: PromptRequest) -> crate::prompts::PromptSubscription {
    let ui = svc.router.subscribe(1000, true);
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(crate::prompts::run_router_task(rx, svc.router.clone()));
    tx.send(req).await.unwrap();
    while svc.stats.prompts_pending() == 0 {
        tokio::task::yield_now().await;
    }
    ui
}

fn prompt_request(prompt_id: u64, uid: Option<u32>) -> PromptRequest {
    let mut process = cfc_core::Process::unknown(4321);
    process.uid = uid;
    prompt_about(prompt_id, process)
}

fn prompt_about(prompt_id: u64, process: cfc_core::Process) -> PromptRequest {
    use std::net::{IpAddr, Ipv4Addr};
    let connection = cfc_core::Connection::new(
        cfc_core::Protocol::Tcp,
        cfc_core::Direction::Outbound,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        40000,
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        443,
    );
    PromptRequest::new(prompt_id, connection, process, None)
}

#[tokio::test]
async fn a_late_answering_subscriber_is_shown_pending_prompts_and_may_answer() {
    // The tray holds prompt 5; the GUI it opens subscribes afterwards.
    let svc = service(true);
    let mut tray = queued_prompt(&svc).await;
    let original = tray.recv().await.unwrap().event;
    let official = peer(1000, GROUP_GID, OFFICIAL_PID);
    let mut gui = svc
        .stream_prompts(request(SubscribeRequest::default(), official))
        .await
        .unwrap()
        .into_inner();
    let shown = tokio::time::timeout(std::time::Duration::from_secs(5), gui.next())
        .await
        .expect("the pending prompt is shown at subscribe")
        .unwrap()
        .unwrap();
    assert_eq!(shown.prompt_id, "5");
    assert_eq!(shown.deadline_unix_ms, original.deadline_unix_ms);
    assert!(
        svc.submit_verdict(answer(official))
            .await
            .unwrap()
            .into_inner()
            .accepted,
        "the replayed prompt put the GUI in its audience"
    );
}

#[tokio::test]
async fn a_read_only_subscriber_is_not_replayed_pending_prompts() {
    let svc = service(true);
    let _tray = queued_prompt(&svc).await;
    let mut watcher = svc
        .stream_prompts(request(
            SubscribeRequest::default(),
            peer(1000, GROUP_GID, 5),
        ))
        .await
        .unwrap()
        .into_inner();
    let nothing = tokio::time::timeout(std::time::Duration::from_millis(50), watcher.next());
    assert!(nothing.await.is_err());
    assert!(!svc.audience.allows(5, 1000));
}

#[tokio::test]
async fn a_lagging_stream_is_resent_the_prompts_it_missed() {
    let svc = service(true);
    let official = peer(1000, GROUP_GID, OFFICIAL_PID);
    let mut stream = svc
        .stream_prompts(request(SubscribeRequest::default(), official))
        .await
        .unwrap()
        .into_inner();
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(crate::prompts::run_router_task(rx, svc.router.clone()));
    // More than the stream's queue plus the broadcast ring hold while
    // nobody reads: the stream task sees Lagged.
    let total = 700;
    for id in 1..=total {
        tx.send(prompt_request(id, Some(1000))).await.unwrap();
    }
    while svc.stats.prompts_pending() < total {
        tokio::task::yield_now().await;
    }
    let mut seen = HashSet::new();
    for _ in 0..total {
        let event = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("every pending prompt arrives")
            .unwrap()
            .unwrap();
        assert!(
            seen.insert(event.prompt_id.clone()),
            "{} twice",
            event.prompt_id
        );
    }
    let extra = tokio::time::timeout(std::time::Duration::from_millis(50), stream.next());
    assert!(extra.await.is_err(), "no duplicate after the resend");
}

#[tokio::test]
async fn a_closed_ui_leaves_the_census_before_the_next_prompt() {
    let svc = service(true);
    let stream = svc
        .stream_prompts(request(
            SubscribeRequest::default(),
            peer(1000, GROUP_GID, OFFICIAL_PID),
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(svc.router.has_answering_ui(1000));
    drop(stream);
    for _ in 0..1000 {
        if !svc.router.has_answering_ui(1000) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        !svc.router.has_answering_ui(1000),
        "a hung-up client must not hold the next prompt for the timeout"
    );
}

#[tokio::test]
async fn a_burst_of_prompts_pays_one_official_check() {
    let svc = service(true);
    let mut stream = svc
        .stream_prompts(request(
            SubscribeRequest::default(),
            peer(1000, GROUP_GID, COUNTED_PID),
        ))
        .await
        .unwrap()
        .into_inner();
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(crate::prompts::run_router_task(rx, svc.router.clone()));
    for id in 1..=3 {
        tx.send(prompt_request(id, Some(1000))).await.unwrap();
    }
    for _ in 0..3 {
        stream.next().await.unwrap().unwrap();
    }
    assert_eq!(
        COUNTED_CHECKS.load(Ordering::Relaxed),
        2,
        "one check at subscribe, one before the first prompt"
    );
}

fn answer(peer: PeerId) -> Request<VerdictRequest> {
    request(
        VerdictRequest {
            prompt_id: "5".into(),
            action: cfc_proto::v1::Action::Allow as i32,
            duration: cfc_proto::v1::Duration::Once as i32,
            persist_scope: None,
            duration_seconds: 0,
            keep_quiet: false,
            ..Default::default()
        },
        peer,
    )
}

/// `allow dst_port 443` for every program, or for `exe` when given.
fn allow_pb(exe: Option<&str>, enabled: bool) -> RuleInfo {
    let mut rule = cfc_core::Rule::new(
        "https",
        cfc_core::Action::Allow,
        cfc_core::RuleScope {
            dst_port: Some(443),
            exe_sha256: exe.map(str::to_string),
            ..cfc_core::RuleScope::any()
        },
    );
    rule.enabled = enabled;
    convert::rule_to_pb(&rule)
}

async fn upsert(svc: &FirewallService, rule: RuleInfo, who: PeerId) -> Result<(), Status> {
    svc.upsert_rule(request(UpsertRuleRequest { rule: Some(rule) }, who))
        .await
        .map(drop)
}

#[test]
fn which_rules_ask_for_which_password() {
    use crate::polkit::{GENERIC_ALLOW, INBOUND};
    let asks = |rule: &RuleInfo| password_for(&convert::rule_from_pb(rule).unwrap(), 1000);
    let hash = "a".repeat(64);
    let everyone = allow_pb(None, true);
    assert_eq!(asks(&everyone), Some(GENERIC_ALLOW));
    assert_eq!(asks(&allow_pb(None, false)), None);
    assert_eq!(asks(&allow_pb(Some(&hash), true)), None);
    assert_eq!(asks(&rule_pb()), None, "a Deny");

    let inbound = |mut rule: RuleInfo, uid: Option<u32>, src: &str| {
        let scope = rule.scope.as_mut().unwrap();
        scope.direction = cfc_proto::v1::Direction::Inbound as i32;
        scope.has_direction = true;
        scope.src_net = src.into();
        scope.uid = uid.unwrap_or(0);
        scope.has_uid = uid.is_some();
        rule
    };
    let program = |uid, src| inbound(allow_pb(Some(&hash), true), Some(uid), src);
    // The user's own program, from anywhere too.
    assert_eq!(asks(&program(1000, "local")), None);
    assert_eq!(asks(&program(1000, "any")), None);
    // Another person's, and a service of the system.
    assert_eq!(asks(&program(1001, "local")), Some(INBOUND));
    assert_eq!(asks(&program(0, "local")), Some(INBOUND));
    // A port, and every program of the user.
    assert_eq!(asks(&inbound(everyone.clone(), None, "")), Some(INBOUND));
    assert_eq!(
        asks(&inbound(everyone.clone(), Some(1000), "local")),
        Some(INBOUND)
    );
    // Nothing is opened.
    let mut refusal = inbound(everyone, None, "");
    refusal.action = cfc_proto::v1::Action::Deny as i32;
    assert_eq!(asks(&refusal), None);
    assert_eq!(asks(&inbound(allow_pb(None, false), None, "")), None);
}

#[tokio::test]
async fn opening_a_port_needs_the_inbound_password_and_root_needs_none() {
    let mut ssh = allow_pb(None, true);
    let scope = ssh.scope.as_mut().unwrap();
    scope.direction = cfc_proto::v1::Direction::Inbound as i32;
    scope.has_direction = true;

    let svc = service_with(true, polkit_denies);
    let status = upsert(&svc, ssh.clone(), OFFICIAL).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert!(status.message().contains(crate::polkit::INBOUND));
    assert_eq!(svc.engine.rule_count(), 0);
    // The same rule as the customized answer to a prompt.
    let _ui = pending_prompt(&svc).await;
    let answered = persist(OFFICIAL, ssh.scope.clone().unwrap());
    let reply = svc.submit_verdict(answered).await.unwrap().into_inner();
    assert!(reply.persist_error.contains(crate::polkit::INBOUND));
    assert_eq!(svc.engine.rule_count(), 0);

    let svc = service_with(true, polkit_allows);
    upsert(&svc, ssh.clone(), OFFICIAL).await.unwrap();
    let svc = service_with(true, polkit_must_not_be_asked);
    upsert(&svc, ssh, ROOT).await.unwrap();
    assert_eq!(svc.engine.rule_count(), 1);
}

#[tokio::test]
async fn an_allow_for_every_program_needs_polkit_from_the_app() {
    let official = peer(1000, GROUP_GID, OFFICIAL_PID);
    let svc = service_with(true, polkit_denies);
    let status = upsert(&svc, allow_pb(None, true), official)
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert!(
        status.message().contains(crate::polkit::GENERIC_ALLOW),
        "{}",
        status.message()
    );
    assert_eq!(svc.engine.rule_count(), 0, "nothing was stored");

    // Granted, it is stored; a disabled one, a program's Allow and a
    // Deny never ask, and neither does root.
    let svc = service_with(true, polkit_allows);
    upsert(&svc, allow_pb(None, true), official).await.unwrap();
    let svc = service_with(true, polkit_must_not_be_asked);
    let hash = "a".repeat(64);
    upsert(&svc, allow_pb(None, false), official).await.unwrap();
    upsert(&svc, allow_pb(Some(&hash), true), official)
        .await
        .unwrap();
    upsert(&svc, rule_pb(), official).await.unwrap();
    upsert(&svc, allow_pb(None, true), peer(0, 0, 1))
        .await
        .unwrap();
    assert_eq!(svc.engine.rule_count(), 4);
}

#[tokio::test]
async fn a_prompt_answer_customized_to_every_program_needs_polkit() {
    let svc = service_with(true, polkit_denies);
    let _ui = pending_prompt(&svc).await;
    let mut req = answer(peer(1000, GROUP_GID, OFFICIAL_PID));
    req.get_mut().duration = cfc_proto::v1::Duration::Always as i32;
    req.get_mut().persist_scope = allow_pb(None, true).scope;
    let reply = svc.submit_verdict(req).await.unwrap().into_inner();
    assert!(reply.accepted, "the answer itself still applies");
    assert!(reply.persisted_rule_id.is_empty());
    assert!(
        reply.persist_error.contains(crate::polkit::GENERIC_ALLOW),
        "{}",
        reply.persist_error
    );
    assert_eq!(svc.engine.rule_count(), 0);
}

/// "Allow always" from prompt 5 with `scope`.
fn persist(peer: PeerId, scope: cfc_proto::v1::RuleScope) -> Request<VerdictRequest> {
    let mut req = answer(peer);
    req.get_mut().duration = cfc_proto::v1::Duration::Always as i32;
    req.get_mut().persist_scope = Some(scope);
    req
}

// A prompt about a program at an unconfirmed path binds a persisted Allow
// to the prompted image. An Allow for port 443 that names no program is not
// about the image. It was refused as "its executable path changed", from the
// app only after a polkit dialog; it needs what UpsertRule needs.
#[tokio::test]
async fn an_allow_naming_no_program_is_not_bound_to_the_prompted_image() {
    let every_program = allow_pb(None, true).scope.unwrap();
    let app = peer(1000, GROUP_GID, OFFICIAL_PID);
    for (who, polkit) in [
        (app, polkit_allows as PolkitCheck),
        (peer(0, 0, 1), polkit_must_not_be_asked),
    ] {
        let svc = service_with(true, polkit);
        let _ui = hash_bound_prompt(&svc).await;
        let reply = svc
            .submit_verdict(persist(who, every_program.clone()))
            .await
            .unwrap()
            .into_inner();
        assert!(reply.accepted);
        assert!(reply.persist_error.is_empty(), "{}", reply.persist_error);
        assert!(reply.persist_note.is_empty(), "{}", reply.persist_note);
        let rules = svc.engine.snapshot().rules;
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].scope.exe_sha256, None, "nothing to bind");
    }

    // Refused by polkit, it is still not stored.
    let svc = service_with(true, polkit_denies);
    let _ui = hash_bound_prompt(&svc).await;
    let reply = svc
        .submit_verdict(persist(app, every_program))
        .await
        .unwrap()
        .into_inner();
    assert!(
        reply.persist_error.contains(crate::polkit::GENERIC_ALLOW),
        "{}",
        reply.persist_error
    );
    assert_eq!(svc.engine.rule_count(), 0);
}

// The binding is checked before polkit, so an Allow it refuses never costs
// the user a password dialog first.
#[tokio::test]
async fn a_refused_binding_never_asks_polkit() {
    let svc = service_with(true, polkit_must_not_be_asked);
    let _ui = hash_bound_prompt(&svc).await;
    let other = cfc_proto::v1::RuleScope {
        exe_path: "/home/u/.local/bin/other".into(),
        ..Default::default()
    };
    let reply = svc
        .submit_verdict(persist(peer(1000, GROUP_GID, OFFICIAL_PID), other))
        .await
        .unwrap()
        .into_inner();
    assert!(reply.accepted);
    assert!(
        reply.persist_error.contains("must name the prompted image"),
        "{}",
        reply.persist_error
    );
    assert_eq!(svc.engine.rule_count(), 0);
}

thread_local! {
    static CAPTURE: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}
/// Every journal line of every thread, for writes logged on the blocking
/// pool. Tests pick their own lines by a unique id.
static EVERY_THREAD: parking_lot::Mutex<Vec<u8>> = parking_lot::Mutex::new(Vec::new());

/// One process-wide subscriber writing to a per-thread buffer and to
/// [`EVERY_THREAD`]. A thread-local subscriber would race the other
/// tests: tracing caches whether a call site is enabled when another
/// thread hits it first.
fn capture_journal() {
    struct Capture;
    impl std::io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            CAPTURE.with(|capture| capture.borrow_mut().extend_from_slice(bytes));
            EVERY_THREAD.lock().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(|| Capture)
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("no other subscriber");
    });
}

/// Journal lines written while `body` runs on this thread.
async fn journal_of<F: std::future::Future>(body: F) -> (F::Output, String) {
    capture_journal();
    CAPTURE.with(|capture| capture.borrow_mut().clear());
    let output = body.await;
    let text = CAPTURE.with(|capture| String::from_utf8(capture.take()).unwrap());
    (output, text)
}

#[tokio::test]
async fn a_delete_is_logged_when_the_client_hangs_up_during_the_write() {
    use std::future::Future as _;
    capture_journal();
    let svc = service(true);
    let root = peer(0, 0, 1);
    let id = svc
        .upsert_rule(request(
            UpsertRuleRequest {
                rule: Some(rule_pb()),
            },
            root,
        ))
        .await
        .unwrap()
        .into_inner()
        .id;
    // Held here, the mutation lock parks the write on the blocking pool.
    let lock = svc.engine.lock_mutations();
    let mut call = Box::pin(svc.delete_rule(request(DeleteRuleRequest { id: id.clone() }, root)));
    // Polled once by hand: an await here would hold the lock across it.
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(
        call.as_mut().poll(&mut cx).is_pending(),
        "the write waits for the lock"
    );
    drop(call); // the client hung up
    drop(lock);
    for _ in 0..400 {
        if svc.engine.rule_count() == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(svc.engine.rule_count(), 0, "the write ran to its end");
    let journal = String::from_utf8_lossy(&EVERY_THREAD.lock()).into_owned();
    assert!(
        journal
            .lines()
            .any(|line| line.contains("rule delete") && line.contains(&id)),
        "no audit line for {id}"
    );
}

#[tokio::test]
async fn an_applied_answer_is_logged_even_when_its_rule_is_refused() {
    let svc = service_with(true, polkit_denies);
    let _ui = pending_prompt(&svc).await;
    let mut req = answer(peer(1000, GROUP_GID, OFFICIAL_PID));
    req.get_mut().duration = cfc_proto::v1::Duration::Always as i32;
    req.get_mut().persist_scope = allow_pb(None, true).scope;
    let (reply, journal) = journal_of(svc.submit_verdict(req)).await;
    assert!(reply.unwrap().into_inner().accepted);
    let line = |message: &str| {
        journal
            .lines()
            .find(|line| line.contains(message))
            .unwrap_or_else(|| panic!("no {message:?} line in:\n{journal}"))
    };
    let applied = line("verdict submitted");
    assert!(applied.contains("prompt_id=5"), "{applied}");
    assert!(applied.contains("action=Allow"), "{applied}");
    assert!(applied.contains("outcome=\"accepted\""), "{applied}");
    let refused = line("prompt rule not stored");
    assert!(refused.contains("prompt_id=5"), "{refused}");
    assert!(refused.contains(crate::polkit::GENERIC_ALLOW), "{refused}");
}

#[tokio::test]
async fn an_upgraded_client_stops_counting_as_a_ui_at_its_next_prompt() {
    let svc = service(true);
    let mut stream = svc
        .stream_prompts(request(
            SubscribeRequest::default(),
            peer(1000, GROUP_GID, UPGRADED_PID),
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(svc.router.has_answering_ui(1000), "official at subscribe");

    let (tx, rx) = mpsc::channel(1);
    tokio::spawn(crate::prompts::run_router_task(rx, svc.router.clone()));
    tx.send(prompt_request(9, Some(1000))).await.unwrap();

    let status = stream.next().await.unwrap().unwrap_err();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert!(status.message().contains("restart"), "{}", status.message());
    assert!(stream.next().await.is_none(), "the stream ended");
    for _ in 0..1000 {
        if !svc.router.has_answering_ui(1000) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(!svc.router.has_answering_ui(1000), "no longer a UI");
    assert!(!svc.audience.allows(9, 1000), "and never told the id");
}

#[tokio::test]
async fn read_only_peer_cannot_answer_even_its_own_prompt() {
    let svc = service(true);
    let _ui = pending_prompt(&svc).await;
    let status = svc
        .submit_verdict(answer(peer(1000, GROUP_GID, 5)))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert_eq!(svc.stats.prompts_pending(), 1, "the prompt still waits");
}

#[tokio::test]
async fn official_peer_answers_without_password() {
    let svc = service(true);
    let _ui = pending_prompt(&svc).await;
    let reply = svc
        .submit_verdict(answer(peer(1000, GROUP_GID, OFFICIAL_PID)))
        .await
        .unwrap()
        .into_inner();
    assert!(reply.accepted);
    assert_eq!(svc.stats.prompts_pending(), 0);
}

#[test]
fn supplementary_group_evidence_must_match_the_kernel_peer_uid() {
    let status = "Uid:\t1000 1000 1000 1000\nGroups:\t10 20 30\n";
    assert!(status_proves_group(status, 1000, 20));
    assert!(!status_proves_group(status, 1001, 20));
    assert!(!status_proves_group(status, 1000, 40));
    assert!(!status_proves_group("Groups: 20", 1000, 20));
}

#[test]
fn promised_binding_never_degrades_to_path_only() {
    use cfc_core::{Action, Rule, RuleScope};
    let mut rule = Rule::new(
        "test",
        Action::Allow,
        RuleScope {
            exe_path: Some("/tmp/tool".into()),
            ..RuleScope::any()
        },
    );
    let mut binding = crate::prompts::PromptBinding {
        exe: rule.scope.exe_path.clone(),
        hash_expected: true,
        sha256: None,
    };
    assert!(bind_prompt_allow(&mut rule, &binding).is_err());
    binding.sha256 = Some("a".repeat(64));
    assert!(bind_prompt_allow(&mut rule, &binding).is_ok());
    assert_eq!(rule.scope.exe_sha256, binding.sha256);
    rule.scope.exe_path = Some("/tmp/other".into());
    assert!(bind_prompt_allow(&mut rule, &binding).is_err());
}

// -- group resolution ---------------------------------------------------

#[test]
fn missing_group_resolves_to_none_without_panicking() {
    let name = format!("cfc-no-such-group-{}", uuid::Uuid::new_v4());
    assert_eq!(resolve_group_gid(&name), Ok(None));
    // Embedded NUL is rejected by the lookup, not by a panic.
    assert!(matches!(resolve_group_gid("bad\0name"), Ok(None) | Err(_)));
}

#[test]
fn root_group_resolves_on_linux() {
    // "root" exists on every Linux system this daemon targets; proves
    // the happy path actually returns a gid.
    assert!(matches!(resolve_group_gid("root"), Ok(Some(_))));
}

// -- pause --------------------------------------------------------------

#[test]
fn pause_zero_means_daemon_default() {
    assert_eq!(resolve_pause_secs(0, 600), 600);
    assert_eq!(resolve_pause_secs(0, 30), 30);
}

#[test]
fn pause_explicit_duration_wins_over_default() {
    assert_eq!(resolve_pause_secs(45, 600), 45);
}

#[test]
fn pause_is_clamped_to_the_maximum() {
    assert_eq!(resolve_pause_secs(u32::MAX, 600), MAX_PAUSE_SECS);
    assert_eq!(resolve_pause_secs(0, u64::MAX), MAX_PAUSE_SECS);
    // Exactly at the cap is untouched.
    assert_eq!(
        resolve_pause_secs(MAX_PAUSE_SECS as u32, 600),
        MAX_PAUSE_SECS
    );
}

#[test]
fn pause_never_resolves_to_forever() {
    // A misconfigured `default_secs = 0` must not mean "pause until
    // someone notices".
    assert_eq!(resolve_pause_secs(0, 0), 1);
}

#[test]
fn a_pause_ends_at_its_wall_clock_deadline_or_its_awake_time() {
    let ten_min = std::time::Duration::from_secs(600);
    let two_min = std::time::Duration::from_secs(120);
    // Suspended for hours after two awake minutes: the deadline passed.
    assert!(pause_is_over(50_000, 40_000, two_min, ten_min));
    // Awake and before the deadline.
    assert!(!pause_is_over(30_000, 40_000, two_min, ten_min));
    // The wall clock was set back: the awake time still ends it.
    assert!(pause_is_over(0, 40_000, ten_min, ten_min));
}

#[tokio::test(start_paused = true)]
async fn a_pause_whose_deadline_passed_during_suspend_ends_on_wake() {
    let svc = service(true);
    svc.set_paused(request(
        SetPausedRequest {
            paused: true,
            duration_secs: 600,
        },
        peer(0, 0, 1),
    ))
    .await
    .unwrap();
    // tokio's clock does not move during suspend; the wall clock does.
    // Stand in for that by moving the deadline into the past.
    let now = chrono::Utc::now().timestamp_millis();
    svc.resume_at_ms.store(now - 1, Ordering::Relaxed);
    tokio::time::sleep(PAUSE_CHECK_EVERY * 2).await;
    assert!(!svc.stats.is_paused(), "ended within a second of waking");
    assert_eq!(svc.resume_at_ms.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn a_pause_still_ends_after_its_awake_time() {
    let svc = service(true);
    svc.set_paused(request(
        SetPausedRequest {
            paused: true,
            duration_secs: 30,
        },
        peer(0, 0, 1),
    ))
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(29)).await;
    assert!(svc.stats.is_paused());
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(!svc.stats.is_paused());
}

#[test]
fn clamping_is_detectable_for_the_warning() {
    assert!(requested_pause_secs(u32::MAX, 600) > resolve_pause_secs(u32::MAX, 600));
    assert_eq!(requested_pause_secs(45, 600), resolve_pause_secs(45, 600));
}

// -- enforcing heuristic ------------------------------------------------

#[test]
fn a_removed_ruleset_stops_reading_as_enforcing() {
    // The defect this replaces: `packets_seen` only ever goes up, so once
    // one packet had been seen the answer was "yes" for the life of the
    // daemon - including after the table was flushed out from under it and
    // nothing was being filtered at all.
    assert!(
        !enforcing_heuristic(false, 1_000_000, 100_000, TablePresence::Absent),
        "a machine whose table is gone is not enforcing, however many \
         packets it saw before that"
    );
    // And the other way: a table that is loaded settles the question on a
    // machine so idle it has never seen a packet.
    assert!(
        enforcing_heuristic(false, 0, 100_000, TablePresence::Present),
        "an idle machine with the table loaded is enforcing"
    );
    // --dry-run still overrides everything: nothing is bound to the queue,
    // so a loaded table filters nothing of ours.
    assert!(!enforcing_heuristic(true, 0, 5, TablePresence::Present));
}

#[test]
fn an_absent_table_is_not_alarming_while_the_machine_is_still_starting() {
    // The shipped units start this daemon before the one that loads the
    // table, and the probe fires as soon as it is spawned - so on every
    // single boot the first answer is "absent". Reporting that verbatim
    // told the user their firewall was off for the first minute of every
    // start, which is a false alarm in the one field they are pointed at.
    assert!(
        enforcing_heuristic(false, 0, 1, TablePresence::Absent),
        "an absent table inside the grace period is a machine still coming up"
    );
    assert!(
        !enforcing_heuristic(false, 0, ENFORCING_GRACE_SECS + 1, TablePresence::Absent),
        "past it, absent means absent"
    );
    // And the grace period does not extend to a table that is there.
    assert!(enforcing_heuristic(false, 0, 1, TablePresence::Present));
}

#[test]
fn enforcing_is_false_only_after_a_silent_grace_period() {
    // Fresh start, nothing seen yet: assume healthy.
    assert!(enforcing_heuristic(false, 0, 5, TablePresence::Unknown));
    // Still nothing after the grace period: the nft rule is missing.
    assert!(!enforcing_heuristic(
        false,
        0,
        ENFORCING_GRACE_SECS + 1,
        TablePresence::Unknown
    ));
    // Any traffic at all proves we are in the path.
    assert!(enforcing_heuristic(
        false,
        1,
        100_000,
        TablePresence::Unknown
    ));
}

#[test]
fn dry_run_never_claims_to_be_enforcing() {
    assert!(!enforcing_heuristic(true, 0, 5, TablePresence::Unknown));
    assert!(!enforcing_heuristic(
        true,
        999,
        100_000,
        TablePresence::Unknown
    ));
}

// -- event query mapping ------------------------------------------------

fn list_req() -> ListEventsRequest {
    ListEventsRequest::default()
}

#[test]
fn event_query_defaults_are_sane() {
    let (limit, offset, filter) = event_query_from_pb(&list_req()).unwrap();
    assert_eq!(limit, DEFAULT_EVENT_PAGE);
    assert_eq!(offset, 0);
    assert_eq!(filter.exe_contains, None);
    assert_eq!(filter.action, None);
    assert_eq!(filter.since_ts_unix_ms, None);
}

#[test]
fn event_query_limit_is_capped() {
    let req = ListEventsRequest {
        limit: u32::MAX,
        ..list_req()
    };
    assert_eq!(event_query_from_pb(&req).unwrap().0, MAX_EVENT_PAGE);
}

#[test]
fn event_query_maps_every_filter() {
    let req = ListEventsRequest {
        limit: 10,
        offset: 5,
        exe_contains: "curl".into(),
        action_filter: cfc_proto::v1::Action::Deny as i32,
        since_unix_ms: 1234,
    };
    let (limit, offset, filter) = event_query_from_pb(&req).unwrap();
    assert_eq!(limit, 10);
    assert_eq!(offset, 5);
    assert_eq!(filter.exe_contains.as_deref(), Some("curl"));
    // Must match exactly what the writer persists.
    assert_eq!(filter.action.as_deref(), Some("Deny"));
    assert_eq!(filter.since_ts_unix_ms, Some(1234));
}

#[test]
fn event_query_rejects_an_unknown_action_filter() {
    let req = ListEventsRequest {
        action_filter: 99,
        ..list_req()
    };
    assert!(event_query_from_pb(&req).is_err());
}

#[test]
fn event_query_ignores_a_non_positive_since() {
    for since in [0, -1] {
        let req = ListEventsRequest {
            since_unix_ms: since,
            ..list_req()
        };
        assert_eq!(event_query_from_pb(&req).unwrap().2.since_ts_unix_ms, None);
    }
}

// -- prompt ownership ---------------------------------------------------

#[test]
fn only_a_peer_that_received_a_prompt_may_answer_it() {
    let a = PromptAudience::default();
    a.record(7, 1000);
    assert!(a.allows(7, 1000));
    assert!(!a.allows(7, 1001));
    assert!(!a.allows(8, 1000));
}

#[test]
fn several_subscribers_may_share_a_prompt() {
    let a = PromptAudience::default();
    a.record(7, 1000);
    a.record(7, 1001);
    assert!(a.allows(7, 1000));
    assert!(a.allows(7, 1001));
}

#[test]
fn forgetting_a_prompt_revokes_the_right_to_answer_it() {
    let a = PromptAudience::default();
    a.record(7, 1000);
    a.forget(7);
    assert!(!a.allows(7, 1000));
    // Idempotent.
    a.forget(7);
}

/// What the per-subscriber task in [`FirewallService::stream_prompts`]
/// does to one broadcast event: skip it unless this peer may see it,
/// otherwise record the peer as entitled to answer.
fn deliver_to(audience: &PromptAudience, prompt_id: u64, owner_uid: Option<u32>, uid: u32) {
    if crate::prompts::should_deliver(owner_uid, uid) {
        audience.record(prompt_id, uid);
    }
}

#[test]
fn only_the_owning_session_enters_a_prompts_audience() {
    // The gap this closes: before delivery was uid-scoped, every
    // subscriber received every prompt and so ended up in every
    // audience, which made the SubmitVerdict check vacuous.
    let a = PromptAudience::default();
    for uid in [0, 1000, 1001] {
        deliver_to(&a, 7, Some(1000), uid);
    }
    assert!(a.allows(7, 1000), "the owner was shown the prompt");
    assert!(a.allows(7, 0), "root sees everything");
    assert!(
        !a.allows(7, 1001),
        "another session never received it, so it may not answer it"
    );
}

#[test]
fn unowned_prompts_admit_only_root() {
    let a = PromptAudience::default();
    for uid in [0, 1000, 1001] {
        deliver_to(&a, 7, None, uid);
    }
    assert!(a.allows(7, 0));
    for uid in [1000, 1001] {
        assert!(
            !a.allows(7, uid),
            "a non-root session was shown a kernel socket's prompt"
        );
    }
}

#[test]
fn a_root_owned_prompt_admits_only_root() {
    let a = PromptAudience::default();
    for uid in [0, 1000] {
        deliver_to(&a, 7, Some(0), uid);
    }
    assert!(a.allows(7, 0));
    assert!(!a.allows(7, 1000));
}

#[test]
fn audience_evicts_oldest_prompts_beyond_the_cap() {
    let a = PromptAudience::default();
    for id in 0..(AUDIENCE_CAP as u64 + 10) {
        a.record(id, 1000);
    }
    let g = a.inner.lock();
    assert!(g.by_prompt.len() <= AUDIENCE_CAP);
    assert!(g.order.len() <= AUDIENCE_CAP);
    drop(g);
    // The newest survive, the oldest are gone.
    assert!(a.allows(AUDIENCE_CAP as u64 + 9, 1000));
    assert!(!a.allows(0, 1000));
}

// -- event pipeline -----------------------------------------------------

fn observed(dst_port: u16, action: cfc_core::Action) -> ObservedConnection {
    use std::net::{IpAddr, Ipv4Addr};
    let mut process = cfc_core::Process::unknown(1234);
    process.exe = std::path::PathBuf::from("/usr/bin/curl");
    ObservedConnection {
        connection: cfc_core::Connection::new(
            cfc_core::Protocol::Tcp,
            cfc_core::Direction::Outbound,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            4321,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port,
        ),
        process,
        verdict: cfc_core::Verdict {
            action,
            source: cfc_core::VerdictSource::DefaultPolicy,
        },
        undecided: None,
    }
}

fn observed_for(uid: u32) -> ObservedConnection {
    let mut obs = observed(443, cfc_core::Action::Allow);
    obs.process.uid = Some(uid);
    obs.process.cmdline = vec!["curl".into(), "--token=secret".into()];
    obs.process.cwd = Some(PathBuf::from("/home/someone/clients"));
    obs.connection.dst_host = Some("example.org".into());
    obs.undecided = Some(uuid::Uuid::new_v4());
    obs
}

#[tokio::test]
async fn the_live_feed_hides_other_users_processes_from_a_non_root_peer() {
    let svc = service(true);
    let mut feed = svc
        .stream_connections(request(
            SubscribeRequest::default(),
            peer(1000, GROUP_GID, 5),
        ))
        .await
        .unwrap()
        .into_inner();
    let mut root_feed = svc
        .stream_connections(request(SubscribeRequest::default(), peer(0, 0, 1)))
        .await
        .unwrap()
        .into_inner();
    svc.observed_tx.send(observed_for(1001)).unwrap();
    svc.observed_tx.send(observed_for(1000)).unwrap();

    let other = feed.next().await.unwrap().unwrap();
    let process = other.process.unwrap();
    assert_eq!(
        process.uid,
        Some(1001),
        "the owner uid stays, as in /proc/net"
    );
    assert_eq!(process.exe, cfc_core::UNKNOWN_EXE);
    assert!(process.cmdline.is_empty() && process.cwd.is_empty());
    assert_eq!(process.pid, 0);
    assert!(other.rule_id.is_empty(), "ListRules would name the program");
    let connection = other.connection.unwrap();
    assert!(connection.dst_host.is_empty());
    assert_eq!(connection.dst_port, 443);

    let own = feed.next().await.unwrap().unwrap();
    assert!(!own.rule_id.is_empty());
    assert_eq!(own.process.unwrap().exe, "/usr/bin/curl");
    assert_eq!(own.connection.unwrap().dst_host, "example.org");

    let seen_by_root = root_feed.next().await.unwrap().unwrap();
    assert_eq!(seen_by_root.process.unwrap().cmdline.len(), 2);
}

#[tokio::test]
async fn the_event_log_hides_other_users_processes_from_a_non_root_peer() {
    let svc = service(true);
    let row = |uid: u32, exe: &str| {
        let mut obs = observed_for(uid);
        obs.process.exe = PathBuf::from(exe);
        convert::event_row_from_observed(&obs)
    };
    svc.store
        .insert_events(&[row(1001, "/opt/secret-tool"), row(1000, "/usr/bin/curl")])
        .unwrap();
    let list = |who: PeerId, exe_contains: &str| {
        let req = ListEventsRequest {
            exe_contains: exe_contains.into(),
            ..ListEventsRequest::default()
        };
        let call = svc.list_events(request(req, who));
        async move { call.await.unwrap().into_inner().events }
    };

    let user = peer(1000, GROUP_GID, 5);
    let events = list(user, "").await;
    assert_eq!(events.len(), 2);
    let other = events.iter().find(|e| e.uid == Some(1001)).unwrap();
    assert_eq!(other.exe, cfc_core::UNKNOWN_EXE);
    assert_eq!(other.pid, 0);
    assert!(other.dst_host.is_empty());
    assert!(other.rule_id.is_empty());
    let own = events.iter().find(|e| e.uid == Some(1000)).unwrap();
    assert_eq!(own.exe, "/usr/bin/curl");
    assert!(!own.rule_id.is_empty());

    assert!(
        list(user, "secret-tool").await.is_empty(),
        "a search must not reveal what another user's hidden rows hold"
    );
    assert_eq!(list(peer(0, 0, 1), "secret-tool").await.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn event_pipeline_persists_the_live_feed() {
    let store = RuleStore::open_in_memory().unwrap();
    let (tx, _rx) = broadcast::channel(64);
    let sink = spawn_event_pipeline(store.clone(), &tx, 1000);

    tx.send(observed(443, cfc_core::Action::Allow)).unwrap();
    // The worker queues a refusal itself and then publishes it; the
    // feeder must not record it a second time.
    let blocked = observed(80, cfc_core::Action::Deny);
    sink.push(convert::event_row_from_observed(&blocked));
    tx.send(blocked).unwrap();

    // Well past the batch interval; paused time auto-advances.
    tokio::time::sleep(std::time::Duration::from_secs(
        EVENT_BATCH_INTERVAL_SECS + 1,
    ))
    .await;

    let rows = store.query_events(10, 0, EventFilter::default()).unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows
        .iter()
        .any(|r| r.dst_port == Some(443) && r.action == "Allow"));
    assert!(rows
        .iter()
        .any(|r| r.dst_port == Some(80) && r.action == "Deny"));
    assert!(rows
        .iter()
        .all(|r| r.exe.as_deref() == Some("/usr/bin/curl")));

    // The action strings the writer produces are exactly what the
    // ListEvents filter searches for.
    let (limit, offset, filter) = event_query_from_pb(&ListEventsRequest {
        action_filter: cfc_proto::v1::Action::Deny as i32,
        ..ListEventsRequest::default()
    })
    .unwrap();
    let denies = store.query_events(limit, offset, filter).unwrap();
    assert_eq!(denies.len(), 1);
    assert_eq!(denies[0].dst_port, Some(80));
}

#[tokio::test(start_paused = true)]
async fn event_pipeline_prunes_to_the_configured_cap() {
    let store = RuleStore::open_in_memory().unwrap();
    let (tx, _rx) = broadcast::channel(64);
    spawn_event_pipeline(store.clone(), &tx, 2);

    for port in 1..=5u16 {
        tx.send(observed(port, cfc_core::Action::Allow)).unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_secs(
        EVENT_PRUNE_INTERVAL_SECS + 2,
    ))
    .await;

    let rows = store.query_events(10, 0, EventFilter::default()).unwrap();
    assert_eq!(rows.len(), 2, "table should be trimmed to max_rows");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_rule_write_waiting_for_the_lock_leaves_the_worker_free() {
    let svc = Arc::new(service(true));
    // Another thread holds the mutation lock until told to let go.
    let (locked_tx, locked) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn({
        let svc = svc.clone();
        move || {
            let _held = svc.engine.lock_mutations();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv();
        }
    });
    locked.recv().unwrap();
    let write = tokio::spawn({
        let svc = svc.clone();
        async move { upsert(&svc, rule_pb(), peer(0, 0, 1)).await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    // The runtime's only worker must still run other tasks.
    let other = tokio::time::timeout(std::time::Duration::from_secs(2), tokio::spawn(async {}));
    let free = other.await.is_ok();
    release.send(()).unwrap();
    holder.join().unwrap();
    write.await.unwrap().unwrap();
    assert!(free, "the rule write parked the runtime worker on the lock");
    assert_eq!(svc.engine.rule_count(), 1);
}

#[tokio::test]
async fn event_queries_are_bounded_per_uid_and_run_off_the_workers() {
    let svc = Arc::new(service(true));
    // Hold every reader permit, so calls queue.
    let readers = svc
        .event_readers
        .clone()
        .acquire_many_owned(EVENT_READERS as u32)
        .await
        .unwrap();
    let user = peer(1000, GROUP_GID, 5);
    let queued: Vec<_> = (0..MAX_EVENT_QUERIES_PER_UID)
        .map(|_| {
            let svc = svc.clone();
            tokio::spawn(async move {
                svc.list_events(request(ListEventsRequest::default(), user))
                    .await
            })
        })
        .collect();
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    let refused = svc
        .list_events(request(ListEventsRequest::default(), user))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
    let root = tokio::spawn({
        let svc = svc.clone();
        async move {
            svc.list_events(request(ListEventsRequest::default(), peer(0, 0, 1)))
                .await
        }
    });
    drop(readers);
    for call in queued {
        call.await.unwrap().unwrap();
    }
    root.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_failing_store_costs_counted_rows_never_a_stall() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events.db");
    let store = RuleStore::open(&path).unwrap();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER refuse_audit BEFORE INSERT ON events \
             BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
        )
        .unwrap();
    let (tx, _rx) = broadcast::channel(64);
    let sink = spawn_event_pipeline(store.clone(), &tx, 1000);
    let blocked = observed(80, cfc_core::Action::Deny);
    let row = convert::event_row_from_observed(&blocked);
    for _ in 0..3 {
        sink.push(row.clone());
    }
    tokio::time::sleep(std::time::Duration::from_secs(
        EVENT_BATCH_INTERVAL_SECS + 1,
    ))
    .await;
    assert_eq!(sink.dropped(), 3);

    // A full queue drops the row at once instead of waiting for room.
    let (full, _rx) = EventSink::channel(1);
    full.push(row.clone());
    full.push(row);
    assert_eq!(full.dropped(), 1);
}

#[test]
fn recording_the_same_peer_twice_does_not_grow_the_queue() {
    let a = PromptAudience::default();
    for _ in 0..10 {
        a.record(7, 1000);
    }
    let g = a.inner.lock();
    assert_eq!(g.order.len(), 1);
    assert_eq!(g.by_prompt.len(), 1);
}

// -- one question per program -------------------------------------------

const OFFICIAL: PeerId = PeerId {
    uid: 1000,
    gid: GROUP_GID,
    pid: Some(OFFICIAL_PID),
    starttime: None,
    sock_ino: None,
};
const ROOT: PeerId = PeerId {
    uid: 0,
    gid: 0,
    pid: Some(1),
    ..OFFICIAL
};

fn user(action: cfc_core::Action) -> cfc_core::Verdict {
    cfc_core::Verdict {
        action,
        source: cfc_core::VerdictSource::UserPrompt,
    }
}

/// The next outcome the packet worker is sent, waiting for it.
async fn next_outcome(worker: &std::sync::mpsc::Receiver<RouterMessage>) -> PromptOutcome {
    for _ in 0..5000 {
        match worker.try_recv() {
            Ok(RouterMessage::Outcome { outcome, .. }) => return outcome,
            Ok(other) => panic!("not an outcome: {other:?}"),
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(1)),
        }
        tokio::task::yield_now().await;
    }
    panic!("the worker was told nothing");
}

/// Keeps every rule write waiting until the returned sender is dropped, as a
/// stuck disk would.
fn stall_rule_writes(svc: &FirewallService) -> std::sync::mpsc::Sender<()> {
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (tell, locked) = std::sync::mpsc::channel();
    let engine = svc.engine.clone();
    std::thread::spawn(move || {
        let _lock = engine.lock_mutations();
        tell.send(()).unwrap();
        let _ = released.recv();
    });
    locked.recv().unwrap();
    release
}

/// "Block" or "Allow" from prompt 5, with a rule for port 443 and curl.
fn with_rule(action: cfc_proto::v1::Action, who: PeerId) -> Request<VerdictRequest> {
    let mut req = persist(who, allow_pb(Some(&"ab".repeat(32)), true).scope.unwrap());
    req.get_mut().action = action as i32;
    req
}

async fn open_stream(
    svc: &FirewallService,
    who: PeerId,
    updates: bool,
) -> tokio_stream::wrappers::ReceiverStream<Result<PromptEvent, Status>> {
    let options = SubscribeRequest {
        updates,
        unattended: false,
        inbound: false,
    };
    svc.stream_prompts(request(options, who))
        .await
        .unwrap()
        .into_inner()
}

/// The next event of a stream, or `None` once it has been silent for a while.
async fn next_event(
    stream: &mut tokio_stream::wrappers::ReceiverStream<Result<PromptEvent, Status>>,
) -> Option<PromptEvent> {
    tokio::time::timeout(std::time::Duration::from_secs(3), stream.next())
        .await
        .ok()?
        .map(|event| event.unwrap())
}

#[tokio::test]
async fn a_stored_rule_judges_everything_and_a_failed_one_does_not() {
    use cfc_proto::v1::Action::{Allow, Deny};
    // The rule is written before the packets are released.
    for (action, core) in [
        (Allow, cfc_core::Action::Allow),
        (Deny, cfc_core::Action::Deny),
    ] {
        let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
        let _ui = pending_prompt(&svc).await;
        let engine = svc.engine.clone();
        let reply = svc.submit_verdict(with_rule(action, OFFICIAL)).await;
        let reply = reply.unwrap().into_inner();
        assert!(reply.accepted && !reply.persisted_rule_id.is_empty());
        assert_eq!(engine.rule_count(), 1);
        assert_eq!(
            next_outcome(&worker).await,
            PromptOutcome::Rejudge {
                shown: Some(user(core))
            }
        );
        assert!(worker.try_recv().is_err(), "one outcome");
    }

    // A scope no rule may have. An Allow then covers the shown connection
    // only; a refusal covers everything that waits.
    let unscoped = |action: cfc_proto::v1::Action| {
        let mut req = persist(OFFICIAL, cfc_proto::v1::RuleScope::default());
        req.get_mut().action = action as i32;
        req
    };
    for (action, expected) in [
        (
            Allow,
            PromptOutcome::ReleaseShown(user(cfc_core::Action::Allow)),
        ),
        (
            Deny,
            PromptOutcome::RefuseAll {
                verdict: user(cfc_core::Action::Deny),
                quiet: false,
            },
        ),
    ] {
        let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
        let _ui = pending_prompt(&svc).await;
        let reply = svc.submit_verdict(unscoped(action)).await.unwrap();
        assert!(!reply.into_inner().persist_error.is_empty());
        assert_eq!(next_outcome(&worker).await, expected);
        assert_eq!(svc.engine.rule_count(), 0);
    }
}

#[tokio::test]
async fn block_for_now_refuses_all_and_never_goes_with_an_allow() {
    let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
    let _ui = pending_prompt(&svc).await;
    let mut req = answer(OFFICIAL);
    req.get_mut().keep_quiet = true;
    let status = svc.submit_verdict(req).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert_eq!(svc.stats.prompts_pending(), 1, "still open");
    assert!(worker.try_recv().is_err());

    let mut req = answer(OFFICIAL);
    req.get_mut().keep_quiet = true;
    req.get_mut().action = cfc_proto::v1::Action::Reject as i32;
    assert!(svc.submit_verdict(req).await.unwrap().into_inner().accepted);
    assert_eq!(
        next_outcome(&worker).await,
        PromptOutcome::RefuseAll {
            verdict: user(cfc_core::Action::Reject),
            quiet: true
        }
    );
}

/// A rule for one port says nothing about the others, and the user asked for
/// all of them to be quiet.
#[tokio::test]
async fn block_for_now_holds_when_the_answer_stores_a_rule_too() {
    let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
    let _ui = pending_prompt(&svc).await;
    let mut req = with_rule(cfc_proto::v1::Action::Deny, OFFICIAL);
    req.get_mut().keep_quiet = true;
    let reply = svc.submit_verdict(req).await.unwrap().into_inner();
    assert!(!reply.persisted_rule_id.is_empty());
    assert_eq!(svc.engine.rule_count(), 1);
    assert_eq!(
        next_outcome(&worker).await,
        PromptOutcome::RefuseAll {
            verdict: user(cfc_core::Action::Deny),
            quiet: true
        }
    );
}

#[tokio::test]
async fn an_answer_may_ask_for_an_exact_lifetime() {
    use cfc_proto::v1::Duration::{Always, Seconds};
    let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
    let _ui = pending_prompt(&svc).await;
    let timed = |duration: cfc_proto::v1::Duration, seconds| {
        let mut req = with_rule(cfc_proto::v1::Action::Allow, OFFICIAL);
        req.get_mut().duration = duration as i32;
        req.get_mut().duration_seconds = seconds;
        req
    };
    for (duration, seconds) in [(Seconds, 0), (Seconds, 86_400 * 30 + 1), (Always, 60)] {
        let status = svc
            .submit_verdict(timed(duration, seconds))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument, "{seconds}");
    }
    assert!(worker.try_recv().is_err(), "nothing was answered");
    let reply = svc.submit_verdict(timed(Seconds, 3600)).await.unwrap();
    assert!(reply.into_inner().persist_error.is_empty());
    assert_eq!(
        svc.engine.snapshot().rules[0].duration,
        cfc_core::Duration::Seconds(3600)
    );
}

#[tokio::test]
async fn a_client_that_hangs_up_during_the_write_changes_nothing() {
    use std::future::Future as _;
    let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
    let _ui = pending_prompt(&svc).await;
    let stalled = stall_rule_writes(&svc);
    let mut call = Box::pin(svc.submit_verdict(with_rule(cfc_proto::v1::Action::Allow, OFFICIAL)));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    while svc.router.open_events().len() == 1 {
        assert!(call.as_mut().poll(&mut cx).is_pending());
        tokio::task::yield_now().await;
    }
    drop(call); // the client hung up
    assert!(
        worker.try_recv().is_err(),
        "nothing released before the rule"
    );
    assert!(svc.router.is_pending(5), "and the question is not over");
    drop(stalled);
    assert_eq!(
        next_outcome(&worker).await,
        PromptOutcome::Rejudge {
            shown: Some(user(cfc_core::Action::Allow))
        }
    );
    assert_eq!(svc.engine.rule_count(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_stuck_rule_write_is_given_up_and_never_lands_later() {
    let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
    let _ui = pending_prompt(&svc).await;
    let stalled = stall_rule_writes(&svc);
    let call = tokio::spawn({
        let svc = svc.clone();
        async move {
            svc.submit_verdict(with_rule(cfc_proto::v1::Action::Deny, OFFICIAL))
                .await
        }
    });
    // Claimed, then stuck in the write: the caller's check runs on another
    // thread, so wait for it in real time.
    while !svc.router.open_events().is_empty() {
        std::thread::sleep(std::time::Duration::from_millis(1));
        tokio::task::yield_now().await;
    }
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!call.is_finished());
    // Nobody else can answer meanwhile.
    let second = svc.submit_verdict(answer(ROOT)).await.unwrap();
    assert!(!second.into_inner().accepted);

    tokio::time::advance(std::time::Duration::from_secs(11)).await;
    let reply = call.await.unwrap().unwrap().into_inner();
    assert!(reply.accepted);
    assert!(
        reply.persist_error.contains("within 10 seconds"),
        "{}",
        reply.persist_error
    );
    assert_eq!(
        next_outcome(&worker).await,
        PromptOutcome::RefuseAll {
            verdict: user(cfc_core::Action::Deny),
            quiet: false
        }
    );
    drop(stalled);
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(
        svc.engine.rule_count(),
        0,
        "the user was told there is none"
    );
    assert_eq!(svc.store.snapshot().unwrap().rules.len(), 0);
}

fn polkit_takes_a_minute(
    _: PeerId,
    _: &'static str,
) -> futures::future::BoxFuture<'static, Result<(), String>> {
    Box::pin(async {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        Ok(())
    })
}

/// An Allow for every program waits on a password. The connection on screen
/// does not, and the others are not left waiting longer than a prompt lasts.
#[tokio::test(start_paused = true)]
async fn an_answer_that_needs_a_password_releases_the_shown_connection_first() {
    let allow = user(cfc_core::Action::Allow);
    let rejudged = PromptOutcome::Rejudge { shown: None };
    let refused = PromptOutcome::RefuseAll {
        verdict: cfc_core::Verdict::from_policy(cfc_core::Action::Deny),
        quiet: false,
    };
    for (polkit, timeout_secs, stored, then) in [
        (polkit_allows as PolkitCheck, 3600, 1, vec![rejudged]),
        (polkit_denies, 3600, 0, vec![rejudged]),
        (polkit_takes_a_minute, 3600, 1, vec![rejudged]),
        // The second is ignored by the worker, which is done with the prompt.
        (polkit_takes_a_minute, 30, 1, vec![refused, rejudged]),
    ] {
        let (svc, worker) = service_and_worker(polkit);
        svc.policy.write().prompt_timeout_secs = timeout_secs;
        let _ui = pending_prompt(&svc).await;
        let every_program = allow_pb(None, true).scope.unwrap();
        svc.submit_verdict(persist(OFFICIAL, every_program))
            .await
            .unwrap();
        assert_eq!(svc.engine.rule_count(), stored);
        assert_eq!(
            next_outcome(&worker).await,
            PromptOutcome::AnswerShown(allow)
        );
        for outcome in then {
            assert_eq!(next_outcome(&worker).await, outcome);
        }
        assert!(worker.try_recv().is_err());
        assert_eq!(svc.stats.prompts_pending(), 0);
    }
}

#[tokio::test]
async fn an_answer_task_that_dies_refuses_what_waits() {
    // This stub panics when it is asked.
    let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
    let _ui = pending_prompt(&svc).await;
    let every_program = allow_pb(None, true).scope.unwrap();
    let status = svc
        .submit_verdict(persist(OFFICIAL, every_program))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Internal);
    assert!(matches!(
        next_outcome(&worker).await,
        PromptOutcome::AnswerShown(_)
    ));
    assert!(matches!(
        next_outcome(&worker).await,
        PromptOutcome::RefuseAll { verdict, .. } if verdict.action == cfc_core::Action::Deny
    ));
    assert_eq!(svc.engine.rule_count(), 0);
    assert_eq!(svc.stats.prompts_pending(), 0);
}

// -- what a subscriber sees ---------------------------------------------

#[tokio::test(start_paused = true)]
async fn only_a_client_that_asks_for_updates_gets_them() {
    let svc = service(true);
    let mut old = open_stream(&svc, OFFICIAL, false).await;
    let mut new = open_stream(&svc, OFFICIAL, true).await;
    let mut root = open_stream(&svc, ROOT, true).await;
    let mut stranger = open_stream(
        &svc,
        PeerId {
            uid: 1001,
            ..OFFICIAL
        },
        true,
    )
    .await;
    let mut watcher = open_stream(&svc, peer(1000, GROUP_GID, 5), true).await;

    let req = prompt_request(5, Some(1000));
    let (waiting, conn, process) = (
        req.waiting.clone(),
        req.connection.clone(),
        req.process.clone(),
    );
    let _ui = queue(&svc, req).await;
    waiting.join(&conn, &process);
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(
        svc.submit_verdict(answer(OFFICIAL))
            .await
            .unwrap()
            .into_inner()
            .accepted
    );

    for stream in [&mut new, &mut root, &mut watcher] {
        let open = next_event(stream).await.unwrap();
        assert_eq!((open.state(), open.revision), (PromptState::Open, 1));
        let update = next_event(stream).await.unwrap();
        assert_eq!((update.state(), update.revision), (PromptState::Updated, 2));
        assert_eq!(update.waiting_connections, 2);
        assert_eq!(next_event(stream).await.unwrap(), resolved_event(5, 3));
        assert!(next_event(stream).await.is_none());
    }
    assert_eq!(next_event(&mut old).await.unwrap().prompt_id, "5");
    assert!(next_event(&mut old).await.is_none(), "one event a prompt");
    assert!(next_event(&mut stranger).await.is_none(), "not theirs");
}

/// Opens these prompts about uid 1000's process, which needs a subscriber.
async fn ask(svc: &FirewallService, ids: std::ops::RangeInclusive<u64>) {
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(crate::prompts::run_router_task(rx, svc.router.clone()));
    let last = *ids.end();
    for id in ids {
        tx.send(prompt_request(id, Some(1000))).await.unwrap();
    }
    while !svc.router.is_pending(last) {
        tokio::task::yield_now().await;
    }
}

/// The end of a prompt can be lost to a lag like anything else. A client that
/// catches up ends with exactly the open prompts on screen.
#[tokio::test]
async fn a_lagging_stream_catches_up_without_a_stale_card() {
    let svc = service(true);
    let mut stream = open_stream(&svc, OFFICIAL, true).await;
    let mut on_screen = HashMap::new();
    ask(&svc, 1..=20).await;
    for _ in 0..20 {
        let event = next_event(&mut stream).await.unwrap();
        on_screen.insert(event.prompt_id, event.revision);
    }
    // Nobody reads any more. These fill the client's queue, so the stream
    // task stands still; ten prompts on screen end; and enough new ones push
    // those ten events out of the broadcast.
    ask(&svc, 21..=120).await;
    for id in 1..=10 {
        let deny = user(cfc_core::Action::Deny);
        assert!(svc.router.submit(&id.to_string(), deny).is_some());
    }
    ask(&svc, 121..=800).await;

    let mut over = HashSet::new();
    while on_screen.len() != 790 {
        let event = next_event(&mut stream).await.expect("it catches up");
        let id = event.prompt_id.clone();
        assert!(!over.contains(&id), "{id} came back");
        match event.state() {
            PromptState::Resolved => {
                assert!(on_screen.remove(&id).is_some(), "{id} was never shown");
                over.insert(id);
            }
            _ => {
                let before = on_screen.insert(id.clone(), event.revision);
                assert!(before.is_none_or(|r| r < event.revision), "{id} twice");
            }
        }
    }
    let open = svc.router.open_events().into_iter();
    let open: HashSet<_> = open.map(|e| e.event.prompt_id).collect();
    assert_eq!(on_screen.into_keys().collect::<HashSet<_>>(), open);
}

/// A long session reaches [`SHOWN_PRUNE_AT`] while the ends of prompts on
/// screen are queued behind the prompt that sets off the clean-up.
#[tokio::test]
async fn forgetting_old_prompts_keeps_those_whose_end_is_still_queued() {
    let svc = service(true);
    let mut stream = open_stream(&svc, OFFICIAL, true).await;
    let answer = |id: u64| {
        let deny = user(cfc_core::Action::Deny);
        assert!(svc.router.submit(&id.to_string(), deny).is_some());
    };
    let past = SHOWN_PRUNE_AT as u64 - 150;
    for id in 1..=past {
        ask(&svc, id..=id).await;
        answer(id);
        for state in [PromptState::Open, PromptState::Resolved] {
            assert_eq!(next_event(&mut stream).await.unwrap().state(), state);
        }
    }
    let on_screen = past + 1..=past + 50;
    ask(&svc, on_screen.clone()).await;
    for _ in on_screen.clone() {
        next_event(&mut stream).await.unwrap();
    }
    // The client stops reading, so these wait in the feed, and the ends of
    // the fifty after them.
    ask(&svc, past + 51..=past + 250).await;
    on_screen.clone().for_each(answer);

    let mut ended = Vec::new();
    for _ in 0..250 {
        let event = next_event(&mut stream).await.expect("200 opens, 50 ends");
        if event.state() == PromptState::Resolved {
            ended.push(event.prompt_id.parse::<u64>().unwrap());
        }
    }
    assert_eq!(ended, on_screen.collect::<Vec<_>>());
}

#[tokio::test(start_paused = true)]
async fn an_answer_after_the_timeout_asks_again_and_authorizes_nothing() {
    let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
    svc.policy.write().prompt_timeout_secs = 1;
    let _ui = pending_prompt(&svc).await;
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(matches!(
        next_outcome(&worker).await,
        PromptOutcome::TimedOut(_)
    ));
    // Another user cannot even say that much.
    let stranger = PeerId {
        uid: 1001,
        ..OFFICIAL
    };
    let status = svc.submit_verdict(answer(stranger)).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert!(worker.try_recv().is_err());
    let reply = svc
        .submit_verdict(with_rule(cfc_proto::v1::Action::Allow, OFFICIAL))
        .await
        .unwrap()
        .into_inner();
    assert!(!reply.accepted);
    assert_eq!(svc.engine.rule_count(), 0);
    assert!(matches!(
        worker.try_recv(),
        Ok(RouterMessage::AnsweredLate(_))
    ));
}

// -- incoming connections -----------------------------------------------

/// Somebody connects to a program of uid 1000: prompt 5.
fn incoming_prompt() -> PromptRequest {
    let mut req = prompt_about(5, crate::blocked::tests::tool(1000, 1));
    req.connection.direction = cfc_core::Direction::Inbound;
    PromptRequest::new(5, req.connection, req.process, None)
}

#[tokio::test]
async fn only_a_client_that_shows_incoming_connections_is_sent_them() {
    let svc = service(true);
    let official = peer(1000, GROUP_GID, OFFICIAL_PID);
    let open = |inbound| {
        let options = SubscribeRequest {
            inbound,
            ..Default::default()
        };
        svc.stream_prompts(request(options, official))
    };
    let mut old = open(false).await.unwrap().into_inner();
    let mut new = open(true).await.unwrap().into_inner();
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(crate::prompts::run_router_task(rx, svc.router.clone()));
    tx.send(incoming_prompt()).await.unwrap();
    tx.send(prompt_request(6, Some(1000))).await.unwrap();
    assert_eq!(new.next().await.unwrap().unwrap().prompt_id, "5");
    assert_eq!(new.next().await.unwrap().unwrap().prompt_id, "6");
    assert_eq!(old.next().await.unwrap().unwrap().prompt_id, "6");
    // Nor when it subscribes, or comes back, while one is open.
    let mut late = open(false).await.unwrap().into_inner();
    assert_eq!(late.next().await.unwrap().unwrap().prompt_id, "6");
}

/// The rules answers make are about outgoing connections. An Allow must not
/// let anybody in, nor store a rule that lets the program out.
#[tokio::test]
async fn every_answer_about_an_incoming_connection_refuses_it() {
    use cfc_proto::v1::Action::{Allow, Deny};
    let program = cfc_proto::v1::RuleScope {
        exe_path: "/home/u/bin/1".into(),
        ..Default::default()
    };
    for (action, scope, quiet) in [
        (Allow, None, false),
        (Allow, Some(program.clone()), false),
        (Deny, Some(program), false),
        (Deny, None, true),
    ] {
        let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
        let shows_inbound = SubscribeRequest {
            inbound: true,
            ..Default::default()
        };
        let _ui = svc.router.subscribe_as(1000, true, shows_inbound);
        let _pump = queue(&svc, incoming_prompt()).await;
        svc.audience.record(5, 1000);
        let mut req = persist(OFFICIAL, scope.clone().unwrap_or_default());
        req.get_mut().persist_scope = scope;
        req.get_mut().action = action as i32;
        req.get_mut().keep_quiet = quiet;
        let reply = svc.submit_verdict(req).await.unwrap().into_inner();
        assert!(reply.accepted && reply.persisted_rule_id.is_empty());
        assert!(!reply.persist_error.is_empty());
        let RouterMessage::Outcome { prompt_id, outcome } = worker.try_recv().unwrap() else {
            panic!("no outcome");
        };
        let PromptOutcome::RefuseAll { verdict, quiet: q } = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(
            (prompt_id, verdict.action, q),
            (5, cfc_core::Action::Deny, quiet)
        );
        assert!(worker.try_recv().is_err());
        assert_eq!(svc.engine.rule_count(), 0);
        assert!(svc.store.snapshot().unwrap().rules.is_empty());
    }
}

#[tokio::test]
async fn an_incoming_entry_of_the_blocked_list_is_not_settled_as_an_outgoing_one() {
    use cfc_proto::v1::Action::{Allow, Deny};
    let (svc, _worker) = service_and_worker(polkit_must_not_be_asked);
    let req = incoming_prompt();
    svc.router.blocked().file(crate::blocked::Refused::new(
        req.program,
        req.process,
        req.connection,
        cfc_proto::v1::BlockedReason::OutsideRule,
        0,
    ));
    let id = svc
        .router
        .blocked()
        .list(Viewer::Uid(1000), &svc.engine, true)[0]
        .id
        .clone();
    for action in [Allow, Deny] {
        let refused = decide(&svc, OFFICIAL, &id, action).await.unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    }
    assert_eq!(svc.engine.rule_count(), 0);
    let still = svc
        .router
        .blocked()
        .list(Viewer::Uid(1000), &svc.engine, true);
    assert_eq!(still[0].id, id);
}

// -- blocked programs ---------------------------------------------------

/// Files one refusal of `process`, bound the way `binding` says.
fn block(svc: &FirewallService, process: cfc_core::Process, sealed_then: bool) -> String {
    let uid = process.uid;
    let conn = crate::blocked::tests::connection(1, 1);
    let mut refused = crate::blocked::tests::refused(process.clone(), conn.clone());
    if sealed_then {
        // As `FlowKey::for_flow` keyed it while the path was root-sealed.
        let program = crate::question::ProgramKey {
            direction: conn.direction,
            uid,
            origin: crate::question::Origin::Image {
                path: process.exe.clone(),
                sha256: process.sha256.clone(),
            },
        };
        refused = crate::blocked::Refused::new(
            program,
            process.clone(),
            conn,
            cfc_proto::v1::BlockedReason::ForNow,
            i64::MAX,
        );
    }
    let binding = crate::prompts::PromptBinding {
        exe: Some(process.exe.clone()),
        hash_expected: !sealed_then,
        sha256: process.sha256.clone().filter(|_| !sealed_then),
    };
    svc.router.blocked().file_with(refused, binding);
    let listed = svc
        .router
        .blocked()
        .list(Viewer::Uid(uid.unwrap()), &svc.engine, true);
    listed
        .into_iter()
        .find(|e| e.process.as_ref().unwrap().exe == process.exe.to_str().unwrap())
        .expect("listed")
        .id
}

async fn decide(
    svc: &FirewallService,
    who: PeerId,
    id: &str,
    action: cfc_proto::v1::Action,
) -> Result<DecideBlockedProgramResponse, Status> {
    let req = DecideBlockedProgramRequest {
        id: id.into(),
        action: action as i32,
        duration: cfc_proto::v1::Duration::Always as i32,
        duration_seconds: 0,
        ..Default::default()
    };
    svc.decide_blocked_program(request(req, who))
        .await
        .map(Response::into_inner)
}

/// A file of the test's own, which anyone but root may change.
fn own_program(dir: &tempfile::TempDir, digest: Option<&str>) -> cfc_core::Process {
    let exe = dir.path().join("tool");
    std::fs::write(&exe, b"image").unwrap();
    cfc_core::Process {
        uid: Some(1000),
        sha256: match digest {
            Some("its own") => {
                crate::process_resolve::sha256_file(&exe, cfc_core::rule::SHA256_MAX_LEN)
            }
            other => other.map(str::to_string),
        },
        exe,
        exe_confirmed: true,
        started_at: chrono::DateTime::from_timestamp(1_700_000_000, 0),
        ..cfc_core::Process::unknown(77)
    }
}

#[tokio::test]
async fn blocked_programs_are_listed_counted_and_settled_by_their_owner_only() {
    use crate::blocked::tests::tool;
    use cfc_proto::v1::Action::{Allow, Deny};
    let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
    let mine = block(&svc, tool(1000, 1), false);
    let theirs = block(&svc, tool(1001, 2), false);
    let blocked = |who: PeerId| {
        let svc = svc.clone();
        async move {
            let list = svc
                .list_blocked_programs(request(ListBlockedProgramsRequest { inbound: false }, who))
                .await
                .unwrap()
                .into_inner()
                .programs;
            let status = svc.get_status(request(StatusRequest {}, who)).await;
            let status = status.unwrap().into_inner();
            assert_eq!(status.blocked_programs, list.len() as u64);
            assert!(status.groups_prompts);
            assert_eq!(status.quiet_seconds, 600);
            list.into_iter().map(|e| e.id).collect::<HashSet<_>>()
        }
    };
    assert_eq!(blocked(OFFICIAL).await, HashSet::from([mine.clone()]));
    assert_eq!(
        blocked(ROOT).await,
        HashSet::from([mine.clone(), theirs.clone()])
    );

    // Another user's id reads exactly like one that never existed.
    let foreign = decide(&svc, OFFICIAL, &theirs, Allow).await.unwrap_err();
    let unknown = uuid::Uuid::new_v4().to_string();
    for id in [unknown.as_str(), "", "not an id"] {
        let status = decide(&svc, OFFICIAL, id, Allow).await.unwrap_err();
        assert_eq!(status.code(), foreign.code());
        assert_eq!(status.message(), foreign.message());
    }
    // Reading is open; settling needs the app, the tray or root.
    let read_only = peer(1000, GROUP_GID, 5);
    let status = decide(&svc, read_only, &mine, Deny).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert_eq!(blocked(read_only).await.len(), 1);
    assert_eq!(svc.engine.rule_count(), 0);
    assert!(worker.try_recv().is_err());

    let reply = decide(&svc, OFFICIAL, &mine, Allow).await.unwrap();
    let rules = svc.engine.snapshot().rules;
    assert_eq!(rules.len(), 1);
    assert_eq!(reply.rule_id, rules[0].id.to_string());
    assert!(reply.note.contains("sha256"), "{}", reply.note);
    assert_eq!(rules[0].scope.exe_path, Some("/home/u/bin/1".into()));
    assert_eq!(rules[0].scope.exe_sha256, Some("ab".repeat(32)));
    assert!(matches!(worker.try_recv(), Ok(RouterMessage::LiftQuiet(_))));
    assert!(blocked(OFFICIAL).await.is_empty(), "settled");
    decide(&svc, OFFICIAL, &mine, Allow).await.unwrap_err();

    // Root settles anyone's.
    decide(&svc, ROOT, &theirs, Deny).await.unwrap();
    assert_eq!(svc.engine.rule_count(), 2);
}

/// A click on a row that a rule has settled since it was drawn. An Allow is
/// pinned to a digest, so it would win over the newer Deny for the path.
#[tokio::test]
async fn a_program_a_rule_has_decided_is_no_longer_there_to_decide() {
    use cfc_proto::v1::Action::Allow;
    let deny = || {
        let mut scope = cfc_core::RuleScope::any();
        scope.exe_path = Some("/home/u/bin/1".into());
        cfc_core::Rule::new("block it", cfc_core::Action::Deny, scope)
    };
    let gone = |status: Status| {
        assert_eq!(status.code(), tonic::Code::NotFound, "{status:?}");
    };
    let svc = service(true);
    let id = block(&svc, crate::blocked::tests::tool(1000, 1), false);
    svc.engine.upsert_rule(deny());
    gone(decide(&svc, OFFICIAL, &id, Allow).await.unwrap_err());
    assert_eq!(svc.engine.rule_count(), 1);

    // The Deny arrives while the Allow is being judged and written.
    let svc = service(true);
    let id = block(&svc, crate::blocked::tests::tool(1000, 1), false);
    let stalled = stall_rule_writes(&svc);
    let call = tokio::spawn({
        let svc = svc.clone();
        async move { decide(&svc, OFFICIAL, &id, Allow).await }
    });
    while svc.router.blocked().count(Viewer::All, &svc.engine) > 0 {
        tokio::task::yield_now().await;
    }
    svc.engine.upsert_rule(deny());
    drop(stalled);
    gone(call.await.unwrap().unwrap_err());
    assert_eq!(svc.engine.rule_count(), 1);
    assert_eq!(svc.store.snapshot().unwrap().rules.len(), 0);
}

/// The program asked again before its row was clicked. The rule settles the
/// question too, instead of leaving its connections to the timeout.
#[tokio::test]
async fn deciding_a_blocked_program_ends_its_open_question() {
    let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
    let program = crate::blocked::tests::tool(1000, 1);
    let id = block(&svc, program.clone(), false);
    let mut stream = open_stream(&svc, OFFICIAL, true).await;
    let _ui = queue(&svc, prompt_about(5, program)).await;
    decide(&svc, OFFICIAL, &id, cfc_proto::v1::Action::Allow)
        .await
        .unwrap();
    assert_eq!(
        next_outcome(&worker).await,
        PromptOutcome::Rejudge { shown: None }
    );
    assert!(matches!(worker.try_recv(), Ok(RouterMessage::LiftQuiet(_))));
    assert_eq!(svc.stats.prompts_pending(), 0);
    for state in [PromptState::Open, PromptState::Resolved] {
        assert_eq!(next_event(&mut stream).await.unwrap().state(), state);
    }
}

#[tokio::test]
async fn a_blocked_program_is_judged_again_when_it_is_allowed() {
    use cfc_proto::v1::Action::{Allow, Deny};
    let dir = tempfile::tempdir().unwrap();
    if cfc_core::exe_path::is_root_sealed_image(dir.path()).unwrap_or(false) {
        return;
    }
    let refused = |status: Status, words: &str| {
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(status.message().contains(words), "{}", status.message());
    };

    // Root-sealed when it was refused, not any more: the digest is required.
    let svc = service(true);
    let id = block(&svc, own_program(&dir, None), true);
    let status = decide(&svc, OFFICIAL, &id, Allow).await.unwrap_err();
    refused(status, "content could not be identified");
    // The entry is still there under the same id, and a block needs no digest.
    decide(&svc, OFFICIAL, &id, Deny).await.unwrap();

    let svc = service(true);
    let known = own_program(&dir, Some("its own"));
    let id = block(&svc, known.clone(), true);
    decide(&svc, OFFICIAL, &id, Allow).await.unwrap();
    assert_eq!(
        svc.engine.snapshot().rules[0].scope.exe_sha256,
        known.sha256,
        "pinned, although a path was enough when it was refused"
    );

    // The file is not the one that was refused.
    let svc = service(true);
    let id = block(&svc, own_program(&dir, Some(&"cd".repeat(32))), false);
    let status = decide(&svc, OFFICIAL, &id, Allow).await.unwrap_err();
    refused(status, "has changed");

    // One process without a digest: nothing to pin an Allow to.
    let svc = service(true);
    let id = block(&svc, own_program(&dir, None), false);
    let entry = &svc.router.blocked().list(Viewer::All, &svc.engine, true)[0];
    assert!(entry.cannot_allow_program);
    let status = decide(&svc, OFFICIAL, &id, Allow).await.unwrap_err();
    refused(status, "could not be identified");
    assert_eq!(svc.engine.rule_count(), 0);
}

/// Every question and every blocked program is about an outgoing connection.
/// Ignored, the field would end in a rule about the wrong direction.
#[tokio::test]
async fn saying_who_may_connect_is_refused_and_the_question_stays_open() {
    use cfc_proto::v1::InboundFrom;
    let svc = service_with(true, polkit_must_not_be_asked);
    let _ui = pending_prompt(&svc).await;
    let id = block(&svc, crate::blocked::tests::tool(1000, 1), false);
    let wrong = [
        InboundFrom::LocalNetwork as i32,
        InboundFrom::Anywhere as i32,
        99,
    ];
    for from in wrong {
        let mut req = answer(OFFICIAL);
        req.get_mut().inbound_from = from;
        let status = svc.submit_verdict(req).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument, "{status:?}");
        assert_eq!(svc.stats.prompts_pending(), 1);
        let req = DecideBlockedProgramRequest {
            id: id.clone(),
            action: cfc_proto::v1::Action::Allow as i32,
            duration: cfc_proto::v1::Duration::Always as i32,
            inbound_from: from,
            ..Default::default()
        };
        let decided = svc.decide_blocked_program(request(req, OFFICIAL)).await;
        let status = decided.unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument, "{status:?}");
    }
    let reply = svc.submit_verdict(answer(OFFICIAL)).await.unwrap();
    assert!(reply.into_inner().accepted);
    decide(&svc, OFFICIAL, &id, cfc_proto::v1::Action::Allow)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_program_that_answers_by_itself_cannot_ask_for_inbound_questions() {
    let svc = service(true);
    let subscribe = |unattended, inbound| {
        let options = SubscribeRequest {
            updates: true,
            unattended,
            inbound,
        };
        svc.stream_prompts(request(options, OFFICIAL))
    };
    let status = subscribe(true, true).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert!(
        !svc.router.has_answering_ui(1000),
        "it was not counted either"
    );
    subscribe(false, true).await.unwrap();
    subscribe(true, false).await.unwrap();
}

/// What a client gets from a daemon before 0.12, so it needs one case only.
#[tokio::test]
async fn the_inbound_list_and_switch_are_not_there_yet() {
    let svc = service_with(true, polkit_must_not_be_asked);
    let list = svc.list_inbound(request(ListInboundRequest {}, OFFICIAL));
    let switch = svc.set_inbound(request(SetInboundRequest::default(), OFFICIAL));
    for code in [
        list.await.unwrap_err().code(),
        switch.await.unwrap_err().code(),
    ] {
        assert_eq!(code, tonic::Code::Unimplemented);
    }
    let status = svc.get_status(request(StatusRequest {}, OFFICIAL)).await;
    assert_eq!(status.unwrap().into_inner().inbound, None);
}

#[tokio::test]
async fn a_decision_on_a_blocked_program_must_be_a_rule() {
    use cfc_proto::v1::{Action, Duration};
    let svc = service(true);
    let id = block(&svc, crate::blocked::tests::tool(1000, 1), false);
    let ask = |action: Action, duration: Duration, seconds| {
        let req = DecideBlockedProgramRequest {
            id: id.clone(),
            action: action as i32,
            duration: duration as i32,
            duration_seconds: seconds,
            ..Default::default()
        };
        svc.decide_blocked_program(request(req, OFFICIAL))
    };
    for (action, duration, seconds) in [
        (Action::Unspecified, Duration::Always, 0),
        (Action::Deny, Duration::Once, 0),
        (Action::Deny, Duration::Unspecified, 0),
        (Action::Deny, Duration::Seconds, 0),
        (Action::Deny, Duration::Seconds, u32::MAX),
        (Action::Deny, Duration::Always, 5),
    ] {
        let status = ask(action, duration, seconds).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument, "{status:?}");
    }
    ask(Action::Deny, Duration::Seconds, 3600).await.unwrap();
    assert_eq!(
        svc.engine.snapshot().rules[0].duration,
        cfc_core::Duration::Seconds(3600)
    );
}
