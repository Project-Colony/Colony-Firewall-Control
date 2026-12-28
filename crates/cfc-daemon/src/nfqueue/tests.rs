use super::*;
use crate::config::DefaultPolicy;
use cfc_core::{Rule, RuleScope, RuleSet};
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Mutex;

mod inbound;

const IPPROTO_TCP: u8 = 6;

/// A card left over from an earlier session must not name the id this
/// session hands out first, so ids do not restart at a fixed value.
#[test]
fn each_session_starts_prompt_ids_from_a_fresh_seed() {
    assert_ne!(prompt_session_seed(), prompt_session_seed());
}

/// Minimal IPv4/TCP packet: 1.2.3.4:5555 -> 5.6.7.8:`dst_port`.
fn tcp_packet(dst_port: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    pkt[9] = IPPROTO_TCP;
    pkt[12..16].copy_from_slice(&[1, 2, 3, 4]);
    pkt[16..20].copy_from_slice(&[5, 6, 7, 8]);
    pkt[20..22].copy_from_slice(&5555u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt
}

fn dp_allow() -> DefaultPolicy {
    DefaultPolicy {
        no_ui_action: Action::Allow,
        timeout_action: Action::Allow,
        inbound_action: Action::Deny,
        prompt_timeout_secs: 15,
        quiet_secs: 600,
    }
}

fn dp_deny() -> DefaultPolicy {
    DefaultPolicy {
        no_ui_action: Action::Deny,
        timeout_action: Action::Deny,
        inbound_action: Action::Deny,
        prompt_timeout_secs: 10,
        quiet_secs: 600,
    }
}

fn allow_port_rule(port: u16) -> Rule {
    let mut scope = RuleScope::any();
    scope.dst_port = Some(port);
    Rule::new(format!("allow-{port}"), Action::Allow, scope)
}

fn deny_port_rule(port: u16) -> Rule {
    let mut scope = RuleScope::any();
    scope.dst_port = Some(port);
    Rule::new(format!("deny-{port}"), Action::Deny, scope)
}

fn test_process(pid: u32, exe: &str) -> Process {
    Process {
        ppid: Some(1),
        uid: Some(1000),
        gid: Some(1000),
        exe: PathBuf::from(exe),
        exe_confirmed: true,
        cmdline: vec![exe.to_string()],
        sha256: Some("aa".repeat(32)),
        // The resolver reports one (`a_resolved_process_carries_its_start_time`).
        started_at: chrono::DateTime::from_timestamp(1_700_000_000, 0),
        ..Process::unknown(pid)
    }
}

struct StubResolver {
    pid: Option<u32>,
    process: Process,
    /// How many of the next searches run out of time.
    out_of_time: std::sync::atomic::AtomicUsize,
    /// The program has closed the socket of every connection.
    given_up: bool,
    /// How many times the packet path asked for socket attribution.
    ///
    /// Counted because "did not call it" is the property worth pinning on
    /// the inbound path: the real resolver's answer there was always
    /// `None`, so a regression would not change any verdict - it would
    /// just silently cost 2.4 ms a packet again.
    socket_lookups: std::sync::atomic::AtomicUsize,
    /// What `confined_tree` answers, and how many times it was asked.
    tree: Option<Arc<confinement::Tree>>,
    tree_lookups: std::sync::atomic::AtomicUsize,
    /// The program's file has just changed and `process` has no digest: how
    /// long that lasts, and what the process is afterwards.
    unsettled: Option<(Duration, Option<Process>)>,
}

impl StubResolver {
    /// A process that is [`fresh`], and `after` once its file has settled.
    fn just_changed(left: Duration, after: Option<Process>) -> Self {
        Self {
            pid: Some(4242),
            process: fresh(),
            out_of_time: std::sync::atomic::AtomicUsize::new(0),
            given_up: false,
            socket_lookups: std::sync::atomic::AtomicUsize::new(0),
            tree: None,
            tree_lookups: std::sync::atomic::AtomicUsize::new(0),
            unsettled: Some((left, after)),
        }
    }
}

impl ProcessResolver for StubResolver {
    fn socket_owner(
        &self,
        _protocol: Protocol,
        _direction: Direction,
        _src_ip: IpAddr,
        _src_port: u16,
        _dst_ip: IpAddr,
        _dst_port: u16,
        _uid: Option<u32>,
    ) -> process_resolve::Search {
        self.socket_lookups
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let left = &self.out_of_time;
        if left.load(std::sync::atomic::Ordering::Relaxed) > 0 {
            left.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            return process_resolve::Search::PutOff;
        }
        self.pid.map_or(process_resolve::Search::Nobody, |pid| {
            process_resolve::Search::Found(process_resolve::SocketOwner::for_test(pid))
        })
    }

    fn is_given_up(&self, _src_ip: IpAddr, _src_port: u16) -> bool {
        self.given_up
    }

    fn resolve(
        &self,
        _owner: &process_resolve::SocketOwner,
    ) -> (Process, Option<process_resolve::Unsettled>) {
        let left = self.unsettled.as_ref().map(|(left, _)| *left);
        (
            self.process.clone(),
            left.map(process_resolve::Unsettled::for_test),
        )
    }

    fn resolve_same(
        &self,
        _owner: &process_resolve::SocketOwner,
        _was: &process_resolve::Unsettled,
    ) -> Option<Process> {
        self.unsettled.as_ref()?.1.clone()
    }

    fn confined_tree(&self, _pid: Option<u32>, _uid: u32) -> Option<Arc<confinement::Tree>> {
        self.tree_lookups
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.tree.clone()
    }
}

struct StubDns {
    self_pid: Option<u32>,
    host: Option<String>,
    /// Whether the stubbed name is confirmed against the address. `true`
    /// by default so a test that only cares about the name keeps meaning
    /// what it meant; a test about the trust distinction sets it.
    host_verified: bool,
}

impl Default for StubDns {
    fn default() -> Self {
        Self {
            self_pid: None,
            host: None,
            host_verified: true,
        }
    }
}

impl HostCache for StubDns {
    fn is_self(&self, pid: u32) -> bool {
        self.self_pid == Some(pid)
    }

    fn cached_host(&self, _ip: IpAddr) -> Option<(String, bool)> {
        self.host.clone().map(|h| (h, self.host_verified))
    }

    fn enqueue(&self, _ip: IpAddr) {}
}

const NO_META: PacketMeta = PacketMeta {
    uid: None,
    uid_reported: false,
    gid: None,
    direction: Direction::Outbound,
    loopback: false,
    outdev: 0,
};

/// The same, for a packet of a hook that is neither output nor input.
const INBOUND_META: PacketMeta = PacketMeta {
    uid: None,
    uid_reported: false,
    gid: None,
    direction: Direction::Inbound,
    loopback: false,
    outdev: 0,
};

struct TestEnv {
    engine: Engine,
    stats: Stats,
    dns: StubDns,
    resolver: StubResolver,
    unowned: std::cell::RefCell<process_resolve::TtlCache<SocketTuple, ()>>,
    put_off: std::cell::RefCell<process_resolve::TtlCache<SocketTuple, u8>>,
}

impl TestEnv {
    fn new(rules: Vec<Rule>, policy: DefaultPolicy) -> Self {
        Self {
            engine: Engine::new(
                RuleSet { rules },
                Arc::new(parking_lot::RwLock::new(policy)),
            ),
            stats: Stats::new(),
            dns: StubDns {
                self_pid: None,
                host: None,
                ..Default::default()
            },
            resolver: StubResolver {
                pid: Some(4242),
                process: test_process(4242, "/usr/bin/curl"),
                out_of_time: std::sync::atomic::AtomicUsize::new(0),
                given_up: false,
                socket_lookups: std::sync::atomic::AtomicUsize::new(0),
                tree: None,
                tree_lookups: std::sync::atomic::AtomicUsize::new(0),
                unsettled: None,
            },
            unowned: unowned_cache(),
            put_off: put_off_cache(),
        }
    }

    fn handle(&self, payload: &[u8], meta: &PacketMeta) -> PacketOutcome {
        let deps = PipelineDeps {
            engine: &self.engine,
            stats: &self.stats,
            dns: &self.dns,
            resolver: &self.resolver,
            net: &inbound::World::default(),
            unowned: &self.unowned,
            put_off: &self.put_off,
        };
        handle_packet(payload, meta, &deps)
    }
}

// ---- Inbound ----
//
// The property the owner asked for, in the words they used: nothing comes
// in without having been authorised. These pin the three ways that could
// silently stop being true.

/// Past the cap, a flow is refused instead of being parked.
///
/// Every parked packet holds the nfq message it arrived in, and that owns
/// the 68 KiB netlink buffer the kernel copied it into. Nothing bounded
/// the count, so a process opening flows faster than a human answers
/// bubbles - a torrent client reaching for peers, a scan - grew it until
/// the worker ran out of memory. Overflow now takes the same branch a
/// saturated prompt router takes, a refusal - and it is the whole
/// branch: the denial is counted and published, not just
/// verdicted. It used to be verdict-only, so the flood this cap exists
/// for was denied with nothing in the stats and nothing in the feed.
#[test]
fn a_prompt_backlog_at_its_cap_refuses_instead_of_parking() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());

    // Fill to the cap through the real path, so the state is exactly what
    // production would hold. Spread over enough owners that no owner's
    // share runs out first.
    for i in 0..MAX_PARKED_PROMPTS {
        // A distinct program per park: one program's packets share a prompt,
        // which is the behaviour under test elsewhere and would collapse
        // this to a single waiter.
        let mut process = test_process(4242, &format!("/usr/bin/tool{i}"));
        process.uid = Some(1000 + (i % 8) as u32);
        h.worker()
            .park_for_prompt(
                FakeMsg::new(i as u32, tcp_packet(443)),
                conn_to(443, 1111),
                process,
                Verdict::default_deny(),
                None,
            )
            .unwrap();
        // Drain as we go: the harness channel holds 16, and a full channel
        // takes the saturation branch instead of parking - which is the
        // *other* refusal path and would hide what this test is about.
        while h.prompt_rx.try_recv().is_ok() {}
    }
    assert_eq!(h.worker().waiters.len(), MAX_PARKED_PROMPTS);
    let parked_verdicts = h.verdicts().len();

    // One more, from an owner with no prompt yet. It must be answered,
    // not parked.
    let overflow_id = MAX_PARKED_PROMPTS as u32 + 1;
    let mut newcomer = test_process(4242, "/usr/bin/curl");
    newcomer.uid = Some(2000);
    h.worker()
        .park_for_prompt(
            FakeMsg::new(overflow_id, tcp_packet(443)),
            conn_to(9000, 1111),
            newcomer,
            Verdict::default_deny(),
            None,
        )
        .unwrap();

    assert_eq!(
        h.worker().waiters.len(),
        MAX_PARKED_PROMPTS,
        "the backlog grew past its cap"
    );
    let new_verdicts: Vec<_> = h.verdicts().into_iter().skip(parked_verdicts).collect();
    assert_eq!(
        new_verdicts,
        vec![(overflow_id, NfqVerdict::Drop)],
        "overflow is refused"
    );
    // The saturated-router branch counts and publishes what it denies;
    // this branch claims to be the same branch, so it must too.
    assert_eq!(
        h.stats.connections_denied(),
        1,
        "the overflow denial is counted"
    );
    let observed = h
        .observed_rx
        .try_recv()
        .expect("the overflow denial reaches the feed");
    assert_eq!(observed.verdict.action, Action::Deny);
}

/// A program that keeps connecting while its prompt sits unanswered must not
/// park without bound: each parked packet keeps a kernel queue slot until
/// the verdict. Past the cap a connection is refused without being recorded
/// as blocked, since the user is looking at its prompt, and is counted there.
#[test]
fn the_connection_past_the_cap_is_refused_unrecorded_and_counted() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    let curl = test_process(4242, "/usr/bin/curl");
    let cap = MAX_CONNECTIONS_PER_PROMPT as u32;
    for i in 0..cap {
        h.park(i, conn_to(443, 1111 + i as u16), curl.clone());
    }
    assert_eq!(h.worker().waiters.len(), 1, "one program is one prompt");
    assert!(h.verdicts().is_empty(), "up to the cap, connections park");

    // One more connection, and its retransmit.
    for id in [cap, cap + 1] {
        h.park(id, conn_to(443, 9999), curl.clone());
    }
    assert_eq!(
        h.verdicts(),
        vec![(cap, NfqVerdict::Drop), (cap + 1, NfqVerdict::Drop)]
    );
    h.assert_nothing_recorded();
    let req = h.prompt_rx.try_recv().expect("prompt dispatched");
    assert_eq!(asking(&req).waiting_connections, cap + 1, "counted once");

    // The prompt survives its own overflow: resolving it frees exactly
    // the packets that parked, none of them double-verdicted.
    h.send_verdict(req.prompt_id, Verdict::default_allow());
    h.worker().drain_verdicts().unwrap();
    let freed: Vec<_> = h.verdicts().split_off(2);
    let expected: Vec<_> = (0..cap).map(|i| (i, NfqVerdict::Accept)).collect();
    assert_eq!(freed, expected);
    // Each parked packet receives its own policy decision and audit record.
    assert_eq!(h.stats.connections_allowed(), u64::from(cap));
    h.assert_nothing_waits();
}

/// The worker must declare its thread to be the datapath.
///
/// That declaration is what stops a provenance lookup from rebuilding the
/// package index under the packets - 123 ms with every flow on the machine
/// waiting. Removing the one line that makes it breaks nothing visibly,
/// which is exactly why it is asserted here.
#[test]
fn the_worker_declares_its_thread_to_be_the_datapath() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    let worker = h.worker.take().unwrap();
    // Stop before the first iteration: `run` marks the thread on the way
    // in, so an empty loop is enough to observe it.
    h.stop.store(true, Ordering::Relaxed);

    std::thread::spawn(move || {
        assert!(
            !crate::provenance::is_datapath_thread(),
            "a fresh thread must not start out marked"
        );
        worker.run().unwrap();
        assert!(
            crate::provenance::is_datapath_thread(),
            "the worker did not declare its thread; provenance builds will \
             stall the datapath again"
        );
    })
    .join()
    .unwrap();
}

/// An undirected rule is outbound-only.
///
/// Every rule written before inbound filtering left the direction unset,
/// and every one was about traffic leaving. Treating unset as "both"
/// reinterpreted all of them the day the input chain was enabled: a
/// port-only allow stops meaning "we may reach 8080" and starts also
/// meaning "anyone may reach 8080 here", because inbound `dst_port` is
/// *our* port.
#[test]
fn an_undirected_rule_does_not_admit_inbound() {
    let mut scope = RuleScope::any();
    scope.dst_port = Some(443);
    let rule = Rule::new("port-only".to_string(), Action::Allow, scope);

    // Outbound: it applies, as it always did.
    match TestEnv::new(vec![rule.clone()], dp_deny()).handle(&tcp_packet(443), &NO_META) {
        PacketOutcome::Deliver { verdict, .. } => assert_eq!(verdict.action, Action::Allow),
        other => panic!("expected Deliver, got {other:?}"),
    }
    // Inbound: it must not.
    match TestEnv::new(vec![rule], dp_deny()).handle(&tcp_packet(443), &INBOUND_META) {
        PacketOutcome::Deliver { verdict, .. } => assert_eq!(
            verdict.action,
            Action::Deny,
            "an undirected rule admitted inbound traffic"
        ),
        other => panic!("expected Deliver, got {other:?}"),
    }
}

/// An unparseable *inbound* packet takes `inbound_action`, which cannot be
/// Allow - not `no_ui_action`, which can.
#[test]
fn an_unparseable_inbound_packet_cannot_default_to_allow() {
    let policy = DefaultPolicy {
        no_ui_action: Action::Allow,
        timeout_action: Action::Allow,
        inbound_action: Action::Deny,
        prompt_timeout_secs: 15,
        quiet_secs: 600,
    };
    let env = TestEnv::new(vec![], policy);
    // Two bytes: a version nibble and nothing else to parse.
    match env.handle(&[0x45, 0x00], &INBOUND_META) {
        PacketOutcome::Silent(v) => assert_eq!(
            v,
            NfqVerdict::Drop,
            "a crafted inbound packet must not be the way round the inbound default"
        ),
        other => panic!("expected Silent, got {other:?}"),
    }
    // Outbound keeps taking no_ui_action, which here is Allow.
    match env.handle(&[0x45, 0x00], &NO_META) {
        PacketOutcome::Silent(v) => assert_eq!(v, NfqVerdict::Accept),
        other => panic!("expected Silent, got {other:?}"),
    }
}

/// An inbound flow must not pay for socket attribution.
///
/// Every step of `pid_for_socket` looks for a socket whose 4-tuple is
/// already this flow. For an inbound SYN no such socket exists - nothing
/// has accepted it - so the search always missed, and missing cost a read
/// of /proc/net/tcp and /proc/net/tcp6: 2.40 ms per packet, measured.
/// Inbound connect latency was 2.78 ms median against 0.28 ms outbound
/// over the same link; skipping the search takes it to 0.19 ms.
///
/// The verdict is unaffected either way, which is exactly why this needs a
/// test: a regression here changes no behaviour at all, it just makes the
/// firewall fourteen times slower on one side and says nothing.
#[test]
fn an_inbound_flow_does_not_pay_for_socket_attribution() {
    let env = TestEnv::new(vec![], dp_deny());
    env.handle(&tcp_packet(22), &INBOUND_META);
    assert_eq!(
        env.resolver
            .socket_lookups
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "the inbound path asked for socket attribution that cannot succeed"
    );
}

/// ...and the outbound path still does, because there it works.
#[test]
fn an_outbound_flow_still_resolves_its_process() {
    let env = TestEnv::new(vec![], dp_deny());
    env.handle(&tcp_packet(443), &NO_META);
    assert_eq!(
        env.resolver
            .socket_lookups
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

/// A packet the kernel sent without NFQA_UID, while uid reporting is
/// on, has a fileless socket. When the search finds no owner for it (a
/// kernel socket), the next packets of that 5-tuple are not searched
/// again.
#[test]
fn a_kernel_socket_pays_for_socket_attribution_once() {
    let mut env = TestEnv::new(vec![], dp_deny());
    unattributed(&mut env);
    let lookups = |env: &TestEnv| env.resolver.socket_lookups.load(Ordering::Relaxed);
    let meta = PacketMeta {
        uid_reported: true,
        ..NO_META
    };
    match env.handle(&tcp_packet(443), &meta) {
        PacketOutcome::Prompt {
            process,
            connection,
            ..
        } => {
            assert!(!process.exe_is_known());
            assert_eq!(process.uid, None);
            assert_eq!(connection.uid, None);
        }
        other => panic!("expected a prompt, got {other:?}"),
    }
    assert_eq!(lookups(&env), 1);
    // A retransmit is not searched again; another tuple is.
    let _ = env.handle(&tcp_packet(443), &meta);
    assert_eq!(lookups(&env), 1);
    let _ = env.handle(&tcp_packet(80), &meta);
    assert_eq!(lookups(&env), 2);

    // A reported owner is always searched for.
    let owned = PacketMeta {
        uid: Some(1000),
        ..meta
    };
    let _ = env.handle(&tcp_packet(443), &owned);
    assert_eq!(lookups(&env), 3);

    // So is every packet when the kernel never agreed to report owners:
    // a missing uid then says nothing about the socket.
    let _ = env.handle(&tcp_packet(443), &NO_META);
    let _ = env.handle(&tcp_packet(443), &NO_META);
    assert_eq!(lookups(&env), 5);
}

/// An MPTCP subflow is fileless, but the search finds the process that
/// holds its MPTCP socket, and that owner is kept: skipping the search
/// judged such flows as an unknown process, so an exe-scoped Deny
/// could not decide them.
#[test]
fn a_fileless_socket_with_a_found_owner_keeps_it() {
    let env = TestEnv::new(vec![], dp_deny());
    let meta = PacketMeta {
        uid_reported: true,
        ..NO_META
    };
    for expected_lookups in [1, 2] {
        match env.handle(&tcp_packet(443), &meta) {
            PacketOutcome::Prompt { process, .. } => {
                assert_eq!(process.pid, 4242);
                assert!(process.exe_is_known());
            }
            other => panic!("expected a prompt, got {other:?}"),
        }
        assert_eq!(
            env.resolver.socket_lookups.load(Ordering::Relaxed),
            expected_lookups
        );
    }
}

/// Only `LOCAL_OUT` is outbound. An unexpected hook must land on the
/// inbound side, because that is the side that cannot end in Allow.
#[test]
fn an_unexpected_hook_is_treated_as_inbound_not_outbound() {
    assert_eq!(direction_for_hook(NF_INET_LOCAL_OUT), Direction::Outbound);
    assert_eq!(direction_for_hook(NF_INET_LOCAL_IN), Direction::Inbound);
    // NF_INET_FORWARD. Someone hand-added a `forward` rule; routed traffic
    // must not inherit the path that can prompt and can be allowed.
    assert_eq!(direction_for_hook(2), Direction::Inbound);
}

/// The load-bearing one. `dp_allow()` has `no_ui_action: Allow`, so a
/// pipeline that fell through to the ordinary no-UI fallback would accept
/// this packet. It must take `inbound_action` instead.
#[test]
fn an_unmatched_inbound_flow_is_denied_even_when_no_ui_action_is_allow() {
    let env = TestEnv::new(vec![], dp_allow());
    match env.handle(&tcp_packet(22), &INBOUND_META) {
        PacketOutcome::Deliver { verdict, .. } => {
            assert_eq!(verdict.action, Action::Deny);
        }
        other => panic!("inbound must never prompt or accept by default, got {other:?}"),
    }
}

/// ...and it is genuinely `inbound_action` being read, not a Deny constant
/// that happens to agree with it.
#[test]
fn the_inbound_default_is_the_configured_one() {
    let policy = DefaultPolicy {
        no_ui_action: Action::Allow,
        timeout_action: Action::Allow,
        inbound_action: Action::Reject,
        prompt_timeout_secs: 15,
        quiet_secs: 600,
    };
    let env = TestEnv::new(vec![], policy);
    match env.handle(&tcp_packet(22), &INBOUND_META) {
        PacketOutcome::Deliver { verdict, .. } => {
            assert_eq!(verdict.action, Action::Reject);
        }
        other => panic!("expected Deliver, got {other:?}"),
    }
}

/// Authorising is what rules are for: an inbound rule admits the flow.
#[test]
fn an_inbound_rule_admits_an_inbound_flow() {
    let mut scope = RuleScope::any();
    scope.direction = Some(Direction::Inbound);
    scope.dst_port = Some(22);
    scope.src_net = Some("1.2.3.0/24".parse().unwrap());
    let rule = Rule::new("ssh-in".to_string(), Action::Allow, scope);

    // tcp_packet() sources from 1.2.3.4, inside the rule's src_net.
    match TestEnv::new(vec![rule], dp_deny()).handle(&tcp_packet(22), &INBOUND_META) {
        PacketOutcome::Deliver { verdict, .. } => {
            assert_eq!(verdict.action, Action::Allow);
        }
        other => panic!("expected Deliver, got {other:?}"),
    }
}

/// Nobody looks for the program behind an inbound flow yet, nor says which
/// peer is on the local network. A rule about either must refuse, never open.
#[test]
fn an_inbound_rule_that_cannot_be_decided_lets_nothing_in() {
    let inbound = |action, exe: Option<&str>, src: Option<&str>| {
        let scope = RuleScope {
            direction: Some(Direction::Inbound),
            exe_path: exe.map(PathBuf::from),
            uid: exe.map(|_| 1000),
            dst_port: Some(22),
            src_net: src.map(|src| src.parse().unwrap()),
            ..RuleScope::any()
        };
        Rule::new(format!("{exe:?} {src:?}"), action, scope)
    };
    let program = Some("/usr/sbin/sshd");
    let open_port = || inbound(Action::Allow, None, None);
    for (rules, expected) in [
        (
            vec![inbound(Action::Allow, program, Some("any"))],
            Action::Deny,
        ),
        (
            vec![inbound(Action::Allow, None, Some("local"))],
            Action::Deny,
        ),
        (
            vec![open_port(), inbound(Action::Deny, program, None)],
            Action::Deny,
        ),
        (vec![open_port()], Action::Allow),
    ] {
        let env = TestEnv::new(rules, dp_allow());
        match env.handle(&tcp_packet(22), &INBOUND_META) {
            PacketOutcome::Deliver { verdict, .. } => assert_eq!(verdict.action, expected),
            other => panic!("inbound must never prompt, got {other:?}"),
        }
    }
}

/// The direction predicate has to bite in both directions, or every
/// pre-existing outbound rule silently becomes an inbound hole the day
/// the input chain is enabled. `allow_port_rule` leaves direction unset -
/// the shape every rule had before this feature - so this also pins that
/// "unset" does not mean "inbound too" for a port that matches.
#[test]
fn an_outbound_only_rule_does_not_admit_the_same_port_inbound() {
    let mut scope = RuleScope::any();
    scope.direction = Some(Direction::Outbound);
    scope.dst_port = Some(22);
    let rule = Rule::new("ssh-out".to_string(), Action::Allow, scope);

    match TestEnv::new(vec![rule], dp_deny()).handle(&tcp_packet(22), &INBOUND_META) {
        PacketOutcome::Deliver { verdict, .. } => {
            assert_eq!(verdict.action, Action::Deny, "outbound rule leaked inbound");
        }
        other => panic!("expected Deliver, got {other:?}"),
    }
}

/// The src_net predicate is the only thing standing between "ssh from the
/// LAN" and "ssh from anywhere", so a miss must not fall through to allow.
#[test]
fn an_inbound_rule_does_not_admit_a_peer_outside_its_src_net() {
    let mut scope = RuleScope::any();
    scope.direction = Some(Direction::Inbound);
    scope.dst_port = Some(22);
    scope.src_net = Some("192.168.0.0/16".parse().unwrap());
    let rule = Rule::new("ssh-lan".to_string(), Action::Allow, scope);

    // The packet comes from 1.2.3.4, which is not in 192.168.0.0/16.
    match TestEnv::new(vec![rule], dp_deny()).handle(&tcp_packet(22), &INBOUND_META) {
        PacketOutcome::Deliver { verdict, .. } => {
            assert_eq!(verdict.action, Action::Deny);
        }
        other => panic!("expected Deliver, got {other:?}"),
    }
}

#[test]
fn rule_hit_allow_delivers_allow() {
    let env = TestEnv::new(vec![allow_port_rule(443)], dp_deny());
    match env.handle(&tcp_packet(443), &NO_META) {
        PacketOutcome::Deliver {
            connection,
            verdict,
            ..
        } => {
            assert_eq!(verdict.action, Action::Allow);
            assert_eq!(connection.dst_port, 443);
            assert_eq!(connection.pid, Some(4242));
        }
        other => panic!("expected Deliver, got {other:?}"),
    }
    assert_eq!(env.stats.connections_allowed(), 0);
    assert_eq!(env.stats.connections_denied(), 0);
}

#[test]
fn rule_hit_deny_delivers_deny() {
    let env = TestEnv::new(vec![deny_port_rule(443)], dp_allow());
    match env.handle(&tcp_packet(443), &NO_META) {
        PacketOutcome::Deliver { verdict, .. } => {
            assert_eq!(verdict.action, Action::Deny);
        }
        other => panic!("expected Deliver, got {other:?}"),
    }
    assert_eq!(env.stats.connections_denied(), 0);
}

#[test]
fn no_rule_returns_prompt_with_policy_fallback() {
    let env = TestEnv::new(vec![], dp_deny());
    match env.handle(&tcp_packet(443), &NO_META) {
        PacketOutcome::Prompt {
            connection,
            process,
            fallback,
            ..
        } => {
            assert_eq!(fallback.action, Action::Deny);
            assert_eq!(connection.pid, Some(4242));
            assert_eq!(process.exe, PathBuf::from("/usr/bin/curl"));
        }
        other => panic!("expected Prompt, got {other:?}"),
    }
    // Nothing recorded until the prompt resolves.
    assert_eq!(env.stats.connections_total(), 0);
}

#[test]
fn paused_deny_rule_still_denied() {
    let env = TestEnv::new(vec![deny_port_rule(443)], dp_allow());
    env.stats.set_paused(true);
    match env.handle(&tcp_packet(443), &NO_META) {
        PacketOutcome::Deliver { verdict, .. } => {
            assert_eq!(verdict.action, Action::Deny);
        }
        other => panic!("expected Deliver, got {other:?}"),
    }
    assert_eq!(env.stats.connections_denied(), 0);
}

#[test]
fn paused_unknown_flow_allowed_without_prompt() {
    let env = TestEnv::new(vec![], dp_deny());
    env.stats.set_paused(true);
    match env.handle(&tcp_packet(443), &NO_META) {
        PacketOutcome::Deliver { verdict, .. } => {
            assert_eq!(verdict.action, Action::Allow);
        }
        other => panic!("expected Deliver, got {other:?}"),
    }
    assert_eq!(env.stats.connections_allowed(), 0);
}

#[test]
fn malformed_packet_applies_default_policy() {
    // Truncated IPv4 header.
    let env = TestEnv::new(vec![], dp_allow());
    assert!(matches!(
        env.handle(&[0x45, 0, 0], &NO_META),
        PacketOutcome::Silent(NfqVerdict::Accept)
    ));

    let env = TestEnv::new(vec![], dp_deny());
    assert!(matches!(
        env.handle(&[0x45, 0, 0], &NO_META),
        PacketOutcome::Silent(NfqVerdict::Drop)
    ));
    // Unknown IP version too.
    assert!(matches!(
        env.handle(&[0x90, 0, 0, 0], &NO_META),
        PacketOutcome::Silent(NfqVerdict::Drop)
    ));
    // Unattributable garbage is not counted as a connection.
    assert_eq!(env.stats.connections_total(), 0);
}

#[test]
fn self_dns_bypass_accepts_silently() {
    // Even with a deny rule that would match, the daemon's own traffic
    // passes without being judged.
    let mut env = TestEnv::new(vec![deny_port_rule(53)], dp_deny());
    env.dns.self_pid = Some(4242);
    let meta = PacketMeta {
        uid: Some(0),
        ..NO_META
    };
    assert!(matches!(
        env.handle(&tcp_packet(53), &meta),
        PacketOutcome::Silent(NfqVerdict::Accept)
    ));
    assert_eq!(env.stats.connections_total(), 0);
}

#[test]
fn a_socket_hint_does_not_exempt_a_different_uid_from_policy() {
    let mut env = TestEnv::new(vec![deny_port_rule(53)], dp_deny());
    env.dns.self_pid = Some(4242);
    let meta = PacketMeta {
        uid: Some(1000),
        ..NO_META
    };
    match env.handle(&tcp_packet(53), &meta) {
        PacketOutcome::Deliver { verdict, .. } => assert_eq!(verdict.action, Action::Deny),
        other => panic!("a foreign UID must follow policy, got {other:?}"),
    }
}

#[test]
fn decisions_do_not_start_dns_enrichment_before_delivery() {
    struct CountingDns(std::sync::atomic::AtomicUsize);
    impl HostCache for CountingDns {
        fn is_self(&self, _: u32) -> bool {
            false
        }
        fn cached_host(&self, _: IpAddr) -> Option<(String, bool)> {
            None
        }
        fn enqueue(&self, _: IpAddr) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let dns = CountingDns(std::sync::atomic::AtomicUsize::new(0));
    let env = TestEnv::new(vec![deny_port_rule(443)], dp_deny());
    let deps = PipelineDeps {
        engine: &env.engine,
        stats: &env.stats,
        dns: &dns,
        resolver: &env.resolver,
        net: &inbound::World::default(),
        unowned: &env.unowned,
        put_off: &env.put_off,
    };
    assert!(matches!(
        handle_packet(&tcp_packet(443), &NO_META, &deps),
        PacketOutcome::Deliver { .. }
    ));
    assert_eq!(dns.0.load(Ordering::Relaxed), 0);
    env.engine.upsert_rule(allow_port_rule(80));
    let _ = handle_packet(&tcp_packet(80), &NO_META, &deps);
    assert_eq!(dns.0.load(Ordering::Relaxed), 0);
}

#[test]
fn blocked_packet_is_logged_without_a_live_feed_receiver() {
    let mut h = LoopHarness::new(vec![], vec![deny_port_rule(443)], dp_deny());
    drop(h.observed_rx);
    h.worker
        .as_mut()
        .unwrap()
        .handle_message(FakeMsg::new(7, tcp_packet(443)))
        .unwrap();
    let rows: Vec<_> = std::iter::from_fn(|| h.events.try_recv().ok()).collect();
    assert_eq!(
        rows.len(),
        1,
        "refusal must survive absent live-feed receivers"
    );
    assert_eq!(rows[0].action, "Deny");
    assert_eq!(rows[0].dst_ip.as_deref(), Some("5.6.7.8"));
    assert_eq!(rows[0].dst_port, Some(443));
}

#[test]
fn kernel_uid_gid_overrides_proc_values() {
    let env = TestEnv::new(vec![], dp_allow());
    let meta = PacketMeta {
        uid: Some(0),
        gid: Some(0),
        ..NO_META
    };
    match env.handle(&tcp_packet(443), &meta) {
        PacketOutcome::Prompt {
            connection,
            process,
            ..
        } => {
            // /proc said 1000/1000; the kernel's 0/0 wins.
            assert_eq!(process.uid, Some(0));
            assert_eq!(process.gid, Some(0));
            assert_eq!(connection.uid, Some(0));
        }
        other => panic!("expected Prompt, got {other:?}"),
    }
}

#[test]
fn kernel_uid_attached_even_without_pid() {
    let mut env = TestEnv::new(vec![], dp_allow());
    env.resolver.pid = None;
    let meta = PacketMeta {
        uid: Some(1000),
        gid: None,
        ..NO_META
    };
    match env.handle(&tcp_packet(443), &meta) {
        PacketOutcome::Deliver {
            connection,
            process,
            ..
        } => {
            assert_eq!(connection.pid, None);
            assert_eq!(connection.uid, Some(1000));
            assert_eq!(process.uid, Some(1000));
            assert_eq!(process.gid, None);
        }
        other => panic!("expected a verdict, got {other:?}"),
    }
}

#[test]
fn cached_hostname_attached() {
    let mut env = TestEnv::new(vec![], dp_allow());
    env.dns.host = Some("example.org".into());
    match env.handle(&tcp_packet(443), &NO_META) {
        PacketOutcome::Prompt { connection, .. } => {
            assert_eq!(connection.dst_host.as_deref(), Some("example.org"));
        }
        other => panic!("expected Prompt, got {other:?}"),
    }
}

#[test]
fn legacy_hostname_policy_refuses_independently_of_diagnostic_dns() {
    let named = |action| {
        let mut scope = RuleScope::any();
        scope.dst_host = Some("example.org".to_string());
        Rule::new("legacy-name", action, scope)
    };
    for action in [Action::Allow, Action::Deny, Action::Reject] {
        for host in [None, Some("example.org"), Some("alternate.example.org")] {
            for verified in [false, true] {
                let mut env = TestEnv::new(vec![named(action)], dp_allow());
                env.dns.host = host.map(str::to_owned);
                env.dns.host_verified = verified;
                match env.handle(&tcp_packet(443), &NO_META) {
                    PacketOutcome::Deliver {
                        connection,
                        verdict,
                        ..
                    } => {
                        assert_eq!(connection.dst_host.as_deref(), host);
                        assert_eq!(verdict.action, Action::Deny);
                    }
                    other => panic!("uncertain hostname policy must refuse, got {other:?}"),
                }
            }
        }
    }
}

/// Overflow while a prompt may be on screen is refused even when the
/// operator set `no_ui_action` and `timeout_action` to Allow. Before, a
/// connection past the cap took `no_ui_action` and was accepted while the
/// user was still looking at the prompt.
#[test]
fn overflow_is_refused_even_when_the_policy_allows() {
    let mut h = LoopHarness::new(vec![], vec![], dp_allow());
    let fallback = h.worker().engine.fallback_verdict();
    assert_eq!(fallback.action, Action::Allow);
    for i in 0..=MAX_CONNECTIONS_PER_PROMPT {
        h.worker()
            .park_for_prompt(
                FakeMsg::new(i as u32, tcp_packet(443)),
                conn_to(443, 1111 + i as u16),
                test_process(4242, "/usr/bin/curl"),
                fallback,
                None,
            )
            .unwrap();
    }
    assert_eq!(
        h.verdicts(),
        vec![(MAX_CONNECTIONS_PER_PROMPT as u32, NfqVerdict::Drop)],
        "the connection past the per-prompt cap is refused"
    );

    // A full router channel is the same situation: refused.
    while h.prompt_rx.try_recv().is_ok() {}
    for port in 0..16 {
        h.worker()
            .park_for_prompt(
                FakeMsg::new(100 + port, tcp_packet(443)),
                conn_to(443, 1111),
                test_process(4242, &format!("/usr/bin/tool{port}")),
                fallback,
                None,
            )
            .unwrap();
    }
    h.worker()
        .park_for_prompt(
            FakeMsg::new(200, tcp_packet(443)),
            conn_to(443, 1111),
            test_process(4242, "/usr/bin/wget"),
            fallback,
            None,
        )
        .unwrap();
    assert_eq!(h.verdicts().last(), Some(&(200, NfqVerdict::Drop)));

    // A router that is gone cannot show anything: no_ui_action applies.
    h.prompt_rx.close();
    while h.prompt_rx.try_recv().is_ok() {}
    h.worker()
        .park_for_prompt(
            FakeMsg::new(300, tcp_packet(443)),
            conn_to(443, 1111),
            test_process(4242, "/usr/bin/wget"),
            fallback,
            None,
        )
        .unwrap();
    assert_eq!(h.verdicts().last(), Some(&(300, NfqVerdict::Accept)));
}

/// One owner cannot hold the whole prompt backlog: past its share, its
/// own new flows are refused while another user's flow still prompts.
#[test]
fn one_owner_cannot_fill_the_prompt_backlog_for_everyone() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    for i in 0..MAX_PARKED_PROMPTS_PER_UID {
        h.worker()
            .park_for_prompt(
                FakeMsg::new(i as u32, tcp_packet(443)),
                conn_to(443, 1111),
                test_process(4242, &format!("/usr/bin/tool{i}")),
                Verdict::default_deny(),
                None,
            )
            .unwrap();
        while h.prompt_rx.try_recv().is_ok() {}
    }
    assert!(h.verdicts().is_empty());

    let flooder = MAX_PARKED_PROMPTS_PER_UID as u32;
    h.worker()
        .park_for_prompt(
            FakeMsg::new(flooder, tcp_packet(443)),
            conn_to(9000, 1111),
            test_process(4242, "/usr/bin/curl"),
            Verdict::default_deny(),
            None,
        )
        .unwrap();
    assert_eq!(h.verdicts(), vec![(flooder, NfqVerdict::Drop)]);

    let mut other = test_process(5151, "/usr/bin/firefox");
    other.uid = Some(1001);
    h.worker()
        .park_for_prompt(
            FakeMsg::new(flooder + 1, tcp_packet(443)),
            conn_to(9000, 1111),
            other,
            Verdict::default_deny(),
            None,
        )
        .unwrap();
    assert_eq!(h.verdicts().len(), 1, "the other user's flow parks");
    let req = h.prompt_rx.try_recv().expect("and is prompted");
    assert_eq!(req.process.uid, Some(1001));
}

/// A refusal flood writes at most the budget of journal lines per
/// window plus one summary, and the count of the rest is not lost.
#[test]
fn refusal_lines_are_budgeted_and_the_rest_counted() {
    let t0 = Instant::now();
    let mut log = RefusalLog::new(t0);
    let admitted = (0..REFUSAL_LINES_PER_WINDOW + 30)
        .filter(|_| log.admit(t0))
        .count();
    assert_eq!(admitted, REFUSAL_LINES_PER_WINDOW as usize);
    // Still inside the window: nothing is summarised yet.
    assert_eq!(log.roll(t0 + REFUSAL_LOG_WINDOW / 2), LeftOut::default());
    assert_eq!(log.roll(t0 + REFUSAL_LOG_WINDOW).outgoing, 30);
    // A new window has a fresh budget, and an empty one says nothing.
    assert!(log.admit(t0 + REFUSAL_LOG_WINDOW));
    assert_eq!(log.roll(t0 + REFUSAL_LOG_WINDOW * 3), LeftOut::default());
}

/// Every refusal still gets its audit row when the journal budget is
/// spent.
#[test]
fn a_spent_journal_budget_costs_no_audit_row() {
    let mut h = LoopHarness::new(vec![], vec![deny_port_rule(443)], dp_deny());
    let n = REFUSAL_LINES_PER_WINDOW * 3;
    for id in 0..n {
        h.worker()
            .handle_message(FakeMsg::new(id, tcp_packet(443)))
            .unwrap();
    }
    assert_eq!(h.audited().len(), n as usize);
    assert_eq!(h.stats.connections_denied(), u64::from(n));
}

// ---- A search that needs longer than one packet may wait ----

/// The packet is dropped without a trace, and judged when it comes again and
/// the program is found.
#[test]
fn a_search_that_runs_out_of_time_says_nothing_about_the_program() {
    let rule = Rule::new("curl", Action::Allow, {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        scope
    });
    let mut h = LoopHarness::new(vec![], vec![rule], dp_deny());
    let resolver = StubResolver {
        out_of_time: 2.into(),
        ..StubResolver::just_changed(Duration::ZERO, None)
    };
    h.worker().resolver = Box::new(StubResolver {
        process: test_process(4242, "/usr/bin/curl"),
        unsettled: None,
        ..resolver
    });
    for id in 0..3 {
        let packet = FakeMsg::new(id, tcp_packet(443));
        h.worker().handle_message(packet).unwrap();
    }
    let verdicts = [
        (0, NfqVerdict::Drop),
        (1, NfqVerdict::Drop),
        (2, NfqVerdict::Accept),
    ];
    assert_eq!(h.verdicts(), verdicts);
    assert!(h.prompt_rx.try_recv().is_err(), "nobody was asked");
    assert!(h.audited().is_empty(), "no line in the event log");
    assert_eq!(h.stats.connections_denied(), 0);
    let shown = h.observed_rx.try_recv().unwrap();
    assert_eq!(shown.process.exe.to_str(), Some("/usr/bin/curl"));
    assert!(h.observed_rx.try_recv().is_err());

    // One connection, however many packets it took.
    let log = &mut h.worker().refusal_log;
    let left = log.roll(Instant::now() + REFUSAL_LOG_WINDOW);
    assert_eq!(left.put_off, 1);
}

#[test]
fn a_connection_waits_for_its_program_a_few_times_only() {
    let mut env = TestEnv::new(vec![], dp_allow());
    env.resolver.out_of_time = 100.into();
    env.resolver.pid = None;
    let is_put_off = |port| {
        let outcome = env.handle(&tcp_packet(port), &NO_META);
        matches!(outcome, PacketOutcome::PutOff { .. })
    };
    for _ in 0..PUT_OFF_TIMES {
        assert!(is_put_off(443));
    }
    assert!(!is_put_off(443), "asked about as an unknown program");
    assert!(!is_put_off(443), "and so is the next copy");
    assert!(is_put_off(80), "another connection has its own tries");
}

/// A browser closes the slower of two connections while it waits in the
/// queue. There is no program to ask about then.
#[test]
fn nobody_is_asked_about_a_connection_that_was_given_up() {
    let mut env = TestEnv::new(vec![], dp_deny());
    env.resolver.pid = None;
    let outcome = env.handle(&tcp_packet(443), &NO_META);
    assert!(!matches!(outcome, PacketOutcome::Silent(_)), "still open");

    env.resolver.given_up = true;
    let outcome = env.handle(&tcp_packet(443), &NO_META);
    assert!(matches!(outcome, PacketOutcome::Silent(NfqVerdict::Drop)));
    // A datagram that was sent is still one: who sent it matters.
    let outcome = env.handle(&udp_packet(443), &NO_META);
    assert!(!matches!(outcome, PacketOutcome::Silent(_)));
}

/// What holds for every program needs no search.
#[test]
fn a_verdict_that_needs_no_program_does_not_wait_for_it() {
    let rules = vec![deny_port_rule(25), allow_port_rule(53)];
    let mut env = TestEnv::new(rules, dp_deny());
    env.resolver.out_of_time = 100.into();
    let verdict = |port, meta| match env.handle(&tcp_packet(port), meta) {
        PacketOutcome::Deliver { verdict, .. } => Some(verdict.action),
        _ => None,
    };
    assert_eq!(verdict(25, &NO_META), Some(Action::Deny));
    assert_eq!(verdict(53, &NO_META), Some(Action::Allow));
    let loopback = PacketMeta {
        loopback: true,
        ..NO_META
    };
    assert_eq!(verdict(443, &loopback), Some(Action::Allow));
    assert_eq!(verdict(443, &NO_META), None);

    // A socket without a file is the kernel's, which no search finds.
    let kernel = PacketMeta {
        uid_reported: true,
        ..NO_META
    };
    let outcome = env.handle(&tcp_packet(2049), &kernel);
    assert!(!matches!(outcome, PacketOutcome::PutOff { .. }));
}

// ---- Confined application trees ----

/// A [`TestEnv`] whose process runs in a confined tree that approves
/// `approved`, as DynamicUser uid 61200.
fn confined_env(rules: Vec<Rule>, policy: DefaultPolicy, approved: &[&str]) -> TestEnv {
    let mut env = TestEnv::new(rules, policy);
    env.resolver.tree = Some(Arc::new(confinement::Tree {
        id: "0123456789abcdef0123456789abcdef".to_string(),
        allow: approved.iter().map(|ip| ip.parse().unwrap()).collect(),
    }));
    env
}

const TREE_META: PacketMeta = PacketMeta {
    uid: Some(61200),
    ..NO_META
};

fn delivered(outcome: PacketOutcome) -> Verdict {
    match outcome {
        PacketOutcome::Deliver { verdict, .. } => verdict,
        other => panic!("a confined flow is never prompted, got {other:?}"),
    }
}

/// The approved peer is allowed without a prompt, even where nobody
/// could have answered one and `no_ui_action` is Deny. Before, the flow
/// was prompted, no desktop UI could see it, and it was refused.
#[test]
fn a_confined_tree_reaches_its_approved_peer_without_a_prompt() {
    let env = confined_env(vec![], dp_deny(), &["5.6.7.8"]);
    let verdict = delivered(env.handle(&tcp_packet(443), &TREE_META));
    assert_eq!(verdict.action, Action::Allow);
}

/// Anything else is refused without a prompt, even when the policy
/// would allow it and while paused.
#[test]
fn a_confined_tree_is_refused_everything_else() {
    let env = confined_env(vec![], dp_allow(), &["203.0.113.7"]);
    env.stats.set_paused(true);
    let verdict = delivered(env.handle(&tcp_packet(443), &TREE_META));
    assert_eq!(verdict.action, Action::Deny);
    // A rule Allow does not widen the tree either.
    let env = confined_env(vec![allow_port_rule(443)], dp_allow(), &["203.0.113.7"]);
    let verdict = delivered(env.handle(&tcp_packet(443), &TREE_META));
    assert_eq!(verdict, Verdict::from_policy(Action::Deny));
}

/// An ordinary rule can still narrow an approved peer, and gets the hit.
#[test]
fn a_rule_refusal_still_narrows_a_confined_tree() {
    let rule = deny_port_rule(443);
    let env = confined_env(vec![rule.clone()], dp_deny(), &["5.6.7.8"]);
    let verdict = delivered(env.handle(&tcp_packet(443), &TREE_META));
    assert_eq!(verdict, Verdict::from_rule(Action::Deny, rule.id));
    assert_eq!(env.engine.snapshot().rules[0].hit_count, 1);
}

/// A rule that may refuse the flow but cannot be decided (a hash-pinned
/// Deny over an image with no digest) refuses an approved peer, and the
/// feed names it.
#[test]
fn an_undecided_rule_refuses_an_approved_peer() {
    let mut rule = deny_port_rule(443);
    rule.scope.exe_path = Some(PathBuf::from("/usr/bin/curl"));
    rule.scope.exe_sha256 = Some("bb".repeat(32));
    let mut env = confined_env(vec![rule.clone()], dp_allow(), &["5.6.7.8"]);
    env.resolver.process.sha256 = None;
    match env.handle(&tcp_packet(443), &TREE_META) {
        PacketOutcome::Deliver {
            verdict, undecided, ..
        } => {
            assert_eq!(verdict, Verdict::from_policy(Action::Deny));
            assert_eq!(undecided, Some(rule.id));
        }
        other => panic!("a confined flow is never prompted, got {other:?}"),
    }
}

/// A route over lo is refused even to an approved address, like the
/// unit's own interface filter refuses it.
#[test]
fn a_confined_tree_is_refused_over_loopback() {
    let env = confined_env(vec![], dp_deny(), &["5.6.7.8"]);
    let meta = PacketMeta {
        loopback: true,
        ..TREE_META
    };
    assert_eq!(
        delivered(env.handle(&tcp_packet(443), &meta)).action,
        Action::Deny
    );
}

/// A tree flow whose socket no process was found for (ambiguous UDP,
/// a spent attribution budget) is still judged by the manifest, found
/// through its uid. Before, it took the ordinary path and was prompted
/// where no desktop UI could see it.
#[test]
fn an_unattributed_tree_flow_is_judged_by_its_manifest() {
    let mut env = confined_env(vec![], dp_deny(), &["5.6.7.8"]);
    unattributed(&mut env);
    let verdict = delivered(env.handle(&tcp_packet(443), &TREE_META));
    assert_eq!(verdict.action, Action::Allow);
    assert_eq!(env.resolver.tree_lookups.load(Ordering::Relaxed), 1);
}

/// An undecided Allow cannot refuse a flow, and a rule's Allow reaches only
/// an approved peer, so it leaves an unidentified tree program to its
/// manifest. Before, an exe-only Allow (a tray "Always allow app" rule)
/// refused every flow of such a tree.
#[test]
fn an_undecided_allow_leaves_a_tree_to_its_manifest() {
    let rule = exe_rule(Action::Allow, "/usr/bin/pacman");
    let mut env = confined_env(vec![rule.clone()], dp_deny(), &["5.6.7.8"]);
    unattributed(&mut env);
    match env.handle(&tcp_packet(443), &TREE_META) {
        PacketOutcome::Deliver {
            verdict, undecided, ..
        } => {
            assert_eq!(verdict, Verdict::from_policy(Action::Allow));
            assert_eq!(undecided, None);
        }
        other => panic!("a confined flow is never prompted, got {other:?}"),
    }
    let mut env = confined_env(vec![rule], dp_allow(), &["203.0.113.7"]);
    unattributed(&mut env);
    let verdict = delivered(env.handle(&tcp_packet(443), &TREE_META));
    assert_eq!(verdict, Verdict::from_policy(Action::Deny));
}

/// Only a DynamicUser uid makes the cgroup read happen.
#[test]
fn an_ordinary_uid_is_never_looked_up_as_a_tree() {
    let env = confined_env(vec![], dp_deny(), &["5.6.7.8"]);
    let meta = PacketMeta {
        uid: Some(1000),
        ..NO_META
    };
    assert!(matches!(
        env.handle(&tcp_packet(443), &meta),
        PacketOutcome::Prompt { .. }
    ));
    assert_eq!(env.resolver.tree_lookups.load(Ordering::Relaxed), 0);
}

// ---- Who shares a prompt, and what one answer covers ----

fn program(conn: &Connection, proc: &Process) -> ProgramKey {
    FlowKey::for_flow(conn, proc).program
}

fn conn_to(dst_port: u16, src_port: u16) -> Connection {
    Connection::new(
        Protocol::Tcp,
        Direction::Outbound,
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        src_port,
        IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
        dst_port,
    )
}

#[test]
fn flow_key_dedups_retransmits_and_parallel_connections() {
    let proc = test_process(100, "/usr/bin/curl");
    // Same flow, different Connection instances (fresh uuid/timestamp).
    assert_eq!(
        FlowKey::for_flow(&conn_to(443, 1111), &proc),
        FlowKey::for_flow(&conn_to(443, 1111), &proc)
    );
    // Parallel connection: different source port, same key.
    assert_eq!(
        FlowKey::for_flow(&conn_to(443, 1111), &proc),
        FlowKey::for_flow(&conn_to(443, 2222), &proc)
    );
    // Different destination port: another flow of the same program.
    assert_ne!(
        FlowKey::for_flow(&conn_to(443, 1111), &proc),
        FlowKey::for_flow(&conn_to(80, 1111), &proc)
    );
    assert_eq!(
        program(&conn_to(443, 1111), &proc),
        program(&conn_to(80, 1111), &proc)
    );
}

#[test]
fn prompts_do_not_share_authorization_between_users_or_images() {
    let conn = conn_to(443, 5555);
    let mut owner = test_process(1, "/usr/bin/curl");
    owner.sha256 = Some("aa".repeat(32));
    let mut other = owner.clone();
    other.uid = Some(1001);
    assert_ne!(program(&conn, &owner), program(&conn, &other));
    other.uid = owner.uid;
    other.sha256 = Some("bb".repeat(32));
    assert_ne!(program(&conn, &owner), program(&conn, &other));
}

/// Parallel connections of one process ride one prompt, with the start time
/// the production resolver reports for it. A retransmit is not one more.
#[test]
fn one_process_parks_its_parallel_connections_on_one_prompt() {
    let me = std::process::id();
    let started_at = crate::process_resolve::resolve(me).started_at;
    assert!(started_at.is_some(), "the resolver reports a start time");
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    h.worker().resolver = Box::new(StubResolver {
        pid: Some(me),
        process: Process {
            started_at,
            ..test_process(me, "/usr/bin/curl")
        },
        out_of_time: std::sync::atomic::AtomicUsize::new(0),
        given_up: false,
        socket_lookups: std::sync::atomic::AtomicUsize::new(0),
        tree: None,
        tree_lookups: std::sync::atomic::AtomicUsize::new(0),
        unsettled: None,
    });
    let syn = tcp_packet(443);
    let mut parallel = tcp_packet(443);
    parallel[20..22].copy_from_slice(&6666u16.to_be_bytes());
    for (id, packet) in [(1, syn.clone()), (2, syn), (3, parallel)] {
        h.worker().handle_message(FakeMsg::new(id, packet)).unwrap();
    }
    assert!(h.prompt_rx.try_recv().is_ok());
    assert!(h.prompt_rx.try_recv().is_err(), "one prompt only");
    assert_eq!(h.worker().waiters.len(), 1);
    let parked = h.worker().waiters.values().next().unwrap().packets.len();
    assert_eq!(parked, 2);
    assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Drop)]);
}

/// An answer without a rule reaches only the process the card showed. A
/// second process of the same image, connecting to the same place while the
/// prompt is open, waits behind the same prompt and is then asked about.
#[test]
fn an_answer_does_not_release_another_process_of_the_same_image() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    h.park(
        1,
        conn_to(443, 10001),
        test_process(4242, "/usr/bin/python3"),
    );
    h.park(
        2,
        conn_to(443, 10002),
        test_process(5353, "/usr/bin/python3"),
    );
    let first = h.prompt_rx.try_recv().expect("the program is prompted");
    assert_eq!(first.process.pid, 4242);
    assert_eq!(asking(&first).process_count, 2);
    assert!(h.prompt_rx.try_recv().is_err(), "once");

    h.end(
        first.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Allow)),
    );
    assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Accept)]);
    let second = h.prompt_rx.try_recv().expect("the other is asked about");
    assert_eq!(second.process.pid, 5353);
    assert_eq!(h.worker().waiters.len(), 1, "and still waits");
}

#[test]
fn prompt_release_checks_each_packets_current_policy() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    let mut first = conn_to(443, 5555);
    first.src_port = 10000;
    let mut second = first.clone();
    second.src_port = 10001;
    let mut process = test_process(4242, "/usr/bin/curl");
    process.sha256 = Some("aa".repeat(32));
    h.worker()
        .park_for_prompt(
            FakeMsg::new(1, tcp_packet(443)),
            first,
            process.clone(),
            Verdict::default_deny(),
            None,
        )
        .unwrap();
    h.worker()
        .park_for_prompt(
            FakeMsg::new(2, tcp_packet(443)),
            second,
            process,
            Verdict::default_deny(),
            None,
        )
        .unwrap();
    let request = h.prompt_rx.try_recv().unwrap();
    let mut deny = deny_port_rule(443);
    deny.scope.src_port = Some(10001);
    h.worker().engine.upsert_rule(deny);
    h.end(
        request.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Allow)),
    );
    assert_eq!(
        h.verdicts(),
        vec![(1, NfqVerdict::Accept), (2, NfqVerdict::Drop)]
    );
}

fn exe_rule(action: Action, exe: &str) -> Rule {
    let mut scope = RuleScope::any();
    scope.exe_path = Some(PathBuf::from(exe));
    Rule::new(format!("{action:?} {exe}"), action, scope)
}

/// Minimal IPv4/UDP packet: 1.2.3.4:5555 -> 5.6.7.8:`dst_port`.
fn udp_packet(dst_port: u16) -> Vec<u8> {
    let mut pkt = tcp_packet(dst_port);
    pkt.truncate(28);
    pkt[9] = 17;
    pkt
}

/// The process could not be attributed: no socket owner was found, as for
/// ambiguous UDP or an expired attribution budget.
fn unattributed(env: &mut TestEnv) {
    env.resolver.pid = None;
}

/// Nobody is asked about a program without a name. The log says which rule
/// may have been about it.
fn expect_unasked(outcome: PacketOutcome, rule: Option<&Rule>, action: Action) {
    match outcome {
        PacketOutcome::Deliver {
            undecided, verdict, ..
        } => {
            assert_eq!(undecided, rule.map(|r| r.id));
            assert_eq!(verdict.action, action);
            assert_eq!(verdict.source, VerdictSource::DefaultPolicy);
        }
        other => panic!("expected a verdict without a question, got {other:?}"),
    }
}

#[test]
fn an_unattributed_flow_under_a_program_allow_follows_the_policy_unasked() {
    let rule = exe_rule(Action::Allow, "/usr/bin/firefox");
    for policy in [dp_allow(), dp_deny()] {
        let no_ui_action = policy.no_ui_action;
        let mut env = TestEnv::new(vec![rule.clone()], policy);
        unattributed(&mut env);
        expect_unasked(
            env.handle(&tcp_packet(443), &NO_META),
            Some(&rule),
            no_ui_action,
        );
    }
}

#[test]
fn a_pause_lets_an_unknown_program_through_unless_a_refusal_may_be_about_it() {
    for (action, expected) in [(Action::Allow, Action::Allow), (Action::Deny, Action::Deny)] {
        let rule = exe_rule(action, "/usr/bin/curl");
        let mut env = TestEnv::new(vec![rule.clone()], dp_deny());
        unattributed(&mut env);
        env.stats.set_paused(true);
        let undecided = (action == Action::Deny).then_some(&rule);
        expect_unasked(env.handle(&tcp_packet(443), &NO_META), undecided, expected);
    }
}

#[test]
fn ambiguous_udp_under_a_program_deny_is_refused_unasked() {
    let rule = exe_rule(Action::Deny, "/usr/bin/x");
    let mut env = TestEnv::new(vec![rule.clone()], dp_deny());
    unattributed(&mut env);
    expect_unasked(
        env.handle(&udp_packet(53), &NO_META),
        Some(&rule),
        Action::Deny,
    );
}

/// The process is there, and what it runs can't be read: SELinux keeps the
/// daemon from programs in some folders. Each try of it would fail unseen.
#[test]
fn a_process_without_a_readable_file_is_asked_about() {
    let mut env = TestEnv::new(vec![], dp_deny());
    env.resolver.pid = Some(4242);
    env.resolver.process = Process::unknown(4242);
    match env.handle(&tcp_packet(443), &NO_META) {
        PacketOutcome::Prompt { process, .. } => assert_eq!(process.pid, 4242),
        other => panic!("expected a prompt, got {other:?}"),
    }
    // Not when it has ended and its connection with it.
    env.resolver.given_up = true;
    let outcome = env.handle(&tcp_packet(443), &NO_META);
    assert!(matches!(outcome, PacketOutcome::Silent(NfqVerdict::Drop)));
}

/// A ping has no port, so no search ever finds who sends it. Without the
/// question it would fail and nobody would know why.
#[test]
fn a_ping_is_asked_about_though_its_program_is_never_known() {
    let mut ping = tcp_packet(0);
    ping[9] = libc::IPPROTO_ICMP as u8;
    ping[20] = 8;
    let mut env = TestEnv::new(vec![], dp_deny());
    unattributed(&mut env);
    let outcome = env.handle(&ping, &NO_META);
    assert!(
        matches!(outcome, PacketOutcome::Prompt { .. }),
        "{outcome:?}"
    );
}

#[test]
fn ambiguous_udp_with_no_rules_follows_the_policy_unasked() {
    let mut env = TestEnv::new(vec![], dp_deny());
    unattributed(&mut env);
    expect_unasked(env.handle(&udp_packet(53), &NO_META), None, Action::Deny);
}

#[test]
fn flow_key_is_one_process_of_a_known_image() {
    let conn = conn_to(443, 1111);
    // Same image, different processes: one prompt, but it shows one
    // process, so an answer without a rule covers that one.
    let (one, two) = (
        test_process(1, "/usr/bin/curl"),
        test_process(2, "/usr/bin/curl"),
    );
    assert_eq!(program(&conn, &one), program(&conn, &two));
    assert_ne!(
        FlowKey::for_flow(&conn, &one),
        FlowKey::for_flow(&conn, &two)
    );
    // A reused pid is another process.
    let reused = Process {
        started_at: chrono::DateTime::from_timestamp(1_700_000_500, 0),
        ..test_process(1, "/usr/bin/curl")
    };
    assert_ne!(
        FlowKey::for_flow(&conn, &test_process(1, "/usr/bin/curl")),
        FlowKey::for_flow(&conn, &reused)
    );
    // Different apps: separate prompts.
    assert_ne!(
        program(&conn, &one),
        program(&conn, &test_process(1, "/usr/bin/wget"))
    );
    // Without a start time the pid cannot be told from a reused one, and an
    // unknown execution has no identity at all: the destination stands in for
    // the program, and an answer covers one exact 5-tuple.
    let timeless = Process {
        started_at: None,
        ..test_process(1, "/usr/bin/curl")
    };
    for unknown in [timeless, Process::unknown(7)] {
        let key = |conn: &Connection| FlowKey::for_flow(conn, &unknown);
        assert_eq!(key(&conn), key(&conn_to(443, 1111)), "a retransmit");
        assert_eq!(key(&conn).program, key(&conn_to(443, 2222)).program);
        assert_ne!(key(&conn), key(&conn_to(443, 2222)));
        assert_ne!(key(&conn).program, key(&conn_to(80, 1111)).program);
    }
}

/// Without a digest, only a confirmed root-sealed path names an image that
/// several processes can share. Anything else is grouped per process.
#[test]
fn digest_less_images_share_a_prompt_only_on_a_sealed_path() {
    let sealed = "/usr/bin/env";
    if !cfc_core::exe_path::is_root_sealed_image(std::path::Path::new(sealed)).unwrap_or(false) {
        return;
    }
    let conn = conn_to(443, 1111);
    let digest_less = |pid, exe: &str| Process {
        sha256: None,
        ..test_process(pid, exe)
    };
    assert_eq!(
        program(&conn, &digest_less(1, sealed)),
        program(&conn, &digest_less(2, sealed))
    );
    let other_user = Process {
        uid: Some(1001),
        ..digest_less(1, sealed)
    };
    assert_ne!(
        program(&conn, &digest_less(1, sealed)),
        program(&conn, &other_user)
    );
    let per_process = |process: &dyn Fn(u32) -> Process| {
        assert_eq!(
            program(&conn, &process(1)),
            program(&conn_to(80, 2222), &process(1))
        );
        assert_ne!(program(&conn, &process(1)), program(&conn, &process(2)));
    };
    // An unconfirmed path: another mount namespace may have a different file
    // there. It must not pass for the sealed one either.
    let unconfirmed = |pid| Process {
        exe_confirmed: false,
        ..digest_less(pid, sealed)
    };
    per_process(&unconfirmed);
    assert_ne!(
        program(&conn, &unconfirmed(1)),
        program(&conn, &digest_less(1, sealed))
    );
    // Root-owned and read-only, but on a nosuid mount, the kind a user can
    // make: the prompt binding refuses it, so the key does too.
    per_process(&|pid| digest_less(pid, "/proc/version"));
    // A path its user can rewrite is no identity without the digest.
    let dir = tempfile::tempdir().unwrap();
    let tool = dir.path().join("tool");
    std::fs::write(&tool, b"user image").unwrap();
    per_process(&|pid| digest_less(pid, tool.to_str().unwrap()));
}

// ---- Worker loop, driven through the PacketQueue seam ----
//
// These exercise the parts the pure pipeline tests above cannot reach:
// the recv loop itself, the prompt-dedup state machine, the recv error
// budget, the verdict back-channel and shutdown. No root, no NFQUEUE,
// no /proc and no DNS -- the queue, the process resolver and the host
// cache are all stubs.

/// A packet from [`FakeQueue`]: an owned payload plus a slot for the
/// verdict the worker sets on it.
#[derive(Debug, Clone)]
struct FakeMsg {
    id: u32,
    payload: Vec<u8>,
    uid: Option<u32>,
    gid: Option<u32>,
    hook: u8,
    outdev: u32,
    indev: u32,
    verdict: Option<NfqVerdict>,
}

impl FakeMsg {
    fn new(id: u32, payload: Vec<u8>) -> Self {
        Self {
            id,
            payload,
            uid: None,
            gid: None,
            hook: NF_INET_LOCAL_OUT,
            outdev: 0,
            indev: 0,
            verdict: None,
        }
    }
}

impl PacketMessage for FakeMsg {
    fn outdev(&self) -> u32 {
        self.outdev
    }

    fn indev(&self) -> u32 {
        self.indev
    }

    fn hook(&self) -> u8 {
        self.hook
    }

    fn payload(&self) -> &[u8] {
        &self.payload
    }

    fn uid(&self) -> Option<u32> {
        self.uid
    }

    fn gid(&self) -> Option<u32> {
        self.gid
    }

    fn set_verdict(&mut self, verdict: NfqVerdict) {
        self.verdict = Some(verdict);
    }
}

/// Everything the tests want to know about what the worker did to the
/// queue. The worker consumes the queue by value, so this lives behind
/// an `Arc` the harness keeps a handle to.
#[derive(Default)]
struct QueueLog {
    /// (packet id, verdict), in the order the worker verdicted them.
    verdicts: Vec<(u32, NfqVerdict)>,
    /// Every `set_nonblocking` argument, in order.
    modes: Vec<bool>,
    /// recv calls, so a test can tell a turning loop from a stuck one.
    recv_calls: u64,
    /// Packets the kernel has let go of: a verdict for one is answered with
    /// ENOENT, behind what is already queued.
    flushed: Vec<u32>,
}

struct FakeQueue {
    /// Scripted recv results, consumed front to back. Once exhausted
    /// every recv reports WouldBlock, exactly like an idle queue.
    script: VecDeque<std::io::Result<FakeMsg>>,
    log: Arc<Mutex<QueueLog>>,
}

impl PacketQueue for FakeQueue {
    type Msg = FakeMsg;

    fn set_nonblocking(&mut self, nonblocking: bool) {
        self.log.lock().unwrap().modes.push(nonblocking);
    }

    fn recv(&mut self) -> std::io::Result<FakeMsg> {
        self.log.lock().unwrap().recv_calls += 1;
        self.script
            .pop_front()
            .unwrap_or_else(|| Err(std::io::ErrorKind::WouldBlock.into()))
    }

    fn verdict(&mut self, msg: FakeMsg) -> std::io::Result<()> {
        let verdict = msg.verdict.expect("worker verdicted without a verdict");
        let mut log = self.log.lock().unwrap();
        log.verdicts.push((msg.id, verdict));
        if log.flushed.contains(&msg.id) {
            let stale = std::io::Error::from_raw_os_error(libc::ENOENT);
            self.script.push_back(Err(stale));
        }
        Ok(())
    }
}

/// Fast loop timings: no test should pay a real 250 ms error backoff or
/// wait out a hundred-deep error budget.
fn test_tuning() -> Tuning {
    Tuning {
        poll_interval: Duration::from_millis(1),
        error_backoff: Duration::ZERO,
        max_consecutive_recv_errors: 3,
    }
}

fn recv_error() -> std::io::Error {
    std::io::Error::from_raw_os_error(libc::ENOSPC)
}

/// A [`Worker`] over a scripted queue, plus every channel end and log a
/// test needs to observe it.
struct LoopHarness {
    worker: Option<Worker<FakeQueue>>,
    log: Arc<Mutex<QueueLog>>,
    stop: Arc<AtomicBool>,
    stats: Stats,
    /// `Option` so a test can hang up on the worker by dropping it.
    verdict_tx: Option<VerdictTx>,
    prompt_rx: mpsc::Receiver<PromptRequest>,
    observed_rx: broadcast::Receiver<ObservedConnection>,
    /// The event writer's end of the worker's [`EventSink`].
    events: mpsc::Receiver<crate::storage::EventRow>,
    router: crate::prompts::PromptRouter,
    /// What the worker reported to the blocked programs list.
    blocked_rx: mpsc::Receiver<Refused>,
}

/// The user's own answer.
fn user(action: Action) -> Verdict {
    Verdict {
        action,
        source: VerdictSource::UserPrompt,
    }
}

/// What the router would publish about a question now.
fn asking(req: &PromptRequest) -> cfc_proto::v1::PromptEvent {
    let mut event = Default::default();
    req.waiting.publish_into(&mut event);
    event
}

impl LoopHarness {
    fn new(script: Vec<std::io::Result<FakeMsg>>, rules: Vec<Rule>, policy: DefaultPolicy) -> Self {
        let log = Arc::new(Mutex::new(QueueLog::default()));
        let (prompt_tx, prompt_rx) = mpsc::channel(16);
        let (verdict_tx, verdict_rx) = std::sync::mpsc::channel();
        let (observed_tx, observed_rx) = broadcast::channel(16);
        let stats = Stats::new();
        let (sink, events) = EventSink::channel(256);
        let (blocked, blocked_rx) = BlockedSink::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let policy = Arc::new(parking_lot::RwLock::new(policy));
        // Only its census is used: the tests play the router themselves, on
        // the worker's own channel, so hanging up is theirs to do too.
        let (unheard, _) = std::sync::mpsc::channel();
        let router = crate::prompts::PromptRouter::new(policy.clone(), Stats::new(), unheard);
        let worker = Worker {
            queue: FakeQueue {
                script: script.into(),
                log: log.clone(),
            },
            loopback_ifindex: 1,
            uid_reported: false,
            engine: Engine::new(RuleSet { rules }, policy),
            rejecter: Rejecter::open(),
            prompt_tx,
            verdict_rx,
            observed_tx,
            stats: stats.clone(),
            events: sink,
            dns: Box::new(StubDns {
                self_pid: None,
                host: None,
                ..Default::default()
            }),
            resolver: Box::new(StubResolver {
                pid: Some(4242),
                process: test_process(4242, "/usr/bin/curl"),
                out_of_time: std::sync::atomic::AtomicUsize::new(0),
                given_up: false,
                socket_lookups: std::sync::atomic::AtomicUsize::new(0),
                tree: None,
                tree_lookups: std::sync::atomic::AtomicUsize::new(0),
                unsettled: None,
            }),
            net: Box::new(inbound::World::default()),
            waiters: HashMap::new(),
            pending_programs: HashMap::new(),
            settling: Vec::new(),
            counted: process_resolve::TtlCache::new(COUNTED_TTL, COUNTED_CAP),
            refused: process_resolve::TtlCache::new(REFUSED_TTL, REFUSED_CAP),
            quiet: QuietTable::default(),
            census: router.census(),
            blocked,
            next_prompt_id: Arc::new(AtomicU64::new(1)),
            verdict_channel_open: true,
            tuning: test_tuning(),
            stale_verdicts: 0,
            refusal_log: RefusalLog::new(Instant::now()),
            unowned: unowned_cache(),
            put_off: put_off_cache(),
            stop: stop.clone(),
            last_activity: Arc::new(AtomicI64::new(unix_ms())),
            caps: OUTBOUND_CAPS,
            inbound: None,
        };
        Self {
            worker: Some(worker),
            log,
            stop,
            stats,
            verdict_tx: Some(verdict_tx),
            prompt_rx,
            observed_rx,
            events,
            router,
            blocked_rx,
        }
    }

    /// Hands the worker one packet no rule decided.
    fn park(&mut self, id: u32, conn: Connection, process: Process) {
        let fallback = self.worker().engine.fallback_verdict();
        self.worker()
            .park_for_prompt(
                FakeMsg::new(id, tcp_packet(443)),
                conn,
                process,
                fallback,
                None,
            )
            .unwrap();
    }

    /// Ends a prompt the way the router would.
    fn end(&mut self, prompt_id: u64, outcome: PromptOutcome) {
        self.worker().resolve_prompt(prompt_id, outcome).unwrap();
    }

    /// The only prompt the worker asked for since the last call.
    fn only_prompt(&mut self) -> PromptRequest {
        let req = self.prompt_rx.try_recv().expect("a prompt");
        assert!(self.prompt_rx.try_recv().is_err(), "one prompt only");
        req
    }

    /// No event row, no count, no live-feed entry.
    fn assert_nothing_recorded(&mut self) {
        assert!(self.audited().is_empty());
        assert_eq!(self.stats.connections_total(), 0);
        assert!(self.observed_rx.try_recv().is_err());
    }

    fn assert_nothing_waits(&mut self) {
        assert!(self.worker().waiters.is_empty());
        assert!(self.worker().pending_programs.is_empty());
        assert!(self.worker().settling.is_empty());
    }

    fn with_event_queue_depth(mut self, depth: usize) -> Self {
        let (sink, events) = EventSink::channel(depth);
        self.worker().events = sink;
        self.events = events;
        self
    }

    /// Every row the worker has queued for the event writer so far.
    fn audited(&mut self) -> Vec<crate::storage::EventRow> {
        std::iter::from_fn(|| self.events.try_recv().ok()).collect()
    }

    fn with_tuning(mut self, tuning: Tuning) -> Self {
        self.worker().tuning = tuning;
        self
    }

    /// The not-yet-started worker, for tests that drive one method
    /// instead of the whole loop.
    fn worker(&mut self) -> &mut Worker<FakeQueue> {
        self.worker.as_mut().expect("worker already started")
    }

    /// Runs the loop on its own thread. The returned channel yields the
    /// loop's result, which lets tests put a *bound* on shutdown
    /// instead of blocking forever in `JoinHandle::join`.
    fn start(&mut self) -> Receiver<anyhow::Result<()>> {
        let worker = self.worker.take().expect("worker already started");
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done_tx.send(worker.run());
        });
        done_rx
    }

    fn verdicts(&self) -> Vec<(u32, NfqVerdict)> {
        self.log.lock().unwrap().verdicts.clone()
    }

    fn modes(&self) -> Vec<bool> {
        self.log.lock().unwrap().modes.clone()
    }

    fn recv_calls(&self) -> u64 {
        self.log.lock().unwrap().recv_calls
    }

    fn send_verdict(&self, prompt_id: u64, verdict: Verdict) {
        self.verdict_tx
            .as_ref()
            .expect("verdict channel dropped")
            .send(RouterMessage::Outcome {
                prompt_id,
                outcome: PromptOutcome::ReleaseShown(verdict),
            })
            .expect("worker still listening");
    }

    /// Asks the loop to stop and asserts it does so promptly. The
    /// timeout is generous on purpose: the point is "bounded", not "in
    /// exactly N ms", so a loaded machine can't make this flake.
    fn stop_and_expect_ok(&self, done: &Receiver<anyhow::Result<()>>) {
        self.stop.store(true, Ordering::Relaxed);
        let result = done
            .recv_timeout(Duration::from_secs(5))
            .expect("worker left its loop after the stop flag was set");
        result.expect("a requested stop is not an error");
    }
}

/// Polls until `cond` holds. Returns whether it ever did.
fn wait_until(mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    false
}

/// Waits for the worker to dispatch a prompt.
fn next_prompt(rx: &mut mpsc::Receiver<PromptRequest>) -> Option<PromptRequest> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(req) = rx.try_recv() {
            return Some(req);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    None
}

#[test]
fn parsed_refusals_are_queued_for_the_event_writer() {
    let mut reject = deny_port_rule(80);
    reject.action = Action::Reject;
    let mut h = LoopHarness::new(vec![], vec![deny_port_rule(443), reject], dp_deny());
    h.worker()
        .handle_message(FakeMsg::new(1, tcp_packet(443)))
        .unwrap();
    h.worker()
        .handle_message(FakeMsg::new(2, tcp_packet(80)))
        .unwrap();
    assert_eq!(
        h.verdicts(),
        vec![(1, NfqVerdict::Drop), (2, NfqVerdict::Drop)]
    );
    let actions: Vec<_> = h.audited().into_iter().map(|r| r.action).collect();
    assert_eq!(actions, vec!["Deny", "Reject"]);
    assert_eq!(
        h.observed_rx.try_recv().unwrap().verdict.action,
        Action::Deny
    );
    assert_eq!(
        h.observed_rx.try_recv().unwrap().verdict.action,
        Action::Reject
    );
}

#[test]
fn a_full_event_queue_costs_the_row_not_the_packet_or_the_worker() {
    let mut h = LoopHarness::new(
        vec![
            Ok(FakeMsg::new(1, tcp_packet(443))),
            Ok(FakeMsg::new(2, tcp_packet(443))),
            Ok(FakeMsg::new(3, tcp_packet(80))),
        ],
        vec![deny_port_rule(443), allow_port_rule(80)],
        dp_deny(),
    )
    .with_event_queue_depth(1);
    let sink = h.worker().events.clone();
    let done = h.start();
    assert!(wait_until(|| h.verdicts().len() == 3));
    h.stop_and_expect_ok(&done);
    assert_eq!(
        h.verdicts(),
        vec![
            (1, NfqVerdict::Drop),
            (2, NfqVerdict::Drop),
            (3, NfqVerdict::Accept)
        ]
    );
    assert_eq!(sink.dropped(), 1);
    assert_eq!(h.audited().len(), 1);
    assert_eq!(h.stats.connections_total(), 3);
}

#[test]
fn prompt_refusals_and_unavailable_router_use_the_same_audit_gate() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    h.worker()
        .handle_message(FakeMsg::new(1, tcp_packet(443)))
        .unwrap();
    let prompt = h.prompt_rx.try_recv().unwrap();
    h.end(
        prompt.prompt_id,
        PromptOutcome::TimedOut(Verdict::from_policy(Action::Reject)),
    );
    h.worker().quiet = QuietTable::default();
    h.prompt_rx.close();
    h.worker()
        .handle_message(FakeMsg::new(2, tcp_packet(80)))
        .unwrap();
    assert_eq!(
        h.verdicts(),
        vec![(1, NfqVerdict::Drop), (2, NfqVerdict::Drop)]
    );
    let rows = h.audited();
    assert!(rows.iter().any(|r| r.action == "Reject"));
    assert!(rows.iter().any(|r| r.action == "Deny"));
    assert_eq!(h.stats.connections_denied(), 2);
}

#[test]
fn a_rule_allow_added_while_parked_beats_the_fallback_but_not_the_user() {
    for (answer, expected) in [
        (
            PromptOutcome::TimedOut(Verdict::from_policy(Action::Deny)),
            NfqVerdict::Accept,
        ),
        (
            PromptOutcome::ReleaseShown(user(Action::Deny)),
            NfqVerdict::Drop,
        ),
    ] {
        let mut h = LoopHarness::new(vec![], vec![], dp_deny());
        h.worker()
            .handle_message(FakeMsg::new(1, tcp_packet(443)))
            .unwrap();
        let prompt = h.prompt_rx.try_recv().unwrap();
        let rule = allow_port_rule(443);
        let id = rule.id;
        h.worker().engine.upsert_rule(rule);
        h.end(prompt.prompt_id, answer);
        assert_eq!(h.verdicts(), vec![(1, expected)], "{answer:?}");
        // The rule is credited only when its answer was the one applied.
        let hits = h.worker().engine.snapshot().rules[0].hit_count;
        assert_eq!(
            hits,
            u64::from(expected == NfqVerdict::Accept),
            "{answer:?}"
        );
        assert_eq!(h.worker().engine.snapshot().rules[0].id, id);
    }
}

#[test]
fn loopback_unmatched_flows_keep_the_nonprompting_local_default() {
    // The output interface, including local host addresses, defines this
    // exception. IPv4 loopback, IPv6 loopback, and a local host address
    // must all retain the same desktop IPC behavior.
    let mut ipv4 = tcp_packet(53);
    ipv4[12..16].copy_from_slice(&[127, 0, 0, 1]);
    ipv4[16..20].copy_from_slice(&[127, 0, 0, 53]);
    let mut ipv6 = vec![0u8; 44];
    ipv6[0] = 0x60;
    ipv6[6] = 6;
    ipv6[23] = 1;
    ipv6[39] = 1;
    ipv6[40..42].copy_from_slice(&5555u16.to_be_bytes());
    ipv6[42..44].copy_from_slice(&53u16.to_be_bytes());
    for payload in [ipv4, ipv6, tcp_packet(53)] {
        let mut h = LoopHarness::new(vec![], vec![], dp_deny());
        let mut msg = FakeMsg::new(1, payload);
        msg.outdev = 1;
        h.worker().handle_message(msg).unwrap();
        assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Accept)]);
        assert!(h.prompt_rx.try_recv().is_err(), "local IPC must not prompt");
        assert_eq!(h.stats.connections_allowed(), 1);
    }
}

#[test]
fn loopback_addresses_without_the_local_output_interface_still_prompt() {
    for outdev in [0, 2] {
        let mut h = LoopHarness::new(vec![], vec![], dp_deny());
        let mut payload = tcp_packet(53);
        payload[16..20].copy_from_slice(&[127, 0, 0, 53]);
        let mut msg = FakeMsg::new(1, payload);
        msg.outdev = outdev;
        h.worker().handle_message(msg).unwrap();
        assert!(h.verdicts().is_empty());
        assert!(h.prompt_rx.try_recv().is_ok());
    }
}

#[test]
fn loopback_closed_rules_are_audited_even_when_paused() {
    for action in [Action::Deny, Action::Reject] {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        let rule = Rule::new("local application refusal", action, scope);
        let mut h = LoopHarness::new(vec![], vec![rule], dp_deny());
        h.stats.set_paused(true);
        let mut payload = tcp_packet(53);
        // Policy needs only ports. No complete TCP header keeps refusal
        // injection inert while testing the real verdict and audit path.
        payload.truncate(24);
        let mut msg = FakeMsg::new(1, payload);
        msg.outdev = 1;
        h.worker().handle_message(msg).unwrap();
        assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Drop)]);
        assert_eq!(h.audited().len(), 1);
        assert_eq!(h.observed_rx.try_recv().unwrap().verdict.action, action);
        assert!(h.prompt_rx.try_recv().is_err());
    }
}

/// A [`LoopHarness`] whose resolver attributes nothing.
fn unattributed_harness(rules: Vec<Rule>, policy: DefaultPolicy) -> LoopHarness {
    let mut h = LoopHarness::new(vec![], rules, policy);
    h.worker().resolver = Box::new(StubResolver {
        pid: None,
        process: Process::unknown(0),
        out_of_time: std::sync::atomic::AtomicUsize::new(0),
        given_up: false,
        socket_lookups: std::sync::atomic::AtomicUsize::new(0),
        tree: None,
        tree_lookups: std::sync::atomic::AtomicUsize::new(0),
        unsettled: None,
    });
    h
}

#[test]
fn a_loopback_flow_of_nobody_passes_unless_a_refusal_may_be_about_it() {
    for (action, expected) in [
        (Action::Allow, NfqVerdict::Accept),
        (Action::Deny, NfqVerdict::Drop),
    ] {
        let rule = exe_rule(action, "/usr/bin/curl");
        let mut h = unattributed_harness(vec![rule], dp_deny());
        let mut msg = FakeMsg::new(1, tcp_packet(53));
        msg.outdev = 1;
        h.worker().handle_message(msg).unwrap();
        assert_eq!(h.verdicts(), vec![(1, expected)]);
        assert!(h.prompt_rx.try_recv().is_err(), "nobody was asked");
    }
}

#[test]
fn resolve_prompt_applies_the_users_allow_to_an_undecided_flow() {
    // Before, the per-packet re-check turned an undecided flow into a
    // Deny whatever the user answered.
    let rule = exe_rule(Action::Deny, "/usr/bin/curl");
    let mut h = unattributed_harness(vec![rule.clone()], dp_deny());
    // A socket of the kernel: the only one without a program that is asked about.
    h.worker().uid_reported = true;
    h.worker()
        .handle_message(FakeMsg::new(1, tcp_packet(443)))
        .unwrap();
    let req = h.prompt_rx.try_recv().expect("prompt dispatched");
    h.send_verdict(
        req.prompt_id,
        Verdict {
            action: Action::Allow,
            source: VerdictSource::UserPrompt,
        },
    );
    h.worker().drain_verdicts().unwrap();
    assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Accept)]);
    let observed = h.observed_rx.try_recv().unwrap();
    assert_eq!(observed.undecided, Some(rule.id));
    assert_eq!(observed.rule_id(), Some(rule.id));
}

#[test]
fn an_undecided_prompt_past_the_cap_is_refused_and_keeps_its_rule() {
    let rule = exe_rule(Action::Deny, "/usr/bin/curl");
    let mut h = unattributed_harness(vec![rule.clone()], dp_deny());
    // A socket of the kernel: the only one without a program that is asked about.
    h.worker().uid_reported = true;
    // It is asked about per destination, so each of these parks its own
    // prompt until the cap for flows with no known owner.
    for i in 0..MAX_PARKED_PROMPTS_PER_UID {
        h.worker()
            .handle_message(FakeMsg::new(i as u32, tcp_packet(1000 + i as u16)))
            .unwrap();
        while h.prompt_rx.try_recv().is_ok() {}
    }
    assert!(h.verdicts().is_empty());
    let overflow = MAX_PARKED_PROMPTS_PER_UID as u32;
    h.worker()
        .handle_message(FakeMsg::new(overflow, tcp_packet(443)))
        .unwrap();
    assert_eq!(h.verdicts(), vec![(overflow, NfqVerdict::Drop)]);
    let audited = h.audited();
    assert_eq!(audited.len(), 1);
    assert_eq!(audited[0].source, "default");
    assert_eq!(audited[0].rule_id, Some(rule.id.to_string()));
}

#[test]
fn loopback_keeps_the_root_daemon_dns_exception() {
    let mut h = LoopHarness::new(vec![], vec![deny_port_rule(53)], dp_deny());
    h.worker().dns = Box::new(StubDns {
        self_pid: Some(4242),
        ..Default::default()
    });
    let mut msg = FakeMsg::new(1, tcp_packet(53));
    msg.outdev = 1;
    msg.uid = Some(0);
    h.worker().handle_message(msg).unwrap();
    assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Accept)]);
    assert!(h.prompt_rx.try_recv().is_err());
    assert_eq!(h.stats.connections_total(), 0);
}

/// Counts reverse-DNS lookups `deliver` asks for.
struct CountingDns(Arc<std::sync::atomic::AtomicUsize>);
impl HostCache for CountingDns {
    fn is_self(&self, _: u32) -> bool {
        false
    }
    fn cached_host(&self, _: IpAddr) -> Option<(String, bool)> {
        None
    }
    fn enqueue(&self, _: IpAddr) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn refused_deliveries_ask_for_no_reverse_dns() {
    // A refused process must not make the daemon resolve an address it
    // chose: that is a DNS side channel out of a denied program.
    let mut reject = deny_port_rule(443);
    reject.action = Action::Reject;
    for rule in [deny_port_rule(443), reject] {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut h = LoopHarness::new(vec![], vec![rule], dp_deny());
        h.worker().dns = Box::new(CountingDns(calls.clone()));
        h.worker()
            .handle_message(FakeMsg::new(1, tcp_packet(443)))
            .unwrap();
        assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Drop)]);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn allowed_delivery_enriches_and_counts_once_without_a_refusal_audit() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut h = LoopHarness::new(vec![], vec![allow_port_rule(443)], dp_deny());
    h.worker().dns = Box::new(CountingDns(calls.clone()));
    h.worker()
        .handle_message(FakeMsg::new(1, tcp_packet(443)))
        .unwrap();
    assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Accept)]);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(h.stats.connections_allowed(), 1);
    assert_eq!(
        h.observed_rx.try_recv().unwrap().verdict.action,
        Action::Allow
    );
    assert!(h.audited().is_empty(), "Allow rows come off the live feed");
}

#[test]
fn live_feed_lag_does_not_lose_parsed_refusal_audits() {
    let mut h = LoopHarness::new(vec![], vec![deny_port_rule(443)], dp_deny());
    for id in 0..64 {
        h.worker()
            .handle_message(FakeMsg::new(id, tcp_packet(443)))
            .unwrap();
    }
    assert!(matches!(
        h.observed_rx.try_recv(),
        Err(broadcast::error::TryRecvError::Lagged(_))
    ));
    assert_eq!(h.audited().len(), 64);
    assert_eq!(h.verdicts().len(), 64);
}

#[test]
fn loop_drives_a_rule_hit_packet_to_a_verdict() {
    let mut h = LoopHarness::new(
        vec![Ok(FakeMsg::new(7, tcp_packet(443)))],
        vec![allow_port_rule(443)],
        dp_deny(),
    );
    let done = h.start();

    assert!(wait_until(|| h.verdicts().len() == 1), "packet verdicted");
    assert_eq!(h.verdicts(), vec![(7, NfqVerdict::Accept)]);
    assert_eq!(h.stats.connections_allowed(), 1);

    let observed = h.observed_rx.try_recv().expect("observation published");
    assert_eq!(observed.verdict.action, Action::Allow);

    h.stop_and_expect_ok(&done);
}

#[test]
fn loop_parks_a_prompt_and_releases_it_on_the_verdict() {
    let mut h = LoopHarness::new(
        vec![Ok(FakeMsg::new(7, tcp_packet(443)))],
        vec![],
        dp_deny(),
    );
    let done = h.start();

    let req = next_prompt(&mut h.prompt_rx).expect("prompt dispatched");
    assert_eq!(req.connection.dst_port, 443);
    // Parked, not verdicted: the datapath keeps running around it.
    assert!(h.verdicts().is_empty());
    assert_eq!(h.stats.connections_total(), 0);

    h.send_verdict(req.prompt_id, Verdict::default_allow());

    assert!(
        wait_until(|| h.verdicts().len() == 1),
        "parked packet freed"
    );
    assert_eq!(h.verdicts(), vec![(7, NfqVerdict::Accept)]);
    assert_eq!(h.stats.connections_allowed(), 1);
    let observed = h.observed_rx.try_recv().expect("observation published");
    assert_eq!(observed.verdict.action, Action::Allow);

    h.stop_and_expect_ok(&done);
}

#[test]
fn two_connections_of_one_flow_share_a_prompt_and_both_get_verdicted() {
    let mut parallel = tcp_packet(443);
    parallel[20..22].copy_from_slice(&6666u16.to_be_bytes());
    let mut h = LoopHarness::new(
        vec![
            Ok(FakeMsg::new(1, tcp_packet(443))),
            Ok(FakeMsg::new(2, parallel)),
        ],
        vec![],
        dp_deny(),
    );
    let done = h.start();

    let req = next_prompt(&mut h.prompt_rx).expect("prompt dispatched");
    // Both scripted packets consumed, plus at least one WouldBlock.
    assert!(wait_until(|| h.recv_calls() >= 3), "both packets consumed");
    assert!(
        h.prompt_rx.try_recv().is_err(),
        "the second packet rode the outstanding prompt"
    );

    h.send_verdict(req.prompt_id, Verdict::default_deny());

    assert!(wait_until(|| h.verdicts().len() == 2), "both packets freed");
    let mut got = h.verdicts();
    got.sort_by_key(|(id, _)| *id);
    assert_eq!(got, vec![(1, NfqVerdict::Drop), (2, NfqVerdict::Drop)]);
    // Both packet verdicts are counted even though the prompt is shared.
    assert_eq!(h.stats.connections_denied(), 2);

    h.stop_and_expect_ok(&done);
}

#[test]
fn distinct_programs_get_distinct_prompts() {
    // The same image run by two users is two programs.
    let mut other_user = FakeMsg::new(2, tcp_packet(443));
    other_user.uid = Some(1001);
    let mut h = LoopHarness::new(
        vec![Ok(FakeMsg::new(1, tcp_packet(443))), Ok(other_user)],
        vec![],
        dp_deny(),
    );
    let done = h.start();

    let a = next_prompt(&mut h.prompt_rx).expect("first prompt");
    let b = next_prompt(&mut h.prompt_rx).expect("second prompt");
    assert_ne!(a.prompt_id, b.prompt_id);

    // Resolving one releases only its own packet.
    h.send_verdict(a.prompt_id, Verdict::default_allow());
    assert!(wait_until(|| h.verdicts().len() == 1), "one packet freed");
    assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Accept)]);

    h.send_verdict(b.prompt_id, Verdict::default_deny());
    assert!(wait_until(|| h.verdicts().len() == 2), "other packet freed");
    assert_eq!(h.verdicts()[1], (2, NfqVerdict::Drop));

    h.stop_and_expect_ok(&done);
}

#[test]
fn queue_is_put_in_nonblocking_mode_once_and_stays_there() {
    // The pre-shutdown design toggled the socket's recv mode with
    // `waiters` emptiness; it is now nonblocking for the worker's whole
    // life so that no iteration can park past the stop flag. See the
    // module docs.
    let mut h = LoopHarness::new(
        vec![Ok(FakeMsg::new(1, tcp_packet(443)))],
        vec![],
        dp_deny(),
    );
    let done = h.start();

    // Run through both states: a prompt outstanding, then resolved.
    let req = next_prompt(&mut h.prompt_rx).expect("prompt dispatched");
    h.send_verdict(req.prompt_id, Verdict::default_allow());
    assert!(wait_until(|| h.verdicts().len() == 1), "prompt resolved");
    let calls = h.recv_calls();
    assert!(
        wait_until(|| h.recv_calls() > calls + 2),
        "loop still turning"
    );

    h.stop_and_expect_ok(&done);
    assert_eq!(h.modes(), vec![true]);
}

#[test]
fn recv_error_budget_gives_up_after_the_limit() {
    let mut h = LoopHarness::new(
        vec![Err(recv_error()), Err(recv_error()), Err(recv_error())],
        vec![],
        dp_deny(),
    );
    let done = h.start();

    let result = done
        .recv_timeout(Duration::from_secs(5))
        .expect("worker returned");
    let err = result.expect_err("budget exhausted");
    assert!(
        format!("{err:#}").contains("3 times in a row"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn recv_error_budget_resets_on_a_successful_recv() {
    // Two errors, a good packet, two more errors: never three in a row,
    // so the worker must still be running.
    let mut h = LoopHarness::new(
        vec![
            Err(recv_error()),
            Err(recv_error()),
            Ok(FakeMsg::new(9, tcp_packet(443))),
            Err(recv_error()),
            Err(recv_error()),
        ],
        vec![allow_port_rule(443)],
        dp_deny(),
    );
    let done = h.start();

    assert!(wait_until(|| h.verdicts().len() == 1), "packet verdicted");
    assert_eq!(h.verdicts(), vec![(9, NfqVerdict::Accept)]);
    assert!(
        done.try_recv().is_err(),
        "worker survived a reset error budget"
    );

    h.stop_and_expect_ok(&done);
}

/// The kernel answers a verdict for a packet it already flushed with an
/// ENOENT ack. Before, each one cost the 250 ms error backoff on the only
/// datapath thread, and a hundred in a row ended the daemon.
#[test]
fn stale_verdict_acks_cost_no_backoff_and_no_error_budget() {
    let enoent = || Err(std::io::Error::from_raw_os_error(libc::ENOENT));
    // More acks than the budget of 3, then a packet.
    let mut script: Vec<_> = (0..10).map(|_| enoent()).collect();
    script.push(Ok(FakeMsg::new(9, tcp_packet(443))));
    let mut h =
        LoopHarness::new(script, vec![allow_port_rule(443)], dp_deny()).with_tuning(Tuning {
            // Longer than `wait_until` waits: one backoff fails the test.
            error_backoff: Duration::from_secs(60),
            ..test_tuning()
        });
    let done = h.start();
    assert!(
        wait_until(|| h.verdicts().len() == 1),
        "the packet behind the acks was verdicted without a backoff"
    );
    assert_eq!(h.verdicts(), vec![(9, NfqVerdict::Accept)]);
    // An exhausted budget would have ended the loop with an error.
    h.stop_and_expect_ok(&done);
}

#[test]
fn idle_wait_consumes_a_verdict_from_the_channel() {
    // The WouldBlock path is where a verdict arriving while the queue
    // is empty gets picked up; drive it directly so the test does not
    // race `drain_verdicts` for the same message.
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    h.worker()
        .park_for_prompt(
            FakeMsg::new(4, tcp_packet(443)),
            conn_to(443, 1111),
            test_process(4242, "/usr/bin/curl"),
            Verdict::default_deny(),
            None,
        )
        .unwrap();
    let req = h.prompt_rx.try_recv().expect("prompt dispatched");
    assert!(h.verdicts().is_empty());

    h.send_verdict(req.prompt_id, Verdict::default_allow());
    h.worker().idle_wait().unwrap();

    assert_eq!(h.verdicts(), vec![(4, NfqVerdict::Accept)]);
    assert!(h.worker().waiters.is_empty());
    assert!(h.worker().pending_programs.is_empty());
}

#[test]
fn verdict_channel_disconnect_applies_fallbacks() {
    let mut h = LoopHarness::new(
        vec![Ok(FakeMsg::new(3, tcp_packet(443)))],
        vec![],
        dp_deny(),
    );
    let done = h.start();

    let _req = next_prompt(&mut h.prompt_rx).expect("prompt dispatched");
    assert!(h.verdicts().is_empty());

    // The router goes away without answering.
    drop(h.verdict_tx.take());

    assert!(wait_until(|| h.verdicts().len() == 1), "fallback applied");
    assert_eq!(h.verdicts(), vec![(3, NfqVerdict::Drop)]);
    assert_eq!(h.stats.connections_denied(), 1);

    h.stop.store(true, Ordering::Relaxed);
    done.recv_timeout(Duration::from_secs(5))
        .expect("worker left its loop")
        .expect("a requested stop is not an error");
}

#[test]
fn idle_wait_paces_itself_once_the_router_has_hung_up() {
    // A disconnected std channel makes `recv_timeout` return
    // instantly, so without the `verdict_channel_open` latch the idle
    // path would spin a core for the rest of the daemon's life.
    let mut h = LoopHarness::new(vec![], vec![], dp_deny()).with_tuning(Tuning {
        poll_interval: Duration::from_millis(30),
        ..test_tuning()
    });
    drop(h.verdict_tx.take());

    // First call notices the hangup...
    h.worker().idle_wait().unwrap();
    assert!(!h.worker().verdict_channel_open);

    // ...after which the wait is paced by hand.
    let started = Instant::now();
    h.worker().idle_wait().unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(20),
        "idle wait returned in {:?}, i.e. it is spinning",
        started.elapsed()
    );
}

#[test]
fn stop_flag_ends_the_loop_while_it_is_idle() {
    // The shutdown regression this guards: an idle worker used to park
    // in a blocking kernel recv forever, so the runtime's blocking pool
    // never shut down and the daemon hung until systemd SIGKILLed it.
    // Production poll interval on purpose -- this asserts the real
    // shutdown bound, not a test-tuned one.
    let mut h = LoopHarness::new(vec![], vec![], dp_deny()).with_tuning(Tuning::default());
    let done = h.start();
    assert!(wait_until(|| h.recv_calls() >= 3), "loop is idling");

    let started = Instant::now();
    h.stop.store(true, Ordering::Relaxed);
    done.recv_timeout(Duration::from_secs(5))
        .expect("idle worker left its loop")
        .expect("a requested stop is not an error");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "stop took {:?}",
        started.elapsed()
    );
}

#[test]
fn stop_flag_ends_the_loop_with_prompts_outstanding() {
    let mut h = LoopHarness::new(
        vec![Ok(FakeMsg::new(1, tcp_packet(443)))],
        vec![],
        dp_deny(),
    );
    let done = h.start();
    let _req = next_prompt(&mut h.prompt_rx).expect("prompt dispatched");

    let started = Instant::now();
    h.stop_and_expect_ok(&done);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "stop took {:?}",
        started.elapsed()
    );
}

#[test]
fn stale_pending_program_entry_reprompts_instead_of_panicking() {
    // The waiters/pending_programs bijection is an invariant, not a
    // guarantee: violating it used to `.expect()` and take the whole
    // datapath thread down with it.
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    let conn = conn_to(443, 1111);
    let proc = test_process(4242, "/usr/bin/curl");
    let program = program(&conn, &proc);
    h.worker().pending_programs.insert(program.clone(), 99);

    h.worker()
        .park_for_prompt(
            FakeMsg::new(5, tcp_packet(443)),
            conn,
            proc,
            Verdict::default_deny(),
            None,
        )
        .unwrap();

    let req = h.prompt_rx.try_recv().expect("flow re-prompted");
    assert_eq!(req.prompt_id, 1);
    assert_eq!(h.worker().pending_programs.get(&program), Some(&1));
    assert_eq!(h.worker().waiters.len(), 1);
    assert!(h.verdicts().is_empty(), "the packet is parked, not dropped");
}

// ---- One question per program ----

/// A connection to 1.2.0.`host`:443.
fn conn_host(host: u8, src_port: u16) -> Connection {
    let mut conn = conn_to(443, src_port);
    conn.dst_ip = IpAddr::V4(Ipv4Addr::new(1, 2, 0, host));
    conn
}

fn firefox() -> Process {
    test_process(4242, "/usr/lib/firefox/firefox")
}

/// A known process whose image has no digest at a path its user can write.
fn electron(pid: u32) -> Process {
    Process {
        sha256: None,
        ..test_process(pid, "/home/u/apps/electron")
    }
}

/// Firefox restoring a session: `n` destinations, packet ids 1 to `n`.
/// Returns the one question they raise.
fn restore_session(h: &mut LoopHarness, n: u8) -> PromptRequest {
    for host in 1..=n {
        h.park(host.into(), conn_host(host, 1111), firefox());
    }
    assert!(h.verdicts().is_empty(), "everything waits");
    h.only_prompt()
}

#[test]
fn fifty_destinations_are_one_question_and_a_rule_releases_them_all() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    let req = restore_session(&mut h, 50);
    assert_eq!(asking(&req).waiting_connections, 50);

    let rule = exe_rule(Action::Allow, "/usr/lib/firefox/firefox");
    h.worker().engine.upsert_rule(rule.clone());
    h.end(
        req.prompt_id,
        PromptOutcome::Rejudge {
            shown: Some(user(Action::Allow)),
        },
    );
    let expected: Vec<_> = (1..=50).map(|id| (id, NfqVerdict::Accept)).collect();
    assert_eq!(h.verdicts(), expected);
    assert_eq!(h.worker().engine.snapshot().rules[0].hit_count, 50);
    h.assert_nothing_waits();
}

#[test]
fn once_releases_the_shown_flow_and_asks_about_the_rest_as_one_question() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    let req = restore_session(&mut h, 50);
    h.end(
        req.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Allow)),
    );
    assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Accept)]);
    let next = h.only_prompt();
    assert_ne!(next.prompt_id, req.prompt_id);
    assert_eq!(next.connection.dst_ip, conn_host(2, 0).dst_ip);
    assert_eq!(asking(&next).waiting_connections, 49);
}

/// Answering one connection at a time ends: every question loses the flow it
/// showed, and every packet gets exactly one verdict.
#[test]
fn asking_again_ends() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    let mut req = restore_session(&mut h, 20);
    for left in (0..20).rev() {
        h.end(
            req.prompt_id,
            PromptOutcome::ReleaseShown(user(Action::Deny)),
        );
        if left > 0 {
            req = h.only_prompt();
        }
    }
    let expected: Vec<_> = (1..=20).map(|id| (id, NfqVerdict::Drop)).collect();
    assert_eq!(h.verdicts(), expected);
    assert!(h.prompt_rx.try_recv().is_err());
    h.assert_nothing_waits();
}

/// What a rule does not decide is asked about, not covered by the answer that
/// made the rule.
#[test]
fn a_narrow_rule_leaves_the_rest_a_question() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    let req = restore_session(&mut h, 3);
    let mut rule = exe_rule(Action::Allow, "/usr/lib/firefox/firefox");
    rule.scope.dst_net = Some("1.2.0.2/32".parse().unwrap());
    h.worker().engine.upsert_rule(rule);
    h.end(
        req.prompt_id,
        PromptOutcome::Rejudge {
            shown: Some(user(Action::Allow)),
        },
    );
    assert_eq!(
        h.verdicts(),
        vec![(1, NfqVerdict::Accept), (2, NfqVerdict::Accept)],
        "the shown one by the answer, the second by the rule"
    );
    let rest = h.only_prompt();
    assert_eq!(rest.connection.dst_ip, conn_host(3, 0).dst_ip);
}

/// While a password dialog is up, the shown flow has its answer, the others
/// keep waiting, and new ones join the same question.
#[test]
fn an_answer_waiting_on_a_password_keeps_the_question() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    let req = restore_session(&mut h, 2);
    h.end(
        req.prompt_id,
        PromptOutcome::AnswerShown(user(Action::Allow)),
    );
    assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Accept)]);
    h.park(3, conn_host(3, 1111), firefox());
    assert!(h.prompt_rx.try_recv().is_err(), "no second question");

    // Refused: the others are asked about, without the answered one.
    h.end(req.prompt_id, PromptOutcome::Rejudge { shown: None });
    assert_eq!(h.verdicts().len(), 1);
    let next = h.only_prompt();
    assert_eq!(asking(&next).waiting_connections, 2);

    // A question can hold nothing at that point.
    h.end(
        next.prompt_id,
        PromptOutcome::RefuseAll {
            verdict: user(Action::Deny),
            quiet: false,
        },
    );
    h.park(4, conn_host(4, 1111), firefox());
    let lone = h.only_prompt();
    h.end(
        lone.prompt_id,
        PromptOutcome::AnswerShown(user(Action::Allow)),
    );
    assert_eq!(h.worker().waiters.len(), 1);
    h.end(lone.prompt_id, PromptOutcome::Rejudge { shown: None });
    assert!(h.prompt_rx.try_recv().is_err());
    h.assert_nothing_waits();
}

/// Electron and Chromium outside a root-owned path have no digest. Every
/// packet used to open a prompt of its own, retransmits included.
#[test]
fn a_digest_less_process_asks_once_and_can_be_quiet() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    for host in 1..=30 {
        for id in [u32::from(host), 100 + u32::from(host)] {
            h.park(id, conn_host(host, 1111), electron(1));
        }
    }
    let req = h.only_prompt();
    assert_eq!(asking(&req).waiting_connections, 30);
    h.assert_nothing_recorded();
    h.end(
        req.prompt_id,
        PromptOutcome::RefuseAll {
            verdict: user(Action::Deny),
            quiet: true,
        },
    );
    h.park(200, conn_host(99, 1), electron(1));
    assert_eq!(h.verdicts().last(), Some(&(200, NfqVerdict::Drop)));
    assert!(h.prompt_rx.try_recv().is_err(), "quiet");
    // It is the process that is quiet, not the path it reports: another
    // process, or the same path once it has an identity, is asked about.
    h.park(201, conn_host(99, 1), electron(2));
    let identified = Process {
        sha256: Some("cc".repeat(32)),
        ..electron(1)
    };
    h.park(202, conn_host(99, 1), identified);
    assert_eq!(h.worker().waiters.len(), 2);
}

#[test]
fn an_unknown_process_asks_per_destination_and_one_answer_frees_one_5_tuple() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    let unknown = || Process {
        uid: Some(1000),
        ..Process::unknown(0)
    };
    h.park(1, conn_host(1, 1111), unknown());
    h.park(2, conn_host(1, 1111), unknown()); // retransmit
    h.park(3, conn_host(1, 2222), unknown());
    let first = h.only_prompt();
    h.park(4, conn_host(2, 1111), unknown());
    let elsewhere = h.only_prompt();

    h.end(
        first.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Allow)),
    );
    assert_eq!(
        h.verdicts(),
        vec![(1, NfqVerdict::Drop), (2, NfqVerdict::Accept)]
    );
    let next = h.only_prompt();
    assert_eq!(next.connection.src_port, 2222);
    // Refused for now, per destination, and not listed: nothing names it.
    for prompt_id in [next.prompt_id, elsewhere.prompt_id] {
        h.end(
            prompt_id,
            PromptOutcome::RefuseAll {
                verdict: user(Action::Deny),
                quiet: true,
            },
        );
    }
    h.park(5, conn_host(1, 3333), unknown());
    assert!(h.prompt_rx.try_recv().is_err());
    h.park(6, conn_host(3, 3333), unknown());
    assert!(h.prompt_rx.try_recv().is_ok());
    assert!(h.blocked_rx.try_recv().is_err());
}

/// The last copy is what the answer releases; the ones before it are dropped
/// without looking like blocked connections. UDP packets of one socket are
/// not copies of each other, so two are held.
#[test]
fn a_retransmit_of_a_waiting_connection_is_dropped_unrecorded() {
    let mut h = LoopHarness::new(vec![], vec![], dp_allow());
    for id in 1..=3 {
        h.park(id, conn_host(1, 1111), firefox());
    }
    let mut udp = conn_host(2, 1111);
    udp.protocol = Protocol::Udp;
    for id in 11..=14 {
        h.park(id, udp.clone(), firefox());
    }
    let dropped: Vec<_> = [1, 2, 11, 12]
        .into_iter()
        .map(|id| (id, NfqVerdict::Drop))
        .collect();
    assert_eq!(h.verdicts(), dropped);
    h.assert_nothing_recorded();
    let req = h.only_prompt();
    assert_eq!(asking(&req).waiting_connections, 2);
}

/// A ruleset reload makes the kernel drop what is parked, and the program
/// sends its packets again. An answer must release those: one given to the
/// dead packets would be logged as allowed and let nothing through.
#[test]
fn an_answer_releases_the_packet_that_came_last() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    for id in 1..=3u8 {
        h.park(id.into(), conn_host(id, 1111), electron(1));
    }
    let mut req = h.only_prompt();
    for id in 1..=3u8 {
        h.park(100 + u32::from(id), conn_host(id, 1111), electron(1));
    }
    assert_eq!(
        h.verdicts(),
        [1, 2, 3].map(|id| (id, NfqVerdict::Drop)),
        "the kernel may no longer hold these"
    );
    for id in 1..=3u8 {
        assert_eq!(req.connection.dst_ip, conn_host(id, 0).dst_ip, "in order");
        h.end(
            req.prompt_id,
            PromptOutcome::ReleaseShown(user(Action::Allow)),
        );
        let expected = (100 + u32::from(id), NfqVerdict::Accept);
        assert_eq!(h.verdicts().last(), Some(&expected));
        if id < 3 {
            req = h.only_prompt();
        }
    }
    h.assert_nothing_waits();
}

/// "Refuse once" brought the same question back a second later, at each copy of
/// the same SYN.
#[test]
fn a_connection_refused_once_is_not_asked_about_again() {
    let refuse = |action| {
        [
            PromptOutcome::ReleaseShown(user(action)),
            // The rule that the answer asked for is about something else.
            PromptOutcome::Rejudge {
                shown: Some(user(action)),
            },
            // It could not be stored.
            PromptOutcome::RefuseAll {
                verdict: user(action),
                quiet: false,
            },
            // It waits for a password.
            PromptOutcome::AnswerShown(user(action)),
        ]
    };
    for outcome in [refuse(Action::Deny), refuse(Action::Reject)].concat() {
        let mut h = LoopHarness::new(vec![], vec![], dp_allow());
        h.park(1, conn_host(1, 1111), firefox());
        let id = h.only_prompt().prompt_id;
        h.end(id, outcome);
        h.end(id, PromptOutcome::Rejudge { shown: None });
        assert_eq!(h.audited().len(), 1);
        for copy in [2, 3] {
            h.park(copy, conn_host(1, 1111), firefox());
        }
        assert_eq!(h.verdicts(), [1, 2, 3].map(|id| (id, NfqVerdict::Drop)));
        h.assert_nothing_waits();
        assert!(h.audited().is_empty(), "one connection, one line");
        // The program connects anew, and another one has the port next.
        h.park(4, conn_host(1, 2222), firefox());
        let id = h.only_prompt().prompt_id;
        h.park(5, conn_host(1, 1111), test_process(9, "/usr/bin/python3"));
        assert_eq!(h.only_prompt().process.pid, 9);
        // While that question is open, a copy does not count as waiting.
        h.park(6, conn_host(1, 1111), firefox());
        assert_eq!(h.verdicts().last(), Some(&(6, NfqVerdict::Drop)));
        // One that was let through is no matter of this table.
        h.end(id, PromptOutcome::ReleaseShown(user(Action::Allow)));
        h.park(7, conn_host(1, 2222), firefox());
        h.only_prompt();
        // After a while it is a new connection for all anybody knows.
        h.worker().refused = process_resolve::TtlCache::new(Duration::ZERO, 8);
        h.park(8, conn_host(1, 1111), test_process(8, "/usr/bin/curl"));
        let id = h.only_prompt().prompt_id;
        h.end(id, PromptOutcome::ReleaseShown(user(Action::Deny)));
        std::thread::sleep(Duration::from_millis(1));
        h.park(9, conn_host(1, 1111), test_process(8, "/usr/bin/curl"));
        h.only_prompt();
    }
}

/// The router refuses by the policy when a password dialog stays open or is
/// closed. The user has refused nothing, and could not try again.
#[test]
fn a_connection_that_only_the_policy_refused_is_asked_about_again() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    h.park(1, conn_host(1, 1111), firefox());
    h.park(2, conn_host(2, 2222), firefox());
    let id = h.only_prompt().prompt_id;
    h.end(id, PromptOutcome::AnswerShown(user(Action::Allow)));
    let verdict = Verdict::from_policy(Action::Deny);
    h.end(
        id,
        PromptOutcome::RefuseAll {
            verdict,
            quiet: false,
        },
    );
    assert_eq!(
        h.verdicts(),
        [(1, NfqVerdict::Accept), (2, NfqVerdict::Drop)]
    );
    h.park(3, conn_host(2, 2222), firefox());
    h.only_prompt();
}

/// `ping` was started again to allow it, and nothing asked: no port tells one
/// from the other. Nor was a program asked about that came back on its port.
#[test]
fn what_is_no_copy_of_a_refused_connection_is_asked_about() {
    let refused_then = |conn: Connection, first: Process, next: Process| {
        let mut h = LoopHarness::new(vec![], vec![], dp_deny());
        h.park(1, conn.clone(), first);
        let id = h.only_prompt().prompt_id;
        h.end(id, PromptOutcome::ReleaseShown(user(Action::Deny)));
        h.park(2, conn, next);
        h.only_prompt();
    };
    for protocol in [Protocol::Icmp, Protocol::Other(47)] {
        let mut conn = conn_host(1, 0);
        (conn.protocol, conn.dst_port) = (protocol, 0);
        // Nobody can tell which program sends one.
        let unknown = || Process {
            uid: Some(1000),
            ..Process::unknown(0)
        };
        refused_then(conn, unknown(), unknown());
    }
    let mut ntp = conn_host(1, 123);
    (ntp.protocol, ntp.dst_port) = (Protocol::Udp, 123);
    let ntpd = |pid| test_process(pid, "/usr/bin/ntpd");
    refused_then(ntp, ntpd(7), ntpd(8));
}

/// `[prompts] quiet_secs = 0`: no period starts, and each copy asked again.
#[test]
fn blocked_for_now_without_a_quiet_period_is_not_asked_about_again() {
    let policy = DefaultPolicy {
        quiet_secs: 0,
        ..dp_deny()
    };
    let mut h = LoopHarness::new(vec![], vec![], policy);
    h.park(1, conn_host(1, 1111), firefox());
    h.park(2, conn_host(2, 2222), firefox());
    let id = h.only_prompt().prompt_id;
    let verdict = user(Action::Deny);
    h.end(
        id,
        PromptOutcome::RefuseAll {
            verdict,
            quiet: true,
        },
    );
    h.park(3, conn_host(1, 1111), firefox());
    h.park(4, conn_host(2, 2222), firefox());
    assert_eq!(h.verdicts(), [1, 2, 3, 4].map(|id| (id, NfqVerdict::Drop)));
    h.assert_nothing_waits();
    h.park(5, conn_host(1, 3333), firefox());
    h.only_prompt();
}

/// "Block for now" and a question nobody answered have a period of their own,
/// which counts the attempts for the blocked list.
#[test]
fn a_quiet_period_still_counts_the_copies_of_a_connection() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    h.park(1, conn_host(1, 1111), firefox());
    let prompt_id = h.only_prompt().prompt_id;
    let verdict = user(Action::Deny);
    h.end(
        prompt_id,
        PromptOutcome::RefuseAll {
            verdict,
            quiet: true,
        },
    );
    assert!(h.blocked_rx.try_recv().is_ok());
    h.park(2, conn_host(1, 1111), firefox());
    assert!(h.blocked_rx.try_recv().is_ok(), "the copy is reported too");
}

/// The first process is gone and another one of the same image has taken its
/// port: the answer was not about that one.
#[test]
fn a_reused_port_does_not_inherit_the_answer() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    for (id, pid) in [(1, 10), (2, 20)] {
        h.park(
            id,
            conn_host(1, 1111),
            test_process(pid, "/usr/bin/python3"),
        );
    }
    let req = h.only_prompt();
    h.end(
        req.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Allow)),
    );
    assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Drop)]);
    assert_eq!(h.only_prompt().process.pid, 20);
}

/// The router's answer to `req` when no UI is connected.
async fn ask_an_empty_room(h: &mut LoopHarness, policy: DefaultPolicy, req: PromptRequest) {
    let router = crate::prompts::PromptRouter::new(
        Arc::new(parking_lot::RwLock::new(policy)),
        Stats::new(),
        h.verdict_tx.clone().unwrap(),
    );
    let (tx, rx) = mpsc::channel(1);
    tx.send(req).await.unwrap();
    drop(tx);
    crate::prompts::run_router_task(rx, router).await;
    h.worker().drain_verdicts().unwrap();
}

/// `no_ui_action = "Allow"` lets connections through that nobody could be
/// asked about. Those left over from an answered prompt are not among them:
/// they may have been on the screen of the app that just closed.
#[tokio::test]
async fn connections_asked_about_again_are_refused_once_nobody_is_left() {
    let policy = DefaultPolicy {
        no_ui_action: Action::Allow,
        ..dp_deny()
    };
    for router_gone in [false, true] {
        let mut h = LoopHarness::new(vec![], vec![], policy);
        let req = restore_session(&mut h, 3);
        if router_gone {
            h.prompt_rx.close();
        }
        h.end(
            req.prompt_id,
            PromptOutcome::ReleaseShown(user(Action::Deny)),
        );
        if !router_gone {
            let again = h.only_prompt();
            ask_an_empty_room(&mut h, policy, again).await;
        }
        assert_eq!(h.verdicts(), [1, 2, 3].map(|id| (id, NfqVerdict::Drop)));
        h.assert_nothing_waits();
    }

    let mut h = LoopHarness::new(vec![], vec![], policy);
    let first = restore_session(&mut h, 1);
    ask_an_empty_room(&mut h, policy, first).await;
    assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Accept)], "never asked");
}

/// Pause means no questions. What the answered prompt leaves over gets what a
/// new connection of the program gets, unless a rule may be about it.
#[test]
fn nothing_is_asked_about_again_while_paused() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    let req = restore_session(&mut h, 3);
    h.stats.set_paused(true);
    h.end(
        req.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Deny)),
    );
    assert_eq!(
        h.verdicts(),
        vec![
            (1, NfqVerdict::Drop),
            (2, NfqVerdict::Accept),
            (3, NfqVerdict::Accept)
        ]
    );
    assert!(h.prompt_rx.try_recv().is_err());
    h.assert_nothing_waits();

    let rule = exe_rule(Action::Deny, "/usr/bin/curl");
    let mut h = LoopHarness::new(vec![], vec![rule], dp_deny());
    let unknown = || Process {
        uid: Some(1000),
        ..Process::unknown(0)
    };
    h.park(1, conn_host(1, 1111), unknown());
    h.park(2, conn_host(1, 2222), unknown());
    let req = h.only_prompt();
    h.stats.set_paused(true);
    h.end(
        req.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Deny)),
    );
    assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Drop)]);
    assert!(h.only_prompt().undecided.is_some());
}

/// Past a uid's packets, and past everyone's, a new connection is refused:
/// counted on its prompt if it has one, recorded if it could open none.
#[test]
fn parked_packets_are_capped_per_uid_and_in_total() {
    let mut h = LoopHarness::new(vec![], vec![], dp_allow());
    let per_uid = MAX_PARKED_PACKETS_PER_UID / MAX_CONNECTIONS_PER_PROMPT;
    let uids = (MAX_PARKED_PACKETS / MAX_PARKED_PACKETS_PER_UID) as u32;
    let tool = |uid, name: usize| Process {
        uid: Some(uid),
        ..test_process(1, &format!("/usr/bin/tool{name}"))
    };
    let mut id = 0;
    for uid in 1..=uids {
        for name in 0..per_uid {
            for port in 0..MAX_CONNECTIONS_PER_PROMPT as u16 {
                // One short of the share.
                if (name, port) == (0, 0) {
                    continue;
                }
                id += 1;
                h.park(id, conn_host(1, 1000 + port), tool(uid, name));
            }
        }
        id += 1;
        h.park(id, conn_host(1, 1), tool(uid, 100));
        while h.prompt_rx.try_recv().is_ok() {}
        assert!(h.verdicts().is_empty(), "uid {uid} has room for one more");
        // The share is full, though that program holds one connection only:
        // a second one of it, then a program with no prompt yet.
        id += 1;
        h.park(id, conn_host(1, 2), tool(uid, 100));
        assert_eq!(h.verdicts(), vec![(id, NfqVerdict::Drop)]);
        h.assert_nothing_recorded();
        h.log.lock().unwrap().verdicts.clear();
        id += 1;
        h.park(id, conn_host(1, 1), tool(uid, 9999));
        assert_eq!(h.verdicts(), vec![(id, NfqVerdict::Drop)]);
        assert_eq!(h.audited().len(), 1, "recorded: nothing on screen says so");
        h.log.lock().unwrap().verdicts.clear();
        while h.observed_rx.try_recv().is_ok() {}
        // A fresh count, for `assert_nothing_recorded` on the next uid.
        h.stats = Stats::new();
        h.worker().stats = h.stats.clone();
        let parked: usize = h.worker().waiters.values().map(|p| p.packets.len()).sum();
        assert_eq!(parked, uid as usize * MAX_PARKED_PACKETS_PER_UID);
    }
    // The total is reached: a user with nothing parked is refused too.
    h.park(id + 1, conn_host(1, 1), tool(77, 1));
    assert_eq!(h.verdicts(), vec![(id + 1, NfqVerdict::Drop)]);
}

// ---- Quiet periods ----

/// Asks about Firefox and lets nobody answer.
fn miss_a_question(h: &mut LoopHarness, id: u32) {
    h.park(id, conn_host(1, 1), firefox());
    let req = h.only_prompt();
    h.end(
        req.prompt_id,
        PromptOutcome::TimedOut(Verdict::from_policy(Action::Deny)),
    );
}

/// What `cfc prompts --auto-allow` says about itself.
fn unattended() -> cfc_proto::v1::SubscribeRequest {
    cfc_proto::v1::SubscribeRequest {
        unattended: true,
        ..Default::default()
    }
}

fn quiet_left_secs(h: &mut LoopHarness) -> Option<i64> {
    let key = program(&conn_host(1, 1), &firefox());
    let quiet = h.worker().quiet.active(&key, Instant::now(), unix_ms())?;
    // Rounded up: the test itself takes a few milliseconds.
    Some((quiet.until_unix_ms - unix_ms() + 999) / 1000)
}

#[test]
fn a_quiet_program_is_refused_and_recorded_without_a_question() {
    for (action, source) in [(Action::Deny, "user"), (Action::Reject, "user")] {
        let mut h = LoopHarness::new(vec![], vec![], dp_allow());
        let req = restore_session(&mut h, 3);
        h.end(
            req.prompt_id,
            PromptOutcome::RefuseAll {
                verdict: user(action),
                quiet: true,
            },
        );
        assert_eq!(h.verdicts().len(), 3, "everything that waited is refused");
        assert_eq!(quiet_left_secs(&mut h), Some(600));
        h.audited();
        h.park(9, conn_host(9, 1), firefox());
        assert_eq!(h.verdicts().last(), Some(&(9, NfqVerdict::Drop)));
        assert!(h.prompt_rx.try_recv().is_err());
        let rows = h.audited();
        assert_eq!(rows.len(), 1, "a normal refusal");
        assert_eq!(rows[0].source, source);
        assert_eq!(h.stats.connections_denied(), 4);
    }
}

#[test]
fn a_missed_question_is_quiet_for_a_minute_then_for_the_full_time() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    miss_a_question(&mut h, 1);
    assert_eq!(quiet_left_secs(&mut h), Some(60));
    h.audited();
    h.park(2, conn_host(2, 1), firefox());
    assert_eq!(h.audited()[0].source, "default");
    h.worker().quiet.expire_all();
    miss_a_question(&mut h, 3);
    assert_eq!(quiet_left_secs(&mut h), Some(600));

    // An answer resets the count.
    h.worker().quiet.expire_all();
    h.park(4, conn_host(4, 1), firefox());
    let req = h.only_prompt();
    h.end(
        req.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Deny)),
    );
    miss_a_question(&mut h, 5);
    assert_eq!(quiet_left_secs(&mut h), Some(60));
}

/// The engine decides first: a quiet period only stands where a question
/// would have been asked.
#[test]
fn a_rule_decides_a_quiet_program_both_ways() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    h.worker()
        .handle_message(FakeMsg::new(1, tcp_packet(443)))
        .unwrap();
    let req = h.only_prompt();
    h.end(
        req.prompt_id,
        PromptOutcome::RefuseAll {
            verdict: user(Action::Deny),
            quiet: true,
        },
    );
    h.worker().engine.upsert_rule(allow_port_rule(443));
    h.worker()
        .handle_message(FakeMsg::new(2, tcp_packet(443)))
        .unwrap();
    assert_eq!(h.verdicts().last(), Some(&(2, NfqVerdict::Accept)));
    h.worker()
        .handle_message(FakeMsg::new(3, tcp_packet(80)))
        .unwrap();
    assert_eq!(h.verdicts().last(), Some(&(3, NfqVerdict::Drop)));
    assert!(h.prompt_rx.try_recv().is_err());
}

/// Nobody was asked, or `timeout_action` lets unanswered questions through:
/// neither says that the user is tired of this program.
#[test]
fn no_ui_and_an_allowing_timeout_start_no_quiet_period() {
    for (outcome, expected) in [
        (
            PromptOutcome::NoUi(Verdict::from_policy(Action::Deny)),
            NfqVerdict::Drop,
        ),
        (
            PromptOutcome::TimedOut(Verdict::from_policy(Action::Allow)),
            NfqVerdict::Accept,
        ),
    ] {
        let mut h = LoopHarness::new(vec![], vec![], dp_deny());
        let req = restore_session(&mut h, 2);
        h.end(req.prompt_id, outcome);
        assert_eq!(h.verdicts(), vec![(1, expected), (2, expected)]);
        assert_eq!(h.worker().quiet.len(), 0);
        h.park(3, conn_host(3, 1), firefox());
        assert!(h.prompt_rx.try_recv().is_ok(), "asked again");
    }
}

#[test]
fn a_late_answer_lifts_the_quiet_period_and_releases_nothing() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    miss_a_question(&mut h, 1);
    let key = program(&conn_host(1, 1), &firefox());
    let tell = |h: &mut LoopHarness, message| {
        h.verdict_tx.as_ref().unwrap().send(message).unwrap();
        h.worker().drain_verdicts().unwrap();
    };
    tell(&mut h, RouterMessage::AnsweredLate(key.clone()));
    assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Drop)]);
    h.park(2, conn_host(1, 1), firefox());
    let req = h.only_prompt();
    assert_eq!(h.verdicts().len(), 1, "asked again, and it waits");

    // "Block for now" on this one. Another late click on the first card does
    // not undo it; a rule about the program does.
    h.end(
        req.prompt_id,
        PromptOutcome::RefuseAll {
            verdict: user(Action::Deny),
            quiet: true,
        },
    );
    tell(&mut h, RouterMessage::AnsweredLate(key.clone()));
    assert_eq!(quiet_left_secs(&mut h), Some(600));
    tell(&mut h, RouterMessage::LiftQuiet(key));
    assert_eq!(quiet_left_secs(&mut h), None);
}

/// A program that answers prompts is asked in spite of "block for now". The
/// block is back when it leaves, whatever it did with the question.
#[test]
fn an_unattended_answer_leaves_a_block_for_now_in_place() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    let req = restore_session(&mut h, 1);
    h.end(
        req.prompt_id,
        PromptOutcome::RefuseAll {
            verdict: user(Action::Deny),
            quiet: true,
        },
    );
    let program = h.router.subscribe_as(0, true, unattended());
    for (id, outcome) in [
        PromptOutcome::ReleaseShown(user(Action::Allow)),
        PromptOutcome::AnswerShown(user(Action::Allow)),
        PromptOutcome::Rejudge {
            shown: Some(user(Action::Deny)),
        },
        PromptOutcome::RefuseAll {
            verdict: user(Action::Deny),
            quiet: false,
        },
        PromptOutcome::TimedOut(Verdict::from_policy(Action::Deny)),
    ]
    .into_iter()
    .enumerate()
    {
        h.park(10 + id as u32, conn_host(2, 10 + id as u16), firefox());
        let req = h.only_prompt();
        h.end(req.prompt_id, outcome);
        h.end(req.prompt_id, PromptOutcome::Rejudge { shown: None });
        assert_eq!(quiet_left_secs(&mut h), Some(600), "{outcome:?}");
    }
    drop(program);
    h.park(20, conn_host(2, 1), firefox());
    assert_eq!(h.verdicts().last(), Some(&(20, NfqVerdict::Drop)));
    assert!(h.prompt_rx.try_recv().is_err());
}

/// `cfc prompts --auto-allow` is not tired of questions. A quiet period for
/// one of its user's programs would hang the install it is there to answer.
#[test]
fn an_unattended_subscriber_is_asked_despite_a_quiet_period() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    miss_a_question(&mut h, 1);
    let router = h.router.clone();
    let read_only = router.subscribe_as(1000, false, unattended());
    let stranger = router.subscribe_as(1001, true, unattended());
    let attended = router.subscribe(1000, true);
    h.park(2, conn_host(2, 1), firefox());
    assert!(
        h.prompt_rx.try_recv().is_err(),
        "none of these answer for it"
    );
    drop((read_only, stranger, attended));
    let program = router.subscribe_as(0, true, unattended());
    h.park(3, conn_host(3, 1), firefox());
    let req = h.only_prompt();
    h.end(
        req.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Allow)),
    );
    drop(program);
    assert_eq!(h.verdicts().last(), Some(&(3, NfqVerdict::Accept)));
}

#[test]
fn quiet_secs_zero_switches_quiet_periods_off() {
    let mut policy = dp_deny();
    policy.quiet_secs = 0;
    let mut h = LoopHarness::new(vec![], vec![], policy);
    miss_a_question(&mut h, 1);
    miss_a_question(&mut h, 2);
    assert_eq!(h.worker().quiet.len(), 0);
}

/// "Block for now", and the end of an answer that never finished, refuse
/// everything no rule allows. Nothing sent this way can open a connection.
#[test]
fn refusing_all_never_allows_what_no_rule_allows() {
    let mut h = LoopHarness::new(vec![], vec![], dp_allow());
    let req = restore_session(&mut h, 3);
    let mut rule = exe_rule(Action::Allow, "/usr/lib/firefox/firefox");
    rule.scope.dst_net = Some("1.2.0.2/31".parse().unwrap());
    h.worker().engine.upsert_rule(rule);
    h.end(
        req.prompt_id,
        PromptOutcome::RefuseAll {
            verdict: Verdict::default_allow(),
            quiet: true,
        },
    );
    assert_eq!(
        h.verdicts(),
        vec![
            (1, NfqVerdict::Drop),
            (2, NfqVerdict::Accept),
            (3, NfqVerdict::Accept)
        ]
    );
    h.assert_nothing_waits();
}

/// The user refuses the flow on screen while a rule that allows it arrives
/// from another window: their answer stands for that flow.
#[test]
fn a_users_refusal_of_the_shown_flow_beats_a_new_allow_rule() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    let req = restore_session(&mut h, 2);
    let rule = exe_rule(Action::Allow, "/usr/lib/firefox/firefox");
    h.worker().engine.upsert_rule(rule);
    h.end(
        req.prompt_id,
        PromptOutcome::RefuseAll {
            verdict: user(Action::Deny),
            quiet: true,
        },
    );
    assert_eq!(
        h.verdicts(),
        vec![(1, NfqVerdict::Drop), (2, NfqVerdict::Accept)]
    );
}

#[test]
fn a_router_that_goes_away_leaves_nothing_waiting() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    restore_session(&mut h, 5);
    for pid in 1..=3 {
        h.park(10 + pid, conn_host(1, 1), electron(pid));
    }
    h.worker().close_verdict_channel().unwrap();
    assert_eq!(h.verdicts().len(), 8);
    assert!(h.verdicts().iter().all(|(_, v)| *v == NfqVerdict::Drop));
    h.assert_nothing_waits();
}

/// One report per question, whatever waited behind it, then one per refused
/// packet while the program is quiet.
#[test]
fn refusals_no_rule_decided_are_reported_for_the_blocked_list() {
    let mut h = LoopHarness::new(vec![], vec![], dp_deny());
    let list = crate::blocked::BlockedPrograms::default();
    let engine = h.worker().engine.clone();
    let file = |h: &mut LoopHarness| {
        let mut reports = 0;
        while let Ok(refused) = h.blocked_rx.try_recv() {
            list.file(refused);
            reports += 1;
        }
        let mut seen = list.list(crate::blocked::Viewer::All, &engine, true);
        (reports, seen.pop())
    };
    let req = restore_session(&mut h, 7);
    h.end(
        req.prompt_id,
        PromptOutcome::NoUi(Verdict::from_policy(Action::Deny)),
    );
    let (reports, entry) = file(&mut h);
    let entry = entry.unwrap();
    assert_eq!((reports, entry.refused), (1, 7));
    assert_eq!(entry.reason(), BlockedReason::NoUi);
    assert_eq!(entry.quiet_until_unix_ms, 0);
    assert_eq!(entry.targets[0].ip, "1.2.0.7");

    miss_a_question(&mut h, 20);
    h.park(21, conn_host(2, 1), firefox());
    let (reports, entry) = file(&mut h);
    let entry = entry.unwrap();
    assert_eq!((reports, entry.refused), (2, 9));
    assert_eq!(entry.reason(), BlockedReason::Unanswered);
    assert!(entry.quiet_until_unix_ms > unix_ms());

    // An answer, or a rule, is not the list's business.
    h.worker().quiet = QuietTable::default();
    h.park(22, conn_host(3, 1), firefox());
    let req = h.only_prompt();
    h.end(
        req.prompt_id,
        PromptOutcome::ReleaseShown(user(Action::Deny)),
    );
    assert_eq!(file(&mut h).0, 0);
}

// ---- A program whose file has just changed ----

/// A program built or copied a moment ago: no digest yet.
fn fresh() -> Process {
    Process {
        sha256: None,
        ..test_process(4242, "/home/u/apps/tool")
    }
}

/// The same process once its file has settled.
fn identified() -> Process {
    test_process(4242, "/home/u/apps/tool")
}

/// A worker whose packets all come from [`fresh`], which is `after` once its
/// file has settled.
fn just_changed(rules: Vec<Rule>, policy: DefaultPolicy, after: Option<Process>) -> LoopHarness {
    let mut h = LoopHarness::new(vec![], rules, policy);
    h.worker().resolver = Box::new(StubResolver::just_changed(Duration::from_secs(2), after));
    h
}

impl LoopHarness {
    fn receive(&mut self, id: u32, payload: Vec<u8>) {
        let msg = FakeMsg::new(id, payload);
        self.worker().handle_message(msg).unwrap();
    }

    /// Two seconds later.
    fn let_files_settle(&mut self) {
        let now = Instant::now();
        for held in &mut self.worker().settling {
            assert!(held.due > now && held.due <= now + Duration::from_millis(2_010));
            held.due = now;
        }
        self.worker().ask_about_settled().unwrap();
    }
}

fn pinned_allow() -> Rule {
    let mut rule = exe_rule(Action::Allow, "/home/u/apps/tool");
    rule.scope.exe_sha256 = identified().sha256;
    rule
}

#[test]
fn a_program_just_changed_is_asked_about_once_it_has_an_identity() {
    let mut h = just_changed(vec![], dp_deny(), Some(identified()));
    h.receive(1, tcp_packet(443));
    h.receive(2, tcp_packet(80));
    h.worker().ask_about_settled().unwrap();
    assert!(h.prompt_rx.try_recv().is_err(), "too early to ask");
    assert!(h.verdicts().is_empty());
    h.assert_nothing_recorded();

    h.let_files_settle();
    let req = h.only_prompt();
    assert_eq!(req.process, identified());
    assert_eq!(asking(&req).waiting_connections, 2);
    assert!(h.worker().settling.is_empty());
    h.end(
        req.prompt_id,
        PromptOutcome::RefuseAll {
            verdict: user(Action::Deny),
            quiet: true,
        },
    );
    assert_eq!(h.verdicts().len(), 2);

    // Touched again, it is still the program that was blocked for now.
    h.receive(3, tcp_packet(22));
    h.let_files_settle();
    assert_eq!(h.verdicts().last(), Some(&(3, NfqVerdict::Drop)));
    assert!(h.prompt_rx.try_recv().is_err());
    h.assert_nothing_waits();
}

/// Seen in 0.11.0: with the rule stored, a copy started right away raised a
/// prompt, and the rule let the retransmit through after "Not now".
#[test]
fn a_rule_pinned_to_the_digest_decides_for_a_file_just_copied() {
    let mut h = just_changed(vec![pinned_allow()], dp_deny(), Some(identified()));
    h.receive(1, tcp_packet(443));
    assert!(h.verdicts().is_empty());
    h.let_files_settle();
    assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Accept)]);
    assert!(h.prompt_rx.try_recv().is_err());
    assert_eq!(h.worker().engine.snapshot().rules[0].hit_count, 1);
    h.assert_nothing_waits();
}

/// Another file, or the same one with other contents, says nothing about who
/// sent the packet. A file that keeps changing does not put the question off.
#[test]
fn a_program_that_changed_again_is_asked_about_as_first_seen_and_waits_once() {
    let mut h = just_changed(vec![pinned_allow()], dp_deny(), None);
    h.receive(1, tcp_packet(443));
    h.let_files_settle();
    let req = h.only_prompt();
    assert_eq!(req.process, fresh());
    h.receive(2, tcp_packet(80));
    assert!(h.worker().settling.is_empty(), "behind the open prompt");
    assert_eq!(asking(&req).waiting_connections, 2);
    assert!(h.verdicts().is_empty());
}

#[test]
fn a_held_retransmit_takes_the_place_of_the_copy_before_it() {
    let mut h = just_changed(vec![], dp_deny(), Some(identified()));
    for id in 1..=3 {
        h.receive(id, tcp_packet(443));
    }
    for id in 11..=13 {
        h.receive(id, udp_packet(53));
    }
    let dropped = [1, 2, 11].map(|id| (id, NfqVerdict::Drop));
    assert_eq!(h.verdicts(), dropped);
    let settling = &h.worker().settling;
    let held: Vec<_> = settling.iter().map(|s| s.packet.message.id).collect();
    assert_eq!(held, [3, 12, 13]);
    h.assert_nothing_recorded();
}

/// A file changed every half second, and a datagram as often: each copy is
/// replaced before its own two seconds are over.
#[test]
fn a_replacement_takes_over_the_deadline_of_the_copy_before_it() {
    let mut h = just_changed(vec![], dp_deny(), Some(identified()));
    h.receive(1, tcp_packet(443));
    let first = h.worker().settling[0].due - Duration::from_secs(1);
    h.worker().settling[0].due = first;
    h.receive(2, tcp_packet(443));
    let held = &h.worker().settling;
    assert_eq!((held.len(), held[0].packet.message.id), (1, 2));
    assert_eq!(held[0].due, first);
}

#[test]
fn one_program_has_as_many_connections_held_as_behind_a_prompt() {
    let mut h = just_changed(vec![], dp_deny(), Some(identified()));
    let most = MAX_CONNECTIONS_PER_PROMPT as u16;
    for n in 1..=most + 1 {
        h.receive(n.into(), tcp_packet(n));
    }
    let over = u32::from(most) + 1;
    assert_eq!(h.verdicts(), vec![(over, NfqVerdict::Drop)]);
    assert_eq!(h.worker().settling.len(), MAX_CONNECTIONS_PER_PROMPT);
    h.assert_nothing_recorded();
    // A retransmit of one that waits still replaces it.
    h.receive(900, tcp_packet(1));
    assert_eq!(h.verdicts().last(), Some(&(1, NfqVerdict::Drop)));
}

#[test]
fn held_packets_count_against_the_share_of_their_uid() {
    let mut h = just_changed(vec![], dp_deny(), Some(identified()));
    let program = |pid| Process { pid, ..fresh() };
    for n in 0..MAX_PARKED_PACKETS_PER_UID {
        let pid = 100 + (n / MAX_CONNECTIONS_PER_PROMPT) as u32;
        let mut resolver = StubResolver::just_changed(Duration::from_secs(2), None);
        resolver.process = program(pid);
        h.worker().resolver = Box::new(resolver);
        h.receive(n as u32, tcp_packet(1 + n as u16));
    }
    assert!(h.verdicts().is_empty());
    // At the cap a retransmit needs no room, a new connection does.
    h.receive(9_998, tcp_packet(1));
    assert_eq!(h.verdicts(), vec![(0, NfqVerdict::Drop)]);
    h.assert_nothing_recorded();
    let mut other = StubResolver::just_changed(Duration::from_secs(2), None);
    other.process = program(99);
    h.worker().resolver = Box::new(other);
    h.receive(9_999, tcp_packet(9_999));
    assert_eq!(h.verdicts().last(), Some(&(9_999, NfqVerdict::Drop)));
    assert!(h.prompt_rx.try_recv().is_err());
    assert_eq!(h.audited().len(), 1, "recorded as any refusal over a cap");
}

/// A rule for the build before this one may be about the program until its
/// file is read. After that it is not, and local flows are never asked about.
#[test]
fn a_held_local_flow_passes_once_no_rule_is_about_it() {
    let pinned_to = |action, digest: &str| {
        let mut rule = exe_rule(action, "/home/u/apps/tool");
        rule.scope.exe_sha256 = Some(digest.repeat(32));
        rule
    };
    let run = |rule, after| {
        let mut h = just_changed(vec![rule], dp_deny(), after);
        let mut msg = FakeMsg::new(1, tcp_packet(5432));
        msg.outdev = 1;
        h.worker().handle_message(msg).unwrap();
        assert_eq!(h.worker().settling.len(), 1);
        h.let_files_settle();
        let asked = h.prompt_rx.try_recv().is_ok();
        (h.verdicts().first().map(|(_, verdict)| *verdict), asked)
    };
    let older = pinned_to(Action::Allow, "bb");
    let accepted = (Some(NfqVerdict::Accept), false);
    assert_eq!(run(older.clone(), Some(identified())), accepted);
    let refused = (Some(NfqVerdict::Drop), false);
    assert_eq!(
        run(pinned_to(Action::Deny, "aa"), Some(identified())),
        refused
    );
    assert_eq!(run(older, None), (None, true), "it may still be about it");
}

#[test]
fn a_held_packet_keeps_its_own_uid_and_the_policy_of_a_new_one() {
    let root = Process {
        uid: Some(0),
        gid: Some(0),
        ..identified()
    };
    let mut h = just_changed(vec![], dp_allow(), Some(root));
    h.receive(1, tcp_packet(443));
    h.let_files_settle();
    let req = h.only_prompt();
    assert_eq!((req.process.uid, req.process.gid), (Some(1000), Some(1000)));

    // Nobody can be asked: `no_ui_action`, as for a packet that never waited.
    let mut h = just_changed(vec![], dp_allow(), Some(identified()));
    h.receive(1, tcp_packet(443));
    h.prompt_rx.close();
    h.let_files_settle();
    assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Accept)]);

    // Paused meanwhile: a flow no rule is about passes, one that a rule may
    // be about is asked.
    let mut other = pinned_allow();
    other.scope.exe_sha256 = Some("bb".repeat(32));
    let mut h = just_changed(vec![], dp_deny(), Some(identified()));
    h.receive(1, tcp_packet(443));
    h.stats.set_paused(true);
    h.let_files_settle();
    assert_eq!(h.verdicts(), vec![(1, NfqVerdict::Accept)]);
    let mut h = just_changed(vec![other], dp_deny(), None);
    h.stats.set_paused(true);
    h.receive(1, tcp_packet(443));
    h.let_files_settle();
    h.only_prompt();
}

/// The wait ends by itself: no other packet has to arrive.
#[test]
fn the_loop_asks_when_a_wait_is_over() {
    let mut h = just_changed(vec![], dp_deny(), Some(identified()));
    let msg = FakeMsg::new(1, tcp_packet(443));
    h.worker().queue.script.push_back(Ok(msg));
    let soon = StubResolver::just_changed(Duration::from_millis(20), Some(identified()));
    h.worker().resolver = Box::new(soon);
    let done = h.start();
    let deadline = Instant::now() + Duration::from_secs(10);
    let req = loop {
        match h.prompt_rx.try_recv() {
            Ok(req) => break req,
            Err(_) => assert!(Instant::now() < deadline, "never asked"),
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    assert_eq!(req.process, identified());
    h.stop.store(true, Ordering::Relaxed);
    done.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
}
