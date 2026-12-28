//! `SetInbound` and `StatusResponse.inbound`, with a stand-in for the unit
//! and for nft.

use super::list_inbound::{has, Stub};
use super::*;
use crate::inbound::switch::first_start::OffReason;
use crate::inbound::switch::tests::{Fault, World};
use crate::inbound::writer::tests::Loaded;
use crate::reachable::tests::{listener, rule, seen, session};
use crate::reachable::{Kind, Port, Reachable, Tunnel};
use cfc_core::{Action, Protocol, Rule, SrcNet};
use cfc_proto::v1 as pb;
use cfc_proto::v1::InboundFrom::{Anywhere, LocalNetwork, Unspecified};
use Protocol::{Tcp, Udp};

/// A daemon on a machine that looks like `seen`, whose kernel filters
/// incoming connections or not.
async fn with(polkit: PolkitCheck, seen: Reachable, filters: bool) -> (FirewallService, World) {
    let (svc, world, _) = with_machine(polkit, seen, filters).await;
    (svc, world)
}

/// The same, with the machine, to change it later.
async fn with_machine(
    polkit: PolkitCheck,
    seen: Reachable,
    filters: bool,
) -> (FirewallService, World, Stub) {
    let mut svc = service_with(true, polkit);
    let machine = list_inbound::on_machine(&mut svc, seen);
    let world = World::over(
        &svc.engine,
        &svc.store,
        svc.router.clone(),
        Arc::new(machine.clone()),
        filters,
    )
    .await;
    svc.switch = Some(world.switch.clone());
    (svc, world, machine)
}

/// sshd, avahi, a web server, a game of uid 1000 and the socket of WireGuard,
/// with somebody connected to sshd.
fn computer() -> Reachable {
    let mut web = listener(
        Kind::Programs,
        33,
        "/usr/bin/httpd",
        &[(Tcp, 80), (Tcp, 443)],
    );
    web.programs[0].service = Some("httpd.service".into());
    let mut game = listener(
        Kind::Programs,
        1000,
        "/home/u/game",
        &[(Tcp, 8000), (Udp, 8001)],
    );
    game.programs[0].sha256 = Some("ab".repeat(32));
    let mut seen = seen(vec![
        listener(Kind::Programs, 0, "/usr/bin/sshd", &[(Tcp, 22)]),
        listener(Kind::Programs, 978, "/usr/bin/avahi", &[(Udp, 5353)]),
        web,
        game,
        listener(Kind::Kernel, 0, "", &[(Udp, 51820)]),
    ]);
    seen.sessions = vec![session("203.0.113.9", 22, 0)];
    seen
}

/// The entry with this port, as `who` has it on screen.
async fn entry_of(svc: &FirewallService, who: PeerId, port: u32) -> pb::InboundListener {
    let listed = svc.list_inbound(request(ListInboundRequest {}, who)).await;
    let listed = listed.unwrap().into_inner().listeners;
    let on_port = |l: &pb::InboundListener| l.ports.iter().any(|p| p.port == port);
    listed.into_iter().find(on_port).expect("listed")
}

async fn keep(
    svc: &FirewallService,
    who: PeerId,
    ports: &[(u32, pb::InboundFrom)],
) -> Vec<pb::KeepOpen> {
    let mut kept = Vec::new();
    for (port, from) in ports {
        let entry = entry_of(svc, who, *port).await;
        kept.push(cfc_client::incoming::keep(&entry, *from));
    }
    kept
}

async fn set(
    svc: &FirewallService,
    who: PeerId,
    req: SetInboundRequest,
) -> Result<SetInboundResponse, Status> {
    svc.set_inbound(request(req, who))
        .await
        .map(Response::into_inner)
}

fn on(keep: Vec<pb::KeepOpen>, accept: &[&str]) -> SetInboundRequest {
    SetInboundRequest {
        on: true,
        keep,
        accept_loss: accept.iter().map(|id| id.to_string()).collect(),
        shown_tcp_ports: Vec::new(),
    }
}

async fn status(svc: &FirewallService) -> pb::InboundStatus {
    let status = svc.get_status(request(StatusRequest {}, OFFICIAL)).await;
    status
        .unwrap()
        .into_inner()
        .inbound
        .expect("a daemon that filters")
}

/// Name, program, uid, port and source of a rule.
type Summary = (
    String,
    Option<String>,
    Option<u32>,
    Option<u16>,
    Option<SrcNet>,
);

/// Each rule, sorted by name.
fn rules(svc: &FirewallService) -> Vec<Summary> {
    let rules = svc.engine.snapshot().rules.into_iter();
    let mut rules: Vec<_> = rules
        .map(|Rule { name, scope, .. }| {
            let exe = scope.exe_path.map(|exe| exe.to_string_lossy().into_owned());
            (name, exe, scope.uid, scope.dst_port, scope.src_net)
        })
        .collect();
    rules.sort_by(|a, b| a.0.cmp(&b.0));
    rules
}

static ASKED: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

/// One password for the switch and every rule in it, and one for Off.
fn polkit_counts(
    _: PeerId,
    action: &'static str,
) -> futures::future::BoxFuture<'static, Result<(), String>> {
    ASKED.lock().push(action);
    Box::pin(async { Ok(()) })
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_kept_gets_the_rule_of_its_button() {
    let (svc, _world) = with(polkit_counts, computer(), false).await;
    let kept = [
        (22, Anywhere),
        (5353, LocalNetwork),
        (80, LocalNetwork),
        (8000, LocalNetwork),
        (51820, Anywhere),
    ];
    let kept = keep(&svc, OFFICIAL, &kept).await;
    let reply = set(&svc, OFFICIAL, on(kept, &[])).await.unwrap();
    assert!(reply.losses.is_empty());
    assert_eq!(reply.rule_ids.len(), 6);
    let state = reply.inbound.unwrap();
    assert!(state.state() == pb::InboundState::On && state.on_at_boot);
    let by_port = |name: &str, port, from| (name.to_string(), None, None, Some(port), from);
    let expected = [
        by_port("button-in-tcp-443", 443, Some(SrcNet::Local)),
        by_port("button-in-tcp-80", 80, Some(SrcNet::Local)),
        by_port("button-in-udp-51820", 51820, None),
        by_port("inbound-mdns", 5353, Some(SrcNet::Local)),
        by_port("inbound-ssh-22", 22, None),
        (
            "incoming game".into(),
            Some("/home/u/game".into()),
            Some(1000),
            None,
            Some(SrcNet::Local),
        ),
    ];
    assert_eq!(rules(&svc), expected);
    // Its user can change the file, so the rule is for this one.
    let of_game = svc.engine.snapshot().rules.into_iter();
    let digests: Vec<_> = of_game.filter_map(|r| r.scope.exe_sha256).collect();
    assert_eq!(digests, ["ab".repeat(32)]);
    let reply = set(&svc, OFFICIAL, SetInboundRequest::default())
        .await
        .unwrap();
    let state = reply.inbound.unwrap();
    assert!(state.state() == pb::InboundState::Off && !state.on_at_boot);
    assert_eq!(*ASKED.lock(), [crate::polkit::INBOUND; 2]);
    assert_eq!(rules(&svc).len(), 6, "the rules stay");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_loss_nobody_accepted_is_listed_and_changes_nothing() {
    let mut machine = computer();
    machine.tunnels = vec![Tunnel {
        name: "wg0".into(),
        ports: vec![(Udp, 51820)],
        ..Tunnel::default()
    }];
    let (svc, _world) = with(polkit_allows, machine, false).await;
    let reply = set(&svc, ROOT, on(vec![], &["tunnel-wg0"])).await.unwrap();
    let losses: Vec<_> = reply
        .losses
        .iter()
        .map(|l| (&*l.id, l.port, l.sessions))
        .collect();
    assert_eq!(losses, [("ssh-22", 22, 1)]);
    let not_found = crate::reachable::Loss {
        kind: crate::reachable::LossKind::SshNotFound,
        sessions: 0,
    };
    let not_found = crate::ipc::list_inbound::loss_to_pb(&not_found);
    assert_eq!(not_found.kind(), pb::InboundLossKind::SshPort);
    assert_eq!((&*not_found.id, not_found.port), ("ssh-unknown", 0));
    assert_eq!(reply.inbound.unwrap().state(), pb::InboundState::Off);
    assert!(reply.rule_ids.is_empty() && rules(&svc).is_empty());
    let both = on(vec![], &["tunnel-wg0", "ssh-22"]);
    let reply = set(&svc, ROOT, both).await.unwrap();
    assert!(reply.losses.is_empty());
    assert_eq!(reply.inbound.unwrap().state(), pb::InboundState::On);
}

/// The list is read, sshd starts, and the switch is turned within the two
/// seconds in which the daemon gives the same list again.
#[tokio::test(flavor = "multi_thread")]
async fn sshd_started_after_the_list_is_named_and_is_in_the_next_one() {
    let mut now = computer();
    now.sessions.clear();
    let mut before = now.clone();
    before.listeners.remove(0);
    before.ssh = Default::default();
    let (svc, _world, machine) = with_machine(polkit_allows, before, false).await;
    let list = || async {
        let listed = svc.list_inbound(request(ListInboundRequest {}, OFFICIAL));
        listed.await.unwrap().into_inner()
    };
    let shown = |list: &ListInboundResponse| cfc_client::incoming::shown_tcp_ports(list);
    let first = list().await;
    assert_eq!(shown(&first), [80, 443, 8000]);
    assert!(status(&svc).await.ssh_ports_without_rule.is_empty());
    let closes = async |rule: Rule| {
        has(&svc, &rule);
        let id = rule.id.to_string();
        let reply = svc.delete_rule(request(DeleteRuleRequest { id }, ROOT));
        reply.await.unwrap().into_inner().note
    };
    assert_eq!(closes(ssh_rule(22)).await, "", "no sshd yet");
    machine.0.lock().seen = Some(now);
    let mut req = on(vec![], &[]);
    req.shown_tcp_ports = shown(&first);
    let reply = set(&svc, OFFICIAL, req).await.unwrap();
    let lost: Vec<_> = reply.losses.iter().map(|l| (l.port, l.sessions)).collect();
    assert_eq!(lost, [(22, 0)]);
    let state = reply.inbound.unwrap();
    assert_eq!(state.state(), pb::InboundState::Off);
    // Nothing the daemon keeps for a while is from before.
    assert_eq!(state.ssh_ports_without_rule, [22]);
    assert_eq!(closes(ssh_rule(22)).await, LEFT_OUT);
    let second = list().await;
    assert_eq!(shown(&second), [22, 80, 443, 8000]);
    // Who has seen it may close it.
    let mut req = on(vec![], &[]);
    req.shown_tcp_ports = shown(&second);
    let reply = set(&svc, OFFICIAL, req).await.unwrap();
    assert!(reply.losses.is_empty());
    assert_eq!(reply.inbound.unwrap().state(), pb::InboundState::On);
}

/// Each before anybody types a password.
#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_request_costs_no_password() {
    let (svc, _world) = with(polkit_must_not_be_asked, computer(), false).await;
    let ssh = keep(&svc, OFFICIAL, &[(22, Anywhere)]).await;
    let twice = [ssh.clone(), ssh.clone()].concat();
    let off = SetInboundRequest {
        keep: ssh,
        ..Default::default()
    };
    let nobody = keep(&svc, OFFICIAL, &[(22, Unspecified)]).await;
    for req in [on(twice, &[]), on(nobody, &[]), off] {
        let status = set(&svc, OFFICIAL, req).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument, "{status:?}");
    }
    // And one from a program that may not ask at all.
    let status = set(&svc, peer(1000, GROUP_GID, 5), on(vec![], &[])).await;
    assert_eq!(status.unwrap_err().code(), tonic::Code::PermissionDenied);
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_switched_without_the_password() {
    let (svc, _world) = with(polkit_denies, computer(), true).await;
    for req in [on(vec![], &["ssh-22"]), SetInboundRequest::default()] {
        let status = set(&svc, OFFICIAL, req).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::PermissionDenied);
        assert!(status.message().contains(crate::polkit::INBOUND));
    }
    assert_eq!(state(&svc).await, pb::InboundState::On);
}

async fn state(svc: &FirewallService) -> pb::InboundState {
    status(svc).await.state()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_that_is_out_of_date_switches_nothing() {
    let (svc, world, machine) = with_machine(polkit_allows, computer(), false).await;
    let refused = |reply: Result<SetInboundResponse, Status>, says: &str| {
        let status = reply.unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(status.message().contains(says), "{status:?}");
    };
    let accept = &["ssh-22"];
    let game = keep(&svc, OFFICIAL, &[(8000, LocalNetwork)]).await;
    // The program listens on another port by now.
    let mut moved = computer();
    moved.listeners[3].ports[0].1 = 8002;
    machine.0.lock().seen = Some(moved);
    let reply = set(&svc, OFFICIAL, on(game.clone(), accept)).await;
    refused(reply, "look at the list again");
    let mut half = computer();
    half.problems = vec!["the open connections could not be read".into()];
    machine.0.lock().seen = Some(half);
    refused(
        set(&svc, OFFICIAL, on(game, accept)).await,
        "could not be read",
    );
    assert!(rules(&svc).is_empty());
    assert_eq!(world.bench.fake.lock().loaded, Loaded::Missing);
}

/// A server that has a port of its own for each question it asks. Between the
/// list and the password it closed one and opened two, and rules for those two
/// were stored, for everybody and for good.
#[tokio::test(flavor = "multi_thread")]
async fn a_port_nobody_has_seen_gets_no_rule() {
    let dns = |ports: &[Port]| {
        let mut server = listener(Kind::Programs, 980, "/usr/bin/named", ports);
        server.programs[0].service = Some("named.service".into());
        let mut wireguard: Vec<_> = ports
            .iter()
            .filter(|port| port.1 > 50_000)
            .map(|port| listener(Kind::Kernel, 0, "", &[*port]))
            .collect();
        let mut seen = computer();
        seen.listeners.truncate(1);
        seen.listeners.push(server);
        seen.listeners.append(&mut wireguard);
        seen
    };
    let shown = [(Udp, 53), (Udp, 41_000), (Udp, 41_001), (Udp, 51_820)];
    let (svc, _world, machine) = with_machine(polkit_allows, dns(&shown), false).await;
    let accept = &["ssh-22"];
    let kept = keep(&svc, ROOT, &[(53, Anywhere)]).await;
    let of_the_kernel = async |svc: &FirewallService| {
        let listed = svc.list_inbound(request(ListInboundRequest {}, ROOT)).await;
        let listed = listed.unwrap().into_inner().listeners;
        let nameless = listed.iter().find(|l| l.owner() == pb::ListenerOwner::None);
        cfc_client::incoming::keep(nameless.expect("listed"), Anywhere)
    };
    let kernel = of_the_kernel(&svc).await;
    let now = [(Udp, 53), (Udp, 41_001), (Udp, 52_222), (Udp, 53_333)];
    machine.0.lock().seen = Some(dns(&now));
    // The one that was shown is gone.
    let status = set(&svc, ROOT, on(vec![kernel.clone()], accept)).await;
    let status = status.unwrap_err();
    assert!(status.message().contains("look at the list again"));
    assert!(rules(&svc).is_empty());
    set(&svc, ROOT, on(kept.clone(), accept)).await.unwrap();
    let ports = |svc| -> Vec<_> { rules(svc).into_iter().filter_map(|r| r.3).collect() };
    assert_eq!(ports(&svc), [41_001, 53]);

    let (svc, _world, machine) = with_machine(polkit_allows, dns(&shown), false).await;
    let kernel = of_the_kernel(&svc).await;
    let more = [(Udp, 53), (Udp, 51_820), (Udp, 52_222)];
    machine.0.lock().seen = Some(dns(&more));
    set(&svc, ROOT, on(vec![kernel], accept)).await.unwrap();
    assert_eq!(ports(&svc), [51_820]);
    // From a client that does not say what it has shown.
    let (svc, _world, _) = with_machine(polkit_allows, dns(&shown), false).await;
    let mut kept = keep(&svc, ROOT, &[(53, Anywhere)]).await;
    kept[0].ports.clear();
    set(&svc, ROOT, on(kept, accept)).await.unwrap();
    assert_eq!(ports(&svc), [53]);
}

/// The list said "one rule for this program", and its file changed before the
/// switch: rules for its ports opened them to every program.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_can_no_more_be_named_is_not_kept_by_its_ports() {
    let (svc, _world, machine) = with_machine(polkit_allows, computer(), false).await;
    let kept = keep(&svc, OFFICIAL, &[(8000, Anywhere)]).await;
    let mut changed = computer();
    changed.listeners[3].programs[0].sha256 = None;
    machine.0.lock().seen = Some(changed);
    let status = set(&svc, OFFICIAL, on(kept, &["ssh-22"]))
        .await
        .unwrap_err();
    assert!(status.message().contains("look at the list again"));
    assert!(rules(&svc).is_empty());
}

/// A rule for an hour, and one for the program sshd. The list called both
/// "anywhere", so the clients kept nothing, and SSH closed later or stopped the
/// switch.
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_that_does_not_last_is_told_and_can_be_kept() {
    let hour = Rule {
        duration: cfc_core::Duration::Seconds(3600),
        ..ssh_rule(22)
    };
    let of_sshd = rule(Action::Allow, |scope| {
        scope.exe_path = Some("/usr/bin/sshd".into());
        scope.uid = Some(0);
        scope.src_net = Some(SrcNet::Any);
    });
    let of_wireguard = Rule {
        duration: cfc_core::Duration::UntilRestart,
        ..rule(Action::Allow, |scope| {
            scope.protocol = Some(Udp);
            scope.dst_port = Some(51_820);
        })
    };
    let of_game = rule(Action::Allow, |scope| {
        scope.exe_path = Some("/home/u/game".into());
        scope.uid = Some(1000);
        scope.src_net = Some(SrcNet::Local);
    });
    let mut machine = computer();
    for listener in &mut machine.listeners {
        for program in &mut listener.programs {
            program.uid = Some(listener.uid);
        }
    }
    machine.ssh.programs = [(22, machine.listeners[0].programs.clone())].into();
    machine.tunnels = vec![Tunnel {
        name: "wg0".into(),
        ports: vec![(Udp, 51_820)],
        ..Tunnel::default()
    }];
    // For a program that is no way in, its rule need not outlive the daemon.
    let game_for_now = Rule {
        duration: cfc_core::Duration::Seconds(3600),
        ..of_game.clone()
    };
    for (ssh, of_game, game_ends) in [(hour, of_game, false), (of_sshd, game_for_now, true)] {
        let (svc, _world) = with(polkit_allows, machine.clone(), false).await;
        for rule in [&ssh, &of_wireguard, &of_game] {
            has(&svc, rule);
        }
        let mut kept = Vec::new();
        for (port, from, for_now) in [
            (22, Anywhere, true),
            (51_820, Anywhere, true),
            (8000, LocalNetwork, game_ends),
            (80, Unspecified, false),
        ] {
            let entry = entry_of(&svc, OFFICIAL, port).await;
            let found = (entry.allowed_from(), entry.allowed_for_now);
            assert_eq!(found, (from, for_now), "{port}");
            if for_now {
                kept.push(cfc_client::incoming::keep(&entry, from));
            }
        }
        let reply = set(&svc, OFFICIAL, on(vec![], &[])).await.unwrap();
        let lost: Vec<_> = reply.losses.iter().map(|l| &*l.id).collect();
        assert_eq!(lost, ["ssh-22", "tunnel-wg0"]);
        let reply = set(&svc, OFFICIAL, on(kept, &[])).await.unwrap();
        assert!(reply.losses.is_empty());
        for port in [22, 51_820] {
            let entry = entry_of(&svc, OFFICIAL, port).await;
            assert_eq!(
                (entry.allowed_from(), entry.allowed_for_now),
                (Anywhere, false)
            );
        }
        assert!(status(&svc).await.ssh_ports_unprotected.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_step_that_fails_is_an_error_with_its_reason() {
    let (svc, world) = with(polkit_allows, computer(), false).await;
    world.unit.lock().faults.insert("enable", Fault::Refuses);
    let kept = keep(&svc, ROOT, &[(22, Anywhere)]).await;
    let status = set(&svc, ROOT, on(kept, &[])).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::Internal);
    assert!(status.message().contains("systemctl enable failed"));
    assert!(rules(&svc).is_empty());
    assert_eq!(state(&svc).await, pb::InboundState::Off);
}

/// The user must not read that everything gets in while the kernel drops it,
/// nor that nothing is filtered when the next boot does.
#[tokio::test(flavor = "multi_thread")]
async fn an_off_that_did_not_do_all_of_it_is_an_error() {
    let off = SetInboundRequest::default;
    let (svc, world) = with(polkit_allows, computer(), true).await;
    world.unit.lock().faults.insert("disable", Fault::Refuses);
    world.unit.lock().stuck = true;
    let error = set(&svc, ROOT, off()).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::Internal);
    assert!(error.message().contains("could not be deleted"), "{error}");
    assert_eq!(state(&svc).await, pb::InboundState::On);

    world.unit.lock().stuck = false;
    let error = set(&svc, ROOT, off()).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::Internal);
    let said = "nothing is filtered now, but incoming connections may be filtered again";
    assert!(error.message().starts_with(said), "{error}");
    let status = status(&svc).await;
    assert!(status.state() == pb::InboundState::Off && status.on_at_boot);
}

/// tonic drops the call when its client goes away.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_hangs_up_leaves_a_whole_switch() {
    let (svc, world) = with(polkit_allows, computer(), false).await;
    let kept = keep(&svc, ROOT, &[(22, Anywhere)]).await;
    let hold = world.hold_the_next_load();
    let call = {
        let svc = svc.clone();
        tokio::spawn(async move { set(&svc, ROOT, on(kept, &[])).await })
    };
    world.is_loading().await;
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    drop(hold);
    let done = |_: &crate::inbound::writer::tests::Bench| world.unit.lock().enabled;
    world.bench.wait_for("the unit to be enabled", done).await;
    assert_eq!(rules(&svc).len(), 1);
    assert_eq!(state(&svc).await, pb::InboundState::On);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_status_is_what_the_kernel_says_now() {
    let mut machine = computer();
    machine.ssh.ports = [22, 2222].into();
    machine.ssh.suspected = [2200].into();
    let (svc, world) = with(polkit_allows, machine, true).await;
    let ssh = |port, from: Option<&str>, uid| {
        rule(Action::Allow, |scope| {
            scope.protocol = Some(Tcp);
            scope.dst_port = Some(port);
            scope.src_net = from.map(|from| from.parse().unwrap());
            scope.uid = uid;
        })
    };
    // The second needs a daemon that runs, and the third has none.
    has(&svc, &ssh(22, None, None));
    has(&svc, &ssh(2222, Some("any"), Some(0)));
    world.unit.lock().ruleset = r#"{"nftables": [{"chain": {"family": "inet",
        "table": "firewalld", "name": "i", "hook": "input", "policy": "drop"}}]}"#
        .into();
    world.bench.quiet().await;
    world.bench.fake.lock().open_excess = 7;
    let found = status(&svc).await;
    let expected = pb::InboundStatus {
        state: pb::InboundState::On as i32,
        on_at_boot: true,
        can_ask: false,
        cannot_ask_reason: "the daemon is still starting".into(),
        unmatched_action: pb::Action::Deny as i32,
        blocked: 0,
        kernel_filter: true,
        closed_ports_refused: 12,
        over_budget_refused: 3,
        accepted_unrecorded: 7,
        other_input_filters: vec!["firewalld".into()],
        ssh_ports_without_rule: vec![2200],
        ssh_ports_unprotected: vec![2222],
        off_reason: 0,
        off_detail: String::new(),
    };
    assert_eq!(found, expected);

    // A change of the rules is not ten seconds behind.
    has(&svc, &ssh(2200, None, None));
    let found = status(&svc).await;
    assert!(found.ssh_ports_without_rule.is_empty());
    assert_eq!(found.ssh_ports_unprotected, [2222]);

    // A queue nobody reads, then nothing at all, then no answer. Each after
    // the last one was used up, which a change of the rules does as well. It
    // also has the writer repair the table, so nft takes nothing from it.
    world.bench.refuse(true);
    let mut found = Vec::new();
    for loaded in [Loaded::Shipped(7), Loaded::Missing] {
        world.bench.fake.lock().loaded = loaded;
        has(&svc, &ssh(1, None, None));
        found.push(state(&svc).await);
    }
    world.bench.fake.lock().deaf = true;
    has(&svc, &ssh(1, None, None));
    found.push(state(&svc).await);
    use pb::InboundState::{DropsAll, Off, Unknown};
    assert_eq!(found, [DropsAll, Off, Unknown]);
}

/// SSH from the local network, on a card whose network a VPN has a part of:
/// the kernel cannot tell the two apart, and lets nobody of it in alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_port_that_closes_with_the_daemon_for_a_part_is_named() {
    let (svc, world) = with(polkit_allows, computer(), true).await;
    let mut local = ssh_rule(22);
    local.scope.src_net = Some(SrcNet::Local);
    let unprotected = async || {
        has(&svc, &local);
        status(&svc).await.ssh_ports_unprotected
    };
    let ula = "fd00:1::/64".parse().unwrap();
    world.bench.host.lock().networks.push(ula);
    assert!(unprotected().await.is_empty());
    // The other one stays open.
    let shared = world.bench.host.lock().networks[0];
    world.bench.host.lock().shared = vec![shared];
    assert_eq!(unprotected().await, [22]);
}

/// Refused incoming connections that need the user are counted apart.
#[tokio::test(flavor = "multi_thread")]
async fn blocked_programs_are_counted_by_direction() {
    let (svc, _world) = with(polkit_allows, computer(), true).await;
    incoming::entry(
        &svc,
        crate::blocked::tests::tool(1000, 1),
        (Tcp, 8000),
        true,
    );
    let reply = svc.get_status(request(StatusRequest {}, OFFICIAL)).await;
    let reply = reply.unwrap().into_inner();
    assert_eq!(
        (reply.blocked_programs, reply.inbound.unwrap().blocked),
        (0, 1)
    );
}

/// A daemon under `--dry-run`: it says nothing about incoming connections, and
/// asks for no password.
#[tokio::test]
async fn a_daemon_that_filters_nothing_has_no_switch() {
    let svc = service_with(true, polkit_must_not_be_asked);
    let status = set(&svc, OFFICIAL, on(vec![], &[])).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    let status = svc.get_status(request(StatusRequest {}, OFFICIAL)).await;
    assert_eq!(status.unwrap().into_inner().inbound, None);
}

/// The app shows it beside "off", and never beside "on": the unit can be
/// loaded without the daemon.
#[tokio::test(flavor = "multi_thread")]
async fn the_status_says_why_the_installation_left_it_off() {
    use pb::InboundOffReason::{BootNotFinished, Failed, SshPortUnknown, Tunnel};
    let (svc, world) = with(polkit_allows, computer(), false).await;
    let expected = [
        (OffReason::SshPortUnknown, SshPortUnknown, ""),
        (OffReason::Tunnel("wg0".into()), Tunnel, "wg0"),
        (OffReason::BootNotFinished, BootNotFinished, ""),
        (OffReason::Failed("no luck".into()), Failed, "no luck"),
    ];
    for (reason, shown, detail) in expected {
        world.switch.settle(Some(reason)).await;
        let status = status(&svc).await;
        assert_eq!((status.off_reason(), &*status.off_detail), (shown, detail));
    }
    world.bench.load_the_shipped_file();
    has(&svc, &ssh_rule(22));
    let found = status(&svc).await;
    assert_eq!(found.state(), pb::InboundState::On);
    assert_eq!((found.off_reason, &*found.off_detail), (0, ""));
}

/// Opens the port to everyone.
fn ssh_rule(port: u16) -> Rule {
    Rule {
        name: format!("ssh {port}"),
        ..rule(Action::Allow, |scope| {
            scope.protocol = Some(Tcp);
            scope.dst_port = Some(port);
        })
    }
}

async fn note_of_upsert(svc: &FirewallService, rule: RuleInfo) -> String {
    let req = UpsertRuleRequest { rule: Some(rule) };
    let reply = svc.upsert_rule(request(req, ROOT)).await;
    reply.unwrap().into_inner().note
}

const LEFT_OUT: &str = "sshd listens on port 22 and no rule lets it in";

/// Each way to change a rule. The session of whoever does it goes on, so the
/// reply is the only one to tell them.
#[tokio::test(flavor = "multi_thread")]
async fn the_reply_says_that_sshd_has_no_rule_any_more() {
    let mut machine = computer();
    machine.ssh.ports = [22, 2222].into();
    let (svc, _world) = with(polkit_allows, machine, true).await;
    // Nobody lets 2222 in, before and after, and nobody hears of it here.
    let (ssh, web) = (ssh_rule(22), ssh_rule(8080));
    let with_both = || {
        has(&svc, &ssh);
        has(&svc, &web);
    };
    let delete = async |rule: &Rule| {
        let id = rule.id.to_string();
        let reply = svc.delete_rule(request(DeleteRuleRequest { id }, ROOT));
        reply.await.unwrap().into_inner().note
    };
    with_both();
    assert_eq!(delete(&web).await, "");
    assert_eq!(delete(&ssh).await, LEFT_OUT);

    with_both();
    let mut off = convert::rule_to_pb(&ssh);
    off.enabled = false;
    assert_eq!(note_of_upsert(&svc, off).await, LEFT_OUT);

    with_both();
    let import = ApplyRulesRequest {
        rules: vec![convert::rule_to_pb(&web)],
        replace: true,
    };
    let reply = svc.apply_rules(request(import, ROOT)).await.unwrap();
    assert_eq!(reply.into_inner().note, LEFT_OUT);
}

/// Nobody walks through /proc for a rule about outgoing connections, and a
/// search that fails is not "all is well".
#[tokio::test(flavor = "multi_thread")]
async fn the_ports_of_ssh_are_looked_for_when_an_incoming_rule_changes() {
    let (mut svc, _world, machine) = with_machine(polkit_allows, computer(), true).await;
    machine.0.lock().fails = true;
    let ssh = ssh_rule(22);
    let outbound = Rule {
        scope: cfc_core::RuleScope {
            direction: Some(cfc_core::Direction::Outbound),
            ..ssh.scope.clone()
        },
        ..ssh_rule(1)
    };
    let note = async |svc: &FirewallService, rule: &Rule| {
        note_of_upsert(svc, convert::rule_to_pb(rule)).await
    };
    assert_eq!(note(&svc, &outbound).await, "");
    // Nor for one that can only let more in.
    assert_eq!(note(&svc, &ssh).await, "");
    let refusal = Rule {
        action: Action::Deny,
        ..ssh_rule(23)
    };
    let unchecked = "whether a rule still lets sshd in could not be checked";
    assert_eq!(note(&svc, &refusal).await, unchecked);
    let narrower = Rule {
        scope: cfc_core::RuleScope {
            src_net: Some(SrcNet::Local),
            ..ssh.scope.clone()
        },
        ..ssh.clone()
    };
    assert_eq!(note(&svc, &narrower).await, unchecked);
    // A daemon under `--dry-run` closes nothing.
    svc.switch = None;
    assert_eq!(note(&svc, &refusal).await, "");
}

/// Whoever is connected over the internet or through a VPN heard nothing when
/// their own change shut them out: some rule still let somebody in.
#[tokio::test(flavor = "multi_thread")]
async fn the_reply_says_whom_a_change_shuts_out() {
    let vpn = Rule {
        name: "vpn".into(),
        ..rule(Action::Allow, |scope| {
            scope.protocol = Some(Udp);
            scope.dst_port = Some(51820);
        })
    };
    let from = |net: &str| {
        let mut rule = ssh_rule(22);
        rule.scope.src_net = Some(net.parse().unwrap());
        rule
    };
    let through_vpn = |svc: &FirewallService, machine: &Stub| {
        has(svc, &vpn);
        let mut seen = computer();
        seen.tunnels = vec![Tunnel {
            name: "wg0".into(),
            ports: vec![(Udp, 51820)],
            ..Tunnel::default()
        }];
        machine.0.lock().seen = Some(seen);
    };
    let refused = |net: &str| Rule {
        action: Action::Deny,
        ..from(net)
    };
    const SHUT_OUT: &str = "1 open SSH session on port 22 could not connect again";
    const NO_IPV4: &str =
        "SSH on port 22 is closed to IPv4 addresses that no narrower rule lets in";
    const NO_VPN: &str =
        "SSH through wg0 may be lost: the rules do not open its port any more, or \
                          SSH to its addresses";
    for filters in [true, false] {
        // To the local network, to an office, and to a mistyped network.
        for net in ["local", "10.0.0.0/8", "203.0.114.0/24"] {
            let (svc, _world) = with(polkit_allows, computer(), filters).await;
            let ssh = ssh_rule(22);
            has(&svc, &ssh);
            let narrower = Rule {
                id: ssh.id,
                ..from(net)
            };
            let note = note_of_upsert(&svc, convert::rule_to_pb(&narrower)).await;
            assert_eq!(note, if filters { SHUT_OUT } else { "" }, "{net}");
        }
        for (refused, expected) in [
            (refused("0.0.0.0/0"), format!("{SHUT_OUT}; {NO_IPV4}")),
            (refused("203.0.113.0/24"), SHUT_OUT.into()),
            (refused("203.0.114.0/24"), String::new()),
        ] {
            let (svc, _world) = with(polkit_allows, computer(), filters).await;
            has(&svc, &ssh_rule(22));
            let note = note_of_upsert(&svc, convert::rule_to_pb(&refused)).await;
            assert_eq!(note, if filters { &*expected } else { "" }, "{refused:?}");
        }
        // The port that carries the VPN, and SSH for whoever comes out of it.
        let (svc, _world, machine) = with_machine(polkit_allows, computer(), filters).await;
        let ssh = ssh_rule(22);
        has(&svc, &ssh);
        through_vpn(&svc, &machine);
        let id = vpn.id.to_string();
        let reply = svc.delete_rule(request(DeleteRuleRequest { id }, ROOT));
        let note = reply.await.unwrap().into_inner().note;
        assert_eq!(note, if filters { NO_VPN } else { "" });
        through_vpn(&svc, &machine);
        let narrower = Rule {
            id: ssh.id,
            ..from("local")
        };
        let note = note_of_upsert(&svc, convert::rule_to_pb(&narrower)).await;
        let both = format!("{SHUT_OUT}; {NO_VPN}");
        assert_eq!(note, if filters { &*both } else { "" });
    }
}

/// The port of OpenVPN on `tun0` is not known, nor is that of IPsec: the VPN was
/// a loss before the change and after it, and the reply said nothing when the
/// rule that carried it went.
#[tokio::test(flavor = "multi_thread")]
async fn the_reply_names_a_vpn_whose_port_is_not_known() {
    let from = |net: &str, change: fn(&mut cfc_core::RuleScope)| {
        rule(Action::Allow, |scope| {
            scope.src_net = Some(net.parse().unwrap());
            change(scope);
        })
    };
    let openvpn = from("any", |scope| {
        scope.protocol = Some(Udp);
        scope.dst_port = Some(1194);
    });
    // With all it sends, ESP among it.
    let office = from("198.51.100.7/32", |_| {});
    let wireguard = from("198.51.100.0/24", |scope| {
        scope.protocol = Some(Udp);
        scope.dst_port = Some(51820);
    });
    let refusal = rule(Action::Deny, |scope| {
        scope.protocol = Some(Udp);
        scope.dst_port = Some(1194);
    });
    let note =
        |name: &str| format!("SSH through {name} may be lost if this closes what carries it");
    let ssh = ssh_rule(22);
    let tun0 = ("tun0", vec![]);
    // Open to an office only, so it was a loss as well.
    let wg0 = ("wg0", vec![(Udp, 51820)]);
    let cases = [
        (&tun0, true, &openvpn, note("tun0")),
        (&tun0, true, &office, note("tun0")),
        // Somebody is connected, and not through it.
        (&tun0, false, &openvpn, String::new()),
        // SSH is spoken of for itself.
        (
            &tun0,
            true,
            &ssh,
            "1 open SSH session on port 22 could not connect again".into(),
        ),
        (&wg0, true, &wireguard, note("wg0")),
        (&wg0, true, &openvpn, String::new()),
    ];
    for ((name, ports), through_it, deleted, expected) in cases {
        for filters in [true, false] {
            let mut seen = computer();
            seen.tunnels = vec![Tunnel {
                name: name.to_string(),
                ports: ports.clone(),
                ..Tunnel::default()
            }];
            seen.sessions[0].tunnel = through_it.then(|| name.to_string());
            let (svc, _world) = with(polkit_allows, seen, filters).await;
            for rule in [&ssh, &openvpn, &office, &wireguard] {
                has(&svc, rule);
            }
            let id = deleted.id.to_string();
            let reply = svc.delete_rule(request(DeleteRuleRequest { id }, ROOT));
            let said = reply.await.unwrap().into_inner().note;
            assert_eq!(
                said,
                if filters { &*expected } else { "" },
                "{name} {deleted:?}"
            );
            if deleted.id == office.id {
                // TCP is left, which carries no IPsec.
                has(&svc, &office);
                let mut tcp = office.clone();
                tcp.scope.protocol = Some(Tcp);
                let said = note_of_upsert(&svc, convert::rule_to_pb(&tcp)).await;
                assert_eq!(said, if filters { &*expected } else { "" }, "narrowed");
            }
            if deleted.id == openvpn.id {
                has(&svc, &openvpn);
                let said = note_of_upsert(&svc, convert::rule_to_pb(&refusal)).await;
                assert_eq!(said, if filters { &*expected } else { "" }, "refused");
            }
        }
    }
}
