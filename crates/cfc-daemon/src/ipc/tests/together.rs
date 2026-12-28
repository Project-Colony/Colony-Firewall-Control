//! The clients' own library against this service, over a socket, with a
//! stand-in for the unit, for nft and for what listens. The other tests here
//! call the service by hand, and those of the clients talk to a stand-in for
//! the daemon: neither notices when the two read one field differently.

use super::list_inbound::{has, on_machine, Stub};
use super::*;
use crate::blocked::tests::{call, service as system_service, tool, unasked};
use crate::inbound::switch::tests::{Fault, World};
use crate::nfqueue::InboundSide;
use crate::reachable::tests::{listener, rule, seen, session};
use crate::reachable::{Kind, Reachable};
use cfc_client::incoming::{
    blocked_programs, filters, is_by_port, is_entry_by_port, is_to_last, keep, proposed,
};
use cfc_client::{Client, ClientError};
use cfc_core::Protocol::{Tcp, Udp};
use cfc_proto::v1::{self as pb, InboundFrom, InboundState};

const LAN: &str = "192.168.1.20";
const STRANGER: &str = "203.0.113.9";

/// This process, which the service takes for the installed app.
fn me() -> u32 {
    nix::unistd::geteuid().as_raw()
}

struct Together {
    svc: FirewallService,
    world: World,
    machine: Stub,
    /// Where the packet worker for incoming connections raises questions, and
    /// where it hears the answers.
    questions: PromptTx,
    worker: std::sync::mpsc::Receiver<RouterMessage>,
    client: Client,
    server: JoinHandle<()>,
    _folder: tempfile::TempDir,
}

/// The control socket of a daemon.
fn serve(svc: &FirewallService, path: &std::path::Path) -> JoinHandle<()> {
    let listening = tokio::net::UnixListener::bind(path).unwrap();
    let connections = Quota::new("connection", 8, 8);
    let accepted = tokio_stream::wrappers::UnixListenerStream::new(listening);
    let accepted = accepted.filter_map(move |stream| {
        let connections = connections.clone();
        async move { admit(stream, &connections, OWN_UID).await }
    });
    let server = tonic::transport::Server::builder()
        .add_service(FirewallServer::new(svc.clone()))
        .serve_with_incoming(accepted);
    tokio::spawn(async move { server.await.unwrap() })
}

impl Drop for Together {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// sshd with a stranger connected, avahi, and a game of this user's.
fn computer() -> Reachable {
    let mut game = listener(Kind::Programs, me(), "/home/u/bin/1", &[(Tcp, 8000)]);
    game.programs[0].sha256 = Some("ab".repeat(32));
    let mut seen = seen(vec![
        listener(Kind::Programs, 0, "/usr/bin/sshd", &[(Tcp, 22)]),
        listener(Kind::Programs, 978, "/usr/bin/avahi", &[(Udp, 5353)]),
        game,
    ]);
    seen.sessions = vec![session(STRANGER, 22, 0)];
    seen
}

impl Together {
    /// A daemon that filters nothing yet, and the app connected to it.
    async fn start() -> Self {
        let (mut svc, worker) = service_parts(false, polkit_allows);
        svc.control.official = |_, _| Ok(PathBuf::from("/usr/bin/colony-firewall"));
        let machine = on_machine(&mut svc, computer());
        let world = World::over(
            &svc.engine,
            &svc.store,
            svc.router.clone(),
            Arc::new(machine.clone()),
            false,
        )
        .await;
        world.switch.queues_are_open(InboundSide::for_test());
        svc.switch = Some(world.switch.clone());

        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("cfc.sock");
        let server = serve(&svc, &path);
        let client = Client::connect_interactive(&path).await.unwrap();
        Self {
            questions: svc.router.spawn_inbound_pump(),
            svc,
            world,
            machine,
            worker,
            client,
            server,
            _folder: folder,
        }
    }

    /// The state, the saved setting, whether the clients say that something is
    /// refused, and what the tray and the badge of the app count.
    async fn shows(&mut self) -> (InboundState, bool, bool, u64) {
        let status = self.client.status().await.unwrap();
        let inbound = status.inbound.clone().unwrap();
        let count = blocked_programs(&status);
        (
            inbound.state(),
            inbound.on_at_boot,
            filters(&inbound),
            count,
        )
    }

    /// Everything the daemon proposes, as the clients choose it: also where a
    /// rule that will not stay lets as many in.
    async fn keep_what_is_proposed(&mut self) -> Vec<pb::KeepOpen> {
        let list = self.client.list_inbound().await.unwrap();
        let rules = self.client.list_rules().await.unwrap();
        let chosen = |l: &&pb::InboundListener| {
            proposed(l, &rules) as i32 > l.allowed_from || is_to_last(l, &rules)
        };
        let listeners = list.listeners.iter().filter(chosen);
        listeners.map(|l| keep(l, proposed(l, &rules))).collect()
    }

    async fn on(&mut self, keep: Vec<pb::KeepOpen>, accept: &[&str]) -> pb::SetInboundResponse {
        let accept_loss = accept.iter().map(|id| id.to_string()).collect();
        let on = pb::SetInboundRequest {
            on: true,
            keep,
            accept_loss,
            shown_tcp_ports: Vec::new(),
        };
        self.client.set_inbound(on).await.unwrap()
    }

    /// Prompt `id`: `peer` connects to TCP port 8000 of `process`.
    async fn knock(&self, id: u64, peer: &str, process: cfc_core::Process) {
        let mut conn = call(peer, Tcp, 8000, process.uid);
        conn.src_local = peer == LAN;
        let question = PromptRequest::new(id, conn, process, None);
        self.questions.send(question).await.unwrap();
    }

    fn told(&self) -> PromptOutcome {
        match self.worker.try_recv() {
            Ok(RouterMessage::Outcome { outcome, .. }) => outcome,
            other => panic!("not an outcome: {other:?}"),
        }
    }

    /// What the rules say of a neighbour and of a stranger who call the game.
    fn reaches(&self) -> [Option<pb::Action>; 2] {
        let game = tool(me(), 1);
        [LAN, STRANGER].map(|peer| {
            let mut conn = call(peer, Tcp, 8000, game.uid);
            conn.src_local = peer == LAN;
            match self.svc.engine.peek(&conn, &game) {
                crate::decision::Decision::Resolved(verdict) => {
                    Some(convert::action_to_pb(verdict.action))
                }
                _ => None,
            }
        })
    }
}

/// The next event about a question. One that never comes fails the test.
async fn next(prompts: &mut tonic::Streaming<PromptEvent>) -> PromptEvent {
    let event = tokio::time::timeout(std::time::Duration::from_secs(10), prompts.message());
    let event = event.await.expect("an event within ten seconds");
    event.unwrap().expect("an open stream")
}

/// An answer of the card, as the app and the tray send it.
fn answer(id: u64, action: pb::Action, from: InboundFrom, keep_quiet: bool) -> pb::VerdictRequest {
    let lasting = from != InboundFrom::Unspecified;
    let duration = match lasting {
        true => pb::Duration::Always,
        false => pb::Duration::Once,
    };
    pb::VerdictRequest {
        prompt_id: id.to_string(),
        action: action as i32,
        duration: duration as i32,
        inbound_from: from as i32,
        keep_quiet,
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_day_with_the_switch_the_question_and_the_list() {
    use pb::Action::{Allow, Deny};
    use InboundFrom::{Anywhere, LocalNetwork, Unspecified};
    use InboundState::{Off, On};
    if me() == 0 {
        // Root sees another list, and is asked for no password.
        return;
    }
    let mut d = Together::start().await;
    assert_eq!(d.shows().await, (Off, false, false, 0));

    // Nothing is kept: the way in of the stranger would close.
    let refused = d.on(vec![], &[]).await;
    let losses: Vec<_> = refused.losses.iter().map(|l| (&*l.id, l.kind())).collect();
    assert_eq!(losses, [("ssh-22", pb::InboundLossKind::SshPort)]);
    assert_eq!(refused.inbound.unwrap().state(), Off);
    assert_eq!(d.shows().await, (Off, false, false, 0));
    // Accepted.
    let done = d.on(vec![], &["ssh-22"]).await;
    assert!(done.losses.is_empty() && done.rule_ids.is_empty());
    assert_eq!(done.inbound.unwrap().state(), On);
    assert_eq!(d.shows().await, (On, true, true, 0));
    let status = d.client.status().await.unwrap().inbound.unwrap();
    assert_eq!(status.ssh_ports_without_rule, [22]);
    assert!(status.can_ask, "{}", status.cannot_ask_reason);

    // The same with what the clients propose: SSH stays, and nothing is lost.
    let kept = d.keep_what_is_proposed().await;
    let done = d.on(kept, &[]).await;
    assert_eq!(done.rule_ids.len(), 2);
    assert!(done.losses.is_empty());
    assert!(done.inbound.unwrap().ssh_ports_without_rule.is_empty());

    // Each answer to a question.
    let options = pb::SubscribeRequest {
        updates: true,
        inbound: true,
        ..Default::default()
    };
    let mut prompts = d.client.stream_prompts_with(options).await.unwrap();
    let game = tool(me(), 1);
    let answers = [
        (Allow, LocalNetwork, [Some(Allow), None]),
        (Allow, Anywhere, [Some(Allow), Some(Allow)]),
        (Deny, Anywhere, [Some(Deny), Some(Deny)]),
    ];
    let mut id = 0;
    for (action, from, then) in answers {
        id += 1;
        d.knock(id, LAN, game.clone()).await;
        let shown = next(&mut prompts).await;
        let connection = shown.connection.clone().unwrap();
        assert_eq!(connection.src_ip, LAN);
        assert!(connection.peer_is_local && !is_by_port(&shown, true));
        let outcome = d
            .client
            .answer_prompt(answer(id, action, from, false))
            .await;
        let outcome = outcome.unwrap();
        assert!(outcome.accepted);
        assert_eq!(outcome.rule_persisted, Some(true), "{outcome:?}");
        assert_eq!(d.reaches(), then);
        d.told();
        let end = next(&mut prompts).await;
        assert_eq!(end.state(), pb::PromptState::Resolved);
    }
    // This connection, and "Not now".
    for (action, quiet) in [(Allow, false), (Deny, true)] {
        id += 1;
        d.knock(id, STRANGER, tool(me(), 2)).await;
        assert!(!next(&mut prompts).await.cannot_allow_program);
        let outcome = d
            .client
            .answer_prompt(answer(id, action, Unspecified, quiet));
        let outcome = outcome.await.unwrap();
        assert_eq!((outcome.accepted, outcome.rule_persisted), (true, None));
        match (d.told(), quiet) {
            (PromptOutcome::ReleaseShown(verdict), false) => {
                assert_eq!(verdict.action, cfc_core::Action::Allow)
            }
            (PromptOutcome::RefuseAll { quiet: true, .. }, true) => {}
            other => panic!("{other:?}"),
        }
        next(&mut prompts).await;
    }

    // What was refused without a question.
    let refused = [
        (tool(me(), 3), (Tcp, 9000), true),
        (system_service("httpd"), (Tcp, 80), false),
    ];
    for (process, port, program) in refused {
        let conn = call(LAN, port.0, port.1, process.uid);
        d.svc.router.blocked().file(unasked(process, conn, program));
    }
    assert_eq!(d.shows().await, (On, true, true, 2));
    assert!(d
        .client
        .list_blocked_programs(false)
        .await
        .unwrap()
        .is_empty());
    let listed = d.client.list_blocked_programs(true).await.unwrap();
    for entry in &listed {
        let by_port = is_entry_by_port(entry, false);
        let owner = entry.owner();
        assert_eq!(by_port, owner == pb::ListenerOwner::System, "{entry:?}");
        let mut request = pb::DecideBlockedProgramRequest {
            id: entry.id.clone(),
            action: Allow as i32,
            duration: pb::Duration::Always as i32,
            ..Default::default()
        };
        let why = d.client.decide_blocked_program(request.clone()).await;
        assert!(why.unwrap_err().refused_because().is_some());
        request.inbound_from = LocalNetwork as i32;
        d.client.decide_blocked_program(request).await.unwrap();
    }
    assert_eq!(d.shows().await, (On, true, true, 0));

    // A pause opens nothing.
    assert!(d.client.set_paused(true, 60).await.unwrap().paused);
    assert_eq!(d.shows().await.0, On);
    assert!(!d.client.set_paused(false, 0).await.unwrap().paused);

    // Off, first for now only. It ends the open question.
    id += 1;
    d.knock(id, STRANGER, tool(me(), 4)).await;
    next(&mut prompts).await;
    d.world.unit.lock().faults.insert("disable", Fault::Refuses);
    let off = || pb::SetInboundRequest::default();
    let error = d.client.set_inbound(off()).await.unwrap_err();
    assert!(error.off_until_boot().is_some(), "{error}");
    let end = next(&mut prompts).await;
    assert_eq!(end.state(), pb::PromptState::Resolved);
    let late = d.client.answer_prompt(answer(id, Allow, Anywhere, false));
    let late = late.await.unwrap();
    assert_eq!((late.accepted, late.rule_persisted), (false, None));
    assert_eq!(d.shows().await, (Off, true, false, 0));
    d.world.unit.lock().faults.clear();
    let done = d.client.set_inbound(off()).await.unwrap();
    assert_eq!(done.inbound.unwrap().state(), Off);
    assert_eq!(d.shows().await, (Off, false, false, 0));

    // What could not be read in full switches nothing on.
    let mut half = computer();
    half.problems = vec!["the open connections could not be read".into()];
    d.machine.0.lock().seen = Some(half);
    let on = pb::SetInboundRequest {
        on: true,
        ..Default::default()
    };
    let error: ClientError = d.client.set_inbound(on).await.unwrap_err();
    assert!(error
        .refused_because()
        .unwrap()
        .contains("could not be read"));
    assert_eq!(d.shows().await, (Off, false, false, 0));
}

/// SSH that a rule opens for an hour, or by the name of sshd, is lost without
/// more, and kept by what the clients choose by themselves.
#[tokio::test(flavor = "multi_thread")]
async fn a_way_in_that_is_open_for_now_stays_open() {
    if me() == 0 {
        return;
    }
    let hour = cfc_core::Rule {
        duration: cfc_core::Duration::Seconds(3600),
        ..rule(cfc_core::Action::Allow, |scope| {
            scope.protocol = Some(Tcp);
            scope.dst_port = Some(22);
        })
    };
    let of_sshd = rule(cfc_core::Action::Allow, |scope| {
        scope.exe_path = Some("/usr/bin/sshd".into());
        scope.uid = Some(0);
        scope.src_net = Some(cfc_core::SrcNet::Any);
    });
    for for_now in [hour, of_sshd] {
        let mut d = Together::start().await;
        let mut seen = computer();
        seen.listeners[0].programs[0].uid = Some(0);
        seen.ssh.programs = [(22, seen.listeners[0].programs.clone())].into();
        d.machine.0.lock().seen = Some(seen);
        has(&d.svc, &for_now);
        let refused = d.on(vec![], &[]).await;
        let losses: Vec<_> = refused.losses.iter().map(|l| &*l.id).collect();
        assert_eq!(losses, ["ssh-22"], "{for_now:?}");
        let kept = d.keep_what_is_proposed().await;
        assert_eq!(kept.len(), 2);
        let done = d.on(kept, &[]).await;
        assert!(done.losses.is_empty(), "{for_now:?}");
        assert!(done.inbound.unwrap().ssh_ports_unprotected.is_empty());
        // Nothing is left to keep.
        assert!(d.keep_what_is_proposed().await.is_empty());
    }
}

/// A rule for a program that also listens on UDP 5353, as browsers do. The list
/// said that it ends, and the clients stored one for every program there, from
/// anywhere if that was the width of the rule.
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_for_a_program_that_answers_local_names_stays_as_it_is() {
    if me() == 0 {
        return;
    }
    for from in [cfc_core::SrcNet::Any, cfc_core::SrcNet::Local] {
        let of_browser = rule(cfc_core::Action::Allow, |scope| {
            scope.exe_path = Some("/usr/bin/browser".into());
            scope.uid = Some(me());
            scope.src_net = Some(from);
        });
        let mut d = Together::start().await;
        let mut seen = computer();
        seen.sessions.clear();
        let names = listener(Kind::Programs, me(), "/usr/bin/browser", &[(Udp, 5353)]);
        seen.listeners[1] = names;
        d.machine.0.lock().seen = Some(seen);
        has(&d.svc, &of_browser);
        let list = d.client.list_inbound().await.unwrap();
        let mut listeners = list.listeners.iter();
        let names = listeners.find(|l| l.ports[0].port == 5353).unwrap();
        assert!(names.allowed_from() != InboundFrom::Unspecified && !names.allowed_for_now);
        let kept = d.keep_what_is_proposed().await;
        let ports: Vec<_> = kept.iter().map(|kept| kept.ports[0].port).collect();
        assert_eq!(ports, [22], "{from:?}");
    }
}

/// `systemctl start colony-firewall-nft-inbound` over SSH, with the daemon
/// running. It has the database for itself, and without its answer the guard
/// would let the table close SSH.
#[tokio::test(flavor = "multi_thread")]
async fn the_guard_asks_the_daemon_that_has_the_database() {
    let folder = tempfile::tempdir().unwrap();
    let path = |name: &str| folder.path().join(name);
    let (mut svc, _worker) = service_parts(false, polkit_allows);
    svc.store = RuleStore::open(&path("rules.db")).unwrap();
    let named = rule(cfc_core::Action::Allow, |scope| {
        scope.exe_path = Some("/usr/bin/sshd".into());
        scope.uid = Some(0);
        scope.src_net = Some(cfc_core::SrcNet::Local);
    });
    let refused = rule(cfc_core::Action::Deny, |scope| {
        scope.protocol = Some(Tcp);
        scope.dst_port = Some(22);
        scope.src_net = Some("203.0.113.0/24".parse().unwrap());
    });
    for rule in [&named, &refused] {
        has(&svc, rule);
    }
    // An older version stored these. The daemon keeps them, and takes none of
    // them from a client any more.
    let old = [
        rule(cfc_core::Action::Deny, |scope| {
            scope.direction = None;
            scope.dst_host = Some("ads.example.com".into());
        }),
        rule(cfc_core::Action::Allow, |scope| {
            scope.direction = None;
            scope.dst_net = Some("0.0.0.0/0".parse().unwrap());
        }),
        rule(cfc_core::Action::Allow, |scope| {
            scope.src_net = Some("0.0.0.0/0".parse().unwrap());
        }),
    ];
    for rule in old {
        assert!(convert::rule_from_pb(&convert::rule_to_pb(&rule)).is_err());
        svc.engine.upsert_rule(rule);
    }
    let config = format!("[storage]\npath = {:?}\n", path("rules.db"));
    std::fs::write(path("daemon.toml"), config).unwrap();
    let daemon = crate::inbound::guard::Daemon {
        config: path("daemon.toml"),
        socket: path("cfc.sock"),
    };
    let ask = || {
        let daemon = daemon.clone();
        tokio::task::spawn_blocking(move || crate::inbound::guard::rules_of(&daemon))
    };
    assert!(ask().await.unwrap().unwrap_err().contains("locked"));
    let server = serve(&svc, &daemon.socket);
    let mut rules = ask().await.unwrap().unwrap().rules;
    rules.sort_by_key(|rule| rule.id);
    let mut expected = vec![named, refused];
    expected.sort_by_key(|rule| rule.id);
    let told = |rules: &[cfc_core::Rule]| -> Vec<_> {
        let rules = rules.iter();
        rules
            .map(|r| (r.id, r.enabled, r.action, r.duration, r.scope.clone()))
            .collect()
    };
    assert_eq!(told(&rules), told(&expected));
    server.abort();
}
