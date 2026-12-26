//! Answers about incoming connections, from a prompt and from the blocked list.

use super::list_inbound::{has, on_machine, Broken};
use super::*;
use crate::blocked::tests::{call, service as system_service, tool, unasked};
use crate::prompts::PromptSubscription;
use crate::question::{Origin, ProgramKey};
use crate::reachable::tests::{listener, rule, seen};
use crate::reachable::{Kind, Port};
use cfc_core::{Action, Direction, Process, Protocol, Rule, RuleScope, SrcNet};
use cfc_proto::v1 as pb;
use cfc_proto::v1::InboundFrom::{self, Anywhere, LocalNetwork, Unspecified};
use Protocol::{Tcp, Udp};

const LAN: &str = "192.168.1.20";
const STRANGER: &str = "203.0.113.9";
/// Of [`tool`].
const TOOL: &str = "/home/u/bin/1";

/// Over 64 MiB where its user can change it, so it has no digest.
pub(super) fn game() -> Process {
    Process {
        sha256: None,
        ..tool(1000, 1)
    }
}

/// Somebody has connected to TCP port 8000 of `process`: prompt 5, on the
/// screen of uid 1000 while the subscriptions live.
pub(super) async fn asked(svc: &FirewallService, process: Process) -> [PromptSubscription; 2] {
    let shows_inbound = SubscribeRequest {
        inbound: true,
        ..Default::default()
    };
    let ui = svc.router.subscribe_as(1000, true, shows_inbound);
    let conn = call(LAN, Tcp, 8000, process.uid);
    let pump = queue(svc, PromptRequest::new(5, conn, process, None)).await;
    svc.audience.record(5, 1000);
    [ui, pump]
}

/// A button of prompt 5.
pub(super) fn button(action: pb::Action, from: InboundFrom) -> Request<VerdictRequest> {
    let mut req = answer(OFFICIAL);
    req.get_mut().action = action as i32;
    req.get_mut().duration = pb::Duration::Always as i32;
    req.get_mut().inbound_from = from as i32;
    req
}

pub(super) async fn submit(svc: &FirewallService, req: Request<VerdictRequest>) -> VerdictResponse {
    let reply = svc.submit_verdict(req).await.unwrap().into_inner();
    assert!(reply.accepted);
    reply
}

const NOTHING_IN: PromptOutcome = PromptOutcome::RefuseAll {
    verdict: cfc_core::Verdict {
        action: Action::Deny,
        source: cfc_core::VerdictSource::DefaultPolicy,
    },
    quiet: false,
};
pub(super) const BY_THE_RULES: PromptOutcome = PromptOutcome::Rejudge { shown: None };

pub(super) fn blocked_all(action: Action) -> PromptOutcome {
    PromptOutcome::RefuseAll {
        verdict: user(action),
        quiet: false,
    }
}

/// Every rule, by name. The store and the engine must hold the same ones.
pub(super) fn rules(svc: &FirewallService) -> Vec<Rule> {
    let sorted = |mut rules: Vec<Rule>| {
        rules.sort_by(|a, b| (&a.name, a.id).cmp(&(&b.name, b.id)));
        rules
    };
    let stored = sorted(svc.store.snapshot().unwrap().rules);
    let loaded = sorted(svc.engine.snapshot().rules);
    assert_eq!(stored, loaded);
    loaded
}

pub(super) fn names(rules: &[Rule]) -> Vec<(&str, bool)> {
    rules.iter().map(|r| (r.name.as_str(), r.enabled)).collect()
}

fn inbound(change: impl FnOnce(&mut RuleScope)) -> RuleScope {
    let mut scope = RuleScope {
        direction: Some(Direction::Inbound),
        ..RuleScope::any()
    };
    change(&mut scope);
    scope
}

/// Whether a connection from `src` to `process` on `port` gets in.
fn gets_in(svc: &FirewallService, src: &str, process: &Process, port: u16) -> bool {
    let mut conn = call(src, Tcp, port, process.uid);
    conn.src_local = src == LAN;
    matches!(
        svc.engine.peek(&conn, process),
        crate::decision::Decision::Resolved(v) if v.action == Action::Allow
    )
}

// -- what a button stores -------------------------------------------------

#[tokio::test]
async fn each_button_stores_one_rule_and_its_exact_scope() {
    use pb::Action::{Allow, Deny, Reject};
    let program = |digest: bool, src: Option<SrcNet>| {
        inbound(|scope| {
            scope.exe_path = Some(TOOL.into());
            scope.exe_sha256 = digest.then(|| "ab".repeat(32));
            scope.uid = Some(1000);
            scope.src_net = src;
        })
    };
    let by_port = |src: Option<SrcNet>| {
        inbound(|scope| {
            scope.protocol = Some(Tcp);
            scope.dst_port = Some(8000);
            scope.src_net = src;
        })
    };
    let sealed = Process {
        exe: "/usr/bin/env".into(),
        exe_confirmed: true,
        ..tool(1000, 1)
    };
    let sealed_scope = |src| RuleScope {
        exe_path: Some(sealed.exe.clone()),
        ..program(false, src)
    };
    let (own, port) = ("incoming 1", "button-in-tcp-8000");
    let local = Some(SrcNet::Local);
    let any = Some(SrcNet::Any);
    let mut cases = vec![
        (
            tool(1000, 1),
            Allow,
            LocalNetwork,
            own,
            program(true, local),
        ),
        (tool(1000, 1), Allow, Anywhere, own, program(true, any)),
        (tool(1000, 1), Deny, Anywhere, own, program(false, None)),
        (tool(1000, 1), Reject, Anywhere, own, program(false, None)),
        // No Allow can name it, so the port on screen opens, for everyone in
        // the form 0.11.1 reads too. A refusal still names it.
        (game(), Allow, LocalNetwork, port, by_port(local)),
        (game(), Allow, Anywhere, port, by_port(None)),
        (game(), Deny, Anywhere, own, program(false, None)),
    ];
    if cfc_core::exe_path::is_root_sealed_image(&sealed.exe).unwrap_or(false) {
        let name = "incoming env";
        cases.push((
            sealed.clone(),
            Allow,
            LocalNetwork,
            name,
            sealed_scope(local),
        ));
        cases.push((sealed.clone(), Deny, Anywhere, name, sealed_scope(None)));
    }
    for (process, action, from, name, scope) in cases {
        let case = format!("{name} {action:?} {from:?}");
        let allow = action == Allow;
        // Their own program costs no password. Opening a port does.
        let polkit = match name == port {
            true => polkit_allows as PolkitCheck,
            false => polkit_must_not_be_asked,
        };
        let (svc, worker) = service_and_worker(polkit);
        let _ui = asked(&svc, process).await;
        let reply = submit(&svc, button(action, from)).await;
        assert_eq!(reply.persist_error, "", "{case}");
        assert_eq!(
            reply.persist_note.contains("sha256"),
            scope.exe_sha256.is_some()
        );
        let stored = rules(&svc);
        assert_eq!(stored.len(), 1, "{case}");
        assert_eq!(stored[0].id.to_string(), reply.persisted_rule_id);
        assert_eq!((stored[0].name.as_str(), &stored[0].scope), (name, &scope));
        assert!(stored[0].enabled);
        assert_eq!(stored[0].duration, cfc_core::Duration::Always);
        let action = convert::action_from_pb(action as i32).unwrap();
        assert_eq!(stored[0].action, action);
        let expected = if allow {
            BY_THE_RULES
        } else {
            blocked_all(action)
        };
        assert_eq!(next_outcome(&worker).await, expected, "{case}");
        assert!(worker.try_recv().is_err(), "one outcome");
        assert_eq!(svc.stats.prompts_pending(), 0);
    }
}

#[tokio::test]
async fn a_button_may_store_a_rule_that_ends() {
    let (svc, _worker) = service_and_worker(polkit_must_not_be_asked);
    let _ui = asked(&svc, tool(1000, 1)).await;
    let mut req = button(pb::Action::Allow, LocalNetwork);
    req.get_mut().duration = pb::Duration::Seconds as i32;
    req.get_mut().duration_seconds = 3600;
    submit(&svc, req).await;
    assert_eq!(rules(&svc)[0].duration, cfc_core::Duration::Seconds(3600));
}

#[tokio::test]
async fn this_connection_only_and_not_now_store_nothing() {
    let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
    let _ui = asked(&svc, tool(1000, 1)).await;
    submit(&svc, answer(OFFICIAL)).await;
    let once = PromptOutcome::ReleaseShown(user(Action::Allow));
    assert_eq!(next_outcome(&worker).await, once);

    let (svc2, worker) = service_and_worker(polkit_must_not_be_asked);
    let _ui = asked(&svc2, tool(1000, 1)).await;
    let mut not_now = answer(OFFICIAL);
    not_now.get_mut().action = pb::Action::Deny as i32;
    not_now.get_mut().keep_quiet = true;
    submit(&svc2, not_now).await;
    let quiet = PromptOutcome::RefuseAll {
        verdict: user(Action::Deny),
        quiet: true,
    };
    assert_eq!(next_outcome(&worker).await, quiet);
    assert!(rules(&svc).is_empty() && rules(&svc2).is_empty());
}

/// "Customize": the rule is the client's, once it says which way it is about.
#[tokio::test]
async fn a_customized_rule_is_stored_as_it_was_sent() {
    let scope = inbound(|scope| {
        scope.exe_path = Some(TOOL.into());
        scope.uid = Some(1000);
        scope.dst_port = Some(8000);
        scope.src_net = Some("192.168.1.20/32".parse().unwrap());
    });
    let older = Rule::new("incoming 1", Action::Allow, {
        let mut scope = scope.clone();
        scope.dst_port = None;
        scope.src_net = Some(SrcNet::Local);
        scope
    });
    for (action, outcome) in [
        (Action::Allow, BY_THE_RULES),
        // What the rule does not cover is not refused with it.
        (
            Action::Deny,
            PromptOutcome::Rejudge {
                shown: Some(user(Action::Deny)),
            },
        ),
    ] {
        let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
        has(&svc, &older);
        let _ui = asked(&svc, tool(1000, 1)).await;
        let mut req = persist(OFFICIAL, convert::scope_to_pb(&scope));
        req.get_mut().action = convert::action_to_pb(action) as i32;
        let reply = submit(&svc, req).await;
        assert_eq!(reply.persist_error, "");
        assert_eq!(next_outcome(&worker).await, outcome);
        let stored = rules(&svc);
        assert_eq!(
            names(&stored),
            [("incoming 1", true), ("user prompt 5", true)]
        );
        assert_eq!(stored[1].scope.dst_port, Some(8000));
        // Pinned like a button's: the digest was promised on the card.
        assert_eq!(
            stored[1].scope.exe_sha256.is_some(),
            action == Action::Allow
        );
    }
}

// -- answers that are refused ---------------------------------------------

#[tokio::test]
async fn a_malformed_answer_leaves_the_question_open() {
    use pb::Action::{Allow, Deny};
    let own = || {
        convert::scope_to_pb(&inbound(|scope| {
            scope.exe_path = Some(TOOL.into());
            scope.uid = Some(1000);
            scope.src_net = Some(SrcNet::Local);
        }))
    };
    let custom = |change: fn(&mut pb::RuleScope)| {
        let mut scope = own();
        change(&mut scope);
        persist(OFFICIAL, scope)
    };
    let changed = |mut req: Request<VerdictRequest>, change: fn(&mut VerdictRequest)| {
        change(req.get_mut());
        req
    };
    let dir = tempfile::tempdir().unwrap();
    let target = std::fs::canonicalize(dir.path()).unwrap().join("target");
    std::fs::write(&target, b"x").unwrap();
    let alias = target.with_file_name("alias");
    std::os::unix::fs::symlink(&target, &alias).unwrap();
    let refused_alias = {
        let mut scope = own();
        scope.exe_path = alias.to_string_lossy().into_owned();
        let mut req = persist(OFFICIAL, scope);
        req.get_mut().action = Deny as i32;
        req
    };
    let malformed = vec![
        // What an outgoing question would store: it blocks the way out.
        (
            "a refusal without direction",
            changed(
                custom(|s| {
                    s.has_direction = false;
                    s.src_net.clear();
                }),
                |r| r.action = pb::Action::Deny as i32,
            ),
        ),
        // The rule would let the program out, and nobody in.
        ("no direction", custom(|s| s.has_direction = false)),
        (
            "outgoing",
            custom(|s| s.direction = pb::Direction::Outbound as i32),
        ),
        (
            "both",
            changed(custom(|_| {}), |r| r.inbound_from = Anywhere as i32),
        ),
        (
            "unknown",
            changed(button(Allow, Anywhere), |r| r.inbound_from = 99),
        ),
        ("a refusal of neighbours", button(Deny, LocalNetwork)),
        (
            "a rule for once",
            changed(button(Allow, Anywhere), |r| {
                r.duration = pb::Duration::Once as i32;
            }),
        ),
        (
            "no time",
            changed(button(Allow, Anywhere), |r| {
                r.duration = pb::Duration::Seconds as i32;
            }),
        ),
        ("from nobody knows where", custom(|s| s.src_net.clear())),
        ("any user", custom(|s| s.has_uid = false)),
        ("a destination", custom(|s| s.dst_net = "10.0.0.0/8".into())),
        (
            "another program",
            custom(|s| s.exe_path = "/home/u/other".into()),
        ),
        ("another image", custom(|s| s.exe_sha256 = "cd".repeat(32))),
        (
            "a ping",
            custom(|s| {
                s.has_protocol = true;
                s.protocol = pb::Protocol::Icmp as i32;
            }),
        ),
        ("an alias", refused_alias),
    ];
    let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
    let _ui = asked(&svc, tool(1000, 1)).await;
    for (case, req) in malformed {
        let status = svc.submit_verdict(req).await.unwrap_err();
        assert_eq!(
            status.code(),
            tonic::Code::InvalidArgument,
            "{case}: {status:?}"
        );
        assert_eq!(svc.router.open_events().len(), 1, "{case}");
        assert!(worker.try_recv().is_err(), "{case}");
    }
    assert!(rules(&svc).is_empty());
    // Nobody lost their right to answer.
    submit(&svc, button(Allow, LocalNetwork)).await;
    assert_eq!(rules(&svc).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn nobody_gets_in_before_the_password() {
    for (polkit, timeout_secs, stored, outcomes) in [
        (polkit_allows as PolkitCheck, 3600, 1, vec![BY_THE_RULES]),
        (polkit_denies, 3600, 0, vec![NOTHING_IN]),
        (polkit_takes_a_minute, 3600, 1, vec![BY_THE_RULES]),
        // What waits is refused when a prompt would be over. The rule is for
        // the next connection.
        (polkit_takes_a_minute, 30, 1, vec![NOTHING_IN, BY_THE_RULES]),
    ] {
        let (svc, worker) = service_and_worker(polkit);
        svc.policy.write().prompt_timeout_secs = timeout_secs;
        let _ui = asked(&svc, game()).await;
        let reply = submit(&svc, button(pb::Action::Allow, Anywhere)).await;
        assert_eq!(svc.engine.rule_count(), stored);
        for outcome in outcomes {
            assert_eq!(next_outcome(&worker).await, outcome);
        }
        assert!(worker.try_recv().is_err());
        if stored == 0 {
            assert_eq!(reply.persisted_rule_id, "");
            assert!(reply.persist_error.starts_with("nothing was allowed: "));
            assert!(reply.persist_error.contains(crate::polkit::INBOUND));
        }
    }
}

/// The same for a rule somebody customized: only one about their own program
/// needs no password.
#[tokio::test]
async fn a_customized_rule_for_more_than_ones_own_program_needs_the_password() {
    for change in [(|s| s.uid = Some(1001)) as fn(&mut RuleScope), |s| {
        s.exe_path = None
    }] {
        let (svc, worker) = service_and_worker(polkit_denies);
        let _ui = asked(&svc, tool(1000, 1)).await;
        let mut scope = inbound(|scope| {
            scope.exe_path = Some(TOOL.into());
            scope.uid = Some(1000);
            scope.dst_port = Some(8000);
            scope.src_net = Some(SrcNet::Any);
        });
        change(&mut scope);
        let req = persist(OFFICIAL, convert::scope_to_pb(&scope));
        let reply = submit(&svc, req).await;
        assert!(reply.persist_error.contains(crate::polkit::INBOUND));
        assert_eq!(next_outcome(&worker).await, NOTHING_IN);
        assert!(rules(&svc).is_empty());
    }
}

/// A service whose store is a file that another process can lock.
fn on_disk(dir: &tempfile::TempDir) -> (FirewallService, rusqlite::Connection, Worker) {
    let (mut svc, worker) = service_and_worker(polkit_allows);
    let path = dir.path().join("rules.db");
    svc.store = RuleStore::open(&path).unwrap();
    let other = rusqlite::Connection::open(&path).unwrap();
    (svc, other, worker)
}
type Worker = std::sync::mpsc::Receiver<RouterMessage>;

#[tokio::test]
async fn an_answer_that_could_not_be_stored_changes_nothing_and_says_so() {
    use pb::Action::{Allow, Deny};
    for (action, from, outcome, words) in [
        (Allow, Anywhere, NOTHING_IN, "nothing was allowed: "),
        (
            Deny,
            Anywhere,
            blocked_all(Action::Deny),
            "the connection was refused, but the rule could not be saved: ",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (svc, other, worker) = on_disk(&dir);
        // One the answer would delete, and one it would switch off.
        let earlier = rule(Action::Allow, |scope| {
            scope.exe_path = Some(TOOL.into());
            scope.uid = Some(1000);
            scope.src_net = Some(SrcNet::Local);
        });
        let web = rule(Action::Allow, |scope| {
            scope.exe_path = Some(TOOL.into());
            scope.uid = Some(1000);
            scope.src_net = Some(SrcNet::Any);
            scope.dst_port = Some(9000);
        });
        has(&svc, &earlier);
        has(&svc, &web);
        let before = rules(&svc);
        let _ui = asked(&svc, tool(1000, 1)).await;
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let reply = submit(&svc, button(action, from)).await;
        other.execute_batch("ROLLBACK").unwrap();
        assert_eq!(reply.persisted_rule_id, "");
        assert!(
            reply.persist_error.starts_with(words),
            "{}",
            reply.persist_error
        );
        assert_eq!(next_outcome(&worker).await, outcome);
        assert_eq!(rules(&svc), before);

        // From the list: the entry is still there under its id.
        let id = entry(&svc, tool(1000, 2), (Tcp, 8000), true);
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let status = decide_from(&svc, OFFICIAL, &id, action, from).await;
        other.execute_batch("ROLLBACK").unwrap();
        assert_eq!(status.unwrap_err().code(), tonic::Code::Internal);
        assert!(still_listed(&svc, &id));
        assert_eq!(rules(&svc), before);
    }
}

#[tokio::test(start_paused = true)]
async fn a_write_that_takes_too_long_lets_nobody_in() {
    let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
    let _ui = asked(&svc, tool(1000, 1)).await;
    let stalled = stall_rule_writes(&svc);
    let waiting = svc.clone();
    let call =
        tokio::spawn(async move { submit(&waiting, button(pb::Action::Allow, Anywhere)).await });
    while !svc.router.open_events().is_empty() {
        std::thread::sleep(std::time::Duration::from_millis(1));
        tokio::task::yield_now().await;
    }
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!call.is_finished() && worker.try_recv().is_err());
    tokio::time::advance(std::time::Duration::from_secs(11)).await;
    let error = call.await.unwrap().persist_error;
    assert!(error.contains("within 10 seconds"), "{error}");
    assert_eq!(next_outcome(&worker).await, NOTHING_IN);
    drop(stalled);
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(rules(&svc).is_empty(), "nor later");
}

// -- a refusal after an Allow, and the reverse ----------------------------

/// Every Allow a user can have made for the program, by a button, by
/// "Customize" or by hand. After "Block" nobody reaches it on any port.
#[tokio::test]
async fn block_wins_over_every_earlier_allow_for_the_program() {
    let digest = Some("ab".repeat(32));
    let own = |change: &dyn Fn(&mut RuleScope)| {
        rule(Action::Allow, |scope| {
            scope.exe_path = Some(TOOL.into());
            scope.uid = Some(1000);
            scope.src_net = Some(SrcNet::Any);
            change(scope);
        })
    };
    // Deleted: an earlier answer of the same kind.
    let replaced = [
        own(&|_| {}),
        own(&|s| s.src_net = Some(SrcNet::Local)),
        own(&|s| s.exe_sha256 = digest.clone()),
        // Of the file before it was built again.
        own(&|s| s.exe_sha256 = Some("cd".repeat(32))),
    ];
    // Switched off: somebody's own work.
    let disabled = [
        own(&|s| s.dst_port = Some(9000)),
        own(&|s| s.protocol = Some(Tcp)),
        own(&|s| {
            s.dst_port = Some(9000);
            s.protocol = Some(Tcp);
            s.src_net = Some("192.168.1.20/32".parse().unwrap());
            s.exe_sha256 = digest.clone();
        }),
        own(&|s| s.src_net = Some("203.0.113.0/24".parse().unwrap())),
        // By its digest alone, or under another name.
        own(&|s| {
            s.exe_path = None;
            s.exe_sha256 = digest.clone();
        }),
        own(&|s| {
            s.exe_path = Some("/home/u/copy".into());
            s.exe_sha256 = digest.clone();
        }),
    ];
    let cases = replaced.iter().map(|r| (vec![r.clone()], true));
    let cases = cases.chain(disabled.iter().map(|r| (vec![r.clone()], false)));
    let all: Vec<Rule> = replaced.iter().chain(&disabled).cloned().collect();
    for (earlier, goes) in cases.chain([(all, false)]) {
        let (svc, _worker) = service_and_worker(polkit_must_not_be_asked);
        for rule in &earlier {
            has(&svc, rule);
        }
        let _ui = asked(&svc, tool(1000, 1)).await;
        let reply = submit(&svc, button(pb::Action::Deny, Anywhere)).await;
        let stored = rules(&svc);
        for port in [8000, 9000] {
            for src in [LAN, STRANGER] {
                assert!(!gets_in(&svc, src, &tool(1000, 1), port), "{earlier:?}");
            }
        }
        let enabled: Vec<_> = stored.iter().filter(|r| r.enabled).collect();
        assert_eq!(enabled.len(), 1);
        assert_eq!(enabled[0].id.to_string(), reply.persisted_rule_id);
        if let [one] = &earlier[..] {
            let left = stored.iter().find(|r| r.id == one.id);
            assert_eq!(left.is_none(), goes, "{one:?}");
            // Nothing but the switch has changed.
            let off = Rule {
                enabled: false,
                ..one.clone()
            };
            assert!(left.is_none_or(|left| *left == off));
            let said = if goes {
                "replaced: \"in\""
            } else {
                "switched off"
            };
            assert!(reply.persist_note.contains(said), "{}", reply.persist_note);
        }
    }
}

#[tokio::test]
async fn block_leaves_the_rules_about_anything_else_alone() {
    let (svc, _worker) = service_and_worker(polkit_must_not_be_asked);
    let program = |scope: &mut RuleScope| {
        scope.exe_path = Some(TOOL.into());
        scope.uid = Some(1000);
        scope.src_net = Some(SrcNet::Any);
    };
    let mut outgoing = rule(Action::Allow, program);
    outgoing.scope.direction = None;
    outgoing.scope.src_net = None;
    let mut off = rule(Action::Allow, |s| {
        program(s);
        s.dst_port = Some(9000);
    });
    off.enabled = false;
    let others = [
        outgoing,
        off,
        rule(Action::Allow, |s| {
            program(s);
            s.uid = Some(1001);
        }),
        rule(Action::Allow, |s| {
            program(s);
            s.exe_path = Some("/home/u/other".into());
        }),
        rule(Action::Reject, |s| {
            program(s);
            s.src_net = None;
            s.dst_port = Some(9000);
        }),
        // An administrator's, for the same port.
        rule(Action::Allow, |s| {
            s.protocol = Some(Tcp);
            s.dst_port = Some(8000);
        }),
        // Stored by the button for another program, on the port on screen:
        // this one can be named, so it never had such a rule.
        Rule {
            name: "button-in-tcp-8000".into(),
            ..rule(Action::Allow, |s| {
                s.protocol = Some(Tcp);
                s.dst_port = Some(8000);
            })
        },
    ];
    for rule in &others {
        has(&svc, rule);
    }
    let _ui = asked(&svc, tool(1000, 1)).await;
    submit(&svc, button(pb::Action::Deny, Anywhere)).await;
    let stored = rules(&svc);
    assert_eq!(stored.len(), others.len() + 1);
    for rule in &others {
        assert!(stored.contains(rule), "{rule:?}");
    }
    assert!(!gets_in(&svc, LAN, &tool(1000, 1), 8000));
}

/// A program no Allow can name comes back under a new path or a new process,
/// so its Block matches nothing next time and the port must close too.
#[tokio::test]
async fn block_closes_the_port_a_button_has_opened() {
    let by_admin = rule(Action::Allow, |scope| {
        scope.protocol = Some(Tcp);
        scope.dst_port = Some(8000);
        scope.src_net = Some("10.0.0.0/8".parse().unwrap());
    });
    let other_port = Rule {
        name: "button-in-tcp-8001".into(),
        ..rule(Action::Allow, |scope| {
            scope.protocol = Some(Tcp);
            scope.dst_port = Some(8001);
        })
    };
    let (mut svc, _worker) = service_and_worker(polkit_allows);
    has(&svc, &by_admin);
    has(&svc, &other_port);
    let ui = asked(&svc, game()).await;
    submit(&svc, button(pb::Action::Allow, Anywhere)).await;
    drop(ui);
    assert!(gets_in(&svc, STRANGER, &game(), 8000));

    // It listens on both ports when the question comes back.
    let ports: &[Port] = &[(Tcp, 8000), (Tcp, 8001)];
    let mut here = seen(vec![listener(Kind::Programs, 1000, TOOL, ports)]);
    here.listeners.push(listener(
        Kind::Programs,
        1000,
        "/home/u/other",
        &[(Udp, 7000)],
    ));
    on_machine(&mut svc, here);
    let _ui = asked(&svc, game()).await;
    let reply = submit(&svc, button(pb::Action::Deny, Anywhere)).await;
    assert_eq!(
        names(&rules(&svc)),
        [
            ("button-in-tcp-8000", false),
            ("button-in-tcp-8001", true),
            ("in", true),
            ("incoming 1", true)
        ]
    );
    let next_launch = Process {
        exe: "/tmp/.mount_x/app".into(),
        ..game()
    };
    assert!(!gets_in(&svc, STRANGER, &next_launch, 8000));
    // The app must not say that nobody can reach it beside an open port.
    let note = &reply.persist_note;
    assert_eq!(
        *note,
        "switched off, because they let other machines in: \"button-in-tcp-8000\"; \
         the rule \"in\" still opens tcp/8000 to any other program that listens there; \
         the rule \"button-in-tcp-8001\" still opens tcp/8001 to any other program that \
         listens there"
    );
}

#[tokio::test]
async fn what_stays_open_is_named_or_said_to_be_unknown() {
    let (mut svc, _worker) = service_and_worker(polkit_must_not_be_asked);
    let machine = on_machine(&mut svc, seen(vec![]));
    machine.0.lock().fails = true;
    let _ui = asked(&svc, tool(1000, 1)).await;
    let reply = submit(&svc, button(pb::Action::Deny, Anywhere)).await;
    assert_eq!(reply.persist_error, "");
    assert_eq!(
        reply.persist_note,
        "whether another rule opens one of its ports could not be checked"
    );
    // The search dies. The rule is there all the same.
    svc.inbound.machine = Arc::new(Broken);
    let _ui = asked(&svc, tool(1000, 2)).await;
    let reply = submit(&svc, button(pb::Action::Deny, Anywhere)).await;
    assert!(!reply.persisted_rule_id.is_empty());
    assert!(reply.persist_note.contains("could not be checked"));
    // An Allow asks nothing of the machine.
    let (mut svc, _worker) = service_and_worker(polkit_must_not_be_asked);
    on_machine(&mut svc, seen(vec![])).0.lock().fails = true;
    let _ui = asked(&svc, tool(1000, 1)).await;
    let reply = submit(&svc, button(pb::Action::Allow, Anywhere)).await;
    assert!(!reply.persist_note.contains("checked"));
}

/// The search can take seconds. What was held is refused before it, and the
/// question is off everybody's screen.
#[tokio::test]
async fn nothing_waits_for_the_search_for_open_ports() {
    let (mut svc, worker) = service_and_worker(polkit_must_not_be_asked);
    let machine = on_machine(&mut svc, seen(vec![]));
    let hold = || {
        let (release, held) = std::sync::mpsc::channel::<()>();
        machine.0.lock().hold = Some(held);
        release
    };
    let id = entry(&svc, tool(1000, 2), (Tcp, 8000), true);
    let _ui = asked(&svc, tool(1000, 1)).await;
    let (release, caller) = (hold(), svc.clone());
    let block = button(pb::Action::Deny, Anywhere);
    let answered = tokio::spawn(async move { submit(&caller, block).await });
    assert_eq!(next_outcome(&worker).await, blocked_all(Action::Deny));
    while svc.stats.prompts_pending() > 0 {
        tokio::task::yield_now().await;
    }
    assert!(!answered.is_finished());
    drop(release);
    answered.await.unwrap();

    let (release, caller) = (hold(), svc.clone());
    let decided = tokio::spawn(async move {
        decide_from(&caller, OFFICIAL, &id, pb::Action::Deny, Anywhere).await
    });
    let told = loop {
        match worker.try_recv() {
            Ok(message) => break message,
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(1)).await,
        }
    };
    assert!(matches!(told, RouterMessage::LiftQuiet(_)));
    assert!(!decided.is_finished());
    drop(release);
    decided.await.unwrap().unwrap();
}

#[tokio::test]
async fn an_answer_takes_the_place_of_the_one_before() {
    use pb::Action::{Allow, Deny};
    let (svc, _worker) = service_and_worker(polkit_must_not_be_asked);
    let mut last = String::new();
    for (action, from, stranger, neighbour) in [
        (Allow, LocalNetwork, false, true),
        (Deny, Anywhere, false, false),
        (Allow, Anywhere, true, true),
        (Allow, LocalNetwork, false, true),
        (Deny, Anywhere, false, false),
    ] {
        let _ui = asked(&svc, tool(1000, 1)).await;
        let reply = submit(&svc, button(action, from)).await;
        let stored = rules(&svc);
        assert_eq!(stored.len(), 1, "the last answer only");
        assert_ne!(
            stored[0].id.to_string(),
            last,
            "the log still tells them apart"
        );
        last = reply.persisted_rule_id;
        assert_eq!(gets_in(&svc, STRANGER, &tool(1000, 1), 8000), stranger);
        assert_eq!(gets_in(&svc, LAN, &tool(1000, 1), 9000), neighbour);
    }
}

// -- the blocked list -----------------------------------------------------

/// Files one refusal nobody was asked about, and returns the id of its entry.
pub(super) fn entry(svc: &FirewallService, process: Process, port: Port, program: bool) -> String {
    let conn = call(LAN, port.0, port.1, process.uid);
    svc.router.blocked().file(unasked(process, conn, program));
    let listed = svc.router.blocked().list(Viewer::All, &svc.engine, true);
    let on_port = |e: &&pb::BlockedProgram| e.targets[0].port == u32::from(port.1);
    listed.iter().find(on_port).expect("listed").id.clone()
}

pub(super) async fn decide_from(
    svc: &FirewallService,
    who: PeerId,
    id: &str,
    action: pb::Action,
    from: InboundFrom,
) -> Result<DecideBlockedProgramResponse, Status> {
    let req = DecideBlockedProgramRequest {
        id: id.into(),
        action: action as i32,
        duration: pb::Duration::Always as i32,
        inbound_from: from as i32,
        ..Default::default()
    };
    let reply = svc.decide_blocked_program(request(req, who)).await;
    reply.map(Response::into_inner)
}

pub(super) fn still_listed(svc: &FirewallService, id: &str) -> bool {
    let listed = svc.router.blocked().list(Viewer::All, &svc.engine, true);
    listed.iter().any(|e| e.id == id)
}

#[tokio::test]
async fn an_entry_about_ones_own_program_is_settled_like_its_question() {
    use pb::Action::{Allow, Deny};
    let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
    let id = entry(&svc, tool(1000, 1), (Tcp, 8000), true);
    for (action, from, code) in [
        (Allow, Unspecified, tonic::Code::FailedPrecondition),
        (Deny, LocalNetwork, tonic::Code::InvalidArgument),
    ] {
        let status = decide_from(&svc, OFFICIAL, &id, action, from).await;
        assert_eq!(status.unwrap_err().code(), code);
        assert!(still_listed(&svc, &id));
    }
    // Another person can neither see it nor settle it.
    let stranger = PeerId {
        uid: 1001,
        ..OFFICIAL
    };
    let status = decide_from(&svc, stranger, &id, Allow, Anywhere).await;
    assert_eq!(status.unwrap_err().code(), tonic::Code::NotFound);
    assert!(rules(&svc).is_empty() && worker.try_recv().is_err());

    let reply = decide_from(&svc, OFFICIAL, &id, Allow, LocalNetwork).await;
    let reply = reply.unwrap();
    let stored = rules(&svc);
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].id.to_string(), reply.rule_id);
    assert_eq!(stored[0].name, "incoming 1");
    let expected = inbound(|scope| {
        scope.exe_path = Some(TOOL.into());
        scope.exe_sha256 = Some("ab".repeat(32));
        scope.uid = Some(1000);
        scope.src_net = Some(SrcNet::Local);
    });
    assert_eq!(stored[0].scope, expected);
    assert!(!still_listed(&svc, &id));
    // The question about it, and "not now", are over.
    let Ok(RouterMessage::LiftQuiet(program)) = worker.try_recv() else {
        panic!("nothing was said");
    };
    assert_eq!(
        (program.direction, program.uid),
        (Direction::Inbound, Some(1000))
    );

    // A client from before this says nothing with a refusal.
    let id = entry(&svc, tool(1000, 2), (Tcp, 8001), true);
    decide_from(&svc, OFFICIAL, &id, Deny, Unspecified)
        .await
        .unwrap();
    let block = rules(&svc).into_iter().find(|r| r.action == Action::Deny);
    let expected = inbound(|scope| {
        scope.exe_path = Some("/home/u/bin/2".into());
        scope.uid = Some(1000);
    });
    assert_eq!(block.unwrap().scope, expected);
}

/// Services, sockets of the kernel, programs nobody could name: the port on
/// screen, with the password.
#[tokio::test]
async fn an_entry_about_a_port_opens_that_port_and_no_other() {
    use pb::Action::{Allow, Deny};
    let kernel = Process {
        uid: Some(0),
        ..Process::unknown(0)
    };
    let hidden = Process {
        uid: Some(1000),
        ..Process::unknown(0)
    };
    let samba = system_service("smbd");
    for (process, port, name) in [
        (samba.clone(), (Tcp, 445), "button-in-tcp-445"),
        (system_service("sshd"), (Tcp, 22), "button-in-tcp-22"),
        (kernel, (Udp, 51820), "button-in-udp-51820"),
        (hidden, (Tcp, 9000), "button-in-tcp-9000"),
        (Process::unknown(0), (Tcp, 9001), "button-in-tcp-9001"),
        // It has a path, but no Allow can carry its digest.
        (game(), (Tcp, 7777), "button-in-tcp-7777"),
    ] {
        let program = process.exe.starts_with("/home/u/bin/1");
        let svc = service_with(true, polkit_denies);
        let id = entry(&svc, process.clone(), port, program);
        let status = decide_from(&svc, OFFICIAL, &id, Allow, Anywhere).await;
        let status = status.unwrap_err();
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{name}");
        assert!(status.message().contains(crate::polkit::INBOUND));
        assert!(still_listed(&svc, &id) && rules(&svc).is_empty());
        // Root is never asked, and closing something never costs one.
        let svc = service_with(true, polkit_must_not_be_asked);
        for (who, from, src) in [
            (ROOT, LocalNetwork, Some(SrcNet::Local)),
            (ROOT, Anywhere, None),
        ] {
            let id = entry(&svc, process.clone(), port, program);
            decide_from(&svc, who, &id, Allow, from).await.unwrap();
            let stored = rules(&svc);
            assert_eq!(names(&stored), [(name, true)], "one rule for a port");
            let expected = inbound(|scope| {
                scope.protocol = Some(port.0);
                scope.dst_port = Some(port.1);
                scope.src_net = src;
            });
            assert_eq!(stored[0].scope, expected);
            // A stranger is still refused after "local network", so the entry
            // comes back.
            svc.engine.replace_rules(vec![]);
            assert!(!still_listed(&svc, &id));
            svc.engine.replace_rules(stored);
        }
    }
    let svc = service_with(true, polkit_must_not_be_asked);
    let id = entry(&svc, samba, (Tcp, 445), false);
    decide_from(&svc, OFFICIAL, &id, Deny, Anywhere)
        .await
        .unwrap();
    let expected = inbound(|scope| {
        scope.protocol = Some(Tcp);
        scope.dst_port = Some(445);
    });
    let stored = rules(&svc);
    assert_eq!(
        (stored[0].action, &stored[0].scope),
        (Action::Deny, &expected)
    );
}

#[tokio::test]
async fn a_blocked_port_says_which_rule_still_opens_it() {
    let svc = service_with(true, polkit_must_not_be_asked);
    // Their sources keep the caller of the entry out.
    let precise = |name: &str, change: &dyn Fn(&mut RuleScope)| Rule {
        name: name.into(),
        ..rule(Action::Allow, |scope| {
            scope.src_net = Some("10.0.0.0/8".parse().unwrap());
            change(scope);
        })
    };
    has(
        &svc,
        &precise("office", &|s| {
            s.dst_port = Some(445);
            s.protocol = Some(Tcp);
        }),
    );
    has(
        &svc,
        &precise("samba", &|s| {
            s.exe_path = Some("/home/u/bin/7".into());
            s.uid = Some(0);
        }),
    );
    // Another program, and the same one of another user.
    for (name, exe, uid) in [("cups", "9", 0), ("mine", "7", 1000)] {
        let other = precise(name, &|s| {
            s.exe_path = Some(format!("/home/u/bin/{exe}").into());
            s.uid = Some(uid);
        });
        has(&svc, &other);
    }
    let id = entry(&svc, system_service("smbd"), (Tcp, 445), false);
    let reply = decide_from(&svc, OFFICIAL, &id, pb::Action::Deny, Anywhere).await;
    let mut said: Vec<String> = reply
        .unwrap()
        .note
        .split("; ")
        .map(str::to_string)
        .collect();
    said.sort();
    assert_eq!(
        said,
        [
            "the rule \"office\" still lets some machines reach tcp/445",
            "the rule \"samba\" still lets some machines reach tcp/445"
        ]
    );
    let office = Process {
        uid: Some(0),
        ..Process::unknown(0)
    };
    assert!(gets_in(&svc, "10.1.2.3", &office, 445), "and it does");
}

/// Entries about services are on everybody's list. One person's password
/// dialog leaves them there, under the id the others have on screen.
#[tokio::test(start_paused = true)]
async fn an_open_password_dialog_hides_no_entry_from_the_others() {
    use pb::Action::{Allow, Deny};
    fn refused_after_a_minute(
        _: PeerId,
        _: &'static str,
    ) -> futures::future::BoxFuture<'static, Result<(), String>> {
        Box::pin(async {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            Err("the dialog was dismissed".into())
        })
    }
    let svc = service_with(true, refused_after_a_minute);
    let samba = || system_service("smbd");
    let id = entry(&svc, samba(), (Tcp, 445), false);
    let first = tokio::spawn({
        let (svc, id) = (svc.clone(), id.clone());
        async move { decide_from(&svc, OFFICIAL, &id, Allow, Anywhere).await }
    });
    let entry_id = id.parse().unwrap();
    while is_free(&svc, entry_id) {
        tokio::task::yield_now().await;
    }
    assert_eq!(entry(&svc, samba(), (Tcp, 445), false), id, "refused again");
    let other = PeerId {
        uid: 1001,
        ..OFFICIAL
    };
    let status = decide_from(&svc, other, &id, Deny, Anywhere).await;
    let status = status.unwrap_err();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    assert!(status.message().contains("somebody is answering this"));

    let status = first.await.unwrap().unwrap_err();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    decide_from(&svc, other, &id, Deny, Anywhere).await.unwrap();
    assert!(!still_listed(&svc, &id));
}

/// Whoever knocks from outside is refused already, and everybody sees the
/// entry. To "block" them would shut out the machines somebody let in, over
/// SSH for example, and a refusal asks for no password.
#[tokio::test]
async fn a_click_on_a_stranger_does_not_close_the_port_for_the_others() {
    use pb::Action::{Allow, Deny};
    let sshd = || Process {
        exe_confirmed: true,
        ..system_service("sshd")
    };
    let stranger = |svc: &FirewallService| {
        let mut knock = call(STRANGER, Tcp, 22, Some(0));
        knock.src_local = false;
        svc.router.blocked().file(unasked(sshd(), knock, false));
        let listed = svc.router.blocked().list(Viewer::All, &svc.engine, true);
        listed[0].clone()
    };
    let local = |name: &str| Rule {
        name: name.into(),
        ..rule(Action::Allow, |scope| {
            scope.protocol = Some(Tcp);
            scope.dst_port = Some(22);
            scope.src_net = Some(SrcNet::Local);
        })
    };
    let from_the_lan = |change: &dyn Fn(&mut RuleScope)| {
        rule(Action::Allow, |scope| {
            scope.src_net = Some("192.168.1.0/24".parse().unwrap());
            change(scope);
        })
    };
    for lets_in in [
        // An administrator's, and one a button has stored.
        local("ssh"),
        local("button-in-tcp-22"),
        // For every port, or for whatever root runs.
        from_the_lan(&|_| {}),
        from_the_lan(&|scope| scope.protocol = Some(Tcp)),
        from_the_lan(&|scope| scope.uid = Some(0)),
        rule(Action::Allow, |scope| scope.src_net = Some(SrcNet::Local)),
        // For the program itself.
        rule(Action::Allow, |scope| {
            scope.exe_path = Some(sshd().exe);
            scope.uid = Some(0);
            scope.src_net = Some(SrcNet::Local);
        }),
    ] {
        let svc = service_with(true, polkit_allows);
        has(&svc, &lets_in);
        let listed = stranger(&svc);
        let name = lets_in.name.as_str();
        // The list says so only of a rule about the port.
        if lets_in.scope.dst_port.is_some() {
            assert_eq!(listed.reason(), pb::BlockedReason::OutsideRule);
        }
        let id = listed.id;
        let status = decide_from(&svc, OFFICIAL, &id, Deny, Anywhere).await;
        let status = status.unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        let named = format!("the rule \"{name}\" lets some machines reach tcp/22");
        assert!(status.message().contains(&named), "{status:?}");
        assert!(still_listed(&svc, &id));
        assert_eq!(rules(&svc), std::slice::from_ref(&lets_in));
        assert!(gets_in(&svc, LAN, &sshd(), 22));
        // To let them in as well is another matter.
        decide_from(&svc, OFFICIAL, &id, Allow, Anywhere)
            .await
            .unwrap();
        assert!(gets_in(&svc, STRANGER, &sshd(), 22));
    }

    // The button's rule was edited, to one network or to another port, and has
    // kept its name. It is stronger than the refusal, or not about it.
    let edited = |change: &dyn Fn(&mut RuleScope)| Rule {
        name: "button-in-tcp-22".into(),
        ..from_the_lan(&|scope| {
            scope.protocol = Some(Tcp);
            scope.dst_port = Some(22);
            change(scope);
        })
    };
    let other_port = edited(&|scope| {
        scope.src_net = None;
        scope.dst_port = Some(2222);
    });
    for (lets_in, port) in [(edited(&|_| {}), 22), (other_port, 2222)] {
        let svc = service_with(true, polkit_must_not_be_asked);
        has(&svc, &lets_in);
        let id = stranger(&svc).id;
        let reply = decide_from(&svc, OFFICIAL, &id, Deny, Anywhere).await;
        let note = reply.unwrap().note;
        assert_eq!(note.contains("still lets some"), port == 22, "{note}");
        let stored = rules(&svc);
        assert!(stored.contains(&lets_in), "{stored:?}");
        assert!(gets_in(&svc, LAN, &sshd(), port));
        assert!(!gets_in(&svc, STRANGER, &sshd(), 22));
    }

    // One for the programs of a user who does not hold the port says nothing.
    let svc = service_with(true, polkit_must_not_be_asked);
    has(&svc, &from_the_lan(&|scope| scope.uid = Some(1000)));
    let id = stranger(&svc).id;
    decide_from(&svc, OFFICIAL, &id, Deny, Anywhere)
        .await
        .unwrap();

    // A rule that is off lets nobody in, so there is nothing to lose.
    let svc = service_with(true, polkit_must_not_be_asked);
    let off = Rule {
        enabled: false,
        ..local("ssh")
    };
    has(&svc, &off);
    let id = entry(&svc, sshd(), (Tcp, 22), false);
    decide_from(&svc, OFFICIAL, &id, Deny, Anywhere)
        .await
        .unwrap();
}

/// An answer for an hour, or until the next start, leaves what was decided
/// for good as it was.
#[tokio::test]
async fn an_answer_that_ends_takes_nothing_lasting_with_it() {
    use pb::Action::{Allow, Deny};
    let limited = |action, duration: pb::Duration, secs| {
        let mut req = button(action, Anywhere);
        req.get_mut().duration = duration as i32;
        req.get_mut().duration_seconds = secs;
        req
    };
    let limits = [
        (pb::Duration::Seconds, 3600),
        (pb::Duration::UntilRestart, 0),
    ];
    let own = |change: &dyn Fn(&mut RuleScope)| {
        rule(Action::Allow, |scope| {
            scope.exe_path = Some(TOOL.into());
            scope.uid = Some(1000);
            scope.src_net = Some(SrcNet::Local);
            change(scope);
        })
    };
    let pinned = own(&|s| s.exe_sha256 = Some("ab".repeat(32)));
    let on_a_port = own(&|s| s.dst_port = Some(9000));
    for (duration, secs) in limits {
        // An Allow goes beside the lasting one, and that one is still there
        // when it has ended.
        let (svc, _worker) = service_and_worker(polkit_must_not_be_asked);
        has(&svc, &pinned);
        let _ui = asked(&svc, tool(1000, 1)).await;
        submit(&svc, limited(Allow, duration, secs)).await;
        let stored = rules(&svc);
        assert_eq!(names(&stored), [("in", true), ("incoming 1", true)]);
        assert!(gets_in(&svc, STRANGER, &tool(1000, 1), 8000));
        svc.engine.remove_rule(stored[1].id);
        assert!(gets_in(&svc, LAN, &tool(1000, 1), 8000));

        // A refusal would lose to these, and nobody would switch them on
        // again. The question stays open for another answer.
        for lasting in [&pinned, &on_a_port] {
            let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
            has(&svc, lasting);
            let _ui = asked(&svc, tool(1000, 1)).await;
            let status = svc.submit_verdict(limited(Deny, duration, secs)).await;
            let status = status.unwrap_err();
            assert_eq!(status.code(), tonic::Code::FailedPrecondition);
            assert!(status.message().contains("the rule \"in\""), "{status:?}");
            assert!(worker.try_recv().is_err());
            assert_eq!(rules(&svc), std::slice::from_ref(lasting));
            submit(&svc, button(Deny, Anywhere)).await;
            assert!(!gets_in(&svc, LAN, &tool(1000, 1), 9000));
        }

        // It wins over this one by itself.
        let (svc, _worker) = service_and_worker(polkit_must_not_be_asked);
        has(&svc, &own(&|_| {}));
        let _ui = asked(&svc, tool(1000, 1)).await;
        submit(&svc, limited(Deny, duration, secs)).await;
        let stored = rules(&svc);
        assert_eq!(names(&stored), [("in", true), ("incoming 1", true)]);
        assert!(!gets_in(&svc, LAN, &tool(1000, 1), 8000));

        // One that ends no later is replaced as ever.
        let (svc, _worker) = service_and_worker(polkit_must_not_be_asked);
        for action in [Allow, Deny] {
            let _ui = asked(&svc, tool(1000, 1)).await;
            submit(&svc, limited(action, duration, secs)).await;
        }
        assert_eq!(names(&rules(&svc)), [("incoming 1", true)]);
    }
    // The port a button has opened for good.
    let (svc, _worker) = service_and_worker(polkit_allows);
    let ui = asked(&svc, game()).await;
    submit(&svc, button(Allow, Anywhere)).await;
    drop(ui);
    let _ui = asked(&svc, game()).await;
    let req = limited(Deny, pb::Duration::Seconds, 3600);
    let status = svc.submit_verdict(req).await.unwrap_err();
    assert!(status.message().contains("\"button-in-tcp-8000\""));
}

/// Several ports, several entries: blocking the program settles them all.
#[tokio::test]
async fn blocking_a_program_that_cannot_be_allowed_names_it() {
    let (svc, _worker) = service_and_worker(polkit_must_not_be_asked);
    let id = entry(&svc, game(), (Tcp, 7777), true);
    entry(&svc, game(), (Udp, 7778), true);
    decide_from(&svc, OFFICIAL, &id, pb::Action::Deny, Anywhere)
        .await
        .unwrap();
    let stored = rules(&svc);
    assert_eq!(names(&stored), [("incoming 1", true)]);
    assert_eq!(stored[0].scope.exe_path, Some(TOOL.into()));
    let left = svc.router.blocked().list(Viewer::All, &svc.engine, true);
    assert!(left.is_empty());
}

/// The clients say it before the click, so it must be true of the rule.
#[tokio::test]
async fn an_entry_says_whether_a_block_is_about_its_port() {
    for (process, program) in [
        (tool(1000, 1), true),
        (game(), true),
        // Several programs of the user hold the socket.
        (tool(1000, 1), false),
        (Process::unknown(0), false),
        (system_service("smbd"), false),
    ] {
        let svc = service_with(true, polkit_must_not_be_asked);
        let id = entry(&svc, process, (Tcp, 7777), program);
        let listed = svc.router.blocked().list(Viewer::All, &svc.engine, true);
        decide_from(&svc, OFFICIAL, &id, pb::Action::Deny, Anywhere)
            .await
            .unwrap();
        let by_port = !rules(&svc)[0].scope.names_program();
        assert_eq!(listed[0].cannot_block_program, by_port);
        assert_eq!(by_port, !program);
    }
}

#[tokio::test]
async fn incoming_entries_go_to_a_client_that_asks_for_them() {
    let svc = service(true);
    entry(&svc, tool(1000, 1), (Tcp, 8000), true);
    let list = |inbound, who| {
        let svc = svc.clone();
        async move {
            let req = request(ListBlockedProgramsRequest { inbound }, who);
            let listed = svc.list_blocked_programs(req).await.unwrap();
            listed.into_inner().programs.len()
        }
    };
    assert_eq!(list(true, OFFICIAL).await, 1);
    assert_eq!(list(false, OFFICIAL).await, 0, "an app from before 0.12");
    let status = svc.get_status(request(StatusRequest {}, OFFICIAL)).await;
    assert_eq!(status.unwrap().into_inner().blocked_programs, 0);
}

/// "Not now" ends when somebody writes a rule about the program, wherever
/// they do it.
#[tokio::test]
async fn a_rule_from_elsewhere_ends_not_now() {
    let (svc, worker) = service_and_worker(polkit_must_not_be_asked);
    let scope = |scope: &mut RuleScope| {
        scope.exe_path = Some(TOOL.into());
        scope.uid = Some(1000);
        scope.src_net = Some(SrcNet::Local);
        scope.dst_port = Some(1);
    };
    let about = rule(Action::Allow, scope);
    let mut off = about.clone();
    off.enabled = false;
    let mut outgoing = about.clone();
    outgoing.scope.direction = None;
    outgoing.scope.src_net = None;
    for other in [&off, &outgoing] {
        upsert(&svc, convert::rule_to_pb(other), OFFICIAL)
            .await
            .unwrap();
        assert!(worker.try_recv().is_err());
    }
    let lifted = RouterMessage::LiftQuiet(ProgramKey {
        direction: Direction::Inbound,
        uid: Some(1000),
        origin: Origin::Image {
            path: TOOL.into(),
            sha256: None,
        },
    });
    upsert(&svc, convert::rule_to_pb(&about), OFFICIAL)
        .await
        .unwrap();
    assert_eq!(worker.try_recv().unwrap(), lifted);
    let import = ApplyRulesRequest {
        rules: vec![convert::rule_to_pb(&about)],
        replace: false,
    };
    svc.apply_rules(request(import, ROOT)).await.unwrap();
    assert_eq!(worker.try_recv().unwrap(), lifted);
}
