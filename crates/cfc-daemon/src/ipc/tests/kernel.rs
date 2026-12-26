//! From an answer or an RPC to the store and to the kernel's own rules, with a
//! stand-in for nft.

use super::incoming::{
    asked, blocked_all, button, decide_from, entry, game, names, rules, still_listed, submit,
    BY_THE_RULES,
};
use super::list_inbound::has;
use super::*;
use crate::blocked::tests::{service as system_service, tool};
use crate::inbound::writer::tests::{fill_the_disk, Bench};
use crate::reachable::tests::rule;
use cfc_core::{Action, Protocol, Rule};
use cfc_proto::v1 as pb;
use cfc_proto::v1::InboundFrom::Anywhere;

/// Opens this TCP port to everyone by its number, as an administrator does.
fn open(port: u16) -> Rule {
    Rule {
        name: format!("open {port}"),
        ..rule(Action::Allow, |scope| {
            scope.protocol = Some(Protocol::Tcp);
            scope.dst_port = Some(port);
        })
    }
}

/// A daemon with these rules whose kernel filters incoming connections.
async fn filtering(open: &[&Rule]) -> (FirewallService, Bench, Worker) {
    let (svc, worker) = service_and_worker(polkit_allows);
    for rule in open {
        has(&svc, rule);
    }
    let bench = Bench::wired_over(&svc.engine, &svc.store).await;
    (svc, bench, worker)
}
type Worker = std::sync::mpsc::Receiver<RouterMessage>;

async fn delete(svc: &FirewallService, rule: &Rule) -> Result<DeleteRuleResponse, Status> {
    let id = rule.id.to_string();
    let reply = svc.delete_rule(request(DeleteRuleRequest { id }, ROOT));
    reply.await.map(Response::into_inner)
}

fn is_untouched(status: &Status) -> bool {
    status.code() == tonic::Code::Internal
        && status
            .message()
            .contains("nothing was changed: the kernel refused the inbound rules")
}

/// The client must not read that a port is closed while the kernel still lets
/// everyone in when the daemon is dead.
#[tokio::test(flavor = "multi_thread")]
async fn a_removal_the_kernel_refuses_is_refused_to_the_client() {
    let (ssh, web) = (open(22), open(8080));
    let (svc, bench, _worker) = filtering(&[&ssh, &web]).await;
    let before = rules(&svc);
    bench.refuse(true);
    assert!(is_untouched(&delete(&svc, &web).await.unwrap_err()));
    // Switching it off, and an import that leaves it out, close it as well.
    let mut off = convert::rule_to_pb(&web);
    off.enabled = false;
    assert!(is_untouched(&upsert(&svc, off, ROOT).await.unwrap_err()));
    let import = || ApplyRulesRequest {
        rules: vec![convert::rule_to_pb(&ssh)],
        replace: true,
    };
    let refused = svc.apply_rules(request(import(), ROOT)).await;
    assert!(is_untouched(&refused.unwrap_err()));
    bench.quiet().await;
    assert_eq!(rules(&svc), before);
    assert!(bench.kernel_opens(8080) && bench.next_boot_opens(8080));

    bench.refuse(false);
    let reply = svc.apply_rules(request(import(), ROOT)).await.unwrap();
    assert_eq!((reply.get_ref().removed, &*reply.get_ref().note), (1, ""));
    assert!(!bench.kernel_opens(8080), "before the client is told");
    bench.quiet().await;
    fill_the_disk(&bench);
    let refused = delete(&svc, &ssh).await.unwrap_err();
    let said = refused.message();
    assert!(said.starts_with("nothing was changed: "), "{said}");
    assert!(said.contains("could not be written"), "{said}");
    assert!(bench.kernel_opens(22) && bench.next_boot_opens(22));
    assert_eq!(rules(&svc).len(), 1);
}

/// "Block" for a program that can also be behind a port that a rule opens to
/// everyone.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_closes_the_open_port_before_anything_is_refused() {
    let web = open(9000);
    let (svc, bench, worker) = filtering(&[&open(22), &web]).await;
    let before = rules(&svc);
    let ui = asked(&svc, tool(1000, 1)).await;
    bench.refuse(true);
    let reply = submit(&svc, button(pb::Action::Deny, Anywhere)).await;
    let error = &reply.persist_error;
    assert!(
        error.starts_with("the connection was refused, but the rule could not be saved: nothing"),
        "{error}"
    );
    assert_eq!(next_outcome(&worker).await, blocked_all(Action::Deny));
    // From the list, the entry stays there to try again.
    let id = entry(&svc, tool(1000, 2), (Protocol::Tcp, 8000), true);
    let refused = decide_from(&svc, OFFICIAL, &id, pb::Action::Deny, Anywhere).await;
    let refused = refused.unwrap_err();
    assert!(refused.message().contains("nothing was changed"));
    assert!(still_listed(&svc, &id));
    bench.quiet().await;
    assert_eq!(rules(&svc), before);
    assert!(bench.kernel_opens(9000));

    bench.refuse(false);
    drop(ui);
    let _ui = asked(&svc, tool(1000, 1)).await;
    let reply = submit(&svc, button(pb::Action::Deny, Anywhere)).await;
    assert_eq!(reply.persist_error, "");
    assert!(!bench.kernel_opens(9000) && !bench.next_boot_opens(9000));
    assert_eq!(next_outcome(&worker).await, blocked_all(Action::Deny));
    // Root holds the port of SSH, so no program of this user is behind it.
    assert!(bench.kernel_opens(22) && bench.next_boot_opens(22));
}

/// The rule an earlier button stored for the port goes in the same change.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_takes_back_the_port_its_allow_has_opened() {
    let (svc, bench, worker) = filtering(&[]).await;
    let ui = asked(&svc, game()).await;
    submit(&svc, button(pb::Action::Allow, Anywhere)).await;
    assert_eq!(next_outcome(&worker).await, BY_THE_RULES);
    bench.quiet().await;
    assert!(bench.kernel_opens(8000));
    drop(ui);

    let _ui = asked(&svc, game()).await;
    let reply = submit(&svc, button(pb::Action::Deny, Anywhere)).await;
    assert_eq!(
        names(&rules(&svc)),
        [("button-in-tcp-8000", false), ("incoming 1", true)]
    );
    assert!(!bench.kernel_opens(8000) && !bench.next_boot_opens(8000));
    let note = reply.persist_note;
    assert!(note.contains("\"button-in-tcp-8000\""), "{note}");
}

/// The daemon lets the connection in by the new rule. That the kernel cannot
/// keep the port open without the daemon is put right by a later look.
#[tokio::test(flavor = "multi_thread")]
async fn an_allow_counts_although_the_kernel_refuses_its_text() {
    let (svc, bench, worker) = filtering(&[&open(22)]).await;
    let samba = system_service("smbd");
    let id = entry(&svc, samba, (Protocol::Tcp, 445), false);
    let _ui = asked(&svc, game()).await;
    bench.refuse(true);
    let reply = submit(&svc, button(pb::Action::Allow, Anywhere)).await;
    assert_eq!(reply.persist_error, "");
    assert_eq!(next_outcome(&worker).await, BY_THE_RULES);
    decide_from(&svc, OFFICIAL, &id, pb::Action::Allow, Anywhere)
        .await
        .unwrap();
    bench.quiet().await;
    assert_eq!(rules(&svc).len(), 3);
    assert!(bench.kernel_opens(22) && !bench.kernel_opens(445));

    bench.refuse(false);
    bench.writer().look().await.unwrap();
    bench.quiet().await;
    assert!(bench.kernel_opens(445) && bench.kernel_opens(8000));
}

/// On the first queue nobody looks for the program behind a port.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_of_a_program_of_root_says_when_it_blocks_nothing() {
    let block = |uid| {
        let block = rule(Action::Deny, |scope| {
            scope.exe_path = Some("/usr/bin/smbd".into());
            scope.uid = Some(uid);
        });
        convert::rule_to_pb(&block)
    };
    let (svc, bench, _worker) = filtering(&[]).await;
    let note = |rule| async {
        let req = UpsertRuleRequest { rule: Some(rule) };
        let reply = svc.upsert_rule(request(req, ROOT)).await.unwrap();
        reply.into_inner().note
    };
    assert_eq!(note(block(0)).await, "");
    bench.writer().queue_failed();
    bench.quiet().await;
    assert_eq!(note(block(1000)).await, "");
    let warned = note(block(0)).await;
    assert!(warned.contains("a program of root blocks nothing"));
}
