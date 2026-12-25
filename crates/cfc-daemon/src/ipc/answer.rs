//! Answering a prompt, and settling a program of the blocked list.
//!
//! Both end in the same place: a rule about one program, checked by the same
//! gates and written by [`FirewallService::store_answer_rule`]. What an answer
//! about an incoming connection stores is in [`super::incoming`]. What differs
//! is what waits. Packets are parked behind a prompt, so its answer runs in a
//! task of its own: a client that hangs up, or a rule write that hangs, must
//! not leave them without a verdict.

use super::incoming::{self, Subject};
use super::*;
use crate::prompts::{compute_binding, Claim, PromptBinding};
use crate::question::{Origin, PromptOutcome};
use cfc_core::{Action, Direction, Process, Rule, Verdict, VerdictSource};
use cfc_proto::v1::{
    DecideBlockedProgramRequest, DecideBlockedProgramResponse, InboundFrom, RuleScope,
};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// Longest lifetime of a timed rule made from an answer: 30 days. A longer
/// one is `Always` in all but name; the rule editor can still write it.
const MAX_ANSWER_SECS: u32 = 30 * 86_400;

/// How long the packets behind an answer wait for its rule to be written. An
/// ordinary write takes milliseconds; past this the disk, or the network
/// mount the program lives on, is stuck.
pub(super) const RULE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// A rule an answer asks for, past every gate that needs no waiting.
pub(super) struct AnswerRule {
    pub(super) rule: Rule,
    /// Pinned to the digest of the image the answer was about.
    bound: bool,
    /// What a button about an incoming connection was pressed for. Its rule
    /// also changes earlier ones.
    pub(super) button: Option<Subject>,
}

/// Builds the rule from what the client sent, for the program `binding`
/// describes.
pub(super) fn answer_rule(
    name: String,
    action: i32,
    duration: i32,
    duration_seconds: u32,
    scope: RuleScope,
    binding: &PromptBinding,
) -> Result<AnswerRule, String> {
    // One authority on what a storable rule is: `rule_from_pb`, the same
    // conversion the UpsertRule path runs, gates and all. This path used
    // to replicate a single gate of the list by hand (`reject_unscoped`),
    // so the *higher volume* of the two paths - every "Allow always"
    // click in the tray, every prompt answered in the GUI - happily
    // persisted scopes UpsertRule refuses: a parent_exe-only scope that
    // matches every process, or the `<unknown>` placeholder as an exe. A
    // copied gate list would just drift again the next time one is added.
    let mut rule = convert::rule_from_pb(&RuleInfo {
        id: String::new(),
        name,
        enabled: true,
        action,
        duration,
        scope: Some(scope),
        created_at_unix_ms: 0,
        hit_count: 0,
        duration_seconds,
    })?;
    // Persist only an explicit mapped target. Checked first, so a
    // refusal here never costs the user a polkit dialog.
    let bound = bind_prompt_allow(&mut rule, binding)?;
    Ok(AnswerRule {
        rule,
        bound,
        button: None,
    })
}

/// Stores `rules`, new or not, and deletes those with the ids `gone`: all of
/// it or nothing. Then the engine has it too. Every rule an answer changes
/// goes through here.
///
/// The caller holds [`Engine::lock_mutations`].
fn write_rules(
    engine: &Engine,
    store: &RuleStore,
    rules: Vec<Rule>,
    gone: &[uuid::Uuid],
) -> Result<(), Status> {
    store
        .change_rules(&rules, gone)
        .map_err(|e| Status::internal(e.to_string()))?;
    let mut all = engine.snapshot().rules;
    all.retain(|old| !gone.contains(&old.id) && rules.iter().all(|new| new.id != old.id));
    all.extend(rules);
    engine.replace_rules(all);
    Ok(())
}

/// Checks `duration_seconds` against `duration` before anything is answered,
/// so a client can correct the request and send it again.
fn check_lifetime(duration: i32, duration_seconds: u32) -> Result<(), Status> {
    let timed = duration == cfc_proto::v1::Duration::Seconds as i32;
    let problem = match (timed, duration_seconds) {
        (true, 1..=MAX_ANSWER_SECS) | (false, 0) => return Ok(()),
        (true, 0) => "duration_seconds must be positive".to_string(),
        (true, _) => format!("duration_seconds may be at most {MAX_ANSWER_SECS} (30 days)"),
        (false, _) => "duration_seconds requires timed duration".to_string(),
    };
    Err(Status::invalid_argument(problem))
}

/// Refuses an answer about an outgoing connection that says who may connect.
/// Ignoring the field would store a rule about the wrong direction.
fn refuse_inbound_from(from: i32) -> Result<(), Status> {
    if from == InboundFrom::Unspecified as i32 {
        return Ok(());
    }
    Err(Status::invalid_argument(
        "inbound_from is only for an incoming connection, and this one is outgoing",
    ))
}

/// What an Allow for a blocked program must carry. The path is judged again,
/// because the entry may be hours old: a directory that only root could write
/// then may belong to a user now.
fn judge_again(process: &Process, at_refusal: &PromptBinding) -> Result<PromptBinding, String> {
    let now = compute_binding(process);
    if !now.hash_expected && !at_refusal.hash_expected {
        return Ok(now);
    }
    let sha256 = process
        .sha256
        .clone()
        .or_else(|| at_refusal.sha256.clone())
        .ok_or(
            "someone other than root can change this program's file, and its content could \
             not be identified when it was refused, so an Allow cannot be stored for it",
        )?;
    // The rule is pinned to the image that was refused. When another file is
    // there now, that rule would never match and the click would do nothing.
    // A path the daemon's sandbox hides (`ProtectHome`) cannot be compared,
    // and the pinned digest covers it.
    let there = crate::process_resolve::sha256_file(&process.exe, cfc_core::rule::SHA256_MAX_LEN);
    if there.is_some_and(|there| there != sha256) {
        return Err(
            "the program's file has changed since it was refused; run it again and \
             answer its next prompt"
                .into(),
        );
    }
    Ok(PromptBinding {
        hash_expected: true,
        sha256: Some(sha256),
        ..now
    })
}

/// The same words for an id that never existed, one a rule has decided, and
/// another user's: an id must not tell whether it exists.
fn no_such_entry() -> Status {
    Status::not_found("no such blocked program; it may have been settled already")
}

impl FirewallService {
    /// `SubmitVerdict`, for a peer that may change the firewall.
    pub(super) async fn answer_prompt(
        &self,
        peer: PeerId,
        req: VerdictRequest,
    ) -> Result<VerdictResponse, Status> {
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
        check_lifetime(req.duration, req.duration_seconds)?;
        if req.keep_quiet && action == Action::Allow {
            return Err(Status::invalid_argument(
                "keep_quiet means \"block for now\" and needs a Deny or a Reject",
            ));
        }
        let verdict = Verdict {
            action,
            source: VerdictSource::UserPrompt,
        };
        // A question that is over says nothing about its direction, and the
        // claim below fails.
        let incoming = match self.router.question(&req.prompt_id) {
            Some(question) if question.program.direction == Direction::Inbound => {
                Some(self.check_incoming(&req, action, question).await?)
            }
            Some(_) => {
                refuse_inbound_from(req.inbound_from)?;
                None
            }
            None => None,
        };

        // The prompt is reserved FIRST, and the standing rule is only written
        // if that worked.
        //
        // The other order persisted unconditionally and then discovered the
        // prompt was gone - so a click on a card whose prompt had already timed
        // out created a permanent rule while every client said "too late". For
        // "Allow always" that is standing network access granted by a click the
        // user was told did nothing. Prompt ids start from a random seed each
        // session (`nfqueue::prompt_session_seed`), which makes a stale card
        // naming a live id unlikely, not impossible. A verdict that reached
        // nothing should leave nothing behind.
        let claim = self.router.claim(&req.prompt_id);
        let accepted = claim.is_some();
        if let Some(id) = numeric_id {
            self.audience.forget(id);
        }
        // Logged before any await: the rule can wait minutes on a polkit
        // dialog, and a client that hangs up meanwhile drops this handler.
        // The standing rule gets its own line.
        info!(
            rpc = "SubmitVerdict",
            peer_uid = peer.uid,
            peer_pid = ?peer.pid,
            prompt_id = %req.prompt_id,
            action = ?action,
            persist_requested = req.persist_scope.is_some() || matches!(incoming, Some(Some(_))),
            keep_quiet = req.keep_quiet,
            outcome = if accepted { "accepted" } else { "no-such-prompt" },
            "verdict submitted"
        );
        let Some(claim) = claim else {
            if let Some(id) = numeric_id {
                self.router.late_answer(id);
            }
            return Ok(VerdictResponse::default());
        };
        let service = self.clone();
        let settle = async move {
            match incoming {
                Some(rule) => {
                    service
                        .settle_incoming(peer, req, verdict, rule, claim)
                        .await
                }
                None => service.settle_prompt(peer, req, verdict, claim).await,
            }
        };
        tokio::spawn(settle).await.map_err(|error| {
            Status::internal(format!(
                "the answer was not completed, and what waited was refused: {error}"
            ))
        })
    }

    /// Stores the rule the answer asked for, if any, then releases what waits
    /// behind the prompt. `claim` ends the prompt when it is dropped, after
    /// both.
    async fn settle_prompt(
        &self,
        peer: PeerId,
        mut req: VerdictRequest,
        verdict: Verdict,
        mut claim: Claim,
    ) -> VerdictResponse {
        let mut reply = VerdictResponse {
            accepted: true,
            ..Default::default()
        };
        let Some(scope) = req.persist_scope.take() else {
            claim.send(if req.keep_quiet {
                PromptOutcome::RefuseAll {
                    verdict,
                    quiet: true,
                }
            } else {
                PromptOutcome::ReleaseShown(verdict)
            });
            return reply;
        };

        let mut shown = Some(verdict);
        let stored = match answer_rule(
            format!("user prompt {}", req.prompt_id),
            req.action,
            req.duration,
            req.duration_seconds,
            scope,
            claim.binding(),
        ) {
            Err(error) => Err(error),
            Ok(answer) => {
                // "Customize" in the app can turn the answer into a rule for
                // every program; that needs what UpsertRule needs. The flow
                // on screen does not wait for the password.
                let allowed = if let Some(password) = self.needs_password(peer, &answer.rule) {
                    claim.send(PromptOutcome::AnswerShown(verdict));
                    shown = None;
                    self.password_for_prompt(peer, password, &mut claim).await
                } else {
                    Ok(())
                };
                match allowed {
                    Ok(()) => {
                        self.store_answer_rule(peer, "SubmitVerdict", &req.prompt_id, answer, None)
                            .await
                    }
                    Err(error) => Err(error),
                }
            }
        };

        claim.send(match (&stored, shown) {
            // "Block for now" refuses what its rule does not cover as well.
            (Ok(_), _) if req.keep_quiet => PromptOutcome::RefuseAll {
                verdict,
                quiet: true,
            },
            (Ok(_), shown) => PromptOutcome::Rejudge { shown },
            // A refusal covers everything that waits, rule or no rule.
            (Err(_), _) if verdict.action != Action::Allow => PromptOutcome::RefuseAll {
                verdict,
                quiet: req.keep_quiet,
            },
            // An Allow without its rule covers the flow on screen only.
            (Err(_), Some(verdict)) => PromptOutcome::ReleaseShown(verdict),
            (Err(_), None) => PromptOutcome::Rejudge { shown: None },
        });

        // NOT a Status error when the rule fails: the verdict reached the
        // waiting connection, so failing the RPC now would tell the client
        // nothing happened when half of it did - and the client would invite
        // a retry of a prompt that no longer exists. The reason travels back
        // so the client can say why no standing rule exists. Nor may it turn
        // into `accepted = false`: a client that says "Rule created" on the
        // strength of `accepted` alone is telling the user something untrue,
        // which for a firewall is the worst kind of wrong.
        match stored {
            Ok((id, note)) => {
                reply.persisted_rule_id = id.to_string();
                reply.persist_note = note;
            }
            Err(error) => {
                warn!(
                    rpc = "SubmitVerdict",
                    peer_uid = peer.uid,
                    peer_pid = ?peer.pid,
                    prompt_id = %req.prompt_id,
                    persist_error = error.as_str(),
                    "prompt rule not stored"
                );
                reply.persist_error = format!(
                    "the verdict was applied, but the standing rule could not be saved: {error}"
                );
            }
        }
        reply
    }

    /// Asks polkit for a rule that [`Self::needs_password`]. What waits
    /// behind the prompt is refused once the dialog has been open for the
    /// length of a prompt: it may stay up for two minutes, and parked packets
    /// hold kernel queue slots.
    pub(super) async fn password_for_prompt(
        &self,
        peer: PeerId,
        action: &'static str,
        claim: &mut Claim,
    ) -> Result<(), String> {
        let hold = Duration::from_secs(self.policy().prompt_timeout_secs.into());
        let mut asked = self.ask_password(peer, action);
        match tokio::time::timeout(hold, &mut asked).await {
            Ok(answer) => answer,
            Err(_) => {
                claim.send(PromptOutcome::RefuseAll {
                    verdict: Verdict::from_policy(Action::Deny),
                    quiet: false,
                });
                asked.await
            }
        }
    }

    /// Writes the rule of an answer. `Ok` carries its id and a note for the
    /// user, `Err` the reason no rule was stored. `about` is the prompt or
    /// blocked program it settles, for the journal. `blocked` is that program:
    /// nothing is stored when another rule has decided it in the meantime.
    pub(super) async fn store_answer_rule(
        &self,
        peer: PeerId,
        rpc: &'static str,
        about: &str,
        AnswerRule {
            mut rule,
            bound,
            button,
        }: AnswerRule,
        blocked: Option<Entry>,
    ) -> Result<(uuid::Uuid, String), String> {
        let id = rule.id;
        let about = about.to_string();
        // Whoever sets it first decides: the write, which then runs to its
        // end, or the timeout, after which the write must not start. Without
        // it a write stuck behind a slow one would still store the rule after
        // the user was told that there is none.
        let taken = Arc::new(AtomicBool::new(false));
        let write_taken = taken.clone();
        let write = async move {
            resolve_exe_off_thread(&mut rule.scope).await?;
            self.mutate(move |engine, store| {
                if write_taken.swap(true, Ordering::SeqCst) {
                    return Err(Status::deadline_exceeded("the write was given up"));
                }
                if blocked.is_some_and(|entry| entry.is_decided(engine)) {
                    return Err(no_such_entry());
                }
                let mut changed = Vec::new();
                let superseded = button
                    .map(|subject| subject.supersedes(&engine.snapshot().rules, &rule))
                    .unwrap_or_default();
                for mut off in superseded.disabled.iter().cloned() {
                    engine.preserve_server_owned(&mut off);
                    changed.push(off);
                }
                changed.push(rule.clone());
                let replaced = incoming::ids(&superseded.replaced);
                write_rules(engine, store, changed, &replaced)?;
                // Logged with the write: a client that hangs up now drops the
                // handler, not this blocking task.
                info!(
                    rpc,
                    peer_uid = peer.uid,
                    peer_pid = ?peer.pid,
                    prompt_id = %about,
                    rule_id = %rule.id,
                    action = ?rule.action,
                    duration = ?rule.duration,
                    ?replaced,
                    disabled = ?incoming::ids(&superseded.disabled),
                    "prompt rule stored"
                );
                Ok(superseded.note())
            })
            .await
        };
        let others = match tokio::time::timeout(RULE_WRITE_TIMEOUT, write).await {
            Ok(written) => written.map_err(|status| status.message().to_string())?,
            Err(_) => {
                let secs = RULE_WRITE_TIMEOUT.as_secs();
                return Err(if taken.swap(true, Ordering::SeqCst) {
                    format!(
                        "writing it took more than {secs} seconds and is still running; \
                         look at the rules before trying again"
                    )
                } else {
                    format!("it could not be written within {secs} seconds")
                });
            }
        };
        let mut note = if bound {
            "the allow is bound to the prompted binary's sha256; a changed file will prompt again"
                .to_string()
        } else {
            String::new()
        };
        incoming::push_note(&mut note, others);
        Ok((id, note))
    }

    /// Whose blocked programs `peer` may see and settle.
    pub(super) fn viewer(&self, peer: PeerId) -> Viewer {
        if privileged(peer.uid, self.control.own_uid) {
            Viewer::All
        } else {
            Viewer::Uid(peer.uid)
        }
    }

    /// `DecideBlockedProgram`, for a peer that may change the firewall.
    pub(super) async fn decide_blocked(
        &self,
        peer: PeerId,
        req: DecideBlockedProgramRequest,
    ) -> Result<DecideBlockedProgramResponse, Status> {
        let action = convert::action_from_pb(req.action).map_err(Status::invalid_argument)?;
        check_lifetime(req.duration, req.duration_seconds)?;
        // Taken out while it is settled, so two clicks store one rule.
        let entry = uuid::Uuid::parse_str(&req.id)
            .ok()
            .and_then(|id| {
                let blocked = self.router.blocked();
                blocked.take(id, self.viewer(peer), &self.engine)
            })
            .ok_or_else(no_such_entry)?;
        // On its own task for the same reason as a prompt's answer: a client
        // that hangs up must not lose the entry halfway.
        let service = self.clone();
        tokio::spawn(async move {
            let settled = match entry.program.direction {
                Direction::Outbound => {
                    let outgoing = service.settle_blocked(peer, &req, action, &entry).await;
                    outgoing.map(|reply| (reply, None))
                }
                Direction::Inbound => {
                    let incoming = service.settle_blocked_incoming(peer, &req, action, &entry);
                    incoming.await
                }
            };
            match settled {
                Ok((mut reply, blocked)) => {
                    service.router.rule_stored(entry.program);
                    if let Some(subject) = blocked {
                        service.add_what_stays_open(&subject, &mut reply.note).await;
                    }
                    Ok(reply)
                }
                Err(status) => {
                    service.router.blocked().put_back(entry);
                    Err(status)
                }
            }
        })
        .await
        .map_err(|error| Status::internal(format!("the decision was not completed: {error}")))?
    }

    async fn settle_blocked(
        &self,
        peer: PeerId,
        req: &DecideBlockedProgramRequest,
        action: Action,
        entry: &Entry,
    ) -> Result<DecideBlockedProgramResponse, Status> {
        refuse_inbound_from(req.inbound_from)?;
        if entry.binding.cannot_block() {
            return Err(Status::failed_precondition(
                "no rule can name this program's path",
            ));
        }
        let binding = if action == Action::Allow {
            if matches!(entry.program.origin, Origin::Process { .. }) {
                return Err(Status::failed_precondition(
                    "this program's file could not be identified, so an Allow cannot be stored \
                     for it; block it, or allow its connections one at a time when it asks",
                ));
            }
            self.judge_entry(entry).await?
        } else {
            entry.binding.clone()
        };
        let exe = &entry.process.exe;
        let name = exe.file_name().unwrap_or(exe.as_os_str());
        let answer = answer_rule(
            format!("blocked program {}", name.to_string_lossy()),
            req.action,
            req.duration,
            req.duration_seconds,
            RuleScope {
                exe_path: exe.to_string_lossy().into_owned(),
                ..Default::default()
            },
            &binding,
        )
        .map_err(Status::invalid_argument)?;
        self.store_for_entry(peer, req, answer, entry).await
    }

    /// [`judge_again`], off the runtime and not for ever.
    pub(super) async fn judge_entry(&self, entry: &Entry) -> Result<PromptBinding, Status> {
        let (process, at_refusal) = (entry.process.clone(), entry.binding.clone());
        let judging = tokio::task::spawn_blocking(move || judge_again(&process, &at_refusal));
        tokio::time::timeout(RULE_WRITE_TIMEOUT, judging)
            .await
            .map_err(|_| Status::deadline_exceeded("the program's file could not be read"))?
            .map_err(|error| Status::internal(format!("judging the file failed: {error}")))?
            .map_err(Status::failed_precondition)
    }

    /// Stores the rule that settles `entry`.
    pub(super) async fn store_for_entry(
        &self,
        peer: PeerId,
        req: &DecideBlockedProgramRequest,
        answer: AnswerRule,
        entry: &Entry,
    ) -> Result<DecideBlockedProgramResponse, Status> {
        let (id, note) = self
            .store_answer_rule(
                peer,
                "DecideBlockedProgram",
                &req.id,
                answer,
                Some(entry.clone()),
            )
            .await
            .map_err(|error| {
                if entry.is_decided(&self.engine) {
                    no_such_entry()
                } else {
                    Status::internal(format!("the rule was not stored: {error}"))
                }
            })?;
        Ok(DecideBlockedProgramResponse {
            rule_id: id.to_string(),
            note,
        })
    }
}
