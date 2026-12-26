//! Answers about incoming connections, from a prompt or from the blocked list.
//!
//! The client says who may connect, and the daemon writes the rule: a client
//! that left out the direction would let the program out and nobody in. A
//! button stores one of two rules. A program of a person that a rule can name
//! gets one about its path and their uid, for all its ports. Everything else
//! gets one about the port on screen, whatever program listens there, and an
//! Allow of that kind takes an administrator's password.
//!
//! Nothing waits on a promise: held connections are judged by the rules once
//! the rule is stored, the one on screen too, and refused when it is not.

use super::answer::{answer_rule, AnswerRule, RULE_WRITE_TIMEOUT};
use super::*;
use crate::prompts::{Claim, PromptBinding, Question};
use crate::question::{Origin, ProgramKey, PromptOutcome};
use crate::reachable::Port;
use cfc_core::{Action, Direction, Duration, Process, Rule, SrcNet, Verdict};
use cfc_proto::v1::{InboundFrom, RuleScope};
use uuid::Uuid;

/// Which rules can name the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Nameable {
    Always,
    /// Only a refusal can: the file has no digest and its user can change it.
    /// An Allow is about the port.
    Refused,
    /// None: a service, a socket of the kernel, a program nobody could
    /// identify. Every rule is about the port.
    Never,
}

/// What an answer about an incoming connection settles.
#[derive(Debug, Clone)]
pub(super) struct Subject {
    uid: Option<u32>,
    process: Process,
    binding: PromptBinding,
    /// The one on screen.
    port: Port,
    nameable: Nameable,
}

impl Subject {
    pub(super) fn new(
        program: &ProgramKey,
        process: Process,
        binding: PromptBinding,
        port: Port,
    ) -> Self {
        let nameable = if matches!(program.origin, Origin::Port { .. }) || binding.cannot_block() {
            Nameable::Never
        } else if matches!(program.origin, Origin::Process { .. }) || binding.cannot_allow() {
            Nameable::Refused
        } else {
            Nameable::Always
        };
        Self {
            uid: program.uid,
            process,
            binding,
            port,
            nameable,
        }
    }

    fn is_by_port(&self, action: Action) -> bool {
        match self.nameable {
            Nameable::Always => false,
            Nameable::Refused => action == Action::Allow,
            Nameable::Never => true,
        }
    }

    /// The rule of a button. `from`: an `InboundFrom`.
    pub(super) fn answer(
        self,
        action: Action,
        from: i32,
        duration: i32,
        duration_seconds: u32,
    ) -> Result<AnswerRule, Status> {
        let source = convert::src_net_from_pb(from).map_err(Status::invalid_argument)?;
        if action != Action::Allow && source != SrcNet::Any {
            return Err(Status::invalid_argument(
                "a refusal is for every address: inbound_from must be INBOUND_FROM_ANYWHERE",
            ));
        }
        let mut scope = RuleScope {
            direction: cfc_proto::v1::Direction::Inbound as i32,
            has_direction: true,
            ..Default::default()
        };
        if action == Action::Allow {
            scope.src_net = source.to_string();
        }
        let name = if self.is_by_port(action) {
            let (protocol, port) = self.port;
            scope.protocol = convert::protocol_to_pb(protocol) as i32;
            scope.has_protocol = true;
            scope.dst_port = port.into();
            scope.has_dst_port = true;
            port_rule_name(self.port)
        } else {
            let exe = &self.process.exe;
            scope.exe_path = exe.to_string_lossy().into_owned();
            scope.uid = self.uid.unwrap_or_default();
            scope.has_uid = self.uid.is_some();
            let file = exe.file_name().unwrap_or(exe.as_os_str());
            format!("incoming {}", file.to_string_lossy())
        };
        let action = convert::action_to_pb(action) as i32;
        let mut answer = answer_rule(
            name,
            action,
            duration,
            duration_seconds,
            scope,
            &self.binding,
        )
        .map_err(Status::invalid_argument)?;
        answer.button = Some(self);
        Ok(answer)
    }

    /// What storing `new`, the rule of a button about this, does to `rules`.
    ///
    /// It takes the place of the earlier answer about the same thing, or
    /// "Block" would lose to an older "Allow", which can carry a digest and
    /// then ranks higher. "Block this program" also has to win over an Allow
    /// somebody wrote for one of its ports, or for one network.
    ///
    /// An Allow by port is turned off only when a button has stored it, which
    /// its name says and nothing else: one an administrator wrote stays.
    ///
    /// A rule that would still count after `new` has ended is left alone, for
    /// nobody would bring it back. An Allow goes beside it.
    ///
    /// The error says why `new` must not be stored: a refusal that ends would
    /// have to switch off a rule that does not, or one of a whole port would
    /// shut out the machines somebody has let in on it.
    pub(super) fn supersedes(&self, rules: &[Rule], new: &Rule) -> Result<Superseded, String> {
        let refuses = new.action != Action::Allow;
        if refuses && !new.scope.names_program() {
            let by_number = |rule: &Rule| {
                let scope = &rule.scope;
                scope.dst_port.is_some() && !scope.names_owner() && loses_to(rule, new)
            };
            if let Some((rule, _)) = allows_on(rules, &[self.port], by_number).first() {
                let port = port_text(&self.port);
                return Err(format!(
                    "the rule \"{}\" lets some machines reach {port}, and all others are refused \
                     already. To block the port would shut those machines out too; if that is \
                     what you want, switch the rule off",
                    rule.name
                ));
            }
        }
        let mut superseded = Superseded::default();
        let inbound = rules
            .iter()
            .filter(|rule| rule.scope.direction == Some(Direction::Inbound));
        let port_name = port_rule_name(self.port);
        for rule in inbound {
            let scope = &rule.scope;
            let same_owner = scope.uid.is_some() && scope.uid == new.scope.uid;
            let replaced = if new.scope.names_program() {
                same_owner
                    && scope.exe_path == new.scope.exe_path
                    && scope.dst_port.is_none()
                    && scope.src_port.is_none()
                    && scope.protocol.is_none()
                    && !matches!(scope.src_net, Some(SrcNet::Net(_)))
            } else {
                rule.name == port_name && !scope.names_owner()
            };
            let of_program = new.scope.names_program()
                && same_owner
                && (scope.exe_path == new.scope.exe_path
                    || scope.exe_sha256.is_some() && scope.exe_sha256 == self.process.sha256);
            let by_button =
                self.nameable != Nameable::Always && rule.name == port_name && !scope.names_owner();
            let lets_in = rule.enabled && rule.action == Action::Allow;
            let must_go = refuses && lets_in && (replaced || of_program || by_button);
            if outlives(rule, new) {
                if must_go && !loses_to(rule, new) {
                    return Err(format!(
                        "the rule \"{}\" lets other machines in for longer than this refusal \
                         lasts, and nothing would switch it on again afterwards. Block without a \
                         time limit, or change that rule",
                        rule.name
                    ));
                }
            } else if replaced {
                superseded.replaced.push(rule.clone());
            } else if must_go {
                superseded.disabled.push(Rule {
                    enabled: false,
                    ..rule.clone()
                });
            }
        }
        Ok(superseded)
    }
}

/// Whether `refusal` wins over `allow` wherever both match, when they are both
/// about a program or both not: the precedence of [`cfc_core::RuleSet::lookup`].
fn loses_to(allow: &Rule, refusal: &Rule) -> bool {
    allow.scope.names_program() == refusal.scope.names_program()
        && allow.scope.specificity() <= refusal.scope.specificity()
}

/// Whether `rule` can still count when `new` has ended. Of a restart and a
/// time limit nobody knows which comes first.
fn outlives(rule: &Rule, new: &Rule) -> bool {
    match (rule.duration, new.duration) {
        (_, Duration::Always) | (Duration::UntilRestart, Duration::UntilRestart) => false,
        (Duration::Seconds(_), Duration::Seconds(_)) => {
            rule.expires_at_unix_ms() > new.expires_at_unix_ms()
        }
        _ => true,
    }
}

/// The name of the rule a button stores for a port. Always the same, so that
/// a later answer finds it.
fn port_rule_name((protocol, port): Port) -> String {
    let protocol = convert::protocol_db_str(protocol);
    format!("button-in-{protocol}-{port}")
}

/// The other rules a button changes, in the transaction that stores its own.
#[derive(Debug, Default)]
pub(super) struct Superseded {
    /// Deleted.
    pub(super) replaced: Vec<Rule>,
    /// Stored again, switched off.
    pub(super) disabled: Vec<Rule>,
}

impl Superseded {
    /// For the user, each part empty or one clause.
    pub(super) fn note(&self) -> Vec<String> {
        let list = |what: &str, rules: &[Rule]| {
            let names: Vec<_> = rules.iter().map(|r| format!("\"{}\"", r.name)).collect();
            (!names.is_empty()).then(|| format!("{what}: {}", names.join(", ")))
        };
        [
            list("replaced", &self.replaced),
            list(
                "switched off, because they let other machines in",
                &self.disabled,
            ),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

fn port_text((protocol, port): &Port) -> String {
    format!("{}/{port}", convert::protocol_db_str(*protocol))
}

/// The enabled inbound Allows among `rules` that `considered` keeps and that
/// cover one of `ports`, with those.
fn allows_on<'a>(
    rules: &'a [Rule],
    ports: &[Port],
    considered: impl Fn(&Rule) -> bool,
) -> Vec<(&'a Rule, Vec<Port>)> {
    let now = chrono::Utc::now().timestamp_millis();
    rules
        .iter()
        .filter(|r| r.enabled && r.action == Action::Allow && !r.is_expired(now))
        .filter(|r| r.scope.direction == Some(Direction::Inbound))
        .filter(|r| considered(r))
        .map(|r| {
            let covers = |(protocol, port): &&Port| {
                r.scope.protocol.is_none_or(|p| p == *protocol)
                    && r.scope.dst_port.is_none_or(|p| p == *port)
            };
            (r, ports.iter().filter(covers).copied().collect::<Vec<_>>())
        })
        .filter(|(_, ports)| !ports.is_empty())
        .collect()
}

/// The programs that the inbound rules among `changed` are about, for
/// [`FirewallService::end_not_now`].
pub(super) fn programs_named(changed: &[RuleInfo]) -> Vec<ProgramKey> {
    let named = |rule: &RuleInfo| {
        let scope = rule.scope.as_ref()?;
        let inbound = scope.has_direction
            && scope.direction == cfc_proto::v1::Direction::Inbound as i32
            && scope.has_uid
            && !scope.exe_path.is_empty();
        (rule.enabled && inbound).then(|| ProgramKey {
            direction: Direction::Inbound,
            uid: Some(scope.uid),
            origin: Origin::Image {
                path: scope.exe_path.clone().into(),
                sha256: None,
            },
        })
    };
    changed.iter().filter_map(named).collect()
}

impl FirewallService {
    /// Checks an answer about the incoming connection of `question` and builds
    /// its rule, if it asks for one. An error leaves the question open: the
    /// client can correct the answer and send it again.
    pub(super) async fn check_incoming(
        &self,
        req: &VerdictRequest,
        action: Action,
        question: Question,
    ) -> Result<Option<AnswerRule>, Status> {
        let button = req.inbound_from != InboundFrom::Unspecified as i32;
        let Some(scope) = &req.persist_scope else {
            if !button {
                return Ok(None);
            }
            let port = (question.connection.protocol, question.connection.dst_port);
            let subject = Subject::new(&question.program, question.process, question.binding, port);
            let answer =
                subject.answer(action, req.inbound_from, req.duration, req.duration_seconds)?;
            self.check_superseded(&answer)?;
            return Ok(Some(answer));
        };
        if button {
            return Err(Status::invalid_argument(
                "inbound_from and persist_scope both describe a rule; set one of them",
            ));
        }
        let inbound = cfc_proto::v1::Direction::Inbound as i32;
        if !scope.has_direction || scope.direction != inbound {
            return Err(Status::invalid_argument(
                "this connection is incoming, and the rule is not: persist_scope needs \
                 direction DIRECTION_INBOUND",
            ));
        }
        let mut answer = answer_rule(
            format!("user prompt {}", req.prompt_id),
            req.action,
            req.duration,
            req.duration_seconds,
            scope.clone(),
            &question.binding,
        )
        .map_err(Status::invalid_argument)?;
        tokio::time::timeout(
            RULE_WRITE_TIMEOUT,
            resolve_exe_off_thread(&mut answer.rule.scope),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("the path of the program could not be read"))??;
        Ok(Some(answer))
    }

    /// Refuses the rule of a button when [`Subject::supersedes`] does, before
    /// anything is settled. It is asked again when the rule is stored.
    fn check_superseded(&self, answer: &AnswerRule) -> Result<(), Status> {
        let Some(subject) = &answer.button else {
            return Ok(());
        };
        let rules = self.engine.snapshot().rules;
        let checked = subject.supersedes(&rules, &answer.rule);
        checked.map(drop).map_err(Status::failed_precondition)
    }

    /// Stores the rule the answer asked for, if any, then settles what waits
    /// behind the prompt.
    pub(super) async fn settle_incoming(
        &self,
        peer: PeerId,
        req: VerdictRequest,
        verdict: Verdict,
        answer: Option<AnswerRule>,
        mut claim: Claim,
    ) -> VerdictResponse {
        let mut reply = VerdictResponse {
            accepted: true,
            ..Default::default()
        };
        let quiet = req.keep_quiet;
        let Some(answer) = answer else {
            claim.send(if quiet {
                PromptOutcome::RefuseAll { verdict, quiet }
            } else {
                PromptOutcome::ReleaseShown(verdict)
            });
            return reply;
        };
        let button = answer.button.clone();
        // Unlike an outgoing connection, the one on screen waits for the
        // password: until it is typed, nobody has let another machine in.
        let allowed = match self.needs_password(peer, &answer.rule) {
            Some(password) => self.password_for_prompt(peer, password, &mut claim).await,
            None => Ok(()),
        };
        let stored = match allowed {
            Ok(()) => {
                self.store_answer_rule(peer, "SubmitVerdict", &req.prompt_id, answer, None)
                    .await
            }
            Err(error) => Err(error),
        };
        let allow = verdict.action == Action::Allow;
        claim.send(match &stored {
            Ok(_) if allow => PromptOutcome::Rejudge { shown: None },
            // A refusal the user narrowed says nothing about the others.
            Ok(_) if button.is_none() && !quiet => PromptOutcome::Rejudge {
                shown: Some(verdict),
            },
            Err(_) if allow => PromptOutcome::RefuseAll {
                verdict: Verdict::from_policy(Action::Deny),
                quiet: false,
            },
            _ => PromptOutcome::RefuseAll { verdict, quiet },
        });
        // The question is over for every client before the search below.
        drop(claim);
        match stored {
            Ok((id, note)) => {
                reply.persisted_rule_id = id.to_string();
                reply.persist_note = note;
                if let Some(subject) = button.filter(|_| !allow) {
                    self.add_what_stays_open(&subject, &mut reply.persist_note)
                        .await;
                }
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
                reply.persist_error = if allow {
                    format!("nothing was allowed: {error}")
                } else {
                    format!("the connection was refused, but the rule could not be saved: {error}")
                };
            }
        }
        reply
    }

    /// `DecideBlockedProgram` for an entry about incoming connections. After
    /// a refusal, also what to name in [`Self::add_what_stays_open`].
    pub(super) async fn settle_blocked_incoming(
        &self,
        peer: PeerId,
        req: &DecideBlockedProgramRequest,
        action: Action,
        entry: &Entry,
    ) -> Result<(DecideBlockedProgramResponse, Option<Subject>), Status> {
        let from = match (action, req.inbound_from) {
            (Action::Allow, from) if from == InboundFrom::Unspecified as i32 => {
                return Err(Status::failed_precondition(
                    "this is about incoming connections: say who may connect with inbound_from",
                ));
            }
            (_, from) if from == InboundFrom::Unspecified as i32 => InboundFrom::Anywhere as i32,
            (_, from) => from,
        };
        let by_port = matches!(entry.program.origin, Origin::Port { .. });
        if !by_port && entry.binding.cannot_block() {
            return Err(Status::failed_precondition(
                "no rule can name this program's path",
            ));
        }
        let image = matches!(entry.program.origin, Origin::Image { .. });
        let binding = if action == Action::Allow && image {
            self.judge_entry(entry).await?
        } else {
            entry.binding.clone()
        };
        let subject = Subject::new(&entry.program, entry.process.clone(), binding, entry.port());
        let answer = subject
            .clone()
            .answer(action, from, req.duration, req.duration_seconds)?;
        self.check_superseded(&answer)?;
        if let Some(password) = self.needs_password(peer, &answer.rule) {
            self.ask_password(peer, password)
                .await
                .map_err(Status::permission_denied)?;
        }
        let reply = self.store_for_entry(peer, req, answer, entry).await?;
        Ok((reply, (action != Action::Allow).then_some(subject)))
    }

    /// Adds to `note` the rules that still open, by number, a port this
    /// blocked program listens on now. Without that the app would say that
    /// nobody can reach it beside an open port. After a refusal of the port
    /// itself, also the rules that do not open it any more.
    ///
    /// Looking takes seconds at worst, so it comes last: nothing may still
    /// wait for the answer.
    pub(super) async fn add_what_stays_open(&self, subject: &Subject, note: &mut String) {
        let mut parts = Vec::new();
        if subject.nameable == Nameable::Never {
            // The refusal is about the port itself. It loses to an Allow that
            // asks for more, and wins over one for every port.
            let (protocol, port) = subject.port;
            let refusal = cfc_core::RuleScope {
                protocol: Some(protocol),
                dst_port: Some(port),
                ..cfc_core::RuleScope::any()
            };
            let rules = self.engine.snapshot().rules;
            let port = port_text(&subject.port);
            for (rule, _) in allows_on(&rules, &[subject.port], |_| true) {
                let name = &rule.name;
                parts.push(if rule.scope.specificity() > refusal.specificity() {
                    format!("the rule \"{name}\" still lets some machines reach {port}")
                } else {
                    format!("the rule \"{name}\" lets nobody reach {port} any more")
                });
            }
        } else {
            let machine = self.inbound.machine.clone();
            let uid = subject.uid.unwrap_or_default();
            let listeners = tokio::task::spawn_blocking(move || machine.listeners(uid)).await;
            let Ok(Ok(listeners)) = listeners else {
                push_note(
                    note,
                    vec!["whether another rule opens one of its ports could not be checked".into()],
                );
                return;
            };
            let mut ports: Vec<Port> = Vec::new();
            for listener in &listeners {
                if listener.uid == uid && listener.runs(&subject.process.exe) {
                    ports.extend(&listener.ports);
                }
            }
            let rules = self.engine.snapshot().rules;
            let by_port = |rule: &Rule| {
                !rule.scope.names_program() && rule.scope.uid.is_none_or(|owner| owner == uid)
            };
            for (rule, ports) in allows_on(&rules, &ports, by_port) {
                let ports: Vec<_> = ports.iter().map(port_text).collect();
                parts.push(format!(
                    "the rule \"{}\" still opens {} to any other program that listens there",
                    rule.name,
                    ports.join(", ")
                ));
            }
        }
        push_note(note, parts);
    }

    /// Ends "not now" for programs somebody has just written a rule about, in
    /// the editor or on the command line.
    pub(super) fn end_not_now(&self, programs: Vec<ProgramKey>) {
        for program in programs {
            self.router.rule_stored(program);
        }
    }
}

/// Adds clauses to a note for the user.
pub(super) fn push_note(note: &mut String, parts: Vec<String>) {
    for part in parts {
        if !note.is_empty() {
            note.push_str("; ");
        }
        note.push_str(&part);
    }
}

/// The ids of `rules`.
pub(super) fn ids(rules: &[Rule]) -> Vec<Uuid> {
    rules.iter().map(|rule| rule.id).collect()
}
