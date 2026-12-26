//! `SetInbound`, and what `GetStatus` says about incoming connections.
//!
//! The state is the kernel's own. It is read when somebody asks and the last
//! answer is older than [`FACTS_AGE`]; one that does not come in time is
//! "unknown", never the one before.

use super::incoming::{programs_named, push_note, Subject};
use super::list_inbound::{loss_to_pb, Lists};
use super::*;
use crate::inbound::switch::first_start::OffReason;
use crate::inbound::switch::{Agreed, Facts, NotOn, Switch};
use crate::inbound::table::State;
use crate::inbound::{Transport, Writer};
use crate::prompts::compute_binding;
use crate::question::{Origin, ProgramKey};
use crate::reachable::{closed_by_change, ssh_ports_without_rule, Port, Reachable};
use crate::rule_change::only_opens;
use crate::ssh_ports::SshPorts;
use cfc_core::{Action, Direction, Rule, RuleSet};
use cfc_proto::v1 as pb;
use std::future::Future;
use std::time::Duration;
use tokio::time::Instant;

const FACTS_AGE: Duration = Duration::from_secs(10);

/// Looking for the ports of SSH walks through all of /proc and runs systemctl,
/// and sshd rarely moves.
const SSH_AGE: Duration = Duration::from_secs(60);

/// The same with who is connected. A script changes many rules in a row.
const REACHABLE_AGE: Duration = Duration::from_secs(2);

/// How long `GetStatus` waits for a reading. The app and the tray ask every
/// two or three seconds, and give up after five.
const PATIENCE: Duration = Duration::from_secs(2);

/// What was read last. Clones share it.
#[derive(Clone)]
pub(super) struct Readings {
    facts: Fresh<Facts>,
    ssh: Fresh<Option<SshPorts>>,
    /// Everything, for the changes of a rule that can close something.
    reachable: Fresh<Arc<Reachable>>,
}

impl Default for Readings {
    fn default() -> Self {
        Self {
            facts: Fresh::new(FACTS_AGE),
            ssh: Fresh::new(SSH_AGE),
            reachable: Fresh::new(REACHABLE_AGE),
        }
    }
}

/// A value that is read again when it is asked for and too old.
struct Fresh<T> {
    max_age: Duration,
    /// When the reading started, what it was for, and what it found. Locked
    /// while the next one runs, so there is one at a time.
    last: Arc<tokio::sync::Mutex<Option<(Instant, u64, T)>>>,
}

impl<T> Clone for Fresh<T> {
    fn clone(&self) -> Self {
        Self {
            max_age: self.max_age,
            last: self.last.clone(),
        }
    }
}

impl<T: Clone + Send + 'static> Fresh<T> {
    fn new(max_age: Duration) -> Self {
        Self {
            max_age,
            last: Arc::default(),
        }
    }

    /// The value, from `read` when there is none for `key` that is recent
    /// enough. `None` after [`PATIENCE`]; the reading goes on, for the next
    /// one who asks.
    async fn get(&self, key: u64, read: impl Future<Output = T> + Send + 'static) -> Option<T> {
        let value = async {
            let mut last = self.last.clone().lock_owned().await;
            if let Some((at, of, value)) = &*last {
                if *of == key && at.elapsed() < self.max_age {
                    return Some(value.clone());
                }
            }
            *last = None;
            let started = Instant::now();
            let reading = tokio::spawn(async move {
                let value = read.await;
                *last = Some((started, key, value.clone()));
                value
            });
            reading.await.ok()
        };
        tokio::time::timeout(PATIENCE, value).await.ok().flatten()
    }

    async fn forget(&self) {
        *self.last.lock().await = None;
    }
}

/// Why filtering was left off at the installation, and the interface or the
/// error that goes with it.
fn off_reason(reason: Option<OffReason>) -> (pb::InboundOffReason, String) {
    match reason {
        None => (pb::InboundOffReason::None, String::new()),
        Some(OffReason::SshPortUnknown) => (pb::InboundOffReason::SshPortUnknown, String::new()),
        Some(OffReason::Tunnel(names)) => (pb::InboundOffReason::Tunnel, names),
        Some(OffReason::Failed(error)) => (pb::InboundOffReason::Failed, error),
        Some(OffReason::BootNotFinished) => (pb::InboundOffReason::BootNotFinished, String::new()),
    }
}

/// The rules that keep `kept`, ids of the list with whom to let in, reachable
/// on a machine that looks like `seen`.
fn rules_to_keep(
    lists: &Lists,
    viewer: Viewer,
    rules: &RuleSet,
    kept: &[pb::KeepOpen],
    seen: &Reachable,
) -> Result<Vec<Rule>, String> {
    let rows = lists.rows(viewer, rules, seen);
    let mut wanted = Vec::new();
    for pb::KeepOpen {
        listener_id,
        from,
        ports: shown,
    } in kept
    {
        let gone =
            "a program of the list is gone, or listens on other ports now; look at the list again";
        let row = rows.iter().find(|row| row.entry.id == *listener_id);
        let row = row.ok_or(gone)?;
        let (first, port) = row.ports[0];
        if row.entry.by_port {
            let source = convert::src_net_from_pb(*from)?;
            let was_shown = |(protocol, port): Port| {
                let protocol = convert::protocol_to_pb(protocol) as i32;
                let mut shown = shown.iter();
                shown.any(|p| (p.protocol, p.port) == (protocol, port.into()))
            };
            // The others stand in the id.
            let is_agreed = |port: Port| !seen.is_temporary(port) || was_shown(port);
            let mut listed = HashSet::new();
            let ports = row.ports.iter().filter(|(_, port)| is_agreed(*port));
            let ports: Vec<_> = ports.filter(|(_, port)| listed.insert(*port)).collect();
            if ports.is_empty() {
                return Err(gone.into());
            }
            let rule =
                |(at, port): &(usize, Port)| seen.rule_to_keep(&seen.listeners[*at], *port, source);
            wanted.extend(ports.into_iter().map(rule));
        } else {
            wanted.push(rule_for_program(&seen.listeners[first], port, *from)?);
        }
    }
    Ok(wanted)
}

/// The rule of the button "Allow" for a program of a person, which the list
/// says a rule can name.
fn rule_for_program(
    listener: &crate::reachable::Listener,
    port: Port,
    from: i32,
) -> Result<Rule, String> {
    let process = listener.programs[0].clone();
    let program = ProgramKey {
        direction: Direction::Inbound,
        uid: Some(listener.uid),
        origin: Origin::Image {
            path: process.exe.clone(),
            sha256: process.sha256.clone(),
        },
    };
    let exe = process.exe.clone();
    let binding = compute_binding(&process);
    let always = pb::Duration::Always as i32;
    let mut answer = Subject::new(&program, process, binding, port)
        .answer(Action::Allow, from, always, 0)
        .map_err(|status| format!("{}: {}", exe.display(), status.message()))?;
    answer.rule.scope.exe_path = Some(cfc_core::exe_path::resolve_policy(&exe)?.into_path());
    Ok(answer.rule)
}

/// Checks a request before anybody types a password for it.
fn check_request(req: &SetInboundRequest) -> Result<(), &'static str> {
    if !req.on && !(req.keep.is_empty() && req.accept_loss.is_empty()) {
        return Err("`keep` and `accept_loss` are for switching on");
    }
    if req.shown_tcp_ports.len() > usize::from(u16::MAX) {
        return Err("`shown_tcp_ports` has more ports than there are");
    }
    let mut ids = HashSet::new();
    for pb::KeepOpen {
        listener_id, from, ..
    } in &req.keep
    {
        if convert::src_net_from_pb(*from).is_err() {
            return Err("each entry of `keep` must say who may connect");
        }
        if !ids.insert(listener_id) {
            return Err("an entry of the list is in `keep` twice");
        }
    }
    Ok(())
}

impl FirewallService {
    /// `SetInbound`, for any peer.
    pub(super) async fn switch_inbound(
        &self,
        req: Request<SetInboundRequest>,
    ) -> Result<SetInboundResponse, Status> {
        let switch = self.switch.clone().ok_or_else(|| {
            Status::failed_precondition("this daemon filters nothing: it runs with --dry-run")
        })?;
        check_request(req.get_ref()).map_err(Status::invalid_argument)?;
        let password = Access::Elevated(crate::polkit::INBOUND);
        let peer = self.authorize(&req, "SetInbound", password).await?;
        let req = req.into_inner();
        let switched = match req.on {
            true => self.keep_and_switch_on(&switch, peer, req).await,
            false => switch
                .off()
                .await
                .map(|()| Vec::new())
                .map_err(NotOn::Failed),
        };
        // Whoever asks next, for a second try as well, gets the computer as it
        // is after this.
        self.readings.facts.forget().await;
        self.readings.ssh.forget().await;
        self.readings.reachable.forget().await;
        self.inbound.forget().await;
        let mut reply = SetInboundResponse::default();
        match switched {
            Ok(rules) => {
                let rules: Vec<RuleInfo> = rules.iter().map(convert::rule_to_pb).collect();
                self.end_not_now(programs_named(&rules));
                reply.rule_ids = rules.into_iter().map(|rule| rule.id).collect();
            }
            Err(NotOn::Losses(losses)) => {
                reply.losses = losses.iter().map(loss_to_pb).collect();
            }
            Err(NotOn::Refused(why)) => return Err(Status::failed_precondition(why)),
            Err(NotOn::Failed(why)) => return Err(Status::internal(why)),
        }
        reply.inbound = self.inbound_status(peer).await;
        Ok(reply)
    }

    async fn keep_and_switch_on(
        &self,
        switch: &Switch,
        peer: PeerId,
        req: SetInboundRequest,
    ) -> Result<Vec<Rule>, NotOn> {
        let (lists, engine, viewer) =
            (self.inbound.clone(), self.engine.clone(), self.viewer(peer));
        let kept = req.keep;
        let keep =
            move |seen: &Reachable| rules_to_keep(&lists, viewer, &engine.snapshot(), &kept, seen);
        let shown = req.shown_tcp_ports.into_iter();
        let agreed = Agreed {
            losses: req.accept_loss,
            shown: shown.filter_map(|port| port.try_into().ok()).collect(),
        };
        switch.on(peer.uid, keep, agreed).await
    }

    /// `StatusResponse.inbound` for `peer`. `None` from a daemon that filters
    /// nothing.
    pub(super) async fn inbound_status(&self, peer: PeerId) -> Option<pb::InboundStatus> {
        let switch = self.switch.clone()?;
        // What the rules open goes with the rules of now.
        let changes = *self.engine.changes().borrow();
        let facts = {
            let switch = switch.clone();
            let read = async move { switch.facts().await };
            self.readings.facts.get(changes, read)
        };
        let (facts, ssh) = tokio::join!(facts, self.ssh_ports());
        let ssh = ssh.unwrap_or_default();
        let without_rule = ssh_ports_without_rule(&self.engine.snapshot(), &ssh);

        let blocked = self.router.blocked();
        let temporary = crate::local_net::temporary_ports();
        let mut status = pb::InboundStatus {
            unmatched_action: convert::action_to_pb(self.engine.inbound_default()) as i32,
            blocked: blocked.count_inbound(self.viewer(peer), &self.engine, &temporary) as u64,
            ssh_ports_without_rule: without_rule.iter().map(|port| (*port).into()).collect(),
            ..Default::default()
        };
        let mut on_first_queue = false;
        if let Some(facts) = facts {
            status.on_at_boot = facts.at_boot;
            status.other_input_filters = facts.other_firewalls;
            if let Some(report) = facts.report {
                let state = match &report.state {
                    State::Off => pb::InboundState::Off,
                    State::On => pb::InboundState::On,
                    State::DropsAll => pb::InboundState::DropsAll,
                    State::Unknown(_) => pb::InboundState::Unknown,
                };
                status.state = state as i32;
                on_first_queue = report.on_first_queue;
                status.kernel_filter = report.kernel_filter;
                status.closed_ports_refused = report.counters.closed_ports;
                status.over_budget_refused = report.counters.over_budget;
                status.accepted_unrecorded = report.counters.open_excess;
                let closes = |port: &u16| {
                    let closes = !report.sets.opens(Transport::Tcp, *port)
                        || report.half_open.contains(&(Transport::Tcp, *port));
                    closes && !without_rule.contains(port)
                };
                let unprotected = ssh.all().filter(closes);
                status.ssh_ports_unprotected = unprotected.map(u32::from).collect();
            }
        }
        // Loaded without the daemon, whose reason goes within a minute.
        if status.state() != pb::InboundState::On {
            let (reason, detail) = off_reason(switch.off_reason());
            status.set_off_reason(reason);
            status.off_detail = detail;
        }
        status.cannot_ask_reason = switch.cannot_ask(on_first_queue).unwrap_or_default();
        status.can_ask = status.cannot_ask_reason.is_empty();
        Some(status)
    }

    /// The ports of SSH, looked for within the last minute. `None` when that
    /// fails or takes too long.
    async fn ssh_ports(&self) -> Option<SshPorts> {
        let machine = self.inbound.machine.clone();
        let read = async move {
            let found = tokio::task::spawn_blocking(move || machine.ssh()).await;
            let found = found.unwrap_or_else(|e| Err(std::io::Error::other(e)));
            let warn = |e: &std::io::Error| warn!("the ports of SSH could not be looked for: {e}");
            found.inspect_err(warn).ok()
        };
        self.readings.ssh.get(0, read).await.flatten()
    }

    /// Adds to `note` the ways in to SSH that the rules `before` left open and
    /// those of now do not. The session of whoever has just done that goes on,
    /// so nothing else would tell them. Looking can take two seconds, so it
    /// comes after the change.
    pub(super) async fn add_what_closes(&self, before: &RuleSet, note: &mut String) {
        let now = self.engine.snapshot();
        if self.switch.is_none() || only_opens(&before.rules, &now.rules) {
            return;
        }
        let machine = self.inbound.machine.clone();
        let read = async move {
            let read = tokio::task::spawn_blocking(move || machine.reachable(0)).await;
            Arc::new(read.unwrap_or_else(|e| Reachable::nothing(e.to_string())))
        };
        let seen = self.readings.reachable.get(0, read).await;
        let seen = seen.unwrap_or_else(|| Arc::new(Reachable::nothing("no answer yet".into())));
        // While nothing is filtered, everybody comes back.
        let report = self.engine.inbound_writer().and_then(Writer::last_report);
        let filters = report.is_none_or(|report| report.state != State::Off);
        let mut parts = closed_by_change(before, &now, &seen, filters);
        if !seen.problems.is_empty() {
            parts.push("whether a rule still lets sshd in could not be checked".into());
        }
        push_note(note, parts);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// The reading that found `n`, after `takes`.
    fn reading(
        count: &Arc<AtomicUsize>,
        takes: Duration,
    ) -> impl Future<Output = usize> + Send + 'static {
        let count = count.clone();
        async move {
            let n = count.fetch_add(1, Ordering::Relaxed) + 1;
            tokio::time::sleep(takes).await;
            n
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_is_used_until_it_is_too_old() {
        let (fresh, count) = (Fresh::new(FACTS_AGE), Arc::default());
        let get = |key| fresh.get(key, reading(&count, Duration::ZERO));
        assert_eq!(get(0).await, Some(1));
        tokio::time::advance(Duration::from_secs(9)).await;
        assert_eq!(get(0).await, Some(1));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(get(0).await, Some(2));
        // The rules have changed, and somebody has turned the switch.
        assert_eq!(get(1).await, Some(3));
        fresh.forget().await;
        assert_eq!(get(1).await, Some(4));
    }

    /// nft hangs: nobody waits for long, none of the answers is an old one, and
    /// the callers start no further nft.
    #[tokio::test(start_paused = true)]
    async fn a_reading_that_hangs_gives_no_answer() {
        let (fresh, count) = (Fresh::new(FACTS_AGE), Arc::default());
        let get = |takes| fresh.get(0, reading(&count, takes));
        assert_eq!(get(Duration::ZERO).await, Some(1));
        tokio::time::advance(FACTS_AGE).await;
        let started = Instant::now();
        assert_eq!(get(Duration::from_secs(7)).await, None);
        assert_eq!(get(Duration::from_secs(7)).await, None);
        assert_eq!(started.elapsed(), 2 * PATIENCE);
        assert_eq!(count.load(Ordering::Relaxed), 2);
        // It has come to its end after all.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(get(Duration::ZERO).await, Some(2));
        // One that panics leaves the way free.
        fresh.forget().await;
        assert_eq!(fresh.get(0, async { panic!("on purpose") }).await, None);
        assert_eq!(get(Duration::ZERO).await, Some(3));
    }
}
