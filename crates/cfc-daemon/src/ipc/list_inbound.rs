//! `ListInbound`: what other machines can reach on this one, as far as the
//! caller may know it.
//!
//! One reading of the machine serves everybody for [`REUSE`]. Each caller gets
//! a view of it: their own programs in full, services by name, and of another
//! person's programs the uid and the ports, one entry for each port. Entries
//! have an id that stands for the program and its ports, so that a choice made
//! on screen cannot land on another program. It is a hash with a secret that
//! is drawn at each start: it tells nobody which program it stands for, not
//! even to confirm a guess.

use super::*;
use crate::prompts::compute_binding;
use crate::question::is_person;
use crate::reachable::{
    allowed_for_good, allowed_from, losses, suggested_beside, Kind, Listener, LossKind, Machine,
    Port, Reachable,
};
use cfc_core::{RuleSet, SrcNet};
use cfc_proto::v1 as pb;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

/// How long one reading is used. Each may walk through all of /proc, and any
/// member of the group can ask for it.
const REUSE: std::time::Duration = std::time::Duration::from_secs(2);

/// Calls of all non-root uids together that may wait or run. One uid has one.
const MAX_CALLS: usize = 32;

/// Ports without a program that get an entry each, for one uid. With more than
/// this they share one entry, or a user with 60,000 sockets would make the
/// answer too large for its client.
const MAX_SEPARATE: usize = 64;

/// Sessions listed, those of SSH first. A busy server has 100,000.
const MAX_SESSIONS: usize = 500;

/// What answering needs, besides the rules.
#[derive(Clone)]
pub(super) struct Lists {
    pub(super) machine: Arc<dyn Machine>,
    calls: Arc<Quota>,
    /// Locked while the next one runs, so there is one at a time.
    last: Arc<tokio::sync::Mutex<Option<Reading>>>,
    secret: [uuid::Uuid; 2],
}

struct Reading {
    finished: Instant,
    seen: Arc<Reachable>,
}

/// Ports that a rule can only name by number, of one user or service.
struct Nameless {
    owner: pb::ListenerOwner,
    process: pb::ProcessInfo,
    ports: Vec<(usize, Port)>,
}

/// One entry of the answer, and which ports of which listeners it stands for.
pub(super) struct Row {
    pub(super) entry: pb::InboundListener,
    pub(super) ports: Vec<(usize, Port)>,
}

impl Lists {
    pub(super) fn new(machine: Arc<dyn Machine>) -> Self {
        Self {
            machine,
            calls: Quota::new("ListInbound call", 1, MAX_CALLS),
            last: Arc::default(),
            secret: [uuid::Uuid::new_v4(), uuid::Uuid::new_v4()],
        }
    }

    /// What `uid` can be told about, read less than [`REUSE`] ago.
    async fn read(&self, uid: u32) -> Arc<Reachable> {
        let mut last = self.last.lock().await;
        if let Some(last) = last.as_ref().filter(|r| r.finished.elapsed() < REUSE) {
            return last.seen.clone();
        }
        let machine = self.machine.clone();
        let seen = tokio::task::spawn_blocking(move || machine.reachable(uid))
            .await
            .unwrap_or_else(|e| Reachable::nothing(format!("the search ended early: {e}")));
        let seen = Arc::new(seen);
        *last = Some(Reading {
            finished: Instant::now(),
            seen: seen.clone(),
        });
        seen
    }

    /// Has the next call read the machine again.
    pub(super) async fn forget(&self) {
        *self.last.lock().await = None;
    }

    /// The listeners of `seen` as `viewer` may know them.
    pub(super) fn rows(&self, viewer: Viewer, rules: &RuleSet, seen: &Reachable) -> Vec<Row> {
        let mut rows = Vec::new();
        let mut nameless: Vec<Nameless> = Vec::new();
        for (at, listener) in seen.listeners.iter().enumerate() {
            let known = matches!(listener.kind, Kind::Programs | Kind::Manager);
            let owner = viewer.owner_of(Some(listener.uid), known);
            let process = viewer.show(&listener.programs[0], owner);
            let ports = listener.ports.iter().map(|port| (at, *port));
            let hidden = owner == pb::ListenerOwner::OtherUser && !matches!(viewer, Viewer::All);
            if known && !hidden {
                rows.push(self.row(rules, seen, owner, process, ports.collect()));
                continue;
            }
            match nameless.iter_mut().find(|n| n.process == process) {
                Some(same) => same.ports.extend(ports),
                None => nameless.push(Nameless {
                    owner,
                    process,
                    ports: ports.collect(),
                }),
            }
        }
        for Nameless {
            owner,
            process,
            ports,
        } in nameless
        {
            let (temporary, fixed): (Vec<_>, Vec<_>) = ports
                .into_iter()
                .partition(|(_, port)| seen.is_temporary(*port));
            // What is proposed for one port must not be said of others.
            let (mut separate, others): (Vec<_>, Vec<_>) = fixed
                .into_iter()
                .partition(|(at, _)| seen.suggested(&seen.listeners[*at]).is_some());
            let together = if others.len() > MAX_SEPARATE {
                others
            } else {
                separate.extend(others);
                Vec::new()
            };
            // Two sockets on one port are one entry.
            let mut groups: Vec<Vec<(usize, Port)>> = Vec::new();
            for (at, port) in separate {
                match groups.iter_mut().find(|group| group[0].1 == port) {
                    Some(group) => group.push((at, port)),
                    None => groups.push(vec![(at, port)]),
                }
            }
            groups.extend([together, temporary].into_iter().filter(|g| !g.is_empty()));
            for group in groups {
                rows.push(self.row(rules, seen, owner, process.clone(), group));
            }
        }
        rows.sort_by_cached_key(|row| {
            let entry = &row.entry;
            let exe = entry.process.as_ref().map(|p| p.exe.clone());
            let first = entry
                .ports
                .iter()
                .map(|p| (p.maybe_temporary, p.port))
                .min();
            (entry.owner, exe, first)
        });
        rows
    }

    fn row(
        &self,
        rules: &RuleSet,
        seen: &Reachable,
        owner: pb::ListenerOwner,
        process: pb::ProcessInfo,
        ports: Vec<(usize, Port)>,
    ) -> Row {
        let mut listed = HashSet::new();
        let distinct = ports.iter().map(|(_, port)| *port);
        let distinct: Vec<Port> = distinct.filter(|port| listed.insert(*port)).collect();
        // Each listener behind the entry has to be open to the same peers.
        // The ports of one stand together.
        let allowed = ports.chunk_by(|a, b| a.0 == b.0).map(|of_one| {
            let listener = &seen.listeners[of_one[0].0];
            let ports: Vec<Port> = of_one.iter().map(|(_, port)| *port).collect();
            [
                allowed_from(rules, listener, &ports, &seen.networks),
                allowed_for_good(rules, listener, &ports, seen),
            ]
        });
        let narrower = |a, b| match (a, b) {
            (Some(SrcNet::Any), other) | (other, Some(SrcNet::Any)) => other,
            (Some(_), Some(_)) => Some(SrcNet::Local),
            _ => None,
        };
        let allowed = allowed.reduce(|a, b| [narrower(a[0], b[0]), narrower(a[1], b[1])]);
        let [allowed, for_good] = allowed.unwrap_or_default();
        let first = &seen.listeners[ports[0].0];
        let suggested = seen.suggested(first);
        let by_port = suggested.is_some()
            || owner == pb::ListenerOwner::None
            // Unknown, or another person's.
            || !process.exe.starts_with('/')
            || !can_be_named(first);
        Row {
            entry: pb::InboundListener {
                id: self.id(seen, &process, &distinct, by_port),
                process: Some(process),
                owner: owner as i32,
                ports: distinct
                    .iter()
                    .map(|port| pb::ListeningPort {
                        protocol: convert::protocol_to_pb(port.0) as i32,
                        port: port.1.into(),
                        maybe_temporary: seen.is_temporary(*port),
                    })
                    .collect(),
                by_port,
                allowed_from: from_to_pb(allowed) as i32,
                suggested: from_to_pb(suggested) as i32,
                allowed_for_now: allowed != for_good,
            },
            ports,
        }
    }

    /// Of the program and its ports, as shown, and of what a rule to keep it
    /// open would be about. Not its digest, which cannot always be read, nor
    /// the ports that come and go by themselves: see [`pb::KeepOpen`].
    fn id(
        &self,
        seen: &Reachable,
        process: &pb::ProcessInfo,
        ports: &[Port],
        by_port: bool,
    ) -> String {
        let mut fixed: Vec<String> = ports
            .iter()
            .filter(|port| !seen.is_temporary(**port))
            .map(|(protocol, port)| format!("{}/{port}", convert::protocol_db_str(*protocol)))
            .collect();
        fixed.sort_unstable();
        let uid = process.uid.map(|uid| uid.to_string()).unwrap_or_default();
        let about = if by_port { "port" } else { "program" };
        let parts = [
            &uid,
            &process.exe,
            &process.service,
            &fixed.join(","),
            about,
        ];
        let mut hash = Sha256::new();
        hash.update(self.secret[0]);
        hash.update(self.secret[1]);
        for part in parts {
            hash.update((part.len() as u64).to_le_bytes());
            hash.update(part.as_bytes());
        }
        let digest = hash.finalize();
        digest[..16].iter().map(|b| format!("{b:02x}")).collect()
    }

    fn answer(&self, viewer: Viewer, rules: RuleSet, seen: &Reachable) -> ListInboundResponse {
        let rows = self.rows(viewer, &rules, seen);
        let (ssh, others): (Vec<_>, Vec<_>) = seen.sessions.iter().partition(|s| seen.is_login(s));
        let sessions = ssh.into_iter().chain(others).take(MAX_SESSIONS);
        let listener_of = |session: &crate::reachable::Session| {
            let port = (cfc_core::Protocol::Tcp, session.port);
            let mut rows = rows.iter();
            let row = session
                .listener
                .and_then(|listener| rows.find(|row| row.ports.contains(&(listener, port))));
            row.map(|row| row.entry.id.clone()).unwrap_or_default()
        };
        let sessions = sessions
            .map(|session| pb::InboundSession {
                peer_ip: session.peer.0.to_string(),
                peer_port: session.peer.1.into(),
                peer_is_local: session.peer_is_local,
                port: session.port.into(),
                listener_id: listener_of(session),
            })
            .collect();
        // With what a client proposes: beside a rule for one network, nothing.
        let mut proposed = suggested_beside(&rules, &seen.ssh);
        proposed.retain(|new| !matches!(new.scope.src_net, Some(SrcNet::Net(_))));
        let mut kept = rules;
        kept.rules.extend(proposed);
        kept.sort_deterministic();
        ListInboundResponse {
            sessions,
            incomplete: !seen.problems.is_empty(),
            losses: losses(&kept, seen).iter().map(loss_to_pb).collect(),
            listeners: rows.into_iter().map(|row| row.entry).collect(),
        }
    }
}

/// Whether one rule about the program can keep all of `listener` open: it is
/// a single program of a person, and an Allow can name its file.
fn can_be_named(listener: &Listener) -> bool {
    listener.kind == Kind::Programs
        && listener.programs.len() == 1
        && is_person(listener.uid)
        && !compute_binding(&listener.programs[0]).cannot_allow()
}

fn from_to_pb(from: Option<SrcNet>) -> pb::InboundFrom {
    match from {
        Some(SrcNet::Any) => pb::InboundFrom::Anywhere,
        Some(SrcNet::Local) => pb::InboundFrom::LocalNetwork,
        Some(SrcNet::Net(_)) | None => pb::InboundFrom::Unspecified,
    }
}

pub(super) fn loss_to_pb(loss: &crate::reachable::Loss) -> pb::InboundLoss {
    let (kind, port, interface) = match &loss.kind {
        LossKind::SshPort(port) => (pb::InboundLossKind::SshPort, *port, String::new()),
        // No port has this number.
        LossKind::SshNotFound => (pb::InboundLossKind::SshPort, 0, String::new()),
        LossKind::Tunnel(name) => (pb::InboundLossKind::Tunnel, 0, name.clone()),
    };
    pb::InboundLoss {
        id: loss.id(),
        kind: kind as i32,
        port: port.into(),
        interface,
        sessions: loss.sessions,
    }
}

impl FirewallService {
    /// `ListInbound`, for any peer.
    pub(super) async fn list_reachable(&self, peer: PeerId) -> Result<ListInboundResponse, Status> {
        let slot = if privileged(peer.uid, self.control.own_uid) {
            None
        } else {
            Some(self.inbound.calls.acquire(peer.uid).ok_or_else(|| {
                Status::resource_exhausted(format!(
                    "uid {} already waits for this list (or the daemon has {MAX_CALLS} callers \
                     waiting); retry when it has come",
                    peer.uid
                ))
            })?)
        };
        let (lists, engine, viewer) =
            (self.inbound.clone(), self.engine.clone(), self.viewer(peer));
        // On a task of its own: a client that hangs up must not give back its
        // turn while the machine is still being read for it.
        let answer = tokio::spawn(async move {
            let _slot = slot;
            let seen = lists.read(peer.uid).await;
            let build = move || lists.answer(viewer, engine.snapshot(), &seen);
            tokio::task::spawn_blocking(build).await
        });
        match answer.await {
            Ok(Ok(answer)) => Ok(answer),
            Ok(Err(e)) | Err(e) => Err(Status::internal(format!("the list was not made: {e}"))),
        }
    }
}
