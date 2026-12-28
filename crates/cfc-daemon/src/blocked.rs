//! Programs whose connections were refused although no rule decided them.
//!
//! A program that is quiet, whose question went unanswered, or that asked
//! while nobody was listening is refused without anything on screen. This
//! list is how the user finds it again and settles it with a rule. Memory
//! only, and only for programs that can be named: an unknown process has no
//! path to write a rule about, and a confined application answers to its
//! manifest, never to a prompt.
//!
//! Incoming connections have entries of their own, which take no room from
//! the others. What only a rule about the port can let in (a service of the
//! system, a socket of the kernel, a program that could not be identified) is
//! listed by port, so the answer opens the port on screen and no other. A
//! person sees their own programs and those services, never what another
//! person runs.

use crate::convert;
use crate::decision::{Decision, Engine};
use crate::local_net;
use crate::prompts::{compute_binding, PromptBinding};
use crate::question::{is_person, Origin, ProgramKey, Target};
use crate::quiet::still_runs;
use cfc_core::{Connection, Direction, Process, Protocol, VerdictSource};
use cfc_proto::v1 as pb;
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::ops::RangeInclusive;
use std::sync::Arc;
use tokio::sync::mpsc;
use uuid::Uuid;

/// Programs listed at once, and one uid's share of them.
const MAX_ENTRIES: usize = 256;
const MAX_ENTRIES_PER_UID: usize = MAX_ENTRIES / 4;

/// Entries about incoming connections, over and above [`MAX_ENTRIES`]. Other
/// machines decide how many there are. No uid has a share of its own here:
/// the services of a server are all listed under none.
const MAX_INBOUND: usize = MAX_ENTRIES / 4;

/// Reports waiting for the list. The worker sends one per question that ends
/// refused (at most `nfqueue::MAX_PARKED_PROMPTS` at once) and one per packet
/// refused during a quiet period.
const SINK_DEPTH: usize = 1024;

/// What an entry is filed under: the program, and the port as well when only a
/// rule about that port can let somebody reach it.
type Key = (ProgramKey, Option<(Protocol, u16)>);

/// For incoming connections, by the key of the quiet period: a program built
/// again or started again finds its entry.
fn filed_under(program: &ProgramKey, conn: &Connection) -> Key {
    let by_port =
        program.direction == Direction::Inbound && matches!(program.origin, Origin::Process { .. });
    let port = by_port.then_some((conn.protocol, conn.dst_port));
    (program.quiet_key().into_owned(), port)
}

/// Connections of one program the worker just refused.
#[derive(Debug)]
pub struct Refused {
    program: ProgramKey,
    process: Process,
    /// The last one.
    connection: Connection,
    targets: VecDeque<Target>,
    count: u64,
    reason: pb::BlockedReason,
    /// 0 when no quiet period runs.
    quiet_until_unix_ms: i64,
    /// See [`Self::until_these_end`].
    quiet_processes: Vec<(u32, u64)>,
}

impl Refused {
    pub fn new(
        program: ProgramKey,
        process: Process,
        connection: Connection,
        reason: pb::BlockedReason,
        quiet_until_unix_ms: i64,
    ) -> Self {
        Self {
            program,
            process,
            targets: VecDeque::from([Target::of(&connection)]),
            connection,
            count: 1,
            reason,
            quiet_until_unix_ms,
            quiet_processes: Vec::new(),
        }
    }

    /// The quiet period also lasts while one of these processes runs, given
    /// by pid and start time. See [`crate::quiet::QuietTable::outlast`].
    pub fn until_these_end(mut self, processes: Vec<(u32, u64)>) -> Self {
        self.quiet_processes = processes;
        self
    }

    /// Whether `connection`, refused with this one, belongs to the same entry.
    pub fn covers(&self, connection: &Connection) -> bool {
        filed_under(&self.program, connection) == self.key()
    }

    fn key(&self) -> Key {
        filed_under(&self.program, &self.connection)
    }

    /// What it will be filed under, and why.
    #[cfg(test)]
    pub(crate) fn for_test(&self) -> (ProgramKey, pb::BlockedReason) {
        (self.program.clone(), self.reason)
    }

    /// Another connection refused together with the first.
    pub fn and(&mut self, process: Process, connection: Connection) {
        Target::of(&connection).remember(&mut self.targets);
        self.process = process;
        self.connection = connection;
        self.count += 1;
    }
}

/// The packet worker's end of the list. Never blocks: when the queue is full
/// the report is dropped, which costs a line on a screen and no verdict.
#[derive(Debug, Clone)]
pub struct BlockedSink(mpsc::Sender<Refused>);

impl BlockedSink {
    pub fn channel() -> (Self, mpsc::Receiver<Refused>) {
        let (tx, rx) = mpsc::channel(SINK_DEPTH);
        (Self(tx), rx)
    }

    pub fn push(&self, refused: Refused) {
        if !matches!(refused.program.origin, Origin::Unknown { .. }) {
            let _ = self.0.try_send(refused);
        }
    }
}

/// One program of the list.
#[derive(Debug, Clone)]
pub struct Entry {
    /// Random and never reused, so a stale click cannot name another program.
    pub id: Uuid,
    pub program: ProgramKey,
    pub process: Process,
    /// What a rule about the program had to carry when it was refused.
    pub binding: PromptBinding,
    connection: Connection,
    targets: VecDeque<Target>,
    refused: u64,
    first_unix_ms: i64,
    last_unix_ms: i64,
    reason: pb::BlockedReason,
    quiet_until_unix_ms: i64,
    quiet_processes: Vec<(u32, u64)>,
    /// Somebody is answering it. See [`BlockedPrograms::settle`].
    settling: bool,
}

/// Why an entry cannot be settled now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unavailable {
    /// There is no such entry, a rule has decided it since it was listed, or
    /// the viewer may not see it. The three are not told apart.
    Unknown,
    /// Somebody else is answering it.
    Settling,
}

/// An entry that one person is settling. Dropped without [`Self::done`], it
/// can be settled by the next one.
#[derive(Debug)]
pub struct Settling<'a> {
    list: &'a BlockedPrograms,
    entry: Entry,
}

impl std::ops::Deref for Settling<'_> {
    type Target = Entry;
    fn deref(&self) -> &Entry {
        &self.entry
    }
}

impl Settling<'_> {
    /// It is settled: the entry goes.
    pub fn done(self) {
        let id = self.entry.id;
        self.list.entries.lock().retain(|_, e| e.id != id);
    }
}

impl Drop for Settling<'_> {
    fn drop(&mut self) {
        let mut entries = self.list.entries.lock();
        if let Some(entry) = entries.values_mut().find(|e| e.id == self.entry.id) {
            entry.settling = false;
        }
    }
}

impl Entry {
    /// Whether no Allow can name this program. An incoming connection can
    /// still be let in by a rule about the port.
    pub fn cannot_allow(&self) -> bool {
        matches!(
            self.program.origin,
            Origin::Process { .. } | Origin::Port { .. }
        ) || self.binding.cannot_allow()
    }

    /// The protocol and port of the last connection. An entry whose answer is
    /// about the port has only this one.
    pub fn port(&self) -> (Protocol, u16) {
        (self.connection.protocol, self.connection.dst_port)
    }

    /// Whether a rule decides the program's last connection now.
    pub fn is_decided(&self, engine: &Engine) -> bool {
        let by_rule = |decision| {
            matches!(
                decision,
                Decision::Resolved(verdict) if matches!(verdict.source, VerdictSource::Rule(_))
            )
        };
        by_rule(engine.peek(&self.connection, &self.process))
            // Next to a rule about some program, one about the port cannot
            // decide for a program nobody could name. It has settled the
            // entry all the same.
            || matches!(self.program.origin, Origin::Port { .. })
                && by_rule(engine.peek_among(&self.connection, &self.process, |rule| {
                    !rule.scope.names_program()
                }))
    }

    /// Why it was refused, as the rules are now. A rule that opens the port
    /// to some machines has an answer for this one too.
    fn reason(&self, engine: &Engine) -> pb::BlockedReason {
        match self.reason {
            pb::BlockedReason::NeverAsked if engine.opens_port_to_others(&self.connection) => {
                pb::BlockedReason::OutsideRule
            }
            reason => reason,
        }
    }

    /// Whether an entry about incoming connections probably needs the user.
    /// It does not when a rule already says who may connect and only machines
    /// far away were refused, nor for a UDP port of `temporary`, which is
    /// usually what a call or a web page has left behind.
    fn needs_user(&self, engine: &Engine, temporary: &RangeInclusive<u16>) -> bool {
        let outside_rule = self.reason(engine) == pb::BlockedReason::OutsideRule;
        self.targets.iter().any(|peer| {
            let leftover = peer.protocol == Protocol::Udp && temporary.contains(&peer.port);
            !leftover && (!outside_rule || local_net::is_nearby(peer.ip))
        })
    }

    fn to_pb(&self, now_unix_ms: i64, viewer: Viewer, engine: &Engine) -> pb::BlockedProgram {
        let inbound = self.program.direction == Direction::Inbound;
        let (process, owner) = if inbound {
            let owner = viewer.owner_of(self.process.uid, self.process.exe_is_known());
            (viewer.show(&self.process, owner), owner)
        } else {
            let process = convert::process_to_pb(&self.process);
            (process, pb::ListenerOwner::Unspecified)
        };
        pb::BlockedProgram {
            id: self.id.to_string(),
            process: Some(process),
            direction: convert::direction_to_pb(self.connection.direction) as i32,
            refused: self.refused,
            first_unix_ms: self.first_unix_ms,
            last_unix_ms: self.last_unix_ms,
            targets: self.targets.iter().map(Target::to_pb).collect(),
            reason: self.reason(engine) as i32,
            quiet_until_unix_ms: if self.quiet_until_unix_ms > now_unix_ms {
                self.quiet_until_unix_ms
            } else {
                0
            },
            cannot_allow_program: self.cannot_allow(),
            path_sealed: self.binding.exe.is_some() && !self.binding.hash_expected,
            owner: owner as i32,
            // Filled in by `BlockedPrograms::list`.
            quiet_until_restart: false,
            cannot_block_program: matches!(self.program.origin, Origin::Port { .. }),
        }
    }
}

/// Whose entries a peer may see and settle.
#[derive(Debug, Clone, Copy)]
pub enum Viewer {
    /// Root: every entry.
    All,
    /// Any other user: its own programs.
    Uid(u32),
}

impl Viewer {
    fn may_see(self, program: &ProgramKey) -> bool {
        match self {
            Self::All => true,
            Self::Uid(uid) => {
                let of_the_system =
                    program.uid.is_none() && matches!(program.origin, Origin::Port { .. });
                program.uid == Some(uid) || of_the_system
            }
        }
    }

    /// Who runs what receives incoming connections on a socket of `uid`, as
    /// this viewer sees it. `known`: a program was found for the socket.
    pub fn owner_of(self, uid: Option<u32>, known: bool) -> pb::ListenerOwner {
        let own = |uid| matches!(self, Self::Uid(viewer) if viewer == uid);
        match uid {
            Some(uid) if is_person(uid) && !own(uid) => pb::ListenerOwner::OtherUser,
            Some(uid) if known && is_person(uid) => pb::ListenerOwner::Self_,
            Some(_) if known => pb::ListenerOwner::System,
            _ => pb::ListenerOwner::None,
        }
    }

    /// What this viewer is told about a program that receives incoming
    /// connections. Root and its owner see all of it. Of a service everybody
    /// may know which program it is, and of another person's program only
    /// whose it is, as `/proc/net/tcp` shows it.
    pub fn show(self, process: &Process, owner: pb::ListenerOwner) -> pb::ProcessInfo {
        let full = convert::process_to_pb(process);
        let theirs = matches!(self, Self::Uid(uid) if process.uid == Some(uid));
        if matches!(self, Self::All) || theirs {
            return full;
        }
        match owner {
            pb::ListenerOwner::System | pb::ListenerOwner::None => pb::ProcessInfo {
                exe: full.exe,
                uid: full.uid,
                service: full.service,
                package: full.package,
                ..Default::default()
            },
            // Not `UNKNOWN_EXE`, which says that the search failed.
            _ => pb::ProcessInfo {
                uid: full.uid,
                ..Default::default()
            },
        }
    }
}

#[derive(Debug, Default)]
pub struct BlockedPrograms {
    entries: Mutex<HashMap<Key, Entry>>,
}

impl BlockedPrograms {
    /// Files one report. `binding` is what [`compute_binding`] said about the
    /// process, needed only for a program not listed yet.
    fn record(&self, refused: Refused, binding: Option<PromptBinding>) {
        let mut entries = self.entries.lock();
        let last_unix_ms = refused.connection.timestamp.timestamp_millis();
        let key = refused.key();
        if let Some(entry) = entries.get_mut(&key) {
            for target in refused.targets.into_iter().rev() {
                target.remember(&mut entry.targets);
            }
            entry.program = refused.program;
            entry.process = refused.process;
            entry.connection = refused.connection;
            entry.refused = entry.refused.saturating_add(refused.count);
            entry.last_unix_ms = last_unix_ms;
            entry.reason = refused.reason;
            entry.quiet_until_unix_ms = refused.quiet_until_unix_ms;
            entry.quiet_processes = refused.quiet_processes;
            return;
        }
        make_room(&mut entries, &refused.program);
        // Without a judgment of the path, the strict one: bound to a digest.
        let binding = binding.unwrap_or_else(|| PromptBinding {
            exe: Some(refused.process.exe.clone()),
            hash_expected: true,
            sha256: refused.process.sha256.clone(),
        });
        entries.insert(
            key,
            Entry {
                id: Uuid::new_v4(),
                program: refused.program,
                process: refused.process,
                binding,
                connection: refused.connection,
                targets: refused.targets,
                refused: refused.count,
                first_unix_ms: last_unix_ms,
                last_unix_ms,
                reason: refused.reason,
                quiet_until_unix_ms: refused.quiet_until_unix_ms,
                quiet_processes: refused.quiet_processes,
                settling: false,
            },
        );
    }

    fn knows(&self, refused: &Refused) -> bool {
        self.entries.lock().contains_key(&refused.key())
    }

    /// What `viewer` may see, last refused first, with the entries about
    /// incoming connections when `inbound` is set. Drops every entry whose
    /// last connection a rule decides now.
    pub fn list(&self, viewer: Viewer, engine: &Engine, inbound: bool) -> Vec<pb::BlockedProgram> {
        let now = chrono::Utc::now().timestamp_millis();
        let mut seen: Vec<_> = {
            let mut entries = self.entries.lock();
            drop_decided(&mut entries, engine);
            entries
                .values()
                .filter(|e| viewer.may_see(&e.program))
                .filter(|e| inbound || e.program.direction == Direction::Outbound)
                .map(|e| (e.to_pb(now, viewer, engine), e.quiet_processes.clone()))
                .collect()
        };
        // Reads /proc, so without the lock.
        for (entry, processes) in &mut seen {
            entry.quiet_until_restart = processes.iter().any(still_runs);
        }
        let mut seen: Vec<_> = seen.into_iter().map(|(entry, _)| entry).collect();
        seen.sort_by_key(|e| std::cmp::Reverse(e.last_unix_ms));
        seen
    }

    /// How many entries about outgoing connections [`Self::list`] would
    /// return.
    pub fn count(&self, viewer: Viewer, engine: &Engine) -> usize {
        self.count_of(viewer, engine, |e| {
            e.program.direction == Direction::Outbound
        })
    }

    /// How many entries about incoming connections probably need the user.
    /// `temporary` is [`local_net::temporary_ports`].
    pub fn count_inbound(
        &self,
        viewer: Viewer,
        engine: &Engine,
        temporary: &RangeInclusive<u16>,
    ) -> usize {
        self.count_of(viewer, engine, |e| {
            e.program.direction == Direction::Inbound && e.needs_user(engine, temporary)
        })
    }

    fn count_of(&self, viewer: Viewer, engine: &Engine, counts: impl Fn(&Entry) -> bool) -> usize {
        let mut entries = self.entries.lock();
        drop_decided(&mut entries, engine);
        let seen = entries.values().filter(|e| viewer.may_see(&e.program));
        seen.filter(|e| counts(e)).count()
    }

    /// Reserves the entry `id` for one answer, so that two clicks store one
    /// rule. It stays listed meanwhile, under the same id, and new refusals
    /// are added to it: a password dialog can be open for two minutes, and
    /// everybody shares the entries about services.
    pub fn settle(
        &self,
        id: Uuid,
        viewer: Viewer,
        engine: &Engine,
    ) -> Result<Settling<'_>, Unavailable> {
        let mut entries = self.entries.lock();
        drop_decided(&mut entries, engine);
        let entry = entries
            .values_mut()
            .find(|e| e.id == id && viewer.may_see(&e.program))
            .ok_or(Unavailable::Unknown)?;
        if std::mem::replace(&mut entry.settling, true) {
            return Err(Unavailable::Settling);
        }
        Ok(Settling {
            list: self,
            entry: entry.clone(),
        })
    }

    /// Somebody answered a question about `program` after it timed out, so it
    /// is asked about at its next connection. "Block for now" stands.
    pub fn answered_late(&self, program: &ProgramKey) {
        for entry in self.entries.lock().values_mut() {
            if entry.program == *program && entry.reason != pb::BlockedReason::ForNow {
                entry.quiet_until_unix_ms = 0;
            }
        }
    }
}

/// Makes room for one more entry about `program` by dropping the one refused
/// longest ago: of its uid at that uid's share, else, when the list is full,
/// of the uid that lists the most. Entries do not expire, so without the
/// second part a few uids could fill the list and hide everyone else's
/// programs for good. A program pushed out comes back at its next refusal.
/// One that somebody is answering stays.
///
/// Each direction has its own room.
fn make_room(entries: &mut HashMap<Key, Entry>, program: &ProgramKey) {
    let ProgramKey { direction, uid, .. } = *program;
    let (cap, share) = match direction {
        Direction::Outbound => (MAX_ENTRIES, MAX_ENTRIES_PER_UID),
        Direction::Inbound => (MAX_INBOUND, MAX_INBOUND),
    };
    let same_way = |((key, _), _): &(&Key, &Entry)| key.direction == direction;
    let mut listed: HashMap<Option<u32>, usize> = HashMap::new();
    for ((key, _), _) in entries.iter().filter(same_way) {
        *listed.entry(key.uid).or_default() += 1;
    }
    let at_share = listed.get(&uid).is_some_and(|n| *n >= share);
    if listed.values().sum::<usize>() < cap && !at_share {
        return;
    }
    let most = listed.values().max().copied();
    let oldest = entries
        .iter()
        .filter(same_way)
        .filter(|(_, e)| !e.settling)
        .filter(|((key, _), _)| {
            if at_share {
                key.uid == uid
            } else {
                listed.get(&key.uid).copied() == most
            }
        })
        .min_by_key(|(_, e)| e.last_unix_ms)
        .map(|(key, _)| key.clone());
    if let Some(key) = oldest {
        entries.remove(&key);
    }
}

fn drop_decided(entries: &mut HashMap<Key, Entry>, engine: &Engine) {
    entries.retain(|_, entry| !entry.is_decided(engine));
}

/// Files the worker's reports. Judging a path reads the filesystem, which
/// belongs neither on the packet thread nor on an async worker.
pub async fn run(mut reports: mpsc::Receiver<Refused>, list: Arc<BlockedPrograms>) {
    while let Some(refused) = reports.recv().await {
        let binding = if list.knows(&refused) {
            None
        } else {
            let process = refused.process.clone();
            tokio::task::spawn_blocking(move || compute_binding(&process))
                .await
                .ok()
        };
        list.record(refused, binding);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::question::FlowKey;
    use cfc_core::{Action, Rule, RuleScope, RuleSet};
    use std::net::{IpAddr, Ipv4Addr};

    pub(crate) fn connection(last_octet: u8, at_ms: i64) -> Connection {
        let mut conn = Connection::new(
            Protocol::Tcp,
            Direction::Outbound,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            4000,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, last_octet)),
            443,
        );
        conn.timestamp = chrono::DateTime::from_timestamp_millis(at_ms).unwrap();
        conn
    }

    /// A program of `uid` at an unsealed path, identified by its digest.
    pub(crate) fn tool(uid: u32, name: usize) -> Process {
        Process {
            uid: Some(uid),
            exe: format!("/home/u/bin/{name}").into(),
            sha256: Some("ab".repeat(32)),
            started_at: chrono::DateTime::from_timestamp(1_700_000_000, 0),
            ..Process::unknown(77)
        }
    }

    pub(crate) fn refused(process: Process, conn: Connection) -> Refused {
        Refused::new(
            FlowKey::for_flow(&conn, &process).program,
            process,
            conn,
            pb::BlockedReason::Unanswered,
            0,
        )
    }

    impl BlockedPrograms {
        /// Files a report as [`run`] does.
        pub(crate) fn file(&self, refused: Refused) {
            let binding = compute_binding(&refused.process);
            self.file_with(refused, binding);
        }

        /// The same, with a judgment of the path made at another time.
        pub(crate) fn file_with(&self, refused: Refused, binding: PromptBinding) {
            self.record(refused, Some(binding));
        }
    }

    fn engine(rules: Vec<Rule>) -> Engine {
        let policy = crate::config::DefaultPolicy::default();
        Engine::new(
            RuleSet { rules },
            Arc::new(parking_lot::RwLock::new(policy)),
        )
    }

    #[test]
    fn repeated_refusals_of_one_program_are_one_entry() {
        let list = BlockedPrograms::default();
        let mut first = refused(tool(1000, 1), connection(1, 10));
        for octet in 2..=7 {
            first.and(tool(1000, 1), connection(octet, 10 + i64::from(octet)));
        }
        list.file(first);
        let id = list.list(Viewer::All, &engine(vec![]), true)[0].id.clone();
        list.file(refused(tool(1000, 1), connection(6, 50)));
        let seen = list.list(Viewer::Uid(1000), &engine(vec![]), true);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].id, id, "the id outlives new refusals");
        assert_eq!(seen[0].refused, 8);
        assert_eq!((seen[0].first_unix_ms, seen[0].last_unix_ms), (17, 50));
        let ips: Vec<&str> = seen[0].targets.iter().map(|t| t.ip.as_str()).collect();
        assert_eq!(ips, ["1.1.1.6", "1.1.1.7", "1.1.1.5", "1.1.1.4", "1.1.1.3"]);
    }

    #[test]
    fn a_peer_sees_and_takes_only_its_own_programs() {
        let list = BlockedPrograms::default();
        list.file(refused(tool(1000, 1), connection(1, 1)));
        list.file(refused(tool(1001, 1), connection(1, 2)));
        let none = engine(vec![]);
        assert_eq!(list.count(Viewer::All, &none), 2);
        assert_eq!(list.count(Viewer::Uid(1000), &none), 1);
        assert_eq!(list.count(Viewer::Uid(1002), &none), 0);
        let theirs: Uuid = list.list(Viewer::Uid(1001), &none, true)[0]
            .id
            .parse()
            .unwrap();
        let unavailable = |id, viewer| list.settle(id, viewer, &none).unwrap_err();
        let unknown = Unavailable::Unknown;
        assert_eq!(unavailable(theirs, Viewer::Uid(1000)), unknown);
        assert_eq!(unavailable(Uuid::new_v4(), Viewer::All), unknown);
        let entry = list.settle(theirs, Viewer::Uid(1001), &none);
        let entry = entry.expect("its own");
        assert_eq!(unavailable(theirs, Viewer::All), Unavailable::Settling);
        assert_eq!(unavailable(theirs, Viewer::Uid(1000)), unknown);

        // Refused again while the password dialog is open, which is then
        // dismissed. Everybody still has the right id.
        list.file(refused(tool(1001, 1), connection(2, 9)));
        let mut entry = Some(entry);
        for _ in 0..2 {
            let seen = list.list(Viewer::Uid(1001), &none, true);
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].id, theirs.to_string());
            assert_eq!((seen[0].refused, seen[0].last_unix_ms), (2, 9));
            entry.take();
        }
        list.settle(theirs, Viewer::All, &none).unwrap().done();
        assert_eq!(unavailable(theirs, Viewer::All), unknown);
        assert!(list.list(Viewer::Uid(1001), &none, true).is_empty());
    }

    /// A scan of other ports must not push out the entry whose password
    /// dialog is open.
    #[test]
    fn an_entry_that_is_being_answered_is_not_pushed_out() {
        let list = BlockedPrograms::default();
        let none = engine(vec![]);
        let knock = |port| {
            let mut conn = call(STRANGER, Protocol::Tcp, port, Some(0));
            conn.timestamp = chrono::DateTime::from_timestamp_millis(port.into()).unwrap();
            list.file(unasked(service("x"), conn, false));
        };
        knock(1);
        let first = list.list(Viewer::All, &none, true)[0].id.clone();
        let entry = list.settle(first.parse().unwrap(), Viewer::All, &none);
        (2..=300).for_each(knock);
        let seen = list.list(Viewer::All, &none, true);
        assert_eq!(seen.len(), MAX_INBOUND);
        assert!(seen.iter().any(|e| e.id == first));
        drop(entry);
        knock(301);
        let seen = list.list(Viewer::All, &none, true);
        assert!(!seen.iter().any(|e| e.id == first));
    }

    #[test]
    fn an_entry_goes_once_a_rule_decides_the_program() {
        let list = BlockedPrograms::default();
        list.file(refused(tool(1000, 1), connection(1, 1)));
        list.file(refused(tool(1000, 2), connection(1, 1)));
        let mut scope = RuleScope::any();
        scope.exe_path = Some("/home/u/bin/1".into());
        let undecided = engine(vec![]);
        let engine = engine(vec![Rule::new("block it", Action::Deny, scope)]);
        let listed = list.list(Viewer::All, &undecided, true);
        let decided = listed
            .iter()
            .find(|e| e.process.as_ref().unwrap().exe == "/home/u/bin/1")
            .unwrap();
        let id = decided.id.parse().unwrap();
        let stale = list.settle(id, Viewer::All, &engine);
        assert_eq!(stale.unwrap_err(), Unavailable::Unknown);
        assert_eq!(list.count(Viewer::All, &engine), 1);
        assert_eq!(
            list.list(Viewer::All, &engine, true)[0]
                .process
                .as_ref()
                .unwrap()
                .exe,
            "/home/u/bin/2"
        );
    }

    #[test]
    fn a_late_answer_ends_only_the_quiet_time_of_a_missed_question() {
        use pb::BlockedReason::{ForNow, Unanswered};
        let none = engine(vec![]);
        for (reason, left) in [(Unanswered, 0), (ForNow, i64::MAX)] {
            let list = BlockedPrograms::default();
            let mut report = refused(tool(1000, 1), connection(1, 1));
            report.reason = reason;
            report.quiet_until_unix_ms = i64::MAX;
            let program = report.program.clone();
            list.file(report);
            list.answered_late(&program);
            let entry = &list.list(Viewer::All, &none, true)[0];
            assert_eq!(entry.quiet_until_unix_ms, left, "{reason:?}");
        }
    }

    #[test]
    fn a_uid_at_its_share_evicts_its_own_oldest_entry_and_a_newcomer_always_fits() {
        let list = BlockedPrograms::default();
        let none = engine(vec![]);
        for uid in 0..4 {
            for name in 0..MAX_ENTRIES_PER_UID {
                list.file(refused(tool(uid, name), connection(1, name as i64)));
            }
        }
        assert_eq!(list.count(Viewer::All, &none), MAX_ENTRIES);
        list.file(refused(tool(0, 9999), connection(1, 9999)));
        let mine = list.list(Viewer::Uid(0), &none, true);
        assert_eq!(mine.len(), MAX_ENTRIES_PER_UID);
        assert!(mine[0].process.as_ref().unwrap().exe.ends_with("/9999"));
        assert_eq!(mine.last().unwrap().first_unix_ms, 1, "the oldest went");
        assert_eq!(list.count(Viewer::Uid(1), &none), MAX_ENTRIES_PER_UID);
        // The others fill the list. A fifth uid is listed all the same, and
        // whoever lists the most gives up its oldest.
        for name in 0..3 {
            list.file(refused(tool(5, name), connection(1, 10_000)));
        }
        assert_eq!(list.count(Viewer::Uid(5), &none), 3);
        assert_eq!(list.count(Viewer::All, &none), MAX_ENTRIES);
        let left = (0..4).map(|uid| list.count(Viewer::Uid(uid), &none));
        assert!(left.clone().all(|n| n >= MAX_ENTRIES_PER_UID - 1));
    }

    /// The app shows an application's icon for such a path.
    #[test]
    fn a_path_is_called_sealed_only_when_it_was_judged_so() {
        let list = BlockedPrograms::default();
        let judged = |hash_expected| PromptBinding {
            exe: Some("/usr/bin/tool".into()),
            hash_expected,
            sha256: None,
        };
        let bindings = [
            Some(judged(false)),
            Some(judged(true)),
            Some(PromptBinding::default()),
            // The judgment itself failed.
            None,
        ];
        for (name, binding) in bindings.into_iter().enumerate() {
            let at_ms = 10 - name as i64;
            list.record(refused(tool(1000, name), connection(1, at_ms)), binding);
        }
        let sealed = list.list(Viewer::All, &engine(vec![]), true);
        let sealed: Vec<bool> = sealed.iter().map(|p| p.path_sealed).collect();
        assert_eq!(sealed, [true, false, false, false]);
    }

    // -- incoming connections ------------------------------------------------

    /// A connection from `src` to our `port`, on a socket of `uid`.
    pub(crate) fn call(src: &str, protocol: Protocol, port: u16, uid: Option<u32>) -> Connection {
        let here = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let src = src.parse().unwrap();
        let mut conn = Connection::new(protocol, Direction::Inbound, src, 40_000, here, port);
        conn.uid = uid;
        conn
    }

    /// The same, refused with nobody asked. `program`: a rule can name it.
    pub(crate) fn unasked(process: Process, conn: Connection, program: bool) -> Refused {
        let key = match program {
            true => FlowKey::for_flow(&conn, &process).program,
            false => ProgramKey::of_port(&conn),
        };
        Refused::new(key, process, conn, pb::BlockedReason::NeverAsked, 0)
    }

    pub(crate) fn service(name: &str) -> Process {
        Process {
            service: Some(format!("{name}.service")),
            package: Some(format!("{name} 1-1")),
            cmdline: vec![name.into(), "--secret".into()],
            cwd: Some("/var/lib".into()),
            ..tool(0, 7)
        }
    }

    const LAN: &str = "192.168.1.20";
    const STRANGER: &str = "203.0.113.9";

    fn incoming_rule(action: Action, change: impl FnOnce(&mut RuleScope)) -> Rule {
        let mut scope = RuleScope {
            direction: Some(Direction::Inbound),
            ..RuleScope::any()
        };
        change(&mut scope);
        Rule::new("in", action, scope)
    }

    fn exes(seen: &[pb::BlockedProgram]) -> Vec<&str> {
        let mut exes: Vec<&str> = seen
            .iter()
            .map(|e| e.process.as_ref().unwrap().exe.as_str())
            .collect();
        exes.sort_unstable();
        exes
    }

    #[test]
    fn incoming_entries_take_no_room_from_the_others() {
        let list = BlockedPrograms::default();
        let none = engine(vec![]);
        let inbound = |seen: Vec<pb::BlockedProgram>| {
            let inbound = |e: &&pb::BlockedProgram| e.direction == pb::Direction::Inbound as i32;
            seen.iter().filter(inbound).count()
        };
        list.file(refused(tool(1000, 1), connection(1, 1)));
        let at = |mut conn: Connection, ms: i64| {
            conn.timestamp = chrono::DateTime::from_timestamp_millis(ms).unwrap();
            conn
        };
        for port in 1..=300 {
            let conn = call(STRANGER, Protocol::Tcp, port, Some(0));
            list.file(unasked(service("x"), at(conn, port.into()), false));
        }
        let all = list.list(Viewer::All, &none, true);
        assert_eq!(all.len(), MAX_INBOUND + 1);
        assert_eq!(MAX_INBOUND * 4, MAX_ENTRIES);
        assert_eq!(all[0].targets[0].port, 300, "the latest are kept");
        // A user with many programs does not push the services out.
        for name in 0..100 {
            let conn = call(LAN, Protocol::Tcp, 8000, Some(1000));
            let conn = at(conn, 1000 + name as i64);
            list.file(unasked(tool(1000, name), conn, true));
        }
        let mine = list.list(Viewer::Uid(1000), &none, true);
        assert_eq!(inbound(mine), MAX_INBOUND);
        let services = list.list(Viewer::Uid(1001), &none, true).len();
        assert!((MAX_INBOUND / 2 - 1..=MAX_INBOUND / 2 + 1).contains(&services));
        // Outgoing ones fill their own room, and leave these alone.
        for uid in 0..4 {
            for name in 0..MAX_ENTRIES_PER_UID {
                list.file(refused(tool(uid, name), connection(1, 1)));
            }
        }
        let all = list.list(Viewer::All, &none, true);
        assert_eq!(all.len(), MAX_INBOUND + MAX_ENTRIES);
        assert_eq!(inbound(all), MAX_INBOUND);
        assert_eq!(list.count(Viewer::All, &none), MAX_ENTRIES);
    }

    #[test]
    fn a_person_sees_their_programs_and_the_services_and_nothing_of_others() {
        use pb::ListenerOwner::{None as Nobody, OtherUser, Self_, System};
        let list = BlockedPrograms::default();
        let none = engine(vec![]);
        let port = |port, uid| call(LAN, Protocol::Tcp, port, uid);
        let nobody = |uid| Process {
            uid,
            ..Process::unknown(0)
        };
        list.file(refused(tool(1000, 9), connection(1, 1)));
        list.file(unasked(tool(1000, 1), port(8001, Some(1000)), true));
        list.file(unasked(tool(1001, 2), port(8002, Some(1001)), true));
        // A socket several programs of the other user hold, and one whose
        // program could not be told.
        list.file(unasked(tool(1001, 3), port(8003, Some(1001)), false));
        list.file(unasked(nobody(Some(1001)), port(8004, Some(1001)), false));
        list.file(unasked(service("smbd"), port(445, Some(0)), false));
        list.file(unasked(nobody(Some(0)), port(51820, Some(0)), false));
        list.file(unasked(nobody(None), port(9999, None), false));

        let owners = |viewer| {
            let mut seen: Vec<_> = list
                .list(viewer, &none, true)
                .into_iter()
                .filter(|e| e.direction == pb::Direction::Inbound as i32)
                .map(|e| (e.targets[0].port, e.owner()))
                .collect();
            seen.sort_unstable_by_key(|(port, _)| *port);
            seen
        };
        let of_the_system = [(445, System), (9999, Nobody), (51820, Nobody)];
        assert_eq!(
            owners(Viewer::Uid(1000)),
            [
                of_the_system[0],
                (8001, Self_),
                of_the_system[1],
                of_the_system[2]
            ]
        );
        assert_eq!(owners(Viewer::Uid(1002)), of_the_system);
        let others = owners(Viewer::All);
        assert_eq!(others.len(), 7);
        assert_eq!(
            others[1..5],
            [8001, 8002, 8003, 8004].map(|p| (p, OtherUser))
        );

        // A service by name and program, without what only root may read.
        let seen = list.list(Viewer::Uid(1000), &none, true);
        let smbd = seen.iter().find(|e| e.targets[0].port == 445).unwrap();
        let shown = pb::ProcessInfo {
            exe: "/home/u/bin/7".into(),
            uid: Some(0),
            service: "smbd.service".into(),
            package: "smbd 1-1".into(),
            ..Default::default()
        };
        assert_eq!(smbd.process, Some(shown));
        assert!(smbd.cannot_allow_program && smbd.cannot_block_program);
        let mine = seen.iter().find(|e| e.owner() == Self_).unwrap();
        assert_eq!(mine.process.as_ref().unwrap().pid, 77);
        let root = list.list(Viewer::All, &none, true);
        let smbd = root.iter().find(|e| e.targets[0].port == 445).unwrap();
        assert_eq!(smbd.process.as_ref().unwrap().cmdline, ["smbd", "--secret"]);

        // A client that does not ask for them is sent none, and none counts.
        let old = list.list(Viewer::All, &none, false);
        assert_eq!(exes(&old), ["/home/u/bin/9"]);
        assert_eq!(list.count(Viewer::All, &none), 1);
        // Another person's entry cannot be settled either.
        let theirs = root.iter().find(|e| e.targets[0].port == 8003).unwrap();
        let id = theirs.id.parse().unwrap();
        assert!(list.settle(id, Viewer::Uid(1000), &none).is_err());
        assert!(list.settle(id, Viewer::Uid(1001), &none).is_ok());
    }

    /// Over 64 MiB where its user can change it: only a rule about the port
    /// can let anybody reach it, and the click must open the port on screen.
    #[test]
    fn a_program_that_cannot_be_allowed_has_an_entry_for_each_port() {
        let list = BlockedPrograms::default();
        let none = engine(vec![]);
        let game = |pid| Process {
            pid,
            sha256: None,
            ..tool(1000, 1)
        };
        let to = |port| call(STRANGER, Protocol::Tcp, port, Some(1000));
        let first = unasked(game(1), to(7777), true);
        assert!(first.covers(&to(7777)) && !first.covers(&to(7778)));
        list.file(first);
        list.file(unasked(game(1), to(7778), true));
        // Started again.
        list.file(unasked(game(2), to(7777), true));
        let seen = list.list(Viewer::Uid(1000), &none, true);
        assert_eq!(seen.len(), 2);
        for entry in &seen {
            assert!(entry.cannot_allow_program && !entry.cannot_block_program);
            assert_eq!(entry.targets.len(), 1);
            let taken = list.settle(entry.id.parse().unwrap(), Viewer::All, &none);
            let taken = taken.unwrap();
            assert_eq!(u32::from(taken.port().1), entry.targets[0].port);
            let refused = if taken.port().1 == 7777 { 2 } else { 1 };
            assert_eq!(entry.refused, refused);
        }
        assert_eq!(list.list(Viewer::Uid(1000), &none, true).len(), 2);
    }

    #[test]
    fn a_rule_about_the_port_settles_its_entry_beside_one_about_a_program() {
        let list = BlockedPrograms::default();
        let unknown = call(LAN, Protocol::Udp, 51820, None);
        list.file(unasked(Process::unknown(0), unknown, false));
        let block = incoming_rule(Action::Deny, |scope| {
            scope.exe_path = Some("/usr/bin/x".into());
            scope.uid = Some(1000);
        });
        let open = incoming_rule(Action::Allow, |scope| scope.dst_port = Some(51820));
        let blocked_only = engine(vec![block.clone()]);
        assert_eq!(list.list(Viewer::All, &blocked_only, true).len(), 1);
        let settled = engine(vec![block, open]);
        assert!(list.list(Viewer::All, &settled, true).is_empty());
    }

    #[test]
    fn what_probably_needs_the_user_is_counted() {
        use pb::BlockedReason::{ForNow, NeverAsked, OutsideRule};
        let count = |src, protocol, port, reason, rules| {
            let list = BlockedPrograms::default();
            let mut report = unasked(service("x"), call(src, protocol, port, Some(0)), false);
            report.reason = reason;
            list.file(report);
            let engine = engine(rules);
            let counted = list.count_inbound(Viewer::Uid(1000), &engine, &(32768..=60999));
            let shown = list.list(Viewer::Uid(1000), &engine, true)[0].reason();
            assert_eq!(list.count(Viewer::All, &engine), 0);
            (counted, shown)
        };
        let (tcp, udp) = (Protocol::Tcp, Protocol::Udp);
        assert_eq!(count(STRANGER, tcp, 445, NeverAsked, vec![]).0, 1);
        assert_eq!(count(STRANGER, tcp, 40_000, NeverAsked, vec![]).0, 1);
        assert_eq!(count(LAN, udp, 40_000, NeverAsked, vec![]).0, 0, "a call");
        assert_eq!(count(LAN, udp, 5353, NeverAsked, vec![]).0, 1);
        assert_eq!(count(STRANGER, tcp, 8000, ForNow, vec![]).0, 1);
        for (src, counted) in [
            (STRANGER, 0),
            ("2001:db8::1", 0),
            (LAN, 1),
            ("10.1.2.3", 1),
            ("fd00::1", 1),
            ("fe80::1", 1),
            ("100.64.0.1", 1),
            ("100.128.0.1", 0),
        ] {
            let seen = count(src, tcp, 8000, OutsideRule, vec![]);
            assert_eq!(seen, (counted, OutsideRule), "{src}");
        }
        // "Local network" for a service is a rule about its port. Strangers
        // who still knock need nobody, whatever the worker called them.
        let local = || {
            incoming_rule(Action::Allow, |scope| {
                scope.protocol = Some(Protocol::Tcp);
                scope.dst_port = Some(445);
                scope.src_net = Some(cfc_core::SrcNet::Local);
            })
        };
        let seen = count(STRANGER, tcp, 445, NeverAsked, vec![local()]);
        assert_eq!(seen, (0, OutsideRule));
        let elsewhere = count(STRANGER, tcp, 139, NeverAsked, vec![local()]);
        assert_eq!(elsewhere, (1, NeverAsked));
    }

    #[test]
    fn an_unknown_process_is_never_reported() {
        let (sink, mut reports) = BlockedSink::channel();
        sink.push(refused(Process::unknown(1), connection(1, 1)));
        assert!(reports.try_recv().is_err());
        sink.push(refused(tool(1000, 1), connection(1, 1)));
        assert!(reports.try_recv().is_ok());
    }
}
