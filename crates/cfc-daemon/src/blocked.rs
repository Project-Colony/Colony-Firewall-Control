//! Programs whose connections were refused although no rule decided them.
//!
//! A program that is quiet, whose question went unanswered, or that asked
//! while nobody was listening is refused without anything on screen. This
//! list is how the user finds it again and settles it with a rule. Memory
//! only, and only for programs that can be named: an unknown process has no
//! path to write a rule about, and a confined application answers to its
//! manifest, never to a prompt.

use crate::convert;
use crate::decision::{Decision, Engine};
use crate::prompts::{compute_binding, PromptBinding};
use crate::question::{Origin, ProgramKey, Target};
use cfc_core::{Connection, Process, VerdictSource};
use cfc_proto::v1 as pb;
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio::sync::mpsc;
use uuid::Uuid;

/// Programs listed at once, and one uid's share of them.
const MAX_ENTRIES: usize = 256;
const MAX_ENTRIES_PER_UID: usize = MAX_ENTRIES / 4;

/// Reports waiting for the list. The worker sends one per question that ends
/// refused (at most `nfqueue::MAX_PARKED_PROMPTS` at once) and one per packet
/// refused during a quiet period.
const SINK_DEPTH: usize = 1024;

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
        }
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
}

impl Entry {
    /// Whether only a refusal can be stored for this program.
    pub fn cannot_allow(&self) -> bool {
        matches!(self.program.origin, Origin::Process { .. }) || self.binding.cannot_allow()
    }

    /// Whether a rule decides the program's last connection now.
    pub fn is_decided(&self, engine: &Engine) -> bool {
        matches!(
            engine.peek(&self.connection, &self.process),
            Decision::Resolved(verdict) if matches!(verdict.source, VerdictSource::Rule(_))
        )
    }

    fn to_pb(&self, now_unix_ms: i64) -> pb::BlockedProgram {
        pb::BlockedProgram {
            id: self.id.to_string(),
            process: Some(convert::process_to_pb(&self.process)),
            direction: convert::direction_to_pb(self.connection.direction) as i32,
            refused: self.refused,
            first_unix_ms: self.first_unix_ms,
            last_unix_ms: self.last_unix_ms,
            targets: self.targets.iter().map(Target::to_pb).collect(),
            reason: self.reason as i32,
            quiet_until_unix_ms: if self.quiet_until_unix_ms > now_unix_ms {
                self.quiet_until_unix_ms
            } else {
                0
            },
            cannot_allow_program: self.cannot_allow(),
            path_sealed: self.binding.exe.is_some() && !self.binding.hash_expected,
            // For inbound entries, and there are none yet.
            owner: pb::ListenerOwner::Unspecified as i32,
            quiet_until_restart: false,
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
            Self::Uid(uid) => program.uid == Some(uid),
        }
    }
}

#[derive(Debug, Default)]
pub struct BlockedPrograms {
    entries: Mutex<HashMap<ProgramKey, Entry>>,
}

impl BlockedPrograms {
    /// Files one report. `binding` is what [`compute_binding`] said about the
    /// process, needed only for a program not listed yet.
    fn record(&self, refused: Refused, binding: Option<PromptBinding>) {
        let mut entries = self.entries.lock();
        let last_unix_ms = refused.connection.timestamp.timestamp_millis();
        if let Some(entry) = entries.get_mut(&refused.program) {
            for target in refused.targets.into_iter().rev() {
                target.remember(&mut entry.targets);
            }
            entry.process = refused.process;
            entry.connection = refused.connection;
            entry.refused = entry.refused.saturating_add(refused.count);
            entry.last_unix_ms = last_unix_ms;
            entry.reason = refused.reason;
            entry.quiet_until_unix_ms = refused.quiet_until_unix_ms;
            return;
        }
        make_room(&mut entries, refused.program.uid);
        // Without a judgment of the path, the strict one: bound to a digest.
        let binding = binding.unwrap_or_else(|| PromptBinding {
            exe: Some(refused.process.exe.clone()),
            hash_expected: true,
            sha256: refused.process.sha256.clone(),
        });
        entries.insert(
            refused.program.clone(),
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
            },
        );
    }

    fn knows(&self, program: &ProgramKey) -> bool {
        self.entries.lock().contains_key(program)
    }

    /// What `viewer` may see, last refused first. Drops every entry whose
    /// last connection a rule decides now.
    pub fn list(&self, viewer: Viewer, engine: &Engine) -> Vec<pb::BlockedProgram> {
        let now = chrono::Utc::now().timestamp_millis();
        let mut entries = self.entries.lock();
        drop_decided(&mut entries, engine);
        let mut seen: Vec<_> = entries
            .values()
            .filter(|e| viewer.may_see(&e.program))
            .map(|e| e.to_pb(now))
            .collect();
        seen.sort_by_key(|e| std::cmp::Reverse(e.last_unix_ms));
        seen
    }

    /// How many entries [`Self::list`] would return.
    pub fn count(&self, viewer: Viewer, engine: &Engine) -> usize {
        let mut entries = self.entries.lock();
        drop_decided(&mut entries, engine);
        entries
            .values()
            .filter(|e| viewer.may_see(&e.program))
            .count()
    }

    /// Takes the entry `id` out, to settle it. `None` when there is no such
    /// entry, a rule has decided it since it was listed, or `viewer` may not
    /// see it; the three are not told apart.
    pub fn take(&self, id: Uuid, viewer: Viewer, engine: &Engine) -> Option<Entry> {
        let mut entries = self.entries.lock();
        drop_decided(&mut entries, engine);
        let program = entries
            .values()
            .find(|e| e.id == id && viewer.may_see(&e.program))
            .map(|e| e.program.clone())?;
        entries.remove(&program)
    }

    /// Puts back an entry that could not be settled, under the id the client
    /// knows. What was refused meanwhile is added to it.
    pub fn put_back(&self, mut entry: Entry) {
        let mut entries = self.entries.lock();
        if let Some(newer) = entries.remove(&entry.program) {
            entry.refused = entry.refused.saturating_add(newer.refused);
            entry.process = newer.process;
            entry.connection = newer.connection;
            entry.targets = newer.targets;
            entry.last_unix_ms = newer.last_unix_ms;
            entry.reason = newer.reason;
            entry.quiet_until_unix_ms = newer.quiet_until_unix_ms;
        } else {
            make_room(&mut entries, entry.program.uid);
        }
        entries.insert(entry.program.clone(), entry);
    }

    /// Somebody answered a question about `program` after it timed out, so it
    /// is asked about at its next connection. "Block for now" stands.
    pub fn answered_late(&self, program: &ProgramKey) {
        if let Some(entry) = self.entries.lock().get_mut(program) {
            if entry.reason != pb::BlockedReason::ForNow {
                entry.quiet_until_unix_ms = 0;
            }
        }
    }
}

/// Makes room for one more program of `uid` by dropping the one refused
/// longest ago: of `uid` itself at its share, else, when the list is full, of
/// the uid that lists the most. Entries do not expire, so without the second
/// part a few uids could fill the list and hide everyone else's programs for
/// good. A program pushed out comes back at its next refusal.
fn make_room(entries: &mut HashMap<ProgramKey, Entry>, uid: Option<u32>) {
    let mut listed: HashMap<Option<u32>, usize> = HashMap::new();
    for key in entries.keys() {
        *listed.entry(key.uid).or_default() += 1;
    }
    let at_share = listed.get(&uid).is_some_and(|n| *n >= MAX_ENTRIES_PER_UID);
    if entries.len() < MAX_ENTRIES && !at_share {
        return;
    }
    let most = listed.values().max().copied();
    let oldest = entries
        .iter()
        .filter(|(k, _)| {
            if at_share {
                k.uid == uid
            } else {
                listed.get(&k.uid).copied() == most
            }
        })
        .min_by_key(|(_, e)| e.last_unix_ms)
        .map(|(k, _)| k.clone());
    if let Some(key) = oldest {
        entries.remove(&key);
    }
}

fn drop_decided(entries: &mut HashMap<ProgramKey, Entry>, engine: &Engine) {
    entries.retain(|_, entry| !entry.is_decided(engine));
}

/// Files the worker's reports. Judging a path reads the filesystem, which
/// belongs neither on the packet thread nor on an async worker.
pub async fn run(mut reports: mpsc::Receiver<Refused>, list: Arc<BlockedPrograms>) {
    while let Some(refused) = reports.recv().await {
        let binding = if list.knows(&refused.program) {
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
    use cfc_core::{Action, Direction, Protocol, Rule, RuleScope, RuleSet};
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
        let id = list.list(Viewer::All, &engine(vec![]))[0].id.clone();
        list.file(refused(tool(1000, 1), connection(6, 50)));
        let seen = list.list(Viewer::Uid(1000), &engine(vec![]));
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
        let theirs: Uuid = list.list(Viewer::Uid(1001), &none)[0].id.parse().unwrap();
        assert!(list.take(theirs, Viewer::Uid(1000), &none).is_none());
        assert!(list.take(Uuid::new_v4(), Viewer::All, &none).is_none());
        let entry = list
            .take(theirs, Viewer::Uid(1001), &none)
            .expect("its own");
        assert!(
            list.take(theirs, Viewer::All, &none).is_none(),
            "taken once"
        );

        // Refused again while it was being settled, then put back.
        list.file(refused(tool(1001, 1), connection(2, 9)));
        list.put_back(entry);
        let seen = list.list(Viewer::Uid(1001), &none);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].id, theirs.to_string());
        assert_eq!((seen[0].refused, seen[0].last_unix_ms), (2, 9));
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
        let listed = list.list(Viewer::All, &undecided);
        let decided = listed
            .iter()
            .find(|e| e.process.as_ref().unwrap().exe == "/home/u/bin/1")
            .unwrap();
        let id = decided.id.parse().unwrap();
        assert!(list.take(id, Viewer::All, &engine).is_none(), "a stale row");
        assert_eq!(list.count(Viewer::All, &engine), 1);
        assert_eq!(
            list.list(Viewer::All, &engine)[0]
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
            let entry = &list.list(Viewer::All, &none)[0];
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
        let mine = list.list(Viewer::Uid(0), &none);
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
        let sealed = list.list(Viewer::All, &engine(vec![]));
        let sealed: Vec<bool> = sealed.iter().map(|p| p.path_sealed).collect();
        assert_eq!(sealed, [true, false, false, false]);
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
