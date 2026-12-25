//! One question per program: which flows share a prompt, what waits behind
//! it, and how it ends.
//!
//! These are the types the packet worker ([`crate::nfqueue`]) and the prompt
//! router ([`crate::prompts`]) both speak. The worker decides who joins a
//! question and holds the packets; the router shows it and hears the answer.

use crate::confinement::DYNAMIC_UIDS;
use crate::local_net::FIRST_PERSON;
use cfc_core::{Action, Connection, Direction, Process, Protocol, Verdict, VerdictSource};
use cfc_proto::v1 as pb;
use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use std::borrow::Cow;
use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

/// A flow's protocol, local address and port, remote address and port.
pub(crate) type SocketTuple = (Protocol, IpAddr, u16, IpAddr, u16);

pub(crate) fn socket_tuple(conn: &Connection) -> SocketTuple {
    (
        conn.protocol,
        conn.src_ip,
        conn.src_port,
        conn.dst_ip,
        conn.dst_port,
    )
}

/// Who a question is about. Flows with the same key wait behind the same
/// prompt, and share a quiet period and an entry in the blocked list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProgramKey {
    /// A program that may connect out is not one that may be reached. It also
    /// says which packet worker holds what waits.
    pub direction: Direction,
    pub uid: Option<u32>,
    pub origin: Origin,
}

impl ProgramKey {
    /// The key of what a refused incoming connection reached when only a rule
    /// about its port could let it in. The same for every service, so a port
    /// has one entry in the blocked list. What belongs to a person keeps its
    /// uid: nobody else is told about it.
    pub fn of_port(conn: &Connection) -> Self {
        Self {
            direction: Direction::Inbound,
            uid: conn.uid.filter(|uid| is_person(*uid)),
            origin: Origin::Port {
                protocol: conn.protocol,
                port: conn.dst_port,
            },
        }
    }

    /// The key of the program's quiet period. For incoming connections it has
    /// neither the digest nor the process: a program built again or started
    /// again is still the one the user has answered about.
    pub fn quiet_key(&self) -> Cow<'_, Self> {
        match &self.origin {
            Origin::Image { path, .. } | Origin::Process { path, .. }
                if self.direction == Direction::Inbound =>
            {
                Cow::Owned(Self {
                    origin: Origin::Image {
                        path: path.clone(),
                        sha256: None,
                    },
                    ..*self
                })
            }
            _ => Cow::Borrowed(self),
        }
    }
}

/// Whether `uid` is a person's: neither a system service, nor one systemd
/// made up for a service, nor nobody. Only a person is asked about incoming
/// connections.
pub fn is_person(uid: u32) -> bool {
    const NOBODY: u32 = 65534;
    uid >= FIRST_PERSON && !DYNAMIC_UIDS.contains(&uid) && uid != NOBODY
}

/// How well the program is known, best first.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Origin {
    /// One executable image, whatever process runs it. `sha256` is `None`
    /// only for a confirmed root-sealed path.
    Image {
        path: PathBuf,
        sha256: Option<String>,
    },
    /// One process whose image has no usable identity: over 64 MiB on a path
    /// its user can rewrite, in another mount namespace, or changing all the
    /// time. A standing Allow cannot be stored for it.
    Process {
        path: PathBuf,
        pid: u32,
        started_at: DateTime<Utc>,
    },
    /// The process is not known, so the destination stands in for it.
    Unknown {
        dst_ip: IpAddr,
        dst_port: u16,
        protocol: Protocol,
    },
    /// One of our ports. For the blocked list only, never asked about: see
    /// [`ProgramKey::of_port`].
    Port { protocol: Protocol, port: u16 },
}

/// What "this connection only" covers.
///
/// For a known process: that process (its start time tells it from a reused
/// pid) to that destination. The source port is left out, so retransmits and
/// parallel connections of one process are answered together. A second
/// process of the same image shares the question but not this key: the prompt
/// showed one process, and the user never saw the other. For an unknown
/// process, and for every incoming connection: that exact 5-tuple. One address
/// can stand for many people.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub program: ProgramKey,
    process: Option<(u32, DateTime<Utc>)>,
    source: Option<(IpAddr, u16)>,
    dst_ip: IpAddr,
    dst_port: u16,
    protocol: Protocol,
}

impl FlowKey {
    pub fn for_flow(conn: &Connection, proc: &Process) -> Self {
        // A pid without its start time cannot be told from a reused one.
        let process = proc
            .started_at
            .filter(|_| proc.exe_is_known())
            .map(|started_at| (proc.pid, started_at));
        let origin = match process {
            Some(_) if is_known_image(proc) => Origin::Image {
                path: proc.exe.clone(),
                sha256: proc.sha256.clone(),
            },
            Some((pid, started_at)) => Origin::Process {
                path: proc.exe.clone(),
                pid,
                started_at,
            },
            None => Origin::Unknown {
                dst_ip: conn.dst_ip,
                dst_port: conn.dst_port,
                protocol: conn.protocol,
            },
        };
        Self {
            program: ProgramKey {
                direction: conn.direction,
                uid: proc.uid,
                origin,
            },
            source: (process.is_none() || conn.direction == Direction::Inbound)
                .then_some((conn.src_ip, conn.src_port)),
            process,
            dst_ip: conn.dst_ip,
            dst_port: conn.dst_port,
            protocol: conn.protocol,
        }
    }
}

/// Whether the process's executable names one image.
///
/// With a digest, always. Images over 64 MiB (Chromium, Electron, VS Code)
/// have none. A root-sealed one (on a mount no user made) still names one
/// file only root can change, which is why a standing Allow for it is
/// path-only, but only when the path is confirmed to name the mapped file
/// here: a process in another mount namespace can report a host path that
/// names a different file in its own. The test is the prompt binding's
/// (`prompts::compute_binding`), so the two agree on which paths identify an
/// image.
fn is_known_image(proc: &Process) -> bool {
    proc.uid.is_some()
        && (proc.sha256.is_some()
            || proc.exe_confirmed
                && cfc_core::exe_path::is_root_sealed_image(&proc.exe).unwrap_or(false))
}

/// Where a flow was going, for display. For an inbound flow, who called and on
/// which of our ports.
#[derive(Debug, Clone)]
pub struct Target {
    pub(crate) ip: IpAddr,
    pub(crate) port: u16,
    pub(crate) protocol: Protocol,
    host: Option<String>,
    host_verified: bool,
    peer_is_local: bool,
    peer_is_guest: bool,
}

/// How many recent destinations a question or a blocked program lists.
pub const MAX_TARGETS: usize = 5;

impl Target {
    pub fn of(conn: &Connection) -> Self {
        let inbound = conn.direction == Direction::Inbound;
        Self {
            ip: if inbound { conn.src_ip } else { conn.dst_ip },
            port: conn.dst_port,
            protocol: conn.protocol,
            // Inbound it is a name for this machine.
            host: conn.dst_host.clone().filter(|_| !inbound),
            host_verified: conn.dst_host_verified && !inbound,
            peer_is_local: conn.src_local,
            peer_is_guest: conn.src_guest,
        }
    }

    fn same_place(&self, other: &Self) -> bool {
        (self.ip, self.port, self.protocol) == (other.ip, other.port, other.protocol)
    }

    /// Puts `self` at the front of `recent`, once, keeping [`MAX_TARGETS`].
    pub fn remember(self, recent: &mut VecDeque<Self>) {
        recent.retain(|t| !t.same_place(&self));
        recent.push_front(self);
        recent.truncate(MAX_TARGETS);
    }

    pub fn to_pb(&self) -> pb::PromptTarget {
        pb::PromptTarget {
            ip: self.ip.to_string(),
            port: self.port.into(),
            protocol: crate::convert::protocol_to_pb(self.protocol) as i32,
            host: self.host.clone().unwrap_or_default(),
            host_verified: self.host_verified,
            peer_is_local: self.peer_is_local,
            peer_is_guest: self.peer_is_guest,
        }
    }
}

/// Distinct processes counted per question. A loop that starts one process
/// per connection must not grow the set without end.
const MAX_PROCESSES: usize = 256;
/// Distinct command lines kept per question, and how much of each.
const MAX_COMMAND_LINES: usize = 5;
const MAX_COMMAND_LINE_CHARS: usize = 512;

/// What has joined a question so far.
///
/// The worker writes it under a short lock and the router reads it when it
/// next publishes. Going through the bounded new-question channel instead
/// would let one busy program's joining connections fill it, and another
/// program's first question would then be refused.
#[derive(Debug)]
pub struct Waiting {
    state: Mutex<WaitingState>,
    changed: tokio::sync::Notify,
}

#[derive(Debug)]
struct WaitingState {
    connections: u32,
    shown: Target,
    others: VecDeque<Target>,
    processes: HashSet<(u32, Option<DateTime<Utc>>)>,
    command_lines: Vec<String>,
    last_joined_unix_ms: i64,
    /// Something joined since the router last read this.
    dirty: bool,
}

impl WaitingState {
    fn note_process(&mut self, proc: &Process) {
        if self.processes.len() >= MAX_PROCESSES
            || !self.processes.insert((proc.pid, proc.started_at))
            || self.command_lines.len() >= MAX_COMMAND_LINES
            || proc.cmdline.is_empty()
        {
            return;
        }
        let mut line = proc.cmdline.join(" ");
        if let Some((cut, _)) = line.char_indices().nth(MAX_COMMAND_LINE_CHARS) {
            line.truncate(cut);
        }
        if !self.command_lines.contains(&line) {
            self.command_lines.push(line);
        }
    }
}

impl Waiting {
    /// A question opened by this flow, which is the one it shows.
    fn new(conn: &Connection, proc: &Process) -> Self {
        let mut state = WaitingState {
            connections: 1,
            shown: Target::of(conn),
            others: VecDeque::new(),
            processes: HashSet::new(),
            command_lines: Vec::new(),
            last_joined_unix_ms: conn.timestamp.timestamp_millis(),
            dirty: false,
        };
        state.note_process(proc);
        Self {
            state: Mutex::new(state),
            changed: tokio::sync::Notify::new(),
        }
    }

    /// One more distinct connection asked, held or refused past a cap.
    pub fn join(&self, conn: &Connection, proc: &Process) {
        {
            let mut state = self.state.lock();
            state.connections = state.connections.saturating_add(1);
            state.last_joined_unix_ms = state
                .last_joined_unix_ms
                .max(conn.timestamp.timestamp_millis());
            let target = Target::of(conn);
            if !target.same_place(&state.shown) {
                target.remember(&mut state.others);
            }
            state.note_process(proc);
            state.dirty = true;
        }
        self.changed.notify_one();
    }

    /// Writes the current numbers into `event`. Returns whether anything
    /// joined since the last call.
    pub fn publish_into(&self, event: &mut pb::PromptEvent) -> bool {
        let mut state = self.state.lock();
        event.waiting_connections = state.connections;
        event.other_targets = state.others.iter().map(Target::to_pb).collect();
        event.process_count = state.processes.len() as u32;
        event.command_lines = state.command_lines.clone();
        event.last_joined_unix_ms = state.last_joined_unix_ms;
        std::mem::take(&mut state.dirty)
    }

    /// Resolves once something joined, or after [`Self::wake`]. For one
    /// waiter: the router's task for this question.
    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    /// Wakes the router's task so it notices the question is over.
    pub fn wake(&self) {
        self.changed.notify_one();
    }
}

/// A request from the NFQUEUE worker to the prompt router asking for a
/// user verdict on a program.
pub struct PromptRequest {
    /// Worker-allocated id; the router echoes it back in [`RouterMessage`].
    pub prompt_id: u64,
    pub program: ProgramKey,
    /// The flow the prompt shows.
    pub connection: Connection,
    pub process: Process,
    /// A rule that may apply but cannot be decided, because the process
    /// identity is incomplete. See [`crate::decision::Decision::NeedsPrompt`].
    pub undecided: Option<uuid::Uuid>,
    /// Shared with the worker, which adds to it while the question waits.
    pub waiting: Arc<Waiting>,
}

impl PromptRequest {
    /// The question `process` raises by opening `connection`.
    pub fn new(
        prompt_id: u64,
        connection: Connection,
        process: Process,
        undecided: Option<uuid::Uuid>,
    ) -> Self {
        let program = FlowKey::for_flow(&connection, &process).program;
        Self::about(program, prompt_id, connection, process, undecided)
    }

    /// [`Self::new`] for a program the caller already identified. The worker
    /// must not judge the file twice: it could have changed in between, and
    /// the router would then know the question under another key.
    pub(crate) fn about(
        program: ProgramKey,
        prompt_id: u64,
        connection: Connection,
        process: Process,
        undecided: Option<uuid::Uuid>,
    ) -> Self {
        Self {
            prompt_id,
            program,
            waiting: Arc::new(Waiting::new(&connection, &process)),
            connection,
            process,
            undecided,
        }
    }
}

/// How a question ends, or moves on. In every case a rule that refuses a
/// waiting packet when it is released wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptOutcome {
    /// Answers the shown flow and keeps the question, with everything else
    /// still waiting, until one of the others follows. For an answer whose
    /// rule waits on a password.
    AnswerShown(Verdict),
    /// The shown flow gets the verdict. The rules judge every other packet,
    /// and what no rule decides becomes a new question.
    ReleaseShown(Verdict),
    /// A rule was stored: the rules judge every packet. Shown packets no rule
    /// decides get `shown`, if set. Other undecided ones become a new
    /// question.
    Rejudge { shown: Option<Verdict> },
    /// Every packet no rule allows is refused. `quiet` also starts the quiet
    /// period of "block for now".
    RefuseAll { verdict: Verdict, quiet: bool },
    /// Nobody answered in time.
    TimedOut(Verdict),
    /// Nobody could be asked.
    NoUi(Verdict),
}

impl PromptOutcome {
    /// Whether the worker is done with the question after this.
    pub fn closes(&self) -> bool {
        !matches!(self, Self::AnswerShown(_))
    }

    /// The same end for incoming connections, which only a rule or the user's
    /// own click lets in: any other Allow becomes a refusal. The packet worker
    /// applies this whatever the router has chosen.
    pub fn closed(self) -> Self {
        let close = |verdict: Verdict| match verdict.source {
            VerdictSource::DefaultPolicy if verdict.action == Action::Allow => {
                Verdict::from_policy(Action::Deny)
            }
            _ => verdict,
        };
        match self {
            Self::AnswerShown(v) => Self::AnswerShown(close(v)),
            Self::ReleaseShown(v) => Self::ReleaseShown(close(v)),
            Self::Rejudge { shown } => Self::Rejudge {
                shown: shown.map(close),
            },
            Self::RefuseAll { verdict, quiet } => Self::RefuseAll {
                verdict: close(verdict),
                quiet,
            },
            Self::TimedOut(v) => Self::TimedOut(close(v)),
            Self::NoUi(v) => Self::NoUi(close(v)),
        }
    }
}

/// What the router tells the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouterMessage {
    Outcome {
        prompt_id: u64,
        outcome: PromptOutcome,
    },
    /// Somebody answered a question about this program after it timed out.
    /// Ask again at its next connection, unless it is blocked for now.
    /// Authorizes nothing.
    AnsweredLate(ProgramKey),
    /// A rule about this program was stored: its quiet period ends, whatever
    /// started it.
    LiftQuiet(ProgramKey),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn conn(last_octet: u8, src_port: u16) -> Connection {
        Connection::new(
            Protocol::Tcp,
            Direction::Outbound,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            src_port,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, last_octet)),
            443,
        )
    }

    fn python(pid: u32, script: &str) -> Process {
        Process {
            uid: Some(1000),
            exe: "/usr/bin/python3".into(),
            sha256: Some("aa".repeat(32)),
            started_at: DateTime::from_timestamp(1_700_000_000, 0),
            cmdline: vec!["python3".into(), script.into()],
            ..Process::unknown(pid)
        }
    }

    #[test]
    fn a_question_counts_connections_processes_and_recent_targets() {
        let shown = python(1, "pip");
        let req = PromptRequest::new(1, conn(1, 1), shown.clone(), None);
        let mut event = pb::PromptEvent::default();
        assert!(!req.waiting.publish_into(&mut event), "nothing joined yet");
        assert_eq!(event.waiting_connections, 1);
        assert_eq!(event.process_count, 1);
        assert!(event.other_targets.is_empty());

        // The shown destination again, then eight others, one of them twice.
        req.waiting.join(&conn(1, 2), &shown);
        for octet in 2..=9 {
            req.waiting.join(&conn(octet, 3), &python(2, "x.py"));
        }
        req.waiting.join(&conn(7, 4), &shown);
        assert!(req.waiting.publish_into(&mut event));
        assert!(!req.waiting.publish_into(&mut event), "read once");
        assert_eq!(event.waiting_connections, 11);
        let targets: Vec<&str> = event.other_targets.iter().map(|t| t.ip.as_str()).collect();
        assert_eq!(
            targets,
            ["1.1.1.7", "1.1.1.9", "1.1.1.8", "1.1.1.6", "1.1.1.5"]
        );
        assert_eq!(event.process_count, 2);
        assert_eq!(event.command_lines, ["python3 pip", "python3 x.py"]);
    }

    #[test]
    fn a_target_of_an_inbound_flow_is_the_caller_and_our_port() {
        let mut call = Connection {
            direction: Direction::Inbound,
            src_local: true,
            ..conn(1, 40_000)
        }
        .with_host_verified("me.example", true);
        call.src_guest = true;
        let target = Target::of(&call).to_pb();
        assert_eq!((target.ip.as_str(), target.port), ("10.0.0.1", 443));
        assert_eq!((target.host.as_str(), target.host_verified), ("", false));
        assert!(target.peer_is_local && target.peer_is_guest);
    }

    #[test]
    fn both_directions_of_a_program_are_two_questions() {
        let out = conn(1, 40_000);
        let call = Connection {
            direction: Direction::Inbound,
            ..out.clone()
        };
        let python = python(1, "http.server");
        let key = |conn: &Connection| FlowKey::for_flow(conn, &python);
        assert_ne!(key(&out).program, key(&call).program);

        // "This connection" is one connection when somebody calls us.
        let again = conn(1, 40_001);
        let called_again = Connection {
            direction: Direction::Inbound,
            ..again.clone()
        };
        assert_eq!(key(&out), key(&again));
        assert_ne!(key(&call), key(&called_again));
        assert_eq!(key(&call).program, key(&called_again).program);
    }

    #[test]
    fn a_program_built_again_keeps_its_quiet_period_only_inbound() {
        let digest = |direction, sha: &str| {
            let conn = Connection {
                direction,
                ..conn(1, 1)
            };
            let process = Process {
                sha256: Some(sha.repeat(32)),
                ..python(1, "x.py")
            };
            FlowKey::for_flow(&conn, &process).program
        };
        let inbound = |sha| digest(Direction::Inbound, sha);
        assert_ne!(inbound("aa"), inbound("bb"));
        assert_eq!(inbound("aa").quiet_key(), inbound("bb").quiet_key());
        let outbound = digest(Direction::Outbound, "aa");
        assert_eq!(*outbound.quiet_key(), outbound);

        // One with a process of its own, and the same path elsewhere.
        let path = PathBuf::from("/usr/bin/python3");
        let process = ProgramKey {
            origin: Origin::Process {
                path: path.clone(),
                pid: 9,
                started_at: DateTime::UNIX_EPOCH,
            },
            ..inbound("aa")
        };
        assert_eq!(process.quiet_key(), inbound("aa").quiet_key());
        let other_user = ProgramKey {
            uid: Some(1001),
            ..inbound("aa")
        };
        assert_ne!(other_user.quiet_key(), inbound("aa").quiet_key());
    }

    #[test]
    fn services_and_nobody_are_no_person() {
        for uid in [1000, 1001, 60_000, 65_533, 65_535, 100_000] {
            assert_eq!(is_person(uid), !DYNAMIC_UIDS.contains(&uid), "{uid}");
        }
        assert!(is_person(1000) && is_person(100_000));
        for uid in [0, 33, 999, 61_184, 65_519, 65_534] {
            assert!(!is_person(uid), "{uid}");
        }
    }

    #[test]
    fn only_a_rule_or_a_click_lets_anybody_in() {
        use PromptOutcome::*;
        let policy = Verdict::from_policy(Action::Allow);
        let deny = Verdict::from_policy(Action::Deny);
        for (outcome, closed) in [
            (NoUi(policy), NoUi(deny)),
            (TimedOut(policy), TimedOut(deny)),
            (ReleaseShown(policy), ReleaseShown(deny)),
            (AnswerShown(policy), AnswerShown(deny)),
            (
                Rejudge {
                    shown: Some(policy),
                },
                Rejudge { shown: Some(deny) },
            ),
            (
                RefuseAll {
                    verdict: policy,
                    quiet: true,
                },
                RefuseAll {
                    verdict: deny,
                    quiet: true,
                },
            ),
        ] {
            assert_eq!(outcome.closed(), closed);
        }
        let click = Verdict {
            action: Action::Allow,
            source: VerdictSource::UserPrompt,
        };
        let rule = Verdict::from_rule(Action::Allow, uuid::Uuid::new_v4());
        let reject = Verdict::from_policy(Action::Reject);
        for verdict in [click, rule, reject] {
            assert_eq!(ReleaseShown(verdict).closed(), ReleaseShown(verdict));
        }
        assert_eq!(
            Rejudge { shown: None }.closed(),
            Rejudge { shown: None },
            "the rules decide"
        );
    }

    #[test]
    fn what_a_question_remembers_is_bounded() {
        let req = PromptRequest::new(1, conn(1, 1), python(1, &"é".repeat(2000)), None);
        for pid in 2..2000 {
            req.waiting
                .join(&conn(2, 1), &python(pid, &format!("{pid}.py")));
        }
        let mut event = pb::PromptEvent::default();
        req.waiting.publish_into(&mut event);
        assert_eq!(event.waiting_connections, 1999);
        assert_eq!(event.process_count as usize, MAX_PROCESSES);
        assert_eq!(event.command_lines.len(), MAX_COMMAND_LINES);
        assert_eq!(
            event.command_lines[0].chars().count(),
            MAX_COMMAND_LINE_CHARS
        );
    }
}
