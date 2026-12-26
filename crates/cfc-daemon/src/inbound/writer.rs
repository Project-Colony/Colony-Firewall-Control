//! The one task that writes the inbound table, and the file the next boot
//! loads after the shipped one.
//!
//! Everything the task writes is a whole text (see [`super::text`]) made from
//! the rules of that moment. It writes when the inbound rules change, when a
//! queue is bound, after a policy reload, when an inbound packet shows up on
//! the first queue (somebody loaded the shipped file again), and when the
//! look it takes every minute finds something else than it would write.
//!
//! It leaves the kernel alone until [`Writer::queue_bound`] or
//! [`Writer::queue_failed`] says where inbound packets can go: a chain that
//! sends them to a queue nobody reads would shut the machine off.

use super::remembered::Remembered;
use super::sets::{Host, Port, Sets};
use super::table::{is_listed, Counters, State, Table, SETS};
use super::{inbound_queue, text, TABLE};
use crate::convert;
use crate::decision::Engine;
use crate::ipc::EventSink;
use crate::nft::Failed;
use cfc_core::{Direction, Rule};
use parking_lot::Mutex;
use std::collections::{BTreeSet, VecDeque};
use std::future::Future;
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

/// The short text for the first queue. `colony-firewall-nft-inbound.service`
/// loads it after the shipped file, so that a machine whose daemon cannot
/// start after a reboot still answers on the ports a rule opens by number.
pub(super) const OPEN_FILE: &str = "/var/lib/colony-firewall/inbound-open.nft";

/// How often the table and the file are compared with what they should be.
const LOOK_INTERVAL: Duration = Duration::from_secs(60);

/// When to look after a start besides, counted from it. The networks and the
/// servers come up one after the other then, and a table without them would
/// close SSH if the daemon died in its first minute. Not measured.
const FIRST_LOOKS: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(15)];

/// Changes that arrive together share a write. Each write also gives the
/// flood limits a fresh burst, so there must not be many.
const WRITES_PER_SECOND: usize = 4;

/// The pause after a write that a packet on the first queue asked for. A
/// table that cannot be written keeps sending them there.
const ARRIVAL_PAUSE: Duration = Duration::from_secs(5);

/// How long a change of the rules waits until what it closes is closed. It
/// holds up every other change, and an answer to a question about an outgoing
/// connection gives up after ten seconds. A healthy write takes milliseconds,
/// and up to a second when there were [`WRITES_PER_SECOND`] just before.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// What became of [`OPEN_FILE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileWrite {
    Written,
    /// Not written, and the old file stays: it opens nothing that must close.
    Kept(String),
    /// Not written, and there was none. Every port is closed after a start in
    /// which the daemon fails.
    Missing(String),
    /// Not written, and the old file opens a port that must close. It stays all
    /// the same: it is also all that keeps SSH open after a start in which the
    /// daemon fails.
    Stale(String),
}

/// What became of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelWrite {
    /// Nobody has said yet which queue is bound.
    Idle,
    /// Somebody holds a [`Paused`].
    Paused,
    /// The change is refused, because the file for it could not be written.
    NotTried,
    /// Inbound filtering is off, or the table is a local copy without the
    /// chain `judge`. There is nothing to write.
    NoChain,
    /// The long text is loaded.
    Full,
    /// The short text is loaded. Carries why the long one is not, empty when
    /// it was not tried: for the first queue there is only the short one.
    Short(String),
    /// The table is as it was before.
    Refused(String),
}

/// The result of one write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    pub file: FileWrite,
    pub kernel: KernelWrite,
}

impl Written {
    /// Of a write that a [`Paused`] keeps from happening.
    fn while_paused() -> Self {
        Self {
            file: FileWrite::Missing("nothing is written at the moment".into()),
            kernel: KernelWrite::Paused,
        }
    }
}

/// The inbound table, as last read from the kernel.
#[derive(Debug, Clone)]
pub struct Report {
    pub at: std::time::Instant,
    pub state: State,
    /// The queues that the chain `judge` sends to by itself; `None` stands for
    /// one that is not a plain number.
    pub judge: BTreeSet<Option<u16>>,
    /// Whether the table sends connections to the first queue, where only
    /// rules decide and nobody is asked.
    pub on_first_queue: bool,
    pub counters: Counters,
    /// Whether the kernel drops closed ports and floods by itself.
    pub kernel_filter: bool,
    /// What the stored rules keep open without the daemon.
    pub sets: Sets,
    /// See [`Sets::half_open`].
    pub half_open: BTreeSet<Port>,
}

/// A way to reach the task. Clones reach the same one.
#[derive(Debug, Clone)]
pub struct Writer {
    requests: mpsc::UnboundedSender<Request>,
    arrived: Arc<Notify>,
    last: Arc<Mutex<Option<Report>>>,
}

/// `None` in an answer: nothing had to be written.
type Reply = oneshot::Sender<Option<Written>>;

#[derive(Debug)]
enum Request {
    /// Whether the inbound queue is bound.
    Bound(bool),
    Write(Option<Reply>),
    /// These rules are about to replace the ones of the engine.
    Close(Vec<Rule>, Reply),
    /// They did, or they will not.
    Settled,
    Look(oneshot::Sender<Report>),
    Pause(oneshot::Sender<Result<Paused, String>>),
    Resume,
    Stop(oneshot::Sender<()>),
}

/// Starts the task for a daemon whose first queue is `first_queue`, and
/// attaches it to `engine`. The task ends with [`Writer::stop`], or with a
/// panic, which must end the daemon: nothing else repairs the table.
pub fn spawn(engine: &Engine, first_queue: u16, events: EventSink) -> tokio::task::JoinHandle<()> {
    spawn_with(engine, first_queue, events, Tools::of_this_computer())
}

fn spawn_with(
    engine: &Engine,
    first_queue: u16,
    events: EventSink,
    tools: Tools,
) -> tokio::task::JoinHandle<()> {
    let (requests, incoming) = mpsc::unbounded_channel();
    let writer = Writer {
        requests,
        arrived: Arc::new(Notify::new()),
        last: Arc::new(Mutex::new(None)),
    };
    engine.attach_inbound_writer(writer.clone());
    let kernel = Kernel {
        tools,
        engine: engine.clone(),
        events,
        first_queue,
        queue: None,
        pending: None,
        written_for: None,
        remembered: None,
        filed: None,
        loaded: None,
        kernel_filter: false,
        open_excess: None,
        said: None,
    };
    tokio::spawn(run(kernel, incoming, writer))
}

impl Writer {
    /// The inbound queue is bound and in copy mode: the kernel may send new
    /// connections to it.
    pub fn queue_bound(&self) {
        self.send(Request::Bound(true));
    }

    /// The inbound queue could not be bound. A table wired by an earlier run
    /// still sends to it, SSH included, so everything goes back to the first.
    pub fn queue_failed(&self) {
        self.send(Request::Bound(false));
    }

    /// A new inbound connection arrived on the first queue, while the
    /// inbound queue is bound. Cheap, for the packet thread: call it for
    /// each such packet.
    pub fn arrived_on_first_queue(&self) {
        self.arrived.notify_one();
    }

    /// Writes everything again, soon. For a policy reload: the answer for
    /// closed ports is in the text.
    pub fn rewrite(&self) {
        self.send(Request::Write(None));
    }

    /// Writes everything again and says how it went. `None` when the task is
    /// gone.
    pub async fn write(&self) -> Option<Written> {
        let (reply, answer) = oneshot::channel();
        self.send(Request::Write(Some(reply)));
        answer.await.ok().flatten()
    }

    /// Reads the table now, and has it repaired if it is not what it should
    /// be. `None` when the task is gone.
    pub async fn look(&self) -> Option<Report> {
        let (reply, answer) = oneshot::channel();
        self.send(Request::Look(reply));
        answer.await.ok()
    }

    /// Sets the file for the next boot aside and writes nothing more, for whoever
    /// loads the shipped file and wants to read back what it says. Otherwise
    /// the unit loads the file on top of it, or the first packet on the first
    /// queue has the table rewritten, and a queue number that does not fit
    /// the daemon stays hidden.
    ///
    /// Do not change a rule while holding the result: a change that closes a
    /// port is refused meanwhile.
    pub async fn pause(&self) -> Result<Paused, String> {
        let (reply, answer) = oneshot::channel();
        self.send(Request::Pause(reply));
        answer
            .await
            .map_err(|_| "the task that writes the kernel rules is gone".to_string())?
    }

    /// What the last look found; there is one every minute.
    pub fn last_report(&self) -> Option<Report> {
        self.last.lock().clone()
    }

    /// Sends new connections back to the first queue and ends the task: an
    /// older daemon installed next reads no other. Writes nothing when no
    /// queue was ever announced.
    pub async fn stop(&self) {
        let (reply, stopped) = oneshot::channel();
        self.send(Request::Stop(reply));
        let _ = stopped.await;
    }

    /// Closes in the file and in the kernel what `rules` closes, before they
    /// are stored. `Ok(None)` when they close nothing. Blocks for
    /// [`CLOSE_TIMEOUT`] at most, so it is for a thread that may. The error
    /// says why the change must not be made.
    pub(crate) fn close(&self, rules: Vec<Rule>) -> Result<Option<Closing<'_>>, String> {
        let gone = || "the task that writes the kernel rules is gone".to_string();
        let (reply, answer) = oneshot::channel();
        self.send(Request::Close(rules, reply));
        let Some(answer) = wait(answer, CLOSE_TIMEOUT) else {
            // The task gets to it later, and then goes by the engine's rules.
            self.send(Request::Settled);
            return Err(format!(
                "the kernel did not take the inbound rules within {} seconds; another program \
                 may be holding the nftables lock",
                CLOSE_TIMEOUT.as_secs()
            ));
        };
        let Some(written) = answer.map_err(|_| gone())? else {
            return Ok(None);
        };
        // From here on, leaving in any way tells the task to go by the
        // engine's rules again.
        let closing = Closing { writer: self };
        match (written.kernel, written.file) {
            (KernelWrite::NotTried, FileWrite::Stale(error) | FileWrite::Missing(error)) => Err(
                format!("{OPEN_FILE}, which the next start loads, could not be written: {error}"),
            ),
            (KernelWrite::Refused(error), _) => {
                Err(format!("the kernel refused the inbound rules: {error}"))
            }
            (KernelWrite::Paused, _) => Err(
                "somebody is switching on the filtering of incoming connections at this moment; \
                 try again when that is done"
                    .into(),
            ),
            _ => Ok(Some(closing)),
        }
    }

    /// An error means that the task is gone, and with it the daemon soon.
    fn send(&self, request: Request) {
        let _ = self.requests.send(request);
    }
}

/// Waits for the task on a blocking thread of the runtime, and not for ever.
pub(crate) fn wait<T>(answer: impl Future<Output = T>, limit: Duration) -> Option<T> {
    let waiting = async { tokio::time::timeout(limit, answer).await };
    tokio::runtime::Handle::current().block_on(waiting).ok()
}

/// A change that the kernel applies already and the rules do not yet.
///
/// Dropping it, whether the change was stored or given up, writes the text
/// for the rules of the engine. After a stored change that is the second
/// write, and it is needed: between the first and the store the daemon still
/// accepted with the old rules, and a UDP stream it let in then would stay in
/// for 30 seconds.
pub(crate) struct Closing<'a> {
    writer: &'a Writer,
}

impl Closing<'_> {
    /// Gives the change up and waits until everything is as before. The error
    /// says what is not. Blocks like [`Writer::close`].
    pub(crate) fn undo(self) -> Result<(), String> {
        let writer = self.writer;
        drop(self);
        let (reply, answer) = oneshot::channel();
        writer.send(Request::Write(Some(reply)));
        let written = wait(answer, CLOSE_TIMEOUT).and_then(Result::ok).flatten();
        let written = written.ok_or("what it had closed already may stay closed for now")?;
        if let KernelWrite::Refused(error) = written.kernel {
            return Err(format!("what it closes stays closed for now: {error}"));
        }
        match written.file {
            FileWrite::Written => Ok(()),
            FileWrite::Kept(error) | FileWrite::Missing(error) | FileWrite::Stale(error) => {
                Err(format!(
                    "{OPEN_FILE} could not be put back ({error}), so what it closes is closed \
                     after a start in which the daemon fails"
                ))
            }
        }
    }
}

impl Drop for Closing<'_> {
    fn drop(&mut self) {
        self.writer.send(Request::Settled);
    }
}

/// While it lives, neither the table nor the file is written. Dropping it
/// writes both again, soon.
#[must_use]
#[derive(Debug)]
pub struct Paused {
    writer: Writer,
}

impl Paused {
    /// Ends the pause, writes both and says how it went.
    pub async fn write(self) -> Option<Written> {
        let writer = self.writer.clone();
        drop(self);
        writer.write().await
    }
}

impl Drop for Paused {
    fn drop(&mut self) {
        self.writer.send(Request::Resume);
    }
}

async fn run(mut kernel: Kernel, mut requests: mpsc::UnboundedReceiver<Request>, writer: Writer) {
    let jobs = start_thread();
    let mut changes = kernel.engine.changes();
    let started = Instant::now();
    let mut first_looks = kernel.tools.first_looks.clone().into_iter();
    let mut next_look = started;
    let mut recent = VecDeque::with_capacity(WRITES_PER_SECOND);
    let mut next_arrival = Instant::now();
    // The file belongs to the rules this daemon starts with.
    let mut must_write = true;
    let mut paused = false;
    let mut waiting: Vec<Reply> = Vec::new();
    loop {
        let next_write = match recent.front() {
            Some(oldest) if recent.len() == WRITES_PER_SECOND => *oldest + Duration::from_secs(1),
            _ => Instant::now(),
        };
        let mut look_now = false;
        let mut asked_by = None;
        tokio::select! {
            request = requests.recv() => match request {
                None => return,
                Some(Request::Bound(bound)) => {
                    let first = kernel.first_queue;
                    kernel.queue = Some(if bound { inbound_queue(first) } else { first });
                    must_write = true;
                }
                Some(Request::Write(reply)) => {
                    waiting.extend(reply);
                    must_write = true;
                }
                Some(Request::Close(rules, reply)) => {
                    let closes;
                    (kernel, closes) = on_the_thread(&jobs, kernel, move |kernel| {
                        let closes = kernel.is_closed_by(&rules);
                        kernel.pending = (closes && !paused).then_some(rules);
                        closes
                    })
                    .await;
                    if !closes {
                        let _ = reply.send(None);
                    } else if paused {
                        let _ = reply.send(Some(Written::while_paused()));
                    } else {
                        waiting.push(reply);
                        must_write = true;
                    }
                }
                Some(Request::Settled) => {
                    kernel.pending = None;
                    must_write = true;
                }
                Some(Request::Look(reply)) => {
                    asked_by = Some(reply);
                    look_now = true;
                }
                Some(Request::Pause(reply)) => {
                    let is_aside;
                    (kernel, is_aside) = on_the_thread(&jobs, kernel, |kernel| {
                        let file = &kernel.tools.file;
                        match std::fs::rename(file, aside(file)) {
                            Err(e) if e.kind() != ErrorKind::NotFound => {
                                Err(format!("{} could not be set aside: {e}", file.display()))
                            }
                            _ => Ok(()),
                        }
                    })
                    .await;
                    paused = is_aside.is_ok();
                    // Whoever waits for a write holds the rules locked.
                    if paused {
                        for reply in waiting.drain(..) {
                            let _ = reply.send(Some(Written::while_paused()));
                        }
                    }
                    // Made here: when nobody waits for the answer any more,
                    // it is dropped, and that resumes.
                    let _ = reply.send(is_aside.map(|()| Paused {
                        writer: writer.clone(),
                    }));
                }
                Some(Request::Resume) => {
                    paused = false;
                    must_write = true;
                }
                Some(Request::Stop(reply)) => {
                    let _ = on_the_thread(&jobs, kernel, Kernel::stop).await;
                    let _ = reply.send(());
                    return;
                }
            },
            _ = changes.changed() => {
                must_write |= kernel.written_for.as_ref() != Some(&inbound_part(&kernel.rules()));
            }
            // A packet that arrives meanwhile is remembered.
            () = async {
                tokio::time::sleep_until(next_arrival).await;
                writer.arrived.notified().await;
            }, if kernel.has_inbound_queue() => {
                next_arrival = Instant::now() + ARRIVAL_PAUSE;
                must_write = true;
            }
            () = tokio::time::sleep_until(next_look) => {
                next_look = match first_looks.next() {
                    Some(after) => started + after,
                    None => Instant::now() + kernel.tools.look_every,
                };
                look_now = true;
            }
            () = tokio::time::sleep_until(next_write), if must_write && !paused => {
                must_write = false;
                let written;
                (kernel, written) = on_the_thread(&jobs, kernel, Kernel::write).await;
                // Its end, not its start: after a write that was held up, the
                // fifth would reach the kernel right behind it.
                if recent.len() == WRITES_PER_SECOND {
                    recent.pop_front();
                }
                recent.push_back(Instant::now());
                for reply in waiting.drain(..) {
                    let _ = reply.send(Some(written.clone()));
                }
            }
        }
        if look_now {
            let (report, differs);
            (kernel, (report, differs)) = on_the_thread(&jobs, kernel, Kernel::look).await;
            must_write |= differs;
            let before = writer.last.lock().replace(report.clone());
            if let State::Unknown(why) = &report.state {
                if before.is_none_or(|before| before.state != report.state) {
                    warn!("what happens to incoming connections is not known: {why}");
                }
            }
            if let Some(reply) = asked_by {
                let _ = reply.send(report);
            }
        }
    }
}

/// A piece of work for the thread of the task.
type Job = Box<dyn FnOnce() + Send>;

/// The thread that does the work of the task, one piece after the other. The
/// same for as long as the daemon runs: the computer may have none left when the
/// next piece comes. Not the blocking pool: rule changes wait there for this very
/// task, and enough of them would leave it no thread.
fn start_thread() -> std::sync::mpsc::Sender<Job> {
    let (jobs, incoming) = std::sync::mpsc::channel::<Job>();
    std::thread::Builder::new()
        .name("cfc-inbound".into())
        .spawn(move || incoming.into_iter().for_each(|job| job()))
        .expect("starting the thread for the inbound rules");
    jobs
}

/// Has the thread behind `jobs` do `work`, and hands `kernel` back. A panic
/// ends the task.
async fn on_the_thread<T: Send + 'static>(
    jobs: &std::sync::mpsc::Sender<Job>,
    mut kernel: Kernel,
    work: impl FnOnce(&mut Kernel) -> T + Send + 'static,
) -> (Kernel, T) {
    let (done, result) = oneshot::channel();
    let job = move || {
        let answer = work(&mut kernel);
        let _ = done.send((kernel, answer));
    };
    // The thread is there: the panic that ends it ends the task as well.
    let _ = jobs.send(Box::new(job));
    result.await.expect("writing the inbound rules panicked")
}

/// What the task uses of the computer. Tests bring their own.
struct Tools {
    nft: Box<Nft>,
    host: Box<dyn Fn() -> Host + Send>,
    file: PathBuf,
    first_looks: Vec<Duration>,
    look_every: Duration,
}

/// Runs one nft command: its arguments, and what it reads from its input.
type Nft = dyn Fn(&[&str], &str) -> Result<String, Failed> + Send;

impl Tools {
    fn of_this_computer() -> Self {
        Self {
            nft: Box::new(crate::nft::run),
            host: Box::new(this_host),
            file: OPEN_FILE.into(),
            first_looks: FIRST_LOOKS.to_vec(),
            look_every: LOOK_INTERVAL,
        }
    }
}

fn this_host() -> Host {
    // Without it no port counts as root's, and more refusals close ports.
    let unprivileged_from =
        std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .unwrap_or(0);
    let sockets = crate::sock_diag::listeners()
        .inspect_err(|e| debug!("cannot list the sockets for the inbound rules: {e}"))
        .ok();
    Host {
        networks: crate::local_net::networks(),
        shared: crate::local_net::shared_networks(),
        sockets,
        unprivileged_from,
        // The default of the kernel.
        ephemeral: crate::local_net::port_setting()
            .map_or((32768, 60999), |ports| (*ports.start(), *ports.end())),
        ..Host::default()
    }
}

/// The rules the table is made from, without what does not change it: a hit
/// count moves with every packet.
fn inbound_part(rules: &[Rule]) -> Vec<Rule> {
    let inbound = |r: &&Rule| r.scope.direction == Some(Direction::Inbound);
    let mut rules: Vec<Rule> = rules.iter().filter(inbound).cloned().collect();
    for rule in &mut rules {
        rule.hit_count = 0;
    }
    rules
}

/// Whether two rule sets differ in what they say about inbound connections.
pub(crate) fn changes_inbound(before: &[Rule], after: &[Rule]) -> bool {
    inbound_part(before) != inbound_part(after)
}

/// What the task knows. Moves to its thread and back for each piece of work.
struct Kernel {
    tools: Tools,
    engine: Engine,
    events: EventSink,
    first_queue: u16,
    /// Where new connections can go. `None` until somebody says it.
    queue: Option<u16>,
    /// The rules of a change that is not stored yet. While there are any,
    /// everything written is made from them: a look in between must not open
    /// again what the change closes.
    pending: Option<Vec<Rule>>,
    /// The [`inbound_part`] of the rules last written.
    written_for: Option<Vec<Rule>>,
    /// For the file. `None` until the file of the last run is read.
    remembered: Option<Remembered>,
    /// The [`inbound_part`] of the rules in the file, when that is known.
    filed: Option<Vec<Rule>>,
    /// What the table opens, as far as this task wrote it.
    loaded: Option<Sets>,
    kernel_filter: bool,
    /// The counter of that name at the last look.
    open_excess: Option<u64>,
    /// The last result that was logged.
    said: Option<Written>,
}

/// The answer to "what does the table look like".
enum Found {
    Table(Table),
    Missing,
    Unknown(String),
}

impl Kernel {
    fn rules(&self) -> Vec<Rule> {
        self.pending
            .clone()
            .unwrap_or_else(|| self.engine.snapshot().rules)
    }

    fn has_inbound_queue(&self) -> bool {
        self.queue == Some(inbound_queue(self.first_queue))
    }

    /// The computer as the table has to know it. A VPN that has gone down can
    /// come back while the daemon does not run, and nobody corrects the table
    /// then: what it had a part of stays [`Host::shared`].
    fn host(&mut self, rules: &[Rule]) -> Host {
        let now = (self.tools.host)();
        let shared = self.at_the_next_boot(rules, &now).shared;
        Host { shared, ..now }
    }

    /// Whether `rules` would close something that is open now, by the rules
    /// of the engine, in the table or in the file.
    fn is_closed_by(&mut self, rules: &[Rule]) -> bool {
        let stand = self.engine.snapshot().rules;
        let host = self.host(&stand);
        let later = self.at_the_next_boot(&stand, &host);
        let next = Sets::of(rules, &host, now_unix_ms());
        closes(&stand, rules, &host)
            || closes(&stand, rules, &later)
            || self.loaded.as_ref().is_some_and(|open| open.closes(&next))
            || self
                .filed
                .as_ref()
                .is_some_and(|filed| closes(filed, rules, &later))
    }

    /// Writes the file, then the table. Neither for a change that closes a port
    /// and whose file cannot be written: that one is refused.
    fn write(&mut self) -> Written {
        let rules = self.rules();
        let host = self.host(&rules);
        let sets = Sets::of(&rules, &host, now_unix_ms());
        let file = self.write_file(&rules, &host);
        if self.pending.is_some() && matches!(file, FileWrite::Stale(_) | FileWrite::Missing(_)) {
            return Written {
                file,
                kernel: KernelWrite::NotTried,
            };
        }
        let written = Written {
            file,
            kernel: self.write_table(&sets, &host),
        };
        self.written_for = Some(inbound_part(&rules));
        self.say(&written);
        written
    }

    /// The computer as the file has to know it, now that it looks like `host`.
    fn at_the_next_boot(&mut self, rules: &[Rule], host: &Host) -> Host {
        let file = &self.tools.file;
        // The second when the daemon was killed during a pause.
        let last_run = || {
            let text = std::fs::read_to_string(file);
            text.or_else(|_| std::fs::read_to_string(aside(file)))
                .unwrap_or_default()
        };
        let remembered = self
            .remembered
            .get_or_insert_with(|| Remembered::read(&last_run()));
        remembered.update(host, rules);
        remembered.complete(host)
    }

    /// The file for these rules, once [`Self::at_the_next_boot`] has said what
    /// `host` is.
    fn file_text(&self, rules: &[Rule], host: &Host) -> String {
        let sets = Sets::of(rules, host, now_unix_ms());
        let remembered = self.remembered.as_ref().map(Remembered::to_text);
        text::short(self.first_queue, &sets) + &remembered.unwrap_or_default()
    }

    /// Whether `file`, which an earlier run left, is what `rules` give on the
    /// computer as it was then.
    fn is_made_from(&self, file: &str, rules: &[Rule], host: &Host) -> bool {
        let then = Remembered::read(file);
        let host = Host {
            sockets: Some(Vec::new()),
            ..then.complete(host)
        };
        let sets = Sets::of(rules, &host, now_unix_ms());
        file == text::short(self.first_queue, &sets) + &then.to_text()
    }

    /// Never without a file on the way, and never less than the old one when
    /// the new one cannot be written.
    fn write_file(&mut self, rules: &[Rule], host: &Host) -> FileWrite {
        let path = self.tools.file.clone();
        let before = aside(&path);
        let host = self.at_the_next_boot(rules, host);
        let text = self.file_text(rules, &host);
        let holds = |path: &Path| std::fs::read_to_string(path).is_ok_and(|held| held == text);
        if !holds(&path) {
            // After a change that was given up, or a pause. It takes no room.
            let is_back = holds(&before) && std::fs::rename(&before, &path).is_ok();
            if self.pending.is_some() && !is_back {
                let _ = std::fs::remove_file(&before);
                // Without it a change that is given up needs room again.
                let _ = std::fs::hard_link(&path, &before);
            }
            let replaced = match is_back {
                true => sync_folder(&path),
                false => replace_file(&path, &text),
            };
            if let Err(error) = replaced {
                let error = why(&error);
                if !path.exists() {
                    let _ = std::fs::rename(&before, &path);
                }
                let Ok(old) = std::fs::read_to_string(&path) else {
                    return FileWrite::Missing(error);
                };
                // Only the rules can say that the old file opens too much. A
                // network that is not there any more must not refuse a change.
                let may_stay = match &self.filed {
                    Some(filed) => !closes(filed, rules, &host),
                    None => self.is_made_from(&old, rules, &host),
                };
                return if may_stay {
                    FileWrite::Kept(error)
                } else {
                    FileWrite::Stale(error)
                };
            }
        }
        if self.pending.is_none() {
            let _ = std::fs::remove_file(&before);
        }
        self.filed = Some(inbound_part(rules));
        FileWrite::Written
    }

    fn write_table(&mut self, sets: &Sets, host: &Host) -> KernelWrite {
        let Some(queue) = self.queue else {
            return KernelWrite::Idle;
        };
        let mut why = String::new();
        if self.has_inbound_queue() {
            // Until the text is in force, packets pass the old chain, and the
            // UDP caller it adds then stays in the set that the text empties: a
            // stream went on for 30 seconds after its rule was gone. There is
            // nothing to empty before the first text.
            let emptied = self.nft(&["flush", "chain", "inet", TABLE, "seen"], "");
            if let Err(hung @ Failed::Run(_)) = emptied {
                self.kernel_filter = false;
                return KernelWrite::Refused(first_line(hung));
            }
            let unmatched = self.engine.inbound_default();
            match self.load(&text::full(queue, sets, unmatched, host.ephemeral)) {
                Ok(()) => {
                    self.kernel_filter = true;
                    self.loaded = Some(sets.clone());
                    return KernelWrite::Full;
                }
                // Whatever kept nft from ending keeps it from ending again.
                Err(hung @ Failed::Run(_)) => {
                    self.kernel_filter = false;
                    return KernelWrite::Refused(first_line(hung));
                }
                Err(refusal) => {
                    if self.has_no_chain(&refusal) {
                        return KernelWrite::NoChain;
                    }
                    why = first_line(refusal);
                }
            }
        }
        self.kernel_filter = false;
        match self.load(&text::short(queue, sets)) {
            Ok(()) => {
                self.loaded = Some(sets.clone());
                KernelWrite::Short(why)
            }
            Err(refusal) if self.has_no_chain(&refusal) => KernelWrite::NoChain,
            Err(refusal) => KernelWrite::Refused(first_line(refusal)),
        }
    }

    /// Gives one text to nft.
    fn load(&self, text: &str) -> Result<(), Failed> {
        self.nft(&["-f", "-"], text)
    }

    /// Has nft change something. A child that died of a signal has done
    /// nothing: `systemctl kill` signals the children of the daemon too.
    fn nft(&self, args: &[&str], text: &str) -> Result<(), Failed> {
        let run = || (self.tools.nft)(args, text).map(drop);
        match run() {
            Err(Failed::Nft { status, .. }) if status.signal().is_some() => run(),
            done => done,
        }
    }

    /// Whether nft refused a text because there is no chain to write to. Asked
    /// from the kernel: a missing module reads the same in the refusal.
    fn has_no_chain(&mut self, refusal: &Failed) -> bool {
        let answered = matches!(refusal, Failed::Nft { status, .. } if status.code().is_some());
        let none = answered
            && match self.read_table() {
                Found::Table(table) => !table.has_judge(),
                Found::Missing => true,
                Found::Unknown(_) => false,
            };
        if none {
            self.loaded = None;
        }
        none
    }

    fn read_table(&self) -> Found {
        let error = match (self.tools.nft)(&["-j", "-t", "list", "table", "inet", TABLE], "") {
            Ok(json) => match Table::parse(&json) {
                Ok(table) => return Found::Table(table),
                Err(error) => format!("{error:#}"),
            },
            Err(hung @ Failed::Run(_)) => return Found::Unknown(first_line(hung)),
            Err(refusal) => first_line(refusal),
        };
        // nft exits with 1 whatever went wrong. The list of tables is what
        // tells a table that is not there.
        let listed = (self.tools.nft)(&["-j", "-t", "list", "tables"], "")
            .map_err(first_line)
            .and_then(|json| is_listed(&json).map_err(|e| format!("{e:#}")));
        match listed {
            Ok(false) => Found::Missing,
            Ok(true) => Found::Unknown(error),
            Err(error) => Found::Unknown(error),
        }
    }

    fn read_sets(&self) -> anyhow::Result<Sets> {
        let mut sets = Sets::default();
        for name in SETS {
            let json = (self.tools.nft)(&["-j", "list", "set", "inet", TABLE, name], "")
                .map_err(|e| e.into_error("nft list set"))?;
            sets.read(&json)?;
        }
        Ok(sets)
    }

    /// Reads the table, and tells whether it or the file must be written.
    fn look(&mut self) -> (Report, bool) {
        let rules = self.rules();
        let host = self.host(&rules);
        let sets = Sets::of(&rules, &host, now_unix_ms());
        let later = self.at_the_next_boot(&rules, &host);
        let file = std::fs::read_to_string(&self.tools.file);
        let mut differs = !file.is_ok_and(|file| file == self.file_text(&rules, &later));
        let mut report = Report {
            at: std::time::Instant::now(),
            state: State::Off,
            judge: BTreeSet::new(),
            on_first_queue: false,
            counters: Counters::default(),
            kernel_filter: self.kernel_filter,
            half_open: sets.half_open(&rules, &host, now_unix_ms()),
            sets,
        };
        match self.read_table() {
            Found::Table(table) => {
                let mut bound = vec![self.first_queue];
                bound.extend(self.queue);
                report.state = table.state(&bound);
                report.judge = table.queues("judge");
                report.on_first_queue = report.state == State::On
                    && table.state(&[inbound_queue(self.first_queue)]) != State::On;
                report.counters = table.counters;
                differs |= self.is_wrong(&table, &report.sets);
                self.count_excess(table.counters.open_excess);
            }
            Found::Missing => {}
            Found::Unknown(error) => report.state = State::Unknown(error),
        }
        (report, differs)
    }

    /// Whether the table holds something else than [`Self::write`] would
    /// write, or could hold more.
    fn is_wrong(&self, table: &Table, sets: &Sets) -> bool {
        let Some(queue) = self.queue.filter(|_| table.has_judge()) else {
            return false;
        };
        let to_the_queue = |chain| table.queues(chain) == BTreeSet::from([Some(queue)]);
        let long = self.has_inbound_queue();
        long && !self.kernel_filter
            || !to_the_queue("judge")
            || long && !to_the_queue("ask")
            || !self.read_sets().is_ok_and(|loaded| loaded == *sets)
    }

    /// Somebody who floods the machine from his own address could otherwise
    /// log in without leaving a trace.
    fn count_excess(&mut self, packets: u64) {
        let more = grown(self.open_excess.replace(packets), packets);
        if more > 0 {
            warn!(
                "{more} packets accepted without being recorded: more arrived on a port that a \
                 rule opens by number than the daemon can judge"
            );
            self.events.push(convert::event_row_of_unrecorded(more));
        }
    }

    /// One text for the first queue, and no other work after it. The file as
    /// well: a [`Paused`] has set it aside, and the next boot needs it. When the
    /// computer shuts down, sshd and the network have stopped by now, and the
    /// file stays as it is.
    fn stop(&mut self) {
        let rules = self.rules();
        let host = self.host(&rules);
        self.write_file(&rules, &host);
        if self.queue.is_none() {
            return;
        }
        let sets = Sets::of(&rules, &host, now_unix_ms());
        match self.load(&text::short(self.first_queue, &sets)) {
            Ok(()) => debug!("new inbound connections go to the first queue again"),
            // Inbound filtering is off.
            Err(refusal) if refusal.is_no_such_object() => {}
            Err(refusal) => warn!(
                "new inbound connections keep going to a queue that nobody reads until the \
                 daemon starts again: {}",
                first_line(refusal)
            ),
        }
    }

    /// Logs a result when it is not the one before.
    fn say(&mut self, written: &Written) {
        let before = self.said.replace(written.clone());
        if before.as_ref() == Some(written) {
            return;
        }
        let path = self.tools.file.display();
        match &written.file {
            FileWrite::Written => {}
            FileWrite::Kept(error) => warn!("{path} could not be brought up to date: {error}"),
            FileWrite::Missing(error) => error!(
                "{path} could not be written: {error}. Until it is, every port, SSH included, \
                 stays closed after a start in which the daemon fails"
            ),
            FileWrite::Stale(error) => error!(
                "{path} could not be replaced: {error}. Until it is, a start in which the daemon \
                 fails opens ports that a rule closes now"
            ),
        }
        match &written.kernel {
            KernelWrite::Idle
            | KernelWrite::Paused
            | KernelWrite::NotTried
            | KernelWrite::NoChain => {}
            KernelWrite::Full => info!("the kernel filters inbound connections by itself first"),
            KernelWrite::Short(why) if why.is_empty() => {
                info!("inbound connections go to the first queue");
            }
            KernelWrite::Short(why) => warn!(
                "the kernel refused the inbound filter, so closed ports and floods reach the \
                 daemon: {why}"
            ),
            KernelWrite::Refused(error) => {
                error!("the kernel refused the inbound rules, which stay as they were: {error}");
            }
        }
    }
}

/// Whether `next` closes something that `rules` open on the same computer.
fn closes(rules: &[Rule], next: &[Rule], host: &Host) -> bool {
    let now = now_unix_ms();
    Sets::of(rules, host, now).closes(&Sets::of(next, host, now))
}

/// By how much a counter of the kernel grew. Nothing at the first look, which
/// may find what an earlier daemon has reported, and nothing when it went
/// down: the table was loaded anew.
fn grown(before: Option<u64>, now: u64) -> u64 {
    now.saturating_sub(before.unwrap_or(now))
}

fn now_unix_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Why a file could not be written, for whoever has to do something about it.
fn why(error: &std::io::Error) -> String {
    match error.kind() {
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => "the disk is full".into(),
        _ => error.to_string(),
    }
}

/// The reason for a refusal. nft goes on with the text it refused.
pub(super) fn first_line(failed: Failed) -> String {
    let message = format!("{:#}", failed.into_error("nft"));
    message.lines().next().unwrap_or_default().to_string()
}

/// Where the file for the next boot of before waits: during a [`Paused`], and
/// until a change that closes a port is stored.
fn aside(path: &Path) -> PathBuf {
    with_ending(path, ".before")
}

fn with_ending(path: &Path, ending: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(ending);
    name.into()
}

/// Puts `text` in `path` so that a power cut leaves the old file or the new
/// one, whole.
pub(super) fn replace_file(path: &Path, text: &str) -> std::io::Result<()> {
    let temporary = with_ending(path, ".tmp");
    // Left by a daemon that was killed in the middle.
    let _ = std::fs::remove_file(&temporary);
    let write = || {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        sync_folder(path)
    };
    write().inspect_err(|_| {
        let _ = std::fs::remove_file(&temporary);
    })
}

pub(super) fn delete_file(path: &Path) -> std::io::Result<()> {
    // Without the folder there is no file either.
    for step in [std::fs::remove_file(path), sync_folder(path)] {
        match step {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            done => done?,
        }
    }
    Ok(())
}

fn sync_folder(path: &Path) -> std::io::Result<()> {
    let folder = path.parent().unwrap_or(Path::new("/"));
    std::fs::File::open(folder)?.sync_all()
}

#[cfg(test)]
pub(crate) mod tests;
