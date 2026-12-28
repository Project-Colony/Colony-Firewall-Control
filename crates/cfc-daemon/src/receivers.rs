//! Who receives an inbound connection: every program that holds the socket
//! the packet is for.
//!
//! The kernel names the socket in a few microseconds
//! ([`crate::sock_diag::receiver`]). Finding who holds it takes a pass over
//! the descriptors of every process, tens of milliseconds, so one helper
//! thread does that and publishes the answer by socket cookie. The packet
//! worker keeps the packet meanwhile and looks again on its beat.
//!
//! `crate::ssh_ports` reads a [`Scan`] directly.
//!
//! What this cannot see: a listener kept only in the queue of an AF_UNIX
//! socket, in an io_uring file table or in a descriptor table that one thread
//! has for itself (`unshare(CLONE_FILES)`) shows on no descriptor of a
//! process. A socket of an ordinary user without a holder is therefore
//! [`Why::Hidden`], never "no program", and so is one whose holder's first
//! thread has exited. When an allowed program holds the socket as well, the
//! hidden one receives connections under its rule: only the user who runs
//! both can arrange that. A program that is handed the socket after a pass is
//! not noticed before the next one.

use crate::process_resolve::{status_ids, Holder, Running};
use crate::sock_diag::{self, LocalSocket, SockInfo};
use cfc_core::Process;
use parking_lot::{Condvar, Mutex};
use std::cell::OnceCell;
use std::collections::{hash_map::Entry, BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::{CString, OsStr};
use std::fs;
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirEntryExt as _, MetadataExt as _};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tracing::{debug, warn};

// None of the limits below comes from a measurement. Each one refuses the
// connection when it is too small.

/// How long an answer stays good. Until then only the holders it names are
/// looked at again.
const ENTRY_TTL: Duration = Duration::from_secs(10);

/// The same for an answer that only says the pass did not get far enough.
/// The next one may, once whoever filled it is known to be slow.
const INCOMPLETE_TTL: Duration = Duration::from_secs(1);

/// Least time between the starts of two passes, and between two checks of
/// the holders of the known sockets.
const PASS_GAP: Duration = Duration::from_millis(250);

/// How long one pass spends on one user: his processes, and the names of the
/// programs asked about. Each has his own, so that a user with a million
/// descriptors only hides his own sockets.
const UID_BUDGET: Duration = Duration::from_secs(2);

/// How long one pass spends on everybody, the lists of sockets and of
/// processes included. One user can own processes under 65536 subordinate
/// uids, and a held packet waits for [`TWO_PASSES`].
const PASS_BUDGET: Duration = Duration::from_millis(2250);

/// How long the end of a pass takes to name the programs of the sockets that
/// could not be answered for on the way, then to renew known answers.
const DESCRIBE_BUDGET: Duration = Duration::from_millis(250);

/// The longest an answer takes when other users fill the passes: the end of
/// the one that runs already, and the next. Whoever waits for less refuses
/// connections to a program because of somebody else's.
pub(crate) const TWO_PASSES: Duration = PASS_BUDGET
    .saturating_add(DESCRIBE_BUDGET)
    .saturating_mul(2);

/// How long one check of the known holders takes. What does not fit has to
/// be searched for again.
const CHECK_BUDGET: Duration = Duration::from_millis(100);

/// A pass that takes longer than this waits for something that may never
/// answer: every step of it has a much shorter limit.
const STUCK: Duration = Duration::from_secs(5);

/// Most processes and most distinct images one socket may have.
const MAX_HOLDERS: usize = 1000;
const MAX_IMAGES: usize = 8;

/// Most processes the packet thread looks at before it releases a packet:
/// 6 ms of its time on a busy desktop.
const MAX_RECHECKED: usize = 256;

/// Most answers kept for the sockets of one user: as many as the packet
/// worker holds packets for.
const MAX_KNOWN: usize = 128;

/// How long the walk of the cgroup tree may take. Units sit near its root,
/// but a user can nest cgroups of his own below his.
const UNITS_BUDGET: Duration = Duration::from_millis(250);

/// How often the helper asks again a kernel that did not answer sock_diag.
const DIAG_RETRY: Duration = Duration::from_secs(10);

/// Added to the time an image needs to settle, as in the packet worker.
const SETTLE_MARGIN: Duration = Duration::from_millis(10);

/// A systemd unit, from the cgroup a socket was created in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    pub name: String,
    /// A unit of the system manager. Anyone can name a unit of his own
    /// manager, or one inside a container, `sshd.service`.
    pub system: bool,
}

/// Who holds a socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Who {
    /// These programs, one process of each. Their uid is that of the
    /// process: rules and questions go by [`Receiver::uid`]. A program whose
    /// image could not be told is in the list too, with an unknown `exe`.
    Programs(Vec<Process>),
    /// The service manager alone, for a service it has not started.
    Manager(Process),
    /// No process: a socket the kernel opened for itself (WireGuard, NFS).
    Kernel,
    /// It could not be established, so no rule about a program can allow it.
    Unidentified(Why),
}

/// Why the holders of a socket are not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The socket was closed before the pass.
    Gone,
    /// A process of the socket's own user was unreadable or not read in full.
    Incomplete,
    /// More processes or images than one answer may name.
    TooMany,
    /// An ordinary user's socket that no process shows.
    Hidden,
    /// A program whose file is on a network or FUSE filesystem. To read it
    /// can take for ever, and the search with it, for everybody.
    Remote,
    /// The kernel did not list the sockets or the processes.
    Failed,
}

/// The answer for one socket.
#[derive(Debug)]
pub struct Receiver {
    /// The socket's uid.
    pub uid: u32,
    /// The unit the socket was created in, for display.
    pub unit: Option<Unit>,
    pub who: Who,
    /// Only the processes of the socket's own user have been read. A program
    /// of somebody else may hold it too, a service that has given up root for
    /// example, so this may refuse a connection and never let one in.
    pub partial: bool,
    /// The sockets the kernel may choose among for this one.
    cookies: Vec<u64>,
    holders: Vec<Holder>,
    /// When its pass started, when it was found, and until when it is good.
    started: Instant,
    made: Instant,
    until: Instant,
    /// A packet asked for it since the last pass.
    used: AtomicBool,
}

impl Receiver {
    /// The answer of a pass that started at `at`.
    fn new(at: Instant, uid: u32, unit: Option<Unit>, who: Who) -> Self {
        let made = Instant::now();
        let until = match who {
            // From now: such a pass can take longer than this.
            Who::Unidentified(Why::Incomplete | Why::Failed) => made + INCOMPLETE_TTL,
            _ => at + ENTRY_TTL,
        };
        Self {
            uid,
            unit,
            who,
            partial: false,
            cookies: Vec::new(),
            holders: Vec::new(),
            started: at,
            made,
            until,
            used: AtomicBool::new(false),
        }
    }

    fn unidentified(at: Instant, uid: u32, why: Why) -> Self {
        Self::new(at, uid, None, Who::Unidentified(why))
    }

    /// An answer about the sockets `cookies`, as a pass would publish it.
    #[cfg(test)]
    pub(crate) fn for_test(uid: u32, cookies: &[u64], who: Who, holders: Vec<Holder>) -> Self {
        Self {
            cookies: cookies.to_vec(),
            holders,
            ..Self::new(Instant::now(), uid, None, who)
        }
    }

    /// The programs behind the socket as the rules see them, at least one.
    /// They have the uid of the socket and not their own: it is the socket
    /// that receives, and a service may have changed user since it opened it.
    pub fn programs(&self) -> Vec<Process> {
        let mut programs = match &self.who {
            Who::Programs(programs) => programs.clone(),
            Who::Manager(manager) => vec![manager.clone()],
            Who::Kernel | Who::Unidentified(_) => Vec::new(),
        };
        if programs.is_empty() {
            programs.push(Process::unknown(0));
        }
        // A person's unit is their whole session, or has a name they chose.
        let service = self.unit.as_ref().filter(|unit| unit.system);
        for program in &mut programs {
            program.uid = Some(self.uid);
            program.service = service.map(|unit| unit.name.clone());
        }
        programs
    }

    /// The pid and start time of every process judged.
    pub fn processes(&self) -> impl Iterator<Item = (u32, u64)> + '_ {
        self.holders.iter().map(Holder::generation)
    }

    /// Whether a held connection may still go to the programs named here.
    /// `now` is the socket the kernel names at this moment. To be asked right
    /// before the packet is let in, once the rules allow it: another program
    /// can have taken the port. False too when there are more processes than
    /// the packet thread has time for.
    pub fn still_receives(&self, now: &SockInfo) -> bool {
        now.uid == self.uid
            && now.cookie.is_some_and(|c| self.cookies.contains(&c))
            && self.holders.len() <= MAX_RECHECKED
            && self.is_unchanged()
    }

    fn is_unchanged(&self) -> bool {
        self.holders.iter().all(Holder::is_unchanged)
    }

    /// Whether the pass did not get far enough to say who holds the socket.
    fn is_incomplete(&self) -> bool {
        matches!(self.who, Who::Unidentified(Why::Incomplete | Why::Failed))
    }
}

/// The helper thread and what it has published.
pub struct Receivers {
    shared: Arc<Shared>,
    helper: JoinHandle<()>,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    wake: Condvar,
}

/// Everything here is keyed by socket cookie, which the kernel never reuses.
/// Locked for as long as a map takes: never while something is read.
#[derive(Default)]
struct State {
    /// Sockets to look up at the next pass, with their uid. As many as the
    /// caller holds packets for.
    asked: HashMap<u64, u32>,
    /// Sockets asked about and not answered yet.
    busy: HashSet<u64>,
    known: HashMap<u64, Arc<Receiver>>,
    /// Since when the helper is in a pass or a check.
    at_work: Option<Instant>,
    stop: bool,
}

impl State {
    fn publish(&mut self, cookie: u64, mut receiver: Receiver) {
        let now = Instant::now();
        let known = self.known.get(&cookie).filter(|old| now < old.until);
        let is_whole = known.is_some_and(|old| !old.partial && !old.is_incomplete());
        // The rest of this pass is still to come, for whoever wants an answer
        // of now. The others go on with the one they have.
        if receiver.partial && is_whole {
            return;
        }
        self.busy.remove(&cookie);
        // A pass that somebody else's processes used up says nothing against
        // what an earlier one found to its end.
        if receiver.is_incomplete() && is_whole {
            return;
        }
        if let Some(old) = known {
            receiver.used = AtomicBool::new(old.used.load(Ordering::Relaxed));
        }
        let uid = receiver.uid;
        self.known.insert(cookie, Arc::new(receiver));
        let of_user = || self.known.iter().filter(|(_, r)| r.uid == uid);
        if of_user().count() > MAX_KNOWN {
            let others = of_user().filter(|(other, _)| **other != cookie);
            if let Some(oldest) = others.min_by_key(|(_, r)| r.until).map(|(c, _)| *c) {
                self.known.remove(&oldest);
            }
        }
    }
}

/// What a pass calls once the processes of one user are read, with what it
/// has found so far, the user, and until when the user's time lasts.
type AfterUser<'a> = dyn FnMut(&Scan, u32, Instant) + 'a;

impl Receivers {
    pub fn spawn() -> io::Result<Self> {
        Self::spawn_with(|first, after| Scan::read_with(first, &[], after))
    }

    fn spawn_with(
        scan: impl FnMut(&[u32], &mut AfterUser) -> io::Result<Scan> + Send + 'static,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared::default());
        let helper = std::thread::Builder::new()
            .name("cfc-receivers".into())
            .spawn({
                let shared = shared.clone();
                move || run(&shared, scan)
            })?;
        Ok(Self { shared, helper })
    }

    /// What is known about the socket the kernel named for a packet. `None`
    /// while it is searched for: hold the packet and ask again. The same goes
    /// for a [`Receiver::partial`] answer that does not refuse the packet.
    ///
    /// Reads nothing but the answer. The helper checks the holders of the
    /// known sockets every [`PASS_GAP`], and later during a long pass, so an
    /// answer can be that much out of date. [`Receiver::still_receives`] looks
    /// for itself.
    ///
    /// Not for a packet the rules decide without the program, nor for a
    /// closed port: this is what starts a pass.
    ///
    /// With `since`, only an answer whose pass has started later counts: an
    /// older one misses a program that was handed the socket after it.
    pub fn look(&self, socket: &SockInfo, since: Option<Instant>) -> Option<Arc<Receiver>> {
        let cookie = socket.cookie?;
        let now = Instant::now();
        let mut state = self.shared.state.lock();
        let is_good = |r: &&Arc<Receiver>| now < r.until && since.is_none_or(|at| at <= r.started);
        if let Some(known) = state.known.get(&cookie).filter(is_good) {
            known.used.store(true, Ordering::Relaxed);
            return Some(known.clone());
        }
        if !self.answers(&state) {
            let failed = Receiver::unidentified(now, socket.uid, Why::Failed);
            return Some(Arc::new(failed));
        }
        if !state.busy.contains(&cookie) && state.asked.insert(cookie, socket.uid).is_none() {
            self.shared.wake.notify_one();
        }
        None
    }

    /// Whether programs can be told at all. When not, a question would have
    /// nobody to name.
    pub fn works(&self) -> bool {
        sock_diag::diag_works() && self.answers(&self.shared.state.lock())
    }

    /// Whether the helper is alive and does not wait for something that may
    /// never come.
    fn answers(&self, state: &State) -> bool {
        !self.helper.is_finished() && state.at_work.is_none_or(|since| since.elapsed() < STUCK)
    }
}

impl Drop for Receivers {
    /// The helper leaves after the pass it is in.
    fn drop(&mut self) {
        self.shared.state.lock().stop = true;
        self.shared.wake.notify_one();
    }
}

/// The helper thread.
fn run(shared: &Shared, mut scan: impl FnMut(&[u32], &mut AfterUser) -> io::Result<Scan>) {
    // For the hash budget and the settle time: on another thread `resolve`
    // hashes any file at once, however large and however often it changes.
    crate::provenance::mark_datapath_thread();
    // Sockets whose program was built or copied less than 2 s ago, and when
    // it will have a digest. Each waits once, as in the packet worker.
    let mut settling: HashMap<u64, (u32, Instant)> = HashMap::new();
    // What each user cost the last pass.
    let mut costs: HashMap<u32, Duration> = HashMap::new();
    let mut last_pass: Option<Instant> = None;
    let mut last_check = Instant::now();
    // Warned about once, not at every packet.
    let mut failing = false;
    loop {
        if !sock_diag::diag_works() {
            if let Err(e) = sock_diag::listeners() {
                debug!("receiving programs cannot be identified: {e}");
            }
        }
        let mut state = shared.state.lock();
        state.at_work = None;
        if state.stop {
            return;
        }
        let now = Instant::now();
        let wanted = match state.asked.is_empty() {
            true => settling.values().map(|(_, due)| *due).min(),
            false => Some(now),
        };
        let pass_at = wanted.map(|at| last_pass.map_or(at, |last| at.max(last + PASS_GAP)));
        let check_at = (!state.known.is_empty()).then_some(last_check + PASS_GAP);
        let next = pass_at.into_iter().chain(check_at).min();
        if next.is_none_or(|next| next > now) {
            let until = next.map_or(now + DIAG_RETRY, |next| next.min(now + DIAG_RETRY));
            shared.wake.wait_until(&mut state, until);
            continue;
        }
        state.at_work = Some(now);
        if check_at.is_some_and(|at| at <= now) {
            drop(state);
            check_known(shared);
            last_check = Instant::now();
            continue;
        }

        last_pass = Some(now);
        let mut batch = std::mem::take(&mut state.asked);
        state.busy.extend(batch.keys());
        batch.extend(
            settling
                .iter()
                .filter(|(_, (_, due))| *due <= now)
                .map(|(cookie, (uid, _))| (*cookie, *uid)),
        );
        // One pass answers for every socket: the ones in use are renewed with
        // it, or each would need a pass of its own.
        let mut in_use: Vec<(u64, u32)> = state
            .known
            .iter()
            .filter(|(cookie, r)| !batch.contains_key(cookie) && !r.cookies.is_empty())
            .filter(|(_, r)| r.used.swap(false, Ordering::Relaxed))
            .map(|(cookie, r)| (*cookie, r.uid))
            .collect();
        drop(state);

        // Whoever cost little last time comes first, and does not wait for a
        // user with a million descriptors. One without a last time comes
        // between the two.
        let rank = |(_, uid): &(u64, u32)| (costs.get(uid).copied().unwrap_or(PASS_GAP), *uid);
        let mut batch: Vec<(u64, u32)> = batch.into_iter().collect();
        batch.sort_by_key(rank);
        in_use.sort_by_key(rank);
        let mut first: Vec<u32> = Vec::new();
        for (_, uid) in batch.iter().chain(&in_use) {
            if !first.contains(uid) {
                first.push(*uid);
            }
        }
        let scan = scan(&first, &mut |scan, uid, deadline| {
            // A program that holds a socket of its own user is enough for a
            // refusal already. Programs of other users are added at the end,
            // and that nobody holds it is known only then. Files are hashed
            // here, on their own user's time.
            for (cookie, _) in batch.iter().filter(|(_, u)| *u == uid) {
                let (mut receiver, unsettled) = scan.describe(*cookie, uid, deadline);
                receiver.partial = true;
                if matches!(receiver.who, Who::Programs(_)) && unsettled.is_none() {
                    shared.state.lock().publish(*cookie, receiver);
                }
            }
        })
        .inspect_err(|e| {
            if !failing {
                warn!("cannot look for the programs that receive connections: {e}");
            }
        });
        failing = scan.is_err();

        let deadline = Instant::now() + DESCRIBE_BUDGET;
        for (cookie, uid) in batch {
            let (receiver, unsettled) = match &scan {
                Ok(scan) => scan.describe(cookie, uid, deadline),
                Err(_) => (Receiver::unidentified(now, uid, Why::Failed), None),
            };
            match unsettled {
                Some(left) if !settling.contains_key(&cookie) => {
                    settling.insert(cookie, (uid, Instant::now() + left + SETTLE_MARGIN));
                }
                _ => {
                    settling.remove(&cookie);
                    shared.state.lock().publish(cookie, receiver);
                }
            }
        }
        if let Ok(scan) = scan {
            for (cookie, uid) in in_use {
                // An image without its digest yet: the old answer stays.
                if let (receiver, None) = scan.describe(cookie, uid, deadline) {
                    shared.state.lock().publish(cookie, receiver);
                }
            }
            costs = scan.costs;
        }
    }
}

/// Forgets the answers that are too old or whose holders changed.
///
/// Those with the fewest holders come first: a user whose thousand processes
/// share hundreds of sockets uses up the time for his own. An answer nobody
/// had time to check is forgotten too. One just found is left alone, or a
/// program whose file changes all the time would be forgotten before anybody
/// had read its name.
fn check_known(shared: &Shared) {
    let mut known: Vec<(u64, Arc<Receiver>)> = {
        let mut state = shared.state.lock();
        state.known.retain(|_, r| Instant::now() < r.until);
        let known = state.known.iter();
        known
            .filter(|(_, r)| r.made.elapsed() >= PASS_GAP)
            .map(|(c, r)| (*c, r.clone()))
            .collect()
    };
    known.sort_by_key(|(_, r)| r.holders.len());
    let deadline = Instant::now() + CHECK_BUDGET;
    known.retain(|(_, r)| Instant::now() >= deadline || !r.is_unchanged());
    // Only this thread publishes, so these are still the same answers.
    let mut state = shared.state.lock();
    for (cookie, _) in known {
        state.known.remove(&cookie);
    }
}

/// Holders by socket inode: the pid and one descriptor of each.
type Held = HashMap<u64, Vec<(u32, i32)>>;

/// What one pass over the sockets and the descriptors found.
pub(crate) struct Scan {
    started: Instant,
    pub(crate) sockets: Vec<LocalSocket>,
    held: Held,
    /// Every process in `held`.
    running: HashMap<u32, Running>,
    /// Sockets that a process let go of while it was read.
    let_go: HashSet<u64>,
    /// Users of whom not every process was read in full, or not yet.
    cut: HashSet<u32>,
    /// How long the processes of each user took.
    costs: HashMap<u32, Duration>,
    /// The service manager: pid 1 under systemd, which hands out sockets.
    manager: Option<Running>,
    /// The mounts seen, and whether [`Running::is_remote`] holds for them.
    remote: HashMap<u64, bool>,
    units: OnceCell<HashMap<u64, Unit>>,
}

impl Scan {
    /// One pass, the processes of the users in `first` before the others.
    pub(crate) fn read(first: &[u32]) -> io::Result<Self> {
        Self::read_also(first, &[])
    }

    /// [`Self::read`], and who holds `connections`, for [`Self::pids`].
    pub(crate) fn read_also(first: &[u32], connections: &[LocalSocket]) -> io::Result<Self> {
        Self::read_with(first, connections, &mut |_, _, _| {})
    }

    /// [`Self::read_also`], which calls `after` for each user in `first` that
    /// has processes, as soon as they are read.
    fn read_with(
        first: &[u32],
        connections: &[LocalSocket],
        after: &mut AfterUser,
    ) -> io::Result<Self> {
        let started = Instant::now();
        let mut scan = Self::new(started, sock_diag::listeners()?);
        let inodes = connections.iter().map(|s| s.info.inode);
        scan.held
            .extend(inodes.filter(|i| *i != 0).map(|i| (i, vec![])));
        // The test of sd_booted(3).
        if Path::new("/run/systemd/system").exists() {
            scan.manager = Running::read(Path::new("/proc/1"), 1, &mut scan.remote);
        }
        scan.walk(Path::new("/proc"), first, &Instant::now, after)?;
        Ok(scan)
    }

    fn new(started: Instant, sockets: Vec<LocalSocket>) -> Self {
        let inodes = sockets.iter().map(|s| s.info.inode);
        Self {
            started,
            held: inodes.filter(|i| *i != 0).map(|i| (i, vec![])).collect(),
            sockets,
            running: HashMap::new(),
            let_go: HashSet::new(),
            cut: HashSet::new(),
            costs: HashMap::new(),
            manager: None,
            remote: HashMap::new(),
            units: OnceCell::new(),
        }
    }

    /// Whether every process of `uid` was read in full.
    pub(crate) fn is_complete_for(&self, uid: u32) -> bool {
        !self.cut.contains(&uid)
    }

    /// The pids that hold `socket`.
    pub(crate) fn pids(&self, socket: &LocalSocket) -> impl Iterator<Item = u32> + '_ {
        let held = self.held.get(&socket.info.inode);
        held.into_iter().flatten().map(|(pid, _)| *pid)
    }

    /// Whether the service manager holds `socket` for a service it has not
    /// started.
    pub(crate) fn is_waiting(&self, socket: &LocalSocket) -> bool {
        let mut pids = self.pids(socket).peekable();
        pids.peek().is_some() && pids.all(|pid| self.is_manager(pid))
    }

    /// The unit `socket` was created in.
    pub(crate) fn unit(&self, socket: &LocalSocket) -> Option<&Unit> {
        let units = self.units.get_or_init(|| {
            let root = crate::ebpf::cgroup::v2_root();
            root.map(|root| read_units(&root)).unwrap_or_default()
        });
        units.get(&socket.info.cgroup?)
    }

    /// The sockets the kernel may choose among when it names `socket`: its
    /// SO_REUSEPORT group, in which a BPF selector picks the receiver. A
    /// connected socket is chosen by its peer and is alone.
    fn group(&self, socket: &LocalSocket) -> Vec<&LocalSocket> {
        let key = |s: &LocalSocket| (s.protocol, s.local, s.info.device, s.v6only);
        self.sockets
            .iter()
            .filter(|s| {
                s.info.cookie == socket.info.cookie
                    || (socket.is_open() && s.is_open() && key(s) == key(socket))
            })
            .collect()
    }

    /// Who holds the socket `cookie`, and how long until every program among
    /// them can have a digest. `uid` is only for a socket that is gone. Not
    /// looked at any more past `deadline`.
    pub(crate) fn describe(
        &self,
        cookie: u64,
        uid: u32,
        deadline: Instant,
    ) -> (Receiver, Option<Duration>) {
        if Instant::now() >= deadline {
            let late = Receiver::unidentified(self.started, uid, Why::Incomplete);
            return (late, None);
        }
        let named = self.sockets.iter().find(|s| s.info.cookie == Some(cookie));
        let Some(socket) = named else {
            let gone = Receiver::unidentified(self.started, uid, Why::Gone);
            return (gone, None);
        };
        let group = self.group(socket);
        let mut unsettled = None;
        let (who, holders) = match self.holders(&group) {
            Err(why) => (Who::Unidentified(why), Vec::new()),
            Ok((holders, programs)) => {
                let mut processes: Vec<Process> = programs
                    .iter()
                    .map(|holder| {
                        let (process, wait) = holder.resolve();
                        unsettled = unsettled.max(wait.map(|w| w.left));
                        process
                    })
                    .collect();
                // `holders` leaves managers out or finds nobody else.
                let first = holders.first().map(|h| h.generation().0);
                let who = if first.is_some_and(|pid| self.is_manager(pid)) {
                    Who::Manager(processes.swap_remove(0))
                } else if !processes.is_empty() {
                    Who::Programs(processes)
                } else if socket.info.uid == 0 {
                    Who::Kernel
                } else {
                    Who::Unidentified(Why::Hidden)
                };
                (who, holders)
            }
        };
        let unit = self.unit(socket).cloned();
        let receiver = Receiver {
            cookies: group.iter().filter_map(|s| s.info.cookie).collect(),
            holders,
            ..Receiver::new(self.started, socket.info.uid, unit, who)
        };
        (receiver, unsettled)
    }

    /// The processes that hold a socket of `group`, and one of them for each
    /// distinct image. The service manager keeps a copy of every socket it
    /// hands out, so it counts only when nobody else holds one.
    fn holders(&self, group: &[&LocalSocket]) -> Result<(Vec<Holder>, Vec<Holder>), Why> {
        if group.iter().any(|s| !self.is_complete_for(s.info.uid)) {
            return Err(Why::Incomplete);
        }
        let mut pids = HashSet::new();
        let mut holders = Vec::new();
        for socket in group {
            let inode = socket.info.inode;
            for (pid, fd) in self.held.get(&inode).into_iter().flatten() {
                if pids.insert(*pid) {
                    holders.extend(self.running.get(pid).map(|r| r.holding(*fd, inode)));
                }
                if pids.len() > MAX_HOLDERS {
                    return Err(Why::TooMany);
                }
            }
        }
        let mut let_go = group.iter().any(|s| self.let_go.contains(&s.info.inode));
        // A server's child has the socket between its fork and its exec, and
        // that is no other program. In a crowd it is found at the next check:
        // a thousand processes can share hundreds of sockets.
        if holders.len() <= MAX_RECHECKED {
            let found = holders.len();
            holders.retain(Holder::still_holds);
            let_go |= holders.len() < found;
        }
        let (managers, others): (Vec<_>, Vec<_>) = holders
            .into_iter()
            .partition(|h| self.is_manager(h.generation().0));
        // Only a socket that no process at all holds passes for one of the
        // kernel's, and only one that nobody else holds for one the manager
        // keeps. Not one that was let go of within this pass, nor one that a
        // process of another user could hold, a service or a setuid program,
        // when that user's were not all read.
        if others.is_empty() && (let_go || !self.cut.is_empty()) {
            return Err(Why::Incomplete);
        }
        let holders = if others.is_empty() { managers } else { others };
        let is_remote = |h: &Holder| self.running[&h.generation().0].is_remote();
        if holders.iter().any(is_remote) {
            return Err(Why::Remote);
        }
        let mut images = HashSet::new();
        let mut programs = Vec::new();
        for holder in &holders {
            if images.insert(holder.program()) {
                programs.push(holder.clone());
            }
            if images.len() > MAX_IMAGES {
                return Err(Why::TooMany);
            }
        }
        Ok((holders, programs))
    }

    /// Pid 1, or a user's instance of the same image.
    fn is_manager(&self, pid: u32) -> bool {
        self.manager.as_ref().is_some_and(|manager| {
            let running = self.running.get(&pid);
            pid == manager.pid() || running.is_some_and(|r| r.runs_image_of(manager))
        })
    }

    /// Reads the descriptors of every process under `proc`, and notes the
    /// users of whom not everything could be read.
    ///
    /// The users in `first` come first, in that order, and `after` is called
    /// for each. Then by ascending uid: root and the services before people,
    /// people before subordinate uids.
    fn walk(
        &mut self,
        proc: &Path,
        first: &[u32],
        clock: &dyn Fn() -> Instant,
        after: &mut AfterUser,
    ) -> io::Result<()> {
        let end = self.started + PASS_BUDGET;
        let mut unreadable = HashSet::new();
        let mut by_uid: BTreeMap<(usize, u32), Vec<u32>> = BTreeMap::new();
        for entry in fs::read_dir(proc)? {
            // Whose processes are missing from the list is not known.
            if clock() >= end {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let entry = entry?;
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|n| n.parse().ok()) else {
                continue;
            };
            match real_uid(&entry.path()) {
                Ok(uid) => {
                    let rank = first.iter().position(|u| *u == uid);
                    let rank = rank.unwrap_or(first.len());
                    by_uid.entry((rank, uid)).or_default().push(pid);
                }
                Err(e) if is_gone(&e) => {}
                Err(_) => unreadable.extend(entry.metadata().map(|m| m.uid())),
            }
        }
        self.cut = by_uid.keys().map(|(_, uid)| *uid).collect();
        self.cut.extend(&unreadable);
        for ((rank, uid), pids) in by_uid {
            let start = clock();
            let deadline = end.min(start + UID_BUDGET);
            let mut complete = !unreadable.contains(&uid);
            for pid in pids {
                complete &= self.read_descriptors(proc, pid, deadline, clock);
            }
            if complete {
                self.cut.remove(&uid);
            }
            if rank < first.len() {
                after(self, uid, deadline);
            }
            self.costs.insert(uid, clock() - start);
        }
        Ok(())
    }

    /// Adds the sockets one process holds to `held`. False when the process
    /// was unreadable or the deadline came first; one that is gone holds
    /// nothing.
    fn read_descriptors(
        &mut self,
        proc: &Path,
        pid: u32,
        deadline: Instant,
        clock: &dyn Fn() -> Instant,
    ) -> bool {
        if clock() >= deadline {
            return false;
        }
        let process = proc.join(pid.to_string());
        let dir = process.join("fd");
        let opened = fs::read_dir(&dir).and_then(|names| Ok((names, fs::File::open(&dir)?)));
        let (names, dir) = match opened {
            Ok(opened) => opened,
            Err(e) => return is_gone(&e),
        };
        for name in names {
            if clock() >= deadline {
                return false;
            }
            let inode = match name.and_then(|n| Ok((socket_inode(&dir, &n.file_name())?, n))) {
                Ok((Some(inode), name)) => Some((inode, name.file_name())),
                Ok((None, _)) => None,
                Err(e) if is_gone(&e) => None,
                Err(_) => return false,
            };
            let Some((inode, name)) = inode else { continue };
            let Some(holders) = self.held.get_mut(&inode) else {
                continue;
            };
            // Read once, before the other descriptors and for all of them:
            // a thousand processes can share hundreds of sockets.
            if let Entry::Vacant(slot) = self.running.entry(pid) {
                let Some(running) = Running::read(&process, pid, &mut self.remote) else {
                    self.let_go.insert(inode);
                    return !process.exists();
                };
                slot.insert(running);
                // What it ran when it held this one may be another image.
                if socket_inode(&dir, &name).ok().flatten() != Some(inode) {
                    self.let_go.insert(inode);
                    continue;
                }
            }
            let fd = name.to_str().and_then(|n| n.parse().ok());
            if let Some(fd) = fd {
                // One descriptor per process, and one process more than an
                // answer may name: that is enough to know it is too many.
                let seen = holders.last().is_some_and(|(last, _)| *last == pid);
                if !seen && holders.len() <= MAX_HOLDERS {
                    holders.push((pid, fd));
                }
            }
        }
        true
    }
}

/// The real uid of a process. Not the effective one: a user can start a
/// setuid program with a full descriptor table, which would then be read on
/// root's time.
pub(crate) fn real_uid(process: &Path) -> io::Result<u32> {
    let status = fs::read(process.join("status"))?;
    status_ids(&String::from_utf8_lossy(&status))
        .map(|(_, uid, _, _)| uid)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// The inode behind the descriptor `name` of an open `fd` directory when it
/// is a socket. Reads the link and never its target: a stat of a descriptor
/// on a dead network mount can block for ever.
fn socket_inode(dir: &fs::File, name: &OsStr) -> io::Result<Option<u64>> {
    let name = CString::new(name.as_bytes())?;
    // Longer than any `socket:[inode]`. A longer path is cut, and no socket.
    let mut target = [0u8; 32];
    // SAFETY: `dir` is open, `name` is terminated and `target` is writable
    // for the length given.
    let len = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            name.as_ptr(),
            target.as_mut_ptr().cast(),
            target.len(),
        )
    };
    let Ok(len) = usize::try_from(len) else {
        return Err(io::Error::last_os_error());
    };
    Ok(std::str::from_utf8(&target[..len])
        .ok()
        .and_then(|t| t.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()))
}

/// The process or the descriptor went away while it was read.
fn is_gone(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
}

/// The unit of every cgroup below `root`, by cgroup id: the inode of its
/// directory. Breadth first, so that a user's own tree delays only itself.
fn read_units(root: &Path) -> HashMap<u64, Unit> {
    let deadline = Instant::now() + UNITS_BUDGET;
    let mut units = HashMap::new();
    let mut todo = VecDeque::from([root.to_path_buf()]);
    while let Some(dir) = todo.pop_front() {
        if Instant::now() >= deadline {
            debug!("cgroup tree too large to read in full");
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let path = entry.path();
            if let Some(unit) = path.strip_prefix(root).ok().and_then(unit_at) {
                units.insert(entry.ino(), unit);
            }
            todo.push_back(path);
        }
    }
    units
}

/// The unit a cgroup path belongs to: the first component below the slices,
/// if it is one. Not the last: a container that runs its own systemd has a
/// path that ends in `system.slice/sshd.service`.
fn unit_at(path: &Path) -> Option<Unit> {
    let mut parts = path.iter().map(OsStr::to_string_lossy);
    let mut slices = Vec::new();
    let name = loop {
        let part = parts.next()?;
        if !part.ends_with(".slice") {
            break part;
        }
        slices.push(part);
    };
    let is_unit = [".service", ".socket", ".scope"]
        .iter()
        .any(|kind| name.ends_with(kind));
    // Pid 1's own cgroup, where it creates sockets on systems without BPF
    // firewalling: it says nothing about the service.
    (is_unit && name != "init.scope").then(|| Unit {
        system: match slices.as_slice() {
            [system] => system == "system.slice",
            [system, own] => system == "system.slice" && *own == slice_of_instances(&name),
            _ => false,
        },
        name: name.into_owned(),
    })
}

/// The slice below `system.slice` where systemd puts the instances of a
/// template: `system-tinyssh.slice` for `tinyssh@22.socket`. Empty for a unit
/// that is no instance.
fn slice_of_instances(unit: &str) -> String {
    let Some((template, _)) = unit.split_once('@') else {
        return String::new();
    };
    let template = template.replace('\\', "\\x5c").replace('-', "\\x2d");
    format!("system-{template}.slice")
}

#[cfg(test)]
mod tests {
    use super::*;
    use cfc_core::Protocol;
    use std::cell::Cell;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;

    // -- the walk ------------------------------------------------------------

    /// A process in a directory that stands in for /proc.
    fn process(proc: &Path, pid: u32, uids: &str, sockets: &[u64]) {
        let dir = proc.join(pid.to_string());
        fs::create_dir_all(dir.join("fd")).unwrap();
        let status = format!("Name:\tx\nPPid:\t1\nUid:\t{uids}\nGid:\t0\t0\t0\t0\n");
        fs::write(dir.join("status"), status).unwrap();
        let stat = format!("{pid} (x) S{} 77 0\n", " 0".repeat(18));
        fs::write(dir.join("stat"), stat).unwrap();
        symlink("/bin/sh", dir.join("exe")).unwrap();
        for (fd, inode) in sockets.iter().enumerate() {
            symlink(
                format!("socket:[{inode}]"),
                dir.join("fd").join(fd.to_string()),
            )
            .unwrap();
        }
    }

    /// Walks `proc` with a clock that advances by `tick` at every reading.
    fn walk_at(proc: &Path, first: &[u32], wanted: &[u64], tick: Duration) -> (Held, HashSet<u32>) {
        let scan = walked(proc, first, wanted, tick, &mut |_, _, _| {}).unwrap();
        (scan.held, scan.cut)
    }

    fn walked(
        proc: &Path,
        first: &[u32],
        wanted: &[u64],
        tick: Duration,
        after: &mut AfterUser,
    ) -> io::Result<Scan> {
        let sockets = wanted.iter().map(|inode| listener_of(0, *inode)).collect();
        let now = Cell::new(Instant::now());
        let mut scan = Scan::new(now.get(), sockets);
        let clock = || {
            now.set(now.get() + tick);
            now.get()
        };
        scan.walk(proc, first, &clock, after)?;
        for holders in scan.held.values_mut() {
            holders.sort_unstable();
        }
        Ok(scan)
    }

    #[test]
    fn a_walk_finds_every_holder_of_the_wanted_sockets() {
        let proc = tempfile::tempdir().unwrap();
        let proc = proc.path();
        process(proc, 1, "0\t0\t0\t0", &[70, 71]);
        process(proc, 20, "0\t0\t0\t0", &[99, 70, 70]);
        process(proc, 30, "1000\t1000\t1000\t1000", &[72]);
        fs::create_dir(proc.join("sys")).unwrap();
        symlink("/dev/null", proc.join("30/fd/9")).unwrap();
        // Exited between the listing and the read.
        fs::create_dir(proc.join("40")).unwrap();
        process(proc, 41, "7\t7\t7\t7", &[]);
        fs::remove_dir(proc.join("41/fd")).unwrap();

        let (held, cut) = walk_at(proc, &[], &[70, 72, 73], Duration::ZERO);
        assert_eq!(held[&70].len(), 2, "each process once");
        assert_eq!(held[&70].iter().map(|h| h.0).collect::<Vec<_>>(), [1, 20]);
        assert_eq!(held[&72], [(30, 0)]);
        assert!(held[&73].is_empty());
        assert_eq!(held.len(), 3, "71 and 99 were not asked for");
        assert_eq!(cut, HashSet::new());
    }

    /// Whatever one user does to his own processes, the others' stay
    /// identified.
    #[test]
    fn a_user_with_too_many_descriptors_only_hides_his_own_sockets() {
        let proc = tempfile::tempdir().unwrap();
        let proc = proc.path();
        process(proc, 1, "0\t0\t0\t0", &[70]);
        process(proc, 20, "1000\t1000\t1000\t1000", &[99; 200]);
        // The same user's setuid program is his, not root's.
        process(proc, 21, "1000\t0\t0\t0", &[99; 200]);
        process(proc, 30, "1001\t1001\t1001\t1001", &[71]);
        // Subordinate uids of the same user, each with a budget of its own.
        for pid in 100..103 {
            process(proc, pid, "100001\t0\t0\t0", &[99; 200]);
        }
        process(proc, 110, "100002\t0\t0\t0", &[72]);

        let tick = UID_BUDGET / 200;
        let (held, cut) = walk_at(proc, &[], &[70, 71, 72], tick);
        assert_eq!(held[&70], [(1, 0)]);
        assert_eq!(held[&71], [(30, 0)]);
        assert!(held[&72].is_empty(), "the pass itself is bounded too");
        assert_eq!(cut, HashSet::from([1000, 100_001, 100_002]));
        // The users asked about are read before the one who fills the pass,
        // and in the order given.
        let (held, cut) = walk_at(proc, &[100_002, 100_001], &[70, 72], tick);
        assert_eq!(held[&72], [(110, 0)]);
        assert_eq!(cut, HashSet::from([100_001, 1000, 1001]));
    }

    /// The list of processes counts too: 100,000 of them take seconds.
    #[test]
    fn a_pass_that_cannot_list_the_processes_in_time_fails() {
        let proc = tempfile::tempdir().unwrap();
        let proc = proc.path();
        for pid in 1..5 {
            process(proc, pid, "0\t0\t0\t0", &[70]);
        }
        let failed = walked(proc, &[], &[70], PASS_BUDGET / 3, &mut |_, _, _| {});
        assert_eq!(failed.err().unwrap().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn a_user_asked_about_is_reported_as_soon_as_he_is_read() {
        let proc = tempfile::tempdir().unwrap();
        let proc = proc.path();
        process(proc, 20, "1000\t1000\t1000\t1000", &[70, 70, 71]);
        process(proc, 30, "1001\t1001\t1001\t1001", &[71, 72]);
        process(proc, 40, "0\t0\t0\t0", &[72]);
        let mut seen = Vec::new();
        let scan = walked(
            proc,
            &[1001, 1000, 1002],
            &[70, 71, 72],
            Duration::ZERO,
            &mut |scan, uid, _| {
                let complete: Vec<u32> = [0, 1000, 1001]
                    .into_iter()
                    .filter(|uid| scan.is_complete_for(*uid))
                    .collect();
                seen.push((uid, complete, scan.held[&72].len()));
            },
        )
        .unwrap();
        let expected = [(1001, vec![1001], 1), (1000, vec![1000, 1001], 1)];
        assert_eq!(seen, expected, "and nobody else, nor one without a process");
        assert_eq!(scan.held[&72].len(), 2);
        assert!(scan.cut.is_empty() && scan.let_go.is_empty());
        let mut pids: Vec<_> = scan.running.keys().copied().collect();
        pids.sort_unstable();
        assert_eq!(pids, [20, 30, 40], "each read once");
    }

    #[test]
    fn an_unreadable_process_leaves_only_its_user_incomplete() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root reads every directory");
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        let proc = tempfile::tempdir().unwrap();
        let proc = proc.path();
        process(proc, 20, "1000\t1000\t1000\t1000", &[70]);
        process(proc, 21, "1000\t1000\t1000\t1000", &[70]);
        process(proc, 30, "1001\t1001\t1001\t1001", &[70]);
        let shut = proc.join("20/fd");
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o000)).unwrap();
        let (held, cut) = walk_at(proc, &[], &[70], Duration::ZERO);
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(held[&70], [(21, 0), (30, 0)], "the rest is still read");
        assert_eq!(cut, HashSet::from([1000]));

        // A status that names no uid: the owner of the directory it is.
        fs::write(proc.join("30/status"), "Name:\tx\n").unwrap();
        let (_, cut) = walk_at(proc, &[], &[70], Duration::ZERO);
        // SAFETY: getuid has no preconditions.
        assert_eq!(cut, HashSet::from([unsafe { libc::getuid() }]));
    }

    // -- units ---------------------------------------------------------------

    #[test]
    fn a_unit_is_named_by_the_first_component_below_the_slices() {
        let unit = |path: &str| unit_at(Path::new(path)).map(|u| (u.name, u.system));
        let system = |name: &str| Some((name.to_string(), true));
        let other = |name: &str| Some((name.to_string(), false));
        assert_eq!(unit("system.slice/sshd.service"), system("sshd.service"));
        assert_eq!(unit("system.slice/ssh.socket"), system("ssh.socket"));
        assert_eq!(
            unit("system.slice/a.service/payload/sshd.service"),
            system("a.service")
        );
        // Units that only look like the system's sshd.
        assert_eq!(
            unit("machine.slice/libpod-1.scope/container/system.slice/sshd.service"),
            other("libpod-1.scope")
        );
        assert_eq!(
            unit("user.slice/user-1000.slice/user@1000.service/app.slice/sshd.service"),
            other("user@1000.service")
        );
        assert_eq!(unit("sshd.service"), other("sshd.service"));
        assert_eq!(
            unit("system.slice/system-x.slice/sshd.service"),
            other("sshd.service")
        );
        // Instances of a template have a slice of their own.
        assert_eq!(
            unit("system.slice/system-tinyssh.slice/tinyssh@22.socket"),
            system("tinyssh@22.socket")
        );
        assert_eq!(
            unit("system.slice/system-a\\x2db.slice/a-b@1.service"),
            system("a-b@1.service")
        );
        assert_eq!(
            unit("system.slice/system-x.slice/tinyssh@22.socket"),
            other("tinyssh@22.socket")
        );
        assert_eq!(
            unit("user.slice/system-tinyssh.slice/tinyssh@22.socket"),
            other("tinyssh@22.socket")
        );
        assert_eq!(unit("docker/1f/system.slice/sshd.service"), None);
        assert_eq!(unit("init.scope"), None);
        assert_eq!(unit("system.slice"), None);
        assert_eq!(unit(""), None);
    }

    #[test]
    fn cgroups_are_known_by_the_inode_of_their_directory() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let below = root.join("system.slice/ssh.socket/below");
        fs::create_dir_all(&below).unwrap();
        fs::write(root.join("system.slice/cgroup.procs"), "").unwrap();
        let units = read_units(root);
        let ino = |path: &Path| fs::metadata(path).unwrap().ino();
        let ssh = units.get(&ino(&below)).expect("found");
        assert_eq!((ssh.name.as_str(), ssh.system), ("ssh.socket", true));
        assert_eq!(units.len(), 2, "the slice itself is no unit");
    }

    // -- describing a socket -------------------------------------------------

    fn uid() -> u32 {
        // SAFETY: getuid has no preconditions.
        unsafe { libc::getuid() }
    }

    fn inode(fd: &impl std::os::fd::AsRawFd) -> u64 {
        fs::metadata(format!("/proc/self/fd/{}", fd.as_raw_fd()))
            .unwrap()
            .ino()
    }

    /// A real pass. The test's user usually has processes he cannot read
    /// (ssh-agent, a sandbox), which root can: they are not what is tested.
    fn scan() -> Option<Scan> {
        match Scan::read(&[uid()]) {
            Ok(scan) => Some(undisturbed(scan)),
            Err(e) => {
                eprintln!("skipped: sock_diag unavailable here ({e})");
                None
            }
        }
    }

    /// Other tests start programs meanwhile. Between its fork and its exec
    /// such a child is a copy of this process, sockets included.
    fn undisturbed(mut scan: Scan) -> Scan {
        scan.cut.clear();
        scan.let_go.clear();
        let image = |pid| fs::read_link(format!("/proc/{pid}/exe")).ok();
        let me = std::process::id();
        for holders in scan.held.values_mut() {
            holders.retain(|(pid, _)| *pid == me || image(*pid) != image(me));
        }
        scan
    }

    fn socket_of(scan: &Scan, fd: &impl std::os::fd::AsRawFd) -> LocalSocket {
        let inode = inode(fd);
        *scan
            .sockets
            .iter()
            .find(|s| s.info.inode == inode)
            .expect("listed")
    }

    fn describe(scan: &Scan, socket: &LocalSocket) -> Receiver {
        scan.describe(socket.info.cookie.unwrap(), 0, later()).0
    }

    /// A deadline nobody misses.
    fn later() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    fn running(pid: u32) -> Option<Running> {
        let process = PathBuf::from(format!("/proc/{pid}"));
        Running::read(&process, pid, &mut HashMap::new())
    }

    /// The executables `receiver` names.
    fn names(receiver: &Receiver) -> Vec<PathBuf> {
        let Who::Programs(programs) = &receiver.who else {
            panic!("no programs: {:?}", receiver.who);
        };
        let mut names: Vec<_> = programs.iter().map(|p| p.exe.clone()).collect();
        names.sort();
        names
    }

    /// A shell that holds `socket` until its stdin closes.
    struct Reaped(Child);

    impl Drop for Reaped {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn hold(program: &Path, socket: &TcpListener) -> Reaped {
        let child = (0..40)
            .find_map(|_| {
                let spawned = Command::new(program)
                    .args(crate::process_resolve::SH_WAITS)
                    .stdin(Stdio::piped())
                    .stdout(OwnedFd::from(socket.try_clone().unwrap()))
                    .spawn();
                match spawned {
                    // Another test's fork briefly holds a fresh copy open.
                    Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                        std::thread::sleep(Duration::from_millis(50));
                        None
                    }
                    other => Some(other.unwrap()),
                }
            })
            .expect("started");
        // For a moment after its exec, only root may look at the child.
        let dir = PathBuf::from(format!("/proc/{}", child.id()));
        until("the child is readable", || {
            fs::read_link(dir.join("exe")).is_ok_and(|exe| exe == program)
                && fs::read_link(dir.join("fd/1")).is_ok()
        });
        Reaped(child)
    }

    fn until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !done() {
            assert!(Instant::now() < deadline, "waited too long: {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn a_socket_belongs_to_every_program_that_holds_it() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let Some(alone) = scan() else { return };
        let me = fs::read_link("/proc/self/exe").unwrap();
        let receiver = describe(&alone, &socket_of(&alone, &listener));
        assert_eq!(names(&receiver), std::slice::from_ref(&me));
        assert_eq!(receiver.uid, uid());
        assert_eq!(
            receiver.processes().map(|p| p.0).collect::<Vec<_>>(),
            [std::process::id()]
        );

        // Two shells of one image are one program and two processes.
        let sh = fs::canonicalize("/bin/sh").unwrap();
        let held = [hold(&sh, &listener), hold(&sh, &listener)];
        let shared = scan().unwrap();
        let receiver = describe(&shared, &socket_of(&shared, &listener));
        let mut both = [me, sh];
        both.sort();
        assert_eq!(names(&receiver), both);
        assert_eq!(receiver.processes().count(), 3);
        assert!(receiver.is_unchanged());
        drop(held);
        assert!(!receiver.is_unchanged(), "two of the three are gone");
        // Gone between the walk and the answer.
        let receiver = describe(&shared, &socket_of(&shared, &listener));
        assert_eq!(receiver.processes().count(), 1);
    }

    #[test]
    fn a_socket_with_too_many_programs_is_not_identified() {
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("0");
        fs::copy("/bin/sh", &copy).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        // One name each: the test's own program is one of them.
        let mut held = Vec::new();
        for n in 1..MAX_IMAGES {
            let name = dir.path().join(n.to_string());
            fs::hard_link(&copy, &name).unwrap();
            held.push(hold(&name, &listener));
        }
        let Some(full) = scan() else { return };
        let receiver = describe(&full, &socket_of(&full, &listener));
        assert_eq!(names(&receiver).len(), MAX_IMAGES);
        held.push(hold(&copy, &listener));
        let over = scan().unwrap();
        let receiver = describe(&over, &socket_of(&over, &listener));
        assert_eq!(receiver.who, Who::Unidentified(Why::TooMany));
        assert_eq!(receiver.processes().count(), 0);
    }

    /// A pass that found `sockets` and says who holds them.
    fn made_up(sockets: Vec<LocalSocket>, held: &[(u64, Vec<(u32, i32)>)]) -> Scan {
        let mut scan = Scan::new(Instant::now(), sockets);
        for (inode, holders) in held {
            for (pid, _) in holders {
                scan.running.extend(running(*pid).map(|r| (*pid, r)));
            }
            scan.held.insert(*inode, holders.clone());
        }
        scan
    }

    fn listener_of(uid: u32, inode: u64) -> LocalSocket {
        LocalSocket {
            protocol: Protocol::Tcp,
            local: (Ipv4Addr::UNSPECIFIED.into(), 22),
            remote: (Ipv4Addr::UNSPECIFIED.into(), 0),
            v6only: false,
            info: SockInfo {
                inode,
                cookie: Some(inode + 1),
                uid,
                state: 10,
                device: 0,
                cgroup: None,
            },
        }
    }

    #[test]
    fn no_holder_means_the_kernel_only_for_a_root_socket_read_in_full() {
        let who = |uid, held: Vec<(u32, i32)>, cut: &[u32]| {
            let socket = listener_of(uid, 7);
            let mut scan = made_up(vec![socket], &[(7, held)]);
            scan.cut.extend(cut);
            describe(&scan, &socket).who
        };
        let unidentified = Who::Unidentified;
        assert_eq!(who(0, vec![], &[]), Who::Kernel);
        assert_eq!(who(0, vec![], &[0]), unidentified(Why::Incomplete));
        assert_eq!(who(0, vec![], &[1000]), unidentified(Why::Incomplete));
        assert_eq!(who(1000, vec![], &[]), unidentified(Why::Hidden));
        assert_eq!(who(1000, vec![], &[1000]), unidentified(Why::Incomplete));
        // It had a holder a moment ago: before it was read, and after.
        let socket = listener_of(0, 7);
        let mut scan = made_up(vec![socket], &[]);
        scan.let_go.insert(7);
        assert_eq!(describe(&scan, &socket).who, unidentified(Why::Incomplete));
        let closed = vec![(std::process::id(), 3)];
        assert_eq!(who(0, closed, &[]), unidentified(Why::Incomplete));
        let crowd: Vec<_> = (0..=MAX_HOLDERS as u32).map(|n| (n + 1, 3)).collect();
        assert_eq!(who(0, crowd, &[]), unidentified(Why::TooMany));
        let scan = made_up(vec![socket], &[]);
        let gone = scan.describe(9, 5, later()).0;
        assert_eq!((gone.uid, gone.who), (5, unidentified(Why::Gone)));
        let late = scan.describe(8, 5, Instant::now()).0;
        assert_eq!((late.uid, late.who), (5, unidentified(Why::Incomplete)));
    }

    /// A shell plays the service manager, and a second one a user's instance
    /// of it.
    #[test]
    fn the_service_manager_counts_only_when_it_is_alone() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sh = fs::canonicalize("/bin/sh").unwrap();
        let shells = [hold(&sh, &listener), hold(&sh, &listener)];
        let [system, user] = shells.each_ref().map(|shell| shell.0.id());
        let me = std::process::id();
        let mine = (me, listener.as_raw_fd());
        let socket = listener_of(0, inode(&listener));
        let who = |held: &[(u32, i32)], manager: Option<u32>| {
            let mut scan = made_up(vec![socket], &[(socket.info.inode, held.to_vec())]);
            scan.manager = manager.and_then(running);
            let receiver = describe(&scan, &socket);
            let pids: Vec<u32> = receiver.processes().map(|p| p.0).collect();
            (receiver.who, pids)
        };
        let (both, pids) = who(&[(system, 1), (user, 1), mine], Some(system));
        assert!(matches!(both, Who::Programs(p) if p.len() == 1 && p[0].pid == me));
        assert_eq!(pids, [me]);
        let (alone, pids) = who(&[(system, 1), (user, 1)], Some(system));
        assert!(matches!(alone, Who::Manager(p) if p.exe == sh));
        assert_eq!(pids, [system, user]);
        // Without systemd, pid 1 is a program like another.
        let (init, _) = who(&[(system, 1), mine], None);
        assert!(matches!(init, Who::Programs(p) if p.len() == 2));

        // A service that runs as a user whose processes were not all read
        // could hold it as well.
        let mut scan = made_up(vec![socket], &[(socket.info.inode, vec![(system, 1)])]);
        scan.manager = running(system);
        assert!(scan.is_waiting(&socket));
        scan.cut.insert(33);
        let who = describe(&scan, &socket).who;
        assert_eq!(who, Who::Unidentified(Why::Incomplete));
        scan.held.insert(socket.info.inode, vec![(system, 1), mine]);
        scan.running.extend(running(me).map(|r| (me, r)));
        assert!(!scan.is_waiting(&socket));
        assert!(!scan.is_waiting(&listener_of(0, 1)), "nobody holds it");
    }

    /// To open such a file can block the helper for ever.
    #[test]
    fn a_program_on_a_dead_server_is_not_named() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let me = std::process::id();
        let socket = listener_of(1000, inode(&listener));
        let held = [(socket.info.inode, vec![(me, listener.as_raw_fd())])];
        let mut scan = made_up(vec![socket], &held);
        assert_eq!(names(&describe(&scan, &socket)).len(), 1);
        // What the mount of this program would say if it were NFS.
        let process = PathBuf::from(format!("/proc/{me}"));
        let mount = {
            let mut mounts = HashMap::new();
            Running::read(&process, me, &mut mounts).unwrap();
            *mounts.keys().next().expect("a mount id")
        };
        let mut remote = HashMap::from([(mount, true)]);
        let running = Running::read(&process, me, &mut remote).unwrap();
        scan.running.insert(me, running);
        let receiver = describe(&scan, &socket);
        assert_eq!(receiver.who, Who::Unidentified(Why::Remote));
        assert_eq!(receiver.processes().count(), 0);
    }

    #[test]
    fn a_reuseport_group_is_judged_as_one() {
        let named = listener_of(1000, 10);
        let member = listener_of(1000, 20);
        let mut others = vec![named, member];
        // The same port, and yet not the same group.
        let mut n = 30;
        let mut unlike = |change: &dyn Fn(&mut LocalSocket)| {
            let mut socket = listener_of(1000, n);
            n += 10;
            change(&mut socket);
            others.push(socket);
        };
        unlike(&|s| s.local.0 = Ipv4Addr::LOCALHOST.into());
        unlike(&|s| s.local.0 = Ipv6Addr::UNSPECIFIED.into());
        unlike(&|s| s.local.1 = 23);
        unlike(&|s| s.info.device = 2);
        unlike(&|s| s.v6only = true);
        unlike(&|s| s.protocol = Protocol::Udp);
        let scan = made_up(others, &[]);
        let cookies = |s: &LocalSocket| describe(&scan, s).cookies;
        assert_eq!(cookies(&named), [11, 21]);
        assert_eq!(cookies(&member), [11, 21]);

        // One unread process of either owner and neither is identified.
        let mut foreign = listener_of(1001, 40);
        let mut scan = made_up(vec![named, foreign], &[]);
        scan.cut.insert(1001);
        let who = describe(&scan, &named).who;
        assert_eq!(who, Who::Unidentified(Why::Incomplete));

        // A connected UDP socket is chosen by its peer.
        let mut open = named;
        open.protocol = Protocol::Udp;
        open.info.state = 7;
        foreign = open;
        foreign.info.state = 1;
        foreign.info.cookie = Some(99);
        let scan = made_up(vec![open, foreign], &[]);
        assert_eq!(describe(&scan, &open).cookies, [11]);
        assert_eq!(describe(&scan, &foreign).cookies, [99]);
    }

    /// Two listeners of one SO_REUSEPORT group, each in its own process: the
    /// kernel names one, a selector could choose the other.
    #[test]
    fn a_real_reuseport_group_names_the_holders_of_all_members() {
        let bind = |port| -> TcpListener {
            use socket2::{Domain, Socket, Type};
            let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
            socket.set_reuse_port(true).unwrap();
            let local: std::net::SocketAddr = (Ipv4Addr::LOCALHOST, port).into();
            socket.bind(&local.into()).unwrap();
            socket.listen(8).unwrap();
            socket.into()
        };
        let mine = bind(0);
        let theirs = bind(mine.local_addr().unwrap().port());
        let sh = fs::canonicalize("/bin/sh").unwrap();
        let _held = hold(&sh, &theirs);
        drop(theirs);
        let Some(scan) = scan() else { return };
        let receiver = describe(&scan, &socket_of(&scan, &mine));
        let mut both = [fs::read_link("/proc/self/exe").unwrap(), sh];
        both.sort();
        assert_eq!(names(&receiver), both);
        assert_eq!(receiver.cookies.len(), 2);
    }

    #[test]
    fn a_socket_knows_the_unit_it_was_created_in() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let Some(scan) = scan() else { return };
        let mine = fs::read_to_string("/proc/self/cgroup").unwrap();
        let mine = mine.lines().find_map(|l| l.strip_prefix("0::/"));
        let socket = socket_of(&scan, &listener);
        if socket.info.cgroup.is_none() || mine.is_none() {
            eprintln!("skipped: no unified cgroup hierarchy here");
            return;
        }
        assert_eq!(
            scan.unit(&socket),
            unit_at(Path::new(mine.unwrap())).as_ref()
        );
    }

    // -- the helper thread ---------------------------------------------------

    fn info_of(fd: &impl std::os::fd::AsRawFd) -> SockInfo {
        let inode = inode(fd);
        let all = sock_diag::listeners().unwrap();
        all.iter().find(|s| s.info.inode == inode).unwrap().info
    }

    fn wait_for(receivers: &Receivers, socket: &SockInfo) -> Arc<Receiver> {
        let mut found = None;
        until("an answer", || {
            found = receivers.look(socket, None);
            found.is_some()
        });
        found.unwrap()
    }

    /// The real pass of [`scan`], counted.
    fn counted() -> (Receivers, Arc<AtomicUsize>) {
        let passes = Arc::new(AtomicUsize::new(0));
        let count = passes.clone();
        let receivers = Receivers::spawn_with(move |first, _| {
            count.fetch_add(1, Ordering::Relaxed);
            Scan::read(first).map(undisturbed)
        });
        (receivers.unwrap(), passes)
    }

    #[test]
    fn a_socket_is_searched_once_and_again_when_its_holders_change() {
        if scan().is_none() {
            return;
        }
        let (receivers, passes) = counted();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sh = fs::canonicalize("/bin/sh").unwrap();
        let shell = hold(&sh, &listener);
        let socket = info_of(&listener);
        assert!(
            receivers.look(&socket, None).is_none(),
            "nothing is known yet"
        );
        let both = wait_for(&receivers, &socket);
        assert_eq!(names(&both).len(), 2);
        assert!(both.still_receives(&socket));
        for _ in 0..10 {
            assert!(receivers.look(&socket, None).is_some());
        }
        assert_eq!(passes.load(Ordering::Relaxed), 1);
        assert!(receivers.works());

        // One holder exits: the answer goes with it at the next check.
        drop(shell);
        assert!(!both.still_receives(&socket));
        until("the answer is forgotten", || {
            receivers.look(&socket, None).is_none()
        });
        let mine = wait_for(&receivers, &socket);
        assert_eq!(names(&mine).len(), 1);
        assert_eq!(passes.load(Ordering::Relaxed), 2);

        // Another socket on the port is not the one that was judged.
        let port = listener.local_addr().unwrap();
        drop(listener);
        until("no other test's child still has the socket", || {
            let all = sock_diag::listeners().unwrap();
            all.iter().all(|s| s.info.cookie != socket.cookie)
        });
        let again = TcpListener::bind(port).unwrap();
        assert!(!mine.still_receives(&info_of(&again)));

        // A socket that is gone is searched for once and not again.
        until("the answer is forgotten", || {
            receivers.look(&socket, None).is_none()
        });
        let gone = wait_for(&receivers, &socket);
        assert_eq!(gone.who, Who::Unidentified(Why::Gone));
        std::thread::sleep(PASS_GAP * 2);
        assert!(receivers.look(&socket, None).is_some());
        assert_eq!(passes.load(Ordering::Relaxed), 3);
    }

    /// An answer is good for ten seconds, and a program can be handed the
    /// socket in the meantime.
    #[test]
    fn an_answer_from_before_does_not_do_for_somebody_who_asks_for_a_new_one() {
        if scan().is_none() {
            return;
        }
        let (receivers, passes) = counted();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = info_of(&listener);
        assert_eq!(names(&wait_for(&receivers, &socket)).len(), 1);
        let sh = fs::canonicalize("/bin/sh").unwrap();
        let _shell = hold(&sh, &listener);
        let since = Some(Instant::now());
        assert_eq!(names(&receivers.look(&socket, None).unwrap()).len(), 1);
        assert!(receivers.look(&socket, since).is_none());
        let mut found = None;
        until("a new answer", || {
            found = receivers.look(&socket, since);
            found.is_some()
        });
        assert_eq!(names(&found.unwrap()).len(), 2);
        assert_eq!(passes.load(Ordering::Relaxed), 2);
        // It is what everybody gets from now on.
        assert_eq!(names(&receivers.look(&socket, None).unwrap()).len(), 2);
    }

    #[test]
    fn questions_that_arrive_together_share_a_pass() {
        if scan().is_none() {
            return;
        }
        let (receivers, passes) = counted();
        let listeners: Vec<_> = (0..5)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let sockets: Vec<_> = listeners.iter().map(info_of).collect();
        wait_for(&receivers, &sockets[0]);
        // These four wait for the gap after the first pass to end.
        for socket in &sockets[1..] {
            receivers.look(socket, None);
        }
        for socket in &sockets[1..] {
            wait_for(&receivers, socket);
        }
        // Two, unless this thread was held up between the questions.
        assert!(passes.load(Ordering::Relaxed) < sockets.len());
    }

    /// A server that was just built, and whose first visitor arrives before
    /// the file has settled.
    #[test]
    fn a_program_just_copied_is_answered_for_with_its_digest() {
        if scan().is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("server");
        let (receivers, _) = counted();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = info_of(&listener);
        fs::copy("/bin/sh", &copy).unwrap();
        let _server = hold(&copy, &listener);
        drop(listener);
        let found = wait_for(&receivers, &socket);
        let Who::Programs(programs) = &found.who else {
            panic!("{:?}", found.who);
        };
        assert_eq!(programs.len(), 1);
        assert_eq!(programs[0].exe, copy);
        let digest = crate::process_resolve::sha256_file(&copy, u64::MAX);
        assert_eq!(programs[0].sha256, digest);
        assert!(digest.is_some());
    }

    /// The file of a server is touched again and again. The visitor is not
    /// kept waiting for ever: the program is named without a digest.
    #[test]
    fn a_program_whose_file_keeps_changing_is_answered_for_without_a_digest() {
        use std::os::unix::fs::PermissionsExt as _;
        if scan().is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("server");
        let (receivers, _) = counted();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = info_of(&listener);
        fs::copy("/bin/sh", &copy).unwrap();
        let _server = hold(&copy, &listener);
        drop(listener);
        let stop = std::sync::atomic::AtomicBool::new(false);
        let found = std::thread::scope(|s| {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    fs::set_permissions(&copy, fs::Permissions::from_mode(0o755)).unwrap();
                    std::thread::sleep(Duration::from_millis(1));
                }
            });
            let found = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                wait_for(&receivers, &socket)
            }));
            stop.store(true, Ordering::Relaxed);
            found.unwrap()
        });
        // Read while it changed, the image can also have no name at all.
        if let Who::Programs(programs) = &found.who {
            assert!(programs.iter().all(|p| p.sha256.is_none()), "{programs:?}");
        } else {
            panic!("{:?}", found.who);
        }
    }

    /// A descriptor on its way through an AF_UNIX socket is in no process's
    /// table, and its owner can take it back and accept.
    #[test]
    fn a_listener_hidden_in_a_message_has_no_holder_and_is_not_the_kernels() {
        if scan().is_none() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = info_of(&listener);
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let fd = listener.as_raw_fd();
        let mut byte = 0u8;
        let mut data = libc::iovec {
            iov_base: std::ptr::from_mut(&mut byte).cast(),
            iov_len: 1,
        };
        let mut control = [0u64; 8];
        // SAFETY: a zeroed msghdr is valid. The buffers it points to outlive
        // the call, and `control` is large enough and aligned for one header
        // with one descriptor.
        unsafe {
            let mut message: libc::msghdr = std::mem::zeroed();
            message.msg_iov = &mut data;
            message.msg_iovlen = 1;
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = libc::CMSG_SPACE(4) as _;
            let header = libc::CMSG_FIRSTHDR(&message);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(4) as _;
            libc::CMSG_DATA(header).cast::<i32>().write_unaligned(fd);
            assert_eq!(libc::sendmsg(a.as_raw_fd(), &message, 0), 1);
        }
        drop(listener);
        let scan = scan().unwrap();
        let (receiver, _) = scan.describe(socket.cookie.unwrap(), 0, later());
        let expected = match uid() {
            0 => Who::Kernel,
            _ => Who::Unidentified(Why::Hidden),
        };
        assert_eq!(receiver.who, expected);
    }

    #[test]
    fn a_failed_pass_and_a_dead_helper_never_name_a_program() {
        let socket = listener_of(1000, 7).info;
        let failed = Who::Unidentified(Why::Failed);
        let failing = Receivers::spawn_with(|_, _| Err(io::ErrorKind::TimedOut.into())).unwrap();
        let answer = wait_for(&failing, &socket);
        assert_eq!((&answer.who, answer.uid), (&failed, 1000));

        let dying = Receivers::spawn_with(|_, _| panic!("on purpose")).unwrap();
        assert!(dying.look(&socket, None).is_none());
        until("the helper is dead", || dying.helper.is_finished());
        assert!(!dying.works());
        assert_eq!(dying.look(&socket, None).unwrap().who, failed, "at once");
    }

    /// A listener of this process that passes for one of the user `uid`, and
    /// the pass that finds it.
    fn mine(uid: u32) -> (TcpListener, LocalSocket) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut socket = listener_of(uid, inode(&listener));
        socket.local.1 = listener.local_addr().unwrap().port();
        (listener, socket)
    }

    fn found(sockets: &[(TcpListener, LocalSocket)]) -> Scan {
        let me = std::process::id();
        let held: Vec<_> = sockets
            .iter()
            .map(|(listener, s)| (s.info.inode, vec![(me, listener.as_raw_fd())]))
            .collect();
        made_up(sockets.iter().map(|(_, s)| *s).collect(), &held)
    }

    /// One user can fill a pass. The others' programs stay known, and theirs
    /// are read before anybody's nobody asked about.
    #[test]
    fn a_pass_somebody_else_filled_does_not_replace_a_good_answer() {
        let sockets = [mine(1001), mine(1002), mine(1003), mine(1004)];
        let [quiet, loud, late, last] = sockets.each_ref().map(|(_, s)| s.info);
        let (tell, orders) = mpsc::channel();
        let receivers = Receivers::spawn_with(move |first, _| {
            tell.send(first.to_vec()).unwrap();
            let mut scan = found(&sockets);
            // Whoever is not asked about first is not read.
            scan.cut.extend(1001..=1004);
            scan.cut.remove(&first[0]);
            Ok(scan)
        })
        .unwrap();
        let known = wait_for(&receivers, &quiet);
        assert_eq!(names(&known).len(), 1);
        assert_eq!(orders.recv().unwrap(), [1001]);

        let other = wait_for(&receivers, &loud);
        assert_eq!(names(&other).len(), 1);
        assert_eq!(orders.recv().unwrap(), [1002, 1001], "after those asked");
        let still = receivers.look(&quiet, None).unwrap();
        assert!(Arc::ptr_eq(&known, &still), "with the age it had");

        // Nobody has asked for the first two since.
        wait_for(&receivers, &late);
        assert_eq!(orders.recv().unwrap(), [1003, 1001, 1002]);
        wait_for(&receivers, &last);
        assert_eq!(orders.recv().unwrap(), [1004, 1003]);
    }

    #[test]
    fn an_answer_that_only_says_the_pass_was_too_short_does_not_last() {
        let now = Instant::now();
        let lasts = |who| Receiver::new(now, 5, None, who).until - now;
        let soon = [Why::Incomplete, Why::Failed].map(|why| lasts(Who::Unidentified(why)));
        assert!(soon.iter().all(|t| *t < 2 * INCOMPLETE_TTL), "{soon:?}");
        assert_eq!(lasts(Who::Unidentified(Why::Gone)), ENTRY_TTL);
        assert_eq!(lasts(Who::Kernel), ENTRY_TTL);
    }

    /// A master of one user listens, and a worker that runs as another one
    /// has inherited the socket, like those of a mail server.
    #[test]
    fn an_answer_without_the_other_users_programs_says_so() {
        const MASTER: u32 = 0;
        const WORKER: u32 = 125;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sh = fs::canonicalize("/bin/sh").unwrap();
        let worker = hold(&sh, &listener);
        // The real processes, with made-up owners.
        let proc = tempfile::tempdir().unwrap();
        for (pid, uid) in [(std::process::id(), MASTER), (worker.0.id(), WORKER)] {
            let dir = proc.path().join(pid.to_string());
            fs::create_dir(&dir).unwrap();
            for name in ["fd", "stat", "exe", "mountinfo"] {
                symlink(format!("/proc/{pid}/{name}"), dir.join(name)).unwrap();
            }
            let status = format!("PPid:\t1\nUid:\t{uid}\t0\t0\t0\nGid:\t0\t0\t0\t0\n");
            fs::write(dir.join("status"), status).unwrap();
        }
        let socket = listener_of(MASTER, inode(&listener));
        let (go, wait) = mpsc::channel::<()>();
        let receivers = Receivers::spawn_with(move |first, after| {
            let mut scan = Scan::new(Instant::now(), vec![socket]);
            let mut held_up = |scan: &Scan, uid, deadline| {
                after(scan, uid, deadline);
                wait.recv().unwrap();
            };
            scan.walk(proc.path(), first, &Instant::now, &mut held_up)?;
            Ok(scan)
        })
        .unwrap();
        let me = fs::read_link("/proc/self/exe").unwrap();
        let early = wait_for(&receivers, &socket.info);
        assert_eq!((names(&early), early.partial), (vec![me.clone()], true));
        go.send(()).unwrap();
        let mut whole = early;
        until("the end of the pass", || {
            whole = wait_for(&receivers, &socket.info);
            !whole.partial
        });
        let mut both = [me, sh];
        both.sort();
        assert_eq!(names(&whole), both);
    }

    /// What was found before the end does not stand when the end says that it
    /// is not known.
    #[test]
    fn a_partial_answer_gives_way_to_any_later_one() {
        let start = Instant::now();
        let mut state = State::default();
        let mut early = Receiver::new(start, 5, None, Who::Programs(vec![Process::unknown(7)]));
        early.partial = true;
        state.publish(1, early);
        state.publish(1, Receiver::unidentified(start, 5, Why::Incomplete));
        assert_eq!(state.known[&1].who, Who::Unidentified(Why::Incomplete));
    }

    /// A click has a new pass made for a socket that is known. Whoever else
    /// calls it meanwhile is let in by what is known, and does not wait.
    #[test]
    fn a_partial_answer_does_not_take_the_place_of_a_whole_one() {
        let sockets = [mine(1001)];
        let socket = sockets[0].1.info;
        let (go, wait) = mpsc::channel::<()>();
        let (tell, at_the_end) = mpsc::channel();
        let receivers = Receivers::spawn_with(move |_, after| {
            let scan = found(&sockets);
            after(&scan, 1001, later());
            tell.send(()).unwrap();
            wait.recv().unwrap();
            Ok(scan)
        })
        .unwrap();
        assert!(receivers.look(&socket, None).is_none());
        go.send(()).unwrap();
        let mut known = wait_for(&receivers, &socket);
        until("the end of the pass", || {
            known = wait_for(&receivers, &socket);
            !known.partial
        });
        at_the_end.recv().unwrap();

        let click = Some(Instant::now());
        assert!(receivers.look(&socket, click).is_none());
        at_the_end.recv().unwrap();
        let meanwhile = receivers.look(&socket, None).unwrap();
        assert!(Arc::ptr_eq(&known, &meanwhile));
        assert!(receivers.look(&socket, click).is_none(), "still searched");
        assert!(receivers.shared.state.lock().asked.is_empty(), "not twice");
        go.send(()).unwrap();
        until("the answer to the click", || {
            receivers.look(&socket, click).is_some()
        });
    }

    #[test]
    fn a_users_answer_does_not_wait_for_the_end_of_the_pass() {
        let sockets = [mine(1001), mine(1002)];
        let [first, second] = sockets.each_ref().map(|(_, s)| s.info);
        let (go, wait) = mpsc::channel::<()>();
        let receivers = Receivers::spawn_with(move |_, after| {
            let mut scan = found(&sockets);
            scan.cut.insert(1002);
            after(&scan, 1001, later());
            after(&scan, 1002, later());
            wait.recv().unwrap();
            scan.cut.clear();
            Ok(scan)
        })
        .unwrap();
        // Both in one pass: the first look only wakes the helper up.
        let mut state = receivers.shared.state.lock();
        state
            .asked
            .extend([first, second].map(|s| (s.cookie.unwrap(), s.uid)));
        drop(state);
        receivers.shared.wake.notify_one();
        let early = wait_for(&receivers, &first);
        assert_eq!((names(&early).len(), early.partial), (1, true));
        assert!(receivers.shared.state.lock().at_work.is_some());
        assert!(
            receivers.look(&second, None).is_none(),
            "he is not read yet"
        );
        go.send(()).unwrap();
        assert_eq!(names(&wait_for(&receivers, &second)).len(), 1);
    }

    #[test]
    fn a_user_has_a_limited_number_of_answers() {
        let mut state = State::default();
        let start = Instant::now();
        let kernel =
            |n: u64, uid| Receiver::new(start + Duration::from_millis(n), uid, None, Who::Kernel);
        state.publish(5000, kernel(0, 6));
        let last = MAX_KNOWN as u64 + 10;
        for n in 1..=last {
            state.publish(n, kernel(n, 5));
        }
        assert_eq!(state.known.len(), MAX_KNOWN + 1);
        assert!(state.known.contains_key(&5000), "another user's");
        assert!(state.known.contains_key(&last) && !state.known.contains_key(&10));
        // Not the one that was just searched for, though it lasts less.
        let short = Receiver::unidentified(start, 5, Why::Incomplete);
        state.publish(9000, short);
        assert!(state.known.contains_key(&9000));
        assert_eq!(state.known.len(), MAX_KNOWN + 1);
    }

    /// The image of a program on a dead NFS, for example.
    #[test]
    fn a_helper_that_waits_for_ever_is_reported_and_can_come_back() {
        if scan().is_none() {
            return;
        }
        let sockets = [mine(1001)];
        let socket = sockets[0].1.info;
        let (go, wait) = mpsc::channel::<()>();
        let receivers = Receivers::spawn_with(move |_, _| {
            wait.recv().unwrap();
            Ok(found(&sockets))
        })
        .unwrap();
        assert!(receivers.look(&socket, None).is_none());
        until("the pass has started", || {
            receivers.shared.state.lock().at_work.is_some()
        });
        assert!(receivers.works() && receivers.look(&socket, None).is_none());
        receivers.shared.state.lock().at_work = Some(Instant::now() - STUCK);
        assert!(!receivers.works());
        let answer = receivers.look(&socket, None).expect("at once");
        assert_eq!(answer.who, Who::Unidentified(Why::Failed));

        go.send(()).unwrap();
        until("the program is named", || {
            let answer = receivers.look(&socket, None);
            answer.is_some_and(|a| matches!(a.who, Who::Programs(_)))
        });
        until("the helper rests", || receivers.works());
    }

    #[test]
    fn the_packet_thread_looks_at_a_limited_number_of_holders() {
        let sockets = [mine(1001)];
        let mut receiver = describe(&found(&sockets), &sockets[0].1);
        let one = receiver.holders[0].clone();
        let info = &sockets[0].1.info;
        receiver.holders = vec![one.clone(); MAX_RECHECKED];
        assert!(receiver.still_receives(info));
        receiver.holders.push(one);
        assert!(!receiver.still_receives(info));
    }

    // -- not in the ordinary run ---------------------------------------------

    /// Prints what a pass costs here. As any user:
    /// `cargo test --release -p cfc-daemon --lib measure_one_pass -- --ignored --nocapture`
    #[test]
    #[ignore = "a measurement, not a check"]
    fn measure_one_pass() {
        let mut times: Vec<_> = (0..50)
            .map(|_| {
                let start = Instant::now();
                let scan = Scan::read(&[uid()]).unwrap();
                let pass = start.elapsed();
                let start = Instant::now();
                let units = read_units(&crate::ebpf::cgroup::v2_root().unwrap()).len();
                (pass, start.elapsed(), scan.sockets.len(), units, scan.cut)
            })
            .collect();
        times.sort_by_key(|t| t.0);
        let (min, median, max) = (&times[0], &times[25], &times[49]);
        println!(
            "pass: min {:?}, median {:?}, max {:?}; {} sockets, uids not read in full: {:?}",
            min.0, median.0, max.0, median.2, median.4
        );
        times.sort_by_key(|t| t.1);
        println!("units: median {:?}, {} cgroups", times[25].1, times[25].3);
    }

    /// One user has 990 processes that share 200 listeners, somebody contacts
    /// all of them, and a program of root is searched for meanwhile. Needs
    /// root for the other uid. In a VM, or in a namespace with subordinate
    /// uids, where pid 1 must not be the test:
    /// `unshare -r --map-auto -pf --mount-proc sh -c '<test binary>
    /// --ignored a_crowd_of_holders --nocapture; true'`
    #[test]
    #[ignore = "needs root: run it in a VM or a user namespace"]
    fn a_crowd_of_holders_does_not_hide_another_users_program() {
        const USER: u32 = 54321;
        struct Crowd(Vec<libc::pid_t>);
        impl Drop for Crowd {
            fn drop(&mut self) {
                for pid in &self.0 {
                    // SAFETY: a child of this process that nobody has reaped.
                    unsafe {
                        libc::kill(*pid, libc::SIGKILL);
                        libc::waitpid(*pid, std::ptr::null_mut(), 0);
                    }
                }
            }
        }
        let shared: Vec<_> = (0..200)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        for listener in &shared {
            std::os::unix::fs::fchown(listener, Some(USER), None).unwrap();
        }
        let mut crowd = Crowd(Vec::new());
        for _ in 0..990 {
            // SAFETY: the child only calls setuid and pause, which are
            // async-signal-safe.
            match unsafe { libc::fork() } {
                0 => loop {
                    unsafe {
                        libc::setuid(USER);
                        libc::pause();
                    }
                },
                pid => crowd.0.push(pid),
            }
        }
        let start = Instant::now();
        let scan = Scan::read(&[USER]).unwrap();
        println!("one pass: {:?}", start.elapsed());
        let sockets: Vec<_> = shared.iter().map(info_of).collect();
        assert!(sockets.iter().all(|s| s.uid == USER));
        let start = Instant::now();
        let holders: usize = sockets
            .iter()
            .map(|s| scan.describe(s.cookie.unwrap(), 0, later()).0)
            .map(|receiver| receiver.processes().count())
            .sum();
        println!("{holders} holders named in {:?}", start.elapsed());

        let receivers = Receivers::spawn().unwrap();
        for _ in 0..8 {
            for socket in &sockets {
                receivers.look(socket, None);
            }
            std::thread::sleep(PASS_GAP / 2);
            let alone = TcpListener::bind("127.0.0.1:0").unwrap();
            let alone = info_of(&alone);
            let start = Instant::now();
            let mut looks = Duration::ZERO;
            let mut answer = None;
            until("an answer", || {
                let look = Instant::now();
                for socket in &sockets {
                    receivers.look(socket, None);
                }
                looks = looks.max(look.elapsed());
                answer = receivers.look(&alone, None).filter(|r| !r.partial);
                answer.is_some()
            });
            let took = start.elapsed();
            println!("answered in {took:?}, 200 looks took {looks:?} at most");
            assert_eq!(names(&answer.unwrap()).len(), 1);
            // Within what a held packet waits.
            assert!(took < TWO_PASSES);
        }
    }

    /// Needs root, for another uid and its descriptor limit: see above.
    #[test]
    #[ignore = "needs root: run it in a VM or a user namespace"]
    fn another_users_descriptors_do_not_hide_this_users_programs() {
        use std::os::unix::process::CommandExt as _;
        const COPIES: u64 = 524_000;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut crowd = Vec::new();
        for _ in 0..2 {
            let mut command = Command::new("/bin/sh");
            command
                .args(crate::process_resolve::SH_WAITS)
                .stdin(Stdio::piped())
                .uid(54321);
            // SAFETY: setrlimit, dup and fcntl are async-signal-safe and
            // touch only the child.
            unsafe {
                command.pre_exec(|| {
                    let limit = libc::rlimit {
                        rlim_cur: COPIES + 100,
                        rlim_max: COPIES + 100,
                    };
                    if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    for _ in 0..COPIES {
                        if libc::dup(0) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }
            crowd.push(Reaped(command.spawn().unwrap()));
        }
        let start = Instant::now();
        let scan = Scan::read(&[uid()]).unwrap();
        println!(
            "pass with 2 x {COPIES} foreign descriptors: {:?}",
            start.elapsed()
        );
        assert!(!scan.is_complete_for(54321));
        assert!(scan.is_complete_for(uid()));
        let receiver = describe(&scan, &socket_of(&scan, &listener));
        assert_eq!(names(&receiver).len(), 1);

        // Nor while somebody contacts a listener of theirs all the time.
        let theirs = TcpListener::bind("127.0.0.1:0").unwrap();
        std::os::unix::fs::fchown(&theirs, Some(54321), None).unwrap();
        let (theirs, mine) = (info_of(&theirs), info_of(&listener));
        let receivers = Receivers::spawn().unwrap();
        receivers.look(&theirs, None);
        std::thread::sleep(PASS_GAP / 2);
        let start = Instant::now();
        let mut answer = None;
        until("an answer", || {
            receivers.look(&theirs, None);
            answer = receivers.look(&mine, None).filter(|r| !r.partial);
            answer.is_some()
        });
        println!("answered in {:?}", start.elapsed());
        assert_eq!(names(&answer.unwrap()).len(), 1);
        // Within what a held packet waits.
        assert!(start.elapsed() < TWO_PASSES);
    }

    /// Loads the WireGuard module, so in a VM, as root:
    /// `unshare -n <test binary> --ignored a_kernel_socket`
    #[test]
    #[ignore = "needs root and a kernel module: run it in a VM"]
    fn a_kernel_socket_belongs_to_no_program() {
        for args in ["link add cfcwg type wireguard", "link set cfcwg up"] {
            let status = Command::new("ip").args(args.split(' ')).status().unwrap();
            assert!(status.success(), "ip {args}");
        }
        // The namespace has no other socket.
        let scan = Scan::read(&[0]).unwrap();
        assert!(!scan.sockets.is_empty());
        for socket in &scan.sockets {
            assert_eq!(socket.info.uid, 0);
            assert_eq!(describe(&scan, socket).who, Who::Kernel);
        }
    }

    /// Needs root and systemd as pid 1. In a VM:
    /// `sudo <test binary> --ignored a_socket_unit --nocapture`
    #[test]
    #[ignore = "needs root and systemd: run it in a VM"]
    fn a_socket_unit_that_is_not_started_belongs_to_the_manager() {
        let unit = "cfc-test-receivers";
        let run = |program: &str, args: &[&str]| {
            assert!(Command::new(program).args(args).status().unwrap().success());
        };
        run(
            "systemd-run",
            &[
                "--unit",
                unit,
                "--socket-property=ListenStream=127.0.0.1:54322",
                "/usr/bin/sleep",
                "60",
            ],
        );
        let scan = Scan::read(&[0]).unwrap();
        let local: (IpAddr, u16) = (Ipv4Addr::LOCALHOST.into(), 54322);
        let socket = scan.sockets.iter().find(|s| s.local == local).copied();
        let receiver = socket.map(|s| describe(&scan, &s));
        run("systemctl", &["stop", &format!("{unit}.socket")]);
        let receiver = receiver.expect("the socket is listed");
        assert!(
            matches!(&receiver.who, Who::Manager(p) if p.pid == 1),
            "{receiver:?}"
        );
        let unit = Unit {
            name: format!("{unit}.socket"),
            system: true,
        };
        assert_eq!(receiver.unit, Some(unit));
    }
}
