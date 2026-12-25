//! Who receives an inbound connection: every program that holds the socket
//! the packet is for.
//!
//! The kernel names the socket in a few microseconds
//! ([`crate::sock_diag::receiver`]). Finding who holds it takes a pass over
//! the descriptors of every process, tens of milliseconds, so one helper
//! thread does that and publishes the answer by socket cookie. The packet
//! worker keeps the packet meanwhile and looks again on its beat.
//!
//! Nothing calls [`Receivers`] yet: the inbound packet worker will.
//! `crate::ssh_ports` reads a [`Scan`] directly.
//!
//! What this cannot see: a listener kept only in the queue of an AF_UNIX
//! socket or in an io_uring file table has no descriptor. A socket of an
//! ordinary user without a holder is therefore [`Why::Hidden`], never "no
//! program". A program that is handed the socket after a pass is not noticed
//! before the next one.

use crate::process_resolve::{status_ids, Holder};
use crate::sock_diag::{self, LocalSocket, SockInfo};
use cfc_core::Process;
use parking_lot::{Condvar, Mutex};
use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::{CString, OsStr};
use std::fs;
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirEntryExt as _, MetadataExt as _};
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tracing::{debug, warn};

// None of the numbers below comes from a measurement. Each one refuses the
// connection when it is too small.

/// How long an answer stays good. Until then only the holders it names are
/// looked at again.
const ENTRY_TTL: Duration = Duration::from_secs(10);

/// Least time between two passes, and between two checks of one answer.
const PASS_GAP: Duration = Duration::from_millis(250);

/// How long one pass spends on the processes of one user. Each has its own,
/// so that a user with a million descriptors only hides his own sockets.
const UID_BUDGET: Duration = Duration::from_secs(2);

/// How long one pass spends on everybody. One user can own processes under
/// 65536 subordinate uids, and a held packet waits for 3 s at most.
const PASS_BUDGET: Duration = Duration::from_millis(2500);

/// Most processes and most distinct images one socket may have.
const MAX_HOLDERS: usize = 1000;
const MAX_IMAGES: usize = 8;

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
    /// The sockets the kernel may choose among for this one.
    cookies: Vec<u64>,
    holders: Vec<Holder>,
    /// When the pass started.
    at: Instant,
    checked: Mutex<Instant>,
}

impl Receiver {
    fn new(at: Instant, uid: u32, unit: Option<Unit>, who: Who) -> Self {
        Self {
            uid,
            unit,
            who,
            cookies: Vec::new(),
            holders: Vec::new(),
            at,
            checked: Mutex::new(Instant::now()),
        }
    }

    /// The pid and start time of every process judged.
    pub fn processes(&self) -> impl Iterator<Item = (u32, u64)> + '_ {
        self.holders.iter().map(Holder::generation)
    }

    /// Whether a held connection may still go to the programs named here.
    /// `now` is the socket the kernel names at this moment. To be asked right
    /// before the packet is let in: another program can have taken the port.
    pub fn still_receives(&self, now: &SockInfo) -> bool {
        now.uid == self.uid
            && now.cookie.is_some_and(|c| self.cookies.contains(&c))
            && self.is_unchanged()
    }

    fn is_unchanged(&self) -> bool {
        self.holders.iter().all(Holder::is_unchanged)
    }

    /// Whether the answer still holds, its holders checked at most once
    /// every [`PASS_GAP`].
    fn is_good(&self, now: Instant) -> bool {
        if now.saturating_duration_since(self.at) >= ENTRY_TTL {
            return false;
        }
        let mut checked = self.checked.lock();
        if now.saturating_duration_since(*checked) < PASS_GAP {
            return true;
        }
        *checked = now;
        self.is_unchanged()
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
#[derive(Default)]
struct State {
    /// Sockets to look up at the next pass, with their uid. As many as the
    /// caller holds packets for.
    asked: HashMap<u64, u32>,
    /// Sockets asked about and not answered yet.
    busy: HashSet<u64>,
    known: HashMap<u64, Arc<Receiver>>,
    stop: bool,
}

impl Receivers {
    pub fn spawn() -> io::Result<Self> {
        Self::spawn_with(Scan::read)
    }

    fn spawn_with(
        scan: impl FnMut(&[u32]) -> io::Result<Scan> + Send + 'static,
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
    /// while it is searched for: hold the packet and ask again.
    ///
    /// Not for a packet the rules decide without the program, nor for a
    /// closed port: this is what starts a pass.
    pub fn look(&self, socket: &SockInfo) -> Option<Arc<Receiver>> {
        let cookie = socket.cookie?;
        let mut state = self.shared.state.lock();
        if let Some(known) = state.known.get(&cookie) {
            if known.is_good(Instant::now()) {
                return Some(known.clone());
            }
            state.known.remove(&cookie);
        }
        if !state.busy.contains(&cookie) && state.asked.insert(cookie, socket.uid).is_none() {
            self.shared.wake.notify_one();
        }
        None
    }

    /// Whether programs can be told at all. When not, a question would have
    /// nobody to name.
    pub fn works(&self) -> bool {
        sock_diag::diag_works() && !self.helper.is_finished()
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
fn run(shared: &Shared, mut scan: impl FnMut(&[u32]) -> io::Result<Scan>) {
    // For the hash budget and the settle time: on another thread `resolve`
    // hashes any file at once, however large and however often it changes.
    crate::provenance::mark_datapath_thread();
    // Sockets whose program was built or copied less than 2 s ago, and when
    // it will have a digest. Each waits once, as in the packet worker.
    let mut settling: HashMap<u64, (u32, Instant)> = HashMap::new();
    let mut last_pass: Option<Instant> = None;
    loop {
        if !sock_diag::diag_works() {
            if let Err(e) = sock_diag::listeners() {
                debug!("receiving programs cannot be identified: {e}");
            }
        }
        let mut state = shared.state.lock();
        let now = Instant::now();
        let due = settling.values().map(|(_, due)| *due).min();
        if state.asked.is_empty() && due.is_none_or(|due| due > now) && !state.stop {
            let until = due.map_or(now + DIAG_RETRY, |due| due.min(now + DIAG_RETRY));
            shared.wake.wait_until(&mut state, until);
            continue;
        }
        if let Some(gap) = last_pass.and_then(|t| (t + PASS_GAP).checked_duration_since(now)) {
            if !gap.is_zero() && !state.stop {
                // Not on the condition: more questions join this pass.
                drop(state);
                std::thread::sleep(gap);
                continue;
            }
        }
        if state.stop {
            return;
        }

        let mut batch = std::mem::take(&mut state.asked);
        state.busy.extend(batch.keys());
        batch.extend(
            settling
                .iter()
                .filter(|(_, (_, due))| *due <= now)
                .map(|(cookie, (uid, _))| (*cookie, *uid)),
        );
        // One pass answers for every socket: the ones already known are
        // renewed with it, or each would need a pass of its own.
        let known: Vec<(u64, u32)> = state
            .known
            .iter()
            .filter(|(cookie, r)| !batch.contains_key(cookie) && !r.cookies.is_empty())
            .map(|(cookie, r)| (*cookie, r.uid))
            .collect();
        drop(state);

        let first: Vec<u32> = batch.values().copied().collect();
        let scan = scan(&first)
            .inspect_err(|e| warn!("cannot look for the programs that receive connections: {e}"));
        let mut found = Vec::new();
        for (cookie, uid) in batch {
            let (receiver, unsettled) = match &scan {
                Ok(scan) => scan.describe(cookie, uid),
                Err(_) => {
                    let failed = Who::Unidentified(Why::Failed);
                    (Receiver::new(Instant::now(), uid, None, failed), None)
                }
            };
            match unsettled {
                Some(left) if !settling.contains_key(&cookie) => {
                    settling.insert(cookie, (uid, Instant::now() + left + SETTLE_MARGIN));
                }
                _ => {
                    settling.remove(&cookie);
                    found.push((cookie, receiver));
                }
            }
        }
        if let Ok(scan) = &scan {
            for (cookie, uid) in known {
                // An image without its digest yet: the old answer stays.
                if let (receiver, None) = scan.describe(cookie, uid) {
                    found.push((cookie, receiver));
                }
            }
        }
        last_pass = Some(Instant::now());

        let mut state = shared.state.lock();
        state.known.retain(|_, r| r.at.elapsed() < ENTRY_TTL);
        for (cookie, receiver) in found {
            state.busy.remove(&cookie);
            state.known.insert(cookie, Arc::new(receiver));
        }
    }
}

/// Holders by socket inode: the pid and one descriptor of each.
type Held = HashMap<u64, Vec<(u32, i32)>>;

/// What one pass over the sockets and the descriptors found.
pub(crate) struct Scan {
    started: Instant,
    pub(crate) sockets: Vec<LocalSocket>,
    held: Held,
    /// Users of whom a process was unreadable or not read in full.
    cut: HashSet<u32>,
    /// The service manager: pid 1 under systemd, which hands out sockets.
    manager: Option<u32>,
    units: OnceCell<HashMap<u64, Unit>>,
}

impl Scan {
    /// One pass, the processes of the users in `first` before the others.
    pub(crate) fn read(first: &[u32]) -> io::Result<Self> {
        let started = Instant::now();
        let sockets = sock_diag::listeners()?;
        let mut held = Held::new();
        for socket in sockets.iter().filter(|s| s.info.inode != 0) {
            held.insert(socket.info.inode, Vec::new());
        }
        let cut = walk(Path::new("/proc"), first, &mut held, &Instant::now)?;
        Ok(Self {
            started,
            sockets,
            held,
            cut,
            // The test of sd_booted(3).
            manager: Path::new("/run/systemd/system").exists().then_some(1),
            units: OnceCell::new(),
        })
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
    /// them can have a digest. `uid` is only for a socket that is gone.
    fn describe(&self, cookie: u64, uid: u32) -> (Receiver, Option<Duration>) {
        let named = self.sockets.iter().find(|s| s.info.cookie == Some(cookie));
        let Some(socket) = named else {
            let gone = Who::Unidentified(Why::Gone);
            return (Receiver::new(self.started, uid, None, gone), None);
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
                let who = if holders.first().is_some_and(|h| self.is_manager(h)) {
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
                    holders.extend(Holder::read(*pid, *fd, inode));
                }
                if pids.len() > MAX_HOLDERS {
                    return Err(Why::TooMany);
                }
            }
        }
        // Only a socket that no process at all holds passes for one of the
        // kernel's. Not one that was let go of within this pass, nor one that
        // a setuid program could hold, read on the time of a user who used
        // his up.
        if holders.is_empty() && !(pids.is_empty() && self.cut.is_empty()) {
            return Err(Why::Incomplete);
        }
        let (managers, others): (Vec<_>, Vec<_>) =
            holders.into_iter().partition(|h| self.is_manager(h));
        let holders = if others.is_empty() { managers } else { others };
        let mut images = HashSet::new();
        let mut programs = Vec::new();
        for holder in &holders {
            if images.insert(holder.program()) {
                programs.push(*holder);
            }
            if images.len() > MAX_IMAGES {
                return Err(Why::TooMany);
            }
        }
        Ok((holders, programs))
    }

    /// Pid 1, or a user's instance of the same image.
    fn is_manager(&self, holder: &Holder) -> bool {
        self.manager
            .is_some_and(|pid| holder.generation().0 == pid || holder.runs_image_of(pid))
    }
}

/// Fills `held` from the descriptors of every process under `proc`, and
/// returns the users of whom not everything could be read.
///
/// The users in `first` come first, then by ascending uid: root and the
/// services before people, people before subordinate uids.
fn walk(
    proc: &Path,
    first: &[u32],
    held: &mut Held,
    clock: &dyn Fn() -> Instant,
) -> io::Result<HashSet<u32>> {
    let mut cut = HashSet::new();
    let mut by_uid: BTreeMap<(bool, u32), Vec<u32>> = BTreeMap::new();
    for entry in fs::read_dir(proc)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        match real_uid(&entry.path()) {
            Ok(uid) => by_uid
                .entry((!first.contains(&uid), uid))
                .or_default()
                .push(pid),
            Err(e) if is_gone(&e) => {}
            Err(_) => cut.extend(entry.metadata().map(|m| m.uid())),
        }
    }
    let end = clock() + PASS_BUDGET;
    for ((_, uid), pids) in by_uid {
        let deadline = end.min(clock() + UID_BUDGET);
        for pid in pids {
            if !read_descriptors(proc, pid, held, deadline, clock) {
                cut.insert(uid);
            }
        }
    }
    Ok(cut)
}

/// The real uid of a process. Not the effective one: a user can start a
/// setuid program with a full descriptor table, which would then be read on
/// root's time.
fn real_uid(process: &Path) -> io::Result<u32> {
    let status = fs::read(process.join("status"))?;
    status_ids(&String::from_utf8_lossy(&status))
        .map(|(_, uid, _, _)| uid)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// Adds the sockets one process holds to `held`. False when the process was
/// unreadable or the deadline came first; one that is gone holds nothing.
fn read_descriptors(
    proc: &Path,
    pid: u32,
    held: &mut Held,
    deadline: Instant,
    clock: &dyn Fn() -> Instant,
) -> bool {
    if clock() >= deadline {
        return false;
    }
    let dir = proc.join(pid.to_string()).join("fd");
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
        let Some(holders) = held.get_mut(&inode) else {
            continue;
        };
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
        system: slices == ["system.slice"],
        name: name.into_owned(),
    })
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    // -- the walk ------------------------------------------------------------

    /// A process in a directory that stands in for /proc.
    fn process(proc: &Path, pid: u32, uids: &str, sockets: &[u64]) {
        let dir = proc.join(pid.to_string());
        fs::create_dir_all(dir.join("fd")).unwrap();
        let status = format!("Name:\tx\nPPid:\t1\nUid:\t{uids}\nGid:\t0\t0\t0\t0\n");
        fs::write(dir.join("status"), status).unwrap();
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
        let mut held: Held = wanted.iter().map(|i| (*i, Vec::new())).collect();
        let now = Cell::new(Instant::now());
        let clock = || {
            now.set(now.get() + tick);
            now.get()
        };
        let cut = walk(proc, first, &mut held, &clock).unwrap();
        for holders in held.values_mut() {
            holders.sort_unstable();
        }
        (held, cut)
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
        process(proc, 20, "1000\t1000\t1000\t1000", &[99; 40]);
        // The same user's setuid program is his, not root's.
        process(proc, 21, "1000\t0\t0\t0", &[99; 40]);
        process(proc, 30, "1001\t1001\t1001\t1001", &[71]);
        // Subordinate uids of the same user, each with a budget of its own.
        for pid in 100..110 {
            process(proc, pid, "100001\t0\t0\t0", &[99; 40]);
        }
        process(proc, 110, "100002\t0\t0\t0", &[72]);

        let tick = UID_BUDGET / 40;
        let (held, cut) = walk_at(proc, &[], &[70, 71, 72], tick);
        assert_eq!(held[&70], [(1, 0)]);
        assert!(cut.contains(&1000) && !cut.contains(&0));
        assert!(held[&72].is_empty(), "the pass itself is bounded too");
        assert!(cut.contains(&100_002));
        // The user asked about is read before the one who fills the pass.
        let (held, cut) = walk_at(proc, &[1001], &[71], tick);
        assert_eq!(held[&71], [(30, 0)]);
        assert!(cut.contains(&1000) && !cut.contains(&1001));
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
        scan.describe(socket.info.cookie.unwrap(), 0).0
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

    /// A pass that found `socket` and says `pids` hold it.
    fn made_up(sockets: Vec<LocalSocket>, held: &[(u64, Vec<(u32, i32)>)]) -> Scan {
        Scan {
            started: Instant::now(),
            sockets,
            held: held.iter().cloned().collect(),
            cut: HashSet::new(),
            manager: None,
            units: OnceCell::new(),
        }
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
        // It had a holder a moment ago.
        let exited = vec![(u32::MAX, 3)];
        assert_eq!(who(0, exited, &[]), unidentified(Why::Incomplete));
        let crowd: Vec<_> = (0..=MAX_HOLDERS as u32).map(|n| (n + 1, 3)).collect();
        assert_eq!(who(0, crowd, &[]), unidentified(Why::TooMany));
        let scan = made_up(vec![], &[]);
        assert_eq!(scan.describe(9, 5).0.who, unidentified(Why::Gone));
        assert_eq!(scan.describe(9, 5).0.uid, 5);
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
        let who = |held: &[(u32, i32)], manager| {
            let mut scan = made_up(vec![socket], &[(socket.info.inode, held.to_vec())]);
            scan.manager = manager;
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
            found = receivers.look(socket);
            found.is_some()
        });
        found.unwrap()
    }

    /// The real pass of [`scan`], counted.
    fn counted() -> (Receivers, Arc<AtomicUsize>) {
        let passes = Arc::new(AtomicUsize::new(0));
        let count = passes.clone();
        let receivers = Receivers::spawn_with(move |first| {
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
        assert!(receivers.look(&socket).is_none(), "nothing is known yet");
        let both = wait_for(&receivers, &socket);
        assert_eq!(names(&both).len(), 2);
        assert!(both.still_receives(&socket));
        for _ in 0..10 {
            assert!(receivers.look(&socket).is_some());
        }
        assert_eq!(passes.load(Ordering::Relaxed), 1);
        assert!(receivers.works());

        // One holder exits: the answer goes with it.
        drop(shell);
        assert!(!both.still_receives(&socket));
        std::thread::sleep(PASS_GAP);
        assert!(receivers.look(&socket).is_none());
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
        std::thread::sleep(PASS_GAP);
        let gone = wait_for(&receivers, &socket);
        assert_eq!(gone.who, Who::Unidentified(Why::Gone));
        std::thread::sleep(PASS_GAP * 2);
        assert!(receivers.look(&socket).is_some());
        assert_eq!(passes.load(Ordering::Relaxed), 3);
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
            receivers.look(socket);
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
        let (receiver, _) = scan.describe(socket.cookie.unwrap(), 0);
        let expected = match uid() {
            0 => Who::Kernel,
            _ => Who::Unidentified(Why::Hidden),
        };
        assert_eq!(receiver.who, expected);
    }

    #[test]
    fn a_failed_pass_and_a_dead_helper_never_name_a_program() {
        let socket = listener_of(1000, 7).info;
        let failing = Receivers::spawn_with(|_| Err(io::ErrorKind::TimedOut.into())).unwrap();
        let answer = wait_for(&failing, &socket);
        assert_eq!(answer.who, Who::Unidentified(Why::Failed));
        assert_eq!(answer.uid, 1000);

        let dying = Receivers::spawn_with(|_| panic!("on purpose")).unwrap();
        assert!(dying.look(&socket).is_none());
        until("the helper is dead", || dying.helper.is_finished());
        assert!(!dying.works());
        assert!(dying.look(&socket).is_none());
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

    /// Needs root, for another uid and its descriptor limit. In a VM:
    /// `sudo <test binary> --ignored another_users_descriptors --nocapture`
    #[test]
    #[ignore = "needs root: run it in a VM"]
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
