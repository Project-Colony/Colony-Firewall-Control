//! Process resolution: given a 5-tuple, find the local pid that owns the
//! socket, then describe that pid as a `Process`.
//!
//! Resolution strategy, fastest first:
//!   1. netlink sock_diag exact-tuple query ([`crate::sock_diag`]): one
//!      round-trip per TCP connection instead of a full-table parse. UDP first
//!      reads the complete socket tables for every socket on the local port,
//!      and queries only for the eBPF socket cookie.
//!   2. Parse /proc/net/tcp{,6} for the exact connected tuple, v4-mapped
//!      addresses included.
//!   3. inode -> pid via a verified TTL cache, else a /proc/*/fd walk. A UDP
//!      owner must hold every socket on the port.
//!
//! Socket ownership retains the process generation and descriptor across
//! image reads. A changed generation or closed descriptor leaves identity unknown.
//! Exec preserves pid and starttime, so a resolved identity is reused for at
//! most a second and only while the mapped image's key is unchanged.
//! The inode cache re-verifies its answer with a single readlink before
//! trusting it.
//!
//! # Where the kernel exec table fits
//!
//! When the eBPF layer is running (see [`crate::ebpf`]), a table fed by the
//! `sched_process_exec` / `sched_process_exit` tracepoints backs up `/proc`
//! in [`resolve`]. Precisely what that changes:
//!
//! | field | without eBPF | with eBPF |
//! |---|---|---|
//! | `ppid` | `/proc/<pid>/status` `PPid` | the same; the exec event once `/proc` is gone (or `None` if BTF offsets were unresolved) |
//! | `uid`/`gid` | `/proc/<pid>/status` `Ruid`/`Rgid` | the same; the exec event, i.e. the values at `execve()`, once `/proc` is gone |
//! | `exe` | `/proc/<pid>/exe` | unchanged; an exec argument cannot attest the mapped path |
//! | `cmdline`, `cwd` | `/proc/<pid>/{cmdline,cwd}` | unchanged - no kernel source |
//! | `sha256`, package | `/proc/<pid>/exe` | unchanged - the digest must be of the mapped image |
//!
//! So it preserves credentials when a short-lived process is already gone.
//! Live credentials win while `/proc` can be read, because resync judges the
//! same process by them. Its executable stays unknown unless a consistent
//! mapped image is readable through `/proc`.
//!
//! It does **not** remove the socket -> pid step: NFQUEUE hands the daemon a
//! packet, not a pid, so `sock_diag` (or the table walk, or the `/proc/*/fd`
//! scan) still runs first. And it does not override a readable
//! `/proc/<pid>/exe`, because the exec event carries the path as passed to
//! `execve()` - possibly relative, possibly an unresolved symlink - while
//! rules, the digest and package provenance are all in terms of the
//! canonical path of the image the kernel actually mapped.

use crate::ebpf::proc_table::KernelProcTable;
use cfc_core::{Direction, Process, Protocol};
use parking_lot::Mutex;
use procfs::process::Process as ProcFsProcess;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::fs;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, trace};

/// How long one search may work, in time of its thread. By the clock it would
/// be over as soon as the thread is not scheduled for that long: the search
/// gives up without having looked, and the connection of a program that has a
/// rule waits behind a question about an unknown one.
const RESOLVE_BUDGET: Duration = Duration::from_millis(50);

/// How long one search may last by the clock, however little of it the thread
/// was given. Every packet behind this one waits meanwhile. After a second
/// without an answer, TCP sends the first packet of a connection again.
const RESOLVE_LIMIT: Duration = Duration::from_secs(1);

/// How many times [`RESOLVE_BUDGET`] a search may work that goes on where an
/// earlier one ran out of time. The packet came again a second later, so this
/// takes the thread less often than first searches do.
const RESUMED_TIMES: u32 = 3;

/// How long the searches for one user's sockets may work in a row, and which
/// part of the time after that: a quarter. One thread searches for everybody,
/// and a program with thousands of descriptors that opens connection after
/// connection would keep the others waiting.
const WORK_BURST: Duration = Duration::from_millis(500);
const WORK_SHARE: u32 = 4;

/// What a search may work in any case, which is enough to find a socket in one
/// of the first processes.
const LEAST_BUDGET: Duration = Duration::from_millis(5);

/// What a search that found the program may work without a charge.
const SHORT_SEARCH: Duration = Duration::from_millis(10);

/// When a search gives up. Looked at between two system calls, so the one
/// that is running still ends.
#[derive(Debug, Clone, Copy)]
struct Deadline {
    started: Instant,
    /// What the thread had worked by then.
    worked: Duration,
    budget: Duration,
    limit: Duration,
}

/// How much of a [`Deadline`] is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Time {
    Left,
    HalfOver,
    Over,
}

impl Deadline {
    fn of_a_search() -> Self {
        Self::new(RESOLVE_BUDGET, RESOLVE_LIMIT)
    }

    /// The same search with another budget.
    fn with(self, budget: Duration) -> Self {
        Self { budget, ..self }
    }

    fn half(self) -> Self {
        self.with(self.budget / 2)
    }

    fn time(&self) -> Time {
        if self.has_passed() {
            Time::Over
        } else if self.half().has_passed() {
            Time::HalfOver
        } else {
            Time::Left
        }
    }

    fn new(budget: Duration, limit: Duration) -> Self {
        Self {
            started: Instant::now(),
            worked: thread_time(),
            budget,
            limit,
        }
    }

    fn has_passed(&self) -> bool {
        let elapsed = self.started.elapsed();
        // The thread has not worked for longer than the clock ran, so most
        // searches end before they need the second system call.
        elapsed >= self.limit
            || elapsed >= self.budget && thread_time().saturating_sub(self.worked) >= self.budget
    }
}

/// How long this thread has run on a processor.
fn thread_time() -> Duration {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is there for the length of the call, and the kernel
    // always has this clock.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
    Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
}

/// inode -> (pid, fd) entries live this long before a re-walk is forced.
/// Short: it only needs to cover the burst of packets a new connection
/// produces (SYN, first payload, retransmits).
const INODE_CACHE_TTL: Duration = Duration::from_secs(2);

/// Digests live until their image key changes or they are evicted.
///
/// The key is the image's dev, inode, size, mtime and ctime with nanoseconds.
/// mtime alone would be a change hint, not a content identity: its owner can
/// set it back with `utimes`. ctime cannot be set from userspace; any write,
/// truncate or metadata change moves it to the current time. So once a file's
/// ctime is older than [`DIGEST_SETTLE`] when hashing starts, a later change
/// gets a different key. Only such settled images are cached, which closes the
/// window where a write lands in the same timestamp tick as the hash.
///
/// Without the cache every new flow from an image that was not root-sealed
/// reread and rehashed up to 64 MiB on the single packet thread, so one
/// program in a connect loop stalled every new flow on the machine. An image
/// that has not settled cannot be cached, so the packet thread does not hash
/// it at all (`MappedImage::finish`). A settled image with no cached digest
/// is charged to [`HASH_BUDGETS`] there, so an owner who changes files and
/// waits for them to settle cannot make it hash without limit.
///
/// Known limit: a store through a shared writable mapping moves ctime only
/// when the page is first dirtied, so bytes changed that way before writeback
/// can keep their key. That takes write access to the file, which a
/// root-sealed image does not give anyone but root.
const SHA_CACHE_TTL: Duration = Duration::from_secs(u64::MAX / 2);

/// How old an image's ctime must be before its digest is cached. Far above
/// any filesystem's timestamp granularity.
const DIGEST_SETTLE: Duration = Duration::from_secs(2);

/// Bytes per second of images with no cached digest the packet thread
/// hashes for one owner class (see [`HASH_BUDGETS`]). SHA-256 without SHA-NI
/// runs at about 400 MB/s, so a class can take about 8% of the thread.
const HASH_RATE: u64 = 32 << 20;

/// Bytes an owner class can hash at once after a quiet spell.
const HASH_BURST: u64 = 256 << 20;

/// Least one hash is charged, so a stream of small files cannot evict
/// [`SHA_CACHE`] faster than 32 entries per second.
const HASH_MIN_CHARGE: u64 = 1 << 20;

/// Don't hash executables larger than this. Shared with the CLI's
/// `--pin-hash` (`cfc_core::rule`), which must refuse to create what this
/// side would refuse to compute.
const SHA256_MAX_LEN: u64 = cfc_core::rule::SHA256_MAX_LEN;

const CACHE_CAP: usize = 1024;

/// How much of `/proc/<pid>/cmdline` is kept. Arguments are only shown, never
/// matched by a rule, and the kernel allows several MiB of them, a copy of
/// which rides every parked prompt, observation and client message.
const CMDLINE_MAX_BYTES: usize = 4096;

static INODE_PID_CACHE: LazyLock<Mutex<TtlCache<u64, (u32, i32)>>> =
    LazyLock::new(|| Mutex::new(TtlCache::new(INODE_CACHE_TTL, CACHE_CAP)));

type ImageKey = (u64, u64, u64, i64, i64, i64, i64);

static SHA_CACHE: LazyLock<Mutex<TtlCache<ImageKey, String>>> =
    LazyLock::new(|| Mutex::new(TtlCache::new(SHA_CACHE_TTL, CACHE_CAP)));

thread_local! {
    /// Hash budgets of a packet thread: root-owned images, then all others.
    /// Two classes, not one per uid: subordinate uids (`newuidmap`) let one
    /// user own files under 65536 uids, and so take 65536 budgets.
    ///
    /// One pair per thread: programs that receive connections must not use up
    /// what the outbound packet worker may hash.
    static HASH_BUDGETS: Mutex<[HashBudget; 2]> =
        Mutex::new([HashBudget::new(Instant::now()); 2]);
}

/// How long [`SocketOwner::resolve`] reuses a resolved identity.
///
/// Unreplied UDP is conntrack-NEW on every datagram, so each one is queued
/// and attributed. Without the memo each also read the whole identity again:
/// image, cmdline, cwd, status, provenance. The memo is keyed on pid and
/// start time and checked against the mapped image's key, so an exec of a
/// different image, even at the same pid, misses it. What it can serve stale
/// for this long is what changes without a change of image: credentials
/// after a setuid(), arguments, working directory, the mount namespace, the
/// package database, and the exe path and arguments after an exec of the
/// same file through another name (a hard link or a bind mount). An identity
/// read without a digest because its image had not settled is dropped when
/// the image does.
///
/// One per thread, like [`HASH_BUDGETS`]: an identity one thread read without
/// a digest, its budget being spent, is not served to another.
const IDENTITY_MEMO_TTL: Duration = Duration::from_secs(1);

thread_local! {
    #[allow(clippy::type_complexity)]
    static IDENTITY_MEMO: Mutex<TtlCache<(u32, u64), (ImageKey, Process)>> =
        Mutex::new(TtlCache::new(IDENTITY_MEMO_TTL, 256));
}

/// Build a full Process record for `pid` from /proc/{pid}, with credentials
/// from the kernel exec table once /proc/{pid}/status is gone.
///
/// Start time verifies the kernel exec table against pid reuse. It cannot
/// validate a cached Process: exec replaces the image without changing it.
pub fn resolve(pid: u32) -> Process {
    let now = Instant::now();
    let starttime = read_starttime(pid);

    match resolve_inner(pid, starttime, now, crate::ebpf::proc_table::global()) {
        Ok(p) => p,
        Err(_) => Process::unknown(pid),
    }
}

/// Descriptor ownership carried across process-image resolution. This
/// establishes a current holder, not the process that sent a queued packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketOwner {
    pid: u32,
    starttime: u64,
    inode: u64,
    fd: i32,
}

/// The image of a process that has no digest yet, because the file changed
/// less than [`DIGEST_SETTLE`] ago and the packet thread does not hash it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unsettled {
    image: ImageKey,
    /// How long until the image can have a digest, at most [`DIGEST_SETTLE`].
    pub left: Duration,
}

impl Unsettled {
    /// `None` when time alone brings `image` no digest: it is settled, too
    /// large, or changed in the future (the clock was set back).
    fn of(image: &ImageKey, now: SystemTime) -> Option<Self> {
        if image.2 > SHA256_MAX_LEN {
            return None;
        }
        let age = now.duration_since(changed_at(image)?).ok()?;
        let left = DIGEST_SETTLE.checked_sub(age).filter(|d| !d.is_zero())?;
        Some(Self {
            image: *image,
            left,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(left: Duration) -> Self {
        Self {
            image: ImageKey::default(),
            left,
        }
    }
}

impl SocketOwner {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The process holding the socket, from [`IDENTITY_MEMO`] when it still
    /// maps the same image, else read in full. A pid recycled at any point
    /// fails the start time check after the descriptor check.
    ///
    /// With an [`Unsettled`] when it has no digest and will have one soon.
    pub fn resolve(&self) -> (Process, Option<Unsettled>) {
        // Read before the image is: one that is too fresh to be hashed then
        // has time left by this clock.
        let wall = SystemTime::now();
        let (process, image) = self.read_identity(wall);
        if !fd_points_at_socket(self.pid, self.fd, self.inode) || !self.is_same_process() {
            return (Process::unknown(self.pid), None);
        }
        let unsettled = image
            .filter(|_| process.sha256.is_none())
            .and_then(|image| Unsettled::of(&image, wall));
        (process, unsettled)
    }

    /// The process again, if it still maps the image that was unsettled when
    /// [`Self::resolve`] saw it, unchanged since. Another image says nothing
    /// about who sent the packet.
    ///
    /// The descriptor may be closed by now. It named the socket when this
    /// process mapped this image, and that is what the packet came from.
    pub fn resolve_same(&self, was: &Unsettled) -> Option<Process> {
        let (process, image) = self.read_identity(SystemTime::now());
        (image == Some(was.image) && self.is_same_process()).then_some(process)
    }

    /// To be asked after an image was read, so that it was this process's.
    fn is_same_process(&self) -> bool {
        read_starttime(self.pid) == Some(self.starttime)
    }

    /// The process with this pid, and the key of its image when it has an
    /// identity.
    fn read_identity(&self, wall: SystemTime) -> (Process, Option<ImageKey>) {
        let generation = (self.pid, self.starttime);
        let now = Instant::now();
        let current = fs::metadata(format!("/proc/{}/exe", self.pid))
            .ok()
            .map(|m| image_key(&m));
        let memo = IDENTITY_MEMO.with(|memo| memo.lock().get(&generation, now));
        if let Some((key, process)) = memo {
            if current == Some(key) {
                return (process, Some(key));
            }
        }
        let table = crate::ebpf::proc_table::global();
        match resolve_keyed(self.pid, Some(self.starttime), now, table) {
            Ok((process, Some(key))) => {
                let read_at = if process.sha256.is_none() && Unsettled::of(&key, wall).is_some() {
                    // Expires as the image settles, or the digest would come
                    // up to a second late.
                    let left =
                        Unsettled::of(&key, SystemTime::now()).map_or(Duration::ZERO, |u| u.left);
                    now.checked_sub(IDENTITY_MEMO_TTL.saturating_sub(left))
                        .unwrap_or(now)
                } else {
                    now
                };
                IDENTITY_MEMO.with(|memo| {
                    memo.lock()
                        .insert(generation, (key, process.clone()), read_at)
                });
                (process, Some(key))
            }
            Ok((process, None)) => (process, None),
            Err(_) => (Process::unknown(self.pid), None),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(pid: u32) -> Self {
        Self {
            pid,
            starttime: 0,
            inode: 0,
            fd: -1,
        }
    }
}

/// What a process runs: the path the kernel gives for its image, and the
/// image. Two processes with the same pair run the same bytes under the same
/// name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Program {
    path: Option<Arc<Path>>,
    image: Option<ImageKey>,
}

/// A process at one moment, read once for all the sockets it holds.
#[derive(Debug, Clone)]
pub struct Running {
    pid: u32,
    starttime: u64,
    program: Program,
    is_remote: bool,
}

impl Running {
    /// `process` is the directory of `pid` in /proc. `None` when it is gone.
    /// `remote` keeps the answers of [`is_remote_image`] by mount id.
    pub fn read(process: &Path, pid: u32, remote: &mut HashMap<u64, bool>) -> Option<Self> {
        let starttime = starttime_in(process)?;
        let exe = process.join("exe");
        let path: Option<Arc<Path>> = fs::read_link(&exe).ok().map(Arc::from);
        let (image, mount) = stat_in_memory(&exe).unzip();
        let is_remote = mount.zip(image).is_some_and(|(mount, image)| {
            is_remote_image(process, path.as_deref(), &image, mount, remote)
        });
        Some(Self {
            pid,
            starttime,
            program: Program { path, image },
            is_remote,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Whether the image may be on a filesystem that a server or another
    /// process answers for. To open such a file can take for ever.
    pub fn is_remote(&self) -> bool {
        self.is_remote
    }

    pub fn runs_image_of(&self, other: &Self) -> bool {
        self.program.image.is_some() && self.program.image == other.program.image
    }

    /// The process as the holder of the socket `inode` on its descriptor `fd`.
    pub fn holding(&self, fd: i32, inode: u64) -> Holder {
        let owner = SocketOwner {
            pid: self.pid,
            starttime: self.starttime,
            inode,
            fd,
        };
        Holder {
            owner,
            program: self.program.clone(),
        }
    }
}

/// A process that holds a socket, and what it ran when it was found. One of
/// several, unlike a [`SocketOwner`] on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    owner: SocketOwner,
    program: Program,
}

impl Holder {
    /// The pid and the start time, which tell the process from a later one
    /// with the same pid.
    pub fn generation(&self) -> (u32, u64) {
        (self.owner.pid, self.owner.starttime)
    }

    pub fn program(&self) -> &Program {
        &self.program
    }

    /// Whether the process still holds the socket, whatever it runs by now.
    pub fn still_holds(&self) -> bool {
        let SocketOwner { pid, fd, inode, .. } = self.owner;
        fd_points_at_socket(pid, fd, inode) && self.owner.is_same_process()
    }

    /// Whether the process still holds the socket and runs the same image.
    /// The start time is read last: it says whose the rest was.
    ///
    /// Asks no server, so the packet thread may call it. The path comes
    /// first: another one is an answer without a look at the file.
    pub fn is_unchanged(&self) -> bool {
        let SocketOwner { pid, fd, inode, .. } = self.owner;
        let exe = PathBuf::from(format!("/proc/{pid}/exe"));
        fd_points_at_socket(pid, fd, inode)
            && fs::read_link(&exe).ok().as_deref() == self.program.path.as_deref()
            && stat_in_memory(&exe).map(|(image, _)| image) == self.program.image
            && self.owner.is_same_process()
    }

    /// See [`SocketOwner::resolve`].
    pub fn resolve(&self) -> (Process, Option<Unsettled>) {
        self.owner.resolve()
    }
}

/// The key of the file at `path` and the id of the mount it is on, from what
/// the kernel has in memory: an ordinary stat of a file on NFS asks the
/// server, and waits for ever when that is gone. The kernel has the inode of
/// an image that runs.
fn stat_in_memory(path: &Path) -> Option<(ImageKey, u64)> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: all zeroes is a valid statx.
    let mut stat: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is terminated and `stat` is writable.
    let done = unsafe {
        libc::statx(
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::AT_STATX_DONT_SYNC,
            libc::STATX_BASIC_STATS | libc::STATX_MNT_ID,
            &mut stat,
        )
    };
    if done != 0 {
        return None;
    }
    let key = (
        libc::makedev(stat.stx_dev_major, stat.stx_dev_minor),
        stat.stx_ino,
        stat.stx_size,
        stat.stx_mtime.tv_sec,
        i64::from(stat.stx_mtime.tv_nsec),
        stat.stx_ctime.tv_sec,
        i64::from(stat.stx_ctime.tv_nsec),
    );
    Some((key, stat.stx_mnt_id))
}

/// Whether the image of `process`, a directory in /proc, may be on a
/// filesystem that a server or another process answers for. `path` is what
/// the kernel calls it and `mount` the id of the mount it is on.
fn is_remote_image(
    process: &Path,
    path: Option<&Path>,
    image: &ImageKey,
    mount: u64,
    remote: &mut HashMap<u64, bool>,
) -> bool {
    let known = remote.get(&mount).copied();
    let is_remote = known
        .or_else(|| is_remote_mount(process, mount))
        .or_else(|| {
            let mounts = fs::read("/proc/self/mountinfo").ok()?;
            let mounts = String::from_utf8_lossy(&mounts);
            is_local_file(path?, image, &mounts).then_some(false)
        });
    // Not when it stays open: the next image on this mount can settle it.
    remote.extend(is_remote.map(|is_remote| (mount, is_remote)));
    // Only a file on a block device is then taken for local.
    is_remote.unwrap_or(libc::major(image.0) == 0)
}

/// Whether the mount `id`, seen from the process whose directory in /proc is
/// `process`, is of a filesystem that a server or another process answers
/// for.
///
/// `None` for a mount in neither table. It was detached, as administrators do
/// to a dead NFS, or is hidden from a process that called chroot, or belongs
/// to a third namespace: pasta leaves the one in which rootless podman starts
/// it.
fn is_remote_mount(process: &Path, id: u64) -> Option<bool> {
    let host = Path::new(cfc_core::exe_path::HOST_MOUNTINFO);
    [process.join("mountinfo").as_path(), host]
        .iter()
        .find_map(|table| is_remote_in(&String::from_utf8_lossy(&fs::read(table).ok()?), id))
}

/// Whether `path` names the file `image` here too, on filesystems of this
/// computer alone. `mounts` is the `mountinfo` of the daemon.
///
/// The device of `image` cannot tell: Btrfs gives each subvolume a number
/// without a disk, as NFS and FUSE have, and no table has that number. Nor
/// may `/proc/<pid>/maps`, where a process can put another file in the place
/// of its image. A look at `path` is safe once no mount on the way to it is
/// remote or would be mounted by the look, and without symbolic links, which
/// could lead elsewhere.
fn is_local_file(path: &Path, image: &ImageKey, mounts: &str) -> bool {
    use std::os::fd::AsRawFd as _;
    let is_on_the_way = |line: &&str| {
        let point = line.split(' ').nth(4);
        point.is_some_and(|point| path.starts_with(cfc_core::exe_path::unescape_mount_field(point)))
    };
    let mut way = mounts.lines().filter(is_on_the_way).peekable();
    if way.peek().is_none() || way.any(|line| kind_of(line).is_none_or(is_remote_kind)) {
        return false;
    }
    let held = |file: &fs::File| PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
    // One name at a time, from a folder that is held open. What is below a link
    // is not found then. openat2(2) does it in one call, but the unit has
    // RestrictSUIDSGID=, which refuses that call.
    let open = |path: &Path| {
        fs::File::options()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open(path)
    };
    let mut names = path.iter();
    let root = names.next().map(Path::new).map(open);
    let Some(Ok(root)) = root else {
        return false;
    };
    let file = names.try_fold(root, |folder, name| open(&held(&folder).join(name)));
    file.is_ok_and(|file| stat_in_memory(&held(&file)).is_some_and(|(here, _)| here == *image))
}

/// [`is_remote_mount`] by the text of one `mountinfo`. `None` when it has no
/// such mount.
fn is_remote_in(mountinfo: &str, id: u64) -> Option<bool> {
    let id = id.to_string();
    let line = mountinfo
        .lines()
        .find(|line| line.split(' ').next() == Some(&id))?;
    kind_of(line).map(is_remote_kind)
}

/// The type of the filesystem in one line of a `mountinfo`.
fn kind_of(line: &str) -> Option<&str> {
    line.split_once(" - ")?.1.split(' ').next()
}

/// A program on `autofs` is on what gets mounted there, so only the way to a
/// file meets that one, and the look that mounts it can wait for a server.
fn is_remote_kind(kind: &str) -> bool {
    let is_fuse = kind == "fuse" || kind == "fuseblk" || kind.starts_with("fuse.");
    let is_network = matches!(
        kind,
        "nfs" | "nfs4" | "cifs" | "smb3" | "smbfs" | "ceph" | "afs" | "lustre" | "gfs2" | "ocfs2"
    );
    is_fuse || is_network || kind == "autofs"
}

/// The table is a parameter rather than a reach into
/// `crate::ebpf::proc_table::global()` so the tests below can drive both
/// branches without mutating process-wide state that every other test in the
/// binary shares.
fn resolve_inner(
    pid: u32,
    starttime: Option<u64>,
    now: Instant,
    table: &KernelProcTable,
) -> anyhow::Result<Process> {
    resolve_keyed(pid, starttime, now, table).map(|(process, _)| process)
}

/// [`resolve_inner`], plus the key of the mapped image the record describes,
/// `None` when no image identity was established.
fn resolve_keyed(
    pid: u32,
    starttime: Option<u64>,
    now: Instant,
    table: &KernelProcTable,
) -> anyhow::Result<(Process, Option<ImageKey>)> {
    // Kernel-sourced identity, if the exec tracepoint is attached and the
    // record still belongs to this process (the table checks `starttime`
    // itself, so a recycled pid returns None here rather than a stale name).
    let kern = table.get(pid, starttime, now);

    // /proc may be entirely gone by now; every read below is independently
    // optional so that a process which exited mid-resolve still yields
    // whatever is known rather than collapsing to `unknown`.
    let p = ProcFsProcess::new(pid as i32).ok();
    if p.is_none() && kern.is_none() {
        anyhow::bail!("pid {pid} has neither a /proc entry nor a kernel exec record");
    }

    // Hold the mapped image across the other reads so a concurrent exec
    // cannot pair an old path with a new digest.
    let proc_exe_path = PathBuf::from(format!("/proc/{pid}/exe"));
    let image = MappedImage::open(&proc_exe_path);
    let mapped_key = image.as_ref().map(|i| i.key);
    let mut cmdline = p.as_ref().map(read_cmdline).unwrap_or_default();
    let mut cwd = p.as_ref().and_then(|p| p.cwd().ok());

    // Live credentials: a process can change its uid after exec without
    // exec'ing again. The exec record stands in only once /proc/{pid}/status
    // is gone. The real uid; NFQA_UID, the socket's fsuid, replaces it
    // whenever the kernel reports one, and the eBPF writers read the fsuid.
    let (ppid, uid, gid) = match (p.as_ref().and_then(live_ids), &kern) {
        (Some((ppid, uid, gid, _)), _) => (ppid, Some(uid), Some(gid)),
        (None, Some(k)) => (k.ppid, Some(k.uid), Some(k.gid)),
        (None, None) => (None, None, None),
    };

    // Read before the start time check, so a recycled pid cannot answer.
    let image = image.and_then(|image| image.finish(&proc_exe_path, HOST_MOUNT_NS));
    let image = image.filter(|_| read_starttime(pid) == starttime);
    let (exe, sha256, unlinked, exe_confirmed, key) = match image {
        Some(i) => (
            i.path,
            i.sha256,
            i.unlinked && in_our_user_namespace(pid),
            i.confirmed,
            mapped_key,
        ),
        None => {
            // The event filename is an exec argument, including aliases.
            // It cannot substitute for the mapped path when /proc is gone
            // or changed during resolution. Kernel credentials remain useful.
            cmdline.clear();
            cwd = None;
            (
                PathBuf::from(cfc_core::UNKNOWN_EXE),
                None,
                false,
                false,
                None,
            )
        }
    };

    // The kernel appends " (deleted)" to /proc/<pid>/exe once the file has been
    // replaced or removed underneath a running process. On a rolling
    // distribution that is not an edge case, it is Tuesday: every long-lived
    // program keeps running the old inode after its package is upgraded.
    //
    // Left in place, that suffix is a quiet disaster for an application
    // firewall, because it is part of the string rules match on:
    //
    //   * a rule created from a prompt carries it, and stops matching the
    //     moment the user restarts the program;
    //   * a rule the user wrote by hand for the real path never matches while
    //     the program is running the old bytes.
    //
    // Both observed on a live machine, with Firefox upgraded mid-session:
    // `exe=/usr/lib/firefox/firefox (deleted)`, a hand-written rule for
    // `/usr/lib/firefox/firefox` inert, and the browser blocked.
    //
    // The path is what identity means here, so the suffix is stripped and the
    // fact is kept separately. `provenance::describe` still needs it - the
    // digest below is of the *old* bytes, and comparing those against the new
    // file on disk would report `Modified` for every process running across an
    // upgrade - so it is passed the original.
    //
    // Only an image with no link left is stripped (`policy_exe_path`): a file
    // literally named "curl (deleted)" must not pass for "curl".
    //
    // Nor is it stripped for a process in another user namespace, or for an
    // image on a mount outside the process's own namespace (`finish`). A user
    // can mount their own bytes at /usr/bin/curl in a namespace of their own,
    // run them from there and remove them; the former path then names no file
    // to compare the image with (`path_view`), and stripping would hand
    // it the host curl's rules. In our user namespace only root, or a setuid
    // helper root installed, sets up mounts.
    let exe_for_provenance = exe.clone();
    let exe = policy_exe_path(exe, unlinked);

    // Package provenance reuses the digest computed just above rather than
    // re-hashing. That digest comes from /proc/{pid}/exe -- the binary the
    // kernel actually mapped -- while the package database describes the
    // file at `exe` on disk. Comparing those two is the whole point: a
    // mismatch means the running binary is not the one the package shipped
    // (replaced, patched, or swapped under a live process), which is what
    // makes `Modified` worth shouting about. See `crate::provenance`.
    //
    // This is deliberately NOT taken from the exec event: an exec-time path
    // says which file was launched, not which bytes are running now.
    //
    // Provenance retains its own bounded caches. Policy identity itself is
    // checked against the mapped image whenever it is reused, because a
    // process can exec between two queued packets.
    let (package, provenance) = if exe.as_os_str() == cfc_core::UNKNOWN_EXE {
        (None, cfc_core::Provenance::Unknown)
    } else {
        crate::provenance::describe(&exe_for_provenance, sha256.as_deref())
    };

    // Only a start time the image read was checked against names this process.
    let started_at = starttime
        .filter(|_| exe.as_os_str() != cfc_core::UNKNOWN_EXE)
        .and_then(wall_clock_start);
    let process = Process {
        pid,
        ppid,
        uid,
        gid,
        exe,
        exe_confirmed,
        cmdline,
        cwd,
        sha256,
        started_at,
        package,
        provenance,
        service: None,
    };
    Ok((process, key))
}

/// `PPid`, the real `Uid` and `Gid`, and the filesystem uid from
/// `/proc/<pid>/status`. The eBPF kernel writers' `proc_uid` reads the
/// filesystem uid through this.
///
/// Read as bytes and decoded lossily. The `Name:` line carries the comm raw,
/// so a process named with bytes that are not UTF-8 (`prctl(PR_SET_NAME)`
/// needs no privilege) made procfs's `status()` fail, and the exec-time uid
/// stood in for the live one. U+FFFD cannot introduce a colon or a digit, so
/// the parse is unchanged.
pub(crate) fn live_ids(p: &ProcFsProcess) -> Option<(Option<u32>, u32, u32, u32)> {
    use std::io::Read as _;
    let mut buf = Vec::new();
    p.open_relative("status").ok()?.read_to_end(&mut buf).ok()?;
    status_ids(&String::from_utf8_lossy(&buf))
}

/// [`live_ids`] from the text of a status file. The `Uid:` line lists the
/// real, effective, saved and filesystem uids, in that order.
pub(crate) fn status_ids(status: &str) -> Option<(Option<u32>, u32, u32, u32)> {
    let field = |name: &str, nth: usize| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))?
            .split_whitespace()
            .nth(nth)?
            .parse::<u32>()
            .ok()
    };
    Some((
        field("PPid:", 0),
        field("Uid:", 0)?,
        field("Gid:", 0)?,
        field("Uid:", 3)?,
    ))
}

/// The process's arguments, at most [`CMDLINE_MAX_BYTES`] of them. A cut
/// argument ends in `...`.
fn read_cmdline(p: &ProcFsProcess) -> Vec<String> {
    use std::io::Read as _;
    let mut buf = Vec::new();
    let read = p.open_relative("cmdline").and_then(|f| {
        f.take(CMDLINE_MAX_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(Into::into)
    });
    if read.is_err() {
        return Vec::new();
    }
    split_cmdline(&buf)
}

fn split_cmdline(buf: &[u8]) -> Vec<String> {
    let cut = buf.len() > CMDLINE_MAX_BYTES;
    let mut args: Vec<String> = buf[..buf.len().min(CMDLINE_MAX_BYTES)]
        .split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    if cut {
        if let Some(last) = args.last_mut() {
            last.push_str("...");
        }
    }
    args
}

/// Find a current descriptor holder for a socket matching the given 5-tuple.
///
/// TCP tries sock_diag first. UDP first collects every socket of the packet's
/// uid on the flow's local port, across all relevant tables, and accepts an
/// owner only if it holds all of them (see [`udp_candidates`]).
/// Says whether nobody holds the socket or there was no time to look at
/// everybody; the caller falls back to `Process::unknown`.
///
/// `direction` is not decoration. Every step below looks for a socket whose
/// 4-tuple is already this flow - which is a thing that exists for an outbound
/// `connect()` and does not exist for an inbound SYN. Nothing has accepted it
/// yet; the only socket involved is the listener, whose tuple is different.
/// So on the inbound path every step was guaranteed to miss, and the search
/// was not free:
///
/// ```text
/// /proc/net/tcp   1.32 ms
/// /proc/net/tcp6  1.09 ms   (read even for a v4 flow, for v4-mapped sockets)
/// ------------------------
///                 2.40 ms   per inbound packet, to learn nothing
/// ```
///
/// Measured on the owner's machine, and it showed up exactly where you would
/// expect: inbound connect latency was 2.78 ms median against 0.28 ms for
/// outbound over the same veth pair. Returning early takes inbound to 0.19 ms.
///
/// This costs no attribution that previously worked - the search returned
/// `None` before, it returns `None` now, 14x faster. Attributing an inbound
/// flow to the process *listening* on the port is a real and separate thing,
/// and it would be one netlink round trip rather than two /proc scans; it is
/// not done here because it would change which rules match, not just how fast.
pub fn socket_owner(
    protocol: Protocol,
    direction: Direction,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    uid: Option<u32>,
) -> Search {
    if direction == Direction::Inbound {
        return Search::Nobody;
    }
    let budget = WORKED.lock().budget(uid, Instant::now());
    let deadline = Deadline::of_a_search().with(budget);
    let search = find_owner(protocol, src_ip, src_port, dst_ip, dst_port, uid, deadline);
    let worked = thread_time().saturating_sub(deadline.worked);
    let charge = match search {
        Search::Found(_) => worked.saturating_sub(SHORT_SEARCH),
        Search::Nobody | Search::PutOff => worked,
    };
    WORKED.lock().charge(uid, charge, Instant::now());
    search
}

/// What a search for the program behind a connection came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Search {
    Found(SocketOwner),
    /// No process that was looked at has the socket, and there is no other
    /// left to look at.
    Nobody,
    /// The time was over. The next search for the same socket goes on from
    /// there.
    PutOff,
}

/// What the searches for each user's sockets have worked, and until when that
/// is counted. See [`WORK_BURST`].
struct Worked(TtlCache<Option<u32>, (Duration, Instant)>);

static WORKED: LazyLock<Mutex<Worked>> = LazyLock::new(|| Mutex::new(Worked::new()));

impl Worked {
    fn new() -> Self {
        // By then everything is given back.
        Self(TtlCache::new(WORK_BURST * WORK_SHARE, CACHE_CAP))
    }

    /// What was worked for `uid` and is not given back yet.
    fn owed(&mut self, uid: Option<u32>, now: Instant) -> Duration {
        let (worked, at) = self.0.get(&uid, now).unwrap_or((Duration::ZERO, now));
        worked.saturating_sub(now.saturating_duration_since(at) / WORK_SHARE)
    }

    fn budget(&mut self, uid: Option<u32>, now: Instant) -> Duration {
        let left = WORK_BURST.saturating_sub(self.owed(uid, now));
        left.clamp(LEAST_BUDGET, RESOLVE_BUDGET)
    }

    fn charge(&mut self, uid: Option<u32>, worked: Duration, now: Instant) {
        if !worked.is_zero() {
            let owed = (self.owed(uid, now) + worked).min(WORK_BURST);
            self.0.insert(uid, (owed, now), now);
        }
    }
}

/// [`socket_owner`] of an outgoing connection.
fn find_owner(
    protocol: Protocol,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    uid: Option<u32>,
    deadline: Deadline,
) -> Search {
    // UDP diagnostics return one socket, not proof that it sent this packet.
    // Any socket on the local port can have sent it, so collect them all
    // across both address-family tables first.
    let udp_inodes = if protocol == Protocol::Udp {
        let Some(inodes) = udp_inodes(src_ip, src_port, uid, deadline) else {
            return Search::Nobody;
        };
        Some(inodes)
    } else {
        None
    };

    // Fast path: one exact-tuple kernel query. Any failure (EPERM,
    // unsupported protocol, unconnected UDP the kernel won't match)
    // falls through to the table scan. For UDP the tables already named the
    // inodes, so the query only pays for itself through the socket cookie.
    let ask = protocol != Protocol::Udp || cookies_recorded();
    let info = ask
        .then(|| crate::sock_diag::query(protocol, src_ip, src_port, dst_ip, dst_port))
        .flatten()
        .filter(|info| uid.is_none_or(|uid| info.uid == uid))
        .filter(|info| udp_inodes.as_ref().is_none_or(|c| c.contains(&info.inode)));

    let cookie_pid = info
        .as_ref()
        .and_then(|i| i.cookie)
        .and_then(crate::ebpf::cookie_pid);

    let inode = info
        .map(|i| i.inode)
        .or_else(|| udp_inodes.as_ref().and_then(|c| c.first().copied()))
        .or_else(|| proc_net_inode(protocol, src_ip, src_port, dst_ip, dst_port, uid, deadline));
    let Some(inode) = inode else {
        return Search::Nobody;
    };

    let search = pid_owning_inode(inode, uid, cookie_pid, deadline);
    match (search, udp_inodes) {
        (Search::Found(owner), Some(candidates)) if candidates.len() > 1 => {
            if pid_holds_sockets(owner.pid, &candidates, deadline) {
                return search;
            }
            if deadline.has_passed() {
                // The next search finds the owner in the cache.
                return Search::PutOff;
            }
            debug!(local = ?(src_ip, src_port), "udp attribution ambiguous");
            Search::Nobody
        }
        _ => search,
    }
}

/// Whether the eBPF connect programs record socket cookies (`SOCK_PIDS`).
fn cookies_recorded() -> bool {
    #[cfg(feature = "ebpf")]
    {
        crate::ebpf::sock_pids::HANDLE.get().is_some()
    }
    #[cfg(not(feature = "ebpf"))]
    {
        false
    }
}

/// Pids that recently owned a resolved socket, each with the user of that
/// socket, most recent first.
///
/// The walk fallback's second prior, after recent execs: a browser opens
/// dozens of connections from one long-lived pid, and each new socket is a new
/// inode the caches cannot know - but the *pid* is the one that resolved two
/// seconds ago. Sixteen entries covers every interactive workload; this is a
/// hint list, not a cache, so staleness costs a few wasted readlinks and
/// nothing else.
///
/// A search looks only at those of its own socket's user: sixteen programs of
/// one user, with thousands of descriptors each, took the time of every
/// search for the others.
static RESOLVED_PIDS: Mutex<VecDeque<(u32, Option<u32>)>> = Mutex::new(VecDeque::new());
const RESOLVED_PIDS_CAP: usize = 16;

/// Not PID 1. It keeps the socket of every `.socket` unit, and would be found
/// in the place of the service that uses it.
fn record_resolved_pid(pid: u32, uid: Option<u32>) {
    let entry = (pid, uid);
    let mut q = RESOLVED_PIDS.lock();
    if pid == 1 || q.front() == Some(&entry) {
        return;
    }
    q.retain(|e| *e != entry);
    q.push_front(entry);
    q.truncate(RESOLVED_PIDS_CAP);
}

/// [`RESOLVED_PIDS`] for a socket of `uid`.
fn recently_resolved(uid: Option<u32>) -> Vec<u32> {
    let pids = RESOLVED_PIDS.lock();
    let of_this_user = pids.iter().filter(|(_, u)| uid.is_none() || *u == uid);
    of_this_user.map(|(pid, _)| *pid).collect()
}

/// Most descriptors one walk of a process's table reads. A process can hold
/// enough of them (RLIMIT_NOFILE allows hundreds of thousands) for one walk
/// to cost the whole [`RESOLVE_BUDGET`]. Counted rather than timed, so a walk
/// slowed by load or preemption is not taken for a long table.
///
/// It does not hold for the process that eBPF names, nor for one of the
/// socket's own user once every other process was looked at.
///
/// Known limit: a socket that another user's process holds past the cap is not
/// found, so its flow is prompted as an unknown process.
const PID_WALK_CAP: usize = 6000;

/// How long a process whose walk passed [`PID_WALK_CAP`] is not walked again
/// up to there.
const OVERRUN_TTL: Duration = Duration::from_secs(10);

/// The processes whose walk passed [`PID_WALK_CAP`], with their start time.
static OVERRUN_PIDS: LazyLock<Mutex<TtlCache<u32, u64>>> =
    LazyLock::new(|| Mutex::new(TtlCache::new(OVERRUN_TTL, CACHE_CAP)));

/// The descriptors of `pid`, each with the inode of its socket, if it is one.
/// `None` for one that was closed meanwhile.
///
/// procfs reads the mode of each descriptor too, which doubles the work, and
/// [`walk_every_process`] looks at every descriptor of the computer.
fn descriptors(pid: u32) -> Option<impl Iterator<Item = Option<(i32, Option<u64>)>>> {
    let table = fs::File::open(format!("/proc/{pid}/fd")).ok()?;
    let entries = fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
    Some(entries.map(move |entry| {
        let name = entry.ok()?.file_name();
        let number = name.to_str()?.parse().ok()?;
        let name = CString::new(name.into_vec()).ok()?;
        // Longer than "socket:[18446744073709551615]". What is cut is no socket.
        let mut target = [0u8; 32];
        // SAFETY: the name ends with a zero, and at most the length of
        // `target` is written.
        let len = unsafe {
            libc::readlinkat(
                table.as_raw_fd(),
                name.as_ptr(),
                target.as_mut_ptr().cast(),
                target.len(),
            )
        };
        let target = target.get(..usize::try_from(len).ok()?)?;
        let socket = target
            .strip_prefix(b"socket:[")
            .and_then(|inode| inode.strip_suffix(b"]"))
            .and_then(|inode| std::str::from_utf8(inode).ok()?.parse().ok());
        Some((number, socket))
    }))
}

/// What one walk of a process's descriptor table found.
#[derive(Debug, PartialEq, Eq)]
enum Probe {
    Found(SocketOwner),
    Absent,
    /// The walk passed its cap, now or within [`OVERRUN_TTL`].
    Overran,
    /// The time was over before the end of the table.
    Cut,
}

/// Does `/proc/<pid>/fd` contain a socket with this inode? A process that
/// overran its cap recently is not walked.
///
/// The unit of work the probe lists reuse: one process's fd table instead of
/// every process's.
fn pid_has_socket_inode(pid: u32, inode: u64, deadline: Deadline) -> Probe {
    walk_for_socket(pid, inode, deadline, Some(PID_WALK_CAP))
}

/// One walk of `pid`'s descriptors. With a `cap`, at most that many of them,
/// and none when [`OVERRUN_PIDS`] has the process. Passing the cap records it
/// there; the deadline expiring does not.
fn walk_for_socket(pid: u32, inode: u64, deadline: Deadline, cap: Option<usize>) -> Probe {
    if inode == 0 {
        return Probe::Absent;
    }
    if deadline.has_passed() {
        return Probe::Cut;
    }
    if cap.is_some() {
        let overran = OVERRUN_PIDS.lock().get(&pid, Instant::now());
        if overran.is_some() && overran == read_starttime(pid) {
            return Probe::Overran;
        }
    }
    let Some(fds) = descriptors(pid) else {
        return Probe::Absent;
    };
    // Not `flatten()`: it would skip a run of failed entries (descriptors
    // closing under the walk) inside one `next()`, past the deadline check.
    for (visited, fd) in fds.enumerate() {
        if deadline.has_passed() {
            return Probe::Cut;
        }
        if cap.is_some_and(|cap| visited >= cap) {
            debug!(pid, "descriptor walk passed its cap");
            if let Some(starttime) = read_starttime(pid) {
                OVERRUN_PIDS.lock().insert(pid, starttime, Instant::now());
            }
            return Probe::Overran;
        }
        let Some((fd, socket)) = fd else { continue };
        if socket == Some(inode) {
            // Read for this process only: for every process it was a fifth of
            // the walk. The second look at the descriptor says that the start
            // time is of the process that has the socket, and not of a later
            // one with the same pid.
            let starttime = read_starttime(pid);
            let Some(starttime) = starttime.filter(|_| fd_points_at_socket(pid, fd, inode)) else {
                return Probe::Absent;
            };
            INODE_PID_CACHE
                .lock()
                .insert(inode, (pid, fd), Instant::now());
            return Probe::Found(SocketOwner {
                pid,
                starttime,
                inode,
                fd,
            });
        }
    }
    Probe::Absent
}

/// `found`, or the child of it that has the socket too and runs as another
/// user: a program of root can make a socket and start another one with it,
/// which is then the one that uses it. `user_of` names the user of a process.
///
/// Known limit: a child that has left its parent (`daemon()`) is not seen, and
/// neither is one on a kernel built without `CONFIG_PROC_CHILDREN`.
fn handed_on(
    found: SocketOwner,
    deadline: Deadline,
    user_of: impl Fn(u32) -> Option<u32>,
) -> Probe {
    // Nobody else may start a program under another user.
    if user_of(found.pid) != Some(0) {
        return Probe::Found(found);
    }
    let threads = fs::read_dir(format!("/proc/{}/task", found.pid));
    let lists = threads
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|thread| fs::read_to_string(thread.path().join("children")).ok());
    let mut children: Vec<u32> = lists
        .flat_map(|list| {
            let pids = list.split_whitespace().filter_map(|pid| pid.parse().ok());
            pids.collect::<Vec<u32>>()
        })
        .filter(|pid| user_of(*pid).is_some_and(|user| user != 0))
        .collect();
    children.sort_unstable_by_key(|pid| Reverse(*pid));
    for child in children {
        match pid_has_socket_inode(child, found.inode, deadline) {
            Probe::Found(child) => return Probe::Found(child),
            Probe::Cut => return Probe::Cut,
            Probe::Absent | Probe::Overran => {}
        }
    }
    Probe::Found(found)
}

/// The user a process runs as.
fn user_of(pid: u32) -> Option<u32> {
    Some(fs::metadata(format!("/proc/{pid}")).ok()?.uid())
}

/// Whether `pid` holds every socket in `inodes`, read in one walk of its
/// descriptors.
fn pid_holds_sockets(pid: u32, inodes: &[u64], deadline: Deadline) -> bool {
    let Some(fds) = descriptors(pid) else {
        return false;
    };
    let mut missing: Vec<u64> = inodes.to_vec();
    for fd in fds {
        if missing.is_empty() || deadline.has_passed() {
            break;
        }
        if let Some((_, Some(socket))) = fd {
            missing.retain(|m| *m != socket);
        }
    }
    missing.is_empty()
}

/// Slow path: scan the relevant /proc/net tables for a TCP tuple's inode.
///
/// For a V4 flow the v6 table is scanned as well: dual-stack AF_INET6
/// sockets (Java, Go, node) carry v4 traffic but only appear in
/// /proc/net/tcp6 as v4-mapped `::ffff:a.b.c.d` entries.
fn proc_net_inode(
    protocol: Protocol,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    uid: Option<u32>,
    deadline: Deadline,
) -> Option<u64> {
    let tables: &[&str] = match (protocol, src_ip.to_canonical()) {
        (Protocol::Tcp, IpAddr::V4(_)) => &["/proc/net/tcp", "/proc/net/tcp6"],
        (Protocol::Tcp, IpAddr::V6(_)) => &["/proc/net/tcp6"],
        _ => return None,
    };

    for table in tables {
        if deadline.has_passed() {
            break;
        }
        let Ok(contents) = fs::read_to_string(table) else {
            continue;
        };
        if let Some(inode) =
            scan_table_content(&contents, (src_ip, src_port), (dst_ip, dst_port), uid)
        {
            return Some(inode);
        }
    }
    None
}

/// Whether no TCP socket is left on the local port of an outgoing packet. Its
/// program gave the connection up, as a browser does with the slower of two
/// addresses, and the packet in the queue is all that is left of it.
///
/// Looks at the port only: behind a DNAT rule the row of the socket has
/// another remote address than the packet. False when the tables can't be
/// read in time.
pub fn is_given_up(src_ip: IpAddr, src_port: u16) -> bool {
    let tables: &[&str] = match src_ip.to_canonical() {
        IpAddr::V4(_) => &["/proc/net/tcp", "/proc/net/tcp6"],
        IpAddr::V6(_) => &["/proc/net/tcp6"],
    };
    table_entries(tables, Deadline::of_a_search())
        .is_some_and(|rows| rows.iter().all(|row| row.local.1 != src_port))
}

/// Every UDP socket of `uid` bound to the flow's local port, across the
/// tables that can carry a flow from `src_ip`. See [`udp_candidates`].
fn udp_inodes(
    src_ip: IpAddr,
    src_port: u16,
    uid: Option<u32>,
    deadline: Deadline,
) -> Option<Vec<u64>> {
    let tables: &[&str] = match src_ip.to_canonical() {
        IpAddr::V4(_) => &["/proc/net/udp", "/proc/net/udp6"],
        IpAddr::V6(_) => &["/proc/net/udp6"],
    };
    udp_inodes_from_tables(tables, src_port, uid, deadline)
}

/// A partial table read cannot establish who else holds the port. Failure or
/// expiry means unknown, including when the first table already contained
/// one candidate. An absent table is complete and empty: a kernel booted with
/// `ipv6.disable=1` (or built without IPv6) has no `/proc/net/udp6` and so
/// no IPv6 sockets, and reading that as a failure would leave every IPv4 UDP
/// flow unattributed.
fn udp_inodes_from_tables(
    tables: &[&str],
    port: u16,
    uid: Option<u32>,
    deadline: Deadline,
) -> Option<Vec<u64>> {
    // `None` leaves the flow unattributed; it is then prompted with the
    // identity shown as unknown.
    let inodes = udp_candidates(&table_entries(tables, deadline)?, port, uid);
    (!inodes.is_empty()).then_some(inodes)
}

/// Every row of `tables`, or `None` when one could not be read in time.
fn table_entries(tables: &[&str], deadline: Deadline) -> Option<Vec<TableEntry>> {
    // Named, so the journal says why.
    let expired = || {
        debug!("attribution budget expired");
        None
    };
    let mut entries = Vec::new();
    for table in tables {
        if deadline.has_passed() {
            return expired();
        }
        let contents = match fs::read_to_string(table) {
            Ok(contents) => contents,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                debug!(table, "table unreadable: {e}");
                return None;
            }
        };
        entries.extend(contents.lines().skip(1).filter_map(parse_table_line));
    }
    if deadline.has_passed() {
        return expired();
    }
    Some(entries)
}

/// The uid of the socket that receives an inbound packet, read from the
/// /proc/net tables for when sock_diag cannot say. The rules then still know
/// that a refusal about another user is not about this packet.
///
/// `None` when no socket fits or sockets of several users do: the tables say
/// neither which one the kernel would choose nor which are IPv6 only.
///
/// Reading the tables takes 2.4 ms on a desktop, and one of the callers is the
/// thread every outbound connection waits for, so they are kept for a second.
pub fn receiver_uid(
    protocol: Protocol,
    local: (IpAddr, u16),
    remote: (IpAddr, u16),
) -> Option<u32> {
    let tables: &[&'static str] = match (protocol, local.0.to_canonical()) {
        (Protocol::Tcp, IpAddr::V4(_)) => &["/proc/net/tcp", "/proc/net/tcp6"],
        (Protocol::Tcp, IpAddr::V6(_)) => &["/proc/net/tcp6"],
        (Protocol::Udp, IpAddr::V4(_)) => &["/proc/net/udp", "/proc/net/udp6"],
        (Protocol::Udp, IpAddr::V6(_)) => &["/proc/net/udp6"],
        _ => return None,
    };
    RECEIVER_TABLES.with_borrow_mut(|kept| {
        let now = Instant::now();
        // The first name tells the four sets of tables apart.
        let entries = kept.get(&tables[0], now).unwrap_or_else(|| {
            let read = table_entries(tables, Deadline::of_a_search()).map(Rc::new);
            // Not `now`: a read held up for a second would be made again for
            // the next packet.
            kept.insert(tables[0], read.clone(), Instant::now());
            read
        });
        receiver_uid_in(&entries?, protocol, local, remote)
    })
}

thread_local! {
    /// What [`receiver_uid`] last read, a failure included.
    static RECEIVER_TABLES: RefCell<TtlCache<&'static str, Option<Rc<Vec<TableEntry>>>>> =
        RefCell::new(TtlCache::new(Duration::from_secs(1), 4));
}

fn receiver_uid_in(
    entries: &[TableEntry],
    protocol: Protocol,
    local: (IpAddr, u16),
    remote: (IpAddr, u16),
) -> Option<u32> {
    let mut uids = entries
        .iter()
        .filter(|e| {
            let here =
                endpoint_eq(e.local, local) || endpoint_is_any(e.local) && e.local.1 == local.1;
            here && match protocol {
                Protocol::Tcp => e.state == 0x0A, // TCP_LISTEN
                _ => endpoint_is_zero(e.remote) || endpoint_eq(e.remote, remote),
            }
        })
        .map(|e| e.uid);
    let uid = uids.next()?;
    uids.all(|other| other == uid).then_some(uid)
}

/// One parsed row of a /proc/net table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TableEntry {
    local: (IpAddr, u16),
    remote: (IpAddr, u16),
    state: u8,
    inode: u64,
    uid: u32,
}

/// The distinct inodes of every UDP socket of `uid` on local `port`.
///
/// A row's addresses say nothing about which datagrams it can send. A
/// connected socket can still `sendto()` any destination, and `IP_PKTINFO`
/// (`IPV6_PKTINFO`) gives a datagram any local source address whatever the
/// socket is bound to. Only the source port ties a datagram to a socket. So
/// any socket on the port may be the sender, and the caller accepts an owner
/// only if it holds every one of them.
fn udp_candidates(entries: &[TableEntry], port: u16, uid: Option<u32>) -> Vec<u64> {
    // inode 0 rows (orphans) cannot identify a process. The queued packet's
    // socket UID excludes candidates from a different owner.
    let mut inodes: Vec<u64> = entries
        .iter()
        .filter(|e| e.inode != 0 && e.local.1 == port && uid.is_none_or(|uid| e.uid == uid))
        .map(|e| e.inode)
        .collect();
    inodes.sort_unstable();
    inodes.dedup();
    inodes
}

/// Match a TCP socket table (the text of /proc/net/tcp{,6}) against a flow:
/// an exact connected tuple, never a listener.
///
/// All address comparisons canonicalize v4-mapped v6 (::ffff:a.b.c.d) to
/// plain v4 first, which is how dual-stack sockets appear in the v6 tables.
fn scan_table_content(
    content: &str,
    local: (IpAddr, u16),
    remote: (IpAddr, u16),
    uid: Option<u32>,
) -> Option<u64> {
    content
        .lines()
        .skip(1)
        .filter_map(parse_table_line)
        // inode 0 rows (TIME_WAIT, orphans) cannot identify a process.
        .filter(|e| e.inode != 0 && uid.is_none_or(|uid| e.uid == uid))
        .find(|e| {
            e.state != 0x0A // TCP_LISTEN
                && !endpoint_is_zero(e.remote)
                && endpoint_eq(e.local, local)
                && endpoint_eq(e.remote, remote)
        })
        .map(|e| e.inode)
}

fn endpoint_eq(a: (IpAddr, u16), b: (IpAddr, u16)) -> bool {
    a.1 == b.1 && a.0.to_canonical() == b.0.to_canonical()
}

fn endpoint_is_any(a: (IpAddr, u16)) -> bool {
    a.0.to_canonical().is_unspecified()
}

fn endpoint_is_zero(a: (IpAddr, u16)) -> bool {
    a.1 == 0 && endpoint_is_any(a)
}

fn parse_table_line(line: &str) -> Option<TableEntry> {
    let mut cols = line.split_whitespace();
    let _sl = cols.next()?;
    let local = parse_hex_addr_port(cols.next()?)?;
    let remote = parse_hex_addr_port(cols.next()?)?;
    let state = u8::from_str_radix(cols.next()?, 16).ok()?;
    let _txrx = cols.next()?;
    let _tr = cols.next()?;
    let _retr = cols.next()?;
    let uid = cols.next()?.parse::<u32>().ok()?;
    let _timeout = cols.next()?;
    let inode = cols.next()?.parse::<u64>().ok()?;
    Some(TableEntry {
        local,
        remote,
        state,
        inode,
        uid,
    })
}

/// Parse an `ADDR:PORT` column from /proc/net tables.
///
/// IPv4 is 8 hex chars: the kernel prints the raw __be32 as a native-endian
/// u32 (`%08X`), so on little-endian the bytes appear reversed. IPv6 is 32
/// hex chars: the big-endian in6_addr printed as 4 native-endian words.
/// Taking each word's native bytes undoes that on any byte order.
fn parse_hex_addr_port(col: &str) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = col.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = match addr_hex.len() {
        8 => {
            let v = u32::from_str_radix(addr_hex, 16).ok()?;
            IpAddr::V4(Ipv4Addr::from(v.to_ne_bytes()))
        }
        32 => {
            let mut bytes = [0u8; 16];
            for (i, group) in addr_hex.as_bytes().chunks(8).enumerate() {
                let g = u32::from_str_radix(std::str::from_utf8(group).ok()?, 16).ok()?;
                bytes[i * 4..(i + 1) * 4].copy_from_slice(&g.to_ne_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some((ip, port))
}

/// Format an address the way /proc/net tables print it. Inverse of
/// [`parse_hex_addr_port`]; kept for tests that build table lines.
#[cfg(test)]
fn format_addr_port(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(v4) => {
            format!("{:08X}:{:04X}", u32::from_ne_bytes(v4.octets()), port)
        }
        IpAddr::V6(v6) => {
            let seg = v6.octets();
            let mut s = String::with_capacity(37);
            for chunk in seg.chunks(4) {
                let w = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                s.push_str(&format!("{:08X}", w));
            }
            s.push(':');
            s.push_str(&format!("{:04X}", port));
            s
        }
    }
}

/// Map a socket inode to its owning pid. `uid` is the user of the socket.
///
/// A verified cache fronts the /proc/*/fd walk: on a hit we re-readlink
/// the remembered fd and only trust the pid if it still points at
/// `socket:[inode]`; otherwise the entry is dropped and we re-walk. The
/// cache goes first because its check is one readlink, where the cookie
/// hint costs a walk of the hinted process's descriptors.
///
/// A search that ran out of time is kept, and the next one for the same socket
/// goes on with it. So the search says [`Search::Nobody`] only when it has
/// looked at every process.
fn pid_owning_inode(
    inode: u64,
    uid: Option<u32>,
    cookie_pid: Option<u32>,
    deadline: Deadline,
) -> Search {
    if inode == 0 {
        return Search::Nobody;
    }
    let cached = INODE_PID_CACHE.lock().get(&inode, Instant::now());
    if let Some((pid, fd)) = cached {
        // One start time read: `SocketOwner::resolve` reads it again after
        // the descriptor check, which catches a pid recycled in between.
        if let Some(starttime) = read_starttime(pid) {
            if fd_points_at_socket(pid, fd, inode) {
                return Search::Found(SocketOwner {
                    pid,
                    starttime,
                    inode,
                    fd,
                });
            }
        }
        INODE_PID_CACHE.lock().remove(&inode);
    }

    let probe = |place: Place, deadline: Deadline| {
        let cap = (!place.is_large).then_some(PID_WALK_CAP);
        match walk_for_socket(place.pid.0, inode, deadline, cap) {
            Probe::Found(found) => handed_on(found, deadline, user_of),
            other => other,
        }
    };
    let finish = |looked| match looked {
        Looked::Found(found) => {
            record_resolved_pid(found.pid, uid);
            Search::Found(found)
        }
        Looked::Nobody => Search::Nobody,
        Looked::TimeOver(places) => {
            debug!(?uid, left = places.len(), "attribution budget expired");
            keep_search(inode, uid, places);
            Search::PutOff
        }
    };

    if let Some(places) = kept_search(inode) {
        let deadline = deadline.with(deadline.budget.saturating_mul(RESUMED_TIMES));
        let looked = look_in(
            places,
            Start::Resumed,
            || deadline.time(),
            |p, _| probe(p, deadline),
        );
        return finish(looked);
    }

    // The connect-time cookie records a numeric PID, not its lifetime or
    // current descriptor ownership. It is only a hint for the verified walk,
    // which has no cap: the socket is most likely there.
    if let Some(pid) = cookie_pid {
        match walk_for_socket(pid, inode, deadline, None) {
            Probe::Found(found) => return finish(Looked::Found(found)),
            Probe::Cut => {
                let place = Place {
                    is_large: true,
                    is_init: false,
                    is_other_user: true,
                    pid: Reverse(pid),
                };
                return finish(Looked::TimeOver([place].into()));
            }
            Probe::Absent | Probe::Overran => {}
        }
    }

    // Two cheap priors before the machine-wide walk, recently-resolved first.
    //
    // That order is the opposite of the original, and the reason it changed is
    // that the walk below changed. The exec prior went first because the walk
    // was *ascending*, so a process that had just exec'd - the highest pid -
    // was reached last and cost a full pass. The walk is descending now, which
    // covers that case on its own.
    //
    // What the descending walk does not cover is the other prior: a long-lived
    // process opening its Nth connection. Every connection is a new inode no
    // cache can know, and the pid may be old and therefore low. So that list
    // is now the one consulted first, and it is also the shorter of the two
    // (16 entries against 24), which makes the miss cheaper as well.
    //
    // Both together get a quarter of the time. They are guesses, and programs
    // with many descriptors left nothing for the walk.
    let recently_resolved = recently_resolved(uid);
    let recent_execs = crate::ebpf::proc_table::global().recent_pids(24, Instant::now());
    let quarter = deadline.with(deadline.budget / 4);
    for pid in recently_resolved.into_iter().chain(recent_execs) {
        let place = Place {
            is_large: false,
            is_init: false,
            is_other_user: true,
            pid: Reverse(pid),
        };
        match probe(place, quarter) {
            Probe::Found(found) => return finish(Looked::Found(found)),
            Probe::Cut => break,
            Probe::Absent | Probe::Overran => {}
        }
    }

    let hint = STOPPED_AT.lock().get(&uid, Instant::now());
    let looked = look_in(
        every_process(uid),
        Start::New(hint),
        || deadline.time(),
        |p, until| match until {
            Time::Over => probe(p, deadline),
            Time::Left | Time::HalfOver => probe(p, deadline.half()),
        },
    );
    finish(looked)
}

/// How long a search that ran out of time is kept.
const STOPPED_TTL: Duration = Duration::from_secs(30);

/// Where the last search for a socket of a user ran out of time. One for
/// another socket jumps there: a program that opens a new socket for each try
/// would otherwise never be found.
static STOPPED_AT: LazyLock<Mutex<TtlCache<Option<u32>, Place>>> =
    LazyLock::new(|| Mutex::new(TtlCache::new(STOPPED_TTL, 64)));

/// A search that ran out of time, with the processes it did not get to.
struct Kept {
    inode: u64,
    uid: Option<u32>,
    places: VecDeque<Place>,
    at: Instant,
}

/// The oldest first.
static KEPT: Mutex<Vec<Kept>> = Mutex::new(Vec::new());

/// How many searches are kept, and how many of them for one user, who could
/// otherwise push out those of all the others. Each has 8 bytes for a process.
const KEPT_CAP: usize = 64;
const KEPT_PER_USER: usize = 16;

fn keep_search(inode: u64, uid: Option<u32>, places: VecDeque<Place>) {
    let now = Instant::now();
    if let Some(next) = places.front().filter(|place| !place.is_large) {
        STOPPED_AT.lock().insert(uid, *next, now);
    }
    let mut kept = KEPT.lock();
    kept.retain(|k| k.inode != inode && now.saturating_duration_since(k.at) < STOPPED_TTL);
    if kept.iter().filter(|k| k.uid == uid).count() >= KEPT_PER_USER {
        let oldest = kept.iter().position(|k| k.uid == uid);
        oldest.map(|i| kept.remove(i));
    } else if kept.len() >= KEPT_CAP {
        kept.remove(0);
    }
    kept.push(Kept {
        inode,
        uid,
        places,
        at: now,
    });
}

/// Takes the search for this socket out of those that are kept.
fn kept_search(inode: u64) -> Option<VecDeque<Place>> {
    let mut kept = KEPT.lock();
    let i = kept.iter().position(|k| k.inode == inode)?;
    let search = kept.remove(i);
    (search.at.elapsed() < STOPPED_TTL).then_some(search.places)
}

/// A process still to look at, in the order of the search: `false` comes
/// before `true`, and the newest process first.
///
/// The processes of the socket's user come first. A service such as
/// systemd-resolved is the only one of its user, and also one of the oldest on
/// the computer: from the newest process down, the time was over before its
/// turn on a desktop with 550 processes, for every name it looked up. Within a
/// group the newest is first, because new connections mostly come from new
/// processes. A process can hold a socket that another user made, so the
/// others follow.
///
/// PID 1 is the last of all. It keeps the socket of every `.socket` unit while
/// the service uses it, often under another user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    /// Has more descriptors than [`PID_WALK_CAP`], which were put off until
    /// every other process was looked at.
    is_large: bool,
    is_init: bool,
    is_other_user: bool,
    pid: Reverse<u32>,
}

/// Every process, in the order of the search. `uid` is the user of the socket.
fn every_process(uid: Option<u32>) -> VecDeque<Place> {
    let entries = fs::read_dir("/proc").into_iter().flatten().flatten();
    let mut places: Vec<Place> = entries
        .filter_map(|e| {
            let pid = e.file_name().to_str()?.parse().ok()?;
            let owner = e.metadata().ok()?.uid();
            Some(Place {
                is_large: false,
                is_init: pid == 1,
                is_other_user: uid != Some(owner),
                pid: Reverse(pid),
            })
        })
        .collect();
    places.sort_unstable();
    places.into()
}

/// What [`look_in`] came to.
#[derive(Debug, PartialEq, Eq)]
enum Looked {
    Found(SocketOwner),
    Nobody,
    /// The processes that are left, the next one first.
    TimeOver(VecDeque<Place>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    /// From the newest process. Half of the time later the search jumps to
    /// where the last one for this user stopped, if it is not there yet, and
    /// comes back to what lies between at the end. Without the first half a
    /// new program would not be found, and without the jump an old one.
    New(Option<Place>),
    /// On from where this search stopped.
    Resumed,
}

/// Look for a socket in `places`, one after the other. `time` says how much of
/// the search's time is over, and `probe` looks at one process until then at
/// the latest.
fn look_in(
    mut places: VecDeque<Place>,
    start: Start,
    time: impl Fn() -> Time,
    mut probe: impl FnMut(Place, Time) -> Probe,
) -> Looked {
    let mut hint = match start {
        Start::New(hint) => hint,
        Start::Resumed => None,
    };
    // Whether a whole budget, or the half after the jump, begins with the
    // process that is next.
    let mut has_all_the_time = start == Start::Resumed;
    while let Some(&place) = places.front() {
        let now = time();
        if now == Time::Over {
            return Looked::TimeOver(places);
        }
        if let Some(there) = hint.filter(|_| now == Time::HalfOver) {
            hint = None;
            // At what follows it when that process is gone.
            let there = places.partition_point(|place| *place < there);
            if there < places.len() {
                places.rotate_left(there);
                has_all_the_time = true;
            }
            continue;
        }
        let until = match hint {
            Some(_) => Time::HalfOver,
            None => Time::Over,
        };
        match probe(place, until) {
            Probe::Found(found) => return Looked::Found(found),
            // From its beginning again, after the jump.
            Probe::Cut if hint.is_some() && time() < Time::Over => continue,
            Probe::Cut => {
                // Left halfway, so it is the next to look at. Unless it took
                // all the time by itself: then the others come first, or
                // every search would end here.
                if has_all_the_time {
                    places.rotate_left(1);
                }
                return Looked::TimeOver(places);
            }
            Probe::Absent => {
                places.pop_front();
            }
            Probe::Overran => {
                places.pop_front();
                if !place.is_other_user {
                    places.push_back(Place {
                        is_large: true,
                        ..place
                    });
                }
            }
        }
        has_all_the_time = false;
    }
    Looked::Nobody
}

fn fd_points_at_socket(pid: u32, fd: i32, inode: u64) -> bool {
    fs::read_link(format!("/proc/{pid}/fd/{fd}"))
        .map(|t| t.as_os_str().to_string_lossy() == format!("socket:[{inode}]"))
        .unwrap_or(false)
}

/// Process start time in clock ticks since boot, the pid-reuse discriminator.
///
/// `pub(crate)` because the eBPF exec consumer captures it too, right after an
/// exec event arrives, to bind the kernel record to the exact process it
/// describes (see `crate::ebpf::proc_table`).
///
/// Decoded lossily: the kernel writes comm unescaped into this file, and a
/// strict read answered `None` - "no process" - for every live process whose
/// name is not UTF-8. U+FFFD cannot add a ')' or a field.
pub(crate) fn read_starttime(pid: u32) -> Option<u64> {
    starttime_in(Path::new(&format!("/proc/{pid}")))
}

/// [`read_starttime`] of the process whose directory in /proc is `process`.
fn starttime_in(process: &Path) -> Option<u64> {
    let stat = fs::read(process.join("stat")).ok()?;
    parse_starttime(&String::from_utf8_lossy(&stat))
}

/// The wall-clock time a process started, from its start time in clock
/// ticks since boot. Boot time is read once per thread, so the packet
/// thread gives one process the same value on every packet.
fn wall_clock_start(starttime: u64) -> Option<chrono::DateTime<chrono::Utc>> {
    let ticks = procfs::ticks_per_second();
    let boot = i64::try_from(procfs::boot_time_secs().ok()?).ok()?;
    let secs = i64::try_from(starttime.checked_div(ticks)?).ok()?;
    let nanos = u32::try_from(starttime.checked_rem(ticks)? * 1_000_000_000 / ticks).ok()?;
    chrono::DateTime::from_timestamp(boot.checked_add(secs)?, nanos)
}

/// Field 22 of /proc/{pid}/stat: process start time in clock ticks since
/// boot. The comm field (2) may contain spaces and parens, so fields are
/// counted from the last ')': state is field 3, starttime field 22.
fn parse_starttime(stat: &str) -> Option<u64> {
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(19)?.parse::<u64>().ok()
}

/// What the kernel appends to `/proc/<pid>/exe` when the file has been replaced
/// or removed since the process started.
///
/// Shared with `provenance`, which uses it to decline to verify such a path -
/// the two uses are opposite and both correct: rule matching wants the suffix
/// gone, provenance wants to know it was there.
pub(crate) const DELETED_SUFFIX: &str = " (deleted)";

/// The path rules match for an image `/proc/<pid>/exe` names `path`.
///
/// The kernel appends [`DELETED_SUFFIX`] once the image has no link left, as
/// after a package upgrade under a running program; it is dropped so a rule
/// for the path keeps matching. A file that is merely named "x (deleted)"
/// still has a link and keeps its whole name, so it cannot pass for "x".
pub(crate) fn policy_exe_path(path: PathBuf, unlinked: bool) -> PathBuf {
    let stripped = unlinked
        .then(|| {
            path.to_str()?
                .strip_suffix(DELETED_SUFFIX)
                .map(PathBuf::from)
        })
        .flatten();
    stripped.unwrap_or(path)
}

/// The programs [`report_unreadable`] has named.
static UNREADABLE: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(Default::default);

/// Says once for each program why it stays unknown, when its file may not be
/// read: the label SELinux knows it by, or a FUSE mount, which is its owner's
/// alone. Without a line in the journal, nothing tells such a program from one
/// that had ended. `link` is `/proc/<pid>/exe`.
fn report_unreadable(link: &Path, error: &std::io::Error) {
    // Anybody can run any number of such files.
    const MOST: usize = 100;
    if error.kind() != std::io::ErrorKind::PermissionDenied {
        return;
    }
    let Ok(path) = fs::read_link(link) else {
        return;
    };
    let mut named = UNREADABLE.lock();
    if named.len() < MOST && named.insert(path.clone()) {
        info!(
            "{path:?} may not be read ({error}), so it counts as an unknown program and no rule \
             about it applies. SELinux decides by the label of the file, and a FUSE mount \
             such as an AppImage admits its owner only"
        );
    }
}

/// One opened mapped image. Its link and metadata must still describe this
/// file after hashing; otherwise no executable identity is published.
struct MappedImage {
    file: fs::File,
    path: PathBuf,
    key: ImageKey,
}

impl MappedImage {
    fn open(link: &Path) -> Option<Self> {
        let file = fs::File::open(link)
            .inspect_err(|e| report_unreadable(link, e))
            .ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() {
            return None;
        }
        let path = fs::read_link(link).ok()?;
        let key = image_key(&meta);
        if image_key(&fs::metadata(link).ok()?) != key {
            return None;
        }
        Some(Self { file, path, key })
    }

    /// The image's path as `/proc` renders it, its digest, whether it has no
    /// link left, and whether the path is confirmed to name it on the host
    /// (`Process::exe_confirmed`). `link` is `/proc/<pid>/exe`; `host_mount_ns`
    /// is [`HOST_MOUNT_NS`] outside tests.
    fn finish(self, link: &Path, host_mount_ns: &str) -> Option<MappedIdentity> {
        let meta = self.file.metadata().ok()?;
        if image_key(&meta) != self.key {
            return None;
        }
        let view = path_view(&self.path, &self.key);
        if view == PathView::OtherFile {
            trace!(path = %self.path.display(), "exe path names another file here");
            return None;
        }
        // A process can run an image from another namespace's mount (through
        // /proc/<pid>/root or a passed descriptor), and the link then reads
        // that mount's path, not one of its own namespace. Read only when a
        // check below needs it.
        let own_mount = (view == PathView::Hidden || meta.nlink() == 0)
            && mounted_in(&self.file, &link.with_file_name("mountinfo"));
        // A hidden path cannot be judged here. It describes the host only
        // when the process is in the host's mount namespace and its image is
        // on one of that namespace's mounts.
        //
        // Known cost: a sandboxed systemd service (ProtectSystem, PrivateTmp
        // and the like give it a mount namespace of its own) that keeps
        // running its image after a package upgrade fails this check, so its
        // path-only Allows stop deciding until it restarts.
        let confirmed = view == PathView::Image
            || (own_mount
                && same_namespace(&link.with_file_name("ns/mnt"), Path::new(host_mount_ns)));
        let unlinked = meta.nlink() == 0 && own_mount;
        if meta.len() > SHA256_MAX_LEN {
            trace!(len = meta.len(), "exe too large to hash; skipping");
        }
        // An unsettled image's digest is never cached, so its owner could
        // make every flow re-read up to 64 MiB on the packet thread just by
        // touching the file. There it gets no digest until it settles: a
        // rule pinned to a digest then asks instead of deciding.
        let packet_thread = crate::provenance::is_datapath_thread();
        let sha256 = if packet_thread && !settled(&meta, SystemTime::now()) {
            trace!("exe changed in the last {DIGEST_SETTLE:?}; not hashed on the packet thread");
            None
        } else if packet_thread
            && !HASH_BUDGETS.with(|budgets| hash_admitted(&meta, budgets, Instant::now()))
        {
            trace!("hash budget of the exe's owner spent; not hashed on the packet thread");
            None
        } else {
            sha256_open_file(self.file, SHA256_MAX_LEN)
        };
        if image_key(&fs::metadata(link).ok()?) != self.key
            || fs::read_link(link).ok()? != self.path
        {
            return None;
        }
        Some(MappedIdentity {
            path: self.path,
            sha256,
            unlinked,
            confirmed,
        })
    }
}

/// What [`MappedImage::finish`] established about a mapped image.
#[derive(Debug, PartialEq, Eq)]
struct MappedIdentity {
    path: PathBuf,
    sha256: Option<String>,
    unlinked: bool,
    confirmed: bool,
}

/// Whether `file` was opened through a mount of the namespace whose
/// `mountinfo` is given. The open file pins its mount, so the id cannot be
/// reused while it is checked. False when either cannot be read.
pub(crate) fn mounted_in(file: &fs::File, mountinfo: &Path) -> bool {
    use std::os::fd::AsRawFd as _;
    let fdinfo = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()));
    let Some(id) = fdinfo.ok().and_then(|info| {
        info.lines()
            .find_map(|l| l.strip_prefix("mnt_id:").map(|id| id.trim().to_owned()))
    }) else {
        return false;
    };
    fs::read_to_string(mountinfo)
        .is_ok_and(|mounts| mounts.lines().any(|l| l.split(' ').next() == Some(&id)))
}

/// What `path`, read in the daemon's own mount namespace, says about the
/// mapped image `key` describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathView {
    /// The path names this image.
    Image,
    /// The path names a different file here.
    OtherFile,
    /// The daemon cannot stat the path at all.
    Hidden,
}

/// The kernel renders `/proc/<pid>/exe` relative to the process's own mount
/// namespace. Any user who can create one (`unshare -rm`, a container) can
/// mount their own bytes at `/usr/bin/curl` and present that path, which then
/// matched every path-only rule for the host's curl and passed as root-sealed
/// in prompt binding. So a path that names a different file here is not this
/// image's identity. A path the daemon cannot stat (a Flatpak `/app` path, a
/// home directory behind `ProtectHome`, a replaced image's " (deleted)" name,
/// a file absent from the host) is [`PathView::Hidden`]: kept for display and
/// for rules that do not need it confirmed.
fn path_view(path: &Path, key: &ImageKey) -> PathView {
    match fs::metadata(path) {
        Ok(m) if (m.dev(), m.ino()) == (key.0, key.1) => PathView::Image,
        Ok(_) => PathView::OtherFile,
        Err(_) => PathView::Hidden,
    }
}

/// The host's mount namespace: pid 1's.
const HOST_MOUNT_NS: &str = "/proc/1/ns/mnt";

/// Whether two `/proc/<pid>/ns/*` links name the same namespace. False when
/// either cannot be read.
fn same_namespace(a: &Path, b: &Path) -> bool {
    match (fs::read_link(a), fs::read_link(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Whether `pid` runs in the daemon's user namespace. False when either link
/// cannot be read.
pub(crate) fn in_our_user_namespace(pid: u32) -> bool {
    same_namespace(
        Path::new(&format!("/proc/{pid}/ns/user")),
        Path::new("/proc/self/ns/user"),
    )
}

fn image_key(meta: &fs::Metadata) -> ImageKey {
    (
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}

/// The ctime in `image`, `None` before 1970.
fn changed_at(image: &ImageKey) -> Option<SystemTime> {
    let secs = u64::try_from(image.5).ok()?;
    let nanos = u32::try_from(image.6).ok()?;
    UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
}

/// Whether `meta`'s ctime is at least [`DIGEST_SETTLE`] before `now`. A
/// ctime in the future (clock stepped back) is not settled.
fn settled(meta: &fs::Metadata, now: SystemTime) -> bool {
    changed_at(&image_key(meta))
        .and_then(|ctime| now.duration_since(ctime).ok())
        .is_some_and(|age| age >= DIGEST_SETTLE)
}

/// Whether the packet thread may hash the image `meta` describes. A cached
/// digest or an image too large to hash costs nothing; anything else is
/// charged to its owner class's budget, and refused when that is spent.
fn hash_admitted(meta: &fs::Metadata, budgets: &Mutex<[HashBudget; 2]>, now: Instant) -> bool {
    if meta.len() > SHA256_MAX_LEN || SHA_CACHE.lock().get(&image_key(meta), now).is_some() {
        return true;
    }
    budgets.lock()[usize::from(meta.uid() != 0)].take(meta.len(), now)
}

/// A token bucket of bytes, refilled at [`HASH_RATE`] up to [`HASH_BURST`].
#[derive(Debug, Clone, Copy)]
struct HashBudget {
    bytes: u64,
    at: Instant,
}

impl HashBudget {
    fn new(now: Instant) -> Self {
        Self {
            bytes: HASH_BURST,
            at: now,
        }
    }

    /// Charges a hash of `len` bytes, at least [`HASH_MIN_CHARGE`]. False,
    /// and nothing charged, when the budget does not cover it.
    fn take(&mut self, len: u64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.at).as_nanos();
        let refill =
            u64::try_from(elapsed * u128::from(HASH_RATE) / 1_000_000_000).unwrap_or(u64::MAX);
        self.bytes = self.bytes.saturating_add(refill).min(HASH_BURST);
        self.at = self.at.max(now);
        let cost = len.max(HASH_MIN_CHARGE);
        let covered = self.bytes >= cost;
        if covered {
            self.bytes -= cost;
        }
        covered
    }
}

fn sha256_open_file(mut f: fs::File, max_len: u64) -> Option<String> {
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_len {
        return None;
    }
    let key = image_key(&meta);
    let now = Instant::now();
    if let Some(cached) = SHA_CACHE.lock().get(&key, now) {
        return Some(cached);
    }
    // Decided before reading: a change during or after the read must land
    // at a later ctime than the one in `key`.
    let cacheable = settled(&meta, SystemTime::now());
    // Read in a loop rather than io::copy, and hex-encode by hand rather than
    // with `{:x}`. RustCrypto 0.11 drops `io::Write` on the hashers and returns
    // an `Array` that no longer implements `LowerHex`, so both idioms stop
    // compiling - which is what Dependabot #8 surfaced. This form compiles
    // against 0.10 and 0.11 alike, so the bump becomes a version bump again.
    //
    // Worth the care: this digest is what `--pin-hash` binds a rule to. A rule
    // that hashes differently from the daemon does not fail loudly, it simply
    // never matches.
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut read = 0u64;
    loop {
        use std::io::Read as _;
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        read = read.checked_add(n as u64)?;
        if read > max_len {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    if read != meta.len() || image_key(&f.metadata().ok()?) != key {
        return None;
    }
    let mut out = String::with_capacity(64);
    for byte in hasher.finalize() {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    if cacheable {
        SHA_CACHE.lock().insert(key, out.clone(), now);
    }
    Some(out)
}

/// The digest of the file now at `path`, by the same hashing as the
/// resolver's. `None` when it cannot be read or is longer than `max_len`.
/// Opened without blocking: whoever owns the path may have put a FIFO there.
pub(crate) fn sha256_file(path: &Path, max_len: u64) -> Option<String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = fs::File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    sha256_open_file(file, max_len)
}

/// Bounded TTL map. `now` is injected so expiry is unit-testable without
/// sleeping. When full, expired entries are pruned first, then the oldest
/// entry is evicted.
///
/// `pub(crate)` so [`crate::provenance`] can memoize package lookups with
/// exactly the same eviction and expiry behaviour instead of growing a
/// second, subtly different cache.
pub(crate) struct TtlCache<K, V> {
    map: HashMap<K, CacheEntry<V>>,
    ttl: Duration,
    cap: usize,
}

struct CacheEntry<V> {
    value: V,
    inserted: Instant,
}

impl<K: Eq + Hash + Clone, V: Clone> TtlCache<K, V> {
    pub(crate) fn new(ttl: Duration, cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            ttl,
            cap,
        }
    }

    pub(crate) fn get(&mut self, key: &K, now: Instant) -> Option<V> {
        match self.map.get(key) {
            Some(e) if now.saturating_duration_since(e.inserted) <= self.ttl => {
                Some(e.value.clone())
            }
            Some(_) => {
                self.map.remove(key);
                None
            }
            None => None,
        }
    }

    pub(crate) fn insert(&mut self, key: K, value: V, now: Instant) {
        if self.map.len() >= self.cap && !self.map.contains_key(&key) {
            let ttl = self.ttl;
            self.map
                .retain(|_, e| now.saturating_duration_since(e.inserted) <= ttl);
            if self.map.len() >= self.cap {
                if let Some(oldest) = self
                    .map
                    .iter()
                    .min_by_key(|(_, e)| e.inserted)
                    .map(|(k, _)| k.clone())
                {
                    self.map.remove(&oldest);
                }
            }
        }
        self.map.insert(
            key,
            CacheEntry {
                value,
                inserted: now,
            },
        );
    }

    fn remove(&mut self, key: &K) {
        self.map.remove(key);
    }
}

/// Arguments that make a copy of `/bin/sh` wait until its stdin closes, for
/// tests that need a live process with an image of their own.
///
/// `sleep` cannot be that image. Where the coreutils are uutils (Ubuntu 26.04)
/// it exits when its file is renamed or deleted, and a dead process resolves
/// to `<unknown>`.
#[cfg(test)]
pub(crate) const SH_WAITS: [&str; 2] = ["-c", "read _"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_is_given_up_when_its_socket_is_closed() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(!is_given_up(addr.ip(), addr.port()));
        drop(listener);
        assert!(is_given_up(addr.ip(), addr.port()));
    }
    use std::io::Write;

    // -- hex address formatting / parsing ---------------------------------

    #[test]
    fn cmdline_is_bounded_and_marks_a_cut() {
        assert_eq!(split_cmdline(b"curl\0-s\0\0x\0"), ["curl", "-s", "x"]);
        let mut long = b"prog\0".to_vec();
        long.resize(CMDLINE_MAX_BYTES * 4, b'a');
        let args = split_cmdline(&long);
        assert_eq!(args[0], "prog");
        assert!(args[1].ends_with("..."));
        assert_eq!(
            args.iter().map(String::len).sum::<usize>(),
            CMDLINE_MAX_BYTES - 1 + 3
        );
        // Our own process reads through the same path.
        let me = ProcFsProcess::myself().unwrap();
        assert!(!read_cmdline(&me).is_empty());
    }

    #[test]
    #[cfg(target_endian = "little")] // literal little-endian kernel output
    fn formats_ipv4() {
        let s = format_addr_port(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 80);
        assert_eq!(s, "0100007F:0050");
    }

    #[test]
    #[cfg(target_endian = "little")] // literal little-endian kernel output
    fn formats_ipv6_loopback() {
        let s = format_addr_port(IpAddr::V6(Ipv6Addr::LOCALHOST), 53);
        // ::1 = 16 bytes ending in 0x01. Linux prints 4 LE-word groups, so
        // the last group is the byte-reversed 0x00000001 = "01000000".
        assert_eq!(s, "00000000000000000000000001000000:0035");
    }

    #[test]
    fn a_replaced_binary_still_matches_a_rule_for_its_path() {
        // The Firefox case, reduced: a package upgrade replaces the file while
        // the process keeps running the old inode, and the kernel starts
        // reporting the path with " (deleted)" glued on. Rules match on the
        // path string, so leaving it there means the rule the user wrote - or
        // the one a prompt created - matches nothing.
        let raw = PathBuf::from("/usr/lib/firefox/firefox (deleted)");
        assert_eq!(
            policy_exe_path(raw.clone(), true),
            PathBuf::from("/usr/lib/firefox/firefox")
        );

        // A linked file literally named that keeps its name: it is not the
        // firefox an upgrade replaced.
        assert_eq!(
            policy_exe_path(raw, false).to_str(),
            Some("/usr/lib/firefox/firefox (deleted)")
        );

        // And a path that merely *contains* the words is left alone: the
        // suffix is a suffix, not a substring.
        let odd = PathBuf::from("/opt/my (deleted) app/bin");
        assert_eq!(policy_exe_path(odd.clone(), true), odd);
    }

    #[test]
    fn hex_addr_round_trips_v4() {
        for (ip, port) in [
            (Ipv4Addr::new(127, 0, 0, 1), 80u16),
            (Ipv4Addr::new(0, 0, 0, 0), 0),
            (Ipv4Addr::new(192, 168, 1, 254), 65535),
        ] {
            let ip = IpAddr::V4(ip);
            let s = format_addr_port(ip, port);
            assert_eq!(parse_hex_addr_port(&s), Some((ip, port)), "col {s}");
        }
    }

    #[test]
    fn hex_addr_round_trips_v6() {
        for (ip, port) in [
            (Ipv6Addr::LOCALHOST, 53u16),
            (Ipv6Addr::UNSPECIFIED, 0),
            ("2001:db8::ff00:42:8329".parse().unwrap(), 8443),
            (Ipv4Addr::new(10, 0, 0, 5).to_ipv6_mapped(), 443),
        ] {
            let ip = IpAddr::V6(ip);
            let s = format_addr_port(ip, port);
            assert_eq!(parse_hex_addr_port(&s), Some((ip, port)), "col {s}");
        }
    }

    #[test]
    #[cfg(target_endian = "little")] // literal little-endian kernel output
    fn parses_real_v4_mapped_hex() {
        // ::ffff:10.0.0.5 exactly as /proc/net/tcp6 prints it: 4 groups of
        // a big-endian in6_addr, each printed as a byte-swapped u32.
        let (ip, port) = parse_hex_addr_port("0000000000000000FFFF00000500000A:01BB").unwrap();
        assert_eq!(ip, IpAddr::V6(Ipv4Addr::new(10, 0, 0, 5).to_ipv6_mapped()));
        assert_eq!(ip.to_canonical(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)));
        assert_eq!(port, 443);
    }

    // -- table scanning ---------------------------------------------------

    /// A deadline by the clock alone.
    fn within(limit: Duration) -> Deadline {
        Deadline::new(Duration::MAX, limit)
    }

    /// The thread that sleeps here stands for one that is not scheduled.
    #[test]
    fn a_search_that_is_held_up_still_finds_the_program() {
        use std::net::{TcpListener, TcpStream};
        let here = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let listener = TcpListener::bind((here, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let caller = TcpStream::connect((here, port)).unwrap();
        let from = caller.local_addr().unwrap().port();
        let us = std::process::id();
        let search = |deadline| {
            // Looked at first, so that the walk is short on any computer.
            record_resolved_pid(us, None);
            INODE_PID_CACHE.lock().map.clear();
            KEPT.lock().clear();
            pid_of(find_owner(
                Protocol::Tcp,
                here,
                from,
                here,
                port,
                None,
                deadline,
            ))
        };

        // More than once, for a computer so busy that the limit passes too.
        let held_up = |time| {
            let deadline = Deadline::of_a_search();
            std::thread::sleep(time);
            search(deadline)
        };
        assert!((0..5).any(|_| held_up(RESOLVE_BUDGET * 2) == Some(us)));
        assert_eq!(held_up(RESOLVE_LIMIT), None, "the clock has the last word");

        let working = Deadline::new(RESOLVE_BUDGET, Duration::from_secs(3600));
        while !working.has_passed() {
            std::hint::spin_loop();
        }
        assert!(thread_time() - working.worked >= RESOLVE_BUDGET);
        assert_eq!(search(working), None, "it has worked for long enough");
    }

    fn pid_of(search: Search) -> Option<u32> {
        match search {
            Search::Found(owner) => Some(owner.pid()),
            Search::Nobody | Search::PutOff => None,
        }
    }

    fn place(is_other_user: bool, pid: u32) -> Place {
        Place {
            is_large: false,
            is_init: pid == 1,
            is_other_user,
            pid: Reverse(pid),
        }
    }

    /// A computer with a clock of its own. The processes are in the order of
    /// the search, each with the milliseconds that a look at it takes.
    struct Computer {
        processes: Vec<(Place, u32)>,
        /// Where the last search that ran out of time stopped.
        stopped_at: Option<Place>,
    }

    impl Computer {
        /// `pids` of the socket's user, from the newest down.
        fn new(pids: std::ops::Range<u32>, cost: u32) -> Self {
            let processes = pids.rev().map(|pid| (place(false, pid), cost));
            Self {
                processes: processes.collect(),
                stopped_at: None,
            }
        }

        /// One search of `budget` for a socket that `holder` has.
        fn search(&mut self, holder: u32, start: Option<VecDeque<Place>>, budget: u32) -> Looked {
            let worked = std::cell::Cell::new(0);
            let time = || match worked.get() {
                w if w >= budget => Time::Over,
                w if w * 2 >= budget => Time::HalfOver,
                _ => Time::Left,
            };
            let probe = |place: Place, until| {
                let (_, cost) = self
                    .processes
                    .iter()
                    .find(|p| p.0.pid == place.pid)
                    .unwrap();
                let until = match until {
                    Time::Over => budget,
                    _ => budget.div_ceil(2),
                };
                if worked.get() + cost > until {
                    worked.set(until);
                    return Probe::Cut;
                }
                worked.set(worked.get() + cost);
                if place.pid.0 == holder {
                    return Probe::Found(SocketOwner::for_test(holder));
                }
                Probe::Absent
            };
            let every = || self.processes.iter().map(|p| p.0).collect();
            let looked = match start {
                Some(places) => look_in(places, Start::Resumed, time, probe),
                None => look_in(every(), Start::New(self.stopped_at), time, probe),
            };
            if let Looked::TimeOver(places) = &looked {
                self.stopped_at = places.front().copied();
            }
            looked
        }

        /// How many packets of one connection it takes to find `holder`.
        fn packets_until_found(&mut self, holder: u32) -> Option<u32> {
            let mut looked = self.search(holder, None, 50);
            for packet in 1..=u32::from(crate::nfqueue::PUT_OFF_TIMES) + 1 {
                match looked {
                    Looked::Found(_) => return Some(packet),
                    Looked::Nobody => return None,
                    Looked::TimeOver(places) => {
                        looked = self.search(holder, Some(places), 50 * RESUMED_TIMES);
                    }
                }
            }
            None
        }
    }

    #[test]
    fn a_connection_goes_on_with_its_own_search() {
        // The oldest of 400 processes is 400 ms away.
        let mut computer = Computer::new(1000..1400, 1);
        assert_eq!(computer.packets_until_found(1390), Some(1));
        assert_eq!(computer.packets_until_found(1300), Some(2));
        assert_eq!(computer.packets_until_found(1000), Some(4));

        // One that took all of the time by itself comes back after the others.
        let mut computer = Computer::new(1000..1100, 1);
        computer.processes[10].1 = 1000;
        assert_eq!(computer.packets_until_found(1000), Some(3));

        // Nobody has the socket. Said once everybody was looked at, and never
        // because the time was over.
        assert_eq!(Computer::new(1..40, 1).search(0, None, 50), Looked::Nobody);
        let first = Computer::new(1..90, 1).search(0, None, 50);
        let Looked::TimeOver(rest) = first else {
            panic!("{first:?}");
        };
        assert_eq!(rest.len(), 39);
        let second = Computer::new(1..90, 1).search(0, Some(rest), 50);
        assert_eq!(second, Looked::Nobody);
    }

    /// The old program opens a new socket for each try, so that it cannot go
    /// on with the search for the last one.
    #[test]
    fn new_and_old_programs_are_both_found() {
        for old in [1339, 1317] {
            let mut computer = Computer::new(1000..1400, 1);
            let new = 1395;
            let (mut found_new, mut found_old) = (0, 0);
            for _ in 0..30 {
                let is_found = |looked| u32::from(matches!(looked, Looked::Found(_)));
                found_old += is_found(computer.search(old, None, 50));
                found_new += is_found(computer.search(new, None, 50));
            }
            assert_eq!(found_new, 30, "with the old one at {old}");
            assert!(found_old >= 20, "{old}: {found_old} of 30");
        }

        // Few processes with many descriptors each: a look at one takes most
        // of the half that is left after the jump, or more than that.
        for cost in [20, 40] {
            let mut computer = Computer::new(100..110, cost);
            computer.processes[9].1 = 1;
            let tries = (1..=30).find(|_| {
                let looked = computer.search(100, None, 50);
                matches!(looked, Looked::Found(_))
            });
            assert!(tries.is_some_and(|tries| tries <= 10), "{cost}: {tries:?}");
        }
    }

    #[test]
    fn the_processes_of_the_sockets_user_are_looked_at_first() {
        let mut places = [900, 1, 413, 700, 800].map(|pid| place(pid != 413 && pid != 800, pid));
        places.sort_unstable();
        assert_eq!(places.map(|p| p.pid.0), [800, 413, 900, 700, 1]);
        // systemd keeps the sockets of its `.socket` units, as root.
        let mut roots = [1, 300, 7000].map(|pid| place(pid == 7000, pid));
        roots.sort_unstable();
        assert_eq!(roots.map(|p| p.pid.0), [300, 7000, 1]);

        // Half of the time later the search jumps to where the last one
        // stopped, or to what follows when that process is gone, and comes
        // to every process all the same.
        let order = |hint, half| {
            let seen = RefCell::new(Vec::new());
            let time = || match seen.borrow().len() < half {
                true => Time::Left,
                false => Time::HalfOver,
            };
            let probe = |place: Place, _| {
                seen.borrow_mut().push(place.pid.0);
                Probe::Absent
            };
            let looked = look_in(places.into(), Start::New(hint), time, probe);
            assert_eq!(looked, Looked::Nobody);
            seen.into_inner()
        };
        assert_eq!(order(None, 1), [800, 413, 900, 700, 1]);
        assert_eq!(order(Some(place(true, 900)), 1), [800, 900, 700, 1, 413]);
        assert_eq!(order(Some(place(true, 750)), 1), [800, 700, 1, 413, 900]);
        assert_eq!(order(Some(place(false, 800)), 1), [800, 413, 900, 700, 1]);
        assert_eq!(order(Some(place(true, 2)), 0), [1, 800, 413, 900, 700]);
    }

    /// A process of the socket's user with a descriptor table past the cap is
    /// looked at to its end, after all the others.
    #[test]
    fn a_program_with_very_many_descriptors_comes_last() {
        let places = [place(false, 30), place(false, 20), place(true, 40)];
        let mut seen = Vec::new();
        let looked = look_in(
            places.into(),
            Start::New(None),
            || Time::Left,
            |place, _| {
                seen.push((place.pid.0, place.is_large));
                match (place.pid.0, place.is_large) {
                    (30, true) => Probe::Found(SocketOwner::for_test(30)),
                    (20, _) => Probe::Absent,
                    _ => Probe::Overran,
                }
            },
        );
        assert_eq!(looked, Looked::Found(SocketOwner::for_test(30)));
        assert_eq!(seen, [(30, false), (20, false), (40, false), (30, true)]);
    }

    #[test]
    fn one_user_cannot_spend_the_thread_of_all() {
        let t0 = Instant::now();
        let mut worked = Worked::new();
        let (busy, other) = (Some(1000), Some(990));
        assert_eq!(worked.budget(busy, t0), RESOLVE_BUDGET);
        // Fifty connections a second for a minute, none of which is found.
        let mut spent = Duration::ZERO;
        for n in 0..3000 {
            let now = t0 + Duration::from_millis(20) * n;
            let budget = worked.budget(busy, now);
            worked.charge(busy, budget, now);
            spent += budget;
        }
        let minute = Duration::from_secs(60);
        assert!(spent <= minute / 2, "{spent:?} of a minute");
        let then = t0 + minute;
        assert_eq!(worked.budget(other, then), RESOLVE_BUDGET);
        assert!(worked.budget(busy, then) < RESOLVE_BUDGET);
        let rested = then + WORK_BURST * WORK_SHARE;
        assert_eq!(worked.budget(busy, rested), RESOLVE_BUDGET);
    }

    #[test]
    fn a_user_cannot_push_out_the_kept_searches_of_others() {
        // Inodes and users that no other test has.
        let theirs = u64::MAX - 500;
        let places = || VecDeque::from([place(false, 7)]);
        keep_search(theirs, Some(u32::MAX - 8), places());
        for i in 0..200 {
            keep_search(u64::MAX - 400 + i, Some(u32::MAX - 9), places());
        }
        assert_eq!(kept_search(theirs), Some(places()));
        assert_eq!(kept_search(theirs), None, "taken");
        assert_eq!(kept_search(u64::MAX - 400), None, "the oldest went first");
        assert_eq!(kept_search(u64::MAX - 201), Some(places()));
    }

    /// The inode of a socket of this process, and a copy of it for a child.
    fn a_socket() -> (std::os::unix::net::UnixStream, std::os::fd::OwnedFd, u64) {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let link = fs::read_link(format!("/proc/self/fd/{}", theirs.as_raw_fd())).unwrap();
        let link = link.to_str().unwrap();
        let inode = link["socket:[".len()..link.len() - 1].parse().unwrap();
        (ours, theirs.into(), inode)
    }

    /// The real search on this computer, which gets no further than the list
    /// of processes at first.
    #[test]
    fn a_search_that_ran_out_of_time_goes_on_when_the_packet_comes_again() {
        let (ours, theirs, inode) = a_socket();
        let mut child = std::process::Command::new("/bin/sh")
            .args(SH_WAITS)
            .stdin(theirs)
            .spawn()
            .unwrap();
        // A user of its own keeps other tests from moving the place.
        let nobody = Some(u32::MAX - 7);
        let search = |budget| {
            let deadline = Deadline::new(budget, Duration::from_secs(3600));
            pid_owning_inode(inode, nobody, None, deadline)
        };
        let first = search(Duration::from_nanos(1));
        // Less than the list takes on a computer with some processes.
        let later: Vec<Search> = std::iter::repeat_with(|| search(Duration::from_micros(500)))
            .take(10_000)
            .scan(false, |is_over, s| {
                (!std::mem::replace(is_over, s != Search::PutOff)).then_some(s)
            })
            .collect();
        drop(ours);
        let _ = child.wait();
        assert_eq!(first, Search::PutOff);
        assert_eq!(pid_of(*later.last().unwrap()), Some(child.id()));
    }

    #[test]
    fn a_process_that_was_not_looked_at_to_its_end_may_have_the_socket() {
        let null = fs::File::open("/dev/null").unwrap();
        let _many: Vec<_> = (0..200).map(|_| null.try_clone().unwrap()).collect();
        let short = Deadline::new(Duration::from_micros(100), Duration::from_secs(3600));
        let probe = walk_for_socket(std::process::id(), u64::MAX, short, None);
        assert_eq!(probe, Probe::Cut);
    }

    /// inetd and systemd make a socket as root and start a service with it.
    #[test]
    fn a_socket_made_by_root_is_the_childs_that_runs_as_another_user() {
        let (ours, theirs, inode) = a_socket();
        let mut child = std::process::Command::new("/bin/sh")
            .args(SH_WAITS)
            .stdin(theirs.try_clone().unwrap())
            .spawn()
            .unwrap();
        let far = within(Duration::from_secs(5));
        let (us, service) = (std::process::id(), child.id());
        let Probe::Found(parent) = walk_for_socket(us, inode, far, None) else {
            panic!("we have the socket");
        };
        let named = |parent_is, child_is, deadline| {
            let user_of = |pid| Some(if pid == service { child_is } else { parent_is });
            match handed_on(parent, deadline, user_of) {
                Probe::Found(owner) => Some(owner.pid()),
                _ => None,
            }
        };
        let as_a_service = named(0, 1234, far);
        let both_root = named(0, 0, far);
        let not_root = named(1000, 1234, far);
        let no_time = named(0, 1234, within(Duration::ZERO));
        drop((ours, theirs));
        let _ = child.wait();
        assert_eq!(as_a_service, Some(service));
        assert_eq!(both_root, Some(us));
        assert_eq!(not_root, Some(us));
        assert_eq!(no_time, None, "no guess when the time is over");
    }

    #[test]
    fn programs_that_connected_lately_are_a_guess_for_their_own_user_only() {
        let (busy, other) = (Some(u32::MAX - 10), Some(u32::MAX - 11));
        record_resolved_pid(1, busy);
        record_resolved_pid(u32::MAX - 1, busy);
        record_resolved_pid(u32::MAX - 2, busy);
        assert!(recently_resolved(other).is_empty());
        // Fewer when other tests have filled the list meanwhile. PID 1 has the
        // socket of every `.socket` unit.
        assert!([u32::MAX - 2, u32::MAX - 1].starts_with(&recently_resolved(busy)));
    }

    #[test]
    fn cookie_pid_hint_requires_live_socket_ownership() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixDatagram;

        let pid = std::process::id();
        let socket = UnixDatagram::unbound().unwrap();
        let link = fs::read_link(format!("/proc/self/fd/{}", socket.as_raw_fd())).unwrap();
        let inode = link
            .to_str()
            .unwrap()
            .strip_prefix("socket:[")
            .unwrap()
            .strip_suffix(']')
            .unwrap()
            .parse()
            .unwrap();
        let budget = || within(Duration::from_secs(2));
        let Search::Found(owner) = pid_owning_inode(inode, None, Some(pid), budget()) else {
            panic!("we have the socket");
        };
        assert_eq!(owner.pid(), pid);
        assert_ne!(owner.resolve().0.exe.to_str(), Some(cfc_core::UNKNOWN_EXE));
        let nobody = pid_owning_inode(u64::MAX, None, Some(pid), budget());
        assert_eq!(nobody, Search::Nobody);
        // A dead hint must not mask the descriptor's current holder.
        assert_eq!(
            pid_of(pid_owning_inode(inode, None, Some(u32::MAX), budget())),
            Some(pid)
        );
        let orphan = pid_owning_inode(0, None, Some(pid), budget());
        assert_eq!(orphan, Search::Nobody);
        INODE_PID_CACHE.lock().remove(&inode);
        assert_eq!(
            pid_owning_inode(inode, None, Some(pid), within(Duration::ZERO)),
            Search::PutOff
        );
        // Model a different process generation at the validation-to-use edge.
        let changed_generation = SocketOwner {
            starttime: owner.starttime + 1,
            ..owner
        };
        assert_eq!(
            changed_generation.resolve().0.exe.to_str(),
            Some(cfc_core::UNKNOWN_EXE)
        );
        // A closed descriptor cannot authorize a subsequently read image.
        drop(socket);
        assert_eq!(owner.resolve().0.exe.to_str(), Some(cfc_core::UNKNOWN_EXE));
    }

    #[test]
    fn an_identity_is_reused_only_for_the_same_image_and_briefly() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixDatagram;
        let socket = UnixDatagram::unbound().unwrap();
        let link = fs::read_link(format!("/proc/self/fd/{}", socket.as_raw_fd())).unwrap();
        let inode: u64 = link
            .to_str()
            .and_then(|l| l.strip_prefix("socket:["))
            .and_then(|l| l.strip_suffix(']'))
            .unwrap()
            .parse()
            .unwrap();
        let budget = within(Duration::from_secs(2));
        let search = pid_owning_inode(inode, None, Some(std::process::id()), budget);
        let Search::Found(owner) = search else {
            panic!("we have the socket");
        };
        let generation = (owner.pid, owner.starttime);
        // The memo counts from the start of a read. The first one in a process
        // fills the caches under it, and on a busy machine that alone can take
        // longer than the memo lasts.
        owner.resolve();
        let memo = |value, read_at| {
            IDENTITY_MEMO.with(|memo| memo.lock().insert(generation, value, read_at));
        };
        IDENTITY_MEMO.with(|memo| memo.lock().remove(&generation));
        let first = owner.resolve().0;
        assert!(first.exe_is_known());
        let (key, _) = IDENTITY_MEMO
            .with(|memo| memo.lock().get(&generation, Instant::now()))
            .expect("a resolved identity is memoized");

        // Mark the memo so a hit is visible.
        let mut marked = first.clone();
        marked.cmdline = vec!["memoized".into()];
        let now = Instant::now();
        memo((key, marked.clone()), now);
        assert_eq!(
            owner.resolve().0.cmdline,
            marked.cmdline,
            "same image: reused"
        );

        // Another image key, as after an exec at the same pid: read again.
        let mut other = key;
        other.1 ^= 1;
        memo((other, marked.clone()), Instant::now());
        assert_ne!(
            owner.resolve().0.cmdline,
            marked.cmdline,
            "exec: not reused"
        );

        // An entry older than the memo's lifetime is read again too.
        memo(
            (key, marked.clone()),
            Instant::now() - IDENTITY_MEMO_TTL - Duration::from_millis(1),
        );
        assert_ne!(
            owner.resolve().0.cmdline,
            marked.cmdline,
            "expired: not reused"
        );

        // A reused identity still needs the descriptor.
        memo((key, marked), Instant::now());
        drop(socket);
        assert!(!owner.resolve().0.exe_is_known());
    }

    const HEADER: &str =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    fn line(local: (IpAddr, u16), remote: (IpAddr, u16), state: &str, inode: u64) -> String {
        format!(
            "   0: {} {} {state} 00000000:00000000 00:00000000 00000000  1000        0 {inode} 2 0000000000000000 0\n",
            format_addr_port(local.0, local.1),
            format_addr_port(remote.0, remote.1),
        )
    }

    fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> (IpAddr, u16) {
        (IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port)
    }

    fn udp_table(table: &str, port: u16, uid: Option<u32>) -> Vec<u64> {
        let entries: Vec<TableEntry> = table.lines().skip(1).filter_map(parse_table_line).collect();
        udp_candidates(&entries, port, uid)
    }

    #[test]
    fn exact_match_found() {
        let local = v4(10, 0, 2, 15, 41000);
        let remote = v4(1, 1, 1, 1, 443);
        let table = format!("{HEADER}{}", line(local, remote, "01", 777));
        assert_eq!(scan_table_content(&table, local, remote, None), Some(777));
    }

    #[test]
    fn udp_candidates_include_unconnected_sockets() {
        // Plain sendto() UDP socket: rem_address is 00000000:0000. Only the
        // local port selects candidates. Real-format line, hand-crafted.
        let local = v4(10, 0, 2, 15, 5353);
        let table = format!(
            "{HEADER}  272: 0F02000A:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 4242 2 0000000000000000 0\n"
        );
        assert_eq!(udp_table(&table, local.1, None), [4242]);
    }

    #[test]
    fn tcp_never_matches_a_listener() {
        // An outbound TCP flow is never attributed to a listener on its port.
        let local = v4(10, 0, 2, 15, 5353);
        let table = format!("{HEADER}{}", line(local, v4(0, 0, 0, 0, 0), "0A", 4242));
        assert_eq!(
            scan_table_content(&table, local, v4(224, 0, 0, 251, 5353), None),
            None
        );
    }

    #[test]
    fn wildcard_local_matches_on_port() {
        // Socket bound to 0.0.0.0: the local column is the wildcard, so
        // only the port can be compared.
        let table = format!(
            "{HEADER}{}",
            line(v4(0, 0, 0, 0, 68), v4(0, 0, 0, 0, 0), "07", 555)
        );
        assert_eq!(udp_table(&table, 68, None), [555]);
    }

    #[test]
    fn outbound_tcp_cannot_borrow_a_dual_stack_listener() {
        // An outbound flow must not inherit a listening application's policy.
        let local = (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8080);
        let remote = (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        let table = format!("{HEADER}{}", line(local, remote, "0A", 909));
        assert_eq!(
            scan_table_content(&table, v4(10, 0, 0, 7, 8080), v4(1, 2, 3, 4, 55000), None),
            None
        );
    }

    #[test]
    fn outbound_tcp_requires_a_connected_exact_tuple() {
        let local = v4(10, 0, 0, 7, 8080);
        let remote = v4(1, 2, 3, 4, 55000);
        for listener_local in [local, v4(0, 0, 0, 0, 8080)] {
            let table = format!(
                "{HEADER}{}",
                line(listener_local, v4(0, 0, 0, 0, 0), "0A", 909)
            );
            assert_eq!(scan_table_content(&table, local, remote, Some(1000)), None);
        }
        let table = format!("{HEADER}{}", line(local, remote, "0A", 909));
        assert_eq!(scan_table_content(&table, local, remote, Some(1000)), None);
    }

    #[test]
    #[cfg(target_endian = "little")] // literal little-endian kernel output
    fn v4_mapped_entry_matches_v4_flow() {
        // Dual-stack connected socket: appears only in the v6 table as
        // ::ffff:a.b.c.d. Hand-crafted real-format tcp6 line.
        let table = format!(
            "{HEADER}   3: 0000000000000000FFFF00000500000A:01BB 0000000000000000FFFF0000D1558E01:C350 01 00000000:00000000 00:00000000 00000000  1000        0 31337 1 0000000000000000 20 4 30 10 -1\n"
        );
        // ::ffff:1.142.85.209? Group "D1558E01" -> bytes 01 8E 55 D1.
        let remote = v4(1, 142, 85, 209, 0xC350);
        assert_eq!(
            scan_table_content(&table, v4(10, 0, 0, 5, 443), remote, None),
            Some(31337)
        );
    }

    #[test]
    fn exact_match_beats_wildcard() {
        let local = v4(10, 0, 2, 15, 9000);
        let remote = v4(9, 9, 9, 9, 443);
        let table = format!(
            "{HEADER}{}{}",
            line(v4(0, 0, 0, 0, 9000), v4(0, 0, 0, 0, 0), "0A", 1),
            line(local, remote, "01", 2),
        );
        assert_eq!(scan_table_content(&table, local, remote, None), Some(2));
    }

    #[test]
    fn udp_counts_every_socket_on_the_local_port() {
        // A connected socket can sendto() anywhere, and IP_PKTINFO sets any
        // local source address, so neither the remote nor the bound address
        // rules a row out. Only the port does.
        let local = v4(10, 0, 2, 15, 9000);
        let remote = v4(9, 9, 9, 9, 443);
        let table = format!(
            "{HEADER}{}{}{}{}{}{}",
            line(local, remote, "01", 1),
            line(v4(0, 0, 0, 0, 9000), v4(0, 0, 0, 0, 0), "07", 2),
            line(local, v4(10, 9, 9, 9, 9), "01", 3),
            line(v4(127, 0, 0, 1, 9000), v4(0, 0, 0, 0, 0), "07", 4),
            line(
                (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 9000),
                (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                "07",
                5
            ),
            line(local, remote, "01", 1),
        );
        assert_eq!(udp_table(&table, local.1, None), [1, 2, 3, 4, 5]);
        assert!(udp_table(&table, 9001, None).is_empty());
    }

    #[test]
    fn udp_candidates_belong_to_the_socket_uid() {
        let local = v4(10, 0, 2, 15, 9000);
        let remote = v4(9, 9, 9, 9, 443);
        let other =
            line(local, v4(0, 0, 0, 0, 0), "07", 2).replace("  1000        0", "  1001        0");
        let table = format!("{HEADER}{}{other}", line(local, remote, "01", 1));
        assert_eq!(udp_table(&table, local.1, Some(1000)), [1]);
        assert_eq!(udp_table(&table, local.1, Some(1001)), [2]);
        assert_eq!(udp_table(&table, local.1, None), [1, 2]);
        let orphan = format!("{HEADER}{}", line(local, remote, "07", 0));
        assert!(udp_table(&orphan, local.1, None).is_empty());
    }

    #[test]
    fn udp_needs_one_owner_for_every_socket_on_the_port() {
        use std::net::UdpSocket;
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt as _;
        let uid = nix::unistd::getuid().as_raw();
        let ours = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = ours.local_addr().unwrap().port();
        // Bound to another address on the same port: IP_PKTINFO lets it send
        // as 127.0.0.1:port.
        let Ok(other) = UdpSocket::bind(("127.0.0.2", port)) else {
            return;
        };
        let owner = || loop {
            let search = socket_owner(
                Protocol::Udp,
                Direction::Outbound,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                port,
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
                9,
                Some(uid),
            );
            // As on a computer under load, when the next packet goes on.
            if search != Search::PutOff {
                return pid_of(search);
            }
        };
        assert_eq!(owner(), Some(std::process::id()), "both sockets are ours");

        // Hand the second socket to another process and close our copy.
        let raw = other.as_raw_fd();
        let mut command = std::process::Command::new("sleep");
        command.arg("30");
        // SAFETY: fcntl is async-signal-safe and touches only the child's
        // copy of the descriptor table.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(raw, libc::F_SETFD, 0) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
        let Ok(mut child) = command.spawn() else {
            return;
        };
        drop(other);
        let held = format!("/proc/{}/fd/{raw}", child.id());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !fs::read_link(&held).is_ok_and(|t| t.to_string_lossy().starts_with("socket:"))
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        let shared = owner();
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(shared, None, "two processes hold sockets on the port");
        drop(ours);
    }

    #[test]
    fn udp_attributes_one_process_holding_a_wildcard_and_a_bound_socket() {
        // Both sockets can send from 127.0.0.1:port. Counting inodes, not
        // owners, left this flow unattributed, as it did for avahi's
        // 0.0.0.0:5353 and [::]:5353.
        use std::net::UdpSocket;
        use std::os::fd::{FromRawFd as _, OwnedFd};
        fn reuse_bound(ip: Ipv4Addr, port: u16) -> Option<UdpSocket> {
            // SAFETY: plain socket calls on a descriptor this function owns;
            // the pointers are to locals that outlive each call.
            unsafe {
                let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
                if fd < 0 {
                    return None;
                }
                let fd = OwnedFd::from_raw_fd(fd);
                let one: libc::c_int = 1;
                let addr = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: port.to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(ip.octets()),
                    },
                    sin_zero: [0; 8],
                };
                let raw = std::os::fd::AsRawFd::as_raw_fd(&fd);
                let ok = libc::setsockopt(
                    raw,
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    (&one as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                ) == 0
                    && libc::bind(
                        raw,
                        (&addr as *const libc::sockaddr_in).cast(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    ) == 0;
                ok.then(|| UdpSocket::from(fd))
            }
        }
        let Some(wildcard) = reuse_bound(Ipv4Addr::UNSPECIFIED, 0) else {
            return;
        };
        let port = wildcard.local_addr().unwrap().port();
        let Some(bound) = reuse_bound(Ipv4Addr::LOCALHOST, port) else {
            return;
        };
        let owner = pid_of(socket_owner(
            Protocol::Udp,
            Direction::Outbound,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
            9,
            Some(nix::unistd::getuid().as_raw()),
        ));
        drop((wildcard, bound));
        assert_eq!(owner, Some(std::process::id()));
    }

    #[test]
    fn udp_needs_a_complete_search_across_both_tables() {
        let dir = tempfile::tempdir().unwrap();
        let table4 = dir.path().join("udp");
        let table6 = dir.path().join("udp6");
        let local = v4(10, 0, 2, 15, 9000);
        let remote = v4(9, 9, 9, 9, 443);
        fs::write(&table4, format!("{HEADER}{}", line(local, remote, "01", 1))).unwrap();
        let tables = [table4.to_str().unwrap(), table6.to_str().unwrap()];
        let deadline = within(Duration::from_secs(1));
        // A table that exists but cannot be read leaves the search partial.
        fs::create_dir(&table6).unwrap();
        assert_eq!(
            udp_inodes_from_tables(&tables, local.1, Some(1000), deadline),
            None
        );
        // An absent table (ipv6.disable=1) holds no sockets at all.
        fs::remove_dir(&table6).unwrap();
        assert_eq!(
            udp_inodes_from_tables(&tables, local.1, Some(1000), deadline),
            Some(vec![1])
        );

        fs::write(&table6, HEADER).unwrap();
        assert_eq!(
            udp_inodes_from_tables(&tables, local.1, Some(1000), deadline),
            Some(vec![1])
        );
        let mapped = (
            IpAddr::V6(Ipv4Addr::new(10, 0, 2, 15).to_ipv6_mapped()),
            9000,
        );
        fs::write(
            &table6,
            format!(
                "{HEADER}{}",
                line(mapped, (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0), "07", 2)
            ),
        )
        .unwrap();
        assert_eq!(
            udp_inodes_from_tables(&tables, local.1, Some(1000), deadline),
            Some(vec![1, 2]),
            "a dual-stack socket on the port is a candidate too"
        );
        fs::write(&table6, HEADER).unwrap();
        assert_eq!(
            udp_inodes_from_tables(&tables, local.1, Some(1000), within(Duration::ZERO)),
            None
        );
        // No socket on the port at all.
        assert_eq!(
            udp_inodes_from_tables(&tables, 9001, Some(1000), deadline),
            None
        );
    }

    #[test]
    fn the_receiver_uid_is_given_only_when_one_user_can_receive() {
        let entry = |local, remote, state, uid| TableEntry {
            local,
            remote,
            state,
            inode: 1,
            uid,
        };
        let any = v4(0, 0, 0, 0, 0);
        let to = v4(10, 0, 0, 1, 22);
        let from = v4(10, 0, 0, 2, 40000);
        let ssh = entry(v4(0, 0, 0, 0, 22), any, 0x0A, 0);
        let tcp = |entries: &[_]| receiver_uid_in(entries, Protocol::Tcp, to, from);

        // A connection of another user, a listener on another address and one
        // on another port say nothing.
        let others = [
            entry(to, from, 0x01, 1000),
            entry(v4(127, 0, 0, 1, 22), any, 0x0A, 1000),
            entry(v4(0, 0, 0, 0, 2222), any, 0x0A, 1000),
        ];
        assert_eq!(tcp(&others), None);
        assert_eq!(tcp(&[&others[..], &[ssh]].concat()), Some(0));

        // A dual-stack listener counts for IPv4, whoever it belongs to.
        let six = |uid| {
            let any = (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 22);
            entry(any, (any.0, 0), 0x0A, uid)
        };
        assert_eq!(tcp(&[six(0)]), Some(0));
        assert_eq!(tcp(&[ssh, six(0)]), Some(0));
        assert_eq!(tcp(&[ssh, six(1000)]), None);

        // A connected UDP socket receives from its peer only.
        let udp = |entries: &[_]| receiver_uid_in(entries, Protocol::Udp, to, from);
        assert_eq!(udp(&[entry(to, any, 0x07, 5)]), Some(5));
        assert_eq!(udp(&[entry(to, from, 0x01, 5)]), Some(5));
        let elsewhere = v4(10, 0, 0, 3, 40000);
        assert_eq!(udp(&[entry(to, elsewhere, 0x01, 5)]), None);
    }

    #[test]
    fn the_tables_name_the_user_of_a_real_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        let from = v4(127, 0, 0, 1, 40000);
        let uid = receiver_uid(Protocol::Tcp, (local.ip(), local.port()), from);
        // SAFETY: getuid has no preconditions.
        assert_eq!(uid, Some(unsafe { libc::getuid() }));
        assert_eq!(receiver_uid(Protocol::Icmp, from, from), None);
    }

    /// This process, as a pass reads it.
    fn running() -> Running {
        let me = std::process::id();
        let process = PathBuf::from(format!("/proc/{me}"));
        Running::read(&process, me, &mut HashMap::new()).unwrap()
    }

    #[test]
    fn a_holder_changes_when_it_closes_the_socket_or_execs() {
        use std::os::fd::AsRawFd as _;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let fd = socket.as_raw_fd();
        let inode = fs::metadata(format!("/proc/self/fd/{fd}")).unwrap().ino();
        let running = running();
        let holder = running.holding(fd, inode);
        assert_eq!(holder.generation().0, std::process::id());
        assert!(holder.is_unchanged());
        let ran = |change: &dyn Fn(&mut Program)| {
            let mut other = holder.clone();
            change(&mut other.program);
            other
        };
        let other_path = ran(&|p| p.path = Some(Path::new("/bin/other").into()));
        assert!(!other_path.is_unchanged());
        // Replaced under the same name.
        let other_file = ran(&|p| p.image.as_mut().unwrap().1 ^= 1);
        assert!(!other_file.is_unchanged() && other_file.still_holds());
        let mut recycled = holder.clone();
        recycled.owner.starttime += 1;
        assert!(!recycled.is_unchanged(), "another process, same pid");
        assert!(!recycled.still_holds());
        drop(socket);
        assert!(!holder.is_unchanged() && !holder.still_holds());
        let gone = Path::new("/proc/4294967295");
        assert!(Running::read(gone, u32::MAX, &mut HashMap::new()).is_none());
    }

    #[test]
    fn processes_are_compared_by_an_image_that_could_be_read() {
        let me = running();
        assert!(me.runs_image_of(&running()));
        let mut unread = me.clone();
        unread.program.image = None;
        assert!(!unread.runs_image_of(&me));
        assert!(!unread.runs_image_of(&unread), "two unknown images");
    }

    #[test]
    fn a_stat_in_memory_gives_the_key_of_an_ordinary_one() {
        let exe = Path::new("/proc/self/exe");
        let (key, mount) = stat_in_memory(exe).unwrap();
        assert_eq!(key, image_key(&fs::metadata(exe).unwrap()));
        assert_ne!(mount, 0, "this kernel gives mount ids");
        assert!(!running().is_remote(), "the tests are built on a disk");
        assert_eq!(stat_in_memory(Path::new("/proc/self/none")), None);
    }

    #[test]
    fn an_image_that_somebody_else_answers_for_is_told_by_its_mount() {
        let table = "\
33 2 0:30 /@ / rw,relatime shared:1 - btrfs /dev/nvme1n1p2 rw,ssd
92 33 0:70 / /home rw,nosuid shared:52 - nfs4 server:/home rw,hard
93 33 0:71 / /mnt/a\\040- rw,nosuid shared:53 master:1 - fuse.sshfs u@h: rw,user_id=1000
94 33 8:17 / /media rw,nosuid - fuseblk /dev/sdb1 rw
95 33 0:72 / /share rw - cifs //server/share rw
96 33 0:40 / /sys/fs/fuse/connections rw - fusectl fusectl rw
9 33 0:9 / /srv rw - overlay overlay rw
";
        for (id, remote) in [
            (33, Some(false)),
            (92, Some(true)),
            (93, Some(true)),
            (94, Some(true)),
            (95, Some(true)),
            (96, Some(false)),
            (9, Some(false)),
            (3, None),
        ] {
            assert_eq!(is_remote_in(table, id), remote, "mount {id}");
        }

        let process = tempfile::tempdir().unwrap();
        fs::write(process.path().join("mountinfo"), table).unwrap();
        let is_remote = |id| is_remote_mount(process.path(), id);
        assert_eq!([92, 94, 33].map(is_remote), [true, true, false].map(Some));
        assert_eq!(is_remote(u64::MAX), None, "detached");
    }

    #[test]
    fn a_program_that_may_not_be_read_is_named_once_in_the_journal() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};
        if nix::unistd::getuid().is_root() {
            eprintln!("skipped: root may read everything");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (program, link) = (dir.path().join("net-srv"), dir.path().join("exe"));
        let named = |path: &Path| UNREADABLE.lock().contains(path);
        symlink(&program, &link).unwrap();
        assert!(MappedImage::open(&link).is_none(), "it has ended");
        assert!(!named(&program));
        fs::write(&program, "").unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(MappedImage::open(&link).is_none());
        assert!(named(&program));
    }

    /// pasta serves the ports of a rootless container and leaves the mount
    /// namespace it was started in. On Btrfs it counted as a program on a
    /// network drive: its ports had no name, and nobody was asked.
    #[test]
    fn an_image_on_a_mount_of_nobody_is_looked_for_at_its_path() {
        let dir = tempfile::tempdir().unwrap();
        // Resolved, or a link in it would have the last word.
        let at = fs::canonicalize(dir.path()).unwrap();
        let (program, other, alias) = (at.join("pasta"), at.join("other"), at.join("alias"));
        fs::write(&program, "the same bytes").unwrap();
        fs::write(&other, "the same bytes").unwrap();
        std::os::unix::fs::symlink(&at, &alias).unwrap();
        let (image, _) = stat_in_memory(&program).unwrap();

        const ROOT: &str = "33 2 0:33 /root / rw,relatime shared:1 - btrfs /dev/vda3 rw\n";
        let mounted = |kind: &str| {
            let point = at.display();
            format!("{ROOT}92 33 0:70 / {point} rw,nosuid - {kind} x rw\n")
        };
        assert!(is_local_file(&program, &image, ROOT));
        assert!(is_local_file(&program, &image, &mounted("tmpfs")));
        // To look there could take for ever.
        for kind in ["nfs4", "fuse.sshfs", "autofs"] {
            assert!(!is_local_file(&program, &image, &mounted(kind)), "{kind}");
        }
        assert!(!is_local_file(&alias.join("pasta"), &image, ROOT), "a link");
        assert!(!is_local_file(&other, &image, ROOT), "another file");
        assert!(!is_local_file(&program, &image, ""), "an unknown table");

        // The whole answer, with a mount that no table has. What is not at
        // its path is remote, unless it is on a disk.
        const DETACHED: u64 = u64::MAX;
        let mut remote = HashMap::new();
        let mut is_remote = |path: &Path| {
            is_remote_image(
                Path::new("/proc/self"),
                Some(path),
                &image,
                DETACHED,
                &mut remote,
            )
        };
        assert_eq!(is_remote(&other), libc::major(image.0) == 0);
        assert!(!is_remote(&program));
        assert!(!is_remote(&other), "the mount is known by now");
    }

    #[test]
    fn inode_zero_rows_are_skipped() {
        // TIME_WAIT rows have inode 0; they must not shadow anything nor
        // be returned as an (unattributable) match.
        let local = v4(10, 0, 2, 15, 41000);
        let remote = v4(1, 1, 1, 1, 443);
        let table = format!("{HEADER}{}", line(local, remote, "06", 0));
        assert_eq!(scan_table_content(&table, local, remote, None), None);
    }

    // -- /proc/{pid}/stat parsing -----------------------------------------

    #[test]
    fn parses_starttime_around_weird_comm() {
        // comm may contain spaces and parens; fields count from last ')'.
        let stat = "1234 (my (we) ird proc) S 1 1234 1234 0 -1 4194560 1189 0 2 0 3 1 0 0 20 0 1 0 987654 22200320 1000 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0";
        assert_eq!(parse_starttime(stat), Some(987654));
    }

    // -- caches ------------------------------------------------------------

    #[test]
    fn cache_hits_within_ttl_and_expires_after() {
        let mut c: TtlCache<u32, u32> = TtlCache::new(Duration::from_secs(2), 8);
        let t0 = Instant::now();
        c.insert(1, 100, t0);
        assert_eq!(c.get(&1, t0), Some(100));
        assert_eq!(c.get(&1, t0 + Duration::from_millis(1900)), Some(100));
        assert_eq!(c.get(&1, t0 + Duration::from_millis(2100)), None);
        // Expired entry was dropped, not resurrected.
        assert_eq!(c.get(&1, t0), None);
    }

    #[test]
    fn cache_evicts_oldest_when_full() {
        let mut c: TtlCache<u32, u32> = TtlCache::new(Duration::from_secs(60), 2);
        let t0 = Instant::now();
        c.insert(1, 10, t0);
        c.insert(2, 20, t0 + Duration::from_millis(1));
        c.insert(3, 30, t0 + Duration::from_millis(2));
        assert_eq!(
            c.get(&1, t0 + Duration::from_millis(3)),
            None,
            "oldest evicted"
        );
        assert_eq!(c.get(&2, t0 + Duration::from_millis(3)), Some(20));
        assert_eq!(c.get(&3, t0 + Duration::from_millis(3)), Some(30));
    }

    // -- sha256 -------------------------------------------------------------

    #[test]
    fn sha256_of_known_content() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("cfc-sha-test-{}", std::process::id()));
        {
            let mut f = fs::File::create(&path).unwrap();
            f.write_all(b"hello world").unwrap();
        }
        let got = sha256_file(&path, SHA256_MAX_LEN);
        fs::remove_file(&path).ok();
        assert_eq!(
            got.as_deref(),
            Some("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9")
        );
    }

    #[test]
    fn an_unchanged_image_is_not_rehashed_and_a_changed_one_is() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("image");
        fs::write(&path, b"first").unwrap();
        let key = image_key(&fs::metadata(&path).unwrap());
        SHA_CACHE
            .lock()
            .insert(key, "cached-placeholder".into(), Instant::now());
        assert_eq!(
            sha256_open_file(fs::File::open(&path).unwrap(), 1024).as_deref(),
            Some("cached-placeholder"),
            "same key, no reread"
        );
        fs::write(&path, b"hello world").unwrap();
        assert_ne!(image_key(&fs::metadata(&path).unwrap()), key);
        assert_eq!(
            sha256_open_file(fs::File::open(&path).unwrap(), 1024).as_deref(),
            Some("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"),
            "a changed image misses the cache"
        );
        SHA_CACHE.lock().remove(&key);
    }

    #[test]
    fn only_settled_images_are_cached() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("image");
        fs::write(&path, b"fresh image").unwrap();
        let meta = fs::metadata(&path).unwrap();
        let ctime = UNIX_EPOCH + Duration::new(meta.ctime() as u64, meta.ctime_nsec() as u32);
        assert!(!settled(&meta, ctime));
        assert!(!settled(&meta, ctime - Duration::from_secs(5)));
        assert!(settled(&meta, ctime + DIGEST_SETTLE));

        // Written just now, so hashing it must not fill the cache.
        assert!(sha256_open_file(fs::File::open(&path).unwrap(), 1024).is_some());
        assert_eq!(
            SHA_CACHE.lock().get(&image_key(&meta), Instant::now()),
            None
        );
    }

    #[test]
    fn sha256_uses_the_opened_image_after_path_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("image");
        fs::write(&path, b"hello world").unwrap();
        let file = fs::File::open(&path).unwrap();
        fs::rename(&path, dir.path().join("previous-image")).unwrap();
        fs::write(&path, b"different image").unwrap();
        assert_eq!(
            sha256_open_file(file, 1024).as_deref(),
            Some("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9")
        );
    }

    #[test]
    fn mapped_identity_requires_a_consistent_link_and_digest() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        let link = dir.path().join("mapped-image");
        fs::write(&first, b"hello world").unwrap();
        fs::write(&second, b"another image").unwrap();
        symlink(&first, &link).unwrap();

        let identity = MappedImage::open(&link)
            .unwrap()
            .finish(&link, HOST_MOUNT_NS)
            .unwrap();
        assert_eq!(identity.path, first);
        assert!(!identity.unlinked);
        assert!(identity.confirmed, "the path names the image here");
        assert_eq!(
            identity.sha256.as_deref(),
            Some("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9")
        );

        let image = MappedImage::open(&link).unwrap();
        fs::remove_file(&link).unwrap();
        symlink(&second, &link).unwrap();
        assert_eq!(
            image.finish(&link, HOST_MOUNT_NS),
            None,
            "mixed image identity is unknown"
        );
    }

    #[test]
    fn the_packet_thread_does_not_hash_an_unsettled_image() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let fresh = dir.path().join("fresh");
        fs::write(&fresh, b"hello world").unwrap();
        let fresh_link = dir.path().join("fresh-link");
        symlink(&fresh, &fresh_link).unwrap();
        let settled_image = ["/usr/bin/sleep", "/bin/sleep", "/bin/sh"]
            .into_iter()
            .map(Path::new)
            .find(|p| p.exists())
            .unwrap();
        let settled_link = dir.path().join("settled-link");
        symlink(settled_image, &settled_link).unwrap();
        let digest = |link: &Path| {
            MappedImage::open(link)
                .and_then(|i| i.finish(link, HOST_MOUNT_NS))
                .unwrap()
                .sha256
        };

        let (fresh_there, settled_there) = std::thread::scope(|s| {
            s.spawn(|| {
                crate::provenance::mark_datapath_thread();
                (digest(&fresh_link), digest(&settled_link))
            })
            .join()
            .unwrap()
        });
        assert_eq!(fresh_there, None, "touched just now, so not hashed here");
        assert!(settled_there.is_some(), "a settled image is still hashed");
        assert_eq!(
            digest(&fresh_link).as_deref(),
            Some("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"),
            "off the packet thread it is"
        );
    }

    #[test]
    fn an_image_is_unsettled_only_while_waiting_brings_it_a_digest() {
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let image: ImageKey = (1, 2, 3, 0, 0, 1_699_999_999, 500_000_000);
        let left = |image: ImageKey, now| Unsettled::of(&image, now).map(|u| u.left);
        assert_eq!(left(image, now), Some(Duration::from_millis(1_500)));
        assert_eq!(left(image, now + Duration::from_millis(1_500)), None);
        let set_back = now - Duration::from_secs(1);
        assert_eq!(left(image, set_back), None, "changed in the future");
        let large = (1, 2, SHA256_MAX_LEN + 1, 0, 0, image.5, image.6);
        assert_eq!(left(large, now), None, "never hashed");
    }

    /// A copy of a program, started at once and connecting: `cp curl mine;
    /// ./mine`. The packet thread learns that it has to wait, and how long.
    #[test]
    fn a_file_just_copied_has_a_digest_once_it_has_settled() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixDatagram;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mine");
        fs::copy("/bin/sh", &path).unwrap();
        let (socket, _peer) = UnixDatagram::pair().unwrap();
        let inode = fs::metadata(format!("/proc/self/fd/{}", {
            use std::os::fd::AsRawFd as _;
            socket.as_raw_fd()
        }))
        .unwrap()
        .ino();
        let socket = std::os::fd::OwnedFd::from(socket);
        // Another test thread's fork() can briefly hold the copy open for
        // writing.
        let mut child = (0..20)
            .find_map(|_| {
                match std::process::Command::new(&path)
                    .args(SH_WAITS)
                    .stdin(socket.try_clone().unwrap())
                    .spawn()
                {
                    Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                        std::thread::sleep(Duration::from_millis(50));
                        None
                    }
                    other => Some(other),
                }
            })
            .unwrap()
            .unwrap();
        let link = format!("/proc/{}/exe", child.id());
        let deadline = Instant::now() + Duration::from_secs(5);
        while fs::read_link(&link).unwrap() != path && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }

        let (fresh, unsettled, later, given_up, memoized, touched) = std::thread::scope(|s| {
            s.spawn(|| {
                crate::provenance::mark_datapath_thread();
                let budget = within(Duration::from_secs(2));
                let search = pid_owning_inode(inode, None, Some(child.id()), budget);
                let Search::Found(owner) = search else {
                    panic!("the child has the socket: {search:?}");
                };
                // Changed again if this machine is too busy to get here
                // within 2 s.
                let (fresh, was) = (0..5)
                    .find_map(|_| {
                        let mode = fs::Permissions::from_mode(0o700);
                        fs::set_permissions(&path, mode).unwrap();
                        let (process, unsettled) = owner.resolve();
                        unsettled.map(|unsettled| (process, unsettled))
                    })
                    .expect("changed less than 2 s ago");
                // Its next packet, read again half a second before the end.
                std::thread::sleep(was.left.saturating_sub(Duration::from_millis(500)));
                owner.resolve();
                std::thread::sleep(was.left.min(Duration::from_millis(500)));
                let later = owner.resolve_same(&was);
                // Nor is a connection given up meanwhile a reason to forget
                // who opened it.
                let closed = SocketOwner { fd: -1, ..owner };
                let given_up = (closed.resolve().0, closed.resolve_same(&was));
                let memoized = owner.resolve();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
                let touched = owner.resolve_same(&was);
                (fresh, was, later, given_up, memoized, touched)
            })
            .join()
            .unwrap()
        });
        let _ = child.kill();
        let _ = child.wait();

        assert_eq!(
            (fresh.exe.as_path(), &fresh.sha256),
            (path.as_path(), &None)
        );
        assert!(unsettled.left <= DIGEST_SETTLE);
        assert!(!given_up.0.exe_is_known());
        assert_eq!(given_up.1, later);
        let later = later.expect("the same image");
        assert_eq!(later.sha256, sha256_file(&path, SHA256_MAX_LEN));
        assert!(later.sha256.is_some());
        assert_eq!(memoized, (later, None));
        assert_eq!(touched, None, "changed since");
    }

    #[test]
    fn a_hash_budget_refills_at_its_rate() {
        let t0 = Instant::now();
        let mut budget = HashBudget::new(t0);
        let image = SHA256_MAX_LEN;
        assert!((0..HASH_BURST / image).all(|_| budget.take(image, t0)));
        assert!(!budget.take(image, t0), "spent");
        assert!(!budget.take(1, t0), "a small file costs the minimum charge");
        let later = t0 + Duration::from_secs(2);
        assert!(budget.take(image, later), "2 s refill 64 MiB");
        assert!(!budget.take(HASH_MIN_CHARGE, later));
        assert!(
            !budget.take(HASH_MIN_CHARGE, t0),
            "an earlier instant refills nothing"
        );
    }

    #[test]
    fn the_packet_thread_hashes_within_its_owner_class_budget() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("image");
        fs::write(&path, b"owned image").unwrap();
        let meta = fs::metadata(&path).unwrap();
        let class = usize::from(meta.uid() != 0);
        let now = Instant::now();
        let budgets = Mutex::new([HashBudget::new(now); 2]);
        budgets.lock()[class].bytes = HASH_MIN_CHARGE;

        assert!(hash_admitted(&meta, &budgets, now), "the first hash fits");
        assert!(!hash_admitted(&meta, &budgets, now), "the second does not");
        assert_eq!(
            budgets.lock()[1 - class].bytes,
            HASH_BURST,
            "the other owner class is untouched"
        );
        SHA_CACHE
            .lock()
            .insert(image_key(&meta), "cached".into(), now);
        assert!(
            hash_admitted(&meta, &budgets, now),
            "a cached digest costs nothing"
        );
    }

    #[test]
    fn only_a_walk_past_its_cap_is_remembered() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixDatagram;
        use std::os::unix::process::CommandExt as _;
        // A child holds a socket no cache knows, so only a walk finds it.
        let socket = UnixDatagram::unbound().unwrap();
        let raw = socket.as_raw_fd();
        let link = fs::read_link(format!("/proc/self/fd/{raw}")).unwrap();
        let inode: u64 = link
            .to_str()
            .and_then(|l| l.strip_prefix("socket:["))
            .and_then(|l| l.strip_suffix(']'))
            .unwrap()
            .parse()
            .unwrap();
        let mut command = std::process::Command::new("sleep");
        command.arg("30");
        // SAFETY: fcntl is async-signal-safe and touches only the child's
        // copy of the descriptor table.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(raw, libc::F_SETFD, 0) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
        let mut child = command.spawn().unwrap();
        drop(socket);
        let pid = child.id();
        let held = format!("/proc/{pid}/fd/{raw}");
        let far = || within(Duration::from_secs(5));
        let wait = Instant::now() + Duration::from_secs(5);
        while !fs::read_link(&held).is_ok_and(|t| t == link) && Instant::now() < wait {
            std::thread::sleep(Duration::from_millis(10));
        }

        // An expired deadline, as under load, says nothing about the table.
        let expired = walk_for_socket(pid, u64::MAX, within(Duration::ZERO), Some(0));
        let after_expiry = pid_has_socket_inode(pid, inode, far());
        INODE_PID_CACHE.lock().remove(&inode);
        // A zero cap stands in for a descriptor table too long to walk.
        let first = walk_for_socket(pid, u64::MAX, far(), Some(0));
        let again = pid_has_socket_inode(pid, inode, far());
        let of = |uid, cookie| {
            INODE_PID_CACHE.lock().remove(&inode);
            pid_of(pid_owning_inode(inode, uid, cookie, far()))
        };
        let of_another_user = of(Some(u32::MAX - 12), None);
        let of_its_user = of(user_of(pid), None);
        let hinted = of(None, Some(pid));
        let _ = child.kill();
        let _ = child.wait();

        assert_eq!(expired, Probe::Cut);
        assert!(
            matches!(after_expiry, Probe::Found(o) if o.pid() == pid),
            "not remembered, so walked and found"
        );
        assert_eq!(first, Probe::Overran);
        assert_eq!(again, Probe::Overran, "remembered, not walked again");
        assert_eq!(of_another_user, None, "other searches skip it");
        assert_eq!(of_its_user, Some(pid), "after all the others");
        assert_eq!(hinted, Some(pid), "its own connection still walks it");
    }

    #[test]
    fn identity_follows_an_exec_at_the_same_pid() {
        // Pid and start time survive exec, so nothing keyed on them may
        // stand in for the image: each resolve must see the current one.
        use std::io::Write as _;
        let mut child = std::process::Command::new("sh")
            .args(["-c", "read _; exec sleep 30"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let link = format!("/proc/{pid}/exe");
        // spawn() can return before the child has exec'd sh; until then its
        // image is this test binary.
        let me = std::env::current_exe().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while fs::read_link(&link).unwrap() == me && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let before = resolve(pid);
        assert_eq!(before.exe, fs::read_link(&link).unwrap());

        child.stdin.take().unwrap().write_all(b"\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while fs::read_link(&link).unwrap() == before.exe && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let mapped = fs::read_link(&link).unwrap();
        let after = resolve(pid);
        let _ = child.kill();
        let _ = child.wait();
        if mapped == before.exe {
            return; // sh and sleep are one multi-call binary here
        }
        assert_eq!(after.exe, mapped);
        assert_ne!(after.sha256, before.sha256);
    }

    /// Runs a fresh copy of `sh` under `wrapper`, deletes the copy once it is
    /// mapped and resolves the process. `None` when it never got mapped.
    fn resolve_deleted_image(image: &Path, wrapper: &[&str]) -> Option<PathBuf> {
        fs::copy("/bin/sh", image).unwrap();
        let mut command = match wrapper.split_first() {
            Some((program, args)) => {
                let mut c = std::process::Command::new(program);
                c.args(args).arg(image);
                c
            }
            None => std::process::Command::new(image),
        };
        command.args(SH_WAITS).stdin(std::process::Stdio::piped());
        // Another test thread's fork() can briefly hold the new copy open for
        // writing.
        let mut child = (0..20)
            .find_map(|_| match command.spawn() {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(Duration::from_millis(50));
                    None
                }
                other => Some(other),
            })?
            .ok()?;
        let link = format!("/proc/{}/exe", child.id());
        let deadline = Instant::now() + Duration::from_secs(5);
        let mapped = loop {
            if fs::read_link(&link).ok().as_deref() == Some(image) {
                break true;
            }
            if Instant::now() > deadline || child.try_wait().ok().flatten().is_some() {
                break false;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        fs::remove_file(image).unwrap();
        let exe = mapped.then(|| resolve(child.id()).exe);
        let _ = child.kill();
        let _ = child.wait();
        exe
    }

    #[test]
    fn a_deleted_image_keeps_its_suffix_in_another_user_namespace() {
        // In its own user and mount namespace a process can mount its bytes
        // at /usr/bin/curl, run them and delete them. Without the suffix the
        // path would be the host curl's; a temporary copy stands in for it.
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image");

        // Here, an upgraded program keeps the path its rules name.
        assert_eq!(
            resolve_deleted_image(&image, &[]).as_deref(),
            Some(image.as_path())
        );

        let Some(exe) = resolve_deleted_image(&image, &["unshare", "--user"]) else {
            return; // no unprivileged user namespaces here
        };
        let mut deleted = image.into_os_string();
        deleted.push(DELETED_SUFFIX);
        assert_eq!(exe.as_os_str(), deleted);
    }

    #[test]
    fn an_image_from_another_namespace_mount_is_neither_confirmed_nor_stripped() {
        // The process itself stays in this user and mount namespace but runs
        // bytes a child namespace mounted, through /proc/<child>/root. Its
        // link reads the child's path, which names nothing here.
        use std::io::{BufRead as _, BufReader};
        use std::process::{Command, Stdio};
        let dir = tempfile::tempdir().unwrap();
        let mut holder = Command::new("unshare")
            .args(["-rm", "sh", "-c"])
            .arg(r#"mount -t tmpfs tmpfs "$0" && cp /bin/sh "$0/image" && echo ready && read _"#)
            .arg(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        let _ = BufReader::new(holder.stdout.take().unwrap()).read_line(&mut ready);
        if ready.trim() != "ready" {
            let _ = holder.wait();
            return; // no unprivileged user namespaces here
        }
        let image = dir.path().join("image");
        let via_child = PathBuf::from(format!("/proc/{}/root", holder.id()))
            .join(image.strip_prefix("/").unwrap());
        let mut child = Command::new(&via_child)
            .args(SH_WAITS)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let link = format!("/proc/{}/exe", child.id());
        let deadline = Instant::now() + Duration::from_secs(5);
        while fs::read_link(&link).ok().as_deref() != Some(&image) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        // Our mount namespace stands in for the host's, which tests cannot
        // read: the process shares it, but its image is not on its mounts.
        let link = PathBuf::from(link);
        let live = MappedImage::open(&link).and_then(|i| i.finish(&link, "/proc/self/ns/mnt"));
        fs::remove_file(&via_child).unwrap();
        let exe = resolve(child.id()).exe;
        let _ = child.kill();
        let _ = child.wait();
        drop(holder.stdin.take());
        let _ = holder.wait();

        let live = live.expect("the image is readable through /proc");
        assert_eq!(live.path, image);
        assert!(
            !live.confirmed,
            "a hidden path from another namespace's mount"
        );
        let mut deleted = image.into_os_string();
        deleted.push(DELETED_SUFFIX);
        assert_eq!(exe.as_os_str(), deleted);
    }

    #[test]
    fn a_path_naming_another_file_here_is_not_the_image() {
        let dir = tempfile::tempdir().unwrap();
        let host = dir.path().join("curl");
        let mounted = dir.path().join("mounted-over-curl");
        fs::write(&host, b"host image").unwrap();
        fs::write(&mounted, b"namespace image").unwrap();
        let mounted_key = image_key(&fs::metadata(&mounted).unwrap());
        assert_eq!(path_view(&host, &mounted_key), PathView::OtherFile);
        assert_eq!(path_view(&mounted, &mounted_key), PathView::Image);
        assert_eq!(
            path_view(&dir.path().join("absent"), &mounted_key),
            PathView::Hidden,
            "a path invisible here cannot be judged"
        );
    }

    #[test]
    fn an_absent_path_is_confirmed_only_in_the_host_mount_namespace() {
        // A user mounts a tmpfs over a directory in a mount namespace of their
        // own and runs a copy of sh from it. The path reads like a host
        // path, but nothing is there on the host. Our own mount namespace
        // stands in for the host's, which tests cannot read.
        use std::io::{BufRead as _, BufReader};
        use std::process::{Command, Stdio};
        let ours = "/proc/self/ns/mnt";
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image");
        let mut child = Command::new("unshare")
            .args(["-rm", "sh", "-c"])
            .arg(r#"mount -t tmpfs tmpfs "$0" && cp /bin/sh "$0/image" && echo ready && exec "$0/image" "$@""#)
            .arg(dir.path())
            .args(SH_WAITS)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        let _ = BufReader::new(child.stdout.take().unwrap()).read_line(&mut ready);
        if ready.trim() != "ready" {
            let _ = child.wait();
            return; // no unprivileged user namespaces here
        }
        let link = PathBuf::from(format!("/proc/{}/exe", child.id()));
        let deadline = Instant::now() + Duration::from_secs(5);
        while fs::read_link(&link).ok().as_deref() != Some(&image) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let foreign = MappedImage::open(&link).and_then(|i| i.finish(&link, ours));
        let resolved = resolve(child.id());
        let _ = child.kill();
        let _ = child.wait();

        assert!(
            !image.exists(),
            "the copy exists only in the child's namespace"
        );
        let foreign = foreign.expect("the image is readable through /proc");
        assert_eq!(foreign.path, image, "the path is kept for display");
        assert!(!foreign.confirmed);
        assert_eq!(resolved.exe, image);
        assert!(!resolved.exe_confirmed);

        // The same kind of path in our own namespace is confirmed: here the
        // upgraded image of a running program, which no longer has a name.
        let copy = dir.path().join("upgraded");
        fs::copy("/bin/sh", &copy).unwrap();
        let mut child = (0..20)
            .find_map(|_| {
                match Command::new(&copy)
                    .args(SH_WAITS)
                    .stdin(Stdio::piped())
                    .spawn()
                {
                    Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                        std::thread::sleep(Duration::from_millis(50));
                        None
                    }
                    other => Some(other),
                }
            })
            .unwrap()
            .unwrap();
        let link = PathBuf::from(format!("/proc/{}/exe", child.id()));
        let deadline = Instant::now() + Duration::from_secs(5);
        while fs::read_link(&link).ok().as_deref() != Some(&copy) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        fs::remove_file(&copy).unwrap();
        let own = MappedImage::open(&link).and_then(|i| i.finish(&link, ours));
        let _ = child.kill();
        let _ = child.wait();
        let own = own.expect("the image is readable through /proc");
        assert!(own.unlinked);
        assert!(own.confirmed);
    }

    #[test]
    fn digest_keys_track_size_when_modification_time_is_restored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("image");
        fs::write(&path, b"first image").unwrap();
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        let before = file.metadata().unwrap();
        file.set_len(12).unwrap();
        file.set_modified(before.modified().unwrap()).unwrap();
        let after = file.metadata().unwrap();
        assert_eq!(before.modified().unwrap(), after.modified().unwrap());
        assert_ne!(image_key(&before), image_key(&after));
    }

    #[test]
    fn sha256_skips_oversized_files() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("cfc-sha-cap-test-{}", std::process::id()));
        {
            let mut f = fs::File::create(&path).unwrap();
            f.write_all(&[0u8; 4096]).unwrap();
        }
        let got = sha256_file(&path, 1024);
        fs::remove_file(&path).ok();
        assert_eq!(got, None);
    }

    #[test]
    fn sha256_missing_file_is_none() {
        assert_eq!(
            sha256_file(Path::new("/nonexistent/cfc-test"), SHA256_MAX_LEN),
            None
        );
    }

    // -- kernel exec table integration --------------------------------------

    use cfc_ebpf_proto::{ExecEvent, FILENAME_LEN};

    /// A pid that cannot exist: pid_max is at most 2^22 on 64-bit Linux.
    const DEAD_PID: u32 = 0x7fff_fffe;

    fn kernel_table(pid: u32, exe: &str, uid: u32, ppid: u32) -> KernelProcTable {
        let t = KernelProcTable::new();
        t.set_live(true);
        let mut e = ExecEvent::zeroed();
        e.pid = pid;
        e.ppid = ppid;
        e.uid = uid;
        e.gid = uid + 1;
        let n = exe.len().min(FILENAME_LEN);
        e.filename[..n].copy_from_slice(&exe.as_bytes()[..n]);
        e.filename_len = n as u16;
        t.observe_exec(&e, None, Instant::now());
        t
    }

    #[test]
    fn an_exec_record_without_a_mapped_image_cannot_supply_a_policy_path() {
        // An absolute exec argument may still be an unresolved alias. Only
        // /proc can attest the mapped path used by executable rules.
        let table = kernel_table(DEAD_PID, "/usr/bin/curl", 1000, 7);
        let p = resolve_inner(DEAD_PID, None, Instant::now(), &table).unwrap();
        assert_eq!(p.pid, DEAD_PID);
        assert!(!p.exe_is_known());
        assert_eq!(p.exe, PathBuf::from(cfc_core::UNKNOWN_EXE));
        assert_eq!(p.uid, Some(1000));
        assert_eq!(p.gid, Some(1001));
        assert_eq!(p.ppid, Some(7));
        assert_eq!(p.sha256, None, "no mapped image left to hash");
        assert_eq!(p.package, None);
        assert_eq!(p.provenance, cfc_core::Provenance::Unknown);
        assert!(p.cmdline.is_empty());
    }

    #[test]
    fn without_a_kernel_record_a_dead_pid_still_fails_the_way_it_used_to() {
        let empty = KernelProcTable::new();
        assert!(resolve_inner(DEAD_PID, None, Instant::now(), &empty).is_err());
        // ... and `resolve` turns that into the unattributed record, with no
        // fabricated uid. That contract is what keeps uid-scoped root rules
        // from matching traffic nobody could attribute.
        let unknown = Process::unknown(DEAD_PID);
        assert_eq!(unknown.uid, None);
        assert_eq!(unknown.gid, None);
    }

    #[test]
    fn the_filesystem_uid_is_the_fourth_uid_field() {
        // A setuid-root program run by uid 1000 that then set its fsuid to 33.
        let status = "Name:\tmount.nfs\nPPid:\t77\nUid:\t1000\t0\t0\t33\n\
                      Gid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(status_ids(status), Some((Some(77), 1000, 1000, 33)));
        assert_eq!(status_ids("PPid:\t1\nUid:\t1000\nGid:\t1000\n"), None);
    }

    #[test]
    fn live_credentials_win_over_the_exec_record() {
        // A process can setuid() after exec. While /proc can be read, the
        // packet path's fallback takes the live real uid, not the exec
        // record's. Resync reads the live fsuid, the uid NFQA_UID carries.
        let me = std::process::id();
        let table = kernel_table(me, "/nonexistent/from-the-exec-event", 4242, 77);
        let st = read_starttime(me);
        let p = resolve_inner(me, st, Instant::now(), &table).unwrap();
        assert_eq!(p.uid, Some(nix::unistd::getuid().as_raw()));
        assert_eq!(p.gid, Some(nix::unistd::getgid().as_raw()));
        assert_eq!(p.ppid, Some(std::os::unix::process::parent_id()));
    }

    #[test]
    fn live_credentials_survive_a_name_that_is_not_utf8() {
        use std::os::unix::ffi::OsStrExt as _;
        // The comm is the file name, so the status file's Name line is not
        // UTF-8 either.
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join(std::ffi::OsStr::from_bytes(b"sl\xffep"));
        fs::copy("/bin/sh", &image).unwrap();
        let mut child = (0..20)
            .find_map(|_| {
                match std::process::Command::new(&image)
                    .args(SH_WAITS)
                    .stdin(std::process::Stdio::piped())
                    .spawn()
                {
                    Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                        std::thread::sleep(Duration::from_millis(50));
                        None
                    }
                    other => Some(other),
                }
            })
            .unwrap()
            .unwrap();
        let pid = child.id();
        let comm = format!("/proc/{pid}/comm");
        let deadline = Instant::now() + Duration::from_secs(5);
        while fs::read(&comm).ok().as_deref() != Some(b"sl\xffep\n") && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let p = ProcFsProcess::new(pid as i32).unwrap();
        let procfs_status = p.status();
        let ids = live_ids(&p);
        let uid = resolve_inner(
            pid,
            read_starttime(pid),
            Instant::now(),
            &KernelProcTable::new(),
        )
        .unwrap()
        .uid;
        let _ = child.kill();
        let _ = child.wait();

        assert!(procfs_status.is_err(), "procfs cannot parse this status");
        let me = nix::unistd::getuid().as_raw();
        let (ppid, live_uid, _, _) = ids.expect("the status file is read lossily");
        assert_eq!(ppid, Some(std::process::id()));
        assert_eq!(live_uid, me);
        assert_eq!(uid, Some(me));
    }

    #[test]
    fn a_readable_proc_exe_always_wins_over_the_exec_path() {
        // The exec event records the path passed to execve(); /proc/<pid>/exe
        // is the canonical path of the image actually mapped, and it is what
        // the digest, package provenance and every `exe` rule are written in
        // terms of. Switching the eBPF layer on must not silently change the
        // path a running process is reported under.
        let me = std::process::id();
        let real = std::fs::read_link(format!("/proc/{me}/exe")).unwrap();
        let table = kernel_table(me, "/nonexistent/from-the-exec-event", 1000, 1);
        let p = resolve_inner(me, read_starttime(me), Instant::now(), &table).unwrap();
        assert_eq!(p.exe, real);
    }

    /// Prompt sharing keys on the start time, so the resolver must report
    /// one, the same one on every resolve of a process.
    #[test]
    fn a_resolved_process_carries_its_start_time() {
        let me = std::process::id();
        let empty = KernelProcTable::new();
        let st = read_starttime(me);
        let first = resolve_inner(me, st, Instant::now(), &empty).unwrap();
        let again = resolve_inner(me, st, Instant::now(), &empty).unwrap();
        assert!(first.started_at.is_some());
        assert_eq!(first.started_at, again.started_at);
        assert!(first.started_at.unwrap() <= chrono::Utc::now());
        // A start time the image read was not checked against is not reported.
        let stale = resolve_inner(me, Some(1), Instant::now(), &empty).unwrap();
        assert_eq!(stale.started_at, None);
    }

    #[test]
    fn a_relative_exec_path_is_never_used_as_an_exe() {
        // `./configure`-style paths mean nothing outside the launcher's cwd.
        let table = kernel_table(DEAD_PID, "./configure", 1000, 1);
        let p = resolve_inner(DEAD_PID, None, Instant::now(), &table).unwrap();
        assert_eq!(p.exe, PathBuf::from(cfc_core::UNKNOWN_EXE));
        assert_eq!(p.uid, Some(1000), "the rest of the record is still used");
    }

    #[test]
    fn a_table_that_is_not_live_changes_nothing() {
        let table = kernel_table(DEAD_PID, "/usr/bin/curl", 1000, 7);
        table.set_live(false);
        assert!(resolve_inner(DEAD_PID, None, Instant::now(), &table).is_err());
    }

    #[test]
    fn a_recycled_pid_falls_back_to_proc_instead_of_reusing_the_record() {
        let me = std::process::id();
        let table = kernel_table(me, "/nonexistent/from-the-exec-event", 4242, 77);
        // Bind the record to one start time...
        assert!(table.get(me, Some(1), Instant::now()).is_some());
        // ...then resolve with a different one, as a recycled pid would.
        let p = resolve_inner(me, Some(2), Instant::now(), &table).unwrap();
        assert_ne!(p.uid, Some(4242), "the stale exec record must not be used");
        assert_eq!(
            p.uid,
            Some(nix::unistd::getuid().as_raw()),
            "the /proc reads take over"
        );
    }
}
