//! In-kernel `connect()` enforcement, and the bpffs pins that outlive the
//! daemon.
//!
//! Everything else in this crate observes. This module is the one part that
//! *decides* without a userspace round trip, and the reason it exists is one
//! sentence: without it, any root process lifts the whole guarantee with
//! `nft delete table inet colony_firewall`, and killing the daemon stops every
//! future decision from being made at all.
//!
//! The mechanism is BPF link pinning. A link held only by a process dies with
//! that process; a link pinned into bpffs is held by the filesystem, so the
//! program stays attached and keeps refusing `connect()` after the daemon is
//! gone - killed, crashed, OOM'd or stopped by an attacker who got root. The
//! map it consults is pinned the same way, so the next daemon picks up exactly
//! the state the last one left.
//!
//! What this does not do, and cannot: confine root. Root can `rm` a pin, and
//! nothing running as root can stop that. What changes is the cost. "Stop the
//! daemon" no longer works, and neither does "flush the ruleset"; an attacker
//! has to know CFC specifically and go take the pins out.
//!
//! # Pin layout
//!
//! ```text
//! /sys/fs/bpf/colony-firewall/v5/
//!   connect4        pinned link  - IPv4 enforcement
//!   connect6        pinned link  - IPv6 enforcement
//!   exec            pinned link  - precommits a deny when no daemon runs
//!   exit            pinned link  - evicts the verdict of a process that died
//!   VERDICTS        pinned map   - tgid -> verdict, written by the daemon
//!   EXE_RULES       pinned map   - exe-path hash -> verdict, for the exec link
//!   EXE_RULES_ON    pinned map   - whether EXE_RULES is worth hashing for
//!   ENFORCE_STATS   pinned map   - per-CPU counters
//!   DENY_EVENTS     pinned map   - one record per refusal, drained by the daemon
//!   SOCK_PIDS       pinned map   - socket cookie -> tgid, for attribution
//! ```
//!
//! `DENY_EVENTS` is pinned for the same reason as the maps, though the
//! first instinct is not to: a ring buffer nobody drains fills up. It does, and
//! that costs a log line - the refusal already happened when the record could
//! not be written. Leaving it unpinned costs much more: on the inherited path
//! the *previous* daemon's programs are the ones still attached and writing, so
//! an unpinned ring would leave every in-kernel refusal after a restart silent.
//! Observed exactly that way on a real machine: 48 refusals counted, none
//! reported.
//!
//! The `v<N>` component is [`cfc_ebpf_proto::ABI_VERSION`]. It is in the *path* because an
//! object built against a different event layout is a different program and
//! must not inherit the previous one's pins; putting the version in a file
//! inside a shared directory would mean reading it before knowing whether it
//! can be trusted. Directories for other versions are unpinned on startup,
//! which is what makes an upgrade work: without it the old program would stay
//! attached forever beside the new one, consulting a map nothing writes to.
//!
//! The attach mode buys no exclusivity. aya attaches through `bpf_link_create`
//! on every kernel this supports (5.7 and later), and the kernel stacks
//! cgroup links whatever the mode says, so a second copy attaches without an
//! error. Cgroup programs are AND-ed: a leftover keeps voting until its pin is
//! removed, which is why [`prepare`] and [`attach`] remove leftovers by name.
//!
//! Nothing here survives a reboot. bpffs is an in-memory filesystem, so a
//! stale pin from a previous boot is not a case that exists.

use std::io;
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, Context as _};
use aya::maps::{HashMap as BpfHashMap, MapData, PerCpuArray};
use aya::programs::links::FdLink;
use aya::programs::{CgroupAttachMode, CgroupSockAddr};
use aya::Ebpf;
use cfc_core::Process;
use cfc_ebpf_proto::{enforce_stat, ABI_VERSION};
use parking_lot::Mutex;
use tracing::{debug, warn};

use super::proc_table::KernelProcTable;
use crate::decision::Engine;

/// Where the kernel expects a bpffs to be mounted. systemd mounts it here on
/// every system this daemon targets; if it is absent, enforcement is skipped
/// rather than pinned somewhere else, because "somewhere else" would be a
/// directory on a real filesystem where `BPF_OBJ_PIN` fails anyway.
const BPFFS: &str = "/sys/fs/bpf";

/// `BPF_FS_MAGIC` from `include/uapi/linux/magic.h`. Checked because
/// `/sys/fs/bpf` existing as a plain directory - which is what it is before
/// anything mounts over it - is indistinguishable from the real thing by
/// `stat`, and pinning into it would silently do nothing useful.
const BPF_FS_MAGIC: i64 = 0xcafe_4a11;

/// One directory for all of CFC's pins, so an operator can see and remove the
/// whole thing in one step. Documented in the README as *the* way to lift
/// enforcement by hand, and removed by `start` when this daemon will not steer
/// what is in it.
const PIN_NAMESPACE: &str = super::PIN_ROOT;

/// ELF symbol names, as with the other programs.
pub(super) const PROG_CONNECT4: &str = "cfc_connect4";
pub(super) const PROG_CONNECT6: &str = "cfc_connect6";
/// Identical enforcement without `bpf_get_socket_cookie`, for kernels whose
/// verifier does not offer that helper to sock_addr programs. Tried second;
/// only O(1) attribution is lost, never enforcement.
pub(super) const PROG_CONNECT4_BASIC: &str = "cfc_connect4_basic";
pub(super) const PROG_CONNECT6_BASIC: &str = "cfc_connect6_basic";

pub(super) const MAP_SOCK_PIDS: &str = "SOCK_PIDS";

pub(super) const MAP_VERDICTS: &str = "VERDICTS";
pub(super) const MAP_STATS: &str = "ENFORCE_STATS";
pub(super) const MAP_DENY_EVENTS: &str = "DENY_EVENTS";
pub(super) const MAP_EXE_RULES: &str = "EXE_RULES";
pub(super) const MAP_EXE_RULES_ON: &str = "EXE_RULES_ON";

/// Pin name for the `sched_process_exit` link.
///
/// Pinned for one reason, and it is not the reason the connect links are.
/// Those are pinned so enforcement *continues* without the daemon; this one is
/// pinned so enforcement does not silently **rot** without it.
///
/// `VERDICTS` outlives the daemon, so an entry written for a pid stays there
/// after that pid is gone. Linux recycles pids. Without a live exit program to
/// evict them, a machine running with a dead daemon accumulates denials
/// attached to nothing, and unrelated programs start losing the network as
/// they inherit recycled pids. It fails closed, so nothing breaks loudly - the
/// protection just decays into noise.
///
/// Deliberately *not* adopted on restart, unlike the connect links. The exit
/// program publishes to `EXIT_EVENTS`, unpinned and rebuilt every start; a
/// program adopted from the previous run would go on publishing into a ring
/// this daemon cannot read. So startup removes a stale pin - which detaches the
/// old program - and pins a fresh one. The pin is there to cover the gap
/// between two daemons, not to be inherited across it.
pub(super) const LINK_EXIT: &str = "exit";

/// Pin name for the `sched_process_exec` link.
///
/// Pinned for the reason the exit link is not: so a process that execs while
/// no daemon is running still gets a verdict. The exec program reads
/// `EXE_RULES` - the daemon's process-wide rules compiled into the kernel -
/// and writes `VERDICTS` itself, which is the whole of what makes enforcement
/// outlive its control plane.
///
/// That only works if the table it reads is pinned too, hence `EXE_RULES` and
/// `EXE_RULES_ON` alongside it. Not pinning them would leave an adopted
/// program consulting a map the new daemon cannot see - the exact failure the
/// pinned `DENY_EVENTS` exists to avoid.
///
/// Replaced on restart rather than inherited, exactly like [`LINK_EXIT`]: the
/// program also writes `EXEC_EVENTS`, rebuilt every start.
pub(super) const LINK_EXEC: &str = "exec";

/// Writes precomputed verdicts into the pinned map.
///
/// Handed to the exec consumer, which is the only place that can populate it:
/// a verdict is per-pid, and `exec` is the moment a pid acquires the identity
/// the rules are written against.
///
/// Cheap to clone (one `Arc`). The mutex is held only for a map update - the
/// exec consumer is a single task, so it is uncontended in practice and exists
/// to satisfy the borrow checker rather than to arbitrate.
#[derive(Clone)]
pub(super) struct VerdictSink {
    map: Arc<Mutex<BpfHashMap<MapData, u32, u32>>>,
    engine: Engine,
    table: KernelProcTable,
    /// The kernel's own rule table, `None` when the object predates it.
    exe_rules: Option<Arc<Mutex<BpfHashMap<MapData, u64, u32>>>>,
    /// The gate the exec program reads before hashing. `None` likewise.
    exe_rules_on: Option<Arc<Mutex<aya::maps::Array<MapData, u32>>>>,
    /// What was last written to the kernel, so an unchanged recompute costs no
    /// syscalls. `None` until the first compile.
    last_compiled: Arc<Mutex<Option<std::collections::HashMap<u64, u32>>>>,
    /// Held for a whole [`Self::resync`]. Each run decides from the rules it
    /// read and writes afterwards, so two overlapping runs could finish in the
    /// wrong order and leave the older rule set's answers in the kernel.
    resync: Arc<Mutex<()>>,
    /// Whether an exit path removes a denial once its process is gone, and
    /// the exec program clears one when its process execs. Until
    /// [`Self::set_exits_evicted`] says so, neither the daemon nor the exec
    /// program writes one. Written under `exe_rules_on`'s lock.
    exits_evicted: Arc<std::sync::atomic::AtomicBool>,
}

impl VerdictSink {
    /// Takes the pinned `VERDICTS` map out of the object.
    pub(super) fn new(
        bpf: &mut Ebpf,
        engine: Engine,
        table: KernelProcTable,
    ) -> anyhow::Result<Self> {
        let map = bpf
            .take_map(MAP_VERDICTS)
            .ok_or_else(|| anyhow!("no map named `{MAP_VERDICTS}` in the object"))?;
        let map = BpfHashMap::<_, u32, u32>::try_from(map)
            .with_context(|| format!("{MAP_VERDICTS} is not a hash map"))?;
        // Both are optional so a daemon can still drive an older object: a
        // missing table means no in-kernel precommit, which is the behaviour
        // before this existed, not a failure.
        let exe_rules = bpf
            .take_map(MAP_EXE_RULES)
            .and_then(|m| BpfHashMap::<_, u64, u32>::try_from(m).ok())
            .map(|m| Arc::new(Mutex::new(m)));
        let exe_rules_on = bpf
            .take_map(MAP_EXE_RULES_ON)
            .and_then(|m| aya::maps::Array::<_, u32>::try_from(m).ok())
            .map(|m| Arc::new(Mutex::new(m)));
        if exe_rules.is_none() || exe_rules_on.is_none() {
            warn!(
                "this object has no in-kernel rule table; processes that exec \
                 while the daemon is down will not get a verdict"
            );
        }

        Ok(Self {
            map: Arc::new(Mutex::new(map)),
            engine,
            table,
            exe_rules,
            exe_rules_on,
            last_compiled: Arc::new(Mutex::new(None)),
            resync: Arc::new(Mutex::new(())),
            exits_evicted: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    /// Recomputes the verdict of every process on the machine.
    ///
    /// Called when the rule set changes, which is the only event that can
    /// invalidate an entry without the process doing anything. `on_exec` alone
    /// is not enough and the gap it leaves is the interesting one: a user
    /// clicking "Block always" in a prompt creates a rule for a program that is
    /// *already running*, so without this the block would be enforced by the
    /// packet path and never reach the kernel - and killing the daemon would
    /// lift the block that had just been asked for.
    ///
    /// Observed exactly that way on a real machine before this existed: a deny
    /// rule added for a running process was honoured by NFQUEUE
    /// (`source="rule"`) and the kernel counters never moved.
    ///
    /// Every pid in /proc is judged, not only the ones the exec tracepoint
    /// reported. The proc table is empty after every restart and its entries
    /// expire an hour after exec, so a browser started before the daemon, or
    /// yesterday, never got the deny a rule added today asks for. Every pid
    /// already in the map is judged too, so an entry whose process is gone is
    /// cleared.
    ///
    /// Cost: a handful of small /proc reads per process, then one `bpf(2)`
    /// call per deny and per entry already in the map. It runs on the blocking
    /// pool through the loader's coalescing task, never on an async worker or
    /// the packet path, and a burst of rule changes costs one or two runs.
    ///
    /// Only the last check before a deny happens while the map lock is held,
    /// and the lock is taken per write. That is a constraint, not an accident:
    /// `on_exec` and `on_exit` block on the verdict mutex from inside the ring
    /// consumers, and a stalled exec ring is a dropped record, which is a
    /// process with no in-kernel verdict at all.
    ///
    /// Without an exit path that evicts and an exec program that clears on
    /// exec (see [`Self::set_exits_evicted`]) it only clears.
    pub(super) fn resync(&self) {
        // One run at a time, so the last run to write is the one that read the
        // newest rules. Not the map lock: the ring consumers never wait on this.
        let _run = self.resync.lock();
        // The kernel's table first: it governs processes that do not exist yet,
        // and it is what survives this daemon.
        self.compile_rules();

        // An exec the consumer records after this instant has its own verdict,
        // written by `on_exec` from a fresher view than this run's.
        let started = Instant::now();
        let entries: std::collections::HashSet<u32> = self.map.lock().keys().flatten().collect();
        let evicted = self
            .exits_evicted
            .load(std::sync::atomic::Ordering::Relaxed);
        let plan = plan_resync(&self.engine, &entries, evicted);
        let planned = plan.len();

        // Re-date every planned write before the lock. Between the view and
        // the write a pid can be recycled, or the process can exec another
        // program, and `on_exec` installs the new program's verdict as soon as
        // it sees the execve. Writing from the old view then overwrites it -
        // a fresh DENY erased, or a stale one left on a program no rule
        // denies. A pid with no process now still clears.
        let work: Vec<Planned> = plan.into_iter().filter(Planned::still_judged).collect();

        let mut denied = 0usize;
        for p in work {
            let mut map = self.map.lock();
            // Checked under the lock `on_exec` writes through, so an exec
            // recorded before this point cannot be overwritten by this run.
            if self.table.exec_seen_since(p.pid, started) {
                continue;
            }
            let r = if !p.deny {
                clear(&mut map, p.pid)
            } else if still_owned(p.pid, p.judged_at) {
                // Again under the lock `on_exit` clears under: a process that
                // exited since the re-dating may already be evicted, and a
                // deny written now would stay on its pid for the next owner.
                denied += 1;
                map.insert(&p.pid, &cfc_ebpf_proto::verdict::DENY, 0)
            } else {
                continue;
            };
            if let Err(e) = r {
                warn!(pid = p.pid, "verdict resync failed: {e}");
            }
        }

        debug!(
            entries = entries.len(),
            planned, denied, "resynced in-kernel verdicts after a rule change"
        );
    }

    /// Decides whether this newly-exec'd process gets an in-kernel answer.
    ///
    /// Only denials are written, and only when no rule that could apply to this
    /// process depends on a destination. Two things follow from that, both
    /// deliberate:
    ///
    /// * **an allow is never written.** `VERDICTS` holds denials only; an
    ///   allowed process keeps the packet path, which re-checks every flow. A
    ///   stale allow after pid reuse would be a security problem rather than an
    ///   inconvenience, which is why there is none to go stale.
    /// * **a stale entry is always cleared**, even when the answer is "no
    ///   answer". A pid that re-execs into a different binary must not inherit
    ///   the verdict written for the one before it.
    ///
    /// `Reject` counts as a denial. `EPERM` straight out of `connect()` is if
    /// anything closer to what a Reject rule promises - an immediate error
    /// rather than a silent timeout - than the injected RST it replaces.
    pub(super) fn on_exec(&self, pid: u32, proc: &Process) {
        // Decide on the path /proc reports, not the string execve() was
        // handed. The event's path may be a symlink (/usr/bin/python3 ->
        // python3.12) while rules written from prompts carry the resolved
        // target - so deciding on the event string meant a prompt-created
        // "block always" never engaged in-kernel for symlink-invoked
        // programs, and a CLI rule naming the symlink denied a process the
        // packet path would have prompted for. This read also corrects the
        // kernel's own precommit, which can only hash the execve string: by
        // the time this runs, whatever the exec program wrote for a
        // mismatched spelling is overwritten or cleared. The residual window
        // is the exec-to-consumer latency, and the packet path covers it.
        //
        // Dated first, so the write below can tell this process from a later
        // owner of the pid.
        let judged_at = proc_starttime(pid);
        let as_process = &exec_view(pid, proc);
        let deny = self
            .exits_evicted
            .load(std::sync::atomic::Ordering::Relaxed)
            && self.engine.denies_process_wide(as_process);
        let mut map = self.map.lock();
        // An abstention clears, like in resync: any existing entry for this
        // pid was written for the binary it just exec'd away from, and the
        // packet path decides the ambiguous case with the real hash in hand.
        // So does a deny while no exit path would remove it.
        //
        // A deny lands only on the process judged. The exit consumer runs on
        // its own task and may already have cleared this pid - a refused
        // program often exits within milliseconds - and a deny written after
        // that stays on a dead pid for its next owner. Checked under the lock
        // `on_exit` clears under, so the two cannot interleave.
        let r = if deny && still_owned(pid, judged_at) {
            map.insert(&pid, &cfc_ebpf_proto::verdict::DENY, 0)
        } else {
            clear(&mut map, pid)
        };
        if let Err(e) = r {
            warn!(pid, deny, "could not update the in-kernel verdict: {e}");
        } else if deny {
            debug!(pid, exe = %as_process.exe.display(), "in-kernel deny installed");
        }
        drop(map);
    }

    /// Compiles the process-wide rules into the kernel's own table.
    ///
    /// After this, a process that execs while no daemon is running still gets
    /// an answer: the exec program hashes the path it was handed, finds it
    /// here, and writes `VERDICTS` itself.
    ///
    /// **The precedence is not reimplemented.** For each executable any rule
    /// mentions, this asks `Engine::process_wide_action` - the same function
    /// the live path uses - and writes an entry only when it says Deny. So the
    /// kernel can never refuse something the daemon would have allowed: a
    /// higher-precedence allow, a destination-scoped rule, an expired or
    /// disabled one all come back through the same code that governs the
    /// packet path.
    ///
    /// The synthetic process carries the exe and nothing else. That is safe
    /// only because `compilable_exe_paths` already excluded every executable a
    /// uid-scoped rule could touch - a uid-less process does *not* match a
    /// uid-scoped allow, so evaluating one here would compile the deny that
    /// allow was meant to outrank (the exact defect fixed in e56429b; the
    /// earlier version of this comment claimed the opposite). Hash-scoped
    /// rules still make `process_wide_action` abstain, which means "no entry",
    /// which means "ask the packet path" - never "allow".
    ///
    /// Only paths [`kernel_matchable`] accepts are compiled: for the others
    /// the exec program's key and `/proc` disagree, and `on_exec` and resync
    /// decide alone.
    ///
    /// Full rebuild rather than a diff: the table is one entry per exe-scoped
    /// rule, and a diff would have to reason about which removals are safe.
    pub(super) fn compile_rules(&self) {
        let Some(rules) = self.exe_rules.as_ref() else {
            return;
        };
        let mut table = rules.lock();

        // Every executable any enabled rule names. A path nothing mentions
        // cannot produce a deny, so it need not be asked about.
        // `None` means a uid-scoped rule names no executable and so could apply
        // to any program: nothing can be compiled safely. Empty the table
        // rather than leave a stale one behind.
        let exes = self.engine.compilable_exe_paths().unwrap_or_default();

        let mut wanted: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
        for exe in &exes {
            let proc = Process {
                exe: exe.clone(),
                exe_confirmed: true,
                ..Process::unknown(0)
            };
            // Probed only when it would be compiled: rules name paths users
            // choose, and the probe touches the file.
            if self.engine.denies_process_wide(&proc) && kernel_matchable(exe) {
                let key = cfc_ebpf_proto::hash_exe_path(exe.as_os_str().as_encoded_bytes());
                wanted.insert(key, cfc_ebpf_proto::verdict::DENY);
            }
        }

        // Nothing to do when the answer has not moved, and usually it has not:
        // this runs on every rule change, and most of them - a port, a host, an
        // allow, a hit count - do not touch which executables are denied
        // outright. Skipping here is the difference between a rule edit costing
        // a handful of `bpf(2)` syscalls and costing none.
        if self.last_compiled.lock().as_ref() == Some(&wanted) {
            return;
        }

        // Drop what is no longer wanted before adding, so a full table cannot
        // reject the additions.
        let stale: Vec<u64> = table
            .keys()
            .flatten()
            .filter(|k| !wanted.contains_key(k))
            .collect();
        for k in stale {
            let _ = table.remove(&k);
        }
        let mut written = 0usize;
        for (k, v) in &wanted {
            match table.insert(k, v, 0) {
                Ok(()) => written += 1,
                Err(e) => warn!(key = k, "could not write an in-kernel exe rule: {e}"),
            }
        }
        drop(table);

        // Memoised only now, and only when every write landed. Recording it
        // before would mean a failed insert was remembered as done and never
        // retried on a later identical recompute.
        if written == wanted.len() {
            *self.last_compiled.lock() = Some(wanted);
        }

        // The gate the exec program reads before hashing anything.
        if let Some(on) = self.exe_rules_on.as_ref() {
            let mut on = on.lock();
            let allowed = self
                .exits_evicted
                .load(std::sync::atomic::Ordering::Relaxed);
            let value: u32 = u32::from(written > 0 && allowed);
            if let Err(e) = on.set(0, &value, 0) {
                warn!("could not update the in-kernel exe-rule gate: {e}");
            }
        }
        debug!(
            rules = written,
            executables = exes.len(),
            "compiled process-wide rules into the kernel"
        );
    }

    /// Records whether an exit path removes a denial once its process is gone,
    /// and the exec program clears one on exec, before the first resync runs.
    ///
    /// Without an exit path (the exit program is not attached, or it cannot
    /// tell a process's death from a thread's and the exit consumer that
    /// confirms it is not running) a denial stays on the pid after the process
    /// dies, and a later process given that pid inherits it. Without the exec
    /// program, a denial stays on a process that exec'd a program no rule
    /// refuses. So the daemon then writes none, it only clears, and the exec
    /// program's gate is shut; an attached exec program still clears a pid's
    /// entry on exec.
    pub(super) fn set_exits_evicted(&self, evicted: bool) {
        let gate = self.exe_rules_on.as_ref().map(|on| on.lock());
        self.exits_evicted
            .store(evicted, std::sync::atomic::Ordering::Relaxed);
        if let (Some(mut on), false) = (gate, evicted) {
            if let Err(e) = on.set(0, &0u32, 0) {
                warn!("could not close the in-kernel exe-rule gate: {e}");
            }
        }
    }

    /// Evicts a dead pid.
    ///
    /// Not merely tidiness: this map is *pinned*, so an entry the daemon
    /// forgets outlives the daemon, and the next process to be handed that pid
    /// would inherit its answer.
    pub(super) fn on_exit(&self, pid: u32) {
        if let Err(e) = clear(&mut self.map.lock(), pid) {
            warn!(pid, "could not evict the in-kernel verdict: {e}");
        }
    }
}

/// Whether the exec program would hash `exe` only for a process `/proc`
/// reports as `exe`.
///
/// The program hashes the string execve() was handed, cut to
/// `FILENAME_LEN - 1` bytes; every userspace decider uses the image `/proc`
/// reports. The two agree only for an ELF file run by its canonical path. A
/// script's image is its interpreter, an alias (`/bin/curl` on a merged
/// `/usr`) never appears in `/proc`, and a cut path also matches every longer
/// one that starts with it. Compiling those refuses in-kernel, until
/// `on_exec` catches up or for good when its record is lost, a program the
/// packet path never matches. A path this daemon cannot open (its sandbox
/// hides homes and /tmp) is kept, as before.
///
/// Only a regular file is read, and without blocking: a rule may name a FIFO
/// or a device, and an open that waits for a writer would hold every later
/// resync behind it.
fn kernel_matchable(exe: &Path) -> bool {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    if exe.as_os_str().len() >= cfc_ebpf_proto::FILENAME_LEN - 1 {
        return false;
    }
    match std::fs::canonicalize(exe) {
        Ok(real) if real != exe => return false,
        Ok(_) => {}
        Err(_) => return true,
    }
    match std::fs::symlink_metadata(exe) {
        Ok(meta) if !meta.is_file() => return false,
        Ok(_) => {}
        Err(_) => return true,
    }
    let Ok(mut file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(exe)
    else {
        return true;
    };
    let mut magic = [0u8; 4];
    file.metadata().is_ok_and(|m| m.is_file())
        && file.read_exact(&mut magic).is_ok()
        && magic == *b"\x7fELF"
}

/// One write a resync means to make, and what it was decided from.
#[derive(Debug)]
struct Planned {
    pid: u32,
    deny: bool,
    /// Start time the process was judged at; `None` when it was already gone.
    judged_at: Option<u64>,
    /// `/proc/<pid>/exe` as read before the judgment, to notice an exec.
    image: Option<PathBuf>,
}

impl Planned {
    /// Whether the pid still holds the process that was judged: same start
    /// time (or still none), and no exec into another image since.
    fn still_judged(&self) -> bool {
        proc_starttime(self.pid) == self.judged_at
            && (self.judged_at.is_none() || raw_exe(self.pid) == self.image)
    }
}

/// What a resync writes: a deny for every process on the machine that the
/// rules refuse outright, and a decision for every pid in `entries` (the map's
/// current keys). Reads /proc and the rules only. With `evicted` false
/// nothing would remove a deny on exit or exec, so none is planned and
/// entries clear.
///
/// A process the daemon cannot read keeps its entry: only "gone" clears one,
/// and the exit tracepoint owns eviction for the rest. Anything short of a
/// process-wide refusal clears, an abstention included: the packet path
/// decides that flow (and prompts when the identity stays incomplete), as it
/// does after `on_exec`.
fn plan_resync(
    engine: &Engine,
    entries: &std::collections::HashSet<u32>,
    evicted: bool,
) -> Vec<Planned> {
    let mut pids = proc_pids();
    pids.extend(entries.iter().copied());
    pids.sort_unstable();
    pids.dedup();

    let mut plan = Vec::new();
    for pid in pids {
        // Before the view, so an exec during it shows up as a changed image.
        let image = raw_exe(pid);
        match proc_view(pid) {
            Some((view, Some(judged_at))) => {
                let deny = evicted && engine.denies_process_wide(&view);
                // Clearing a pid that has no entry is nothing to do.
                if deny || entries.contains(&pid) {
                    plan.push(Planned {
                        pid,
                        deny,
                        judged_at: Some(judged_at),
                        image,
                    });
                }
            }
            // Gone, or not readable. Cleared only if still gone when re-dated.
            _ if entries.contains(&pid) => plan.push(Planned {
                pid,
                deny: false,
                judged_at: None,
                image: None,
            }),
            _ => {}
        }
    }
    plan
}

/// Every process on the machine: the numeric entries of /proc.
fn proc_pids() -> Vec<u32> {
    std::fs::read_dir("/proc")
        .map(|dir| {
            dir.flatten()
                .filter_map(|e| e.file_name().to_str()?.parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// `/proc/<pid>/exe` as the kernel renders it, unprocessed.
fn raw_exe(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

/// `/proc/<pid>/exe` as rules match it, with the packet path's identity
/// checks (`process_resolve`). `None` when the process is gone or its image
/// cannot be read.
///
/// The kernel renders the link in the process's own mount namespace, so a
/// container's `/usr/bin/curl` reads the same as the host's. A path that names
/// a different file here is therefore not this image, and reads as unknown,
/// as it does on the packet path: a host rule for that path must not refuse
/// in-kernel a flow the packet path would prompt for. " (deleted)" is dropped
/// only for an image on the process's own mount, in the daemon's user
/// namespace, for the same reason. An image a live process runs that this
/// daemon cannot open (a FUSE mount of another user, an LSM denial) is
/// unknown too, as on the packet path.
fn proc_exe(pid: u32) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt as _;
    let link = std::path::PathBuf::from(format!("/proc/{pid}/exe"));
    // Opened first, so the checks below all describe one image even if the
    // process execs meanwhile: a later path then names another file.
    let Ok(image) = std::fs::File::open(&link) else {
        // A link that still reads belongs to a live process.
        return std::fs::read_link(&link)
            .ok()
            .map(|_| std::path::PathBuf::from(cfc_core::UNKNOWN_EXE));
    };
    let meta = image.metadata().ok()?;
    let path = std::fs::read_link(&link).ok()?;
    let elsewhere = std::fs::metadata(&path)
        .is_ok_and(|here| (here.dev(), here.ino()) != (meta.dev(), meta.ino()));
    if elsewhere {
        return Some(std::path::PathBuf::from(cfc_core::UNKNOWN_EXE));
    }
    // The namespace check first: it is two readlinks, and mountinfo can be
    // megabytes in a namespace an unprivileged user filled with mounts.
    let unlinked = meta.nlink() == 0
        && crate::process_resolve::in_our_user_namespace(pid)
        && crate::process_resolve::mounted_in(&image, &link.with_file_name("mountinfo"));
    Some(crate::process_resolve::policy_exe_path(path, unlinked))
}

/// Everything a resync decision needs about one pid, read from /proc, plus the
/// start time the read happened at.
///
/// This is *the* decider for `resync`. `matches_process` looks at
/// three things - the executable path, its hash, and the uid - so a view built
/// from the resolved path and the live uid is the whole decision surface; the
/// hash stays `None` here on purpose: a hash-scoped rule then abstains, the
/// sweep clears, and the packet path, which reads the hash, decides.
/// `exe_confirmed` stays false: it only decides path-only Allows, and neither
/// answer to those can produce a kernel deny.
///
/// `None` means the process is gone or its /proc is unreadable, which callers
/// must treat as "no answer" rather than falling back to a guess.
fn proc_view(pid: u32) -> Option<(Process, Option<u64>)> {
    // `proc_exe` strips the kernel's " (deleted)" suffix - a package upgrade
    // under a running program, which process_resolve calls Tuesday on a rolling
    // distribution. Rules match on exact path equality, so the raw suffixed
    // path matched no rule and abstained for none: the sweep then read a
    // standing deny for the *upgraded* binary as a deleted rule and cleared it.
    let exe = proc_exe(pid)?;
    let uid = proc_uid(pid);
    // Read last, so it dates the whole view: a caller comparing it again at
    // write time learns whether anything it read still describes this pid.
    let starttime = proc_starttime(pid);
    Some((
        Process {
            exe,
            uid,
            ..Process::unknown(pid)
        },
        starttime,
    ))
}

/// The process `on_exec` judges: the exec record, with the image and the uid
/// /proc reports now.
///
/// The uid is the filesystem uid, as in [`proc_view`]. The record's uid is the
/// real uid at exec (`bpf_get_current_uid_gid`): a setuid-root program run by
/// uid 1000 carries 1000 there, while the packet path matches its sockets on
/// NFQA_UID, which reads 0. The record stands in only once /proc is gone.
fn exec_view(pid: u32, event: &Process) -> Process {
    Process {
        // When /proc is unreadable, retain the unknown executable supplied by
        // the event consumer. The execve argument cannot attest a mapped
        // image, so missing identity leaves packet policy to NFQUEUE; it must
        // not satisfy an executable-scoped rule.
        exe: proc_exe(pid).unwrap_or_else(|| event.exe.clone()),
        uid: proc_uid(pid).or(event.uid),
        ..event.clone()
    }
}

/// Whether `pid` still holds the process judged at `judged_at`: the same
/// start time, and a thread group not yet gone (a zombie leader alone is
/// gone).
fn still_owned(pid: u32, judged_at: Option<u64>) -> bool {
    judged_at.is_some()
        && proc_starttime(pid) == judged_at
        && !super::loader::process_group_is_gone(pid)
}

/// Filesystem uid of a live process, from `/proc/<pid>/status`: the uid
/// NFQA_UID reports for a socket the process opens (nfnetlink_queue reads the
/// socket file's `f_cred->fsuid`), so the kernel writers judge uid-scoped
/// rules as the packet path does. A socket keeps the fsuid of the process that
/// opened it, so the two can still disagree when the process calling
/// `connect()` now has another fsuid (a uid change after the open, or a socket
/// inherited or passed from another process). The kernel only writes denies,
/// so that can refuse a `connect()` the packet path would allow, never let one
/// through.
///
/// `None` when the process is gone or the line is missing, and the caller must
/// treat that as "cannot decide" rather than "no uid": a uid-scoped allow does
/// not match a process with no uid, so guessing turns an exemption into a
/// refusal that stands.
fn proc_uid(pid: u32) -> Option<u32> {
    fsuid_of(&procfs::process::Process::new(pid as i32).ok()?)
}

/// [`proc_uid`] of an opened /proc entry.
fn fsuid_of(p: &procfs::process::Process) -> Option<u32> {
    crate::process_resolve::live_ids(p).map(|(_, _, _, fsuid)| fsuid)
}

/// Start time of a live process, or `None` when it is gone: the one property
/// of a pid the kernel never recycles within a boot. Every guard against pid
/// reuse in this module compares it across a judge-then-write window.
fn proc_starttime(pid: u32) -> Option<u64> {
    crate::process_resolve::read_starttime(pid)
}

/// Removes `pid`'s entry, treating "there was no entry" as success.
///
/// It nearly always *is* the outcome: only a process with a standing deny ever
/// gets an entry, and every other exec and every exit still comes through here
/// to make sure a recycled pid inherits nothing.
///
/// `MapError::KeyNotFound` looks like the arm to match and is not: aya only
/// returns that from `get`. `remove` hands back the raw `bpf_map_delete_elem`
/// failure, so the absent case has to be read out of the errno. Getting this
/// wrong is not cosmetic - it logged a warning for **every exec on the
/// machine**, which is both a flood and an accusation that the enforcement
/// layer is broken when it is working exactly as intended.
fn clear(map: &mut BpfHashMap<MapData, u32, u32>, pid: u32) -> Result<(), aya::maps::MapError> {
    match map.remove(&pid) {
        Err(e) if is_absent(&e) => Ok(()),
        other => other,
    }
}

/// True when a map error is the kernel saying "no such key".
fn is_absent(err: &aya::maps::MapError) -> bool {
    if matches!(err, aya::maps::MapError::KeyNotFound) {
        return true;
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = source {
        if let Some(io) = e.downcast_ref::<io::Error>() {
            return io.raw_os_error() == Some(libc::ENOENT);
        }
        source = e.source();
    }
    false
}

/// Per-CPU counters, summed. See [`enforce_stat`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct EnforceStats {
    /// `connect()` calls refused in-kernel, before a packet existed.
    pub denied: u64,
    /// `connect()` calls with no entry, which went on to the packet path.
    pub unknown: u64,
    /// Decisions the kernel made and could not report, because the ring was
    /// full.
    pub report_dropped: u64,
}

/// The directory this build pins into.
pub(super) fn pin_dir() -> PathBuf {
    Path::new(PIN_NAMESPACE).join(format!("v{ABI_VERSION}"))
}

/// True when `path` is on a bpffs mount.
fn is_bpffs(path: &Path) -> io::Result<bool> {
    use std::os::unix::ffi::OsStrExt as _;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `buf` is a valid, correctly sized statfs; `c` is NUL-terminated
    // and outlives the call.
    let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut buf) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // `f_type` is already i64 on 64-bit and u32 on 32-bit; the conversion is
    // redundant on the arch clippy is looking at and required on the other.
    #[allow(clippy::useless_conversion)]
    Ok(i64::from(buf.f_type) == BPF_FS_MAGIC)
}

/// Makes sure the pin directory exists on a real bpffs, and removes the pins of
/// any other ABI version.
///
/// Returns `Err` when pinning is not possible at all, which is not fatal to the
/// daemon: the caller records it and attaches without pinning, which still
/// enforces for as long as the process lives.
pub(super) fn prepare() -> anyhow::Result<PathBuf> {
    let root = Path::new(BPFFS);
    if !is_bpffs(root).with_context(|| format!("stat {BPFFS}"))? {
        // States the fact only. The caller in the loader wraps every error
        // from here with the consequence ("cannot be pinned; it will stop
        // when this daemon does") - repeating it here printed the clause
        // twice in one note.
        return Err(anyhow!(
            "{BPFFS} is not a bpffs mount (mount -t bpf bpffs {BPFFS})"
        ));
    }
    let ns = Path::new(PIN_NAMESPACE);
    std::fs::create_dir_all(ns).with_context(|| format!("creating {}", ns.display()))?;
    unpin_other_versions(ns);
    let dir = pin_dir();
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    Ok(dir)
}

/// Removes pins left by an object with a different event ABI.
///
/// Best effort by design: a directory that cannot be cleaned is logged and
/// skipped, because failing here would refuse to start enforcement over a
/// leftover from a version that is no longer running anyway. The attach that
/// follows succeeds either way (links stack), so the error log is the only
/// sign that the old version's programs still refuse beside the new ones.
fn unpin_other_versions(namespace: &Path) {
    let mine = format!("v{ABI_VERSION}");
    let entries = match std::fs::read_dir(namespace) {
        Ok(e) => e,
        Err(e) => {
            debug!("cannot list {}: {e}", namespace.display());
            return;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name == mine.as_str() {
            continue;
        }
        let path = entry.path();
        // `remove_dir_all` on bpffs unpins every object inside, which drops the
        // kernel's last reference to those links and detaches them.
        match std::fs::remove_dir_all(&path) {
            Ok(()) => warn!(
                "removed BPF pins from a previous event ABI at {}; \
                 its in-kernel enforcement is now detached",
                path.display()
            ),
            Err(e) => tracing::error!(
                "could not remove stale BPF pins at {}: {e}; that version's \
                 programs stay attached and keep refusing by a map nothing \
                 steers until the directory is removed or the machine reboots",
                path.display()
            ),
        }
    }
}

/// True when both link pins are present, i.e. a previous daemon left
/// enforcement running and this one should steer it rather than replace it.
///
/// Exactly one pin present is a half-attached leftover - a daemon that died
/// between pinning connect4 and pinning connect6 - and it does not count as
/// attached. [`attach`] removes it before attaching fresh; without that, the
/// leftover - possibly an older build's program - stays attached beside the
/// fresh pair and votes on every connect() it sees, since links stack.
pub(super) fn already_attached(dir: &Path) -> bool {
    dir.join("connect4").exists() && dir.join("connect6").exists()
}

/// Unpins any lone connect-link leftovers so a fresh attach starts clean.
///
/// Removing a pinned link drops the kernel's last reference and detaches the
/// program, so the half that was still enforcing IPv4 stops for the moment
/// between this and the attach a few lines later. That brief gap - covered by
/// the packet path like any other unenforced moment - is the price of not
/// leaving a leftover attached beside the fresh pair.
fn drop_half_attached(dir: &Path) {
    for name in ["connect4", "connect6"] {
        let pin = dir.join(name);
        if !pin.exists() {
            continue;
        }
        match std::fs::remove_file(&pin) {
            Ok(()) => warn!(
                "removed a half-attached {name} pin at {}; a previous daemon \
                 died mid-attach",
                pin.display()
            ),
            Err(e) => warn!(
                "could not remove the stale {name} pin at {}: {e}; its \
                 program stays attached beside the fresh one",
                pin.display()
            ),
        }
    }
}

/// Loads, attaches and pins one `cgroup/connect*` program.
///
/// Returns the verified instruction count when the kernel reports it, matching
/// the other attach helpers.
fn attach_one(
    bpf: &mut Ebpf,
    name: &str,
    cgroup: &std::fs::File,
    pin: Option<&Path>,
) -> anyhow::Result<Option<u32>> {
    let prog: &mut CgroupSockAddr = bpf
        .program_mut(name)
        .ok_or_else(|| anyhow!("no program named `{name}` in the object"))?
        .try_into()
        .with_context(|| format!("`{name}` is not a cgroup_sock_addr program"))?;
    prog.load().context("verifier rejected the program")?;
    let insns = super::loader::verifier_cost(name, prog.info());
    // `Single` claims nothing on a link-based attach: the kernel stacks cgroup
    // links regardless (see the module docs). Leftovers are removed by name
    // before this runs instead.
    let id = prog
        .attach(cgroup.as_fd(), CgroupAttachMode::Single)
        .map_err(anyhow::Error::new)
        .with_context(|| format!("attaching {name} to the cgroup v2 root"))?;

    let Some(pin) = pin else {
        return Ok(insns);
    };
    // Taking the link is what stops `Ebpf`'s drop from detaching it. From here
    // the pin owns it: dropping the returned `PinnedLink` closes this process's
    // fd and leaves the kernel reference held by bpffs, which is the entire
    // point of this module.
    let link = prog
        .take_link(id)
        .map_err(anyhow::Error::new)
        .with_context(|| format!("taking the {name} link"))?;
    let fd_link: FdLink = link
        .try_into()
        .map_err(anyhow::Error::new)
        .with_context(|| format!("{name} link is not fd-based (needs kernel >= 5.7)"))?;
    // On failure this does NOT leave the program attached-but-unpinned:
    // `pin` consumes the link, the error path drops it, and dropping the last
    // fd of a taken link detaches the program - so the caller's `_basic`
    // fallback never runs beside it. Worth stating because the opposite
    // reading (an attached ghost voting next to the fallback) is the natural
    // first guess, and disproving it took a walk through aya's ownership
    // rather than through this file.
    fd_link
        .pin(pin)
        .map_err(anyhow::Error::new)
        .with_context(|| format!("pinning {name} to {}", pin.display()))?;
    Ok(insns)
}

/// Attaches both connect programs, pinning them under `dir` when it is
/// `Some`, and returns every program attached with its verified instruction
/// count.
///
/// `dir` is `None` when [`prepare`] failed: the programs still attach and still
/// enforce, they just stop when this process does. That is strictly better than
/// not attaching, and worse than pinning, so the caller says which happened.
pub(super) fn attach(
    bpf: &mut Ebpf,
    dir: Option<&Path>,
) -> anyhow::Result<Vec<(String, Option<u32>)>> {
    let root = super::cgroup::v2_root()
        .ok_or_else(|| anyhow!("no cgroup2 mount in /proc/mounts (unified hierarchy required)"))?;
    // Read-only, for the same reason as the DNS attach: the kernel wants the
    // cgroup as an attach target, and the unit makes cgroupfs read-only.
    let cgroup = std::fs::File::open(&root)
        .with_context(|| format!("opening cgroup v2 root {}", root.display()))?;

    // This function only runs when already_attached() said no - which
    // includes the half-attached case, where one leftover pin would otherwise
    // stay attached beside the pair attached below.
    if let Some(dir) = dir {
        drop_half_attached(dir);
    }

    let mut out = Vec::with_capacity(4);
    let mut pinned: Vec<std::path::PathBuf> = Vec::with_capacity(4);
    for (name, basic, pin_name) in [
        (PROG_CONNECT4, PROG_CONNECT4_BASIC, "connect4"),
        (PROG_CONNECT6, PROG_CONNECT6_BASIC, "connect6"),
    ] {
        let pin = dir.map(|d| d.join(pin_name));
        // The cookie variant first. A verifier rejection here is the expected
        // answer on a kernel without `bpf_get_socket_cookie` for sock_addr
        // programs, not a bug - so it downgrades to the `_basic` twin rather
        // than failing the layer. Any error on the *fallback* is real and
        // propagates - after unwinding whatever this loop already pinned, or
        // the failure itself would manufacture the half-attached state the
        // cleanup above exists to remove.
        let insns = match attach_one(bpf, name, &cgroup, pin.as_deref()) {
            Ok(i) => {
                if let Some(p) = &pin {
                    pinned.push(p.clone());
                }
                out.push((name.to_string(), i));
                continue;
            }
            Err(first) => {
                // Not "did not verify": attach_one can fail past the verifier
                // (the attach itself, taking the link, pinning), and claiming
                // a verifier rejection for an attach error sent a reader
                // hunting a program bug where there was a state bug.
                warn!(
                    "{name} could not load or attach ({first:#}); attaching \
                     {basic} - enforcement is unaffected; O(1) attribution is \
                     unavailable"
                );
                match attach_one(bpf, basic, &cgroup, pin.as_deref()) {
                    Ok(i) => i,
                    Err(e) => {
                        for p in &pinned {
                            let _ = std::fs::remove_file(p);
                        }
                        return Err(e);
                    }
                }
            }
        };
        if let Some(p) = &pin {
            pinned.push(p.clone());
        }
        out.push((basic.to_string(), insns));
    }
    Ok(out)
}

/// Removes entries for pids that no longer exist.
///
/// Necessary because the exit tracepoint is *not* pinned: while the daemon is
/// down nothing evicts, so a pid recycled in that window would inherit the
/// previous holder's verdict. Sweeping at startup closes it. A stale deny is
/// merely wrong in the safe direction; a stale allow would not be, which is why
/// this runs before the daemon writes anything new.
pub(super) fn sweep(verdicts: &mut BpfHashMap<&mut MapData, u32, u32>) -> usize {
    let stale: Vec<u32> = verdicts
        .keys()
        .flatten()
        .filter(|pid| !Path::new(&format!("/proc/{pid}")).exists())
        .collect();
    let mut removed = 0;
    for pid in stale {
        if verdicts.remove(&pid).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Sums the per-CPU counters.
pub(super) fn stats(map: &PerCpuArray<&MapData, u64>) -> anyhow::Result<EnforceStats> {
    let read = |slot: u32| -> anyhow::Result<u64> {
        map.get(&slot, 0)
            .map(|v| v.iter().sum())
            .map_err(|e| anyhow::Error::new(e).context(format!("reading {MAP_STATS}[{slot}]")))
    };
    Ok(EnforceStats {
        denied: read(enforce_stat::DENIED)?,
        unknown: read(enforce_stat::UNKNOWN)?,
        report_dropped: read(enforce_stat::REPORT_DROPPED)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cfc_core::Action;

    /// The whole point of `proc_view` is that it reads the *resolved* path and
    /// the *current* uid, which is what separates it from the exec record the
    /// resync live loop used to decide from.
    #[test]
    fn proc_view_reads_the_resolved_path_and_the_live_uid() {
        let me = std::process::id();
        let (proc, starttime) = proc_view(me).expect("this process has a /proc");

        let real = std::fs::read_link("/proc/self/exe").expect("readable /proc/self/exe");
        assert_eq!(proc.exe, real, "the view must carry the resolved path");
        assert!(
            proc.exe.is_absolute(),
            "a resolved path is absolute even when argv[0] was relative - the \
             property the live loop lacked, which made it skip such a process"
        );

        // SAFETY: geteuid(2) cannot fail and touches no memory. A test process
        // has its fsuid equal to its euid.
        assert_eq!(proc.uid, Some(unsafe { libc::geteuid() }));
        assert_eq!(
            proc.sha256, None,
            "the hash stays unread here on purpose: a hash-scoped rule \
             abstains and the packet path, which reads it, decides"
        );
        assert!(starttime.is_some(), "a live pid has a start time");
    }

    /// Spawns `command`, retrying while a fresh copy of its program is busy:
    /// another test thread's fork() can briefly hold it open for writing.
    fn spawn_retrying(command: &mut std::process::Command) -> std::io::Result<std::process::Child> {
        let mut tries = 0;
        loop {
            match command.spawn() {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                other => return other,
            }
        }
    }

    /// Spawns `program args`, waits until `/proc/<pid>/exe` reads `shown`, and
    /// returns what `proc_exe` makes of it, after `before_read` ran. `None`
    /// when the image never showed up there (no unprivileged namespaces).
    fn proc_exe_of(
        program: &str,
        args: &[&std::ffi::OsStr],
        shown: &Path,
        before_read: impl FnOnce(),
    ) -> Option<PathBuf> {
        let mut child = spawn_retrying(
            std::process::Command::new(program)
                .args(args)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null()),
        )
        .ok()?;
        let link = format!("/proc/{}/exe", child.id());
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let mapped = loop {
            if std::fs::read_link(&link).ok().as_deref() == Some(shown) {
                break true;
            }
            if Instant::now() > deadline || child.try_wait().ok().flatten().is_some() {
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let exe = mapped.then(|| {
            before_read();
            proc_exe(child.id())
        });
        let _ = child.kill();
        let _ = child.wait();
        exe.flatten()
    }

    /// The in-kernel deciders read identity the way the packet path does: a
    /// path that names another file in the daemon's namespace is unknown, and
    /// " (deleted)" stays on an image from another user namespace. Otherwise
    /// a container's `/usr/bin/curl` drew the host's deny for that path in
    /// the kernel while the packet path prompted for it.
    #[test]
    fn proc_exe_applies_the_packet_paths_namespace_checks() {
        let Some(sleep) = ["/usr/bin/sleep", "/bin/sleep"]
            .into_iter()
            .find(|p| Path::new(p).exists())
        else {
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let host = dir.path().join("curl");
        let image = dir.path().join("sleep");
        std::fs::write(&host, b"the host's file at this path").expect("write");
        std::fs::copy(sleep, &image).expect("copy sleep");

        // Bytes mounted over `host` in a private namespace: same path, other
        // file.
        let script = r#"mount --bind "$1" "$0" && exec "$0" 30"#;
        let elsewhere = proc_exe_of(
            "unshare",
            &[
                "-rm".as_ref(),
                "sh".as_ref(),
                "-c".as_ref(),
                script.as_ref(),
                host.as_os_str(),
                image.as_os_str(),
            ],
            &host,
            || {},
        );
        if let Some(exe) = elsewhere {
            assert_eq!(exe, PathBuf::from(cfc_core::UNKNOWN_EXE));
        }

        let deleted = || {
            let _ = std::fs::remove_file(&image);
        };
        let mut suffixed = image.clone().into_os_string();
        suffixed.push(crate::process_resolve::DELETED_SUFFIX);

        // Here, an upgraded program keeps the path its rules name...
        let exe = proc_exe_of(image.to_str().unwrap(), &["30".as_ref()], &image, deleted);
        assert_eq!(exe.as_deref(), Some(image.as_path()));

        // ...and from another user namespace it keeps the suffix.
        std::fs::copy(sleep, &image).expect("copy sleep");
        if let Some(exe) = proc_exe_of(
            "unshare",
            &["--user".as_ref(), image.as_os_str(), "30".as_ref()],
            &image,
            deleted,
        ) {
            assert_eq!(exe.as_os_str(), suffixed);
        }
    }

    /// An image this daemon cannot open, run by a live process, is unknown,
    /// as on the packet path, rather than "gone", which kept any deny the
    /// pid already had.
    #[test]
    fn an_image_that_cannot_be_opened_is_unknown() {
        use std::os::unix::fs::PermissionsExt as _;
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        let Some(sleep) = ["/usr/bin/sleep", "/bin/sleep"]
            .into_iter()
            .find(|p| Path::new(p).exists())
        else {
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let image = dir.path().join("cfc-exec-only");
        std::fs::copy(sleep, &image).expect("copy sleep");
        // Made unreadable, even by its owner, once it runs: exec'ing an
        // unreadable image would also hide /proc/<pid>/exe from this test.
        let unreadable = || {
            std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o111))
                .expect("chmod");
        };
        let exe = proc_exe_of(
            image.to_str().unwrap(),
            &["30".as_ref()],
            &image,
            unreadable,
        );
        assert_eq!(exe, Some(PathBuf::from(cfc_core::UNKNOWN_EXE)));
    }

    /// Only paths the exec program and `/proc` spell the same way reach the
    /// kernel's rule table.
    #[test]
    fn only_canonical_elf_paths_are_compiled() {
        let me = std::fs::canonicalize("/proc/self/exe").expect("own image");
        assert!(kernel_matchable(&me), "an ELF run by its canonical path");

        let dir = tempfile::tempdir().expect("tempdir");
        let dir = std::fs::canonicalize(dir.path()).expect("canonical tempdir");
        let script = dir.join("tool");
        std::fs::write(&script, b"#!/bin/sh\nexit 0\n").expect("write");
        assert!(!kernel_matchable(&script), "/proc reports the interpreter");
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&me, &alias).expect("symlink");
        assert!(!kernel_matchable(&alias), "/proc reports the target");
        let stub = dir.join("stub");
        std::fs::write(&stub, b"\x7fE").expect("write");
        assert!(!kernel_matchable(&stub), "too short to be an ELF file");

        // Not opened for reading: that would wait for a writer, for good.
        let fifo = dir.join("fifo");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0, "mkfifo");
        assert!(!kernel_matchable(&fifo), "not a regular file");

        let long = PathBuf::from(format!("/{}", "x".repeat(cfc_ebpf_proto::FILENAME_LEN)));
        assert!(!kernel_matchable(&long), "the kernel would cut it");
        assert!(
            kernel_matchable(&dir.join("absent")),
            "a path this daemon cannot see is kept"
        );
    }

    /// A process whose name is not UTF-8 still has a start time. Every guard
    /// here reads "no start time" as "no process", so such a program never got
    /// an in-kernel deny.
    #[test]
    fn a_process_named_in_bytes_that_are_not_utf8_is_dated() {
        use std::os::unix::ffi::OsStrExt as _;
        let Some(sleep) = ["/usr/bin/sleep", "/bin/sleep"]
            .into_iter()
            .find(|p| Path::new(p).exists())
        else {
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        // The kernel names a process after the basename it was exec'd by.
        let alias = dir
            .path()
            .join(std::ffi::OsStr::from_bytes(b"cfc-\xff\xfe"));
        std::os::unix::fs::symlink(sleep, &alias).expect("symlink");
        let mut child =
            spawn_retrying(std::process::Command::new(&alias).arg("30")).expect("spawn");
        let pid = child.id();
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let named = loop {
            let comm = std::fs::read(format!("/proc/{pid}/comm")).unwrap_or_default();
            if comm.starts_with(b"cfc-\xff") || Instant::now() > deadline {
                break comm.starts_with(b"cfc-\xff");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        // The reader every consumer and the packet path share.
        let dated = crate::process_resolve::read_starttime(pid);
        let _ = child.kill();
        let _ = child.wait();
        assert!(named, "the child never took the alias's name");
        assert!(dated.is_some());
    }

    /// The guard on `on_exec`'s deny: only the process judged, while it runs.
    #[test]
    fn a_deny_lands_only_on_the_process_judged_while_it_runs() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let judged_at = proc_starttime(pid);
        assert!(still_owned(pid, judged_at));
        assert!(!still_owned(pid, judged_at.map(|t| t + 1)), "another owner");
        assert!(!still_owned(pid, None), "gone when judged");

        child.kill().expect("kill");
        // Exited and not reaped: the zombie holds the pid, and no thread.
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        while still_owned(pid, judged_at) && Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!still_owned(pid, judged_at), "an exited process is gone");
        child.wait().expect("reap");
        assert!(!still_owned(pid, judged_at));
    }

    /// An engine whose only rule denies `exe` outright.
    fn engine_denying(exe: &Path) -> Engine {
        let mut scope = cfc_core::RuleScope::any();
        scope.exe_path = Some(exe.to_path_buf());
        let mut rules = cfc_core::RuleSet::default();
        rules
            .rules
            .push(cfc_core::Rule::new("deny-test-image", Action::Deny, scope));
        Engine::new(
            rules,
            Arc::new(parking_lot::RwLock::new(crate::config::DefaultPolicy {
                no_ui_action: Action::Deny,
                timeout_action: Action::Deny,
                inbound_action: Action::Deny,
                prompt_timeout_secs: 10,
            })),
        )
    }

    /// Spawns `program args` and waits until `/proc/<pid>/exe` reads `shown`.
    fn spawn_showing(
        program: &Path,
        args: &[&str],
        shown: &Path,
        stdin: std::process::Stdio,
    ) -> std::process::Child {
        let mut child = spawn_retrying(std::process::Command::new(program).args(args).stdin(stdin))
            .expect("spawn");
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        while raw_exe(child.id()).as_deref() != Some(shown) {
            assert!(Instant::now() < deadline, "{} never ran", shown.display());
            assert!(child.try_wait().unwrap().is_none(), "exited early");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        child
    }

    /// A process the exec tracepoint never reported (started before this
    /// daemon, or over an hour ago) still gets the deny a new rule asks for,
    /// and an entry whose process is gone is planned for clearing.
    #[test]
    fn resync_judges_processes_the_exec_table_never_saw() {
        let Some(sleep) = ["/usr/bin/sleep", "/bin/sleep"]
            .into_iter()
            .map(Path::new)
            .find(|p| p.exists())
        else {
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let image = dir.path().join("cfc-resync-probe");
        std::fs::copy(sleep, &image).expect("copy sleep");
        let mut child = spawn_showing(&image, &["30"], &image, std::process::Stdio::null());

        // Above pid_max on every configuration: no process can hold it.
        let gone = u32::MAX;
        let engine = engine_denying(&image);
        let entries = [gone].into_iter().collect();
        let plan = plan_resync(&engine, &entries, true);
        // No exit path would remove a deny: none is planned, entries clear.
        let unevicted = plan_resync(&engine, &entries, false);
        let _ = child.kill();
        let _ = child.wait();
        assert!(unevicted.iter().all(|p| !p.deny), "{unevicted:?}");
        assert!(unevicted.iter().any(|p| p.pid == gone));

        let mine = plan
            .iter()
            .find(|p| p.pid == child.id())
            .expect("the running process must be judged");
        assert!(mine.deny && mine.judged_at.is_some(), "{mine:?}");
        assert_eq!(
            plan.iter().filter(|p| p.deny).count(),
            1,
            "the rule names this one program"
        );
        let stale = plan
            .iter()
            .find(|p| p.pid == gone)
            .expect("an entry is judged");
        assert!(!stale.deny && stale.judged_at.is_none());
        assert!(stale.still_judged(), "still gone, so the entry clears");
    }

    /// A process that execs another program after it was judged is no longer
    /// the one judged, though its pid and start time are unchanged.
    #[test]
    fn an_exec_after_the_judgment_is_noticed() {
        use std::io::Write as _;
        let Some(sh) = ["/usr/bin/sh", "/bin/sh"]
            .into_iter()
            .map(Path::new)
            .find(|p| p.exists())
        else {
            return;
        };
        let shell = std::fs::canonicalize(sh).expect("resolve sh");
        let mut child = spawn_showing(
            sh,
            &["-c", "read _; exec sleep 30"],
            &shell,
            std::process::Stdio::piped(),
        );
        let pid = child.id();
        let judged = Planned {
            pid,
            deny: true,
            judged_at: proc_starttime(pid),
            image: raw_exe(pid),
        };
        assert!(judged.still_judged());

        child.stdin.take().unwrap().write_all(b"\n").unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        while raw_exe(pid) == judged.image && Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let still = judged.still_judged();
        let _ = child.kill();
        let _ = child.wait();
        assert_ne!(raw_exe(pid), judged.image, "the shell never exec'd");
        assert!(
            !still,
            "the deny judged for the shell must not land on sleep"
        );
    }

    /// The kernel writers judge the fourth `Uid:` field, the fsuid NFQA_UID
    /// carries. A test process cannot make it differ from its real uid
    /// without privileges, so this reads a status file written for it.
    #[test]
    fn proc_uid_reads_the_filesystem_uid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let entry = dir.path().join("77");
        std::fs::create_dir(&entry).unwrap();
        std::fs::write(
            entry.join("status"),
            "PPid:\t1\nUid:\t1000\t0\t0\t33\nGid:\t1000\t1000\t1000\t1000\n",
        )
        .unwrap();
        let p = procfs::process::Process::new_with_root(entry).unwrap();
        assert_eq!(fsuid_of(&p), Some(33));
    }

    /// `on_exec` judges the uid /proc reports now, not the exec record's, and
    /// falls back to the record only once /proc is gone.
    #[test]
    fn exec_view_prefers_the_live_uid_to_the_exec_record() {
        let me = std::process::id();
        let record = |pid| Process {
            uid: Some(4242),
            ..Process::unknown(pid)
        };
        let live = exec_view(me, &record(me));
        // SAFETY: geteuid(2) cannot fail and touches no memory. A test process
        // has its fsuid equal to its euid.
        assert_eq!(live.uid, Some(unsafe { libc::geteuid() }));
        assert_eq!(live.exe, std::fs::read_link("/proc/self/exe").unwrap());

        let gone = exec_view(u32::MAX, &record(u32::MAX));
        assert_eq!(gone.uid, Some(4242));
        assert!(!gone.exe_is_known());
    }

    /// A view that cannot be read must not become a guess: both callers turn
    /// `None` into "no answer", and the fallback to the exec record is exactly
    /// the bug this replaced.
    #[test]
    fn proc_view_of_a_pid_that_cannot_exist_is_none() {
        // Above /proc/sys/kernel/pid_max on every configuration; no process
        // can hold it, so this is "gone", not "unreadable by us".
        assert!(proc_view(u32::MAX).is_none());
    }

    #[test]
    fn the_pin_directory_carries_the_event_abi_version() {
        let dir = pin_dir();
        assert!(
            dir.ends_with(format!("v{ABI_VERSION}")),
            "an object built against a different event layout must not inherit \
             these pins: {}",
            dir.display()
        );
        assert!(dir.starts_with(BPFFS));
    }

    #[test]
    fn a_plain_directory_is_not_mistaken_for_a_bpffs() {
        // /tmp is a tmpfs or a disk filesystem, never a bpffs. This is the case
        // that matters: `/sys/fs/bpf` exists as an ordinary directory when
        // nothing has mounted over it, and pinning into it would appear to work
        // while pinning nothing.
        assert!(!is_bpffs(Path::new("/tmp")).expect("statfs /tmp"));
    }

    #[test]
    fn a_missing_path_is_an_error_not_a_false_positive() {
        let e = is_bpffs(Path::new("/nonexistent-fbc93a2e")).expect_err("should fail");
        assert_eq!(e.raw_os_error(), Some(libc::ENOENT));
    }

    /// The claim this whole module exists to make, checked end to end with no
    /// daemon in the picture.
    ///
    /// Sequence: load and attach with pinning, then **drop everything** - the
    /// `Ebpf`, the links, every fd this process holds. That is exactly what
    /// `kill -9` on the daemon does. Then reopen the map from its pin, write a
    /// deny for a child's pid, and watch the child's `connect()` come back
    /// `EPERM`. Nothing that could serve that verdict is alive except the
    /// kernel and bpffs.
    ///
    /// Root, and ignored by default like the other live tests:
    ///
    /// ```text
    /// cargo build -p cfc-daemon --tests
    /// sudo ./target/fast/deps/cfc_daemon-<hash> --ignored --nocapture \
    ///     enforces_a_pinned_deny
    /// ```
    #[tokio::test]
    #[ignore = "needs root and a BPF-capable kernel"]
    async fn enforces_a_pinned_deny_with_no_daemon_alive() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::process::{Command, Stdio};

        if !nix::unistd::Uid::effective().is_root() {
            eprintln!("skipping: not root");
            return;
        }
        let object = std::env::var("CFC_EBPF_OBJECT")
            .unwrap_or_else(|_| super::super::DEFAULT_OBJECT_PATH.to_string());
        if !Path::new(&object).exists() {
            eprintln!("skipping: no object at {object}");
            return;
        }
        if !Path::new("/bin/bash").exists() {
            eprintln!("skipping: needs bash for /dev/tcp");
            return;
        }

        // A listener that will accept, so "connected" and "refused" are not the
        // same observation. Leaked deliberately: the child needs it alive.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();

        // 1. Bring enforcement up, pinned...
        let (attached, report) = super::super::loader::load_and_attach(
            Path::new(&object),
            crate::dns::DnsCache::new(),
            super::super::proc_table::KernelProcTable::new(),
            None,
            super::super::loader::Trust::Warn,
        )
        .expect("load");
        assert_eq!(
            report.enforcement,
            super::super::Enforcement::Pinned,
            "the point of the test is the pin: {:?}",
            report.notes
        );

        // 2. ...and now take the daemon away. Every fd, every link, the whole
        //    aya object. What is left is bpffs and the kernel.
        drop(attached);

        // 3. Reopen the verdict map through its pin alone.
        let pin = pin_dir().join(MAP_VERDICTS);
        let data = MapData::from_pin(&pin).expect("reopen the pinned VERDICTS map");
        let mut verdicts = BpfHashMap::<_, u32, u32>::try_from(aya::maps::Map::HashMap(data))
            .expect("VERDICTS is a hash map");

        // `read` blocks until the test says go, so the pid is known and the
        // verdict is in place before the connect happens. `exec 3<>` connects in
        // this same process rather than a fork, so the pid is the right one.
        let spawn = || {
            Command::new("/bin/bash")
                .arg("-c")
                .arg(format!(
                    "read -r _; \
                     if exec 3<>/dev/tcp/127.0.0.1/{port}; then echo CONNECTED; \
                     else echo REFUSED; fi"
                ))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn bash")
        };
        let go = |child: &mut std::process::Child| -> String {
            child
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(b"\n")
                .expect("write");
            let out = child.stdout.take().expect("stdout");
            let line = BufReader::new(out)
                .lines()
                .next()
                .and_then(Result::ok)
                .unwrap_or_default();
            let _ = child.wait();
            line
        };

        // 4. Denied.
        let mut denied = spawn();
        verdicts
            .insert(&denied.id(), &cfc_ebpf_proto::verdict::DENY, 0)
            .expect("insert the deny");
        let refused = go(&mut denied);
        verdicts.remove(&denied.id()).ok();

        // 5. Not denied: same binary, same destination, no entry.
        let mut allowed = spawn();
        let connected = go(&mut allowed);

        assert_eq!(
            refused, "REFUSED",
            "a pid with a pinned deny must not reach {port}, with no daemon running"
        );
        assert_eq!(
            connected, "CONNECTED",
            "a pid with no entry must fall through to the packet path, not be denied"
        );
        println!("pinned deny enforced with no daemon process alive");

        // Leave the machine as we found it. The pins are the durable part, so
        // they have to be removed explicitly - that is the feature.
        drop(listener);
        let _ = std::fs::remove_dir_all(Path::new(PIN_NAMESPACE));
    }

    /// The kernel evicts a verdict on process exit, with no daemon alive.
    ///
    /// This is the property that makes a pinned `VERDICTS` map safe to leave
    /// behind. Userspace evicts on exit too, which is enough while the daemon
    /// runs and is exactly nothing when it does not - and "when it does not" is
    /// the only reason the map is pinned at all.
    ///
    /// Without the in-kernel delete *and* a pinned exit link, a machine running
    /// on a dead daemon accumulates denials attached to pids that no longer
    /// exist. Linux recycles pids; unrelated programs then inherit refusals.
    /// It fails closed, so nothing breaks loudly - the protection just rots,
    /// and nothing anywhere says so.
    ///
    /// ```text
    /// sudo -E cargo test -p cfc-daemon --lib -- --ignored --nocapture \
    ///     evicts_a_verdict_on_exit
    /// ```
    #[tokio::test]
    #[ignore = "needs root and a BPF-capable kernel"]
    async fn the_kernel_evicts_a_verdict_on_exit_with_no_daemon_alive() {
        use std::process::{Command, Stdio};

        if !nix::unistd::Uid::effective().is_root() {
            eprintln!("skipping: not root");
            return;
        }
        let object = std::env::var("CFC_EBPF_OBJECT")
            .unwrap_or_else(|_| super::super::DEFAULT_OBJECT_PATH.to_string());
        if !Path::new(&object).exists() || !Path::new("/bin/sleep").exists() {
            eprintln!("skipping: no object at {object}, or no /bin/sleep");
            return;
        }
        let _ = std::fs::remove_dir_all(Path::new(PIN_NAMESPACE));

        let (attached, report) = super::super::loader::load_and_attach(
            Path::new(&object),
            crate::dns::DnsCache::new(),
            super::super::proc_table::KernelProcTable::new(),
            None,
            super::super::loader::Trust::Warn,
        )
        .expect("load");
        assert_eq!(
            report.enforcement,
            super::super::Enforcement::Pinned,
            "the point of the test is the pin: {:?}",
            report.notes
        );
        assert!(
            pin_dir().join(LINK_EXIT).exists(),
            "the exit link was not pinned, so nothing will evict once the daemon goes"
        );

        // A process that will sit still until told otherwise, so its pid is
        // stable while the verdict is written.
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();

        {
            let pin = pin_dir().join(MAP_VERDICTS);
            let data = MapData::from_pin(&pin).expect("reopen the pinned VERDICTS map");
            let mut verdicts = BpfHashMap::<_, u32, u32>::try_from(aya::maps::Map::HashMap(data))
                .expect("VERDICTS is a hash map");
            verdicts
                .insert(&pid, &cfc_ebpf_proto::verdict::DENY, 0)
                .expect("write the verdict");
            assert_eq!(
                verdicts.get(&pid, 0).ok(),
                Some(cfc_ebpf_proto::verdict::DENY)
            );
        }

        // Take the daemon away. Every fd, every link this process owns, the
        // whole aya object. What is left is bpffs and the kernel.
        drop(attached);

        child.kill().expect("kill");
        child.wait().expect("reap");
        // The tracepoint fires during exit; give the kernel a moment to run it.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        let pin = pin_dir().join(MAP_VERDICTS);
        let data = MapData::from_pin(&pin).expect("reopen the pinned VERDICTS map");
        let verdicts = BpfHashMap::<_, u32, u32>::try_from(aya::maps::Map::HashMap(data))
            .expect("VERDICTS is a hash map");
        assert!(
            verdicts.get(&pid, 0).is_err(),
            "pid {pid} kept its verdict after exiting with no daemon alive; a \
             recycled pid would inherit it"
        );

        let _ = std::fs::remove_dir_all(Path::new(PIN_NAMESPACE));
    }

    /// The other half: a *rule* reaching the kernel by itself.
    ///
    /// The previous test wrote into the map by hand. This one writes a Deny
    /// rule into a rule engine, hands that engine to the loader, execs a copy
    /// of bash, and lets the whole chain run - exec tracepoint, ring buffer,
    /// `process_wide_action`, map write, `connect()` refusal - with nothing
    /// stubbed. A control run with no rule proves the refusal came from the
    /// rule and not from the layer simply blocking everything.
    ///
    /// Root, ignored by default:
    ///
    /// ```text
    /// sudo ./target/fast/deps/cfc_daemon-<hash> --ignored --nocapture \
    ///     a_deny_rule_reaches_the_kernel
    /// ```
    // `multi_thread` is load-bearing, not decoration. The exec event reaches
    // the verdict sink through a `tokio::spawn`ed ring-buffer consumer, and the
    // wait below blocks its thread; on the default current-thread runtime the
    // consumer would never get to run and this test would fail claiming the
    // rule did not reach the kernel.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs root and a BPF-capable kernel"]
    async fn a_deny_rule_reaches_the_kernel_by_itself() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::process::{Command, Stdio};

        if !nix::unistd::Uid::effective().is_root() {
            eprintln!("skipping: not root");
            return;
        }
        let object = std::env::var("CFC_EBPF_OBJECT")
            .unwrap_or_else(|_| super::super::DEFAULT_OBJECT_PATH.to_string());
        if !Path::new(&object).exists() || !Path::new("/bin/bash").exists() {
            eprintln!("skipping: no object at {object}, or no bash");
            return;
        }

        // A private copy of bash, so the rule names a path nothing else on the
        // machine runs. Denying /bin/bash itself would deny the test harness's
        // own shells.
        let dir = tempfile::tempdir().expect("tempdir");
        let shell = dir.path().join("cfc-test-shell");
        std::fs::copy("/bin/bash", &shell).expect("copy bash");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let run = |engine: Option<crate::decision::Engine>| -> String {
            let (attached, report) = super::super::loader::load_and_attach(
                Path::new(&object),
                crate::dns::DnsCache::new(),
                super::super::proc_table::KernelProcTable::new(),
                engine,
                super::super::loader::Trust::Warn,
            )
            .expect("load");
            assert!(
                report.exec_tracking,
                "the rule reaches the kernel via the exec tracepoint: {:?}",
                report.notes
            );
            assert!(report.enforcement.is_live(), "{:?}", report.notes);

            let mut child = Command::new(&shell)
                .arg("-c")
                .arg(format!(
                    "read -r _; \
                     if exec 3<>/dev/tcp/127.0.0.1/{port}; then echo CONNECTED; \
                     else echo REFUSED; fi"
                ))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn");
            // The exec event travels through a ring buffer to a tokio task, so
            // the verdict is not installed synchronously with the spawn. `read`
            // is what holds the child at the starting line until it is.
            std::thread::sleep(std::time::Duration::from_millis(300));
            child
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(b"\n")
                .expect("write");
            let out = child.stdout.take().expect("stdout");
            let line = BufReader::new(out)
                .lines()
                .next()
                .and_then(Result::ok)
                .unwrap_or_default();
            let _ = child.wait();
            drop(attached);
            let _ = std::fs::remove_dir_all(Path::new(PIN_NAMESPACE));
            line
        };

        // Control: same object, same shell, no rule.
        let without = run(None);

        // And now with a rule that denies exactly this binary, everywhere.
        let mut scope = cfc_core::RuleScope::any();
        scope.exe_path = Some(shell.clone());
        let mut rules = cfc_core::RuleSet::default();
        rules.rules.push(cfc_core::Rule::new(
            "deny-cfc-test-shell",
            Action::Deny,
            scope,
        ));
        let engine = crate::decision::Engine::new(
            rules,
            Arc::new(parking_lot::RwLock::new(crate::config::DefaultPolicy {
                // Irrelevant here - `process_wide_action` never consults it -
                // but set to Deny so a bug that did consult it would show up as
                // the control run failing too.
                no_ui_action: Action::Deny,
                timeout_action: Action::Deny,
                inbound_action: Action::Deny,
                prompt_timeout_secs: 10,
            })),
        );
        let with = run(Some(engine));

        assert_eq!(
            without, "CONNECTED",
            "with no rule the connect must reach the packet path untouched"
        );
        assert_eq!(
            with, "REFUSED",
            "a process-wide Deny rule must be refused in the kernel"
        );
        println!("a Deny rule reached the kernel with nothing stubbed");
        drop(listener);
    }

    #[test]
    fn a_missing_key_is_not_an_error_worth_logging() {
        // The shape aya actually produces: `remove` wraps the raw syscall
        // failure rather than returning KeyNotFound. Matching on the variant
        // alone logged a warning for every exec on the machine.
        let enoent = aya::maps::MapError::SyscallError(aya::sys::SyscallError {
            call: "bpf_map_delete_elem",
            io_error: io::Error::from_raw_os_error(libc::ENOENT),
        });
        assert!(is_absent(&enoent));
        assert!(is_absent(&aya::maps::MapError::KeyNotFound));

        let eperm = aya::maps::MapError::SyscallError(aya::sys::SyscallError {
            call: "bpf_map_delete_elem",
            io_error: io::Error::from_raw_os_error(libc::EPERM),
        });
        assert!(
            !is_absent(&eperm),
            "a real permission failure must still be reported"
        );
    }

    #[test]
    fn already_attached_needs_both_families() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(!already_attached(dir.path()));
        std::fs::write(dir.path().join("connect4"), b"").expect("write");
        assert!(
            !already_attached(dir.path()),
            "half a pin is not enforcement; IPv6 would be unfiltered"
        );
        std::fs::write(dir.path().join("connect6"), b"").expect("write");
        assert!(already_attached(dir.path()));
    }
}
