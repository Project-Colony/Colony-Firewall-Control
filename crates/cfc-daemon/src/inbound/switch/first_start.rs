//! The first start after an installation filters incoming connections by
//! itself.
//!
//! The first-install path of each package leaves an empty file in the state
//! folder, the marker. The daemon uses it once, in the background after
//! READY=1: sshd waits for the network, and the network for the daemon. It
//! waits for the end of the boot, stores the rules for SSH and for `.local`
//! names, and turns the switch. Where that could lock somebody out, filtering
//! stays off, and a second file says why, for the app and `cfc status`. Where
//! the unit was enabled before, by an image for example, it only stores the
//! rules.
//!
//! Every end deletes the marker. Otherwise a server that was not running this
//! time would have filtering switched on at some boot months later. Only a
//! crash, a power cut or a stop of the daemon or of the computer leaves it, and
//! rules that could not be stored where the unit was enabled before. The next
//! start then begins again.

use super::*;
use crate::inbound::writer::{delete_file, replace_file};
use crate::reachable::{port_rule_name, ssh_left_out, suggested_beside};
use crate::ssh_ports::SshPorts;
use parking_lot::Mutex;
use std::io;
use std::time::Duration;
use tokio::time::{sleep, Instant};
use tracing::error;

/// `StateDirectory=` of the daemon's unit.
const FOLDER: &str = "/var/lib/colony-firewall";

/// The marker. Whoever deletes it before the first start keeps incoming
/// connections open.
const MARKER: &str = "new-install";

/// Why filtering was left off. It never says whether: that is the kernel's to
/// say.
const REASON: &str = "inbound-off-reason";

/// How often to ask whether the boot is over, and for how long.
const BOOT_POLL: Duration = Duration::from_secs(2);
const BOOT_LIMIT: Duration = Duration::from_secs(5 * 60);

/// How long the boot has to be over. tailscaled makes its interface some
/// milliseconds after the end, and a VPN whose service does not say when it is
/// ready takes seconds. How many was not measured.
const AFTER_BOOT: Duration = Duration::from_secs(60);

/// How long the search for the programs that listen may take to work. On a
/// computer that has been up for longer it is as old as the daemon, and it
/// tries again every ten seconds.
const SEARCH_LIMIT: Duration = Duration::from_secs(20);

/// How often to look whether somebody has switched filtering on without the
/// daemon.
const REASON_CHECK: Duration = Duration::from_secs(60);

/// Why the first start left filtering off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OffReason {
    /// SSH is in use, and its port was not found.
    SshPortUnknown,
    /// SSH may be reached through these VPNs, and the rules do not open their
    /// ports, or SSH to their addresses.
    Tunnel(String),
    /// Carries the error.
    Failed(String),
    /// The computer was still starting after [`BOOT_LIMIT`].
    BootNotFinished,
}

impl OffReason {
    /// One line: a word, and what goes with it.
    fn to_text(&self) -> String {
        let (word, detail) = match self {
            Self::SshPortUnknown => ("SSH_PORT_UNKNOWN", ""),
            Self::Tunnel(names) => ("TUNNEL", names.as_str()),
            Self::Failed(error) => ("FAILED", error.as_str()),
            Self::BootNotFinished => ("BOOT_NOT_FINISHED", ""),
        };
        format!("{word} {}", detail.replace('\n', " "))
            .trim_end()
            .to_string()
            + "\n"
    }

    fn parse(text: &str) -> Option<Self> {
        let (word, detail) = text
            .trim_end()
            .split_once(' ')
            .unwrap_or((text.trim_end(), ""));
        Some(match word {
            "SSH_PORT_UNKNOWN" => Self::SshPortUnknown,
            "TUNNEL" => Self::Tunnel(detail.into()),
            "FAILED" => Self::Failed(detail.into()),
            "BOOT_NOT_FINISHED" => Self::BootNotFinished,
            _ => return None,
        })
    }
}

/// The files of the state folder, by name.
pub(super) trait Folder: Send + Sync {
    /// `None` when there is no such file.
    fn read(&self, name: &str) -> io::Result<Option<String>>;
    /// All of it or nothing, also in a power cut.
    fn write(&self, name: &str, text: &str) -> io::Result<()>;
    fn delete(&self, name: &str) -> io::Result<()>;
    /// Makes a deletion last through a power cut.
    fn sync(&self) -> io::Result<()>;
}

impl Folder for PathBuf {
    fn read(&self, name: &str) -> io::Result<Option<String>> {
        match std::fs::read_to_string(self.join(name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            read => read.map(Some),
        }
    }
    fn write(&self, name: &str, text: &str) -> io::Result<()> {
        replace_file(&self.join(name), text)
    }
    fn delete(&self, name: &str) -> io::Result<()> {
        delete_file(&self.join(name))
    }
    fn sync(&self) -> io::Result<()> {
        sync_file_system(self)
    }
}

/// What the installation has left to do and to say.
pub(super) struct Installation {
    folder: Box<dyn Folder>,
    /// Whether the unit runs this daemon. One that was started by hand can
    /// have its rules in another database, and SSH would be closed for the
    /// next daemon.
    is_service: bool,
    reason: Mutex<Option<OffReason>>,
    /// The daemon stops, and whatever fails from now on fails because of that.
    stops: AtomicBool,
}

impl Installation {
    pub(super) fn of_this_computer() -> Self {
        let folders = std::env::var("STATE_DIRECTORY").unwrap_or_default();
        Self::new(Box::new(PathBuf::from(FOLDER)), is_service(&folders))
    }

    pub(super) fn new(folder: Box<dyn Folder>, is_service: bool) -> Self {
        let reason = match folder.read(REASON) {
            Ok(None) => None,
            Ok(Some(text)) => OffReason::parse(&text).or_else(|| {
                warn!("{FOLDER}/{REASON} holds no reason this version knows: {text:?}");
                None
            }),
            Err(e) => {
                warn!("{FOLDER}/{REASON} could not be read: {e}");
                None
            }
        };
        Self {
            folder,
            is_service,
            reason: Mutex::new(reason),
            stops: AtomicBool::new(false),
        }
    }

    /// Whether the first start is still to come.
    fn is_new(&self) -> bool {
        match self.folder.read(MARKER) {
            Ok(None) => false,
            Ok(Some(_)) if self.is_service => true,
            Ok(Some(_)) => {
                info!(
                    "{FOLDER}/{MARKER} is for the daemon that colony-firewalld.service starts; \
                     this one leaves the filtering of incoming connections as it is"
                );
                false
            }
            Err(e) => {
                warn!("{FOLDER}/{MARKER} could not be read, so nothing is switched on: {e}");
                false
            }
        }
    }

    /// Ends what the installation left to do. `off` is why filtering stays off;
    /// `None` when it is on, or when somebody wants it off.
    fn settle(&self, off: Option<OffReason>) {
        *self.reason.lock() = off.clone();
        // The marker goes when the reason is there, and before an old reason
        // does: a crash in between must neither lose the one nor bring a
        // first start back that somebody has decided against.
        if let Some(off) = &off {
            if let Err(e) = self.folder.write(REASON, &off.to_text()) {
                error!("{FOLDER}/{REASON} could not be written: {e}");
            }
        }
        let goes = match off {
            Some(_) => &[MARKER][..],
            None => &[MARKER, REASON],
        };
        let mut is_changed = false;
        for name in goes {
            // Most switches find neither.
            if matches!(self.folder.read(name), Ok(None)) {
                continue;
            }
            is_changed = true;
            if let Err(e) = self.folder.delete(name) {
                error!(
                    "{FOLDER}/{name} could not be deleted: {e}. Delete it by hand, or the next \
                     start of the daemon goes by it again"
                );
            }
        }
        if is_changed {
            if let Err(e) = self.folder.sync() {
                error!("{FOLDER} could not be written to disk: {e}");
            }
        }
    }
}

/// Whether the unit has started this daemon, from the folders that systemd names
/// in `STATE_DIRECTORY`.
fn is_service(folders: &str) -> bool {
    folders.split(':').any(|folder| folder == FOLDER)
}

/// Whether a first start is still to come, for a daemon under `--dry-run`,
/// which leaves it to another one.
pub fn is_to_come() -> bool {
    matches!(PathBuf::from(FOLDER).read(MARKER), Ok(Some(_)))
}

/// The clock of [`FINISHED`].
pub(super) fn monotonic() -> Duration {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is there for the length of the call, and the kernel always
    // has this clock.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
}

/// Asks when the boot was over, in microseconds; 0 while it is not. Not
/// `is-system-running --wait`, which never returns when systemd is executed
/// again meanwhile.
pub(super) const FINISHED: [&str; 3] = ["show", "--value", "--property=FinishTimestampMonotonic"];

/// Asks what systemd is doing. `stopping` from the moment a reboot is queued:
/// it then refuses to load any unit.
pub(super) const SYSTEM_STATE: [&str; 3] = ["show", "--value", "--property=SystemState"];

/// The answer to [`FINISHED`]. `None` while the computer is starting.
fn finished_at(answer: anyhow::Result<systemctl::Answer>) -> Result<Option<Duration>, String> {
    let (_, out, errors) = answer.map_err(|e| format!("{e:#}"))?;
    match out.trim().parse() {
        Ok(0) => Ok(None),
        Ok(micros) => Ok(Some(Duration::from_micros(micros))),
        Err(_) => Err(format!(
            "systemctl does not say when the computer had started: {}",
            errors.lines().next().unwrap_or(out.trim())
        )),
    }
}

impl Switch {
    /// Why filtering was left off at the installation, if it was and nobody
    /// has turned the switch since.
    pub fn off_reason(&self) -> Option<OffReason> {
        self.0.tools.installation.reason.lock().clone()
    }

    /// The daemon stops: a first start that fails from now on is not over.
    /// Call this before the writer stops.
    pub fn daemon_stops(&self) {
        let installation = &self.0.tools.installation;
        installation.stops.store(true, Ordering::SeqCst);
    }

    /// Does what the installation has left to do, for a daemon that is ready.
    /// Waits for minutes, and can be dropped at any time.
    pub async fn finish_installation(self) {
        self.use_the_marker().await;
        self.forget_the_reason_once_on().await;
    }

    async fn use_the_marker(&self) {
        if !self.is_new().await {
            return;
        }
        info!(
            "first start after the installation: a minute after the end of the boot, incoming \
             connections will be filtered unless that could lock somebody out"
        );
        let boot = self.wait_for_the_boot().await;
        let this = self.clone();
        let done = self.in_turn(async move { this.first_start(boot).await });
        if let Err(error) = done.await {
            error!("the first start ended early: {error}");
        }
    }

    async fn is_new(&self) -> bool {
        let this = self.clone();
        let is_new = blocking(move || this.0.tools.installation.is_new()).await;
        is_new.unwrap_or(false)
    }

    /// See [`Installation::settle`].
    pub(crate) async fn settle(&self, off: Option<OffReason>) {
        let this = self.clone();
        // An error is a panic, which has been logged.
        let _ = blocking(move || this.0.tools.installation.settle(off)).await;
    }

    /// Returns when the boot has been over for [`AFTER_BOOT`].
    async fn wait_for_the_boot(&self) -> Result<(), OffReason> {
        let started = Instant::now();
        let finished = loop {
            let this = self.clone();
            let asked = blocking(move || finished_at((this.0.tools.systemctl)(&FINISHED))).await;
            let not_yet = match asked.and_then(|answer| answer) {
                Ok(Some(finished)) => break finished,
                Ok(None) => OffReason::BootNotFinished,
                Err(error) => OffReason::Failed(error),
            };
            if started.elapsed() >= BOOT_LIMIT {
                return Err(not_yet);
            }
            sleep(BOOT_POLL).await;
        };
        sleep((finished + AFTER_BOOT).saturating_sub((self.0.tools.monotonic)())).await;
        Ok(())
    }

    /// The first start itself, while nobody else turns the switch. `boot` is
    /// how the wait before it has ended.
    async fn first_start(&self, boot: Result<(), OffReason>) {
        if !self.is_new().await {
            info!("somebody has decided about incoming connections before the first start did");
            return;
        }
        let mut off = None;
        if self.filters_for_good().await {
            // By an administrator, or by a first start that a crash ended. The
            // crash may have come before this.
            if let Err(error) = self.sync().await {
                warn!("{error}");
            }
            if let Err(why) = self.add_first_rules().await {
                error!(
                    "incoming connections are filtered, and the rules for SSH and .local names \
                     could not be added; the next start of the daemon tries again: {why}"
                );
                return;
            }
        } else if let Err(why) = self.first_switch(boot).await {
            if self.0.tools.installation.stops.load(Ordering::SeqCst) || self.computer_stops().await
            {
                info!("the first start was cut short, and the next one begins again: {why:?}");
                return;
            }
            off = Some(why);
            self.end_half_a_switch().await;
        }
        match &off {
            None => info!("the first start is over, and incoming connections are filtered"),
            Some(why) => warn!(
                ?why,
                "the first start did not switch the filtering of incoming connections on; \
                 `cfc inbound on` does"
            ),
        }
        self.settle(off).await;
    }

    /// Whether a reboot or a shutdown has begun. The daemon is stopped late in
    /// it, after the user sessions and the network.
    async fn computer_stops(&self) -> bool {
        let this = self.clone();
        let answer = blocking(move || (this.0.tools.systemctl)(&SYSTEM_STATE)).await;
        matches!(answer, Ok(Ok((_, state, _))) if state.trim() == "stopping")
    }

    async fn first_switch(&self, boot: Result<(), OffReason>) -> Result<(), OffReason> {
        boot?;
        // Every server would be closed without a word to anybody.
        if let Some(why) = self.cannot_ask_for_long().await {
            let why = format!("nobody could be asked about incoming connections: {why}");
            return Err(OffReason::Failed(why));
        }
        let ssh_is_unknown = Arc::new(AtomicBool::new(false));
        let (this, found) = (self.clone(), ssh_is_unknown.clone());
        let keep = move |seen: &Reachable| {
            found.store(seen.ssh.unknown, Ordering::SeqCst);
            if seen.ssh.unknown {
                return Err("the port of SSH was not found".into());
            }
            let (new, all) = this.first_rules(&seen.ssh);
            // Nobody has to be connected at this moment to need it.
            match ssh_ports_without_rule(&all, &seen.ssh).first() {
                Some(port) => Err(ssh_left_out(*port)),
                None => Ok(new),
            }
        };
        let why = match self.switch_on(0, keep, Agreed::default()).await {
            Ok(_) => return Ok(()),
            Err(why) => why,
        };
        Err(match why {
            _ if ssh_is_unknown.load(Ordering::SeqCst) => OffReason::SshPortUnknown,
            NotOn::Losses(lost) => reason_for(&lost),
            NotOn::Refused(why) | NotOn::Failed(why) => OffReason::Failed(why),
        })
    }

    /// See [`Self::cannot_ask`], once that is not going to change.
    async fn cannot_ask_for_long(&self) -> Option<String> {
        let started = Instant::now();
        loop {
            let why = self.cannot_ask(false)?;
            let side = self.0.side.get();
            let has_no_queue = side.is_some_and(|side| side.queue().is_none());
            if has_no_queue || started.elapsed() >= SEARCH_LIMIT {
                return Some(why);
            }
            sleep(Duration::from_millis(100)).await;
        }
    }

    /// Stores the rules for a table that filters without them. It stays, for
    /// somebody has enabled it, and what it closes all the same goes to the
    /// journal. After an error none is stored, so another try brings back none
    /// that somebody has deleted.
    async fn add_first_rules(&self) -> Result<(), String> {
        let this = self.clone();
        let add = move || {
            let seen = this.0.machine.reachable(0);
            let problems = seen.problems.join("; ");
            if !problems.is_empty() && seen.ssh.unknown && seen.ssh.ports.is_empty() {
                return Err(problems);
            }
            let (new, all) = this.first_rules(&seen.ssh);
            // A port that is left out has a line of its own below.
            let mut agreed = Agreed {
                shown: seen.ssh.all().collect(),
                ..Agreed::default()
            };
            let lost = match this.store(new.clone(), &agreed, &seen) {
                Err(NotOn::Losses(lost)) => {
                    agreed.losses = lost.iter().map(Loss::id).collect();
                    this.store(new, &agreed, &seen).map(|_| agreed.losses)
                }
                stored => stored.map(|_| Vec::new()),
            };
            let lost = lost.map_err(|why| match why {
                NotOn::Refused(why) | NotOn::Failed(why) => why,
                NotOn::Losses(_) => "a way in closed meanwhile".into(),
            })?;
            for port in ssh_ports_without_rule(&all, &seen.ssh) {
                warn!("{}", ssh_left_out(port));
            }
            if !lost.is_empty() {
                warn!(
                    ways_in = lost.join(", "),
                    "incoming connections were filtered before the first start, and no lasting \
                     rule keeps these ways in to SSH open; `cfc inbound on` says more"
                );
            }
            if !problems.is_empty() {
                warn!("another way in to SSH may be closed, for not all could be read: {problems}");
            }
            Ok(())
        };
        blocking(add).await?
    }

    /// The rules to store, and all there are with them. A port that somebody
    /// has written a rule about keeps that one, and so does one a crashed first
    /// start has come to.
    fn first_rules(&self, ssh: &SshPorts) -> (Vec<Rule>, RuleSet) {
        let mut rules = self.0.engine.snapshot();
        let mut new = suggested_beside(&rules, ssh);
        let is_there = |new: &Rule| {
            let port = new.scope.protocol.zip(new.scope.dst_port);
            let names = [Some(new.name.clone()), port.map(port_rule_name)];
            let mut old = rules.rules.iter();
            old.any(|old| names.contains(&Some(old.name.clone())))
        };
        new.retain(|new| !is_there(new));
        rules.rules.extend(new.iter().cloned());
        rules.sort_deterministic();
        (new, rules)
    }

    /// Whether the kernel filters now and will at the next boot.
    async fn filters_for_good(&self) -> bool {
        let is_on = self
            .look()
            .await
            .is_ok_and(|report| report.state == State::On);
        is_on && self.is_enabled().await == Some(true)
    }

    /// A crash can have left the table loaded and the unit not enabled, and a
    /// switch that fails goes back to no more than that.
    async fn end_half_a_switch(&self) {
        let is_loaded = self
            .look()
            .await
            .is_ok_and(|report| report.state != State::Off);
        if is_loaded && self.is_enabled().await == Some(false) {
            match self.take_down().await {
                Ok(None) => {}
                Ok(Some(why)) | Err(why) => warn!("{why}"),
            }
        }
    }

    /// The unit can be loaded without the daemon. When it is off again later,
    /// the installation has nothing to do with it any more.
    async fn forget_the_reason_once_on(&self) {
        while self.off_reason().is_some() {
            {
                // A switch that fails is on for a moment.
                let _turn = self.0.turn.lock().await;
                let report = self.0.engine.inbound_writer().and_then(Writer::last_report);
                if report.is_some_and(|report| report.state == State::On) {
                    self.settle(None).await;
                }
            }
            sleep(REASON_CHECK).await;
        }
    }
}

fn reason_for(lost: &[Loss]) -> OffReason {
    let tunnels: Vec<&str> = lost
        .iter()
        .filter_map(|loss| match &loss.kind {
            LossKind::Tunnel(name) => Some(name.as_str()),
            LossKind::SshPort(_) | LossKind::SshNotFound => None,
        })
        .collect();
    if tunnels.is_empty() {
        OffReason::Failed("a rule keeps somebody out who is connected over SSH now".into())
    } else {
        OffReason::Tunnel(tunnels.join(", "))
    }
}

#[cfg(test)]
mod tests;
