//! Switching the filtering of incoming connections on and off.
//!
//! `colony-firewall-nft-inbound.service` stays the only owner of the table.
//! Enabled, it filters at the next boot; loaded, the table filters now. No
//! file says on or off besides: an older daemon would not read it, and would
//! open the computer. The unit is driven through systemctl, so nft loads the
//! shipped file outside of the daemon's sandbox.
//!
//! On stores the rules first, so nobody is cut off in between, and enables the
//! unit last, so a switch that fails leaves nothing for the next boot. A
//! switch that has begun goes on when its caller goes away, and there is one
//! at a time.
//!
//! [`first_start`] turns it once by itself, after an installation.

pub mod first_start;

use super::table::State;
use super::writer::{first_line, FileWrite, KernelWrite, Report, OPEN_FILE};
use super::{other_firewalls, Writer, TABLE};
use crate::decision::Engine;
use crate::nfqueue::InboundSide;
use crate::nft::{self, Failed};
use crate::prompts::PromptRouter;
use crate::reachable::{losses, ssh_ports_without_rule, Loss, LossKind, Machine, Reachable};
use crate::rule_change::{apply, is_replaced_by, Change};
use crate::storage::RuleStore;
use crate::systemctl;
use cfc_core::{Action, Rule, RuleSet};
use first_start::Installation;
use std::future::Future;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tracing::{debug, info, warn};
use uuid::Uuid;

pub(crate) const UNIT: &str = "colony-firewall-nft-inbound.service";

/// The file the unit loads, unless the administrator gave it another one.
const RULES_FILE: &str = "/usr/share/colony-firewall/nftables-inbound.conf";

/// Tells the guard of the unit that the daemon has just looked for what the
/// load would cut off, and what the user accepts of it. The guard takes it
/// once, and not for longer than a minute.
const CHECKED: &str = "/run/colony-firewall/inbound-checked";

/// Where `systemctl enable` puts its links.
const LINKS: &str = "/etc/systemd/system";

const WRITER_GONE: &str = "the task that writes the kernel rules is gone";

/// What the caller has seen, and agrees to lose.
#[derive(Debug, Clone, Default)]
pub struct Agreed {
    /// The ids of [`Loss`]es.
    pub losses: Vec<String>,
    /// The TCP ports of the list the choice was made from.
    pub shown: Vec<u16>,
}

/// Why filtering was not switched on.
#[derive(Debug)]
pub enum NotOn {
    /// These ways in would close, and the caller did not accept it. Nothing
    /// was changed.
    Losses(Vec<Loss>),
    /// Carries the reason. Nothing was changed.
    Refused(String),
    /// A step failed. Carries the reason, and what could not be put back as it
    /// was.
    Failed(String),
}

/// What the unit and the kernel say at one moment.
#[derive(Debug, Clone)]
pub struct Facts {
    /// `None` when the writer is gone.
    pub report: Option<Report>,
    /// Whether the unit is enabled, as systemctl said last when it does not
    /// answer now.
    pub at_boot: bool,
    /// See [`other_firewalls`].
    pub other_firewalls: Vec<String>,
}

/// The switch. Clones are the same one.
#[derive(Clone)]
pub struct Switch(Arc<Inner>);

struct Inner {
    engine: Engine,
    store: RuleStore,
    router: PromptRouter,
    machine: Arc<dyn Machine>,
    first_queue: u16,
    side: OnceLock<InboundSide>,
    turn: Arc<tokio::sync::Mutex<()>>,
    /// See [`Facts::at_boot`].
    was_enabled: AtomicBool,
    tools: Tools,
}

/// Runs one command of systemctl.
type Systemctl = dyn Fn(&[&str]) -> anyhow::Result<systemctl::Answer> + Send + Sync;
/// Runs one command of nft: its arguments, and what it reads from its input.
type Nft = dyn Fn(&[&str], &str) -> Result<String, Failed> + Send + Sync;

/// What the switch uses of the computer. Tests bring their own.
struct Tools {
    systemctl: Box<Systemctl>,
    nft: Box<Nft>,
    checked: PathBuf,
    /// Makes what systemctl did to the links last through a power cut, which
    /// it does not do itself.
    sync_links: Box<dyn Fn() -> std::io::Result<()> + Send + Sync>,
    monotonic: Box<dyn Fn() -> Duration + Send + Sync>,
    installation: Installation,
}

/// What a switch goes back to when a step fails.
#[derive(Debug, Clone, Copy)]
struct Before {
    /// There was a table.
    is_loaded: bool,
    /// The unit was enabled.
    at_boot: bool,
}

/// The rules a switch has stored.
#[derive(Debug, Default)]
struct Stored {
    added: Vec<Rule>,
    /// Those the added ones took the place of.
    replaced: Vec<Rule>,
}

impl Stored {
    fn is_empty(&self) -> bool {
        self.added.is_empty() && self.replaced.is_empty()
    }
}

impl Switch {
    /// For a daemon that filters and whose first queue is `first_queue`.
    pub fn new(engine: Engine, store: RuleStore, router: PromptRouter, first_queue: u16) -> Self {
        let tools = Tools {
            systemctl: Box::new(systemctl::run),
            nft: Box::new(nft::run),
            checked: CHECKED.into(),
            sync_links: Box::new(|| sync_file_system(Path::new(LINKS))),
            monotonic: Box::new(first_start::monotonic),
            installation: Installation::of_this_computer(),
        };
        let machine = Arc::new(crate::reachable::System);
        Self::with(engine, store, router, first_queue, machine, tools)
    }

    fn with(
        engine: Engine,
        store: RuleStore,
        router: PromptRouter,
        first_queue: u16,
        machine: Arc<dyn Machine>,
        tools: Tools,
    ) -> Self {
        Self(Arc::new(Inner {
            engine,
            store,
            router,
            machine,
            first_queue,
            side: OnceLock::new(),
            turn: Arc::default(),
            was_enabled: AtomicBool::new(false),
            tools,
        }))
    }

    /// What became of the inbound queue. Said once: the control socket is
    /// there before the queues.
    pub fn queues_are_open(&self, side: InboundSide) {
        let _ = self.0.side.set(side);
    }

    /// Why nobody can be asked about an incoming connection, if so. See
    /// [`InboundSide::cannot_ask`].
    pub fn cannot_ask(&self, on_first_queue: bool) -> Option<String> {
        match self.0.side.get() {
            Some(side) => side.cannot_ask(on_first_queue),
            None => Some("the daemon is still starting".into()),
        }
    }

    /// Filters incoming connections, now and at the next boots.
    ///
    /// `keep` gets what other machines can reach at this moment and gives the
    /// lasting rules that are to be there first, or the reason to stop. A rule
    /// that is there already is not stored again. `uid` is whom it is for, see
    /// [`Machine::reachable`]. Returns the rules that were added.
    ///
    /// Asks for no password: that is for the caller.
    pub async fn on(
        &self,
        uid: u32,
        keep: impl FnOnce(&Reachable) -> Result<Vec<Rule>, String> + Send + 'static,
        agreed: Agreed,
    ) -> Result<Vec<Rule>, NotOn> {
        let this = self.clone();
        let done = self.in_turn(async move {
            let done = this.switch_on(uid, keep, agreed).await;
            match &done {
                Ok(added) => {
                    let rules: Vec<_> = added.iter().map(|r| &r.name).collect();
                    info!(?rules, "incoming connections are filtered from now on");
                    this.settle(None).await;
                }
                Err(why) => warn!(
                    ?why,
                    "the filtering of incoming connections was not switched on"
                ),
            }
            done
        });
        let ended_early = |error| Err(NotOn::Failed(format!("the switch ended early: {error}")));
        done.await.unwrap_or_else(ended_early)
    }

    /// Lets every incoming connection in, now and at the next boots, and ends
    /// the open questions about them. The error also tells of a table that is
    /// gone while the next boot may bring it back.
    pub async fn off(&self) -> Result<(), String> {
        let this = self.clone();
        let done = self.in_turn(async move {
            // First: whatever fails below, a first start that is still to come
            // must not switch it on again.
            this.settle(None).await;
            let done = match this.take_down().await {
                Ok(left) => {
                    this.0.router.close_incoming();
                    info!("incoming connections are not filtered any more");
                    left.map_or(Ok(()), |left| {
                        Err(format!("nothing is filtered now, but {left}"))
                    })
                }
                Err(why) => Err(why),
            };
            if let Err(why) = &done {
                warn!("the filtering of incoming connections was not ended for good: {why}");
            }
            done
        });
        let ended_early = |error| Err(format!("the switch ended early: {error}"));
        done.await.unwrap_or_else(ended_early)
    }

    /// Runs `work` once no other switch does, to its end even when the caller
    /// goes away. One that goes away before its turn has changed nothing.
    async fn in_turn<T: Send + 'static>(
        &self,
        work: impl Future<Output = T> + Send + 'static,
    ) -> Result<T, tokio::task::JoinError> {
        let turn = self.0.turn.clone().lock_owned().await;
        tokio::spawn(async move {
            let _turn = turn;
            work.await
        })
        .await
    }

    /// Reads the kernel, the unit and the other firewalls.
    pub async fn facts(&self) -> Facts {
        let report = match self.0.engine.inbound_writer() {
            Some(writer) => writer.look().await,
            None => None,
        };
        let this = self.clone();
        let others = move || {
            let said_last = || this.0.was_enabled.load(Ordering::SeqCst);
            let at_boot = this.0.is_enabled().unwrap_or_else(said_last);
            let others = (this.0.tools.nft)(&["-j", "-t", "list", "ruleset"], "")
                .map_err(|failed| failed.into_error("nft list ruleset"))
                .and_then(|json| other_firewalls::names(&json))
                .inspect_err(|e| debug!("cannot look for other firewalls: {e:#}"));
            (at_boot, others.unwrap_or_default())
        };
        let (at_boot, other_firewalls) = blocking(others).await.unwrap_or_default();
        Facts {
            report,
            at_boot,
            other_firewalls,
        }
    }

    async fn switch_on(
        &self,
        uid: u32,
        keep: impl FnOnce(&Reachable) -> Result<Vec<Rule>, String> + Send + 'static,
        agreed: Agreed,
    ) -> Result<Vec<Rule>, NotOn> {
        // Without these nobody could tell afterwards what to go back to.
        let state = self.look().await.map_err(NotOn::Refused)?.state;
        let at_boot = self.is_enabled().await.ok_or_else(|| {
            NotOn::Refused("systemctl does not say whether the next boot filters".into())
        })?;
        let before = Before {
            is_loaded: state != State::Off,
            at_boot,
        };
        let this = self.clone();
        let store = move || {
            let seen = this.0.machine.reachable(uid);
            if !seen.problems.is_empty() {
                return Err(NotOn::Refused(seen.problems.join("; ")));
            }
            let kept = keep(&seen).map_err(NotOn::Refused)?;
            this.store(kept, &agreed, &seen)
        };
        let stored = blocking(store).await.map_err(NotOn::Refused)??;
        match self.load().await {
            Ok(()) => Ok(stored.added),
            Err(why) => Err(NotOn::Failed(self.go_back(before, stored, why).await)),
        }
    }

    /// Stores `kept`, unless something would be lost that is not `agreed`.
    fn store(
        &self,
        mut kept: Vec<Rule>,
        agreed: &Agreed,
        seen: &Reachable,
    ) -> Result<Stored, NotOn> {
        let Inner { engine, store, .. } = &*self.0;
        // Nobody else changes a rule between the check and the store.
        let _mutation = engine.lock_mutations();
        let rules = engine.snapshot().rules;
        let is_there = |new: &Rule| rules.iter().any(|old| says_the_same(old, new));
        let replaced: Vec<Rule> = rules
            .iter()
            .filter(|old| {
                let goes = |new: &Rule| is_replaced_by(old, new) && !says_the_same(old, new);
                kept.iter().any(goes)
            })
            .cloned()
            .collect();
        kept.retain(|new| !is_there(new));
        let deleted = ids(&replaced);
        let mut after = RuleSet { rules };
        after.rules.retain(|rule| !deleted.contains(&rule.id));
        after.rules.extend(kept.iter().cloned());
        after.sort_deterministic();
        let mut lost = losses(&after, seen);
        // sshd was started after the list was read, and nobody is connected yet.
        for port in ssh_ports_without_rule(&after, &seen.ssh) {
            let loss = Loss {
                kind: LossKind::SshPort(port),
                sessions: 0,
            };
            let is_there = lost.iter().any(|other| other.kind == loss.kind);
            if !is_there && !agreed.shown.contains(&port) {
                lost.push(loss);
            }
        }
        lost.retain(|loss| !agreed.losses.contains(&loss.id()));
        if !lost.is_empty() {
            return Err(NotOn::Losses(lost));
        }
        if !(kept.is_empty() && deleted.is_empty()) {
            let change = Change::Settle {
                stored: kept.clone(),
                deleted,
            };
            let changed = apply(engine, store, change)
                .map_err(|e| NotOn::Failed(format!("the rules could not be stored: {e:#}")))?;
            if !changed.note.is_empty() {
                warn!("{}", changed.note);
            }
        }
        Ok(Stored {
            added: kept,
            replaced,
        })
    }

    /// From the stored rules to a table that filters, now and at the next
    /// boots.
    async fn load(&self) -> Result<(), String> {
        let checked = Checked::write(&self.0.tools.checked)?;
        // While this lives, the table is what the unit has loaded, and no rule
        // may be changed here.
        let paused = self.writer()?.pause().await?;
        let loaded = self.systemctl(&["reload-or-restart", UNIT]).await;
        drop(checked);
        if let Err(error) = loaded {
            return Err(self.why_not_loaded(error).await);
        }
        let report = self.look().await?;
        self.reads_what_it_sends(&report)?;
        let written = paused.write().await.ok_or(WRITER_GONE)?;
        match written.kernel {
            KernelWrite::Full | KernelWrite::Short(_) => {}
            // Somebody else's change came in between. See the file below.
            KernelWrite::NotTried => {}
            // A local copy of the file can lack the chain.
            KernelWrite::NoChain if report.judge.is_empty() => {}
            KernelWrite::NoChain => return Err("the table was removed meanwhile".into()),
            KernelWrite::Refused(error) => {
                return Err(format!("the kernel refused the inbound rules: {error}"));
            }
            KernelWrite::Idle | KernelWrite::Paused => {
                return Err("the daemon is still starting".into());
            }
        }
        if let FileWrite::Kept(e) | FileWrite::Missing(e) | FileWrite::Stale(e) = written.file {
            return Err(format!(
                "{OPEN_FILE} could not be written ({e}); without it every port, SSH included, \
                 stays closed after a start in which the daemon fails"
            ));
        }
        self.enable().await
    }

    async fn enable(&self) -> Result<(), String> {
        self.systemctl(&["enable", UNIT]).await?;
        self.0.was_enabled.store(true, Ordering::SeqCst);
        self.sync().await
    }

    /// Whether the table that was just loaded sends new connections to the
    /// first queue. Another number works with this daemon, which writes over
    /// it, and shuts the computer off with the next one that does not.
    fn reads_what_it_sends(&self, report: &Report) -> Result<(), String> {
        let first = Some(self.0.first_queue);
        let sends_there = report.judge.iter().all(|queue| *queue == first);
        match &report.state {
            State::On if sends_there => Ok(()),
            State::On | State::DropsAll => Err(format!(
                "the inbound rules do not send new connections to queue {}, which this daemon \
                 reads ([nfqueue] queue_num). As for the outbound file, the unit needs a local \
                 copy of {RULES_FILE} with that number",
                self.0.first_queue
            )),
            State::Off => Err(format!("{UNIT} has started, and its rules filter nothing")),
            State::Unknown(why) => Err(unreadable(why)),
        }
    }

    /// The reason for a load that failed. systemctl never has it; nft names
    /// the line.
    async fn why_not_loaded(&self, error: String) -> String {
        let this = self.clone();
        let check = move || (this.0.tools.nft)(&["-c", "-f", RULES_FILE], "");
        match blocking(check).await {
            Ok(Err(refusal)) => first_line(refusal),
            _ => error,
        }
    }

    /// Puts back what a switch that failed has changed. Returns `why` with
    /// whatever is not as it was.
    ///
    /// The added rules go last, and only when nothing else is left: with a
    /// table that is still there, or that the next boot brings, they may be
    /// the only way in. Without one they do no harm.
    async fn go_back(&self, before: Before, stored: Stored, why: String) -> String {
        let mut said = vec![why];
        let mut keep_rules = None;
        if !before.is_loaded {
            match self.take_down().await {
                // It takes out what makes the next boot filter as well.
                Ok(_) if before.at_boot => match self.enable().await {
                    Ok(()) => keep_rules = Some("the next boot filters"),
                    Err(error) => {
                        keep_rules = Some("the next boot may filter");
                        said.push(format!(
                            "the next boot may not filter any more, as it would have: {error}"
                        ));
                    }
                },
                Ok(None) => {}
                Ok(Some(left)) => {
                    keep_rules = Some("the next boot may filter");
                    said.push(left);
                }
                Err(error) => {
                    keep_rules = Some("the kernel may still filter");
                    said.push(error);
                }
            }
        } else if !before.at_boot {
            // Without `--now`: the table was there before.
            let disabled = self.systemctl(&["disable", UNIT]).await;
            if let Err(error) = disabled.and(self.sync().await) {
                keep_rules = Some("the next boot may filter");
                said.push(self.may_come_back(&error));
            }
        }
        // Not twice: nft gives the same long line each time.
        let because = |said: &[String], error: &str| {
            let is_known = said.iter().any(|earlier| earlier.contains(error));
            if is_known {
                String::new()
            } else {
                format!(": {error}")
            }
        };
        let kept = match keep_rules {
            _ if stored.is_empty() => None,
            Some(why) => Some(why.to_string()),
            None => self.take_back(stored).await.err(),
        };
        if let Some(error) = kept {
            let why = because(&said, &error);
            said.push(format!("the rules it had added stay{why}"));
        }
        // The reload has put the queue number of the shipped file back, and the
        // file for the next boot was set aside.
        let written = match self.writer() {
            Ok(writer) => writer.write().await,
            Err(_) => None,
        };
        match written.map(|written| written.kernel) {
            None => said.push(WRITER_GONE.into()),
            Some(KernelWrite::Refused(error)) => {
                let why = because(&said, &error);
                said.push(format!("the kernel refused the rules of before too{why}"));
            }
            Some(_) => {}
        }
        said.join("; ")
    }

    /// Removes the rules that were added, and stores those again they took
    /// the place of.
    async fn take_back(&self, stored: Stored) -> Result<(), String> {
        let Stored { added, replaced } = stored;
        let this = self.clone();
        let take_back = move || {
            let Inner { engine, store, .. } = &*this.0;
            let _mutation = engine.lock_mutations();
            let mine = ids(&added);
            let mut others = engine.snapshot().rules;
            others.retain(|rule| !mine.contains(&rule.id));
            // An Allow does not come back when somebody has answered anew
            // about the same thing: it could win over their Block.
            let comes_back = |old: &Rule| {
                old.action != Action::Allow || !others.iter().any(|new| is_replaced_by(old, new))
            };
            let change = Change::Settle {
                stored: replaced.into_iter().filter(comes_back).collect(),
                deleted: mine,
            };
            apply(engine, store, change)
                .map(drop)
                .map_err(|e| format!("{e:#}"))
        };
        blocking(take_back).await?
    }

    /// Ends the filtering now and for the next boots. `Ok` says that the table
    /// is gone, and carries what the next boot does all the same.
    async fn take_down(&self) -> Result<Option<String>, String> {
        // Never a plain stop: the network managers require the unit, and
        // would stop with it. This also ends a start that is still running.
        let disabled = self.systemctl(&["disable", "--now", UNIT]).await;
        // A unit that has failed stays so. One that has not is no matter.
        let _ = self.systemctl(&["reset-failed", UNIT]).await;
        let synced = self.sync().await;
        if self.look().await?.state != State::Off {
            let this = self.clone();
            let command = format!("add table inet {TABLE}; delete table inet {TABLE}");
            let delete = move || (this.0.tools.nft)(&[&command], "").map_err(first_line);
            let deleted = blocking(delete).await?;
            deleted.map_err(|e| format!("the table could not be deleted: {e}"))?;
            if self.look().await?.state != State::Off {
                return Err("the kernel still filters".into());
            }
        }
        self.0.was_enabled.store(false, Ordering::SeqCst);
        let left = disabled.and(synced).err();
        Ok(left.map(|why| self.may_come_back(&why)))
    }

    /// What to say when the unit could not be disabled for good.
    fn may_come_back(&self, why: &str) -> String {
        // Until systemctl says something else.
        self.0.was_enabled.store(true, Ordering::SeqCst);
        format!("incoming connections may be filtered again at the next boot: {why}")
    }

    fn writer(&self) -> Result<&Writer, String> {
        let writer = self.0.engine.inbound_writer();
        writer.ok_or_else(|| "this daemon filters nothing (--dry-run)".into())
    }

    async fn look(&self) -> Result<Report, String> {
        let report = self.writer()?.look().await.ok_or(WRITER_GONE)?;
        match &report.state {
            State::Unknown(why) => Err(unreadable(why)),
            _ => Ok(report),
        }
    }

    async fn is_enabled(&self) -> Option<bool> {
        let this = self.clone();
        blocking(move || this.0.is_enabled()).await.ok().flatten()
    }

    async fn systemctl(&self, args: &'static [&'static str]) -> Result<(), String> {
        let this = self.clone();
        match blocking(move || (this.0.tools.systemctl)(args)).await? {
            Ok((Some(0), ..)) => Ok(()),
            Ok((_, _, errors)) => {
                let line = errors.lines().next().unwrap_or("it did not say why");
                Err(format!("systemctl {} failed: {line}", args[0]))
            }
            Err(error) => Err(format!("systemctl {} failed: {error:#}", args[0])),
        }
    }

    async fn sync(&self) -> Result<(), String> {
        let this = self.clone();
        let failed = |e| format!("{LINKS} could not be written to disk: {e}");
        blocking(move || (this.0.tools.sync_links)())
            .await?
            .map_err(failed)
    }
}

impl Inner {
    /// Whether the unit filters at the next boot. `None` when systemctl does
    /// not answer. Blocks.
    fn is_enabled(&self) -> Option<bool> {
        // The exit code is 1 for `disabled`, and 0 for more than `enabled`.
        // Without a word it is an error.
        let enabled = match (self.tools.systemctl)(&["is-enabled", UNIT]) {
            Ok((_, state, _)) if !state.trim().is_empty() => state.trim() == "enabled",
            answer => {
                debug!("cannot tell what the next boot does: {answer:?}");
                return None;
            }
        };
        self.was_enabled.store(enabled, Ordering::SeqCst);
        Some(enabled)
    }
}

/// Writes the file system that holds `folder` to disk.
fn sync_file_system(folder: &Path) -> std::io::Result<()> {
    let folder = std::fs::File::open(folder)?;
    // SAFETY: the descriptor is open for the length of the call.
    match unsafe { libc::syncfs(folder.as_raw_fd()) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

fn unreadable(why: &str) -> String {
    format!("the kernel's rules for incoming connections could not be read: {why}")
}

fn ids(rules: &[Rule]) -> Vec<Uuid> {
    rules.iter().map(|rule| rule.id).collect()
}

/// Whether `old` does all that `new` would.
fn says_the_same(old: &Rule, new: &Rule) -> bool {
    old.enabled
        && old.action == new.action
        && old.duration == new.duration
        && old.scope == new.scope
}

/// Runs `work` where it may block. The error says that it panicked.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    let done = tokio::task::spawn_blocking(work).await;
    done.map_err(|error| format!("the daemon failed: {error}"))
}

/// The file at [`CHECKED`], for as long as this lives. The guard deletes it at
/// a start; a reload runs no guard.
struct Checked(PathBuf);

impl Checked {
    fn write(path: &Path) -> Result<Self, String> {
        let checked = Self(path.into());
        // Left by a daemon that was killed, or put there by somebody else.
        let _ = std::fs::remove_file(path);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("{} could not be written: {e}", path.display()))?;
        Ok(checked)
    }
}

impl Drop for Checked {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
pub(crate) mod tests;
