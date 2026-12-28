//! Decision engine: maps (Connection, Process) to a Verdict.
//!
//! Hot path. The NFQUEUE worker calls `evaluate()` once per packet of
//! interest. If a rule matches, we return immediately. Otherwise we ask the
//! UI (via `pending_prompts`) and fall back to the configured default policy.

use crate::config::DefaultPolicy;
use cfc_core::{Connection, Process, Rule, RuleSet, Verdict};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::sync::Arc;

/// Default policy shared between the decision engine, the prompt router
/// and the SIGHUP reload path in `main`. Reads are cheap and uncontended;
/// writes happen only on config reload.
pub type SharedPolicy = Arc<RwLock<DefaultPolicy>>;

#[derive(Clone)]
pub struct Engine {
    inner: Arc<EngineInner>,
}

struct EngineInner {
    rules: RwLock<RuleSet>,
    default_policy: SharedPolicy,
    /// Per-rule hit counter increments. Merged into the persisted
    /// `Rule::hit_count` on snapshot() and periodically flushed.
    hits: Mutex<HashMap<uuid::Uuid, u64>>,
    /// Called after the rule set changes.
    ///
    /// Exists for one caller: the in-kernel verdict map, whose contents are a
    /// *function* of the rules and therefore go stale the moment a rule is
    /// added or removed. Without this, a "Block always" answered from a prompt
    /// would be enforced by the packet path but never reach the kernel for the
    /// process it was about - so killing the daemon would lift the block that
    /// had just been asked for, which is precisely the failure the pinned layer
    /// exists to prevent.
    ///
    /// A plain boxed closure rather than a trait: there is one observer, it
    /// needs no state of its own that the closure cannot capture, and keeping
    /// it a `Weak` capture on the caller's side is what stops the cycle
    /// (the observer holds this `Engine`).
    on_change: RwLock<Option<Box<dyn Fn() + Send + Sync>>>,
    /// Serializes every write that touches both the store and these rules.
    /// See [`Engine::lock_mutations`].
    mutations: Mutex<()>,
    /// Counts the rule-set changes; see [`Engine::changes`].
    changes: tokio::sync::watch::Sender<u64>,
    /// See [`Engine::inbound_writer`].
    inbound_writer: std::sync::OnceLock<crate::inbound::Writer>,
}

pub enum Decision {
    /// A persistent rule matched. Return the verdict immediately.
    Resolved(Verdict),
    /// No rule answered. Caller should prompt the user, and apply `fallback`
    /// (no_ui_action) when nobody can be asked.
    NeedsPrompt {
        fallback: Verdict,
        /// A rule that may apply but cannot be decided, because the process
        /// identity (exe, uid or digest) is incomplete. `None` when no rule is
        /// about this flow.
        undecided: Option<uuid::Uuid>,
        /// Whether the rules left open could end on a Deny or Reject rule.
        /// See [`cfc_core::rule::Match::Undecidable`].
        may_refuse: bool,
    },
}

impl Engine {
    pub fn new(mut rules: RuleSet, default_policy: SharedPolicy) -> Self {
        // Storage iteration order is arbitrary; establish the deterministic
        // precedence order (most-specific first, deny before allow on ties)
        // before the first lookup.
        rules.sort_deterministic();
        Self {
            inner: Arc::new(EngineInner {
                rules: RwLock::new(rules),
                default_policy,
                hits: Mutex::new(HashMap::new()),
                on_change: RwLock::new(None),
                mutations: Mutex::new(()),
                changes: tokio::sync::watch::Sender::new(0),
                inbound_writer: std::sync::OnceLock::new(),
            }),
        }
    }

    /// Held across any change that writes the rule store and this engine
    /// together: the IPC rule writes, and the flush task's hit merge and
    /// expiry.
    ///
    /// The store and the engine are two copies of one rule set, and without a
    /// shared lock their writers interleave. The flush drains hit deltas into
    /// these rules, then adds them to the stored rows; an UpsertRule landing in
    /// between stored the already-folded count, and the merge added the delta
    /// a second time, inflating the count for good.
    ///
    /// Never taken on the packet path. Lock order: this before `rules`.
    pub fn lock_mutations(&self) -> parking_lot::MutexGuard<'_, ()> {
        self.inner.mutations.lock()
    }

    /// Registers the callback invoked after every rule-set change.
    ///
    /// One observer, last writer wins. The callback must not touch this engine
    /// re-entrantly: it runs after the rules lock is dropped, but taking the
    /// write lock again from inside would deadlock a future caller that holds
    /// it.
    pub fn set_on_change(&self, f: Box<dyn Fn() + Send + Sync>) {
        *self.inner.on_change.write() = Some(f);
    }

    /// Tells the in-kernel layer that time has moved past a rule's deadline.
    ///
    /// The kernel's rule table is rebuilt after every change of a rule, and a
    /// deadline that passes changes none. Without this a `deny --for 1h` stays
    /// compiled past its deadline: the packet path is unaffected - `lookup` is
    /// passed the time and skips expired rules - but the kernel would go on
    /// refusing on its own, which overstates the denial and, worse, keeps doing
    /// it after the daemon is gone.
    ///
    /// Called from the flush task once it has seen a deadline pass. Reuses
    /// the ordinary change path, so the recompute is the same one a rule
    /// edit triggers.
    ///
    /// The expired rules are also *removed* from the in-memory set here, not
    /// only from sqlite (`purge_expired` handles the rows). Before this
    /// dropped them, the flush task's own is-anything-expired check kept
    /// finding the same dead rule forever - so one lapsed `deny --for 60s`
    /// bought a resync (a bpf(2) call per tracked process plus a /proc walk
    /// of every orphan pid) and a full-table sqlite scan every thirty
    /// seconds until the daemon restarted.
    pub fn notify_rules_expired(&self) {
        let now_unix_ms = chrono::Utc::now().timestamp_millis();
        self.inner
            .rules
            .write()
            .rules
            .retain(|r| !r.is_expired(now_unix_ms));
        self.notify_changed();
    }

    fn notify_changed(&self) {
        if let Some(f) = self.inner.on_change.read().as_ref() {
            f();
        }
        self.inner.changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// A counter that moves after every rule-set change. Each caller gets a
    /// receiver of its own, so each sees every change, or the last of several
    /// that came together: the expiry scheduler, which must read
    /// [`Self::next_expiry_unix_ms`] again when a rule with a nearer deadline
    /// arrives, and the writer of the inbound kernel rules.
    pub fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.inner.changes.subscribe()
    }

    /// The task that writes the inbound rules into the kernel. `None` in a
    /// dry run, which writes none. Kept here because every change of a rule
    /// has to go past it: see [`crate::rule_change`].
    pub fn inbound_writer(&self) -> Option<&crate::inbound::Writer> {
        self.inner.inbound_writer.get()
    }

    /// Sets [`Self::inbound_writer`], once.
    pub(crate) fn attach_inbound_writer(&self, writer: crate::inbound::Writer) {
        if self.inner.inbound_writer.set(writer).is_err() {
            tracing::error!("a second writer of the inbound rules was started and is ignored");
        }
    }

    /// The earliest deadline among the loaded `Duration::Seconds` rules,
    /// read under the lock: the scheduler's question is "when does anything
    /// expire", and `snapshot()` would clone every rule to answer it.
    pub fn next_expiry_unix_ms(&self) -> Option<i64> {
        self.inner
            .rules
            .read()
            .rules
            .iter()
            .filter_map(Rule::expires_at_unix_ms)
            .min()
    }

    /// Evaluate without blocking. Returns `Resolved` if a rule matches,
    /// otherwise `NeedsPrompt`, and counts a hit for the matched rule.
    pub fn evaluate(&self, conn: &Connection, proc: &Process) -> Decision {
        let decision = self.peek(conn, proc);
        if let Decision::Resolved(Verdict {
            source: cfc_core::VerdictSource::Rule(id),
            ..
        }) = decision
        {
            self.count_hit(id);
        }
        decision
    }

    /// Credits one match to a rule.
    pub fn count_hit(&self, rule_id: uuid::Uuid) {
        *self.inner.hits.lock().entry(rule_id).or_insert(0) += 1;
    }

    /// [`Self::evaluate`] without counting a hit, for a caller that may not
    /// apply the answer: a parked packet released with the user's verdict
    /// must not credit the rule it did not follow.
    pub fn peek(&self, conn: &Connection, proc: &Process) -> Decision {
        self.peek_among(conn, proc, |_| true)
    }

    /// Whether an inbound Allow for this program would let the connection in
    /// from another address. See [`RuleSet::admits_other_peers`].
    pub fn admits_other_peers(&self, conn: &Connection, proc: &Process) -> bool {
        self.admits_others(conn, proc, |rule| rule.scope.names_program())
    }

    /// The same for an inbound Allow that opens the port by its number,
    /// whatever program listens there.
    pub fn opens_port_to_others(&self, conn: &Connection) -> bool {
        self.admits_others(conn, &Process::unknown(0), |rule| {
            rule.scope.dst_port.is_some() && !rule.scope.names_owner()
        })
    }

    fn admits_others(
        &self,
        conn: &Connection,
        proc: &Process,
        considered: impl Fn(&Rule) -> bool,
    ) -> bool {
        let now_unix_ms = chrono::Utc::now().timestamp_millis();
        let rules = self.inner.rules.read();
        rules.admits_other_peers(conn, proc, now_unix_ms, considered)
    }

    /// [`Self::peek`] among the rules `considered` keeps. See
    /// [`RuleSet::lookup_among`].
    pub fn peek_among(
        &self,
        conn: &Connection,
        proc: &Process,
        considered: impl Fn(&Rule) -> bool,
    ) -> Decision {
        let now_unix_ms = chrono::Utc::now().timestamp_millis();
        let rules = self.inner.rules.read();
        let (undecided, may_refuse) = match rules.lookup_among(conn, proc, now_unix_ms, considered)
        {
            // Verbatim: a Reject rule must reach the datapath as Reject so
            // the refusal is actually injected, not silently downgraded.
            cfc_core::rule::Match::Rule(r) => {
                return Decision::Resolved(Verdict::from_rule(r.action, r.id));
            }
            // No answer can establish a legacy hostname, so it stays refused.
            cfc_core::rule::Match::Undecidable(r, _) if r.scope.dst_host.is_some() => {
                tracing::debug!(rule = %r.name, "legacy hostname rule cannot be decided; refusing this flow");
                return Decision::Resolved(Verdict::from_policy(cfc_core::Action::Deny));
            }
            // Incomplete identity is uncertainty, not a refusal: ask the user.
            cfc_core::rule::Match::Undecidable(r, may_refuse) => {
                tracing::debug!(
                    rule = %r.name,
                    exe = %proc.exe.display(),
                    "process identity is incomplete; prompting for this flow"
                );
                (Some(r.id), may_refuse)
            }
            cfc_core::rule::Match::None => (None, false),
        };
        drop(rules);
        Decision::NeedsPrompt {
            fallback: self.fallback_verdict(),
            undecided,
            may_refuse,
        }
    }

    /// The action that holds for this process no matter where it connects, if
    /// the rules say one does.
    ///
    /// Answers a question the packet path never has to ask: at `exec` time
    /// there is no connection yet, so the only rules that can be applied are
    /// the ones whose answer does not depend on one. The `cgroup/connect4|6`
    /// programs consult the result before a destination has even been chosen.
    ///
    /// Deliberately conservative. Rules are already in precedence order
    /// (most-specific first, deny before allow), and the walk stops at the
    /// *first* rule that could apply to this process:
    ///
    /// * if that rule is an Allow that constrains a destination, there is no
    ///   process-wide answer - a higher-precedence conditional Allow would be
    ///   overridden by anything precomputed from a lower one, so the packet
    ///   path keeps the decision;
    /// * if it is a Deny or Reject that constrains a destination, it refuses
    ///   the flows it covers and the walk goes on: a refusal found below
    ///   answers for every flow, anything else gives `None`. A generic
    ///   `reject --protocol udp --dst-port 9999` used to switch off in-kernel
    ///   enforcement of every program Deny ranked below it;
    /// * otherwise its action is the answer, because nothing above it can
    ///   match and it matches everything below it would have.
    ///
    /// A rule the caller cannot evaluate - see
    /// [`RuleScope::undecidable_for`] - is handled the way `lookup` handles
    /// it. An undecidable Allow ends the walk with `None`: it might have
    /// been the one that mattered. An undecidable Deny or Reject is walked
    /// past and remembered; a refusal found below it answers, since either
    /// way the process is refused, and anything else gives `None`. Every
    /// kernel writer evaluates without a digest, so returning `None` on an
    /// exe-less `deny --sha256` (a hash blocklist entry) switched off
    /// in-kernel enforcement of every program Deny ranked below it.
    ///
    /// An Allow that names no program is walked past, because `lookup` lets a
    /// program Deny or Reject below it win anyway. The first other rule that
    /// applies then answers as above if it is such a refusal. If it is
    /// anything else and a generic Allow was passed, the answer depends on
    /// the destination (that Allow, or what lies below it), so `None`.
    ///
    /// `None` means "ask the packet path", which is always a safe answer: it
    /// is what happened before this existed.
    pub fn process_wide_action(&self, proc: &Process) -> Option<cfc_core::Action> {
        let now_unix_ms = chrono::Utc::now().timestamp_millis();
        let rules = self.inner.rules.read();
        let mut saw_generic_allow = false;
        let mut maybe_closed = false;
        for rule in rules
            .rules
            .iter()
            .filter(|r| r.enabled && !r.is_expired(now_unix_ms))
        {
            // An inbound rule cannot apply to `connect()`, which is outbound
            // by definition. Skip it rather than abstaining, and the
            // difference is not academic: an inbound rule about a port names
            // no executable, so `matches_process` says yes to *every*
            // process on the machine. Abstaining on it therefore switched
            // off in-kernel enforcement machine-wide.
            //
            // Measured, because it was not theoretical: with the shipped
            // `inbound` bundle installed, a plain `deny --exe <path>` rule
            // produced no `in-kernel deny installed` for a live matching
            // process, and every refusal came from the userspace packet path.
            // Disabling those four rules made the same test install the
            // kernel verdict immediately.
            if rule.scope.direction == Some(cfc_core::Direction::Inbound) {
                continue;
            }
            if rule.scope.undecidable_for(proc) || rule.is_unconfirmed_path_allow(proc) {
                if rule.action == cfc_core::Action::Allow {
                    return None;
                }
                maybe_closed = true;
                continue;
            }
            if !rule.scope.matches_process(proc) {
                continue;
            }
            if is_generic_allow(rule) {
                saw_generic_allow = true;
                continue;
            }
            if saw_generic_allow && !is_program_refusal(rule) {
                return None;
            }
            if rule.scope.constrains_destination() {
                // A conditional Allow decides some flows open: only the
                // packet path can tell which. A conditional refusal refuses
                // the flows it covers, so it is walked past like an
                // undecidable one, and a refusal below it still answers for
                // every flow.
                if rule.action == cfc_core::Action::Allow {
                    return None;
                }
                maybe_closed = true;
                continue;
            }
            // A refusal passed above could override an Allow found here.
            return Some(rule.action).filter(|a| *a != cfc_core::Action::Allow || !maybe_closed);
        }
        None
    }

    /// Whether the kernel should refuse every `connect()` of this process:
    /// exactly when [`Self::process_wide_action`] answers Deny or Reject.
    ///
    /// The one question every in-kernel writer asks (exec, the resync, the
    /// exe table), so they cannot disagree. An abstention is not
    /// a refusal: the packet path decides that flow, with the digest in hand
    /// when it can hash the image, and prompts when the identity stays
    /// incomplete. Keeping a kernel entry there instead (what the sweeps did
    /// until 0.8.0) refused in silence, with EPERM at `connect()`, a flow the
    /// packet path would have asked about, so the prompt never came. A rule
    /// that was deleted reads the same way and clears too.
    pub fn denies_process_wide(&self, proc: &Process) -> bool {
        matches!(
            self.process_wide_action(proc),
            Some(cfc_core::Action::Deny | cfc_core::Action::Reject)
        )
    }

    /// How many rules are loaded, without copying any of them.
    ///
    /// `snapshot()` clones the whole set - every name, every `PathBuf`, every
    /// `Option<String>` in every scope - which is right for `ListRules` and
    /// absurd for `GetStatus`, which wanted `.len()` and was called about
    /// once a second per connected client, forever.
    pub fn rule_count(&self) -> usize {
        self.inner.rules.read().rules.len()
    }

    /// Executables safe to compile into the kernel's table, and the ones that
    /// are not.
    ///
    /// Returns `None` when *no* executable can be compiled, because some
    /// enabled rule carries a uid predicate and names no executable - such a
    /// rule can apply to any program, and nothing here can tell whether it
    /// would.
    ///
    /// A synthetic process with no uid cannot decide a uid-scoped rule.
    /// Excluding every executable such a rule could touch preserves the
    /// per-user decision in the packet path, where the uid is available.
    /// Inbound rules are left out, as in [`Self::process_wide_action`]: one
    /// that names a uid would otherwise lift a refusal about `connect()`.
    ///
    /// Returns owned paths and evaluates nothing under the lock: the caller
    /// re-enters through `process_wide_action`, which takes its own read lock,
    /// and nesting reads on the rules lock can deadlock against a waiting
    /// writer.
    pub fn compilable_exe_paths(&self) -> Option<std::collections::BTreeSet<std::path::PathBuf>> {
        let now_unix_ms = chrono::Utc::now().timestamp_millis();
        let rules = self.inner.rules.read();
        let live = || {
            rules
                .rules
                .iter()
                .filter(|r| r.enabled && !r.is_expired(now_unix_ms))
                .filter(|r| r.scope.direction != Some(cfc_core::Direction::Inbound))
        };

        // A uid-scoped rule with no executable can apply to anything.
        if live().any(|r| r.scope.uid.is_some() && r.scope.exe_path.is_none()) {
            return None;
        }
        let uid_scoped: std::collections::BTreeSet<&std::path::PathBuf> = live()
            .filter(|r| r.scope.uid.is_some())
            .filter_map(|r| r.scope.exe_path.as_ref())
            .collect();

        Some(
            live()
                .filter_map(|r| r.scope.exe_path.as_ref())
                .filter(|p| !uid_scoped.contains(p))
                .cloned()
                .collect(),
        )
    }

    /// What an inbound flow gets when no rule matches.
    ///
    /// Separate from `no_ui_action` because it answers a different question.
    /// `no_ui_action` is "nobody is there to ask"; this is "we are not asking,
    /// by design". Conflating them would mean a machine that starts prompting
    /// for inbound traffic the moment a GUI connects.
    ///
    /// There is no configuration to make this Allow, and that is deliberate:
    /// the whole point of the inbound chain is that nothing enters without
    /// having been authorised, and an allow-by-default inbound firewall is an
    /// accept-everything chain with extra steps. Authorising is what rules are
    /// for. `Reject` rather than `Deny` is offered because on a LAN an
    /// immediate refusal is kinder than a timeout, but it is still a refusal.
    pub fn inbound_default(&self) -> cfc_core::Action {
        self.inner.default_policy.read().inbound_action
    }

    /// `[prompts] quiet_secs` as last loaded; 0 means no quiet periods.
    pub fn quiet_secs(&self) -> u32 {
        self.inner.default_policy.read().quiet_secs
    }

    /// The verdict applied when no rule matches and prompting is
    /// impossible (no UI connected, prompt router gone, unparseable
    /// packet): the configured `no_ui_action`.
    pub fn fallback_verdict(&self) -> Verdict {
        Verdict::from_policy(self.inner.default_policy.read().no_ui_action)
    }

    /// Restores the fields the daemon owns onto an incoming rule.
    ///
    /// `hit_count` and `created_at` are daemon state, not something a
    /// client gets to set on an existing rule. Every client does a
    /// read-modify-write (the GUI's edit and enable/disable buttons, `cfc
    /// rules enable|disable`, `cfc rules import`), and what it read back
    /// was the persisted count *plus* the not-yet-flushed delta. Echoing
    /// that in the upsert stored the delta, while the delta itself stayed
    /// pending and got added again at the next flush - so every toggle
    /// inflated the count. Taking the daemon's own values makes the
    /// round-trip lossless no matter what the client sends.
    ///
    /// A rule id the daemon does not know is left untouched: it is a new
    /// rule, and `convert::rule_from_pb` stamps its creation time.
    ///
    /// One exception for `created_at`: it is also where a `Seconds(n)` rule's
    /// window starts. An edit that makes a rule timed, or changes its `n`,
    /// starts the window now. Keeping the stored date made `always` turned
    /// into "one more day" on a rule three months old expire on the spot,
    /// and the flush task then deleted its row. The client's own date is not
    /// used either: a read-modify-write client echoes the stored one.
    pub fn preserve_server_owned(&self, rule: &mut Rule) {
        let rules = self.inner.rules.read();
        if let Some(existing) = rules.rules.iter().find(|r| r.id == rule.id) {
            rule.hit_count = existing.hit_count;
            let new_window = matches!(rule.duration, cfc_core::Duration::Seconds(_))
                && rule.duration != existing.duration;
            rule.created_at = if new_window {
                chrono::Utc::now()
            } else {
                existing.created_at
            };
        }
    }

    /// Publish an already committed batch with one policy transition.
    ///
    /// Each rule must already have passed [`Self::preserve_server_owned`]
    /// (or come from this engine), so its `created_at` is the stored one.
    /// Only `hit_count` is restored here: a rule read back through
    /// `snapshot()` carries unflushed deltas that are still pending.
    pub fn replace_rules(&self, rules: Vec<Rule>) {
        let mut replacement = RuleSet { rules };
        replacement.sort_deterministic();
        {
            let mut current = self.inner.rules.write();
            let existing: HashMap<_, _> = current.rules.iter().map(|r| (r.id, r)).collect();
            for rule in &mut replacement.rules {
                if let Some(old) = existing.get(&rule.id) {
                    rule.hit_count = old.hit_count;
                }
            }
            self.inner
                .hits
                .lock()
                .retain(|id, _| replacement.rules.iter().any(|r| r.id == *id));
            *current = replacement;
        }
        self.notify_changed();
    }

    /// One rule more, without the store and the kernel. Everything but a test
    /// changes rules through [`crate::rule_change`].
    #[cfg(test)]
    pub fn upsert_rule(&self, rule: Rule) {
        {
            let mut rs = self.inner.rules.write();
            if let Some(existing) = rs.rules.iter_mut().find(|r| r.id == rule.id) {
                *existing = rule;
            } else {
                rs.rules.push(rule);
            }
            // Re-establish precedence order: the upsert may have changed the
            // rule's scope/action/enabled bit, any of which affect its slot.
            rs.sort_deterministic();
        }
        // Outside the scope above: the observer re-reads the rules.
        self.notify_changed();
    }

    /// One rule less; see [`Self::upsert_rule`].
    #[cfg(test)]
    pub fn remove_rule(&self, id: uuid::Uuid) {
        self.inner.rules.write().rules.retain(|r| r.id != id);
        self.notify_changed();
    }

    /// The rule set as callers should see it: persisted counts plus the
    /// deltas not yet flushed. Lock order is rules-then-hits everywhere
    /// (see `drain_hits`).
    pub fn snapshot(&self) -> RuleSet {
        let mut rs = self.inner.rules.read().clone();
        let hits = self.inner.hits.lock();
        for rule in &mut rs.rules {
            if let Some(extra) = hits.get(&rule.id) {
                rule.hit_count = rule.hit_count.saturating_add(*extra);
            }
        }
        rs
    }

    /// Returns the live hit deltas accumulated since the last `drain_hits`
    /// (or since startup) and resets them. Used by the periodic flush so
    /// the in-memory deltas get merged into sqlite without double-counting.
    ///
    /// The deltas are also folded into the in-memory rules on the way out.
    /// Without that, draining would make `snapshot` (and therefore
    /// ListRules) fall back to the counts loaded at startup plus only the
    /// deltas since the last flush - so every 30s flush would visibly reset
    /// the hit counts in the UI even though sqlite had them all along.
    ///
    /// Takes `rules` before `hits`, matching `snapshot`, so the two can
    /// never deadlock against each other.
    pub fn drain_hits(&self) -> HashMap<uuid::Uuid, u64> {
        let mut rules = self.inner.rules.write();
        let deltas = std::mem::take(&mut *self.inner.hits.lock());
        for rule in &mut rules.rules {
            if let Some(extra) = deltas.get(&rule.id) {
                rule.hit_count = rule.hit_count.saturating_add(*extra);
            }
        }
        deltas
    }
}

/// An Allow that names no program: the rule `lookup` lets a program refusal
/// override, whatever its rank.
fn is_generic_allow(rule: &Rule) -> bool {
    rule.action == cfc_core::Action::Allow && !rule.scope.names_program()
}

/// A Deny or Reject that names a program: the rule that overrides a generic
/// Allow.
fn is_program_refusal(rule: &Rule) -> bool {
    rule.action != cfc_core::Action::Allow && rule.scope.names_program()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DefaultPolicy;
    use cfc_core::Action;
    use cfc_core::{Direction, Protocol, RuleScope, VerdictSource};
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;

    fn shared(dp: DefaultPolicy) -> SharedPolicy {
        Arc::new(parking_lot::RwLock::new(dp))
    }

    fn dp_allow() -> DefaultPolicy {
        DefaultPolicy {
            no_ui_action: Action::Allow,
            timeout_action: Action::Allow,
            inbound_action: Action::Deny,
            prompt_timeout_secs: 15,
            quiet_secs: 600,
        }
    }

    fn dp_deny() -> DefaultPolicy {
        DefaultPolicy {
            no_ui_action: Action::Deny,
            timeout_action: Action::Deny,
            inbound_action: Action::Deny,
            prompt_timeout_secs: 10,
            quiet_secs: 600,
        }
    }

    fn conn(dst_port: u16) -> Connection {
        Connection::new(
            Protocol::Tcp,
            Direction::Outbound,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            54321,
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            dst_port,
        )
    }

    fn proc(exe: &str) -> Process {
        Process {
            ppid: Some(1),
            uid: Some(1000),
            gid: Some(1000),
            exe: PathBuf::from(exe),
            exe_confirmed: true,
            cmdline: vec![exe.to_string()],
            ..Process::unknown(100)
        }
    }

    fn allow_port_rule(port: u16) -> Rule {
        let mut scope = RuleScope::any();
        scope.dst_port = Some(port);
        Rule::new(format!("allow-{port}"), Action::Allow, scope)
    }

    /// Two predicates, so it outranks a one-predicate rule of any action.
    fn allow_tcp_port_rule(port: u16) -> Rule {
        let mut rule = allow_port_rule(port);
        rule.scope.protocol = Some(Protocol::Tcp);
        rule
    }

    fn deny_port_rule(port: u16) -> Rule {
        let mut scope = RuleScope::any();
        scope.dst_port = Some(port);
        Rule::new(format!("deny-{port}"), Action::Deny, scope)
    }

    fn exe_rule(name: &str, exe: &str, action: Action) -> Rule {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from(exe));
        Rule::new(name, action, scope)
    }

    fn engine_with(rules: Vec<Rule>) -> Engine {
        Engine::new(RuleSet { rules }, shared(dp_deny()))
    }

    // --- process_wide_action -------------------------------------------
    //
    // This is what the `cgroup/connect4|6` programs are steered by, and it
    // answers before a destination exists. Every case below is about the same
    // question: when is it safe to precommit an answer the packet path will
    // never get to revise?

    #[test]
    fn the_kernel_refuses_only_what_process_wide_action_denies() {
        // A hash-scoped deny the caller cannot decide abstains, and an
        // abstention installs no kernel entry: the packet path decides it.
        let mut hashed = RuleScope::any();
        hashed.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        hashed.exe_sha256 = Some("aa".repeat(32));
        let engine = engine_with(vec![Rule::new("h".to_string(), Action::Deny, hashed)]);
        let no_hash = proc("/usr/bin/curl");
        assert_eq!(engine.process_wide_action(&no_hash), None);
        assert!(!engine.denies_process_wide(&no_hash));

        // A decidable program deny does reach the kernel, Reject included.
        for action in [Action::Deny, Action::Reject] {
            let engine = engine_with(vec![exe_rule("d", "/usr/bin/curl", action)]);
            assert!(engine.denies_process_wide(&no_hash), "{action:?}");
        }
        // And an empty rule set (the deleted-rule case) refuses nothing.
        assert!(!engine_with(vec![]).denies_process_wide(&no_hash));
    }

    #[test]
    fn deleting_a_program_deny_lifts_the_kernel_refusal_under_a_digest_deny() {
        // `deny --exe slack` plus a digest-only blocklist rule. The sweep
        // reads no digest, so the blocklist rule is undecidable for slack.
        let slack = "/usr/lib/slack/slack";
        let mut digest = RuleScope::any();
        digest.exe_sha256 = Some("bb".repeat(32));
        let deny_slack = exe_rule("deny-slack", slack, Action::Deny);
        let mut blocklist = Rule::new("blocklist".to_string(), Action::Deny, digest);
        // Imported later, so the program deny ranks first and answers.
        blocklist.created_at = deny_slack.created_at + chrono::Duration::seconds(1);
        let engine = engine_with(vec![deny_slack.clone(), blocklist.clone()]);
        let p = proc(slack);
        assert!(engine.denies_process_wide(&p));

        // Once the program deny is gone, the kernel must stop refusing:
        // the packet path asks about this flow instead, naming the rule it
        // could not decide, and a standing kernel DENY would refuse the
        // connect() before the queue ever saw it.
        engine.remove_rule(deny_slack.id);
        assert!(!engine.denies_process_wide(&p));
        assert!(matches!(
            engine.peek(&conn(443), &p),
            Decision::NeedsPrompt { undecided: Some(id), .. } if id == blocklist.id
        ));
    }

    #[test]
    fn an_older_digest_blocklist_does_not_switch_off_kernel_program_denies() {
        // The blocklist entry was imported first, so it ranks ahead of
        // `deny --exe slack` at equal specificity. The kernel writers never
        // have a digest, so it is undecidable for every process.
        let slack = "/usr/lib/slack/slack";
        let mut digest = RuleScope::any();
        digest.exe_sha256 = Some("bb".repeat(32));
        let blocklist = Rule::new("blocklist".to_string(), Action::Deny, digest);
        let mut deny_slack = exe_rule("deny-slack", slack, Action::Deny);
        deny_slack.created_at = blocklist.created_at + chrono::Duration::seconds(1);
        let p = proc(slack);
        let engine = engine_with(vec![blocklist.clone(), deny_slack.clone()]);
        assert_eq!(engine.inner.rules.read().rules[0].id, blocklist.id);
        assert!(engine.denies_process_wide(&p));
        // The packet path agrees.
        assert!(matches!(
            engine.peek(&conn(443), &p),
            Decision::Resolved(v) if v.source == VerdictSource::Rule(deny_slack.id)
        ));

        // The same holds under a generic Allow ranked above both.
        let engine = engine_with(vec![
            blocklist.clone(),
            allow_tcp_port_rule(443),
            deny_slack.clone(),
        ]);
        assert!(engine.denies_process_wide(&p));

        // A program Allow below the undecided refusal does not answer: if
        // the digest matched, the process is refused.
        let mut allow_slack = exe_rule("allow-slack", slack, Action::Allow);
        allow_slack.created_at = deny_slack.created_at;
        let engine = engine_with(vec![blocklist.clone(), allow_slack]);
        assert_eq!(engine.process_wide_action(&p), None);

        // Nothing below it: no answer.
        assert_eq!(engine_with(vec![blocklist]).process_wide_action(&p), None);
    }

    #[test]
    fn an_undecidable_allow_over_a_deny_installs_no_kernel_refusal() {
        // Whether the deny below fires depends on a digest the sweep does
        // not read, so the packet path owns the flow (it hashes the image,
        // or prompts when it cannot).
        let mut hashed_allow = RuleScope::any();
        hashed_allow.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        hashed_allow.exe_sha256 = Some("aa".repeat(32));
        let engine = engine_with(vec![
            Rule::new("pin".to_string(), Action::Allow, hashed_allow),
            exe_rule("deny", "/usr/bin/curl", Action::Deny),
        ]);
        let no_hash = proc("/usr/bin/curl");
        assert_eq!(engine.process_wide_action(&no_hash), None);
        assert!(!engine.denies_process_wide(&no_hash));
    }

    #[test]
    fn an_abstention_is_not_an_allow() {
        // The distinction the orphan sweep now turns on. A hash-scoped rule the
        // caller cannot decide returns None, and None must never be read as
        // "not denied" - doing so lifts a refusal nobody replaced.
        let mut hashed = RuleScope::any();
        hashed.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        hashed.exe_sha256 = Some("aa".repeat(32));
        let engine = engine_with(vec![Rule::new("h".to_string(), Action::Allow, hashed)]);

        let no_hash = Process {
            exe: PathBuf::from("/usr/bin/curl"),
            exe_confirmed: true,
            ..Process::unknown(1)
        };
        assert_eq!(engine.process_wide_action(&no_hash), None);
        assert_ne!(
            engine.process_wide_action(&no_hash),
            Some(Action::Allow),
            "an abstention must be distinguishable from an allow"
        );
    }

    /// The uid changes the answer, which is why the sweep must read the real
    /// one instead of evaluating a stripped-down process.
    #[test]
    fn the_uid_changes_what_process_wide_action_answers() {
        let mut allow = RuleScope::any();
        allow.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        allow.uid = Some(1000);
        let mut deny = RuleScope::any();
        deny.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        let engine = engine_with(vec![
            Rule::new("allow-user".to_string(), Action::Allow, allow),
            Rule::new("deny-rest".to_string(), Action::Deny, deny),
        ]);

        let with_uid = Process {
            exe: PathBuf::from("/usr/bin/curl"),
            exe_confirmed: true,
            uid: Some(1000),
            ..Process::unknown(1)
        };
        let without = Process {
            exe: PathBuf::from("/usr/bin/curl"),
            exe_confirmed: true,
            ..Process::unknown(1)
        };
        assert_eq!(engine.process_wide_action(&with_uid), Some(Action::Allow));
        assert_eq!(engine.process_wide_action(&without), None);
    }

    /// A rule that says anything about the flow must never become a
    /// process-wide answer.
    ///
    /// `deny --dst-port 443` means "this program may not reach 443", and an
    /// in-kernel verdict means "every `connect()` this program makes is
    /// refused". Conflating them would refuse everything the rule never
    /// named, so each predicate that makes a rule flow-scoped is checked on
    /// its own - a missing one would only show up as a rule type that quietly
    /// denies everything.
    #[test]
    fn a_flow_scoped_rule_never_yields_a_process_wide_action() {
        let exe = PathBuf::from("/usr/bin/curl");
        let proc = Process {
            exe: exe.clone(),
            exe_confirmed: true,
            ..Process::unknown(1)
        };

        // The unconstrained rule does answer - otherwise the cases below would
        // pass for the wrong reason.
        let mut open = RuleScope::any();
        open.exe_path = Some(exe.clone());
        let engine = engine_with(vec![Rule::new("open".to_string(), Action::Deny, open)]);
        assert_eq!(engine.process_wide_action(&proc), Some(Action::Deny));

        // Named, because clippy is right that the bare tuple is a mouthful -
        // and because the name says what the table is: one way each of making
        // a rule flow-scoped.
        type Constrain = fn(&mut RuleScope);
        let flow_scoped: &[(&str, Constrain)] = &[
            ("dst_host", |s| s.dst_host = Some("example.com".into())),
            ("dst_net", |s| {
                s.dst_net = Some("10.0.0.0/8".parse().unwrap())
            }),
            ("dst_port", |s| s.dst_port = Some(443)),
            ("protocol", |s| s.protocol = Some(cfc_core::Protocol::Tcp)),
            ("src_net", |s| {
                s.src_net = Some("10.0.0.0/8".parse().unwrap())
            }),
            ("src_port", |s| s.src_port = Some(1234)),
            ("direction=in", |s| {
                s.direction = Some(cfc_core::Direction::Inbound)
            }),
        ];

        for (what, constrain) in flow_scoped {
            let mut scope = RuleScope::any();
            scope.exe_path = Some(exe.clone());
            constrain(&mut scope);
            let engine = engine_with(vec![Rule::new(what.to_string(), Action::Deny, scope)]);
            assert_eq!(
                engine.process_wide_action(&proc),
                None,
                "a deny scoped by {what} must not refuse every connect() this process makes"
            );
        }
    }

    /// An expired rule must drop out of what gets compiled into the kernel.
    ///
    /// The kernel table is rebuilt on rule edits, and expiry is not one. The
    /// packet path already skips expired rules, so a stale entry would only
    /// overstate a denial - but it would keep overstating it after the daemon
    /// is gone, which is the state this whole layer exists to make trustworthy.
    #[test]
    fn an_expired_rule_is_not_compilable() {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        let mut rule = Rule::new("temporary".to_string(), Action::Deny, scope);
        rule.duration = cfc_core::Duration::Seconds(1);
        rule.created_at = chrono::Utc::now() - chrono::Duration::hours(2);

        let engine = engine_with(vec![rule]);
        let compilable = engine.compilable_exe_paths().expect("some are compilable");
        assert!(
            !compilable.contains(&PathBuf::from("/usr/bin/curl")),
            "an expired rule must not reach the kernel table"
        );
    }

    #[test]
    fn an_exe_a_uid_rule_could_touch_is_not_compilable() {
        // Missing uid must preserve the uncertainty of a preceding uid rule;
        // it cannot authorize a process-wide kernel decision.
        let mut allow = RuleScope::any();
        allow.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        allow.uid = Some(1000);
        let mut deny = RuleScope::any();
        deny.exe_path = Some(PathBuf::from("/usr/bin/curl"));

        let engine = engine_with(vec![
            Rule::new("allow-for-user".to_string(), Action::Allow, allow),
            Rule::new("deny-everyone".to_string(), Action::Deny, deny),
        ]);

        // The trap, reproduced exactly as `compile_rules` would hit it: the
        // synthetic process it asks about carries an exe and no uid.
        let uidless = Process {
            exe: PathBuf::from("/usr/bin/curl"),
            exe_confirmed: true,
            ..Process::unknown(0)
        };
        assert_eq!(
            engine.process_wide_action(&uidless),
            None,
            "with no uid, the preceding allow cannot be decided"
        );
        // ...so the exe must be excluded from the kernel table entirely.
        let compilable = engine.compilable_exe_paths().expect("some are compilable");
        assert!(
            !compilable.contains(&PathBuf::from("/usr/bin/curl")),
            "an exe a uid rule could touch must never reach the kernel table"
        );
    }

    /// A uid rule naming no executable can apply to anything, so nothing is
    /// safe to compile.
    #[test]
    fn a_uid_rule_with_no_exe_disables_the_whole_table() {
        let mut wide = RuleScope::any();
        wide.uid = Some(0);
        let mut deny = RuleScope::any();
        deny.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        let engine = engine_with(vec![
            Rule::new("root-allow".to_string(), Action::Allow, wide),
            Rule::new("deny-curl".to_string(), Action::Deny, deny),
        ]);
        assert!(engine.compilable_exe_paths().is_none());
    }

    /// Ordinary exe-only rules still compile, or the feature does nothing.
    #[test]
    fn plain_exe_rules_are_compilable() {
        let mut deny = RuleScope::any();
        deny.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        let engine = engine_with(vec![Rule::new("d".to_string(), Action::Deny, deny)]);
        let c = engine.compilable_exe_paths().expect("compilable");
        assert!(c.contains(&PathBuf::from("/usr/bin/curl")));
    }

    #[test]
    fn an_inbound_rule_does_not_switch_off_in_kernel_enforcement() {
        // The exact shape the shipped `inbound` bundle installs: a port and a
        // protocol, no executable. `matches_process` therefore says yes to
        // every process on the machine, and the rule sorts ahead of a plain
        // exe deny. Counting it as "constrains the destination" - which it
        // does, for the packet path - used to make this abstain, and one such
        // rule was enough to stop every in-kernel verdict being written.
        let mut inbound = RuleScope::any();
        inbound.direction = Some(cfc_core::Direction::Inbound);
        inbound.dst_port = Some(22);
        inbound.protocol = Some(cfc_core::Protocol::Tcp);

        let mut deny = RuleScope::any();
        deny.exe_path = Some(PathBuf::from("/usr/bin/curl"));

        let engine = engine_with(vec![
            Rule::new("inbound-ssh".to_string(), Action::Allow, inbound),
            Rule::new("deny-curl".to_string(), Action::Deny, deny),
        ]);

        assert_eq!(
            engine.process_wide_action(&proc("/usr/bin/curl")),
            Some(Action::Deny),
            "an inbound rule must be skipped by the connect hooks, not abstained on"
        );
    }

    /// An inbound rule names a uid, which outbound means "leave this program,
    /// or every program, to the packet path".
    #[test]
    fn an_inbound_rule_does_not_empty_the_kernel_table() {
        let curl = PathBuf::from("/usr/bin/curl");
        let mut program_in = RuleScope::any();
        program_in.direction = Some(cfc_core::Direction::Inbound);
        program_in.exe_path = Some(curl.clone());
        program_in.uid = Some(1000);
        program_in.src_net = Some(cfc_core::SrcNet::Local);
        let mut user_in = program_in.clone();
        user_in.exe_path = None;
        for inbound in [program_in, user_in] {
            let engine = engine_with(vec![
                exe_rule("deny-curl", "/usr/bin/curl", Action::Deny),
                Rule::new("in".to_string(), Action::Allow, inbound),
            ]);
            let compilable = engine.compilable_exe_paths().expect("compilable");
            assert_eq!(compilable, std::collections::BTreeSet::from([curl.clone()]));
        }
    }

    /// ...and skipping it must not turn an inbound rule into an outbound one.
    #[test]
    fn an_inbound_rule_is_never_precommitted_to_the_connect_hooks() {
        let mut inbound = RuleScope::any();
        inbound.direction = Some(cfc_core::Direction::Inbound);
        inbound.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        let engine = engine_with(vec![Rule::new(
            "inbound-deny".to_string(),
            Action::Deny,
            inbound,
        )]);
        assert_eq!(
            engine.process_wide_action(&proc("/usr/bin/curl")),
            None,
            "an inbound deny must never refuse an outbound connect()"
        );
    }

    #[test]
    fn an_unconditional_exe_rule_is_a_process_wide_answer() {
        let engine = engine_with(vec![exe_rule("deny-curl", "/usr/bin/curl", Action::Deny)]);
        assert_eq!(
            engine.process_wide_action(&proc("/usr/bin/curl")),
            Some(Action::Deny)
        );
        assert_eq!(engine.process_wide_action(&proc("/usr/bin/wget")), None);
    }

    #[test]
    fn process_wide_action_applies_the_program_deny_over_a_generic_allow() {
        // `lookup` lets the program Deny beat the higher-ranked generic Allow,
        // so the connect hooks may refuse X outright: the packet path would
        // refuse every flow of X too. Both must agree.
        let engine = engine_with(vec![
            exe_rule("deny-x", "/usr/bin/x", Action::Deny),
            allow_tcp_port_rule(443),
        ]);
        let x = proc("/usr/bin/x");
        assert_eq!(engine.process_wide_action(&x), Some(Action::Deny));
        assert!(engine.denies_process_wide(&x));
        assert!(matches!(
            engine.peek(&conn(443), &x),
            Decision::Resolved(v) if v.action == Action::Deny
        ));

        let y = proc("/usr/bin/y");
        assert_eq!(engine.process_wide_action(&y), None);
        assert!(!engine.denies_process_wide(&y));
    }

    #[test]
    fn a_generic_allow_above_a_generic_deny_keeps_process_wide_none() {
        // No rule names a program, so the override does not apply and the
        // old order stands: the generic Allow wins, and a lower destination-
        // free generic Deny is never reachable.
        let mut user = RuleScope::any();
        user.uid = Some(1000);
        let engine = engine_with(vec![
            allow_tcp_port_rule(443),
            Rule::new("deny-user", Action::Deny, user),
        ]);
        let p = proc("/usr/bin/curl");
        assert_eq!(engine.process_wide_action(&p), None);
        assert!(!engine.denies_process_wide(&p));
    }

    #[test]
    fn a_program_allow_under_a_generic_allow_is_no_process_wide_answer() {
        let engine = engine_with(vec![
            exe_rule("allow-x", "/usr/bin/x", Action::Allow),
            allow_tcp_port_rule(443),
        ]);
        let x = proc("/usr/bin/x");
        assert_eq!(engine.process_wide_action(&x), None);
        assert!(!engine.denies_process_wide(&x));
    }

    #[test]
    fn a_destination_scoped_rule_is_never_a_process_wide_answer() {
        // The rule matches this process, but only for port 443. Precomputing
        // its action would apply it to every destination.
        let engine = engine_with(vec![deny_port_rule(443)]);
        assert_eq!(engine.process_wide_action(&proc("/usr/bin/curl")), None);
    }

    #[test]
    fn a_higher_precedence_conditional_rule_blocks_the_answer() {
        // allow curl -> :443, deny curl everywhere. The deny is *not* the
        // process-wide answer: curl reaching 443 is allowed, and an in-kernel
        // deny would refuse it before the packet path could say so.
        let mut allow_443 = exe_rule("allow-curl-443", "/usr/bin/curl", Action::Allow);
        allow_443.scope.dst_port = Some(443);
        let engine = engine_with(vec![
            allow_443,
            exe_rule("deny-curl", "/usr/bin/curl", Action::Deny),
        ]);
        assert_eq!(engine.process_wide_action(&proc("/usr/bin/curl")), None);
    }

    #[test]
    fn a_conditional_refusal_above_a_program_deny_keeps_the_kernel_refusal() {
        // Found by the armed VM smoke test: a generic `reject udp 9999`
        // outranks `deny --exe pydenied` and switched its kernel refusal off,
        // though every flow of that program is refused either way.
        let mut reject_udp = Rule::new("reject-udp-9999", Action::Reject, RuleScope::any());
        reject_udp.scope.dst_port = Some(9999);
        reject_udp.scope.protocol = Some(cfc_core::Protocol::Udp);
        let engine = engine_with(vec![
            reject_udp.clone(),
            exe_rule("deny-curl", "/usr/bin/curl", Action::Deny),
        ]);
        assert_eq!(
            engine.process_wide_action(&proc("/usr/bin/curl")),
            Some(Action::Deny)
        );
        assert!(engine.denies_process_wide(&proc("/usr/bin/curl")));

        // Above an Allow it still answers nothing: the Allow opens the flows
        // the refusal does not cover.
        let engine = engine_with(vec![
            reject_udp,
            exe_rule("allow-curl", "/usr/bin/curl", Action::Allow),
        ]);
        assert_eq!(engine.process_wide_action(&proc("/usr/bin/curl")), None);
    }

    #[test]
    fn a_conditional_rule_for_another_process_does_not_block_the_answer() {
        // Same shape as above, but the conditional rule names a different
        // binary, so it can be ruled out without a destination.
        let mut allow_443 = exe_rule("allow-wget-443", "/usr/bin/wget", Action::Allow);
        allow_443.scope.dst_port = Some(443);
        let engine = engine_with(vec![
            allow_443,
            exe_rule("deny-curl", "/usr/bin/curl", Action::Deny),
        ]);
        assert_eq!(
            engine.process_wide_action(&proc("/usr/bin/curl")),
            Some(Action::Deny)
        );
    }

    #[test]
    fn an_unhashed_process_gets_no_answer_when_a_hash_rule_could_apply() {
        // The caller is the exec path, which does not hash binaries. Skipping
        // the hash-scoped allow and falling through to the deny below it would
        // install an in-kernel deny that the packet path - which does know the
        // hash - would never have applied.
        let mut allow_hash = exe_rule("allow-known-curl", "/usr/bin/curl", Action::Allow);
        allow_hash.scope.exe_sha256 = Some("abc123".to_string());
        let engine = engine_with(vec![
            allow_hash,
            exe_rule("deny-curl", "/usr/bin/curl", Action::Deny),
        ]);
        assert_eq!(engine.process_wide_action(&proc("/usr/bin/curl")), None);

        // With the hash known, the walk can proceed normally.
        let mut hashed = proc("/usr/bin/curl");
        hashed.sha256 = Some("abc123".to_string());
        assert_eq!(engine.process_wide_action(&hashed), Some(Action::Allow));
    }

    #[test]
    fn a_hash_rule_for_another_binary_does_not_block_the_answer() {
        let mut allow_hash = exe_rule("allow-known-wget", "/usr/bin/wget", Action::Allow);
        allow_hash.scope.exe_sha256 = Some("abc123".to_string());
        let engine = engine_with(vec![
            allow_hash,
            exe_rule("deny-curl", "/usr/bin/curl", Action::Deny),
        ]);
        assert_eq!(
            engine.process_wide_action(&proc("/usr/bin/curl")),
            Some(Action::Deny)
        );
    }

    #[test]
    fn a_disabled_or_expired_rule_is_not_a_process_wide_answer() {
        let mut disabled = exe_rule("deny-curl", "/usr/bin/curl", Action::Deny);
        disabled.enabled = false;
        assert_eq!(
            engine_with(vec![disabled]).process_wide_action(&proc("/usr/bin/curl")),
            None
        );

        let mut expired = exe_rule("deny-curl", "/usr/bin/curl", Action::Deny);
        expired.duration = cfc_core::Duration::Seconds(1);
        expired.created_at = chrono::Utc::now() - chrono::Duration::hours(1);
        assert_eq!(
            engine_with(vec![expired]).process_wide_action(&proc("/usr/bin/curl")),
            None
        );
    }

    #[test]
    fn no_rules_at_all_means_ask_the_packet_path() {
        // Never the default policy: `no_ui_action` is what the *prompt* path
        // falls back to after asking, and precommitting it here would refuse
        // every process on a Deny profile before a prompt could ever be shown.
        assert_eq!(
            engine_with(vec![]).process_wide_action(&proc("/usr/bin/curl")),
            None
        );
    }

    #[test]
    fn reject_rule_stays_reject() {
        // Deny and Reject both drop the packet, but only Reject injects a
        // RST/ICMP refusal in the worker. If the engine downgraded Reject
        // to Deny here, every persisted Reject rule would silently behave
        // as Deny and the injection would only ever fire for prompts.
        let mut scope = RuleScope::any();
        scope.dst_port = Some(443);
        let rule = Rule::new("reject-443", Action::Reject, scope);
        let rule_id = rule.id;
        let mut rs = RuleSet::default();
        rs.rules.push(rule);
        let engine = Engine::new(rs, shared(dp_allow()));

        match engine.evaluate(&conn(443), &proc("/usr/bin/curl")) {
            Decision::Resolved(v) => {
                assert_eq!(v.action, Action::Reject);
                assert_eq!(v.source, VerdictSource::Rule(rule_id));
            }
            _ => panic!("expected Resolved"),
        }
    }

    #[test]
    fn reject_default_policy_stays_reject() {
        let policy = DefaultPolicy {
            no_ui_action: Action::Reject,
            timeout_action: Action::Reject,
            inbound_action: Action::Deny,
            prompt_timeout_secs: 15,
            quiet_secs: 600,
        };
        let engine = Engine::new(RuleSet::default(), shared(policy));

        let fallback = engine.fallback_verdict();
        assert_eq!(fallback.action, Action::Reject);
        assert_eq!(fallback.source, VerdictSource::DefaultPolicy);
    }

    #[test]
    fn no_rules_returns_needs_prompt() {
        let engine = Engine::new(RuleSet::default(), shared(dp_allow()));
        match engine.evaluate(&conn(443), &proc("/usr/bin/curl")) {
            Decision::NeedsPrompt { fallback, .. } => {
                assert_eq!(fallback.action, Action::Allow);
            }
            _ => panic!("expected NeedsPrompt"),
        }
    }

    #[test]
    fn incomplete_identity_needs_a_prompt_naming_the_rule() {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        let rule = Rule::new("deny-curl", Action::Deny, scope);
        let id = rule.id;
        let engine = Engine::new(RuleSet { rules: vec![rule] }, shared(dp_allow()));
        match engine.evaluate(&conn(443), &Process::unknown(0)) {
            Decision::NeedsPrompt {
                fallback,
                undecided,
                may_refuse,
            } => {
                assert_eq!(undecided, Some(id));
                assert!(may_refuse);
                assert_eq!(fallback, Verdict::from_policy(Action::Allow));
            }
            _ => panic!("expected NeedsPrompt"),
        }
        assert!(matches!(
            engine.evaluate(&conn(443), &proc("/usr/bin/wget")),
            Decision::NeedsPrompt {
                undecided: None,
                ..
            }
        ));
    }

    #[test]
    fn legacy_hostname_policy_still_refuses() {
        let mut scope = RuleScope::any();
        scope.dst_host = Some("example.org".into());
        let engine = Engine::new(
            RuleSet {
                rules: vec![Rule::new("legacy", Action::Deny, scope)],
            },
            shared(dp_allow()),
        );
        match engine.evaluate(&conn(443), &proc("/usr/bin/curl")) {
            Decision::Resolved(v) => assert_eq!(v, Verdict::from_policy(Action::Deny)),
            _ => panic!("expected Resolved"),
        }
    }

    #[test]
    fn matching_allow_rule_resolves_to_allow() {
        let mut rs = RuleSet::default();
        rs.rules.push(allow_port_rule(443));
        let engine = Engine::new(rs, shared(dp_deny()));
        match engine.evaluate(&conn(443), &proc("/usr/bin/curl")) {
            Decision::Resolved(v) => {
                assert_eq!(v.action, Action::Allow);
                assert!(matches!(v.source, VerdictSource::Rule(_)));
            }
            _ => panic!("expected Resolved"),
        }
    }

    #[test]
    fn matching_deny_rule_resolves_to_deny() {
        let mut rs = RuleSet::default();
        rs.rules.push(deny_port_rule(443));
        let engine = Engine::new(rs, shared(dp_allow()));
        match engine.evaluate(&conn(443), &proc("/usr/bin/curl")) {
            Decision::Resolved(v) => assert_eq!(v.action, Action::Deny),
            _ => panic!("expected Resolved"),
        }
    }

    #[test]
    fn fallback_respects_default_policy_deny() {
        let engine = Engine::new(RuleSet::default(), shared(dp_deny()));
        match engine.evaluate(&conn(443), &proc("/usr/bin/curl")) {
            Decision::NeedsPrompt { fallback, .. } => {
                assert_eq!(fallback.action, Action::Deny);
            }
            _ => panic!("expected NeedsPrompt"),
        }
    }

    #[test]
    fn upsert_rule_takes_effect_immediately() {
        let engine = Engine::new(RuleSet::default(), shared(dp_allow()));
        // No rule -> NeedsPrompt.
        assert!(matches!(
            engine.evaluate(&conn(443), &proc("/usr/bin/curl")),
            Decision::NeedsPrompt { .. }
        ));

        engine.upsert_rule(allow_port_rule(443));

        assert!(matches!(
            engine.evaluate(&conn(443), &proc("/usr/bin/curl")),
            Decision::Resolved(_)
        ));
    }

    #[test]
    fn remove_rule_clears_match() {
        let rule = allow_port_rule(443);
        let id = rule.id;
        let mut rs = RuleSet::default();
        rs.rules.push(rule);
        let engine = Engine::new(rs, shared(dp_allow()));

        assert!(matches!(
            engine.evaluate(&conn(443), &proc("/usr/bin/curl")),
            Decision::Resolved(_)
        ));

        engine.remove_rule(id);
        assert!(matches!(
            engine.evaluate(&conn(443), &proc("/usr/bin/curl")),
            Decision::NeedsPrompt { .. }
        ));
    }

    #[test]
    fn conflicting_rules_resolve_deny_regardless_of_load_order() {
        // allow-443 and deny-443 have equal specificity; the deterministic
        // precedence order must pick deny no matter how storage handed the
        // rules to Engine::new.
        let allow = allow_port_rule(443);
        let deny = deny_port_rule(443);

        for rules in [
            vec![allow.clone(), deny.clone()],
            vec![deny.clone(), allow.clone()],
        ] {
            let engine = Engine::new(RuleSet { rules }, shared(dp_allow()));
            match engine.evaluate(&conn(443), &proc("/usr/bin/curl")) {
                Decision::Resolved(v) => assert_eq!(v.action, Action::Deny),
                _ => panic!("expected Resolved"),
            }
        }
    }

    #[test]
    fn policy_reload_changes_fallback_verdict() {
        // Simulates the SIGHUP path in main: the shared policy is swapped
        // in place and the engine's fallback follows without a rebuild.
        let policy = shared(dp_allow());
        let engine = Engine::new(RuleSet::default(), policy.clone());
        assert_eq!(engine.fallback_verdict().action, Action::Allow);

        *policy.write() = dp_deny();
        assert_eq!(engine.fallback_verdict().action, Action::Deny);
        match engine.evaluate(&conn(443), &proc("/usr/bin/curl")) {
            Decision::NeedsPrompt { fallback, .. } => {
                assert_eq!(fallback.action, Action::Deny);
            }
            _ => panic!("expected NeedsPrompt"),
        }
    }

    #[test]
    fn snapshot_clones_rules() {
        let mut rs = RuleSet::default();
        rs.rules.push(allow_port_rule(80));
        rs.rules.push(allow_port_rule(443));
        let engine = Engine::new(rs, shared(dp_allow()));

        let snap = engine.snapshot();
        assert_eq!(snap.rules.len(), 2);

        // Mutating the snapshot must not affect the engine.
        drop(snap);
        assert_eq!(engine.snapshot().rules.len(), 2);
    }

    #[test]
    fn batch_publication_cannot_double_pending_hits() {
        let original = allow_port_rule(80);
        let id = original.id;
        let engine = engine_with(vec![original]);
        engine.evaluate(&conn(80), &proc("/usr/bin/curl"));
        let mut batch = engine.snapshot().rules;
        batch.push(allow_port_rule(443));
        engine.replace_rules(batch);
        assert_eq!(
            engine
                .snapshot()
                .rules
                .iter()
                .find(|r| r.id == id)
                .unwrap()
                .hit_count,
            1
        );
        assert_eq!(engine.drain_hits().get(&id), Some(&1));
        assert_eq!(
            engine
                .snapshot()
                .rules
                .iter()
                .find(|r| r.id == id)
                .unwrap()
                .hit_count,
            1
        );
    }

    #[test]
    fn upsert_cannot_inflate_the_hit_count_of_an_existing_rule() {
        // Every client does a read-modify-write: it reads a rule (count =
        // persisted + unflushed delta), flips a field, sends it back. If
        // the daemon stored that echoed count, the delta would land twice
        // -- once now, once at the next flush.
        let rule = allow_port_rule(443);
        let id = rule.id;
        let mut rs = RuleSet::default();
        rs.rules.push(rule);
        let engine = Engine::new(rs, shared(dp_allow()));

        engine.evaluate(&conn(443), &proc("/usr/bin/curl"));
        engine.evaluate(&conn(443), &proc("/usr/bin/curl"));

        // What a client would read back, then echo in an upsert.
        let mut echoed = engine.snapshot().rules[0].clone();
        assert_eq!(echoed.hit_count, 2);
        echoed.enabled = false;
        let forged_created_at = echoed.created_at;

        engine.preserve_server_owned(&mut echoed);
        assert_eq!(
            echoed.hit_count, 0,
            "the delta is still pending, not stored"
        );
        assert_eq!(echoed.created_at, forged_created_at);
        engine.upsert_rule(echoed);

        // The toggle applied, and the two hits are still counted exactly once.
        let deltas = engine.drain_hits();
        assert_eq!(deltas.get(&id).copied().unwrap_or(0), 2);
        assert_eq!(engine.snapshot().rules[0].hit_count, 2);
        assert!(!engine.snapshot().rules[0].enabled);
    }

    #[test]
    fn a_rule_that_becomes_timed_gets_its_full_window() {
        // `deny --exe foo`, created three months ago, re-imported as "one
        // more day". The client echoes the old created_at, as every
        // read-modify-write client does.
        let mut old = exe_rule("deny-foo", "/usr/bin/foo", Action::Deny);
        old.created_at = chrono::Utc::now() - chrono::Duration::days(90);
        let engine = engine_with(vec![old.clone()]);
        let mut timed = old.clone();
        timed.duration = cfc_core::Duration::Seconds(86_400);

        // The ApplyRules path: preserve, then publish the batch.
        engine.preserve_server_owned(&mut timed);
        engine.replace_rules(vec![timed.clone()]);
        let now = chrono::Utc::now().timestamp_millis();
        let stored = engine.snapshot().rules[0].clone();
        assert_eq!(
            stored.created_at, timed.created_at,
            "memory matches what was stored"
        );
        assert!(now - stored.created_at.timestamp_millis() < 60_000);
        assert!(!stored.is_expired(now));
        assert!(matches!(
            engine.peek(&conn(443), &proc("/usr/bin/foo")),
            Decision::Resolved(v) if v.action == Action::Deny
        ));

        // A new lifetime on a timed rule also starts now.
        let mut shorter = stored.clone();
        shorter.created_at = old.created_at;
        shorter.duration = cfc_core::Duration::Seconds(3_600);
        engine.preserve_server_owned(&mut shorter);
        assert!(!shorter.is_expired(chrono::Utc::now().timestamp_millis()));

        // An edit that keeps the lifetime does not extend it.
        let mut echoed = stored.clone();
        echoed.enabled = false;
        echoed.created_at = chrono::Utc::now();
        engine.preserve_server_owned(&mut echoed);
        assert_eq!(echoed.created_at, stored.created_at);
    }

    #[test]
    fn preserve_server_owned_leaves_an_unknown_rule_alone() {
        let engine = Engine::new(RuleSet::default(), shared(dp_allow()));
        let mut fresh = allow_port_rule(80);
        let before = fresh.clone();
        engine.preserve_server_owned(&mut fresh);
        assert_eq!(fresh.created_at, before.created_at);
        assert_eq!(fresh.hit_count, before.hit_count);
    }

    #[test]
    fn draining_hits_does_not_reset_the_reported_count() {
        // The periodic flush drains deltas into sqlite. If draining did not
        // also fold them into the in-memory rules, ListRules would drop
        // back to the startup count every 30 seconds.
        let mut rs = RuleSet::default();
        rs.rules.push(allow_port_rule(443));
        let engine = Engine::new(rs, shared(dp_allow()));

        engine.evaluate(&conn(443), &proc("/usr/bin/curl"));
        engine.evaluate(&conn(443), &proc("/usr/bin/curl"));
        assert_eq!(engine.snapshot().rules[0].hit_count, 2);

        let deltas = engine.drain_hits();
        assert_eq!(deltas.values().sum::<u64>(), 2, "deltas go to storage");
        assert_eq!(
            engine.snapshot().rules[0].hit_count,
            2,
            "and stay visible after the flush"
        );

        engine.evaluate(&conn(443), &proc("/usr/bin/curl"));
        assert_eq!(engine.snapshot().rules[0].hit_count, 3);
        // A second drain must not re-report what storage already merged.
        assert_eq!(engine.drain_hits().values().sum::<u64>(), 1);
    }
}
