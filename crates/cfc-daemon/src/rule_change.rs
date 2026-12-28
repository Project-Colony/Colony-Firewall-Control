//! The one way to change a rule: the store, the engine and, for an inbound
//! rule, the kernel, in the order that never leaves a port open that the
//! change closes.
//!
//! The kernel lets some ports in by itself when the daemon cannot answer (see
//! [`crate::inbound`]). A change that closes one of them goes to the file the
//! next boot loads and to the kernel first, then to the store, then to the
//! kernel again. When the file cannot be written or the kernel refuses, the
//! change is refused. Every other change is stored first, and the writer
//! follows the engine by itself.

use crate::decision::Engine;
use crate::inbound::writer::{changes_inbound, wait, Closing};
use crate::reachable::port_rule_name;
use crate::storage::RuleStore;
use anyhow::Context as _;
use cfc_core::{Action, Direction, Rule, SrcNet};
use uuid::Uuid;

/// One change of the rules.
#[derive(Debug, Clone)]
pub enum Change {
    /// Adds these rules, or replaces those with the same ids. Enabling and
    /// disabling a rule is this too.
    Upsert(Vec<Rule>),
    /// The same, and the rules with the ids `deleted` go: what an answer does
    /// to the earlier ones about the same thing. All of it or nothing.
    Settle {
        stored: Vec<Rule>,
        deleted: Vec<Uuid>,
    },
    /// These rules are all there is.
    Replace(Vec<Rule>),
    Delete(Uuid),
    /// Drops the `--for` rules whose time is over. They match nothing any
    /// more, so this closes nothing.
    Expire,
}

/// What a change did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Changed {
    /// How many stored rules went away.
    pub removed: usize,
    /// Something true about it for the user who asked; may be empty.
    pub note: String,
}

/// The error of a change that no rule shows, and that is not undone in full.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct HalfUndone(String);

/// An error of [`apply`], for the user who asked for the change.
pub fn refusal(error: &anyhow::Error) -> String {
    let what = if error.is::<HalfUndone>() {
        "no rule was changed"
    } else {
        "nothing was changed"
    };
    format!("{what}: {error:#}")
}

/// Applies `change` to the store and to the engine. Every rule in it must have
/// passed [`Engine::preserve_server_owned`].
///
/// The caller holds [`Engine::lock_mutations`] and is on a blocking thread of
/// the runtime: a change that closes a port waits for nft, five seconds at
/// most. An error means that no rule changed.
pub fn apply(engine: &Engine, store: &RuleStore, change: Change) -> anyhow::Result<Changed> {
    let before = engine.snapshot().rules;
    let with = |stored: &[Rule], deleted: &[Uuid]| -> Vec<Rule> {
        let kept = |rule: &&Rule| {
            !deleted.contains(&rule.id) && !stored.iter().any(|new| new.id == rule.id)
        };
        before.iter().filter(kept).chain(stored).cloned().collect()
    };
    let after = match &change {
        Change::Upsert(stored) => with(stored, &[]),
        Change::Settle { stored, deleted } => with(stored, deleted),
        Change::Replace(rules) => rules.clone(),
        Change::Delete(id) => with(&[], &[*id]),
        Change::Expire => return expire(engine, store),
    };
    // Dropped at the end, after the engine has the new rules or once the
    // store has refused them: both times the kernel then gets the text for
    // the rules of the engine.
    let closing = match engine.inbound_writer() {
        Some(writer) if changes_inbound(&before, &after) => {
            writer.close(after.clone()).map_err(anyhow::Error::msg)?
        }
        _ => None,
    };
    let stored = match &change {
        Change::Upsert(rules) => store.apply_rules(rules, false),
        Change::Settle { stored, deleted } => {
            store.change_rules(stored, deleted).map(|()| deleted.len())
        }
        Change::Replace(rules) => store.apply_rules(rules, true),
        Change::Delete(id) => store.delete(*id).map(usize::from),
        Change::Expire => unreachable!("returned above"),
    };
    let removed = match stored.context("storage") {
        Ok(removed) => removed,
        Err(error) => {
            return Err(match closing.map_or(Ok(()), Closing::undo) {
                Ok(()) => error,
                Err(left) => HalfUndone(format!("{error:#}; {left}")).into(),
            });
        }
    };
    // A row that the engine did not load can be deleted, and a rule without a
    // row stays loaded.
    if !matches!(change, Change::Delete(_)) || removed > 0 {
        engine.replace_rules(after);
    }
    let mut note = String::new();
    let stored = match &change {
        Change::Upsert(rules) | Change::Replace(rules) => rules.as_slice(),
        Change::Settle { stored, .. } => stored,
        Change::Delete(_) | Change::Expire => &[],
    };
    if stored.iter().any(refuses_a_program_of_root) && arrives_on_the_first_queue(engine) {
        note.push_str(
            "incoming connections are not matched with programs at the moment, so a refusal that \
             names a program of root blocks nothing",
        );
    }
    Ok(Changed { removed, note })
}

/// Whether `new`, an inbound rule the daemon writes for the user, takes the
/// place of `earlier`: both are about the same program of the same user, as a
/// whole, or both are about the same port and `earlier` has the name of `new`
/// or of a button's rule for that port. A rule for one of the ports of the
/// program, for one network or for another port says something else and stays,
/// also when somebody has made it from a button's and kept the name.
pub(crate) fn is_replaced_by(earlier: &Rule, new: &Rule) -> bool {
    let (scope, wanted) = (&earlier.scope, &new.scope);
    let is_as_wide = scope.direction == Some(Direction::Inbound)
        && scope.dst_port == wanted.dst_port
        && scope.protocol == wanted.protocol
        && scope.src_port.is_none()
        && !matches!(scope.src_net, Some(SrcNet::Net(_)));
    if wanted.names_program() {
        is_as_wide
            && scope.uid.is_some()
            && scope.uid == wanted.uid
            && scope.exe_path == wanted.exe_path
    } else {
        let button = wanted.protocol.zip(wanted.dst_port).map(port_rule_name);
        let named = [Some(&new.name), button.as_ref()].contains(&Some(&earlier.name));
        is_as_wide && named && !scope.names_owner()
    }
}

/// Whether the change from `before` to `after` can only let more connections in:
/// every enabled inbound Allow is still there as it was, and no refusal is new.
pub(crate) fn only_opens(before: &[Rule], after: &[Rule]) -> bool {
    let counts = |rule: &&Rule| rule.enabled && rule.scope.direction == Some(Direction::Inbound);
    let is_in = |rules: &[Rule], rule: &Rule| {
        let same = |other: &Rule| {
            (other.id, other.enabled, other.action) == (rule.id, true, rule.action)
                && (other.duration, &other.scope) == (rule.duration, &rule.scope)
        };
        rules.iter().any(same)
    };
    let mut allows = before
        .iter()
        .filter(counts)
        .filter(|r| r.action == Action::Allow);
    let mut refusals = after
        .iter()
        .filter(counts)
        .filter(|r| r.action != Action::Allow);
    allows.all(|rule| is_in(after, rule)) && refusals.all(|rule| is_in(before, rule))
}

fn refuses_a_program_of_root(rule: &Rule) -> bool {
    let scope = &rule.scope;
    rule.enabled
        && rule.action != Action::Allow
        && scope.direction == Some(Direction::Inbound)
        && scope.names_program()
        && scope.uid == Some(0)
}

/// Whether the kernel sends new inbound connections to the first queue, where
/// nobody searches for the program behind a port and such a refusal is left
/// out: it would close the port of sshd. Asks nft, and goes by the last look
/// when that does not answer: the other changes of the rules wait behind this.
fn arrives_on_the_first_queue(engine: &Engine) -> bool {
    const PATIENCE: std::time::Duration = std::time::Duration::from_secs(2);
    let Some(writer) = engine.inbound_writer() else {
        return false;
    };
    let report = wait(writer.look(), PATIENCE).flatten();
    let report = report.or_else(|| writer.last_report());
    report.is_some_and(|report| report.on_first_queue)
}

fn expire(engine: &Engine, store: &RuleStore) -> anyhow::Result<Changed> {
    let now_ms = chrono::Utc::now().timestamp_millis();
    // The engine first: a failed purge must not leave the kernel refusing for
    // a rule whose time is over.
    engine.notify_rules_expired();
    Ok(Changed {
        removed: store.purge_expired(now_ms)?,
        note: String::new(),
    })
}
