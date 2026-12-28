//! Rule and event persistence via SQLite.
//!
//! Schema versioning: `PRAGMA user_version` tracks the schema version.
//! Version 0 means "fresh database" or "pre-versioning database" (the old
//! layout that only had the `rules` table); both are upgraded to version 1
//! by [`migrate`]. All DDL uses `IF NOT EXISTS`, so the fresh path and the
//! pre-versioning upgrade path are the same statements.

use anyhow::Context;
use cfc_core::{Duration as RuleDuration, Rule, RuleSet};
use parking_lot::Mutex;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Highest schema version this build understands.
const SCHEMA_VERSION: i64 = 1;

#[derive(Clone)]
pub struct RuleStore {
    conn: Arc<Mutex<Connection>>,
    /// Number of rule rows skipped by the most recent `snapshot()` because
    /// their JSON failed to deserialize. Rows are preserved on disk.
    skipped: Arc<AtomicUsize>,
    /// Hit increments a failed [`RuleStore::merge_hit_counts`] still owes to
    /// disk. Taken before `conn` when both are held.
    unmerged_hits: Arc<Mutex<std::collections::HashMap<uuid::Uuid, u64>>>,
}

/// One row of the `events` table: a persisted verdict/audit record.
///
/// `id` is assigned by the database; it is ignored by [`RuleStore::insert_events`]
/// and populated by [`RuleStore::query_events`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EventRow {
    pub id: i64,
    pub ts_unix_ms: i64,
    pub proto: Option<String>,
    pub src_ip: Option<String>,
    pub src_port: Option<u16>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<u16>,
    pub dst_host: Option<String>,
    pub exe: Option<String>,
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    pub action: String,
    pub source: String,
    pub rule_id: Option<String>,
    /// `crate::convert::direction_db_str`. `None` in a row written before 0.12.
    pub direction: Option<String>,
}

/// Optional filters for [`RuleStore::query_events`]. All fields are ANDed.
#[derive(Debug, Clone, Default)]
pub struct EventFilter {
    /// Keep events whose `exe` contains this substring.
    pub exe_contains: Option<String>,
    /// Keep events with exactly this `action`.
    pub action: Option<String>,
    /// Keep events with `ts_unix_ms >= since_ts_unix_ms`.
    pub since_ts_unix_ms: Option<i64>,
    /// Keep events of processes owned by this uid.
    pub uid: Option<u32>,
}

/// What the `enabled` column of a rule holds. This daemon never reads it: the
/// JSON says whether the rule is enabled. Its one reader is the lockout guard
/// of 0.11, which runs on this file after a downgrade and takes an enabled
/// inbound Allow as proof that SSH stays reachable. So the column says 0 for
/// the rules 0.11 drops: an inbound one that names a program or a uid, and one
/// whose source is a word.
fn enabled_for_0_11(rule: &Rule) -> bool {
    let scope = &rule.scope;
    let inbound = scope.direction == Some(cfc_core::Direction::Inbound);
    let word = matches!(
        scope.src_net,
        Some(cfc_core::SrcNet::Local | cfc_core::SrcNet::Any)
    );
    rule.enabled && !word && !(inbound && scope.names_owner())
}

/// Drops an unsupported legacy protocol only from restrictive rules.
/// Legacy Allows keep their predicate and are quarantined for explicit review.
///
/// Before the protocol conversion was made to fail closed, a client sending an
/// unspecified protocol with `has_protocol = true` produced `Other(0)`. No
/// client could ever create one deliberately - the CLI offers only tcp/udp/icmp
/// and the wire has no field to carry a protocol *number* - so every such
/// predicate on disk is that artefact.
///
/// Left alone it does two things, both bad: it counts toward `specificity()`
/// while matching almost nothing, and - since the conversion now rejects it -
/// it makes the rule **uneditable**, because every client edit is a
/// read-modify-write that would send the value straight back and be refused.
/// Restrictive rules can be broadened conservatively; Allows require explicit
/// review because removing a predicate would grant more access.
///
/// Returns whether anything changed.
fn heal_legacy_protocol(rule: &mut Rule) -> bool {
    if rule.action != cfc_core::Action::Allow
        && matches!(rule.scope.protocol, Some(cfc_core::Protocol::Other(_)))
    {
        rule.scope.protocol = None;
        return true;
    }
    false
}

/// Corrects, in memory, stored predicates a current client could not have
/// written, where the correction keeps what the rule meant or only widens a
/// refusal. Returns what changed, for the log.
///
/// * The legacy `other` protocol, see [`heal_legacy_protocol`].
/// * A digest in upper case or padded with spaces. 0.2.x stored digests
///   verbatim, and the matcher compares exact lowercase hex, so such a
///   `deny --sha256` listed, ranked first and never fired.
/// * `parent_exe` on a Deny or Reject that names a program (`exe_path` or
///   `exe_sha256`). The matcher has never evaluated it, so the rule refused
///   that program whatever the parent was. Quarantining it instead let the
///   program through. A refusal that names no program keeps the predicate
///   and stays quarantined: without it, `deny parent_exe=X uid=1000` would
///   refuse every flow of uid 1000.
fn heal_stored_rule(rule: &mut Rule) -> Vec<&'static str> {
    let mut healed = Vec::new();
    if heal_legacy_protocol(rule) {
        healed.push("dropped the unsupported `other` protocol");
    }
    if let Some(stored) = &rule.scope.exe_sha256 {
        if let Ok(canonical) = cfc_core::rule::canonical_exe_sha256(stored) {
            if canonical != *stored {
                rule.scope.exe_sha256 = Some(canonical);
                healed.push("rewrote exe_sha256 as lowercase hex");
            }
        }
    }
    if rule.action != cfc_core::Action::Allow
        && rule.scope.names_program()
        && rule.scope.parent_exe.take().is_some()
    {
        healed.push("dropped parent_exe, which is never evaluated");
    }
    healed
}

/// Fields of a stored rule, top level and `scope`, that this build does not
/// know and that are set (not null). `json` is the row `rule` was parsed
/// from; serde ignores unknown fields, and this build serializes every
/// field it knows.
fn unknown_fields(json: &str, rule: &Rule) -> Vec<String> {
    let (Ok(stored), Ok(known)) = (
        serde_json::from_str::<serde_json::Value>(json),
        serde_json::to_value(rule),
    ) else {
        return Vec::new();
    };
    let extra = |stored: &serde_json::Value, known: &serde_json::Value, prefix: &str| {
        stored
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, v)| !v.is_null() && known.get(k.as_str()).is_none())
            .map(|(k, _)| format!("{prefix}{k}"))
            .collect::<Vec<_>>()
    };
    let mut fields = extra(&stored, &known, "");
    fields.extend(extra(&stored["scope"], &known["scope"], "scope."));
    fields
}

/// Why a stored rule must not be applied, or `None` when it may be.
///
/// The API validation gates, except legacy hostname rules: those remain
/// conservative uncertainty guards without changing their stored scope.
/// The database is one more door into the engine, because the
/// database is one more door into the engine: rows written by an older build
/// (before a given gate existed), by a hand edit, or through a path that
/// missed a gate deserialize here with none of the wire checks re-run. This
/// used to name two shapes explicitly - unscoped and placeholder-exe - so
/// every gate added later (parent_exe, inbound scoping) silently did not
/// apply at load: a stored `parent_exe` rule, which the matcher never
/// evaluates, loaded live and matched every process while outranking rules
/// that are genuinely narrower. Reusing the boundary's own list is what stops
/// the two from drifting a second time.
///
/// A rule caught here is quarantined, not deleted: the row is the operator's,
/// and `cfc rules list` is not where a firewall should silently lose things.
/// It is also not loaded disabled-but-present - a quarantined row is kept
/// out of the engine altogether - so "not applied, named in the log,
/// preserved on disk" is the whole contract. Applying it is the bug, and most of these
/// shapes cannot even be edited away: every client edit is a
/// read-modify-write that sends the refused scope straight back to a daemon
/// that now rejects it.
///
/// Quarantining a Deny or Reject removes a refusal, yet the gates apply to
/// every action. Loaded, the shapes they catch refuse nothing (an
/// executable path or digest no process can have), refuse every connection
/// (an unscoped rule; the kernel layer would hold that for every process), or
/// refuse more than written and cannot be edited through the API (a
/// `parent_exe` refusal that names no program, an inbound destination
/// scope, an inbound program refusal without a uid, which holds up the rules
/// of every other program). The one refusal kept is the program-scoped
/// `parent_exe` one, which [`heal_stored_rule`] corrects; run it first.
fn quarantine_reason(rule: &Rule) -> Option<String> {
    // A legacy hostname never authorizes a flow. Retain its complete scope
    // and original priority as uncertainty instead of removing its guard.
    if rule.scope.dst_host.is_some() {
        return None;
    }
    let allow = rule.action == cfc_core::Action::Allow;
    if allow && matches!(rule.scope.protocol, Some(cfc_core::Protocol::Other(_))) {
        return Some(
            "legacy Allow has an unsupported protocol; rewriting it requires explicit review"
                .into(),
        );
    }
    // What is left after healing cannot be any digest the daemon computes.
    if let Some(Err(reason)) = rule
        .scope
        .exe_sha256
        .as_deref()
        .map(cfc_core::rule::canonical_exe_sha256)
    {
        return Some(reason);
    }
    crate::convert::reject_unscoped(&rule.scope)
        .and_then(|()| rule.scope.reject_unmatchable_exe())
        .and_then(|()| rule.scope.reject_unmatchable_parent())
        .and_then(|()| rule.scope.reject_inbound_destination_scope())
        .and_then(|()| rule.reject_invalid_inbound())
        .err()
}

/// Journalling mode, chosen by measurement rather than by reputation.
///
/// Timed on the owner's machine (btrfs, NVMe), inserting the event writer's
/// real batch of 256 rows into a copy of the real database, 40 commits each:
///
/// ```text
/// delete + FULL   (sqlite's default)   6.89 ms median, 8.18 p90
/// wal    + FULL                        2.77 ms median, 3.05 p90
/// wal    + NORMAL                      0.56 ms median, 0.81 p90
/// ```
///
/// WAL with `synchronous = FULL` is taken: two and a half times faster than
/// what was running, and it gives up nothing. A committed transaction is still
/// on the platter when the call returns.
///
/// NORMAL is twelve times faster and is *not* taken, on purpose. In WAL mode
/// it cannot corrupt the database, but it can lose the last transactions to a
/// power cut - and one of the things in this database is rules. "I blocked
/// that program, the power went out, and it is allowed again" is not a
/// trade this program gets to make on the user's behalf for 2 ms.
///
/// Production storage requires WAL and FULL before the datapath can start.
/// Only the test-only in-memory store may keep its memory journal.
///
/// The daemon has the database for itself (`locking_mode = EXCLUSIVE`), and
/// SQLite then keeps the index of the WAL in its own memory. Otherwise it is in
/// `rules.db-shm`, which every connection maps. btrfs gives a mapped page new
/// room each time it is written, and when the disk is full the write ends the
/// process with SIGBUS. Whoever wants the rules besides asks the daemon, as the
/// guard of the inbound rules does.
fn tune(conn: &Connection, durable: bool) -> anyhow::Result<()> {
    if durable {
        conn.busy_timeout(std::time::Duration::from_secs(1))?;
        conn.pragma_update(None, "locking_mode", "EXCLUSIVE")
            .context("asking sqlite for the database alone")?;
    }
    // `query_row`, not `execute`: journal_mode returns the mode it settled on,
    // and rusqlite treats a row-returning statement passed to `execute` as an
    // error - which would turn a successful tuning into a logged failure.
    let wal = || -> anyhow::Result<String> {
        conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
            .context("requiring sqlite WAL journal")
    };
    let mode = match wal() {
        // An sqlite3 shell somebody left open. No daemon is worse.
        Err(e) if durable && is_locked(&e) => {
            conn.pragma_update(None, "locking_mode", "NORMAL")?;
            let mode = wal()?;
            tracing::warn!(
                "another program has the rule database open; on a full btrfs disk the daemon \
                 can crash until it is restarted without that program"
            );
            mode
        }
        mode => mode?,
    };
    if durable && !mode.eq_ignore_ascii_case("wal") {
        anyhow::bail!("durable storage requires WAL; sqlite selected {mode}");
    }
    conn.pragma_update(None, "synchronous", "FULL")
        .context("requiring sqlite synchronous=FULL")?;
    let synchronous: i64 = conn.query_row("PRAGMA synchronous", [], |r| r.get(0))?;
    anyhow::ensure!(
        synchronous == 2,
        "durable storage requires synchronous=FULL"
    );
    conn.busy_timeout(std::time::Duration::from_millis(250))?;
    Ok(())
}

/// Whether the database could not be read because somebody has it locked.
pub(crate) fn is_locked(error: &anyhow::Error) -> bool {
    use rusqlite::ErrorCode::{DatabaseBusy, DatabaseLocked};
    let code = error.downcast_ref::<rusqlite::Error>();
    let code = code.and_then(rusqlite::Error::sqlite_error_code);
    matches!(code, Some(DatabaseBusy | DatabaseLocked))
}

impl RuleStore {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        anyhow::ensure!(
            path != Path::new(":memory:"),
            "durable storage requires a database file"
        );
        // Explicit modes: a daemon started by hand inherits the shell's umask,
        // and SQLite creates the database as 0666 minus that umask, with the
        // -wal and -shm files copying the database's mode. The rules and other
        // users' command lines in it are root's alone. The packaged unit's
        // UMask=0077 gives the same result.
        if let Some(parent) = path.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .ok();
        }
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("creating {}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting {}", path.display()))?;
        let conn = Connection::open(path).context("opening sqlite")?;
        let store = Self::from_conn(conn, true)?;

        // "Until restart" and "once" rules must not survive a daemon restart;
        // open() runs at daemon start, so purging here implements that
        // honestly. Expired timed rules are swept here too, and by the flush
        // task while the daemon runs.
        let transient = store.purge_transient().context("purging transient rules")?;
        let now_ms = chrono::Utc::now().timestamp_millis();
        let expired = store
            .purge_expired(now_ms)
            .context("purging expired rules")?;
        if transient + expired > 0 {
            tracing::info!(
                transient,
                expired,
                "purged transient/expired rules at startup"
            );
        }
        Ok(store)
    }

    fn from_conn(conn: Connection, durable: bool) -> anyhow::Result<Self> {
        tune(&conn, durable)?;
        migrate(&conn)?;
        Ok(Self::over(conn))
    }

    fn over(conn: Connection) -> Self {
        Self {
            conn: Arc::new(Mutex::new(conn)),
            skipped: Arc::new(AtomicUsize::new(0)),
            unmerged_hits: Arc::default(),
        }
    }

    /// The rules in the database at `path`, for a program that is not the
    /// daemon: the guard of the inbound rules runs before the daemon and
    /// beside it. Neither makes the file nor changes it, so an older one stays
    /// as it is; the rules that [`add_event_direction`] would switch off are
    /// left out. Gives up when somebody has the database locked, as a daemon
    /// that runs does.
    pub fn read_rules(path: &Path) -> anyhow::Result<RuleSet> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags).context("opening sqlite")?;
        conn.busy_timeout(std::time::Duration::from_millis(250))?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        anyhow::ensure!(
            version <= SCHEMA_VERSION,
            "database schema version {version} is newer than this program supports"
        );
        let is_older = !has_event_direction(&conn)?;
        let mut rules = Self::over(conn).snapshot()?;
        rules.rules.retain(|rule| {
            let scope = &rule.scope;
            let inbound = scope.direction == Some(cfc_core::Direction::Inbound);
            !(is_older && inbound && scope.names_owner())
        });
        rules.sort_deterministic();
        Ok(rules)
    }

    pub fn snapshot(&self) -> anyhow::Result<RuleSet> {
        let conn = self.conn.lock();
        // Disabled rules load too: every engine lookup skips them, and the
        // engine keeps them after a runtime disable, so a restart must not
        // hide a paused rule from `cfc rules list` and from re-enabling.
        //
        // Deterministic load order. `created_at` lives inside the JSON blob
        // (the table has no timestamp column), so order by `id`: stable
        // across restarts, and the in-memory sort handles priority ordering.
        let mut stmt = conn.prepare("SELECT id, data FROM rules ORDER BY id ASC")?;
        let rows = stmt.query_map([], |row| {
            let id: String = row.get(0)?;
            let json: String = row.get(1)?;
            Ok((id, json))
        })?;
        let mut rules = Vec::new();
        let mut skipped_ids = Vec::new();
        let mut healed_ids = Vec::new();
        let mut quarantined = 0usize;
        for r in rows {
            let (id, json) = r?;
            match serde_json::from_str::<Rule>(&json) {
                Ok(mut rule) => {
                    // Heal before gating: the healed shape is what the
                    // operator meant, and dropping the inert predicate can
                    // itself leave the scope empty - which the gate below
                    // must then see.
                    let healed = if rule.scope.dst_host.is_none() {
                        heal_stored_rule(&mut rule)
                    } else {
                        Vec::new()
                    };
                    if let Some(mut reason) = quarantine_reason(&rule) {
                        if !healed.is_empty() {
                            // The row on disk still carries what was corrected.
                            reason = format!(
                                "after load-time corrections ({}): {reason}",
                                healed.join("; ")
                            );
                        }
                        // One warning per rule, naming it and saying why, in
                        // the gate's own words. A quarantine with no log line
                        // is indistinguishable from the rule silently
                        // vanishing.
                        tracing::warn!(
                            rule_id = %id,
                            rule_name = %rule.name,
                            %reason,
                            "stored rule fails the API boundary's gates and is \
                             not applied; the row is preserved - delete it with \
                             `cfc rules remove {id}`, or rewrite it"
                        );
                        quarantined += 1;
                        continue;
                    }
                    // Parsing dropped these, and a newer build adds fields to
                    // narrow rules. A refusal without one only refuses more;
                    // a legacy hostname rule never grants.
                    let unknown = unknown_fields(&json, &rule);
                    if !unknown.is_empty() {
                        if rule.action == cfc_core::Action::Allow && rule.scope.dst_host.is_none() {
                            tracing::warn!(
                                rule_id = %id,
                                rule_name = %rule.name,
                                fields = ?unknown,
                                "stored Allow carries fields this build does not \
                                 know and is not applied: without them it could \
                                 admit more than it says. The row is preserved; \
                                 a build that knows those fields applies it, or \
                                 delete it with `cfc rules remove {id}`"
                            );
                            quarantined += 1;
                            continue;
                        }
                        tracing::warn!(
                            rule_id = %id,
                            rule_name = %rule.name,
                            fields = ?unknown,
                            "stored rule carries fields this build does not \
                             know; it is applied without them"
                        );
                    }
                    if !healed.is_empty() {
                        tracing::warn!(
                            rule_id = %id,
                            rule_name = %rule.name,
                            changes = ?healed,
                            "stored rule corrected in memory at load"
                        );
                        healed_ids.push(id.clone());
                    }
                    if rule.enabled && rule.scope.dst_host.is_some() {
                        // Its refusals are recorded as the default policy,
                        // not as this rule, so without this line nothing
                        // points at the rule behind them.
                        tracing::warn!(
                            rule_id = %id,
                            rule_name = %rule.name,
                            "legacy hostname rule: flows its other predicates \
                             match are refused and logged as the default \
                             policy; it cannot be disabled, so replace it with \
                             an executable or numeric scope, or delete it with \
                             `cfc rules remove {id}`"
                        );
                    }
                    rules.push(rule);
                }
                Err(e) => {
                    tracing::error!(rule_id = %id, "rule failed to deserialize, skipping (row preserved): {e}");
                    skipped_ids.push(id);
                }
            }
        }
        if quarantined > 0 {
            tracing::warn!(
                count = quarantined,
                "{quarantined} stored rule(s) were quarantined at load; see the \
                 warnings above for each rule and reason"
            );
        }
        if !skipped_ids.is_empty() {
            tracing::error!(
                count = skipped_ids.len(),
                ids = ?skipped_ids,
                "{} rule(s) could not be loaded; rows are preserved on disk",
                skipped_ids.len()
            );
        }
        if !healed_ids.is_empty() {
            tracing::warn!(
                count = healed_ids.len(),
                ids = ?healed_ids,
                "{} rule(s) written by an older build were corrected in memory; \
                 see the warnings above. Re-save them to write the correction \
                 to disk.",
                healed_ids.len()
            );
        }
        self.skipped
            .store(skipped_ids.len() + quarantined, Ordering::Relaxed);
        Ok(RuleSet { rules })
    }

    /// Number of rule rows the most recent [`snapshot`](Self::snapshot) call
    /// did not load: their JSON failed to deserialize, or they were
    /// quarantined. Such rows are never deleted; this count lets callers
    /// surface the problem (e.g. in `status`) instead of losing data
    /// silently.
    pub fn skipped_rules(&self) -> usize {
        self.skipped.load(Ordering::Relaxed)
    }

    /// Stores one rule. Everything but a test changes rules through
    /// [`crate::rule_change`].
    #[cfg(test)]
    pub fn upsert(&self, rule: &Rule) -> anyhow::Result<()> {
        put_rules(&self.conn.lock(), std::slice::from_ref(rule))?;
        self.settle_owed_hits([&rule.id]);
        Ok(())
    }

    /// Apply an import in one SQLite transaction; failure restores the old set.
    pub fn apply_rules(&self, rules: &[Rule], replace: bool) -> anyhow::Result<usize> {
        let conn = self.conn.lock();
        let tx = conn.unchecked_transaction()?;
        let removed = if replace {
            let existing = {
                let mut statement = tx.prepare("SELECT id FROM rules")?;
                let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
                rows.collect::<Result<std::collections::HashSet<_>, _>>()?
            };
            let incoming: std::collections::HashSet<_> =
                rules.iter().map(|rule| rule.id.to_string()).collect();
            let removed = existing.difference(&incoming).count();
            tx.execute("DELETE FROM rules", [])?;
            removed
        } else {
            0
        };
        put_rules(&tx, rules)?;
        tx.commit()?;
        drop(conn);
        self.settle_owed_hits(rules.iter().map(|rule| &rule.id));
        Ok(removed)
    }

    /// Stores `rules`, new or not, and deletes those with the ids `gone`, in
    /// one transaction: a failure leaves every rule as it was.
    pub fn change_rules(&self, rules: &[Rule], gone: &[uuid::Uuid]) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        let tx = conn.unchecked_transaction()?;
        for id in gone {
            tx.execute(
                "DELETE FROM rules WHERE id = ?1",
                rusqlite::params![id.to_string()],
            )?;
        }
        put_rules(&tx, rules)?;
        tx.commit()?;
        drop(conn);
        self.settle_owed_hits(rules.iter().map(|rule| &rule.id));
        Ok(())
    }

    pub fn delete(&self, id: uuid::Uuid) -> anyhow::Result<bool> {
        let conn = self.conn.lock();
        let n = conn.execute(
            "DELETE FROM rules WHERE id = ?1",
            rusqlite::params![id.to_string()],
        )?;
        Ok(n > 0)
    }

    /// Deletes rules whose duration is `UntilRestart` or `Once`. Called at
    /// [`open`](Self::open), i.e. at daemon start, which is what makes
    /// "until restart" mean what it says. Returns the number deleted.
    pub fn purge_transient(&self) -> anyhow::Result<usize> {
        self.purge_where(|rule| {
            matches!(
                rule.duration,
                RuleDuration::Once | RuleDuration::UntilRestart
            )
        })
    }

    /// Deletes `Seconds(n)` rules whose lifetime has elapsed as of
    /// `now_unix_ms`. Called at open and by the flush task. Returns the
    /// number deleted.
    pub fn purge_expired(&self, now_unix_ms: i64) -> anyhow::Result<usize> {
        self.purge_where(|rule| rule.is_expired(now_unix_ms))
    }

    /// Deletes every rule matching `pred` in one transaction. Rows whose JSON
    /// fails to parse are left untouched (same policy as `snapshot()`).
    /// Duration lives inside the JSON blob, so each row is parsed in Rust
    /// rather than relying on sqlite's JSON1 extension.
    fn purge_where(&self, pred: impl Fn(&Rule) -> bool) -> anyhow::Result<usize> {
        let conn = self.conn.lock();
        let tx = conn.unchecked_transaction()?;
        let doomed: Vec<String> = {
            let mut stmt = tx.prepare("SELECT id, data FROM rules")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut ids = Vec::new();
            for r in rows {
                let (id, json) = r?;
                if let Ok(rule) = serde_json::from_str::<Rule>(&json) {
                    if pred(&rule) {
                        ids.push(id);
                    }
                }
            }
            ids
        };
        for id in &doomed {
            tx.execute("DELETE FROM rules WHERE id = ?1", rusqlite::params![id])?;
        }
        tx.commit()?;
        Ok(doomed.len())
    }

    /// Merges per-rule hit increments into the persisted JSON `data` blob.
    /// Skips rules that have been deleted since the increment was recorded.
    ///
    /// On error the transaction rolls back and every increment is kept for
    /// the next call. The engine folded them into its counts when it handed
    /// them over, so dropping them would leave sqlite behind until restart
    /// made the loss visible.
    pub fn merge_hit_counts(
        &self,
        increments: &std::collections::HashMap<uuid::Uuid, u64>,
    ) -> anyhow::Result<()> {
        let mut owed = self.unmerged_hits.lock();
        for (id, extra) in increments {
            let n = owed.entry(*id).or_insert(0);
            *n = n.saturating_add(*extra);
        }
        if owed.is_empty() {
            return Ok(());
        }
        let conn = self.conn.lock();
        let tx = conn.unchecked_transaction()?;
        // `prepare_cached`, not `prepare`: this compiled a fresh statement per
        // changed rule, inside the transaction, every 30 s. Same SQL every
        // time, so the cache turns N compilations into one.
        for (id, extra) in owed.iter() {
            let id_str = id.to_string();
            let mut stmt = tx.prepare_cached("SELECT data FROM rules WHERE id = ?1")?;
            // Only "no such row" means the rule was deleted.
            let row: Option<String> = stmt
                .query_row(rusqlite::params![&id_str], |row| row.get(0))
                .optional()?;
            let Some(json) = row else { continue };
            // Only `hit_count` is touched. A round trip through `Rule` would
            // drop every field a newer build wrote, and with it a predicate.
            let mut data: serde_json::Value = match serde_json::from_str(&json) {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("skipping hit merge for {id}: bad JSON: {e}");
                    continue;
                }
            };
            let Some(fields) = data.as_object_mut() else {
                tracing::warn!("skipping hit merge for {id}: stored rule is not an object");
                continue;
            };
            let count = fields
                .get("hit_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
                .saturating_add(*extra);
            fields.insert("hit_count".into(), count.into());
            let new_json = serde_json::to_string(&data)?;
            tx.prepare_cached("UPDATE rules SET data = ?2 WHERE id = ?1")?
                .execute(rusqlite::params![id_str, new_json])?;
        }
        tx.commit()?;
        owed.clear();
        Ok(())
    }

    /// A rule row was just written with the engine's count, which already
    /// includes any increment still owed to it.
    fn settle_owed_hits<'a>(&self, ids: impl IntoIterator<Item = &'a uuid::Uuid>) {
        let mut owed = self.unmerged_hits.lock();
        for id in ids {
            owed.remove(id);
        }
    }

    /// Inserts a batch of verdict events in a single transaction.
    /// `EventRow::id` is ignored; the database assigns ids.
    pub fn insert_events(&self, batch: &[EventRow]) -> anyhow::Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let conn = self.conn.lock();
        let tx = conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO events(ts_unix_ms, proto, src_ip, src_port, dst_ip, dst_port, \
                 dst_host, exe, pid, uid, action, source, rule_id, direction) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?;
            for e in batch {
                stmt.execute(rusqlite::params![
                    e.ts_unix_ms,
                    e.proto,
                    e.src_ip,
                    e.src_port,
                    e.dst_ip,
                    e.dst_port,
                    e.dst_host,
                    e.exe,
                    e.pid,
                    e.uid,
                    e.action,
                    e.source,
                    e.rule_id,
                    e.direction,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns events newest-first, applying `filter`, then `limit`/`offset`.
    pub fn query_events(
        &self,
        limit: u32,
        offset: u32,
        filter: EventFilter,
    ) -> anyhow::Result<Vec<EventRow>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached(&events_query(filter.action.is_some()))?;
        let rows = stmt.query_map(
            rusqlite::params![
                filter.exe_contains,
                filter.action,
                filter.since_ts_unix_ms.unwrap_or(i64::MIN),
                limit,
                offset,
                filter.uid,
            ],
            |row| {
                Ok(EventRow {
                    id: row.get(0)?,
                    ts_unix_ms: row.get(1)?,
                    proto: row.get(2)?,
                    src_ip: row.get(3)?,
                    src_port: row.get(4)?,
                    dst_ip: row.get(5)?,
                    dst_port: row.get(6)?,
                    dst_host: row.get(7)?,
                    exe: row.get(8)?,
                    pid: row.get(9)?,
                    uid: row.get(10)?,
                    action: row.get(11)?,
                    source: row.get(12)?,
                    rule_id: row.get(13)?,
                    direction: row.get(14)?,
                })
            },
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Deletes the oldest events beyond `max_rows`, keeping the newest. First
    /// those about incoming connections beyond a quarter of it: other machines
    /// choose how many of them there are, and a scan at the recording budget
    /// would otherwise replace the whole log in 83 minutes. Refused ones get
    /// half of that quarter, or somebody who got in could have the row about
    /// it pushed out within 21 minutes by knocking on another port. Returns
    /// the number deleted.
    pub fn prune_events(&self, max_rows: u32) -> anyhow::Result<usize> {
        let conn = self.conn.lock();
        let tx = conn.unchecked_transaction()?;
        let inbound = crate::convert::direction_db_str(cfc_core::Direction::Inbound);
        let allowed = crate::convert::action_db_str(cfc_core::Action::Allow);
        let refused = tx.execute(
            "DELETE FROM events WHERE id IN ( \
                 SELECT id FROM events WHERE direction = ?2 AND action <> ?3 \
                 ORDER BY ts_unix_ms DESC, id DESC LIMIT -1 OFFSET ?1 \
             )",
            rusqlite::params![max_rows / 8, inbound, allowed],
        )?;
        let incoming = tx.execute(
            "DELETE FROM events WHERE id IN ( \
                 SELECT id FROM events WHERE direction = ?2 \
                 ORDER BY ts_unix_ms DESC, id DESC LIMIT -1 OFFSET ?1 \
             )",
            rusqlite::params![max_rows / 4, inbound],
        )?;
        let oldest = tx.execute(
            "DELETE FROM events WHERE id IN ( \
                 SELECT id FROM events ORDER BY ts_unix_ms DESC, id DESC \
                 LIMIT -1 OFFSET ?1 \
             )",
            rusqlite::params![max_rows],
        )?;
        tx.commit()?;
        Ok(refused + incoming + oldest)
    }
}

/// Writes `rules` into their rows, new or not. An error part of the way leaves
/// the first ones written, so several need a transaction.
fn put_rules(conn: &Connection, rules: &[Rule]) -> anyhow::Result<()> {
    for rule in rules {
        rule.scope
            .reject_hostname_policy()
            .map_err(anyhow::Error::msg)?;
        let json = serde_json::to_string(rule)?;
        conn.execute(
            "INSERT INTO rules(id, enabled, data) VALUES(?1, ?2, ?3) \
             ON CONFLICT(id) DO UPDATE SET enabled = excluded.enabled, data = excluded.data",
            rusqlite::params![rule.id.to_string(), enabled_for_0_11(rule), json],
        )?;
    }
    Ok(())
}

/// The `query_events` statement, with or without an action filter.
///
/// The action and time bounds are written so sqlite can seek on an index:
/// an `?2 IS NULL OR action = ?2` term cannot use one, so the two shapes are
/// two statements. A substring of `exe` still walks every row the other
/// bounds leave.
fn events_query(by_action: bool) -> String {
    let action = if by_action {
        "action = ?2"
    } else {
        "?2 IS NULL"
    };
    format!(
        "SELECT id, ts_unix_ms, proto, src_ip, src_port, dst_ip, dst_port, dst_host, \
         exe, pid, uid, action, source, rule_id, direction \
         FROM events \
         WHERE (?1 IS NULL OR instr(exe, ?1) > 0) \
           AND {action} \
           AND ts_unix_ms >= ?3 \
           AND (?6 IS NULL OR uid = ?6) \
         ORDER BY ts_unix_ms DESC, id DESC \
         LIMIT ?4 OFFSET ?5"
    )
}

/// Brings the database up to [`SCHEMA_VERSION`], one version at a time, so
/// future migrations slot in as new match arms.
fn migrate(conn: &Connection) -> anyhow::Result<()> {
    loop {
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .context("reading user_version")?;
        match version {
            // Fresh database, or a pre-versioning one that already has the
            // `rules` table: the v1 DDL is all IF NOT EXISTS, so both are
            // handled by the same statements.
            0 => {
                conn.execute_batch(SCHEMA_V1).context("applying schema v1")?;
                conn.pragma_update(None, "user_version", 1)
                    .context("setting user_version=1")?;
            }
            // Re-run on every open: the DDL is idempotent, and an index
            // added to it later reaches databases created before it without
            // a version bump that would lock older daemons out.
            SCHEMA_VERSION => {
                conn.execute_batch(SCHEMA_V1).context("applying schema v1")?;
                return add_event_direction(conn).context("adding the direction column");
            }
            v => anyhow::bail!(
                "database schema version {v} is newer than this daemon supports (max {SCHEMA_VERSION})"
            ),
        }
    }
}

/// Whether [`add_event_direction`] has been here.
fn has_event_direction(conn: &Connection) -> anyhow::Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('events') WHERE name = 'direction')",
        [],
        |row| row.get(0),
    )?)
}

/// Adds the `direction` column of the event log, and switches off the inbound
/// rules that name a program or a uid, once: in the same transaction.
///
/// No version before 0.12 applied such a rule. 0.2.x stored them all the same,
/// every later one set them aside at load, and some would come alive now. So
/// they are disabled, and their owner decides. The column tells that it was
/// done; from then on the rows belong to 0.12. A legacy hostname rule stays as
/// it is: those were always loaded, and only ever refuse.
///
/// Not a schema version: 0.11 names the columns it writes, so it still works
/// on this file, and a higher version would stop it from starting. The column
/// is not in [`SCHEMA_V1`] either, or a file too old to have an event log
/// would skip the second half.
fn add_event_direction(conn: &Connection) -> anyhow::Result<()> {
    let tx = conn.unchecked_transaction()?;
    if has_event_direction(&tx)? {
        return Ok(());
    }
    tx.execute("ALTER TABLE events ADD COLUMN direction TEXT", [])?;
    let rows: Vec<(String, String)> = tx
        .prepare("SELECT id, data FROM rules")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (id, json) in rows {
        // As in `merge_hit_counts`: a round trip through `Rule` would drop
        // the fields it does not know.
        let Ok(mut rule) = serde_json::from_str::<serde_json::Value>(&json) else {
            continue;
        };
        let scope = &rule["scope"];
        let names_owner = ["exe_path", "exe_sha256", "uid"]
            .iter()
            .any(|field| !scope[field].is_null());
        if scope["direction"] != "Inbound"
            || !names_owner
            || !scope["dst_host"].is_null()
            || rule["enabled"] == false
        {
            continue;
        }
        rule["enabled"] = false.into();
        tx.execute(
            "UPDATE rules SET enabled = 0, data = ?2 WHERE id = ?1",
            rusqlite::params![id, rule.to_string()],
        )?;
        tracing::warn!(
            rule_id = %id,
            rule_name = %rule["name"],
            "disabled a stored inbound rule that names a program or a user: no \
             version so far applied it, and this one would. If it is still \
             wanted, delete it with `cfc rules remove {id}` and write it \
             again; a rule for a program needs --uid, and to allow, --src-net"
        );
    }
    tx.commit()?;
    Ok(())
}

const SCHEMA_V1: &str = r#"
CREATE TABLE IF NOT EXISTS rules (
    id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1,
    data TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rules_enabled ON rules(enabled);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_unix_ms INTEGER NOT NULL,
    proto TEXT,
    src_ip TEXT,
    src_port INTEGER,
    dst_ip TEXT,
    dst_port INTEGER,
    dst_host TEXT,
    exe TEXT,
    pid INTEGER,
    uid INTEGER,
    action TEXT NOT NULL,
    source TEXT NOT NULL,
    rule_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts_unix_ms);

CREATE INDEX IF NOT EXISTS idx_events_action_ts ON events(action, ts_unix_ms);
"#;

#[cfg(test)]
impl RuleStore {
    /// Test-only: in-memory store. Runs migrations but not the startup purges,
    /// so tests control purge timing explicitly.
    pub fn open_in_memory() -> anyhow::Result<Self> {
        let conn = Connection::open_in_memory().context("opening sqlite :memory:")?;
        Self::from_conn(conn, false)
    }

    fn user_version(&self) -> i64 {
        self.conn
            .lock()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap()
    }
}

#[cfg(test)]
pub(crate) mod tests {

    #[test]
    fn production_storage_requires_a_file_and_bounded_sqlite_contention() {
        assert!(RuleStore::open(Path::new(":memory:")).is_err());
        let dir = tempfile::tempdir().unwrap();
        let store = RuleStore::open(&dir.path().join("audit.db")).unwrap();
        let timeout: i64 = store
            .conn
            .lock()
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert!(timeout > 0 && timeout <= 500, "busy timeout = {timeout}");
    }

    #[test]
    fn store_files_are_private_whatever_the_umask() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let path = state.join("rules.db");
        drop(RuleStore::open(&path).unwrap());
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&state), 0o700);
        assert_eq!(mode(&path), 0o600);

        // A database left world-writable by an earlier run is tightened too.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        drop(RuleStore::open(&path).unwrap());
        assert_eq!(mode(&path), 0o600);
    }

    /// A store whose database somebody else had open before it, and that one.
    pub(crate) fn beside_a_shell(path: &Path) -> (RuleStore, Connection) {
        drop(RuleStore::open(path).unwrap());
        let shell = Connection::open(path).unwrap();
        let version = shell.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0));
        assert_eq!(version.unwrap(), SCHEMA_VERSION);
        (RuleStore::open(path).unwrap(), shell)
    }

    /// The index of the WAL in a file that is mapped ended the daemon with
    /// SIGBUS on a full btrfs, at the next write to the database.
    #[test]
    fn the_index_of_the_wal_is_in_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.db");
        let store = RuleStore::open(&path).unwrap();
        store.upsert(&sample_rule("one")).unwrap();
        let exists = |ending: &str| dir.path().join(format!("rules.db{ending}")).exists();
        assert!(exists("-wal") && !exists("-shm"));
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        assert!(!maps.contains(dir.path().to_str().unwrap()), "{maps}");
        // Nobody else gets at it, and is told so soon.
        let started = std::time::Instant::now();
        assert!(is_locked(&RuleStore::read_rules(&path).unwrap_err()));
        assert!(is_locked(&RuleStore::open(&path).map(drop).unwrap_err()));
        assert!(started.elapsed() < std::time::Duration::from_secs(4));
        drop(store);
        assert_eq!(RuleStore::read_rules(&path).unwrap().rules.len(), 1);
    }

    /// `sqlite3 rules.db` in a forgotten terminal must not keep the network
    /// down.
    #[test]
    fn a_shell_that_has_the_database_open_does_not_keep_the_daemon_out() {
        let dir = tempfile::tempdir().unwrap();
        let (store, shell) = beside_a_shell(&dir.path().join("rules.db"));
        store.upsert(&sample_rule("one")).unwrap();
        let rules = shell.query_row("SELECT COUNT(*) FROM rules", [], |row| row.get::<_, i64>(0));
        assert_eq!(rules.unwrap(), 1);
    }

    #[test]
    fn event_commit_bounds_contention_from_another_sqlite_writer() {
        let dir = tempfile::tempdir().unwrap();
        let (store, writer) = beside_a_shell(&dir.path().join("audit.db"));
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let started = std::time::Instant::now();
        let result = store.insert_events(&[sample_event(1, "test", "Reject")]);
        writer.execute_batch("ROLLBACK").unwrap();
        assert!(result.is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        store
            .insert_events(&[sample_event(2, "test", "Deny")])
            .unwrap();
        assert_eq!(
            store
                .query_events(10, 0, EventFilter::default())
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn hostname_writes_are_refused_but_legacy_rows_remain_loaded() {
        let store = RuleStore::open_in_memory().unwrap();
        let mut named = sample_rule("legacy-name");
        named.scope.dst_host = Some("example.org".into());
        named.action = Action::Deny;
        assert!(store.upsert(&named).is_err());
        let existing = sample_rule("numeric-control");
        store.upsert(&existing).unwrap();
        assert!(store.apply_rules(&[named.clone()], true).is_err());
        assert_eq!(store.snapshot().unwrap().rules, vec![existing.clone()]);

        store
            .conn
            .lock()
            .execute(
                "INSERT INTO rules(id, enabled, data) VALUES(?1, 1, ?2)",
                rusqlite::params![named.id.to_string(), serde_json::to_string(&named).unwrap()],
            )
            .unwrap();
        let snapshot = store.snapshot().unwrap();
        assert!(snapshot.rules.contains(&named));
        let stored: String = store
            .conn
            .lock()
            .query_row(
                "SELECT data FROM rules WHERE id = ?1",
                [named.id.to_string()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(serde_json::from_str::<Rule>(&stored).unwrap(), named);
    }

    /// The pragmas are what make the event writer 2.5x cheaper; a silent
    /// revert to sqlite's defaults would cost that back with nothing failing.
    #[test]
    fn the_store_opens_in_wal_with_full_durability() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuleStore::open(&dir.path().join("rules.db")).unwrap();
        let conn = store.conn.lock();

        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");

        // 2 == FULL. NORMAL (1) is faster and can lose a just-written rule to
        // a power cut, which is why it is not what this opens with.
        let sync: i64 = conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sync, 2, "durability was traded away for speed");
    }

    #[test]
    fn a_rule_scoped_to_the_unknown_placeholder_is_not_applied() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuleStore::open(&dir.path().join("rules.db")).unwrap();

        // The exact shape found on a live machine: no predicate except an exe
        // that is really the "could not identify" placeholder.
        let mut scope = cfc_core::RuleScope::any();
        scope.exe_path = Some(std::path::PathBuf::from(cfc_core::UNKNOWN_EXE));
        let bad = Rule::new("user prompt 111".to_string(), Action::Allow, scope);
        store.upsert(&bad).unwrap();

        let mut ok_scope = cfc_core::RuleScope::any();
        ok_scope.exe_path = Some(std::path::PathBuf::from("/usr/bin/curl"));
        store
            .upsert(&Rule::new("curl".to_string(), Action::Allow, ok_scope))
            .unwrap();

        // Reopen: this is the load path a daemon restart takes.
        drop(store);
        let reopened = RuleStore::open(&dir.path().join("rules.db")).unwrap();
        let names: Vec<String> = reopened
            .snapshot()
            .unwrap()
            .rules
            .iter()
            .map(|r| r.name.clone())
            .collect();
        assert!(
            !names.contains(&"user prompt 111".to_string()),
            "a placeholder-scoped rule must not be applied: {names:?}"
        );
        assert!(names.contains(&"curl".to_string()), "{names:?}");
    }

    #[test]
    fn a_stored_rule_that_constrains_nothing_is_not_applied() {
        // Older builds accepted these. Loaded, such a rule matches every process
        // and every destination *and* cannot be disabled, because disabling is a
        // read-modify-write that sends the empty scope back to a daemon that now
        // refuses it - so the one remedy an operator would reach for is the one
        // that stops working.
        let unscoped = Rule::new(
            "everything",
            cfc_core::Action::Allow,
            cfc_core::RuleScope::any(),
        );
        assert!(super::quarantine_reason(&unscoped)
            .expect("an unscoped rule must be quarantined")
            .contains("constrains nothing"));

        let scoped = Rule::new(
            "curl",
            cfc_core::Action::Allow,
            cfc_core::RuleScope {
                exe_path: Some("/usr/bin/curl".into()),
                ..cfc_core::RuleScope::any()
            },
        );
        assert_eq!(super::quarantine_reason(&scoped), None);

        // `/0` adds no specificity since 0.8.0 but is still a scope: a rule
        // stored with only `--dst-net 0.0.0.0/0` keeps loading.
        let slash_zero = Rule::new(
            "every ipv4 destination",
            cfc_core::Action::Deny,
            cfc_core::RuleScope {
                dst_net: Some("0.0.0.0/0".parse().unwrap()),
                ..cfc_core::RuleScope::any()
            },
        );
        assert_eq!(super::quarantine_reason(&slash_zero), None);
    }

    #[test]
    fn a_stored_parent_exe_rule_is_quarantined_not_applied() {
        // The trap the load path missed while the boundary already refused it:
        // `matches_process` never evaluates parent_exe, so a stored rule
        // scoped only on it matches EVERY process - and its counted predicate
        // sorts it ahead of genuinely narrower rules. A Deny of this shape is
        // "take the network down"; an Allow is "switch the firewall off". Such
        // rows exist in the wild: the proto API and `cfc rules import` both
        // accepted the field before the gate, and the SubmitVerdict persist
        // path accepted it for longer still.
        let dir = tempfile::tempdir().unwrap();
        let store = RuleStore::open(&dir.path().join("rules.db")).unwrap();

        let mut scope = cfc_core::RuleScope::any();
        scope.parent_exe = Some(std::path::PathBuf::from("/usr/bin/bash"));
        store
            .upsert(&Rule::new("deny-bash-children", Action::Deny, scope))
            .unwrap();
        store
            .upsert(&Rule::new(
                "curl",
                Action::Allow,
                cfc_core::RuleScope {
                    exe_path: Some("/usr/bin/curl".into()),
                    ..cfc_core::RuleScope::any()
                },
            ))
            .unwrap();

        // Reopen: the load path a daemon restart takes.
        drop(store);
        let reopened = RuleStore::open(&dir.path().join("rules.db")).unwrap();
        let names: Vec<String> = reopened
            .snapshot()
            .unwrap()
            .rules
            .iter()
            .map(|r| r.name.clone())
            .collect();
        assert!(
            !names.contains(&"deny-bash-children".to_string()),
            "a parent_exe rule matches every process and must not load: {names:?}"
        );
        assert!(names.contains(&"curl".to_string()), "{names:?}");
        assert_eq!(reopened.skipped_rules(), 1, "status must report it");

        // Quarantined, never deleted: the row is the operator's.
        let rows: i64 = reopened
            .conn
            .lock()
            .query_row("SELECT COUNT(*) FROM rules", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 2, "quarantine must preserve the row on disk");
    }

    #[test]
    fn a_stored_parent_exe_deny_keeps_refusing_its_program() {
        // Under every matcher this refused nc whatever launched it.
        // Quarantining it let nc through the generic Allow below.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.db");
        let store = RuleStore::open(&path).unwrap();
        let mut deny_scope = RuleScope::any();
        deny_scope.exe_path = Some("/usr/bin/nc".into());
        deny_scope.parent_exe = Some("/usr/bin/bash".into());
        let deny = Rule::new("deny-nc-from-bash", Action::Deny, deny_scope.clone());
        store.upsert(&deny).unwrap();
        let mut https = RuleScope::any();
        https.dst_port = Some(443);
        store
            .upsert(&Rule::new("https", Action::Allow, https))
            .unwrap();
        // The same shape as an Allow would open more than it says.
        store
            .upsert(&Rule::new("allow-nc-from-bash", Action::Allow, deny_scope))
            .unwrap();

        drop(store);
        let reopened = RuleStore::open(&path).unwrap();
        let mut set = reopened.snapshot().unwrap();
        assert_eq!(reopened.skipped_rules(), 1, "only the Allow is quarantined");
        let loaded = set.rules.iter().find(|r| r.id == deny.id).unwrap();
        assert_eq!(loaded.scope.parent_exe, None);
        assert_eq!(loaded.scope.exe_path, Some("/usr/bin/nc".into()));

        set.sort_deterministic();
        let nc = cfc_core::Process {
            exe: "/usr/bin/nc".into(),
            exe_confirmed: true,
            uid: Some(1000),
            ..cfc_core::Process::unknown(7)
        };
        let conn = cfc_core::Connection::new(
            cfc_core::Protocol::Tcp,
            cfc_core::Direction::Outbound,
            "192.168.1.10".parse().unwrap(),
            40000,
            "203.0.113.9".parse().unwrap(),
            443,
        );
        let now = chrono::Utc::now().timestamp_millis();
        assert_eq!(
            set.lookup(&conn, &nc, now).rule().map(|r| r.id),
            Some(deny.id)
        );
    }

    #[test]
    fn a_parent_exe_refusal_that_names_no_program_stays_quarantined() {
        // Without the predicate this refuses every flow of uid 1000, and
        // outranks `allow --exe` rules of the same specificity.
        let store = RuleStore::open_in_memory().unwrap();
        let mut scope = RuleScope::any();
        scope.parent_exe = Some("/usr/bin/bash".into());
        scope.uid = Some(1000);
        let mut healed = Rule::new("deny-bash-children", Action::Deny, scope);
        assert!(super::heal_stored_rule(&mut healed).is_empty());
        assert!(super::quarantine_reason(&healed)
            .unwrap()
            .contains("parent_exe"));
        store.upsert(&healed).unwrap();
        assert!(store.snapshot().unwrap().rules.is_empty());
        assert_eq!(store.skipped_rules(), 1);
    }

    #[test]
    fn an_inbound_destination_scope_is_quarantined_for_every_action() {
        // Inbound, dst_net is this host: on a host inside the /24 this
        // "deny from my LAN" refuses port 22 from everywhere. The API also
        // refuses the shape, so a loaded copy could not be edited or
        // toggled.
        let mut scope = RuleScope::any();
        scope.direction = Some(cfc_core::Direction::Inbound);
        scope.dst_net = Some("192.168.1.0/24".parse().unwrap());
        scope.dst_port = Some(22);
        for action in [Action::Allow, Action::Deny, Action::Reject] {
            assert!(
                super::quarantine_reason(&Rule::new("in", action, scope.clone()))
                    .unwrap()
                    .contains("dst_net")
            );
        }
    }

    #[test]
    fn fields_from_a_newer_build_fail_closed_and_survive_the_hit_merge() {
        // A downgrade: rows written by a build that knows a predicate this
        // one does not. Parsing drops it, which widens the rule.
        let store = RuleStore::open_in_memory().unwrap();
        let write_raw = |rule: &Rule, extra: serde_json::Value| {
            let mut data = serde_json::to_value(rule).unwrap();
            data["scope"]["dst_port_range"] = extra;
            store
                .conn
                .lock()
                .execute(
                    "INSERT INTO rules(id, enabled, data) VALUES(?1, 1, ?2)",
                    rusqlite::params![rule.id.to_string(), data.to_string()],
                )
                .unwrap();
        };
        let allow = sample_rule("app");
        write_raw(&allow, serde_json::json!("8000-8100"));
        let mut deny = sample_rule("tool");
        deny.action = Action::Deny;
        write_raw(&deny, serde_json::json!("8000-8100"));
        // Set to null, the newer build's "no predicate": nothing to lose.
        let unset = sample_rule("other");
        write_raw(&unset, serde_json::Value::Null);

        let loaded: Vec<_> = store
            .snapshot()
            .unwrap()
            .rules
            .iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(store.skipped_rules(), 1);
        assert!(
            !loaded.contains(&allow.id),
            "the Allow would admit every port"
        );
        assert!(loaded.contains(&deny.id) && loaded.contains(&unset.id));

        // The hit merge rewrites the row; it must not erase the field.
        store
            .merge_hit_counts(&[(deny.id, 3)].into_iter().collect())
            .unwrap();
        let json: String = store
            .conn
            .lock()
            .query_row(
                "SELECT data FROM rules WHERE id = ?1",
                rusqlite::params![deny.id.to_string()],
                |r| r.get(0),
            )
            .unwrap();
        let data: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(data["scope"]["dst_port_range"], "8000-8100");
        assert_eq!(data["hit_count"], 3);
    }

    #[test]
    fn hit_counts_persist_and_a_failed_merge_is_retried_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.db");
        let (store, writer) = beside_a_shell(&path);
        let rule = sample_rule("counted");
        let gone = sample_rule("deleted");
        store.upsert(&rule).unwrap();
        let hits = |n: u64| [(rule.id, n), (gone.id, 1)].into_iter().collect();
        let stored_count = || RuleStore::read_rules(&path).unwrap().rules[0].hit_count;

        // A deleted rule is skipped, not an error.
        store.merge_hit_counts(&hits(2)).unwrap();
        store.merge_hit_counts(&hits(3)).unwrap();
        assert_eq!(stored_count(), 5);

        // Another writer holds the database past the busy timeout.
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(store.merge_hit_counts(&hits(4)).is_err());
        writer.execute_batch("ROLLBACK").unwrap();
        assert_eq!(stored_count(), 5, "the failed transaction wrote nothing");
        // The next flush carries the 4 it still owes, even with no new hits.
        store.merge_hit_counts(&Default::default()).unwrap();
        assert_eq!(stored_count(), 9);
        store.merge_hit_counts(&Default::default()).unwrap();
        assert_eq!(stored_count(), 9, "and only once");

        // An upsert writes the engine's count, which already includes what
        // was owed, so the debt is settled rather than added a second time.
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(store.merge_hit_counts(&hits(1)).is_err());
        writer.execute_batch("ROLLBACK").unwrap();
        let mut edited = rule.clone();
        edited.hit_count = 10;
        store.upsert(&edited).unwrap();
        store.merge_hit_counts(&Default::default()).unwrap();
        assert_eq!(stored_count(), 10);
    }

    #[test]
    fn a_read_error_is_not_taken_for_a_deleted_rule() {
        let store = RuleStore::open_in_memory().unwrap();
        let rule = sample_rule("counted");
        store.upsert(&rule).unwrap();
        let set_data = |data: &dyn rusqlite::ToSql| {
            store
                .conn
                .lock()
                .execute(
                    "UPDATE rules SET data = ?2 WHERE id = ?1",
                    rusqlite::params![rule.id.to_string(), data],
                )
                .unwrap();
        };
        // The row exists, but the SELECT step fails: a blob is not text.
        set_data(&vec![0u8]);
        assert!(store
            .merge_hit_counts(&[(rule.id, 4)].into_iter().collect())
            .is_err());
        set_data(&serde_json::to_string(&rule).unwrap());
        store.merge_hit_counts(&Default::default()).unwrap();
        assert_eq!(store.snapshot().unwrap().rules[0].hit_count, 4);
    }

    #[test]
    fn stored_digests_are_canonicalised_or_quarantined() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.db");
        let store = RuleStore::open(&path).unwrap();
        let digest = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let with_digest = |name: &str, action: Action, stored: &str| {
            let mut scope = RuleScope::any();
            scope.exe_sha256 = Some(stored.to_string());
            Rule::new(name, action, scope)
        };
        // As 0.2.x stored a digest copied from a tool that prints upper case.
        let upper = with_digest(
            "blocklist",
            Action::Deny,
            &format!(" {} ", digest.to_uppercase()),
        );
        store.upsert(&upper).unwrap();
        // No process has a digest like these.
        store
            .upsert(&with_digest("short", Action::Deny, "9f86"))
            .unwrap();
        store
            .upsert(&with_digest("not-hex", Action::Allow, &"zz".repeat(32)))
            .unwrap();

        drop(store);
        let reopened = RuleStore::open(&path).unwrap();
        let set = reopened.snapshot().unwrap();
        assert_eq!(reopened.skipped_rules(), 2);
        assert_eq!(set.rules.len(), 1);
        assert_eq!(set.rules[0].id, upper.id);
        assert_eq!(set.rules[0].scope.exe_sha256.as_deref(), Some(digest));
    }

    #[test]
    fn an_inbound_rule_is_held_to_the_same_checks_at_load() {
        // What 0.2.x wrote: a program, and nothing about who may connect.
        let mut scope = cfc_core::RuleScope::any();
        scope.direction = Some(cfc_core::Direction::Inbound);
        scope.exe_path = Some("/usr/sbin/sshd".into());
        let reason = |action, scope: &cfc_core::RuleScope| {
            super::quarantine_reason(&Rule::new("inbound", action, scope.clone()))
        };
        assert!(reason(Action::Allow, &scope).unwrap().contains("uid"));
        assert!(reason(Action::Deny, &scope).unwrap().contains("uid"));
        scope.uid = Some(0);
        assert!(reason(Action::Allow, &scope).unwrap().contains("src_net"));
        assert_eq!(reason(Action::Deny, &scope), None);
        scope.src_net = Some(cfc_core::SrcNet::Any);
        assert_eq!(reason(Action::Allow, &scope), None);

        // A rule about a port needs neither.
        let mut ok = cfc_core::RuleScope::any();
        ok.direction = Some(cfc_core::Direction::Inbound);
        ok.src_net = Some("192.168.0.0/16".parse().unwrap());
        ok.dst_port = Some(22);
        assert_eq!(reason(Action::Allow, &ok), None);
    }

    #[test]
    fn a_legacy_other_protocol_is_healed_so_the_rule_stays_editable() {
        // Written by a build whose protocol conversion mapped an unspecified
        // value to Other(0). Now that the conversion rejects `other`, leaving
        // it in place would make every client edit - all of which are
        // read-modify-write - fail on a rule the operator can see but cannot
        // change.
        let mut rule = Rule::new(
            "legacy",
            cfc_core::Action::Allow,
            cfc_core::RuleScope {
                exe_path: Some("/usr/bin/curl".into()),
                protocol: Some(cfc_core::Protocol::Other(0)),
                ..cfc_core::RuleScope::any()
            },
        );
        assert_eq!(rule.scope.specificity(), 2);
        assert!(!super::heal_legacy_protocol(&mut rule));
        assert!(super::quarantine_reason(&rule).is_some());
        rule.action = cfc_core::Action::Deny;
        assert!(super::heal_legacy_protocol(&mut rule));
        assert_eq!(rule.scope.protocol, None);
        assert_eq!(
            rule.scope.specificity(),
            1,
            "an unmatchable predicate must stop inflating specificity too"
        );

        // A real protocol is left alone.
        rule.scope.protocol = Some(cfc_core::Protocol::Tcp);
        assert!(!super::heal_legacy_protocol(&mut rule));
        assert_eq!(rule.scope.protocol, Some(cfc_core::Protocol::Tcp));
    }
    use super::*;
    use cfc_core::{Action, Rule, RuleScope};
    use std::path::PathBuf;

    fn sample_rule(name: &str) -> Rule {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from(format!("/usr/bin/{name}")));
        scope.dst_port = Some(443);
        Rule::new(name, Action::Allow, scope)
    }

    fn rule_with_duration(name: &str, duration: RuleDuration) -> Rule {
        let mut rule = sample_rule(name);
        rule.duration = duration;
        rule
    }

    fn temp_db_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "cfc-storage-test-{tag}-{}.db",
            uuid::Uuid::new_v4()
        ))
    }

    fn sample_event(ts: i64, exe: &str, action: &str) -> EventRow {
        EventRow {
            id: 0,
            ts_unix_ms: ts,
            proto: Some("tcp".into()),
            src_ip: Some("192.168.1.10".into()),
            src_port: Some(54321),
            dst_ip: Some("1.2.3.4".into()),
            dst_port: Some(443),
            dst_host: Some("example.com".into()),
            exe: Some(exe.into()),
            pid: Some(100),
            uid: Some(1000),
            action: action.into(),
            source: "rule".into(),
            rule_id: None,
            direction: Some("out".into()),
        }
    }

    /// A database as 0.11 leaves it: no direction column.
    fn database_of_0_11(path: &Path) -> Connection {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(super::SCHEMA_V1).unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
        conn
    }

    #[test]
    fn inbound_program_rules_from_before_0_12_are_disabled_once() {
        use cfc_core::Direction;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.db");
        let old = database_of_0_11(&path);
        let inbound = RuleScope {
            direction: Some(Direction::Inbound),
            ..RuleScope::any()
        };
        let program = RuleScope {
            exe_path: Some("/usr/bin/x".into()),
            uid: Some(1000),
            ..inbound.clone()
        };
        let put = |conn: &Connection, name: &str, action: Action, scope: RuleScope| {
            let rule = Rule::new(name, action, scope);
            let mut json = serde_json::to_value(&rule).unwrap();
            json["from_the_future"] = "kept".into();
            conn.execute(
                "INSERT INTO rules(id, enabled, data) VALUES(?1, 1, ?2)",
                rusqlite::params![rule.id.to_string(), json.to_string()],
            )
            .unwrap();
        };
        let from_lan = RuleScope {
            src_net: Some("192.168.0.0/16".parse().unwrap()),
            ..program.clone()
        };
        put(&old, "off: allow", Action::Allow, from_lan.clone());
        put(&old, "off: deny", Action::Deny, program.clone());
        for (name, scope) in [
            (
                "off: path only",
                RuleScope {
                    uid: None,
                    ..program.clone()
                },
            ),
            (
                "off: user only",
                RuleScope {
                    exe_path: None,
                    ..program.clone()
                },
            ),
            (
                "off: digest",
                RuleScope {
                    exe_sha256: Some("ab".repeat(32)),
                    ..inbound.clone()
                },
            ),
            (
                "on: port",
                RuleScope {
                    dst_port: Some(22),
                    ..inbound.clone()
                },
            ),
            (
                "on: hostname",
                RuleScope {
                    dst_host: Some("me.example".into()),
                    ..program.clone()
                },
            ),
            (
                "on: outbound",
                RuleScope {
                    direction: None,
                    ..program.clone()
                },
            ),
        ] {
            put(&old, name, Action::Allow, scope);
        }
        old.execute(
            "INSERT INTO rules(id, enabled, data) VALUES('broken', 1, 'not json')",
            [],
        )
        .unwrap();
        drop(old);

        let rows = |path: &Path| -> Vec<(String, bool, String)> {
            let conn = Connection::open(path).unwrap();
            let mut stmt = conn.prepare("SELECT id, enabled, data FROM rules").unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        drop(RuleStore::open(&path).unwrap());
        let after = rows(&path);
        assert_eq!(after.len(), 9);
        for (id, enabled, data) in after {
            if id == "broken" {
                assert!(enabled && data == "not json");
                continue;
            }
            let json: serde_json::Value = serde_json::from_str(&data).unwrap();
            let name = json["name"].as_str().unwrap();
            assert_eq!(enabled, name.starts_with("on:"), "{name}");
            assert_eq!(json["enabled"], enabled, "{name}");
            assert_eq!(json["from_the_future"], "kept", "{name}");
        }

        // Written by 0.12: no later start touches it.
        let store = RuleStore::open(&path).unwrap();
        let new = Rule::new("new", Action::Allow, from_lan);
        store.upsert(&new).unwrap();
        drop(store);
        let set = RuleStore::open(&path).unwrap().snapshot().unwrap();
        assert!(set.rules.iter().find(|r| r.id == new.id).unwrap().enabled);
    }

    /// The column is the only trace of the switch-off, so neither may reach
    /// the disk without the other.
    #[test]
    fn the_direction_column_waits_for_the_old_rules_to_be_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.db");
        let old = database_of_0_11(&path);
        let scope = RuleScope {
            direction: Some(cfc_core::Direction::Inbound),
            exe_path: Some("/usr/bin/x".into()),
            uid: Some(1000),
            src_net: Some("192.168.0.0/16".parse().unwrap()),
            ..RuleScope::any()
        };
        let rule = Rule::new("old", Action::Allow, scope);
        old.execute(
            "INSERT INTO rules(id, enabled, data) VALUES(?1, 1, ?2)",
            rusqlite::params![rule.id.to_string(), serde_json::to_string(&rule).unwrap()],
        )
        .unwrap();
        old.execute_batch(
            "CREATE TRIGGER full BEFORE UPDATE ON rules \
             BEGIN SELECT RAISE(ABORT, 'no room'); END",
        )
        .unwrap();
        let Err(error) = RuleStore::open(&path) else {
            panic!("the start must fail");
        };
        assert!(format!("{error:#}").contains("no room"), "{error:#}");
        let columns: i64 = old
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('events') WHERE name = 'direction'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(columns, 0, "the next start would take the rules for done");

        old.execute_batch("DROP TRIGGER full").unwrap();
        drop(old);
        let set = RuleStore::open(&path).unwrap().snapshot().unwrap();
        assert_eq!(set.rules.len(), 1);
        assert!(!set.rules[0].enabled);
    }

    /// A file that predates the event log has old rules too.
    #[test]
    fn a_file_without_an_event_log_loses_its_old_inbound_rules_as_well() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.db");
        let old = database_of_0_11(&path);
        old.execute_batch("DROP TABLE events; PRAGMA user_version = 0")
            .unwrap();
        let scope = cfc_core::RuleScope {
            direction: Some(cfc_core::Direction::Inbound),
            uid: Some(1000),
            ..cfc_core::RuleScope::any()
        };
        let rule = Rule::new("old", Action::Deny, scope);
        old.execute(
            "INSERT INTO rules(id, enabled, data) VALUES(?1, 1, ?2)",
            rusqlite::params![rule.id.to_string(), serde_json::to_string(&rule).unwrap()],
        )
        .unwrap();
        drop(old);
        let set = RuleStore::open(&path).unwrap().snapshot().unwrap();
        assert_eq!(set.rules.len(), 1);
        assert!(!set.rules[0].enabled);
    }

    #[test]
    fn a_0_11_daemon_still_writes_to_the_event_log_of_this_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.db");
        let store = RuleStore::open(&path).unwrap();
        let inbound = EventRow {
            direction: Some("in".into()),
            ..sample_event(2, "/usr/bin/sshd", "Allow")
        };
        store.insert_events(std::slice::from_ref(&inbound)).unwrap();
        // The statement 0.11 inserts with.
        store
            .conn
            .lock()
            .execute(
                "INSERT INTO events(ts_unix_ms, proto, src_ip, src_port, dst_ip, dst_port, \
                 dst_host, exe, pid, uid, action, source, rule_id) \
                 VALUES(1, 'tcp', '', 1, '', 2, NULL, '/usr/bin/curl', 3, 4, 'Allow', 'rule', NULL)",
                [],
            )
            .unwrap();
        let seen = store.query_events(10, 0, EventFilter::default()).unwrap();
        let directions: Vec<_> = seen.iter().map(|e| e.direction.as_deref()).collect();
        assert_eq!(directions, [Some("in"), None]);
    }

    /// The lockout guard of 0.11 reads this file after a downgrade and takes
    /// the word of every row whose column says enabled.
    #[test]
    fn a_rule_0_11_cannot_apply_is_off_in_the_column_its_guard_reads() {
        use cfc_core::{Direction, SrcNet};
        let inbound = RuleScope {
            direction: Some(Direction::Inbound),
            ..RuleScope::any()
        };
        let port = RuleScope {
            dst_port: Some(22),
            ..inbound.clone()
        };
        let program = RuleScope {
            exe_path: Some("/usr/bin/x".into()),
            uid: Some(1000),
            src_net: Some("10.0.0.0/8".parse().unwrap()),
            ..inbound.clone()
        };
        let cases = [
            ("program", program.clone(), 0),
            (
                "digest",
                RuleScope {
                    exe_sha256: Some("ab".repeat(32)),
                    ..inbound.clone()
                },
                0,
            ),
            (
                "user",
                RuleScope {
                    uid: Some(1000),
                    ..port.clone()
                },
                0,
            ),
            (
                "local",
                RuleScope {
                    src_net: Some(SrcNet::Local),
                    ..port.clone()
                },
                0,
            ),
            (
                "any",
                RuleScope {
                    src_net: Some(SrcNet::Any),
                    ..port.clone()
                },
                0,
            ),
            ("port", port, 1),
            (
                "outbound",
                RuleScope {
                    direction: None,
                    ..program
                },
                1,
            ),
        ];
        let rules: Vec<Rule> = cases
            .iter()
            .map(|(name, scope, _)| Rule::new(*name, Action::Allow, scope.clone()))
            .collect();
        let one_by_one = RuleStore::open_in_memory().unwrap();
        for rule in &rules {
            one_by_one.upsert(rule).unwrap();
        }
        let imported = RuleStore::open_in_memory().unwrap();
        imported.apply_rules(&rules, true).unwrap();
        for store in [one_by_one, imported] {
            for (rule, (name, _, column)) in rules.iter().zip(&cases) {
                let (enabled, data): (i64, String) = store
                    .conn
                    .lock()
                    .query_row(
                        "SELECT enabled, data FROM rules WHERE id = ?1",
                        [rule.id.to_string()],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .unwrap();
                assert_eq!(enabled, *column, "{name}");
                assert_eq!(serde_json::from_str::<Rule>(&data).unwrap(), *rule);
            }
            // This daemon goes by the rule, not by the column.
            assert!(store.snapshot().unwrap().rules.iter().all(|r| r.enabled));
        }
    }

    #[test]
    fn empty_store_returns_empty_set() {
        let store = RuleStore::open_in_memory().unwrap();
        let snap = store.snapshot().unwrap();
        assert!(snap.rules.is_empty());
        assert_eq!(store.skipped_rules(), 0);
    }

    #[test]
    fn upsert_then_snapshot_roundtrips() {
        let store = RuleStore::open_in_memory().unwrap();
        let rule = sample_rule("curl");
        store.upsert(&rule).unwrap();

        let snap = store.snapshot().unwrap();
        assert_eq!(snap.rules.len(), 1);
        assert_eq!(snap.rules[0].id, rule.id);
        assert_eq!(snap.rules[0].name, "curl");
        assert_eq!(snap.rules[0].action, Action::Allow);
    }

    #[test]
    fn upsert_idempotent_by_id() {
        let store = RuleStore::open_in_memory().unwrap();
        let mut rule = sample_rule("curl");
        store.upsert(&rule).unwrap();

        rule.name = "curl-renamed".into();
        store.upsert(&rule).unwrap();

        let snap = store.snapshot().unwrap();
        assert_eq!(snap.rules.len(), 1);
        assert_eq!(snap.rules[0].name, "curl-renamed");
    }

    #[test]
    fn a_failed_batch_preserves_old_policy() {
        let store = RuleStore::open_in_memory().unwrap();
        let old = sample_rule("old");
        store.upsert(&old).unwrap();
        store.conn.lock().execute_batch("CREATE TRIGGER reject_bad BEFORE INSERT ON rules WHEN json_extract(NEW.data, '$.name') = 'bad' BEGIN SELECT RAISE(ABORT, 'test write failure'); END;").unwrap();
        assert!(store
            .apply_rules(&[sample_rule("new"), sample_rule("bad")], true)
            .is_err());
        assert_eq!(store.snapshot().unwrap().rules, vec![old]);
    }

    #[test]
    fn delete_removes_rule() {
        let store = RuleStore::open_in_memory().unwrap();
        let rule = sample_rule("curl");
        store.upsert(&rule).unwrap();

        assert!(store.delete(rule.id).unwrap());
        assert!(store.snapshot().unwrap().rules.is_empty());

        // Second delete is a no-op.
        assert!(!store.delete(rule.id).unwrap());
    }

    #[test]
    fn disabled_rules_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.db");
        let mut rule = sample_rule("curl");
        rule.enabled = false;
        RuleStore::open(&path).unwrap().upsert(&rule).unwrap();
        let reopened = RuleStore::open(&path).unwrap().snapshot().unwrap();
        assert_eq!(reopened.rules, vec![rule]);
    }

    #[test]
    fn multiple_rules_persist() {
        let store = RuleStore::open_in_memory().unwrap();
        for name in ["curl", "wget", "firefox"] {
            store.upsert(&sample_rule(name)).unwrap();
        }
        let snap = store.snapshot().unwrap();
        assert_eq!(snap.rules.len(), 3);
    }

    #[test]
    fn migration_sets_user_version_and_open_is_idempotent() {
        let path = temp_db_path("migrate");

        let store = RuleStore::open(&path).unwrap();
        assert_eq!(store.user_version(), 1);
        store.upsert(&sample_rule("curl")).unwrap();
        drop(store);

        // Second open must not error, must keep version 1, must keep data.
        let store = RuleStore::open(&path).unwrap();
        assert_eq!(store.user_version(), 1);
        assert_eq!(store.snapshot().unwrap().rules.len(), 1);
        drop(store);

        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn pre_versioning_db_migrates_to_v1() {
        let path = temp_db_path("prever");

        // Simulate the old, unversioned layout: rules table only, version 0.
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS rules ( \
                     id TEXT PRIMARY KEY, \
                     enabled INTEGER NOT NULL DEFAULT 1, \
                     data TEXT NOT NULL \
                 ); \
                 CREATE INDEX IF NOT EXISTS idx_rules_enabled ON rules(enabled);",
            )
            .unwrap();
            let rule = sample_rule("curl");
            conn.execute(
                "INSERT INTO rules(id, enabled, data) VALUES(?1, 1, ?2)",
                rusqlite::params![rule.id.to_string(), serde_json::to_string(&rule).unwrap()],
            )
            .unwrap();
        }

        let store = RuleStore::open(&path).unwrap();
        assert_eq!(store.user_version(), 1);
        // Old data survives, and the events table now exists.
        assert_eq!(store.snapshot().unwrap().rules.len(), 1);
        store
            .insert_events(&[sample_event(1000, "/usr/bin/curl", "Allow")])
            .unwrap();
        assert_eq!(
            store
                .query_events(10, 0, EventFilter::default())
                .unwrap()
                .len(),
            1
        );
        drop(store);

        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn future_schema_version_is_rejected() {
        let path = temp_db_path("future");
        {
            let conn = Connection::open(&path).unwrap();
            conn.pragma_update(None, "user_version", 99).unwrap();
        }
        assert!(RuleStore::open(&path).is_err());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn purge_transient_removes_once_and_until_restart() {
        let store = RuleStore::open_in_memory().unwrap();
        store
            .upsert(&rule_with_duration("once", RuleDuration::Once))
            .unwrap();
        store
            .upsert(&rule_with_duration("restart", RuleDuration::UntilRestart))
            .unwrap();
        store
            .upsert(&rule_with_duration("always", RuleDuration::Always))
            .unwrap();
        store
            .upsert(&rule_with_duration("timed", RuleDuration::Seconds(3600)))
            .unwrap();

        assert_eq!(store.purge_transient().unwrap(), 2);

        let snap = store.snapshot().unwrap();
        let names: Vec<&str> = snap.rules.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(snap.rules.len(), 2);
        assert!(names.contains(&"always"));
        assert!(names.contains(&"timed"));

        // Idempotent.
        assert_eq!(store.purge_transient().unwrap(), 0);
    }

    #[test]
    fn purge_expired_removes_only_expired_seconds_rules() {
        let store = RuleStore::open_in_memory().unwrap();

        let mut expired = rule_with_duration("expired", RuleDuration::Seconds(10));
        expired.created_at = chrono::Utc::now() - chrono::Duration::seconds(60);
        store.upsert(&expired).unwrap();

        let alive = rule_with_duration("alive", RuleDuration::Seconds(3600));
        store.upsert(&alive).unwrap();

        store
            .upsert(&rule_with_duration("always", RuleDuration::Always))
            .unwrap();

        let now_ms = chrono::Utc::now().timestamp_millis();
        assert_eq!(store.purge_expired(now_ms).unwrap(), 1);

        let snap = store.snapshot().unwrap();
        let names: Vec<&str> = snap.rules.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(snap.rules.len(), 2);
        assert!(names.contains(&"alive"));
        assert!(names.contains(&"always"));
    }

    #[test]
    fn open_purges_transient_rules_at_startup() {
        let path = temp_db_path("startup-purge");

        let store = RuleStore::open(&path).unwrap();
        store
            .upsert(&rule_with_duration("restart", RuleDuration::UntilRestart))
            .unwrap();
        store
            .upsert(&rule_with_duration("always", RuleDuration::Always))
            .unwrap();
        drop(store);

        // "Restart" the daemon: reopen the same database.
        let store = RuleStore::open(&path).unwrap();
        let snap = store.snapshot().unwrap();
        assert_eq!(snap.rules.len(), 1);
        assert_eq!(snap.rules[0].name, "always");
        drop(store);

        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn snapshot_counts_corrupted_rows_without_deleting_them() {
        let store = RuleStore::open_in_memory().unwrap();
        store.upsert(&sample_rule("curl")).unwrap();

        // Insert a raw row with JSON that no longer matches the Rule format.
        store
            .conn
            .lock()
            .execute(
                "INSERT INTO rules(id, enabled, data) VALUES('bad-row', 1, '{\"not\": \"a rule\"}')",
                [],
            )
            .unwrap();

        let snap = store.snapshot().unwrap();
        assert_eq!(snap.rules.len(), 1);
        assert_eq!(store.skipped_rules(), 1);

        // The corrupt row must still be on disk (not deleted).
        let count: i64 = store
            .conn
            .lock()
            .query_row(
                "SELECT COUNT(*) FROM rules WHERE id = 'bad-row'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);

        // A clean snapshot resets the count.
        store
            .conn
            .lock()
            .execute("DELETE FROM rules WHERE id = 'bad-row'", [])
            .unwrap();
        store.snapshot().unwrap();
        assert_eq!(store.skipped_rules(), 0);
    }

    #[test]
    fn events_insert_query_roundtrip() {
        let store = RuleStore::open_in_memory().unwrap();
        let batch = vec![
            sample_event(1000, "/usr/bin/curl", "Allow"),
            sample_event(2000, "/usr/bin/wget", "Deny"),
            sample_event(3000, "/usr/bin/curl", "Deny"),
            sample_event(4000, "/usr/bin/firefox", "Allow"),
        ];
        store.insert_events(&batch).unwrap();

        // Newest first, no filter.
        let all = store.query_events(10, 0, EventFilter::default()).unwrap();
        assert_eq!(all.len(), 4);
        assert_eq!(all[0].ts_unix_ms, 4000);
        assert_eq!(all[3].ts_unix_ms, 1000);
        // Round-trip of all fields (ignore the DB-assigned id).
        let mut got = all[3].clone();
        got.id = 0;
        assert_eq!(got, batch[0]);

        // Limit + offset paginate.
        let page = store.query_events(2, 1, EventFilter::default()).unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].ts_unix_ms, 3000);
        assert_eq!(page[1].ts_unix_ms, 2000);

        // Filter by exe substring.
        let curls = store
            .query_events(
                10,
                0,
                EventFilter {
                    exe_contains: Some("curl".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(curls.len(), 2);

        // Filter by action.
        let denies = store
            .query_events(
                10,
                0,
                EventFilter {
                    action: Some("Deny".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(denies.len(), 2);

        // Filter by since_ts.
        let recent = store
            .query_events(
                10,
                0,
                EventFilter {
                    since_ts_unix_ms: Some(3000),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(recent.len(), 2);

        // Combined filters AND together.
        let combo = store
            .query_events(
                10,
                0,
                EventFilter {
                    exe_contains: Some("curl".into()),
                    action: Some("Deny".into()),
                    since_ts_unix_ms: Some(2000),
                    uid: Some(1000),
                },
            )
            .unwrap();
        assert_eq!(combo.len(), 1);
        assert_eq!(combo[0].ts_unix_ms, 3000);

        // Filter by owner uid.
        let others = EventFilter {
            uid: Some(1001),
            ..Default::default()
        };
        assert!(store.query_events(10, 0, others).unwrap().is_empty());
    }

    #[test]
    fn filtered_event_queries_seek_an_index_on_older_databases_too() {
        // A v1 database from before the action index existed.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.db");
        drop(RuleStore::open(&path).unwrap());
        let old = Connection::open(&path).unwrap();
        old.execute_batch("DROP INDEX idx_events_action_ts")
            .unwrap();
        drop(old);

        let store = RuleStore::open(&path).unwrap();
        let plan = |sql: String| -> String {
            let conn = store.conn.lock();
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let rows = stmt
                .query_map(rusqlite::params!["x", "Deny", 0, 10, 0, None::<u32>], |r| {
                    r.get::<_, String>(3)
                })
                .unwrap();
            rows.map(Result::unwrap).collect::<Vec<_>>().join("; ")
        };
        let by_action = plan(super::events_query(true));
        assert!(
            by_action.contains("SEARCH events USING INDEX idx_events_action_ts"),
            "{by_action}"
        );
        let by_time = plan(super::events_query(false));
        assert!(
            by_time.contains("SEARCH events USING INDEX idx_events_ts"),
            "{by_time}"
        );
        assert!(!by_time.contains("TEMP B-TREE"), "{by_time}");
    }

    #[test]
    fn prune_events_keeps_newest() {
        let store = RuleStore::open_in_memory().unwrap();
        let batch: Vec<EventRow> = (1..=5)
            .map(|i| sample_event(i * 1000, "/usr/bin/curl", "Allow"))
            .collect();
        store.insert_events(&batch).unwrap();

        assert_eq!(store.prune_events(2).unwrap(), 3);

        let left = store.query_events(10, 0, EventFilter::default()).unwrap();
        assert_eq!(left.len(), 2);
        assert_eq!(left[0].ts_unix_ms, 5000);
        assert_eq!(left[1].ts_unix_ms, 4000);

        // Pruning below the cap is a no-op.
        assert_eq!(store.prune_events(10).unwrap(), 0);
    }

    /// A crash or a full disk between two of the writes: all of it or nothing.
    #[test]
    fn a_change_of_several_rules_is_never_half_done() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.db");
        let store = RuleStore::open(&path).unwrap();
        let [replaced, open, block] = ["replaced", "open", "block"].map(sample_rule);
        store.upsert(&replaced).unwrap();
        store.upsert(&open).unwrap();
        let before = store.snapshot().unwrap().rules;
        let off = Rule {
            enabled: false,
            ..open.clone()
        };
        let change =
            |store: &RuleStore| store.change_rules(&[off.clone(), block.clone()], &[replaced.id]);
        // The last write fails, after the deletion and the first one.
        store
            .conn
            .lock()
            .execute_batch(&format!(
                "CREATE TRIGGER full BEFORE INSERT ON rules WHEN NEW.id = '{}' \
                 BEGIN SELECT RAISE(FAIL, 'disk full'); END",
                block.id
            ))
            .unwrap();
        assert!(change(&store).is_err());
        assert_eq!(store.snapshot().unwrap().rules, before);
        // Killed before the commit: the next start reads the old rules.
        {
            let conn = store.conn.lock();
            conn.execute_batch("DROP TRIGGER full; BEGIN").unwrap();
            conn.execute("DELETE FROM rules", []).unwrap();
        }
        let dead = tempfile::tempdir().unwrap();
        for name in ["rules.db", "rules.db-wal"] {
            std::fs::copy(path.with_file_name(name), dead.path().join(name)).unwrap();
        }
        let next = RuleStore::open(&dead.path().join("rules.db")).unwrap();
        assert_eq!(next.snapshot().unwrap().rules, before);
        store.conn.lock().execute_batch("ROLLBACK").unwrap();

        change(&store).unwrap();
        let mut names: Vec<_> = store
            .snapshot()
            .unwrap()
            .rules
            .into_iter()
            .map(|r| (r.name, r.enabled))
            .collect();
        names.sort();
        assert_eq!(names, [("block".into(), true), ("open".into(), false)]);
    }

    #[test]
    fn incoming_events_take_a_quarter_of_the_log_at_most() {
        let store = RuleStore::open_in_memory().unwrap();
        let event = |at, direction: Option<&str>| EventRow {
            direction: direction.map(str::to_string),
            ..sample_event(at, "/usr/bin/curl", "Allow")
        };
        // Six old ones of ours, one of them from before the column, and a
        // flood after them.
        let mut batch: Vec<EventRow> = (1..=5).map(|at| event(at, Some("out"))).collect();
        batch.push(event(6, None));
        batch.extend((100..150).map(|at| event(at, Some("in"))));
        store.insert_events(&batch).unwrap();
        assert_eq!(store.prune_events(8).unwrap(), 48);
        let left = store.query_events(100, 0, EventFilter::default()).unwrap();
        let times: Vec<i64> = left.iter().map(|e| e.ts_unix_ms).collect();
        assert_eq!(times, [149, 148, 6, 5, 4, 3, 2, 1]);
        // Outgoing ones may fill the rest, and the log as a whole is capped.
        store
            .insert_events(
                &(200..210)
                    .map(|at| event(at, Some("out")))
                    .collect::<Vec<_>>(),
            )
            .unwrap();
        store.prune_events(8).unwrap();
        let left = store.query_events(100, 0, EventFilter::default()).unwrap();
        assert_eq!(left.len(), 8);
        assert_eq!(left[7].ts_unix_ms, 202);
    }

    /// Whoever got in must not be able to have the row about it pushed out by
    /// connections that are refused.
    #[test]
    fn refused_connections_do_not_push_out_who_got_in() {
        let store = RuleStore::open_in_memory().unwrap();
        let event = |at, action: &str| EventRow {
            direction: Some("in".into()),
            ..sample_event(at, "/usr/bin/sshd", action)
        };
        let actions_left = |max_rows| {
            store.prune_events(max_rows).unwrap();
            let left = store.query_events(1000, 0, EventFilter::default());
            let left = left.unwrap().into_iter();
            left.fold((0, 0), |(allowed, refused), event| {
                match event.action.as_str() {
                    "Allow" => (allowed + 1, refused),
                    _ => (allowed, refused + 1),
                }
            })
        };
        let mut batch = vec![event(1, "Allow")];
        batch.extend((2..500).map(|at| event(at, if at % 2 == 0 { "Deny" } else { "Reject" })));
        store.insert_events(&batch).unwrap();
        assert_eq!(actions_left(80), (1, 10));
        // Both kinds together keep to the quarter.
        let batch: Vec<EventRow> = (500..600).map(|at| event(at, "Allow")).collect();
        store.insert_events(&batch).unwrap();
        assert_eq!(actions_left(80), (20, 0));
    }

    #[test]
    fn insert_events_empty_batch_is_noop() {
        let store = RuleStore::open_in_memory().unwrap();
        store.insert_events(&[]).unwrap();
        assert!(store
            .query_events(10, 0, EventFilter::default())
            .unwrap()
            .is_empty());
    }
}
