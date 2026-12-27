//! The daemon's background housekeeping: the hit-count flush and rule
//! expiry, the provenance index warmer, the nftables presence probe, the
//! systemd watchdog heartbeat, and the SIGHUP policy reload.
//!
//! `main` starts each of these once; none of them decides a verdict.

use std::time::Duration;
use tracing::{error, info};

use crate::rule_change::{self, Change};
use crate::{config, decision, ebpf, nfqueue, provenance, sd_notify, stats, storage};

/// How stale the NFQUEUE worker's activity stamp may get before the
/// watchdog task considers the worker wedged and withholds the systemd
/// heartbeat. The worker's loop never blocks for more than a few
/// milliseconds at a time (see `nfqueue`'s module docs), so any staleness
/// on this scale is a real wedge. Combined with WatchdogSec=30 in the unit,
/// this bounds wedged-daemon detection at roughly 90 seconds.
const WORKER_STALL_MS: i64 = 60_000;

/// How often to ask nftables whether the table that feeds NFQUEUE is loaded.
///
/// One minute: it is a fork and an exec, and it bounds how long `cfc status`
/// may be stale.
const NFT_PRESENCE_INTERVAL: Duration = Duration::from_secs(60);

/// How often the provenance index is checked for staleness and rebuilt.
///
/// See [`spawn_provenance_warmer`]. Not a hot path: the check is one `stat`
/// of the package database directory, and a rebuild only happens when its
/// mtime moved.
const PROVENANCE_WARM_INTERVAL: Duration = Duration::from_secs(120);

/// How often hit-count deltas are merged into the store.
const HIT_FLUSH_INTERVAL: Duration = Duration::from_secs(30);

/// Periodic maintenance: flush hit-count deltas so the persisted
/// rule.hit_count reflects recent matches even if the daemon crashes,
/// and retire expired Seconds-duration rules at their deadline.
pub fn spawn_hit_flush(
    engine: decision::Engine,
    store: storage::RuleStore,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(rule_maintenance(engine, store))
}

/// The hit-flush and rule-expiry task. Never returns.
///
/// Hits are flushed every [`HIT_FLUSH_INTERVAL`]. Expiry runs at the
/// earliest `--for` deadline rather than on that tick: lookup skips an
/// expired rule at its deadline, but the kernel's rule table is only rebuilt
/// by [`maintain_rules`], and until then the kernel kept refusing `connect()`
/// for a program the packet path would now ask about - up to 30 s late. A
/// rule change wakes the loop, so a rule with a nearer deadline is seen at
/// once. The deadline is wall-clock and the sleep is monotonic, so a
/// suspend can only make the wake late; the flush tick bounds how late.
async fn rule_maintenance(engine: decision::Engine, store: storage::RuleStore) {
    let mut changes = engine.changes();
    let mut tick = tokio::time::interval(HIT_FLUSH_INTERVAL);
    tick.tick().await; // skip immediate fire
    loop {
        let until_expiry = engine.next_expiry_unix_ms().map(|deadline| {
            let ms = deadline.saturating_sub(chrono::Utc::now().timestamp_millis());
            Duration::from_millis(u64::try_from(ms).unwrap_or(0))
        });
        let flush_hits = tokio::select! {
            _ = tick.tick() => true,
            _ = tokio::time::sleep(until_expiry.unwrap_or(Duration::MAX)), if until_expiry.is_some() => false,
            _ = changes.changed() => continue,
        };
        let (engine, store) = (engine.clone(), store.clone());
        // On the blocking pool: sqlite commits with synchronous=FULL, and
        // expiry resyncs the in-kernel tables (bpf(2) calls and /proc reads).
        // On an async worker, that stalled the other tasks sharing it.
        match tokio::task::spawn_blocking(move || maintain_rules(&engine, &store, flush_hits)).await
        {
            Ok(()) => {}
            // A panic still ends this task, and through `main`'s select the
            // daemon, as it did when the pass ran here.
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Err(e) => tracing::warn!("rule maintenance pass did not run: {e}"),
        }
    }
}

/// One maintenance pass: the hit flush when `flush_hits`, then expiry.
///
/// Holds [`decision::Engine::lock_mutations`] for the whole pass: a rule
/// write between the drain and the merge would count the drained hits
/// twice.
fn maintain_rules(engine: &decision::Engine, store: &storage::RuleStore, flush_hits: bool) {
    let _mutation = engine.lock_mutations();
    if flush_hits {
        // Called with no new hits too: it retries what a failed flush still
        // owes, and returns at once when there is nothing.
        let deltas = engine.drain_hits();
        if let Err(e) = store.merge_hit_counts(&deltas) {
            tracing::warn!("hit-count flush failed: {e}");
        }
    }
    // Only scan when there is something to find. `purge_expired` reads every
    // row and JSON-deserializes it; the in-memory rule set already knows
    // whether any rule has a deadline that has passed, and on a machine whose
    // rules are all `always` - which is every machine most of the time - the
    // answer is no.
    let now_ms = chrono::Utc::now().timestamp_millis();
    if !engine
        .next_expiry_unix_ms()
        .is_some_and(|deadline| deadline <= now_ms)
    {
        return;
    }
    match rule_change::apply(engine, store, Change::Expire) {
        Ok(done) if done.removed > 0 => {
            tracing::debug!(removed = done.removed, "purged expired rules");
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("expired-rule purge failed: {e}"),
    }
    // Persisted events are pruned to [events] max_rows by the event-writer
    // task (ipc::spawn_event_pipeline), which owns that table's whole
    // lifecycle.
}

/// Package-index warmer.
///
/// The datapath refuses to build the provenance index - building it reads
/// every installed package's file list, and the packet worker is one
/// thread, so a build there stops every flow on the machine for a tenth of
/// a second. Something else has to do it, and this is that something: if
/// nothing called it, provenance would simply never resolve.
///
/// On the blocking pool, not a worker, for the same reason. The first run
/// is immediate so a fresh daemon has provenance within a second; after
/// that it is a poll, because the trigger is the package database's mtime
/// changing under us and there is no cheap way to be told about that. Two
/// minutes is chosen against what it costs to be wrong: a binary first seen
/// after a package transaction shows provenance unknown for at most that
/// long, in a field that decorates an event and decides nothing.
pub fn spawn_provenance_warmer() {
    tokio::spawn(async {
        let mut tick = tokio::time::interval(PROVENANCE_WARM_INTERVAL);
        loop {
            tick.tick().await;
            if tokio::task::spawn_blocking(provenance::warm).await.is_err() {
                tracing::debug!("provenance warm task panicked; retrying next tick");
            }
        }
    });
}

/// Is the ruleset that feeds us still loaded?
///
/// `cfc status`'s `enforcing` used to be "have we ever seen a packet", and
/// a counter that only goes up: after the first packet it said yes for the
/// daemon's whole life, including after `nft flush ruleset` or a firewall
/// reload took the table away and the machine stopped being filtered. The
/// README points people at that field, and at `cfc --json status | jq
/// .enforcing` for scripts, so the one indicator failed in the direction of
/// false confidence.
///
/// A packet counter cannot tell "nothing is filtered" from "nothing is
/// happening" - an idle laptop looks identical to an unprotected one. So
/// ask nftables instead. Once a minute, on the blocking pool because it is
/// a fork and an exec. An error leaves the previous answer standing: "could
/// not ask" must never render as "the firewall is gone".
///
/// The journal gets a line when the table goes and when it is back.
pub fn spawn_nft_presence_probe(stats: stats::Stats) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(NFT_PRESENCE_INTERVAL);
        let mut was_gone = false;
        loop {
            tick.tick().await;
            match tokio::task::spawn_blocking(ebpf::nft_table_loaded).await {
                Ok(Ok(present)) => {
                    stats.set_nft_table(if present {
                        stats::TablePresence::Present
                    } else {
                        stats::TablePresence::Absent
                    });
                    match (was_gone, present) {
                        (false, false) => tracing::warn!(
                            "the table colony_firewall is not loaded: outgoing connections are NOT \
                             filtered. `nft flush ruleset` removes it, and the one for incoming \
                             connections too; nftables.service of Fedora and Debian runs that \
                             when it is stopped or reloaded. To have them back: systemctl reload \
                             colony-firewall-nft, and colony-firewall-nft-inbound if it was on"
                        ),
                        (true, true) => info!("the table colony_firewall is loaded again"),
                        _ => {}
                    }
                    was_gone = !present;
                }
                Ok(Err(e)) => tracing::debug!("could not ask nftables for its table: {e:#}"),
                Err(e) => tracing::debug!("the nftables probe did not run: {e}"),
            }
        }
    });
}

/// Watchdog heartbeat. sd_notify::notify() no-ops without
/// $NOTIFY_SOCKET, so this runs harmlessly outside systemd too. Each
/// worker stamps its activity once per loop iteration and no
/// iteration blocks for more than a few milliseconds, so a stamp older
/// than WORKER_STALL_MS means one wedged: withhold WATCHDOG=1 so
/// systemd's WatchdogSec kills and restarts the daemon.
pub fn spawn_watchdog(activity: nfqueue::Activity, dry_run: bool) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        loop {
            tick.tick().await;
            let stamp = activity.oldest();
            let healthy = dry_run || nfqueue::unix_ms() - stamp < WORKER_STALL_MS;
            if healthy {
                if let Err(e) = sd_notify::notify(&["WATCHDOG=1"]) {
                    tracing::warn!("sd_notify WATCHDOG=1 failed: {e}");
                }
            } else {
                tracing::error!(
                    stalled_ms = nfqueue::unix_ms() - stamp,
                    "NFQUEUE worker unresponsive; withholding watchdog heartbeat"
                );
            }
        }
    });
}

/// SIGHUP handler: re-reads the config file and swaps the shared default
/// policy in place.
///
/// - On read/parse errors the running policy is kept: a bad edit must
///   never take down or degrade a live firewall. A missing file is such an
///   error here, not "use the built-in defaults".
/// - `profile`, every `[default_policy]` field, `[prompts] quiet_secs` and
///   `[provenance] enabled` hot-reload. `[nfqueue]` (queue_num, queue_max_len), `[storage]` and the
///   IPC socket path are bound at startup and require a restart to change.
pub fn reload_policy(path: &std::path::Path, policy: &decision::SharedPolicy) {
    match config::Config::load(path) {
        Ok(new_cfg) => {
            let old = std::mem::replace(&mut *policy.write(), new_cfg.default_policy);
            info!(
                profile = new_cfg.profile.as_deref().unwrap_or("<none>"),
                old = ?old,
                new = ?new_cfg.default_policy,
                "default policy reloaded"
            );
        }
        Err(e) => {
            error!("config reload failed; keeping current policy: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cfc_core::{Action, Rule, RuleScope, RuleSet};
    use std::sync::Arc;

    fn timed_rule(expires_in: Duration) -> Rule {
        let mut scope = RuleScope::any();
        scope.dst_port = Some(443);
        let mut rule = Rule::new("timed".to_string(), Action::Deny, scope);
        // `--for` counts whole seconds from creation; back-date it so the
        // deadline lands `expires_in` from now.
        rule.duration = cfc_core::Duration::Seconds(1);
        rule.created_at = chrono::Utc::now() - chrono::Duration::seconds(1)
            + chrono::Duration::from_std(expires_in).unwrap();
        rule
    }

    fn engine(store: &storage::RuleStore) -> decision::Engine {
        decision::Engine::new(
            store.snapshot().unwrap(),
            Arc::new(parking_lot::RwLock::new(
                config::Config::default().default_policy,
            )),
        )
    }

    async fn wait_for(mut cond: impl FnMut() -> bool) -> bool {
        for _ in 0..500 {
            if cond() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// An expired `--for` rule leaves the engine and the store at its
    /// deadline, not at the next 30 s tick - including a rule that arrives
    /// while the task already sleeps.
    #[tokio::test]
    async fn a_timed_rule_is_retired_at_its_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let store = storage::RuleStore::open(&dir.path().join("rules.db")).unwrap();
        let first = timed_rule(Duration::from_millis(200));
        store.upsert(&first).unwrap();
        let engine = engine(&store);
        assert_eq!(engine.rule_count(), 1);
        let task = spawn_hit_flush(engine.clone(), store.clone());

        assert!(
            wait_for(|| engine.rule_count() == 0).await,
            "the rule outlived its deadline by seconds"
        );
        assert!(store.snapshot().unwrap().rules.is_empty(), "row purged");

        // Added while the task waits for nothing in particular.
        let second = timed_rule(Duration::from_millis(200));
        store.upsert(&second).unwrap();
        engine.upsert_rule(second);
        assert!(
            wait_for(|| engine.rule_count() == 0).await,
            "a rule added later was not scheduled"
        );
        task.abort();
    }

    /// While the refusal lasts, the kernel must not let anyone in on that port
    /// by itself. Afterwards the port is protected again, without anybody
    /// touching a rule.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_timed_refusal_gives_its_port_back_to_the_kernel() {
        use crate::inbound::testing::allow_port;
        use crate::inbound::{writer::tests::Bench, Transport};
        let store = storage::RuleStore::open_in_memory().unwrap();
        let web = allow_port(Transport::Tcp, 8080, None);
        let mut refusal = timed_rule(Duration::from_secs(3600));
        refusal.scope = web.scope.clone();
        store.apply_rules(&[web, refusal.clone()], false).unwrap();
        let engine = engine(&store);
        let bench = Bench::wired_over(&engine, &store).await;
        let task = spawn_hit_flush(engine.clone(), store.clone());
        assert!(!bench.kernel_opens(8080) && !bench.next_boot_opens(8080));

        // Its hour is over in a second.
        refusal.created_at = timed_rule(Duration::from_secs(1)).created_at;
        bench.change(Change::Upsert(vec![refusal])).await.unwrap();
        let open = || bench.kernel_opens(8080) && bench.next_boot_opens(8080);
        assert!(wait_for(open).await);
        assert_eq!(engine.rule_count(), 1);
        assert_eq!(store.snapshot().unwrap().rules.len(), 1);
        task.abort();
    }

    #[test]
    fn a_reload_changes_the_quiet_period_and_a_broken_file_keeps_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("daemon.toml");
        let policy: decision::SharedPolicy = Arc::new(parking_lot::RwLock::new(
            config::Config::default().default_policy,
        ));
        for (text, expected) in [
            ("[prompts]\nquiet_secs = 90\n", 90),
            ("[prompts]\nquiet_secs = \"soon\"\n", 90),
            ("[prompts]\nquiet_secs = 0\n", 0),
        ] {
            std::fs::write(&file, text).unwrap();
            reload_policy(&file, &policy);
            assert_eq!(policy.read().quiet_secs, expected, "{text}");
        }
    }

    #[test]
    fn a_pass_flushes_hits_and_keeps_live_rules() {
        let dir = tempfile::tempdir().unwrap();
        let store = storage::RuleStore::open(&dir.path().join("rules.db")).unwrap();
        let mut scope = RuleScope::any();
        scope.dst_port = Some(80);
        let rule = Rule::new("always".to_string(), Action::Allow, scope);
        store.upsert(&rule).unwrap();
        let engine = decision::Engine::new(
            RuleSet {
                rules: vec![rule.clone()],
            },
            Arc::new(parking_lot::RwLock::new(
                config::Config::default().default_policy,
            )),
        );
        engine.count_hit(rule.id);
        maintain_rules(&engine, &store, true);
        assert_eq!(store.snapshot().unwrap().rules[0].hit_count, 1);
        assert_eq!(engine.rule_count(), 1);
    }
}
