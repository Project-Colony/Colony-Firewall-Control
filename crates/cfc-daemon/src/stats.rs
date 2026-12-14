//! Runtime counters shared across daemon components.

use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone)]
pub struct Stats {
    inner: Arc<StatsInner>,
}

struct StatsInner {
    started: Instant,
    connections_total: AtomicU64,
    connections_allowed: AtomicU64,
    connections_denied: AtomicU64,
    prompts_pending: AtomicU64,
    /// The paused flag in bit 0 and the pause generation above it, in one
    /// word so that a change of one is a change of both.
    ///
    /// The generation is incremented each time `set_paused` is called, so
    /// the auto-unpause timer can be invalidated if the user toggles in the
    /// meantime. As two atomics, a concurrent pause and resume could
    /// interleave into "paused" with the generation of the resume, which no
    /// timer held: a pause that never ended.
    pause: AtomicU64,
    /// Last answer from the nftables probe: see [`TablePresence`].
    ///
    /// Starts `Unknown` and stays there on any host where `nft` cannot be
    /// asked, which is what keeps a failed probe from reading as "the
    /// firewall is gone".
    nft_table: AtomicU8,
}

/// What the periodic nftables probe last found.
///
/// Three states, not two, and the third is the point: "could not ask" has to
/// be distinguishable from "asked, and the table is not there". Reporting the
/// second when the first happened would call a healthy machine unprotected
/// every time a fork failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TablePresence {
    /// Never probed, or the probe could not run.
    Unknown,
    /// `table inet colony_firewall` is loaded.
    Present,
    /// It is not. Nothing reaches the queue; nothing is being filtered.
    Absent,
}

impl TablePresence {
    fn as_u8(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Present => 1,
            Self::Absent => 2,
        }
    }
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Present,
            2 => Self::Absent,
            _ => Self::Unknown,
        }
    }
}

impl Stats {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(StatsInner {
                started: Instant::now(),
                connections_total: AtomicU64::new(0),
                connections_allowed: AtomicU64::new(0),
                connections_denied: AtomicU64::new(0),
                prompts_pending: AtomicU64::new(0),
                pause: AtomicU64::new(0),
                nft_table: AtomicU8::new(TablePresence::Unknown.as_u8()),
            }),
        }
    }

    pub fn record_allow(&self) {
        self.inner.connections_total.fetch_add(1, Ordering::Relaxed);
        self.inner
            .connections_allowed
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_deny(&self) {
        self.inner.connections_total.fetch_add(1, Ordering::Relaxed);
        self.inner
            .connections_denied
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn prompts_inc(&self) {
        self.inner.prompts_pending.fetch_add(1, Ordering::Relaxed);
    }

    pub fn prompts_dec(&self) {
        self.inner.prompts_pending.fetch_sub(1, Ordering::Relaxed);
    }

    /// Records what the nftables probe found.
    pub fn set_nft_table(&self, presence: TablePresence) {
        self.inner
            .nft_table
            .store(presence.as_u8(), Ordering::Relaxed);
    }

    /// The probe's last answer.
    pub fn nft_table(&self) -> TablePresence {
        TablePresence::from_u8(self.inner.nft_table.load(Ordering::Relaxed))
    }

    pub fn uptime_seconds(&self) -> u64 {
        self.inner.started.elapsed().as_secs()
    }

    pub fn connections_total(&self) -> u64 {
        self.inner.connections_total.load(Ordering::Relaxed)
    }

    pub fn connections_allowed(&self) -> u64 {
        self.inner.connections_allowed.load(Ordering::Relaxed)
    }

    pub fn connections_denied(&self) -> u64 {
        self.inner.connections_denied.load(Ordering::Relaxed)
    }

    pub fn prompts_pending(&self) -> u64 {
        self.inner.prompts_pending.load(Ordering::Relaxed)
    }

    pub fn is_paused(&self) -> bool {
        self.inner.pause.load(Ordering::Relaxed) & 1 == 1
    }

    /// Sets the paused flag and bumps the generation in one step. Returns
    /// the new generation so callers can check whether the state has
    /// changed before doing follow-up work (e.g. an auto-unpause timer).
    pub fn set_paused(&self, paused: bool) -> u64 {
        // A compare-and-swap loop: `fetch_update` is deprecated on the
        // current toolchain and `try_update` is newer than the MSRV.
        let mut state = self.inner.pause.load(Ordering::Relaxed);
        loop {
            let next = (((state >> 1) + 1) << 1) | u64::from(paused);
            match self.inner.pause.compare_exchange_weak(
                state,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next >> 1,
                Err(current) => state = current,
            }
        }
    }

    /// Resumes only if the pause of `generation` is still the current
    /// state: no toggle since, and still paused. One compare-and-swap, so a
    /// pause that lands between the check and the resume is never undone.
    /// Returns whether it resumed.
    pub fn resume_if_current(&self, generation: u64) -> bool {
        self.inner
            .pause
            .compare_exchange(
                (generation << 1) | 1,
                (generation + 1) << 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_ok()
    }

    pub fn pause_generation(&self) -> u64 {
        self.inner.pause.load(Ordering::Relaxed) >> 1
    }
}

impl Default for Stats {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pause_reports_the_generation_it_set() {
        let stats = Stats::new();
        let g = stats.set_paused(true);
        assert!(stats.is_paused());
        assert_eq!(stats.pause_generation(), g);
        assert_eq!(stats.set_paused(false), g + 1);
        assert!(!stats.is_paused());
    }

    /// The last pause to land holds the current generation, so its timer
    /// can end it, and a stale timer cannot end a newer pause.
    #[test]
    fn only_the_current_pause_is_resumed_by_its_timer() {
        let stats = Stats::new();
        let first = stats.set_paused(true);
        let second = stats.set_paused(true);
        assert!(!stats.resume_if_current(first), "a stale timer");
        assert!(stats.is_paused());
        assert!(stats.resume_if_current(second));
        assert!(!stats.is_paused());
        assert!(!stats.resume_if_current(second), "already resumed");
    }

    /// Pauses and resumes racing on several threads: whatever the
    /// interleaving, a paused state always carries the generation of a
    /// pause, so that pause's timer can end it.
    #[test]
    fn concurrent_toggles_never_leave_a_pause_no_timer_holds() {
        for _ in 0..200 {
            let stats = Stats::new();
            let pauses = std::sync::Mutex::new(Vec::new());
            std::thread::scope(|scope| {
                for i in 0..4 {
                    let (stats, pauses) = (&stats, &pauses);
                    scope.spawn(move || {
                        let paused = i % 2 == 0;
                        let g = stats.set_paused(paused);
                        if paused {
                            pauses.lock().unwrap().push(g);
                        }
                    });
                }
            });
            if stats.is_paused() {
                let current = stats.pause_generation();
                assert!(pauses.lock().unwrap().contains(&current));
                assert!(stats.resume_if_current(current));
            }
        }
    }
}
