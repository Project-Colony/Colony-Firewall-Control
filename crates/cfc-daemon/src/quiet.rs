//! Quiet periods: programs refused without a question for a while.
//!
//! After "block for now", or after a question nobody answered, asking again
//! at the program's next connection would put the same prompt back at once.
//! The worker refuses instead until the period ends. A period holds only a
//! refusal and is looked at only where no rule decides, so it can keep
//! something closed and never open it. Memory only: a restart forgets it.

use crate::question::ProgramKey;
use cfc_core::{Action, Verdict};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Programs remembered at once, and one uid's share of them, so that one
/// user's programs cannot push out another's.
const MAX_ENTRIES: usize = 1024;
const MAX_ENTRIES_PER_UID: usize = MAX_ENTRIES / 4;

/// The period after a first unanswered question. Short, because the prompt
/// may never have been seen. A second one in a row gets the full period.
const FIRST_MISS_SECS: u32 = 60;

/// Why a program is quiet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The user chose "block for now".
    ForNow,
    /// A question went unanswered.
    Unanswered,
}

#[derive(Debug, Clone, Copy)]
pub struct Quiet {
    until: Instant,
    /// The same moment on the wall clock. The monotonic clock stops while the
    /// machine sleeps, so the period ends at whichever comes first.
    pub until_unix_ms: i64,
    /// Deny or Reject.
    pub verdict: Verdict,
    pub cause: Cause,
    /// Questions about this program unanswered in a row.
    misses: u32,
}

/// Owned by the packet worker, so no lock.
#[derive(Debug, Default)]
pub struct QuietTable {
    entries: HashMap<ProgramKey, Quiet>,
}

impl QuietTable {
    /// Starts a period of at most `quiet_secs` (`[prompts] quiet_secs`; 0
    /// switches quiet periods off). Returns when it ends in unix
    /// milliseconds, or 0 when none was started.
    pub fn start(
        &mut self,
        program: &ProgramKey,
        verdict: Verdict,
        cause: Cause,
        quiet_secs: u32,
        now: Instant,
        now_unix_ms: i64,
    ) -> i64 {
        if quiet_secs == 0 || verdict.action == Action::Allow {
            return 0;
        }
        // An unattended client was asked in the middle of "block for now" and
        // did not answer: the user's period must not become the shorter one.
        if let (Cause::Unanswered, Some(chosen)) =
            (cause, self.blocked_for_now(program, now, now_unix_ms))
        {
            return chosen.until_unix_ms;
        }
        let misses = match cause {
            Cause::ForNow => 0,
            Cause::Unanswered => self.entries.get(program).map_or(0, |q| q.misses) + 1,
        };
        let secs = if misses == 1 {
            quiet_secs.min(FIRST_MISS_SECS)
        } else {
            quiet_secs
        };
        if !self.make_room(program, quiet_secs, now) {
            return 0;
        }
        let until_unix_ms = now_unix_ms + i64::from(secs) * 1000;
        self.entries.insert(
            program.clone(),
            Quiet {
                until: now + Duration::from_secs(secs.into()),
                until_unix_ms,
                verdict,
                cause,
                misses,
            },
        );
        until_unix_ms
    }

    /// Makes room for `program` inside its uid's share. An ended entry stays
    /// until then, because it holds the count of unanswered questions: first
    /// go those of any uid that ended more than `quiet_secs` ago, then the
    /// entry of this uid which ends soonest. `false` when the periods of other
    /// uids fill the table and this one has nothing to give up; the program is
    /// then asked about again instead.
    fn make_room(&mut self, program: &ProgramKey, quiet_secs: u32, now: Instant) -> bool {
        if self.entries.contains_key(program) || self.has_room(program.uid) {
            return true;
        }
        let kept = Duration::from_secs(quiet_secs.into());
        self.entries
            .retain(|_, q| now.saturating_duration_since(q.until) <= kept);
        if self.has_room(program.uid) {
            return true;
        }
        let soonest = self
            .entries
            .iter()
            .filter(|(k, _)| k.uid == program.uid)
            .min_by_key(|(_, q)| q.until)
            .map(|(k, _)| k.clone());
        soonest.is_some_and(|key| self.entries.remove(&key).is_some())
    }

    fn has_room(&self, uid: Option<u32>) -> bool {
        self.entries.len() < MAX_ENTRIES
            && self.entries.keys().filter(|k| k.uid == uid).count() < MAX_ENTRIES_PER_UID
    }

    /// The period `program` is in, if any.
    pub fn active(&self, program: &ProgramKey, now: Instant, now_unix_ms: i64) -> Option<Quiet> {
        self.entries
            .get(program)
            .filter(|q| now < q.until && now_unix_ms < q.until_unix_ms)
            .copied()
    }

    /// The "block for now" period `program` is in, if any.
    fn blocked_for_now(
        &self,
        program: &ProgramKey,
        now: Instant,
        now_unix_ms: i64,
    ) -> Option<Quiet> {
        self.active(program, now, now_unix_ms)
            .filter(|q| q.cause == Cause::ForNow)
    }

    /// Somebody answered a question about `program`: its count of unanswered
    /// ones, and the period they started, are over. A running "block for now"
    /// stays: the answer came from an unattended client, which is asked in
    /// spite of it, or is about a question older than the block.
    pub fn answered(&mut self, program: &ProgramKey, now: Instant, now_unix_ms: i64) {
        if self.blocked_for_now(program, now, now_unix_ms).is_none() {
            self.forget(program);
        }
    }

    /// Ends the period of `program`, whatever started it.
    pub fn forget(&mut self, program: &ProgramKey) {
        self.entries.remove(program);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Ends every running period, as time would.
    #[cfg(test)]
    pub(crate) fn expire_all(&mut self) {
        for quiet in self.entries.values_mut() {
            quiet.until_unix_ms = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::question::Origin;

    const HOUR_MS: i64 = 3_600_000;

    fn program(uid: u32, name: usize) -> ProgramKey {
        ProgramKey {
            uid: Some(uid),
            origin: Origin::Image {
                path: format!("/usr/bin/{name}").into(),
                sha256: None,
            },
        }
    }

    fn deny() -> Verdict {
        Verdict::from_policy(Action::Deny)
    }

    #[test]
    fn the_period_after_a_missed_question_grows_once_and_an_answer_resets_it() {
        let (mut table, now, key) = (QuietTable::default(), Instant::now(), program(1, 1));
        let miss = |table: &mut QuietTable, limit| {
            table.start(&key, deny(), Cause::Unanswered, limit, now, 0) / 1000
        };
        assert_eq!(miss(&mut table, 600), 60);
        assert_eq!(miss(&mut table, 600), 600, "the next one missed too");
        assert_eq!(miss(&mut table, 600), 600);
        table.forget(&program(1, 1));
        assert_eq!(miss(&mut table, 600), 60, "an answer resets the count");
        table.forget(&program(1, 1));
        assert_eq!(miss(&mut table, 20), 20, "never past the configured time");
    }

    #[test]
    fn block_for_now_takes_the_full_period_and_does_not_count_as_a_miss() {
        let (mut table, now, key) = (QuietTable::default(), Instant::now(), program(1, 1));
        let until = table.start(&key, deny(), Cause::ForNow, 600, now, 5_000);
        assert_eq!(until, 605_000);
        let at = |secs: u64| now + Duration::from_secs(secs);
        assert!(table.active(&key, at(599), 604_000).is_some());
        assert!(table.active(&key, at(600), 604_000).is_none());
        // The machine slept: only the wall clock saw the period pass.
        assert!(table.active(&key, at(1), 605_000).is_none());
        let next = table.start(&key, deny(), Cause::Unanswered, 600, at(600), 605_000);
        assert_eq!(next, 665_000, "the first miss");
    }

    /// Only the period of a missed question ends with an answer. One the user
    /// chose is neither ended nor made shorter by a client that answers, or
    /// fails to, in their place.
    #[test]
    fn a_running_block_for_now_outlasts_answers_and_missed_questions() {
        let (mut table, now, key) = (QuietTable::default(), Instant::now(), program(1, 1));
        table.start(&key, deny(), Cause::Unanswered, 600, now, 0);
        table.answered(&key, now, 0);
        assert_eq!(table.len(), 0);

        table.start(&key, deny(), Cause::ForNow, 600, now, 0);
        table.answered(&key, now, 1);
        let until = table.start(&key, deny(), Cause::Unanswered, 600, now, 1);
        assert_eq!(until, 600_000, "not cut to a minute");
        assert_eq!(
            table.active(&key, now, 1).map(|q| q.cause),
            Some(Cause::ForNow)
        );
        // Once it has ended it is like any other.
        table.answered(&key, now, 600_000);
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn an_allow_or_a_zero_setting_never_starts_a_period() {
        let (mut table, now, key) = (QuietTable::default(), Instant::now(), program(1, 1));
        let allow = Verdict::from_policy(Action::Allow);
        assert_eq!(table.start(&key, allow, Cause::Unanswered, 600, now, 0), 0);
        assert_eq!(table.start(&key, deny(), Cause::ForNow, 0, now, 0), 0);
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn a_uid_evicts_only_its_own_soonest_ending_entry() {
        let (mut table, now) = (QuietTable::default(), Instant::now());
        let start = |table: &mut QuietTable, uid, name, secs| {
            table.start(&program(uid, name), deny(), Cause::ForNow, secs, now, 0)
        };
        for uid in 0..4 {
            for name in 0..MAX_ENTRIES_PER_UID {
                assert!(start(&mut table, uid, name, 100 + name as u32) > 0);
            }
        }
        assert_eq!(table.len(), MAX_ENTRIES);
        // Uid 0 is at its share: its soonest one goes, nobody else's does.
        assert!(start(&mut table, 0, 9999, 50) > 0);
        assert_eq!(table.len(), MAX_ENTRIES);
        assert!(table.active(&program(0, 0), now, 0).is_none());
        assert!(table.active(&program(0, 1), now, 0).is_some());
        assert!(table.active(&program(1, 0), now, 0).is_some());
        // A fifth uid has nothing to give up, so nothing is kept for it.
        assert_eq!(start(&mut table, 5, 1, 50), 0);
        assert!(table.active(&program(5, 1), now, HOUR_MS).is_none());
        // Periods that ended long ago make room; the first ends after 50 s.
        let mut later = |secs| {
            let now = now + Duration::from_secs(secs);
            table.start(&program(5, 1), deny(), Cause::ForNow, 50, now, 0)
        };
        assert_eq!(later(100), 0);
        assert!(later(101) > 0);
    }
}
