//! The daemon's two questions for nftables: is `table inet colony_firewall`
//! loaded, and, once at start, flush the legacy `fast_allow` set.
//!
//! `colony-firewall-nft.service` owns every rule of that table; the daemon
//! sits on the far end of its queue. The flush is the one exception, and it is
//! a removal: Fast Allow (0.4.0 to 0.6) put a per-start random mark into that
//! set, and a daemon that crashed while armed left it there, accepted by a
//! ruleset nothing reloaded. Fast Allow is gone; the flush stays until no
//! supported upgrade path starts from a release that had it.
//!
//! One fork at start and one a minute for the probe, both off the packet
//! path; see [`crate::nft`].

use crate::nft::Failed;
use tracing::debug;

/// The family and table the snippet declares, and the legacy set that older
/// snippets declared inside it.
const FAMILY: &str = "inet";
const TABLE: &str = "colony_firewall";
const SET: &str = "fast_allow";

/// Whether `table inet colony_firewall` is loaded at all.
///
/// This is the question `cfc status`'s `enforcing` is really asking. Without
/// the table nothing reaches NFQUEUE, so nothing is filtered - and that state
/// is invisible from inside the daemon, which simply sees no packets. An idle
/// machine also sees no packets, which is why the packet counter alone cannot
/// tell the two apart and this probe exists.
///
/// A missing table answers `false`, not an error; anything else - nft absent,
/// the transaction lock held, a permission failure - is an error, because
/// "could not ask" and "asked and it is gone" must not read the same. The
/// caller keeps its previous answer on an error rather than claiming the
/// firewall vanished because a fork failed.
pub(super) fn table_loaded() -> anyhow::Result<bool> {
    let op = Op::ListTable;
    match run(op) {
        Ok(()) => Ok(true),
        Err(failed) if failed.is_no_such_object() => Ok(false),
        Err(failed) => Err(into_error(failed, op)),
    }
}

/// Flushes the legacy `set fast_allow`, so that no mark an older daemon left
/// there is accepted by the ruleset.
///
/// A missing table or a missing set is success: there is nothing in either
/// that could accept a mark. The shipped snippet no longer declares the set and
/// removes the rule that read it, so only a table that an older snippet loaded
/// and nothing has reloaded since still accepts marks.
pub(super) fn flush() -> anyhow::Result<()> {
    match run(Op::FlushSet) {
        Ok(()) => {
            debug!("legacy fast_allow set flushed");
            Ok(())
        }
        Err(failed) if failed.is_no_such_object() => {
            debug!("legacy fast_allow set not present, nothing to flush");
            Ok(())
        }
        Err(failed) => Err(into_error(failed, Op::FlushSet)),
    }
}

/// The commands this module issues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    /// `nft list table inet colony_firewall`: is the table loaded? Its output
    /// is discarded; the exit status is the answer.
    ListTable,
    /// `nft flush set inet colony_firewall fast_allow`.
    FlushSet,
}

/// The arguments of `op`, without the program.
fn argv(op: Op) -> &'static [&'static str] {
    match op {
        Op::ListTable => &["list", "table", FAMILY, TABLE],
        Op::FlushSet => &["flush", "set", FAMILY, TABLE, SET],
    }
}

fn run(op: Op) -> Result<(), Failed> {
    crate::nft::run(argv(op), "").map(drop)
}

fn into_error(failed: Failed, op: Op) -> anyhow::Error {
    failed.into_error(&format!("nft {}", argv(op).join(" ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_and_flush_use_the_verbs_nft_understands() {
        assert_eq!(
            argv(Op::ListTable),
            ["list", "table", "inet", "colony_firewall"]
        );
        assert_eq!(
            argv(Op::FlushSet),
            ["flush", "set", "inet", "colony_firewall", "fast_allow"]
        );
    }
}
