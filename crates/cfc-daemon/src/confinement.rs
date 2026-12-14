//! Flows from application trees started with `cfc applications run`.
//!
//! Such a tree runs in a `cfc-app-<id>.service` unit with a DynamicUser uid
//! and shares the host network namespace, so its new flows reach NFQUEUE like
//! any other. The tree's sealed manifest,
//! `/run/colony-firewall-apps/<id>/manifest.json` (written by `cfc`'s
//! confinement module), lists the exact peers an administrator approved. The
//! packet path judges the tree's flows by that list instead of prompting: a
//! desktop UI cannot see a prompt about a DynamicUser uid, so the prompt went
//! to `no_ui_action` and refused the approved peers too.
//!
//! The unit's own cgroup filter (`IPAddressAllow=`) enforces the same list
//! after the OUTPUT hook. The daemon's answer agrees with it, so the live
//! feed does not report an Allow for a packet the kernel then drops.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::warn;

/// systemd's DynamicUser range. A confined tree always runs as one of these
/// uids, so a flow with any other uid needs no cgroup read.
pub const DYNAMIC_UIDS: RangeInclusive<u32> = 61184..=65519;

const CONTROL: &str = "/run/colony-firewall-apps";
const MANIFEST_MAX_BYTES: u64 = 1_048_576;
/// Tree ids are random per launch and never reused; the cache only needs a
/// bound, not an eviction policy.
const CACHE_MAX: usize = 64;

/// The peers one confined tree may reach.
#[derive(Debug, PartialEq, Eq)]
pub struct Tree {
    pub id: String,
    /// Empty when the manifest could not be read and checked: the tree is
    /// then refused everything, never handed to the default policy.
    pub allow: Vec<IpAddr>,
}

impl Tree {
    pub fn approves(&self, dst: IpAddr) -> bool {
        self.allow.contains(&dst)
    }
}

/// The subset of the CLI's manifest the daemon reads.
#[derive(serde::Deserialize)]
struct Manifest {
    id: String,
    allow: Vec<IpAddr>,
}

/// The tree id named by a `/proc/<pid>/cgroup` body, if the process sits in
/// a `cfc-app-<id>.service` unit (or below it). Only the cgroup v2 line
/// (`0::<path>`) counts; the CLI refuses to launch on anything else.
pub fn tree_id(cgroup: &str) -> Option<&str> {
    let path = cgroup.lines().find_map(|line| line.strip_prefix("0::"))?;
    let unit = path.strip_prefix("/system.slice/")?.split('/').next()?;
    let id = unit.strip_prefix("cfc-app-")?.strip_suffix(".service")?;
    // The CLI's `valid_id`: 32 lowercase hex digits.
    (id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(id)
}

/// Reads the manifest of tree `id` from `control`, with the checks the CLI's
/// gate applies before it releases the tree.
fn read_manifest(control: &Path, id: &str) -> anyhow::Result<Vec<IpAddr>> {
    let path: PathBuf = control.join(id).join("manifest.json");
    anyhow::ensure!(
        cfc_core::exe_path::is_root_sealed(&path)?,
        "manifest is not sealed"
    );
    anyhow::ensure!(
        std::fs::metadata(&path)?.len() <= MANIFEST_MAX_BYTES,
        "manifest is too large"
    );
    let manifest: Manifest = serde_json::from_slice(&std::fs::read(&path)?)?;
    anyhow::ensure!(manifest.id == id, "manifest names another tree");
    Ok(manifest.allow)
}

/// Manifests already read, by tree id. Owned by the packet worker's resolver.
pub struct Trees {
    control: PathBuf,
    cache: Mutex<HashMap<String, Arc<Tree>>>,
}

impl Default for Trees {
    fn default() -> Self {
        Self::at(PathBuf::from(CONTROL))
    }
}

impl Trees {
    fn at(control: PathBuf) -> Self {
        Self {
            control,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The tree process `pid` belongs to, read from its cgroup. `None` for a
    /// process outside any tree, or one whose cgroup can no longer be read.
    pub fn of_pid(&self, pid: u32) -> Option<Arc<Tree>> {
        let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        self.by_id(tree_id(&cgroup)?)
    }

    fn by_id(&self, id: &str) -> Option<Arc<Tree>> {
        let mut cache = self.cache.lock();
        if let Some(tree) = cache.get(id) {
            return Some(tree.clone());
        }
        // A failure is cached too: the manifest is written before the unit
        // starts and never changes, so a second read would fail the same way.
        let allow = read_manifest(&self.control, id).unwrap_or_else(|e| {
            warn!(
                tree = id,
                "confined tree's manifest cannot be used, refusing all its flows: {e:#}"
            );
            Vec::new()
        });
        if cache.len() >= CACHE_MAX {
            cache.clear();
        }
        let tree = Arc::new(Tree {
            id: id.to_string(),
            allow,
        });
        cache.insert(id.to_string(), tree.clone());
        Some(tree)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn the_tree_is_named_by_the_unified_cgroup_line() {
        let line = format!("0::/system.slice/cfc-app-{ID}.service\n");
        assert_eq!(tree_id(&line), Some(ID));
        // Below the unit still belongs to it.
        let nested = format!("0::/system.slice/cfc-app-{ID}.service/sub\n");
        assert_eq!(tree_id(&nested), Some(ID));
        // cgroup v1 lines before it are skipped.
        let hybrid = format!("1:name=systemd:/x\n0::/system.slice/cfc-app-{ID}.service\n");
        assert_eq!(tree_id(&hybrid), Some(ID));
    }

    #[test]
    fn other_cgroups_are_not_trees() {
        for body in [
            "0::/user.slice/user-1000.slice/session-2.scope\n".to_string(),
            "0::/system.slice/sshd.service\n".to_string(),
            format!("0::/user.slice/cfc-app-{ID}.service\n"),
            format!("0::/system.slice/cfc-app-{}.service\n", &ID[..31]),
            format!("0::/system.slice/cfc-app-{}.service\n", ID.to_uppercase()),
            format!("1:name=systemd:/system.slice/cfc-app-{ID}.service\n"),
        ] {
            assert_eq!(tree_id(&body), None, "{body}");
        }
    }

    /// The manifest is only trusted under the same checks the CLI's gate
    /// applies; a tree whose manifest fails them is refused everything.
    #[test]
    fn an_unusable_manifest_approves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let control = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir(control.join(ID)).unwrap();
        std::fs::write(
            control.join(ID).join("manifest.json"),
            format!(
                r#"{{"id":"{ID}","runtime":"/r","allow":["203.0.113.7"],"command":["/app/p"]}}"#
            ),
        )
        .unwrap();
        let trees = Trees::at(control.clone());
        let tree = trees.by_id(ID).unwrap();
        // A test temp dir is owned by the test user, so it is never sealed
        // unless the test runs as root over a root-owned tree.
        let sealed = cfc_core::exe_path::is_root_sealed(&control.join(ID).join("manifest.json"))
            .unwrap_or(false);
        if sealed {
            assert_eq!(tree.allow, vec!["203.0.113.7".parse::<IpAddr>().unwrap()]);
        } else {
            assert!(tree.allow.is_empty());
            assert!(!tree.approves("203.0.113.7".parse().unwrap()));
        }
        // A tree with no manifest at all is refused everything too.
        let missing = Trees::at(control.join("absent"));
        assert!(missing.by_id(ID).unwrap().allow.is_empty());
    }

    #[test]
    fn the_manifest_fields_the_daemon_reads() {
        let m: Manifest = serde_json::from_str(&format!(
            r#"{{"id":"{ID}","runtime":"/r","allow":["203.0.113.7","2001:db8::7"],"command":["/app/p"]}}"#
        ))
        .unwrap();
        assert_eq!(m.id, ID);
        assert_eq!(m.allow.len(), 2);
    }
}
