//! Executable path diagnostics and explicit policy targets.
//!
//! Rule matching compares the stored path with the canonical mapped image
//! reported by `/proc/<pid>/exe`. New policy writes use [`resolve_policy`]:
//! the operator must name that target explicitly. An alias is refused instead
//! of silently storing its current target, because retargeting an alias could
//! otherwise leave a plausible Deny attached to an obsolete version.
//!
//! [`resolve`] remains a diagnostic helper for callers that intentionally
//! snapshot a current target, such as the shipped system-service bundles.
//! Its best-effort classification is not sufficient to validate user policy.
//!
//! A missing absolute target is accepted only when its existing ancestry does
//! not require rewriting and no unresolved symlink is present. This supports
//! policies prepared before installation. If that path later becomes an
//! alias, the operator must review it and select the mapped target explicitly.
//!
//! Stored paths remain fixed targets. Older rules did not preserve the
//! originally typed alias, so that intent cannot be reconstructed or migrated
//! automatically. Nothing here follows a retargeted alias at exec time, pins
//! an inode, or attests a future installation. Validation runs at policy entry,
//! never on the packet path.

use std::path::{Path, PathBuf};

/// What resolving `path` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    /// The path was already the one the kernel will report.
    Unchanged(PathBuf),
    /// Resolved to a different path; a diagnostic caller may select this target.
    ///
    /// Carries the original so a caller can tell the user what changed -
    /// silently rewriting what someone typed is its own kind of surprise.
    Rewritten { from: PathBuf, to: PathBuf },
    /// Nothing is there to resolve. The path is kept in its component form
    /// (trailing and repeated separators and interior `.` removed); a rule
    /// using it will not match until the file exists, and may not match then
    /// either.
    Missing(PathBuf),
    /// The directories exist and resolve, but the file itself does not.
    ///
    /// Split out from both neighbours because it is both things at once and
    /// collapsing it into either loses something: reported as `Rewritten` it
    /// claims a path the kernel does not report (nothing is there), and
    /// reported as `Missing` it throws away the directory resolution that makes
    /// the stored path right once the program is installed.
    RewrittenButMissing { from: PathBuf, to: PathBuf },
    /// Not an absolute path. `/proc/<pid>/exe` is always absolute, so a
    /// relative rule path can never match anything.
    Relative(PathBuf),
}

impl Resolved {
    /// Consumes into the path to store.
    pub fn into_path(self) -> PathBuf {
        match self {
            Self::Unchanged(p) | Self::Missing(p) | Self::Relative(p) => p,
            Self::Rewritten { to, .. } | Self::RewrittenButMissing { to, .. } => to,
        }
    }

    /// True when a rule built from this will not match anything as it stands.
    pub fn is_inert(&self) -> bool {
        matches!(
            self,
            Self::Missing(_) | Self::Relative(_) | Self::RewrittenButMissing { .. }
        )
    }

    /// One line for a human, or `None` when there is nothing worth saying.
    ///
    /// Only an `Ok` from [`resolve_policy`] reaches a human, and that is
    /// always `Unchanged` or `Missing`: every other outcome is refused there
    /// with its own message.
    pub fn note(&self) -> Option<String> {
        match self {
            Self::Missing(p) => Some(format!(
                "{} does not exist; the rule is stored as written, and if the \
                 path turns out to be a symlink once the program is installed \
                 it will need rewriting to the real path",
                p.display()
            )),
            _ => None,
        }
    }
}

/// Resolves an executable path the way `/proc/<pid>/exe` reports it.
///
/// Touches the filesystem. Never fails: an unresolvable path comes back in
/// its component form (trailing and repeated separators and interior `.`
/// removed), classified, for the caller to comment on.
pub fn resolve(path: &Path) -> Resolved {
    if !path.is_absolute() {
        return Resolved::Relative(path.to_path_buf());
    }
    // A trailing separator makes `canonicalize` answer ENOTDIR even for a real
    // file, which would report a perfectly good rule as "does not exist" -
    // `Path` comparison is component-wise, so `/usr/bin/curl/` matches
    // `/usr/bin/curl` at packet time regardless. Strip it before asking the
    // filesystem anything, so the diagnostics describe the file rather than
    // the spelling. Rebuilding from components drops it (and repeated `/`
    // and interior `.`, which the comparison ignores anyway).
    let normalized: PathBuf = path.components().collect();
    let path = normalized.as_path();
    match std::fs::canonicalize(path) {
        Ok(real) if real == path => Resolved::Unchanged(real),
        Ok(real) => Resolved::Rewritten {
            from: path.to_path_buf(),
            to: real,
        },
        // The file is not there. Giving up on the whole path here was a real
        // gap: `/bin/notyet` on a usr-merged host would be stored verbatim and
        // stay inert *after* the program was installed, because nothing
        // re-resolves a stored rule - while the note cheerfully promised it
        // would start matching. Resolve the deepest ancestor that does exist
        // and re-attach the missing tail, so the directory half of the
        // usr-merge is handled even when the leaf is absent.
        Err(_) => match resolve_via_ancestor(path) {
            // The file is still not there - that is why we are here - so this is
            // never a plain `Rewritten`. Saying so is what keeps the "you have
            // not installed this" warning that the first version of the ancestor
            // walk silently deleted.
            Some(to) if to != path => Resolved::RewrittenButMissing {
                from: path.to_path_buf(),
                to,
            },
            _ => Resolved::Missing(path.to_path_buf()),
        },
    }
}

/// Validate an explicitly selected executable policy target.
///
/// Refuses aliases, unresolved symlinks and filesystem errors. An absent
/// target with unchanged, resolvable ancestry remains valid for preinstallation.
pub fn resolve_policy(path: &Path) -> Result<Resolved, String> {
    let outcome = resolve(path);
    match &outcome {
        Resolved::Rewritten { from, to } | Resolved::RewrittenButMissing { from, to } => {
            return Err(format!(
                "executable policy must name the canonical target explicitly: {} \
                 resolves to {}; review that target and submit it instead. \
                 Rules do not follow retargeted aliases",
                from.display(),
                to.display()
            ));
        }
        Resolved::Relative(path) => {
            return Err(format!(
                "executable policy path {} must be absolute",
                path.display()
            ));
        }
        Resolved::Missing(path) => {
            if path
                .components()
                .any(|part| part == std::path::Component::ParentDir)
            {
                return Err(
                    "a missing executable policy target cannot contain unresolved `..`".into(),
                );
            }
            // canonicalize() cannot distinguish an absent future file from a
            // dangling alias. Inspect the nearest existing component without
            // following it; only a real directory can vouch for the missing tail.
            for ancestor in path.ancestors() {
                match std::fs::symlink_metadata(ancestor) {
                    Ok(metadata) if metadata.is_dir() && ancestor != path => break,
                    Ok(_) => {
                        return Err(format!(
                            "executable policy target {} cannot be resolved; {} is not \
                         an unchanged directory ancestor",
                            path.display(),
                            ancestor.display()
                        ))
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => {
                        return Err(format!(
                            "cannot resolve executable policy target {}: {error}",
                            path.display()
                        ))
                    }
                }
            }
        }
        Resolved::Unchanged(_) => {}
    }
    Ok(outcome)
}

/// Canonicalises the longest existing prefix of `path` and re-appends the rest.
///
/// Returns `None` when no ancestor resolves, or when the components that would
/// have to be re-attached contain anything that cannot be reasoned about
/// without touching the filesystem - `..` past an unresolved component would
/// mean guessing.
fn resolve_via_ancestor(path: &Path) -> Option<PathBuf> {
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    let mut cursor = path;
    loop {
        let parent = cursor.parent()?;
        let name = cursor.file_name()?;
        if name == ".." {
            return None;
        }
        tail.push(name);
        // `is_dir()` matters: an ancestor that resolves to a *file* would
        // otherwise yield a path nothing can ever occupy - `/usr/bin/curl` is a
        // binary, so `/usr/bin/curl/plugins/tool` is not a place - and that was
        // reported as a confident rewrite.
        if let Ok(real) = std::fs::canonicalize(parent) {
            if !real.is_dir() {
                return None;
            }
            let mut out = real;
            for part in tail.iter().rev() {
                out.push(part);
            }
            return Some(out);
        }
        cursor = parent;
    }
}

/// Whether a *directory* on the way to an executable is sealed against
/// non-root replacement.
///
/// Root-owned and not group/world-writable, or root-owned, world-writable and
/// **sticky** - the `/tmp` shape, where a non-root user still cannot rename
/// or remove root's files. A pure function of (uid, mode) so the policy can
/// be tested exhaustively without root or a filesystem that can express
/// every case.
///
/// This pair started life in the daemon's BPF-object vetting and moved here
/// when rule hash-binding needed the identical judgment: "can a non-root
/// user swap the bytes behind this path" is one question, and two copies of
/// its answer had already drifted apart once elsewhere in this codebase.
pub fn dir_is_sealed(uid: u32, mode: u32) -> bool {
    uid == 0 && (mode & 0o022 == 0 || mode & 0o1000 != 0)
}

/// Whether the file itself is sealed. No sticky exception: the bit means
/// nothing on a regular file.
pub fn file_is_sealed(uid: u32, mode: u32) -> bool {
    uid == 0 && mode & 0o022 == 0
}

/// Whether nothing short of root can replace the bytes behind `path`.
///
/// True only when the file *and every ancestor directory* pass the sealed
/// tests above: a root-owned file under a directory someone else can rename
/// is not a sealed file. Callers must supply an absolute resolved path.
/// Symlinks do not qualify: following a replacement link could judge a
/// different image while granting trust to the original pathname.
///
/// Owner and mode bits only. A program image the daemon will trust by its
/// path also needs [`is_root_sealed_image`], which refuses files on mounts a
/// user can make. Callers: the CLI's confinement gate and the daemon's
/// `confinement::read_manifest`, for manifests under `/run` (a `nosuid`
/// tmpfs), and the CLI's launcher-binary check.
///
/// Errors are the caller's to interpret: a path that cannot even be stat'd
/// is certainly not sealed, but *why* it cannot matters differently to a
/// daemon (process may have exited) and a CLI (typo).
pub fn is_root_sealed(path: &std::path::Path) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt as _;

    if !path.is_absolute() {
        return Ok(false);
    }
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || !file_is_sealed(meta.uid(), meta.mode()) {
        return Ok(false);
    }
    for dir in path.ancestors().skip(1) {
        let m = std::fs::symlink_metadata(dir)?;
        if !m.is_dir() || !dir_is_sealed(m.uid(), m.mode()) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The mount table of init's mount namespace.
///
/// The daemon's own table cannot answer "could a user have mounted this": in
/// the private namespace of a `NoNewPrivileges=` unit, systemd mounts every
/// filesystem `nosuid` (systemd.exec(5)). The unit's namespace is a copy of
/// init's, so a path names the same mount point in both.
pub const HOST_MOUNTINFO: &str = "/proc/1/mountinfo";

/// The mount that holds a path, from one line of a `mountinfo` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mount {
    /// `major:minor` of the filesystem: the pair `/proc/<pid>/maps` shows for
    /// a file mapped from it, btrfs subvolumes included.
    pub dev: (u32, u32),
    /// Mounted `nosuid`. Every mount a non-root user can make has it
    /// (udisks, fstab `user` entries, fusermount), and on such a mount the
    /// owner and mode bits are whatever the user wrote into the image.
    pub nosuid: bool,
    /// An overlayfs mount. A file mapped from one shows the device of the
    /// layer that holds it, not the overlay's.
    pub overlay: bool,
}

/// The mount in `mountinfo` (the text of a `/proc/<pid>/mountinfo`) that
/// holds the absolute, resolved `path`: the longest mount point that is a
/// prefix of it, and of several mounts stacked there the top one. `None`
/// when no line covers the path.
pub fn mount_holding(mountinfo: &str, path: &Path) -> Option<Mount> {
    struct Line<'a> {
        id: &'a str,
        parent: &'a str,
        point: PathBuf,
        mount: Mount,
    }
    let lines: Vec<Line> = mountinfo
        .lines()
        .filter_map(|line| {
            let (fields, fs) = line.split_once(" - ")?;
            let mut fields = fields.split(' ');
            let (id, parent) = (fields.next()?, fields.next()?);
            let (major, minor) = fields.next()?.split_once(':')?;
            let point = unescape_mount_field(fields.nth(1)?);
            let nosuid = fields.next()?.split(',').any(|option| option == "nosuid");
            Some(Line {
                id,
                parent,
                point,
                mount: Mount {
                    dev: (major.parse().ok()?, minor.parse().ok()?),
                    nosuid,
                    overlay: fs.split(' ').next() == Some("overlay"),
                },
            })
        })
        .filter(|line| path.starts_with(&line.point))
        .collect();
    let depth = lines.iter().map(|l| l.point.components().count()).max()?;
    let stack: Vec<&Line> = lines
        .iter()
        .filter(|l| l.point.components().count() == depth)
        .collect();
    // The top of a stack is the one no other mount there sits on.
    stack
        .iter()
        .rev()
        .find(|l| !stack.iter().any(|other| other.parent == l.id))
        .map(|l| l.mount)
}

/// A mount point as `mountinfo` prints it, with space, tab, newline and
/// backslash written as three-digit octal escapes.
pub fn unescape_mount_field(field: &str) -> PathBuf {
    use std::os::unix::ffi::OsStringExt as _;
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escaped = (bytes[i] == b'\\')
            .then(|| bytes.get(i + 1..i + 4))
            .flatten()
            .and_then(|digits| u8::from_str_radix(std::str::from_utf8(digits).ok()?, 8).ok());
        match escaped {
            Some(byte) => {
                out.push(byte);
                i += 4;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    PathBuf::from(std::ffi::OsString::from_vec(out))
}

/// [`is_root_sealed`], and the host mounts the file without `nosuid`, so no
/// user mounted it. For a program image whose path the daemon will trust:
/// the prompt binding's choice between a path-keyed and a hash-bound Allow,
/// and the packet worker's flow key for an image with no digest. An
/// unreadable mount table reads as an error.
pub fn is_root_sealed_image(path: &Path) -> std::io::Result<bool> {
    if !is_root_sealed(path)? {
        return Ok(false);
    }
    let mounts = std::fs::read_to_string(HOST_MOUNTINFO)?;
    Ok(mount_holding(&mounts, path).is_some_and(|mount| !mount.nosuid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn policy_paths_require_explicit_fixed_targets() {
        let directory = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(directory.path()).unwrap();
        let target = base.join("target");
        let replacement = base.join("replacement");
        std::fs::write(&target, b"local test data").unwrap();
        std::fs::write(&replacement, b"local replacement data").unwrap();
        let alias = base.join("alias");
        std::os::unix::fs::symlink(&target, &alias).unwrap();
        assert!(
            resolve_policy(&alias).is_err(),
            "New policy must refuse an alias"
        );
        std::fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&replacement, &alias).unwrap();
        assert!(
            resolve_policy(&alias).is_err(),
            "Retargeting cannot silently select a new policy target"
        );

        let directory_alias = base.join("directory-alias");
        std::os::unix::fs::symlink(&base, &directory_alias).unwrap();
        assert!(resolve_policy(&directory_alias.join("not-installed")).is_err());
        let dangling = base.join("dangling");
        std::os::unix::fs::symlink(base.join("absent"), &dangling).unwrap();
        assert!(resolve_policy(&dangling).is_err());
        assert!(resolve_policy(&dangling.join("child")).is_err());
        assert!(resolve_policy(&target.join("not-a-directory")).is_err());
        assert!(resolve_policy(Path::new("relative")).is_err());
        assert!(resolve_policy(&base.join("absent/../target")).is_err());

        assert_eq!(
            resolve_policy(&target).unwrap(),
            Resolved::Unchanged(target)
        );
        let missing = base.join("future-directory/future-program");
        assert_eq!(
            resolve_policy(&missing).unwrap(),
            Resolved::Missing(missing)
        );
    }

    #[test]
    fn a_symlinked_path_is_rewritten_to_its_target() {
        // The usr-merge case, built rather than assumed: a rule written for the
        // link would never match, because /proc reports the target.
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real-binary");
        std::fs::write(&real, b"#!/bin/sh\n").expect("write");
        let link = dir.path().join("link-to-binary");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        match resolve(&link) {
            Resolved::Rewritten { from, to } => {
                assert_eq!(from, link);
                assert_eq!(to, std::fs::canonicalize(&real).expect("canon"));
            }
            other => panic!("expected a rewrite, got {other:?}"),
        }
    }

    #[test]
    fn a_symlinked_parent_directory_is_rewritten_too() {
        // `/bin -> usr/bin` is a *directory* symlink, which is exactly the
        // shape of the usr-merge and the one a caller is least likely to spot.
        let dir = tempfile::tempdir().expect("tempdir");
        let realdir = dir.path().join("usr-bin");
        std::fs::create_dir(&realdir).expect("mkdir");
        std::fs::write(realdir.join("curl"), b"x").expect("write");
        let linkdir = dir.path().join("bin");
        std::os::unix::fs::symlink(&realdir, &linkdir).expect("symlink");

        let outcome = resolve(&linkdir.join("curl"));
        assert!(
            matches!(outcome, Resolved::Rewritten { .. }),
            "got {outcome:?}"
        );
        assert_eq!(
            outcome.into_path(),
            std::fs::canonicalize(realdir.join("curl")).expect("canon")
        );
    }

    #[test]
    fn an_already_canonical_path_is_left_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = std::fs::canonicalize(dir.path()).expect("canon").join("f");
        std::fs::write(&real, b"x").expect("write");
        assert_eq!(resolve(&real), Resolved::Unchanged(real.clone()));
        assert!(resolve(&real).note().is_none(), "nothing to tell the user");
    }

    #[test]
    fn a_missing_path_is_kept_and_flagged() {
        // Writing a rule for a program you are about to install is legitimate;
        // refusing it would be worse than storing it. But it is inert until the
        // file exists, and the caller has to be able to say so.
        let p = PathBuf::from("/nonexistent-8f2c1a/curl");
        let outcome = resolve(&p);
        assert_eq!(outcome, Resolved::Missing(p.clone()));
        assert!(outcome.is_inert());
        assert!(outcome.note().expect("a note").contains("does not exist"));
        assert_eq!(outcome.into_path(), p);
    }

    #[test]
    fn a_missing_leaf_under_a_symlinked_directory_still_resolves() {
        // The gap the first version left, and the one that matters most: on a
        // usr-merged host `/bin` is a symlink, so a rule written for a program
        // not yet installed (`/bin/mytool`) was stored verbatim and stayed
        // inert *after* installation - nothing re-resolves a stored rule.
        let dir = tempfile::tempdir().expect("tempdir");
        let realdir = dir.path().join("usr-bin");
        std::fs::create_dir(&realdir).expect("mkdir");
        let linkdir = dir.path().join("bin");
        std::os::unix::fs::symlink(&realdir, &linkdir).expect("symlink");

        let wanted = linkdir.join("not-installed-yet");
        let outcome = resolve(&wanted);
        assert!(
            matches!(outcome, Resolved::RewrittenButMissing { .. }),
            "the existing parent must still be resolved, and the absent file \
             still reported: {outcome:?}"
        );
        let stored = outcome.into_path();
        assert_eq!(
            stored,
            std::fs::canonicalize(&realdir)
                .expect("canon")
                .join("not-installed-yet")
        );

        // And once the program is installed, that stored path is exactly what
        // canonicalize reports - which is what /proc will report too.
        std::fs::write(realdir.join("not-installed-yet"), b"x").expect("write");
        assert_eq!(
            stored,
            std::fs::canonicalize(realdir.join("not-installed-yet")).expect("canon")
        );
    }

    #[test]
    fn a_not_yet_installed_program_is_still_flagged_even_when_the_directory_resolves() {
        // The ancestor walk was added so `/bin/mytool` would be stored as
        // `/usr/bin/mytool`. It also silently turned "you have not installed
        // this" into a confident rewrite, so the only warning a user ever got
        // about a missing program disappeared - on exactly the usr-merged host
        // the walk exists for.
        let dir = tempfile::tempdir().expect("tempdir");
        let realdir = dir.path().join("usr-bin");
        std::fs::create_dir(&realdir).expect("mkdir");
        std::os::unix::fs::symlink(&realdir, dir.path().join("bin")).expect("symlink");

        let outcome = resolve(&dir.path().join("bin").join("not-installed"));
        assert!(
            matches!(outcome, Resolved::RewrittenButMissing { .. }),
            "both facts must survive: {outcome:?}"
        );
        assert!(
            outcome.is_inert(),
            "a rule for a program that is not there matches nothing, resolved or not"
        );
        // Still stored against the resolved directory, which is the point.
        assert_eq!(
            outcome.into_path(),
            std::fs::canonicalize(&realdir)
                .expect("canon")
                .join("not-installed")
        );
    }

    #[test]
    fn an_ancestor_that_is_a_file_is_not_a_place_anything_can_live() {
        // `/usr/bin/curl` is a binary, so `/usr/bin/curl/plugins/tool` is not a
        // path - and reporting it as a resolved rewrite told the operator a rule
        // was fine when it could never fire.
        let dir = tempfile::tempdir().expect("tempdir");
        let realdir = dir.path().join("usr-bin");
        std::fs::create_dir(&realdir).expect("mkdir");
        std::fs::write(realdir.join("curl"), b"x").expect("write");
        std::os::unix::fs::symlink(&realdir, dir.path().join("bin")).expect("symlink");

        let outcome = resolve(
            &dir.path()
                .join("bin")
                .join("curl")
                .join("plugins")
                .join("tool"),
        );
        assert!(matches!(outcome, Resolved::Missing(_)), "{outcome:?}");
        assert!(outcome.is_inert());
    }

    #[test]
    fn a_path_with_no_resolvable_ancestor_is_still_missing() {
        let outcome = resolve(Path::new("/nonexistent-4b1e9c/deeper/still/prog"));
        assert!(matches!(outcome, Resolved::Missing(_)), "{outcome:?}");
        assert!(outcome.is_inert());
    }

    #[test]
    fn a_trailing_slash_does_not_produce_a_false_warning() {
        // canonicalize answers ENOTDIR for `/usr/bin/curl/`, which the first
        // version reported as "does not exist" - a scary warning about a rule
        // that matches perfectly well, because PathBuf equality is
        // component-wise and the trailing slash is not a component.
        let dir = tempfile::tempdir().expect("tempdir");
        let f = dir.path().join("prog");
        std::fs::write(&f, b"x").expect("write");
        let with_slash = PathBuf::from(format!("{}/", f.display()));

        let outcome = resolve(&with_slash);
        assert!(
            !outcome.is_inert(),
            "a real file must not be reported as missing: {outcome:?}"
        );
        assert_eq!(
            outcome.into_path(),
            std::fs::canonicalize(&f).expect("canon")
        );
        // A missing path is kept in its component form.
        assert_eq!(
            resolve(Path::new("/nonexistent-77c1//./curl/")),
            Resolved::Missing(PathBuf::from("/nonexistent-77c1/curl"))
        );
    }

    #[test]
    fn a_relative_path_can_never_match() {
        let outcome = resolve(Path::new("bin/curl"));
        assert!(matches!(outcome, Resolved::Relative(_)));
        assert!(outcome.is_inert());
    }
}

#[cfg(test)]
mod seal_tests {
    use super::*;

    #[test]
    fn the_sealed_bit_tests_match_the_loader_policy() {
        // File: root-owned, not group/world-writable. These are the exact
        // cases the BPF-object vetting was proven against; the predicate
        // moved here, the truth table must not move with it.
        assert!(file_is_sealed(0, 0o100644));
        assert!(file_is_sealed(0, 0o100600));
        assert!(!file_is_sealed(1000, 0o100644), "non-root owner");
        assert!(!file_is_sealed(0, 0o100664), "group-writable");
        assert!(!file_is_sealed(0, 0o100666), "world-writable");

        // Directory: same, plus the sticky exception for the /tmp shape.
        assert!(dir_is_sealed(0, 0o040755));
        assert!(dir_is_sealed(0, 0o041777), "sticky world-writable is /tmp");
        assert!(!dir_is_sealed(0, 0o040777), "world-writable, no sticky");
        assert!(!dir_is_sealed(1000, 0o040755), "non-root owner");
    }

    #[test]
    fn a_users_own_file_is_not_sealed() {
        // A temp dir is owned by the running (non-root) user, so both the
        // file and its parent fail the seal - the exact shape of
        // ~/.local/bin that hash-binding exists for. (Under root the parent
        // would pass; the file check still runs, so the assertion holds
        // unless the whole ancestry is root-sealed, which a fresh tempdir
        // under /tmp never is: /tmp itself is sticky, but the tempdir is
        // mode 700 and owned by whoever runs the tests.)
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("tool");
        std::fs::write(&file, b"#!/bin/sh\n").expect("write");
        let sealed = is_root_sealed(&file).expect("stat succeeds");
        if euid() == Some(0) {
            // Under root the ownership half passes and the verdict depends
            // on the tempdir's mode alone; the test would assert nothing
            // reliable, so it asserts nothing at all.
            return;
        }
        assert!(
            !sealed,
            "a user-owned file under a user-owned dir is not sealed"
        );
    }

    #[test]
    fn a_missing_path_is_an_error_not_a_verdict() {
        assert!(is_root_sealed(std::path::Path::new("/nonexistent/cfc-x")).is_err());
    }

    #[test]
    fn a_root_owned_file_on_a_nosuid_mount_is_sealed_but_not_an_image() {
        // /proc/version is a root-owned 0444 regular file under root-owned
        // 0555 /proc, and procfs is mounted nosuid: the CLI's manifests on
        // the /run tmpfs have the same shape and must stay sealed.
        let file = std::path::Path::new("/proc/version");
        assert!(is_root_sealed(file).expect("stat succeeds"));
        assert!(!is_root_sealed_image(file).expect("mount table readable"));
        let usr = std::path::Path::new("/usr/bin/env");
        if is_root_sealed(usr).unwrap_or(false) {
            assert!(
                is_root_sealed_image(usr).unwrap(),
                "/usr/bin is not nosuid on the host"
            );
        }
    }

    /// Lines in the shape of `/proc/<pid>/mountinfo`, as init sees them.
    const HOST: &str = "\
33 2 0:30 /@ / rw,relatime shared:1 - btrfs /dev/nvme1n1p2 rw,subvol=/@
31 33 0:28 / /run rw,nosuid,nodev,relatime shared:12 - tmpfs run rw,mode=755
90 31 0:61 / /run/media/u/My\\040Disk rw,nosuid,nodev,relatime shared:50 - ext4 /dev/loop0 rw
91 33 7:0 / /data rw,relatime shared:51 - ext4 /dev/sdb1 rw
92 91 0:70 / /data rw,nosuid,nodev,relatime shared:52 - fuse.sshfs u@h: rw,user_id=1000
";

    #[test]
    fn the_mount_holding_a_path_is_the_longest_prefix_and_the_top_of_its_stack() {
        let at = |path: &str| mount_holding(HOST, std::path::Path::new(path)).unwrap();
        let root = Mount {
            dev: (0, 30),
            nosuid: false,
            overlay: false,
        };
        assert_eq!(at("/usr/bin/env"), root);
        assert_eq!(at("/"), root);
        assert_eq!(at("/runner/x"), root, "a prefix is whole components");
        assert!(at("/run/colony-firewall-apps/x/manifest.json").nosuid);
        // A mount point with a space is printed as \040.
        let disk = at("/run/media/u/My Disk/usr/lib/libz.so.1");
        assert_eq!(disk.dev, (0, 61));
        assert!(disk.nosuid);
        // The user's sshfs sits on top of root's /data mount.
        let data = at("/data/lib/x.so");
        assert_eq!(data.dev, (0, 70));
        assert!(data.nosuid);
        assert!(mount_holding(HOST, std::path::Path::new("relative")).is_none());
        let overlay = "1 0 0:40 / / rw - overlay overlay rw,lowerdir=/a\n";
        assert!(
            mount_holding(overlay, std::path::Path::new("/usr"))
                .unwrap()
                .overlay
        );
    }

    #[test]
    fn the_host_table_decides_not_the_unit_namespace() {
        // Inside a NoNewPrivileges= unit every mount reads nosuid; that view
        // would refuse /usr/bin. The host's view is the one consulted.
        let unit_view = HOST.replace("/ rw,relatime", "/ ro,nosuid,relatime");
        let usr = std::path::Path::new("/usr/bin/env");
        assert!(mount_holding(&unit_view, usr).unwrap().nosuid);
        assert!(!mount_holding(HOST, usr).unwrap().nosuid);
        assert_eq!(HOST_MOUNTINFO, "/proc/1/mountinfo");
    }

    /// From /proc/self/status - no libc dependency for one call.
    fn euid() -> Option<u32> {
        std::fs::read_to_string("/proc/self/status")
            .ok()?
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))?
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok()
    }
}
