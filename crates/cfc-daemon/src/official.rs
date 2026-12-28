//! Is the peer on a control connection the installed Colony Firewall app or
//! tray?
//!
//! Only those two programs (and root) may change the firewall. The daemon
//! cannot ask a process who it is, so it checks what the kernel says about
//! the process holding the connection, in this order:
//!
//! 1. its start time matches the one captured at accept (the "before" read);
//! 2. it runs in the host mount and user namespaces, so no private mount or
//!    user namespace can show it a different `/usr/bin`;
//! 3. it is not traced, runs under no seccomp filter (a filter can make
//!    the prologue's `close_range` report success without closing
//!    anything) and its effective uid is the connection's uid;
//! 4. it is non-dumpable, which is the mark `seal_official_process` leaves:
//!    the kernel hands the files under `/proc/<pid>` to root exactly then;
//! 5. its image is, by device and inode, one of the allowlisted binaries,
//!    and that binary is root-owned, not group/other-writable, in root-owned
//!    directories nobody else can write (re-checked on every call, so an
//!    upgraded binary counts and the old, deleted image does not);
//! 6. it holds the client end of *this* connection itself, on a descriptor
//!    above stderr (the prologue closed every inherited one);
//! 7. every executable file mapping comes from a sealed path on a host mount
//!    no user made (not `nosuid` in init's mount table), and from the device
//!    of that mount, which refuses an `LD_PRELOAD` or `LD_AUDIT` library
//!    loaded from the user's files, from a disk image or FUSE tree the user
//!    mounted, or from such a mount since detached;
//! 8. its start time still matches (the "after" read), so none of the above
//!    was read from a process that replaced it under the same pid.
//!
//! Steps 4 and 6 close the plain exec-after-connect route: connect, write a
//! whole request, then exec the official binary with the socket inherited.
//! That process has not run the prologue yet, or has closed the inherited
//! connection by the time it is sealed.
//!
//! They do not close a variant: a helper that kept a copy of that socket can
//! hand it back to the sealed process (the app and tray accept D-Bus messages
//! from any same-user process, and D-Bus carries descriptors) while it
//! writes a request on it. Step 6 then sees the process holding the
//! connection. Binding each request to its sender (SO_PASSCRED) or trusting
//! a connect-time credential (setgid binaries) would; see docs/guide/hardening.md.
//!
//! What it cannot see: code already running inside the official image that
//! moved itself into anonymous memory or into a shared mapping of a deleted
//! file such as a memfd (such executable mappings are not judged, GPU drivers
//! JIT into them), code a tracer wrote into the image before the prologue ran
//! and then detached (Yama's default `ptrace_scope = 1` lets a program trace
//! its own child from `exec`; see [`ptrace_scope_warning`]), synthetic input to the GUI, and a library
//! deleted from a directory of the same filesystem that a private mount
//! namespace showed at a sealed path (a deleted mapping is judged by its
//! directory and device only). See docs/guide/hardening.md.

use crate::ipc::PeerId;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

/// Packaged default for `[ipc] official_clients`: the installed GUI and tray.
pub const DEFAULT_CLIENTS: [&str; 2] =
    ["/usr/bin/colony-firewall", "/usr/bin/colony-firewall-tray"];

/// The startup warning for a Yama `ptrace_scope` (the contents of
/// `/proc/sys/kernel/yama/ptrace_scope`, `None` without Yama) that lets a
/// same-user program trace the app or tray from `exec`, patch it before it
/// seals itself and detach. No later check can see a past trace; only
/// scope 2 (tracing needs `CAP_SYS_PTRACE`, `PTRACE_TRACEME` included) or 3
/// closes that route.
pub fn ptrace_scope_warning(scope: Option<&str>) -> Option<String> {
    let level = scope.and_then(|s| s.trim().parse::<u8>().ok());
    if level.is_some_and(|level| level >= 2) {
        return None;
    }
    let shown = level.map_or_else(|| "unavailable".to_string(), |level| level.to_string());
    Some(format!(
        "kernel.yama.ptrace_scope is {shown}: a program of the desktop user can start the \
         installed app or tray under ptrace, change its code before it seals itself and \
         make changes as it. Set kernel.yama.ptrace_scope = 2 to close that route (see \
         docs/guide/hardening.md)"
    ))
}

/// Checks `peer` against `allowlist`. Blocking (reads `/proc` and asks
/// sock_diag): call it from `spawn_blocking`. `Ok` carries the matched
/// allowlist entry; `Err` a reason fit to show the user.
pub fn check(peer: &PeerId, allowlist: &[PathBuf]) -> Result<PathBuf, String> {
    let pid = peer
        .pid
        .filter(|pid| *pid > 0)
        .ok_or("the caller's process id is unknown")? as u32;
    let (Some(start), Some(sock_ino)) = (peer.starttime, peer.sock_ino) else {
        return Err("the caller's process could not be identified".into());
    };
    bracketed(pid, start, crate::process_resolve::read_starttime, || {
        inspect(pid, peer.uid, sock_ino, allowlist)
    })
}

/// Runs `body` between two start-time reads that must both match `expected`.
fn bracketed<T>(
    pid: u32,
    expected: u64,
    read: impl Fn(u32) -> Option<u64>,
    body: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    const GONE: &str = "the caller exited, or its process id now names another process";
    if read(pid) != Some(expected) {
        return Err(GONE.into());
    }
    let outcome = body()?;
    if read(pid) != Some(expected) {
        return Err(GONE.into());
    }
    Ok(outcome)
}

fn inspect(pid: u32, uid: u32, sock_ino: u64, allowlist: &[PathBuf]) -> Result<PathBuf, String> {
    let proc = PathBuf::from(format!("/proc/{pid}"));
    for ns in ["mnt", "user"] {
        let theirs = std::fs::read_link(proc.join("ns").join(ns));
        let host = std::fs::read_link(Path::new("/proc/1/ns").join(ns));
        match (theirs, host) {
            (Ok(theirs), Ok(host)) if theirs == host => {}
            _ => return Err(format!("the caller runs in a private {ns} namespace")),
        }
    }
    let status = std::fs::read_to_string(proc.join("status"))
        .map_err(|e| format!("the caller's status is unreadable ({e})"))?;
    status_is_clean(&status, uid)?;
    // The kernel gives a non-dumpable process's /proc files to root (the
    // directory itself keeps the owner's uid, so a file inside is asked).
    let owner = std::fs::metadata(proc.join("status"))
        .map_err(|e| format!("the caller's /proc entry is unreadable ({e})"))?
        .uid();
    if owner != 0 {
        let image = std::fs::read_link(proc.join("exe")).unwrap_or_default();
        return Err(why_not_sealed(&image).into());
    }
    let matched = image_matches(&proc, allowlist)?;
    holds_connection(&proc, sock_ino)?;
    let mounts = std::fs::read_to_string(cfc_core::exe_path::HOST_MOUNTINFO)
        .map_err(|e| format!("the host's mount table is unreadable ({e})"))?;
    maps_are_sealed(
        &std::fs::read_to_string(proc.join("maps"))
            .map_err(|e| format!("the caller's memory map is unreadable ({e})"))?,
        &mounts,
    )?;
    Ok(matched)
}

/// Why the caller running `image` is not one that sealed itself.
fn why_not_sealed(image: &Path) -> &'static str {
    // cfc never does, and there is nothing wrong with it.
    if image.file_name().is_some_and(|name| name == "cfc") {
        return "cfc changes nothing unless root runs it";
    }
    "the caller did not seal itself at startup (an old or modified build; \
     restart the app after an upgrade)"
}

/// `TracerPid` is 0, no seccomp filter is installed and the effective uid
/// is `uid`.
///
/// A filter survives `exec`, so a program can install one that answers
/// `close_range` and `close` with success and then exec the official binary:
/// its prologue "closes" an inherited connection that stays open. The app
/// and tray never install one. A kernel built without seccomp has no
/// `Seccomp:` line and cannot run a filter either.
fn status_is_clean(status: &str, uid: u32) -> Result<(), String> {
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::split_whitespace)
    };
    let tracer = field("TracerPid:").and_then(|mut v| v.next()?.parse::<u32>().ok());
    match tracer {
        Some(0) => {}
        Some(_) => return Err("the caller is being traced".into()),
        None => return Err("the caller's status has no TracerPid".into()),
    }
    if field("Seccomp:")
        .and_then(|mut v| v.next())
        .is_some_and(|mode| mode != "0")
    {
        return Err(
            "the caller runs under a seccomp filter, which the app and tray never install".into(),
        );
    }
    let effective = field("Uid:").and_then(|mut v| v.nth(1)?.parse::<u32>().ok());
    if effective != Some(uid) {
        return Err("the caller's effective uid is not the connection's uid".into());
    }
    Ok(())
}

/// The running image is one of the sealed allowlist entries, by dev/ino.
fn image_matches(proc: &Path, allowlist: &[PathBuf]) -> Result<PathBuf, String> {
    // stat follows the magic link to the mapped inode, even a deleted one.
    let image = std::fs::metadata(proc.join("exe"))
        .map_err(|e| format!("the caller's executable is unreadable ({e})"))?;
    let key = (image.dev(), image.ino());
    if let Some(entry) = allowlist
        .iter()
        .find(|entry| sealed_identity(entry) == Some(key))
    {
        return Ok(entry.clone());
    }
    let shown = std::fs::read_link(proc.join("exe")).unwrap_or_default();
    let name = shown
        .to_string_lossy()
        .trim_end_matches(crate::process_resolve::DELETED_SUFFIX)
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string();
    Err(
        match allowlist.iter().find(|entry| {
            entry
                .file_name()
                .is_some_and(|f| f.to_string_lossy() == name)
        }) {
            Some(entry) => format!(
                "this {name} is not the installed {} (restart it after an upgrade)",
                entry.display()
            ),
            None => format!(
                "{} is not an installed Colony Firewall app or tray",
                shown.display()
            ),
        },
    )
}

/// `(dev, ino)` of `path` when it and every ancestor pass the sealed test:
/// a regular file (directories for the ancestors) owned by root and not
/// writable by group or other. No sticky-directory exception: the files the
/// daemon trusts here live in root-owned directories nobody else can write.
/// A file on a mount the host shows `nosuid` is refused whatever its owner:
/// every mount a user can make has the flag (see
/// [`cfc_core::exe_path::Mount::nosuid`]).
pub fn sealed_identity(path: &Path) -> Option<(u64, u64)> {
    let mounts = std::fs::read_to_string(cfc_core::exe_path::HOST_MOUNTINFO).ok()?;
    sealed_identity_on(path, &mounts)
}

/// [`sealed_identity`] against the host mount table `mounts`.
fn sealed_identity_on(path: &Path, mounts: &str) -> Option<(u64, u64)> {
    use cfc_core::exe_path::file_is_sealed;
    if !path.is_absolute() {
        return None;
    }
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file()
        || !file_is_sealed(meta.uid(), meta.mode())
        || cfc_core::exe_path::mount_holding(mounts, path)?.nosuid
    {
        return None;
    }
    for dir in path.ancestors().skip(1) {
        let m = std::fs::symlink_metadata(dir).ok()?;
        if !m.is_dir() || !file_is_sealed(m.uid(), m.mode()) {
            return None;
        }
    }
    Some((meta.dev(), meta.ino()))
}

fn sealed_dir(path: &Path, mounts: &str) -> bool {
    use cfc_core::exe_path::file_is_sealed;
    cfc_core::exe_path::mount_holding(mounts, path).is_some_and(|mount| !mount.nosuid)
        && path.ancestors().all(|dir| {
            std::fs::symlink_metadata(dir)
                .is_ok_and(|m| m.is_dir() && file_is_sealed(m.uid(), m.mode()))
        })
}

/// The process holds the client end of the daemon's connection `sock_ino`
/// on a descriptor of its own above stderr.
fn holds_connection(proc: &Path, sock_ino: u64) -> Result<(), String> {
    let peer = crate::sock_diag::unix_peer_inode(sock_ino)
        .map_err(|e| format!("the connection's client end is unknown (unix_diag: {e})"))?;
    let wanted = format!("socket:[{peer}]");
    let fds = std::fs::read_dir(proc.join("fd"))
        .map_err(|e| format!("the caller's descriptors are unreadable ({e})"))?;
    let held = fds.filter_map(Result::ok).any(|entry| {
        entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
            .is_some_and(|n| n >= 3)
            && std::fs::read_link(entry.path())
                .is_ok_and(|target| target.as_os_str() == wanted.as_str())
    });
    if held {
        Ok(())
    } else {
        Err("the connection is not held by the caller itself".into())
    }
}

/// Every executable file mapping comes from a sealed file.
///
/// The path in a maps line is the kernel's rendering, and for a file on a
/// mount since detached, or on a mount private to the caller's namespace, it
/// names a host path that is not the mapped file. So the line's device must
/// be the one of the host mount (`mounts`, init's table) that path lands on;
/// that table reports the superblock's device, as maps does, btrfs
/// subvolumes included. A live path must then be sealed and be the mapped
/// inode. A deleted path (a library an upgrade replaced while the app ran)
/// must have a sealed parent directory other than `/`. `/` is excluded
/// because memfd and SysV shared memory show up as `/memfd:…` and `/SYSV…`
/// "(deleted)". Anonymous mappings are not judged: GPU drivers JIT into
/// them. Nor is a deleted file that is mapped shared: NVIDIA's driver keeps its
/// code in one, written through one mapping and run through another. It is a
/// memfd, or a file without a name in `/tmp` or `~/.cache/nvidia` where the
/// kernel refuses that. The loader maps every library privately, a memfd named
/// in `LD_PRELOAD` too, so only code that already runs in the program can have
/// made such a mapping. A file that still has its name is judged, because
/// others can write to it.
fn maps_are_sealed(maps: &str, mounts: &str) -> Result<(), String> {
    let mut seen: HashMap<(&str, &str, &str), bool> = HashMap::new();
    for line in maps.lines() {
        let mut fields = line.splitn(6, ' ');
        let (Some(_), Some(perms), Some(_), Some(dev), Some(inode)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        let path = fields.next().unwrap_or_default().trim_start();
        if !perms.contains('x') || !path.starts_with('/') {
            continue;
        }
        let gone = path.strip_suffix(crate::process_resolve::DELETED_SUFFIX);
        if perms.ends_with('s') && gone.is_some() {
            continue;
        }
        // Keyed by the whole identity: the same rendered path can stand for
        // a host file and for a file of a detached mount.
        let ok = *seen.entry((dev, inode, path)).or_insert_with(|| {
            let on_its_mount = |at: &Path| {
                maps_dev(dev).is_some_and(|dev| {
                    cfc_core::exe_path::mount_holding(mounts, at)
                        // shortcut: an overlay maps its layer's device, so
                        // an overlay root (live ISO, composefs) skips the
                        // device test; compare with the layers' devices if
                        // the detached-mount route matters there.
                        .is_some_and(|mount| mount.overlay || mount.dev == dev)
                })
            };
            match gone {
                Some(gone) => Path::new(gone).parent().is_some_and(|dir| {
                    dir != Path::new("/") && sealed_dir(dir, mounts) && on_its_mount(dir)
                }),
                None => {
                    on_its_mount(Path::new(path))
                        && inode.parse::<u64>().is_ok_and(|inode| {
                            sealed_identity_on(Path::new(path), mounts)
                                .is_some_and(|(_, ino)| ino == inode)
                        })
                }
            }
        });
        if !ok {
            return Err(format!("the caller loaded {path}"));
        }
    }
    Ok(())
}

/// The device of a maps line, printed as hexadecimal `major:minor`.
fn maps_dev(field: &str) -> Option<(u32, u32)> {
    let (major, minor) = field.split_once(':')?;
    Some((
        u32::from_str_radix(major, 16).ok()?,
        u32::from_str_radix(minor, 16).ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::process::{Child, Command};

    fn sealed(path: &str) -> bool {
        sealed_identity(Path::new(path)).is_some()
    }

    fn host() -> String {
        std::fs::read_to_string(cfc_core::exe_path::HOST_MOUNTINFO).unwrap()
    }

    /// One root mount on device 0:30 (`00:1e` in maps), not nosuid.
    const ROOT: &str = "1 0 0:30 / / rw,relatime shared:1 - btrfs /dev/sda2 rw\n";

    struct Reaped(Child);
    impl Drop for Reaped {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn spawn(program: &Path) -> Reaped {
        spawn_with(program, &["30"])
    }

    fn spawn_with(program: &Path, args: &[&str]) -> Reaped {
        // A freshly copied binary can be briefly "busy": another test thread
        // forked while its write descriptor was open.
        let mut attempt = 0;
        let child = loop {
            match Command::new(program)
                .args(args)
                .stdin(std::process::Stdio::piped())
                .spawn()
            {
                Ok(child) => break Reaped(child),
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 100 => {
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => panic!("spawning {}: {e}", program.display()),
            }
        };
        // Wait for the exec to land, so /proc/<pid>/exe is the new image.
        let exe = PathBuf::from(format!("/proc/{}/exe", child.0.id()));
        for _ in 0..200 {
            if std::fs::read_link(&exe).is_ok_and(|p| p.ends_with(program.file_name().unwrap())) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        child
    }

    #[test]
    fn cfc_without_sudo_is_not_called_an_old_build() {
        let why = |image| why_not_sealed(Path::new(image));
        assert!(!why("/usr/bin/cfc").contains("old or modified build"));
        assert!(why("/usr/bin/colony-firewall").contains("old or modified build"));
    }

    #[test]
    fn strict_sealed_rejects_sticky_and_group_writable_ancestors() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("tool");
        std::fs::write(&file, b"x").unwrap();
        assert!(!sealed(file.to_str().unwrap()), "user-owned");
        assert!(!sealed("relative/path"));
        assert!(!sealed("/tmp"), "a directory is not an image");
        // /tmp is sticky and world-writable: root-owned, still not sealed.
        assert!(!sealed_dir(Path::new("/tmp"), &host()));
        if sealed("/usr/bin/env") {
            assert!(sealed_dir(Path::new("/usr/bin"), &host()));
        } else {
            eprintln!("skipped: /usr/bin/env is not root-sealed here");
        }
    }

    #[test]
    fn a_root_owned_file_on_a_nosuid_mount_is_not_sealed() {
        // Root-owned 0444 under root-owned 0555 /proc: ownership alone passes.
        // procfs is nosuid, like a disk image a user mounts through udisks.
        assert!(!sealed("/proc/version"));
        let mounts = host();
        assert!(!sealed_dir(Path::new("/proc/sys"), &mounts));
        let proc_dev = cfc_core::exe_path::mount_holding(&mounts, Path::new("/proc"))
            .unwrap()
            .dev;
        let line = format!(
            "7f00-7f01 r-xp 00000000 {:02x}:{:02x} 99 /proc/sys/libgone.so (deleted)\n",
            proc_dev.0, proc_dev.1
        );
        assert!(maps_are_sealed(&line, &mounts).is_err());
    }

    #[test]
    fn the_host_mount_table_decides_nosuid() {
        // Inside the unit every mount reads nosuid; the host's table is the
        // one judged, so /usr/bin stays sealed there.
        if !sealed("/usr/bin/sleep") {
            eprintln!("skipped: /usr/bin/sleep is not root-sealed here");
            return;
        }
        let sleep = Path::new("/usr/bin/sleep");
        assert!(sealed_identity_on(sleep, ROOT).is_some());
        assert!(sealed_dir(Path::new("/usr/bin"), ROOT));
        let unit_view = ROOT.replace("rw,relatime", "ro,nosuid,relatime");
        assert!(sealed_identity_on(sleep, &unit_view).is_none());
        assert!(!sealed_dir(Path::new("/usr/bin"), &unit_view));
    }

    #[test]
    fn a_mapping_from_another_device_than_its_host_mount_is_refused() {
        // A detached FUSE tree or a private tmpfs renders as a host path
        // (/usr/lib/...) but carries its own device.
        let sleep = Path::new("/usr/bin/sleep");
        let Some((_, ino)) = sealed_identity_on(sleep, ROOT) else {
            eprintln!("skipped: /usr/bin/sleep is not root-sealed here");
            return;
        };
        let live = |dev: &str| format!("7f00-7f01 r-xp 00000000 {dev} {ino} /usr/bin/sleep\n");
        assert_eq!(maps_are_sealed(&live("00:1e"), ROOT), Ok(()));
        assert!(maps_are_sealed(&live("00:3d"), ROOT).is_err());
        assert!(maps_are_sealed(&live("garbage"), ROOT).is_err());
        // The same rendered path, once from the host file and once from
        // another device: the second is judged on its own.
        let both = format!("{}{}", live("00:1e"), live("00:3d"));
        assert!(maps_are_sealed(&both, ROOT).is_err());

        if sealed_dir(Path::new("/usr/lib"), ROOT) {
            let gone = |dev: &str| {
                format!("7f00-7f01 r-xp 00000000 {dev} 99 /usr/lib/libgone.so.1 (deleted)\n")
            };
            assert_eq!(maps_are_sealed(&gone("00:1e"), ROOT), Ok(()));
            assert!(maps_are_sealed(&gone("00:3d"), ROOT).is_err());
        }
        // An overlay root maps its layer's device: not compared there.
        let overlay = "1 0 0:40 / / rw - overlay overlay rw\n";
        assert_eq!(maps_are_sealed(&live("00:1e"), overlay), Ok(()));
    }

    #[test]
    fn an_installed_image_matches_by_dev_and_ino() {
        let sleep = Path::new("/usr/bin/sleep");
        if !sealed("/usr/bin/sleep") {
            eprintln!("skipped: /usr/bin/sleep is not root-sealed here");
            return;
        }
        let child = spawn(sleep);
        let proc = PathBuf::from(format!("/proc/{}", child.0.id()));
        assert_eq!(image_matches(&proc, &[sleep.into()]).unwrap(), sleep);

        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("sleep");
        std::fs::copy(sleep, &copy).unwrap();
        let copied = spawn(&copy);
        let proc = PathBuf::from(format!("/proc/{}", copied.0.id()));
        let error = image_matches(&proc, &[sleep.into()]).unwrap_err();
        assert!(
            error.contains("not the installed /usr/bin/sleep"),
            "{error}"
        );
    }

    #[test]
    fn a_deleted_image_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("sh");
        std::fs::copy("/bin/sh", &copy).unwrap();
        let child = spawn_with(&copy, &crate::process_resolve::SH_WAITS);
        std::fs::remove_file(&copy).unwrap();
        let proc = PathBuf::from(format!("/proc/{}", child.0.id()));
        let error = image_matches(&proc, &["/bin/sh".into()]).unwrap_err();
        assert!(error.contains("restart"), "{error}");
    }

    #[test]
    fn tracer_pid_parsing() {
        let clean = "Name:\tx\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\n";
        assert!(status_is_clean(clean, 1000).is_ok());
        let traced = clean.replace("TracerPid:\t0", "TracerPid:\t4242");
        assert_eq!(
            status_is_clean(&traced, 1000).unwrap_err(),
            "the caller is being traced"
        );
        assert!(status_is_clean("Uid:\t1000\t1000\t1000\t1000\n", 1000).is_err());
    }

    #[test]
    fn only_ptrace_scope_two_or_more_is_quiet() {
        for quiet in ["2\n", "3\n"] {
            assert_eq!(ptrace_scope_warning(Some(quiet)), None);
        }
        for loud in [Some("0\n"), Some("1\n"), Some("garbage"), None] {
            let warning = ptrace_scope_warning(loud).unwrap();
            assert!(warning.contains("ptrace_scope = 2"), "{warning}");
        }
        assert!(ptrace_scope_warning(Some("1\n"))
            .unwrap()
            .contains(" is 1:"));
        assert!(ptrace_scope_warning(None).unwrap().contains("unavailable"));
    }

    #[test]
    fn a_seccomp_filter_is_refused() {
        let base = "TracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\n";
        assert!(status_is_clean(&format!("{base}Seccomp:\t0\n"), 1000).is_ok());
        assert!(
            status_is_clean(base, 1000).is_ok(),
            "no seccomp support at all"
        );
        for mode in ["1", "2"] {
            let error = status_is_clean(&format!("{base}Seccomp:\t{mode}\n"), 1000).unwrap_err();
            assert!(error.contains("seccomp"), "{error}");
        }
    }

    #[test]
    fn uid_mismatch_in_status_is_refused() {
        // Real uid 1000, effective uid 1001: the effective one decides.
        let status = "TracerPid:\t0\nUid:\t1000\t1001\t1000\t1000\n";
        assert!(status_is_clean(status, 1000).is_err());
        assert!(status_is_clean(status, 1001).is_ok());
    }

    #[test]
    fn non_dumpable_is_detected_from_proc_ownership() {
        if nix::unistd::geteuid().is_root() {
            eprintln!("skipped: every /proc entry is root's when the tests run as root");
            return;
        }
        let owner = |pid: i32| {
            std::fs::metadata(format!("/proc/{pid}/status"))
                .unwrap()
                .uid()
        };
        // SAFETY: the child only makes raw syscalls and never returns.
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe {
                libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
                loop {
                    libc::pause();
                }
            }
        }
        let plain = spawn(Path::new("/usr/bin/sleep"));
        let mut sealed_owner = owner(child);
        for _ in 0..200 {
            if sealed_owner == 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
            sealed_owner = owner(child);
        }
        let plain_owner = owner(plain.0.id() as i32);
        // SAFETY: killing and reaping our own child.
        unsafe {
            libc::kill(child, libc::SIGKILL);
            libc::waitpid(child, std::ptr::null_mut(), 0);
        }
        assert_eq!(
            sealed_owner, 0,
            "a non-dumpable process's /proc files are root's"
        );
        assert_ne!(plain_owner, 0);
    }

    #[test]
    fn a_socket_held_only_on_stdio_does_not_count() {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let inode = |fd: i32| {
            // SAFETY: zeroed stat is valid out-param storage; fd is open.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::fstat(fd, &mut st) }, 0);
            st.st_ino
        };
        use std::os::fd::AsRawFd;
        if crate::sock_diag::unix_peer_inode(inode(ours.as_raw_fd())).is_err() {
            eprintln!("skipped: unix_diag unavailable here");
            return;
        }
        // This process holds `theirs` above stderr: it counts.
        assert!(holds_connection(Path::new("/proc/self"), inode(ours.as_raw_fd())).is_ok());
        // A child holding it only on stdout does not.
        let child = Reaped(
            Command::new("/usr/bin/sleep")
                .arg("30")
                .stdout(std::process::Stdio::from(std::os::fd::OwnedFd::from(
                    theirs,
                )))
                .spawn()
                .unwrap(),
        );
        let proc = PathBuf::from(format!("/proc/{}", child.0.id()));
        // A vfork parent wakes inside execve before the child's close-on-exec
        // descriptors are closed, so for a moment the child still holds our
        // copy above stderr. comm is renamed after that close: wait for it.
        for _ in 0..500 {
            if std::fs::read_to_string(proc.join("comm")).is_ok_and(|c| c.trim() == "sleep") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // Its fds are inspected by the test as the same user; the socket is
        // still ours, so ask about our end.
        let error = holds_connection(&proc, inode(ours.as_raw_fd())).unwrap_err();
        assert!(error.contains("not held"), "{error}");
    }

    #[test]
    fn maps_check_accepts_sealed_libraries_and_refuses_user_files() {
        if !sealed("/usr/bin/sleep") {
            eprintln!("skipped: /usr/bin/sleep is not root-sealed here");
            return;
        }
        let child = spawn(Path::new("/usr/bin/sleep"));
        let mounts = host();
        let maps = std::fs::read_to_string(format!("/proc/{}/maps", child.0.id())).unwrap();
        assert_eq!(maps_are_sealed(&maps, &mounts), Ok(()));

        let own = std::env::current_exe().unwrap();
        if sealed(own.to_str().unwrap()) {
            eprintln!("skipped: the test binary itself is root-sealed");
        } else {
            let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
            let error = maps_are_sealed(&maps, &mounts).unwrap_err();
            assert!(error.starts_with("the caller loaded /"), "{error}");
        }

        // Synthetic lines: memfd and SysV mappings are refused, an anonymous
        // one is not judged, a library an upgrade replaced is accepted.
        let line = |path: &str| format!("7f00-7f01 r-xp 00000000 00:1e 99 {path}\n");
        assert!(maps_are_sealed(&line("/memfd:payload (deleted)"), ROOT).is_err());
        assert!(maps_are_sealed(&line("/SYSV00000000 (deleted)"), ROOT).is_err());
        assert!(maps_are_sealed("7f00-7f01 r-xp 00000000 00:00 0 \n", ROOT).is_ok());
        // The code of NVIDIA's driver, and where it is when the kernel has no
        // memfd for it or refuses to run one. The names alone prove nothing.
        for name in [
            "/memfd:/.glXXXXXX",
            "/tmp/#3250080",
            "/home/u/.cache/nvidia/#73399447",
        ] {
            let driver = line(&format!("{name} (deleted)"));
            assert!(maps_are_sealed(&driver, ROOT).is_err(), "{name}");
            let shared = driver.replace("r-xp", "r-xs");
            assert_eq!(maps_are_sealed(&shared, ROOT), Ok(()));
        }
        let writable = line("/home/u/x.so").replace("r-xp", "r-xs");
        assert!(
            maps_are_sealed(&writable, ROOT).is_err(),
            "others can write to it"
        );
        if sealed_dir(Path::new("/usr/lib"), ROOT) {
            assert!(maps_are_sealed(&line("/usr/lib/libgone.so.1 (deleted)"), ROOT).is_ok());
        }
        assert!(maps_are_sealed(&line("/home/u/libgone.so.1 (deleted)"), ROOT).is_err());
        assert!(
            maps_are_sealed("7f00-7f01 r--p 00000000 00:1e 99 /home/u/x.so\n", ROOT).is_ok(),
            "not executable"
        );
    }

    #[test]
    fn starttime_changed_between_reads_is_refused() {
        let reads = Cell::new(0);
        let changing = |_| {
            reads.set(reads.get() + 1);
            Some(if reads.get() == 1 { 100 } else { 101 })
        };
        let error = bracketed(1, 100, changing, || Ok(())).unwrap_err();
        assert!(error.contains("another process"), "{error}");
        assert!(bracketed(
            1,
            100,
            |_| Some(99),
            || -> Result<(), String> { panic!("the body must not run after a failed first read") }
        )
        .is_err());
        assert_eq!(bracketed(1, 100, |_| Some(100), || Ok(7)), Ok(7));
    }
}
