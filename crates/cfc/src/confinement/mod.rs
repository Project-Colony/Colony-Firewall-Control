//! Explicit application-tree confinement, independent of per-executable rules.

#[cfg(target_arch = "x86_64")]
mod filter;
#[cfg(target_arch = "x86_64")]
mod native;

use crate::{commands::ApplicationsCmd, output::OutputFormat};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
#[cfg(target_arch = "x86_64")]
use std::os::{fd::AsRawFd, unix::process::CommandExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

const CONTROL: &str = "/run/colony-firewall-apps";
/// Exit status of a gate that refused to release the application. Its reason
/// goes to the unit's journal; the application itself never gets that stream.
pub(super) const GATE_REFUSED: i32 = 125;
const UNITS: &str = "/run/systemd/system";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    id: String,
    runtime: PathBuf,
    allow: Vec<IpAddr>,
    command: Vec<String>,
}

fn unit(id: &str) -> String {
    format!("cfc-app-{id}.service")
}
fn user(id: &str) -> String {
    format!("cfc_{}", &id[..27])
}
fn directory(id: &str) -> PathBuf {
    Path::new(CONTROL).join(id)
}

fn root() -> Result<()> {
    // This interface creates system services; it is never a setuid helper.
    ensure!(
        unsafe { libc::getuid() == 0 && libc::geteuid() == 0 },
        "application confinement requires an administrator (sudo)"
    );
    ensure!(
        cfg!(target_arch = "x86_64"),
        "application confinement is currently verified only on x86_64"
    );
    Ok(())
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn payload_path(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute()
            && path
                .components()
                .skip(1)
                .all(|c| matches!(c, Component::Normal(_))),
        "application command must be an absolute path without aliases"
    );
    ensure!(
        path.components().count() > 1,
        "application command cannot name the root directory"
    );
    for reserved in ["/dev", "/proc", "/sys", "/tmp", "/run", "/home"] {
        ensure!(
            !path.starts_with(reserved),
            "application command cannot use a private API path"
        );
    }
    Ok(())
}

fn runtime_kind(owned: bool, mode: u32, directory: bool) -> bool {
    owned
        && mode & 0o022 == 0
        && mode & libc::S_IFMT
            == if directory {
                libc::S_IFDIR
            } else {
                libc::S_IFREG
            }
}

fn sealed_directory(path: &Path) -> Result<()> {
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor)?;
        ensure!(
            meta.is_dir() && cfc_core::exe_path::dir_is_sealed(meta.uid(), meta.mode()),
            "unsealed control directory: {}",
            ancestor.display()
        );
    }
    Ok(())
}

fn trusted_binary(path: &Path) -> Result<PathBuf> {
    let resolved = fs::canonicalize(path)?;
    ensure!(
        cfc_core::exe_path::is_root_sealed(&resolved)?,
        "trusted launcher must be root-owned and sealed: {}",
        resolved.display()
    );
    Ok(resolved)
}

fn runtime_mounts(runtime: &Path, mounts: &str) -> Result<()> {
    let mut covered = false;
    for line in mounts.lines() {
        let (before, after) = line
            .split_once(" - ")
            .context("invalid mount information")?;
        let field = before
            .split_whitespace()
            .nth(4)
            .context("invalid mount information")?;
        let mount = PathBuf::from(
            field
                .replace("\\040", " ")
                .replace("\\011", "\t")
                .replace("\\012", "\n")
                .replace("\\134", "\\"),
        );
        ensure!(
            mount == runtime || !mount.starts_with(runtime),
            "runtime cannot contain nested mounts"
        );
        if runtime.starts_with(&mount) {
            covered = true;
            let kind = after
                .split_whitespace()
                .next()
                .context("missing filesystem type")?;
            ensure!(
                matches!(
                    kind,
                    "ext2"
                        | "ext3"
                        | "ext4"
                        | "xfs"
                        | "btrfs"
                        | "f2fs"
                        | "tmpfs"
                        | "ramfs"
                        | "rootfs"
                        | "squashfs"
                        | "erofs"
                ),
                "runtime requires a supported local filesystem; found {kind} at {}",
                mount.display()
            );
        }
    }
    ensure!(covered, "runtime filesystem could not be verified");
    Ok(())
}

fn check_runtime(runtime: &Path, command: &[String]) -> Result<()> {
    ensure!(!command.is_empty(), "an application command is required");
    payload_path(Path::new(&command[0]))?;
    ensure!(runtime.is_absolute(), "runtime must be absolute");
    open_to_everybody(runtime)?;
    runtime_mounts(runtime, &fs::read_to_string("/proc/self/mountinfo")?)?;
    ensure!(
        fs::canonicalize(runtime)? == runtime,
        "runtime must name its absolute canonical directory"
    );
    sealed_directory(runtime)?;
    runtime_tree(runtime, command, 0)
}

/// The application gets a uid of its own before bwrap opens the runtime, and
/// what bwrap says then is not shown.
fn open_to_everybody(runtime: &Path) -> Result<()> {
    for dir in runtime.ancestors() {
        ensure!(
            fs::symlink_metadata(dir)?.mode() & 0o001 != 0,
            "the application could not enter {}, because it runs as a user of its own: \
             put the runtime where every user may go, below /opt for example",
            dir.display()
        );
    }
    Ok(())
}

/// The runtime's content: `owner`'s sealed directories and regular files,
/// the empty mount points, and an executable command. `owner` is root
/// outside tests.
fn runtime_tree(runtime: &Path, command: &[String], owner: u32) -> Result<()> {
    let mut pending = vec![runtime.to_path_buf()];
    while let Some(path) = pending.pop() {
        let meta = fs::symlink_metadata(&path)?;
        ensure!(
            runtime_kind(meta.uid() == owner, meta.mode(), meta.is_dir()),
            "runtime must contain only sealed root-owned directories and regular files: {}",
            path.display()
        );
        if meta.is_dir() {
            for entry in fs::read_dir(path)? {
                pending.push(entry?.path());
            }
        }
    }
    for name in ["dev", "proc", "sys", "tmp", "run", "home"] {
        let path = runtime.join(name);
        ensure!(
            fs::symlink_metadata(&path)?.is_dir() && fs::read_dir(&path)?.next().is_none(),
            "runtime /{name} must be an empty directory"
        );
    }
    let executable = runtime.join(command[0].trim_start_matches('/'));
    let meta = fs::symlink_metadata(executable)?;
    ensure!(
        meta.is_file() && meta.mode() & 0o111 != 0,
        "runtime application must be an executable regular file"
    );
    Ok(())
}

fn manager(args: &[&str]) -> Result<String> {
    let result = Command::new("/usr/bin/systemctl")
        .env_clear()
        .args(args)
        .stdin(Stdio::null())
        .output()
        .context("calling systemd")?;
    ensure!(
        result.status.success(),
        // main() escapes the whole error once.
        "systemd rejected the application operation: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(String::from_utf8(result.stdout)?.trim().to_owned())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn unit_text(manifest: &Manifest, launcher: &Path) -> Result<String> {
    let launcher = launcher.to_str().context("launcher path must be UTF-8")?;
    ensure!(
        !launcher.contains(['\n', '\r', '\0']),
        "invalid launcher path"
    );
    let launcher = launcher
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    let peers = manifest
        .allow
        .iter()
        .map(|ip| format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }))
        .collect::<Vec<_>>()
        .join(" ");
    Ok(format!("[Unit]\nDescription=CFC confined application\n[Service]\nType=exec\nSlice=system.slice\nDynamicUser=yes\nUser={}\nExecStart=+:\"{}\" __cfc_application_gate {}\nIPAddressDeny=any\nIPAddressAllow={}\nIPAccounting=no\nRestrictNetworkInterfaces=~lo\nDelegate=no\nStandardInput=null\nStandardOutput=null\nStandardError=journal\nKillMode=control-group\nTimeoutStopSec=5s\nNoNewPrivileges=yes\nRestart=no\nFileDescriptorStoreMax=0\nNotifyAccess=none\nUMask=0077\n", user(&manifest.id), launcher, manifest.id, peers))
}

#[cfg(target_arch = "x86_64")]
fn read_manifest(id: &str) -> Result<Manifest> {
    ensure!(valid_id(id), "invalid application identity");
    let path = directory(id).join("manifest.json");
    ensure!(
        cfc_core::exe_path::is_root_sealed(&path)?,
        "application manifest is not sealed"
    );
    let metadata = fs::metadata(&path)?;
    ensure!(
        metadata.len() <= 1_048_576,
        "application manifest is too large"
    );
    let manifest: Manifest = serde_json::from_slice(&fs::read(path)?)?;
    ensure!(
        manifest.id == id,
        "application identity differs from its manifest"
    );
    Ok(manifest)
}

fn remove_if_present(path: &Path, directory: bool) -> Result<()> {
    let result = if directory {
        fs::remove_dir(path)
    } else {
        fs::remove_file(path)
    };
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn cleanup_files(id: &str) -> Result<()> {
    remove_if_present(&Path::new(UNITS).join(unit(id)), false)?;
    remove_if_present(&directory(id).join("manifest.json"), false)?;
    remove_if_present(&directory(id), true)
}

fn stop(id: &str) -> Result<()> {
    ensure!(valid_id(id), "invalid application identity");
    let unit_path = Path::new(UNITS).join(unit(id));
    let cgroup = Path::new("/sys/fs/cgroup/system.slice").join(unit(id));
    // A second administrator may already have stopped and removed this tree.
    let removed = || -> Result<bool> {
        Ok(!unit_path.try_exists()? && !cgroup.try_exists()? && !directory(id).try_exists()?)
    };
    if removed()? {
        return Ok(());
    }
    if let Err(error) = manager(&["stop", &unit(id)]) {
        if removed()? {
            return Ok(());
        }
        return Err(error);
    }
    if cgroup.try_exists()? {
        let events = fs::read_to_string(cgroup.join("cgroup.events"))?;
        ensure!(
            events.lines().any(|line| line == "populated 0"),
            "application tree is still populated; identity retained"
        );
    }
    cleanup_files(id)?;
    manager(&["daemon-reload"])?;
    // A failed unit stays listed as `not-found failed` once its file is gone,
    // and every launch has a fresh id. Its journal survives this. An inactive
    // unit is already unloaded, so "not loaded" is the expected error.
    let _ = manager(&["reset-failed", &unit(id)]);
    Ok(())
}

fn peers(mut allow: Vec<IpAddr>) -> Result<Vec<IpAddr>> {
    allow.sort();
    allow.dedup();
    ensure!(
        allow.len() <= 64,
        "at most 64 exact peer addresses are supported"
    );
    ensure!(
        allow
            .iter()
            .all(|ip| !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback()),
        "peer addresses must be unicast and non-loopback"
    );
    Ok(allow)
}

/// Time between two looks at a running tree. Signals end the wait at once.
const POLL: std::time::Duration = std::time::Duration::from_secs(2);
/// Consecutive failed checks after which the launcher stops the tree.
/// `systemctl daemon-reexec`, run by systemd upgrades, drops the manager
/// connection for a moment.
const STRIKES: u32 = 3;

/// Whether an `ActiveState` means the tree has ended.
fn ended(state: &str) -> Result<bool> {
    match state {
        "inactive" | "failed" => Ok(true),
        "active" | "activating" | "deactivating" => Ok(false),
        other => bail!("unexpected application state: {other}"),
    }
}

/// Passes a check through, and tolerates a failed one until [`STRIKES`]
/// have failed in a row.
fn strike(strikes: &mut u32, check: Result<bool>) -> Result<bool> {
    match check {
        Ok(ended) => {
            *strikes = 0;
            Ok(ended)
        }
        Err(error) => {
            *strikes += 1;
            if *strikes >= STRIKES {
                return Err(error.context(format!(
                    "{STRIKES} consecutive checks of the application failed"
                )));
            }
            Ok(false)
        }
    }
}

pub(super) async fn run(command: ApplicationsCmd, format: OutputFormat) -> Result<()> {
    root()?;
    trusted_binary(Path::new("/usr/bin/systemctl"))?;
    match command {
        ApplicationsCmd::Stop { id } => {
            stop(&id)?;
        }
        ApplicationsCmd::Run {
            runtime,
            allow,
            command,
        } => {
            check_runtime(&runtime, &command)?;
            trusted_binary(Path::new("/usr/bin/bwrap"))?;
            trusted_binary(Path::new("/usr/bin/busctl"))?;
            let allow = peers(allow)?;
            let launcher = trusted_binary(&std::env::current_exe()?)?;
            fs::create_dir_all(CONTROL)?;
            sealed_directory(Path::new(CONTROL))?;
            sealed_directory(Path::new(UNITS))?;
            // Installed before anything is provisioned, so a signal that arrives
            // while systemctl runs, or a closed terminal or SSH session, ends in
            // stop() instead of the default action leaving the tree running.
            use tokio::signal::unix::{signal, SignalKind};
            let mut interrupt = signal(SignalKind::interrupt())?;
            let mut terminate = signal(SignalKind::terminate())?;
            let mut hangup = signal(SignalKind::hangup())?;
            let mut quit = signal(SignalKind::quit())?;
            let manifest = Manifest {
                id: uuid::Uuid::new_v4().simple().to_string(),
                runtime,
                allow,
                command,
            };
            fs::DirBuilder::new()
                .mode(0o700)
                .create(directory(&manifest.id))?;
            let provisioned = (|| -> Result<()> {
                write_new(
                    &directory(&manifest.id).join("manifest.json"),
                    &serde_json::to_vec(&manifest)?,
                )?;
                write_new(
                    &Path::new(UNITS).join(unit(&manifest.id)),
                    unit_text(&manifest, &launcher)?.as_bytes(),
                )
            })();
            if let Err(error) = provisioned {
                let cleanup = cleanup_files(&manifest.id);
                return Err(error.context(format!(
                    "application preparation failed; cleanup: {cleanup:?}"
                )));
            }
            // Before the start job, so the identity is known even if this
            // process is killed outright while the tree runs. stderr in both
            // formats, so JSON stdout stays a single document.
            eprintln!("Confined application: {}", manifest.id);
            let application = unit(&manifest.id);
            let started =
                manager(&["daemon-reload"]).and_then(|_| manager(&["start", &application]));
            if let Err(error) = started {
                let cleanup = stop(&manifest.id);
                return Err(
                    error.context(format!("application setup failed; cleanup: {cleanup:?}"))
                );
            }
            let outcome = async {
                let mut strikes = 0;
                #[cfg(target_arch = "x86_64")]
                let mut watch = native::Watch::default();
                let completed = loop {
                    if !directory(&manifest.id).exists() {
                        break false;
                    }
                    let check =
                        manager(&["show", "--value", "--property=ActiveState", &application])
                            .and_then(|state| {
                                // Filters that drift from the attested policy
                                // fail checks until the tree is stopped.
                                #[cfg(target_arch = "x86_64")]
                                if state == "active" {
                                    watch.check(&application, &manifest.allow)?;
                                }
                                ended(&state)
                            });
                    if check.is_err() && !directory(&manifest.id).exists() {
                        break false;
                    }
                    if strike(&mut strikes, check)? {
                        break true;
                    }
                    tokio::select! {
                        _ = interrupt.recv() => break false,
                        _ = terminate.recv() => break false,
                        _ = hangup.recv() => break false,
                        _ = quit.recv() => break false,
                        _ = tokio::time::sleep(POLL) => {},
                    }
                };
                let status = if directory(&manifest.id).exists() {
                    match manager(&["show", "--value", "--property=ExecMainStatus", &application]) {
                        Ok(status) => status,
                        Err(_) if !directory(&manifest.id).exists() => String::from("0"),
                        Err(error) => return Err(error),
                    }
                } else {
                    String::from("0")
                };
                Ok::<_, anyhow::Error>((completed, status))
            }
            .await;
            let cleanup = stop(&manifest.id);
            let (completed, status) = outcome.map_err(|error| {
                error.context(format!(
                    "application observation failed; cleanup: {cleanup:?}"
                ))
            })?;
            cleanup?;
            if matches!(format, OutputFormat::Json) {
                println!(
                    "{}",
                    serde_json::json!({"id": manifest.id, "completed": completed, "application_status": status})
                );
            }
            ensure!(
                !completed || status != GATE_REFUSED.to_string(),
                "confined application exited with status {GATE_REFUSED}, which the gate uses when it refuses a launch; the reason is in `journalctl -u {application}`"
            );
            ensure!(
                !completed || status == "0",
                "confined application failed with status {status}"
            );
        }
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn drop_privileges(uid: u32, gid: u32) -> Result<()> {
    // Everything after this point is confined to one reserved, non-root identity.
    unsafe {
        ensure!(
            libc::setgroups(0, std::ptr::null()) == 0,
            "cannot clear supplementary groups"
        );
        for capability in 0..64 {
            let rc = libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0);
            ensure!(
                rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL),
                "cannot drop capability bounding set"
            );
        }
        ensure!(
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0
            ) == 0,
            "cannot clear ambient capabilities"
        );
        ensure!(
            libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0) == 0,
            "cannot disable retained capabilities"
        );
        ensure!(
            libc::setresgid(gid, gid, gid) == 0 && libc::setresuid(uid, uid, uid) == 0,
            "cannot drop application credentials"
        );
        #[repr(C)]
        struct CapHeader {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        #[derive(Default)]
        struct CapData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        let header = CapHeader {
            version: 0x2008_0522,
            pid: 0,
        };
        let caps = [CapData::default(), CapData::default()];
        ensure!(
            libc::syscall(libc::SYS_capset, &header as *const CapHeader, caps.as_ptr()) == 0,
            "cannot clear application capabilities"
        );
        ensure!(
            libc::getuid() == uid
                && libc::geteuid() == uid
                && libc::getgid() == gid
                && libc::getegid() == gid,
            "application credential drop did not take effect"
        );
        ensure!(
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0,
            "cannot require NoNewPrivileges"
        );
    }
    let status = fs::read_to_string("/proc/self/status")?;
    for field in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        let line = status
            .lines()
            .find(|line| line.starts_with(&format!("{field}:")))
            .context("missing capability attestation")?;
        ensure!(
            line.split_whitespace().nth(1) == Some("0000000000000000"),
            "application retained {field} capabilities"
        );
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
pub(super) fn gate(id: &str) -> Result<()> {
    root()?;
    let manifest = read_manifest(id)?;
    check_runtime(&manifest.runtime, &manifest.command)?;
    let bwrap = trusted_binary(Path::new("/usr/bin/bwrap"))?;
    let (uid, gid) = native::verify(&unit(id), &user(id), &manifest.allow)?;
    let seccomp = filter::sealed_filter()?;
    drop_privileges(uid, gid)?;
    let mut launch = Command::new(bwrap);
    launch
        .env_clear()
        .args([
            "--unshare-user",
            "--unshare-pid",
            // Keep setup helpers outside the payload's PID view, including before seccomp.
            "--as-pid-1",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup",
            "--disable-userns",
            "--assert-userns-disabled",
            "--uid",
            "65534",
            "--gid",
            "65534",
            "--cap-drop",
            "ALL",
            "--new-session",
            "--die-with-parent",
            "--clearenv",
            "--setenv",
            "HOME",
            "/home/cfc",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--chdir",
            "/home/cfc",
            "--ro-bind",
        ])
        .arg(&manifest.runtime)
        .arg("/")
        .args([
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/home",
            "--dir",
            "/home/cfc",
            "--seccomp",
            "3",
            "--",
        ])
        .args(&manifest.command)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let fd = seccomp.as_raw_fd();
    // pre_exec uses only async-signal-safe syscalls, and the gate has no runtime threads.
    unsafe {
        launch.pre_exec(move || {
            if fd != 3 && libc::dup2(fd, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::syscall(libc::SYS_close_range, 4u32, u32::MAX, 0u32) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let error = launch.exec();
    bail!("mandatory application isolation failed: {error}");
}

#[cfg(not(target_arch = "x86_64"))]
pub(super) fn gate(_id: &str) -> Result<()> {
    bail!("application confinement currently requires x86_64 Linux")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_identity_and_payload_paths_do_not_accept_aliases() {
        assert!(valid_id("72b662e5725e462da9f337736024f921"));
        for id in [
            "",
            "../other",
            "72b662e5-725e-462d-a9f3-37736024f921",
            "72B662E5725E462DA9F337736024F921",
        ] {
            assert!(!valid_id(id), "{id}");
        }
        assert!(payload_path(Path::new("/usr/bin/tool")).is_ok());
        for path in ["tool", "/usr/../bin/tool", "/", "/proc/self/exe"] {
            assert!(payload_path(Path::new(path)).is_err(), "{path}");
        }
    }

    #[test]
    fn observation_ends_on_exit_and_survives_a_brief_manager_outage() {
        assert!(ended("inactive").unwrap() && ended("failed").unwrap());
        for state in ["active", "activating", "deactivating"] {
            assert!(!ended(state).unwrap(), "{state}");
        }
        assert!(ended("maintenance").is_err());

        // A daemon-reexec drops one or two `systemctl show` calls.
        let mut strikes = 0;
        for _ in 1..STRIKES {
            assert!(!strike(&mut strikes, Err(anyhow::anyhow!("reset"))).unwrap());
        }
        assert!(!strike(&mut strikes, Ok(false)).unwrap());
        assert_eq!(strikes, 0);
        for _ in 1..STRIKES {
            strike(&mut strikes, Err(anyhow::anyhow!("reset"))).unwrap();
        }
        let error = strike(&mut strikes, Err(anyhow::anyhow!("reset"))).unwrap_err();
        assert!(format!("{error:#}").contains("reset"), "{error:#}");
        assert!(strike(&mut 0, Ok(true)).unwrap());
    }

    #[test]
    fn runtime_requires_regular_root_sealed_content() {
        assert!(runtime_kind(true, 0o100755, false));
        assert!(runtime_kind(true, 0o040755, true));
        for (owned, mode, directory) in [
            (false, 0o100755, false),
            (true, 0o100775, false),
            (true, 0o140644, false),
            (true, 0o010644, false),
            (true, 0o120777, false),
            (true, 0o041777, true),
        ] {
            assert!(!runtime_kind(owned, mode, directory));
        }
    }

    /// /var/lib/colony-firewall, for example, is for root alone.
    #[test]
    fn a_runtime_in_a_private_folder_is_refused_with_the_reason() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!("cfc-runtime-{}", uuid::Uuid::new_v4()));
        let runtime = root.join("runtimes/example");
        fs::create_dir_all(&runtime).unwrap();
        let refusal = |mode| {
            fs::set_permissions(&root, fs::Permissions::from_mode(mode)).unwrap();
            let refused = check_runtime(&runtime, &["/app/program".into()]);
            refused.unwrap_err().to_string()
        };
        let open = refusal(0o755);
        let private = refusal(0o750);
        fs::remove_dir_all(&root).unwrap();
        let why = format!("could not enter {},", root.display());
        assert!(private.contains(&why), "{private}");
        // Refused all the same: it is empty, and TMPDIR may be private too.
        assert!(!open.contains(&why), "{open}");
    }

    // The walk itself, on a real tree owned by the test user instead of root.
    #[test]
    fn runtime_tree_walk_accepts_only_a_sealed_tree_with_empty_mount_points() {
        use std::os::unix::fs::PermissionsExt;
        let set = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
        let root = std::env::temp_dir().join(format!("cfc-runtime-{}", uuid::Uuid::new_v4()));
        for dir in ["", "dev", "proc", "sys", "tmp", "run", "home", "app"] {
            fs::create_dir(root.join(dir)).unwrap();
            set(&root.join(dir), 0o755).unwrap();
        }
        let program = root.join("app/program");
        fs::write(&program, b"\x7fELF").unwrap();
        set(&program, 0o755).unwrap();
        let owner = unsafe { libc::geteuid() };
        let command = [String::from("/app/program")];
        let walk = |command: &[String], owner| runtime_tree(&root, command, owner);
        assert!(walk(&command, owner).is_ok());

        assert!(walk(&command, owner.wrapping_add(1)).is_err(), "owner");
        assert!(walk(&[String::from("/app/missing")], owner).is_err());
        set(&program, 0o644).unwrap();
        assert!(walk(&command, owner).is_err(), "not executable");
        set(&program, 0o755).unwrap();
        set(&root.join("app"), 0o775).unwrap();
        assert!(walk(&command, owner).is_err(), "group-writable directory");
        set(&root.join("app"), 0o755).unwrap();
        std::os::unix::fs::symlink("/usr/bin/true", root.join("app/alias")).unwrap();
        assert!(walk(&command, owner).is_err(), "symlink");
        fs::remove_file(root.join("app/alias")).unwrap();
        fs::write(root.join("tmp/left"), b"").unwrap();
        set(&root.join("tmp/left"), 0o644).unwrap();
        assert!(walk(&command, owner).is_err(), "populated /tmp");
        fs::remove_file(root.join("tmp/left")).unwrap();
        fs::remove_dir(root.join("run")).unwrap();
        assert!(walk(&command, owner).is_err(), "missing /run");
        fs::create_dir(root.join("run")).unwrap();
        set(&root.join("run"), 0o755).unwrap();
        assert!(walk(&command, owner).is_ok());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn peers_are_deduplicated_bounded_unicast_addresses() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            peers(vec![
                ip("203.0.113.7"),
                ip("2001:db8::7"),
                ip("203.0.113.7")
            ])
            .unwrap(),
            [ip("203.0.113.7"), ip("2001:db8::7")]
        );
        for refused in [
            "0.0.0.0",
            "::",
            "224.0.0.251",
            "ff02::fb",
            "127.0.0.1",
            "::1",
        ] {
            assert!(peers(vec![ip(refused)]).is_err(), "{refused}");
        }
        let many: Vec<_> = (0..65u8).map(|n| IpAddr::from([198, 51, 100, n])).collect();
        assert!(peers(many[..64].to_vec()).is_ok());
        assert!(peers(many).is_err());
    }

    #[test]
    fn unit_permissions_start_empty_and_escape_the_trusted_launcher() {
        let mut manifest = Manifest {
            id: String::from("72b662e5725e462da9f337736024f921"),
            runtime: PathBuf::from("/sealed/runtime"),
            allow: vec![],
            command: vec![String::from("/app/program")],
        };
        let text = unit_text(&manifest, Path::new("/usr/bin/cfc%$name")).unwrap();
        assert!(text.contains("\nIPAddressDeny=any\nIPAddressAllow=\n"));
        assert!(text.contains("\nRestrictNetworkInterfaces=~lo\n"));
        // The gate's refusal reason reaches the journal; bwrap gets /dev/null.
        assert!(text.contains("\nStandardOutput=null\nStandardError=journal\n"));
        assert!(text.contains("ExecStart=+:\"/usr/bin/cfc%%$name\" __cfc_application_gate "));
        manifest.allow = vec![
            "203.0.113.7".parse().unwrap(),
            "2001:db8::7".parse().unwrap(),
        ];
        let text = unit_text(&manifest, Path::new("/usr/bin/cfc")).unwrap();
        assert!(text.contains("IPAddressAllow=203.0.113.7/32 2001:db8::7/128\n"));
        assert!(unit_text(&manifest, Path::new("/usr/bin/cfc\nExecStart=/other")).is_err());
    }

    #[test]
    fn runtime_rejects_filesystem_brokers_at_the_root_or_covering_ancestors() {
        let root = "1 0 0:1 / / rw - ext4 /dev/root rw\n";
        let runtime = Path::new("/sealed/runtime");
        assert!(runtime_mounts(runtime, root).is_ok());
        for kind in [
            "fuse",
            "fuse.sshfs",
            "fuseblk",
            "nfs",
            "cifs",
            "overlay",
            "unknown",
        ] {
            for mount in ["/sealed", "/sealed/runtime"] {
                let mounts = format!("{root}2 1 0:2 / {mount} rw - {kind} source rw\n");
                assert!(
                    runtime_mounts(runtime, &mounts).is_err(),
                    "{kind} at {mount}"
                );
            }
        }
        let nested = format!("{root}2 1 0:2 / /sealed/runtime/nested rw - tmpfs tmpfs rw\n");
        assert!(runtime_mounts(runtime, &nested).is_err());
        let unrelated = format!("{root}2 1 0:2 / /elsewhere rw - fuse.sshfs source rw\n");
        assert!(runtime_mounts(runtime, &unrelated).is_ok());
        let escaped = format!("{root}2 1 0:2 / /sealed\\040runtime rw - fuse.sshfs source rw\n");
        assert!(runtime_mounts(Path::new("/sealed runtime/app"), &escaped).is_err());
        assert!(runtime_mounts(runtime, "").is_err());
        assert!(runtime_mounts(runtime, "malformed").is_err());
    }
}
