//! Which ports SSH is reached on.
//!
//! Turning inbound filtering on closes every port without a rule. The
//! administrator of a server without a screen must not lose his only way in,
//! so the SSH ports are looked for first. sshd's configuration is not read:
//! it says nothing about `sshd -p 2022`, and an Include it cannot open is
//! missing without a word. What listens is what counts.
//!
//! Nothing calls this yet. Switching inbound filtering on and the first
//! start of a new installation will.

use crate::official::sealed_identity;
use crate::process_resolve::DELETED_SUFFIX;
use crate::receivers::{Scan, Unit};
use anyhow::Context as _;
use cfc_core::Protocol;
use std::collections::BTreeSet;
use std::fs;
use std::io::read_to_string;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt as _;
use std::process::{Command, Stdio};
use std::time::Duration;

/// The units that start an SSH server on the distributions we know. Exact
/// names: `ssh*` also takes `sshguard.service` and `ssh-tunnel.service`.
const UNITS: [&str; 8] = [
    "ssh.service",
    "ssh.socket",
    "sshd.service",
    "sshd.socket",
    "dropbear.service",
    "dropbear.socket",
    "tinyssh.service",
    "tinyssh.socket",
];

/// The file names of the servers.
const SERVERS: [&str; 3] = ["sshd", "dropbear", "tinysshd"];

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(20);

/// Where SSH listens. It is not in use when no port is known and none is
/// missing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshPorts {
    pub ports: BTreeSet<u16>,
    /// SSH is in use on a port that could not be told, in addition to `ports`
    /// or without any of them.
    pub unknown: bool,
}

/// Looks at this machine. Runs systemctl and reads every process, so it is
/// for the blocking pool. An error is not "SSH is not in use".
pub fn find() -> anyhow::Result<SshPorts> {
    let units = enabled_units()?;
    let scan = Scan::read(&[0]).context("listing the sockets that listen")?;
    anyhow::ensure!(
        scan.is_complete_for(0),
        "not every process of root could be read"
    );
    let listeners: Vec<Listener> = scan
        .sockets
        .iter()
        .filter(|s| s.protocol == Protocol::Tcp)
        .map(|s| Listener {
            uid: s.info.uid,
            local: s.local,
            unit: scan.unit(s).cloned(),
            // Only root's are looked at, see `ssh_ports`.
            servers: match s.info.uid {
                0 => scan.pids(s).filter_map(server).collect(),
                _ => Vec::new(),
            },
        })
        .collect();
    Ok(ssh_ports(&units, &listeners))
}

/// A TCP listener and what `ssh_ports` needs to know about it.
struct Listener {
    uid: u32,
    local: (IpAddr, u16),
    unit: Option<Unit>,
    servers: Vec<Server>,
}

/// A process that holds a listener and is named like an SSH server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Server {
    /// It runs the file its path names on the host, which only root can
    /// change.
    is_sealed: bool,
}

/// The ports among `listeners`, given the SSH units that are enabled.
///
/// Only a socket of root counts. Any user can run a program called `sshd` on
/// a port of his choice, and that port would be opened to everybody. What
/// root runs under that name without fitting either test may be the real
/// server, from a container or a folder of its own: in use, port unknown.
fn ssh_ports(enabled_units: &[String], listeners: &[Listener]) -> SshPorts {
    let mut found = SshPorts::default();
    for listener in listeners {
        let (ip, port) = listener.local;
        if listener.uid != 0 || ip.to_canonical().is_loopback() {
            continue;
        }
        let unit = listener.unit.as_ref();
        let in_unit = unit.is_some_and(|u| u.system && UNITS.contains(&u.name.as_str()));
        if in_unit || listener.servers.iter().any(|s| s.is_sealed) {
            found.ports.insert(port);
        } else if !listener.servers.is_empty() {
            found.unknown = true;
        }
    }
    // Enabled and silent: stopped at this moment, failed, or on loopback.
    if found.ports.is_empty() && !enabled_units.is_empty() {
        found.unknown = true;
    }
    found
}

/// `pid` as an SSH server, if its file is named like one.
fn server(pid: u32) -> Option<Server> {
    let link = format!("/proc/{pid}/exe");
    let path = fs::read_link(&link).ok()?;
    if !is_server_name(path.file_name()?.to_str()?) {
        return None;
    }
    let image = fs::metadata(&link).ok()?;
    Some(Server {
        is_sealed: sealed_identity(&path) == Some((image.dev(), image.ino())),
    })
}

/// A server that was upgraded and not restarted still has its name.
fn is_server_name(file: &str) -> bool {
    SERVERS.contains(&file.strip_suffix(DELETED_SUFFIX).unwrap_or(file))
}

/// The SSH units that are enabled.
fn enabled_units() -> anyhow::Result<Vec<String>> {
    let mut child = Command::new(SYSTEMCTL)
        .args(["--no-ask-password", "--no-pager", "--no-legend", "--plain"])
        .arg("list-unit-files")
        .args(UNITS)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {SYSTEMCTL}"))?;
    let status = crate::provenance::wait_with_deadline(&mut child, SYSTEMCTL_TIMEOUT)
        .context("waiting for systemctl")?
        .with_context(|| format!("systemctl did not answer within {SYSTEMCTL_TIMEOUT:?}"))?;
    // Read after the wait: eight lines fit in a pipe.
    let stdout = read_to_string(child.stdout.take().context("no output")?)?;
    let stderr = read_to_string(child.stderr.take().context("no error output")?)?;
    parse_unit_files(status.code(), &stdout, &stderr)
}

/// The enabled units in the answer of `systemctl list-unit-files`, whose
/// lines are the name, the state and the preset.
fn parse_unit_files(code: Option<i32>, stdout: &str, stderr: &str) -> anyhow::Result<Vec<String>> {
    // 1 with nothing printed is how systemctl says that no such unit exists.
    let none = code == Some(1) && stdout.trim().is_empty() && stderr.trim().is_empty();
    anyhow::ensure!(
        code == Some(0) || none,
        "systemctl list-unit-files failed (exit code {code:?}): {}",
        stderr.trim()
    );
    let enabled = |line: &str| {
        let mut fields = line.split_whitespace();
        let (name, state) = (fields.next()?, fields.next()?);
        let counts = matches!(state, "enabled" | "enabled-runtime" | "linked");
        (counts && UNITS.contains(&name)).then(|| name.to_string())
    };
    Ok(stdout.lines().filter_map(enabled).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEALED: Server = Server { is_sealed: true };
    const LOOSE: Server = Server { is_sealed: false };

    fn listener(uid: u32, local: &str, unit: Option<(&str, bool)>, servers: &[Server]) -> Listener {
        let local: std::net::SocketAddr = local.parse().unwrap();
        Listener {
            uid,
            local: (local.ip(), local.port()),
            unit: unit.map(|(name, system)| Unit {
                name: name.into(),
                system,
            }),
            servers: servers.to_vec(),
        }
    }

    fn ports(units: &[&str], listeners: &[Listener]) -> (Vec<u16>, bool) {
        let units: Vec<String> = units.iter().map(|u| u.to_string()).collect();
        let found = ssh_ports(&units, listeners);
        (found.ports.into_iter().collect(), found.unknown)
    }

    const SERVICE: Option<(&str, bool)> = Some(("sshd.service", true));

    #[test]
    fn the_ports_are_those_a_root_server_listens_on() {
        let enabled = ["sshd.service"];
        let both = [
            listener(0, "0.0.0.0:22", SERVICE, &[SEALED]),
            listener(0, "[::]:22", SERVICE, &[SEALED]),
            listener(0, "0.0.0.0:631", Some(("cups.service", true)), &[]),
        ];
        assert_eq!(ports(&enabled, &both), (vec![22], false));
        // Started by hand, or by a unit with another name.
        let other = [listener(
            0,
            "0.0.0.0:2022",
            Some(("remote.service", true)),
            &[SEALED],
        )];
        assert_eq!(ports(&[], &other), (vec![2022], false));
        // Upgraded and not restarted: its file is gone, its unit is not.
        let old = [listener(0, "0.0.0.0:22", SERVICE, &[LOOSE])];
        assert_eq!(ports(&enabled, &old), (vec![22], false));
        // Held by systemd until somebody connects.
        let socket = [listener(
            0,
            "192.168.50.1:2222",
            Some(("ssh.socket", true)),
            &[],
        )];
        assert_eq!(ports(&["ssh.socket"], &socket), (vec![2222], false));
    }

    #[test]
    fn a_machine_without_a_server_does_not_use_ssh() {
        assert_eq!(ports(&[], &[]), (vec![], false));
        let others = [
            listener(0, "0.0.0.0:80", Some(("nginx.service", true)), &[]),
            // Any user can do these.
            listener(1000, "0.0.0.0:31337", None, &[LOOSE]),
            listener(1000, "0.0.0.0:22", SERVICE, &[SEALED]),
        ];
        assert_eq!(ports(&[], &others), (vec![], false));
    }

    #[test]
    fn a_server_whose_port_cannot_be_told_is_not_forgotten() {
        let enabled = ["sshd.service"];
        // Stopped at this moment, or on loopback only.
        assert_eq!(ports(&enabled, &[]), (vec![], true));
        let inside = [
            listener(0, "127.0.0.1:22", SERVICE, &[SEALED]),
            listener(0, "[::1]:22", SERVICE, &[SEALED]),
            listener(0, "[::ffff:127.0.0.1]:22", SERVICE, &[SEALED]),
        ];
        assert_eq!(ports(&enabled, &inside), (vec![], true));
        assert_eq!(ports(&[], &inside), (vec![], false));
        // A user's sshd does not stand in for the one that is stopped.
        let fake = [listener(1000, "0.0.0.0:2222", None, &[LOOSE])];
        assert_eq!(ports(&enabled, &fake), (vec![], true));
        // Root's, from a file somebody else can change or in a container
        // whose unit only looks like the system's.
        let odd = listener(0, "0.0.0.0:2222", Some(("sshd.service", false)), &[LOOSE]);
        assert_eq!(ports(&[], &[odd]), (vec![], true));
        // It hides nothing about the port that is known.
        let odd = listener(0, "0.0.0.0:2222", None, &[LOOSE]);
        let known = listener(0, "0.0.0.0:22", SERVICE, &[SEALED]);
        assert_eq!(ports(&enabled, &[odd, known]), (vec![22], true));
    }

    #[test]
    fn only_enabled_units_with_the_exact_names_count() {
        let listed = "\
ssh.socket            enabled         enabled
sshd.service          alias           -
ssh.service           disabled        enabled
dropbear.service      linked          disabled
tinyssh.socket        enabled-runtime disabled
sshguard.service      enabled         disabled
sshd@.service         enabled         disabled
broken
";
        assert_eq!(
            parse_unit_files(Some(0), listed, "").unwrap(),
            ["ssh.socket", "dropbear.service", "tinyssh.socket"]
        );
        let none = parse_unit_files(Some(1), "", "").unwrap();
        assert!(none.is_empty(), "no such unit");
        let error = "Failed to connect to bus: No such file or directory";
        assert!(parse_unit_files(Some(1), "", error).is_err());
        assert!(parse_unit_files(None, "", "").is_err(), "killed");
        assert!(parse_unit_files(Some(1), listed, "").is_err());
    }

    #[test]
    fn a_server_is_known_by_its_file_name() {
        for name in ["sshd", "dropbear", "tinysshd", "sshd (deleted)"] {
            assert!(is_server_name(name), "{name}");
        }
        for name in ["ssh", "sshd-session", "sshguard", "(deleted)", "xsshd"] {
            assert!(!is_server_name(name), "{name}");
        }
        assert_eq!(server(std::process::id()), None);
    }

    /// A user's own `sshd`, running for real.
    #[test]
    fn a_server_from_a_users_folder_is_not_sealed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sshd");
        fs::copy("/bin/sh", &path).unwrap();
        let mut child = (0..40)
            .find_map(|_| {
                let spawned = Command::new(&path)
                    .args(crate::process_resolve::SH_WAITS)
                    .stdin(Stdio::piped())
                    .spawn();
                match spawned {
                    // Another test's fork briefly holds the fresh copy open.
                    Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                        std::thread::sleep(Duration::from_millis(50));
                        None
                    }
                    other => Some(other.unwrap()),
                }
            })
            .expect("started");
        // For a moment after its exec, only root may look at the child.
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let mut found = None;
        while found.is_none() && std::time::Instant::now() < deadline {
            found = server(child.id());
            std::thread::sleep(Duration::from_millis(1));
        }
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(found, Some(LOOSE));
    }

    /// Runs systemctl and needs root for the descriptors of sshd. In a VM
    /// with sshd on port 22: `<test binary> --ignored the_port_of_a_real_sshd`
    #[test]
    #[ignore = "needs root, systemd and sshd: run it in a VM"]
    fn the_port_of_a_real_sshd_is_found() {
        let found = find().unwrap();
        assert!(found.ports.contains(&22) && !found.unknown, "{found:?}");
    }
}
