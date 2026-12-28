//! Which ports SSH is reached on.
//!
//! Turning inbound filtering on closes every port without a rule. The
//! administrator of a server without a screen must not lose his only way in,
//! so the SSH ports are looked for first. sshd's configuration is not read:
//! it says nothing about `sshd -p 2022`, and an Include it cannot open is
//! missing without a word. What listens is what counts, and who is logged in at
//! this moment: that shows a server behind xinetd, or one that has moved.
//!
//! The list of what other machines can reach asks for them with a [`Scan`] it
//! has made for itself.

use crate::local_net;
use crate::official::sealed_identity;
use crate::process_resolve::{status_ids, DELETED_SUFFIX};
use crate::reachable::is_from_elsewhere;
use crate::receivers::{real_uid, Scan, Unit};
use crate::sock_diag::{self, LocalSocket};
use crate::systemctl::{self, Answer};
use anyhow::Context as _;
use cfc_core::{Process, Protocol};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tracing::warn;

/// How long the programs on the ports may take to be named. Not measured. One
/// that is left without a name counts as any program of root.
const NAMING_BUDGET: Duration = Duration::from_secs(2);

/// The names of the units that start an SSH server on the distributions we
/// know, for a service, a socket and the templates of both. Exact: `ssh*`
/// also takes `sshguard.service` and `ssh-tunnel.service`.
const UNITS: [&str; 4] = ["ssh", "sshd", "dropbear", "tinyssh"];

/// The file names of the servers.
const SERVERS: [&str; 3] = ["sshd", "dropbear", "tinysshd"];

/// Where SSH listens. It is not in use when no port is known and none is
/// missing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshPorts {
    pub ports: BTreeSet<u16>,
    /// Where root runs something with the name of a server that nobody can
    /// vouch for. Whoever is connected there would be cut off all the same.
    /// Never proposed: it would open the port to everybody.
    pub suspected: BTreeSet<u16>,
    /// SSH is in use on a port that could not be told: one of `suspected`, or
    /// one that nobody has seen when there is none.
    pub unknown: bool,
    /// Where somebody is logged in and nothing listens any more: the server
    /// has moved to another port since.
    pub left: BTreeSet<u16>,
    /// This computer has no local network with others on it, see
    /// [`local_net::has_nobody_near`]. A rule for the local network lets nobody
    /// in then.
    pub nobody_near: bool,
    /// The programs that listen on these ports, for the rules that name one.
    pub programs: BTreeMap<u16, Vec<Process>>,
}

impl SshPorts {
    /// Every port, vouched for or not.
    pub fn all(&self) -> impl Iterator<Item = u16> + '_ {
        self.ports.union(&self.suspected).copied()
    }

    pub fn has(&self, port: u16) -> bool {
        self.ports.contains(&port) || self.suspected.contains(&port)
    }

    /// Adds what those who are logged in tell of ports that nothing with the
    /// name of a server listens on.
    fn add_logins(&mut self, logins: impl IntoIterator<Item = Login>) {
        for Login { port, listener } in logins {
            match listener {
                _ if self.has(port) => {}
                Behind::Nothing => {
                    self.left.insert(port);
                }
                Behind::Itself => {}
                Behind::Another => {
                    self.suspected.insert(port);
                    self.unknown = true;
                }
            }
        }
    }
}

/// Looks at this machine. Runs systemctl and reads every process, so it is
/// for the blocking pool. An error is not "SSH is not in use".
pub fn find() -> anyhow::Result<SshPorts> {
    let mut connections = sock_diag::connections().context("listing the open connections")?;
    // Those SSH can have. A busy server has 100,000 others.
    connections.retain(|connection| connection.info.uid == 0);
    let scan = Scan::read_also(&[0], &connections);
    find_in(
        &scan.context("listing the sockets that listen")?,
        &connections,
    )
}

/// [`find`] in a pass that has been made already, for `connections` as well.
pub(crate) fn find_in(scan: &Scan, connections: &[LocalSocket]) -> anyhow::Result<SshPorts> {
    let units = enabled_units()?;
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
            is_waiting: scan.is_waiting(s),
        })
        .collect();
    let temporary = local_net::temporary_ports();
    let from_elsewhere = connections
        .iter()
        .filter(|c| c.info.uid == 0 && is_from_elsewhere(c, local_net::is_own));
    let logins = from_elsewhere.filter_map(|c| login(scan, c, &temporary));
    let nobody_near = local_net::has_nobody_near();
    let mut found = ssh_ports(&units, &listeners, starts_ssh, logins, nobody_near)?;
    let deadline = Instant::now() + NAMING_BUDGET;
    for socket in &scan.sockets {
        let port = socket.local.1;
        let listens = socket.protocol == Protocol::Tcp && is_way_in(socket.info.uid, socket.local);
        if let Some(cookie) = socket.info.cookie.filter(|_| listens && found.has(port)) {
            let (receiver, _) = scan.describe(cookie, socket.info.uid, deadline);
            let programs = found.programs.entry(port).or_default();
            programs.extend(receiver.programs());
        }
    }
    Ok(found)
}

/// Whether other machines reach a listener of `uid` at `local`, and it can be
/// SSH: only root's can.
fn is_way_in(uid: u32, local: (IpAddr, u16)) -> bool {
    uid == 0 && !local.0.to_canonical().is_loopback()
}

/// A TCP listener and what `ssh_ports` needs to know about it.
struct Listener {
    uid: u32,
    local: (IpAddr, u16),
    unit: Option<Unit>,
    servers: Vec<Server>,
    /// Held by the service manager alone.
    is_waiting: bool,
}

/// A process that holds a listener and is named like an SSH server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Server {
    /// Its real uid.
    uid: u32,
    /// It runs the file its path names on the host, which only root can
    /// change.
    is_sealed: bool,
    /// Another server has started it, for one login. Before OpenSSH 9.8 such
    /// a process runs `sshd` too, and listens for `ssh -R` and X11.
    is_login: bool,
}

/// Somebody who is logged in from another computer.
#[derive(Debug, PartialEq, Eq)]
struct Login {
    /// Of this computer.
    port: u16,
    listener: Behind,
}

/// What listens on the port of a login.
#[derive(Debug, PartialEq, Eq)]
enum Behind {
    Nothing,
    /// The process that serves the login: the port is that of `ssh -R`, and
    /// the connection is one it passes on.
    Itself,
    /// xinetd, for example, which starts a server for each connection.
    Another,
}

/// `connection` as a login, if its owner runs a process for it that has the
/// name of a server, or of the program a server runs for each login.
/// `temporary`: see [`local_net::temporary_ports`].
fn login(scan: &Scan, connection: &LocalSocket, temporary: &RangeInclusive<u16>) -> Option<Login> {
    let port = connection.local.1;
    let serves = |pid: &u32| {
        let owner = real_uid(&PathBuf::from(format!("/proc/{pid}")));
        file_of(*pid).is_some_and(|file| is_login_name(&file))
            && owner.is_ok_and(|uid| uid == connection.info.uid)
    };
    let pids: Vec<u32> = scan.pids(connection).filter(serves).collect();
    if pids.is_empty() {
        return None;
    }
    let mut listeners = scan
        .sockets
        .iter()
        .filter(|s| s.protocol == Protocol::Tcp && s.local.1 == port)
        .filter(|s| !s.local.0.to_canonical().is_loopback())
        .peekable();
    let listener = if listeners.peek().is_none() {
        // The process asks other computers as well, an LDAP server for
        // example, from a port that the kernel picks.
        if temporary.contains(&port) {
            return None;
        }
        Behind::Nothing
    } else if listeners.any(|s| scan.pids(s).any(|pid| pids.contains(&pid))) {
        Behind::Itself
    } else {
        Behind::Another
    };
    Some(Login { port, listener })
}

/// The ports among `listeners`, given the SSH units that are enabled.
///
/// Only a socket of root counts. Any user can run a program called `sshd` on
/// a port of his choice, and that port would be opened to everybody. What
/// root runs under that name without fitting either test may be the real
/// server, from a container or a folder of its own: in use, port only
/// suspected.
///
/// `starts_ssh` tells whether the service behind a socket unit is a server.
/// It is asked only about sockets that wait for their first connection.
/// `logins` are those of now, see [`login`], and `nobody_near` goes into the
/// answer.
fn ssh_ports(
    enabled_units: &[String],
    listeners: &[Listener],
    starts_ssh: impl Fn(Option<&Unit>) -> anyhow::Result<bool>,
    logins: impl IntoIterator<Item = Login>,
    nobody_near: bool,
) -> anyhow::Result<SshPorts> {
    let mut found = SshPorts {
        nobody_near,
        ..Default::default()
    };
    for listener in listeners {
        let port = listener.local.1;
        if !is_way_in(listener.uid, listener.local) {
            continue;
        }
        let unit = listener.unit.as_ref();
        // The port of a login is no way in, and somebody else's program can
        // have it next.
        let in_session = unit.is_some_and(|u| is_session(&u.name));
        // Not every program in the unit is the server: without pam_systemd,
        // whatever root starts from a login stays there.
        let in_unit = unit.is_some_and(|u| u.system && is_ssh_unit(&u.name));
        let mut servers = listener.servers.iter().filter(|s| !s.is_login);
        let is_server = servers.any(|s| in_unit || s.uid == 0 && s.is_sealed);
        if !in_session && (is_server || in_unit && listener.is_waiting) {
            found.ports.insert(port);
        } else if !listener.servers.is_empty() || listener.is_waiting && starts_ssh(unit)? {
            found.suspected.insert(port);
            found.unknown = true;
        }
    }
    // Enabled and silent: stopped at this moment, failed, or on loopback.
    if found.ports.is_empty() && !enabled_units.is_empty() {
        found.unknown = true;
    }
    found.add_logins(logins);
    Ok(found)
}

/// Whether `unit` is one of [`UNITS`]: `sshd.service`, the template
/// `tinyssh@.socket` or its instance `tinyssh@22.socket`.
fn is_ssh_unit(unit: &str) -> bool {
    let Some((name, "service" | "socket")) = unit.rsplit_once('.') else {
        return false;
    };
    UNITS.contains(&name.split('@').next().unwrap_or_default())
}

/// Whether `unit` holds the processes of one login: a session of logind, or
/// the instance of `sshd@.service` that a socket started for it.
fn is_session(unit: &str) -> bool {
    unit.starts_with("session-") && unit.ends_with(".scope")
        || is_ssh_unit(unit) && unit.contains('@') && unit.ends_with(".service")
}

/// Whether the service that the socket unit `unit` starts runs an SSH
/// server, whatever the names of the two. True as well when that cannot be
/// read: a port nobody knows about must not be closed without a word.
fn starts_ssh(unit: Option<&Unit>) -> anyhow::Result<bool> {
    let Some(socket) = unit.filter(|u| u.system && u.name.ends_with(".socket")) else {
        return Ok(true);
    };
    let ask = |property: &str, unit: &str| -> anyhow::Result<String> {
        let (code, answer, errors) = systemctl(&["show", property, "--", unit])?;
        if code != Some(0) {
            warn!(
                "systemctl does not say what {} starts, so it counts as SSH: {}",
                socket.name,
                errors.lines().next().unwrap_or("no reason given")
            );
        }
        Ok(answer)
    };
    let service = started_by(&socket.name, &ask("--property=Triggers", &socket.name)?);
    Ok(names_server(&ask("--property=ExecStart", &service)?))
}

/// The service that `socket` starts, from the answer of `systemctl show`.
/// With `Accept=yes` it triggers none: each connection gets an instance of
/// the template with the socket's name. Any instance has its command.
fn started_by(socket: &str, triggers: &str) -> String {
    let triggered = triggers
        .lines()
        .filter_map(|line| line.strip_prefix("Triggers="))
        .flat_map(str::split_whitespace)
        .find(|unit| unit.ends_with(".service"));
    triggered.map(str::to_string).unwrap_or_else(|| {
        let name = socket.strip_suffix(".socket").unwrap_or(socket);
        let name = name.split('@').next().unwrap_or_default();
        format!("{name}@0.service")
    })
}

/// Whether `command`, the `ExecStart` of `systemctl show`, has the path of a
/// server anywhere, or no command at all.
fn names_server(command: &str) -> bool {
    let ends_word = |c: char| c.is_whitespace() || "=;'\"".contains(c);
    !command.contains("path=")
        || command
            .split(ends_word)
            .any(|word| is_server(Path::new(word)))
}

/// `pid` as an SSH server, if its file is named like one.
fn server(pid: u32) -> Option<Server> {
    let process = PathBuf::from(format!("/proc/{pid}"));
    let path = server_file(pid)?;
    let image = fs::metadata(process.join("exe")).ok()?;
    let status = fs::read(process.join("status")).ok()?;
    let (parent, uid, ..) = status_ids(&String::from_utf8_lossy(&status))?;
    Some(Server {
        uid,
        is_sealed: sealed_identity(&path) == Some((image.dev(), image.ino())),
        is_login: parent.is_some_and(|parent| server_file(parent).is_some()),
    })
}

/// The file `pid` runs, if it is named like an SSH server.
fn server_file(pid: u32) -> Option<PathBuf> {
    let path = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    is_server(&path).then_some(path)
}

/// Whether the file is named like an SSH server.
pub(crate) fn is_server(path: &Path) -> bool {
    let name = path.file_name().and_then(|name| name.to_str());
    name.is_some_and(is_server_name)
}

/// The name of the file `pid` runs.
fn file_of(pid: u32) -> Option<String> {
    let path = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    Some(path.file_name()?.to_str()?.to_string())
}

/// Whether a process that runs `file` serves a login: a server, or the
/// `sshd-session` that OpenSSH runs since 9.8, by whatever name its package
/// gives them (`hpnsshd`).
fn is_login_name(file: &str) -> bool {
    is_server_name(file) || file.contains("sshd")
}

/// A server that was upgraded and not restarted still has its name.
fn is_server_name(file: &str) -> bool {
    SERVERS.contains(&file.strip_suffix(DELETED_SUFFIX).unwrap_or(file))
}

/// The SSH units that are enabled.
fn enabled_units() -> anyhow::Result<Vec<String>> {
    let ask = |args: &[&str], names: &[&str]| -> anyhow::Result<Answer> {
        let mut args = args.to_vec();
        let patterns: Vec<String> = UNITS
            .iter()
            .flat_map(|unit| names.iter().map(move |name| format!("{unit}{name}")))
            .collect();
        args.extend(patterns.iter().map(String::as_str));
        systemctl(&args)
    };
    // An instance can have a file of its own.
    let names = [".service", ".socket", "@*.service", "@*.socket"];
    let (code, stdout, stderr) = ask(&["list-unit-files", "--"], &names)?;
    let mut enabled = parse_unit_files(code, &stdout, &stderr)?;
    // Without `--all`, one that does not run is left out.
    let show = ["show", "--all", "--property=Id,UnitFileState", "--"];
    let (code, stdout, stderr) = ask(&show, &names[2..])?;
    anyhow::ensure!(
        code == Some(0),
        "systemctl show failed (exit code {code:?}): {}",
        stderr.trim()
    );
    enabled.extend(enabled_instances(&stdout));
    Ok(enabled)
}

fn systemctl(args: &[&str]) -> anyhow::Result<Answer> {
    let plain = ["--no-pager", "--no-legend", "--plain"];
    systemctl::run(&[&plain[..], args].concat())
}

/// The enabled units in the answer of `systemctl list-unit-files`, whose
/// lines are the name, the state and the preset.
///
/// `indirect` does not count. It says of a template that something else links
/// to it: an instance that is enabled, or no more than another name. Since
/// systemd 256 a generator gives `sshd@.service` such a name at every boot.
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
        let counts = ["enabled", "enabled-runtime", "linked"].contains(&state);
        (counts && is_ssh_unit(name)).then(|| name.to_string())
    };
    Ok(stdout.lines().filter_map(enabled).collect())
}

/// The enabled units in the answer of `systemctl show`, a paragraph for each.
/// `list-unit-files` names no instance that has no file. One that runs without
/// being enabled is found by where it listens, and can be a single login.
fn enabled_instances(shown: &str) -> Vec<String> {
    let enabled = |unit: &str| {
        let property = |name: &str| unit.lines().find_map(|line| line.strip_prefix(name));
        let is_enabled = matches!(
            property("UnitFileState="),
            Some("enabled" | "enabled-runtime")
        );
        let name = property("Id=").filter(|name| is_enabled && is_ssh_unit(name));
        name.map(str::to_string)
    };
    shown.split("\n\n").filter_map(enabled).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead as _;
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::OwnedFd;
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    const SEALED: Server = Server {
        uid: 0,
        is_sealed: true,
        is_login: false,
    };
    const LOOSE: Server = Server {
        is_sealed: false,
        ..SEALED
    };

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
            is_waiting: false,
        }
    }

    /// A socket of root that the service manager holds for `unit`.
    fn waiting(local: &str, unit: &str) -> Listener {
        Listener {
            is_waiting: true,
            ..listener(0, local, Some((unit, true)), &[])
        }
    }

    /// The ports, and whether one is unknown.
    fn ports(units: &[&str], listeners: &[Listener]) -> (Vec<u16>, bool) {
        let found = search(units, listeners);
        (found.ports.into_iter().collect(), found.unknown)
    }

    fn search(units: &[&str], listeners: &[Listener]) -> SshPorts {
        search_with(units, listeners, Vec::new(), false)
    }

    fn search_with(
        units: &[&str],
        listeners: &[Listener],
        logins: Vec<Login>,
        nobody_near: bool,
    ) -> SshPorts {
        let units: Vec<String> = units.iter().map(|u| u.to_string()).collect();
        // What systemctl would say of the service behind a socket.
        let starts_ssh = |unit: Option<&Unit>| Ok(unit.is_none_or(|u| u.name == "remote.socket"));
        ssh_ports(&units, listeners, starts_ssh, logins, nobody_near).unwrap()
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
        let socket = [waiting("192.168.50.1:2222", "ssh.socket")];
        assert_eq!(ports(&["ssh.socket"], &socket), (vec![2222], false));
        // How Arch starts tinyssh, on the port of the instance's name.
        let instance = [waiting("[::]:22", "tinyssh@22.socket")];
        assert_eq!(ports(&["tinyssh@22.socket"], &instance), (vec![22], false));
        assert_eq!(ports(&[], &instance), (vec![22], false), "started by hand");
    }

    #[test]
    fn a_socket_unit_with_another_name_is_judged_by_what_it_starts() {
        let known = || waiting("0.0.0.0:22", "sshd.socket");
        let other = waiting("0.0.0.0:2222", "remote.socket");
        assert_eq!(ports(&[], &[known(), other]), (vec![22], true));
        let web = waiting("0.0.0.0:9090", "cockpit.socket");
        assert_eq!(ports(&[], &[known(), web]), (vec![22], false));
        let inside = waiting("127.0.0.1:2222", "remote.socket");
        assert_eq!(ports(&[], &[inside]), (vec![], false));
        // Without BPF, systemd creates sockets outside the unit's cgroup.
        let mut nameless = waiting("0.0.0.0:2222", "");
        nameless.unit = None;
        assert_eq!(ports(&[], &[nameless]), (vec![], true));
        // systemctl did not answer.
        let asked = [waiting("0.0.0.0:2222", "remote.socket")];
        let no_answer = |_: Option<&Unit>| anyhow::bail!("timeout");
        assert!(ssh_ports(&[], &asked, no_answer, [], false).is_err());
    }

    #[test]
    fn the_command_behind_a_socket_is_found() {
        // Accept=no, then Accept=yes.
        assert_eq!(started_by("a.socket", "Triggers=b.service\n"), "b.service");
        assert_eq!(started_by("a.socket", "Triggers=\n"), "a@0.service");
        assert_eq!(started_by("a@22.socket", ""), "a@0.service");
        let runs = |command: &str| {
            names_server(&format!(
                "ExecStart={{ path={command} ; ignore_errors=yes ; start_time=[n/a] ; \
                 pid=0 ; status=0/0 }}\n"
            ))
        };
        assert!(runs("/usr/bin/sshd ; argv[]=/usr/bin/sshd -i"));
        assert!(runs(
            "/usr/bin/tinysshd ; argv[]=/usr/bin/tinysshd -l /etc/tinyssh"
        ));
        assert!(runs(
            "/bin/sh ; argv[]=/bin/sh -c \"exec /usr/sbin/dropbear\""
        ));
        assert!(!runs(
            "/usr/lib/cockpit/cockpit-tls ; argv[]=/usr/lib/cockpit/cockpit-tls"
        ));
        assert!(!runs(
            "/usr/bin/sshguard ; argv[]=/usr/bin/sshguard --sshd-log"
        ));
        assert!(names_server("ExecStart=\n"), "no such unit");
        assert!(names_server(""));
        // Only system units are asked about: this one does not run systemctl.
        let of_user = Unit {
            name: "user@0.service".into(),
            system: false,
        };
        assert!(starts_ssh(Some(&of_user)).unwrap() && starts_ssh(None).unwrap());
    }

    /// `ssh -R '*:8080:localhost:3000' root@server`, before OpenSSH 9.8.
    #[test]
    fn a_port_opened_by_a_session_is_not_a_port_of_ssh() {
        let known = || listener(0, "0.0.0.0:22", SERVICE, &[SEALED]);
        for session in [
            "session-3.scope",
            "sshd@0-10.0.0.1:22-10.0.0.2:50000.service",
        ] {
            let system = session.ends_with(".service");
            let tunnel = listener(0, "0.0.0.0:8080", Some((session, system)), &[SEALED]);
            // An sshd started by hand from a root shell looks the same.
            assert_eq!(
                ports(&[], &[known(), tunnel]),
                (vec![22], true),
                "{session}"
            );
        }
        // Since 9.8 that process has another name.
        let newer = listener(0, "0.0.0.0:8080", Some(("session-3.scope", false)), &[]);
        assert_eq!(ports(&[], &[known(), newer]), (vec![22], false));
        // A socket of root that a unit lends to a service of a user.
        let user = Server {
            uid: 1000,
            ..SEALED
        };
        let lent = listener(0, "0.0.0.0:8080", Some(("web.socket", true)), &[user]);
        assert_eq!(ports(&[], &[known(), lent]), (vec![22], true));
    }

    /// Without pam_systemd, and with dropbear, a login of root stays in the
    /// unit of the server, with all it starts: `python3 -m http.server 8080`.
    /// The port was opened to everybody.
    #[test]
    fn what_root_starts_from_a_login_is_not_ssh() {
        for unit in ["sshd.service", "ssh.service", "dropbear.service"] {
            let known = || listener(0, "0.0.0.0:22", Some((unit, true)), &[SEALED]);
            let program = listener(0, "0.0.0.0:8080", Some((unit, true)), &[]);
            assert_eq!(ports(&[], &[known(), program]), (vec![22], false), "{unit}");
            // `ssh -R '*:8080:...'`, by the process of the login.
            let login = Server {
                is_login: true,
                ..SEALED
            };
            let forward = listener(0, "0.0.0.0:8080", Some((unit, true)), &[login]);
            let found = search(&[], &[known(), forward]);
            assert_eq!(found.ports, [22].into(), "{unit}");
            assert_eq!(found.suspected, [8080].into(), "{unit}");
        }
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

    /// Somebody can be connected there now. Not on the port of a server that
    /// is not there.
    #[test]
    fn a_port_nobody_vouches_for_is_kept_apart() {
        let by_hand = |servers| listener(0, "[::]:2222", Some(("session-3.scope", false)), servers);
        let known = || listener(0, "0.0.0.0:22", SERVICE, &[SEALED]);
        for odd in [
            by_hand(&[SEALED]),
            by_hand(&[LOOSE]),
            waiting("0.0.0.0:2222", "remote.socket"),
        ] {
            let found = search(&[], &[known(), odd]);
            assert_eq!(found.suspected, [2222].into());
            assert_eq!(found.all().collect::<Vec<_>>(), [22, 2222]);
            assert!(found.unknown && found.has(22) && found.has(2222) && !found.has(23));
        }
        let silent = search(&["sshd.service"], &[]);
        assert!(silent.unknown && silent.all().next().is_none());
    }

    /// xinetd listens and starts `sshd -i`, or the server has another name.
    /// Nothing but the sessions that are open shows that SSH is in use.
    #[test]
    fn those_who_are_logged_in_tell_of_a_port_nobody_knew() {
        let with = |logins: Vec<(u16, Behind)>| {
            let sshd = [listener(0, "0.0.0.0:22", SERVICE, &[SEALED])];
            let logins = logins.into_iter();
            let logins = logins.map(|(port, listener)| Login { port, listener });
            let found = search_with(&[], &sshd, logins.collect(), true);
            assert!(found.nobody_near && !search(&[], &sshd).nobody_near);
            assert_eq!(found.ports, [22].into());
            (found.suspected, found.left, found.unknown)
        };
        let none = BTreeSet::new;
        let logins = vec![(22, Behind::Another), (22, Behind::Nothing)];
        assert_eq!(with(logins), (none(), none(), false));
        let inetd = vec![(2222, Behind::Another), (2222, Behind::Another)];
        assert_eq!(with(inetd), ([2222].into(), none(), true));
        let moved = vec![(2200, Behind::Nothing)];
        assert_eq!(with(moved), (none(), [2200].into(), false));
        let forwarded = vec![(8080, Behind::Itself)];
        assert_eq!(with(forwarded), (none(), none(), false));
    }

    #[test]
    fn a_login_is_known_by_the_name_of_what_serves_it() {
        for name in [
            "sshd",
            "sshd-session",
            "hpnsshd",
            "dropbear",
            "tinysshd",
            "sshd (deleted)",
        ] {
            assert!(is_login_name(name), "{name}");
        }
        for name in ["ssh", "sshguard", "sslh", "xinetd"] {
            assert!(!is_login_name(name), "{name}");
        }
    }

    #[test]
    fn only_enabled_units_with_the_known_names_count() {
        let listed = "\
ssh.socket            enabled         enabled
sshd.service          alias           -
ssh.service           disabled        enabled
dropbear.service      linked          disabled
tinyssh.socket        enabled-runtime disabled
sshguard.service      enabled         disabled
ssh-tunnel@.service   indirect        disabled
sshd-vsock.socket     enabled         disabled
sshd@.service         static          -
tinyssh@.socket       indirect        disabled
sshd@2222.service     enabled         disabled
sshd.socket           indirect        disabled
ssh.timer             enabled         disabled
broken
";
        assert_eq!(
            parse_unit_files(Some(0), listed, "").unwrap(),
            [
                "ssh.socket",
                "dropbear.service",
                "tinyssh.socket",
                "sshd@2222.service"
            ]
        );
        let none = parse_unit_files(Some(1), "", "").unwrap();
        assert!(none.is_empty(), "no such unit");
        let error = "Failed to connect to bus: No such file or directory";
        assert!(parse_unit_files(Some(1), "", error).is_err());
        assert!(parse_unit_files(None, "", "").is_err(), "killed");
        assert!(parse_unit_files(Some(1), listed, "").is_err());
    }

    /// Arch with OpenSSH installed and switched off: systemd-ssh-generator has
    /// given `sshd@.service` a second name. The first start left a new
    /// installation unfiltered over it.
    #[test]
    fn a_template_is_in_use_when_one_of_its_instances_is_enabled() {
        let listed = "\
sshd.service             disabled  disabled
sshd@.service            indirect  disabled
tinyssh@.socket          indirect  disabled
sshd-unix-local.socket   generated -
";
        let files = parse_unit_files(Some(0), listed, "").unwrap();
        assert_eq!(files, [""; 0]);
        // The second is a login over the socket of that generator.
        let shown = "\
Id=tinyssh@2222.socket
UnitFileState=enabled

Id=sshd@0-4106-595_241-0.service
UnitFileState=static

Id=tinyssh@3333.socket
UnitFileState=disabled

Id=dropbear@22.socket
UnitFileState=enabled-runtime

Id=sshguard@1.service
UnitFileState=enabled
";
        let enabled = ["tinyssh@2222.socket", "dropbear@22.socket"];
        assert_eq!(enabled_instances(shown), enabled);
        assert_eq!(enabled_instances(""), [""; 0], "none is loaded");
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
        assert!(!is_ssh_unit("sshd") && !is_ssh_unit("") && !is_ssh_unit("@.socket"));
    }

    /// Starts a program that has just been copied. Another test's fork briefly
    /// holds the copy open.
    fn start(command: &mut Command) -> Child {
        let mut tries = (0..40).map(|_| command.spawn());
        let started = tries.find_map(|spawned| match spawned {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                std::thread::sleep(Duration::from_millis(50));
                None
            }
            other => Some(other.unwrap()),
        });
        started.expect("started")
    }

    /// Real sockets and a real process named `sshd-session`, all of this user:
    /// first this process listens in the place of xinetd, then the one that
    /// serves the login does, then nobody.
    #[test]
    fn a_login_is_told_by_the_process_that_serves_it() {
        let listener = TcpListener::bind("0.0.0.0:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (served, _) = listener.accept().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sshd-session");
        fs::copy("/bin/sh", &path).unwrap();
        // It has the listener too, or an empty file in its place.
        let serve = |second: OwnedFd| {
            start(
                Command::new(&path)
                    .args(crate::process_resolve::SH_WAITS)
                    .stdin(OwnedFd::from(served.try_clone().unwrap()))
                    .stdout(second),
            )
        };
        let nothing = || fs::File::open("/dev/null").unwrap().into();
        let connection = |port| {
            let connections = match sock_diag::connections() {
                Ok(connections) => connections,
                Err(e) => {
                    eprintln!("skipped: sock_diag unavailable here ({e})");
                    return None;
                }
            };
            connections.into_iter().find(|c| c.local.1 == port)
        };
        let Some(connection) = connection(port) else {
            return;
        };
        let mut child = serve(nothing());
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        // Until the copy runs and may be looked at. Another test's fork can have
        // the listener for a moment.
        let wait_for = |listener: Behind| {
            let expected = Some(Login { port, listener });
            let deadline = Instant::now() + Duration::from_secs(20);
            let mut found = None;
            while found != expected && Instant::now() < deadline {
                let scan = Scan::read_also(&[uid], &[connection]).unwrap();
                found = login(&scan, &connection, &(0..=0));
            }
            assert_eq!(found, expected);
        };
        wait_for(Behind::Another);
        let listener = OwnedFd::from(listener);
        let _ = child.kill();
        let _ = child.wait();
        let mut child = serve(listener.try_clone().unwrap());
        drop(listener);
        wait_for(Behind::Itself);
        let _ = child.kill();
        let _ = child.wait();
        let mut child = serve(nothing());
        wait_for(Behind::Nothing);
        let scan = Scan::read_also(&[uid], &[connection]).unwrap();
        // One that sshd itself opened, for all anybody can tell.
        assert_eq!(login(&scan, &connection, &(port..=port)), None);
        let stranger = LocalSocket {
            info: sock_diag::SockInfo {
                uid: uid + 1,
                ..connection.info
            },
            ..connection
        };
        assert_eq!(login(&scan, &stranger, &(0..=0)), None);
        let _ = child.kill();
        let _ = child.wait();
    }

    /// A user's own `sshd`, running for real, and one that it starts.
    #[test]
    fn a_server_from_a_users_folder_is_not_sealed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sshd");
        fs::copy("/bin/sh", &path).unwrap();
        // It starts itself again, as for a login, and that one says its number
        // and waits.
        let mut child = start(
            Command::new(&path)
                .args(["-c", "\"$0\" -c 'echo $$; read _'; :"])
                .arg(&path)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped()),
        );
        let mut login = String::new();
        let mut said = std::io::BufReader::new(child.stdout.take().unwrap());
        said.read_line(&mut login).unwrap();
        // For a moment after its exec, only root may look at a process.
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let found = [child.id(), login.trim().parse().unwrap()].map(|pid| loop {
            let found = server(pid);
            if found.is_some() || std::time::Instant::now() > deadline {
                break found;
            }
            std::thread::sleep(Duration::from_millis(1));
        });
        // The end of its input ends the second, and that the first.
        drop(child.stdin.take());
        let _ = child.wait();
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        let expected = [false, true].map(|is_login| Server {
            uid,
            is_login,
            ..LOOSE
        });
        assert_eq!(found, expected.map(Some));
    }

    /// Runs systemctl and needs root for the descriptors of sshd. In a VM
    /// with sshd on port 22: `<test binary> --ignored the_port_of_a_real_sshd`.
    /// Again with tinyssh@22.socket in its place, and with a socket unit of
    /// another name that starts `sshd -i` on 2222 beside it, which makes
    /// `unknown` true.
    #[test]
    #[ignore = "needs root, systemd and sshd: run it in a VM"]
    fn the_port_of_a_real_sshd_is_found() {
        let found = find().unwrap();
        assert!(found.ports.contains(&22) && !found.unknown, "{found:?}");
        assert!(found.programs[&22].iter().all(Process::exe_is_known));
    }
}
