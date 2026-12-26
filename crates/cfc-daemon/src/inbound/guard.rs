//! `colony-firewalld --check-inbound`: what loading the inbound rules would
//! cut off.
//!
//! `colony-firewall-nft-inbound.service` asks before it loads the table (see
//! `scripts/inbound-lockout-guard.sh`), at each boot and when an administrator
//! starts it by hand. A session that is open survives the load, and its owner
//! finds out that no rule lets them in when they come back.
//!
//! The unit does not start when the answer is yes, and the network managers
//! require it. So the answer is yes for one reason only, a loss that was found.
//! Whatever could not be found out lets the table load, with a line in the
//! journal.

use crate::config::Config;
use crate::convert;
use crate::reachable::{is_connected, losses, Loss, LossKind, Machine, System};
use crate::storage::{self, RuleStore};
use cfc_core::RuleSet;
use cfc_proto::v1 as pb;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

/// The exit code for a loss, the only one that keeps the table out.
const LOSS: i32 = 3;
const UNKNOWN: i32 = 1;

/// The script kills the check after ten seconds. This is sooner, so that the
/// journal says what happened.
const LIMIT: Duration = Duration::from_secs(8);

/// Where the daemon is found.
#[derive(Debug, Clone)]
pub(crate) struct Daemon {
    /// Its configuration, which names the database.
    pub(crate) config: PathBuf,
    pub(crate) socket: PathBuf,
}

/// Runs the check and returns the exit code. `config` is the file of the
/// daemon.
pub fn run(config: &Path) -> i32 {
    let daemon = Daemon {
        config: config.into(),
        socket: cfc_proto::DEFAULT_SOCKET_PATH.into(),
    };
    run_on(is_connected, System, daemon)
}

fn run_on(
    is_connected: impl FnOnce() -> io::Result<bool> + Send + 'static,
    machine: impl Machine + 'static,
    daemon: Daemon,
) -> i32 {
    verdict(LIMIT, move || check(is_connected(), &machine, &daemon))
}

/// The exit code for what `check` finds, which is also said on standard error.
fn verdict(
    limit: Duration,
    check: impl FnOnce() -> Result<Vec<Loss>, String> + Send + 'static,
) -> i32 {
    let (done, answer) = mpsc::channel();
    std::thread::spawn(move || done.send(check()));
    let found = answer.recv_timeout(limit).unwrap_or_else(|why| {
        Err(match why {
            RecvTimeoutError::Timeout => format!("no answer within {} seconds", limit.as_secs()),
            RecvTimeoutError::Disconnected => "the check failed".into(),
        })
    });
    match found {
        Ok(lost) if lost.is_empty() => 0,
        Ok(lost) => {
            say(&refusal(&lost));
            LOSS
        }
        Err(why) => {
            say(&format!(
                "cannot tell whether the inbound rules cut anybody off: {why}\n"
            ));
            UNKNOWN
        }
    }
}

/// Not `eprint!`, which panics when nobody reads: a journal that has gone away
/// must not turn a loss into another exit code.
fn say(text: &str) {
    let _ = io::stderr().write_all(text.as_bytes());
}

/// The ways in that somebody uses at this moment and that would close.
///
/// The connections come first. At boot there is none, and then neither the
/// configuration nor the database is needed.
fn check(
    is_connected: io::Result<bool>,
    machine: &dyn Machine,
    daemon: &Daemon,
) -> Result<Vec<Loss>, String> {
    let is_connected = is_connected.map_err(|e| format!("reading the open connections: {e}"))?;
    if !is_connected {
        return Ok(Vec::new());
    }
    let seen = machine.reachable(0);
    let mut lost = Vec::new();
    if seen.has_logins() {
        lost = losses(&rules_of(daemon)?, &seen);
        // Nobody is cut off from a tunnel that carries no session.
        lost.retain(|loss| loss.sessions > 0);
    }
    let mut unsure = seen.problems;
    if seen.ssh.unknown {
        unsure.push("SSH is in use, and nobody can say for sure on which port".into());
    }
    if lost.is_empty() && !unsure.is_empty() {
        return Err(unsure.join("; "));
    }
    Ok(lost)
}

/// The rules the daemon starts with, or the inbound ones it has now when it
/// runs: it lets nobody else read the database.
pub(crate) fn rules_of(daemon: &Daemon) -> Result<RuleSet, String> {
    // Without a configuration nobody knows where the rules are.
    let config = Config::load_or_default(&daemon.config).map_err(|e| format!("{e:#}"))?;
    let path = &config.storage.path;
    let is_missing = |e: io::Error| e.kind() == io::ErrorKind::NotFound;
    if std::fs::metadata(path).is_err_and(is_missing) {
        // The daemon has never run, and will start without any rule.
        return Ok(RuleSet::default());
    }
    RuleStore::read_rules(path).or_else(|e| {
        let why = format!("reading the rules in {}: {e:#}", path.display());
        if !storage::is_locked(&e) {
            return Err(why);
        }
        ask_for_the_rules(&daemon.socket).map_err(|e| format!("{why}; asking the daemon: {e}"))
    })
}

fn ask_for_the_rules(socket: &Path) -> Result<RuleSet, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let listed = runtime.block_on(async {
        let mut daemon = cfc_client::Client::connect(socket).await?;
        daemon.list_rules().await
    });
    let mut rules = RuleSet::default();
    for rule in &listed.map_err(|e| e.to_string())? {
        let scope = rule.scope.as_ref().filter(|scope| scope.has_direction);
        if scope.is_none_or(|scope| scope.direction() != pb::Direction::Inbound) {
            continue;
        }
        match convert::rule_from_pb(rule) {
            Ok(rule) => rules.rules.push(rule),
            // The daemon keeps some rules of older versions that no client may
            // store any more. Without an Allow there can only be more losses.
            Err(_) if rule.action() == pb::Action::Allow => {}
            Err(why) => return Err(why),
        }
    }
    rules.sort_deterministic();
    Ok(rules)
}

fn refusal(lost: &[Loss]) -> String {
    let mut text = String::from(
        "REFUSING to load the inbound rules. These SSH sessions are open, and no lasting rule \
         would let them in again:\n",
    );
    for Loss { kind, sessions } in lost {
        text += &match kind {
            LossKind::SshPort(port) => format!("  {sessions} on port {port}\n"),
            // It has no session, so it is not among them.
            LossKind::SshNotFound => continue,
            LossKind::Tunnel(name) => {
                format!(
                    "  {sessions} through {name}: no rule opens the port that carries it, or SSH \
                     to its addresses\n"
                )
            }
        };
    }
    text += "\
Switch the filtering on with this command, which keeps SSH open and asks about
the rest:
  sudo cfc inbound on
Or add a rule first, for example:
  sudo cfc rules add --direction in --action allow --protocol tcp \\
      --dst-port 22 --name ssh-inbound
Or, with a screen and a keyboard on this machine:
  systemctl set-environment CFC_INBOUND_FORCE=1

A start that fails does not undo `systemctl enable`. If the unit is enabled,
the next boot loads the rules while nobody is connected, and only a rule lets
a new connection in. Until then, starting NetworkManager or systemd-networkd
runs this check too and fails with it. To stay without the filtering:
  systemctl disable colony-firewall-nft-inbound
";
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reachable::tests::{program, rule, seen, session};
    use crate::reachable::{port_rule, Listener, Reachable, Tunnel};
    use crate::ssh_ports::SshPorts;
    use cfc_core::{Action, Duration as Lasts, Protocol, Rule, SrcNet};
    use rusqlite::Connection;

    /// A computer that looks like this, or must not be looked at.
    struct Computer(Option<Reachable>);

    impl Machine for Computer {
        fn reachable(&self, _: u32) -> Reachable {
            self.0.clone().expect("looked at for nothing")
        }
        fn listeners(&self, _: u32) -> io::Result<Vec<Listener>> {
            unreachable!()
        }
        fn ssh(&self) -> io::Result<SshPorts> {
            unreachable!()
        }
    }

    /// Two people connected to sshd on 22, one from the local network, and
    /// one to a web server.
    fn in_use() -> Reachable {
        let mut seen = seen(Vec::new());
        seen.sessions = vec![
            session("192.168.1.20", 22, 0),
            session("203.0.113.9", 22, 0),
            session("203.0.113.9", 443, 1),
        ];
        seen
    }

    struct Disk {
        folder: tempfile::TempDir,
    }

    impl Disk {
        /// A daemon's files, without a database yet.
        fn new() -> Self {
            let disk = Self {
                folder: tempfile::tempdir().unwrap(),
            };
            let path = disk.database();
            let text = format!("[storage]\npath = {:?}\n", path.to_str().unwrap());
            std::fs::write(disk.config(), text).unwrap();
            disk
        }

        fn with(rules: &[Rule]) -> Self {
            let disk = Self::new();
            let store = RuleStore::open(&disk.database()).unwrap();
            store.apply_rules(rules, false).unwrap();
            disk
        }

        fn config(&self) -> PathBuf {
            self.folder.path().join("daemon.toml")
        }

        /// Nobody listens on the socket.
        fn daemon(&self) -> Daemon {
            Daemon {
                config: self.config(),
                socket: self.folder.path().join("cfc.sock"),
            }
        }

        fn database(&self) -> PathBuf {
            self.folder.path().join("rules.db")
        }

        fn check(&self, seen: Reachable) -> Result<Vec<(String, u32)>, String> {
            let lost = check(Ok(true), &Computer(Some(seen)), &self.daemon())?;
            Ok(lost.iter().map(|l| (l.id(), l.sessions)).collect())
        }
    }

    fn ssh(from: Option<SrcNet>) -> Rule {
        port_rule("ssh".into(), (Protocol::Tcp, 22), from)
    }

    fn lost(sessions: u32) -> Result<Vec<(String, u32)>, String> {
        Ok(vec![("ssh-22".into(), sessions)])
    }

    /// Without anybody connected, nothing about the daemon matters.
    #[test]
    fn a_boot_needs_neither_the_configuration_nor_the_database() {
        let nowhere = &Daemon {
            config: "/no/such/config".into(),
            socket: "/no/such/socket".into(),
        };
        assert_eq!(check(Ok(false), &Computer(None), nowhere), Ok(vec![]));
        let refused = check(
            Err(io::ErrorKind::PermissionDenied.into()),
            &Computer(None),
            nowhere,
        );
        assert!(refused.unwrap_err().contains("open connections"));
        // Connected, but not over SSH.
        let disk = Disk::new();
        std::fs::write(disk.config(), "not toml").unwrap();
        std::fs::write(disk.database(), "not a database").unwrap();
        let mut web = in_use();
        web.sessions.drain(..2);
        assert_eq!(disk.check(web.clone()), Ok(vec![]));
        web.problems = vec!["x could not be read".into()];
        assert_eq!(disk.check(web), Err("x could not be read".into()));
    }

    #[test]
    fn only_a_lasting_rule_for_the_port_vouches_for_a_session() {
        let everyone = Disk::with(&[ssh(None)]);
        assert_eq!(everyone.check(in_use()), Ok(vec![]));
        let local = Disk::with(&[ssh(Some(SrcNet::Local))]);
        assert_eq!(local.check(in_use()), lost(1));

        let owned = |change: fn(&mut cfc_core::RuleScope)| rule(Action::Allow, change);
        let others = [
            // For one program or one user, even one that names no port.
            owned(|s| {
                s.exe_path = Some("/usr/bin/syncthing".into());
                s.uid = Some(1000);
                s.src_net = Some(SrcNet::Any);
            }),
            owned(|s| {
                s.uid = Some(1000);
                s.dst_port = Some(22);
            }),
            // Gone at the next start of the daemon.
            Rule {
                duration: Lasts::UntilRestart,
                ..ssh(None)
            },
            Rule {
                enabled: false,
                ..ssh(None)
            },
            port_rule("other port".into(), (Protocol::Tcp, 2222), None),
            port_rule("other protocol".into(), (Protocol::Udp, 22), None),
            owned(|s| s.protocol = Some(Protocol::Icmp)),
        ];
        for other in others {
            let disk = Disk::with(std::slice::from_ref(&other));
            assert_eq!(disk.check(in_use()), lost(2), "{other:?}");
        }
        // It needs a daemon that runs and finds sshd.
        let named = owned(|s| {
            s.exe_path = Some("/usr/bin/sshd".into());
            s.uid = Some(0);
            s.src_net = Some(SrcNet::Any);
        });
        let mut seen = in_use();
        let sshd = cfc_core::Process {
            uid: Some(0),
            ..program("/usr/bin/sshd")
        };
        seen.ssh.programs = [(22, vec![sshd])].into();
        assert_eq!(Disk::with(&[named]).check(seen), lost(2));
        let refused = rule(Action::Deny, |s| {
            s.protocol = Some(Protocol::Tcp);
            s.dst_port = Some(22);
        });
        assert_eq!(Disk::with(&[ssh(None), refused]).check(in_use()), lost(2));
    }

    /// Nobody is cut off from a VPN without a session, and a refusal at boot
    /// would cost the network.
    #[test]
    fn a_tunnel_counts_when_a_session_goes_through_it() {
        let mut seen = in_use();
        seen.tunnels = vec![Tunnel {
            name: "wg0".into(),
            ports: vec![(Protocol::Udp, 51820)],
            ..Tunnel::default()
        }];
        let disk = Disk::with(&[ssh(None)]);
        assert_eq!(disk.check(seen.clone()), Ok(vec![]));
        seen.sessions[0].tunnel = Some("wg0".into());
        assert_eq!(disk.check(seen.clone()), Ok(vec![("tunnel-wg0".into(), 1)]));
        let wg = port_rule("wg".into(), (Protocol::Udp, 51820), None);
        assert_eq!(Disk::with(&[ssh(None), wg]).check(seen), Ok(vec![]));
    }

    /// sshd listens on 2222 since a moment ago, and the rule is still about 22.
    /// Or it is reached through sslh, whose port has no rule.
    #[test]
    fn a_session_whose_port_is_no_more_the_one_to_come_back_on_counts() {
        let disk = Disk::with(&[ssh(None)]);
        let mut moved = in_use();
        moved.ssh.ports = [2222].into();
        moved.sessions = vec![session("203.0.113.9", 22, 0)];
        moved.sessions[0].listener = None;
        assert_eq!(disk.check(moved), Ok(vec![("ssh-2222".into(), 1)]));
        let mut passed_on = in_use();
        passed_on.sessions.drain(..2);
        passed_on.tunnels = vec![Tunnel {
            name: "sslh".into(),
            ports: vec![(Protocol::Tcp, 443)],
            passed_on: 1,
            ..Tunnel::default()
        }];
        let lost = disk.check(passed_on.clone());
        assert_eq!(lost, Ok(vec![("tunnel-sslh".into(), 1)]));
        let https = port_rule("https".into(), (Protocol::Tcp, 443), None);
        assert_eq!(Disk::with(&[https]).check(passed_on), Ok(vec![]));
    }

    /// An sshd started by hand, or in a container on the network of the host.
    /// Whoever is connected to it would not come back either. When nothing is
    /// lost, the journal says that something is not known.
    #[test]
    fn ssh_on_a_port_nobody_vouches_for_does_not_pass_in_silence() {
        let disk = Disk::with(&[ssh(None)]);
        let mut seen = in_use();
        seen.ssh.suspected = [2222].into();
        seen.ssh.unknown = true;
        let unsure = |found: Result<Vec<(String, u32)>, String>| {
            assert!(found.unwrap_err().contains("on which port"));
        };
        unsure(disk.check(seen.clone()));
        seen.sessions.push(session("203.0.113.9", 2222, 0));
        assert_eq!(disk.check(seen.clone()), Ok(vec![("ssh-2222".into(), 1)]));
        // Nobody is connected to the one that is known.
        seen.sessions.retain(|session| session.port != 22);
        assert_eq!(disk.check(seen.clone()), Ok(vec![("ssh-2222".into(), 1)]));
        // Nobody knows any port, and somebody is connected to something.
        seen.ssh.ports.clear();
        seen.ssh.suspected.clear();
        unsure(disk.check(seen));
    }

    /// From an open session to the exit code the script goes by.
    #[test]
    fn a_session_nobody_lets_in_again_ends_in_the_code_for_a_loss() {
        let run = |connected: bool, rules: &[Rule]| {
            let machine = Computer(connected.then(in_use));
            run_on(move || Ok(connected), machine, Disk::with(rules).daemon())
        };
        assert_eq!(run(true, &[]), 3);
        assert_eq!(run(true, &[ssh(None)]), 0);
        assert_eq!(run(false, &[]), 0);
        let broken = Disk::new();
        std::fs::write(broken.config(), "[storage\n").unwrap();
        let run = run_on(|| Ok(true), Computer(Some(in_use())), broken.daemon());
        assert_eq!(run, 1);
        // The script does not wait for longer than ten seconds.
        let script = include_str!("../../../../scripts/inbound-lockout-guard.sh");
        assert!(script.contains("timeout -k 1 10 ") && LIMIT.as_secs() < 10);
        assert!(script.contains("[ \"$code\" = 3 ] && exit 1"));
    }

    /// The daemon has never run, so it has no rule.
    #[test]
    fn a_missing_database_holds_no_rule() {
        let disk = Disk::new();
        assert_eq!(disk.check(in_use()), lost(2));
        assert!(!disk.database().exists(), "it is the daemon's to make");
    }

    /// Whatever is wrong with the files, the reason is not a loss.
    #[test]
    fn rules_that_cannot_be_read_are_no_loss() {
        let disk = Disk::with(&[ssh(None)]);
        std::fs::write(disk.config(), "[storage\n").unwrap();
        assert!(disk.check(in_use()).unwrap_err().contains("daemon.toml"));
        let disk = Disk::new();
        for broken in [&b"unreadable rule database"[..], b""] {
            std::fs::write(disk.database(), broken).unwrap();
            assert!(disk.check(in_use()).unwrap_err().contains("rules.db"));
        }
        std::fs::remove_file(disk.database()).unwrap();
        std::fs::create_dir(disk.database()).unwrap();
        assert!(disk.check(in_use()).is_err());
        // Of a daemon after this one.
        let disk = Disk::with(&[]);
        let conn = Connection::open(disk.database()).unwrap();
        conn.pragma_update(None, "user_version", 2).unwrap();
        assert!(disk.check(in_use()).unwrap_err().contains("newer"));
        // Read in part, and still a loss.
        let mut seen = in_use();
        seen.problems = vec!["the network interfaces could not be read".into()];
        assert_eq!(Disk::with(&[]).check(seen.clone()), lost(2));
        assert!(Disk::with(&[ssh(None)]).check(seen).is_err());
    }

    /// The daemon was killed, writes with the settings of 0.11, or runs. That
    /// one is asked: `ipc::tests::together` has it answer.
    #[test]
    fn a_database_in_use_is_read() {
        let disk = Disk::with(&[ssh(None)]);
        let writer = Connection::open(disk.database()).unwrap();
        writer
            .execute_batch("BEGIN IMMEDIATE; DELETE FROM rules;")
            .unwrap();
        assert_eq!(disk.check(in_use()), Ok(vec![]), "not committed");
        // The files as a daemon leaves them that dies now.
        let dead = Disk::new();
        for name in ["rules.db", "rules.db-wal"] {
            let copy = dead.folder.path().join(name);
            std::fs::copy(disk.folder.path().join(name), copy).unwrap();
        }
        assert_eq!(dead.check(in_use()), Ok(vec![]));
        drop(writer);

        // One that runs and does not answer.
        let store = RuleStore::open(&disk.database()).unwrap();
        let started = std::time::Instant::now();
        let why = disk.check(in_use()).unwrap_err();
        assert!(why.contains("locked; asking the daemon: "), "{why}");
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(store);
        assert_eq!(disk.check(in_use()), Ok(vec![]));
    }

    /// Of 0.11 and before: the daemon switches some of its rules off when it
    /// opens it next.
    #[test]
    fn a_database_of_an_older_daemon_is_read_and_left_alone() {
        let old = |rules: &[Rule]| {
            let disk = Disk::new();
            let conn = Connection::open(disk.database()).unwrap();
            conn.execute_batch(
                "CREATE TABLE rules (id TEXT PRIMARY KEY, enabled INTEGER, data TEXT)",
            )
            .unwrap();
            for rule in rules {
                let data = serde_json::to_string(rule).unwrap();
                let row = rusqlite::params![rule.id.to_string(), data];
                conn.execute("INSERT INTO rules VALUES (?1, 1, ?2)", row)
                    .unwrap();
            }
            disk
        };
        let disk = old(&[ssh(None)]);
        let before = std::fs::read(disk.database()).unwrap();
        assert_eq!(disk.check(in_use()), Ok(vec![]));
        assert_eq!(std::fs::read(disk.database()).unwrap(), before);
        let mut refused = Rule {
            action: Action::Deny,
            ..ssh(None)
        };
        refused.scope.uid = Some(0);
        let rules = [ssh(None), refused];
        assert_eq!(old(&rules).check(in_use()), Ok(vec![]));
        // The same rule counts once this version has written it.
        assert_eq!(Disk::with(&rules).check(in_use()), lost(2));
    }

    /// The journal has gone away: the write gives EPIPE. Runs itself, for a
    /// standard error of its own.
    #[test]
    fn a_loss_is_a_loss_when_nobody_reads_about_it() {
        const CHILD: &str = "CFC_TEST_GUARD_WITHOUT_A_READER";
        if std::env::var_os(CHILD).is_some() {
            let lost = vec![Loss {
                kind: LossKind::SshPort(22),
                sessions: 1,
            }];
            std::process::exit(verdict(LIMIT, move || Ok(lost)));
        }
        let (reader, writer) = io::pipe().unwrap();
        drop(reader);
        let name = "inbound::guard::tests::a_loss_is_a_loss_when_nobody_reads_about_it";
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::null())
            .stderr(writer)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(LOSS));
    }

    /// Nothing but a loss keeps the table out, and nothing takes long.
    #[test]
    fn the_exit_code_says_whether_something_would_be_lost() {
        let loss = |kind| Loss { kind, sessions: 2 };
        let long = Duration::from_secs(60);
        assert_eq!(verdict(long, || Ok(vec![])), 0);
        let port = move || Ok(vec![loss(LossKind::SshPort(22))]);
        assert_eq!(verdict(long, port), LOSS);
        assert_eq!(verdict(long, || Err("x".into())), UNKNOWN);
        assert_eq!(verdict(long, || panic!("on purpose")), UNKNOWN);
        let hangs = || {
            std::thread::sleep(Duration::from_secs(600));
            Ok(vec![])
        };
        assert_eq!(verdict(Duration::from_millis(50), hangs), UNKNOWN);
        let said = refusal(&[
            loss(LossKind::SshPort(22)),
            loss(LossKind::Tunnel("wg0".into())),
        ]);
        for part in [
            "2 on port 22\n",
            "2 through wg0",
            "sudo cfc inbound on",
            "CFC_INBOUND_FORCE=1",
            "systemctl disable colony-firewall-nft-inbound",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
    }
}
