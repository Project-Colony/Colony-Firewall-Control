//! `scripts/inbound-lockout-guard.sh`, which keeps the inbound rules out when
//! they would cut somebody off, and for no other reason. The check it runs is
//! tested where it is written; here a stand-in gives its answers. With the real
//! daemon and an open session it runs in `scripts/armed-e2e.sh`.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard, PoisonError};

const SCRIPT: &str = include_str!("../../../scripts/inbound-lockout-guard.sh");

/// One test at a time: another one's fork briefly holds a fresh program open,
/// and nobody can run it then.
static TURN: Mutex<()> = Mutex::new(());

/// The script with files of its own in place of the installed ones.
struct Guard {
    folder: tempfile::TempDir,
    _turn: MutexGuard<'static, ()>,
}

impl Guard {
    /// The daemon is `daemon`, a shell script.
    fn new(daemon: &str) -> Self {
        let guard = Self {
            folder: tempfile::tempdir().unwrap(),
            _turn: TURN.lock().unwrap_or_else(PoisonError::into_inner),
        };
        let here = guard.folder.path().to_str().unwrap();
        for (installed, ours) in [
            ("/usr/bin/colony-firewalld", "colony-firewalld"),
            ("/run/colony-firewall/inbound-checked", "inbound-checked"),
            ("=/var/lib/colony-firewall\n", "state"),
        ] {
            assert_eq!(SCRIPT.matches(installed).count(), 1, "{installed}");
            guard.write(ours, "");
        }
        let script = SCRIPT
            .replace("/usr/bin/", &format!("{here}/"))
            .replace("/run/colony-firewall/", &format!("{here}/"))
            .replace("=/var/lib/colony-firewall", &format!("={here}/state"));
        guard.write("guard.sh", &script);
        guard.program("colony-firewalld", daemon);
        // Every file here is ours, and the script asks for root's.
        guard.program("stat", "[ -e \"$STAMP\" ] && cat \"$STAMP\"");
        std::fs::remove_file(guard.path("inbound-checked")).unwrap();
        guard
    }

    fn path(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).unwrap();
    }

    fn program(&self, name: &str, script: &str) {
        self.write(name, &format!("#!/bin/sh\n{script}\n"));
        let executable = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(self.path(name), executable).unwrap();
    }

    /// The daemon has checked, `age` seconds ago, and `owner` has the file.
    fn checked(&self, owner: u32, age: i64) {
        let now = chrono::Utc::now().timestamp();
        self.write("stamp", &format!("{owner} {}\n", now - age));
        self.write("inbound-checked", "");
    }

    /// Whether the rules load, and what the script says.
    fn loads(&self, force: &str) -> (bool, String) {
        self.run(&[], force)
    }

    /// The same for what the unit runs before it, to skip the start.
    fn has_state(&self, force: &str) -> (bool, String) {
        self.run(&["state"], force)
    }

    fn run(&self, args: &[&str], force: &str) -> (bool, String) {
        let path = std::env::var("PATH").unwrap();
        let here = self.folder.path().to_str().unwrap();
        let done = Command::new("sh")
            .arg(self.path("guard.sh"))
            .args(args)
            .env("PATH", format!("{here}:{path}"))
            .env("STAMP", self.path("stamp"))
            .env("CFC_INBOUND_FORCE", force)
            .env_remove("CFC_CONFIG")
            .output()
            .unwrap();
        let code = done.status.code().unwrap();
        assert!(code < 2, "{code}");
        (code == 0, String::from_utf8(done.stderr).unwrap())
    }
}

const LOSS: &str = "echo lost >&2; exit 3";

#[test]
fn only_a_loss_keeps_the_rules_out() {
    let (loads, said) = Guard::new(LOSS).loads("0");
    assert!(!loads && said == "lost\n", "{said}");
    assert_eq!(Guard::new("exit 0").loads("0"), (true, String::new()));
    // 1: it could not be found out. 2: a daemon of before 0.12.
    for (daemon, code) in [("exit 1", 1), ("exit 2", 2), ("kill -ABRT $$", 134)] {
        let (loads, said) = Guard::new(daemon).loads("0");
        assert!(
            loads && said.contains(&format!("(exit code {code})")),
            "{said}"
        );
    }
    let missing = Guard::new(LOSS);
    std::fs::remove_file(missing.path("colony-firewalld")).unwrap();
    let (loads, said) = missing.loads("0");
    assert!(loads && said.contains("(exit code 127)"), "{said}");
}

#[test]
fn a_daemon_that_hangs_is_killed() {
    // It does not end when it is asked to.
    let guard = Guard::new("trap '' TERM; while :; do sleep 1; done");
    let script = std::fs::read_to_string(guard.path("guard.sh")).unwrap();
    assert!(script.contains("timeout -k 1 10 "));
    guard.write("guard.sh", &script.replace("-k 1 10 ", "-k 1 1 "));
    let started = std::time::Instant::now();
    assert!(guard.loads("0").0);
    assert!(started.elapsed().as_secs() < 30);
}

#[test]
fn it_can_be_told_to_look_away() {
    let guard = Guard::new(LOSS);
    let (loads, said) = guard.loads("1");
    assert!(loads && said.contains("skipping"), "{said}");
    assert!(!guard.loads("yes").0);
}

/// /var/lib on an optional disk that is missing at boot. The table closed SSH,
/// with no daemon and no file that says what stays open.
#[test]
fn without_the_folder_of_the_daemon_nothing_is_loaded() {
    let guard = Guard::new(LOSS);
    let state = guard.path("state");
    std::fs::remove_file(&state).unwrap();
    let (loads, said) = guard.has_state("0");
    assert!(!loads && said.contains("NOT filtered"), "{said}");
    assert!(said.contains("/state does not exist"), "{said}");
    assert!(guard.has_state("1").0, "forced");
    std::fs::create_dir(&state).unwrap();
    assert_eq!(guard.has_state("0"), (true, String::new()));
    let unit = include_str!("../../../packaging/systemd/colony-firewall-nft-inbound.service");
    let asks = "\nExecCondition=/usr/lib/colony-firewall/inbound-lockout-guard.sh state\n";
    assert!(unit.contains(asks), "a failure must not fail the unit");
}

/// The daemon has asked the user about what would be lost.
#[test]
fn the_check_of_the_daemon_counts_once() {
    let guard = Guard::new(LOSS);
    guard.checked(0, 2);
    let (loads, said) = guard.loads("0");
    assert!(loads && said.contains("checked by the daemon"), "{said}");
    assert!(!guard.path("inbound-checked").exists());
    assert!(!guard.loads("0").0, "a second time");

    for (owner, age) in [(1000, 2), (0, 61), (0, -5)] {
        guard.checked(owner, age);
        assert!(!guard.loads("0").0, "{owner} {age}");
        assert!(!guard.path("inbound-checked").exists());
    }
    // Another file, or something that is not one.
    guard.checked(0, 2);
    let link = |target: &Path| {
        std::fs::remove_file(guard.path("inbound-checked")).unwrap();
        std::os::unix::fs::symlink(target, guard.path("inbound-checked")).unwrap();
    };
    link(&guard.path("stamp"));
    assert!(!guard.loads("0").0);
    std::fs::remove_file(guard.path("inbound-checked")).unwrap();
    std::fs::create_dir(guard.path("inbound-checked")).unwrap();
    assert!(!guard.loads("0").0);
}

#[test]
fn the_configuration_is_the_one_of_the_daemon() {
    let guard = Guard::new("echo \"$*\" >&2");
    let (_, said) = guard.loads("0");
    let expected = "--check-inbound --config /etc/colony-firewall/daemon.toml\n";
    assert_eq!(said, expected);
}
