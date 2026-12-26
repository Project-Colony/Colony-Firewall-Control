//! Running `systemctl(1)` as a child process.
//!
//! For the units of SSH, and for the unit that loads the inbound rules: the
//! service manager then does that outside of the daemon's sandbox. It takes
//! root at its word, so polkit is not asked.
//!
//! Nor is SELinux, when a unit is enabled: whoever may connect to systemd can
//! have it start any program as root. The policy of this package therefore
//! keeps the daemon away from it. There the daemon starts its own executable
//! once more, which gets a domain that may connect, and [`stand_in`] runs
//! systemctl with one of the commands of [`is_known`], and with nothing else.

use crate::inbound::switch::UNIT;
use anyhow::Context as _;
use std::io::read_to_string;
use std::os::unix::process::CommandExt as _;
use std::process::{Command, Stdio};
use std::time::Duration;

const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// The daemon under the SELinux policy of this package.
const DOMAIN: &str = "colony_firewalld_t";
const TIMEOUT: Duration = Duration::from_secs(20);

/// The exit code of systemctl, its output and its errors.
pub(crate) type Answer = (Option<i32>, String, String);

/// Runs one command, for [`TIMEOUT`] at most. The service manager goes on with
/// a job whose `systemctl` was given up.
pub(crate) fn run(args: &[&str]) -> anyhow::Result<Answer> {
    // Everywhere, or a new command would only fail with SELinux.
    anyhow::ensure!(is_known(args), "not a command of this daemon: {args:?}");
    let context = std::fs::read_to_string("/proc/self/attr/current").unwrap_or_default();
    if context.split(':').nth(2) != Some(DOMAIN) {
        return run_program(SYSTEMCTL, &[&["--no-ask-password"], args].concat(), TIMEOUT);
    }
    let words: Vec<String> = args
        .iter()
        .map(|arg| format!("--systemctl={arg}"))
        .collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    // The file of this process, also after an upgrade has replaced it.
    run_program("/proc/self/exe", &words, TIMEOUT)
}

/// `colony-firewalld --systemctl=WORD...`: becomes systemctl with these words
/// if they are a command of the daemon. Returns the exit code when it cannot.
/// The daemon that asks may be in somebody else's hands, and so may the
/// environment: with an address `unixexec:` for the bus, systemctl starts a
/// program.
pub fn stand_in(words: &[String]) -> i32 {
    let args: Vec<&str> = words.iter().map(String::as_str).collect();
    if !is_known(&args) {
        eprintln!("not a command of this daemon: {args:?}");
        return 2;
    }
    let error = Command::new(SYSTEMCTL)
        .arg("--no-ask-password")
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .exec();
    eprintln!("{SYSTEMCTL}: {error}");
    1
}

/// Whether the daemon has this command: a change of its own unit, or a
/// question. A question may name any unit, after `--`, and no other option:
/// `--host=` starts ssh.
pub(crate) fn is_known(args: &[&str]) -> bool {
    match args {
        ["reload-or-restart" | "enable" | "disable" | "reset-failed" | "is-enabled", UNIT]
        | ["disable", "--now", UNIT] => true,
        _ => {
            let options = args.split(|arg| *arg == "--").next().unwrap_or_default();
            let mut verbs = options.iter().filter(|arg| {
                !["--no-pager", "--no-legend", "--plain", "--all", "--value"].contains(arg)
                    && !arg.starts_with("--property=")
            });
            matches!(verbs.next(), Some(&("show" | "list-unit-files"))) && verbs.next().is_none()
        }
    }
}

fn run_program(program: &str, args: &[&str], timeout: Duration) -> anyhow::Result<Answer> {
    let answer = once(program, args, timeout)?;
    // `systemctl kill` on the daemon's unit signals its children as well, and
    // every command used here can be given twice.
    match answer.0 {
        None => once(program, args, timeout),
        Some(_) => Ok(answer),
    }
}

fn once(program: &str, args: &[&str], timeout: Duration) -> anyhow::Result<Answer> {
    let mut child = Command::new(program)
        .args(args)
        // See `stand_in`. This also runs in its domain when somebody starts
        // the guard of the inbound unit there.
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {program}"))?;
    let status = crate::provenance::wait_with_deadline(&mut child, timeout)
        .context("waiting for systemctl")?
        .with_context(|| format!("systemctl did not answer within {timeout:?}"))?;
    // Read after the wait: a few lines fit in a pipe.
    let stdout = read_to_string(child.stdout.take().context("no output")?)?;
    let stderr = read_to_string(child.stderr.take().context("no error output")?)?;
    Ok((status.code(), stdout, stderr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// A stand-in for systemctl that runs `script`, with a folder for it.
    fn stand_in(script: &str) -> (tempfile::TempDir, String) {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("systemctl");
        let script = format!("#!/bin/sh\ncd '{}'\n{script}\n", folder.path().display());
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = path.to_str().unwrap().to_string();
        (folder, path)
    }

    /// Another test's fork briefly holds the fresh script open.
    fn run_stand_in(program: &str, timeout: Duration) -> anyhow::Result<Answer> {
        for _ in 0..100 {
            match run_program(program, &["enable", "x.service"], timeout) {
                Err(e) if crate::provenance::errno_of(&e) == Some(libc::ETXTBSY) => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                done => return done,
            }
        }
        panic!("the stand-in stayed busy")
    }

    const LONG: Duration = Duration::from_secs(60);

    #[test]
    fn the_answer_has_the_code_and_both_outputs_and_the_command_no_environment() {
        let (_folder, program) =
            stand_in("echo \"$LC_ALL $CARGO_PKG_NAME $*\"; echo no >&2; exit 5");
        let answer = run_stand_in(&program, LONG).unwrap();
        let said = "C  enable x.service\n".to_string();
        assert_eq!(answer, (Some(5), said, "no\n".into()));
    }

    #[test]
    fn a_command_that_died_of_a_signal_is_given_once_more() {
        let (folder, program) =
            stand_in("echo x >> runs; [ -e again ] || { : > again; kill -HUP $$; }");
        assert_eq!(run_stand_in(&program, LONG).unwrap().0, Some(0));
        let (always, program) = stand_in("echo x >> runs; kill -HUP $$");
        assert_eq!(run_stand_in(&program, LONG).unwrap().0, None);
        for folder in [folder, always] {
            let runs = std::fs::read_to_string(folder.path().join("runs")).unwrap();
            assert_eq!(runs, "x\nx\n");
        }
    }

    #[test]
    fn a_command_that_hangs_is_given_up() {
        let (_folder, program) = stand_in("exec sleep 60");
        let started = std::time::Instant::now();
        let error = run_stand_in(&program, Duration::from_millis(100)).unwrap_err();
        assert!(format!("{error:#}").contains("did not answer"), "{error:#}");
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn only_the_commands_of_the_daemon_get_through() {
        let known = |line: &str| is_known(&line.split(' ').collect::<Vec<_>>());
        for line in [
            format!("enable {UNIT}"),
            format!("disable --now {UNIT}"),
            "show --value --property=SystemState".into(),
            "--no-pager --no-legend --plain list-unit-files -- sshd.service ssh@*.socket".into(),
            // A name, whatever it looks like.
            "show --property=Triggers -- --host=x".into(),
        ] {
            assert!(known(&line), "{line}");
        }
        for line in [
            "enable sshd.service".to_string(),
            "enable /run/colony-firewall/x.service".into(),
            format!("enable {UNIT} x.service"),
            format!("--root=/run enable {UNIT}"),
            format!("mask {UNIT}"),
            format!("stop {UNIT}"),
            "daemon-reload".into(),
            "set-environment A=b".into(),
            "--host=x show --property=Id -- sshd.service".into(),
            "-Hx show".into(),
            "show enable".into(),
            "-- show".into(),
            String::new(),
        ] {
            assert!(!known(&line), "{line}");
        }
        assert!(!is_known(&[]));
        let error = run(&["daemon-reload"]).unwrap_err();
        assert!(error.to_string().contains("not a command"), "{error}");
    }
}
