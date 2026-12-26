//! Running `systemctl(1)` as a child process.
//!
//! For the units of SSH, and for the unit that loads the inbound rules: the
//! service manager then does that outside of the daemon's sandbox. It takes
//! root at its word, so polkit is not asked.

use anyhow::Context as _;
use std::io::read_to_string;
use std::process::{Command, Stdio};
use std::time::Duration;

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const TIMEOUT: Duration = Duration::from_secs(20);

/// The exit code of systemctl, its output and its errors.
pub(crate) type Answer = (Option<i32>, String, String);

/// Runs one command, for [`TIMEOUT`] at most. The service manager goes on with
/// a job whose `systemctl` was given up.
pub(crate) fn run(args: &[&str]) -> anyhow::Result<Answer> {
    run_program(SYSTEMCTL, args, TIMEOUT)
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
        .arg("--no-ask-password")
        .args(args)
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
    fn the_answer_has_the_code_and_both_outputs() {
        let (_folder, program) = stand_in("echo \"$LC_ALL $*\"; echo no >&2; exit 5");
        let answer = run_stand_in(&program, LONG).unwrap();
        let said = "C --no-ask-password enable x.service\n".to_string();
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
}
