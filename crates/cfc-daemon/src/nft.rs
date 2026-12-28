//! Running `nft(8)` as a child process.
//!
//! The way the provenance backend runs `rpm -qa`, and with the same
//! discipline: a fixed program path, a deadline with a kill behind it,
//! `LC_ALL=C`, stderr captured into the error. Speaking nf_tables netlink
//! from the daemon would be a batching protocol with its own cache semantics,
//! for commands the package already `Requires: nftables` to make. Never
//! called on a packet thread.

use std::io::{Read, Write as _};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;

use anyhow::{anyhow, Context as _};

/// Where `nft` is looked for, first hit wins. Fixed paths rather than a
/// `PATH` search: this child runs as root with `CAP_NET_ADMIN`, and which
/// binary that is should not depend on an environment variable. `/usr/sbin`
/// first because on RHEL 9 it is the only spelling; Fedora 42+ and Arch
/// merged sbin into bin, and there both names resolve to the same file.
const NFT_CANDIDATES: [&str; 2] = ["/usr/sbin/nft", "/usr/bin/nft"];

/// How long one nft command is given before it is killed.
///
/// nft holds the nf_tables transaction lock for the length of its batch, and
/// waits for it when another process - a large `nft -f`, a container runtime
/// rewriting its chains - holds it first. A daemon that hangs at start behind
/// that lock is worse than one whose legacy flush is logged as failed. Five
/// seconds is far past any healthy command and far short of the unit's
/// start timeout.
const NFT_TIMEOUT: Duration = Duration::from_secs(5);

/// One nft command that did not succeed.
#[derive(Debug)]
pub(crate) enum Failed {
    /// nft ended by itself or by a signal. `stderr` is what it said: an
    /// `Error:` line, the command echoed back, a caret under the offending
    /// word.
    Nft { status: ExitStatus, stderr: String },
    /// nft could not be found or spawned, or overran [`NFT_TIMEOUT`].
    Run(anyhow::Error),
}

impl Failed {
    /// Whether nft said that the table or the set the command named does not
    /// exist. Both are `ENOENT`, and nft renders errno as `strerror` text;
    /// `LC_ALL=C` keeps that text English.
    pub(crate) fn is_no_such_object(&self) -> bool {
        matches!(self, Failed::Nft { stderr, .. } if stderr_names_no_such_object(stderr))
    }

    /// `command` is what failed, for the message.
    pub(crate) fn into_error(self, command: &str) -> anyhow::Error {
        match self {
            Failed::Nft { status, stderr } => {
                anyhow!("{command} failed ({status}): {}", stderr.trim())
            }
            Failed::Run(e) => e.context(format!("running {command}")),
        }
    }
}

/// The `strerror(ENOENT)` text nft prints for an object that does not exist,
/// identically for a table and for a set. Observed with nftables 1.1.7 - the
/// fixtures in the tests are its verbatim output. Deliberately not tied to
/// the caret line, whose layout is nft's to change.
fn stderr_names_no_such_object(stderr: &str) -> bool {
    stderr.contains("No such file or directory")
}

/// Runs one nft command, with `input` on its standard input, and returns what
/// it printed.
pub(crate) fn run(args: &[&str], input: &str) -> Result<String, Failed> {
    let program = NFT_CANDIDATES
        .into_iter()
        .find(|p| Path::new(p).exists())
        .ok_or_else(|| {
            Failed::Run(anyhow!(
                "nft not found at {} (the package requires nftables, and without it \
                 colony-firewall-nft.service could not have loaded the table either)",
                NFT_CANDIDATES.join(" or ")
            ))
        })?;
    run_program(program, args, input, NFT_TIMEOUT)
}

fn run_program(
    program: &str,
    args: &[&str],
    input: &str,
    timeout: Duration,
) -> Result<String, Failed> {
    let mut child = Command::new(program)
        .args(args)
        // errno text is matched (see `stderr_names_no_such_object`); a
        // translated "No such file or directory" would defeat that.
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Failed::Run(anyhow::Error::new(e).context(format!("spawning {program}"))))?;

    // Each pipe has a thread of its own: a child that waits on one of them
    // would never end while the daemon waits on another. Killing the child
    // closes all three, which ends the threads.
    let mut stdin = child.stdin.take().expect("stdin was piped");
    let stdout = child.stdout.take().expect("stdout was piped");
    let stderr = child.stderr.take().expect("stderr was piped");
    let input = input.to_owned();
    let start = || {
        let (stdout, stderr) = (collect(stdout)?, collect(stderr)?);
        // Last, so that nft has read nothing when one could not be started.
        std::thread::Builder::new().spawn(move || {
            // An error means that nft stopped reading. It says why itself.
            let _ = stdin.write_all(input.as_bytes());
        })?;
        Ok((stdout, stderr))
    };
    let (stdout, stderr) = start().map_err(|e: std::io::Error| {
        let _ = child.kill();
        let _ = child.wait();
        Failed::Run(anyhow::Error::new(e).context("starting a thread for the output of nft"))
    })?;

    let status = wait(&mut child, timeout).map_err(Failed::Run)?;
    let read = |pipe: Collected| {
        pipe.join()
            .map_err(|_| anyhow!("nft output reader panicked"))
            .and_then(|read| read.context("reading the output of nft"))
            .map_err(Failed::Run)
    };
    let (stdout, stderr) = (read(stdout)?, read(stderr)?);
    if status.success() {
        Ok(stdout)
    } else {
        Err(Failed::Nft { status, stderr })
    }
}

fn wait(child: &mut Child, timeout: Duration) -> anyhow::Result<ExitStatus> {
    crate::provenance::wait_with_deadline(child, timeout)
        .context("waiting for nft")?
        .ok_or_else(|| {
            anyhow!(
                "nft did not finish within {timeout:?} (another process may be \
                 holding the nftables transaction lock)"
            )
        })
}

type Collected = std::thread::JoinHandle<std::io::Result<String>>;

fn collect(mut pipe: impl Read + Send + 'static) -> std::io::Result<Collected> {
    std::thread::Builder::new().spawn(move || {
        let mut buf = Vec::new();
        pipe.read_to_end(&mut buf)?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt as _;

    // Verbatim stderr of nftables 1.1.7, captured in a throwaway network
    // namespace. The first line is the same in every case; only the caret
    // moves, from under the table name to under the set name.
    const NO_TABLE_LIST: &str = "Error: No such file or directory\nlist set inet colony_firewall fast_allow\n              ^^^^^^^^^^^^^^^\n";
    const NO_SET_FLUSH: &str = "Error: No such file or directory\nflush set inet colony_firewall fast_allow\n                               ^^^^^^^^^^\n";
    const SYNTAX_ERROR: &str = "Error: syntax error, unexpected newline\nexpected any of: <string>, last\nlist set inet colony_firewall\n                             ^\n";
    const NOT_PERMITTED: &str = "Error: Operation not permitted\nlist set inet colony_firewall fast_allow\n^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n";

    #[test]
    fn a_missing_table_and_a_missing_set_both_read_as_absent() {
        for stderr in [NO_TABLE_LIST, NO_SET_FLUSH] {
            assert!(
                stderr_names_no_such_object(stderr),
                "not classified as absent:\n{stderr}"
            );
            let failed = Failed::Nft {
                status: ExitStatus::from_raw(1 << 8),
                stderr: stderr.to_string(),
            };
            assert!(failed.is_no_such_object());
        }
    }

    #[test]
    fn other_failures_do_not_read_as_absent() {
        for stderr in [SYNTAX_ERROR, NOT_PERMITTED, ""] {
            assert!(
                !stderr_names_no_such_object(stderr),
                "wrongly classified as absent:\n{stderr}"
            );
        }
        // A spawn failure is not nft saying anything, whatever its text.
        let failed = Failed::Run(anyhow!("No such file or directory"));
        assert!(!failed.is_no_such_object());
    }

    const LONG: Duration = Duration::from_secs(60);

    /// More than a pipe holds in both directions, so a runner that waits
    /// before it reads, or writes before it reads, would never return.
    #[test]
    fn a_long_text_goes_in_and_comes_out() {
        let text = "add element\n".repeat(50_000);
        assert_eq!(run_program("/bin/cat", &[], &text, LONG).unwrap(), text);
    }

    #[test]
    fn a_refusal_carries_what_the_child_said() {
        // Leaves its input unread, as nft does with a text it refuses early.
        let script = "echo 'Error: no' >&2; exit 1";
        let text = "x".repeat(200_000);
        let failed = run_program("/bin/sh", &["-c", script], &text, LONG).unwrap_err();
        let error = format!("{:#}", failed.into_error("nft -f -"));
        assert_eq!(error, "nft -f - failed (exit status: 1): Error: no");
    }

    #[test]
    fn a_child_that_hangs_is_killed_at_the_deadline() {
        let started = std::time::Instant::now();
        let failed = run_program("/bin/sleep", &["60"], "", Duration::from_millis(100));
        assert!(matches!(failed, Err(Failed::Run(_))));
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    /// The computer has no thread left. That was a panic, which ended the daemon.
    /// Runs itself, where a thread would need more memory than there can be.
    #[test]
    fn a_thread_that_cannot_be_started_is_an_error() {
        const CHILD: &str = "CFC_TEST_NFT_WITHOUT_A_THREAD";
        if std::env::var_os(CHILD).is_some() {
            assert!(std::thread::Builder::new().spawn(|| ()).is_err());
            let failed = run_program("/bin/cat", &[], "text", LONG).unwrap_err();
            let error = format!("{:#}", failed.into_error("nft"));
            assert!(error.contains("starting a thread"), "{error}");
            // SAFETY: waitpid takes a null pointer when nobody wants the status.
            let left = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
            assert_eq!(left, -1, "a child is left");
            println!("no thread, no panic");
            return;
        }
        let name = "nft::tests::a_thread_that_cannot_be_started_is_an_error";
        let done = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .env("RUST_MIN_STACK", (1u64 << 60).to_string())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&done.stdout);
        assert!(said.contains("no thread, no panic"), "{done:?}");
        assert!(done.status.success(), "{done:?}");
    }

    #[test]
    fn a_death_by_signal_can_be_told_from_a_refusal() {
        let failed = run_program("/bin/sh", &["-c", "kill -TERM $$"], "", LONG).unwrap_err();
        assert!(matches!(failed, Failed::Nft { status, .. } if status.signal() == Some(15)));
    }
}
