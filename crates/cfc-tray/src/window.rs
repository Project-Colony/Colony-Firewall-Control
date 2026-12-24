//! The process that shows the prompt window: the app's binary with
//! [`PROMPTS_FLAG`]. It has its own connection to the daemon and answers by
//! itself. All the tray hears is which prompts it holds, on its output, and
//! how it ended.

use cfc_client::asking::{Said, EXIT_CANNOT_SHOW, PROMPTS_FLAG};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::Instant;

use crate::asking::End;

/// The app's binary, installed beside the tray's.
const APP: &str = "colony-firewall";

/// How long a killed process is waited for. One of its threads may be stuck in
/// the kernel, on a file system that does not answer, but none of them can
/// take an answer any more.
const REAP: Duration = Duration::from_secs(2);

/// Where the app is: beside this binary, not wherever `$PATH` leads. Asked
/// once at startup, because an upgrade replaces the file this process runs.
pub fn app_beside_tray() -> std::io::Result<PathBuf> {
    Ok(std::env::current_exe()?.with_file_name(APP))
}

#[derive(Debug, PartialEq, Eq)]
pub enum News {
    Said(Said),
    /// The process is gone. Nothing comes after it.
    Ended(End),
}

pub struct Window {
    child: Child,
    /// Closing it tells the process to leave.
    input: Option<ChildStdin>,
    lines: Option<Lines<BufReader<ChildStdout>>>,
    killed: Option<Instant>,
}

impl Window {
    /// Starts `app`. It ends with the tray: its input closes then, and a
    /// `Window` that is dropped kills it.
    pub fn start(app: &Path) -> std::io::Result<Self> {
        let mut child = Command::new(app)
            .arg(PROMPTS_FLAG)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        Ok(Self {
            input: child.stdin.take(),
            lines: child.stdout.take().map(|out| BufReader::new(out).lines()),
            child,
            killed: None,
        })
    }

    pub fn close(&mut self) {
        self.input = None;
    }

    pub fn kill(&mut self) {
        let _ = self.child.start_kill();
        self.killed = Some(Instant::now());
    }

    /// The next thing the process says or does. May be dropped and asked
    /// again: nothing is lost.
    pub async fn next(&mut self) -> News {
        loop {
            let line = async {
                match &mut self.lines {
                    Some(lines) => lines.next_line().await,
                    None => std::future::pending().await,
                }
            };
            let given_up = async {
                match self.killed {
                    Some(at) => tokio::time::sleep_until(at + REAP).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                line = line => match line {
                    Ok(Some(line)) => {
                        if let Some(said) = Said::read(&line) {
                            return News::Said(said);
                        }
                    }
                    // It says nothing more; how it ended is still to come.
                    Ok(None) | Err(_) => self.lines = None,
                },
                status = self.child.wait() => return News::Ended(how(status)),
                () = given_up => return News::Ended(End::Failed),
            }
        }
    }
}

fn how(status: std::io::Result<ExitStatus>) -> End {
    match status.map(|status| status.code()) {
        Ok(Some(0)) => End::Left,
        Ok(Some(EXIT_CANNOT_SHOW)) => End::Cannot,
        _ => End::Failed,
    }
}
