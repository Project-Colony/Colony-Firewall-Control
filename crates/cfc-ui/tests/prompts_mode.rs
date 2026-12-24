//! `colony-firewall --prompts` as the tray starts it, without a display.

use cfc_client::asking::{EXIT_CANNOT_SHOW, PROMPTS_FLAG};
use std::process::{Command, Stdio};

/// The tray reads the output, so nothing but the lines meant for it may be
/// there, and the exit code tells it to ask in a notification.
#[test]
fn without_a_display_it_says_so_with_its_exit_code_and_logs_beside_its_output() {
    let home = tempfile::tempdir().unwrap();
    for session in [None, Some("wayland")] {
        let mut app = Command::new(env!("CARGO_BIN_EXE_colony-firewall"));
        // Without the environment there is no display to find.
        app.env_clear()
            .env("HOME", home.path())
            .env("CFC_SOCKET", home.path().join("no-daemon.sock"))
            .env("RUST_LOG", "info")
            .arg(PROMPTS_FLAG)
            // Open for as long as it runs: it must not wait for the end.
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(session) = session {
            app.env("XDG_SESSION_TYPE", session);
        }
        let mut app = app.spawn().unwrap();
        let input = app.stdin.take();
        let status = app.wait().unwrap();
        drop(input);
        let done = app.wait_with_output().unwrap();
        assert_eq!(status.code(), Some(EXIT_CANNOT_SHOW), "{session:?}");
        assert_eq!(String::from_utf8_lossy(&done.stdout), "");
        let log = String::from_utf8_lossy(&done.stderr);
        assert!(log.contains("cannot show the prompt window"), "{log}");
    }
}
