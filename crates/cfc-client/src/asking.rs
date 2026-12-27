//! Who asks about a prompt. The tray asks, in a window that the app's binary
//! shows or in a desktop notification, and an open app lists every prompt.
//! This is what the two programs have to agree on.

use std::fs::File;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How the user wants to be asked: Preferences, "How to ask".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AskWith {
    /// The tray opens a window of our own. When it cannot, it uses a
    /// notification.
    #[default]
    Window,
    /// The tray shows a desktop notification.
    Notification,
    /// The tray does not ask: prompts are answered in the app.
    App,
}

impl AskWith {
    pub const ALL: [AskWith; 3] = [AskWith::Window, AskWith::Notification, AskWith::App];

    /// The word it is saved as under `ask_with`.
    pub fn saved(self) -> &'static str {
        match self {
            AskWith::Window => "window",
            AskWith::Notification => "notification",
            AskWith::App => "app",
        }
    }

    /// Reads the `ask_with` of a preferences file, or the switch that came
    /// before it. Up to 0.10 the app wrote `tray_notifications` at every
    /// save, so `true` is no choice of the user's and `false` is one.
    pub fn from_saved(ask_with: Option<&str>, tray_notifications: Option<bool>) -> Self {
        Self::ALL
            .into_iter()
            .find(|choice| Some(choice.saved()) == ask_with)
            .unwrap_or(match tray_notifications {
                Some(false) => AskWith::App,
                _ => AskWith::Window,
            })
    }
}

/// The argument that makes the app's binary show prompts in a small window
/// and nothing else. The tray starts it so.
pub const PROMPTS_FLAG: &str = "--prompts";

/// The argument that makes the app open on its tab "Incoming connections", for
/// what the tray has to say about them.
pub const INCOMING_FLAG: &str = "--incoming";

/// What the prompt window exits with when this desktop cannot show it. The
/// tray does not try again.
pub const EXIT_CANNOT_SHOW: i32 = 3;

/// How often the prompt window names the prompts it holds.
pub const HELD_EVERY: Duration = Duration::from_secs(1);

/// A line the prompt window writes for the tray. The tray writes nothing: the
/// window leaves when its input ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// These prompts are on screen or wait behind the one that is.
    Held(Vec<String>),
    /// "Details" was pressed: open the app. With the token by which a Wayland
    /// compositor knows the click, if it gave one.
    Open(Option<String>),
}

impl Said {
    /// `None` for a line this version does not know.
    pub fn read(line: &str) -> Option<Self> {
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        match word {
            "held" => {
                let ids = rest.split_ascii_whitespace();
                Some(Said::Held(ids.map(str::to_string).collect()))
            }
            "open" => Some(Said::Open(
                (!rest.is_empty()).then(|| rest.trim_end().to_string()),
            )),
            _ => None,
        }
    }
}

impl std::fmt::Display for Said {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Said::Held(ids) => write!(f, "held {}", ids.join(" ")),
            Said::Open(None) => f.write_str("open"),
            Said::Open(Some(token)) => write!(f, "open {}", token.replace('\n', "")),
        }
    }
}

/// The argument that makes the app open on its tab with the prompts, for
/// "Details" on one of them.
pub const ANSWER_FLAG: &str = "--answer";

/// A folder of ours that lives as long as the session. `None` without one.
pub fn runtime_folder(name: &str) -> Option<PathBuf> {
    Some(dirs::runtime_dir()?.join(name))
}

/// The file the tray keeps locked while it asks. `None` without a session.
fn asking_file() -> Option<PathBuf> {
    Some(runtime_folder("cfc-tray")?.join("asking"))
}

/// The file the app keeps locked while the user has its prompts in front.
fn showing_file() -> Option<PathBuf> {
    Some(runtime_folder("cfc-app")?.join("showing"))
}

/// Says to the prompt window, for as long as the result lives, that the user
/// has the prompts in front in the app. See [`app_shows`].
pub fn say_app_shows() -> Option<File> {
    showing_file().and_then(|path| hold(&path))
}

/// Whether the app has the prompts in front of the user. The prompt window
/// steps back then, or the same question is on the screen twice.
pub fn app_shows() -> bool {
    showing_file().is_some_and(|path| is_held(&path))
}

/// Never waits, whatever another program of the user put there: opening a pipe
/// that nobody reads fails.
pub fn open_lock(path: &Path, create: bool) -> std::io::Result<File> {
    File::options()
        .create(create)
        .truncate(false)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
}

/// Says to an open app, for as long as the result lives, that the tray asks
/// about prompts. See [`tray_asks`].
pub fn say_tray_asks() -> Option<File> {
    asking_file().and_then(|path| hold(&path))
}

/// Shared, so that a second tray can hold it too. The tray's main loop calls
/// this, so it does not wait for a program that keeps the file locked. An app
/// that looks (see [`is_held`]) has it for a moment: hence several tries.
fn hold(path: &Path) -> Option<File> {
    std::fs::create_dir_all(path.parent()?).ok()?;
    let file = open_lock(path, true).ok()?;
    let held = (0..10).any(|_| {
        let held = file.try_lock_shared().is_ok();
        if !held {
            std::thread::sleep(Duration::from_millis(2));
        }
        held
    });
    held.then_some(file)
}

/// Whether a running tray asks about prompts. With none the app has to come
/// forward by itself, or nobody would be asked.
pub fn tray_asks() -> bool {
    asking_file().is_some_and(|path| is_held(&path))
}

fn is_held(path: &Path) -> bool {
    open_lock(path, false)
        .is_ok_and(|file| matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_saved_choice_is_read_back_and_the_old_switch_counts_only_when_off() {
        for choice in AskWith::ALL {
            assert_eq!(AskWith::from_saved(Some(choice.saved()), None), choice);
            // The new key wins over what an older version left behind.
            assert_eq!(
                AskWith::from_saved(Some(choice.saved()), Some(false)),
                choice
            );
        }
        for (ask_with, tray_notifications, expected) in [
            (None, None, AskWith::Window),
            (None, Some(true), AskWith::Window),
            (None, Some(false), AskWith::App),
            (Some("telepathy"), None, AskWith::Window),
            (Some("telepathy"), Some(false), AskWith::App),
        ] {
            assert_eq!(
                AskWith::from_saved(ask_with, tray_notifications),
                expected,
                "{ask_with:?} {tray_notifications:?}"
            );
        }
    }

    #[test]
    fn what_the_window_says_is_read_back_and_anything_else_is_ignored() {
        for said in [
            Said::Held(vec!["41".into(), "42".into()]),
            Said::Held(vec![]),
            Said::Open(None),
            Said::Open(Some("kwin 41-a".into())),
        ] {
            assert_eq!(Said::read(&said.to_string()), Some(said));
        }
        for line in [
            "",
            " ",
            "helds 41",
            "OPEN",
            "\u{1b}[2mheld 41",
            "INFO held 41",
        ] {
            assert_eq!(Said::read(line), None, "{line:?}");
        }
    }

    #[test]
    fn the_app_knows_whether_a_tray_asks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cfc-tray").join("asking");
        assert!(!is_held(&path), "never started");
        let first = hold(&path).unwrap();
        let second = hold(&path).unwrap();
        assert!(is_held(&path));
        assert!(is_held(&path), "looking changes nothing");
        drop(first);
        assert!(is_held(&path), "the second tray still asks");
        drop(second);
        // Not at once: a process that another test starts just now has every
        // lock of this one, until it runs its own program.
        let released = (0..1_000).any(|_| {
            std::thread::sleep(Duration::from_millis(5));
            !is_held(&path)
        });
        assert!(released);
    }

    /// The tray stopped at its first prompt, and the app at its next, for as
    /// long as another program of the user liked.
    #[test]
    fn a_lock_or_a_pipe_put_there_by_another_program_stops_nobody() {
        let dir = tempfile::tempdir().unwrap();
        let (tell, done) = std::sync::mpsc::channel();
        let (locked, pipe) = (dir.path().join("locked"), dir.path().join("pipe"));
        let theirs = File::create(&locked).unwrap();
        theirs.lock().unwrap();
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        std::thread::spawn(move || {
            let _ = tell.send([&locked, &pipe].map(|path| (hold(path).is_some(), is_held(path))));
        });
        let answers = done.recv_timeout(Duration::from_secs(10));
        assert_eq!(answers.expect("it waits"), [(false, true), (false, false)]);
        drop(theirs);
    }
}
