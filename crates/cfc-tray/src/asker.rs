//! Asks about prompts: carries out what [`Asking`] decides, with a process
//! that shows the prompt window and with the notifications.

use cfc_client::asking::Said;
use cfc_client::proto;
use std::path::PathBuf;
use std::time::Instant;
use tracing::{info, warn};

use crate::asking::{Asking, Do, End, TICK};
use crate::notify::PromptNotifier;
use crate::window::{News, Window};

pub struct Asker {
    asking: Asking,
    window: Option<Window>,
    app: PathBuf,
    ticker: tokio::time::Interval,
    pub notifier: PromptNotifier,
}

/// What the main loop may have to do after [`Asker::watch`].
#[derive(Debug, PartialEq, Eq)]
pub enum Watched {
    /// "Details" was pressed in the window. See [`Said::Open`].
    OpenApp(Option<String>),
    /// The window's process ended, and with it maybe
    /// [`Asker::window_usable`].
    WindowEnded,
}

impl Asker {
    /// Asks in a window of `app`, or only in notifications without one.
    pub fn new(app: Option<PathBuf>, notifier: PromptNotifier) -> Self {
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self {
            asking: Asking::new(app.is_some()),
            window: None,
            app: app.unwrap_or_default(),
            ticker,
            notifier,
        }
    }

    pub fn window_usable(&self) -> bool {
        self.asking.usable(Instant::now())
    }

    /// Whether notifications could take over from the window, as far as known.
    pub fn set_bubbles_work(&mut self, work: bool) {
        self.asking.bubbles_work = work;
    }

    /// One event of the prompt stream.
    pub fn on_prompt(&mut self, ev: &proto::PromptEvent) {
        if ev.state() == proto::PromptState::Resolved {
            self.asking.over(&ev.prompt_id);
            self.notifier.on_prompt(ev);
        } else if ev.waiting_connections == 0 {
            // A daemon that predates grouping never says that a prompt is
            // over. A bubble has an end of its own.
            self.notifier.on_prompt(ev);
        } else {
            let todo = self.asking.opened(ev, Instant::now());
            self.carry_out(todo);
        }
    }

    /// The prompt stream dropped.
    pub fn on_disconnect(&mut self) {
        let todo = self.asking.disconnected();
        self.carry_out(todo);
        self.notifier.on_disconnect();
    }

    /// Follows the window. Pends while there is none; may be dropped and
    /// called again.
    pub async fn watch(&mut self) -> Watched {
        loop {
            let news = async {
                match &mut self.window {
                    Some(window) => window.next().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                news = news => match news {
                    News::Said(Said::Held(ids)) => self.asking.held(&ids, Instant::now()),
                    News::Said(Said::Open(token)) => return Watched::OpenApp(token),
                    News::Ended(end) => {
                        self.window = None;
                        self.on_window_ended(end);
                        return Watched::WindowEnded;
                    }
                },
                _ = self.ticker.tick(), if self.asking.watches() => {
                    let todo = self.asking.tick(Instant::now());
                    self.carry_out(todo);
                }
            }
        }
    }

    fn on_window_ended(&mut self, end: End) {
        match end {
            End::Left => {}
            End::Cannot => {
                info!("the prompt window cannot be shown here; asking in notifications");
            }
            End::Failed => warn!("the prompt window failed"),
        }
        let todo = self.asking.ended(end, Instant::now());
        self.carry_out(todo);
    }

    fn carry_out(&mut self, todo: Vec<Do>) {
        for act in todo {
            match act {
                Do::Start => match Window::start(&self.app) {
                    Ok(window) => self.window = Some(window),
                    Err(e) => {
                        warn!("starting {}: {e}", self.app.display());
                        self.on_window_ended(End::Cannot);
                    }
                },
                Do::Close => {
                    if let Some(window) = &mut self.window {
                        window.close();
                    }
                }
                Do::Kill => {
                    if let Some(window) = &mut self.window {
                        window.kill();
                    }
                }
                Do::Bubble(ev) => self.notifier.on_prompt(&ev),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::answers::test_support::{connect, fake_server, private_bus, Bus, NotifyArgs};
    use crate::asking::TAKE;
    use std::time::Duration;
    use tokio::sync::mpsc;
    use zbus::Message;

    /// Starts `tests/fake-window.sh` under the name of what it should do.
    struct Desk {
        dir: tempfile::TempDir,
        asker: Asker,
        calls: mpsc::UnboundedReceiver<Message>,
        _server: zbus::Connection,
        _bus: Bus,
    }

    impl Desk {
        async fn with(window: &str) -> Option<Self> {
            let Some(bus) = private_bus() else {
                eprintln!("skipped: dbus-daemon is not available");
                return None;
            };
            let dir = tempfile::tempdir().unwrap();
            let app = dir.path().join(window);
            let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fake-window.sh");
            std::os::unix::fs::symlink(script, &app).unwrap();
            let (server, calls) = fake_server(&bus, None).await;
            let notifier = PromptNotifier::new(mpsc::unbounded_channel().0, connect(&bus).await);
            Some(Self {
                asker: Asker::new(Some(app), notifier),
                dir,
                calls,
                _server: server,
                _bus: bus,
            })
        }

        fn starts(&self) -> Vec<String> {
            let starts = std::fs::read_to_string(self.dir.path().join("starts"));
            let starts = starts.unwrap_or_default();
            starts.lines().map(str::to_string).collect()
        }

        /// Runs for `time` as the main loop does, and returns what
        /// [`Asker::watch`] said.
        async fn run(&mut self, time: Duration) -> Vec<Watched> {
            let mut seen = Vec::new();
            let _ = tokio::time::timeout(time, async {
                loop {
                    seen.push(self.asker.watch().await);
                }
            })
            .await;
            seen
        }

        /// The bubbles shown so far: their id to replace and their text.
        fn bubbles(&mut self) -> Vec<(u32, String)> {
            let calls = std::iter::from_fn(|| self.calls.try_recv().ok());
            calls
                .filter(|call| call.header().member().is_some_and(|m| m == "Notify"))
                .map(|call| {
                    let args: NotifyArgs = call.body().deserialize().unwrap();
                    (args.1, args.4)
                })
                .collect()
        }
    }

    fn prompt(id: &str, connections: u32) -> proto::PromptEvent {
        let now = crate::app::now_unix_ms();
        proto::PromptEvent {
            prompt_id: id.into(),
            process: Some(proto::ProcessInfo {
                exe: "/usr/bin/curl".into(),
                ..Default::default()
            }),
            deadline_unix_ms: now + 60_000,
            waiting_connections: connections,
            process_count: 1,
            state: if connections == 1 {
                proto::PromptState::Open
            } else {
                proto::PromptState::Updated
            } as i32,
            ..Default::default()
        }
    }

    const LONG_ENOUGH: Duration = Duration::from_millis(TAKE.as_millis() as u64 + 2_000);

    #[tokio::test]
    async fn a_window_that_holds_the_prompts_asks_alone() {
        let Some(mut desk) = Desk::with("holds").await else {
            return;
        };
        desk.asker.on_prompt(&prompt("1", 1));
        desk.asker.on_prompt(&prompt("2", 1));
        assert_eq!(desk.run(LONG_ENOUGH).await, []);
        assert_eq!(desk.bubbles(), []);
        assert_eq!(desk.starts(), ["--prompts"], "started once");
    }

    /// Hung, or on a desktop where nothing appears; or it closed its output;
    /// or it shows one prompt and never heard of the other.
    #[tokio::test]
    async fn a_window_that_does_not_name_a_prompt_is_replaced_by_a_bubble_each() {
        async fn check(window: &str) {
            let Some(mut desk) = Desk::with(window).await else {
                return;
            };
            desk.asker.on_prompt(&prompt("1", 1));
            desk.asker.on_prompt(&prompt("2", 1));
            desk.asker.on_prompt(&prompt("2", 50));
            let seen = desk.run(LONG_ENOUGH).await;
            assert_eq!(seen, [Watched::WindowEnded], "{window}");
            let bubbles = desk.bubbles();
            assert_eq!(bubbles.len(), 2, "{window}: {bubbles:?}");
            assert!(bubbles.iter().all(|(replaces, _)| *replaces == 0));
            let latest = |(_, text): &(u32, String)| text.contains("Connections waiting: 50");
            assert!(bubbles.iter().any(latest), "{window}: {bubbles:?}");
            assert!(desk.asker.window_usable(), "the next prompt tries again");
        }
        tokio::join!(
            check("silent"),
            check("closes-its-output"),
            check("holds-only-1")
        );
    }

    #[tokio::test]
    async fn a_desktop_that_cannot_show_it_gets_bubbles_from_then_on() {
        let short = Duration::from_millis(1_000);
        let Some(mut desk) = Desk::with("cannot").await else {
            return;
        };
        desk.asker.on_prompt(&prompt("1", 1));
        assert_eq!(desk.run(short).await, [Watched::WindowEnded]);
        desk.asker.on_prompt(&prompt("2", 1));
        assert_eq!(desk.run(short).await, []);
        assert_eq!(desk.bubbles().len(), 2);
        assert_eq!(desk.starts().len(), 1);
        assert!(!desk.asker.window_usable());

        // Not installed beside the tray.
        let Some(mut desk) = Desk::with("cannot").await else {
            return;
        };
        desk.asker.app = desk.dir.path().join("nothing");
        desk.asker.on_prompt(&prompt("1", 1));
        assert!(!desk.asker.window_usable());
        assert_eq!(desk.run(short).await, []);
        assert_eq!(desk.bubbles().len(), 1);
    }

    #[tokio::test]
    async fn a_crash_is_covered_at_once_and_an_exit_by_a_new_window() {
        let short = Duration::from_millis(1_500);
        let Some(mut desk) = Desk::with("crashes").await else {
            return;
        };
        desk.asker.on_prompt(&prompt("1", 1));
        assert_eq!(desk.run(short).await, [Watched::WindowEnded]);
        assert_eq!(desk.bubbles().len(), 1);
        assert_eq!(desk.starts().len(), 1);

        let Some(mut desk) = Desk::with("leaves-once").await else {
            return;
        };
        desk.asker.on_prompt(&prompt("1", 1));
        assert_eq!(desk.run(LONG_ENOUGH).await, [Watched::WindowEnded]);
        assert_eq!(desk.bubbles(), []);
        assert_eq!(desk.starts().len(), 2);
    }

    /// No notification server runs, or it draws no buttons.
    #[tokio::test]
    async fn where_notifications_cannot_ask_a_new_window_covers_a_lost_one() {
        let Some(mut desk) = Desk::with("dies-once").await else {
            return;
        };
        desk.asker.set_bubbles_work(false);
        desk.asker.on_prompt(&prompt("1", 1));
        assert_eq!(desk.run(LONG_ENOUGH).await, [Watched::WindowEnded]);
        assert_eq!(desk.starts().len(), 2);
        assert_eq!(desk.bubbles(), []);
        assert!(desk.asker.window_usable());

        // The main loop then says that the tray no longer asks.
        let Some(mut desk) = Desk::with("crashes").await else {
            return;
        };
        desk.asker.set_bubbles_work(false);
        desk.asker.on_prompt(&prompt("1", 1));
        let seen = desk.run(Duration::from_millis(1_500)).await;
        assert_eq!(seen.len(), 3, "{seen:?}");
        assert_eq!(desk.starts().len(), 3);
        assert!(!desk.asker.window_usable());
    }

    #[tokio::test]
    async fn a_window_that_hangs_as_the_daemon_goes_does_not_stay() {
        let Some(mut desk) = Desk::with("hangs-up").await else {
            return;
        };
        desk.asker.on_prompt(&prompt("1", 1));
        assert_eq!(desk.run(Duration::from_millis(500)).await, []);
        desk.asker.on_disconnect();
        assert_eq!(desk.run(LONG_ENOUGH).await, [Watched::WindowEnded]);
        assert_eq!(desk.bubbles(), []);
    }

    #[tokio::test]
    async fn details_opens_the_app_and_a_lost_daemon_closes_the_window() {
        let Some(mut desk) = Desk::with("opens").await else {
            return;
        };
        desk.asker.on_prompt(&prompt("1", 1));
        assert_eq!(
            desk.run(Duration::from_millis(1_000)).await,
            [Watched::OpenApp(Some("a token".into()))]
        );

        let Some(mut desk) = Desk::with("follows-the-tray").await else {
            return;
        };
        desk.asker.on_prompt(&prompt("1", 1));
        assert_eq!(desk.run(Duration::from_millis(500)).await, []);
        desk.asker.on_disconnect();
        assert_eq!(
            desk.run(Duration::from_millis(1_000)).await,
            [Watched::WindowEnded]
        );
        assert_eq!(desk.bubbles(), [], "nothing is open any more");
        assert!(desk.asker.window.is_none());
    }

    #[tokio::test]
    async fn an_old_daemon_and_the_choice_of_notifications_start_no_window() {
        let short = Duration::from_millis(500);
        let Some(mut desk) = Desk::with("holds").await else {
            return;
        };
        let old = proto::PromptEvent {
            waiting_connections: 0,
            state: proto::PromptState::Open as i32,
            ..prompt("1", 1)
        };
        desk.asker.on_prompt(&old);
        desk.asker.asking = Asking::new(false);
        desk.asker.on_prompt(&prompt("2", 1));
        assert_eq!(desk.run(short).await, []);
        assert_eq!(desk.bubbles().len(), 2);
        assert!(desk.starts().is_empty());
    }
}
