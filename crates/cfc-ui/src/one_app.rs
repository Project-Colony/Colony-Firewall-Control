//! One app for each user session. A second start, from the application menu,
//! from "Details" or from the tray, hands what it was asked for to the app
//! that is open, which comes forward, and ends.
//!
//! The open app listens on a socket in `$XDG_RUNTIME_DIR/cfc-app`. Its name is
//! made from what the two must have in common: the file they run, the display
//! and the daemon. So an app that an upgrade replaced, whose answers the daemon
//! refuses, is never asked, and neither is one of another session.
//!
//! All a request can do is show the window on one of its tabs, which every
//! program of the user can do by starting the app. The socket carries no
//! answer to a prompt, and a descriptor sent over it is dropped by the kernel,
//! because nothing here receives any (see `cfc-daemon`'s `official`).

use futures::{stream, Stream, StreamExt as _};
use iced::window::{self, raw_window_handle as raw};
use serde::{Deserialize, Serialize};
use smithay_client_toolkit as sctk;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use cfc_client::asking::{open_lock, runtime_folder, ANSWER_FLAG, INCOMING_FLAG};

use crate::app::{Message, Tab};

/// How long the open app has to say that it shows itself. One that hangs says
/// nothing, and one that is just starting needs about a second.
const WAIT: Duration = Duration::from_secs(3);

/// How long two starts at the same moment wait for each other.
const TURN: Duration = Duration::from_secs(1);

/// A request is shorter. Whatever is longer comes from something else.
const LONGEST: u64 = 4096;

const DONE: &[u8] = b"shown\n";

/// What a start of the app asks for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    /// The argument the app was started with, if it names a tab.
    flag: Option<String>,
    /// By which the compositor knows the click that started this. See
    /// [`activate`].
    token: Option<String>,
}

impl Request {
    pub fn of_this_process() -> Self {
        let argument = std::env::args().nth(1);
        let token = std::env::var("XDG_ACTIVATION_TOKEN").ok();
        Self {
            flag: argument.filter(|flag| tab_of(flag).is_some()),
            token: token.filter(|token| !token.is_empty()),
        }
    }

    /// `None`: whatever is open.
    pub fn tab(&self) -> Option<Tab> {
        tab_of(self.flag.as_ref()?)
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }
}

fn tab_of(flag: &str) -> Option<Tab> {
    match flag {
        INCOMING_FLAG => Some(Tab::Incoming),
        ANSWER_FLAG => Some(Tab::Prompts),
        _ => None,
    }
}

#[derive(Debug)]
pub enum Start {
    /// The open app has shown itself.
    Elsewhere,
    /// Here. Later starts come to this listener, if there is one.
    Here(Option<UnixListener>),
}

/// Hands `request` to the app that is open, or says that this process is it.
pub fn start(request: &Request) -> Start {
    let Some(path) = socket() else {
        return Start::Here(None);
    };
    start_at(&path, request, WAIT)
}

fn socket() -> Option<PathBuf> {
    let me = std::fs::metadata("/proc/self/exe").ok()?;
    let mut name = DefaultHasher::new();
    (me.dev(), me.ino()).hash(&mut name);
    // The one that winit takes when both are there.
    let display = ["WAYLAND_DISPLAY", "DISPLAY"].into_iter();
    let mut display = display.filter_map(std::env::var_os);
    display.find(|name| !name.is_empty()).hash(&mut name);
    cfc_client::socket_path_from_env().hash(&mut name);
    let folder = runtime_folder("cfc-app")?;
    std::fs::create_dir_all(&folder).ok()?;
    Some(folder.join(format!("{:016x}", name.finish())))
}

fn start_at(path: &Path, request: &Request, wait: Duration) -> Start {
    let turn = take_turn(&path.with_extension("lock"));
    let open = UnixStream::connect(path);
    if let Ok(open) = open {
        // The next one need not wait for the answer.
        drop(turn);
        match hand_over(open, request, wait) {
            Ok(()) => return Start::Elsewhere,
            Err(e) => tracing::warn!("the app that is open does not answer ({e}); opening another"),
        }
        let _turn = take_turn(&path.with_extension("lock"));
        return Start::Here(listen(path));
    }
    Start::Here(listen(path))
}

/// Held by one start at a time, from the look for an open app until it listens
/// itself. Without it when another program of the user keeps it.
fn take_turn(lock: &Path) -> Option<std::fs::File> {
    let file = open_lock(lock, true).ok()?;
    let step = Duration::from_millis(10);
    for _ in 0..TURN.as_millis() / step.as_millis() {
        if file.try_lock().is_ok() {
            return Some(file);
        }
        std::thread::sleep(step);
    }
    None
}

/// In the place of an app that has ended, or that does not answer.
fn listen(path: &Path) -> Option<UnixListener> {
    let _ = std::fs::remove_file(path);
    UnixListener::bind(path)
        .inspect_err(|e| tracing::warn!("{}: {e}; each start opens a window", path.display()))
        .ok()
}

fn hand_over(mut open: UnixStream, request: &Request, wait: Duration) -> std::io::Result<()> {
    open.set_read_timeout(Some(wait))?;
    open.set_write_timeout(Some(wait))?;
    let mut line = serde_json::to_vec(request)?;
    line.push(b'\n');
    open.write_all(&line)?;
    let mut said = [0; DONE.len()];
    open.read_exact(&mut said)?;
    match said == DONE {
        true => Ok(()),
        false => Err(std::io::ErrorKind::InvalidData.into()),
    }
}

/// The start that waits for the window. It ends once it is told.
#[derive(Debug, Clone)]
pub struct Waiting(pub(crate) Arc<UnixStream>);

impl Waiting {
    /// To be said by the loop that draws the window: it is what may hang.
    pub fn is_shown(&self) {
        let _ = (&*self.0).write_all(DONE);
    }
}

/// The requests of later starts.
pub fn requests(listener: UnixListener) -> impl Stream<Item = Message> + Send {
    // tokio's listener can only be made inside the runtime, so at the first
    // poll.
    stream::once(async { in_the_runtime(listener) })
        .filter_map(std::future::ready)
        .flat_map(|listener| {
            stream::unfold(listener, |listener| async {
                loop {
                    if let Some((request, waiting)) = next_request(&listener).await {
                        return Some((Message::Requested(request, waiting), listener));
                    }
                }
            })
        })
}

fn in_the_runtime(listener: UnixListener) -> Option<tokio::net::UnixListener> {
    listener.set_nonblocking(true).ok()?;
    tokio::net::UnixListener::from_std(listener).ok()
}

/// `None` for one that asked nothing.
async fn next_request(listener: &tokio::net::UnixListener) -> Option<(Request, Waiting)> {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader};
    let moment = Duration::from_secs(1);
    let mut from = match listener.accept().await {
        Ok((from, _)) => from,
        Err(e) => {
            tracing::debug!("waiting for another start: {e}");
            tokio::time::sleep(moment).await;
            return None;
        }
    };
    let mut line = String::new();
    let mut reader = BufReader::new((&mut from).take(LONGEST));
    let read = tokio::time::timeout(moment, reader.read_line(&mut line)).await;
    read.ok()?.ok()?;
    let request = serde_json::from_str(&line).ok()?;
    // Still without waiting: the answer is a few bytes.
    Some((request, Waiting(Arc::new(from.into_std().ok()?))))
}

/// Asks a Wayland compositor to bring `window` forward, with the token it gave
/// for the click. winit has no function for it. The compositor may decline.
pub fn activate(window: &dyn window::Window, token: &str) {
    let (Ok(display), Ok(surface)) = (window.display_handle(), window.window_handle()) else {
        return;
    };
    let (raw::RawDisplayHandle::Wayland(display), raw::RawWindowHandle::Wayland(surface)) =
        (display.as_raw(), surface.as_raw())
    else {
        return;
    };
    use sctk::activation::ActivationState;
    use sctk::reexports::client::backend::{Backend, ObjectId};
    use sctk::reexports::client::globals::registry_queue_init;
    use sctk::reexports::client::protocol::wl_surface::WlSurface;
    use sctk::reexports::client::{Connection, Proxy as _};
    let done = || -> Result<(), Box<dyn std::error::Error>> {
        // SAFETY: winit's connection is open for as long as its window is
        // there, which is borrowed here. This one is a guest on it and has a
        // queue of its own.
        let backend = unsafe { Backend::from_foreign_display(display.display.as_ptr().cast()) };
        let connection = Connection::from_backend(backend);
        // SAFETY: the surface of that window, as above.
        let surface =
            unsafe { ObjectId::from_ptr(WlSurface::interface(), surface.surface.as_ptr().cast()) }?;
        let surface = WlSurface::from_id(&connection, surface)?;
        let (globals, queue) = registry_queue_init::<Guest>(&connection)?;
        let activation = ActivationState::bind(&globals, &queue.handle())?;
        activation.activate::<Guest>(&surface, token.to_string());
        connection.flush()?;
        Ok(())
    };
    if let Err(e) = done() {
        tracing::debug!("the window was not brought forward: {e}");
    }
}

/// What the connection of [`activate`] hears about, which is nothing.
struct Guest;

impl
    sctk::reexports::client::Dispatch<
        sctk::reexports::client::protocol::wl_registry::WlRegistry,
        sctk::reexports::client::globals::GlobalListContents,
    > for Guest
{
    fn event(
        _: &mut Self,
        _: &sctk::reexports::client::protocol::wl_registry::WlRegistry,
        _: sctk::reexports::client::protocol::wl_registry::Event,
        _: &sctk::reexports::client::globals::GlobalListContents,
        _: &sctk::reexports::client::Connection,
        _: &sctk::reexports::client::QueueHandle<Self>,
    ) {
    }
}

impl sctk::activation::ActivationHandler for Guest {
    type RequestData = sctk::activation::RequestData;

    fn new_token(&mut self, _: String, _: &Self::RequestData) {}
}

sctk::delegate_activation!(Guest);

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn wants(flag: Option<&str>) -> Request {
        Request {
            flag: flag.map(str::to_string),
            token: Some("a token".into()),
        }
    }

    /// The next request to `listener`, which is answered.
    fn answer(listener: &UnixListener) -> Option<Request> {
        let clock = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        clock.block_on(async {
            let listener = in_the_runtime(listener.try_clone().unwrap()).unwrap();
            let (request, waiting) = next_request(&listener).await?;
            waiting.is_shown();
            Some(request)
        })
    }

    fn here(start: Start) -> UnixListener {
        match start {
            Start::Here(Some(listener)) => listener,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_second_start_hands_over_what_it_wants_and_ends() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app");
        let open = here(start_at(&path, &Request::default(), WAIT));
        let app = std::thread::spawn(move || (answer(&open).unwrap(), open));
        let request = wants(Some(INCOMING_FLAG));
        assert!(matches!(start_at(&path, &request, WAIT), Start::Elsewhere));
        let (got, open) = app.join().unwrap();
        assert_eq!(got, request);
        assert_eq!(got.tab(), Some(Tab::Incoming));
        assert_eq!(wants(Some(ANSWER_FLAG)).tab(), Some(Tab::Prompts));
        assert_eq!(wants(None).tab(), None);

        // One that has ended leaves its socket behind.
        drop(open);
        here(start_at(&path, &Request::default(), WAIT));
    }

    /// It hangs, or it is something else that listens there.
    #[test]
    fn an_app_that_does_not_answer_keeps_nobody_from_opening_another() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app");
        let hangs = here(start_at(&path, &Request::default(), WAIT));
        let short = Duration::from_millis(200);
        let started = Instant::now();
        let second = here(start_at(&path, &Request::default(), short));
        assert!(started.elapsed() < TURN);

        // The third finds the one that answers.
        let app = std::thread::spawn(move || answer(&second).unwrap());
        let third = start_at(&path, &Request::default(), WAIT);
        assert!(matches!(third, Start::Elsewhere));
        app.join().unwrap();
        drop(hangs);
    }

    #[test]
    fn two_starts_at_the_same_moment_open_one_app() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app");
        let starts: Vec<_> = (0..8)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || match start_at(&path, &wants(None), WAIT) {
                    Start::Elsewhere => 0,
                    Start::Here(listener) => {
                        let listener = listener.unwrap();
                        for _ in 0..7 {
                            answer(&listener).unwrap();
                        }
                        1
                    }
                })
            })
            .collect();
        let apps: i32 = starts.into_iter().map(|s| s.join().unwrap()).sum();
        assert_eq!(apps, 1);
    }

    #[test]
    fn what_is_not_a_request_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app");
        let open = here(start_at(&path, &Request::default(), WAIT));
        for line in [&b"\n"[..], b"open\n", &[b'x'; 9000], b"{", b"\xff\n"] {
            let mut from = UnixStream::connect(&path).unwrap();
            from.write_all(line).unwrap();
            assert_eq!(answer(&open), None);
        }
        // A later version may say more.
        let mut from = UnixStream::connect(&path).unwrap();
        from.write_all(b"{\"flag\":\"--later\",\"more\":1}\n")
            .unwrap();
        assert_eq!(answer(&open).unwrap().tab(), None);
    }

    /// The compositor's socket and the daemon's are part of the name.
    #[test]
    fn the_name_is_that_of_this_program_and_session() {
        let Some(path) = socket() else {
            return;
        };
        assert_eq!(socket(), Some(path.clone()));
        assert!(path.as_os_str().len() < 100, "a socket's path is short");
    }
}
