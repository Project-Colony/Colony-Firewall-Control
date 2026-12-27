//! The prompt window: `colony-firewall --prompts`, which the tray starts when
//! a prompt arrives.
//!
//! It is the app without its window: the same state, the same connection to
//! the daemon and the same answers, showing one card at a time in a corner of
//! the screen (`views::prompt_window`). It never takes the keyboard, so typing
//! meant for another window cannot answer. The daemon judges it as it judges
//! the app. The tray passes no prompt on and carries no answer: it only reads
//! on this process's output which prompts it holds (`cfc_client::asking`), and
//! shows a notification for those it does not.
//!
//! On Wayland it is a layer surface ([`crate::layer`]); on X11 a small window
//! that no window manager handles ([`x11`]).

use cfc_client::asking::{self, Said, EXIT_CANNOT_SHOW, HELD_EVERY};
use futures::{channel::mpsc, StreamExt as _};
use iced::advanced::renderer::{Headless as _, Style};
use iced::advanced::{layout::Limits, widget::Tree};
use iced::mouse::{self, Cursor, Interaction};
use iced::{touch, window, Color, Element, Event, Length, Point, Size, Subscription, Task, Vector};
use iced_runtime::futures::{subscription::into_recipes, Runtime};
use iced_runtime::user_interface::{Cache, State, UserInterface};
use iced_runtime::{task, Action};
use std::collections::VecDeque;
use std::io::Write;
use std::time::{Duration, Instant};

use crate::app::{self, App, Startup};
use crate::views::prompt_window as card;

/// How long the process stays after its last card, for the next prompt.
const IDLE: Duration = Duration::from_secs(30);

/// How long the buttons are held.
const HOLD: Duration = Duration::from_millis(app::PROMPT_ARM_MS as u64);

/// How long the window says that an answer went wrong, once no card is left.
const OUTCOME: Duration = Duration::from_secs(5);

/// Between the card and the edges of the screen. On Wayland its shadow is there.
pub const MARGIN: f32 = 16.0;

/// With no message for longer than this while a card is up, the process did not
/// run: the machine slept, or somebody stopped it. The app's clock ticks every
/// 400 ms then. No longer than [`HOLD`], or that second could pass unseen.
/// A frame that took longer counts too; only the first of a card can.
const STOPPED_MS: i64 = app::PROMPT_ARM_MS;

/// How long "Details" does nothing after it was pressed. The app needs a second
/// to appear.
const OPENING_MS: i64 = 2_000;

/// Why the window ended without being told to.
#[derive(Debug)]
pub enum Failure {
    /// This desktop has no place for it. The next try would end the same way.
    CannotShow(String),
    /// It was shown, or could have been.
    Lost(String),
}

#[derive(Debug, Clone)]
#[expect(clippy::large_enum_variant, reason = "nearly every message is one")]
pub enum Message {
    App(app::Message),
    /// Every [`HELD_EVERY`].
    Tick,
    /// "Details" on the card of this prompt.
    Details(String),
    /// The tray closed our input, or is gone.
    TrayGone,
    /// X11: the window is on screen.
    Opened,
}

/// The token by which a Wayland compositor lets the click on "Details" bring
/// the app forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    No,
    Wanted,
    Asked,
}

/// What an answer did instead of what its button says.
struct Outcome {
    about: String,
    text: String,
}

pub struct PromptWindow {
    app: App,
    /// The tray reads it.
    out: Box<dyn Write + Send>,
    /// The prompts last named to the tray.
    said: Vec<String>,
    /// A frame with a card on it was drawn since the window opened.
    visible: bool,
    /// The prompt on the last frame.
    shown: Option<String>,
    /// Why the answer to this prompt, which still waits, did not go through.
    failure: Option<(String, String)>,
    /// To say once no card is left, oldest first.
    outcomes: VecDeque<Outcome>,
    /// When something was last on screen.
    busy_at: Instant,
    /// When the first of `outcomes` came on screen.
    outcome_at: Option<Instant>,
    /// The prompt "Details" was pressed for, and when.
    opened: Option<(String, i64)>,
    /// The compositor gives tokens for clicks: [`Self::open_app`] is called
    /// with one, or a tick later without.
    pub has_tokens: bool,
    token: Token,
    /// Whether the app has the prompts in front of the user. Another answer in
    /// tests.
    app_shows: fn() -> bool,
    /// It has, so nothing is shown here. The tray still hears which prompts
    /// this process holds, or it would show them as notifications.
    aside: bool,
    /// The card on screen and when its buttons are armed.
    target: Option<(String, i64)>,
    /// Counts the changes of `target`.
    turn: u8,
    /// The time of the last message.
    awake_ms: i64,
    /// The corners of the window are square: X11 draws nothing through them.
    square: bool,
    over: bool,
}

impl PromptWindow {
    pub fn new(mut startup: Startup, out: Box<dyn Write + Send>) -> (Self, Task<Message>) {
        // There is no app window to bring forward here.
        startup.config.raise_on_prompt = false;
        let (mut app, first) = App::new(startup);
        // Enough for a 2x screen.
        app.icons.pixels = (2.0 * card::ICON * colony_ui::font_scale()).ceil() as u32;
        let app_shows = if cfg!(test) {
            || false
        } else {
            asking::app_shows
        };
        let window = Self {
            app,
            out,
            said: Vec::new(),
            visible: false,
            shown: None,
            failure: None,
            outcomes: VecDeque::new(),
            busy_at: Instant::now(),
            outcome_at: None,
            opened: None,
            has_tokens: false,
            token: Token::No,
            app_shows,
            aside: app_shows(),
            target: None,
            turn: 0,
            awake_ms: app::now_ms(),
            square: false,
            over: false,
        };
        (window, first.map(Message::App))
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        let now = app::now_ms();
        let stopped = now - std::mem::replace(&mut self.awake_ms, now) > STOPPED_MS;
        let mut task = Task::none();
        match message {
            // A click from before the pause, or on what was on screen then.
            Message::App(app::Message::SubmitVerdict { .. }) if stopped => {}
            Message::App(message) => task = self.pass_on(message).map(Message::App),
            Message::Tick => {
                if self.outcome_at.is_some_and(|at| at.elapsed() >= OUTCOME) {
                    self.outcomes.pop_front();
                    self.outcome_at = None;
                }
                self.over |= self.is_empty() && self.busy_at.elapsed() >= IDLE;
                if self.token == Token::Asked {
                    self.open_app(None);
                }
                self.aside = (self.app_shows)();
                if self.visible || self.aside {
                    self.say_held();
                }
            }
            Message::Details(id) => {
                if !self.is_opening(&id, now) {
                    self.opened = Some((id, now));
                    self.token = Token::Wanted;
                    if !self.has_tokens {
                        self.open_app(None);
                    }
                }
            }
            Message::TrayGone => self.over = true,
            Message::Opened => self.drawn(),
        }
        self.visible &= self.is_shown();
        if !self.is_empty() {
            self.busy_at = Instant::now();
        }
        if !self.app.prompts.is_empty() {
            self.outcome_at = None;
        } else if self.visible && !self.is_empty() {
            self.outcome_at.get_or_insert_with(Instant::now);
        }
        if stopped {
            self.app.disarm_buttons();
        }
        self.follow_target();
        task
    }

    fn pass_on(&mut self, message: app::Message) -> Task<app::Message> {
        let answered = match &message {
            app::Message::VerdictSubmitted(Ok(done)) => Some(done.prompt_id.clone()),
            app::Message::VerdictSubmitted(Err(failed)) => Some(failed.prompt_id.clone()),
            _ => None,
        };
        let Some(id) = answered else {
            let task = self.app.update(message);
            // The app holds every button when a card ends or a line of its
            // status log goes. Here none of that moves the card on screen.
            if let (Some((id, armed_at)), Some(first)) =
                (&self.target, self.app.prompts.first_mut())
            {
                if first.event.prompt_id == *id {
                    first.armed_at_ms = *armed_at;
                }
            }
            return task;
        };
        // Whatever the app would now write in its status log is about this
        // answer: nothing when it did what its button says.
        let about = self.card(&id).map(|card| app::prompt_label(&card.event));
        self.app.log.clear();
        let task = self.app.update(message);
        // Newest first.
        let mut said: Vec<String> = self.app.log.iter().map(|l| l.text.clone()).collect();
        self.app.log.clear();
        self.failure = None;
        if self.card(&id).is_some() {
            self.failure = (!said.is_empty()).then(|| (id, said.swap_remove(0)));
        } else if let Some(about) = about {
            // One after the other: together they may need more lines than the
            // window has.
            let outcomes = said.into_iter().rev().map(|text| Outcome {
                about: about.clone(),
                text,
            });
            self.outcomes.extend(outcomes);
        }
        task
    }

    fn card(&self, id: &str) -> Option<&app::PromptCard> {
        self.app.prompts.iter().find(|c| c.event.prompt_id == id)
    }

    /// Notes which card is on screen, and since when it may be clicked.
    fn follow_target(&mut self) {
        let first = self.app.prompts.first();
        let target = first.map(|card| (card.event.prompt_id.clone(), card.armed_at_ms));
        if target != self.target {
            self.target = target;
            self.turn = self.turn.wrapping_add(1);
        }
    }

    fn is_empty(&self) -> bool {
        self.app.prompts.is_empty() && self.outcomes.is_empty()
    }

    /// Otherwise there is no window.
    pub fn is_shown(&self) -> bool {
        !self.is_empty() && !self.aside
    }

    pub fn is_over(&self) -> bool {
        self.over
    }

    /// What to show in a window of the height [`Painter::size`] gave, or, with
    /// `Length::Shrink`, to find that height.
    pub fn view(&self, height: Length) -> Element<'_, Message> {
        let frame = card::Frame {
            square: self.square,
            height,
        };
        let Some(first) = self.app.prompts.first() else {
            return self.outcomes.front().map_or_else(
                || iced::widget::Space::new().into(),
                |outcome| card::outcome(&outcome.about, &outcome.text, frame),
            );
        };
        let id = &first.event.prompt_id;
        card::view(card::Args {
            card: first,
            queue: self.app.prompts.iter().filter(|c| !c.resolved).count(),
            status: self.app.status.as_ref(),
            rules: &self.app.rules,
            icons: &self.app.icons,
            now_ms: self.app.now_ms,
            failure: self
                .failure
                .as_ref()
                .filter(|(about, _)| about == id)
                .map(|(_, why)| why.as_str()),
            opened: self.is_opening(id, self.app.now_ms),
            turn: self.turn,
            frame,
        })
    }

    pub fn subscription(&self) -> Subscription<Message> {
        Subscription::batch([
            self.app.prompt_subscription().map(Message::App),
            iced::time::every(HELD_EVERY).map(|_| Message::Tick),
        ])
    }

    /// The card came up or moved: a click on its way was not meant for it.
    pub fn moved(&mut self) {
        self.app.disarm_buttons();
        self.follow_target();
    }

    /// A frame is on its way to the screen.
    pub fn drawn(&mut self) {
        let first = self.app.prompts.first();
        let id = first.map(|card| card.event.prompt_id.clone());
        let same = std::mem::replace(&mut self.visible, true) && id == self.shown;
        self.shown = id;
        if !same {
            // Drawing it, or starting up, may have taken longer than the second
            // the buttons are held for: a program can choose a name that takes
            // that long. Until now the last card was on screen.
            self.moved();
        }
        if self.said != self.held() {
            self.say_held();
        }
    }

    fn held(&self) -> Vec<String> {
        let cards = self.app.prompts.iter();
        cards.map(|c| c.event.prompt_id.clone()).collect()
    }

    fn say_held(&mut self) {
        self.said = self.held();
        self.say(&Said::Held(self.said.clone()));
    }

    /// Whether the app is on its way for this prompt: a double click asks for it
    /// once. Later it may be behind other windows again, or closed.
    fn is_opening(&self, id: &str, now: i64) -> bool {
        let opened = self.opened.as_ref();
        opened.is_some_and(|(about, at)| about == id && now - at < OPENING_MS)
    }

    /// Whether to ask the compositor for a token now. True once for a click.
    pub fn asks_for_token(&mut self) -> bool {
        let asks = self.token == Token::Wanted;
        if asks {
            self.token = Token::Asked;
        }
        asks
    }

    /// Has the tray open the app, unless it was told to already.
    pub fn open_app(&mut self, token: Option<String>) {
        if std::mem::replace(&mut self.token, Token::No) != Token::No {
            self.say(&Said::Open(token));
        }
    }

    fn say(&mut self, said: &Said) {
        // Nobody reads any more: nobody would take over from us either.
        self.over |= writeln!(self.out, "{said}")
            .and_then(|()| self.out.flush())
            .is_err();
    }
}

/// Whether somebody can have seen the card that a click lands on. Its buttons
/// are held for a second after it is drawn, but behind a lock screen, or on a
/// screen that is off, that second passes without anybody.
#[derive(Default)]
pub struct Sight {
    /// When the frame was drawn that the compositor has not shown yet.
    drawn: Option<Instant>,
    /// It has shown one since the window came up.
    seen: bool,
    /// The pointer came over the card then and there, and has not gone
    /// [`MOVE`] away since.
    rests: Option<(Instant, Point)>,
}

/// How far from there a hand has moved the pointer on purpose. Less may be a
/// touch of the table.
const MOVE: f32 = 10.0;

/// A press this soon after the pointer came is why it came: sway takes a
/// pointer it has hidden (`hide_cursor`) off the card, and brings it back for
/// the click. Nobody clicks this fast on a screen that was just unlocked.
const WITH_THE_CLICK: Duration = Duration::from_millis(30);

impl Sight {
    /// A frame is drawn. Returns whether to ask when it is shown: one answer
    /// is awaited at a time.
    pub fn drawn(&mut self, now: Instant) -> bool {
        let ask = self.drawn.is_none();
        self.drawn.get_or_insert(now);
        ask
    }

    /// That frame is on screen. Returns whether the card was hidden until now.
    pub fn shown(&mut self, now: Instant) -> bool {
        let hidden = self.is_hidden(now);
        self.drawn = None;
        self.seen = true;
        hidden
    }

    fn is_hidden(&self, now: Instant) -> bool {
        !self.seen || self.drawn.is_some_and(|at| now - at >= HOLD)
    }

    pub fn entered(&mut self, at: Point, now: Instant) {
        self.rests = Some((now, at));
    }

    pub fn moved(&mut self, to: Point) {
        self.rests.take_if(|(_, at)| at.distance(to) >= MOVE);
    }

    /// A button is pressed. Returns whether the card may only just have come
    /// into view: it was hidden, or it came under a pointer that has not moved
    /// since, less than a second ago. Unlocking the screen does that, and a
    /// compositor may go on calling a card behind a lock screen shown.
    pub fn refuses_press(&mut self, now: Instant) -> bool {
        let rested = self.rests.take().map(|(at, _)| now - at);
        let rests = rested.is_some_and(|rested| (WITH_THE_CLICK..HOLD).contains(&rested));
        rests || self.is_hidden(now)
    }
}

/// What the card is told when the pointer or the finger is gone without a
/// release: iced forgets a press only for a finger it lost.
pub fn gone() -> [(Event, Cursor); 2] {
    let lost = touch::Event::FingerLost {
        id: touch::Finger(0),
        position: Point::ORIGIN,
    };
    [
        (Event::Touch(lost), Cursor::Unavailable),
        (Event::Mouse(mouse::Event::CursorLeft), Cursor::Unavailable),
    ]
}

/// Lays out and draws a [`PromptWindow`] in memory. Shown by [`crate::layer`].
pub struct Painter {
    renderer: iced::Renderer,
    cache: Cache,
    /// What was measured last. Its texts are not shaped again, which for a name
    /// in letters that no font has takes 0.3 s where 951 fonts are installed.
    sizes: Tree,
    /// Where the pointer was at the last event, from the bottom left corner of
    /// the card. The buttons stay there when a card of another height comes,
    /// and a pointer that does not move is told nothing.
    pub cursor: Cursor,
}

impl Painter {
    pub fn new() -> Option<Self> {
        let font = colony_ui::ui_font();
        let renderer = iced::Renderer::new(font, iced::Pixels(16.0), Some("tiny-skia"));
        Some(Self {
            renderer: futures::executor::block_on(renderer)?,
            cache: Cache::new(),
            sizes: Tree::empty(),
            cursor: Cursor::Unavailable,
        })
    }

    /// The size of what `window` shows, in whole pixels; `None` for nothing.
    pub fn size(&mut self, window: &PromptWindow) -> Option<Size> {
        window
            .is_shown()
            .then(|| self.measure(window.view(Length::Shrink)))
    }

    /// The height of the tallest card there can be.
    pub fn tallest(&mut self) -> f32 {
        card::tallest(|card| self.measure(card).height)
    }

    fn measure(&mut self, mut view: Element<'_, Message>) -> Size {
        self.sizes.diff(view.as_widget());
        let limits = Limits::new(Size::ZERO, Size::new(card::width(), f32::INFINITY));
        let layout = view
            .as_widget_mut()
            .layout(&mut self.sizes, &self.renderer, &limits);
        Size::new(card::width(), layout.size().height.ceil())
    }

    fn build<'a>(
        &mut self,
        window: &'a PromptWindow,
        size: Size,
    ) -> UserInterface<'a, Message, iced::Theme, iced::Renderer> {
        let cache = std::mem::take(&mut self.cache);
        UserInterface::build(window.view(Length::Fill), size, cache, &mut self.renderer)
    }

    /// Hands `events` to the view, each with where the pointer was (see
    /// [`Self::cursor`]). Returns what was pressed, whether anything looks
    /// different now, and the shape the pointer should have.
    pub fn handle(
        &mut self,
        window: &PromptWindow,
        size: Size,
        events: Vec<(Event, Cursor)>,
    ) -> (Vec<Message>, bool, Interaction) {
        let mut ui = self.build(window, size);
        let mut messages = Vec::new();
        let mut changed = false;
        let mut shape = Interaction::None;
        // How the buttons looked before the first event: without it, none
        // sees that the pointer came over it.
        let before = Event::Window(window::Event::RedrawRequested(Instant::now()));
        for (event, cursor) in [(before, self.cursor)].into_iter().chain(events) {
            self.cursor = cursor;
            let (state, _) = ui.update(
                &[event],
                cursor + from_top(size),
                &mut self.renderer,
                &mut iced::advanced::clipboard::Null,
                &mut messages,
            );
            match state {
                State::Outdated => changed = true,
                State::Updated {
                    mouse_interaction,
                    redraw_request,
                    ..
                } => {
                    shape = mouse_interaction;
                    changed |= redraw_request != window::RedrawRequest::Wait;
                }
            }
        }
        self.cache = ui.into_cache();
        (messages, changed, shape)
    }

    /// The window's pixels at `scale`: red, green, blue and alpha, the colours
    /// multiplied by the alpha, with the corners cut out.
    pub fn draw(&mut self, window: &PromptWindow, size: Size, scale: u32) -> Vec<u8> {
        let mut ui = self.build(window, size);
        let now = Event::Window(window::Event::RedrawRequested(Instant::now()));
        let cursor = self.cursor + from_top(size);
        let _ = ui.update(
            &[now],
            cursor,
            &mut self.renderer,
            &mut iced::advanced::clipboard::Null,
            &mut Vec::new(),
        );
        let style = Style {
            text_color: colony_ui::Palette::TEXT_PRIMARY(),
        };
        ui.draw(
            &mut self.renderer,
            &crate::theme::iced_theme(),
            &style,
            cursor,
        );
        self.cache = ui.into_cache();
        let pixels = Size::new(size.width as u32 * scale, size.height as u32 * scale);
        let mut rgba = self
            .renderer
            .screenshot(pixels, scale as f32, Color::TRANSPARENT);
        cut_corners(&mut rgba, pixels, card::RADIUS * scale as f32);
        rgba
    }
}

/// From a place on a card of this size counted from its bottom to the same
/// place counted from its top, as iced does.
fn from_top(size: Size) -> Vector {
    Vector::new(0.0, size.height)
}

/// Fades out the pixels outside corners of `radius`. The renderer clips what
/// it draws to rectangles only.
fn cut_corners(rgba: &mut [u8], size: Size<u32>, radius: f32) {
    let side = (radius.ceil() as u32)
        .min(size.width / 2)
        .min(size.height / 2);
    for y in 0..side {
        for x in 0..side {
            let from_centre = |at: u32| radius - (at as f32 + 0.5);
            let distance = from_centre(x).hypot(from_centre(y));
            let kept = (radius + 0.5 - distance).clamp(0.0, 1.0);
            let (right, bottom) = (size.width - 1 - x, size.height - 1 - y);
            for (x, y) in [(x, y), (right, y), (x, bottom), (right, bottom)] {
                let at = (y * size.width + x) as usize * 4;
                for part in &mut rgba[at..at + 4] {
                    *part = (f32::from(*part) * kept).round() as u8;
                }
            }
        }
    }
}

/// Puts a drawn card on a transparent picture `room` pixels larger on every
/// side, with its shadow around it.
pub fn with_shadow(card: &[u8], size: Size<u32>, room: u32, radius: f32) -> Vec<u8> {
    const DARKNESS: f32 = 0.45;
    let (blur, drop) = (room as f32 * 0.75, room as f32 * 0.25);
    let (width, height) = (size.width + 2 * room, size.height + 2 * room);
    let (half_width, half_height) = (size.width as f32 / 2.0, size.height as f32 / 2.0);
    let mut picture = Vec::with_capacity((width * height * 4) as usize);
    for y in 0..height {
        for x in 0..width {
            let inside = x.wrapping_sub(room) < size.width && y.wrapping_sub(room) < size.height;
            let mut pixel = [0; 4];
            if inside {
                let at = ((y - room) * size.width + (x - room)) as usize * 4;
                pixel.copy_from_slice(&card[at..at + 4]);
            }
            if pixel[3] < 255 {
                // How far the pixel is from the edge of a card lowered by
                // `drop`; negative inside it.
                let from_centre = |at: u32, middle: f32| (at as f32 + 0.5 - middle).abs();
                let dx = from_centre(x, width as f32 / 2.0) - half_width + radius;
                let dy = from_centre(y, height as f32 / 2.0 + drop) - half_height + radius;
                let distance = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - radius;
                let reach = ((distance + blur) / (2.0 * blur)).clamp(0.0, 1.0);
                let shade = 1.0 - reach * reach * (3.0 - 2.0 * reach);
                let seen = 1.0 - f32::from(pixel[3]) / 255.0;
                pixel[3] += (shade * DARKNESS * seen * 255.0) as u8;
            }
            picture.extend(pixel);
        }
    }
    picture
}

type Tasks =
    Runtime<tokio::runtime::Runtime, mpsc::UnboundedSender<Action<Message>>, Action<Message>>;

/// Runs the tasks and subscriptions of a [`PromptWindow`], which iced does for
/// a window of its own.
pub struct Engine {
    tasks: Tasks,
    actions: mpsc::UnboundedReceiver<Action<Message>>,
}

impl Engine {
    pub fn new() -> std::io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let (sender, actions) = mpsc::unbounded();
        Ok(Self {
            tasks: Runtime::new(runtime, sender),
            actions,
        })
    }

    pub fn spawn(&mut self, task: Task<Message>) {
        if let Some(stream) = task::into_stream(task) {
            self.tasks.run(stream);
        }
    }

    /// The next message of a task or a subscription.
    pub async fn next(&mut self) -> Message {
        loop {
            match self.actions.next().await {
                Some(Action::Output(message)) => return message,
                // The others are for a window of iced's.
                Some(_) => {}
                // `tasks` holds a sender.
                None => std::future::pending().await,
            }
        }
    }

    pub fn update(&mut self, window: &mut PromptWindow, message: Message) {
        let task = self.tasks.enter(|| window.update(message));
        self.spawn(task);
        self.follow(window);
    }

    /// Starts and stops the subscriptions `window` wants now.
    pub fn follow(&mut self, window: &PromptWindow) {
        let wanted = self
            .tasks
            .enter(|| into_recipes(window.subscription().map(Action::Output)));
        self.tasks.track(wanted);
    }
}

/// Ends when the tray closes our input. On a thread that nothing waits for:
/// tokio's own standard input keeps a runtime from ending.
fn tray_gone() -> Task<Message> {
    let (tell, gone) = futures::channel::oneshot::channel();
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
        let _ = tell.send(());
    });
    Task::perform(gone, |_| Message::TrayGone)
}

/// Shows prompts until the window is no longer needed, and returns what the
/// process should exit with.
pub fn run(startup: Startup) -> i32 {
    match show(startup) {
        Ok(()) => 0,
        Err(Failure::CannotShow(why)) => {
            tracing::info!("this desktop cannot show the prompt window: {why}");
            EXIT_CANNOT_SHOW
        }
        Err(Failure::Lost(why)) => {
            tracing::warn!("the prompt window failed: {why}");
            1
        }
    }
}

fn show(startup: Startup) -> Result<(), Failure> {
    load_fonts();
    let (window, first) = PromptWindow::new(startup, Box::new(std::io::stdout()));
    let first = Task::batch([first, tray_gone()]);
    let set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    // A Wayland session offers X11 too, but there a window of ours can be
    // covered, and clicked, by any other X11 program.
    let wayland = std::env::var_os("XDG_SESSION_TYPE").is_some_and(|kind| kind == "wayland");
    if wayland || set("WAYLAND_DISPLAY") {
        crate::layer::run(window, first)
    } else if set("DISPLAY") {
        x11::run(window, first)
    } else {
        Err(Failure::CannotShow("no display".into()))
    }
}

pub fn load_fonts() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let mut fonts = iced::advanced::graphics::text::font_system()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for font in colony_ui::fonts::BYTES {
            fonts.load_font(font.into());
        }
    });
}

mod x11 {
    //! An ordinary window of iced's that asks the X server to keep the window
    //! manager away from it. So nothing gives it the keyboard, and it stays
    //! where it is put: in the corner of the primary screen, above the windows
    //! that are there when it comes up.

    use super::{Failure, Message, Painter, PromptWindow, MARGIN};
    use iced::window::{self, settings::PlatformSpecific, Level, Position, Settings};
    use iced::{Element, Length, Point, Size, Task};
    use std::cell::Cell;

    pub(super) struct Screen {
        pub(super) window: PromptWindow,
        pub(super) painter: Painter,
        pub(super) open: Option<(window::Id, Size)>,
    }

    impl Screen {
        fn view(&self, _: window::Id) -> Element<'_, Message> {
            self.window.view(Length::Fill)
        }

        pub(super) fn update(&mut self, message: Message) -> Task<Message> {
            let task = self.window.update(message);
            if self.window.is_over() {
                return iced::exit();
            }
            Task::batch([task, self.follow()])
        }

        /// Opens or closes the window. One of another height is a new window:
        /// this one would grow downward, and its buttons with it.
        fn follow(&mut self) -> Task<Message> {
            let wanted = self.painter.size(&self.window);
            if wanted == self.open.map(|(_, size)| size) {
                if self.window.visible {
                    // iced draws it next. Measuring it took most of the time.
                    self.window.drawn();
                }
                return Task::none();
            }
            let close = self
                .open
                .take()
                .map_or_else(Task::none, |(id, _)| window::close(id));
            let open = wanted.map_or_else(Task::none, |size| {
                let (id, opened) = window::open(settings(size));
                self.open = Some((id, size));
                self.window.moved();
                self.window.visible = false;
                opened.map(|_| Message::Opened)
            });
            Task::batch([close, open])
        }
    }

    fn settings(size: Size) -> Settings {
        Settings {
            size,
            position: Position::SpecificWith(|window, screen| {
                Point::new(
                    screen.width - window.width - MARGIN,
                    screen.height - window.height - MARGIN,
                )
            }),
            resizable: false,
            decorations: false,
            level: Level::AlwaysOnTop,
            platform_specific: PlatformSpecific {
                application_id: "colony-firewall".into(),
                override_redirect: true,
            },
            ..Settings::default()
        }
    }

    pub fn run(mut window: PromptWindow, first: Task<Message>) -> Result<(), Failure> {
        // A small window is not worth the graphics card: the software renderer
        // starts sooner and takes a seventh of the memory.
        std::env::set_var("ICED_BACKEND", "tiny-skia");
        window.square = true;
        let painter = Painter::new().ok_or_else(|| Failure::Lost("no renderer".into()))?;
        let screen = Screen {
            window,
            painter,
            open: None,
        };
        // iced may only ask once, and says so with a `Fn`.
        let start = Cell::new(Some((screen, first)));
        iced::daemon(
            move || start.take().expect("asked once"),
            Screen::update,
            Screen::view,
        )
        .theme(|_: &Screen, _| crate::theme::iced_theme())
        .subscription(|screen: &Screen| screen.window.subscription())
        .default_font(colony_ui::ui_font())
        .run()
        .map_err(|e| Failure::CannotShow(e.to_string()))
    }
}

#[cfg(test)]
pub(crate) mod tests;
