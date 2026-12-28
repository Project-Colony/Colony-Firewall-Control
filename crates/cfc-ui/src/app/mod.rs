//! The application state, its messages, and how it draws and subscribes.
//! How it reacts to a message is in [`update`].

mod update;

#[cfg(test)]
mod tests;

use cfc_client::{asking, asking::AskWith, proto, Client, ClientError};
use colony_ui::preferences::Change;
use iced::keyboard;
use iced::widget::{button, column, container, row, stack, Space};
use iced::{Element, Length, Subscription, Task};
use std::collections::{HashSet, VecDeque};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing::info;

use crate::editor::{saved_rule_line, RuleEditor, Source};
use crate::i18n::{t, t_fmt};
use crate::icons::{self, Icons};
use crate::incoming::Setup;
use crate::preferences::{Config, Language};
use crate::session_stats::SessionStats;
use crate::status_log::{LogEntry, StatusLog};
use crate::theme::{sz, ui_text, ui_text_bold};
use crate::views::blocked::Section;
use crate::views::live::VerdictFilter;
use crate::views::prompts::PromptAction;
use crate::views::rule_table::{Dragged, Resize};
use crate::views::rules::RuleSort;
use crate::{format, one_app, streams, theme, views};

const LIVE_CAP: usize = 500;

/// Consecutive failed status polls before the daemon is declared gone. One
/// failure is a hiccup; two in a row (4s) is a dead socket.
const STATUS_FAILURES_BEFORE_DEAD: u32 = 2;

/// Refresh the rule list on every Nth status tick so hit counts stay live
/// without hammering the daemon (5 x 2s = every 10s).
const RULES_REFRESH_EVERY_TICKS: u32 = 5;

/// How long a two-step action stays armed waiting for its confirmation: the
/// Delete button for its second click, a Shift verdict key for its second
/// press.
pub const CONFIRM_MS: i64 = 3_000;

/// Cadence of the countdown tick while prompts are pending. Fast enough for
/// a smooth bar, slow enough to stay off the CPU when nothing is pending.
const DEADLINE_TICK_MS: u64 = 400;

/// How long a prompt's verdict controls stay disabled after the card
/// appears, how long the keyboard target stays disarmed after it changes,
/// after the window takes focus and after any key press other than a
/// shortcut, Esc or a modifier alone, and how long
/// Pause stays disabled after a reconnect. A click or key press already on
/// its way when the layout changed (the window was raised, a card arrived,
/// the card above expired, Pause replaced Reconnect) must not land on a
/// control the user never saw, and neither may typing meant for the window
/// that had focus.
pub const PROMPT_ARM_MS: i64 = 1_000;

/// What `main` settles before the window opens.
#[derive(Debug, Clone, Default)]
pub struct Startup {
    pub config: Config,
    /// Where preferences are saved; `None` saves nothing, which is what
    /// tests want.
    pub prefs_file: Option<PathBuf>,
    /// Sealed, and the installed `/usr/bin/colony-firewall`: the copy the
    /// daemon takes changes from.
    pub official: bool,
    /// The tab to open on.
    pub tab: Tab,
    /// Where later starts of the app say what they want.
    pub requests: Option<Arc<UnixListener>>,
}

pub struct App {
    pub socket_path: PathBuf,
    pub config: Config,
    pub prefs_file: Option<PathBuf>,
    pub official: bool,
    /// Preferences replace the content area while this is set.
    pub prefs_open: bool,
    pub prefs_category: usize,
    /// Preference sections the user opened; every section starts closed.
    pub prefs_expanded: HashSet<String>,
    /// The "Theme applied." toast is up.
    pub theme_toast: bool,
    pub tab: Tab,
    pub daemon: DaemonState,
    pub rules: Vec<proto::RuleInfo>,
    pub live: VecDeque<proto::ConnectionEvent>,
    pub prompts: Vec<PromptCard>,
    /// The card the A/D keys answer and when they may: `(prompt_id,
    /// armed_at_ms)`. See [`App::sync_key_target`].
    pub key_target: Option<(String, i64)>,
    /// A Shift verdict key pressed once, waiting for its second press:
    /// `(prompt_id, choice, pressed_at_ms)`. Any other key cancels it.
    pub pending_always: Option<(String, PromptAction, i64)>,
    /// How many times the window has taken keyboard focus. A card records
    /// it on arrival; see [`PromptCard::focus_count`].
    pub focus_count: u32,
    /// The window has it now.
    pub focused: bool,
    pub status: Option<proto::StatusResponse>,
    pub log: StatusLog,
    pub editor: Option<RuleEditor>,
    pub rules_filter: String,
    pub rules_sort: RuleSort,
    /// The column edge of the Rules list that is being dragged.
    pub rules_dragged: Option<Dragged>,
    /// Number of the last editor save sent, so a result reaches only the
    /// editor that sent it.
    pub saves_sent: u64,
    /// Rule id whose Delete button is armed, plus when it was armed.
    pub pending_delete: Option<(String, i64)>,
    /// A rule that lets other machines in once it is on, and since when the
    /// second click counts.
    pub pending_enable: Option<(String, i64)>,
    pub live_filter: String,
    pub live_verdict: VerdictFilter,
    /// Snapshot rendered while the feed is paused. The buffer behind it
    /// keeps filling, so nothing is lost.
    pub live_frozen: Option<Vec<proto::ConnectionEvent>>,
    pub live_new: usize,
    pub session: SessionStats,
    /// The programs the daemon refused without a rule, in the order their
    /// rows are shown; `None` until the list of the open tab has arrived.
    pub blocked: Option<Vec<proto::BlockedProgram>>,
    /// Wall clock before which the buttons of that list, and those that
    /// switch the filtering of incoming connections, stay disabled: they just
    /// appeared or moved. See [`App::show_blocked`].
    pub buttons_armed_at_ms: i64,
    /// Entries whose Allow or Block is on its way to the daemon.
    pub blocked_deciding: HashSet<String>,
    /// What listens for other machines, and when that was read: once when the
    /// tab or the panel opens, never under the pointer.
    pub inbound_list: Option<(proto::ListInboundResponse, i64)>,
    /// Why the last reading failed.
    pub inbound_list_error: Option<String>,
    /// A reading is on its way. The daemon takes one at a time from each user.
    pub inbound_reading: bool,
    /// The panel before switching the filtering of incoming connections on.
    pub inbound_setup: Option<Setup>,
    /// "Switch off" waits for its confirmation: since when that can be given.
    pub inbound_confirm_off: Option<i64>,
    /// The switch is on its way, possibly waiting on the password dialog. The
    /// panel and the buttons stay inert.
    pub inbound_switching: bool,
    /// The icons of the programs on the cards and in that list.
    pub icons: Icons,
    /// Consecutive `StatusLoaded(Err)` since the last success.
    pub status_failures: u32,
    pub status_ticks: u32,
    /// Failed reconnect attempts, feeding the backoff.
    pub retry_attempts: u32,
    /// When Pause last took its header slot: a handshake (it replaces
    /// Reconnect) or enforcement resuming (it replaces Resume). Pause stays
    /// disabled for [`PROMPT_ARM_MS`] after it (see [`App::pause_armed`]).
    pub pause_shown_at_ms: i64,
    /// A pause or resume request is in flight, possibly waiting on the
    /// administrator password dialog. Pause and Resume stay disabled.
    pub pause_pending: bool,
    pub retry_at_ms: Option<i64>,
    /// Set when a gRPC stream drops; the badge shows "reconnecting" instead
    /// of the footer being rewritten every two seconds.
    pub stream_trouble: bool,
    /// The daemon's reason when it last refused a change because this app
    /// may only read (a copy that is not the installed, root-owned app).
    /// Shown as a banner until a change goes through, so it does not scroll
    /// out of the status log or live only in the log file.
    pub read_only: Option<String>,
    /// Whether a running tray asks about prompts. Another answer in tests.
    pub tray_asks: fn() -> bool,
    /// Tells the prompt window that it can step back. Not in tests.
    pub say_shown: fn() -> Option<std::fs::File>,
    /// Kept while that holds.
    pub shown: Option<std::fs::File>,
    /// The app did not come forward for the first of the prompts that wait,
    /// because the tray asked. It may stop before they are answered.
    pub stayed_back: bool,
    /// Cached wall clock, refreshed on every tick so views stay pure.
    pub now_ms: i64,
}

#[derive(Debug, Clone)]
pub struct PromptCard {
    /// `deadline_unix_ms` is the wall clock at which the daemon answers this
    /// prompt itself; 0 means it attached no deadline.
    pub event: proto::PromptEvent,
    /// Wall clock before which the verdict buttons stay disabled: a second
    /// after the card arrives, and again whenever it may have moved (see
    /// [`App::disarm_buttons`]).
    pub armed_at_ms: i64,
    /// A verdict for it is on its way to the daemon. The card stays until
    /// the daemon confirms, so a verdict that never arrived can be given
    /// again instead of leaving the flow to the timeout default.
    pub submitting: bool,
    /// [`App::focus_count`] when the card arrived. The Shift verdict keys
    /// answer it only while the count is unchanged: a card that took focus
    /// for itself, or that the user came back to, may be answered by keys
    /// typed for another window, and "AA" or "DD" is ordinary typing.
    pub focus_count: u32,
    /// The daemon said this prompt is over. The card is kept, inert, only
    /// while its own answer is on the way or the rule editor is open on it
    /// (see [`App::retire_resolved`]).
    pub resolved: bool,
    /// The list of other connections is unfolded.
    pub details_open: bool,
}

impl PromptCard {
    pub fn new(event: proto::PromptEvent, now_ms: i64) -> Self {
        Self {
            event,
            armed_at_ms: now_ms.saturating_add(PROMPT_ARM_MS),
            submitting: false,
            focus_count: 0,
            resolved: false,
            details_open: false,
        }
    }

    /// Whether it still waits for an answer from here.
    pub fn answerable(&self) -> bool {
        !self.submitting && !self.resolved
    }

    /// Whether its verdict controls accept input.
    pub fn armed(&self, now_ms: i64) -> bool {
        self.answerable() && now_ms >= self.armed_at_ms
    }
}

/// What the daemon said about a verdict.
#[derive(Debug, Clone)]
pub struct VerdictDone {
    pub prompt_id: String,
    /// The verdict reached a prompt that was still waiting.
    pub accepted: bool,
    /// The verdict asked for a standing rule, so the rule list may have
    /// changed. A one-off answer never stores one.
    pub wanted_rule: bool,
    /// It was an Allow.
    pub allowed: bool,
    pub note: Option<String>,
}

/// A verdict that did not do what the user asked.
#[derive(Debug, Clone)]
pub struct VerdictFailure {
    pub prompt_id: String,
    /// The daemon applied the answer and only the lasting rule failed. The
    /// prompt is gone then, so its card must not come back.
    pub applied: bool,
    pub message: String,
}

/// Whether a newly arrived prompt shows the Prompts tab and pulls the
/// window in front of whatever the user is looking at. Otherwise the window
/// and the tab are left alone, and the sidebar badge counts it.
///
/// `pending_before` is the queue length *before* this prompt was pushed, so
/// only the 0 -> 1 transition switches the tab and raises. A burst of ten
/// prompts must not slam the window into the user's face ten times, and a
/// user who left the Prompts tab with prompts pending already knows about
/// them: switching the tab under their cursor again would turn the click
/// they were making on a rule row into a click on a verdict. A queue that
/// drains and then refills is a genuinely new interruption and may raise
/// again.
///
/// An open rule editor suppresses all of it. Focus-stealing is disruptive
/// at the best of times, and yanking the tab out from under someone
/// half-way through a form loses what they had typed.
pub fn should_raise(pending_before: usize, editor_open: bool) -> bool {
    !editor_open && pending_before == 0
}

/// Brings the window forward so a prompt cannot be missed.
///
/// `gain_focus` is documented as a no-op on a minimized window, so the
/// un-minimize has to come first. `latest()` addresses the window this
/// single-window application actually owns rather than assuming an id.
fn raise_window() -> Task<Message> {
    iced::window::latest().and_then(|id| {
        Task::batch([
            iced::window::minimize(id, false),
            iced::window::gain_focus(id),
        ])
    })
}

/// How long the desktop has to bring the window forward when it is asked to.
const COMES_FORWARD: Duration = Duration::from_millis(300);

/// Puts a new window in the place of the one that is behind others or on
/// another workspace. What the app holds stays as it is. Many compositors do
/// not let a program raise its window, but every one shows a new one.
fn reopen_window() -> Task<Message> {
    use iced::window;
    window::latest().and_then(|old| {
        window::size(old).then(move |size| {
            // First, because the app ends with its last window.
            let (_, open) = window::open(crate::window(size));
            open.then(move |_| window::close(old))
        })
    })
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    #[default]
    Prompts,
    Rules,
    Live,
    Stats,
    /// Programs refused without a rule. Only with a daemon that keeps the
    /// list (see [`App::groups_prompts`]).
    Blocked,
    /// The switch for incoming connections, and what they can reach. Always
    /// there: with an older daemon it says that nobody knows.
    Incoming,
}

#[derive(Debug, Clone)]
pub enum DaemonState {
    Connecting,
    Connected,
    Failed(String),
}

#[derive(Debug, Clone)]
pub enum Message {
    TabSelected(Tab),
    Reconnect,
    HandshakeDone(Result<HandshakeData, String>),
    RulesLoaded(Result<Vec<proto::RuleInfo>, String>),
    DeleteRule(String),
    RuleDeleted(Result<(String, proto::DeleteRuleResponse), String>),
    StatusLoaded(Result<proto::StatusResponse, String>),
    StatusTick,
    /// Fast tick, alive only while prompts are pending.
    DeadlineTick,
    /// Slow tick, alive only while disconnected; drives the backoff retry.
    RetryTick,
    /// A gRPC subscription came (back) up. cfc-client reports this itself,
    /// so the badge no longer has to wait for the next event to recover.
    StreamConnected,
    LiveEvent(proto::ConnectionEvent),
    LiveStreamEnded(String),
    /// The prompt feed came (back) up. The end of a prompt may have been
    /// missed meanwhile; the daemon sends the ones still open again.
    PromptStreamConnected,
    PromptEvent(proto::PromptEvent),
    PromptStreamEnded(String),
    TogglePromptDetails(String),
    /// "Customize this rule before creating it": opens the rule editor
    /// seeded from the prompt while leaving its verdict pending.
    CustomizePromptRule(String),
    SubmitVerdict {
        prompt_id: String,
        action: proto::Action,
        scope: Option<proto::RuleScope>,
        duration: proto::Duration,
        /// See [`views::prompts::Verdict::inbound_from`].
        inbound_from: proto::InboundFrom,
        keep_quiet: bool,
    },
    VerdictSubmitted(Result<VerdictDone, VerdictFailure>),
    OpenEditor,
    EditExistingRule(String),
    CloseEditor,
    ToggleRuleEnabled(String),
    RulesFilterChanged(String),
    RulesSortBy(RuleSort),
    ResizeRuleColumn(Resize),
    LiveFilterChanged(String),
    LiveVerdictFilter(VerdictFilter),
    ToggleLivePause,
    /// Opens the rule editor pre-filled from an observed connection.
    MakeRuleFromEvent {
        exe: String,
        uid: Option<u32>,
        src_ip: String,
        dst_ip: String,
        dst_port: u32,
        protocol: i32,
        direction: i32,
    },
    CopyText(String),
    DismissLogEntry(usize),
    DismissAllLog,
    Key(KeyPress),
    /// The window took keyboard focus.
    WindowFocused,
    WindowUnfocused,
    /// Somebody started the app again. See [`one_app`].
    Requested(one_app::Request, one_app::Waiting),
    /// It had [`COMES_FORWARD`] to come forward for that.
    HasComeForward,
    TogglePaused,
    /// `(paused, resume_at_unix_ms)` as reported by the daemon.
    PausedSet(Result<(bool, i64), String>),
    EditorName(String),
    EditorAction(proto::Action),
    /// The duration, and its seconds when it is `Seconds`.
    EditorDuration(proto::Duration, u32),
    EditorExe(String),
    EditorDstHost(String),
    EditorDstNet(String),
    EditorSource(Source),
    /// An address or a network typed or picked, which is then who may connect.
    EditorSrcNet(String),
    EditorDstPort(String),
    EditorProtocol(Option<proto::Protocol>),
    SaveRule,
    /// The result of editor save number `.0` (see [`RuleEditor::saving`]).
    RuleSaved(u64, Result<String, String>),
    PromptRuleSaved(u64, Result<VerdictDone, VerdictFailure>),
    /// The result of an enable/disable toggle in the rule list.
    RuleToggled(Result<String, String>),
    BlockedLoaded(Result<Vec<proto::BlockedProgram>, String>),
    /// Allow or Block on a row of the blocked programs.
    DecideBlocked {
        id: String,
        action: proto::Action,
        /// Who may connect, for an entry about incoming connections.
        inbound_from: proto::InboundFrom,
    },
    /// The entry's id, and the lines that say what was stored.
    BlockedDecided(String, Result<Vec<String>, String>),
    /// Read what listens again.
    ReadInbound,
    InboundListed(Result<proto::ListInboundResponse, String>),
    OpenInboundSetup,
    CloseInboundSetup,
    /// Who may reach the listener with this id once the filtering is on.
    KeepInboundOpen(String, proto::InboundFrom),
    /// Stores a lasting rule for the listener with this id, which one that ends
    /// keeps open, or no longer.
    KeepInboundForGood(String),
    /// Accepts the loss with this id, or no longer.
    AcceptInboundLoss(String),
    SwitchInboundOn,
    /// Asks whether to switch off, or drops the question.
    AskSwitchInboundOff(bool),
    SwitchInboundOff,
    /// What became of switching on (`true`) or off.
    InboundSwitched(bool, Result<proto::SetInboundResponse, NotSwitched>),
    /// The icon found for the program at this path, if any.
    IconLoaded(String, Option<iced::widget::image::Handle>),
    /// Sent by the app name in the sidebar and by the page's Close button.
    TogglePreferences,
    PreferencesCategory(usize),
    ToggleSection(&'static str),
    Preference(Change),
    SetLanguage(Language),
    ToggleRaiseOnPrompt,
    SetAskWith(AskWith),
    DismissToast,
}

/// Raw key press forwarded from the subscription. The decision of what a
/// key means needs App state (newest prompt, editor open), so it is taken
/// in `update` rather than in the subscription closure.
#[derive(Debug, Clone)]
pub struct KeyPress {
    pub key: keyboard::Key,
    pub modifiers: keyboard::Modifiers,
    /// Produced by auto-repeat of a held key.
    pub repeat: bool,
}

/// `key` is what the key types without Shift. A French keyboard types its digits
/// with it, and those open the tabs.
fn or_digit(key: keyboard::Key, modified: keyboard::Key) -> keyboard::Key {
    match &modified {
        keyboard::Key::Character(c) if c.parse::<u8>().is_ok() => modified,
        _ => key,
    }
}

#[derive(Debug, Clone)]
pub struct HandshakeData {
    pub status: proto::StatusResponse,
    pub rules: Vec<proto::RuleInfo>,
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Reconnect delay after `attempt` consecutive failures: 3s, 4s, then 5s
/// forever. Bounded so a daemon restart is picked up promptly.
pub fn backoff_secs(attempt: u32) -> i64 {
    (3 + i64::from(attempt)).min(5)
}

impl App {
    pub fn new(startup: Startup) -> (Self, Task<Message>) {
        let app = Self {
            socket_path: cfc_client::socket_path_from_env(),
            config: startup.config,
            prefs_file: startup.prefs_file,
            official: startup.official,
            prefs_open: false,
            prefs_category: 0,
            prefs_expanded: HashSet::new(),
            theme_toast: false,
            tab: startup.tab,
            daemon: DaemonState::Connecting,
            rules: Vec::new(),
            live: VecDeque::with_capacity(LIVE_CAP),
            prompts: Vec::new(),
            key_target: None,
            pending_always: None,
            focus_count: 0,
            focused: false,
            status: None,
            log: StatusLog::default(),
            editor: None,
            rules_filter: String::new(),
            rules_sort: RuleSort::default(),
            rules_dragged: None,
            saves_sent: 0,
            pending_delete: None,
            pending_enable: None,
            live_filter: String::new(),
            live_verdict: VerdictFilter::All,
            live_frozen: None,
            live_new: 0,
            session: SessionStats::default(),
            blocked: None,
            buttons_armed_at_ms: 0,
            blocked_deciding: HashSet::new(),
            inbound_list: None,
            inbound_list_error: None,
            inbound_reading: false,
            inbound_setup: None,
            inbound_confirm_off: None,
            inbound_switching: false,
            icons: Icons::default(),
            status_failures: 0,
            status_ticks: 0,
            retry_attempts: 0,
            retry_at_ms: None,
            pause_shown_at_ms: 0,
            pause_pending: false,
            stream_trouble: false,
            read_only: None,
            tray_asks: asking::tray_asks,
            say_shown: if cfg!(test) {
                || None
            } else {
                asking::say_app_shows
            },
            shown: None,
            stayed_back: false,
            now_ms: now_ms(),
        };
        let socket = app.socket_path.clone();
        let requests = startup.requests.and_then(|open| open.try_clone().ok());
        let requests = requests.map(|open| Task::stream(one_app::requests(open)));
        let connect = Task::perform(handshake(socket), Message::HandshakeDone);
        (app, Task::batch(requests.into_iter().chain([connect])))
    }

    pub fn title(&self) -> String {
        "Colony Firewall Control".to_string()
    }

    /// Whether the user has the prompts in front of them here. Not when another
    /// window has the focus: nothing tells an app that it is covered or on
    /// another workspace.
    fn shows_prompts(&self) -> bool {
        self.focused
            && self.connected()
            && self.tab == Tab::Prompts
            && !self.prefs_open
            && !self.prompts.is_empty()
    }

    fn connected(&self) -> bool {
        matches!(self.daemon, DaemonState::Connected)
    }

    /// Whether the daemon asks one question per program, and has the answers
    /// and the list of blocked programs that came with it.
    fn groups_prompts(&self) -> bool {
        views::prompts::groups(self.status.as_ref())
    }

    /// What the sidebar counts beside the blocked programs; `None` with a
    /// daemon that keeps no such list.
    fn blocked_badge(&self) -> Option<u64> {
        let status = self.status.as_ref().filter(|s| s.groups_prompts)?;
        Some(cfc_client::incoming::blocked_programs(status))
    }

    fn set_status(&mut self, status: proto::StatusResponse) {
        self.status = Some(status);
        // The daemon may have been replaced by one that has no such list.
        if self.tab == Tab::Blocked && !self.groups_prompts() {
            self.tab = Tab::Rules;
        }
        // Nor such a switch.
        if self.inbound().is_none() && !self.inbound_switching {
            self.inbound_setup = None;
            self.inbound_confirm_off = None;
        }
    }

    /// What the daemon says about incoming connections; `None` with one that
    /// predates the question.
    fn inbound(&self) -> Option<&proto::InboundStatus> {
        self.status.as_ref()?.inbound.as_ref()
    }

    /// The tabs in the order of the sidebar, which the digits follow.
    fn tabs(&self) -> Vec<Tab> {
        let blocked = self.groups_prompts().then_some(Tab::Blocked);
        [Tab::Prompts, Tab::Rules, Tab::Live, Tab::Stats]
            .into_iter()
            .chain(blocked)
            .chain([Tab::Incoming])
            .collect()
    }

    /// Shows the list the daemon sent. It comes sorted by last refusal, which
    /// changes all the time: a row that moved under the cursor would turn a
    /// click on Allow into an Allow for another program. So the rows on
    /// screen keep their place and new ones go below them, in their section.
    /// When a row moves all the same, because one is gone, the last one
    /// included (see [`App::retire_cards`]), or because something above it
    /// came or takes another height, the buttons are disarmed as they are when
    /// the list first appears.
    fn show_blocked(&mut self, mut programs: Vec<proto::BlockedProgram>) {
        use views::blocked::{section, shape};
        let shown = self.blocked.take().unwrap_or_default();
        // A stable sort: the new ones stay in the daemon's order.
        programs.sort_by_key(|new| {
            let place = shown.iter().position(|old| old.id == new.id);
            (section(new), place.unwrap_or(usize::MAX))
        });
        let stays = |(old, new): (&proto::BlockedProgram, &proto::BlockedProgram)| {
            old.id == new.id && section(old) == section(new) && shape(old) == shape(new)
        };
        let moved = shown.len() > programs.len() || !shown.iter().zip(&programs).all(stays);
        if shown.is_empty() || moved {
            self.disarm_buttons();
        }
        if let Some(status) = &mut self.status {
            // How many of the others need the user is for the daemon to say.
            let outgoing = |p: &&proto::BlockedProgram| section(p) == Section::Outgoing;
            status.blocked_programs = programs.iter().filter(outgoing).count() as u64;
        }
        self.blocked = Some(programs);
    }

    /// Looks up the icons of the programs that just came on screen.
    fn load_icons(&mut self) -> Task<Message> {
        let cards = self.prompts.iter();
        let cards = cards.filter_map(|card| cfc_client::app_icon::vouched_exe(&card.event));
        let listed = self.blocked.iter().flatten();
        let listed = listed.filter_map(views::blocked::vouched_exe);
        let on_screen = cards.chain(listed).map(str::to_string).collect();
        Task::batch(self.icons.missing(&on_screen).into_iter().map(|exe| {
            Task::perform(icons::load(exe.clone(), self.icons.pixels), move |icon| {
                Message::IconLoaded(exe.clone(), icon)
            })
        }))
    }

    /// Pause takes the place of Reconnect, at the right end of the header,
    /// as soon as a handshake lands, and the place of Resume as soon as
    /// enforcement resumes. The second click of a double-click on Reconnect
    /// or Resume would otherwise switch enforcement off with no
    /// confirmation.
    fn pause_armed(&self) -> bool {
        self.now_ms >= self.pause_shown_at_ms.saturating_add(PROMPT_ARM_MS)
    }

    fn connect_task(&mut self) -> Task<Message> {
        self.daemon = DaemonState::Connecting;
        self.retry_at_ms = None;
        let socket = self.socket_path.clone();
        Task::perform(handshake(socket), Message::HandshakeDone)
    }

    /// Moves to `Failed` and arms the backoff retry.
    ///
    /// The log line carries cfc-client's reason (missing socket, group
    /// permissions, stale socket) rather than a fixed string, and stays
    /// byte-identical across retries so the ring coalesces it into one
    /// counted entry instead of scrolling everything else away.
    fn mark_failed(&mut self, detail: String) {
        let was_connected = self.connected();
        let line = format::unreachable_log_line(&detail);
        self.daemon = DaemonState::Failed(detail);
        self.status_failures = 0;
        self.stream_trouble = false;
        let delay = backoff_secs(self.retry_attempts);
        self.retry_attempts = self.retry_attempts.saturating_add(1);
        self.retry_at_ms = Some(self.now_ms + delay * 1000);
        self.log.warn(line, self.now_ms);
        if was_connected {
            info!("lost connection to daemon");
        }
    }

    /// Per-tick maintenance that does not touch the network: expire log
    /// entries, expire the armed delete, and retire prompts the daemon has
    /// already answered on its own without saying so.
    fn housekeeping(&mut self) {
        self.log.prune(self.now_ms);

        let now = self.now_ms;
        for pending in [&mut self.pending_delete, &mut self.pending_enable] {
            pending.take_if(|(_, armed_at)| now.saturating_sub(*armed_at) > CONFIRM_MS);
        }

        let connected = self.connected();
        let mut expired: Vec<proto::PromptEvent> = Vec::new();
        self.retire_cards(|p| {
            // A daemon that groups prompts says when one is over. Its timer
            // stops while the machine sleeps and this clock does not: after a
            // suspend the prompt is still open, and the program's other
            // connections still join it.
            let daemon_tells = connected && p.event.waiting_connections > 0;
            // An answer that reached the daemon stops its timer, and the
            // reply says how it ended. A prompt that is over was logged then.
            if p.answerable() && !daemon_tells && format::is_expired(p.event.deadline_unix_ms, now)
            {
                expired.push(p.event.clone());
                false
            } else {
                true
            }
        });
        self.retire_resolved();
        self.detach_orphaned_editor();
        for event in expired {
            self.log_expired(&event);
        }
        self.sync_key_target();
    }

    /// Says that nobody answered a prompt in time and what the daemon did.
    fn log_expired(&mut self, event: &proto::PromptEvent) {
        let by_itself = views::prompts::on_timeout(event, self.status.as_ref());
        self.log.warn(
            t_fmt(
                "log_prompt_expired",
                &[
                    ("prompt", &prompt_label(event)),
                    ("verdict", format::fallback_past(by_itself)),
                ],
            ),
            self.now_ms,
        );
    }

    /// The daemon said a prompt is over: answered here, by the tray or by
    /// `cfc prompts`, settled by a rule stored in the Blocked programs tab, or
    /// timed out. It does not say which.
    fn prompt_resolved(&mut self, prompt_id: &str) {
        self.now_ms = now_ms();
        let Some(card) = self
            .prompts
            .iter_mut()
            .find(|card| card.event.prompt_id == prompt_id)
        else {
            // Settled already by the reply to the answer given here.
            return;
        };
        card.resolved = true;
        // The reply to an answer on its way says how that one ended.
        if !card.submitting {
            let event = card.event.clone();
            if format::is_expired(event.deadline_unix_ms, self.now_ms) {
                self.log_expired(&event);
            } else {
                let line = t_fmt("log_prompt_over", &[("prompt", &prompt_label(&event))]);
                self.log.info(line, self.now_ms);
            }
        }
        self.retire_resolved();
        self.sync_key_target();
    }

    /// Drops the cards whose prompt is over, except one whose own answer is
    /// still on its way, and one the rule editor is open on: its details are
    /// what the user is writing the rule from.
    fn retire_resolved(&mut self) {
        let edited = self.editor.as_ref().and_then(|ed| ed.prompt_id.clone());
        self.retire_cards(|card| {
            !card.resolved || card.submitting || edited.as_ref() == Some(&card.event.prompt_id)
        });
    }

    /// Points the keyboard at the top card and disarms it for
    /// [`PROMPT_ARM_MS`] whenever that card changes.
    ///
    /// The top card is the oldest one, first on screen and first to expire,
    /// and a new arrival never displaces it. Re-arming on every change means
    /// a key press already on its way when the card above expired or was
    /// answered does not land on the card that just moved up.
    fn sync_key_target(&mut self) {
        let top = self.key_target_card().map(|card| &card.event.prompt_id);
        if self.key_target.as_ref().map(|(id, _)| id) != top {
            self.key_target = top.map(|id| (id.clone(), self.now_ms.saturating_add(PROMPT_ARM_MS)));
        }
    }

    /// The top card that still waits for an answer.
    fn key_target_card(&self) -> Option<&PromptCard> {
        self.prompts.iter().find(|card| card.answerable())
    }

    /// Keeps a customization whose prompt is gone (expired, answered
    /// elsewhere, stream dropped) open as a plain new rule.
    ///
    /// It used to be closed, which threw away the rule the user was
    /// building and any error banner explaining why a save failed. Save now
    /// stores the rule with `UpsertRule`, since there is no prompt left to
    /// answer.
    fn detach_orphaned_editor(&mut self) {
        let Some(editor) = self.editor.as_mut() else {
            return;
        };
        if editor
            .prompt_id
            .as_ref()
            .is_some_and(|id| !self.prompts.iter().any(|card| &card.event.prompt_id == id))
        {
            editor.prompt_id = None;
            self.log.warn(t("log_customized_prompt_gone"), self.now_ms);
        }
    }

    /// Drops the cards `keep` rejects, and disarms the ones left when there
    /// was any.
    ///
    /// A card's buttons are otherwise armed from its arrival, so the second
    /// click of a double-click on one card, or a click on a card that
    /// expired under the cursor, landed on the button of another program that
    /// just moved into the same spot. The cards below move up, and with the
    /// list scrolled to its end the cards above move down.
    fn retire_cards(&mut self, keep: impl FnMut(&PromptCard) -> bool) {
        let before = self.prompts.len();
        self.prompts.retain(keep);
        if self.prompts.len() != before {
            self.disarm_buttons();
        }
    }

    /// Disables, for [`PROMPT_ARM_MS`], every button that answers a prompt,
    /// decides a blocked program or switches the filtering of incoming
    /// connections: they moved, or are about to.
    pub fn disarm_buttons(&mut self) {
        // From now, not from the last tick, which can be two seconds old.
        self.now_ms = now_ms();
        let armed_at = self.now_ms.saturating_add(PROMPT_ARM_MS);
        for card in &mut self.prompts {
            card.armed_at_ms = card.armed_at_ms.max(armed_at);
        }
        self.buttons_armed_at_ms = self.buttons_armed_at_ms.max(armed_at);
    }

    /// The text of the banners above the tab's content and of the status log
    /// below it. A line more or less there moves the content, and so does what
    /// is said while incoming connections are not filtered.
    fn surroundings(&self) -> (Vec<String>, Option<String>, Option<String>, Option<i32>) {
        let failure = match &self.daemon {
            DaemonState::Failed(detail) => Some(detail.clone()),
            _ => None,
        };
        let log = self.log.iter().map(LogEntry::display).collect();
        let state = self.inbound().map(|inbound| inbound.state);
        (log, self.read_only.clone(), failure, state)
    }

    /// Settles the card a verdict was sent for: gone once the daemon has
    /// applied an answer or said the prompt is over, answerable again when
    /// nothing was applied. Returns whether it waits for an answer again.
    fn settle_card(&mut self, prompt_id: &str, applied: bool) -> bool {
        // The arming window below counts from now, not from the last tick.
        self.now_ms = now_ms();
        self.retire_cards(|card| card.event.prompt_id != prompt_id || !(applied || card.resolved));
        let card = self
            .prompts
            .iter_mut()
            .find(|card| card.event.prompt_id == prompt_id);
        let waits = card.is_some();
        if let Some(card) = card {
            card.submitting = false;
        }
        self.sync_key_target();
        waits
    }

    /// Saves the preferences after a change. A failure lands in the status
    /// log: the change still applies, it just will not survive a restart.
    fn save_preferences(&mut self) {
        let Some(path) = &self.prefs_file else {
            return;
        };
        if let Err(e) = self.config.save_to(path) {
            self.log.error(
                t_fmt("log_save_preferences_failed", &[("error", &e.to_string())]),
                self.now_ms,
            );
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        let paused = self.status.as_ref().map(|s| s.paused).unwrap_or(false);

        let target = self.key_target_card();
        let sidebar = views::sidebar::view(
            self.tab,
            self.prompts.iter().filter(|card| !card.resolved).count(),
            self.blocked_badge(),
            self.prefs_open,
            target.is_some_and(|card| views::prompts::is_inbound(&card.event)),
        );
        if self.prefs_open {
            let page = views::preferences::view(views::preferences::Args {
                config: &self.config,
                category: self.prefs_category,
                expanded: &self.prefs_expanded,
                status: self.status.as_ref(),
                official: self.official,
                socket: &self.socket_path,
            });
            let page: Element<'_, Message> = if self.theme_toast {
                let typo = colony_ui::Typography::current();
                stack![
                    page,
                    container(colony_ui::widgets::toast(
                        &typo,
                        t("theme_applied"),
                        Message::DismissToast
                    ))
                    .padding(16)
                    .align_bottom(Length::Fill),
                ]
                .into()
            } else {
                page
            };
            return row![sidebar, column![page, self.status_area()]].into();
        }
        let header = self.header_bar(paused);
        let body: Element<'_, Message> = match self.tab {
            Tab::Prompts => views::prompts::view(
                &self.prompts,
                &self.rules,
                self.status.as_ref(),
                &self.icons,
                self.now_ms,
            ),
            Tab::Rules => views::rules::view(views::rules::ListArgs {
                rules: &self.rules,
                filter: &self.rules_filter,
                editor: self.editor.as_ref(),
                prompt: self.editor.as_ref().and_then(|ed| {
                    let id = ed.prompt_id.as_ref()?;
                    self.prompts.iter().find(|c| c.event.prompt_id == *id)
                }),
                status: self.status.as_ref(),
                sort: self.rules_sort,
                widths: &self.config.rule_columns,
                pending_delete: self.pending_delete.as_ref(),
                pending_enable: self.pending_enable.as_ref(),
                now_ms: self.now_ms,
            }),
            Tab::Live => views::live::view(views::live::ListArgs {
                live: &self.live,
                frozen: self.live_frozen.as_deref(),
                filter: &self.live_filter,
                verdict: self.live_verdict,
                new_while_paused: self.live_new,
            }),
            Tab::Stats => views::stats::view(self.status.as_ref(), &self.session, self.now_ms),
            Tab::Blocked => views::blocked::view(views::blocked::ListArgs {
                programs: self.blocked.as_deref(),
                deciding: &self.blocked_deciding,
                armed: self.now_ms >= self.buttons_armed_at_ms,
                icons: &self.icons,
                inbound: self.inbound(),
            }),
            Tab::Incoming => views::incoming::view(&views::incoming::Args {
                connected: self.connected(),
                status: self.inbound(),
                paused,
                list: self.inbound_list.as_ref(),
                list_error: self.inbound_list_error.as_deref(),
                reading: self.inbound_reading,
                setup: self.inbound_setup.as_ref().filter(|_| self.connected()),
                confirm_off: self.inbound_confirm_off,
                armed: self.now_ms >= self.buttons_armed_at_ms,
                switching: self.inbound_switching,
                rules: &self.rules,
                now_ms: self.now_ms,
            }),
        };

        let body_card = container(body)
            .padding(12)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(theme::card);

        let main_panel = column![
            header,
            self.connection_hint(),
            self.read_only_hint(),
            container(body_card).padding([10, 12]).height(Length::Fill),
            self.status_area(),
        ];

        row![sidebar, main_panel].into()
    }

    /// Why the connection failed, directly under the "disconnected" badge.
    ///
    /// cfc-client knows exactly what went wrong and how to fix it; the badge
    /// alone leaves a first-run user staring at red with no hint that the
    /// answer is usually group membership. Its own full-width line so the
    /// (long) advice wraps instead of squeezing the header row.
    fn connection_hint(&self) -> Element<'_, Message> {
        let DaemonState::Failed(detail) = &self.daemon else {
            return Space::new().into();
        };
        let hint = format::connection_hint(detail, format::CONNECTION_HINT_MAX);
        if hint.is_empty() {
            return Space::new().into();
        }
        container(ui_text(hint).size(sz(11)))
            .padding([6, 16])
            .width(Length::Fill)
            .style(theme::banner_err)
            .into()
    }

    /// Why this app may not change the firewall, under the header for as
    /// long as it holds: a translated headline, then the daemon's own words,
    /// which name the program it judged and where changes are accepted from.
    fn read_only_hint(&self) -> Element<'_, Message> {
        let Some(reason) = &self.read_only else {
            return Space::new().into();
        };
        container(
            column![
                ui_text_bold(t("read_only_banner")).size(sz(11)),
                ui_text(reason.as_str()).size(sz(11)),
            ]
            .spacing(2),
        )
        .padding([6, 16])
        .width(Length::Fill)
        .style(theme::banner_warn)
        .into()
    }

    /// Keeps the daemon's reason when it refused a change because this app
    /// may only read. Other refusals (a dismissed polkit dialog, a rule the
    /// daemon rejects) say nothing about what this app may do.
    fn note_denial(&mut self, error: &str) {
        if error.starts_with(cfc_client::READ_ONLY_DENIAL) {
            self.read_only = Some(format::connection_hint(error, format::READ_ONLY_HINT_MAX));
        }
    }

    /// The status ring: newest first, each line individually dismissable.
    fn status_area(&self) -> Element<'_, Message> {
        if self.log.is_empty() {
            return Space::new().into();
        }

        let mut lines: Vec<Element<'_, Message>> = Vec::with_capacity(self.log.len() + 1);
        for (i, entry) in self.log.iter().enumerate() {
            lines.push(
                row![
                    ui_text(format!(
                        "{} {}",
                        entry.severity.glyph(),
                        format::format_local_clock_ms(entry.at_ms),
                    ))
                    .size(sz(11)),
                    // In a column of its own: a line may quote a path or an
                    // error, and what wraps must not read as another entry.
                    ui_text(entry.display())
                        .size(sz(11))
                        .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
                        .width(Length::Fill),
                    button(ui_text("×").size(sz(11)))
                        .padding([0, 6])
                        .on_press(Message::DismissLogEntry(i))
                        .style(theme::subtle_icon),
                ]
                .spacing(6)
                .align_y(iced::Alignment::Center)
                .into(),
            );
        }
        if self.log.len() > 1 {
            lines.push(
                row![
                    Space::new().width(Length::Fill),
                    button(ui_text(t("log_dismiss_all")).size(sz(10)))
                        .padding([0, 6])
                        .on_press(Message::DismissAllLog)
                        .style(theme::subtle_icon),
                ]
                .into(),
            );
        }

        container(column(lines).spacing(2))
            .padding([6, 12])
            .width(Length::Fill)
            .style(theme::footer_bar)
            .into()
    }

    fn header_bar(&self, paused: bool) -> Element<'_, Message> {
        let (badge_key, badge_style): (&str, fn(&iced::Theme) -> iced::widget::container::Style) =
            match &self.daemon {
                DaemonState::Connecting => ("badge_connecting", theme::badge_warn),
                DaemonState::Connected => {
                    if paused {
                        ("badge_paused", theme::badge_warn)
                    } else if self.stream_trouble {
                        ("badge_reconnecting", theme::badge_warn)
                    } else {
                        ("badge_connected", theme::badge_ok)
                    }
                }
                DaemonState::Failed(_) => ("badge_disconnected", theme::badge_err),
            };

        let badge = container(ui_text(format!("● {}", t(badge_key))).size(sz(11)))
            .padding([3, 10])
            .style(badge_style);

        // Enforcement can be off while the socket is perfectly healthy;
        // that deserves its own badge, not a green "connected".
        let enforcing_badge: Element<'_, Message> = match &self.status {
            Some(s) if self.connected() && !s.enforcing => {
                container(ui_text(format!("⚠ {}", t("badge_not_enforcing"))).size(sz(11)))
                    .padding([3, 10])
                    .style(theme::badge_err)
                    .into()
            }
            // Not for "off": the Arch and Fedora packages come without it.
            Some(s) if self.connected() && s.enforcement == "unavailable" => {
                container(ui_text(format!("⚠ {}", t("badge_no_kernel"))).size(sz(11)))
                    .padding([3, 10])
                    .style(theme::badge_warn)
                    .into()
            }
            _ => Space::new().into(),
        };

        let pause_btn: Element<'_, Message> = if self.connected() {
            if paused {
                button(ui_text(t("button_resume")).size(sz(12)))
                    .padding([4, 14])
                    .on_press_maybe((!self.pause_pending).then_some(Message::TogglePaused))
                    .style(iced::widget::button::primary)
                    .into()
            } else {
                button(ui_text(t("button_pause")).size(sz(12)))
                    .padding([4, 14])
                    .on_press_maybe(
                        (self.pause_armed() && !self.pause_pending)
                            .then_some(Message::TogglePaused),
                    )
                    .style(iced::widget::button::secondary)
                    .into()
            }
        } else {
            Space::new().into()
        };

        let reconnect: Element<'_, Message> = match &self.daemon {
            DaemonState::Failed(_) => {
                let label = match self
                    .retry_at_ms
                    .and_then(|at| format::remaining_secs(at, self.now_ms).filter(|s| *s > 0))
                {
                    Some(s) => t_fmt("button_reconnect_in", &[("secs", &s.to_string())]),
                    None => t("button_reconnect").to_string(),
                };
                button(ui_text(label).size(sz(12)))
                    .padding([4, 14])
                    .on_press(Message::Reconnect)
                    .style(iced::widget::button::primary)
                    .into()
            }
            _ => Space::new().into(),
        };

        let title_text = t(match self.tab {
            Tab::Prompts => "title_prompts",
            Tab::Rules => "tab_rules",
            Tab::Live => "title_live",
            Tab::Stats => "tab_stats",
            Tab::Blocked => "tab_blocked",
            Tab::Incoming => "tab_incoming",
        });

        let inner = row![
            // It wraps before it takes the room of Pause, which a long title
            // did in the largest text.
            ui_text(title_text).size(sz(18)).width(Length::Fill),
            enforcing_badge,
            badge,
            pause_btn,
            reconnect,
        ]
        .spacing(12)
        .align_y(iced::Alignment::Center)
        .padding([12, 16]);

        container(inner)
            .width(Length::Fill)
            .style(theme::header_bar)
            .into()
    }

    pub fn theme(&self) -> iced::Theme {
        theme::iced_theme()
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let mut subs = vec![
            keyboard::listen().filter_map(|event| match event {
                keyboard::Event::KeyPressed {
                    key,
                    modified_key,
                    modifiers,
                    repeat,
                    ..
                } => Some(Message::Key(KeyPress {
                    key: or_digit(key, modified_key),
                    modifiers,
                    repeat,
                })),
                _ => None,
            }),
            iced::event::listen_with(|event, _status, _window| match event {
                iced::Event::Window(iced::window::Event::Focused) => Some(Message::WindowFocused),
                iced::Event::Window(iced::window::Event::Unfocused) => {
                    Some(Message::WindowUnfocused)
                }
                _ => None,
            }),
            self.prompt_subscription(),
        ];
        if self.connected() {
            subs.push(streams::live_subscription(self.socket_path.clone()));
        }
        // Every move of the pointer, wherever it is, while an edge is held.
        if self.rules_dragged.is_some() {
            subs.push(iced::event::listen_with(|event, _status, _window| {
                Resize::while_held(&event).map(Message::ResizeRuleColumn)
            }));
        }
        Subscription::batch(subs)
    }

    /// What the cards need: the prompts, the state of the daemon and the clock.
    pub fn prompt_subscription(&self) -> Subscription<Message> {
        let mut subs = Vec::new();
        if self.connected() {
            subs.push(iced::time::every(Duration::from_secs(2)).map(|_| Message::StatusTick));
            // Countdown cadence, only while there is something to count down: a
            // prompt's deadline, or the second before the buttons of the
            // blocked programs, of the switch, or of a rule are armed.
            if !self.prompts.is_empty()
                || self.pending_enable.is_some()
                || matches!(self.tab, Tab::Blocked | Tab::Incoming)
            {
                subs.push(
                    iced::time::every(Duration::from_millis(DEADLINE_TICK_MS))
                        .map(|_| Message::DeadlineTick),
                );
            }
            subs.push(streams::prompts_subscription(self.socket_path.clone()));
        } else {
            // Drives the backoff retry from both Connecting and Failed.
            subs.push(iced::time::every(Duration::from_secs(1)).map(|_| Message::RetryTick));
        }

        Subscription::batch(subs)
    }
}

/// Short "curl -> example.com:443" used in text about a prompt, or
/// "192.168.1.20 -> syncthing:22000" when the connection comes in.
///
/// Nothing else there names the program, so a name with a space in it stays, in
/// quotes that it cannot close.
pub fn prompt_label(ev: &proto::PromptEvent) -> String {
    let proc = match ev.process.as_ref().filter(|p| !p.exe.is_empty()) {
        Some(p) => {
            let name = cfc_client::convert::process_display(p);
            let name = format::ellipsize(&name, views::prompts::NAME_MAX_CHARS);
            if name.contains(char::is_whitespace) {
                format!("\"{}\"", name.replace('"', "'"))
            } else {
                name
            }
        }
        None => t("prompt_this_program").to_string(),
    };
    if let Some(c) = ev
        .connection
        .as_ref()
        .filter(|_| views::prompts::is_inbound(ev))
    {
        return format!("{} -> {proc}:{}", c.src_ip, c.dst_port);
    }
    let dest = ev
        .connection
        .as_ref()
        .map(|c| {
            format!(
                "{}:{}",
                format::dest_key(&c.dst_host, &c.dst_ip),
                c.dst_port
            )
        })
        .unwrap_or_else(|| "?".into());
    format!("{proc} -> {dest}")
}

async fn handshake(path: PathBuf) -> Result<HandshakeData, String> {
    let mut client = Client::connect(&path).await.map_err(|e| e.to_string())?;
    let status = client.status().await.map_err(|e| e.to_string())?;
    let rules = client.list_rules().await.map_err(|e| e.to_string())?;
    Ok(HandshakeData { status, rules })
}

async fn fetch_status(path: PathBuf) -> Result<proto::StatusResponse, String> {
    let mut client = Client::connect(&path).await.map_err(|e| e.to_string())?;
    client.status().await.map_err(|e| e.to_string())
}

async fn delete_rule(
    path: PathBuf,
    id: String,
) -> Result<(String, proto::DeleteRuleResponse), String> {
    // Not for a password: the kernel closes the port of the rule first, which
    // can take longer than an ordinary call waits.
    let mut client = Client::connect_interactive(&path)
        .await
        .map_err(|e| e.to_string())?;
    let done = client.delete_rule(&id).await.map_err(|e| e.to_string())?;
    Ok((id, done))
}

/// Returns `(paused, resume_at_unix_ms)`. `duration_secs = 0` lets the
/// daemon apply its configured default and report the real deadline. The
/// daemon asks polkit first, so this may wait on a password dialog.
async fn set_paused(path: PathBuf, paused: bool) -> Result<(bool, i64), String> {
    let mut client = Client::connect_interactive(&path)
        .await
        .map_err(|e| e.to_string())?;
    let resp = client
        .set_paused(paused, 0)
        .await
        .map_err(|e| e.to_string())?;
    Ok((resp.paused, resp.resume_at_unix_ms))
}

async fn fetch_rules(path: PathBuf) -> Result<Vec<proto::RuleInfo>, String> {
    let mut client = Client::connect(&path).await.map_err(|e| e.to_string())?;
    client.list_rules().await.map_err(|e| e.to_string())
}

/// Saves `rule` and returns the log line describing what was stored, with
/// what the daemon has to say about it.
///
/// No executable validation here: the editor validates a path the user typed
/// or changed, and the enable toggle sends the stored path back unchanged,
/// which the daemon accepts as is. Checking it again refused to toggle a rule
/// whose target had since become an alias.
///
/// A rule that [`asks_for_admin`] waits on an administrator password: the
/// daemon asks polkit first.
async fn upsert_rule(path: PathBuf, rule: proto::RuleInfo) -> Result<String, String> {
    let line = saved_rule_line(&rule);
    let mut client = Client::connect_interactive(&path)
        .await
        .map_err(|e| e.to_string())?;
    let note = client
        .upsert_rule(rule)
        .await
        .map_err(|e| e.to_string())?
        .note;
    Ok(if note.is_empty() {
        line
    } else {
        format!("{line}. {note}")
    })
}

/// An enabled Allow that the daemon stores for `uid` only after polkit has
/// asked for an administrator: one that names no program, or an inbound one
/// about a program that is not the user's own. Mirrors the daemon's
/// `password_for`.
fn asks_for_admin(rule: &proto::RuleInfo, uid: u32) -> bool {
    rule.enabled
        && rule.action == proto::Action::Allow as i32
        && rule.scope.as_ref().is_none_or(|s| {
            let names_program = !s.exe_path.is_empty() || !s.exe_sha256.is_empty();
            let inbound = s.has_direction && s.direction == proto::Direction::Inbound as i32;
            let own = s.has_uid && s.uid == uid;
            !names_program || (inbound && !own)
        })
}

async fn fetch_blocked(path: PathBuf) -> Result<Vec<proto::BlockedProgram>, String> {
    let mut client = Client::connect(&path).await.map_err(|e| e.to_string())?;
    client
        .list_blocked_programs(true)
        .await
        .map_err(|e| e.to_string())
}

/// The daemon's reason, without the gRPC status around it.
fn reason(error: ClientError) -> String {
    match error {
        ClientError::Rpc(status) if !status.message().is_empty() => {
            cfc_client::convert::display_safe(status.message())
        }
        error => error.to_string(),
    }
}

/// [`reason`] for a call that a daemon before 0.12 does not have.
fn inbound_reason(error: ClientError) -> String {
    if error.is_unimplemented() {
        t("in_old_daemon").to_string()
    } else {
        reason(error)
    }
}

/// Reading what listens may take the daemon longer than an ordinary call
/// waits: it asks systemd about the SSH units, and looks for each program.
async fn list_inbound(path: PathBuf) -> Result<proto::ListInboundResponse, String> {
    let mut client = Client::connect_interactive(&path)
        .await
        .map_err(|e| e.to_string())?;
    client.list_inbound().await.map_err(inbound_reason)
}

/// Switches the filtering on or off. The daemon asks polkit first, so this may
/// wait on a password dialog.
async fn set_inbound(
    path: PathBuf,
    request: proto::SetInboundRequest,
) -> Result<proto::SetInboundResponse, NotSwitched> {
    let mut client = Client::connect_interactive(&path)
        .await
        .map_err(|e| NotSwitched::Failed(e.to_string()))?;
    let done = client.set_inbound(request).await;
    done.map_err(|error| match error.off_until_boot() {
        Some(why) => NotSwitched::OffUntilBoot(why),
        None => NotSwitched::Failed(inbound_reason(error)),
    })
}

/// Why the switch for incoming connections is not as it was asked to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotSwitched {
    Failed(String),
    /// It is off, and the next boot may switch it on again.
    OffUntilBoot(String),
}

/// What to say once the rule about a blocked program is stored.
#[derive(Debug, Default)]
struct OnceDecided {
    saved: String,
    /// Below what the daemon has to say about the rule.
    after: Vec<String>,
}

/// Stores a lasting rule for one blocked program and returns the lines that
/// say so.
async fn decide_blocked(
    path: PathBuf,
    id: String,
    action: proto::Action,
    inbound_from: proto::InboundFrom,
    said: OnceDecided,
) -> Result<Vec<String>, String> {
    // Reading the program's file and writing the rule may each take the
    // daemon 10 s, longer than an ordinary call waits, and a service that
    // other machines may reach needs an administrator's password.
    let mut client = Client::connect_interactive(&path)
        .await
        .map_err(|e| e.to_string())?;
    let done = client
        .decide_blocked_program(proto::DecideBlockedProgramRequest {
            id,
            action: action as i32,
            duration: proto::Duration::Always as i32,
            duration_seconds: 0,
            inbound_from: inbound_from as i32,
        })
        .await
        .map_err(reason)?;
    let mut lines = vec![said.saved];
    lines.extend(Some(done.note).filter(|note| !note.is_empty()));
    lines.extend(said.after);
    Ok(lines)
}

async fn submit_verdict(
    path: PathBuf,
    request: proto::VerdictRequest,
    require_confirmed_rule: bool,
) -> Result<VerdictDone, VerdictFailure> {
    let prompt_id = request.prompt_id.clone();
    let wanted_rule = request.persist_scope.is_some()
        || request.inbound_from != proto::InboundFrom::Unspecified as i32;
    let allowed = request.action == proto::Action::Allow as i32;
    let fail = |applied: bool, message: String| VerdictFailure {
        prompt_id: prompt_id.clone(),
        applied,
        message,
    };
    // The daemon stores the rule before it replies. That may take it 10 s,
    // or an administrator password: for a customized rule that allows every
    // program, or a port that another machine may reach.
    let connected = if wanted_rule {
        Client::connect_interactive(&path).await
    } else {
        Client::connect(&path).await
    };
    let mut client = connected.map_err(|e| fail(false, e.to_string()))?;
    let outcome = client
        .answer_prompt(request)
        .await
        .map_err(|e| fail(false, reason(e)))?;
    // A verdict that applied but saved no rule is not a success to report
    // quietly: the user asked for a lasting answer, did not get one, and will
    // be prompted again by the next connection from the same program.
    if outcome.accepted && wanted_rule && outcome.rule_persisted == Some(false) {
        return Err(fail(
            true,
            outcome
                .persist_error
                .unwrap_or_else(|| t("error_no_lasting_rule").to_string()),
        ));
    }
    if outcome.accepted && require_confirmed_rule && outcome.rule_persisted != Some(true) {
        return Err(fail(true, t("error_rule_unconfirmed").into()));
    }
    Ok(VerdictDone {
        prompt_id,
        accepted: outcome.accepted,
        wanted_rule,
        allowed,
        note: outcome.persist_note,
    })
}
