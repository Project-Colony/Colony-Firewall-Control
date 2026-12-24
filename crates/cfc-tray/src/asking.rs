//! Who asks the open prompts: the prompt window or the notifications.
//!
//! No process, bus or clock here. [`crate::asker`] carries out what this
//! returns, and tells it what happened.
//!
//! No prompt is lost: each one has a bubble, or a live window named it less
//! than [`TAKE`] ago, or it is about to get a bubble, or another window where
//! notifications cannot ask. That covers a window that never starts, is slow,
//! hangs, crashes, misses a prompt or leaves just as one arrives. None is asked
//! twice either: bubbles need the window's process to be gone, and a window
//! starts only while no prompt has a bubble.

use cfc_client::proto::{PromptEvent, PromptState};
use std::time::{Duration, Instant};

/// How long the window may go without naming an open prompt.
pub const TAKE: Duration = Duration::from_secs(3);

/// How long the window may stay with no prompt open and without a word. It
/// leaves by itself after 30 s; one that hangs keeps its last card on the
/// screen, above everything.
const IDLE: Duration = Duration::from_secs(40);

/// How often [`Asking::tick`] looks.
pub const TICK: Duration = Duration::from_millis(500);

/// Windows in a row that ended with a prompt open and never showed it, after
/// which none is started for [`REST`].
const FAILURES: u32 = 3;

/// A screen that is off or unplugged can make every window fail, and comes back.
const REST: Duration = Duration::from_secs(60);

/// How the window's process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// By itself, or because the tray closed its input.
    Left,
    /// This desktop cannot show it, or it could not be started.
    Cannot,
    Failed,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Do {
    /// Start the window. It learns the prompts from the daemon.
    Start,
    /// Close its input: it leaves.
    Close,
    Kill,
    /// Show this prompt as a notification.
    Bubble(Box<PromptEvent>),
}

struct Open {
    /// As last sent, for a bubble that takes over.
    event: PromptEvent,
    /// When it was last known to be asked.
    asked: Instant,
}

pub struct Asking {
    /// This desktop may be able to show a window.
    possible: bool,
    failures: u32,
    /// Too many failed: none is started before this.
    rests_until: Option<Instant>,
    /// Its process is alive.
    window: bool,
    killed: bool,
    /// It was told to leave.
    closing: bool,
    /// Whether a notification can be answered: a server runs and draws
    /// buttons. The main loop keeps it up to date.
    pub bubbles_work: bool,
    /// The notifications ask, until no prompt is open.
    bubbles: bool,
    open: Vec<Open>,
    ticked: Option<Instant>,
    /// The first tick with no prompt open since the window last had one or said
    /// something.
    idle: Option<Instant>,
}

impl Asking {
    pub fn new(possible: bool) -> Self {
        Self {
            possible,
            failures: 0,
            rests_until: None,
            window: false,
            killed: false,
            closing: false,
            bubbles_work: true,
            bubbles: false,
            open: Vec::new(),
            ticked: None,
            idle: None,
        }
    }

    /// Whether a window is worth starting.
    pub fn usable(&self, now: Instant) -> bool {
        self.possible && self.rests_until.is_none_or(|until| now >= until)
    }

    /// Whether [`Self::tick`] has something to look at.
    pub fn watches(&self) -> bool {
        self.window && !self.killed
    }

    /// A prompt that is open, new or sent again with other numbers.
    pub fn opened(&mut self, event: &PromptEvent, now: Instant) -> Vec<Do> {
        self.idle = None;
        let known = self
            .open
            .iter_mut()
            .find(|open| open.event.prompt_id == event.prompt_id);
        if let Some(open) = known {
            open.event = event.clone();
            return self.bubble(event).into_iter().collect();
        }
        self.open.push(Open {
            event: event.clone(),
            asked: now,
        });
        if self.bubbles || self.window {
            self.bubble(event).into_iter().collect()
        } else {
            self.ask(now)
        }
    }

    pub fn over(&mut self, prompt_id: &str) {
        self.open.retain(|open| open.event.prompt_id != prompt_id);
        self.bubbles &= !self.open.is_empty();
    }

    /// The window named these prompts.
    pub fn held(&mut self, ids: &[String], now: Instant) {
        self.idle = None;
        for open in &mut self.open {
            if ids.contains(&open.event.prompt_id) {
                open.asked = now;
                self.failures = 0;
            }
        }
    }

    pub fn tick(&mut self, now: Instant) -> Vec<Do> {
        // After a stall of ours the window's lines may still be unread.
        let on_time = |last: Instant| now.duration_since(last) < 2 * TICK;
        let on_time = self.ticked.replace(now).is_some_and(on_time);
        if !on_time || !self.watches() {
            return Vec::new();
        }
        let since = |at: Instant| now.duration_since(at);
        let late = if self.open.is_empty() {
            let stay = if self.closing { TAKE } else { IDLE };
            since(*self.idle.get_or_insert(now)) > stay
        } else {
            self.open.iter().any(|open| since(open.asked) > TAKE)
        };
        self.killed = late;
        late.then_some(Do::Kill).into_iter().collect()
    }

    /// The window's process is gone. The only place where the notifications
    /// take over, so they never ask beside a window.
    pub fn ended(&mut self, end: End, now: Instant) -> Vec<Do> {
        self.window = false;
        self.closing = false;
        self.idle = None;
        let failed = std::mem::take(&mut self.killed) || end == End::Failed;
        if failed || !self.open.is_empty() {
            self.failures += 1;
        }
        if self.failures >= FAILURES {
            self.failures = 0;
            self.rests_until = Some(now + REST);
        }
        self.possible &= end != End::Cannot;
        if self.open.is_empty() {
            Vec::new()
        } else if failed && self.bubbles_work {
            self.bubble_all()
        } else {
            // It left just as a prompt arrived, or nothing else can ask.
            self.ask(now)
        }
    }

    /// The connection to the daemon is lost: it sends what is still open
    /// again, and a fresh window asks for it sooner than this one would.
    pub fn disconnected(&mut self) -> Vec<Do> {
        self.open.clear();
        self.bubbles = false;
        self.closing = self.window;
        self.window.then_some(Do::Close).into_iter().collect()
    }

    fn ask(&mut self, now: Instant) -> Vec<Do> {
        if self.usable(now) {
            self.window = true;
            for open in &mut self.open {
                // Each window has all of [`TAKE`], whatever the last one took.
                open.asked = now;
            }
            vec![Do::Start]
        } else {
            self.bubble_all()
        }
    }

    fn bubble(&self, event: &PromptEvent) -> Option<Do> {
        self.bubbles.then(|| Do::Bubble(Box::new(event.clone())))
    }

    fn bubble_all(&mut self) -> Vec<Do> {
        self.bubbles = true;
        let events = self.open.iter().map(|open| &open.event);
        events
            .map(|event| {
                // The notifications never heard of it, and to them an update
                // is about a bubble the user closed.
                Do::Bubble(Box::new(PromptEvent {
                    state: PromptState::Open as i32,
                    ..event.clone()
                }))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    fn prompt(id: &str) -> PromptEvent {
        PromptEvent {
            prompt_id: id.into(),
            waiting_connections: 1,
            ..Default::default()
        }
    }

    fn bubble(id: &str) -> Do {
        Do::Bubble(Box::new(prompt(id)))
    }

    #[test]
    fn a_window_that_fails_three_times_rests_and_one_that_cannot_is_the_last() {
        let now = Instant::now();
        let mut asking = Asking::new(true);
        assert_eq!(asking.opened(&prompt("1"), now), [Do::Start]);
        assert_eq!(asking.ended(End::Cannot, now), [bubble("1")]);
        asking.over("1");
        assert!(!asking.usable(now + 1_000 * REST));
        assert_eq!(asking.opened(&prompt("2"), now), [bubble("2")]);

        let mut asking = Asking::new(true);
        let screen_is_back = now + REST;
        for now in [now, screen_is_back] {
            for id in ["1", "2", "3"] {
                assert_eq!(asking.opened(&prompt(id), now), [Do::Start]);
                assert_eq!(asking.ended(End::Failed, now), [bubble(id)]);
                asking.over(id);
            }
            let resting = now + REST - TICK;
            assert_eq!(asking.opened(&prompt("4"), resting), [bubble("4")]);
            asking.over("4");
        }

        // One that works in between starts the count again.
        let mut asking = Asking::new(true);
        for id in ["1", "2", "3", "4"] {
            assert_eq!(asking.opened(&prompt(id), now), [Do::Start]);
            if id == "2" {
                asking.held(&[id.into()], now);
            }
            asking.ended(End::Failed, now);
            asking.over(id);
        }
        assert!(!asking.usable(now), "2, 3 and 4 failed");
    }

    /// No notification server runs, or it draws no buttons.
    #[test]
    fn where_notifications_cannot_ask_another_window_does() {
        let now = Instant::now();
        let mut asking = Asking::new(true);
        asking.bubbles_work = false;
        assert_eq!(asking.opened(&prompt("1"), now), [Do::Start]);
        // One that worked until the screen it was on was unplugged.
        asking.held(&["1".into()], now);
        assert_eq!(asking.ended(End::Failed, now), [Do::Start]);
        assert_eq!(asking.ended(End::Failed, now), [Do::Start]);
        assert!(asking.usable(now));
        assert_eq!(asking.opened(&prompt("2"), now), []);
        // The third in a row: the main loop stops asking (see `app::run`).
        asking.ended(End::Failed, now);
        assert!(!asking.usable(now));
    }

    /// The time the first one took was counted against the second, which was
    /// killed half a second after it started, and so was the next.
    #[test]
    fn a_window_in_place_of_one_that_hung_has_as_long_to_appear() {
        let start = Instant::now();
        let after = |ms| start + Duration::from_millis(ms);
        let mut asking = Asking::new(true);
        asking.bubbles_work = false;
        asking.opened(&prompt("1"), start);
        let mut ticks = (0..).step_by(500);
        let killed = ticks.find(|ms| asking.tick(after(*ms)) == [Do::Kill]);
        assert_eq!(killed, Some(3_500));
        assert_eq!(asking.ended(End::Failed, after(3_600)), [Do::Start]);
        for ms in (4_000..=6_500).step_by(500) {
            assert_eq!(asking.tick(after(ms)), [], "{ms}");
        }
        asking.held(&["1".into()], after(6_600));
        assert_eq!(asking.tick(after(7_000)), []);
    }

    /// Its last prompt was answered in the app, or the daemon restarted.
    #[test]
    fn a_window_that_hangs_with_nothing_to_ask_is_ended_too() {
        let start = Instant::now();
        let after = |ms| start + Duration::from_millis(ms);
        // Returns when the window is killed, looked at every half second.
        let killed = |asking: &mut Asking, from: u64| {
            let ticks = (from..from + 60_000).step_by(500);
            let mut kills = ticks.filter(|ms| !asking.tick(after(*ms)).is_empty());
            let first = kills.next().map(|ms| ms - from);
            assert_eq!(kills.next(), None, "once");
            first
        };
        let up = || {
            let mut asking = Asking::new(true);
            asking.opened(&prompt("1"), start);
            asking.held(&["1".into()], start);
            asking
        };
        let mut asking = up();
        assert_eq!(asking.disconnected(), [Do::Close]);
        assert_eq!(killed(&mut asking, 0), Some(4_000));
        assert_eq!(asking.ended(End::Failed, after(4_000)), []);

        let mut asking = up();
        asking.over("1");
        for ms in (0..30_000).step_by(500) {
            assert_eq!(asking.tick(after(ms)), []);
        }
        // It still says how an answer went, or a prompt came and went.
        asking.held(&[], after(30_000));
        assert_eq!(killed(&mut asking, 30_000), Some(40_500));

        let mut asking = up();
        asking.over("1");
        asking.tick(after(0));
        let left = asking.ended(End::Left, after(0));
        assert_eq!(left, [], "it left by itself");
        assert_eq!(killed(&mut asking, 500), None);
    }

    /// A binary that leaves at once, prompt or not, must not be started
    /// without end.
    #[test]
    fn a_window_that_keeps_leaving_is_given_up() {
        let mut asking = Asking::new(true);
        let now = Instant::now();
        let mut todo = asking.opened(&prompt("1"), now);
        let mut starts = 0;
        while todo == [Do::Start] {
            starts += 1;
            assert!(starts < 10);
            todo = asking.ended(End::Left, now);
        }
        assert_eq!((starts, todo), (3, vec![bubble("1")]));
    }

    #[test]
    fn a_bubble_that_takes_over_shows_the_latest_numbers() {
        let mut asking = Asking::new(true);
        let now = Instant::now();
        asking.opened(&prompt("1"), now);
        let crowded = PromptEvent {
            state: PromptState::Updated as i32,
            waiting_connections: 50,
            ..prompt("1")
        };
        assert_eq!(asking.opened(&crowded, now), []);
        let taken_over = PromptEvent {
            state: PromptState::Open as i32,
            ..crowded.clone()
        };
        assert_eq!(
            asking.ended(End::Failed, now),
            [Do::Bubble(Box::new(taken_over))]
        );
        // From then on the bubble follows the daemon.
        assert_eq!(
            asking.opened(&crowded, now),
            [Do::Bubble(Box::new(crowded))]
        );
    }

    /// The main loop can stall for seconds on a slow daemon.
    #[test]
    fn a_tray_that_stalled_reads_the_news_before_it_judges() {
        let start = Instant::now();
        let after = |ms| start + Duration::from_millis(ms);
        let mut asking = Asking::new(true);
        asking.opened(&prompt("1"), start);
        for ms in [500, 1_000, 1_500] {
            assert_eq!(asking.tick(after(ms)), []);
        }
        asking.held(&["1".into()], after(1_500));
        assert_eq!(asking.tick(after(9_000)), [], "nothing was read since");
        asking.held(&["1".into()], after(9_100));
        for ms in (9_500..=12_000).step_by(500) {
            assert_eq!(asking.tick(after(ms)), [], "{ms}");
        }
        assert_eq!(asking.tick(after(12_500)), [Do::Kill]);
        assert_eq!(asking.tick(after(13_000)), [], "once");
    }

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    /// A window that starts slowly, hangs, crashes, misses prompts or leaves
    /// at any moment.
    struct Window {
        started: u64,
        up_at: u64,
        hung: bool,
        blind: bool,
        closing: bool,
        busy_at: u64,
        end: Option<End>,
    }

    /// One tray, its window and its notifications, in steps of 50 ms.
    struct World {
        rng: Rng,
        /// 0: the window is sound; 2: this desktop may not show it either.
        faulty: u64,
        /// Notifications can be answered here.
        server: bool,
        start: Instant,
        asking: Asking,
        window: Option<Window>,
        /// The open prompts, and when each was last asked by a window.
        open: HashMap<String, u64>,
        bubbles: HashSet<String>,
        starts: u32,
        bubbled: u32,
    }

    impl World {
        fn at(&self, ms: u64) -> Instant {
            self.start + Duration::from_millis(ms)
        }

        /// The connection to the daemon drops.
        fn disconnect(&mut self, ms: u64) {
            self.open.clear();
            self.bubbles.clear();
            let todo = self.asking.disconnected();
            self.carry_out(todo, ms);
        }

        /// Carried out at once, as the main loop does.
        fn carry_out(&mut self, todo: Vec<Do>, ms: u64) {
            for act in todo {
                match act {
                    Do::Start => {
                        assert!(self.window.is_none(), "two windows");
                        assert!(self.bubbles.is_empty(), "a window beside bubbles");
                        self.starts += 1;
                        let slow = self.faulty > 0 && self.rng.below(5) == 0;
                        let up_in = self.rng.below(if slow { 5_000 } else { 100 });
                        let cannot = self.faulty == 2 && self.rng.below(6) == 0;
                        self.window = Some(Window {
                            started: ms,
                            up_at: ms + up_in,
                            hung: false,
                            blind: false,
                            closing: false,
                            busy_at: ms,
                            end: cannot.then_some(End::Cannot),
                        });
                    }
                    Do::Close => {
                        if let Some(window) = &mut self.window {
                            window.closing = true;
                        }
                    }
                    Do::Kill => {
                        let window = self.window.as_mut().unwrap();
                        // It says what it holds every second.
                        let sound = window.up_at < window.started + 2_000
                            && !(window.hung || window.blind || window.closing);
                        assert!(!sound, "nothing was wrong with it");
                        window.end = Some(End::Failed);
                    }
                    Do::Bubble(event) => {
                        assert!(self.window.is_none(), "a bubble beside the window");
                        let last_resort = !self.asking.usable(self.at(ms));
                        assert!(self.server || last_resort, "nobody can answer it");
                        assert!(self.open.contains_key(&event.prompt_id), "it is over");
                        assert!(self.bubbles.insert(event.prompt_id), "asked twice");
                        self.bubbled += 1;
                    }
                }
            }
        }

        fn run_window(&mut self, ms: u64) {
            let now = self.at(ms);
            let Some(window) = &mut self.window else {
                return;
            };
            if self.faulty > 0 {
                window.hung |= self.rng.below(400) == 0;
                window.blind |= self.rng.below(400) == 0;
                if self.rng.below(400) == 0 {
                    window.end = Some(End::Failed);
                }
            }
            if window.hung || ms < window.up_at || window.end.is_some() {
                return;
            }
            let held: Vec<String> = match window.blind {
                true => Vec::new(),
                false => self.open.keys().cloned().collect(),
            };
            if !held.is_empty() {
                window.busy_at = ms;
            }
            if window.closing || ms - window.busy_at > 5_000 {
                window.end = Some(End::Left);
            }
            for id in &held {
                self.open.insert(id.clone(), ms);
            }
            if ms.is_multiple_of(1_000) || self.rng.below(4) == 0 {
                self.asking.held(&held, now);
            }
        }
    }

    #[test]
    fn whatever_the_window_does_each_prompt_is_asked_once() {
        let (mut starts, mut bubbled, mut longest) = (0, 0, 0);
        for seed in 1..=1_000u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let server = rng.below(4) > 0;
            let mut asking = Asking::new(true);
            asking.bubbles_work = server;
            let mut world = World {
                faulty: rng.below(3),
                server,
                rng,
                start: Instant::now(),
                asking,
                window: None,
                open: HashMap::new(),
                bubbles: HashSet::new(),
                starts: 0,
                bubbled: 0,
            };
            let mut next = 0;
            for ms in (0..180_000u64).step_by(50) {
                let now = world.at(ms);
                let asks = server || world.asking.usable(now);
                if !asks {
                    // The main loop leaves the prompts to the app meanwhile.
                    world.disconnect(ms);
                }
                if asks && world.rng.below(60) == 0 && world.open.len() < 6 {
                    next += 1;
                    let id = next.to_string();
                    world.open.insert(id.clone(), ms);
                    let todo = world.asking.opened(&prompt(&id), now);
                    world.carry_out(todo, ms);
                }
                if world.rng.below(120) == 0 {
                    if let Some(id) = world.open.keys().next().cloned() {
                        world.open.remove(&id);
                        world.bubbles.remove(&id);
                        world.asking.over(&id);
                    }
                }
                if world.rng.below(1_500) == 0 {
                    world.disconnect(ms);
                }
                world.run_window(ms);
                if ms.is_multiple_of(500) && world.asking.watches() {
                    let todo = world.asking.tick(now);
                    world.carry_out(todo, ms);
                }
                // Reaped a little later.
                let end = world.window.as_ref().and_then(|w| w.end);
                if let Some(end) = end.filter(|_| world.rng.below(3) == 0) {
                    world.window = None;
                    let todo = world.asking.ended(end, now);
                    world.carry_out(todo, ms);
                }
                // Without notifications, until the third window that fails.
                let limit = if server { 6_000 } else { 18_000 };
                for (id, asked) in &world.open {
                    if !world.bubbles.contains(id) {
                        longest = longest.max(ms - asked);
                        assert!(ms - asked <= limit, "{id} is lost, seed {seed}");
                    }
                }
            }
            starts += world.starts;
            bubbled += world.bubbled;
        }
        assert!(starts > 1_000 && bubbled > 1_000, "{starts} {bubbled}");
        println!("{starts} windows, {bubbled} bubbles, at most {longest} ms unasked");
    }
}
