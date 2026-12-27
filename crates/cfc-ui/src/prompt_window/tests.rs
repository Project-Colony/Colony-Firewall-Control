//! The prompt window without a display: drawn in memory, clicked with made-up
//! events, and once against a daemon behind a socket of its own.

use super::*;
use crate::app::{HandshakeData, Message as ForApp, VerdictDone, VerdictFailure};
use crate::i18n::t;
use cfc_client::proto;
use iced::{mouse, Point};
use std::sync::{Arc, Mutex};

/// What the tray would read.
#[derive(Clone, Default)]
struct Pipe(Arc<Mutex<Vec<u8>>>);

impl Pipe {
    fn lines(&self) -> Vec<String> {
        let bytes = std::mem::take(&mut *self.0.lock().unwrap());
        let text = String::from_utf8(bytes).unwrap();
        text.lines().map(str::to_string).collect()
    }
}

impl Write for Pipe {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn status() -> proto::StatusResponse {
    proto::StatusResponse {
        groups_prompts: true,
        quiet_seconds: 600,
        prompt_timeout_secs: 60,
        ..Default::default()
    }
}

fn prompt(id: &str) -> proto::PromptEvent {
    proto::PromptEvent {
        prompt_id: id.into(),
        connection: Some(proto::ConnectionInfo {
            dst_ip: "192.0.2.1".into(),
            dst_port: 443,
            dst_host: "example.com".into(),
            ..Default::default()
        }),
        process: Some(proto::ProcessInfo {
            exe: "/usr/bin/curl".into(),
            ..Default::default()
        }),
        deadline_unix_ms: chrono::Utc::now().timestamp_millis() + 60_000,
        waiting_connections: 1,
        process_count: 1,
        ..Default::default()
    }
}

/// The same program here, called by another machine.
fn incoming(id: &str) -> proto::PromptEvent {
    proto::PromptEvent {
        connection: Some(proto::ConnectionInfo {
            direction: proto::Direction::Inbound as i32,
            src_ip: "192.168.1.20".into(),
            dst_port: 22_000,
            peer_is_local: true,
            ..Default::default()
        }),
        ..prompt(id)
    }
}

/// A window with these prompts, connected and drawn once.
fn window(prompts: &[&str]) -> (PromptWindow, Pipe) {
    let pipe = Pipe::default();
    let (mut window, _) = PromptWindow::new(Startup::default(), Box::new(pipe.clone()));
    let handshake = HandshakeData {
        status: status(),
        rules: Vec::new(),
    };
    tell(&mut window, ForApp::HandshakeDone(Ok(handshake)));
    for id in prompts {
        tell(&mut window, ForApp::PromptEvent(prompt(id)));
    }
    if !prompts.is_empty() {
        window.drawn();
    }
    (window, pipe)
}

fn tell(window: &mut PromptWindow, message: ForApp) {
    let _ = window.update(Message::App(message));
}

fn over(window: &mut PromptWindow, id: &str) {
    let ended = proto::PromptEvent {
        state: proto::PromptState::Resolved as i32,
        ..prompt(id)
    };
    tell(window, ForApp::PromptEvent(ended));
}

/// As the app's clock does on its next tick, `secs` later.
fn pass(window: &mut PromptWindow, secs: i64) {
    window.app.now_ms += secs * 1_000;
}

#[derive(Clone, Copy)]
enum Side {
    Allow,
    Block,
    NotNow,
}

/// A place on one of the buttons, from the bottom left corner of the card.
fn button(side: Side) -> Point {
    let (x, up) = match side {
        Side::Allow => (100.0, 62.0),
        Side::Block => (300.0, 62.0),
        // Its upper edge, close to Allow.
        Side::NotNow => (40.0, 34.0),
    };
    let scale = colony_ui::font_scale();
    Point::new(x * scale, -up * scale)
}

fn at(point: Point, event: mouse::Event) -> (Event, Cursor) {
    (Event::Mouse(event), Cursor::Available(point))
}

fn press(painter: &mut Painter, window: &PromptWindow, side: Side) -> Vec<Message> {
    let size = painter.size(window).unwrap();
    let event = mouse::Event::ButtonPressed(mouse::Button::Left);
    let events = vec![at(button(side), event)];
    painter.handle(window, size, events).0
}

fn release(painter: &mut Painter, window: &PromptWindow, side: Side) -> Vec<Message> {
    let size = painter.size(window).unwrap();
    let event = mouse::Event::ButtonReleased(mouse::Button::Left);
    let events = vec![at(button(side), event)];
    painter.handle(window, size, events).0
}

/// Whoever clicks twice in the same place must not have moved the mouse to
/// mean the same button: the pointer is told nothing when the card changes.
#[test]
fn a_pointer_at_rest_is_on_the_same_button_of_a_card_of_another_height() {
    let mut painter = painter();
    let tall = |id: &str| proto::PromptEvent {
        binds_to_hash: true,
        ..prompt(id)
    };
    for (first, next) in [(prompt("1"), tall("2")), (tall("1"), prompt("2"))] {
        for side in [Side::Allow, Side::Block, Side::NotNow] {
            let (mut window, _) = window(&[]);
            tell(&mut window, ForApp::PromptEvent(first.clone()));
            tell(&mut window, ForApp::PromptEvent(next.clone()));
            window.drawn();
            pass(&mut window, 2);
            let before = painter.size(&window).unwrap();
            let one = click(&mut painter, &window, side);
            over(&mut window, "1");
            assert_ne!(before, painter.size(&window).unwrap());
            pass(&mut window, 2);
            let other = click(&mut painter, &window, side);
            let [(_, one), (_, other)] = [one, other].map(|sent| meant(&sent));
            assert_eq!(one, other);
            assert_eq!(one.2, matches!(side, Side::NotNow));
        }
    }
}

/// A pointer that rests on Allow, Block or "Not now" finds the same on a card
/// about an incoming connection, whose third Allow stands above those.
#[test]
fn a_pointer_at_rest_on_block_does_not_let_the_next_machine_in() {
    use proto::{Action, InboundFrom};
    let mut painter = painter();
    for (side, meant) in [
        (Side::Allow, (Action::Allow, InboundFrom::LocalNetwork)),
        (Side::Block, (Action::Deny, InboundFrom::Anywhere)),
        (Side::NotNow, (Action::Deny, InboundFrom::Unspecified)),
    ] {
        let (mut window, _) = window(&["1"]);
        tell(&mut window, ForApp::PromptEvent(incoming("2")));
        pass(&mut window, 2);
        press(&mut painter, &window, side);
        over(&mut window, "1");
        window.drawn();
        // Neither the release of that press nor a click within the second.
        assert!(release(&mut painter, &window, side).is_empty());
        assert!(click(&mut painter, &window, side).is_empty());
        pass(&mut window, 2);
        let sent = click(&mut painter, &window, side);
        assert_eq!(incoming_answer(&sent), Some(meant));
    }
}

/// The same for every place on the card, not only for the middle of its
/// buttons.
#[test]
fn no_place_on_an_outgoing_card_answers_more_on_an_incoming_one() {
    use proto::{Action, InboundFrom};
    let ready = |ev: proto::PromptEvent| {
        let (mut window, _) = window(&[]);
        tell(&mut window, ForApp::PromptEvent(ev));
        window.drawn();
        pass(&mut window, 2);
        window
    };
    let nameless = proto::PromptEvent {
        cannot_allow_program: true,
        cannot_block_program: true,
        ..incoming("2")
    };
    let outgoing = ready(prompt("1"));
    let scale = colony_ui::font_scale();
    for next in [ready(incoming("2")), ready(nameless)] {
        let (mut one, mut other) = (painter(), painter());
        let (mut refusals, mut allows, mut anywhere) = (0, 0, 0);
        for up in (2..160).step_by(5) {
            for x in (2..400).step_by(4) {
                let point = Point::new(x as f32 * scale, -(up as f32) * scale);
                let after = incoming_answer(&click_at(&mut other, &next, point));
                anywhere += i32::from(after == Some((Action::Allow, InboundFrom::Anywhere)));
                match answer(click_at(&mut one, &outgoing, point)) {
                    Some((_, Action::Deny)) => {
                        refusals += 1;
                        let refused = after.is_none_or(|(action, _)| action == Action::Deny);
                        assert!(refused, "{point:?}: {after:?}");
                    }
                    Some(_) => {
                        allows += 1;
                        let local = Some((Action::Allow, InboundFrom::LocalNetwork));
                        assert_eq!(after, local, "{point:?}");
                    }
                    None => {}
                }
            }
        }
        assert!(refusals > 100 && allows > 100 && anywhere > 100);
    }
}

/// What the one answer in `messages` about an incoming connection says.
fn incoming_answer(messages: &[Message]) -> Option<(proto::Action, proto::InboundFrom)> {
    match messages {
        [] | [Message::Details(_)] => None,
        [Message::App(ForApp::SubmitVerdict {
            prompt_id,
            action,
            scope: None,
            inbound_from,
            ..
        })] => {
            assert_eq!(prompt_id, "2");
            Some((*action, *inbound_from))
        }
        other => panic!("not one answer: {other:?}"),
    }
}

/// The prompt and what the one answer in `messages` does to it: the action,
/// whether it stores a rule, and whether it is "Not now".
fn meant(messages: &[Message]) -> (String, (proto::Action, bool, bool)) {
    let [Message::App(ForApp::SubmitVerdict {
        prompt_id,
        action,
        scope,
        keep_quiet,
        ..
    })] = messages
    else {
        panic!("not one answer: {messages:?}");
    };
    (prompt_id.clone(), (*action, scope.is_some(), *keep_quiet))
}

fn click(painter: &mut Painter, window: &PromptWindow, side: Side) -> Vec<Message> {
    let mut sent = press(painter, window, side);
    sent.extend(release(painter, window, side));
    sent
}

/// Pressed and released at a place counted from the bottom left corner.
fn click_at(painter: &mut Painter, window: &PromptWindow, point: Point) -> Vec<Message> {
    let size = painter.size(window).unwrap();
    let left = mouse::Button::Left;
    let events = [
        mouse::Event::ButtonPressed(left),
        mouse::Event::ButtonReleased(left),
    ];
    let events = events.map(|event| at(point, event)).to_vec();
    painter.handle(window, size, events).0
}

/// The prompt and the action of the one answer in `messages`.
fn answer(messages: Vec<Message>) -> Option<(String, proto::Action)> {
    let mut answers = messages.into_iter().filter_map(|message| match message {
        Message::App(ForApp::SubmitVerdict {
            prompt_id, action, ..
        }) => Some((prompt_id, action)),
        Message::Details(_) => None,
        other => panic!("not an answer: {other:?}"),
    });
    let first = answers.next();
    assert!(answers.next().is_none(), "one answer at most");
    first
}

#[test]
fn a_card_takes_a_click_a_second_after_it_came_up_and_not_before() {
    let mut painter = painter();
    let (mut window, _) = window(&["1"]);
    for side in [Side::Allow, Side::Block] {
        assert!(click(&mut painter, &window, side).is_empty());
    }
    pass(&mut window, 2);
    let allowed = answer(click(&mut painter, &window, Side::Allow));
    assert_eq!(allowed, Some(("1".into(), proto::Action::Allow)));
    let blocked = answer(click(&mut painter, &window, Side::Block));
    assert_eq!(blocked, Some(("1".into(), proto::Action::Deny)));

    // It moved to another screen.
    window.moved();
    assert!(click(&mut painter, &window, Side::Allow).is_empty());
}

/// Starting the process and its first frame may take longer than a second.
#[test]
fn the_second_counts_from_the_first_frame() {
    let (mut window, _) = window(&[]);
    tell(&mut window, ForApp::PromptEvent(prompt("1")));
    window.app.prompts[0].armed_at_ms = 0;
    window.drawn();
    assert!(!window.app.prompts[0].armed(window.app.now_ms));
    // The next frames change nothing.
    window.app.prompts[0].armed_at_ms = 0;
    window.drawn();
    assert!(window.app.prompts[0].armed(window.app.now_ms));
}

/// A name of 62 letters that no font has, a space after each, takes a second to
/// draw where 951 fonts are installed. The last card was on screen until then,
/// and a click on it answered for the next program.
#[test]
fn a_card_that_is_slow_to_draw_waits_its_second_once_it_is_drawn() {
    let mut painter = painter();
    let (mut window, _) = window(&["1", "2"]);
    pass(&mut window, 5);
    over(&mut window, "1");
    // The second that started with the news of it is over.
    window.app.prompts[0].armed_at_ms = 0;
    redraw(&mut painter, &window);
    window.drawn();
    tell(&mut window, ForApp::DeadlineTick);
    assert!(click(&mut painter, &window, Side::Allow).is_empty());
    // Its next frames do not start it again.
    window.app.prompts[0].armed_at_ms = 0;
    window.follow_target();
    window.drawn();
    let allowed = answer(click(&mut painter, &window, Side::Allow));
    assert_eq!(allowed, Some(("2".into(), proto::Action::Allow)));
    // And for one that comes up after what became of an answer.
    window.outcomes.push_back(Outcome {
        about: "x".into(),
        text: "x".into(),
    });
    over(&mut window, "2");
    window.drawn();
    tell(&mut window, ForApp::PromptEvent(prompt("2")));
    window.app.prompts[0].armed_at_ms = 0;
    window.drawn();
    assert!(!window.app.prompts[0].armed(window.app.now_ms));
}

/// That name was shaped again for each frame, and twice after each change of
/// `turn`. On a slower machine every frame then took more than a second, which
/// held the buttons and changed `turn`: no click ever answered.
#[test]
fn a_name_is_shaped_for_the_first_frame_of_its_card_only() {
    use iced::advanced::graphics::text::{paragraph::Weak, Paragraph};
    use iced::advanced::widget::{text, tree::Tag};
    type Text = text::State<Paragraph>;
    fn shaped(tree: &Tree) -> Vec<Weak> {
        let mut found: Vec<Weak> = tree.children.iter().flat_map(shaped).collect();
        if tree.tag == Tag::of::<Text>() {
            let text = tree.state.downcast_ref::<Text>();
            if text.content().contains("curl") {
                found.push(text.raw().downgrade());
            }
        }
        found
    }
    let _lock = crate::theme::tests::theme_lock();
    let mut painter = painter();
    let (mut window, _) = window(&["1"]);
    painter.size(&window);
    let first = shaped(&painter.sizes);
    assert_eq!(first.len(), 2, "the name and the path");
    for _ in 0..3 {
        window.moved();
        tell(&mut window, ForApp::DeadlineTick);
        painter.size(&window);
        assert!(first.iter().all(|text| text.upgrade().is_some()));
    }
}

/// On X11 iced draws the window, right after `Screen::update`.
#[test]
fn on_x11_a_card_waits_its_second_from_the_update_that_shows_it() {
    let (window, _) = window(&[]);
    let mut screen = x11::Screen {
        window,
        painter: painter(),
        open: None,
    };
    let mut tell = |message: Message| {
        let _ = screen.update(message);
        (screen.window.visible, screen.window.shown.clone())
    };
    let news = |prompt| Message::App(ForApp::PromptEvent(prompt));
    let over = |id| {
        news(proto::PromptEvent {
            state: proto::PromptState::Resolved as i32,
            ..prompt(id)
        })
    };
    assert_eq!(tell(news(prompt("1"))), (false, None), "not opened yet");
    let one = Some("1".to_string());
    assert_eq!(tell(Message::Opened), (true, one.clone()));
    assert_eq!(tell(news(prompt("2"))), (true, one));
    let two = Some("2".to_string());
    assert_eq!(tell(over("1")), (true, two.clone()), "in the same window");
    let taller = proto::PromptEvent {
        binds_to_hash: true,
        ..prompt("3")
    };
    assert_eq!(tell(news(taller)), (true, two.clone()));
    assert_eq!(tell(over("2")), (false, two), "in a window to come");
    assert_eq!(tell(Message::Opened), (true, Some("3".into())));
}

/// A lock screen, or a screen that is off, over a card that keeps being drawn.
#[test]
fn a_click_on_a_card_that_was_hidden_until_now_is_refused() {
    let start = Instant::now();
    let after = |ms| start + Duration::from_millis(ms);
    let mut sight = Sight::default();
    assert!(sight.drawn(start));
    assert!(!sight.drawn(after(5_000)), "one answer at a time");
    assert!(sight.refuses_press(after(9_000)), "it never was on screen");
    assert!(sight.shown(after(30_000)), "its second starts now");
    assert!(!sight.refuses_press(after(30_000)));

    // From then on each frame is on screen at once, until the screen locks.
    for ms in [31_000, 32_000] {
        assert!(sight.drawn(after(ms)));
        assert!(!sight.shown(after(ms + 16)));
    }
    assert!(sight.drawn(after(40_000)));
    assert!(!sight.refuses_press(after(40_500)));
    assert!(sight.refuses_press(after(41_000)));
    assert!(sight.shown(after(60_000)));
    assert!(!sight.refuses_press(after(60_000)));
}

/// What unlocking does where a card behind the lock screen counts as shown.
#[test]
fn a_click_without_a_move_is_refused_where_the_card_came_under_the_pointer() {
    let start = Instant::now();
    let after = |ms| start + Duration::from_millis(ms);
    let here = Point::new(100.0, -62.0);
    let entered = || {
        let mut sight = Sight::default();
        sight.drawn(start);
        sight.shown(start);
        sight.entered(here, start);
        // Some compositors say again where it is.
        sight.moved(here);
        sight
    };
    let mut sight = entered();
    assert!(sight.refuses_press(after(900)));
    assert!(
        !sight.refuses_press(after(950)),
        "once: the buttons are held"
    );
    assert!(
        !entered().refuses_press(after(1_000)),
        "it was there to see"
    );
    let mut sight = entered();
    for x in 101..110 {
        sight.moved(Point::new(x as f32, -62.0));
    }
    assert!(sight.refuses_press(after(100)), "a hand brushed the mouse");
    let mut sight = entered();
    sight.moved(Point::new(107.0, -55.0));
    sight.moved(Point::new(108.0, -54.0));
    assert!(!sight.refuses_press(after(100)), "a hand moved it here");
}

/// sway's `hide_cursor`: the pointer leaves the card when it has not moved for
/// a while, and is back, in the same place, just before a press.
#[test]
fn a_pointer_brought_back_for_the_click_does_click() {
    let start = Instant::now();
    let here = Point::new(100.0, -62.0);
    let mut sight = Sight::default();
    sight.drawn(start);
    sight.shown(start);
    for click in 1..=20 {
        let now = start + Duration::from_millis(1_500 * click);
        sight.entered(here, now);
        sight.moved(here);
        let pressed = now + Duration::from_millis(1);
        assert!(!sight.refuses_press(pressed), "click {click}");
    }
}

/// The clock goes on while the machine sleeps, and nothing is on screen.
#[test]
fn a_card_from_before_a_sleep_waits_its_second_again() {
    let mut painter = painter();
    let (mut window, _) = window(&["1"]);
    pass(&mut window, 2);
    let slept = |window: &mut PromptWindow| window.awake_ms -= 1_100;
    // The first news after it is the click, then a tick.
    let sent = click(&mut painter, &window, Side::Allow);
    slept(&mut window);
    for message in sent.clone() {
        let _ = window.update(message);
    }
    assert!(!window.app.prompts[0].submitting);
    assert!(click(&mut painter, &window, Side::Allow).is_empty());
    pass(&mut window, 2);
    slept(&mut window);
    let _ = window.update(Message::Tick);
    assert!(click(&mut painter, &window, Side::Allow).is_empty());
    // Without a sleep the same click answers.
    pass(&mut window, 2);
    window.awake_ms = app::now_ms();
    for message in sent {
        let _ = window.update(message);
    }
    assert!(window.app.prompts[0].submitting);
}

#[test]
fn the_next_card_waits_its_own_second() {
    let mut painter = painter();
    let (mut window, _) = window(&["1", "2"]);
    pass(&mut window, 5);
    over(&mut window, "1");
    assert!(click(&mut painter, &window, Side::Allow).is_empty());
    pass(&mut window, 2);
    let allowed = answer(click(&mut painter, &window, Side::Allow));
    assert_eq!(allowed, Some(("2".into(), proto::Action::Allow)));
}

/// In the app each of these moves the cards, or may.
#[test]
fn what_happens_behind_the_card_does_not_hold_its_buttons_again() {
    let mut painter = painter();
    let (mut window, _) = window(&["1", "2", "3"]);
    window.app.prompts[0].armed_at_ms = 0;
    window.follow_target();
    over(&mut window, "2");
    window.app.log.info("a line of the app's", 0);
    tell(&mut window, ForApp::DeadlineTick);
    assert!(window.app.prompts[0].armed(window.app.now_ms));
    let allowed = answer(click(&mut painter, &window, Side::Allow));
    assert_eq!(allowed, Some(("1".into(), proto::Action::Allow)));
}

/// The button of the first card is pressed and held; its program ends, and
/// more than a second later the finger comes up over the second card.
#[test]
fn a_press_on_one_card_does_not_answer_the_next() {
    let mut painter = painter();
    let (mut window, _) = window(&["1", "2"]);
    pass(&mut window, 2);
    press(&mut painter, &window, Side::Allow);
    over(&mut window, "1");
    redraw(&mut painter, &window);
    pass(&mut window, 5);
    assert!(release(&mut painter, &window, Side::Allow).is_empty());
    // The same card, moved under the pointer, forgets it too.
    press(&mut painter, &window, Side::Allow);
    window.moved();
    redraw(&mut painter, &window);
    pass(&mut window, 5);
    assert!(release(&mut painter, &window, Side::Allow).is_empty());
}

/// Two programs with the same deadline: the frame that shows the second card
/// is never drawn.
#[test]
fn a_press_is_forgotten_however_many_cards_ended_before_the_next_frame() {
    let mut painter = painter();
    for ended in 1..=4 {
        for moved in [false, true] {
            let ids = ["1", "2", "3", "4", "5"];
            let (mut window, _) = window(&ids);
            pass(&mut window, 2);
            press(&mut painter, &window, Side::Allow);
            for id in &ids[..ended] {
                over(&mut window, id);
            }
            if moved {
                window.moved();
            }
            redraw(&mut painter, &window);
            pass(&mut window, 5);
            let sent = release(&mut painter, &window, Side::Allow);
            assert!(sent.is_empty(), "{ended} {moved}: {sent:?}");
        }
    }
}

/// The compositor took the finger for a gesture of its own, or the pointer
/// away: no button is pressed any more.
#[test]
fn a_finger_or_a_pointer_that_is_gone_leaves_no_button_pressed() {
    let mut painter = painter();
    let (mut window, _) = window(&["1"]);
    pass(&mut window, 2);
    press(&mut painter, &window, Side::Allow);
    let size = painter.size(&window).unwrap();
    let sent = painter.handle(&window, size, gone().into()).0;
    assert!(sent.is_empty());
    assert!(release(&mut painter, &window, Side::Allow).is_empty());
    assert!(!click(&mut painter, &window, Side::Allow).is_empty());
}

/// Marks stacked on letters, and letters of scripts taller than ours.
#[test]
fn what_a_program_is_called_is_drawn_in_its_own_lines_only() {
    let _lock = crate::theme::tests::theme_lock();
    let mut painter = painter();
    let mut draw = |name: &str| {
        let mut ev = prompt("1");
        ev.process.as_mut().unwrap().exe = format!("/opt/{name}");
        ev.connection.as_mut().unwrap().dst_host = format!("{name}.example");
        let texts = card::tests::texts(&ev);
        let (mut window, _) = window(&[]);
        tell(&mut window, ForApp::PromptEvent(ev));
        window.drawn();
        // The countdown must not differ between two pictures.
        window.app.prompts[0].event.deadline_unix_ms = window.app.now_ms + 30_000;
        let size = painter.size(&window).unwrap();
        (painter.draw(&window, size, 1), size, texts)
    };
    let (plain, size, texts) = draw("updater");
    let own: Vec<iced::Rectangle> = texts
        .iter()
        .filter(|(_, text)| text.contains("updater"))
        .map(|(bounds, _)| *bounds)
        .collect();
    assert_eq!(own.len(), 3, "the name, the path and the host: {texts:?}");
    for mark in ['\u{333}', '\u{33f}', '\u{301}', '\u{323}', '\u{a9c5}'] {
        let marks = String::from(mark).repeat(9);
        let name: String = "updater".chars().map(|c| format!("{c}{marks}")).collect();
        let (drawn, same, _) = draw(&name);
        assert_eq!(size, same);
        let mut changed = 0;
        let pixels = plain.chunks(4).zip(drawn.chunks(4)).enumerate();
        for (at, _) in pixels.filter(|(_, (one, other))| one != other) {
            changed += 1;
            let y = (at / size.width as usize) as f32;
            let inside = |line: &iced::Rectangle| line.y < y + 1.0 && y < line.y + line.height;
            assert!(own.iter().any(inside), "{mark:?} reaches y = {y}");
        }
        assert!(changed > 0, "{mark:?} is drawn");
    }
}

/// With the app's own fonts: with the system's, a text is as wide as the
/// machine decides.
fn painter() -> Painter {
    load_fonts();
    Painter::new().unwrap()
}

fn redraw(painter: &mut Painter, window: &PromptWindow) {
    let size = painter.size(window).unwrap();
    painter.draw(window, size, 1);
}

#[test]
fn the_tray_is_told_which_prompts_are_held_once_they_are_drawn() {
    let (mut window, pipe) = window(&[]);
    let _ = window.update(Message::Tick);
    tell(&mut window, ForApp::PromptEvent(prompt("1")));
    let _ = window.update(Message::Tick);
    assert!(pipe.lines().is_empty(), "nothing is on screen yet");
    window.drawn();
    window.drawn();
    assert_eq!(pipe.lines(), ["held 1"], "at once, and once");
    tell(&mut window, ForApp::PromptEvent(prompt("2")));
    window.drawn();
    let _ = window.update(Message::Tick);
    assert_eq!(pipe.lines(), ["held 1 2", "held 1 2"], "again every second");
    over(&mut window, "1");
    window.drawn();
    assert_eq!(pipe.lines(), ["held 2"]);
    // The window closes; the next one has to come up first.
    over(&mut window, "2");
    assert!(window.is_empty());
    tell(&mut window, ForApp::PromptEvent(prompt("3")));
    let _ = window.update(Message::Tick);
    assert!(pipe.lines().is_empty());
    window.drawn();
    assert_eq!(pipe.lines(), ["held 3"]);
}

/// After "Details" the same question was on the screen twice.
#[test]
fn it_steps_back_while_the_app_has_the_prompts_in_front() {
    let (mut window, pipe) = window(&["1"]);
    let mut painter = Painter::new().unwrap();
    assert!(painter.size(&window).is_some());
    pipe.lines();

    window.app_shows = || true;
    let _ = window.update(Message::Tick);
    assert_eq!(painter.size(&window), None);
    // Or the tray would ask in a notification.
    let _ = window.update(Message::Tick);
    assert_eq!(pipe.lines(), ["held 1", "held 1"]);
    window.busy_at = Instant::now() - IDLE;
    let _ = window.update(Message::Tick);
    assert!(!window.is_over(), "a prompt is open");

    // The app was closed, or the user went to another window. Its buttons are
    // held for a second again: it comes up under the pointer.
    window.app_shows = || false;
    pass(&mut window, 60);
    let _ = window.update(Message::Tick);
    assert!(painter.size(&window).is_some());
    window.drawn();
    let first = &window.app.prompts[0];
    assert!(!first.armed(window.app.now_ms));
}

#[test]
fn a_double_click_on_details_opens_the_app_once() {
    let (mut window, pipe) = window(&["1", "2"]);
    pipe.lines();
    for id in ["1", "1", "2"] {
        let _ = window.update(Message::Details(id.into()));
    }
    assert_eq!(pipe.lines(), ["open", "open"]);

    // The app was closed since, or is behind another window.
    window.opened.as_mut().unwrap().1 -= OPENING_MS;
    let _ = window.update(Message::Details("2".into()));
    assert_eq!(pipe.lines(), ["open"]);
}

/// The token of the click goes to the app, which comes forward with it. A
/// compositor that gives none keeps nobody waiting.
#[test]
fn details_waits_a_moment_for_the_token_of_the_click() {
    let (mut window, pipe) = window(&["1", "2"]);
    window.has_tokens = true;
    pipe.lines();
    let _ = window.update(Message::Details("1".into()));
    assert!(pipe.lines().is_empty());
    assert!(window.asks_for_token());
    assert!(!window.asks_for_token(), "once for a click");
    window.open_app(Some("41".into()));
    assert_eq!(pipe.lines(), ["open 41"]);

    let _ = window.update(Message::Details("2".into()));
    assert!(window.asks_for_token());
    let _ = window.update(Message::Tick);
    let said = pipe.lines();
    assert_eq!(said.iter().filter(|line| *line == "open").count(), 1);
    // It comes too late, or nobody asked.
    window.open_app(Some("42".into()));
    assert!(pipe.lines().is_empty());
}

#[test]
fn it_leaves_with_the_tray_and_after_a_while_without_a_prompt() {
    let ago = |secs| Instant::now() - Duration::from_secs(secs);
    let (mut idle, _) = window(&[]);
    idle.busy_at = ago(29);
    let _ = idle.update(Message::Tick);
    assert!(!idle.is_over(), "the next prompt starts sooner");
    idle.busy_at = ago(31);
    let _ = idle.update(Message::Tick);
    assert!(idle.is_over());

    let (mut busy, _) = window(&["1"]);
    busy.busy_at = ago(300);
    let _ = busy.update(Message::Tick);
    assert!(!busy.is_over(), "a prompt is open");
    let _ = busy.update(Message::TrayGone);
    assert!(busy.is_over());

    // The tray crashed: the pipe says so first.
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (mut alone, _) = window(&["1"]);
    alone.out = Box::new(Broken);
    let _ = alone.update(Message::Tick);
    assert!(alone.is_over());
}

fn failed(id: &str, applied: bool, message: &str) -> ForApp {
    ForApp::VerdictSubmitted(Err(VerdictFailure {
        prompt_id: id.into(),
        applied,
        message: message.into(),
    }))
}

/// What the button Allow of `card` sends.
fn allow(card: &app::PromptCard) -> ForApp {
    let choice = crate::views::prompts::PromptAction::AllowProgram;
    crate::views::prompts::submit(choice, &card.event).unwrap()
}

fn submit(window: &mut PromptWindow, id: &str) {
    let sent = allow(window.card(id).unwrap());
    tell(window, sent);
}

#[test]
fn an_answer_that_worked_is_silent_and_any_other_is_said() {
    let done = |id: &str| {
        ForApp::VerdictSubmitted(Ok(VerdictDone {
            prompt_id: id.into(),
            accepted: true,
            wanted_rule: true,
            allowed: true,
            note: None,
        }))
    };
    let (mut window, _) = window(&["1", "2", "3"]);
    submit(&mut window, "1");
    tell(&mut window, done("1"));
    assert!(window.outcomes.is_empty() && window.failure.is_none());

    // Nothing was applied: the card says why and can be answered again.
    submit(&mut window, "2");
    tell(&mut window, failed("2", false, "the daemon is busy"));
    let (id, why) = window.failure.clone().unwrap();
    assert_eq!(id, "2");
    assert!(why.contains("the daemon is busy"), "{why}");
    submit(&mut window, "2");
    tell(&mut window, done("2"));
    assert!(window.failure.is_none());

    // The prompt is over, so there is no card to say it on. It is said once
    // no other prompt waits, and with the name of its program.
    submit(&mut window, "3");
    tell(&mut window, ForApp::PromptEvent(prompt("4")));
    tell(&mut window, failed("3", true, "disk full"));
    window.drawn();
    assert_eq!(window.outcome_at, None, "4 is on screen");
    over(&mut window, "4");
    assert!(!window.is_empty());
    let outcome = window.outcomes.front().unwrap();
    assert!(outcome.about.contains("curl"), "{}", outcome.about);
    assert!(outcome.text.contains("disk full"), "{}", outcome.text);
    let _ = window.update(Message::Tick);
    assert!(!window.is_empty(), "to be read");
    window.outcome_at = Some(Instant::now() - OUTCOME);
    let _ = window.update(Message::Tick);
    assert!(window.is_empty());
}

/// What the daemon says about the rule, then the firewall that may refuse the
/// same connections: together they need more lines than the window has.
#[test]
fn everything_there_is_to_say_about_an_answer_is_said_in_turn() {
    let (mut window, _) = window(&[]);
    let inbound = proto::InboundStatus {
        other_input_filters: vec!["firewalld".into()],
        ..Default::default()
    };
    window.app.status.as_mut().unwrap().inbound = Some(inbound);
    tell(&mut window, ForApp::PromptEvent(incoming("1")));
    let done = VerdictDone {
        prompt_id: "1".into(),
        accepted: true,
        wanted_rule: true,
        allowed: true,
        note: Some("replaced: \"incoming curl\"".into()),
    };
    tell(&mut window, ForApp::VerdictSubmitted(Ok(done)));
    let said: Vec<&str> = window.outcomes.iter().map(|o| o.text.as_str()).collect();
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(said[0].starts_with("replaced"), "{said:?}");
    assert!(said[1].starts_with("firewalld also filters"), "{said:?}");
    assert_eq!(window.outcomes[0].about, "192.168.1.20 -> curl:22000");
}

#[test]
fn a_frame_is_as_large_as_the_card_with_its_corners_cut_and_a_shadow() {
    let mut painter = painter();
    let (window, _) = window(&["1"]);
    let size = painter.size(&window).unwrap();
    assert_eq!(size.width, card::width());
    for scale in [1, 2] {
        let pixels = Size::new(size.width as u32 * scale, size.height as u32 * scale);
        let drawn = painter.draw(&window, size, scale);
        assert_eq!(drawn.len(), (pixels.width * pixels.height * 4) as usize);
        let alpha =
            |rgba: &[u8], width: u32, x: u32, y: u32| rgba[((y * width + x) * 4 + 3) as usize];
        let (right, bottom) = (pixels.width - 1, pixels.height - 1);
        for (x, y) in [(0, 0), (right, 0), (0, bottom), (right, bottom)] {
            assert_eq!(alpha(&drawn, pixels.width, x, y), 0);
        }
        assert_eq!(alpha(&drawn, pixels.width, right / 2, 0), 255);

        let room = 16 * scale;
        let framed = with_shadow(&drawn, pixels, room, card::RADIUS * scale as f32);
        let width = pixels.width + 2 * room;
        assert_eq!(
            framed.len(),
            (width * (pixels.height + 2 * room) * 4) as usize
        );
        let framed = |x, y| alpha(&framed, width, x, y);
        assert_eq!(framed(width / 2, room + bottom / 2), 255);
        assert_eq!(framed(0, 0), 0, "nothing reaches the surface's corner");
        let below = framed(width / 2, room + bottom + room / 4);
        assert!((1..200).contains(&below), "{below}");
        assert!(framed(width / 2, room + bottom + room) < below);
    }
}

#[test]
fn a_hovered_button_is_drawn_again_and_shows_a_hand() {
    let mut painter = painter();
    let (mut window, _) = window(&["1"]);
    pass(&mut window, 2);
    let size = painter.size(&window).unwrap();
    let over = |point| {
        let moved = mouse::Event::CursorMoved { position: point };
        vec![at(point, moved)]
    };
    let icon = over(Point::new(40.0, 40.0 - size.height));
    let (_, changed, shape) = painter.handle(&window, size, icon);
    assert!(!changed && shape != Interaction::Pointer);
    let allow = over(button(Side::Allow));
    let (_, changed, shape) = painter.handle(&window, size, allow.clone());
    assert!(changed && shape == Interaction::Pointer);
    painter.draw(&window, size, 1);
    let (_, changed, _) = painter.handle(&window, size, allow);
    assert!(!changed, "still the same button");
    // Straight from one button to the other.
    let block = over(button(Side::Block));
    let (_, changed, _) = painter.handle(&window, size, block);
    assert!(changed);
}

pub(crate) mod daemon {
    //! As much of the daemon as the window and the app's switch talk to.

    use super::proto::firewall_server::{Firewall, FirewallServer};
    use super::*;
    use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};
    use tokio_stream::wrappers::{UnboundedReceiverStream, UnixListenerStream};
    use tonic::{Request, Response, Status};

    type Events = UnboundedReceiverStream<Result<proto::PromptEvent, Status>>;

    #[derive(Default)]
    pub struct State {
        pub open: Vec<proto::PromptEvent>,
        pub answers: Vec<proto::VerdictRequest>,
        /// Why it stores no rule.
        pub persist_error: String,
        pub decided: Vec<proto::DecideBlockedProgramRequest>,
        pub rules: Vec<proto::RuleInfo>,
        /// What listens; `None` as before 0.12.
        pub listening: Option<proto::ListInboundResponse>,
        pub switched: Vec<proto::SetInboundRequest>,
        /// What it answers to those, in turn. As before 0.12 with none left.
        pub switch_answers: Vec<Result<proto::SetInboundResponse, Status>>,
        client: Option<UnboundedSender<Result<proto::PromptEvent, Status>>>,
    }

    #[derive(Clone, Default)]
    pub struct Daemon(pub Arc<Mutex<State>>);

    impl Daemon {
        /// Serves at `socket` for as long as the runtime runs.
        pub fn serve(&self, socket: &std::path::Path) {
            let listener = tokio::net::UnixListener::bind(socket).unwrap();
            tokio::spawn(
                tonic::transport::Server::builder()
                    .add_service(FirewallServer::new(self.clone()))
                    .serve_with_incoming(UnixListenerStream::new(listener)),
            );
        }
    }

    #[tonic::async_trait]
    impl Firewall for Daemon {
        type StreamPromptsStream = Events;
        type StreamConnectionsStream =
            tokio_stream::Pending<Result<proto::ConnectionEvent, Status>>;

        async fn stream_prompts(
            &self,
            request: Request<proto::SubscribeRequest>,
        ) -> Result<Response<Events>, Status> {
            let request = request.into_inner();
            assert!(request.updates && request.inbound && !request.unattended);
            let (client, events) = unbounded_channel();
            let mut state = self.0.lock().unwrap();
            // A prompt that came before its client is sent to it.
            for open in &state.open {
                client.send(Ok(open.clone())).unwrap();
            }
            state.client = Some(client);
            Ok(Response::new(events.into()))
        }

        async fn submit_verdict(
            &self,
            request: Request<proto::VerdictRequest>,
        ) -> Result<Response<proto::VerdictResponse>, Status> {
            let request = request.into_inner();
            let mut state = self.0.lock().unwrap();
            state
                .open
                .retain(|open| open.prompt_id != request.prompt_id);
            let over = proto::PromptEvent {
                prompt_id: request.prompt_id.clone(),
                state: proto::PromptState::Resolved as i32,
                ..Default::default()
            };
            let _ = state.client.as_ref().unwrap().send(Ok(over));
            state.answers.push(request);
            let persist_error = state.persist_error.clone();
            let stored = persist_error.is_empty();
            Ok(Response::new(proto::VerdictResponse {
                accepted: true,
                persisted_rule_id: if stored { "rule" } else { "" }.into(),
                persist_error,
                ..Default::default()
            }))
        }

        async fn get_status(
            &self,
            _: Request<proto::StatusRequest>,
        ) -> Result<Response<proto::StatusResponse>, Status> {
            Ok(Response::new(status()))
        }

        async fn list_rules(
            &self,
            _: Request<proto::ListRulesRequest>,
        ) -> Result<Response<proto::ListRulesResponse>, Status> {
            let rules = self.0.lock().unwrap().rules.clone();
            Ok(Response::new(proto::ListRulesResponse { rules }))
        }

        async fn stream_connections(
            &self,
            _: Request<proto::SubscribeRequest>,
        ) -> Result<Response<Self::StreamConnectionsStream>, Status> {
            panic!("the window has no use for the live feed")
        }

        async fn upsert_rule(
            &self,
            _: Request<proto::UpsertRuleRequest>,
        ) -> Result<Response<proto::UpsertRuleResponse>, Status> {
            unreachable!()
        }

        async fn apply_rules(
            &self,
            _: Request<proto::ApplyRulesRequest>,
        ) -> Result<Response<proto::ApplyRulesResponse>, Status> {
            unreachable!()
        }

        async fn delete_rule(
            &self,
            _: Request<proto::DeleteRuleRequest>,
        ) -> Result<Response<proto::DeleteRuleResponse>, Status> {
            unreachable!()
        }

        async fn set_paused(
            &self,
            _: Request<proto::SetPausedRequest>,
        ) -> Result<Response<proto::SetPausedResponse>, Status> {
            unreachable!()
        }

        async fn list_events(
            &self,
            _: Request<proto::ListEventsRequest>,
        ) -> Result<Response<proto::ListEventsResponse>, Status> {
            unreachable!()
        }

        async fn list_blocked_programs(
            &self,
            request: Request<proto::ListBlockedProgramsRequest>,
        ) -> Result<Response<proto::ListBlockedProgramsResponse>, Status> {
            let programs = if request.into_inner().inbound {
                vec![proto::BlockedProgram::default()]
            } else {
                Vec::new()
            };
            Ok(Response::new(proto::ListBlockedProgramsResponse {
                programs,
            }))
        }

        async fn decide_blocked_program(
            &self,
            request: Request<proto::DecideBlockedProgramRequest>,
        ) -> Result<Response<proto::DecideBlockedProgramResponse>, Status> {
            self.0.lock().unwrap().decided.push(request.into_inner());
            Ok(Response::new(proto::DecideBlockedProgramResponse {
                rule_id: "rule".into(),
                note: "a note".into(),
            }))
        }

        async fn list_inbound(
            &self,
            _: Request<proto::ListInboundRequest>,
        ) -> Result<Response<proto::ListInboundResponse>, Status> {
            let listening = self.0.lock().unwrap().listening.clone();
            let listening = listening.ok_or_else(|| Status::unimplemented(""))?;
            Ok(Response::new(listening))
        }

        async fn set_inbound(
            &self,
            request: Request<proto::SetInboundRequest>,
        ) -> Result<Response<proto::SetInboundResponse>, Status> {
            let mut state = self.0.lock().unwrap();
            state.switched.push(request.into_inner());
            if state.switch_answers.is_empty() {
                return Err(Status::unimplemented(""));
            }
            state.switch_answers.remove(0).map(Response::new)
        }
    }
}

/// The whole way: a socket, the subscription, the frames, the lines for the
/// tray, clicks as fast as they come, and the answers at the daemon.
#[test]
fn prompts_that_waited_before_it_started_are_shown_and_answered_in_turn() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cfc.sock");
    let daemon = daemon::Daemon::default();
    daemon.0.lock().unwrap().open = vec![prompt("1"), incoming("2")];

    let pipe = Pipe::default();
    let mut engine = Engine::new().unwrap();
    let mut painter = painter();
    let mut shown: Vec<(String, Instant)> = Vec::new();
    let serving = tokio::runtime::Runtime::new().unwrap();
    serving.block_on(async {
        daemon.serve(&socket);
        let (mut window, _) = PromptWindow::new(Startup::default(), Box::new(pipe.clone()));
        window.app.socket_path = socket;
        // In place of the handshake that `new` would run on the default path.
        engine.update(&mut window, Message::App(ForApp::Reconnect));
        let finished = async {
            while daemon.0.lock().unwrap().answers.len() < 2 || !window.is_empty() {
                let message = engine.next().await;
                engine.update(&mut window, message);
                let Some(size) = painter.size(&window) else {
                    continue;
                };
                painter.draw(&window, size, 1);
                window.drawn();
                if let Some(first) = window.app.prompts.first() {
                    let id = &first.event.prompt_id;
                    if shown.last().map(|(last, _)| last) != Some(id) {
                        shown.push((id.clone(), Instant::now()));
                    }
                }
                for message in click(&mut painter, &window, Side::Allow) {
                    let (_, since) = shown.last().unwrap();
                    assert!(since.elapsed() >= Duration::from_millis(900), "too soon");
                    engine.update(&mut window, message);
                }
            }
        };
        let limit = Duration::from_secs(20);
        tokio::time::timeout(limit, finished)
            .await
            .expect("answered");
    });

    let answers = &daemon.0.lock().unwrap().answers;
    for (answer, id) in answers.iter().zip(["1", "2"]) {
        assert_eq!(answer.prompt_id, id);
        assert_eq!(answer.action, proto::Action::Allow as i32);
        assert_eq!(answer.duration, proto::Duration::Always as i32);
    }
    let scope = answers[0].persist_scope.as_ref().unwrap();
    assert_eq!(scope.exe_path, "/usr/bin/curl");
    assert_eq!(answers[0].inbound_from(), proto::InboundFrom::Unspecified);
    // Of the incoming one the daemon writes the scope.
    assert_eq!(answers[1].persist_scope, None);
    assert_eq!(answers[1].inbound_from(), proto::InboundFrom::LocalNetwork);
    let order: Vec<&str> = shown.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(order, ["1", "2"], "the oldest first");
    let said = pipe.lines();
    let both = said.iter().position(|line| line == "held 1 2").unwrap();
    assert!(said[both..].contains(&"held 2".to_string()), "{said:?}");
}

/// The daemon quotes the program's path in it, line breaks included.
#[test]
fn the_reason_of_a_failed_answer_cannot_write_lines_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cfc.sock");
    let daemon = daemon::Daemon::default();
    let path = format!("/home/x/{}Every connection is refused.", "\n".repeat(180));
    {
        let mut state = daemon.0.lock().unwrap();
        state.open = vec![prompt("1")];
        state.persist_error = format!("cannot resolve {path}");
    }
    let mut engine = Engine::new().unwrap();
    let mut painter = painter();
    let serving = tokio::runtime::Runtime::new().unwrap();
    let mut window = serving.block_on(async {
        daemon.serve(&socket);
        let out = Box::new(std::io::sink());
        let (mut window, _) = PromptWindow::new(Startup::default(), out);
        window.app.socket_path = socket;
        engine.update(&mut window, Message::App(ForApp::Reconnect));
        let said = async {
            while window.outcomes.is_empty() {
                let message = engine.next().await;
                engine.update(&mut window, message);
                let card = window.app.prompts.first().filter(|card| !card.submitting);
                if let Some(answer) = card.map(allow) {
                    engine.update(&mut window, Message::App(answer));
                }
            }
            window
        };
        let limit = Duration::from_secs(20);
        tokio::time::timeout(limit, said).await.expect("said")
    });
    let outcome = window.outcomes.front().unwrap();
    assert!(outcome.text.contains("cannot resolve /home/x/\\n"));
    assert!(!outcome.text.contains('\n'), "{}", outcome.text);
    assert!(painter.size(&window).unwrap().height < painter.tallest());
    // Whatever comes through, the panel stays as large as a card at most.
    window.outcomes[0].text = path;
    assert!(painter.size(&window).unwrap().height < painter.tallest());
}

/// The language and the text size are the whole process's, and other tests
/// run beside this one: it runs itself again, alone.
#[test]
fn every_card_fits_in_every_language_font_and_text_size() {
    const ALONE: &str = "CFC_TEST_ALONE";
    if std::env::var_os(ALONE).is_none() {
        let this = std::thread::current().name().unwrap().to_string();
        let done = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &this, "--nocapture"])
            .env(ALONE, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&done.stderr);
        assert!(done.status.success(), "{said}");
        assert!(String::from_utf8_lossy(&done.stdout).contains("1 passed"));
        return;
    }
    use crate::preferences::{Config, Language};
    use colony_ui::{FontSize, TextSize};
    load_fonts();
    for language in [Language::En, Language::Fr] {
        for font_size in [FontSize::Small, FontSize::Default, FontSize::Large] {
            for text_size in [TextSize::Default, TextSize::XLarge] {
                for dyslexia_font in [false, true] {
                    let mut config = Config {
                        language,
                        ..Config::default()
                    };
                    config.standard.font_size = font_size;
                    config.standard.text_size_a11y = text_size;
                    config.standard.dyslexia_font = dyslexia_font;
                    config.apply();
                    let case = format!("{language:?} {font_size:?} {text_size:?} {dyslexia_font}");
                    card::tests::check_every_card(&case);
                    crate::views::prompts::tests::check_incoming_cards(&case);
                    crate::views::rules::tests::check_incoming_forms(&case);
                    crate::views::blocked::tests::check_incoming_rows(&case);
                    crate::views::incoming::tests::check_tab(&case);
                    crate::views::sidebar::tests::check_names(&case);
                    crate::views::stats::tests::check_policy(&case);
                    crate::views::preferences::tests::check_unanswered(&case);
                }
            }
        }
    }
    assert_eq!(t("card_allow"), "Autoriser", "the last language");
}
