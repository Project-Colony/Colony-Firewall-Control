//! What the prompt window shows (see `crate::prompt_window`): one card, about
//! 400 px wide, for the prompt that waited longest.
//!
//! The window stands in a corner of the screen by its bottom edge, and the
//! buttons are at the bottom of the card. So a card that needs a line more
//! than another grows upward and its buttons stay where they were. None is
//! taller than [`tallest`].
//!
//! The program chooses its file's name and path, and whoever owns a domain the
//! name of the destination. Each of them has a line of its own, is made safe
//! as in the app, and is cut to that line with "..." where something is left
//! out: nothing of it is hidden without a sign. Nothing of it is drawn outside
//! that line either (see [`foreign`]).

use cfc_client::{convert, proto};
use colony_ui::Palette;
use iced::advanced::graphics::text::Paragraph;
use iced::advanced::text::{Paragraph as _, Text};
use iced::widget::{
    button, column, container, mouse_area, progress_bar, row, stack, text::Wrapping, Space,
};
use iced::{Alignment, Border, Color, Element, Length, Padding, Size};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;

use super::prompts::{self, PromptAction};
use crate::app::PromptCard;
use crate::format;
use crate::i18n::{t, t_fmt};
use crate::icons::{self, Icons};
use crate::prompt_window::Message;
use crate::theme::{self, sz, ui_text, ui_text_bold};

// Every length here is at a text scale of 1.0 and grows with it: see `px`.

/// The card's width.
const WIDTH: f32 = 400.0;

/// The radius of its corners, the same at every scale.
pub const RADIUS: f32 = 14.0;

/// The side of the program's icon.
pub const ICON: f32 = 52.0;

/// Between the edge and what the card holds.
const EDGE: f32 = 17.0;

/// Between the icon, the name and the clock.
const GAP: f32 = 13.0;

/// The column of the seconds left and of "1 of 3".
const CLOCK: f32 = 62.0;

/// Between the edge of the destination's box and its text.
const BOX_EDGE: f32 = 12.0;

/// The most lines of a note or of the reason of a failed answer. Our own words
/// need no more, in the widest font either.
const NOTE_LINES: usize = 4;

/// The height of a line, in sizes of its letters.
const LINE_HEIGHT: f32 = 1.3;

/// No line has room for more characters than this. A text with more is cut
/// before it is measured.
const LINE_MAX_CHARS: usize = 256;

pub struct Args<'a> {
    pub card: &'a PromptCard,
    /// How many prompts wait, this one included.
    pub queue: usize,
    pub status: Option<&'a proto::StatusResponse>,
    pub rules: &'a [proto::RuleInfo],
    pub icons: &'a Icons,
    pub now_ms: i64,
    /// Why the last answer to this prompt did not go through.
    pub failure: Option<&'a str>,
    /// "Details" was pressed for this prompt already.
    pub opened: bool,
    /// Counts how often the card changed or moved: see [`forget_presses`].
    pub turn: u8,
    pub frame: Frame,
}

/// How the window shows the card.
#[derive(Debug, Clone, Copy)]
pub struct Frame {
    /// Its corners cannot be cut.
    pub square: bool,
    /// `Shrink` to learn how tall the card is, then `Fill`: a window is a
    /// whole number of pixels tall.
    pub height: Length,
}

/// The card's width in the user's text size.
pub fn width() -> f32 {
    px(WIDTH).ceil()
}

fn px(base: f32) -> f32 {
    base * colony_ui::font_scale()
}

pub fn view(args: Args<'_>) -> Element<'_, Message> {
    let Args {
        card,
        status,
        now_ms,
        ..
    } = args;
    let ev = &card.event;
    // A bar shrinking on every tick is motion (see `prompts::countdown_row`).
    let bar: Element<'_, Message> = if colony_ui::effects_enabled() {
        let (left, style) = prompts::countdown(ev, status, now_ms);
        progress_bar(0.0..=1.0, left)
            .girth(px(4.0))
            .style(move |theme| progress_bar::Style {
                border: Border::default(),
                ..style(theme)
            })
            .into()
    } else {
        Space::new().height(px(4.0)).into()
    };
    let (turn, frame) = (args.turn, args.frame);
    let body = column![
        head(&args),
        destination(ev),
        behind(ev),
        note(&args),
        // Not the texts above: at each change of `turn` they would be shaped
        // again, and while that takes a second the buttons are held again.
        forget_presses(column![answers(&args), below(&args)].into(), turn),
    ]
    .padding(Padding::new(px(EDGE)).top(px(15.0)).bottom(px(11.0)));
    panel(column![bar, body].into(), frame)
}

/// What became of an answer that did not do what its button says, about a
/// prompt that is over: there is no card left to say it on.
pub fn outcome<'a>(about: &str, text: &str, frame: Frame) -> Element<'a, Message> {
    let room = width() - px(2.0 * EDGE);
    let ink = Palette::TEXT_SECONDARY();
    panel(
        column![
            foreign(about, true, sz(14), room, Cut::Middle, None),
            foreign(text, false, sz(12), room, Cut::Lines, Some(ink)),
        ]
        .spacing(px(6.0))
        .padding(px(EDGE))
        .into(),
        frame,
    )
}

/// Calls `measure` with the tallest card there can be: it has every line, and
/// its note as many as a note may have.
pub fn tallest<T>(measure: impl FnOnce(Element<'_, Message>) -> T) -> T {
    let event = proto::PromptEvent {
        process: Some(proto::ProcessInfo {
            exe: "/x".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let (card, icons) = (PromptCard::new(event, 0), Icons::default());
    measure(view(Args {
        card: &card,
        queue: 1,
        status: None,
        rules: &[],
        icons: &icons,
        now_ms: 0,
        failure: Some(&["x"; NOTE_LINES].join("\n")),
        opened: false,
        turn: 0,
        frame: Frame {
            square: false,
            height: Length::Shrink,
        },
    }))
}

/// The window's surface. Its edge is drawn over the countdown bar, which runs
/// from one side to the other.
fn panel(content: Element<'_, Message>, frame: Frame) -> Element<'_, Message> {
    let edge = move |_: &iced::Theme| container::Style {
        border: Border {
            color: Palette::BORDER_SUBTLE(),
            width: 1.0,
            radius: if frame.square { 0.0 } else { RADIUS }.into(),
        },
        ..Default::default()
    };
    let content = container(content)
        .width(width())
        .height(frame.height)
        .clip(true)
        .style(theme::prompt_window);
    stack![
        content,
        container(Space::new()).center(Length::Fill).style(edge)
    ]
    .into()
}

/// `content`, whose buttons forget at each change of `turn` a press that has
/// not been released.
///
/// iced keeps what it knows of a widget while the widget in its place has the
/// same type, and a disabled button keeps a press it saw before. Held for a
/// second while the card changed, that press answered the next program. A key
/// does not help: iced compares them only when the number of children changes.
/// So each bit of `turn` picks one of two types, and a frame that comes after
/// several changes still differs from the last one.
fn forget_presses(content: Element<'_, Message>, turn: u8) -> Element<'_, Message> {
    (0..u8::BITS).fold(content, |content, bit| {
        if turn >> bit & 1 == 1 {
            column![content].into()
        } else {
            mouse_area(content).into()
        }
    })
}

/// The icon, the program's name and what it wants; then the seconds left and
/// how many prompts wait, in a column of their own.
fn head<'a>(args: &Args<'a>) -> Element<'a, Message> {
    let ev = &args.card.event;
    let room = width() - px(2.0 * EDGE + ICON + CLOCK + 2.0 * GAP);

    // Asked for every card, as in the app.
    let icon = cfc_client::app_icon::vouched_exe(ev).and_then(|exe| args.icons.get(exe));
    let name = known(ev).map_or_else(|| t("card_unknown").to_string(), convert::process_display);
    let inbound = proto::Direction::Inbound as i32;
    let wants = if args.card.submitting {
        "card_answering"
    } else if ev
        .connection
        .as_ref()
        .is_some_and(|c| c.direction == inbound)
    {
        "prompt_incoming"
    } else if ev.cannot_allow_program && known(ev).is_some() {
        "card_unidentified"
    } else {
        "card_wants"
    };
    let what = column![
        foreign(&name, true, sz(20), room, Cut::End, None),
        whole(t(wants), false, sz(13), room).color(Palette::TEXT_SECONDARY()),
    ]
    .width(room);

    let ink = theme::hint_on(Palette::BG_CARD());
    let clock = |text: String| line(text, false, sz(12)).color(ink);
    let left = format::remaining_secs(ev.deadline_unix_ms, args.now_ms);
    let clock = column![clock(left.map_or_else(String::new, |s| format!("{s} s")))]
        .extend((args.queue > 1).then(|| {
            let count = args.queue.to_string();
            clock(t_fmt("card_queue", &[("count", &count)])).into()
        }))
        .width(px(CLOCK))
        .spacing(px(2.0))
        .align_x(Alignment::End);

    row![place(icon), what, clock]
        .spacing(px(GAP))
        .align_y(Alignment::Center)
        .into()
}

/// The icon, or the neutral symbol in a frame of the same size.
fn place<'a>(icon: Option<&iced::widget::image::Handle>) -> Element<'a, Message> {
    if icon.is_some() {
        return icons::place(icon, ICON);
    }
    let frame = |_: &iced::Theme| container::Style {
        border: Border {
            color: Palette::BORDER_SUBTLE(),
            width: 2.0,
            radius: 10.0.into(),
        },
        ..Default::default()
    };
    let symbol = icons::place(None, icons::SIDE);
    container(symbol).center(px(ICON)).style(frame).into()
}

/// Where the connection goes, in a box of its own: the name, then the address,
/// the port and how far to trust the name. The address gives way first.
fn destination<'a>(ev: &proto::PromptEvent) -> Element<'a, Message> {
    let room = width() - px(2.0 * (EDGE + BOX_EDGE));
    let (name, facts) = match &ev.connection {
        Some(c) => {
            let port = if c.dst_port == 0 {
                convert::protocol_label(c.protocol).to_string()
            } else {
                t_fmt("card_port", &[("port", &c.dst_port.to_string())])
            };
            let note = prompts::name_note(&c.dst_host, c.dst_host_verified);
            let note = note.trim_matches(['(', ')']);
            let host = convert::display_safe(&c.dst_host);
            match (host.is_empty(), c.dst_ip.is_empty()) {
                (true, true) => (t("card_unknown_target").to_string(), port),
                (true, false) => (c.dst_ip.clone(), port),
                (false, true) => (host, format!("{port} · {note}")),
                (false, false) => {
                    let rest = format!(" · {port} · {note}");
                    let left = room - text_width(&rest, false, sz(11));
                    let ip = fit(&c.dst_ip, false, sz(11), left, Cut::Middle);
                    (host, format!("{ip}{rest}"))
                }
            }
        }
        None => (t("card_unknown_target").to_string(), String::new()),
    };
    let ink = theme::hint_on(theme::destination_fill());
    let text = column![
        // Whoever owns the domain chooses everything before its end.
        foreign(&name, true, sz(15), room, Cut::Start, None),
        foreign(&facts, false, sz(11), room, Cut::Middle, Some(ink)),
    ]
    .spacing(px(2.0));
    container(
        container(text)
            .padding([px(9.0), px(BOX_EDGE)])
            .width(Length::Fill)
            .clip(true)
            .style(theme::destination),
    )
    .padding(Padding::ZERO.top(px(13.0)).bottom(px(11.0)))
    .into()
}

/// What waits behind the connection shown, and the program's file. The middle
/// of a long path gives way: its start says where the file is and its end
/// which one it is, and without either one path can pass for another.
fn behind<'a>(ev: &proto::PromptEvent) -> Element<'a, Message> {
    let room = width() - px(2.0 * EDGE);
    let path = known(ev).map(|p| {
        let path = convert::display_safe(&under_home(&p.exe, std::env::home_dir().as_deref()));
        let ink = theme::hint_on(Palette::BG_CARD());
        foreign(&path, false, sz(11), room, Cut::Middle, Some(ink))
    });
    let others = whole(&prompts::others_line(ev), false, sz(12), room);
    column![others.color(Palette::TEXT_SECONDARY())]
        .extend(path)
        .spacing(px(3.0))
        .into()
}

/// What the answers do, or why one is missing. Text of ours, which may wrap;
/// only a rule's name and the reason of a failure come from elsewhere.
fn note<'a>(args: &Args<'_>) -> Element<'a, Message> {
    let ev = &args.card.event;
    let warning = args
        .failure
        .map(str::to_string)
        .or_else(|| prompts::undecided_warning(ev, args.rules));
    let (text, ink) = match warning {
        Some(text) => (text, Palette::ERROR()),
        None => (what_answers_do(args), theme::hint_on(Palette::BG_CARD())),
    };
    let room = width() - px(2.0 * EDGE);
    container(foreign(&text, false, sz(11), room, Cut::Lines, Some(ink)))
        .padding(Padding::ZERO.top(px(8.0)).bottom(px(12.0)))
        .into()
}

fn what_answers_do(args: &Args<'_>) -> String {
    let choices = prompts::choices(&args.card.event, args.status);
    let allows = choices.contains(&PromptAction::AllowProgram);
    let blocks = choices.contains(&PromptAction::BlockProgram);
    match (allows, blocks) {
        (true, _) if args.card.event.binds_to_hash => t("card_note_pinned").to_string(),
        (true, _) => t("card_note_rule").to_string(),
        (false, true) => t("card_note_once").to_string(),
        (false, false) => match quiet_secs(&choices) {
            0 => t("card_note_no_rule").to_string(),
            secs => t_fmt("card_note_no_rule_quiet", &[("time", &format::span(secs))]),
        },
    }
}

/// How long "Not now" lasts; 0 when the daemon forgets it at once.
fn quiet_secs(choices: &[PromptAction]) -> u32 {
    let mut seconds = choices.iter().filter_map(|choice| match choice {
        PromptAction::BlockForNow { quiet_secs } => Some(*quiet_secs),
        _ => None,
    });
    seconds.next().unwrap_or(0)
}

/// The two large buttons. A program that no rule can name has no Block, and
/// "Not now" takes its place.
fn answers<'a>(args: &Args<'_>) -> Element<'a, Message> {
    let choices = prompts::choices(&args.card.event, args.status);
    let blocks = choices.contains(&PromptAction::BlockProgram);
    let room = (width() - px(2.0 * EDGE + 10.0)) / 2.0 - px(12.0);
    row(choices.into_iter().filter_map(|choice| {
        let (label, fill) = match choice {
            PromptAction::AllowProgram => (t("card_allow"), Palette::SUCCESS()),
            PromptAction::AllowConnection => (t("prompt_action_allow_once"), Palette::SUCCESS()),
            PromptAction::BlockProgram => (t("card_block"), Palette::ERROR()),
            PromptAction::BlockForNow { .. } if !blocks => {
                (t("card_not_now"), theme::not_now_fill())
            }
            _ => return None,
        };
        let label = whole(label, true, sz(14), room);
        let answer = button(container(label).center(Length::Fill))
            .width(Length::Fill)
            .height(px(44.0))
            .padding(0)
            .clip(true)
            .on_press_maybe(press(args, choice))
            .style(move |_, status| theme::answer(fill, status));
        Some(answer.into())
    }))
    .spacing(px(10.0))
    .into()
}

/// The quieter line: "Not now" with how long it lasts, and "Details".
fn below<'a>(args: &Args<'_>) -> Element<'a, Message> {
    let choices = prompts::choices(&args.card.event, args.status);
    let secs = quiet_secs(&choices);
    let quiet = |label: Element<'a, Message>, press: Option<Message>| {
        button(label)
            .padding([px(5.0), px(6.0)])
            .on_press_maybe(press)
            .style(theme::quiet_answer)
    };
    let not_now = choices.contains(&PromptAction::BlockProgram).then(|| {
        let time = (secs > 0).then(|| {
            let time = line(format::span(secs), false, sz(11));
            // As pale as the button while that waits.
            let ink = args
                .card
                .armed(args.now_ms)
                .then(|| theme::hint_on(Palette::BG_CARD()));
            time.color_maybe(ink).into()
        });
        let label = row![line(t("card_not_now"), false, sz(12))]
            .extend(time)
            .spacing(px(7.0))
            .align_y(Alignment::Center);
        let choice = PromptAction::BlockForNow { quiet_secs: secs };
        quiet(label.into(), press(args, choice))
    });
    let open = args.card.armed(args.now_ms) && !args.opened;
    let details = quiet(
        line(t("card_details"), false, sz(12)).into(),
        open.then(|| Message::Details(args.card.event.prompt_id.clone())),
    );
    row![]
        .push(not_now)
        .push(Space::new().width(Length::Fill))
        .push(details)
        .padding(Padding::ZERO.top(px(7.0)))
        .into()
}

/// What the button of `choice` sends once the card may be answered.
fn press(args: &Args<'_>, choice: PromptAction) -> Option<Message> {
    prompts::submit(choice, &args.card.event)
        .filter(|_| args.card.armed(args.now_ms))
        .map(Message::App)
}

fn known(ev: &proto::PromptEvent) -> Option<&proto::ProcessInfo> {
    ev.process.as_ref().filter(|p| !p.exe.is_empty())
}

/// `exe` with `~` for the user's home directory. An executable's path starts
/// at the root, so no other file is written that way.
fn under_home(exe: &str, home: Option<&Path>) -> String {
    home.filter(|home| home.parent().is_some())
        .and_then(|home| Path::new(exe).strip_prefix(home).ok())
        .and_then(Path::to_str)
        .map_or_else(|| exe.to_string(), |rest| format!("~/{rest}"))
}

/// One line that never wraps.
fn line<'a>(text: impl Into<String>, bold: bool, size: f32) -> iced::widget::Text<'a> {
    let text = text.into();
    if bold {
        ui_text_bold(text)
    } else {
        ui_text(text)
    }
    .size(size)
    .wrapping(Wrapping::None)
}

/// Which part of a text gives way when it is too long for its line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Cut {
    End,
    Start,
    Middle,
    /// The end, after [`NOTE_LINES`] lines.
    Lines,
}

/// A text that somebody else chose, or may have: cut as by [`fit`], and drawn
/// nowhere but in its own lines. Marks stacked on a letter are as high as a
/// program likes and have no width, so they would be drawn over our words.
///
/// The renderer cuts a text only when its place is smaller than the text, not
/// when a letter leaves both. Hence a place a hair less high than its text.
fn foreign<'a>(
    text: &str,
    bold: bool,
    size: f32,
    room: f32,
    cut: Cut,
    ink: Option<Color>,
) -> Element<'a, Message> {
    let (text, height) = fitted(text, bold, size, room, cut);
    let text = line(text, bold, size)
        .wrapping(wrapping(cut))
        .color_maybe(ink);
    container(text).height(height - 0.1).clip(true).into()
}

fn wrapping(cut: Cut) -> Wrapping {
    match cut {
        Cut::Lines => Wrapping::WordOrGlyph,
        _ => Wrapping::None,
    }
}

/// `text`, cut to `room` as it is drawn: a program may be named in letters
/// twice as wide as ours, and a line cut by the edge of the card would look
/// like the whole of it.
fn fit(text: &str, bold: bool, size: f32, room: f32, cut: Cut) -> String {
    fitted(text, bold, size, room, cut).0
}

/// [`fit`], with the height it takes.
///
/// Remembered, because a card is drawn several times a second and measuring
/// costs up to 0.2 s for letters that no font of the machine has.
fn fitted(text: &str, bold: bool, size: f32, room: f32, cut: Cut) -> (String, f32) {
    type Key = (String, iced::Font, u32, u32, Cut);
    const KEPT: usize = 64;
    thread_local! {
        static FITTED: RefCell<HashMap<Key, (String, f32)>> = RefCell::default();
    }
    let font = if bold {
        theme::bold_font()
    } else {
        colony_ui::ui_font()
    };
    let key = (text.to_string(), font, size.to_bits(), room.to_bits(), cut);
    FITTED.with_borrow_mut(|fitted| {
        if fitted.len() >= KEPT && !fitted.contains_key(&key) {
            fitted.clear();
        }
        let measured = fitted.entry(key);
        measured
            .or_insert_with(|| {
                let text = measure_and_cut(text, bold, size, room, cut);
                let height = text_size(&text, bold, size, room, wrapping(cut)).height;
                (text, height)
            })
            .clone()
    })
}

fn measure_and_cut(text: &str, bold: bool, size: f32, room: f32, cut: Cut) -> String {
    let letters: Vec<char> = text.chars().collect();
    let lines = match cut {
        Cut::Lines => NOTE_LINES,
        _ => 1,
    };
    let most = lines * LINE_MAX_CHARS;
    let fits = |text: &str| {
        let taken = text_size(text, bold, size, room, wrapping(cut));
        taken.width <= room && taken.height < (lines as f32 + 0.5) * LINE_HEIGHT * size
    };
    if letters.len() <= most && fits(text) {
        return text.to_string();
    }
    let part = |kept: usize| {
        let (head, tail) = match cut {
            Cut::End | Cut::Lines => (kept, 0),
            Cut::Start => (0, kept),
            Cut::Middle => (kept.div_ceil(2), kept / 2),
        };
        let head: String = letters[..head].iter().collect();
        let tail: String = letters[letters.len() - tail..].iter().collect();
        format!("{head}...{tail}")
    };
    // The most letters that fit. None does when `room` is not even three dots.
    let (mut fit, mut over) = (0, letters.len().min(most) + 1);
    while over - fit > 1 {
        let middle = (fit + over) / 2;
        if fits(&part(middle)) {
            fit = middle;
        } else {
            over = middle;
        }
    }
    part(fit)
}

/// One line of our own words. They are not cut: in a font as wide as
/// OpenDyslexic they get smaller letters, in a line as high as any other.
fn whole<'a>(text: &str, bold: bool, size: f32, room: f32) -> iced::widget::Text<'a> {
    let fits = size * (room / text_width(text, bold, size)).min(1.0);
    line(text, bold, fits).line_height(iced::Pixels(size * LINE_HEIGHT))
}

fn text_width(text: &str, bold: bool, size: f32) -> f32 {
    text_size(text, bold, size, f32::INFINITY, Wrapping::None).width
}

fn text_size(text: &str, bold: bool, size: f32, room: f32, wrapping: Wrapping) -> Size {
    Paragraph::with_text(Text {
        content: text,
        bounds: Size::new(room, f32::INFINITY),
        size: size.into(),
        line_height: LINE_HEIGHT.into(),
        font: if bold {
            theme::bold_font()
        } else {
            colony_ui::ui_font()
        },
        align_x: Default::default(),
        align_y: iced::alignment::Vertical::Top,
        shaping: Default::default(),
        wrapping,
    })
    .min_bounds()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::app::Message as ForApp;

    fn status() -> proto::StatusResponse {
        proto::StatusResponse {
            groups_prompts: true,
            quiet_seconds: 600,
            prompt_timeout_secs: 60,
            ..Default::default()
        }
    }

    fn alone() -> proto::PromptEvent {
        proto::PromptEvent {
            prompt_id: "1".into(),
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
            deadline_unix_ms: 60_000,
            waiting_connections: 1,
            process_count: 1,
            ..Default::default()
        }
    }

    /// Everything a program, or whoever owns a domain, can make long.
    fn hostile() -> proto::PromptEvent {
        let mut ev = alone();
        let wide = "\u{3000}\u{6f22}".repeat(80);
        ev.process.as_mut().unwrap().exe =
            format!("/home/x/usr/lib/firefox/firefox{wide}/firefox{wide}\n\u{202e}x");
        let connection = ev.connection.as_mut().unwrap();
        connection.dst_host = format!("www.mozilla.org.{}evil.example", "cdn-edge.".repeat(25));
        connection.dst_ip = "2001:db8:1111:2222:3333:4444:5555:6666".into();
        connection.dst_port = 65_535;
        ev
    }

    fn crowded(ev: &proto::PromptEvent) -> proto::PromptEvent {
        proto::PromptEvent {
            waiting_connections: 4_000_000_000,
            process_count: 256,
            ..ev.clone()
        }
    }

    fn cannot(mut ev: proto::PromptEvent, allow: bool, block: bool) -> proto::PromptEvent {
        ev.cannot_allow_program = allow;
        ev.cannot_block_program = block;
        ev
    }

    struct Shown {
        queue: usize,
        submitting: bool,
        failure: Option<String>,
        now_ms: i64,
    }

    const ARMED: Shown = Shown {
        queue: 1,
        submitting: false,
        failure: None,
        now_ms: 5_000,
    };

    fn with_card<T>(
        ev: &proto::PromptEvent,
        shown: &Shown,
        look: impl FnOnce(Element<'_, Message>) -> T,
    ) -> T {
        // With the system's fonts a text is as wide as the machine decides.
        crate::prompt_window::load_fonts();
        let mut card = PromptCard::new(ev.clone(), 0);
        card.submitting = shown.submitting;
        look(view(Args {
            card: &card,
            queue: shown.queue,
            status: Some(&status()),
            rules: &[],
            icons: &Icons::default(),
            now_ms: shown.now_ms,
            failure: shown.failure.as_deref(),
            opened: false,
            turn: 0,
            frame: Frame {
                square: false,
                height: Length::Shrink,
            },
        }))
    }

    /// The bounds of every part of a card, texts included.
    fn parts(ev: &proto::PromptEvent, shown: &Shown) -> Vec<iced::Rectangle> {
        fn walk(layout: iced::advanced::Layout<'_>, into: &mut Vec<iced::Rectangle>) {
            into.push(layout.bounds());
            layout.children().for_each(|child| walk(child, into));
        }
        let node = with_card(ev, shown, |card| crate::views::lay_out(card, width()));
        let mut parts = Vec::new();
        walk(iced::advanced::Layout::new(&node), &mut parts);
        parts
    }

    /// The texts of a card and where they are drawn.
    pub(crate) fn texts(ev: &proto::PromptEvent) -> Vec<(iced::Rectangle, String)> {
        use iced::advanced::{layout::Limits, widget::operation::Operation, widget::Tree, Layout};
        #[derive(Default)]
        struct Texts(Vec<(iced::Rectangle, String)>);
        impl Operation for Texts {
            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
            fn text(
                &mut self,
                _: Option<&iced::advanced::widget::Id>,
                bounds: iced::Rectangle,
                text: &str,
            ) {
                self.0.push((bounds, text.to_string()));
            }
        }
        with_card(ev, &ARMED, |mut card| {
            let renderer = crate::views::renderer();
            let mut tree = Tree::new(card.as_widget());
            let limits = Limits::new(Size::ZERO, Size::new(width(), f32::INFINITY));
            let node = card.as_widget_mut().layout(&mut tree, &renderer, &limits);
            let mut texts = Texts::default();
            card.as_widget_mut()
                .operate(&mut tree, Layout::new(&node), &renderer, &mut texts);
            texts.0
        })
    }

    /// Nothing leaves the card, and what changes while it is up moves nothing.
    /// Called for every language, font and text size.
    pub(crate) fn check_every_card(case: &str) {
        let tallest = tallest(|card| crate::views::lay_out(card, width()).size().height);
        for ev in [
            alone(),
            hostile(),
            cannot(alone(), true, false),
            cannot(hostile(), true, true),
            proto::PromptEvent {
                binds_to_hash: true,
                ..alone()
            },
            proto::PromptEvent {
                process: None,
                connection: None,
                ..cannot(alone(), true, true)
            },
            proto::PromptEvent {
                undecided_rule_id: "x".repeat(prompts::NAME_MAX_CHARS),
                ..alone()
            },
        ] {
            // No line is cut by the edge of its place: `fit` cuts it before,
            // and says so. Only a note may have several. Words of our own get
            // smaller letters (see `whole`).
            let ours = [
                "card_wants",
                "card_unidentified",
                "card_allow",
                "card_block",
                "card_not_now",
                "prompt_action_allow_once",
            ];
            let ours = ours.map(|key| t(key).to_string());
            let others = prompts::others_line(&ev);
            for (bounds, text) in texts(&ev) {
                let size = bounds.height / 1.3;
                let note = size > sz(20) + 0.1 || text.contains(' ') && text.len() > 60;
                assert!(!note || !text.ends_with("..."), "{case}: {text}");
                if note || ours.contains(&text) || text == others {
                    continue;
                }
                let needed = [false, true].map(|bold| text_width(&text, bold, size));
                let needed = needed[0].min(needed[1]);
                assert!(needed <= bounds.width + 1.0, "{case}: {text}");
            }
            let before = parts(&ev, &ARMED);
            for part in &before {
                let end = part.x + part.width;
                assert!(part.x >= 0.0 && end <= width() + 0.5, "{case}: {part:?}");
            }
            // Only the widths of the texts may differ.
            let heights = |parts: &[iced::Rectangle]| -> Vec<(f32, f32)> {
                parts.iter().map(|part| (part.y, part.height)).collect()
            };
            for shown in [
                ARMED,
                Shown { now_ms: 0, ..ARMED },
                Shown {
                    now_ms: 58_000,
                    submitting: true,
                    ..ARMED
                },
            ] {
                let after = parts(&crowded(&ev), &shown);
                assert_eq!(heights(&before), heights(&after), "{case}");
            }
            let many = Shown {
                queue: 128,
                ..ARMED
            };
            let height = |parts: &[iced::Rectangle]| parts[0].height;
            assert_eq!(height(&before), height(&parts(&ev, &many)), "{case}");
            // A failure adds lines above the buttons: the window stands on its
            // bottom edge, from which they keep their distance.
            let failed = Shown {
                failure: Some("x ".repeat(300)),
                ..ARMED
            };
            let failed = parts(&ev, &failed);
            // The last two parts are the edge drawn over the others.
            let last = |parts: &[iced::Rectangle]| height(parts) - parts[parts.len() - 3].y;
            assert!(height(&failed) >= height(&before), "{case}");
            // A window as tall as this holds every card, whatever the reason.
            for part in ["x ", "\n", "\u{fdfd}", "\u{6f22}"] {
                let failure = Some(part.repeat(300));
                let failed = parts(&ev, &Shown { failure, ..ARMED });
                assert!(height(&failed) <= tallest + 0.01, "{case}: {part:?}");
            }
            assert!((last(&before) - last(&failed)).abs() < 0.1, "{case}");
        }
    }

    fn fits(text: &str, room: f32) -> bool {
        text_width(text, false, 11.0) <= room
    }

    #[test]
    fn a_long_text_shows_where_it_was_cut_however_wide_its_letters_are() {
        crate::prompt_window::load_fonts();
        let short = "/usr/bin/curl";
        let path = "/usr/lib/firefox/firefox";
        let spaces = format!("{path}{}/evil", "\u{3000}".repeat(60));
        let letters = format!("{path}{}/evil", "\u{6f22}".repeat(4_000));
        for room in [60.0, 200.0, 366.0] {
            assert_eq!(fit(short, false, 5.0, room, Cut::End), short);
            for long in [&spaces, &letters] {
                let middle = fit(long, false, 11.0, room, Cut::Middle);
                assert!(middle.contains("..."), "{middle}");
                assert!(middle.starts_with("/u") && middle.ends_with('l'));
                let end = fit(long, false, 11.0, room, Cut::End);
                assert!(end.starts_with("/us") && end.ends_with("..."), "{end}");
                let start = fit(long, false, 11.0, room, Cut::Start);
                assert!(start.starts_with("...") && start.ends_with("evil"));
                assert!([middle, end, start].iter().all(|text| fits(text, room)));
            }
        }
        // As much as there is room for.
        let cut = fit(&"a".repeat(200), false, 11.0, 200.0, Cut::End);
        assert!(!fits(&format!("a{cut}"), 200.0), "{cut}");
        assert_eq!(fit("abc", false, 11.0, 0.0, Cut::Middle), "...");
    }

    /// Whoever asks must not be able to push our own words off the card.
    #[test]
    fn long_texts_leave_what_the_card_says_about_them_whole() {
        let texts: Vec<String> = texts(&hostile())
            .into_iter()
            .map(|(_, text)| text)
            .collect();
        let ends = |end: &str| texts.iter().any(|text| text.ends_with(end));
        assert!(ends("6666 · port 65535 · unverified name"), "{texts:?}");
        assert!(
            ends("cdn-edge.evil.example") && ends("\\u{202e}x"),
            "{texts:?}"
        );
        for ours in ["wants to connect", "55 s", "No other connection"] {
            assert!(texts.iter().any(|text| text == ours), "{ours}: {texts:?}");
        }
        assert!(texts.iter().all(|text| !text.contains('\n')));
    }

    #[test]
    fn a_home_directory_is_shortened_and_nothing_else() {
        let home = Some(Path::new("/home/alex"));
        assert_eq!(under_home("/home/alex/bin/x", home), "~/bin/x");
        for exe in ["/usr/bin/curl", "/home/alexis/x", "/home/x/~/y"] {
            assert_eq!(under_home(exe, home), exe);
        }
        assert_eq!(under_home("/usr/bin/x", Some(Path::new("/"))), "/usr/bin/x");
        assert_eq!(under_home("/usr/bin/x", None), "/usr/bin/x");
    }

    /// The answers of a card, whether each stores a rule, and "Details".
    fn offers(ev: &proto::PromptEvent, shown: &Shown) -> Vec<(proto::Action, bool, bool)> {
        let clicks = with_card(ev, shown, |card| crate::views::clicks(card, width()));
        let mut offers = Vec::new();
        for click in clicks {
            if let Message::App(ForApp::SubmitVerdict {
                action,
                scope,
                keep_quiet,
                ..
            }) = click
            {
                let offer = (action, scope.is_some(), keep_quiet);
                if !offers.contains(&offer) {
                    offers.push(offer);
                }
            }
        }
        offers
    }

    #[test]
    fn a_card_offers_only_what_the_daemon_can_do_and_only_once_armed() {
        use proto::Action::{Allow, Deny};
        let not_now = (Deny, false, true);
        let plain = [(Allow, true, false), (Deny, true, false), not_now];
        assert_eq!(offers(&alone(), &ARMED), plain);
        let once = [(Allow, false, false), (Deny, true, false), not_now];
        assert_eq!(offers(&cannot(alone(), true, false), &ARMED), once);
        let nameless = [(Allow, false, false), not_now];
        assert_eq!(offers(&cannot(alone(), true, true), &ARMED), nameless);
        let unknown = proto::PromptEvent {
            process: None,
            ..alone()
        };
        assert_eq!(offers(&unknown, &ARMED), nameless);

        for shown in [
            Shown {
                now_ms: 900,
                ..ARMED
            },
            Shown {
                submitting: true,
                ..ARMED
            },
        ] {
            let sent = with_card(&alone(), &shown, |card| crate::views::clicks(card, width()));
            assert!(sent.is_empty(), "{sent:?}");
        }
        let sent = with_card(&alone(), &ARMED, |card| crate::views::clicks(card, width()));
        assert!(sent
            .iter()
            .any(|m| matches!(m, Message::Details(id) if id == "1")));
    }
}
