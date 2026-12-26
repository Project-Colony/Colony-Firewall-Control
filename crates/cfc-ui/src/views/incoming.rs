//! The "Incoming connections" tab: what happens to them, the switch, what
//! other machines can reach here, and the panel before switching on.

use cfc_client::incoming::{refused, Refused};
use cfc_client::{convert, proto};
use colony_ui::{widgets, Palette, Typography};
use iced::widget::{button, column, container, row, scrollable, text::Wrapping, Id};
use iced::{Element, Length, Padding};
use proto::{InboundFrom, InboundListener};

use crate::app::Message;
use crate::format;
use crate::i18n::{t, t_fmt};
use crate::incoming::{self, Setup, Tone};
use crate::theme::{self, sz, ui_text, ui_text_bold};
use crate::views::blocked::receiver_name;
use crate::views::prompts::{detail_row, plain};

/// Around the page.
const PAGE_PADDING: f32 = 16.0;

/// Above and below the rows of the panel. The software renderer, which iced
/// takes where no GPU can be used, does not cut the text of a dropdown at the
/// edge of a scrolled list: half of the dropdown and half of its text stand
/// outside at most, and must not reach the buttons.
const LIST_MARGIN: f32 = 22.0;

/// Connections listed. A server on the internet has hundreds, and iced lays
/// all of them out after every message.
const SESSIONS_SHOWN: usize = 30;

pub struct Args<'a> {
    pub connected: bool,
    /// What the daemon says; `None` when it predates the question.
    pub status: Option<&'a proto::InboundStatus>,
    pub paused: bool,
    /// What listens here, and when that was read.
    pub list: Option<&'a (proto::ListInboundResponse, i64)>,
    /// Why it could not be read the last time.
    pub list_error: Option<&'a str>,
    /// A new list is on its way.
    pub reading: bool,
    /// The panel is open.
    pub setup: Option<&'a Setup>,
    /// "Switch off" was clicked and waits for its confirmation: since when the
    /// button that confirms it may be clicked.
    pub confirm_off: Option<i64>,
    /// False for a moment after something above moved the buttons.
    pub armed: bool,
    /// The daemon is switching, or waits for the password.
    pub switching: bool,
    pub rules: &'a [proto::RuleInfo],
    pub now_ms: i64,
}

/// The scrolled part of the panel, which goes back to its top when there is
/// something new to read there.
pub fn scrolled() -> Id {
    Id::new("incoming")
}

pub fn view<'a>(args: &Args<'a>) -> Element<'a, Message> {
    let body = match args.setup {
        Some(setup) => panel(args, setup),
        None => page(args),
    };
    container(body)
        .padding(PAGE_PADDING)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// `parts` below each other, scrolled.
fn in_a_list<'a>(parts: Vec<Element<'a, Message>>) -> Element<'a, Message> {
    let parts = column(parts)
        .spacing(10)
        .padding(Padding::ZERO.right(theme::SCROLLBAR_ROOM));
    scrollable(parts).id(scrolled()).height(Length::Fill).into()
}

fn small<'a>(text: impl Into<String>) -> iced::widget::Text<'a> {
    ui_text(text.into()).size(sz(11))
}

type Paint = fn(&iced::Theme) -> container::Style;

fn boxed<'a>(content: impl Into<Element<'a, Message>>, style: Paint) -> Element<'a, Message> {
    container(content)
        .padding(10)
        .width(Length::Fill)
        .style(style)
        .into()
}

/// A title and lines of text under it.
fn section<'a>(title: &'static str, lines: Vec<Element<'a, Message>>) -> Element<'a, Message> {
    column![ui_text_bold(t(title)).size(sz(13))]
        .extend(lines)
        .spacing(4)
        .into()
}

// --- The page ------------------------------------------------------------------

fn page<'a>(args: &Args<'a>) -> Element<'a, Message> {
    let mut parts = vec![state(args)];
    if let Some(status) = args.status.filter(|_| args.connected) {
        let warnings = incoming::warnings(args.paused, status);
        if !warnings.is_empty() {
            let lines = warnings.into_iter().map(|line| small(line).into());
            parts.push(boxed(column(lines).spacing(6), theme::banner_warn));
        }
        parts.push(listening(args));
        if let Some((list, _)) = args.list.filter(|(list, _)| !list.sessions.is_empty()) {
            parts.push(sessions(list, None));
        }
        let on = status.state() == proto::InboundState::On;
        // Without the daemon's own rules in the kernel these are refused too.
        if on && status.kernel_filter {
            let lines = [
                "in_open_intro",
                "in_open_answers",
                "in_open_dhcp",
                "in_open_guests",
            ];
            let lines = lines.map(|key| small(t(key)).into()).into();
            parts.push(section("in_open_title", lines));
        }
        if on && status.closed_ports_refused > 0 {
            let count = status.closed_ports_refused.to_string();
            let line = t_fmt("incoming_closed_ports", &[("n", &count)]);
            parts.push(small(line).into());
        }
    }
    parts.push(small(t("in_docker")).into());
    in_a_list(parts)
}

/// What happens to incoming connections, and the switch.
fn state<'a>(args: &Args<'a>) -> Element<'a, Message> {
    let said = incoming::headline(args.connected, args.status);
    let buttons = incoming::buttons(args.connected, args.status);
    let usable = buttons.usable && !args.switching;
    let (sign, style): (_, Paint) = match said.tone {
        Tone::Fine => ("", theme::banner_ok),
        Tone::Warning => ("⚠ ", theme::banner_warn),
        Tone::Alarm => ("⚠ ", theme::banner_err),
    };
    let decide = |label, press: Message, enabled: bool, style: ButtonStyle| {
        button(ui_text(t(label)).size(sz(12)))
            .padding([4, 12])
            .on_press_maybe(enabled.then_some(press))
            .style(style)
    };
    let switch = if let Some(armed_at) = args.confirm_off {
        // Where "Switch off" was, there is Cancel: the second click of a
        // double click changes nothing.
        let ready = usable && args.armed && args.now_ms >= armed_at;
        let off = Message::SwitchInboundOff;
        let cancel = Message::AskSwitchInboundOff(false);
        row![
            decide("in_switch_off", off, ready, button::danger),
            decide("editor_cancel", cancel, true, button::secondary),
        ]
    } else {
        // What is closed can be opened here while it filters too.
        let label = if incoming::is_on(args.status) {
            "in_allow_more"
        } else {
            "in_switch_on"
        };
        let on = decide(label, Message::OpenInboundSetup, usable, button::primary);
        let off = Message::AskSwitchInboundOff(true);
        let off = decide("in_switch_off", off, usable, button::secondary);
        row![on].push(buttons.off.then_some(off))
    };
    let consequence = args.confirm_off.map(|_| t("in_off_confirm"));
    boxed(
        column![
            ui_text_bold(format!("{sign}{}", said.title)).size(sz(16)),
            ui_text(said.text).size(sz(12)),
        ]
        .extend(consequence.map(|text| ui_text_bold(text).size(sz(12)).into()))
        .push(container(switch.spacing(8)).align_right(Length::Fill))
        .spacing(6),
        style,
    )
}

type ButtonStyle = fn(&iced::Theme, button::Status) -> button::Style;

/// What other machines could connect to, as it was when it was read.
fn listening<'a>(args: &Args<'a>) -> Element<'a, Message> {
    // Otherwise everybody gets in, or nobody whom a rule about a program
    // lets in. Then only the rule can be named, and nothing is "allowed".
    let on = args.status.map(|status| status.state()) == Some(proto::InboundState::On);
    let label = |allowed, rule| if on { allowed } else { rule };
    let rows = args.list.map(|(list, _)| {
        let rows = listeners(list, |listener| {
            let allowed = match listener.allowed_from() {
                _ if incoming::is_published(listener) => Some("in_published"),
                InboundFrom::Unspecified => {
                    let partly = incoming::is_open_in_part(listener, args.rules);
                    partly.then_some(label("in_allowed_partly", "in_rule_partly"))
                }
                InboundFrom::LocalNetwork => Some(label("in_allowed_local", "in_rule_local")),
                InboundFrom::Anywhere => Some(label("in_allowed_anywhere", "in_rule_anywhere")),
            };
            let allowed = allowed.map(|key| small(t(key)).into());
            let published = incoming::is_published(listener).then_some("in_published_note");
            let for_now = listener.allowed_for_now.then_some("in_for_now");
            listener_row(
                listener,
                allowed,
                published.or(for_now).into_iter().collect(),
            )
        });
        column(rows).spacing(8).into()
    });
    let lines = [reading_line(args)].into_iter().chain(rows);
    section("in_listening_title", lines.collect())
}

/// When the list was read, or why it was not, and the button to read it again.
fn reading_line<'a>(args: &Args<'a>) -> Element<'a, Message> {
    let line = match (args.list_error, args.list) {
        _ if args.reading => t("blocked_loading").to_string(),
        (Some(error), _) => t_fmt("in_read_failed", &[("error", error)]),
        (None, Some((_, at_ms))) => {
            let time = format::format_local_clock_ms(*at_ms);
            t_fmt("in_read_at", &[("time", &time)])
        }
        (None, None) => String::new(),
    };
    let again = button(small(t("in_read_again")))
        .padding([2, 8])
        .on_press_maybe((!args.reading && !args.switching).then_some(Message::ReadInbound))
        .style(button::secondary);
    row![container(small(line)).width(Length::Fill), again]
        .spacing(8)
        .align_y(iced::Alignment::Center)
        .into()
}

/// A row for each listener, the temporary ports at the end under their title.
fn listeners<'a>(
    list: &'a proto::ListInboundResponse,
    row: impl Fn(&'a InboundListener) -> Element<'a, Message>,
) -> Vec<Element<'a, Message>> {
    let listeners = incoming::in_order(list);
    if listeners.is_empty() {
        return vec![small(t("in_none")).into()];
    }
    let mut rows = Vec::with_capacity(listeners.len() + 1);
    let mut titled = false;
    for listener in listeners {
        if incoming::is_temporary(listener) && !titled {
            titled = true;
            let title = ui_text_bold(t("incoming_temporary")).size(sz(12));
            rows.push(container(title).padding([4, 0]).into());
        }
        rows.push(row(listener));
    }
    rows
}

/// One program that listens: its name, and beside it who may connect when that
/// is to be chosen; below, what it is and its ports. A path and a service's
/// name are chosen by whoever put the program there, so each has a column of
/// its own.
fn listener_row<'a>(
    listener: &InboundListener,
    who: Option<Element<'a, Message>>,
    notes: Vec<&'static str>,
) -> Element<'a, Message> {
    let process = listener.process.as_ref();
    let path = process.filter(|p| convert::exe_is_rule_scopable(&p.exe));
    let path = path.map(|p| plain(t("prompt_row_path"), convert::display_safe(&p.exe)));
    let service = process.map(|p| convert::display_safe(&p.service));
    let service = service.filter(|service| !service.is_empty());
    let service = service.map(|service| plain(t("prompt_row_service"), service));
    let ports = plain(t("in_row_ports"), incoming::ports_label(&listener.ports));
    let rows = path.into_iter().chain(service).chain([ports]);
    let name = ui_text_bold(receiver_name(process, listener.owner()))
        .size(sz(13))
        .wrapping(Wrapping::WordOrGlyph)
        .width(Length::Fill);
    let head = row![name]
        .extend(who)
        .spacing(10)
        .align_y(iced::Alignment::Center);
    boxed(
        column![head]
            .extend(rows.map(detail_row))
            .extend(notes.into_iter().map(|note| small(t(note)).into()))
            .spacing(3),
        theme::panel,
    )
}

/// Who is connected now. In the panel, which of them could not come back with
/// the choices made there.
fn sessions<'a>(
    list: &proto::ListInboundResponse,
    setup: Option<(&Setup, &[proto::RuleInfo])>,
) -> Element<'a, Message> {
    let mut lines: Vec<Element<'a, Message>> = Vec::new();
    for session in list.sessions.iter().take(SESSIONS_SHOWN) {
        let mut listeners = list.listeners.iter();
        let listener = listeners.find(|l| l.id == session.listener_id);
        let program = listener.map_or_else(
            || t("unknown").to_string(),
            |l| receiver_name(l.process.as_ref(), l.owner()),
        );
        let line = t_fmt(
            "in_session",
            &[
                ("peer", &session.peer_ip),
                ("program", &program),
                ("port", &session.port.to_string()),
            ],
        );
        let lost = setup.is_some_and(|(setup, rules)| !setup.comes_back(session, list, rules));
        let lost = lost.then(|| {
            let line = small(t("in_session_lost")).color(Palette::ERROR());
            container(line).padding(Padding::ZERO.left(12)).into()
        });
        lines.push(
            column![small(line).wrapping(Wrapping::WordOrGlyph)]
                .extend(lost)
                .into(),
        );
    }
    let others = list.sessions.len().saturating_sub(SESSIONS_SHOWN);
    if others > 0 {
        let line = t_fmt("in_sessions_more", &[("count", &others.to_string())]);
        lines.push(small(line).into());
    }
    section("in_sessions_title", lines)
}

// --- The panel before switching on -----------------------------------------------

fn panel<'a>(args: &Args<'a>, setup: &Setup) -> Element<'a, Message> {
    // While the daemon switches or a new list comes, and for a moment after,
    // nothing here can be changed.
    let held = args.switching || args.reading || args.now_ms < setup.armed_at_ms;
    let list = args.list.map(|(list, _)| list);
    let usable = incoming::buttons(args.connected, args.status).usable;
    let ready = list.is_some_and(|list| args.list_error.is_none() && setup.is_ready(list));
    let confirm = t(if args.switching {
        "in_switching"
    } else if incoming::is_on(args.status) {
        "editor_save"
    } else if setup.accepts_a_loss() {
        "in_confirm_loss"
    } else {
        "in_confirm"
    });
    let switch_on = Message::SwitchInboundOn;
    let buttons = row![
        button(ui_text(t("editor_cancel")).size(sz(12)))
            .padding([4, 10])
            .on_press_maybe((!args.switching).then_some(Message::CloseInboundSetup))
            .style(button::secondary),
        button(ui_text(confirm).size(sz(12)))
            .padding([4, 12])
            .on_press_maybe((ready && usable && args.armed && !held).then_some(switch_on))
            .style(button::primary),
    ]
    .spacing(8);
    let top = column![
        ui_text(t("in_setup_title")).size(sz(18)),
        small(t("in_password")),
        container(buttons).align_right(Length::Fill),
    ]
    .spacing(6);

    let mut parts = Vec::new();
    if !usable {
        // Why the button is pale: the kernel could not be read just now.
        let said = incoming::headline(args.connected, args.status);
        parts.push(boxed(small(said.text), theme::banner_warn));
    }
    if let Some(error) = &setup.error {
        let line = small(error.clone()).wrapping(Wrapping::WordOrGlyph);
        parts.push(boxed(line, theme::banner_err));
    }
    if !setup.losses.is_empty() {
        parts.push(losses(setup, held));
    }
    if let Some(list) = list {
        if list.incomplete {
            parts.push(boxed(small(t("in_incomplete")), theme::banner_err));
        }
        parts.push(ui_text(t("in_setup_intro")).size(sz(12)).into());
        parts.push(small(t("in_docker")).into());
    }
    parts.push(reading_line(args));
    if let Some(list) = list {
        parts.extend(listeners(list, |listener| {
            let choice = choice(setup, listener, held);
            let choice = match for_good(setup, listener, held) {
                Some(stays) => column![choice, stays]
                    .spacing(4)
                    .align_x(iced::Alignment::End)
                    .into(),
                None => choice,
            };
            listener_row(listener, Some(choice), notes(setup, listener, args.rules))
        }));
        if !list.sessions.is_empty() {
            parts.push(sessions(list, Some((setup, args.rules))));
        }
    }
    let margin = LIST_MARGIN * colony_ui::font_scale();
    // The page has some room of its own below.
    let below = Padding::ZERO.bottom((margin - PAGE_PADDING).max(0.0));
    column![top, container(in_a_list(parts)).padding(below)]
        .spacing(margin)
        .into()
}

/// What the daemon would not switch on for, each to be accepted by itself.
fn losses<'a>(setup: &Setup, held: bool) -> Element<'a, Message> {
    let rows = setup.losses.iter().map(|loss| {
        let (title, detail) = incoming::loss_text(loss);
        // As the switch of a rule in the list of rules.
        let (label, style): (_, ButtonStyle) = if setup.is_accepted(&loss.id) {
            ("in_accepted", button::primary)
        } else {
            ("in_accept", button::secondary)
        };
        let accept = button(small(t(label)))
            .padding([4, 10])
            .on_press_maybe((!held).then(|| Message::AcceptInboundLoss(loss.id.clone())))
            .style(style);
        row![
            column![ui_text_bold(title).size(sz(12)), small(detail)]
                .spacing(2)
                .width(Length::Fill),
            accept
        ]
        .spacing(10)
        .align_y(iced::Alignment::Center)
        .into()
    });
    let of_a_vpn = |loss: &proto::InboundLoss| loss.kind() == proto::InboundLossKind::Tunnel;
    let vpn = setup.losses.iter().any(of_a_vpn).then_some("in_losses_vpn");
    let intro = ["in_losses_intro"].into_iter().chain(vpn);
    let rows = column(rows).spacing(10).padding([4, 0]).into();
    let lines = intro.map(|key| small(t(key)).into()).chain([rows]);
    boxed(
        section("in_losses_title", lines.collect()),
        theme::banner_warn,
    )
}

/// The button that stores a rule that stays, where the one that lets as many in
/// does not. Without it the daemon would name a loss that nothing here avoids.
fn for_good<'a>(
    setup: &Setup,
    listener: &InboundListener,
    held: bool,
) -> Option<Element<'a, Message>> {
    // A wider choice has a rule of its own, and a port of Docker needs none.
    let as_wide = setup.choice(listener) == listener.allowed_from();
    let is_offered = listener.allowed_for_now && as_wide && !incoming::is_published(listener);
    let (label, style): (_, ButtonStyle) = if setup.is_for_good(listener) {
        ("in_kept_for_good", button::primary)
    } else {
        ("in_keep_for_good", button::secondary)
    };
    let press = Message::KeepInboundForGood(listener.id.clone());
    let stays = button(small(t(label)))
        .padding([4, 10])
        .on_press_maybe((!held).then_some(press))
        .style(style);
    is_offered.then(|| stays.into())
}

/// The three answers for one listener, or the one a rule has given already.
/// None for a port that Docker publishes, which no rule closes.
fn choice<'a>(setup: &Setup, listener: &InboundListener, held: bool) -> Element<'a, Message> {
    let label = |from| {
        t(match from {
            InboundFrom::Unspecified => "in_choice_closed",
            InboundFrom::LocalNetwork => "in_choice_local",
            InboundFrom::Anywhere => "in_choice_anywhere",
        })
    };
    if incoming::is_published(listener) {
        return ui_text(t("in_published")).size(sz(12)).into();
    }
    let now = setup.choice(listener);
    if held || listener.allowed_from() == InboundFrom::Anywhere {
        return ui_text(label(now)).size(sz(12)).into();
    }
    let all = [
        InboundFrom::Unspecified,
        InboundFrom::LocalNetwork,
        InboundFrom::Anywhere,
    ];
    // A rule that is there already stays: less than it allows is no choice.
    let offered = all
        .into_iter()
        .filter(|from| *from as i32 >= listener.allowed_from);
    let id = listener.id.clone();
    widgets::dropdown(
        &Typography::current(),
        offered.map(|from| (from, label(from).to_string())),
        &now,
        move |from| Message::KeepInboundOpen(id.clone(), from),
    )
}

fn notes(
    setup: &Setup,
    listener: &InboundListener,
    rules: &[proto::RuleInfo],
) -> Vec<&'static str> {
    if incoming::is_published(listener) {
        return vec!["in_published_note"];
    }
    let choice = setup.choice(listener);
    let allowed = listener.allowed_from() != InboundFrom::Unspecified;
    let for_now = listener.allowed_for_now;
    // The daemon proposes "anywhere" for SSH and for nothing else.
    let ssh = listener.suggested() == InboundFrom::Anywhere;
    let refused = match refused(listener, rules) {
        Refused::No => None,
        Refused::SomePorts => Some("in_refused_some"),
        Refused::Everywhere => Some("in_refused_wins"),
        Refused::UntilKept => Some("in_refused"),
    };
    [
        (allowed && !for_now).then_some("in_already"),
        for_now.then_some("in_for_now"),
        incoming::is_open_in_part(listener, rules).then_some("in_partly"),
        refused,
        (listener.by_port && choice != InboundFrom::Unspecified).then_some("in_by_port"),
        (ssh && choice == InboundFrom::LocalNetwork).then_some("incoming_ssh_local_note"),
    ]
    .into_iter()
    .flatten()
    .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::incoming::tests::{list, on};

    pub(crate) fn loss() -> proto::InboundLoss {
        proto::InboundLoss {
            id: "tunnel-wg0".into(),
            kind: proto::InboundLossKind::Tunnel as i32,
            interface: "wg0".into(),
            ..Default::default()
        }
    }

    fn args<'a>(
        status: Option<&'a proto::InboundStatus>,
        list: &'a (proto::ListInboundResponse, i64),
    ) -> Args<'a> {
        Args {
            connected: true,
            status,
            paused: false,
            list: Some(list),
            list_error: None,
            reading: false,
            setup: None,
            confirm_off: None,
            armed: true,
            switching: false,
            rules: &[],
            now_ms: 10_000,
        }
    }

    fn sent(args: &Args<'_>) -> Vec<String> {
        let mut sent = Vec::new();
        for message in crate::views::clicks(view(args), 760.0) {
            let message = format!("{message:?}");
            if !sent.contains(&message) {
                sent.push(message);
            }
        }
        sent
    }

    #[test]
    fn nothing_can_be_switched_while_nobody_knows_the_state() {
        let list = (list(), 0);
        let on = on();
        let unknown = proto::InboundStatus::default();
        let mut gone = args(Some(&on), &list);
        gone.connected = false;
        for args in [args(None, &list), args(Some(&unknown), &list), gone] {
            let sent = sent(&args);
            assert!(sent.iter().all(|m| m == "ReadInbound"), "{sent:?}");
        }
        let mut busy = args(Some(&on), &list);
        busy.switching = true;
        assert_eq!(sent(&busy), Vec::<String>::new());
    }

    #[test]
    fn switching_off_takes_a_second_click_that_a_double_click_is_not() {
        let list = (list(), 0);
        let on = on();
        let mut args = args(Some(&on), &list);
        let both = ["OpenInboundSetup", "AskSwitchInboundOff(true)"];
        assert_eq!(sent(&args)[..2], both);
        // It filters already: the first button must not offer to switch it on.
        let said = crate::views::texts(view(&args));
        assert!(said.contains("Allow more..."), "{said}");
        assert!(!said.contains("Switch on..."), "{said}");
        args.confirm_off = Some(10_001);
        let ask = sent(&args);
        assert_eq!(ask, ["AskSwitchInboundOff(false)", "ReadInbound"]);
        args.confirm_off = Some(10_000);
        assert_eq!(sent(&args)[0], "SwitchInboundOff");
        args.armed = false;
        assert_eq!(sent(&args)[0], "AskSwitchInboundOff(false)", "it moved");
    }

    #[test]
    fn the_panel_is_inert_while_the_daemon_switches() {
        let list = (list(), 0);
        let on = on();
        let mut setup = Setup::default();
        setup.follow(&[], &list.0.listeners, &[]);
        setup.refused_for(vec![loss()]);
        setup.toggle_loss("tunnel-wg0".into());
        let mut args = args(Some(&on), &list);
        args.setup = Some(&setup);
        let ready = sent(&args);
        for message in ["CloseInboundSetup", "SwitchInboundOn", "ReadInbound"] {
            assert!(ready.contains(&message.to_string()), "{ready:?}");
        }
        assert!(ready.contains(&"AcceptInboundLoss(\"tunnel-wg0\")".to_string()));
        // Nothing is switched while it filters.
        let off = proto::InboundStatus::default();
        for (status, confirm) in [(&on, "Save"), (&off, "Switch on anyway")] {
            args.status = Some(status);
            let said = crate::views::texts(view(&args));
            assert!(said.contains(confirm), "{said}");
        }
        args.status = Some(&on);
        args.switching = true;
        assert_eq!(sent(&args), Vec::<String>::new());
        args.switching = false;
        args.reading = true;
        assert!(!sent(&args).contains(&"SwitchInboundOn".to_string()));
        args.reading = false;
        args.list_error = Some("busy");
        assert!(!sent(&args).contains(&"SwitchInboundOn".to_string()));
        args.list_error = None;
        args.armed = false;
        assert!(
            !sent(&args).contains(&"SwitchInboundOn".to_string()),
            "it moved"
        );
        args.armed = true;
        let unknown = proto::InboundStatus::default();
        args.status = Some(&unknown);
        assert!(!sent(&args).contains(&"SwitchInboundOn".to_string()));
    }

    /// "Allowed: local network" stood beside a program that every address
    /// reached.
    #[test]
    fn nothing_is_called_allowed_unless_the_rules_decide() {
        let mut allowed = list();
        for (listener, from) in allowed.listeners.iter_mut().zip([1, 2]) {
            listener.allowed_from = from;
        }
        let list = (allowed, 0);
        for state in [
            proto::InboundState::On,
            proto::InboundState::Off,
            proto::InboundState::DropsAll,
            proto::InboundState::Unknown,
        ] {
            let status = proto::InboundStatus {
                state: state as i32,
                ..on()
            };
            let said = crate::views::texts(view(&args(Some(&status), &list)));
            let (word, other) = if state == proto::InboundState::On {
                ("Allowed", "Rule")
            } else {
                ("Rule", "Allowed")
            };
            for from in ["local network", "anywhere"] {
                assert!(said.contains(&format!("{word}: {from}")), "{state:?}");
                assert!(!said.contains(&format!("{other}: {from}")), "{state:?}");
            }
        }
    }

    /// SSH was proposed to everybody although a rule refuses it, and the panel
    /// did not say that the rule wins.
    #[test]
    fn a_rule_that_refuses_is_named_before_switching_on() {
        let rule = |port| proto::RuleInfo {
            enabled: true,
            action: proto::Action::Deny as i32,
            scope: Some(proto::RuleScope {
                direction: proto::Direction::Inbound as i32,
                has_direction: true,
                protocol: proto::Protocol::Tcp as i32,
                has_protocol: port != 0,
                dst_port: port,
                has_dst_port: port != 0,
                ..Default::default()
            }),
            ..Default::default()
        };
        let list = list();
        let ssh = &list.listeners[6];
        let said = |rules: &[proto::RuleInfo]| {
            let mut setup = Setup::default();
            setup.follow(&[], &list.listeners, rules);
            assert_eq!(setup.choice(ssh), InboundFrom::Unspecified);
            notes(&setup, ssh, rules)
        };
        assert_eq!(said(&[rule(22)]), ["in_refused_wins"]);
        assert_eq!(said(&[rule(0)]), ["in_refused"], "a choice wins over it");
    }

    /// A web server in a container, as Docker's helper shows it.
    fn docker() -> InboundListener {
        let mut docker = list().listeners[6].clone();
        docker.id = "docker".into();
        docker.suggested = InboundFrom::Unspecified as i32;
        docker.process.as_mut().unwrap().exe = "/usr/bin/docker-proxy".into();
        docker.process.as_mut().unwrap().service = "docker.service".into();
        docker.ports[0].port = 8080;
        docker
    }

    /// "Blocked" stood beside docker-proxy, and everybody still reached it.
    #[test]
    fn a_port_that_docker_publishes_is_not_called_blocked() {
        let mut list = list();
        list.listeners = vec![docker()];
        // By a rule that ends.
        list.listeners[0].allowed_from = InboundFrom::Anywhere as i32;
        list.listeners[0].allowed_for_now = true;
        list.sessions.clear();
        let list = (list, 0);
        let on = on();
        let mut args = args(Some(&on), &list);
        let page = crate::views::texts(view(&args));
        let mut setup = Setup::default();
        setup.follow(&[], &list.0.listeners, &[]);
        args.setup = Some(&setup);
        let panel = crate::views::texts(view(&args));
        for said in [page, panel] {
            assert!(said.contains("Not filtered"), "{said}");
            assert!(said.contains("Docker publishes this port"), "{said}");
            // Podman's cannot be told by their program.
            assert!(said.contains("Podman run as root"), "{said}");
        }
        let offered = sent(&args);
        assert!(
            !offered.iter().any(|m| m.starts_with("KeepInbound")),
            "{offered:?}"
        );
        assert!(setup.request(&list.0).keep.is_empty());
    }

    /// Beside the loss of SSH there was only "Accept": the row said "Anywhere",
    /// by a rule that ends.
    #[test]
    fn what_is_open_for_now_has_a_button_to_keep_it() {
        let mut open = list();
        open.listeners[6].allowed_from = InboundFrom::Anywhere as i32;
        open.listeners[6].allowed_for_now = true;
        let list = (open, 0);
        let on = on();
        let mut setup = Setup::default();
        setup.follow(&[], &list.0.listeners, &[]);
        let ssh = &list.0.listeners[6];
        let label = |setup: &Setup| {
            assert_eq!(notes(setup, ssh, &[])[0], "in_for_now");
            crate::views::texts(for_good(setup, ssh, false).expect("a button"))
        };
        assert!(
            label(&setup).contains("Kept open for good"),
            "from the start"
        );
        setup.toggle_for_good("ssh".into());
        assert!(label(&setup).contains("Keep open for good"));
        let mut args = args(Some(&on), &list);
        args.setup = Some(&setup);
        let button = "KeepInboundForGood(\"ssh\")".to_string();
        assert!(sent(&args).contains(&button));
        args.switching = true;
        assert!(!sent(&args).contains(&button));
        assert!(for_good(&setup, &list.0.listeners[1], false).is_none());
    }

    #[test]
    fn a_dropdown_at_the_edge_of_the_list_stays_off_the_buttons() {
        let list = (list(), 0);
        let on = on();
        let mut setup = Setup::default();
        setup.follow(&[], &list.0.listeners, &[]);
        let ssh = &list.0.listeners[6];
        let dropdown = crate::views::lay_out(choice(&setup, ssh, false), 300.0);
        let text = 1.3 * sz(12);
        let outside = (dropdown.size().height + text) / 2.0;
        assert!(outside < LIST_MARGIN * colony_ui::font_scale(), "{outside}");
        let mut args = args(Some(&on), &list);
        args.setup = Some(&setup);
        let page = crate::views::lay_out(view(&args), 760.0);
        let page = iced::advanced::Layout::new(&page);
        let (buttons, rows) = (page.child(0).child(0), page.child(0).child(1));
        let gap = rows.bounds().y - buttons.bounds().y - buttons.bounds().height;
        assert!(gap > outside, "{gap}");
    }

    /// Every text of the tab is whole, in each of its states. Called for every
    /// language, font and text size.
    pub(crate) fn check_tab(case: &str) {
        let long = proto::InboundStatus {
            state: proto::InboundState::Off as i32,
            off_reason: proto::InboundOffReason::Tunnel as i32,
            off_detail: "tailscale0".into(),
            other_input_filters: vec!["firewalld".into()],
            ..Default::default()
        };
        let filtering = proto::InboundStatus {
            closed_ports_refused: 1_234_567,
            ssh_ports_without_rule: vec![2222],
            ssh_ports_unprotected: vec![22],
            ..on()
        };
        let mut allowed = list();
        for (listener, from) in allowed.listeners.iter_mut().zip([1, 2]) {
            listener.allowed_from = from;
            listener.allowed_for_now = from == 2;
        }
        allowed.listeners.push(docker());
        let allowed = (allowed, 0);
        // It opens a part of everything that nothing else opens.
        let partly = [proto::RuleInfo {
            enabled: true,
            action: proto::Action::Allow as i32,
            scope: Some(proto::RuleScope {
                direction: proto::Direction::Inbound as i32,
                has_direction: true,
                src_net: "10.0.0.0/8".into(),
                ..Default::default()
            }),
            ..Default::default()
        }];
        // And this one refuses all that has a TCP port.
        let mut refused = partly.clone();
        refused[0].action = proto::Action::Deny as i32;
        let scope = refused[0].scope.as_mut().unwrap();
        scope.src_net.clear();
        scope.has_uid = true;
        scope.uid = 1000;
        scope.has_protocol = true;
        scope.protocol = proto::Protocol::Tcp as i32;
        let mut setup = Setup::default();
        setup.follow(&[], &allowed.0.listeners, &[]);
        for id in ["kernel", "ssh"] {
            setup.choose(id.into(), InboundFrom::LocalNetwork);
        }
        let ssh = proto::InboundLoss {
            id: "ssh-65535".into(),
            kind: proto::InboundLossKind::SshPort as i32,
            port: 65_535,
            sessions: 12,
            ..Default::default()
        };
        let unknown = proto::InboundLoss {
            id: "ssh-unknown".into(),
            kind: proto::InboundLossKind::SshPort as i32,
            ..Default::default()
        };
        let late = proto::InboundLoss {
            id: "ssh-64000".into(),
            port: 64_000,
            sessions: 0,
            ..ssh.clone()
        };
        setup.refused_for(vec![ssh, late, unknown, loss()]);
        setup.toggle_loss("ssh-65535".into());
        for width in crate::views::rooms() {
            for status in [None, Some(&long), Some(&filtering)] {
                let mut args = args(status, &allowed);
                args.rules = &partly;
                args.paused = true;
                crate::views::check_texts(view(&args), width, case);
                args.confirm_off = Some(0);
                crate::views::check_texts(view(&args), width, case);
            }
            let mut args = args(Some(&long), &allowed);
            args.rules = &partly;
            args.setup = Some(&setup);
            crate::views::check_texts(view(&args), width, case);
            args.rules = &refused;
            crate::views::check_texts(view(&args), width, case);
            args.switching = true;
            crate::views::check_texts(view(&args), width, case);
        }
    }
}
