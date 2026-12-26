//! The programs the daemon refused although no rule decided them: blocked for
//! now, not answered in time, or asked about while nothing was listening.
//! Allow and Block store the rule that settles one of them.
//!
//! What other machines were refused here comes after the programs that were
//! refused the way out: the user's own programs, then the services of the
//! computer, which nobody is asked about.

use cfc_client::incoming::{block_may_be_by_port, filters, temporary_ports};
use cfc_client::{convert, proto};
use colony_ui::Palette;
use iced::widget::{button, column, container, row, scrollable, stack, text::Wrapping, Space};
use iced::{Color, Element, Length, Padding};
use std::collections::HashSet;
use std::ops::RangeInclusive;

use crate::app::Message;
use crate::format;
use crate::i18n::{t, t_fmt};
use crate::icons::{self, Icons};
use crate::theme::{self, sz, ui_text, ui_text_bold};
use crate::views::prompts::{
    detail_row, peer_note, peer_to_port, plain, target_label, HOST_MAX_CHARS,
};

/// Height of the last destination: two lines of text, filled or not. In the
/// 1024 px window, a name that long, an IPv6 address and the note about the
/// name need both.
const TARGET_HEIGHT: f32 = 30.0;

pub struct ListArgs<'a> {
    /// `None` until the daemon has sent the list.
    pub programs: Option<&'a [proto::BlockedProgram]>,
    /// Entries whose Allow or Block is on its way.
    pub deciding: &'a HashSet<String>,
    /// False for a moment after the rows appeared or moved.
    pub armed: bool,
    pub icons: &'a Icons,
    /// What happens to incoming connections; `None` from a daemon that lists
    /// none.
    pub inbound: Option<&'a proto::InboundStatus>,
}

pub fn view(args: ListArgs<'_>) -> Element<'_, Message> {
    let body: Element<'_, Message> = match args.programs {
        None => ui_text(t("blocked_loading")).size(sz(12)).into(),
        Some([]) => column![
            ui_text(t("blocked_empty_title")).size(sz(18)),
            ui_text(t("blocked_empty_body")).size(sz(12)),
        ]
        .spacing(8)
        .into(),
        Some(programs) => {
            let mut rows: Vec<Element<'_, Message>> = Vec::new();
            // The daemon keeps the list when the filtering ends.
            let mut warning = args.inbound.and_then(not_refused);
            let open = args.inbound.is_some_and(is_open);
            for of_one in programs.chunk_by(|a, b| section(a) == section(b)) {
                let section = section(&of_one[0]);
                if section != Section::Outgoing {
                    rows.extend(warning.take().map(|text| {
                        container(ui_text(text).size(sz(12)))
                            .padding(10)
                            .width(Length::Fill)
                            .style(theme::banner_warn)
                            .into()
                    }));
                }
                rows.push(section_title(section));
                rows.extend(of_one.iter().map(|p| {
                    let armed = args.armed && !args.deciding.contains(&p.id);
                    program_row(p, args.icons, armed, open)
                }));
            }
            column![
                ui_text(t("blocked_intro")).size(sz(11)),
                scrollable(
                    column(rows)
                        .spacing(8)
                        .padding(Padding::ZERO.right(theme::SCROLLBAR_ROOM))
                )
                .height(Length::Fill),
            ]
            .spacing(10)
            .into()
        }
    };
    container(body)
        .padding(16)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// Whether everybody reaches the programs of the incoming entries.
fn is_open(inbound: &proto::InboundStatus) -> bool {
    inbound.state() == proto::InboundState::Off
}

/// Why the incoming entries may not be refused at this moment.
fn not_refused(inbound: &proto::InboundStatus) -> Option<&'static str> {
    match inbound.state() {
        _ if filters(inbound) => None,
        proto::InboundState::Off => Some(t("blocked_not_filtered")),
        _ => Some(t("in_unknown_text")),
    }
}

/// The parts of the list, in the order they are shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Section {
    Outgoing,
    /// Refused to other machines, a program of the user's own.
    Yours,
    /// The same, a service of the computer or a port without a program.
    System,
}

pub fn section(p: &proto::BlockedProgram) -> Section {
    if p.direction() != proto::Direction::Inbound {
        Section::Outgoing
    } else if p.owner() == proto::ListenerOwner::Self_ {
        Section::Yours
    } else {
        Section::System
    }
}

fn section_title<'a>(section: Section) -> Element<'a, Message> {
    let (title, intro) = match section {
        Section::Outgoing => ("blocked_section_out", None),
        Section::Yours => ("blocked_section_in", None),
        Section::System => ("blocked_section_system", Some("blocked_system_intro")),
    };
    column![ui_text_bold(t(title)).size(sz(13))]
        .extend(intro.map(|intro| ui_text(t(intro)).size(sz(11)).into()))
        .spacing(2)
        .into()
}

/// The name of what another machine reached or can reach. Another person's
/// program is not named to this user, and some sockets no program holds.
pub fn receiver_name(process: Option<&proto::ProcessInfo>, owner: proto::ListenerOwner) -> String {
    let named = process.filter(|p| convert::exe_is_rule_scopable(&p.exe));
    match (named, owner) {
        (Some(process), _) => convert::process_display(process),
        (None, proto::ListenerOwner::OtherUser) => {
            let uid = format::uid_label(process.and_then(|p| p.uid));
            t_fmt("receiver_other_user", &[("uid", &uid)])
        }
        (None, _) => t("receiver_none").to_string(),
    }
}

/// The port other machines were refused, as in the last refusal: always the
/// same one when the answers are about it.
fn asked_port(p: &proto::BlockedProgram) -> Option<&proto::PromptTarget> {
    p.targets.first()
}

/// Whether the rule an answer stores for this incoming entry is about its
/// port, whatever program listens there. Of a Block of the user's own program
/// it is not always known: see [`block_may_be_by_port`].
fn is_by_port(p: &proto::BlockedProgram, action: proto::Action) -> bool {
    let of_the_user = p.owner() == proto::ListenerOwner::Self_;
    p.cannot_allow_program && (action == proto::Action::Allow || !of_the_user)
}

/// Whether an Allow for this entry needs an administrator's password.
pub fn asks_for_admin(p: &proto::BlockedProgram) -> bool {
    p.direction() == proto::Direction::Inbound
        && (section(p) != Section::Yours || is_by_port(p, proto::Action::Allow))
}

/// What a decision about an incoming entry is about: "/usr/bin/syncthing", or
/// "port 445 tcp".
pub fn receiver_label(p: &proto::BlockedProgram, action: proto::Action) -> String {
    let by_port = is_by_port(p, action).then(|| port_label(p)).flatten();
    by_port.unwrap_or_else(|| path_label(p))
}

fn port_label(p: &proto::BlockedProgram) -> Option<String> {
    let target = asked_port(p)?;
    let protocol = convert::protocol_label(target.protocol);
    let port = format!("{} {protocol}", target.port);
    Some(t_fmt("blocked_port", &[("port", &port)]))
}

/// What a decision turns out to be about when the daemon stores a rule about
/// the port, where [`receiver_label`] names the program.
pub fn label_by_port(p: &proto::BlockedProgram, action: proto::Action) -> Option<String> {
    let unsure = action != proto::Action::Allow && block_may_be_by_port(p);
    if unsure && !is_by_port(p, action) {
        port_label(p)
    } else {
        None
    }
}

/// What the user should know before deciding, besides the lines every entry
/// has.
fn notes(p: &proto::BlockedProgram, temporary: &RangeInclusive<u32>) -> Vec<String> {
    if p.direction() != proto::Direction::Inbound {
        let note = p.cannot_allow_program.then(|| t("blocked_cannot_allow"));
        return note.into_iter().map(str::to_string).collect();
    }
    let Some(target) = asked_port(p) else {
        return Vec::new();
    };
    let port = target.port.to_string();
    let say = |key| t_fmt(key, &[("port", &port)]);
    let leftover = p.reason() == proto::BlockedReason::NeverAsked
        && target.protocol() == proto::Protocol::Udp
        && temporary.contains(&target.port);
    let by_port = if is_by_port(p, proto::Action::Deny) {
        Some("blocked_by_port")
    } else if block_may_be_by_port(p) {
        Some("blocked_maybe_by_port")
    } else if is_by_port(p, proto::Action::Allow) {
        Some("prompt_in_allow_by_port")
    } else {
        None
    };
    let leftover = leftover.then_some("blocked_leftover");
    leftover.into_iter().chain(by_port).map(say).collect()
}

/// What the height of a row depends on, the same for two rows of one height:
/// the texts that wrap and those that may be missing, whatever their numbers.
/// See [`crate::app::App::show_blocked`].
pub fn shape(p: &proto::BlockedProgram) -> String {
    let mut texts = notes(p, temporary_ports());
    if p.direction() == proto::Direction::Inbound {
        let [why, last, next, _] = detail_lines(p);
        texts.extend([why, last, next]);
    }
    texts.join("\n").replace(|c: char| c.is_ascii_digit(), "0")
}

/// The program's path, safe to display.
pub fn path_label(p: &proto::BlockedProgram) -> String {
    p.process
        .as_ref()
        .map(|process| convert::display_safe(&process.exe))
        .unwrap_or_default()
}

/// The program's path, when the daemon says that no ordinary user can replace
/// the file there.
pub fn vouched_exe(p: &proto::BlockedProgram) -> Option<&str> {
    let process = p.process.as_ref().filter(|_| p.path_sealed);
    process.map(|process| process.exe.as_str())
}

/// Why, how often, until when and where to. Always four parts of a fixed
/// height: a row that grew or shrank at a refresh would slide the Allow button
/// of the row below under the cursor.
pub fn detail_lines(p: &proto::BlockedProgram) -> [String; 4] {
    let reason = t(match p.reason() {
        proto::BlockedReason::ForNow => "blocked_reason_for_now",
        proto::BlockedReason::Unanswered => "blocked_reason_unanswered",
        proto::BlockedReason::NoUi => "blocked_reason_no_ui",
        proto::BlockedReason::NeverAsked => "blocked_reason_never_asked",
        proto::BlockedReason::OutsideRule => "blocked_reason_outside_rule",
        proto::BlockedReason::Unspecified => "blocked_reason_unspecified",
    });
    let inbound = p.direction() == proto::Direction::Inbound;
    let target = p.targets.first().filter(|_| !inbound).map_or_else(
        || t("unknown").to_string(),
        |target| {
            target_label(&proto::PromptTarget {
                host: format::ellipsize_host(&target.host, HOST_MAX_CHARS),
                ..target.clone()
            })
        },
    );
    let last = format::format_local_ms(p.last_unix_ms);
    [
        t_fmt(
            "blocked_refused",
            &[("reason", reason), ("count", &p.refused.to_string())],
        ),
        t_fmt("blocked_last_time", &[("time", &last)]),
        until_when(p),
        match p.targets.first().filter(|_| inbound) {
            Some(peer) => last_peer(peer),
            None => t_fmt("blocked_last_target", &[("target", &target)]),
        },
    ]
}

fn until_when(p: &proto::BlockedProgram) -> String {
    let until = format::format_local_ms(p.quiet_until_unix_ms);
    let key = match (p.quiet_until_restart, p.quiet_until_unix_ms > 0) {
        (true, true) => "blocked_quiet_restart",
        (true, false) => "blocked_quiet_until_restart",
        (false, true) => "blocked_quiet",
        (false, false) if p.direction() != proto::Direction::Inbound => "blocked_asks_again",
        (false, false) => match p.reason() {
            // A service, or a program whose rule says already who may connect.
            proto::BlockedReason::NeverAsked | proto::BlockedReason::OutsideRule => {
                "blocked_never_asks"
            }
            _ => "blocked_asks_again_in",
        },
    };
    t_fmt(key, &[("time", &until)])
}

/// `"Last address: 192.168.1.20, to port 445 tcp (on the local network)"`.
fn last_peer(peer: &proto::PromptTarget) -> String {
    format!(
        "{} {}",
        peer_to_port("blocked_last_peer", peer),
        peer_note(peer.peer_is_local, peer.peer_is_guest)
    )
}

/// `peer`, a [`last_peer`], in the room that the longest one takes. Another
/// machine is the last one at each refresh, and whoever knocks chooses when.
fn in_the_longest<'a>(peer: String) -> Element<'a, Message> {
    let longest = last_peer(&proto::PromptTarget {
        ip: "2001:db8:1111:2222:3333:4444:5555:6666".into(),
        port: 65_535,
        protocol: proto::Protocol::Tcp as i32,
        ..Default::default()
    });
    let line = |text| ui_text(text).size(sz(11)).wrapping(Wrapping::WordOrGlyph);
    stack![line(longest).color(Color::TRANSPARENT), line(peer)].into()
}

/// `open`: nothing filters incoming connections, so an incoming entry says what
/// was refused before, and not that anything is.
fn program_row<'a>(
    p: &'a proto::BlockedProgram,
    icons: &Icons,
    armed: bool,
    open: bool,
) -> Element<'a, Message> {
    let inbound = p.direction() == proto::Direction::Inbound;
    let name = if inbound {
        receiver_name(p.process.as_ref(), p.owner())
    } else {
        let process = p.process.as_ref();
        process.map_or_else(|| t("unknown").to_string(), convert::process_display)
    };
    let [mut why, last, mut next, target] = detail_lines(p);
    if inbound && open {
        let count = p.refused.to_string();
        why = t_fmt("blocked_refused_before", &[("count", &count)]);
        next = t("blocked_open_now").to_string();
    }
    // Cut at the edge rather than wrapped, for the same reason. The lines of
    // an incoming entry are longer and wrap; what can change how many there
    // are holds the buttons (see `shape`).
    let line = |text: String| {
        ui_text(text).size(sz(11)).wrapping(if inbound {
            Wrapping::WordOrGlyph
        } else {
            Wrapping::None
        })
    };
    let target: Element<'a, Message> = if inbound {
        in_the_longest(target)
    } else {
        container(line(target).wrapping(Wrapping::WordOrGlyph))
            .height(theme::scaled(TARGET_HEIGHT))
            .clip(true)
            .into()
    };
    // An incoming entry may have no path to show, and may have a service.
    let process = p.process.as_ref();
    let has_path = !inbound || process.is_some_and(|p| convert::exe_is_rule_scopable(&p.exe));
    let path = has_path.then(|| plain(t("prompt_row_path"), path_label(p)));
    let service = process.map(|p| convert::display_safe(&p.service));
    let service = service.filter(|service| inbound && !service.is_empty());
    let service = service.map(|service| plain(t("prompt_row_service"), service));
    let ink = (!inbound).then(Palette::ERROR);
    let notes = notes(p, temporary_ports()).into_iter();
    let about = column![row![
        icons::place(vouched_exe(p).and_then(|exe| icons.get(exe)), icons::SIDE),
        ui_text_bold(name).size(sz(14)),
    ]
    .spacing(8)
    .align_y(iced::Alignment::Center),]
    // In a column of its own: a folder's name can be a sentence.
    .extend(path.into_iter().chain(service).map(detail_row))
    .push(line(why))
    .push(line(last))
    .push(line(next))
    .push(target)
    .extend(notes.map(|note| ui_text(note).size(sz(11)).color_maybe(ink).into()))
    .spacing(3);

    container(
        column![
            container(about).width(Length::Fill).clip(true),
            decisions(p, armed),
        ]
        .spacing(6),
    )
    .padding(10)
    .width(Length::Fill)
    .style(theme::panel)
    .into()
}

/// Allow and Block, or for an incoming entry the three answers of its card.
fn decisions<'a>(p: &proto::BlockedProgram, armed: bool) -> Element<'a, Message> {
    use proto::{Action, InboundFrom};
    type Style = fn(&iced::Theme, button::Status) -> button::Style;
    let decide = |label: &str, action, inbound_from, can: bool, style: Style| {
        let press = Message::DecideBlocked {
            id: p.id.clone(),
            action,
            inbound_from,
        };
        button(ui_text(t(label)).size(sz(12)))
            .padding([4, 12])
            .on_press_maybe((armed && can).then_some(press))
            .style(style)
    };
    let (allow, block) = (Action::Allow, Action::Deny);
    let (green, red): (Style, Style) = (button::success, button::danger);
    if p.direction() != proto::Direction::Inbound {
        let nobody = InboundFrom::Unspecified;
        return row![
            Space::new().width(Length::Fill),
            decide(
                "blocked_allow",
                allow,
                nobody,
                !p.cannot_allow_program,
                green
            ),
            decide("blocked_block", block, nobody, true, red),
        ]
        .spacing(8)
        .into();
    }
    let (local, anywhere) = (InboundFrom::LocalNetwork, InboundFrom::Anywhere);
    let answers = row![
        decide("prompt_action_allow_local", allow, local, true, green),
        decide(
            "prompt_action_allow_anywhere",
            allow,
            anywhere,
            true,
            button::warning
        ),
        decide("blocked_block", block, anywhere, true, red),
    ];
    // Three long labels: in large text the last one goes below.
    let end = iced::alignment::Horizontal::Right;
    container(answers.spacing(8).wrap().vertical_spacing(6).align_x(end))
        .align_right(Length::Fill)
        .into()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A program of the user's own that another machine was refused.
    pub(crate) fn incoming(id: &str) -> proto::BlockedProgram {
        proto::BlockedProgram {
            id: id.into(),
            direction: proto::Direction::Inbound as i32,
            owner: proto::ListenerOwner::Self_ as i32,
            process: Some(proto::ProcessInfo {
                exe: "/usr/bin/syncthing".into(),
                uid: Some(1000),
                ..Default::default()
            }),
            refused: 3,
            last_unix_ms: 1_700_000_000_000,
            targets: vec![proto::PromptTarget {
                ip: "192.168.1.20".into(),
                port: 22_000,
                protocol: proto::Protocol::Tcp as i32,
                peer_is_local: true,
                ..Default::default()
            }],
            reason: proto::BlockedReason::ForNow as i32,
            ..Default::default()
        }
    }

    /// A service of the computer: its answers are about its port.
    pub(crate) fn service(id: &str) -> proto::BlockedProgram {
        let mut p = incoming(id);
        p.owner = proto::ListenerOwner::System as i32;
        p.reason = proto::BlockedReason::NeverAsked as i32;
        p.cannot_allow_program = true;
        p.process = Some(proto::ProcessInfo {
            exe: "/usr/bin/smbd".into(),
            uid: Some(0),
            service: "smb.service".into(),
            ..Default::default()
        });
        p.targets[0].port = 445;
        p
    }

    fn notes_of(p: &proto::BlockedProgram) -> Vec<String> {
        notes(p, &(32_768..=60_999))
    }

    #[test]
    fn an_incoming_row_says_who_knocked_and_until_when_it_is_refused() {
        let mut p = incoming("a");
        let [why, _, next, peer] = detail_lines(&p);
        assert_eq!(why, "Blocked for now. Refusals: 3");
        assert_eq!(next, "The next connection to it asks again");
        assert_eq!(
            peer,
            "Last address: 192.168.1.20, to port 22000 tcp (on the local network)"
        );
        assert_eq!(notes_of(&p), Vec::<String>::new());

        let mut next = |restart, until, reason: proto::BlockedReason| {
            p.quiet_until_restart = restart;
            p.quiet_until_unix_ms = until;
            p.reason = reason as i32;
            detail_lines(&p)[2].clone()
        };
        use proto::BlockedReason::{ForNow, NeverAsked, OutsideRule, Unanswered};
        let later = 1_700_000_600_000;
        let both = next(true, later, ForNow);
        assert!(both.contains("until it restarts, and at least until 2023-11-1"));
        assert_eq!(
            next(true, 0, ForNow),
            "Refused without asking until it restarts"
        );
        assert!(next(false, later, Unanswered).starts_with("Refused without asking until 2023"));
        for never in [NeverAsked, OutsideRule] {
            assert_eq!(
                next(false, 0, never),
                "Colony Firewall does not ask about this one"
            );
        }
    }

    /// The rule of such an answer opens a port for whatever listens there.
    #[test]
    fn what_only_a_port_can_allow_is_said_and_logged_as_a_port() {
        use proto::Action::{Allow, Deny};
        let own = incoming("a");
        assert!(!asks_for_admin(&own));
        assert_eq!(receiver_label(&own, Allow), "/usr/bin/syncthing");

        let mut unsure = own;
        unsure.cannot_allow_program = true;
        assert!(asks_for_admin(&unsure));
        assert_eq!(receiver_label(&unsure, Allow), "port 22000 tcp");
        assert_eq!(receiver_label(&unsure, Deny), "/usr/bin/syncthing");
        assert!(notes_of(&unsure)[0].contains("Allow opens port 22000"));

        let smbd = service("b");
        assert!(asks_for_admin(&smbd));
        for action in [Allow, Deny] {
            assert_eq!(receiver_label(&smbd, action), "port 445 tcp");
        }
        assert_eq!(
            notes_of(&smbd),
            ["Allow and Block are about port 445, whatever program listens there."]
        );

        // The outgoing entries keep their own words.
        let mut outgoing = unsure;
        outgoing.direction = proto::Direction::Outbound as i32;
        assert!(!asks_for_admin(&outgoing));
        assert_eq!(notes_of(&outgoing), [t("blocked_cannot_allow")]);
    }

    #[test]
    fn a_leftover_of_a_call_is_not_called_a_server() {
        let mut p = incoming("a");
        p.reason = proto::BlockedReason::NeverAsked as i32;
        p.targets[0].port = 44_599;
        assert!(notes_of(&p).is_empty(), "tcp");
        p.targets[0].protocol = proto::Protocol::Udp as i32;
        assert!(notes_of(&p)[0].contains("unless you run a server on port 44599"));
        p.targets[0].port = 5353;
        assert!(notes_of(&p).is_empty(), "nobody gets this port by chance");
        assert!(temporary_ports().start() < temporary_ports().end());
    }

    #[test]
    fn a_receiver_nobody_may_name_is_said_to_be_one() {
        use proto::ListenerOwner::{None as Nobody, OtherUser, Self_};
        let process = |exe: &str| proto::ProcessInfo {
            exe: exe.into(),
            uid: Some(1001),
            ..Default::default()
        };
        let hidden = process(cfc_core::UNKNOWN_EXE);
        assert_eq!(
            receiver_name(Some(&hidden), OtherUser),
            "A program of another user (uid 1001)"
        );
        assert!(receiver_name(Some(&hidden), Nobody).starts_with("No program found"));
        assert!(receiver_name(None, Nobody).starts_with("No program found"));
        let named = process("/opt/\u{202e}x");
        assert_eq!(receiver_name(Some(&named), Self_), "\\u{202e}x");
    }

    #[test]
    fn an_incoming_row_offers_the_answers_of_its_card() {
        use proto::Action::{Allow, Deny};
        use proto::InboundFrom::{Anywhere, LocalNetwork, Unspecified};
        let sent = |p: &proto::BlockedProgram, armed| {
            let row = program_row(p, &Icons::default(), armed, false);
            let mut sent = Vec::new();
            for message in crate::views::clicks(row, 760.0) {
                if let Message::DecideBlocked {
                    action,
                    inbound_from,
                    ..
                } = message
                {
                    let answer = (action, inbound_from);
                    if !sent.contains(&answer) {
                        sent.push(answer);
                    }
                }
            }
            sent
        };
        for p in [incoming("a"), service("b")] {
            assert_eq!(sent(&p, false), [], "the rows just moved");
            let answers = [(Allow, LocalNetwork), (Allow, Anywhere), (Deny, Anywhere)];
            assert_eq!(sent(&p, true), answers);
        }
        let mut outgoing = incoming("c");
        outgoing.direction = proto::Direction::Outbound as i32;
        assert_eq!(
            sent(&outgoing, true),
            [(Allow, Unspecified), (Deny, Unspecified)]
        );
        outgoing.cannot_allow_program = true;
        assert_eq!(sent(&outgoing, true), [(Deny, Unspecified)]);
    }

    /// Whoever scans this computer decides who was the last to knock.
    #[test]
    fn an_incoming_row_keeps_its_height_whoever_knocks() {
        let height = |p: &proto::BlockedProgram, width| {
            let row = program_row(p, &Icons::default(), true, false);
            crate::views::lay_out(row, width).size().height
        };
        let mut p = incoming("a");
        for width in [300.0, 420.0, 760.0] {
            p.targets[0].ip = "10.0.0.1".into();
            let (before, shaped) = (height(&p, width), shape(&p));
            p.refused = 9;
            p.last_unix_ms += 86_400_000;
            p.targets[0].ip = "2001:db8:1111:2222:3333:4444:5555:6666".into();
            p.targets[0].port = 65_535;
            p.targets[0].peer_is_local = false;
            assert_eq!((height(&p, width), shape(&p)), (before, shaped), "{width}");
            p = incoming("a");
        }
        // What can change the height changes the shape.
        let before = shape(&p);
        let changes: [fn(&mut proto::BlockedProgram); 4] = [
            |p| p.refused = 10,
            |p| p.quiet_until_restart = true,
            |p| p.reason = proto::BlockedReason::OutsideRule as i32,
            |p| p.cannot_allow_program = true,
        ];
        for change in changes {
            let mut other = p.clone();
            change(&mut other);
            assert_ne!(shape(&other), before);
        }
    }

    /// Every text of the incoming entries is whole. Called for every language,
    /// font and text size.
    pub(crate) fn check_incoming_rows(case: &str) {
        let mut quiet = incoming("a");
        quiet.quiet_until_restart = true;
        quiet.quiet_until_unix_ms = 1_700_000_600_000;
        quiet.cannot_allow_program = true;
        let mut leftover = incoming("b");
        leftover.reason = proto::BlockedReason::NeverAsked as i32;
        leftover.targets[0].protocol = proto::Protocol::Udp as i32;
        leftover.targets[0].port = *temporary_ports().start();
        let mut nobody = service("d");
        nobody.owner = proto::ListenerOwner::None as i32;
        nobody.process = None;
        nobody.reason = proto::BlockedReason::OutsideRule as i32;
        let mut shared = incoming("e");
        shared.reason = proto::BlockedReason::NeverAsked as i32;
        shared.cannot_allow_program = true;
        let programs = [quiet, leftover, shared, service("c"), nobody];
        for width in crate::views::rooms() {
            for state in [On, Off, Unknown] {
                with_list(&programs, state, |list| {
                    crate::views::check_texts(list, width, case);
                });
            }
        }
    }

    use proto::InboundState::{DropsAll, Off, On, Unknown};

    /// The list as a daemon in this state gives it, handed to `look`.
    fn with_list<T>(
        programs: &[proto::BlockedProgram],
        state: proto::InboundState,
        look: impl FnOnce(Element<'_, Message>) -> T,
    ) -> T {
        look(view(ListArgs {
            programs: Some(programs),
            deciding: &HashSet::new(),
            armed: true,
            icons: &Icons::default(),
            inbound: Some(&proto::InboundStatus {
                state: state as i32,
                ..Default::default()
            }),
        }))
    }

    /// The daemon keeps the entries when the filtering is switched off, and
    /// everybody reaches those programs then.
    #[test]
    fn nothing_is_called_refused_while_nothing_is_filtered() {
        let mut quiet = incoming("a");
        quiet.quiet_until_restart = true;
        quiet.quiet_until_unix_ms = 1_700_000_600_000;
        let programs = [quiet, service("b")];
        let said = |state| with_list(&programs, state, crate::views::texts);
        for state in [On, DropsAll] {
            let said = said(state);
            assert!(said.contains("Refused without asking until it restarts"));
            assert!(!said.contains("not filtered"), "{said}");
        }
        let off = said(Off);
        assert!(off.contains("Incoming connections are not filtered"));
        assert_eq!(off.matches("Not refused now").count(), 2, "{off}");
        assert_eq!(off.matches("Refusals while it was filtered: 3").count(), 2);
        for wrong in ["without asking", "Blocked for now", "does not ask"] {
            assert!(!off.contains(wrong), "{wrong}: {off}");
        }
        assert!(said(Unknown).contains("cannot say whether incoming connections are filtered"));

        // What is refused on its way out still is.
        let mut outgoing = programs[0].clone();
        outgoing.direction = proto::Direction::Outbound as i32;
        let programs = [outgoing];
        let off = with_list(&programs, Off, crate::views::texts);
        assert!(off.contains("Refused without asking until it restarts"));
        assert!(!off.contains("not filtered"), "{off}");
    }

    /// Two programs of the user hold the socket: the daemon blocks the port,
    /// and nothing in the entry says so.
    #[test]
    fn a_block_that_may_be_about_the_port_does_not_promise_the_program() {
        use proto::Action::{Allow, Deny};
        let mut shared = incoming("a");
        shared.cannot_allow_program = true;
        assert_eq!(label_by_port(&shared, Deny), None, "it was asked about");
        shared.reason = proto::BlockedReason::NeverAsked as i32;
        let note = &notes_of(&shared)[0];
        assert!(note.contains("Block may cover that port alone"), "{note}");
        assert_eq!(
            label_by_port(&shared, Deny).as_deref(),
            Some("port 22000 tcp")
        );
        assert_eq!(label_by_port(&shared, Allow), None, "known already");
        // A service is always about its port.
        assert_eq!(label_by_port(&service("b"), Deny), None);
    }

    #[test]
    fn a_row_says_why_how_often_and_where_to() {
        let mut p = proto::BlockedProgram {
            process: Some(proto::ProcessInfo {
                exe: "/opt/\u{202e}app".into(),
                ..Default::default()
            }),
            refused: 12,
            last_unix_ms: 1_700_000_000_000,
            targets: vec![
                proto::PromptTarget {
                    ip: "93.184.216.34".into(),
                    port: 443,
                    protocol: proto::Protocol::Tcp as i32,
                    host: "example.com".into(),
                    host_verified: false,
                    ..Default::default()
                },
                proto::PromptTarget::default(),
            ],
            reason: proto::BlockedReason::Unanswered as i32,
            ..Default::default()
        };
        let [why, _, next, target] = detail_lines(&p);
        assert_eq!(why, "Not answered in time. Refusals: 12");
        assert_eq!(
            target,
            "Last destination: example.com (93.184.216.34):443 tcp (unverified name)"
        );
        assert_eq!(next, "Its next connection asks again");
        assert!(!path_label(&p).contains('\u{202e}'));

        p.quiet_until_unix_ms = 1_700_000_600_000;
        p.targets.clear();
        let [_, _, next, target] = detail_lines(&p);
        assert_eq!(target, "Last destination: unknown");
        assert!(next.starts_with("Refused without asking until 2023-11-1"));

        // Each reason has words of its own.
        let mut reasons: Vec<String> = (0..4)
            .map(|reason| {
                p.reason = reason;
                detail_lines(&p)[0].clone()
            })
            .collect();
        reasons.sort();
        reasons.dedup();
        assert_eq!(reasons.len(), 4);
    }

    /// The owner of a domain chooses how long its names are. One that starts
    /// like a site the user knows pushed its own end, the address and the
    /// warning out of the row.
    #[test]
    fn a_long_host_name_hides_neither_its_domain_nor_the_address() {
        let host = format!("www.kernel.org.{}evil.example", "cdn-edge.".repeat(12));
        let ip = "2001:db8:1111:2222:3333:4444:5555:6666";
        let p = proto::BlockedProgram {
            targets: vec![proto::PromptTarget {
                ip: ip.into(),
                port: 65535,
                protocol: proto::Protocol::Tcp as i32,
                host,
                host_verified: false,
                ..Default::default()
            }],
            ..Default::default()
        };
        let [.., target] = detail_lines(&p);
        let end = format!("evil.example ({ip}):65535 tcp (unverified name)");
        assert!(target.ends_with(&end), "{target}");
        assert!(!target.contains("kernel.org"), "{target}");

        // Less than what is left for the text in the 1024 px window.
        let text = ui_text(target).size(sz(11));
        let height =
            crate::views::lay_out::<Message>(text.wrapping(Wrapping::WordOrGlyph).into(), 588.0)
                .size()
                .height;
        assert!(
            height <= TARGET_HEIGHT * colony_ui::font_scale(),
            "{height}"
        );
    }

    /// The path is the program's own text: where it wraps, it must not start
    /// where "Last destination: ..." does.
    #[test]
    fn a_path_keeps_to_its_own_column() {
        let folder = "Last destination: www.mozilla.org (151.101.67.19):443 tcp (verified name)";
        let p = proto::BlockedProgram {
            process: Some(proto::ProcessInfo {
                exe: format!("/tmp/{} {folder}/curl", "x".repeat(140)),
                ..Default::default()
            }),
            ..Default::default()
        };
        for width in [420.0, 760.0] {
            let node =
                crate::views::lay_out(program_row(&p, &Icons::default(), true, false), width);
            let row = iced::advanced::Layout::new(&node).child(0);
            let about = row.child(0).child(0);
            let (path, why) = (about.child(1).child(1), about.child(2));
            assert!(path.bounds().height > 2.0 * why.bounds().height, "it wraps");
            assert!(path.bounds().x > why.bounds().x + 50.0, "{width}");
        }
    }

    /// The user reads the path before storing a lasting rule. In the 760 px
    /// window the buttons left it four lines of a few letters.
    #[test]
    fn the_buttons_take_no_width_from_the_text() {
        let p = proto::BlockedProgram {
            process: Some(proto::ProcessInfo {
                exe: "/home/alex/Applications/Obsidian/obsidian".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let node = crate::views::lay_out(program_row(&p, &Icons::default(), true, false), 416.0);
        let about = iced::advanced::Layout::new(&node)
            .child(0)
            .child(0)
            .child(0);
        let (path, why) = (about.child(1).child(1).bounds(), about.child(2).bounds());
        assert!(path.height < 1.5 * why.height, "{path:?}");
    }

    #[test]
    fn an_icon_moves_nothing_and_belongs_to_a_sealed_path_only() {
        let mut p = proto::BlockedProgram {
            process: Some(proto::ProcessInfo {
                exe: "/usr/bin/curl".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let icons = crate::icons::with("/usr/bin/curl");
        let row = |p: &proto::BlockedProgram, icons: &Icons| {
            let node = crate::views::lay_out(program_row(p, icons, true, false), 420.0);
            let row = iced::advanced::Layout::new(&node);
            let place = row.child(0).child(0).child(0).child(0).child(0);
            let fills = place.child(0).bounds().width == place.bounds().width;
            (fills, row.bounds().size())
        };
        let (icon, unsealed) = row(&p, &icons);
        assert!(!icon);
        p.path_sealed = true;
        assert_eq!(row(&p, &icons), (true, unsealed));
        assert_eq!(row(&p, &Icons::default()), (false, unsealed));
    }

    #[test]
    fn a_row_keeps_its_height_when_the_daemon_refuses_more() {
        let mut p = proto::BlockedProgram {
            process: Some(proto::ProcessInfo {
                exe: "/usr/bin/curl".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let height = |p: &proto::BlockedProgram| {
            crate::views::lay_out(program_row(p, &Icons::default(), true, false), 420.0)
                .size()
                .height
        };
        let before = height(&p);
        assert!(before > 50.0, "{before}");
        p.refused = 1_000_000;
        p.quiet_until_unix_ms = 1_700_000_600_000;
        p.last_unix_ms = 1_700_000_000_000;
        p.targets = vec![proto::PromptTarget {
            ip: "2001:db8:1111:2222:3333:4444:5555:6666".into(),
            port: 443,
            host: "a-long-name.".repeat(20),
            ..Default::default()
        }];
        assert_eq!(before, height(&p));
    }
}
