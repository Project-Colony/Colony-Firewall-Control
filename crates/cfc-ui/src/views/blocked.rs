//! The programs the daemon refused although no rule decided them: blocked for
//! now, not answered in time, or asked about while nothing was listening.
//! Allow and Block store the rule that settles one of them.

use cfc_client::{convert, proto};
use colony_ui::Palette;
use iced::widget::{button, column, container, row, scrollable, text::Wrapping, Space};
use iced::{Element, Length, Padding};
use std::collections::HashSet;

use crate::app::Message;
use crate::format;
use crate::i18n::{t, t_fmt};
use crate::icons::{self, Icons};
use crate::theme::{self, sz, ui_text, ui_text_bold};
use crate::views::prompts::{detail_row, plain, target_label, HOST_MAX_CHARS};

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
            let rows: Vec<Element<'_, Message>> = programs
                .iter()
                .map(|p| {
                    let armed = args.armed && !args.deciding.contains(&p.id);
                    program_row(p, args.icons, armed)
                })
                .collect();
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
    let target = p.targets.first().map_or_else(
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
        if p.quiet_until_unix_ms > 0 {
            let until = format::format_local_ms(p.quiet_until_unix_ms);
            t_fmt("blocked_quiet", &[("time", &until)])
        } else {
            t("blocked_asks_again").to_string()
        },
        t_fmt("blocked_last_target", &[("target", &target)]),
    ]
}

fn program_row<'a>(
    p: &'a proto::BlockedProgram,
    icons: &Icons,
    armed: bool,
) -> Element<'a, Message> {
    let decide = |action| {
        armed.then(|| Message::DecideBlocked {
            id: p.id.clone(),
            action,
        })
    };
    let name = p
        .process
        .as_ref()
        .map_or_else(|| t("unknown").to_string(), convert::process_display);
    let [why, last, next, target] = detail_lines(p);
    // Cut at the edge rather than wrapped, for the same reason.
    let line = |text: String| ui_text(text).size(sz(11)).wrapping(Wrapping::None);
    let about = column![
        row![
            icons::place(vouched_exe(p).and_then(|exe| icons.get(exe)), icons::SIDE),
            ui_text_bold(name).size(sz(14)),
        ]
        .spacing(8)
        .align_y(iced::Alignment::Center),
        // In a column of its own: a folder's name can be a sentence.
        detail_row(plain(t("prompt_row_path"), path_label(p))),
        line(why),
        line(last),
        line(next),
        container(line(target).wrapping(Wrapping::WordOrGlyph))
            .height(theme::scaled(TARGET_HEIGHT))
            .clip(true),
    ]
    .extend(p.cannot_allow_program.then(|| {
        ui_text(t("blocked_cannot_allow"))
            .size(sz(11))
            .color(Palette::ERROR())
            .into()
    }))
    .spacing(3);

    container(
        column![
            container(about).width(Length::Fill).clip(true),
            row![
                Space::new().width(Length::Fill),
                button(ui_text(t("blocked_allow")).size(sz(12)))
                    .padding([4, 12])
                    .on_press_maybe(
                        decide(proto::Action::Allow).filter(|_| !p.cannot_allow_program)
                    )
                    .style(iced::widget::button::success),
                button(ui_text(t("blocked_block")).size(sz(12)))
                    .padding([4, 12])
                    .on_press_maybe(decide(proto::Action::Deny))
                    .style(iced::widget::button::danger),
            ]
            .spacing(8),
        ]
        .spacing(6),
    )
    .padding(10)
    .width(Length::Fill)
    .style(theme::panel)
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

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
            let node = crate::views::lay_out(program_row(&p, &Icons::default(), true), width);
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
        let node = crate::views::lay_out(program_row(&p, &Icons::default(), true), 416.0);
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
            let node = crate::views::lay_out(program_row(p, icons, true), 420.0);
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
            crate::views::lay_out(program_row(p, &Icons::default(), true), 420.0)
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
