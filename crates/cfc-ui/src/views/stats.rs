//! Daemon counters, the health signals that come with them, and two
//! breakdowns computed from the live feed this session.

use cfc_client::{convert, proto};
use iced::widget::{column, container, row, scrollable, Space};
use iced::{Element, Length};

use crate::app::Message;
use crate::format;
use crate::i18n::{t, t_fmt};
use crate::session_stats::{Counts, SessionStats};
use crate::theme::{self, sz, ui_text};

const TOP_N: usize = 10;

pub fn view<'a>(
    status: Option<&'a proto::StatusResponse>,
    session: &'a SessionStats,
    now_ms: i64,
) -> Element<'a, Message> {
    let Some(s) = status else {
        return container(ui_text(t("stats_waiting")).size(sz(13)))
            .padding(16)
            .into();
    };

    let mut blocks: Vec<Element<'a, Message>> = Vec::new();

    // A running daemon that never sees a packet is the failure mode that
    // looks exactly like everything being fine.
    if !s.enforcing {
        blocks.push(banner(
            theme::banner_err,
            t("badge_not_enforcing"),
            t("stats_not_enforcing_body"),
        ));
    }
    if lacks_kernel_part(s) {
        blocks.push(banner(
            theme::banner_warn,
            t("badge_no_kernel"),
            t("stats_no_kernel_body"),
        ));
    }
    if s.skipped_rules > 0 {
        blocks.push(banner(
            theme::banner_warn,
            t("stats_rules_skipped"),
            &t_fmt(
                "stats_rules_skipped_body",
                &[("count", &s.skipped_rules.to_string())],
            ),
        ));
    }
    if s.paused {
        blocks.push(banner(
            theme::banner_warn,
            t("badge_paused"),
            &t_fmt(
                "stats_paused_body",
                &[(
                    "resume",
                    &format::format_resume_in(s.resume_at_unix_ms, now_ms),
                )],
            ),
        ));
    }

    blocks.push(
        row![
            stat_card(t("stats_daemon_version"), s.version.clone()),
            stat_card(t("stats_uptime"), humanize_seconds(s.uptime_seconds)),
            stat_card(t("stats_rules"), s.rules_count.to_string()),
            stat_card(t("stats_pending"), s.prompts_pending.to_string()),
            Space::new().width(Length::Fill),
        ]
        .spacing(10)
        .into(),
    );
    blocks.push(
        row![
            stat_card(t("stats_seen"), s.connections_seen.to_string()),
            stat_card(t("stats_allowed"), s.connections_allowed.to_string()),
            stat_card(t("stats_denied"), s.connections_denied.to_string()),
            Space::new().width(Length::Fill),
        ]
        .spacing(10)
        .into(),
    );

    // The live policy, i.e. what happens when nobody answers.
    blocks.push(
        row![
            stat_small(
                t("stats_prompt_timeout"),
                format!("{}s", s.prompt_timeout_secs)
            ),
            stat_small(
                t("stats_on_timeout"),
                format::action_label(s.timeout_action).to_string()
            ),
            stat_small(
                t("stats_no_ui"),
                format::action_label(s.no_ui_action).to_string()
            ),
            Space::new().width(Length::Fill),
        ]
        .spacing(10)
        .into(),
    );

    blocks.push(
        ui_text(t_fmt(
            "stats_session_note",
            &[("count", &session.events().to_string())],
        ))
        .size(sz(10))
        .into(),
    );
    blocks.push(
        row![
            top_table(t("stats_top_apps"), session.top_apps(TOP_N), true),
            top_table(t("stats_top_dests"), session.top_dests(TOP_N), false),
        ]
        .spacing(10)
        .into(),
    );

    container(scrollable(column(blocks).spacing(12).padding(4)))
        .padding(16)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

fn banner<'a>(
    style: fn(&iced::Theme) -> iced::widget::container::Style,
    title: &'a str,
    body: &str,
) -> Element<'a, Message> {
    container(
        column![
            ui_text(format!("⚠ {title}")).size(sz(14)),
            ui_text(body.to_string()).size(sz(11))
        ]
        .spacing(3),
    )
    .padding(10)
    .width(Length::Fill)
    .style(style)
    .into()
}

fn stat_card<'a>(label: &'a str, value: String) -> Element<'a, Message> {
    container(column![ui_text(label).size(sz(11)), ui_text(value).size(sz(22))].spacing(4))
        .padding(12)
        .width(theme::scaled(170.0))
        .style(theme::panel)
        .into()
}

fn stat_small<'a>(label: &'a str, value: String) -> Element<'a, Message> {
    container(column![ui_text(label).size(sz(10)), ui_text(value).size(sz(14))].spacing(2))
        .padding(8)
        .width(theme::scaled(170.0))
        .style(theme::panel)
        .into()
}

/// `programs` labels the keys with [`app_label`]; destinations are already
/// display-safe and short enough to show whole.
fn top_table<'a>(
    title: &'a str,
    rows: Vec<(&'a str, Counts)>,
    programs: bool,
) -> Element<'a, Message> {
    let mut body: Vec<Element<'a, Message>> = vec![row![
        ui_text(title).size(sz(13)),
        Space::new().width(Length::Fill),
        ui_text(t("stats_columns")).size(sz(9)),
    ]
    .align_y(iced::Alignment::Center)
    .into()];

    if rows.is_empty() {
        body.push(ui_text(t("stats_nothing")).size(sz(11)).into());
    }

    for (key, counts) in rows {
        let label = if programs {
            app_label(key)
        } else {
            key.to_string()
        };
        body.push(
            row![
                ui_text(label).size(sz(11)).width(Length::Fill),
                ui_text(format!(
                    "{} / {} / {}",
                    counts.total, counts.allowed, counts.denied
                ))
                .size(sz(11)),
            ]
            .spacing(6)
            .align_y(iced::Alignment::Center)
            .into(),
        );
    }

    container(column(body).spacing(3))
        .padding(10)
        .width(Length::Fill)
        .style(theme::panel)
        .into()
}

/// The label of a Top apps row: the program's whole path, escaped like
/// every other program name. A file name alone let `/tmp/firefox` pass for
/// `/usr/bin/firefox`.
fn app_label(key: &str) -> String {
    convert::display_safe(key)
}

fn humanize_seconds(s: u64) -> String {
    let d = s / 86400;
    let h = (s % 86400) / 3600;
    let m = (s % 3600) / 60;
    let sec = s % 60;
    if d > 0 {
        t_fmt(
            "uptime_days",
            &[("days", &d.to_string()), ("hours", &h.to_string())],
        )
    } else if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m {sec}s")
    } else {
        format!("{sec}s")
    }
}

/// The daemon runs without its eBPF programs. Everything still works then, but
/// it can miss the program behind a connection, and refuses that one.
pub(crate) fn lacks_kernel_part(s: &proto::StatusResponse) -> bool {
    matches!(s.enforcement.as_str(), "off" | "unavailable")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn a_missing_kernel_part_is_told() {
        let told = |level: &str| {
            lacks_kernel_part(&proto::StatusResponse {
                enforcement: level.into(),
                ..Default::default()
            })
        };
        assert!(["off", "unavailable"].into_iter().all(told));
        // An older daemon, and one that has not finished starting.
        assert!(![
            "",
            "starting",
            "pinned",
            "inherited",
            "process",
            "unsteered"
        ]
        .into_iter()
        .any(told));
    }

    /// What the page says about a pause and about nobody answering is whole.
    /// Called for every language, font and text size.
    pub(crate) fn check_policy(case: &str) {
        let body = t_fmt("stats_paused_body", &[("resume", "?")]);
        for width in crate::views::rooms() {
            let paused = banner(theme::banner_warn, t("badge_paused"), &body);
            crate::views::check_texts(paused, width - 40.0, case);
            for label in ["stats_on_timeout", "stats_no_ui"] {
                let card = stat_small(t(label), t("action_reject").to_string());
                crate::views::check_texts(card, width - 40.0, case);
            }
        }
    }

    #[test]
    fn uptime_picks_the_coarsest_useful_unit() {
        assert_eq!(humanize_seconds(0), "0s");
        assert_eq!(humanize_seconds(45), "45s");
        assert_eq!(humanize_seconds(3 * 60 + 7), "3m 7s");
        assert_eq!(humanize_seconds(2 * 3600 + 5 * 60), "2h 5m");
        assert_eq!(humanize_seconds(3 * 86400 + 4 * 3600), "3d 4h");
    }

    #[test]
    fn app_labels_show_the_whole_escaped_path() {
        assert_eq!(app_label("/tmp/firefox"), "/tmp/firefox");
        assert_eq!(app_label("unknown"), "unknown");
        let label = app_label("/home/u/\u{202e}gpj.exe");
        assert!(!label.contains('\u{202e}'), "{label}");
        assert!(label.ends_with("gpj.exe"), "{label}");
    }
}
