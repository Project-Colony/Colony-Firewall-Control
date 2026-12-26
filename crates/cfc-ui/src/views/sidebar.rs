//! The navigation sidebar: the app name, which opens Preferences, one entry
//! per tab and the keyboard shortcuts, in the Colony order
//! (design/navigation.md).

use colony_ui::{widgets, Palette, Typography};
use iced::widget::{button, column, container, row, Space};
use iced::{Alignment, Element, Length};

use crate::app::{Message, Tab};
use crate::i18n::t;
use crate::theme::{self, ui_text};

/// The sidebar's width at a text scale of 1.0; it grows with the scale so the
/// app name and the longest hint still fit on one line.
pub const SIDEBAR_WIDTH: f32 = 250.0;

/// The name in the identity button, as the desktop entry and the tray say it.
const APP_NAME: &str = "Colony Firewall";

/// `pending_prompts` is shown as a badge on the Prompts entry, `blocked` on
/// the blocked programs. `blocked` is `None` with a daemon that keeps no such
/// list and asks per connection: the entry is hidden, and the hints say what
/// the keys do there. While Preferences are open no tab is marked, and the
/// app name is. `incoming` says that the top prompt is about an incoming
/// connection, for which the keys mean something else.
pub fn view<'a>(
    tab: Tab,
    pending_prompts: usize,
    blocked: Option<u64>,
    prefs_open: bool,
    incoming: bool,
) -> Element<'a, Message> {
    let typo = Typography::current();
    let title_block = container(widgets::identity_button(
        &typo,
        APP_NAME,
        20,
        prefs_open,
        Message::TogglePreferences,
    ))
    .padding([16, 8]);
    // No tab reads as current while Preferences cover them.
    let tab = (!prefs_open).then_some(tab);

    let switch_hint = match blocked {
        Some(_) => "hint_switch_tab_blocked",
        None => "hint_switch_tab",
    };
    let answers: &[&str] = match blocked {
        // No key lets another machine in.
        _ if incoming => &["hint_not_now", "hint_block_program"],
        Some(_) => &[
            "hint_allow_once",
            "hint_deny_once",
            "hint_allow_program",
            "hint_block_program",
        ],
        None => &[
            "hint_allow_once",
            "hint_block_once",
            "hint_allow_program",
            "hint_block_program",
        ],
    };

    let nav = column![
        nav_entry(
            &typo,
            t("tab_prompts"),
            Tab::Prompts,
            tab,
            pending_prompts as u64
        ),
        nav_entry(&typo, t("tab_rules"), Tab::Rules, tab, 0),
        nav_entry(&typo, t("tab_live"), Tab::Live, tab, 0),
        nav_entry(&typo, t("tab_stats"), Tab::Stats, tab, 0),
    ]
    .extend(blocked.map(|count| nav_entry(&typo, t("tab_blocked"), Tab::Blocked, tab, count)))
    .push(nav_entry(&typo, t("tab_incoming"), Tab::Incoming, tab, 0))
    .spacing(2);

    // Not the kit's `nav_hint`, the faintest text of each theme: with a prompt
    // open, only these lines say what the keys do.
    let ink = theme::hint_on(Palette::BG_SIDEBAR());
    let hint = |text: &'static str| ui_text(text).size(typo.sz(10)).color(ink);
    let hints = column![hint(t(switch_hint)), hint(t("hint_keys_title"))]
        .extend(answers.iter().map(|key| hint(t(key)).into()))
        .push(hint(concat!("v", env!("CARGO_PKG_VERSION"))))
        .spacing(1);

    let inner = column![
        title_block,
        container(Space::new().height(Length::Fixed(1.0)))
            .width(Length::Fill)
            .style(theme::divider),
        column![widgets::nav_label(&typo, t("nav_views")), nav]
            .spacing(6)
            .padding([12, 8]),
        Space::new().height(Length::Fill),
        container(hints).padding([8, 16]),
    ]
    .height(Length::Fill);

    container(inner)
        .width(Length::Fixed(SIDEBAR_WIDTH * typo.scale))
        .height(Length::Fill)
        .style(theme::sidebar_bg)
        .into()
}

/// One tab entry: the kit's `nav_item`, plus a count when there is one,
/// styled the same way. Only prompts wait for an answer, so only their count
/// is red.
fn nav_entry<'a>(
    typo: &Typography,
    name: &'a str,
    this: Tab,
    current: Option<Tab>,
    badge: u64,
) -> Element<'a, Message> {
    let selected = current == Some(this);
    if badge == 0 {
        return widgets::nav_item(typo, name, selected, Message::TabSelected(this));
    }
    button(
        row![
            // It wraps before it takes the room of the count, which a long name
            // in OpenDyslexic did.
            ui_text(name).size(typo.sz(13)).width(Length::Fill),
            container(ui_text(badge.to_string()).size(typo.sz(11)))
                .padding([1, 7])
                .style(if this == Tab::Prompts {
                    theme::badge_err
                } else {
                    theme::badge_warn
                }),
        ]
        .align_y(Alignment::Center),
    )
    .on_press(Message::TabSelected(this))
    .padding([8, 14])
    .width(Length::Fill)
    .style(widgets::selection_style(selected))
    .into()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Every name and hint is whole, beside a count of three digits. Called
    /// for every language, font and text size.
    pub(crate) fn check_names(case: &str) {
        let width = SIDEBAR_WIDTH * colony_ui::font_scale();
        for (blocked, incoming) in [(None, false), (Some(120), false), (Some(120), true)] {
            let sidebar = view(Tab::Incoming, 120, blocked, false, incoming);
            crate::views::check_texts(sidebar, width, case);
        }
    }
}
