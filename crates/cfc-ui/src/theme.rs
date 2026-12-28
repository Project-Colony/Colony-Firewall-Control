//! Typography and the container/button styles, all read from the active
//! Colony palette and text scale.
//!
//! Nothing here holds a colour or a size of its own: colours come from
//! [`colony_ui::Palette`] (the user's theme, accent and high contrast) and
//! sizes from [`colony_ui::sz`] (both text-size preferences), so a theme or
//! scale change redraws everything with no restart.

use colony_ui::{contrast_on, contrast_ratio, Palette};
use iced::widget::{button, container, progress_bar, text, Text};
use iced::{Background, Border, Color, Length, Shadow, Theme};

// --- Typography --------------------------------------------------------------

/// Text in the interface font at `sz(base)`. Every text in the window goes
/// through this (or [`ui_text_bold`]), so the dyslexia font and both text-size
/// preferences reach all of it.
pub fn ui_text<'a>(content: impl text::IntoFragment<'a>) -> Text<'a> {
    text(content).font(colony_ui::ui_font())
}

/// [`ui_text`] in the bold weight.
pub fn ui_text_bold<'a>(content: impl text::IntoFragment<'a>) -> Text<'a> {
    text(content).font(bold_font())
}

/// The bold weight of the interface font, or its only one. OpenDyslexic has no
/// bold, and asked for it the text engine takes another font of the machine.
pub fn bold_font() -> iced::Font {
    if colony_ui::is_dyslexia_font() {
        colony_ui::ui_font()
    } else {
        colony_ui::ui_font_bold()
    }
}

/// The scaled size for a base size: shorthand for [`colony_ui::sz`].
pub fn sz(base: u16) -> f32 {
    colony_ui::sz(base)
}

/// A fixed width laid out at a text scale of 1.0, grown with the scale so the
/// text it holds still fits.
pub fn scaled(base: f32) -> Length {
    Length::Fixed(base * colony_ui::font_scale())
}

/// Right padding of a list that scrolls. The scrollbar is 10 px wide and floats
/// over the content; the room is there with or without it, so that no button
/// moves when the list outgrows the window.
pub const SCROLLBAR_ROOM: f32 = 14.0;

/// The iced theme for the active palette, so the widgets this app does not
/// style itself (text inputs, pick lists, scrollbars) follow it too.
pub fn iced_theme() -> Theme {
    Theme::custom(
        "Colony".to_string(),
        iced::theme::Palette {
            background: Palette::BG_PRIMARY(),
            text: Palette::TEXT_PRIMARY(),
            primary: Palette::ACCENT(),
            success: Palette::SUCCESS(),
            warning: Palette::WARNING(),
            danger: Palette::ERROR(),
        },
    )
}

/// The quietest text colour of the theme that can be read on `page` at a small
/// size: 4.5 to 1, the WCAG minimum. A few themes have none.
pub fn hint_on(page: Color) -> Color {
    [
        Palette::TEXT_MUTED(),
        Palette::TEXT_SECONDARY(),
        Palette::TEXT_PRIMARY(),
    ]
    .into_iter()
    .find(|ink| contrast_ratio(*ink, page) >= 4.5)
    .unwrap_or_else(|| contrast_on(page))
}

/// `from` with a `share` of `to` in it.
pub fn blend(from: Color, to: Color, share: f32) -> Color {
    let part = |from: f32, to: f32| from + (to - from) * share;
    Color {
        r: part(from.r, to.r),
        g: part(from.g, to.g),
        b: part(from.b, to.b),
        a: 1.0,
    }
}

/// A colour at `alpha`, for tints laid over the page.
fn tint(color: Color, alpha: f32) -> Color {
    Color { a: alpha, ..color }
}

// --- Container styles --------------------------------------------------------

/// Sidebar background - slightly darker than the page.
pub fn sidebar_bg(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Palette::BG_SIDEBAR())),
        text_color: Some(Palette::TEXT_PRIMARY()),
        ..Default::default()
    }
}

/// Main content card - bordered box on the page. No shadow here or in any
/// other style: iced's software renderer draws only the changed parts of the
/// window, but the shadow whole, so it gets darker with every frame.
pub fn card(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Palette::BG_PRIMARY())),
        border: Border {
            color: Palette::BORDER_SUBTLE(),
            width: 1.0,
            radius: 6.0.into(),
        },
        text_color: Some(Palette::TEXT_PRIMARY()),
        shadow: Shadow::default(),
        snap: false,
    }
}

/// Header strip across the top of the main panel.
pub fn header_bar(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Palette::BG_SIDEBAR())),
        text_color: Some(Palette::TEXT_PRIMARY()),
        ..Default::default()
    }
}

/// Footer strip with the status log.
pub fn footer_bar(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Palette::BG_CARD_PRESSED())),
        text_color: Some(Palette::TEXT_SECONDARY()),
        ..Default::default()
    }
}

/// A pill filled with `fill`, its text in whichever ink reads on it.
fn badge(fill: Color) -> container::Style {
    container::Style {
        background: Some(Background::Color(fill)),
        border: Border {
            color: fill,
            width: 0.0,
            radius: 10.0.into(),
        },
        text_color: Some(contrast_on(fill)),
        ..Default::default()
    }
}

/// Status badge backgrounds.
pub fn badge_ok(_theme: &Theme) -> container::Style {
    badge(Palette::SUCCESS())
}

pub fn badge_warn(_theme: &Theme) -> container::Style {
    badge(Palette::WARNING())
}

pub fn badge_err(_theme: &Theme) -> container::Style {
    badge(Palette::ERROR())
}

/// Sub-panel inside the body card (top-N tables, prompt cards).
pub fn panel(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Palette::BG_CARD())),
        border: Border {
            color: Palette::BORDER_SUBTLE(),
            width: 1.0,
            radius: 5.0.into(),
        },
        text_color: Some(Palette::TEXT_PRIMARY()),
        ..Default::default()
    }
}

/// A full-width strip tinted with `color`.
fn banner(color: Color, alpha: f32) -> container::Style {
    container::Style {
        background: Some(Background::Color(tint(color, alpha))),
        border: Border {
            color,
            width: 1.0,
            radius: 5.0.into(),
        },
        text_color: Some(Palette::TEXT_PRIMARY()),
        ..Default::default()
    }
}

/// Full-width strip for what is as it should be.
pub fn banner_ok(_theme: &Theme) -> container::Style {
    banner(Palette::SUCCESS(), 0.14)
}

/// Full-width warning strip - "the daemon is running but not enforcing".
pub fn banner_warn(_theme: &Theme) -> container::Style {
    banner(Palette::WARNING(), 0.18)
}

/// Full-width danger strip - enforcement is silently not happening.
pub fn banner_err(_theme: &Theme) -> container::Style {
    banner(Palette::ERROR(), 0.14)
}

/// Live-feed row tint for a blocked flow, so denies read at a glance.
pub fn row_denied(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(tint(Palette::ERROR(), 0.07))),
        text_color: Some(Palette::TEXT_PRIMARY()),
        ..Default::default()
    }
}

/// What every other row of a list is filled with: a little darker than the
/// page, or lighter where the page is too dark for that or where the text
/// would fall below 4.5 to 1.
pub fn alternate_fill() -> Color {
    let page = Palette::BG_PRIMARY();
    let [darker, lighter] = [Color::BLACK, Color::WHITE].map(|toward| {
        (1..=20)
            .map(|step| blend(page, toward, step as f32 * 0.03))
            .find(|fill| contrast_ratio(*fill, page) >= 1.1)
    });
    let readable = |fill: &Color| contrast_ratio(Palette::TEXT_PRIMARY(), *fill) >= 4.5;
    darker
        .filter(readable)
        .or(lighter.filter(readable))
        .or(darker)
        .or(lighter)
        .unwrap_or(page)
}

/// Every other row of a list.
pub fn row_alternate(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(alternate_fill())),
        border: iced::border::rounded(3),
        ..Default::default()
    }
}

/// A one-pixel rule between sections.
pub fn divider(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Palette::DIVIDER())),
        ..Default::default()
    }
}

/// The line between two headers of a list. It can be dragged, and nothing else
/// shows that.
pub fn column_edge(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(column_edge_ink())),
        ..Default::default()
    }
}

/// 3 to 1 on the page, the WCAG minimum for a part of a control. The divider of
/// most themes has less than 1.5.
fn column_edge_ink() -> Color {
    let ink = |step| {
        blend(
            Palette::DIVIDER(),
            Palette::TEXT_PRIMARY(),
            step as f32 * 0.05,
        )
    };
    (0..=20)
        .map(ink)
        .find(|ink| contrast_ratio(*ink, Palette::BG_PRIMARY()) >= 3.0)
        .unwrap_or_else(Palette::TEXT_PRIMARY)
}

/// Prompt countdown - an accent bar draining over the progress track.
pub fn countdown_bar(_theme: &Theme) -> progress_bar::Style {
    progress_bar::Style {
        background: Background::Color(Palette::BG_PROGRESS()),
        bar: Background::Color(Palette::ACCENT_PROGRESS()),
        border: Border {
            color: Palette::BORDER_SUBTLE(),
            width: 1.0,
            radius: 3.0.into(),
        },
    }
}

/// Same bar in the warning colour, for the last few seconds before the
/// daemon decides.
pub fn countdown_bar_urgent(_theme: &Theme) -> progress_bar::Style {
    progress_bar::Style {
        background: Background::Color(Palette::BG_PROGRESS()),
        bar: Background::Color(Palette::WARNING()),
        border: Border {
            color: Palette::WARNING(),
            width: 1.0,
            radius: 3.0.into(),
        },
    }
}

/// The surface of the prompt window. Its corners are cut and its edge drawn on
/// top of what it holds (see `views::prompt_window`).
pub fn prompt_window(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Palette::BG_CARD())),
        text_color: Some(Palette::TEXT_PRIMARY()),
        ..Default::default()
    }
}

/// What the box of a destination in the prompt window is filled with. Half of
/// the themes give a field the colour of a card, where no box would show.
pub fn destination_fill() -> Color {
    blend(Palette::BG_CARD(), Palette::TEXT_PRIMARY(), 0.09)
}

/// The box of a destination in the prompt window.
pub fn destination(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(destination_fill())),
        border: iced::border::rounded(9),
        ..Default::default()
    }
}

// --- Button styles -----------------------------------------------------------

/// A borderless button: no background until hovered, `ink` text.
fn flat(status: button::Status, ink: Color) -> button::Style {
    button::Style {
        background: match status {
            button::Status::Hovered => Some(Background::Color(Palette::BG_CARD_HOVER())),
            _ => None,
        },
        text_color: ink,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 3.0.into(),
        },
        shadow: Shadow::default(),
        snap: false,
    }
}

/// Clickable column header. Reads as a label until hovered.
pub fn column_header(_theme: &Theme, status: button::Status) -> button::Style {
    flat(status, Palette::TEXT_PRIMARY())
}

/// Borderless icon button (copy affordance, log dismiss).
pub fn subtle_icon(_theme: &Theme, status: button::Status) -> button::Style {
    flat(status, Palette::TEXT_MUTED())
}

/// Inline link ("Customize this rule before creating it"). Accent text on
/// no background, so it reads as a way out of the three big buttons rather
/// than as a fourth one.
pub fn link_button(_theme: &Theme, status: button::Status) -> button::Style {
    flat(status, Palette::ACCENT())
}

/// One of the two answers of the prompt window: `fill`, with whichever ink
/// reads on it. Pale until it may be clicked.
pub fn answer(fill: Color, status: button::Status) -> button::Style {
    let ink = contrast_on(fill);
    let (background, text_color) = match status {
        button::Status::Active => (fill, ink),
        button::Status::Hovered => (blend(fill, ink, 0.10), ink),
        button::Status::Pressed => (blend(fill, ink, 0.20), ink),
        button::Status::Disabled => (tint(fill, 0.45), tint(ink, 0.7)),
    };
    button::Style {
        background: Some(Background::Color(background)),
        text_color,
        border: iced::border::rounded(9),
        shadow: Shadow::default(),
        snap: false,
    }
}

/// "Not now" as one of the two answers of the prompt window: neither the
/// green of Allow nor the red of Block.
pub fn not_now_fill() -> Color {
    blend(Palette::BG_CARD(), Palette::TEXT_PRIMARY(), 0.22)
}

/// The quieter answers of the prompt window: plain text until hovered.
pub fn quiet_answer(_theme: &Theme, status: button::Status) -> button::Style {
    let ink = Palette::TEXT_SECONDARY();
    flat(
        status,
        match status {
            button::Status::Disabled => tint(ink, 0.6),
            _ => ink,
        },
    )
}

/// Subordinate action row ("Allow once"). Outlined rather than filled, so it
/// never competes with the three decisions above it.
pub fn action_secondary(_theme: &Theme, status: button::Status) -> button::Style {
    button::Style {
        background: match status {
            button::Status::Hovered => Some(Background::Color(Palette::BG_CARD_HOVER())),
            button::Status::Disabled => None,
            _ => Some(Background::Color(Palette::BG_PRIMARY())),
        },
        text_color: match status {
            button::Status::Disabled => Palette::TEXT_MUTED(),
            _ => Palette::TEXT_PRIMARY(),
        },
        border: Border {
            color: Palette::BORDER_SUBTLE(),
            width: 1.0,
            radius: 4.0.into(),
        },
        shadow: Shadow::default(),
        snap: false,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The active theme is process-wide, and tests run in parallel. For those
    /// that change it and those that compare colours.
    pub(crate) fn theme_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every style follows the active theme: none of them keeps a colour of
    /// its own, so switching the theme changes what each one draws.
    #[test]
    fn styles_follow_the_active_theme() {
        let _lock = theme_lock();
        let theme = Theme::Light;
        let draw = || {
            let c = |s: container::Style| {
                (
                    s.background.map(|b| format!("{b:?}")),
                    s.text_color,
                    s.border.color,
                )
            };
            let b = |s: button::Style| (s.background.map(|b| format!("{b:?}")), s.text_color);
            let p =
                |s: progress_bar::Style| (format!("{:?}", s.background), format!("{:?}", s.bar));
            (
                [
                    c(sidebar_bg(&theme)),
                    c(card(&theme)),
                    c(header_bar(&theme)),
                    c(footer_bar(&theme)),
                    c(badge_ok(&theme)),
                    c(badge_warn(&theme)),
                    c(badge_err(&theme)),
                    c(panel(&theme)),
                    c(banner_ok(&theme)),
                    c(banner_warn(&theme)),
                    c(banner_err(&theme)),
                    c(row_denied(&theme)),
                    c(row_alternate(&theme)),
                    c(divider(&theme)),
                    c(column_edge(&theme)),
                ],
                [
                    b(column_header(&theme, button::Status::Hovered)),
                    b(subtle_icon(&theme, button::Status::Hovered)),
                    b(link_button(&theme, button::Status::Hovered)),
                    b(action_secondary(&theme, button::Status::Active)),
                ],
                [p(countdown_bar(&theme)), p(countdown_bar_urgent(&theme))],
            )
        };
        colony_ui::set_active_theme("parchment", "light");
        let parchment = draw();
        colony_ui::set_active_theme("gruvbox", "dark");
        let gruvbox = draw();
        colony_ui::set_active_theme("parchment", "light");

        for (i, (a, b)) in parchment.0.iter().zip(&gruvbox.0).enumerate() {
            assert_ne!(a, b, "container style #{i} ignores the theme");
        }
        for (i, (a, b)) in parchment.1.iter().zip(&gruvbox.1).enumerate() {
            assert_ne!(a, b, "button style #{i} ignores the theme");
        }
        for (i, (a, b)) in parchment.2.iter().zip(&gruvbox.2).enumerate() {
            assert_ne!(a, b, "progress style #{i} ignores the theme");
        }
    }

    /// The other rows can be told apart, and read, in every theme. So can the
    /// line to drag.
    #[test]
    fn rows_and_column_edges_show_in_every_theme() {
        let _lock = theme_lock();
        for family in colony_ui::THEME_FAMILIES {
            for variant in family.variants {
                colony_ui::set_active_theme(family.key, variant.key);
                let (page, fill) = (Palette::BG_PRIMARY(), alternate_fill());
                let name = format!("{}/{}", family.key, variant.key);
                let seen = contrast_ratio(fill, page);
                assert!((1.1..1.35).contains(&seen), "{name}: {seen}");
                // One theme has less than 4.5 on the page already, and no
                // lighter fill: it loses what tells the rows apart, no more.
                let read = |ground| contrast_ratio(Palette::TEXT_PRIMARY(), ground);
                let least = if read(page) < 4.5 {
                    read(page) / seen - 0.01
                } else {
                    4.5
                };
                assert!(read(fill) >= least, "{name}: {}", read(fill));
                let edge = contrast_ratio(column_edge_ink(), page);
                assert!((3.0..4.5).contains(&edge), "{name}: {edge}");
            }
        }
        colony_ui::set_active_theme("parchment", "light");
    }

    #[test]
    fn the_sidebar_hints_can_be_read_in_every_theme() {
        let _lock = theme_lock();
        for family in colony_ui::THEME_FAMILIES {
            for variant in family.variants {
                colony_ui::set_active_theme(family.key, variant.key);
                let ratio = contrast_ratio(hint_on(Palette::BG_SIDEBAR()), Palette::BG_SIDEBAR());
                assert!(ratio >= 4.5, "{}/{}: {ratio}", family.key, variant.key);
            }
        }
        colony_ui::set_active_theme("parchment", "light");
    }

    /// Badge text is picked for its fill, not fixed to white: white on a
    /// light theme's amber is unreadable.
    #[test]
    fn badge_text_reads_on_its_fill() {
        let _lock = theme_lock();
        let theme = Theme::Light;
        for family in colony_ui::THEME_FAMILIES {
            for variant in family.variants {
                colony_ui::set_active_theme(family.key, variant.key);
                for style in [badge_ok(&theme), badge_warn(&theme), badge_err(&theme)] {
                    let Some(Background::Color(fill)) = style.background else {
                        panic!("a badge has a solid fill");
                    };
                    let ink = style.text_color.expect("a badge sets its text colour");
                    assert_eq!(ink, contrast_on(fill), "{}/{}", family.key, variant.key);
                }
            }
        }
        colony_ui::set_active_theme("parchment", "light");
    }
}
