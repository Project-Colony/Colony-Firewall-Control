//! The Rules list: a table whose column edges can be dragged, and one block of
//! lines per rule where the window has no room for a table.

use cfc_client::{convert, proto};
use iced::alignment::Horizontal;
use iced::widget::text::Wrapping;
use iced::widget::{
    button, column, container, mouse_area, responsive, row, scrollable, Button, Row, Space,
};
use iced::{mouse, touch, window, Alignment, Element, Event, Length, Padding};
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use serde_json::Value;
use std::collections::BTreeMap;

use crate::app::{Message, CONFIRM_MS};
use crate::format;
use crate::i18n::{t, t_fmt};
use crate::theme::{self, sz, ui_text};
use crate::views::prompt_window::text_width;
use crate::views::rules::{RuleSort, SortKey};

/// A column the user can widen or narrow. The name takes what these leave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    On,
    Action,
    Duration,
    Created,
    Hits,
}

const COLUMNS: [(Column, &str); 5] = [
    (Column::On, "on"),
    (Column::Action, "action"),
    (Column::Duration, "duration"),
    (Column::Created, "created"),
    (Column::Hits, "hits"),
];

impl Column {
    /// Whether the edge to drag is the right one. It is the one toward the
    /// name, so that the edge follows the pointer.
    fn grows_to_the_right(self) -> bool {
        matches!(self, Self::On | Self::Action | Self::Duration)
    }
}

/// The widths the user chose, at a text scale of 1. A column without one is as
/// wide as its texts.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ColumnWidths([Option<f32>; COLUMNS.len()]);

impl ColumnWidths {
    /// Reads what [`Serialize`] wrote. What is not a usable width is left out.
    pub fn from_saved(value: Option<&Value>) -> Self {
        Self(COLUMNS.map(|(_, key)| {
            let width = value?.get(key)?.as_f64()? as f32;
            (MIN_WIDTH..=MAX_WIDTH).contains(&width).then_some(width)
        }))
    }
}

impl Serialize for ColumnWidths {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for ((_, key), width) in COLUMNS.iter().zip(self.0) {
            if let Some(width) = width {
                map.serialize_entry(key, &width)?;
            }
        }
        map.end()
    }
}

/// The narrowest and the widest column a drag leaves, at a text scale of 1.
const MIN_WIDTH: f32 = 28.0;
const MAX_WIDTH: f32 = 2_000.0;
/// The narrowest name column, at a text scale of 1. With less, no table.
const MIN_NAME: f32 = 180.0;
/// Between two columns. The edge to drag is in it.
const GAP: f32 = 12.0;
/// Left and right of what a row holds.
const ROW_PADDING: f32 = 6.0;
/// Left and right of the label of a row's button.
const BUTTON_PADDING: f32 = 8.0;
const TOGGLE_PADDING: f32 = 6.0;
const BUTTON_GAP: f32 = 6.0;

/// What the pointer does to the edge of a column.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Resize {
    /// Pressed: the column is `width` wide and can take `room` from the name.
    Grab {
        column: Column,
        width: f32,
        room: f32,
    },
    /// Moved to this x in the window.
    Move(f32),
    Release,
    /// Double-clicked: back to the width of the texts.
    Reset(Column),
}

impl Resize {
    /// What an event anywhere in the window does while an edge is held.
    pub fn while_held(event: &Event) -> Option<Self> {
        match event {
            Event::Mouse(mouse::Event::CursorMoved { position })
            | Event::Touch(touch::Event::FingerMoved { position, .. }) => {
                Some(Self::Move(position.x))
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))
            | Event::Touch(touch::Event::FingerLifted { .. } | touch::Event::FingerLost { .. })
            | Event::Window(window::Event::Unfocused) => Some(Self::Release),
            _ => None,
        }
    }
}

/// The edge that is being dragged.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Dragged {
    column: Column,
    width: f32,
    room: f32,
    /// Where the pointer was first seen. The press does not say.
    from: Option<f32>,
    /// The width chosen earlier, kept when the edge ends where it was.
    before: Option<f32>,
}

/// Applies `resize`. True when the widths are to be saved.
pub fn resize(widths: &mut ColumnWidths, dragged: &mut Option<Dragged>, resize: Resize) -> bool {
    match resize {
        Resize::Grab {
            column,
            width,
            room,
        } => {
            *dragged = Some(Dragged {
                column,
                width,
                room,
                from: None,
                before: widths.0[column as usize],
            });
            false
        }
        Resize::Move(x) => {
            let Some(drag) = dragged else {
                return false;
            };
            let Some(from) = drag.from else {
                drag.from = Some(x);
                return false;
            };
            let wider = if drag.column.grows_to_the_right() {
                x - from
            } else {
                from - x
            };
            let wider = wider.min(drag.room.max(0.0));
            let width = (drag.width + wider) / colony_ui::font_scale();
            widths.0[drag.column as usize] = if wider.abs() < 0.5 {
                drag.before
            } else {
                Some(width.clamp(MIN_WIDTH, MAX_WIDTH))
            };
            false
        }
        Resize::Release => dragged
            .take()
            .is_some_and(|drag| widths.0[drag.column as usize] != drag.before),
        Resize::Reset(column) => {
            *dragged = None;
            widths.0[column as usize].take().is_some()
        }
    }
}

/// What the list shows.
pub struct Args<'a> {
    pub rules: Vec<&'a proto::RuleInfo>,
    /// Those the search leaves out too: the columns are as wide as the texts
    /// of all of them, and stay where they are while one types.
    pub all: &'a [proto::RuleInfo],
    /// How many rules match the search, shown or not.
    pub matching: usize,
    pub sort: RuleSort,
    pub widths: &'a ColumnWidths,
    pub pending_delete: Option<&'a (String, i64)>,
    pub pending_enable: Option<&'a (String, i64)>,
    pub now_ms: i64,
}

pub fn view(args: Args<'_>) -> Element<'_, Message> {
    let needed = Needed::by(args.all);
    responsive(move |size| {
        let room = size.width - theme::SCROLLBAR_ROOM - 2.0 * ROW_PADDING;
        let fit = needed.fit(room, args.widths);
        let padding = Padding::default()
            .left(ROW_PADDING)
            .right(ROW_PADDING + theme::SCROLLBAR_ROOM);
        let head = match &fit {
            Some(fit) => table_header(args.sort, fit, needed.buttons),
            None => block_header(args.sort),
        };

        let widths = fit.as_ref().map_or(&needed.columns, |fit| &fit.columns);
        let toggle = widths[Column::On as usize];
        let mut rows: Vec<Element<'_, Message>> = Vec::with_capacity(args.rules.len() + 1);
        for (at, rule) in args.rules.iter().enumerate() {
            let parts = Parts::of(rule, &args, toggle, needed.delete);
            let content = match &fit {
                Some(fit) => parts.in_a_row(fit),
                None => parts.in_a_block(room, &needed),
            };
            let line = container(content)
                .padding([4.0, ROW_PADDING])
                .width(Length::Fill);
            rows.push(if at % 2 == 1 {
                line.style(theme::row_alternate).into()
            } else {
                line.into()
            });
        }
        if args.matching > args.rules.len() {
            let counts = [
                ("shown", &*args.rules.len().to_string()),
                ("count", &*args.matching.to_string()),
            ];
            rows.push(
                container(ui_text(t_fmt("rules_truncated", &counts)).size(sz(11)))
                    .padding([4.0, ROW_PADDING])
                    .into(),
            );
        }
        let list = column(rows).padding(Padding::default().right(theme::SCROLLBAR_ROOM));
        column![
            container(head).padding(padding),
            scrollable(list).height(Length::Fill),
        ]
        .spacing(4)
        .into()
    })
    .into()
}

/// How wide the texts are, in the font and size of the moment.
struct Needed {
    columns: [f32; COLUMNS.len()],
    /// The narrowest that the user can have them. A date or a number that is
    /// cut reads as another one.
    least: [f32; COLUMNS.len()],
    /// The delete button, whichever label it has: it stays where it is when
    /// it asks for the second click.
    delete: f32,
    buttons: f32,
    /// All that a block says beside its buttons where there is room for it.
    line: f32,
    /// The hits alone.
    hits: f32,
}

/// Between what a block says on one line.
const DOT: &str = " · ";

/// The widths of a table that has room for the name.
struct Fit {
    columns: [f32; COLUMNS.len()],
    name: f32,
}

impl Needed {
    fn by(rules: &[proto::RuleInfo]) -> Self {
        // A text laid out in exactly its own width can still be cut.
        fn width(text: &str, size: u16) -> f32 {
            text_width(text, false, sz(size)).ceil() + 1.0
        }
        fn widest<'t>(texts: &[&'t str], size: u16) -> (f32, &'t str) {
            let texts = texts.iter().map(|text| (width(text, size), *text));
            texts.fold((0.0, ""), |a, b| if b.0 > a.0 { b } else { a })
        }
        // The arrow has its place before the column is sorted by.
        let sorted_by = |key| width(&format!("{} ▼", t(key)), 11);
        let durations: BTreeMap<_, _> = rules
            .iter()
            .map(|r| ((r.duration, r.duration_seconds), r))
            .collect();
        let durations: Vec<String> = durations
            .into_values()
            .map(format::duration_label)
            .collect();
        let durations: Vec<&str> = durations.iter().map(String::as_str).collect();
        let most_hits = rules.iter().map(|r| r.hit_count).max().unwrap_or(0);
        let toggles = [t("rules_on"), t("rules_off"), t("rules_confirm_on")];
        let actions = [t("action_allow"), t("action_deny"), t("action_reject")];
        let (action, duration) = (widest(&actions, 12), widest(&durations, 12));
        // No digit is wider than an eight. In OpenDyslexic most are narrower.
        let created = "2088-08-08 08:08";
        let most_hits = "8".repeat(most_hits.to_string().len());
        let hits = t_fmt("rules_hits", &[("count", &most_hits)]);
        let delete =
            widest(&[t("rules_delete"), t("rules_confirm_delete")], 11).0 + 2.0 * BUTTON_PADDING;
        let edit = width(t("rules_edit"), 11) + 2.0 * BUTTON_PADDING;
        let mut least = [MIN_WIDTH * colony_ui::font_scale(); COLUMNS.len()];
        // The time goes on a second line.
        least[Column::Created as usize] = width("2088-08-08", 11);
        least[Column::Hits as usize] = width(&most_hits, 12);
        Self {
            least,
            columns: [
                (widest(&toggles, 11).0 + 2.0 * TOGGLE_PADDING).max(width(t("rules_col_on"), 11)),
                action.0.max(width(t("rules_col_action"), 11)),
                duration.0.max(width(t("rules_col_duration"), 11)),
                width(created, 11).max(sorted_by("rules_col_created")),
                width(&most_hits, 12).max(sorted_by("rules_col_hits")),
            ],
            delete,
            buttons: edit + BUTTON_GAP + delete,
            line: width(&[action.1, duration.1, created, &hits].join(DOT), 11),
            hits: width(&hits, 11),
        }
    }

    /// The columns of a table `room` wide, or `None` when they would leave too
    /// little for the name.
    fn fit(&self, room: f32, chosen: &ColumnWidths) -> Option<Fit> {
        let scale = colony_ui::font_scale();
        let mut columns = self.columns;
        for ((width, least), chosen) in columns.iter_mut().zip(self.least).zip(chosen.0) {
            *width = chosen.map_or(*width, |chosen| (chosen * scale).max(least));
        }
        let left = room - self.buttons - (COLUMNS.len() + 1) as f32 * GAP;
        let missing = MIN_NAME * scale - (left - columns.iter().sum::<f32>());
        if missing > 0.0 {
            // What the user gave a column beyond its texts goes first.
            let spare = |(width, needed): (&f32, &f32)| (width - needed).max(0.0);
            let spares: f32 = columns.iter().zip(&self.columns).map(spare).sum();
            if spares < missing {
                return None;
            }
            for (width, needed) in columns.iter_mut().zip(&self.columns) {
                *width -= spare((width, needed)) * missing / spares;
            }
        }
        Some(Fit {
            name: left - columns.iter().sum::<f32>(),
            columns,
        })
    }
}

impl Fit {
    fn width(&self, column: Column) -> f32 {
        self.columns[column as usize]
    }
}

fn table_header<'a>(sort: RuleSort, fit: &Fit, buttons: f32) -> Element<'a, Message> {
    let label = |key, column| {
        let text = ui_text(t(key)).size(sz(11)).wrapping(Wrapping::None);
        cell(text.into(), fit.width(column))
    };
    let sorted = |label, key, width| {
        let whole = sort_button(label, key, sort).width(Length::Fill);
        cell(whole.into(), width)
    };
    let edge = |column| {
        let line = container(Space::new().width(1).height(Length::Fill)).style(theme::column_edge);
        let room = fit.name - MIN_NAME * colony_ui::font_scale();
        let grab = Resize::Grab {
            column,
            width: fit.width(column),
            room,
        };
        mouse_area(container(line).center_x(GAP).height(theme::scaled(16.0)))
            .on_press(Message::ResizeRuleColumn(grab))
            // A tap is over before `Resize::while_held` is asked.
            .on_release(Message::ResizeRuleColumn(Resize::Release))
            .on_double_click(Message::ResizeRuleColumn(Resize::Reset(column)))
            .interaction(mouse::Interaction::ResizingColumn)
    };
    row![
        label("rules_col_on", Column::On),
        edge(Column::On),
        label("rules_col_action", Column::Action),
        edge(Column::Action),
        label("rules_col_duration", Column::Duration),
        edge(Column::Duration),
        sorted("rules_col_name", SortKey::Name, fit.name),
        edge(Column::Created),
        sorted(
            "rules_col_created",
            SortKey::Created,
            fit.width(Column::Created)
        ),
        edge(Column::Hits),
        sorted("rules_col_hits", SortKey::Hits, fit.width(Column::Hits)),
        Space::new().width(GAP + buttons),
    ]
    .align_y(Alignment::Center)
    .into()
}

/// Above the blocks: what they can be sorted by.
fn block_header<'a>(sort: RuleSort) -> Element<'a, Message> {
    row![
        sort_button("rules_col_name", SortKey::Name, sort),
        sort_button("rules_col_created", SortKey::Created, sort),
        sort_button("rules_col_hits", SortKey::Hits, sort),
    ]
    .spacing(16)
    .wrap()
    .vertical_spacing(0)
    .into()
}

fn sort_button<'a>(label: &str, key: SortKey, sort: RuleSort) -> Button<'a, Message> {
    let text = ui_text(format!("{}{}", t(label), sort.arrow(key)))
        .size(sz(11))
        .wrapping(Wrapping::None);
    button(text)
        .padding([4, 0])
        .on_press(Message::RulesSortBy(sort.toggled(key)))
        .style(theme::column_header)
}

/// `content` in a column: cut at its edge, never over the next one.
fn cell(content: Element<'_, Message>, width: f32) -> Element<'_, Message> {
    container(content).width(width).clip(true).into()
}

/// What a rule shows, however it is laid out.
struct Parts<'a> {
    rule: &'a proto::RuleInfo,
    toggle: Element<'a, Message>,
    name: Element<'a, Message>,
    summary: Element<'a, Message>,
    buttons: Row<'a, Message>,
}

impl<'a> Parts<'a> {
    fn of(r: &'a proto::RuleInfo, args: &Args<'_>, toggle: f32, delete: f32) -> Self {
        let is_armed = |pending: Option<&(String, i64)>| {
            pending.is_some_and(|(id, at)| {
                *id == r.id && args.now_ms.saturating_sub(*at) <= CONFIRM_MS
            })
        };
        let (label, style): (_, fn(&iced::Theme, button::Status) -> button::Style) = if r.enabled {
            ("rules_on", iced::widget::button::primary)
        } else if is_armed(args.pending_enable) {
            ("rules_confirm_on", iced::widget::button::warning)
        } else {
            ("rules_off", iced::widget::button::secondary)
        };
        // Pale for a moment before it takes the second click, which a double
        // click is not.
        let too_early = args
            .pending_enable
            .is_some_and(|(id, at)| *id == r.id && args.now_ms < *at);
        let label = ui_text(t(label)).size(sz(11)).wrapping(Wrapping::None);
        let toggle = button(label.center().width(Length::Fill))
            .padding([2.0, TOGGLE_PADDING])
            .width(toggle)
            .on_press_maybe((!too_early).then(|| Message::ToggleRuleEnabled(r.id.clone())))
            .clip(true)
            .style(style);

        // Two-step delete: the first click arms this row, a second click
        // within CONFIRM_MS actually removes the rule.
        let armed = is_armed(args.pending_delete);
        let delete_label = t(if armed {
            "rules_confirm_delete"
        } else {
            "rules_delete"
        });
        let buttons = row![
            button(ui_text(t("rules_edit")).size(sz(11)))
                .padding([2.0, BUTTON_PADDING])
                .on_press(Message::EditExistingRule(r.id.clone()))
                .style(iced::widget::button::secondary),
            button(
                ui_text(delete_label)
                    .size(sz(11))
                    .center()
                    .width(Length::Fill)
            )
            .padding([2.0, BUTTON_PADDING])
            .width(delete)
            .on_press(Message::DeleteRule(r.id.clone()))
            .style(if armed {
                iced::widget::button::danger
            } else {
                iced::widget::button::secondary
            }),
        ]
        .spacing(BUTTON_GAP);

        let name = if r.name.is_empty() {
            t("rules_unnamed").to_string()
        } else {
            convert::display_safe(&r.name)
        };
        // A path has no space to break at.
        let broken = |text: String, size| {
            ui_text(text)
                .size(sz(size))
                .wrapping(Wrapping::WordOrGlyph)
                .width(Length::Fill)
        };
        Self {
            rule: r,
            toggle: toggle.into(),
            name: broken(name, 12).into(),
            summary: broken(format::rule_scope(r), 10).into(),
            buttons,
        }
    }

    fn in_a_row(self, fit: &Fit) -> Element<'a, Message> {
        let r = self.rule;
        // In a column that was made narrower, on several lines.
        let text = |text: String, size, column| {
            let text = ui_text(text).size(sz(size)).wrapping(Wrapping::Word);
            cell(text.into(), fit.width(column))
        };
        row![
            self.toggle,
            text(format::action_label(r.action).into(), 12, Column::Action),
            text(format::duration_label(r), 12, Column::Duration),
            column![self.name, self.summary].spacing(1).width(fit.name),
            text(
                format::format_unix_ms(r.created_at_unix_ms),
                11,
                Column::Created
            ),
            text(r.hit_count.to_string(), 12, Column::Hits),
            self.buttons,
        ]
        .spacing(GAP)
        .align_y(Alignment::Center)
        .into()
    }

    /// In `room`. All the blocks of a list have the same lines, and nothing is
    /// measured for one of them: that took ten times as long as the rest.
    fn in_a_block(self, room: f32, needed: &Needed) -> Element<'a, Message> {
        const SPACING: f32 = 8.0;
        let r = self.rule;
        let details = [
            format::action_label(r.action).to_string(),
            format::duration_label(r),
            format::format_unix_ms(r.created_at_unix_ms),
        ]
        .join(DOT);
        let hits = t_fmt("rules_hits", &[("count", &r.hit_count.to_string())]);
        let both = |details, hits| format!("{details}{DOT}{hits}");
        let beside_the_buttons = |width| width + SPACING + needed.buttons <= room;
        let (above, beside) = if beside_the_buttons(needed.line) {
            (None, Some(both(details, hits)))
        } else if beside_the_buttons(needed.hits) {
            (Some(details), Some(hits))
        } else {
            (Some(both(details, hits)), None)
        };
        let text = |text| {
            ui_text(text)
                .size(sz(11))
                .wrapping(Wrapping::WordOrGlyph)
                .width(Length::Fill)
        };
        let last: Element<'_, Message> = match beside {
            Some(beside) => row![text(beside), self.buttons]
                .spacing(SPACING)
                .align_y(Alignment::Center)
                .into(),
            // One below the other where even they have no room.
            None => container(self.buttons.wrap().align_x(Horizontal::Right))
                .align_right(Length::Fill)
                .into(),
        };
        let name = row![self.toggle, self.name]
            .spacing(SPACING)
            .align_y(Alignment::Center);
        column![name, self.summary]
            .push(above.map(text))
            .push(last)
            .spacing(3)
            .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preferences::{Config, Language};
    use crate::views::rules::{self, ListArgs};
    use crate::views::{check_texts, clicks, clicks_in, lay_out, room_in, rooms, texts};

    fn rule(name: &str, exe: &str) -> proto::RuleInfo {
        proto::RuleInfo {
            id: name.into(),
            name: name.into(),
            enabled: true,
            action: proto::Action::Allow as i32,
            duration: proto::Duration::Always as i32,
            created_at_unix_ms: 1_798_380_000_000,
            hit_count: 1127,
            scope: Some(proto::RuleScope {
                exe_path: exe.into(),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn some_rules() -> Vec<proto::RuleInfo> {
        let mut restart = rule("blocked program zz_probe", &"/a/very-long.folder".repeat(9));
        restart.duration = proto::Duration::UntilRestart as i32;
        restart.action = proto::Action::Reject as i32;
        restart.enabled = false;
        vec![rule("default-systemd-resolved-dns", "/usr/bin/a"), restart]
    }

    fn table<'a>(rules: &'a [proto::RuleInfo], widths: &'a ColumnWidths) -> Element<'a, Message> {
        view(Args {
            rules: rules.iter().collect(),
            all: rules,
            matching: rules.len() + 1,
            sort: RuleSort::default(),
            widths,
            pending_delete: None,
            pending_enable: None,
            now_ms: 0,
        })
    }

    /// The table in this room, or that there is none.
    fn fit_in(room: f32, widths: &ColumnWidths) -> Option<Fit> {
        let rules = some_rules();
        Needed::by(&rules).fit(room, widths)
    }

    fn with_width(column: Column, width: f32) -> ColumnWidths {
        let mut widths = ColumnWidths::default();
        widths.0[column as usize] = Some(width);
        widths
    }

    /// "autoriser" was drawn over "toujours": its column was as wide as
    /// "allow". And a window too narrow for the table had rows without a name.
    ///
    /// The language and the font are those of the whole process, and the other
    /// tests read English at the same time: this one has a process of its own.
    #[test]
    fn every_text_is_whole_in_any_language_size_and_window() {
        const ALONE: &str = "CFC_TEST_ALONE";
        if std::env::var_os(ALONE).is_none() {
            let name = std::thread::current().name().unwrap().to_string();
            let alone = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name])
                .env(ALONE, "1")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&alone.stdout);
            assert!(
                alone.status.success() && said.contains("1 passed"),
                "{said}"
            );
            return;
        }
        let mut rules = some_rules();
        // Digits that OpenDyslexic draws wider than those of the largest number.
        rules[0].hit_count = 911_111_111;
        rules[1].hit_count = 888_888_888;
        rules[1].created_at_unix_ms = 1_849_334_880_000; // 2028-08-08 08:08
                                                         // What the line under a name can say, in words of the language.
        let mut from_here = rule("ssh", "");
        from_here.scope = Some(proto::RuleScope {
            direction: proto::Direction::Inbound as i32,
            has_direction: true,
            src_net: "local".into(),
            dst_port: 22,
            has_dst_port: true,
            ..Default::default()
        });
        let mut by_name = rule("old", "/usr/bin/a");
        let scope = by_name.scope.as_mut().unwrap();
        scope.dst_host = "a.example".into();
        scope.exe_sha256 = "ab".repeat(32);
        rules.extend([from_here, by_name]);
        let widths = ColumnWidths::default();
        for language in [Language::Fr, Language::En] {
            for (large, dyslexia_font) in [(false, false), (false, true), (true, false)] {
                let mut config = Config {
                    language,
                    ..Config::default()
                };
                config.standard.dyslexia_font = dyslexia_font;
                if large {
                    config.standard.font_size = colony_ui::FontSize::Large;
                    config.standard.text_size_a11y = colony_ui::TextSize::XLarge;
                }
                config.apply();
                let said = [2, 3].map(|i: usize| format::rule_scope(&rules[i]));
                let expected = match language {
                    Language::Fr => [
                        "entrant depuis le réseau local -> *:22",
                        "/usr/bin/a -> a.example [par nom, incertain] [ce fichier précis]",
                    ],
                    _ => [
                        "incoming from the local network -> *:22",
                        "/usr/bin/a -> a.example [by name, uncertain] [this exact file]",
                    ],
                };
                assert_eq!(said, expected);
                assert!(texts(table(&rules, &widths)).contains(&said[0]));
                let case = format!("{language:?}, large {large}, dyslexia {dyslexia_font}");
                let narrow = [330.0, 230.0, 180.0].map(|width| width * colony_ui::font_scale());
                for width in rooms().into_iter().chain(narrow).chain([1600.0]) {
                    check_texts(table(&rules, &widths), width, &case);
                }
                if !large && !dyslexia_font {
                    // The page around the list takes 16 px more.
                    let opening = room_in(crate::WINDOW.width) - 16.0;
                    let sent = clicks(table(&rules, &widths), opening);
                    let grab =
                        |m: &Message| matches!(m, Message::ResizeRuleColumn(Resize::Grab { .. }));
                    assert!(sent.iter().any(grab), "{case}: no edge to drag at first");
                }
            }
        }
    }

    #[test]
    fn the_name_keeps_its_place_or_there_is_no_table() {
        let _lock = crate::theme::tests::theme_lock();
        let own = ColumnWidths::default();
        assert!(fit_in(400.0, &own).is_none());
        let fit = fit_in(1200.0, &own).unwrap();
        assert!(fit.name > 500.0, "{}", fit.name);

        // A column the user made wide gives way before the table does, and has
        // its width back in a wider window.
        let wide = with_width(Column::Created, 500.0);
        assert_eq!(fit_in(1600.0, &wide).unwrap().width(Column::Created), 500.0);
        let fit = fit_in(1000.0, &wide).unwrap();
        assert!((MIN_NAME - 0.1..MIN_NAME + 0.1).contains(&fit.name));
        assert!((100.0..500.0).contains(&fit.width(Column::Created)));
        assert!(fit_in(400.0, &wide).is_none());
    }

    /// They moved with each letter, and a middle window went from blocks to a
    /// table and back.
    #[test]
    fn a_search_leaves_the_columns_where_they_are() {
        let _lock = crate::theme::tests::theme_lock();
        let rules = some_rules();
        let widths = ColumnWidths::default();
        let edges = |filter: &str| -> Vec<String> {
            let list = rules::view(ListArgs {
                rules: &rules,
                filter,
                editor: None,
                prompt: None,
                status: None,
                sort: RuleSort::default(),
                widths: &widths,
                pending_delete: None,
                pending_enable: None,
                now_ms: 0,
            });
            let sent = clicks(list, 1000.0).into_iter();
            sent.filter(|m| matches!(m, Message::ResizeRuleColumn(Resize::Grab { .. })))
                .map(|grab| format!("{grab:?}"))
                .collect()
        };
        let before = edges("");
        assert!(before.len() >= COLUMNS.len());
        // Leaves out the rule that lasts until the restart.
        assert_eq!(edges("resolved"), before);
    }

    /// 1348082 hits were "134808" in a column made for 48213, and "until
    /// restart" was "until" in one made for "always".
    #[test]
    fn a_narrow_column_does_not_make_another_date_or_number() {
        let _lock = crate::theme::tests::theme_lock();
        let mut rules = some_rules();
        rules[1].hit_count = 134_808_213;
        let mut widths = with_width(Column::Duration, 60.0);
        widths.0[Column::Created as usize] = Some(MIN_WIDTH);
        widths.0[Column::Hits as usize] = Some(MIN_WIDTH);
        let own = Needed::by(&rules).fit(1500.0, &ColumnWidths::default());
        let fit = Needed::by(&rules).fit(1500.0, &widths).unwrap();
        assert!(fit.width(Column::Created) < own.unwrap().width(Column::Created));
        check_texts(table(&rules, &widths), 1500.0, "narrow");
    }

    #[test]
    fn a_block_says_what_a_row_says() {
        let _lock = crate::theme::tests::theme_lock();
        let rules = some_rules();
        let widths = ColumnWidths::default();
        // `texts` lays out in 760 px. Large columns leave no room for a table.
        let row = texts(table(&rules, &widths));
        let narrow = container(table(&rules, &widths)).width(400);
        let block = texts(Element::from(narrow));
        for text in ["zz_probe", "until restart", "reject", "1127", "Delete"] {
            assert!(row.contains(text), "{text}: {row}");
            assert!(block.contains(text), "{text}: {block}");
        }
        assert!(block.contains(" · ") && !row.contains(" · "));
    }

    /// Measuring the line of each of 200 rules took 10 ms for every message.
    #[test]
    fn all_the_blocks_have_the_same_lines() {
        let _lock = crate::theme::tests::theme_lock();
        let rules = some_rules();
        let widths = ColumnWidths::default();
        let needed = Needed::by(&rules);
        let around = 2.0 * ROW_PADDING + theme::SCROLLBAR_ROOM;
        let enough = needed.line + 8.0 + needed.buttons + around;
        // Only the first rule, which says "always", has room in the second one.
        for (width, on_one_line) in [(enough, 2), (enough - 9.0, 0)] {
            let said = texts(Element::from(
                container(table(&rules, &widths)).width(width),
            ));
            let whole = |line: &&str| line.contains(DOT) && line.contains("hits: ");
            let count = said.lines().filter(whole).count();
            assert_eq!(count, on_one_line, "{width}: {said}");
        }
    }

    /// Beside the buttons the hits had what these left: one letter per line,
    /// then nothing.
    #[test]
    fn a_narrow_block_does_not_squeeze_the_hits() {
        let _lock = crate::theme::tests::theme_lock();
        let rules = [rule("a name", "/usr/bin/a")];
        let widths = ColumnWidths::default();
        let args = Args {
            rules: vec![],
            all: &rules,
            matching: 1,
            sort: RuleSort::default(),
            widths: &widths,
            pending_delete: None,
            pending_enable: None,
            now_ms: 0,
        };
        let needed = Needed::by(&rules);
        for room in (130..700).step_by(5) {
            let parts = Parts::of(&rules[0], &args, 46.0, needed.delete);
            let block = parts.in_a_block(room as f32, &needed);
            let height = lay_out(block, room as f32).size().height;
            assert!(height < 120.0, "{room}: {height}");
        }
    }

    #[test]
    fn each_edge_can_be_grabbed() {
        let _lock = crate::theme::tests::theme_lock();
        let rules = some_rules();
        let widths = ColumnWidths::default();
        let sent = clicks(table(&rules, &widths), 1000.0);
        for (column, key) in COLUMNS {
            let grabbed = sent.iter().any(|message| {
                matches!(message, Message::ResizeRuleColumn(Resize::Grab { column: c, .. }) if *c == column)
            });
            assert!(grabbed, "{key}");
        }
    }

    /// Only the words did.
    #[test]
    fn all_of_a_header_sorts() {
        let _lock = crate::theme::tests::theme_lock();
        let rules = some_rules();
        let widths = ColumnWidths::default();
        let fit = fit_in(1500.0 - 2.0 * ROW_PADDING - theme::SCROLLBAR_ROOM, &widths).unwrap();
        // Every third pixel of the middle of the header.
        let spots: Vec<usize> = (0..1500).step_by(3).collect();
        let sent = clicks_in(table(&rules, &widths), 1500.0, &spots, &[]);
        for (key, width) in [
            (SortKey::Name, fit.name),
            (SortKey::Created, fit.width(Column::Created)),
            (SortKey::Hits, fit.width(Column::Hits)),
        ] {
            let sorts = |m: &Message| matches!(m, Message::RulesSortBy(sort) if sort.key == key);
            let hit = sent.iter().filter(|(y, m)| *y == 8 && sorts(m)).count();
            assert!(hit as f32 * 3.0 >= width - 6.0, "{key:?}: {hit} of {width}");
        }
    }

    /// The press and the release of a tap can come together: the column then
    /// followed the pointer without a button.
    #[test]
    fn a_tap_on_an_edge_does_not_hold_it() {
        let _lock = crate::theme::tests::theme_lock();
        let rules = some_rules();
        let widths = ColumnWidths::default();
        let (mut after, mut dragged, mut grabs) = (widths.clone(), None, 0);
        for message in clicks(table(&rules, &widths), 1000.0) {
            // A click is a press and a release, and starts the next one free.
            if let Message::ResizeRuleColumn(what) = message {
                if matches!(what, Resize::Grab { .. }) {
                    assert!(dragged.is_none());
                    grabs += 1;
                }
                resize(&mut after, &mut dragged, what);
            }
        }
        assert!(grabs >= COLUMNS.len() && dragged.is_none());
        assert_eq!(after, widths);
    }

    #[test]
    fn a_finger_drags_an_edge_as_the_mouse_does() {
        let (id, position) = (touch::Finger(1), iced::Point::new(40.0, 7.0));
        for (event, expected) in [
            (
                Event::Touch(touch::Event::FingerMoved { id, position }),
                Some(Resize::Move(40.0)),
            ),
            (
                Event::Touch(touch::Event::FingerLifted { id, position }),
                Some(Resize::Release),
            ),
            (
                Event::Touch(touch::Event::FingerLost { id, position }),
                Some(Resize::Release),
            ),
            (
                Event::Mouse(mouse::Event::CursorMoved { position }),
                Some(Resize::Move(40.0)),
            ),
            (
                Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
                Some(Resize::Release),
            ),
            (Event::Window(window::Event::Focused), None),
        ] {
            assert_eq!(Resize::while_held(&event), expected, "{event:?}");
        }
    }

    #[test]
    fn an_edge_follows_the_pointer() {
        let _lock = crate::theme::tests::theme_lock();
        let drag = |column, moves: &[f32]| {
            let (mut widths, mut dragged) = (ColumnWidths::default(), None);
            let grab = Resize::Grab {
                column,
                width: 100.0,
                room: 50.0,
            };
            assert!(!resize(&mut widths, &mut dragged, grab));
            for x in moves {
                assert!(!resize(&mut widths, &mut dragged, Resize::Move(*x)));
            }
            let save = resize(&mut widths, &mut dragged, Resize::Release);
            assert!(dragged.is_none());
            (widths.0[column as usize], save)
        };
        // Left of the name to the right, right of it to the left.
        assert_eq!(drag(Column::Action, &[300.0, 320.0]), (Some(120.0), true));
        assert_eq!(drag(Column::Hits, &[300.0, 280.0]), (Some(120.0), true));
        // Not over the name, and not down to nothing.
        assert_eq!(drag(Column::Action, &[300.0, 900.0]), (Some(150.0), true));
        assert_eq!(drag(Column::Action, &[300.0, 0.0]), (Some(MIN_WIDTH), true));
        // A click alone changes nothing, nor does an edge that is brought back.
        assert_eq!(drag(Column::Action, &[]), (None, false));
        let back = [300.0, 320.0, 300.0];
        assert_eq!(drag(Column::Action, &back), (None, false));

        // Nor one that has no room: the width chosen earlier, which this
        // window cannot show, is still there for a wider one.
        let (mut widths, mut dragged) = (with_width(Column::Created, 500.0), None);
        for (what, saves) in [
            (
                Resize::Grab {
                    column: Column::Created,
                    width: 239.0,
                    room: 0.0,
                },
                false,
            ),
            (Resize::Move(300.0), false),
            (Resize::Move(240.0), false),
            (Resize::Release, false),
        ] {
            assert_eq!(resize(&mut widths, &mut dragged, what), saves);
        }
        assert_eq!(widths, with_width(Column::Created, 500.0));

        let (mut widths, mut dragged) = (with_width(Column::Hits, 90.0), None);
        assert!(!resize(&mut widths, &mut dragged, Resize::Move(5.0)));
        let reset = Resize::Reset(Column::Hits);
        assert!(resize(&mut widths, &mut dragged, reset));
        assert_eq!(widths, ColumnWidths::default());
    }

    #[test]
    fn saved_widths_are_read_back_and_nonsense_is_left_out() {
        let widths = with_width(Column::Duration, 84.5);
        let saved = serde_json::to_value(&widths).unwrap();
        assert_eq!(saved, serde_json::json!({ "duration": 84.5 }));
        assert_eq!(ColumnWidths::from_saved(Some(&saved)), widths);
        let odd = serde_json::json!({ "on": -3, "action": "wide", "hits": 1e99, "created": 1 });
        for value in [None, Some(&odd), Some(&Value::Null)] {
            assert_eq!(ColumnWidths::from_saved(value), ColumnWidths::default());
        }
    }

    /// The button that asks "on?" stands where "off" was: the second click of
    /// a double click let other machines in.
    #[test]
    fn a_rule_that_asks_for_a_second_click_is_pale_at_first() {
        let _lock = crate::theme::tests::theme_lock();
        let rules = [proto::RuleInfo {
            id: "r".into(),
            ..Default::default()
        }];
        let pending = ("r".to_string(), 5_000);
        let widths = ColumnWidths::default();
        let at = |now_ms| {
            view(Args {
                rules: rules.iter().collect(),
                all: &rules,
                matching: 1,
                sort: RuleSort::default(),
                widths: &widths,
                pending_delete: None,
                pending_enable: Some(&pending),
                now_ms,
            })
        };
        let toggles = |now_ms| {
            assert!(texts(at(now_ms)).contains("on?"));
            clicks(at(now_ms), 1000.0)
                .iter()
                .any(|m| matches!(m, Message::ToggleRuleEnabled(_)))
        };
        assert!(!toggles(4_999));
        assert!(toggles(5_000));
        assert!(toggles(5_000 + CONFIRM_MS));
    }
}
