use cfc_client::{convert, proto};
use colony_ui::Palette;
use iced::widget::{button, column, container, pick_list, row, scrollable, text_input, Space};
use iced::{Element, Length, Padding};
use std::cmp::Ordering;

use crate::app::{prompt_label, Message, PromptCard, CONFIRM_MS};
use crate::editor::{hidden_scope_is_set, hidden_scope_summary, RuleEditor, Source};
use crate::format;
use crate::i18n::{t, t_fmt};
use crate::theme::{self, sz, ui_text};
use crate::views::prompts;

/// Which column the list is ordered by, and in which direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleSort {
    pub key: SortKey,
    pub desc: bool,
}

/// Busiest rules first - the useful default when auditing.
impl Default for RuleSort {
    fn default() -> Self {
        Self {
            key: SortKey::Hits,
            desc: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortKey {
    Hits,
    Created,
    Name,
}

impl RuleSort {
    /// Result of clicking `key`'s header: same column flips direction, a
    /// new column starts at its most useful direction (names A to Z, the
    /// rest largest first).
    pub fn toggled(self, key: SortKey) -> RuleSort {
        if self.key == key {
            Self {
                desc: !self.desc,
                ..self
            }
        } else {
            Self {
                key,
                desc: key != SortKey::Name,
            }
        }
    }

    fn arrow(self, key: SortKey) -> &'static str {
        match (self.key == key, self.desc) {
            (false, _) => "",
            (true, true) => " ▼",
            (true, false) => " ▲",
        }
    }
}

/// Total order over rules. Ties always break on id so the table never
/// reshuffles between refreshes.
pub fn compare_rules(a: &proto::RuleInfo, b: &proto::RuleInfo, sort: RuleSort) -> Ordering {
    let primary = match sort.key {
        SortKey::Hits => a.hit_count.cmp(&b.hit_count),
        SortKey::Created => a.created_at_unix_ms.cmp(&b.created_at_unix_ms),
        // Byte by byte: the list is sorted on every frame, and lowercased
        // copies cost two allocations per comparison.
        SortKey::Name => a
            .name
            .bytes()
            .map(|c| c.to_ascii_lowercase())
            .cmp(b.name.bytes().map(|c| c.to_ascii_lowercase())),
    };
    if sort.desc {
        primary.reverse()
    } else {
        primary
    }
    .then_with(|| a.id.cmp(&b.id))
}

pub struct ListArgs<'a> {
    pub rules: &'a [proto::RuleInfo],
    pub filter: &'a str,
    pub editor: Option<&'a RuleEditor>,
    /// The card the editor is open on, when it was opened from one.
    pub prompt: Option<&'a PromptCard>,
    pub status: Option<&'a proto::StatusResponse>,
    pub sort: RuleSort,
    /// Rule id whose Delete button is armed, and when it was armed.
    pub pending_delete: Option<&'a (String, i64)>,
    /// The same for a rule that lets other machines in once it is on.
    pub pending_enable: Option<&'a (String, i64)>,
    pub now_ms: i64,
}

pub fn view(args: ListArgs<'_>) -> Element<'_, Message> {
    let body: Element<'_, Message> = match args.editor {
        Some(ed) => editor_view(ed, args.prompt, args.status, args.now_ms),
        None => list_view(args),
    };

    container(body)
        .padding(8)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// Case-insensitive (ASCII) substring match on name, program and
/// destination, without allocating: it runs on every rule, every frame.
pub fn rule_matches_filter(r: &proto::RuleInfo, needle: &str) -> bool {
    let n = needle.trim().as_bytes();
    let has = |hay: &str| {
        hay.as_bytes()
            .windows(n.len())
            .any(|w| w.eq_ignore_ascii_case(n))
    };
    n.is_empty()
        || has(&r.name)
        || r.scope
            .as_ref()
            .is_some_and(|s| has(&s.exe_path) || has(&s.dst_host) || has(&s.dst_net))
}

/// Most rule rows built per frame. iced rebuilds and lays out the view
/// after every message, live events included, so an imported ruleset of
/// thousands made the whole window lag. The search box reaches the rest.
pub const MAX_RULE_ROWS: usize = 200;

/// The rules matching `filter` in `sort` order, cut to [`MAX_RULE_ROWS`],
/// and how many matched in all.
pub fn visible_rules<'a>(
    rules: &'a [proto::RuleInfo],
    filter: &str,
    sort: RuleSort,
) -> (Vec<&'a proto::RuleInfo>, usize) {
    let mut matching: Vec<&proto::RuleInfo> = rules
        .iter()
        .filter(|r| rule_matches_filter(r, filter))
        .collect();
    matching.sort_by(|a, b| compare_rules(a, b, sort));
    let total = matching.len();
    matching.truncate(MAX_RULE_ROWS);
    (matching, total)
}

fn list_view(args: ListArgs<'_>) -> Element<'_, Message> {
    let ListArgs {
        rules,
        filter,
        sort,
        pending_delete,
        pending_enable,
        now_ms,
        ..
    } = args;

    let (filtered, matching) = visible_rules(rules, filter, sort);

    let toolbar = row![
        button(ui_text(t("rules_add")).size(sz(12)))
            .padding([4, 12])
            .on_press(Message::OpenEditor)
            .style(iced::widget::button::primary),
        text_input(t("rules_search"), filter)
            .font(colony_ui::ui_font())
            .on_input(Message::RulesFilterChanged)
            .padding(4)
            .size(sz(12))
            .width(theme::scaled(260.0)),
        Space::new().width(Length::Fill),
        ui_text(if filter.trim().is_empty() {
            t_fmt("rules_count", &[("count", &rules.len().to_string())])
        } else {
            t_fmt(
                "rules_count_filtered",
                &[
                    ("shown", &matching.to_string()),
                    ("count", &rules.len().to_string()),
                ],
            )
        })
        .size(sz(11)),
    ]
    .spacing(8)
    .padding(6)
    .align_y(iced::Alignment::Center);

    if rules.is_empty() {
        return column![
            toolbar,
            container(
                column![
                    ui_text(t("rules_empty_title")).size(sz(18)),
                    ui_text(t("rules_empty_body")).size(sz(12)),
                ]
                .spacing(8),
            )
            .padding(16),
        ]
        .spacing(6)
        .into();
    }

    if filtered.is_empty() {
        return column![
            toolbar,
            container(ui_text(t_fmt("rules_no_match", &[("filter", filter)])).size(sz(13)))
                .padding(16),
        ]
        .spacing(6)
        .into();
    }

    let header = row![
        ui_text(t("rules_col_on"))
            .size(sz(11))
            .width(theme::scaled(40.0)),
        ui_text(t("rules_col_action"))
            .size(sz(11))
            .width(theme::scaled(56.0)),
        ui_text(t("rules_col_duration"))
            .size(sz(11))
            .width(theme::scaled(84.0)),
        sort_header(t("rules_col_name"), SortKey::Name, sort, Length::Fill),
        sort_header(
            t("rules_col_created"),
            SortKey::Created,
            sort,
            theme::scaled(110.0)
        ),
        sort_header(
            t("rules_col_hits"),
            SortKey::Hits,
            sort,
            theme::scaled(54.0)
        ),
        ui_text("").width(theme::scaled(140.0)),
    ]
    .spacing(6)
    .padding([0, 6])
    .align_y(iced::Alignment::Center);

    let mut rows: Vec<Element<'_, Message>> = filtered
        .iter()
        .map(|r| rule_row(r, pending_delete, pending_enable, now_ms))
        .collect();
    if matching > filtered.len() {
        rows.push(
            ui_text(t_fmt(
                "rules_truncated",
                &[
                    ("shown", &filtered.len().to_string()),
                    ("count", &matching.to_string()),
                ],
            ))
            .size(sz(11))
            .into(),
        );
    }

    column![
        toolbar,
        header,
        scrollable(column(rows).spacing(2).padding([0, 6])).height(Length::Fill),
    ]
    .spacing(4)
    .into()
}

fn sort_header<'a>(
    label: &'a str,
    key: SortKey,
    sort: RuleSort,
    width: Length,
) -> Element<'a, Message> {
    button(ui_text(format!("{label}{}", sort.arrow(key))).size(sz(11)))
        .padding([4, 4])
        .width(width)
        .on_press(Message::RulesSortBy(sort.toggled(key)))
        .style(theme::column_header)
        .into()
}

fn rule_row<'a>(
    r: &'a proto::RuleInfo,
    pending_delete: Option<&(String, i64)>,
    pending_enable: Option<&(String, i64)>,
    now_ms: i64,
) -> Element<'a, Message> {
    let is_armed = |pending: Option<&(String, i64)>| {
        pending.is_some_and(|(id, at)| *id == r.id && now_ms.saturating_sub(*at) <= CONFIRM_MS)
    };
    let (toggle_label, toggle_style): (_, fn(&iced::Theme, button::Status) -> button::Style) =
        if r.enabled {
            ("rules_on", iced::widget::button::primary)
        } else if is_armed(pending_enable) {
            ("rules_confirm_on", iced::widget::button::warning)
        } else {
            ("rules_off", iced::widget::button::secondary)
        };
    let toggle_label = t(toggle_label);
    // Pale for a moment before it takes the second click, which a double
    // click is not.
    let too_early = pending_enable.is_some_and(|(id, at)| *id == r.id && now_ms < *at);
    let toggle = Message::ToggleRuleEnabled(r.id.clone());

    // Two-step delete: the first click arms this row, a second click
    // within CONFIRM_MS actually removes the rule.
    let armed = is_armed(pending_delete);
    let delete_label = t(if armed {
        "rules_confirm_delete"
    } else {
        "rules_delete"
    });

    row![
        button(ui_text(toggle_label).size(sz(11)))
            .padding([2, 6])
            .on_press_maybe((!too_early).then_some(toggle))
            .style(toggle_style)
            .width(theme::scaled(40.0)),
        ui_text(format::action_label(r.action))
            .size(sz(12))
            .width(theme::scaled(56.0)),
        ui_text(format::duration_label(r))
            .size(sz(12))
            .width(theme::scaled(84.0)),
        column![
            ui_text(if r.name.is_empty() {
                t("rules_unnamed").to_string()
            } else {
                convert::display_safe(&r.name)
            })
            .size(sz(12)),
            ui_text(convert::rule_summary(r)).size(sz(10)),
        ]
        .spacing(1)
        .width(Length::Fill),
        ui_text(format::format_unix_ms(r.created_at_unix_ms))
            .size(sz(11))
            .width(theme::scaled(110.0)),
        ui_text(r.hit_count.to_string())
            .size(sz(12))
            .width(theme::scaled(54.0)),
        button(ui_text(t("rules_edit")).size(sz(11)))
            .padding([2, 8])
            .on_press(Message::EditExistingRule(r.id.clone()))
            .style(iced::widget::button::secondary),
        button(ui_text(delete_label).size(sz(11)))
            .padding([2, 8])
            .on_press(Message::DeleteRule(r.id.clone()))
            .style(if armed {
                iced::widget::button::danger
            } else {
                iced::widget::button::secondary
            }),
    ]
    .spacing(6)
    .padding(4)
    .align_y(iced::Alignment::Center)
    .into()
}

/// How long an answer given from Customize, or a saved rule, may last.
///
/// Once is offered only where there is a connection to answer: the daemon
/// rejects a persisted Once rule.
fn durations(ed: &RuleEditor, answers_prompt: bool) -> Vec<Choice<Lifetime>> {
    if ed.grouped_prompt {
        let mut choices = vec![ALWAYS, ONE_HOUR, UNTIL_RESTART];
        if answers_prompt {
            choices.push(THIS_CONNECTION);
        }
        choices
    } else if ed.duration == proto::Duration::Seconds {
        let kept = (proto::Duration::Seconds, ed.duration_seconds);
        vec![Choice(kept, "option_timed"), UNTIL_RESTART]
    } else {
        vec![UNTIL_RESTART, ALWAYS]
    }
}

fn editor_view<'a>(
    ed: &'a RuleEditor,
    prompt: Option<&'a PromptCard>,
    status: Option<&proto::StatusResponse>,
    now_ms: i64,
) -> Element<'a, Message> {
    // The prompt may end while the form is open on it: Save then stores a
    // plain new rule.
    let over = prompt.is_some_and(|card| card.resolved && !card.submitting);
    let answers_prompt = ed.prompt_id.is_some() && !over;
    let once = answers_prompt && ed.duration == proto::Duration::Once;
    // No key lets another machine in (see `App::handle_key`).
    let submits = !ed.lets_a_machine_in();
    let input = |label, value, on_change: fn(String) -> Message, placeholder| {
        labeled_input(label, value, on_change, placeholder, submits)
    };
    let waiting = prompt.filter(|_| answers_prompt);

    let title = row![
        ui_text(t(if ed.editing_id.is_some() {
            "editor_edit_title"
        } else {
            "editor_new_title"
        }))
        .size(sz(18)),
        Space::new().width(Length::Fill),
        ui_text(t(if ed.lets_a_machine_in() {
            "editor_keys_no_enter"
        } else {
            "editor_keys"
        }))
        .size(sz(10)),
    ]
    .spacing(8)
    .align_y(iced::Alignment::Center);
    // Under the title: beside it, large text left no room for Save.
    let buttons = row![
        Space::new().width(Length::Fill),
        button(ui_text(t("editor_cancel")).size(sz(12)))
            .padding([4, 10])
            .on_press(Message::CloseEditor)
            .style(iced::widget::button::secondary),
        button(
            ui_text(t(if ed.saving.is_some() {
                "editor_saving"
            } else {
                "editor_save"
            }))
            .size(sz(12))
        )
        .padding([4, 12])
        .on_press_maybe(
            (ed.saving.is_none() && now_ms >= ed.armed_at_ms).then_some(Message::SaveRule),
        )
        .style(iced::widget::button::primary),
    ]
    .spacing(8);
    let title = column![title, buttons].spacing(6).padding(6);

    // What the answer is about and how long the prompt still waits for it, as
    // on the card this form hides. An empty element without one: were it
    // left out, the fields below would move up in the widget tree when the
    // prompt ends, and what is being typed would go on in the next field.
    let shown: Element<'_, Message> = match waiting {
        Some(card) => column(prompts::shown_remote(&card.event).map(prompts::detail_row))
            .push(prompts::countdown_row(card, status, now_ms))
            .spacing(6)
            .into(),
        None => Space::new().into(),
    };

    // A rule stored with a prompt's answer is named by the daemon: the
    // verdict carries no name, and a typed one would be dropped. Said, not
    // editable, until the editor stops answering the prompt.
    let name_field = match ed.prompt_id.as_ref().filter(|_| answers_prompt) {
        Some(id) => {
            let name = format!("user prompt {id}");
            ui_text(t_fmt("editor_name_from_daemon", &[("name", &name)]))
                .size(sz(11))
                .into()
        }
        None => input(t("editor_name"), &ed.name, Message::EditorName, "ui-added"),
    };

    let action_pick = pick_list(ACTIONS, selected(&ACTIONS, ed.action), |c| {
        Message::EditorAction(c.0)
    })
    .placeholder(t("editor_not_listed"))
    .font(colony_ui::ui_font())
    .text_size(sz(13));
    let durations = durations(ed, answers_prompt);
    let duration_now = selected(&durations, (ed.duration, ed.duration_seconds));
    let duration_pick = pick_list(durations, duration_now, |c| {
        Message::EditorDuration(c.0 .0, c.0 .1)
    })
    .placeholder(t("editor_not_listed"))
    .font(colony_ui::ui_font())
    .text_size(sz(13));
    let protocol_pick = pick_list(PROTOCOLS, selected(&PROTOCOLS, ed.protocol), |c| {
        Message::EditorProtocol(c.0)
    })
    .placeholder(t("editor_not_listed"))
    .font(colony_ui::ui_font())
    .text_size(sz(13));

    let policy_row = row![
        labeled(action_pick.into(), t("editor_action"), 200.0),
        labeled(duration_pick.into(), t("editor_duration"), 250.0),
    ]
    .extend((!once).then(|| labeled(protocol_pick.into(), t("editor_protocol"), 200.0)))
    .spacing(12)
    .wrap();

    // Why the form does not open on a lasting Allow, and why Save refuses one.
    // Not for an unknown program: a rule on its address can be saved.
    let missing: Element<'_, Message> = match prompt
        .filter(|_| ed.grouped_prompt && ed.action == proto::Action::Allow)
        .filter(|card| ed.is_inbound() || prompts::exe_scope(&card.event).is_some())
        .and_then(|card| prompts::missing_answer(&card.event, true))
    {
        Some(why) => ui_text(why).size(sz(11)).color(Palette::ERROR()).into(),
        None => Space::new().into(),
    };

    // Save on a customized prompt also answers what waits behind it; say so,
    // since the title reads like a plain new rule.
    let consequence: Element<'_, Message> = if over {
        ui_text(t("editor_prompt_over")).size(sz(11)).into()
    } else if once {
        let shown = prompt.map_or_else(String::new, |card| prompt_label(&card.event));
        ui_text(t_fmt("editor_answers_once", &[("prompt", &shown)]))
            .size(sz(11))
            .into()
    } else if answers_prompt {
        ui_text(t(if ed.is_inbound() {
            "editor_answers_program_in"
        } else if ed.grouped_prompt {
            "editor_answers_program"
        } else {
            "editor_answers_prompt"
        }))
        .size(sz(11))
        .into()
    } else {
        Space::new().into()
    };
    let scope_intro = ui_text(t("editor_scope_intro")).size(sz(11));
    let exe_field = input(
        t("editor_exe"),
        &ed.exe,
        Message::EditorExe,
        "/usr/bin/curl",
    );
    // Of an incoming connection the destination is this computer. In place of
    // the two destination fields, who may connect.
    let host_field: Element<'_, Message> = if ed.is_inbound() {
        source_pick(ed)
    } else if ed.dst_host.is_empty() {
        ui_text(t("editor_numeric_destinations"))
            .size(sz(11))
            .into()
    } else {
        column![
            ui_text(t_fmt(
                "editor_legacy_hostname",
                &[("host", &convert::display_safe(&ed.dst_host))]
            ))
            .size(sz(11)),
            button(ui_text(t("editor_remove_hostname")).size(sz(12)))
                .on_press(Message::EditorDstHost(String::new())),
        ]
        .spacing(6)
        .into()
    };
    let inbound = ed.is_inbound();
    let (net, change_net): (&str, fn(String) -> Message) = if inbound {
        (&ed.src_net, Message::EditorSrcNet)
    } else {
        (&ed.dst_net, Message::EditorDstNet)
    };
    let types_net = !inbound || ed.shown_source() == Source::Net;
    let net_field: Element<'_, Message> = if types_net {
        let label = t(if inbound {
            "editor_src_net"
        } else {
            "editor_dst_net"
        });
        input(label, net, change_net, "10.0.0.0/8")
    } else {
        Space::new().into()
    };
    // Narrows the rule to the address on the card without retyping it.
    let shown_net = waiting
        .and_then(|card| card.event.connection.as_ref())
        .map(|c| format::host_cidr(if inbound { &c.src_ip } else { &c.dst_ip }))
        .filter(|net| !net.is_empty());
    let use_shown = shown_net.map(|shown| {
        let there = types_net && net == shown;
        button(ui_text(t("editor_use_shown_address")).size(sz(12)))
            .padding([6, 10])
            .on_press_maybe((!there).then(|| change_net(shown)))
            .style(iced::widget::button::secondary)
            .into()
    });
    let net_field: Element<'_, Message> = if inbound {
        // Below: beside it, large text left no room for the label.
        column![net_field].extend(use_shown).spacing(6).into()
    } else {
        row![net_field]
            .extend(use_shown)
            .spacing(8)
            .align_y(iced::Alignment::End)
            .into()
    };
    let port_field = input(
        t(if inbound {
            "editor_local_port"
        } else {
            "editor_dst_port"
        }),
        &ed.dst_port,
        Message::EditorDstPort,
        "443",
    );

    let validation: Element<'_, Message> = match &ed.validation {
        Some(msg) => container(ui_text(msg.clone()).size(sz(11)))
            .padding(6)
            .width(Length::Fill)
            .style(theme::banner_err)
            .into(),
        None => Space::new().into(),
    };

    let padding = Padding::new(8.0).right(theme::SCROLLBAR_ROOM);
    // No rule is stored, so nothing below says anything about the answer.
    if once {
        return container(scrollable(
            column![title, shown, consequence, policy_row, missing, validation]
                .spacing(10)
                .padding(padding),
        ))
        .into();
    }

    // This rule restricts more than the fields above can show. Saving keeps
    // those predicates, but the user should know they are there rather than
    // read the visible fields as the whole rule.
    let kept = ed.kept_scope();
    let carried: Element<'_, Message> = if hidden_scope_is_set(&kept) {
        container(
            ui_text(t_fmt(
                "editor_carried",
                &[("scope", &hidden_scope_summary(&kept))],
            ))
            .size(sz(11)),
        )
        .padding(6)
        .width(Length::Fill)
        .style(theme::banner_warn)
        .into()
    } else {
        Space::new().into()
    };

    container(scrollable(
        column![
            title,
            shown,
            consequence,
            name_field,
            policy_row,
            missing,
            scope_intro,
            exe_field,
            host_field,
            net_field,
            port_field,
            carried,
            validation,
        ]
        .spacing(10)
        .padding(padding),
    ))
    .into()
}

fn labeled_input<'a>(
    label: &'a str,
    value: &str,
    on_change: impl Fn(String) -> Message + 'a,
    placeholder: &'a str,
    submits: bool,
) -> Element<'a, Message> {
    column![
        ui_text(label).size(sz(11)),
        text_input(placeholder, value)
            .font(colony_ui::ui_font())
            .on_input(on_change)
            .on_submit_maybe(submits.then_some(Message::SaveRule))
            .padding(6)
            .size(sz(13)),
    ]
    .spacing(3)
    .into()
}

fn labeled<'a>(field: Element<'a, Message>, label: &'a str, width: f32) -> Element<'a, Message> {
    container(
        column![ui_text(label).size(sz(11)), field]
            .spacing(3)
            .width(theme::scaled(width)),
    )
    .into()
}

/// Who may connect. A refusal has no "local network": a peer that cannot be
/// placed counts as not local, and a refusal would let it by.
fn source_pick<'a>(ed: &RuleEditor) -> Element<'a, Message> {
    let local = (ed.action == proto::Action::Allow).then_some(FROM_LOCAL);
    let choices: Vec<_> = local.into_iter().chain([FROM_ANYWHERE, FROM_NET]).collect();
    let now = selected(&choices, ed.shown_source());
    let pick = pick_list(choices, now, |c| Message::EditorSource(c.0))
        .font(colony_ui::ui_font())
        .text_size(sz(13));
    labeled(pick.into(), t("editor_from"), 300.0)
}

/// A pick-list entry: a proto value and the i18n key of its label. The
/// proto enums live in another crate, so they cannot implement `Display`
/// here.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Choice<T>(T, &'static str);

impl<T> std::fmt::Display for Choice<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(t(self.1))
    }
}

const ACTIONS: [Choice<proto::Action>; 3] = [
    Choice(proto::Action::Allow, "option_allow"),
    Choice(proto::Action::Deny, "option_deny"),
    Choice(proto::Action::Reject, "option_reject"),
];
const PROTOCOLS: [Choice<Option<proto::Protocol>>; 4] = [
    Choice(None, "protocol_any"),
    Choice(Some(proto::Protocol::Tcp), "protocol_tcp"),
    Choice(Some(proto::Protocol::Udp), "protocol_udp"),
    Choice(Some(proto::Protocol::Icmp), "protocol_icmp"),
];
const FROM_LOCAL: Choice<Source> = Choice(Source::Local, "option_from_local");
const FROM_ANYWHERE: Choice<Source> = Choice(Source::Anywhere, "option_from_anywhere");
const FROM_NET: Choice<Source> = Choice(Source::Net, "option_from_net");
/// A duration, and its seconds when it is `Seconds`.
type Lifetime = (proto::Duration, u32);
const UNTIL_RESTART: Choice<Lifetime> =
    Choice((proto::Duration::UntilRestart, 0), "option_until_restart");
const ALWAYS: Choice<Lifetime> = Choice((proto::Duration::Always, 0), "option_always");
const ONE_HOUR: Choice<Lifetime> = Choice((proto::Duration::Seconds, 3_600), "option_one_hour");
const THIS_CONNECTION: Choice<Lifetime> =
    Choice((proto::Duration::Once, 0), "option_this_connection");

/// The entry for `value`, or none: a value the list does not offer (a
/// stored `other` protocol, an unset action) must not be shown under another
/// entry's label. The picker shows "(not listed)" for it, and Save sends it
/// back unchanged.
fn selected<T: Copy + PartialEq>(choices: &[Choice<T>], value: T) -> Option<Choice<T>> {
    choices.iter().copied().find(|c| c.0 == value)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::views::prompts::tests::inbound_event;

    /// The button that asks "on?" stands where "off" was: the second click of
    /// a double click let other machines in.
    #[test]
    fn a_rule_that_asks_for_a_second_click_is_pale_at_first() {
        let rule = proto::RuleInfo {
            id: "r".into(),
            ..Default::default()
        };
        let pending = ("r".to_string(), 5_000);
        let toggles = |now_ms| {
            let row = rule_row(&rule, None, Some(&pending), now_ms);
            assert!(
                crate::views::texts(rule_row(&rule, None, Some(&pending), now_ms))
                    .starts_with("on?")
            );
            crate::views::clicks(row, 760.0)
                .iter()
                .any(|m| matches!(m, Message::ToggleRuleEnabled(_)))
        };
        assert!(!toggles(4_999));
        assert!(toggles(5_000));
        assert!(toggles(5_000 + CONFIRM_MS));
    }

    #[test]
    fn a_value_the_list_does_not_offer_is_not_shown_as_another() {
        assert_eq!(
            selected(&PROTOCOLS, Some(proto::Protocol::Other)),
            None,
            "Save sends Other back; the picker must not say Any"
        );
        assert_eq!(
            selected(&PROTOCOLS, None).map(|c| c.to_string()),
            Some("Any".to_string())
        );
        assert_eq!(selected(&ACTIONS, proto::Action::Unspecified), None);
        assert_eq!(
            selected(&ACTIONS, proto::Action::Reject).map(|c| c.to_string()),
            Some("Reject".to_string())
        );
        assert_eq!(
            selected(&[UNTIL_RESTART, ALWAYS], (proto::Duration::Seconds, 90)),
            None
        );
    }

    #[test]
    fn customize_offers_the_durations_the_daemon_can_answer_with() {
        let labels = |ed: &RuleEditor, answers| {
            durations(ed, answers)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        let mut ed = RuleEditor {
            prompt_id: Some("p1".into()),
            ..RuleEditor::default()
        };
        assert_eq!(labels(&ed, true), ["Until restart", "Always"], "old daemon");
        ed.grouped_prompt = true;
        assert_eq!(
            labels(&ed, true),
            ["Always", "1 hour", "Until restart", "This connection only"]
        );
        // The prompt ended: there is no connection left to answer.
        assert_eq!(labels(&ed, false), ["Always", "1 hour", "Until restart"]);

        // A stored timed rule keeps its own lifetime.
        let timed = RuleEditor {
            editing_id: Some("r1".into()),
            duration: proto::Duration::Seconds,
            duration_seconds: 90,
            ..RuleEditor::default()
        };
        let choices = durations(&timed, false);
        assert_eq!(choices[0].0, (proto::Duration::Seconds, 90));
        assert_eq!(
            labels(&timed, false),
            ["Timed (preserve lifetime)", "Until restart"]
        );
    }

    #[test]
    fn save_takes_no_click_until_the_form_has_been_up_for_a_moment() {
        let ed = RuleEditor {
            armed_at_ms: 5_000,
            ..RuleEditor::default()
        };
        let saves = |now_ms| {
            crate::views::clicks(editor_view(&ed, None, None, now_ms), 760.0)
                .iter()
                .any(|m| matches!(m, Message::SaveRule))
        };
        assert!(!saves(4_999));
        assert!(saves(5_000));
    }

    /// What the form open on a prompt says and does about its connection.
    #[test]
    fn customize_shows_the_connection_and_can_narrow_the_rule_to_it() {
        let event = proto::PromptEvent {
            waiting_connections: 1,
            cannot_allow_program: true,
            ..crate::editor::tests::prompt_event()
        };
        let mut ed = RuleEditor {
            grouped_prompt: true,
            duration: proto::Duration::Always,
            ..RuleEditor::from_prompt(&event)
        };
        let card = PromptCard::new(event, 0);
        let offers = |ed: &RuleEditor| {
            crate::views::clicks(editor_view(ed, Some(&card), None, 0), 760.0)
                .into_iter()
                .find_map(|m| match m {
                    Message::EditorDstNet(net) => Some(net),
                    _ => None,
                })
        };
        assert_eq!(offers(&ed).as_deref(), Some("93.184.216.34/32"));

        // The reason no lasting Allow can be stored goes with the Allow.
        let height = |ed: &RuleEditor| {
            let form = editor_view(ed, Some(&card), None, 0);
            crate::views::lay_out(form, 760.0).size().height
        };
        let allow = height(&ed);
        ed.action = proto::Action::Deny;
        assert!(height(&ed) < allow - 10.0);

        ed.dst_net = "93.184.216.34/32".into();
        assert_eq!(offers(&ed), None, "already there");

        // The prompt ends while an address is being typed: every field keeps
        // its place, or the rest of it would land in the port.
        let parts = |card: &PromptCard| {
            let node = crate::views::lay_out(editor_view(&ed, Some(card), None, 0), 760.0);
            node.children()[0].children()[0].children().len()
        };
        let mut over = card.clone();
        over.resolved = true;
        assert_eq!(parts(&card), parts(&over));
    }

    /// The form open on an incoming prompt.
    fn incoming(edit: fn(&mut RuleEditor)) -> (RuleEditor, PromptCard) {
        let event = inbound_event();
        let mut ed = RuleEditor {
            grouped_prompt: true,
            ..RuleEditor::from_prompt(&event)
        };
        edit(&mut ed);
        (ed, PromptCard::new(event, 0))
    }

    #[test]
    fn an_incoming_form_can_be_narrowed_to_the_caller() {
        let offers = |edit| {
            let (ed, card) = incoming(edit);
            let sent = crate::views::clicks(editor_view(&ed, Some(&card), None, 0), 760.0);
            assert!(!sent.iter().any(|m| matches!(m, Message::EditorDstNet(_))));
            sent.into_iter().find_map(|m| match m {
                Message::EditorSrcNet(net) => Some(net),
                _ => None,
            })
        };
        let caller = Some("192.168.1.20/32".to_string());
        assert_eq!(offers(|_| {}), caller);
        // The network typed before is not the one a save would take.
        assert_eq!(offers(|ed| ed.src_net = "192.168.1.20/32".into()), caller);
        let there = |ed: &mut RuleEditor| {
            ed.source = Source::Net;
            ed.src_net = "192.168.1.20/32".into();
        };
        assert_eq!(offers(there), None, "already there");
    }

    /// Enter in a field saved the Allow the form starts with.
    #[test]
    fn enter_in_a_field_does_not_let_another_machine_in() {
        use iced::keyboard::{key, Event, Key, Location, Modifiers};
        let enter = iced::Event::Keyboard(Event::KeyPressed {
            key: Key::Named(key::Named::Enter),
            modified_key: Key::Named(key::Named::Enter),
            physical_key: key::Physical::Code(key::Code::Enter),
            location: Location::Standard,
            modifiers: Modifiers::empty(),
            text: None,
            repeat: false,
        });
        let saves = |edit| {
            let (mut ed, card) = incoming(edit);
            // So that the Save button is not what sends it.
            ed.armed_at_ms = 1;
            let form = editor_view(&ed, Some(&card), None, 0);
            crate::views::clicks_and(form, 760.0, std::slice::from_ref(&enter))
                .iter()
                .any(|m| matches!(m, Message::SaveRule))
        };
        assert!(!saves(|_| {}));
        assert!(saves(|ed| ed.action = proto::Action::Deny));
        assert!(
            saves(|ed| ed.carried_scope.has_direction = false),
            "outgoing"
        );
    }

    /// Every text of the form open on an incoming prompt is whole. Called for
    /// every language, font and text size.
    pub(crate) fn check_incoming_forms(case: &str) {
        for edit in [
            (|_| {}) as fn(&mut RuleEditor),
            |ed| {
                ed.source = Source::Net;
                ed.validation = Some(t("error_scope_empty_in").into());
            },
            |ed| ed.duration = proto::Duration::Once,
        ] {
            let (ed, card) = incoming(edit);
            for width in crate::views::rooms() {
                let form = editor_view(&ed, Some(&card), None, 0);
                crate::views::check_texts(form, width - 16.0, case);
            }
        }
    }

    /// 300 px is about what the largest text size leaves of the 1024 px window,
    /// brought back to the default size. Save was not drawn there.
    #[test]
    fn a_narrow_form_draws_every_control() {
        let ed = RuleEditor::from_prompt(&crate::editor::tests::prompt_event());
        for width in [300.0, 760.0] {
            let sent = crate::views::clicks(editor_view(&ed, None, None, 0), width);
            assert!(
                sent.iter().any(|m| matches!(m, Message::CloseEditor)),
                "{width}"
            );
            assert!(
                sent.iter().any(|m| matches!(m, Message::SaveRule)),
                "{width}"
            );

            let node = crate::views::lay_out(editor_view(&ed, None, None, 0), width);
            let form = iced::advanced::Layout::new(&node).child(0).child(0);
            let end = width - theme::SCROLLBAR_ROOM;
            for part in form.children() {
                assert!(part.bounds().x + part.bounds().width <= end, "{width}");
            }
            // Action, duration, protocol.
            for pick in form.child(4).children() {
                let bounds = pick.bounds();
                assert!(bounds.width >= 200.0 * colony_ui::font_scale(), "{width}");
                assert!(bounds.x + bounds.width <= end, "{width}");
            }
        }
    }

    /// A rule on the address can be stored for a program nobody could name,
    /// so the form must not say that nothing can.
    #[test]
    fn only_a_known_program_is_said_to_have_no_lasting_answer() {
        let says_why = |exe: &str| {
            let mut event = proto::PromptEvent {
                cannot_allow_program: true,
                cannot_block_program: true,
                ..crate::editor::tests::prompt_event()
            };
            event.process.as_mut().unwrap().exe = exe.into();
            let mut ed = RuleEditor {
                grouped_prompt: true,
                ..RuleEditor::from_prompt(&event)
            };
            let card = PromptCard::new(event, 0);
            let height = |ed: &RuleEditor| {
                let form = editor_view(ed, Some(&card), None, 0);
                crate::views::lay_out(form, 760.0).size().height
            };
            let allow = height(&ed);
            ed.action = proto::Action::Deny;
            height(&ed) < allow
        };
        assert!(!says_why(""));
        assert!(!says_why(cfc_core::UNKNOWN_EXE));
        assert!(says_why("/opt/\u{fffd}app"));
    }

    const fn by(key: SortKey, desc: bool) -> RuleSort {
        RuleSort { key, desc }
    }
    const HITS_DESC: RuleSort = by(SortKey::Hits, true);
    const HITS_ASC: RuleSort = by(SortKey::Hits, false);
    const CREATED_DESC: RuleSort = by(SortKey::Created, true);
    const CREATED_ASC: RuleSort = by(SortKey::Created, false);
    const NAME_ASC: RuleSort = by(SortKey::Name, false);
    const NAME_DESC: RuleSort = by(SortKey::Name, true);

    fn rule(id: &str, name: &str, hits: u64, created: i64) -> proto::RuleInfo {
        proto::RuleInfo {
            duration_seconds: 0,
            id: id.into(),
            name: name.into(),
            enabled: true,
            action: proto::Action::Allow as i32,
            duration: proto::Duration::Always as i32,
            scope: Some(proto::RuleScope {
                exe_path: "/usr/bin/curl".into(),
                exe_sha256: String::new(),
                parent_exe: String::new(),
                uid: 0,
                has_uid: false,
                dst_host: "example.com".into(),
                dst_net: String::new(),
                dst_port: 443,
                has_dst_port: true,
                protocol: proto::Protocol::Tcp as i32,
                has_protocol: true,
                direction: 0,
                has_direction: false,
                src_net: String::new(),
                src_port: 0,
                has_src_port: false,
            }),
            created_at_unix_ms: created,
            hit_count: hits,
        }
    }

    fn sorted(rules: &[proto::RuleInfo], sort: RuleSort) -> Vec<&str> {
        let mut v: Vec<&proto::RuleInfo> = rules.iter().collect();
        v.sort_by(|a, b| compare_rules(a, b, sort));
        v.iter().map(|r| r.id.as_str()).collect()
    }

    #[test]
    fn hits_and_created_sort_both_directions() {
        let rules = vec![
            rule("a", "alpha", 5, 100),
            rule("b", "bravo", 50, 50),
            rule("c", "charlie", 0, 300),
        ];
        assert_eq!(sorted(&rules, HITS_DESC), ["b", "a", "c"]);
        assert_eq!(sorted(&rules, HITS_ASC), ["c", "a", "b"]);
        assert_eq!(sorted(&rules, CREATED_DESC), ["c", "a", "b"]);
        assert_eq!(sorted(&rules, CREATED_ASC), ["b", "a", "c"]);
    }

    #[test]
    fn name_sort_is_case_insensitive() {
        let rules = vec![
            rule("1", "Zebra", 0, 0),
            rule("2", "apple", 0, 0),
            rule("3", "Mango", 0, 0),
        ];
        assert_eq!(sorted(&rules, NAME_ASC), ["2", "3", "1"]);
        assert_eq!(sorted(&rules, NAME_DESC), ["1", "3", "2"]);
    }

    #[test]
    fn ties_break_on_id_so_the_table_is_stable() {
        let rules = vec![rule("z", "same", 7, 1), rule("a", "same", 7, 1)];
        assert_eq!(sorted(&rules, HITS_DESC), ["a", "z"]);
        assert_eq!(sorted(&rules, CREATED_DESC), ["a", "z"]);
    }

    #[test]
    fn clicking_a_header_flips_only_its_own_column() {
        assert_eq!(HITS_DESC.toggled(SortKey::Hits), HITS_ASC);
        assert_eq!(HITS_ASC.toggled(SortKey::Hits), HITS_DESC);
        // Switching columns starts at the most useful direction.
        assert_eq!(HITS_ASC.toggled(SortKey::Created), CREATED_DESC);
        assert_eq!(HITS_DESC.toggled(SortKey::Name), NAME_ASC);
        assert_eq!(NAME_ASC.toggled(SortKey::Name), NAME_DESC);
    }

    #[test]
    fn default_sort_is_busiest_first() {
        assert_eq!(RuleSort::default(), HITS_DESC);
        assert_eq!(RuleSort::default().key, SortKey::Hits);
    }

    #[test]
    fn arrow_only_marks_the_active_column() {
        assert_eq!(HITS_DESC.arrow(SortKey::Hits), " ▼");
        assert_eq!(HITS_ASC.arrow(SortKey::Hits), " ▲");
        assert_eq!(HITS_DESC.arrow(SortKey::Name), "");
    }

    #[test]
    fn filter_matches_name_exe_and_destination() {
        let r = rule("1", "let curl out", 0, 0);
        assert!(rule_matches_filter(&r, ""));
        assert!(rule_matches_filter(&r, "   "));
        assert!(rule_matches_filter(&r, "CURL"));
        assert!(rule_matches_filter(&r, "/usr/bin"));
        assert!(rule_matches_filter(&r, "example.com"));
        assert!(!rule_matches_filter(&r, "firefox"));
        assert!(rule_matches_filter(&r, " Let Curl "));
        assert!(
            !rule_matches_filter(&r, &"x".repeat(200)),
            "longer than any field"
        );
    }

    #[test]
    fn a_large_ruleset_builds_a_bounded_number_of_rows() {
        let rules: Vec<proto::RuleInfo> = (0..MAX_RULE_ROWS as u64 + 50)
            .map(|i| rule(&format!("{i:04}"), &format!("rule {i}"), i, 0))
            .collect();
        let (shown, matching) = visible_rules(&rules, "", HITS_DESC);
        assert_eq!(matching, rules.len());
        assert_eq!(shown.len(), MAX_RULE_ROWS);
        assert_eq!(
            shown[0].hit_count,
            MAX_RULE_ROWS as u64 + 49,
            "busiest first"
        );

        let (shown, matching) = visible_rules(&rules, "rule 24", HITS_DESC);
        // "rule 24" and "rule 240" .. "rule 249".
        assert_eq!(matching, 11);
        assert_eq!(shown.len(), 11);
    }
}
