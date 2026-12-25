//! The prompt queue: one card per question the daemon is asking. A question
//! covers every connection its program has waiting; with a daemon that
//! predates grouping it covers one flow, and the card keeps the answers it
//! had then.
//!
//! Laid out the way Windows Firewall Control lays out its connection
//! prompt, because the shape works: a title that says what happened and
//! when, a labelled table of everything you need to recognise the program,
//! and then a small number of large, explicitly-worded choices whose second
//! line spells out what the click will actually persist.
//!
//! Every card carries the daemon's own deadline, so the countdown here is
//! the same clock the daemon will act on - not a guess.

use cfc_client::{convert, proto};
use colony_ui::Palette;
use iced::widget::{
    button, column, container, image::Handle, progress_bar, row, scrollable, text::Wrapping, Space,
};
use iced::{Element, Length, Padding};

use crate::app::{Message, PromptCard};
use crate::format;
use crate::i18n::{t, t_fmt};
use crate::icons::{self, Icons};
use crate::theme::{self, sz, ui_text, ui_text_bold};

/// Below this many seconds the countdown turns amber.
const URGENT_SECS: i64 = 5;

/// Widest command line rendered before it is clipped. Wide enough for a
/// realistic invocation, narrow enough that one pathological `java -cp ...`
/// cannot push the action buttons off the card.
const CMDLINE_MAX_CHARS: usize = 96;

/// Longest host name shown whole.
pub const HOST_MAX_CHARS: usize = 40;

/// Longest name of a program or a rule put inside a sentence.
pub const NAME_MAX_CHARS: usize = 40;

/// Width of the label column, so every value starts at the same x.
const LABEL_WIDTH: f32 = 104.0;

/// Height of the unfolded list of other connections. Fixed, and scrolled
/// inside, so a connection that joins never moves the buttons below it.
const JOINED_HEIGHT: f32 = 130.0;

/// Where the daemon stops counting the processes behind a prompt.
const PROCESS_COUNT_MAX: u32 = 256;

/// The one row rendered large: it is the answer to "what is asking?".
const PROGRAM_KEY: &str = "prompt_row_program";

pub fn view<'a>(
    prompts: &'a [PromptCard],
    rules: &'a [proto::RuleInfo],
    status: Option<&'a proto::StatusResponse>,
    icons: &'a Icons,
    now_ms: i64,
) -> Element<'a, Message> {
    if prompts.is_empty() {
        return container(
            column![
                ui_text(t("prompts_empty_title")).size(sz(18)),
                ui_text(t("prompts_empty_body")).size(sz(12)),
                ui_text(t(if groups(status) {
                    "prompts_empty_keys_grouped"
                } else {
                    "prompts_empty_keys"
                }))
                .size(sz(11)),
            ]
            .spacing(8),
        )
        .padding(16)
        .width(Length::Fill)
        .height(Length::Fill)
        .into();
    }

    // The top card that can still be answered is the one the A/D keys
    // answer (see `App::answer_key_target`), so it carries the marker.
    let target = prompts.iter().position(PromptCard::answerable);
    let cards: Vec<Element<'a, Message>> = prompts
        .iter()
        .enumerate()
        .map(|(i, c)| prompt_card(c, rules, status, icons, now_ms, Some(i) == target))
        .collect();

    let cards = column(cards)
        .spacing(12)
        .padding(Padding::new(8.0).right(theme::SCROLLBAR_ROOM));
    container(scrollable(cards).height(Length::Fill))
        .padding(8)
        .into()
}

// --- Pure model ---------------------------------------------------------

/// Whether the daemon asks one question per program. False for a daemon that
/// predates it, which would not understand the answers that came with it.
pub fn groups(status: Option<&proto::StatusResponse>) -> bool {
    status.is_some_and(|s| s.groups_prompts)
}

/// One row of the detail table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailRow {
    pub label: &'static str,
    /// Value as rendered - already clipped where clipping was needed.
    pub value: String,
    /// Muted aside after the value, e.g. why a checksum is missing.
    pub note: &'static str,
    /// Untruncated text behind the copy affordance, where copying is worth
    /// offering (a path, a whole digest, the full command line).
    pub copy: Option<String>,
}

pub fn plain(label: &'static str, value: String) -> DetailRow {
    DetailRow {
        label,
        value,
        note: "",
        copy: None,
    }
}

fn cmdline_row(cmdline: &str) -> DetailRow {
    DetailRow {
        label: t("prompt_row_cmdline"),
        value: format::ellipsize(&convert::display_safe(cmdline), CMDLINE_MAX_CHARS),
        note: "",
        copy: Some(cmdline.to_string()),
    }
}

/// A destination, and how far to trust its name. Whoever owns the domain
/// chooses how long the name is, so a long one is cut to the end that names
/// the domain and Copy gives it whole.
fn remote_row(host: &str, verified: bool, ip: &str, port: u32) -> DetailRow {
    let shown = format::ellipsize_host(host, HOST_MAX_CHARS);
    DetailRow {
        label: t("prompt_row_remote"),
        value: format::remote_display(&shown, ip, port),
        note: name_note(host, verified),
        copy: (shown != host).then(|| host.to_string()),
    }
}

/// The "Remote" row of the connection a prompt shows.
pub fn shown_remote(ev: &proto::PromptEvent) -> Option<DetailRow> {
    let c = ev.connection.as_ref()?;
    let row = remote_row(&c.dst_host, c.dst_host_verified, &c.dst_ip, c.dst_port);
    (!row.value.is_empty()).then_some(row)
}

/// Everything needed to judge whether this really is the process you think
/// it is, in the order WFC shows it.
///
/// A row whose value the daemon could not fill in is dropped rather than
/// rendered empty - a column of "unknown" teaches the user to stop reading
/// the table. `Checksum` is an exception: its absence is itself the
/// finding, because it says the rule you are about to write cannot be
/// pinned to this binary. So is `Program`: who asks is the question.
pub fn detail_rows(ev: &proto::PromptEvent) -> Vec<DetailRow> {
    let mut rows = Vec::with_capacity(11);

    let known = ev.process.as_ref().filter(|p| !p.exe.is_empty());
    let name = known.map_or_else(|| t("unknown").to_string(), convert::process_display);
    rows.push(plain(t(PROGRAM_KEY), name));

    if let Some(p) = ev.process.as_ref() {
        if !p.exe.is_empty() {
            // Display values go through `display_safe`; the copy keeps the
            // raw string.
            rows.push(DetailRow {
                label: t("prompt_row_path"),
                value: convert::display_safe(&p.exe),
                note: "",
                copy: Some(p.exe.clone()),
            });
        }

        // The command line only earns a row when it says something the path
        // did not: `/usr/bin/curl` invoked as bare `curl` is noise, the
        // arguments it was invoked *with* are the point.
        let cmdline = p.cmdline.join(" ");
        if !cmdline.is_empty() && cmdline != p.exe && cmdline != convert::process_display(p) {
            rows.push(cmdline_row(&cmdline));
        }

        if p.pid != 0 || p.ppid != 0 {
            rows.push(plain(t("prompt_row_process"), process_line(p)));
        }

        // uid is optional in the proto precisely so an unattributed flow
        // never renders as uid 0, i.e. as root. No attribution, no row.
        if p.uid.is_some() {
            rows.push(plain(t("prompt_row_user"), format::uid_label(p.uid)));
        }

        if !p.cwd.is_empty() {
            rows.push(plain(t("prompt_row_cwd"), convert::display_safe(&p.cwd)));
        }

        // Before the buttons, because it changes what Allow means here:
        // the daemon judged this path rewritable by a non-root user, so an
        // always-allow will bind to the binary's current hash and a
        // replaced file will prompt again instead of inheriting the access.
        // Without a hash no Allow can be stored: see `missing_answer`.
        if ev.binds_to_hash && !ev.cannot_allow_program {
            rows.push(DetailRow {
                label: t("prompt_row_binding"),
                value: t(if p.sha256.is_empty() {
                    "prompt_binding_no_hash"
                } else {
                    "prompt_binding_pinned"
                })
                .to_string(),
                note: t("prompt_note_user_writable"),
                copy: None,
            });
        }

        rows.push(if p.sha256.is_empty() {
            DetailRow {
                label: t("prompt_row_checksum"),
                value: "-".to_string(),
                note: t("prompt_note_not_hashed"),
                copy: None,
            }
        } else {
            DetailRow {
                label: t("prompt_row_checksum"),
                value: format::truncate_sha(&p.sha256),
                note: "",
                copy: Some(p.sha256.clone()),
            }
        });

        // Where this binary came from, and whether it still matches what
        // the distribution installed. Always shown, like Checksum: "not
        // from a package" and "MODIFIED since install" are exactly the
        // answers worth seeing before you allow anything.
        rows.push(plain(t("prompt_row_package"), format::provenance_label(p)));
    }

    if let Some(c) = ev.connection.as_ref() {
        let src = format::socket_display(&c.src_ip, c.src_port);
        if !src.is_empty() {
            rows.push(plain(t("prompt_row_source"), src));
        }

        rows.extend(shown_remote(ev));

        if !matches!(
            proto::Protocol::try_from(c.protocol).unwrap_or(proto::Protocol::Unspecified),
            proto::Protocol::Unspecified
        ) {
            rows.push(plain(
                t("prompt_row_protocol"),
                convert::protocol_label(c.protocol).to_string(),
            ));
        }

        if c.timestamp_unix_ms > 0 {
            rows.push(plain(
                t("prompt_row_started"),
                format::format_local_clock_ms(c.timestamp_unix_ms),
            ));
        }
    }

    rows
}

/// Why this flow was asked about although a rule may cover it: the daemon
/// could not fully identify the program, so it could not decide that rule.
/// Names the rule from the loaded list, or by id when it is not there. That
/// the answer is for this connection is said only without grouping: the
/// buttons of a grouped card cover the whole program.
pub fn undecided_warning(ev: &proto::PromptEvent, rules: &[proto::RuleInfo]) -> Option<String> {
    if ev.undecided_rule_id.is_empty() {
        return None;
    }
    let rule = rules
        .iter()
        .find(|r| r.id == ev.undecided_rule_id)
        .map(|r| convert::display_safe(&r.name))
        .unwrap_or_else(|| convert::display_safe(&ev.undecided_rule_id));
    let rule = format::ellipsize(&rule, NAME_MAX_CHARS);
    let key = if ev.waiting_connections > 0 {
        "prompt_undecided_program"
    } else {
        "prompt_undecided"
    };
    Some(t_fmt(key, &[("rule", &rule)]))
}

/// `"pid 4242 (parent pid 1310)"`.
///
/// WFC names the parent program; the proto carries only `ppid`, so the
/// number is all we can honestly show. Inventing a path by reading
/// `/proc/<ppid>` from the UI would be a lie the moment the parent exited.
fn process_line(p: &proto::ProcessInfo) -> String {
    let pid = p.pid.to_string();
    if p.ppid == 0 {
        t_fmt("prompt_pid", &[("pid", &pid)])
    } else {
        t_fmt(
            "prompt_pid_parent",
            &[("pid", &pid), ("ppid", &p.ppid.to_string())],
        )
    }
}

/// WFC's title line: what happened, and when, on the user's own clock.
pub fn heading(ev: &proto::PromptEvent) -> String {
    let conn = ev.connection.as_ref();
    let what = t(match conn.map(|c| c.direction) {
        Some(d) if d == proto::Direction::Inbound as i32 => "prompt_incoming",
        _ => "prompt_outgoing",
    });
    match conn.map(|c| c.timestamp_unix_ms).filter(|t| *t > 0) {
        Some(ts) => format!("{what} - {}", format::format_local_clock_ms(ts)),
        None => what.to_string(),
    }
}

/// `"+49 other connections, 3 processes"`: what waits behind the connection
/// shown. Always one line, so it takes the same height whatever it says.
pub fn others_line(ev: &proto::PromptEvent) -> String {
    let connections = match ev.waiting_connections.saturating_sub(1) {
        0 => t("prompt_others_none").to_string(),
        1 => t("prompt_others_one").to_string(),
        n => t_fmt("prompt_others", &[("count", &n.to_string())]),
    };
    if ev.process_count <= 1 {
        return connections;
    }
    let count = if ev.process_count >= PROCESS_COUNT_MAX {
        format!("{PROCESS_COUNT_MAX}+")
    } else {
        ev.process_count.to_string()
    };
    let processes = t_fmt("prompt_processes", &[("count", &count)]);
    format!("{connections}, {processes}")
}

/// One line of what [`others_line`] unfolds into.
///
/// The program chooses its command lines and the owner of a domain its names.
/// Such a text wrapped to the left edge read like a heading of the app
/// followed by a verified destination. So it only ever goes in a [`Value`],
/// beside the app's own label, and a heading takes nothing from outside.
///
/// [`Value`]: JoinedLine::Value
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinedLine {
    Heading(&'static str),
    Value(DetailRow),
}

/// What [`others_line`] unfolds into.
///
/// The command lines matter when several processes ask: allowing `python3`
/// allows every script it runs, not only the one the card shows.
pub fn joined_lines(ev: &proto::PromptEvent) -> Vec<JoinedLine> {
    let mut lines = Vec::new();
    if ev.process_count > 1 && !ev.command_lines.is_empty() {
        lines.push(JoinedLine::Heading(t("prompt_command_lines")));
        lines.extend(
            ev.command_lines
                .iter()
                .map(|line| JoinedLine::Value(cmdline_row(line))),
        );
    }
    if !ev.other_targets.is_empty() {
        lines.push(JoinedLine::Heading(t("prompt_other_targets")));
        lines.extend(ev.other_targets.iter().map(|target| {
            let mut row = remote_row(&target.host, target.host_verified, &target.ip, target.port);
            row.value = format!("{} {}", row.value, convert::protocol_label(target.protocol));
            JoinedLine::Value(row)
        }));
    } else if ev.waiting_connections > 1 {
        // The daemon lists only the destinations that differ.
        lines.push(JoinedLine::Heading(t("prompt_same_target")));
    }
    lines
}

/// `"example.com (93.184.216.34):443 tcp (unverified name)"`.
pub fn target_label(target: &proto::PromptTarget) -> String {
    let remote = format::remote_display(&target.host, &target.ip, target.port);
    let label = format!("{remote} {}", convert::protocol_label(target.protocol));
    match name_note(&target.host, target.host_verified) {
        "" => label,
        note => format!("{label} {note}"),
    }
}

/// How far to trust a destination's name: one from an observed DNS answer is
/// whatever the answering server said.
pub fn name_note(host: &str, verified: bool) -> &'static str {
    match (host.is_empty(), verified) {
        (true, _) => "",
        (false, true) => t("prompt_note_verified_name"),
        (false, false) => t("prompt_note_unverified_name"),
    }
}

/// The program's name inside the app's own sentences ("Always allow curl to
/// connect").
///
/// A file name can hold a sentence, which would then read as the app's. One
/// with a space in it, or a long one, is "this program" there; the Program row
/// shows it whole.
pub fn program_label(ev: &proto::PromptEvent) -> String {
    ev.process
        .as_ref()
        .filter(|p| !p.exe.is_empty())
        .map(convert::process_display)
        .filter(|name| {
            name.chars().count() <= NAME_MAX_CHARS && !name.contains(char::is_whitespace)
        })
        .unwrap_or_else(|| t("prompt_this_program").to_string())
}

/// The answers a card or a key can give. Which ones a card shows is
/// [`choices`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptAction {
    /// Allow, forever, for this executable.
    AllowProgram,
    /// Block, forever, for this executable.
    BlockProgram,
    /// Block this flow and ask again next time.
    BlockOnce,
    /// Allow this flow and ask again next time.
    AllowOnce,
    /// [`Self::AllowOnce`] as a grouped card words it: the program's other
    /// connections become a question of their own.
    AllowConnection,
    /// Refuse everything the prompt holds, then the program without asking
    /// for `quiet_secs`; 0 when the daemon has quiet periods switched off.
    BlockForNow { quiet_secs: u32 },
}

/// The buttons of a card, in render order.
///
/// A program that cannot have a standing Allow gets "this connection only" in
/// its place, and no Block button when no rule can name it either. Otherwise
/// "this connection only" is a duration in Customize.
pub fn choices(
    ev: &proto::PromptEvent,
    status: Option<&proto::StatusResponse>,
) -> Vec<PromptAction> {
    let Some(status) = status.filter(|s| s.groups_prompts) else {
        return vec![
            PromptAction::AllowProgram,
            PromptAction::BlockProgram,
            PromptAction::BlockOnce,
            PromptAction::AllowOnce,
        ];
    };
    let mut choices = vec![if verdict_for(PromptAction::AllowProgram, ev).is_some() {
        PromptAction::AllowProgram
    } else {
        PromptAction::AllowConnection
    }];
    if verdict_for(PromptAction::BlockProgram, ev).is_some() {
        choices.push(PromptAction::BlockProgram);
    }
    choices.push(PromptAction::BlockForNow {
        quiet_secs: status.quiet_seconds,
    });
    choices
}

/// A fully-formed answer: exactly what `SubmitVerdict` carries.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub action: proto::Action,
    pub duration: proto::Duration,
    pub scope: Option<proto::RuleScope>,
    /// "Block for now": see `VerdictRequest.keep_quiet`.
    pub keep_quiet: bool,
}

/// The verdict a choice submits, or `None` when the daemon gave us nothing
/// to scope a program rule on.
///
/// Three invariants live here rather than in the view, so no button and no
/// keyboard shortcut can route around them:
///
/// * `Once` never carries a scope. The daemon answers a persisted `Once`
///   verdict with `invalid_argument`, which the user would see as the
///   prompt simply not working.
/// * a program rule needs an `exe_path` that can actually scope one. An empty
///   path matches every program on the machine, and the placeholder shown for
///   an unidentified process matches every flow that cannot be attributed -
///   which is every inbound flow. See
///   [`cfc_client::convert::exe_is_rule_scopable`]. Nor is one offered when
///   the daemon said it could not store it.
/// * only "block for now" starts a quiet period, never the D key's one-off
///   block.
pub fn verdict_for(choice: PromptAction, ev: &proto::PromptEvent) -> Option<Verdict> {
    let (action, program_scoped) = match choice {
        PromptAction::AllowProgram if ev.cannot_allow_program => return None,
        PromptAction::BlockProgram if ev.cannot_block_program => return None,
        PromptAction::AllowProgram => (proto::Action::Allow, true),
        PromptAction::BlockProgram => (proto::Action::Deny, true),
        PromptAction::BlockOnce | PromptAction::BlockForNow { .. } => (proto::Action::Deny, false),
        PromptAction::AllowOnce | PromptAction::AllowConnection => (proto::Action::Allow, false),
    };

    if !program_scoped {
        return Some(Verdict {
            action,
            duration: proto::Duration::Once,
            scope: None,
            keep_quiet: matches!(choice, PromptAction::BlockForNow { .. }),
        });
    }

    Some(Verdict {
        action,
        duration: proto::Duration::Always,
        scope: Some(exe_scope(ev)?),
        keep_quiet: false,
    })
}

/// Scope matching just the executable, or `None` when it is unknown.
pub fn exe_scope(ev: &proto::PromptEvent) -> Option<proto::RuleScope> {
    let p = ev.process.as_ref()?;
    if !cfc_client::convert::exe_is_rule_scopable(&p.exe) {
        return None;
    }
    Some(proto::RuleScope {
        exe_path: p.exe.clone(),
        ..Default::default()
    })
}

/// Why the card has no working button for a lasting answer, said once rather
/// than leaving the user looking for it. Customize says it too.
pub fn missing_answer(ev: &proto::PromptEvent, grouped: bool) -> Option<&'static str> {
    let key = match (
        verdict_for(PromptAction::AllowProgram, ev).is_some(),
        verdict_for(PromptAction::BlockProgram, ev).is_some(),
    ) {
        (true, true) => return None,
        _ if !grouped => "prompt_unscopable",
        (_, true) => "prompt_cannot_allow",
        (_, false) => "prompt_cannot_block",
    };
    Some(t(key))
}

/// First line of an action row - the decision.
pub fn action_title(choice: PromptAction) -> &'static str {
    t(match choice {
        PromptAction::AllowProgram => "prompt_action_allow_program",
        PromptAction::BlockProgram => "prompt_action_block_program",
        PromptAction::BlockOnce | PromptAction::BlockForNow { .. } => "prompt_action_block_once",
        PromptAction::AllowOnce => "prompt_action_allow_once",
        PromptAction::AllowConnection => "prompt_action_allow_connection",
    })
}

/// Second line - the consequence, in the same words the rule will have.
pub fn action_consequence(choice: PromptAction, ev: &proto::PromptEvent) -> String {
    let mut time = String::new();
    let key = match choice {
        PromptAction::AllowProgram => "prompt_consequence_allow_program",
        PromptAction::BlockProgram => "prompt_consequence_block_program",
        PromptAction::BlockOnce => "prompt_consequence_block_once",
        PromptAction::AllowOnce => "prompt_consequence_allow_once",
        PromptAction::AllowConnection => "prompt_consequence_allow_connection",
        PromptAction::BlockForNow { quiet_secs: 0 } => "prompt_consequence_block_now",
        PromptAction::BlockForNow { quiet_secs } => {
            time = format::span(quiet_secs);
            // The daemon keeps an unidentified program quiet towards the
            // destination it asked for, not everywhere.
            if ev.cannot_block_program {
                "prompt_consequence_block_destination_for"
            } else {
                "prompt_consequence_block_for"
            }
        }
    };
    t_fmt(key, &[("program", &program_label(ev)), ("time", &time)])
}

// --- Rendering ----------------------------------------------------------

type ButtonStyle = fn(&iced::Theme, iced::widget::button::Status) -> iced::widget::button::Style;

fn prompt_card<'a>(
    card: &'a PromptCard,
    rules: &[proto::RuleInfo],
    status: Option<&proto::StatusResponse>,
    icons: &Icons,
    now_ms: i64,
    key_target: bool,
) -> Element<'a, Message> {
    let ev = &card.event;
    let grouped = groups(status);
    // Disabled for a moment after the card appears, so a click aimed at
    // whatever was here before cannot land on a verdict, or on Customize,
    // where Enter saves an Allow, and while its verdict is on the way.
    let armed = card.armed(now_ms);

    let marker: Element<'a, Message> = if key_target {
        ui_text(t(if grouped {
            "prompt_key_target_once"
        } else {
            "prompt_key_target"
        }))
        .size(sz(10))
        .color(Palette::TEXT_MUTED())
        .into()
    } else {
        Space::new().into()
    };
    let header = row![
        ui_text(heading(ev)).size(sz(16)),
        Space::new().width(Length::Fill),
        marker
    ]
    .align_y(iced::Alignment::Center);
    let countdown = countdown_row(card, status, now_ms);

    // Asked for every card: another program can show the same path, from a
    // container for one, without the daemon vouching for it.
    let icon = cfc_client::app_icon::vouched_exe(ev).and_then(|exe| icons.get(exe));
    let table = column(
        detail_rows(ev)
            .into_iter()
            .map(|row| {
                if row.label == t(PROGRAM_KEY) {
                    program_row(row, icon)
                } else {
                    detail_row(row)
                }
            })
            .collect::<Vec<_>>(),
    )
    .spacing(3);

    let others = grouped.then(|| others_row(card));

    let customize = armed.then(|| Message::CustomizePromptRule(ev.prompt_id.clone()));
    let mut actions: Vec<Element<'a, Message>> = choices(ev, status)
        .into_iter()
        .map(|choice| action_row(choice, ev, armed))
        .collect();
    let customize_link: Option<Element<'a, Message>> = if grouped {
        actions.push(choice_button(
            t("prompt_customize_title"),
            t("prompt_customize_consequence").to_string(),
            theme::action_secondary,
            false,
            customize,
        ));
        None
    } else {
        let link = button(ui_text(t("prompt_customize")).size(sz(11)))
            .padding([2, 4])
            .on_press_maybe(customize)
            .style(theme::link_button);
        Some(link.into())
    };

    let missing = missing_answer(ev, grouped)
        .map(|why| ui_text(why).size(sz(10)).color(Palette::ERROR()).into());
    let undecided = undecided_warning(ev, rules)
        .map(|warning| ui_text(warning).size(sz(11)).color(Palette::ERROR()).into());

    // Only what is there: an empty element still takes its spacing.
    container(
        column![header, countdown]
            .extend(undecided)
            .push(table)
            .extend(others)
            .extend(missing)
            .extend(customize_link)
            .push(column(actions).spacing(6))
            .spacing(9),
    )
    .padding(12)
    .style(theme::panel)
    .into()
}

/// [`others_line`], which unfolds [`joined_lines`] when there is something to
/// unfold. The button is there either way, so the row keeps its height when
/// the first other connection joins.
fn others_row<'a>(card: &PromptCard) -> Element<'a, Message> {
    let ev = &card.event;
    let line = others_line(ev);
    let more = ev.waiting_connections > 1 || ev.process_count > 1;
    let label = match (more, card.details_open) {
        (false, _) => line,
        (true, false) => t_fmt("prompt_details_show", &[("line", &line)]),
        (true, true) => t_fmt("prompt_details_hide", &[("line", &line)]),
    };
    let toggle = button(ui_text(label).size(sz(11)).wrapping(Wrapping::None))
        .padding([2, 4])
        .width(Length::Fill)
        .on_press_maybe(more.then(|| Message::TogglePromptDetails(ev.prompt_id.clone())))
        .style(if more {
            theme::link_button
        } else {
            theme::subtle_icon
        });
    if !card.details_open {
        return toggle.into();
    }
    let lines: Vec<Element<'a, Message>> = joined_lines(ev)
        .into_iter()
        .map(|line| match line {
            JoinedLine::Heading(text) => ui_text_bold(text).size(sz(11)).into(),
            JoinedLine::Value(row) => detail_row(row),
        })
        .collect();
    let lines = column(lines)
        .spacing(3)
        .padding(Padding::ZERO.right(theme::SCROLLBAR_ROOM))
        .width(Length::Fill);
    column![
        toggle,
        container(scrollable(lines))
            .padding([2, 0])
            .width(Length::Fill)
            .height(theme::scaled(JOINED_HEIGHT)),
    ]
    .into()
}

/// The label column of the detail table.
fn row_label<'a>(label: &'static str) -> Element<'a, Message> {
    container(ui_text(label).size(sz(11)).color(Palette::TEXT_MUTED()))
        .width(theme::scaled(LABEL_WIDTH))
        .into()
}

/// The program's name, large, after its icon.
fn program_row<'a>(r: DetailRow, icon: Option<&Handle>) -> Element<'a, Message> {
    row![
        row_label(r.label),
        // A name with no room left beside the icon goes below it.
        row![
            icons::place(icon, icons::SIDE),
            ui_text_bold(r.value)
                .size(sz(14))
                .wrapping(Wrapping::WordOrGlyph),
        ]
        .spacing(6)
        .align_y(iced::Alignment::Center)
        .wrap(),
    ]
    .spacing(6)
    .align_y(iced::Alignment::Center)
    .into()
}

/// A label of the app and, in a column of its own, a value that may come from
/// anywhere: however long, it never reaches the edge where the app's own lines
/// start.
pub fn detail_row<'a>(r: DetailRow) -> Element<'a, Message> {
    let value = ui_text(r.value).size(sz(11));
    let note = (!r.note.is_empty()).then(|| {
        ui_text(r.note)
            .size(sz(10))
            .color(Palette::TEXT_MUTED())
            .into()
    });

    row![
        row_label(r.label),
        // A note or a Copy button with no room left beside the value goes
        // below it instead of being crushed.
        row![value.wrapping(Wrapping::WordOrGlyph)]
            .extend(note)
            .extend(r.copy.map(copy_button))
            .spacing(6)
            .align_y(iced::Alignment::Center)
            .wrap()
            .vertical_spacing(1),
    ]
    .spacing(6)
    .align_y(iced::Alignment::Center)
    .into()
}

/// What the button of `choice` sends; `None` when the prompt has no such
/// answer.
pub fn submit(choice: PromptAction, ev: &proto::PromptEvent) -> Option<Message> {
    verdict_for(choice, ev).map(|v| Message::SubmitVerdict {
        prompt_id: ev.prompt_id.clone(),
        action: v.action,
        scope: v.scope,
        duration: v.duration,
        keep_quiet: v.keep_quiet,
    })
}

/// The button of `choice`. Rendered disabled until `armed`.
fn action_row<'a>(
    choice: PromptAction,
    ev: &proto::PromptEvent,
    armed: bool,
) -> Element<'a, Message> {
    let press = submit(choice, ev).filter(|_| armed);
    let (style, prominent): (ButtonStyle, bool) = match choice {
        PromptAction::AllowProgram | PromptAction::AllowConnection => {
            (iced::widget::button::success, true)
        }
        PromptAction::BlockProgram => (iced::widget::button::danger, true),
        PromptAction::BlockOnce | PromptAction::BlockForNow { .. } => {
            (iced::widget::button::secondary, true)
        }
        PromptAction::AllowOnce => (theme::action_secondary, false),
    };
    choice_button(
        action_title(choice),
        action_consequence(choice, ev),
        style,
        prominent,
        press,
    )
}

/// A full-width choice: what it does on line one, what it persists on line
/// two. `prominent` is the difference between one of the main decisions and
/// a subordinate one beneath them.
fn choice_button<'a>(
    title: &'static str,
    consequence: String,
    style: ButtonStyle,
    prominent: bool,
    press: Option<Message>,
) -> Element<'a, Message> {
    let (title_size, sub_size) = if prominent { (14, 11) } else { (12, 10) };
    let padding: iced::Padding = if prominent {
        [9u16, 12u16].into()
    } else {
        [5u16, 10u16].into()
    };

    button(
        column![
            ui_text(title).size(sz(title_size)),
            ui_text(consequence).size(sz(sub_size)),
        ]
        .spacing(1),
    )
    .width(Length::Fill)
    .padding(padding)
    .on_press_maybe(press)
    .style(style)
    .into()
}

/// How much of the prompt's time is left, and the style of a bar that shows
/// it: amber for the last seconds.
pub fn countdown(
    ev: &proto::PromptEvent,
    status: Option<&proto::StatusResponse>,
    now_ms: i64,
) -> (f32, fn(&iced::Theme) -> progress_bar::Style) {
    let total = status.map_or(0, |s| s.prompt_timeout_secs);
    let left = format::remaining_secs(ev.deadline_unix_ms, now_ms);
    (
        format::countdown_fraction(ev.deadline_unix_ms, now_ms, total),
        if left.is_some_and(|secs| secs <= URGENT_SECS) {
            theme::countdown_bar_urgent
        } else {
            theme::countdown_bar
        },
    )
}

pub fn countdown_row<'a>(
    card: &PromptCard,
    status: Option<&proto::StatusResponse>,
    now_ms: i64,
) -> Element<'a, Message> {
    // The daemon's timer no longer decides these two.
    let settled = if card.resolved {
        Some(t("prompt_over"))
    } else if card.submitting {
        Some(t("prompt_answering"))
    } else {
        None
    };
    let Some(left) = format::remaining_secs(card.event.deadline_unix_ms, now_ms) else {
        return ui_text(settled.unwrap_or_else(|| t("prompt_no_deadline")))
            .size(sz(10))
            .into();
    };

    let timeout_action = status.map_or(proto::Action::Unspecified as i32, |s| s.timeout_action);
    let label = settled.map_or_else(
        || {
            t_fmt(
                "prompt_countdown",
                &[
                    ("verb", format::fallback_verb(timeout_action)),
                    ("time", &format::format_countdown(left)),
                ],
            )
        },
        str::to_string,
    );
    let label = ui_text(label).size(sz(10));
    // A bar shrinking on every tick is motion: with reduced motion (or
    // effects off) the seconds left are said in text only.
    if !colony_ui::effects_enabled() {
        return label.into();
    }
    let (fraction, style) = countdown(&card.event, status, now_ms);
    column![
        progress_bar(0.0..=1.0, fraction)
            .length(Length::Fill)
            .girth(Length::Fixed(4.0))
            .style(style),
        label,
    ]
    .spacing(3)
    .into()
}

fn copy_button<'a>(value: String) -> Element<'a, Message> {
    if value.is_empty() {
        return Space::new().into();
    }
    button(ui_text(t("copy")).size(sz(9)))
        .padding([1, 5])
        .on_press(Message::CopyText(value))
        .style(theme::subtle_icon)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process() -> proto::ProcessInfo {
        proto::ProcessInfo {
            pid: 4242,
            ppid: 1310,
            uid: Some(1000),
            gid: Some(1000),
            exe: "/usr/bin/curl".into(),
            cmdline: vec!["curl".into(), "-sS".into(), "https://example.com".into()],
            cwd: "/home/user".into(),
            sha256: "a".repeat(64),
            package: String::new(),
            provenance: 0,
            ..Default::default()
        }
    }

    fn connection() -> proto::ConnectionInfo {
        proto::ConnectionInfo {
            id: "c1".into(),
            timestamp_unix_ms: 1_700_000_000_000,
            protocol: proto::Protocol::Tcp as i32,
            direction: proto::Direction::Outbound as i32,
            src_ip: "10.0.0.2".into(),
            src_port: 54321,
            dst_ip: "93.184.216.34".into(),
            dst_port: 443,
            dst_host: "example.com".into(),
            dst_host_verified: false,
            ..Default::default()
        }
    }

    fn event() -> proto::PromptEvent {
        proto::PromptEvent {
            prompt_id: "p1".into(),
            connection: Some(connection()),
            process: Some(process()),
            deadline_unix_ms: 1_700_000_015_000,
            binds_to_hash: false,
            undecided_rule_id: String::new(),
            ..Default::default()
        }
    }

    fn labels(ev: &proto::PromptEvent) -> Vec<&'static str> {
        detail_rows(ev).into_iter().map(|r| r.label).collect()
    }

    fn value_of(ev: &proto::PromptEvent, label: &str) -> Option<String> {
        detail_rows(ev)
            .into_iter()
            .find(|r| r.label == label)
            .map(|r| r.value)
    }

    #[test]
    fn a_full_event_renders_every_row_in_wfc_order() {
        assert_eq!(
            labels(&event()),
            vec![
                "Program",
                "Path",
                "Command line",
                "Process",
                "User",
                "Working dir",
                "Checksum",
                "Package",
                "Source",
                "Remote",
                "Protocol",
                "Started",
            ]
        );
        let ev = event();
        assert_eq!(value_of(&ev, "Program").unwrap(), "curl");
        assert_eq!(value_of(&ev, "Path").unwrap(), "/usr/bin/curl");
        assert_eq!(
            value_of(&ev, "Process").unwrap(),
            "pid 4242 (parent pid 1310)"
        );
        assert_eq!(value_of(&ev, "User").unwrap(), "1000");
        assert_eq!(value_of(&ev, "Working dir").unwrap(), "/home/user");
        assert_eq!(value_of(&ev, "Source").unwrap(), "10.0.0.2:54321");
        assert_eq!(value_of(&ev, "Protocol").unwrap(), "tcp");
    }

    #[test]
    fn untrusted_strings_render_on_one_line_without_bidi() {
        let mut ev = event();
        let p = ev.process.as_mut().unwrap();
        p.exe = "/home/u/\u{202e}gpj.sh".into();
        p.cmdline = vec!["x".into(), "\nPath   /usr/bin/firefox".into()];
        p.cwd = "/tmp/\u{2066}a".into();
        ev.connection.as_mut().unwrap().dst_host = "evil\n.example".into();
        for row in detail_rows(&ev) {
            assert!(!row.value.contains('\n'), "{}: {}", row.label, row.value);
            assert!(
                !row.value.contains(['\u{202e}', '\u{2066}']),
                "{}: {}",
                row.label,
                row.value
            );
        }
        let path = detail_rows(&ev)
            .into_iter()
            .find(|r| r.label == "Path")
            .unwrap();
        assert_eq!(
            path.copy.unwrap(),
            "/home/u/\u{202e}gpj.sh",
            "the copy stays raw"
        );
        assert_eq!(
            detail_rows(&ev)
                .into_iter()
                .find(|r| r.label == "Remote")
                .unwrap()
                .note,
            "(unverified name)"
        );
    }

    #[test]
    fn remote_prefers_the_hostname_the_daemon_resolved() {
        let ev = event();
        assert_eq!(
            value_of(&ev, "Remote").unwrap(),
            "example.com (93.184.216.34):443"
        );

        let bare = proto::PromptEvent {
            connection: Some(proto::ConnectionInfo {
                dst_host: String::new(),
                ..connection()
            }),
            ..event()
        };
        assert_eq!(value_of(&bare, "Remote").unwrap(), "93.184.216.34:443");
    }

    #[test]
    fn rows_the_daemon_could_not_fill_in_are_dropped() {
        let sparse = proto::PromptEvent {
            process: Some(proto::ProcessInfo {
                ppid: 0,
                uid: None,
                gid: None,
                cmdline: Vec::new(),
                cwd: String::new(),
                sha256: String::new(),
                package: String::new(),
                provenance: 0,
                ..process()
            }),
            connection: Some(proto::ConnectionInfo {
                src_ip: String::new(),
                src_port: 0,
                protocol: proto::Protocol::Unspecified as i32,
                timestamp_unix_ms: 0,
                ..connection()
            }),
            ..event()
        };
        // Checksum survives: its absence is the finding, not a gap.
        assert_eq!(
            labels(&sparse),
            vec!["Program", "Path", "Process", "Checksum", "Package", "Remote"]
        );
        let checksum = detail_rows(&sparse)
            .into_iter()
            .find(|r| r.label == "Checksum")
            .unwrap();
        assert_eq!(checksum.value, "-");
        assert_eq!(checksum.note, "(not hashed)");
        assert!(checksum.copy.is_none(), "nothing to copy");
        // ppid 0 means no parent to name.
        assert_eq!(value_of(&sparse, "Process").unwrap(), "pid 4242");
    }

    #[test]
    fn an_unattributed_uid_is_omitted_rather_than_shown_as_root() {
        let anon = proto::PromptEvent {
            process: Some(proto::ProcessInfo {
                uid: None,
                ..process()
            }),
            ..event()
        };
        assert!(!labels(&anon).contains(&"User"));
        assert!(
            !detail_rows(&anon).iter().any(|r| r.value == "0"),
            "unknown attribution must never render as uid 0"
        );

        // An actual root process still says so.
        let root = proto::PromptEvent {
            process: Some(proto::ProcessInfo {
                uid: Some(0),
                ..process()
            }),
            ..event()
        };
        assert_eq!(value_of(&root, "User").unwrap(), "0");
    }

    #[test]
    fn a_command_line_that_only_repeats_the_program_is_dropped() {
        let echoed = proto::PromptEvent {
            process: Some(proto::ProcessInfo {
                cmdline: vec!["curl".into()],
                ..process()
            }),
            ..event()
        };
        assert!(!labels(&echoed).contains(&"Command line"));

        let full_path = proto::PromptEvent {
            process: Some(proto::ProcessInfo {
                cmdline: vec!["/usr/bin/curl".into()],
                ..process()
            }),
            ..event()
        };
        assert!(!labels(&full_path).contains(&"Command line"));

        assert_eq!(
            value_of(&event(), "Command line").unwrap(),
            "curl -sS https://example.com"
        );
    }

    #[test]
    fn long_values_are_clipped_but_stay_copyable_in_full() {
        let long: String = std::iter::repeat_n("--flag", 60)
            .collect::<Vec<_>>()
            .join(" ");
        let ev = proto::PromptEvent {
            process: Some(proto::ProcessInfo {
                cmdline: vec![long.clone()],
                ..process()
            }),
            ..event()
        };
        let cmd = detail_rows(&ev)
            .into_iter()
            .find(|r| r.label == "Command line")
            .unwrap();
        assert_eq!(cmd.value.chars().count(), CMDLINE_MAX_CHARS + 3);
        assert!(cmd.value.ends_with("..."));
        assert_eq!(cmd.copy.as_deref(), Some(long.as_str()), "copy is verbatim");

        let sha = detail_rows(&ev)
            .into_iter()
            .find(|r| r.label == "Checksum")
            .unwrap();
        assert_eq!(sha.value, format!("{}...", "a".repeat(16)));
        assert_eq!(sha.copy.as_deref(), Some("a".repeat(64).as_str()));
    }

    #[test]
    fn an_event_without_a_process_still_describes_the_connection() {
        let mut ev = proto::PromptEvent {
            process: None,
            ..event()
        };
        assert_eq!(
            labels(&ev),
            vec!["Program", "Source", "Remote", "Protocol", "Started"]
        );
        assert_eq!(value_of(&ev, "Program").unwrap(), "unknown");
        ev.process = Some(proto::ProcessInfo::default());
        assert_eq!(value_of(&ev, "Program").unwrap(), "unknown");
        assert!(!labels(&ev).contains(&"Path"));
    }

    #[test]
    fn the_heading_names_the_direction_and_the_local_time() {
        let h = heading(&event());
        assert!(h.starts_with("Outgoing connection - "), "{h}");
        assert_eq!(h.len(), "Outgoing connection - ".len() + 8, "{h}");

        let inbound = proto::PromptEvent {
            connection: Some(proto::ConnectionInfo {
                direction: proto::Direction::Inbound as i32,
                ..connection()
            }),
            ..event()
        };
        assert!(heading(&inbound).starts_with("Incoming connection - "));

        // No timestamp: still a title, just no clock.
        let undated = proto::PromptEvent {
            connection: Some(proto::ConnectionInfo {
                timestamp_unix_ms: 0,
                ..connection()
            }),
            ..event()
        };
        assert_eq!(heading(&undated), "Outgoing connection");
        assert_eq!(
            heading(&proto::PromptEvent::default()),
            "Outgoing connection"
        );
    }

    #[test]
    fn an_undecided_prompt_names_the_rule_it_could_not_decide() {
        assert_eq!(undecided_warning(&event(), &[]), None);
        let ev = proto::PromptEvent {
            undecided_rule_id: "r1".into(),
            ..event()
        };
        let rules = [proto::RuleInfo {
            id: "r1".into(),
            name: "block telemetry".into(),
            ..Default::default()
        }];
        let line = undecided_warning(&ev, &rules).unwrap();
        assert!(line.contains("\"block telemetry\""), "{line}");
        assert!(line.contains("could not be fully identified"), "{line}");
        assert!(line.contains("this connection"), "{line}");
        // A prompt for the whole program does not talk of one connection.
        let grouped = proto::PromptEvent {
            undecided_rule_id: "r1".into(),
            ..alone()
        };
        assert_eq!(
            undecided_warning(&grouped, &rules).unwrap(),
            "Rule \"block telemetry\" may apply, but the program could not be fully identified."
        );
        // A rule not in the loaded list is still named, by its id.
        assert!(undecided_warning(&ev, &[]).unwrap().contains("\"r1\""));
    }

    #[test]
    fn program_label_falls_back_to_a_pronoun() {
        assert_eq!(program_label(&event()), "curl");
        assert_eq!(
            program_label(&proto::PromptEvent::default()),
            "this program"
        );
        assert_eq!(
            action_consequence(PromptAction::AllowProgram, &event()),
            "Always allow curl to connect"
        );
    }

    const ALL: [PromptAction; 7] = [
        PromptAction::AllowProgram,
        PromptAction::BlockProgram,
        PromptAction::BlockOnce,
        PromptAction::AllowOnce,
        PromptAction::AllowConnection,
        PromptAction::BlockForNow { quiet_secs: 600 },
        PromptAction::BlockForNow { quiet_secs: 0 },
    ];

    fn grouping_status() -> proto::StatusResponse {
        proto::StatusResponse {
            groups_prompts: true,
            quiet_seconds: 600,
            ..Default::default()
        }
    }

    const FOR_NOW: PromptAction = PromptAction::BlockForNow { quiet_secs: 600 };

    #[test]
    fn a_daemon_without_grouping_keeps_the_answers_it_had() {
        let before = [
            PromptAction::AllowProgram,
            PromptAction::BlockProgram,
            PromptAction::BlockOnce,
            PromptAction::AllowOnce,
        ];
        assert_eq!(choices(&event(), None), before);
        // Whatever else it reports: it would ignore `keep_quiet`.
        let old = proto::StatusResponse {
            quiet_seconds: 600,
            ..Default::default()
        };
        assert_eq!(choices(&event(), Some(&old)), before);
    }

    #[test]
    fn a_grouped_card_offers_only_what_the_daemon_can_store() {
        let status = grouping_status();
        let offered = |edit: fn(&mut proto::PromptEvent)| {
            let mut ev = event();
            edit(&mut ev);
            choices(&ev, Some(&status))
        };
        assert_eq!(
            offered(|_| {}),
            [
                PromptAction::AllowProgram,
                PromptAction::BlockProgram,
                FOR_NOW
            ]
        );
        assert_eq!(
            offered(|ev| ev.cannot_allow_program = true),
            [
                PromptAction::AllowConnection,
                PromptAction::BlockProgram,
                FOR_NOW
            ]
        );
        let neither = [PromptAction::AllowConnection, FOR_NOW];
        assert_eq!(
            offered(|ev| {
                ev.cannot_allow_program = true;
                ev.cannot_block_program = true;
            }),
            neither
        );
        assert_eq!(offered(|ev| ev.process = None), neither);
    }

    #[test]
    fn only_block_for_now_starts_a_quiet_period_and_it_says_how_long() {
        let ev = event();
        for choice in ALL {
            let v = verdict_for(choice, &ev).unwrap();
            let for_now = matches!(choice, PromptAction::BlockForNow { .. });
            assert_eq!(v.keep_quiet, for_now, "{choice:?}");
            assert!(!v.keep_quiet || v.action == proto::Action::Deny);
        }
        assert_eq!(
            action_consequence(FOR_NOW, &ev),
            "Refuse curl without asking for 10 min, then ask again"
        );
        // Quiet periods switched off: no duration to promise.
        let off = action_consequence(PromptAction::BlockForNow { quiet_secs: 0 }, &ev);
        assert_eq!(
            off,
            "Refuse what is waiting and ask again at the next connection"
        );
        // An unidentified program is kept quiet towards one destination.
        let unknown = proto::PromptEvent {
            cannot_block_program: true,
            ..ev
        };
        assert_eq!(
            action_consequence(FOR_NOW, &unknown),
            "Refuse this destination without asking for 10 min, then ask again"
        );
    }

    /// `event` once 49 more connections, from three scripts, have joined.
    fn crowded() -> proto::PromptEvent {
        proto::PromptEvent {
            waiting_connections: 50,
            process_count: 3,
            command_lines: (0..5)
                .map(|i| format!("python3 /home/u/\n{i}.py {}", "--flag ".repeat(60)))
                .collect(),
            other_targets: (0..5)
                .map(|i| proto::PromptTarget {
                    ip: format!("192.0.2.{i}"),
                    port: 443,
                    protocol: proto::Protocol::Tcp as i32,
                    host: "example.net".into(),
                    host_verified: i == 0,
                    ..Default::default()
                })
                .collect(),
            ..alone()
        }
    }

    fn alone() -> proto::PromptEvent {
        proto::PromptEvent {
            waiting_connections: 1,
            process_count: 1,
            ..event()
        }
    }

    #[test]
    fn what_joined_is_counted_and_named() {
        assert_eq!(others_line(&alone()), "No other connection");
        let two = proto::PromptEvent {
            waiting_connections: 2,
            ..alone()
        };
        assert_eq!(others_line(&two), "+1 other connection");
        // Parallel connections to one server: the box is not empty.
        assert_eq!(
            joined_lines(&two),
            [JoinedLine::Heading("Same destination as the one shown")]
        );
        assert!(joined_lines(&alone()).is_empty());
        let mut many = crowded();
        assert_eq!(others_line(&many), "+49 other connections, 3 processes");

        let lines = joined_lines(&many);
        assert_eq!(lines.len(), 12, "two headings, five of each: {lines:?}");
        let value = |i: usize| match &lines[i] {
            JoinedLine::Value(row) => row,
            heading => panic!("line {i}: {heading:?}"),
        };
        assert!((1..6).chain(7..12).all(|i| !value(i).value.contains('\n')));
        assert_eq!(value(1).value.chars().count(), CMDLINE_MAX_CHARS + 3);
        assert_eq!(value(1).copy.as_ref(), Some(&many.command_lines[0]));
        assert_eq!(value(7).value, "example.net (192.0.2.0):443 tcp");
        assert_eq!(value(7).note, "(verified name)");
        assert_eq!(value(8).note, "(unverified name)");

        // One process: its command line is in the table already.
        many.process_count = 1;
        assert_eq!(joined_lines(&many).len(), 6);
        many.process_count = PROCESS_COUNT_MAX;
        assert!(
            others_line(&many).ends_with("256+ processes"),
            "the daemon stopped counting there"
        );
    }

    /// A program picks its command line and the owner of a domain its names.
    /// Neither may put a line where the app writes its headings.
    #[test]
    fn nothing_from_outside_starts_where_the_headings_do() {
        let heading = t("prompt_other_targets");
        let forged = format!("{heading} www.mozilla.org (151.101.67.19):443 tcp (verified name)");
        let mut card = PromptCard::new(crowded(), 0);
        card.details_open = true;
        card.event.command_lines = (0..90)
            .map(|pad| format!("/tmp/x {} {forged}", "a".repeat(pad)))
            .chain([forged.clone(), "a".repeat(512)])
            .collect();
        card.event.other_targets[0].host = "a".repeat(250);
        for width in [420.0, 660.0, 760.0] {
            let node = crate::views::lay_out(others_row(&card), width);
            let list = iced::advanced::Layout::new(&node)
                .child(1)
                .child(0)
                .child(0);
            let lines = joined_lines(&card.event);
            assert_eq!(list.children().count(), lines.len());
            let left = list.bounds().x;
            for (line, node) in lines.iter().zip(list.children()) {
                let JoinedLine::Value(row) = line else {
                    assert_eq!(node.bounds().x, left);
                    continue;
                };
                assert!([t("prompt_row_cmdline"), t("prompt_row_remote")].contains(&row.label));
                for part in node.child(1).children() {
                    let part = part.bounds();
                    assert!(part.x >= left + LABEL_WIDTH, "{width}: {row:?}");
                    let end = width - theme::SCROLLBAR_ROOM;
                    assert!(part.x + part.width <= end, "{width}: {row:?}");
                }
            }
        }
    }

    #[test]
    fn a_program_named_like_a_sentence_is_not_quoted_in_one() {
        let consequence = |name: &str| {
            let mut ev = event();
            ev.process.as_mut().unwrap().exe = format!("/tmp/{name}");
            action_consequence(PromptAction::AllowProgram, &ev)
        };
        assert_eq!(consequence("curl"), "Always allow curl to connect");
        for name in ["curl once and store no rule.", &"x".repeat(200)] {
            assert_eq!(consequence(name), "Always allow this program to connect");
        }
    }

    /// The owner of the domain chooses the length of the name, which crushed
    /// the warning about it and pushed it out of the card.
    #[test]
    fn a_long_value_leaves_its_note_and_copy_button_whole() {
        let parts = |row: DetailRow, width: f32| {
            let node = crate::views::lay_out(detail_row(row), width);
            let value = iced::advanced::Layout::new(&node).child(1);
            value
                .children()
                .map(|part| part.bounds())
                .collect::<Vec<_>>()
        };
        let host = format!("www.kernel.org.{}evil.example", "cdn-edge.".repeat(12));
        let ip = "2001:db8:1111:2222:3333:4444:5555:6666";
        let row = remote_row(&host, false, ip, 443);
        assert!(row.value.ends_with(&format!("evil.example ({ip}):443")));
        assert_eq!(row.copy.as_ref(), Some(&host));
        let alone = parts(remote_row("a.example", false, "192.0.2.1", 443), 660.0);
        for width in [420.0, 660.0] {
            let long = parts(row.clone(), width);
            assert_eq!(long.len(), 3, "value, note, Copy");
            assert_eq!(long[1].size(), alone[1].size(), "the note is not wrapped");
            assert!(long.iter().all(|part| part.x + part.width <= width));
        }
    }

    #[test]
    fn a_file_that_cannot_be_identified_is_explained_once() {
        let rows = |cannot_allow_program| {
            labels(&proto::PromptEvent {
                binds_to_hash: true,
                cannot_allow_program,
                ..alone()
            })
        };
        assert!(rows(false).contains(&"File"));
        assert!(!rows(true).contains(&"File"));
        let ev = proto::PromptEvent {
            cannot_allow_program: true,
            ..alone()
        };
        assert!(missing_answer(&ev, true)
            .unwrap()
            .contains("could not be identified"));
        assert_eq!(missing_answer(&alone(), true), None);
    }

    /// Lays `card` out for real, at `width`, and returns the top and height
    /// of the card and of each of its parts.
    fn laid_out(card: &PromptCard, width: f32) -> Vec<(f32, f32)> {
        laid_out_with(card, &Icons::default(), width)
    }

    fn laid_out_with(card: &PromptCard, icons: &Icons, width: f32) -> Vec<(f32, f32)> {
        let status = grouping_status();
        let element = prompt_card(card, &[], Some(&status), icons, 0, true);
        let node = crate::views::lay_out(element, width);
        let card = iced::advanced::Layout::new(&node);
        let parts = card.child(0);
        let actions = parts.children().last().expect("the buttons");
        [card]
            .into_iter()
            .chain(parts.children())
            .chain(actions.children())
            .map(|part| (part.bounds().y, part.bounds().height))
            .collect()
    }

    /// A counter that changes must not slide Block under a cursor that is
    /// about to click Allow, on this card or on the one below.
    #[test]
    fn a_card_keeps_its_height_whatever_joins() {
        for width in [420.0, 760.0] {
            for (details_open, cannot_allow_program) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let layout = |event| {
                    let mut card = PromptCard::new(event, 0);
                    card.details_open = details_open;
                    card.event.cannot_allow_program = cannot_allow_program;
                    laid_out(&card, width)
                };
                let before = layout(alone());
                let parts = 5 + usize::from(cannot_allow_program);
                assert_eq!(
                    before.len(),
                    1 + parts + 4,
                    "a card, its parts, its buttons"
                );
                assert!(before.last().unwrap().1 > 10.0, "a button has a height");
                assert_eq!(before, layout(crowded()), "{width}, open: {details_open}");
            }
        }
    }

    /// Whether the Program row of the card draws an application's icon.
    fn draws_icon(card: &PromptCard, icons: &Icons) -> bool {
        let status = grouping_status();
        let node =
            crate::views::lay_out(prompt_card(card, &[], Some(&status), icons, 0, true), 760.0);
        let parts = iced::advanced::Layout::new(&node).child(0);
        let place = parts.child(2).child(0).child(1).child(0);
        // An icon fills its place, the symbol does not.
        place.child(0).bounds().width == place.bounds().width
    }

    #[test]
    fn an_icon_moves_nothing_and_belongs_to_a_vouched_path_only() {
        let icons = crate::icons::with("/usr/bin/curl");
        let mut card = PromptCard::new(alone(), 0);
        assert!(draws_icon(&card, &icons));
        assert!(!draws_icon(&card, &Icons::default()));
        for width in [420.0, 760.0] {
            assert_eq!(laid_out(&card, width), laid_out_with(&card, &icons, width));
        }
        // The same path from a container, or in a place a user can write to.
        card.event.binds_to_hash = true;
        assert!(!draws_icon(&card, &icons));
        // An old daemon.
        card.event = event();
        assert!(!draws_icon(&card, &icons));
        // Nobody knows who asks.
        card.event = proto::PromptEvent {
            process: None,
            ..alone()
        };
        assert!(!draws_icon(&card, &icons));
    }

    /// The largest text makes the label and the icon 1.68 times wider. In a
    /// window of 760 px that leaves the row the room of 137 px at the size
    /// the tests draw.
    #[test]
    fn a_name_with_no_room_beside_the_icon_goes_below_it() {
        let name = |width| {
            let row = program_row(plain("Program", "firefox".into()), None);
            let node = crate::views::lay_out(row, width);
            let row = iced::advanced::Layout::new(&node);
            let [place, name] = [0, 1].map(|n| row.child(1).child(n).bounds());
            assert!(name.width > 0.0 && name.height > 0.0, "{width}: {name:?}");
            assert!(name.x + name.width <= width + 0.5, "{width}: {name:?}");
            (name.y >= place.y + place.height, name.x > place.x)
        };
        assert_eq!(name(137.0), (true, false), "below");
        assert_eq!(name(420.0), (false, true), "beside");
    }

    #[test]
    fn a_card_that_just_moved_takes_no_click_on_any_of_its_choices() {
        for status in [grouping_status(), proto::StatusResponse::default()] {
            let clicks = |now_ms| {
                let card = PromptCard::new(alone(), 0);
                let card = prompt_card(&card, &[], Some(&status), &Icons::default(), now_ms, true);
                crate::views::clicks(card, 760.0)
            };
            let answers = |clicks: &[Message]| {
                let verdict = |m: &Message| matches!(m, Message::SubmitVerdict { .. });
                let customize = |m: &Message| matches!(m, Message::CustomizePromptRule(_));
                (
                    clicks.iter().any(verdict),
                    clicks.iter().any(customize),
                    clicks.len(),
                )
            };
            let (verdict, customize, others) = answers(&clicks(0));
            assert!(!verdict && !customize);
            assert!(others > 0, "Copy needs no wait");
            let (verdict, customize, _) = answers(&clicks(i64::MAX));
            assert!(verdict && customize);
        }
    }

    #[test]
    fn each_action_maps_to_its_documented_verdict() {
        let ev = event();
        let v = verdict_for(PromptAction::AllowProgram, &ev).unwrap();
        assert_eq!(v.action, proto::Action::Allow);
        assert_eq!(v.duration, proto::Duration::Always);
        assert_eq!(v.scope.unwrap().exe_path, "/usr/bin/curl");

        let v = verdict_for(PromptAction::BlockProgram, &ev).unwrap();
        assert_eq!(v.action, proto::Action::Deny);
        assert_eq!(v.duration, proto::Duration::Always);
        assert_eq!(v.scope.unwrap().exe_path, "/usr/bin/curl");

        let v = verdict_for(PromptAction::BlockOnce, &ev).unwrap();
        assert_eq!(v.action, proto::Action::Deny);
        assert_eq!(v.duration, proto::Duration::Once);

        let v = verdict_for(PromptAction::AllowOnce, &ev).unwrap();
        assert_eq!(v.action, proto::Action::Allow);
        assert_eq!(v.duration, proto::Duration::Once);
    }

    #[test]
    fn once_never_carries_a_scope() {
        // The daemon rejects a persisted Once verdict with invalid_argument,
        // which the user would experience as the prompt not working.
        for choice in ALL {
            for ev in [event(), proto::PromptEvent::default()] {
                let Some(v) = verdict_for(choice, &ev) else {
                    continue;
                };
                if v.duration == proto::Duration::Once {
                    assert!(v.scope.is_none(), "{choice:?} persisted a Once verdict");
                }
            }
        }
    }

    #[test]
    fn a_program_scope_is_never_empty_and_never_a_wildcard() {
        // An empty exe_path is not a narrow rule, it is a rule that matches
        // every program on the machine.
        let no_exe = proto::PromptEvent {
            process: Some(proto::ProcessInfo {
                exe: String::new(),
                ..process()
            }),
            ..event()
        };
        for ev in [no_exe, proto::PromptEvent::default()] {
            assert!(verdict_for(PromptAction::AllowProgram, &ev).is_none());
            assert!(verdict_for(PromptAction::BlockProgram, &ev).is_none());
            // The one-off answers stay available - they need no scope.
            assert!(verdict_for(PromptAction::BlockOnce, &ev).is_some());
            assert!(verdict_for(PromptAction::AllowOnce, &ev).is_some());
        }
    }

    #[test]
    fn a_program_scope_constrains_nothing_but_the_program() {
        let scope = verdict_for(PromptAction::AllowProgram, &event())
            .unwrap()
            .scope
            .unwrap();
        assert_eq!(scope.exe_path, "/usr/bin/curl");
        assert!(!scope.has_uid);
        assert!(!scope.has_dst_port);
        assert!(!scope.has_protocol);
        assert!(scope.dst_host.is_empty());
        assert!(scope.dst_net.is_empty());
        assert!(scope.exe_sha256.is_empty());
    }

    #[test]
    fn every_action_is_worded_as_a_decision_plus_a_consequence() {
        for choice in ALL {
            assert!(!action_title(choice).is_empty());
            let c = action_consequence(choice, &event());
            assert!(!c.is_empty(), "{choice:?}");
            assert!(c != action_title(choice), "{choice:?} repeats itself");
        }
        assert_eq!(
            action_consequence(PromptAction::BlockProgram, &event()),
            "Always block curl from connecting"
        );
    }
}
