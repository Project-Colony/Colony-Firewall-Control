//! Pure tray state: what the last status poll saw and how that maps onto
//! the menu. Everything in this module is I/O-free so it can be unit
//! tested without a daemon, a D-Bus session, or a clock.

use cfc_client::incoming::{blocked_programs, filters, is_by_port, is_inbound};
use cfc_client::{convert, proto, ClientError};
use proto::InboundState;
use std::collections::HashMap;
use tokio::sync::watch;

use crate::answers::Bubble;
use crate::i18n::{t, t_fmt};

/// At most one desktop notification per this many milliseconds, however
/// fast prompts arrive. Only used by the generic (non-actionable)
/// fallback path; actionable notifications are one-per-prompt by design.
pub const NOTIFY_MIN_INTERVAL_MS: i64 = 30_000;

/// At most this many actionable prompt notifications on screen at once;
/// prompts beyond the cap fold into one collapsed overflow notification.
pub const MAX_ACTIONABLE_NOTIFICATIONS: usize = 3;

/// At most this many prompts wait for one of those places. The daemon holds
/// no more open prompts than this for one user, so only a tray run by root,
/// which sees everybody's, can meet it.
pub const MAX_WAITING_PROMPTS: usize = 128;

/// How long after a prompt's deadline its bubble keeps its actionable slot,
/// so a click made just before the deadline still reaches the daemon.
pub const SLOT_GRACE_MS: i64 = 2_000;

/// Floor for a prompt notification's expire timeout. A deadline that is
/// already past still gets a brief, visible bubble rather than a 0ms
/// ("never expire") or negative ("server default") timeout.
pub const MIN_PROMPT_TIMEOUT_MS: i32 = 1_000;

/// Notification action keys. `default` is the freedesktop key invoked by
/// clicking the notification body itself.
pub const KEY_DEFAULT: &str = "default";
pub const KEY_ALLOW_ONCE: &str = "allow-once";
pub const KEY_ALLOW: &str = "allow";
/// The two ways to let other machines reach a program.
pub const KEY_ALLOW_LOCAL: &str = "allow-local";
pub const KEY_ALLOW_ANYWHERE: &str = "allow-anywhere";
pub const KEY_DENY: &str = "deny";
pub const KEY_BLOCK: &str = "block";
pub const KEY_NOT_NOW: &str = "not-now";
/// Not a server key: [`crate::answers`] reports a closed bubble, or a wait
/// that ended with no answer, as this key.
pub const KEY_CLOSED: &str = "__closed";

/// The pause durations offered by the submenu, as (label key, seconds). `0`
/// means "the daemon's configured default" ([pause] default_secs), matching
/// the SetPaused contract.
pub const PAUSE_CHOICES: [(&str, u32); 4] = [
    ("pause_5_min", 300),
    ("pause_30_min", 1800),
    ("pause_1_h", 3600),
    ("pause_default", 0),
];

/// What the last GetStatus poll saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonView {
    /// Before the first poll has completed.
    Connecting,
    /// The poll failed; `hint` is one short actionable line derived from
    /// the [`ClientError`].
    Unreachable { hint: String },
    Reachable {
        enforcing: bool,
        paused: bool,
        resume_at_unix_ms: i64,
        prompts_pending: u64,
        /// Programs refused without a rule, on their way out and by other
        /// machines; 0 from a daemon without the list.
        blocked_programs: u64,
        /// How long "Not now" keeps a program quiet; 0 when it does not.
        quiet_seconds: u32,
        /// A program without a rule is refused while nobody can be asked.
        refuses_unasked: bool,
        /// What happens to incoming connections; `None` from a daemon that
        /// does not say.
        inbound: Option<proto::InboundStatus>,
    },
}

impl From<proto::StatusResponse> for DaemonView {
    fn from(s: proto::StatusResponse) -> Self {
        let blocked_programs = blocked_programs(&s);
        DaemonView::Reachable {
            enforcing: s.enforcing,
            paused: s.paused,
            resume_at_unix_ms: s.resume_at_unix_ms,
            prompts_pending: s.prompts_pending,
            blocked_programs,
            quiet_seconds: s.quiet_seconds,
            refuses_unasked: s.no_ui_action() != proto::Action::Allow,
            inbound: s.inbound,
        }
    }
}

/// Which pause control the menu shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseControl {
    /// The "Pause" submenu with duration choices.
    Offer,
    /// A single "Resume now" item (shown while paused).
    ResumeNow,
}

/// A pure description of the menu, mapped 1:1 onto ksni items by the
/// tray. Testable without any D-Bus types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuModel {
    /// First line, always present, never clickable.
    pub status_line: String,
    /// "N prompt(s) waiting" entry; clicking opens the GUI. `None` when
    /// nothing is pending or the daemon is unreachable.
    pub prompts_line: Option<String>,
    /// "N program(s) blocked without a rule"; clicking opens the GUI, which
    /// lists them. `None` when there is none.
    pub blocked_line: Option<String>,
    /// What is wrong with incoming connections; clicking one opens the GUI on
    /// the tab about them. There is no switch here: any program of the user
    /// can click a tray menu over D-Bus.
    pub incoming_lines: Vec<String>,
    /// Pause / resume controls. `None` while the daemon is unreachable
    /// (there is nothing to pause).
    pub pause: Option<PauseControl>,
}

/// One short line the user can act on, derived from the client error.
/// The full [`ClientError`] messages are the authority; these are their
/// one-menu-line abbreviations.
pub fn unreachable_hint(err: &ClientError) -> String {
    t(match err {
        ClientError::SocketMissing { .. } => "hint_socket_missing",
        ClientError::PermissionDenied { .. } => "hint_permission_denied",
        ClientError::StaleSocket { .. } => "hint_stale_socket",
        ClientError::Connect { .. } => "hint_connect_failed",
        ClientError::Denied(_) => "hint_read_only",
        ClientError::Rpc(_) | ClientError::StreamClosed => "hint_rpc_error",
    })
    .into()
}

/// Notification body for a pause or resume the daemon did not carry out.
/// A denial is the daemon's own reason (a dismissed password dialog, no
/// polkit agent, a tray that must be restarted), which already says what to
/// do; anything else is a plain failure.
pub fn pause_failed_body(paused: bool, err: &ClientError) -> String {
    match (paused, err) {
        (true, ClientError::Denied(reason)) => t_fmt("pause_denied", &[("reason", reason)]),
        (false, ClientError::Denied(reason)) => t_fmt("resume_denied", &[("reason", reason)]),
        (true, other) => t_fmt("pause_failed", &[("error", &other.to_string())]),
        (false, other) => t_fmt("resume_failed", &[("error", &other.to_string())]),
    }
}

/// Notification body for a prompt answer that failed. A refusal is the
/// daemon's own reason, which already says what to do, e.g. restart the tray
/// after an upgrade. After any other failure the tray cannot tell whether the
/// answer was applied.
pub fn verdict_failed_body(err: &ClientError) -> String {
    if let Some(reason) = err.refused_because() {
        return t_fmt("verdict_refused", &[("reason", &reason)]);
    }
    match err {
        ClientError::Denied(reason) => t_fmt("verdict_refused", &[("reason", reason)]),
        other => t_fmt("verdict_failed", &[("error", &other.to_string())]),
    }
}

/// Shown once when this tray's binary was replaced on disk while it ran.
pub fn replaced_body() -> String {
    t("replaced_on_disk").into()
}

/// What to say when the tray that `asks` about prompts is quit. People quit it
/// to put the app away, and then wonder why programs have no network.
pub fn quit_body(view: &DaemonView, asks: bool) -> Option<&'static str> {
    let is_filtering = matches!(
        view,
        DaemonView::Reachable {
            enforcing: true,
            refuses_unasked: true,
            ..
        }
    );
    (asks && is_filtering).then(|| t("quit_body"))
}

/// Whether `/proc/self/exe` (as read) names a file that was replaced or
/// removed since this process started, which an upgrade does.
pub fn replaced_on_disk(exe: &std::path::Path) -> bool {
    exe.as_os_str().as_encoded_bytes().ends_with(b" (deleted)")
}

/// "2h 05m" / "5m 00s" / "42s". Negative input clamps to "0s".
pub fn format_countdown(secs: i64) -> String {
    let s = secs.max(0);
    let (h, m, sec) = (s / 3600, (s % 3600) / 60, s % 60);
    if h > 0 {
        format!("{h}h {m:02}m")
    } else if m > 0 {
        format!("{m}m {sec:02}s")
    } else {
        format!("{sec}s")
    }
}

/// The one-line status shown at the top of the menu.
///
/// Precedence: unreachable > NOT enforcing > paused > enforcing. "NOT
/// enforcing" outranks "Paused" because a daemon outside the packet path
/// is the more severe condition, and the paused state stays visible
/// through the "Resume now" item either way.
pub fn status_line(view: &DaemonView, now_unix_ms: i64) -> String {
    match view {
        DaemonView::Connecting => t("status_connecting").into(),
        DaemonView::Unreachable { hint } => t_fmt("status_unreachable", &[("hint", hint)]),
        DaemonView::Reachable {
            enforcing: false, ..
        } => t("status_not_enforcing").into(),
        DaemonView::Reachable {
            paused: true,
            resume_at_unix_ms,
            ..
        } => {
            let remaining_ms = resume_at_unix_ms.saturating_sub(now_unix_ms);
            if *resume_at_unix_ms <= 0 || remaining_ms <= 0 {
                t("status_paused").into()
            } else {
                // Round up so a fresh 5-minute pause reads "5m 00s", not
                // "4m 59s".
                let secs = (remaining_ms + 999) / 1000;
                t_fmt("status_paused_for", &[("time", &format_countdown(secs))])
            }
        }
        DaemonView::Reachable { .. } => t("status_enforcing").into(),
    }
}

/// The "N prompt(s) waiting" line, when anything is pending.
pub fn prompts_line(view: &DaemonView) -> Option<String> {
    match view {
        DaemonView::Reachable {
            prompts_pending: n @ 1..,
            ..
        } => {
            let key = if *n == 1 {
                "status_prompt_waiting"
            } else {
                "status_prompts_waiting"
            };
            Some(t_fmt(key, &[("count", &n.to_string())]))
        }
        _ => None,
    }
}

/// The "N program(s) blocked without a rule" line, when there is any.
pub fn blocked_line(view: &DaemonView) -> Option<String> {
    match view {
        DaemonView::Reachable {
            blocked_programs: n @ 1..,
            ..
        } => {
            let key = if *n == 1 {
                "status_program_blocked"
            } else {
                "status_programs_blocked"
            };
            Some(t_fmt(key, &[("count", &n.to_string())]))
        }
        _ => None,
    }
}

/// What is wrong with incoming connections, a line each. A daemon that does
/// not say, or could not read the kernel, is no reason for a line: the tab
/// says "Unknown".
pub fn incoming_lines(view: &DaemonView) -> Vec<String> {
    let DaemonView::Reachable {
        inbound: Some(inbound),
        ..
    } = view
    else {
        return Vec::new();
    };
    let state = match inbound.state() {
        InboundState::Off if inbound.on_at_boot => Some("status_in_not_filtered"),
        // The installation left it off, and nothing else in sight says so.
        InboundState::Off if inbound.off_reason() != proto::InboundOffReason::None => {
            Some("status_in_left_off")
        }
        InboundState::DropsAll => Some("status_in_drops_all"),
        _ => None,
    };
    let left_off = state == Some("status_in_left_off");
    let unknown_port = inbound.off_reason() == proto::InboundOffReason::SshPortUnknown;
    let what_to_do = (left_off && unknown_port).then_some("status_in_ssh_unknown");
    let filters = filters(inbound);
    let closed = inbound.ssh_ports_without_rule.iter().filter(|_| filters);
    let closed = closed.map(|port| t_fmt("status_in_sshd_no_rule", &[("port", &port.to_string())]));
    state
        .into_iter()
        .chain(what_to_do)
        .map(|key| t(key).to_string())
        .chain(closed)
        .collect()
}

/// Tooltip body: the status line, plus the pending-prompt count when
/// anything is waiting.
pub fn tooltip_description(view: &DaemonView, now_unix_ms: i64) -> String {
    let base = status_line(view, now_unix_ms);
    match prompts_line(view) {
        Some(line) => format!("{base} - {line}"),
        None => base,
    }
}

/// Maps the daemon view onto the menu.
pub fn menu_model(view: &DaemonView, now_unix_ms: i64) -> MenuModel {
    let pause = match view {
        DaemonView::Reachable { paused: true, .. } => Some(PauseControl::ResumeNow),
        DaemonView::Reachable { .. } => Some(PauseControl::Offer),
        DaemonView::Connecting | DaemonView::Unreachable { .. } => None,
    };
    MenuModel {
        status_line: status_line(view, now_unix_ms),
        prompts_line: prompts_line(view),
        blocked_line: blocked_line(view),
        incoming_lines: incoming_lines(view),
        pause,
    }
}

/// Decides when a "prompts waiting" desktop notification fires: only when
/// the pending count *increased* since the previous reachable poll, and
/// at most once per [`NOTIFY_MIN_INTERVAL_MS`].
#[derive(Debug, Default)]
pub struct NotifyGate {
    last_count: u64,
    last_notified_at_ms: Option<i64>,
}

impl NotifyGate {
    /// Feed one reachable poll. Returns `true` when a notification should
    /// be shown now.
    pub fn on_poll(&mut self, prompts_pending: u64, now_unix_ms: i64) -> bool {
        let increased = prompts_pending > self.last_count;
        self.last_count = prompts_pending;
        if !increased {
            return false;
        }
        if let Some(t) = self.last_notified_at_ms {
            if now_unix_ms.saturating_sub(t) < NOTIFY_MIN_INTERVAL_MS {
                return false;
            }
        }
        self.last_notified_at_ms = Some(now_unix_ms);
        true
    }
}

/// Whether the notification server can do per-prompt actionable
/// notifications at all, from `org.freedesktop.Notifications.GetCapabilities`;
/// without "actions" the tray keeps the generic [`NotifyGate`]-driven count
/// notification.
pub fn actions_supported(capabilities: &[String]) -> bool {
    capabilities.iter().any(|c| c == "actions")
}

/// What the tray knows about the notification server's buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notifications {
    /// No server has answered GetCapabilities yet; the tray asks again.
    Unknown,
    /// The server has no "actions": the generic count notification.
    Generic,
    /// Per-prompt bubbles with buttons.
    Actionable,
}

impl Notifications {
    /// Takes one probe result, `None` when no server answered. The first
    /// answer settles it for the run. Returns true when the tray should
    /// subscribe to prompts now.
    pub fn learn(&mut self, probe: Option<bool>) -> bool {
        if *self != Self::Unknown {
            return false;
        }
        *self = match probe {
            None => Self::Unknown,
            Some(false) => Self::Generic,
            Some(true) => Self::Actionable,
        };
        *self == Self::Actionable
    }
}

/// A pure description of one actionable prompt notification, mapped 1:1
/// onto an [`crate::answers::Bubble`] by the tray.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptNotification {
    /// "<process> wants to connect" - the whole headline, so the bold
    /// first line of the bubble reads as a sentence on its own.
    pub summary: String,
    /// The destination on the first line and the full exe path on the
    /// second, so the path never runs into the prose. Already escaped with
    /// [`body_markup`].
    pub body: String,
    /// Remaining time until the prompt's deadline, clamped to at least
    /// [`MIN_PROMPT_TIMEOUT_MS`] and at most `i32::MAX`, the type of the
    /// spec's `expire_timeout`. When it expires unanswered the daemon
    /// applies its timeout_action; the tray does nothing.
    pub timeout_ms: i32,
    /// `(key, label)` pairs, in button order. See [`prompt_actions`].
    pub actions: Vec<(&'static str, &'static str)>,
}

/// What a prompt asks about, and so what can be answered.
struct Answerable {
    /// The daemon asks one question per program. Before 0.11 it asked per
    /// destination and sent none of the grouping fields.
    grouped: bool,
    /// A standing Allow for the program can be stored.
    allow: bool,
    /// A standing Deny for the program can be stored.
    block: bool,
}

impl Answerable {
    /// The daemon says what it can store. The executable is judged here too
    /// (see [`cfc_client::convert::exe_is_rule_scopable`]), for a daemon that
    /// does not say. The case that bit: an unidentified process is shown as a
    /// name, so the bubble happily offered "always allow", and the resulting
    /// rule matched every flow that could not be attributed rather than one
    /// program.
    fn of(ev: &proto::PromptEvent) -> Self {
        let exe = ev.process.as_ref().map_or("", |p| p.exe.as_str());
        let block = cfc_client::convert::exe_is_rule_scopable(exe) && !ev.cannot_block_program;
        Self {
            grouped: ev.waiting_connections > 0,
            allow: block && !ev.cannot_allow_program,
            block,
        }
    }
}

/// The buttons of a bubble about an incoming connection. Block comes before
/// "Not now", and that before "Details": a desktop that draws only three keeps
/// the first ones. None of them allows a single connection, and "Details", the
/// click on the bubble itself, only opens the app.
fn incoming_actions() -> Vec<(&'static str, &'static str)> {
    vec![
        (KEY_ALLOW_LOCAL, t("action_allow_local")),
        (KEY_ALLOW_ANYWHERE, t("action_allow_anywhere")),
        (KEY_BLOCK, t("action_block_program")),
        (KEY_NOT_NOW, t("action_not_now")),
        (KEY_DEFAULT, t("action_details")),
    ]
}

/// The buttons of a prompt bubble.
///
/// Verdicts first and short: these are what the user came for, and long
/// labels wrap the button row onto a second line. "Details" is the
/// freedesktop `default` action, so clicking the bubble body opens the GUI
/// too.
fn prompt_actions(can: &Answerable) -> Vec<(&'static str, &'static str)> {
    let mut actions = Vec::new();
    if can.grouped {
        actions.push(if can.allow {
            (KEY_ALLOW, t("action_allow_program"))
        } else {
            (KEY_ALLOW_ONCE, t("action_allow_once"))
        });
        if can.block {
            actions.push((KEY_BLOCK, t("action_block_program")));
        }
        actions.push((KEY_NOT_NOW, t("action_not_now")));
    } else {
        actions.push((KEY_ALLOW_ONCE, t("action_allow_once")));
        if can.allow {
            actions.push((KEY_ALLOW, t("action_allow_always")));
        }
        actions.push((KEY_DENY, t("action_deny")));
        if can.block {
            actions.push((KEY_BLOCK, t("action_block")));
        }
    }
    actions.push((KEY_DEFAULT, t("action_details")));
    actions
}

/// Maps one PromptEvent onto the notification shown for it. `quiet_seconds`
/// is what the daemon's status says "Not now" lasts.
pub fn prompt_notification(
    ev: &proto::PromptEvent,
    now_unix_ms: i64,
    quiet_seconds: u32,
) -> PromptNotification {
    let remaining = ev.deadline_unix_ms.saturating_sub(now_unix_ms);
    let timeout_ms = remaining.clamp(i64::from(MIN_PROMPT_TIMEOUT_MS), i64::from(i32::MAX)) as i32;
    if is_inbound(ev) {
        let (summary, body) = incoming_text(ev, quiet_seconds);
        return PromptNotification {
            summary,
            body: body_markup(&body),
            timeout_ms,
            actions: incoming_actions(),
        };
    }
    let can = Answerable::of(ev);
    let exe = ev.process.as_ref().map_or("", |p| p.exe.as_str());
    let name = match ev.process.as_ref() {
        Some(p) => cfc_client::convert::process_display(p),
        None => t("notify_unknown_process").to_string(),
    };
    let summary = t_fmt("notify_wants_to_connect", &[("name", &summary_safe(&name))]);
    let target = match ev.connection.as_ref() {
        Some(c) => {
            let ip = if c.dst_ip.is_empty() {
                t("notify_unknown_address")
            } else {
                &c.dst_ip
            };
            let destination = if c.dst_host.is_empty() {
                ip.to_string()
            } else {
                format!(
                    "{} ({ip}; {})",
                    cfc_client::convert::display_safe(&c.dst_host),
                    t(if c.dst_host_verified {
                        "notify_verified_hostname"
                    } else {
                        "notify_unverified_hostname"
                    })
                )
            };
            format!(
                "{destination}:{} ({})",
                c.dst_port,
                cfc_client::convert::protocol_label(c.protocol)
            )
        }
        None => t("notify_unknown_destination").to_string(),
    };
    let mut body = target;
    if !exe.is_empty() {
        body.push('\n');
        body.push_str(&cfc_client::convert::display_safe(exe));
    }
    // There from the first connection on, so that an update changes a number
    // and does not move the buttons down under the pointer.
    if can.grouped {
        body.push('\n');
        body.push_str(&waiting_line(ev));
    }
    let covers = match (can.grouped, can.allow, can.block) {
        (false, true, _) => Some("notify_allow_covers_all"),
        (true, true, _) => Some("notify_rule_covers_all"),
        (true, false, true) => Some("notify_block_covers_all"),
        _ => None,
    };
    if let Some(key) = covers {
        body.push('\n');
        body.push_str(t(key));
    }
    // Said before the buttons, because it changes what Allow means: the
    // daemon judged this path rewritable by a non-root user, so an Allow
    // will bind to the binary's current hash - a replaced file prompts
    // again instead of inheriting the access.
    if ev.binds_to_hash {
        body.push('\n');
        body.push_str(t(
            if ev.process.as_ref().is_some_and(|p| !p.sha256.is_empty()) {
                "notify_pin_to_binary"
            } else {
                "notify_no_hash"
            },
        ));
    }
    // Why a flow a rule may cover is asked about at all.
    if !ev.undecided_rule_id.is_empty() {
        body.push('\n');
        body.push_str(t(if can.grouped {
            "notify_undecided_program"
        } else {
            "notify_undecided"
        }));
    }
    // The program goes silent for this long, so it is said before the click.
    if can.grouped && quiet_seconds > 0 {
        // An unidentified program is quiet towards this destination only.
        let key = if ev.cannot_block_program {
            "notify_not_now_destination"
        } else {
            "notify_not_now"
        };
        body.push('\n');
        body.push_str(&t_fmt(key, &[("time", &format_quiet(quiet_seconds))]));
    }
    PromptNotification {
        summary,
        body: body_markup(&body),
        timeout_ms,
        actions: prompt_actions(&can),
    }
}

/// How many connections wait for the answer.
fn waiting_line(ev: &proto::PromptEvent) -> String {
    let count = ev.waiting_connections.to_string();
    match ev.process_count {
        0 | 1 => t_fmt("notify_waiting", &[("count", &count)]),
        n => t_fmt(
            "notify_waiting_processes",
            &[("count", &count), ("processes", &n.to_string())],
        ),
    }
}

/// Headline and text about an incoming connection: who connects and to which
/// port, then what each answer would do. Only the number of connections that
/// wait can change while the bubble is up.
fn incoming_text(ev: &proto::PromptEvent, quiet_seconds: u32) -> (String, String) {
    let process = ev.process.as_ref();
    let named = process.filter(|p| convert::exe_is_rule_scopable(&p.exe));
    let name = named.map_or_else(
        || t("notify_unknown_process").to_string(),
        convert::process_display,
    );
    let summary = t_fmt("notify_receives", &[("name", &summary_safe(&name))]);

    let c = ev.connection.clone().unwrap_or_default();
    let address = if c.src_ip.is_empty() {
        t("notify_unknown_address").to_string()
    } else {
        convert::display_safe(&c.src_ip)
    };
    let from = match (c.peer_is_guest, c.peer_is_local) {
        (true, _) => "notify_from_guest",
        (false, true) => "notify_from_local",
        (false, false) => "notify_from_outside",
    };
    let port = c.dst_port.to_string();
    let vars = [
        ("address", address.as_str()),
        ("port", &port),
        ("protocol", convert::protocol_label(c.protocol)),
    ];
    let mut lines = vec![t_fmt(from, &vars)];
    lines.extend(named.map(|p| convert::display_safe(&p.exe)));
    lines.push(waiting_line(ev));
    lines.push(t_fmt(
        match (is_by_port(ev, true), is_by_port(ev, false)) {
            (_, true) => "notify_in_by_port",
            (true, false) => "notify_in_allow_by_port",
            (false, false) => "notify_in_rule",
        },
        &vars,
    ));
    // Whether the first button lets this peer in, where that is not what
    // "Wi-Fi or cable" says already.
    lines.extend(match (c.peer_is_local, c.peer_is_guest) {
        (false, _) => Some(t("notify_in_outside").to_string()),
        (true, true) => Some(t("notify_in_guest").to_string()),
        (true, false) => None,
    });
    if ev.binds_to_hash && !is_by_port(ev, true) {
        lines.push(t("notify_pin_to_binary").to_string());
    }
    if !ev.undecided_rule_id.is_empty() {
        lines.push(t("notify_undecided_program").to_string());
    }
    // The daemon keeps it quiet for a minute even with quiet periods switched
    // off, and until it restarts in any case.
    let time = format_quiet(quiet_seconds.max(60));
    lines.push(t_fmt("notify_not_now_in", &[("time", &time)]));
    (summary, lines.join("\n"))
}

/// "10 min", or [`format_countdown`]'s form when it is not whole minutes.
fn format_quiet(secs: u32) -> String {
    if secs.is_multiple_of(60) {
        format!("{} min", secs / 60)
    } else {
        format_countdown(secs.into())
    }
}

/// What a notification button click means.
///
/// Allow once and Deny answer the current connection. The explicit
/// permanent choices create an executable-scoped rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptChoice {
    AllowOnce,
    /// "Allow": this program may use the network, from now on. Persists a
    /// rule scoped to the exe, mirroring [`Self::BlockAlways`].
    AllowAlways,
    /// Other machines of the local network may reach this program, from now
    /// on.
    AllowLocal,
    /// Any address may, the internet included.
    AllowAnywhere,
    /// "Deny": refuse this one connection. Ask again next time.
    DenyOnce,
    /// "Block app": deny and persist a rule for this exe.
    BlockAlways,
    /// "Not now": refuse everything the prompt holds, then the program for
    /// the daemon's quiet period, without a rule. Only offered by a daemon
    /// that knows it.
    NotNow,
}

/// Maps a notification action key to a verdict choice. [`KEY_DEFAULT`]
/// (open the GUI) and [`KEY_CLOSED`] (dismissed/expired) are not verdicts
/// and map to `None`.
pub fn choice_from_key(key: &str) -> Option<PromptChoice> {
    match key {
        KEY_ALLOW => Some(PromptChoice::AllowAlways),
        KEY_ALLOW_ONCE => Some(PromptChoice::AllowOnce),
        KEY_ALLOW_LOCAL => Some(PromptChoice::AllowLocal),
        KEY_ALLOW_ANYWHERE => Some(PromptChoice::AllowAnywhere),
        KEY_DENY => Some(PromptChoice::DenyOnce),
        KEY_BLOCK => Some(PromptChoice::BlockAlways),
        KEY_NOT_NOW => Some(PromptChoice::NotNow),
        _ => None,
    }
}

/// What the tray does about the end of a prompt bubble.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reaction {
    /// Dismissed, expired, or answered too late to matter: the daemon's
    /// timeout_action covers the prompt.
    Ignore,
    /// Open the app, where the prompt still waits.
    OpenApp,
    Submit(PromptChoice),
}

/// Decides what `key` on a prompt bubble does. `held` is [`take_slot`]'s
/// answer.
///
/// Only a click the server sent to the tray alone (`addressed`) may allow
/// anything or save a rule. A broadcast one may come from another program's
/// relabelled copy of the bubble, so it opens the app, where the buttons are
/// the firewall's own. A plain refusal opens nothing, so it is answered
/// either way.
pub fn reaction(key: &str, addressed: bool, held: bool) -> Reaction {
    if key == KEY_DEFAULT {
        return Reaction::OpenApp;
    }
    match choice_from_key(key).filter(|_| held) {
        None => Reaction::Ignore,
        Some(choice @ (PromptChoice::DenyOnce | PromptChoice::NotNow)) => Reaction::Submit(choice),
        Some(choice) if addressed => Reaction::Submit(choice),
        Some(_) => Reaction::OpenApp,
    }
}

/// What a prompt asked about, kept until its bubble is answered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Asked {
    /// The program's path, which may be empty or a placeholder.
    pub exe: String,
    /// `Some` when another machine connects to the program.
    pub incoming: Option<Incoming>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Incoming {
    /// The port it asked for, as `8000 tcp`.
    port: String,
    peer: String,
    peer_is_local: bool,
    /// See [`is_by_port`].
    allow_by_port: bool,
    block_by_port: bool,
}

impl Asked {
    pub fn by(ev: &proto::PromptEvent) -> Self {
        let connection = ev.connection.as_ref().filter(|_| is_inbound(ev));
        Self {
            exe: ev
                .process
                .as_ref()
                .map_or_else(String::new, |p| p.exe.clone()),
            incoming: connection.map(|c| Incoming {
                port: format!("{} {}", c.dst_port, convert::protocol_label(c.protocol)),
                peer: c.src_ip.clone(),
                peer_is_local: c.peer_is_local,
                allow_by_port: is_by_port(ev, true),
                block_by_port: is_by_port(ev, false),
            }),
        }
    }

    /// What the rule of `choice` is about: the program, or a port.
    fn name(&self, choice: PromptChoice) -> String {
        let by_port = self.incoming.as_ref().filter(|incoming| match choice {
            PromptChoice::AllowLocal | PromptChoice::AllowAnywhere => incoming.allow_by_port,
            _ => incoming.block_by_port,
        });
        match by_port {
            Some(incoming) => t_fmt("notify_port", &[("port", &incoming.port)]),
            None => exe_display_name(&self.exe),
        }
    }
}

/// The whole SubmitVerdict request for a choice, or `None` for one that a
/// prompt about `asked` does not offer. A server that invokes an action it was
/// never given gets there, and must neither let another machine in nor store
/// a rule for every program.
pub fn verdict_request(
    prompt_id: &str,
    choice: PromptChoice,
    asked: &Asked,
) -> Option<proto::VerdictRequest> {
    use proto::InboundFrom::{Anywhere, LocalNetwork, Unspecified};
    let (action, duration, persist_scope, from) = if asked.incoming.is_some() {
        // The daemon writes the rule: a scope from here would say nothing of
        // the direction, and that means outgoing.
        let always = proto::Duration::Always;
        match choice {
            PromptChoice::AllowLocal => (proto::Action::Allow, always, None, LocalNetwork),
            PromptChoice::AllowAnywhere => (proto::Action::Allow, always, None, Anywhere),
            PromptChoice::BlockAlways => (proto::Action::Deny, always, None, Anywhere),
            PromptChoice::NotNow => (
                proto::Action::Deny,
                proto::Duration::Once,
                None,
                Unspecified,
            ),
            PromptChoice::AllowOnce | PromptChoice::AllowAlways | PromptChoice::DenyOnce => {
                return None
            }
        }
    } else {
        let to_let_in = matches!(
            choice,
            PromptChoice::AllowLocal | PromptChoice::AllowAnywhere
        );
        if to_let_in || rule_without_scope(choice, &asked.exe) {
            return None;
        }
        let (action, duration, scope) = verdict_for(choice, &asked.exe);
        (action, duration, scope, Unspecified)
    };
    Some(proto::VerdictRequest {
        prompt_id: prompt_id.to_string(),
        action: action as i32,
        duration: duration as i32,
        persist_scope,
        keep_quiet: choice == PromptChoice::NotNow,
        inbound_from: from as i32,
        ..Default::default()
    })
}

/// The SubmitVerdict triple for a choice.
///
/// Once verdicts must never carry a persist_scope - the daemon rejects a
/// persisted Once outright. Both `Always` choices persist, scoped to the
/// prompting exe and nothing else: the rule says *this program*, never this
/// port or this address, so allowing a browser does not also allow whatever
/// else happens to talk to the same host.
pub fn verdict_for(
    choice: PromptChoice,
    exe: &str,
) -> (proto::Action, proto::Duration, Option<proto::RuleScope>) {
    // Both persisted choices are the same rule with the verdict flipped, so
    // they are built the same way rather than written out twice.
    let for_this_exe = |action| {
        // Falls back to a one-shot verdict rather than writing a rule that
        // would be wider than the choice the user was offered.
        if !cfc_client::convert::exe_is_rule_scopable(exe) {
            return (action, proto::Duration::Once, None);
        }
        (
            action,
            proto::Duration::Always,
            Some(proto::RuleScope {
                exe_path: exe.to_string(),
                ..Default::default()
            }),
        )
    };
    match choice {
        PromptChoice::AllowAlways => for_this_exe(proto::Action::Allow),
        PromptChoice::BlockAlways => for_this_exe(proto::Action::Deny),
        // The last two say who may connect, which is not for an outgoing
        // connection.
        PromptChoice::DenyOnce
        | PromptChoice::NotNow
        | PromptChoice::AllowLocal
        | PromptChoice::AllowAnywhere => (proto::Action::Deny, proto::Duration::Once, None),
        PromptChoice::AllowOnce => (proto::Action::Allow, proto::Duration::Once, None),
    }
}

/// Whether `choice` asks for a standing rule that `exe` cannot scope (see
/// [`cfc_client::convert::exe_is_rule_scopable`]). The bubble offers no such
/// button, so only a server that invokes an action it was never given gets
/// here, and the tray then submits nothing.
pub fn rule_without_scope(choice: PromptChoice, exe: &str) -> bool {
    matches!(
        choice,
        PromptChoice::AllowAlways | PromptChoice::BlockAlways
    ) && !cfc_client::convert::exe_is_rule_scopable(exe)
}

/// Body of the brief confirmation after a choice stored its rule: what the
/// rule does, what the daemon adds to that, and which other firewalls may still
/// refuse what was let in. `None` for a choice that stores none.
///
/// Worth showing rather than succeeding silently: an Allow grants standing
/// access, and the user should be told that in the same breath - both so they
/// know they will not be asked again, and so an accidental click is something
/// they can see and undo rather than discover months later.
pub fn confirmation(
    choice: PromptChoice,
    asked: &Asked,
    note: Option<&str>,
    other_firewalls: &[String],
) -> Option<String> {
    let incoming = asked.incoming.as_ref();
    let key = match (choice, incoming) {
        (PromptChoice::AllowAlways, None) => "confirm_allow_always",
        (PromptChoice::BlockAlways, None) => "confirm_deny_always",
        (PromptChoice::AllowLocal, Some(_)) => "confirm_allow_local",
        (PromptChoice::AllowAnywhere, Some(_)) => "confirm_allow_anywhere",
        (PromptChoice::BlockAlways, Some(_)) => "confirm_deny_in",
        _ => return None,
    };
    let mut lines = vec![t_fmt(key, &[("name", &asked.name(choice))])];
    // It waited for this answer, and the answer is not about it.
    let outside = incoming.filter(|i| choice == PromptChoice::AllowLocal && !i.peer_is_local);
    lines.extend(outside.map(|i| {
        t_fmt(
            "confirm_still_refused",
            &[("address", &convert::display_safe(&i.peer))],
        )
    }));
    lines.extend(note.map(str::to_string));
    let lets_in = matches!(
        choice,
        PromptChoice::AllowLocal | PromptChoice::AllowAnywhere
    );
    let others = other_firewalls.iter().filter(|_| lets_in);
    lines.extend(others.map(|name| {
        let name = convert::display_safe(name);
        t_fmt("confirm_other_firewall", &[("name", &name)])
    }));
    Some(lines.join("\n"))
}

/// Said when the verdict applied but the standing rule did not get saved.
///
/// Deliberately not phrased as a success with a caveat: the user asked for a
/// lasting answer and did not get one, so the next connection from this program
/// will prompt again. Telling them that now is what stops it looking like the
/// firewall forgot.
///
/// An incoming connection waits for the rule. Without it nobody was let in, and
/// "the answer applied" would be wrong.
pub fn rule_not_saved(choice: PromptChoice, asked: &Asked, why: Option<&str>) -> String {
    let name = asked.name(choice);
    let lets_in = matches!(
        choice,
        PromptChoice::AllowLocal | PromptChoice::AllowAnywhere
    );
    let key = match (lets_in, why.is_some()) {
        (true, true) => "nobody_let_in_why",
        (true, false) => "nobody_let_in",
        (false, true) => "rule_not_saved_why",
        (false, false) => "rule_not_saved",
    };
    t_fmt(key, &[("name", &name), ("reason", why.unwrap_or_default())])
}

/// The basename, for a message meant to be read at a glance.
fn exe_display_name(exe: &str) -> String {
    cfc_client::convert::display_safe(
        &std::path::Path::new(exe)
            .file_name()
            .map_or_else(|| exe.to_string(), |n| n.to_string_lossy().into_owned()),
    )
}

/// Escapes a notification body for servers that parse it as markup.
///
/// The freedesktop spec lets a server that advertises `body-markup` read
/// the body as a subset of HTML, and dunst and mako parse full Pango markup:
/// a path segment like `<span alpha='1'>` hid the rest of the path right
/// above "Always allow app". The summary is plain text by the spec and gets
/// [`summary_safe`] instead.
///
/// ponytail: escaped whether or not the server advertises `body-markup`, so
/// a server without it shows `&amp;` for a literal `&`. Only names that
/// carry `&`, `<` or `>` pay that; probe the capability if it ever matters.
pub fn body_markup(body: &str) -> String {
    body.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Writes `<`, `>` and `&` in a program name as `\u{..}` escapes, the form
/// [`cfc_client::convert::display_safe`] uses.
///
/// The summary is plain text by the spec, but some shells render it as rich
/// text anyway (a Qt `Text` in its default AutoText format does), so a
/// program named `firefox<span style="font-size:0px">-x` could hide part of
/// its name there. Markup escaping would show a literal `&lt;` on every server
/// that follows the spec; this form reads the same on both.
fn summary_safe(name: &str) -> String {
    let mut safe = String::with_capacity(name.len());
    for character in name.chars() {
        if matches!(character, '<' | '>' | '&') {
            safe.extend(character.escape_unicode());
        } else {
            safe.push(character);
        }
    }
    safe
}

/// One actionable prompt bubble the tray counts against
/// [`MAX_ACTIONABLE_NOTIFICATIONS`].
#[derive(Debug)]
pub struct Slot {
    /// The prompt's [`local_deadline`].
    pub deadline_unix_ms: i64,
    /// The notification server's id for the bubble, once it is shown.
    pub server_id: Option<u32>,
    /// Which bubble holds the slot. The daemon sends a still-pending prompt
    /// again after a reconnect, and the old bubble's late answer must not
    /// free the slot of the new one.
    pub serial: u64,
    /// The prompt is over and its bubble is being closed. The place is free;
    /// the entry stays until the bubble reports its end, because a click that
    /// crossed the close is still sent: too late to allow anything, it tells
    /// the daemon that somebody is there, which ends the quiet period of an
    /// unanswered prompt.
    pub over: bool,
    /// What the bubble shows, for its task to put on screen.
    pub shown: watch::Sender<Bubble>,
}

/// Whether one more actionable bubble fits.
pub fn slot_free(active: &HashMap<String, Slot>) -> bool {
    active.values().filter(|slot| !slot.over).count() < MAX_ACTIONABLE_NOTIFICATIONS
}

/// Whether a prompt that waited for a slot may still take one.
///
/// Its deadline must leave time to show it. A daemon that does not group
/// never says that a prompt was answered in the app, where the overflow
/// bubble sends the user, so its prompts would come up again after that.
pub fn may_take_slot(ev: &proto::PromptEvent, now_unix_ms: i64) -> bool {
    let remaining = ev.deadline_unix_ms.saturating_sub(now_unix_ms);
    ev.waiting_connections > 0
        && (ev.deadline_unix_ms <= 0 || remaining >= i64::from(MIN_PROMPT_TIMEOUT_MS))
}

/// Frees `prompt_id`'s slot when bubble `serial` holds it. False when the
/// slot is gone (expired, or dropped with the prompt stream) or belongs to a
/// newer bubble of the same prompt; that answer is then not submitted.
pub fn take_slot(active: &mut HashMap<String, Slot>, prompt_id: &str, serial: u64) -> bool {
    let held = active
        .get(prompt_id)
        .is_some_and(|slot| slot.serial == serial);
    if held {
        active.remove(prompt_id);
    }
    held
}

/// The deadline after which the tray gives a prompt up by itself; 0 is never.
///
/// A daemon that groups prompts says when one is over. Its timer stops while
/// the machine sleeps and the wall clock does not: after a suspend the prompt
/// is still open, and the program's other connections still join it.
pub fn local_deadline(ev: &proto::PromptEvent) -> i64 {
    if ev.waiting_connections > 0 {
        0
    } else {
        ev.deadline_unix_ms
    }
}

/// Whether a prompt with this deadline is over, [`SLOT_GRACE_MS`] included.
/// A deadline of 0 (none attached) never passes.
pub fn past_deadline(deadline_unix_ms: i64, now_unix_ms: i64) -> bool {
    deadline_unix_ms > 0 && now_unix_ms > deadline_unix_ms.saturating_add(SLOT_GRACE_MS)
}

/// Frees the slots of prompts the daemon has already decided, and returns
/// the bubbles to close.
///
/// A slot used to be freed only by the bubble's own `ActionInvoked` or
/// `NotificationClosed`. Servers that keep expired bubbles in a message
/// list (GNOME Shell) send neither, so three expired prompts held every slot
/// and every later prompt fell into the overflow bubble, which cannot answer
/// it. Closing the bubble also ends the thread waiting on it.
pub fn reclaim_expired(active: &mut HashMap<String, Slot>, now_unix_ms: i64) -> Vec<u32> {
    let mut close = Vec::new();
    active.retain(|_, slot| {
        let expired = past_deadline(slot.deadline_unix_ms, now_unix_ms);
        if expired {
            close.extend(slot.server_id);
        }
        !expired
    });
    close
}

/// Body of the collapsed overflow notification.
pub fn overflow_body(count: u64) -> String {
    let key = if count == 1 {
        "overflow_one"
    } else {
        "overflow_many"
    };
    // A window opened now can answer them too: the daemon sends a newly
    // subscribed app the pending prompts it may answer.
    t_fmt(key, &[("count", &count.to_string())])
}

#[cfg(test)]
mod tests {

    #[test]
    fn the_not_saved_message_does_not_read_as_a_success() {
        // The failure it describes is silent otherwise: the verdict applied, so
        // the connection went through, and the user has no way to know their
        // standing answer did not stick until the next prompt appears.
        let firefox = Asked {
            exe: "/usr/bin/firefox".into(),
            ..Default::default()
        };
        let allow = PromptChoice::AllowAlways;
        let m = rule_not_saved(allow, &firefox, Some("storage: disk full"));
        assert!(m.contains("firefox"), "{m}");
        assert!(m.contains("no lasting rule"), "{m}");
        assert!(m.contains("disk full"), "the cause is worth carrying: {m}");
        assert!(
            !m.to_lowercase().contains("rule created"),
            "it must not be mistakable for the confirmation it replaces: {m}"
        );

        // And it stands on its own when the daemon gave no reason.
        let bare = rule_not_saved(allow, &firefox, None);
        assert!(bare.contains("no lasting rule"), "{bare}");
    }
    use super::*;
    use crate::i18n::{set_locale, Locale};
    use std::path::PathBuf;

    fn reachable(
        enforcing: bool,
        paused: bool,
        resume_at_unix_ms: i64,
        prompts_pending: u64,
    ) -> DaemonView {
        DaemonView::Reachable {
            enforcing,
            paused,
            resume_at_unix_ms,
            prompts_pending,
            blocked_programs: 0,
            quiet_seconds: 0,
            refuses_unasked: true,
            inbound: None,
        }
    }

    /// About `exe`, which wants to connect.
    fn outgoing(exe: &str) -> Asked {
        Asked {
            exe: exe.into(),
            incoming: None,
        }
    }

    /// The bubble of a daemon whose status has not been read yet.
    fn prompt_notification(ev: &proto::PromptEvent, now_unix_ms: i64) -> PromptNotification {
        super::prompt_notification(ev, now_unix_ms, 0)
    }

    fn keys(n: &PromptNotification) -> Vec<&'static str> {
        n.actions.iter().map(|(key, _)| *key).collect()
    }

    fn slot(deadline_unix_ms: i64, server_id: Option<u32>, serial: u64) -> Slot {
        Slot {
            deadline_unix_ms,
            server_id,
            serial,
            over: false,
            shown: watch::channel(Bubble::default()).0,
        }
    }

    // --- status line -------------------------------------------------------

    #[test]
    fn enforcing_status_line() {
        assert_eq!(
            status_line(&reachable(true, false, 0, 0), 1_000),
            "Enforcing"
        );
    }

    #[test]
    fn not_enforcing_names_the_nft_rule() {
        assert_eq!(
            status_line(&reachable(false, false, 0, 0), 1_000),
            "NOT enforcing - nft rule loaded?"
        );
    }

    #[test]
    fn not_enforcing_outranks_paused() {
        // A daemon outside the packet path is the more severe condition;
        // saying "Paused" would imply things resume into a working state.
        let line = status_line(&reachable(false, true, 999_999_999, 0), 1_000);
        assert!(line.starts_with("NOT enforcing"), "{line}");
    }

    #[test]
    fn paused_counts_down_and_rounds_up() {
        // Exactly 5 minutes left.
        let now = 10_000_000;
        let view = reachable(true, true, now + 300_000, 0);
        assert_eq!(status_line(&view, now), "Paused - resumes in 5m 00s");
        // 1ms into the pause the display still reads 5m (rounds up).
        assert_eq!(status_line(&view, now + 1), "Paused - resumes in 5m 00s");
        // Deep into it.
        assert_eq!(status_line(&view, now + 299_000), "Paused - resumes in 1s");
    }

    #[test]
    fn paused_with_expired_or_unknown_deadline_is_plain() {
        let now = 10_000_000;
        assert_eq!(
            status_line(&reachable(true, true, now - 1, 0), now),
            "Paused"
        );
        assert_eq!(status_line(&reachable(true, true, 0, 0), now), "Paused");
    }

    #[test]
    fn unreachable_status_line_carries_the_hint() {
        let view = DaemonView::Unreachable {
            hint: "daemon not running? (systemctl status colony-firewalld)".into(),
        };
        assert_eq!(
            status_line(&view, 0),
            "Daemon unreachable: daemon not running? (systemctl status colony-firewalld)"
        );
    }

    // --- countdown formatting ----------------------------------------------

    #[test]
    fn countdown_formats_by_magnitude() {
        assert_eq!(format_countdown(0), "0s");
        assert_eq!(format_countdown(-5), "0s");
        assert_eq!(format_countdown(42), "42s");
        assert_eq!(format_countdown(59), "59s");
        assert_eq!(format_countdown(60), "1m 00s");
        assert_eq!(format_countdown(299), "4m 59s");
        assert_eq!(format_countdown(3599), "59m 59s");
        assert_eq!(format_countdown(3600), "1h 00m");
        assert_eq!(format_countdown(3660), "1h 01m");
        assert_eq!(format_countdown(86_400), "24h 00m");
    }

    // --- unreachable hints --------------------------------------------------

    #[test]
    fn hints_are_short_and_actionable() {
        let p = PathBuf::from("/run/colony-firewall/cfc.sock");
        let cases: [(ClientError, &str); 5] = [
            (
                ClientError::Denied("read-only access: ...".into()),
                "sudo cfc",
            ),
            (
                ClientError::SocketMissing { path: p.clone() },
                "systemctl status colony-firewalld",
            ),
            (
                ClientError::PermissionDenied { path: p.clone() },
                "colony-firewall group",
            ),
            (
                ClientError::StaleSocket { path: p.clone() },
                "restart colony-firewalld",
            ),
            (
                ClientError::Connect {
                    path: p,
                    source: Box::new(std::io::Error::other("boom")),
                },
                "colony-firewalld healthy",
            ),
        ];
        for (err, needle) in cases {
            let hint = unreachable_hint(&err);
            assert!(hint.contains(needle), "{hint:?} should contain {needle:?}");
            // The French menu line has to fit as well.
            for locale in [Locale::En, Locale::Fr] {
                set_locale(locale);
                let hint = unreachable_hint(&err);
                assert!(!hint.contains('\n'), "hint must be one line: {hint:?}");
                assert!(hint.chars().count() < 80, "hint must stay short: {hint:?}");
            }
            set_locale(Locale::En);
        }
    }

    #[test]
    fn a_denied_pause_says_why() {
        let body = pause_failed_body(
            true,
            &ClientError::Denied(
                "authorization dialog dismissed (polkit action org.projectcolony.firewall.pause)"
                    .into(),
            ),
        );
        assert_eq!(
            body,
            "Could not pause the firewall: authorization dialog dismissed \
             (polkit action org.projectcolony.firewall.pause)"
        );
        let body = pause_failed_body(false, &ClientError::StreamClosed);
        assert!(
            body.starts_with("Could not resume the firewall ("),
            "{body}"
        );
    }

    #[test]
    fn a_refused_answer_says_why_and_any_other_failure_is_said() {
        let body = verdict_failed_body(&ClientError::Denied(
            "read-only access: restart it after an upgrade".into(),
        ));
        assert!(body.contains("not accepted"), "{body}");
        assert!(body.contains("restart it after an upgrade"), "{body}");
        let body = verdict_failed_body(&ClientError::StreamClosed);
        assert!(body.contains("may not have been applied"), "{body}");
    }

    #[test]
    fn a_replaced_binary_is_noticed() {
        use std::path::Path;
        assert!(replaced_on_disk(Path::new(
            "/usr/bin/colony-firewall-tray (deleted)"
        )));
        assert!(!replaced_on_disk(Path::new(
            "/usr/bin/colony-firewall-tray"
        )));
    }

    // --- menu model ---------------------------------------------------------

    #[test]
    fn running_daemon_offers_the_pause_submenu() {
        let m = menu_model(&reachable(true, false, 0, 0), 0);
        assert_eq!(m.status_line, "Enforcing");
        assert_eq!(m.prompts_line, None);
        assert_eq!(m.pause, Some(PauseControl::Offer));
    }

    #[test]
    fn paused_daemon_offers_resume_instead() {
        let m = menu_model(&reachable(true, true, 0, 0), 0);
        assert_eq!(m.pause, Some(PauseControl::ResumeNow));
    }

    #[test]
    fn unreachable_daemon_has_no_pause_control_and_no_prompts() {
        let m = menu_model(&DaemonView::Unreachable { hint: "x".into() }, 0);
        assert!(m.status_line.starts_with("Daemon unreachable: "));
        assert_eq!(m.prompts_line, None);
        assert_eq!(m.pause, None);
    }

    #[test]
    fn connecting_has_no_controls_yet() {
        let m = menu_model(&DaemonView::Connecting, 0);
        assert_eq!(m.prompts_line, None);
        assert_eq!(m.pause, None);
    }

    #[test]
    fn prompts_line_pluralizes() {
        assert_eq!(prompts_line(&reachable(true, false, 0, 0)), None);
        assert_eq!(
            prompts_line(&reachable(true, false, 0, 1)),
            Some("1 prompt waiting".into())
        );
        assert_eq!(
            prompts_line(&reachable(true, false, 0, 3)),
            Some("3 prompts waiting".into())
        );
    }

    #[test]
    fn blocked_programs_get_a_menu_line_when_there_are_any() {
        let line = |blocked_programs| {
            menu_model(
                &DaemonView::Reachable {
                    enforcing: true,
                    paused: false,
                    resume_at_unix_ms: 0,
                    prompts_pending: 0,
                    blocked_programs,
                    quiet_seconds: 600,
                    refuses_unasked: true,
                    inbound: None,
                },
                0,
            )
            .blocked_line
        };
        assert_eq!(line(0), None, "none, or a daemon without the list");
        assert_eq!(line(1), Some("1 program blocked without a rule".into()));
        assert_eq!(line(4), Some("4 programs blocked without a rule".into()));
        assert_eq!(menu_model(&DaemonView::Connecting, 0).blocked_line, None);
    }

    #[test]
    fn pause_choices_include_the_daemon_default() {
        // duration_secs = 0 is the SetPaused contract for "daemon default";
        // exactly one choice must use it.
        assert_eq!(PAUSE_CHOICES.iter().filter(|(_, s)| *s == 0).count(), 1);
        assert_eq!(PAUSE_CHOICES.len(), 4);
        assert!(PAUSE_CHOICES.contains(&("pause_5_min", 300)));
        assert!(PAUSE_CHOICES.contains(&("pause_30_min", 1800)));
        assert!(PAUSE_CHOICES.contains(&("pause_1_h", 3600)));
    }

    // --- tooltip ------------------------------------------------------------

    #[test]
    fn tooltip_is_state_plus_prompt_count() {
        assert_eq!(
            tooltip_description(&reachable(true, false, 0, 0), 0),
            "Enforcing"
        );
        assert_eq!(
            tooltip_description(&reachable(true, false, 0, 2), 0),
            "Enforcing - 2 prompts waiting"
        );
    }

    // --- notification gate --------------------------------------------------

    #[test]
    fn gate_fires_on_increase_only() {
        let mut g = NotifyGate::default();
        assert!(g.on_poll(1, 0)); // 0 -> 1: fire
        assert!(!g.on_poll(1, 60_000)); // unchanged: no
        assert!(!g.on_poll(0, 120_000)); // resolved: no
        assert!(g.on_poll(2, 180_000)); // 0 -> 2: fire
    }

    #[test]
    fn gate_rate_limits_to_one_per_interval() {
        let mut g = NotifyGate::default();
        assert!(g.on_poll(1, 0));
        // More prompts, but within the 30s window: suppressed.
        assert!(!g.on_poll(2, NOTIFY_MIN_INTERVAL_MS - 1));
        // Another increase after the window: fires.
        assert!(g.on_poll(3, NOTIFY_MIN_INTERVAL_MS + 1));
    }

    #[test]
    fn gate_suppressed_increase_is_not_retried_without_a_new_increase() {
        let mut g = NotifyGate::default();
        assert!(g.on_poll(1, 0));
        assert!(!g.on_poll(2, 1_000)); // suppressed by the rate limit
                                       // Window has passed but the count did not increase again.
        assert!(!g.on_poll(2, NOTIFY_MIN_INTERVAL_MS + 1_000));
    }

    #[test]
    fn gate_first_poll_with_pending_prompts_fires() {
        // Fresh login with prompts already queued: the user should hear
        // about them.
        let mut g = NotifyGate::default();
        assert!(g.on_poll(5, 123));
    }

    // --- prompt notification mapping ---------------------------------------

    fn prompt_event(exe: &str, host: &str, ip: &str, deadline_unix_ms: i64) -> proto::PromptEvent {
        proto::PromptEvent {
            prompt_id: "42".into(),
            connection: Some(proto::ConnectionInfo {
                protocol: proto::Protocol::Tcp as i32,
                dst_ip: ip.into(),
                dst_port: 443,
                dst_host: host.into(),
                ..Default::default()
            }),
            process: Some(proto::ProcessInfo {
                pid: 1234,
                exe: exe.into(),
                ..Default::default()
            }),
            deadline_unix_ms,
            ..Default::default()
        }
    }

    #[test]
    fn prompt_notification_keeps_ip_and_hostname_trust() {
        let n = prompt_notification(
            &prompt_event("/usr/bin/curl", "example.com", "93.184.216.34", 0),
            0,
        );
        assert!(n.body.contains("93.184.216.34"), "{}", n.body);
    }

    #[test]
    fn prompt_notification_falls_back_to_ip_then_unknown() {
        let n = prompt_notification(&prompt_event("/usr/bin/curl", "", "93.184.216.34", 0), 0);
        assert!(n.body.starts_with("93.184.216.34:443 (tcp)"), "{}", n.body);
        let n = prompt_notification(&prompt_event("/usr/bin/curl", "", "", 0), 0);
        assert!(n.body.starts_with("unknown:443 (tcp)"), "{}", n.body);
    }

    #[test]
    fn an_undecided_prompt_says_the_program_was_not_identified() {
        let plain = prompt_notification(&prompt_event("", "", "1.1.1.1", 0), 0);
        assert!(!plain.body.contains("could not be fully identified"));
        let ev = proto::PromptEvent {
            undecided_rule_id: "r1".into(),
            ..prompt_event("", "", "1.1.1.1", 0)
        };
        let n = prompt_notification(&ev, 0);
        assert!(
            n.body
                .contains("A rule may apply, but the program could not be fully identified"),
            "{}",
            n.body
        );
        assert!(n.body.contains("this connection"));
        // A question about the program is not answered for one connection.
        let ev = proto::PromptEvent {
            waiting_connections: 2,
            ..ev
        };
        let n = prompt_notification(&ev, 0);
        assert!(n.body.contains("A rule may apply"), "{}", n.body);
        assert!(!n.body.contains("this connection"), "{}", n.body);
    }

    #[test]
    fn prompt_notification_summary_is_the_exe_basename() {
        let n = prompt_notification(&prompt_event("/usr/bin/curl", "example.com", "", 0), 0);
        assert_eq!(n.summary, "curl wants to connect");
    }

    #[test]
    fn prompt_notification_body_carries_the_full_exe_on_a_second_line() {
        let n = prompt_notification(&prompt_event("/usr/bin/curl", "example.com", "", 0), 0);
        assert_eq!(n.body, "example.com (unknown; unverified hostname):443 (tcp)\n/usr/bin/curl\nAlways allow app covers all destinations until the rule is removed.");
    }

    /// A daemon that asks per destination keeps the bubble it always had.
    #[test]
    fn a_prompt_per_destination_keeps_its_four_choices() {
        let ev = prompt_event("/usr/bin/curl", "example.com", "1.2.3.4", 0);
        let n = super::prompt_notification(&ev, 0, 600);
        assert_eq!(
            n.actions,
            [
                (KEY_ALLOW_ONCE, "Allow once"),
                (KEY_ALLOW, "Always allow app"),
                (KEY_DENY, "Deny"),
                (KEY_BLOCK, "Block app"),
                (KEY_DEFAULT, "Details"),
            ]
        );
        assert!(!n.body.contains("Connections waiting"), "{}", n.body);
        assert!(!n.body.contains("Not now"), "{}", n.body);
    }

    fn program_prompt(connections: u32, processes: u32) -> proto::PromptEvent {
        proto::PromptEvent {
            waiting_connections: connections,
            process_count: processes,
            ..prompt_event("/usr/bin/curl", "example.com", "1.2.3.4", 0)
        }
    }

    #[test]
    fn a_prompt_per_program_offers_what_the_daemon_can_store() {
        let mut ev = program_prompt(1, 1);
        let n = prompt_notification(&ev, 0);
        assert_eq!(
            n.actions,
            [
                (KEY_ALLOW, "Allow"),
                (KEY_BLOCK, "Block"),
                (KEY_NOT_NOW, "Not now"),
                (KEY_DEFAULT, "Details"),
            ]
        );
        assert!(n.body.contains("Allow and Block cover"), "{}", n.body);

        ev.cannot_allow_program = true;
        let n = prompt_notification(&ev, 0);
        assert_eq!(
            keys(&n),
            [KEY_ALLOW_ONCE, KEY_BLOCK, KEY_NOT_NOW, KEY_DEFAULT]
        );
        assert!(n.body.contains("\nBlock covers"), "{}", n.body);

        ev.cannot_block_program = true;
        let n = prompt_notification(&ev, 0);
        assert_eq!(keys(&n), [KEY_ALLOW_ONCE, KEY_NOT_NOW, KEY_DEFAULT]);
        assert!(!n.body.contains("until the rule"), "{}", n.body);

        // The path is judged here as well: a rule for `<unknown>` would match
        // every program the daemon cannot name.
        for exe in ["", cfc_client::convert::UNKNOWN_EXE] {
            let mut ev = program_prompt(1, 1);
            ev.process.as_mut().unwrap().exe = exe.into();
            let n = prompt_notification(&ev, 0);
            assert_eq!(keys(&n), [KEY_ALLOW_ONCE, KEY_NOT_NOW, KEY_DEFAULT]);
        }
    }

    /// An update changes a number and nothing else, so the buttons stay where
    /// the pointer is.
    #[test]
    fn a_prompt_per_program_counts_what_waits_on_a_line_of_its_own() {
        let one = prompt_notification(&program_prompt(1, 1), 0);
        let fifty = prompt_notification(&program_prompt(50, 1), 0);
        let several = prompt_notification(&program_prompt(50, 3), 0);
        assert!(one.body.contains("\nConnections waiting: 1\n"));
        assert!(fifty.body.contains("\nConnections waiting: 50\n"));
        assert!(several
            .body
            .contains("\nConnections waiting: 50 (3 processes)\n"));
        for later in [&fifty, &several] {
            assert_eq!(one.body.lines().count(), later.body.lines().count());
            assert_eq!(
                (&one.summary, &one.actions),
                (&later.summary, &later.actions)
            );
        }
    }

    #[test]
    fn not_now_says_how_long_it_lasts() {
        let body = |quiet| super::prompt_notification(&program_prompt(1, 1), 0, quiet).body;
        assert!(body(600).ends_with("Not now blocks it for 10 min without asking again."));
        assert!(body(90).ends_with("Not now blocks it for 1m 30s without asking again."));
        // Switched off in the daemon, or not known yet.
        assert!(!body(0).contains("Not now"));
        // The daemon could not tell which program asks.
        let mut unidentified = program_prompt(1, 1);
        unidentified.cannot_block_program = true;
        let body = super::prompt_notification(&unidentified, 0, 600).body;
        assert!(
            body.ends_with("Not now blocks this destination for 10 min without asking again."),
            "{body}"
        );
    }

    #[test]
    fn expired_slots_are_freed_and_their_bubbles_closed() {
        let mut active = HashMap::from([
            ("expired".to_string(), slot(1_000, Some(7), 0)),
            ("expired-unshown".to_string(), slot(1_000, None, 0)),
            ("in-grace".to_string(), slot(5_000, Some(8), 0)),
            ("no-deadline".to_string(), slot(0, Some(9), 0)),
        ]);
        let close = reclaim_expired(&mut active, 5_000 + SLOT_GRACE_MS);
        assert_eq!(close, vec![7]);
        let mut left: Vec<_> = active.keys().map(String::as_str).collect();
        left.sort_unstable();
        assert_eq!(left, ["in-grace", "no-deadline"]);
        assert!(slot_free(&active), "a freed slot takes the next prompt");
    }

    #[test]
    fn a_deadline_passes_after_the_grace_and_zero_never_does() {
        assert!(!past_deadline(1_000, 1_000 + SLOT_GRACE_MS));
        assert!(past_deadline(1_000, 1_000 + SLOT_GRACE_MS + 1));
        assert!(!past_deadline(0, i64::MAX));
    }

    #[test]
    fn a_late_answer_frees_only_its_own_bubble_slot() {
        // The prompt came back after a reconnect and has a new bubble (2).
        let mut active = HashMap::from([("p".to_string(), slot(0, Some(1), 2))]);
        assert!(!take_slot(&mut active, "p", 1), "the old bubble's answer");
        assert!(active.contains_key("p"), "the new bubble keeps its slot");
        assert!(!take_slot(&mut active, "gone", 2));
        assert!(take_slot(&mut active, "p", 2));
        assert!(active.is_empty());
    }

    #[test]
    fn prompt_notification_cannot_be_restyled_or_reflowed_by_its_strings() {
        // A valid path whose segments are Pango markup, and a DNS name that
        // forges a second, "verified" destination line.
        let n = prompt_notification(
            &prompt_event(
                "/home/u/<span alpha='1'>.cache/evil</span>/firefox",
                "google.com (1.2.3.4; verified hostname):443 (tcp)\n/usr/lib/firefox/firefox\n\n.x",
                "6.6.6.6",
                0,
            ),
            0,
        );
        assert!(!n.body.contains('<') && !n.body.contains('>'), "{}", n.body);
        assert!(n.body.contains("&lt;span alpha='1'&gt;"), "{}", n.body);
        assert_eq!(
            n.body.lines().count(),
            3,
            "only the tray's own line breaks: {}",
            n.body
        );
        let n = prompt_notification(&prompt_event("/tmp/\u{202e}fdp.sh", "", "1.2.3.4", 0), 0);
        assert!(n.summary.is_ascii() && n.body.is_ascii(), "{}", n.body);
    }

    #[test]
    fn the_summary_carries_no_markup_from_the_program_name() {
        let n = prompt_notification(
            &prompt_event(
                "/home/u/firefox<span style=\"font-size:0px\">-x",
                "",
                "1.2.3.4",
                0,
            ),
            0,
        );
        assert_eq!(
            n.summary,
            "firefox\\u{3c}span style=\"font-size:0px\"\\u{3e}-x wants to connect"
        );
        let n = prompt_notification(&prompt_event("/opt/AT&T/sync", "", "1.2.3.4", 0), 0);
        assert_eq!(n.summary, "sync wants to connect");
        let n = prompt_notification(&prompt_event("/opt/x/AT&#8238;T", "", "1.2.3.4", 0), 0);
        assert!(!n.summary.contains('&'), "{}", n.summary);
    }

    #[test]
    fn prompt_notification_without_exe_offers_no_block_and_stays_one_line() {
        // No exe path: "Block app always" would need RuleScope { exe_path },
        // and an empty exe_path is a match-everything rule, not an app block.
        let n = prompt_notification(&prompt_event("", "example.com", "", 0), 0);
        assert_eq!(keys(&n), [KEY_ALLOW_ONCE, KEY_DENY, KEY_DEFAULT]);
        assert!(!n.body.contains('\n'), "{}", n.body);
        assert_eq!(n.summary, "pid:1234 wants to connect"); // no-exe form
        let with_exe = prompt_notification(&prompt_event("/usr/bin/curl", "e.com", "", 0), 0);
        assert!(keys(&with_exe).contains(&KEY_BLOCK));
    }

    #[test]
    fn prompt_notification_without_process_reads_unknown() {
        let mut ev = prompt_event("", "example.com", "", 0);
        ev.process = None;
        let n = prompt_notification(&ev, 0);
        assert_eq!(n.summary, "An unknown process wants to connect");
        assert!(!keys(&n).contains(&KEY_BLOCK));
    }

    #[test]
    fn prompt_timeout_is_the_remaining_time_until_the_deadline() {
        let now = 1_000_000;
        let n = prompt_notification(&prompt_event("/x", "h", "", now + 30_000), now);
        assert_eq!(n.timeout_ms, 30_000);
    }

    #[test]
    fn prompt_timeout_clamps_to_at_least_one_second() {
        let now = 1_000_000;
        // Already past, exactly now, and barely ahead all clamp up: 0ms
        // means "never expire" to the server and negative means "server
        // default", neither of which tracks the daemon's deadline.
        for deadline in [now - 5_000, now, now + 1, now + 999] {
            let n = prompt_notification(&prompt_event("/x", "h", "", deadline), now);
            assert_eq!(n.timeout_ms, MIN_PROMPT_TIMEOUT_MS, "deadline {deadline}");
        }
        // And an absurdly far deadline still fits the i32 the server takes,
        // instead of wrapping to a negative "server default".
        let n = prompt_notification(&prompt_event("/x", "h", "", i64::MAX), now);
        assert_eq!(n.timeout_ms, i32::MAX);
    }

    // --- choice -> verdict mapping ------------------------------------------

    #[test]
    fn once_verdicts_never_carry_a_persist_scope() {
        // The daemon rejects a persisted Once outright; this must be bare.
        let (a, d, s) = verdict_for(PromptChoice::DenyOnce, "/usr/bin/curl");
        assert_eq!((a, d), (proto::Action::Deny, proto::Duration::Once));
        assert_eq!(s, None);
    }

    #[test]
    fn only_not_now_asks_for_a_quiet_period() {
        let exe = "/usr/bin/curl";
        let request = verdict_request("7", PromptChoice::NotNow, &outgoing(exe));
        assert_eq!(
            request,
            Some(proto::VerdictRequest {
                prompt_id: "7".into(),
                action: proto::Action::Deny as i32,
                duration: proto::Duration::Once as i32,
                keep_quiet: true,
                ..Default::default()
            })
        );
        for choice in [
            PromptChoice::AllowOnce,
            PromptChoice::AllowAlways,
            PromptChoice::DenyOnce,
            PromptChoice::BlockAlways,
        ] {
            let request = verdict_request("7", choice, &outgoing(exe)).unwrap();
            assert!(!request.keep_quiet, "{choice:?}");
            let (action, duration, scope) = verdict_for(choice, exe);
            assert_eq!(
                (request.action, request.duration, request.persist_scope),
                (action as i32, duration as i32, scope)
            );
        }
    }

    /// The answer to "may this program use the network?" is about the
    /// program, so Allow persists - the same shape as Block, verdict flipped.
    ///
    /// It used to be one-shot, and that made the product unusable on exactly
    /// the applications people care about: a browser opens dozens of
    /// connections per page, each one its own bubble. Found by using it.
    #[test]
    fn allow_persists_a_rule_for_the_exe_like_block_does() {
        let (a, d, s) = verdict_for(PromptChoice::AllowAlways, "/usr/bin/firefox");
        assert_eq!((a, d), (proto::Action::Allow, proto::Duration::Always));
        let scope = s.expect("Allow must persist a rule");
        assert_eq!(scope.exe_path, "/usr/bin/firefox");

        // Scoped to the program and nothing else. A port or host in here
        // would mean allowing a browser also allowed anything else that
        // happened to talk to the same place.
        assert!(scope.dst_host.is_empty());
        assert!(scope.dst_net.is_empty());
        assert!(!scope.has_dst_port);
        assert!(!scope.has_protocol);
        assert!(!scope.has_uid);

        // Same rule as Block, opposite verdict - which is the property that
        // makes the two buttons symmetrical.
        let (block_a, block_d, block_s) =
            verdict_for(PromptChoice::BlockAlways, "/usr/bin/firefox");
        assert_eq!(block_d, d);
        assert_eq!(block_s.map(|b| b.exe_path), Some(scope.exe_path));
        assert_ne!(block_a, a);
    }

    #[test]
    fn allow_confirmation_names_the_program() {
        let firefox = outgoing("/usr/bin/firefox");
        let msg = confirmation(PromptChoice::AllowAlways, &firefox, None, &[]).unwrap();
        assert!(msg.contains("firefox"), "{msg}");
        assert!(msg.contains("allow"), "{msg}");
        // The basename, not the whole path: this is read at a glance.
        assert!(!msg.contains("/usr/bin/"), "{msg}");
    }

    #[test]
    fn block_verdict_persists_a_deny_scoped_to_the_exe() {
        let (a, d, s) = verdict_for(PromptChoice::BlockAlways, "/usr/bin/curl");
        assert_eq!((a, d), (proto::Action::Deny, proto::Duration::Always));
        let scope = s.expect("block must carry a scope");
        assert_eq!(scope.exe_path, "/usr/bin/curl");
        // Nothing else narrows or widens the rule.
        assert_eq!(
            scope,
            proto::RuleScope {
                exe_path: "/usr/bin/curl".into(),
                ..Default::default()
            }
        );
    }

    #[test]
    fn action_keys_map_to_choices_and_nothing_else_does() {
        assert_eq!(choice_from_key(KEY_ALLOW), Some(PromptChoice::AllowAlways));
        assert_eq!(choice_from_key(KEY_DENY), Some(PromptChoice::DenyOnce));
        assert_eq!(choice_from_key(KEY_BLOCK), Some(PromptChoice::BlockAlways));
        assert_eq!(choice_from_key(KEY_NOT_NOW), Some(PromptChoice::NotNow));
        assert_eq!(choice_from_key(KEY_DEFAULT), None);
        assert_eq!(choice_from_key(KEY_CLOSED), None);
        assert_eq!(choice_from_key("bogus"), None);
    }

    #[test]
    fn block_confirmation_names_the_basename() {
        let curl = outgoing("/usr/bin/curl");
        let said = |choice, note| confirmation(choice, &curl, note, &["ufw".into()]);
        assert_eq!(
            said(PromptChoice::BlockAlways, None).unwrap(),
            "Rule created: deny curl always"
        );
        assert_eq!(
            said(PromptChoice::BlockAlways, Some("bound to the file")).unwrap(),
            "Rule created: deny curl always\nbound to the file"
        );
        assert_eq!(said(PromptChoice::NotNow, None), None);
    }

    // --- incoming connections ------------------------------------------------

    /// A phone on the local network reaches a program of the user's.
    fn incoming_event() -> proto::PromptEvent {
        proto::PromptEvent {
            connection: Some(proto::ConnectionInfo {
                protocol: proto::Protocol::Tcp as i32,
                direction: proto::Direction::Inbound as i32,
                src_ip: "192.168.1.20".into(),
                src_port: 50_000,
                dst_ip: "192.168.1.2".into(),
                dst_port: 22_000,
                peer_is_local: true,
                ..Default::default()
            }),
            ..prompt_event("/usr/bin/syncthing", "", "", 0)
        }
    }

    /// [`incoming_event`] about something that no Allow, or no rule, can name.
    fn by_port(block_too: bool) -> proto::PromptEvent {
        proto::PromptEvent {
            cannot_allow_program: true,
            cannot_block_program: block_too,
            ..incoming_event()
        }
    }

    #[test]
    fn a_bubble_about_an_incoming_connection_says_who_and_to_which_port() {
        let ev = proto::PromptEvent {
            waiting_connections: 2,
            ..incoming_event()
        };
        let n = super::prompt_notification(&ev, 0, 600);
        assert_eq!(n.summary, "syncthing is receiving a connection");
        let mut lines = n.body.lines();
        assert_eq!(
            lines.next().unwrap(),
            "From 192.168.1.20 (on the local network) to port 22000 (tcp)"
        );
        assert_eq!(lines.next().unwrap(), "/usr/bin/syncthing");
        assert_eq!(lines.next().unwrap(), "Connections waiting: 2");
        assert!(n.body.contains("everything it runs"), "{}", n.body);
        assert!(n.body.ends_with("until it restarts, for 10 min at least."));
        // Even with quiet periods switched off in the daemon.
        let n = super::prompt_notification(&ev, 0, 0);
        assert!(n.body.ends_with("for 1 min at least."), "{}", n.body);

        let with = |change: fn(&mut proto::ConnectionInfo)| {
            let mut ev = incoming_event();
            change(ev.connection.as_mut().unwrap());
            prompt_notification(&ev, 0).body
        };
        let outside = with(|c| c.peer_is_local = false);
        assert!(outside.contains("(not on the local network)"), "{outside}");
        assert!(outside.contains("only \"from anywhere\" lets it in"));
        let guest = with(|c| c.peer_is_guest = true);
        assert!(guest.contains("(VM or container)"), "{guest}");
        assert!(guest.contains("counts as local network"), "{guest}");

        let port = prompt_notification(&by_port(false), 0).body;
        assert!(port.contains("Allow opens port 22000"), "{port}");
        let port = prompt_notification(&by_port(true), 0).body;
        assert!(port.contains("answers are about port 22000"), "{port}");
    }

    /// Whoever clicks the bubble itself, or a desktop that draws three buttons
    /// only, must not let anybody in by that.
    #[test]
    fn only_the_two_allow_buttons_let_a_machine_in() {
        for ev in [incoming_event(), by_port(false), by_port(true)] {
            let n = prompt_notification(&ev, 0);
            assert_eq!(
                n.actions,
                [
                    (KEY_ALLOW_LOCAL, "Allow local network"),
                    (KEY_ALLOW_ANYWHERE, "Allow from anywhere"),
                    (KEY_BLOCK, "Block"),
                    (KEY_NOT_NOW, "Not now"),
                    (KEY_DEFAULT, "Details"),
                ]
            );
            let asked = Asked::by(&ev);
            for key in [
                KEY_DEFAULT,
                KEY_CLOSED,
                KEY_ALLOW,
                KEY_ALLOW_ONCE,
                KEY_DENY,
                KEY_BLOCK,
                KEY_NOT_NOW,
                "bogus",
            ] {
                let choice = match reaction(key, true, true) {
                    Reaction::Submit(choice) => choice,
                    Reaction::OpenApp => {
                        assert_eq!(key, KEY_DEFAULT);
                        continue;
                    }
                    Reaction::Ignore => continue,
                };
                let request = verdict_request("7", choice, &asked);
                let allows = |r: proto::VerdictRequest| r.action() == proto::Action::Allow;
                assert!(!request.is_some_and(allows), "{key}");
            }
        }
        // A click that was sent to every program may be about a copy of the
        // bubble with other labels.
        for key in [KEY_ALLOW_LOCAL, KEY_ALLOW_ANYWHERE] {
            assert_eq!(reaction(key, false, true), Reaction::OpenApp);
            assert_eq!(reaction(key, true, false), Reaction::Ignore);
        }
    }

    #[test]
    fn an_answer_about_an_incoming_connection_says_who_and_leaves_the_rule_to_the_daemon() {
        use proto::{Action, Duration, InboundFrom};
        let asked = Asked::by(&incoming_event());
        for (choice, action, duration, from) in [
            (
                PromptChoice::AllowLocal,
                Action::Allow,
                Duration::Always,
                InboundFrom::LocalNetwork,
            ),
            (
                PromptChoice::AllowAnywhere,
                Action::Allow,
                Duration::Always,
                InboundFrom::Anywhere,
            ),
            (
                PromptChoice::BlockAlways,
                Action::Deny,
                Duration::Always,
                InboundFrom::Anywhere,
            ),
            (
                PromptChoice::NotNow,
                Action::Deny,
                Duration::Once,
                InboundFrom::Unspecified,
            ),
        ] {
            assert_eq!(
                verdict_request("7", choice, &asked),
                Some(proto::VerdictRequest {
                    prompt_id: "7".into(),
                    action: action as i32,
                    duration: duration as i32,
                    inbound_from: from as i32,
                    keep_quiet: choice == PromptChoice::NotNow,
                    ..Default::default()
                }),
                "{choice:?}"
            );
        }
        // Nor do these two exist for a program that wants to connect.
        for choice in [PromptChoice::AllowLocal, PromptChoice::AllowAnywhere] {
            let curl = outgoing("/usr/bin/curl");
            assert_eq!(verdict_request("7", choice, &curl), None);
        }
    }

    #[test]
    fn the_confirmation_names_the_port_when_the_rule_is_about_it() {
        let said = |ev: &proto::PromptEvent, choice, others: &[String]| {
            confirmation(choice, &Asked::by(ev), None, others).unwrap()
        };
        let (local, block) = (PromptChoice::AllowLocal, PromptChoice::BlockAlways);
        let program = incoming_event();
        assert_eq!(
            said(&program, local, &[]),
            "Rule created: syncthing can be reached from the local network"
        );
        assert_eq!(
            said(&program, block, &["firewalld".into()]),
            "Rule created: other machines cannot reach syncthing"
        );
        let port = said(&by_port(false), local, &[]);
        assert!(port.contains("port 22000 tcp can be reached"), "{port}");
        let refused = said(&by_port(false), block, &[]);
        assert!(refused.ends_with("cannot reach syncthing"), "{refused}");

        // What was allowed here and is refused all the same.
        let others = said(&program, local, &["firewalld".into()]);
        assert!(others.contains("\nfirewalld also filters"), "{others}");
        let mut stranger = incoming_event();
        let connection = stranger.connection.as_mut().unwrap();
        connection.src_ip = "203.0.113.9".into();
        connection.peer_is_local = false;
        let outside = said(&stranger, local, &[]);
        assert!(outside.contains("203.0.113.9 is not on the local network"));
        let anywhere = said(&stranger, PromptChoice::AllowAnywhere, &[]);
        assert!(!anywhere.contains("stays refused"), "{anywhere}");
    }

    /// The daemon refuses what waits when it cannot store the rule.
    #[test]
    fn a_rule_that_was_not_saved_let_nobody_in() {
        let asked = Asked::by(&incoming_event());
        let why = Some("nothing was allowed: storage: disk full");
        for choice in [PromptChoice::AllowLocal, PromptChoice::AllowAnywhere] {
            let said = rule_not_saved(choice, &asked, why);
            assert!(said.contains("no machine was let in"), "{said}");
            assert!(!said.contains("the answer applied"), "{said}");
        }
        let said = rule_not_saved(PromptChoice::BlockAlways, &asked, why);
        assert!(said.contains("the answer applied"), "{said}");
    }

    #[test]
    fn the_menu_has_a_line_about_incoming_connections_only_when_something_is_wrong() {
        use proto::InboundOffReason::{None as NoReason, SshPortUnknown, Tunnel};
        use InboundState::{DropsAll, Off, On, Unknown};
        let lines = |state: InboundState, on_at_boot, reason: proto::InboundOffReason, ssh| {
            let status = proto::StatusResponse {
                blocked_programs: 1,
                inbound: Some(proto::InboundStatus {
                    state: state as i32,
                    on_at_boot,
                    off_reason: reason as i32,
                    ssh_ports_without_rule: ssh,
                    blocked: 2,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let menu = menu_model(&status.into(), 0);
            // Both lists, while the second is about something: everybody
            // reaches those programs once the filtering is off.
            let blocked = menu.blocked_line.unwrap();
            let count = if matches!(state, On | DropsAll) {
                "3 programs"
            } else {
                "1 program"
            };
            assert!(blocked.starts_with(count), "{state:?}: {blocked}");
            menu.incoming_lines
        };
        assert_eq!(lines(On, true, NoReason, vec![]), [""; 0]);
        assert_eq!(lines(Off, false, NoReason, vec![2222]), [""; 0]);
        assert_eq!(lines(Unknown, true, Tunnel, vec![2222]), [""; 0]);
        assert_eq!(
            lines(Off, false, Tunnel, vec![]),
            ["Incoming connections are not filtered"]
        );
        let said = lines(Off, false, SshPortUnknown, vec![]);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[1].contains("its port was not found: start it"));
        assert_eq!(lines(Off, true, SshPortUnknown, vec![]).len(), 1);
        assert_eq!(
            lines(Off, true, NoReason, vec![]),
            ["Incoming connections are NOT filtered, although switched on"]
        );
        assert_eq!(
            lines(DropsAll, true, NoReason, vec![2222]),
            [
                "Incoming connections: all dropped, except ports a rule opens by number",
                "sshd listens on port 2222 and no rule lets it in",
            ]
        );
        // A daemon from before the upgrade says nothing, and neither does the
        // tray.
        let old = DaemonView::from(proto::StatusResponse::default());
        assert_eq!(incoming_lines(&old), [""; 0]);
    }

    // --- collapse beyond the cap --------------------------------------------

    #[test]
    fn a_prompt_that_is_over_leaves_its_place_but_keeps_its_late_click() {
        let mut active: HashMap<String, Slot> = (0..MAX_ACTIONABLE_NOTIFICATIONS as u64)
            .map(|n| (n.to_string(), slot(0, Some(1), n)))
            .collect();
        assert!(!slot_free(&active));
        active.get_mut("1").unwrap().over = true;
        assert!(slot_free(&active));
        assert!(take_slot(&mut active, "1", 1), "the click is still sent");
    }

    #[test]
    fn a_waiting_prompt_takes_a_slot_while_its_deadline_allows() {
        let now = 1_000_000;
        let ev = |deadline_unix_ms, waiting_connections| proto::PromptEvent {
            waiting_connections,
            ..prompt_event("/usr/bin/curl", "", "1.1.1.1", deadline_unix_ms)
        };
        assert!(may_take_slot(&ev(now + 20_000, 1), now));
        assert!(may_take_slot(&ev(now + 1_000, 1), now));
        assert!(!may_take_slot(&ev(now + 999, 1), now), "no time to answer");
        assert!(!may_take_slot(&ev(now - 1, 1), now));
        assert!(may_take_slot(&ev(0, 1), now), "no deadline attached");
        // A daemon that asks per destination does not say when one was
        // answered in the app.
        assert!(!may_take_slot(&ev(now + 20_000, 0), now));
    }

    #[test]
    fn overflow_body_counts_and_pluralizes() {
        assert!(overflow_body(1).starts_with("1 more prompt waiting."));
        assert!(overflow_body(4).starts_with("4 more prompts waiting."));
        // The button opens the app, which now gets the pending prompts.
        assert!(overflow_body(2).contains("Open Colony Firewall to answer them"));
    }

    // --- capability fallback -------------------------------------------------

    #[test]
    fn the_first_server_to_answer_settles_the_strategy() {
        let mut n = Notifications::Unknown;
        assert!(!n.learn(None), "no server yet: keep asking");
        assert_eq!(n, Notifications::Unknown);
        assert!(n.learn(Some(true)), "a late server with actions");
        assert_eq!(n, Notifications::Actionable);
        assert!(!n.learn(Some(true)), "subscribed once only");

        let mut n = Notifications::Unknown;
        assert!(!n.learn(Some(false)));
        assert_eq!(n, Notifications::Generic);
        assert!(!n.learn(Some(true)), "an answer without actions is final");
        assert_eq!(n, Notifications::Generic);
    }

    #[test]
    fn actionable_mode_requires_the_actions_capability() {
        let caps = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(actions_supported(&caps(&[
            "body",
            "actions",
            "icon-static"
        ])));
        assert!(!actions_supported(&caps(&["body", "icon-static"])));
        assert!(!actions_supported(&caps(&[])));
        // Substrings must not count.
        assert!(!actions_supported(&caps(&["actions-icons"])));
    }

    #[cfg(test)]
    mod unknown_exe_tests {
        use super::*;

        fn ev_with_exe(exe: &str) -> proto::PromptEvent {
            proto::PromptEvent {
                process: Some(proto::ProcessInfo {
                    exe: exe.to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            }
        }

        /// The bubble must not offer a persistent choice it cannot honour. An
        /// unidentified process is displayed with a name, so nothing on screen
        /// told the user that "always allow" here meant "allow everything I
        /// cannot identify" - which, once inbound filtering existed, meant every
        /// inbound connection.
        #[test]
        fn an_unidentified_process_gets_no_persistent_choice() {
            let n = prompt_notification(&ev_with_exe(cfc_client::convert::UNKNOWN_EXE), 0);
            assert_eq!(keys(&n), [KEY_ALLOW_ONCE, KEY_DENY, KEY_DEFAULT]);

            for choice in [PromptChoice::AllowAlways, PromptChoice::BlockAlways] {
                let (_, duration, scope) = verdict_for(choice, cfc_client::convert::UNKNOWN_EXE);
                assert_eq!(
                    duration,
                    proto::Duration::Once,
                    "must degrade to a one-shot verdict"
                );
                assert!(scope.is_none(), "must not write a rule");
            }
        }

        #[test]
        fn a_real_program_still_gets_its_persistent_rule() {
            let n = prompt_notification(&ev_with_exe("/usr/bin/curl"), 0);
            assert!(keys(&n).contains(&KEY_ALLOW) && keys(&n).contains(&KEY_BLOCK));
            let (action, duration, scope) = verdict_for(PromptChoice::AllowAlways, "/usr/bin/curl");
            assert_eq!(action, proto::Action::Allow);
            assert_eq!(duration, proto::Duration::Always);
            assert_eq!(scope.unwrap().exe_path, "/usr/bin/curl");
        }

        /// The relabelling route: another program re-posts the tray's bubble
        /// under the same id with "allow" behind the "Not now" label, and a
        /// server that broadcasts clicks hands the tray "allow". Such a click
        /// must allow nothing and save no rule: it opens the app.
        #[test]
        fn a_broadcast_click_opens_the_app_unless_it_refuses() {
            for (key, choice) in [
                (KEY_ALLOW, PromptChoice::AllowAlways),
                (KEY_ALLOW_ONCE, PromptChoice::AllowOnce),
                (KEY_BLOCK, PromptChoice::BlockAlways),
            ] {
                assert_eq!(reaction(key, true, true), Reaction::Submit(choice));
                assert_eq!(reaction(key, false, true), Reaction::OpenApp, "{key}");
            }
            for (key, choice) in [
                (KEY_NOT_NOW, PromptChoice::NotNow),
                (KEY_DENY, PromptChoice::DenyOnce),
            ] {
                for addressed in [true, false] {
                    assert_eq!(reaction(key, addressed, true), Reaction::Submit(choice));
                }
            }
        }

        #[test]
        fn a_bubble_without_its_slot_answers_nothing() {
            for key in [KEY_ALLOW, KEY_ALLOW_ONCE, KEY_BLOCK, KEY_DENY, KEY_NOT_NOW] {
                for addressed in [true, false] {
                    assert_eq!(reaction(key, addressed, false), Reaction::Ignore, "{key}");
                }
            }
            for held in [true, false] {
                assert_eq!(reaction(KEY_CLOSED, true, held), Reaction::Ignore);
                assert_eq!(reaction("bogus", true, held), Reaction::Ignore);
                assert_eq!(reaction(KEY_DEFAULT, true, held), Reaction::OpenApp);
            }
        }

        /// A persisted choice for an exe that cannot scope a rule is not
        /// submitted at all: an empty exe_path would be a rule for every
        /// program on the machine.
        #[test]
        fn a_persisted_choice_needs_an_exe_that_scopes_a_rule() {
            for exe in ["", cfc_client::convert::UNKNOWN_EXE, "curl"] {
                for choice in [PromptChoice::AllowAlways, PromptChoice::BlockAlways] {
                    assert!(rule_without_scope(choice, exe), "{choice:?} {exe:?}");
                    assert_eq!(verdict_request("7", choice, &outgoing(exe)), None);
                }
                for choice in [
                    PromptChoice::AllowOnce,
                    PromptChoice::DenyOnce,
                    PromptChoice::NotNow,
                ] {
                    assert!(!rule_without_scope(choice, exe), "{choice:?} {exe:?}");
                }
            }
            assert!(!rule_without_scope(
                PromptChoice::AllowAlways,
                "/usr/bin/curl"
            ));
            assert!(!rule_without_scope(
                PromptChoice::BlockAlways,
                "/usr/bin/curl"
            ));
        }
    }
}
