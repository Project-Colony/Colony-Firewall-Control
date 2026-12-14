//! Desktop notifications: the actionable prompt bubbles, the overflow
//! bubble, the generic count fallback and brief follow-ups.

use anyhow::Context as _;
use cfc_client::proto;
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tracing::{debug, warn};

use crate::app::now_unix_ms;
use crate::i18n::{t, t_fmt};
use crate::model::{self, PromptPresentation};
use crate::tray::Cmd;
use crate::{answers, icon, theme};

/// Notification app name. Without it the server derives one from the
/// binary ("Colony-firewall-tray"), which reads like a process listing.
pub(crate) const APP_NAME: &str = "Colony Firewall";

/// Themed icon name, used as the app icon. The embedded raster goes in the
/// `image-data` hint as well ([`answers`] for prompt and overflow bubbles,
/// [`notification_image`] for the notify-rust ones): the theme name only
/// resolves once the package has installed the SVG and the desktop's
/// icon cache has picked it up, and a firewall prompt showing a generic
/// bell is a prompt the user does not recognise.
pub(crate) const NOTIFY_ICON: &str = theme::ICON_NAME;

/// The embedded shield, built once and reused by every notify-rust bubble.
/// [`answers`] builds the same raster for prompt and overflow bubbles.
fn notification_image() -> Option<notify_rust::Image> {
    static IMAGE: std::sync::OnceLock<Option<notify_rust::Image>> = std::sync::OnceLock::new();
    IMAGE
        .get_or_init(|| {
            let (w, h, rgba) = icon::notification_rgba();
            notify_rust::Image::from_rgba(w, h, rgba)
                .inspect_err(|e| warn!("building the notification icon: {e}"))
                .ok()
        })
        .clone()
}

/// Applies the shared presentation to a notify-rust bubble.
/// [`answers::Answers::show`] gives prompt and overflow bubbles the same app
/// name, icon and image.
fn brand(n: &mut notify_rust::Notification) -> &mut notify_rust::Notification {
    n.appname(APP_NAME).icon(NOTIFY_ICON);
    if let Some(image) = notification_image() {
        n.image_data(image);
    }
    n
}

/// How long to wait for the notification server to answer
/// GetCapabilities before giving up and using the generic path.
const CAPABILITY_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Runs a notify-rust call on a thread with **no tokio runtime context**.
///
/// `tokio::task::spawn_blocking` is the obvious choice and is the wrong one,
/// which is why this exists rather than the call being inlined. Threads in
/// tokio's blocking pool belong to the runtime and keep its context
/// installed; notify-rust's D-Bus calls build their own internal runtime, and
/// nesting one inside the other panics with *"Cannot start a runtime from
/// within a runtime"*.
///
/// That alone would only lose one notification. What makes it fatal is what
/// happens next: the panic poisons notify-rust's `lazy_static`, so **every
/// later notification in the process fails too**, with
/// `Once instance has previously been poisoned`. The tray keeps running,
/// keeps reporting `prompt stream subscribed`, keeps receiving prompts - and
/// silently shows nothing for the rest of its life. Observed exactly that way
/// on a live daemon: prompts arrived, timed out unanswered, and the user saw
/// no bubble at all.
///
/// A plain OS thread carries no runtime context, so the nested runtime is
/// free to exist. Each one is short-lived - a single notification, bounded by
/// its own timeout - and detached. Only the generic count bubble (at most one
/// per 30 s), the one-time "binary replaced" notice and the brief follow-ups
/// to the user's own clicks use one; prompt and overflow bubbles go through
/// [`answers`] instead.
///
/// Related: [`probe_actions_supported`] avoids
/// `notify_rust::get_capabilities` for a sibling reason. Anything in this
/// crate that calls into notify-rust's blocking D-Bus path has to answer the
/// same question about where it runs.
fn on_notification_thread<F: FnOnce() + Send + 'static>(f: F) {
    if let Err(e) = std::thread::Builder::new()
        .name("cfc-notify".to_string())
        .spawn(f)
    {
        // Out of threads. Nothing to be done about it here, and the daemon's
        // timeout_action still covers any prompt this would have shown.
        warn!("could not spawn a notification thread: {e}");
    }
}

/// Generic on purpose: GetStatus only carries counts, not which process
/// or destination is waiting - the GUI has the details. Only shown while
/// no notification server with actions has answered (see
/// [`crate::app::refresh`]).
pub fn notify_pending(count: u64) {
    // notify-rust's show() blocks on D-Bus; keep it off the poll loop.
    on_notification_thread(move || {
        let key = if count == 1 {
            "notify_pending_one"
        } else {
            "notify_pending_many"
        };
        let mut n = notify_rust::Notification::new();
        let _ = brand(&mut n)
            .summary(t("notify_verdict_needed"))
            .body(&t_fmt(key, &[("count", &count.to_string())]))
            .timeout(notify_rust::Timeout::Milliseconds(8000))
            .show();
    });
}

/// Appends the daemon's persist note to a confirmation, when there is one.
///
/// The note is a fact about the stored rule (today: it was bound to the
/// binary's hash, or a promised binding fell through) - never a failure,
/// which takes the rule_not_saved branch instead.
pub fn with_note(mut msg: String, note: &Option<String>) -> String {
    if let Some(n) = note.as_deref() {
        msg.push('\n');
        msg.push_str(n);
    }
    msg
}

/// A short, non-actionable follow-up ("rule created", "too late"). 5s,
/// normal urgency. The body is escaped like a prompt's (see
/// [`model::body_markup`]).
pub fn notify_brief(body: String) {
    on_notification_thread(move || {
        let mut n = notify_rust::Notification::new();
        let _ = brand(&mut n)
            .summary("Colony Firewall")
            .body(&model::body_markup(&body))
            .timeout(notify_rust::Timeout::Milliseconds(5000))
            .show();
    });
}

/// The collapsed overflow bubble. Its task ([`overflow_bubble`]) shows the
/// count it is sent and closes the bubble once this sender is dropped.
struct Overflow {
    count: watch::Sender<u64>,
    /// The latest deadline of the prompts it covers.
    deadline_unix_ms: i64,
}

/// Live actionable-notification bookkeeping, owned by the main loop.
pub struct PromptNotifier {
    tx: mpsc::UnboundedSender<Cmd>,
    /// The session-bus connection every prompt bubble is shown, answered
    /// and closed through (see [`answers`]).
    bus: zbus::Connection,
    /// Prompts with an actionable notification currently on screen.
    pub active: HashMap<String, model::Slot>,
    /// The [`model::Slot::serial`] of the next bubble.
    next_serial: u64,
    /// The overflow bubble, while its prompts are pending.
    overflow: Option<Overflow>,
}

impl PromptNotifier {
    pub fn new(tx: mpsc::UnboundedSender<Cmd>, bus: zbus::Connection) -> Self {
        Self {
            tx,
            bus,
            active: HashMap::new(),
            next_serial: 0,
            overflow: None,
        }
    }

    /// One prompt arrived: its own actionable notification while a slot
    /// is free, otherwise folded into the single overflow bubble.
    pub fn on_prompt(&mut self, ev: &proto::PromptEvent) {
        self.reclaim_expired(now_unix_ms());
        // Already on screen: a second bubble would leave the first with
        // buttons nothing listens to.
        if self.active.contains_key(&ev.prompt_id) {
            debug!(prompt_id = ev.prompt_id, "prompt already shown");
            return;
        }
        // What the overflow bubble on screen covers; 0 once its task ended.
        let overflowed = self
            .overflow
            .as_ref()
            .filter(|o| !o.count.is_closed())
            .map_or(0, |o| *o.count.borrow());
        match model::present_prompt(self.active.len(), overflowed) {
            PromptPresentation::Actionable => self.show_actionable(ev),
            PromptPresentation::Overflow { count } => {
                self.show_overflow(count, ev.deadline_unix_ms);
            }
        }
    }

    fn show_actionable(&mut self, ev: &proto::PromptEvent) {
        let n = model::prompt_notification(ev, now_unix_ms());
        let prompt_id = ev.prompt_id.clone();
        let serial = self.next_serial;
        self.next_serial += 1;
        self.active.insert(
            prompt_id.clone(),
            model::Slot {
                deadline_unix_ms: ev.deadline_unix_ms,
                server_id: None,
                serial,
            },
        );
        let exe = ev
            .process
            .as_ref()
            .map(|p| p.exe.clone())
            .unwrap_or_default();
        let tx = self.tx.clone();
        let bus = self.bus.clone();
        // Verdicts first and short: these are what the user came for, and
        // long labels wrap the button row onto a second line. "Details" is
        // the freedesktop `default` action, so clicking the bubble body
        // opens the GUI too.
        let mut actions = vec![(model::KEY_ALLOW_ONCE, t("action_allow_once"))];
        if n.offer_block {
            actions.push((model::KEY_ALLOW, t("action_allow_always")));
        }
        actions.push((model::KEY_DENY, t("action_deny")));
        if n.offer_block {
            actions.push((model::KEY_BLOCK, t("action_block")));
        }
        actions.push((model::KEY_DEFAULT, t("action_details")));
        let bubble = answers::Bubble {
            replaces_id: 0,
            summary: n.summary,
            body: n.body,
            actions,
            timeout_ms: n.timeout_ms,
        };
        // Waited for past the prompt's deadline: by then the slot is
        // reclaimed and the bubble closed, so this only ends a wait whose
        // server vanished without saying so.
        let wait = Duration::from_millis(
            u64::try_from(ev.deadline_unix_ms.saturating_sub(now_unix_ms())).unwrap_or(0),
        ) + ANSWER_GRACE;
        tokio::spawn(async move {
            let answer = match await_answer(&bus, &bubble, &prompt_id, serial, &tx, wait).await {
                Ok(answer) => answer,
                Err(e) => {
                    // The daemon's timeout_action covers the prompt itself.
                    warn!("prompt notification: {e}");
                    answers::Answer::closed()
                }
            };
            // Failing only means the main loop is gone; the process is on
            // its way out.
            let _ = tx.send(Cmd::PromptResult {
                prompt_id,
                serial,
                exe,
                answer,
            });
        });
    }

    /// Shows `count` in the overflow bubble: an update when its task still
    /// listens, otherwise a new bubble, which starts at 1.
    fn show_overflow(&mut self, count: u64, deadline_unix_ms: i64) {
        if let Some(o) = self.overflow.as_mut().filter(|_| count > 1) {
            // Err once the task has ended (answered, closed, or failed).
            if o.count.send(count).is_ok() {
                o.deadline_unix_ms = o.deadline_unix_ms.max(deadline_unix_ms);
                return;
            }
        }
        let (count, shown) = watch::channel(1);
        tokio::spawn(overflow_bubble(self.bus.clone(), shown, self.tx.clone()));
        self.overflow = Some(Overflow {
            count,
            deadline_unix_ms,
        });
    }

    /// The prompt stream dropped. A restarted daemon has lost its prompts,
    /// and a running one sends those still pending again to the next
    /// subscription, which shows them anew. Either way the bubbles on
    /// screen are closed now: nothing would submit a click on them.
    pub fn on_disconnect(&mut self) {
        let shown = self.active.drain().filter_map(|(_, slot)| slot.server_id);
        close_notifications(&self.bus, shown.collect());
        self.overflow = None;
    }

    /// Frees the slots of prompts past their deadline and closes their
    /// bubbles (see [`model::reclaim_expired`]), and the overflow bubble once
    /// every prompt it covers is past its deadline.
    pub fn reclaim_expired(&mut self, now_unix_ms: i64) {
        close_notifications(
            &self.bus,
            model::reclaim_expired(&mut self.active, now_unix_ms),
        );
        if self
            .overflow
            .as_ref()
            .is_some_and(|o| model::past_deadline(o.deadline_unix_ms, now_unix_ms))
        {
            self.overflow = None;
        }
    }

    /// Bubble `serial` of `prompt_id` is on screen as `id`. If its slot was
    /// already reclaimed or dropped, the bubble goes too.
    pub fn on_prompt_shown(&mut self, prompt_id: &str, serial: u64, id: u32) {
        match self.active.get_mut(prompt_id) {
            Some(slot) if slot.serial == serial => slot.server_id = Some(id),
            _ => close_notifications(&self.bus, vec![id]),
        }
    }
}

/// How long past a prompt's deadline its bubble's answer is waited for.
const ANSWER_GRACE: Duration = Duration::from_secs(10);

/// Shows `bubble` and returns the action the user picked, as told by the
/// notification server only (see [`answers`]); [`model::KEY_CLOSED`] when it
/// closed or `wait` ran out.
async fn await_answer(
    bus: &zbus::Connection,
    bubble: &answers::Bubble,
    prompt_id: &str,
    serial: u64,
    tx: &mpsc::UnboundedSender<Cmd>,
    wait: Duration,
) -> anyhow::Result<answers::Answer> {
    let mut answers = answers::Answers::subscribe(bus).await?;
    let id = answers
        .show(bubble)
        .await
        .context("showing the notification")?;
    let _ = tx.send(Cmd::PromptShown {
        prompt_id: prompt_id.to_string(),
        serial,
        id,
    });
    Ok(tokio::time::timeout(wait, answers.next_for(id))
        .await
        .ok()
        .flatten()
        .unwrap_or_else(answers::Answer::closed))
}

/// Closes notification bubbles by server id, off the main loop.
///
/// The server then emits `NotificationClosed`, which ends the task waiting
/// on that bubble.
fn close_notifications(bus: &zbus::Connection, ids: Vec<u32>) {
    if ids.is_empty() {
        return;
    }
    let conn = bus.clone();
    tokio::spawn(async move {
        let close = async {
            for id in ids {
                conn.call_method(
                    Some("org.freedesktop.Notifications"),
                    "/org/freedesktop/Notifications",
                    Some("org.freedesktop.Notifications"),
                    "CloseNotification",
                    &(id,),
                )
                .await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        match tokio::time::timeout(CAPABILITY_PROBE_TIMEOUT, close).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => debug!("closing an expired prompt notification: {e}"),
            Err(_) => debug!("closing an expired prompt notification timed out"),
        }
    });
}

/// The collapsed "N more connections waiting" notification. Actionable
/// only through the default (body-click) action, which opens the GUI.
fn overflow_notification(count: u64, replaces_id: u32) -> answers::Bubble {
    answers::Bubble {
        replaces_id,
        summary: t("overflow_title").into(),
        body: model::overflow_body(count),
        actions: vec![(model::KEY_DEFAULT, t("menu_open"))],
        timeout_ms: 8000,
    }
}

/// Runs the overflow bubble until the user answers it, the server closes it,
/// or the main loop drops the sender of `count`, and reports the answer.
///
/// Updates replace the bubble in place over `bus`, the connection that showed
/// it: dunst sends a replaced bubble's answers to the client that replaced it.
async fn overflow_bubble(
    bus: zbus::Connection,
    count: watch::Receiver<u64>,
    tx: mpsc::UnboundedSender<Cmd>,
) {
    let key = match overflow_until_answered(&bus, count).await {
        Ok(key) => key,
        Err(e) => {
            warn!("overflow notification: {e}");
            model::KEY_CLOSED.to_string()
        }
    };
    let _ = tx.send(Cmd::OverflowResult { key });
}

async fn overflow_until_answered(
    bus: &zbus::Connection,
    mut count: watch::Receiver<u64>,
) -> anyhow::Result<String> {
    let mut answers = answers::Answers::subscribe(bus).await?;
    // Copied out first: a watch borrow held across an await blocks the sender.
    let shown = *count.borrow_and_update();
    let mut id = answers.show(&overflow_notification(shown, 0)).await?;
    loop {
        tokio::select! {
            answer = answers.next_for(id) => {
                return Ok(answer.map_or_else(|| model::KEY_CLOSED.to_string(), |a| a.key));
            }
            changed = count.changed() => {
                if changed.is_err() {
                    answers.close(id).await?;
                    return Ok(model::KEY_CLOSED.to_string());
                }
                let shown = *count.borrow_and_update();
                id = answers.show(&overflow_notification(shown, id)).await?;
            }
        }
    }
}

/// Asks the notification server whether it renders action buttons.
///
/// Deliberately *not* `notify_rust::get_capabilities`: that helper is
/// blocking, and its zbus backend deadlocks when driven from inside this
/// process's tokio runtime - the tray hung at startup before ever
/// reaching its first poll. Talking to the bus directly keeps the call
/// async, and the timeout means a wedged or absent notification server
/// costs two seconds instead of the whole run.
///
/// On any failure the caller stays off the prompt feed until a later probe
/// answers (see [`model::Notifications`]): subscribing while unable to answer
/// would make the daemon hold every prompt for the full timeout instead of
/// applying its no-subscriber fast path.
///
/// Only a probe with `may_start` lets D-Bus start the server. The re-probes
/// run on every poll tick (3 s), and a server that D-Bus can start but that
/// dies at once (dunst or mako activated without a display) would be
/// started again each time, all session long.
pub async fn probe_actions_supported(
    conn: &zbus::Connection,
    may_start: bool,
) -> anyhow::Result<bool> {
    let probe = async {
        if !may_start
            && !zbus::fdo::DBusProxy::new(conn)
                .await?
                .name_has_owner("org.freedesktop.Notifications".try_into()?)
                .await?
        {
            anyhow::bail!("no notification server is running");
        }
        let caps: Vec<String> = conn
            .call_method(
                Some("org.freedesktop.Notifications"),
                "/org/freedesktop/Notifications",
                Some("org.freedesktop.Notifications"),
                "GetCapabilities",
                &(),
            )
            .await?
            .body()
            .deserialize()?;
        Ok::<_, anyhow::Error>(model::actions_supported(&caps))
    };

    tokio::time::timeout(CAPABILITY_PROBE_TIMEOUT, probe)
        .await
        .unwrap_or_else(|_| {
            Err(anyhow::anyhow!(
                "no answer to GetCapabilities within {CAPABILITY_PROBE_TIMEOUT:?}"
            ))
        })
}

/// Forces notify-rust's `SPEC_VERSION` while no tokio runtime exists.
///
/// This decides whether the bubbles still shown through notify-rust (the
/// generic count bubble and [`notify_brief`]) appear at all, and it is worth
/// the paragraph. Prompt and overflow bubbles go through [`answers`] and do
/// not touch it.
///
/// `SPEC_VERSION` is a `lazy_static` whose initialiser makes a **blocking**
/// D-Bus call (`get_server_information`). It is dereferenced whenever a
/// notification carrying image data is built - which is every bubble this tray
/// shows through notify-rust, because [`brand`] attaches the embedded shield.
/// Under the `zbus` backend that blocking call constructs a tokio runtime, and
/// constructing one anywhere a runtime is already entered panics with
/// *"Cannot start a runtime from within a runtime"*.
///
/// The panic is not the damage. `lazy_static` marks a panicking initialiser as
/// poisoned, so **every later deref panics too** - and since every notify-rust
/// bubble derefs it, the tray never shows another one for the rest of its
/// life. When prompt bubbles still went through notify-rust, that is exactly
/// how it was found: on a live daemon, prompts arriving and timing out
/// unanswered with no bubble ever reaching the screen.
///
/// Touching it here, from `main` before the runtime is built, makes the one
/// blocking call on a thread that has no runtime to nest inside. Every later
/// deref is then a plain memory read.
///
/// This is why `main` builds its runtime by hand instead of using
/// `#[tokio::main]`: the attribute would wrap this line in the runtime it is
/// trying to stay out of.
/// No `cfg` guard on a feature name here, deliberately. `SPEC_VERSION` exists
/// under notify-rust's own `images_no_default_features`, which this workspace
/// turns on for it - but that is a *dependency's* feature, and `cfg(feature =
/// ...)` in this crate can only see this crate's own. Writing one would
/// compile, always evaluate false, and silently skip the warm-up: the exact
/// failure this function exists to prevent, reintroduced by the guard meant to
/// protect it. If the workspace ever drops that feature, this stops compiling,
/// which is the right way to find out.
pub fn warm_notification_spec_version() {
    let _ = *notify_rust::SPEC_VERSION;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::answers::test_support::{
        connect, fake_server, private_bus, private_bus_with, NotifyArgs,
    };
    use zbus::Message;

    /// The next call named `member` the fake server got, within 5 s.
    async fn next_call(
        calls: &mut mpsc::UnboundedReceiver<Message>,
        member: &str,
    ) -> Option<Message> {
        let wanted = async {
            loop {
                let call = calls.recv().await?;
                if call.header().member().is_some_and(|m| m == member) {
                    return Some(call);
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), wanted)
            .await
            .ok()
            .flatten()
    }

    /// The next Notify call for the overflow bubble: (replaces_id, body).
    async fn next_overflow_notify(calls: &mut mpsc::UnboundedReceiver<Message>) -> (u32, String) {
        loop {
            let call = next_call(calls, "Notify").await.expect("no Notify call");
            let args: NotifyArgs = call.body().deserialize().unwrap();
            if args.3 == t("overflow_title") {
                return (args.1, args.4);
            }
        }
    }

    fn prompt(prompt_id: &str) -> proto::PromptEvent {
        proto::PromptEvent {
            prompt_id: prompt_id.into(),
            process: Some(proto::ProcessInfo {
                exe: "/usr/bin/curl".into(),
                ..Default::default()
            }),
            deadline_unix_ms: now_unix_ms() + 60_000,
            ..Default::default()
        }
    }

    /// GNOME Shell keeps an expired bubble in its list and reports nothing,
    /// so the overflow bubble used to stay "up" all session and its count
    /// kept growing across unrelated bursts. It now closes once the prompts
    /// it covers are past their deadline, and its count updates go over the
    /// connection that showed it.
    #[tokio::test]
    async fn the_overflow_bubble_closes_when_its_prompts_are_over() {
        let Some(bus) = private_bus() else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        let (_server, mut calls) = fake_server(&bus, None).await;
        let tray = connect(&bus).await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut notifier = PromptNotifier::new(tx, tray.clone());

        for n in 0..=model::MAX_ACTIONABLE_NOTIFICATIONS {
            notifier.on_prompt(&prompt(&n.to_string()));
        }
        let (replaces, body) = next_overflow_notify(&mut calls).await;
        assert_eq!(replaces, 0);
        assert!(body.starts_with("1 more"), "{body}");
        notifier.on_prompt(&prompt("late"));
        let (id, body) = next_overflow_notify(&mut calls).await;
        assert_ne!(id, 0, "the count is updated in place");
        assert!(body.starts_with("2 more"), "{body}");

        let deadline = notifier.overflow.as_ref().unwrap().deadline_unix_ms;
        notifier.reclaim_expired(deadline + model::SLOT_GRACE_MS + 1);
        assert!(notifier.overflow.is_none());
        let closed = loop {
            let call = next_call(&mut calls, "CloseNotification")
                .await
                .expect("the overflow bubble must be closed");
            let closed: u32 = call.body().deserialize().unwrap();
            if closed == id {
                break call;
            }
        };
        assert_eq!(
            closed.header().sender(),
            tray.unique_name().map(|n| n.inner())
        );
        loop {
            match rx.recv().await {
                Some(Cmd::OverflowResult { key }) => break assert_eq!(key, model::KEY_CLOSED),
                Some(_) => {}
                None => panic!("no overflow result"),
            }
        }
    }

    /// At login the tray can start before the notification server. The probe
    /// must report that as "no answer" (asked again later), not as "no
    /// actions" (settled for the whole run).
    #[tokio::test]
    async fn a_missing_server_is_no_answer_and_a_late_one_is_found() {
        let Some(bus) = private_bus() else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        let tray = connect(&bus).await;
        let mut notifications = model::Notifications::Unknown;
        assert!(!notifications.learn(probe_actions_supported(&tray, true).await.ok()));
        assert_eq!(notifications, model::Notifications::Unknown);

        let _server = fake_server(&bus, None).await;
        assert!(notifications.learn(probe_actions_supported(&tray, false).await.ok()));
        assert_eq!(notifications, model::Notifications::Actionable);
    }

    /// A server that D-Bus can start but that dies at once was started again
    /// by every re-probe, every 3 s. Here starting it only leaves a file.
    #[tokio::test]
    async fn only_the_first_probe_may_start_the_notification_server() {
        let services = tempfile::tempdir().unwrap();
        let started = services.path().join("started");
        std::fs::write(
            services
                .path()
                .join("org.freedesktop.Notifications.service"),
            format!(
                "[D-BUS Service]\nName=org.freedesktop.Notifications\nExec=/bin/sh -c 'touch {}'\n",
                started.display()
            ),
        )
        .unwrap();
        let config = format!("<servicedir>{}</servicedir>", services.path().display());
        let Some(bus) = private_bus_with(&config) else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        let tray = connect(&bus).await;

        assert!(probe_actions_supported(&tray, false).await.is_err());
        assert!(!started.exists(), "a re-probe started the server");
        // The check above means something only if a probe can start it.
        assert!(probe_actions_supported(&tray, true).await.is_err());
        assert!(started.exists(), "the first probe did not start the server");
    }

    /// The bubbles of a dropped prompt stream used to stay on screen with
    /// live-looking buttons, and a click on them was dropped without a word.
    #[tokio::test]
    async fn a_dropped_prompt_stream_closes_the_bubbles_on_screen() {
        let Some(bus) = private_bus() else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        let (_server, mut calls) = fake_server(&bus, None).await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut notifier = PromptNotifier::new(tx, connect(&bus).await);

        notifier.on_prompt(&prompt("1"));
        let Some(Cmd::PromptShown {
            prompt_id,
            serial,
            id,
        }) = rx.recv().await
        else {
            panic!("no bubble shown");
        };
        notifier.on_prompt_shown(&prompt_id, serial, id);
        notifier.on_disconnect();
        assert!(notifier.active.is_empty());

        let closed = async {
            loop {
                let call = calls.recv().await.unwrap();
                if call
                    .header()
                    .member()
                    .is_some_and(|m| m == "CloseNotification")
                {
                    break call.body().deserialize::<u32>().unwrap();
                }
            }
        };
        let closed = tokio::time::timeout(Duration::from_secs(5), closed).await;
        assert_eq!(closed.ok(), Some(id), "the bubble must be closed");
        let Some(Cmd::PromptResult {
            answer,
            serial: done,
            ..
        }) = rx.recv().await
        else {
            panic!("the wait did not end");
        };
        assert_eq!((answer.key.as_str(), done), (model::KEY_CLOSED, serial));

        // Sent again after the reconnect: a fresh bubble, which the old one's
        // late answer above could not have freed.
        notifier.on_prompt(&prompt("1"));
        assert_eq!(notifier.active["1"].serial, serial + 1);
    }
}
