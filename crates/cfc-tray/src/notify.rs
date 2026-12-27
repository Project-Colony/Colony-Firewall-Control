//! Desktop notifications: the actionable prompt bubbles, the overflow
//! bubble, the generic count fallback and brief follow-ups.

use anyhow::Context as _;
use cfc_client::{app_icon, proto};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tracing::{debug, warn};

use crate::app::now_unix_ms;
use crate::i18n::{t, t_fmt};
use crate::model;
use crate::tray::Cmd;
use crate::{answers, icon, theme};

/// Notification app name. Without it the server derives one from the
/// binary ("Colony-firewall-tray"), which reads like a process listing.
pub(crate) const APP_NAME: &str = "Colony Firewall";

/// Themed icon name, used as the app icon. The embedded raster goes in the
/// `image-data` hint as well ([`answers`] for the overflow bubble and for
/// prompts about a program with no icon of its own,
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

/// The last thing the tray says. It stays longer than a follow-up, and the
/// server has it when this returns, or does not answer.
pub async fn notify_last(body: &'static str) {
    let (shown, is_shown) = tokio::sync::oneshot::channel();
    on_notification_thread(move || {
        let mut n = notify_rust::Notification::new();
        let _ = brand(&mut n)
            .summary("Colony Firewall")
            .body(&model::body_markup(body))
            .timeout(notify_rust::Timeout::Milliseconds(15_000))
            .show();
        let _ = shown.send(());
    });
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), is_shown).await;
}

/// Live actionable-notification bookkeeping, owned by the main loop.
pub struct PromptNotifier {
    tx: mpsc::UnboundedSender<Cmd>,
    /// The session-bus connection every prompt bubble is shown, answered
    /// and closed through (see [`answers`]).
    bus: zbus::Connection,
    /// Prompts with an actionable notification currently on screen.
    active: HashMap<String, model::Slot>,
    /// The [`model::Slot::serial`] of the next bubble.
    next_serial: u64,
    /// Prompts the overflow bubble counts, oldest first. Each takes a slot
    /// when one frees up (see [`model::may_take_slot`]).
    waiting: VecDeque<proto::PromptEvent>,
    /// The overflow bubble, while prompts wait. Its task
    /// ([`overflow_bubble`]) shows the count it is sent and closes the bubble
    /// once this sender is dropped.
    overflow: Option<watch::Sender<u64>>,
    /// How long "Not now" lasts, as last polled; 0 when unknown or off.
    pub quiet_seconds: u32,
}

impl PromptNotifier {
    pub fn new(tx: mpsc::UnboundedSender<Cmd>, bus: zbus::Connection) -> Self {
        Self {
            tx,
            bus,
            active: HashMap::new(),
            next_serial: 0,
            waiting: VecDeque::new(),
            overflow: None,
            quiet_seconds: 0,
        }
    }

    /// One event of the prompt stream: a prompt to show, more connections
    /// behind one already shown, or the end of one.
    pub fn on_prompt(&mut self, ev: &proto::PromptEvent) {
        self.reclaim_expired(now_unix_ms());
        match ev.state() {
            proto::PromptState::Open => self.on_open(ev),
            proto::PromptState::Updated => self.on_updated(ev),
            proto::PromptState::Resolved => self.on_resolved(&ev.prompt_id),
        }
    }

    /// Its own actionable notification while a slot is free, otherwise
    /// folded into the single overflow bubble.
    fn on_open(&mut self, ev: &proto::PromptEvent) {
        // Already on screen: a second bubble would leave the first with
        // buttons nothing listens to.
        if self.active.contains_key(&ev.prompt_id)
            || self.waiting.iter().any(|w| w.prompt_id == ev.prompt_id)
        {
            debug!(prompt_id = ev.prompt_id, "prompt already shown");
        } else if model::slot_free(&self.active) {
            self.show_actionable(ev);
        } else if self.waiting.len() < model::MAX_WAITING_PROMPTS {
            self.waiting.push_back(ev.clone());
            self.show_overflow(true);
        } else {
            // The app still lists it, and the daemon's timeout covers it.
            warn!(
                prompt_id = ev.prompt_id,
                "too many prompts are waiting; this one gets no notification"
            );
        }
    }

    /// Changes the bubble in place. A prompt whose bubble the user closed
    /// has no entry any more, and an update does not bring it back.
    fn on_updated(&mut self, ev: &proto::PromptEvent) {
        if let Some(slot) = self.active.get(&ev.prompt_id) {
            let mut bubble = self.bubble(ev);
            // The remaining time alone is no reason to disturb the server.
            slot.shown.send_if_modified(|shown| {
                // Counted from its deadline, nothing is left after a suspend
                // (see `model::local_deadline`). The daemon says when to close
                // the bubble, so it may as well be given the time it had.
                bubble.timeout_ms = shown.timeout_ms;
                let changed = shown.body != bubble.body;
                if changed {
                    *shown = bubble;
                }
                changed
            });
        } else if let Some(waiting) = self
            .waiting
            .iter_mut()
            .find(|w| w.prompt_id == ev.prompt_id)
        {
            *waiting = ev.clone();
        }
    }

    /// The prompt is over, answered here or elsewhere, or timed out.
    fn on_resolved(&mut self, prompt_id: &str) {
        if let Some(slot) = self.active.get_mut(prompt_id) {
            slot.over = true;
            let shown = slot.server_id.into_iter().collect();
            close_notifications(&self.bus, shown);
        }
        self.drop_waiting(|w| w.prompt_id == prompt_id);
        self.fill_slots();
    }

    /// Forgets the waiting prompts that match and corrects the overflow
    /// bubble's count.
    fn drop_waiting(&mut self, over: impl Fn(&proto::PromptEvent) -> bool) {
        let before = self.waiting.len();
        self.waiting.retain(|w| !over(w));
        if self.waiting.len() != before {
            self.show_overflow(false);
        }
    }

    /// Gives the free slots to the prompts that waited longest.
    fn fill_slots(&mut self) {
        let now = now_unix_ms();
        while model::slot_free(&self.active) {
            let next = self
                .waiting
                .iter()
                .position(|w| model::may_take_slot(w, now));
            let Some(ev) = next.and_then(|at| self.waiting.remove(at)) else {
                break;
            };
            self.show_actionable(&ev);
            self.show_overflow(false);
        }
    }

    /// Bubble `serial` of `prompt_id` ended: frees its slot, and returns
    /// whether it held one (see [`model::take_slot`]).
    pub fn on_prompt_result(&mut self, prompt_id: &str, serial: u64) -> bool {
        let held = model::take_slot(&mut self.active, prompt_id, serial);
        self.fill_slots();
        held
    }

    fn bubble(&self, ev: &proto::PromptEvent) -> answers::Bubble {
        let n = model::prompt_notification(ev, now_unix_ms(), self.quiet_seconds);
        answers::Bubble {
            replaces_id: 0,
            summary: n.summary,
            body: n.body,
            actions: n.actions,
            timeout_ms: n.timeout_ms,
        }
    }

    fn show_actionable(&mut self, ev: &proto::PromptEvent) {
        let (shown, bubble) = watch::channel(self.bubble(ev));
        let prompt_id = ev.prompt_id.clone();
        let serial = self.next_serial;
        self.next_serial += 1;
        self.active.insert(
            prompt_id.clone(),
            model::Slot {
                deadline_unix_ms: model::local_deadline(ev),
                server_id: None,
                serial,
                over: false,
                shown,
            },
        );
        let asked = model::Asked::by(ev);
        let vouched = app_icon::vouched_exe(ev).map(PathBuf::from);
        let tx = self.tx.clone();
        let bus = self.bus.clone();
        // Waited for past the prompt's deadline: by then the slot is
        // reclaimed and the bubble closed, so this only ends a wait whose
        // server vanished without saying so.
        let wait = Duration::from_millis(
            u64::try_from(ev.deadline_unix_ms.saturating_sub(now_unix_ms())).unwrap_or(0),
        ) + ANSWER_GRACE;
        tokio::spawn(async move {
            let icon = match vouched {
                Some(exe) => icon_in_time(move || icon_uri(&exe)).await,
                None => None,
            };
            let shown = await_answer(&bus, bubble, icon, &prompt_id, serial, &tx, wait);
            let answer = match shown.await {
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
                asked,
                answer,
            });
        });
    }

    /// Shows how many prompts wait in the overflow bubble: an update when its
    /// task still listens, otherwise a new bubble, but only for a prompt that
    /// just `arrived`. The bubble closes when none waits.
    fn show_overflow(&mut self, arrived: bool) {
        let count = self.waiting.len() as u64;
        if count == 0 {
            self.overflow = None;
            return;
        }
        // Err once the task has ended (answered, closed, or failed).
        let updated = self
            .overflow
            .as_ref()
            .is_some_and(|shown| shown.send(count).is_ok());
        if !updated && arrived {
            let (sender, shown) = watch::channel(count);
            tokio::spawn(overflow_bubble(self.bus.clone(), shown, self.tx.clone()));
            self.overflow = Some(sender);
        }
    }

    /// The prompt stream dropped. A restarted daemon has lost its prompts,
    /// and a running one sends those still pending again to the next
    /// subscription, which shows them anew. Either way the bubbles on
    /// screen are closed now: nothing would submit a click on them.
    pub fn on_disconnect(&mut self) {
        let shown = self.active.drain().filter_map(|(_, slot)| slot.server_id);
        close_notifications(&self.bus, shown.collect());
        self.waiting.clear();
        self.overflow = None;
    }

    /// Frees the slots of prompts past their deadline and closes their
    /// bubbles (see [`model::reclaim_expired`]), forgets the waiting prompts
    /// past theirs, and gives the free slots to those left.
    pub fn reclaim_expired(&mut self, now_unix_ms: i64) {
        close_notifications(
            &self.bus,
            model::reclaim_expired(&mut self.active, now_unix_ms),
        );
        self.drop_waiting(|w| model::past_deadline(model::local_deadline(w), now_unix_ms));
        self.fill_slots();
    }

    /// Bubble `serial` of `prompt_id` is on screen as `id`. If its slot was
    /// already reclaimed or dropped, or its prompt is over, the bubble goes
    /// too.
    pub fn on_prompt_shown(&mut self, prompt_id: &str, serial: u64, id: u32) {
        match self.active.get_mut(prompt_id) {
            Some(slot) if slot.serial == serial && !slot.over => slot.server_id = Some(id),
            _ => close_notifications(&self.bus, vec![id]),
        }
    }
}

/// How long past a prompt's deadline its bubble's answer is waited for.
const ANSWER_GRACE: Duration = Duration::from_secs(10);

/// How long a bubble waits for its program's icon. The question matters more:
/// after that it is shown with the shield.
const ICON_WAIT: Duration = Duration::from_millis(300);

/// What `look` finds within [`ICON_WAIT`].
async fn icon_in_time(look: impl FnOnce() -> Option<String> + Send + 'static) -> Option<String> {
    let found = app_icon::off_thread(look);
    tokio::time::timeout(ICON_WAIT, found).await.ok()?
}

/// The icon file of the installed application that starts `exe`, for the
/// notification server to read. `None` for a path that a URI cannot hold as
/// it is.
fn icon_uri(exe: &Path) -> Option<String> {
    let path = app_icon::find(exe, app_icon::WANTED_PIXELS)?.path;
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"/._-+@".contains(&b);
    let path = path.to_str().filter(|path| path.bytes().all(plain))?;
    Some(format!("file://{path}"))
}

/// Shows `bubble`, changes it in place when it is sent a new text, and
/// returns the action the user picked, as told by the notification server
/// only (see [`answers`]); [`model::KEY_CLOSED`] when it closed or `wait` ran
/// out.
async fn await_answer(
    bus: &zbus::Connection,
    mut bubble: watch::Receiver<answers::Bubble>,
    program_icon: Option<String>,
    prompt_id: &str,
    serial: u64,
    tx: &mpsc::UnboundedSender<Cmd>,
    wait: Duration,
) -> anyhow::Result<answers::Answer> {
    let mut answers = answers::Answers::subscribe(bus).await?;
    answers.program_icon = program_icon;
    // Copied out first: a watch borrow held across an await blocks the sender.
    let first = bubble.borrow_and_update().clone();
    let id = answers
        .show(&first)
        .await
        .context("showing the notification")?;
    let _ = tx.send(Cmd::PromptShown {
        prompt_id: prompt_id.to_string(),
        serial,
        id,
    });
    let mut replaced = false;
    let answered = async {
        loop {
            tokio::select! {
                // An answer first: an update must not bring back a bubble
                // that already has one.
                biased;
                answer = answers.next_for(id) => return answer,
                // The branch is off once the slot is gone; the wait goes on.
                Ok(()) = bubble.changed() => {
                    let mut next = bubble.borrow_and_update().clone();
                    next.replaces_id = id;
                    replaced = true;
                    match answers.show(&next).await {
                        Ok(shown) if shown == id => {}
                        // The bubble was gone when the update reached the
                        // server, which made a new one (mako does). What
                        // ended the old one is on its way here.
                        Ok(shown) => {
                            close_notifications(bus, vec![shown]);
                            return answers.next_for(id).await;
                        }
                        // The bubble on screen keeps its old text.
                        Err(e) => warn!("updating a prompt notification: {e}"),
                    }
                }
            }
        }
    };
    let answer = tokio::time::timeout(wait, answered)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(answers::Answer::closed);
    if replaced {
        // The answer may have crossed an update, and servers that reuse the
        // id (dunst) then show the bubble again with nothing listening to it.
        close_notifications(bus, vec![id]);
    }
    Ok(answer)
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

/// The collapsed "N more prompts waiting" notification. Actionable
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
            // An answer first, as for a prompt.
            biased;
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
    use tokio_stream::StreamExt as _;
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

    /// It delays the bubble by [`ICON_WAIT`], and the end of the runtime not
    /// at all: this test would never return.
    #[tokio::test]
    async fn a_lookup_that_never_ends_costs_the_icon_and_not_the_question() {
        let asked = std::time::Instant::now();
        let icon = icon_in_time(|| loop {
            std::thread::park();
        });
        assert_eq!(icon.await, None);
        assert!(asked.elapsed() < 10 * ICON_WAIT, "{:?}", asked.elapsed());
        let icon = icon_in_time(|| Some("file:///usr/x.png".into()));
        assert_eq!(icon.await.as_deref(), Some("file:///usr/x.png"));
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

        let deadline = notifier.waiting.back().unwrap().deadline_unix_ms;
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

    /// A question of a daemon that asks once per program.
    fn question(prompt_id: &str, connections: u32) -> proto::PromptEvent {
        proto::PromptEvent {
            waiting_connections: connections,
            process_count: 1,
            ..prompt(prompt_id)
        }
    }

    fn updated(prompt_id: &str, connections: u32) -> proto::PromptEvent {
        proto::PromptEvent {
            state: proto::PromptState::Updated as i32,
            ..question(prompt_id, connections)
        }
    }

    fn resolved(prompt_id: &str) -> proto::PromptEvent {
        proto::PromptEvent {
            prompt_id: prompt_id.into(),
            state: proto::PromptState::Resolved as i32,
            ..Default::default()
        }
    }

    /// The next Notify call, whichever bubble it is for.
    async fn next_notify(calls: &mut mpsc::UnboundedReceiver<Message>) -> NotifyArgs {
        let call = next_call(calls, "Notify").await.expect("no Notify call");
        call.body().deserialize().unwrap()
    }

    /// The next bubble with buttons that answer a prompt.
    async fn next_prompt_notify(calls: &mut mpsc::UnboundedReceiver<Message>) -> NotifyArgs {
        loop {
            let args = next_notify(calls).await;
            if args.3 != t("overflow_title") {
                return args;
            }
        }
    }

    async fn next_closed(calls: &mut mpsc::UnboundedReceiver<Message>) -> u32 {
        let call = next_call(calls, "CloseNotification")
            .await
            .expect("no CloseNotification call");
        call.body().deserialize().unwrap()
    }

    /// Handles `count` "bubble shown" reports as the main loop does, and
    /// returns the server's id for each prompt.
    async fn shown(
        notifier: &mut PromptNotifier,
        rx: &mut mpsc::UnboundedReceiver<Cmd>,
        count: usize,
    ) -> HashMap<String, u32> {
        let mut ids = HashMap::new();
        while ids.len() < count {
            let cmd = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
            if let Some(Cmd::PromptShown {
                prompt_id,
                serial,
                id,
            }) = cmd.expect("no bubble was shown")
            {
                notifier.on_prompt_shown(&prompt_id, serial, id);
                ids.insert(prompt_id, id);
            }
        }
        ids
    }

    #[tokio::test]
    async fn an_update_changes_the_bubble_in_place_without_a_sound() {
        let Some(bus) = private_bus() else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        let (server, mut calls) = fake_server(&bus, None).await;
        let tray = connect(&bus).await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut notifier = PromptNotifier::new(tx, tray.clone());

        notifier.on_prompt(&question("1", 1));
        let first = next_notify(&mut calls).await;
        assert_eq!(first.1, 0);
        assert!(!first.6.contains_key("suppress-sound"));
        let id = shown(&mut notifier, &mut rx, 1).await["1"];

        // Nothing new to read, so nothing is sent: the next call is the one
        // for fifty connections.
        notifier.on_prompt(&updated("1", 1));
        tokio::task::yield_now().await;
        notifier.on_prompt(&updated("1", 50));
        let second = next_notify(&mut calls).await;
        assert_eq!(second.1, id, "the same bubble");
        assert!(second.4.contains("Connections waiting: 50"), "{}", second.4);
        assert_eq!((&first.3, &first.5), (&second.3, &second.5));
        assert_eq!(
            bool::try_from(second.6["suppress-sound"].try_clone().unwrap()),
            Ok(true)
        );

        // The replaced bubble still answers.
        server
            .emit_signal(
                Some(tray.unique_name().unwrap().clone()),
                "/org/freedesktop/Notifications",
                "org.freedesktop.Notifications",
                "ActionInvoked",
                &(id, model::KEY_NOT_NOW),
            )
            .await
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
        let Ok(Some(Cmd::PromptResult { serial, answer, .. })) = result else {
            panic!("no answer: {result:?}");
        };
        assert_eq!(
            (answer.key.as_str(), answer.addressed),
            (model::KEY_NOT_NOW, true)
        );
        assert!(notifier.on_prompt_result("1", serial));

        // The user is done with it: an update does not bring it back.
        notifier.on_prompt(&updated("1", 51));
        assert!(notifier.active.is_empty() && notifier.waiting.is_empty());
    }

    /// Four programs ask at once. The fourth used to stay behind the overflow
    /// bubble until it timed out, even after the others were answered.
    #[tokio::test]
    async fn a_waiting_prompt_takes_the_slot_of_one_that_ended() {
        let Some(bus) = private_bus() else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        let (_server, mut calls) = fake_server(&bus, None).await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut notifier = PromptNotifier::new(tx, connect(&bus).await);
        for n in 1..=5 {
            notifier.on_prompt(&question(&n.to_string(), 1));
        }
        let ids = shown(&mut notifier, &mut rx, 3).await;
        for _ in 0..3 {
            next_prompt_notify(&mut calls).await;
        }
        // More connections join one that has no bubble yet.
        notifier.on_prompt(&updated("4", 7));

        // Answered in the app: its bubble closes and "4" comes up, with the
        // numbers it has now.
        notifier.on_prompt(&resolved("2"));
        assert_eq!(next_closed(&mut calls).await, ids["2"]);
        let promoted = next_prompt_notify(&mut calls).await;
        assert_eq!(promoted.1, 0, "a new bubble");
        assert!(
            promoted.4.contains("Connections waiting: 7"),
            "{}",
            promoted.4
        );
        assert_eq!(notifier.waiting.len(), 1);
        assert_eq!(*notifier.overflow.as_ref().unwrap().borrow(), 1);

        // The bubble of a prompt that is over still hands in a click that
        // crossed the close, once.
        let serial = notifier.active["2"].serial;
        assert!(notifier.on_prompt_result("2", serial));
        assert!(!notifier.on_prompt_result("2", serial));

        // Dismissing a bubble frees a slot as well, and nothing waits then.
        let serial = notifier.active["1"].serial;
        assert!(notifier.on_prompt_result("1", serial));
        assert!(notifier.active.contains_key("5"));
        assert!(notifier.waiting.is_empty() && notifier.overflow.is_none());
    }

    #[tokio::test]
    async fn a_prompt_that_ends_while_it_waits_never_gets_a_bubble() {
        let Some(bus) = private_bus() else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut notifier = PromptNotifier::new(tx, connect(&bus).await);
        for n in 1..=5 {
            notifier.on_prompt(&question(&n.to_string(), 1));
        }
        notifier.on_prompt(&resolved("4"));
        assert_eq!(notifier.waiting.len(), 1);
        notifier.on_prompt(&resolved("1"));
        assert!(notifier.active.contains_key("5"));
        assert!(!notifier.active.contains_key("4"));

        // The daemon went away with its prompts, waiting ones included.
        notifier.on_prompt(&question("6", 1));
        assert_eq!(notifier.waiting.len(), 1);
        notifier.on_disconnect();
        assert!(notifier.active.is_empty() && notifier.waiting.is_empty());
    }

    /// The daemon's timer stands still while the machine sleeps. The tray used
    /// to close the bubble on waking up and to ignore what joined the prompt
    /// after that.
    #[tokio::test]
    async fn a_prompt_past_its_deadline_keeps_its_bubble_until_the_daemon_ends_it() {
        let Some(bus) = private_bus() else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        let (_server, mut calls) = fake_server(&bus, None).await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut notifier = PromptNotifier::new(tx, connect(&bus).await);
        for n in 1..=4 {
            notifier.on_prompt(&question(&n.to_string(), 1));
        }
        let ids = shown(&mut notifier, &mut rx, 3).await;
        for _ in 0..3 {
            next_prompt_notify(&mut calls).await;
        }

        notifier.reclaim_expired(now_unix_ms() + 3_600_000);
        assert_eq!((notifier.active.len(), notifier.waiting.len()), (3, 1));
        let mut joined = updated("1", 9);
        joined.deadline_unix_ms = now_unix_ms() - 3_600_000;
        notifier.on_prompt(&joined);
        let bubble = next_prompt_notify(&mut calls).await;
        assert_eq!(bubble.1, ids["1"]);
        assert!(bubble.4.contains("Connections waiting: 9"), "{}", bubble.4);
        assert!(
            bubble.7 > 50_000,
            "it would close again at once: {}",
            bubble.7
        );

        notifier.on_prompt(&resolved("1"));
        assert_eq!(next_closed(&mut calls).await, ids["1"]);
    }

    /// Without the end of each prompt the tray cannot tell which of the
    /// waiting ones were answered in the app.
    #[tokio::test]
    async fn prompts_per_destination_stay_behind_the_overflow_bubble() {
        let Some(bus) = private_bus() else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut notifier = PromptNotifier::new(tx, connect(&bus).await);
        for n in 1..=4 {
            notifier.on_prompt(&prompt(&n.to_string()));
        }
        let serial = notifier.active["1"].serial;
        assert!(notifier.on_prompt_result("1", serial));
        assert!(!notifier.active.contains_key("4"));
        assert_eq!(notifier.waiting.len(), 1);
    }

    #[tokio::test]
    async fn the_waiting_prompts_are_bounded() {
        let Some(bus) = private_bus() else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut notifier = PromptNotifier::new(tx, connect(&bus).await);
        for n in 0..2 * model::MAX_WAITING_PROMPTS {
            notifier.on_prompt(&question(&n.to_string(), 1));
        }
        assert_eq!(notifier.active.len(), model::MAX_ACTIONABLE_NOTIFICATIONS);
        assert_eq!(notifier.waiting.len(), model::MAX_WAITING_PROMPTS);
    }

    /// The bubble's server is still answering its first Notify call when the
    /// prompt ends: the bubble has no id to close yet.
    #[tokio::test]
    async fn a_bubble_shown_after_its_prompt_ended_is_closed() {
        let Some(bus) = private_bus() else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        let (_server, mut calls) = fake_server(&bus, None).await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut notifier = PromptNotifier::new(tx, connect(&bus).await);
        notifier.on_prompt(&question("1", 1));
        notifier.on_prompt(&resolved("1"));
        let id = shown(&mut notifier, &mut rx, 1).await["1"];
        assert_eq!(next_closed(&mut calls).await, id);
    }

    /// The user closes the bubble while an update is on its way. dunst then
    /// shows the bubble again under the same id, mako makes a new one: both
    /// would stay on screen with buttons nothing listens to.
    #[tokio::test]
    async fn a_dismissal_that_crosses_an_update_leaves_no_bubble() {
        for new_id in [false, true] {
            let Some(bus) = private_bus() else {
                eprintln!("skipped: dbus-daemon is not available");
                return;
            };
            let server = zbus::connection::Builder::address(bus.address.as_str())
                .name("org.freedesktop.Notifications")
                .build()
                .await
                .unwrap();
            let mut stream = zbus::MessageStream::from(&server);
            let (closed_tx, mut closed) = mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Some(Ok(call)) = stream.next().await {
                    let header = call.header();
                    match header.member().map(|m| m.as_str()) {
                        Some("Notify") => {
                            let args: NotifyArgs = call.body().deserialize().unwrap();
                            let id = match args.1 {
                                0 => 1u32,
                                replaced => {
                                    server
                                        .emit_signal(
                                            header.sender().cloned(),
                                            "/org/freedesktop/Notifications",
                                            "org.freedesktop.Notifications",
                                            "NotificationClosed",
                                            &(replaced, 2u32),
                                        )
                                        .await
                                        .unwrap();
                                    replaced + u32::from(new_id)
                                }
                            };
                            server.reply(&header, &(id,)).await.unwrap();
                        }
                        Some("CloseNotification") => {
                            let id: u32 = call.body().deserialize().unwrap();
                            server.reply(&header, &()).await.unwrap();
                            let _ = closed_tx.send(id);
                        }
                        _ => {}
                    }
                }
            });
            let (tx, mut rx) = mpsc::unbounded_channel();
            let mut notifier = PromptNotifier::new(tx, connect(&bus).await);
            notifier.on_prompt(&question("1", 1));
            shown(&mut notifier, &mut rx, 1).await;
            notifier.on_prompt(&updated("1", 2));

            let on_screen = 1 + u32::from(new_id);
            let close = async { while closed.recv().await != Some(on_screen) {} };
            tokio::time::timeout(Duration::from_secs(5), close)
                .await
                .expect("the bubble stays on screen");
            let Some(Cmd::PromptResult { answer, .. }) = rx.recv().await else {
                panic!("the wait did not end");
            };
            assert_eq!(answer.key, model::KEY_CLOSED);
        }
    }
}
