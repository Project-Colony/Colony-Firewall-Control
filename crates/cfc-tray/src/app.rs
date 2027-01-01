//! The main loop: polls the daemon, follows its prompt stream, and carries
//! out what the menu, the prompt window and the notifications ask for.

use anyhow::Context as _;
use cfc_client::asking::{self, AskWith};
use cfc_client::{proto, Client, StreamItem};
use ksni::TrayMethods as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::{Stream, StreamExt as _};
use tracing::{debug, info, warn};

use crate::asker::{Asker, Watched};
use crate::i18n::{t, t_fmt};
use crate::model::{self, Asked, DaemonView, Notifications, NotifyGate, PromptChoice, Reaction};
use crate::notify::{
    notify_brief, notify_last, notify_pending, probe_actions_supported, PromptNotifier,
};
use crate::prefs::TrayPreferences;
use crate::tray::{Cmd, TrayApp};
use crate::{icon, theme, window};

/// GetStatus poll cadence, reachable or not. Failures ride the same
/// ticker, so an absent daemon costs one connect attempt every 3s, never
/// a tight loop.
const POLL_INTERVAL: Duration = Duration::from_secs(3);

/// The GUI binary, resolved via PATH. The environment (including
/// `CFC_SOCKET`) is inherited, so the GUI talks to the same daemon.
const GUI_BIN: &str = "colony-firewall";

pub fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// One GetStatus round-trip. Keeps the client across polls and drops it
/// on any failure so the next tick reconnects from scratch.
async fn poll_once(client: &mut Option<Client>, socket: &Path) -> DaemonView {
    if client.is_none() {
        match Client::connect(socket).await {
            Ok(c) => *client = Some(c),
            Err(e) => {
                debug!("connect failed: {e}");
                return DaemonView::Unreachable {
                    hint: model::unreachable_hint(&e),
                };
            }
        }
    }
    let c = client.as_mut().expect("connected above");
    match c.status().await {
        Ok(s) => s.into(),
        Err(e) => {
            debug!("GetStatus failed: {e}");
            *client = None;
            DaemonView::Unreachable {
                hint: model::unreachable_hint(&e),
            }
        }
    }
}

/// Poll, notify if warranted, push the new view into the tray. Returns
/// `false` when the tray service is gone and the loop should end.
///
/// `generic_notify` gates the count notification: it stays on while the tray
/// has no way to ask about a prompt itself, so users never get both the
/// question and the generic notice for the same prompt.
async fn refresh(
    handle: &ksni::Handle<TrayApp>,
    client: &mut Option<Client>,
    socket: &Path,
    gate: &mut NotifyGate,
    was_reachable: &mut Option<bool>,
    notifier: &mut PromptNotifier,
    generic_notify: bool,
) -> bool {
    let view = poll_once(client, socket).await;

    let up = matches!(view, DaemonView::Reachable { .. });
    if *was_reachable != Some(up) {
        match &view {
            DaemonView::Unreachable { hint } => warn!("daemon unreachable: {hint}"),
            _ => info!("daemon reachable"),
        }
        *was_reachable = Some(up);
    }

    if let DaemonView::Reachable {
        prompts_pending,
        quiet_seconds,
        ..
    } = view
    {
        notifier.quiet_seconds = quiet_seconds;
        if generic_notify && gate.on_poll(prompts_pending, now_unix_ms()) {
            notify_pending(prompts_pending);
        }
    }

    handle.update(|t| t.view = view).await.is_some()
}

/// Ask the daemon to pause (`duration_secs`, 0 = daemon default) or
/// resume, on a task of its own: the daemon asks polkit first, and the
/// password dialog may stay open for up to two minutes, during which the
/// main loop must keep showing prompts. The outcome comes back as
/// [`Cmd::PauseDone`].
fn spawn_set_paused(
    tx: mpsc::UnboundedSender<Cmd>,
    socket: PathBuf,
    paused: bool,
    duration_secs: u32,
) {
    tokio::spawn(async move {
        let verb = if paused { "pause" } else { "resume" };
        let result = async {
            let mut client = Client::connect_interactive(&socket).await?;
            client.set_paused(paused, duration_secs).await
        }
        .await;
        let _ = tx.send(Cmd::PauseDone(match result {
            Ok(resp) => {
                debug!(
                    paused = resp.paused,
                    resume_at_unix_ms = resp.resume_at_unix_ms,
                    "{verb} acknowledged"
                );
                Ok(())
            }
            Err(e) => {
                warn!("{verb} failed: {e}");
                Err(model::pause_failed_body(paused, &e))
            }
        }));
    });
}

/// Launches the GUI, with `flag` when it is to open on one of its tabs,
/// detached: resolved via PATH, environment (including `CFC_SOCKET`)
/// inherited. When one is open already, the new one tells it and ends.
/// `token` is the one a Wayland compositor gave for the click. A reaper
/// thread waits on the child so it never lingers as a zombie while the tray
/// keeps running.
fn open_gui(flag: Option<&str>, token: Option<String>) {
    use std::process::{Command, Stdio};
    match Command::new(GUI_BIN)
        .args(flag)
        .envs(token.map(|token| ("XDG_ACTIVATION_TOKEN", token)))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(mut child) => {
            info!(pid = child.id(), "launched {GUI_BIN}");
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
        Err(e) => {
            warn!("launching {GUI_BIN}: {e} (is it installed and on PATH?)");
            // A log line is not feedback. Every route into the GUI - the tray
            // icon, the "N prompts waiting" item, the "Details" button on a
            // prompt bubble - failed by doing *nothing at all*, which reads as
            // a broken tray rather than a missing binary. Found the same way
            // as everything else here: by clicking it and watching nothing
            // happen.
            notify_brief(t_fmt("cannot_open_gui", &[("program", GUI_BIN)]));
        }
    }
}

/// Sends the verdict for one answered prompt on a task of its own, and says
/// what became of it in a brief notification. The daemon replies once the
/// rule is stored, which may take it 10 s, and the main loop must keep showing
/// prompts meanwhile.
fn spawn_submit(socket: PathBuf, prompt_id: String, choice: PromptChoice, asked: Asked) {
    tokio::spawn(async move {
        if let Some(body) = submit_prompt_verdict(&socket, &prompt_id, choice, &asked).await {
            notify_brief(body);
        }
    });
}

/// Sends the verdict and returns what to tell the user about it. Late answers
/// (the daemon already applied its default) and failures are said; a created
/// rule is confirmed. Allow/Deny once and "Not now" succeed silently.
async fn submit_prompt_verdict(
    socket: &Path,
    prompt_id: &str,
    choice: PromptChoice,
    asked: &Asked,
) -> Option<String> {
    // A RuleScope with an empty exe_path matches EVERYTHING. As a deny that
    // is a machine with no network; as an allow it is a firewall that permits
    // every program on the system. Both persisted choices are refused here
    // rather than only the block one - the buttons are not offered for
    // prompts whose exe cannot scope a rule, but a notification server is not
    // something to trust that far.
    let Some(request) = model::verdict_request(prompt_id, choice, asked) else {
        warn!(
            prompt_id,
            ?choice,
            ?asked,
            "an answer this prompt does not offer was ignored"
        );
        return None;
    };
    let lets_in = matches!(
        choice,
        PromptChoice::AllowLocal | PromptChoice::AllowAnywhere
    );
    let answered = async {
        // The ordinary 5 s are over before a slow disk has stored the rule,
        // and a rule that exists would be reported as a failure. A rule about
        // a port waits for a password as well.
        let stores_rule = request.persist_scope.is_some() || request.inbound_from != 0;
        let mut client = if stores_rule {
            Client::connect_interactive(socket).await?
        } else {
            Client::connect(socket).await?
        };
        let outcome = client.answer_prompt(request).await?;
        // Which other firewalls may refuse what was just let in. The rule is
        // stored whether or not the daemon answers this, so it has the
        // ordinary 5 s.
        let mut others = Vec::new();
        if lets_in && outcome.accepted {
            if let Ok(mut client) = Client::connect(socket).await {
                let inbound = client.status().await.ok().and_then(|s| s.inbound);
                others = inbound.unwrap_or_default().other_input_filters;
            }
        }
        Ok((outcome, others))
    };
    match answered.await {
        Ok((o, other_firewalls)) if o.accepted => {
            debug!(prompt_id, ?choice, "verdict accepted");
            // Both persisted choices confirm. Allow now grants standing
            // access, so saying so is what makes an accidental click
            // something the user can notice and undo.
            //
            // Confirming on `accepted` alone was a lie waiting to happen: the
            // verdict reaching the connection and the rule reaching the disk
            // are separate outcomes, and a full or read-only /var/lib leaves
            // the first true and the second false. Announcing a standing rule
            // that does not exist is worse than announcing nothing - the user
            // stops watching for the prompt that will come back.
            if o.rule_persisted == Some(false) {
                warn!(prompt_id, ?choice, "no rule was saved");
                let why = o.persist_error.as_deref();
                return Some(model::rule_not_saved(choice, asked, why));
            }
            // `None` is a daemon that did not say - an older build, most
            // likely one not yet restarted after an upgrade. Reporting a loss
            // on silence would cry wolf on every single answer.
            //
            // The note is the daemon telling the user something true about the
            // rule it just stored: that a user-writable binary was hash-bound
            // and a swapped file will prompt again, or which rules still open
            // a port of a program that was blocked. Dropping it would leave
            // the confirmation quietly meaning less than it reads.
            let note = o.persist_note.as_deref();
            model::confirmation(choice, asked, note, &other_firewalls)
        }
        Ok(_) => {
            info!(prompt_id, "verdict too late - prompt already resolved");
            Some(t("verdict_too_late").into())
        }
        Err(e) => {
            warn!("submitting verdict: {e}");
            Some(model::verdict_failed_body(&e))
        }
    }
}

pub async fn run(sealed: std::io::Result<()>) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    if let Err(error) = sealed {
        warn!("could not seal the process ({error}); the daemon will treat this tray as read-only");
    }
    // The app's choices, as they were when the tray started.
    let prefs = TrayPreferences::load();
    prefs.apply_language();

    let socket = cfc_client::socket_path_from_env();
    info!(socket = %socket.display(), "starting colony-firewall-tray");

    let (tx, mut rx) = mpsc::unbounded_channel();
    // Notification wait tasks route their results over the same channel
    // as menu clicks.
    let handle_tx = tx.clone();
    let pause_tx = tx.clone();
    let probe_tx = tx.clone();
    // A pause or resume is waiting on the daemon (and maybe on a password
    // dialog); further clicks are ignored until it answers.
    let mut pause_in_flight = false;
    let asks = prefs.ask_with != AskWith::App;
    let tray = TrayApp {
        view: DaemonView::Connecting,
        asks,
        tx,
        icons: icon::all()
            .into_iter()
            .map(|p| ksni::Icon {
                width: p.width,
                height: p.height,
                data: p.argb,
            })
            .collect(),
        // Resolved before the tray registers, so the host's first
        // property read already sees it.
        icon_theme_path: theme::runtime_icon_theme_path(),
    };

    // assume_sni_available: at login this process may beat the desktop's
    // SNI host; wait for it (tray_unavailable logs) instead of dying. The
    // trade-off is that on a desktop with no SNI support at all the tray
    // waits forever - preferable for an autostarted helper.
    let handle = tray.assume_sni_available(true).spawn().await.context(
        "registering the tray on the session bus (no D-Bus session? \
             GNOME needs the AppIndicator extension for SNI trays)",
    )?;

    // Prompt bubbles are shown, answered and closed over this connection.
    let bus = zbus::Connection::session()
        .await
        .context("connecting to the session bus for notifications")?;

    // The first server to answer decides what notifications can do for the
    // rest of the run: a bubble per prompt with buttons when it advertises
    // "actions", else only the count of the waiting ones. Until one answers,
    // the poll ticker asks again, without starting one: at login the tray can
    // start before the desktop's notification server, which is often not
    // D-Bus activatable. Asked for even when the prompt window comes first,
    // because notifications take over from it. When prompts are only shown in
    // the app, there is no probe: the tray only shows its icon and menu.
    let mut notifications = Notifications::Unknown;
    if asks {
        let probe = probe_actions_supported(&bus, true).await;
        if let Err(e) = &probe {
            warn!("querying notification capabilities: {e} - asking again later");
        }
        notifications.learn(probe.ok());
    }
    info!(ask_with = ?prefs.ask_with, ?notifications, "how prompts are asked");
    let mut probe_in_flight = false;

    let prompt_window = if prefs.ask_with == AskWith::Window {
        window::app_beside_tray()
            .inspect_err(|e| warn!("finding the app's binary: {e}; using notifications"))
            .ok()
    } else {
        None
    };
    let mut asker = Asker::new(prompt_window, PromptNotifier::new(handle_tx, bus.clone()));

    // Subscribed to only while the tray can ask (see `Feed`).
    let mut feed: Option<Feed> = None;

    let mut client: Option<Client> = None;
    let mut gate = NotifyGate::default();
    let mut was_reachable: Option<bool> = None;
    // Set once the tray has said its binary was replaced under it.
    let mut told_replaced = false;
    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let bubbles_work = notifications == Notifications::Actionable;
        asker.set_bubbles_work(bubbles_work);
        let can_ask = asker.window_usable() || bubbles_work;
        if can_ask && feed.is_none() {
            feed = Some(Feed::subscribe(&socket));
        } else if !can_ask && feed.take().is_some() {
            warn!("no way left to ask about prompts; only counting them");
            asker.on_disconnect();
        }
        let generic = asks && !can_ask;
        tokio::select! {
            _ = ticker.tick() => {
                asker.notifier.reclaim_expired(now_unix_ms());
                if asks && notifications == Notifications::Unknown && !probe_in_flight {
                    probe_in_flight = true;
                    let (bus, tx) = (bus.clone(), probe_tx.clone());
                    tokio::spawn(async move {
                        let probe = probe_actions_supported(&bus, false).await;
                        if let Err(e) = &probe {
                            debug!("querying notification capabilities again: {e}");
                        }
                        let _ = tx.send(Cmd::Probed(probe.ok()));
                    });
                }
                // After an upgrade the daemon refuses this process: say so
                // instead of failing every answer and pause quietly.
                if !told_replaced
                    && std::fs::read_link("/proc/self/exe").is_ok_and(|exe| model::replaced_on_disk(&exe))
                {
                    told_replaced = true;
                    notify_brief(model::replaced_body());
                }
                if !refresh(&handle, &mut client, &socket, &mut gate, &mut was_reachable, &mut asker.notifier, generic).await {
                    break;
                }
            }
            item = next_prompt(&mut feed) => match item {
                Some(StreamItem::Connected) => info!("prompt stream subscribed"),
                Some(StreamItem::Event(ev)) => asker.on_prompt(&ev),
                Some(StreamItem::Disconnected(e)) => {
                    debug!("prompt stream lost: {e} (reconnecting)");
                    asker.on_disconnect();
                }
                // The resilient stream only ends when dropped; treat a
                // spurious end like a disconnect and subscribe again.
                None => {
                    warn!("prompt stream ended");
                    asker.on_disconnect();
                    feed = None;
                }
            },
            watched = asker.watch() => match watched {
                Watched::OpenApp(token) => open_gui(Some(asking::ANSWER_FLAG), token),
                // Whether the tray can still ask is looked at above.
                Watched::WindowEnded => {}
            },
            cmd = rx.recv() => match cmd {
                None => break,
                Some(Cmd::Quit) => {
                    info!("quit requested - the daemon keeps running");
                    let said = handle.update(|t| model::quit_body(&t.view, t.asks)).await;
                    handle.shutdown().await;
                    if let Some(body) = said.flatten() {
                        notify_last(body).await;
                    }
                    break;
                }
                Some(Cmd::OpenGui) => open_gui(None, None),
                Some(Cmd::OpenPrompts) => open_gui(Some(asking::ANSWER_FLAG), None),
                Some(Cmd::OpenIncoming) => open_gui(Some(asking::INCOMING_FLAG), None),
                Some(Cmd::Pause(_) | Cmd::Resume) if pause_in_flight => {
                    debug!("pause or resume already waiting; click ignored");
                }
                Some(Cmd::Pause(secs)) => {
                    pause_in_flight = true;
                    spawn_set_paused(pause_tx.clone(), socket.clone(), true, secs);
                }
                Some(Cmd::Resume) => {
                    pause_in_flight = true;
                    spawn_set_paused(pause_tx.clone(), socket.clone(), false, 0);
                }
                Some(Cmd::PauseDone(result)) => {
                    pause_in_flight = false;
                    if let Err(body) = result {
                        notify_brief(body);
                    }
                    // Refresh immediately so the menu flips to "Resume
                    // now" without waiting out the poll interval.
                    if !refresh(&handle, &mut client, &socket, &mut gate, &mut was_reachable, &mut asker.notifier, generic).await {
                        break;
                    }
                }
                Some(Cmd::PromptResult { prompt_id, serial, asked, answer }) => {
                    // Slot freed regardless of outcome, unless it is gone
                    // already or held by a newer bubble of this prompt.
                    let held = asker.notifier.on_prompt_result(&prompt_id, serial);
                    match model::reaction(&answer.key, answer.addressed, held) {
                        Reaction::Ignore => {}
                        Reaction::OpenApp => open_gui(Some(asking::ANSWER_FLAG), None),
                        Reaction::Submit(choice) => {
                            spawn_submit(socket.clone(), prompt_id, choice, asked);
                        }
                    }
                }
                Some(Cmd::PromptShown { prompt_id, serial, id }) => asker.notifier.on_prompt_shown(&prompt_id, serial, id),
                Some(Cmd::Probed(probe)) => {
                    probe_in_flight = false;
                    if notifications.learn(probe) {
                        info!("notification server with actions appeared; bubbles can answer prompts");
                    } else if notifications == Notifications::Generic {
                        info!("notification server has no actions; keeping the generic notification");
                    }
                }
                // The next over-cap prompt finds the bubble's task gone and
                // starts a new one; nothing to reset here.
                Some(Cmd::OverflowResult { key }) => {
                    if key == model::KEY_DEFAULT {
                        open_gui(Some(asking::ANSWER_FLAG), None);
                    }
                }
            }
        }
    }
    Ok(())
}

/// The prompt feed. Subscribing makes the daemon hold this uid's prompts
/// for the full prompt_timeout_secs instead of applying the no-subscriber
/// fast path - worth it exactly when the tray can ask about them, harmful when
/// it cannot.
struct Feed {
    prompts: Pin<Box<dyn Stream<Item = StreamItem<proto::PromptEvent>> + Send>>,
    /// Tells an open app that it need not come forward by itself.
    _asks: Option<std::fs::File>,
}

impl Feed {
    /// With updates, the tray follows each prompt to its end. An older daemon
    /// ignores the option and sends each prompt once.
    ///
    /// Incoming connections too: the prompt window subscribes to them itself,
    /// but the daemon asks nobody about them while only this tray is there and
    /// has not said that it can.
    const OPTIONS: proto::SubscribeRequest = proto::SubscribeRequest {
        updates: true,
        unattended: false,
        inbound: true,
    };

    fn subscribe(socket: &Path) -> Self {
        Self {
            prompts: Box::pin(cfc_client::stream_resilient_with(
                socket.to_path_buf(),
                Self::OPTIONS,
            )),
            _asks: asking::say_tray_asks(),
        }
    }
}

/// `next()` on the optional prompt stream; pends forever when there is
/// none (generic fallback mode), so the select loop needs no special
/// casing.
async fn next_prompt(feed: &mut Option<Feed>) -> Option<StreamItem<proto::PromptEvent>> {
    match feed {
        Some(feed) => feed.prompts.next().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The daemon refuses the two together, and a person clicks here.
    #[test]
    fn the_tray_asks_for_incoming_connections_as_a_person() {
        const { assert!(Feed::OPTIONS.inbound && !Feed::OPTIONS.unattended) }
    }

    /// The daemon may take 10 s to store a rule. The tray gave up after 5 s,
    /// only logged it, and the rule was there without a word.
    #[tokio::test(start_paused = true)]
    async fn an_answer_with_a_rule_outwaits_the_daemon_and_a_failure_is_said() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("cfc.sock");
        // A daemon that takes the call and never answers.
        let _listener = tokio::net::UnixListener::bind(&socket).unwrap();
        for (choice, waits) in [
            (PromptChoice::AllowAlways, cfc_client::INTERACTIVE_TIMEOUT),
            (PromptChoice::BlockAlways, cfc_client::INTERACTIVE_TIMEOUT),
            (PromptChoice::NotNow, cfc_client::REQUEST_TIMEOUT),
        ] {
            let asked = tokio::time::Instant::now();
            let asked_about = Asked {
                exe: "/usr/bin/curl".into(),
                ..Default::default()
            };
            let said = submit_prompt_verdict(&socket, "1", choice, &asked_about).await;
            let waited = asked.elapsed();
            assert!(
                waited >= waits && waited < waits + Duration::from_secs(1),
                "{choice:?}: {waited:?}"
            );
            let said = said.expect("a lost answer is said");
            assert!(said.contains("may not have been applied"), "{said}");
        }
    }
}
