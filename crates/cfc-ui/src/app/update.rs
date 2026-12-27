//! How the application reacts to a message or a key press.

use cfc_client::{asking::AskWith, proto};
use iced::{keyboard, Task};
use tracing::{debug, info};

use super::{
    asks_for_admin, decide_blocked, delete_rule, fetch_blocked, fetch_rules, fetch_status,
    list_inbound, now_ms, prompt_label, raise_window, reopen_window, set_inbound, set_paused,
    should_raise, submit_verdict, upsert_rule, App, DaemonState, KeyPress, Message, NotSwitched,
    OnceDecided, PromptCard, Tab, COMES_FORWARD, CONFIRM_MS, LIVE_CAP, PROMPT_ARM_MS,
    RULES_REFRESH_EVERY_TICKS, STATUS_FAILURES_BEFORE_DEAD,
};
use crate::editor::{
    build_rule_from_editor, prompt_answer, saved_rule_summary, scope_covers_prompt, toggled_rule,
    RuleEditor, Source,
};
use crate::format;
use crate::i18n::{t, t_fmt};
use crate::incoming::{self, Setup};
use crate::one_app;
use crate::views::{self, blocked::Section, prompts::PromptAction, rule_table};
use colony_ui::preferences::Change;

impl App {
    /// Whether the tray asks in front of whatever the user is doing.
    fn tray_window_asks(&self) -> bool {
        self.config.ask_with == AskWith::Window && (self.tray_asks)()
    }

    fn come_forward(&mut self) -> Task<Message> {
        self.tab = Tab::Prompts;
        self.prefs_open = false;
        // The cards take the place of whatever was about to be clicked, or
        // typed into.
        self.disarm_buttons();
        self.hold_keys();
        raise_window()
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        let before = self.surroundings();
        let task = self.react(message);
        if self.surroundings() != before {
            self.disarm_buttons();
        }
        if !self.shows_prompts() {
            self.shown = None;
        } else if self.shown.is_none() {
            self.shown = (self.say_shown)();
        }
        task
    }

    fn react(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::TabSelected(tab) => {
                self.tab = tab;
                self.prefs_open = false;
                if tab == Tab::Blocked && self.connected() {
                    // Read again, in the daemon's order.
                    self.blocked = None;
                    return self.fetch_blocked_task();
                }
                self.inbound_confirm_off = None;
                if tab == Tab::Incoming && self.inbound_setup.is_none() {
                    self.inbound_list = None;
                    return self.read_inbound();
                }
                Task::none()
            }
            Message::Reconnect => {
                self.retry_attempts = 0;
                self.connect_task()
            }
            Message::HandshakeDone(Ok(data)) => {
                self.now_ms = now_ms();
                self.pause_shown_at_ms = self.now_ms;
                self.daemon = DaemonState::Connected;
                self.set_status(data.status);
                self.rules = data.rules;
                self.status_failures = 0;
                self.retry_attempts = 0;
                self.retry_at_ms = None;
                self.stream_trouble = false;
                self.log.prune(self.now_ms);
                info!("connected to daemon");
                if self.tab == Tab::Incoming || self.inbound_setup.is_some() {
                    // The ids of the list ended with the last daemon.
                    return self.read_inbound();
                }
                Task::none()
            }
            Message::HandshakeDone(Err(e)) => {
                self.mark_failed(e);
                Task::none()
            }
            Message::RulesLoaded(Ok(rules)) => {
                self.rules = rules;
                Task::none()
            }
            Message::RulesLoaded(Err(e)) => {
                self.log.warn(
                    t_fmt("log_list_rules_failed", &[("error", &e)]),
                    self.now_ms,
                );
                Task::none()
            }
            Message::DeleteRule(id) => {
                // Two-step: the first click arms, the second (within
                // CONFIRM_MS) actually deletes.
                let armed = self.pending_delete.as_ref().is_some_and(|(pending, at)| {
                    *pending == id && self.now_ms.saturating_sub(*at) <= CONFIRM_MS
                });
                if !armed {
                    self.pending_delete = Some((id, self.now_ms));
                    return Task::none();
                }
                self.pending_delete = None;
                let socket = self.socket_path.clone();
                Task::perform(delete_rule(socket, id), Message::RuleDeleted)
            }
            Message::RuleDeleted(Ok((id, done))) if done.deleted => {
                self.read_only = None;
                self.rules.retain(|r| r.id != id);
                self.log.info(t("log_rule_deleted"), self.now_ms);
                if !done.note.is_empty() {
                    self.log.warn(done.note, self.now_ms);
                }
                Task::none()
            }
            Message::RuleDeleted(Ok(_)) => {
                self.log.warn(t("log_rule_already_gone"), self.now_ms);
                Task::none()
            }
            Message::RuleDeleted(Err(e)) => {
                self.note_denial(&e);
                self.log
                    .error(t_fmt("log_delete_failed", &[("error", &e)]), self.now_ms);
                Task::none()
            }
            Message::StatusLoaded(Ok(s)) => {
                // A timed pause ran out, or another client resumed.
                if self.status.as_ref().is_some_and(|old| old.paused) && !s.paused {
                    self.pause_shown_at_ms = self.now_ms;
                }
                self.set_status(s);
                self.status_failures = 0;
                self.stream_trouble = false;
                Task::none()
            }
            Message::StatusLoaded(Err(e)) => {
                // A single miss is a hiccup; two in a row means the daemon
                // is gone and the "connected" badge would be a lie.
                self.status_failures = self.status_failures.saturating_add(1);
                if self.status_failures >= STATUS_FAILURES_BEFORE_DEAD {
                    self.mark_failed(e);
                }
                Task::none()
            }
            Message::StatusTick => {
                self.now_ms = now_ms();
                self.housekeeping();
                if !self.connected() {
                    return Task::none();
                }
                self.status_ticks = self.status_ticks.wrapping_add(1);
                let mut tasks = vec![Task::perform(
                    fetch_status(self.socket_path.clone()),
                    Message::StatusLoaded,
                )];
                if self.status_ticks.is_multiple_of(RULES_REFRESH_EVERY_TICKS) {
                    tasks.push(Task::perform(
                        fetch_rules(self.socket_path.clone()),
                        Message::RulesLoaded,
                    ));
                }
                if self.tab == Tab::Blocked {
                    tasks.push(self.fetch_blocked_task());
                }
                if self.stayed_back
                    && self.editor.is_none()
                    && self.prompts.iter().any(PromptCard::answerable)
                    && self.config.raise_on_prompt
                    // Whatever `ask_with` says now: the tray read it at its start.
                    && !(self.tray_asks)()
                {
                    // It crashed, was quit, or its window kept failing.
                    self.stayed_back = false;
                    tasks.push(self.come_forward());
                }
                Task::batch(tasks)
            }
            Message::DeadlineTick => {
                self.now_ms = now_ms();
                self.housekeeping();
                Task::none()
            }
            Message::RetryTick => {
                self.now_ms = now_ms();
                self.housekeeping();
                match self.retry_at_ms {
                    Some(at) if self.now_ms >= at => self.connect_task(),
                    _ => Task::none(),
                }
            }
            Message::StreamConnected => {
                self.stream_trouble = false;
                Task::none()
            }
            Message::LiveEvent(ev) => {
                self.stream_trouble = false;
                self.session.record(&ev);
                self.live.push_front(ev);
                while self.live.len() > LIVE_CAP {
                    self.live.pop_back();
                }
                if self.live_frozen.is_some() {
                    self.live_new = self.live_new.saturating_add(1);
                }
                Task::none()
            }
            Message::LiveStreamEnded(e) => {
                // cfc-client reconnects on its own with a capped backoff;
                // surface it once as connection state, not as footer spam.
                self.stream_trouble = true;
                info!("live stream interrupted: {e}");
                Task::none()
            }
            Message::PromptStreamConnected => {
                self.stream_trouble = false;
                // A card kept from before the gap may be about a prompt that
                // ended during it, and nothing will say so any more.
                let edited = self.editor.as_ref().and_then(|ed| ed.prompt_id.clone());
                self.retire_cards(|card| {
                    card.submitting || edited.as_ref() == Some(&card.event.prompt_id)
                });
                self.sync_key_target();
                Task::none()
            }
            Message::PromptEvent(ev) => {
                // No desktop notification here: the tray owns prompt
                // notifications now - two bubbles per prompt would train
                // users to ignore them. The GUI shows its card either way.
                self.stream_trouble = false;
                if ev.state() == proto::PromptState::Resolved {
                    self.prompt_resolved(&ev.prompt_id);
                    return Task::none();
                }
                // In place: the shown connection and program never change, so
                // neither does what a button means. The same prompt may also
                // come again as it was, when the daemon resends the open ones.
                if let Some(card) = self
                    .prompts
                    .iter_mut()
                    .find(|card| card.event.prompt_id == ev.prompt_id)
                {
                    if ev.revision > card.event.revision {
                        card.event = ev;
                    }
                    return Task::none();
                }
                // Late news about a card answered or expired here.
                if ev.state() == proto::PromptState::Updated {
                    return Task::none();
                }
                // The arming deadline is measured from now, not from the
                // last tick, which can be two seconds old.
                self.now_ms = now_ms();
                // A prompt is a held-open connection with a deadline on it;
                // a card the user only sees if they happen to be looking at
                // the right tab is not an ask, it is a countdown they lose.
                // With the prompt window the tray asks, in front of whatever
                // the user is doing. Without a tray nobody would.
                let wanted = self.config.raise_on_prompt
                    && should_raise(self.prompts.len(), self.editor.is_some());
                let raise = wanted && !self.tray_window_asks();
                if self.prompts.is_empty() {
                    self.stayed_back = wanted && !raise;
                }
                let mut card = PromptCard::new(ev, self.now_ms);
                card.focus_count = self.focus_count;
                self.prompts.push(card);
                self.sync_key_target();
                let icons = self.load_icons();
                if raise {
                    Task::batch([self.come_forward(), icons])
                } else {
                    icons
                }
            }
            Message::PromptStreamEnded(e) => {
                // An installed app whose binary an upgrade replaced is told
                // here that it no longer answers prompts.
                self.note_denial(&e);
                self.stream_trouble = true;
                self.prompts.clear();
                self.detach_orphaned_editor();
                info!("prompt stream interrupted: {e}");
                Task::none()
            }
            Message::TogglePromptDetails(prompt_id) => {
                if let Some(card) = self
                    .prompts
                    .iter_mut()
                    .find(|p| p.event.prompt_id == prompt_id)
                {
                    card.details_open = !card.details_open;
                }
                Task::none()
            }
            Message::CustomizePromptRule(prompt_id) => {
                let Some(card) = self
                    .prompts
                    .iter()
                    .find(|p| p.event.prompt_id == prompt_id && p.armed(self.now_ms))
                else {
                    return Task::none();
                };
                let mut editor = RuleEditor::from_prompt(&card.event);
                editor.grouped_prompt = self.groups_prompts();
                self.now_ms = now_ms();
                editor.armed_at_ms = self.now_ms.saturating_add(PROMPT_ARM_MS);
                self.editor = Some(editor);
                self.tab = Tab::Rules;
                Task::none()
            }
            Message::SubmitVerdict {
                prompt_id,
                action,
                scope,
                duration,
                inbound_from,
                keep_quiet,
            } => {
                // One verdict per card at a time. The card stays, disabled,
                // until the daemon confirms (see `settle_card`).
                let Some(card) = self
                    .prompts
                    .iter_mut()
                    .find(|p| p.event.prompt_id == prompt_id && p.answerable())
                else {
                    return Task::none();
                };
                card.submitting = true;
                let asks_for_admin = inbound_from != proto::InboundFrom::Unspecified
                    && action == proto::Action::Allow
                    && views::prompts::is_by_port(PromptAction::AllowLocal, &card.event);
                self.sync_key_target();
                if asks_for_admin {
                    self.log.info(t("log_waiting_for_admin"), self.now_ms);
                }
                let socket = self.socket_path.clone();
                let request = proto::VerdictRequest {
                    prompt_id,
                    action: action as i32,
                    duration: duration as i32,
                    persist_scope: scope,
                    duration_seconds: 0,
                    keep_quiet,
                    inbound_from: inbound_from as i32,
                };
                Task::perform(
                    submit_verdict(socket, request, false),
                    Message::VerdictSubmitted,
                )
            }
            Message::VerdictSubmitted(Ok(done)) if done.accepted => {
                self.read_only = None;
                let incoming = |card: &PromptCard| {
                    card.event.prompt_id == done.prompt_id
                        && views::prompts::is_inbound(&card.event)
                };
                let let_in = done.allowed && self.prompts.iter().any(incoming);
                self.settle_card(&done.prompt_id, true);
                // The daemon telling the user something true about the rule
                // it stored - today, that a user-writable binary was
                // hash-bound and a swapped file will prompt again. Shown in
                // the log line the verdict already earns; silence would
                // leave "always" quietly meaning less than it reads.
                if let Some(note) = done.note {
                    self.log.info(note, self.now_ms);
                }
                if let_in {
                    for line in self.other_firewalls() {
                        self.log.warn(line, self.now_ms);
                    }
                }
                if !done.wanted_rule {
                    return Task::none();
                }
                // A verdict may have persisted a rule; refresh so the Rules
                // tab shows it now rather than after some unrelated action.
                let socket = self.socket_path.clone();
                Task::perform(fetch_rules(socket), Message::RulesLoaded)
            }
            Message::VerdictSubmitted(Ok(done)) => {
                self.settle_card(&done.prompt_id, true);
                // The daemon had already answered this prompt itself. The
                // old code swallowed this, so the user believed they had
                // allowed something the timeout had actually decided.
                self.log.error(t("log_prompt_already_expired"), self.now_ms);
                Task::none()
            }
            Message::VerdictSubmitted(Err(failure)) => {
                self.note_denial(&failure.message);
                let key = if self.settle_card(&failure.prompt_id, failure.applied) {
                    "log_verdict_failed_pending"
                } else {
                    "log_verdict_failed"
                };
                self.log
                    .error(t_fmt(key, &[("error", &failure.message)]), self.now_ms);
                Task::none()
            }
            Message::OpenEditor => {
                self.editor = Some(RuleEditor::default());
                Task::none()
            }
            Message::EditExistingRule(id) => {
                if let Some(rule) = self.rules.iter().find(|r| r.id == id) {
                    self.editor = Some(RuleEditor::from_existing(rule));
                }
                Task::none()
            }
            Message::CloseEditor => {
                self.editor = None;
                Task::none()
            }
            Message::ToggleRuleEnabled(id) => {
                // Not from the last tick, which can be two seconds old.
                self.now_ms = now_ms();
                let pending = self.pending_enable.take().filter(|(pending, at)| {
                    *pending == id && self.now_ms.saturating_sub(*at) <= CONFIRM_MS
                });
                let Some(rule) = self.rules.iter_mut().find(|r| r.id == id) else {
                    return Task::none();
                };
                let updated = toggled_rule(rule);
                // The rows move when the list is read again, and a click meant
                // for another rule must not let other machines in.
                if RuleEditor::from_existing(&updated).lets_a_machine_in() {
                    match pending {
                        Some((_, armed_at)) if self.now_ms >= armed_at => {}
                        // The second click of a double click: the button has
                        // not moved, and nobody has read what it asks.
                        Some(early) => {
                            self.pending_enable = Some(early);
                            return Task::none();
                        }
                        None => {
                            let summary = saved_rule_summary(&updated);
                            let line = t_fmt("log_in_confirm_enable", &[("summary", &summary)]);
                            self.log.info(line, self.now_ms);
                            let armed_at = self.now_ms.saturating_add(PROMPT_ARM_MS);
                            self.pending_enable = Some((id, armed_at));
                            return Task::none();
                        }
                    }
                }
                // Optimistic: the row flips now, the next RulesLoaded (or
                // the RuleToggled result) re-reads the daemon's truth.
                rule.enabled = updated.enabled;
                if asks_for_admin(&updated, cfc_client::own_uid()) {
                    self.log.info(t("log_waiting_for_admin"), self.now_ms);
                }
                let socket = self.socket_path.clone();
                Task::perform(upsert_rule(socket, updated), Message::RuleToggled)
            }
            Message::RulesFilterChanged(s) => {
                self.rules_filter = s;
                Task::none()
            }
            Message::RulesSortBy(sort) => {
                self.rules_sort = sort;
                Task::none()
            }
            Message::ResizeRuleColumn(resize) => {
                let widths = &mut self.config.rule_columns;
                if rule_table::resize(widths, &mut self.rules_dragged, resize) {
                    self.save_preferences();
                }
                Task::none()
            }
            Message::LiveFilterChanged(s) => {
                self.live_filter = s;
                Task::none()
            }
            Message::LiveVerdictFilter(v) => {
                self.live_verdict = v;
                Task::none()
            }
            Message::ToggleLivePause => {
                if self.live_frozen.is_some() {
                    self.live_frozen = None;
                    self.live_new = 0;
                } else {
                    self.live_frozen = Some(self.live.iter().cloned().collect());
                    self.live_new = 0;
                }
                Task::none()
            }
            Message::MakeRuleFromEvent {
                exe,
                uid,
                src_ip,
                dst_ip,
                dst_port,
                protocol,
                direction,
            } => {
                self.editor = Some(RuleEditor::from_observed(
                    &exe, uid, &src_ip, &dst_ip, dst_port, protocol, direction,
                ));
                self.tab = Tab::Rules;
                Task::none()
            }
            Message::CopyText(s) => iced::clipboard::write(s),
            Message::DismissLogEntry(i) => {
                self.log.dismiss(i);
                Task::none()
            }
            Message::DismissAllLog => {
                self.log.clear();
                Task::none()
            }
            Message::Key(kp) => {
                self.now_ms = now_ms();
                self.handle_key(kp)
            }
            Message::WindowFocused => {
                // Focus may have been taken from a window the user was
                // typing in (a first prompt raises this one).
                self.now_ms = now_ms();
                self.focus_count = self.focus_count.wrapping_add(1);
                self.focused = true;
                self.pending_always = None;
                self.hold_keys();
                Task::none()
            }
            Message::WindowUnfocused => {
                self.focused = false;
                Task::none()
            }
            Message::Requested(request, waiting) => {
                waiting.is_shown();
                debug!(
                    ?request,
                    focused = self.focused,
                    "the app was started again"
                );
                let show = match request.tab() {
                    Some(tab) => self.update(Message::TabSelected(tab)),
                    None => Task::none(),
                };
                let activate = request.token().map(|token| {
                    let token = token.to_string();
                    iced::window::latest().and_then(move |id| {
                        let token = token.clone();
                        iced::window::run(id, move |window| one_app::activate(window, &token))
                    })
                });
                let time = async { tokio::time::sleep(COMES_FORWARD).await };
                // The click that asked for this may be a double one.
                self.disarm_buttons();
                Task::batch([
                    show,
                    raise_window(),
                    activate.map_or_else(Task::none, Task::discard),
                    Task::perform(time, |()| Message::HasComeForward),
                ])
            }
            Message::HasComeForward => {
                if self.focused {
                    Task::none()
                } else {
                    reopen_window()
                }
            }
            Message::TogglePaused => {
                let current = self.status.as_ref().map(|s| s.paused).unwrap_or(false);
                if self.pause_pending || (!current && !self.pause_armed()) {
                    return Task::none();
                }
                self.pause_pending = true;
                self.log.info(t("log_waiting_for_admin"), self.now_ms);
                let socket = self.socket_path.clone();
                Task::perform(set_paused(socket, !current), Message::PausedSet)
            }
            Message::PausedSet(Ok((paused, resume_at_unix_ms))) => {
                self.read_only = None;
                self.pause_pending = false;
                if !paused {
                    self.now_ms = now_ms();
                    self.pause_shown_at_ms = self.now_ms;
                }
                if let Some(s) = &mut self.status {
                    s.paused = paused;
                    s.resume_at_unix_ms = resume_at_unix_ms;
                }
                if paused {
                    self.log.warn(
                        t_fmt(
                            "log_enforcement_paused",
                            &[(
                                "resume",
                                &format::format_resume_in(resume_at_unix_ms, self.now_ms),
                            )],
                        ),
                        self.now_ms,
                    );
                } else {
                    self.log.info(t("log_enforcement_resumed"), self.now_ms);
                }
                Task::none()
            }
            Message::PausedSet(Err(e)) => {
                self.note_denial(&e);
                self.pause_pending = false;
                self.log
                    .error(t_fmt("log_pause_failed", &[("error", &e)]), self.now_ms);
                Task::none()
            }
            Message::EditorName(s) => {
                if let Some(ed) = &mut self.editor {
                    ed.name = s;
                }
                Task::none()
            }
            Message::EditorAction(a) => {
                if let Some(ed) = &mut self.editor {
                    ed.action = a;
                }
                Task::none()
            }
            Message::EditorDuration(d, seconds) => {
                if let Some(ed) = &mut self.editor {
                    ed.duration = d;
                    ed.duration_seconds = seconds;
                }
                Task::none()
            }
            Message::EditorExe(s) => {
                if let Some(ed) = &mut self.editor {
                    ed.exe = s;
                }
                Task::none()
            }
            Message::EditorDstHost(s) => {
                if let Some(ed) = &mut self.editor {
                    ed.dst_host = s;
                }
                Task::none()
            }
            Message::EditorDstNet(s) => {
                if let Some(ed) = &mut self.editor {
                    ed.dst_net = s;
                }
                Task::none()
            }
            Message::EditorSource(source) => {
                if let Some(ed) = &mut self.editor {
                    ed.source = source;
                }
                Task::none()
            }
            Message::EditorSrcNet(s) => {
                if let Some(ed) = &mut self.editor {
                    ed.source = Source::Net;
                    ed.src_net = s;
                }
                Task::none()
            }
            Message::EditorDstPort(s) => {
                if let Some(ed) = &mut self.editor {
                    ed.dst_port = s;
                }
                Task::none()
            }
            Message::EditorProtocol(p) => {
                if let Some(ed) = &mut self.editor {
                    ed.protocol = p;
                }
                Task::none()
            }
            Message::SaveRule => {
                // The prompt may have expired since the last tick, or ended
                // while the editor was open on it: Save then stores a rule.
                self.retire_cards(|card| !card.resolved || card.submitting);
                self.detach_orphaned_editor();
                let Some(editor) = &mut self.editor else {
                    return Task::none();
                };
                if editor.saving.is_some() {
                    return Task::none();
                }
                self.saves_sent = self.saves_sent.wrapping_add(1);
                let save = self.saves_sent;
                // An answer without a rule: the scope fields say nothing.
                let once = editor.prompt_id.is_some() && editor.duration == proto::Duration::Once;
                let built = if once {
                    Ok(proto::RuleInfo::default())
                } else {
                    build_rule_from_editor(editor)
                };
                match built {
                    Ok(rule) => {
                        editor.validation = None;
                        // Said only once a request is on its way.
                        let admin_line = asks_for_admin(&rule, cfc_client::own_uid())
                            .then(|| t("log_waiting_for_admin"));
                        let socket = self.socket_path.clone();
                        if let Some(prompt_id) = editor.prompt_id.clone() {
                            let request = prompt_answer(editor, prompt_id.clone(), rule.scope);
                            // Held, not dropped, until the daemon answers:
                            // a dropped card closed this editor on the next
                            // tick and took a failed save's banner with it.
                            let Some(card) = self
                                .prompts
                                .iter_mut()
                                .find(|c| c.event.prompt_id == prompt_id && c.answerable())
                            else {
                                return Task::none();
                            };
                            // Save answers the waiting flow with the editor's
                            // action, which is only what the user asked for
                            // when the rule covers that flow. An Allow
                            // narrowed to the LAN must not let the prompted
                            // connection to the internet out.
                            let covered = |s| scope_covers_prompt(s, &card.event);
                            if !once && !request.persist_scope.as_ref().is_some_and(covered) {
                                editor.prompt_id = None;
                                let line = t_fmt(
                                    "editor_rule_misses_prompt",
                                    &[("prompt", &prompt_label(&card.event))],
                                );
                                editor.validation = Some(line.clone());
                                self.log.warn(line, self.now_ms);
                                return Task::none();
                            }
                            editor.saving = Some(save);
                            card.submitting = true;
                            self.sync_key_target();
                            if let Some(line) = admin_line {
                                self.log.info(line, self.now_ms);
                            }
                            Task::perform(submit_verdict(socket, request, !once), move |result| {
                                Message::PromptRuleSaved(save, result)
                            })
                        } else {
                            editor.saving = Some(save);
                            if let Some(line) = admin_line {
                                self.log.info(line, self.now_ms);
                            }
                            Task::perform(upsert_rule(socket, rule), move |result| {
                                Message::RuleSaved(save, result)
                            })
                        }
                    }
                    Err(e) => {
                        // Also in the footer: the banner sits at the bottom
                        // of the form and can be below the fold, which made
                        // Save look like it did nothing.
                        self.log
                            .error(t_fmt("log_save_rule_failed", &[("error", &e)]), self.now_ms);
                        editor.validation = Some(e);
                        Task::none()
                    }
                }
            }
            Message::PromptRuleSaved(save, Ok(done)) if done.accepted => {
                if self.saving_editor(save).is_some() {
                    self.editor = None;
                }
                self.update(Message::VerdictSubmitted(Ok(done)))
            }
            Message::PromptRuleSaved(save, Ok(done)) => {
                // The daemon had already answered the prompt, so it applied
                // nothing and stored nothing. Keep what the user built as a
                // plain new rule instead of closing the editor on it.
                let task = self.update(Message::VerdictSubmitted(Ok(done)));
                self.detach_orphaned_editor();
                if let Some(ed) = self.saving_editor(save) {
                    ed.saving = None;
                    ed.validation = Some(t("editor_prompt_expired_in_flight").into());
                }
                task
            }
            Message::PromptRuleSaved(save, Err(failure)) => {
                // The editor stays open with the error. If the answer was
                // applied the card is gone, and the editor then turns into a
                // plain new rule the user can save again.
                self.settle_card(&failure.prompt_id, failure.applied);
                self.detach_orphaned_editor();
                self.update(Message::RuleSaved(save, Err(failure.message)))
            }
            Message::RuleSaved(save, Ok(line)) => {
                self.read_only = None;
                // Say what was stored: closing the editor in silence read
                // as accepted whatever scope the rule ended up with.
                self.log.info(line, self.now_ms);
                if self.saving_editor(save).is_some() {
                    self.editor = None;
                }
                let socket = self.socket_path.clone();
                Task::perform(fetch_rules(socket), Message::RulesLoaded)
            }
            Message::BlockedLoaded(Ok(programs)) => {
                self.show_blocked(programs);
                self.load_icons()
            }
            Message::IconLoaded(exe, icon) => {
                self.icons.loaded(&exe, icon);
                Task::none()
            }
            Message::BlockedLoaded(Err(e)) => {
                self.log.warn(
                    t_fmt("log_list_blocked_failed", &[("error", &e)]),
                    self.now_ms,
                );
                Task::none()
            }
            Message::DecideBlocked {
                id,
                action,
                inbound_from,
            } => {
                let Some(program) = self.blocked.iter().flatten().find(|p| p.id == id) else {
                    return Task::none();
                };
                if !self.blocked_deciding.insert(id.clone()) {
                    return Task::none();
                }
                if action == proto::Action::Allow && views::blocked::asks_for_admin(program) {
                    self.log.info(t("log_waiting_for_admin"), self.now_ms);
                }
                let said = self.said_once_decided(program, action, inbound_from);
                let socket = self.socket_path.clone();
                Task::perform(
                    decide_blocked(socket, id.clone(), action, inbound_from, said),
                    move |result| Message::BlockedDecided(id.clone(), result),
                )
            }
            Message::BlockedDecided(id, result) => {
                self.blocked_deciding.remove(&id);
                match result {
                    Ok(lines) => {
                        self.read_only = None;
                        for line in lines {
                            self.log.info(line, self.now_ms);
                        }
                        if let Some(mut rest) = self.blocked.clone() {
                            rest.retain(|p| p.id != id);
                            self.show_blocked(rest);
                        }
                    }
                    Err(e) => {
                        self.note_denial(&e);
                        self.log.error(
                            t_fmt("log_decide_blocked_failed", &[("error", &e)]),
                            self.now_ms,
                        );
                    }
                }
                // Either way: the rule list may have changed, and a refused
                // entry may be gone.
                let socket = self.socket_path.clone();
                Task::batch([
                    Task::perform(fetch_rules(socket), Message::RulesLoaded),
                    self.fetch_blocked_task(),
                ])
            }
            Message::ReadInbound => self.read_inbound(),
            Message::InboundListed(result) => {
                self.now_ms = now_ms();
                self.inbound_reading = false;
                match result {
                    Ok(list) => {
                        let before = self.inbound_list.take();
                        let before = before.map(|(list, _)| list.listeners).unwrap_or_default();
                        if let Some(setup) = &mut self.inbound_setup {
                            setup.follow(&before, &list.listeners, &self.rules);
                            setup.hold(self.now_ms);
                        }
                        self.inbound_list_error = None;
                        self.inbound_list = Some((list, self.now_ms));
                    }
                    Err(e) => self.inbound_list_error = Some(e),
                }
                Task::none()
            }
            Message::OpenInboundSetup => {
                if !self.can_switch_inbound() {
                    return Task::none();
                }
                self.now_ms = now_ms();
                self.inbound_confirm_off = None;
                let mut setup = Setup::default();
                setup.was_on = incoming::is_on(self.inbound());
                setup.hold(self.now_ms);
                self.inbound_setup = Some(setup);
                // The choices start from what listens now.
                self.inbound_list = None;
                self.read_inbound()
            }
            Message::CloseInboundSetup => {
                if self.inbound_switching {
                    return Task::none();
                }
                self.inbound_setup = None;
                Task::none()
            }
            Message::KeepInboundOpen(id, from) => {
                if let Some(setup) = self.open_inbound_setup() {
                    setup.choose(id, from);
                }
                Task::none()
            }
            Message::KeepInboundForGood(id) => {
                if let Some(setup) = self.open_inbound_setup() {
                    setup.toggle_for_good(id);
                }
                Task::none()
            }
            Message::AcceptInboundLoss(id) => {
                if let Some(setup) = self.open_inbound_setup() {
                    setup.toggle_loss(id);
                }
                Task::none()
            }
            Message::SwitchInboundOn => {
                let list = self.inbound_list.clone();
                let can = self.switches_are_armed() && self.inbound_list_error.is_none();
                let request = self
                    .open_inbound_setup()
                    .zip(list.filter(|_| can))
                    .filter(|(setup, (list, _))| setup.is_ready(list))
                    .map(|(setup, (list, _))| {
                        setup.error = None;
                        setup.request(&list)
                    });
                match request {
                    Some(request) => self.switch_inbound(request),
                    None => Task::none(),
                }
            }
            Message::AskSwitchInboundOff(ask) => {
                let ask = ask && self.can_switch_inbound();
                self.now_ms = now_ms();
                self.inbound_confirm_off = ask.then(|| self.now_ms.saturating_add(PROMPT_ARM_MS));
                Task::none()
            }
            Message::SwitchInboundOff => {
                let confirmed = self.inbound_confirm_off.is_some_and(|at| self.now_ms >= at);
                if !confirmed || !self.switches_are_armed() {
                    return Task::none();
                }
                self.inbound_confirm_off = None;
                self.switch_inbound(proto::SetInboundRequest::default())
            }
            Message::InboundSwitched(on, result) => {
                self.now_ms = now_ms();
                self.inbound_switching = false;
                match result {
                    Ok(done) => {
                        self.read_only = None;
                        self.inbound_switched(on, done)
                    }
                    Err(NotSwitched::OffUntilBoot(why)) => {
                        self.read_only = None;
                        let line = t_fmt("log_in_off_until_boot", &[("error", &why)]);
                        self.log.warn(line, self.now_ms);
                        // The page says "Blocked" until the next status.
                        let status = fetch_status(self.socket_path.clone());
                        Task::perform(status, Message::StatusLoaded)
                    }
                    Err(NotSwitched::Failed(e)) => {
                        self.note_denial(&e);
                        let line = t_fmt("log_in_failed", &[("error", &e)]);
                        self.log.error(line, self.now_ms);
                        let Some(setup) = self.inbound_setup.as_mut().filter(|_| on) else {
                            return Task::none();
                        };
                        // The choices stay. What listens may have changed, which
                        // is one of the reasons.
                        setup.error = Some(e);
                        Task::batch([self.read_inbound(), panel_to_top()])
                    }
                }
            }
            Message::TogglePreferences => {
                self.prefs_open = !self.prefs_open;
                self.prefs_category = 0;
                self.theme_toast = false;
                Task::none()
            }
            Message::PreferencesCategory(index) => {
                self.prefs_category = index.min(views::preferences::CATEGORY_COUNT - 1);
                Task::none()
            }
            Message::ToggleSection(key) => {
                if !self.prefs_expanded.remove(key) {
                    self.prefs_expanded.insert(key.to_string());
                }
                Task::none()
            }
            Message::Preference(change) => {
                // Records it and puts it into effect; the next frame shows it.
                self.config.standard.update(change);
                if matches!(change, Change::Theme { .. }) {
                    self.theme_toast = true;
                }
                self.save_preferences();
                Task::none()
            }
            Message::SetLanguage(language) => {
                self.config.language = language;
                language.apply();
                self.save_preferences();
                Task::none()
            }
            Message::ToggleRaiseOnPrompt => {
                self.config.raise_on_prompt = !self.config.raise_on_prompt;
                self.save_preferences();
                Task::none()
            }
            Message::SetAskWith(choice) => {
                self.config.ask_with = choice;
                self.save_preferences();
                Task::none()
            }
            Message::DismissToast => {
                self.theme_toast = false;
                Task::none()
            }
            Message::RuleSaved(save, Err(e)) => {
                self.note_denial(&e);
                if let Some(ed) = self.saving_editor(save) {
                    ed.saving = None;
                    ed.validation = Some(e.clone());
                }
                self.log
                    .error(t_fmt("log_save_rule_failed", &[("error", &e)]), self.now_ms);
                Task::none()
            }
            Message::RuleToggled(result) => {
                match result {
                    Ok(line) => {
                        self.read_only = None;
                        self.log.info(line, self.now_ms);
                    }
                    Err(e) => {
                        self.note_denial(&e);
                        self.log.error(
                            t_fmt("log_toggle_rule_failed", &[("error", &e)]),
                            self.now_ms,
                        );
                    }
                }
                // The optimistic flip may disagree with the daemon; re-read
                // the truth either way.
                let socket = self.socket_path.clone();
                Task::perform(fetch_rules(socket), Message::RulesLoaded)
            }
        }
    }

    /// Reads what listens, unless a reading is on its way: the daemon refuses
    /// a second one of the same user.
    fn read_inbound(&mut self) -> Task<Message> {
        if self.inbound_reading || self.inbound().is_none() || !self.connected() {
            return Task::none();
        }
        self.inbound_reading = true;
        Task::perform(
            list_inbound(self.socket_path.clone()),
            Message::InboundListed,
        )
    }

    /// Whether a click may switch anything: the buttons have stood still.
    fn switches_are_armed(&self) -> bool {
        self.can_switch_inbound() && self.now_ms >= self.buttons_armed_at_ms
    }

    /// Whether the daemon has the switch, knows its state, and is not busy
    /// with it.
    fn can_switch_inbound(&self) -> bool {
        let buttons = incoming::buttons(self.connected(), self.inbound());
        buttons.usable && !self.inbound_switching
    }

    /// The panel, when something in it may be changed: not while the daemon
    /// switches, nor just after its rows came.
    fn open_inbound_setup(&mut self) -> Option<&mut Setup> {
        let held = self.inbound_switching || self.inbound_reading;
        let now = self.now_ms;
        let setup = self.inbound_setup.as_mut().filter(|_| !held);
        setup.filter(|setup| now >= setup.armed_at_ms)
    }

    fn switch_inbound(&mut self, request: proto::SetInboundRequest) -> Task<Message> {
        self.inbound_switching = true;
        self.log.info(t("log_waiting_for_admin"), self.now_ms);
        let on = request.on;
        Task::perform(
            set_inbound(self.socket_path.clone(), request),
            move |result| Message::InboundSwitched(on, result),
        )
    }

    /// Says what the kernel does now, whatever was asked.
    fn inbound_switched(&mut self, on: bool, done: proto::SetInboundResponse) -> Task<Message> {
        if let (Some(status), Some(inbound)) = (&mut self.status, done.inbound) {
            status.inbound = Some(inbound);
        }
        if !done.losses.is_empty() {
            self.log.warn(t("log_in_losses"), self.now_ms);
            let setup = self.inbound_setup.get_or_insert_default();
            setup.refused_for(done.losses);
            setup.hold(self.now_ms);
            // sshd may have been started since, and is not in the list then.
            return Task::batch([self.read_inbound(), panel_to_top()]);
        }
        let state = self.inbound().map(|inbound| inbound.state());
        match (on, state) {
            (true, Some(proto::InboundState::On)) => {
                self.log.info(t("log_in_on"), self.now_ms);
                for line in self.other_firewalls() {
                    self.log.warn(line, self.now_ms);
                }
            }
            (false, Some(proto::InboundState::Off)) => {
                self.log.info(t("log_in_off"), self.now_ms);
            }
            _ => self.log.warn(self.incoming_state(), self.now_ms),
        }
        if on {
            self.inbound_setup = None;
        }
        let rules = Task::perform(fetch_rules(self.socket_path.clone()), Message::RulesLoaded);
        Task::batch([rules, self.read_inbound()])
    }

    /// What to say about a blocked program once its rule is stored.
    pub(super) fn said_once_decided(
        &self,
        program: &proto::BlockedProgram,
        action: proto::Action,
        inbound_from: proto::InboundFrom,
    ) -> OnceDecided {
        use views::blocked::{path_label, receiver_label, section};
        if section(program) == Section::Outgoing {
            let action = format::action_label(action as i32);
            let summary = format!("{action} {}", path_label(program));
            let duration = t("duration_always");
            let vars = [("summary", &*summary), ("duration", duration)];
            return OnceDecided {
                saved: t_fmt("log_rule_saved", &vars),
                ..Default::default()
            };
        }
        let allows = action == proto::Action::Allow;
        let inbound = self.inbound();
        let filtered = inbound.is_some_and(cfc_client::incoming::filters);
        let key = match (allows, inbound_from) {
            (true, proto::InboundFrom::LocalNetwork) => "log_in_allowed_local",
            (true, _) => "log_in_allowed_anywhere",
            (false, _) if filtered => "log_in_blocked",
            (false, _) => "log_in_blocked_later",
        };
        let mut after = Vec::new();
        if allows {
            after.extend(self.other_firewalls());
        }
        // Everybody still gets in, or fewer than the rule says.
        if inbound.is_some_and(|i| i.state() != proto::InboundState::On) {
            after.push(self.incoming_state());
        }
        OnceDecided {
            saved: t_fmt(key, &[("name", &receiver_label(program, action))]),
            after,
        }
    }

    /// What the kernel does with incoming connections, for the status log.
    fn incoming_state(&self) -> String {
        let said = incoming::headline(self.connected(), self.inbound());
        t_fmt("log_in_state", &[("state", said.title)])
    }

    /// Said after an Allow about an incoming connection: another firewall may
    /// still refuse what the user was just told is allowed.
    fn other_firewalls(&self) -> Vec<String> {
        let inbound = self.status.as_ref().and_then(|s| s.inbound.as_ref());
        let names = inbound.into_iter().flat_map(|i| &i.other_input_filters);
        let say = |name: &String| {
            let name = cfc_client::convert::display_safe(name);
            t_fmt("incoming_other_firewall", &[("name", &name)])
        };
        names.map(say).collect()
    }

    fn fetch_blocked_task(&self) -> Task<Message> {
        Task::perform(
            fetch_blocked(self.socket_path.clone()),
            Message::BlockedLoaded,
        )
    }

    /// The open editor, if it is the one that sent save number `save`. A
    /// result for an editor the user has closed or replaced since must not
    /// close, unblock or annotate the one open now.
    fn saving_editor(&mut self, save: u64) -> Option<&mut RuleEditor> {
        self.editor.as_mut().filter(|ed| ed.saving == Some(save))
    }

    /// Keyboard shortcuts. The subscription only delivers key presses no
    /// widget consumed, so a focused text input still swallows its own
    /// typing.
    pub(super) fn handle_key(&mut self, kp: KeyPress) -> Task<Message> {
        use keyboard::key::Named;

        // A held key repeats; only a fresh press is an answer.
        if kp.repeat {
            return Task::none();
        }
        // A modifier pressed alone types nothing, and Shift pressed again is
        // how most people start the second Shift+A.
        if matches!(
            kp.key,
            keyboard::Key::Named(
                Named::Shift
                    | Named::Control
                    | Named::Alt
                    | Named::AltGraph
                    | Named::Super
                    | Named::Meta
                    | Named::Hyper
                    | Named::CapsLock
                    | Named::NumLock
                    | Named::ScrollLock
                    | Named::Fn
                    | Named::FnLock
                    | Named::Symbol
                    | Named::SymbolLock
            )
        ) {
            return Task::none();
        }
        // Only the very next key press can confirm a Shift verdict key.
        let confirming = self.pending_always.take();

        // Preferences cover the tabs, the prompt cards included: only Esc
        // applies, and it closes them.
        if self.prefs_open {
            return match kp.key {
                keyboard::Key::Named(Named::Escape) => self.update(Message::TogglePreferences),
                _ => Task::none(),
            };
        }

        // While the editor is open only Esc/Enter apply - everything else
        // would fire under the user's fingers mid-form.
        if let Some(editor) = &self.editor {
            let armed = self.now_ms >= editor.armed_at_ms;
            return match kp.key {
                keyboard::Key::Named(Named::Escape) => self.update(Message::CloseEditor),
                keyboard::Key::Named(Named::Enter) if editor.lets_a_machine_in() => {
                    self.log.info(t("log_in_keys_cannot_save"), self.now_ms);
                    Task::none()
                }
                keyboard::Key::Named(Named::Enter) if armed => self.update(Message::SaveRule),
                _ => Task::none(),
            };
        }

        match kp.key {
            keyboard::Key::Named(Named::Escape)
                if self.tab == Tab::Incoming
                    && (self.inbound_setup.is_some() || self.inbound_confirm_off.is_some()) =>
            {
                self.inbound_confirm_off = None;
                self.update(Message::CloseInboundSetup)
            }
            keyboard::Key::Named(Named::Escape) => {
                // Nothing to close: clear whatever is nagging in the footer.
                self.pending_delete = None;
                self.log.clear();
                Task::none()
            }
            keyboard::Key::Character(ref c) => {
                // Only bare keys and Shift are ours. Ctrl+A is "select all"
                // out of habit, and Alt and Super chords belong to the
                // desktop; none of them may answer a prompt.
                if kp.modifiers.control() || kp.modifiers.alt() || kp.modifiers.logo() {
                    self.hold_keys();
                    return Task::none();
                }
                let letter = c.to_lowercase();
                // The verdict keys only work where the card they answer is on
                // screen.
                if let Some(choice) =
                    verdict_key(&letter, kp.modifiers.shift()).filter(|_| self.tab == Tab::Prompts)
                {
                    return self.answer_key_target(choice, confirming);
                }
                match letter.as_str() {
                    "1" | "2" | "3" | "4" | "5" | "6" => {
                        let place = usize::from(letter.as_bytes()[0] - b'1');
                        match self.tabs().get(place) {
                            Some(tab) => self.update(Message::TabSelected(*tab)),
                            None => {
                                self.hold_keys();
                                Task::none()
                            }
                        }
                    }
                    _ => {
                        self.hold_keys();
                        Task::none()
                    }
                }
            }
            // Space, Enter, Backspace, Tab, arrows: typing too.
            _ => {
                self.hold_keys();
                Task::none()
            }
        }
    }

    /// Holds the verdict keys off for [`PROMPT_ARM_MS`] from now: the window
    /// just took focus, or a key that is not a shortcut, Esc or a modifier
    /// says the user is typing, most likely for the window they thought had
    /// focus. A focus steal by the first prompt otherwise turned the next "a"
    /// of a sentence into an answer.
    fn hold_keys(&mut self) {
        let until = self.now_ms.saturating_add(PROMPT_ARM_MS);
        if let Some((_, armed_at)) = &mut self.key_target {
            *armed_at = (*armed_at).max(until);
        }
    }

    /// Answers the top card, the one marked as the keyboard target, with
    /// the same verdict the matching button would submit. Does nothing while
    /// the target is disarmed (see [`App::sync_key_target`]).
    ///
    /// It used to answer the newest prompt, which is the bottom card and
    /// often below the fold: the user read the card at the top, pressed
    /// Shift+A, and wrote an always-allow rule for a program they never saw.
    ///
    /// A program-scoped choice on a flow with no executable path has no
    /// honest verdict (see `verdict_for`), so it degrades to the one-off
    /// answer of the same action rather than doing nothing: the user
    /// pressed Shift+D to stop a connection, and stopping it is the part
    /// that matters.
    ///
    /// A verdict that stores a standing rule needs its key pressed twice in
    /// a row on the same card, `confirming` being the first press, and a
    /// card that arrived while the window had focus (see
    /// [`PromptCard::focus_count`]). One stray Shift+A must not write
    /// "always allow" for a program nobody read.
    fn answer_key_target(
        &mut self,
        choice: PromptAction,
        confirming: Option<(String, PromptAction, i64)>,
    ) -> Task<Message> {
        match self.key_answer(choice, confirming) {
            Some(answer) => self.update(answer),
            None => Task::none(),
        }
    }

    /// The answer [`Self::answer_key_target`] sends, if any.
    pub(super) fn key_answer(
        &mut self,
        choice: PromptAction,
        confirming: Option<(String, PromptAction, i64)>,
    ) -> Option<Message> {
        self.sync_key_target();
        if !self
            .key_target
            .as_ref()
            .is_some_and(|(_, armed_at)| self.now_ms >= *armed_at)
        {
            // A press that answered nothing is typing too.
            self.hold_keys();
            return None;
        }
        let card = self.key_target_card()?;
        let inbound = views::prompts::is_inbound(&card.event);
        if inbound && choice.allows() {
            // The other machine picks the moment its card appears. A letter of
            // a sentence must not let it in, whatever has the focus.
            self.log.info(t("log_in_keys_cannot_allow"), self.now_ms);
            return None;
        }
        let ev = &card.event;
        let focused_on_arrival = card.focus_count == self.focus_count;
        let choice = match choice {
            PromptAction::BlockOnce if inbound => PromptAction::BlockForNow {
                quiet_secs: self.status.as_ref().map_or(0, |s| s.quiet_seconds),
            },
            choice => choice,
        };
        let fallback = if choice.allows() {
            PromptAction::AllowOnce
        } else {
            PromptAction::BlockOnce
        };
        let verdict = views::prompts::verdict_for(choice, ev)
            .or_else(|| views::prompts::verdict_for(fallback, ev))?;
        let prompt_id = ev.prompt_id.clone();
        if verdict.stores_rule() {
            if !focused_on_arrival {
                let line = t_fmt(
                    "log_always_needs_button",
                    &[(
                        "consequence",
                        &views::prompts::action_consequence(choice, ev),
                    )],
                );
                self.log.info(line, self.now_ms);
                return None;
            }
            let confirmed = confirming.is_some_and(|(id, first, at)| {
                id == prompt_id && first == choice && self.now_ms.saturating_sub(at) <= CONFIRM_MS
            });
            if !confirmed {
                let key = if choice == PromptAction::AllowProgram {
                    "log_confirm_allow_program"
                } else {
                    "log_confirm_block_program"
                };
                let line = t_fmt(
                    key,
                    &[(
                        "consequence",
                        &views::prompts::action_consequence(choice, ev),
                    )],
                );
                self.pending_always = Some((prompt_id, choice, self.now_ms));
                self.log.info(line, self.now_ms);
                return None;
            }
        }
        Some(Message::SubmitVerdict {
            prompt_id,
            action: verdict.action,
            scope: verdict.scope,
            duration: verdict.duration,
            inbound_from: verdict.inbound_from,
            keep_quiet: verdict.keep_quiet,
        })
    }
}

/// What there is to say about a try to switch on stands at the top of the
/// panel, and the button that sent it below every row.
fn panel_to_top() -> Task<Message> {
    use iced::widget::{operation::snap_to, scrollable::RelativeOffset};
    snap_to(views::incoming::scrolled(), RelativeOffset::START)
}

/// The answer a verdict key gives: for the shown connection alone, for the
/// program with Shift. Never "block for now", which refuses more than what is
/// on screen without a second press to confirm it. An incoming connection has
/// answers of its own (see `App::key_answer`): D is "not now" there.
pub(super) fn verdict_key(letter: &str, shift: bool) -> Option<PromptAction> {
    match (letter, shift) {
        ("a", false) => Some(PromptAction::AllowOnce),
        ("a", true) => Some(PromptAction::AllowProgram),
        ("d", false) => Some(PromptAction::BlockOnce),
        ("d", true) => Some(PromptAction::BlockProgram),
        _ => None,
    }
}
