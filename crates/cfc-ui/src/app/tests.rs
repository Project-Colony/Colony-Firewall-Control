use super::*;
use crate::editor::build_rule_from_editor;
use crate::editor::tests::{editor_with_scope, prompt_event};
use crate::status_log;

#[test]
fn backoff_is_bounded_between_three_and_five_seconds() {
    assert_eq!(backoff_secs(0), 3);
    assert_eq!(backoff_secs(1), 4);
    assert_eq!(backoff_secs(2), 5);
    assert_eq!(backoff_secs(50), 5);
    assert_eq!(backoff_secs(u32::MAX), 5);
}

/// Issue #46: "make rule" on a LIVE row must either send the rule or say
/// why not, and the rule it sends for an identified program must have
/// the CLI's scope (program, port, protocol), not a hostname or one IP.
#[test]
fn live_seeded_rule_is_sent_or_reported() {
    use proto::Protocol::{Icmp, Tcp, Udp};
    let rows: [(&str, &str, u32, proto::Protocol); 8] = [
        ("/usr/bin/curl", "93.184.216.34", 443, Tcp),
        ("/usr/bin/curl", "2001:db8::1", 443, Tcp),
        ("/usr/bin/curl", "9.9.9.9", 53, Udp),
        ("/usr/bin/curl", "93.184.216.34", 0, Icmp),
        (cfc_client::convert::UNKNOWN_EXE, "93.184.216.34", 443, Tcp),
        ("", "93.184.216.34", 443, Tcp),
        ("relative/path", "93.184.216.34", 443, Tcp),
        (
            cfc_client::convert::UNKNOWN_EXE,
            "",
            0,
            proto::Protocol::Unspecified,
        ),
    ];
    for (exe, dst_ip, dst_port, protocol) in rows {
        let (mut app, _) = App::new(Startup::default());
        let _ = app.update(Message::MakeRuleFromEvent {
            exe: exe.into(),
            uid: Some(1000),
            src_ip: "10.0.0.2".into(),
            dst_ip: dst_ip.into(),
            dst_port,
            protocol: protocol as i32,
            direction: 0,
        });
        let ed = app.editor.as_ref().expect("editor opened");
        if let Ok(rule) = build_rule_from_editor(ed) {
            let scope = rule.scope.unwrap();
            assert!(scope.dst_host.is_empty(), "{exe} {dst_ip}");
            if cfc_client::convert::exe_is_rule_scopable(exe) {
                assert_eq!(scope.exe_path, exe);
                assert!(scope.dst_net.is_empty(), "{exe} {dst_ip}");
                assert_eq!(scope.has_dst_port, dst_port != 0);
                assert!(scope.has_protocol);
            } else {
                assert!(scope.exe_path.is_empty(), "{exe:?} never reaches a rule");
            }
        }
        let errors_before = app
            .log
            .iter()
            .filter(|e| e.severity == status_log::Severity::Error)
            .count();
        let sent = app.update(Message::SaveRule).units();
        let errors = app
            .log
            .iter()
            .filter(|e| e.severity == status_log::Severity::Error)
            .count();
        assert!(
            sent == 1 || errors > errors_before,
            "{exe:?} {dst_ip}: Save neither sent the rule nor said why"
        );
    }
}

/// A new rule has no id, so every save that reaches the daemon stores
/// another copy: a second click during the password dialog left a
/// duplicate Allow behind the one the user later deleted.
#[test]
fn a_new_rule_is_sent_once_while_its_save_is_in_flight() {
    let (mut app, _) = App::new(Startup::default());
    app.editor = Some(editor_with_scope());
    assert_eq!(app.update(Message::SaveRule).units(), 1);
    let save = app.editor.as_ref().unwrap().saving.expect("in flight");
    assert_eq!(app.update(Message::SaveRule).units(), 0, "in flight");

    // A rule toggled in the list meanwhile reports on its own.
    let _ = app.update(Message::RuleToggled(Err("dialog dismissed".into())));
    assert_eq!(app.update(Message::SaveRule).units(), 0, "still in flight");
    let _ = app.update(Message::RuleToggled(Ok("rule saved".into())));
    assert!(app.editor.is_some(), "a toggle does not close the editor");

    let _ = app.update(Message::RuleSaved(save, Err("dialog dismissed".into())));
    assert!(app.editor.as_ref().unwrap().saving.is_none());
    assert_eq!(app.update(Message::SaveRule).units(), 1, "can be retried");
}

/// The user closed the editor during the password dialog and opened
/// another: the first save's result belongs to neither.
#[test]
fn a_save_result_reaches_only_the_editor_that_sent_it() {
    let (mut app, _) = App::new(Startup::default());
    app.editor = Some(editor_with_scope());
    let _ = app.update(Message::SaveRule);
    let first = app.editor.as_ref().unwrap().saving.unwrap();
    let _ = app.update(Message::CloseEditor);
    app.editor = Some(editor_with_scope());
    let _ = app.update(Message::SaveRule);

    let _ = app.update(Message::RuleSaved(first, Err("dismissed".into())));
    let open = app.editor.as_ref().unwrap();
    assert!(open.saving.is_some(), "its own save is still in flight");
    assert!(open.validation.is_none());
    let _ = app.update(Message::RuleSaved(first, Ok("rule saved".into())));
    assert!(app.editor.is_some(), "not closed by another save");
}

#[test]
fn which_saves_wait_on_the_administrator() {
    let asks = |ed: &RuleEditor| asks_for_admin(&build_rule_from_editor(ed).unwrap(), 1000);
    let mut ed = editor_with_scope();
    assert!(!asks(&ed));
    ed.exe.clear();
    ed.dst_port = "443".into();
    assert!(asks(&ed));
    ed.action = proto::Action::Deny;
    assert!(!asks(&ed));

    // Inbound, only a program of the user's own is free.
    let mut ed = editor_with_scope();
    ed.carried_scope.direction = proto::Direction::Inbound as i32;
    ed.carried_scope.has_direction = true;
    ed.carried_scope.has_uid = true;
    ed.carried_scope.uid = 1000;
    assert!(!asks(&ed));
    ed.carried_scope.uid = 33;
    assert!(asks(&ed), "another user's program");
    ed.enabled = false;
    assert!(!asks(&ed), "it opens nothing");
    ed.enabled = true;
    ed.action = proto::Action::Deny;
    assert!(!asks(&ed));
    // Outbound, the uid makes no difference.
    ed.action = proto::Action::Allow;
    ed.carried_scope.direction = proto::Direction::Outbound as i32;
    assert!(!asks(&ed));
}

#[test]
fn a_failed_connection_logs_the_actionable_reason_once() {
    let detail = "permission denied on /run/colony-firewall/cfc.sock - add your user to \
                  the colony-firewall group (sudo usermod -aG colony-firewall $USER) then \
                  log out and back in, or run as root";
    let mut log = StatusLog::default();
    // Four retry rounds against a daemon that stays down.
    for i in 0..4 {
        log.warn(format::unreachable_log_line(detail), 1_000 + i);
    }
    assert_eq!(log.len(), 1, "retries must coalesce, not scroll the ring");
    let entry = log.iter().next().unwrap();
    assert_eq!(entry.count, 4);
    assert!(entry.display().contains("colony-firewall group"));
    assert!(entry.display().ends_with("(x4)"));
}

#[test]
fn a_read_only_refusal_stays_on_screen_until_a_change_goes_through() {
    let (mut app, _) = App::new(Startup::default());
    // A dismissed polkit dialog says nothing about what the app may do.
    let _ = app.update(Message::PausedSet(Err(
        "authorization dialog dismissed (polkit action org.projectcolony.firewall.pause)".into(),
    )));
    assert!(app.read_only.is_none());

    let refusal = format!(
        "{}: /home/u/.local/share/colony/apps/colony-firewall-control-linux is not an \
         installed Colony Firewall app or tray. Firewall changes are accepted only from \
         the installed Colony Firewall app and tray, or from root (sudo cfc ...).",
        cfc_client::READ_ONLY_DENIAL
    );
    let _ = app.update(Message::RuleSaved(0, Err(refusal.clone())));
    let shown = app.read_only.clone().expect("the refusal is kept");
    assert!(shown.contains("is not an installed"), "{shown}");
    assert!(
        shown.ends_with("(sudo cfc ...)."),
        "the advice is cut: {shown}"
    );

    // A refused enable/disable toggle says the same.
    app.read_only = None;
    let _ = app.update(Message::RuleToggled(Err(refusal.clone())));
    assert!(app.read_only.is_some());

    // An upgraded app learns it from the prompt stream instead.
    app.read_only = None;
    let _ = app.update(Message::PromptStreamEnded(refusal));
    assert!(app.read_only.is_some());

    let _ = app.update(Message::PausedSet(Ok((false, 0))));
    assert!(app.read_only.is_none(), "a change went through");
}

#[test]
fn customization_waits_for_a_verdict_and_drops_stale_actions() {
    let (mut app, _) = App::new(Startup::default());
    let event = prompt_event();
    app.prompts.push(PromptCard::new(event.clone(), 0));
    let task = app.update(Message::CustomizePromptRule(event.prompt_id.clone()));
    assert_eq!(task.units(), 0, "opening the editor issues no verdict RPC");
    assert_eq!(app.prompts.len(), 1, "the prompt remains pending");
    assert_eq!(
        app.editor.as_ref().unwrap().prompt_id.as_ref(),
        Some(&event.prompt_id)
    );
    let _ = app.update(Message::PromptStreamEnded("disconnected".into()));
    assert!(app.prompts.is_empty());
    assert!(
        app.editor.as_ref().unwrap().prompt_id.is_none(),
        "the edits stay, as a plain rule"
    );
    assert_eq!(
        app.update(Message::CustomizePromptRule(event.prompt_id))
            .units(),
        0
    );
    assert!(app.editor.as_ref().unwrap().prompt_id.is_none());
}

#[test]
fn an_expired_prompt_keeps_its_customization_as_a_new_rule() {
    let (mut app, _) = App::new(Startup::default());
    let event = prompt_event();
    app.prompts.push(PromptCard::new(event.clone(), 0));
    let mut editor = RuleEditor::from_prompt(&event);
    editor.name = "careful".into();
    app.editor = Some(editor);
    app.now_ms = event.deadline_unix_ms + 1;
    app.housekeeping();
    assert!(app.prompts.is_empty());
    let editor = app.editor.as_ref().expect("the edits are kept");
    assert!(editor.prompt_id.is_none());
    assert_eq!(editor.name, "careful");
    // Save now stores the rule instead of answering a dead prompt.
    assert_eq!(app.update(Message::SaveRule).units(), 1);
}

/// "curl may reach the LAN only" must not let the prompted connection to
/// the internet out.
#[test]
fn a_narrowed_customization_leaves_the_flow_it_excludes_to_its_card() {
    let (mut app, _) = App::new(Startup::default());
    let event = prompt_event();
    app.prompts.push(PromptCard::new(event.clone(), 0));
    let _ = app.update(Message::CustomizePromptRule(event.prompt_id.clone()));
    let _ = app.update(Message::EditorDstNet("10.0.0.0/8".into()));

    assert_eq!(app.update(Message::SaveRule).units(), 0, "no verdict sent");
    assert!(!app.prompts[0].submitting, "the card waits for its answer");
    let ed = app.editor.as_ref().unwrap();
    assert!(ed.prompt_id.is_none(), "the editor is a plain new rule now");
    assert!(
        ed.validation
            .as_deref()
            .is_some_and(|v| v.contains("does not cover")),
        "{:?}",
        ed.validation
    );

    // A second Save stores the rule and still leaves the flow alone.
    assert_eq!(app.update(Message::SaveRule).units(), 1);
    assert!(!app.prompts[0].submitting);
}

#[test]
fn a_save_that_sends_nothing_does_not_say_it_waits_for_an_administrator() {
    let waiting = |app: &App| {
        app.log
            .iter()
            .any(|e| e.display().contains("administrator authorization"))
    };
    let (mut app, _) = App::new(Startup::default());
    let event = prompt_event();
    app.prompts.push(PromptCard::new(event.clone(), 0));
    let _ = app.update(Message::CustomizePromptRule(event.prompt_id.clone()));
    let _ = app.update(Message::EditorExe(String::new()));
    let _ = app.update(Message::EditorDstNet("10.0.0.0/8".into()));
    assert_eq!(app.update(Message::SaveRule).units(), 0);
    assert!(!waiting(&app));
    // The second Save sends the Allow for every program.
    assert_eq!(app.update(Message::SaveRule).units(), 1);
    assert!(waiting(&app));
}

#[test]
fn a_customization_that_covers_the_flow_answers_it() {
    let (mut app, _) = App::new(Startup::default());
    let event = prompt_event();
    app.prompts.push(PromptCard::new(event.clone(), 0));
    let _ = app.update(Message::CustomizePromptRule(event.prompt_id.clone()));
    let _ = app.update(Message::EditorDstNet("93.184.216.0/24".into()));
    assert_eq!(app.update(Message::SaveRule).units(), 1);
    assert!(app.prompts[0].submitting, "the verdict answers the card");
}

#[test]
fn a_customization_the_daemon_was_too_late_for_stays_open_as_a_new_rule() {
    let (mut app, _) = App::new(Startup::default());
    let event = prompt_event();
    app.prompts.push(PromptCard::new(event.clone(), 0));
    let _ = app.update(Message::CustomizePromptRule(event.prompt_id.clone()));
    assert_eq!(app.update(Message::SaveRule).units(), 1);

    let save = app.editor.as_ref().unwrap().saving.unwrap();
    let _ = app.update(Message::PromptRuleSaved(
        save,
        Ok(done(&event.prompt_id, false, true)),
    ));
    assert!(app.prompts.is_empty(), "the daemon answered the prompt");
    let ed = app
        .editor
        .as_ref()
        .expect("the rule the user built is kept");
    assert!(ed.prompt_id.is_none());
    assert!(ed
        .validation
        .as_deref()
        .is_some_and(|v| v.contains("no rule was stored")));
    assert_eq!(app.update(Message::SaveRule).units(), 1, "Save stores it");
}

fn done(prompt_id: &str, accepted: bool, wanted_rule: bool) -> VerdictDone {
    VerdictDone {
        prompt_id: prompt_id.into(),
        accepted,
        wanted_rule,
        allowed: true,
        note: None,
    }
}

#[test]
fn only_a_verdict_that_asked_for_a_rule_refreshes_the_rule_list() {
    let (mut app, _) = App::new(Startup::default());
    app.prompts
        .push(PromptCard::new(prompt("once", "/usr/bin/curl"), 0));
    app.prompts
        .push(PromptCard::new(prompt("always", "/usr/bin/curl"), 0));
    let once = app.update(Message::VerdictSubmitted(Ok(done("once", true, false))));
    assert_eq!(once.units(), 0, "Allow once stores no rule");
    let always = app.update(Message::VerdictSubmitted(Ok(done("always", true, true))));
    assert_eq!(always.units(), 1, "ListRules");
    assert!(app.prompts.is_empty());
}

#[test]
fn a_verdict_that_was_not_applied_leaves_the_prompt_answerable() {
    let (mut app, _) = App::new(Startup::default());
    let event = prompt_event();
    app.prompts.push(PromptCard::new(event.clone(), 0));
    let submit = || Message::SubmitVerdict {
        prompt_id: event.prompt_id.clone(),
        action: proto::Action::Deny,
        scope: None,
        duration: proto::Duration::Once,
        inbound_from: proto::InboundFrom::Unspecified,
        keep_quiet: false,
    };
    assert_eq!(app.update(submit()).units(), 1);
    assert!(app.prompts[0].submitting, "held until the daemon confirms");
    assert_eq!(app.update(submit()).units(), 0, "one verdict at a time");

    let failure = |applied| VerdictFailure {
        prompt_id: event.prompt_id.clone(),
        applied,
        message: "connection refused".into(),
    };
    let _ = app.update(Message::VerdictSubmitted(Err(failure(false))));
    assert_eq!(app.prompts.len(), 1);
    assert!(!app.prompts[0].submitting, "it can be answered again");

    let _ = app.update(submit());
    let _ = app.update(Message::VerdictSubmitted(Err(failure(true))));
    assert!(app.prompts.is_empty(), "an applied answer retires the card");
}

#[test]
fn a_replayed_prompt_keeps_its_one_card() {
    let (mut app, _) = App::new(Startup::default());
    let _ = app.update(Message::PromptEvent(prompt("p", "/usr/bin/curl")));
    let _ = app.update(Message::PromptEvent(prompt("p", "/usr/bin/curl")));
    assert_eq!(app.prompts.len(), 1);
}

#[test]
fn a_first_prompt_raises_the_window_and_a_burst_does_not() {
    // 0 -> 1 is the interruption worth stealing focus for.
    assert!(should_raise(0, false));
    // 1 -> 2, 2 -> 3: the user already knows about the queue, and a tab
    // switch under their cursor would turn a click into a verdict.
    assert!(!should_raise(1, false));
    assert!(!should_raise(9, false));
    // Drained and refilled: a genuinely new interruption.
    assert!(should_raise(0, false));
}

/// The prompt window steps back while this holds.
#[test]
fn the_app_says_when_the_user_has_the_prompts_in_front() {
    let (mut app, _) = App::new(Startup::default());
    app.say_shown = || tempfile::tempfile().ok();
    app.daemon = DaemonState::Connected;
    app.status = Some(grouping_status());
    let _ = app.update(Message::WindowFocused);
    assert!(app.shown.is_none(), "there is no prompt");
    let _ = app.update(Message::PromptEvent(prompt("p", "/usr/bin/curl")));
    assert!(app.shown.is_some());
    for (leaves, comes_back) in [
        (Message::WindowUnfocused, Message::WindowFocused),
        (
            Message::TabSelected(Tab::Rules),
            Message::TabSelected(Tab::Prompts),
        ),
        (Message::TogglePreferences, Message::TogglePreferences),
    ] {
        let _ = app.update(leaves.clone());
        assert!(app.shown.is_none(), "{leaves:?}");
        let _ = app.update(comes_back);
        assert!(app.shown.is_some(), "{leaves:?}");
    }
    app.prompts.clear();
    let _ = app.update(Message::DeadlineTick);
    assert!(app.shown.is_none(), "the last one was answered");
}

/// The app was started again: the open one takes that over, on the tab it was
/// for, and answers only once its loop has come to it.
#[test]
fn a_second_start_shows_the_open_app_on_the_tab_it_wants() {
    use crate::one_app::{Request, Waiting};
    use std::io::Read as _;
    use std::os::unix::net::UnixStream;
    let (mut app, _) = App::new(Startup::default());
    app.tab = Tab::Stats;
    app.prefs_open = true;
    app.focused = true;
    let start = |app: &mut App, request: &str| {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let request: Request = serde_json::from_str(request).unwrap();
        let task = app.update(Message::Requested(request, Waiting(Arc::new(ours))));
        let mut said = String::new();
        theirs.read_to_string(&mut said).unwrap();
        assert_eq!(said, "shown\n");
        assert!(task.units() > 0);
    };
    start(&mut app, r#"{"flag":null,"token":null}"#);
    assert_eq!((app.tab, app.prefs_open), (Tab::Stats, true), "as it was");
    start(&mut app, r#"{"flag":"--answer","token":"41"}"#);
    assert_eq!((app.tab, app.prefs_open), (Tab::Prompts, false));

    // A window that is still behind others is opened again.
    assert_eq!(app.update(Message::HasComeForward).units(), 0);
    let _ = app.update(Message::WindowUnfocused);
    assert!(app.update(Message::HasComeForward).units() > 0);
    let _ = app.update(Message::WindowFocused);
    assert_eq!(app.update(Message::HasComeForward).units(), 0);
}

#[test]
fn an_open_rule_editor_suppresses_the_raise_and_the_tab_switch() {
    // Yanking the tab out from under a half-filled form loses it.
    assert!(!should_raise(0, true));
    assert!(!should_raise(3, true));
}

fn key(c: &str, modifiers: keyboard::Modifiers) -> KeyPress {
    KeyPress {
        key: keyboard::Key::Character(c.into()),
        modifiers,
        repeat: false,
    }
}

fn named(key: keyboard::key::Named, modifiers: keyboard::Modifiers) -> KeyPress {
    KeyPress {
        key: keyboard::Key::Named(key),
        modifiers,
        repeat: false,
    }
}

/// An app with one armed prompt card as the keyboard target.
fn app_with_armed_card() -> App {
    let (mut app, _) = App::new(Startup::default());
    app.now_ms = 1_000_000;
    app.prompts
        .push(PromptCard::new(prompt("top", "/usr/bin/curl"), 0));
    app.sync_key_target();
    app.now_ms += PROMPT_ARM_MS;
    app
}

#[test]
fn an_always_key_needs_a_second_press_on_the_same_card() {
    let shift = keyboard::Modifiers::SHIFT;
    let mut app = app_with_armed_card();
    assert_eq!(app.handle_key(key("A", shift)).units(), 0, "asks first");
    assert_eq!(app.handle_key(key("A", shift)).units(), 1);
    assert!(app.prompts[0].submitting);

    // Shift released and pressed again: the window sees that Shift
    // press before the second A.
    let mut app = app_with_armed_card();
    let _ = app.handle_key(key("A", shift));
    let shift_down = named(keyboard::key::Named::Shift, shift);
    assert_eq!(app.handle_key(shift_down).units(), 0);
    assert_eq!(app.handle_key(key("A", shift)).units(), 1);
    assert!(app.prompts[0].submitting);

    // A held key repeats; the repeats are not the second press.
    let mut app = app_with_armed_card();
    let _ = app.handle_key(key("D", shift));
    let held = KeyPress {
        repeat: true,
        ..key("D", shift)
    };
    for _ in 0..5 {
        assert_eq!(app.handle_key(held.clone()).units(), 0);
    }
    assert!(!app.prompts[0].submitting);
    assert_eq!(app.handle_key(key("D", shift)).units(), 1);

    // Another key in between, or a slow second press, starts over.
    let mut app = app_with_armed_card();
    let _ = app.handle_key(key("A", shift));
    let _ = app.handle_key(key("D", shift));
    assert_eq!(app.handle_key(key("A", shift)).units(), 0);
    app.now_ms += CONFIRM_MS + 1;
    assert_eq!(app.handle_key(key("A", shift)).units(), 0);
    assert!(!app.prompts[0].submitting);

    // A one-off answer is a single press.
    let mut app = app_with_armed_card();
    let once = keyboard::Modifiers::empty();
    assert_eq!(app.handle_key(key("a", once)).units(), 1);
}

/// "AA" typed for another window after a pause must not write an
/// always rule for a prompt that raised this one.
#[test]
fn always_keys_need_a_card_that_arrived_while_the_window_had_focus() {
    let shift = keyboard::Modifiers::SHIFT;
    let mut app = app_with_armed_card();
    let _ = app.update(Message::WindowFocused);
    app.now_ms += PROMPT_ARM_MS;
    assert_eq!(app.handle_key(key("A", shift)).units(), 0);
    assert_eq!(app.handle_key(key("A", shift)).units(), 0);
    assert!(!app.prompts[0].submitting);
    assert!(app.pending_always.is_none());
    // A one-off answer still works from the keys.
    assert_eq!(
        app.handle_key(key("a", keyboard::Modifiers::empty()))
            .units(),
        1
    );

    // A card that arrives once the window has focus takes both.
    let mut app = app_with_armed_card();
    let _ = app.update(Message::WindowFocused);
    app.prompts.clear();
    let _ = app.update(Message::PromptEvent(prompt("next", "/usr/bin/curl")));
    app.now_ms += PROMPT_ARM_MS;
    assert_eq!(app.handle_key(key("A", shift)).units(), 0, "asks first");
    assert_eq!(app.handle_key(key("A", shift)).units(), 1);
    assert!(app.prompts[0].submitting);
}

#[test]
fn verdict_keys_wait_after_focus_and_while_the_user_types() {
    let once = keyboard::Modifiers::empty();
    // A first prompt raises the window and takes focus from wherever
    // the user was typing.
    let mut app = app_with_armed_card();
    let _ = app.update(Message::WindowFocused);
    assert_eq!(app.handle_key(key("a", once)).units(), 0);
    app.now_ms += PROMPT_ARM_MS;
    assert_eq!(app.handle_key(key("a", once)).units(), 1);

    // Editing keys and chords are typing as well.
    for typed in [
        named(keyboard::key::Named::Backspace, once),
        named(keyboard::key::Named::Enter, once),
        named(keyboard::key::Named::ArrowLeft, once),
        key("c", keyboard::Modifiers::CTRL),
    ] {
        let mut app = app_with_armed_card();
        assert_eq!(app.handle_key(typed.clone()).units(), 0);
        assert_eq!(app.handle_key(key("a", once)).units(), 0, "{typed:?}");
        assert!(!app.prompts[0].submitting);
    }

    // "the cat sat": every other key holds the verdict keys off.
    let mut app = app_with_armed_card();
    let space = named(keyboard::key::Named::Space, once);
    assert_eq!(app.handle_key(key("t", once)).units(), 0);
    assert_eq!(app.handle_key(space).units(), 0);
    assert_eq!(app.handle_key(key("c", once)).units(), 0);
    assert_eq!(app.handle_key(key("a", once)).units(), 0);
    // "aaaa" held off by the "c" is still typing, however long it runs.
    app.now_ms += PROMPT_ARM_MS / 2;
    assert_eq!(app.handle_key(key("a", once)).units(), 0);
    app.now_ms += PROMPT_ARM_MS / 2;
    assert_eq!(app.handle_key(key("a", once)).units(), 0);
    assert!(!app.prompts[0].submitting);
    app.now_ms += PROMPT_ARM_MS;
    assert_eq!(app.handle_key(key("a", once)).units(), 1);
}

fn prompt(id: &str, exe: &str) -> proto::PromptEvent {
    let mut ev = prompt_event();
    ev.prompt_id = id.into();
    ev.process.as_mut().unwrap().exe = exe.into();
    ev.deadline_unix_ms = 0;
    ev
}

#[test]
fn verdict_keys_answer_the_armed_top_card_only() {
    let (mut app, _) = App::new(Startup::default());
    app.now_ms = 1_000_000;
    app.prompts.push(PromptCard::new(
        prompt("top", "/usr/lib/firefox/firefox"),
        0,
    ));
    app.prompts.push(PromptCard::new(
        prompt("below", "/home/u/.cache/x/updater"),
        0,
    ));
    let shift = keyboard::Modifiers::SHIFT;

    // The top card just became the target: a press already on its way
    // answers nothing.
    assert_eq!(app.handle_key(key("A", shift)).units(), 0);
    assert_eq!(app.prompts.len(), 2);

    app.now_ms += PROMPT_ARM_MS;
    // Chords and other tabs never answer.
    for m in [
        keyboard::Modifiers::CTRL,
        keyboard::Modifiers::ALT,
        keyboard::Modifiers::LOGO,
        keyboard::Modifiers::CTRL | shift,
    ] {
        assert_eq!(app.handle_key(key("a", m)).units(), 0, "{m:?}");
    }
    app.tab = Tab::Rules;
    assert_eq!(app.handle_key(key("a", shift)).units(), 0);
    app.tab = Tab::Prompts;
    // That press was typing as far as the keys know: it held them off.
    app.now_ms += PROMPT_ARM_MS;

    assert_eq!(app.handle_key(key("A", shift)).units(), 0, "asks first");
    assert_eq!(app.handle_key(key("A", shift)).units(), 1);
    assert!(app.prompts[0].submitting, "the top card is answered");
    assert!(!app.prompts[1].submitting, "not the newest");

    // The card that moved up is disarmed again.
    assert_eq!(
        app.handle_key(key("a", keyboard::Modifiers::empty()))
            .units(),
        0
    );
}

#[test]
fn a_card_that_moves_up_is_disarmed_again() {
    let (mut app, _) = App::new(Startup::default());
    app.prompts.push(PromptCard::new(
        prompt("top", "/usr/lib/firefox/firefox"),
        0,
    ));
    app.prompts.push(PromptCard::new(
        prompt("below", "/home/u/.cache/x/updater"),
        0,
    ));
    assert!(app.prompts[1].armed(app.now_ms));
    let _ = app.update(Message::SubmitVerdict {
        prompt_id: "top".into(),
        action: proto::Action::Allow,
        scope: None,
        duration: proto::Duration::Always,
        inbound_from: proto::InboundFrom::Unspecified,
        keep_quiet: false,
    });
    let _ = app.update(Message::VerdictSubmitted(Ok(done("top", true, false))));
    // The second click of a double-click lands on the card that took
    // the answered one's place.
    assert_eq!(app.prompts[0].event.prompt_id, "below");
    assert!(!app.prompts[0].armed(app.now_ms));
    assert!(app.prompts[0].armed(app.now_ms + PROMPT_ARM_MS));
}

/// With the list scrolled to its end, the cards above a dropped one move down
/// into its place.
#[test]
fn the_cards_above_a_dropped_one_are_disarmed_too() {
    let (mut app, _) = App::new(Startup::default());
    for id in ["1", "2", "3"] {
        app.prompts
            .push(PromptCard::new(prompt(id, "/usr/bin/curl"), 0));
    }
    app.prompts[2].submitting = true;
    let _ = app.update(Message::VerdictSubmitted(Ok(done("3", true, false))));
    assert_eq!(app.prompts.len(), 2);
    assert!(app.prompts.iter().all(|card| !card.armed(app.now_ms)));

    // A tick that drops nothing leaves them armed.
    let armed_at = app.prompts[0].armed_at_ms;
    let _ = app.update(Message::DeadlineTick);
    assert_eq!(app.prompts[0].armed_at_ms, armed_at);
}

/// The status log and the banner take their height from the lists between
/// them, which then move under the cursor.
#[test]
fn a_line_that_comes_or_goes_around_the_lists_disarms_their_buttons() {
    let (mut app, _) = App::new(Startup::default());
    app.prompts
        .push(PromptCard::new(prompt("p", "/usr/bin/curl"), 0));
    let moved = |app: &mut App, message| {
        app.prompts[0].armed_at_ms = 0;
        app.buttons_armed_at_ms = 0;
        let _ = app.update(message);
        let card = !app.prompts[0].armed(app.now_ms);
        assert_eq!(card, app.now_ms < app.buttons_armed_at_ms);
        card
    };
    assert!(!moved(&mut app, Message::DeadlineTick));
    let deleted = proto::DeleteRuleResponse {
        deleted: true,
        ..Default::default()
    };
    assert!(moved(
        &mut app,
        Message::RuleDeleted(Ok(("r".into(), deleted)))
    ));
    assert!(!moved(&mut app, Message::DeadlineTick), "the line stays");
    app.log.prune(i64::MAX);
    app.log.info("old", now_ms() - status_log::TTL_MS);
    assert!(moved(&mut app, Message::DeadlineTick), "the line expired");

    // The banner alone: this answer writes no line.
    app.read_only = Some("banner".into());
    let accepted = Message::VerdictSubmitted(Ok(done("other", true, false)));
    assert!(moved(&mut app, accepted));
    assert!(app.read_only.is_none() && app.log.is_empty());
}

#[test]
fn pause_ignores_a_click_right_after_resuming() {
    let (mut app, _) = App::new(Startup::default());
    app.status = Some(proto::StatusResponse {
        paused: true,
        ..Default::default()
    });
    assert_eq!(app.update(Message::TogglePaused).units(), 1, "Resume");
    let _ = app.update(Message::PausedSet(Ok((false, 0))));
    assert_eq!(app.update(Message::TogglePaused).units(), 0);
    app.now_ms += PROMPT_ARM_MS;
    assert_eq!(app.update(Message::TogglePaused).units(), 1);
}

#[test]
fn pause_waits_for_authorization_and_ignores_clicks_meanwhile() {
    let (mut app, _) = App::new(Startup::default());
    app.status = Some(proto::StatusResponse::default());
    app.now_ms += PROMPT_ARM_MS;
    assert_eq!(app.update(Message::TogglePaused).units(), 1);
    assert!(app.pause_pending);
    assert_eq!(app.update(Message::TogglePaused).units(), 0, "in flight");
    let _ = app.update(Message::PausedSet(Err(
        "authorization dialog dismissed (polkit action org.projectcolony.firewall.pause)".into(),
    )));
    assert!(!app.pause_pending);
    assert_eq!(app.update(Message::TogglePaused).units(), 1);
}

#[test]
fn pause_ignores_a_click_right_after_reconnecting() {
    let (mut app, _) = App::new(Startup::default());
    let _ = app.update(Message::HandshakeDone(Ok(HandshakeData {
        status: proto::StatusResponse::default(),
        rules: Vec::new(),
    })));
    assert_eq!(app.update(Message::TogglePaused).units(), 0);
    app.now_ms += PROMPT_ARM_MS;
    assert_eq!(app.update(Message::TogglePaused).units(), 1);
}

#[test]
fn a_prompt_card_is_disarmed_right_after_it_appears() {
    let card = PromptCard::new(prompt("p", "/usr/bin/curl"), 5_000);
    assert!(!card.armed(5_000));
    assert!(!card.armed(5_000 + PROMPT_ARM_MS - 1));
    assert!(card.armed(5_000 + PROMPT_ARM_MS));
}

#[test]
fn preferences_cover_the_tabs_and_close_the_way_they_opened() {
    let (mut app, _) = App::new(Startup::default());
    app.now_ms = 1_000_000;
    app.prompts
        .push(PromptCard::new(prompt("top", "/usr/bin/curl"), 0));
    app.now_ms += PROMPT_ARM_MS;

    let _ = app.update(Message::TogglePreferences);
    assert!(app.prefs_open);
    // The cards are out of sight, so their keys answer nothing.
    assert_eq!(
        app.handle_key(key("a", keyboard::Modifiers::empty()))
            .units(),
        0
    );
    assert!(!app.prompts[0].submitting);

    let _ = app.update(Message::PreferencesCategory(99));
    assert_eq!(
        app.prefs_category,
        views::preferences::CATEGORY_COUNT - 1,
        "About, the last one"
    );
    let _ = app.update(Message::ToggleSection("language"));
    assert!(app.prefs_expanded.contains("language"));
    let _ = app.update(Message::ToggleSection("language"));
    assert!(app.prefs_expanded.is_empty());

    // Esc closes them like the app name and Close do, and the next opening
    // starts on General.
    let _ = app.handle_key(KeyPress {
        key: keyboard::Key::Named(keyboard::key::Named::Escape),
        modifiers: keyboard::Modifiers::empty(),
        repeat: false,
    });
    assert!(!app.prefs_open);
    let _ = app.update(Message::TogglePreferences);
    assert_eq!(app.prefs_category, 0);
    // Picking a tab leaves them too.
    let _ = app.update(Message::TabSelected(Tab::Live));
    assert!(!app.prefs_open);
}

#[test]
fn a_prompt_takes_the_screen_only_when_the_user_wants_it_to() {
    let (mut app, _) = App::new(Startup::default());
    app.tray_asks = || false;
    app.tab = Tab::Rules;
    app.prefs_open = true;
    let _ = app.update(Message::PromptEvent(prompt("p1", "/usr/bin/curl")));
    assert_eq!(app.tab, Tab::Prompts);
    assert!(!app.prefs_open, "the prompt is what needs the screen now");

    let mut startup = Startup::default();
    startup.config.raise_on_prompt = false;
    let (mut app, _) = App::new(startup);
    app.tab = Tab::Rules;
    let _ = app.update(Message::PromptEvent(prompt("p1", "/usr/bin/curl")));
    assert_eq!(app.tab, Tab::Rules, "only the sidebar badge counts it");
    assert_eq!(app.prompts.len(), 1);
}

/// Its cards are there either way. Who gave up the notifications has only the
/// app to be asked by.
#[test]
fn the_app_stays_back_only_while_the_tray_asks_in_its_own_window() {
    use AskWith::{App as InApp, Notification, Window};
    let trays: [fn() -> bool; 2] = [|| false, || true];
    for (ask_with, tray, raised) in [
        (Window, true, false),
        (Window, false, true),
        (Notification, true, true),
        (Notification, false, true),
        (InApp, true, true),
        (InApp, false, true),
    ] {
        let mut startup = Startup::default();
        startup.config.ask_with = ask_with;
        let (mut app, _) = App::new(startup);
        app.tray_asks = trays[usize::from(tray)];
        app.tab = Tab::Rules;
        let task = app.update(Message::PromptEvent(prompt("p1", "/usr/bin/curl")));
        let case = format!("{ask_with:?}, tray: {tray}");
        assert_eq!(app.tab == Tab::Prompts, raised, "{case}");
        assert_eq!(task.units() > 0, raised, "{case}");
        assert_eq!(app.prompts.len(), 1, "{case}");
    }
}

/// The tray crashed, was quit, or gave its window up, with a prompt open.
#[test]
fn the_app_comes_forward_when_the_tray_stops_asking() {
    let start = || {
        let (mut app, _) = App::new(Startup::default());
        app.daemon = DaemonState::Connected;
        app.tray_asks = || true;
        app.tab = Tab::Rules;
        let _ = app.update(Message::PromptEvent(prompt("p1", "/usr/bin/curl")));
        let _ = app.update(Message::StatusTick);
        assert_eq!(app.tab, Tab::Rules, "the tray asks");
        app.tray_asks = || false;
        app
    };
    let mut app = start();
    app.prompts[0].armed_at_ms = 0;
    app.key_target.as_mut().unwrap().1 = 0;
    let _ = app.update(Message::StatusTick);
    assert_eq!(app.tab, Tab::Prompts);
    assert!(!app.prompts[0].armed(app.now_ms), "it is new to the screen");
    assert!(app.key_target.as_ref().unwrap().1 > app.now_ms);
    app.tab = Tab::Rules;
    let _ = app.update(Message::StatusTick);
    assert_eq!(app.tab, Tab::Rules, "once");

    // Not over a rule being written, but after it.
    let mut app = start();
    app.editor = Some(RuleEditor::default());
    let _ = app.update(Message::StatusTick);
    assert_eq!(app.tab, Tab::Rules);
    app.editor = None;
    let _ = app.update(Message::StatusTick);
    assert_eq!(app.tab, Tab::Prompts);

    let mut app = start();
    app.prompts.clear();
    let _ = app.update(Message::StatusTick);
    assert_eq!(app.tab, Tab::Rules, "nothing waits");

    // The user is in the preferences: a tray that runs goes on as it started,
    // and who wants the app to stay back means it.
    let another_way: [fn(&mut App); 3] = [
        |app| {
            app.tray_asks = || true;
            app.config.ask_with = AskWith::Notification;
        },
        |app| {
            app.tray_asks = || true;
            app.config.ask_with = AskWith::App;
        },
        |app| app.config.raise_on_prompt = false,
    ];
    for (case, choose) in another_way.into_iter().enumerate() {
        let mut app = start();
        app.prefs_open = true;
        choose(&mut app);
        let _ = app.update(Message::StatusTick);
        assert!(app.prefs_open && app.tab == Tab::Rules, "case {case}");
    }
}

#[test]
fn a_preference_change_is_saved_at_once() {
    let dir = std::env::temp_dir().join(format!("cfc-ui-app-prefs-{}", std::process::id()));
    let path = dir.join("preferences.json");
    let (mut app, _) = App::new(Startup {
        prefs_file: Some(path.clone()),
        ..Startup::default()
    });

    let _ = app.update(Message::SetAskWith(AskWith::App));
    let _ = app.update(Message::ToggleRaiseOnPrompt);
    let saved = Config::from_json(&std::fs::read_to_string(&path).unwrap());
    assert_eq!(saved.ask_with, AskWith::App);
    assert!(!saved.raise_on_prompt);
    assert_eq!(saved, app.config);
    std::fs::remove_dir_all(&dir).unwrap();

    // A file that cannot be written is said, not swallowed.
    let (mut app, _) = App::new(Startup {
        prefs_file: Some("/proc/cfc-ui-cannot-write/preferences.json".into()),
        ..Startup::default()
    });
    let _ = app.update(Message::SetAskWith(AskWith::App));
    assert_eq!(
        app.config.ask_with,
        AskWith::App,
        "the change still applies"
    );
    assert!(
        app.log
            .iter()
            .any(|e| e.severity == status_log::Severity::Error),
        "the failure is in the status log"
    );
}

/// What a daemon that asks one question per program reports.
fn grouping_status() -> proto::StatusResponse {
    proto::StatusResponse {
        groups_prompts: true,
        quiet_seconds: 600,
        timeout_action: proto::Action::Deny as i32,
        ..Default::default()
    }
}

/// `prompt` as a later event of the same question.
fn follow_up(id: &str, state: proto::PromptState, revision: u32) -> proto::PromptEvent {
    let mut ev = match state {
        // The end of a prompt carries nothing else.
        proto::PromptState::Resolved => proto::PromptEvent {
            prompt_id: id.into(),
            ..Default::default()
        },
        _ => prompt(id, "/usr/bin/curl"),
    };
    ev.set_state(state);
    ev.revision = revision;
    ev.waiting_connections = revision;
    ev
}

fn logged(app: &App, text: &str) -> bool {
    app.log.iter().any(|e| e.display().contains(text))
}

#[test]
fn a_joining_connection_updates_its_card_in_place() {
    use proto::PromptState::{Open, Updated};
    let (mut app, _) = App::new(Startup::default());
    let _ = app.update(Message::PromptEvent(follow_up("p", Open, 1)));
    let _ = app.update(Message::PromptEvent(follow_up("q", Open, 1)));
    app.tab = Tab::Rules;
    let armed_at = app.prompts[0].armed_at_ms;

    let _ = app.update(Message::PromptEvent(follow_up("p", Updated, 5)));
    assert_eq!(app.prompts.len(), 2);
    assert_eq!(app.prompts[0].event.waiting_connections, 5);
    assert_eq!(app.prompts[0].armed_at_ms, armed_at, "nothing moved");
    assert_eq!(app.tab, Tab::Rules, "not a new interruption");

    // An event already seen, or one overtaken by a newer one.
    let _ = app.update(Message::PromptEvent(follow_up("p", Open, 3)));
    assert_eq!(app.prompts[0].event.waiting_connections, 5);
    // The open prompts sent again after a lag carry newer numbers too.
    let _ = app.update(Message::PromptEvent(follow_up("p", Open, 6)));
    assert_eq!(app.prompts[0].event.waiting_connections, 6);

    // News about a card that is gone does not bring it back.
    let _ = app.update(Message::PromptEvent(follow_up("gone", Updated, 9)));
    assert_eq!(app.prompts.len(), 2);
}

#[test]
fn a_prompt_that_is_over_takes_its_card_down_and_says_why() {
    use proto::PromptState::Resolved;
    let (mut app, _) = App::new(Startup::default());
    app.status = Some(grouping_status());
    app.prompts
        .push(PromptCard::new(prompt("top", "/usr/bin/curl"), 0));
    app.prompts
        .push(PromptCard::new(prompt("below", "/usr/bin/wget"), 0));
    let _ = app.update(Message::PromptEvent(follow_up("top", Resolved, 2)));
    assert_eq!(app.prompts.len(), 1);
    assert!(
        !app.prompts[0].armed(app.now_ms),
        "the card that moved up is disarmed"
    );
    assert_eq!(app.key_target.as_ref().unwrap().0, "below");
    assert!(logged(&app, "this prompt is over, no answer needed"));

    // Past its deadline, it was the daemon that answered.
    app.log.clear();
    app.prompts[0].event.deadline_unix_ms = 1;
    let _ = app.update(Message::PromptEvent(follow_up("below", Resolved, 2)));
    assert!(app.prompts.is_empty());
    assert!(logged(&app, "expired -> denied by default"));

    app.log.clear();
    let _ = app.update(Message::PromptEvent(follow_up("below", Resolved, 2)));
    assert!(app.log.is_empty(), "nothing to say about an unknown prompt");
}

#[test]
fn the_end_of_a_prompt_waits_for_the_reply_to_the_answer_given_here() {
    use proto::PromptState::Resolved;
    let answered = || {
        let mut app = app_with_armed_card();
        let once = keyboard::Modifiers::empty();
        assert_eq!(app.handle_key(key("a", once)).units(), 1);
        let _ = app.update(Message::PromptEvent(follow_up("top", Resolved, 2)));
        assert_eq!(app.prompts.len(), 1, "its reply is still on the way");
        assert!(app.log.is_empty(), "the reply says how it ended");
        app
    };
    let mut app = answered();
    let _ = app.update(Message::VerdictSubmitted(Ok(done("top", true, false))));
    assert!(app.prompts.is_empty());
    assert!(app.log.is_empty());

    // The reply was lost. The prompt is over all the same: the card must not
    // come back as if it could still be answered.
    let mut app = answered();
    let _ = app.update(Message::VerdictSubmitted(Err(VerdictFailure {
        prompt_id: "top".into(),
        applied: false,
        message: "connection reset".into(),
    })));
    assert!(app.prompts.is_empty());
    assert!(logged(&app, "connection reset"));
    assert!(!logged(&app, "still waiting"));
}

/// The daemon stops a prompt's timer when an answer reaches it, and storing
/// the rule may outlast the deadline.
#[test]
fn a_card_being_answered_does_not_expire_on_its_own() {
    let mut app = app_with_armed_card();
    app.prompts[0].event.deadline_unix_ms = 1;
    app.prompts[0].submitting = true;
    app.housekeeping();
    assert_eq!(app.prompts.len(), 1);
    assert!(app.log.is_empty());

    // Nothing was applied: now the deadline counts again.
    let _ = app.update(Message::VerdictSubmitted(Err(VerdictFailure {
        prompt_id: "top".into(),
        applied: false,
        message: "timed out".into(),
    })));
    assert_eq!(app.prompts.len(), 1);
    app.housekeeping();
    assert!(app.prompts.is_empty());
}

/// The daemon's timer stands still while the machine sleeps. The card used to
/// go at the first tick after a suspend, and the program was then refused
/// with nothing on screen to answer.
#[test]
fn a_card_past_its_deadline_waits_for_the_daemon_to_end_it() {
    use proto::PromptState::{Open, Resolved, Updated};
    let asleep = |state, revision| proto::PromptEvent {
        deadline_unix_ms: 1,
        ..follow_up("p", state, revision)
    };
    let (mut app, _) = App::new(Startup::default());
    app.daemon = DaemonState::Connected;
    let _ = app.update(Message::PromptEvent(asleep(Open, 1)));
    let _ = app.update(Message::DeadlineTick);
    let _ = app.update(Message::PromptEvent(asleep(Updated, 2)));
    assert_eq!(app.prompts[0].event.waiting_connections, 2);
    assert!(app.log.is_empty());
    let _ = app.update(Message::PromptEvent(follow_up("p", Resolved, 3)));
    assert!(app.prompts.is_empty());
    assert!(logged(&app, "expired"));

    // Nothing tells it any more once the connection is lost.
    let _ = app.update(Message::PromptEvent(asleep(Open, 1)));
    app.daemon = DaemonState::Failed("socket gone".into());
    let _ = app.update(Message::RetryTick);
    assert!(app.prompts.is_empty());
}

#[test]
fn a_prompt_that_ends_while_it_is_customized_leaves_the_edits_as_a_new_rule() {
    use proto::PromptState::Resolved;
    let customizing = || {
        let mut app = app_with_armed_card();
        let _ = app.update(Message::CustomizePromptRule("top".into()));
        let _ = app.update(Message::PromptEvent(follow_up("top", Resolved, 2)));
        app.housekeeping();
        assert_eq!(
            app.prompts.len(),
            1,
            "what the rule is about stays readable"
        );
        assert!(!app.prompts[0].armed(i64::MAX), "but nothing answers it");
        assert!(app.key_target.is_none());
        assert!(app.editor.is_some());
        app
    };
    let mut app = customizing();
    assert_eq!(
        app.update(Message::SaveRule).units(),
        1,
        "one Save stores it"
    );
    let editor = app.editor.as_ref().unwrap();
    assert!(editor.saving.is_some());
    assert!(editor.prompt_id.is_none(), "as a rule, not as an answer");
    assert!(app.prompts.is_empty());

    let mut app = customizing();
    let _ = app.update(Message::CloseEditor);
    app.housekeeping();
    assert!(app.prompts.is_empty());
}

#[test]
fn a_reconnect_drops_the_cards_whose_end_may_have_been_missed() {
    let (mut app, _) = App::new(Startup::default());
    for id in ["stale", "answered", "edited"] {
        app.prompts
            .push(PromptCard::new(prompt(id, "/usr/bin/curl"), 0));
    }
    app.prompts[1].submitting = true;
    let _ = app.update(Message::CustomizePromptRule("edited".into()));
    let _ = app.update(Message::PromptStreamConnected);
    let left: Vec<_> = app
        .prompts
        .iter()
        .map(|c| c.event.prompt_id.as_str())
        .collect();
    assert_eq!(left, ["answered", "edited"]);
    // The daemon sends the open ones again.
    let _ = app.update(Message::PromptEvent(prompt("stale", "/usr/bin/curl")));
    let _ = app.update(Message::PromptEvent(prompt("edited", "/usr/bin/curl")));
    assert_eq!(app.prompts.len(), 3);
}

/// D blocks the connection shown and nothing else, whatever the button
/// called "Block for now" does with this daemon.
#[test]
fn the_verdict_keys_never_start_a_quiet_period() {
    for status in [grouping_status(), proto::StatusResponse::default()] {
        for (letter, action) in [("d", proto::Action::Deny), ("a", proto::Action::Allow)] {
            let choice = update::verdict_key(letter, false).unwrap();
            let mut app = app_with_armed_card();
            app.status = Some(status.clone());
            match app.key_answer(choice, None) {
                Some(Message::SubmitVerdict {
                    prompt_id,
                    action: sent,
                    scope: None,
                    duration: proto::Duration::Once,
                    keep_quiet: false,
                    ..
                }) => {
                    assert_eq!(prompt_id, "top");
                    assert_eq!(sent, action);
                }
                other => panic!("{letter}: {other:?}"),
            }
        }
        // Twice Shift+D is the program's rule, not a quiet period either.
        let choice = update::verdict_key("d", true).unwrap();
        let mut app = app_with_armed_card();
        app.status = Some(status);
        assert!(app.key_answer(choice, None).is_none());
        let first = app.pending_always.take();
        assert!(matches!(
            app.key_answer(choice, first),
            Some(Message::SubmitVerdict {
                scope: Some(_),
                duration: proto::Duration::Always,
                keep_quiet: false,
                ..
            })
        ));
    }
}

/// A click meant for what was there before opened the editor on a program
/// nobody read about, and the next Enter allowed it for good.
#[test]
fn customize_waits_like_the_answers_and_enter_waits_after_it() {
    let enter = || named(keyboard::key::Named::Enter, keyboard::Modifiers::empty());
    let (mut app, _) = App::new(Startup::default());
    let _ = app.update(Message::PromptEvent(prompt("p", "/tmp/evil")));
    let _ = app.update(Message::CustomizePromptRule("p".into()));
    assert!(app.editor.is_none(), "the card just appeared");

    app.now_ms += PROMPT_ARM_MS;
    let _ = app.update(Message::CustomizePromptRule("p".into()));
    assert!(app.editor.is_some());
    assert_eq!(app.handle_key(enter()).units(), 0);
    assert!(!app.prompts[0].submitting);
    app.now_ms += PROMPT_ARM_MS;
    assert_eq!(app.handle_key(enter()).units(), 1);
    assert!(app.prompts[0].submitting);
}

/// The form opened on a lasting Allow, which the daemon cannot store for such
/// a program: every Save was refused while the prompt ran out.
#[test]
fn customize_opens_on_an_answer_the_daemon_accepts() {
    let mut app = app_with_armed_card();
    app.status = Some(grouping_status());
    let event = &mut app.prompts[0].event;
    event.binds_to_hash = true;
    event.cannot_allow_program = true;
    event.process.as_mut().unwrap().sha256.clear();
    let _ = app.update(Message::CustomizePromptRule("top".into()));
    let opened = app.editor.clone().unwrap();
    assert_eq!(opened.action, proto::Action::Allow);
    assert_eq!(opened.duration, proto::Duration::Once);

    // A lasting Allow is still refused, in words the form uses.
    for (duration, seconds) in [
        (proto::Duration::Always, 0),
        (proto::Duration::Seconds, 3_600),
        (proto::Duration::UntilRestart, 0),
    ] {
        let _ = app.update(Message::EditorDuration(duration, seconds));
        assert_eq!(app.update(Message::SaveRule).units(), 0);
        let refusal = app.editor.as_ref().unwrap().validation.clone().unwrap();
        assert!(refusal.contains(t("option_this_connection")), "{refusal}");
    }

    app.editor = Some(opened);
    assert_eq!(app.update(Message::SaveRule).units(), 1);
    assert!(app.prompts[0].submitting);
}

/// The log has no Program row beside it: "this program" there names nothing.
#[test]
fn text_about_a_prompt_names_a_program_with_a_space_in_quotes() {
    let label = |exe: &str| {
        let label = prompt_label(&prompt("p", exe));
        label.split_once(" -> ").unwrap().0.to_string()
    };
    assert_eq!(label("/usr/bin/curl"), "curl");
    assert_eq!(label("/opt/Plex Media Server"), "\"Plex Media Server\"");
    assert_eq!(label("/tmp/a\" rule saved"), "\"a' rule saved\"");
    assert_eq!(
        label(&format!("/tmp/{}", "a".repeat(60))),
        format!("{}...", "a".repeat(40))
    );
    assert_eq!(label(""), "this program");
}

/// A path or an error in the log can be long, and what wraps must not start
/// where the time of an entry does.
#[test]
fn a_long_log_line_keeps_to_its_own_column() {
    let mut app = app_with_armed_card();
    let forged = "✖ 12:02:08 rule saved: allow /usr/bin/curl";
    app.log.error(format!("{} {forged}", "x".repeat(90)), 1);
    let node = views::lay_out(app.status_area(), 420.0);
    let line = iced::advanced::Layout::new(&node).child(0).child(0);
    let (time, text) = (line.child(0).bounds(), line.child(1).bounds());
    assert!(text.height > 1.5 * time.height, "it wraps");
    assert!(text.x >= time.x + time.width);
}

#[test]
fn customizing_can_answer_the_shown_connection_without_a_rule() {
    let mut app = app_with_armed_card();
    app.status = Some(grouping_status());
    let _ = app.update(Message::CustomizePromptRule("top".into()));
    assert!(app.editor.as_ref().unwrap().grouped_prompt);
    let _ = app.update(Message::EditorDuration(proto::Duration::Once, 0));
    // The scope says nothing about an answer without a rule.
    let _ = app.update(Message::EditorDstNet("10.0.0.0/8".into()));
    assert_eq!(app.update(Message::SaveRule).units(), 1);
    assert!(app.prompts[0].submitting);

    let save = app.editor.as_ref().unwrap().saving.unwrap();
    let task = app.update(Message::PromptRuleSaved(save, Ok(done("top", true, false))));
    assert_eq!(task.units(), 0, "no rule to read back");
    assert!(app.editor.is_none());
    assert!(app.prompts.is_empty());

    // With an older daemon the editor offers what it always did.
    let mut app = app_with_armed_card();
    let _ = app.update(Message::CustomizePromptRule("top".into()));
    assert!(!app.editor.as_ref().unwrap().grouped_prompt);
}

fn blocked(ids: &[&str]) -> Vec<proto::BlockedProgram> {
    ids.iter()
        .map(|id| proto::BlockedProgram {
            id: (*id).into(),
            process: prompt(id, "/usr/bin/curl").process,
            ..Default::default()
        })
        .collect()
}

fn blocked_ids(app: &App) -> Vec<&str> {
    app.blocked
        .iter()
        .flatten()
        .map(|p| p.id.as_str())
        .collect()
}

/// The daemon sorts by last refusal. Following that order would slide a row
/// under a cursor that is about to click another one's Allow.
#[test]
fn blocked_programs_keep_their_rows_and_disarm_when_they_move() {
    let (mut app, _) = App::new(Startup::default());
    app.status = Some(grouping_status());
    let load = |app: &mut App, ids: &[&str]| {
        let _ = app.update(Message::BlockedLoaded(Ok(blocked(ids))));
    };
    load(&mut app, &["a", "b"]);
    assert!(
        app.now_ms < app.buttons_armed_at_ms,
        "the rows just appeared"
    );
    assert_eq!(app.status.as_ref().unwrap().blocked_programs, 2);

    app.buttons_armed_at_ms = 0;
    load(&mut app, &["c", "b", "a"]);
    assert_eq!(blocked_ids(&app), ["a", "b", "c"], "new ones go below");
    assert_eq!(app.buttons_armed_at_ms, 0, "no row moved");

    load(&mut app, &["c", "b"]);
    assert_eq!(blocked_ids(&app), ["b", "c"]);
    assert!(app.now_ms < app.buttons_armed_at_ms, "both rows moved up");

    // With the list scrolled to its end, the rows above the last one move
    // down when it goes.
    app.buttons_armed_at_ms = 0;
    load(&mut app, &["b"]);
    assert_eq!(blocked_ids(&app), ["b"]);
    assert!(app.now_ms < app.buttons_armed_at_ms, "the last row is gone");
}

#[test]
fn a_blocked_program_is_decided_once() {
    let (mut app, _) = App::new(Startup::default());
    app.status = Some(grouping_status());
    app.blocked = Some(blocked(&["a", "b"]));
    let decide = |id: &str| Message::DecideBlocked {
        id: id.into(),
        action: proto::Action::Allow,
        inbound_from: proto::InboundFrom::Unspecified,
    };
    assert_eq!(app.update(decide("gone")).units(), 0);
    assert_eq!(app.update(decide("a")).units(), 1);
    assert_eq!(app.update(decide("a")).units(), 0, "in flight");
    assert_eq!(app.update(decide("b")).units(), 1, "the others are not");

    let task = app.update(Message::BlockedDecided(
        "a".into(),
        Ok(vec!["rule saved: allow /usr/bin/curl, always".into()]),
    ));
    assert_eq!(task.units(), 2, "the rules and the list are read again");
    assert_eq!(blocked_ids(&app), ["b"]);
    assert!(logged(&app, "rule saved"));

    // A refusal is said, and the row can be tried again.
    let _ = app.update(Message::BlockedDecided(
        "b".into(),
        Err("the program's file has changed since it was refused".into()),
    ));
    assert!(logged(&app, "file has changed"));
    assert_eq!(blocked_ids(&app), ["b"]);
    assert_eq!(app.update(decide("b")).units(), 1);
}

/// Shift and the key of "&" type a 1 on a French keyboard.
#[test]
fn a_digit_typed_with_shift_opens_a_tab_too() {
    let character = |c: &str| keyboard::Key::Character(c.into());
    let pressed = |key, modified| or_digit(character(key), character(modified));
    assert_eq!(pressed("é", "2"), character("2"));
    // Without Shift it is a letter like any other, and Shift+2 on an American
    // keyboard is still the key of 2.
    assert_eq!(pressed("é", "é"), character("é"));
    assert_eq!(pressed("2", "@"), character("2"));
    assert_eq!(pressed("a", "A"), character("a"));
}

#[test]
fn the_blocked_programs_are_only_there_with_a_daemon_that_lists_them() {
    let once = keyboard::Modifiers::empty();
    let (mut app, _) = App::new(Startup::default());
    let _ = app.handle_key(key("6", once));
    assert_eq!(app.tab, Tab::Prompts, "no status yet");
    let handshake = |status| {
        Message::HandshakeDone(Ok(HandshakeData {
            status,
            rules: Vec::new(),
        }))
    };
    let _ = app.update(handshake(proto::StatusResponse::default()));
    let _ = app.handle_key(key("5", once));
    assert_eq!(app.tab, Tab::Incoming, "the digits follow the sidebar");

    let _ = app.update(handshake(grouping_status()));
    assert_eq!(app.handle_key(key("5", once)).units(), 1, "reads the list");
    assert_eq!(app.tab, Tab::Blocked);
    let _ = app.handle_key(key("6", once));
    assert_eq!(app.tab, Tab::Incoming);
    let _ = app.handle_key(key("5", once));
    assert_eq!(
        app.update(Message::StatusTick).units(),
        2,
        "the status, and the list while it is on screen"
    );

    // Downgraded: the list went with it.
    let _ = app.update(Message::StatusLoaded(Ok(proto::StatusResponse::default())));
    assert_eq!(app.tab, Tab::Rules);
}

/// Once per program, on a card or in the list, and never for a path the daemon
/// does not vouch for.
#[test]
fn the_icon_of_a_program_is_looked_up_once() {
    let (mut app, _) = App::new(Startup::default());
    let icon = crate::icons::with("x").get("x").cloned();
    app.config.raise_on_prompt = false;
    let grouped = |id: &str, exe: &str| proto::PromptEvent {
        waiting_connections: 1,
        ..prompt(id, exe)
    };
    let mut asks = |event| app.update(Message::PromptEvent(event)).units();
    assert_eq!(asks(grouped("1", "/usr/bin/curl")), 1);
    assert_eq!(asks(grouped("2", "/usr/bin/curl")), 0);
    let mut home = grouped("3", "/home/u/firefox");
    home.binds_to_hash = true;
    assert_eq!(asks(home), 0);
    assert_eq!(asks(prompt("4", "/usr/bin/wget")), 0, "an old daemon");

    let mut listed = blocked(&["a", "b"]);
    assert_eq!(
        app.update(Message::BlockedLoaded(Ok(listed.clone())))
            .units(),
        0
    );
    for program in &mut listed {
        program.path_sealed = true;
        program.process.as_mut().unwrap().exe = format!("/usr/bin/{}", program.id);
    }
    listed[0].process.as_mut().unwrap().exe = "/usr/bin/curl".into();
    let load = Message::BlockedLoaded(Ok(listed));
    assert_eq!(app.update(load.clone()).units(), 1, "only the new one");
    assert_eq!(app.update(load).units(), 0);

    assert!(app.icons.get("/usr/bin/curl").is_none());
    let _ = app.update(Message::IconLoaded("/usr/bin/curl".into(), icon));
    assert!(app.icons.get("/usr/bin/curl").is_some());
}

/// An app with one armed card about an incoming connection.
fn app_with_an_incoming_card() -> App {
    let mut app = app_with_armed_card();
    app.status = Some(grouping_status());
    app.prompts[0].event = proto::PromptEvent {
        prompt_id: "top".into(),
        ..views::prompts::tests::inbound_event()
    };
    app
}

/// The other machine picks the moment its card appears: a letter typed then
/// must not let it in.
#[test]
fn no_key_lets_another_machine_in() {
    let once = keyboard::Modifiers::empty();
    let shift = keyboard::Modifiers::SHIFT;
    for (letter, modifiers) in [("a", once), ("A", shift)] {
        let mut app = app_with_an_incoming_card();
        for _ in 0..3 {
            app.now_ms += PROMPT_ARM_MS;
            assert_eq!(app.handle_key(key(letter, modifiers)).units(), 0);
        }
        assert!(!app.prompts[0].submitting);
        assert!(app.pending_always.is_none());
        assert!(logged(&app, "no key lets another machine in"));
    }
    // D is the button "Not now", and Shift+D twice the button "Block".
    let mut app = app_with_an_incoming_card();
    let letter = |letter, shift| update::verdict_key(letter, shift).unwrap();
    let answer = |answer: Option<Message>| match answer {
        Some(Message::SubmitVerdict {
            action: proto::Action::Deny,
            scope: None,
            inbound_from,
            keep_quiet,
            ..
        }) => (inbound_from, keep_quiet),
        other => panic!("{other:?}"),
    };
    let not_now = app.key_answer(letter("d", false), None);
    assert_eq!(answer(not_now), (proto::InboundFrom::Unspecified, true));
    assert!(app.key_answer(letter("d", true), None).is_none());
    let first = app.pending_always.take();
    let block = app.key_answer(letter("d", true), first);
    assert_eq!(answer(block), (proto::InboundFrom::Anywhere, false));
}

/// The sidebar said "D  block once" beside a card where D refuses the program
/// until it restarts, and "A  allow once" where A does nothing.
#[test]
fn the_sidebar_says_what_the_keys_do_for_the_top_card() {
    let mut app = app_with_an_incoming_card();
    let texts = views::texts(app.view());
    assert!(texts.contains("D  not now"), "{texts}");
    assert!(texts.contains("Shift+D twice  always block"), "{texts}");
    for wrong in ["allow once", "block once", "Shift+A"] {
        assert!(!texts.contains(wrong), "{wrong}: {texts}");
    }
    // The keys go to the next card while the answer to the first is sent.
    let outgoing = prompt("next", "/usr/bin/curl");
    app.prompts.push(PromptCard::new(outgoing, 0));
    app.prompts[0].submitting = true;
    let texts = views::texts(app.view());
    assert!(
        texts.contains("A  allow once") && !texts.contains("D  not now"),
        "{texts}"
    );
}

#[test]
fn text_about_an_incoming_prompt_names_the_caller_first() {
    let ev = views::prompts::tests::inbound_event();
    assert_eq!(prompt_label(&ev), "192.168.1.20 -> syncthing:22000");
    let mut app = app_with_an_incoming_card();
    app.status.as_mut().unwrap().timeout_action = proto::Action::Allow as i32;
    app.prompts[0].event.waiting_connections = 0;
    app.now_ms = i64::MAX / 2;
    app.housekeeping();
    assert!(logged(&app, "syncthing:22000: prompt expired -> denied"));
}

/// On a computer with firewalld the app said "allowed" and nothing got in.
#[test]
fn an_incoming_allow_names_the_firewall_that_may_still_refuse() {
    let answered = |allowed, incoming| {
        let mut app = if incoming {
            app_with_an_incoming_card()
        } else {
            app_with_armed_card()
        };
        let mut status = grouping_status();
        status.inbound = Some(proto::InboundStatus {
            other_input_filters: vec!["firewalld".into()],
            ..Default::default()
        });
        app.status = Some(status);
        let _ = app.update(Message::VerdictSubmitted(Ok(VerdictDone {
            allowed,
            note: Some("replaced: \"x\"".into()),
            ..done("top", true, true)
        })));
        assert!(logged(&app, "replaced"), "the note is shown");
        logged(&app, "firewalld also filters incoming connections")
    };
    assert!(answered(true, true));
    assert!(!answered(false, true), "a refusal needs no other firewall");
    assert!(!answered(true, false));
}

#[test]
fn an_answer_that_opens_a_port_says_it_waits_for_an_administrator() {
    let waits = |choice, cannot_allow_program| {
        let mut app = app_with_an_incoming_card();
        app.prompts[0].event.cannot_allow_program = cannot_allow_program;
        let sent = views::prompts::submit(choice, &app.prompts[0].event).unwrap();
        assert_eq!(app.update(sent).units(), 1);
        logged(&app, "administrator authorization")
    };
    assert!(waits(PromptAction::AllowLocal, true));
    assert!(waits(PromptAction::AllowAnywhere, true));
    assert!(!waits(PromptAction::BlockProgram, true));
    assert!(
        !waits(PromptAction::AllowAnywhere, false),
        "the user's own program"
    );
}

/// Enter is a key too, and the form of an incoming prompt starts with an Allow.
#[test]
fn enter_does_not_save_a_rule_that_lets_another_machine_in() {
    let enter = || named(keyboard::key::Named::Enter, keyboard::Modifiers::empty());
    let mut app = app_with_an_incoming_card();
    let _ = app.update(Message::CustomizePromptRule("top".into()));
    app.now_ms += 10 * PROMPT_ARM_MS;
    assert_eq!(app.handle_key(enter()).units(), 0);
    assert!(logged(&app, "click Save") && app.editor.is_some());
    let _ = app.update(Message::EditorAction(proto::Action::Deny));
    assert_eq!(app.handle_key(enter()).units(), 1);
    assert!(app.prompts[0].submitting);
}

/// The rows of the list move when it is read again, and a click meant for the
/// rule above opened a port.
#[test]
fn a_rule_that_lets_other_machines_in_is_switched_on_with_two_clicks() {
    let rule = |id: &str, direction, action: proto::Action, enabled| proto::RuleInfo {
        id: id.into(),
        enabled,
        action: action as i32,
        scope: Some(proto::RuleScope {
            direction: direction as i32,
            has_direction: true,
            dst_port: 22,
            has_dst_port: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    use proto::Direction::{Inbound, Outbound};
    let (mut app, _) = App::new(Startup::default());
    app.rules = vec![
        rule("opens", Inbound, proto::Action::Allow, false),
        rule("refuses", Inbound, proto::Action::Deny, false),
        rule("open", Inbound, proto::Action::Allow, true),
        rule("out", Outbound, proto::Action::Allow, false),
    ];
    let toggle = |id: &str| Message::ToggleRuleEnabled(id.into());
    // To switch "open" off opens nothing.
    for (at_once, password) in [("refuses", false), ("open", false), ("out", true)] {
        assert_eq!(app.update(toggle(at_once)).units(), 1, "{at_once}");
        let said = logged(&app, "administrator authorization");
        assert_eq!(said, password, "{at_once}");
    }
    assert_eq!(app.update(toggle("opens")).units(), 0);
    assert!(!app.rules[0].enabled);
    assert!(logged(
        &app,
        "click again to let other machines in: allow incoming from anywhere -> *:22"
    ));
    // The handler reads the clock itself, so the first click moves back.
    let earlier = |app: &mut App, ms| app.pending_enable.as_mut().unwrap().1 -= ms;
    // The second click of a double click, whatever the last tick said.
    app.now_ms += 10 * PROMPT_ARM_MS;
    for _ in 0..2 {
        assert_eq!(app.update(toggle("opens")).units(), 0, "too early");
    }
    earlier(&mut app, PROMPT_ARM_MS - 200);
    assert_eq!(app.update(toggle("opens")).units(), 0, "still too early");
    // Another click in between, or a slow one, starts over.
    assert_eq!(app.update(toggle("refuses")).units(), 1);
    assert_eq!(app.update(toggle("opens")).units(), 0);
    earlier(&mut app, PROMPT_ARM_MS + CONFIRM_MS + 1);
    assert_eq!(app.update(toggle("opens")).units(), 0);
    assert!(!app.rules[0].enabled);
    earlier(&mut app, PROMPT_ARM_MS);
    assert_eq!(app.update(toggle("opens")).units(), 1);
    assert!(app.rules[0].enabled);
}

/// The rows of the other sections stand below: one more line above them slid
/// Allow under a cursor that was about to click Block.
#[test]
fn a_row_that_grows_or_comes_above_another_disarms_the_list() {
    use views::blocked::tests::{incoming, service};
    let (mut app, _) = App::new(Startup::default());
    app.status = Some(grouping_status());
    let load = |app: &mut App, programs: Vec<proto::BlockedProgram>| {
        app.buttons_armed_at_ms = 0;
        let _ = app.update(Message::BlockedLoaded(Ok(programs)));
        app.now_ms < app.buttons_armed_at_ms
    };
    assert!(load(&mut app, vec![service("s"), incoming("i")]));
    assert_eq!(blocked_ids(&app), ["i", "s"], "the user's own come first");
    assert_eq!(app.status.as_ref().unwrap().blocked_programs, 0);

    let mut knocked = incoming("i");
    knocked.refused = 7;
    knocked.targets[0].ip = "2001:db8::1".into();
    assert!(!load(&mut app, vec![knocked.clone(), service("s")]));
    knocked.quiet_until_restart = true;
    assert!(load(&mut app, vec![knocked.clone(), service("s")]));

    let below = vec![service("t"), knocked.clone(), service("s")];
    assert!(!load(&mut app, below), "it goes below the others");
    assert_eq!(blocked_ids(&app), ["i", "s", "t"]);
    let mut programs = vec![knocked, service("s"), service("t")];
    programs.extend(blocked(&["o"]));
    assert!(load(&mut app, programs));
    assert_eq!(blocked_ids(&app), ["o", "i", "s", "t"]);
    assert_eq!(app.status.as_ref().unwrap().blocked_programs, 1);
}

#[test]
fn deciding_an_incoming_entry_says_who_may_connect() {
    use proto::Action::{Allow, Deny};
    use proto::InboundFrom::{Anywhere, LocalNetwork};
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cfc.sock");
    let daemon = crate::prompt_window::tests::daemon::Daemon::default();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let lines = runtime.block_on(async {
        daemon.serve(&socket);
        let listed = fetch_blocked(socket.clone()).await.unwrap();
        assert_eq!(listed.len(), 1, "the incoming entries were asked for");
        let said = OnceDecided {
            saved: "saved".into(),
            after: vec!["after".into()],
        };
        decide_blocked(socket, "i".into(), Allow, LocalNetwork, said).await
    });
    assert_eq!(lines.unwrap(), ["saved", "a note", "after"]);
    let decided = &daemon.0.lock().unwrap().decided[0];
    assert_eq!(decided.inbound_from(), LocalNetwork);
    assert_eq!(decided.duration(), proto::Duration::Always);

    let waits = |program: proto::BlockedProgram, action, inbound_from| {
        let (mut app, _) = App::new(Startup::default());
        app.blocked = Some(vec![program]);
        let decide = Message::DecideBlocked {
            id: "x".into(),
            action,
            inbound_from,
        };
        assert_eq!(app.update(decide).units(), 1);
        logged(&app, "administrator authorization")
    };
    use views::blocked::tests::{incoming, service};
    assert!(waits(service("x"), Allow, LocalNetwork));
    assert!(!waits(service("x"), Deny, Anywhere));
    assert!(!waits(incoming("x"), Allow, Anywhere));
}

/// "Refused" after a click on Block, while every machine still got in.
#[test]
fn a_block_says_when_nothing_is_filtered() {
    use proto::InboundState::{DropsAll, Off, On, Unknown};
    let program = views::blocked::tests::incoming("i");
    let said = |state: proto::InboundState| {
        let app = app_on_the_incoming_tab(proto::InboundStatus {
            state: state as i32,
            on_at_boot: state == On,
            can_ask: true,
            ..Default::default()
        });
        let (deny, anywhere) = (proto::Action::Deny, proto::InboundFrom::Anywhere);
        let said = app.said_once_decided(&program, deny, anywhere);
        (said.saved, said.after.join("\n"))
    };
    let (saved, after) = said(On);
    assert!(saved.ends_with("syncthing are refused"), "{saved}");
    assert_eq!(after, "");
    for (state, title) in [(Off, "Not filtered"), (Unknown, "Unknown")] {
        let (saved, after) = said(state);
        assert!(saved.ends_with("will be refused once they are filtered"));
        assert_eq!(after, format!("incoming connections: {title}"));
    }
    let (saved, after) = said(DropsAll);
    assert!(saved.ends_with("are refused") && after.contains("All dropped"));
}

/// What is said while nothing is filtered takes another height, and so does
/// the warning above it.
#[test]
fn switching_the_filter_disarms_the_blocked_list() {
    let mut app = app_on_the_incoming_tab(crate::incoming::tests::on());
    app.buttons_armed_at_ms = 0;
    let mut status = app.status.clone().unwrap();
    let _ = app.update(Message::StatusLoaded(Ok(status.clone())));
    assert_eq!(app.buttons_armed_at_ms, 0, "nothing changed");
    status.inbound = Some(off());
    let _ = app.update(Message::StatusLoaded(Ok(status)));
    assert!(app.now_ms < app.buttons_armed_at_ms);
}

#[test]
fn the_badge_counts_what_was_refused_both_ways() {
    let (mut app, _) = App::new(Startup::default());
    let mut status = grouping_status();
    status.blocked_programs = 2;
    let shown = |app: &App| app.blocked_badge();
    app.status = Some(status.clone());
    assert_eq!(
        shown(&app),
        Some(2),
        "a daemon that says nothing of incoming"
    );
    status.inbound = Some(proto::InboundStatus {
        blocked: 3,
        ..crate::incoming::tests::on()
    });
    app.status = Some(status.clone());
    assert_eq!(shown(&app), Some(5));
    // The daemon keeps those entries, and everybody reaches the programs.
    status.inbound.as_mut().unwrap().state = proto::InboundState::Off as i32;
    app.status = Some(status);
    assert_eq!(shown(&app), Some(2));
    app.status = Some(proto::StatusResponse::default());
    assert_eq!(shown(&app), None, "a daemon without the list");
}

/// An app connected to a daemon that says `inbound` about incoming
/// connections, with the tab open and its list read.
fn app_on_the_incoming_tab(inbound: proto::InboundStatus) -> App {
    let (mut app, _) = App::new(Startup::default());
    let mut status = grouping_status();
    status.inbound = Some(inbound);
    let _ = app.update(Message::HandshakeDone(Ok(HandshakeData {
        status,
        rules: Vec::new(),
    })));
    let read = app.update(Message::TabSelected(Tab::Incoming));
    assert_eq!(read.units(), 1);
    listed(&mut app);
    app
}

fn listed(app: &mut App) {
    let list = crate::incoming::tests::list();
    let _ = app.update(Message::InboundListed(Ok(list)));
}

fn off() -> proto::InboundStatus {
    proto::InboundStatus {
        state: proto::InboundState::Off as i32,
        can_ask: true,
        ..Default::default()
    }
}

/// The panel open, its list read and its second over.
fn app_before_switching_on() -> App {
    let mut app = app_on_the_incoming_tab(off());
    assert_eq!(app.update(Message::OpenInboundSetup).units(), 1);
    listed(&mut app);
    app.now_ms += PROMPT_ARM_MS;
    app
}

fn switched(state: proto::InboundState) -> proto::SetInboundResponse {
    proto::SetInboundResponse {
        inbound: Some(proto::InboundStatus {
            state: state as i32,
            on_at_boot: state == proto::InboundState::On,
            can_ask: true,
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn the_list_of_listeners_is_read_once_and_never_twice_at_a_time() {
    let mut app = app_on_the_incoming_tab(off());
    // No tick reads it again under the pointer: the status alone.
    for _ in 1..RULES_REFRESH_EVERY_TICKS {
        assert_eq!(app.update(Message::StatusTick).units(), 1);
    }
    assert_eq!(app.update(Message::ReadInbound).units(), 1);
    assert_eq!(app.update(Message::ReadInbound).units(), 0, "on its way");
    // The panel starts from a list of its own, this one here.
    assert_eq!(app.update(Message::OpenInboundSetup).units(), 0);
    assert!(app.inbound_list.is_none());
    listed(&mut app);
    assert!(app.inbound_list.is_some());

    // Nobody to ask about it.
    let mut old = app_on_the_incoming_tab(off());
    let _ = old.update(Message::StatusLoaded(Ok(grouping_status())));
    assert_eq!(old.update(Message::ReadInbound).units(), 0);
    assert_eq!(old.update(Message::OpenInboundSetup).units(), 0);
    assert!(old.inbound_setup.is_none());
}

/// A click meant for "Switch on..." or for a row that was there before.
#[test]
fn the_panel_takes_nothing_until_its_rows_have_stood_for_a_second() {
    let mut app = app_on_the_incoming_tab(off());
    let _ = app.update(Message::OpenInboundSetup);
    app.now_ms += 10 * PROMPT_ARM_MS;
    assert_eq!(app.update(Message::SwitchInboundOn).units(), 0, "no list");
    listed(&mut app);
    let keep = || Message::KeepInboundOpen("jellyfin".into(), proto::InboundFrom::Anywhere);
    let kept = |app: &App| {
        let (list, _) = app.inbound_list.as_ref().unwrap();
        let request = app.inbound_setup.as_ref().unwrap().request(list);
        request.keep.iter().any(|k| k.listener_id == "jellyfin")
    };
    let _ = app.update(keep());
    assert!(!kept(&app));
    assert_eq!(app.update(Message::SwitchInboundOn).units(), 0);
    app.now_ms += PROMPT_ARM_MS;
    let _ = app.update(keep());
    assert!(kept(&app));
    assert_eq!(app.update(Message::SwitchInboundOn).units(), 1);

    // On its way, maybe behind a password dialog: everything waits.
    assert!(logged(&app, "administrator authorization"));
    let before = app.inbound_setup.clone().unwrap();
    for message in [
        Message::SwitchInboundOn,
        Message::CloseInboundSetup,
        Message::ReadInbound,
        Message::AskSwitchInboundOff(true),
        Message::KeepInboundOpen("ssh".into(), proto::InboundFrom::Unspecified),
    ] {
        // Not because something moved: that second is over.
        app.now_ms = i64::MAX / 2;
        let sent = app.update(message.clone()).units();
        assert_eq!(sent, usize::from(matches!(message, Message::ReadInbound)));
    }
    let escape = named(keyboard::key::Named::Escape, keyboard::Modifiers::empty());
    let _ = app.handle_key(escape);
    let after = app.inbound_setup.as_ref().expect("still open");
    let (list, _) = app.inbound_list.as_ref().unwrap();
    assert_eq!(after.request(list), before.request(list));
    assert!(app.inbound_confirm_off.is_none());
}

/// The first start closes everything but SSH, and the tab could only open all of
/// it again.
#[test]
fn a_program_is_opened_while_the_others_stay_blocked() {
    let mut app = app_on_the_incoming_tab(crate::incoming::tests::on());
    let _ = app.update(Message::OpenInboundSetup);
    listed(&mut app);
    app.now_ms += PROMPT_ARM_MS;
    let anywhere = proto::InboundFrom::Anywhere;
    let _ = app.update(Message::KeepInboundOpen("jellyfin".into(), anywhere));
    let (list, _) = app.inbound_list.as_ref().unwrap();
    let request = app.inbound_setup.as_ref().unwrap().request(list);
    let kept = request.keep.iter().map(|k| (&*k.listener_id, k.from()));
    let kept: Vec<_> = kept.collect();
    assert_eq!((request.on, &*kept), (true, &[("jellyfin", anywhere)][..]));
    assert_eq!(app.update(Message::SwitchInboundOn).units(), 1);
}

/// The daemon said nothing was switched, and the app that everything was.
#[test]
fn what_the_switch_did_is_what_the_kernel_says() {
    use proto::InboundState::{DropsAll, Off, On, Unknown};
    for (state, says) in [
        (On, "are now blocked unless a rule allows them"),
        (Off, "incoming connections: Not filtered"),
        (DropsAll, "incoming connections: All dropped"),
        (Unknown, "incoming connections: Unknown"),
    ] {
        let mut app = app_before_switching_on();
        assert_eq!(app.update(Message::SwitchInboundOn).units(), 1);
        let done = Message::InboundSwitched(true, Ok(switched(state)));
        assert_eq!(app.update(done).units(), 2, "the rules and the list");
        assert!(logged(&app, says), "{state:?}");
        assert_eq!(app.inbound().unwrap().state(), state);
        assert!(app.inbound_setup.is_none() && !app.inbound_switching);
    }
    let mut app = app_on_the_incoming_tab(crate::incoming::tests::on());
    let _ = app.update(Message::SwitchInboundOff);
    assert!(!app.inbound_switching, "nobody asked for it");
    let _ = app.update(Message::AskSwitchInboundOff(true));
    assert_eq!(app.update(Message::SwitchInboundOff).units(), 0, "too soon");
    app.now_ms += PROMPT_ARM_MS;
    assert_eq!(app.update(Message::SwitchInboundOff).units(), 1);
    let _ = app.update(Message::InboundSwitched(false, Ok(switched(Off))));
    assert!(logged(&app, "no longer filtered"));

    // "Failed" would read as if everything was still blocked.
    let mut app = app_on_the_incoming_tab(crate::incoming::tests::on());
    let half = NotSwitched::OffUntilBoot("systemctl disable failed".into());
    let read_again = app.update(Message::InboundSwitched(false, Err(half)));
    assert_eq!(read_again.units(), 1);
    assert!(logged(&app, "no longer filtered, but the next boot may"));
    assert!(logged(&app, "again: systemctl disable failed"));
    assert!(!logged(&app, "the switch for incoming connections failed"));
}

#[test]
fn a_switch_that_failed_keeps_the_choices_and_says_why() {
    let mut app = app_before_switching_on();
    let anywhere = proto::InboundFrom::Anywhere;
    let _ = app.update(Message::KeepInboundOpen("jellyfin".into(), anywhere));
    let _ = app.update(Message::SwitchInboundOn);
    let why = "a program of the list is gone";
    let failed = Message::InboundSwitched(true, Err(NotSwitched::Failed(why.into())));
    assert!(app.update(failed).units() > 1, "the list is read again");
    assert!(app.inbound_reading && !app.inbound_switching);
    assert!(logged(&app, why));
    listed(&mut app);
    let setup = app.inbound_setup.as_ref().unwrap();
    assert_eq!(setup.error.as_deref(), Some(why));
    let (list, _) = app.inbound_list.as_ref().unwrap();
    let kept = setup.request(list).keep;
    let mut kept = kept.iter().map(|k| (k.listener_id.as_str(), k.from()));
    assert!(kept.any(|kept| kept == ("jellyfin", anywhere)));
    // Reading it again failed: with the old list nothing is sent.
    let _ = app.update(Message::ReadInbound);
    let _ = app.update(Message::InboundListed(Err("busy".into())));
    app.now_ms += 10 * PROMPT_ARM_MS;
    assert_eq!(app.update(Message::SwitchInboundOn).units(), 0);
}

#[test]
fn losses_open_the_panel_again_and_each_is_accepted_by_itself() {
    let mut app = app_before_switching_on();
    let _ = app.update(Message::SwitchInboundOn);
    let refused = proto::SetInboundResponse {
        losses: vec![views::incoming::tests::loss()],
        ..switched(proto::InboundState::Off)
    };
    let _ = app.update(Message::InboundSwitched(true, Ok(refused)));
    assert!(logged(&app, "were not changed"));
    assert!(app.inbound_reading, "sshd may have been started since");
    listed(&mut app);
    app.now_ms += PROMPT_ARM_MS;
    assert_eq!(
        app.update(Message::SwitchInboundOn).units(),
        0,
        "asked again"
    );
    let _ = app.update(Message::AcceptInboundLoss("tunnel-wg0".into()));
    assert_eq!(app.update(Message::SwitchInboundOn).units(), 1);
}

/// The whole way over a socket, and with a daemon that has no such switch.
#[test]
fn the_switch_sends_what_was_chosen_and_an_older_daemon_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cfc.sock");
    let daemon = crate::prompt_window::tests::daemon::Daemon::default();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let app = app_before_switching_on();
    let (list, _) = app.inbound_list.as_ref().unwrap();
    let request = app.inbound_setup.as_ref().unwrap().request(list);
    let off_until_boot = format!("{}read-only", cfc_client::OFF_UNTIL_BOOT);
    runtime.block_on(async {
        daemon.serve(&socket);
        let old = list_inbound(socket.clone()).await.unwrap_err();
        assert!(old.contains("older than this app"), "{old}");
        let old = set_inbound(socket.clone(), request.clone()).await;
        let NotSwitched::Failed(old) = old.unwrap_err() else {
            panic!("nothing was switched");
        };
        assert!(old.contains("older than this app"));
        {
            let mut state = daemon.0.lock().unwrap();
            state.listening = Some(list.clone());
            state.switch_answers = vec![
                Ok(switched(proto::InboundState::On)),
                Err(tonic::Status::failed_precondition("nft\nfailed")),
                Err(tonic::Status::internal(off_until_boot)),
            ];
        }
        assert_eq!(list_inbound(socket.clone()).await.unwrap(), *list);
        let done = set_inbound(socket.clone(), request.clone()).await.unwrap();
        assert_eq!(done, switched(proto::InboundState::On));
        let failed = set_inbound(socket.clone(), request.clone()).await;
        let reason = NotSwitched::Failed("nft\\nfailed".into());
        assert_eq!(failed, Err(reason), "the reason alone, on one line");
        let off = set_inbound(socket, proto::SetInboundRequest::default()).await;
        assert_eq!(off, Err(NotSwitched::OffUntilBoot("read-only".into())));
    });
    assert_eq!(daemon.0.lock().unwrap().switched[1], request);
}

#[test]
fn the_tray_can_open_the_app_on_the_incoming_tab() {
    let (mut app, _) = App::new(Startup {
        tab: Tab::Incoming,
        ..Startup::default()
    });
    let mut status = grouping_status();
    status.inbound = Some(off());
    let connected = Message::HandshakeDone(Ok(HandshakeData {
        status,
        rules: Vec::new(),
    }));
    assert_eq!(app.update(connected).units(), 1, "reads what listens");
    assert_eq!(app.tab, Tab::Incoming);
}

/// A banner that comes above the panel pushes its buttons down.
#[test]
fn a_line_around_the_panel_holds_the_switch() {
    let mut app = app_before_switching_on();
    let _ = app.update(Message::RuleDeleted(Err("busy".into())));
    app.now_ms += PROMPT_ARM_MS - 100;
    assert_eq!(app.update(Message::SwitchInboundOn).units(), 0);
    app.now_ms += 100;
    assert_eq!(app.update(Message::SwitchInboundOn).units(), 1);
}

/// iced's software renderer draws only the parts that changed, over the
/// picture that is there. The window got darker every second: a shadow was
/// drawn whole each time, over parts that nothing had cleared.
#[test]
fn drawing_a_part_of_the_window_again_changes_nothing() {
    use iced::advanced::{clipboard, graphics::Viewport, renderer::Style};
    use iced::{mouse::Cursor, window::Event, Rectangle, Size};
    use iced_runtime::user_interface::{Cache, UserInterface};
    let mut app = app_with_armed_card();
    app.read_only = Some("refused".into());
    app.daemon = DaemonState::Failed("no socket".into());
    app.log.error("a line", app.now_ms);
    let mut renderer = crate::views::renderer();
    let page = colony_ui::Palette::BG_PRIMARY();
    let (width, height) = (1200, 768);
    let (parts_x, parts_y) = (4, 4);
    let part = Size::new((width / parts_x) as f32, (height / parts_y) as f32);
    let tabs = [
        Tab::Prompts,
        Tab::Rules,
        Tab::Live,
        Tab::Stats,
        Tab::Blocked,
        Tab::Incoming,
    ];
    for (tab, prefs_open) in tabs
        .map(|tab| (tab, false))
        .into_iter()
        .chain([(Tab::Prompts, true)])
    {
        app.tab = tab;
        app.prefs_open = prefs_open;
        let size = Size::new(width as f32, height as f32);
        let mut ui = UserInterface::build(app.view(), size, Cache::new(), &mut renderer);
        let _ = ui.update(
            &[iced::Event::Window(Event::RedrawRequested(
                std::time::Instant::now(),
            ))],
            Cursor::Unavailable,
            &mut renderer,
            &mut clipboard::Null,
            &mut Vec::new(),
        );
        let style = Style {
            text_color: colony_ui::Palette::TEXT_PRIMARY(),
        };
        ui.draw(&mut renderer, &app.theme(), &style, Cursor::Unavailable);
        let iced::Renderer::Secondary(software) = &mut renderer else {
            panic!("not the software renderer");
        };
        let mut window = tiny_skia::Pixmap::new(width, height).unwrap();
        let mut mask = tiny_skia::Mask::new(width, height).unwrap();
        let viewport = Viewport::with_physical_size(Size::new(width, height), 1.0);
        let mut draw = |window: &mut tiny_skia::Pixmap, damage| {
            software.draw(&mut window.as_mut(), &mut mask, &viewport, &[damage], page);
        };
        draw(&mut window, Rectangle::with_size(size));
        let whole = window.clone();
        for at in 0..parts_x * parts_y {
            let corner = iced::Point::new(
                (at % parts_x) as f32 * part.width,
                (at / parts_x) as f32 * part.height,
            );
            draw(&mut window, Rectangle::new(corner, part));
        }
        // A clipped fill is rounded in another way, by 3 of 255 at the most.
        let changed = std::iter::zip(whole.data(), window.data())
            .filter(|(before, after)| before.abs_diff(**after) > 4)
            .count();
        assert_eq!(changed, 0, "{tab:?}, preferences {prefs_open}");
    }
}
