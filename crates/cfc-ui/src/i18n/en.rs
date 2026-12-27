//! English strings, the canonical ones. A new string starts here, then gets
//! its French twin in `fr.rs` under the same key.

pub(super) const STRINGS: &[(&str, &str)] = &[
    // Sidebar
    ("tab_prompts", "Prompts"),
    ("tab_rules", "Rules"),
    ("tab_live", "Live"),
    ("tab_stats", "Stats"),
    ("tab_blocked", "Blocked programs"),
    ("tab_incoming", "Incoming connections"),
    ("nav_views", "Views"),
    ("hint_switch_tab", "1-5  switch tab"),
    ("hint_switch_tab_blocked", "1-6  switch tab"),
    ("hint_keys_title", "Keys answer the top prompt:"),
    ("hint_allow_once", "A  allow once"),
    ("hint_block_once", "D  block for now"),
    ("hint_deny_once", "D  block once"),
    ("hint_not_now", "D  not now"),
    ("hint_allow_program", "Shift+A twice  always allow program"),
    ("hint_block_program", "Shift+D twice  always block program"),
    // Header and status log
    ("title_prompts", "Pending prompts"),
    ("title_live", "Live connections"),
    ("badge_connecting", "connecting"),
    ("badge_paused", "paused"),
    ("badge_reconnecting", "reconnecting"),
    ("badge_connected", "connected"),
    ("badge_disconnected", "disconnected"),
    ("badge_not_enforcing", "not enforcing"),
    ("badge_no_kernel", "kernel part not running"),
    ("button_pause", "Pause"),
    ("button_resume", "Resume"),
    ("button_reconnect", "Reconnect"),
    ("button_reconnect_in", "Reconnect ({secs}s)"),
    ("log_dismiss_all", "dismiss all"),
    ("read_only_banner", "This copy may only read: the daemon refused the change."),
    ("unknown", "unknown"),
    (
        "log_prompt_expired",
        "{prompt}: prompt expired -> {verdict} by default",
    ),
    (
        "log_prompt_over",
        "{prompt}: this prompt is over, no answer needed",
    ),
    (
        "log_customized_prompt_gone",
        "the prompt being customized is gone; Save now stores a new rule",
    ),
    ("log_list_rules_failed", "listing rules failed: {error}"),
    (
        "log_list_blocked_failed",
        "listing blocked programs failed: {error}",
    ),
    (
        "log_decide_blocked_failed",
        "no rule was saved for the blocked program: {error}",
    ),
    ("log_in_allowed_local", "rule saved: the local network can reach {name}"),
    ("log_in_allowed_anywhere", "rule saved: any address can reach {name}"),
    ("log_in_blocked", "rule saved: incoming connections to {name} are refused"),
    (
        "log_in_blocked_later",
        "rule saved: incoming connections to {name} will be refused once they are filtered",
    ),
    ("log_rule_deleted", "rule deleted"),
    (
        "log_rule_already_gone",
        "rule was already gone on the daemon",
    ),
    ("log_delete_failed", "delete failed: {error}"),
    (
        "log_prompt_already_expired",
        "prompt already expired - the daemon answered it",
    ),
    ("log_verdict_failed", "verdict failed: {error}"),
    (
        "log_verdict_failed_pending",
        "verdict failed: {error} - the prompt is still waiting for an answer",
    ),
    (
        "log_waiting_for_admin",
        "Waiting for administrator authorization...",
    ),
    (
        "log_confirm_allow_program",
        "press Shift+A again to confirm: {consequence}",
    ),
    (
        "log_confirm_block_program",
        "press Shift+D again to confirm: {consequence}",
    ),
    (
        "log_always_needs_button",
        "{consequence}: the window took focus after this prompt arrived, so only the card's \
         button can do that",
    ),
    ("log_in_keys_cannot_allow", "no key lets another machine in: use the buttons on the card"),
    ("log_in_keys_cannot_save", "no key lets another machine in: click Save"),
    ("log_in_confirm_enable", "click again to let other machines in: {summary}"),
    ("log_in_on", "incoming connections are now blocked unless a rule allows them"),
    ("log_in_off", "incoming connections are no longer filtered"),
    (
        "log_in_off_until_boot",
        "incoming connections are no longer filtered, but the next boot may filter them again: \
         {error}",
    ),
    ("log_in_failed", "the switch for incoming connections failed: {error}"),
    (
        "log_in_losses",
        "incoming connections were not changed: read what you would lose in the tab \"Incoming \
         connections\"",
    ),
    ("log_in_state", "incoming connections: {state}"),
    ("log_enforcement_paused", "enforcement paused - {resume}"),
    ("log_enforcement_resumed", "enforcement resumed"),
    ("log_pause_failed", "pause failed: {error}"),
    ("log_save_rule_failed", "saving rule failed: {error}"),
    ("log_toggle_rule_failed", "changing the rule failed: {error}"),
    ("log_rule_saved", "rule saved: {summary}, {duration}"),
    (
        "log_rule_saved_disabled",
        "rule saved: {summary}, {duration}, disabled",
    ),
    ("log_daemon_unreachable", "daemon unreachable, retrying..."),
    (
        "log_daemon_unreachable_hint",
        "daemon unreachable, retrying... - {hint}",
    ),
    (
        "error_no_lasting_rule",
        "the answer applied, but no lasting rule was saved",
    ),
    (
        "error_rule_unconfirmed",
        "the verdict applied, but this daemon did not confirm a standing rule; restart the \
         updated daemon",
    ),
    // Verdicts, durations and provenance
    ("verb_allows", "allows"),
    ("verb_denies", "denies"),
    ("verb_rejects", "rejects"),
    ("verb_answers", "answers"),
    ("past_allowed", "allowed"),
    ("past_denied", "denied"),
    ("past_rejected", "rejected"),
    ("past_answered", "answered"),
    ("action_allow", "allow"),
    ("action_deny", "deny"),
    ("action_reject", "reject"),
    ("duration_once", "once"),
    ("duration_until_restart", "until restart"),
    ("duration_always", "always"),
    ("duration_seconds", "seconds"),
    ("resume_manually", "until resumed manually"),
    ("resume_now", "resuming..."),
    ("resume_in", "resumes in {time}"),
    ("uptime_days", "{days}d {hours}h"),
    ("provenance_verified", "verified"),
    ("provenance_pkg_verified", "{package} (verified)"),
    ("provenance_modified", "MODIFIED since install"),
    (
        "provenance_pkg_modified",
        "{package} - MODIFIED since install",
    ),
    ("provenance_unpackaged", "not from a package"),
    ("provenance_pkg_unverified", "{package} (unverified)"),
    // Prompts
    ("prompts_empty_title", "No pending prompts"),
    (
        "prompts_empty_body",
        "Connections that no rule decides will appear here for you to allow or block.",
    ),
    (
        "prompts_empty_keys",
        "Keyboard, on the top prompt: A allow once / D block for now; Shift+A twice always \
         allows this program, Shift+D twice always blocks it, on a prompt that arrived while \
         this window had focus.",
    ),
    (
        "prompts_empty_keys_grouped",
        "Keyboard, on the top prompt: A allows and D blocks the connection shown, once; Shift+A \
         twice always allows the program, Shift+D twice always blocks it, on a prompt that \
         arrived while this window had focus. No key allows an incoming connection, and D means \
         \"Not now\" there.",
    ),
    ("prompt_row_program", "Program"),
    ("prompt_row_path", "Path"),
    ("prompt_row_cmdline", "Command line"),
    ("prompt_row_process", "Process"),
    ("prompt_row_user", "User"),
    ("prompt_row_cwd", "Working dir"),
    ("prompt_row_binding", "File"),
    ("prompt_row_checksum", "Checksum"),
    ("prompt_row_package", "Package"),
    ("prompt_row_source", "Source"),
    ("prompt_row_remote", "Remote"),
    ("prompt_row_peer", "From"),
    ("prompt_row_local_port", "Local port"),
    ("prompt_row_service", "Service"),
    ("prompt_row_protocol", "Protocol"),
    ("prompt_row_started", "Started"),
    (
        "prompt_binding_no_hash",
        "File content not identified; no lasting Allow can be saved",
    ),
    (
        "prompt_binding_pinned",
        "\"Allow this program\" will be tied to this exact file",
    ),
    ("prompt_binding_pinned_in", "Allow will be tied to this exact file"),
    ("prompt_note_user_writable", "(user-writable path)"),
    ("prompt_note_not_hashed", "(not hashed)"),
    ("prompt_note_verified_name", "(verified name)"),
    ("prompt_note_unverified_name", "(unverified name)"),
    ("prompt_note_peer_local", "(on the local network)"),
    ("prompt_note_peer_outside", "(not on the local network)"),
    ("prompt_note_peer_guest", "(VM or container)"),
    (
        "prompt_undecided",
        "Rule \"{rule}\" may apply, but the program could not be fully identified; your \
         answer applies to this connection.",
    ),
    (
        "prompt_undecided_program",
        "Rule \"{rule}\" may apply, but the program could not be fully identified.",
    ),
    ("prompt_pid", "pid {pid}"),
    ("prompt_pid_parent", "pid {pid} (parent pid {ppid})"),
    ("prompt_incoming", "Incoming connection"),
    ("prompt_outgoing", "Outgoing connection"),
    ("prompt_this_program", "this program"),
    ("prompt_others_none", "No other connection"),
    ("prompt_others_one", "+1 other connection"),
    ("prompt_others", "+{count} other connections"),
    ("prompt_processes", "{count} processes"),
    ("prompt_details_show", "{line} (show)"),
    ("prompt_details_hide", "{line} (hide)"),
    ("prompt_command_lines", "Different command lines, 5 at most:"),
    ("prompt_other_targets", "Other destinations, the last 5:"),
    ("prompt_same_target", "Same destination as the one shown"),
    ("prompt_other_peers", "Other addresses, the last 5:"),
    ("prompt_peer_to_port", "{peer} to port {port}"),
    ("prompt_same_peer", "Same address as the one shown"),
    ("prompt_over", "This prompt is over"),
    ("prompt_answering", "Answer sent, waiting for the daemon"),
    ("prompt_action_allow_program", "Allow this program"),
    ("prompt_action_block_program", "Block this program"),
    ("prompt_action_block_once", "Block for now"),
    ("prompt_action_allow_once", "Allow once"),
    ("prompt_action_allow_connection", "Allow this connection only"),
    ("prompt_action_allow_local", "Allow from the local network"),
    ("prompt_action_allow_anywhere", "Allow from anywhere"),
    ("prompt_action_block_port", "Block this port"),
    (
        "prompt_consequence_allow_connection",
        "Store no rule; any other connection of this program gets a new prompt",
    ),
    (
        "prompt_consequence_block_for",
        "Refuse {program} without asking for {time}, then ask again",
    ),
    (
        "prompt_consequence_block_destination_for",
        "Refuse this destination without asking for {time}, then ask again",
    ),
    (
        "prompt_consequence_block_now",
        "Refuse what is waiting and ask again at the next connection",
    ),
    (
        "prompt_consequence_allow_program",
        "Always allow {program} to connect",
    ),
    (
        "prompt_consequence_block_program",
        "Always block {program} from connecting",
    ),
    (
        "prompt_consequence_block_once",
        "Deny this connection only and ask again next time",
    ),
    (
        "prompt_consequence_allow_once",
        "Permit this connection only and ask again next time",
    ),
    (
        "prompt_consequence_allow_local",
        "Wi-Fi or cable networks you join (no VPN), VMs and containers here can reach {program}, on \
         any port, for your user only",
    ),
    (
        "prompt_consequence_allow_anywhere",
        "Any address can reach {program}, the internet included, on any port, for your user \
         only",
    ),
    ("prompt_consequence_block_in", "Refuse every incoming connection to {program}"),
    (
        "prompt_consequence_allow_local_port",
        "Wi-Fi or cable networks you join (no VPN), VMs and containers here can reach port {port}, \
         whatever program listens there",
    ),
    (
        "prompt_consequence_allow_anywhere_port",
        "Any address can reach port {port}, the internet included, whatever program listens \
         there",
    ),
    (
        "prompt_consequence_block_port",
        "Refuse every incoming connection to port {port}, whatever program listens there",
    ),
    (
        "prompt_consequence_not_now_in",
        "Refuse incoming connections to {program} without asking until it restarts, for {time} \
         at least",
    ),
    ("prompt_key_target", "A / D answer this prompt"),
    (
        "prompt_key_target_once",
        "A / D answer the connection shown",
    ),
    ("prompt_key_target_in", "D means \"Not now\"; to allow, use the card's buttons"),
    ("prompt_customize_title", "Customize"),
    (
        "prompt_customize_consequence",
        "Choose how long, a destination, or this connection only",
    ),
    (
        "prompt_customize_consequence_in",
        "Choose how long, one port, one address, or this connection only",
    ),
    (
        "prompt_cannot_allow",
        "The content of this program's file could not be identified, so no lasting Allow can be \
         stored for it. A lasting Block can.",
    ),
    (
        "prompt_cannot_block",
        "No rule can name this program, so there is no lasting answer for it here.",
    ),
    (
        "prompt_in_covers",
        "Allow and Block cover all its ports and everything it runs (scripts, games).",
    ),
    (
        "prompt_in_allow_by_port",
        "File not identified: Allow opens port {port} for any program that listens there, with \
         an administrator password.",
    ),
    (
        "prompt_in_by_port",
        "No rule can name it: the answers are about port {port} and any program that listens \
         there. Allow asks for an administrator password.",
    ),
    ("prompt_customize", "Customize this rule before creating it"),
    (
        "prompt_unscopable",
        "No executable path for this flow - a \"this program\" rule would have an empty \
         program and match everything, so only the one-off answers are available.",
    ),
    (
        "prompt_no_deadline",
        "no deadline - waiting for your answer",
    ),
    ("prompt_countdown", "daemon {verb} automatically in {time}"),
    ("copy", "copy"),
    // The prompt window
    ("card_wants", "wants to connect"),
    ("card_receives", "is receiving a connection"),
    ("card_unidentified", "program not identified"),
    ("card_unknown", "Unknown program"),
    ("card_unknown_target", "Unknown destination"),
    ("card_answering", "answer sent"),
    ("card_queue", "1 of {count}"),
    ("card_port", "port {port}"),
    ("card_to_port", "to port {port}"),
    ("card_allow", "Allow"),
    ("card_allow_local", "local network"),
    ("card_block", "Block"),
    ("card_not_now", "Not now"),
    ("card_until_relaunch", "until it restarts, {time}+"),
    ("card_until_restart", "until it restarts"),
    ("card_details", "Details"),
    ("card_note_rule", "Both store a rule for all its connections."),
    (
        "card_note_pinned",
        "Both store a rule for all its connections. Allow is tied to this exact file.",
    ),
    (
        "card_note_once",
        "Not identified, so only this connection can be allowed. Block stores a rule for all \
         of them.",
    ),
    (
        "card_note_no_rule",
        "No rule can name it: only this connection can be allowed.",
    ),
    (
        "card_note_no_rule_quiet",
        "No rule can name it: only this connection can be allowed. \"Not now\" refuses \
         this destination for {time}.",
    ),
    ("card_note_in", "Covers all its ports and everything it runs (scripts, games)."),
    ("card_note_in_local", "\"Local network\": Wi-Fi or cable, without VPNs."),
    (
        "card_note_in_outside",
        "This address is not on the local network: only \"from anywhere\" lets it in.",
    ),
    ("card_note_in_guest", "A VM or container counts as local network."),
    ("card_note_in_pinned", "Allow is tied to this exact file."),
    (
        "card_note_in_allow_by_port",
        "File not identified: Allow opens port {port}, whatever listens there, with a password.",
    ),
    (
        "card_note_in_by_port",
        "The answers are about port {port}, not the program. Allow asks for a password.",
    ),
    (
        "incoming_other_firewall",
        "{name} also filters incoming connections on this computer. What you allow here must be \
         allowed there too.",
    ),
    // Rules
    ("rules_add", "+ Add rule"),
    ("rules_search", "Search by name / exe / host"),
    ("rules_count_one", "1 rule"),
    ("rules_count", "{count} rules"),
    ("rules_count_filtered", "{shown}/{count} rules"),
    (
        "rules_truncated",
        "Showing the first {shown} of {count} matching rules. Search to find the others.",
    ),
    ("rules_empty_title", "No rules yet"),
    (
        "rules_empty_body",
        "Click \"+ Add rule\" or answer a prompt with a persist option.",
    ),
    ("rules_no_match", "No rules match \"{filter}\""),
    ("rules_col_on", "on"),
    ("rules_col_action", "action"),
    ("rules_col_duration", "duration"),
    ("rules_col_name", "name / scope"),
    ("rules_col_created", "created"),
    ("rules_col_hits", "hits"),
    ("rules_hits", "hits: {count}"),
    ("rules_on", "on"),
    ("rules_off", "off"),
    ("rules_confirm_on", "on?"),
    ("rules_confirm_delete", "Confirm?"),
    ("rules_delete", "Delete"),
    ("rules_edit", "Edit"),
    ("rules_unnamed", "(unnamed)"),
    // Blocked programs
    ("blocked_loading", "Reading the list..."),
    ("blocked_empty_title", "No blocked programs"),
    (
        "blocked_empty_body",
        "A program is listed here when its connections, or connections to it, were refused \
         without a rule: blocked for now, not answered in time, asked about while no app or \
         tray was running, or a system service, which is never asked about.",
    ),
    (
        "blocked_intro",
        "Refused without a rule. Allow and Block store a lasting rule. The daemon forgets this \
         list when it restarts.",
    ),
    ("blocked_section_out", "Outgoing"),
    ("blocked_section_in", "Incoming, your programs"),
    ("blocked_section_system", "Incoming, system services"),
    (
        "blocked_not_filtered",
        "Incoming connections are not filtered, so nothing below is refused now. Allow and Block \
         store rules that count once the filtering is on.",
    ),
    ("blocked_refused_before", "Refusals while it was filtered: {count}"),
    ("blocked_open_now", "Not refused now"),
    (
        "blocked_system_intro",
        "Services of the whole computer, and ports whose program was not found. Allowing one \
         needs an administrator password.",
    ),
    ("blocked_reason_for_now", "Blocked for now"),
    ("blocked_reason_unanswered", "Not answered in time"),
    ("blocked_reason_no_ui", "Nobody to ask"),
    ("blocked_reason_never_asked", "Refused without asking"),
    ("blocked_reason_outside_rule", "Not covered by its rule"),
    ("blocked_reason_unspecified", "No rule"),
    ("blocked_refused", "{reason}. Refusals: {count}"),
    ("blocked_last_target", "Last destination: {target}"),
    ("blocked_last_peer", "Last address: {peer}, to port {port}"),
    ("blocked_last_time", "Last refused: {time}"),
    ("blocked_quiet", "Refused without asking until {time}"),
    (
        "blocked_quiet_restart",
        "Refused without asking until it restarts, and at least until {time}",
    ),
    ("blocked_quiet_until_restart", "Refused without asking until it restarts"),
    ("blocked_never_asks", "Colony Firewall does not ask about this one"),
    ("blocked_asks_again", "Its next connection asks again"),
    ("blocked_asks_again_in", "The next connection to it asks again"),
    (
        "blocked_cannot_allow",
        "This program's file could not be identified, so it can only be blocked here.",
    ),
    ("blocked_by_port", "Allow and Block are about port {port}, whatever program listens there."),
    (
        "blocked_own_by_port",
        "Several programs share port {port}, or this one could not be identified: Allow and Block \
         are about the port, whatever program listens there. Allow asks for an administrator \
         password.",
    ),
    (
        "blocked_leftover",
        "Refused without asking: usually a leftover of a call or a web page, nothing to allow \
         unless you run a server on port {port}.",
    ),
    ("blocked_port", "port {port}"),
    ("receiver_other_user", "A program of another user (uid {uid})"),
    ("receiver_unknown", "A program that could not be identified (uid {uid})"),
    ("receiver_none", "No program found (not identified, or a part of the kernel like WireGuard)"),
    ("in_on_title", "Blocked unless a rule allows them"),
    (
        "in_on_text",
        "Colony Firewall asks about a program of yours the first time another machine connects \
         to it.",
    ),
    (
        "in_cannot_ask",
        "The daemon asks about no incoming connection, and only rules about a port let one in. \
         Reason: {reason}.",
    ),
    ("in_off_title", "Not filtered"),
    (
        "in_off_text",
        "Other machines can reach every program that listens here, unless another firewall \
         stops them.",
    ),
    ("in_not_loaded_title", "Switched on, but NOT filtered"),
    (
        "in_not_loaded_text",
        "The kernel has no rules loaded for incoming connections, so everything gets in. Switch \
         it on again, or off for the next boots too.",
    ),
    ("in_until_boot_title", "Blocked, but only until the next boot"),
    ("in_until_boot_text", "The kernel's rules are loaded, but the saved setting is off."),
    ("in_drops_title", "All dropped, except ports a rule opens by number"),
    (
        "in_drops_text",
        "The daemon does not read the queue, so your other rules let nothing in. Restart it: \
         sudo systemctl restart colony-firewalld",
    ),
    ("in_unknown_title", "Unknown"),
    (
        "in_unknown_text",
        "The daemon could not read the kernel's rules, or needed too long, so this page cannot \
         say whether incoming connections are filtered.",
    ),
    (
        "in_old_daemon",
        "The daemon does not say. It runs with --dry-run and filters nothing, or it is older \
         than this app. Then restart it: sudo systemctl restart colony-firewalld",
    ),
    ("in_not_connected", "Not connected to the daemon."),
    (
        "in_paused",
        "Paused: nobody is asked, and connections that no rule allows are still refused.",
    ),
    (
        "off_ssh_unknown",
        "Left off at the installation: SSH is in use and its port was not found. Check that SSH \
         is running, then press \"Switch on...\" and keep its port open.",
    ),
    (
        "off_tunnel",
        "Left off at the installation: SSH may be reached through {interface}, and the rules are \
         not known to open its port, or let nobody behind it in to SSH.",
    ),
    ("off_failed", "Left off at the installation: {error}"),
    (
        "off_boot",
        "Left off at the installation: the computer had not finished starting after 5 minutes.",
    ),
    ("off_end", "\"Switch off\" leaves incoming connections open and ends this message."),
    ("incoming_sshd_no_rule", "sshd listens on port {port} and no rule lets it in"),
    (
        "incoming_ssh_unprotected",
        "SSH on port {port} closes if Colony Firewall stops: its rule is not a lasting one for \
         TCP and this port alone, another rule could refuse it, or a VPN has addresses of the \
         local network it is open to",
    ),
    ("in_switch_on", "Switch on..."),
    ("in_allow_more", "Allow more..."),
    ("in_switch_off", "Switch off"),
    (
        "in_off_confirm",
        "Every program that listens here can then be reached by other machines, unless another \
         firewall stops them. An administrator password is asked.",
    ),
    ("in_listening_title", "What listens here"),
    ("in_read_at", "Read at {time}"),
    ("in_read_again", "Read again"),
    ("in_read_failed", "The list could not be read: {error}"),
    ("in_row_ports", "Ports"),
    ("in_none", "No program listens for other machines."),
    ("incoming_temporary", "Other UDP ports, possibly temporary"),
    ("in_allowed_local", "Allowed: local network"),
    ("in_allowed_anywhere", "Allowed: anywhere"),
    ("in_allowed_partly", "Allowed: in part"),
    ("in_rule_local", "Rule: local network"),
    ("in_rule_anywhere", "Rule: anywhere"),
    ("in_rule_partly", "Rule: in part"),
    ("in_sessions_title", "Connected from another machine now"),
    ("in_session", "{peer} to {program}, port {port}"),
    ("in_session_lost", "It stays connected, but could not connect again."),
    ("in_sessions_more", "Not shown: {count}"),
    ("in_open_title", "Open without a rule"),
    ("in_open_intro", "No rule can close these:"),
    (
        "in_open_answers",
        "Answers from the network to this computer's own questions (printers, screens), for 6 \
         to 30 seconds",
    ),
    ("in_open_dhcp", "DHCP answers, which give this computer its address"),
    (
        "in_open_guests",
        "DNS and DHCP for the virtual machines and containers of this computer: libvirt, LXC, \
         Incus, Waydroid, and Podman for DNS only",
    ),
    (
        "incoming_closed_ports",
        "Connections to closed ports refused by the kernel, not listed: {n}",
    ),
    (
        "in_docker",
        "Ports published by Docker, or by Podman run as root, are not filtered by Colony \
         Firewall. Containers run without root are: they appear as rootlessport or pasta, and \
         one rule covers them all.",
    ),
    ("in_setup_title", "What stays open"),
    (
        "in_setup_intro",
        "These programs listen for other machines. Choose which ones can be reached. The others \
         are blocked until you allow them.",
    ),
    ("in_choice_closed", "Blocked"),
    ("in_choice_local", "Local network"),
    ("in_choice_anywhere", "Anywhere"),
    ("in_already", "Already allowed by a rule"),
    ("in_for_now", "The rule that allows it ends, or needs Colony Firewall to run."),
    ("in_keep_for_good", "Keep open for good"),
    ("in_kept_for_good", "Kept open for good"),
    ("in_published", "Not filtered"),
    (
        "in_published_note",
        "Docker publishes this port: other machines reach it, whatever your rules say.",
    ),
    ("in_partly", "A rule already lets in some addresses, or some of its ports"),
    ("in_refused", "One of your rules refuses connections to it, so nothing is proposed."),
    (
        "in_refused_some",
        "One of your rules refuses connections to some of its ports, whatever is chosen here.",
    ),
    (
        "in_refused_wins",
        "One of your rules refuses connections to it, whatever is chosen here.",
    ),
    ("in_by_port", "The rule is about the port: any program that listens there can be reached."),
    (
        "incoming_ssh_local_note",
        "With this choice nobody gets in through a VPN, and a return to version 0.11.1 closes \
         SSH.",
    ),
    (
        "in_incomplete",
        "The list could not be read in full, so nothing can be switched on or opened from here.",
    ),
    (
        "in_password",
        "An administrator password is asked each time you press the button, for the switch and \
         these rules.",
    ),
    ("in_confirm", "Switch on"),
    ("in_confirm_loss", "Switch on anyway"),
    ("in_switching", "Switching..."),
    ("in_losses_title", "What you would lose"),
    (
        "in_losses_intro",
        "Nothing was changed. These ways in would close. Accept each of them, or keep its port \
         open below, for good.",
    ),
    (
        "in_losses_vpn",
        "Choose \"Anywhere\" for all its ports, and for SSH when it is a VPN. That works with \
         WireGuard, whose port can stand at the end of the list, with servers such as ocserv, and \
         with a program that passes SSH on, such as sslh. With IPsec, Tailscale, OpenVPN or PPTP, \
         accept the loss.",
    ),
    ("in_accept", "Accept"),
    ("in_accepted", "Accepted"),
    ("in_loss_ssh", "SSH on port {port}: whoever no rule lets in cannot connect again"),
    ("in_loss_ssh_detail", "Connected now: {count}. An open session stays up."),
    (
        "in_loss_ssh_late",
        "SSH on port {port}: it was not in the list, and no rule lets anybody in",
    ),
    (
        "in_loss_ssh_late_detail",
        "SSH was started after the list was read. It is in the new list below: choose there who \
         may connect, then switch on again. If you accept the loss instead, nobody gets in over \
         SSH until a rule opens its port.",
    ),
    (
        "in_loss_ssh_unknown",
        "SSH is in use, but its port was not found: the service is enabled, and nothing listens \
         for other machines",
    ),
    (
        "in_loss_ssh_unknown_detail",
        "Start the SSH service, press \"Read again\" and keep its port open. If you accept the \
         loss instead, nobody gets in over SSH until a rule opens its port. Where it listens on \
         127.0.0.1 only, nothing closes.",
    ),
    (
        "in_loss_tunnel",
        "SSH through {interface} may be lost: the rules are not known to open its port, or let \
         nobody behind it in to SSH",
    ),
    (
        "in_loss_tunnel_detail",
        "Connected now: {count}. An open session stays up. Through a VPN it is lost when the VPN \
         is silent for two minutes, or when the other machine changes address or port.",
    ),
    ("blocked_allow", "Allow"),
    ("blocked_block", "Block"),
    // Rule editor
    ("editor_edit_title", "Edit rule"),
    ("editor_new_title", "New rule"),
    ("editor_keys", "Esc cancel · Enter save"),
    ("editor_keys_no_enter", "Esc cancel"),
    ("editor_cancel", "Cancel"),
    ("editor_save", "Save"),
    ("editor_saving", "Saving..."),
    ("editor_name", "Name"),
    (
        "editor_name_from_daemon",
        "The rule will be named \"{name}\"; you can rename it from the list later.",
    ),
    ("editor_action", "Action"),
    ("editor_duration", "Duration"),
    ("editor_protocol", "Protocol"),
    (
        "editor_answers_prompt",
        "Save also answers the waiting connection with this action, if this rule covers it. \
         If it does not, the connection stays on its card.",
    ),
    (
        "editor_answers_program",
        "Save applies this rule to every connection of this program that waits. Those it does \
         not cover become a new prompt. If it does not cover the connection shown, the prompt \
         stays on its card.",
    ),
    (
        "editor_answers_program_in",
        "Save applies this rule to every connection to this program that waits. Those it does \
         not cover are refused, or asked about again. If it does not cover the connection \
         shown, the prompt stays on its card.",
    ),
    (
        "editor_answers_once",
        "Save answers this connection only ({prompt}) and stores no rule.",
    ),
    (
        "editor_prompt_over",
        "The prompt is over, so no connection waits for this answer. Save stores a new rule.",
    ),
    (
        "editor_rule_misses_prompt",
        "this rule does not cover the waiting connection ({prompt}), so Save will not answer \
         it: answer it on its card, then Save again to store this rule",
    ),
    (
        "editor_prompt_expired_in_flight",
        "the prompt expired before Save reached the daemon, so no rule was stored; Save \
         again to store this rule",
    ),
    (
        "editor_scope_intro",
        "At least one match below is required:",
    ),
    ("editor_exe", "Executable path"),
    (
        "editor_numeric_destinations",
        "Destination rules use numeric IPs. DNS names are diagnostic only.",
    ),
    (
        "editor_legacy_hostname",
        "Legacy hostname: {host} (policy is uncertain; saving requires explicit removal)",
    ),
    (
        "editor_remove_hostname",
        "Remove legacy hostname from this rule",
    ),
    (
        "editor_dst_net",
        "Destination IP / CIDR (/32 for IPv4, /128 for IPv6 endpoint)",
    ),
    ("editor_use_shown_address", "Use the address shown"),
    ("editor_dst_port", "Destination port"),
    ("editor_from", "Who may connect"),
    ("option_from_local", "Local network"),
    ("option_from_anywhere", "Anywhere"),
    ("option_from_net", "This address or network"),
    ("editor_src_net", "Address or network (192.168.1.20 or 192.168.1.0/24)"),
    ("editor_local_port", "Port on this computer (empty: all)"),
    (
        "editor_carried",
        "also restricted to {scope} - kept on save, edit with cfc",
    ),
    ("protocol_any", "Any"),
    ("protocol_tcp", "TCP"),
    ("protocol_udp", "UDP"),
    ("protocol_icmp", "ICMP"),
    ("editor_not_listed", "(not listed)"),
    ("option_allow", "Allow"),
    ("option_deny", "Deny"),
    ("option_reject", "Reject"),
    ("option_timed", "Timed (preserve lifetime)"),
    ("option_until_restart", "Until restart"),
    ("option_always", "Always"),
    ("option_one_hour", "1 hour"),
    ("option_this_connection", "This connection only"),
    // A rule on one line: "incoming from the local network -> *:22 tcp"
    ("scope_line_inbound", "incoming from"),
    ("scope_line_from", "from"),
    ("scope_line_local", "the local network"),
    ("scope_line_any", "anywhere"),
    ("scope_line_legacy_hostname", "[by name, uncertain]"),
    ("scope_line_pinned", "[this exact file]"),
    ("scope_inbound", "inbound"),
    ("scope_outbound", "outbound"),
    ("scope_direction_unknown", "direction ?"),
    ("scope_from", "from {net}"),
    ("scope_src_port", "src port {port}"),
    ("scope_uid", "uid {uid}"),
    ("scope_parent", "parent {exe}"),
    ("scope_sha256", "sha256 {digest}..."),
    ("error_port", "\"{port}\" is not a valid port"),
    ("error_dst_net", "dst-net invalid: {error}"),
    ("error_src_net", "address or network invalid: {error}"),
    (
        "error_saved_duration",
        "a saved rule needs \"Until restart\" or \"Always\"",
    ),
    (
        "error_once_without_prompt",
        "the waiting connection is gone, so there is nothing to answer once; pick another \
         duration to store a rule",
    ),
    (
        "error_timed",
        "only an existing timed rule with a positive lifetime can retain Seconds",
    ),
    (
        "error_hash_required",
        "this program's file could not be identified, so an Allow can only cover \"This \
         connection only\"",
    ),
    (
        "error_pinned_program",
        "this rule is pinned to one binary's sha256, so its program cannot change; add a new \
         rule for the other program instead",
    ),
    (
        "error_scope_empty",
        "rule must restrict at least one of: exe, dst-host, dst-net, dst-port, protocol",
    ),
    (
        "error_scope_empty_in",
        "the rule must name at least one of: program, port, protocol, who may connect",
    ),
    // Live
    ("live_all", "All verdicts"),
    ("live_allowed", "Allowed"),
    ("live_denied", "Denied"),
    ("live_resume_new", "Resume ({count} new)"),
    ("live_filter", "Filter by process / host / ip / port"),
    ("live_rows", "{shown}/{total} rows"),
    ("live_col_time", "time"),
    ("live_col_proto", "proto"),
    ("live_col_process", "process"),
    ("live_col_dest", "to / from"),
    ("live_from_peer", "from {peer} to port {port}"),
    ("live_col_verdict", "verdict"),
    ("live_no_traffic", "(no traffic observed yet)"),
    ("live_no_match", "(no rows match the current filter)"),
    ("live_make_rule", "make rule"),
    // Stats
    ("stats_waiting", "Waiting for daemon status..."),
    (
        "stats_not_enforcing_body",
        "No packets seen - is the nftables/iptables NFQUEUE rule loaded? (Also expected \
         under --dry-run.)",
    ),
    (
        "stats_no_kernel_body",
        "The eBPF programs of the firewall are not loaded. It can then miss which program \
         opened a connection, and blocks that connection without asking. The journal of \
         colony-firewalld says why they are missing.",
    ),
    ("stats_rules_skipped", "rules skipped"),
    (
        "stats_rules_skipped_body",
        "{count} rule row(s) on disk could not be loaded and are NOT being enforced.",
    ),
    (
        "stats_paused_body",
        "Outgoing connections that no rule decides go through without a question - {resume}. \
         Rules still apply, and a pause opens nothing to other machines.",
    ),
    ("stats_daemon_version", "daemon version"),
    ("stats_uptime", "uptime"),
    ("stats_rules", "rules"),
    ("stats_pending", "pending prompts"),
    ("stats_seen", "connections seen"),
    ("stats_allowed", "allowed"),
    ("stats_denied", "denied"),
    ("stats_prompt_timeout", "prompt timeout"),
    ("stats_on_timeout", "outgoing, on timeout"),
    ("stats_no_ui", "outgoing, with no UI"),
    (
        "stats_session_note",
        "Breakdowns below cover this UI session only ({count} events observed since the \
         window opened).",
    ),
    ("stats_top_apps", "Top apps (session)"),
    ("stats_top_dests", "Top destinations (session)"),
    ("stats_columns", "conn / allow / deny"),
    ("stats_nothing", "(nothing observed yet)"),
    ("stats_other", "(other)"),
    // Preferences
    ("preferences_cat_prompts", "Prompts"),
    ("preferences_cat_notifications", "Notifications"),
    ("preferences_prompts_desc", "What happens when a connection needs your answer."),
    ("preferences_notifications_desc", "How you are asked about a prompt."),
    ("preferences_about_desc", "This app, the daemon it talks to, and where its files are."),
    ("preferences_section_language", "Language"),
    ("preferences_language_desc", "The language of this window and of the tray. The tray follows the next time it starts."),
    ("preferences_language", "Interface language"),
    ("preferences_language_row_desc", "The cfc command line stays in English."),
    ("preferences_language_system", "System language"),
    ("preferences_language_en", "English"),
    ("preferences_language_fr", "Français"),
    ("preferences_section_arrival", "When a prompt arrives"),
    ("preferences_arrival_desc", "A prompt holds a program's connections open until you answer it or its time runs out."),
    ("preferences_raise_on_prompt", "Bring the window forward"),
    ("preferences_raise_on_prompt_desc", "Shows the Prompts tab and raises the window for the first prompt of a burst. Off, only the sidebar badge counts it. While the tray asks in a window of its own, this window stays where it is."),
    ("preferences_section_timeout", "Unanswered prompts"),
    ("preferences_timeout_desc", "Set in the daemon's configuration, /etc/colony-firewall/daemon.toml, and shown here for reference."),
    ("preferences_timeout", "When nobody answers"),
    (
        "preferences_timeout_row_desc",
        "A prompt shown in this app or by the tray. An unanswered question about an incoming \
         connection always ends in a refusal.",
    ),
    ("preferences_timeout_value", "{verdict} after {secs} s"),
    ("preferences_no_ui", "When no app or tray is running"),
    (
        "preferences_no_ui_row_desc",
        "Nothing can show the prompt, so the daemon answers at once. An incoming connection \
         that would need a question is refused.",
    ),
    ("preferences_not_connected", "daemon not connected"),
    ("preferences_section_tray", "How to ask"),
    ("preferences_tray_desc", "The tray does the asking, so it has to be running. It reads this when it starts: quit it from its menu and start it again to apply a change."),
    ("preferences_ask_with", "Show prompts"),
    ("preferences_ask_window", "In a window of their own"),
    ("preferences_ask_notification", "As desktop notifications"),
    ("preferences_ask_app", "Only in this app"),
    ("preferences_ask_window_desc", "A small window in the corner of the screen, which never takes the keyboard. A desktop that cannot show it, such as GNOME on Wayland, gets a notification."),
    ("preferences_ask_notification_desc", "Each prompt gets a notification with buttons to answer it, drawn by the desktop."),
    ("preferences_ask_app_desc", "The tray does not ask. With this app closed, the daemon applies its policy at once."),
    ("preferences_about_version", "Version"),
    ("preferences_about_version_desc", "Colony Firewall Control, this app."),
    ("preferences_about_daemon", "Daemon"),
    ("preferences_about_daemon_desc", "colony-firewalld, reached through the control socket below."),
    ("preferences_about_daemon_value", "connected, {version}"),
    ("preferences_about_changes", "Changes from this app"),
    ("preferences_about_official", "allowed"),
    ("preferences_about_official_desc", "This is the installed app: the daemon accepts its changes, after an administrator password where one is needed."),
    ("preferences_about_read_only", "read-only"),
    ("preferences_about_read_only_desc", "Not the installed /usr/bin/colony-firewall: the daemon shows this copy everything but refuses its changes."),
    ("preferences_about_file", "Preferences file"),
    ("preferences_about_socket", "Control socket"),
    ("log_save_preferences_failed", "saving preferences failed: {error}"),
];
