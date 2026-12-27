//! English strings, the canonical ones. A new string starts here, then gets
//! its French twin in `fr.rs` under the same key.

pub(super) const STRINGS: &[(&str, &str)] = &[
    // Menu
    ("menu_pause", "Pause"),
    ("menu_resume_now", "Resume now"),
    ("menu_open", "Open Colony Firewall"),
    ("menu_quit", "Quit tray"),
    ("menu_quit_asking", "Quit and stop asking"),
    ("pause_5_min", "For 5 min"),
    ("pause_30_min", "For 30 min"),
    ("pause_1_h", "For 1 h"),
    ("pause_default", "Daemon default"),
    // Status line and tooltip
    ("status_connecting", "Connecting to colony-firewalld…"),
    ("status_unreachable", "Daemon unreachable: {hint}"),
    ("status_not_enforcing", "NOT enforcing - nft rule loaded?"),
    ("status_paused", "Paused"),
    ("status_paused_for", "Paused - resumes in {time}"),
    ("status_enforcing", "Enforcing"),
    ("status_prompt_waiting", "{count} prompt waiting"),
    ("status_prompts_waiting", "{count} prompts waiting"),
    (
        "status_program_blocked",
        "{count} program blocked without a rule",
    ),
    (
        "status_programs_blocked",
        "{count} programs blocked without a rule",
    ),
    // Incoming connections, when something is wrong
    (
        "status_in_not_filtered",
        "Incoming connections are NOT filtered, although switched on",
    ),
    (
        "status_in_left_off",
        "Incoming connections are not filtered",
    ),
    (
        "status_in_ssh_unknown",
        "SSH is in use, but its port was not found: start it, then switch the filtering on",
    ),
    (
        "status_in_drops_all",
        "Incoming connections: all dropped, except ports a rule opens by number",
    ),
    (
        "status_in_sshd_no_rule",
        "sshd listens on port {port} and no rule lets it in",
    ),
    (
        "hint_socket_missing",
        "daemon not running? (systemctl status colony-firewalld)",
    ),
    (
        "hint_permission_denied",
        "no socket access - join the colony-firewall group",
    ),
    (
        "hint_stale_socket",
        "stale socket - restart colony-firewalld",
    ),
    (
        "hint_connect_failed",
        "connection failed - is colony-firewalld healthy?",
    ),
    (
        "hint_read_only",
        "read-only - restart the tray, or use sudo cfc",
    ),
    ("hint_rpc_error", "daemon answered with an error"),
    // Prompt bubbles
    ("action_allow_once", "Allow once"),
    ("action_allow_always", "Always allow app"),
    ("action_deny", "Deny"),
    ("action_block", "Block app"),
    ("action_allow_program", "Allow"),
    ("action_block_program", "Block"),
    ("action_not_now", "Not now"),
    ("action_details", "Details"),
    ("notify_unknown_process", "An unknown process"),
    ("notify_wants_to_connect", "{name} wants to connect"),
    ("notify_unknown_address", "unknown"),
    ("notify_verified_hostname", "verified hostname"),
    ("notify_unverified_hostname", "unverified hostname"),
    ("notify_unknown_destination", "an unknown destination"),
    (
        "notify_allow_covers_all",
        "Always allow app covers all destinations until the rule is removed.",
    ),
    (
        "notify_rule_covers_all",
        "Allow and Block cover all destinations until the rule is removed.",
    ),
    (
        "notify_block_covers_all",
        "Block covers all destinations until the rule is removed.",
    ),
    ("notify_waiting", "Connections waiting: {count}"),
    (
        "notify_waiting_processes",
        "Connections waiting: {count} ({processes} processes)",
    ),
    (
        "notify_not_now",
        "Not now blocks it for {time} without asking again.",
    ),
    (
        "notify_not_now_destination",
        "Not now blocks this destination for {time} without asking again.",
    ),
    (
        "notify_pin_to_binary",
        "Allow will pin to this binary (user-writable path)",
    ),
    (
        "notify_no_hash",
        "File content not identified; no lasting Allow can be saved",
    ),
    (
        "notify_undecided",
        "A rule may apply, but the program could not be fully identified; your answer \
         applies to this connection.",
    ),
    (
        "notify_undecided_program",
        "A rule may apply, but the program could not be fully identified.",
    ),
    // Prompt bubbles about incoming connections
    ("action_allow_local", "Allow local network"),
    ("action_allow_anywhere", "Allow from anywhere"),
    ("notify_receives", "{name} is receiving a connection"),
    (
        "notify_from_local",
        "From {address} (on the local network) to port {port} ({protocol})",
    ),
    (
        "notify_from_outside",
        "From {address} (not on the local network) to port {port} ({protocol})",
    ),
    (
        "notify_from_guest",
        "From {address} (VM or container) to port {port} ({protocol})",
    ),
    (
        "notify_in_rule",
        "Allow and Block cover all its ports and everything it runs (scripts, games). \"Local \
         network\" is any Wi-Fi or cable network you join, without VPNs, and the VMs and \
         containers of this computer; \"from anywhere\" adds the VPNs and the internet.",
    ),
    (
        "notify_in_allow_by_port",
        "File not identified: Allow opens port {port} for any program that listens there, with \
         an administrator password.",
    ),
    (
        "notify_in_by_port",
        "No rule can name it: the answers are about port {port} and any program that listens \
         there. Allow asks for an administrator password.",
    ),
    (
        "notify_in_outside",
        "This address is not on the local network: only \"from anywhere\" lets it in.",
    ),
    (
        "notify_in_guest",
        "A VM or container counts as local network.",
    ),
    (
        "notify_not_now_in",
        "Not now blocks it without asking again until it restarts, for {time} at least.",
    ),
    ("notify_port", "port {port}"),
    ("notify_verdict_needed", "Colony Firewall: verdict needed"),
    (
        "notify_pending_one",
        "{count} prompt waiting for a verdict - open Colony Firewall",
    ),
    (
        "notify_pending_many",
        "{count} prompts waiting for a verdict - open Colony Firewall",
    ),
    ("overflow_title", "Several prompts are waiting"),
    (
        "overflow_one",
        "{count} more prompt waiting. Open Colony Firewall to answer it; otherwise the \
         default applies when it times out.",
    ),
    (
        "overflow_many",
        "{count} more prompts waiting. Open Colony Firewall to answer them; otherwise the \
         default applies when they time out.",
    ),
    // Follow-ups
    ("confirm_allow_always", "Rule created: allow {name} always"),
    ("confirm_deny_always", "Rule created: deny {name} always"),
    (
        "confirm_allow_local",
        "Rule created: {name} can be reached from the local network",
    ),
    (
        "confirm_allow_anywhere",
        "Rule created: {name} can be reached from anywhere",
    ),
    (
        "confirm_deny_in",
        "Rule created: other machines cannot reach {name}",
    ),
    (
        "confirm_still_refused",
        "{address} is not on the local network and stays refused.",
    ),
    (
        "confirm_other_firewall",
        "{name} also filters incoming connections on this computer. What you allow here must be \
         allowed there too.",
    ),
    (
        "nobody_let_in",
        "{name}: no rule was saved, so no machine was let in",
    ),
    (
        "nobody_let_in_why",
        "{name}: no machine was let in ({reason})",
    ),
    (
        "rule_not_saved",
        "{name}: the answer applied, but no lasting rule was saved",
    ),
    (
        "rule_not_saved_why",
        "{name}: the answer applied, but no lasting rule was saved ({reason})",
    ),
    ("verdict_refused", "Your answer was not accepted: {reason}"),
    (
        "verdict_failed",
        "The firewall did not confirm your answer, which may not have been applied ({error})",
    ),
    (
        "verdict_too_late",
        "Too late - the daemon already applied its default",
    ),
    ("pause_denied", "Could not pause the firewall: {reason}"),
    ("pause_failed", "Could not pause the firewall ({error})"),
    ("resume_denied", "Could not resume the firewall: {reason}"),
    ("resume_failed", "Could not resume the firewall ({error})"),
    (
        "quit_body",
        "The firewall keeps running. While neither this icon nor the app is open, nobody is \
         asked, and a program without a rule is blocked.",
    ),
    (
        "replaced_on_disk",
        "Colony Firewall was updated. Quit the tray from its menu and start it again, and \
         restart the app: until then the firewall refuses their answers and changes.",
    ),
    (
        "cannot_open_gui",
        "Cannot open Colony Firewall - {program} is not installed or not on PATH",
    ),
];
