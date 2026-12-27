//! Pure display helpers - countdowns, destination labels, timestamps.
//!
//! Deliberately free of iced types so the fiddly arithmetic (deadlines,
//! CIDR widths, truncation) can be unit-tested without a renderer.

use cfc_client::convert::display_safe;
use cfc_client::proto;

use crate::i18n::{t, t_fmt};

/// Prompt lifetime assumed when the daemon does not report one, so the
/// countdown bar still has a sane denominator.
pub const FALLBACK_PROMPT_TIMEOUT_SECS: u32 = 15;

/// Whole seconds left before `deadline_unix_ms`, rounded up, clamped at 0.
///
/// `None` means the daemon attached no deadline (field is 0) - the prompt
/// then only leaves the list when the user answers it.
pub fn remaining_secs(deadline_unix_ms: i64, now_ms: i64) -> Option<i64> {
    if deadline_unix_ms <= 0 {
        return None;
    }
    let diff = deadline_unix_ms - now_ms;
    if diff <= 0 {
        return Some(0);
    }
    Some(diff.div_euclid(1000) + i64::from(diff.rem_euclid(1000) != 0))
}

/// True once the daemon's own timer has certainly fired. Prompts without a
/// deadline never expire client-side.
pub fn is_expired(deadline_unix_ms: i64, now_ms: i64) -> bool {
    deadline_unix_ms > 0 && now_ms >= deadline_unix_ms
}

/// `"8 s"` / `"1 min 05 s"`, in the units of [`span`].
pub fn format_countdown(secs: i64) -> String {
    let secs = secs.max(0);
    if secs < 60 {
        format!("{secs} s")
    } else {
        format!("{} min {:02} s", secs / 60, secs % 60)
    }
}

/// `"45 s"`, `"10 min"`, `"1 h 30 min"`: a configured length of time, in
/// units that read the same in both languages.
pub fn span(secs: u32) -> String {
    let parts: Vec<String> = [
        (secs / 3600, "h"),
        (secs % 3600 / 60, "min"),
        (secs % 60, "s"),
    ]
    .into_iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, unit)| format!("{n} {unit}"))
    .collect();
    if parts.is_empty() {
        "0 s".to_string()
    } else {
        parts.join(" ")
    }
}

/// Fraction of the prompt's lifetime still remaining, in `0.0..=1.0`.
pub fn countdown_fraction(deadline_unix_ms: i64, now_ms: i64, total_secs: u32) -> f32 {
    let total = if total_secs == 0 {
        FALLBACK_PROMPT_TIMEOUT_SECS
    } else {
        total_secs
    };
    let Some(left) = remaining_secs(deadline_unix_ms, now_ms) else {
        return 1.0;
    };
    (left as f32 / total as f32).clamp(0.0, 1.0)
}

/// Present tense, for "…&nbsp;allows automatically in 8 s".
pub fn fallback_verb(action: i32) -> &'static str {
    t(
        match proto::Action::try_from(action).unwrap_or(proto::Action::Unspecified) {
            proto::Action::Allow => "verb_allows",
            proto::Action::Deny => "verb_denies",
            proto::Action::Reject => "verb_rejects",
            proto::Action::Unspecified => "verb_answers",
        },
    )
}

/// Past tense, for the "expired -> allowed by default" log line.
pub fn fallback_past(action: i32) -> &'static str {
    t(
        match proto::Action::try_from(action).unwrap_or(proto::Action::Unspecified) {
            proto::Action::Allow => "past_allowed",
            proto::Action::Deny => "past_denied",
            proto::Action::Reject => "past_rejected",
            proto::Action::Unspecified => "past_answered",
        },
    )
}

/// A rule's or a verdict's action, as a word of the interface language.
/// cfc-client's `action_label` is the CLI's token.
pub fn action_label(action: i32) -> &'static str {
    match proto::Action::try_from(action).unwrap_or(proto::Action::Unspecified) {
        proto::Action::Allow => t("action_allow"),
        proto::Action::Deny => t("action_deny"),
        proto::Action::Reject => t("action_reject"),
        proto::Action::Unspecified => "?",
    }
}

/// What a rule is about, on one line: `"/usr/bin/curl -> *:443 tcp"`. Without
/// the action, which has a place of its own wherever this is shown.
pub fn rule_scope(rule: &proto::RuleInfo) -> String {
    let words = cfc_client::convert::ScopeWords {
        inbound: t("scope_line_inbound"),
        from: t("scope_line_from"),
        local: t("scope_line_local"),
        any: t("scope_line_any"),
        everybody: t("scope_line_any"),
        legacy_hostname: t("scope_line_legacy_hostname"),
        pinned: t("scope_line_pinned"),
    };
    cfc_client::convert::rule_scope(rule, &words)
}

/// How long a rule lasts, with a timed rule's exact lifetime.
pub fn duration_label(rule: &proto::RuleInfo) -> String {
    match proto::Duration::try_from(rule.duration).unwrap_or(proto::Duration::Unspecified) {
        proto::Duration::Seconds => span(rule.duration_seconds),
        proto::Duration::Once => t("duration_once").into(),
        proto::Duration::UntilRestart => t("duration_until_restart").into(),
        proto::Duration::Always => t("duration_always").into(),
        proto::Duration::Unspecified => "?".into(),
    }
}

/// cfc-client's `provenance_label` in the interface language: whether the
/// binary still matches what its package installed.
pub fn provenance_label(p: &proto::ProcessInfo) -> String {
    let package = p.package.trim();
    let with = |key| t_fmt(key, &[("package", package)]);
    match proto::Provenance::try_from(p.provenance).unwrap_or(proto::Provenance::Unspecified) {
        proto::Provenance::Modified if package.is_empty() => t("provenance_modified").into(),
        proto::Provenance::Modified => with("provenance_pkg_modified"),
        proto::Provenance::Verified if package.is_empty() => t("provenance_verified").into(),
        proto::Provenance::Verified => with("provenance_pkg_verified"),
        proto::Provenance::Unpackaged => t("provenance_unpackaged").into(),
        proto::Provenance::Unspecified if package.is_empty() => t("unknown").into(),
        proto::Provenance::Unspecified => with("provenance_pkg_unverified"),
    }
}

/// A process uid, or "unknown" when the daemon could not attribute the flow:
/// never 0, which would read as root.
pub fn uid_label(uid: Option<u32>) -> String {
    uid.map_or_else(|| t("unknown").into(), |u| u.to_string())
}

/// `"example.com (93.184.216.34:443)"`, or bare `ip:port` when the daemon
/// could not name the destination.
pub fn dest_display(dst_host: &str, dst_ip: &str, dst_port: u32) -> String {
    let ip = if dst_ip.is_empty() { "?" } else { dst_ip };
    if dst_host.is_empty() {
        format!("{ip}:{dst_port}")
    } else {
        format!("{} ({ip}:{dst_port})", display_safe(dst_host))
    }
}

/// `"example.com (93.184.216.34):443"` for the prompt detail table.
///
/// Differs from [`dest_display`] on purpose: the port belongs to the socket,
/// not to the parenthesised "and this is the address that name resolved to"
/// aside, and reading it outside the brackets is what makes the row scan the
/// same way as `Source`.
///
/// Empty when the daemon named neither a host nor an address, so the caller
/// can drop the row rather than render `?:0`.
pub fn remote_display(dst_host: &str, dst_ip: &str, dst_port: u32) -> String {
    let dst_host = display_safe(dst_host);
    match (dst_host.is_empty(), dst_ip.is_empty()) {
        (true, true) => String::new(),
        (true, false) => format!("{dst_ip}:{dst_port}"),
        (false, true) => format!("{dst_host}:{dst_port}"),
        (false, false) => format!("{dst_host} ({dst_ip}):{dst_port}"),
    }
}

/// `"1.2.3.4:54321"`, empty when the daemon did not report a source address.
pub fn socket_display(ip: &str, port: u32) -> String {
    if ip.is_empty() {
        String::new()
    } else {
        format!("{ip}:{port}")
    }
}

/// Clips `s` to `max_chars`, appending an ellipsis when anything was cut.
///
/// Counts characters rather than bytes: a command line is arbitrary user
/// data and may well be UTF-8, and slicing it by byte would panic.
pub fn ellipsize(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let head: String = s.chars().take(max_chars).collect();
    format!("{head}...")
}

/// [`ellipsize`] for a host name: keeps the end, which names the domain. The
/// domain's owner chooses everything before it.
pub fn ellipsize_host(host: &str, max_chars: usize) -> String {
    let cut = host.chars().count().saturating_sub(max_chars);
    if cut == 0 {
        return host.to_string();
    }
    let tail: String = host.chars().skip(cut).collect();
    format!("...{tail}")
}

/// The name a rule should be scoped to: the hostname when we know it,
/// otherwise the literal address.
pub fn dest_key(dst_host: &str, dst_ip: &str) -> String {
    if dst_host.is_empty() {
        if dst_ip.is_empty() {
            t("unknown").to_string()
        } else {
            dst_ip.to_string()
        }
    } else {
        display_safe(dst_host)
    }
}

/// Single-address CIDR for `ip`. IPv6 needs /128; the old hardcoded /32
/// silently produced an unparseable scope for v6 flows.
pub fn host_cidr(ip: &str) -> String {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(_)) => format!("{ip}/128"),
        Ok(std::net::IpAddr::V4(_)) => format!("{ip}/32"),
        Err(_) => String::new(),
    }
}

/// First 16 hex chars, enough to eyeball against a known-good digest.
pub fn truncate_sha(sha: &str) -> String {
    if sha.is_empty() {
        t("unknown").to_string()
    } else if sha.len() > 16 {
        format!("{}...", &sha[..16])
    } else {
        sha.to_string()
    }
}

/// Wall-clock rendering of a proto timestamp, UTC (matching the live feed).
pub fn format_unix_ms(ms: i64) -> String {
    if ms <= 0 {
        return "-".to_string();
    }
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "-".to_string())
}

/// Clock time only, for the live feed.
pub fn format_clock_ms(ms: i64) -> String {
    if ms <= 0 {
        return "?".to_string();
    }
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|d| d.format("%H:%M:%S").to_string())
        .unwrap_or_else(|| "?".to_string())
}

/// Clock time in the *user's own* timezone.
///
/// The prompt card and the status log have to agree with the clock on the
/// wall: "Outgoing connection - 14:33:04" is how the user correlates the popup
/// with what they just clicked, and UTC would be off by hours for most of
/// them. The live feed stays UTC, where the point is ordering rather than
/// recognition.
pub fn format_local_clock_ms(ms: i64) -> String {
    local_time(ms, "%H:%M:%S")
}

/// Date and time in the user's own timezone, for a time that may be days old.
pub fn format_local_ms(ms: i64) -> String {
    local_time(ms, "%Y-%m-%d %H:%M")
}

fn local_time(ms: i64, format: &str) -> String {
    if ms <= 0 {
        return "?".to_string();
    }
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|d| d.with_timezone(&chrono::Local).format(format).to_string())
        .unwrap_or_else(|| "?".to_string())
}

/// Longest connection-failure detail rendered verbatim.
///
/// cfc-client's actionable messages end with the fix ("add your user to the
/// colony-firewall group..."), so the clip has to be generous enough to keep
/// the longest of them whole; past that we are looking at a runaway gRPC
/// status, not advice.
pub const CONNECTION_HINT_MAX: usize = 220;

/// Longest read-only refusal rendered verbatim. The daemon's text names the
/// program it judged, a path of any length, before the advice it ends with.
pub const READ_ONLY_HINT_MAX: usize = 400;

/// Normalizes a connection-failure detail for display.
///
/// Collapses the whitespace these messages carry from being written across
/// source lines - both so the badge line does not gain stray gaps and so
/// the status log's exact-text coalescing actually fires on repeats - then
/// clips to `max_chars`.
pub fn connection_hint(detail: &str, max_chars: usize) -> String {
    ellipsize(
        &detail.split_whitespace().collect::<Vec<_>>().join(" "),
        max_chars,
    )
}

/// The single status-log line for a failed connection.
///
/// Deterministic for a given detail, so a daemon that stays down coalesces
/// into one counted entry instead of scrolling the log - and the reason
/// (missing socket, group permissions, stale socket) is visible instead of
/// being swallowed by a fixed "unreachable" string.
pub fn unreachable_log_line(detail: &str) -> String {
    let hint = connection_hint(detail, CONNECTION_HINT_MAX);
    if hint.is_empty() {
        t("log_daemon_unreachable").to_string()
    } else {
        t_fmt("log_daemon_unreachable_hint", &[("hint", &hint)])
    }
}

/// "resumes in 4 min 32 s" for a paused daemon, using the deadline the daemon
/// actually reported rather than whatever the UI asked for.
pub fn format_resume_in(resume_at_unix_ms: i64, now_ms: i64) -> String {
    match remaining_secs(resume_at_unix_ms, now_ms) {
        None => t("resume_manually").to_string(),
        Some(0) => t("resume_now").to_string(),
        Some(s) => t_fmt("resume_in", &[("time", &format_countdown(s))]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remaining_secs_rounds_up_and_clamps() {
        assert_eq!(remaining_secs(0, 1_000), None);
        assert_eq!(remaining_secs(-5, 1_000), None);
        assert_eq!(remaining_secs(10_000, 1_000), Some(9));
        // 8.4s left still reads as "9s" so the label never lies downward.
        assert_eq!(remaining_secs(10_000, 1_600), Some(9));
        assert_eq!(remaining_secs(10_000, 2_000), Some(8));
        assert_eq!(remaining_secs(10_000, 10_000), Some(0));
        assert_eq!(remaining_secs(10_000, 99_000), Some(0));
    }

    #[test]
    fn is_expired_only_with_a_deadline() {
        assert!(!is_expired(0, i64::MAX));
        assert!(!is_expired(10_000, 9_999));
        assert!(is_expired(10_000, 10_000));
        assert!(is_expired(10_000, 10_001));
    }

    #[test]
    fn countdown_formatting() {
        assert_eq!(format_countdown(-3), "0 s");
        assert_eq!(format_countdown(0), "0 s");
        assert_eq!(format_countdown(8), "8 s");
        assert_eq!(format_countdown(59), "59 s");
        assert_eq!(format_countdown(60), "1 min 00 s");
        assert_eq!(format_countdown(65), "1 min 05 s");
        assert_eq!(format_countdown(600), "10 min 00 s");
    }

    #[test]
    fn a_span_names_only_the_units_it_needs() {
        for (secs, want) in [
            (0, "0 s"),
            (45, "45 s"),
            (600, "10 min"),
            (3_600, "1 h"),
            (5_430, "1 h 30 min 30 s"),
            (86_400, "24 h"),
        ] {
            assert_eq!(span(secs), want);
        }
    }

    #[test]
    fn countdown_fraction_is_bounded() {
        assert_eq!(countdown_fraction(20_000, 10_000, 20), 0.5);
        assert_eq!(countdown_fraction(20_000, 20_000, 20), 0.0);
        // A deadline further out than the advertised timeout still clamps.
        assert_eq!(countdown_fraction(100_000, 0, 20), 1.0);
        // No deadline: full bar rather than a divide-by-zero.
        assert_eq!(countdown_fraction(0, 5_000, 0), 1.0);
    }

    #[test]
    fn fallback_labels_cover_every_action() {
        assert_eq!(fallback_verb(proto::Action::Allow as i32), "allows");
        assert_eq!(fallback_verb(proto::Action::Deny as i32), "denies");
        assert_eq!(fallback_verb(proto::Action::Reject as i32), "rejects");
        assert_eq!(fallback_verb(9999), "answers");
        assert_eq!(fallback_past(proto::Action::Allow as i32), "allowed");
        assert_eq!(fallback_past(proto::Action::Deny as i32), "denied");
        assert_eq!(fallback_past(proto::Action::Reject as i32), "rejected");
    }

    #[test]
    fn provenance_reads_the_package_and_the_verdict_together() {
        let p = |package: &str, provenance: proto::Provenance| proto::ProcessInfo {
            package: package.into(),
            provenance: provenance as i32,
            ..Default::default()
        };
        // Same five shapes as cfc-client's CLI label, in the interface language.
        for (proc, want) in [
            (
                p("curl 8.21.0-1", proto::Provenance::Verified),
                "curl 8.21.0-1 (verified)",
            ),
            (
                p("curl 8.21.0-1", proto::Provenance::Modified),
                "curl 8.21.0-1 - MODIFIED since install",
            ),
            (
                p("curl", proto::Provenance::Unspecified),
                "curl (unverified)",
            ),
            (
                p("stale", proto::Provenance::Unpackaged),
                "not from a package",
            ),
            (p("", proto::Provenance::Unspecified), "unknown"),
        ] {
            assert_eq!(provenance_label(&proc), want);
            assert_eq!(cfc_client::convert::provenance_label(&proc), want);
        }
    }

    #[test]
    fn labels_never_show_an_unattributed_uid_as_root() {
        assert_eq!(uid_label(None), "unknown");
        assert_eq!(uid_label(Some(0)), "0");
        assert_eq!(action_label(proto::Action::Deny as i32), "deny");
        let timed = proto::RuleInfo {
            duration: proto::Duration::Seconds as i32,
            duration_seconds: 90,
            ..Default::default()
        };
        assert_eq!(duration_label(&timed), "1 min 30 s");
    }

    #[test]
    fn dest_display_prefers_the_hostname() {
        assert_eq!(
            dest_display("example.com", "93.184.216.34", 443),
            "example.com (93.184.216.34:443)"
        );
        assert_eq!(dest_display("", "93.184.216.34", 443), "93.184.216.34:443");
        assert_eq!(dest_display("", "", 53), "?:53");
    }

    #[test]
    fn remote_display_puts_the_port_outside_the_alias() {
        assert_eq!(
            remote_display("example.com", "93.184.216.34", 443),
            "example.com (93.184.216.34):443"
        );
        assert_eq!(
            remote_display("", "93.184.216.34", 443),
            "93.184.216.34:443"
        );
        assert_eq!(remote_display("example.com", "", 443), "example.com:443");
        // Nothing to say: the caller drops the row instead of showing ":0".
        assert_eq!(remote_display("", "", 0), "");
    }

    #[test]
    fn socket_display_is_empty_without_an_address() {
        assert_eq!(socket_display("10.0.0.2", 54321), "10.0.0.2:54321");
        assert_eq!(socket_display("", 54321), "");
    }

    #[test]
    fn ellipsize_counts_characters_not_bytes() {
        assert_eq!(ellipsize("curl example.com", 40), "curl example.com");
        assert_eq!(
            ellipsize("abcdef", 6),
            "abcdef",
            "exactly at the cap is kept"
        );
        assert_eq!(ellipsize("abcdef", 3), "abc...");
        // A command line is arbitrary user data; byte slicing would panic.
        assert_eq!(
            ellipsize(&"é".repeat(10), 4),
            format!("{}...", "é".repeat(4))
        );
    }

    #[test]
    fn a_long_host_name_keeps_its_domain() {
        assert_eq!(ellipsize_host("www.example.com", 15), "www.example.com");
        assert_eq!(ellipsize_host("www.example.com", 11), "...example.com");
        assert_eq!(ellipsize_host("", 11), "");
    }

    #[test]
    fn local_clock_is_a_wall_clock_or_a_question_mark() {
        // The offset depends on the host timezone, so assert the shape the
        // header line depends on rather than a fixed hour.
        assert_eq!(format_local_clock_ms(0), "?");
        assert_eq!(format_local_clock_ms(-1), "?");
        assert_eq!(format_local_ms(0), "?");
        assert_eq!(
            format_local_ms(1_700_000_000_000).len(),
            "2023-11-14 22:13".len()
        );
        let s = format_local_clock_ms(1_700_000_000_000);
        assert_eq!(s.len(), 8, "{s}");
        let parts: Vec<&str> = s.split(':').collect();
        assert_eq!(parts.len(), 3, "{s}");
        assert!(
            parts
                .iter()
                .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit())),
            "{s}"
        );
    }

    #[test]
    fn dest_key_prefers_the_hostname() {
        assert_eq!(dest_key("example.com", "1.2.3.4"), "example.com");
        assert_eq!(dest_key("", "1.2.3.4"), "1.2.3.4");
        assert_eq!(dest_key("", ""), "unknown");
    }

    #[test]
    fn host_cidr_widths() {
        assert_eq!(host_cidr("10.0.0.1"), "10.0.0.1/32");
        assert_eq!(host_cidr("2001:db8::1"), "2001:db8::1/128");
        assert_eq!(host_cidr("not-an-ip"), "");
    }

    #[test]
    fn sha_truncation() {
        assert_eq!(truncate_sha(""), "unknown");
        assert_eq!(truncate_sha("abcd"), "abcd");
        assert_eq!(
            truncate_sha(&"a".repeat(64)),
            format!("{}...", "a".repeat(16))
        );
    }

    #[test]
    fn timestamps_degrade_gracefully() {
        assert_eq!(format_unix_ms(0), "-");
        assert_eq!(format_unix_ms(-1), "-");
        assert_eq!(format_unix_ms(1_700_000_000_000), "2023-11-14 22:13");
        assert_eq!(format_clock_ms(0), "?");
        assert_eq!(format_clock_ms(1_700_000_000_000), "22:13:20");
    }

    #[test]
    fn connection_hint_collapses_whitespace() {
        assert_eq!(connection_hint("", 80), "");
        assert_eq!(connection_hint("   \n  ", 80), "");
        assert_eq!(
            connection_hint("permission   denied\n on  /run/x", 80),
            "permission denied on /run/x"
        );
    }

    #[test]
    fn connection_hint_clips_without_splitting_a_char() {
        assert_eq!(connection_hint("abcdef", 3), "abc...");
        // Multi-byte input must clip by character, not by byte.
        let wide = "é".repeat(10);
        assert_eq!(connection_hint(&wide, 4), format!("{}...", "é".repeat(4)));
        assert_eq!(
            connection_hint("abc", 3),
            "abc",
            "exactly at the cap is kept"
        );
    }

    #[test]
    fn unreachable_line_keeps_the_actionable_advice() {
        // Verbatim shape of cfc_client::ClientError::PermissionDenied, the
        // most likely first-run failure now that the socket is group-gated.
        let detail = "permission denied on /run/colony-firewall/cfc.sock - add your user to \
                      the colony-firewall group (sudo usermod -aG colony-firewall $USER) then \
                      log out and back in, or run as root";
        let line = unreachable_log_line(detail);
        assert!(
            line.starts_with("daemon unreachable, retrying... - "),
            "{line}"
        );
        assert!(line.contains("colony-firewall group"), "{line}");
        assert!(line.contains("usermod"), "{line}");
    }

    #[test]
    fn unreachable_line_is_stable_so_retries_coalesce() {
        let detail = "socket /run/x does not exist -\n  is colony-firewalld running?";
        assert_eq!(unreachable_log_line(detail), unreachable_log_line(detail));
        // Whitespace-only variation must not produce a second log entry.
        assert_eq!(
            unreachable_log_line(detail),
            unreachable_log_line("socket /run/x does not exist - is colony-firewalld running?")
        );
    }

    #[test]
    fn unreachable_line_without_a_detail_falls_back() {
        assert_eq!(unreachable_log_line(""), "daemon unreachable, retrying...");
        assert_eq!(
            unreachable_log_line("  "),
            "daemon unreachable, retrying..."
        );
    }

    #[test]
    fn resume_phrasing() {
        assert_eq!(format_resume_in(0, 1_000), "until resumed manually");
        assert_eq!(format_resume_in(1_000, 1_000), "resuming...");
        assert_eq!(format_resume_in(61_000, 1_000), "resumes in 1 min 00 s");
    }
}
