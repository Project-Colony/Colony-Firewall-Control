//! What happens to incoming connections, in words and as JSON: for `cfc status`,
//! `cfc inbound` and after every change.
//!
//! All of it comes from what the daemon read in the kernel, never from what was
//! asked of it.

use crate::output::{self, opt};
use cfc_client::incoming::filters;
use cfc_client::{convert, proto, Client};
use proto::{InboundOffReason, InboundState, InboundStatus};

/// The cell of `cfc status`. `None` is a daemon that does not say.
pub fn state_cell(inbound: Option<&InboundStatus>) -> &'static str {
    match inbound.map(|i| i.state()) {
        None => "unknown (this daemon is older than 0.12, or runs with --dry-run)",
        Some(InboundState::Unknown) => {
            "unknown (the daemon could not read the kernel's rules, or needed too long)"
        }
        Some(InboundState::Off) => "NOT filtered",
        Some(InboundState::On) => "filtered",
        Some(InboundState::DropsAll) => "all dropped, except ports a rule opens by number",
    }
}

/// The same as one word of the JSON output; `None` for a daemon that does not
/// say.
pub fn state_word(inbound: Option<&InboundStatus>) -> Option<&'static str> {
    Some(match inbound?.state() {
        InboundState::Unknown => "unknown",
        InboundState::Off => "off",
        InboundState::On => "on",
        InboundState::DropsAll => "drops_all",
    })
}

/// Why something that a rule or a list calls refused may be reached all the
/// same at this moment.
pub fn not_refused(inbound: Option<&InboundStatus>) -> Option<&'static str> {
    match inbound {
        Some(inbound) if filters(inbound) => None,
        Some(inbound) if inbound.state() == InboundState::Off => Some(
            "incoming connections are NOT filtered, so every machine still gets in; \
             sudo cfc inbound on filters them",
        ),
        _ => Some(
            "whether incoming connections are filtered is unknown, so every machine may still \
             get in",
        ),
    }
}

/// What the user has to know about the state, in both output modes.
pub fn warnings(inbound: &InboundStatus) -> Vec<String> {
    let mut lines = Vec::new();
    let detail = output::terminal_safe(&inbound.off_detail);
    match (inbound.state(), inbound.on_at_boot) {
        (InboundState::Off, true) => lines.push(
            "the filtering of incoming connections is switched on, but the kernel has no rules \
             loaded for it, so everything gets in; switch it on again (sudo cfc inbound on), or \
             off for the next boots too (sudo cfc inbound off)"
                .to_string(),
        ),
        (InboundState::Off, false) => {
            let why = match inbound.off_reason() {
                InboundOffReason::None => None,
                InboundOffReason::SshPortUnknown => Some(
                    "SSH is in use and its port was not found (start SSH if it does not run, and \
                     keep its port open)"
                        .to_string(),
                ),
                InboundOffReason::Tunnel => Some(format!(
                    "SSH may be reached through {detail}, and the rules are not known to open its \
                     port, or they let nobody behind it in to SSH"
                )),
                InboundOffReason::Failed => Some(detail),
                InboundOffReason::BootNotFinished => {
                    Some("the computer had not finished starting after 5 minutes".to_string())
                }
            };
            lines.extend(why.map(|why| {
                format!(
                    "incoming connections were left unfiltered at the installation: {why}; sudo \
                     cfc inbound on filters them, sudo cfc inbound off leaves them open and ends \
                     this message"
                )
            }));
        }
        (InboundState::On | InboundState::DropsAll, false) => lines.push(
            "incoming connections are filtered only until the next boot, because the saved \
             setting is off (sudo cfc inbound on saves it)"
                .to_string(),
        ),
        _ => {}
    }
    if inbound.state() == InboundState::DropsAll {
        lines.push(
            "the daemon does not read the queue of incoming connections, so your other rules let \
             nothing in; restart it (sudo systemctl restart colony-firewalld)"
                .to_string(),
        );
    }
    if inbound.state() == InboundState::On && !inbound.can_ask {
        let reason = opt(&inbound.cannot_ask_reason).unwrap_or("unknown");
        lines.push(format!(
            "the daemon asks about no incoming connection, and only rules about a port let one \
             in; reason: {}",
            output::terminal_safe(reason)
        ));
    }
    if filters(inbound) {
        for port in &inbound.ssh_ports_without_rule {
            lines.push(format!(
                "sshd listens on port {port} and no rule lets it in"
            ));
        }
        for port in &inbound.ssh_ports_unprotected {
            lines.push(format!(
                "SSH on port {port} closes if Colony Firewall stops: its rule is not a lasting \
                 one for TCP and this port alone, another rule could refuse it, or a VPN has \
                 addresses of the local network it is open to"
            ));
        }
    }
    lines
}

/// What the kernel did by itself, for `cfc status`: the app has no use for it.
pub fn kernel_lines(inbound: &InboundStatus) -> Vec<String> {
    let mut lines = Vec::new();
    if inbound.state() == InboundState::On && !inbound.kernel_filter {
        lines.push("no filter: every incoming packet goes through the daemon".to_string());
    }
    for (count, what) in [
        (
            inbound.closed_ports_refused,
            "connections to closed ports refused",
        ),
        (
            inbound.over_budget_refused,
            "packets over the flood limits dropped",
        ),
        (
            inbound.accepted_unrecorded,
            "packets over the flood limits let in without a record",
        ),
    ] {
        if count > 0 {
            lines.push(format!("{count} {what}"));
        }
    }
    lines
}

/// One line for each other firewall that refuses what is allowed here.
pub fn other_firewalls(inbound: Option<&InboundStatus>) -> Vec<String> {
    let names = inbound.map_or(&[][..], |i| &i.other_input_filters);
    names
        .iter()
        .map(|name| {
            format!(
                "{} also filters incoming connections on this computer. What you allow here must \
                 be allowed there too.",
                output::terminal_safe(name)
            )
        })
        .collect()
}

/// Says it after something was allowed in. Best effort: the rule is stored
/// whether or not the daemon answers this.
pub async fn print_other_firewalls(client: &mut Client) {
    let status = client.status().await.ok();
    for line in other_firewalls(status.as_ref().and_then(|s| s.inbound.as_ref())) {
        println!("note: {line}");
    }
}

/// `inbound` in `cfc status --json`, and the first keys of `cfc inbound
/// --json`.
#[derive(Debug, serde::Serialize)]
pub struct StateJson<'a> {
    /// One of "on" | "off" | "drops_all" | "unknown".
    state: &'static str,
    on_at_boot: bool,
    can_ask: bool,
    cannot_ask_reason: Option<&'a str>,
    unmatched_action: &'static str,
    /// Entries of `cfc blocked` about incoming connections that probably need
    /// the user.
    blocked: u64,
    kernel_filter: bool,
    closed_ports_refused: u64,
    over_budget_refused: u64,
    /// Packets.
    accepted_unrecorded: u64,
    /// Why the installation left it off: "ssh_port_unknown" | "tunnel" |
    /// "failed" | "boot_not_finished".
    off_reason: Option<&'static str>,
    off_detail: Option<&'a str>,
    other_input_filters: &'a [String],
    ssh_ports_without_rule: &'a [u32],
    ssh_ports_unprotected: &'a [u32],
}

pub fn state_json(inbound: &InboundStatus) -> StateJson<'_> {
    StateJson {
        state: state_word(Some(inbound)).unwrap_or_default(),
        on_at_boot: inbound.on_at_boot,
        can_ask: inbound.can_ask,
        cannot_ask_reason: opt(&inbound.cannot_ask_reason),
        unmatched_action: convert::action_label(inbound.unmatched_action),
        blocked: inbound.blocked,
        kernel_filter: inbound.kernel_filter,
        closed_ports_refused: inbound.closed_ports_refused,
        over_budget_refused: inbound.over_budget_refused,
        accepted_unrecorded: inbound.accepted_unrecorded,
        off_reason: match inbound.off_reason() {
            InboundOffReason::None => None,
            InboundOffReason::SshPortUnknown => Some("ssh_port_unknown"),
            InboundOffReason::Tunnel => Some("tunnel"),
            InboundOffReason::Failed => Some("failed"),
            InboundOffReason::BootNotFinished => Some("boot_not_finished"),
        },
        off_detail: opt(&inbound.off_detail),
        other_input_filters: &inbound.other_input_filters,
        ssh_ports_without_rule: &inbound.ssh_ports_without_rule,
        ssh_ports_unprotected: &inbound.ssh_ports_unprotected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(state: InboundState, on_at_boot: bool) -> InboundStatus {
        InboundStatus {
            state: state as i32,
            on_at_boot,
            can_ask: true,
            kernel_filter: true,
            ..Default::default()
        }
    }

    // "Filtered" beside an open computer is the worst thing cfc can say.
    #[test]
    fn the_state_says_filtered_only_when_the_kernel_filters() {
        for state in [
            InboundState::Unknown,
            InboundState::Off,
            InboundState::On,
            InboundState::DropsAll,
        ] {
            for on_at_boot in [false, true] {
                let status = status(state, on_at_boot);
                let cell = state_cell(Some(&status));
                assert_eq!(cell == "filtered", state == InboundState::On, "{cell}");
                // The saved setting and the kernel disagree.
                let differ = match state {
                    InboundState::Unknown => false,
                    InboundState::Off => on_at_boot,
                    InboundState::On | InboundState::DropsAll => !on_at_boot,
                };
                let warned = warnings(&status).iter().any(|w| {
                    w.contains("so everything gets in") || w.contains("only until the next boot")
                });
                assert_eq!(warned, differ, "{state:?} {on_at_boot}");
            }
        }
        assert!(state_cell(None).starts_with("unknown"));
        // With a slow systemctl the rules may be loaded, and read as well.
        let unknown = state_cell(Some(&status(InboundState::Unknown, true)));
        assert!(unknown.contains("needed too long"), "{unknown}");
    }

    #[test]
    fn why_the_installation_left_it_off_is_said_only_while_it_is_off() {
        let left_off = |state, reason: InboundOffReason, detail: &str| {
            let status = InboundStatus {
                off_reason: reason as i32,
                off_detail: detail.into(),
                ..status(state, state == InboundState::On)
            };
            warnings(&status).join("\n")
        };
        let off = |reason, detail| left_off(InboundState::Off, reason, detail);
        assert_eq!(off(InboundOffReason::None, ""), "");
        assert!(off(InboundOffReason::SshPortUnknown, "").contains("port was not found"));
        let tunnel = off(InboundOffReason::Tunnel, "wg0");
        assert!(tunnel.contains("sudo cfc inbound off leaves them open"));
        assert!(tunnel.contains("through wg0"), "{tunnel}");
        // Its port can be open, and SSH for an office only.
        assert!(tunnel.contains("or they let nobody behind it in to SSH"));
        assert!(off(InboundOffReason::Failed, "nft:\n syntax").contains("nft:\\n syntax"));
        assert!(off(InboundOffReason::BootNotFinished, "").contains("5 minutes"));
        let on = left_off(InboundState::On, InboundOffReason::Tunnel, "wg0");
        assert_eq!(on, "");
    }

    // While everything gets in, "no rule lets it in" would be wrong.
    #[test]
    fn sshd_is_warned_about_only_while_something_is_filtered() {
        let about = |state| {
            let status = InboundStatus {
                ssh_ports_without_rule: vec![2222],
                ssh_ports_unprotected: vec![22],
                ..status(state, true)
            };
            warnings(&status).join("\n")
        };
        for state in [InboundState::On, InboundState::DropsAll] {
            let said = about(state);
            assert!(said.contains("port 2222 and no rule"), "{said}");
            assert!(said.contains("SSH on port 22 closes"), "{said}");
        }
        for state in [InboundState::Off, InboundState::Unknown] {
            assert!(!about(state).to_lowercase().contains("ssh"), "{state:?}");
        }
    }
}
