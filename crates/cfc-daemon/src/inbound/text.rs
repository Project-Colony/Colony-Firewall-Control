//! The two texts the daemon gives to `nft -f -` for the inbound table.
//!
//! Each is one transaction that replaces everything the daemon wrote before,
//! the queue number included. There is no partial update: writing the whole
//! text loses no packet, and a second way to do the same thing would have to
//! know which of the two texts is loaded. Nothing in them comes from a client
//! except port numbers and networks.

use super::sets::{PortFrom, Sets, Transport};
use super::TABLE;
use cfc_core::Action;
use ipnet::IpNet;
use std::collections::BTreeSet;

const FULL: &str = include_str!("judge.nft");
const SHORT: &str = include_str!("judge-short.nft");

/// The whole filter, for new connections that go to `queue`. `unmatched` is
/// `[default_policy] inbound_action`, which closed ports get too, and
/// `ephemeral` is `net.ipv4.ip_local_port_range`.
pub fn full(queue: u16, sets: &Sets, unmatched: Action, ephemeral: (u16, u16)) -> String {
    let closed = match unmatched {
        // Dropping these while the daemon refuses the open ones would tell a
        // scanner which ports listen. Without the burst nft allows 5 packets,
        // and 9 closed ports in 100 answered.
        Action::Reject => {
            "limit rate over 1000/second burst 2000 packets drop
        meta l4proto tcp reject with tcp reset
        reject"
        }
        _ => "drop",
    };
    fill(FULL, queue, sets)
        .replace("@CLOSED@", closed)
        .replace("@EPHEMERAL@", &format!("{}-{}", ephemeral.0, ephemeral.1))
}

/// The sets and the queue alone, for a kernel that refuses [`full`], for the
/// first queue, and for the next boot.
pub fn short(queue: u16, sets: &Sets) -> String {
    fill(SHORT, queue, sets)
}

fn fill(text: &str, queue: u16, sets: &Sets) -> String {
    text.replace("@QUEUE@", &queue.to_string())
        .replace("@OPEN@\n", &elements(sets))
}

/// The `add element` lines. A set without elements has none: nft refuses an
/// empty `{ }`.
fn elements(sets: &Sets) -> String {
    let name = |t: Transport, port: u16| format!("{} . {port}", t.name());
    let from = |list: &BTreeSet<PortFrom>, v4: bool| {
        list.iter()
            .filter(|(_, _, net)| matches!(net, IpNet::V4(_)) == v4)
            .map(|(t, port, net)| format!("{} . {}", name(*t, *port), network(net)))
            .collect::<Vec<_>>()
    };
    let mut lines = String::new();
    for (set, elements) in [
        (
            "open",
            sets.open.iter().map(|(t, p)| name(*t, *p)).collect(),
        ),
        ("open4", from(&sets.open_from, true)),
        ("open6", from(&sets.open_from, false)),
        ("shut4", from(&sets.shut, true)),
        ("shut6", from(&sets.shut, false)),
    ] {
        if !elements.is_empty() {
            let elements = elements.join(", ");
            lines += &format!("add element inet {TABLE} {set} {{ {elements} }}\n");
        }
    }
    lines
}

/// `net` as nft reads it. Rust writes `::ffff:10.0.0.0` with the dots of
/// IPv4, which not every nft understands.
fn network(net: &IpNet) -> String {
    match net {
        IpNet::V6(v6) if v6.addr().to_ipv4_mapped().is_some() => {
            let groups = v6.addr().segments().map(|group| format!("{group:x}"));
            format!("{}/{}", groups.join(":"), v6.prefix_len())
        }
        _ => net.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Transport::{Tcp, Udp};

    fn net(text: &str) -> IpNet {
        text.parse().unwrap()
    }

    fn some() -> Sets {
        Sets {
            open: [(Tcp, 22), (Udp, 53)].into(),
            open_from: [
                (Tcp, 80, net("10.0.0.0/8")),
                (Tcp, 80, net("192.0.2.7/32")),
                (Udp, 81, net("fd00::/64")),
            ]
            .into(),
            shut: [
                (Tcp, 22, net("203.0.113.0/24")),
                (Tcp, 22, net("::ffff:10.0.0.0/104")),
            ]
            .into(),
        }
    }

    /// The text without its comments and blank lines.
    fn rules(text: &str) -> Vec<&str> {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect()
    }

    fn added(text: &str) -> Vec<&str> {
        rules(text)
            .into_iter()
            .filter(|l| l.starts_with("add element"))
            .collect()
    }

    #[test]
    fn the_sets_are_written_family_by_family() {
        let expected = [
            "add element inet colony_firewall_inbound open { tcp . 22, udp . 53 }",
            "add element inet colony_firewall_inbound open4 { tcp . 80 . 10.0.0.0/8, tcp . 80 . 192.0.2.7/32 }",
            "add element inet colony_firewall_inbound open6 { udp . 81 . fd00::/64 }",
            "add element inet colony_firewall_inbound shut4 { tcp . 22 . 203.0.113.0/24 }",
            "add element inet colony_firewall_inbound shut6 { tcp . 22 . 0:0:0:0:0:ffff:a00:0/104 }",
        ];
        assert_eq!(added(&short(0, &some())), expected);
        let full = full(3324, &some(), Action::Deny, (1, 2));
        assert_eq!(added(&full), expected);
        // After the flush, or a rewrite would empty the sets again.
        let line = |wanted: &str| rules(&full).iter().rposition(|l| l.starts_with(wanted));
        assert!(line("flush") < line("add element"));
    }

    #[test]
    fn nothing_is_left_to_fill_in_and_no_brace_is_empty() {
        for sets in [Sets::default(), some()] {
            for text in [
                full(3324, &sets, Action::Deny, (32768, 60999)),
                full(3324, &sets, Action::Reject, (32768, 60999)),
                short(0, &sets),
            ] {
                for line in rules(&text) {
                    let placeholder = ["@QUEUE", "@OPEN", "@CLOSED", "@EPHEMERAL"];
                    assert!(!placeholder.iter().any(|p| line.contains(p)), "{line}");
                    assert!(
                        !(line.contains("add element") && line.contains("{ }")),
                        "{line}"
                    );
                }
            }
        }
        assert!(added(&short(0, &Sets::default())).is_empty());
    }

    /// Line for line. Neither the stand-in for nft nor anything else in these
    /// tests reads the rules, and an order that looks harmless opens a port:
    /// a `bypass` before the shut networks, a set that is not flushed. The
    /// copies are here to be changed on purpose, after a try in a VM.
    #[test]
    fn the_texts_are_the_ones_that_were_tried() {
        let nothing = Sets::default();
        let full = full(3324, &nothing, Action::Deny, (32768, 60999));
        let expected = include_str!("text/judge.expected");
        assert_eq!(rules(&full), expected.lines().collect::<Vec<_>>());
        let expected = include_str!("text/judge-short.expected");
        assert_eq!(
            rules(&short(5, &nothing)),
            expected.lines().collect::<Vec<_>>()
        );
    }

    #[test]
    fn every_new_connection_goes_to_the_one_queue() {
        for (text, queue) in [
            (full(3329, &some(), Action::Deny, (1, 2)), "3329"),
            (short(5, &some()), "5"),
        ] {
            let queues: Vec<&str> = rules(&text)
                .into_iter()
                .filter_map(|l| l.split_once("queue num ").map(|(_, to)| to))
                .collect();
            let bypass = format!("{queue} bypass");
            // Never `bypass` for a network that a refusal names.
            assert_eq!(queues.iter().filter(|q| **q == bypass).count(), 3, "{text}");
            assert!(queues.iter().all(|q| *q == queue || *q == bypass), "{text}");
            for line in rules(&text) {
                let opens = line.contains("bypass") || line.contains("open_excess accept");
                let named = ["@open queue", "@open4 queue", "@open6 queue"]
                    .iter()
                    .chain(&["@open counter", "@open4 counter", "@open6 counter"])
                    .any(|set| line.contains(set));
                assert_eq!(opens, named, "{line}");
            }
        }
    }

    #[test]
    fn closed_ports_answer_as_the_policy_says() {
        let refusals = |unmatched| {
            let text = full(0, &Sets::default(), unmatched, (32768, 60999));
            let rules: Vec<String> = rules(&text).into_iter().map(Into::into).collect();
            let closed = rules.iter().rposition(|l| l == "chain closed {").unwrap();
            let end = closed + rules[closed..].iter().position(|l| l == "}").unwrap();
            rules[closed + 5..end].to_vec()
        };
        assert_eq!(refusals(Action::Deny), ["drop"]);
        assert_eq!(
            refusals(Action::Reject),
            [
                "limit rate over 1000/second burst 2000 packets drop",
                "meta l4proto tcp reject with tcp reset",
                "reject"
            ]
        );
    }

    #[test]
    fn questions_are_remembered_for_the_range_of_this_machine() {
        let text = full(0, &Sets::default(), Action::Deny, (1024, 65535));
        assert_eq!(text.matches("udp sport 1024-65535 fib").count(), 2);
    }
}
