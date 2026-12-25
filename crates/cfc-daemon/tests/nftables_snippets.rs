//! Properties of the shipped nftables snippets that the daemon depends on but
//! cannot check at run time: it judges queued packets by their tuple and
//! never sees conntrack state.

const OUTBOUND: &str = include_str!("../../../packaging/systemd/nftables-snippet.conf");
const INBOUND: &str = include_str!("../../../packaging/systemd/nftables-inbound.conf");

/// Rule lines, without comments or blank lines.
fn rules(snippet: &str) -> Vec<&str> {
    snippet
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

const RELATED_ICMP_ACCEPT: &str = "ct state related meta l4proto { icmp, ipv6-icmp } accept";
/// The kernel's own refusal of an inbound connection, on its way out.
const RELATED_RESET_ACCEPT: &str = "ct state related tcp flags & (fin | syn | rst) == rst accept";

/// A conntrack helper (FTP, SIP, TFTP...) turns what one flow carried into an
/// expectation, and the first packets of the expected connection are `ct
/// state related`. Accepting all related traffic let a peer open a connection
/// to a port of its choosing that no rule ever judged.
#[test]
fn related_traffic_skips_the_queue_only_as_an_icmp_error() {
    for (name, snippet, expected_line, reset) in [
        (
            "outbound",
            OUTBOUND,
            "ct state related ct status expected queue num 0",
            true,
        ),
        (
            "inbound",
            INBOUND,
            "ct state related ct status expected jump judge",
            false,
        ),
    ] {
        let rules = rules(snippet);
        let icmp = rules
            .iter()
            .position(|l| *l == RELATED_ICMP_ACCEPT)
            .unwrap_or_else(|| panic!("{name}: no ICMP-only related accept"));
        let expected = rules
            .iter()
            .position(|l| *l == expected_line)
            .unwrap_or_else(|| panic!("{name}: expected connections are not queued"));
        // An ICMP error about an expected connection carries that
        // connection's `expected` status. Queued first, it would be judged as
        // an ICMP flow with no owner and dropped.
        assert!(icmp < expected, "{name}: ICMP accept must come first");
        for line in rules.iter().filter(|l| l.contains("related")) {
            assert!(
                *line == RELATED_ICMP_ACCEPT
                    || line.contains(expected_line)
                    || reset && *line == RELATED_RESET_ACCEPT,
                "{name}: related traffic accepted without a decision: {line}"
            );
        }
        assert_eq!(rules.contains(&RELATED_RESET_ACCEPT), reset, "{name}");
    }
}

/// Deleting a base chain makes the kernel drop every packet that waits in any
/// queue, so a reload would end the open questions of both directions.
#[test]
fn a_reload_empties_the_table_and_never_deletes_it() {
    for (snippet, table) in [
        (OUTBOUND, "colony_firewall"),
        (INBOUND, "colony_firewall_inbound"),
    ] {
        let rules = rules(snippet);
        assert!(!rules.iter().any(|l| l.contains("delete")), "{table}");
        let flush = format!("flush table inet {table}");
        assert_eq!(
            rules.iter().filter(|l| **l == flush).count(),
            1,
            "{table}: a reload must replace the rules, not add to them"
        );
        // The first load has no table to flush.
        assert_eq!(rules[0], format!("table inet {table} {{"));
    }
}

/// An older daemon still runs while a package upgrade reloads this file, and
/// it reads the first queue only.
#[test]
fn a_new_inbound_connection_goes_to_the_first_queue() {
    let rules = rules(INBOUND);
    let judge = rules.iter().rposition(|l| *l == "chain judge {").unwrap();
    assert_eq!(rules[judge + 1..judge + 3], ["queue num 0", "}"]);
    assert!(rules.contains(&"ct state new jump judge"));
}

/// A DHCPv6 client listens on 546. Port 547 belongs to a server or relay,
/// which needs an inbound rule like any other service.
#[test]
fn inbound_dhcpv6_admits_only_the_client_port() {
    let dhcp: Vec<&str> = rules(INBOUND)
        .into_iter()
        .filter(|l| l.contains("546") || l.contains("547"))
        .collect();
    assert_eq!(dhcp, ["ip6 saddr fe80::/10 udp dport 546 accept"]);
}
