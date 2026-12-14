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
const EXPECTED_QUEUE: &str = "ct state related ct status expected queue num 0";

/// A conntrack helper (FTP, SIP, TFTP...) turns what one flow carried into an
/// expectation, and the first packets of the expected connection are `ct
/// state related`. Accepting all related traffic let a peer open a connection
/// to a port of its choosing that no rule ever judged.
#[test]
fn related_traffic_skips_the_queue_only_as_an_icmp_error() {
    for (name, snippet) in [("outbound", OUTBOUND), ("inbound", INBOUND)] {
        let rules = rules(snippet);
        let icmp = rules
            .iter()
            .position(|l| *l == RELATED_ICMP_ACCEPT)
            .unwrap_or_else(|| panic!("{name}: no ICMP-only related accept"));
        let expected = rules
            .iter()
            .position(|l| *l == EXPECTED_QUEUE)
            .unwrap_or_else(|| panic!("{name}: expected connections are not queued"));
        // An ICMP error about an expected connection carries that
        // connection's `expected` status. Queued first, it would be judged as
        // an ICMP flow with no owner and dropped.
        assert!(icmp < expected, "{name}: ICMP accept must come first");
        for line in rules.iter().filter(|l| l.contains("related")) {
            assert!(
                *line == RELATED_ICMP_ACCEPT || line.contains(EXPECTED_QUEUE),
                "{name}: related traffic accepted without a decision: {line}"
            );
        }
    }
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
