//! What the daemon writes into the kernel for new inbound connections.
//!
//! `colony-firewall-nft-inbound.service` loads the table and owns it: loaded
//! means that inbound filtering is on. The shipped file sends every new
//! connection to its chain `judge`, and that chain to the first queue. The
//! daemon replaces the content of `judge` so that the kernel drops closed
//! ports and floods by itself, new connections go to a queue of their own,
//! and the ports a lasting rule opens by number stay open without the daemon.
//!
//! - [`sets`] computes those ports from the rules.
//! - [`text`] makes the texts for `nft -f -`.
//! - [`remembered`] is what the file for the next boot keeps of a computer
//!   that shuts down.
//! - [`table`] reads the table back.
//! - [`writer`] is the one task that writes, and [`crate::rule_change`] the
//!   one way to change a rule, which goes through it.
//! - [`switch`] has the unit load the table, or take it out.
//! - [`guard`] looks, before the unit loads it, for what that would cut off.
//! - [`other_firewalls`] names whoever else refuses incoming connections.

pub mod guard;
mod other_firewalls;
mod remembered;
pub mod sets;
pub mod switch;
pub mod table;
pub mod text;
pub mod writer;

pub use sets::{Host, Sets, Transport};
pub use switch::Switch;
pub use writer::Writer;

/// The table of `packaging/systemd/nftables-inbound.conf`.
const TABLE: &str = "colony_firewall_inbound";

/// The queue of new inbound connections, for a daemon whose first queue is
/// `[nfqueue] queue_num`. A distance nobody picks by hand: Suricata, nfqws and
/// opensnitch use small numbers, and an upgrade must not take a queue from
/// them.
pub const fn inbound_queue(first_queue: u16) -> u16 {
    first_queue.wrapping_add(3324)
}

#[test]
fn the_inbound_queue_has_a_number_nobody_picks() {
    assert_eq!(inbound_queue(0), 3324);
    assert_eq!(inbound_queue(5), 3329);
    assert_eq!(inbound_queue(u16::MAX), 3323);
}

#[cfg(test)]
pub(crate) mod testing {
    use super::sets::Transport;
    use crate::sock_diag::{LocalSocket, SockInfo};
    use cfc_core::{Action, Direction, Protocol, Rule, RuleScope};
    use std::net::Ipv4Addr;

    pub(crate) fn protocol(transport: Transport) -> Protocol {
        match transport {
            Transport::Tcp => Protocol::Tcp,
            Transport::Udp => Protocol::Udp,
        }
    }

    /// A lasting rule that opens a port by its number.
    pub(crate) fn allow_port(transport: Transport, port: u16, from: Option<&str>) -> Rule {
        let scope = RuleScope {
            direction: Some(Direction::Inbound),
            protocol: Some(protocol(transport)),
            dst_port: Some(port),
            src_net: from.map(|from| from.parse().unwrap()),
            ..RuleScope::any()
        };
        Rule::new(format!("open {port}"), Action::Allow, scope)
    }

    /// An inbound refusal of everything, to be narrowed.
    pub(crate) fn deny() -> Rule {
        let scope = RuleScope {
            direction: Some(Direction::Inbound),
            ..RuleScope::any()
        };
        Rule::new("refuse", Action::Deny, scope)
    }

    /// A socket of `uid` that takes packets from anyone.
    pub(crate) fn socket(transport: Transport, port: u16, uid: u32) -> LocalSocket {
        LocalSocket {
            protocol: protocol(transport),
            local: (Ipv4Addr::UNSPECIFIED.into(), port),
            remote: (Ipv4Addr::UNSPECIFIED.into(), 0),
            v6only: false,
            info: SockInfo {
                inode: 1,
                cookie: Some(1),
                uid,
                state: match transport {
                    Transport::Tcp => 10,
                    Transport::Udp => 7,
                },
                device: 0,
                cgroup: None,
            },
        }
    }
}
