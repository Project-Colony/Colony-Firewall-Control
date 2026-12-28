//! What the file for the next boot knows about the computer besides the rules.
//!
//! The sets depend on the networks of the computer and on who holds a port.
//! The daemon starts before the network and stops after it, and after sshd: at
//! both ends of a run nothing of that is there. Taken at its word then, "SSH
//! from the local network" is open to nobody, and the file closes SSH after a
//! start in which the daemon fails, the one case it exists for.
//!
//! So what only goes away does not count. The networks stay until the computer
//! is on another one. A port stays root's until somebody else holds it, and a
//! user who held it beside root still counts: their session ends before the
//! daemon does, and a program of theirs that a rule blocks must not find the
//! port open after the next boot. Both are kept in the file itself, as
//! comments, for the start after it.
//!
//! The table takes one thing of it: which networks a VPN had a part of. One that
//! is down comes back, and maybe after the daemon has stopped.
//!
//! Known limits: a network that is gone for good stays open to the rules about
//! the local network until another one appears, in the file only. One that a VPN
//! had a part of stays closed to them as long, in the file and in the table.

use super::sets::{Holder, Host, Port, Transport};
use cfc_core::Rule;
use ipnet::IpNet;
use std::collections::BTreeSet;

const NETWORKS: &str = "# networks";
const SHARED: &str = "# shared with a VPN";
const HOLDERS: &str = "# holders of ports";

#[derive(Debug, Clone, Default)]
pub(super) struct Remembered {
    networks: BTreeSet<IpNet>,
    /// Those of them that were [`Host::shared`] at some time. At a shutdown the
    /// VPN goes before the daemon, and it comes back at the next boot.
    shared: BTreeSet<IpNet>,
    /// Only of ports that a rule names, or the file would change with every
    /// socket.
    holders: BTreeSet<Holder>,
    /// The ports somebody held at the last look. Whoever leaves one while
    /// others stay is remembered until the port has been free.
    held: BTreeSet<Port>,
}

impl Remembered {
    /// From the text of the file. What cannot be read is left out.
    pub(super) fn read(text: &str) -> Self {
        let words = |start: &str| {
            let line = text.lines().find_map(|line| line.strip_prefix(start));
            line.unwrap_or_default().split_whitespace()
        };
        let holder = |word: &str| -> Option<Holder> {
            let mut parts = word.split('/');
            let (protocol, port, uid) = (parts.next()?, parts.next()?, parts.next()?);
            let transport = [Transport::Tcp, Transport::Udp]
                .into_iter()
                .find(|transport| transport.name() == protocol)?;
            Some(((transport, port.parse().ok()?), uid.parse().ok()?))
        };
        Self {
            networks: words(NETWORKS).filter_map(|w| w.parse().ok()).collect(),
            shared: words(SHARED).filter_map(|w| w.parse().ok()).collect(),
            holders: words(HOLDERS).filter_map(holder).collect(),
            held: BTreeSet::new(),
        }
    }

    /// The lines [`Self::read`] finds.
    pub(super) fn to_text(&self) -> String {
        let words = |nets: &BTreeSet<IpNet>| -> String {
            nets.iter().map(|net| format!(" {net}")).collect()
        };
        let (networks, shared) = (words(&self.networks), words(&self.shared));
        let holders = self.holders.iter();
        let holders: String = holders
            .map(|((t, port), uid)| format!(" {}/{port}/{uid}", t.name()))
            .collect();
        format!("{NETWORKS}{networks}\n{SHARED}{shared}\n{HOLDERS}{holders}\n")
    }

    /// Takes in what the computer shows now.
    pub(super) fn update(&mut self, now: &Host, rules: &[Rule]) {
        if !now.networks.iter().all(|net| self.networks.contains(net)) {
            self.networks = now.networks.iter().copied().collect();
            self.shared.clear();
        }
        self.shared.extend(&now.shared);
        let is_named = |(transport, port): &Port| {
            rules.iter().any(|rule| {
                let scope = &rule.scope;
                scope.dst_port == Some(*port) && scope.protocol == Some(transport.protocol())
            })
        };
        let holders: BTreeSet<Holder> = now.holders().filter(|(port, _)| is_named(port)).collect();
        let is_news =
            |holder: &&Holder| !self.held.contains(&holder.0) || !self.holders.contains(holder);
        let anew: BTreeSet<Port> = holders.iter().filter(is_news).map(|(p, _)| *p).collect();
        self.holders
            .retain(|(port, _)| is_named(port) && !anew.contains(port));
        self.held = holders.iter().map(|(port, _)| *port).collect();
        self.holders.extend(holders);
    }

    /// `now`, with what has only gone away.
    pub(super) fn complete(&self, now: &Host) -> Host {
        Host {
            networks: self.networks.iter().copied().collect(),
            shared: self.shared.iter().copied().collect(),
            left_by: self.holders.clone(),
            ..now.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbound::testing::{allow_port, socket};
    use Transport::{Tcp, Udp};

    fn host(networks: &[&str], held: &[(Transport, u16, u32)]) -> Host {
        Host {
            networks: networks.iter().map(|net| net.parse().unwrap()).collect(),
            sockets: Some(
                held.iter()
                    .map(|(t, p, uid)| socket(*t, *p, *uid))
                    .collect(),
            ),
            unprivileged_from: 1024,
            ..Host::default()
        }
    }

    #[test]
    fn what_only_goes_away_is_remembered() {
        let rules = [allow_port(Tcp, 2222, None), allow_port(Udp, 9000, None)];
        let mut memory = Remembered::default();
        let mut after = |networks: &[&str], held: &[(Transport, u16, u32)]| {
            memory.update(&host(networks, held), &rules);
            let text = memory.to_text();
            assert_eq!(Remembered::read(&text).to_text(), text);
            text
        };
        let home = ["192.168.1.0/24", "172.17.0.0/16", "fd00:1::/64"];
        let up = after(&home, &[(Tcp, 2222, 0), (Tcp, 4444, 0), (Udp, 9000, 1000)]);
        assert_eq!(
            up,
            "# networks 172.17.0.0/16 192.168.1.0/24 fd00:1::/64\n\
             # shared with a VPN\n\
             # holders of ports tcp/2222/0 udp/9000/1000\n"
        );
        // A shutdown, one thing after the other, and the start after it.
        for networks in [&home[..], &home[1..2], &[]] {
            assert_eq!(after(networks, &[]), up);
        }
        assert_eq!(after(&home[1..2], &[]), up);
        // Another place, and a program of a user on the port.
        let moved = after(&["172.17.0.0/16", "10.7.0.0/16"], &[(Tcp, 2222, 1000)]);
        assert_eq!(
            moved,
            "# networks 10.7.0.0/16 172.17.0.0/16\n\
             # shared with a VPN\n\
             # holders of ports tcp/2222/1000 udp/9000/1000\n"
        );
        // Both hold it, as with SO_REUSEPORT. At a shutdown the user goes
        // first, and a look can come before root's service stops.
        let both = " tcp/2222/0 tcp/2222/1000 udp/9000/1000\n";
        for held in [
            &[(Tcp, 2222, 0), (Tcp, 2222, 1000)][..],
            &[(Tcp, 2222, 0)],
            &[],
        ] {
            assert!(after(&[], held).ends_with(both), "{held:?}");
        }
        // Started again without the user, and the same in the next run.
        assert!(after(&[], &[(Tcp, 2222, 0)]).ends_with("ports tcp/2222/0 udp/9000/1000\n"));
        let mut next = Remembered::read(&format!("{HOLDERS}{both}"));
        next.update(&host(&[], &[(Tcp, 2222, 0)]), &rules);
        assert!(!next.to_text().contains("tcp/2222/1000"));
        // Nobody asks about the port any more.
        memory.update(&host(&[], &[]), &rules[1..]);
        assert!(memory.to_text().ends_with("ports udp/9000/1000\n"));
    }

    /// The VPN stops before the daemon, and the file must not open to it what
    /// the table did not.
    #[test]
    fn a_network_shared_with_a_vpn_stays_so_until_there_is_another() {
        let rules = [allow_port(Tcp, 22, Some("local"))];
        let mut memory = Remembered::default();
        let mut opens = |networks: &[&str], shared: &[&str]| -> usize {
            let now = Host {
                shared: shared.iter().map(|net| net.parse().unwrap()).collect(),
                ..host(networks, &[])
            };
            memory.update(&now, &rules);
            memory = Remembered::read(&memory.to_text());
            let sets = super::super::sets::Sets::of(&rules, &memory.complete(&now), 0);
            sets.open_from.len()
        };
        let office = ["10.0.0.0/8", "fd00:1::/64"];
        assert_eq!(opens(&office, &[]), 2);
        assert_eq!(opens(&office, &office[..1]), 1);
        assert_eq!(opens(&office, &[]), 1);
        assert_eq!(opens(&[], &[]), 1);
        assert_eq!(opens(&["192.168.1.0/24"], &[]), 1);
        assert_eq!(opens(&office, &[]), 2);
    }

    #[test]
    fn a_file_without_these_lines_says_nothing() {
        for text in [
            "",
            "# networks nonsense 300.0.0.0/8\n\
             # holders of ports tcp udp/x/0 22 tcp/22 tcp/22/x sctp/22/0\n",
        ] {
            let empty = Remembered::default().to_text();
            assert_eq!(Remembered::read(text).to_text(), empty, "{text}");
        }
    }
}
