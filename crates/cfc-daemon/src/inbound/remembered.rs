//! What the file for the next boot knows about the computer besides the rules.
//!
//! The sets depend on the networks of the computer and on the ports that root
//! holds. The daemon starts before the network and stops after it, and after
//! sshd: at both ends of a run nothing of that is there. Taken at its word
//! then, "SSH from the local network" is open to nobody, and the file closes
//! SSH after a start in which the daemon fails, the one case it exists for.
//!
//! So what only goes away does not count. The networks stay until the computer
//! is on another one, and a port stays root's until somebody else holds it.
//! Both are kept in the file itself, as comments, for the start after it.
//!
//! Known limit: a network that is gone for good stays open to the rules about
//! the local network, in the file only, until another one appears.

use super::sets::{Host, Port, Transport};
use cfc_core::Rule;
use ipnet::IpNet;
use std::collections::BTreeSet;

const NETWORKS: &str = "# networks";
const ROOTS: &str = "# ports of root";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Remembered {
    networks: BTreeSet<IpNet>,
    /// Only ports that a rule names, or the file would change with every
    /// socket of root.
    roots: BTreeSet<Port>,
}

impl Remembered {
    /// From the text of the file. What cannot be read is left out.
    pub(super) fn read(text: &str) -> Self {
        let words = |start: &str| {
            let line = text.lines().find_map(|line| line.strip_prefix(start));
            line.unwrap_or_default().split_whitespace()
        };
        let port = |word: &str| -> Option<Port> {
            let (protocol, port) = word.split_once('/')?;
            let transport = [Transport::Tcp, Transport::Udp]
                .into_iter()
                .find(|transport| transport.name() == protocol)?;
            Some((transport, port.parse().ok()?))
        };
        Self {
            networks: words(NETWORKS).filter_map(|w| w.parse().ok()).collect(),
            roots: words(ROOTS).filter_map(port).collect(),
        }
    }

    /// The lines [`Self::read`] finds.
    pub(super) fn to_text(&self) -> String {
        let networks: String = self.networks.iter().map(|net| format!(" {net}")).collect();
        let roots = self.roots.iter();
        let roots: String = roots
            .map(|(t, port)| format!(" {}/{port}", t.name()))
            .collect();
        format!("{NETWORKS}{networks}\n{ROOTS}{roots}\n")
    }

    /// Takes in what the computer shows now.
    pub(super) fn update(&mut self, now: &Host, rules: &[Rule]) {
        if !now.networks.iter().all(|net| self.networks.contains(net)) {
            self.networks = now.networks.iter().copied().collect();
        }
        for (port, _) in now.listening() {
            self.roots.remove(&port);
        }
        let of_root = now.listening().filter(|(_, uid)| *uid == 0);
        self.roots.extend(of_root.map(|(port, _)| port));
        self.roots.retain(|(transport, port)| {
            rules.iter().any(|rule| {
                let scope = &rule.scope;
                scope.dst_port == Some(*port) && scope.protocol == Some(transport.protocol())
            })
        });
    }

    /// `now`, with what has only gone away.
    pub(super) fn complete(&self, now: &Host) -> Host {
        Host {
            networks: self.networks.iter().copied().collect(),
            left_by_root: self.roots.clone(),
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
            assert_eq!(Remembered::read(&memory.to_text()), memory);
            memory.to_text()
        };
        let home = ["192.168.1.0/24", "172.17.0.0/16", "fd00:1::/64"];
        let up = after(&home, &[(Tcp, 2222, 0), (Tcp, 4444, 0), (Udp, 9000, 1000)]);
        assert_eq!(
            up,
            "# networks 172.17.0.0/16 192.168.1.0/24 fd00:1::/64\n# ports of root tcp/2222\n"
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
            "# networks 10.7.0.0/16 172.17.0.0/16\n# ports of root\n"
        );
        // Both hold it, as with SO_REUSEPORT.
        let both = after(&[], &[(Tcp, 2222, 0), (Tcp, 2222, 1000)]);
        assert!(both.ends_with("tcp/2222\n"));
        // Nobody asks about the port any more.
        memory.update(&host(&[], &[]), &rules[1..]);
        assert!(memory.to_text().ends_with("# ports of root\n"));
    }

    #[test]
    fn a_file_without_these_lines_says_nothing() {
        for text in [
            "",
            "# networks nonsense 300.0.0.0/8\n# ports of root tcp udp/x 22\n",
        ] {
            assert_eq!(Remembered::read(text), Remembered::default(), "{text}");
        }
    }
}
