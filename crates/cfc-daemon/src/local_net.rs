//! What this computer's network interfaces say about a peer: whether it is
//! on a local network, a virtual machine or a container here, or reached
//! through a tunnel.
//!
//! Nothing calls this yet. The inbound packet worker will ask [`peer`] for
//! rules about the local network and for the label on a question, the writer
//! of the kernel rules will ask [`networks`], and switching inbound
//! filtering on will ask [`tunnel_of`] for each open session.

use crate::sock_diag::{attribute, first_message, malformed, DiagSocket};
use cfc_core::Protocol;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use nix::ifaddrs::InterfaceAddress;
use nix::net::if_::{if_indextoname, if_nametoindex};
use nix::sys::socket::SockaddrStorage;
use parking_lot::Mutex;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::warn;

/// How long the list of interfaces is kept. Read on the packet path.
const CACHE_TTL: Duration = Duration::from_secs(1);

const SYS_NET: &str = "/sys/class/net";

/// Where an inbound packet comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peer {
    /// Anywhere else, or nobody could tell.
    Outside,
    /// A network this computer is connected to by Wi-Fi or cable.
    Local,
    /// A virtual machine or a container of this computer. Local too.
    Guest,
}

/// Where a packet from `src` that came in on the interface `indev` is from.
///
/// Decided for each packet by the interface it came in on: 192.168.1.5 is a
/// neighbour on the home network and a stranger behind a VPN.
pub fn peer(indev: u32, src: IpAddr, protocol: Protocol, dst_port: u16) -> Peer {
    peer_on(&interfaces(), indev, src, protocol, dst_port)
}

/// The networks whose addresses [`peer`] calls local, link-local ones left
/// out: those exist on every interface, so a rule by network alone could not
/// tell them apart.
pub fn networks() -> Vec<IpNet> {
    networks_of(&interfaces())
}

/// The tunnel that carries the session between `local`, an address of this
/// computer, and `remote`: a WireGuard, OpenVPN or other point-to-point or
/// tap interface that holds the local address or that the answers leave by.
/// The local address alone misses a session to the office address of a
/// server that is reached through its WireGuard.
///
/// An error when that cannot be established, such as `ENETUNREACH` for a
/// session whose route is gone.
pub fn tunnel_of(local: IpAddr, remote: IpAddr) -> io::Result<Option<String>> {
    let (local, remote) = (local.to_canonical(), remote.to_canonical());
    let sys = Path::new(SYS_NET);
    for interface in read_interfaces()? {
        let holds_it = interface.addresses.iter().any(|a| a.addr() == local);
        if holds_it && is_tunnel(&sys.join(&interface.name))? {
            return Ok(Some(interface.name));
        }
    }
    // A link-local peer is on the interface that holds the local address,
    // and has no route without naming one.
    if is_link_local(remote) {
        return Ok(None);
    }
    let back = if_indextoname(route(local, remote)?)?
        .to_string_lossy()
        .into_owned();
    Ok(is_tunnel(&sys.join(&back))?.then_some(back))
}

/// One interface and what counts as local on it.
#[derive(Debug, Clone)]
struct Interface {
    index: u32,
    name: String,
    /// Its addresses, each with its prefix length.
    addresses: Vec<IpNet>,
    /// Point-to-point, tun or tap: nothing behind it is local.
    is_virtual: bool,
}

impl Interface {
    /// The subnets that count as local: private ones, and global IPv6 ones
    /// where a private address shows that this is a home or office network
    /// and not the port of a server on the internet.
    fn networks(&self) -> impl Iterator<Item = IpNet> + '_ {
        let home = self.addresses.iter().any(is_private);
        self.addresses
            .iter()
            .filter(|_| !self.is_virtual)
            .filter(move |net| is_private(net) || home && GLOBAL_V6.contains(*net))
            .map(IpNet::trunc)
    }
}

const GLOBAL_V6: IpNet = v6([0x2000, 0, 0, 0, 0, 0, 0, 0], 3);

/// RFC 1918 and link-local IPv4, and unique local IPv6 (RFC 4193). The whole
/// subnet has to be private, not only the address: 10.0.0.1/0 is everybody.
const PRIVATE: [IpNet; 5] = [
    v4([10, 0, 0, 0], 8),
    v4([172, 16, 0, 0], 12),
    v4([192, 168, 0, 0], 16),
    v4([169, 254, 0, 0], 16),
    v6([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),
];

const fn v4([a, b, c, d]: [u8; 4], prefix: u8) -> IpNet {
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(a, b, c, d), prefix))
}

const fn v6([a, b, c, d, e, f, g, h]: [u16; 8], prefix: u8) -> IpNet {
    let address = Ipv6Addr::new(a, b, c, d, e, f, g, h);
    IpNet::V6(Ipv6Net::new_assert(address, prefix))
}

fn is_private(net: &IpNet) -> bool {
    PRIVATE.iter().any(|private| private.contains(net))
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}

fn peer_on(
    interfaces: &[Interface],
    indev: u32,
    src: IpAddr,
    protocol: Protocol,
    dst_port: u16,
) -> Peer {
    let interface = interfaces
        .iter()
        .find(|i| i.index == indev && !i.is_virtual);
    let Some(interface) = interface else {
        return Peer::Outside;
    };
    // A device that asks for an address has none yet.
    let asks_for_address =
        src == Ipv4Addr::UNSPECIFIED && protocol == Protocol::Udp && dst_port == 67;
    let local = is_link_local(src)
        || interface
            .networks()
            .any(|net| net.contains(&src) || asks_for_address && net.addr().is_ipv4());
    match local {
        false => Peer::Outside,
        true if is_guest_bridge(&interface.name) => Peer::Guest,
        true => Peer::Local,
    }
}

fn networks_of(interfaces: &[Interface]) -> Vec<IpNet> {
    let mut networks: Vec<IpNet> = interfaces
        .iter()
        .flat_map(Interface::networks)
        .filter(|net| !is_link_local(net.addr()))
        .collect();
    networks.sort_unstable();
    networks.dedup();
    networks
}

/// Whether virtual machines or containers of this computer sit behind the
/// bridge `name`: the names libvirt, LXC, LXD, Incus, Waydroid, Podman and
/// Docker give theirs. A bridge somebody made by hand can carry the physical
/// card, so any other `br-*` does not count.
fn is_guest_bridge(name: &str) -> bool {
    let docker_network = |id: &str| {
        id.len() == 12
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    matches!(
        name,
        "docker0" | "lxcbr0" | "lxdbr0" | "incusbr0" | "waydroid0"
    ) || name.starts_with("virbr")
        || name.starts_with("podman")
        || name.strip_prefix("br-").is_some_and(docker_network)
}

/// The interfaces as of a second ago at most. None when they cannot be read:
/// then nobody is local.
fn interfaces() -> Arc<Vec<Interface>> {
    static CACHE: Mutex<Option<(Instant, Arc<Vec<Interface>>)>> = Mutex::new(None);
    let mut cache = CACHE.lock();
    if let Some((_, read)) = cache.as_ref().filter(|(at, _)| at.elapsed() < CACHE_TTL) {
        return read.clone();
    }
    let read = Arc::new(read_interfaces().unwrap_or_else(|e| {
        warn!("cannot list the network interfaces, no peer counts as local: {e}");
        Vec::new()
    }));
    *cache = Some((Instant::now(), read.clone()));
    read
}

fn read_interfaces() -> io::Result<Vec<Interface>> {
    let mut found: Vec<Interface> = Vec::new();
    for entry in nix::ifaddrs::getifaddrs()? {
        // An IPv4 address can come under its label, `eth0:1`. The name of an
        // interface has no colon.
        let name = entry.interface_name.split(':').next().unwrap_or_default();
        let at = match found.iter().position(|i| i.name == name) {
            Some(at) => at,
            None => {
                let Ok(index) = if_nametoindex(name) else {
                    continue; // removed meanwhile
                };
                let is_virtual = is_virtual(&Path::new(SYS_NET).join(name)).unwrap_or(true);
                found.push(Interface {
                    index,
                    name: name.to_string(),
                    addresses: Vec::new(),
                    is_virtual,
                });
                found.len() - 1
            }
        };
        found[at].addresses.extend(subnet(&entry));
    }
    Ok(found)
}

/// The address of one entry with its prefix length, `None` for an entry that
/// is not about an IP address.
fn subnet(entry: &InterfaceAddress) -> Option<IpNet> {
    let ip = |at: &Option<SockaddrStorage>| -> Option<IpAddr> {
        let at = at.as_ref()?;
        let v4 = at.as_sockaddr_in().map(|a| a.ip().into());
        v4.or_else(|| at.as_sockaddr_in6().map(|a| a.ip().into()))
    };
    IpNet::with_netmask(ip(&entry.address)?, ip(&entry.netmask)?).ok()
}

/// Whether the interface `dir` describes is a tunnel. The tap of a virtual
/// machine is the port of a bridge, not a tunnel.
fn is_tunnel(dir: &Path) -> io::Result<bool> {
    Ok(is_virtual(dir)? && fs::symlink_metadata(dir.join("master")).is_err())
}

/// Whether the interface `dir` describes is point-to-point (WireGuard, tun,
/// ppp) or a tap, which only its `tun_flags` tells from a network card.
fn is_virtual(dir: &Path) -> io::Result<bool> {
    let flags = fs::read_to_string(dir.join("flags"))?;
    let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(flags & libc::IFF_POINTOPOINT as u32 != 0 || dir.join("tun_flags").try_exists()?)
}

/// The interface a packet from `from`, an address of this computer, to `to`
/// leaves by. Follows policy routing, as the answers of a session do.
fn route(from: IpAddr, to: IpAddr) -> io::Result<u32> {
    const NLMSG_HDR_LEN: usize = 16;
    const RTMSG_LEN: usize = 12;
    let (family, bits) = match (from, to) {
        (IpAddr::V4(_), IpAddr::V4(_)) => (libc::AF_INET as u8, 32),
        (IpAddr::V6(_), IpAddr::V6(_)) => (libc::AF_INET6 as u8, 128),
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    // The socket is used once, so any number tells the answer.
    let seq = 1u32;
    let mut req = vec![0u8; NLMSG_HDR_LEN + RTMSG_LEN];
    req[4..6].copy_from_slice(&libc::RTM_GETROUTE.to_ne_bytes());
    req[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    req[8..12].copy_from_slice(&seq.to_ne_bytes());
    // struct rtmsg: family, dst_len, src_len, and the rest at 0.
    req[16..19].copy_from_slice(&[family, bits, bits]);
    for (kind, ip) in [(libc::RTA_DST, to), (libc::RTA_SRC, from)] {
        let octets = match ip {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        req.extend((4 + octets.len() as u16).to_ne_bytes());
        req.extend(kind.to_ne_bytes());
        req.extend(octets);
    }
    let len = req.len() as u32;
    req[0..4].copy_from_slice(&len.to_ne_bytes());

    let mut buf = [0u8; 8192];
    let len = DiagSocket::open_for(libc::NETLINK_ROUTE)?
        .exchange(&req, seq, &mut buf)
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "no answer from rtnetlink"))?;
    let answer = first_message(&buf[..len], libc::RTM_NEWROUTE)?;
    answer
        .get(RTMSG_LEN..)
        .and_then(|attrs| attribute(attrs, libc::RTA_OIF))
        .and_then(|oif| oif.try_into().ok())
        .map(u32::from_ne_bytes)
        .ok_or_else(malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interface(index: u32, name: &str, addresses: &[&str]) -> Interface {
        Interface {
            index,
            name: name.into(),
            addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
            is_virtual: false,
        }
    }

    fn from(interfaces: &[Interface], indev: u32, src: &str) -> Peer {
        peer_on(interfaces, indev, src.parse().unwrap(), Protocol::Tcp, 8080)
    }

    #[test]
    fn a_peer_is_local_by_the_interface_it_comes_in_on() {
        let mut vpn = interface(4, "wg0", &["10.8.0.1/24", "fd01::1/64", "fe80::4/64"]);
        vpn.is_virtual = true;
        let all = [
            interface(
                2,
                "enp1s0",
                &["192.168.1.10/24", "2001:db8:1::10/64", "fe80::2/64"],
            ),
            interface(3, "wlan0", &["172.20.0.3/16", "fd00:5::3/64"]),
            vpn,
        ];
        let local = [
            (2, "192.168.1.77"),
            (2, "2001:db8:1::77"),
            (2, "fe80::77"),
            (2, "169.254.3.4"),
            (3, "172.20.9.9"),
            (3, "fd00:5::9"),
        ];
        for (indev, src) in local {
            assert_eq!(from(&all, indev, src), Peer::Local, "{src} on {indev}");
        }
        let outside = [
            // The right address on the wrong interface.
            (3, "192.168.1.77"),
            (2, "172.20.9.9"),
            (2, "192.168.2.1"),
            (2, "2001:db8:2::77"),
            (2, "203.0.113.5"),
            (2, "0.0.0.0"),
            // Nothing behind a VPN is local, link-local included.
            (4, "10.8.0.2"),
            (4, "fd01::2"),
            (4, "fe80::77"),
            // An interface nobody knows.
            (0, "192.168.1.77"),
            (9, "fe80::77"),
        ];
        for (indev, src) in outside {
            assert_eq!(from(&all, indev, src), Peer::Outside, "{src} on {indev}");
        }
    }

    #[test]
    fn a_public_subnet_is_local_only_beside_a_private_one() {
        // A rented server: its neighbours are other people's.
        let server = [interface(
            2,
            "eth0",
            &["198.51.100.7/24", "2001:db8::7/64", "fe80::7/64"],
        )];
        assert_eq!(from(&server, 2, "198.51.100.8"), Peer::Outside);
        assert_eq!(from(&server, 2, "2001:db8::8"), Peer::Outside);
        // Never for IPv4, whatever else the interface has.
        let both = [interface(2, "eth0", &["198.51.100.7/24", "10.0.0.7/24"])];
        assert_eq!(from(&both, 2, "198.51.100.8"), Peer::Outside);
        assert_eq!(from(&both, 2, "10.0.0.8"), Peer::Local);
        let ula = [interface(2, "eth0", &["2001:db8::7/64", "fd00::7/64"])];
        assert_eq!(from(&ula, 2, "2001:db8::8"), Peer::Local);
        // Carrier-grade NAT is the provider's network.
        let cgnat = [interface(2, "eth0", &["100.64.0.7/10"])];
        assert_eq!(from(&cgnat, 2, "100.64.0.8"), Peer::Outside);
    }

    #[test]
    fn a_prefix_wider_than_a_private_range_makes_nobody_local() {
        for address in ["10.0.0.1/0", "10.0.0.1/7", "192.168.0.1/15", "fd00::1/6"] {
            let all = [interface(2, "eth0", &[address, "2001:db8::1/64"])];
            for src in [
                "10.0.0.2",
                "192.168.0.2",
                "8.8.8.8",
                "fd00::2",
                "2001:db8::2",
            ] {
                assert_eq!(from(&all, 2, src), Peer::Outside, "{src} with {address}");
            }
            assert_eq!(networks_of(&all), []);
        }
    }

    #[test]
    fn a_device_without_an_address_is_local_when_it_asks_for_one() {
        let ask = |addresses: &[&str], protocol, port| {
            let all = [interface(2, "ap0", addresses)];
            let nobody = Ipv4Addr::UNSPECIFIED.into();
            peer_on(&all, 2, nobody, protocol, port)
        };
        assert_eq!(ask(&["10.42.0.1/24"], Protocol::Udp, 67), Peer::Local);
        assert_eq!(ask(&["10.42.0.1/24"], Protocol::Udp, 68), Peer::Outside);
        assert_eq!(ask(&["10.42.0.1/24"], Protocol::Tcp, 67), Peer::Outside);
        assert_eq!(ask(&["198.51.100.7/24"], Protocol::Udp, 67), Peer::Outside);
        assert_eq!(ask(&["fd00::1/64"], Protocol::Udp, 67), Peer::Outside);
    }

    #[test]
    fn a_guest_is_told_by_the_name_of_its_bridge() {
        let guests = [
            "docker0",
            "virbr0",
            "virbr12",
            "lxcbr0",
            "lxdbr0",
            "incusbr0",
            "waydroid0",
            "podman0",
            "br-0123456789ab",
        ];
        for name in guests {
            let all = [interface(5, name, &["172.17.0.1/16"])];
            assert_eq!(from(&all, 5, "172.17.0.2"), Peer::Guest, "{name}");
            // Forwarded from elsewhere: no guest, and not local either.
            assert_eq!(from(&all, 5, "192.168.1.2"), Peer::Outside, "{name}");
        }
        for name in [
            "br0",
            "br-lan",
            "br-0123456789AB",
            "br-0123456789abc",
            "docker1",
            "lxcbr1",
            "enp1s0",
        ] {
            assert!(!is_guest_bridge(name), "{name}");
        }
    }

    #[test]
    fn the_networks_are_those_a_peer_is_local_in() {
        let mut vpn = interface(4, "tun0", &["10.8.0.1/24"]);
        vpn.is_virtual = true;
        let all = [
            interface(1, "lo", &["127.0.0.1/8", "::1/128"]),
            interface(
                2,
                "enp1s0",
                &["192.168.1.10/24", "2001:db8:1::10/64", "fe80::2/64"],
            ),
            interface(3, "wlan0", &["192.168.1.11/24", "169.254.7.7/16"]),
            vpn,
            interface(5, "docker0", &["172.17.0.1/16"]),
        ];
        let expected: Vec<IpNet> = ["172.17.0.0/16", "192.168.1.0/24", "2001:db8:1::/64"]
            .map(|n| n.parse().unwrap())
            .into();
        assert_eq!(networks_of(&all), expected);
    }

    #[test]
    fn a_tunnel_is_point_to_point_or_a_tap_without_a_bridge() {
        let sys = tempfile::tempdir().unwrap();
        let make = |name: &str, flags: &str, files: &[&str]| {
            let dir = sys.path().join(name);
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("flags"), format!("{flags}\n")).unwrap();
            for file in files {
                fs::write(dir.join(file), "").unwrap();
            }
            (is_virtual(&dir).unwrap(), is_tunnel(&dir).unwrap())
        };
        assert_eq!(make("enp1s0", "0x1003", &[]), (false, false));
        assert_eq!(make("wg0", "0x91", &[]), (true, true));
        assert_eq!(make("tun0", "0x1091", &["tun_flags"]), (true, true));
        assert_eq!(make("tap0", "0x1003", &["tun_flags"]), (true, true));
        let port = make("vnet0", "0x1103", &["tun_flags", "master"]);
        assert_eq!(port, (true, false));
        assert_eq!(make("eth1", "0x1103", &["master"]), (false, false));
        fs::write(sys.path().join("wg0/flags"), "?").unwrap();
        assert!(is_tunnel(&sys.path().join("wg0")).is_err());
        assert!(is_tunnel(&sys.path().join("gone")).is_err());
    }

    #[test]
    fn this_computer_has_a_loopback_that_is_neither_local_nor_a_tunnel() {
        let all = read_interfaces().unwrap();
        let lo = all.iter().find(|i| i.name == "lo").expect("lo");
        assert_eq!(lo.index, if_nametoindex("lo").unwrap());
        assert!(lo.addresses.contains(&"127.0.0.1/8".parse().unwrap()));
        let me = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert_eq!(peer(lo.index, me, Protocol::Tcp, 80), Peer::Outside);
        assert!(networks().iter().all(|net| !net.contains(&me)));
        assert_eq!(tunnel_of(me, me).unwrap(), None);
        // As the socket of a dual-stack server names its peer.
        let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped().into();
        assert_eq!(tunnel_of(mapped, mapped).unwrap(), None);
    }

    #[test]
    fn a_route_is_asked_from_an_address_of_this_computer() {
        let lo = if_nametoindex("lo").unwrap();
        let ip = |ip: &str| ip.parse::<IpAddr>().unwrap();
        assert_eq!(route(ip("127.0.0.1"), ip("127.0.0.2")).unwrap(), lo);
        if read_interfaces()
            .unwrap()
            .iter()
            .any(|i| i.addresses.contains(&"::1/128".parse().unwrap()))
        {
            assert_eq!(route(ip("::1"), ip("::1")).unwrap(), lo);
        }
        // TEST-NET-3: nobody has it.
        assert!(route(ip("203.0.113.1"), ip("127.0.0.1")).is_err());
        assert!(route(ip("127.0.0.1"), ip("::1")).is_err());
    }

    fn run_ip(args: &str) {
        let status = std::process::Command::new("ip")
            .args(args.split(' '))
            .status()
            .unwrap();
        assert!(status.success(), "ip {args}");
    }

    /// Changes the network, so only in a namespace of its own, with the
    /// /sys of that namespace. No root needed: `unshare -rnm sh -c 'mount -t
    /// sysfs sys /sys && <test binary> --ignored the_way_back_is_followed'`
    #[test]
    #[ignore = "needs a network namespace of its own"]
    fn the_way_back_is_followed_from_the_local_address() {
        for (name, address) in [("cfc0", "192.168.77.1/24"), ("cfc1", "10.9.0.1/24")] {
            run_ip(&format!("link add {name} type dummy"));
            run_ip(&format!("addr add {address} dev {name}"));
            run_ip(&format!("link set {name} up"));
        }
        run_ip("addr add 192.168.78.1/24 dev cfc0 label cfc0:1");
        run_ip("route add 172.30.0.0/24 dev cfc1");
        let index = |name: &str| if_nametoindex(name).unwrap();
        let ip = |ip: &str| ip.parse::<IpAddr>().unwrap();
        let back = |to| route(ip("192.168.77.1"), ip(to)).unwrap();
        assert_eq!(back("192.168.77.2"), index("cfc0"));
        assert_eq!(back("172.30.0.5"), index("cfc1"), "not by its own card");
        let unreachable = route(ip("192.168.77.1"), ip("203.0.113.9")).unwrap_err();
        assert_eq!(unreachable.raw_os_error(), Some(libc::ENETUNREACH));

        let all = read_interfaces().unwrap();
        let cfc0 = all.iter().find(|i| i.name == "cfc0").unwrap();
        let labelled = "192.168.78.1/24".parse().unwrap();
        assert!(cfc0.addresses.contains(&labelled));
        assert_eq!(cfc0.index, index("cfc0"));
        assert_eq!(from(&all, cfc0.index, "192.168.78.9"), Peer::Local);
        assert_eq!(from(&all, cfc0.index, "10.9.0.9"), Peer::Outside);
    }

    /// Loads the WireGuard, tun and bridge modules, so in a VM, as root:
    /// `unshare -nm sh -c 'mount -t sysfs sys /sys && <test binary>
    /// --ignored a_session_through_wireguard'`
    #[test]
    #[ignore = "needs root and kernel modules: run it in a VM"]
    fn a_session_through_wireguard_to_another_address_is_in_the_tunnel() {
        for (name, kind, address) in [
            ("cfcoffice", "dummy", "192.168.77.1/24"),
            ("cfcwg", "wireguard", "10.9.0.1/24"),
        ] {
            run_ip(&format!("link add {name} type {kind}"));
            run_ip(&format!("addr add {address} dev {name}"));
            run_ip(&format!("link set {name} up"));
        }
        run_ip("route add 172.30.0.0/24 dev cfcwg");
        let ip = |ip: &str| ip.parse::<IpAddr>().unwrap();
        let tunnel = |local, remote| tunnel_of(ip(local), ip(remote)).unwrap();
        let wg = Some("cfcwg".to_string());
        assert_eq!(tunnel("10.9.0.1", "10.9.0.2"), wg);
        assert_eq!(tunnel("192.168.77.1", "172.30.0.5"), wg);
        assert_eq!(tunnel("192.168.77.1", "192.168.77.2"), None);

        run_ip("tuntap add dev cfctap mode tap");
        let tap = Path::new(SYS_NET).join("cfctap");
        assert!(is_tunnel(&tap).unwrap());
        run_ip("link add virbr9 type bridge");
        run_ip("link set cfctap master virbr9");
        assert!(!is_tunnel(&tap).unwrap(), "the port of a virtual machine");
    }
}
