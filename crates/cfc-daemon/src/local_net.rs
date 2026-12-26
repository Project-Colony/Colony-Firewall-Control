//! What this computer's network interfaces say about a peer: whether it is
//! on a local network, a virtual machine or a container here, or reached
//! through a tunnel.
//!
//! The packet workers ask [`peer`] for rules about the local network and for
//! the label on a question. The writer of the inbound kernel rules asks
//! [`networks`]. What switching inbound filtering on would lose is worked out
//! from [`tunnels`] and, for each open session, [`tunnel_of`].

use crate::question::is_person;
use crate::sock_diag::{
    attribute, dump_messages, first_message, listeners, malformed, DiagSocket, LocalSocket,
};
use cfc_core::Protocol;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use nix::ifaddrs::InterfaceAddress;
use nix::net::if_::{if_indextoname, if_nametoindex};
use nix::sys::socket::SockaddrStorage;
use parking_lot::Mutex;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::warn;

/// The UDP ports of the VPNs that can carry traffic without an interface that
/// looks like a tunnel: IPsec in the kernel's policies, and OpenVPN on a tap
/// that is the port of a bridge.
const VPN_PORTS: [(u16, &str); 3] = [(500, IPSEC), (4500, IPSEC), (1194, "OpenVPN")];
const IPSEC: &str = "IPsec";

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

/// Where `remote` is, the other end of a connection open to `local`, an
/// address of this computer: what [`peer`] would say of its next one, if that
/// comes in on the interface with this address.
pub fn peer_of_connection(local: IpAddr, remote: IpAddr) -> Peer {
    let interfaces = interfaces();
    let holds_it = |i: &&Interface| i.addresses.iter().any(|net| net.addr() == local);
    let index = interfaces.iter().find(holds_it).map(|i| i.index);
    index.map_or(Peer::Outside, |index| {
        peer_on(&interfaces, index, remote, Protocol::Tcp, 0)
    })
}

/// Whether `ip` is an address of this computer.
pub fn is_own(ip: IpAddr) -> bool {
    holds(&interfaces(), ip)
}

fn holds(interfaces: &[Interface], ip: IpAddr) -> bool {
    let mut addresses = interfaces.iter().flat_map(|i| &i.addresses);
    addresses.any(|net| net.addr() == ip)
}

/// Whether `ip` can only be a machine nearby, whatever network it is on: a
/// private or link-local address, or one of the provider's own network
/// (100.64.0.0/10), which Tailscale uses too. The address on a packet can be
/// forged, so this is for display.
pub fn is_nearby(ip: IpAddr) -> bool {
    const SHARED: IpNet = v4([100, 64, 0, 0], 10);
    is_link_local(ip) || is_private(&ip.into()) || SHARED.contains(&ip)
}

/// Whether `ip` is the broadcast address of a network this computer is on.
pub fn is_broadcast(ip: IpAddr) -> bool {
    is_broadcast_on(&interfaces(), ip)
}

fn is_broadcast_on(interfaces: &[Interface], ip: IpAddr) -> bool {
    let mut addresses = interfaces.iter().flat_map(|i| &i.addresses);
    // A /31 and a /32 have none.
    addresses.any(|net| net.addr().is_ipv4() && net.prefix_len() < 31 && net.broadcast() == ip)
}

/// The ports the kernel picks for programs that do not ask for one. A UDP
/// socket on one of them is usually the near end of a call or of a web page.
/// Every port when that cannot be read.
pub fn temporary_ports() -> RangeInclusive<u16> {
    port_setting().unwrap_or(0..=u16::MAX)
}

/// `net.ipv4.ip_local_port_range`, if it can be read.
pub fn port_setting() -> Option<RangeInclusive<u16>> {
    port_range(&fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").ok()?)
}

fn port_range(text: &str) -> Option<RangeInclusive<u16>> {
    let mut ports = text.split_whitespace().map(str::parse);
    let range = ports.next()?.ok()?..=ports.next()?.ok()?;
    (!range.is_empty()).then_some(range)
}

/// The networks whose addresses [`peer`] calls local, link-local ones left
/// out: those exist on every interface, so a rule by network alone could not
/// tell them apart.
pub fn networks() -> Vec<IpNet> {
    networks_of(&interfaces())
}

/// Those of [`networks`] that a peer behind a VPN can have an address of, with
/// the answers to it leaving by the VPN: 10.0.0.0/8 on the card, and
/// 10.8.0.0/24 behind WireGuard. [`peer`] goes by the interface and is not
/// taken in. A rule by network alone is.
///
/// All of them when the routes cannot be read.
pub fn shared_networks() -> Vec<IpNet> {
    let interfaces = interfaces();
    if !interfaces.iter().any(Interface::is_far) {
        return Vec::new();
    }
    match routes() {
        Ok(routes) => shared_in(&interfaces, &routes),
        Err(e) => {
            warn!("cannot read the routes, so no network counts as local alone: {e}");
            networks_of(&interfaces)
        }
    }
}

fn shared_in(interfaces: &[Interface], routes: &[Route]) -> Vec<IpNet> {
    // One that has come since the list was read may be anything.
    let is_far = |index: &u32| {
        let mut all = interfaces.iter();
        all.find(|i| i.index == *index)
            .is_none_or(Interface::is_far)
    };
    let mut networks = networks_of(interfaces);
    networks.retain(|net| {
        let far = interfaces.iter().filter(|i| i.is_far());
        let mut addresses = far.flat_map(|i| &i.addresses);
        // In the main table the smaller network wins. Another table, such as
        // that of Tailscale, can come first with a larger one. Not with a
        // default route: the card would be of no use.
        let leads_away = |route: &Route| {
            let wins = !route.is_main && route.to.prefix_len() > 0 && route.to.contains(net);
            (net.contains(&route.to) || wins) && route.by.iter().any(is_far)
        };
        addresses.any(|address| net.contains(&address.trunc())) || routes.iter().any(leads_away)
    });
    networks
}

/// Whether no other computer can be local, as on a rented server: its cards
/// have public addresses, or private ones in a network that ends with this
/// computer (a /32), as at Google Cloud. [`peer`] then calls nobody local but
/// its guests and link-local addresses. False without any address: a laptop
/// that is offline at the moment.
pub fn has_nobody_near() -> bool {
    is_nobody_near(&interfaces())
}

fn is_nobody_near(interfaces: &[Interface]) -> bool {
    let cards = interfaces
        .iter()
        .filter(|i| !i.is_virtual && !is_guest_bridge(&i.name));
    let mut addresses = cards
        .flat_map(|i| &i.addresses)
        .filter(|net| !is_link_local(net.addr()))
        .peekable();
    let has_others = |net: &IpNet| net.prefix_len() < net.max_prefix_len();
    addresses.peek().is_some() && !addresses.any(|net| is_private(net) && has_others(net))
}

/// Every tunnel of this computer, whether or not a session is open through
/// it: the interfaces [`tunnel_of`] would name, and "IPsec" or "OpenVPN" for
/// a service that listens on their ports. A server whose only way in is a
/// VPN has nobody connected at the moment somebody looks.
///
/// Each comes with the networks behind it, none for a service: nobody knows.
///
/// An error is not "no tunnel".
pub fn tunnels() -> io::Result<Vec<(String, Vec<IpNet>)>> {
    let mut interfaces = Vec::new();
    for interface in read_interfaces()? {
        match interface.is_tunnel() {
            Ok(true) => interfaces.push(interface),
            Ok(false) => {}
            // Containers come and go: removed since it was listed.
            Err(_) if !interface.dir().exists() => {}
            Err(e) => return Err(e),
        }
    }
    let routes = if interfaces.is_empty() {
        Ok(Vec::new())
    } else {
        routes()
    };
    let routes = routes.unwrap_or_else(|e| {
        warn!("cannot read the routes, so only the addresses of a VPN count as behind it: {e}");
        Vec::new()
    });
    let of_interface = |i: Interface| {
        let networks = i.networks_behind(&routes);
        (i.name, networks)
    };
    let mut found: Vec<_> = interfaces.into_iter().map(of_interface).collect();
    let services = vpn_services(&listeners()?);
    found.extend(services.into_iter().map(|name| (name, Vec::new())));
    Ok(found)
}

/// The tunnel that carries the session between `local`, an address of this
/// computer, and `remote`: a WireGuard, OpenVPN, IPsec or other tunnel
/// interface that holds the local address or that the answers leave by. The
/// local address alone misses a session to the office address of a server
/// that is reached through its WireGuard.
///
/// An error when that cannot be established, such as `ENETUNREACH` for a
/// session whose route is gone.
pub fn tunnel_of(local: IpAddr, remote: IpAddr) -> io::Result<Option<String>> {
    let (local, remote) = (local.to_canonical(), remote.to_canonical());
    let interfaces = read_interfaces()?;
    for interface in &interfaces {
        let holds_it = interface.addresses.iter().any(|a| a.addr() == local);
        if holds_it && interface.is_tunnel()? {
            return Ok(Some(interface.name.clone()));
        }
    }
    // A link-local peer is on the interface that holds the local address,
    // and has no route without naming one.
    if is_link_local(remote) {
        return Ok(None);
    }
    let index = route(local, remote)?;
    let name = if_indextoname(index)?.to_string_lossy().into_owned();
    let is_tunnel = is_tunnel(&Path::new(SYS_NET).join(&name), || has_default_route(index))?;
    Ok(is_tunnel.then_some(name))
}

/// The UDP port of the interface `name`, when the kernel's WireGuard made it.
/// `Some(None)` when the kernel does not tell: that takes `CAP_NET_ADMIN`.
pub fn wireguard_port(name: &str) -> Option<Option<u16>> {
    let uevent = fs::read_to_string(Path::new(SYS_NET).join(name).join("uevent")).ok()?;
    let is_one = uevent.lines().any(|line| line == "DEVTYPE=wireguard");
    is_one.then(|| {
        ask_wireguard(name).unwrap_or_else(|e| {
            warn!("the port of {name} is not known, so every UDP port of the kernel counts: {e}");
            None
        })
    })
}

/// The UDP ports that carry a VPN that [`tunnels`] names after its service and
/// not after an interface. None for IPsec: unless one end is behind NAT, it
/// sends ESP, which has no port, and the ports it is known by only carry the
/// keys.
pub fn vpn_ports(name: &str) -> impl Iterator<Item = u16> + '_ {
    let named = VPN_PORTS.iter();
    let named = named.filter(move |(_, vpn)| *vpn == name && *vpn != IPSEC);
    named.map(|(port, _)| *port)
}

/// The VPNs among `sockets`, each once. Only a service counts: any user can
/// open port 4500.
fn vpn_services(sockets: &[LocalSocket]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for (port, name) in VPN_PORTS {
        let listens = sockets.iter().any(|s| {
            s.protocol == Protocol::Udp
                && s.is_open()
                && !is_person(s.info.uid)
                && s.local.1 == port
                && !s.local.0.to_canonical().is_loopback()
        });
        if listens && !found.iter().any(|f| f == name) {
            found.push(name.into());
        }
    }
    found
}

/// One interface and what counts as local on it.
#[derive(Debug, Clone)]
struct Interface {
    index: u32,
    name: String,
    /// Its addresses, each with its prefix length.
    addresses: Vec<IpNet>,
    /// Anything but a card, or what stands for one: nothing behind it is
    /// local.
    is_virtual: bool,
}

impl Interface {
    fn dir(&self) -> PathBuf {
        Path::new(SYS_NET).join(&self.name)
    }

    fn is_tunnel(&self) -> io::Result<bool> {
        is_tunnel(&self.dir(), || has_default_route(self.index))
    }

    /// Whether other computers are behind it, and none of them is local.
    fn is_far(&self) -> bool {
        self.is_virtual && self.name != "lo"
    }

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

    /// The networks behind it when it is a VPN: those it has an address of, and
    /// those that one of `routes` leads into it for.
    fn networks_behind(&self, routes: &[Route]) -> Vec<IpNet> {
        let into_it = routes.iter().filter(|route| route.by.contains(&self.index));
        let addresses = self.addresses.iter().map(IpNet::trunc);
        let mut networks: Vec<IpNet> = addresses.chain(into_it.map(|route| route.to)).collect();
        networks.retain(|net| !is_link_local(net.addr()));
        networks.sort_unstable();
        networks.dedup();
        networks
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

/// Whether the interface `dir` describes is a tunnel: point-to-point, a tap,
/// or without a link layer.
///
/// The tap of a virtual machine is the port of a bridge and does not count.
/// `master` alone would not tell: a WireGuard interface has one in a VRF.
/// Nor does the provider's own link count, PPPoE or mobile broadband, when a
/// default route leaves by it. Only those two kinds: a WireGuard interface
/// can carry the default route too, and stays a tunnel.
fn is_tunnel(dir: &Path, has_default_route: impl FnOnce() -> io::Result<bool>) -> io::Result<bool> {
    let looks_like_one = is_point_to_point(dir)? || link_type(dir)? == libc::ARPHRD_NONE;
    if !looks_like_one || dir.join("brport").try_exists()? {
        return Ok(false);
    }
    let kind = fs::read_to_string(dir.join("uevent"))?;
    let is_provider = kind
        .lines()
        .any(|line| matches!(line, "DEVTYPE=ppp" | "DEVTYPE=wwan"));
    Ok(!(is_provider && has_default_route()?))
}

/// Whether the peers behind the interface `dir` describes are out of reach of
/// "local network". Only an Ethernet link says otherwise, which Wi-Fi,
/// bridges and virtual Ethernet pairs are to the kernel. A list of tunnel
/// types would miss some: IPsec interfaces, and GRE or VTI without a fixed
/// remote address, are not even point-to-point.
fn is_virtual(dir: &Path) -> io::Result<bool> {
    Ok(is_point_to_point(dir)? || link_type(dir)? != libc::ARPHRD_ETHER)
}

/// Whether the interface `dir` describes is point-to-point (WireGuard, tun,
/// ppp) or a tap, which only its `tun_flags` tells from a network card.
fn is_point_to_point(dir: &Path) -> io::Result<bool> {
    let flags = fs::read_to_string(dir.join("flags"))?;
    let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(flags & libc::IFF_POINTOPOINT as u32 != 0 || dir.join("tun_flags").try_exists()?)
}

/// The `ARPHRD_*` number of the interface `dir` describes.
fn link_type(dir: &Path) -> io::Result<u16> {
    fs::read_to_string(dir.join("type"))?
        .trim()
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// The length of struct nlmsghdr and of struct rtmsg.
const NLMSG_HDR_LEN: usize = 16;
const RTMSG_LEN: usize = 12;

/// One route, to more than one address or to one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Route {
    to: IpNet,
    /// In the main table. A VPN client sets one up in another.
    is_main: bool,
    /// The interfaces it leaves by, one for each of its lines.
    by: Vec<u32>,
}

/// The routes of every table that lead to other computers.
fn routes() -> io::Result<Vec<Route>> {
    let seq = 1u32;
    // The family stays 0: both.
    let mut req = [0u8; NLMSG_HDR_LEN + RTMSG_LEN];
    let len = req.len() as u32;
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    req[0..4].copy_from_slice(&len.to_ne_bytes());
    req[4..6].copy_from_slice(&libc::RTM_GETROUTE.to_ne_bytes());
    req[6..8].copy_from_slice(&flags.to_ne_bytes());
    req[8..12].copy_from_slice(&seq.to_ne_bytes());
    let mut found = Vec::new();
    dump_messages(libc::NETLINK_ROUTE, &req, seq, &mut |message| {
        let route = first_message(message, libc::RTM_NEWROUTE)?;
        found.extend(read_route(route).ok_or_else(malformed)?);
        Ok(())
    })?;
    Ok(found)
}

/// Whether a default route of the main table leaves by the interface `index`.
/// Other tables do not count: a VPN client sets one up there.
fn has_default_route(index: u32) -> io::Result<bool> {
    let is_one = |r: &Route| r.is_main && r.to.prefix_len() == 0 && r.by.contains(&index);
    Ok(routes()?.iter().any(is_one))
}

/// `route`, a struct rtmsg and its attributes. `Some(None)` for one that leads
/// to no other computer, and `None` when it is cut short.
fn read_route(route: &[u8]) -> Option<Option<Route>> {
    let attrs = route.get(RTMSG_LEN..)?;
    let (family, prefix, table, kind) = (route[0], route[1], route[4], route[7]);
    let to = attribute(attrs, libc::RTA_DST).unwrap_or(&[0; 16]);
    let to: IpAddr = match i32::from(family) {
        libc::AF_INET => <[u8; 4]>::try_from(to.get(..4)?).ok()?.into(),
        libc::AF_INET6 => <[u8; 16]>::try_from(to.get(..16)?).ok()?.into(),
        // Multicast routing has families of its own.
        _ => return Some(None),
    };
    if kind != libc::RTN_UNICAST {
        return Some(None);
    }
    let number = |bytes: &[u8]| bytes.try_into().ok().map(u32::from_ne_bytes);
    let mut by = Vec::new();
    by.extend(attribute(attrs, libc::RTA_OIF).and_then(number));
    // One struct rtnexthop for each of several lines: length, flags, hops
    // and the interface at 4.
    let mut hops = attribute(attrs, libc::RTA_MULTIPATH).unwrap_or_default();
    while !hops.is_empty() {
        let len = u16::from_ne_bytes(hops.get(..2)?.try_into().ok()?) as usize;
        by.extend(number(hops.get(4..8)?));
        hops = hops.get((len.max(8) + 3) & !3..).unwrap_or_default();
    }
    Some(Some(Route {
        to: IpNet::new(to, prefix).ok()?,
        // Numbers above 255 have an attribute of their own, and 252 here.
        is_main: table == libc::RT_TABLE_MAIN,
        by,
    }))
}

/// The interface a packet from `from`, an address of this computer, to `to`
/// leaves by. Follows policy routing, as the answers of a session do.
fn route(from: IpAddr, to: IpAddr) -> io::Result<u32> {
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

/// The length of struct genlmsghdr: a command, a version and 2 bytes more.
const GENL_HDR_LEN: usize = 4;

/// linux/genetlink.h: the family that names the others.
const GENL_ID_CTRL: u16 = 16;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

/// linux/wireguard.h.
const WG_CMD_GET_DEVICE: u8 = 0;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;

/// What `wg show <name> listen-port` prints. `None` while there is none.
///
/// The answer holds the private key of the interface too. It is not kept.
fn ask_wireguard(name: &str) -> io::Result<Option<u16>> {
    let family = genl_family("wireguard")?;
    let mut port = None;
    genl_dump(
        family,
        WG_CMD_GET_DEVICE,
        &text_attribute(WGDEVICE_A_IFNAME, name),
        |attrs| {
            // Many peers take several messages, and the first one has it.
            port = port.or(attribute(attrs, WGDEVICE_A_LISTEN_PORT).and_then(number));
        },
    )?;
    Ok(port.filter(|port| *port != 0))
}

/// The number the kernel has given to the family `name` of generic netlink.
fn genl_family(name: &str) -> io::Result<u16> {
    let mut found = None;
    genl_dump(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, &[], |attrs| {
        let called = attribute(attrs, CTRL_ATTR_FAMILY_NAME);
        if called.and_then(|called| called.strip_suffix(&[0])) == Some(name.as_bytes()) {
            found = attribute(attrs, CTRL_ATTR_FAMILY_ID).and_then(number);
        }
    })?;
    found.ok_or_else(|| io::ErrorKind::NotFound.into())
}

/// Sends `command` to `family` as a dump, and gives the attributes of every
/// message of the answer to `each`.
fn genl_dump(
    family: u16,
    command: u8,
    attrs: &[u8],
    mut each: impl FnMut(&[u8]),
) -> io::Result<()> {
    let seq = 1u32;
    let len = (NLMSG_HDR_LEN + GENL_HDR_LEN + attrs.len()) as u32;
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    let mut req = len.to_ne_bytes().to_vec();
    req.extend(family.to_ne_bytes());
    req.extend(flags.to_ne_bytes());
    req.extend(seq.to_ne_bytes());
    // The port of the sender, which the kernel fills in, then the command. The
    // version is 1 for both families.
    req.extend([0, 0, 0, 0, command, 1, 0, 0]);
    req.extend(attrs);
    dump_messages(libc::NETLINK_GENERIC, &req, seq, &mut |message| {
        let answer = first_message(message, family)?;
        each(answer.get(GENL_HDR_LEN..).ok_or_else(malformed)?);
        Ok(())
    })
}

/// An attribute with a text that ends in a 0, filled up to 4 bytes.
fn text_attribute(kind: u16, text: &str) -> Vec<u8> {
    let len = 4 + text.len() + 1;
    let mut attribute = (len as u16).to_ne_bytes().to_vec();
    attribute.extend(kind.to_ne_bytes());
    attribute.extend(text.as_bytes());
    attribute.resize((len + 3) & !3, 0);
    attribute
}

fn number(value: &[u8]) -> Option<u16> {
    value.try_into().ok().map(u16::from_ne_bytes)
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

    /// SSH "for the local network" was called open on a server that has none.
    #[test]
    fn a_rented_server_has_nobody_near() {
        let public = || {
            interface(
                2,
                "eth0",
                &["203.0.113.10/24", "2001:db8:5::10/64", "fe80::1/64"],
            )
        };
        let docker = || interface(5, "docker0", &["172.17.0.1/16"]);
        let vpn = || Interface {
            is_virtual: true,
            ..interface(6, "wg0", &["10.8.0.1/24"])
        };
        assert!(is_nobody_near(&[public(), docker(), vpn()]));
        let private = interface(3, "eth1", &["10.0.0.5/16"]);
        assert!(!is_nobody_near(&[public(), private]));
        // A private address with no other computer in its network.
        let google = interface(2, "ens4", &["10.128.0.2/32", "fd20::2/128"]);
        assert!(is_nobody_near(&[google]));
        let hetzner = interface(3, "enp7s0", &["10.0.0.2/32"]);
        assert!(is_nobody_near(&[public(), hetzner]));
        // Not connected, which will change.
        let unplugged = interface(2, "wlan0", &["fe80::1/64"]);
        assert!(!is_nobody_near(&[unplugged, docker(), vpn()]));
        assert!(!is_nobody_near(&[]));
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

    /// The link of a provider, PPPoE for example, is a tunnel to the kernel. Its
    /// default route once put the whole internet behind the WireGuard beside it.
    #[test]
    fn the_networks_behind_a_vpn_are_those_of_its_own_addresses_and_routes() {
        let wg0 = interface(4, "wg0", &["10.8.0.1/24", "fd01::1/64", "fe80::4/64"]);
        let wg1 = interface(5, "wg1", &["10.9.0.1/24"]);
        let to = |net: &str, by: &[u32]| Route {
            to: net.parse().unwrap(),
            is_main: true,
            by: by.into(),
        };
        let routes = [
            to("10.8.0.0/24", &[4]),
            to("172.30.0.0/16", &[2, 4]),
            to("172.31.0.0/16", &[5]),
            // By ppp0.
            to("0.0.0.0/0", &[3]),
            to("fe80::/64", &[4]),
        ];
        let behind = |vpn: &Interface| -> Vec<String> {
            let networks = vpn.networks_behind(&routes).into_iter();
            networks.map(|net| net.to_string()).collect()
        };
        assert_eq!(behind(&wg0), ["10.8.0.0/24", "172.30.0.0/16", "fd01::/64"]);
        assert_eq!(behind(&wg1), ["10.9.0.0/24", "172.31.0.0/16"]);
    }

    #[test]
    fn own_and_broadcast_addresses_are_those_of_the_interfaces() {
        let all = [
            interface(2, "enp1s0", &["192.168.1.10/24", "2001:db8::10/64"]),
            interface(3, "eth1", &["10.0.0.1/31", "10.9.0.1/32"]),
        ];
        let own = |ip: &str| holds(&all, ip.parse().unwrap());
        assert!(own("192.168.1.10") && own("2001:db8::10") && own("10.9.0.1"));
        assert!(!own("192.168.1.11") && !own("192.168.1.255"));
        let broadcast = |ip: &str| is_broadcast_on(&all, ip.parse().unwrap());
        assert!(broadcast("192.168.1.255"));
        for ip in [
            "192.168.1.10",
            "192.168.2.255",
            "10.0.0.1",
            "10.9.0.1",
            "255.255.255.255",
            "2001:db8::ffff:ffff:ffff:ffff",
        ] {
            assert!(!broadcast(ip), "{ip}");
        }
    }

    #[test]
    fn the_ports_the_kernel_picks_are_read_from_its_setting() {
        assert_eq!(port_range("32768\t60999\n"), Some(32768..=60999));
        for bad in ["", "32768", "32768 x", "1 70000", "60999 32768"] {
            assert_eq!(port_range(bad), None, "{bad:?}");
        }
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let picked = socket.local_addr().unwrap().port();
        assert!(temporary_ports().contains(&picked));
    }

    /// An interface as /sys describes it: whether its peers are never local,
    /// and whether it is a tunnel without and with a default route.
    fn kinds(flags: &str, link: &str, devtype: &str, files: &[&str]) -> (bool, [bool; 2]) {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        fs::write(dir.join("flags"), format!("{flags}\n")).unwrap();
        fs::write(dir.join("type"), format!("{link}\n")).unwrap();
        let uevent = match devtype {
            "" => "INTERFACE=x0\nIFINDEX=7\n".to_string(),
            kind => format!("DEVTYPE={kind}\nINTERFACE=x0\nIFINDEX=7\n"),
        };
        fs::write(dir.join("uevent"), uevent).unwrap();
        for file in files {
            fs::write(dir.join(file), "").unwrap();
        }
        let tunnel = [false, true].map(|default| is_tunnel(dir, || Ok(default)).unwrap());
        (is_virtual(dir).unwrap(), tunnel)
    }

    /// The flags and types are those a kernel 7.3 gave.
    #[test]
    fn a_tunnel_is_told_from_a_card_and_from_the_providers_link() {
        const TUNNEL: (bool, [bool; 2]) = (true, [true, true]);
        const CARD: (bool, [bool; 2]) = (false, [false, false]);
        assert_eq!(kinds("0x1003", "1", "", &[]), CARD);
        assert_eq!(kinds("0x1003", "1", "wlan", &[]), CARD);
        assert_eq!(kinds("0x1103", "1", "", &["master", "brport"]), CARD);

        assert_eq!(kinds("0x91", "65534", "wireguard", &[]), TUNNEL);
        assert_eq!(kinds("0x1091", "65534", "", &["tun_flags"]), TUNNEL);
        assert_eq!(kinds("0x1003", "1", "", &["tun_flags"]), TUNNEL);
        // In a VRF, WireGuard has a master and is no port of a bridge.
        let in_vrf = kinds("0x91", "65534", "wireguard", &["master"]);
        assert_eq!(in_vrf, TUNNEL);
        // IPsec: neither point-to-point nor a tap.
        assert_eq!(kinds("0x81", "65534", "", &[]), TUNNEL);
        // The tap of a virtual machine.
        let port = kinds("0x1103", "1", "", &["tun_flags", "master", "brport"]);
        assert_eq!(port, (true, [false, false]));

        // PPPoE and mobile broadband, unless they are a VPN of their own.
        let provider = (true, [true, false]);
        assert_eq!(kinds("0x10d1", "512", "ppp", &[]), provider);
        assert_eq!(kinds("0x10d1", "65534", "wwan", &[]), provider);

        // GRE without a fixed remote address, and the loopback.
        assert_eq!(kinds("0x81", "778", "gre", &[]), (true, [false, false]));
        assert_eq!(kinds("0x9", "772", "", &[]), (true, [false, false]));
    }

    #[test]
    fn an_interface_that_cannot_be_read_is_not_taken_for_a_card() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let both = || {
            (
                is_virtual(dir).is_err(),
                is_tunnel(dir, || Ok(false)).is_err(),
            )
        };
        assert_eq!(both(), (true, true), "no such interface");
        fs::write(dir.join("flags"), "0x1003").unwrap();
        assert_eq!(both(), (true, true), "no type");
        fs::write(dir.join("type"), "one").unwrap();
        assert_eq!(both(), (true, true));
        fs::write(dir.join("type"), "1").unwrap();
        fs::write(dir.join("flags"), "?").unwrap();
        assert_eq!(both(), (true, true));

        fs::write(dir.join("flags"), "0x10d1").unwrap();
        fs::write(dir.join("uevent"), "DEVTYPE=ppp\n").unwrap();
        let unknown = is_tunnel(dir, || Err(io::ErrorKind::TimedOut.into()));
        assert!(unknown.is_err(), "the routes could not be read");
    }

    #[test]
    fn a_vpn_without_an_interface_is_known_by_the_port_it_listens_on() {
        let socket = |uid, local: &str, state| {
            let local: std::net::SocketAddr = local.parse().unwrap();
            LocalSocket {
                protocol: Protocol::Udp,
                local: (local.ip(), local.port()),
                remote: (Ipv4Addr::UNSPECIFIED.into(), 0),
                v6only: false,
                info: crate::sock_diag::SockInfo {
                    inode: 1,
                    cookie: Some(1),
                    uid,
                    state,
                    device: 0,
                    cgroup: None,
                },
            }
        };
        const OPEN: u8 = 7;
        let ike = [
            socket(0, "0.0.0.0:500", OPEN),
            socket(0, "0.0.0.0:4500", OPEN),
            socket(0, "[::]:4500", OPEN),
        ];
        assert_eq!(vpn_services(&ike), ["IPsec"]);
        // The second is of a unit with DynamicUser=true.
        for uid in [976, 61184] {
            let openvpn = socket(uid, "192.0.2.1:1194", OPEN);
            assert_eq!(vpn_services(&[openvpn, ike[1]]), ["IPsec", "OpenVPN"]);
        }
        let mut tcp = ike[0];
        tcp.protocol = Protocol::Tcp;
        let others = [
            tcp,
            socket(1000, "0.0.0.0:4500", OPEN),
            socket(0, "127.0.0.1:500", OPEN),
            socket(0, "[::1]:500", OPEN),
            socket(0, "[::ffff:127.0.0.1]:500", OPEN),
            socket(0, "0.0.0.0:51820", OPEN),
            // A client, connected to its server.
            socket(0, "192.0.2.1:4500", 1),
        ];
        assert_eq!(vpn_services(&others), Vec::<String>::new());
    }

    #[test]
    fn a_default_route_of_the_main_table_is_found_on_each_of_its_lines() {
        let attr = |kind: u16, value: &[u8]| {
            let mut attr = (4 + value.len() as u16).to_ne_bytes().to_vec();
            attr.extend(kind.to_ne_bytes());
            attr.extend(value);
            attr
        };
        let route = |dst_len: u8, table: u8, kind: u8, attrs: &[u8]| {
            let head = [2, dst_len, 0, 0, table, 3, 0, kind, 0, 0, 0, 0];
            [&head[..], attrs].concat()
        };
        let by_7 = attr(libc::RTA_OIF, &7u32.to_ne_bytes());
        let main = libc::RT_TABLE_MAIN;
        let leaves = |route: &[u8]| {
            let route = read_route(route)?;
            Some(route.is_some_and(|r| r.is_main && r.to.prefix_len() == 0 && r.by.contains(&7)))
        };
        assert_eq!(leaves(&route(0, main, 1, &by_7)), Some(true));
        assert_eq!(leaves(&route(1, main, 1, &by_7)), Some(false), "0.0.0.0/1");
        assert_eq!(leaves(&route(0, 200, 1, &by_7)), Some(false));
        let unreachable = route(0, main, libc::RTN_UNREACHABLE, &by_7);
        assert_eq!(leaves(&unreachable), Some(false));
        assert_eq!(leaves(&route(0, main, 1, &[])), Some(false));
        let by_8 = attr(libc::RTA_OIF, &8u32.to_ne_bytes());
        assert_eq!(leaves(&route(0, main, 1, &by_8)), Some(false));

        // Two lines, each with its gateway.
        let hop = |index: u32| {
            let gateway = attr(libc::RTA_GATEWAY, &[192, 0, 2, 1]);
            let mut hop = (8 + gateway.len() as u16).to_ne_bytes().to_vec();
            hop.extend([0, 0]);
            hop.extend(index.to_ne_bytes());
            hop.extend(gateway);
            hop
        };
        let lines = |a, b| {
            route(
                0,
                main,
                1,
                &attr(libc::RTA_MULTIPATH, &[hop(a), hop(b)].concat()),
            )
        };
        assert_eq!(leaves(&lines(3, 7)), Some(true));
        assert_eq!(leaves(&lines(7, 3)), Some(true));
        assert_eq!(leaves(&lines(3, 4)), Some(false));
        let cut = attr(libc::RTA_MULTIPATH, &hop(3)[..6]);
        assert_eq!(leaves(&route(0, main, 1, &cut)), None);
        assert_eq!(leaves(&[0; 5]), None);

        // To a network, in the table of a VPN.
        let to = attr(libc::RTA_DST, &[10, 8, 0, 0]);
        let found = read_route(&route(24, 252, 1, &[to.clone(), by_7.clone()].concat()));
        let expected = Route {
            to: "10.8.0.0/24".parse().unwrap(),
            is_main: false,
            by: vec![7],
        };
        assert_eq!(found, Some(Some(expected)));
        assert_eq!(read_route(&route(33, main, 1, &to)), None);
        let mut multicast = route(24, main, 1, &by_7);
        multicast[0] = 128;
        assert_eq!(read_route(&multicast), Some(None));
    }

    /// SSH was limited to the local network, and a peer of the VPN got in once
    /// the daemon was down: the kernel's rules only see the address.
    #[test]
    fn a_network_that_a_vpn_has_a_part_of_is_not_local_alone() {
        let card = |address: &str| interface(2, "wlan0", &[address, "fd00:1::4/64"]);
        let far = |address: &[&str]| Interface {
            is_virtual: true,
            ..interface(4, "wg0", address)
        };
        let lo = Interface {
            is_virtual: true,
            ..interface(1, "lo", &["127.0.0.1/8", "10.255.0.1/32"])
        };
        let to = |net: &str, is_main, by: u32| Route {
            to: net.parse().unwrap(),
            is_main,
            by: vec![by],
        };
        let shared = |card_address: &str, vpn: &[&str], routes: &[Route]| -> Vec<String> {
            let all = [lo.clone(), card(card_address), far(vpn)];
            let shared = shared_in(&all, routes).into_iter();
            shared.map(|net| net.to_string()).collect()
        };
        let none: [&str; 0] = [];
        for (address, vpn, net) in [
            ("10.7.3.4/8", "10.8.0.1/24", "10.0.0.0/8"),
            ("172.16.9.9/12", "172.27.224.1/20", "172.16.0.0/12"),
            ("192.168.1.10/16", "192.168.50.1/24", "192.168.0.0/16"),
            ("192.168.1.10/24", "192.168.1.200/32", "192.168.1.0/24"),
        ] {
            assert_eq!(shared(address, &[vpn], &[]), [net]);
        }
        let home = "192.168.1.10/24";
        assert_eq!(shared(home, &["10.8.0.1/24"], &[]), none);
        assert_eq!(shared("10.7.3.4/24", &["10.0.0.1/8"], &[]), none, "wider");
        // The addresses of the loopback are nobody else's.
        assert_eq!(shared("10.7.3.4/8", &["192.168.50.1/24"], &[]), none);
        for (route, expected) in [
            // What the peer may send from, beside the address of the VPN.
            (to("192.168.1.128/25", true, 4), &["192.168.1.0/24"][..]),
            (to("192.168.1.0/24", true, 4), &["192.168.1.0/24"]),
            (to("192.168.0.0/16", true, 4), &[]),
            (to("192.168.0.0/16", false, 4), &["192.168.1.0/24"]),
            (to("0.0.0.0/0", false, 4), &[]),
            (to("192.168.1.0/24", true, 2), &[]),
            (to("192.168.1.0/24", true, 9), &["192.168.1.0/24"]),
            (to("fd00:1::/65", true, 4), &["fd00:1::/64"]),
        ] {
            let found = shared(home, &["10.8.0.1/24"], std::slice::from_ref(&route));
            assert_eq!(found, expected, "{route:?}");
        }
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
        // Nothing leaves this computer by it.
        assert!(!has_default_route(lo.index).unwrap());
        let networks = networks();
        assert!(shared_networks().iter().all(|net| networks.contains(net)));
        match tunnels() {
            Ok(tunnels) => assert!(tunnels.iter().all(|(name, _)| name != "lo")),
            Err(e) => eprintln!("skipped: sock_diag unavailable here ({e})"),
        }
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

    /// The kernel names its families to anybody, and what it takes as an answer
    /// about one of them shows that the request is well formed. WireGuard has
    /// its own test, in a VM.
    #[test]
    fn generic_netlink_is_asked_for_a_family_and_by_a_name() {
        assert_eq!(genl_family("nlctrl").unwrap(), GENL_ID_CTRL);
        let none = genl_family("nlctr").unwrap_err();
        assert_eq!(none.kind(), io::ErrorKind::NotFound);

        const CTRL_CMD_GETPOLICY: u8 = 10;
        let policy_of = |name: &str| {
            let mut ids = Vec::new();
            let name = text_attribute(CTRL_ATTR_FAMILY_NAME, name);
            let done = genl_dump(GENL_ID_CTRL, CTRL_CMD_GETPOLICY, &name, |attrs| {
                ids.extend(attribute(attrs, CTRL_ATTR_FAMILY_ID).and_then(number));
            });
            done.map(|()| ids)
        };
        let ids = policy_of("nlctrl").unwrap();
        assert!(!ids.is_empty() && ids.iter().all(|id| *id == GENL_ID_CTRL));
        let unknown = policy_of("nlctr").unwrap_err();
        assert_eq!(unknown.raw_os_error(), Some(libc::ENOENT));
        assert_eq!(wireguard_port("lo"), None);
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
        run_ip("route add 172.31.0.0/24 dev cfc1 table 5000");
        let known = routes().unwrap();
        for (net, is_main) in [("172.30.0.0/24", true), ("172.31.0.0/24", false)] {
            let route = Route {
                to: net.parse().unwrap(),
                is_main,
                by: vec![if_nametoindex("cfc1").unwrap()],
            };
            assert!(known.contains(&route), "{route:?}");
        }
        let index = |name: &str| if_nametoindex(name).unwrap();
        assert!(!has_default_route(index("cfc0")).unwrap());
        run_ip("route add default via 192.168.77.2 dev cfc0 table 200");
        assert!(!has_default_route(index("cfc0")).unwrap(), "another table");
        run_ip("route add default nexthop via 192.168.77.2 nexthop via 10.9.0.2");
        assert!(has_default_route(index("cfc0")).unwrap());
        assert!(has_default_route(index("cfc1")).unwrap());
        run_ip("route del default");
        run_ip("-6 route add default dev cfc1");
        assert!(has_default_route(index("cfc1")).unwrap());
        assert!(tunnels().unwrap().is_empty());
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

    /// Loads the WireGuard, tun, bridge, VRF and xfrm modules, so in a VM, as
    /// root: `unshare -nm sh -c 'mount -t sysfs sys /sys && <test binary>
    /// --ignored a_session_through_wireguard'`
    #[test]
    #[ignore = "needs root and kernel modules: run it in a VM"]
    fn a_session_through_wireguard_to_another_address_is_in_the_tunnel() {
        let networks_behind = |name: &str| {
            let mut found = tunnels().unwrap().into_iter();
            found.find(|(found, _)| found == name).map(|(_, nets)| nets)
        };
        let has = |name: &str| networks_behind(name).is_some();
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

        // The kernel has picked a port, and its own socket is there.
        let port = wireguard_port("cfcwg").unwrap().unwrap();
        let sockets = listeners().unwrap();
        let mut sockets = sockets.iter().filter(|s| s.protocol == Protocol::Udp);
        assert!(sockets.any(|s| s.local.1 == port));
        assert_eq!(wireguard_port("cfcoffice"), None);

        assert!(has("cfcwg") && !has("cfcoffice"));
        let behind = ["10.9.0.0/24", "172.30.0.0/24"].map(|net| net.parse().unwrap());
        assert_eq!(networks_behind("cfcwg").unwrap(), behind);
        run_ip("link add cfcvrf type vrf table 77");
        run_ip("link set cfcwg master cfcvrf");
        assert!(has("cfcwg"), "in a VRF");

        run_ip("tuntap add dev cfctap mode tap");
        assert!(has("cfctap"));
        run_ip("link add virbr9 type bridge");
        run_ip("link set cfctap master virbr9");
        assert!(!has("cfctap"), "the port of a virtual machine");

        run_ip("link add cfcxfrm type xfrm dev cfcoffice if_id 9");
        run_ip("addr add 10.10.0.1/24 dev cfcxfrm");
        run_ip("link set cfcxfrm up");
        assert!(has("cfcxfrm"));
        let all = read_interfaces().unwrap();
        let xfrm = if_nametoindex("cfcxfrm").unwrap();
        assert_eq!(from(&all, xfrm, "10.10.0.9"), Peer::Outside);
        assert_eq!(from(&all, xfrm, "fe80::9"), Peer::Outside);
        let behind: IpNet = "10.10.0.0/24".parse().unwrap();
        assert!(!networks_of(&all).contains(&behind));
    }
}
