//! Minimal NETLINK_SOCK_DIAG client: one INET_DIAG_REQ_V2 query per new
//! connection instead of parsing entire /proc/net tables.
//!
//! Deliberately tiny: raw libc socket, hand-serialized request, fixed-part
//! response parse. On ANY failure (EPERM in containers, unsupported
//! protocol, kernel without the diag module) the caller falls back to the
//! /proc scan, so every error path here just returns None with a trace log.
//!
//! Byte-order note: nlmsghdr and inet_diag fields are host-endian, but the
//! sockid ports/addresses are big-endian (network order), matching the
//! kernel's __be16/__be32 declarations.
//!
//! Outbound flows use [`query`]. [`receiver`] and [`listeners`] are the
//! inbound side: which socket a packet is for, and every socket that can
//! receive one. [`is_established`] is for both.

use cfc_core::Protocol;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::{debug, trace};

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_HDR_LEN: usize = 16;
const INET_DIAG_REQ_V2_LEN: usize = 56;
const REQ_LEN: usize = NLMSG_HDR_LEN + INET_DIAG_REQ_V2_LEN;
/// Fixed part of struct inet_diag_msg (before any attributes).
const INET_DIAG_MSG_LEN: usize = 72;
const INET_DIAG_SKV6ONLY: u16 = 11;
const INET_DIAG_CGROUP_ID: u16 = 21;
/// The state of a UDP socket that is not connected.
const TCP_CLOSE: u8 = 7;
const TCP_LISTEN: u8 = 10;
const TCP_ESTABLISHED: u8 = 1;

/// Answer to a query. For UDP this identifies one socket on the port, not
/// the sender; callers must check that one owner holds every socket on the
/// port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockInfo {
    pub inode: u64,
    /// `sk_cookie`, the kernel's stable per-socket id. The same value the
    /// `cfc_connect4|6` programs key `SOCK_PIDS` on: both sides go through
    /// `sock_gen_cookie`, which assigns it lazily to whoever asks first.
    /// `None` when the kernel reported the unassigned sentinel.
    pub cookie: Option<u64>,
    pub uid: u32,
    /// The kernel's `TCP_*` state number. A UDP socket is 1 when connected
    /// and 7 when not.
    pub state: u8,
    /// The interface the socket is bound to, 0 for none.
    pub device: u32,
    /// The cgroup the socket was created in: the inode of its directory in
    /// the unified hierarchy. `None` on a kernel that does not report it.
    pub cgroup: Option<u64>,
}

/// Which socket an inbound packet is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    Found(SockInfo),
    /// The kernel has no socket for this packet.
    NoSocket,
    /// The kernel could not say. Never to be read as a closed port.
    Failed,
}

/// One socket of a dump; see [`listeners`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalSocket {
    pub protocol: Protocol,
    /// An IPv6 socket keeps its IPv6 address here, v4-mapped or not, so the
    /// address also tells the socket's family.
    pub local: (IpAddr, u16),
    pub remote: (IpAddr, u16),
    pub v6only: bool,
    pub info: SockInfo,
}

impl LocalSocket {
    /// Whether the socket takes packets from anyone: a TCP listener, or a
    /// UDP socket that is not connected.
    pub fn is_open(&self) -> bool {
        match self.protocol {
            Protocol::Tcp => self.info.state == TCP_LISTEN,
            _ => self.info.state == TCP_CLOSE,
        }
    }
}

/// Look up the socket for a flow: one request. For TCP it matches the exact
/// 4-tuple. For UDP it is the kernel's incoming-packet lookup, which also
/// matches unconnected and wildcard-bound sockets.
///
/// `src` is the local endpoint, `dst` the remote one. Returns None on any
/// error or miss; the caller is expected to fall back to /proc/net.
pub fn query(
    protocol: Protocol,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
) -> Option<SockInfo> {
    let (family, proto_num) = codes(protocol, src_ip)?;

    // udp_diag feeds the sockid straight into the incoming-packet lookup
    // (`__udp4_lib_lookup(saddr = idiag_src, ..., daddr = idiag_dst)`), so the
    // remote endpoint goes in `idiag_src`, the reverse of tcp_diag. That
    // lookup finds connected and unconnected sockets alike. The local-first
    // order would ask for a socket bound on the remote port, and a local
    // wildcard listener there (avahi on 5353, a DNS server on 53) answered.
    let (first, second) = match protocol {
        Protocol::Udp => ((dst_ip, dst_port), (src_ip, src_port)),
        _ => ((src_ip, src_port), (dst_ip, dst_port)),
    };
    let req = build_request(family, proto_num, first, second, next_seq());
    ask(&req, |reply| parse_response(reply, protocol)).flatten()
}

/// The family and protocol numbers of a request, `None` for a protocol
/// without ports.
fn codes(protocol: Protocol, ip: IpAddr) -> Option<(u8, u8)> {
    let protocol = match protocol {
        Protocol::Tcp => libc::IPPROTO_TCP,
        Protocol::Udp => libc::IPPROTO_UDP,
        _ => return None,
    };
    let family = match ip {
        IpAddr::V4(_) => libc::AF_INET,
        IpAddr::V6(_) => libc::AF_INET6,
    };
    Some((family as u8, protocol as u8))
}

/// Whether the last [`listeners`] was answered in full. The kernel says
/// "no such socket" also when the module that would know is missing, so
/// without this every open port could read as closed.
static DIAG_WORKS: AtomicBool = AtomicBool::new(false);

/// Whether an answer of "no such socket" can be believed. False until the
/// first [`listeners`].
pub fn diag_works() -> bool {
    DIAG_WORKS.load(Ordering::Relaxed)
}

/// The socket that receives a packet from `remote` to `local` that came in
/// on the interface `indev`: one request, in the packet's own family, which
/// also finds a dual-stack IPv6 socket for an IPv4 packet.
///
/// In a `SO_REUSEPORT` group with a BPF selector the kernel can deliver to
/// another member than the one named here.
pub fn receiver(
    protocol: Protocol,
    local: (IpAddr, u16),
    remote: (IpAddr, u16),
    indev: u32,
) -> Lookup {
    let Some((family, proto_num)) = codes(protocol, local.0) else {
        return Lookup::Failed;
    };
    let (first, second) = match protocol {
        // The other way round for UDP: see `query`.
        Protocol::Udp => (remote, local),
        // Not the real remote: a client that reuses a port gets the socket
        // of its last connection, in TIME_WAIT, with inode 0 and uid 0.
        _ => (local, (unspecified_like(local.0), 0)),
    };
    let mut req = build_request(family, proto_num, first, second, next_seq());
    // Without the interface, a listener bound to a device or to an fe80::
    // address looks closed.
    req[60..64].copy_from_slice(&indev.to_ne_bytes());
    let reply = ask(&req, |reply| parse_socket(reply, protocol));
    lookup(reply, diag_works())
}

/// Whether this computer has an established TCP connection between exactly
/// these two ends. `device` is the interface the packet uses: without it, a
/// connection between fe80:: addresses is not found.
pub fn is_established(local: (IpAddr, u16), remote: (IpAddr, u16), device: u32) -> bool {
    let Some((family, proto_num)) = codes(Protocol::Tcp, local.0) else {
        return false;
    };
    let mut req = build_request(family, proto_num, local, remote, next_seq());
    req[60..64].copy_from_slice(&device.to_ne_bytes());
    // The lookup falls back to a listener on the port, hence the state.
    let reply = ask(&req, |reply| parse_socket(reply, Protocol::Tcp));
    matches!(reply, Some(Ok(socket)) if socket.info.state == TCP_ESTABLISHED)
}

fn unspecified_like(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    }
}

/// What a reply to [`receiver`] means. `None` is no reply.
fn lookup(reply: Option<std::io::Result<LocalSocket>>, diag_works: bool) -> Lookup {
    match reply {
        // Without an inode or a cookie there is nothing to look for among
        // the descriptors, and a uid of 0 may only mean "unknown". A TCP
        // socket that is not a listener takes no new connection.
        Some(Ok(socket))
            if socket.info.inode != 0
                && socket.info.cookie.is_some()
                && (socket.protocol != Protocol::Tcp || socket.is_open()) =>
        {
            Lookup::Found(socket.info)
        }
        Some(Err(e)) if diag_works && e.raw_os_error() == Some(libc::ENOENT) => Lookup::NoSocket,
        _ => Lookup::Failed,
    }
}

/// Every TCP listener and every UDP socket of this network namespace, UDP
/// in all states: a server that connects one socket per client receives on
/// connected ones.
///
/// Four dumps, which also settle [`diag_works`]: a dump, unlike a single
/// query, tells a missing kernel module from an empty table.
pub fn listeners() -> std::io::Result<Vec<LocalSocket>> {
    let mut found = Vec::new();
    let mut dump_all = || {
        for ip in [
            IpAddr::from(Ipv4Addr::UNSPECIFIED),
            Ipv6Addr::UNSPECIFIED.into(),
        ] {
            dump(Protocol::Tcp, ip, 1 << TCP_LISTEN, &mut found)?;
            dump(Protocol::Udp, ip, u32::MAX, &mut found)?;
        }
        Ok(())
    };
    let done = dump_all();
    let worked = DIAG_WORKS.swap(done.is_ok(), Ordering::Relaxed);
    if let (true, Err(e)) = (worked, &done) {
        debug!("sock_diag stopped answering: {e}");
    }
    done.map(|()| found)
}

/// Every established TCP connection of this network namespace, whoever opened
/// it.
pub fn connections() -> std::io::Result<Vec<LocalSocket>> {
    let mut found = Vec::new();
    for ip in [
        IpAddr::from(Ipv4Addr::UNSPECIFIED),
        Ipv6Addr::UNSPECIFIED.into(),
    ] {
        dump(Protocol::Tcp, ip, 1 << TCP_ESTABLISHED, &mut found)?;
    }
    Ok(found)
}

/// One dump: the sockets of `protocol`, of the family of `any`, whose state
/// is in the bit mask `states`.
fn dump(
    protocol: Protocol,
    any: IpAddr,
    states: u32,
    found: &mut Vec<LocalSocket>,
) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    let (family, proto_num) =
        codes(protocol, any).ok_or_else(|| Error::from(ErrorKind::InvalidInput))?;
    let seq = next_seq();
    let mut req = build_request(family, proto_num, (any, 0), (any, 0), seq);
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    req[6..8].copy_from_slice(&flags.to_ne_bytes());
    req[20..24].copy_from_slice(&states.to_ne_bytes());
    dump_messages(libc::NETLINK_SOCK_DIAG, &req, seq, &mut |message| {
        found.push(parse_socket(message, protocol)?);
        Ok(())
    })
}

/// Sends the dump request `req`, numbered `seq`, and gives every message of
/// the answer to `each`.
pub(crate) fn dump_messages(
    netlink: i32,
    req: &[u8],
    seq: u32,
    each: &mut dyn FnMut(&[u8]) -> std::io::Result<()>,
) -> std::io::Result<()> {
    // A socket of its own: an abandoned dump leaves messages behind.
    let socket = DiagSocket::open_for(netlink)?;
    socket.send(req)?;
    // The kernel fills at most 32 KiB per message of a dump.
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = match socket.recv(&mut buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            n => n?,
        };
        if parse_dump(&buf[..n], seq, each)? {
            return Ok(());
        }
    }
}

/// Gives the messages in one buffer of a dump to `each`. True at its end.
fn parse_dump(
    mut buf: &[u8],
    seq: u32,
    each: &mut dyn FnMut(&[u8]) -> std::io::Result<()>,
) -> std::io::Result<bool> {
    while !buf.is_empty() {
        let len = message_len(buf).ok_or_else(malformed)?;
        if reply_seq(buf) != Some(seq) {
            return Err(malformed());
        }
        let kind = u16::from_ne_bytes([buf[4], buf[5]]);
        if kind == libc::NLMSG_DONE as u16 {
            // The dump's own result: ENOENT without the module.
            return match errno(&buf[NLMSG_HDR_LEN..len]) {
                Some(0) => Ok(true),
                Some(errno) => Err(std::io::Error::from_raw_os_error(-errno)),
                None => Err(malformed()),
            };
        }
        each(&buf[..len])?;
        buf = buf.get((len + 3) & !3..).unwrap_or_default();
    }
    Ok(false)
}

pub(crate) fn malformed() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, "malformed netlink message")
}

/// The length a message states, when the buffer holds all of it.
fn message_len(buf: &[u8]) -> Option<usize> {
    let len = u32::from_ne_bytes(buf.get(..4)?.try_into().ok()?) as usize;
    (NLMSG_HDR_LEN..=buf.len()).contains(&len).then_some(len)
}

/// The errno a message starts with, as the kernel writes it: negative.
fn errno(payload: &[u8]) -> Option<i32> {
    Some(i32::from_ne_bytes(payload.get(..4)?.try_into().ok()?))
}

/// The value of the first attribute of type `wanted`. Netlink and rtnetlink
/// attributes have the same layout.
pub(crate) fn attribute(mut attrs: &[u8], wanted: u16) -> Option<&[u8]> {
    while attrs.len() >= 4 {
        let len = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
        let kind = u16::from_ne_bytes([attrs[2], attrs[3]]);
        if len < 4 || len > attrs.len() {
            return None;
        }
        if kind == wanted {
            return Some(&attrs[4..len]);
        }
        attrs = attrs.get((len + 3) & !3..).unwrap_or_default();
    }
    None
}

thread_local! {
    /// One netlink socket per thread, for the life of the thread.
    ///
    /// This used to be one `socket(2)` + `setsockopt(2)` + `close(2)` per
    /// queued packet, on the single datapath thread. Measured on the veth
    /// bench in `scripts/vm-bench`, that churn cost 0.28 ms of every queued
    /// flow at 3000 flows - small beside the 5 ms idle beat, and pure waste.
    ///
    /// Reuse is only safe because the sequence number below is unique per
    /// request and checked on the way back. Every request used to carry
    /// `seq = 1`, so a late answer to a request that had already timed out
    /// would have been indistinguishable from the answer to the next one -
    /// a *wrong attribution*, which is far worse than a slow one.
    static DIAG_SOCKET: std::cell::RefCell<Option<DiagSocket>> =
        const { std::cell::RefCell::new(None) };
    /// Monotonic per-thread request counter. Starts at 1 because 0 is
    /// conventionally "not a reply to anything".
    static DIAG_SEQ: std::cell::Cell<u32> = const { std::cell::Cell::new(1) };
}

/// The next request's sequence number, wrapping past `u32::MAX` back to 1.
fn next_seq() -> u32 {
    DIAG_SEQ.with(|c| {
        let seq = c.get();
        c.set(seq.checked_add(1).unwrap_or(1));
        seq
    })
}

/// One request on this thread's socket, opening it if needed. `parse` gets
/// the answer, whatever it says; `None` is no answer.
///
/// The socket is discarded on anything but a clean, correctly-sequenced
/// answer. A socket that timed out may still have that answer queued behind
/// it, and there is no way to tell how much else is queued with it; throwing
/// the socket away throws the ambiguity away too, at the cost of one
/// `socket(2)` on the next call.
fn ask<T>(req: &[u8; REQ_LEN], parse: impl FnOnce(&[u8]) -> T) -> Option<T> {
    let seq = reply_seq(req)?;
    DIAG_SOCKET.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            match DiagSocket::open() {
                Ok(s) => *slot = Some(s),
                Err(e) => {
                    trace!("sock_diag socket unavailable ({e}); falling back to /proc");
                    return None;
                }
            }
        }
        let mut buf = [0u8; 8192];
        let n = slot.as_ref()?.exchange(req, seq, &mut buf);
        if n.is_none() {
            *slot = None;
        }
        n.map(|n| parse(&buf[..n]))
    })
}

/// Serialize nlmsghdr + inet_diag_req_v2 for an exact (non-dump) query.
fn build_request(
    family: u8,
    protocol: u8,
    local: (IpAddr, u16),
    remote: (IpAddr, u16),
    seq: u32,
) -> [u8; REQ_LEN] {
    let mut buf = [0u8; REQ_LEN];

    // struct nlmsghdr: len, type, flags, seq, pid (all host-endian).
    buf[0..4].copy_from_slice(&(REQ_LEN as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    buf[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    // nlmsg_pid stays 0 (kernel).

    // struct inet_diag_req_v2.
    buf[16] = family;
    buf[17] = protocol;
    // idiag_ext = 0, pad = 0.
    buf[20..24].copy_from_slice(&u32::MAX.to_ne_bytes()); // idiag_states: all

    // struct inet_diag_sockid: sport, dport (big-endian), src, dst,
    // interface, cookie.
    buf[24..26].copy_from_slice(&local.1.to_be_bytes());
    buf[26..28].copy_from_slice(&remote.1.to_be_bytes());
    write_addr(&mut buf[28..44], local.0);
    write_addr(&mut buf[44..60], remote.0);
    // idiag_if = 0 (any).
    buf[64..72].copy_from_slice(&[0xFF; 8]); // INET_DIAG_NOCOOKIE x2

    buf
}

fn write_addr(dst: &mut [u8], ip: IpAddr) {
    match ip {
        // AF_INET uses only idiag_src[0] / idiag_dst[0].
        IpAddr::V4(v4) => dst[..4].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => dst[..16].copy_from_slice(&v6.octets()),
    }
}

/// The `nlmsg_seq` of a netlink message, or `None` if there is no header.
fn reply_seq(buf: &[u8]) -> Option<u32> {
    buf.get(8..12)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_ne_bytes)
}

/// The socket an exact (non-dump) query for an outbound flow found: the
/// kernel answers with a single SOCK_DIAG_BY_FAMILY message or an
/// NLMSG_ERROR.
fn parse_response(buf: &[u8], protocol: Protocol) -> Option<SockInfo> {
    let info = parse_socket(buf, protocol).ok()?.info;
    // A listener is not the connected socket that emitted an outbound flow.
    // UDP's unconnected state remains valid and is checked by the caller.
    if protocol == Protocol::Tcp && info.state == TCP_LISTEN {
        return None;
    }
    (info.inode != 0).then_some(info)
}

/// The first message of a reply as a socket, or the kernel's error (`ENOENT`
/// for no such socket, `EPERM`...).
fn parse_socket(buf: &[u8], protocol: Protocol) -> std::io::Result<LocalSocket> {
    let payload = first_message(buf, SOCK_DIAG_BY_FAMILY)?;
    inet_diag_msg(payload, protocol).ok_or_else(malformed)
}

/// The payload of the first message when it is of type `wanted`, or the
/// error the kernel answered with instead.
pub(crate) fn first_message(buf: &[u8], wanted: u16) -> std::io::Result<&[u8]> {
    let len = message_len(buf).ok_or_else(malformed)?;
    let kind = u16::from_ne_bytes([buf[4], buf[5]]);
    let payload = &buf[NLMSG_HDR_LEN..len];
    if kind == NLMSG_ERROR {
        let errno = errno(payload).ok_or_else(malformed)?;
        return Err(std::io::Error::from_raw_os_error(-errno));
    }
    if kind != wanted {
        return Err(malformed());
    }
    Ok(payload)
}

/// struct inet_diag_msg: family, state, timer, retrans, then the sockid
/// (sport, dport, src at 8, dst at 24, if at 40, cookie at 44), expires,
/// rqueue, wqueue, uid at 64, inode at 68, then the attributes. It does not
/// say which protocol it is about.
fn inet_diag_msg(payload: &[u8], protocol: Protocol) -> Option<LocalSocket> {
    let word = |at: usize| {
        Some(u32::from_ne_bytes(
            payload.get(at..at + 4)?.try_into().ok()?,
        ))
    };
    let port = |at: usize| {
        Some(u16::from_be_bytes(
            payload.get(at..at + 2)?.try_into().ok()?,
        ))
    };
    let attrs = payload.get(INET_DIAG_MSG_LEN..)?;
    let v6 = payload[0] == libc::AF_INET6 as u8;
    let addr = |at: usize| -> Option<IpAddr> {
        Some(if v6 {
            <[u8; 16]>::try_from(payload.get(at..at + 16)?).ok()?.into()
        } else {
            <[u8; 4]>::try_from(payload.get(at..at + 4)?).ok()?.into()
        })
    };
    // The kernel stores `sk_cookie` as two native-endian u32s, low half
    // first (`sock_diag_save_cookie`).
    let cookie = u64::from(word(48)?) << 32 | u64::from(word(44)?);
    Some(LocalSocket {
        protocol,
        local: (addr(8)?, port(4)?),
        remote: (addr(24)?, port(6)?),
        v6only: attribute(attrs, INET_DIAG_SKV6ONLY).is_some_and(|v| v.first() == Some(&1)),
        info: SockInfo {
            inode: u64::from(word(68)?),
            cookie: (cookie != 0 && cookie != u64::MAX).then_some(cookie),
            uid: word(64)?,
            state: payload[1],
            device: word(40)?,
            cgroup: attribute(attrs, INET_DIAG_CGROUP_ID)
                .and_then(|v| v.try_into().ok())
                .map(u64::from_ne_bytes),
        },
    })
}

/// Owned netlink socket with a short receive timeout.
pub(crate) struct DiagSocket(OwnedFd);

impl DiagSocket {
    fn open() -> std::io::Result<Self> {
        Self::open_for(libc::NETLINK_SOCK_DIAG)
    }

    /// A socket of another netlink protocol, for a caller outside this module.
    pub(crate) fn open_for(protocol: i32) -> std::io::Result<Self> {
        // SAFETY: plain socket(2); the return value is checked before use
        // and ownership is transferred to OwnedFd exactly once.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                protocol,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fd is a freshly created, valid descriptor we own.
        let sock = Self(unsafe { OwnedFd::from_raw_fd(fd) });

        let timeout = libc::timeval {
            tv_sec: 0,
            tv_usec: 100_000,
        };
        // SAFETY: fd is valid; the option value points at a properly sized
        // timeval that outlives the call. Best-effort: failure only means
        // a blocking recv, which the kernel answers promptly anyway.
        unsafe {
            libc::setsockopt(
                sock.0.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        Ok(sock)
    }

    /// Sends `req` and receives its answer into `buf`. `Some(len)` only for
    /// an answer carrying `seq`; `None` means the socket's state is unknown.
    pub(crate) fn exchange(&self, req: &[u8], seq: u32, buf: &mut [u8]) -> Option<usize> {
        let n = match self.send(req).and_then(|()| self.recv(buf)) {
            Ok(n) => n,
            Err(e) => {
                trace!("netlink request failed ({e})");
                return None;
            }
        };
        // The answer must be to *this* request. Anything else means a previous
        // request's answer arrived after its timeout, and this socket cannot
        // be trusted to be at a message boundary any more.
        if reply_seq(&buf[..n]) != Some(seq) {
            trace!("netlink answered a different request; discarding the socket");
            return None;
        }
        Some(n)
    }

    fn send(&self, req: &[u8]) -> std::io::Result<()> {
        // SAFETY: zeroed sockaddr_nl is a valid "to the kernel" address.
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;

        // SAFETY: req is a valid, initialized buffer of the stated length;
        // the address struct outlives the call.
        let sent = unsafe {
            libc::sendto(
                self.0.as_raw_fd(),
                req.as_ptr().cast(),
                req.len(),
                0,
                (&kernel as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent != req.len() as isize {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// One buffer of answer. A message longer than `buf` is an error, not a
    /// shortened answer.
    fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        // SAFETY: buf is a valid writable buffer of the stated length. With
        // MSG_TRUNC the return value can be larger than it, never what was
        // written.
        let n = unsafe {
            libc::recv(
                self.0.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_TRUNC,
            )
        };
        match n {
            n if n < 0 => Err(std::io::Error::last_os_error()),
            n if n == 0 || n as usize > buf.len() => Err(malformed()),
            n => Ok(n as usize),
        }
    }
}

// ---------------------------------------------------------------------------
// AF_UNIX: the other end of a connection
// ---------------------------------------------------------------------------

const UNIX_DIAG_REQ_LEN: usize = 24;
const UNIX_REQ_LEN: usize = NLMSG_HDR_LEN + UNIX_DIAG_REQ_LEN;
/// Fixed part of struct unix_diag_msg (before the attributes).
const UNIX_DIAG_MSG_LEN: usize = 16;
const UDIAG_SHOW_PEER: u32 = 0x4;
const UNIX_DIAG_PEER: u16 = 2;
const NLMSG_ERROR: u16 = 2;

/// Inode of the socket at the other end of the AF_UNIX socket `inode`.
///
/// One exact UNIX_DIAG query with `UDIAG_SHOW_PEER`. The daemon passes the
/// inode of its own end of a control connection and gets the client's end,
/// which it then looks for among the client's descriptors. Errors are the
/// kernel's (`ENOENT` for a socket that is gone, `EOPNOTSUPP` or
/// `EPROTONOSUPPORT` without the `unix_diag` module) or `InvalidData` for an
/// answer without a peer.
pub fn unix_peer_inode(inode: u64) -> std::io::Result<u64> {
    use std::io::{Error, ErrorKind};
    let inode = u32::try_from(inode)
        .map_err(|_| Error::new(ErrorKind::InvalidInput, "socket inode out of range"))?;
    let seq = 1;
    let req = build_unix_request(inode, seq);
    let socket = DiagSocket::open()?;
    let mut buf = [0u8; 8192];
    let n = socket
        .exchange(&req, seq, &mut buf)
        .ok_or_else(|| Error::new(ErrorKind::TimedOut, "no answer from sock_diag"))?;
    parse_unix_peer(&buf[..n], inode)
}

fn build_unix_request(inode: u32, seq: u32) -> [u8; UNIX_REQ_LEN] {
    let mut buf = [0u8; UNIX_REQ_LEN];
    buf[0..4].copy_from_slice(&(UNIX_REQ_LEN as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    buf[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    // struct unix_diag_req: family, protocol, pad, states, ino, show, cookie.
    buf[16] = libc::AF_UNIX as u8;
    buf[20..24].copy_from_slice(&u32::MAX.to_ne_bytes());
    buf[24..28].copy_from_slice(&inode.to_ne_bytes());
    buf[28..32].copy_from_slice(&UDIAG_SHOW_PEER.to_ne_bytes());
    buf[32..40].copy_from_slice(&[0xFF; 8]); // NOCOOKIE
    buf
}

fn parse_unix_peer(buf: &[u8], inode: u32) -> std::io::Result<u64> {
    use std::io::{Error, ErrorKind};
    let bad = || Error::new(ErrorKind::InvalidData, "malformed unix_diag answer");
    let header = buf.get(..NLMSG_HDR_LEN).ok_or_else(bad)?;
    let msg_len = u32::from_ne_bytes(header[0..4].try_into().map_err(|_| bad())?) as usize;
    let msg_type = u16::from_ne_bytes(header[4..6].try_into().map_err(|_| bad())?);
    let msg = buf.get(NLMSG_HDR_LEN..msg_len).ok_or_else(bad)?;
    if msg_type == NLMSG_ERROR {
        let errno = i32::from_ne_bytes(
            msg.get(..4)
                .ok_or_else(bad)?
                .try_into()
                .map_err(|_| bad())?,
        );
        return Err(Error::from_raw_os_error(-errno));
    }
    if msg_type != SOCK_DIAG_BY_FAMILY || msg.len() < UNIX_DIAG_MSG_LEN {
        return Err(bad());
    }
    if u32::from_ne_bytes(msg[4..8].try_into().map_err(|_| bad())?) != inode {
        return Err(bad());
    }
    let peer = attribute(&msg[UNIX_DIAG_MSG_LEN..], UNIX_DIAG_PEER)
        .and_then(|v| Some(u32::from_ne_bytes(v.get(..4)?.try_into().ok()?)));
    if let Some(peer) = peer.filter(|peer| *peer != 0) {
        return Ok(u64::from(peer));
    }
    Err(Error::new(ErrorKind::InvalidData, "the socket has no peer"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

    #[test]
    fn each_request_carries_its_own_sequence_number() {
        // The whole reason the socket may be reused: two requests must never
        // be confusable. Before this, every request carried seq 1.
        let a = next_seq();
        let b = next_seq();
        assert_ne!(a, b, "two requests must not share a sequence number");
        assert_eq!(b, a + 1);

        let local = (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1);
        let remote = (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 2);
        let req = build_request(
            libc::AF_INET as u8,
            libc::IPPROTO_TCP as u8,
            local,
            remote,
            0xABCD,
        );
        assert_eq!(
            reply_seq(&req),
            Some(0xABCD),
            "the seq is where the reply check reads it"
        );
    }

    #[test]
    fn an_answer_to_another_request_is_not_trusted() {
        // A reply whose sequence does not match is the shape a late answer to
        // a timed-out request takes. `reply_seq` is what tells them apart, and
        // a short buffer has no sequence at all.
        let mut reply = [0u8; 16];
        reply[8..12].copy_from_slice(&7u32.to_ne_bytes());
        assert_eq!(reply_seq(&reply), Some(7));
        assert_ne!(reply_seq(&reply), Some(8));
        assert_eq!(reply_seq(&[0u8; 4]), None);
    }

    #[test]
    fn request_serialization_layout() {
        let local = (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080);
        let remote = (IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
        let req = build_request(
            libc::AF_INET as u8,
            libc::IPPROTO_TCP as u8,
            local,
            remote,
            1,
        );

        // nlmsghdr.
        assert_eq!(u32::from_ne_bytes(req[0..4].try_into().unwrap()), 72);
        assert_eq!(u16::from_ne_bytes(req[4..6].try_into().unwrap()), 20); // SOCK_DIAG_BY_FAMILY
        assert_eq!(
            u16::from_ne_bytes(req[6..8].try_into().unwrap()),
            libc::NLM_F_REQUEST as u16
        );
        assert_eq!(u32::from_ne_bytes(req[8..12].try_into().unwrap()), 1); // seq
        assert_eq!(&req[12..16], &[0; 4]); // pid

        // inet_diag_req_v2.
        assert_eq!(req[16], libc::AF_INET as u8);
        assert_eq!(req[17], libc::IPPROTO_TCP as u8);
        assert_eq!(&req[18..20], &[0, 0]); // ext + pad
        assert_eq!(&req[20..24], &[0xFF; 4]); // states = all

        // sockid: ports big-endian, addresses network order.
        assert_eq!(&req[24..26], &[0x1F, 0x90]); // 8080
        assert_eq!(&req[26..28], &[0x01, 0xBB]); // 443
        assert_eq!(&req[28..32], &[127, 0, 0, 1]);
        assert_eq!(&req[32..44], &[0; 12]); // rest of idiag_src
        assert_eq!(&req[44..48], &[93, 184, 216, 34]);
        assert_eq!(&req[48..60], &[0; 12]); // rest of idiag_dst
        assert_eq!(&req[60..64], &[0; 4]); // idiag_if
        assert_eq!(&req[64..72], &[0xFF; 8]); // INET_DIAG_NOCOOKIE
    }

    #[test]
    fn request_serialization_v6_addresses() {
        let local = (IpAddr::V6("2001:db8::1".parse().unwrap()), 1);
        let remote = (IpAddr::V6("::1".parse().unwrap()), 2);
        let req = build_request(
            libc::AF_INET6 as u8,
            libc::IPPROTO_UDP as u8,
            local,
            remote,
            1,
        );
        assert_eq!(
            &req[28..44],
            &[0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(
            &req[44..60],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
    }

    #[test]
    fn parses_inet_diag_reply() {
        let mut buf = vec![0u8; NLMSG_HDR_LEN + INET_DIAG_MSG_LEN];
        let len = buf.len() as u32;
        buf[0..4].copy_from_slice(&len.to_ne_bytes());
        buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        // uid at payload offset 64, inode at 68.
        buf[NLMSG_HDR_LEN + 64..NLMSG_HDR_LEN + 68].copy_from_slice(&1000u32.to_ne_bytes());
        buf[NLMSG_HDR_LEN + 68..NLMSG_HDR_LEN + 72].copy_from_slice(&31337u32.to_ne_bytes());
        assert_eq!(
            parse_response(&buf, Protocol::Tcp),
            Some(SockInfo {
                inode: 31337,
                cookie: None,
                uid: 1000,
                state: 0,
                device: 0,
                cgroup: None,
            })
        );
    }

    #[test]
    fn outbound_tcp_diag_rejects_listeners_without_rejecting_udp() {
        let mut buf = vec![0u8; NLMSG_HDR_LEN + INET_DIAG_MSG_LEN];
        let len = buf.len() as u32;
        buf[0..4].copy_from_slice(&len.to_ne_bytes());
        buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        buf[NLMSG_HDR_LEN + 68..NLMSG_HDR_LEN + 72].copy_from_slice(&31337u32.to_ne_bytes());
        for state in [0x01, 0x02, 0x0A] {
            buf[NLMSG_HDR_LEN + 1] = state;
            assert_eq!(
                parse_response(&buf, Protocol::Tcp).map(|i| i.inode),
                (state != 0x0A).then_some(31337)
            );
        }
        buf[NLMSG_HDR_LEN + 1] = 0x07;
        assert_eq!(
            parse_response(&buf, Protocol::Udp).map(|i| i.inode),
            Some(31337)
        );
    }

    #[test]
    fn error_reply_is_none() {
        // NLMSG_ERROR (type 2) reply, as the kernel sends for a miss.
        let mut buf = vec![0u8; NLMSG_HDR_LEN + 4];
        let len = buf.len() as u32;
        buf[0..4].copy_from_slice(&len.to_ne_bytes());
        buf[4..6].copy_from_slice(&2u16.to_ne_bytes());
        buf[NLMSG_HDR_LEN..].copy_from_slice(&(-2i32).to_ne_bytes()); // -ENOENT
        assert_eq!(parse_response(&buf, Protocol::Tcp), None);
    }

    #[test]
    fn truncated_reply_is_none() {
        assert_eq!(parse_response(&[0u8; 8], Protocol::Tcp), None);
        let mut buf = vec![0u8; NLMSG_HDR_LEN + 8];
        let len = buf.len() as u32;
        buf[0..4].copy_from_slice(&len.to_ne_bytes());
        buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        assert_eq!(parse_response(&buf, Protocol::Tcp), None);
        buf[0..4].copy_from_slice(&8u32.to_ne_bytes());
        assert_eq!(parse_response(&buf, Protocol::Tcp), None);
    }

    #[test]
    fn unmatched_tuple_degrades_to_none() {
        // Whether or not sock_diag is permitted in this environment, a
        // query for a tuple nobody owns must return None without panicking.
        let got = query(
            Protocol::Tcp,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            1,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)),
            1,
        );
        assert_eq!(got, None);
    }

    #[test]
    fn unix_peer_reply_parsing() {
        let mut buf = vec![0u8; NLMSG_HDR_LEN + UNIX_DIAG_MSG_LEN + 8 + 8];
        let len = buf.len() as u32;
        buf[0..4].copy_from_slice(&len.to_ne_bytes());
        buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        buf[NLMSG_HDR_LEN + 4..NLMSG_HDR_LEN + 8].copy_from_slice(&41u32.to_ne_bytes());
        let attrs = NLMSG_HDR_LEN + UNIX_DIAG_MSG_LEN;
        // An unrelated attribute first (RQLEN), then the peer.
        buf[attrs..attrs + 2].copy_from_slice(&8u16.to_ne_bytes());
        buf[attrs + 2..attrs + 4].copy_from_slice(&4u16.to_ne_bytes());
        buf[attrs + 8..attrs + 10].copy_from_slice(&8u16.to_ne_bytes());
        buf[attrs + 10..attrs + 12].copy_from_slice(&UNIX_DIAG_PEER.to_ne_bytes());
        buf[attrs + 12..attrs + 16].copy_from_slice(&42u32.to_ne_bytes());
        assert_eq!(parse_unix_peer(&buf, 41).unwrap(), 42);
        assert!(
            parse_unix_peer(&buf, 40).is_err(),
            "an answer about another socket"
        );

        let mut error = vec![0u8; NLMSG_HDR_LEN + 4];
        let error_len = error.len() as u32;
        error[0..4].copy_from_slice(&error_len.to_ne_bytes());
        error[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        error[NLMSG_HDR_LEN..].copy_from_slice(&(-libc::ENOENT).to_ne_bytes());
        assert_eq!(
            parse_unix_peer(&error, 41).unwrap_err().raw_os_error(),
            Some(libc::ENOENT)
        );
        let req = build_unix_request(41, 9);
        assert_eq!(reply_seq(&req), Some(9));
        assert_eq!(&req[24..28], &41u32.to_ne_bytes());
    }

    #[test]
    fn unix_peer_inode_names_the_other_end() {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        let inode = |fd: i32| {
            // SAFETY: zeroed stat is valid out-param storage; fd is open.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::fstat(fd, &mut st) }, 0);
            st.st_ino
        };
        match unix_peer_inode(inode(a.as_raw_fd())) {
            Ok(peer) => assert_eq!(peer, inode(b.as_raw_fd())),
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EPERM | libc::ENOENT | libc::EOPNOTSUPP | libc::EPROTONOSUPPORT)
                ) =>
            {
                eprintln!("skipped: unix_diag unavailable here ({error})");
            }
            Err(error) => panic!("unix_peer_inode: {error}"),
        }
    }

    fn socket_inode(sock: &UdpSocket) -> u64 {
        // SAFETY: zeroed stat is valid out-param storage; fd is open.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::fstat(sock.as_raw_fd(), &mut st) };
        assert_eq!(rc, 0, "fstat on test socket");
        st.st_ino
    }

    /// Live query against a socket this test owns. Exercises the real
    /// netlink round-trip; sock_diag is queryable without privileges on
    /// normal kernels (verified on this machine).
    #[test]
    fn live_query_finds_own_udp_socket() {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind test socket");
        sock.connect("127.0.0.1:9").expect("connect test socket");
        let local: SocketAddr = sock.local_addr().unwrap();
        let inode = socket_inode(&sock);

        let got = query(
            Protocol::Udp,
            local.ip(),
            local.port(),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            9,
        );
        assert_eq!(
            got.map(|i| i.inode),
            Some(inode),
            "sock_diag should find the test's own connected UDP socket"
        );
    }

    #[test]
    fn a_udp_query_names_the_sender_not_a_listener_on_the_remote_port() {
        // The local-first request was an incoming-packet lookup for a socket
        // on the remote port, so a wildcard listener there answered for the
        // unconnected sender.
        let listener = UdpSocket::bind("0.0.0.0:0").expect("bind listener");
        let remote_port = listener.local_addr().unwrap().port();
        let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        let local = sender.local_addr().unwrap();

        let got = query(
            Protocol::Udp,
            local.ip(),
            local.port(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            remote_port,
        )
        .map(|i| i.inode);
        assert_ne!(got, Some(socket_inode(&listener)));
        if got.is_none() {
            eprintln!("skipped: sock_diag unavailable here");
            return;
        }
        assert_eq!(got, Some(socket_inode(&sender)));
    }

    #[test]
    fn the_cookie_is_read_as_two_native_halves() {
        let mut buf = vec![0u8; NLMSG_HDR_LEN + INET_DIAG_MSG_LEN];
        let len = buf.len() as u32;
        buf[0..4].copy_from_slice(&len.to_ne_bytes());
        buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        buf[NLMSG_HDR_LEN + 44..NLMSG_HDR_LEN + 48].copy_from_slice(&0x89ab_cdefu32.to_ne_bytes());
        buf[NLMSG_HDR_LEN + 48..NLMSG_HDR_LEN + 52].copy_from_slice(&0x0123_4567u32.to_ne_bytes());
        buf[NLMSG_HDR_LEN + 68..NLMSG_HDR_LEN + 72].copy_from_slice(&7u32.to_ne_bytes());
        assert_eq!(
            parse_response(&buf, Protocol::Udp).and_then(|i| i.cookie),
            Some(0x0123_4567_89ab_cdef)
        );
        // INET_DIAG_NOCOOKIE in both halves is no cookie.
        buf[NLMSG_HDR_LEN + 44..NLMSG_HDR_LEN + 52].copy_from_slice(&[0xFF; 8]);
        assert_eq!(
            parse_response(&buf, Protocol::Udp).and_then(|i| i.cookie),
            None
        );
    }

    // -- inbound -----------------------------------------------------------

    /// A sock_diag message about a socket, as `parse_socket` reads it.
    fn message(state: u8, inode: u32, cookie: u64) -> Vec<u8> {
        let mut buf = vec![0u8; NLMSG_HDR_LEN + INET_DIAG_MSG_LEN];
        let len = buf.len() as u32;
        buf[0..4].copy_from_slice(&len.to_ne_bytes());
        buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        buf[8..12].copy_from_slice(&7u32.to_ne_bytes());
        let payload = &mut buf[NLMSG_HDR_LEN..];
        payload[0] = libc::AF_INET as u8;
        payload[1] = state;
        payload[44..52].copy_from_slice(&cookie.to_ne_bytes());
        payload[68..72].copy_from_slice(&inode.to_ne_bytes());
        buf
    }

    /// The message that ends a dump, or an NLMSG_ERROR.
    fn result(kind: u16, errno: i32) -> Vec<u8> {
        let mut buf = vec![0u8; NLMSG_HDR_LEN + 4];
        buf[0..4].copy_from_slice(&20u32.to_ne_bytes());
        buf[4..6].copy_from_slice(&kind.to_ne_bytes());
        buf[8..12].copy_from_slice(&7u32.to_ne_bytes());
        buf[16..20].copy_from_slice(&errno.to_ne_bytes());
        buf
    }

    #[test]
    #[cfg(target_endian = "little")] // the cookie's halves, low first
    fn only_a_believable_enoent_means_a_closed_port() {
        let answer = |buf: &[u8], protocol, works| lookup(Some(parse_socket(buf, protocol)), works);
        let missing = result(NLMSG_ERROR, -libc::ENOENT);
        assert_eq!(answer(&missing, Protocol::Tcp, true), Lookup::NoSocket);
        // The kernel gives the same answer when its module is missing.
        assert_eq!(answer(&missing, Protocol::Tcp, false), Lookup::Failed);
        let refused = result(NLMSG_ERROR, -libc::EPERM);
        assert_eq!(answer(&refused, Protocol::Tcp, true), Lookup::Failed);
        assert_eq!(lookup(None, true), Lookup::Failed, "no answer at all");

        let found = |buf: &[u8], protocol| match answer(buf, protocol, true) {
            Lookup::Found(info) => Some((info.inode, info.cookie)),
            Lookup::NoSocket => panic!("an answer is not a closed port"),
            Lookup::Failed => None,
        };
        let listener = message(TCP_LISTEN, 5, 9);
        assert_eq!(found(&listener, Protocol::Tcp), Some((5, Some(9))));
        assert_eq!(found(&message(TCP_LISTEN, 0, 9), Protocol::Tcp), None);
        assert_eq!(found(&message(TCP_LISTEN, 5, 0), Protocol::Tcp), None);
        assert_eq!(found(&message(1, 5, 9), Protocol::Tcp), None);
        assert_eq!(found(&message(1, 5, 9), Protocol::Udp), Some((5, Some(9))));
        assert_eq!(found(&listener[..40], Protocol::Tcp), None, "cut short");
    }

    #[test]
    fn a_dump_ends_on_its_own_result() {
        let read = |buf: &[u8]| {
            let mut found = 0;
            parse_dump(buf, 7, &mut |_| {
                found += 1;
                Ok(())
            })
            .map(|done| (done, found))
        };
        let done = libc::NLMSG_DONE as u16;
        let two = [message(7, 5, 9), message(1, 6, 10)].concat();
        assert_eq!(read(&two).unwrap(), (false, 2), "more to come");
        let all = [two.clone(), result(done, 0)].concat();
        assert_eq!(read(&all).unwrap(), (true, 2));
        // What a kernel without the module answers: empty, but not complete.
        let missing = read(&result(done, -libc::ENOENT)).unwrap_err();
        assert_eq!(missing.raw_os_error(), Some(libc::ENOENT));
        assert!(read(&two[..two.len() - 1]).is_err(), "cut short");
        let other = parse_dump(&all, 8, &mut |_| Ok(()));
        assert!(other.is_err(), "the answer to another request");
        let refused = parse_dump(&two, 7, &mut |_| Err(malformed()));
        assert!(refused.is_err(), "a message nobody could read");
    }

    #[test]
    fn attributes_are_read_whatever_their_length_says() {
        let attrs = [5, 0, 8, 0, 1, 0, 0, 0, 6, 0, 21, 0, 7, 8];
        #[cfg(target_endian = "little")]
        {
            assert_eq!(attribute(&attrs, 8), Some(&[1u8][..]));
            assert_eq!(attribute(&attrs, 21), Some(&[7u8, 8][..]), "no padding");
        }
        assert_eq!(attribute(&attrs, 9), None);
        assert_eq!(attribute(&[0; 8], 0), None, "a length of 0 ends the walk");
        assert_eq!(attribute(&[255; 6], 65535), None);
    }

    /// `false`, with a line in the output, where the kernel or the sandbox
    /// does not answer sock_diag.
    fn diag_available() -> bool {
        let works = listeners().is_ok() && diag_works();
        if !works {
            eprintln!("skipped: sock_diag unavailable here");
        }
        works
    }

    const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const LO6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

    fn lo_index() -> u32 {
        // SAFETY: the C string is terminated and valid for this query.
        unsafe { libc::if_nametoindex(c"lo".as_ptr()) }
    }

    fn inode_of(lookup: Lookup) -> Option<u64> {
        match lookup {
            Lookup::Found(info) => Some(info.inode),
            Lookup::NoSocket => None,
            Lookup::Failed => panic!("the lookup failed"),
        }
    }

    fn inode(fd: &impl AsRawFd) -> u64 {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(format!("/proc/self/fd/{}", fd.as_raw_fd()))
            .unwrap()
            .ino()
    }

    /// A TCP listener with the options a test needs set before the bind.
    fn listen(addr: SocketAddr, prepare: impl FnOnce(&socket2::Socket)) -> std::net::TcpListener {
        let domain = socket2::Domain::for_address(addr);
        let socket = socket2::Socket::new(domain, socket2::Type::STREAM, None).unwrap();
        prepare(&socket);
        socket.bind(&addr.into()).unwrap();
        socket.listen(8).unwrap();
        socket.into()
    }

    #[test]
    fn the_receiver_of_a_tcp_connection_is_its_listener() {
        if !diag_available() {
            return;
        }
        let listener = listen((LO, 0).into(), |_| ());
        let port = listener.local_addr().unwrap().port();
        let to = |remote| inode_of(receiver(Protocol::Tcp, (LO, port), remote, lo_index()));
        assert_eq!(to((LO, 40000)), Some(inode(&listener)));

        // Neither the accepted socket nor its TIME_WAIT entry stands in for
        // the listener when the same client port comes back.
        let client = std::net::TcpStream::connect((LO, port)).unwrap();
        let peer = client.local_addr().unwrap();
        let (accepted, _) = listener.accept().unwrap();
        assert_eq!(to((LO, peer.port())), Some(inode(&listener)));
        drop(accepted);
        drop(client);
        assert_eq!(to((LO, peer.port())), Some(inode(&listener)));

        // Closed, once no child another test has just forked still has it.
        drop(listener);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while to((LO, 40000)).is_some() {
            assert!(std::time::Instant::now() < deadline, "still open");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[test]
    fn the_open_connections_are_listed_with_both_their_ends() {
        if !diag_available() {
            return;
        }
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
        let (accepted, _) = server.accept().unwrap();
        let ends = |s: &std::net::TcpStream| (s.local_addr().unwrap(), s.peer_addr().unwrap());
        let found = connections().unwrap();
        for stream in [&client, &accepted] {
            let (local, remote) = ends(stream);
            let listed = |s: &&LocalSocket| {
                s.local == (local.ip(), local.port()) && s.remote == (remote.ip(), remote.port())
            };
            assert_eq!(found.iter().filter(listed).count(), 1);
        }
        let port = server.local_addr().unwrap().port();
        assert!(!found.iter().any(|s| s.local.1 == port && s.remote.1 == 0));
    }

    #[test]
    fn a_connection_is_established_between_its_two_ends_only() {
        if !diag_available() {
            return;
        }
        let listener = listen((LO, 0).into(), |_| ());
        let here = (LO, listener.local_addr().unwrap().port());
        let client = std::net::TcpStream::connect(here).unwrap();
        let there = (LO, client.local_addr().unwrap().port());
        let (accepted, _) = listener.accept().unwrap();
        let open = |local, remote| is_established(local, remote, lo_index());
        assert!(open(here, there) && open(there, here), "both ends are ours");
        // The listener answers for any other port, and is no connection.
        assert!(!open(here, (LO, 1)));
        assert!(!open((LO, 1), there));
        // One side has closed, once no child another test has just forked
        // still has it: no longer established on either.
        drop(accepted);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while open(here, there) || open(there, here) {
            assert!(std::time::Instant::now() < deadline, "still open");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[test]
    fn a_dual_stack_listener_receives_ipv4_and_a_v6only_one_does_not() {
        if !diag_available() || std::net::TcpListener::bind((LO6, 0)).is_err() {
            return;
        }
        for v6only in [false, true] {
            let any = (Ipv6Addr::UNSPECIFIED, 0).into();
            let listener = listen(any, |s| s.set_only_v6(v6only).unwrap());
            let port = listener.local_addr().unwrap().port();
            let to = |ip| inode_of(receiver(Protocol::Tcp, (ip, port), (ip, 40000), lo_index()));
            assert_eq!(to(LO6), Some(inode(&listener)));
            assert_eq!(to(LO), (!v6only).then_some(inode(&listener)));
            let listed = listeners().unwrap();
            let listed = listed.iter().find(|s| s.info.inode == inode(&listener));
            let listed = listed.expect("listed");
            assert_eq!((listed.v6only, listed.is_open()), (v6only, true));
            assert_eq!(listed.local, (Ipv6Addr::UNSPECIFIED.into(), port));
        }
    }

    #[test]
    fn a_listener_bound_to_a_device_is_found_only_with_its_interface() {
        if !diag_available() {
            return;
        }
        let listener = listen((LO, 0).into(), |s| {
            s.bind_device(Some(b"lo")).unwrap();
        });
        let port = listener.local_addr().unwrap().port();
        let to = |indev| receiver(Protocol::Tcp, (LO, port), (LO, 40000), indev);
        assert_eq!(to(0), Lookup::NoSocket);
        let Lookup::Found(info) = to(lo_index()) else {
            panic!("not found with its interface");
        };
        assert_eq!((info.inode, info.device), (inode(&listener), lo_index()));
    }

    #[test]
    fn the_receiver_of_a_datagram_depends_on_its_sender() {
        if !diag_available() {
            return;
        }
        // A server that connects one socket per client, both on one port.
        let bind = |to: Option<SocketAddr>, addr: SocketAddr| -> UdpSocket {
            let socket =
                socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
            socket.set_reuse_address(true).unwrap();
            socket.bind(&addr.into()).unwrap();
            if let Some(to) = to {
                socket.connect(&to.into()).unwrap();
            }
            socket.into()
        };
        let open = bind(None, (LO, 0).into());
        let local = open.local_addr().unwrap();
        let connected = bind(Some((LO, 9).into()), local);
        let from = |port| {
            let local = (LO, local.port());
            inode_of(receiver(Protocol::Udp, local, (LO, port), lo_index()))
        };
        assert_eq!(from(9), Some(inode(&connected)));
        assert_eq!(from(10), Some(inode(&open)));

        let all = listeners().unwrap();
        let states: Vec<_> = [&open, &connected]
            .map(|s| all.iter().find(|l| l.info.inode == inode(s)).unwrap())
            .map(|l| (l.is_open(), l.remote))
            .into();
        let nobody = (Ipv4Addr::UNSPECIFIED.into(), 0);
        assert_eq!(states, [(true, nobody), (false, (LO, 9))]);
    }

    #[test]
    fn a_dump_and_a_query_describe_a_socket_alike() {
        if !diag_available() {
            return;
        }
        let listener = listen((LO, 0).into(), |_| ());
        let port = listener.local_addr().unwrap().port();
        let Lookup::Found(info) = receiver(Protocol::Tcp, (LO, port), (LO, 40000), lo_index())
        else {
            panic!("not found");
        };
        let listed = listeners().unwrap();
        let listed = listed.iter().find(|s| s.info.cookie == info.cookie);
        assert_eq!(listed.map(|s| (s.info, s.local)), Some((info, (LO, port))));
        // SAFETY: getuid has no preconditions.
        assert_eq!(info.uid, unsafe { libc::getuid() });
    }
}
