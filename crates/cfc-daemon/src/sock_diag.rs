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

use cfc_core::Protocol;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use tracing::trace;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_HDR_LEN: usize = 16;
const INET_DIAG_REQ_V2_LEN: usize = 56;
const REQ_LEN: usize = NLMSG_HDR_LEN + INET_DIAG_REQ_V2_LEN;
/// Fixed part of struct inet_diag_msg (before any attributes).
const INET_DIAG_MSG_LEN: usize = 72;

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
    let proto_num = match protocol {
        Protocol::Tcp => libc::IPPROTO_TCP as u8,
        Protocol::Udp => libc::IPPROTO_UDP as u8,
        _ => return None,
    };
    let family = match src_ip {
        IpAddr::V4(_) => libc::AF_INET as u8,
        IpAddr::V6(_) => libc::AF_INET6 as u8,
    };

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
    ask(&build_request(family, proto_num, first, second, next_seq()))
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

/// One request on this thread's socket, opening it if needed.
///
/// The socket is discarded on anything but a clean, correctly-sequenced
/// answer. A socket that timed out may still have that answer queued behind
/// it, and there is no way to tell how much else is queued with it; throwing
/// the socket away throws the ambiguity away too, at the cost of one
/// `socket(2)` on the next call.
fn ask(req: &[u8; REQ_LEN]) -> Option<SockInfo> {
    let seq = u32::from_ne_bytes(req[8..12].try_into().ok()?);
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
        let reply = slot.as_ref().map(|s| match s.exchange(req, seq, &mut buf) {
            Some(n) => parse_response(&buf[..n], req[17]).map_or(Reply::NotFound, Reply::Found),
            None => Reply::Desync,
        });
        match reply {
            Some(Reply::Found(info)) => Some(info),
            // A correctly-sequenced "no such socket". The socket is clean, so
            // it is kept; the caller falls back to /proc as before.
            Some(Reply::NotFound) => None,
            _ => {
                *slot = None;
                None
            }
        }
    })
}

/// What one round trip produced, split so the caller knows whether the socket
/// is still trustworthy.
enum Reply {
    Found(SockInfo),
    /// The kernel answered this request and had nothing to report.
    NotFound,
    /// Send failed, receive failed, or the answer was to some other request.
    /// The socket's state is unknown from here.
    Desync,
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

/// Parse the first netlink message of a reply. Exact (non-dump) queries
/// answer with a single SOCK_DIAG_BY_FAMILY message or an NLMSG_ERROR.
fn parse_response(buf: &[u8], protocol: u8) -> Option<SockInfo> {
    if buf.len() < NLMSG_HDR_LEN {
        return None;
    }
    let msg_len = u32::from_ne_bytes(buf[0..4].try_into().ok()?) as usize;
    let msg_type = u16::from_ne_bytes(buf[4..6].try_into().ok()?);
    if msg_type != SOCK_DIAG_BY_FAMILY || msg_len < NLMSG_HDR_LEN || msg_len > buf.len() {
        // NLMSG_ERROR (no such socket, EPERM, ...) or truncated reply.
        return None;
    }
    let payload = &buf[NLMSG_HDR_LEN..msg_len];
    if payload.len() < INET_DIAG_MSG_LEN {
        return None;
    }
    // A listener is not the connected socket that emitted an outbound flow.
    // UDP's unconnected state remains valid and is checked by the caller.
    if protocol == libc::IPPROTO_TCP as u8 && payload[1] == 0x0A {
        return None;
    }
    // struct inet_diag_msg: id.idiag_cookie sits at payload offset 44
    // (family/state/timer/retrans = 4, sport+dport = 4, src = 16, dst = 16,
    // if = 4), then expires, rqueue, wqueue, uid at 64, inode at 68. The
    // kernel stores `sk_cookie` as two native-endian u32s, low half first
    // (`sock_diag_save_cookie`).
    let low = u32::from_ne_bytes(payload[44..48].try_into().ok()?);
    let high = u32::from_ne_bytes(payload[48..52].try_into().ok()?);
    let cookie_raw = u64::from(high) << 32 | u64::from(low);
    let cookie = (cookie_raw != 0 && cookie_raw != u64::MAX).then_some(cookie_raw);
    let uid = u32::from_ne_bytes(payload[64..68].try_into().ok()?);
    let inode = u32::from_ne_bytes(payload[68..72].try_into().ok()?) as u64;
    if inode == 0 {
        return None;
    }
    Some(SockInfo { inode, uid, cookie })
}

/// Owned NETLINK_SOCK_DIAG socket with a short receive timeout.
struct DiagSocket(OwnedFd);

impl DiagSocket {
    fn open() -> std::io::Result<Self> {
        // SAFETY: plain socket(2); the return value is checked before use
        // and ownership is transferred to OwnedFd exactly once.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_SOCK_DIAG,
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
    fn exchange(&self, req: &[u8], seq: u32, buf: &mut [u8]) -> Option<usize> {
        let fd = self.0.as_raw_fd();

        // SAFETY: zeroed sockaddr_nl is a valid "to the kernel" address.
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;

        // SAFETY: req is a valid, initialized buffer of the stated length;
        // the address struct outlives the call.
        let sent = unsafe {
            libc::sendto(
                fd,
                req.as_ptr().cast(),
                req.len(),
                0,
                (&kernel as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent != req.len() as isize {
            trace!(
                "sock_diag send failed ({}); falling back to /proc",
                std::io::Error::last_os_error()
            );
            return None;
        }

        // SAFETY: buf is a valid writable buffer of the stated length.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n <= 0 {
            trace!(
                "sock_diag recv failed ({}); falling back to /proc",
                std::io::Error::last_os_error()
            );
            return None;
        }
        let n = n as usize;
        // The answer must be to *this* request. Anything else means a previous
        // request's answer arrived after its timeout, and this socket cannot
        // be trusted to be at a message boundary any more.
        if reply_seq(&buf[..n]) != Some(seq) {
            trace!("sock_diag answered a different request; discarding the socket");
            return None;
        }
        Some(n)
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
    let mut attrs = &msg[UNIX_DIAG_MSG_LEN..];
    while attrs.len() >= 4 {
        let len = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
        let kind = u16::from_ne_bytes([attrs[2], attrs[3]]);
        if len < 4 || len > attrs.len() {
            break;
        }
        if kind == UNIX_DIAG_PEER && len >= 8 {
            let peer = u32::from_ne_bytes(attrs[4..8].try_into().map_err(|_| bad())?);
            if peer != 0 {
                return Ok(u64::from(peer));
            }
        }
        attrs = &attrs[(len + 3) & !3..];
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
            parse_response(&buf, libc::IPPROTO_TCP as u8),
            Some(SockInfo {
                inode: 31337,
                cookie: None,
                uid: 1000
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
                parse_response(&buf, libc::IPPROTO_TCP as u8).map(|i| i.inode),
                (state != 0x0A).then_some(31337)
            );
        }
        buf[NLMSG_HDR_LEN + 1] = 0x07;
        assert_eq!(
            parse_response(&buf, libc::IPPROTO_UDP as u8).map(|i| i.inode),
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
        assert_eq!(parse_response(&buf, libc::IPPROTO_TCP as u8), None);
    }

    #[test]
    fn truncated_reply_is_none() {
        assert_eq!(parse_response(&[0u8; 8], libc::IPPROTO_TCP as u8), None);
        let mut buf = vec![0u8; NLMSG_HDR_LEN + 8];
        let len = buf.len() as u32;
        buf[0..4].copy_from_slice(&len.to_ne_bytes());
        buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        assert_eq!(parse_response(&buf, libc::IPPROTO_TCP as u8), None);
        buf[0..4].copy_from_slice(&8u32.to_ne_bytes());
        assert_eq!(parse_response(&buf, libc::IPPROTO_TCP as u8), None);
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
            parse_response(&buf, libc::IPPROTO_UDP as u8).and_then(|i| i.cookie),
            Some(0x0123_4567_89ab_cdef)
        );
        // INET_DIAG_NOCOOKIE in both halves is no cookie.
        buf[NLMSG_HDR_LEN + 44..NLMSG_HDR_LEN + 52].copy_from_slice(&[0xFF; 8]);
        assert_eq!(
            parse_response(&buf, libc::IPPROTO_UDP as u8).and_then(|i| i.cookie),
            None
        );
    }
}
