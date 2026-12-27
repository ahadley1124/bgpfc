//! Raw sockets for the routing protocols that are IP protocols of their own: OSPF
//! (89). One socket serves one interface, so that a packet says by its socket where
//! it came in (`raw(7)`, `ip(7)`, `ipv6(7)`).
//!
//! Opening one takes `CAP_NET_RAW`; what is open stays usable without it.

use std::ffi::{c_int, c_void};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::time::Duration;

use crate::connect::{RawAddr, poll_millis};
use crate::ffi;
use crate::tcp::set_int;

/// Octets of the receive buffer that is asked for: a neighbor sends a whole database
/// at once.
pub(crate) const BUFFER: c_int = 4 << 20;

/// A raw socket on one interface.
#[derive(Debug)]
pub struct RawSocket {
    fd: OwnedFd,
    interface: u32,
    v6: bool,
}

/// A packet that came in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    /// Who sent it.
    pub from: IpAddr,
    /// Where it went.
    pub to: IpAddr,
    /// The TTL or hop limit that it came with.
    pub ttl: Option<u8>,
    /// What follows the IP header.
    pub payload: &'a [u8],
}

/// How to open a [`RawSocket`].
#[derive(Clone, Copy, Debug)]
pub struct RawOptions<'a> {
    /// The IP protocol.
    pub protocol: u8,
    /// For IPv6, or for IPv4.
    pub v6: bool,
    /// The interface, by name and number; without one the socket is for sending alone, wherever the
    /// kernel's routes lead.
    pub interface: Option<(&'a str, u32)>,
    /// The groups to join.
    pub groups: &'a [IpAddr],
    /// For IPv6, where in a packet the kernel puts and checks the checksum.
    pub checksum_at: Option<u8>,
    /// The TTL or hop limit of what is sent.
    pub ttl: u8,
    /// The octet with its DSCP (`IP_TOS`).
    pub tos: u8,
    /// Its priority within this host (`SO_PRIORITY`), as of a [`LinkUdp`](crate::LinkUdp).
    pub priority: u32,
}

impl RawSocket {
    /// Open one, whose packets are not heard by the sender itself.
    ///
    /// # Errors
    /// The `socket(2)` or `setsockopt(2)` failure: `EPERM` without `CAP_NET_RAW`.
    pub fn open(o: &RawOptions<'_>) -> io::Result<RawSocket> {
        let index = o.interface.map_or(0, |(_, index)| index);
        let family = if o.v6 { ffi::AF_INET6 } else { ffi::AF_INET };
        let fd = socket(family, ffi::SOCK_RAW, c_int::from(o.protocol))?;
        let b = fd.as_fd();
        if let Some((name, _)) = o.interface {
            set_octets(b, ffi::SOL_SOCKET, ffi::SO_BINDTODEVICE, name.as_bytes())?;
            set_receive_buffer(b, BUFFER)?;
        } else {
            // It gets what any interface does, which nobody reads: the least that there is.
            set_int(b, ffi::SOL_SOCKET, ffi::SO_RCVBUF, 1)?;
        }
        let number = c_int::try_from(index).map_err(|_| io::ErrorKind::InvalidInput)?;
        let (ttl, tos) = (c_int::from(o.ttl), c_int::from(o.tos));
        if o.v6 {
            let on = |name, value| set_int(b, ffi::IPPROTO_IPV6, name, value);
            on(ffi::IPV6_TCLASS, tos)?;
            on(ffi::IPV6_MULTICAST_IF, number)?;
            on(ffi::IPV6_MULTICAST_HOPS, ttl)?;
            on(ffi::IPV6_MULTICAST_LOOP, 0)?;
            on(ffi::IPV6_UNICAST_HOPS, ttl)?;
            on(ffi::IPV6_RECVHOPLIMIT, 1)?;
            on(ffi::IPV6_RECVPKTINFO, 1)?;
            on(ffi::IPV6_CHECKSUM, o.checksum_at.map_or(-1, c_int::from))?;
        } else {
            let on = |name, value| set_int(b, ffi::IPPROTO_IP, name, value);
            let to = to_interface(index);
            set_octets(b, ffi::IPPROTO_IP, ffi::IP_MULTICAST_IF, &to)?;
            on(ffi::IP_TOS, tos)?;
            on(ffi::IP_MULTICAST_TTL, ttl)?;
            on(ffi::IP_MULTICAST_LOOP, 0)?;
            on(ffi::IP_TTL, ttl)?;
            // To the broadcast address, for those that ask for it.
            set_int(b, ffi::SOL_SOCKET, ffi::SO_BROADCAST, 1)?;
        }
        set_priority(b, o.priority)?;
        let socket = RawSocket {
            fd,
            interface: index,
            v6: o.v6,
        };
        for group in o.groups {
            membership(socket.fd.as_fd(), *group, index)?;
        }
        Ok(socket)
    }

    /// Send `payload` to `to`, from `source`.
    ///
    /// # Errors
    /// The `sendmsg(2)` failure.
    pub fn send(&self, source: IpAddr, to: IpAddr, payload: &[u8]) -> io::Result<()> {
        let to = RawAddr::of(match to {
            IpAddr::V4(a) => SocketAddr::V4(SocketAddrV4::new(a, 0)),
            IpAddr::V6(a) => SocketAddr::V6(SocketAddrV6::new(a, 0, 0, self.interface)),
        });
        send_on(&self.fd, (source, self.interface), &to, payload)
    }

    /// Wait until a packet is there, or until `timeout` passes: whether one is.
    ///
    /// # Errors
    /// The `poll(2)` failure.
    pub fn wait(&self, timeout: Duration) -> io::Result<bool> {
        wait(&self.fd, timeout)
    }

    /// The next packet, read into `buf`; `None` for one that is no use, such as one
    /// that was cut.
    ///
    /// # Errors
    /// The `recvmsg(2)` failure.
    #[allow(unsafe_code, reason = "FFI call with borrowed buffers")]
    pub fn receive<'a>(&self, buf: &'a mut [u8]) -> io::Result<Option<Packet<'a>>> {
        let mut from = ffi::sockaddr_storage { octets: [0; 128] };
        let mut control = [0usize; 16];
        let mut iov = ffi::iovec {
            iov_base: buf.as_mut_ptr().cast::<c_void>(),
            iov_len: buf.len(),
        };
        let mut msg = ffi::msghdr {
            msg_name: (&raw mut from).cast::<c_void>(),
            // invariant: 128.
            msg_namelen: ffi::socklen_t::try_from(size_of_val(&from)).unwrap_or(0),
            msg_iov: &raw mut iov,
            msg_iovlen: 1,
            msg_control: control.as_mut_ptr().cast::<c_void>(),
            msg_controllen: size_of_val(&control),
            msg_flags: 0,
        };
        // SAFETY: the descriptor is borrowed from `self` for the call, so it stays
        // open. `msg` and what it points to, `from`, `control`, `iov` and `buf`, live
        // until the call returns and are not used otherwise meanwhile; each has the
        // length given, which bounds what the kernel writes there. All of them are
        // plain integers, for which any octets are valid.
        let n = unsafe { ffi::recvmsg(self.fd.as_raw_fd(), &raw mut msg, 0) };
        let len = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        let octets = &buf[..len.min(buf.len())];
        if msg.msg_flags & ffi::MSG_TRUNC != 0 {
            return Ok(None);
        }
        if !self.v6 {
            return Ok(parse_ipv4(octets));
        }
        let control: Vec<u8> = control.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let control = control.get(..msg.msg_controllen).unwrap_or_default();
        let (to, ttl) = crate::udp::parse_control(control);
        let from = crate::udp::source(&from.octets).map(|a| a.ip());
        Ok(from.zip(to).map(|(from, to)| Packet {
            from,
            to,
            ttl,
            payload: octets,
        }))
    }
}

/// Have `fd` take the packets for `group` on `interface` as well.
pub(crate) fn membership(fd: BorrowedFd<'_>, group: IpAddr, interface: u32) -> io::Result<()> {
    match group {
        IpAddr::V4(a) => {
            let request = mreqn(a, interface);
            set_octets(fd, ffi::IPPROTO_IP, ffi::IP_ADD_MEMBERSHIP, &request)
        }
        // `struct ipv6_mreq`, <linux/in6.h>: the group and the interface.
        IpAddr::V6(a) => {
            let mut request = a.octets().to_vec();
            request.extend_from_slice(&interface.to_ne_bytes());
            set_octets(fd, ffi::IPPROTO_IPV6, ffi::IPV6_ADD_MEMBERSHIP, &request)
        }
    }
}

/// Ask for a receive buffer of `octets`: without `CAP_NET_ADMIN` there is no more than the
/// system allows everybody.
pub(crate) fn set_receive_buffer(fd: BorrowedFd<'_>, octets: c_int) -> io::Result<()> {
    if set_int(fd, ffi::SOL_SOCKET, ffi::SO_RCVBUFFORCE, octets).is_err() {
        set_int(fd, ffi::SOL_SOCKET, ffi::SO_RCVBUF, octets)?;
    }
    Ok(())
}

/// Have what goes out of `fd` have `priority` within this host. More than 6 takes
/// `CAP_NET_ADMIN`, and becomes 6 without (`socket(7)`). This comes after the DS field, which
/// sets it as well (`ip(7)`, `IP_TOS`).
pub(crate) fn set_priority(fd: BorrowedFd<'_>, priority: u32) -> io::Result<()> {
    let priority = c_int::try_from(priority).map_err(|_| io::ErrorKind::InvalidInput)?;
    let prefer = |priority| set_int(fd, ffi::SOL_SOCKET, ffi::SO_PRIORITY, priority);
    prefer(priority).or_else(|_| prefer(priority.min(6)))
}

/// Send `payload` to `to` on the socket `fd`, from an address on an interface.
#[allow(unsafe_code, reason = "FFI call with borrowed buffers")]
pub(crate) fn send_on(
    fd: &OwnedFd,
    (source, interface): (IpAddr, u32),
    to: &RawAddr,
    payload: &[u8],
) -> io::Result<()> {
    let mut control = source_message(source, interface);
    let mut iov = ffi::iovec {
        iov_base: payload.as_ptr().cast_mut().cast::<c_void>(),
        iov_len: payload.len(),
    };
    let msg = ffi::msghdr {
        msg_name: to.as_ptr().cast_mut().cast::<c_void>(),
        msg_namelen: to.len(),
        msg_iov: &raw mut iov,
        msg_iovlen: 1,
        msg_control: control.as_mut_ptr().cast::<c_void>(),
        msg_controllen: size_of_val(&control[..]),
        msg_flags: 0,
    };
    // SAFETY: the descriptor is borrowed for the call, so it stays open. `msg` and what it
    // points to, `to`, `control`, `iov` and `payload`, live until the call returns, each with
    // the length given. The kernel reads them and writes to none, though the types have mutable
    // pointers.
    let sent = unsafe { ffi::sendmsg(fd.as_raw_fd(), &raw const msg, 0) };
    match usize::try_from(sent) {
        Ok(n) if n == payload.len() => Ok(()),
        Ok(_) => Err(io::ErrorKind::WriteZero.into()),
        Err(_) => Err(io::Error::last_os_error()),
    }
}

/// An IPv4 packet with its header, as a raw socket gets it (RFC 791 §3.1).
fn parse_ipv4(octets: &[u8]) -> Option<Packet<'_>> {
    let header = octets.first_chunk::<20>()?;
    let address =
        |at: usize| Ipv4Addr::new(header[at], header[at + 1], header[at + 2], header[at + 3]);
    let words = usize::from(header[0] & 0xf);
    Some(Packet {
        from: address(12).into(),
        to: address(16).into(),
        ttl: Some(header[8]),
        payload: octets.get(words.max(5) * 4..)?,
    })
}

/// `struct ip_mreqn`, `<linux/in.h>`: the group, an address and the interface.
fn mreqn(group: Ipv4Addr, interface: u32) -> [u8; 12] {
    let mut out = [0; 12];
    out[..4].copy_from_slice(&group.octets());
    out[8..].copy_from_slice(&interface.to_ne_bytes());
    out
}

/// A `struct ip_mreqn` for whatever goes out of `interface`.
pub(crate) fn to_interface(interface: u32) -> [u8; 12] {
    mreqn(Ipv4Addr::UNSPECIFIED, interface)
}

/// The control message that says where a packet comes from: `IP_PKTINFO` with a
/// `struct in_pktinfo`, or `IPV6_PKTINFO` with a `struct in6_pktinfo` (`ip(7)`,
/// `ipv6(7)`), after a `struct cmsghdr`, in whole words (`cmsg(3)`).
fn source_message(source: IpAddr, interface: u32) -> Vec<usize> {
    const WORD: usize = size_of::<usize>();
    let (level, kind, data) = match source {
        IpAddr::V4(a) => {
            let mut data = interface.to_ne_bytes().to_vec();
            data.extend_from_slice(&a.octets());
            data.extend_from_slice(&[0; 4]);
            (ffi::IPPROTO_IP, ffi::IP_PKTINFO, data)
        }
        IpAddr::V6(a) => {
            let mut data = a.octets().to_vec();
            data.extend_from_slice(&interface.to_ne_bytes());
            (ffi::IPPROTO_IPV6, ffi::IPV6_PKTINFO, data)
        }
    };
    let mut out = (WORD + 8 + data.len()).to_ne_bytes().to_vec();
    out.extend_from_slice(&level.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&data);
    out.resize(out.len().next_multiple_of(WORD), 0);
    let words = out.as_chunks::<WORD>().0;
    words.iter().map(|w| usize::from_ne_bytes(*w)).collect()
}

/// Wait until `fd` has something to read, or until `timeout` passes: whether it has.
#[allow(unsafe_code, reason = "FFI call with a borrowed pollfd")]
pub(crate) fn wait(fd: &OwnedFd, timeout: Duration) -> io::Result<bool> {
    let mut pfd = ffi::pollfd {
        fd: fd.as_raw_fd(),
        events: ffi::POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` lives on this frame for the call and is the one entry the
    // count says; the descriptor is borrowed for the call, so it stays open.
    let rc = unsafe { ffi::poll(&raw mut pfd, 1, poll_millis(timeout)) };
    if rc < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::Interrupted {
            Ok(false)
        } else {
            Err(e)
        };
    }
    Ok(rc > 0)
}

/// `socket(family, kind | SOCK_CLOEXEC, protocol)`.
#[allow(unsafe_code, reason = "FFI call with integer arguments")]
pub(crate) fn socket(family: c_int, kind: c_int, protocol: c_int) -> io::Result<OwnedFd> {
    // SAFETY: plain integer arguments; the result is checked before use.
    let raw = unsafe { ffi::socket(family, kind | ffi::SOCK_CLOEXEC, protocol) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a freshly created descriptor nothing else owns; wrapping it at
    // once closes it on every exit path.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// `setsockopt(fd, level, name, value, sizeof(value))`.
#[allow(unsafe_code, reason = "FFI call with a borrowed buffer")]
pub(crate) fn set_octets(fd: impl AsFd, level: c_int, name: c_int, value: &[u8]) -> io::Result<()> {
    let fd = fd.as_fd();
    let len = ffi::socklen_t::try_from(value.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: `fd` is borrowed for the whole call, so it stays open; `value` is a
    // live slice of the length given, which the kernel only reads.
    let rc = unsafe {
        ffi::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            value.as_ptr().cast::<c_void>(),
            len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ipv4_header_is_taken_off() {
        let mut packet = vec![0x46, 0xc0, 0, 28, 0, 0, 0, 0, 1, 89, 0, 0];
        packet.extend([192, 0, 2, 1, 224, 0, 0, 5, 1, 1, 1, 1, 2, 1, 0, 48]);
        let got = parse_ipv4(&packet).unwrap();
        assert_eq!(got.from, IpAddr::from([192, 0, 2, 1]));
        assert_eq!(got.to, IpAddr::from([224, 0, 0, 5]));
        assert_eq!(got.ttl, Some(1));
        // After the options, which are a word here.
        assert_eq!(got.payload, [2, 1, 0, 48]);
        assert_eq!(parse_ipv4(&packet[..19]), None);
        assert_eq!(parse_ipv4(&packet[..22]), None);
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn the_source_goes_in_a_control_message() {
        let octets = |a: &str| -> Vec<u8> {
            let words = source_message(a.parse().unwrap(), 7);
            words.iter().flat_map(|w| w.to_ne_bytes()).collect()
        };
        // Read back by the reader of what the kernel sends: the address of a
        // destination is where the source is for IPv6.
        let source: IpAddr = "fe80::1".parse().unwrap();
        assert_eq!(
            crate::udp::parse_control(&octets("fe80::1")),
            (Some(source), None)
        );
        let v4 = octets("192.0.2.1");
        assert_eq!(v4.len(), 32);
        assert_eq!(v4[..8], 28usize.to_ne_bytes());
        assert_eq!(v4[16..28], [7, 0, 0, 0, 192, 0, 2, 1, 0, 0, 0, 0]);
    }

    /// Needs `CAP_NET_RAW`: `unshare -Urn cargo test -p bgpfc-sys -- --ignored`.
    #[test]
    #[ignore = "needs CAP_NET_RAW"]
    #[cfg(not(miri))]
    fn a_packet_to_ourselves_comes_back() {
        let index = crate::interface_index("lo").unwrap();
        let options = RawOptions {
            protocol: 89,
            v6: false,
            interface: Some(("lo", index)),
            groups: &[[224, 0, 0, 5].into()],
            checksum_at: None,
            ttl: 255,
            tos: 0xc0,
            priority: 7,
        };
        let s = RawSocket::open(&options).unwrap();
        let us: IpAddr = [127, 0, 0, 1].into();
        s.send(us, us, b"hello").unwrap();
        assert!(s.wait(Duration::from_secs(5)).unwrap());
        let mut buf = [0; 100];
        let got = s.receive(&mut buf).unwrap().unwrap();
        assert_eq!((got.from, got.to, got.payload), (us, us, &b"hello"[..]));
        assert_eq!(got.ttl, Some(255));
        assert!(!s.wait(Duration::ZERO).unwrap());
    }
}
