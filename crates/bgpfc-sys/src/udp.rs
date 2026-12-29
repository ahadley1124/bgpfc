//! UDP sockets that say more of a datagram than std's [`UdpSocket`] does:
//! the TTL or hop limit it came with, and the address of ours it was sent
//! to. BFD needs both (RFC 5881 §5: a single-hop packet arrives with 255; RFC
//! 5883 §4.1: sessions are told apart by both addresses).
//!
//! The kernel hands them over as control messages (`recvmsg(2)`, `cmsg(3)`,
//! `ip(7)`, `ipv6(7)`).

use std::ffi::{c_int, c_void};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::num::NonZeroU8;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::time::Duration;

use crate::connect::{RawAddr, bind, bind_to_device, datagram_socket, set_ttl_on};
use crate::ffi;
use crate::tcp::set_int;

/// Room for the control messages asked for, aligned as a `cmsghdr`: 24
/// octets for the TTL, 32 or 40 for the address.
type ControlBuffer = [usize; 16];

/// A socket that waits for datagrams to a port.
#[derive(Debug)]
pub struct UdpReceiver(UdpSocket);

/// What is known of a datagram received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Datagram {
    /// How much of the buffer it fills; what did not fit is lost.
    pub len: usize,
    /// Who sent it.
    pub from: SocketAddr,
    /// Which address of ours it was sent to.
    pub to: Option<IpAddr>,
    /// The TTL or hop limit it arrived with.
    pub ttl: Option<u8>,
    /// Whether some of it did not fit.
    pub is_cut: bool,
}

impl UdpReceiver {
    /// Take the datagrams to `addr`; an unspecified IPv6 address takes
    /// those of IPv6 alone, so that IPv4 can have a socket of its own. With a
    /// `device`, that of a VRF, those of the VRF alone.
    ///
    /// # Errors
    /// The `socket(2)`, `setsockopt(2)` or `bind(2)` failure.
    pub fn bind(addr: SocketAddr, device: Option<&str>) -> io::Result<UdpReceiver> {
        let raw = RawAddr::of(addr);
        let fd = datagram_socket(raw.family())?;
        if let Some(device) = device {
            bind_to_device(fd.as_fd(), device)?;
        }
        let on = |level, name| set_int(fd.as_fd(), level, name, 1);
        if addr.is_ipv6() {
            on(ffi::IPPROTO_IPV6, ffi::IPV6_V6ONLY)?;
            on(ffi::IPPROTO_IPV6, ffi::IPV6_RECVHOPLIMIT)?;
            on(ffi::IPPROTO_IPV6, ffi::IPV6_RECVPKTINFO)?;
        } else {
            on(ffi::IPPROTO_IP, ffi::IP_RECVTTL)?;
            on(ffi::IPPROTO_IP, ffi::IP_PKTINFO)?;
        }
        bind(fd.as_fd(), &raw)?;
        Ok(UdpReceiver(UdpSocket::from(fd)))
    }

    /// The address it is bound to.
    ///
    /// # Errors
    /// The `getsockname(2)` failure.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    /// How long [`UdpReceiver::recv`] waits before it fails with
    /// [`io::ErrorKind::WouldBlock`]; for ever with `None`.
    ///
    /// # Errors
    /// The `setsockopt(2)` failure, or a timeout of zero.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(timeout)
    }

    /// Wait for a datagram and put its payload into `buf`.
    ///
    /// # Errors
    /// The `recvmsg(2)` failure.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Datagram> {
        receive_on(self.0.as_fd(), buf)
    }
}

/// Wait for a datagram on the socket `fd`, which asks for the control messages that
/// [`parse_control`] reads, and put its payload into `buf`.
#[expect(unsafe_code, reason = "FFI call with borrowed buffers")]
pub(crate) fn receive_on(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<Datagram> {
    let mut from = ffi::sockaddr_storage { octets: [0; 128] };
    let mut control: ControlBuffer = [0; 16];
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
    // SAFETY: the descriptor is borrowed for the call, so it
    // stays open. `msg` and what it points to, `from`, `control`, `iov`
    // and `buf`, live until the call returns and are not used otherwise
    // meanwhile; each has the length given, which bounds what the kernel
    // writes there. All of them are plain integers, for which any
    // octets are valid.
    let n = unsafe { ffi::recvmsg(fd.as_raw_fd(), &raw mut msg, 0) };
    let len = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
    let octets: Vec<u8> = control.iter().flat_map(|w| w.to_ne_bytes()).collect();
    let (to, ttl) = parse_control(octets.get(..msg.msg_controllen).unwrap_or_default());
    Ok(Datagram {
        len,
        from: source(&from.octets).ok_or(io::ErrorKind::InvalidData)?,
        to,
        ttl,
        is_cut: msg.msg_flags & ffi::MSG_TRUNC != 0,
    })
}

/// A socket that sends datagrams from `local`, all with `ttl` as their TTL
/// or hop limit and `tos` as their DS field, and never blocks. With a `device`,
/// that of a VRF, they are sent there.
///
/// # Errors
/// The failure of `bind(2)`, [`io::ErrorKind::AddrInUse`] for a port in use,
/// or of `setsockopt(2)`.
pub fn udp_sender(
    local: SocketAddr,
    device: Option<&str>,
    ttl: NonZeroU8,
    tos: u8,
) -> io::Result<UdpSocket> {
    let raw = RawAddr::of(local);
    let fd = datagram_socket(raw.family())?;
    if let Some(device) = device {
        bind_to_device(fd.as_fd(), device)?;
    }
    bind(fd.as_fd(), &raw)?;
    let socket = UdpSocket::from(fd);
    socket.set_nonblocking(true)?;
    set_ttl_on(socket.as_fd(), local.ip(), ttl)?;
    let (level, name) = if local.is_ipv6() {
        (ffi::IPPROTO_IPV6, ffi::IPV6_TCLASS)
    } else {
        (ffi::IPPROTO_IP, ffi::IP_TOS)
    };
    set_int(socket.as_fd(), level, name, c_int::from(tos))?;
    Ok(socket)
}

/// The next `N` octets of `b` from `at`.
fn octets<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..)?.first_chunk().copied()
}

/// The address in a `struct sockaddr_in` or `sockaddr_in6`.
pub(crate) fn source(b: &[u8]) -> Option<SocketAddr> {
    let family = c_int::from(ffi::sa_family_t::from_ne_bytes(octets(b, 0)?));
    let port = u16::from_be_bytes(octets(b, 2)?);
    match family {
        ffi::AF_INET => Some((Ipv4Addr::from(octets::<4>(b, 4)?), port).into()),
        ffi::AF_INET6 => Some(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(octets::<16>(b, 8)?),
            port,
            u32::from_be_bytes(octets(b, 4)?),
            u32::from_ne_bytes(octets(b, 24)?),
        ))),
        _ => None,
    }
}

/// The destination address and the TTL in the control messages `b`, each a
/// `struct cmsghdr` and its data, padded to the size of a word (`cmsg(3)`).
pub(crate) fn parse_control(mut b: &[u8]) -> (Option<IpAddr>, Option<u8>) {
    const WORD: usize = size_of::<usize>();
    // `size_t cmsg_len; int cmsg_level; int cmsg_type;`, <bits/socket.h>.
    const HEADER: usize = WORD + 8;
    let (mut to, mut ttl) = (None, None);
    while let Some((len, level, kind)) = octets(b, 0).map(usize::from_ne_bytes).and_then(|len| {
        let int = |at| octets(b, at).map(c_int::from_ne_bytes);
        Some((len, int(WORD)?, int(WORD + 4)?))
    }) {
        // `cmsg_len` counts the header.
        let Some(data) = b.get(HEADER..len) else {
            break;
        };
        let small = |n: c_int| u8::try_from(n).ok();
        match (level, kind) {
            (ffi::IPPROTO_IP, ffi::IP_TTL) | (ffi::IPPROTO_IPV6, ffi::IPV6_HOPLIMIT) => {
                ttl = octets(data, 0).map(c_int::from_ne_bytes).and_then(small);
            }
            // `struct in_pktinfo`: the interface, the local address of the
            // route, and the destination in the header.
            (ffi::IPPROTO_IP, ffi::IP_PKTINFO) => {
                to = octets::<4>(data, 8).map(IpAddr::from);
            }
            // `struct in6_pktinfo`: the destination, and the interface.
            (ffi::IPPROTO_IPV6, ffi::IPV6_PKTINFO) => {
                to = octets::<16>(data, 0).map(IpAddr::from);
            }
            _ => {}
        }
        b = b.get(len.next_multiple_of(WORD)..).unwrap_or_default();
    }
    (to, ttl)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(level: c_int, kind: c_int, data: &[u8]) -> Vec<u8> {
        let mut b = (16 + data.len()).to_ne_bytes().to_vec();
        b.extend_from_slice(&level.to_ne_bytes());
        b.extend_from_slice(&kind.to_ne_bytes());
        b.extend_from_slice(data);
        b.resize(b.len().next_multiple_of(8), 0);
        b
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn control_messages_tell_the_ttl_and_the_destination() {
        let mut b = message(0, 2, &255i32.to_ne_bytes());
        b.extend(message(1, 29, &[7; 16]));
        b.extend(message(0, 8, &[2, 0, 0, 0, 10, 0, 0, 1, 10, 0, 0, 9]));
        let to: IpAddr = "10.0.0.9".parse().unwrap();
        assert_eq!(parse_control(&b), (Some(to), Some(255)));

        let mut data = Ipv6Addr::LOCALHOST.octets().to_vec();
        data.extend_from_slice(&1i32.to_ne_bytes());
        let mut b = message(41, 50, &data);
        b.extend(message(41, 52, &64i32.to_ne_bytes()));
        let to = IpAddr::from(Ipv6Addr::LOCALHOST);
        assert_eq!(parse_control(&b), (Some(to), Some(64)));

        // However it is cut, nothing is made up.
        for n in 0..b.len() {
            let (t, ttl) = parse_control(&b[..n]);
            assert!(t.is_none_or(|t| t == to) && ttl.is_none_or(|t| t == 64));
        }
        assert_eq!(parse_control(&[0; 32]), (None, None), "no length");
        assert_eq!(parse_control(&message(0, 2, &[1])), (None, None));
    }

    #[test]
    fn a_source_address_is_read_in_either_family() {
        let mut b = [0u8; 128];
        b[..2].copy_from_slice(&2u16.to_ne_bytes());
        b[2..8].copy_from_slice(&[0x0e, 0xc8, 10, 1, 2, 3]);
        assert_eq!(source(&b), Some("10.1.2.3:3784".parse().unwrap()));
        b[..2].copy_from_slice(&10u16.to_ne_bytes());
        b[4..24].fill(0);
        b[23] = 1;
        assert_eq!(source(&b), Some("[::1]:3784".parse().unwrap()));
        b[..2].copy_from_slice(&1u16.to_ne_bytes());
        assert_eq!(source(&b), None);
        assert_eq!(source(&[]), None);
    }
}

/// Real sockets: none of this needs a privilege.
#[cfg(all(test, not(miri)))]
mod socket_tests {
    use super::*;

    #[test]
    fn a_datagram_arrives_with_its_ttl_and_both_addresses() {
        for (any, host) in [("0.0.0.0:0", "127.0.0.9"), ("[::]:0", "::1")] {
            let Ok(receiver) = UdpReceiver::bind(any.parse().unwrap(), None) else {
                // No IPv6 here.
                assert!(any.starts_with('['));
                continue;
            };
            receiver
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let port = receiver.local_addr().unwrap().port();
            let host: IpAddr = host.parse().unwrap();
            for ttl in [255, 7] {
                let ttl = NonZeroU8::new(ttl).unwrap();
                let sender = udp_sender(SocketAddr::new(host, 0), None, ttl, 0xc0).unwrap();
                sender.send_to(b"hello", (host, port)).unwrap();
                let mut buf = [0; 64];
                let got = receiver.recv(&mut buf).unwrap();
                assert_eq!(&buf[..got.len], b"hello");
                assert_eq!(got.from, sender.local_addr().unwrap());
                assert_eq!((got.to, got.ttl), (Some(host), Some(ttl.get())));
            }
            let mut short = [0; 2];
            let sender = udp_sender(SocketAddr::new(host, 0), None, NonZeroU8::MIN, 0).unwrap();
            sender.send_to(b"hello", (host, port)).unwrap();
            assert_eq!(receiver.recv(&mut short).unwrap().len, 2);
            receiver
                .set_read_timeout(Some(Duration::from_millis(1)))
                .unwrap();
            let e = receiver.recv(&mut short).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        }
    }

    #[test]
    fn both_families_have_a_socket_on_one_port() {
        let v4 = UdpReceiver::bind("0.0.0.0:0".parse().unwrap(), None).unwrap();
        let port = v4.local_addr().unwrap().port();
        match UdpReceiver::bind(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port), None) {
            Ok(_) => {}
            Err(e) => assert_ne!(e.kind(), io::ErrorKind::AddrInUse, "{e}"),
        }
        let again = UdpReceiver::bind(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port), None);
        assert_eq!(again.unwrap_err().kind(), io::ErrorKind::AddrInUse);
    }
}
