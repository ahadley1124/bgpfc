//! What std's [`TcpListener`] cannot say about the connections it takes: the
//! TTL and the DSCP its SYN-ACKs leave with, the TTL a connection's SYN
//! came with, and the VRF that it listens in.
//!
//! The TTLs are for GTSM (RFC 5082 §3) on a listener that serves neighbors with
//! and without it. A neighbor that takes only packets sent with TTL 255
//! drops a SYN-ACK sent with less, and the SYN-ACK leaves with the
//! *listener's* TTL, before the connection is accepted. And a lowest TTL set
//! on the accepted connection ([`set_min_ttl`](crate::set_min_ttl)) comes too
//! late for the SYN, which the kernel keeps for us instead (`TCP_SAVE_SYN`,
//! `TCP_SAVED_SYN`; `tcp(7)`, Linux 4.2).

use std::ffi::{c_int, c_void};
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::num::NonZeroU8;
use std::os::fd::{AsFd, AsRawFd};

use crate::connect::{RawAddr, bind, bind_to_device, free_bind, mark_on, stream_socket};
use crate::ffi;
use crate::tcp::set_int;

/// Listen on `addr` as [`TcpListener::bind`] does, but in the VRF whose interface is `device`
/// (`SO_BINDTODEVICE`), whose addresses are apart from those of all others, if there is one, and
/// if `free` whether the host has the address or not (`IP_FREEBIND`, `IPV6_FREEBIND`). If
/// `only_v6`, one on every address takes no connections over IPv4 (`IPV6_V6ONLY`), so that
/// another may.
///
/// # Errors
/// The `socket(2)`, `setsockopt(2)`, `bind(2)` or `listen(2)` failure: `ENODEV` for an
/// interface that is not there.
#[expect(unsafe_code, reason = "FFI call with integer arguments")]
pub fn listen_in(
    addr: SocketAddr,
    device: Option<&str>,
    (free, only_v6): (bool, bool),
) -> io::Result<TcpListener> {
    /// Connections that wait to be accepted, as std has it.
    const BACKLOG: c_int = 128;
    let raw = RawAddr::of(addr);
    let fd = stream_socket(raw.family())?;
    if let Some(device) = device {
        bind_to_device(fd.as_fd(), device)?;
    }
    if free {
        free_bind(fd.as_fd(), addr.is_ipv6())?;
    }
    if only_v6 && addr.is_ipv6() {
        set_int(fd.as_fd(), ffi::IPPROTO_IPV6, ffi::IPV6_V6ONLY, 1)?;
    }
    set_int(fd.as_fd(), ffi::SOL_SOCKET, ffi::SO_REUSEADDR, 1)?;
    bind(fd.as_fd(), &raw)?;
    // SAFETY: `fd` is owned here, so it stays open for the call, which has integers alone
    // for arguments.
    if unsafe { ffi::listen(fd.as_raw_fd(), BACKLOG) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(TcpListener::from(fd))
}

/// Send the SYN-ACKs of `listener`, and what its connections send until
/// they are given a TTL of their own, with `ttl`: `IP_TTL`, and on an IPv6
/// listener `IPV6_UNICAST_HOPS` as well, since a dual-stack one answers IPv4
/// neighbors with the IPv4 TTL.
///
/// # Errors
/// The `getsockname(2)` or `setsockopt(2)` failure.
pub fn set_listener_ttl(listener: &TcpListener, ttl: NonZeroU8) -> io::Result<()> {
    let fd = listener.as_fd();
    let value = i32::from(ttl.get());
    if listener.local_addr()?.is_ipv6() {
        set_int(fd, ffi::IPPROTO_IPV6, ffi::IPV6_UNICAST_HOPS, value)?;
    }
    set_int(fd, ffi::IPPROTO_IP, ffi::IP_TTL, value)
}

/// Mark what `listener` sends, its SYN-ACKs, and what its connections send
/// with DSCP CS6 ([`mark_routing_traffic`](crate::mark_routing_traffic)).
///
/// # Errors
/// The `getsockname(2)` or `setsockopt(2)` failure.
pub fn mark_listener(listener: &TcpListener) -> io::Result<()> {
    mark_on(listener.as_fd(), listener.local_addr()?.is_ipv6())
}

/// Keep the SYN of each connection `listener` takes from now on, for
/// [`syn_ttl`] (`TCP_SAVE_SYN`).
///
/// # Errors
/// The `setsockopt(2)` failure.
pub fn save_syns(listener: &TcpListener) -> io::Result<()> {
    set_int(listener.as_fd(), ffi::IPPROTO_TCP, ffi::TCP_SAVE_SYN, 1)
}

/// The TTL or hop limit the SYN of the accepted connection `stream` arrived
/// with; `None` when the kernel kept none: its listener did not
/// [`save_syns`] when the SYN came, or it has been read already, which
/// frees it.
///
/// # Errors
/// The `getsockopt(2)` failure.
#[expect(unsafe_code, reason = "FFI call with a borrowed buffer")]
pub fn syn_ttl(stream: &TcpStream) -> io::Result<Option<u8>> {
    // The network and TCP headers: at most 60 + 60 octets for IPv4, and
    // 40 + 60 for IPv6 without the extension headers a SYN may have.
    let mut syn = [0u8; 512];
    // invariant: 512 fits.
    let mut len = ffi::socklen_t::try_from(syn.len()).unwrap_or(0);
    // SAFETY: `stream` is borrowed for the whole call, so its descriptor
    // stays open; `syn` and `len` live on this frame until the call returns,
    // and `len` says how many bytes `syn` has room for, which bounds what
    // the kernel writes there.
    let rc = unsafe {
        ffi::getsockopt(
            stream.as_fd().as_raw_fd(),
            ffi::IPPROTO_TCP,
            ffi::TCP_SAVED_SYN,
            syn.as_mut_ptr().cast::<c_void>(),
            &raw mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let len = usize::try_from(len).unwrap_or(0);
    Ok(syn.get(..len).and_then(ttl_of))
}

/// The TTL (RFC 791 §3.1, the ninth octet) or hop limit (RFC 8200 §3, the
/// eighth) of the packet that begins with `header`.
fn ttl_of(header: &[u8]) -> Option<u8> {
    match header.first()? >> 4 {
        4 => header.get(8).copied(),
        6 => header.get(7).copied(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ttl_is_where_each_version_of_ip_has_it() {
        let mut v4 = [0u8; 20];
        v4[0] = 0x45;
        v4[8] = 254;
        assert_eq!(ttl_of(&v4), Some(254));
        let mut v6 = [0u8; 40];
        v6[0] = 0x60;
        v6[7] = 255;
        assert_eq!(ttl_of(&v6), Some(255));
        for bad in [&[][..], &[0x45; 8], &[0x60; 7], &[0x50; 40]] {
            assert_eq!(ttl_of(bad), None, "{bad:?}");
        }
    }
}

/// Real sockets: none of this needs a privilege.
#[cfg(all(test, not(miri)))]
mod socket_tests {
    use super::*;

    use std::time::Duration;

    use crate::{TcpConnect, ttl};

    #[test]
    fn one_for_ipv6_alone_leaves_ipv4_to_another() {
        let v4 = TcpListener::bind("0.0.0.0:0").unwrap();
        let port = v4.local_addr().unwrap().port();
        let every = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port));
        let both = listen_in(every, None, (false, false)).unwrap_err();
        if both.raw_os_error() == Some(97) {
            // EAFNOSUPPORT: no IPv6 here.
            return;
        }
        assert_eq!(both.kind(), io::ErrorKind::AddrInUse);
        assert!(listen_in(every, None, (false, true)).is_ok());
    }

    #[test]
    fn an_accepted_connection_tells_the_ttl_of_its_syn() {
        for host in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(listener) = TcpListener::bind(host) else {
                // No IPv6 here.
                continue;
            };
            let to = listener.local_addr().unwrap();
            let connect = |ttl| {
                let c = TcpConnect {
                    ttl: NonZeroU8::new(ttl),
                    min_ttl: None,
                    local: None,
                    device: None,
                    free_bind: false,
                    auth: None,
                };
                let near = c.connect(to, Duration::from_secs(5)).unwrap();
                (near, listener.accept().unwrap().0)
            };
            let (_near, far) = connect(9);
            assert_eq!(syn_ttl(&far).unwrap(), None, "{host}: none kept");
            save_syns(&listener).unwrap();
            for ttl in [1, 64, 255] {
                let (_near, far) = connect(ttl);
                assert_eq!(syn_ttl(&far).unwrap(), Some(ttl), "{host}");
                assert_eq!(syn_ttl(&far).unwrap(), None, "{host}: read once");
            }
        }
    }

    /// An address that this host does not have is one to listen on and to connect from with
    /// `free` alone.
    #[test]
    fn an_address_that_is_not_there_yet() {
        let there = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = there.local_addr().unwrap();
        for host in ["192.0.2.77", "2001:db8::77"] {
            let at = SocketAddr::new(host.parse().unwrap(), 0);
            if at.is_ipv6() && TcpListener::bind("[::1]:0").is_err() {
                // No IPv6 here.
                continue;
            }
            let wrong = listen_in(at, None, (false, false)).unwrap_err();
            assert_eq!(wrong.kind(), io::ErrorKind::AddrNotAvailable, "{host}");
            let listener = listen_in(at, None, (true, false)).unwrap();
            assert_eq!(listener.local_addr().unwrap().ip(), at.ip());
        }
        let connect = |free_bind| {
            let c = TcpConnect {
                local: Some("192.0.2.77".parse().unwrap()),
                free_bind,
                ..TcpConnect::default()
            };
            c.connect(to, Duration::from_millis(100)).unwrap_err()
        };
        assert_eq!(connect(false).kind(), io::ErrorKind::AddrNotAvailable);
        // Only there is no way for the answer.
        assert_ne!(connect(true).kind(), io::ErrorKind::AddrNotAvailable);
    }

    #[test]
    fn a_dual_stack_listener_answers_both_families_with_its_ttl() {
        for host in ["127.0.0.1:0", "[::]:0"] {
            let Ok(listener) = TcpListener::bind(host) else {
                continue;
            };
            set_listener_ttl(&listener, NonZeroU8::MAX).unwrap();
            let port = listener.local_addr().unwrap().port();
            let _near = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let (far, _) = listener.accept().unwrap();
            assert_eq!(ttl(&far).unwrap(), 255, "{host}");
        }
    }
}
