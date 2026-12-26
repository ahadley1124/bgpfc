//! UDP on one interface, for the routing protocols that run over it: to a group or to the
//! broadcast address of the network, and from a port of its own that others have on other
//! interfaces (`ip(7)`, `ipv6(7)`, `udp(7)`).
//!
//! Opening one takes `CAP_NET_RAW`, and `CAP_NET_BIND_SERVICE` for a port below 1024; what is
//! open stays usable without them.

use std::ffi::c_int;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

use crate::connect::{RawAddr, bind, bind_to_device, datagram_socket};
use crate::ffi;
use crate::raw::{BUFFER, membership, set_octets, set_receive_buffer, to_interface, wait};
use crate::tcp::set_int;
use crate::udp::{Datagram, receive_on};

/// How to open a [`LinkUdp`].
#[derive(Clone, Copy, Debug)]
pub struct LinkUdpOptions<'a> {
    /// The interface, by name and number.
    pub interface: (&'a str, u32),
    /// The port, on which others may have a socket for other interfaces.
    pub port: u16,
    /// For IPv6, or for IPv4.
    pub v6: bool,
    /// The group to join, or none for a socket that sends to the broadcast address.
    pub group: Option<IpAddr>,
    /// The TTL or hop limit of what is sent.
    pub ttl: u8,
    /// The DS field or traffic class of it.
    pub tos: u8,
    /// Its priority within this host (`SO_PRIORITY`). More than 6 takes `CAP_NET_ADMIN`, or since
    /// Linux 5.17 `CAP_NET_RAW`; without it is 6.
    pub priority: u32,
}

/// A UDP socket on one interface.
#[derive(Debug)]
pub struct LinkUdp {
    fd: OwnedFd,
    interface: u32,
}

impl LinkUdp {
    /// Open one, which does not hear itself.
    ///
    /// # Errors
    /// The `socket(2)`, `setsockopt(2)` or `bind(2)` failure.
    pub fn open(o: &LinkUdpOptions<'_>) -> io::Result<LinkUdp> {
        let (name, index) = o.interface;
        let any: IpAddr = if o.v6 {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        };
        let addr = RawAddr::of(SocketAddr::new(any, o.port));
        let fd = datagram_socket(addr.family())?;
        let b = fd.as_fd();
        bind_to_device(b, name)?;
        set_receive_buffer(b, BUFFER)?;
        let (tos, ttl) = (c_int::from(o.tos), c_int::from(o.ttl));
        if o.v6 {
            let number = c_int::try_from(index).map_err(|_| io::ErrorKind::InvalidInput)?;
            for (option, value) in [
                (ffi::IPV6_V6ONLY, 1),
                (ffi::IPV6_TCLASS, tos),
                (ffi::IPV6_MULTICAST_IF, number),
                (ffi::IPV6_MULTICAST_HOPS, ttl),
                (ffi::IPV6_MULTICAST_LOOP, 0),
                (ffi::IPV6_UNICAST_HOPS, ttl),
                (ffi::IPV6_RECVHOPLIMIT, 1),
                (ffi::IPV6_RECVPKTINFO, 1),
            ] {
                set_int(b, ffi::IPPROTO_IPV6, option, value)?;
            }
        } else {
            let on = to_interface(index);
            set_octets(b, ffi::IPPROTO_IP, ffi::IP_MULTICAST_IF, &on)?;
            for (option, value) in [
                (ffi::IP_TOS, tos),
                (ffi::IP_MULTICAST_TTL, ttl),
                (ffi::IP_MULTICAST_LOOP, 0),
                (ffi::IP_TTL, ttl),
                (ffi::IP_RECVTTL, 1),
                (ffi::IP_PKTINFO, 1),
            ] {
                set_int(b, ffi::IPPROTO_IP, option, value)?;
            }
        }
        // After the DS field, which sets it as well (`ip(7)`, `IP_TOS`).
        let priority = c_int::try_from(o.priority).map_err(|_| io::ErrorKind::InvalidInput)?;
        let prefer = |priority| set_int(b, ffi::SOL_SOCKET, ffi::SO_PRIORITY, priority);
        prefer(priority).or_else(|_| prefer(priority.min(6)))?;
        match o.group {
            Some(group) => membership(b, group, index)?,
            None => set_int(b, ffi::SOL_SOCKET, ffi::SO_BROADCAST, 1)?,
        }
        bind(b, &addr)?;
        Ok(LinkUdp {
            fd,
            interface: index,
        })
    }

    /// Send `payload` to `to`, from `source` and the socket's port.
    ///
    /// # Errors
    /// The `sendmsg(2)` failure.
    pub fn send(&self, source: IpAddr, to: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let to = match to {
            SocketAddr::V6(a) => {
                SocketAddrV6::new(*a.ip(), a.port(), a.flowinfo(), self.interface).into()
            }
            SocketAddr::V4(_) => to,
        };
        crate::raw::send_on(
            &self.fd,
            (source, self.interface),
            &RawAddr::of(to),
            payload,
        )
    }

    /// Wait until a datagram is there, or until `timeout` passes: whether one is.
    ///
    /// # Errors
    /// The `poll(2)` failure.
    pub fn wait(&self, timeout: Duration) -> io::Result<bool> {
        wait(&self.fd, timeout)
    }

    /// The next datagram, read into `buf`.
    ///
    /// # Errors
    /// The `recvmsg(2)` failure.
    pub fn receive(&self, buf: &mut [u8]) -> io::Result<Datagram> {
        receive_on(self.fd.as_fd(), buf)
    }
}

#[cfg(test)]
#[cfg(not(miri))]
mod tests {
    use super::*;

    /// Needs `CAP_NET_RAW`: `unshare -Urn cargo test -p bgpfc-sys -- --ignored`.
    #[test]
    #[ignore = "needs CAP_NET_RAW"]
    fn a_datagram_to_ourselves_comes_back() {
        let index = crate::interface_index("lo").unwrap();
        for group in [Some([224, 0, 0, 9].into()), None] {
            let options = LinkUdpOptions {
                interface: ("lo", index),
                port: 15_520,
                v6: false,
                group,
                ttl: 255,
                tos: 0xc0,
                priority: 7,
            };
            let s = LinkUdp::open(&options).unwrap();
            let us: IpAddr = [127, 0, 0, 1].into();
            s.send(us, SocketAddr::new(us, 15_520), b"hello").unwrap();
            assert!(s.wait(Duration::from_secs(5)).unwrap());
            let mut buf = [0; 100];
            let got = s.receive(&mut buf).unwrap();
            assert_eq!(got.from, SocketAddr::new(us, 15_520));
            assert_eq!((got.to, got.ttl, got.is_cut), (Some(us), Some(255), false));
            assert_eq!(&buf[..got.len], b"hello");
            assert!(!s.wait(Duration::ZERO).unwrap());
            // More than there is room for.
            s.send(us, SocketAddr::new(us, 15_520), b"hello").unwrap();
            assert!(s.receive(&mut buf[..2]).unwrap().is_cut);
        }
    }
}
