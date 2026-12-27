//! A raw socket for the `ICMPv6` of routers on one interface: it sends router advertisements and
//! hears solicitations and the advertisements of others (`ipv6(7)`, `raw(7)`; RFC 3542 §3.2, whose
//! filter leaves everything else out).
//!
//! Opening one takes `CAP_NET_RAW`; what is open stays usable without it.

use std::ffi::c_int;
use std::io;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

use crate::connect::RawAddr;
use crate::ffi;
use crate::raw::{membership, send_on, set_octets, socket, wait};
use crate::tcp::set_int;
use crate::udp::{Datagram, receive_on};

/// All routers of a link (RFC 4291 §2.7.1).
const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
/// `ND_ROUTER_SOLICIT` and `ND_ROUTER_ADVERT` (RFC 4861 §4.1, §4.2).
const HEARD: [u8; 2] = [133, 134];

/// The socket.
#[derive(Debug)]
pub struct RouterSocket {
    fd: OwnedFd,
    interface: u32,
}

/// `struct icmp6_filter`, `<linux/icmpv6.h>`: a bit for each type, set for those that are not
/// heard.
fn filter(heard: &[u8]) -> [u8; 32] {
    let mut words = [u32::MAX; 8];
    for kind in heard {
        words[usize::from(kind >> 5)] &= !(1 << (kind & 31));
    }
    let mut out = [0; 32];
    for (to, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *to = word.to_ne_bytes();
    }
    out
}

impl RouterSocket {
    /// Open one on the interface with this name and number, whose packets have the hop limit 255
    /// (RFC 4861 §4.2) and are not heard by the sender itself.
    ///
    /// # Errors
    /// The `socket(2)` or `setsockopt(2)` failure: `EPERM` without `CAP_NET_RAW`.
    pub fn open(name: &str, index: u32) -> io::Result<RouterSocket> {
        let fd = socket(ffi::AF_INET6, ffi::SOCK_RAW, ffi::IPPROTO_ICMPV6)?;
        let b = fd.as_fd();
        set_octets(b, ffi::SOL_SOCKET, ffi::SO_BINDTODEVICE, name.as_bytes())?;
        set_octets(b, ffi::IPPROTO_ICMPV6, ffi::ICMPV6_FILTER, &filter(&HEARD))?;
        let number = c_int::try_from(index).map_err(|_| io::ErrorKind::InvalidInput)?;
        for (option, value) in [
            (ffi::IPV6_MULTICAST_IF, number),
            (ffi::IPV6_MULTICAST_HOPS, 255),
            (ffi::IPV6_MULTICAST_LOOP, 0),
            (ffi::IPV6_UNICAST_HOPS, 255),
            (ffi::IPV6_RECVHOPLIMIT, 1),
            (ffi::IPV6_RECVPKTINFO, 1),
        ] {
            set_int(b, ffi::IPPROTO_IPV6, option, value)?;
        }
        // RFC 4861 §6.2.2: "A router MUST join the all-routers multicast address on an
        // advertising interface."
        membership(b, ALL_ROUTERS.into(), index)?;
        Ok(RouterSocket {
            fd,
            interface: index,
        })
    }

    /// Send `payload`, whose checksum the kernel fills in, to `to` from `source`.
    ///
    /// # Errors
    /// The `sendmsg(2)` failure.
    pub fn send(&self, source: Ipv6Addr, to: Ipv6Addr, payload: &[u8]) -> io::Result<()> {
        let to = RawAddr::of(SocketAddrV6::new(to, 0, 0, self.interface).into());
        send_on(&self.fd, (source.into(), self.interface), &to, payload)
    }

    /// Wait until a packet is there, or until `timeout` passes: whether one is.
    ///
    /// # Errors
    /// The `poll(2)` failure.
    pub fn wait(&self, timeout: Duration) -> io::Result<bool> {
        wait(&self.fd, timeout)
    }

    /// The next packet, read into `buf` from after its IPv6 header.
    ///
    /// # Errors
    /// The `recvmsg(2)` failure.
    pub fn receive(&self, buf: &mut [u8]) -> io::Result<Datagram> {
        receive_on(self.fd.as_fd(), buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_filter_leaves_two_types() {
        let filter = filter(&HEARD);
        let is_blocked = |kind: usize| {
            let word: [u8; 4] = filter[kind / 32 * 4..][..4].try_into().unwrap();
            u32::from_ne_bytes(word) & 1 << (kind % 32) != 0
        };
        let heard: Vec<usize> = (0..256).filter(|k| !is_blocked(*k)).collect();
        assert_eq!(heard, [133, 134]);
    }

    /// Needs `CAP_NET_RAW` and a kernel with IPv6.
    #[test]
    #[ignore = "needs CAP_NET_RAW"]
    #[cfg(not(miri))]
    fn an_advertisement_to_ourselves_comes_back() {
        let index = crate::interface_index("lo").unwrap();
        let s = match RouterSocket::open("lo", index) {
            Ok(s) => s,
            Err(e) => {
                assert!(!std::path::Path::new("/proc/net/if_inet6").exists(), "{e}");
                return;
            }
        };
        let us = Ipv6Addr::LOCALHOST;
        // One that is not heard, and one that is.
        s.send(us, us, &[128, 0, 0, 0, 1, 1, 1, 1]).unwrap();
        s.send(us, us, &[134, 0, 0, 0, 1, 1, 1, 1]).unwrap();
        assert!(s.wait(Duration::from_secs(5)).unwrap());
        let mut buf = [0; 100];
        let got = s.receive(&mut buf).unwrap();
        assert_eq!((got.len, buf[0], got.ttl), (8, 134, Some(255)));
        assert_eq!(got.from.ip(), us);
    }
}
