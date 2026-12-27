//! The engine as a whole, in networks that are simulated ([`net`]).

use std::net::Ipv4Addr;
#[cfg(not(miri))]
use std::net::{IpAddr, Ipv6Addr};

use bgpfc_wire::prefix::Prefix;

// Simulations take minutes under Miri, and have nothing for it to find: the octets
// are read and written in `packets`.
#[cfg(not(miri))]
mod areas;
#[cfg(not(miri))]
mod helped;
#[cfg(not(miri))]
mod net;
mod packets;
#[cfg(not(miri))]
mod refused;
#[cfg(not(miri))]
mod routes;
#[cfg(not(miri))]
mod virtual_links;

fn p(s: &str) -> Prefix {
    let (addr, len) = s.split_once('/').unwrap();
    Prefix::new(addr.parse().unwrap(), len.parse().unwrap()).unwrap()
}

/// Router `n`: 10.0.0.n.
fn rid(n: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 0, u8::try_from(n).unwrap())
}

#[cfg(not(miri))]
fn link_local(router: usize, link: usize) -> IpAddr {
    let (r, l) = (u16::try_from(router).unwrap(), u16::try_from(link).unwrap());
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, l, r).into()
}
