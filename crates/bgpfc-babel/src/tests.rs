//! The engine as a whole, in networks that are simulated ([`net`]).

use std::net::Ipv6Addr;
use std::time::Duration;

use bgpfc_wire::prefix::Prefix;

use crate::config::PORT;
use crate::{InterfaceConfig, LinkKind, RouterId, Rtt};

mod auth;
mod engine;
// Simulations take minutes under Miri, and have nothing for it to find: the octets are read and
// written in `packets`.
#[cfg(not(miri))]
mod net;
mod packets;
#[cfg(not(miri))]
mod routes;

fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}

/// Router `n`.
fn rid(n: u16) -> RouterId {
    RouterId(0xc000_0200 | u64::from(n))
}

fn link_local(router: u16, link: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, link, router)
}

/// An interface of `router` to `link` as BIRD has one by default.
fn interface(router: u16, link: u16) -> InterfaceConfig {
    let source = link_local(router, link);
    InterfaceConfig {
        index: link.into(),
        name: format!("link{link}"),
        source,
        up: true,
        kind: LinkKind::Wired(12),
        rxcost: 96,
        hello: Duration::from_secs(4),
        update: Duration::from_secs(16),
        port: PORT,
        next_hop_v4: None,
        next_hop_v6: source,
        prefer_v6: false,
        extended: true,
        most: 1500 - 48,
        rtt: Rtt {
            send: true,
            min: Duration::from_millis(10),
            max: Duration::from_millis(120),
            cost: 0,
            decay: 42,
        },
        auth: None,
    }
}
