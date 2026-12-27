//! Packets as in the figures of the RFCs, and simulated networks.

// Miri would take hours for these, and what is worth its time is where octets are read.
#[cfg(not(miri))]
mod demand;
#[cfg(not(miri))]
mod net;
mod packets;
mod refused;
#[cfg(not(miri))]
mod routes;

use std::net::{IpAddr, SocketAddr};

use bgpfc_wire::prefix::Prefix;

use crate::config::{Checks, Horizon, InterfaceConfig, Talk, Times};
use crate::{Auth, Kind};

fn ip(a: &str) -> IpAddr {
    a.parse().unwrap()
}

fn net(p: &str) -> Prefix {
    p.parse().unwrap()
}

/// What an interface has by default.
fn usual(kind: Kind) -> InterfaceConfig {
    InterfaceConfig {
        index: 0,
        name: String::new(),
        is_up: true,
        source: IpAddr::from([0; 4]),
        addresses: Vec::new(),
        to: SocketAddr::new(kind.group(), kind.port()),
        version: if kind == Kind::Rip { 2 } else { 1 },
        metric: 1,
        weight: 1,
        talk: Talk::Both,
        horizon: Horizon::Poison,
        demand: false,
        checks: Checks {
            version: false,
            zeros: true,
            ttl: false,
        },
        times: Times::default(),
        room: 504,
        auth: Auth::None,
    }
}
