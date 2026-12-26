//! What a process is told: of itself, and of each interface.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use bgpfc_wire::prefix::Prefix;

use crate::Kind;
use crate::auth::Auth;

/// Of the process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// For IPv4 or for IPv6.
    pub kind: Kind,
    /// The metric that is out of reach: 16, unless every router has another (RFC 2453 §3.2).
    pub infinity: u8,
    /// How many next hops a route may have, if neighbors are equally near; 0 for one alone, with
    /// the neighbor that says so.
    pub most_hops: usize,
}

/// An address of an interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    /// Ours.
    pub ours: IpAddr,
    /// The network that it is in, or the other end of the link by itself.
    pub network: Prefix,
}

/// Whether an interface is spoken on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Talk {
    /// It is.
    #[default]
    Both,
    /// What others say is heard alone.
    Listens,
}

/// What a neighbor is told of the routes that were learned on its link (RFC 2453 §3.4.3, "a
/// per-interface control").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Horizon {
    /// The same as everybody.
    Open,
    /// Nothing.
    Split,
    /// That there is no way.
    #[default]
    Poison,
}

/// The timers (RFC 2453 §3.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Times {
    /// From one update to the next.
    pub update: Duration,
    /// How long a route holds without one.
    pub timeout: Duration,
    /// How long others are told that a route is gone.
    pub garbage: Duration,
    /// After which an update over a demand circuit is sent again (RFC 2091 §6.3).
    pub retransmit: Duration,
}

impl Default for Times {
    fn default() -> Times {
        Times {
            update: Duration::from_secs(30),
            timeout: Duration::from_mins(3),
            garbage: Duration::from_mins(2),
            // NOTE(interop): RFC 2091 §6.3 has 5 seconds as "appropriate", and BIRD 1.
            retransmit: Duration::from_secs(1),
        }
    }
}

/// What of packets is looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checks {
    /// Packets of another version than ours are dropped.
    pub version: bool,
    /// So are entries of version 1 with something where zeros have to be (RFC 1058 §3.4.2).
    pub zeros: bool,
    /// So are packets that a router has passed on, by their TTL (RFC 2080 §2.4.2, RFC 5082).
    pub ttl: bool,
}

/// Of an interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceConfig {
    /// The kernel's number of it.
    pub index: u32,
    /// Its name.
    pub name: String,
    /// It can be used now.
    pub is_up: bool,
    /// What packets come from.
    pub source: IpAddr,
    /// Its addresses.
    pub addresses: Vec<Address>,
    /// Where updates for everybody go: the group, the network's broadcast address or a
    /// neighbor; and the port, which is ours as well.
    pub to: SocketAddr,
    /// The version that is sent.
    pub version: u8,
    /// What it adds to the metric of the routes from it.
    pub metric: u8,
    /// The share of the traffic that goes this way among others, as of
    /// [`Hop::weight`](crate::Hop::weight).
    pub weight: u16,
    /// Whether it is spoken on.
    pub talk: Talk,
    /// What is told of its own routes.
    pub horizon: Horizon,
    /// Nothing is said while nothing changes, and what is said is acknowledged (RFC 2091).
    pub demand: bool,
    /// What is checked.
    pub checks: Checks,
    /// The timers.
    pub times: Times,
    /// The octets that a packet may have, after the UDP header.
    pub room: usize,
    /// How packets are authenticated.
    pub auth: Auth,
}

impl InterfaceConfig {
    /// Whether `addr` is a host on one of the networks of the interface, and not we.
    #[must_use]
    pub fn is_neighbor(&self, addr: IpAddr) -> bool {
        if self.is_ours(addr) || Prefix::host(addr).is_bogus() && !is_link_local(addr) {
            return false;
        }
        self.addresses.iter().any(|a| {
            // Neither the network nor its broadcast address is a host.
            let is_host = match (addr, a.network) {
                (IpAddr::V4(addr), Prefix::V4 { addr: net, len }) if len < 31 => {
                    addr != net && addr.to_bits() != net.to_bits() | u32::MAX >> len
                }
                _ => true,
            };
            a.network.covers(addr) && is_host
        })
    }

    /// Whether `addr` is ours.
    #[must_use]
    pub fn is_ours(&self, addr: IpAddr) -> bool {
        addr == self.source || self.addresses.iter().any(|a| a.ours == addr)
    }

    /// Whether going from `old` to this is no change but a new beginning.
    pub(crate) fn begins_anew(&self, old: &InterfaceConfig) -> bool {
        (self.source, self.to, self.demand) != (old.source, old.to, old.demand)
    }
}

/// Whether `addr` holds on its link alone.
pub(crate) fn is_link_local(addr: IpAddr) -> bool {
    matches!(addr, IpAddr::V6(a) if a.is_unicast_link_local())
}
