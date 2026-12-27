//! What a process is told.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use crate::auth::Auth;
use crate::packet::RouterId;

/// The port (RFC 8966 §5).
pub const PORT: u16 = 6696;
/// The group that all routers on a link listen to (§5).
pub const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 6);

/// The process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Who we are.
    pub router: RouterId,
    /// Whether there are routes of IPv4.
    pub ipv4: bool,
    /// And of IPv6.
    pub ipv6: bool,
    /// How long a route that is lost is kept, so that packets for it go nowhere else (§3.5.4).
    pub hold: Duration,
}

/// What the cost of a link is worked out from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkKind {
    /// It is up or down: down with fewer than this many sixteenths of the last Hellos
    /// (§A.2.1).
    Wired(u8),
    /// The more Hellos are lost, the more it costs (§A.2.2).
    Wireless,
}

/// How the time that packets take adds to the cost of a link (RFC 9616 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rtt {
    /// Hellos say when they are sent.
    pub send: bool,
    /// Up to here nothing is added.
    pub min: Duration,
    /// From here on all of [`Rtt::cost`], and a part of it between.
    pub max: Duration,
    /// What is added at most; 0 for nothing.
    pub cost: u16,
    /// How much a new sample counts, in parts of 256 (§4.1).
    pub decay: u16,
}

/// An interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceConfig {
    /// Its number.
    pub index: u32,
    /// Its name.
    pub name: String,
    /// Our link-local address on it, which packets go out from.
    pub source: Ipv6Addr,
    /// Whether there is a link: without one what is known of the neighbors is kept.
    pub up: bool,
    /// What kind of a link.
    pub kind: LinkKind,
    /// What it costs to receive over it.
    pub rxcost: u16,
    /// How often there is a Hello.
    pub hello: Duration,
    /// And how often all routes are told of.
    pub update: Duration,
    /// The port of all routers on it.
    pub port: u16,
    /// The next hop of our routes of IPv4.
    pub next_hop_v4: Option<Ipv4Addr>,
    /// And of IPv6.
    pub next_hop_v6: Ipv6Addr,
    /// The latter for IPv4 as well, even if there is one of IPv4.
    pub prefer_v6: bool,
    /// Whether there are routes of IPv4 with a next hop of IPv6 (RFC 9229).
    pub extended: bool,
    /// The octets of a packet at most, without the headers of UDP and IPv6.
    pub most: usize,
    /// What the time that packets take does.
    pub rtt: Rtt,
    /// How packets are authenticated.
    pub auth: Option<Auth>,
}
