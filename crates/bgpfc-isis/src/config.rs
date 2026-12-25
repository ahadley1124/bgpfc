//! What the operator says, as the engine takes it.

use std::net::{Ipv4Addr, Ipv6Addr};

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

use crate::auth::Auth;
use crate::id::{Area, Level, Levels, Mac, SystemId};

/// One IS-IS process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Who we are.
    pub system: SystemId,
    /// The areas that we are in: names of one, at most three (RFC 3719 §3.2).
    pub areas: Vec<Area>,
    /// The levels that we take part in.
    pub levels: Levels,
    /// The families that we route.
    pub families: Families,
    /// Whether IPv6 has a topology of its own (RFC 5120).
    pub multi_topology: bool,
    /// Our name, which others show (RFC 5301).
    pub hostname: String,
    /// An address of ours that goes for the router (RFC 5305 §4.3).
    pub router_id: Option<Ipv4Addr>,
    /// How LSPs and lists of them are authenticated, at level 1 and at level 2.
    pub auth: [Auth; 2],
    /// Which prefixes of level 2 go to level 1 (RFC 5302).
    pub leak: Leak,
    /// How many paths of one cost a route may have.
    pub max_paths: usize,
    /// Whether others are to route around us (RFC 1142 §7.2.8.1, RFC 3787 §4).
    pub overload: bool,
}

/// IPv4, IPv6 or both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Families {
    /// IPv4.
    pub v4: bool,
    /// IPv6.
    pub v6: bool,
}

impl Families {
    /// Whether `afi` is among them.
    #[must_use]
    pub const fn has(self, afi: Afi) -> bool {
        match afi {
            Afi::Ipv4 => self.v4,
            _ => self.v6,
        }
    }
}

/// Prefixes that go from level 2 down to level 1.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Leak {
    /// None, but for the default route that the Attached bit stands for.
    #[default]
    None,
    /// All.
    All,
    /// Those in one of these, that have at least and at most so many bits.
    Only(Vec<(Prefix, u8, u8)>),
}

impl Leak {
    pub(crate) fn has(&self, prefix: &Prefix) -> bool {
        match self {
            Leak::None => false,
            Leak::All => true,
            Leak::Only(all) => all.iter().any(|(within, min, max)| {
                within.contains(prefix) && (*min..=*max).contains(&prefix.prefix_len())
            }),
        }
    }
}

/// What kind of link a circuit is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// One with several routers, one of whom speaks for it.
    Broadcast,
    /// One with two, which may be a LAN all the same (RFC 5309).
    PointToPoint,
    /// One without routers, whose prefixes are told all the same.
    Passive,
}

/// An interface that is up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CircuitConfig {
    /// The kernel's number for it.
    pub index: u32,
    /// Its name.
    pub name: String,
    /// What it is.
    pub kind: Kind,
    /// The levels that it is of.
    pub levels: Levels,
    /// What it costs to send by it, of 24 bits.
    pub metric: u32,
    /// Seconds between hellos.
    pub hello: u16,
    /// How many of them a neighbor may miss.
    pub multiplier: u16,
    /// How much we would be Designated Intermediate System, 127 at most.
    pub priority: u8,
    /// How hellos are authenticated.
    pub auth: Auth,
    /// Octets of the largest PDU: the MTU without the three of LLC.
    pub mtu: u16,
    /// Its address.
    pub mac: Mac,
    /// Our IPv4 addresses, with their prefix lengths.
    pub v4: Vec<(Ipv4Addr, u8)>,
    /// Our IPv6 addresses, but link-local ones.
    pub v6: Vec<(Ipv6Addr, u8)>,
    /// Our link-local address.
    pub link_local: Option<Ipv6Addr>,
}

impl CircuitConfig {
    /// Whether PDUs are sent and taken on it.
    #[must_use]
    pub const fn speaks(&self) -> bool {
        !matches!(self.kind, Kind::Passive)
    }

    /// Whether sessions on it can go on when it becomes `new`.
    pub(crate) fn same_session(&self, new: &CircuitConfig) -> bool {
        let same = CircuitConfig {
            name: new.name.clone(),
            metric: new.metric,
            hello: new.hello,
            multiplier: new.multiplier,
            priority: new.priority,
            auth: new.auth.clone(),
            v4: new.v4.clone(),
            v6: new.v6.clone(),
            link_local: new.link_local,
            ..self.clone()
        };
        same == *new
    }

    /// The networks that it leads to.
    pub(crate) fn prefixes(&self) -> impl Iterator<Item = Prefix> {
        let v4 = self.v4.iter().map(|(a, len)| ((*a).into(), *len));
        let v6 = self.v6.iter().map(|(a, len)| ((*a).into(), *len));
        v4.chain(v6).filter_map(|(a, len)| Prefix::new(a, len))
    }
}

/// A route from outside that we tell, at the highest level that we are of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct External {
    /// The metric.
    pub metric: u32,
    /// The tag (RFC 5130), or 0.
    pub tag: u32,
}

impl Config {
    pub(crate) fn auth(&self, level: Level) -> &Auth {
        &self.auth[level.index()]
    }

    /// The highest level that we are of, where routes from outside go.
    pub(crate) fn top(&self) -> Level {
        if self.levels.has(Level::Two) {
            Level::Two
        } else {
            Level::One
        }
    }
}
