//! RIP: routers that tell their neighbors how far everything is. Versions 1 and 2 for IPv4,
//! and `RIPng` for IPv6.
//!
//! Pure protocol logic: no sockets, no clock and no randomness but the seed that it is given.
//! `bgpfc-igpd` runs it. All share everything but the layout of the entries in packets.
//!
//! What RIP has learned and what it tells are two things here: [`Rip::route`] has what the
//! neighbors say, and [`Rip::tell`] what the table of this router, which may have better routes
//! from elsewhere, wants them to be told.
//!
//! Implements: RFC 1058; RFC 2453; RFC 2080; RFC 2082 and RFC 4822 (authentication); RFC 2091
//! (triggered RIP for demand circuits).
#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod engine;
mod learn;
pub mod packet;
mod send;
mod table;

pub use auth::{Auth, How, Refused, Secret};
pub use config::{Address, Config, Horizon, InterfaceConfig, Talk, Times};
pub use engine::{Arrived, Drop, Event, Interface, Neighbor, Output, Rip, Told};
pub use table::{Hop, Route};

/// Which protocol of the family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// RIP for IPv4, in either version.
    Rip,
    /// `RIPng` for IPv6 (RFC 2080).
    Ng,
}

impl Kind {
    /// The UDP port (RFC 2453 §3.1, RFC 2080 §2.1).
    #[must_use]
    pub const fn port(self) -> u16 {
        match self {
            Kind::Rip => 520,
            Kind::Ng => 521,
        }
    }

    /// The group that all routers with it are in (RFC 2453 §4.5, RFC 2080 §2.5).
    #[must_use]
    pub const fn group(self) -> std::net::IpAddr {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        match self {
            Kind::Rip => IpAddr::V4(Ipv4Addr::new(224, 0, 0, 9)),
            Kind::Ng => IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 9)),
        }
    }
}

#[cfg(test)]
mod tests;
