//! OSPF: how the routers of a network find the shortest ways in it. Version 2 for
//! IPv4, and version 3 for IPv6 and, as RFC 5838 has it, for IPv4 too.
//!
//! Pure protocol logic: no sockets and no clock. `bgpfc-igpd` runs it. Both
//! versions share everything but the layout of packets and LSAs, and where the
//! addresses are.
//!
//! Not here: links of kinds that few have (NBMA, point-to-multipoint), virtual
//! links (RFC 2328 §15), and demand circuits.
//!
//! Implements: RFC 2328; RFC 5340; RFC 3101 (not-so-stubby areas); RFC 5709 and
//! RFC 7166 (authentication); RFC 5838 (address families in version 3); RFC 5250
//! (opaque LSAs are passed on); RFC 3509 §2.2 (what a border router is); RFC 6987
//! (stub routers); RFC 8405 (when to calculate).
#![forbid(unsafe_code)]

pub mod auth;
pub mod body;
pub mod config;
mod db;
pub mod engine;
mod exchange;
mod flood;
pub mod interface;
pub mod lsa;
pub mod neighbor;
mod origin;
pub mod packet;
mod spf;
pub mod table;

use std::fmt;

use bgpfc_wire::reader::Truncated;

pub use config::{
    AreaConfig, AreaKind, Config, End, External, ExternalRange, InterfaceConfig, Kind, Manner,
    Nssa, Range, Stub, Stubnet,
};
pub use engine::{At, Drop, Event, Ospf, Output};
pub use spf::Distances;
pub use table::{Hop, Path, PathKind, Table};

/// A version of OSPF.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Version {
    /// For IPv4 (RFC 2328).
    V2,
    /// For IPv6 (RFC 5340).
    V3,
}

impl Version {
    /// The number in packets.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Version::V2 => 2,
            Version::V3 => 3,
        }
    }
}

/// A packet or LSA that is not laid out as it has to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed")
    }
}

impl std::error::Error for Malformed {}

impl From<Truncated> for Malformed {
    fn from(_: Truncated) -> Malformed {
        Malformed
    }
}

#[cfg(test)]
mod tests;
