//! IS-IS, which finds the ways inside a network for IPv4 and IPv6 at once.
//!
//! Pure: no sockets and no clock. [`Isis`] is told which circuits are up, what PDU
//! came in and what time it is, and gives back what is to be sent and which routes
//! changed. A daemon does the rest (`bgpfc-igpd`).
//!
//! Implements: ISO 10589, cited by the sections of RFC 1142, which has its text (LANs
//! with a Designated Intermediate System, links of two, levels 1 and 2), as amended by
//! RFC 3719; RFC 1195 (IP); RFC 5301 (host names); RFC 5302 (level 2 to level 1); RFC
//! 5303 (the three-way handshake); RFC 5304 and RFC 5310 (HMAC); RFC 5305 (metrics of
//! 24 and 32 bits, and no others); RFC 5308 (IPv6); RFC 7775 (which route is taken);
//! RFC 5120 (a topology for IPv6 by itself); RFC 6232 and RFC 6233 (purges).
#![forbid(unsafe_code)]

pub mod auth;
mod circuit;
mod config;
mod db;
mod engine;
mod flood;
mod fragment;
mod hello;
mod id;
mod origin;
pub mod pdu;
mod spf;
mod table;
pub mod tlv;

#[cfg(test)]
mod tests;

pub use circuit::{Adjacency, Circuit, State};
pub use config::{CircuitConfig, Config, External, Families, Kind, Leak};
pub use engine::{ALL_LEVEL_1, ALL_LEVEL_2, ALL_ROUTERS, Drop, Event, Isis, Output};
pub use id::{Area, Level, Levels, LspId, Mac, NodeId, SystemId};
pub use table::{Hop, Path, PathKind, Table};
