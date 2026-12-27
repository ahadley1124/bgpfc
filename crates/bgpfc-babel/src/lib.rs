//! Babel (RFC 8966): a distance-vector protocol without loops. A router takes a route only if
//! it is nearer than what it has itself told others of ever since, and else asks the source for
//! a newer one.
//!
//! Pure protocol logic: no sockets, no clock and no source of randomness. `bgpfc-igpd` runs it.
//! What comes back from the table that all routes go to is what others are told of, as in BIRD
//! ([`engine::Babel::tell`]).
//!
//! Not here: routes by the source of packets (RFC 9079), which is why TLVs that have one are
//! ignored, and transport over IPv4.
//!
//! Implements: RFC 8966; RFC 8967 (authentication); RFC 9229 (routes of IPv4 with a next hop of
//! IPv6); RFC 9616 (costs by the time that packets take).
#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod engine;
mod handle;
pub mod neighbor;
pub mod packet;
mod send;
pub mod table;

pub use config::{Config, InterfaceConfig, LinkKind, Rtt};
pub use engine::{Babel, Between, Event, Found, Output, Route, Told};
pub use packet::{INFINITY, RouterId};

#[cfg(test)]
mod tests;
