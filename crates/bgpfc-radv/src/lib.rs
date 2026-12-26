//! Router advertisements: a router tells the hosts on its links that it is there, which prefixes
//! they are on, how to get addresses, which routers to prefer for which destinations, and where
//! the name servers are.
//!
//! Pure protocol logic: no sockets, no clock and no randomness but the seed that it is given.
//! `bgpfc-igpd` runs it.
//!
//! Implements: RFC 4861 §6.1 and §6.2 (the router's side); RFC 4191 (preferences and routes);
//! RFC 8106 (name servers and search lists); RFC 9762 (the P flag).
#![forbid(unsafe_code)]

pub mod config;
pub mod engine;
pub mod packet;

pub use config::{Config, Domain, InterfaceConfig, Interval, Lifetime, Options, Own, PrefixInfo};
pub use engine::{Arrived, Event, Interface, Output, Radv};
pub use packet::{Advertisement, Opt, Preference};

#[cfg(test)]
mod tests;
