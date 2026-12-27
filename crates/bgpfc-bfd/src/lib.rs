//! Bidirectional Forwarding Detection for bgpfc's neighbors: the packets,
//! their authentication, and the sessions with their timers.
//!
//! Pure, like `bgpfc-fsm`: no sockets and no clock. [`Table`] is told what
//! arrived and what time it is, and answers with what to send and which
//! sessions came up or went down; its caller asks it again at
//! [`Table::deadline`].
//!
//! Implements: RFC 5880, asynchronous mode in the active role, without the
//! Echo function and without Demand mode of our own (both optional; a
//! neighbor in Demand mode is obeyed), with Keyed and Meticulous Keyed SHA1
//! authentication (§6.7.4); RFC 5881 §5 (the TTL of single-hop packets); RFC
//! 5883 §4.1 (sessions told apart by their addresses); RFC 5882 §4.2 (which
//! changes are failures).
#![forbid(unsafe_code)]

mod auth;
mod packet;
mod session;
mod table;

pub use auth::{Auth, EVER, Key, Method};
pub use packet::{DecodeError, Diag, Flags, Packet, State};
pub use session::{Change, End, Params, Report};
pub use table::{Arrival, Output, Path, Table};

/// The UDP port of single-hop BFD Control packets (RFC 5881 §4).
pub const PORT: u16 = 3784;
/// The UDP port of multihop BFD Control packets (RFC 5883 §5).
pub const MULTIHOP_PORT: u16 = 4784;
/// The TTL or hop limit packets are sent with, and a single-hop one must
/// arrive with (RFC 5881 §5).
pub const TTL: u8 = 255;

#[cfg(test)]
fn hex(octets: &[u8]) -> String {
    use std::fmt::Write;
    octets.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The configuration of a property test: `cases` cases, and under Miri,
/// which is slow and has no file system, two and no file of failures.
#[cfg(test)]
fn proptest_config(cases: u32) -> proptest::test_runner::Config {
    let config = proptest::test_runner::Config::with_cases(cases);
    if cfg!(miri) {
        proptest::test_runner::Config {
            cases: 2,
            failure_persistence: None,
            ..config
        }
    } else {
        config
    }
}
