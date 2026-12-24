//! The BGP Monitoring Protocol, version 3: the messages in which a router
//! tells a monitoring station of its BGP sessions and of the routes in its
//! RIBs.
//!
//! Pure: messages are appended to a buffer and read from one. The router's
//! side only writes; [`parse`] is for tests, and for whoever builds a
//! station.
//!
//! Implements: RFC 7854 §4 (every message but Route Mirroring), with the
//! Adj-RIB-Out of RFC 8671 and the Loc-RIB of RFC 9069.
#![forbid(unsafe_code)]

mod read;
mod write;

use std::net::{IpAddr, Ipv4Addr};
use std::time::SystemTime;

use bgpfc_wire::types::{AddressFamily, Asn};

pub use read::{BmpError, Message, PerPeer, parse};
pub use write::{
    initiation, loc_rib_down, loc_rib_up, peer_down, peer_up, route_monitoring, statistics,
    termination,
};

/// The version (RFC 7854 §4.1).
pub const VERSION: u8 = 3;
/// Length of the common header (RFC 7854 §4.1): version, length, type.
pub const HEADER_LEN: usize = 6;
/// Length of the per-peer header (RFC 7854 §4.2).
pub const PEER_HEADER_LEN: usize = 42;

/// Message types (RFC 7854 §4.1).
pub mod kind {
    /// Route Monitoring.
    pub const ROUTE_MONITORING: u8 = 0;
    /// Statistics Report.
    pub const STATISTICS: u8 = 1;
    /// Peer Down Notification.
    pub const PEER_DOWN: u8 = 2;
    /// Peer Up Notification.
    pub const PEER_UP: u8 = 3;
    /// Initiation Message.
    pub const INITIATION: u8 = 4;
    /// Termination Message.
    pub const TERMINATION: u8 = 5;
}

/// The flags of a per-peer header.
pub mod flag {
    /// The peer's address is an IPv6 one (RFC 7854 §4.2).
    pub const V: u8 = 0x80;
    /// After policy (RFC 7854 §4.2).
    pub const L: u8 = 0x40;
    /// The `AS_PATH` has two-octet AS numbers (RFC 7854 §4.2).
    pub const A: u8 = 0x20;
    /// The Adj-RIB-Out, and not the Adj-RIB-In (RFC 8671 §4).
    pub const O: u8 = 0x10;
}

/// The name of the one Loc-RIB: "The default value of \"global\" MUST be
/// used for the default Loc-RIB instance" (RFC 9069 §5.2.1).
pub const TABLE_NAME: &str = "global";

/// Whom a message is about, as the per-peer header says (RFC 7854 §4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peer {
    /// A neighbor: peer type 0, Global Instance Peer.
    Neighbor {
        /// Its address.
        addr: IpAddr,
        /// Its AS.
        asn: Asn,
        /// Its BGP Identifier.
        router_id: Ipv4Addr,
    },
    /// This router's Loc-RIB: peer type 3 (RFC 9069 §4.1).
    LocRib {
        /// This router's AS.
        asn: Asn,
        /// Its BGP Identifier.
        router_id: Ipv4Addr,
    },
}

/// The table of a neighbor that a Route Monitoring message is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum View {
    /// The Adj-RIB-In before policy (RFC 7854 §5).
    PrePolicy,
    /// The Adj-RIB-In after policy (RFC 7854 §5).
    PostPolicy,
    /// The Adj-RIB-Out after policy: what the neighbor was sent (RFC 8671
    /// §5.1).
    AdjRibOut,
}

/// What a Route Monitoring message carries, and when it happened.
#[derive(Clone, Copy, Debug)]
pub struct Route<'a> {
    /// The table; no matter for the Loc-RIB.
    pub view: View,
    /// Whether the `AS_PATH` has two-octet AS numbers.
    pub two_octet_as: bool,
    /// When the routes came or went, if that is known.
    pub time: Option<SystemTime>,
    /// A BGP UPDATE with its header.
    pub update: &'a [u8],
}

/// How a session came up (RFC 7854 §4.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// Our address on it.
    pub local: IpAddr,
    /// Our port.
    pub local_port: u16,
    /// The neighbor's port.
    pub remote_port: u16,
    /// The OPEN we sent, with its header.
    pub sent_open: Vec<u8>,
    /// The OPEN we received, with its header.
    pub received_open: Vec<u8>,
}

/// Why a session ended (RFC 7854 §4.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Down {
    /// Reason 1: we ended it with this NOTIFICATION, header and all.
    LocalNotification(Vec<u8>),
    /// Reason 2: we ended it without one, for this event of RFC 4271 §8.1;
    /// 0 for none.
    LocalEvent(u16),
    /// Reason 3: the neighbor ended it with this NOTIFICATION.
    RemoteNotification(Vec<u8>),
    /// Reason 4: the neighbor ended it without one, or the connection
    /// failed.
    RemoteClosed,
    /// Reason 5: the neighbor is no longer monitored, by configuration.
    Deconfigured,
}

/// One statistic (RFC 7854 §4.8, RFC 8671 §6.2). Counters are of 32 bits,
/// "when it wraps around"; gauges are of 64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stat {
    /// A counter: its type and value.
    Counter(u16, u32),
    /// A gauge.
    Gauge(u16, u64),
    /// A gauge for one address family.
    FamilyGauge(u16, AddressFamily, u64),
}

/// The types of the statistics.
pub mod stat {
    /// Prefixes rejected by import policy.
    pub const REJECTED: u16 = 0;
    /// Duplicate announcements.
    pub const DUPLICATE_ANNOUNCEMENTS: u16 = 1;
    /// Updates invalid for a loop in the `CLUSTER_LIST`.
    pub const CLUSTER_LOOPS: u16 = 3;
    /// Updates invalid for a loop in the `AS_PATH`.
    pub const AS_LOOPS: u16 = 4;
    /// Updates invalid for their `ORIGINATOR_ID`.
    pub const ORIGINATOR_LOOPS: u16 = 5;
    /// Routes in the Adj-RIBs-In.
    pub const ADJ_RIB_IN: u16 = 7;
    /// Routes in the Loc-RIB.
    pub const LOC_RIB: u16 = 8;
    /// Routes in the Adj-RIB-In of a family.
    pub const ADJ_RIB_IN_FAMILY: u16 = 9;
    /// Routes in the Loc-RIB of a family.
    pub const LOC_RIB_FAMILY: u16 = 10;
    /// Updates treated as withdrawals (RFC 7606).
    pub const TREATED_AS_WITHDRAW: u16 = 11;
    /// Prefixes treated as withdrawn (RFC 7606).
    pub const PREFIXES_TREATED_AS_WITHDRAW: u16 = 12;
    /// Routes in the Adj-RIB-Out after policy (RFC 8671 §6.2).
    pub const ADJ_RIB_OUT: u16 = 15;
    /// Routes in the Adj-RIB-Out of a family after policy (RFC 8671 §6.2).
    pub const ADJ_RIB_OUT_FAMILY: u16 = 17;
}

/// Why we end the BMP session (RFC 7854 §4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Termination {
    /// Reason 0: administratively closed; it may be opened again.
    Closed,
    /// Reason 1: unspecified.
    Unspecified,
    /// Reason 2: out of resources.
    OutOfResources,
    /// Reason 3: redundant connection.
    Redundant,
    /// Reason 4: permanently administratively closed.
    PermanentlyClosed,
}

impl Termination {
    /// The code on the wire.
    #[must_use]
    pub fn code(self) -> u16 {
        match self {
            Termination::Closed => 0,
            Termination::Unspecified => 1,
            Termination::OutOfResources => 2,
            Termination::Redundant => 3,
            Termination::PermanentlyClosed => 4,
        }
    }
}

#[cfg(test)]
mod tests;
