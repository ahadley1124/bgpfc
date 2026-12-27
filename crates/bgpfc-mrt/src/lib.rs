//! The MRT export format: a file of records, each a routing table's
//! contents for one destination, a BGP message, or a change of a session's
//! state. What `RouteViews` and RIPE RIS publish and `bgpdump` reads.
//!
//! Pure: records are built in memory and read from any [`std::io::Read`].
//!
//! Implements: RFC 6396 §2 (the common header), §3 (the extended
//! timestamp), §4.3 (`TABLE_DUMP_V2`: the peer index and the unicast RIB
//! records), §4.4 (`BGP4MP`: messages and state changes); RFC 8050 §3, §4
//! (the subtypes for routes with Path Identifiers).
#![forbid(unsafe_code)]

mod read;
mod write;

use std::net::{IpAddr, Ipv4Addr};

use bgpfc_wire::types::Asn;

pub use read::{MrtError, RawRecord, Record, Records, Rib, RibEntry, next_hop_of, parse_record};
pub use write::{
    EntryTooLong, Message, NewEntry, attributes, message, peer_index, ribs, state_change,
    without_microseconds,
};

/// Length of the common header (RFC 6396 §2): timestamp, type, subtype,
/// length.
pub const HEADER_LEN: usize = 12;

/// MRT types (RFC 6396 §4).
pub mod kind {
    /// `TABLE_DUMP_V2` (§4.3).
    pub const TABLE_DUMP_V2: u16 = 13;
    /// `BGP4MP` (§4.4).
    pub const BGP4MP: u16 = 16;
    /// `BGP4MP_ET`: the same with microseconds (§3).
    pub const BGP4MP_ET: u16 = 17;
}

/// Subtypes of `TABLE_DUMP_V2` (RFC 6396 §4.3, RFC 8050 §5.2).
pub mod table {
    /// `PEER_INDEX_TABLE`.
    pub const PEER_INDEX_TABLE: u16 = 1;
    /// `RIB_IPV4_UNICAST`.
    pub const RIB_IPV4_UNICAST: u16 = 2;
    /// `RIB_IPV6_UNICAST`.
    pub const RIB_IPV6_UNICAST: u16 = 4;
    /// `RIB_IPV4_UNICAST_ADDPATH`.
    pub const RIB_IPV4_UNICAST_ADDPATH: u16 = 8;
    /// `RIB_IPV6_UNICAST_ADDPATH`.
    pub const RIB_IPV6_UNICAST_ADDPATH: u16 = 10;
}

/// Subtypes of `BGP4MP` and `BGP4MP_ET` (RFC 6396 §4.4, RFC 8050 §5.1).
pub mod bgp4mp {
    /// `BGP4MP_MESSAGE`: a message whose `AS_PATH` has two-octet ASNs.
    pub const MESSAGE: u16 = 1;
    /// `BGP4MP_MESSAGE_AS4`.
    pub const MESSAGE_AS4: u16 = 4;
    /// `BGP4MP_STATE_CHANGE_AS4`.
    pub const STATE_CHANGE_AS4: u16 = 5;
    /// `BGP4MP_MESSAGE_ADDPATH`.
    pub const MESSAGE_ADDPATH: u16 = 8;
    /// `BGP4MP_MESSAGE_AS4_ADDPATH`.
    pub const MESSAGE_AS4_ADDPATH: u16 = 9;
}

/// One entry of the `PEER_INDEX_TABLE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The peer's BGP Identifier.
    pub bgp_id: Ipv4Addr,
    /// The peer's address.
    pub addr: IpAddr,
    /// The peer's AS.
    pub asn: Asn,
}

/// The `PEER_INDEX_TABLE` (RFC 6396 §4.3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerIndex {
    /// The collector's BGP Identifier.
    pub collector: Ipv4Addr,
    /// The view name, often empty.
    pub view: String,
    /// The peers, by index.
    pub peers: Vec<Peer>,
}

/// Whose session a `BGP4MP` record is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    /// The peer's AS.
    pub peer_as: Asn,
    /// Ours.
    pub local_as: Asn,
    /// The peer's address.
    pub peer: IpAddr,
    /// Ours; written as zeros where it is not known, or of another family.
    pub local: Option<IpAddr>,
}

/// A `BGP4MP_STATE_CHANGE_AS4` record, with the states as RFC 6396 §4.4.1
/// numbers them, 1 for Idle to 6 for Established.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateChange {
    /// Whose session.
    pub session: Session,
    /// The state left.
    pub old: u16,
    /// The state entered.
    pub new: u16,
}
