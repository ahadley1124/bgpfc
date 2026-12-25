//! BGP-4 message codec. Pure functions from bytes to typed messages and
//! back; no I/O, no clock.
//!
//! Decoders take the body of a message (what follows the 19-octet header)
//! and return either the typed message or a [`DecodeError`] that carries the
//! error code, subcode and data of the NOTIFICATION to send in reply.
//! Encoders produce the body; [`header::frame`] prepends the header.
//!
//! Implements: RFC 4271 §4.1–§4.5, §5, §6.1–§6.7; RFC 5492 §4, §5;
//! RFC 4760 §3–§5, §7, §8; RFC 2918 §2, §3; RFC 8654 §3–§6; RFC 6793 §3,
//! §4.2, §6; RFC 9072 §2, §3; RFC 7607 §2; RFC 6286 §2.1; RFC 4486 §3,
//! §4; RFC 6608 §3, §4; RFC 9003 §2, §4; RFC 7606 §3–§5, §7; RFC 2545 §3;
//! RFC 8950 §3, §4; RFC 1997; RFC 4360 §2, §3; RFC 8092 §3, §6; RFC 9774
//! §3; RFC 7911 §2–§5 (the ADD-PATH capability, the Path Identifier and its
//! place in the NLRI of every field and attribute that carries any); RFC
//! 9234 §4, §5 (the Role capability and the OTC attribute); RFC 4724 §3
//! and RFC 8538 §2 (the Graceful Restart capability), RFC 4724 §2 (the
//! End-of-RIB marker); RFC 8538 §3, §5.2 (the Hard Reset subcode); RFC
//! 7313 §3, §5 (the Enhanced Route Refresh capability, the ROUTE-REFRESH
//! subtypes and the ROUTE-REFRESH Message Error).
//!
//! With the `profiling` feature, UPDATE and attribute decoding are timed
//! into `bgpfc-prof` histograms (`docs/PROFILING.md`); the clock is only
//! read for that and never affects a result.
#![forbid(unsafe_code)]

pub mod aigp;
pub mod as_path;
pub mod attribute;
pub mod bgpsec;
pub mod capability;
pub mod community;
pub mod encap;
pub mod error;
pub mod evpn;
pub mod flow;
pub mod header;
pub mod keepalive;
pub mod link_state;
pub mod mp;
pub mod nhc;
pub mod nlri;
pub mod notification;
pub mod open;
pub mod orf;
pub mod prefix;
pub mod reader;
pub mod role;
pub mod route_refresh;
pub mod scope;
pub mod srv6;
pub mod tunnel;
pub mod types;
pub mod update;
pub mod vpn;

pub use as_path::{AsPath, AsPathSegment, Segment, SegmentType};
pub use attribute::{Aggregator, Origin, PathAttribute};
pub use capability::{
    AddPathMode, AddPathTuple, Capability, GracefulRestart, GracefulRestartFamily, NextHopEncoding,
};
pub use community::{Community, ExtendedCommunity, LargeCommunity};
pub use error::{
    CeaseSubcode, DecodeError, EncodeError, ErrorCode, FsmSubcode, HeaderSubcode, OpenSubcode,
    UpdateSubcode, subcode_name,
};
pub use header::{HEADER_LEN, Header, MessageType, frame};
pub use keepalive::KEEPALIVE;
pub use mp::{MpReach, MpUnreach, NextHop};
pub use notification::{NotificationMessage, ShutdownCommunicationError};
pub use open::OpenMessage;
pub use prefix::Prefix;
pub use role::{LocalRole, Role};
pub use route_refresh::RouteRefreshMessage;
pub use types::{AddressFamily, Afi, Asn, HoldTime, PathId, RestartTime, RouterId, Safi};
pub use update::{
    AddPathFamilies, DecodeContext, DecodedUpdate, DisabledFamily, DiscardReason,
    DiscardedAttribute, EncodeContext, PathIds, PeerKind, UpdateError, UpdateMessage,
};
