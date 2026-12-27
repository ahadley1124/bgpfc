//! RPKI route origin validation: the Validated ROA Payloads a relying-party
//! cache hands to a router, and the validation state each route gets from
//! them.
//!
//! An [`AspaSet`] judges a route's `AS_PATH` the same way, from the records
//! that name each AS's providers, where the operator turns that on
//! ([`AspaMode`]).
//!
//! The crate knows nothing about how VRPs arrive: the RTR client
//! (RFC 8210) fills a [`VrpSet`] from a cache, and [`VrpSet::validate`]
//! gives each route its [`RovState`]. When the VRPs change,
//! [`AffectedPrefixes`] says which routes need validating again.
//!
//! The RIB sees none of that. It asks a [`ValidationSource`] for verdicts
//! and receives a [`ValidationChange`] (new source, affected routes) when
//! they change; a producer sends those through a [`ValidationSink`].
//! [`NullSource`] is the source when validation is off. What the router
//! then does with a route's state, beyond what policy does, is the
//! operator's [`Enforcement`], and what it does with routes while
//! validation waits for its first data, the operator's [`Startup`].
//!
//! Implements: RFC 6811 §2 (VRPs, the Route Origin ASN, Covered, Matched,
//! the three validation states), §3 (how policy reads a state, see
//! [`RovState::satisfies`]), §4 (re-validate the affected prefixes when
//! VRPs change), §5 (drop Invalid routes or prefer Valid ones, see
//! [`Enforcement`]; routes held only as configured, see [`Startup`]);
//! RFC 6483 §2 (validation outcome),
//! §4 (an AS 0 ROA disavows origination); RFC 7607 §2 (AS 0 is never a
//! valid origin); RFC 9319 §3 (a VRP authorises nothing longer than its
//! maxLength); RFC 8210 §5.1, §5.6, §5.7 (bounds of Max Length; one VRP
//! per {Prefix, Len, Max-Len, ASN}); and the Internet-Draft
//! draft-ietf-sidrops-aspa-verification-29 §5, §6.2, §6.3 (see [`aspa`]).
#![forbid(unsafe_code)]

pub mod affected;
pub mod aspa;
pub mod data;
pub mod enforcement;
mod index;
pub mod keys;
pub mod origin;
pub mod set;
pub mod signed;
pub mod source;
pub mod startup;
pub mod state;
mod table;
pub mod vrp;

use std::fmt;

use bgpfc_wire::prefix::Prefix;

pub use affected::{AffectedPrefixes, PrefixSet};
pub use aspa::{Aspa, AspaError, AspaSet, Authorization, PathDirection};
pub use data::ValidationData;
pub use enforcement::{AspaMode, Enforcement};
pub use keys::{RouterKey, RouterKeys, Ski};
pub use origin::RouteOrigin;
pub use set::VrpSet;
pub use source::{NullSource, ValidationChange, ValidationSink, ValidationSource, WithOwn};
pub use startup::Startup;
pub use state::{AspaState, RovState};
pub use vrp::Vrp;

/// Everything that can go wrong in this crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpkiError {
    /// A VRP whose maximum length is shorter than its prefix
    /// (RFC 8210 §5.1: Max Length "MUST NOT be less than the Prefix
    /// Length element").
    MaxLenBelowPrefixLen {
        /// The VRP prefix.
        prefix: Prefix,
        /// The maximum length given.
        max_len: u8,
    },
    /// A VRP whose maximum length exceeds the address size of its family
    /// (RFC 8210 §5.6: 0..32; §5.7: 0..128).
    MaxLenTooLong {
        /// The VRP prefix.
        prefix: Prefix,
        /// The maximum length given.
        max_len: u8,
    },
    /// Text that names no validation state.
    UnknownState(String),
    /// Text that names no enforcement mode.
    UnknownEnforcement(String),
    /// Text that names no startup setting.
    UnknownStartup(String),
    /// The consumer of validation changes has gone away.
    SinkClosed,
}

impl fmt::Display for RpkiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RpkiError::MaxLenBelowPrefixLen { prefix, max_len } => {
                write!(
                    f,
                    "VRP {prefix}: max length {max_len} is shorter than the prefix"
                )
            }
            RpkiError::MaxLenTooLong { prefix, max_len } => {
                write!(
                    f,
                    "VRP {prefix}: max length {max_len} exceeds the address size"
                )
            }
            RpkiError::UnknownState(s) => write!(f, "unknown validation state {s:?}"),
            RpkiError::UnknownEnforcement(s) => write!(f, "unknown enforcement mode {s:?}"),
            RpkiError::UnknownStartup(s) => write!(f, "unknown startup setting {s:?}"),
            RpkiError::SinkClosed => {
                f.write_str("the consumer of validation changes has gone away")
            }
        }
    }
}

impl std::error::Error for RpkiError {}
