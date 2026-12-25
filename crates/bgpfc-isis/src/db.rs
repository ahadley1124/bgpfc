//! The link state database of one level: the LSPs as they came, and when they end.
//!
//! Implements: RFC 1142 §7.3.16.

use std::collections::BTreeMap;

use crate::id::LspId;
use crate::pdu::{LIFETIME, Lsp, put};
use crate::tlv;

/// Seconds on the clock of the engine.
pub(crate) type Seconds = u32;

/// "`MaxAge`" (§7.3.21): what a new LSP has left.
pub(crate) const MAX_AGE: u16 = 1200;
/// "`ZeroAgeLifetime`" (§7.3.21): how long a purge is remembered.
pub(crate) const ZERO_AGE: u16 = 60;

/// An LSP in the database.
#[derive(Debug)]
pub(crate) struct Entry {
    /// As it came, whose lifetime is that of when it came.
    pub(crate) octets: Box<[u8]>,
    /// When it ends; for one that is purged, when it is forgotten.
    pub(crate) until: Seconds,
    /// Whether it has no time left.
    pub(crate) purged: bool,
}

// AGENTS.md §9, step 30: a database can have an LSP for every few routes.
const _: () = assert!(size_of::<Entry>() <= 24);

impl Entry {
    /// Its header, with the lifetime that it came with.
    fn header(&self) -> Lsp {
        // invariant: only whole LSPs are put in.
        Lsp::read(&self.octets).expect("the header of an LSP")
    }

    pub(crate) fn sequence(&self) -> u32 {
        self.header().entry.sequence
    }

    pub(crate) fn flags(&self) -> u8 {
        self.header().flags
    }

    /// What a list says of it now.
    pub(crate) fn entry(&self, now: Seconds) -> tlv::Entry {
        tlv::Entry {
            lifetime: self.lifetime(now),
            ..self.header().entry
        }
    }

    fn lifetime(&self, now: Seconds) -> u16 {
        if self.purged {
            return 0;
        }
        // One that is out of time is still to be purged, and is no purge before.
        let left = self.until.saturating_sub(now).max(1);
        u16::try_from(left).unwrap_or(u16::MAX)
    }

    /// As it is sent now. §7.3.16.3: "a system shall decrement the Remaining Lifetime in
    /// the PDU being transmitted by at least 1".
    pub(crate) fn sent(&self, now: Seconds) -> Vec<u8> {
        let mut octets = self.octets.to_vec();
        let left = self.lifetime(now);
        let left = if left > 1 { left - 1 } else { left };
        put(&mut octets, LIFETIME, &left.to_be_bytes());
        octets
    }

    /// Its TLVs.
    pub(crate) fn tlvs(&self) -> tlv::Tlvs<'_> {
        let header = crate::pdu::Kind::Lsp(crate::id::Level::One).header();
        let octets = self.octets.get(header..).unwrap_or_default();
        // invariant: only whole LSPs are put in.
        tlv::Tlvs::read(octets).expect("the TLVs of an LSP")
    }
}

/// The LSPs of a level.
pub(crate) type Db = BTreeMap<LspId, Entry>;
