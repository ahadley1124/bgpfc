//! What is in a packet: the header, that of an update over a demand circuit, and entries of
//! twenty octets.
//!
//! Implements: RFC 2453 §4 and §3.6 (version 1); RFC 2080 §2.1; RFC 2091 §5.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use bgpfc_wire::reader::{Reader, Truncated};

/// "I want your routes" (RFC 2453 §3.6).
pub const REQUEST: u8 = 1;
/// Routes.
pub const RESPONSE: u8 = 2;
/// The same over a demand circuit (RFC 2091 §4).
pub const UPDATE_REQUEST: u8 = 9;
/// Routes that are to be acknowledged.
pub const UPDATE_RESPONSE: u8 = 10;
/// "I have them."
pub const UPDATE_ACKNOWLEDGE: u8 = 11;

/// Octets of an entry.
pub const ENTRY: usize = 20;
/// The version in the header of an update (RFC 2091 §5.1: "Version MUST be 1").
const UPDATE_VERSION: u8 = 1;

/// The family of IPv4 (RFC 2453 §3.6).
pub const AF_INET: u16 = 2;
/// What the first entry has for its family if it is none, but the authentication (§4.1).
pub const AF_AUTH: u16 = 0xffff;
/// The metric of an entry of `RIPng` that says the next hop of those after it (RFC 2080 §2.1.1).
pub const NEXT_HOP: u8 = 0xff;

/// What comes first in a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// What it is for.
    pub command: u8,
    /// 1 or 2 for IPv4, and 1 for IPv6.
    pub version: u8,
    /// Of the three commands of RFC 2091.
    pub update: Option<Update>,
}

/// The update header (RFC 2091 §5.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Update {
    /// Everything that was known before is to time out.
    pub flush: bool,
    /// What the acknowledgment has to have as well.
    pub sequence: u16,
}

/// Why a packet is not laid out as it has to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed {
    /// It ends too early.
    Short,
    /// There is no such version.
    Version(u8),
    /// The update header is of another version, or has a flag that is none.
    Update(u8),
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Malformed::Short => f.write_str("too short"),
            Malformed::Version(n) => write!(f, "wrong version ({n})"),
            Malformed::Update(n) => write!(f, "wrong update header ({n})"),
        }
    }
}

impl std::error::Error for Malformed {}

impl From<Truncated> for Malformed {
    fn from(_: Truncated) -> Malformed {
        Malformed::Short
    }
}

/// Whether `command` is one of those with an [`Update`] (RFC 2091 §4).
const fn is_update(command: u8) -> bool {
    matches!(
        command,
        UPDATE_REQUEST | UPDATE_RESPONSE | UPDATE_ACKNOWLEDGE
    )
}

impl Header {
    /// The octets that it takes.
    #[must_use]
    pub const fn size(&self) -> usize {
        if self.update.is_some() { 8 } else { 4 }
    }

    /// Read one.
    ///
    /// # Errors
    /// It is none.
    pub fn read(r: &mut Reader<'_>) -> Result<Header, Malformed> {
        let (command, version) = (r.u8()?, r.u8()?);
        // "Must be zero", and not looked at (RFC 2453 §4: "unused").
        r.u16()?;
        // RFC 2453 §5.1 and RFC 1058 §3.4: "Datagrams whose version number is zero are to be
        // ignored", and those of a later one are read as far as we know them.
        if version == 0 {
            return Err(Malformed::Version(0));
        }
        let update = if is_update(command) {
            let (version, flush) = (r.u8()?, r.u8()?);
            let sequence = r.u16()?;
            // RFC 2091 §5.1: "Any packets received for a different Version MUST be silently
            // discarded", and so are other values of the flag.
            if version != UPDATE_VERSION {
                return Err(Malformed::Update(version));
            }
            if flush > 1 {
                return Err(Malformed::Update(flush));
            }
            let flush = flush == 1;
            Some(Update { flush, sequence })
        } else {
            None
        };
        Ok(Header {
            command,
            version,
            update,
        })
    }

    /// Append it.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[self.command, self.version, 0, 0]);
        if let Some(u) = &self.update {
            out.extend_from_slice(&[UPDATE_VERSION, u.flush.into()]);
            out.extend_from_slice(&u.sequence.to_be_bytes());
        }
    }
}

/// An entry of RIP, of which version 1 has the family, the address and the metric alone (RFC
/// 2453 §3.6, §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// [`AF_INET`], and 0 in a request for everything.
    pub family: u16,
    /// `Route Tag`.
    pub tag: u16,
    /// The destination.
    pub address: Ipv4Addr,
    /// `Subnet Mask`.
    pub mask: Ipv4Addr,
    /// `Next Hop`; `0.0.0.0` for the sender.
    pub next_hop: Ipv4Addr,
    /// How far it is.
    pub metric: u32,
}

impl Entry {
    /// Read one.
    ///
    /// # Errors
    /// There are no twenty octets.
    pub fn read(r: &mut Reader<'_>) -> Result<Entry, Truncated> {
        Ok(Entry {
            family: r.u16()?,
            tag: r.u16()?,
            address: r.u32()?.into(),
            mask: r.u32()?.into(),
            next_hop: r.u32()?.into(),
            metric: r.u32()?,
        })
    }

    /// Append it.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.family.to_be_bytes());
        out.extend_from_slice(&self.tag.to_be_bytes());
        for a in [self.address, self.mask, self.next_hop] {
            out.extend_from_slice(&a.octets());
        }
        out.extend_from_slice(&self.metric.to_be_bytes());
    }

    /// The length of the prefix that the mask is for; `None` for one with holes.
    #[must_use]
    pub fn prefix_len(&self) -> Option<u8> {
        let mask = self.mask.to_bits();
        let len = mask.leading_ones();
        (mask.count_ones() == len).then(|| u8::try_from(len).unwrap_or(32))
    }
}

/// An entry of `RIPng` (RFC 2080 §2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryNg {
    /// The destination, or with the metric [`NEXT_HOP`] the next hop.
    pub address: Ipv6Addr,
    /// `route tag`.
    pub tag: u16,
    /// `prefix len`.
    pub len: u8,
    /// How far it is.
    pub metric: u8,
}

impl EntryNg {
    /// Read one.
    ///
    /// # Errors
    /// There are no twenty octets.
    pub fn read(r: &mut Reader<'_>) -> Result<EntryNg, Truncated> {
        Ok(EntryNg {
            address: r.array::<16>()?.into(),
            tag: r.u16()?,
            len: r.u8()?,
            metric: r.u8()?,
        })
    }

    /// Append it.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.address.octets());
        out.extend_from_slice(&self.tag.to_be_bytes());
        out.extend_from_slice(&[self.len, self.metric]);
    }
}
