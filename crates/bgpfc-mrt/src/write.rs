//! Writing: every function appends whole records.

use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bgpfc_wire::attribute::{Partial, PathAttribute, code, encode_attribute, flags, parse_raw};
use bgpfc_wire::error::EncodeError;
use bgpfc_wire::header::HEADER_LEN as BGP_HEADER_LEN;
use bgpfc_wire::mp::{NextHop, family_of};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::reader::Reader;
use bgpfc_wire::types::{AddressFamily, Afi, PathId};

use crate::{HEADER_LEN, PeerIndex, Session, StateChange, bgp4mp, kind, table};

/// Something that does not fit the 16-bit field that counts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryTooLong;

impl fmt::Display for EntryTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("more than a record of the MRT format holds")
    }
}

impl std::error::Error for EntryTooLong {}

/// Seconds since 1970, in the 32 bits the format has for them, and the
/// microseconds after.
fn unix(at: SystemTime) -> (u32, u32) {
    let d = at.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    (
        u32::try_from(d.as_secs()).unwrap_or(u32::MAX),
        d.subsec_micros(),
    )
}

/// Append a record whose message `body` appends (RFC 6396 §2).
fn record(
    out: &mut Vec<u8>,
    seconds: u32,
    kind: u16,
    subtype: u16,
    body: impl FnOnce(&mut Vec<u8>),
) {
    out.extend(seconds.to_be_bytes());
    out.extend(kind.to_be_bytes());
    out.extend(subtype.to_be_bytes());
    let length_at = out.len();
    out.extend([0; 4]);
    body(out);
    // "The length value does not include the length of the MRT Common
    // Header." Everything bgpfc puts in a record is counted in 16 bits.
    let len = u32::try_from(out.len() - length_at - 4).unwrap_or(u32::MAX);
    out[length_at..length_at + 4].copy_from_slice(&len.to_be_bytes());
}

fn address(out: &mut Vec<u8>, a: IpAddr) {
    match bgpfc_wire::scope::raw(a) {
        IpAddr::V4(a) => out.extend(a.octets()),
        IpAddr::V6(a) => out.extend(a.octets()),
    }
}

/// Append the `PEER_INDEX_TABLE` a table dump begins with (RFC 6396
/// §4.3.1), with four-octet ASNs.
///
/// # Errors
/// [`EntryTooLong`] with more than 65535 peers, or as long a view name.
pub fn peer_index(
    out: &mut Vec<u8>,
    at: SystemTime,
    index: &PeerIndex,
) -> Result<(), EntryTooLong> {
    let view = u16::try_from(index.view.len()).map_err(|_| EntryTooLong)?;
    let count = u16::try_from(index.peers.len()).map_err(|_| EntryTooLong)?;
    record(
        out,
        unix(at).0,
        kind::TABLE_DUMP_V2,
        table::PEER_INDEX_TABLE,
        |out| {
            out.extend(index.collector.octets());
            out.extend(view.to_be_bytes());
            out.extend(index.view.as_bytes());
            out.extend(count.to_be_bytes());
            for p in &index.peers {
                // Bit 0: an IPv6 address; bit 1: a four-octet AS.
                out.push(0x02 | u8::from(p.addr.is_ipv6()));
                out.extend(p.bgp_id.octets());
                address(out, p.addr);
                out.extend(p.asn.0.to_be_bytes());
            }
        },
    );
    Ok(())
}

/// A route for [`ribs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewEntry<'a> {
    /// Index into the `PEER_INDEX_TABLE`.
    pub peer: u16,
    /// The Path Identifier it came with, if its session has them.
    pub path_id: Option<PathId>,
    /// When it was learned.
    pub originated: SystemTime,
    /// [`attributes`].
    pub attributes: &'a [u8],
}

/// Append the routes to `prefix` (RFC 6396 §4.3.2), those with a Path
/// Identifier in a record of their own (RFC 8050 §4.1). Every record takes
/// the next number of `sequence`.
///
/// # Errors
/// [`EntryTooLong`] if a route's attributes are over 65535 octets, or there
/// are as many routes; nothing is appended then.
pub fn ribs(
    out: &mut Vec<u8>,
    at: SystemTime,
    sequence: &mut u32,
    prefix: Prefix,
    entries: &[NewEntry<'_>],
) -> Result<(), EntryTooLong> {
    if entries.len() > usize::from(u16::MAX)
        || entries
            .iter()
            .any(|e| e.attributes.len() > usize::from(u16::MAX))
    {
        return Err(EntryTooLong);
    }
    let v4 = prefix.addr().is_ipv4();
    for with_ids in [false, true] {
        let these = || entries.iter().filter(|e| e.path_id.is_some() == with_ids);
        let count = these().count();
        if count == 0 {
            continue;
        }
        let subtype = match (v4, with_ids) {
            (true, false) => table::RIB_IPV4_UNICAST,
            (true, true) => table::RIB_IPV4_UNICAST_ADDPATH,
            (false, false) => table::RIB_IPV6_UNICAST,
            (false, true) => table::RIB_IPV6_UNICAST_ADDPATH,
        };
        record(out, unix(at).0, kind::TABLE_DUMP_V2, subtype, |out| {
            out.extend(sequence.to_be_bytes());
            prefix.encode(out);
            out.extend(short(count));
            for e in these() {
                out.extend(e.peer.to_be_bytes());
                out.extend(unix(e.originated).0.to_be_bytes());
                if let Some(id) = e.path_id {
                    out.extend(id.0.to_be_bytes());
                }
                out.extend(short(e.attributes.len()));
                out.extend(e.attributes);
            }
        });
        // "The initial value of the Sequence Number is 0. It wraps back to 0".
        *sequence = sequence.wrapping_add(1);
    }
    Ok(())
}

/// A number checked to fit already.
fn short(n: usize) -> [u8; 2] {
    u16::try_from(n).unwrap_or(u16::MAX).to_be_bytes()
}

/// The path attributes of a route as a RIB record has them (RFC 6396
/// §4.3.4): four-octet ASNs, and an `MP_REACH_NLRI` of nothing but the
/// next hop, which any route but an IPv4 one with an IPv4 next hop has.
///
/// `list` has every other attribute, in the order of their codes, of which
/// `partial` have the Partial bit.
///
/// # Errors
/// [`EncodeError`] for an attribute too long to be sent in the first place.
pub fn attributes(
    prefix_afi: Afi,
    next_hop: NextHop,
    (list, partial): (&[PathAttribute], Partial),
) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::new();
    let mut next = Vec::new();
    let at = if let (Afi::Ipv4, NextHop::Ipv4(n)) = (prefix_afi, next_hop) {
        PathAttribute::NextHop(n).encode(true, &mut next)?;
        code::NEXT_HOP
    } else {
        let mut value = vec![next_hop.wire_len()];
        next_hop.encode(&mut value);
        encode_attribute(flags::OPTIONAL, code::MP_REACH_NLRI, &value, &mut next)?;
        code::MP_REACH_NLRI
    };
    for a in list {
        if a.code() > at {
            out.append(&mut next);
        }
        a.encode_with(true, partial, &mut out)?;
    }
    out.append(&mut next);
    Ok(out)
}

/// A BGP message that came, for [`message`].
#[derive(Clone, Copy, Debug)]
pub struct Message<'a> {
    /// The whole message, header included.
    pub octets: &'a [u8],
    /// Whether the session has four-octet ASNs, which an UPDATE's `AS_PATH`
    /// then has (RFC 6793 §4.1).
    pub four_octet_as: bool,
    /// The families whose routes come with Path Identifiers (RFC 7911 §3).
    pub add_path: &'a [AddressFamily],
}

/// Make `record`, a whole one with microseconds ([`message`], [`state_change`]), one of the type
/// that has seconds alone, `BGP4MP` (RFC 6396 §4.4), for programs that know no other. Any other
/// record stays as it is.
pub fn without_microseconds(record: &mut Vec<u8>) {
    // The type is after the seconds, and the microseconds are the first of what is counted.
    let head = record.first_chunk::<HEADER_LEN>().copied();
    let Some([_, _, _, _, t0, t1, _, _, l0, l1, l2, l3]) = head else {
        return;
    };
    let len = u32::from_be_bytes([l0, l1, l2, l3]).checked_sub(4);
    let (Some(len), kind::BGP4MP_ET) = (len, u16::from_be_bytes([t0, t1])) else {
        return;
    };
    record[4..6].copy_from_slice(&kind::BGP4MP.to_be_bytes());
    record[8..HEADER_LEN].copy_from_slice(&len.to_be_bytes());
    let end = record.len().min(HEADER_LEN + 4);
    record.drain(HEADER_LEN..end);
}

/// Append a BGP message as a `BGP4MP_ET` record (RFC 6396 §3, §4.4.2,
/// §4.4.3; RFC 8050 §3).
///
/// NOTE: the subtype says for a whole message whether its prefixes have
/// Path Identifiers. One UPDATE with prefixes of two families, only one of
/// which has them, is written as one that has, and a reader misreads the
/// other's. RFC 7606 §5.1 has senders make no such UPDATE.
pub fn message(out: &mut Vec<u8>, at: SystemTime, session: &Session, m: &Message<'_>) {
    let ids = !m.add_path.is_empty() && has_path_ids(m);
    let subtype = match (m.four_octet_as, ids) {
        (true, false) => bgp4mp::MESSAGE_AS4,
        (true, true) => bgp4mp::MESSAGE_AS4_ADDPATH,
        (false, false) => bgp4mp::MESSAGE,
        (false, true) => bgp4mp::MESSAGE_ADDPATH,
    };
    record_et(out, at, subtype, |out| {
        header(out, session, m.four_octet_as);
        out.extend(m.octets);
    });
}

/// Append a change of state as a `BGP4MP_ET` record (RFC 6396 §4.4.4).
pub fn state_change(out: &mut Vec<u8>, at: SystemTime, change: &StateChange) {
    record_et(out, at, bgp4mp::STATE_CHANGE_AS4, |out| {
        header(out, &change.session, true);
        out.extend(change.old.to_be_bytes());
        out.extend(change.new.to_be_bytes());
    });
}

/// A record with an extended timestamp: the microseconds come first in the
/// message and count in its length (RFC 6396 §3).
fn record_et(out: &mut Vec<u8>, at: SystemTime, subtype: u16, body: impl FnOnce(&mut Vec<u8>)) {
    let (seconds, micros) = unix(at);
    record(out, seconds, kind::BGP4MP_ET, subtype, |out| {
        out.extend(micros.to_be_bytes());
        body(out);
    });
}

/// What every `BGP4MP` message starts with: both ASNs, the interface index,
/// the address family, and both addresses (RFC 6396 §4.4.1).
fn header(out: &mut Vec<u8>, s: &Session, four_octet_as: bool) {
    for asn in [s.peer_as, s.local_as] {
        if four_octet_as {
            out.extend(asn.0.to_be_bytes());
        } else {
            // An AS number that does not fit is AS_TRANS, as such a
            // session has it (RFC 6793 §4.2.2).
            out.extend(asn.to_two_octet().to_be_bytes());
        }
    }
    // "The index value is OPTIONAL and MAY be zero if unknown".
    out.extend([0; 2]);
    let local = s.local.filter(|l| l.is_ipv4() == s.peer.is_ipv4());
    if s.peer.is_ipv4() {
        out.extend([0, 1]);
        address(out, s.peer);
        address(out, local.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED.into()));
    } else {
        out.extend([0, 2]);
        address(out, s.peer);
        address(out, local.unwrap_or(std::net::Ipv6Addr::UNSPECIFIED.into()));
    }
}

/// Whether the prefixes of `m` come with Path Identifiers: it is an UPDATE
/// with routes of a family that has them.
fn has_path_ids(m: &Message<'_>) -> bool {
    const UPDATE: u8 = 2;
    let has = |f| m.add_path.contains(&f);
    if m.octets.get(BGP_HEADER_LEN - 1) != Some(&UPDATE) {
        return false;
    }
    let mut r = Reader::new(m.octets.get(BGP_HEADER_LEN..).unwrap_or_default());
    let mut v4 = false;
    let mut field = || -> Option<&[u8]> {
        let len = r.u16().ok()?;
        r.take(usize::from(len)).ok()
    };
    // What cannot be read has no routes to misread.
    let (Some(withdrawn), Some(attributes)) = (field(), field()) else {
        return false;
    };
    v4 |= !withdrawn.is_empty() || !r.is_empty();
    if v4 && has(AddressFamily::IPV4_UNICAST) {
        return true;
    }
    let mut r = Reader::new(attributes);
    while let Ok(a) = parse_raw(&mut r) {
        if matches!(a.code, code::MP_REACH_NLRI | code::MP_UNREACH_NLRI)
            && family_of(a.value).is_some_and(has)
        {
            return true;
        }
        if r.is_empty() {
            break;
        }
    }
    false
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
