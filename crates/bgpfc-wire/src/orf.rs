//! Outbound route filters: what a speaker asks its peer not to send.
//!
//! Implements: RFC 5291 §4 (the entries in a ROUTE-REFRESH message), §5 (the
//! capability) and RFC 5292 §3 (entries of the Address Prefix type, the one
//! type there is here).

use crate::header::{HEADER_LEN, MessageType, frame};
use crate::prefix::Prefix;
use crate::reader::{Reader, WriteBytes as _};
use crate::route_refresh::{ROUTE_REFRESH_LEN, RouteRefreshMessage};
use crate::types::{AddressFamily, Afi, Safi};

/// The Address Prefix ORF-Type (RFC 5292 §3).
pub const ADDRESS_PREFIX: u8 = 64;

/// The Action bits of an entry's first octet (RFC 5291 §4).
const ACTION: u8 = 0xc0;
const ADD: u8 = 0;
const REMOVE: u8 = 0x40;
const REMOVE_ALL: u8 = 0x80;
/// The Match bit: DENY when set.
const DENY: u8 = 0x20;

/// One Address Prefix ORF entry (RFC 5292 §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefixEntry {
    /// Its place among the entries: the matching one with the lowest decides.
    pub sequence: u32,
    /// Whether the routes it matches are wanted.
    pub permit: bool,
    /// What a route must be equal to or within.
    pub prefix: Prefix,
    /// The shortest length that matches, 0 if unspecified.
    pub min: u8,
    /// The longest length that matches, 0 if unspecified.
    pub max: u8,
}

impl PrefixEntry {
    /// Whether `prefix` matches the entry (RFC 5292 §4, Table 1).
    #[must_use]
    pub fn matches(&self, prefix: &Prefix) -> bool {
        self.prefix.contains(prefix) && self.takes(prefix.prefix_len())
    }

    /// Whether a prefix of `len` within the entry's matches it.
    #[must_use]
    pub fn takes(&self, len: u8) -> bool {
        match (self.min, self.max) {
            (0, 0) => len == self.prefix.prefix_len(),
            (min, 0) => len >= min,
            (min, max) => len >= min && len <= max,
        }
    }

    /// RFC 5292 §2: "0 <= Length < Minlen <= Maxlen", of the two that are
    /// specified, and the last no more than an address has.
    fn is_valid(&self) -> bool {
        let len = self.prefix.prefix_len();
        let most = if self.prefix.addr().is_ipv4() {
            32
        } else {
            128
        };
        let after = |v: u8| v == 0 || (v > len && v <= most);
        after(self.min) && after(self.max) && (self.max == 0 || self.min <= self.max)
    }

    fn put(&self, action: u8, out: &mut Vec<u8>) {
        out.put_u8(action | if self.permit { 0 } else { DENY });
        out.put_u32(self.sequence);
        out.put_u8(self.min);
        out.put_u8(self.max);
        self.prefix.encode(out);
    }
}

/// A change of a filter (RFC 5291 §3, "Action").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Add the entry.
    Add(PrefixEntry),
    /// Remove the entry, if it is there.
    Remove(PrefixEntry),
    /// Remove them all.
    RemoveAll,
}

/// When the peer is to send its routes again (RFC 5291 §4, When-to-refresh).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum When {
    /// Now.
    Immediate,
    /// When asked with another message.
    Defer,
}

/// A ROUTE-REFRESH message with outbound route filters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterMessage {
    /// The family whose filter it changes.
    pub family: AddressFamily,
    /// When the change is to take effect.
    pub when: When,
    /// The changes of the Address Prefix filter, in order. `None`: there is
    /// one that cannot be read, and "the whole specified ORF previously
    /// received is removed" (RFC 5291 §6).
    pub changes: Option<Vec<Change>>,
}

impl FilterMessage {
    /// Read the body of a ROUTE-REFRESH that is longer than one without
    /// filters. Filters of another type are passed over (RFC 5291 §6:
    /// "ignored"). `None` for a body with none, not even a When-to-refresh.
    #[must_use]
    pub fn decode(body: &[u8]) -> Option<FilterMessage> {
        let mut r = Reader::new(body);
        let afi = Afi::from_u16(r.u16().ok()?);
        let _subtype = r.u8().ok()?;
        let safi = Safi::from_u8(r.u8().ok()?);
        // Any other value than DEFER asks for the routes: at worst they come
        // once more than was meant.
        let when = match r.u8().ok()? {
            2 => When::Defer,
            _ => When::Immediate,
        };
        Some(FilterMessage {
            family: AddressFamily { afi, safi },
            when,
            changes: decode_changes(&mut r, afi),
        })
    }

    /// The messages that make `changes`, framed, none longer than `max` octets.
    /// RFC 5291 §6: all but the last with DEFER, so that the peer sends its
    /// routes once; the last with `when`.
    ///
    /// # Panics
    /// Never: `max` is at least the 4096 octets of RFC 4271 §4.1, and an entry
    /// has 24 at the most.
    #[must_use]
    pub fn frames(
        family: AddressFamily,
        when: When,
        changes: &[Change],
        max: usize,
    ) -> Vec<Vec<u8>> {
        // The part before the entries: When-to-refresh, type and length.
        let room = max - HEADER_LEN - ROUTE_REFRESH_LEN - 4;
        let mut parts = vec![Vec::new()];
        for change in changes {
            let mut entry = Vec::new();
            match change {
                Change::Add(e) => e.put(ADD, &mut entry),
                Change::Remove(e) => e.put(REMOVE, &mut entry),
                Change::RemoveAll => entry.put_u8(REMOVE_ALL),
            }
            // invariant: `parts` starts with one and only grows.
            if parts.last().unwrap().len() + entry.len() > room {
                parts.push(Vec::new());
            }
            parts.last_mut().unwrap().extend(entry);
        }
        let last = parts.len() - 1;
        (parts.iter().enumerate())
            .map(|(i, entries)| {
                let mut body = RouteRefreshMessage::request(family).encode();
                body.put_u8(match when {
                    When::Immediate if i == last => 1,
                    _ => 2,
                });
                body.put_u8(ADDRESS_PREFIX);
                // invariant: `room` is below 65535 (RFC 8654 §4).
                body.put_u16(u16::try_from(entries.len()).unwrap());
                body.extend(entries);
                frame(MessageType::RouteRefresh, &body).unwrap()
            })
            .collect()
    }
}

/// The changes of the Address Prefix filter in what is left of a message.
fn decode_changes(r: &mut Reader<'_>, afi: Afi) -> Option<Vec<Change>> {
    let mut changes = Vec::new();
    while !r.is_empty() {
        let kind = r.u8().ok()?;
        let len = r.u16().ok()?;
        let entries = r.take(usize::from(len)).ok()?;
        if kind != ADDRESS_PREFIX {
            continue;
        }
        let mut r = Reader::new(entries);
        while !r.is_empty() {
            changes.push(decode_entry(&mut r, afi)?);
        }
    }
    Some(changes)
}

fn decode_entry(r: &mut Reader<'_>, afi: Afi) -> Option<Change> {
    let first = r.u8().ok()?;
    let make = match first & ACTION {
        ADD => Change::Add,
        REMOVE => Change::Remove,
        // "the entry consists of only the common part" (§4).
        REMOVE_ALL => return Some(Change::RemoveAll),
        _ => return None,
    };
    let sequence = r.u32().ok()?;
    let (min, max) = (r.u8().ok()?, r.u8().ok()?);
    let entry = PrefixEntry {
        sequence,
        permit: first & DENY == 0,
        prefix: Prefix::decode(r, afi).ok()?,
        min,
        max,
    };
    entry.is_valid().then(|| make(entry))
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: AddressFamily = AddressFamily::IPV4_UNICAST;
    const V6: AddressFamily = AddressFamily::IPV6_UNICAST;

    fn entry(sequence: u32, permit: bool, prefix: &str, min: u8, max: u8) -> PrefixEntry {
        PrefixEntry {
            sequence,
            permit,
            prefix: prefix.parse().unwrap(),
            min,
            max,
        }
    }

    #[test]
    fn a_message_is_laid_out_as_in_the_figures() {
        // RFC 5291 §4, Figures 1 and 2, with RFC 5292 §3, Figure 1.
        let changes = vec![
            Change::RemoveAll,
            Change::Add(entry(5, true, "192.0.2.0/24", 0, 28)),
            Change::Remove(entry(6, false, "0.0.0.0/0", 25, 0)),
        ];
        let frames = FilterMessage::frames(V4, When::Immediate, &changes, 4096);
        let body = [
            0, 1, 0, 1, // AFI, Reserved, SAFI
            1, // IMMEDIATE
            64, 0, 20,   // type and length
            0x80, // REMOVE-ALL
            0x00, 0, 0, 0, 5, 0, 28, 24, 192, 0, 2, // ADD, PERMIT
            0x60, 0, 0, 0, 6, 25, 0, 0, // REMOVE, DENY
        ];
        assert_eq!(frames.len(), 1);
        assert_eq!(&frames[0][HEADER_LEN..], body);
        let read = FilterMessage::decode(&body).unwrap();
        assert_eq!(read.when, When::Immediate);
        assert_eq!((read.family, read.changes), (V4, Some(changes)));
    }

    #[test]
    fn many_entries_take_several_messages_and_refresh_once() {
        let changes: Vec<Change> = (0..1000)
            .map(|i| Change::Add(entry(i, true, "2001:db8:1:2:3:4:5:6/128", 0, 0)))
            .collect();
        let frames = FilterMessage::frames(V6, When::Immediate, &changes, 4096);
        assert!(frames.len() > 1);
        let mut read = Vec::new();
        for (i, f) in frames.iter().enumerate() {
            assert!(f.len() <= 4096);
            let m = FilterMessage::decode(&f[HEADER_LEN..]).unwrap();
            assert_eq!(m.when == When::Immediate, i == frames.len() - 1);
            read.extend(m.changes.unwrap());
        }
        assert_eq!(read, changes);
    }

    #[test]
    fn other_types_are_passed_over_and_what_cannot_be_read_empties_the_filter() {
        let head = [0, 1, 0, 1, 2];
        let read = |rest: &[u8]| FilterMessage::decode(&[&head, rest].concat()).unwrap();
        // The type FRR and others used before RFC 5292.
        let m = read(&[128, 0, 2, 9, 9, 64, 0, 1, 0x80]);
        assert_eq!(m.when, When::Defer);
        assert_eq!(m.changes, Some(vec![Change::RemoveAll]));
        assert_eq!(read(&[]).changes, Some(vec![]));
        for bad in [
            // Action 3.
            &[64, 0, 8, 0xc0, 0, 0, 0, 1, 0, 0, 0][..],
            // A length longer than an address, a maximum below the length and
            // below the minimum, and one above what an address has.
            &[64, 0, 13, 0, 0, 0, 0, 1, 0, 0, 33, 1, 1, 1, 1, 1],
            &[64, 0, 9, 0, 0, 0, 0, 1, 0, 8, 8, 10],
            &[64, 0, 9, 0, 0, 0, 0, 1, 20, 16, 8, 10],
            &[64, 0, 9, 0, 0, 0, 0, 1, 0, 33, 8, 10],
            // Cut short: the entry, the entries, and their length.
            &[64, 0, 3, 0, 0, 0],
            &[64, 0, 9, 0, 0],
            &[64, 0],
        ] {
            assert_eq!(read(bad).changes, None, "{bad:?}");
        }
        assert_eq!(FilterMessage::decode(&head[..4]), None);
    }

    #[test]
    fn lengths_match_as_in_table_1() {
        for (min, max, taken) in [
            (0, 0, &[16][..]),
            (20, 0, &[20, 24, 32]),
            (0, 20, &[16, 18, 20]),
            (18, 24, &[18, 20, 24]),
        ] {
            let e = entry(1, true, "10.1.0.0/16", min, max);
            for len in [16, 18, 20, 24, 32] {
                let p: Prefix = format!("10.1.0.0/{len}").parse().unwrap();
                assert_eq!(e.matches(&p), taken.contains(&len), "{min} {max} {len}");
            }
            assert!(!e.matches(&"10.0.0.0/8".parse().unwrap()));
            assert!(!e.matches(&"10.2.0.0/20".parse().unwrap()));
        }
    }
}
