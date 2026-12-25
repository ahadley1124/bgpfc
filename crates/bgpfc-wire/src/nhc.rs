//! The Next Hop-Dependent Characteristics attribute, type 39 (RFC 10093):
//! what the router at the next hop can do with the packets it is sent. It
//! names the next hop it is about, so that whoever gets it can tell whether
//! a router on the way changed the next hop and left the attribute.
//!
//! bgpfc has nothing of its own to say in one and acts on none, so it keeps
//! the value as octets ([`PathAttribute::Unknown`]) and only sees to it that
//! one that no longer fits the route goes no further.
//!
//! [`PathAttribute::Unknown`]: crate::attribute::PathAttribute::Unknown

use std::net::Ipv6Addr;

use crate::mp::NextHop;
use crate::reader::Reader;
use crate::scope::raw_v6;
use crate::types::{Asn, RouterId};

/// The BGP Identifier Characteristic (RFC 10093 §3.1).
const BGPID: u16 = 3;

/// The codes for private and for experimental use (RFC 10093 §4).
const PRIVATE: std::ops::RangeInclusive<u16> = 65_400..=65_534;

/// A Characteristic Code and its value.
type Characteristic<'a> = (u16, &'a [u8]);

/// The value of the attribute in its two parts (RFC 10093 §2.1, figure 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nhc<'a> {
    /// The header: AFI, SAFI, and the next hop with its length.
    header: &'a [u8],
    /// The next hop, as in `MP_REACH_NLRI` (RFC 4760 §3).
    next_hop: &'a [u8],
    characteristics: Vec<Characteristic<'a>>,
}

impl<'a> Nhc<'a> {
    /// The parts of `value`, or `None` if it is malformed: if its length is
    /// not that of the header and of whole TLVs (RFC 10093 §2.4).
    #[must_use]
    pub fn decode(value: &'a [u8]) -> Option<Nhc<'a>> {
        let mut r = Reader::new(value);
        r.take(3).ok()?;
        let len = r.u8().ok()?;
        let next_hop = r.take(len.into()).ok()?;
        let header = value.get(..r.position())?;
        let mut characteristics = Vec::new();
        while !r.is_empty() {
            let code = r.u16().ok()?;
            let len = r.u16().ok()?;
            characteristics.push((code, r.take(len.into()).ok()?));
        }
        Some(Nhc {
            header,
            next_hop,
            characteristics,
        })
    }

    /// What of the attribute is taken from a neighbor, or `None` if nothing
    /// is, as one without characteristics "MUST NOT be further propagated"
    /// (RFC 10093 §2.4). From an external one the characteristics for
    /// private and experimental use go (§2.3.1), and from any the BGPIDs
    /// after the first and those that are malformed (§3.4).
    #[must_use]
    pub fn received(mut self, external: bool) -> Option<Vec<u8>> {
        let mut bgpid = false;
        self.characteristics.retain(|&(code, value)| match code {
            BGPID => !std::mem::replace(&mut bgpid, true) && identifier(value).is_some(),
            _ => !(external && PRIVATE.contains(&code)),
        });
        if self.characteristics.is_empty() {
            return None;
        }
        let mut out = self.header.to_vec();
        for (code, value) in self.characteristics {
            out.extend(code.to_be_bytes());
            // invariant: the length came as a u16.
            out.extend(u16::try_from(value.len()).unwrap_or(0).to_be_bytes());
            out.extend(value);
        }
        Some(out)
    }

    /// Whether the attribute is about `next_hop`, the one of the route it
    /// is on: a "semantic match", on the global address where there is a
    /// link-local one too (RFC 10093 §2.3). A next hop that is only a
    /// link-local address is told from another router's by the BGPID of
    /// `sender`, the neighbor the route came from (§3.3); without either
    /// there is no match (§3.3.1).
    #[must_use]
    pub fn describes(&self, next_hop: &NextHop, sender: Option<(RouterId, Asn)>) -> bool {
        match next_hop {
            NextHop::None => false,
            NextHop::Ipv4(a) => *self.next_hop == a.octets(),
            NextHop::Ipv6 { global, .. } => {
                let same = matches!(self.next_hop.len(), 16 | 32)
                    && (self.next_hop.first_chunk::<16>())
                        .is_some_and(|a| Ipv6Addr::from(*a) == raw_v6(*global));
                same && (!global.is_unicast_link_local()
                    || sender.is_some_and(|sender| self.bgpid() == Some(sender)))
            }
        }
    }

    /// The BGP Identifier and AS of the first BGPID, if that is well formed.
    fn bgpid(&self) -> Option<(RouterId, Asn)> {
        let first = self.characteristics.iter().find(|c| c.0 == BGPID)?;
        identifier(first.1)
    }
}

/// The value of a BGPID: malformed "if its length is other than eight or if
/// the BGP Identifier field contains the value zero" (RFC 10093 §3.4).
fn identifier(value: &[u8]) -> Option<(RouterId, Asn)> {
    let mut r = Reader::new(value);
    let id = RouterId::new(r.u32().ok()?)?;
    let asn = Asn(r.u32().ok()?);
    r.is_empty().then_some((id, asn))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 10093 figures 1 and 2: an IPv4 unicast route's next hop,
    /// 192.0.2.1, and the TLVs given.
    fn v4(tlvs: &[u8]) -> Vec<u8> {
        [&[0, 1, 1, 4, 192, 0, 2, 1], tlvs].concat()
    }

    fn v6(next_hop: &[&str], tlvs: &[u8]) -> Vec<u8> {
        let octets: Vec<u8> = (next_hop.iter())
            .flat_map(|a| a.parse::<Ipv6Addr>().unwrap().octets())
            .collect();
        let len = u8::try_from(octets.len()).unwrap();
        [&[0, 2, 1, len], &octets[..], tlvs].concat()
    }

    fn hop(global: &str, link_local: Option<&str>) -> NextHop {
        NextHop::Ipv6 {
            global: global.parse().unwrap(),
            link_local: link_local.map(|a| a.parse().unwrap()),
        }
    }

    /// `ELCv3`, code 1, without a value.
    const ELC: [u8; 4] = [0, 1, 0, 0];
    /// RFC 10093 figure 3: 192.0.2.9 in AS 65001.
    const ID: [u8; 12] = [0, 3, 0, 8, 192, 0, 2, 9, 0, 0, 0xfd, 0xe9];

    #[test]
    fn a_length_that_does_not_add_up_is_malformed() {
        let whole = v4(&[&ELC[..], &ID].concat());
        assert!(Nhc::decode(&whole).is_some());
        for n in 0..whole.len() {
            // Whole TLVs may be missing at the end.
            let ends = [8, 12].contains(&n);
            assert_eq!(Nhc::decode(&whole[..n]).is_some(), ends, "{n}");
        }
        assert!(Nhc::decode(&v4(&[0, 1, 0, 1])).is_none());
        // No characteristic: well formed, and nothing to keep.
        let bare = v4(&[]);
        assert_eq!(Nhc::decode(&bare).unwrap().received(false), None);
    }

    #[test]
    fn it_describes_the_next_hop_it_names() {
        let value = v4(&ELC);
        let nhc = Nhc::decode(&value).unwrap();
        let ours = |a: &str| NextHop::Ipv4(a.parse().unwrap());
        assert!(nhc.describes(&ours("192.0.2.1"), None));
        assert!(!nhc.describes(&ours("192.0.2.2"), None));
        assert!(!nhc.describes(&hop("2001:db8::1", None), None));
        // The link-local address may have gone on the way (§2.3).
        for named in [&["2001:db8::1"][..], &["2001:db8::1", "fe80::1"]] {
            let value = v6(named, &ELC);
            let nhc = Nhc::decode(&value).unwrap();
            for ll in [None, Some("fe80::1"), Some("fe80::2")] {
                assert!(nhc.describes(&hop("2001:db8::1", ll), None));
            }
            assert!(!nhc.describes(&hop("2001:db8::2", None), None));
        }
    }

    #[test]
    fn a_link_local_next_hop_needs_the_identifier_of_the_sender() {
        let sender = Some((RouterId::new(0xc000_0209).unwrap(), Asn(65_001)));
        let other = Some((RouterId::new(0xc000_0209).unwrap(), Asn(65_002)));
        let route = hop("fe80::1", None);
        let value = v6(&["fe80::1"], &ID);
        let nhc = Nhc::decode(&value).unwrap();
        assert!(nhc.describes(&route, sender));
        assert!(!nhc.describes(&route, other));
        assert!(!nhc.describes(&route, None));
        // §3.3.1: without a BGPID there is no match.
        let value = v6(&["fe80::1"], &ELC);
        assert!(!Nhc::decode(&value).unwrap().describes(&route, sender));
    }

    #[test]
    fn what_is_taken_from_a_neighbor() {
        let took = |tlvs: &[&[u8]], external| {
            let value = v4(&tlvs.concat());
            Nhc::decode(&value).unwrap().received(external)
        };
        let keep = |tlvs: &[&[u8]]| Some(v4(&tlvs.concat()));
        // Unknown codes are no error, in whatever order they are (§2.1).
        let odd = [0x12, 0x34, 0, 1, 7];
        assert_eq!(took(&[&odd, &ID, &ELC], true), keep(&[&odd, &ID, &ELC]));
        // §2.3.1: 65400 to 65534 from another AS.
        let private = [0xff, 0x78, 0, 0];
        let experimental = [0xff, 0xfe, 0, 0];
        let both: [&[u8]; 3] = [&private, &ELC, &experimental];
        assert_eq!(took(&both, true), keep(&[&ELC]));
        assert_eq!(took(&both, false), keep(&both));
        assert_eq!(took(&[&private], true), None);
        // §3.4: a second BGPID, and one with length 7 or identifier 0.
        assert_eq!(took(&[&ID, &ELC, &ID], false), keep(&[&ID, &ELC]));
        let short = [0, 3, 0, 7, 192, 0, 2, 9, 0, 0, 1];
        let zero = [0, 3, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1];
        for bad in [&short[..], &zero] {
            assert_eq!(took(&[bad, &ELC], false), keep(&[&ELC]));
        }
    }
}
