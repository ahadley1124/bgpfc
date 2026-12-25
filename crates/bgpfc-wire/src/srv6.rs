//! `SRv6` SIDs of services, in the BGP Prefix-SID attribute.
//!
//! Implements: RFC 9252 §2 to §4 and §7, for the `SRv6` L3 Service TLV: the SID in one piece, or
//! with a part of it where the label of the NLRI is.

use std::net::Ipv6Addr;

use crate::reader::{Reader, Truncated};
use crate::vpn::Label;

/// The type of the `SRv6` L3 Service TLV (RFC 9252 §2).
const L3_SERVICE: u8 = 5;
/// The type of the `SRv6` SID Information Sub-TLV (§3.1), and that of the `SRv6` SID Structure
/// Sub-Sub-TLV in it (§3.2.1).
const SID_INFORMATION: u8 = 1;
const SID_STRUCTURE: u8 = 1;

/// What a router does with the packets that come to a SID of its, of "`SRv6` Endpoint Behaviors"
/// at IANA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Behavior {
    /// "Endpoint with decapsulation and specific IPv6 table lookup" (RFC 8986 §4.6).
    EndDt6,
    /// "Endpoint with decapsulation and specific IP table lookup" (§4.8).
    EndDt46,
}

impl Behavior {
    fn code(self) -> u16 {
        match self {
            Behavior::EndDt6 => 18,
            Behavior::EndDt46 => 20,
        }
    }
}

/// What an `SRv6` L3 Service TLV says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Service {
    sid: Ipv6Addr,
    /// How many bits of it are where the label is, and after how many of its own.
    transposed: (u8, u8),
}

/// The TLV cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unusable {
    /// RFC 9252 §7: "The treat-as-withdraw action \[RFC7606\] MUST be performed when at least
    /// one malformed `SRv6` Service TLV is present".
    Malformed,
    /// RFC 9252 §7: "The path having any such Prefix-SID attribute without any valid `SRv6` SID
    /// information MUST be considered ineligible".
    Ineligible,
}

impl From<Truncated> for Unusable {
    fn from(_: Truncated) -> Unusable {
        Unusable::Malformed
    }
}

/// The TLVs of `octets`, a type in one octet and a length in two before each.
fn tlvs(octets: &[u8]) -> Result<Vec<(u8, &[u8])>, Unusable> {
    let mut r = Reader::new(octets);
    let mut out = Vec::new();
    while !r.is_empty() {
        let (kind, len) = (r.u8()?, r.u16()?);
        out.push((kind, r.take(len.into())?));
    }
    Ok(out)
}

/// The service in `value`, of a BGP Prefix-SID attribute; `None` if it has none.
///
/// # Errors
/// [`Unusable`], and what it says is to be done with the routes.
pub fn service(value: &[u8]) -> Result<Option<Service>, Unusable> {
    // "If multiple instances of the SRv6 L3 Service TLV are encountered, all but the first
    // instance MUST be ignored."
    let all = tlvs(value)?;
    let Some((_, tlv)) = all.iter().find(|(kind, _)| *kind == L3_SERVICE) else {
        return Ok(None);
    };
    // After an octet that is reserved.
    let subs = tlvs(tlv.get(1..).ok_or(Unusable::Malformed)?)?;
    let mut first = None;
    for (_, sub) in subs.iter().filter(|(kind, _)| *kind == SID_INFORMATION) {
        let read = information(sub);
        if read == Err(Unusable::Malformed) {
            return Err(Unusable::Malformed);
        }
        // "the ingress PE SHOULD use the SRv6 SID from the first instance of the Sub-TLV."
        first.get_or_insert(read);
    }
    first.unwrap_or(Err(Unusable::Ineligible)).map(Some)
}

fn information(sub: &[u8]) -> Result<Service, Unusable> {
    let mut r = Reader::new(sub);
    let _reserved = r.u8()?;
    let sid = <[u8; 16]>::try_from(r.take(16)?).map_err(|_| Unusable::Malformed)?;
    let _flags = r.u8()?;
    // §3.1: any "is not considered an error".
    let _behavior = r.u16()?;
    let _reserved = r.u8()?;
    let mut service = Service {
        sid: sid.into(),
        transposed: (0, 0),
    };
    let subs = tlvs(r.rest())?;
    let Some((_, structure)) = subs.iter().find(|(kind, _)| *kind == SID_STRUCTURE) else {
        return Ok(service);
    };
    // "is not considered malformed because of failing any semantic validation of its Value
    // field."
    let [block, node, function, argument, len, offset] =
        <[u8; 6]>::try_from(*structure).map_err(|_| Unusable::Ineligible)?;
    let sum: u16 = [block, node, function, argument]
        .map(u16::from)
        .iter()
        .sum();
    let (len_, offset_) = (u16::from(len), u16::from(offset));
    // §3.2.1: "MUST be less than or equal to 128 and greater than the sum of Transposition
    // Offset and Transposition Length."
    // NOTE(interop): its own example of 16 bits after 64 of a SID of 80 is not greater but
    // equal, and is what others send.
    let fits = sum <= 128 && sum >= len_ + offset_ && len <= 20 && (len > 0 || offset == 0);
    // §5.1: "less than or equal to the FL".
    let fits = fits && len <= function;
    // §3.2.1: "MUST ignore SRv6 SIDs with arguments (indicated by a non-zero AL) with unknown
    // SRv6 Endpoint Behaviors", and those that lead to a prefix have none.
    if !fits || argument != 0 {
        return Err(Unusable::Ineligible);
    }
    service.transposed = (len, offset);
    Ok(service)
}

impl Service {
    /// The SID, with the part of it that is in `label`. An IP prefix without a label has all of
    /// it in the attribute, and `None` if it says otherwise (RFC 9252 §7).
    #[must_use]
    pub fn sid(&self, label: Option<Label>) -> Option<Ipv6Addr> {
        let (len, offset) = self.transposed;
        if len == 0 {
            return Some(self.sid);
        }
        // §4: the bits are the first of the label.
        let part = u128::from(label?.to_u32()) >> (20 - len);
        let shift = 128 - u32::from(offset) - u32::from(len);
        Some((self.sid.to_bits() | part << shift).into())
    }
}

/// The value of a BGP Prefix-SID attribute that offers `sid`, in one piece, with that
/// `behavior`. "The use of the Transposition Scheme is RECOMMENDED" where there is
/// a SID a prefix; ours is one for all.
#[must_use]
pub fn attribute(behavior: Behavior, sid: Ipv6Addr) -> Vec<u8> {
    let [high, low] = behavior.code().to_be_bytes();
    let mut out = vec![L3_SERVICE, 0, 25, 0, SID_INFORMATION, 0, 21, 0];
    out.extend(sid.octets());
    out.extend([0, high, low, 0]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As laid out in the figures of RFC 9252 §2 to §3.2.1.
    fn attribute_with(sid: &str, structure: Option<[u8; 6]>) -> Vec<u8> {
        let sid: Ipv6Addr = sid.parse().unwrap();
        let mut sub = [&[0][..], &sid.octets(), &[0, 0, 19, 0]].concat();
        if let Some(s) = structure {
            sub.extend([1, 0, 6]);
            sub.extend(s);
        }
        let len = u8::try_from(sub.len()).unwrap();
        [&[5, 0, len + 4, 0, 1, 0, len][..], &sub].concat()
    }

    fn label(n: u32) -> Option<Label> {
        Label::new(n)
    }

    #[test]
    fn a_sid_is_in_one_piece_or_partly_in_the_label() {
        let whole = attribute(Behavior::EndDt46, "2001:db8:0:1::100".parse().unwrap());
        let read = service(&whole).unwrap().unwrap();
        assert_eq!(read.sid(None).unwrap().to_string(), "2001:db8:0:1::100");
        // RFC 9252 §3.2.1: 16 bits after 64, and the lower 20 of 24.
        for (structure, label_, want) in [
            ([40, 24, 16, 0, 16, 64], 0x100 << 4, "2001:db8:0:1:100::"),
            ([40, 24, 24, 0, 20, 68], 0x12345, "2001:db8:0:1:123:4500::"),
        ] {
            let split = attribute_with("2001:db8:0:1::", Some(structure));
            let read = service(&split).unwrap().unwrap();
            assert_eq!(read.sid(label(label_)).unwrap().to_string(), want);
            assert_eq!(read.sid(None), None);
        }
    }

    #[test]
    fn what_is_wrong_withdraws_or_makes_ineligible() {
        assert_eq!(service(&[1, 0, 7, 0, 0, 0, 0, 0, 0, 1]), Ok(None));
        let good = attribute_with("2001:db8::", Some([40, 24, 16, 0, 16, 64]));
        for cut in 1..good.len() {
            assert_eq!(service(&good[..cut]), Err(Unusable::Malformed), "{cut}");
        }
        assert_eq!(service(&[5, 0, 0]), Err(Unusable::Malformed));
        assert_eq!(service(&[5, 0, 1, 0]), Err(Unusable::Ineligible));
        for structure in [
            [40, 24, 16, 0, 21, 64],
            [40, 24, 16, 0, 16, 72],
            [64, 64, 16, 0, 0, 0],
            [40, 24, 16, 16, 0, 0],
            [40, 24, 16, 0, 0, 8],
            [40, 24, 8, 0, 16, 64],
        ] {
            let bad = attribute_with("2001:db8::", Some(structure));
            assert_eq!(service(&bad), Err(Unusable::Ineligible), "{structure:?}");
        }
        // The first of two counts.
        let two = [good.clone(), attribute_with("2001:db8:9::", None)].concat();
        assert_eq!(service(&two), service(&good));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            failure_persistence: None,
            ..Default::default()
        })]

        #[test]
        fn no_structure_makes_it_panic(structure: [u8; 6], label_ in 0..=0xf_ffff_u32) {
            let value = attribute_with("2001:db8::", Some(structure));
            if let Ok(Some(service)) = service(&value) {
                proptest::prop_assert!(service.sid(label(label_)).is_some());
            }
        }
    }
}
