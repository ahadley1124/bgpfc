//! The attributes that say how traffic is to be tunneled: whether they are well
//! formed, and what of them goes on. Their contents are for who builds tunnels.
//!
//! Implements: RFC 9012 §2, §3.1 and §13 (the Tunnel Encapsulation attribute),
//! RFC 9830 §4.2.1 and §5 (what an SR Policy needs), RFC 8669 §3 and §6 (the BGP
//! Prefix-SID attribute).

use crate::community::{Community, ExtendedCommunity};
use crate::reader::Reader;
use crate::vpn::RouteTarget;

/// The type code of the Tunnel Encapsulation attribute.
pub const TUNNEL_ENCAPSULATION: u8 = 23;
/// The type code of the BGP Prefix-SID attribute.
pub const PREFIX_SID: u8 = 40;

/// The tunnel type of an SR Policy (RFC 9830 §2.2).
const SR_POLICY: u16 = 15;
/// The Tunnel Egress Endpoint sub-TLV.
const ENDPOINT: u8 = 6;

/// Whether `c` says how to encapsulate, "a subset of the functionality of the
/// Tunnel Encapsulation attribute" (RFC 9012 §4.1, §11).
#[must_use]
pub fn is_encapsulation(c: ExtendedCommunity) -> bool {
    matches!(c.0, [0x03, 0x0c, ..])
}

/// The sub-TLVs in `value`; `None` if they do not fill it (§13). The length has
/// two octets for the types from 128.
fn sub_tlvs(value: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut r = Reader::new(value);
    let mut all = Vec::new();
    while !r.is_empty() {
        let kind = r.u8().ok()?;
        let len = if kind < 128 {
            r.u8().ok()?.into()
        } else {
            r.u16().ok()?
        };
        all.push((kind, r.take(len.into()).ok()?));
    }
    Some(all)
}

/// The TLVs in `value`, each with its sub-TLVs and the octets it takes.
type Tunnel<'a> = (u16, Vec<(u8, &'a [u8])>, &'a [u8]);

fn tunnels(value: &[u8]) -> Option<Vec<Tunnel<'_>>> {
    let mut r = Reader::new(value);
    let mut all = Vec::new();
    while !r.is_empty() {
        let whole = r.rest_peek();
        let kind = r.u16().ok()?;
        let len = usize::from(r.u16().ok()?);
        let subs = sub_tlvs(r.take(len).ok()?)?;
        all.push((kind, subs, &whole[..4 + len]));
    }
    Some(all)
}

/// Whether a Tunnel Egress Endpoint is as long as its address family has it
/// (§3.1); one of another family is not recognized, which is no error.
fn is_endpoint(value: &[u8]) -> bool {
    match (value.get(4..6), value.len()) {
        (Some([0, 0]), n) => n == 6,
        (Some([0, 1]), n) => n == 10,
        (Some([0, 2]), n) => n == 22,
        (family, _) => family.is_some(),
    }
}

/// What of a Tunnel Encapsulation attribute goes on with a route that it is
/// defined for: it without the tunnels that do not have one good endpoint each,
/// which "MUST be removed" (§13). `None` if the route is to be treated as
/// withdrawn: the attribute is malformed, or no tunnel is left.
#[must_use]
pub fn usable(value: &[u8]) -> Option<Vec<u8>> {
    let kept: Vec<u8> = (tunnels(value)?.into_iter())
        .filter(|(_, subs, _)| {
            let mut endpoints = subs.iter().filter(|(kind, _)| *kind == ENDPOINT);
            endpoints.next().is_some_and(|(_, v)| is_endpoint(v)) && endpoints.next().is_none()
        })
        .flat_map(|(_, _, whole)| whole.iter().copied())
        .collect();
    (!kept.is_empty()).then_some(kept)
}

/// Whether an SR Policy with these is valid (RFC 9830 §4.2.1): it says whom it is
/// for, by a Route Target "in IPv4-address format" or `NO_ADVERTISE`, and has a
/// tunnel of the type of SR Policy.
#[must_use]
pub fn is_sr_policy(
    tunnel: Option<&[u8]>,
    communities: &[Community],
    targets: &[ExtendedCommunity],
) -> bool {
    let for_someone = communities.contains(&Community::NO_ADVERTISE)
        || targets
            .iter()
            .any(|c| c.0[0] == 1 && RouteTarget::of(*c).is_some());
    let policy = tunnel.and_then(tunnels);
    for_someone && policy.is_some_and(|all| all.iter().any(|(kind, ..)| *kind == SR_POLICY))
}

/// The types of its TLVs that say something here (RFC 8669 §3).
const LABEL_INDEX: u8 = 1;
const ORIGINATOR_SRGB: u8 = 3;

/// Whether a BGP Prefix-SID attribute can be read (RFC 8669 §6): TLVs of a type
/// in one octet and a length in two that fill it, and the Label-Index TLV (§3.1)
/// as long as it has to be.
#[must_use]
pub fn is_prefix_sid(value: &[u8]) -> bool {
    let mut r = Reader::new(value);
    while !r.is_empty() {
        let (Ok(kind), Ok(len)) = (r.u8(), r.u16()) else {
            return false;
        };
        if r.take(len.into()).is_err() || kind == LABEL_INDEX && len != 7 {
            return false;
        }
    }
    !value.is_empty()
}

/// The index in its Label-Index TLV (RFC 8669 §3.1), the first if there are several (§6).
#[must_use]
pub fn label_index(value: &[u8]) -> Option<u32> {
    let mut r = Reader::new(value);
    while !r.is_empty() {
        let (kind, len) = (r.u8().ok()?, r.u16().ok()?);
        let tlv = r.take(len.into()).ok()?;
        if kind == LABEL_INDEX {
            // One octet and two that say nothing yet.
            return Some(u32::from_be_bytes(tlv.get(3..7)?.try_into().ok()?));
        }
    }
    None
}

/// Whether it has one.
#[must_use]
pub fn has_label_index(value: &[u8]) -> bool {
    label_index(value).is_some()
}

/// A BGP Prefix-SID attribute with `index` and the block that it is in here, its first label and
/// how many there are (RFC 8669 §3.1, §3.2).
#[must_use]
pub fn prefix_sid(index: u32, (first, labels): (u32, u32)) -> Vec<u8> {
    let mut out = vec![LABEL_INDEX, 0, 7, 0, 0, 0];
    out.extend(index.to_be_bytes());
    out.extend([ORIGINATOR_SRGB, 0, 8, 0, 0]);
    // invariant: labels, of 20 bits.
    out.extend(&first.to_be_bytes()[1..]);
    out.extend(&labels.to_be_bytes()[1..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tunnel(kind: u16, subs: &[&[u8]]) -> Vec<u8> {
        let value = subs.concat();
        let len = u16::try_from(value.len()).unwrap();
        [&kind.to_be_bytes()[..], &len.to_be_bytes(), &value].concat()
    }

    /// An endpoint that is the next hop, 192.0.2.1, and one of IPv6.
    const NEXT_HOP: &[u8] = &[6, 6, 0, 0, 0, 0, 0, 0];
    const V4: &[u8] = &[6, 10, 0, 0, 0, 0, 0, 1, 192, 0, 2, 1];

    #[test]
    fn a_tunnel_needs_one_endpoint() {
        // RFC 9012 §3.1, §13. Type 8 is VXLAN.
        let good = tunnel(8, &[NEXT_HOP]);
        let other = tunnel(2, &[&[4, 8, 3, 11, 0, 0, 0, 0, 0, 1], V4]);
        let both = [good.clone(), other.clone()].concat();
        assert_eq!(usable(&both).as_ref(), Some(&both));
        for bad in [
            tunnel(8, &[]),
            tunnel(8, &[NEXT_HOP, V4]),
            // An IPv4 address of three octets, and an endpoint without a family.
            tunnel(8, &[&[6, 9, 0, 0, 0, 0, 0, 1, 192, 0, 2]]),
            tunnel(8, &[&[6, 5, 0, 0, 0, 0, 0]]),
        ] {
            let with = [good.clone(), bad.clone(), other.clone()].concat();
            assert_eq!(usable(&with).as_ref(), Some(&both), "{bad:?}");
            assert_eq!(usable(&bad), None);
        }
        // A sub-TLV that runs past its TLV, and a TLV past the attribute; and
        // one with a length of two octets.
        assert_eq!(usable(&tunnel(8, &[NEXT_HOP, &[4, 9, 0]])), None);
        assert_eq!(usable(&good[..good.len() - 1]), None);
        assert!(usable(&tunnel(8, &[NEXT_HOP, &[128, 0, 1, 7]])).is_some());
        assert_eq!(usable(&[]), None);
    }

    #[test]
    fn an_sr_policy_is_for_someone() {
        // RFC 9830 §4.2.1.
        let policy = tunnel(15, &[&[12, 6, 0, 0, 0, 0, 0, 200]]);
        let to = ExtendedCommunity([1, 2, 192, 0, 2, 1, 0, 0]);
        let by_as = ExtendedCommunity([0, 2, 0xfd, 0xe8, 0, 0, 0, 1]);
        assert!(is_sr_policy(Some(&policy), &[], &[to]));
        assert!(is_sr_policy(Some(&policy), &[Community::NO_ADVERTISE], &[]));
        assert!(!is_sr_policy(Some(&policy), &[], &[by_as]));
        assert!(!is_sr_policy(None, &[], &[to]));
        assert!(!is_sr_policy(Some(&tunnel(8, &[NEXT_HOP])), &[], &[to]));
    }

    #[test]
    fn a_label_index_is_read_as_written() {
        // RFC 8669 §3.1, §3.2.
        let made = prefix_sid(0x0102_0304, (16_000, 8_000));
        let want = [
            1, 0, 7, 0, 0, 0, 1, 2, 3, 4, 3, 0, 8, 0, 0, 0, 62, 128, 0, 31, 64,
        ];
        assert_eq!(made, want);
        assert!(is_prefix_sid(&made));
        assert_eq!(label_index(&made), Some(0x0102_0304));
        // After one that nobody knows, and the first of two.
        let several = [&[9, 0, 1, 0][..], &made, &prefix_sid(5, (0, 0))].concat();
        assert_eq!(label_index(&several), Some(0x0102_0304));
        assert_eq!(label_index(&[5, 0, 1, 0]), None);
        assert_eq!(label_index(&made[..8]), None);
    }

    #[test]
    fn a_prefix_sid_is_a_list_of_tlvs() {
        // RFC 8669 §3.1: a Label-Index TLV; one of type 5 (RFC 9252 §2).
        let index = [1, 0, 7, 0, 0, 0, 0, 0, 0, 100];
        assert!(is_prefix_sid(&index));
        assert!(is_prefix_sid(&[&index[..], &[5, 0, 1, 0]].concat()));
        for bad in [&index[..9], &[1, 0, 1, 0], &[5, 0], &[]] {
            assert!(!is_prefix_sid(bad), "{bad:?}");
        }
    }
}
