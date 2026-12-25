//! NLRI with labels, of VPNs, and what decides who gets them.
//!
//! Implements: RFC 8277 §2.2 and §2.4 (a label and a prefix, one label as we do
//! not advertise the Multiple Labels Capability), RFC 4364 §4.2 and RFC 4659
//! §3.2 (Route Distinguishers, and the VPN-IPv4 and VPN-IPv6 families with
//! their next hops), RFC 4684 §4 (Route Target membership), RFC 9830 §2.1 (the
//! NLRI of an SR Policy, whose substance is in its Tunnel Encapsulation
//! attribute).
//!
//! The label is no part of the destination: two routes that differ in it alone
//! are comparable (RFC 8277 §3.1).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::community::ExtendedCommunity;
use crate::nlri::Nlri;
use crate::prefix::{NlriError, Prefix};
use crate::reader::{Reader, WriteBytes as _};
use crate::types::Afi;

/// The SAFI of labeled unicast (RFC 8277 §2).
pub const LABELED: u8 = 4;
/// The SAFI of labeled VPN addresses (RFC 4364 §4.3.4).
pub const VPN: u8 = 128;
/// The SAFI of Route Target membership (RFC 4684 §4).
pub const ROUTE_TARGET: u8 = 132;
/// The SAFI of SR Policy (RFC 9830 §2.1).
pub const SR_POLICY: u8 = 73;

/// An MPLS label: 20 bits (RFC 3032 §2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label(u32);

impl Label {
    /// "Implicit NULL" (RFC 3032 §2.1): the one who gets it takes off the label
    /// and pushes none.
    pub const IMPLICIT_NULL: Label = Label(3);
    /// "IPv6 Explicit NULL" (RFC 3032 §2.1): an IPv6 packet is under it.
    pub const IPV6_EXPLICIT_NULL: Label = Label(2);
    /// The first that is not reserved.
    pub const FIRST: Label = Label(16);
    /// The last there is.
    pub const LAST: Label = Label(0xf_ffff);

    /// One of 20 bits.
    #[must_use]
    pub const fn new(v: u32) -> Option<Label> {
        if v <= Label::LAST.0 {
            Some(Label(v))
        } else {
            None
        }
    }

    /// The number.
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        self.0
    }

    /// The label in the first 20 bits of three octets.
    #[must_use]
    pub const fn from_octets(o: [u8; 3]) -> Label {
        Label((o[0] as u32) << 12 | (o[1] as u32) << 4 | (o[2] as u32) >> 4)
    }

    /// Three octets, with the bottom-of-stack bit set.
    #[must_use]
    pub fn octets(self) -> [u8; 3] {
        let [_, a, b, c] = (self.0 << 4 | 1).to_be_bytes();
        [a, b, c]
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// What stands for the label in a withdrawal (RFC 8277 §2.4): "SHOULD be set to
/// 0x800000".
const COMPATIBILITY: [u8; 3] = [0x80, 0, 0];

/// A Route Distinguisher (RFC 4364 §4.2), which makes the addresses of one VPN
/// differ from the same of another.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteDistinguisher(pub [u8; 8]);

impl RouteDistinguisher {
    /// The one of next hops (RFC 4364 §4.3.2): "an RD of 0".
    pub const ZERO: RouteDistinguisher = RouteDistinguisher([0; 8]);
}

impl fmt::Display for RouteDistinguisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        administered(self.0, f)
    }
}

impl fmt::Debug for RouteDistinguisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// `ADMINISTRATOR:NUMBER` of six octets after a type in two, as Route
/// Distinguishers and Route Targets are written alike.
fn administered(v: [u8; 8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let short = |a, b| u16::from_be_bytes([a, b]);
    let long = |a, b, c, d| u32::from_be_bytes([a, b, c, d]);
    match v[1] {
        0 => write!(f, "{}:{}", short(v[2], v[3]), long(v[4], v[5], v[6], v[7])),
        1 => {
            let addr = Ipv4Addr::new(v[2], v[3], v[4], v[5]);
            write!(f, "{addr}:{}", short(v[6], v[7]))
        }
        2 => write!(f, "{}:{}", long(v[2], v[3], v[4], v[5]), short(v[6], v[7])),
        _ => {
            f.write_str("0x")?;
            v.iter().try_for_each(|b| write!(f, "{b:02x}"))
        }
    }
}

/// Why a text is no Route Distinguisher or Route Target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseAdministered;

impl fmt::Display for ParseAdministered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected AS:NUMBER or ADDRESS:NUMBER")
    }
}

impl std::error::Error for ParseAdministered {}

/// The type (0, 1 or 2) and the six octets after it.
fn parse_administered(s: &str) -> Result<(u8, [u8; 6]), ParseAdministered> {
    let (by, number) = s.rsplit_once(':').ok_or(ParseAdministered)?;
    let number: u32 = number.parse().map_err(|_| ParseAdministered)?;
    let short = || u16::try_from(number).map_err(|_| ParseAdministered);
    let mut out = [0; 6];
    if let Ok(addr) = by.parse::<Ipv4Addr>() {
        out[..4].copy_from_slice(&addr.octets());
        out[4..].copy_from_slice(&short()?.to_be_bytes());
        return Ok((1, out));
    }
    let asn: u32 = by.parse().map_err(|_| ParseAdministered)?;
    if let Ok(asn) = u16::try_from(asn) {
        out[..2].copy_from_slice(&asn.to_be_bytes());
        out[2..].copy_from_slice(&number.to_be_bytes());
        return Ok((0, out));
    }
    out[..4].copy_from_slice(&asn.to_be_bytes());
    out[4..].copy_from_slice(&short()?.to_be_bytes());
    Ok((2, out))
}

impl FromStr for RouteDistinguisher {
    type Err = ParseAdministered;

    /// `AS:NUMBER` or `ADDRESS:NUMBER`.
    fn from_str(s: &str) -> Result<RouteDistinguisher, ParseAdministered> {
        let (kind, v) = parse_administered(s)?;
        let mut out = [0, kind, 0, 0, 0, 0, 0, 0];
        out[2..].copy_from_slice(&v);
        Ok(RouteDistinguisher(out))
    }
}

/// A Route Target (RFC 4364 §4.3.1): an extended community that says which VPNs
/// a route is for.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteTarget(pub ExtendedCommunity);

impl RouteTarget {
    /// The one that `c` is, if it is one: sub-type 2 of the transitive types 0
    /// to 2 (RFC 4360 §4, RFC 5668 §2).
    #[must_use]
    pub fn of(c: ExtendedCommunity) -> Option<RouteTarget> {
        matches!(c.0, [0..=2, 2, ..]).then_some(RouteTarget(c))
    }
}

impl fmt::Display for RouteTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut v = self.0.0;
        v[1] = v[0];
        administered(v, f)
    }
}

impl fmt::Debug for RouteTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for RouteTarget {
    type Err = ParseAdministered;

    fn from_str(s: &str) -> Result<RouteTarget, ParseAdministered> {
        let (kind, v) = parse_administered(s)?;
        let mut out = [kind, 2, 0, 0, 0, 0, 0, 0];
        out[2..].copy_from_slice(&v);
        Ok(RouteTarget(ExtendedCommunity(out)))
    }
}

/// Octets that hold `bits`.
fn octets_of(bits: u8) -> usize {
    usize::from(bits.div_ceil(8))
}

/// The first `len` bits of `octets` with zeros after them.
fn cleared(octets: &[u8], len: u8) -> Vec<u8> {
    let mut v = octets.to_vec();
    if let (Some(last), rest @ 1..) = (v.last_mut(), len % 8) {
        *last &= !(0xff >> rest);
    }
    v
}

/// Read a label and a prefix of `afi`, after a Route Distinguisher with `vpn`
/// (RFC 8277 §2.2). The key is the length of the prefix alone, the Route
/// Distinguisher and the prefix; the rest is the label, which means nothing in
/// a withdrawal.
pub(crate) fn read_labeled(
    r: &mut Reader<'_>,
    afi: Afi,
    vpn: bool,
    withdrawn: bool,
) -> Result<Nlri, NlriError> {
    let cut = |_| NlriError::Truncated;
    let before: u8 = if vpn { 24 + 64 } else { 24 };
    let max = before + if afi == Afi::Ipv4 { 32 } else { 128 };
    let bits = r.u8().map_err(cut)?;
    let octets = r.take(octets_of(bits)).map_err(cut)?;
    let len = (bits.checked_sub(before).filter(|_| bits <= max)).ok_or(NlriError::Malformed)?;
    let (label, rest) = octets.split_at(3);
    let (rd, prefix) = rest.split_at(if vpn { 8 } else { 0 });
    let label = Label::from_octets([label[0], label[1], label[2]]);
    Ok(Nlri {
        key: [&[len], rd, &cleared(prefix, len)].concat().into(),
        rest: if withdrawn {
            Box::default()
        } else {
            label.octets().into()
        },
    })
}

/// Append the NLRI, a withdrawal if there is no label.
pub(crate) fn write_labeled(key: &[u8], rest: &[u8], vpn: bool, out: &mut Vec<u8>) {
    let label = if rest.is_empty() {
        &COMPATIBILITY
    } else {
        rest
    };
    // invariant: read as an NLRI whose length in bits fits an octet, or made
    // with one label.
    let labels = u8::try_from(label.len() * 8).unwrap_or(u8::MAX);
    out.put_u8(key[0] + labels + if vpn { 64 } else { 0 });
    out.put_bytes(label);
    out.put_bytes(&key[1..]);
}

/// The key of `prefix` in the VPN of `rd`, or among labeled routes without one.
#[must_use]
pub fn labeled_key(rd: Option<RouteDistinguisher>, prefix: Prefix) -> Box<[u8]> {
    let mut own = Vec::new();
    prefix.encode(&mut own);
    let rd = rd.map_or(Vec::new(), |rd| rd.0.to_vec());
    [&own[..1], &rd, &own[1..]].concat().into()
}

/// The parts of a labeled key: what [`labeled_key`] made it from.
#[must_use]
pub fn labeled_parts(
    key: &[u8],
    afi: Afi,
    vpn: bool,
) -> Option<(Option<RouteDistinguisher>, Prefix)> {
    let (len, rest) = key.split_first()?;
    let (rd, octets) = rest.split_at_checked(if vpn { 8 } else { 0 })?;
    let rd = vpn.then(|| rd.try_into().map(RouteDistinguisher));
    let nlri = [&[*len], octets].concat();
    let prefix = Prefix::decode(&mut Reader::new(&nlri), afi).ok()?;
    Some((rd.transpose().ok()?, prefix))
}

/// Read a Route Target membership NLRI (RFC 4684 §4): "a prefix of 0 to 96
/// bits", and not one of 1 to 31.
pub(crate) fn read_target(r: &mut Reader<'_>) -> Result<Nlri, NlriError> {
    let cut = |_| NlriError::Truncated;
    let bits = r.u8().map_err(cut)?;
    let octets = r.take(octets_of(bits)).map_err(cut)?;
    if !matches!(bits, 0 | 32..=96) {
        return Err(NlriError::Malformed);
    }
    Ok(Nlri {
        key: [&[bits][..], &cleared(octets, bits)].concat().into(),
        rest: Box::default(),
    })
}

/// The membership NLRI of `target` from `asn`: all of its 96 bits.
#[must_use]
pub fn target_key(asn: u32, target: RouteTarget) -> Box<[u8]> {
    [&[96][..], &asn.to_be_bytes(), &target.0.0].concat().into()
}

/// Whether the membership `key` is for routes with the target `c`.
#[must_use]
pub fn is_member(key: &[u8], c: ExtendedCommunity) -> bool {
    let Some((bits, octets)) = key.split_first() else {
        return false;
    };
    // The origin AS says who wants them, not which.
    let Some(target) = octets.get(4..) else {
        return true;
    };
    let len = bits.saturating_sub(32);
    let whole = usize::from(len / 8);
    if target.get(..whole) != c.0.get(..whole) {
        return false;
    }
    let mask = !(0xff_u8.checked_shr(u32::from(len % 8)).unwrap_or(0));
    match (target.get(whole), c.0.get(whole)) {
        (Some(a), Some(b)) => a & mask == b & mask,
        _ => true,
    }
}

/// Read the NLRI of an SR Policy (RFC 9830 §2.1): 96 bits for AFI 1, 192 for 2.
pub(crate) fn read_policy(r: &mut Reader<'_>, afi: Afi) -> Result<Nlri, NlriError> {
    let cut = |_| NlriError::Truncated;
    let bits = r.u8().map_err(cut)?;
    let octets = r.take(octets_of(bits)).map_err(cut)?;
    if bits != if afi == Afi::Ipv4 { 96 } else { 192 } {
        return Err(NlriError::Malformed);
    }
    Ok(Nlri {
        key: [&[bits][..], octets].concat().into(),
        rest: Box::default(),
    })
}

/// `65000:100:192.0.2.0/24`, or the prefix alone.
pub(crate) fn show_labeled(
    key: &[u8],
    afi: Afi,
    vpn: bool,
    f: &mut fmt::Formatter<'_>,
) -> fmt::Result {
    match labeled_parts(key, afi, vpn) {
        Some((Some(rd), prefix)) => write!(f, "{rd}:{prefix}"),
        Some((None, prefix)) => write!(f, "{prefix}"),
        None => f.write_str("?"),
    }
}

/// `default`, `65000` for all targets of an AS, `65000:rt 65000:100`, or the
/// part of a target that counts with its length.
pub(crate) fn show_target(key: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let (Some(bits), Some(asn)) = (key.first(), key.get(1..5)) else {
        return f.write_str("default");
    };
    let asn = asn.iter().fold(0, |n, b| n << 8 | u32::from(*b));
    let mut target = [0; 8];
    let given = &key[5..];
    target[..given.len()].copy_from_slice(given);
    let c = ExtendedCommunity(target);
    write!(f, "origin-as {asn}")?;
    match (bits, RouteTarget::of(c)) {
        (32, _) => Ok(()),
        (96, Some(target)) => write!(f, " target {target}"),
        (96, None) => write!(f, " target {c}"),
        _ => write!(f, " target {c}/{}", bits - 32),
    }
}

/// `color 100 endpoint 192.0.2.1 distinguisher 1`.
pub(crate) fn show_policy(key: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let number = |at: usize| {
        let octets = key.get(at..at + 4).unwrap_or_default();
        octets.iter().fold(0, |n, b| n << 8 | u32::from(*b))
    };
    let endpoint: IpAddr = match key.get(9..) {
        Some(v) if v.len() == 16 => {
            Ipv6Addr::from(<[u8; 16]>::try_from(v).unwrap_or([0; 16])).into()
        }
        _ => Ipv4Addr::from(number(9)).into(),
    };
    write!(
        f,
        "color {} endpoint {endpoint} distinguisher {}",
        number(5),
        number(1)
    )
}

#[cfg(test)]
mod tests;
