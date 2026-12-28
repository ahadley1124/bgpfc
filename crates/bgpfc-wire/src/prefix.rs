//! IP prefixes and their `<length, prefix>` NLRI encoding.
//!
//! Implements: RFC 4271 §4.3 (Withdrawn Routes and NLRI encoding),
//! RFC 4760 §5 (the same encoding for other address families), RFC 7606
//! §5.3 (syntactic correctness of NLRI fields), RFC 7911 §3 (the Path
//! Identifier that precedes each tuple where ADD-PATH is negotiated).

use std::cmp::Ordering;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::reader::{Reader, WriteBytes as _};
use crate::types::{AddressFamily, Afi, PathId, Safi};

/// An IP prefix in canonical form: host bits are zero.
///
/// Ordered IPv4 first, then by address, then by length.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Prefix {
    /// An IPv4 prefix.
    V4 {
        /// Network address with host bits zero.
        addr: Ipv4Addr,
        /// Prefix length, 0..=32.
        len: u8,
    },
    /// An IPv6 prefix.
    V6 {
        /// Network address with host bits zero.
        addr: Ipv6Addr,
        /// Prefix length, 0..=128.
        len: u8,
    },
    /// A destination of a family whose are no IP prefixes ([`crate::nlri`]), by
    /// a number that who keeps them gave it: the RIB keeps routes to these as it
    /// does those to prefixes. Never on the wire, and within no prefix.
    Object([u8; 4]),
}

// The RIB and FIB tables are B-trees keyed by prefix, so every lookup
// makes a score of these comparisons. Comparing the address as one integer
// gives the order the derived impl gave (octets in order, most
// significant first) at a fraction of the cost of comparing it octet by
// octet.
impl Ord for Prefix {
    fn cmp(&self, other: &Prefix) -> Ordering {
        match (self, other) {
            (Prefix::V4 { addr: a, len: l }, Prefix::V4 { addr: b, len: m }) => {
                u32::from(*a).cmp(&u32::from(*b)).then(l.cmp(m))
            }
            (Prefix::V6 { addr: a, len: l }, Prefix::V6 { addr: b, len: m }) => {
                u128::from(*a).cmp(&u128::from(*b)).then(l.cmp(m))
            }
            (Prefix::Object(a), Prefix::Object(b)) => a.cmp(b),
            (Prefix::V4 { .. }, _) | (_, Prefix::Object(_)) => Ordering::Less,
            (_, Prefix::V4 { .. }) | (Prefix::Object(_), _) => Ordering::Greater,
        }
    }
}

impl PartialOrd for Prefix {
    fn partial_cmp(&self, other: &Prefix) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Prefix {
    /// Build a prefix, zeroing host bits. `None` if `len` exceeds the
    /// address size.
    #[must_use]
    pub fn new(addr: IpAddr, len: u8) -> Option<Prefix> {
        match addr {
            IpAddr::V4(a) => (len <= 32).then(|| Prefix::V4 {
                addr: Ipv4Addr::from(mask32(u32::from(a), len)),
                len,
            }),
            IpAddr::V6(a) => (len <= 128).then(|| Prefix::V6 {
                addr: Ipv6Addr::from(mask128(u128::from(a), len)),
                len,
            }),
        }
    }

    /// The address family this prefix belongs to.
    #[must_use]
    pub const fn afi(&self) -> Afi {
        match self {
            Prefix::V4 { .. } => Afi::Ipv4,
            Prefix::V6 { .. } => Afi::Ipv6,
            Prefix::Object(_) => Afi::Unknown(0),
        }
    }

    /// Whether it stands for a destination that is no IP prefix, and so has none
    /// of an address, a length and prefixes within it.
    #[must_use]
    pub const fn is_object(&self) -> bool {
        matches!(self, Prefix::Object(_))
    }

    /// Whether its addresses are no hosts on any network, so that a route to it is nothing
    /// that a neighbor should send: RFC 4271 §6.3 has such a prefix, "e.g., an unexpected
    /// multicast IP address", ignored. A default route is none of them, nor is any other
    /// network at the address zero.
    ///
    /// NOTE(interop): the RFC does not say which. These are the ones BIRD ignores: this
    /// network and loopback (RFC 1122 §3.2.1.3), multicast and the limited broadcast address;
    /// of IPv6 loopback, link-local and multicast addresses (RFC 4291 §2.4), and
    /// those that hold one of the IPv4 ones (§2.5.5). Private addresses and `240.0.0.0/4`
    /// are for import policy to reject.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn is_bogus(&self) -> bool {
        let v4 =
            |a: Ipv4Addr| matches!(a.octets()[0], 0 | 127 | 224..=239) || a == Ipv4Addr::BROADCAST;
        match self {
            Prefix::V4 { addr, .. } => !addr.is_unspecified() && v4(*addr),
            Prefix::V6 { addr, .. } => {
                addr.is_multicast()
                    || addr.is_unicast_link_local()
                    // `::1` is `::0.0.0.1`.
                    || !addr.is_unspecified() && addr.to_ipv4().is_some_and(v4)
            }
            Prefix::Object(_) => false,
        }
    }

    /// Prefix length in bits.
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        match self {
            Prefix::V4 { len, .. } | Prefix::V6 { len, .. } => *len,
            Prefix::Object(_) => 0,
        }
    }

    /// Network address.
    #[must_use]
    pub const fn addr(&self) -> IpAddr {
        match self {
            Prefix::V4 { addr, .. } => IpAddr::V4(*addr),
            Prefix::V6 { addr, .. } => IpAddr::V6(*addr),
            Prefix::Object(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        }
    }

    /// The prefix of `addr` alone.
    #[must_use]
    pub const fn host(addr: IpAddr) -> Prefix {
        match addr {
            IpAddr::V4(addr) => Prefix::V4 { addr, len: 32 },
            IpAddr::V6(addr) => Prefix::V6 { addr, len: 128 },
        }
    }

    /// Whether `other` is this prefix or a more specific one within it.
    #[must_use]
    pub fn contains(&self, other: &Prefix) -> bool {
        if self.is_object() || other.is_object() {
            return self == other;
        }
        self.prefix_len() <= other.prefix_len() && self.covers(other.addr())
    }

    /// The unicast family of its routes.
    #[must_use]
    pub const fn family(&self) -> AddressFamily {
        match self {
            Prefix::V4 { .. } => AddressFamily::IPV4_UNICAST,
            Prefix::V6 { .. } => AddressFamily::IPV6_UNICAST,
            Prefix::Object(_) => AddressFamily {
                afi: Afi::Unknown(0),
                safi: Safi::Unknown(0),
            },
        }
    }

    /// Whether `addr` is one of its addresses.
    #[must_use]
    pub fn covers(&self, addr: IpAddr) -> bool {
        Prefix::new(addr, self.prefix_len()) == Some(*self)
    }

    /// The default route of this prefix's family.
    #[must_use]
    pub const fn default_route(afi: Afi) -> Option<Prefix> {
        match afi {
            Afi::Ipv4 => Some(Prefix::V4 {
                addr: Ipv4Addr::UNSPECIFIED,
                len: 0,
            }),
            Afi::Ipv6 => Some(Prefix::V6 {
                addr: Ipv6Addr::UNSPECIFIED,
                len: 0,
            }),
            Afi::Unknown(_) => None,
        }
    }

    /// Append the `<length, prefix>` tuple: one length octet, then the
    /// minimum number of octets holding `len` bits (RFC 4271 §4.3).
    pub fn encode(&self, out: &mut Vec<u8>) {
        if self.is_object() {
            return;
        }
        let len = self.prefix_len();
        out.put_u8(len);
        let octets = prefix_octets(len);
        match self {
            Prefix::V4 { addr, .. } => out.put_bytes(&addr.octets()[..octets]),
            Prefix::V6 { addr, .. } => out.put_bytes(&addr.octets()[..octets]),
            Prefix::Object(_) => {}
        }
    }

    /// Append a Path Identifier and then the `<length, prefix>` tuple: the
    /// extended NLRI encoding of RFC 7911 §3.
    pub fn encode_with_id(&self, id: PathId, out: &mut Vec<u8>) {
        out.put_u32(id.0);
        self.encode(out);
    }

    /// Decode one extended NLRI tuple of family `afi`: a four-octet Path
    /// Identifier and then what [`Prefix::decode`] reads (RFC 7911 §3).
    ///
    /// # Errors
    /// As [`Prefix::decode`]; a Path Identifier cut short is
    /// [`NlriError::Truncated`].
    pub fn decode_with_id(r: &mut Reader<'_>, afi: Afi) -> Result<(PathId, Prefix), NlriError> {
        let id = PathId(r.u32().map_err(|_| NlriError::Truncated)?);
        Ok((id, Prefix::decode(r, afi)?))
    }

    /// Decode one `<length, prefix>` tuple of family `afi`. Trailing bits
    /// beyond the prefix length are zeroed (RFC 4271 §4.3: their value is
    /// irrelevant).
    ///
    /// # Errors
    /// [`NlriError`] when the field is syntactically incorrect per RFC 7606
    /// §5.3: a length over the family's address size, or a tuple that runs
    /// past the end of the field. Families other than IPv4 and IPv6 cannot
    /// be decoded.
    pub fn decode(r: &mut Reader<'_>, afi: Afi) -> Result<Prefix, NlriError> {
        let max = match afi {
            Afi::Ipv4 => 32,
            Afi::Ipv6 => 128,
            Afi::Unknown(_) => return Err(NlriError::UnsupportedAfi(afi)),
        };
        let len = r.u8().map_err(|_| NlriError::Truncated)?;
        if len > max {
            return Err(NlriError::LengthTooLong { len, max });
        }
        let bytes = r
            .take(prefix_octets(len))
            .map_err(|_| NlriError::Truncated)?;
        let prefix = if afi == Afi::Ipv4 {
            let mut o = [0u8; 4];
            o[..bytes.len()].copy_from_slice(bytes);
            Prefix::V4 {
                addr: Ipv4Addr::from(mask32(u32::from_be_bytes(o), len)),
                len,
            }
        } else {
            let mut o = [0u8; 16];
            o[..bytes.len()].copy_from_slice(bytes);
            Prefix::V6 {
                addr: Ipv6Addr::from(mask128(u128::from_be_bytes(o), len)),
                len,
            }
        };
        Ok(prefix)
    }
}

/// Octets needed to carry `bits` prefix bits.
const fn prefix_octets(bits: u8) -> usize {
    (bits as usize).div_ceil(8)
}

const fn mask32(v: u32, len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        v & (u32::MAX << (32 - len as u32))
    }
}

const fn mask128(v: u128, len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        v & (u128::MAX << (128 - len as u32))
    }
}

/// Decode a whole Withdrawn Routes or NLRI field of family `afi`.
///
/// # Errors
/// As [`Prefix::decode`]; the field is all-or-nothing (RFC 7606 §5.3).
pub fn decode_prefixes(bytes: &[u8], afi: Afi) -> Result<Vec<Prefix>, NlriError> {
    let mut r = Reader::new(bytes);
    let mut out = Vec::new();
    while !r.is_empty() {
        out.push(Prefix::decode(&mut r, afi)?);
    }
    Ok(out)
}

/// Encode prefixes back to back.
pub fn encode_prefixes(prefixes: &[Prefix], out: &mut Vec<u8>) {
    for p in prefixes {
        p.encode(out);
    }
}

/// Decode a whole field of extended NLRI tuples of family `afi` (RFC 7911
/// §3): the prefixes and, beside them, their Path Identifiers.
///
/// # Errors
/// As [`decode_prefixes`]; the field is all-or-nothing.
pub fn decode_prefixes_with_ids(
    bytes: &[u8],
    afi: Afi,
) -> Result<(Vec<Prefix>, Vec<PathId>), NlriError> {
    let mut r = Reader::new(bytes);
    let mut prefixes = Vec::new();
    let mut ids = Vec::new();
    while !r.is_empty() {
        let (id, prefix) = Prefix::decode_with_id(&mut r, afi)?;
        prefixes.push(prefix);
        ids.push(id);
    }
    Ok((prefixes, ids))
}

/// Encode extended NLRI tuples back to back (RFC 7911 §3): `ids[i]` goes
/// with `prefixes[i]`. The caller has checked that the lists are as long
/// as each other; any tuple without an identifier is left out.
pub fn encode_prefixes_with_ids(prefixes: &[Prefix], ids: &[PathId], out: &mut Vec<u8>) {
    for (p, id) in prefixes.iter().zip(ids) {
        p.encode_with_id(*id, out);
    }
}

/// Why an NLRI field is syntactically incorrect (RFC 7606 §5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NlriError {
    /// A prefix length larger than the address family allows.
    LengthTooLong {
        /// The length found.
        len: u8,
        /// The family's maximum.
        max: u8,
    },
    /// The last tuple runs past the end of the field.
    Truncated,
    /// A destination that is not encoded as its family has it.
    Malformed,
    /// NLRI of this family cannot be parsed by this implementation.
    UnsupportedAfi(Afi),
}

impl fmt::Display for NlriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NlriError::LengthTooLong { len, max } => {
                write!(f, "prefix length {len} exceeds {max}")
            }
            NlriError::Truncated => f.write_str("NLRI truncated"),
            NlriError::Malformed => f.write_str("NLRI malformed"),
            NlriError::UnsupportedAfi(afi) => write!(f, "unsupported AFI {}", afi.to_u16()),
        }
    }
}

impl std::error::Error for NlriError {}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Prefix::Object(n) = self {
            return write!(f, "object {}", u32::from_be_bytes(*n));
        }
        write!(f, "{}/{}", self.addr(), self.prefix_len())
    }
}

impl fmt::Debug for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Why a textual prefix did not parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsePrefixError;

impl fmt::Display for ParsePrefixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected address/length")
    }
}

impl std::error::Error for ParsePrefixError {}

impl FromStr for Prefix {
    type Err = ParsePrefixError;

    /// Parse `address/length`. Host bits are zeroed.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, len) = s.split_once('/').ok_or(ParsePrefixError)?;
        let addr: IpAddr = addr.parse().map_err(|_| ParsePrefixError)?;
        let len: u8 = len.parse().map_err(|_| ParsePrefixError)?;
        Prefix::new(addr, len).ok_or(ParsePrefixError)
    }
}

/// An IPv4 prefix in five octets, to key large tables with: in a table of a
/// million routes the key is a good part of what a route costs, and this one is
/// 5 octets against [`Prefix`]'s 18. Ordered like the `Prefix` it stands for.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
#[repr(C, packed)]
pub struct Ipv4Key {
    addr: u32,
    len: u8,
}

impl Ipv4Key {
    /// The key of an IPv4 prefix; `None` for an IPv6 one.
    #[must_use]
    pub fn new(prefix: Prefix) -> Option<Ipv4Key> {
        match prefix {
            Prefix::V4 { addr, len } => Some(Ipv4Key {
                addr: u32::from(addr),
                len,
            }),
            Prefix::V6 { .. } | Prefix::Object(_) => None,
        }
    }

    /// The 40 bits of it, the address before the length.
    #[must_use]
    pub fn to_bits(self) -> u64 {
        u64::from(self.addr) << 8 | u64::from(self.len)
    }

    /// The prefix this key stands for.
    #[must_use]
    pub fn prefix(self) -> Prefix {
        Prefix::V4 {
            addr: Ipv4Addr::from(self.addr),
            len: self.len,
        }
    }
}

impl Ord for Ipv4Key {
    fn cmp(&self, other: &Ipv4Key) -> Ordering {
        // Copies: the fields of a packed struct are not borrowed.
        let (a, l, b, m) = (self.addr, self.len, other.addr, other.len);
        a.cmp(&b).then(l.cmp(&m))
    }
}

impl PartialOrd for Ipv4Key {
    fn partial_cmp(&self, other: &Ipv4Key) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for Ipv4Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.prefix(), f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn canonical_form_zeroes_host_bits() {
        assert_eq!(p("10.1.2.3/8"), p("10.0.0.0/8"));
        assert_eq!(p("10.1.2.3/8").to_string(), "10.0.0.0/8");
        assert_eq!(p("2001:db8:ffff::1/32").to_string(), "2001:db8::/32");
        assert_eq!(p("192.0.2.1/32").to_string(), "192.0.2.1/32");
        assert_eq!(p("0.0.0.0/0"), Prefix::default_route(Afi::Ipv4).unwrap());
        assert_eq!(p("::/0"), Prefix::default_route(Afi::Ipv6).unwrap());
        assert!("10.0.0.0/33".parse::<Prefix>().is_err());
        assert!("::/129".parse::<Prefix>().is_err());
        assert!("10.0.0.0".parse::<Prefix>().is_err());
        assert!("x/8".parse::<Prefix>().is_err());
    }

    #[test]
    fn networks_of_no_hosts_are_bogus() {
        let bogus = [
            "0.0.0.1/32",
            "0.1.0.0/16",
            "127.0.0.0/8",
            "127.1.2.0/24",
            "224.0.0.0/4",
            "239.255.255.255/32",
            "255.255.255.255/32",
            "::1/128",
            "fe80::/10",
            "febf::/16",
            "ff00::/8",
            "ff02::1/128",
            "::127.0.0.1/128",
            "::224.0.0.0/100",
            "::ffff:0.0.0.0/96",
            "::ffff:127.0.0.0/104",
        ];
        // Any network at the address zero, what private ones there are, and the neighbors of
        // those above.
        let others = [
            "0.0.0.0/0",
            "0.0.0.0/8",
            "0.0.0.0/32",
            "1.0.0.0/8",
            "10.0.0.0/8",
            "126.0.0.0/7",
            "128.0.0.0/8",
            "169.254.0.0/16",
            "192.168.0.0/16",
            "223.255.255.0/24",
            "240.0.0.0/4",
            "255.255.255.254/32",
            "::/0",
            "::/128",
            "::10.0.0.0/104",
            "::ffff:192.0.2.0/120",
            "64:ff9b::/96",
            "2001:db8::/32",
            "fc00::/7",
            "fe00::/9",
            "fec0::/10",
        ];
        for s in bogus {
            assert!(p(s).is_bogus(), "{s}");
        }
        for s in others {
            assert!(!p(s).is_bogus(), "{s}");
        }
        assert!(!Prefix::Object([127, 0, 0, 1]).is_bogus());
    }

    #[test]
    fn encoding_uses_the_minimum_octets() {
        // RFC 4271 §4.3.
        let cases: &[(&str, &[u8])] = &[
            ("0.0.0.0/0", &[0]),
            ("10.0.0.0/8", &[8, 10]),
            ("10.1.0.0/9", &[9, 10, 0]),
            ("192.0.2.0/24", &[24, 192, 0, 2]),
            ("192.0.2.1/32", &[32, 192, 0, 2, 1]),
            ("::/0", &[0]),
            ("2001:db8::/32", &[32, 0x20, 0x01, 0x0d, 0xb8]),
            ("2001:db8::/33", &[33, 0x20, 0x01, 0x0d, 0xb8, 0]),
        ];
        for (text, wire) in cases {
            let prefix = p(text);
            let mut out = Vec::new();
            prefix.encode(&mut out);
            assert_eq!(&out, wire, "{text}");
            let mut r = Reader::new(wire);
            assert_eq!(
                Prefix::decode(&mut r, prefix.afi()).unwrap(),
                prefix,
                "{text}"
            );
            assert!(r.is_empty());
        }
    }

    #[test]
    fn trailing_bits_are_ignored_on_decode() {
        // RFC 4271 §4.3: the value of trailing bits is irrelevant.
        let mut r = Reader::new(&[9, 10, 0xff]);
        assert_eq!(
            Prefix::decode(&mut r, Afi::Ipv4).unwrap(),
            p("10.128.0.0/9")
        );
    }

    #[test]
    fn field_decoding_and_syntax_errors() {
        // RFC 7606 §5.3.
        let field = [8, 10, 24, 192, 0, 2, 0];
        assert_eq!(
            decode_prefixes(&field, Afi::Ipv4).unwrap(),
            vec![p("10.0.0.0/8"), p("192.0.2.0/24"), p("0.0.0.0/0")]
        );
        assert_eq!(decode_prefixes(&[], Afi::Ipv6).unwrap(), vec![]);
        assert_eq!(
            decode_prefixes(&[33, 1, 2, 3, 4, 5], Afi::Ipv4),
            Err(NlriError::LengthTooLong { len: 33, max: 32 })
        );
        assert_eq!(
            decode_prefixes(&[129], Afi::Ipv6),
            Err(NlriError::LengthTooLong { len: 129, max: 128 })
        );
        assert_eq!(
            decode_prefixes(&[24, 192, 0], Afi::Ipv4),
            Err(NlriError::Truncated)
        );
        assert_eq!(
            decode_prefixes(&[8, 10], Afi::Unknown(25)),
            Err(NlriError::UnsupportedAfi(Afi::Unknown(25)))
        );
        let mut out = Vec::new();
        encode_prefixes(
            &[p("10.0.0.0/8"), p("192.0.2.0/24"), p("0.0.0.0/0")],
            &mut out,
        );
        assert_eq!(out, field);
    }

    #[test]
    fn extended_tuples_carry_a_path_identifier_first() {
        // RFC 7911 §3: Path Identifier (4 octets), Length, Prefix.
        let field = [
            0, 0, 0, 1, 24, 192, 0, 2, // path 1, 192.0.2.0/24
            0xde, 0xad, 0xbe, 0xef, 0, // path 0xdeadbeef, 0.0.0.0/0
        ];
        let (prefixes, ids) = decode_prefixes_with_ids(&field, Afi::Ipv4).unwrap();
        assert_eq!(prefixes, vec![p("192.0.2.0/24"), p("0.0.0.0/0")]);
        assert_eq!(ids, vec![PathId(1), PathId(0xdead_beef)]);
        let mut out = Vec::new();
        encode_prefixes_with_ids(&prefixes, &ids, &mut out);
        assert_eq!(out, field);
        // IPv6, and the same prefix with two paths: each is its own tuple.
        let field6 = [
            0, 0, 0, 7, 32, 0x20, 0x01, 0x0d, 0xb8, //
            0, 0, 0, 8, 32, 0x20, 0x01, 0x0d, 0xb8,
        ];
        let (prefixes, ids) = decode_prefixes_with_ids(&field6, Afi::Ipv6).unwrap();
        assert_eq!(prefixes, vec![p("2001:db8::/32"); 2]);
        assert_eq!(ids, vec![PathId(7), PathId(8)]);
        assert_eq!(
            decode_prefixes_with_ids(&[], Afi::Ipv4).unwrap(),
            (vec![], vec![])
        );
    }

    #[test]
    fn extended_tuples_have_the_same_syntax_errors() {
        // RFC 7606 §5.3 with RFC 7911 §3: a cut Path Identifier, a length
        // over the family's size and a tuple that runs past the field.
        for cut in 1..4 {
            assert_eq!(
                decode_prefixes_with_ids(&[0, 0, 0, 1][..cut], Afi::Ipv4),
                Err(NlriError::Truncated)
            );
        }
        assert_eq!(
            decode_prefixes_with_ids(&[0, 0, 0, 1], Afi::Ipv4),
            Err(NlriError::Truncated)
        );
        assert_eq!(
            decode_prefixes_with_ids(&[0, 0, 0, 1, 33, 1, 2, 3, 4, 5], Afi::Ipv4),
            Err(NlriError::LengthTooLong { len: 33, max: 32 })
        );
        assert_eq!(
            decode_prefixes_with_ids(&[0, 0, 0, 1, 24, 192, 0], Afi::Ipv4),
            Err(NlriError::Truncated)
        );
        assert_eq!(
            decode_prefixes_with_ids(&[0, 0, 0, 1, 8, 10], Afi::Unknown(25)),
            Err(NlriError::UnsupportedAfi(Afi::Unknown(25)))
        );
        // Without the capability the same octets are another encoding, and
        // here none that parses: three zero lengths, a /1, then a length of
        // 192.
        assert!(decode_prefixes(&[0, 0, 0, 1, 24, 192, 0, 2], Afi::Ipv4).is_err());
    }

    #[test]
    fn ordering_is_total_and_stable() {
        let mut v = vec![p("10.0.0.0/8"), p("::/0"), p("10.0.0.0/9"), p("9.0.0.0/8")];
        v.sort();
        assert_eq!(
            v,
            vec![p("9.0.0.0/8"), p("10.0.0.0/8"), p("10.0.0.0/9"), p("::/0")]
        );
    }

    #[test]
    fn ipv4_key_is_five_octets_and_only_for_ipv4() {
        assert_eq!(size_of::<Ipv4Key>(), 5);
        let p: Prefix = "192.0.2.0/24".parse().unwrap();
        let k = Ipv4Key::new(p).unwrap();
        assert_eq!(k.prefix(), p);
        assert_eq!(format!("{k:?}"), "192.0.2.0/24");
        assert!(Ipv4Key::new("2001:db8::/32".parse().unwrap()).is_none());
        let shorter = Ipv4Key::new("192.0.2.0/23".parse().unwrap()).unwrap();
        assert!(shorter < k);
    }
}
