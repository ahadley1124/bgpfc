//! What `community-set` blocks hold: communities with a range or anything
//! at all in place of a number (`docs/config.md`, "Community sets").
//!
//! A community of any of the three kinds is read as three numbers, so that
//! one form of pattern serves all: `asn:value` (RFC 1997), the type with the
//! global and the local administrator of an extended one (RFC 4360 §3), and
//! the three parts of a large one (RFC 8092 §3).

use std::fmt;

use bgpfc_wire::community::{Community, ExtendedCommunity, LargeCommunity};

/// The three kinds of community, each an attribute of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CommunityKind {
    /// COMMUNITIES (RFC 1997).
    Standard,
    /// Extended Communities (RFC 4360).
    Extended,
    /// Large Communities (RFC 8092).
    Large,
}

impl CommunityKind {
    /// The word for the kind in the configuration.
    #[must_use]
    pub const fn keyword(self) -> &'static str {
        match self {
            CommunityKind::Standard => "community",
            CommunityKind::Extended => "ext-community",
            CommunityKind::Large => "large-community",
        }
    }

    /// The kind that `word` names, of a set if it ends in `-set`.
    pub(crate) fn of(word: &str) -> Option<CommunityKind> {
        [
            CommunityKind::Standard,
            CommunityKind::Extended,
            CommunityKind::Large,
        ]
        .into_iter()
        .find(|k| word.strip_suffix("-set").unwrap_or(word) == k.keyword())
    }
}

impl fmt::Display for CommunityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.keyword())
    }
}

/// The numbers a pattern compares.
pub trait Fields: Copy {
    /// The parts of the community, in the order they are written.
    fn fields(self) -> [u32; 3];
}

impl Fields for Community {
    fn fields(self) -> [u32; 3] {
        [self.0 >> 16, self.0 & 0xffff, 0]
    }
}

impl Fields for LargeCommunity {
    fn fields(self) -> [u32; 3] {
        [self.global, self.local1, self.local2]
    }
}

impl Fields for ExtendedCommunity {
    /// The Type field, and the value as its type divides it: two octets and
    /// four in the two-octet AS specific one (RFC 4360 §3.1), four and two
    /// in the IPv4 address specific and the four-octet AS specific one
    /// (§3.2; RFC 5668 §2). Any other is divided like the first.
    fn fields(self) -> [u32; 3] {
        let [high, low, value @ ..] = self.0;
        let kind = u32::from(u16::from_be_bytes([high, low]));
        // invariant: six octets, divided after two or four of them.
        let number = |octets: &[u8]| octets.iter().fold(0, |n, o| n << 8 | u32::from(*o));
        let (global, local) = value.split_at(if matches!(high & 0x3f, 1 | 2) { 4 } else { 2 });
        [kind, number(global), number(local)]
    }
}

/// One entry of a set: a range, both ends included, for each number.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CommunityPattern(pub [(u32, u32); 3]);

impl CommunityPattern {
    /// Whether the community with these numbers is one of those meant.
    #[must_use]
    pub fn matches(&self, fields: [u32; 3]) -> bool {
        (self.0.iter().zip(fields)).all(|(&(low, high), n)| (low..=high).contains(&n))
    }

    /// Exactly the community `c`.
    fn exactly(c: impl Fields) -> CommunityPattern {
        CommunityPattern(c.fields().map(|n| (n, n)))
    }

    /// The pattern that `text` writes for a community of `kind`: one of that
    /// kind as it is written anywhere else, or with `*` or `A-B` for a
    /// number.
    pub(crate) fn parse(kind: CommunityKind, text: &str) -> Option<CommunityPattern> {
        const U16: u32 = 0xffff;
        let exact = match kind {
            CommunityKind::Standard => text.parse::<Community>().map(Self::exactly),
            CommunityKind::Extended => text.parse::<ExtendedCommunity>().map(Self::exactly),
            CommunityKind::Large => text.parse::<LargeCommunity>().map(Self::exactly),
        };
        if let Ok(exact) = exact {
            return Some(exact);
        }
        let parts: Vec<&str> = text.split(':').collect();
        Some(CommunityPattern(match (kind, parts.as_slice()) {
            (CommunityKind::Standard, [asn, value]) => {
                [range(asn, U16)?, range(value, U16)?, (0, 0)]
            }
            (CommunityKind::Large, [a, b, c]) => [
                range(a, u32::MAX)?,
                range(b, u32::MAX)?,
                range(c, u32::MAX)?,
            ],
            (CommunityKind::Extended, [form, sub, admin, local]) => {
                let (form, bit) = match form.strip_prefix("nt-") {
                    Some(form) => (form, 0x4000),
                    None => (*form, 0),
                };
                let (high, admin, local) = match form {
                    "as2" => (0x0000, range(admin, U16)?, range(local, u32::MAX)?),
                    "as4" => (0x0200, range(admin, u32::MAX)?, range(local, U16)?),
                    // An address is one address, or any.
                    "ipv4" => {
                        let admin = match admin.parse::<std::net::Ipv4Addr>() {
                            Ok(a) => (a.to_bits(), a.to_bits()),
                            Err(_) if *admin == "*" => (0, u32::MAX),
                            Err(_) => return None,
                        };
                        (0x0100, admin, range(local, U16)?)
                    }
                    _ => return None,
                };
                let sub = range(sub, 0xff)?;
                [(bit | high | sub.0, bit | high | sub.1), admin, local]
            }
            _ => return None,
        }))
    }
}

/// `N`, `A-B` or `*`, up to `max`.
fn range(text: &str, max: u32) -> Option<(u32, u32)> {
    if text == "*" {
        return Some((0, max));
    }
    let (low, high) = text.split_once('-').unwrap_or((text, text));
    let (low, high) = (low.parse().ok()?, high.parse().ok()?);
    (low <= high && high <= max).then_some((low, high))
}

/// As the numbers and ranges it compares.
impl fmt::Debug for CommunityPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (low, high)) in self.0.iter().enumerate() {
            let sep = if i == 0 { "" } else { ":" };
            if low == high {
                write!(f, "{sep}{low}")?;
            } else {
                write!(f, "{sep}{low}-{high}")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standard(pattern: &str, community: &str) -> bool {
        let p = CommunityPattern::parse(CommunityKind::Standard, pattern).unwrap();
        p.matches(community.parse::<Community>().unwrap().fields())
    }

    #[test]
    fn standard_patterns() {
        for (pattern, inside, outside) in [
            (
                "65000:*",
                ["65000:0", "65000:65535"],
                ["64999:1", "65001:0"],
            ),
            ("1:100-199", ["1:100", "1:199"], ["1:99", "1:200"]),
            ("1-2:7", ["1:7", "2:7"], ["3:7", "1:8"]),
            ("*:*", ["0:0", "no-export"], ["", ""]),
            (
                "no-export",
                ["65535:65281", "no-export"],
                ["65535:65282", "0:0"],
            ),
        ] {
            assert!(inside.iter().all(|c| standard(pattern, c)), "{pattern}");
            let mut outside = outside.iter().filter(|c| !c.is_empty());
            assert!(!outside.any(|c| standard(pattern, c)), "{pattern}");
        }
    }

    #[test]
    fn large_and_extended_patterns() {
        let large = |pattern: &str, c: &str| {
            let p = CommunityPattern::parse(CommunityKind::Large, pattern).unwrap();
            p.matches(c.parse::<LargeCommunity>().unwrap().fields())
        };
        assert!(large("4200000000:*:5-6", "4200000000:4294967295:6"));
        assert!(!large("4200000000:*:5-6", "4200000000:1:7"));
        let ext = |pattern: &str, c: &str| {
            let p = CommunityPattern::parse(CommunityKind::Extended, pattern).unwrap();
            p.matches(c.parse::<ExtendedCommunity>().unwrap().fields())
        };
        // A Route Target (sub-type 2) of any of the three types.
        assert!(ext("as2:2:65000:*", "as2:2:65000:4294967295"));
        assert!(!ext("as2:2:65000:*", "nt-as2:2:65000:1"));
        assert!(!ext("as2:2:65000:*", "as4:2:65000:1"));
        assert!(!ext("as2:2:65000:*", "as2:3:65000:1"));
        assert!(ext("nt-as4:*:70000-70001:1", "nt-as4:255:70001:1"));
        assert!(ext("ipv4:2:*:9", "ipv4:2:192.0.2.1:9"));
        assert!(!ext("ipv4:2:192.0.2.2:9", "ipv4:2:192.0.2.1:9"));
        assert!(ext("0x0300000000000007", "0x0300000000000007"));
        assert!(!ext("0x0300000000000007", "0x0300000000000008"));
    }

    #[test]
    fn what_is_no_pattern() {
        for (kind, text) in [
            (CommunityKind::Standard, "65000"),
            (CommunityKind::Standard, "65536:1"),
            (CommunityKind::Standard, "1:5-4"),
            (CommunityKind::Standard, "1:-4"),
            (CommunityKind::Standard, "1:*4"),
            (CommunityKind::Standard, "1:2:3"),
            (CommunityKind::Standard, "0-65536:1"),
            (CommunityKind::Large, "1:2"),
            (CommunityKind::Large, "1:2:4294967296"),
            (CommunityKind::Extended, "as2:256:1:1"),
            (CommunityKind::Extended, "as2:2:65536:1"),
            (CommunityKind::Extended, "as4:2:1:65536"),
            (CommunityKind::Extended, "ipv4:2:192.0.2.1-192.0.2.9:1"),
            (CommunityKind::Extended, "mac:2:1:1"),
        ] {
            assert_eq!(CommunityPattern::parse(kind, text), None, "{text}");
        }
    }
}
