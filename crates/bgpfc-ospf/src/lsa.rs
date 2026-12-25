//! Link state advertisements as they are flooded: the header, the checksum, and
//! which of two instances is the later one.
//!
//! Implements: RFC 2328 §12.1, §12.1.7, §13.1, §A.4.1; RFC 5340 §A.4.2; RFC 5250
//! §3 (opaque LSAs, which are kept and flooded).

use std::cmp::Ordering;
use std::fmt;
use std::net::Ipv4Addr;

use bgpfc_wire::reader::Reader;

use crate::{Malformed, Version};

/// Octets of the header.
pub const HEADER: usize = 20;
/// The age at which an LSA is good for nothing but to be flushed (§B).
pub const MAX_AGE: u16 = 3600;
/// "The maximum time dispersion that can occur" (§B, `MaxAgeDiff`).
const MAX_AGE_DIFF: u16 = 900;
/// `LSRefreshTime` (§B): an LSA of ours is told anew after it.
pub const REFRESH: u16 = 1800;
/// `InitialSequenceNumber` and `MaxSequenceNumber` (§B).
pub const FIRST_SEQUENCE: i32 = i32::MIN + 1;
/// The last sequence number.
pub const LAST_SEQUENCE: i32 = i32::MAX;
/// `LSInfinity` (§B): the destination cannot be reached.
pub const INFINITY: u32 = 0xff_ffff;

/// How far an LSA is flooded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    /// One link.
    Link,
    /// One area.
    Area,
    /// Everywhere but in stub areas.
    As,
}

/// An LS type, by what it has in both versions. The numbers are those of OSPF
/// for IPv6, and for the types that only version 2 has, theirs with
/// 0x1000 set.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LsType(pub u16);

impl LsType {
    /// The links of a router.
    pub const ROUTER: LsType = LsType(0x2001);
    /// The routers on a network.
    pub const NETWORK: LsType = LsType(0x2002);
    /// A prefix of another area.
    pub const SUMMARY: LsType = LsType(0x2003);
    /// An AS boundary router of another area.
    pub const ASBR_SUMMARY: LsType = LsType(0x2004);
    /// A prefix from outside.
    pub const EXTERNAL: LsType = LsType(0x4005);
    /// A prefix from outside in a not-so-stubby area.
    pub const NSSA: LsType = LsType(0x2007);
    /// What a router has on one link (version 3).
    pub const LINK: LsType = LsType(0x0008);
    /// The prefixes of a router or network (version 3).
    pub const INTRA_PREFIX: LsType = LsType(0x2009);
    /// Set for the types 9 to 11 of version 2, the opaque LSAs.
    const ONLY_V2: u16 = 0x1000;
    /// The opaque LSA of one link (RFC 5250 §3), with a grace period in it (RFC
    /// 3623 §A).
    pub const OPAQUE_LINK: LsType = LsType(LsType::ONLY_V2 | 9);
    /// The grace period of OSPF for IPv6 (RFC 5187 §A).
    pub const GRACE: LsType = LsType(0x000b);

    fn from_v2(octet: u8) -> LsType {
        let n = u16::from(octet);
        LsType(match octet {
            1..=4 | 7 => 0x2000 | n,
            5 => 0x4000 | n,
            10 => LsType::ONLY_V2 | 0x2000 | n,
            11 => LsType::ONLY_V2 | 0x4000 | n,
            _ => LsType::ONLY_V2 | n,
        })
    }

    /// How far it goes; `None` for a scope that is reserved (RFC 5340 §A.4.2.1).
    #[must_use]
    pub const fn scope(self) -> Option<Scope> {
        match self.0 & 0x6000 {
            0 => Some(Scope::Link),
            0x2000 => Some(Scope::Area),
            0x4000 => Some(Scope::As),
            _ => None,
        }
    }

    /// Whether we know what it says or at least that it is to be flooded as its
    /// scope says.
    #[must_use]
    pub fn is_known(self, version: Version) -> bool {
        match version {
            // RFC 5250 §3: opaque LSAs are flooded whatever is in them.
            Version::V2 => matches!(self.0 & 0xff, 1..=5 | 7 | 9..=11),
            Version::V3 => matches!(self.0 & 0x1fff, 1..=5 | 7..=9 | 11),
        }
    }

    /// Whether an unknown one is kept and flooded all the same: the U-bit (RFC
    /// 5340 §A.4.2.1).
    #[must_use]
    pub const fn is_flooded_unknown(self) -> bool {
        self.0 & 0x8000 != 0
    }
}

impl fmt::Debug for LsType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for LsType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match *self {
            LsType::ROUTER => "router",
            LsType::NETWORK => "network",
            LsType::SUMMARY => "summary",
            LsType::ASBR_SUMMARY => "asbr-summary",
            LsType::EXTERNAL => "external",
            LsType::NSSA => "nssa-external",
            LsType::LINK => "link",
            LsType::INTRA_PREFIX => "intra-area-prefix",
            LsType(t) if t & LsType::ONLY_V2 != 0 => return write!(f, "type-{}", t & 0xff),
            LsType(t) => return write!(f, "type-{t:#06x}"),
        })
    }
}

/// What tells one LSA from another (§12.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LsaKey {
    /// Its type.
    pub kind: LsType,
    /// The Link State ID.
    pub id: u32,
    /// Who originated it.
    pub router: Ipv4Addr,
}

impl LsaKey {
    /// The key of three fields.
    #[must_use]
    pub const fn new(kind: LsType, id: u32, router: Ipv4Addr) -> LsaKey {
        LsaKey { kind, id, router }
    }

    /// Every key of `kind`, first to last.
    #[must_use]
    pub fn all_of(kind: LsType) -> std::ops::RangeInclusive<LsaKey> {
        LsaKey::new(kind, 0, Ipv4Addr::UNSPECIFIED)
            ..=LsaKey::new(kind, u32::MAX, Ipv4Addr::BROADCAST)
    }

    /// As in a Link State Request (§A.3.4, RFC 5340 §A.3.4).
    pub(crate) fn write(&self, version: Version, out: &mut Vec<u8>) {
        let kind = match version {
            Version::V2 => u32::from(self.kind.0 & 0xff),
            Version::V3 => u32::from(self.kind.0),
        };
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.router.octets());
    }

    pub(crate) fn read(version: Version, r: &mut Reader<'_>) -> Result<LsaKey, Malformed> {
        let kind = r.u32()?.to_be_bytes();
        Ok(LsaKey {
            kind: match version {
                Version::V2 => LsType::from_v2(kind[3]),
                Version::V3 => LsType(u16::from_be_bytes([kind[2], kind[3]])),
            },
            id: r.u32()?,
            router: r.array::<4>()?.into(),
        })
    }
}

impl fmt::Display for LsaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {}",
            self.kind,
            Ipv4Addr::from(self.id),
            self.router
        )
    }
}

/// The header of an LSA, which says which instance of it this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LsaHeader {
    /// Seconds since it was originated.
    pub age: u16,
    /// The options of version 2, which are in the body in version 3.
    pub options: u8,
    /// Which LSA it is.
    pub key: LsaKey,
    /// A signed number that grows with every instance.
    pub sequence: i32,
    /// The checksum of all but the age.
    pub checksum: u16,
    /// Octets, this header's with it.
    pub len: u16,
}

impl LsaHeader {
    pub(crate) fn read(version: Version, r: &mut Reader<'_>) -> Result<LsaHeader, Malformed> {
        let age = r.u16()?;
        let [a, b] = r.array::<2>()?;
        let (options, kind) = match version {
            Version::V2 => (a, LsType::from_v2(b)),
            Version::V3 => (0, LsType(u16::from_be_bytes([a, b]))),
        };
        Ok(LsaHeader {
            age,
            options,
            key: LsaKey {
                kind,
                id: r.u32()?,
                router: r.array::<4>()?.into(),
            },
            sequence: r.u32()?.cast_signed(),
            checksum: r.u16()?,
            len: r.u16()?,
        })
    }

    pub(crate) fn write(&self, version: Version, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.age.to_be_bytes());
        match version {
            Version::V2 => out.extend_from_slice(&[self.options, self.key.kind.0.to_be_bytes()[1]]),
            Version::V3 => out.extend_from_slice(&self.key.kind.0.to_be_bytes()),
        }
        out.extend_from_slice(&self.key.id.to_be_bytes());
        out.extend_from_slice(&self.key.router.octets());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.checksum.to_be_bytes());
        out.extend_from_slice(&self.len.to_be_bytes());
    }

    /// Whether it is as old as an LSA can get.
    #[must_use]
    pub const fn is_max_age(&self) -> bool {
        self.age >= MAX_AGE
    }

    /// `Greater` if this instance is the more recent one (§13.1): by sequence
    /// number, checksum, being flushed, and then age where the ages are far
    /// apart.
    #[must_use]
    pub fn recency(&self, other: &LsaHeader) -> Ordering {
        let (a, b) = (self.age.min(MAX_AGE), other.age.min(MAX_AGE));
        (self.sequence.cmp(&other.sequence))
            .then(self.checksum.cmp(&other.checksum))
            .then((a == MAX_AGE).cmp(&(b == MAX_AGE)))
            .then_with(|| {
                if a.abs_diff(b) > MAX_AGE_DIFF {
                    b.cmp(&a)
                } else {
                    Ordering::Equal
                }
            })
    }
}

/// An LSA: its octets as it came, or as we made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lsa(Box<[u8]>);

impl Lsa {
    /// Build one of ours.
    #[must_use]
    pub fn build(version: Version, mut header: LsaHeader, body: &[u8]) -> Lsa {
        let mut out = Vec::with_capacity(HEADER + body.len());
        // Nothing that we originate comes near 65535 octets.
        header.len = u16::try_from(HEADER + body.len()).unwrap_or(u16::MAX);
        header.checksum = 0;
        header.write(version, &mut out);
        out.extend_from_slice(body);
        let checksum = checksum(&out[2..], 14);
        out[16..18].copy_from_slice(&checksum.to_be_bytes());
        Lsa(out.into())
    }

    /// The next LSA in a Link State Update.
    pub(crate) fn read(version: Version, r: &mut Reader<'_>) -> Result<Lsa, Malformed> {
        let mut ahead = *r;
        let len = usize::from(LsaHeader::read(version, &mut ahead)?.len);
        if len < HEADER {
            return Err(Malformed);
        }
        Ok(Lsa(r.take(len)?.into()))
    }

    /// Its header.
    ///
    /// # Panics
    /// Never: only what has a header becomes an LSA.
    #[must_use]
    pub fn header(&self, version: Version) -> LsaHeader {
        // invariant: only what has a header becomes an Lsa.
        LsaHeader::read(version, &mut Reader::new(&self.0)).unwrap()
    }

    /// What follows the header.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.0[HEADER..]
    }

    /// All of it.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether the checksum is right (§12.1.7), which leaves out the age.
    #[must_use]
    pub fn is_intact(&self) -> bool {
        let (a, b) = sums(&self.0[2..]);
        (a, b) == (0, 0) && self.0[16..18] != [0, 0]
    }

    /// Set its age, for a copy that is sent.
    pub(crate) fn set_age(&mut self, age: u16) {
        self.0[..2].copy_from_slice(&age.min(MAX_AGE).to_be_bytes());
    }
}

/// The two sums of the checksum of ISO 8473, modulo 255.
fn sums(octets: &[u8]) -> (u32, u32) {
    let (mut a, mut b) = (0u32, 0u32);
    // So many can be added before the second sum could overflow.
    for part in octets.chunks(4096) {
        for octet in part {
            a += u32::from(*octet);
            b += a;
        }
        a %= 255;
        b %= 255;
    }
    (a, b)
}

/// The checksum of `octets`, with two octets of zero at `at` for it (§12.1.7,
/// RFC 1008 §7). IS-IS has the same.
#[must_use]
pub fn checksum(octets: &[u8], at: usize) -> u16 {
    let (a, b) = sums(octets);
    let after = u32::try_from((octets.len() - at - 1) % 255).unwrap_or(0);
    let x = (after * a + 255 - b) % 255;
    let x = if x == 0 { 255 } else { x };
    let y = (510 - a - x) % 255;
    let y = if y == 0 { 255 } else { y };
    let octet = |n: u32| u8::try_from(n).unwrap_or(0);
    u16::from_be_bytes([octet(x), octet(y)])
}
