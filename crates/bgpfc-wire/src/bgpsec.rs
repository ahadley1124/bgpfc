//! Signed paths.
//!
//! Implements: RFC 8205 §2.1 (the capability), §3 (the `BGPsec_PATH` attribute), §4.2 and §5.2
//! (what a signature is of), §4.4 (the `AS_PATH` that it stands for) and the checks of §5.2 that
//! need no keys. RFC 8608 §2.2 (which algorithms there are). Making and checking signatures is
//! not done here.

use std::fmt;
use std::sync::Arc;

use crate::as_path::{AsPath, AsPathSegment, MAX_SEGMENT_LEN, SegmentType};
use crate::prefix::Prefix;
use crate::reader::{Reader, Truncated, WriteBytes as _};
use crate::types::{AddressFamily, Afi, Asn};

/// The algorithm suite "with SHA-256 and ECDSA P-256" (RFC 8608 §2.2).
pub const P256_SHA256: u8 = 1;

/// Octets of a Subject Key Identifier.
const SKI: usize = 20;

/// The most that a signature with [`P256_SHA256`] has.
pub const LONGEST_SIGNATURE: usize = 72;

/// What one AS on the way added (RFC 8205 §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecureSegment {
    /// How many times it counts in the path.
    pub pcount: u8,
    /// [`SecureSegment::CONFED`], and bits that mean nothing yet, but are signed.
    pub flags: u8,
    /// The AS.
    pub asn: Asn,
}

impl SecureSegment {
    /// `Confed_Segment`: it is within a confederation.
    pub const CONFED: u8 = 0x80;

    const fn is_confed(self) -> bool {
        self.flags & SecureSegment::CONFED != 0
    }
}

/// The signature of one AS (RFC 8205 §3.2).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Signature {
    /// Names the key.
    pub ski: [u8; SKI],
    /// The signature; nothing where it is still to be made.
    pub octets: Box<[u8]>,
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.ski.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        write!(f, "({} octets)", self.octets.len())
    }
}

/// The signatures of one algorithm suite, one for each AS.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureBlock {
    /// The suite.
    pub suite: u8,
    /// The signatures, the last one made first.
    pub signatures: Vec<Signature>,
}

/// A `BGPsec_PATH` attribute.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecurePath {
    /// The path, the AS that the route came from last first.
    pub segments: Vec<SecureSegment>,
    /// One block or two.
    pub blocks: Vec<SignatureBlock>,
}

/// The attribute is not as it has to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl From<Truncated> for Malformed {
    fn from(_: Truncated) -> Malformed {
        Malformed("cut short")
    }
}

/// The ASes that a path may have, repetitions among them.
const MOST: usize = 4096;

impl SecurePath {
    /// Read the value of the attribute: §5.2, checks 1 and 3.
    ///
    /// # Errors
    /// What is wrong with it.
    pub fn decode(value: &[u8]) -> Result<SecurePath, Malformed> {
        let mut r = Reader::new(value);
        // "including the 2 octets used to express this length field".
        let len = usize::from(r.u16()?).checked_sub(2);
        let mut path = Reader::new(r.take(len.ok_or(Malformed("a length below 2"))?)?);
        let mut segments = Vec::new();
        while !path.is_empty() {
            segments.push(SecureSegment {
                pcount: path.u8()?,
                flags: path.u8()?,
                asn: Asn(path.u32()?),
            });
        }
        if segments.is_empty() {
            return Err(Malformed("no path"));
        }
        // Six octets are up to 255 ASes, and a message of such would be an AS_PATH that no
        // message can have. The path of a real route has some dozens.
        let ases: usize = segments.iter().map(|s| usize::from(s.pcount)).sum();
        if ases > MOST {
            return Err(Malformed("too long a path"));
        }
        let mut blocks = Vec::new();
        while !r.is_empty() {
            let len = usize::from(r.u16()?).checked_sub(3);
            let suite = r.u8()?;
            let mut block = Reader::new(r.take(len.ok_or(Malformed("a length below 3"))?)?);
            // RFC 8608 §2.1: 0 and 255 "MUST NOT be used in a Signature_Block, and if
            // encountered, the router MUST treat BGPsec UPDATE messages as malformed".
            if suite == 0 || suite == u8::MAX {
                return Err(Malformed("a reserved algorithm suite"));
            }
            let mut signatures = Vec::new();
            while !block.is_empty() {
                // invariant: that many were taken.
                let ski = block.take(SKI)?.try_into().unwrap_or([0; SKI]);
                let len = block.u16()?;
                signatures.push(Signature {
                    ski,
                    octets: block.take(len.into())?.into(),
                });
            }
            if signatures.len() != segments.len() {
                return Err(Malformed("not a signature for each as"));
            }
            blocks.push(SignatureBlock { suite, signatures });
        }
        // "a Sequence of one or two Signature_Blocks", "each of which corresponds to a different
        // algorithm suite".
        match &blocks[..] {
            [_] => {}
            [a, b] if a.suite != b.suite => {}
            _ => return Err(Malformed("not one or two blocks of signatures")),
        }
        Ok(SecurePath { segments, blocks })
    }

    /// Append the value of the attribute.
    pub fn encode(&self, out: &mut Vec<u8>) {
        // invariant: what is longer than a length says is longer than a message, and refused as
        // an attribute.
        let len = |n: usize| u16::try_from(n).unwrap_or(u16::MAX);
        out.put_u16(len(2 + 6 * self.segments.len()));
        for s in &self.segments {
            out.put_u8(s.pcount);
            out.put_u8(s.flags);
            out.put_u32(s.asn.0);
        }
        for block in &self.blocks {
            let mut all = Vec::new();
            for s in &block.signatures {
                s.encode(&mut all);
            }
            out.put_u16(len(3 + all.len()));
            out.put_u8(block.suite);
            out.put_bytes(&all);
        }
    }

    /// Octets of the value.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        let signatures = self.blocks.iter().flat_map(|b| &b.signatures);
        let signatures: usize = signatures.map(|s| SKI + 2 + s.octets.len()).sum();
        2 + 6 * self.segments.len() + 3 * self.blocks.len() + signatures
    }

    /// The checks of §5.2 beyond the form of the attribute, but for the loop, which the
    /// `AS_PATH` shows: `from` is the AS of the neighbor if it is external (check 2; "performed
    /// only at an ingress `BGPsec` router"), which may leave itself out of the count only if
    /// `transparent`, as a route server does (check 7). bgpfc has no `BGPsec` within a
    /// confederation, so no segment is of one (check 5).
    ///
    /// # Errors
    /// What is wrong.
    pub fn check(&self, from: Option<Asn>, transparent: bool) -> Result<(), Malformed> {
        // invariant: there is one.
        let last = self.segments.first().ok_or(Malformed("no path"))?;
        if self.segments.iter().any(|s| s.is_confed()) {
            return Err(Malformed("a segment of a confederation"));
        }
        match from {
            Some(asn) if last.asn != asn => Err(Malformed("the last as is not the neighbor's")),
            Some(_) if last.pcount == 0 && !transparent => {
                Err(Malformed("the neighbor does not count itself"))
            }
            _ => Ok(()),
        }
    }

    /// The `AS_PATH` that it stands for (§4.4).
    #[must_use]
    pub fn as_path(&self) -> AsPath {
        let mut segments: Vec<AsPathSegment> = Vec::new();
        // From the origin on, so that a segment that has 255 is the last of its kind.
        for s in self.segments.iter().rev() {
            let kind = if s.is_confed() {
                SegmentType::ConfedSequence
            } else {
                SegmentType::Sequence
            };
            for _ in 0..s.pcount {
                match segments.last_mut() {
                    Some(last) if last.kind == kind && last.asns.len() < MAX_SEGMENT_LEN => {
                        last.asns.push(s.asn);
                    }
                    _ => segments.push(AsPathSegment {
                        kind,
                        asns: vec![s.asn],
                    }),
                }
            }
        }
        segments.reverse();
        for s in &mut segments {
            s.asns.reverse();
        }
        AsPath::from_segments(&segments)
    }

    /// The octets that the signature at `at` in `block` is of (Figures 8 and 9), of a route to
    /// `prefix` that the AS there sent to the one before it in the list, or, the first one, to
    /// `target`.
    #[must_use]
    pub fn signed(
        &self,
        block: &SignatureBlock,
        at: usize,
        target: Asn,
        (family, prefix): (AddressFamily, Prefix),
    ) -> Vec<u8> {
        let next = at.checked_sub(1).and_then(|i| self.segments.get(i));
        let mut out = Vec::new();
        out.put_u32(next.map_or(target, |s| s.asn).0);
        for (i, s) in self.segments.iter().enumerate().skip(at) {
            if let Some(before) = block.signatures.get(i + 1) {
                before.encode(&mut out);
            }
            out.put_u8(s.pcount);
            out.put_u8(s.flags);
            out.put_u32(s.asn.0);
        }
        out.put_u8(block.suite);
        out.put_u16(family.afi.to_u16());
        out.put_u8(family.safi.to_u8());
        // Its bits after the length are 0.
        prefix.encode(&mut out);
        out
    }

    /// The block of the suite that we know, if there is one.
    #[must_use]
    pub fn known(&self) -> Option<&SignatureBlock> {
        self.blocks.iter().find(|b| b.suite == P256_SHA256)
    }

    /// The path with us in front, who count `pcount` times, for an external neighbor (§4.2):
    /// the signature is still to be made, and the key to be named. "the `BGPsec` speaker
    /// MUST remove the `Signature_Block` corresponding to the algorithm suite that it does not
    /// understand".
    #[must_use]
    pub fn passed_on(&self, us: Asn, pcount: u8) -> SecurePath {
        let ours = SecureSegment {
            pcount,
            flags: 0,
            asn: us,
        };
        let signature = Signature {
            ski: [0; SKI],
            octets: Box::default(),
        };
        let before = self.known().map_or(&[][..], |b| &b.signatures);
        SecurePath {
            segments: [&[ours][..], &self.segments].concat(),
            blocks: vec![SignatureBlock {
                suite: P256_SHA256,
                signatures: [&[signature][..], before].concat(),
            }],
        }
    }
}

impl Signature {
    fn encode(&self, out: &mut Vec<u8>) {
        out.put_bytes(&self.ski);
        // invariant: read with such a length, or a signature of 72 octets at most.
        out.put_u16(u16::try_from(self.octets.len()).unwrap_or(u16::MAX));
        out.put_bytes(&self.octets);
    }
}

/// The capability: that a speaker sends, or takes, signed paths of one address family (§2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Support {
    /// The version, 4 bits; 0 is the one there is.
    pub version: u8,
    /// Whether it says that they are sent, and not that they are taken.
    pub sends: bool,
    /// The 3 bits after that, "unassigned".
    pub rest: u8,
    /// The address family.
    pub afi: Afi,
}

impl Support {
    /// Octets of the capability.
    pub(crate) const LEN: u8 = 3;

    pub(crate) fn encode(self, out: &mut Vec<u8>) {
        out.put_u8(self.version << 4 | u8::from(self.sends) << 3 | self.rest & 7);
        out.put_u16(self.afi.to_u16());
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Support, Truncated> {
        let first = r.u8()?;
        Ok(Support {
            version: first >> 4,
            sends: first & 8 != 0,
            rest: first & 7,
            afi: Afi::from_u16(r.u16()?),
        })
    }
}

/// The address families that signed paths of may be in the UPDATE messages of one direction of a
/// session. They are for unicast only here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignedFamilies {
    /// IPv4.
    pub ipv4: bool,
    /// IPv6.
    pub ipv6: bool,
}

impl SignedFamilies {
    /// None.
    pub const NONE: SignedFamilies = SignedFamilies {
        ipv4: false,
        ipv6: false,
    };

    /// Whether `family` is one.
    #[must_use]
    pub fn contains(self, family: AddressFamily) -> bool {
        family == AddressFamily::IPV4_UNICAST && self.ipv4
            || family == AddressFamily::IPV6_UNICAST && self.ipv6
    }

    /// Whether there is any.
    #[must_use]
    pub const fn any(self) -> bool {
        self.ipv4 || self.ipv6
    }
}

/// What is known of the signatures of a path (RFC 8205 §5.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// They were not checked yet, or are not to be.
    #[default]
    Unverified,
    /// "Valid".
    Valid,
    /// "Not Valid".
    NotValid,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Verdict::Unverified => "unverified",
            Verdict::Valid => "valid",
            Verdict::NotValid => "not-valid",
        })
    }
}

/// A signed path, and what is known of it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Signed {
    /// The path.
    pub path: Arc<SecurePath>,
    /// What came of checking it, when it was received from outside.
    pub verdict: Verdict,
    /// Which set of keys it was checked with, by the number that whoever keeps them gave it.
    pub keys: u64,
}

impl From<SecurePath> for Signed {
    fn from(path: SecurePath) -> Signed {
        Signed {
            path: Arc::new(path),
            verdict: Verdict::Unverified,
            keys: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        let octet = |d: &[u8]| u8::from_str_radix(std::str::from_utf8(d).unwrap(), 16).unwrap();
        digits.chunks(2).map(octet).collect()
    }

    /// The value of the attribute in RFC 8608 §A.3.
    fn example() -> Vec<u8> {
        hex("000E 0100 00010000 0100 0000FBF0
             00BF 01 47F23BF1AB2F8A9D26864EBBD8DF2711C74406EC 0048
             3046022100EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
             02210090F2C129ABB2F39B6A07963BD555A87AB2B7333B7B91F1668FD8618C83FAC3F1
             AB4D910F55CAE71A215EF3CAFE3ACC45B5EEC154 0048
             3046022100EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
             0221008E21F60E44C6066C8B8A95A3C09D3AD4379585A2D728EEAD07A17ED7AA055ECA")
    }

    #[test]
    fn the_example_of_rfc_8608_is_read_and_written() {
        let path = SecurePath::decode(&example()).unwrap();
        assert_eq!(path.as_path().to_string(), "65536 64496");
        assert_eq!(path.known().unwrap().signatures.len(), 2);
        let mut out = Vec::new();
        path.encode(&mut out);
        assert_eq!(out, example());
        assert_eq!(path.encoded_len(), out.len());
        // Figure 9, for the origin and for who had the route from it.
        let to = (AddressFamily::IPV4_UNICAST, "192.0.2.0/24".parse().unwrap());
        let block = path.known().unwrap();
        assert_eq!(
            path.signed(block, 1, Asn(65_537), to),
            hex("00010000 01000000FBF0 01 0001 01 18C00002")
        );
        let origin = &example()[example().len() - 94..];
        assert_eq!(
            path.signed(block, 0, Asn(65_537), to),
            [
                &hex("00010001")[..],
                origin,
                &hex("010000010000 01000000FBF0 01 0001 01 18C00002"),
            ]
            .concat()
        );
    }

    #[test]
    fn what_is_malformed_says_why() {
        let good = example();
        for cut in 0..good.len() {
            assert!(SecurePath::decode(&good[..cut]).is_err(), "{cut}");
        }
        for bad in [
            // No path; no signature; one for two; two blocks of one suite, and three.
            "0002 0003 01",
            "0008 010000000001",
            "000E 010000000001 010000000002 0019 01 0000000000000000000000000000000000000000 0000",
            "0008 010000000001 0019 01 0000000000000000000000000000000000000000 0000
             0019 01 0000000000000000000000000000000000000000 0000",
            "0001",
            // Suites 0 and 255.
            "0008 010000000001 0019 00 0000000000000000000000000000000000000000 0000",
            "0008 010000000001 0019 FF 0000000000000000000000000000000000000000 0000",
            "0008 010000000001 0002 01",
        ] {
            assert!(SecurePath::decode(&hex(bad)).is_err(), "{bad}");
        }
        let path = SecurePath::decode(&good).unwrap();
        assert_eq!(path.check(Some(Asn(65_536)), false), Ok(()));
        assert!(path.check(Some(Asn(64_496)), false).is_err());
        assert_eq!(path.check(None, false), Ok(()));
        let mut quiet = path.clone();
        quiet.segments[0].pcount = 0;
        assert!(quiet.check(Some(Asn(65_536)), false).is_err());
        assert_eq!(quiet.check(Some(Asn(65_536)), true), Ok(()));
        assert_eq!(quiet.as_path().to_string(), "64496");
        let mut within = path;
        within.segments[1].flags = SecureSegment::CONFED;
        assert!(within.check(None, false).is_err());
    }

    /// What it stands for has to fit an `AS_PATH`.
    #[test]
    fn a_path_has_an_end() {
        let of = |n: u16| {
            let mut value = (n * 6 + 2).to_be_bytes().to_vec();
            value.extend((0..n).flat_map(|_| [255, 0, 0, 0, 0, 1]));
            value.extend((n * 22 + 3).to_be_bytes());
            value.push(1);
            value.extend((0..n).flat_map(|_| [0; 22]));
            SecurePath::decode(&value).map(|p| p.as_path().hop_count())
        };
        assert_eq!(of(16), Ok(16 * 255));
        assert_eq!(of(17), Err(Malformed("too long a path")));
        assert!(of(258).is_err());
    }

    #[test]
    fn counts_are_repetitions_and_we_go_in_front() {
        let mut path = SecurePath::decode(&example()).unwrap();
        path.segments[1].pcount = 200;
        path.segments[0].pcount = 100;
        let long = path.as_path();
        assert_eq!(
            long.segments().map(|s| s.len()).collect::<Vec<_>>(),
            [45, 255]
        );
        path.blocks.insert(
            0,
            SignatureBlock {
                suite: 9,
                signatures: Vec::new(),
            },
        );
        let on = path.passed_on(Asn(7), 2);
        assert_eq!((on.segments.len(), on.blocks.len()), (3, 1));
        assert_eq!(on.blocks[0].signatures[0].octets.len(), 0);
        assert_eq!(on.blocks[0].signatures[1..], path.blocks[1].signatures);
        let ours = SecurePath::default().passed_on(Asn(7), 1);
        assert_eq!(ours.as_path().to_string(), "7");
    }
}
