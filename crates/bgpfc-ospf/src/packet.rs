//! The five packets, in both versions.
//!
//! Implements: RFC 2328 §A.3; RFC 5340 §A.3.

use std::net::Ipv4Addr;

use bgpfc_wire::reader::Reader;

use crate::lsa::{Lsa, LsaHeader, LsaKey};
use crate::{Malformed, Version};

/// What a router can do (RFC 2328 §A.2, RFC 5340 §A.2). The bits of version 2
/// are those of its one octet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options(pub u32);

impl Options {
    /// It takes AS-external-LSAs in the area.
    pub const EXTERNAL: Options = Options(0x02);
    /// The area is a not-so-stubby one (RFC 3101 §2.1); in an NSSA-LSA of version
    /// 2, the P-bit: translate it.
    pub const NSSA: Options = Options(0x08);
    /// It takes opaque LSAs (RFC 5250 §4.1). Version 2.
    pub const OPAQUE: Options = Options(0x40);
    /// It forwards IPv6. Version 3, as the others are.
    pub const V6: Options = Options(0x01);
    /// It forwards what is not its own.
    pub const ROUTER: Options = Options(0x10);
    /// The instance is for an address family (RFC 5838 §2.2).
    pub const FAMILY: Options = Options(0x100);
    /// Its packets on this link have an Authentication Trailer (RFC 7166 §2.1).
    pub const TRAILER: Options = Options(0x400);

    /// Whether all of `other` is set.
    #[must_use]
    pub const fn has(self, other: Options) -> bool {
        self.0 & other.0 == other.0
    }

    /// Both.
    #[must_use]
    pub const fn with(self, other: Options) -> Options {
        Options(self.0 | other.0)
    }

    /// `other` too, if `yes`.
    #[must_use]
    pub const fn with_if(self, yes: bool, other: Options) -> Options {
        if yes { self.with(other) } else { self }
    }
}

/// What comes before every packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The version.
    pub version: Version,
    /// The kind of packet, 1 to 5.
    pub kind: u8,
    /// Who sent it.
    pub router: Ipv4Addr,
    /// The area that the link is in.
    pub area: Ipv4Addr,
    /// The Instance ID, which in version 2 is of RFC 6549.
    pub instance: u8,
}

/// "I am here, and I hear these."
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    /// The length of the network's prefix (version 2).
    pub mask: u8,
    /// The sender's number for the interface (version 3).
    pub interface: u32,
    /// Seconds between these.
    pub interval: u16,
    /// What the sender can do.
    pub options: Options,
    /// Whether the sender would be Designated Router.
    pub priority: u8,
    /// Seconds without one of these after which the sender is gone.
    pub dead: u32,
    /// The Designated Router as the sender has it: its address in version 2, its
    /// Router ID in version 3.
    pub designated: Ipv4Addr,
    /// The Backup Designated Router, likewise.
    pub backup: Ipv4Addr,
    /// The routers heard within `dead`.
    pub heard: Vec<Ipv4Addr>,
}

/// A part of the sender's link state database, in headers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Description {
    /// The largest packet that the link takes from the sender.
    pub mtu: u16,
    /// What the sender can do.
    pub options: Options,
    /// The bits I, M and MS.
    pub flags: Flags,
    /// The number that keeps these in step.
    pub sequence: u32,
    /// The LSAs.
    pub headers: Vec<LsaHeader>,
}

/// The flags of a [`Description`] (§A.3.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags(pub u8);

impl Flags {
    /// The first one.
    pub const INIT: Flags = Flags(4);
    /// More follow.
    pub const MORE: Flags = Flags(2);
    /// The sender is the master.
    pub const MASTER: Flags = Flags(1);

    /// Whether `other` is set.
    #[must_use]
    pub const fn has(self, other: Flags) -> bool {
        self.0 & other.0 != 0
    }

    pub(crate) const fn with_if(self, yes: bool, other: Flags) -> Flags {
        if yes { Flags(self.0 | other.0) } else { self }
    }
}

/// What a packet says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// Type 1.
    Hello(Hello),
    /// Type 2.
    Description(Description),
    /// Type 3: the LSAs that the sender wants.
    Request(Vec<LsaKey>),
    /// Type 4.
    Update(Vec<Lsa>),
    /// Type 5: the LSAs that the sender has got.
    Ack(Vec<LsaHeader>),
}

impl Header {
    /// Octets of it, by version.
    #[must_use]
    pub const fn size(version: Version) -> usize {
        match version {
            Version::V2 => 24,
            Version::V3 => 16,
        }
    }
}

/// A packet read as far as its authentication and checksum need.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The header.
    pub header: Header,
    /// The packet, header and all, as long as its header says.
    pub packet: &'a [u8],
    /// What follows it: a digest or an Authentication Trailer.
    pub trailer: &'a [u8],
    /// Both.
    whole: &'a [u8],
    /// The type of authentication and its eight octets (version 2).
    pub auth: (u16, [u8; 8]),
    /// The checksum. Version 3 leaves it to the kernel.
    pub checksum: u16,
}

impl<'a> Frame<'a> {
    /// Read the header of the packet in `octets`.
    ///
    /// # Errors
    /// The version is not `version`, or the length is not that of a packet.
    pub fn read(version: Version, octets: &'a [u8]) -> Result<Frame<'a>, Malformed> {
        let mut r = Reader::new(octets);
        let number = r.u8()?;
        let kind = r.u8()?;
        let len = usize::from(r.u16()?);
        let router = r.array::<4>()?.into();
        let area = r.array::<4>()?.into();
        let checksum = r.u16()?;
        let (instance, auth) = match version {
            // RFC 6549 §2: what was the first octet of the type of authentication.
            Version::V2 => (r.u8()?, (r.u8()?.into(), r.array()?)),
            Version::V3 => (r.u16()?.to_be_bytes()[0], (0, [0; 8])),
        };
        if number != version.number() || len < Header::size(version) || len > octets.len() {
            return Err(Malformed);
        }
        let (packet, trailer) = octets.split_at(len);
        Ok(Frame {
            header: Header {
                version,
                kind,
                router,
                area,
                instance,
            },
            packet,
            trailer,
            whole: octets,
            auth,
            checksum,
        })
    }

    /// Whether the checksum of a packet of version 2 is right: that of IP over
    /// all but the authentication (§A.3.1).
    #[must_use]
    pub fn is_intact(&self) -> bool {
        // The checksum itself makes the sum come out as all ones.
        ip_checksum(&[&self.packet[..16], &self.packet[24..]]) == 0
    }

    /// Read what it says.
    ///
    /// # Errors
    /// The kind is unknown or the packet ends within a field.
    pub fn body(&self) -> Result<Body, Malformed> {
        let version = self.header.version;
        let mut r = Reader::new(&self.packet[Header::size(version)..]);
        let body = match self.header.kind {
            1 => Body::Hello(Hello::read(version, &mut r)?),
            2 => Body::Description(Description::read(version, &mut r)?),
            3 => Body::Request(all(&mut r, |r| LsaKey::read(version, r))?),
            4 => {
                let count = r.u32()?;
                Body::Update(
                    (0..count)
                        .map(|_| Lsa::read(version, &mut r))
                        .collect::<Result<_, _>>()?,
                )
            }
            5 => Body::Ack(all(&mut r, |r| LsaHeader::read(version, r))?),
            _ => return Err(Malformed),
        };
        Ok(body)
    }
}

impl<'a> Frame<'a> {
    /// The packet with the block of Link-Local Signaling after it, where the
    /// options say that there is one, and what follows (RFC 5613 §2.1, §2.2).
    pub(crate) fn with_signalling(&self) -> (&'a [u8], &'a [u8]) {
        let at = match self.header.kind {
            1 => 21,
            2 => 17,
            _ => return (self.packet, self.trailer),
        };
        // The options of version 3, whose bit L is 0x200.
        let signals = self.packet.get(at + 1).is_some_and(|o| o & 2 != 0);
        let words = match self.trailer {
            [_, _, a, b, ..] if signals => usize::from(u16::from_be_bytes([*a, *b])),
            _ => 0,
        };
        let end = self.packet.len() + (words * 4).min(self.trailer.len());
        self.whole.split_at(end)
    }
}

/// Read as many as there are.
fn all<'a, T>(
    r: &mut Reader<'a>,
    mut read: impl FnMut(&mut Reader<'a>) -> Result<T, Malformed>,
) -> Result<Vec<T>, Malformed> {
    let mut out = Vec::new();
    while !r.is_empty() {
        out.push(read(r)?);
    }
    Ok(out)
}

/// The checksum of IP over `parts`, each of an even length but the last (RFC 1071
/// §1).
pub(crate) fn ip_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u64;
    for part in parts {
        let (words, rest) = part.as_chunks::<2>();
        sum += words
            .iter()
            .map(|w| u64::from(u16::from_be_bytes(*w)))
            .sum::<u64>();
        sum += rest.iter().map(|b| u64::from(*b) << 8).sum::<u64>();
    }
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    !u16::try_from(sum).unwrap_or(0)
}

/// Three octets as a number.
pub(crate) fn u24(r: &mut Reader<'_>) -> Result<u32, Malformed> {
    let [a, b, c] = r.array::<3>()?;
    Ok(u32::from_be_bytes([0, a, b, c]))
}

pub(crate) fn put_u24(n: u32, out: &mut Vec<u8>) {
    out.extend_from_slice(&n.to_be_bytes()[1..]);
}

impl Hello {
    fn read(version: Version, r: &mut Reader<'_>) -> Result<Hello, Malformed> {
        let (mut mask, mut interface) = (0, 0);
        let (interval, options, priority, dead) = match version {
            Version::V2 => {
                let bits = r.u32()?;
                mask = u8::try_from(bits.leading_ones()).unwrap_or(0);
                if bits.count_ones() != bits.leading_ones() {
                    return Err(Malformed);
                }
                (r.u16()?, Options(r.u8()?.into()), r.u8()?, r.u32()?)
            }
            Version::V3 => {
                interface = r.u32()?;
                let priority = r.u8()?;
                let options = Options(u24(r)?);
                (r.u16()?, options, priority, r.u16()?.into())
            }
        };
        Ok(Hello {
            mask,
            interface,
            interval,
            options,
            priority,
            dead,
            designated: r.array::<4>()?.into(),
            backup: r.array::<4>()?.into(),
            heard: all(r, |r| Ok(r.array::<4>()?.into()))?,
        })
    }

    fn write(&self, version: Version, out: &mut Vec<u8>) {
        let dead = self.dead.to_be_bytes();
        match version {
            Version::V2 => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.mask)).unwrap_or(0);
                out.extend_from_slice(&mask.to_be_bytes());
                out.extend_from_slice(&self.interval.to_be_bytes());
                out.extend_from_slice(&[self.options.0.to_be_bytes()[3], self.priority]);
                out.extend_from_slice(&dead);
            }
            Version::V3 => {
                out.extend_from_slice(&self.interface.to_be_bytes());
                out.push(self.priority);
                put_u24(self.options.0, out);
                out.extend_from_slice(&self.interval.to_be_bytes());
                out.extend_from_slice(&dead[2..]);
            }
        }
        for router in [self.designated, self.backup].iter().chain(&self.heard) {
            out.extend_from_slice(&router.octets());
        }
    }
}

impl Description {
    /// Octets before the headers, by version.
    pub(crate) const fn size(version: Version) -> usize {
        match version {
            Version::V2 => 8,
            Version::V3 => 12,
        }
    }

    fn read(version: Version, r: &mut Reader<'_>) -> Result<Description, Malformed> {
        let (mtu, options) = match version {
            Version::V2 => (r.u16()?, Options(r.u8()?.into())),
            Version::V3 => {
                r.u8()?;
                let options = Options(u24(r)?);
                let mtu = r.u16()?;
                r.u8()?;
                (mtu, options)
            }
        };
        Ok(Description {
            mtu,
            options,
            flags: Flags(r.u8()? & 7),
            sequence: r.u32()?,
            headers: all(r, |r| LsaHeader::read(version, r))?,
        })
    }

    fn write(&self, version: Version, out: &mut Vec<u8>) {
        match version {
            Version::V2 => {
                out.extend_from_slice(&self.mtu.to_be_bytes());
                out.push(self.options.0.to_be_bytes()[3]);
            }
            Version::V3 => {
                out.push(0);
                put_u24(self.options.0, out);
                out.extend_from_slice(&self.mtu.to_be_bytes());
                out.push(0);
            }
        }
        out.push(self.flags.0);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        self.headers.iter().for_each(|h| h.write(version, out));
    }
}

/// The octets of a packet from `router` in `area`, with no authentication and the
/// checksum left out.
#[must_use]
pub fn encode(header: Header, body: &Body) -> Vec<u8> {
    let version = header.version;
    let mut out = vec![0; Header::size(version)];
    match body {
        Body::Hello(h) => h.write(version, &mut out),
        Body::Description(d) => d.write(version, &mut out),
        Body::Request(keys) => keys.iter().for_each(|k| k.write(version, &mut out)),
        Body::Update(lsas) => {
            out.extend_from_slice(&u32::try_from(lsas.len()).unwrap_or(0).to_be_bytes());
            for l in lsas {
                out.extend_from_slice(l.as_bytes());
            }
        }
        Body::Ack(headers) => headers.iter().for_each(|h| h.write(version, &mut out)),
    }
    let len = u16::try_from(out.len()).unwrap_or(u16::MAX);
    out[0] = version.number();
    out[1] = body.kind();
    out[2..4].copy_from_slice(&len.to_be_bytes());
    out[4..8].copy_from_slice(&header.router.octets());
    out[8..12].copy_from_slice(&header.area.octets());
    out[14] = header.instance;
    out
}

impl Body {
    /// The kind of packet that says this.
    #[must_use]
    pub const fn kind(&self) -> u8 {
        match self {
            Body::Hello(_) => 1,
            Body::Description(_) => 2,
            Body::Request(_) => 3,
            Body::Update(_) => 4,
            Body::Ack(_) => 5,
        }
    }
}
