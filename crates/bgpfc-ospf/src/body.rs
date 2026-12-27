//! What LSAs say. Both versions say the same things; where they say them
//! differently, the version decides.
//!
//! Implements: RFC 2328 §A.4.2 to §A.4.5; RFC 3101 §2.3; RFC 5340 §A.4.1 and
//! §A.4.3 to §A.4.10; RFC 5838 §2.5 (addresses of IPv4 in version 3).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::reader::Reader;
use bgpfc_wire::types::Afi;

use crate::lsa::{LsType, LsaKey};
use crate::packet::{Options, put_u24, u24};
use crate::{Malformed, Version};

/// The flags of a router-LSA (§A.4.2, RFC 3101 §B).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouterFlags(pub u8);

impl RouterFlags {
    /// Bit B: it is in several areas.
    pub const BORDER: RouterFlags = RouterFlags(1);
    /// Bit E: it has routes from outside.
    pub const BOUNDARY: RouterFlags = RouterFlags(2);
    /// Bit V: a virtual link of its goes through the area.
    pub const VIRTUAL: RouterFlags = RouterFlags(4);
    /// Bit Nt: it always translates NSSA-LSAs.
    pub const TRANSLATOR: RouterFlags = RouterFlags(0x10);

    /// Whether `other` is set.
    #[must_use]
    pub const fn has(self, other: RouterFlags) -> bool {
        self.0 & other.0 != 0
    }

    pub(crate) const fn with_if(self, yes: bool, other: RouterFlags) -> RouterFlags {
        if yes {
            RouterFlags(self.0 | other.0)
        } else {
            self
        }
    }
}

/// What a link of a router leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum To {
    /// Another router, over a link of the two; in version 3 with the number that
    /// it has for the interface.
    Router(Ipv4Addr, u32),
    /// A network with several: its number is the address of the Designated Router
    /// in version 2, and that router's number for the interface in version 3,
    /// which has the Router ID as well.
    Network(u32, Option<Ipv4Addr>),
    /// A network that leads no further. Version 2.
    Stub(Prefix),
    /// Another router through an area; in version 3 with the number that it has for the link.
    Virtual(Ipv4Addr, u32),
}

/// A link of a router.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Link {
    /// What it leads to.
    pub to: To,
    /// The router's own address on it, or in version 3 and for an unnumbered link
    /// its number for the interface.
    pub own: u32,
    /// The cost.
    pub metric: u16,
}

/// A router-LSA.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouterBody {
    /// What the router is.
    pub flags: RouterFlags,
    /// What it can do. In version 2 this is in the header.
    pub options: Options,
    /// Its links.
    pub links: Vec<Link>,
}

/// A prefix as version 3 has it, with its options (RFC 5340 §A.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PrefixInfo {
    /// The prefix.
    pub prefix: Prefix,
    /// Its options.
    pub options: u8,
    /// The cost, where the LSA has one for each.
    pub metric: u16,
}

/// The bit NU of a prefix: it is not for unicast.
pub const NOT_UNICAST: u8 = 1;
/// The bit LA: it is an address of the router itself.
pub const LOCAL_ADDRESS: u8 = 2;
/// The bit P of an NSSA-LSA: translate it.
pub const PROPAGATE: u8 = 8;

/// The bit DN: a provider's edge told of it (RFC 4577 §4.2.5.1, RFC 6565 §4.1). In version 2 it is
/// one of the options in the header of the LSA.
pub const DOWN: u8 = 0x10;
/// That option.
pub(crate) const DOWN_V2: u8 = 0x80;

/// [`DOWN`] if the options in the header of an LSA of version 2 say so.
pub(crate) const fn down_v2(options: u8) -> u8 {
    if options & DOWN_V2 != 0 { DOWN } else { 0 }
}

/// What a router has on a link (version 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkBody {
    /// Whether it would be Designated Router.
    pub priority: u8,
    /// What it can do.
    pub options: Options,
    /// Where it is reached: its link-local address, or its IPv4 address where the
    /// instance is for IPv4 (RFC 5838 §2.5).
    pub address: IpAddr,
    /// The prefixes of the link.
    pub prefixes: Vec<PrefixInfo>,
}

/// The prefixes of a router or network (version 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntraPrefixBody {
    /// The router-LSA or network-LSA whose they are.
    pub of: LsaKey,
    /// The prefixes.
    pub prefixes: Vec<PrefixInfo>,
}

/// A route from outside (§A.4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExternalBody {
    /// Where to.
    pub prefix: Prefix,
    /// The options of the prefix, with [`PROPAGATE`] for the P-bit and [`DOWN`] for the bit DN in
    /// both versions.
    pub options: u8,
    /// Whether the metric is of type 2, above any cost inside.
    pub type_2: bool,
    /// The metric.
    pub metric: u32,
    /// Where to send the traffic; `None` for the router that says so.
    pub forward: Option<IpAddr>,
    /// A number that means something to routers at the edge.
    pub tag: u32,
}

/// The address in `octets`, of which one of IPv4 has the first four: "the most
/// significant bits" (RFC 5838 §2.5).
fn address(afi: Afi, octets: [u8; 16]) -> IpAddr {
    match octets.first_chunk::<4>() {
        Some(v4) if afi == Afi::Ipv4 => Ipv4Addr::from(*v4).into(),
        _ => Ipv6Addr::from(octets).into(),
    }
}

fn is_long_enough(len: u8, afi: Afi) -> bool {
    len <= if afi == Afi::Ipv4 { 32 } else { 128 }
}

/// A prefix in as many words of 32 bits as it needs.
fn read_prefix(afi: Afi, len: u8, r: &mut Reader<'_>) -> Result<Prefix, Malformed> {
    if !is_long_enough(len, afi) {
        return Err(Malformed);
    }
    let words = usize::from(len).div_ceil(32);
    let mut octets = [0; 16];
    octets[..words * 4].copy_from_slice(r.take(words * 4)?);
    Prefix::new(address(afi, octets), len).ok_or(Malformed)
}

fn write_prefix(prefix: Prefix, out: &mut Vec<u8>) {
    let words = usize::from(prefix.prefix_len()).div_ceil(32);
    match prefix.addr() {
        IpAddr::V4(a) => out.extend_from_slice(&a.octets()[..words * 4]),
        IpAddr::V6(a) => out.extend_from_slice(&a.octets()[..words * 4]),
    }
}

fn prefix_v4(id: u32, mask: u32) -> Result<Prefix, Malformed> {
    let len = u8::try_from(mask.leading_ones()).map_err(|_| Malformed)?;
    if mask.count_ones() != mask.leading_ones() {
        return Err(Malformed);
    }
    Prefix::new(Ipv4Addr::from(id).into(), len).ok_or(Malformed)
}

/// The mask of a prefix length.
pub(crate) fn mask(len: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0)
}

/// The address in the 16 octets that version 3 has for one.
fn read_address(afi: Afi, r: &mut Reader<'_>) -> Result<IpAddr, Malformed> {
    Ok(address(afi, r.array::<16>()?))
}

fn write_address(address: IpAddr, out: &mut Vec<u8>) {
    match address {
        IpAddr::V4(a) => {
            out.extend_from_slice(&a.octets());
            out.extend_from_slice(&[0; 12]);
        }
        IpAddr::V6(a) => out.extend_from_slice(&a.octets()),
    }
}

impl RouterBody {
    /// Read one, whose header had `options`.
    ///
    /// # Errors
    /// It ends within a field.
    pub fn read(version: Version, options: u8, body: &[u8]) -> Result<RouterBody, Malformed> {
        let mut r = Reader::new(body);
        let flags = RouterFlags(r.u8()?);
        let mut out = RouterBody {
            flags,
            options: Options(options.into()),
            links: Vec::new(),
        };
        match version {
            Version::V2 => {
                r.u8()?;
                for _ in 0..r.u16()? {
                    out.links.extend(Link::read_v2(&mut r)?);
                }
            }
            Version::V3 => {
                out.options = Options(u24(&mut r)?);
                while !r.is_empty() {
                    out.links.extend(Link::read_v3(&mut r)?);
                }
            }
        }
        Ok(out)
    }

    /// The octets.
    #[must_use]
    pub fn write(&self, version: Version) -> Vec<u8> {
        let mut out = vec![self.flags.0];
        match version {
            Version::V2 => {
                out.push(0);
                let count = u16::try_from(self.links.len()).unwrap_or(u16::MAX);
                out.extend_from_slice(&count.to_be_bytes());
            }
            Version::V3 => put_u24(self.options.0, &mut out),
        }
        for link in &self.links {
            link.write(version, &mut out);
        }
        out
    }
}

impl Link {
    /// `None` for a type that is not known.
    fn read_v2(r: &mut Reader<'_>) -> Result<Option<Link>, Malformed> {
        let (id, data) = (r.u32()?, r.u32()?);
        let kind = r.u8()?;
        let others = r.u8()?;
        let metric = r.u16()?;
        // Metrics for types of service, which nobody has used (§12.4.1).
        r.take(usize::from(others) * 4)?;
        let to = match kind {
            1 => To::Router(id.into(), 0),
            2 => To::Network(id, None),
            3 => To::Stub(prefix_v4(id, data)?),
            4 => To::Virtual(id.into(), 0),
            _ => return Ok(None),
        };
        let own = if kind == 3 { 0 } else { data };
        Ok(Some(Link { to, own, metric }))
    }

    fn read_v3(r: &mut Reader<'_>) -> Result<Option<Link>, Malformed> {
        let kind = r.u8()?;
        r.u8()?;
        let metric = r.u16()?;
        let own = r.u32()?;
        let theirs = r.u32()?;
        let router = r.array::<4>()?.into();
        let to = match kind {
            1 => To::Router(router, theirs),
            2 => To::Network(theirs, Some(router)),
            4 => To::Virtual(router, theirs),
            _ => return Ok(None),
        };
        Ok(Some(Link { to, own, metric }))
    }

    fn write(&self, version: Version, out: &mut Vec<u8>) {
        let (kind, id, theirs) = match self.to {
            To::Router(router, theirs) => (1, router.to_bits(), theirs),
            To::Network(theirs, router) => (2, router.map_or(0, Ipv4Addr::to_bits), theirs),
            To::Stub(_) => (3, 0, 0),
            To::Virtual(router, theirs) => (4, router.to_bits(), theirs),
        };
        match version {
            Version::V2 => {
                let (id, data) = match self.to {
                    To::Network(address, _) => (address, self.own),
                    To::Stub(Prefix::V4 { addr, len }) => (addr.to_bits(), mask(len)),
                    _ => (id, self.own),
                };
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&data.to_be_bytes());
                out.extend_from_slice(&[kind, 0]);
                out.extend_from_slice(&self.metric.to_be_bytes());
            }
            Version::V3 => {
                out.extend_from_slice(&[kind, 0]);
                out.extend_from_slice(&self.metric.to_be_bytes());
                for n in [self.own, theirs, id] {
                    out.extend_from_slice(&n.to_be_bytes());
                }
            }
        }
    }
}

/// A network-LSA: the length of its prefix (version 2), the options of version 3,
/// and the routers on it (§A.4.3).
///
/// # Errors
/// It ends within a field.
pub fn read_network(
    version: Version,
    body: &[u8],
) -> Result<(u8, Options, Vec<Ipv4Addr>), Malformed> {
    let mut r = Reader::new(body);
    let first = r.u32()?;
    let (len, options) = match version {
        Version::V2 => (prefix_v4(0, first)?.prefix_len(), Options::default()),
        Version::V3 => (0, Options(first & 0xff_ffff)),
    };
    let mut routers = Vec::new();
    while !r.is_empty() {
        routers.push(r.array::<4>()?.into());
    }
    Ok((len, options, routers))
}

/// The octets of a network-LSA.
#[must_use]
pub fn write_network(version: Version, len: u8, options: Options, routers: &[Ipv4Addr]) -> Vec<u8> {
    let first = match version {
        Version::V2 => mask(len),
        Version::V3 => options.0,
    };
    let mut out = first.to_be_bytes().to_vec();
    out.extend(routers.iter().flat_map(Ipv4Addr::octets));
    out
}

/// A summary-LSA about a prefix (type 3, inter-area-prefix-LSA): where to and at
/// what cost, and the options of the prefix (§A.4.4).
///
/// # Errors
/// It ends within a field.
pub fn read_summary(
    version: Version,
    afi: Afi,
    id: u32,
    body: &[u8],
) -> Result<PrefixCost, Malformed> {
    let mut r = Reader::new(body);
    match version {
        Version::V2 => {
            let mask = r.u32()?;
            r.u8()?;
            Ok((prefix_v4(id, mask)?, u24(&mut r)?, 0))
        }
        Version::V3 => {
            r.u8()?;
            let metric = u24(&mut r)?;
            let (len, options) = (r.u8()?, r.u8()?);
            r.u16()?;
            Ok((read_prefix(afi, len, &mut r)?, metric, options))
        }
    }
}

/// A prefix, the cost to it, and its options.
pub type PrefixCost = (Prefix, u32, u8);

/// The octets of a summary-LSA about `prefix`.
#[must_use]
pub fn write_summary(version: Version, prefix: Prefix, metric: u32) -> Vec<u8> {
    let mut out = Vec::new();
    match version {
        Version::V2 => {
            out.extend_from_slice(&mask(prefix.prefix_len()).to_be_bytes());
            out.push(0);
            put_u24(metric, &mut out);
        }
        Version::V3 => {
            out.push(0);
            put_u24(metric, &mut out);
            out.extend_from_slice(&[prefix.prefix_len(), 0, 0, 0]);
            write_prefix(prefix, &mut out);
        }
    }
    out
}

/// A summary-LSA about an AS boundary router (type 4, inter-area-router-LSA): the
/// router and the cost (§A.4.4, RFC 5340 §A.4.6).
///
/// # Errors
/// It ends within a field.
pub fn read_asbr(version: Version, id: u32, body: &[u8]) -> Result<(Ipv4Addr, u32), Malformed> {
    let mut r = Reader::new(body);
    r.u32()?;
    r.u8()?;
    let metric = u24(&mut r)?;
    Ok(match version {
        Version::V2 => (id.into(), metric),
        Version::V3 => (r.array::<4>()?.into(), metric),
    })
}

/// The octets of a summary-LSA about `router`.
#[must_use]
pub fn write_asbr(version: Version, router: Ipv4Addr, options: Options, metric: u32) -> Vec<u8> {
    let first = if version == Version::V3 { options.0 } else { 0 };
    let mut out = first.to_be_bytes().to_vec();
    out.push(0);
    put_u24(metric, &mut out);
    if version == Version::V3 {
        out.extend_from_slice(&router.octets());
    }
    out
}

impl ExternalBody {
    /// Read an AS-external-LSA or NSSA-LSA, whose header had `options`.
    ///
    /// # Errors
    /// It ends within a field.
    pub fn read(
        version: Version,
        afi: Afi,
        (id, options): (u32, u8),
        body: &[u8],
    ) -> Result<ExternalBody, Malformed> {
        let mut r = Reader::new(body);
        match version {
            Version::V2 => {
                let mask = r.u32()?;
                let flags = r.u8()?;
                let metric = u24(&mut r)?;
                let forward = r.u32()?;
                Ok(ExternalBody {
                    prefix: prefix_v4(id, mask)?,
                    options: options & PROPAGATE | down_v2(options),
                    type_2: flags & 0x80 != 0,
                    metric,
                    forward: (forward != 0).then(|| Ipv4Addr::from(forward).into()),
                    tag: r.u32()?,
                })
            }
            Version::V3 => {
                let flags = r.u8()?;
                let metric = u24(&mut r)?;
                let (len, options) = (r.u8()?, r.u8()?);
                let reference = r.u16()?;
                let prefix = read_prefix(afi, len, &mut r)?;
                let forward = (flags & 2 != 0).then(|| read_address(afi, &mut r));
                let forward = forward.transpose()?;
                let tag = if flags & 1 != 0 { r.u32()? } else { 0 };
                if reference != 0 {
                    r.u32()?;
                }
                Ok(ExternalBody {
                    prefix,
                    options,
                    type_2: flags & 4 != 0,
                    metric,
                    forward,
                    tag,
                })
            }
        }
    }

    /// The octets. The P-bit of version 2 is in the header.
    #[must_use]
    pub fn write(&self, version: Version) -> Vec<u8> {
        let mut out = Vec::new();
        match version {
            Version::V2 => {
                out.extend_from_slice(&mask(self.prefix.prefix_len()).to_be_bytes());
                out.push(if self.type_2 { 0x80 } else { 0 });
                put_u24(self.metric, &mut out);
                let forward = match self.forward {
                    Some(IpAddr::V4(a)) => a,
                    _ => Ipv4Addr::UNSPECIFIED,
                };
                out.extend_from_slice(&forward.octets());
                out.extend_from_slice(&self.tag.to_be_bytes());
            }
            Version::V3 => {
                let flag = |yes, bit| if yes { bit } else { 0 };
                out.push(
                    flag(self.type_2, 4) | flag(self.forward.is_some(), 2) | flag(self.tag != 0, 1),
                );
                put_u24(self.metric, &mut out);
                out.extend_from_slice(&[self.prefix.prefix_len(), self.options, 0, 0]);
                write_prefix(self.prefix, &mut out);
                if let Some(address) = self.forward {
                    write_address(address, &mut out);
                }
                if self.tag != 0 {
                    out.extend_from_slice(&self.tag.to_be_bytes());
                }
            }
        }
        out
    }
}

fn read_prefixes(afi: Afi, count: u32, r: &mut Reader<'_>) -> Result<Vec<PrefixInfo>, Malformed> {
    let one = |_| {
        let (len, options) = (r.u8()?, r.u8()?);
        let metric = r.u16()?;
        let prefix = read_prefix(afi, len, r)?;
        Ok(PrefixInfo {
            prefix,
            options,
            metric,
        })
    };
    (0..count).map(one).collect()
}

fn write_prefixes(prefixes: &[PrefixInfo], out: &mut Vec<u8>) {
    for p in prefixes {
        out.extend_from_slice(&[p.prefix.prefix_len(), p.options]);
        out.extend_from_slice(&p.metric.to_be_bytes());
        write_prefix(p.prefix, out);
    }
}

impl LinkBody {
    /// Read a link-LSA (RFC 5340 §A.4.9).
    ///
    /// # Errors
    /// It ends within a field.
    pub fn read(afi: Afi, body: &[u8]) -> Result<LinkBody, Malformed> {
        let mut r = Reader::new(body);
        let priority = r.u8()?;
        let options = Options(u24(&mut r)?);
        let address = read_address(afi, &mut r)?;
        let count = r.u32()?;
        Ok(LinkBody {
            priority,
            options,
            address,
            prefixes: read_prefixes(afi, count, &mut r)?,
        })
    }

    /// The octets.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        let mut out = vec![self.priority];
        put_u24(self.options.0, &mut out);
        write_address(self.address, &mut out);
        let count = u32::try_from(self.prefixes.len()).unwrap_or(0);
        out.extend_from_slice(&count.to_be_bytes());
        write_prefixes(&self.prefixes, &mut out);
        out
    }
}

impl IntraPrefixBody {
    /// Read an intra-area-prefix-LSA (RFC 5340 §A.4.10).
    ///
    /// # Errors
    /// It ends within a field.
    pub fn read(afi: Afi, body: &[u8]) -> Result<IntraPrefixBody, Malformed> {
        let mut r = Reader::new(body);
        let count = r.u16()?;
        let of = LsaKey {
            kind: LsType(r.u16()?),
            id: r.u32()?,
            router: r.array::<4>()?.into(),
        };
        Ok(IntraPrefixBody {
            of,
            prefixes: read_prefixes(afi, count.into(), &mut r)?,
        })
    }

    /// The octets.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let count = u16::try_from(self.prefixes.len()).unwrap_or(0);
        out.extend_from_slice(&count.to_be_bytes());
        out.extend_from_slice(&self.of.kind.0.to_be_bytes());
        out.extend_from_slice(&self.of.id.to_be_bytes());
        out.extend_from_slice(&self.of.router.octets());
        write_prefixes(&self.prefixes, &mut out);
        out
    }
}

/// The body of a grace-LSA (RFC 3623 §A, RFC 5187 §2.2): its router starts again, and asks its
/// neighbors to go on as if it were there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GraceBody {
    /// For so many seconds since the LSA was made.
    pub period: u32,
    /// What for: 0 to 3.
    pub reason: u8,
    /// The address of the router on the link. Version 2.
    pub address: Option<Ipv4Addr>,
}

impl GraceBody {
    /// Read one.
    ///
    /// # Errors
    /// It ends within a field, or has no period.
    pub fn read(body: &[u8]) -> Result<GraceBody, Malformed> {
        let mut r = Reader::new(body);
        let (mut period, mut reason, mut address) = (None, 0, None);
        while !r.is_empty() {
            let (kind, len) = (r.u16()?, usize::from(r.u16()?));
            let value = r.take(len)?;
            // "The TLV is padded to four-octet alignment; padding is not included in the length
            // field".
            r.take(len.next_multiple_of(4) - len)?;
            let four = || {
                value
                    .try_into()
                    .map(u32::from_be_bytes)
                    .map_err(|_| Malformed)
            };
            match kind {
                1 => period = Some(four()?),
                2 => reason = *value.first().ok_or(Malformed)?,
                3 => address = Some(four()?.into()),
                // "Unrecognized types are ignored."
                _ => {}
            }
        }
        Ok(GraceBody {
            period: period.ok_or(Malformed)?,
            reason,
            address,
        })
    }

    /// The octets.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        let mut out = vec![0, 1, 0, 4];
        out.extend_from_slice(&self.period.to_be_bytes());
        out.extend_from_slice(&[0, 2, 0, 1, self.reason, 0, 0, 0]);
        if let Some(address) = self.address {
            out.extend_from_slice(&[0, 3, 0, 4]);
            out.extend_from_slice(&address.octets());
        }
        out
    }
}
