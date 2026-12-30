//! What PDUs are made of after their headers: a type, a length and a value each.
//!
//! Implements: RFC 1142 §9 (codes 1, 6, 8, 9, 10); RFC 1195 §5.3 (129, 132); RFC 5301
//! §3 (137); RFC 5303 §3.1 (240); RFC 5305 §3 to §4.3 (22, 134, 135); RFC 5308 §2 and
//! §3 (232, 236); RFC 5120 §7 (222, 229, 237); RFC 6232 §3 (13).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::reader::{Reader, Truncated};

use crate::id::{Area, LspId, Mac, NodeId, SystemId};

/// Area Addresses.
pub const AREAS: u8 = 1;
/// Intermediate System Neighbours: the addresses heard on a LAN.
pub const HEARD: u8 = 6;
/// Padding.
pub const PADDING: u8 = 8;
/// LSP Entries.
pub const ENTRIES: u8 = 9;
/// Authentication Information.
pub const AUTH: u8 = 10;
/// Purge Originator Identification.
pub const PURGED_BY: u8 = 13;
/// Extended IS Reachability.
pub const NEIGHBORS: u8 = 22;
/// Protocols Supported.
pub const PROTOCOLS: u8 = 129;
/// IP Interface Address.
pub const ADDRESSES_V4: u8 = 132;
/// Traffic Engineering Router ID.
pub const ROUTER_ID: u8 = 134;
/// Extended IP Reachability.
pub const PREFIXES_V4: u8 = 135;
/// Dynamic Hostname.
pub const HOSTNAME: u8 = 137;
/// Multi-Topology Intermediate Systems.
pub const NEIGHBORS_MT: u8 = 222;
/// Multi-Topology.
pub const TOPOLOGIES: u8 = 229;
/// IPv6 Interface Address.
pub const ADDRESSES_V6: u8 = 232;
/// IPv6 Reachability.
pub const PREFIXES_V6: u8 = 236;
/// Multi-Topology Reachable IPv6 Prefixes.
pub const PREFIXES_V6_MT: u8 = 237;
/// Point-to-Point Three-Way Adjacency.
pub const THREE_WAY: u8 = 240;

/// The Network Layer Protocol IDs of IPv4 (RFC 1195 §5.3.1) and IPv6 (RFC 5308 §4).
pub const NLPID_V4: u8 = 0xcc;
/// That of IPv6.
pub const NLPID_V6: u8 = 0x8e;

/// The topology of everybody, and that of IPv6 by itself (RFC 5120 §7.5).
pub const STANDARD: u16 = 0;
/// That of IPv6.
pub const IPV6: u16 = 2;
/// The bits of a topology in [`TOPOLOGIES`] for one that is overloaded (RFC 5120 §7.1).
pub const MT_OVERLOAD: u16 = 0x8000;
/// And for one that leads to other areas.
pub const MT_ATTACHED: u16 = 0x4000;

/// "`MAX_PATH_METRIC`" (RFC 5305 §3).
pub const MAX_PATH_METRIC: u32 = 0xfe00_0000;
/// The metric of a link that is not for the normal SPF (RFC 5305 §3).
pub const MAX_LINK_METRIC: u32 = 0x00ff_ffff;

/// The administrative tag of a prefix (RFC 5130 §3.1).
const TAG: u8 = 1;

/// The TLVs of a PDU, none of which goes past its end.
#[derive(Clone, Copy, Debug)]
pub struct Tlvs<'a>(&'a [u8]);

impl<'a> Tlvs<'a> {
    /// Those in `octets`.
    ///
    /// # Errors
    /// The last one goes past the end.
    pub fn read(octets: &'a [u8]) -> Result<Tlvs<'a>, Truncated> {
        let mut r = Reader::new(octets);
        while !r.is_empty() {
            r.u8()?;
            let len = r.u8()?;
            r.take(len.into())?;
        }
        Ok(Tlvs(octets))
    }

    /// Each with its type.
    pub fn iter(&self) -> impl Iterator<Item = (u8, &'a [u8])> + use<'a> {
        let mut r = Reader::new(self.0);
        std::iter::from_fn(move || {
            let kind = r.u8().ok()?;
            let len = r.u8().ok()?;
            Some((kind, r.take(len.into()).ok()?))
        })
    }

    /// The values of those of type `kind`.
    pub fn of(&self, kind: u8) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        self.iter().filter(move |(k, _)| *k == kind).map(|(_, v)| v)
    }

    /// The areas of a hello or an LSP.
    #[must_use]
    pub fn areas(&self) -> Vec<Area> {
        let mut all = Vec::new();
        for value in self.of(AREAS) {
            let mut r = Reader::new(value);
            while let Ok(len) = r.u8() {
                let Ok(octets) = r.take(len.into()) else {
                    break;
                };
                all.extend(Area::new(octets));
            }
        }
        all
    }

    /// The addresses of IPv4 interfaces.
    #[must_use]
    pub fn addresses_v4(&self) -> Vec<Ipv4Addr> {
        let all = self.of(ADDRESSES_V4);
        all.flat_map(|v| v.as_chunks::<4>().0)
            .map(|a| Ipv4Addr::from(*a))
            .collect()
    }

    /// The addresses of IPv6 interfaces.
    #[must_use]
    pub fn addresses_v6(&self) -> Vec<Ipv6Addr> {
        let all = self.of(ADDRESSES_V6);
        all.flat_map(|v| v.as_chunks::<16>().0)
            .map(|a| Ipv6Addr::from(*a))
            .collect()
    }

    /// The topologies, with their bits. RFC 5120 §7.1: "Lack of MT TLV in hellos and
    /// fragment zero LSPs MUST be interpreted as participation ... in MT ID #0 only."
    #[must_use]
    pub fn topologies(&self) -> Vec<u16> {
        let all = self.of(TOPOLOGIES).flat_map(|v| v.as_chunks::<2>().0);
        let all: Vec<u16> = all.map(|t| u16::from_be_bytes(*t)).collect();
        if all.is_empty() { vec![STANDARD] } else { all }
    }

    /// The name of the router.
    #[must_use]
    pub fn hostname(&self) -> Option<String> {
        let name = self.of(HOSTNAME).next()?;
        // What a stranger says is not for a terminal to obey.
        let name = String::from_utf8_lossy(name);
        Some(name.chars().filter(|c| !c.is_control()).collect())
    }

    /// The nodes that are adjacent in `topology`.
    pub fn neighbors(&self, topology: u16) -> impl Iterator<Item = (NodeId, u32)> + use<'a> {
        self.in_topology(NEIGHBORS, NEIGHBORS_MT, topology)
            .flat_map(|mut r| {
                std::iter::from_fn(move || {
                    let node = NodeId::from_octets(r.array().ok()?);
                    let [a, b, c] = r.array().ok()?;
                    let more = r.u8().ok()?;
                    r.take(more.into()).ok()?;
                    Some((node, u32::from_be_bytes([0, a, b, c])))
                })
            })
    }

    /// The prefixes of IPv4.
    pub fn prefixes_v4(&self) -> impl Iterator<Item = Reach> + use<'a> {
        self.of(PREFIXES_V4).flat_map(|value| {
            let mut r = Reader::new(value);
            std::iter::from_fn(move || Reach::read_v4(&mut r).ok()).flatten()
        })
    }

    /// The prefixes of IPv6 in `topology`.
    pub fn prefixes_v6(&self, topology: u16) -> impl Iterator<Item = Reach> + use<'a> {
        self.in_topology(PREFIXES_V6, PREFIXES_V6_MT, topology)
            .flat_map(|mut r| std::iter::from_fn(move || Reach::read_v6(&mut r).ok()).flatten())
    }

    /// The values of type `standard`, or those of type `mt` that are of `topology`. RFC
    /// 5120 §7.2: "The TLV MUST be ignored if the ID is zero."
    fn in_topology(
        &self,
        standard: u8,
        mt: u8,
        topology: u16,
    ) -> impl Iterator<Item = Reader<'a>> + use<'a> {
        let kind = if topology == STANDARD { standard } else { mt };
        self.of(kind).filter_map(move |value| {
            let mut r = Reader::new(value);
            let ours = topology == STANDARD || r.u16().ok()? & 0x0fff == topology;
            ours.then_some(r)
        })
    }
}

/// A prefix that a router leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reach {
    /// The prefix.
    pub prefix: Prefix,
    /// The metric.
    pub metric: u32,
    /// Its up/down bit: whether it came down a level, or from another area of the same one.
    pub down: bool,
    /// Whether it is from another protocol. IPv6 alone says so.
    pub external: bool,
    /// Its administrative tag, or 0.
    pub tag: u32,
}

impl Reach {
    /// RFC 5305 §4. Nothing for a prefix that cannot be.
    fn read_v4(r: &mut Reader<'_>) -> Result<Option<Reach>, Truncated> {
        let (metric, control) = (r.u32()?, r.u8()?);
        let len = control & 0x3f;
        let mut octets = [0; 4];
        let present = r.take(usize::from(len).div_ceil(8))?;
        for (to, from) in octets.iter_mut().zip(present) {
            *to = *from;
        }
        let tag = if control & 0x40 != 0 { read_tag(r)? } else { 0 };
        Ok(
            Prefix::new(IpAddr::V4(octets.into()), len).map(|prefix| Reach {
                prefix,
                metric,
                down: control & 0x80 != 0,
                external: false,
                tag,
            }),
        )
    }

    /// RFC 5308 §2.
    fn read_v6(r: &mut Reader<'_>) -> Result<Option<Reach>, Truncated> {
        let (metric, control, len) = (r.u32()?, r.u8()?, r.u8()?);
        let mut octets = [0; 16];
        let present = r.take(usize::from(len).div_ceil(8))?;
        for (to, from) in octets.iter_mut().zip(present) {
            *to = *from;
        }
        let tag = if control & 0x20 != 0 { read_tag(r)? } else { 0 };
        Ok(
            Prefix::new(IpAddr::V6(octets.into()), len).map(|prefix| Reach {
                prefix,
                metric,
                down: control & 0x80 != 0,
                external: control & 0x40 != 0,
                tag,
            }),
        )
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        let bit = |yes: bool, bit: u8| if yes { bit } else { 0 };
        let (len, down) = (self.prefix.prefix_len(), bit(self.down, 0x80));
        let tagged = self.tag != 0;
        out.extend(self.metric.to_be_bytes());
        let octets = usize::from(len).div_ceil(8);
        match self.prefix.addr() {
            IpAddr::V4(a) => {
                out.push(down | bit(tagged, 0x40) | len);
                out.extend(a.octets().iter().take(octets));
            }
            IpAddr::V6(a) => {
                out.push(down | bit(self.external, 0x40) | bit(tagged, 0x20));
                out.push(len);
                out.extend(a.octets().iter().take(octets));
            }
        }
        if tagged {
            out.extend([6, TAG, 4]);
            out.extend(self.tag.to_be_bytes());
        }
    }
}

/// The tag among the sub-TLVs of a prefix, the first if it has several (RFC 5130 §3.1).
fn read_tag(r: &mut Reader<'_>) -> Result<u32, Truncated> {
    let len = r.u8()?;
    let mut subs = Tlvs::read(r.take(len.into())?)?.of(TAG);
    let first = subs.next().and_then(|v| v.first_chunk::<4>());
    Ok(first.map_or(0, |t| u32::from_be_bytes(*t)))
}

/// What a sequence numbers PDU says of an LSP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Which.
    pub id: LspId,
    /// Seconds that it has left, or 0 for one that is purged.
    pub lifetime: u16,
    /// Its sequence number.
    pub sequence: u32,
    /// Its checksum.
    pub checksum: u16,
}

impl Entry {
    /// Octets of one.
    pub const LEN: usize = 16;

    pub(crate) fn read_all(value: &[u8]) -> impl Iterator<Item = Entry> {
        value.as_chunks::<{ Entry::LEN }>().0.iter().map(|octets| {
            let [l0, l1, id @ .., s0, s1, s2, s3, c0, c1] = *octets;
            Entry {
                id: LspId::from_octets(id),
                lifetime: u16::from_be_bytes([l0, l1]),
                sequence: u32::from_be_bytes([s0, s1, s2, s3]),
                checksum: u16::from_be_bytes([c0, c1]),
            }
        })
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend(self.lifetime.to_be_bytes());
        out.extend(self.id.octets());
        out.extend(self.sequence.to_be_bytes());
        out.extend(self.checksum.to_be_bytes());
    }
}

/// The state of an adjacency as each end of a link of two tells it (RFC 5303 §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreeWay {
    /// 0 for up, 1 for initializing, 2 for down.
    pub state: u8,
    /// The number of the circuit at the one who tells.
    pub circuit: Option<u32>,
    /// Whom that one hears, and by which circuit there.
    pub heard: Option<(SystemId, Option<u32>)>,
}

impl ThreeWay {
    pub(crate) fn read(value: &[u8]) -> Option<ThreeWay> {
        let mut r = Reader::new(value);
        Some(ThreeWay {
            state: r.u8().ok()?,
            circuit: r.u32().ok(),
            heard: r.array().ok().map(|s| (SystemId(s), r.u32().ok())),
        })
    }
}

/// Append a TLV of `kind`, whose `value` has at most 255 octets.
pub(crate) fn push(out: &mut Vec<u8>, kind: u8, value: &[u8]) {
    let len = u8::try_from(value.len()).unwrap_or(u8::MAX);
    out.extend([kind, len]);
    out.extend(value.iter().take(len.into()));
}

/// Append `items`, as many to a TLV of `kind` as fit, each after `head`.
pub(crate) fn push_all<'a>(
    out: &mut Vec<u8>,
    kind: u8,
    head: &[u8],
    items: impl Iterator<Item = &'a [u8]>,
) {
    let mut value = head.to_vec();
    for item in items {
        if value.len() + item.len() > usize::from(u8::MAX) {
            push(out, kind, &value);
            value.truncate(head.len());
        }
        value.extend(item);
    }
    if value.len() > head.len() {
        push(out, kind, &value);
    }
}

/// An area as TLV [`AREAS`] has it.
pub(crate) fn area(area: &Area) -> Vec<u8> {
    let octets = area.octets();
    let mut out = vec![u8::try_from(octets.len()).unwrap_or(u8::MAX)];
    out.extend(octets);
    out
}

/// An adjacent node as TLV [`NEIGHBORS`] has it, with no sub-TLVs.
pub(crate) fn neighbor(node: NodeId, metric: u32) -> Vec<u8> {
    let [_, a, b, c] = metric.min(MAX_LINK_METRIC).to_be_bytes();
    let mut out = node.octets().to_vec();
    out.extend([a, b, c, 0]);
    out
}

/// The addresses in TLV [`HEARD`].
pub(crate) fn heard(tlvs: &Tlvs<'_>) -> Vec<Mac> {
    let all = tlvs.of(HEARD).flat_map(|v| v.as_chunks::<6>().0);
    all.map(|a| Mac(*a)).collect()
}
