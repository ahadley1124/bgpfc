//! The routes of an Ethernet VPN.
//!
//! Implements: RFC 7432 §7 (the NLRI and its route types 1 to 4, and what of
//! each is the destination and what an attribute of the route), RFC 9136 §3.1
//! (type 5, an IP prefix), RFC 7606 §5.4 (a route of a type that is not known is
//! passed over).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::nlri::Nlri;
use crate::prefix::{NlriError, Prefix};
use crate::reader::Reader;
use crate::vpn::{Label, RouteDistinguisher};

/// The AFI of L2VPN.
pub const AFI: u16 = 25;
/// The SAFI (RFC 7432 §7).
pub const SAFI: u8 = 70;

const ETHERNET_AD: u8 = 1;
const MAC_IP: u8 = 2;
const MULTICAST: u8 = 3;
const SEGMENT: u8 = 4;
const PREFIX: u8 = 5;

/// How the value of a route is made up: which of its octets, in order, are the
/// destination, and which are not. The key of a route is its type and the
/// first; the rest the others.
type Layout = Vec<(usize, bool)>;

/// The layout of a value of a type; `None` if it is not one of that type, or the
/// type not known.
fn layout(kind: u8, value: &[u8]) -> Option<Layout> {
    let address = |at: usize| match value.get(at)? {
        0 => Some(0),
        32 => Some(4),
        128 => Some(16),
        _ => None,
    };
    let all = match kind {
        // RD, ESI, Ethernet Tag; label.
        ETHERNET_AD => vec![(22, true), (3, false)],
        MAC_IP => {
            // RD; ESI; Ethernet Tag, MAC and IP with their lengths; one or two
            // labels.
            if value.get(22) != Some(&48) {
                return None;
            }
            let ip = address(29)?;
            let labels = value.len().checked_sub(30 + ip)?;
            if !matches!(labels, 3 | 6) {
                return None;
            }
            vec![(8, true), (10, false), (12 + ip, true), (labels, false)]
        }
        // RD, Ethernet Tag, IP with its length.
        MULTICAST => vec![(13 + address(12).filter(|n| *n > 0)?, true)],
        // RD, ESI, IP with its length.
        SEGMENT => vec![(19 + address(18).filter(|n| *n > 0)?, true)],
        PREFIX => {
            // RD; ESI; Ethernet Tag, length and prefix; gateway and label.
            let (ip, max) = match value.len() {
                34 => (4, 32),
                58 => (16, 128),
                _ => return None,
            };
            if *value.get(22)? > max {
                return None;
            }
            vec![(8, true), (10, false), (5 + ip, true), (ip + 3, false)]
        }
        _ => return None,
    };
    let len: usize = all.iter().map(|(n, _)| n).sum();
    (len == value.len()).then_some(all)
}

/// Read one route. One of a type that is not known is passed over, and so is one
/// that is not as its type has it: the length says where the next one is.
pub(crate) fn read(r: &mut Reader<'_>, withdrawn: bool) -> Result<Option<Nlri>, NlriError> {
    let cut = |_| NlriError::Truncated;
    let kind = r.u8().map_err(cut)?;
    let len = usize::from(r.u8().map_err(cut)?);
    let value = r.take(len).map_err(cut)?;
    let Some(layout) = layout(kind, value) else {
        return Ok(None);
    };
    let (mut key, mut rest) = (vec![kind], Vec::new());
    let mut at = 0;
    for (n, of_key) in layout {
        if of_key { &mut key } else { &mut rest }.extend_from_slice(&value[at..at + n]);
        at += n;
    }
    if withdrawn {
        rest.clear();
    }
    Ok(Some(Nlri {
        key: key.into(),
        rest: rest.into(),
    }))
}

/// The value of a route again, with zeros for what a withdrawal leaves out.
fn value(key: &[u8], rest: &[u8]) -> Vec<u8> {
    let part = |from: &[u8], at: usize, n: usize| -> Vec<u8> {
        let mut v = from.get(at..at + n).unwrap_or_default().to_vec();
        v.resize(n, 0);
        v
    };
    let own = &key[1..];
    match key[0] {
        ETHERNET_AD => [own, &part(rest, 0, 3)].concat(),
        MAC_IP => {
            let labels = rest.len().saturating_sub(10).max(3);
            [
                &own[..8],
                &part(rest, 0, 10),
                &own[8..],
                &part(rest, 10, labels),
            ]
            .concat()
        }
        PREFIX => {
            let ip = own.len() - 13;
            [
                &own[..8],
                &part(rest, 0, 10),
                &own[8..],
                &part(rest, 10, ip + 3),
            ]
            .concat()
        }
        _ => own.to_vec(),
    }
}

pub(crate) fn write(key: &[u8], rest: &[u8], out: &mut Vec<u8>) {
    let value = value(key, rest);
    out.push(key[0]);
    // invariant: read with a length of one octet.
    out.push(u8::try_from(value.len()).unwrap_or(u8::MAX));
    out.extend(value);
}

/// What a route is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Route {
    /// Type 1, Ethernet Auto-discovery.
    EthernetAd {
        /// The segment.
        segment: Segment,
        /// The Ethernet Tag.
        tag: u32,
    },
    /// Type 2, a MAC address, and an IP address if there is one.
    Mac {
        /// The Ethernet Tag.
        tag: u32,
        /// The MAC address.
        mac: [u8; 6],
        /// Its IP address.
        ip: Option<IpAddr>,
    },
    /// Type 3, who gets broadcast, unknown and multicast traffic.
    Multicast {
        /// The Ethernet Tag.
        tag: u32,
        /// The router.
        router: IpAddr,
    },
    /// Type 4, a router on a segment.
    Segment {
        /// The segment.
        segment: Segment,
        /// The router.
        router: IpAddr,
    },
    /// Type 5, an IP prefix.
    Prefix {
        /// The Ethernet Tag.
        tag: u32,
        /// The prefix.
        prefix: Prefix,
    },
}

/// An Ethernet Segment Identifier (RFC 7432 §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Segment(pub [u8; 10]);

fn colons(v: &[u8]) -> String {
    let all: Vec<String> = v.iter().map(|b| format!("{b:02x}")).collect();
    all.join(":")
}

impl fmt::Display for Segment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&colons(&self.0))
    }
}

/// The Route Distinguisher and the route of a key.
#[must_use]
pub fn route(key: &[u8]) -> Option<(RouteDistinguisher, Route)> {
    let mut r = Reader::new(key);
    let kind = r.u8().ok()?;
    let rd = RouteDistinguisher(r.array().ok()?);
    let address = |r: &mut Reader<'_>| -> Option<IpAddr> {
        match r.u8().ok()? {
            32 => Some(Ipv4Addr::from(r.array::<4>().ok()?).into()),
            128 => Some(Ipv6Addr::from(r.array::<16>().ok()?).into()),
            _ => None,
        }
    };
    let route = match kind {
        ETHERNET_AD => Route::EthernetAd {
            segment: Segment(r.array().ok()?),
            tag: r.u32().ok()?,
        },
        MAC_IP => {
            let tag = r.u32().ok()?;
            let _bits = r.u8().ok()?;
            Route::Mac {
                tag,
                mac: r.array().ok()?,
                ip: address(&mut r),
            }
        }
        MULTICAST => Route::Multicast {
            tag: r.u32().ok()?,
            router: address(&mut r)?,
        },
        SEGMENT => Route::Segment {
            segment: Segment(r.array().ok()?),
            router: address(&mut r)?,
        },
        PREFIX => {
            let tag = r.u32().ok()?;
            let len = r.u8().ok()?;
            let addr: IpAddr = if r.remaining() == 4 {
                Ipv4Addr::from(r.array::<4>().ok()?).into()
            } else {
                Ipv6Addr::from(r.array::<16>().ok()?).into()
            };
            Route::Prefix {
                tag,
                prefix: Prefix::new(addr, len)?,
            }
        }
        _ => return None,
    };
    Some((rd, route))
}

/// The key of `route` with this Route Distinguisher: what [`route`] made it from.
#[must_use]
pub fn key(rd: RouteDistinguisher, route: &Route) -> Box<[u8]> {
    fn put(out: &mut Vec<u8>, address: Option<IpAddr>) {
        match address {
            Some(IpAddr::V4(a)) => out.extend([&[32][..], &a.octets()].concat()),
            Some(IpAddr::V6(a)) => out.extend([&[128][..], &a.octets()].concat()),
            None => out.push(0),
        }
    }
    let kind = match route {
        Route::EthernetAd { .. } => ETHERNET_AD,
        Route::Mac { .. } => MAC_IP,
        Route::Multicast { .. } => MULTICAST,
        Route::Segment { .. } => SEGMENT,
        Route::Prefix { .. } => PREFIX,
    };
    let mut out = vec![kind];
    out.extend(rd.0);
    match route {
        Route::EthernetAd { segment, tag } => {
            out.extend(segment.0);
            out.extend(tag.to_be_bytes());
        }
        Route::Mac { tag, mac, ip } => {
            out.extend(tag.to_be_bytes());
            out.push(48);
            out.extend(mac);
            put(&mut out, *ip);
        }
        Route::Multicast { tag, router } => {
            out.extend(tag.to_be_bytes());
            put(&mut out, Some(*router));
        }
        Route::Segment { segment, router } => {
            out.extend(segment.0);
            put(&mut out, Some(*router));
        }
        Route::Prefix { tag, prefix } => {
            out.extend(tag.to_be_bytes());
            out.push(prefix.prefix_len());
            match prefix.addr() {
                IpAddr::V4(a) => out.extend(a.octets()),
                IpAddr::V6(a) => out.extend(a.octets()),
            }
        }
    }
    out.into()
}

/// What else a route says, which is no part of its destination.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Details {
    /// The segment of a MAC address or prefix, if it is not zero.
    pub segment: Option<Segment>,
    /// The gateway of a prefix, if there is one.
    pub gateway: Option<IpAddr>,
    /// The label, or VNI in three whole octets (RFC 8365 §5.1.3), and the
    /// second one of a MAC address.
    pub labels: Vec<[u8; 3]>,
}

/// The details in the rest of an NLRI.
#[must_use]
pub fn details(key: &[u8], rest: &[u8]) -> Details {
    let kind = key.first().copied().unwrap_or_default();
    let (segment, more) = match (kind, rest.split_first_chunk::<10>()) {
        (MAC_IP | PREFIX, Some((segment, more))) => (Some(Segment(*segment)), more),
        _ => (None, rest),
    };
    let (gateway, labels) = match (kind, more.len()) {
        (PREFIX, 7) => more.split_at(4),
        (PREFIX, 19) => more.split_at(16),
        _ => (&[][..], more),
    };
    let gateway: Option<IpAddr> = match gateway.len() {
        4 => <[u8; 4]>::try_from(gateway)
            .ok()
            .map(|a| Ipv4Addr::from(a).into()),
        16 => <[u8; 16]>::try_from(gateway)
            .ok()
            .map(|a| Ipv6Addr::from(a).into()),
        _ => None,
    };
    Details {
        segment: segment.filter(|s| s.0 != [0; 10]),
        gateway: gateway.filter(|a| !a.is_unspecified()),
        labels: labels.as_chunks::<3>().0.to_vec(),
    }
}

/// The rest of the route `key` with the label or VNI `label` in place of any that `rest` has, and
/// with no segment if there is no rest yet. A route with none is as it was, and so is a prefix (type
/// 5): what its label is for depends on more of it (RFC 9136 §3.2).
#[must_use]
pub fn with_label(key: &[u8], rest: &[u8], label: u32) -> Box<[u8]> {
    let label = &label.to_be_bytes()[1..];
    match key.first() {
        Some(&ETHERNET_AD) => label.into(),
        Some(&MAC_IP) => {
            let segment = rest.first_chunk::<10>().unwrap_or(&[0; 10]);
            [&segment[..], label].concat().into()
        }
        _ => rest.into(),
    }
}

/// The details of a route in words: `segment ... gateway ... label 100`. A VNI
/// is one of these labels times sixteen, and more than fits a label: whether it
/// is one is for the encapsulation of the route to say (RFC 8365 §5.1.3), so
/// both are given.
pub(crate) fn describe(key: &[u8], rest: &[u8]) -> String {
    let d = details(key, rest);
    let mut all = Vec::new();
    all.extend(d.segment.map(|s| format!("segment {s}")));
    all.extend(d.gateway.map(|a| format!("gateway {a}")));
    for l in d.labels {
        let (label, vni) = (label_or_vni(l, false), label_or_vni(l, true));
        all.push(format!("label {label} vni {vni}"));
    }
    all.join(" ")
}

/// Whether a prefix (type 5) cannot be used, `router` being the MAC address of
/// the EVPN Router's MAC extended community that it came with: that is no address
/// of one host, or there is no label and nothing to be used in place of one (RFC
/// 9136 §3.1), or both of two things that exclude each other (§3.2).
#[must_use]
pub fn is_unusable_prefix(nlri: &Nlri, router: Option<[u8; 6]>) -> bool {
    if nlri.key.first() != Some(&PREFIX) {
        return false;
    }
    let d = details(&nlri.key, &nlri.rest);
    // The group bit covers the broadcast address.
    let no_host = router.is_some_and(|mac| mac == [0; 6] || mac[0] & 1 == 1);
    let label = d.labels.iter().any(|l| label_or_vni(*l, true) != 0);
    match (d.segment.is_some(), d.gateway.is_some()) {
        (true, true) => true,
        (false, false) => no_host || !label && router.is_none(),
        _ => no_host,
    }
}

/// A label field of EVPN: the number of its 20 bits, and of all 24 where that is
/// a VNI.
#[must_use]
pub fn label_or_vni(octets: [u8; 3], vni: bool) -> u32 {
    if vni {
        u32::from_be_bytes([0, octets[0], octets[1], octets[2]])
    } else {
        Label::from_octets(octets).to_u32()
    }
}

/// `65000:1 mac 02:00:00:00:00:01 ip 192.0.2.1 tag 0`, and so on.
pub(crate) fn show(key: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let Some((rd, route)) = route(key) else {
        return f.write_str("?");
    };
    write!(f, "{rd} ")?;
    let tag = |f: &mut fmt::Formatter<'_>, tag: u32| {
        if tag == 0 {
            Ok(())
        } else {
            write!(f, " tag {tag}")
        }
    };
    match route {
        Route::EthernetAd { segment, tag: t } => {
            write!(f, "segment-ad {segment}")?;
            tag(f, t)
        }
        Route::Mac { tag: t, mac, ip } => {
            write!(f, "mac {}", colons(&mac))?;
            if let Some(ip) = ip {
                write!(f, " ip {ip}")?;
            }
            tag(f, t)
        }
        Route::Multicast { tag: t, router } => {
            write!(f, "multicast {router}")?;
            tag(f, t)
        }
        Route::Segment { segment, router } => write!(f, "segment {segment} router {router}"),
        Route::Prefix { tag: t, prefix } => {
            write!(f, "prefix {prefix}")?;
            tag(f, t)
        }
    }
}

#[cfg(test)]
mod tests;
