//! `RTM_NEWROUTE` / `RTM_DELROUTE` / `RTM_GETROUTE` messages
//! (`<linux/rtnetlink.h>`, `rtnetlink(7)`), pure.
//!
//! Implements: route installation with our protocol number in one table
//! (README, "FIB dry-run"); RFC 8950 §3 next hops (an IPv6 gateway for an
//! IPv4 route goes in `RTA_VIA` as a `struct rtvia`, since `RTA_GATEWAY`
//! holds an address of the route's own family).

use std::net::IpAddr;

use bgpfc_wire::encap::{Encap, Stack};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

use crate::hops::{Hop, Hops, Weighted};
use crate::netlink::{self, Attr, NetlinkError};

/// `RTM_NEWROUTE`.
pub const RTM_NEWROUTE: u16 = 24;
/// `RTM_DELROUTE`.
pub const RTM_DELROUTE: u16 = 25;
/// `RTM_GETROUTE`.
pub const RTM_GETROUTE: u16 = 26;

/// `RTPROT_BGP`, the default protocol number our routes carry.
pub const RTPROT_BGP: u8 = 186;
/// `RT_TABLE_MAIN`.
pub const RT_TABLE_MAIN: u32 = 254;
/// `RT_TABLE_UNSPEC`: what `rtm_table` holds when `RTA_TABLE` carries a
/// table id above 255.
const RT_TABLE_UNSPEC: u8 = 0;
/// `RTN_UNICAST`.
pub(crate) const RTN_UNICAST: u8 = 1;
/// `RTN_BLACKHOLE`: the kernel drops what the route matches.
pub(crate) const RTN_BLACKHOLE: u8 = 6;
/// `RTN_UNREACHABLE` and `RTN_PROHIBIT`: it tells who sent it as well.
const RTN_UNREACHABLE: u8 = 7;
const RTN_PROHIBIT: u8 = 8;

/// The hops that each of them is.
const DROPS: [(u8, Hop); 3] = [
    (RTN_BLACKHOLE, Hop::DISCARD),
    (RTN_UNREACHABLE, Hop::UNREACHABLE),
    (RTN_PROHIBIT, Hop::PROHIBIT),
];
/// `RT_SCOPE_UNIVERSE`.
const RT_SCOPE_UNIVERSE: u8 = 0;
/// `RT_SCOPE_LINK`: of a route with no gateway.
const RT_SCOPE_LINK: u8 = 253;
/// `RT_SCOPE_NOWHERE`: what `ip route del` sends.
const RT_SCOPE_NOWHERE: u8 = 255;
/// `RTM_F_CLONED`: routes the kernel made itself; never ours.
pub(crate) const RTM_F_CLONED: u32 = 0x200;
/// `RTNH_F_ONLINK`: the gateway is taken to be on the link of the
/// interface, though no route covers it, as `ip route add ... onlink`
/// says; the kernel refuses a gateway no route covers otherwise. In
/// `rtm_flags` for a route with one next hop, in `rtnh_flags` for each of
/// several.
pub const RTNH_F_ONLINK: u8 = 4;

// enum rtattr_type_t
pub(crate) const RTA_DST: u16 = 1;
pub(crate) const RTA_OIF: u16 = 4;
pub(crate) const RTA_GATEWAY: u16 = 5;
pub(crate) const RTA_PRIORITY: u16 = 6;
pub(crate) const RTA_PREFSRC: u16 = 7;
/// A run of `struct rtnexthop`.
pub(crate) const RTA_MULTIPATH: u16 = 9;
pub(crate) const RTA_TABLE: u16 = 15;
pub(crate) const RTA_VIA: u16 = 18;
pub(crate) const RTA_ENCAP_TYPE: u16 = 21;
pub(crate) const RTA_ENCAP: u16 = 22;

// <linux/lwtunnel.h>
const LWTUNNEL_ENCAP_MPLS: u16 = 1;
const LWTUNNEL_ENCAP_SEG6: u16 = 5;
pub(crate) const LWTUNNEL_ENCAP_SEG6_LOCAL: u16 = 7;

/// `MPLS_IPTUNNEL_DST`, `<linux/mpls_iptunnel.h>`: a run of label stack entries.
const MPLS_IPTUNNEL_DST: u16 = 1;

// <linux/seg6_iptunnel.h>
/// `struct seg6_iptunnel_encap`: `mode` int, then a `struct ipv6_sr_hdr`.
const SEG6_IPTUNNEL_SRH: u16 = 1;
/// A new IPv6 header around the packet (RFC 8986 §5.1).
const SEG6_IPTUN_MODE_ENCAP: u32 = 1;
/// `struct ipv6_sr_hdr` (`<linux/seg6.h>`, RFC 8754 §2) of one segment, which is the last:
/// Next Header, which the kernel sets; Hdr Ext Len, 2; Routing Type, 4; Segments Left, 0; Last
/// Entry, 0; Flags and Tag, 0. The segment follows.
const ONE_SEGMENT: [u8; 8] = [0, 2, 4, 0, 0, 0, 0, 0];

// <bits/socket.h>
pub(crate) const AF_INET: u8 = 2;
pub(crate) const AF_INET6: u8 = 10;

/// `offsetof(struct rtvia, rtvia_addr)`: `<linux/rtnetlink.h>` declares
/// `struct rtvia { __kernel_sa_family_t rtvia_family; __u8 rtvia_addr[]; }`,
/// and `__kernel_sa_family_t` is an `unsigned short` in host byte order
/// (`<linux/socket.h>`).
const RTVIA_ADDR_OFFSET: usize = 2;

/// `sizeof(struct rtnexthop)`: `rtnh_len` u16, `rtnh_flags` u8,
/// `rtnh_hops` u8, `rtnh_ifindex` int; its attributes follow.
const RTNEXTHOP_LEN: usize = 8;

/// `sizeof(struct rtmsg)`.
pub(crate) const RTMSG_LEN: usize = 12;

/// The metric every route we install gets (`RTA_PRIORITY`), the one FRR's
/// zebra gives every route it installs. The kernel keeps routes to one
/// destination with different metrics apart and forwards through the
/// lowest; one with the same metric would be replaced by ours, so ours
/// goes in only where none has it ([`RouteMsg::encode_add_with`]).
pub const METRIC: u32 = 20;

/// A route as this daemon installs or reads it: a unicast one, or one that
/// drops what it matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteMsg {
    /// The destination.
    pub dst: Prefix,
    /// The routing table.
    pub table: u32,
    /// `rtm_protocol`.
    pub protocol: u8,
    /// The gateway, if any (a connected route has none, nor one with
    /// several next hops).
    pub gateway: Option<IpAddr>,
    /// `RTA_OIF`, if present.
    pub oif: Option<u32>,
    /// `RTA_ENCAP`: what packets are put into, of a route with one next hop.
    pub encap: Encap,
    /// `RTA_PRIORITY`, if present.
    pub priority: Option<u32>,
    /// `rtm_type`.
    pub kind: u8,
    /// `rtm_flags`.
    pub flags: u32,
    /// The gateways of a route with several next hops
    /// (`RTA_MULTIPATH`), which then has none of its own.
    pub multipath: Option<Hops>,
    /// `RTA_PREFSRC`: the address that packets of our own go out with.
    pub source: Option<IpAddr>,
}

impl RouteMsg {
    /// A unicast route to `dst` through `hops`, with our metric: of one
    /// hop its gateway, its interface as `RTA_OIF` when it has one, and
    /// `RTNH_F_ONLINK` when the gateway is on its link though no route
    /// covers it; several as `RTA_MULTIPATH`. Through [`Hop::DISCARD`] it is
    /// a blackhole route, which goes nowhere and names nothing.
    #[must_use]
    pub fn through(dst: Prefix, hops: &Hops, table: u32, protocol: u8) -> RouteMsg {
        let one = match hops {
            Hops::One(hop) => Some(*hop),
            Hops::Several(_) => None,
        };
        let drops = DROPS
            .iter()
            .find(|(_, hop)| one.is_some_and(|h| h.gateway == hop.gateway));
        let one = one.filter(|_| drops.is_none());
        RouteMsg {
            dst,
            table,
            protocol,
            gateway: one.map(|h| h.gateway).filter(|g| *g != Hop::NO_GATEWAY),
            oif: one.and_then(|h| h.oif),
            encap: one.map(|h| h.encap).unwrap_or_default(),
            priority: Some(METRIC),
            kind: drops.map_or(RTN_UNICAST, |(kind, _)| *kind),
            flags: if one.is_some_and(|h| h.onlink) {
                u32::from(RTNH_F_ONLINK)
            } else {
                0
            },
            multipath: matches!(hops, Hops::Several(_)).then(|| hops.clone()),
            source: hops.iter().next().and_then(|h| h.hop.source),
        }
    }

    /// What the route goes through; `None` for one with no gateway, which
    /// is none of ours.
    #[must_use]
    pub fn hops(&self) -> Option<Hops> {
        if let Some((_, hop)) = DROPS.iter().find(|(kind, _)| *kind == self.kind) {
            // Of an IPv6 one the kernel names the interface `lo`.
            return Some(Hops::One(Hop {
                source: self.source,
                ..*hop
            }));
        }
        if let Some(hops) = &self.multipath {
            return Some(hops.clone().with_source(self.source));
        }
        Some(Hops::One(Hop {
            gateway: match self.gateway {
                Some(gateway) => gateway,
                None => self.oif.map(|_| Hop::NO_GATEWAY)?,
            },
            oif: self.oif,
            onlink: self.onlink(),
            encap: self.encap,
            source: self.source,
            metric: None,
        }))
    }

    /// The same, with the route's metric if it is another than `usual`.
    #[must_use]
    pub fn hops_but(&self, usual: u32) -> Option<Hops> {
        // An IPv6 route has this one instead of 0 (`IP6_RT_PRIO_USER`, `<linux/ipv6_route.h>`).
        let is_usual =
            |m: &u32| *m == usual || usual == 0 && self.dst.afi() == Afi::Ipv6 && *m == 1024;
        // Without the attribute it is 0.
        let metric = Some(self.priority.unwrap_or(0)).filter(|m| !is_usual(m));
        self.hops().map(|h| h.with_metric(metric))
    }

    /// Whether the route's gateway is on its interface's link though no
    /// route covers it (`RTNH_F_ONLINK` in `rtm_flags`).
    #[must_use]
    pub fn onlink(&self) -> bool {
        self.flags & u32::from(RTNH_F_ONLINK) != 0
    }

    fn family(&self) -> u8 {
        match self.dst.afi() {
            Afi::Ipv6 => AF_INET6,
            _ => AF_INET,
        }
    }

    fn table_byte(&self) -> u8 {
        u8::try_from(self.table).unwrap_or(RT_TABLE_UNSPEC)
    }

    fn scope(&self) -> u8 {
        let to_link =
            self.kind == RTN_UNICAST && self.gateway.is_none() && self.multipath.is_none();
        if to_link && self.dst.afi() == Afi::Ipv4 {
            RT_SCOPE_LINK
        } else {
            RT_SCOPE_UNIVERSE
        }
    }

    /// The `struct rtmsg` and attributes of a request.
    fn payload(&self, scope: u8, kind: u8) -> Vec<u8> {
        let mut p = vec![
            self.family(),
            self.dst.prefix_len(),
            0, // rtm_src_len
            0, // rtm_tos
            self.table_byte(),
            self.protocol,
            scope,
            kind,
        ];
        // rtm_flags: what `through` set, RTNH_F_ONLINK or nothing.
        p.extend_from_slice(&self.flags.to_ne_bytes());
        netlink::push_attr(&mut p, RTA_DST, &addr_bytes(self.dst.addr()));
        if let Some(gw) = self.gateway {
            push_gateway(&mut p, self.dst.afi(), gw);
        }
        push_encap(&mut p, self.encap);
        if let Some(hops) = &self.multipath {
            let mut run = Vec::new();
            for h in hops.iter() {
                push_nexthop(&mut run, self.dst.afi(), h);
            }
            netlink::push_attr(&mut p, RTA_MULTIPATH, &run);
        }
        if let Some(oif) = self.oif {
            netlink::push_attr(&mut p, RTA_OIF, &oif.to_ne_bytes());
        }
        if let Some(prio) = self.priority {
            netlink::push_attr(&mut p, RTA_PRIORITY, &prio.to_ne_bytes());
        }
        if let Some(source) = self.source {
            netlink::push_attr(&mut p, RTA_PREFSRC, &addr_bytes(source));
        }
        if self.table > 255 {
            netlink::push_attr(&mut p, RTA_TABLE, &self.table.to_ne_bytes());
        }
        p
    }

    /// `RTM_NEWROUTE` with `NLM_F_CREATE | NLM_F_REPLACE`: add, or replace
    /// the first route with this destination and metric, whoever's it is.
    /// For a route of ours whose hop changes, which must not leave the
    /// destination without a route in between.
    #[must_use]
    pub fn encode_set(&self, seq: u32) -> Vec<u8> {
        self.encode_set_with(seq, true)
    }

    /// `RTM_NEWROUTE` with `NLM_F_CREATE | NLM_F_EXCL`: add where no route
    /// has this destination and metric, and only there. The kernel answers
    /// `EEXIST` where one has: another program's route, which is not ours
    /// to replace (AGENTS.md §3, "Never touch routes with another protocol
    /// number"). With an acknowledgement only if `ack`.
    #[must_use]
    pub fn encode_add_with(&self, seq: u32, ack: bool) -> Vec<u8> {
        netlink::encode(
            RTM_NEWROUTE,
            netlink::NLM_F_REQUEST
                | if ack { netlink::NLM_F_ACK } else { 0 }
                | netlink::NLM_F_CREATE
                | netlink::NLM_F_EXCL,
            seq,
            &self.payload(self.scope(), self.kind),
        )
    }

    /// As [`RouteMsg::encode_set`], asking for an acknowledgement only if
    /// `ack`: the kernel reports a failure either way (`netlink(7)`,
    /// `NLM_F_ACK`), so in a batch only the last request needs one.
    #[must_use]
    pub fn encode_set_with(&self, seq: u32, ack: bool) -> Vec<u8> {
        netlink::encode(
            RTM_NEWROUTE,
            netlink::NLM_F_REQUEST
                | if ack { netlink::NLM_F_ACK } else { 0 }
                | netlink::NLM_F_CREATE
                | netlink::NLM_F_REPLACE,
            seq,
            &self.payload(self.scope(), self.kind),
        )
    }

    /// `RTM_DELROUTE`.
    #[must_use]
    pub fn encode_delete(&self, seq: u32) -> Vec<u8> {
        self.encode_delete_with(seq, true)
    }

    /// As [`RouteMsg::encode_delete`], with an acknowledgement only if
    /// `ack` (see [`RouteMsg::encode_set_with`]).
    #[must_use]
    pub fn encode_delete_with(&self, seq: u32, ack: bool) -> Vec<u8> {
        netlink::encode(
            RTM_DELROUTE,
            netlink::NLM_F_REQUEST | if ack { netlink::NLM_F_ACK } else { 0 },
            seq,
            &self.payload(RT_SCOPE_NOWHERE, 0),
        )
    }

    /// `RTM_GETROUTE` with `NLM_F_DUMP` for one family.
    #[must_use]
    pub fn encode_dump(afi: Afi, seq: u32) -> Vec<u8> {
        let mut p = vec![0u8; RTMSG_LEN];
        p[0] = match afi {
            Afi::Ipv6 => AF_INET6,
            _ => AF_INET,
        };
        netlink::encode(
            RTM_GETROUTE,
            netlink::NLM_F_REQUEST | netlink::NLM_F_DUMP,
            seq,
            &p,
        )
    }

    /// Decode an `RTM_NEWROUTE` payload from a dump. `None` for a route
    /// this daemon could never have installed (neither unicast nor a
    /// blackhole, cloned, or a
    /// family or address it cannot represent).
    ///
    /// # Errors
    /// [`NetlinkError`] on malformed bytes.
    pub fn decode(payload: &[u8]) -> Result<Option<RouteMsg>, NetlinkError> {
        if payload.len() < RTMSG_LEN {
            return Err(NetlinkError::ShortRoute);
        }
        let family = payload[0];
        let dst_len = payload[1];
        let table_byte = payload[4];
        let protocol = payload[5];
        let kind = payload[7];
        let flags = u32::from_ne_bytes([payload[8], payload[9], payload[10], payload[11]]);
        let attrs = netlink::parse_attrs(&payload[RTMSG_LEN..])?;
        let afi = match family {
            AF_INET => Afi::Ipv4,
            AF_INET6 => Afi::Ipv6,
            _ => return Ok(None),
        };
        let mut dst = None;
        let mut gateway = None;
        let mut oif = None;
        let mut priority = None;
        let mut source = None;
        let mut multipath = None;
        let mut encap = RawEncap::default();
        let mut table = u32::from(table_byte);
        for Attr { ty, value } in attrs {
            match ty {
                RTA_DST => dst = parse_addr(afi, value),
                RTA_GATEWAY => gateway = parse_gateway(afi, value),
                RTA_VIA => gateway = decode_via(value),
                RTA_ENCAP_TYPE => encap.kind = Some(value),
                RTA_ENCAP => encap.value = Some(value),
                RTA_OIF => oif = parse_u32(value),
                RTA_PRIORITY => priority = parse_u32(value),
                RTA_PREFSRC => source = parse_addr(afi, value),
                RTA_MULTIPATH => multipath = hops_of(&parse_multipath(afi, value)?),
                RTA_TABLE => {
                    if let Some(t) = parse_u32(value) {
                        table = t;
                    }
                }
                _ => {}
            }
        }
        let drops = DROPS.iter().any(|(k, _)| *k == kind);
        if !(kind == RTN_UNICAST || drops) || flags & RTM_F_CLONED != 0 {
            return Ok(None);
        }
        let dst = match dst {
            Some(a) => Prefix::new(a, dst_len),
            None => Prefix::default_route(afi),
        };
        let Some(dst) = dst else {
            return Ok(None);
        };
        Ok(Some(RouteMsg {
            dst,
            table,
            protocol,
            gateway,
            oif,
            encap: encap.read(),
            priority,
            kind,
            flags,
            multipath,
            source,
        }))
    }
}

/// The attribute that names `gw` as the gateway of a route of family
/// `afi`. RFC 8950 §3: an IPv6 next hop for IPv4 NLRI. `RTA_GATEWAY` only
/// holds an address of the route's family, so the kernel takes that one as
/// `RTA_VIA`, as `ip route add ... via inet6` sends it.
fn push_gateway(p: &mut Vec<u8>, afi: Afi, gw: IpAddr) {
    match (afi, gw) {
        (Afi::Ipv4, IpAddr::V6(_)) => netlink::push_attr(p, RTA_VIA, &encode_via(gw)),
        // The way of an IPv6 packet with a label to an IPv4 neighbor (RFC 4798 §2): `RTA_VIA`
        // is not for IPv6 routes, and `mpls_xmit` sees the address in the mapped one.
        (Afi::Ipv6, IpAddr::V4(a)) => {
            netlink::push_attr(p, RTA_GATEWAY, &a.to_ipv6_mapped().octets());
        }
        _ => netlink::push_attr(p, RTA_GATEWAY, &addr_bytes(gw)),
    }
}

/// The gateway of a route of family `afi`, as [`push_gateway`] writes it.
fn parse_gateway(afi: Afi, value: &[u8]) -> Option<IpAddr> {
    let gateway = parse_addr(afi, value)?;
    Some(gateway.to_canonical())
}

/// The attributes that have packets put into `encap`, if they are put into anything.
fn push_encap(p: &mut Vec<u8>, encap: Encap) {
    if encap.is_nothing() {
        return;
    }
    let mut within = Vec::new();
    let kind = match encap {
        Encap::None => return,
        Encap::Mpls(stack) => {
            netlink::push_attr(&mut within, MPLS_IPTUNNEL_DST, &stack.octets());
            LWTUNNEL_ENCAP_MPLS
        }
        Encap::Srv6(sid) => {
            let mode = SEG6_IPTUN_MODE_ENCAP.to_ne_bytes();
            let value = [&mode[..], &ONE_SEGMENT, &sid.octets()].concat();
            netlink::push_attr(&mut within, SEG6_IPTUNNEL_SRH, &value);
            LWTUNNEL_ENCAP_SEG6
        }
    };
    netlink::push_attr(p, RTA_ENCAP_TYPE, &kind.to_ne_bytes());
    netlink::push_attr(p, RTA_ENCAP, &within);
}

/// `RTA_ENCAP_TYPE` and `RTA_ENCAP` of a next hop.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RawEncap<'a> {
    pub(crate) kind: Option<&'a [u8]>,
    pub(crate) value: Option<&'a [u8]>,
}

impl RawEncap<'_> {
    /// What they say, as [`push_encap`] writes it; nothing for what we never write.
    pub(crate) fn read(self) -> Encap {
        let kind = self
            .kind
            .and_then(|k| Some(u16::from_ne_bytes(k.try_into().ok()?)));
        let attrs = netlink::parse_attrs(self.value.unwrap_or_default()).unwrap_or_default();
        let first = attrs.iter().find(|a| a.ty == 1).map(|a| a.value);
        match (kind, first) {
            (Some(LWTUNNEL_ENCAP_MPLS), Some(v)) => Stack::read(v).map_or(Encap::None, Encap::Mpls),
            (Some(LWTUNNEL_ENCAP_SEG6), Some(v)) => {
                let sid = (v.get(4..)).and_then(|srh| srh.strip_prefix(&ONE_SEGMENT));
                let sid = sid.and_then(|s| <[u8; 16]>::try_from(s).ok());
                sid.map_or(Encap::None, |s| Encap::Srv6(s.into()))
            }
            _ => Encap::None,
        }
    }
}

/// One `struct rtnexthop` of a route of family `afi`, with its gateway.
fn push_nexthop(run: &mut Vec<u8>, afi: Afi, h: Weighted) {
    let mut attrs = Vec::new();
    push_gateway(&mut attrs, afi, h.hop.gateway);
    push_encap(&mut attrs, h.hop.encap);
    // invariant: a gateway takes 24 octets at most, and what a packet is put into 44.
    let len = u16::try_from(RTNEXTHOP_LEN + attrs.len()).unwrap();
    run.extend_from_slice(&len.to_ne_bytes());
    run.push(if h.hop.onlink { RTNH_F_ONLINK } else { 0 });
    // invariant: `Hops` holds weights from 1 to 256.
    run.push(u8::try_from(h.weight - 1).unwrap());
    // rtnh_ifindex: an int; 0 leaves the interface to the kernel.
    run.extend_from_slice(&h.hop.oif.unwrap_or(0).to_ne_bytes());
    run.extend_from_slice(&attrs);
}

/// One `struct rtnexthop` as the kernel reports it.
pub(crate) struct RawNextHop {
    /// `RTA_GATEWAY` or `RTA_VIA`.
    pub(crate) gateway: Option<IpAddr>,
    /// `rtnh_ifindex`; `None` for one that is no interface's.
    pub(crate) oif: Option<u32>,
    /// `rtnh_flags`.
    pub(crate) flags: u8,
    /// `rtnh_hops`: the weight less one.
    pub(crate) hops: u8,
    /// `RTA_ENCAP`.
    pub(crate) encap: Encap,
}

/// Every next hop of an `RTA_MULTIPATH` value, a run of `struct
/// rtnexthop` each followed by its attributes, in order.
pub(crate) fn parse_multipath(
    afi: Afi,
    mut nexthops: &[u8],
) -> Result<Vec<RawNextHop>, NetlinkError> {
    let mut out = Vec::new();
    let mut at = 0;
    while !nexthops.is_empty() {
        let Some((head, _)) = nexthops.split_first_chunk::<RTNEXTHOP_LEN>() else {
            return Err(NetlinkError::BadAttribute { at });
        };
        let [l0, l1, flags, hops, i0, i1, i2, i3] = *head;
        let len = usize::from(u16::from_ne_bytes([l0, l1]));
        let Some(attrs) = nexthops.get(RTNEXTHOP_LEN..len) else {
            return Err(NetlinkError::BadAttribute { at });
        };
        let mut gateway = None;
        let mut encap = RawEncap::default();
        for Attr { ty, value } in netlink::parse_attrs(attrs)? {
            match ty {
                RTA_GATEWAY => gateway = parse_gateway(afi, value),
                RTA_VIA => gateway = decode_via(value),
                RTA_ENCAP_TYPE => encap.kind = Some(value),
                RTA_ENCAP => encap.value = Some(value),
                _ => {}
            }
        }
        out.push(RawNextHop {
            gateway,
            oif: u32::try_from(i32::from_ne_bytes([i0, i1, i2, i3])).ok(),
            flags,
            hops,
            encap: encap.read(),
        });
        let next = netlink::align(len);
        nexthops = nexthops.get(next..).unwrap_or_default();
        at += next;
    }
    Ok(out)
}

/// The hops of a route with several; `None` if one has no gateway, which
/// is no route of ours.
fn hops_of(nexthops: &[RawNextHop]) -> Option<Hops> {
    let hops: Option<Vec<Weighted>> = nexthops
        .iter()
        .map(|n| {
            Some(Weighted {
                hop: Hop {
                    gateway: n.gateway?,
                    // 0 is no interface.
                    oif: n.oif.filter(|&i| i != 0),
                    onlink: n.flags & RTNH_F_ONLINK != 0,
                    encap: n.encap,
                    source: None,
                    metric: None,
                },
                weight: u16::from(n.hops) + 1,
            })
        })
        .collect();
    Hops::new(hops?)
}

/// The value of an `RTA_VIA` attribute: a `struct rtvia` holding `gw`
/// (`<linux/rtnetlink.h>`).
pub(crate) fn encode_via(gw: IpAddr) -> Vec<u8> {
    let family = match gw {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    let mut via = u16::from(family).to_ne_bytes().to_vec();
    via.extend_from_slice(&addr_bytes(gw));
    via
}

/// The gateway in an `RTA_VIA` value (`struct rtvia`, `<linux/rtnetlink.h>`),
/// or `None` for a family other than IPv4 and IPv6 (the kernel also uses
/// it for MPLS) or an address of the wrong length.
pub(crate) fn decode_via(value: &[u8]) -> Option<IpAddr> {
    let family = <[u8; RTVIA_ADDR_OFFSET]>::try_from(value.get(..RTVIA_ADDR_OFFSET)?).ok()?;
    let family = u16::from_ne_bytes(family);
    let addr = value.get(RTVIA_ADDR_OFFSET..)?;
    if family == u16::from(AF_INET6) {
        parse_addr(Afi::Ipv6, addr)
    } else if family == u16::from(AF_INET) {
        parse_addr(Afi::Ipv4, addr)
    } else {
        None
    }
}

fn addr_bytes(a: IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    }
}

pub(crate) fn parse_addr(afi: Afi, value: &[u8]) -> Option<IpAddr> {
    match afi {
        Afi::Ipv4 => <[u8; 4]>::try_from(value).ok().map(IpAddr::from),
        Afi::Ipv6 => <[u8; 16]>::try_from(value).ok().map(IpAddr::from),
        Afi::Unknown(_) => None,
    }
}

pub(crate) fn parse_u32(value: &[u8]) -> Option<u32> {
    <[u8; 4]>::try_from(value).ok().map(u32::from_ne_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// A hop through `gateway`, with no interface.
    /// `ip -6 route add 2001:db8:c::/64 encap mpls 17/2000 via ::ffff:10.0.0.2 dev eth3`: the
    /// kernel sends it to an IPv4 neighbor (RFC 4798 §2).
    #[test]
    fn an_ipv6_route_with_labels_has_an_ipv4_gateway() {
        let label = |n| bgpfc_wire::vpn::Label::new(n).unwrap();
        let hop = Hop {
            oif: Some(3),
            encap: Encap::Mpls(Stack::new(&[label(17), label(2000)]).unwrap()),
            ..hop("10.0.0.2")
        };
        let dst = "2001:db8:c::/64".parse().unwrap();
        let route = RouteMsg::through(dst, &hop.into(), RT_TABLE_MAIN, RTPROT_BGP);
        let m = route.encode_set(1);
        let mapped = [&[20, 0, 5, 0][..], &[0; 10], &[0xff, 0xff, 10, 0, 0, 2]].concat();
        let labels = [
            &[6, 0, 21, 0, 1, 0, 0, 0][..],
            &[16, 0, 22, 0, 12, 0, 1, 0],
            &[0, 1, 0x10, 0, 0, 0x7d, 1, 0],
        ]
        .concat();
        let holds = |what: &[u8]| m.windows(what.len()).any(|w| w == what);
        assert!(holds(&mapped) && holds(&labels), "{m:02x?}");
        assert_eq!(RouteMsg::decode(&m[16..]).unwrap(), Some(route));
    }

    fn hop(gateway: &str) -> Hop {
        Hop {
            gateway: ip(gateway),
            oif: None,
            onlink: false,
            encap: Encap::None,
            source: None,
            metric: None,
        }
    }

    /// [`hop`] as what a route goes through.
    fn h(gateway: &str) -> Hops {
        hop(gateway).into()
    }

    /// Replace the sequence number and flags of a framed message so a
    /// capture from `ip route` (which uses `NLM_F_EXCL|NLM_F_CREATE` and
    /// its own sequence) compares equal.
    fn normalise(mut m: Vec<u8>) -> Vec<u8> {
        m[6..8].copy_from_slice(&0u16.to_ne_bytes());
        m[8..12].copy_from_slice(&0u32.to_ne_bytes());
        m
    }

    /// Captured with `strace -e trace=sendmsg ip route add 192.0.2.0/24
    /// via 127.0.0.1 proto 186 metric 20` (payload after the header).
    const ADD4_PAYLOAD: [u8; 36] = [
        0x02, 0x18, 0x00, 0x00, 0xfe, 0xba, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01,
        0x00, 0xc0, 0x00, 0x02, 0x00, 0x08, 0x00, 0x05, 0x00, 0x7f, 0x00, 0x00, 0x01, 0x08, 0x00,
        0x06, 0x00, 0x14, 0x00, 0x00, 0x00,
    ];
    /// `ip route del 192.0.2.0/24 via 127.0.0.1 proto 186 metric 20`.
    const DEL4_PAYLOAD: [u8; 36] = [
        0x02, 0x18, 0x00, 0x00, 0xfe, 0xba, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01,
        0x00, 0xc0, 0x00, 0x02, 0x00, 0x08, 0x00, 0x05, 0x00, 0x7f, 0x00, 0x00, 0x01, 0x08, 0x00,
        0x06, 0x00, 0x14, 0x00, 0x00, 0x00,
    ];
    /// `ip -6 route add 2001:db8:1::/48 via ::1 proto 186 metric 20`.
    const ADD6_PAYLOAD: [u8; 60] = [
        0x0a, 0x30, 0x00, 0x00, 0xfe, 0xba, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x01,
        0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x14, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x06, 0x00, 0x14, 0x00, 0x00, 0x00,
    ];
    /// `ip route add 203.0.113.0/24 via 127.0.0.1 proto 186 table 300`:
    /// `rtm_table` 0 and `RTA_TABLE` 300 (and no metric).
    const TABLE300_PAYLOAD: [u8; 36] = [
        0x02, 0x18, 0x00, 0x00, 0x00, 0xba, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01,
        0x00, 0xcb, 0x00, 0x71, 0x00, 0x08, 0x00, 0x05, 0x00, 0x7f, 0x00, 0x00, 0x01, 0x08, 0x00,
        0x0f, 0x00, 0x2c, 0x01, 0x00, 0x00,
    ];

    fn framed(ty: u16, payload: &[u8]) -> Vec<u8> {
        normalise(netlink::encode(ty, 0, 0, payload))
    }

    #[test]
    fn requests_match_iproute2_captures() {
        let r = RouteMsg::through(
            p("192.0.2.0/24"),
            &h("127.0.0.1"),
            RT_TABLE_MAIN,
            RTPROT_BGP,
        );
        assert_eq!(
            normalise(r.encode_set(5)),
            framed(RTM_NEWROUTE, &ADD4_PAYLOAD)
        );
        assert_eq!(
            normalise(r.encode_delete(5)),
            framed(RTM_DELROUTE, &DEL4_PAYLOAD)
        );
        let r6 = RouteMsg::through(p("2001:db8:1::/48"), &h("::1"), RT_TABLE_MAIN, RTPROT_BGP);
        assert_eq!(
            normalise(r6.encode_set(1)),
            framed(RTM_NEWROUTE, &ADD6_PAYLOAD)
        );
        let mut t = RouteMsg::through(p("203.0.113.0/24"), &h("127.0.0.1"), 300, RTPROT_BGP);
        t.priority = None;
        assert_eq!(
            normalise(t.encode_set(1)),
            framed(RTM_NEWROUTE, &TABLE300_PAYLOAD)
        );
        // `ip route add` asks for NLM_F_EXCL, as a route of ours sent the
        // first time does.
        let add = r.encode_add_with(5, true);
        assert_eq!(
            u16::from_ne_bytes([add[6], add[7]]),
            netlink::NLM_F_REQUEST
                | netlink::NLM_F_ACK
                | netlink::NLM_F_CREATE
                | netlink::NLM_F_EXCL
        );
        assert_eq!(normalise(add), framed(RTM_NEWROUTE, &ADD4_PAYLOAD));
        let quiet = r.encode_add_with(5, false);
        assert_eq!(
            u16::from_ne_bytes([quiet[6], quiet[7]]),
            netlink::NLM_F_REQUEST | netlink::NLM_F_CREATE | netlink::NLM_F_EXCL
        );
        // Flags we send for a route of ours whose hop changes.
        let m = r.encode_set(9);
        assert_eq!(
            u16::from_ne_bytes([m[6], m[7]]),
            netlink::NLM_F_REQUEST
                | netlink::NLM_F_ACK
                | netlink::NLM_F_CREATE
                | netlink::NLM_F_REPLACE
        );
        assert_eq!(u32::from_ne_bytes([m[8], m[9], m[10], m[11]]), 9);
        let d = RouteMsg::encode_dump(Afi::Ipv6, 3);
        assert_eq!(d.len(), 28);
        assert_eq!(u16::from_ne_bytes([d[4], d[5]]), RTM_GETROUTE);
        assert_eq!(
            u16::from_ne_bytes([d[6], d[7]]),
            netlink::NLM_F_REQUEST | netlink::NLM_F_DUMP
        );
        assert_eq!(d[16], AF_INET6);
    }

    /// `strace -e trace=sendmsg ip route add 198.51.100.0/24 via inet6
    /// 2001:db8::1 proto 186 metric 20` (iproute2 6.1): `RTA_DST`, then
    /// `RTA_VIA` holding `struct rtvia` (`rtvia_family` `AF_INET6` in host
    /// order on x86-64, the 16 address octets, two octets of padding), then
    /// `RTA_PRIORITY`.
    const ADD_VIA6_PAYLOAD: [u8; 52] = [
        0x02, 0x18, 0x00, 0x00, 0xfe, 0xba, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01,
        0x00, 0xc6, 0x33, 0x64, 0x00, 0x16, 0x00, 0x12, 0x00, 0x0a, 0x00, 0x20, 0x01, 0x0d, 0xb8,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x08,
        0x00, 0x06, 0x00, 0x14, 0x00, 0x00, 0x00,
    ];
    /// `ip route del 198.51.100.0/24 via inet6 2001:db8::1 proto 186
    /// metric 20`.
    const DEL_VIA6_PAYLOAD: [u8; 52] = [
        0x02, 0x18, 0x00, 0x00, 0xfe, 0xba, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01,
        0x00, 0xc6, 0x33, 0x64, 0x00, 0x16, 0x00, 0x12, 0x00, 0x0a, 0x00, 0x20, 0x01, 0x0d, 0xb8,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x08,
        0x00, 0x06, 0x00, 0x14, 0x00, 0x00, 0x00,
    ];
    /// An `RTM_NEWROUTE` dump entry for that route, laid out as the
    /// kernel's `fib_dump_info` and `fib_nexthop_info`
    /// (`net/ipv4/fib_semantics.c`) emit it: `RTA_TABLE`, `RTA_DST`,
    /// `RTA_PRIORITY`, then the next hop as `RTA_VIA` and `RTA_OIF` 2. Not
    /// a capture: the build host boots with IPv6 disabled, so its kernel
    /// refuses the route.
    const DUMP_VIA6_PAYLOAD: [u8; 68] = [
        0x02, 0x18, 0x00, 0x00, 0xfe, 0xba, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, // rtmsg
        0x08, 0x00, 0x0f, 0x00, 0xfe, 0x00, 0x00, 0x00, // RTA_TABLE 254
        0x08, 0x00, 0x01, 0x00, 0xc6, 0x33, 0x64, 0x00, // RTA_DST
        0x08, 0x00, 0x06, 0x00, 0x14, 0x00, 0x00, 0x00, // RTA_PRIORITY 20
        0x16, 0x00, 0x12, 0x00, 0x0a, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // RTA_VIA
        0x08, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00, // RTA_OIF 2
    ];

    #[test]
    fn ipv4_route_with_ipv6_gateway_matches_iproute2() {
        // RFC 8950 §3 next hop in the FIB: RTA_VIA, never RTA_GATEWAY.
        let r = RouteMsg::through(
            p("198.51.100.0/24"),
            &h("2001:db8::1"),
            RT_TABLE_MAIN,
            RTPROT_BGP,
        );
        assert_eq!(
            normalise(r.encode_set(1)),
            framed(RTM_NEWROUTE, &ADD_VIA6_PAYLOAD)
        );
        assert_eq!(
            normalise(r.encode_delete(1)),
            framed(RTM_DELROUTE, &DEL_VIA6_PAYLOAD)
        );
        // What we send decodes back to the same route.
        let m = r.encode_set(1);
        assert_eq!(
            RouteMsg::decode(&m[netlink::HEADER_LEN..]).unwrap(),
            Some(r.clone())
        );
        // A kernel dump entry decodes to the route plus its interface.
        let back = RouteMsg::decode(&DUMP_VIA6_PAYLOAD).unwrap().unwrap();
        assert_eq!(back, RouteMsg { oif: Some(2), ..r });
    }

    #[test]
    fn rta_via_values() {
        // struct rtvia: family in host order, then the address.
        let v6 = encode_via(ip("2001:db8::1"));
        assert_eq!(v6.len(), 18);
        assert_eq!(&v6[..2], &u16::from(AF_INET6).to_ne_bytes());
        assert_eq!(decode_via(&v6), Some(ip("2001:db8::1")));
        let v4 = encode_via(ip("192.0.2.1"));
        assert_eq!(v4.len(), 6);
        assert_eq!(decode_via(&v4), Some(ip("192.0.2.1")));
        // Too short for the family, an address of the wrong length, and
        // another family (AF_MPLS, 28, which the kernel also puts in
        // RTA_VIA): no gateway, and no panic.
        assert_eq!(decode_via(&[]), None);
        assert_eq!(decode_via(&[0x0a]), None);
        assert_eq!(decode_via(&v6[..17]), None);
        assert_eq!(decode_via(&v4[..5]), None);
        let mut mpls = 28u16.to_ne_bytes().to_vec();
        mpls.extend_from_slice(&[0, 0, 0x10, 0]);
        assert_eq!(decode_via(&mpls), None);
        // In a dump entry the route is still read, without a gateway.
        // RTA_VIA starts at octet 36: length, type, then rtvia_family.
        let mut bad = DUMP_VIA6_PAYLOAD;
        assert_eq!(&bad[36..40], &[0x16, 0x00, 0x12, 0x00]);
        bad[40..42].copy_from_slice(&28u16.to_ne_bytes());
        let r = RouteMsg::decode(&bad).unwrap().unwrap();
        assert_eq!(r.gateway, None);
        assert_eq!(r.dst, p("198.51.100.0/24"));
    }

    #[test]
    fn decode_round_trips_and_filters() {
        for (prefix, gw, table) in [
            ("192.0.2.0/24", "10.0.0.1", RT_TABLE_MAIN),
            ("2001:db8:1::/48", "2001:db8::1", RT_TABLE_MAIN),
            ("0.0.0.0/0", "10.0.0.1", 300),
            ("::/0", "2001:db8::1", RT_TABLE_MAIN),
        ] {
            let r = RouteMsg::through(p(prefix), &h(gw), table, RTPROT_BGP);
            let m = r.encode_set(1);
            let back = RouteMsg::decode(&m[netlink::HEADER_LEN..])
                .unwrap()
                .unwrap();
            assert_eq!(back, r, "{prefix}");
        }
        // Not unicast, cloned, unknown family: None.
        let r = RouteMsg::through(p("192.0.2.0/24"), &h("10.0.0.1"), RT_TABLE_MAIN, RTPROT_BGP);
        let mut m = r.encode_set(1);
        m[netlink::HEADER_LEN + 7] = 9; // RTN_THROW
        assert_eq!(RouteMsg::decode(&m[netlink::HEADER_LEN..]).unwrap(), None);
        let mut m = r.encode_set(1);
        m[netlink::HEADER_LEN + 8..netlink::HEADER_LEN + 12]
            .copy_from_slice(&RTM_F_CLONED.to_ne_bytes());
        assert_eq!(RouteMsg::decode(&m[netlink::HEADER_LEN..]).unwrap(), None);
        let mut m = r.encode_set(1);
        m[netlink::HEADER_LEN] = 7; // AF_BRIDGE
        assert_eq!(RouteMsg::decode(&m[netlink::HEADER_LEN..]).unwrap(), None);
        assert_eq!(RouteMsg::decode(&[0; 5]), Err(NetlinkError::ShortRoute));
        // A dst of the wrong length is not a prefix.
        let mut m = r.encode_set(1);
        m[netlink::HEADER_LEN + 1] = 40;
        assert_eq!(RouteMsg::decode(&m[netlink::HEADER_LEN..]).unwrap(), None);
    }

    /// `strace -e trace=sendmsg ip route add blackhole 203.0.113.0/24 proto
    /// 186 metric 20`, from `struct rtmsg` on: `rtm_type` 6 and no gateway.
    #[test]
    fn a_blackhole_route_is_what_iproute2_sends() {
        let ip_route = [
            0x02, 0x18, 0x00, 0x00, 0xfe, 0xba, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, // rtmsg
            0x08, 0x00, 0x01, 0x00, 0xcb, 0x00, 0x71, 0x00, // RTA_DST
            0x08, 0x00, 0x06, 0x00, 0x14, 0x00, 0x00, 0x00, // RTA_PRIORITY 20
        ];
        let discard = Hops::One(Hop::DISCARD);
        let dst = p("203.0.113.0/24");
        let r = RouteMsg::through(dst, &discard, RT_TABLE_MAIN, RTPROT_BGP);
        for m in [r.encode_set(1), r.encode_add_with(1, true)] {
            assert_eq!(m[netlink::HEADER_LEN..], ip_route);
        }
        let back = RouteMsg::decode(&ip_route).unwrap().unwrap();
        assert_eq!((back.hops(), &back), (Some(discard.clone()), &r));
        // An IPv6 one comes back on `lo`, which says nothing of where it
        // goes.
        let dst = p("2001:db8::/32");
        let mut r = RouteMsg::through(dst, &discard, RT_TABLE_MAIN, RTPROT_BGP);
        r.oif = Some(1);
        let back = RouteMsg::decode(&r.encode_set(1)[netlink::HEADER_LEN..]);
        assert_eq!(back.unwrap().unwrap().hops(), Some(discard));
        assert_eq!(Hop::DISCARD.to_string(), "blackhole");
    }

    /// The kinds of routes that tell who sent a packet, and one to the link of an interface,
    /// which has no gateway: each comes back as it went.
    #[test]
    fn routes_without_a_gateway_come_back_as_they_went() {
        let to_link = Hop {
            gateway: Hop::NO_GATEWAY,
            oif: Some(3),
            ..Hop::DISCARD
        };
        // `struct rtmsg`: the scope at 6, the kind at 7. That of a route to a link is
        // `RT_SCOPE_LINK` with IPv4, as `ip route add ... dev` has it.
        for (dst, hop, scope, kind) in [
            ("203.0.113.0/24", Hop::UNREACHABLE, 0, 7),
            ("203.0.113.0/24", Hop::PROHIBIT, 0, 8),
            ("203.0.113.0/24", to_link, 253, 1),
            ("2001:db8::/32", to_link, 0, 1),
        ] {
            let r = RouteMsg::through(p(dst), &Hops::One(hop), RT_TABLE_MAIN, RTPROT_BGP);
            assert_eq!(r.gateway, None);
            let m = r.encode_set(1);
            let payload = &m[netlink::HEADER_LEN..];
            assert_eq!((payload[6], payload[7]), (scope, kind), "{dst} {hop}");
            let back = RouteMsg::decode(payload).unwrap().unwrap();
            assert_eq!((back.hops(), &back), (Some(Hops::One(hop)), &r));
        }
        assert_eq!(Hop::UNREACHABLE.to_string(), "unreachable");
        // The address that packets go out with stays, also of one that drops them.
        let from = Hops::One(Hop::DISCARD).with_source(Some(ip("192.0.2.1")));
        let r = RouteMsg::through(p("203.0.113.0/24"), &from, RT_TABLE_MAIN, RTPROT_BGP);
        assert_eq!((r.kind, r.hops()), (RTN_BLACKHOLE, Some(from)));
    }

    /// A hop with an interface: `RTA_OIF` after the gateway, as `ip route
    /// add ... via GATEWAY dev DEV` sends it, in a set and in a delete,
    /// and back.
    #[test]
    fn a_hop_with_an_interface_names_it() {
        let hop = Hop {
            gateway: ip("10.0.0.9"),
            oif: Some(3),
            onlink: false,
            encap: Encap::None,
            source: None,
            metric: None,
        };
        let r = RouteMsg::through(p("192.0.2.0/24"), &hop.into(), RT_TABLE_MAIN, RTPROT_BGP);
        assert_eq!(r.oif, Some(3));
        for m in [r.encode_set(1), r.encode_delete(1)] {
            let attrs = netlink::parse_attrs(&m[netlink::HEADER_LEN + RTMSG_LEN..]).unwrap();
            let types: Vec<u16> = attrs.iter().map(|a| a.ty).collect();
            assert_eq!(types, [RTA_DST, RTA_GATEWAY, RTA_OIF, RTA_PRIORITY]);
            assert_eq!(attrs[2].value, 3u32.to_ne_bytes());
        }
        let back = RouteMsg::decode(&r.encode_set(1)[netlink::HEADER_LEN..]).unwrap();
        assert_eq!(back, Some(r));
    }

    /// `strace -e trace=sendmsg ip route add 203.0.113.0/24 via
    /// 192.168.77.1 dev v0 proto 186 metric 20 onlink`, with `v0` at index
    /// 3 and no route covering the gateway: `rtm_flags` 4,
    /// `RTNH_F_ONLINK`, without which the kernel refuses such a gateway
    /// ("Nexthop has invalid gateway"). iproute2 puts `RTA_OIF` last.
    const ADD_ONLINK_PAYLOAD: [u8; 44] = [
        0x02, 0x18, 0x00, 0x00, 0xfe, 0xba, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, // rtmsg
        0x08, 0x00, 0x01, 0x00, 0xcb, 0x00, 0x71, 0x00, // RTA_DST
        0x08, 0x00, 0x05, 0x00, 0xc0, 0xa8, 0x4d, 0x01, // RTA_GATEWAY
        0x08, 0x00, 0x06, 0x00, 0x14, 0x00, 0x00, 0x00, // RTA_PRIORITY 20
        0x08, 0x00, 0x04, 0x00, 0x03, 0x00, 0x00, 0x00, // RTA_OIF 3
    ];

    /// The `struct rtmsg` of a payload and its attributes, in type order:
    /// the kernel reads them in any order.
    fn parts(payload: &[u8]) -> (Vec<u8>, Vec<(u16, Vec<u8>)>) {
        let mut attrs: Vec<(u16, Vec<u8>)> = netlink::parse_attrs(&payload[RTMSG_LEN..])
            .unwrap()
            .into_iter()
            .map(|a| (a.ty, a.value.to_vec()))
            .collect();
        attrs.sort();
        (payload[..RTMSG_LEN].to_vec(), attrs)
    }

    /// Captured with `strace -e trace=sendmsg` from `ip route add
    /// 203.0.113.0/24 proto 186 metric 20 nexthop via 10.1.0.2 dev a0
    /// weight 1 nexthop via 10.2.0.2 dev a1 weight 3`, `a0` and `a1`
    /// being interfaces 3 and 2.
    const ADD_MULTIPATH_PAYLOAD: [u8; 64] = [
        0x02, 0x18, 0x00, 0x00, 0xfe, 0xba, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, // struct rtmsg
        0x08, 0x00, 0x01, 0x00, 0xcb, 0x00, 0x71, 0x00, // RTA_DST
        0x08, 0x00, 0x06, 0x00, 0x14, 0x00, 0x00, 0x00, // RTA_PRIORITY
        0x24, 0x00, 0x09, 0x00, // RTA_MULTIPATH
        0x10, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, // struct rtnexthop: weight 1
        0x08, 0x00, 0x05, 0x00, 0x0a, 0x01, 0x00, 0x02, // RTA_GATEWAY
        0x10, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, // struct rtnexthop: weight 3
        0x08, 0x00, 0x05, 0x00, 0x0a, 0x02, 0x00, 0x02, // RTA_GATEWAY
    ];

    /// Several hops go in as `RTA_MULTIPATH`, as iproute2 sends them, with
    /// no gateway or interface of the route's own; an IPv6 gateway of an
    /// IPv4 route (RFC 8950 §3) as `RTA_VIA` in its next hop.
    #[test]
    fn several_hops_are_a_multipath_route() {
        let on = |gateway: &str, oif, weight| Weighted {
            hop: Hop {
                oif: Some(oif),
                ..hop(gateway)
            },
            weight,
        };
        let hops = Hops::new(vec![on("10.2.0.2", 2, 3), on("10.1.0.2", 3, 1)]).unwrap();
        let r = RouteMsg::through(p("203.0.113.0/24"), &hops, RT_TABLE_MAIN, RTPROT_BGP);
        let set = r.encode_set(1);
        assert_eq!(
            parts(&set[netlink::HEADER_LEN..]),
            parts(&ADD_MULTIPATH_PAYLOAD)
        );
        let back = RouteMsg::decode(&ADD_MULTIPATH_PAYLOAD).unwrap().unwrap();
        assert_eq!(back, r);
        assert_eq!(back.hops(), Some(hops));
        // Two families, and a gateway on the link though no route says so.
        let mut onlink = on("2001:db8::1", 4, 256);
        onlink.hop.onlink = true;
        let hops = Hops::new(vec![onlink, on("10.1.0.2", 3, 1)]).unwrap();
        let r = RouteMsg::through(p("203.0.113.0/24"), &hops, RT_TABLE_MAIN, RTPROT_BGP);
        let set = r.encode_set(1);
        let back = RouteMsg::decode(&set[netlink::HEADER_LEN..]).unwrap();
        assert_eq!(back.unwrap().hops(), Some(hops));
        // A next hop with no gateway: not a route of ours.
        let mut device = ADD_MULTIPATH_PAYLOAD.to_vec();
        device[42] = 0x1e; // RTA_GATEWAY to a type we do not know
        assert_eq!(RouteMsg::decode(&device).unwrap().unwrap().hops(), None);
        // One that runs past the attribute.
        let mut long = ADD_MULTIPATH_PAYLOAD.to_vec();
        long[48] = 0x20;
        assert!(RouteMsg::decode(&long).is_err());
    }

    /// A hop whose gateway the kernel route that resolves it has `onlink`
    /// goes in with `RTNH_F_ONLINK` too, as iproute2 sends it, in a set
    /// and in a delete, and back.
    #[test]
    fn an_onlink_hop_says_so() {
        let hop = Hop {
            gateway: ip("192.168.77.1"),
            oif: Some(3),
            onlink: true,
            encap: Encap::None,
            source: None,
            metric: None,
        };
        let r = RouteMsg::through(p("203.0.113.0/24"), &hop.into(), RT_TABLE_MAIN, RTPROT_BGP);
        assert!(r.onlink());
        let set = r.encode_set(1);
        assert_eq!(
            parts(&set[netlink::HEADER_LEN..]),
            parts(&ADD_ONLINK_PAYLOAD)
        );
        let delete = r.encode_delete(1);
        assert_eq!(delete[netlink::HEADER_LEN + 8], RTNH_F_ONLINK);
        let back = RouteMsg::decode(&set[netlink::HEADER_LEN..])
            .unwrap()
            .unwrap();
        assert_eq!(back, r);
        assert!(back.onlink());
        assert!(
            RouteMsg::decode(&ADD_ONLINK_PAYLOAD)
                .unwrap()
                .unwrap()
                .onlink()
        );
        // Without it, nothing in rtm_flags.
        let plain = RouteMsg::through(
            p("203.0.113.0/24"),
            &Hop {
                onlink: false,
                ..hop
            }
            .into(),
            RT_TABLE_MAIN,
            RTPROT_BGP,
        );
        assert!(!plain.onlink());
        assert_eq!(plain.encode_set(1)[netlink::HEADER_LEN + 8], 0);
    }
}
