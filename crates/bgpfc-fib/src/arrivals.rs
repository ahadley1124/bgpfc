//! What the kernel does with packets that come with a label of ours or to an `SRv6` SID of ours:
//! routes of the family `AF_MPLS` (`<linux/mpls.h>`), and IPv6 routes with an action of
//! `seg6local` (`<linux/seg6_local.h>`).
//!
//! Implements, by the kernel: RFC 3031 §3.10 (the Incoming Label Map), RFC 4364 §5 (a label
//! that names a VRF), RFC 8986 §4.6 and §4.8 (End.DT6, End.DT46).

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv6Addr;
#[cfg(not(miri))]
use std::ops::RangeInclusive;

use bgpfc_wire::encap::{Encap, Stack};
use bgpfc_wire::vpn::Label;

use crate::hops::Hop;
use crate::netlink;
use crate::route::{
    self, AF_INET6, LWTUNNEL_ENCAP_SEG6_LOCAL, RT_TABLE_MAIN, RTA_DST, RTA_ENCAP, RTA_ENCAP_TYPE,
    RTA_OIF, RTA_VIA, RTM_DELROUTE, RTM_NEWROUTE, RTMSG_LEN, RTN_UNICAST,
};
#[cfg(not(miri))]
use crate::{FibError, Mode};

/// `AF_MPLS`, `<bits/socket.h>`.
const AF_MPLS: u8 = 28;
/// `RTA_NEWDST`, `<linux/rtnetlink.h>`: the labels in place of the one that came.
const RTA_NEWDST: u16 = 19;
/// Bits of a label, the length of such a route's destination.
const LABEL_BITS: u8 = 20;

// <linux/seg6_local.h>
const SEG6_LOCAL_ACTION: u16 = 1;
const SEG6_LOCAL_TABLE: u16 = 3;
const SEG6_LOCAL_VRFTABLE: u16 = 9;
/// Take the outer header off, and look IPv6 packets up in the table.
const SEG6_LOCAL_ACTION_END_DT6: u32 = 7;
/// Take the outer header off, and look IPv4 and IPv6 packets up in the VRF's table.
const SEG6_LOCAL_ACTION_END_DT46: u32 = 16;

/// The interface `lo` of every network namespace.
const LOOPBACK: u32 = 1;

/// What packets come with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Arrival {
    /// This label, outermost.
    Label(Label),
    /// An IPv6 header to this SID.
    Sid(Ipv6Addr),
}

impl fmt::Display for Arrival {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Arrival::Label(label) => write!(f, "label {label}"),
            Arrival::Sid(sid) => write!(f, "sid {sid}"),
        }
    }
}

/// Where they go then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// Without it, to where the VRF's routes lead.
    Vrf {
        /// The VRF's interface.
        oif: u32,
        /// Its table.
        table: u32,
    },
    /// To this hop, with its labels in place of the one that came. Only for a label.
    Hop(Hop),
    /// Without it, to where the main table's routes lead. Only for a label.
    Here,
    /// Without the header to a SID, to where the routes of a table lead: IPv6 packets alone, as
    /// the kernel looks IPv4 ones up in none but a VRF's.
    Table {
        /// The interface that the kernel has the route for the SID on: any that is up, but not
        /// `lo`, on which there is none but to refuse packets.
        oif: u32,
        /// Its number.
        table: u32,
    },
}

impl fmt::Display for Way {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Way::Vrf { table, .. } | Way::Table { table, .. } => write!(f, "table {table}"),
            Way::Hop(hop) => hop.fmt(f),
            Way::Here => f.write_str("here"),
        }
    }
}

/// The request `ty` of the route for `arrival`, on `way` for a new one.
fn encode(
    ty: u16,
    flags: u16,
    seq: u32,
    protocol: u8,
    arrival: Arrival,
    way: Option<Way>,
) -> Vec<u8> {
    let mut p = vec![0; RTMSG_LEN];
    // invariant: the main table fits an octet.
    p[4] = u8::try_from(RT_TABLE_MAIN).unwrap_or(0);
    p[5] = protocol;
    p[7] = RTN_UNICAST;
    let oif = match arrival {
        Arrival::Label(label) => {
            (p[0], p[1]) = (AF_MPLS, LABEL_BITS);
            // invariant: one label.
            let dst = Stack::new(&[label]).unwrap_or_default();
            netlink::push_attr(&mut p, RTA_DST, &dst.octets());
            match way {
                Some(Way::Vrf { oif, .. } | Way::Table { oif, .. }) => Some(oif),
                Some(Way::Here) => Some(LOOPBACK),
                Some(Way::Hop(hop)) => {
                    if let Encap::Mpls(stack) = hop.encap
                        && !stack.is_empty()
                    {
                        netlink::push_attr(&mut p, RTA_NEWDST, &stack.octets());
                    }
                    netlink::push_attr(&mut p, RTA_VIA, &route::encode_via(hop.gateway));
                    hop.oif
                }
                None => None,
            }
        }
        Arrival::Sid(sid) => {
            (p[0], p[1]) = (AF_INET6, 128);
            netlink::push_attr(&mut p, RTA_DST, &sid.octets());
            let (oif, action, (of, table)) = match way {
                Some(Way::Vrf { oif, table }) => (
                    Some(oif),
                    SEG6_LOCAL_ACTION_END_DT46,
                    (SEG6_LOCAL_VRFTABLE, table),
                ),
                Some(Way::Table { oif, table }) => (
                    Some(oif),
                    SEG6_LOCAL_ACTION_END_DT6,
                    (SEG6_LOCAL_TABLE, table),
                ),
                _ => (None, 0, (0, 0)),
            };
            if oif.is_some() {
                let mut within = Vec::new();
                netlink::push_attr(&mut within, SEG6_LOCAL_ACTION, &action.to_ne_bytes());
                netlink::push_attr(&mut within, of, &table.to_ne_bytes());
                let kind = LWTUNNEL_ENCAP_SEG6_LOCAL.to_ne_bytes();
                netlink::push_attr(&mut p, RTA_ENCAP_TYPE, &kind);
                netlink::push_attr(&mut p, RTA_ENCAP, &within);
            }
            oif
        }
    };
    if let Some(oif) = oif {
        netlink::push_attr(&mut p, RTA_OIF, &oif.to_ne_bytes());
    }
    netlink::encode(
        ty,
        netlink::NLM_F_REQUEST | netlink::NLM_F_ACK | flags,
        seq,
        &p,
    )
}

/// The request that has packets that come with `arrival` go on `way` from now on. A label is
/// ours alone, and one from an earlier run is replaced; a SID may be an address that another
/// program has a route for, which stays.
fn add(seq: u32, protocol: u8, arrival: Arrival, way: Way) -> Vec<u8> {
    let how = match arrival {
        Arrival::Label(_) => netlink::NLM_F_REPLACE,
        Arrival::Sid(_) => netlink::NLM_F_EXCL,
    };
    let flags = netlink::NLM_F_CREATE | how;
    encode(RTM_NEWROUTE, flags, seq, protocol, arrival, Some(way))
}

fn delete(seq: u32, protocol: u8, arrival: Arrival) -> Vec<u8> {
    encode(RTM_DELROUTE, 0, seq, protocol, arrival, None)
}

/// What the kernel is to do with each, and has been told of.
#[derive(Debug, Default)]
pub struct Arrivals {
    all: BTreeMap<Arrival, Way>,
    #[cfg(not(miri))]
    seq: u32,
}

/// `ESRCH` and `ENOENT`, `<asm-generic/errno-base.h>`: there is no such route.
#[cfg(not(miri))]
const NONE: [i32; 2] = [3, 2];

impl Arrivals {
    /// What packets come with, and where they go.
    pub fn iter(&self) -> impl Iterator<Item = (Arrival, Way)> + '_ {
        self.all.iter().map(|(a, w)| (*a, *w))
    }

    /// Have packets that come with `arrival` go on `way` from now on, or nowhere with `None`,
    /// and tell the kernel in install mode.
    ///
    /// # Errors
    /// The kernel's, and the socket's. It is tried again when install mode is set again.
    #[cfg(not(miri))]
    pub fn set(
        &mut self,
        (mode, protocol): (Mode, u8),
        arrival: Arrival,
        way: Option<Way>,
    ) -> Result<(), FibError> {
        let had = match way {
            Some(way) => self.all.insert(arrival, way),
            None => self.all.remove(&arrival),
        };
        if mode == Mode::DryRun || had == way {
            return Ok(());
        }
        self.tell(protocol, arrival, way)
    }

    /// Tell the kernel of all of them, as install mode begins, or that there are none any more,
    /// as bgpfcd ends: what went wrong.
    #[cfg(not(miri))]
    pub fn all(&mut self, protocol: u8, on: bool) -> Vec<(Arrival, FibError)> {
        let all: Vec<_> = self.iter().collect();
        let one = |(arrival, way): (Arrival, Way)| {
            let result = self.tell(protocol, arrival, on.then_some(way));
            result.err().map(|e| (arrival, e))
        };
        all.into_iter().filter_map(one).collect()
    }

    /// Remove the routes that carry `protocol` for labels of `range` that are none of these.
    ///
    /// # Errors
    /// The kernel's and the socket's.
    #[cfg(not(miri))]
    pub fn forget(&mut self, protocol: u8, range: &RangeInclusive<Label>) -> Result<(), FibError> {
        for label in listed(protocol)? {
            let arrival = Arrival::Label(label);
            if range.contains(&label) && !self.all.contains_key(&arrival) {
                self.tell(protocol, arrival, None)?;
            }
        }
        Ok(())
    }

    #[cfg(not(miri))]
    fn tell(&mut self, protocol: u8, arrival: Arrival, way: Option<Way>) -> Result<(), FibError> {
        let socket = bgpfc_sys::NetlinkSocket::open()?;
        let mut ask = |message: &dyn Fn(u32) -> Vec<u8>| {
            self.seq = self.seq.wrapping_add(1);
            request(&socket, self.seq, &message(self.seq))
        };
        // Also the one that an earlier run left: only with our protocol number, of a SID.
        let gone = match (arrival, way) {
            (Arrival::Label(_), Some(_)) => 0,
            _ => ask(&|seq| delete(seq, protocol, arrival))?,
        };
        let code = match way {
            Some(way) => ask(&|seq| add(seq, protocol, arrival, way))?,
            None if NONE.contains(&gone) => 0,
            None => gone,
        };
        match code {
            0 => Ok(()),
            crate::EEXIST => Err(FibError::Occupied),
            code => Err(FibError::Kernel(code)),
        }
    }
}

/// The labels that the kernel has routes for with `protocol`.
#[cfg(not(miri))]
fn listed(protocol: u8) -> Result<Vec<Label>, FibError> {
    let socket = bgpfc_sys::NetlinkSocket::open()?;
    let mut request = vec![0; RTMSG_LEN];
    request[0] = AF_MPLS;
    let flags = netlink::NLM_F_REQUEST | netlink::NLM_F_DUMP;
    socket.send(&netlink::encode(route::RTM_GETROUTE, flags, 1, &request))?;
    let (mut out, mut buf) = (Vec::new(), vec![0; 1 << 16]);
    loop {
        let n = socket.recv(&mut buf)?;
        for m in netlink::parse(&buf[..n])? {
            match m.header.ty {
                netlink::NLMSG_DONE => return Ok(out),
                netlink::NLMSG_ERROR => {
                    return Err(FibError::Kernel(-netlink::parse_error(m.payload)?));
                }
                RTM_NEWROUTE => out.extend(label_of(m.payload, protocol)?),
                _ => {}
            }
        }
    }
}

/// The label of the route in the payload of an `RTM_NEWROUTE`, if it is of `protocol`.
fn label_of(payload: &[u8], protocol: u8) -> Result<Option<Label>, netlink::NetlinkError> {
    let Some((head, rest)) = payload.split_first_chunk::<RTMSG_LEN>() else {
        return Err(netlink::NetlinkError::ShortRoute);
    };
    if (head[0], head[1], head[5]) != (AF_MPLS, LABEL_BITS, protocol) {
        return Ok(None);
    }
    let attrs = netlink::parse_attrs(rest)?;
    let dst = attrs.iter().find(|a| a.ty == RTA_DST);
    Ok(dst.and_then(|a| Stack::read(a.value)?.iter().next()))
}

/// Send `message` with the number `seq`, and wait for what the kernel says to it: 0, or an
/// `errno`.
#[cfg(not(miri))]
fn request(socket: &bgpfc_sys::NetlinkSocket, seq: u32, message: &[u8]) -> Result<i32, FibError> {
    socket.send(message)?;
    let mut buf = [0; 8192];
    loop {
        let n = socket.recv(&mut buf)?;
        for m in netlink::parse(&buf[..n])? {
            if m.header.seq == seq && m.header.ty == netlink::NLMSG_ERROR {
                return Ok(-netlink::parse_error(m.payload)?);
            }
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

    fn label(n: u32) -> Arrival {
        Arrival::Label(Label::new(n).unwrap())
    }

    /// After the header of 16 octets and the `struct rtmsg`.
    fn attributes(message: &[u8]) -> &[u8] {
        &message[28..]
    }

    #[test]
    fn a_label_leads_to_a_vrf_a_hop_or_here() {
        let to_vrf = add(1, 186, label(100), Way::Vrf { oif: 7, table: 101 });
        assert_eq!(to_vrf[16..28], hex("1c 14 00 00 fe ba 00 01 00000000"));
        assert_eq!(
            attributes(&to_vrf),
            hex("0800 0100 00064100 0800 0400 07000000")
        );
        let hop = Hop {
            gateway: "10.0.0.2".parse().unwrap(),
            oif: Some(3),
            onlink: false,
            encap: Encap::Mpls(Stack::new(&[Label::new(200).unwrap()]).unwrap()),
            source: None,
            metric: None,
        };
        let swap = add(1, 186, label(100), Way::Hop(hop));
        assert_eq!(
            attributes(&swap),
            hex(
                "0800 0100 00064100 0800 1300 000c8100 0a00 1200 0200 0a000002 0000 0800 0400 03000000"
            )
        );
        let here = add(1, 186, label(100), Way::Here);
        assert_eq!(
            attributes(&here),
            hex("0800 0100 00064100 0800 0400 01000000")
        );
        assert_eq!(label_of(&here[16..], 186).unwrap(), Label::new(100));
        assert_eq!(label_of(&here[16..], 188).unwrap(), None);
        let gone = delete(1, 186, label(100));
        assert_eq!(attributes(&gone), hex("0800 0100 00064100"));
    }

    #[test]
    fn a_sid_leads_to_a_table() {
        let sid = Arrival::Sid("2001:db8::1".parse().unwrap());
        let m = add(1, 186, sid, Way::Table { oif: 7, table: 254 });
        assert_eq!(m[16..28], hex("0a 80 00 00 fe ba 00 01 00000000"));
        assert_eq!(
            attributes(&m),
            hex(
                "1400 0100 20010db8000000000000000000000001 0600 1500 0700 0000
                 1400 1600 0800 0100 07000000 0800 0300 fe000000 0800 0400 07000000"
            )
        );
    }

    #[test]
    fn a_sid_leads_to_a_vrf() {
        let sid = Arrival::Sid("2001:db8::1".parse().unwrap());
        let m = add(1, 186, sid, Way::Vrf { oif: 7, table: 101 });
        assert_eq!(m[16..28], hex("0a 80 00 00 fe ba 00 01 00000000"));
        assert_eq!(
            attributes(&m),
            hex(
                "1400 0100 20010db8000000000000000000000001 0600 1500 0700 0000
                 1400 1600 0800 0100 10000000 0800 0900 65000000 0800 0400 07000000"
            )
        );
    }
}
