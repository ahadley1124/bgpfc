//! NLRI of the families whose destinations are no IP prefixes.
//!
//! Implements: RFC 4760 §5 as far as such families share it. Each has a codec
//! ([`Codec`]) that takes its NLRI apart into what says which destination a
//! route is to, and what else the NLRI says of the route: two NLRI are of one
//! destination when their keys are the same octets. The rest of what BGP does
//! with a route is the same for every family, and knows none of them.

use std::fmt;

use crate::mp::NextHop;
use crate::prefix::{NlriError, Prefix};
use crate::reader::{Reader, WriteBytes as _};
use crate::types::{AddressFamily, Afi, PathId};
use crate::vpn::{Label, RouteDistinguisher};
use crate::{evpn, flow, link_state, vpn};

/// The NLRI of one route.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Nlri {
    /// The destination, in canonical form.
    pub key: Box<[u8]>,
    /// What the NLRI has besides, which another route to the destination may
    /// have otherwise.
    pub rest: Box<[u8]>,
}

/// The NLRI of an attribute.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Objects {
    /// One for each route, in order.
    pub all: Vec<Nlri>,
    /// How many more there were that could not be used, while those after them
    /// could (RFC 7606 §5.4, "NLRI discard").
    pub discarded: usize,
}

impl From<Vec<Nlri>> for Objects {
    fn from(all: Vec<Nlri>) -> Objects {
        Objects { all, discarded: 0 }
    }
}

/// How the NLRI of a family is read and written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    /// BGP Link-State (RFC 9552).
    LinkState,
    /// Flow specifications (RFC 8955, RFC 8956).
    Flow {
        /// For IPv6 packets.
        v6: bool,
    },
    /// Labeled unicast (RFC 8277), or the labeled addresses of VPNs (RFC 4364,
    /// RFC 4659).
    Labeled {
        /// To IPv6 prefixes.
        v6: bool,
        /// Of VPNs.
        vpn: bool,
    },
    /// Route Target membership (RFC 4684).
    RouteTarget,
    /// SR Policy (RFC 9830).
    SrPolicy {
        /// To an IPv6 endpoint.
        v6: bool,
    },
    /// Ethernet VPN (RFC 7432).
    Evpn,
}

const fn afi_of(v6: bool) -> Afi {
    if v6 { Afi::Ipv6 } else { Afi::Ipv4 }
}

impl Codec {
    /// The codec of `family`, if its destinations are no IP prefixes and it is
    /// known.
    #[must_use]
    pub const fn of(family: AddressFamily) -> Option<Codec> {
        let v6 = matches!(family.afi, Afi::Ipv6);
        match (family.afi.to_u16(), family.safi.to_u8()) {
            (link_state::AFI, link_state::SAFI) => Some(Codec::LinkState),
            (1 | 2, flow::SAFI) => Some(Codec::Flow { v6 }),
            (1 | 2, vpn::LABELED) => Some(Codec::Labeled { v6, vpn: false }),
            (1 | 2, vpn::VPN) => Some(Codec::Labeled { v6, vpn: true }),
            (1, vpn::ROUTE_TARGET) => Some(Codec::RouteTarget),
            (1 | 2, vpn::SR_POLICY) => Some(Codec::SrPolicy { v6 }),
            (evpn::AFI, evpn::SAFI) => Some(Codec::Evpn),
            _ => None,
        }
    }

    /// Whether a next hop of `len` octets may be on NLRI of the family.
    #[must_use]
    pub const fn takes_next_hop(self, len: u8) -> bool {
        match self {
            // RFC 9552 §5.5: "4 octets or 16 octets", as RFC 2545 has it.
            // RFC 7432 §9.2.1, RFC 4684 §4 and RFC 9830 §2.1 alike.
            Codec::LinkState | Codec::RouteTarget | Codec::SrPolicy { .. } | Codec::Evpn => {
                matches!(len, 4 | 16 | 32)
            }
            // RFC 8955 §4: it "MUST be ignored".
            Codec::Flow { .. } => true,
            // RFC 4798 §2 (an IPv4 address mapped) and RFC 8950 §3.
            Codec::Labeled { v6, vpn: false } => matches!(len, 16 | 32) || !v6 && len == 4,
            // RFC 4364 §4.3.2, RFC 4659 §3.2.1 and RFC 8950 §3: each address
            // after a Route Distinguisher.
            Codec::Labeled { v6, vpn: true } => matches!(len, 24 | 48) || !v6 && len == 12,
        }
    }

    /// Read a next hop of `len` octets.
    pub(crate) fn next_hop(self, r: &mut Reader<'_>, len: u8) -> Option<NextHop> {
        if !self.takes_next_hop(len) {
            return None;
        }
        match self {
            Codec::Flow { .. } => {
                r.take(len.into()).ok()?;
                Some(NextHop::None)
            }
            Codec::Labeled { vpn: true, .. } => {
                let value = r.take(len.into()).ok()?;
                let each = if len == 12 { 12 } else { 24 };
                let addresses: Vec<u8> = (value.chunks(each))
                    .flat_map(|c| c[8..].iter().copied())
                    .collect();
                let len = u8::try_from(addresses.len()).ok()?;
                NextHop::by_length(&mut Reader::new(&addresses), len)
            }
            _ => NextHop::by_length(r, len),
        }
    }

    /// Append the length of `next_hop` and the next hop.
    pub(crate) fn write_next_hop(self, next_hop: &NextHop, out: &mut Vec<u8>) {
        let mut own = Vec::new();
        next_hop.encode(&mut own);
        if let Codec::Labeled { vpn: true, .. } = self {
            let each = if own.len() == 4 { 4 } else { 16 };
            own = (own.chunks(each))
                .flat_map(|a| [&RouteDistinguisher::ZERO.0[..], a].concat())
                .collect();
        }
        // invariant: 48 octets at most.
        out.put_u8(u8::try_from(own.len()).unwrap_or(u8::MAX));
        out.put_bytes(&own);
    }

    fn read(self, r: &mut Reader<'_>, withdrawn: bool) -> Result<Option<Nlri>, NlriError> {
        match self {
            Codec::LinkState => link_state::read(r),
            Codec::Flow { v6 } => flow::read(r, v6).map(Some),
            Codec::Labeled { v6, vpn } => {
                vpn::read_labeled(r, afi_of(v6), vpn, withdrawn).map(Some)
            }
            Codec::RouteTarget => vpn::read_target(r).map(Some),
            Codec::SrPolicy { v6 } => vpn::read_policy(r, afi_of(v6)).map(Some),
            Codec::Evpn => evpn::read(r, withdrawn),
        }
    }

    /// Append `nlri`.
    pub fn write(self, nlri: &Nlri, out: &mut Vec<u8>) {
        match self {
            Codec::LinkState | Codec::RouteTarget | Codec::SrPolicy { .. } => {
                out.put_bytes(&nlri.key);
            }
            Codec::Flow { .. } => flow::write(&nlri.key, out),
            Codec::Labeled { vpn, .. } => vpn::write_labeled(&nlri.key, &nlri.rest, vpn, out),
            Codec::Evpn => evpn::write(&nlri.key, &nlri.rest, out),
        }
    }

    /// The most octets that the NLRI of `key` with a rest of `rest` octets takes
    /// on the wire, without a Path Identifier.
    #[must_use]
    pub fn wire_len(self, key: &[u8], rest: usize) -> usize {
        match self {
            Codec::LinkState | Codec::RouteTarget | Codec::SrPolicy { .. } => key.len(),
            Codec::Flow { .. } => flow::wire_len(key),
            Codec::Labeled { .. } => key.len() + rest.max(3),
            // The type is in the key, the length is not. A withdrawal has zeros
            // for up to a segment, a gateway and a label.
            Codec::Evpn => key.len() + 1 + rest.max(29),
        }
    }

    /// The IP prefix that a route to `key` is for, where it is for one: what a
    /// policy asks about it.
    #[must_use]
    pub fn prefix(self, key: &[u8]) -> Option<Prefix> {
        match self {
            Codec::Flow { v6 } => flow::destination(key, v6),
            Codec::Labeled { v6, vpn } => {
                vpn::labeled_parts(key, afi_of(v6), vpn).map(|(_, prefix)| prefix)
            }
            Codec::Evpn => match evpn::route(key)?.1 {
                evpn::Route::Prefix { prefix, .. } => Some(prefix),
                evpn::Route::Mac { ip, .. } => ip.map(Prefix::host),
                _ => None,
            },
            Codec::LinkState | Codec::RouteTarget | Codec::SrPolicy { .. } => None,
        }
    }

    /// Read a whole field, each NLRI with a Path Identifier in front when
    /// `add_path` (RFC 7911 §3): of routes, or of `withdrawn` ones, in which
    /// what is no part of the destination means nothing.
    ///
    /// # Errors
    /// [`NlriError`] when the lengths in it do not add up.
    pub fn decode(
        self,
        bytes: &[u8],
        add_path: bool,
        withdrawn: bool,
    ) -> Result<(Objects, Vec<PathId>), NlriError> {
        let mut r = Reader::new(bytes);
        let (mut objects, mut ids) = (Objects::default(), Vec::new());
        while !r.is_empty() {
            let id = if add_path {
                Some(PathId(r.u32().map_err(|_| NlriError::Truncated)?))
            } else {
                None
            };
            if let Some(nlri) = self.read(&mut r, withdrawn)? {
                objects.all.push(nlri);
                ids.extend(id);
            } else {
                objects.discarded += 1;
            }
        }
        Ok((objects, ids))
    }

    /// Append `all`, with the Path Identifiers `ids` unless there are none.
    pub fn encode(self, all: &[Nlri], ids: &[PathId], out: &mut Vec<u8>) {
        for (i, nlri) in all.iter().enumerate() {
            if let Some(id) = ids.get(i) {
                out.put_u32(id.0);
            }
            self.write(nlri, out);
        }
    }

    /// What the NLRI says besides the destination: its label, and of a route of
    /// EVPN the segment and the gateway.
    #[must_use]
    pub fn details(self, nlri: &Nlri) -> String {
        match self {
            Codec::Labeled { .. } => {
                let label = nlri.rest.first_chunk().map(|o| Label::from_octets(*o));
                label.map_or(String::new(), |l| format!("label {l}"))
            }
            Codec::Evpn => evpn::describe(&nlri.key, &nlri.rest),
            _ => String::new(),
        }
    }

    /// The destination `key` as people read it.
    #[must_use]
    pub fn show(self, key: &[u8]) -> Shown<'_> {
        Shown { codec: self, key }
    }
}

/// Displays a destination.
#[derive(Clone, Copy, Debug)]
pub struct Shown<'a> {
    codec: Codec,
    key: &'a [u8],
}

impl fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.codec {
            Codec::LinkState => link_state::show(self.key, f),
            Codec::Flow { v6 } => flow::show(self.key, v6, f),
            Codec::Labeled { v6, vpn } => vpn::show_labeled(self.key, afi_of(v6), vpn, f),
            Codec::RouteTarget => vpn::show_target(self.key, f),
            Codec::SrPolicy { .. } => vpn::show_policy(self.key, f),
            Codec::Evpn => evpn::show(self.key, f),
        }
    }
}
