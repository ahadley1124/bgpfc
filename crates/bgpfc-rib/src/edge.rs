//! Between routes to IP prefixes and the routes of a network that knows them otherwise: the
//! routes of a VRF and those of a VPN, and routes with a label or an `SRv6` SID.
//!
//! Implements: RFC 4364 §4.3 and RFC 4659 §3 (Route Distinguishers and Route Targets on the way
//! into and out of a VRF), RFC 9252 §5 (the same over `SRv6`), as the routes of a neighbor come
//! and go. The RIB of a VRF has routes to IP prefixes alone: those of the VPN come in with
//! their label or SID beside them ([`Encap`]), and one from each of several distinguishers is a
//! path of its own, as with ADD-PATH; and its own go out with the VRF's distinguisher, targets
//! and label.

use std::net::IpAddr;

use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, PathAttribute, flags};
use bgpfc_wire::community::ExtendedCommunity;
use bgpfc_wire::encap::Encap;
use bgpfc_wire::error::EncodeError;
use bgpfc_wire::header::{MessageType, frame};
use bgpfc_wire::mp::{MpReach, MpUnreach, NextHop};
use bgpfc_wire::nlri::{Codec, Nlri, Objects};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::srv6;
use bgpfc_wire::tunnel::PREFIX_SID;
use bgpfc_wire::types::{AddressFamily, Afi, Asn, PathId, Safi};
use bgpfc_wire::update::{AddPathFamilies, DecodedUpdate, EncodeContext, PathIds, UpdateMessage};
use bgpfc_wire::vpn::{self, Label, RouteDistinguisher, RouteTarget};

use crate::attrs::{PathAttrs, UnknownAttribute};
use crate::decision::DEFAULT_LOCAL_PREF;
use crate::peer::PeerInfo;

/// How the routes to IP prefixes go to and come from a neighbor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Edge {
    /// As they are.
    #[default]
    None,
    /// As those of the VPN that the VRF is part of ([`Vrf`]).
    Vpn,
    /// With labels (RFC 8277), those of the families that say so. They are routes like any
    /// other to the RIB, which chooses among those with and without a label by the same rules.
    Labeled {
        /// IPv4's.
        v4: bool,
        /// IPv6's.
        v6: bool,
    },
}

/// What packets from the network find the VRF by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    /// One label for all of its routes.
    Label(Label),
    /// One SID for all of them.
    Sid(std::net::Ipv6Addr),
}

/// What a VRF has in the VPN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vrf {
    /// The Route Distinguisher of its routes.
    pub rd: RouteDistinguisher,
    /// The routes it takes have one of these (RFC 4364 §4.3.1, "Import Targets").
    pub import: Vec<RouteTarget>,
    /// Its own have all of these ("Export Targets").
    pub export: Vec<RouteTarget>,
    /// Where its traffic is to go.
    pub service: Service,
    /// The next hop of its routes: an address of this router in the network. RFC 4364 §4.3.2:
    /// "the PE router uses its own address as the BGP Next Hop". `None` for ours on the
    /// session.
    pub next_hop: Option<IpAddr>,
}

impl PeerInfo {
    /// Have the families be those of the RIB's that the neighbor's stand for.
    pub(crate) fn turn_inward(&mut self) {
        let edge = self.options.edge;
        let all = (self.families.iter_mut())
            .chain(&mut self.receive_families)
            .chain(self.prefix_limits.iter_mut().map(|l| &mut l.family));
        for family in all {
            *family = edge.inner(*family);
        }
        if let Some(peer) = self.restart.as_mut().and_then(|r| r.peer.as_mut()) {
            for (family, _) in peer.families.iter_mut().chain(&mut peer.long_lived) {
                *family = edge.inner(*family);
            }
        }
        if edge == Edge::Vpn {
            // Who wants which routes is for route reflectors to know.
            self.families.retain(|f| *f != AddressFamily::ROUTE_TARGET);
            self.receive_families
                .retain(|f| *f != AddressFamily::ROUTE_TARGET);
        }
    }
}

impl Edge {
    /// The family of the RIB's that routes of `family` from the neighbor are of.
    #[must_use]
    pub fn inner(self, family: AddressFamily) -> AddressFamily {
        match (self, Codec::of(family)) {
            (Edge::Vpn, Some(Codec::Labeled { vpn: true, .. }))
            | (Edge::Labeled { .. }, Some(Codec::Labeled { vpn: false, .. })) => AddressFamily {
                safi: Safi::Unicast,
                ..family
            },
            _ => family,
        }
    }

    /// The family that the neighbor has the routes of the RIB's `family` in.
    #[must_use]
    pub fn outer(self, family: AddressFamily) -> AddressFamily {
        match self {
            Edge::Vpn if family.is_unicast() => AddressFamily {
                safi: Safi::Unknown(vpn::VPN),
                ..family
            },
            _ if self.labels(family) => AddressFamily {
                safi: Safi::Unknown(vpn::LABELED),
                ..family
            },
            _ => family,
        }
    }

    /// Whether the neighbor has the routes of the RIB's `family` with labels.
    #[must_use]
    pub fn labels(self, family: AddressFamily) -> bool {
        match self {
            Edge::Labeled { v4, v6 } => {
                v4 && family == AddressFamily::IPV4_UNICAST
                    || v6 && family == AddressFamily::IPV6_UNICAST
            }
            Edge::None | Edge::Vpn => false,
        }
    }

    /// `update` of a neighbor that has labels, with the routes that have some as those of the
    /// RIB's family, and the labels beside them; `None` if there are none.
    pub(crate) fn unlabeled(self, update: &DecodedUpdate) -> Option<DecodedUpdate> {
        let m = &update.message;
        let labeled = |family| self.inner(family) != family;
        let any = m.mp_reach.as_ref().is_some_and(|r| labeled(r.family))
            || m.mp_unreach.as_ref().is_some_and(|u| labeled(u.family))
            || update.disabled.iter().any(|d| labeled(d.family));
        if !any {
            return None;
        }
        let mut update = update.clone();
        for d in &mut update.disabled {
            d.family = self.inner(d.family);
        }
        let split = |afi, objects: &mut Objects| -> Vec<Prefix> {
            let prefix = |n: &Nlri| vpn::labeled_parts(&n.key, afi, false).map(|(_, p)| p);
            objects.all.retain(|n| prefix(n).is_some());
            objects.all.iter().filter_map(prefix).collect()
        };
        if let Some(r) = update
            .message
            .mp_reach
            .as_mut()
            .filter(|r| labeled(r.family))
        {
            r.nlri = split(r.family.afi, &mut r.objects);
            r.family = self.inner(r.family);
        }
        if let Some(u) = update
            .message
            .mp_unreach
            .as_mut()
            .filter(|u| labeled(u.family))
        {
            u.withdrawn = split(u.family.afi, &mut u.objects);
            u.objects = Objects::default();
            u.family = self.inner(u.family);
        }
        Some(update)
    }
}

/// The distinguishers that routes were taken with. Each has a number, which stands for it as
/// their Path Identifier: it stays, so that a route that outlives a session is replaced by the
/// same in the next.
#[derive(Debug, Default)]
pub(crate) struct Distinguishers(Vec<RouteDistinguisher>);

impl Distinguishers {
    fn find(&self, rd: RouteDistinguisher) -> Option<PathId> {
        let at = self.0.iter().position(|known| *known == rd)?;
        u32::try_from(at + 1).ok().map(PathId)
    }

    fn number(&mut self, rd: RouteDistinguisher) -> PathId {
        self.find(rd).unwrap_or_else(|| {
            self.0.push(rd);
            // invariant: fewer than 2^32 routers.
            PathId(u32::try_from(self.0.len()).unwrap_or(u32::MAX))
        })
    }
}

/// The destinations of some routes, as the RIB of a VRF has them.
#[derive(Default)]
struct Destinations {
    prefixes: Vec<Prefix>,
    ids: Vec<PathId>,
    rests: Vec<Nlri>,
}

impl Destinations {
    fn add(&mut self, prefix: Prefix, id: PathId, rest: Box<[u8]>) {
        self.prefixes.push(prefix);
        self.ids.push(id);
        self.rests.push(Nlri {
            key: Box::default(),
            rest,
        });
    }
}

/// An UPDATE that withdraws `gone` of `family`.
fn withdrawal(family: AddressFamily, gone: Destinations) -> DecodedUpdate {
    DecodedUpdate {
        message: UpdateMessage {
            mp_unreach: Some(MpUnreach {
                family,
                withdrawn: gone.prefixes,
                objects: Objects::default(),
            }),
            path_ids: Some(Box::new(PathIds {
                mp_unreach: gone.ids,
                ..PathIds::default()
            })),
            ..UpdateMessage::default()
        },
        ..DecodedUpdate::default()
    }
}

/// Whether one of `targets` is among `communities`.
fn wanted(targets: &[RouteTarget], communities: &[ExtendedCommunity]) -> bool {
    targets.iter().any(|t| communities.contains(&t.0))
}

/// What an UPDATE from the VPN is for the VRF.
#[derive(Debug, Default)]
pub(crate) struct Imported {
    /// With the VRF's destinations.
    pub(crate) updates: Vec<DecodedUpdate>,
    /// The family and number of the routes whose SID is not to be used, if that is so. RFC
    /// 9252 §7: "the details of the error SHOULD be logged".
    pub(crate) unusable: Option<(AddressFamily, usize)>,
}

/// The withdrawal of `all` of the VPN's `family`, those that the VRF may have.
fn withdrawn(known: &Distinguishers, family: AddressFamily, all: &[Nlri]) -> DecodedUpdate {
    let mut gone = Destinations::default();
    for n in all {
        if let Some((Some(rd), prefix)) = vpn::labeled_parts(&n.key, family.afi, true)
            && let Some(id) = known.find(rd)
        {
            gone.add(prefix, id, Box::default());
        }
    }
    withdrawal(Edge::Vpn.inner(family), gone)
}

impl Vrf {
    /// The UPDATEs that `update`, from a neighbor in the VPN, is for the VRF.
    ///
    /// RFC 4364 §4.3.1: "When a VPN-IPv4 route is received ... if the route's Route Target
    /// attributes" have none of the Import Targets, it is not for the VRF; if it was, it goes.
    ///
    /// Time: O(n d), n the routes in it and d the distinguishers in use.
    pub(crate) fn import(&self, known: &mut Distinguishers, update: &DecodedUpdate) -> Imported {
        let m = &update.message;
        let mut all = Imported::default();
        let out = &mut all.updates;
        if !update.disabled.is_empty() {
            let mut disabled = update.disabled.clone();
            for d in &mut disabled {
                d.family = Edge::Vpn.inner(d.family);
            }
            out.push(DecodedUpdate {
                disabled,
                ..DecodedUpdate::default()
            });
        }
        if let Some(u) = &m.mp_unreach {
            out.push(withdrawn(known, u.family, &u.objects.all));
        }
        let Some(r) = &m.mp_reach else {
            return all;
        };
        let communities = match m.attribute(bgpfc_wire::attribute::code::EXTENDED_COMMUNITIES) {
            Some(PathAttribute::ExtendedCommunities(all)) => &all[..],
            _ => &[],
        };
        let service = m.attribute(PREFIX_SID).and_then(|a| match a {
            PathAttribute::Unknown { value, .. } => srv6::service(value).transpose(),
            _ => None,
        });
        let usable = update.treated_as_withdraw.is_none()
            && wanted(&self.import, communities)
            && !matches!(service, Some(Err(_)));
        let mut reach = Destinations::default();
        let mut gone = Destinations::default();
        for n in &r.objects.all {
            let Some((Some(rd), prefix)) = vpn::labeled_parts(&n.key, r.family.afi, true) else {
                continue;
            };
            let label = n.rest.first_chunk().map(|l| Label::from_octets(*l));
            let rest: Option<Box<[u8]>> = match service {
                Some(Ok(service)) => service.sid(label).map(|sid| sid.octets().into()),
                Some(Err(_)) => None,
                // A reserved label tells the other end no VRF.
                None => label
                    .filter(|l| *l >= Label::FIRST)
                    .map(|l| l.octets().into()),
            };
            match rest.filter(|_| usable) {
                Some(rest) => reach.add(prefix, known.number(rd), rest),
                None => {
                    if let Some(id) = known.find(rd) {
                        gone.add(prefix, id, Box::default());
                    }
                }
            }
        }
        let family = Edge::Vpn.inner(r.family);
        if !gone.prefixes.is_empty() {
            out.push(withdrawal(family, gone));
        }
        if !reach.prefixes.is_empty() {
            out.push(DecodedUpdate {
                message: UpdateMessage {
                    attributes: imported(&m.attributes),
                    mp_reach: Some(MpReach {
                        family,
                        next_hop: r.next_hop,
                        nlri: reach.prefixes,
                        objects: reach.rests.into(),
                    }),
                    path_ids: Some(Box::new(PathIds {
                        mp_reach: reach.ids,
                        ..PathIds::default()
                    })),
                    ..UpdateMessage::default()
                },
                ..DecodedUpdate::default()
            });
        }
        if matches!(service, Some(Err(_))) {
            all.unusable = Some((r.family, r.objects.all.len()));
        }
        all
    }

    /// The messages that ask `to` for the routes that the VRF takes (RFC 4684 §3), from a
    /// router of `us`, with the End-of-RIB that §6 has after them.
    ///
    /// # Errors
    /// [`EncodeError`], which they never give.
    pub(crate) fn ask(&self, us: Asn, to: &PeerInfo) -> Result<Vec<Vec<u8>>, EncodeError> {
        let ctx = EncodeContext {
            four_octet_as: to.four_octet_as,
            extended_next_hop: false,
            add_path: AddPathFamilies::NONE,
        };
        let end = UpdateMessage::end_of_rib(AddressFamily::ROUTE_TARGET);
        [self.membership(us, to.local_addr), end]
            .iter()
            .map(|m| frame(MessageType::Update, &m.encode(&ctx)?))
            .collect()
    }

    fn membership(&self, us: Asn, ours: IpAddr) -> UpdateMessage {
        let nlri = |t: &RouteTarget| Nlri {
            key: vpn::target_key(us.0, *t),
            rest: Box::default(),
        };
        let all: Vec<Nlri> = self.import.iter().map(nlri).collect();
        UpdateMessage {
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::default()),
                PathAttribute::LocalPref(DEFAULT_LOCAL_PREF),
            ],
            mp_reach: Some(MpReach {
                family: AddressFamily::ROUTE_TARGET,
                next_hop: match ours {
                    IpAddr::V4(a) => NextHop::Ipv4(a),
                    IpAddr::V6(a) => v6(a),
                },
                nlri: Vec::new(),
                objects: all.into(),
            }),
            ..UpdateMessage::default()
        }
    }

    /// Make `attrs`, as they go to a neighbor, those of a route of the VRF's in the VPN; `ours`
    /// is our address on the session.
    pub(crate) fn export(&self, attrs: &mut PathAttrs, afi: Afi, ours: IpAddr) {
        attrs.next_hop = match (self.next_hop.unwrap_or(ours), afi) {
            (IpAddr::V4(a), Afi::Ipv4) => NextHop::Ipv4(a),
            // RFC 4659 §3.2.1.2: "encoded as an IPv4-mapped IPv6 address".
            (IpAddr::V4(a), _) => v6(a.to_ipv6_mapped()),
            (IpAddr::V6(a), _) => v6(a),
        };
        // The targets are the provider's to give, not the customer's.
        let own = (attrs.ext_communities.iter().copied()).filter(|c| RouteTarget::of(*c).is_none());
        let mut all: Vec<ExtendedCommunity> = own.collect();
        for target in &self.export {
            if !all.contains(&target.0) {
                all.push(target.0);
            }
        }
        all.sort_unstable();
        attrs.ext_communities = all.into();
        attrs.remove_unknown(PREFIX_SID);
        attrs.nlri_rest = match self.service {
            Service::Label(label) => label.octets().into(),
            Service::Sid(sid) => {
                let mut unknown = attrs.unknown.to_vec();
                unknown.push(UnknownAttribute {
                    flags: flags::OPTIONAL | flags::TRANSITIVE,
                    code: PREFIX_SID,
                    value: srv6::attribute(srv6::Behavior::EndDt46, sid),
                });
                unknown.sort_by_key(|u| u.code);
                attrs.unknown = unknown.into();
                // RFC 9252 §5.1: "otherwise, it is set to Implicit NULL".
                Label::IMPLICIT_NULL.octets().into()
            }
        };
    }
}

/// Our address on the session with `to` as the next hop of a route of `family` that goes there
/// with a label of ours, if it can be one: of an IPv6 route also an IPv4 one (RFC 4798 §2).
pub(crate) fn labeled_next_hop(family: AddressFamily, to: &PeerInfo) -> Option<NextHop> {
    let over_v6 = (to.extended_next_hop).contains(&to.options.edge.outer(family));
    match (family.afi, to.local_addr) {
        (Afi::Ipv4, IpAddr::V4(a)) => Some(NextHop::Ipv4(a)),
        (Afi::Ipv4, IpAddr::V6(a)) if over_v6 => Some(v6(a)),
        (Afi::Ipv6, IpAddr::V4(a)) => Some(v6(a.to_ipv6_mapped())),
        (Afi::Ipv6, IpAddr::V6(a)) => Some(v6(a)),
        _ => None,
    }
}

/// The label for what is to come to us without one: none at all, which is implicit null, but
/// for IPv6 packets on a path of IPv4's explicit null of IPv6: the router before us may know
/// nothing of IPv6 (RFC 4798 §3).
pub(crate) fn null_label(next_hop: &NextHop) -> Label {
    match next_hop {
        NextHop::Ipv6 { global, .. } if global.to_ipv4_mapped().is_some() => {
            Label::IPV6_EXPLICIT_NULL
        }
        _ => Label::IMPLICIT_NULL,
    }
}

const fn v6(global: std::net::Ipv6Addr) -> NextHop {
    NextHop::Ipv6 {
        global,
        link_local: None,
    }
}

/// The attributes of a route of the VPN that the route in the VRF has: all but those that say
/// which VRFs it is for, and where its traffic goes, which is said beside it.
fn imported(attributes: &[PathAttribute]) -> Vec<PathAttribute> {
    let keep = |a: &PathAttribute| match a {
        PathAttribute::ExtendedCommunities(all) => {
            let rest = all
                .iter()
                .copied()
                .filter(|c| RouteTarget::of(*c).is_none());
            let rest: Vec<ExtendedCommunity> = rest.collect();
            (!rest.is_empty()).then_some(PathAttribute::ExtendedCommunities(rest))
        }
        a if a.code() == PREFIX_SID => None,
        a => Some(a.clone()),
    };
    attributes.iter().filter_map(keep).collect()
}

/// Whether a route with `rest` beside it came from the VPN. The VRF it is in does not offer it
/// there again.
pub(crate) fn is_imported(rest: &[u8]) -> bool {
    Encap::read(rest) != Encap::None
}
