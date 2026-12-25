//! Routes to IP prefixes of the RIB's own that go over `SRv6`.
//!
//! Implements: RFC 9252 §5.3 and §5.4, the "Global IPv4 over `SRv6` Core" and "Global IPv6 over
//! `SRv6` Core": a neighbor of the domain sends a route with the SID of a service of its, and
//! packets for the prefix are put into an IPv6 header to it. Ours goes with the routes that we
//! are the next hop of. The same for the routes of a VRF is [`crate::edge`]'s.

use std::net::Ipv6Addr;

use bgpfc_wire::attribute::{PathAttribute, flags};
use bgpfc_wire::mp::MpUnreach;
use bgpfc_wire::nlri::{Nlri, Objects};
use bgpfc_wire::srv6;
use bgpfc_wire::tunnel::PREFIX_SID;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::update::{DecodedUpdate, PathIds, UpdateMessage};

use crate::Rib;
use crate::attr_set::AttrSet;
use crate::attrs::{Forward, PathAttrs, UnknownAttribute};
use crate::edge::{Edge, Imported};
use crate::export;
use crate::peer::{PeerInfo, SrDomain};

/// That routes to IP prefixes may go over `SRv6`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Services {
    /// The SID that has IPv6 packets looked up here (End.DT6).
    pub sid: Option<Ipv6Addr>,
}

impl PeerInfo {
    /// Whether the services of its routes are for us, and ours for it.
    fn has_services(&self) -> bool {
        self.options.sr_domain == SrDomain::Inside && self.options.edge != Edge::Vpn
    }
}

/// What `update` is with the SID of its service beside each prefix; `None` if it has no service.
///
/// Time: O(n), n the routes in it.
fn with_sids(update: &DecodedUpdate) -> Option<Imported> {
    let m = &update.message;
    // "`MP_REACH_NLRI`" in both sections: one of the old fields has no service.
    let reach = m.mp_reach.as_ref().filter(|r| r.family.is_unicast())?;
    let service = match m.attribute(PREFIX_SID)? {
        PathAttribute::Unknown { value, .. } => srv6::service(value).transpose()?,
        _ => return None,
    };
    if update.treated_as_withdraw.is_some() || reach.nlri.is_empty() {
        return None;
    }
    let mut update = update.clone();
    // There is no label that a part of the SID could be in.
    if let Some(sid) = service.ok().and_then(|s| s.sid(None)) {
        let one = Nlri {
            key: Box::default(),
            rest: sid.octets().into(),
        };
        let all = vec![one; reach.nlri.len()];
        if let Some(r) = &mut update.message.mp_reach {
            r.objects = all.into();
        }
        return Some(Imported {
            updates: vec![update],
            unusable: None,
        });
    }
    // RFC 9252 §7: a malformed one is "treat-as-withdraw", and a path without a valid SID "MUST
    // be considered ineligible during the selection of the best path": neither is used.
    let (family, count) = (reach.family, reach.nlri.len());
    update.message.mp_reach = None;
    let ids = (update.message.path_ids.as_mut()).map(|ids| std::mem::take(&mut ids.mp_reach));
    let gone = DecodedUpdate {
        message: UpdateMessage {
            mp_unreach: Some(MpUnreach {
                family,
                withdrawn: reach.nlri.clone(),
                objects: Objects::default(),
            }),
            path_ids: ids.map(|mp_unreach| {
                Box::new(PathIds {
                    mp_unreach,
                    ..PathIds::default()
                })
            }),
            ..UpdateMessage::default()
        },
        ..DecodedUpdate::default()
    };
    Some(Imported {
        updates: vec![update, gone],
        unusable: Some((family, count)),
    })
}

impl Services {
    /// What `update` of the neighbor `from` is with its services; `None` if it is as it came.
    ///
    /// Time: O(n), n the routes in it.
    pub(crate) fn take(from: &PeerInfo, update: &DecodedUpdate) -> Option<Imported> {
        from.has_services().then(|| with_sids(update)).flatten()
    }

    /// Whether [`Services::offer`] may change a route of `family` with `attrs` on its way to `to`.
    ///
    /// Time: O(a), a the attributes that nothing else reads.
    pub(crate) fn concern(self, family: AddressFamily, attrs: &AttrSet, to: &PeerInfo) -> bool {
        to.has_services()
            && (self.sid.is_some() && family == AddressFamily::IPV6_UNICAST
                || family.is_unicast() && attrs.unknown().iter().any(|u| u.code == PREFIX_SID))
            && (attrs.next_hop_addr().to_canonical() == to.local_addr.to_canonical()
                || !export::keeps_next_hop(family, attrs.marks().forward, to))
    }

    /// Have the route of `family` with `attrs` go to `to` with our SID where we are its next hop,
    /// and with nobody else's.
    ///
    /// RFC 9252 §2: a speaker that changes the next hop "SHOULD" leave out what it does not
    /// know, and puts its own SID there.
    ///
    /// Time: O(a), a the attributes that nothing else reads.
    pub(crate) fn offer(self, family: AddressFamily, attrs: &mut PathAttrs, to: &PeerInfo) {
        if !family.is_unicast() || !to.has_services() {
            return;
        }
        let ours = attrs.next_hop_addr().to_canonical() == to.local_addr.to_canonical();
        let forward = attrs.marks.forward;
        if forward == Forward::Nowhere || !ours && export::keeps_next_hop(family, forward, to) {
            return;
        }
        let is_service = |value| !matches!(srv6::service(value), Ok(None));
        if attrs.unknown_value(PREFIX_SID).is_some_and(is_service) {
            attrs.remove_unknown(PREFIX_SID);
        }
        let Some(sid) = self.sid.filter(|_| family == AddressFamily::IPV6_UNICAST) else {
            return;
        };
        attrs.remove_unknown(PREFIX_SID);
        let mut unknown = std::mem::take(&mut attrs.unknown).to_vec();
        unknown.push(UnknownAttribute {
            flags: flags::OPTIONAL | flags::TRANSITIVE,
            code: PREFIX_SID,
            value: srv6::attribute(srv6::Behavior::EndDt6, sid),
        });
        unknown.sort_by_key(|u| u.code);
        attrs.unknown = unknown.into();
    }
}

impl Rib {
    /// Have routes that come with an `SRv6` service go there, and ours with `services`. Before
    /// any neighbor comes, and not with [`Rib::set_vrf`] or [`Rib::set_labels`].
    ///
    /// Time: O(1).
    pub fn set_services(&mut self, services: Services) {
        self.s.services = Some(services);
        self.s.regroup();
    }
}
