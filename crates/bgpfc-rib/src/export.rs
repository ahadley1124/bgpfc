//! Phase 3: what a best route looks like when sent to a peer, and how
//! routes are packed into UPDATE messages (RFC 4271 §9.1.3, §9.2).
//!
//! Implements: RFC 4271 §5.1.2 (`AS_PATH` prepend on external sessions),
//! §5.1.3 (`NEXT_HOP` to external peers), §5.1.4 (MED is not propagated to
//! other neighboring ASes), §5.1.5 (`LOCAL_PREF` only to internal peers),
//! §9.2 (internal-to-internal redistribution only by RFC 4456
//! reflection, see [`crate::reflection`]), §9.2 and §4.1 (message
//! size); RFC 1997 (`NO_EXPORT`, `NO_ADVERTISE`); RFC 4360 §6
//! (non-transitive extended communities stay in the AS); RFC 2545 §3
//! (IPv6 next hops, with a link-local address only on the link that it is on); RFC 8654 §4 (65535-octet UPDATEs); RFC
//! 8950 §4 (an IPv6 next hop for IPv4 NLRI only to a peer that advertised
//! it), §5 (our own address is of the session's protocol; a next hop
//! passed on keeps its encoding); RFC 7911 §3, §5 (a Path Identifier with
//! each prefix sent to a peer that takes several paths); RFC 9234 §5 (a
//! route with the Only to Customer attribute is not sent to a provider, a
//! peer or a route server, and one without it gets ours when sent to a
//! customer, a peer or an RS-Client); RFC 10093 §2.2 (Next Hop-Dependent
//! Characteristics only with the next hop they are about); RFC 4724 §2 (the
//! End-of-RIB marker).

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::sync::Arc;

use bgpfc_wire::attribute::{Partial, code};
use bgpfc_wire::bgpsec::LONGEST_SIGNATURE;
use bgpfc_wire::community::{Community, ExtendedCommunity};
use bgpfc_wire::error::EncodeError;
use bgpfc_wire::header::{HEADER_LEN, MessageType, frame};
use bgpfc_wire::link_state;
use bgpfc_wire::mp::{MpUnreach, NextHop};
use bgpfc_wire::nlri::{Codec, Objects};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::scope;
use bgpfc_wire::srv6;
use bgpfc_wire::tunnel;
use bgpfc_wire::types::{AddressFamily, Afi, Asn, PathId};
use bgpfc_wire::update::{
    AddPathFamilies, EncodeContext, PathIds, PeerKind, Template, UpdateMessage,
};

use crate::attr_set::AttrSet;
use crate::attrs::{Forward, Marks, PathAttrs, add_paths};
use crate::decision::DEFAULT_LOCAL_PREF;
use crate::edge::{Edge, is_imported, labeled_next_hop};
use crate::names::Names;
use crate::peer::{Ases, Communities, LinkLocalFormat, PeerInfo, ServiceNextHop, SrDomain};
use crate::reflection;
use crate::{bgpsec, members, otc};

/// Where a Loc-RIB route came from, for the export rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    /// The peer it was learned from.
    pub peer: IpAddr,
    /// Internal or external.
    pub kind: PeerKind,
    /// It is a route reflector client of ours (RFC 4456 §6).
    pub client: bool,
}

impl Source {
    /// The routes of the peer `info` describes.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn of(info: &PeerInfo) -> Source {
        Source {
            peer: info.addr,
            kind: info.kind,
            client: info.reflector.is_some_and(|r| r.client),
        }
    }
}

/// Whether a route from `source` may be advertised to `to` at all,
/// before any policy: the family is negotiated, it is not the source peer,
/// and it is not internal-to-internal, unless we reflect it (RFC 4456 §6).
///
/// Time: O(1).
#[must_use]
pub fn eligible(family: AddressFamily, source: Source, to: &PeerInfo) -> bool {
    if !to.speaks(family) {
        return false;
    }
    // NOTE(interop): RFC 4271 does not forbid advertising a route back to
    // the peer it came from (the receiver's AS-loop check drops it), but
    // BIRD and FRR do not, and neither do we.
    if source.peer == to.addr {
        return members::echoes(family, to);
    }
    // RFC 4271 §9.2: a route learned from an internal peer is not
    // redistributed to other internal peers, unless RFC 4456 §6 has us
    // reflect it. §6 reflects a client's route to "the Client peers other
    // than the originator", which the test above sees to.
    reflection::redistributes(source, to)
}

/// The attributes to advertise to `to`, or `None` when the route is not
/// advertised to that peer at all. `us` is our AS.
///
/// Time: O(a), a the size of the attributes.
#[must_use]
pub fn export(
    us: impl Into<Ases>,
    family: AddressFamily,
    source: Source,
    attrs: &AttrSet,
    to: &PeerInfo,
) -> Option<PathAttrs> {
    if !eligible(family, source, to) || stays(attrs, to) || !permitted(family, attrs, to) {
        return None;
    }
    Some(rewrite(us, family, attrs, to))
}

/// The End-of-RIB marker for `family` as sent to `to`, framed (RFC 4724
/// §2): the empty UPDATE for IPv4 unicast, an UPDATE with an empty
/// `MP_UNREACH_NLRI` for any other family. It has no prefixes, so what was
/// negotiated about them changes nothing about it.
///
/// # Errors
/// [`EncodeError`] if it cannot be encoded, which a marker never cannot.
///
/// Time: O(1).
pub fn end_of_rib(family: AddressFamily, to: &PeerInfo) -> Result<Vec<u8>, EncodeError> {
    let ctx = EncodeContext {
        four_octet_as: to.four_octet_as,
        extended_next_hop: false,
        add_path: AddPathFamilies::NONE,
    };
    let family = to.options.edge.outer(family);
    frame(
        MessageType::Update,
        &UpdateMessage::end_of_rib(family).encode(&ctx)?,
    )
}

/// Whether the procedures of BGP Roles are for a route with `attrs`: one to an IP prefix that
/// packets go by (RFC 9234 §5, [`only_to_customer`]).
///
/// Time: O(1).
pub(crate) fn has_roles(attrs: &AttrSet) -> bool {
    !matches!(
        attrs.marks().forward,
        Forward::Nowhere | Forward::Loose | Forward::Overlay
    )
}

/// The Only to Customer attribute that a route goes to `to` with. RFC 9234 §5:
/// its procedures "are applicable only for the address families AFI 1 (IPv4) and
/// AFI 2 (IPv6) with SAFI 1 (unicast)".
fn only_to_customer(us: Ases, attrs: &AttrSet, to: &PeerInfo) -> Option<Asn> {
    if !has_roles(attrs) {
        return attrs.otc();
    }
    otc::egress(us, attrs.otc(), to)
}

/// Whether the communities of a route keep it from `to`. RFC 1997: "All routes received
/// carrying a communities attribute containing" `NO_ADVERTISE` go nowhere; those with
/// `NO_EXPORT` and `NO_EXPORT_SUBCONFED` stay inside the AS or, of a confederation, the
/// Member-AS.
///
/// NOTE(interop): this is asked of a route as we have it, before export policy, as BIRD and
/// FRR do: what that adds is for the neighbor to act on, and what that removes was heeded.
///
/// Time: O(c), c the communities.
#[must_use]
pub fn stays(attrs: &AttrSet, to: &PeerInfo) -> bool {
    // RFC 7947 §2.2.4: what a client of a route server sends "SHOULD NOT be
    // modified, processed, or removed": they are for the other clients.
    match to.options.passes.communities {
        Communities::Passed => return false,
        Communities::Usual if to.options.is_client() => return false,
        Communities::Usual | Communities::Heeded => {}
    }
    // Most routes have none of the well-known ones, or none at all.
    if !attrs.has_well_known() {
        return false;
    }
    let has = |c| attrs.has_community(c);
    // RFC 1997: NO_EXPORT stays inside the "BGP confederation boundary",
    // NO_EXPORT_SUBCONFED inside the Member-AS.
    has(Community::NO_ADVERTISE)
        || match to.kind {
            PeerKind::Internal => false,
            PeerKind::Confederation => has(Community::NO_EXPORT_SUBCONFED),
            PeerKind::External => has(Community::NO_EXPORT) || has(Community::NO_EXPORT_SUBCONFED),
        }
}

/// Whether the attributes that policy leaves allow a route of `family` to `to` at all, but
/// for its communities ([`stays`]). RFC 8950 §4: an IPv6 next hop
/// for IPv4 NLRI goes only to a peer that advertised the capability for
/// the family, and §5: a next hop passed on unchanged keeps its encoding,
/// so a peer that cannot take it does not get the route at all. RFC 9234
/// §5: a route with the Only to Customer attribute does not go to a
/// provider, a peer or a route server; no policy can change that, as this
/// is asked of what policy leaves.
///
/// Time: O(a), a the size of the attributes.
#[must_use]
pub fn permitted(family: AddressFamily, attrs: &AttrSet, to: &PeerInfo) -> bool {
    if has_roles(attrs) && otc::blocks_egress(attrs, to) {
        return false;
    }
    if to.options.edge == Edge::Vpn && is_imported(attrs.nlri_rest()) {
        return false;
    }
    // RFC 9830 §4.2.3: a node "MUST NOT propagate it to any External BGP (EBGP)
    // neighbor", unless the operator says that it is in the domain.
    if to.options.sr_domain == SrDomain::Outside
        && matches!(Codec::of(family), Some(Codec::SrPolicy { .. }))
    {
        return false;
    }
    // One whose traffic we drop has no next hop but us.
    let forward = attrs.forward();
    if forward == Forward::Nowhere {
        return true;
    }
    if !matches!(forward, Forward::NextHop | Forward::Given)
        && !forward.is_loose()
        && own_next_hop(family, to).is_none()
    {
        return false;
    }
    // Our own address, when the rewrite puts it there, is one the peer
    // takes (see `rewrite`).
    if !keeps_next_hop(family, forward, to) {
        return true;
    }
    // Our own next hop is wanted, and we have none of that kind on the way to the peer.
    // NOTE(interop): BIRD keeps such routes back too.
    if family.is_unicast()
        && forward == Forward::NextHop
        && to.options.edge == Edge::None
        && hides_next_hop(to)
    {
        return false;
    }
    // A link-local next hop is of use on its own link alone, where it is given.
    if forward != Forward::Given && scope::is_scoped(attrs.next_hop_addr()) {
        return false;
    }
    // RFC 4271 §5.1.3: a route "SHALL NOT be
    // advertised to a peer using an address of that peer as `NEXT_HOP`": the
    // RFC says so of the routes a speaker originates, and it is no use to
    // the peer in any other.
    to.takes_next_hop(family, &attrs.next_hop())
        && attrs.next_hop_addr().to_canonical() != to.addr.to_canonical()
        && !is_link_local_of(&attrs.next_hop(), to)
}

/// Whether the link-local address that comes with a next hop is that of `to`.
fn is_link_local_of(next_hop: &NextHop, to: &PeerInfo) -> bool {
    let its = scope::is_scoped(to.addr).then(|| scope::raw(to.addr));
    its.is_some() && next_hop.link_local().map(IpAddr::V6) == its
}

/// Whether the session rewrite leaves the `NEXT_HOP` as received: an
/// external session overwrites it with our address when that is of the
/// NLRI's family, or an IPv6 one for IPv4 NLRI under RFC 8950. So does an
/// internal one for a route whose traffic we drop: what a peer sends for it
/// is to come here.
///
/// Time: O(1).
pub(crate) fn keeps_next_hop(family: AddressFamily, forward: Forward, to: &PeerInfo) -> bool {
    if to.options.edge == Edge::Vpn {
        return false;
    }
    if forward == Forward::Given {
        return true;
    }
    let has_one = matches!(forward, Forward::NextHop | Forward::Nowhere) || forward.is_loose();
    let replaced = hides_next_hop(to) || !has_one;
    !(replaced && own_next_hop(family, to).is_some())
}

/// Whether `to` is told of us unless something says otherwise. RFC 7947 §2.2.1: "the `NEXT_HOP`
/// attribute MUST be passed unmodified to the route server clients".
fn hides_next_hop(to: &PeerInfo) -> bool {
    to.kind == PeerKind::External && !to.options.is_client()
}

/// Our address on the session as the next hop of a route of `family`, if it
/// can be one.
///
/// RFC 4271 §5.1.3: the next hop is our address on the session when it is of
/// the NLRI's family (RFC 2545 §3 for IPv6). RFC 8950 §5: on a session over
/// IPv6 our own address is an IPv6 one, which IPv4 NLRI may carry to a peer
/// that advertised RFC 8950 §4 Extended Next Hop Encoding, where we did too.
///
/// Time: O(1).
pub(crate) fn own_next_hop(family: AddressFamily, to: &PeerInfo) -> Option<NextHop> {
    let v6 = |global| NextHop::Ipv6 {
        global,
        link_local: None,
    };
    // `Vrf::export` puts the one there that the others know this router by.
    if to.options.edge == Edge::Vpn {
        return Some(NextHop::Ipv4(Ipv4Addr::UNSPECIFIED));
    }
    if to.options.edge.labels(family) {
        return labeled_next_hop(family, to);
    }
    // The usual case of the families below, which are about IP prefixes.
    if family.is_unicast() {
        return match (family.afi, to.our_addr(family)) {
            (Afi::Ipv4, IpAddr::V4(a)) => Some(NextHop::Ipv4(a)),
            (Afi::Ipv4, IpAddr::V6(a)) if to.extended_next_hop.contains(&family) => Some(v6(a)),
            (Afi::Ipv6, IpAddr::V6(a)) => Some(v6(a)),
            _ => None,
        };
    }
    // RFC 8955 §4: "the Length of the Next-Hop Network Address MUST be set to
    // 0".
    if let Some(Codec::Flow { .. }) = Codec::of(family) {
        return Some(NextHop::None);
    }
    // RFC 8277 §3.2.1: where the next hop is left alone the label "MUST also be
    // left unchanged", and we have no label of our own to give with our address.
    // NOTE(interop): external neighbors get the next hop as it is too, as FRR's
    // and BIRD's do with `next-hop-unchanged` and `next hop keep`.
    if let Some(codec @ (Codec::Labeled { .. } | Codec::Evpn)) = Codec::of(family) {
        return match (to.options.services, codec, to.local_addr) {
            (ServiceNextHop::Kept, ..) => None,
            (ServiceNextHop::Ours, Codec::Labeled { .. }, _) => labeled_next_hop(family, to),
            (ServiceNextHop::Ours, _, IpAddr::V4(a)) => Some(NextHop::Ipv4(a)),
            (ServiceNextHop::Ours, _, IpAddr::V6(a)) => Some(v6(a)),
        };
    }
    // Of whichever kind the session is (RFC 9552 §5.5 and others).
    Some(match to.our_addr(family) {
        IpAddr::V4(a) => NextHop::Ipv4(a),
        IpAddr::V6(a) => v6(a),
    })
}

/// What `attrs` become on the session to `to` (RFC 4271 §5.1): the
/// attributes an UPDATE to that peer carries. `us` is our AS.
///
/// Time: O(a), a the size of the attributes.
#[must_use]
pub fn rewrite(
    us: impl Into<Ases>,
    family: AddressFamily,
    attrs: &AttrSet,
    to: &PeerInfo,
) -> PathAttrs {
    let us = us.into();
    let mut out = attrs.unpack();
    // The marks have done their work once `sent_med` and `sent_next_hop` have
    // read them: they are no part of what is sent.
    out.marks = Marks::default();
    out.reflection = reflection::send(out.reflection, to);
    match to.kind {
        PeerKind::External => {
            // RFC 4271 §5.1.2 c): prepend our AS. RFC 9774 §5: as a
            // sequence; never a set.
            // RFC 7705 §3.3: towards a neighbor that knows us by another AS,
            // "first append the globally configured ASN to the AS_PATH
            // immediately followed by the "Local AS" value"; with "Replace
            // Old AS" it "MUST append only the configured "Local AS"".
            // RFC 5065 §4.1 c): confederation segments "MUST be removed".
            let path = if out.as_path.contains_confed() {
                out.as_path.without_confed()
            } else {
                out.as_path
            };
            out.as_path = match to.options.local_as {
                // RFC 7947 §2.2.2.1: "the route server SHOULD NOT prepend its
                // own AS number to the AS_PATH segment nor modify the AS_PATH
                // segment in any other way". A route of our own has no other
                // AS in it, and an external path has one (RFC 4271 §5.1.2).
                _ if to.options.is_client() && path.first_asn().is_some() => path,
                None => path.prepend(us.outside),
                Some(l) if l.replace => path.prepend(l.asn),
                Some(l) => path.prepend(us.outside).prepend(l.asn),
            };
            // RFC 4271 §5.1.4: a MED received from a neighboring AS is not
            // propagated to other neighboring ASes. One export policy set
            // is no received one, and is what the attribute is for: "to
            // discriminate among multiple exit or entry points".
            out.med = sent_med(attrs, to);
            // RFC 4271 §5.1.5: LOCAL_PREF is never sent to external peers.
            out.local_pref = passed_local_pref(attrs, to);
            // RFC 4360 §6: non-transitive extended communities stay in
            // the AS.
            if !tells_all(to) && out.ext_communities.iter().any(|c| !c.is_transitive()) {
                out.ext_communities = out
                    .ext_communities
                    .iter()
                    .copied()
                    .filter(|c| c.is_transitive())
                    .collect();
            }
        }
        PeerKind::Internal | PeerKind::Confederation => {
            // RFC 5065 §4.1 b): to another Member-AS with ours in front. The
            // rest stays as within one (§5.2).
            if to.kind == PeerKind::Confederation {
                out.as_path = out.as_path.prepend_member(us.member);
            }
            // RFC 4271 §5.1.2 b), §5.1.3, §5.1.4: AS_PATH, NEXT_HOP and MED
            // are passed on unchanged. §5.1.5: LOCAL_PREF is included,
            // computed as the degree of preference.
            out.local_pref = Some(attrs.local_pref().unwrap_or(DEFAULT_LOCAL_PREF));
        }
    }
    // RFC 9234 §5: the egress procedure adds the attribute, with our AS, to
    // a route sent to a customer, a peer or an RS-Client that has none.
    out.otc = only_to_customer(us, attrs, to);
    // RFC 7311 §3.3: "The AIGP attribute MUST NOT be sent on any BGP session
    // for which AIGP_SESSION is disabled."
    if !to.options.aigp {
        out.aigp = None;
    }
    // RFC 8205 §4: the path as it goes, signed where it may be.
    out.signed = bgpsec::sent(us.outside, family, out.signed.take(), &out.as_path, to);
    // §3: the attribute is not transitive. One that said it was, which came where none was
    // negotiated, is an error to a neighbor that knows better (§5.2).
    if to.options.signing.sends.any() {
        out.remove_unknown(code::BGPSEC_PATH);
    }
    out.next_hop = sent_next_hop(family, attrs, to);
    if members::echoes(family, to)
        && let Some(us) = to.reflector
    {
        // RFC 4684 §3.2: "the Originator attribute shall be set to the
        // router-id of the advertiser, and the Next-hop attribute shall be set
        // of the local address for that session".
        out.reflection.get_or_insert_default().originator = Some(us.router_id);
        out.next_hop = own_next_hop(family, to).unwrap_or(out.next_hop);
    }
    if to.options.sr_domain == SrDomain::Outside {
        out.leave_sr_domain();
    }
    // RFC 8669 §5: ours "MAY be attached to BGP IPv4/IPv6 Labeled Unicast prefixes", and says
    // nothing about others (§3.1). What came with a route goes on as it is. The SID of an SRv6
    // service is one that [`crate::services`] has put there.
    if attrs.marks().forward == Forward::Kernel
        && !to.options.edge.labels(family)
        && (out.unknown_value(tunnel::PREFIX_SID)).is_some_and(|v| srv6::service(v) == Ok(None))
    {
        out.remove_unknown(tunnel::PREFIX_SID);
    }
    // Whether this changed the next hop or export policy did.
    out.drop_foreign_characteristics(None);
    out.trim_partial();
    out
}

/// Whether a peer gets the communities that others keep within an AS: a client of a route server
/// (RFC 7947 §2.2.4). NOTE(interop): not from BIRD, which says of each what is done with them.
fn tells_all(to: &PeerInfo) -> bool {
    to.options.is_client() && to.options.passes.communities == Communities::Usual
}

/// The MED an external peer is sent: the one export policy set, never a
/// received one (RFC 4271 §5.1.4); but for a client of a route server, to which
/// "this attribute SHOULD be propagated" (RFC 7947 §2.2.3).
fn sent_med(attrs: &AttrSet, to: &PeerInfo) -> Option<u32> {
    let passes = to.options.is_client() || to.options.passes.med;
    (attrs.med()).filter(|_| attrs.marks().med || passes)
}

/// The `LOCAL_PREF` an external peer is sent, if the configuration has it be told (RFC 4271
/// §5.1.5 has it not be): none for a route of our own that policy has given none, of which
/// [`Extra::source`](crate::Extra::source) speaks.
fn passed_local_pref(attrs: &AttrSet, to: &PeerInfo) -> Option<u32> {
    let is_own = attrs.extra().is_some_and(|e| e.source.is_some());
    let default = (!is_own).then_some(DEFAULT_LOCAL_PREF);
    (attrs.local_pref().or(default)).filter(|_| to.options.passes.local_pref)
}

/// `next_hop` with the link-local address that goes with it to `to`. RFC 2545
/// §3: "The link-local address shall be included in the Next Hop field if and
/// only if the BGP speaker shares a common subnet with the entity identified
/// by the global IPv6 address ... and the peer the route is being advertised
/// to." Where that entity is us, the kernel's table says whether we do
/// ([`crate::SessionOptions::link_local`]). Where it is another, the one that it came with
/// stays only if `is_given`: then it is on the link of `to` ([`crate::third_party`]).
///
/// One that has no global address, as ours on a session between link-local addresses, goes as
/// [`LinkLocalFormat`] says.
fn with_link_local(
    family: AddressFamily,
    next_hop: NextHop,
    is_given: bool,
    to: &PeerInfo,
) -> NextHop {
    let NextHop::Ipv6 { global, link_local } = next_hop else {
        return next_hop;
    };
    if scope::is_scoped(global.into()) {
        let raw = scope::raw_v6(global);
        let (global, link_local) = match to.options.link_local_format {
            LinkLocalFormat::Double => (raw, Some(raw)),
            LinkLocalFormat::Native => (Ipv6Addr::UNSPECIFIED, Some(raw)),
            LinkLocalFormat::Single => (raw, None),
        };
        return NextHop::Ipv6 { global, link_local };
    }
    let is_ours = to.our_addr(family) == IpAddr::V6(global);
    let with = if is_ours {
        to.options.link_local
    } else {
        link_local.filter(|_| is_given)
    };
    NextHop::Ipv6 {
        global,
        link_local: with,
    }
}

/// The next hop that [`rewrite`] gives a route with `attrs`.
///
/// For a family that the session address does not belong to, ours is another
/// ([`PeerInfo::our_addr`]).
fn sent_next_hop(family: AddressFamily, attrs: &AttrSet, to: &PeerInfo) -> NextHop {
    let forward = attrs.marks().forward;
    let own = own_next_hop(family, to).filter(|_| !keeps_next_hop(family, forward, to));
    let is_given = forward == Forward::Given;
    with_link_local(family, own.unwrap_or(attrs.next_hop()), is_given, to)
}

/// The Partial bits of what `to` is sent of `attrs`: none for the extended communities if none
/// of them goes there. An Only to Customer attribute of ours has none either.
fn sent_partial(attrs: &AttrSet, to: &PeerInfo) -> Partial {
    let partial = attrs.partial();
    let all = to.kind != PeerKind::External || tells_all(to);
    if all || !partial.has(code::EXTENDED_COMMUNITIES) {
        return partial;
    }
    let any = (attrs.ext_communities()).any(ExtendedCommunity::is_transitive);
    Partial::those(|c| partial.has(c) && (any || c != code::EXTENDED_COMMUNITIES))
}

/// Whether [`rewrite`] makes `a` and `b` the same for `to`, worked out
/// without making either: what the session overwrites or drops is not
/// compared. When true the rewrites are equal, so the peer needs no new
/// UPDATE; it may be false for some equal rewrites, which only costs a
/// redundant one. `us` is our AS.
///
/// Time: O(a), a the size of the attributes.
#[must_use]
pub fn same_rewrite(
    us: Ases,
    family: AddressFamily,
    a: &AttrSet,
    b: &AttrSet,
    to: &PeerInfo,
) -> bool {
    let kept = a.origin() == b.origin()
        && a.as_path() == b.as_path()
        && a.atomic_aggregate() == b.atomic_aggregate()
        && a.aggregator() == b.aggregator()
        && a.communities().eq(b.communities())
        && a.large_communities().eq(b.large_communities())
        && a.unknown() == b.unknown()
        && sent_partial(a, to) == sent_partial(b, to)
        && (family.is_unicast() && !to.options.edge.labels(family)
            || a.nlri_rest() == b.nlri_rest())
        && (!to.options.aigp || a.aigp() == b.aigp())
        // What came of checking the path is not sent (RFC 8205 §4.1).
        && (!bgpsec::sends(family, to)
            || a.signed().map(|s| &s.path) == b.signed().map(|s| &s.path))
        && only_to_customer(us, a, to) == only_to_customer(us, b, to)
        && sent_next_hop(family, a, to) == sent_next_hop(family, b, to);
    kept && match to.kind {
        PeerKind::External => {
            let all = tells_all(to);
            let transitive = |x: &ExtendedCommunity| all || x.is_transitive();
            sent_med(a, to) == sent_med(b, to)
                && passed_local_pref(a, to) == passed_local_pref(b, to)
                && a.ext_communities()
                    .filter(transitive)
                    .eq(b.ext_communities().filter(transitive))
        }
        PeerKind::Internal | PeerKind::Confederation => {
            a.med() == b.med()
                && (to.reflector.is_none() || a.reflection() == b.reflection())
                && a.ext_communities().eq(b.ext_communities())
                && a.local_pref().unwrap_or(DEFAULT_LOCAL_PREF)
                    == b.local_pref().unwrap_or(DEFAULT_LOCAL_PREF)
        }
    }
}

/// Routes that are not advertised, as their attributes leave no room for one in a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsent {
    /// The first of them.
    pub first: Prefix,
    /// How many there are.
    pub routes: usize,
    /// Why the first was not.
    pub error: EncodeError,
}

/// A [`Batch`] in messages.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Encoded {
    /// The framed UPDATEs.
    pub messages: Vec<Vec<u8>>,
    /// The routes that they withdraw for want of room, if there are any (RFC 4271 §9.2).
    pub unsent: Option<Unsent>,
}

/// Announcements and withdrawals for one peer and family, grouped so that
/// routes with equal attributes share an UPDATE (RFC 4271 §9.2).
#[derive(Debug, Default)]
pub struct Batch {
    /// Prefixes to withdraw.
    pub withdraw: Vec<Prefix>,
    /// Prefixes to announce, per attribute set, in the order the sets
    /// were first announced.
    announce: Vec<(Arc<AttrSet>, Vec<Prefix>)>,
    /// The position of each set in `announce`, by its address. A full
    /// table sent to a new peer has tens of thousands of sets, too many to
    /// search for every prefix. The batch holds every set it indexes, so
    /// no address is reused while it is in here.
    index: HashMap<usize, usize>,
    /// The Path Identifiers of `withdraw`, one each (RFC 7911 §3); empty
    /// unless the batch is for a peer sent paths with identifiers, so a
    /// batch for any other peer costs nothing for them.
    withdraw_ids: Vec<PathId>,
    /// The identifiers of the prefixes of each entry of `announce`; empty
    /// likewise.
    announce_ids: Vec<Vec<PathId>>,
    /// Empty lists of prefixes that sets had here before, for others.
    spare: Vec<Vec<Prefix>>,
}

/// How many lists of prefixes a batch keeps for the next, and for how many prefixes each.
const SPARE: usize = 64;

/// The octets of what a batch announces, about, followed as it grows.
#[derive(Debug, Default)]
pub(crate) struct Octets {
    sets: usize,
    octets: usize,
}

impl Octets {
    /// Those of `batch`, which is the one asked of before, or one that is empty.
    ///
    /// Time: O(n), n the sets that came to it since.
    pub(crate) fn of(&mut self, batch: &Batch) -> usize {
        let new = batch.announce.get(self.sets..).unwrap_or_default();
        self.octets += new.iter().map(|(a, _)| a.octets()).sum::<usize>();
        self.sets = batch.announce.len();
        self.octets
    }
}

impl Batch {
    /// Record an announcement.
    ///
    /// Time: O(1) amortized.
    pub fn announce(&mut self, attrs: &Arc<AttrSet>, prefix: Prefix) {
        // The prefixes of an UPDATE share a set: try the last one first.
        if let Some((last, prefixes)) = self.announce.last_mut()
            && Arc::ptr_eq(last, attrs)
        {
            prefixes.push(prefix);
            return;
        }
        match self.index.entry(Arc::as_ptr(attrs).addr()) {
            Entry::Occupied(e) => self.announce[*e.get()].1.push(prefix),
            Entry::Vacant(e) => {
                e.insert(self.announce.len());
                let mut prefixes = self.spare.pop().unwrap_or_default();
                prefixes.push(prefix);
                self.announce.push((Arc::clone(attrs), prefixes));
            }
        }
    }

    /// Record the announcement of path `id` of `prefix` (RFC 7911 §3).
    /// A batch takes either these or [`Batch::announce`], not both.
    ///
    /// Time: O(1) amortized.
    pub fn announce_path(&mut self, attrs: &Arc<AttrSet>, prefix: Prefix, id: PathId) {
        let at = match self.index.entry(Arc::as_ptr(attrs).addr()) {
            Entry::Occupied(e) => *e.get(),
            Entry::Vacant(e) => {
                e.insert(self.announce.len());
                self.announce.push((Arc::clone(attrs), Vec::new()));
                self.announce.len() - 1
            }
        };
        self.announce[at].1.push(prefix);
        if self.announce_ids.len() <= at {
            self.announce_ids.resize_with(at + 1, Vec::new);
        }
        self.announce_ids[at].push(id);
    }

    /// Record the withdrawal of path `id` of `prefix` (RFC 7911 §3). A
    /// batch takes either these or plain withdrawals.
    ///
    /// Time: O(1).
    pub fn withdraw_path(&mut self, prefix: Prefix, id: PathId) {
        self.withdraw.push(prefix);
        self.withdraw_ids.push(id);
    }

    /// Leave out of the batch what the peer may not be sent: with those in
    /// `sent`, by prefix and Path Identifier, it has at most `max` routes.
    /// What it has is withdrawn and replaced all the same, and a withdrawal
    /// makes room, as it goes out first. A route it was not sent needs no
    /// withdrawal, unless `renewed`: then it may have routes that `sent` does
    /// not tell of, and those left out are withdrawn. Whether any was.
    ///
    /// Time: O(n), n the routes of the batch.
    pub(crate) fn hold_to(
        &mut self,
        sent: &mut HashSet<(Prefix, u32)>,
        max: usize,
        renewed: bool,
    ) -> bool {
        let id_at = |ids: &[PathId], k: usize| ids.get(k).map_or(0, |i| i.0);
        let (withdraw, ids) = (
            std::mem::take(&mut self.withdraw),
            std::mem::take(&mut self.withdraw_ids),
        );
        for (k, prefix) in withdraw.into_iter().enumerate() {
            if sent.remove(&(prefix, id_at(&ids, k))) || renewed {
                self.withdraw.push(prefix);
                self.withdraw_ids.extend(ids.get(k));
            }
        }
        let mut held_back = false;
        for (n, (_, prefixes)) in self.announce.iter_mut().enumerate() {
            let ids = self.announce_ids.get_mut(n).map(std::mem::take);
            let ids = ids.unwrap_or_default();
            for (k, prefix) in std::mem::take(prefixes).into_iter().enumerate() {
                let route = (prefix, id_at(&ids, k));
                if sent.contains(&route) || sent.len() < max {
                    sent.insert(route);
                    prefixes.push(prefix);
                    if let Some(id) = ids.get(k) {
                        self.announce_ids[n].push(*id);
                    }
                    continue;
                }
                held_back = true;
                if renewed {
                    self.withdraw.push(prefix);
                    self.withdraw_ids.extend(ids.get(k));
                }
            }
        }
        held_back
    }

    /// Empty the batch, giving back the sets it announced.
    ///
    /// Time: O(1), and each set O(1).
    pub fn take_sets(&mut self) -> impl Iterator<Item = Arc<AttrSet>> + '_ {
        self.withdraw.clear();
        self.withdraw_ids.clear();
        self.announce_ids.clear();
        self.index.clear();
        let spare = &mut self.spare;
        self.announce.drain(..).map(|(a, mut prefixes)| {
            if spare.len() < SPARE && prefixes.capacity() <= SPARE {
                prefixes.clear();
                spare.push(prefixes);
            }
            a
        })
    }

    /// Whether nothing is queued.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.withdraw.is_empty() && self.announce.is_empty()
    }

    /// Encode as framed UPDATE messages no longer than the peer allows.
    /// The announced sets are as the export policy left them; each is
    /// given the session rewrite (RFC 4271 §5.1, [`rewrite`]) here, once
    /// for all its prefixes. `us` is our AS. Routes that no message has room for
    /// are withdrawn instead, and the others sent all the same.
    ///
    /// # Errors
    /// [`EncodeError`] if a withdrawal cannot be encoded, which none is known not to be.
    ///
    /// Time: O(n), n the octets sent.
    pub fn encode(
        &self,
        us: Ases,
        family: AddressFamily,
        to: &PeerInfo,
        names: &Names,
    ) -> Result<Encoded, EncodeError> {
        #[cfg(feature = "profiling")]
        let _span = bgpfc_prof::Timer::start(&bgpfc_prof::metrics::ADJ_RIB_OUT_BUILD);
        // RFC 7911 §5: the extended NLRI encoding for a family the peer is
        // sent several paths of, and only then.
        let with_ids = to.path_limit(family).is_some();
        let edge = to.options.edge;
        let ctx = EncodeContext {
            four_octet_as: to.four_octet_as,
            // RFC 8950 §4; export already keeps such routes from a peer
            // without it, and the encoder refuses them as well.
            extended_next_hop: to.extended_next_hop.contains(&edge.outer(family)),
            add_path: add_path(family, with_ids),
        };
        let max = to.max_message_len();
        self.encode_with(
            edge.outer(family),
            ctx,
            (max, max),
            names,
            |attrs| {
                let mut attrs = rewrite(us, family, attrs, to);
                if let (Edge::Vpn, Some(vrf)) = (edge, names.vrf()) {
                    vrf.export(&mut attrs, family.afi, to.local_addr);
                }
                attrs
            },
            PathAttrs::into_update,
        )
    }

    /// Encode as framed UPDATE messages that say what the routes are,
    /// without the session rewrite: with four-octet AS numbers, and with
    /// Path Identifiers if the batch has them. No longer than 4096 octets,
    /// but for attributes that take more.
    ///
    /// # Errors
    /// As [`Batch::encode`].
    ///
    /// Time: O(n), n the octets sent.
    pub fn describe(&self, family: AddressFamily, names: &Names) -> Result<Encoded, EncodeError> {
        let with_ids = !(self.withdraw_ids.is_empty() && self.announce_ids.is_empty());
        let ctx = EncodeContext {
            four_octet_as: true,
            extended_next_hop: true,
            add_path: add_path(family, with_ids),
        };
        // RFC 4271 §4.1, and RFC 8654 §4 for the rest.
        self.encode_with(
            family,
            ctx,
            (4096, 65_535),
            names,
            AttrSet::unpack,
            PathAttrs::into_description,
        )
    }

    /// Encode as framed UPDATE messages as `ctx` says, each no longer than
    /// the first of `max`, or than the second where attributes leave no
    /// room in the first. Each set goes through `prepare` once, for all its
    /// prefixes, and `build` puts it in a message.
    fn encode_with(
        &self,
        family: AddressFamily,
        ctx: EncodeContext,
        max: (usize, usize),
        names: &Names,
        prepare: impl Fn(&AttrSet) -> PathAttrs,
        build: impl Fn(PathAttrs, AddressFamily, Vec<Prefix>) -> UpdateMessage,
    ) -> Result<Encoded, EncodeError> {
        let form = Form {
            family,
            ctx,
            max_body: max.0 - HEADER_LEN,
            largest: max.1 - HEADER_LEN,
            names,
        };
        let mut out = Encoded::default();
        form.withdraw(&self.withdraw, &self.withdraw_ids, &mut out.messages)?;
        for (n, (attrs, prefixes)) in self.announce.iter().enumerate() {
            let before = out.messages.len();
            let mut done = self.announcements(n, prepare(attrs), &form, &build, &mut out.messages);
            if done.is_err() {
                // RFC 8654 §4: "the speaker SHOULD try to reduce the outgoing message size by
                // removing attributes eligible under the "attribute discard" approach of
                // [RFC7606]."
                let mut less = prepare(attrs);
                if less.discard() {
                    out.messages.truncate(before);
                    done = self.announcements(n, less, &form, &build, &mut out.messages);
                }
            }
            let Err(error) = done else {
                continue;
            };
            // RFC 4271 §9.2: "If, due to the limits on the maximum size of an UPDATE
            // message [...], a single route doesn't fit into the message, the BGP speaker
            // MUST not advertise the route to its peers and MAY choose to log an error
            // locally." RFC 8654 §4: "Additionally, if the NLRI was previously advertised to
            // that peer, it must be withdrawn from service". A withdrawal of what it never
            // had does nothing.
            out.messages.truncate(before);
            let ids = self.announce_ids.get(n).map_or(&[][..], Vec::as_slice);
            form.withdraw(prefixes, ids, &mut out.messages)?;
            let Some(first) = prefixes.first() else {
                continue;
            };
            let unsent = out.unsent.get_or_insert(Unsent {
                first: *first,
                routes: 0,
                error,
            });
            unsent.routes += prefixes.len();
        }
        Ok(out)
    }

    /// The messages that announce the prefixes of entry `n` with `attrs`.
    fn announcements(
        &self,
        n: usize,
        mut attrs: PathAttrs,
        form: &Form<'_>,
        build: &impl Fn(PathAttrs, AddressFamily, Vec<Prefix>) -> UpdateMessage,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), EncodeError> {
        let (family, ctx, names) = (form.family, &form.ctx, form.names);
        let (with_ids, extra) = (form.with_ids(), form.extra());
        let prefixes = &self.announce[n].1;
        // Size the attributes once, then fill each message with as many prefixes as fit.
        // An IPv6 prefix with a Path Identifier, or what the family has.
        let longest = prefixes
            .iter()
            .map(|p| names.wire_len(*p, attrs.nlri_rest.len()));
        let longest = longest.max();
        let least = extra.max(PATH_ID_OCTETS) + longest.unwrap_or(0).max(17);
        let room = |empty: usize, signed: bool| {
            // The signature that is still to be made.
            let more = if signed { LONGEST_SIGNATURE } else { 0 };
            [form.max_body, form.largest]
                .into_iter()
                .filter_map(|max| max.checked_sub(empty + ANNOUNCE_OVERHEAD + more))
                .find(|room| *room >= least)
        };
        let too_long = |len| EncodeError::TooLong {
            what: "path attributes",
            len,
            max: form.largest,
        };
        // Nearly every route: nothing differs but the prefixes, and no attribute is
        // one to be left out.
        let plain = Codec::of(family).is_none()
            && attrs.signed.is_none()
            && attrs.unknown_value(link_state::ATTRIBUTE).is_none();
        if plain {
            let template = build(attrs, family, Vec::new()).template(ctx)?;
            let len = template.body_len();
            let room = room(len, false).ok_or_else(|| too_long(len))?;
            return self.fill(n, &template, room, (family, with_ids), names, out);
        }
        let mut empty = build(attrs.clone(), family, Vec::new()).encode(ctx)?.len();
        // RFC 9552 §5.3: a Propagator that finds a message too long "MUST
        // first discard the BGP-LS Attribute".
        // RFC 8205 §4.1 has RFC 4271 §9.2 followed; the route without signatures is
        // better than none.
        let signed = attrs.signed.is_some();
        if room(empty, signed).is_none()
            && (attrs.remove_unknown(link_state::ATTRIBUTE) || attrs.signed.take().is_some())
        {
            empty = build(attrs.clone(), family, Vec::new()).encode(ctx)?.len();
        }
        let signed = attrs.signed.is_some();
        let room = room(empty, signed).ok_or_else(|| too_long(empty))?;
        // RFC 8205 §4.1: "A BGPsec UPDATE message MUST advertise a route to only a single
        // prefix."
        let ranges: Vec<_> = if signed {
            (0..prefixes.len()).map(|i| i..i + 1).collect()
        } else {
            chunks(prefixes, room, extra, attrs.nlri_rest.len(), names).collect()
        };
        for range in ranges {
            let chunk = prefixes[range.clone()].to_vec();
            let mut m = if with_ids {
                let ids = self.ids(n, range, family)?;
                add_paths(build(attrs.clone(), family, chunk), ids.to_vec())
            } else {
                build(attrs.clone(), family, chunk)
            };
            names.write(&mut m, &attrs.nlri_rest);
            out.push(m.frame(ctx)?);
        }
        Ok(())
    }

    /// The messages for the prefixes of entry `n`, IP prefixes of `family`, with
    /// `room` for them in each.
    fn fill(
        &self,
        n: usize,
        template: &Template,
        room: usize,
        (family, with_ids): (AddressFamily, bool),
        names: &Names,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), EncodeError> {
        let prefixes = &self.announce[n].1;
        let extra = if with_ids { PATH_ID_OCTETS } else { 0 };
        for range in chunks(prefixes, room, extra, 0, names) {
            let ids = if with_ids {
                self.ids(n, range.clone(), family)?
            } else {
                &[]
            };
            out.push(template.announce(&prefixes[range], ids)?);
        }
        Ok(())
    }

    /// The Path Identifiers of the prefixes at `range` of entry `n`.
    fn ids(
        &self,
        n: usize,
        range: Range<usize>,
        family: AddressFamily,
    ) -> Result<&[PathId], EncodeError> {
        let ids = self.announce_ids.get(n).and_then(|v| v.get(range));
        ids.ok_or(EncodeError::PathIdsMissing(family))
    }
}

/// How the messages of a batch are to be.
struct Form<'a> {
    family: AddressFamily,
    ctx: EncodeContext,
    /// Octets a body may have.
    max_body: usize,
    /// Those it may where attributes leave no room in that.
    largest: usize,
    names: &'a Names,
}

impl Form<'_> {
    fn with_ids(&self) -> bool {
        self.ctx.add_path.contains(self.family)
    }

    /// Octets that a prefix takes more than by itself: RFC 7911 §3 has four.
    fn extra(&self) -> usize {
        let id = if self.with_ids() { PATH_ID_OCTETS } else { 0 };
        id + self.names.more_octets(self.family)
    }

    /// The messages that withdraw `prefixes`, with the Path Identifiers `ids`.
    fn withdraw(
        &self,
        prefixes: &[Prefix],
        ids: &[PathId],
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), EncodeError> {
        let room = self.max_body - WITHDRAW_OVERHEAD;
        for range in chunks(prefixes, room, self.extra(), 0, self.names) {
            let withdrawn = prefixes[range.clone()].to_vec();
            let ids = if self.with_ids() {
                let ids = ids.get(range);
                Some(
                    ids.ok_or(EncodeError::PathIdsMissing(self.family))?
                        .to_vec(),
                )
            } else {
                None
            };
            let mut m = withdrawal(self.family, withdrawn, ids);
            self.names.write(&mut m, &[]);
            out.push(m.frame(&self.ctx)?);
        }
        Ok(())
    }
}

/// The UPDATE that withdraws the routes of `family` to `withdrawn`, with the
/// Path Identifiers `ids` if it has them.
fn withdrawal(
    family: AddressFamily,
    withdrawn: Vec<Prefix>,
    ids: Option<Vec<PathId>>,
) -> UpdateMessage {
    let with_ids = ids.is_some();
    let mut m = UpdateMessage::default();
    let mut path_ids = PathIds::default();
    if family == AddressFamily::IPV4_UNICAST {
        m.withdrawn = withdrawn;
        path_ids.withdrawn = ids.unwrap_or_default();
    } else {
        m.mp_unreach = Some(MpUnreach {
            family,
            withdrawn,
            objects: Objects::default(),
        });
        path_ids.mp_unreach = ids.unwrap_or_default();
    }
    m.path_ids = with_ids.then(|| Box::new(path_ids));
    m
}

/// The families with Path Identifiers: `family` if `with_ids`, or none.
fn add_path(family: AddressFamily, with_ids: bool) -> AddPathFamilies {
    if with_ids {
        AddPathFamilies::of(&[family])
    } else {
        AddPathFamilies::NONE
    }
}

/// Octets a Path Identifier adds to a prefix (RFC 7911 §3).
const PATH_ID_OCTETS: usize = 4;

/// Octets the withdrawn-routes / `MP_UNREACH_NLRI` framing may add beyond
/// the prefixes: the length fields and the attribute header.
const WITHDRAW_OVERHEAD: usize = 16;

/// Octets an `MP_REACH_NLRI` grows by when its length field becomes
/// extended, plus slack.
const ANNOUNCE_OVERHEAD: usize = 8;

/// Split `prefixes` into runs, as index ranges, whose encoded size stays
/// within `room`, each prefix taking `extra` octets more than it would
/// plain (a Path Identifier), and `rest` for what is said of it beside the
/// destination.
fn chunks(
    prefixes: &[Prefix],
    room: usize,
    extra: usize,
    rest: usize,
    names: &Names,
) -> impl Iterator<Item = Range<usize>> {
    let mut start = 0;
    std::iter::from_fn(move || {
        let mut left = room;
        // One goes in whatever its size.
        let fits = |p: &&Prefix| {
            let first = left == room;
            let len = extra + names.wire_len(**p, rest);
            let fits = len <= left || first;
            left = left.saturating_sub(len);
            fits
        };
        let n = prefixes[start..].iter().take_while(fits).count();
        start += n;
        (n > 0).then(|| start - n..start)
    })
}
