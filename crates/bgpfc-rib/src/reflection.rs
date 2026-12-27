//! Route reflection: which internal peers' routes go to which others, and
//! the two attributes that keep reflected routes from looping.
//!
//! Implements: RFC 4456 §6 (what a route reflector sends to whom), §7 (the
//! cluster), §8 (`ORIGINATOR_ID` and `CLUSTER_LIST`, and the routes
//! ignored for them), §10 (what a reflector leaves alone). The change to
//! route selection of §9 is in [`decision`](crate::decision).
//!
//! A router that is no reflector does the receiving half all the same: it
//! ignores its own routes when a reflector sends them back, and compares
//! routes by who originated them.

use bgpfc_wire::types::{ClusterId, RouterId};
use bgpfc_wire::update::PeerKind;

use crate::Loop;
use crate::attr_set::AttrSet;
use crate::attrs::PathAttrs;
use crate::export::Source;
use crate::peer::PeerInfo;

/// Where a route entered the AS and the clusters it was reflected through
/// (RFC 4456 §8). The two are kept together, out of line: only routes from
/// internal peers have them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Reflection {
    /// `ORIGINATOR_ID`: "the BGP Identifier of the originator of the route
    /// in the local AS". On a route reflector it is there on every route
    /// from an internal peer, the peer's own identifier where the route
    /// came without the attribute: what it is sent with if it is reflected.
    /// `None` otherwise for a route that came with a `CLUSTER_LIST` alone.
    pub originator: Option<RouterId>,
    /// `CLUSTER_LIST`, the last cluster first; empty if the route came
    /// without the attribute.
    pub clusters: Box<[ClusterId]>,
    /// The cluster of the client that it came from, of which it says nothing itself: it is added
    /// when the route is reflected.
    pub from: Option<ClusterId>,
}

/// What a route reflector is to an internal peer (RFC 4456 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reflector {
    /// The `CLUSTER_ID` (RFC 4456 §7) of the cluster that the peer is a client in; not used with
    /// a non-client.
    pub cluster_id: ClusterId,
    /// Our BGP Identifier.
    pub router_id: RouterId,
    /// The peer is a client of ours; a non-client otherwise.
    pub client: bool,
    /// Routes of one client go to the others (RFC 4456 §6). Off where the
    /// clients are fully meshed and have them already.
    pub client_to_client: bool,
}

/// Whether a route from `source` may go to `to` as far as RFC 4271 §9.2 and
/// RFC 4456 §6 are concerned. Internal to internal only by reflection:
///
/// - from a client: "Reflect to all the Non-Client peers and also to the
///   Client peers";
/// - from a non-client: "Reflect to all the Clients".
#[must_use]
pub fn redistributes(source: Source, to: &PeerInfo) -> bool {
    if source.kind != PeerKind::Internal || to.kind != PeerKind::Internal {
        return true;
    }
    match to.reflector {
        Some(r) if source.client && r.client => r.client_to_client,
        Some(r) => source.client || r.client,
        None => false,
    }
}

/// Whether a route from `source` is reflected on its way to `to`.
#[must_use]
pub fn reflected(source: Source, to: &PeerInfo) -> bool {
    source.kind == PeerKind::Internal && to.kind == PeerKind::Internal
}

/// Give a route received from `from` the `ORIGINATOR_ID` it is reflected
/// with, if we are a reflector: "it will be created by an RR in reflecting
/// a route", with the identifier of the peer it came from, but not "if one
/// already exists" (RFC 4456 §8).
pub(crate) fn receive(from: &PeerInfo, attrs: &mut PathAttrs) {
    if let Some(us) = from.reflector {
        let r = attrs.reflection.get_or_insert_default();
        r.originator.get_or_insert(from.router_id);
        r.from = us.client.then_some(us.cluster_id);
    }
}

/// What says that a route received from `from` has been here before, if it
/// has (RFC 4456 §8): its `ORIGINATOR_ID` is ours (`local_id`), so we brought it into the AS,
/// or it is a client and its `CLUSTER_LIST` has our `CLUSTER_ID`. Only a reflector has a
/// `CLUSTER_ID`: a client may well have a router ID that an operator gave a cluster.
///
/// NOTE(interop): §8 has the latter ignored whoever sent it ("SHOULD"). As with BIRD one from a
/// non-client, such as another reflector of our cluster, is used, and kept from the clients
/// ([`is_for`]): they had it from the other.
pub(crate) fn looped(local_id: Option<RouterId>, from: &PeerInfo, attrs: &AttrSet) -> Option<Loop> {
    let r = attrs.reflection()?;
    if r.originator.is_some() && r.originator == local_id {
        return Some(Loop::Originator);
    }
    from.reflector
        .is_some_and(|us| us.client && r.clusters.contains(&us.cluster_id))
        .then_some(Loop::Cluster)
}

/// Whether a route with `attrs` that would be reflected to `to` may be: RFC 4456 §8 has none
/// reflected without an `ORIGINATOR_ID`, and none goes to a client that has been in our cluster
/// already ([`looped`]).
///
/// Time: O(n), n the length of its `CLUSTER_LIST`.
pub(crate) fn is_for(attrs: &AttrSet, to: &PeerInfo) -> bool {
    let been = |r: &Reflection| {
        (to.reflector).is_some_and(|us| us.client && r.clusters.contains(&us.cluster_id))
    };
    attrs.reflection().is_some_and(|r| !been(r))
}

/// What `reflection` becomes on the way to `to`: "When an RR reflects a
/// route, it MUST prepend the local `CLUSTER_ID` to the `CLUSTER_LIST`" (RFC
/// 4456 §8). Neither attribute leaves the AS: an external peer is no
/// reflector's peer.
///
/// NOTE(interop): clients may be of several clusters of ours, of which RFC 4456 does not speak. As
/// with BIRD, a route goes first through that of the client that it is from, and then through that
/// of the client that it is for, if that is another one.
pub(crate) fn send(reflection: Option<Box<Reflection>>, to: &PeerInfo) -> Option<Box<Reflection>> {
    let (mut r, us) = (reflection?, to.reflector?);
    let to = us.client.then_some(us.cluster_id);
    let from = r.from.take();
    let last = to.filter(|_| to != from);
    r.clusters = (last.into_iter().chain(from))
        .chain(r.clusters.iter().copied())
        .collect();
    Some(r)
}

/// Undo what export policy made of the attributes a reflector leaves alone:
/// "when a RR reflects a route, it SHOULD NOT modify the following path
/// attributes: `NEXT_HOP`, `AS_PATH`, `LOCAL_PREF`, and MED. Their modification
/// could potentially result in routing loops" (RFC 4456 §10). `set next-hop
/// self all`, the operator's word that this router is in the forwarding
/// path of all its clients, is the exception. `ORIGINATOR_ID` and
/// `CLUSTER_LIST` are out of policy's reach altogether, as §10 has it.
pub(crate) fn keep(own: &AttrSet, policy: &mut PathAttrs) {
    if !policy.marks.next_hop {
        policy.next_hop = own.next_hop();
    }
    policy.as_path = own.as_path().to_owned();
    policy.local_pref = own.local_pref();
    policy.med = own.med();
}
