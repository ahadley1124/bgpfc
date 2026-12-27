//! Whom a neighbor is told to send the packets for a route to, where that need not be this
//! router (RFC 4271 §5.1.3): the "third party" next hops of our own configuration language. A
//! file in BIRD's language says the same with its channels, which `bgpfc-policy` runs.

use bgpfc_wire::mp::NextHop;
use bgpfc_wire::scope;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::update::PeerKind;

use crate::attrs::{Forward, PathAttrs};
use crate::edge::Edge;
use crate::export::{Source, keeps_next_hop, own_next_hop};
use crate::local::{self, LocalSource};
use crate::store::Route;
use crate::{Egress, PeerInfo};

/// The routes that a neighbor is told to send the packets for to us, whoever the next hop is.
///
/// RFC 4271 §5.1.3: "A BGP speaker MUST be able to support the disabling advertisement of
/// third party `NEXT_HOP` attributes in order to handle imperfectly bridged media."
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NextHopSelf {
    /// None but those that nobody else can be told of.
    #[default]
    No,
    /// All.
    All,
    /// Those of external neighbors, and of others in our confederation.
    External,
    /// Those of internal neighbors.
    Internal,
}

impl NextHopSelf {
    fn is_for(self, from: PeerKind) -> bool {
        match self {
            NextHopSelf::No => false,
            NextHopSelf::All => true,
            NextHopSelf::External => from != PeerKind::Internal,
            NextHopSelf::Internal => from == PeerKind::Internal,
        }
    }
}

/// The next hop that `to` is told of for the route `best`, of which export policy made
/// `changed` if anything, where it is another than the one that the session gives it by
/// itself; and whether that is to stay, whatever the session would have there. A file in
/// BIRD's language says `in_bird` who that is, but for what is link-local.
///
/// Time: O(1).
pub(crate) fn told(
    (family, source, in_bird): (AddressFamily, Source, bool),
    best: &Route,
    changed: Option<&PathAttrs>,
    egress: &Egress<'_>,
    to: &PeerInfo,
) -> Option<(NextHop, Forward)> {
    if to.options.edge == Edge::Vpn {
        return None;
    }
    let named = if in_bird {
        None
    } else {
        named((family, source), best, changed, egress, to)
    };
    let (next_hop, forward) = named.unwrap_or_else(|| {
        let own = (best.attrs.next_hop(), best.attrs.forward());
        changed.map_or(own, |a| (a.next_hop, a.marks.forward))
    });
    link_local((family, next_hop, forward), egress, to).or(named)
}

/// What becomes of a next hop that is link-local, or has such an address with it.
///
/// RFC 2545 §3: "The link-local address shall be included in the Next Hop field if and only if
/// the BGP speaker shares a common subnet with the entity identified by the global IPv6 address
/// carried in the Network Address of Next Hop field and the peer the route is being advertised
/// to." What came over the link that `to` is on is there.
fn link_local(
    (family, next_hop, forward): (AddressFamily, NextHop, Forward),
    egress: &Egress<'_>,
    to: &PeerInfo,
) -> Option<(NextHop, Forward)> {
    let NextHop::Ipv6 { global, link_local } = next_hop else {
        return None;
    };
    let alone = scope::is_scoped(global.into());
    if !alone && link_local.is_none() || !keeps_next_hop(family, forward, to) {
        return None;
    }
    let ours = own_next_hop(family, to);
    match forward {
        _ if egress.on_link || egress.same_link && !alone => Some((next_hop, Forward::Given)),
        // Nobody else could use it, and an internal neighbor is not known to be there.
        // NOTE(interop): so does BIRD, though RFC 4271 §5.1.3 1) has an internal neighbor told of
        // the next hop as it is by default ("SHOULD NOT").
        _ if alone => ours.map(|ours| (ours, Forward::NextHop)),
        Forward::Given => Some((
            NextHop::Ipv6 {
                global,
                link_local: None,
            },
            Forward::Given,
        )),
        // The session leaves it out (`export::rewrite`).
        _ => None,
    }
}

/// The next hop that our own language has `to` told of.
///
/// Time: O(1).
fn named(
    (family, source): (AddressFamily, Source),
    best: &Route,
    changed: Option<&PathAttrs>,
    egress: &Egress<'_>,
    to: &PeerInfo,
) -> Option<(NextHop, Forward)> {
    let near = to.kind != PeerKind::External || egress.on_link;
    let on = to.options.next_hop_self;
    let is_own = LocalSource::of(source.peer).is_some();
    // §5.1.3 2), below.
    let given = to.kind == PeerKind::External && near && !to.options.is_client();
    if !is_own && !given && !on.is_for(source.kind) {
        return None;
    }
    let (next_hop, marks) = (best.attrs.next_hop(), best.attrs.marks());
    // What policy says goes first, and nobody else gets the packets of a route whose traffic
    // we drop.
    let is_said = changed.is_some_and(|a| {
        a.marks.next_hop || a.marks.forward != marks.forward || a.next_hop != next_hop
    });
    if is_said {
        return None;
    }
    if is_own {
        // RFC 4271 §5.1.3 1): "When announcing a locally-originated route to an internal peer,
        // the BGP speaker SHOULD use the interface address of the router through which the
        // announced network is reachable for the speaker as the `NEXT_HOP`"; 2) has the same
        // for an external one that "shares a common subnet with this address".
        let gateway = egress.gateway.filter(|g| {
            marks.forward == Forward::Kernel
                && near
                && on != NextHopSelf::All
                && !scope::is_scoped(*g)
        })?;
        let gateway = local::next_hop(gateway);
        return (to.takes_next_hop(family, &gateway)).then_some((gateway, Forward::Given));
    }
    if marks.forward != Forward::NextHop {
        return None;
    }
    if on.is_for(source.kind) {
        // An external neighbor is told of us by itself, unless we are a route server for it.
        return own_next_hop(family, to).map(|ours| (ours, Forward::NextHop));
    }
    // §5.1.3 2): "the speaker can use an IP address of any adjacent router (known from the
    // received `NEXT_HOP` attribute) that the speaker itself uses for local route calculation in
    // the `NEXT_HOP` attribute, provided that peer X shares a common subnet with this address."
    (given && to.takes_next_hop(family, &next_hop)).then_some((next_hop, Forward::Given))
}
