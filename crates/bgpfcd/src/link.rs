//! What becomes of a session over one link when that fails: with BIRD's `direct`, it ends as soon
//! as we have no address on the neighbor's network any more, and with `check link`, which BIRD
//! has on by itself, as soon as the interface has no carrier. RFC 4271 has the hold time for that
//! alone.
//!
//! The kernel thread ([`crate::kernel`]) follows the interfaces and their addresses, and tells the
//! peer threads through their handles.

use std::net::IpAddr;

use bgpfc_wire::prefix::Prefix;

use crate::coordinator::PeerTable;

/// What of the link a session goes over ends it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Watch {
    /// Nothing: it may go over several.
    #[default]
    Nothing,
    /// That we have no address on its network any more.
    Address,
    /// That, and that no interface with one has a carrier.
    Carrier,
}

/// Why a session cannot go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Loss {
    /// The neighbor is on no network of ours any more.
    Neighbor,
    /// The interface has no carrier.
    Carrier,
}

impl Loss {
    /// As BIRD says it.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Loss::Neighbor => "Neighbor lost",
            Loss::Carrier => "Link down",
        }
    }
}

/// The networks that interfaces have addresses in, each with whether the interface has a carrier.
pub(crate) type Networks = Vec<(Prefix, bool)>;

/// Whether `peer` is on one of `networks`, and with a carrier: by the longest that it is in.
///
/// Time: O(n), n the networks.
fn is_near(networks: &Networks, peer: IpAddr) -> Option<bool> {
    let its = networks.iter().filter(|(net, _)| net.covers(peer));
    let nearest = its.max_by_key(|(net, has_carrier)| (net.prefix_len(), *has_carrier));
    nearest.map(|(_, has_carrier)| *has_carrier)
}

/// What a session with `peer` that `watch` is for lost when `before` became `after`. A neighbor
/// that was not there before either is not lost: its session goes some other way.
fn loss(before: &Networks, after: &Networks, peer: IpAddr, watch: Watch) -> Option<Loss> {
    if watch == Watch::Nothing {
        return None;
    }
    match (is_near(before, peer)?, is_near(after, peer)) {
        (_, None) => Some(Loss::Neighbor),
        (true, Some(false)) if watch == Watch::Carrier => Some(Loss::Carrier),
        _ => None,
    }
}

/// Tell the threads of those of `peers` that lost their link when `before` became `after`, which
/// are the networks of the VRF with the interface `device`, or of all interfaces.
///
/// Time: O(p n), p the neighbors and n the networks, and nothing if they are the same.
pub(crate) fn changed(
    (peers, device): (&PeerTable, Option<&str>),
    before: &Networks,
    after: &Networks,
) {
    if before == after {
        return;
    }
    let Ok(peers) = peers.read() else { return };
    for (peer, handle) in peers.iter().filter(|p| p.1.device.as_deref() == device) {
        if let Some(loss) = loss(before, after, *peer, handle.watch()) {
            handle.link_failed(loss);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_neighbor_is_lost_with_its_network_or_the_carrier() {
        let net = |s: &str, up: bool| (s.parse::<Prefix>().unwrap(), up);
        let peer: IpAddr = "192.0.2.7".parse().unwrap();
        let up = vec![net("192.0.2.0/24", true), net("10.0.0.0/8", true)];
        let dark = vec![net("192.0.2.0/24", false), net("10.0.0.0/8", true)];
        let gone = vec![net("10.0.0.0/8", true)];
        let lost = |before: &Networks, after: &Networks| {
            [Watch::Nothing, Watch::Address, Watch::Carrier].map(|w| loss(before, after, peer, w))
        };
        let neighbor = Some(Loss::Neighbor);
        assert_eq!(lost(&up, &gone), [None, neighbor, neighbor]);
        assert_eq!(lost(&up, &dark), [None, None, Some(Loss::Carrier)]);
        assert_eq!(lost(&dark, &gone), [None, neighbor, neighbor]);
        // Nothing new, or good news.
        for (before, after) in [(&up, &up), (&dark, &dark), (&dark, &up), (&gone, &up)] {
            assert_eq!(lost(before, after), [None; 3]);
        }
        // Another interface on the same network will do.
        let both = vec![net("192.0.2.0/24", false), net("192.0.2.0/24", true)];
        assert_eq!(lost(&up, &both), [None; 3]);
        // The longest network is the one it is on.
        let wider = vec![net("192.0.0.0/16", true), net("192.0.2.0/24", false)];
        assert_eq!(lost(&up, &wider), [None, None, Some(Loss::Carrier)]);
    }
}
