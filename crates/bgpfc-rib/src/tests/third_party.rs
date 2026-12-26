//! Whose address a route is sent with (RFC 4271 §5.1.3): that of a router on the link that
//! the neighbor is on too, or ours.

use super::nexthop::{connected, table};
use super::*;
use crate::nexthop::{KernelRoute, Via};
use crate::peer::Link;
use crate::{NextHopSelf, Origination};

const NET: &str = "192.0.2.0/24";

/// Two external neighbors on one link, one on another, and an internal one on the first.
fn peers() -> [PeerInfo; 4] {
    let mut all = [
        peer("10.0.0.1", 65_001, 1),
        peer("10.0.0.2", 65_002, 2),
        peer("10.1.0.3", 65_003, 3),
        peer("10.0.0.4", LOCAL_AS.0, 4),
    ];
    for p in &mut all {
        p.advertisement_interval = Duration::ZERO;
        if p.kind == PeerKind::External {
            p.options.link = Link::Shared(None);
        }
    }
    all
}

/// A RIB with those neighbors, and the kernel's table with their networks and `more`.
fn rib(peers: &[PeerInfo], more: &[KernelRoute]) -> Rib {
    let mut rib = Rib::new(LOCAL_AS);
    let mut routes = vec![connected("10.0.0.0/24", 2), connected("10.1.0.0/24", 3)];
    routes.extend_from_slice(more);
    outputs(|o| rib.kernel(table(&routes), now(), o));
    for p in peers {
        outputs(|o| rib.peer_up(p.clone(), now(), o));
    }
    rib
}

/// The next hop that each of `peers` is told of for [`NET`] in `out`; `None` for one that is told of none.
fn told(out: &[Output], peers: &[PeerInfo]) -> Vec<Option<IpAddr>> {
    let of = |to: &PeerInfo| {
        let sent = sends(out, to.addr)
            .into_iter()
            .flat_map(|m| decode_sent(m, to));
        let mut hops = sent
            .filter(|m| m.nlri.contains(&p(NET)))
            .filter_map(|m| m.next_hop());
        hops.next().map(IpAddr::V4)
    };
    peers.iter().map(of).collect()
}

/// `next_hop` in a route of the first neighbor, and whom the others are told of.
fn after(next_hop: &str, how: NextHopSelf) -> Vec<Option<IpAddr>> {
    let mut peers = peers();
    for p in &mut peers {
        p.options.next_hop_self = how;
    }
    let mut rib = rib(&peers, &[]);
    let update = announce(&[NET], &attrs(&[65_001], next_hop));
    let out = outputs(|o| rib.update(peers[0].addr, &update, now(), o));
    told(&out, &peers[1..])
}

/// §5.1.3 2): "the speaker can use an IP address of any adjacent router ... provided that peer X
/// shares a common subnet with this address."
#[test]
fn a_neighbor_on_the_link_is_told_of_the_router_there() {
    let ours = Some(peers()[1].local_addr);
    for next_hop in ["10.0.0.1", "10.0.0.9"] {
        let its = Some(ip(next_hop));
        assert_eq!(after(next_hop, NextHopSelf::No), [its, ours, its]);
        assert_eq!(after(next_hop, NextHopSelf::Internal), [its, ours, its]);
        assert_eq!(after(next_hop, NextHopSelf::All), [ours, ours, ours]);
        assert_eq!(after(next_hop, NextHopSelf::External), [ours, ours, ours]);
    }
    // Not of itself.
    let its = Some(ip("10.0.0.2"));
    assert_eq!(after("10.0.0.2", NextHopSelf::No), [None, ours, its]);
}

/// The routes of an internal neighbor go on with our address: it need not be on the link.
#[test]
fn routes_of_an_internal_neighbor_go_through_us() {
    let peers = peers();
    let ours = Some(peers[1].local_addr);
    let mut rib = rib(&peers, &[]);
    let update = announce(&[NET], &attrs(&[65_009], "10.0.0.9"));
    let out = outputs(|o| rib.update(peers[3].addr, &update, now(), o));
    assert_eq!(told(&out, &peers[..3]), [ours; 3]);
}

/// Several routes with the same attributes in one UPDATE, and one alike later.
#[test]
fn every_route_of_an_update_is_sent_alike() {
    let peers = peers();
    let mut rib = rib(&peers, &[]);
    let a = attrs(&[65_001], "10.0.0.9");
    for nets in [
        &["192.0.2.0/24", "198.51.100.0/24"][..],
        &["203.0.113.0/24"],
    ] {
        let out = outputs(|o| rib.update(peers[0].addr, &announce(nets, &a), now(), o));
        let sent: Vec<_> = (sends(&out, peers[1].addr).into_iter())
            .flat_map(|m| decode_sent(m, &peers[1]))
            .collect();
        let n: usize = sent.iter().map(|m| m.nlri.len()).sum();
        assert_eq!(n, nets.len());
        assert!(
            sent.iter()
                .all(|m| m.next_hop() == Some(Ipv4Addr::new(10, 0, 0, 9)))
        );
    }
}

/// §5.1.3 1): a route of the kernel's that is redistributed goes with "the interface address of
/// the router through which the announced network is reachable", and with ours where there is
/// none or another says so.
#[test]
fn a_redistributed_route_names_its_router() {
    let gateway = |to: &str| KernelRoute {
        via: Via::Unicast {
            gateway: Some(ip(to)),
            oif: 2,
            onlink: false,
            labels: bgpfc_wire::encap::Stack::default(),
        },
        ..connected(NET, 2)
    };
    let sent = |route: KernelRoute, how: NextHopSelf| {
        let mut peers = peers();
        for p in &mut peers {
            p.options.next_hop_self = how;
        }
        let mut rib = rib(&peers, &[route]);
        let own = Origination {
            protocols: vec![4],
            ..Origination::default()
        };
        let out = outputs(|o| rib.set_origination(own, now(), o));
        told(&out, &[&peers[..1], &peers[2..]].concat())
    };
    let ours = Some(peers()[1].local_addr);
    let its = Some(ip("10.0.0.9"));
    assert_eq!(sent(gateway("10.0.0.9"), NextHopSelf::No), [its, ours, its]);
    assert_eq!(sent(gateway("10.0.0.9"), NextHopSelf::All), [ours; 3]);
    // A neighbor has the route already.
    assert_eq!(sent(gateway("10.0.0.1"), NextHopSelf::No)[0], None);
    // There is none to name where there are several.
    let several = KernelRoute {
        is_shared: true,
        ..gateway("10.0.0.9")
    };
    assert_eq!(sent(several, NextHopSelf::No), [ours; 3]);
    assert_eq!(sent(connected(NET, 2), NextHopSelf::No), [ours; 3]);
}
