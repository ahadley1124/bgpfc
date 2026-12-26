//! The accumulated IGP metric (RFC 7311): route selection with it, and what
//! goes out as routes pass and costs change.

use super::nexthop::table;
use super::*;
use crate::nexthop::{IgpCost, KernelChange, KernelRoute, KernelUpdate, Via};
use crate::{Imported, Policies, Verdict};

/// A route of the kernel to host `n` of 192.0.2.0/24 with `metric`.
fn igp(n: u8, metric: u32) -> KernelRoute {
    KernelRoute {
        is_shared: false,
        protocol: 188,
        prefix: p(&format!("192.0.2.{n}/32")),
        metric,
        via: Via::Unicast {
            gateway: Some(ip("10.0.0.254")),
            oif: 2,
            onlink: false,
            labels: bgpfc_wire::encap::Stack::default(),
        },
    }
}

fn with(next_hop: u8, path: &[u32], metric: Option<u64>) -> PathAttrs {
    let mut a = attrs(path, &format!("192.0.2.{next_hop}"));
    a.local_pref = Some(100);
    a.aigp = metric.map(|m| Box::new(Aigp::new(m)));
    a
}

/// An internal peer, or one of another AS, with the attribute enabled.
fn peer(n: u8, asn: Asn) -> PeerInfo {
    let mut info = super::peer(&format!("10.0.0.{n}"), asn.0, u32::from(n));
    info.advertisement_interval = Duration::ZERO;
    info.options.aigp = true;
    info
}

fn reflector(client: bool) -> crate::Reflector {
    crate::Reflector {
        router_id: RouterId::new(1).unwrap(),
        cluster_id: ClusterId(1),
        client,
        client_to_client: true,
    }
}

/// Export policy that makes us the next hop for an internal peer, 10.0.0.8.
struct SelfTo8;

impl Policies for SelfTo8 {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Imported {
        Verdict::Accept.into()
    }

    fn export(
        &self,
        to: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> Verdict {
        if to.addr != ip("10.0.0.8") {
            return Verdict::Accept;
        }
        let mut a = attrs.unpack();
        a.next_hop = NextHop::Ipv4(match to.local_addr {
            IpAddr::V4(a) => a,
            IpAddr::V6(_) => unreachable!(),
        });
        // `set next-hop self all`: the route is a reflected one.
        a.marks.next_hop = true;
        Verdict::Modified(a.into())
    }
}

const NET: &str = "203.0.113.0/24";

fn rib(peers: &[PeerInfo], routes: &[KernelRoute]) -> Rib {
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(SelfTo8));
    outputs(|o| rib.kernel(table(routes), now(), o));
    outputs(|o| rib.set_igp_cost(IgpCost::KernelMetric, now(), o));
    for p in peers {
        outputs(|o| rib.peer_up(p.clone(), now(), o));
    }
    rib
}

/// What was sent to `to`: nothing, a route, or one with a metric.
#[derive(Debug, PartialEq, Eq)]
enum Sent {
    Nothing,
    Plain,
    Metric(u64),
}

fn sent(out: &[Output], to: &PeerInfo) -> Sent {
    let messages: Vec<Vec<u8>> = (sends(out, to.addr).into_iter().flatten().cloned()).collect();
    let decoded = decode_sent(&messages, to);
    let Some(m) = decoded.iter().rfind(|m| !m.nlri.is_empty()) else {
        return Sent::Nothing;
    };
    let a = PathAttrs::from_update(m, NextHop::Ipv4(m.next_hop().unwrap()));
    (a.aigp.and_then(|a| a.metric())).map_or(Sent::Plain, Sent::Metric)
}

/// RFC 7311 §4.1: a route with the attribute before one without, whatever the
/// paths; then the lowest sum with the distance to the next hop.
#[test]
fn the_lowest_sum_wins() {
    let peers: Vec<PeerInfo> = (1..=3).map(|n| peer(n, LOCAL_AS)).collect();
    let mut rib = rib(&peers, &[igp(1, 10), igp(2, 40), igp(3, 1)]);
    let best = |rib: &Rib| rib.loc_rib(V4).next().map(|(_, r)| r.peer);
    let routes = [
        // Without one: the shortest path and the nearest next hop.
        (3, with(3, &[], None), 3),
        (2, with(2, &[65_001, 65_002], Some(100)), 2),
        // 95 + 10 is less than 100 + 40.
        (1, with(1, &[65_001, 65_002, 65_003], Some(95)), 1),
    ];
    for (n, a, wins) in routes {
        let from = ip(&format!("10.0.0.{n}"));
        outputs(|o| rib.update(from, &announce(&[NET], &a), now(), o));
        assert_eq!(best(&rib), Some(ip(&format!("10.0.0.{wins}"))));
    }
    // The distance alone turns it round: 95 + 60 to 140.
    let changes = vec![
        KernelChange::Gone {
            prefix: p("192.0.2.1/32"),
            metric: 10,
        },
        KernelChange::Route(igp(1, 60)),
    ];
    outputs(|o| rib.kernel(KernelUpdate::Changes(changes), now(), o));
    assert_eq!(best(&rib), Some(ip("10.0.0.2")));
}

/// NOTE(interop): BIRD has a next hop on a network of ours be as far as one at a distance of 1,
/// and one that nobody knows the distance of be farther than any.
#[test]
fn a_distance_of_nothing_is_one_and_an_unknown_one_the_greatest() {
    let packed = |metric| with(1, &[], Some(metric)).pack();
    let from = Neighbor::of(&peer(1, LOCAL_AS));
    let compared = |a: (u64, u32), b: (u64, u32)| {
        let sets = [packed(a.0), packed(b.0)];
        let of = |i: usize, cost| Candidate {
            cost,
            from,
            attrs: &sets[i],
            rov: RovState::Disabled,
            aspa: AspaState::Disabled,
            path_id: 0,
        };
        Step::AccumulatedMetric.compare(&of(0, a.1), &of(1, b.1))
    };
    let unknown = crate::nexthop::UNKNOWN_COST;
    assert!(compared((100, 0), (100, 1)).is_eq());
    assert!(compared((100, 1), (100, 2)).is_gt());
    assert!(compared((100, 0), (99, 3)).is_gt());
    assert!(compared((1 << 40, 5), (1, unknown)).is_gt());
    assert!(compared((7, unknown), (1, unknown)).is_eq());
}

/// RFC 7311 §3.4.3: the metric grows by the distance where we become the next
/// hop, stays where we do not, is not sent where it is off (§3.3), and a
/// change of the distance is one of the metric.
#[test]
fn the_metric_grows_with_the_next_hop() {
    let from = PeerInfo {
        reflector: Some(reflector(false)),
        ..peer(1, LOCAL_AS)
    };
    let next_domain = peer(7, Asn(65_007));
    let inside = PeerInfo {
        reflector: Some(reflector(true)),
        ..peer(8, LOCAL_AS)
    };
    let passed_on = PeerInfo {
        addr: ip("10.0.0.9"),
        router_id: RouterId::new(9).unwrap(),
        ..inside.clone()
    };
    let mut outside = peer(6, Asn(65_006));
    outside.options.aigp = false;
    let all = [&from, &next_domain, &inside, &passed_on, &outside].map(Clone::clone);
    let mut rib = rib(&all, &[igp(1, 30)]);
    let a = with(1, &[], Some(100));
    let out = outputs(|o| rib.update(from.addr, &announce(&[NET], &a), now(), o));
    assert_eq!(sent(&out, &next_domain), Sent::Metric(130));
    assert_eq!(sent(&out, &inside), Sent::Metric(130));
    assert_eq!(sent(&out, &passed_on), Sent::Metric(100));
    assert_eq!(sent(&out, &outside), Sent::Plain);
    let changes = vec![
        KernelChange::Gone {
            prefix: p("192.0.2.1/32"),
            metric: 30,
        },
        KernelChange::Route(igp(1, 50)),
    ];
    let out = outputs(|o| rib.kernel(KernelUpdate::Changes(changes), now(), o));
    assert_eq!(sent(&out, &next_domain), Sent::Metric(150));
    assert_eq!(sent(&out, &inside), Sent::Metric(150));
    assert_eq!(sent(&out, &passed_on), Sent::Nothing);
    assert_eq!(sent(&out, &outside), Sent::Nothing);
    // Without a distance it still grows.
    let out = outputs(|o| rib.set_igp_cost(IgpCost::Off, now(), o));
    assert_eq!(sent(&out, &next_domain), Sent::Metric(101));
    // Where nobody can say how far it is, by the greatest there is, as in BIRD.
    let out = outputs(|o| rib.set_igp_cost(IgpCost::Learned, now(), o));
    assert_eq!(sent(&out, &next_domain), Sent::Metric(u64::MAX));
    // From a session that it is off for it is not taken.
    let b = with(1, &[65_006], Some(5));
    outputs(|o| rib.update(outside.addr, &announce(&["198.51.100.0/24"], &b), now(), o));
    assert_eq!(rib.routes(V4, p("198.51.100.0/24"))[0].attrs.aigp(), None);
}
