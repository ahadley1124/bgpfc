//! Aggregates (RFC 4271 §9.2.2.2; RFC 9774 §5, §6 and its appendices).

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;

use super::*;
use crate::local::ORIGINATION_INTERVAL;
use crate::nexthop::Hop;
use crate::{Aggregation, LocalSource, Origination};

/// The aggregate of RFC 9774, Appendix B.
const NET: &str = "192.0.2.0/24";

fn aggregates(all: &[(&str, Aggregation)]) -> Origination {
    Origination {
        aggregates: all.iter().map(|(n, a)| (p(n), a.clone())).collect(),
        ..Origination::default()
    }
}

fn summary_only() -> Aggregation {
    Aggregation {
        summary_only: true,
        ..Aggregation::default()
    }
}

/// External peers in AS 64501, 64502, ..., 64500 + n, none paced.
fn rib_with(config: &Origination, n: u8) -> (Rib, Vec<PeerInfo>) {
    let mut rib = Rib::new(LOCAL_AS);
    rib.set_router_id(RouterId::new(7).unwrap());
    let peers: Vec<_> = (1..=n)
        .map(|i| {
            let addr = format!("10.0.0.{i}");
            let mut info = peer(&addr, 64_500 + u32::from(i), u32::from(i));
            info.advertisement_interval = Duration::ZERO;
            outputs(|o| rib.peer_up(info.clone(), now(), o));
            info
        })
        .collect();
    outputs(|o| rib.set_origination(config.clone(), now(), o));
    (rib, peers)
}

/// `from` announces `prefix` with `path` after its own AS.
fn learn(rib: &mut Rib, from: &PeerInfo, prefix: &str, path: &[u32], at: Instant) -> Vec<Output> {
    let path: Vec<u32> = [&[from.remote_as.0], path].concat();
    let a = attrs(&path, &from.addr.to_string());
    outputs(|o| rib.update(from.addr, &announce(&[prefix], &a), at, o))
}

/// What each peer has, followed through its UPDATEs in order.
#[derive(Default)]
struct Views(BTreeMap<IpAddr, BTreeSet<Prefix>>);

impl Views {
    fn follow(&mut self, out: &[Output], peers: &[PeerInfo]) {
        for to in peers {
            let has = self.0.entry(to.addr).or_default();
            for m in sends(out, to.addr)
                .into_iter()
                .flat_map(|m| decode_sent(m, to))
            {
                for p in &m.withdrawn {
                    assert!(has.remove(p), "{} never had {p}", to.addr);
                }
                has.extend(m.nlri);
            }
        }
    }

    fn of(&self, to: &PeerInfo) -> Vec<String> {
        let has = self.0.get(&to.addr).into_iter().flatten();
        has.map(ToString::to_string).collect()
    }
}

fn aggregate(rib: &Rib) -> Option<PathAttrs> {
    let routes = rib.routes(V4, p(NET));
    let own = LocalSource::Aggregated.addr();
    (routes.iter())
        .find(|r| r.peer == own)
        .map(|r| PathAttrs::clone(r.attrs))
}

/// RFC 9774, Appendix A: each contributing AS gets the more specific routes
/// but its own, and not the aggregate; the others get the aggregate alone.
#[test]
fn contributing_ases_get_the_more_specific_routes() {
    let (mut rib, peers) = rib_with(&aggregates(&[("10.8.0.0/22", summary_only())]), 5);
    let mut views = Views::default();
    let nets = ["10.8.0.0/24", "10.8.1.0/24", "10.8.2.0/24", "10.8.3.0/24"];
    for (from, net) in peers.iter().zip(nets) {
        views.follow(&learn(&mut rib, from, net, &[], now()), &peers);
    }
    for (i, to) in peers[..4].iter().enumerate() {
        let others: Vec<_> = (nets.iter().enumerate())
            .filter(|(j, _)| *j != i)
            .map(|(_, n)| (*n).to_owned())
            .collect();
        assert_eq!(views.of(to), others, "{}", to.remote_as);
    }
    assert_eq!(views.of(&peers[4]), ["10.8.0.0/22"]);
    // The last contributor gone, everything goes.
    for (from, net) in peers.iter().zip(nets) {
        let out = outputs(|o| rib.update(from.addr, &withdraw(&[net]), now(), o));
        views.follow(&out, &peers);
    }
    assert!(peers.iter().all(|p| views.of(p).is_empty()));
}

/// RFC 9774 §5.2, on the routes of its Appendix B: our AS is the origin
/// whichever contributors there are, or the AS that is named, and paths that
/// do not lead there make no aggregate.
#[test]
fn the_origin_of_an_aggregate_is_always_the_same() {
    let paths: [(&str, usize, &[u32]); 4] = [
        ("192.0.2.0/26", 0, &[]),
        ("192.0.2.64/26", 1, &[]),
        ("192.0.2.128/26", 3, &[64_502]),
        ("192.0.2.192/26", 3, &[64_501]),
    ];
    let of = |origin_as: Option<u32>, which: &[usize]| {
        let config = Aggregation {
            origin_as: origin_as.map(Asn),
            ..Aggregation::default()
        };
        let (mut rib, peers) = rib_with(&aggregates(&[(NET, config)]), 4);
        for (k, i) in which.iter().enumerate() {
            let (net, from, path) = paths[*i];
            let at = now() + ORIGINATION_INTERVAL * u32::try_from(k).unwrap();
            outputs(|o| rib.flush(at, o));
            learn(&mut rib, &peers[from], net, path, at);
        }
        outputs(|o| rib.flush(now() + ORIGINATION_INTERVAL * 9, o));
        aggregate(&rib).map(|a| {
            assert_eq!(a.aggregator.unwrap().asn, LOCAL_AS);
            let path: Vec<u32> = a.as_path.asns().map(|a| a.0).collect();
            (path, a.atomic_aggregate)
        })
    };
    for which in [&[0][..], &[1], &[0, 1], &[2, 3], &[0, 1, 2, 3]] {
        assert_eq!(of(None, which), Some((vec![], true)), "{which:?}");
    }
    // 64504 is on the way of the last two alone, and all there is to them.
    assert_eq!(of(Some(64_504), &[2, 3]), Some((vec![64_504], true)));
    assert_eq!(of(Some(64_504), &[0, 1, 2, 3]), Some((vec![64_504], true)));
    assert_eq!(of(Some(64_504), &[0, 1]), None);
    // 64502 by two ways that share nothing.
    assert_eq!(of(Some(64_502), &[1]), Some((vec![64_502], false)));
    assert_eq!(of(Some(64_502), &[2]), Some((vec![64_504, 64_502], false)));
    assert_eq!(of(Some(64_502), &[1, 2]), None);
}

/// RFC 4271 §9.2.2.2: the worst ORIGIN, `ATOMIC_AGGREGATE` where a
/// contributor has it, never another's AGGREGATOR; routes that differ in
/// their MED are not merged.
#[test]
fn attributes_are_merged_as_the_rfc_says() {
    let (mut rib, peers) = rib_with(&aggregates(&[(NET, Aggregation::default())]), 2);
    let from = &peers[0];
    let mut at = now();
    let mut merged = |net: &str, change: &dyn Fn(&mut PathAttrs)| {
        let mut a = attrs(&[64_501], "10.0.0.1");
        a.aggregator = Some(bgpfc_wire::attribute::Aggregator {
            asn: Asn(9),
            address: Ipv4Addr::new(9, 9, 9, 9),
        });
        change(&mut a);
        at += ORIGINATION_INTERVAL;
        outputs(|o| rib.update(from.addr, &announce(&[net], &a), at, o));
        let a = aggregate(&rib).unwrap();
        assert_eq!(a.aggregator.unwrap().address, Ipv4Addr::new(0, 0, 0, 7));
        assert_eq!(a.med, None);
        a.origin
    };
    assert_eq!(merged("192.0.2.0/26", &|_| {}), Origin::Igp);
    assert_eq!(
        merged("192.0.2.64/26", &|a| a.origin = Origin::Egp),
        Origin::Egp
    );
    let worst = |a: &mut PathAttrs| a.origin = Origin::Incomplete;
    assert_eq!(merged("192.0.2.128/26", &worst), Origin::Incomplete);
    let other_med = |a: &mut PathAttrs| {
        a.origin = Origin::Incomplete;
        a.med = Some(5);
    };
    assert_eq!(merged("192.0.2.128/26", &other_med), Origin::Egp);
    assert_eq!(merged("192.0.2.64/26", &other_med), Origin::Igp);
    // The aggregate drops what no contributor takes.
    let discards = (rib.fib_routes()).any(|(net, h)| net == p(NET) && h == Hop::DISCARD.into());
    assert!(discards);
}

proptest! {
    /// However contributors come and go, each peer ends with what RFC 9774
    /// §6.2 and the configuration say of the routes there are, as if they had
    /// all come at once; and never is told to withdraw what it does not have.
    #[test]
    fn every_peer_has_what_the_contributors_say(
        steps in proptest::collection::vec(
            (0usize..4, 0usize..5, 0usize..4, 0u32..4), 0..40),
        summary_only in any::<bool>(),
        listed in any::<bool>(),
    ) {
        let nets = ["192.0.2.0/25", "192.0.2.128/25", "192.0.2.128/26", NET, "198.51.100.0/24"];
        let tails: [&[u32]; 4] = [&[], &[64_502], &[64_504, 64_503], &[1, 2]];
        // All of them, or none but the two /25s.
        let config = Aggregation {
            summary_only,
            contributors: listed.then(|| vec![(p(NET), 25, 25)]),
            ..Aggregation::default()
        };
        let own = aggregates(&[(NET, config)]);
        let (mut rib, peers) = rib_with(&own, 4);
        let mut views = Views::default();
        let mut t = now();
        for (from, net, tail, act) in steps {
            t += Duration::from_secs(4);
            views.follow(&outputs(|o| rib.flush(t, o)), &peers);
            let info = &peers[from];
            let out = match act {
                0 => outputs(|o| rib.update(info.addr, &withdraw(&[nets[net]]), t, o)),
                1 if tail == 0 => {
                    let mut out = outputs(|o| rib.peer_down(info.addr, t, o));
                    views.follow(&out, &peers);
                    views.0.remove(&info.addr);
                    out = outputs(|o| rib.peer_up(info.clone(), t, o));
                    out
                }
                2 if tail == 0 => {
                    // Off and on again.
                    let out = outputs(|o| rib.set_origination(Origination::default(), t, o));
                    views.follow(&out, &peers);
                    outputs(|o| rib.set_origination(own.clone(), t, o))
                }
                _ => learn(&mut rib, info, nets[net], tails[tail], t),
            };
            views.follow(&out, &peers);
        }
        views.follow(&outputs(|o| rib.flush(t + ORIGINATION_INTERVAL, o)), &peers);
        // What there is without aggregates, and what these make of it.
        let takes = |q: &Prefix| {
            *q != p(NET) && p(NET).contains(q) && (!listed || q.prefix_len() == 25)
        };
        let best: Vec<(Prefix, IpAddr, BTreeSet<Asn>)> = (rib.loc_rib(V4))
            .map(|(q, r)| (q, r.peer, r.attrs.as_path.asns().collect()))
            .collect();
        let inside: BTreeSet<Asn> = (best.iter())
            .filter(|(q, ..)| takes(q))
            .flat_map(|(_, _, asns)| asns.iter().copied())
            .collect();
        let there = best.iter().any(|(q, ..)| takes(q));
        for to in &peers {
            let contributes = inside.contains(&to.remote_as);
            let want: BTreeSet<Prefix> = (best.iter())
                .filter(|(_, peer, _)| *peer != to.addr)
                .filter(|(q, peer, _)| {
                    if LocalSource::of(*peer).is_some() {
                        !contributes
                    } else {
                        !(takes(q) && there && summary_only) || contributes
                    }
                })
                .map(|(q, ..)| *q)
                .collect();
            let has = views.0.get(&to.addr).cloned().unwrap_or_default();
            prop_assert_eq!(has, want, "{}", to.remote_as);
        }
    }
}
