//! Networks of routers: how far they find everything, whatever happens to the links.

use std::time::Duration;

use proptest::prelude::*;

use super::net::{Net, network};
use crate::config::Horizon;
use crate::{Auth, How, Kind, Secret};

const MINUTE: Duration = Duration::from_mins(1);
const SECOND: Duration = Duration::from_secs(1);

/// 1 - 2 - 3 - 4, and 1 - 4 the long way.
fn ring(kind: Kind) -> Net {
    let mut n = Net::new(kind);
    (1..=4).for_each(|r| n.add_router(r));
    n.add_link(12, &[(1, 1), (2, 1)]);
    n.add_link(23, &[(2, 1), (3, 1)]);
    n.add_link(34, &[(3, 1), (4, 1)]);
    n.add_link(14, &[(1, 5), (4, 5)]);
    n
}

#[test]
fn a_ring_finds_its_ways_at_once() {
    for kind in [Kind::Rip, Kind::Ng] {
        let mut n = ring(kind);
        // Triggered updates, with 5 seconds between them, and no regular one.
        n.run(20 * SECOND);
        n.check();
    }
}

#[test]
fn a_link_that_is_cut_is_gone_around() {
    for kind in [Kind::Rip, Kind::Ng] {
        let mut n = ring(kind);
        n.run(MINUTE);
        n.cut(23, true, true);
        n.run(MINUTE);
        n.check();
        assert_eq!(n.found(1).get(&network(kind, 23)), None);
        n.cut(23, false, true);
        n.run(MINUTE);
        n.check();
        // Without a word, the neighbors are gone after three minutes.
        n.cut(12, true, false);
        n.run(2 * MINUTE);
        assert_eq!(n.found(1)[&network(kind, 23)], 2, "still by 2");
        n.run(3 * MINUTE);
        assert_eq!(n.found(1)[&network(kind, 23)], 7, "by 4 and 3");
        n.cut(12, false, false);
        n.run(MINUTE);
        n.check();
    }
}

/// RFC 2453 §3.4.2: without split horizon two routers count to infinity, and with it, or poison,
/// they do not.
#[test]
fn nobody_counts_to_infinity_with_split_horizon() {
    for horizon in [Horizon::Open, Horizon::Split, Horizon::Poison] {
        let mut n = Net::new(Kind::Rip);
        n.like.horizon = horizon;
        (1..=2).for_each(|r| n.add_router(r));
        n.add_link(12, &[(1, 1), (2, 1)]);
        n.add_link(1, &[(1, 1)]);
        n.run(MINUTE);
        n.check();
        let away = network(Kind::Rip, 1);
        // What 2 says of it.
        let of_2 = |n: &Net| -> Vec<u8> {
            let its = n.sent.iter().filter(|p| p.0 == 2);
            let entries = its.flat_map(|p| p.2[4..].chunks(20));
            let entries = entries.filter(|e| e[4..8] == [172, 16, 1, 0]);
            entries.map(|e| e[19]).collect()
        };
        let said = of_2(&n);
        match horizon {
            Horizon::Split => assert_eq!(said, Vec::<u8>::new()),
            Horizon::Poison => assert!(said.iter().all(|m| *m == 16) && !said.is_empty()),
            Horizon::Open => assert!(said.iter().all(|m| *m == 2) && !said.is_empty()),
        }
        n.sent.clear();
        n.cut(1, true, true);
        n.run(5 * MINUTE);
        assert_eq!(n.found(2).get(&away), None);
        assert!(of_2(&n).ends_with(&[16]));
    }
}

/// RFC 2453 §3.8: a route that is gone is told of for two minutes, and then no longer.
#[test]
fn what_is_gone_is_told_for_the_garbage_time() {
    let mut n = Net::new(Kind::Rip);
    (1..=2).for_each(|r| n.add_router(r));
    n.add_link(12, &[(1, 1), (2, 1)]);
    let away = super::net("10.9.0.0/16");
    n.own(1, away, Some(3));
    n.run(MINUTE);
    assert_eq!(n.found(2)[&away], 4);
    n.own(1, away, None);
    n.sent.clear();
    n.run(119 * SECOND);
    let says = |n: &Net| {
        let of_1 = n.sent.iter().filter(|p| p.0 == 1);
        of_1.filter(|p| p.2[4..].chunks(20).any(|e| e[4..6] == [10, 9]))
            .count()
    };
    let told = says(&n);
    assert!((4..=6).contains(&told), "{told}");
    n.run(3 * MINUTE);
    assert_eq!(says(&n), told);
    assert_eq!(n.found(2).get(&away), None);
    // What nobody has a route to takes no room.
    assert_eq!(n.routers[&2].table.len(), 1);
}

/// RFC 2453 §3.10.1: what changes together goes out together, and not more often than every five
/// seconds; what does not change is not in it.
#[test]
fn triggered_updates_have_what_changed_and_wait_for_each_other() {
    let mut n = Net::new(Kind::Rip);
    n.add_router(1);
    n.add_link(1, &[(1, 1)]);
    n.run(20 * SECOND);
    n.run(20 * SECOND);
    let before = n.sent.len();
    n.own(1, super::net("10.1.0.0/16"), Some(1));
    n.own(1, super::net("10.2.0.0/16"), Some(1));
    n.run(SECOND / 5);
    n.own(1, super::net("10.3.0.0/16"), Some(1));
    let mut n2 = n.sent[before..].to_vec();
    assert_eq!(n2.len(), 1);
    assert_eq!(n2[0].2.len(), 4 + 2 * 20);
    n.run(4 * SECOND);
    let more = n.sent[before + 1..].iter();
    assert!(more.clone().all(|p| p.2.len() > 44 + 20), "a regular one");
    let quiet = more.count() == 0;
    n.run(SECOND);
    if quiet {
        n2 = n.sent[before + 1..].to_vec();
        assert_eq!(n2[0].2.len(), 4 + 20, "the third alone");
    }
}

#[test]
fn several_next_hops_share_a_route() {
    for most in [0, 1, 2, 16] {
        let mut n = Net::new(Kind::Rip);
        n.most_hops = most;
        (1..=5).for_each(|r| n.add_router(r));
        for r in 2..=4 {
            n.add_link(10 + r, &[(1, 1), (r, 1)]);
            n.add_link(50 + r, &[(r, 1), (5, 1)]);
        }
        n.add_link(5, &[(5, 1)]);
        n.run(MINUTE);
        n.check();
        let route = n.routers[&1].route(&network(Kind::Rip, 5)).unwrap();
        assert_eq!((route.hops.len(), route.metric), (most.clamp(1, 3), 3));
        assert_eq!(route.from.is_some(), most == 0);
    }
}

fn secret(id: u8, how: How, octets: &[u8], signs: std::ops::Range<u64>) -> Secret {
    Secret {
        id,
        how,
        octets: octets.to_vec(),
        accepted: signs.clone(),
        signs,
    }
}

#[test]
fn signed_networks_work_and_strangers_are_kept_out() {
    use bgpfc_crypto::Hash;
    let ever = 0..u64::MAX;
    let one = |how| vec![secret(1, how, b"a secret", ever.clone())];
    for auth in [
        Auth::Password(one(How::Keyed(Hash::Md5))),
        Auth::Digest(one(How::Keyed(Hash::Md5))),
        Auth::Digest(one(How::Keyed(Hash::Sha1))),
        Auth::Digest(one(How::Hmac(Hash::Sha1))),
        Auth::Digest(one(How::Hmac(Hash::Sha512))),
    ] {
        let mut n = Net::new(Kind::Rip);
        n.like.auth = auth.clone();
        (1..=3).for_each(|r| n.add_router(r));
        n.add_link(12, &[(1, 1), (2, 1)]);
        n.add_link(23, &[(2, 1), (3, 1)]);
        n.add_link(3, &[(3, 1)]);
        n.run(5 * MINUTE);
        n.check();
        // One without the password hears nothing and is not heard.
        n.like.auth = Auth::None;
        n.add_router(4);
        n.links.get_mut(&23).unwrap().ends.push((4, 1));
        let joined = n.interface(4, 23, 1);
        n.with(4, |r, now, out| r.interface_up(joined, now, out));
        n.add_link(4, &[(4, 1)]);
        n.run(5 * MINUTE);
        assert_eq!(n.found(1).get(&network(Kind::Rip, 4)), None, "{auth:?}");
        assert!(n.routers[&4].prefixes().next().is_none(), "{auth:?}");
        assert!(n.found(1).contains_key(&network(Kind::Rip, 3)));
    }
}

/// RFC 4822 §5.1: from one key to the next, and what expires last is used on.
#[test]
fn keys_are_rolled_over_and_the_last_one_stays() {
    use bgpfc_crypto::Hash;
    let start = 1_700_000_000;
    let how = How::Hmac(Hash::Sha256);
    let mut n = Net::new(Kind::Rip);
    n.like.auth = Auth::Digest(vec![
        secret(1, how, b"one", 0..start + 120),
        secret(2, how, b"two", start + 60..start + 300),
    ]);
    (1..=2).for_each(|r| n.add_router(r));
    n.add_link(12, &[(1, 1), (2, 1)]);
    n.add_link(2, &[(2, 1)]);
    let keys =
        |n: &Net| -> std::collections::BTreeSet<u8> { n.sent.iter().map(|p| p.2[4 + 6]).collect() };
    n.run(50 * SECOND);
    assert_eq!(keys(&n), [1].into());
    n.run(20 * SECOND);
    n.sent.clear();
    n.run(10 * MINUTE);
    n.check();
    assert_eq!(keys(&n), [2].into());
    let expired: Vec<_> = (n.events.iter())
        .filter_map(|(r, e)| match e {
            crate::Event::Expired { id, is_last, .. } if *r == 1 => Some((*id, *is_last)),
            _ => None,
        })
        .collect();
    assert_eq!(expired, [(1, false), (2, true)]);
    let refused = |(_, e): &(usize, crate::Event)| matches!(e, crate::Event::Dropped { .. });
    assert!(!n.events.iter().any(refused), "{:?}", n.events);
}

/// RFC 1058: version 1 has networks by their class, and hosts.
#[test]
fn version_1_leaves_out_what_it_has_no_words_for() {
    let mut n = Net::new(Kind::Rip);
    n.like.version = 1;
    (1..=2).for_each(|r| n.add_router(r));
    n.add_link(12, &[(1, 1), (2, 1)]);
    for (prefix, metric) in [
        ("10.0.0.0/8", 1),
        ("10.1.0.0/16", 1),
        ("10.1.2.3/32", 2),
        ("192.0.2.0/24", 3),
        ("192.0.2.128/25", 3),
        ("0.0.0.0/0", 4),
        ("192.0.0.0/8", 4),
    ] {
        n.own(1, super::net(prefix), Some(metric));
    }
    n.run(MINUTE);
    let found: Vec<String> = (n.found(2).iter())
        .filter(|(p, _)| **p != network(Kind::Rip, 12))
        .map(|(p, m)| format!("{p} {m}"))
        .collect();
    let all = [
        "0.0.0.0/0 5",
        "10.0.0.0/8 2",
        "10.1.2.3/32 3",
        "192.0.2.0/24 4",
    ];
    assert_eq!(found, all);
}

#[test]
fn a_table_goes_out_in_packets_of_25() {
    let mut n = Net::new(Kind::Rip);
    (1..=2).for_each(|r| n.add_router(r));
    for i in 0..=255 {
        n.own(1, super::net(&format!("10.0.{i}.0/24")), Some(1));
    }
    n.add_link(12, &[(1, 1), (2, 1)]);
    let sizes: Vec<usize> = (n.sent.iter().filter(|p| p.0 == 1))
        .map(|p| p.2.len())
        .collect();
    // The request, 256 routes, and later the network of the link.
    let mut expected = vec![24];
    expected.extend([504; 10]);
    expected.push(4 + 6 * 20);
    assert_eq!(sizes[..12], expected);
    n.run(MINUTE);
    assert_eq!(n.found(2).len(), 257);
    assert_eq!(n.routers[&2].neighbors(12).next().unwrap().routes, 257);
}

/// A random network of up to `most` routers: links with their ends and costs.
fn networks(most: usize) -> impl Strategy<Value = Vec<Vec<(usize, u8)>>> {
    let end = (1..=most, 1u8..4);
    let link = proptest::collection::vec(end, 1..4).prop_map(|mut ends| {
        ends.sort_unstable();
        ends.dedup_by_key(|e| e.0);
        ends
    });
    proptest::collection::vec(link, 1..12)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

    /// Whatever the network, however packets are lost and links go and come back: once it is
    /// left alone everybody finds the shortest ways, and nothing more.
    #[test]
    fn everybody_finds_the_shortest_ways(
        links in networks(7),
        loss in proptest::option::of(4u64..10),
        cuts in proptest::collection::vec((any::<prop::sample::Index>(), any::<bool>(), 1u32..100), 0..6),
        is_ng in any::<bool>(),
        horizon in prop_oneof![Just(Horizon::Split), Just(Horizon::Poison)],
        demand in any::<bool>(),
        most_hops in prop_oneof![Just(1usize), Just(16)],
    ) {
        let kind = if is_ng { Kind::Ng } else { Kind::Rip };
        let mut n = Net::new(kind);
        n.like.horizon = horizon;
        n.most_hops = most_hops;
        // A demand circuit has two ends, and what is lost is sent again.
        n.like.demand = demand && links.iter().all(|l| l.len() < 3) && most_hops > 1;
        n.loss = loss;
        (1..=7).for_each(|r| n.add_router(r));
        for (l, ends) in links.iter().enumerate() {
            n.add_link(l + 1, ends);
        }
        for (which, is_noticed, seconds) in cuts {
            let l = which.index(links.len()) + 1;
            // Nobody finds out that the other end of a demand circuit is gone but by the link.
            n.cut(l, true, is_noticed || n.like.demand);
            n.run(seconds * SECOND);
            n.cut(l, false, is_noticed || n.like.demand);
        }
        n.loss = None;
        n.run(15 * MINUTE);
        if n.like.demand {
            // Of routes over demand circuits those that are farther are not kept (RFC 2091 §3.2
            // has them "SHOULD be retained"), so that a way may stay unknown that was lost
            // meanwhile; what there is leads there.
            for r in 1..=7 {
                let (found, shortest) = (n.found(r), n.shortest(r));
                for (p, far) in &found {
                    prop_assert!(shortest.get(p).is_some_and(|s| s <= far), "router {} {}", r, p);
                }
            }
        } else {
            n.check();
        }
    }
}
