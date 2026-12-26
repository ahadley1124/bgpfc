//! A table over several RIBs is the same as in one, to the neighbors and to the kernel.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use proptest::prelude::*;

use super::groups::{ByMed, Step, peers, read, run_with, step};
use super::*;
use crate::limits::{Counted, Over, PrefixLimit};
use crate::shard::split;
use crate::{Joint, Shard};

/// What the FIB is told, each destination with where it goes in the end.
fn told(out: &[Output]) -> BTreeMap<Prefix, String> {
    let of = |c: &FibChange| (c.prefix, format!("{:?}", c.next_hop));
    fib(out).iter().map(of).collect()
}

/// The routes in use, each with who it is from, and all others.
fn table(ribs: &[Rib]) -> BTreeSet<String> {
    let families = [V4, AddressFamily::IPV6_UNICAST];
    let each = ribs.iter().flat_map(|r| {
        families.into_iter().flat_map(move |f| {
            r.adj_ribs_in_after(f, None).flat_map(|(p, routes)| {
                let one = |(i, r): (usize, crate::RouteRef<'_>)| {
                    format!("{p} {i} {} {:?}", r.peer, r.attrs)
                };
                routes.enumerate().map(one).collect::<Vec<_>>()
            })
        })
    });
    each.collect()
}

proptest! {
    /// After every input, whatever the number of parts.
    #[test]
    fn parts_come_to_what_the_whole_does(
        steps in prop::collection::vec(step(), 1..40),
        of in 2usize..6,
    ) {
        let infos = peers();
        let new = || Rib::with_policies(LOCAL_AS, Box::new(ByMed { together: true }));
        let mut whole = [new()];
        let mut parts: Vec<Rib> = (0..of).map(|index| {
            let mut rib = new();
            rib.set_shard(Shard { index, of });
            rib
        }).collect();
        let mut at = now();
        for info in &infos {
            for rib in whole.iter_mut().chain(&mut parts) {
                outputs(|o| rib.peer_up(info.clone(), at, o));
            }
        }
        for s in &steps {
            if let Step::Wait(secs) = s {
                at += Duration::from_secs(*secs);
            }
            let a = run_with(&mut whole[0], s, &infos, at, &Some);
            let mut b = Vec::new();
            for (i, rib) in parts.iter_mut().enumerate() {
                let its = |u| split(u, of).into_iter().find(|(p, _)| *p == i).map(|(_, u)| u);
                b.extend(run_with(rib, s, &infos, at, &its));
            }
            for info in &infos {
                prop_assert_eq!(read(&a, info), read(&b, info), "{:?} to {}", s, info.addr);
                let count = |ribs: &[Rib]| -> Option<Vec<(AddressFamily, usize)>> {
                    let mut all = BTreeMap::new();
                    for r in ribs {
                        for (f, n) in r.peer_stats(info.addr)?.advertised {
                            *all.entry(f).or_insert(0) += n;
                        }
                    }
                    Some(all.into_iter().filter(|(_, n)| *n > 0).collect())
                };
                prop_assert_eq!(count(&whole), count(&parts));
            }
            prop_assert_eq!(told(&a), told(&b));
            prop_assert_eq!(table(&whole), table(&parts));
        }
    }
}

/// The limits of a neighbor are on what all the parts have, and one of them says so, once.
#[test]
fn a_limit_counts_the_routes_of_all_parts() {
    let of = 4;
    let limit = |over| PrefixLimit {
        family: V4,
        counted: Counted::Accepted,
        max: 100,
        warn_at: Some(50),
        over,
    };
    for over in [Over::End { restart: None }, Over::Keep] {
        let mut e1 = peer("10.0.0.1", 65_001, 1);
        e1.prefix_limits = vec![limit(over)];
        let joint = Arc::new(Joint::default());
        let mut parts: Vec<Rib> = (0..of)
            .map(|index| {
                let mut rib = Rib::new(LOCAL_AS);
                rib.set_shard(Shard { index, of });
                outputs(|o| rib.peer_up(e1.clone(), now(), o));
                rib.share_limits(e1.addr, Arc::clone(&joint));
                rib
            })
            .collect();
        let (mut said, mut ended) = (Vec::new(), Vec::new());
        for n in 0..=120u8 {
            let net = format!("10.{n}.0.0/16");
            let u = announce(&[&net], &attrs(&[65_001], "10.0.0.1"));
            for (i, u) in split(u, of) {
                let out = outputs(|o| parts[i].update(e1.addr, &u, now(), o));
                for o in out {
                    match o {
                        Output::PrefixLimit(r) => said.push((n, r.over, r.count)),
                        Output::PrefixLimitExceeded { .. } => ended.push(n),
                        _ => {}
                    }
                }
            }
        }
        let is_end = over != Over::Keep;
        let expected = [(49, false, 50), (100, true, 101)];
        assert_eq!(said, expected[..if is_end { 1 } else { 2 }], "{over:?}");
        assert_eq!(ended, if is_end { vec![100] } else { vec![] });
    }
}
