//! A table over several RIBs is the same as in one, to the neighbors and to the kernel.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use proptest::prelude::*;

use super::groups::{ByMed, Step, peers, read, run_with, step};
use super::*;
use crate::limits::{Counted, Over, PrefixLimit};
use crate::shard::places;
use crate::{Joint, Shard};

/// What the FIB is told, each destination with where it goes in the end.
pub(super) fn told(out: &[Output]) -> BTreeMap<Prefix, String> {
    let of = |c: &FibChange| (c.prefix, format!("{:?}", c.next_hop));
    fib(out).iter().map(of).collect()
}

/// The routes in use, each with who it is from, and all others, whose order says nothing
/// ([`Rib::misplaced`]).
pub(super) fn table(ribs: &[Rib]) -> BTreeSet<String> {
    let families = [V4, AddressFamily::IPV6_UNICAST];
    let each = ribs.iter().flat_map(|r| {
        families.into_iter().flat_map(move |f| {
            r.adj_ribs_in_after(f, None).flat_map(|(p, routes)| {
                let one = |(i, r): (usize, crate::RouteRef<'_>)| {
                    let used = i == 0 && r.held.is_none();
                    format!("{p} {used} {} {:?}", r.peer, r.attrs)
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
            let common = Arc::default();
            for (i, rib) in parts.iter_mut().enumerate() {
                let its = |u| places(&u, of).contains(&i).then_some(u);
                rib.set_common(Some(Arc::clone(&common)));
                b.extend(run_with(rib, s, &infos, at, &its));
                rib.set_common(None);
                rib.check_counts();
                rib.check_next_hops();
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
            prop_assert!(whole.iter().chain(&parts).all(|r| r.misplaced().is_none()));
        }
        // What the parts have together goes with the routes.
        for rib in &mut parts {
            for info in &infos {
                outputs(|o| rib.peer_down(info.addr, at, o));
            }
            prop_assert_eq!(rib.attribute_sets(), 0);
        }
    }
}

/// Gives what has a MED this community.
struct Marking(u32);

impl Policies for Marking {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> crate::Imported {
        if attrs.med().is_none() {
            return Verdict::Accept.into();
        }
        let mut a = attrs.unpack();
        a.communities = [Community(self.0)].into();
        Verdict::Modified(a.into()).into()
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Verdict {
        Verdict::Accept
    }
}

/// One set of attributes for all parts, as the neighbor sent it or as policy changed it.
#[test]
fn the_parts_have_the_attributes_of_an_update_once() {
    let of = 4;
    let e1 = peer("10.0.0.1", 65_001, 1);
    let mut parts: Vec<Rib> = (0..of)
        .map(|index| {
            let mut rib = Rib::with_policies(LOCAL_AS, Box::new(Marking(1)));
            rib.set_shard(Shard { index, of });
            outputs(|o| rib.peer_up(e1.clone(), now(), o));
            rib
        })
        .collect();
    let nets: Vec<String> = (0..100).map(|n| format!("10.{n}.0.0/16")).collect();
    let nets: Vec<&str> = nets.iter().map(String::as_str).collect();
    for med in [None, Some(1), Some(2)] {
        let mut a = attrs(&[65_001], "10.0.0.1");
        a.med = med;
        let u = announce(&nets, &a);
        assert_eq!(places(&u, of), (0..of).collect::<Vec<_>>());
        let common = Arc::default();
        for rib in &mut parts {
            rib.set_common(Some(Arc::clone(&common)));
            outputs(|o| rib.update(e1.addr, &u, now(), o));
            rib.set_common(None);
        }
        assert_eq!(set_of_all(&parts).med(), med);
    }
    // And when policy changes.
    let common = Arc::new(crate::Common::table());
    for rib in &mut parts {
        outputs(|o| rib.set_policies(Box::new(Marking(2)), &[], now(), o));
        rib.set_page(1);
        rib.judge_together(Some(Arc::clone(&common)));
        outputs(|o| rib.reimport(&[e1.addr], now(), o));
        while rib.is_importing() {
            outputs(|o| rib.import_more(now(), o));
        }
        rib.check_next_hops();
    }
    assert!(set_of_all(&parts).has_community(Community(2)));
    assert_eq!(Arc::strong_count(&common), 1, "they are done with it");
}

/// The one set that every route of `parts` has.
fn set_of_all(parts: &[Rib]) -> Arc<AttrSet> {
    let sets: Vec<Arc<AttrSet>> = (parts.iter())
        .flat_map(|rib| rib.loc_rib(V4).map(|(_, r)| Arc::clone(r.attrs)))
        .collect();
    assert_eq!(sets.len(), 100);
    assert!(sets.iter().all(|s| Arc::ptr_eq(s, &sets[0])), "{sets:?}");
    Arc::clone(&sets[0])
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
            for i in places(&u, of) {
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
