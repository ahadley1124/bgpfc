//! A peer with few routes goes without a look at every destination, to the same effect.

use proptest::prelude::*;

use super::groups::{ByMed, Step, peers, read, run_with, step};
use super::shards::{table, told};
use super::*;

proptest! {
    /// After every input, with and without the prefixes of each peer being known.
    #[test]
    fn a_peer_with_few_routes_leaves_as_one_with_many(
        steps in prop::collection::vec(step(), 1..40),
        together in any::<bool>(),
    ) {
        let infos = peers();
        let new = || [Rib::with_policies(LOCAL_AS, Box::new(ByMed { together }))];
        let (mut known, mut looked_for) = (new(), new());
        let mut at = now();
        for rib in known.iter_mut().chain(&mut looked_for) {
            for info in &infos {
                outputs(|o| rib.peer_up(info.clone(), at, o));
            }
        }
        for s in &steps {
            if let Step::Wait(secs) = s {
                at += Duration::from_secs(*secs);
            }
            let a = run_with(&mut known[0], s, &infos, at, &Some);
            for p in looked_for[0].s.peers.iter_mut().flatten() {
                p.few = None;
            }
            let b = run_with(&mut looked_for[0], s, &infos, at, &Some);
            for info in &infos {
                prop_assert_eq!(read(&a, info), read(&b, info), "{:?} to {}", s, info.addr);
            }
            prop_assert_eq!(told(&a), told(&b));
            prop_assert_eq!(table(&known), table(&looked_for));
            prop_assert_eq!((known[0].misplaced(), looked_for[0].misplaced()), (None, None));
            known[0].check_counts();
            known[0].check_next_hops();
        }
        for info in &infos {
            outputs(|o| known[0].peer_down(info.addr, at, o));
        }
        prop_assert_eq!(known[0].attribute_sets(), 0);
    }
}

/// One that has sent many is looked for everywhere, and so is one that sent the same few again and
/// again only until these are told apart.
#[test]
fn prefixes_are_kept_while_they_are_few() {
    let mut rib = Rib::new(LOCAL_AS);
    let all = [1u8, 2].map(|i| peer(&format!("10.0.0.{i}"), 65_000 + u32::from(i), i.into()));
    for e in &all {
        outputs(|o| rib.peer_up(e.clone(), now(), o));
    }
    let give = |rib: &mut Rib, e: &PeerInfo, n: u32| {
        let net = format!("11.{}.{}.0/24", n >> 8, n & 0xff);
        let u = announce(&[&net], &attrs(&[e.remote_as.0], "10.0.0.9"));
        outputs(|o| rib.update(e.addr, &u, now(), o));
    };
    for n in 0..3000 {
        give(&mut rib, &all[0], n);
        give(&mut rib, &all[1], n % 100);
    }
    let is_kept = |rib: &Rib, e: &PeerInfo| {
        let id = rib.s.id(e.addr).unwrap();
        rib.s.peer(id).few.is_some()
    };
    assert!(!is_kept(&rib, &all[0]) && is_kept(&rib, &all[1]));
    for (e, left) in [(&all[1], 3000), (&all[0], 0)] {
        outputs(|o| rib.peer_down(e.addr, now(), o));
        assert_eq!(rib.loc_rib(V4).count(), left);
        rib.check_counts();
        rib.check_next_hops();
    }
    assert_eq!(rib.attribute_sets(), 0);
}

/// The routes of a peer that restarts are kept as stale ones wherever they are, with and without
/// its prefixes being known, and go if it does not come back or its family is not kept.
#[test]
fn few_routes_are_kept_over_a_restart() {
    use super::restart::{gr_peer, retention};

    let (few, other) = (
        gr_peer("10.0.0.1", 65_001, 1),
        gr_peer("10.0.0.2", 65_002, 2),
    );
    let at = now();
    let ends = [true, false].map(|is_known| {
        let mut rib = Rib::new(LOCAL_AS);
        for e in [&few, &other] {
            outputs(|o| rib.peer_up(e.clone(), at, o));
        }
        for n in 0..50 {
            let net = format!("11.0.{n}.0/24");
            let from = |e: &PeerInfo, hop| announce(&[&net], &attrs(&[e.remote_as.0], hop));
            outputs(|o| rib.update(other.addr, &from(&other, "10.0.0.2"), at, o));
            // The same ones more than once, and some that go again.
            if n % 5 == 0 {
                for _ in 0..2 {
                    outputs(|o| rib.update(few.addr, &from(&few, "10.0.0.1"), at, o));
                }
            }
        }
        if !is_known {
            let id = rib.s.id(few.addr).unwrap();
            rib.s.peer_mut(id).few = None;
        }
        let mut kept = 0;
        outputs(|o| kept = rib.peer_retain(few.addr, &retention(false), at, o));
        assert_eq!((kept, rib.stale_routes(few.addr)), (10, vec![(V4, 10)]));
        rib.check_counts();
        let stale = table(std::slice::from_ref(&rib));
        let out = outputs(|o| rib.flush(at + Duration::from_hours(1), o));
        assert_eq!(rib.adj_ribs_in_after(V4, None).count(), 50);
        rib.check_counts();
        rib.check_next_hops();
        (stale, told(&out), table(&[rib]))
    });
    assert_eq!(ends[0], ends[1]);
}
