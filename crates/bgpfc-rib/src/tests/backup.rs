//! The second and the third best routes stand behind the best one once things are calm, and take
//! its place in turn.

use proptest::prelude::*;

use super::add_path::{add_path_peer, announce_paths, withdraw_paths};
use super::groups::{ByMed, Step, peers, run_with, step};
use super::*;

fn family(prefix: Prefix) -> AddressFamily {
    match prefix {
        Prefix::V4 { .. } => V4,
        _ => V6,
    }
}

/// Who the routes to `prefix` are from, in their order.
fn order(rib: &Rib, prefix: Prefix) -> Vec<IpAddr> {
    (routes(rib, family(prefix), prefix).into_iter())
        .map(|(from, _)| from)
        .collect()
}

/// Have things be calm from `at` on, until nothing is left to do. When that is, and what came out.
fn calm(rib: &mut Rib, mut at: Instant) -> (Instant, Vec<Output>) {
    let mut all = Vec::new();
    while rib.unranked() > 0 || rib.s.backups.next_deadline().is_some() {
        at = at.max(rib.s.backups.next_deadline().unwrap());
        all.extend(outputs(|o| rib.flush(at, o)));
    }
    (at, all)
}

/// A RIB of these many external peers, 10.0.0.1 and so on.
fn rib_of(n: u32, at: Instant) -> (Rib, Vec<PeerInfo>) {
    let mut rib = Rib::new(LOCAL_AS);
    let all: Vec<_> = (1..=n)
        .map(|i| peer(&format!("10.0.0.{i}"), 65_000 + i, i))
        .collect();
    for e in &all {
        outputs(|o| rib.peer_up(e.clone(), at, o));
    }
    (rib, all)
}

/// `from` has a path to `to` of `len` ASes.
fn give(rib: &mut Rib, from: &PeerInfo, to: &[&str], len: usize, at: Instant) -> Vec<Output> {
    let path = vec![from.remote_as.0; len];
    let update = announce(to, &attrs(&path, &from.addr.to_string()));
    outputs(|o| rib.update(from.addr, &update, at, o))
}

/// Which gateways the FIB is given, in turn.
fn installed(out: &[Output]) -> Vec<Option<Hops>> {
    (out.iter())
        .filter_map(|o| match o {
            Output::Fib(c) => Some(c.next_hop.clone()),
            _ => None,
        })
        .collect()
}

const NET: &str = "192.0.2.0/24";

#[test]
fn when_the_best_peer_goes_the_second_and_then_the_third_take_its_place() {
    let start = now();
    let (mut rib, all) = rib_of(6, start);
    // The best is the fourth, then the second, then the sixth.
    for (e, len) in all.iter().zip([5, 2, 6, 1, 4, 3]) {
        give(&mut rib, e, &[NET], len, start);
    }
    assert_eq!(rib.unranked(), 1, "not while the tables are loaded");
    assert_eq!(rib.next_deadline(), Some(start + Duration::from_secs(3)));
    let (at, out) = calm(&mut rib, start);
    assert_eq!(out, [], "nothing that anybody is told of");
    assert_eq!((rib.unranked(), rib.next_deadline()), (0, None));
    let first = order(&rib, p(NET));
    assert_eq!(first[..3], [all[3].addr, all[1].addr, all[5].addr]);

    // One after the other, with no time to look for others.
    for (gone, next) in [(3, 1), (1, 5)] {
        let out = outputs(|o| rib.peer_down(all[gone].addr, at, o));
        let next = &all[next];
        assert_eq!(installed(&out), [Some(gw(&next.addr.to_string()))]);
        assert_eq!(rib.misplaced(), None);
    }
    let (_, out) = calm(&mut rib, at);
    assert_eq!(out, []);
    let left = order(&rib, p(NET));
    assert_eq!(
        left,
        [all[5].addr, all[4].addr, all[0].addr, all[2].addr][..left.len()]
    );
}

#[test]
fn once_they_are_known_each_change_keeps_them() {
    let start = now();
    let (mut rib, all) = rib_of(6, start);
    for (e, len) in all.iter().zip([1, 2, 3, 4, 5]) {
        give(&mut rib, e, &[NET], len, start);
    }
    let (at, _) = calm(&mut rib, start);
    let three = |rib: &Rib| {
        assert_eq!((rib.unranked(), rib.misplaced()), (0, None));
        order(rib, p(NET))[..3].to_vec()
    };
    let of = |some: [usize; 3]| some.map(|i| all[i].addr);
    assert_eq!(three(&rib), of([0, 1, 2]));
    // A new third, a new second, a new best one.
    give(&mut rib, &all[5], &[NET], 3, at);
    assert_eq!(
        three(&rib),
        of([0, 1, 2]),
        "the lower router ID of two alike"
    );
    give(&mut rib, &all[4], &[NET], 2, at);
    assert_eq!(three(&rib), of([0, 1, 4]));
    give(&mut rib, &all[3], &[NET], 1, at);
    assert_eq!(three(&rib), of([0, 3, 1]));
    // Each of the three gets worse, or goes.
    give(&mut rib, &all[1], &[NET], 7, at);
    assert_eq!(three(&rib), of([0, 3, 4]));
    outputs(|o| rib.update(all[3].addr, &withdraw(&[NET]), at, o));
    assert_eq!(three(&rib), of([0, 4, 2]));
    outputs(|o| rib.update(all[0].addr, &withdraw(&[NET]), at, o));
    assert_eq!(three(&rib), of([4, 2, 5]));
    assert_eq!(rib.next_deadline(), None);
}

/// More destinations than a page has, some of which come and go before and behind the walk.
#[test]
fn a_table_that_changes_is_gone_through_page_by_page() {
    let start = now();
    let (mut rib, all) = rib_of(5, start);
    let nets: Vec<String> = (0..2000)
        .map(|n| format!("11.{}.{}.0/24", n >> 8, n & 0xff))
        .collect();
    let nets: Vec<&str> = nets.iter().map(String::as_str).collect();
    let (now_there, later) = nets.split_at(1500);
    for (e, len) in all.iter().zip([1, 2, 5, 4, 3]) {
        for some in now_there.chunks(100) {
            give(&mut rib, e, some, len, start);
        }
    }
    let calm_at = start + Duration::from_secs(3);
    outputs(|o| rib.flush(calm_at, o));
    let left = rib.unranked();
    assert!((1000..1500).contains(&left), "{left}: one page");
    // The first of them go, and others come.
    for e in &all {
        outputs(|o| rib.update(e.addr, &withdraw(&nets[..50]), calm_at, o));
        for some in later.chunks(100) {
            give(&mut rib, e, some, 3, calm_at);
        }
    }
    assert!(rib.unranked() <= left, "those that come are in order");
    // And a peer that is the best of most, which has it all looked for once more.
    outputs(|o| rib.peer_down(all[0].addr, calm_at, o));
    let (_, out) = calm(&mut rib, calm_at);
    assert_eq!(out, []);
    assert_eq!((rib.unranked(), rib.misplaced()), (0, None));
    let first = order(&rib, p(nets[700]));
    assert_eq!(first[..3], [all[1].addr, all[4].addr, all[3].addr]);
}

proptest! {
    /// Whatever has happened: once things are calm each destination has its order, nobody hears
    /// of that, and the routes take the place of the best one in that order as peers go. From
    /// then on only a peer that goes leaves anything to look for.
    #[test]
    fn routes_take_their_turn_as_peers_go(
        steps in prop::collection::vec(step(), 1..60),
        calm_after in 0usize..60,
        to in prop::sample::select(vec!["192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/48"]),
    ) {
        let infos = peers();
        let mut rib = Rib::with_policies(LOCAL_AS, Box::new(ByMed { together: true }));
        let mut at = now();
        for info in &infos {
            outputs(|o| rib.peer_up(info.clone(), at, o));
        }
        let mut is_known = false;
        for (i, s) in steps.iter().enumerate() {
            if let Step::Wait(secs) = s {
                at += Duration::from_secs(*secs);
            }
            run_with(&mut rib, s, &infos, at, &Some);
            is_known &= !matches!(s, Step::Down(_));
            prop_assert_eq!(rib.misplaced(), None);
            prop_assert!(!is_known || rib.unranked() == 0, "{:?}", s);
            prop_assert!(rib.unranked() == 0 || rib.s.backups.next_deadline().is_some());
            if i == calm_after {
                // Nothing that pacing holds back is to be among what comes out.
                for info in &infos {
                    outputs(|o| {
                        rib.set_advertisement_interval(info.addr, Duration::ZERO, at, o);
                    });
                }
                at += Duration::from_secs(10);
                outputs(|o| rib.flush(at, o));
                let (then, out) = calm(&mut rib, at);
                prop_assert_eq!(out, []);
                at = then;
                is_known = rib.s.backups.are_kept();
            }
        }
        (at, _) = calm(&mut rib, at);
        prop_assert_eq!((rib.unranked(), rib.misplaced()), (0, None));
        let to = p(to);
        let mut turn = order(&rib, to);
        turn.truncate(3);
        for (i, gone) in turn.iter().enumerate() {
            let best = rib.loc_rib(family(to)).find(|(at, _)| *at == to).map(|(_, r)| r.peer);
            prop_assert_eq!(best, Some(*gone), "the one at {}", i);
            outputs(|o| rib.peer_down(*gone, at, o));
        }
        rib.check_counts();
        rib.check_next_hops();
    }
}

/// These external peers, each of which sends several paths.
fn rib_with_paths(n: u32, at: Instant) -> (Rib, Vec<PeerInfo>) {
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(ByMed { together: true }));
    let all: Vec<_> = (1..=n)
        .map(|i| add_path_peer(&format!("10.0.0.{i}"), 65_000 + i, i))
        .collect();
    for e in &all {
        outputs(|o| rib.peer_up(e.clone(), at, o));
    }
    (rib, all)
}

/// `from` has the path `id` to [`NET`], of `len` ASes and with this MED. The next hop is the
/// path's own.
fn give_path(rib: &mut Rib, from: &PeerInfo, id: u32, (len, med): (usize, u32), at: Instant) {
    let mut a = attrs(
        &vec![from.remote_as.0; len],
        &format!("10.{id}.0.{}", from.router_id.to_u32()),
    );
    a.med = Some(med);
    let update = announce_paths(&[(NET, id)], &a);
    outputs(|o| rib.update(from.addr, &update, at, o));
}

/// A peer that has the three best paths: one that goes has the next of them follow, and all that
/// go have the best of the next peer follow, and then of the one after that.
#[test]
fn a_path_and_a_peer_that_go_have_each_their_own_next_one() {
    let start = now();
    let ready = || {
        let (mut rib, all) = rib_with_paths(4, start);
        for (peer, id, len) in [
            (0, 1, 1),
            (0, 2, 2),
            (0, 3, 3),
            (1, 1, 6),
            (1, 2, 4),
            (2, 1, 5),
        ] {
            give_path(&mut rib, &all[peer], id, (len, 0), start);
        }
        // One without, which has the worst.
        give(&mut rib, &peer("10.0.0.4", 65_004, 4), &[NET], 7, start);
        let (at, out) = calm(&mut rib, start);
        assert_eq!(out, []);
        assert_eq!((rib.unranked(), rib.misplaced()), (0, None));
        (rib, all, at)
    };
    let hop = |id: u32, from: u32| [Some(gw(&format!("10.{id}.0.{from}")))];

    let (mut rib, all, at) = ready();
    for (gone, (id, from)) in [(1, (2, 1)), (2, (3, 1)), (3, (2, 2))] {
        let out = outputs(|o| rib.update(all[0].addr, &withdraw_paths(&[(NET, gone)]), at, o));
        assert_eq!(installed(&out), hop(id, from));
        assert_eq!((rib.unranked(), rib.misplaced()), (0, None));
    }

    let (mut rib, all, at) = ready();
    // One after the other, with no time to look for others.
    for (gone, (id, from)) in [(0, (2, 2)), (1, (1, 3))] {
        let out = outputs(|o| rib.peer_down(all[gone].addr, at, o));
        assert_eq!(installed(&out), hop(id, from));
        assert_eq!(rib.misplaced(), None);
    }
    calm(&mut rib, at);
    assert_eq!((rib.unranked(), rib.misplaced()), (0, None));
}

/// Once a peer has gone the best path of the next one is in use, and which of the paths left is
/// the next is not known yet. One that goes then has it looked for.
#[test]
fn a_path_that_goes_right_after_a_peer_has_the_best_one_left_follow() {
    let start = now();
    for next in 1..=4 {
        let (mut rib, all) = rib_with_paths(3, start);
        give_path(&mut rib, &all[0], 1, (1, 0), start);
        give_path(&mut rib, &all[0], 2, (2, 0), start);
        give_path(&mut rib, &all[2], 1, (8, 0), start);
        // The second best of the second peer comes at each place among the others.
        for id in 1..=4 {
            let len = if id == next { 4 } else { 5 };
            give_path(&mut rib, &all[1], id, (len, 0), start);
        }
        give_path(&mut rib, &all[1], 5, (3, 0), start);
        let (at, _) = calm(&mut rib, start);
        outputs(|o| rib.peer_down(all[0].addr, at, o));
        let out = outputs(|o| rib.update(all[1].addr, &withdraw_paths(&[(NET, 5)]), at, o));
        assert_eq!(installed(&out), [Some(gw(&format!("10.{next}.0.2")))]);
        assert_eq!(rib.misplaced(), None);
    }
}

/// What a peer with several paths does.
#[derive(Clone, Debug)]
enum Does {
    Give(usize, u32, usize, u32),
    Take(usize, u32),
    Down(usize),
    Up(usize),
}

fn does() -> impl Strategy<Value = Does> {
    prop_oneof![
        8 => (0usize..5, 0u32..4, 1usize..4, 0u32..3)
            .prop_map(|(p, id, len, med)| Does::Give(p, id, len, med)),
        3 => (0usize..5, 0u32..4).prop_map(|(p, id)| Does::Take(p, id)),
        1 => (0usize..5).prop_map(Does::Down),
        2 => (0usize..5).prop_map(Does::Up),
    ]
}

proptest! {
    /// With paths of the same ASes too, among which MEDs count: what is known of the order is so
    /// after each change, all of it is known once things have been calm, and what goes then, a
    /// path or a peer, is followed by what was said before.
    #[test]
    fn paths_and_peers_take_their_turn(
        steps in prop::collection::vec(does(), 1..50),
        calm_after in 0usize..50,
        by_peer in any::<[bool; 4]>(),
    ) {
        let mut at = now();
        let (mut rib, mut all) = rib_with_paths(5, at);
        // Two of one AS.
        outputs(|o| rib.peer_down(all[4].addr, at, o));
        all[4] = add_path_peer("10.0.0.5", 65_001, 5);
        outputs(|o| rib.peer_up(all[4].clone(), at, o));
        let mut is_known = false;
        for (i, s) in steps.iter().enumerate() {
            match *s {
                Does::Give(p, id, len, med) => give_path(&mut rib, &all[p], id, (len, med), at),
                Does::Take(p, id) => {
                    outputs(|o| rib.update(all[p].addr, &withdraw_paths(&[(NET, id)]), at, o));
                }
                Does::Down(p) => {
                    outputs(|o| rib.peer_down(all[p].addr, at, o));
                    is_known = false;
                }
                Does::Up(p) if rib.peer(all[p].addr).is_none() => {
                    outputs(|o| rib.peer_up(all[p].clone(), at, o));
                }
                Does::Up(_) => {}
            }
            prop_assert_eq!(rib.misplaced(), None);
            prop_assert!(!is_known || rib.unranked() == 0, "{:?}", s);
            prop_assert!(rib.unranked() == 0 || rib.s.backups.next_deadline().is_some());
            if i == calm_after {
                (at, _) = calm(&mut rib, at);
                is_known = rib.s.backups.are_kept();
            }
        }
        (at, _) = calm(&mut rib, at);
        for by_peer in by_peer {
            prop_assert_eq!((rib.unranked(), rib.misplaced()), (0, None));
            let Some(dest) = rib.tables.get(V4).and_then(|t| t.get(p(NET))) else {
                break;
            };
            let key = |i: usize| dest.candidate(i).map(|(r, id)| (r.mark(), id));
            let (of, id) = (rib.s.peer(dest.route(0).peer()).info.addr, dest.id(0));
            let next = match dest.others()[0] {
                _ if !by_peer || !dest.has_paths() => key(1),
                crate::store::Other::At(i) => key(i),
                _ => None,
            };
            if by_peer {
                outputs(|o| rib.peer_down(of, at, o));
            } else {
                outputs(|o| rib.update(of, &withdraw_paths(&[(NET, id)]), at, o));
            }
            let dest = rib.tables.get(V4).and_then(|t| t.get(p(NET)));
            let best = dest.and_then(|d| d.candidate(0)).map(|(r, id)| (r.mark(), id));
            prop_assert_eq!(best, next);
            prop_assert_eq!(rib.misplaced(), None);
            (at, _) = calm(&mut rib, at);
        }
        rib.check_counts();
        rib.check_next_hops();
    }
}
