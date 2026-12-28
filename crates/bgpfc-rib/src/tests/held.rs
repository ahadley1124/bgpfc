//! What pacing has of the attributes that a peer was last sent is a number in the pool, which
//! counts it as it does a route: however a destination comes to be held back no longer, its
//! number is given back.

use bgpfc_wire::community::Community;
use proptest::prelude::*;

use super::groups::{Step, peers, run_with, step};
use super::*;
use crate::{Policies, Retention, Sink, Verdict};

/// Export policies that differ by a number: they mark each route, so that what a peer has
/// is no set of a route's.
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
        if self.0 == 2 && attrs.med() == Some(2) {
            return Verdict::Reject.into();
        }
        Verdict::Accept.into()
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> Verdict {
        match (self.0, attrs.med()) {
            (0, _) | (_, Some(0)) => Verdict::Accept,
            (1, Some(1)) => Verdict::Reject,
            (n, _) => {
                let mut a = attrs.unpack();
                a.add_community(Community(0xfe00_0000 + n));
                Verdict::Modified(a.into())
            }
        }
    }
}

#[derive(Clone, Debug)]
enum Input {
    Of(Step),
    /// Other policies, by their number.
    Policies(u32),
    /// The peer asks for its routes again.
    Refresh(usize),
    /// The peer does not read what it is sent, as is found with the next input.
    Behind(usize),
    /// And has read it.
    Caught(usize),
    /// The next page for a peer, or of what is imported again.
    More(usize),
    /// The session ends, and the routes stay for some time.
    Retain(usize),
    /// The pool looks for what nobody has.
    Sweep,
}

fn input() -> impl Strategy<Value = Input> {
    let who = || 0usize..7;
    prop_oneof![
        16 => step().prop_map(Input::Of),
        2 => (0u32..3).prop_map(Input::Policies),
        2 => who().prop_map(Input::Refresh),
        2 => who().prop_map(Input::Behind),
        2 => who().prop_map(Input::Caught),
        2 => who().prop_map(Input::More),
        1 => who().prop_map(Input::Retain),
        1 => Just(Input::Sweep),
    ]
}

/// Where the outputs go, with peers that are behind.
struct Slow(Vec<IpAddr>);

impl Sink for Slow {
    fn put(&mut self, _: Output) {}

    fn behind(&mut self) -> Vec<IpAddr> {
        std::mem::take(&mut self.0)
    }
}

/// How many destinations are held back with a set that the peer has.
fn with_a_set(rib: &Rib) -> usize {
    let peers = rib.s.peers.iter().flatten();
    let held = peers.flat_map(|p| p.pacing.values().flat_map(crate::pacing::Pacing::all_held));
    held.filter(|(_, h)| h.set().is_some()).count()
}

proptest! {
    /// After every input the pool counts what the tables and pacing have, and nothing is left
    /// once all peers have gone.
    #[test]
    fn numbers_are_held_as_the_pool_counts_them(
        inputs in prop::collection::vec(input(), 1..80),
        page in 1usize..4,
    ) {
        let infos: Vec<PeerInfo> = (peers().into_iter())
            .map(|mut info| {
                // Some are paced from the start.
                if info.router_id.to_u32() % 3 != 0 {
                    info.advertisement_interval = Duration::from_secs(10);
                }
                info
            })
            .collect();
        let every: Vec<IpAddr> = infos.iter().map(|i| i.addr).collect();
        let mut rib = Rib::with_policies(LOCAL_AS, Box::new(Marking(0)));
        rib.set_page(page);
        let mut at = now();
        for info in &infos {
            outputs(|o| rib.peer_up(info.clone(), at, o));
        }
        let mut slow = Slow(Vec::new());
        for i in &inputs {
            match i {
                Input::Of(s) => {
                    if let Step::Wait(secs) = s {
                        at += Duration::from_secs(*secs);
                    }
                    run_with(&mut rib, s, &infos, at, &Some);
                }
                Input::Policies(n) => {
                    rib.set_policies(Box::new(Marking(*n)), &every, at, &mut slow);
                    rib.reimport(&every, at, &mut slow);
                }
                Input::Refresh(p) => rib.refresh(every[*p], V4, at, &mut slow),
                Input::Behind(p) => {
                    // Something is put for somebody, after which it is asked who is.
                    slow.0.push(every[*p]);
                    rib.s.note_behind(&mut slow);
                }
                Input::Caught(p) => rib.catch_up(every[*p], at, &mut slow),
                Input::More(p) => {
                    rib.more(every[*p], at, &mut slow);
                    rib.import_more(at, &mut slow);
                }
                Input::Retain(p) => {
                    let retention = Retention {
                        long_lived: Vec::new(),
                        families: vec![V4],
                        restart_time: Duration::from_secs(20),
                        notification: false,
                    };
                    rib.peer_retain(every[*p], &retention, at, &mut slow);
                }
                Input::Sweep => rib.s.nexthops.pool.sweep(),
            }
            rib.check_next_hops();
        }
        for peer in &every {
            rib.peer_down(*peer, at, &mut slow);
            rib.check_next_hops();
        }
        prop_assert_eq!(with_a_set(&rib), 0);
        prop_assert!(rib.s.deadlines.is_empty());
        rib.s.nexthops.pool.sweep();
        prop_assert!(rib.s.nexthops.pool.is_empty());
    }
}

/// The set that a peer has while a change waits is there though no route has it any more, and
/// goes with whatever ends the wait.
#[test]
fn a_set_that_only_a_waiting_peer_has_stays_until_the_wait_ends() {
    let t0 = Instant::now();
    let nets = ["192.0.2.0/24"];
    let one = peer("10.0.0.1", 65_001, 1);
    let mut two = peer("10.0.0.2", 65_002, 2);
    two.advertisement_interval = Duration::from_secs(30);
    let waiting = || {
        let mut rib = Rib::new(LOCAL_AS);
        outputs(|o| rib.peer_up(one.clone(), t0, o));
        outputs(|o| rib.peer_up(two.clone(), t0, o));
        for (path, s) in [(7, 0), (8, 1)] {
            let update = announce(&nets, &attrs(&[65_001, path], "10.0.0.1"));
            outputs(|o| rib.update(one.addr, &update, secs(t0, s), o));
        }
        assert_eq!((with_a_set(&rib), rib.s.nexthops.pool.len()), (1, 2));
        rib.s.nexthops.pool.sweep();
        let has: Vec<_> = rib.adj_rib_out(two.addr, V4).collect();
        let path: Vec<Asn> = has[0].1.as_path().asns().collect();
        assert_eq!(path, [Asn(65_001), Asn(7)]);
        rib
    };
    // What ends it, and how many sets there are then.
    let check = |mut rib: Rib, left: usize, end: &dyn Fn(&mut Rib, &mut Vec<Output>)| {
        end(&mut rib, &mut Vec::new());
        rib.check_next_hops();
        assert_eq!((with_a_set(&rib), rib.s.nexthops.pool.len()), (0, left));
    };
    let at = secs(t0, 2);
    // Its end, and a new interval.
    check(waiting(), 1, &|rib, o| rib.flush(secs(t0, 30), o));
    check(waiting(), 1, &|rib, o| {
        rib.set_advertisement_interval(two.addr, Duration::ZERO, at, o);
    });
    // The route goes, or is asked for again.
    check(waiting(), 0, &|rib, o| {
        rib.update(one.addr, &withdraw(&nets), at, o);
    });
    check(waiting(), 1, &|rib, o| rib.refresh(two.addr, V4, at, o));
    // Either session ends.
    check(waiting(), 1, &|rib, o| rib.peer_down(two.addr, at, o));
    check(waiting(), 0, &|rib, o| rib.peer_down(one.addr, at, o));
}
