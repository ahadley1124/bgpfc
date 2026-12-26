//! Peers that are told the same are told it at once, and exactly what each would be
//! told by itself.

use std::collections::BTreeSet;

use bgpfc_wire::community::Community;
use proptest::prelude::*;

use super::*;
use crate::attrs::Forward;
use crate::{Policies, Verdict};

/// By the MED of the route: some are kept back, some changed. Whether `together` or
/// for each peer by itself.
pub(super) struct ByMed {
    pub(super) together: bool,
}

impl Policies for ByMed {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> crate::Imported {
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
        match attrs.med() {
            Some(1) => Verdict::Reject,
            Some(2) => {
                let mut a = attrs.unpack();
                a.communities = [Community(0xfe00_0001)].into();
                Verdict::Modified(a.into())
            }
            // As `next hop keep` of BIRD has it.
            Some(3) => {
                let mut a = attrs.unpack();
                a.marks.forward = Forward::Given;
                Verdict::Modified(a.into())
            }
            _ => Verdict::Accept,
        }
    }

    fn exports_alike(&self, _: &PeerInfo, _: &PeerInfo) -> bool {
        self.together
    }
}

#[derive(Clone, Debug)]
pub(super) enum Step {
    /// By a peer, some of the destinations, with this MED, path length and next hop.
    Announce(usize, Vec<usize>, u32, usize, usize),
    Withdraw(usize, Vec<usize>),
    Down(usize),
    Up(usize),
    Interval(usize, u64),
    Drain(Vec<usize>),
    /// Seconds that pass.
    Wait(u64),
}

const DESTINATIONS: [&str; 5] = [
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/25",
    "2001:db8:1::/48",
    "2001:db8:2::/48",
];

pub(super) fn step() -> impl Strategy<Value = Step> {
    let some = || prop::collection::vec(0..DESTINATIONS.len(), 1..4);
    prop_oneof![
        8 => (0usize..7, some(), 0u32..4, 1usize..4, 0usize..9)
            .prop_map(|(p, d, m, l, h)| Step::Announce(p, d, m, l, h)),
        4 => (0usize..7, some()).prop_map(|(p, d)| Step::Withdraw(p, d)),
        1 => (0usize..7).prop_map(Step::Down),
        2 => (0usize..7).prop_map(Step::Up),
        1 => (0usize..7, prop_oneof![Just(0u64), Just(5)]).prop_map(|(p, s)| Step::Interval(p, s)),
        1 => prop::collection::vec(0usize..7, 0..2).prop_map(Step::Drain),
        1 => (0u64..8).prop_map(Step::Wait),
    ]
}

/// Four external peers and three internal ones, whose groups are apart.
pub(super) fn peers() -> Vec<PeerInfo> {
    (1..=7u8)
        .map(|i| {
            let asn = if i < 5 {
                65_000 + u32::from(i)
            } else {
                LOCAL_AS.0
            };
            peer(&format!("10.0.0.{i}"), asn, u32::from(i))
        })
        .collect()
}

/// What `to` reads in `out`: destinations withdrawn, and announced with what.
pub(super) fn read(out: &[Output], to: &PeerInfo) -> BTreeSet<String> {
    (sends(out, to.addr).into_iter())
        .flat_map(|m| decode_sent(m, to))
        .flat_map(|m| {
            let next_hop = m.mp_reach.as_ref().map(|r| r.next_hop);
            let with = format!("{next_hop:?} {:?}", m.attributes);
            let gone = m.mp_unreach.into_iter().flat_map(|u| u.withdrawn);
            let gone = gone.chain(m.withdrawn).map(|p| format!("no {p}"));
            let here = m.mp_reach.into_iter().flat_map(|r| r.nlri);
            let here = here.chain(m.nlri).map(|p| format!("{p} {with}"));
            gone.chain(here).collect::<Vec<_>>()
        })
        .collect()
}

fn run(rib: &mut Rib, step: &Step, infos: &[PeerInfo], at: Instant) -> Vec<Output> {
    run_with(rib, step, infos, at, &Some)
}

/// The same with what `given` makes of each UPDATE.
pub(super) fn run_with(
    rib: &mut Rib,
    step: &Step,
    infos: &[PeerInfo],
    at: Instant,
    given: &dyn Fn(DecodedUpdate) -> Option<DecodedUpdate>,
) -> Vec<Output> {
    outputs(|o| match step {
        Step::Announce(p, some, med, len, hop) => {
            let info = &infos[*p];
            for v6 in [false, true] {
                let of = |d: &&str| d.contains(':') == v6;
                let some: Vec<&str> = some.iter().map(|d| DESTINATIONS[*d]).filter(of).collect();
                if some.is_empty() {
                    continue;
                }
                let first = if info.kind == PeerKind::External {
                    info.remote_as.0
                } else {
                    65_100
                };
                let path: Vec<u32> = (0..*len)
                    .map(|i| if i == 0 { first } else { 65_200 })
                    .collect();
                // One in some cases that is a peer's own.
                let next_hop = if v6 {
                    format!("2001:db8:ffff::{hop}")
                } else {
                    format!("10.0.0.{}", hop + 1)
                };
                let mut a = attrs(&path, &next_hop);
                a.med = Some(*med);
                if let Some(u) = given(announce(&some, &a)) {
                    rib.update(info.addr, &u, at, o);
                }
            }
        }
        Step::Withdraw(p, some) => {
            for d in some {
                if let Some(u) = given(withdraw(&[DESTINATIONS[*d]])) {
                    rib.update(infos[*p].addr, &u, at, o);
                }
            }
        }
        Step::Down(p) => rib.peer_down(infos[*p].addr, at, o),
        Step::Up(p) => {
            if rib.peer(infos[*p].addr).is_none() {
                rib.peer_up(infos[*p].clone(), at, o);
            }
        }
        Step::Interval(p, s) => {
            rib.set_advertisement_interval(infos[*p].addr, Duration::from_secs(*s), at, o);
        }
        Step::Drain(some) => {
            rib.set_draining(some.iter().map(|p| infos[*p].addr).collect(), at, o);
        }
        Step::Wait(_) => rib.flush(at, o),
    })
}

proptest! {
    /// After every input each peer has been sent the same as by a RIB that asks for
    /// each by itself, and is counted to have as many routes.
    #[test]
    fn a_group_is_told_what_each_would_be_told(steps in prop::collection::vec(step(), 1..40)) {
        let infos = peers();
        let mut ribs = [true, false]
            .map(|together| Rib::with_policies(LOCAL_AS, Box::new(ByMed { together })));
        let mut at = now();
        for info in &infos {
            for rib in &mut ribs {
                outputs(|o| rib.peer_up(info.clone(), at, o));
            }
        }
        let mut shared = 0;
        for s in &steps {
            if let Step::Wait(secs) = s {
                at += Duration::from_secs(*secs);
            }
            let [a, b] = ribs.each_mut().map(|rib| run(rib, s, &infos, at));
            let count = |out: &[Output]| {
                out.iter().filter(|o| matches!(o, Output::SendAll { .. })).count()
            };
            shared += count(&a);
            prop_assert_eq!(count(&b), 0);
            for info in &infos {
                prop_assert_eq!(read(&a, info), read(&b, info), "{:?} to {}", s, info.addr);
                let advertised = ribs.each_ref().map(|r| {
                    r.peer_stats(info.addr).map(|s| s.advertised)
                });
                prop_assert_eq!(&advertised[0], &advertised[1], "{:?} to {}", s, info.addr);
            }
        }
        // It is about groups.
        prop_assume!(steps.len() < 20 || shared > 0);
    }
}

/// A route that goes through one of the peers, which is not told of it, is told to the others.
#[test]
fn others_hear_of_a_route_through_one_of_them() {
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(ByMed { together: true }));
    let all = peers();
    for info in [&all[0], &all[1], &all[2], &all[4]] {
        outputs(|o| rib.peer_up(info.clone(), now(), o));
    }
    let mut a = attrs(&[65_100], "10.0.0.1");
    a.med = Some(3);
    let update = announce(&["192.0.2.0/24"], &a);
    let out = outputs(|o| rib.update(all[4].addr, &update, now(), o));
    let told = [0, 1, 2].map(|i| read(&out, &all[i]).len());
    assert_eq!(told, [0, 1, 1]);
}

/// Two of three peers hear of a route from the third in one message, and the third
/// of the withdrawal of what it had before.
#[test]
fn one_message_is_for_all_but_the_peer_the_route_is_from() {
    let mut rib = Rib::new(LOCAL_AS);
    let infos = &peers()[..3];
    for info in infos {
        outputs(|o| rib.peer_up(info.clone(), now(), o));
    }
    let path = |info: &PeerInfo, n: usize| attrs(&vec![info.remote_as.0; n], "10.0.0.9");
    let first = announce(&["192.0.2.0/24"], &path(&infos[0], 2));
    let out = outputs(|o| rib.update(infos[0].addr, &first, now(), o));
    let sent: Vec<_> = out.iter().filter_map(Output::updates).collect();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, [infos[1].addr, infos[2].addr]);
    // A better one from the second: the first hears of it with the third.
    let better = announce(&["192.0.2.0/24"], &path(&infos[1], 1));
    let out = outputs(|o| rib.update(infos[1].addr, &better, now(), o));
    let sent: Vec<_> = out.iter().filter_map(Output::updates).collect();
    let to: Vec<_> = sent.iter().map(|(peers, _)| peers.clone()).collect();
    assert_eq!(
        to,
        [vec![infos[0].addr, infos[2].addr], vec![infos[1].addr]]
    );
    assert_eq!(read(&out, &infos[1]), ["no 192.0.2.0/24".to_owned()].into());
}
