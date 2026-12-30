//! Prefix limits that do not end the session, and the one on what a
//! neighbor is sent (RFC 4271 §6.7, RFC 7454 §8).

use std::collections::{BTreeSet, HashSet};

use bgpfc_wire::update::UpdateMessage;
use proptest::prelude::*;

use super::*;
use crate::limits::RouteSet;
use crate::{LimitReport, Rejected};

const NETS: [&str; 6] = [
    "10.0.0.0/16",
    "10.1.0.0/16",
    "10.2.0.0/16",
    "10.3.0.0/16",
    "10.4.0.0/16",
    "10.5.0.0/16",
];

fn limit(counted: Counted, max: u32, over: Over) -> PrefixLimit {
    PrefixLimit {
        family: V4,
        counted,
        max,
        warn_at: None,
        over,
    }
}

fn reports(out: &[Output]) -> Vec<(Counted, usize, bool)> {
    out.iter()
        .filter_map(|o| match o {
            Output::PrefixLimit(LimitReport {
                limit, count, over, ..
            }) => Some((limit.counted, *count, *over)),
            _ => None,
        })
        .collect()
}

fn asked(out: &[Output]) -> bool {
    out.iter()
        .any(|o| matches!(o, Output::RequestRoutes { families, .. } if families == &[V4]))
}

/// A RIB with e1, which has `limits`, up.
fn with(limits: Vec<PrefixLimit>) -> (Rib, PeerInfo) {
    let mut rib = Rib::new(LOCAL_AS);
    let mut e1 = peer("10.0.0.1", 65_001, 1);
    e1.prefix_limits = limits;
    e1.route_refresh = true;
    outputs(|o| rib.peer_up(e1.clone(), now(), o));
    (rib, e1)
}

fn send(rib: &mut Rib, from: &PeerInfo, nets: &[&str]) -> Vec<Output> {
    let a = attrs(&[from.remote_as.0], &from.addr.to_string());
    outputs(|o| rib.update(from.addr, &announce(nets, &a), now(), o))
}

fn take_back(rib: &mut Rib, from: &PeerInfo, nets: &[&str]) -> Vec<Output> {
    outputs(|o| rib.update(from.addr, &withdraw(nets), now(), o))
}

fn received(rib: &Rib, peer: &PeerInfo) -> usize {
    rib.peer_stats(peer.addr).unwrap().received[0].1
}

#[test]
fn routes_past_a_discarding_limit_are_dropped_and_asked_for_later() {
    let (mut rib, e1) = with(vec![limit(Counted::Accepted, 3, Over::Discard)]);
    // In one UPDATE: three of the four stay, and the FIB never hears of the
    // fourth.
    let out = send(&mut rib, &e1, &NETS[..4]);
    assert_eq!(received(&rib, &e1), 3);
    assert_eq!(fib(&out).len(), 3);
    assert_eq!(reports(&out), [(Counted::Accepted, 3, true)]);
    assert_eq!(limit_hits(&out), []);
    assert_eq!(
        rib.peer_stats(e1.addr).unwrap().over,
        [(V4, Counted::Accepted)]
    );
    // A route it has is replaced and withdrawn all the same, and the limit
    // is reported once.
    let a = attrs(&[65_001, 7], "10.0.0.1");
    let out = outputs(|o| rib.update(e1.addr, &announce(&NETS[..1], &a), now(), o));
    assert_eq!((received(&rib, &e1), reports(&out)), (3, vec![]));
    assert_eq!(rib.candidates(V4, p(NETS[0]))[0].attrs.as_path(), a.as_path);
    let out = send(&mut rib, &e1, &NETS[4..5]);
    assert_eq!((received(&rib, &e1), reports(&out)), (3, vec![]));
    assert!(!asked(&out));
    // Room again: the neighbor is asked for what was dropped.
    let out = take_back(&mut rib, &e1, &NETS[1..2]);
    assert!(asked(&out));
    assert_eq!(rib.peer_stats(e1.addr).unwrap().over, []);
    let out = send(
        &mut rib,
        &e1,
        &["10.0.0.0/16", "10.2.0.0/16", "10.3.0.0/16"],
    );
    assert_eq!((received(&rib, &e1), reports(&out)), (3, vec![]));
}

#[test]
fn a_higher_limit_asks_for_what_the_old_one_dropped() {
    let (mut rib, e1) = with(vec![limit(Counted::Accepted, 2, Over::Discard)]);
    send(&mut rib, &e1, &NETS[..4]);
    let raised = vec![limit(Counted::Accepted, 9, Over::Discard)];
    let out = outputs(|o| rib.set_prefix_limits(e1.addr, raised.clone(), now(), o));
    assert!(asked(&out));
    let out = outputs(|o| rib.set_prefix_limits(e1.addr, raised, now(), o));
    assert_eq!(out, []);
    send(&mut rib, &e1, &NETS[..4]);
    assert_eq!(received(&rib, &e1), 4);
    // A lower one keeps what is there and takes no more.
    let lowered = vec![limit(Counted::Accepted, 3, Over::Discard)];
    outputs(|o| rib.set_prefix_limits(e1.addr, lowered, now(), o));
    let out = send(&mut rib, &e1, &NETS[4..5]);
    assert_eq!(reports(&out), [(Counted::Accepted, 4, true)]);
    assert_eq!(received(&rib, &e1), 4);
}

#[test]
fn a_logging_limit_and_the_warning_report_once_until_the_count_falls() {
    let (mut rib, e1) = with(vec![PrefixLimit {
        warn_at: Some(2),
        ..limit(Counted::Accepted, 3, Over::Keep)
    }]);
    let mut steps = Vec::new();
    for net in &NETS[..5] {
        steps.extend(reports(&send(&mut rib, &e1, &[net])));
    }
    assert_eq!(
        steps,
        [(Counted::Accepted, 2, false), (Counted::Accepted, 4, true)]
    );
    assert_eq!(received(&rib, &e1), 5);
    // Down to two and up again: over once more, without a second warning.
    assert_eq!(reports(&take_back(&mut rib, &e1, &NETS[..3])), []);
    let out = send(&mut rib, &e1, &NETS[..2]);
    assert_eq!(reports(&out), [(Counted::Accepted, 4, true)]);
    // Below the level of the warning, both start over.
    take_back(&mut rib, &e1, &NETS);
    let out = send(&mut rib, &e1, &NETS[..2]);
    assert_eq!(reports(&out), [(Counted::Accepted, 2, false)]);
}

#[test]
fn a_limit_on_routes_received_counts_what_policy_rejects() {
    let end = Over::End {
        restart: Some(Duration::from_secs(60)),
    };
    let (mut rib, e1) = with(vec![limit(Counted::Received, 3, end)]);
    outputs(|o| rib.set_policies(Box::new(RejectOne(p(NETS[0]))), &[], now(), o));
    let out = send(&mut rib, &e1, &NETS[..3]);
    assert_eq!((received(&rib, &e1), limit_hits(&out)), (2, vec![]));
    // The rejected route again, and gone and back: still one.
    for _ in 0..2 {
        assert_eq!(limit_hits(&send(&mut rib, &e1, &NETS[..1])), []);
        take_back(&mut rib, &e1, &NETS[..1]);
    }
    assert_eq!(limit_hits(&send(&mut rib, &e1, &NETS[..1])), []);
    let out = send(&mut rib, &e1, &NETS[3..4]);
    assert_eq!(limit_hits(&out), [(e1.addr, V4, 3)]);
    let restart = out.iter().find_map(|o| match o {
        Output::PrefixLimitExceeded { limit, .. } => limit.restart(),
        _ => None,
    });
    assert_eq!(restart, Some(Duration::from_secs(60)));
    assert!(rib.peer_stats(e1.addr).is_none());
}

/// What a neighbor has, from the UPDATEs it was sent.
fn apply_sent(out: &[Output], to: &PeerInfo, has: &mut BTreeSet<Prefix>) {
    for messages in sends(out, to.addr) {
        for m in decode_sent(messages, to) {
            let UpdateMessage {
                withdrawn, nlri, ..
            } = m;
            for p in withdrawn {
                has.remove(&p);
            }
            has.extend(nlri);
        }
    }
}

pub(super) fn unpaced(mut info: PeerInfo) -> PeerInfo {
    info.advertisement_interval = Duration::ZERO;
    info
}

#[test]
fn a_limit_on_routes_sent_holds_new_ones_back_until_there_is_room() {
    let (mut rib, e1) = with(vec![]);
    let mut e2 = unpaced(peer("10.0.0.2", 65_002, 2));
    e2.prefix_limits = vec![limit(Counted::Sent, 2, Over::Discard)];
    let mut has = BTreeSet::new();
    outputs(|o| rib.peer_up(e2.clone(), now(), o));
    let out = send(&mut rib, &e1, &NETS[..4]);
    apply_sent(&out, &e2, &mut has);
    assert_eq!(reports(&out), [(Counted::Sent, 2, true)]);
    assert_eq!(has.len(), 2);
    assert_eq!(
        rib.peer_stats(e2.addr).unwrap().advertised,
        [(V4, 2), (V6, 0)]
    );
    // One it was not sent goes: nothing to tell it.
    let gone = NETS[..4].iter().find(|n| !has.contains(&p(n))).unwrap();
    let out = take_back(&mut rib, &e1, &[gone]);
    assert_eq!(sends(&out, e2.addr).len(), 0);
    // One it has goes: the last one takes its place.
    let first = has.first().unwrap().to_string();
    let out = take_back(&mut rib, &e1, &[&first]);
    apply_sent(&out, &e2, &mut has);
    assert_eq!(has.len(), 2);
    assert!(!has.contains(&p(&first)));
    // Without the limit it gets the rest, and with a new one of 1 it keeps
    // one route.
    send(&mut rib, &e1, &NETS);
    let out = outputs(|o| rib.set_prefix_limits(e2.addr, Vec::new(), now(), o));
    apply_sent(&out, &e2, &mut has);
    assert_eq!(has.len(), 6);
    let one = vec![limit(Counted::Sent, 1, Over::Discard)];
    let out = outputs(|o| rib.set_prefix_limits(e2.addr, one, now(), o));
    apply_sent(&out, &e2, &mut has);
    assert_eq!(has.len(), 1);
}

#[test]
fn a_limit_on_routes_sent_ends_the_session_or_says_so() {
    let (mut rib, e1) = with(vec![]);
    let mut e2 = unpaced(peer("10.0.0.2", 65_002, 2));
    let restart = Some(Duration::from_secs(60));
    let ends = limit(Counted::Sent, 2, Over::End { restart });
    e2.prefix_limits = vec![ends];
    let mut has = BTreeSet::new();
    outputs(|o| rib.peer_up(e2.clone(), now(), o));
    send(&mut rib, &e2, &["203.0.113.0/24"]);
    let hits = |out: &[Output]| -> Vec<(IpAddr, PrefixLimit)> {
        let one = |o: &Output| match o {
            Output::PrefixLimitExceeded { peer, limit } => Some((*peer, *limit)),
            _ => None,
        };
        out.iter().filter_map(one).collect()
    };
    let out = send(&mut rib, &e1, &NETS[..2]);
    apply_sent(&out, &e2, &mut has);
    assert_eq!((has.len(), hits(&out)), (2, vec![]));
    // It is told once, never has more than it may, and what it sent stands until it is down.
    let out = send(&mut rib, &e1, &NETS[2..4]);
    apply_sent(&out, &e2, &mut has);
    assert_eq!((has.len(), hits(&out)), (2, vec![(e2.addr, ends)]));
    let out = send(&mut rib, &e1, &NETS[4..5]);
    apply_sent(&out, &e2, &mut has);
    assert_eq!((has.len(), hits(&out)), (2, vec![]));
    assert_eq!(
        rib.peer_stats(e2.addr).unwrap().received,
        [(V4, 1), (V6, 0)]
    );
    // So it is at the start, and with a limit that a reload brings.
    outputs(|o| rib.peer_down(e2.addr, now(), o));
    let out = outputs(|o| rib.peer_up(e2.clone(), now(), o));
    assert_eq!(hits(&out), [(e2.addr, ends)]);
    let keeps = limit(Counted::Sent, 2, Over::Keep);
    has.clear();
    apply_sent(&out, &e2, &mut has);
    let out = outputs(|o| rib.set_prefix_limits(e2.addr, vec![keeps], now(), o));
    apply_sent(&out, &e2, &mut has);
    // All the same, and a word about it.
    assert_eq!((has.len(), hits(&out)), (5, vec![]));
    assert_eq!(reports(&out), [(Counted::Sent, 5, true)]);
    let one = limit(Counted::Sent, 1, Over::End { restart });
    let out = outputs(|o| rib.set_prefix_limits(e2.addr, vec![one], now(), o));
    assert_eq!(hits(&out), [(e2.addr, one)]);
}

proptest! {
    /// Whatever comes and goes, a neighbor never has more than its limit,
    /// has only routes there are, and has as many of those as the limit
    /// leaves room for but for the tenth that keeps it from being sent
    /// everything over and over.
    #[test]
    fn a_neighbor_never_has_more_than_its_limit(
        steps in proptest::collection::vec((any::<bool>(), 0usize..6, 1usize..4, 1u32..8), 1..24),
    ) {
        let (mut rib, e1) = with(vec![]);
        let mut e2 = unpaced(peer("10.0.0.2", 65_002, 2));
        let mut max = 3;
        e2.prefix_limits = vec![limit(Counted::Sent, max, Over::Discard)];
        outputs(|o| rib.peer_up(e2.clone(), now(), o));
        let mut there = BTreeSet::new();
        let mut has = BTreeSet::new();
        for (come, from, n, new_max) in steps {
            let nets = &NETS[from..(from + n).min(NETS.len())];
            let out = if come {
                there.extend(nets.iter().map(|n| p(n)));
                send(&mut rib, &e1, nets)
            } else {
                for n in nets {
                    there.remove(&p(n));
                }
                take_back(&mut rib, &e1, nets)
            };
            apply_sent(&out, &e2, &mut has);
            prop_assert!(has.is_subset(&there));
            prop_assert!(has.len() <= max as usize);
            let least = there.len().min((max - max.div_ceil(10)) as usize);
            prop_assert!(has.len() >= least, "{has:?} of {there:?}, max {max}");
            if new_max % 3 == 0 {
                max = new_max;
                let new = vec![limit(Counted::Sent, max, Over::Discard)];
                let out = outputs(|o| rib.set_prefix_limits(e2.addr, new, now(), o));
                apply_sent(&out, &e2, &mut has);
                prop_assert_eq!(has.len(), there.len().min(max as usize));
            }
        }
    }
}

/// BIRD's `receive limit` counts what is kept, and so do both limits with a policy that rejects
/// some: those are kept only where they are to be looked at, and the limit on the accepted ones
/// passes over them.
#[test]
fn a_limit_on_routes_kept_counts_rejected_ones_if_they_are_held() {
    let limits = |over| {
        vec![
            limit(Counted::Kept, 4, over),
            limit(Counted::Accepted, 2, Over::Keep),
        ]
    };
    let start = |rejected, over| {
        let mut rib = Rib::with_policies(LOCAL_AS, Box::new(RejectOne(p(NETS[0]))));
        let mut e1 = peer("10.0.0.1", 65_001, 1);
        (e1.prefix_limits, e1.route_refresh) = (limits(over), true);
        e1.options.rejected = rejected;
        outputs(|o| rib.peer_up(e1.clone(), now(), o));
        (rib, e1)
    };
    // One of the six is rejected and gone.
    let (mut rib, e1) = start(Rejected::Dropped, Over::Keep);
    let out = send(&mut rib, &e1, &NETS);
    let both = |kept, accepted| {
        [
            (Counted::Kept, kept, true),
            (Counted::Accepted, accepted, true),
        ]
    };
    assert_eq!(received(&rib, &e1), 5);
    assert_eq!(reports(&out), both(5, 5));
    // Or held, and none of those accepted.
    let (mut rib, e1) = start(Rejected::Held, Over::Keep);
    assert_eq!(reports(&send(&mut rib, &e1, &NETS[..3])), []);
    let out = send(&mut rib, &e1, &NETS[3..]);
    assert_eq!(reports(&out), both(6, 5));
    rib.check_counts();
    // The fifth is not kept, whatever it is; one that is there may change.
    let (mut rib, e1) = start(Rejected::Held, Over::Discard);
    let out = send(&mut rib, &e1, &NETS[2..]);
    assert_eq!(reports(&out), [(Counted::Accepted, 4, true)]);
    let out = send(&mut rib, &e1, &NETS[..3]);
    assert_eq!(
        (received(&rib, &e1), reports(&out)),
        (4, vec![(Counted::Kept, 4, true)])
    );
    let out = take_back(&mut rib, &e1, &NETS[2..3]);
    assert!(asked(&out));
    let end = Over::End { restart: None };
    let (mut rib, e1) = start(Rejected::Held, end);
    assert_eq!(limit_hits(&send(&mut rib, &e1, &NETS[..4])), []);
    let hits = limit_hits(&send(&mut rib, &e1, &NETS[4..]));
    assert_eq!(hits.len(), 1);
}

/// A destination of each kind, and few of each, so that one is met with and without an
/// identifier.
fn destination() -> impl Strategy<Value = Prefix> {
    prop_oneof![
        (0u8..4).prop_map(|n| p(&format!("10.{n}.0.0/16"))),
        (0u8..4).prop_map(|n| p(&format!("2001:db8:{n}::/48"))),
        (0u8..4).prop_map(|n| Prefix::Object([0, 0, 0, n])),
    ]
}

/// Path Identifiers, zero among them, which is one like any other (RFC 7911 §3).
fn identifier() -> impl Strategy<Value = u32> {
    prop_oneof![Just(0), Just(1), Just(u32::MAX)]
}

proptest! {
    /// The set of routes that a limit counts is a set of prefixes and identifiers.
    #[test]
    fn the_set_of_a_limit_is_a_set_of_prefixes_and_identifiers(
        steps in proptest::collection::vec((any::<bool>(), destination(), identifier()), 0..200),
    ) {
        let mut set = RouteSet::default();
        let mut model = HashSet::new();
        for (put, prefix, id) in steps {
            let route = (prefix, id);
            if put {
                prop_assert_eq!(set.insert(route), model.insert(route));
            } else {
                prop_assert_eq!(set.remove(&route), model.remove(&route));
            }
            for other in [0, 1, u32::MAX] {
                let of = (prefix, other);
                prop_assert_eq!(set.contains(&of), model.contains(&of));
            }
            prop_assert_eq!(set.len(), model.len());
        }
        let mut prefixes: Vec<Prefix> = set.prefixes().collect();
        let mut expected: Vec<Prefix> = model.iter().map(|(prefix, _)| *prefix).collect();
        prefixes.sort_unstable();
        expected.sort_unstable();
        prop_assert_eq!(prefixes, expected);
    }
}
