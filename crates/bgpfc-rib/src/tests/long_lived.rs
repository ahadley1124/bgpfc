//! Long-Lived Graceful Restart (RFC 9494): routes kept beyond the Restart
//! Time, how they are used and passed on, and what ends them.

use super::*;
use crate::{AcceptAll, Imported, PeerRestart, Policies, Restart, Retention, StaleEnd, Verdict};

const NET: &str = "203.0.113.0/24";
const OTHER: &str = "198.51.100.0/24";
const RESTART: u64 = 120;
const LONG: u64 = 3600;

fn at(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

/// An external neighbor with Graceful Restart, and the long-lived one if
/// `long`, with the F bit `forwarding`.
fn gr(n: u8, long: bool, forwarding: bool) -> PeerInfo {
    let mut info = super::peer(&format!("10.0.0.{n}"), 65_000 + u32::from(n), u32::from(n));
    info.advertisement_interval = Duration::ZERO;
    info.options.long_lived.theirs = long;
    info.restart = Some(Restart {
        peer: Some(PeerRestart {
            restarting: false,
            families: vec![(V4, forwarding)],
            long_lived: long.then_some((V4, forwarding)).into_iter().collect(),
        }),
        stale_time: at(360),
    });
    info
}

fn retention(restart_time: u64) -> Retention {
    Retention {
        families: vec![V4],
        restart_time: at(restart_time),
        long_lived: vec![(V4, at(LONG))],
        notification: true,
    }
}

/// A route of peer `n`, whose path is `more` longer than it need be.
fn route(n: u8, more: usize) -> PathAttrs {
    let mut path = vec![65_000 + u32::from(n)];
    path.extend(vec![64_496; more]);
    attrs(&path, &format!("10.0.0.{n}"))
}

/// What the last UPDATE to a peer says of its routes.
#[derive(Debug, PartialEq, Eq)]
enum Told {
    Nothing,
    Withdrawn,
    /// Announced, with these communities.
    Announced(Vec<Community>),
}

fn last(out: &[Output], to: &PeerInfo) -> Told {
    let messages: Vec<Vec<u8>> = (sends(out, to.addr).into_iter().flatten().cloned()).collect();
    let decoded = decode_sent(&messages, to);
    let news = |m: &&UpdateMessage| !m.nlri.is_empty() || !m.withdrawn.is_empty();
    match decoded.iter().rfind(news) {
        None => Told::Nothing,
        Some(m) if m.nlri.is_empty() => Told::Withdrawn,
        Some(m) => {
            let a = PathAttrs::from_update(m, NextHop::Ipv4(m.next_hop().unwrap()));
            Told::Announced(a.communities.to_vec())
        }
    }
}

fn best(rib: &Rib, prefix: &str) -> Option<IpAddr> {
    let prefix = p(prefix);
    rib.loc_rib(V4)
        .find(|(q, _)| *q == prefix)
        .map(|(_, r)| r.peer)
}

fn removed(out: &[Output]) -> Vec<(usize, StaleEnd)> {
    out.iter()
        .filter_map(|o| match o {
            Output::StaleRemoved { routes, why, .. } => Some((*routes, *why)),
            _ => None,
        })
        .collect()
}

/// 10.0.0.1, whose routes are about to become stale; 10.0.0.2 takes such
/// routes, 10.0.0.3 does not.
fn rib(policies: Box<dyn Policies>, t0: Instant) -> (Rib, [PeerInfo; 3]) {
    let peers = [gr(1, true, true), gr(2, true, true), gr(3, false, true)];
    let mut rib = Rib::with_policies(LOCAL_AS, policies);
    for info in &peers {
        outputs(|o| rib.peer_up(info.clone(), t0, o));
        outputs(|o| rib.end_of_rib(info.addr, V4, t0, o));
    }
    (rib, peers)
}

#[test]
fn a_route_kept_beyond_the_restart_time_is_the_last_resort() {
    let t0 = now();
    let (mut rib, [a, takes, plain]) = rib(Box::new(AcceptAll), t0);
    let mut unwilling = route(1, 0);
    unwilling.add_community(Community::NO_LLGR);
    outputs(|o| rib.update(a.addr, &announce(&[NET], &route(1, 0)), t0, o));
    outputs(|o| rib.update(a.addr, &announce(&[OTHER], &unwilling), t0, o));
    outputs(|o| assert_eq!(rib.peer_retain(a.addr, &retention(RESTART), t0, o), 2));

    // Up to the Restart Time nothing is different (§4.2: "route preference
    // would not be affected").
    assert_eq!(rib.next_deadline(), Some(t0 + at(RESTART)));
    let out = outputs(|o| rib.flush(t0 + at(RESTART - 1), o));
    assert!(out.is_empty(), "{out:?}");

    // Then the route has the community, and goes only to who knows it; the
    // one with NO_LLGR is gone.
    let t1 = t0 + at(RESTART);
    let out = outputs(|o| rib.flush(t1, o));
    assert_eq!(removed(&out), [(1, StaleEnd::NotLongLived)]);
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::LongLived { routes: 1, time, .. } if *time == at(LONG)))
    );
    assert_eq!(best(&rib, OTHER), None);
    assert_eq!(best(&rib, NET), Some(a.addr));
    // RFC 4271 §5: the attribute is not the originator's.
    assert!(rib.routes(V4, p(NET))[0].attrs.partial().has(8));
    assert_eq!(
        last(&out, &takes),
        Told::Announced(vec![Community::LLGR_STALE])
    );
    assert_eq!(last(&out, &plain), Told::Withdrawn);
    let stale = &rib.stale_peers(t1)[0];
    assert_eq!(stale.long_lived, [(V4, at(LONG))]);
    assert_eq!(stale.restart_in, None);

    // §4.4: any other route is preferred, however long its path.
    let out = outputs(|o| rib.update(takes.addr, &announce(&[NET], &route(2, 9)), t1, o));
    assert_eq!(best(&rib, NET), Some(takes.addr));
    assert_eq!(last(&out, &plain), Told::Announced(Vec::new()));
    outputs(|o| rib.update(takes.addr, &withdraw(&[NET]), t1, o));
    assert_eq!(best(&rib, NET), Some(a.addr));

    // "If the timer ... expires before the session is re-established, the
    // helper MUST delete all stale routes".
    let out = outputs(|o| rib.flush(t1 + at(LONG), o));
    assert_eq!(removed(&out), [(1, StaleEnd::LongLivedTimer)]);
    assert_eq!(best(&rib, NET), None);
    assert_eq!(rib.next_deadline(), None);
    assert_eq!(rib.stale_peers(t1), []);
    assert_eq!(rib.routes_held(), 0);
}

#[test]
fn without_a_restart_time_the_long_lived_period_begins_at_once() {
    // §4.2: "the GR Restart Time shall be deemed zero for those AFIs/SAFIs
    // that are not listed", and "if the Restart Time is zero ... only the
    // procedures particular to LLGR would apply".
    let t0 = now();
    let unlisted = Retention {
        families: Vec::new(),
        ..retention(RESTART)
    };
    for retention in [retention(0), unlisted] {
        let (mut rib, [a, takes, plain]) = rib(Box::new(AcceptAll), t0);
        outputs(|o| rib.update(a.addr, &announce(&[NET], &route(1, 0)), t0, o));
        let out = outputs(|o| assert_eq!(rib.peer_retain(a.addr, &retention, t0, o), 1));
        assert_eq!(
            last(&out, &takes),
            Told::Announced(vec![Community::LLGR_STALE])
        );
        assert_eq!(last(&out, &plain), Told::Withdrawn);
        // The Restart Time passing changes nothing more.
        outputs(|o| rib.flush(t0 + at(RESTART), o));
        assert_eq!(best(&rib, NET), Some(a.addr));
        outputs(|o| rib.flush(t0 + at(LONG), o));
        assert_eq!(best(&rib, NET), None);
        assert_eq!(rib.next_deadline(), None);
    }
}

#[test]
fn the_timer_goes_on_over_new_sessions_until_the_end_of_rib() {
    let t0 = now();
    let t1 = t0 + at(RESTART);
    let long_lived = || {
        let (mut rib, peers) = rib(Box::new(AcceptAll), t0);
        let a = &peers[0];
        outputs(|o| rib.update(a.addr, &announce(&[NET, OTHER], &route(1, 0)), t0, o));
        outputs(|o| {
            rib.peer_retain(a.addr, &retention(RESTART), t0, o);
        });
        outputs(|o| rib.flush(t1, o));
        (rib, peers)
    };

    // §4.2: "the F bit for a specific address family is not set in the newly
    // received LLGR Capability", or there is none: the routes go.
    for back in [gr(1, true, false), gr(1, false, true)] {
        let (mut rib, _) = long_lived();
        let out = outputs(|o| rib.peer_up(back, t1 + at(5), o));
        assert_eq!(removed(&out), [(2, StaleEnd::NoForwardingState)]);
        assert_eq!(rib.next_deadline(), None);
    }

    // The session is back and gone again, without the N bit: "the previously
    // marked stale routes MUST NOT be deleted before the timer for the
    // Long-Lived Stale Time expires".
    let (mut rib, [a, takes, _]) = long_lived();
    outputs(|o| rib.peer_up(a.clone(), t1 + at(5), o));
    assert_eq!(rib.next_deadline(), Some(t1 + at(LONG)));
    let out = outputs(|o| rib.update(a.addr, &announce(&[NET], &route(1, 1)), t1 + at(6), o));
    assert_eq!(last(&out, &takes), Told::Announced(Vec::new()));
    let again = Retention {
        notification: false,
        ..retention(RESTART)
    };
    outputs(|o| assert_eq!(rib.peer_retain(a.addr, &again, t1 + at(7), o), 2));
    assert_eq!(best(&rib, OTHER), Some(a.addr));
    // Both end with the first timer.
    outputs(|o| rib.flush(t1 + at(7 + RESTART), o));
    let left = LONG - 7 - RESTART;
    let stale = &rib.stale_peers(t1 + at(7 + RESTART))[0];
    assert_eq!(stale.long_lived, [(V4, at(left))]);
    outputs(|o| rib.peer_up(a.clone(), t1 + at(300), o));
    // "If the timer expires during synchronization with the peer, any stale
    // routes that the peer has not refreshed are removed."
    outputs(|o| rib.update(a.addr, &announce(&[NET], &route(1, 0)), t1 + at(301), o));
    let out = outputs(|o| rib.flush(t1 + at(LONG), o));
    assert_eq!(removed(&out), [(1, StaleEnd::LongLivedTimer)]);
    assert_eq!((best(&rib, NET), best(&rib, OTHER)), (Some(a.addr), None));
    assert_eq!(rib.stale_peers(t1), []);

    // The End-of-RIB stops the timer.
    let (mut rib, [a, ..]) = long_lived();
    outputs(|o| rib.peer_up(a.clone(), t1 + at(5), o));
    outputs(|o| rib.update(a.addr, &announce(&[NET], &route(1, 0)), t1 + at(6), o));
    let out = outputs(|o| rib.end_of_rib(a.addr, V4, t1 + at(7), o));
    assert_eq!(removed(&out), [(1, StaleEnd::EndOfRib)]);
    assert_eq!(rib.next_deadline(), None);
}

/// Policy that takes every community off, both ways.
struct Strip;

impl Policies for Strip {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> Imported {
        Strip::stripped(attrs).into()
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> Verdict {
        Strip::stripped(attrs)
    }
}

impl Strip {
    fn stripped(attrs: &AttrSet) -> Verdict {
        let mut a = attrs.unpack();
        a.communities = Box::default();
        Verdict::Modified(a.into())
    }
}

/// Policy as a file of BIRD's has it, that prefers the routes of one neighbor.
struct Prefers;

impl Policies for Prefers {
    fn import(
        &self,
        peer: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> Imported {
        let mut a = attrs.unpack();
        let preference = Some(if peer.remote_as.0 == 65_001 { 170 } else { 100 });
        a.extra.get_or_insert_default().preference = preference;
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

    fn as_in_bird(&self) -> bool {
        true
    }
}

/// BIRD compares routes of one preference alone, stale ones among them, and does not look for
/// the community towards a neighbor whose communities are not to be interpreted.
#[test]
fn a_preference_counts_before_a_stale_route_does() {
    let t0 = now();
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(Prefers));
    let plain = gr(3, false, false);
    let mut passed = gr(4, false, false);
    passed.options.passes.communities = crate::peer::Communities::Passed;
    let (a, b) = (gr(1, true, true), gr(2, true, true));
    for info in [&a, &b, &plain, &passed] {
        outputs(|o| rib.peer_up(info.clone(), t0, o));
    }
    outputs(|o| rib.update(b.addr, &announce(&[NET], &route(2, 0)), t0, o));
    let mut stale = route(1, 0);
    stale.add_community(Community::LLGR_STALE);
    let out = outputs(|o| rib.update(a.addr, &announce(&[NET], &stale), t0, o));
    assert_eq!(best(&rib, NET), Some(a.addr));
    assert_eq!(last(&out, &plain), Told::Withdrawn);
    let marked = Told::Announced(vec![Community::LLGR_STALE]);
    assert_eq!(last(&out, &passed), marked);
}

#[test]
fn a_route_that_is_stale_elsewhere_is_stale_here() {
    // §4.3: "upon receiving a route from that neighbor with the LLGR_STALE
    // community" the same holds, and the community "MUST NOT be removed",
    // whatever policy says.
    let t0 = now();
    let (mut rib, [a, takes, plain]) = rib(Box::new(Strip), t0);
    let mut stale = route(1, 0);
    stale.add_community(Community::LLGR_STALE);
    let out = outputs(|o| rib.update(a.addr, &announce(&[NET], &stale), t0, o));
    assert_eq!(
        last(&out, &takes),
        Told::Announced(vec![Community::LLGR_STALE])
    );
    assert_eq!(last(&out, &plain), Told::Nothing);
    outputs(|o| rib.update(takes.addr, &announce(&[NET], &route(2, 9)), t0, o));
    assert_eq!(best(&rib, NET), Some(takes.addr));

    // NOTE(interop): nor does it count, as with BIRD, that we did not advertise the
    // capability to the neighbor.
    let mut plainly = route(3, 0);
    plainly.add_community(Community::LLGR_STALE);
    outputs(|o| rib.update(plain.addr, &announce(&[NET], &plainly), t0, o));
    assert_eq!(best(&rib, NET), Some(takes.addr));
    // Among stale ones the other steps decide (§4.4: "that is not also least preferred").
    outputs(|o| rib.update(takes.addr, &withdraw(&[NET]), t0, o));
    assert_eq!(best(&rib, NET), Some(a.addr));
    // It goes to those who sent the capability, and with the community.
    let mut other = route(3, 0);
    other.add_community(Community::LLGR_STALE);
    let out = outputs(|o| rib.update(plain.addr, &announce(&[OTHER], &other), t0, o));
    for to in [&a, &takes] {
        let marked = Told::Announced(vec![Community::LLGR_STALE]);
        assert_eq!(last(&out, to), marked);
    }
}

/// A route of ours is not stale, whatever communities it is given.
#[test]
fn a_route_of_our_own_is_never_stale() {
    let t0 = now();
    let (mut rib, [_, _, plain]) = rib(Box::new(AcceptAll), t0);
    let network = crate::Network {
        communities: vec![Community::LLGR_STALE],
        ..crate::Network::default()
    };
    let ours = crate::Origination {
        networks: [(p(NET), network)].into(),
        ..crate::Origination::default()
    };
    let out = outputs(|o| rib.set_origination(ours, t0, o));
    let marked = Told::Announced(vec![Community::LLGR_STALE]);
    assert_eq!(last(&out, &plain), marked);
}
