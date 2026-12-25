//! Route flap damping (RFC 2439) in the RIB: `tests/sent.rs` has the property
//! that it leaves nothing behind once the routes are at rest.

use super::*;
use crate::{Damping, Held, Imported, Policies, Verdict};

const NET: &str = "192.0.2.0/24";
const EXEMPT: &str = "198.51.100.0/24";

/// Takes every route, and has [`EXEMPT`] used however it flaps.
struct Exempts;

impl Policies for Exempts {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        prefix: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Imported {
        Imported {
            undamped: prefix == p(EXEMPT),
            ..Verdict::Accept.into()
        }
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

#[test]
fn a_flapping_route_is_held_until_it_is_at_rest() {
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(Exempts));
    let mut flapping = peer("10.0.0.1", 65_001, 1);
    flapping.damping = Some(Damping {
        suppress: 6000,
        reuse: 750,
        half_life: 900,
        max_suppress: 3600,
    });
    let other = peer("10.0.0.2", 65_002, 2);
    let mut at = now();
    outputs(|o| {
        rib.peer_up(flapping.clone(), at, o);
        rib.peer_up(other.clone(), at, o);
        // Another way there, less good.
        let a = attrs(&[65_002, 65_003], "10.0.0.2");
        rib.update(other.addr, &announce(&[NET], &a), at, o);
    });
    let a = attrs(&[65_001], "10.0.0.1");
    let mut fib_changes = Vec::new();
    for _ in 0..10 {
        let mut o = Vec::new();
        rib.update(flapping.addr, &announce(&[NET, EXEMPT], &a), at, &mut o);
        at += Duration::from_secs(5);
        rib.update(flapping.addr, &withdraw(&[NET, EXEMPT]), at, &mut o);
        at += Duration::from_secs(5);
        fib_changes.push(fib(&o).iter().filter(|c| c.prefix == p(NET)).count());
    }
    outputs(|o| rib.update(flapping.addr, &announce(&[NET, EXEMPT], &a), at, o));
    // The first seven times the traffic moved there and back. Then it stays.
    assert_eq!(fib_changes, [2, 2, 2, 2, 2, 2, 2, 0, 0, 0]);
    let routes = rib.routes(V4, p(NET));
    assert_eq!(routes[0].peer, other.addr);
    assert_eq!(routes[1].held, Some(Held::Damped));
    assert_eq!(rib.routes(V4, p(EXEMPT))[0].held, None);
    let damped = rib.damped(None, at);
    assert_eq!(damped.len(), 2);
    let reuse_in = damped[0].reuse_in.unwrap();
    assert!(damped[0].penalty > 6000 && (2700..3600).contains(&reuse_in));
    assert_eq!(rib.damped(Some(other.addr), at), []);

    // With no word from anybody it is used again when it was said to be.
    let mut used = None;
    while used.is_none() {
        let due = rib.next_deadline().unwrap();
        let out = outputs(|o| rib.flush(due, o));
        used = (fib(&out).iter().any(|c| c.prefix == p(NET))).then_some(due);
    }
    let after = (used.unwrap() - at).as_secs();
    assert!(
        after.abs_diff(u64::from(reuse_in)) <= 20,
        "{after} {reuse_in}"
    );
    assert_eq!(rib.loc_rib(V4).next().unwrap().1.peer, flapping.addr);
}

#[test]
fn an_operator_may_have_it_used_at_once() {
    let mut rib = Rib::new(LOCAL_AS);
    let mut flapping = peer("10.0.0.1", 65_001, 1);
    flapping.damping = Some(Damping {
        suppress: 900,
        reuse: 750,
        half_life: 900,
        max_suppress: 3600,
    });
    let a = attrs(&[65_001], "10.0.0.1");
    outputs(|o| {
        rib.peer_up(flapping.clone(), now(), o);
        for u in [announce(&[NET], &a), withdraw(&[NET]), announce(&[NET], &a)] {
            rib.update(flapping.addr, &u, now(), o);
        }
    });
    assert_eq!(rib.loc_rib(V4).count(), 0);
    assert_eq!(rib.peer_stats(flapping.addr).unwrap().held[0], (V4, 1));
    let elsewhere = Some(ip("10.9.9.9"));
    let out = outputs(|o| assert_eq!(rib.clear_damping(elsewhere, now(), o), 0));
    assert_eq!(out, []);
    let out = outputs(|o| assert_eq!(rib.clear_damping(None, now(), o), 1));
    assert_eq!(fib(&out).len(), 1);
    assert_eq!(rib.peer_stats(flapping.addr).unwrap().held[0], (V4, 0));
    assert_eq!(rib.damped(None, now()), []);
}
