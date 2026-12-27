//! The Adj-RIBs-In hold routes as received, before import policy
//! (RFC 4271 §3.2), and the candidates are what import policy makes of
//! them (§9.1.1). A route import policy rejects is held only when its
//! validation state alone decided it (RFC 6811 §2); one rejected whatever
//! its state is dropped.

use std::sync::Mutex;

use super::*;
use crate::{AcceptAll, Held, Imported, Policies, Verdict};

/// Import policy that rejects one prefix and gives every other route a
/// `LOCAL_PREF` of 200.
struct RejectOneRaiseRest(Prefix);

impl Policies for RejectOneRaiseRest {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        p: Prefix,
        a: &AttrSet,
        _: RovState,
    ) -> Imported {
        if p == self.0 {
            return Verdict::Reject.into();
        }
        let mut a = a.unpack();
        a.local_pref = Some(200);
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

/// Import policy that rejects some prefixes while validation is off
/// (`disabled`) and takes them with any other state, as a policy that
/// takes only validated routes would; it takes every other prefix. What
/// it is asked is recorded.
struct RejectUnvalidated(Vec<Prefix>, Arc<Mutex<Vec<(Prefix, RovState)>>>);

impl RejectUnvalidated {
    fn new(prefixes: Vec<Prefix>) -> RejectUnvalidated {
        RejectUnvalidated(prefixes, Arc::default())
    }
}

impl Policies for RejectUnvalidated {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        p: Prefix,
        _: &AttrSet,
        rov: RovState,
    ) -> Imported {
        self.1.lock().unwrap().push((p, rov));
        if self.0.contains(&p) && rov == RovState::Disabled {
            Verdict::Reject.into()
        } else {
            Verdict::Accept.into()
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

/// Import policy that rejects some prefixes whatever their state and takes
/// every other route, saying whether it reads the state; what it is asked
/// is recorded.
struct RejectSome {
    rejected: Vec<Prefix>,
    reads_rov: bool,
    asked: Arc<Mutex<Vec<(Prefix, RovState)>>>,
}

impl Policies for RejectSome {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        p: Prefix,
        _: &AttrSet,
        rov: RovState,
    ) -> Imported {
        self.asked.lock().unwrap().push((p, rov));
        if self.rejected.contains(&p) {
            Verdict::Reject.into()
        } else {
            Verdict::Accept.into()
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
    fn import_reads_rov(&self, _: &PeerInfo) -> bool {
        self.reads_rov
    }
}

/// What the Adj-RIB-In holds for `prefix`: each peer's route as received.
fn received(rib: &Rib, family: AddressFamily, prefix: Prefix) -> Vec<(IpAddr, Arc<AttrSet>)> {
    routes(rib, family, prefix)
        .into_iter()
        .map(|(peer, r)| (peer, Arc::clone(r.received())))
        .collect()
}

/// Destinations the RIB holds in `family`, whatever is in them.
fn destinations(rib: &Rib, family: AddressFamily) -> Vec<Prefix> {
    rib.tables
        .get(family)
        .map(|t| t.iter().map(|(p, _)| p).collect())
        .unwrap_or_default()
}

#[test]
fn accepted_routes_are_held_as_received_and_rejected_ones_are_dropped() {
    let rejected = p("198.51.100.0/24");
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(RejectOneRaiseRest(rejected)));
    let e1 = peer("10.0.0.1", 65_001, 1);
    let e2 = peer("10.0.0.2", 65_002, 2);
    outputs(|o| rib.peer_up(e1.clone(), now(), o));
    outputs(|o| rib.peer_up(e2.clone(), now(), o));
    let a = attrs(&[65_001], "10.0.0.1");
    let out = outputs(|o| {
        rib.update(
            e1.addr,
            &announce(&["192.0.2.0/24", "198.51.100.0/24"], &a),
            now(),
            o,
        );
    });
    // Only the accepted route is a candidate, with what policy set.
    let f = fib(&out);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].prefix, p("192.0.2.0/24"));
    let c = rib.candidates(V4, p("192.0.2.0/24"));
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].attrs.local_pref(), Some(200));
    // It is held as received, for import policy to run on again.
    let held = received(&rib, V4, p("192.0.2.0/24"));
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].0, e1.addr);
    assert_eq!(held[0].1, a.pack());
    assert_eq!(held[0].1.local_pref(), None);
    // Policy rejects the other whatever its validation state, so no
    // change of state could bring it back: it is not kept, takes no
    // memory, and is not counted.
    assert!(rib.candidates(V4, rejected).is_empty());
    assert_eq!(received(&rib, V4, rejected), vec![]);
    assert_eq!(destinations(&rib, V4), vec![p("192.0.2.0/24")]);
    assert_eq!(
        rib.peer_stats(e1.addr).unwrap().received,
        vec![(V4, 1), (V6, 0)]
    );
    // A second peer's route to the rejected destination: the same.
    outputs(|o| {
        rib.update(
            e2.addr,
            &announce(&["198.51.100.0/24"], &attrs(&[65_002], "10.0.0.2")),
            now(),
            o,
        );
    });
    assert_eq!(destinations(&rib, V4), vec![p("192.0.2.0/24")]);
    assert_eq!(rib.loc_rib(V4).count(), 1);
}

#[test]
fn a_route_import_policy_rejected_is_used_once_policy_accepts_it_again() {
    // How the ROUTE-REFRESH a reload sends for the routes import policy
    // dropped re-evaluates (`Rib::reimport` does the routes kept): the
    // peer sends the same route again, and import policy runs on it again
    // even though nothing in it changed.
    let rejected = p("198.51.100.0/24");
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(RejectOneRaiseRest(rejected)));
    let e1 = peer("10.0.0.1", 65_001, 1);
    let e2 = peer("10.0.0.2", 65_002, 2);
    outputs(|o| rib.peer_up(e1.clone(), now(), o));
    outputs(|o| rib.peer_up(e2.clone(), now(), o));
    let a = attrs(&[65_001], "10.0.0.1");
    let both = announce(&["192.0.2.0/24", "198.51.100.0/24"], &a);
    outputs(|o| rib.update(e1.addr, &both, now(), o));
    assert_eq!(rib.loc_rib(V4).count(), 1);
    // The same UPDATE again under the same policy: nothing to do.
    assert_eq!(outputs(|o| rib.update(e1.addr, &both, now(), o)), vec![]);

    rib.set_policies(Box::new(AcceptAll), &[], now(), &mut Vec::new());
    let out = outputs(|o| rib.update(e1.addr, &both, now(), o));
    // The newly accepted route goes into the FIB; the other changed its
    // attributes (no LOCAL_PREF set any more) and is installed again.
    let f = fib(&out);
    assert_eq!(f.len(), 2, "{f:?}");
    assert!(f.iter().all(|c| c.next_hop == Some(gw("10.0.0.1"))));
    assert!(f.iter().any(|c| c.prefix == rejected));
    // To an external peer only the new route is news.
    let m = decode_sent(sends(&out, e2.addr)[0], &e2);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].nlri, vec![rejected]);
    assert_eq!(
        rib.candidates(V4, p("192.0.2.0/24"))[0].attrs.local_pref(),
        None
    );
    assert_eq!(
        rib.peer_stats(e1.addr).unwrap().received,
        vec![(V4, 2), (V6, 0)]
    );

    // Rejected again: withdrawn, and no longer held or counted.
    rib.set_policies(
        Box::new(RejectOneRaiseRest(rejected)),
        &[],
        now(),
        &mut Vec::new(),
    );
    let out = outputs(|o| rib.update(e1.addr, &both, now(), o));
    let withdrawn: Vec<Prefix> = fib(&out)
        .iter()
        .filter(|c| c.next_hop.is_none())
        .map(|c| c.prefix)
        .collect();
    assert_eq!(withdrawn, vec![rejected]);
    assert_eq!(received(&rib, V4, rejected), vec![]);
    assert_eq!(destinations(&rib, V4), vec![p("192.0.2.0/24")]);
    assert_eq!(
        rib.peer_stats(e1.addr).unwrap().received,
        vec![(V4, 1), (V6, 0)]
    );
}

#[test]
fn a_route_rejected_for_its_validation_state_alone_is_held() {
    // RFC 6811 §2: the state must not keep a route out of the Adj-RIB-In.
    // Policy rejects the route while it is `disabled` and would take it
    // with any other state, so it is held, counted, and no candidate.
    use RovState::{Disabled, Valid};
    let held = p("198.51.100.0/24");
    let policy = RejectUnvalidated::new(vec![held]);
    let asked = Arc::clone(&policy.1);
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(policy));
    let e1 = peer("10.0.0.1", 65_001, 1);
    outputs(|o| rib.peer_up(e1.clone(), now(), o));
    let a = attrs(&[65_001], "10.0.0.1");
    let out = outputs(|o| {
        rib.update(
            e1.addr,
            &announce(&["192.0.2.0/24", "198.51.100.0/24"], &a),
            now(),
            o,
        );
    });
    assert_eq!(fib(&out).len(), 1);
    assert!(rib.candidates(V4, held).is_empty());
    assert_eq!(received(&rib, V4, held), vec![(e1.addr, a.pack())]);
    assert_eq!(destinations(&rib, V4), vec![p("192.0.2.0/24"), held]);
    assert_eq!(
        rib.peer_stats(e1.addr).unwrap().received,
        vec![(V4, 2), (V6, 0)]
    );
    // The accepted route was asked about once; the rejected one with its
    // own state, then with the others until one took it.
    assert_eq!(
        *asked.lock().unwrap(),
        vec![
            (p("192.0.2.0/24"), Disabled),
            (held, Disabled),
            (held, Valid)
        ]
    );
}

#[test]
fn import_policy_that_reads_no_state_is_asked_once() {
    // A policy whose answer cannot depend on the state rejects with every
    // state what it rejects with one: asking again would only cost time.
    use RovState::{Disabled, Invalid, NotFound, Valid};
    let rejected = p("198.51.100.0/24");
    for reads_rov in [false, true] {
        let asked = Arc::default();
        let policy = RejectSome {
            rejected: vec![rejected],
            reads_rov,
            asked: Arc::clone(&asked),
        };
        let mut rib = Rib::with_policies(LOCAL_AS, Box::new(policy));
        let e1 = peer("10.0.0.1", 65_001, 1);
        outputs(|o| rib.peer_up(e1.clone(), now(), o));
        let a = attrs(&[65_001], "10.0.0.1");
        let out = outputs(|o| {
            rib.update(
                e1.addr,
                &announce(&["192.0.2.0/24", "198.51.100.0/24"], &a),
                now(),
                o,
            );
        });
        // The same outcome either way: the accepted route is used, the
        // rejected one is neither held nor counted.
        assert_eq!(fib(&out).len(), 1, "{reads_rov}");
        assert!(routes(&rib, V4, rejected).is_empty(), "{reads_rov}");
        assert_eq!(destinations(&rib, V4), vec![p("192.0.2.0/24")]);
        assert_eq!(
            rib.peer_stats(e1.addr).unwrap().received,
            vec![(V4, 1), (V6, 0)]
        );
        let mut expected = vec![(p("192.0.2.0/24"), Disabled), (rejected, Disabled)];
        if reads_rov {
            // m11's questions: every other state, none of which admits it.
            expected.extend([(rejected, Valid), (rejected, Invalid), (rejected, NotFound)]);
        }
        assert_eq!(*asked.lock().unwrap(), expected, "{reads_rov}");
    }
}

#[test]
fn withdrawals_peer_down_and_family_disable_drop_held_routes_too() {
    let held = p("198.51.100.0/24");
    let held6 = p("2001:db8:9::/48");
    let policy = RejectUnvalidated::new(vec![held, held6]);
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(policy));
    let e1 = peer("10.0.0.1", 65_001, 1);
    let e2 = peer("10.0.0.2", 65_002, 2);
    outputs(|o| rib.peer_up(e1.clone(), now(), o));
    outputs(|o| rib.peer_up(e2.clone(), now(), o));
    let a = attrs(&[65_001], "10.0.0.1");
    let v6 = attrs(&[65_001], "2001:db8::1");
    let send_all = |rib: &mut Rib| {
        outputs(|o| {
            rib.update(
                e1.addr,
                &announce(&["192.0.2.0/24", "198.51.100.0/24"], &a),
                now(),
                o,
            );
        });
        outputs(|o| {
            rib.update(
                e1.addr,
                &announce(&["2001:db8:1::/48", "2001:db8:9::/48"], &v6),
                now(),
                o,
            );
        });
    };
    send_all(&mut rib);
    assert_eq!(destinations(&rib, V4).len(), 2);
    assert_eq!(destinations(&rib, V6).len(), 2);

    // A withdrawal of a held route: the destination goes with it, with
    // nothing to tell anyone.
    let out = outputs(|o| rib.update(e1.addr, &withdraw(&["198.51.100.0/24"]), now(), o));
    assert_eq!(out, vec![]);
    assert_eq!(destinations(&rib, V4), vec![p("192.0.2.0/24")]);
    assert_eq!(
        rib.peer_stats(e1.addr).unwrap().received,
        vec![(V4, 1), (V6, 2)]
    );
    // A replacement the loop checks drop takes a held route out too.
    outputs(|o| rib.update(e1.addr, &announce(&["198.51.100.0/24"], &a), now(), o));
    let looped = attrs(&[65_001, LOCAL_AS.0], "10.0.0.1");
    let out = outputs(|o| rib.update(e1.addr, &announce(&["198.51.100.0/24"], &looped), now(), o));
    assert_eq!(out, vec![]);
    assert_eq!(destinations(&rib, V4), vec![p("192.0.2.0/24")]);

    // RFC 4760 §7: the family goes, held routes included.
    outputs(|o| rib.update(e1.addr, &announce(&["198.51.100.0/24"], &a), now(), o));
    let out = outputs(|o| rib.update(e1.addr, &disabling(V6, DecodedUpdate::default()), now(), o));
    assert_eq!(fib(&out).len(), 1);
    assert_eq!(destinations(&rib, V6), Vec::<Prefix>::new());
    assert_eq!(received(&rib, V6, held6).len(), 0);
    assert_eq!(destinations(&rib, V4).len(), 2);

    // Peer down: nothing of the peer is left.
    let out = outputs(|o| rib.peer_down(e1.addr, now(), o));
    assert_eq!(fib(&out).len(), 1);
    assert_eq!(destinations(&rib, V4), Vec::<Prefix>::new());
    assert_eq!(destinations(&rib, V6), Vec::<Prefix>::new());

    // A destination another peer still has a route to stays, with that
    // route alone.
    outputs(|o| rib.peer_up(e1.clone(), now(), o));
    send_all(&mut rib);
    outputs(|o| {
        rib.update(
            e2.addr,
            &announce(&["198.51.100.0/24"], &attrs(&[65_002], "10.0.0.2")),
            now(),
            o,
        );
    });
    outputs(|o| rib.peer_down(e1.addr, now(), o));
    assert_eq!(destinations(&rib, V4), vec![held]);
    let peers: Vec<IpAddr> = received(&rib, V4, held).iter().map(|r| r.0).collect();
    assert_eq!(peers, vec![e2.addr]);
}

#[test]
fn each_route_is_held_once_with_what_policy_made_of_it() {
    // One entry per peer and destination carries the attributes as
    // received and as import policy gave them; the list grows a slot at a
    // time while short, as most destinations have one to four routes.
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(RejectOneRaiseRest(p("10.9.9.0/24"))));
    let peers: Vec<PeerInfo> = (1..=6u8)
        .map(|i| peer(&format!("10.0.0.{i}"), 65_000 + u32::from(i), u32::from(i)))
        .collect();
    for info in &peers {
        outputs(|o| rib.peer_up(info.clone(), now(), o));
    }
    for (n, info) in peers.iter().enumerate() {
        let a = attrs(&[info.remote_as.0], &info.addr.to_string());
        outputs(|o| rib.update(info.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
        // One route per peer, in a slice sized exactly.
        assert_eq!(routes(&rib, V4, p("192.0.2.0/24")).len(), n + 1);
    }
    for (_, r) in routes(&rib, V4, p("192.0.2.0/24")) {
        assert_eq!(r.held, None);
        assert_eq!(r.received().local_pref(), None);
        assert_eq!(r.attrs.local_pref(), Some(200));
        assert_eq!(r.attrs.as_path(), r.received().as_path());
    }
    assert_eq!(rib.candidates(V4, p("192.0.2.0/24")).len(), 6);
}

#[test]
fn held_routes_follow_the_candidates() {
    // Peers 1 and 3 send a route the policy takes only once it is
    // validated: held, after peer 2's candidate, whatever the order the
    // routes came in.
    let prefix = p("198.51.100.0/24");
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(RejectUnvalidated::new(vec![prefix])));
    let e: Vec<PeerInfo> = (1..=3u8)
        .map(|i| peer(&format!("10.0.0.{i}"), 65_000 + u32::from(i), u32::from(i)))
        .collect();
    for info in &e {
        outputs(|o| rib.peer_up(info.clone(), now(), o));
    }
    let send = |rib: &mut Rib, i: usize, prefix: &str| {
        let a = attrs(&[e[i].remote_as.0], &e[i].addr.to_string());
        outputs(|o| rib.update(e[i].addr, &announce(&[prefix], &a), now(), o))
    };
    send(&mut rib, 0, "198.51.100.0/24");
    // Peer 2's route arrives while the policy takes everything, so it is
    // a candidate.
    rib.set_policies(Box::new(AcceptAll), &[], now(), &mut Vec::new());
    send(&mut rib, 1, "198.51.100.0/24");
    rib.set_policies(
        Box::new(RejectUnvalidated::new(vec![prefix])),
        &[],
        now(),
        &mut Vec::new(),
    );
    send(&mut rib, 2, "198.51.100.0/24");
    let order = |rib: &Rib| -> Vec<(IpAddr, Option<Held>)> {
        routes(rib, V4, prefix)
            .into_iter()
            .map(|(peer, r)| (peer, r.held))
            .collect()
    };
    let policy = Some(Held::Policy);
    assert_eq!(
        order(&rib),
        vec![(e[1].addr, None), (e[0].addr, policy), (e[2].addr, policy)]
    );
    let c = rib.candidates(V4, prefix);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].peer, e[1].addr);
    assert_eq!(rib.loc_rib(V4).next().unwrap().1.peer, e[1].addr);
    // Peer 2's route is sent again under that policy and held too: no
    // candidate is left, and the destination's best route goes.
    let out = send(&mut rib, 1, "198.51.100.0/24");
    assert_eq!(
        fib(&out),
        vec![FibChange {
            family: V4,
            prefix,
            next_hop: None,
            previous: Some(gw(&e[1].addr.to_string())),
        }]
    );
    assert!(order(&rib).iter().all(|r| r.1 == policy));
    assert!(rib.candidates(V4, prefix).is_empty());
    assert_eq!(rib.peer_stats(e[1].addr).unwrap().received[0], (V4, 1));
}

/// What an MRT dump is made of (RFC 6396 §4.3): every route kept, as its
/// peer sent it, a part of the destinations at a time, those of a peer
/// that restarts included.
#[test]
fn the_adj_ribs_in_are_listed_as_received() {
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(RejectOneRaiseRest(p("192.0.2.0/24"))));
    let a = super::restart::gr_peer("10.0.0.1", 65_001, 1);
    let b = peer("10.0.0.2", 65_002, 2);
    let (t0, mut out) = (now(), Vec::new());
    for info in [&a, &b] {
        rib.peer_up(info.clone(), t0, &mut out);
    }
    let from = |i: &PeerInfo| attrs(&[i.remote_as.0], &i.addr.to_string());
    let two = ["10.1.0.0/16", "192.0.2.0/24"];
    rib.update(a.addr, &announce(&two, &from(&a)), t0, &mut out);
    let two = ["10.1.0.0/16", "10.2.0.0/16"];
    rib.update(b.addr, &announce(&two, &from(&b)), t0, &mut out);
    let _ = rib.peer_retain(a.addr, &super::restart::retention(false), t0, &mut out);
    let from_as = |peer: IpAddr| {
        let sender = if peer == a.addr { &a } else { &b };
        AsPath::sequence(&[sender.remote_as])
    };
    let list = |after: Option<Prefix>| -> Vec<(Prefix, Vec<IpAddr>)> {
        rib.adj_ribs_in_after(V4, after)
            .map(|(prefix, routes)| {
                let mut peers: Vec<IpAddr> = routes
                    .map(|r| {
                        assert_eq!(r.attrs.local_pref(), Some(200));
                        assert_eq!(r.received.get().local_pref(), None);
                        assert_eq!(r.received.get().as_path(), from_as(r.peer));
                        r.peer
                    })
                    .collect();
                peers.sort_unstable();
                (prefix, peers)
            })
            .collect()
    };
    let second = (p("10.2.0.0/16"), vec![b.addr]);
    assert_eq!(
        list(None),
        [(p("10.1.0.0/16"), vec![a.addr, b.addr]), second.clone()]
    );
    assert_eq!(list(Some(p("10.1.0.0/16"))), [second]);
    let mut sources: Vec<IpAddr> = rib.sources().map(|i| i.addr).collect();
    sources.sort_unstable();
    assert_eq!(sources, [a.addr, b.addr]);
    rib.peer_down(a.addr, t0, &mut out);
    assert_eq!(rib.sources().count(), 1);
}

#[test]
fn a_route_that_is_not_the_best_is_told_to_nobody_and_takes_over() {
    let mut rib = Rib::new(LOCAL_AS);
    let all = [1u8, 2, 3].map(|i| peer(&format!("10.0.0.{i}"), 65_000 + u32::from(i), i.into()));
    for e in &all {
        outputs(|o| rib.peer_up(e.clone(), now(), o));
    }
    let [e1, e2, e3] = &all;
    let short = announce(&["192.0.2.0/24"], &attrs(&[65_001], "10.0.0.1"));
    let first = outputs(|o| rib.update(e1.addr, &short, now(), o));
    assert!(
        first.iter().any(|o| matches!(o, Output::Fib(_))),
        "{first:?}"
    );
    // It comes, changes and goes behind the best one.
    let path = |last: u32| attrs(&[65_002, 7, last], "10.0.0.2");
    for last in [8, 9] {
        let long = announce(&["192.0.2.0/24"], &path(last));
        assert_eq!(outputs(|o| rib.update(e2.addr, &long, now(), o)), []);
        assert_eq!(rib.candidates(V4, p("192.0.2.0/24")).len(), 2);
    }
    let gone = withdraw(&["192.0.2.0/24"]);
    assert_eq!(outputs(|o| rib.update(e2.addr, &gone, now(), o)), []);
    assert_eq!(rib.candidates(V4, p("192.0.2.0/24")).len(), 1);
    // And is there when the best one goes.
    let long = announce(&["192.0.2.0/24"], &path(8));
    assert_eq!(outputs(|o| rib.update(e2.addr, &long, now(), o)), []);
    let out = outputs(|o| rib.update(e1.addr, &gone, now(), o));
    assert!(out.iter().any(|o| matches!(o, Output::Fib(_))), "{out:?}");
    assert_eq!(sends(&out, e3.addr).len(), 1);
    let best = rib.loc_rib(V4).map(|(_, r)| r.peer).collect::<Vec<_>>();
    assert_eq!(best, [e2.addr]);
}
