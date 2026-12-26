//! The RFC 4271 §6.7 prefix limit against a naive model: whatever the
//! sequence of announcements, re-announcements, looped routes and
//! withdrawals, the RIB ends the session exactly at the first UPDATE after
//! which the peer holds more routes in the Adj-RIB-In than its limit, and
//! until then it counts exactly the routes the model holds: those import
//! policy accepts and those it rejects for their validation state alone
//! (RFC 6811 §2), not those it rejects whatever their state.
#![cfg(not(miri))]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use bgpfc_rib::{
    AttrSet, Counted, Imported, Output, Over, PeerInfo, Policies, PrefixLimit, Rib, RovState,
    Verdict,
};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, PathAttribute};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::{DecodedUpdate, PeerKind, UpdateMessage};
use proptest::prelude::*;

/// Run one RIB input and collect what it produced.
fn outputs(input: impl FnOnce(&mut Vec<Output>)) -> Vec<Output> {
    let mut out = Vec::new();
    input(&mut out);
    out
}

const LOCAL_AS: Asn = Asn(65_000);
const PEER_AS: Asn = Asn(65_001);
const V4: AddressFamily = AddressFamily::IPV4_UNICAST;

#[derive(Clone, Debug)]
enum Op {
    /// Announce these prefixes in one UPDATE, with an AS path that
    /// contains our AS when `looped` (RFC 4271 §9.1.2: not accepted).
    Announce { prefixes: Vec<u8>, looped: bool },
    /// Withdraw these prefixes in one UPDATE.
    Withdraw(Vec<u8>),
}

fn ends_at(family: AddressFamily, max: u32) -> PrefixLimit {
    PrefixLimit {
        family,
        counted: Counted::Accepted,
        max,
        warn_at: None,
        over: Over::End { restart: None },
    }
}

fn info(limit: u32) -> PeerInfo {
    PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
        remote_as: PEER_AS,
        router_id: RouterId::new(1).unwrap(),
        kind: PeerKind::External,
        families: vec![V4],
        receive_families: vec![V4],
        four_octet_as: true,
        extended_messages: false,
        route_refresh: true,
        extended_next_hop: Vec::new(),
        advertisement_interval: Duration::ZERO,
        prefix_limits: vec![ends_at(V4, limit)],
        add_path_receive: Vec::new(),
        add_path_send: Vec::new(),
        role: None,
        restart: None,
        enhanced_refresh: None,
        reflector: None,
        options: bgpfc_rib::SessionOptions::default(),
    }
}

fn prefix(i: u8) -> Prefix {
    Prefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, i, 0)), 24).unwrap()
}

/// Whether import policy rejects the route for `prefix(i)` whatever its
/// validation state.
fn rejected(i: u8) -> bool {
    i.is_multiple_of(3)
}

/// Whether import policy rejects the route for `prefix(i)` while it is
/// `disabled`, as every route is here, and would take it otherwise.
fn unvalidated(i: u8) -> bool {
    i % 3 == 1
}

/// Import policy that rejects the prefixes [`rejected`] and
/// [`unvalidated`] name.
struct RejectSome;

impl Policies for RejectSome {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        p: Prefix,
        _: &AttrSet,
        rov: RovState,
    ) -> Imported {
        let named = |by: fn(u8) -> bool| (0..12).any(|i| by(i) && prefix(i) == p);
        if named(rejected) || (named(unvalidated) && rov == RovState::Disabled) {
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

fn update(op: &Op) -> DecodedUpdate {
    let mut message = UpdateMessage::default();
    match op {
        Op::Announce { prefixes, looped } => {
            message.nlri = prefixes.iter().map(|i| prefix(*i)).collect();
            let path = if *looped {
                vec![PEER_AS, LOCAL_AS]
            } else {
                vec![PEER_AS]
            };
            message.attributes = vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::sequence(&path)),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
            ];
        }
        Op::Withdraw(prefixes) => {
            message.withdrawn = prefixes.iter().map(|i| prefix(*i)).collect();
        }
    }
    DecodedUpdate {
        message,
        treated_as_withdraw: None,
        discarded: Vec::new(),
        disabled: Vec::new(),
    }
}

fn op() -> impl Strategy<Value = Op> {
    let prefixes = || proptest::collection::vec(0u8..12, 1..5);
    prop_oneof![
        3 => (prefixes(), proptest::bool::weighted(0.2))
            .prop_map(|(prefixes, looped)| Op::Announce { prefixes, looped }),
        1 => prefixes().prop_map(Op::Withdraw),
    ]
}

proptest! {
    #[test]
    fn the_limit_trips_exactly_when_the_model_exceeds_it(
        limit in 0u32..8,
        ops in proptest::collection::vec(op(), 1..40),
    ) {
        let peer = info(limit);
        let now = Instant::now();
        let mut rib = Rib::with_policies(LOCAL_AS, Box::new(RejectSome));
        outputs(|o| rib.peer_up(peer.clone(), now, o));
        let mut model: BTreeSet<u8> = BTreeSet::new();
        for op in &ops {
            // The model: routes held after the UPDATE, one prefix at a
            // time in NLRI order, stopping at the first one over. What
            // import policy rejects for its state alone is held and
            // counted like the rest.
            let mut over = false;
            match op {
                Op::Withdraw(ps) => {
                    for p in ps {
                        model.remove(p);
                    }
                }
                Op::Announce { prefixes, looped } => {
                    for p in prefixes {
                        if *looped || rejected(*p) {
                            // A re-announcement that is not kept replaces,
                            // and so removes, the route held before.
                            model.remove(p);
                        } else {
                            model.insert(*p);
                        }
                        if model.len() > limit as usize {
                            over = true;
                            break;
                        }
                    }
                }
            }
            let out = outputs(|o| rib.update(peer.addr, &update(op), now, o));
            let hits = out
                .iter()
                .filter(|o| matches!(o, Output::PrefixLimitExceeded { .. }))
                .count();
            if over {
                prop_assert_eq!(
                    out.first(),
                    Some(&Output::PrefixLimitExceeded { peer: peer.addr, limit: ends_at(V4, limit) })
                );
                prop_assert_eq!(hits, 1);
                prop_assert!(rib.peer(peer.addr).is_none());
                prop_assert_eq!(rib.loc_rib(V4).count(), 0);
                return Ok(());
            }
            prop_assert_eq!(hits, 0);
            let held = rib.peer_stats(peer.addr).unwrap().received;
            prop_assert_eq!(held, vec![(V4, model.len())]);
            let loc: BTreeSet<Prefix> = rib.loc_rib(V4).map(|(p, _)| p).collect();
            let expected: BTreeSet<Prefix> = model
                .iter()
                .filter(|i| !unvalidated(**i))
                .map(|i| prefix(*i))
                .collect();
            prop_assert_eq!(loc, expected);
        }
    }
}

#[test]
fn the_prefix_limit_counts_held_routes_and_never_moves_with_enforcement() {
    use std::sync::Arc;

    use bgpfc_rib::Enforcement;
    use bgpfc_rpki::{AffectedPrefixes, ValidationChange, Vrp, VrpSet};

    // RFC 4271 §6.7 counts what the Adj-RIB-In holds, and a route held for
    // its validation state is held (RFC 6811 §2): counted the same under
    // every enforcement mode and in every state, so that neither a VRP
    // change nor a reload of the mode can end the session or let it hold
    // more.
    let peer = info(3);
    let now = Instant::now();
    let mut rib = Rib::new(LOCAL_AS);
    outputs(|o| rib.set_enforcement(Enforcement::DropInvalid, now, o));
    outputs(|o| rib.peer_up(peer.clone(), now, o));
    let change = |vrps: Vec<Vrp>| ValidationChange {
        keys: false,
        source: Arc::new(vrps.into_iter().collect::<VrpSet>()),
        affected: AffectedPrefixes::All,
        aspa: false,
    };
    // Prefixes 0 and 1 may come from AS 64511 only: Invalid.
    let other = || {
        (0..2)
            .map(|i| Vrp::new(prefix(i), 24, Asn(64_511)).unwrap())
            .collect::<Vec<_>>()
    };
    outputs(|o| rib.validation_changed(change(other()), now, o));
    let announce = |prefixes: Vec<u8>| Op::Announce {
        prefixes,
        looped: false,
    };
    let out = outputs(|o| rib.update(peer.addr, &update(&announce(vec![0, 1, 2])), now, o));
    assert!(
        out.iter()
            .all(|o| !matches!(o, Output::PrefixLimitExceeded { .. }))
    );
    let counts = |rib: &Rib| {
        let s = rib.peer_stats(peer.addr).unwrap();
        (s.received[0].1, s.held[0].1)
    };
    assert_eq!(counts(&rib), (3, 2));
    assert_eq!(rib.loc_rib(V4).count(), 1);
    for (mode, held) in [
        (Enforcement::Off, 0),
        (Enforcement::PreferValid, 0),
        (Enforcement::DropInvalid, 2),
    ] {
        let out = outputs(|o| rib.set_enforcement(mode, now, o));
        assert!(
            out.iter()
                .all(|o| !matches!(o, Output::PrefixLimitExceeded { .. }))
        );
        assert_eq!(counts(&rib), (3, held), "{mode}");
    }
    // Valid now: used, and still three.
    let theirs = (0..2)
        .map(|i| Vrp::new(prefix(i), 24, PEER_AS).unwrap())
        .collect();
    outputs(|o| rib.validation_changed(change(theirs), now, o));
    assert_eq!(counts(&rib), (3, 0));
    assert_eq!(rib.loc_rib(V4).count(), 3);
    // Every one Invalid and held: still three. A fourth, held as well, is
    // one too many.
    let all_other = (0..4)
        .map(|i| Vrp::new(prefix(i), 24, Asn(64_511)).unwrap())
        .collect();
    outputs(|o| rib.validation_changed(change(all_other), now, o));
    assert_eq!(counts(&rib), (3, 3));
    let out = outputs(|o| rib.update(peer.addr, &update(&announce(vec![3])), now, o));
    assert_eq!(
        out.first(),
        Some(&Output::PrefixLimitExceeded {
            peer: peer.addr,
            limit: ends_at(V4, 3)
        })
    );
}
