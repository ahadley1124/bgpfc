//! Flow specifications in the RIB (`flows.rs`): who may have which traffic
//! filtered, as the unicast routes change.

use bgpfc_wire::nlri::Nlri;
use proptest::prelude::*;

use super::*;
use crate::{FlowValidation, Held, Imported, Policies, Verdict};

const FLOW: AddressFamily = AddressFamily::IPV4_FLOW;

fn flow_peer(n: u32, remote_as: u32) -> PeerInfo {
    let mut info = peer(&format!("10.0.0.{n}"), remote_as, n);
    info.families = vec![V4, FLOW];
    info.receive_families = vec![V4, FLOW];
    info
}

fn up(peers: &[&PeerInfo]) -> Rib {
    let mut rib = Rib::new(LOCAL_AS);
    for info in peers {
        outputs(|o| rib.peer_up((*info).clone(), now(), o));
    }
    rib
}

/// The rule for UDP to `destination`, or for all of UDP.
fn rule(destination: &str) -> Nlri {
    let mut key = Vec::new();
    if let Ok(prefix) = destination.parse::<Prefix>() {
        key.push(1);
        prefix.encode(&mut key);
    }
    key.extend([3, 0x81, 17]);
    Nlri {
        key: key.into(),
        rest: Box::default(),
    }
}

fn rules(a: &PathAttrs, all: &[&str]) -> DecodedUpdate {
    let mut message = a.to_update(FLOW, Vec::new());
    let objects: Vec<Nlri> = all.iter().map(|d| rule(d)).collect();
    message.mp_reach.as_mut().unwrap().objects = objects.into();
    DecodedUpdate {
        message,
        ..DecodedUpdate::default()
    }
}

/// Why the route to the rule for `destination` from `from` is not used.
fn held(rib: &Rib, destination: &str, from: &PeerInfo) -> Option<Held> {
    let p = rib.names().find(FLOW, &rule(destination).key).unwrap();
    let routes = rib.routes(FLOW, p);
    routes.iter().find(|r| r.peer == from.addr).unwrap().held
}

#[test]
fn a_rule_is_used_from_whom_the_traffic_goes_to() {
    let (customer, other) = (flow_peer(1, 65_001), flow_peer(2, 65_002));
    let inside = flow_peer(3, LOCAL_AS.0);
    let mut rib = up(&[&customer, &other, &inside]);
    let (own, longer) = (
        attrs(&[65_001], "10.0.0.1"),
        attrs(&[65_002, 65_009], "10.0.0.2"),
    );
    // RFC 8955 §6, b: no unicast route at all, nor one of another's.
    let out = outputs(|o| {
        rib.update(customer.addr, &rules(&own, &["192.0.2.128/25"]), now(), o);
    });
    assert_eq!(out, []);
    let held_now = |rib: &Rib| held(rib, "192.0.2.128/25", &customer);
    assert_eq!(held_now(&rib), Some(Held::Flow));
    let mut change = |from: &PeerInfo, update: &DecodedUpdate| {
        let out = outputs(|o| rib.update(from.addr, update, now(), o));
        let told: Vec<bool> = sends(&out, inside.addr)
            .iter()
            .flat_map(|m| decode_sent(m, &inside))
            .filter_map(|m| {
                let reach = m.mp_reach.filter(|r| r.family == FLOW).map(|r| {
                    // §4: no next hop is sent.
                    assert_eq!(r.next_hop, NextHop::None);
                    true
                });
                reach.or(m.mp_unreach.filter(|r| r.family == FLOW).map(|_| false))
            })
            .collect();
        (held_now(&rib), told)
    };
    // The best match is its own: used, and handed on.
    let answer = change(&customer, &announce(&["192.0.2.0/24"], &own));
    assert_eq!(answer, (None, vec![true]));
    // Another AS has part of it (c), then not.
    let answer = change(&other, &announce(&["192.0.2.192/26"], &longer));
    assert_eq!(answer, (Some(Held::Flow), vec![false]));
    let answer = change(&other, &withdraw(&["192.0.2.192/26"]));
    assert_eq!(answer, (None, vec![true]));
    // Another AS has a better match (b).
    let answer = change(&other, &announce(&["192.0.2.128/25"], &longer));
    assert_eq!(answer, (Some(Held::Flow), vec![false]));
    let answer = change(&other, &withdraw(&["192.0.2.128/25"]));
    assert_eq!(answer, (None, vec![true]));
    // A change that makes no difference to it.
    let answer = change(
        &other,
        &announce(&["192.0.0.0/16", "192.0.3.0/24"], &longer),
    );
    assert_eq!(answer, (None, vec![]));
    let answer = change(&customer, &withdraw(&["192.0.2.0/24"]));
    assert_eq!(answer, (Some(Held::Flow), vec![false]));
}

#[test]
fn a_rule_without_a_destination_needs_the_operators_word() {
    // §6, a, and what no packet can match (§4.2).
    let mut trusted = flow_peer(1, 65_001);
    trusted.options.flow_validation = FlowValidation::Off;
    let other = flow_peer(2, 65_002);
    let mut rib = up(&[&trusted, &other]);
    for (info, used) in [(&trusted, true), (&other, false)] {
        let a = attrs(&[info.remote_as.0], &info.addr.to_string());
        outputs(|o| rib.update(info.addr, &rules(&a, &["udp"]), now(), o));
        assert_eq!(held(&rib, "udp", info).is_none(), used);
    }
    let mut update = rules(&attrs(&[65_001], "10.0.0.1"), &["udp"]);
    let icmp_with_ports = Nlri {
        key: Box::new([4, 0x81, 25, 7, 0x81, 8]),
        rest: Box::default(),
    };
    let reach = update.message.mp_reach.as_mut().unwrap();
    reach.objects = vec![icmp_with_ports].into();
    outputs(|o| rib.update(trusted.addr, &update, now(), o));
    assert_eq!(
        rib.held(FLOW)
            .filter(|(_, r)| r.peer == trusted.addr)
            .count(),
        1
    );
}

#[test]
fn a_controller_within_the_as_may_filter_anything() {
    // RFC 9117 §4.1, b.2: an empty AS_PATH; one that is not needs the
    // originator of the unicast route.
    let (controller, border) = (flow_peer(3, LOCAL_AS.0), flow_peer(4, LOCAL_AS.0));
    let customer = flow_peer(1, 65_001);
    let mut rib = up(&[&controller, &border, &customer]);
    let mut empty = attrs(&[], "10.0.0.3");
    empty.local_pref = Some(100);
    let update = rules(&empty, &["192.0.2.0/24", "0.0.0.0/0"]);
    outputs(|o| rib.update(controller.addr, &update, now(), o));
    assert_eq!(held(&rib, "192.0.2.0/24", &controller), None);
    assert_eq!(held(&rib, "0.0.0.0/0", &controller), None);

    let mut learned = attrs(&[65_007], "10.0.0.4");
    learned.local_pref = Some(100);
    let originator = |n| {
        let mut a = learned.clone();
        a.reflection = Some(Box::new(Reflection {
            originator: RouterId::new(n),
            clusters: Box::default(),
            from: None,
        }));
        a
    };
    outputs(|o| {
        rib.update(
            border.addr,
            &announce(&["192.0.2.0/24"], &originator(77)),
            now(),
            o,
        );
    });
    for (n, expected) in [(77, None), (78, Some(Held::Flow))] {
        outputs(|o| {
            rib.update(
                controller.addr,
                &rules(&originator(n), &["192.0.2.0/25"]),
                now(),
                o,
            );
        });
        assert_eq!(held(&rib, "192.0.2.0/25", &controller), expected);
    }
}

/// It would have anybody's traffic filtered.
#[test]
fn an_external_neighbor_without_a_path_is_no_controller() {
    let mut stranger = flow_peer(1, 65_001);
    stranger.options.any_first_as = true;
    let mut rib = up(&[&stranger]);
    let empty = attrs(&[], "10.0.0.1");
    let unicast = announce(&["192.0.2.0/24"], &empty);
    outputs(|o| rib.update(stranger.addr, &unicast, now(), o));
    let update = rules(&empty, &["192.0.2.0/24", "0.0.0.0/0"]);
    outputs(|o| rib.update(stranger.addr, &update, now(), o));
    for rule in ["192.0.2.0/24", "0.0.0.0/0"] {
        assert_eq!(held(&rib, rule, &stranger), Some(Held::Flow), "{rule}");
    }
}

/// They have no path either.
#[test]
fn rules_of_our_own_are_told() {
    let customer = flow_peer(1, 65_001);
    let mut rib = up(&[&customer]);
    let own = crate::Origination {
        objects: vec![(FLOW, rule("192.0.2.0/24").key, crate::Network::default())],
        ..crate::Origination::default()
    };
    let out = outputs(|o| rib.set_origination(own, now(), o));
    let routes = rib.loc_rib(FLOW).count();
    assert_eq!(routes, 1);
    assert!(out.iter().any(|o| o.updates().is_some()), "{out:?}");
}

/// Takes rules for 192.0.2.0/24 alone.
struct ByDestination;

impl Policies for ByDestination {
    fn import(
        &self,
        _: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Imported {
        if family == FLOW && prefix != p("192.0.2.0/24") {
            Verdict::Reject.into()
        } else {
            Verdict::Accept.into()
        }
    }

    fn export(
        &self,
        _: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Verdict {
        assert!(family != FLOW || prefix == p("192.0.2.0/24"));
        Verdict::Accept
    }
}

#[test]
fn policy_sees_the_destination_prefix_of_a_rule() {
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(ByDestination));
    let mut from = flow_peer(1, 65_001);
    from.options.flow_validation = FlowValidation::Off;
    for info in [&from, &flow_peer(2, 65_002)] {
        outputs(|o| rib.peer_up(info.clone(), now(), o));
    }
    let a = attrs(&[65_001], "10.0.0.1");
    let update = rules(&a, &["192.0.2.0/24", "192.0.2.0/25", "udp"]);
    let out = outputs(|o| rib.update(from.addr, &update, now(), o));
    assert_eq!(sends(&out, ip("10.0.0.2")).len(), 1);
    assert_eq!(rib.loc_rib(FLOW).count(), 1);
}

const PLACES: [&str; 8] = [
    "192.0.0.0/16",
    "192.0.2.0/23",
    "192.0.2.0/24",
    "192.0.3.0/24",
    "192.0.2.0/25",
    "192.0.2.128/25",
    "192.0.2.128/26",
    "192.0.2.192/26",
];

/// RFC 8955 §6 as it is written, on the Loc-RIB as it is.
fn by_the_book(rib: &Rib, destination: Prefix, from: &PeerInfo) -> bool {
    let best: Vec<(Prefix, IpAddr, Option<Asn>)> = (rib.loc_rib(V4))
        .map(|(p, r)| (p, r.peer, r.attrs.as_path().first_asn()))
        .collect();
    let covering = best.iter().filter(|(p, ..)| p.contains(&destination));
    let Some((_, originator, asn)) = covering.max_by_key(|(p, ..)| p.prefix_len()) else {
        return false;
    };
    let more_specific = |p: &Prefix| destination.contains(p) && *p != destination;
    *originator == from.addr
        && *asn == Some(from.remote_as)
        && (best.iter()).all(|(p, _, other)| !more_specific(p) || other == asn)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(192))]

    /// What is kept to follow the unicast routes gives what looking at all of
    /// them would.
    #[test]
    fn rules_are_judged_as_the_unicast_routes_are_now(
        steps in proptest::collection::vec(
            (0..3usize, 0..PLACES.len(), 0..4u8, 1..4usize), 1..40),
    ) {
        // Two sessions with one AS, and one with another.
        let peers = [flow_peer(1, 65_001), flow_peer(2, 65_002), flow_peer(3, 65_001)];
        let mut rib = up(&[&peers[0], &peers[1], &peers[2]]);
        for info in &peers[..2] {
            let a = attrs(&[info.remote_as.0], &info.addr.to_string());
            outputs(|o| rib.update(info.addr, &rules(&a, &PLACES[..6]), now(), o));
        }
        for (who, place, what, hops) in steps {
            let info = &peers[who];
            let update = if what == 0 {
                withdraw(&[PLACES[place]])
            } else {
                let path = vec![info.remote_as.0; hops];
                announce(&[PLACES[place]], &attrs(&path, &info.addr.to_string()))
            };
            outputs(|o| rib.update(info.addr, &update, now(), o));
            for destination in &PLACES[..6] {
                for info in &peers[..2] {
                    let used = held(&rib, destination, info).is_none();
                    prop_assert_eq!(used, by_the_book(&rib, p(destination), info));
                }
            }
        }
        outputs(|o| rib.peer_down(peers[0].addr, now(), o));
        for destination in &PLACES[..6] {
            let used = held(&rib, destination, &peers[1]).is_none();
            prop_assert_eq!(used, by_the_book(&rib, p(destination), &peers[1]));
        }
    }
}
