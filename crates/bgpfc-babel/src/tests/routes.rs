//! Networks: routes that go where they should, however links and routers come and go.

use std::net::{IpAddr, Ipv4Addr};

use proptest::prelude::*;

use super::net::{Net, gateway, nets};
use super::{link_local, p};
use crate::config::ALL_ROUTERS;
use crate::packet::Tlv;
use crate::{Event, Found, INFINITY, InterfaceConfig, LinkKind};

/// 1 to 4 in a square, and 5 behind 4: 1-2-4 is near and 1-3-4 far.
fn square() -> Net {
    let mut net = Net::new();
    (1..=5).for_each(|n| net.add_router(n));
    net.connect(1, &[(1, 10), (2, 20)]);
    net.connect(2, &[(2, 30), (4, 40)]);
    net.connect(3, &[(1, 100), (3, 110)]);
    net.connect(4, &[(3, 120), (4, 130)]);
    net.connect(5, &[(4, 7), (5, 8)]);
    net
}

fn metric(net: &Net, n: u16, prefix: &str) -> Option<u16> {
    match net.routers[&n].table.get(&p(prefix))? {
        Found::Route(r) => Some(r.metric),
        Found::Unreachable => Some(INFINITY),
    }
}

#[test]
fn routes_go_the_nearest_way() {
    let mut net = square();
    net.run(10);
    net.check().unwrap();
    // What it costs is what who receives says: 20 and 40.
    assert_eq!(metric(&net, 1, "10.0.4.0/24"), Some(60));
    assert_eq!(metric(&net, 4, "10.0.1.0/24"), Some(40));
    let of = |net: &Net, prefix| gateway(net.routers[&1].table.get(&p(prefix)));
    let v4 = IpAddr::from(Ipv4Addr::new(172, 16, 1, 2));
    assert_eq!(of(&net, "10.0.5.0/24"), Some(v4));
    let v6 = IpAddr::from(link_local(2, 1));
    assert_eq!(of(&net, "2001:db8:5::/48"), Some(v6));

    // Nothing else happens, and nobody asks for anything, but that routes are told of.
    net.sent.clear();
    net.run(120);
    net.check().unwrap();
    let asks = |t: &Tlv| matches!(t, Tlv::SeqnoRequest { .. } | Tlv::RouteRequest(_));
    assert!(net.sent.iter().all(|(_, _, tlvs)| !tlvs.iter().any(asks)));
    assert!(net.sent.iter().all(|(_, to, _)| *to == ALL_ROUTERS));
}

#[test]
fn a_link_that_is_cut_is_gone_around() {
    for silent in [false, true] {
        let mut net = square();
        net.run(10);
        net.cut(2, silent);
        // One in the dark waits for the Hellos that do not come: most of the last 16.
        net.run(if silent { 40 } else { 5 });
        net.check()
            .unwrap_or_else(|e| panic!("silent {silent}: {e}"));
        assert_eq!(metric(&net, 1, "10.0.4.0/24"), Some(240));
        net.bring_up(2);
        net.run(60);
        net.check().unwrap();
        assert_eq!(metric(&net, 1, "10.0.4.0/24"), Some(60));
    }
}

/// RFC 8966 §3.5.4: packets for what is lost go nowhere for a while, and not where a shorter
/// prefix leads.
#[test]
fn what_is_lost_is_held_for_a_while() {
    let mut net = square();
    net.run(10);
    net.cut(5, false);
    net.run(2);
    for n in 1..=3 {
        let there = net.routers[&n].table.get(&p("10.0.5.0/24"));
        assert_eq!(there, Some(&Found::Unreachable), "{n}");
    }
    // They ask for another way, more than once.
    let asked = |net: &Net, n| {
        let is_it = |t: &Tlv| matches!(t, Tlv::SeqnoRequest { .. });
        let its = net.sent.iter().filter(|(from, ..)| *from == n);
        its.flat_map(|(.., tlvs)| tlvs).filter(|t| is_it(t)).count()
    };
    net.run(20);
    assert!(asked(&net, 1) >= 2 * 3, "{}", asked(&net, 1));
    net.run(120);
    assert_eq!(metric(&net, 1, "10.0.5.0/24"), None);
    net.check().unwrap();
    // Nothing is left of it but what others were told, and at last not that either.
    net.run(400);
    let is_known = |k: crate::engine::Known| k.prefix == p("10.0.5.0/24");
    assert!(!net.routers[&1].babel.known().any(is_known));
    net.bring_up(5);
    net.run(5);
    net.check().unwrap();
}

/// §3.8.2.1: a route that was told of as nearer cannot be used until its source has made a newer
/// one, which it does when it is asked.
#[test]
fn a_newer_route_is_asked_for() {
    let mut net = Net::new();
    (1..=3).for_each(|n| net.add_router(n));
    // 3 is the source. 1 reaches it through 2 for 20, and for 500 by itself.
    net.connect(1, &[(1, 10), (2, 10)]);
    net.connect(2, &[(2, 10), (3, 10)]);
    net.connect(3, &[(1, 500), (3, 500)]);
    net.run(20);
    net.check().unwrap();
    // 2 loses its link and has nothing but the way through 1, who has told of 20.
    net.cut(2, false);
    net.run(5);
    net.check().unwrap();
    assert_eq!(metric(&net, 2, "10.0.3.0/24"), Some(510));
    let raised = net.sent.iter().filter(|(n, ..)| *n == 3);
    let seqnos = raised.flat_map(|(.., tlvs)| tlvs).filter_map(|t| match t {
        Tlv::Update(u) if u.metric == 0 => Some(u.seqno),
        _ => None,
    });
    assert_eq!(seqnos.max(), Some(2), "once, whoever asks");
}

/// A router that has forgotten everything takes part again, and its routes are newer than what
/// others remember once they have asked.
#[test]
fn routers_that_restart_come_back() {
    let mut net = square();
    net.run(20);
    // A newer one of 5 is asked for, so that it begins with an older one.
    net.cut(2, false);
    net.run(10);
    net.bring_up(2);
    net.run(20);
    for n in [5, 4, 1] {
        net.restart(n);
        net.run(30);
        net.check().unwrap_or_else(|e| panic!("{n}: {e}"));
    }
}

#[test]
fn packets_get_lost() {
    let mut net = square();
    net.loss = Some(5);
    net.run(300);
    // It may be that a neighbor is not heard for a while.
    net.loss = None;
    net.run(120);
    net.check().unwrap();
}

/// §A.2.2: a link that loses packets costs more, for both.
#[test]
fn a_bad_link_costs_more() {
    let mut net = Net::new();
    net.with = |c| InterfaceConfig {
        kind: LinkKind::Wireless,
        ..c
    };
    (1..=2).for_each(|n| net.add_router(n));
    net.connect(1, &[(1, 256), (2, 256)]);
    net.run(100);
    net.check().unwrap();
    net.loss = Some(2);
    net.run(300);
    let worse = metric(&net, 1, "10.0.2.0/24");
    assert!(worse.is_none_or(|m| m > 400), "{worse:?}");
    net.loss = None;
    net.run(200);
    net.check().unwrap();
}

/// RFC 9616: so does one that takes long.
#[test]
fn a_long_link_costs_more() {
    for (delay, more) in [(1, 0), (5, 0), (32, 47), (200, 96)] {
        let mut net = Net::new();
        net.delay = std::time::Duration::from_millis(delay);
        net.with = |mut c| {
            c.rtt.cost = 96;
            c
        };
        (1..=2).for_each(|n| net.add_router(n));
        net.connect(1, &[(1, 96), (2, 96)]);
        net.run(200);
        let there = metric(&net, 1, "10.0.2.0/24").unwrap();
        assert!(
            (96 + more..96 + more + 2).contains(&there),
            "{delay} {there}"
        );
        let n = net.routers[&1].babel.neighbors().next().unwrap();
        let rtt = u64::try_from(n.rtt().as_millis()).unwrap();
        assert!((2 * delay - 1..=2 * delay).contains(&rtt), "{delay} {rtt}");
    }
}

/// RFC 9229: IPv4 goes over links that have none, unless that is not wanted.
#[test]
fn ipv4_goes_over_links_without_it() {
    let mut net = Net::new();
    net.with = |c| InterfaceConfig {
        next_hop_v4: None,
        ..c
    };
    (1..=2).for_each(|n| net.add_router(n));
    net.connect(1, &[(1, 96), (2, 96)]);
    net.run(10);
    net.check().unwrap();
    let there = gateway(net.routers[&1].table.get(&p("10.0.2.0/24")));
    assert_eq!(there, Some(link_local(2, 1).into()));
    // Not from who does not have it, nor to one.
    net.with = |c| InterfaceConfig {
        next_hop_v4: None,
        extended: false,
        ..c
    };
    net.attach(1, 1, 96);
    net.run(200);
    assert_eq!(metric(&net, 1, "10.0.2.0/24"), None);
    assert_eq!(metric(&net, 2, "10.0.1.0/24"), None);
    assert_eq!(metric(&net, 2, "2001:db8:1::/48"), Some(96));
}

/// A prefix that several are the source of goes to the nearest.
#[test]
fn a_prefix_may_have_several_sources() {
    let mut net = square();
    let anywhere = p("192.0.2.0/24");
    net.own(3, anywhere, true);
    net.own(5, anywhere, true);
    net.run(20);
    net.check().unwrap();
    assert_eq!(metric(&net, 1, "192.0.2.0/24"), Some(68));
    net.own(5, anywhere, false);
    net.run(20);
    net.check().unwrap();
    assert_eq!(metric(&net, 1, "192.0.2.0/24"), Some(110));
}

/// Whoever stops says so.
#[test]
fn a_stop_is_known_at_once() {
    let mut net = square();
    net.run(20);
    net.with_router(5, crate::Babel::stop);
    net.run(1);
    assert_eq!(metric(&net, 4, "10.0.5.0/24"), Some(INFINITY));
    net.run(3);
    let gone = |(n, e): &(u16, Event)| *n == 4 && matches!(e, Event::Neighbor { up: false, .. });
    assert!(net.events.iter().any(gone), "{:?}", net.events);
}

/// Tens of routers on one link, and hundreds of routes: packets are as long as they may be.
#[test]
fn many_routes_take_several_packets() {
    let mut net = Net::new();
    net.watches = false;
    let all: Vec<(u16, u16)> = (1..=20).map(|n| (n, 96)).collect();
    for (n, _) in &all {
        net.add_router(*n);
    }
    for i in 0..500u16 {
        let [high, low] = i.to_be_bytes();
        let v4 = Ipv4Addr::new(10, 100 + high, low, 0);
        net.own(
            1,
            bgpfc_wire::prefix::Prefix::new(v4.into(), 24).unwrap(),
            true,
        );
    }
    net.connect(1, &all);
    net.run(30);
    net.check().unwrap();
    assert_eq!(net.routers[&20].table.len(), 500 + 2 * 19);
}

#[derive(Clone, Debug)]
enum Happens {
    Cut(usize, bool),
    BringUp(usize),
    Restart(u16),
    Own(u16, bool),
}

fn happens() -> impl Strategy<Value = Happens> {
    prop_oneof![
        3 => (0..9usize, any::<bool>()).prop_map(|(l, silent)| Happens::Cut(l, silent)),
        3 => (0..9usize).prop_map(Happens::BringUp),
        1 => (1..=6u16).prop_map(Happens::Restart),
        1 => (1..=6u16, any::<bool>()).prop_map(|(n, there)| Happens::Own(n, there)),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: if cfg!(miri) { 1 } else { 32 }, failure_persistence: None, ..ProptestConfig::default() })]

    /// In any network, whatever happens to it, there is no loop at any moment, and the nearest
    /// ways are used in the end.
    #[test]
    fn no_loops_and_the_nearest_ways_in_the_end(
        links in prop::collection::vec((1..=6u16, 1..=6u16, 1..300u16, 1..300u16), 4..9),
        steps in prop::collection::vec((happens(), 0..25u64), 0..8),
        loss in prop::option::of(3..12u64),
    ) {
        let mut net = Net::new();
        (1..=6).for_each(|n| net.add_router(n));
        for (l, (a, b, c, d)) in (1..).zip(links.iter().filter(|l| l.0 != l.1)) {
            net.connect(l, &[(*a, *c), (*b, *d)]);
        }
        net.loss = loss;
        net.run(15);
        // The routers on links that were cut without a word.
        let mut unheard = Vec::new();
        for (step, seconds) in steps {
            match step {
                Happens::Cut(l, silent) => {
                    if let Some(l) = net.links.keys().nth(l).copied().filter(|l| net.links[l].up) {
                        net.cut(l, silent);
                        let on = net.links[&l].ends.iter().map(|e| e.0);
                        unheard.extend(on.filter(|_| silent));
                    }
                }
                Happens::BringUp(l) => {
                    if let Some(l) = net.links.keys().nth(l).copied() {
                        net.bring_up(l);
                    }
                }
                // With packets lost, or a link gone that the other end has yet to miss, others
                // may not hear of it, and go on using what it has
                // forgotten: §3.2.5 has it forget nothing.
                Happens::Restart(n) if loss.is_none() && !unheard.contains(&n) => net.restart(n),
                Happens::Restart(_) => {}
                Happens::Own(n, there) => net.own(n, nets(n)[0], there),
            }
            net.run(seconds);
        }
        net.loss = None;
        // Longer than what is lost is held, and what was asked for in vain asked again.
        net.run(400);
        let done = net.check();
        prop_assert!(done.is_ok(), "{}", done.unwrap_err());
    }
}
