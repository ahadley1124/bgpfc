//! One process, and neighbors that say what a test has them say.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use bgpfc_wire::prefix::Prefix;

use super::{interface, link_local, p, rid};
use crate::auth::Ends;
use crate::config::{ALL_ROUTERS, PORT};
use crate::engine::{Drop, Heard};
use crate::packet::{Tlv, Update, read, split, write};
use crate::{
    Babel, Config, Event, Found, INFINITY, InterfaceConfig, LinkKind, Output, RouterId, Told,
};

/// Router 1, on link 1 with others.
struct One {
    babel: Babel,
    now: Instant,
    /// Every route goes back to it, as from a table with no others.
    returns: bool,
    routes: Vec<(Prefix, Option<Found>)>,
    events: Vec<Event>,
}

/// To whom, and what.
type Sent = Vec<(Ipv6Addr, Tlv)>;

impl One {
    fn new(with: impl Fn(InterfaceConfig) -> InterfaceConfig) -> One {
        let config = Config {
            router: rid(1),
            ipv4: true,
            ipv6: true,
            hold: Duration::from_secs(64),
        };
        let now = Instant::now();
        let mut one = One {
            babel: Babel::new(config, now, Box::new(|o| o.fill(0xff))),
            now,
            returns: true,
            routes: Vec::new(),
            events: Vec::new(),
        };
        let mut c = interface(1, 1);
        // Times would have it say hello to everybody who is new.
        c.rtt.send = false;
        let c = with(c);
        let first = one.with(|b, now, out| b.interface_up(c, now, out));
        // It says hello, that all routes of its before are gone, and asks for those there are.
        assert!(matches!(
            first[0].1,
            Tlv::Hello {
                seqno: 1,
                interval: 400,
                ..
            }
        ));
        assert!(matches!(
            first[1].1,
            Tlv::Update(Update {
                prefix: None,
                metric: INFINITY,
                ..
            })
        ));
        assert_eq!(first[2].1, Tlv::RouteRequest(None));
        one
    }

    fn with(&mut self, f: impl FnOnce(&mut Babel, Instant, &mut Vec<Output>)) -> Sent {
        let mut out = Vec::new();
        f(&mut self.babel, self.now, &mut out);
        let mut sent = Vec::new();
        for o in out {
            match o {
                Output::Send { to, packet, .. } => {
                    let body = read(split(&packet).unwrap().body, link_local(1, 1));
                    sent.extend(body.tlvs.into_iter().map(|t| (to, t)));
                }
                Output::Route(prefix, found) => {
                    self.routes.push((prefix, found));
                    if self.returns {
                        let told = match found {
                            Some(Found::Route(r)) => Some(Told {
                                metric: r.metric,
                                of: Some((r.router, r.seqno)),
                            }),
                            _ => None,
                        };
                        self.babel.tell(prefix, told, self.now);
                    }
                }
                Output::Event(e) => self.events.push(e),
            }
        }
        sent
    }

    /// Router `n` says this, to `to`.
    fn say_to(&mut self, n: u16, to: Ipv6Addr, tlvs: &[Tlv]) -> Sent {
        let from = link_local(n, 1);
        let mut queue: VecDeque<Tlv> = tlvs.to_vec().into();
        let packet = write(&mut queue, 1452, from, 0).unwrap();
        let ends = Ends {
            from,
            from_port: PORT,
            to,
            to_port: PORT,
        };
        self.with(|b, now, out| b.receive(1, ends, &packet, (now, now), out))
    }

    fn say(&mut self, n: u16, tlvs: &[Tlv]) -> Sent {
        self.say_to(n, ALL_ROUTERS, tlvs)
    }

    /// Let time pass.
    fn run(&mut self, millis: u64) -> Sent {
        let end = self.now + Duration::from_millis(millis);
        let mut sent = Vec::new();
        while let Some(at) = self.babel.deadline().filter(|at| *at <= end) {
            self.now = self.now.max(at);
            sent.extend(self.with(Babel::tick));
        }
        self.now = end;
        sent
    }

    /// Have router `n` be a neighbor that costs `cost`.
    fn meet(&mut self, n: u16, cost: u16) {
        // For longer than any test.
        let sent = self.say(n, &[hello(1, 60_000), ihu(1, cost)]);
        assert!(
            sent.iter()
                .all(|(to, t)| *to == link_local(n, 1) && matches!(t, Tlv::Ihu { .. }))
        );
        assert_eq!(self.cost(n), Some(cost));
    }

    fn cost(&self, n: u16) -> Option<u16> {
        let its = self
            .babel
            .neighbors()
            .find(|x| x.address == link_local(n, 1));
        its.map(|x| x.cost)
    }

    fn last(&self) -> Option<(Prefix, Option<u16>)> {
        let (prefix, found) = self.routes.last()?;
        Some((
            *prefix,
            found.map(|f| match f {
                Found::Route(r) => r.metric,
                Found::Unreachable => INFINITY,
            }),
        ))
    }

    fn heard(&self) -> Vec<Heard> {
        self.babel.routes(self.now).collect()
    }
}

fn hello(seqno: u16, interval: u16) -> Tlv {
    Tlv::Hello {
        unicast: false,
        seqno,
        interval,
        sent: None,
    }
}

fn ihu(to: u16, rxcost: u16) -> Tlv {
    Tlv::Ihu {
        to: Some(link_local(to, 1).into()),
        rxcost,
        interval: 60_000,
        heard: None,
    }
}

const NET: &str = "10.0.9.0/24";

fn route(from: u16, router: RouterId, seqno: u16, metric: u16) -> Tlv {
    Tlv::Update(Update {
        prefix: Some(p(NET)),
        next_hop: Some(IpAddr::from(link_local(from, 1))),
        router: Some(router),
        seqno,
        metric,
        interval: 60_000,
    })
}

fn updates(sent: &Sent) -> Vec<Update> {
    let one = |(_, t): &(Ipv6Addr, Tlv)| match t {
        Tlv::Update(u) if u.prefix.is_some() => Some(*u),
        _ => None,
    };
    sent.iter().filter_map(one).collect()
}

/// RFC 8966 §3.3.
#[test]
fn who_asks_for_an_acknowledgment_gets_one() {
    let mut one = One::new(|c| c);
    let ask = Tlv::AckRequest {
        opaque: 0xabcd,
        interval: 10,
    };
    for to in [ALL_ROUTERS, link_local(1, 1)] {
        let sent = one.say_to(2, to, std::slice::from_ref(&ask));
        assert_eq!(sent, [(link_local(2, 1), Tlv::Ack { opaque: 0xabcd })]);
    }
    assert_eq!(one.babel.neighbors().count(), 0);
}

/// §4: what must be ignored, and what may be said of it.
#[test]
fn packets_from_elsewhere_are_ignored() {
    let mut one = One::new(|c| c);
    let mut queue = VecDeque::from([hello(1, 400)]);
    let packet = write(&mut queue, 1452, link_local(2, 1), 0).unwrap();
    let ends = Ends {
        from: link_local(2, 1),
        from_port: PORT,
        to: ALL_ROUTERS,
        to_port: PORT,
    };
    let global = Ends {
        from: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        ..ends
    };
    let port = Ends {
        from_port: 1234,
        ..ends
    };
    let ours = Ends {
        from: link_local(1, 1),
        ..ends
    };
    let strange = [&[43], &packet[1..]].concat();
    for (on, ends, packet, why) in [
        (1, global, &packet[..], Some(Drop::Source)),
        (1, port, &packet, Some(Drop::Port(1234))),
        (1, ends, &packet[..9], Some(Drop::Short)),
        (1, ends, &strange, None),
        (1, ours, &packet, None),
        (2, ends, &packet, None),
        (1, ends, &[42, 2, 0, 3, 3, 1, 0], Some(Drop::Tlv(3, 0))),
    ] {
        one.with(|b, now, out| b.receive(on, ends, packet, (now, now), out));
        let dropped = one.events.pop().map(|e| match e {
            Event::Dropped { why, .. } => why,
            Event::Neighbor { .. } | Event::NoKey { .. } => panic!("{e:?}"),
        });
        assert_eq!(dropped, why);
    }
    assert_eq!(one.babel.neighbors().count(), 0);
}

/// §A.1 and §A.2.1, as BIRD has them.
#[test]
fn hellos_say_whether_a_link_is_good() {
    let mut one = One::new(|c| c);
    // Somebody whom it hears tells what that costs; §3.4.3: without a Hello it is infinite.
    one.say(2, &[ihu(1, 50)]);
    assert_eq!(one.cost(2), Some(INFINITY));
    // Not of us.
    one.say(2, &[hello(1, 60_000), ihu(3, 10)]);
    assert_eq!(one.cost(2), Some(50));
    // 12 of 16 have to come: 3 lost of 5 are too many, and 4 of 16 not.
    one.say(2, &[hello(5, 60_000)]);
    assert_eq!(one.cost(2), Some(INFINITY));
    for n in 6..12 {
        one.say(2, &[hello(n, 60_000)]);
        assert_eq!(one.cost(2), Some(INFINITY), "{n}");
    }
    // 1, 5 to 12 are 9 of 12.
    one.say(2, &[hello(12, 60_000)]);
    assert_eq!(one.cost(2), Some(50));
    let hellos = |one: &One| one.babel.neighbors().next().unwrap().hellos();
    assert_eq!(hellos(&one), 9);
    // Far from what was expected: it has started again.
    one.say(2, &[hello(900, 60_000)]);
    assert_eq!((hellos(&one), one.cost(2)), (1, Some(50)));
    // §3.4.3: "the cost is strictly positive".
    one.say(2, &[ihu(1, 0)]);
    assert_eq!(one.cost(2), Some(1));
    // One for it alone does not count, nor make somebody a neighbor.
    let unicast = Tlv::Hello {
        unicast: true,
        seqno: 1,
        interval: 400,
        sent: None,
    };
    one.say(2, std::slice::from_ref(&unicast));
    assert_eq!(hellos(&one), 1);
    one.say(3, &[unicast]);
    assert_eq!(one.cost(3), None);
}

/// §3.4.1: a Hello with an interval of 0 says nothing about the next one, whose time is as
/// before.
#[test]
fn hellos_that_are_late_are_missed() {
    let mut one = One::new(|c| InterfaceConfig {
        kind: LinkKind::Wired(1),
        ..c
    });
    one.say(2, &[hello(1, 400), ihu(1, 96)]);
    one.say(2, &[hello(2, 0)]);
    // The first is late after 6 seconds, and each after it 4 seconds later: once all 16 are
    // gone, so is the neighbor.
    one.run(5_000);
    let n = |one: &One| {
        one.babel
            .neighbors()
            .next()
            .map(crate::neighbor::Neighbor::hellos)
    };
    assert_eq!(n(&one), Some(2));
    one.run(6_000 + 14 * 4_000 + 1_000 - 5_000);
    assert_eq!(n(&one), Some(1));
    one.run(5_000);
    assert_eq!(n(&one), None);
    assert!(matches!(
        one.events.last(),
        Some(Event::Neighbor { up: false, .. })
    ));
    // One of whom there was never a Hello is forgotten after a minute.
    one.say(2, &[ihu(1, 96)]);
    one.run(59_000);
    assert_eq!(n(&one), Some(0));
    one.run(2_000);
    assert_eq!(n(&one), None);
}

/// §3.8.1.1: "if such a route does not exist, it MUST send a retraction for that prefix".
///
/// NOTE(interop): BIRD says nothing of a prefix that it knows and tells nobody of.
#[test]
fn a_request_for_a_route_is_answered() {
    let mut one = One::new(|c| c);
    let ask = |prefix: &str| [Tlv::RouteRequest(Some(p(prefix)))];
    let sent = one.say(2, &ask("10.1.0.0/16"));
    let gone = |prefix: &str| Update {
        prefix: Some(p(prefix)),
        // It is written as one with a next hop of IPv6, as there is none of IPv4 here.
        next_hop: Some(link_local(1, 1).into()),
        router: None,
        seqno: 1,
        metric: INFINITY,
        interval: 1600,
    };
    assert_eq!(updates(&sent), [gone("10.1.0.0/16")]);
    // Known, and nobody is told of it.
    one.returns = false;
    one.meet(2, 96);
    one.say(2, &[route(2, rid(9), 1, 5)]);
    let sent = one.say(2, &ask(NET));
    assert_eq!(updates(&sent), [gone(NET)]);
    // One that others are told of is told of again, soon.
    let told = Told {
        metric: 7,
        of: None,
    };
    one.babel.tell(p(NET), Some(told), one.now);
    one.run(5_000);
    assert_eq!(updates(&one.say(2, &ask(NET))), []);
    let sent = updates(&one.run(100));
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].metric, sent[0].router), (7, Some(rid(1))));
    // And everything, if everything is asked for.
    one.babel.tell(p("2001:db8::/32"), Some(told), one.now);
    one.run(5_000);
    one.say(2, &[Tlv::RouteRequest(None)]);
    assert_eq!(updates(&one.run(100)).len(), 2);
}

/// §3.8.1.2.
#[test]
fn a_request_for_a_newer_route_is_answered_or_handed_on() {
    let ask = |router, seqno, hops| {
        [Tlv::SeqnoRequest {
            prefix: p(NET),
            router,
            seqno,
            hops,
        }]
    };
    let mut one = One::new(|c| c);
    (2..=4).for_each(|n| one.meet(n, 96));
    assert_eq!(one.say(2, &ask(rid(9), 5, 9)), [], "nothing is known of it");
    one.say(3, &[route(3, rid(9), 5, 100)]);
    one.say(4, &[route(4, rid(9), 5, 200)]);
    one.run(3_000);
    // It has that already, or a route of another: it tells of it again.
    for (router, seqno) in [(rid(9), 5), (rid(9), 4), (rid(8), 9)] {
        assert_eq!(one.say(2, &ask(router, seqno, 9)), []);
        let sent = updates(&one.run(1_100));
        assert_eq!(sent.len(), 1, "{router} {seqno}");
        assert_eq!((sent[0].metric, sent[0].seqno), (196, 5));
    }
    // "destined to the selected neighbour", with one hop less, unless that is who asks.
    assert_eq!(one.say(2, &ask(rid(9), 6, 1)), [], "no hops are left");
    let next = |n: u16, seqno, hops| vec![(link_local(n, 1), ask(rid(9), seqno, hops)[0].clone())];
    assert_eq!(one.say(2, &ask(rid(9), 6, 9)), next(3, 6, 8));
    // Not again at once; but for a newer one, and if it is asked for once more later.
    assert_eq!(one.say(4, &ask(rid(9), 6, 9)), []);
    assert_eq!(one.say(3, &ask(rid(9), 7, 9)), next(4, 7, 8));
    one.run(1_000);
    assert_eq!(one.say(2, &ask(rid(9), 7, 9)), next(3, 7, 8));
    // "forward the reply [...] as an urgent TLV".
    one.run(2_000);
    one.say(3, &[route(3, rid(9), 7, 100)]);
    let sent = updates(&one.run(100));
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].seqno, 7);

    // One of its own: "A node MUST NOT increase its sequence number by more than 1 in reaction
    // to a single seqno request."
    let own = Told {
        metric: 0,
        of: None,
    };
    one.babel.tell(p(NET), Some(own), one.now);
    one.run(5_000);
    one.say(2, &ask(rid(1), 9, 1));
    one.say(3, &ask(rid(1), 9, 1));
    let sent = updates(&one.run(100));
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].seqno, sent[0].router), (2, Some(rid(1))));
}

/// §3.5.1, §3.6: whether a route may be used is seen by what others have been told of since it
/// came, and not only when it comes.
///
/// NOTE(interop): BIRD goes by what it was when it came, which makes loops.
#[test]
fn a_route_is_judged_by_what_was_told_since() {
    let mut one = One::new(|c| c);
    (2..=3).for_each(|n| one.meet(n, 10));
    one.say(2, &[route(2, rid(9), 1, 100)]);
    assert_eq!(one.last(), Some((p(NET), Some(110))));
    // A nearer one, of which others are told.
    one.say(3, &[route(3, rid(9), 1, 50)]);
    one.run(2_000);
    assert_eq!(one.last(), Some((p(NET), Some(60))));
    // It goes. The other one, of 100, may lead back here, where 60 was told of.
    let sent = one.say(3, &[route(3, rid(9), 1, INFINITY)]);
    assert_eq!(one.last(), Some((p(NET), Some(INFINITY))));
    // §3.8.2.1: so a newer one is asked for.
    let is_asked = |(to, t): &(Ipv6Addr, Tlv)| {
        *to == ALL_ROUTERS
            && matches!(t, Tlv::SeqnoRequest { seqno: 2, router, .. } if *router == rid(9))
    };
    assert!(sent.iter().any(is_asked), "{sent:?}");
    let flags = |one: &One| -> Vec<(bool, bool)> {
        let all = one.heard().into_iter();
        all.map(|h| (h.is_selected, h.is_feasible)).collect()
    };
    assert_eq!(flags(&one), [(false, false), (false, true)]);
    one.say(2, &[route(2, rid(9), 2, 100)]);
    assert_eq!(one.last(), Some((p(NET), Some(110))));
    assert_eq!(flags(&one)[0], (true, true));
}

/// §3.8.2.2, and what else an update that cannot be used does.
#[test]
fn an_update_that_may_not_be_used_is_asked_about() {
    let mut one = One::new(|c| c);
    (2..=3).for_each(|n| one.meet(n, 10));
    one.say(2, &[route(2, rid(9), 1, 100)]);
    one.run(2_000);
    let request = |sent: &Sent| -> Vec<(Ipv6Addr, u16)> {
        let one = |(to, t): &(Ipv6Addr, Tlv)| match t {
            Tlv::SeqnoRequest { seqno, .. } => Some((*to, *seqno)),
            _ => None,
        };
        sent.iter().filter_map(one).collect()
    };
    // The one that is used gets farther: it stays as it was, and is asked about.
    let sent = one.say(2, &[route(2, rid(9), 1, 200)]);
    assert_eq!(request(&sent), [(link_local(2, 1), 2)]);
    assert_eq!(one.last(), Some((p(NET), Some(110))));
    // A farther one of somebody else is of no interest.
    let sent = one.say(3, &[route(3, rid(9), 1, 150)]);
    assert_eq!(request(&sent), []);
    // The same of another router is a route like any.
    one.say(2, &[route(2, rid(8), 1, 200)]);
    assert_eq!(one.last(), Some((p(NET), Some(210))));
    // It "MUST be immediately unselected" if the router is another and it may not be used.
    one.run(2_000);
    one.say(2, &[route(2, rid(9), 1, 300)]);
    assert_eq!(one.last(), Some((p(NET), Some(INFINITY))));
}

/// One of ours that comes back is no route, and nor is the one that it takes the place of.
/// §4.6.9: "In that case, the router-id, next hop, and seqno are not used".
///
/// NOTE(interop): BIRD ignores both, and goes on with the old route.
#[test]
fn our_own_routes_do_not_come_back() {
    let mut one = One::new(|c| c);
    one.meet(2, 10);
    let back = route(2, rid(1), 1, 100);
    one.say(2, &[route(2, rid(9), 1, 100)]);
    one.say(2, std::slice::from_ref(&back));
    assert_eq!(one.last(), Some((p(NET), Some(INFINITY))));
    one.say(2, &[route(2, rid(9), 1, 50)]);
    assert_eq!(one.last(), Some((p(NET), Some(60))));
    // The router of a TLV before is ours.
    let mut other = back;
    if let Tlv::Update(u) = &mut other {
        u.prefix = Some(p("10.0.1.0/24"));
    }
    one.say(2, &[other, route(2, rid(1), 1, INFINITY)]);
    assert_eq!(one.last(), Some((p(NET), Some(INFINITY))));
}

/// §C, and families that nobody wants.
#[test]
fn some_prefixes_are_not_taken() {
    let mut one = One::new(|c| c);
    one.meet(2, 10);
    let to = |prefix: &str| {
        let mut route = route(2, rid(9), 1, 100);
        if let Tlv::Update(u) = &mut route {
            u.prefix = Some(p(prefix));
        }
        route
    };
    for bad in [
        "127.0.0.0/8",
        "224.0.0.0/4",
        "0.0.0.0/32",
        "fe80::/64",
        "ff00::/8",
        "::1/128",
    ] {
        one.say(2, &[to(bad)]);
        assert_eq!(one.last(), None, "{bad}");
    }
    let config = Config {
        ipv4: false,
        ..one.babel.config().clone()
    };
    one.with(|b, now, out| b.reconfigure(config, now, out));
    one.say(2, &[to(NET)]);
    assert_eq!(one.last(), None);
    one.say(2, &[to("::/0")]);
    assert_eq!(one.last(), Some((p("::/0"), Some(110))));
}

/// §3.5.3, §3.8.2.3: a route that is not told of again is asked for, is lost, and is forgotten.
#[test]
fn routes_get_too_old() {
    let mut one = One::new(|c| c);
    one.meet(2, 10);
    let mut short = route(2, rid(9), 1, 100);
    if let Tlv::Update(u) = &mut short {
        u.interval = 1_000;
    }
    one.say(2, &[short]);
    let asked = |sent: &Sent| {
        let is_it = |(to, t): &(Ipv6Addr, Tlv)| {
            *to == link_local(2, 1) && *t == Tlv::RouteRequest(Some(p(NET)))
        };
        sent.iter().filter(|s| is_it(s)).count()
    };
    assert_eq!(asked(&one.run(24_000)), 0);
    assert_eq!(asked(&one.run(3_000)), 1);
    one.run(7_000);
    assert_eq!(one.last(), Some((p(NET), Some(110))));
    one.run(2_500);
    assert_eq!(one.last(), Some((p(NET), Some(INFINITY))));
    one.run(66_000);
    assert_eq!(one.last(), Some((p(NET), None)));
    assert_eq!(one.heard(), []);
}

/// What others are told of comes back from the table: a route that a filter lets nobody know of
/// is used and not told of, and is not held once it is lost.
#[test]
fn nobody_is_told_of_what_does_not_come_back() {
    let mut one = One::new(|c| c);
    one.returns = false;
    one.meet(2, 10);
    one.say(2, &[route(2, rid(9), 1, 100)]);
    assert_eq!(one.last(), Some((p(NET), Some(110))));
    assert_eq!(updates(&one.run(40_000)), []);
    let sent = one.say(2, &[route(2, rid(9), 1, INFINITY)]);
    assert_eq!(one.last(), Some((p(NET), None)));
    assert_eq!(sent, []);
    // With another metric, if the filter says so.
    one.say(2, &[route(2, rid(9), 1, 100)]);
    let told = Told {
        metric: 500,
        of: Some((rid(9), 1)),
    };
    one.babel.tell(p(NET), Some(told), one.now);
    let sent = updates(&one.run(1_100));
    assert_eq!((sent[0].metric, sent[0].router), (500, Some(rid(9))));
}

/// Another configuration of an interface changes nothing of what is known.
#[test]
fn an_interface_is_changed_while_it_runs() {
    let mut one = One::new(|c| c);
    one.meet(2, 10);
    one.say(2, &[route(2, rid(9), 1, 100)]);
    one.run(10_000);
    let mut new = interface(1, 1);
    new.rtt.send = false;
    (new.hello, new.update) = (Duration::from_millis(500), Duration::from_secs(1));
    let sent = one.with(|b, now, out| b.interface_up(new.clone(), now, out));
    assert_eq!(sent, []);
    let sent = one.run(5_000);
    let hellos = sent
        .iter()
        .filter(|(_, t)| matches!(t, Tlv::Hello { interval: 50, .. }));
    assert!((9..=11).contains(&hellos.count()));
    assert!((4..=6).contains(&updates(&sent).len()));
    assert_eq!(one.last(), Some((p(NET), Some(110))));
    // Without a link the neighbor stays, and its routes do not.
    let down = InterfaceConfig {
        up: false,
        ..new.clone()
    };
    one.with(|b, now, out| b.interface_up(down, now, out));
    assert_eq!(one.last(), Some((p(NET), Some(INFINITY))));
    assert_eq!(one.babel.neighbors().count(), 1);
    assert_eq!(one.run(5_000), []);
    // Another address begins anew.
    let other = InterfaceConfig {
        source: link_local(7, 1),
        ..new
    };
    let sent = one.with(|b, now, out| b.interface_up(other, now, out));
    assert!(matches!(sent[0].1, Tlv::Hello { seqno: 1, .. }));
    assert_eq!(one.babel.neighbors().count(), 0);
    let _ = one.with(|b, now, out| b.interface_down(1, now, out));
    assert_eq!(one.babel.interfaces(one.now).count(), 0);
    one.run(400_000);
    assert_eq!(one.babel.known().count(), 0);
    assert_eq!(one.babel.deadline(), None);
}
