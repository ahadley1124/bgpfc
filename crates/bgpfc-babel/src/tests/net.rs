//! A network of engines, with links that carry packets, a clock of its own, a table for each
//! that hands back what it is given as bgpfcd does, and what the routes should be, worked out
//! from the links themselves.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use bgpfc_wire::prefix::Prefix;

use super::{interface, link_local, rid};
use crate::auth::Ends;
use crate::config::{ALL_ROUTERS, PORT};
use crate::packet::{Tlv, read, split};
use crate::{Babel, Config, Event, Found, INFINITY, InterfaceConfig, Output, Told};

/// When a packet arrives, a number that keeps those of one time in order, the router and its
/// interface, whom it is from and for, and the octets.
type Item = (Instant, u64, u16, u16, Ipv6Addr, Ipv6Addr, Vec<u8>);

/// A link, and what it costs each on it to receive.
#[derive(Clone, Debug)]
pub(super) struct Link {
    pub(super) ends: Vec<(u16, u16)>,
    pub(super) up: bool,
}

/// A router with its table.
pub(super) struct Router {
    pub(super) babel: Babel,
    /// The routes of others than Babel, which come first.
    pub(super) own: BTreeSet<Prefix>,
    /// What Babel has.
    pub(super) table: BTreeMap<Prefix, Found>,
}

pub(super) struct Net {
    pub(super) routers: BTreeMap<u16, Router>,
    /// By number, which is also the index of the interface of every router on it.
    pub(super) links: BTreeMap<u16, Link>,
    pub(super) now: Instant,
    queue: BinaryHeap<Reverse<Item>>,
    count: u64,
    /// One packet in so many is lost.
    pub(super) loss: Option<u64>,
    /// How long one takes.
    pub(super) delay: Duration,
    /// What every interface is made with besides.
    pub(super) with: fn(InterfaceConfig) -> InterfaceConfig,
    pub(super) events: Vec<(u16, Event)>,
    /// What was sent, by whom and to where.
    pub(super) sent: Vec<(u16, Ipv6Addr, Vec<Tlv>)>,
    /// Whether to look for loops after everything that happens.
    pub(super) watches: bool,
}

/// What router `n` is there for: a network of each family.
pub(super) fn nets(n: u16) -> [Prefix; 2] {
    let v4 = Ipv4Addr::new(10, 0, u8::try_from(n).unwrap(), 0);
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, n, 0, 0, 0, 0, 0);
    [
        Prefix::new(v4.into(), 24).unwrap(),
        Prefix::new(v6.into(), 48).unwrap(),
    ]
}

/// Octets that are the same in every run.
fn random(seed: u16) -> crate::engine::Random {
    let mut state = 0x9e37_79b9_7f4a_7c15 ^ u64::from(seed) << 20;
    Box::new(move |octets| {
        for o in octets {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *o = state.to_be_bytes()[2];
        }
    })
}

impl Net {
    pub(super) fn new() -> Net {
        Net {
            routers: BTreeMap::new(),
            links: BTreeMap::new(),
            now: Instant::now(),
            queue: BinaryHeap::new(),
            count: 0,
            loss: None,
            delay: Duration::from_micros(300),
            with: |c| c,
            events: Vec::new(),
            sent: Vec::new(),
            watches: true,
        }
    }

    /// Start a router, with its networks.
    pub(super) fn add_router(&mut self, n: u16) {
        self.count += 1;
        let config = Config {
            router: rid(n),
            ipv4: true,
            ipv6: true,
            hold: Duration::from_secs(64),
        };
        let seed = n ^ u16::try_from(self.count % 60_000).unwrap() << 3;
        let router = Router {
            babel: Babel::new(config, self.now, random(seed)),
            own: BTreeSet::new(),
            table: BTreeMap::new(),
        };
        self.routers.insert(n, router);
        for prefix in nets(n) {
            self.own(n, prefix, true);
        }
    }

    /// Give a router a route of its own, or take it away.
    pub(super) fn own(&mut self, n: u16, prefix: Prefix, there: bool) {
        let r = self.routers.get_mut(&n).unwrap();
        if there {
            r.own.insert(prefix);
        } else {
            r.own.remove(&prefix);
        }
        let told = r.told(&prefix);
        r.babel.tell(prefix, told, self.now);
    }

    /// Put in a link, or bring one up again.
    pub(super) fn connect(&mut self, l: u16, ends: &[(u16, u16)]) {
        let ends = ends.to_vec();
        self.links.insert(l, Link { ends, up: true });
        self.bring_up(l);
    }

    pub(super) fn bring_up(&mut self, l: u16) {
        let link = self.links.get_mut(&l).unwrap();
        link.up = true;
        for (n, rxcost) in link.ends.clone() {
            self.attach(n, l, rxcost);
        }
    }

    pub(super) fn attach(&mut self, n: u16, l: u16, rxcost: u16) {
        let config = (self.with)(InterfaceConfig {
            rxcost,
            next_hop_v4: Some(Ipv4Addr::new(
                172,
                16,
                u8::try_from(l).unwrap(),
                u8::try_from(n).unwrap(),
            )),
            ..interface(n, l)
        });
        self.with_router(n, |b, now, out| b.interface_up(config, now, out));
    }

    /// Cut a link; every router on it knows at once, or, if `silent`, by itself.
    pub(super) fn cut(&mut self, l: u16, silent: bool) {
        let link = self.links.get_mut(&l).unwrap();
        link.up = false;
        for (n, _) in link.ends.clone().into_iter().filter(|_| !silent) {
            self.with_router(n, |b, now, out| b.interface_down(l.into(), now, out));
        }
    }

    /// Start a router anew: it has forgotten everything.
    pub(super) fn restart(&mut self, n: u16) {
        let own = self.routers[&n].own.clone();
        self.add_router(n);
        for prefix in own {
            self.own(n, prefix, true);
        }
        let on: Vec<(u16, u16)> = (self.links.iter())
            .filter(|(_, link)| link.up)
            .filter_map(|(l, link)| Some((*l, link.ends.iter().find(|e| e.0 == n)?.1)))
            .collect();
        for (l, rxcost) in on {
            self.attach(n, l, rxcost);
        }
    }

    pub(super) fn with_router(
        &mut self,
        n: u16,
        f: impl FnOnce(&mut Babel, Instant, &mut Vec<Output>),
    ) {
        let mut out = Vec::new();
        f(
            &mut self.routers.get_mut(&n).unwrap().babel,
            self.now,
            &mut out,
        );
        for o in out {
            match o {
                Output::Send {
                    interface,
                    to,
                    packet,
                } => self.send(n, u16::try_from(interface).unwrap(), to, &packet),
                Output::Route(prefix, found) => {
                    let r = self.routers.get_mut(&n).unwrap();
                    match found {
                        Some(found) => drop(r.table.insert(prefix, found)),
                        None => assert!(r.table.remove(&prefix).is_some(), "never told"),
                    }
                    let told = r.told(&prefix);
                    r.babel.tell(prefix, told, self.now);
                }
                Output::Event(e) => self.events.push((n, e)),
            }
        }
        if self.watches {
            self.look_for_loops();
        }
    }

    fn send(&mut self, from: u16, l: u16, to: Ipv6Addr, packet: &[u8]) {
        let source = link_local(from, l);
        let parts = split(packet).unwrap();
        assert!(packet.len() <= 1452, "{}", packet.len());
        let body = read(parts.body, source);
        assert_eq!(body.malformed, None);
        self.sent.push((from, to, body.tlvs));
        let link = &self.links[&l];
        if !link.up {
            return;
        }
        for (n, _) in link.ends.iter().filter(|(n, _)| *n != from) {
            if to != ALL_ROUTERS && to != link_local(*n, l) {
                continue;
            }
            self.count += 1;
            // Neither in step with anything nor the same in two runs that differ.
            let dice = (self.count * 2_654_435_761) >> 7;
            if self.loss.is_some_and(|n| dice.is_multiple_of(n)) {
                continue;
            }
            let at = self.now + self.delay;
            let item = (at, self.count, *n, l, source, to, packet.to_vec());
            self.queue.push(Reverse(item));
        }
    }

    /// Let time pass.
    pub(super) fn run(&mut self, seconds: u64) {
        let end = self.now + Duration::from_secs(seconds);
        loop {
            let packet = self.queue.peek().map(|Reverse(x)| x.0);
            let timer = (self.routers.iter())
                .filter_map(|(n, r)| Some((r.babel.deadline()?, *n)))
                .min();
            let next = packet.into_iter().chain(timer.map(|(at, _)| at)).min();
            let Some(at) = next.filter(|at| *at <= end) else {
                break;
            };
            self.now = self.now.max(at);
            if packet == Some(at) {
                let Reverse((_, _, n, l, from, to, octets)) = self.queue.pop().unwrap();
                if self.links[&l].up {
                    let ends = Ends {
                        from,
                        from_port: PORT,
                        to,
                        to_port: PORT,
                    };
                    self.with_router(n, |b, now, out| {
                        b.receive(l.into(), ends, &octets, (now, now), out);
                    });
                }
            } else if let Some((_, n)) = timer {
                self.with_router(n, Babel::tick);
            }
        }
        self.now = end;
    }

    /// The router that `n` sends packets for `prefix` to, if that is another.
    fn next(&self, n: u16, prefix: &Prefix) -> Option<u16> {
        let r = &self.routers[&n];
        if r.own.contains(prefix) {
            return None;
        }
        let Some(Found::Route(route)) = r.table.get(prefix) else {
            return None;
        };
        Some(route.from.segments()[7])
    }

    /// RFC 8966 §1.1: "If every prefix is originated by at most one router, then Babel never
    /// suffers from routing loops."
    fn look_for_loops(&self) {
        for prefix in self.routers.keys().flat_map(|n| nets(*n)) {
            for from in self.routers.keys() {
                let mut seen = vec![*from];
                while let Some(n) = self.next(seen[seen.len() - 1], &prefix) {
                    assert!(!seen.contains(&n), "{prefix}: {seen:?} and {n}");
                    seen.push(n);
                }
            }
        }
    }

    /// What `from` should have: every network with its metric.
    fn expected(&self, from: u16) -> BTreeMap<Prefix, u16> {
        let mut far: BTreeMap<u16, u16> = BTreeMap::from([(from, 0)]);
        // As many rounds as there are routers settle every metric.
        for _ in 0..self.routers.len() {
            for link in self.links.values().filter(|l| l.up) {
                for (n, _) in &link.ends {
                    let Some(near) = far.get(n).copied() else {
                        continue;
                    };
                    // It costs what who receives says.
                    for (to, rxcost) in link.ends.iter().filter(|e| e.0 != *n) {
                        let there = far.entry(*to).or_insert(INFINITY);
                        *there = (*there).min(near + rxcost);
                    }
                }
            }
        }
        let own = &self.routers[&from].own;
        let all = far.iter().flat_map(|(n, metric)| {
            let its = self.routers[n].own.iter();
            its.map(move |prefix| (*prefix, *metric))
        });
        let mut out = BTreeMap::new();
        for (prefix, metric) in all.filter(|(p, _)| !own.contains(p)) {
            let nearest = out.entry(prefix).or_insert(INFINITY);
            *nearest = metric.min(*nearest);
        }
        out
    }

    /// Whether every router has the nearest routes, and no others.
    pub(super) fn check(&self) -> Result<(), String> {
        for (n, r) in &self.routers {
            let have = r.table.iter().filter(|(p, _)| !r.own.contains(p));
            let have: BTreeMap<Prefix, u16> = have
                .map(|(prefix, found)| match found {
                    Found::Route(route) => (*prefix, route.metric),
                    Found::Unreachable => (*prefix, INFINITY),
                })
                .collect();
            let want = self.expected(*n);
            if have != want {
                return Err(format!(
                    "router {n}: want {want:?}, have {have:?}\n{:#?}",
                    r.babel
                ));
            }
        }
        Ok(())
    }
}

impl Router {
    /// What Babel is told of `prefix`: the route of our own if there is one, or its own.
    fn told(&self, prefix: &Prefix) -> Option<Told> {
        if self.own.contains(prefix) {
            return Some(Told {
                metric: 0,
                of: None,
            });
        }
        match self.table.get(prefix)? {
            Found::Route(r) => Some(Told {
                metric: r.metric,
                of: Some((r.router, r.seqno)),
            }),
            Found::Unreachable => None,
        }
    }
}

/// The next hop of a route.
pub(super) fn gateway(found: Option<&Found>) -> Option<IpAddr> {
    match found? {
        Found::Route(r) => Some(r.next_hop),
        Found::Unreachable => None,
    }
}
