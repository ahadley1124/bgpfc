//! A network of engines, with links that carry packets, a clock of its own, and how far
//! everything should be, worked out from the links themselves.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use bgpfc_wire::prefix::Prefix;

use super::usual;
use crate::config::{Address, Config, InterfaceConfig};
use crate::{Arrived, Event, Kind, Output, Rip, Told};

/// When a packet arrives, a number that keeps those of one time in order, the router and its
/// interface, from, and the octets.
type Item = (Instant, u64, usize, u32, SocketAddr, Vec<u8>);

/// A link, and who is on it at what cost.
#[derive(Clone, Debug)]
pub(super) struct Link {
    pub(super) ends: Vec<(usize, u8)>,
    pub(super) up: bool,
    /// The interfaces have no carrier when it is down.
    pub(super) is_noticed: bool,
}

pub(super) struct Net {
    pub(super) kind: Kind,
    pub(super) routers: BTreeMap<usize, Rip>,
    /// By number, which is also the interface index of every router on it.
    pub(super) links: BTreeMap<usize, Link>,
    /// What every interface has beside its addresses.
    pub(super) like: InterfaceConfig,
    pub(super) most_hops: usize,
    pub(super) now: Instant,
    queue: BinaryHeap<Reverse<Item>>,
    count: u64,
    /// One packet in so many is lost.
    pub(super) loss: Option<u64>,
    pub(super) events: Vec<(usize, Event)>,
    /// What was sent, by whom and where.
    pub(super) sent: Vec<(usize, u32, Vec<u8>)>,
}

pub(super) fn network(kind: Kind, l: usize) -> Prefix {
    let len = if kind == Kind::Rip { 24 } else { 64 };
    Prefix::new(address(kind, l, 0), len).unwrap()
}

fn address(kind: Kind, l: usize, router: usize) -> IpAddr {
    let (l16, r16) = (u16::try_from(l).unwrap(), u16::try_from(router).unwrap());
    if kind == Kind::Rip {
        let [hi, lo] = l16.to_be_bytes();
        Ipv4Addr::new(172, 16 + hi, lo, u8::try_from(router).unwrap()).into()
    } else {
        Ipv6Addr::new(0x2001, 0xdb8, l16, 0, 0, 0, 0, r16).into()
    }
}

/// What a router sends from on link `l`.
pub(super) fn source(kind: Kind, l: usize, router: usize) -> IpAddr {
    match kind {
        Kind::Rip => address(kind, l, router),
        Kind::Ng => Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, u16::try_from(router).unwrap()).into(),
    }
}

impl Net {
    pub(super) fn new(kind: Kind) -> Net {
        Net {
            kind,
            routers: BTreeMap::new(),
            links: BTreeMap::new(),
            like: usual(kind),
            most_hops: 16,
            now: Instant::now(),
            queue: BinaryHeap::new(),
            count: 0,
            loss: None,
            events: Vec::new(),
            sent: Vec::new(),
        }
    }

    pub(super) fn add_router(&mut self, router: usize) {
        let config = Config {
            kind: self.kind,
            infinity: 16,
            most_hops: self.most_hops,
        };
        let rip = Rip::new(config, self.now, 1_700_000_000, router as u64);
        self.routers.insert(router, rip);
        for (l, link) in self.links.clone() {
            if let Some((_, metric)) = link.ends.iter().find(|e| e.0 == router) {
                self.join(router, l, *metric, link.up);
            }
        }
    }

    pub(super) fn add_link(&mut self, l: usize, ends: &[(usize, u8)]) {
        let link = Link {
            ends: ends.to_vec(),
            up: true,
            is_noticed: true,
        };
        self.links.insert(l, link);
        for (router, metric) in ends {
            self.join(*router, l, *metric, true);
        }
    }

    pub(super) fn interface(&self, router: usize, l: usize, metric: u8) -> InterfaceConfig {
        let mut addresses = vec![Address {
            ours: address(self.kind, l, router),
            network: network(self.kind, l),
        }];
        let source = source(self.kind, l, router);
        if self.kind == Kind::Ng {
            addresses.push(Address {
                ours: source,
                network: Prefix::new(source, 64).unwrap(),
            });
        }
        InterfaceConfig {
            index: u32::try_from(l).unwrap(),
            source,
            addresses,
            metric,
            ..self.like.clone()
        }
    }

    /// The interface of `router` to link `l`, and the network of it in its table.
    fn join(&mut self, router: usize, l: usize, metric: u8, up: bool) {
        let config = InterfaceConfig {
            is_up: up,
            ..self.interface(router, l, metric)
        };
        let network = network(self.kind, l);
        self.with(router, |r, now, out| r.interface_up(config, now, out));
        self.own(router, network, up.then_some(1));
    }

    /// Have the table of `router` have a route of its own, or none.
    pub(super) fn own(&mut self, router: usize, prefix: Prefix, metric: Option<u32>) {
        let told = metric.map(|metric| Told {
            metric,
            tag: 0,
            is_ours: false,
            via: None,
        });
        self.with(router, |r, now, out| {
            // Else its place is for what the neighbors say.
            let ours = r.route(&prefix).map(|route| as_told(&route));
            r.tell(prefix, told.or(ours), now, out);
        });
    }

    /// Whether the table of `router` has a route to `prefix` that is not of RIP.
    fn is_own(&self, router: usize, prefix: &Prefix) -> bool {
        let on = |(l, link): (&usize, &Link)| {
            link.ends.iter().any(|e| e.0 == router)
                && (link.up || !link.is_noticed)
                && network(self.kind, *l) == *prefix
        };
        self.links.iter().any(on)
    }

    /// Have `router` do something, and see to what it asks for.
    pub(super) fn with(
        &mut self,
        router: usize,
        what: impl FnOnce(&mut Rip, Instant, &mut Vec<Output>),
    ) {
        let mut out = Vec::new();
        let Some(r) = self.routers.get_mut(&router) else {
            return;
        };
        what(r, self.now, &mut out);
        let mut todo = std::collections::VecDeque::from(out);
        while let Some(o) = todo.pop_front() {
            match o {
                Output::Send {
                    interface,
                    to,
                    packet,
                } => self.send(router, interface, to, &packet),
                Output::Route(prefix) => {
                    if !self.is_own(router, &prefix) {
                        let r = self.routers.get_mut(&router).unwrap();
                        let told = r.route(&prefix).map(|route| as_told(&route));
                        let mut more = Vec::new();
                        r.tell(prefix, told, self.now, &mut more);
                        todo.extend(more);
                    }
                }
                Output::Event(e) => self.events.push((router, e)),
            }
        }
    }

    fn send(&mut self, router: usize, interface: u32, to: SocketAddr, packet: &[u8]) {
        let l = usize::try_from(interface).unwrap();
        self.sent.push((router, interface, packet.to_vec()));
        let link = &self.links[&l];
        if !link.up {
            return;
        }
        let from = SocketAddr::new(source(self.kind, l, router), self.kind.port());
        for (other, _) in &link.ends {
            let is_for = to.ip().is_multicast() || to.ip() == source(self.kind, l, *other);
            if *other == router || !is_for {
                continue;
            }
            self.count += 1;
            // A number that looks random, and is the same each time.
            let lot = self.count.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 40;
            if self.loss.is_some_and(|n| lot.is_multiple_of(n)) {
                continue;
            }
            let at = self.now + Duration::from_millis(1);
            self.queue.push(Reverse((
                at,
                self.count,
                *other,
                interface,
                from,
                packet.to_vec(),
            )));
        }
    }

    /// Let time pass.
    pub(super) fn run(&mut self, time: Duration) {
        let end = self.now + time;
        loop {
            let packet = self.queue.peek().map(|Reverse(p)| p.0);
            let timers = self.routers.iter();
            let timer = timers.filter_map(|(n, r)| Some((r.deadline()?, *n))).min();
            let next = packet.into_iter().chain(timer.map(|t| t.0)).min();
            let Some(next) = next.filter(|at| *at <= end) else {
                break;
            };
            self.now = self.now.max(next);
            if packet == Some(next) {
                let Reverse((_, _, router, interface, from, octets)) = self.queue.pop().unwrap();
                self.with(router, |r, now, out| {
                    let arrived = Arrived {
                        from,
                        ttl: Some(255),
                        is_cut: false,
                        octets: &octets,
                    };
                    r.receive(interface, &arrived, now, out);
                });
            } else if let Some((_, router)) = timer {
                self.with(router, Rip::tick);
            }
        }
        self.now = end;
    }

    /// Cut link `l`, or mend it; `is_noticed` says whether the interfaces of the routers on it go
    /// down with it.
    pub(super) fn cut(&mut self, l: usize, cut: bool, is_noticed: bool) {
        let link = self.links.get_mut(&l).unwrap();
        (link.up, link.is_noticed) = (!cut, is_noticed);
        if is_noticed {
            for (router, metric) in link.ends.clone() {
                self.join(router, l, metric, !cut);
            }
        }
    }

    /// How far `router` is from every network, by the links that there are.
    pub(super) fn shortest(&self, router: usize) -> BTreeMap<Prefix, u8> {
        let mut far = BTreeMap::new();
        let up: Vec<(&usize, &Link)> = self.links.iter().filter(|(_, l)| l.up).collect();
        for (l, link) in &up {
            // From the network outwards: each router by its nearest neighbor.
            let mut at: BTreeMap<usize, u32> = BTreeMap::new();
            at.extend(link.ends.iter().map(|e| (e.0, 1)));
            loop {
                let mut nearer = BTreeMap::new();
                for (_, link) in &up {
                    for (a, metric) in &link.ends {
                        for (b, _) in link.ends.iter().filter(|b| b.0 != *a) {
                            let Some(there) = at.get(b) else { continue };
                            let way = there + u32::from(*metric);
                            let best = at.get(a).copied().unwrap_or(16);
                            let best = nearer.get(a).copied().unwrap_or(best);
                            if way < best {
                                nearer.insert(*a, way);
                            }
                        }
                    }
                }
                if nearer.is_empty() {
                    break;
                }
                at.extend(nearer);
            }
            if let Some(d) = at.get(&router) {
                far.insert(network(self.kind, **l), u8::try_from(*d).unwrap());
            }
        }
        far
    }

    /// How far `router` finds everything.
    pub(super) fn found(&self, router: usize) -> BTreeMap<Prefix, u8> {
        let r = &self.routers[&router];
        let learned = r.prefixes().filter(|p| !self.is_own(router, p));
        let learned = learned.filter_map(|p| Some((p, r.route(&p)?.metric)));
        let own = self.links.keys().map(|l| network(self.kind, *l));
        let own = own.filter(|p| self.is_own(router, p)).map(|p| (p, 1));
        learned.chain(own).collect()
    }

    /// Everybody finds everything as far as it is, and goes there by a neighbor that is nearer.
    pub(super) fn check(&self) {
        for (n, r) in &self.routers {
            let (found, shortest) = (self.found(*n), self.shortest(*n));
            assert_eq!(found, shortest, "router {n}");
            for (prefix, far) in &shortest {
                if self.is_own(*n, prefix) {
                    continue;
                }
                let route = r.route(prefix).unwrap();
                let hops: BTreeSet<(IpAddr, u32)> = route
                    .hops
                    .iter()
                    .map(|h| (h.gateway, h.interface))
                    .collect();
                let mut expected = BTreeSet::new();
                for (l, link) in self.links.iter().filter(|(_, l)| l.up) {
                    let Some((_, metric)) = link.ends.iter().find(|e| e.0 == *n) else {
                        continue;
                    };
                    for (b, _) in link.ends.iter().filter(|b| b.0 != *n) {
                        let its = self.shortest(*b).get(prefix).copied();
                        if its.is_some_and(|its| its + metric == *far) {
                            let index = u32::try_from(*l).unwrap();
                            expected.insert((source(self.kind, *l, *b), index));
                        }
                    }
                }
                assert!(!hops.is_empty() && hops.is_subset(&expected), "router {n}");
                assert_eq!(
                    hops.len(),
                    expected.len().min(self.most_hops.max(1)),
                    "router {n}"
                );
            }
        }
    }
}

pub(super) fn as_told(route: &crate::Route) -> Told {
    let first = route.hops[0];
    Told {
        metric: route.metric.into(),
        tag: route.tag.into(),
        is_ours: true,
        via: Some((Some(first.gateway), first.interface)),
    }
}
