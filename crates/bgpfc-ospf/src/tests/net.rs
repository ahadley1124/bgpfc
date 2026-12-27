//! A network of engines, with links that carry packets, a clock of its own, and
//! what the routes should be, worked out from the links themselves.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

use super::{link_local, rid};
use crate::auth::Auth;
use crate::config::BACKBONE;
use crate::engine::{ALL_DESIGNATED_V4, ALL_DESIGNATED_V6, ALL_ROUTERS_V4, ALL_ROUTERS_V6};
use crate::neighbor::State;
use crate::{
    AreaConfig, Config, End, Event, InterfaceConfig, Kind, Manner, Ospf, Output, Path, Restart,
    Role, Statics, Version,
};

/// When a packet arrives, a number that keeps those of one time in order, the
/// router and its interface, from, to, and the octets.
type Item = (Instant, u64, usize, u32, IpAddr, IpAddr, Vec<u8>);
/// Interfaces and gateways.
type Hops = BTreeSet<(u32, Option<IpAddr>)>;

/// A link, and who is on it at what cost.
#[derive(Clone, Debug)]
pub(super) struct Link {
    pub(super) kind: Kind,
    pub(super) area: Ipv4Addr,
    pub(super) ends: Vec<(usize, u16)>,
    pub(super) up: bool,
}

pub(super) struct Net {
    pub(super) version: Version,
    pub(super) afi: Afi,
    pub(super) routers: BTreeMap<usize, Ospf>,
    /// By number, which is also the interface index of every router on it.
    pub(super) links: BTreeMap<usize, Link>,
    pub(super) auth: Auth,
    /// What is another in the configuration of every interface.
    pub(super) change: fn(&mut InterfaceConfig),
    pub(super) now: Instant,
    /// Packets on their way.
    queue: BinaryHeap<Reverse<Item>>,
    count: u64,
    /// One packet in so many is lost.
    pub(super) loss: Option<u64>,
    /// The routes as the outputs told them.
    pub(super) told: BTreeMap<usize, BTreeMap<Prefix, Path>>,
    pub(super) events: Vec<(usize, Event)>,
    pub(super) sent: usize,
}

/// The network of link `l`, and the address of `router` on it.
pub(super) fn network(afi: Afi, l: usize) -> Prefix {
    Prefix::new(address(afi, l, 0), if afi == Afi::Ipv4 { 24 } else { 64 }).unwrap()
}

pub(super) fn address(afi: Afi, l: usize, router: usize) -> IpAddr {
    let (l16, r16) = (u16::try_from(l).unwrap(), u16::try_from(router).unwrap());
    if afi == Afi::Ipv4 {
        let [hi, lo] = l16.to_be_bytes();
        Ipv4Addr::new(172, 16 + hi, lo, u8::try_from(router).unwrap()).into()
    } else {
        Ipv6Addr::new(0x2001, 0xdb8, l16, 0, 0, 0, 0, r16).into()
    }
}

/// The index of the loopback interface, and its address.
const LOOPBACK: u32 = 9999;

pub(super) fn loopback(afi: Afi, router: usize) -> Prefix {
    let addr = if afi == Afi::Ipv4 {
        rid(router).into()
    } else {
        Ipv6Addr::new(
            0x2001,
            0xdb8,
            0xffff,
            0,
            0,
            0,
            0,
            u16::try_from(router).unwrap(),
        )
        .into()
    };
    Prefix::host(addr)
}

impl Net {
    pub(super) fn new(version: Version, afi: Afi) -> Net {
        Net {
            version,
            afi,
            routers: BTreeMap::new(),
            links: BTreeMap::new(),
            auth: Auth::None,
            change: |_| {},
            now: Instant::now(),
            queue: BinaryHeap::new(),
            count: 0,
            loss: None,
            told: BTreeMap::new(),
            events: Vec::new(),
            sent: 0,
        }
    }

    pub(super) fn config(&self, router: usize, areas: &[(Ipv4Addr, AreaConfig)]) -> Config {
        Config {
            version: self.version,
            afi: self.afi,
            router: rid(router),
            areas: areas.iter().cloned().collect(),
            max_paths: 8,
            stub_router: false,
            manner: Manner::Rfc,
            rfc1583: false,
            restart: Restart::Helps,
            role: Role::Plain,
            merge_externals: true,
        }
    }

    /// Start a router, with a loopback address in its first area.
    pub(super) fn add_router(&mut self, router: usize, areas: &[(Ipv4Addr, AreaConfig)]) {
        let config = self.config(router, areas);
        let ospf = Ospf::new(config, self.now, 1_700_000_000);
        self.routers.insert(router, ospf);
        self.told.insert(router, BTreeMap::new());
        let host = loopback(self.afi, router);
        let config = InterfaceConfig {
            index: LOOPBACK,
            kind: Kind::Loopback,
            addresses: vec![(host.addr(), host.prefix_len())],
            ..self.interface(router, 0, areas[0].0, Kind::Loopback, 1)
        };
        self.with(router, |o, now, out| o.interface_up(config, now, out));
    }

    pub(super) fn interface(
        &self,
        router: usize,
        l: usize,
        area: Ipv4Addr,
        kind: Kind,
        cost: u16,
    ) -> InterfaceConfig {
        let addr = address(self.afi, l, router);
        let source = match self.version {
            Version::V2 => addr,
            Version::V3 => link_local(router, l),
        };
        let mut config = InterfaceConfig {
            index: u32::try_from(l).unwrap(),
            name: format!("link{l}"),
            instance: if self.version == Version::V3 && self.afi == Afi::Ipv4 {
                64
            } else {
                0
            },
            area,
            kind,
            has_link: true,
            cost,
            hello: 10,
            dead: 40,
            wait: 40,
            retransmit: 5,
            delay: 1,
            priority: 1,
            auth: self.auth.clone(),
            mtu: 1500,
            longest: 1500,
            ignore_mtu: false,
            source,
            addresses: vec![(addr, network(self.afi, l).prefix_len())],
            mask: network(self.afi, l).prefix_len(),
            end: End::Address,
            everybody: None,
            no_link_lsa: false,
            statics: Statics {
                poll: 20,
                ..Statics::default()
            },
        };
        if let Some(link) = self.links.get(&l).filter(|_| kind.is_unicast()) {
            let addr = |r: usize| match self.version {
                Version::V2 => address(self.afi, l, r),
                Version::V3 => link_local(r, l),
            };
            config.statics.neighbors = link.ends.iter().map(|(r, _)| (addr(*r), true)).collect();
        }
        (self.change)(&mut config);
        config
    }

    /// Put in a link, or bring one up again.
    pub(super) fn connect(&mut self, l: usize, link: Link) {
        self.links.insert(l, link);
        self.bring_up(l);
    }

    pub(super) fn bring_up(&mut self, l: usize) {
        let link = self.links.get_mut(&l).unwrap();
        link.up = true;
        let link = link.clone();
        for (router, cost) in link.ends {
            let config = self.interface(router, l, link.area, link.kind, cost);
            self.with(router, |o, now, out| o.interface_up(config, now, out));
        }
    }

    /// Cut a link; every router on it knows at once, or, if `silent`, by itself.
    pub(super) fn cut(&mut self, l: usize, silent: bool) {
        let link = self.links.get_mut(&l).unwrap();
        link.up = false;
        for (router, _) in link.clone().ends.into_iter().filter(|_| !silent) {
            let index = u32::try_from(l).unwrap();
            self.with(router, |o, now, out| o.interface_down(index, now, out));
        }
    }

    pub(super) fn with(
        &mut self,
        router: usize,
        f: impl FnOnce(&mut Ospf, Instant, &mut Vec<Output>),
    ) {
        let mut out = Vec::new();
        f(self.routers.get_mut(&router).unwrap(), self.now, &mut out);
        for o in out {
            match o {
                Output::Send {
                    interface,
                    to,
                    packet,
                } => self.send(router, interface, to, &packet),
                Output::Route(prefix, Some(path)) => {
                    self.told.get_mut(&router).unwrap().insert(prefix, path);
                }
                Output::Route(prefix, None) => {
                    let old = self.told.get_mut(&router).unwrap().remove(&prefix);
                    assert!(old.is_some(), "{prefix} was never told");
                }
                Output::Event(e) => self.events.push((router, e)),
            }
        }
    }

    fn send(&mut self, from: usize, interface: u32, to: IpAddr, packet: &[u8]) {
        self.sent += 1;
        if interface >= 1 << 31 {
            self.send_through(from, interface, to, packet);
            return;
        }
        let l = usize::try_from(interface).unwrap();
        let link = &self.links[&l];
        if !link.up {
            return;
        }
        let source = match self.version {
            Version::V2 => address(self.afi, l, from),
            Version::V3 => link_local(from, l),
        };
        for (router, _) in link.ends.iter().filter(|(r, _)| *r != from) {
            let theirs = match self.version {
                Version::V2 => address(self.afi, l, *router),
                Version::V3 => link_local(*router, l),
            };
            let groups: [IpAddr; 4] = [
                ALL_ROUTERS_V4.into(),
                ALL_DESIGNATED_V4.into(),
                ALL_ROUTERS_V6.into(),
                ALL_DESIGNATED_V6.into(),
            ];
            if to != theirs && !groups.contains(&to) {
                continue;
            }
            self.count += 1;
            // Neither in step with anything nor the same in two runs that differ.
            let dice = (self.count * 2_654_435_761) >> 7;
            if self.loss.is_some_and(|n| dice.is_multiple_of(n)) {
                continue;
            }
            let at = self.now + Duration::from_micros(300);
            let item = (
                at,
                self.count,
                *router,
                interface,
                source,
                to,
                packet.to_vec(),
            );
            self.queue.push(Reverse(item));
        }
    }

    /// Send a packet over a virtual link: to whoever has the address `to`, as if everybody on the
    /// way passed it on.
    fn send_through(&mut self, from: usize, interface: u32, to: IpAddr, packet: &[u8]) {
        let mut own = self.routers[&from].interfaces();
        let source = own.find(|i| i.config.index == interface);
        let source = source.unwrap().config.source;
        let ends = |(l, link): (&usize, &Link)| -> Vec<(usize, usize)> {
            let ends = link.ends.iter().filter(|_| link.up);
            ends.map(|(r, _)| (*l, *r)).collect()
        };
        let mut all = self.links.iter().flat_map(ends);
        let Some((l, router)) = all.find(|(l, r)| address(self.afi, *l, *r) == to) else {
            return;
        };
        self.count += 1;
        let at = self.now + Duration::from_micros(900);
        let index = u32::try_from(l).unwrap();
        let item = (at, self.count, router, index, source, to, packet.to_vec());
        self.queue.push(Reverse(item));
    }

    /// Let time pass.
    pub(super) fn run(&mut self, time: Duration) {
        let end = self.now + time;
        loop {
            let packet = self.queue.peek().map(|Reverse(x)| x.0);
            let timer = (self.routers.iter())
                .filter_map(|(r, o)| Some((o.deadline()?, *r)))
                .min();
            let next = packet.into_iter().chain(timer.map(|(at, _)| at)).min();
            let Some(at) = next.filter(|at| *at <= end) else {
                break;
            };
            self.now = self.now.max(at);
            if packet == Some(at) {
                let Reverse((_, _, router, index, from, to, octets)) = self.queue.pop().unwrap();
                if self.routers.contains_key(&router) {
                    self.with(router, |o, now, out| {
                        o.receive(index, (from, to), &octets, now, out);
                    });
                }
            } else if let Some((_, router)) = timer {
                self.with(router, Ospf::tick);
            }
        }
        self.now = end;
    }

    /// What every router should have: for a network without areas and externals,
    /// each prefix with its cost and the routers and links that lead there.
    fn expected(&self, from: usize) -> BTreeMap<Prefix, (u32, Hops)> {
        // Links that lead somewhere, as routers are connected by them.
        let leads = |link: &&Link| link.up && link.ends.len() > 1;
        // The cost to every router, and the first steps.
        let mut best: BTreeMap<usize, (u32, Hops)> = BTreeMap::new();
        best.insert(from, (0, BTreeSet::new()));
        // As many rounds as there are routers settle every cost.
        for _ in 0..=self.routers.len() {
            let known = best.clone();
            for (l, link) in self.links.iter().filter(|(_, link)| leads(link)) {
                let index = u32::try_from(*l).unwrap();
                for (r, cost) in &link.ends {
                    let Some((so_far, hops)) = known.get(r) else {
                        continue;
                    };
                    for (to, _) in link.ends.iter().filter(|(to, _)| to != r) {
                        let gateway = match (self.version, self.afi) {
                            (Version::V3, Afi::Ipv6) => link_local(*to, *l),
                            _ => address(self.afi, *l, *to),
                        };
                        let hops = if *r == from {
                            BTreeSet::from([(index, Some(gateway))])
                        } else {
                            hops.clone()
                        };
                        let cost = so_far + u32::from(*cost);
                        let entry = best.entry(*to).or_insert((u32::MAX, BTreeSet::new()));
                        if cost < entry.0 {
                            *entry = (cost, hops);
                        } else if cost == entry.0 && *to != from {
                            entry.1.extend(hops);
                        }
                    }
                }
            }
        }
        let mut out: BTreeMap<Prefix, (u32, Hops)> = BTreeMap::new();
        let mut add = |prefix, cost: u32, hops: BTreeSet<_>| {
            let entry = out.entry(prefix).or_insert((u32::MAX, BTreeSet::new()));
            if cost < entry.0 {
                *entry = (cost, hops);
            } else if cost == entry.0 && hops.is_empty() {
                // The router itself, which is nearer than any way there.
                entry.1 = hops;
            } else if cost == entry.0 && !entry.1.is_empty() {
                entry.1.extend(hops);
            }
        };
        for r in self.routers.keys() {
            if let Some((cost, hops)) = best.get(r) {
                add(loopback(self.afi, *r), *cost, hops.clone());
            }
        }
        for (l, link) in self.links.iter().filter(|(_, link)| link.up) {
            let index = u32::try_from(*l).unwrap();
            for (r, metric) in &link.ends {
                if let Some((cost, hops)) = best.get(r) {
                    if link.kind == Kind::PointToMultipoint {
                        let own = Prefix::host(address(self.afi, *l, *r));
                        add(own, *cost, hops.clone());
                        continue;
                    }
                    let whole = link.kind.has_designated() && link.ends.len() > 1;
                    let hops = if *r == from && whole {
                        BTreeSet::from([(index, None)])
                    } else {
                        hops.clone()
                    };
                    add(network(self.afi, *l), cost + u32::from(*metric), hops);
                }
            }
        }
        out
    }

    /// Whether every router has the routes that it should.
    pub(super) fn check(&self) -> Result<(), String> {
        for (r, ospf) in &self.routers {
            let told = &self.told[r];
            let table: BTreeMap<Prefix, Path> = ospf.table().iter().collect();
            if *told != table {
                return Err(format!("router {r} told {told:#?} and has {table:#?}"));
            }
            let hops = |p: &Path| p.hops.iter().map(|h| (h.interface, h.gateway)).collect();
            let have: BTreeMap<_, _> = table.iter().map(|(p, x)| (*p, (x.cost, hops(x)))).collect();
            let want = self.expected(*r);
            if have != want {
                let differ: Vec<_> = (want.iter())
                    .filter(|(p, w)| have.get(p) != Some(w))
                    .map(|(p, w)| format!("{p}: want {w:?}, have {:?}", have.get(p)))
                    .chain(
                        (have.iter())
                            .filter(|(p, _)| !want.contains_key(p))
                            .map(|(p, h)| format!("{p}: want nothing, have {h:?}")),
                    )
                    .collect();
                let states: Vec<_> = (self.routers.iter())
                    .flat_map(|(r, o)| o.interfaces().map(move |i| (r, i)))
                    .map(|(r, i)| {
                        let n = i
                            .neighbors
                            .values()
                            .map(|n| (n.router, n.state, n.backlog()));
                        let n: Vec<_> = n.collect();
                        format!("{r} {} {} {} {n:?}", i.config.index, i.state, i.designated)
                    })
                    .collect();
                let db: Vec<_> = (ospf.database(self.now))
                    .map(|(at, h, b)| format!("{at:?} {} {} {} {b:?}", h.key, h.sequence, h.age))
                    .collect();
                let states = [states, db].concat();
                let (differ, states) = (differ.join("\n"), states.join("\n"));
                return Err(format!("router {r}:\n{differ}\n{states}"));
            }
        }
        Ok(())
    }

    /// Whether all databases of an area are the same.
    pub(super) fn same_databases(&self) -> bool {
        let area = |o: &Ospf| -> BTreeSet<_> {
            (o.database(self.now))
                .filter(|(at, ..)| !matches!(at, crate::At::Link(_)))
                .map(|(at, h, body)| (at, h.key, h.sequence, body.to_vec()))
                .collect()
        };
        let mut all = self.routers.values().map(area);
        let first = all.next();
        all.all(|x| Some(x) == first)
    }

    pub(super) fn state(&self, router: usize, l: usize, neighbor: usize) -> Option<State> {
        let index = u32::try_from(l).unwrap();
        let mut found = self.routers[&router].interfaces();
        let i = found.find(|i| i.config.index == index)?;
        i.neighbors.get(&rid(neighbor)).map(|n| n.state)
    }
}

/// Everything in the backbone.
pub(super) fn plain() -> Vec<(Ipv4Addr, AreaConfig)> {
    vec![(BACKBONE, AreaConfig::default())]
}

/// The versions, and what each can route for.
pub(super) const ALL: [(Version, Afi); 3] = [
    (Version::V2, Afi::Ipv4),
    (Version::V3, Afi::Ipv6),
    (Version::V3, Afi::Ipv4),
];
