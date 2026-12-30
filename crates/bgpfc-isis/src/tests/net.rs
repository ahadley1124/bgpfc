//! A network of engines, with links that carry packets, a clock of its own, and what the
//! routes should be, worked out from the links themselves.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use bgpfc_wire::prefix::Prefix;

use super::system;
use crate::auth::Auth;
use crate::pdu::{self, Frame, Lsp};
use crate::tlv::{self, Entry, Reach};
use crate::{
    Area, CircuitConfig, Config, Event, Families, Isis, Kind, Leak, Level, Levels, LspId, Mac,
    NodeId, Output, Path, State,
};

/// When a packet arrives, a number that keeps those of one time in order, the router and
/// its circuit, from where, and the octets.
type Item = (Instant, u64, usize, u32, Mac, Vec<u8>);
/// Circuits and gateways.
type Hops = BTreeSet<(u32, Option<IpAddr>)>;

pub(super) const SECOND: Duration = Duration::from_secs(1);

/// A link, and who is on it at what metric.
#[derive(Clone, Debug)]
pub(super) struct Link {
    pub(super) kind: Kind,
    pub(super) ends: Vec<(usize, u32)>,
    pub(super) up: bool,
}

pub(super) fn link(kind: Kind, ends: &[(usize, u32)]) -> Link {
    Link {
        kind,
        ends: ends.to_vec(),
        up: true,
    }
}

pub(super) struct Net {
    pub(super) routers: BTreeMap<usize, Isis>,
    /// By number, which is also the index of every router's circuit on it.
    pub(super) links: BTreeMap<usize, Link>,
    /// How hellos are signed, and LSPs.
    pub(super) auth: Auth,
    pub(super) lsp_auth: Auth,
    pub(super) multi_topology: bool,
    pub(super) mtu: u16,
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

fn n16(n: usize) -> u16 {
    u16::try_from(n).unwrap()
}

pub(super) fn v4(l: usize, router: usize) -> Ipv4Addr {
    let [hi, lo] = n16(l).to_be_bytes();
    Ipv4Addr::new(172, 16 + hi, lo, u8::try_from(router).unwrap())
}

pub(super) fn v6(l: usize, router: usize) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, n16(l), 0, 0, 0, 0, n16(router))
}

pub(super) fn link_local(l: usize, router: usize) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, n16(l), n16(router))
}

fn mac(l: usize, router: usize) -> Mac {
    let mut octets = [2, 0, 0, 0, 0, 0];
    octets[2..4].copy_from_slice(&n16(l).to_be_bytes());
    octets[4..].copy_from_slice(&n16(router).to_be_bytes());
    Mac(octets)
}

/// The networks of link `l`.
pub(super) fn networks(l: usize) -> [Prefix; 2] {
    let v6 = Prefix::new(v6(l, 0).into(), 64).unwrap();
    [Prefix::new(v4(l, 0).into(), 24).unwrap(), v6]
}

/// An LSP with these TLVs.
pub(super) fn lsp(
    auth: &Auth,
    level: Level,
    id: LspId,
    (sequence, lifetime): (u32, u16),
    tlvs: &[u8],
) -> Vec<u8> {
    let entry = Entry {
        id,
        lifetime: 0,
        sequence,
        checksum: 0,
    };
    let mut out = Lsp { entry, flags: 3 }.begin(level);
    auth.begin(&mut out);
    out.extend(tlvs);
    let kind = pdu::Kind::Lsp(level);
    kind.end(&mut out);
    auth.sign(kind, &mut out);
    pdu::put(&mut out, pdu::LIFETIME, &lifetime.to_be_bytes());
    pdu::sum(&mut out);
    out
}

/// The LSP `number` of `router`.
pub(super) fn of(router: usize, number: u8) -> LspId {
    LspId {
        node: NodeId::router(system(router)),
        number,
    }
}

/// The TLV that tells of `reach`.
pub(super) fn tells(reach: Reach) -> Vec<u8> {
    let kind = if reach.prefix.addr().is_ipv4() {
        tlv::PREFIXES_V4
    } else {
        tlv::PREFIXES_V6
    };
    let mut value = Vec::new();
    reach.write(&mut value);
    let mut out = Vec::new();
    tlv::push(&mut out, kind, &value);
    out
}

/// The link that stands for the loopback interface of every router.
const LOOPBACK: usize = 999;

pub(super) fn loopbacks(router: usize) -> [Prefix; 2] {
    [
        Prefix::host(v4(LOOPBACK, router).into()),
        Prefix::host(v6(LOOPBACK, router).into()),
    ]
}

impl Net {
    pub(super) fn new() -> Net {
        Net {
            routers: BTreeMap::new(),
            links: BTreeMap::new(),
            auth: Auth::None,
            lsp_auth: Auth::None,
            multi_topology: false,
            mtu: 1497,
            now: Instant::now(),
            queue: BinaryHeap::new(),
            count: 0,
            loss: None,
            told: BTreeMap::new(),
            events: Vec::new(),
            sent: 0,
        }
    }

    pub(super) fn config(&self, router: usize, area: &str, levels: Levels) -> Config {
        Config {
            system: system(router),
            areas: vec![area.parse::<Area>().unwrap()],
            levels,
            families: Families { v4: true, v6: true },
            multi_topology: self.multi_topology,
            hostname: format!("r{router}"),
            router_id: Some(v4(LOOPBACK, router)),
            auth: [self.lsp_auth.clone(), self.lsp_auth.clone()],
            leak: Leak::None,
            max_paths: 64,
            overload: false,
        }
    }

    /// Start a router, with a loopback address.
    pub(super) fn add_router(&mut self, router: usize, area: &str, levels: Levels) {
        let config = self.config(router, area, levels);
        self.start(router, config);
    }

    pub(super) fn start(&mut self, router: usize, config: Config) {
        let isis = Isis::new(config, self.now, 77 * router as u64);
        self.routers.insert(router, isis);
        self.told.insert(router, BTreeMap::new());
        let config = CircuitConfig {
            v4: vec![(v4(LOOPBACK, router), 32)],
            v6: vec![(v6(LOOPBACK, router), 128)],
            ..self.circuit(router, LOOPBACK, Kind::Passive, 0)
        };
        self.with(router, |i, now, out| i.circuit_up(config, now, out));
    }

    pub(super) fn circuit(
        &self,
        router: usize,
        l: usize,
        kind: Kind,
        metric: u32,
    ) -> CircuitConfig {
        CircuitConfig {
            index: u32::try_from(l).unwrap(),
            name: format!("link{l}"),
            kind,
            levels: Levels::BOTH,
            metric,
            hello: 3,
            multiplier: 10,
            priority: 64,
            auth: self.auth.clone(),
            mtu: self.mtu,
            mac: mac(l, router),
            v4: vec![(v4(l, router), 24)],
            v6: vec![(v6(l, router), 64)],
            link_local: Some(link_local(l, router)),
        }
    }

    /// Put in a link.
    pub(super) fn connect(&mut self, l: usize, link: Link) {
        self.links.insert(l, link);
        self.bring_up(l);
    }

    pub(super) fn bring_up(&mut self, l: usize) {
        let link = self.links.get_mut(&l).unwrap();
        link.up = true;
        let link = link.clone();
        for (router, metric) in link.ends {
            let config = self.circuit(router, l, link.kind, metric);
            self.with(router, |i, now, out| i.circuit_up(config, now, out));
        }
    }

    /// Cut a link; every router on it knows at once, or, if `silent`, by itself.
    pub(super) fn cut(&mut self, l: usize, silent: bool) {
        let link = self.links.get_mut(&l).unwrap();
        link.up = false;
        let ends = link.ends.clone();
        for (router, _) in ends.iter().filter(|_| !silent) {
            let index = u32::try_from(l).unwrap();
            self.with(*router, |i, now, out| i.circuit_down(index, now, out));
        }
    }

    /// Have `router` do something, and see to what it wants done.
    pub(super) fn with(
        &mut self,
        router: usize,
        what: impl FnOnce(&mut Isis, Instant, &mut Vec<Output>),
    ) {
        let mut out = Vec::new();
        what(self.routers.get_mut(&router).unwrap(), self.now, &mut out);
        for output in out {
            match output {
                Output::Send {
                    interface, packet, ..
                } => {
                    let frame = Frame::read(&packet).unwrap();
                    // Of a purge too, as some routers look.
                    let lsp = matches!(frame.kind, pdu::Kind::Lsp(_));
                    assert!(!lsp || frame.is_intact());
                    self.send(router, interface, &packet);
                }
                Output::Route(prefix, Some(path)) => {
                    let old = self
                        .told
                        .get_mut(&router)
                        .unwrap()
                        .insert(prefix, path.clone());
                    assert_ne!(old, Some(path), "{prefix} was told twice");
                }
                Output::Route(prefix, None) => {
                    let old = self.told.get_mut(&router).unwrap().remove(&prefix);
                    assert!(old.is_some(), "{prefix} was never told");
                }
                Output::Event(e) => self.events.push((router, e)),
            }
        }
    }

    pub(super) fn send(&mut self, from: usize, interface: u32, packet: &[u8]) {
        self.sent += 1;
        assert!(
            packet.len() <= self.mtu.into(),
            "a packet of {}",
            packet.len()
        );
        let l = usize::try_from(interface).unwrap();
        let link = &self.links[&l];
        if !link.up {
            return;
        }
        for (router, _) in link.ends.iter().filter(|(r, _)| *r != from) {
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
                mac(l, from),
                packet.to_vec(),
            );
            self.queue.push(Reverse(item));
        }
    }

    /// Let time pass.
    pub(super) fn run(&mut self, time: Duration) {
        let end = self.now + time;
        loop {
            let packet = self.queue.peek().map(|Reverse(x)| x.0);
            let timer = (self.routers.iter())
                .filter_map(|(r, i)| Some((i.deadline()?, *r)))
                .min();
            let next = packet.into_iter().chain(timer.map(|(at, _)| at)).min();
            let Some(at) = next.filter(|at| *at <= end) else {
                break;
            };
            self.now = self.now.max(at);
            if packet == Some(at) {
                let Reverse((_, _, router, index, from, octets)) = self.queue.pop().unwrap();
                if self.routers.contains_key(&router) {
                    self.with(router, |i, now, out| {
                        i.receive(index, from, &octets, now, out);
                    });
                }
            } else if let Some((_, router)) = timer {
                self.with(router, Isis::tick);
                let again = self.routers[&router].deadline();
                assert!(
                    again.is_none_or(|at| at > self.now),
                    "router {router} is never done"
                );
            }
        }
        self.now = end;
    }

    /// The cost to every router from `from`, and the first steps, of IPv6 if `six`.
    fn costs(&self, from: usize, six: bool) -> BTreeMap<usize, (u32, Hops)> {
        let mut best: BTreeMap<usize, (u32, Hops)> = BTreeMap::new();
        best.insert(from, (0, BTreeSet::new()));
        // As many rounds as there are routers settle every cost.
        for _ in 0..=self.routers.len() {
            let known = best.clone();
            for (l, link) in self.links.iter().filter(|(_, link)| link.up) {
                let index = u32::try_from(*l).unwrap();
                for (r, cost) in &link.ends {
                    let Some((so_far, hops)) = known.get(r) else {
                        continue;
                    };
                    for (to, _) in link.ends.iter().filter(|(to, _)| to != r) {
                        let gateway: IpAddr = if six {
                            link_local(*l, *to).into()
                        } else {
                            v4(*l, *to).into()
                        };
                        let hops = if *r == from {
                            BTreeSet::from([(index, Some(gateway))])
                        } else {
                            hops.clone()
                        };
                        let cost = so_far + *cost;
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
        best
    }

    /// What `from` should have in a network of one level: each prefix with its cost and
    /// where it goes.
    fn expected(&self, from: usize) -> BTreeMap<Prefix, (u32, Hops)> {
        let mut out: BTreeMap<Prefix, (u32, Hops)> = BTreeMap::new();
        for (family, six) in [(0, false), (1, true)] {
            let best = self.costs(from, six);
            let own = |prefix: Prefix, r: usize| (prefix, r);
            let mut told: Vec<((Prefix, usize), u32)> = (self.routers.keys())
                .map(|r| (own(loopbacks(*r)[family], *r), 0))
                .collect();
            for (l, link) in self.links.iter().filter(|(_, link)| link.up) {
                let ends = link.ends.iter();
                told.extend(ends.map(|(r, metric)| (own(networks(*l)[family], *r), *metric)));
            }
            // Those of its own first, whatever they cost.
            told.sort_by_key(|((_, r), _)| *r != from);
            for ((prefix, r), metric) in told {
                let Some((cost, hops)) = best.get(&r) else {
                    continue;
                };
                let cost = cost + metric;
                match out.get_mut(&prefix) {
                    None => {
                        out.insert(prefix, (cost, hops.clone()));
                    }
                    Some((_, known)) if known.is_empty() => {}
                    Some(entry) if cost < entry.0 => *entry = (cost, hops.clone()),
                    Some(entry) if cost == entry.0 => entry.1.extend(hops),
                    Some(_) => {}
                }
            }
        }
        out
    }

    /// Whether every router has the routes that it should.
    pub(super) fn check(&self) -> Result<(), String> {
        for (r, isis) in &self.routers {
            let told = &self.told[r];
            let table: BTreeMap<Prefix, Path> = isis.table().iter().collect();
            if *told != table {
                return Err(format!("router {r} told {told:#?} and has {table:#?}"));
            }
            let hops = |p: &Path| p.hops.iter().map(|h| (h.interface, h.gateway)).collect();
            let have: BTreeMap<_, _> = table.iter().map(|(p, x)| (*p, (x.cost, hops(x)))).collect();
            let want = self.expected(*r);
            if have != want {
                let differ = want.iter().filter(|(p, w)| have.get(p) != Some(w));
                let mut said: Vec<String> = differ
                    .map(|(p, w)| format!("{p}: want {w:?}, have {:?}", have.get(p)))
                    .collect();
                let more = have.iter().filter(|(p, _)| !want.contains_key(p));
                said.extend(more.map(|(p, h)| format!("{p}: want nothing, have {h:?}")));
                return Err(format!(
                    "router {r}:\n{}\n{}",
                    said.join("\n"),
                    self.show(*r)
                ));
            }
        }
        Ok(())
    }

    fn show(&self, router: usize) -> String {
        let mut said = Vec::new();
        for (r, isis) in &self.routers {
            for c in isis.circuits() {
                let n: Vec<_> = c
                    .neighbors()
                    .map(|n| (n.system, n.levels, n.state))
                    .collect();
                let lans = Level::ALL.map(|l| c.designated(l).map(|l| l.to_string()));
                said.push(format!("{r} {} {lans:?} {n:?}", c.config.index));
            }
        }
        for (level, h, tlvs) in self.routers[&router].database(self.now) {
            let n: Vec<_> = tlvs.neighbors(0).map(|(n, m)| format!("{n} {m}")).collect();
            said.push(format!("{level} {} {:?} {n:?}", h.entry.id, h.entry));
        }
        said.join("\n")
    }

    /// Whether every router has the same LSPs at `level`, purges aside.
    pub(super) fn same_databases(&self, level: Level) -> bool {
        let lsps = |i: &Isis| -> BTreeSet<_> {
            (i.database(self.now))
                .filter(|(l, h, _)| *l == level && h.entry.lifetime != 0)
                .map(|(_, h, _)| (h.entry.id, h.entry.sequence, h.entry.checksum))
                .collect()
        };
        let mut all = self.routers.values().map(lsps);
        let first = all.next();
        all.all(|x| Some(x) == first)
    }

    pub(super) fn state(&self, router: usize, l: usize, neighbor: usize) -> Option<State> {
        let index = u32::try_from(l).unwrap();
        let mut all = self.routers[&router].circuits();
        let circuit = all.find(|c| c.config.index == index)?;
        let mut all = circuit.neighbors().filter(|n| n.system == system(neighbor));
        all.next().map(|n| n.state)
    }

    pub(super) fn cost(&self, router: usize, prefix: Prefix) -> Option<(crate::PathKind, u32)> {
        let path = self.routers[&router].table().get(&prefix)?;
        Some((path.kind, path.cost))
    }
}
