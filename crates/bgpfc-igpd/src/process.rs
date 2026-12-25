//! One OSPF process: its engine, the sockets of its interfaces, and what of the
//! configuration and of the kernel it is made from.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant, SystemTime};

use bgpfc_config::igp::{self, LinkKind};
use bgpfc_fib::interfaces::{Interface, Interfaces};
use bgpfc_ospf::engine::{ALL_DESIGNATED_V4, ALL_DESIGNATED_V6, ALL_ROUTERS_V4, ALL_ROUTERS_V6};
use bgpfc_ospf::{
    AreaConfig, AreaKind, External, InterfaceConfig, Kind, Ospf, Output, Range, Stub, Version,
};
use bgpfc_policy::PrefixList;
use bgpfc_sys::{RawOptions, RawSocket};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

use crate::daemon::Msg;
use crate::kernel::{KernelRoute, spawn};
use crate::secrets;

/// OSPF's number among the IP protocols (RFC 2328 §A.1).
const PROTOCOL: u8 = 89;
/// Where the checksum is in a packet of version 3 (RFC 5340 §A.3.1).
const CHECKSUM_AT: u8 = 12;
/// The cost of an interface whose speed is not known.
const UNKNOWN_COST: u16 = 10;
/// How often a reader looks whether it is still wanted.
const PATIENCE: Duration = Duration::from_millis(500);

/// What reads and writes the packets of an interface.
struct Port {
    socket: Arc<RawSocket>,
    stop: Arc<AtomicBool>,
    /// The name, and whether the kernel sees to the checksum.
    made_for: (String, bool),
}

impl Drop for Port {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// A process.
pub(crate) struct Process {
    /// How it is called in what is shown and logged.
    pub(crate) name: String,
    /// A number that no other has, for its packets.
    pub(crate) id: usize,
    pub(crate) config: igp::Ospf,
    pub(crate) engine: Ospf,
    lists: Vec<(String, PrefixList)>,
    pub(crate) auths: BTreeMap<String, bgpfc_ospf::auth::Auth>,
    ports: BTreeMap<u32, Port>,
    tx: SyncSender<Msg>,
    /// The kernel's routes that a `redistribute` takes, by which of them.
    taken: BTreeMap<(Prefix, u32), usize>,
    counts: Vec<u32>,
    full: BTreeSet<usize>,
}

/// How a process is called: `v2`, `v3`, or `v3-ipv4`, with its instance if that is not
/// the first of its family.
fn name(o: &igp::Ospf) -> String {
    let (name, first) = match (o.version, o.afi) {
        (2, _) => ("v2", 0),
        (_, Afi::Ipv4) => ("v3-ipv4", 64),
        _ => ("v3", 0),
    };
    if o.instance == first {
        name.to_owned()
    } else {
        format!("{name}-{}", o.instance)
    }
}

/// The engine's configuration of `o`, on a router called `router`.
fn engine_config(o: &igp::Ospf, router: std::net::Ipv4Addr) -> bgpfc_ospf::Config {
    let stub = |s: igp::Stub| Stub {
        summaries: s.summaries,
        default_cost: s.default_cost,
    };
    let area = |a: &igp::Area| {
        let config = AreaConfig {
            kind: match a.kind {
                igp::AreaKind::Normal => AreaKind::Normal,
                igp::AreaKind::Stub(s) => AreaKind::Stub(stub(s)),
                igp::AreaKind::Nssa(s) => AreaKind::Nssa(stub(s)),
            },
            ranges: (a.ranges.iter())
                .map(|(prefix, advertise)| Range {
                    prefix: *prefix,
                    advertise: *advertise,
                })
                .collect(),
        };
        (a.id, config)
    };
    bgpfc_ospf::Config {
        version: if o.version == 2 {
            Version::V2
        } else {
            Version::V3
        },
        afi: o.afi,
        router,
        instance: o.instance,
        areas: o.areas.iter().map(area).collect(),
        max_paths: o.max_paths.into(),
        stub_router: o.stub_router,
    }
}

/// The secrets of every interface of `o`, by its name there.
///
/// # Errors
/// Why one cannot be read.
pub(crate) fn auths(o: &igp::Ospf) -> Result<BTreeMap<String, bgpfc_ospf::auth::Auth>, String> {
    (o.areas.iter().flat_map(|a| &a.interfaces))
        .map(|i| Ok((i.name.clone(), secrets::load(&i.auth)?)))
        .collect()
}

impl Process {
    pub(crate) fn new(
        config: igp::Ospf,
        (router, lists): (std::net::Ipv4Addr, Vec<(String, PrefixList)>),
        id: usize,
        tx: SyncSender<Msg>,
        now: Instant,
    ) -> Result<Process, String> {
        let since_1970 = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let wall = since_1970.map_or(0, |d| d.as_secs());
        Ok(Process {
            name: name(&config),
            id,
            auths: auths(&config)?,
            engine: Ospf::new(engine_config(&config, router), now, wall),
            counts: vec![0; config.redistribute.len()],
            config,
            lists,
            ports: BTreeMap::new(),
            tx,
            taken: BTreeMap::new(),
            full: BTreeSet::new(),
        })
    }

    /// Take a changed configuration. The routes that are told of have to be offered
    /// again, with [`Process::offer`].
    pub(crate) fn reconfigure(
        &mut self,
        config: igp::Ospf,
        (router, lists): (std::net::Ipv4Addr, Vec<(String, PrefixList)>),
        auths: BTreeMap<String, bgpfc_ospf::auth::Auth>,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        for (prefix, _) in std::mem::take(&mut self.taken).into_keys() {
            self.engine.set_external(prefix, None, now);
        }
        if self.config.default_route.is_some() {
            self.engine.set_external(everything(config.afi), None, now);
        }
        self.counts = vec![0; config.redistribute.len()];
        self.full.clear();
        self.engine
            .reconfigure(engine_config(&config, router), now, out);
        (self.auths, self.lists, self.config) = (auths, lists, config);
    }

    /// The interface of the configuration for the one called `name`: the one with its
    /// name, or that with the longest beginning of it.
    fn interface_for(&self, name: &str) -> Option<(&igp::Area, &igp::OspfInterface)> {
        let all = self.config.areas.iter();
        let all = all.flat_map(|a| a.interfaces.iter().map(move |i| (a, i)));
        all.filter(|(_, i)| match i.name.strip_suffix('*') {
            Some(beginning) => name.starts_with(beginning),
            None => i.name == name,
        })
        .max_by_key(|(_, i)| (!i.name.ends_with('*'), i.name.len()))
    }

    /// What the engine is told of the kernel's interface `i`, if it is one of ours and
    /// can be used.
    fn interface_config(&self, i: &Interface) -> Option<InterfaceConfig> {
        let (area, c) = self.interface_for(&i.name)?;
        let link_local = |a: &IpAddr| matches!(a, IpAddr::V6(a) if a.is_unicast_link_local());
        let ours = |a: &IpAddr| match self.config.afi {
            Afi::Ipv4 => a.is_ipv4(),
            _ => a.is_ipv6() && !link_local(a) && !a.is_loopback(),
        };
        let addresses: Vec<(IpAddr, u8)> = (i.addresses.iter())
            .filter(|(a, _)| ours(a) && !a.is_loopback())
            .copied()
            .collect();
        let kind = match c.kind {
            _ if i.loopback => Kind::Loopback,
            Some(LinkKind::Passive) => Kind::Passive,
            Some(LinkKind::PointToPoint) => Kind::PointToPoint,
            None if i.point_to_point => Kind::PointToPoint,
            None | Some(LinkKind::Broadcast) => Kind::Broadcast,
        };
        let speaks = matches!(kind, Kind::Broadcast | Kind::PointToPoint);
        let source = match self.config.version {
            2 => addresses.first().map(|(a, _)| *a),
            _ => i.addresses.iter().map(|(a, _)| *a).find(link_local),
        };
        // Without an address to send from there is nothing to say either.
        let source = source.or((!speaks).then_some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)))?;
        Some(InterfaceConfig {
            index: i.index,
            name: i.name.clone(),
            area: area.id,
            kind,
            cost: c
                .cost
                .unwrap_or_else(|| cost(&i.name, self.config.reference_bandwidth)),
            hello: c.hello,
            dead: c.dead,
            retransmit: c.retransmit,
            delay: c.delay,
            priority: c.priority,
            auth: self.auths.get(&c.name).cloned().unwrap_or_default(),
            mtu: u16::try_from(i.mtu).unwrap_or(u16::MAX),
            ignore_mtu: c.ignore_mtu,
            source,
            addresses,
        })
    }

    /// Bring the engine's interfaces in line with the kernel's.
    pub(crate) fn apply(&mut self, all: &Interfaces, now: Instant, out: &mut Vec<Output>) {
        let wanted: BTreeMap<u32, InterfaceConfig> = (all.all.values())
            .filter(|i| i.up)
            .filter_map(|i| Some((i.index, self.interface_config(i)?)))
            .collect();
        let up: Vec<u32> = self.engine.interfaces().map(|i| i.config.index).collect();
        for index in up {
            if !wanted.contains_key(&index) || all.lost.contains(&index) {
                self.engine.interface_down(index, now, out);
            }
        }
        self.ports.retain(|index, _| wanted.contains_key(index));
        for (index, config) in wanted {
            if config.speaks() && !self.open(&config) {
                self.engine.interface_down(index, now, out);
                continue;
            }
            self.engine.interface_up(config, now, out);
        }
    }

    /// Open the socket of an interface, unless there is one; whether there is now.
    fn open(&mut self, c: &InterfaceConfig) -> bool {
        // RFC 7166 §4.2: with a trailer there is no checksum.
        let made_for = (c.name.clone(), c.auth.is_empty());
        if self
            .ports
            .get(&c.index)
            .is_some_and(|p| p.made_for == made_for)
        {
            return true;
        }
        self.ports.remove(&c.index);
        let v6 = self.config.version == 3;
        let groups: [IpAddr; 2] = if v6 {
            [ALL_ROUTERS_V6.into(), ALL_DESIGNATED_V6.into()]
        } else {
            [ALL_ROUTERS_V4.into(), ALL_DESIGNATED_V4.into()]
        };
        let options = RawOptions {
            protocol: PROTOCOL,
            v6,
            interface: (&c.name, c.index),
            groups: &groups,
            checksum_at: made_for.1.then_some(CHECKSUM_AT),
        };
        let started = RawSocket::open(&options).map_err(|e| e.to_string());
        let started = started.and_then(|socket| {
            let port = Port {
                socket: Arc::new(socket),
                stop: Arc::new(AtomicBool::new(false)),
                made_for,
            };
            let (socket, stop) = (Arc::clone(&port.socket), Arc::clone(&port.stop));
            let (tx, process, index) = (self.tx.clone(), self.id, c.index);
            spawn(&format!("read-{}", c.name), move || {
                read(&socket, &stop, &tx, (process, index));
            })?;
            Ok(port)
        });
        match started {
            Ok(port) => drop(self.ports.insert(c.index, port)),
            Err(e) => {
                bgpfc_log::error!("cannot speak on an interface", name = c.name, error = e);
                return false;
            }
        }
        true
    }

    /// Send a packet of the engine.
    pub(crate) fn send(&self, interface: u32, to: IpAddr, packet: &[u8]) {
        let up = self
            .engine
            .interfaces()
            .find(|i| i.config.index == interface);
        let (Some(port), Some(i)) = (self.ports.get(&interface), up) else {
            return;
        };
        if let Err(e) = port.socket.send(i.config.source, to, packet) {
            // An interface that just went; the engine is told of it, and sends again
            // what was not acknowledged.
            bgpfc_log::debug!("cannot send", interface = i.config.name, to = to, error = e);
        }
    }

    /// Tell of the kernel's routes that a `redistribute` takes, and of a default route.
    pub(crate) fn offer(&mut self, routes: &[KernelRoute], now: Instant, out: &mut Vec<Output>) {
        if let Some(m) = self.config.default_route {
            let default = everything(self.config.afi);
            self.engine.set_external(default, Some(external(m)), now);
        }
        for (key, by) in routes {
            let rule = by.and_then(|by| self.rule_for(key.0, by));
            let before = self.taken.get(key).copied();
            if rule == before {
                continue;
            }
            if let Some(old) = before {
                self.taken.remove(key);
                self.counts[old] -= 1;
            }
            if let Some(rule) = rule {
                let maximum = self.config.redistribute[rule].maximum;
                if self.counts[rule] >= maximum {
                    if self.full.insert(rule) {
                        bgpfc_log::error!(
                            "more routes to redistribute than `maximum`, the others are left out",
                            process = self.name,
                            maximum = maximum
                        );
                    }
                } else {
                    self.taken.insert(*key, rule);
                    self.counts[rule] += 1;
                }
            }
            self.tell(key.0, now);
        }
        self.engine.settle(now, out);
    }

    /// Have the engine tell of `prefix` what the route with the lowest metric says.
    fn tell(&mut self, prefix: Prefix, now: Instant) {
        let best = self.taken.range((prefix, 0)..=(prefix, u32::MAX)).next();
        let rule = best.map(|(_, rule)| external(self.config.redistribute[*rule].metric));
        let default = self.config.default_route.map(external);
        let default = default.filter(|_| prefix == everything(self.config.afi));
        self.engine.set_external(prefix, rule.or(default), now);
    }

    /// Which `redistribute` takes the route to `prefix` that `by` installed.
    fn rule_for(&self, prefix: Prefix, by: u8) -> Option<usize> {
        if prefix.afi() != self.config.afi {
            return None;
        }
        let mut rules = self.config.redistribute.iter();
        let rule = rules.position(|r| {
            let list = |name: &String| {
                let found = self.lists.iter().find(|(n, _)| n == name);
                found.is_some_and(|(_, l)| l.matches(prefix))
            };
            r.protocols.contains(&by) && r.prefix_list.as_ref().is_none_or(list)
        })?;
        // The networks of our own interfaces are told of already, and better.
        let ours = |(a, len): &(IpAddr, u8)| Prefix::new(*a, *len) == Some(prefix);
        let mut interfaces = self.engine.interfaces();
        (!interfaces.any(|i| i.config.addresses.iter().any(ours))).then_some(rule)
    }
}

fn external(m: igp::Metric) -> External {
    External {
        type_2: m.type_2,
        metric: m.metric,
        tag: m.tag,
    }
}

fn everything(afi: Afi) -> Prefix {
    let addr: IpAddr = match afi {
        Afi::Ipv4 => std::net::Ipv4Addr::UNSPECIFIED.into(),
        _ => Ipv6Addr::UNSPECIFIED.into(),
    };
    // invariant: any address has a prefix of length 0.
    Prefix::new(addr, 0).unwrap()
}

/// The cost of interface `name` by its speed: how often it goes into `reference`, both
/// in Mbit/s, and 1 at least.
fn cost(name: &str, reference: u32) -> u16 {
    let speed = bgpfc_sys::link_speed(name).ok().flatten();
    speed.map_or(UNKNOWN_COST, |speed| {
        u16::try_from(reference / speed)
            .unwrap_or(u16::MAX)
            .clamp(1, u16::MAX - 1)
    })
}

/// Read packets until nobody wants them.
fn read(
    socket: &RawSocket,
    stop: &AtomicBool,
    tx: &SyncSender<Msg>,
    (process, interface): (usize, u32),
) {
    let mut buf = vec![0; 1 << 16];
    while !stop.load(Ordering::Relaxed) {
        let got = match socket.wait(PATIENCE) {
            Ok(false) => continue,
            Ok(true) => socket.receive(&mut buf),
            Err(e) => Err(e),
        };
        let packet = match got {
            Ok(Some(packet)) => packet,
            Ok(None) => continue,
            Err(e) => {
                // `ENETDOWN` as the interface goes; whoever follows it says so.
                bgpfc_log::debug!("cannot receive", interface = interface, error = e);
                std::thread::sleep(PATIENCE);
                continue;
            }
        };
        let msg = Msg::Packet {
            process,
            interface,
            between: (packet.from, packet.to),
            payload: packet.payload.to_vec(),
        };
        if tx.send(msg).is_err() {
            return;
        }
    }
}
