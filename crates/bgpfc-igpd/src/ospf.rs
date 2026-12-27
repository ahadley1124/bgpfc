//! An OSPF process: its engine, the sockets of its interfaces, and what of the
//! configuration and of the kernel it is made from.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant, SystemTime};

use bgpfc_config::igp::{self, LinkKind};
use bgpfc_control::igp::Told;
use bgpfc_fib::interfaces::{Interface, Interfaces, Link};
use bgpfc_ospf::config::BACKBONE;
use bgpfc_ospf::engine::{ALL_DESIGNATED_V4, ALL_DESIGNATED_V6, ALL_ROUTERS_V4, ALL_ROUTERS_V6};
use bgpfc_ospf::neighbor::State;
use bgpfc_ospf::{
    AreaConfig, AreaKind, End, Event, External, ExternalRange, InterfaceConfig, Kind, Manner, Nssa,
    Ospf, Output, Range, Restart, Statics, Stub, Stubnet, Version,
};
use bgpfc_policy::PrefixList;
use bgpfc_sys::{RawOptions, RawSocket};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

use crate::daemon::Msg;
use crate::kernel::{KernelRoute, RTPROT_OSPF};
use crate::secrets;
use crate::speaker::{
    self, Between, Changed, Drops, Found, Installed, Port, Socket, Speaker, Taken,
};
use crate::under;

/// OSPF's number among the IP protocols (RFC 2328 §A.1).
const PROTOCOL: u8 = 89;
/// Where the numbers of virtual links start among those of the interfaces.
const VIRTUAL: u32 = 1 << 31;
/// The TTL of packets over a virtual link.
const FAR: u8 = 64;
/// The largest packet over one: "576 bytes unless Path MTU Discovery is being performed" (RFC 2328
/// §A.1).
const LONGEST_FAR: u16 = 576;
/// Where the checksum is in a packet of version 3 (RFC 5340 §A.3.1).
const CHECKSUM_AT: u8 = 12;
impl Socket for RawSocket {
    fn wait(&self, timeout: Duration) -> std::io::Result<bool> {
        RawSocket::wait(self, timeout)
    }

    fn receive(&self, buf: &mut [u8]) -> std::io::Result<Option<(Between, Vec<u8>)>> {
        let packet = RawSocket::receive(self, buf)?;
        Ok(packet.map(|p| (Between::Ip(p.from, p.to, p.ttl), p.payload.to_vec())))
    }
}

/// What a socket is opened with, which has to be another one if that changes.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Opening {
    name: String,
    /// Whether the kernel sees to the checksum.
    sums: bool,
    ttl: u8,
    tos: u8,
    priority: u32,
}

/// An open socket, and what is asked of what comes in.
struct Opened {
    port: Port<RawSocket>,
    with: Opening,
    of: igp::Packets,
}

/// A process.
pub(crate) struct Process {
    /// How it is called in what is shown and logged.
    pub(crate) name: String,
    id: usize,
    pub(crate) config: igp::Ospf,
    pub(crate) engine: Ospf,
    pub(crate) auths: BTreeMap<String, bgpfc_ospf::auth::Auth>,
    ports: BTreeMap<u32, Opened>,
    /// What sends packets over virtual links, by whether the kernel sees to their checksum.
    far: BTreeMap<bool, RawSocket>,
    tx: SyncSender<Msg>,
    taken: Taken,
    /// What bgpfcd has us tell others of.
    told: BTreeMap<Prefix, Told>,
    drops: Drops,
    /// The interfaces whose neighbors BFD is to watch.
    with_bfd: BTreeSet<u32>,
    /// The other ends of links that have no network.
    pub(crate) peers: BTreeMap<u32, IpAddr>,
    /// How much of the traffic goes out of each interface where several ways are alike.
    pub(crate) weights: BTreeMap<u32, u16>,
}

/// How a process is called: `v2`, `v3`, or `v3-ipv4`, with its instance if that is not
/// the first of its family.
fn name(o: &igp::Ospf) -> String {
    if let Some(name) = &o.name {
        return name.clone();
    }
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
                igp::AreaKind::Nssa(n) => AreaKind::Nssa(Nssa {
                    stub: stub(n.stub),
                    default: n.default.map(external),
                    always_translates: n.always_translates,
                    stability: n.stability,
                }),
            },
            ranges: (a.ranges.iter())
                .map(|(prefix, advertise)| Range {
                    prefix: *prefix,
                    advertise: *advertise,
                })
                .collect(),
            externals: (a.externals.iter())
                .map(|r| ExternalRange {
                    prefix: r.prefix,
                    advertise: r.advertise,
                    tag: r.tag,
                })
                .collect(),
            stubnets: (a.stubnets.iter())
                .map(|s| Stubnet {
                    prefix: s.prefix,
                    cost: s.cost,
                    covers_all: s.covers_all,
                })
                .collect(),
        };
        (a.id, config)
    };
    let mut areas: BTreeMap<_, _> = o.areas.iter().map(area).collect();
    // NOTE(interop): BIRD is a border router with several areas in its file, whether it is in the
    // backbone or not, and has one by itself then.
    let is_birds = o.name.is_some();
    if is_birds && areas.len() > 1 {
        areas.entry(BACKBONE).or_default();
    }
    bgpfc_ospf::Config {
        version: if o.version == 2 {
            Version::V2
        } else {
            Version::V3
        },
        afi: o.afi,
        router,
        instance: o.instance,
        areas,
        max_paths: o.max_paths.into(),
        stub_router: o.stub_router,
        manner: if is_birds { Manner::Bird } else { Manner::Rfc },
        merge_externals: o.merge_externals,
        rfc1583: o.rfc1583,
        restart: match o.restart {
            igp::Restart::None => Restart::None,
            igp::Restart::Helps => Restart::Helps,
        },
    }
}

/// The secrets of every interface of `o`, by its name there.
///
/// # Errors
/// Why one cannot be read.
pub(crate) fn auths(o: &igp::Ospf) -> Result<BTreeMap<String, bgpfc_ospf::auth::Auth>, String> {
    let virtual_links = o.areas.iter().flat_map(|a| &a.virtual_links);
    (o.areas.iter().flat_map(|a| &a.interfaces))
        .chain(virtual_links.map(|(_, i)| i))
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
            taken: Taken::new(&config.redistribute, lists),
            told: BTreeMap::new(),
            with_bfd: BTreeSet::new(),
            peers: BTreeMap::new(),
            weights: BTreeMap::new(),
            config,
            ports: BTreeMap::new(),
            far: BTreeMap::new(),
            tx,
            drops: Drops::default(),
        })
    }

    /// Take a changed configuration. The routes that are told of have to be offered
    /// again, with [`Speaker::offer`].
    pub(crate) fn reconfigure(
        &mut self,
        config: igp::Ospf,
        (router, lists): (std::net::Ipv4Addr, Vec<(String, PrefixList)>),
        auths: BTreeMap<String, bgpfc_ospf::auth::Auth>,
        now: Instant,
        changed: &mut Changed,
    ) {
        for prefix in std::mem::take(&mut self.taken).prefixes() {
            self.engine.set_external(prefix, None, now);
        }
        if self.config.default_route.is_some() {
            self.engine.set_external(everything(config.afi), None, now);
        }
        self.taken = Taken::new(&config.redistribute, lists);
        let mut out = Vec::new();
        (self.engine).reconfigure(engine_config(&config, router), now, &mut out);
        (self.auths, self.config) = (auths, config);
        self.carry_out(out, changed);
    }

    /// The interface of the configuration for the one called `name`: the one with its
    /// name, or that with the longest beginning of it.
    fn interface_for(&self, name: &str) -> Option<(&igp::Area, &igp::OspfInterface)> {
        let all = self.config.areas.iter();
        let all = all.flat_map(|a| a.interfaces.iter().map(move |i| (a, i)));
        speaker::matching(all, |(_, i)| &i.name, name)
    }

    /// The same in BIRD's language: the first that is about it, by its name or the address
    /// `addr`.
    fn interface_among(
        &self,
        name: &str,
        addr: IpAddr,
    ) -> Option<(&igp::Area, &igp::OspfInterface)> {
        let all = self.config.areas.iter();
        let mut all = all.flat_map(|a| a.interfaces.iter().map(move |i| (a, i)));
        all.find(|(_, i)| bgpfc_config::bird::Interface::is_among(&i.among, name, addr))
    }

    /// `t` as the engine takes it. Others may go to the next hop themselves if that is on a
    /// network which OSPF speaks on.
    fn external(&self, t: &Told) -> External {
        let speaks = |(gateway, interface): &(Option<IpAddr>, u32)| {
            let gateway = (*gateway)?;
            if matches!(gateway, IpAddr::V6(a) if a.is_unicast_link_local()) {
                return None;
            }
            let mut on = self.engine.interfaces().map(|i| &i.config);
            let i = on.find(|c| c.index == *interface)?;
            let mut nets = i.addresses.iter();
            let covers =
                |(a, len): &(IpAddr, u8)| Prefix::new(*a, *len).is_some_and(|p| p.covers(gateway));
            (self.config.version == 3 || nets.any(covers)).then_some(gateway)
        };
        External {
            type_2: t.type_2,
            metric: t.metric,
            tag: t.tag,
            forward: t.via.as_ref().and_then(speaks),
        }
    }

    /// The path to `prefix` with, for a network of ours, the interface that is on it.
    fn path_to(&self, prefix: &Prefix) -> Option<bgpfc_ospf::Path> {
        let mut path = self.engine.table().get(prefix)?;
        if path.hops.is_empty() {
            // NOTE(interop): a network that `stubnet` has us tell of has no route in BIRD, though we
            // may be on it.
            let area = self.engine.config().areas.get(&path.area)?;
            if area.stubnets.iter().any(|s| s.prefix == *prefix) {
                return None;
            }
            let is_on = |(a, len): &(IpAddr, u8)| Prefix::new(*a, *len).as_ref() == Some(prefix);
            let host = |(a, _): &(IpAddr, u8)| Prefix::host(*a) == *prefix;
            let mut on = self.engine.interfaces().map(|i| &i.config);
            let on = on.find(|c| c.addresses.iter().any(|a| is_on(a) || host(a)))?;
            path.hops.push(bgpfc_ospf::Hop {
                interface: on.index,
                gateway: None,
            });
        }
        Some(path)
    }

    /// What the configuration has for the kernel's interface `i`, and in which area.
    fn said_of(&self, i: &Interface) -> Option<(&igp::Area, &igp::OspfInterface)> {
        if self.config.name.is_none() {
            return self.interface_for(&i.name);
        }
        let first = i.addresses.first();
        let unknown = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        self.interface_among(&i.name, first.map_or(unknown, |(a, _)| *a))
    }

    /// What kind of link BIRD takes that of `i` for in version 2, by the first address of ours
    /// there, whatever the file says; `None` if that decides, or in our own language.
    fn likes_bird_v2(
        &self,
        c: &igp::OspfInterface,
        i: &Interface,
        first: Option<(IpAddr, u8)>,
    ) -> Option<LinkKind> {
        let (address, len) = first.filter(|_| self.config.name.is_some())?;
        if self.config.version != 2 {
            return None;
        }
        let kind = match (c.kind, len) {
            (Some(kind @ (LinkKind::Passive | LinkKind::PointToMultipoint)), _) => kind,
            // Its other end has an address of its own.
            _ if peer_of(i, address).is_some() => LinkKind::PointToPoint,
            (Some(LinkKind::PointToPoint), _) | (None, 31) => LinkKind::PointToPoint,
            (_, 32) => LinkKind::Passive,
            (Some(kind), _) => kind,
            _ if i.point_to_point => LinkKind::PointToPoint,
            _ if !i.has_groups() => LinkKind::NonBroadcast,
            _ => LinkKind::Broadcast,
        };
        Some(kind)
    }

    /// What the engine is told of the kernel's interface `i`, if it is one of ours and
    /// can be used, and how packets go there.
    fn interface_config(&self, i: &Interface) -> Option<(InterfaceConfig, igp::Packets)> {
        let (area, c) = self.said_of(i)?;
        let link_local = |a: &IpAddr| matches!(a, IpAddr::V6(a) if a.is_unicast_link_local());
        let ours = |a: &IpAddr| match self.config.afi {
            Afi::Ipv4 => a.is_ipv4(),
            _ => a.is_ipv6() && !link_local(a) && !a.is_loopback(),
        };
        let mut addresses: Vec<(IpAddr, u8)> = (i.addresses.iter())
            .filter(|(a, _)| ours(a) && !a.is_loopback())
            .copied()
            .collect();
        let first = addresses.first().copied();
        let likes = self.likes_bird_v2(c, i, first);
        let peer = likes.and(first).and_then(|(a, _)| peer_of(i, a));
        let kind = match likes.or(c.kind) {
            _ if i.loopback => Kind::Loopback,
            Some(LinkKind::Passive) => Kind::Passive,
            Some(LinkKind::PointToPoint) => Kind::PointToPoint,
            None if i.point_to_point => Kind::PointToPoint,
            Some(LinkKind::NonBroadcast) => Kind::NonBroadcast,
            Some(LinkKind::PointToMultipoint) => Kind::PointToMultipoint,
            None if self.config.name.is_some() && !i.has_groups() => Kind::NonBroadcast,
            None | Some(LinkKind::Broadcast) => Kind::Broadcast,
        };
        let speaks = !matches!(kind, Kind::Passive | Kind::Loopback);
        let source = match self.config.version {
            2 => first.map(|(a, _)| a),
            _ => i.addresses.iter().map(|(a, _)| *a).find(link_local),
        };
        // Without an address to send from there is nothing to say either.
        // NOTE(interop): BIRD has no interface without one, in version 3 a link-local one.
        let quiet = !speaks && self.config.name.is_none();
        let source = source.or(quiet.then_some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)))?;
        let mtu = u16::try_from(i.mtu).unwrap_or(u16::MAX);
        // A link without a network, whose other end no Hello could say anything of.
        let no_net = likes.is_some() && (peer.is_some() || first.is_some_and(|(_, len)| len == 32));
        let has_mask = !kind.is_of_pairs() && peer.is_none() || c.pair.netmask.unwrap_or(!no_net);
        let len = first.filter(|_| has_mask).map_or(0, |(_, len)| len);
        if likes.is_some() {
            // NOTE(interop): that is not told of, as in BIRD.
            addresses.retain(|(a, _)| peer_of(i, *a).is_none());
        }
        let everybody = first.filter(|_| c.packets.broadcast);
        let config = InterfaceConfig {
            index: i.index,
            name: i.name.clone(),
            area: area.id,
            kind,
            has_link: i.link == Link::There || !c.needs_link,
            cost: c.cost.unwrap_or_else(|| {
                let cost = speaker::cost(&i.name, self.config.reference_bandwidth);
                u16::try_from(cost).unwrap_or(u16::MAX).min(u16::MAX - 1)
            }),
            hello: c.hello,
            dead: c.dead,
            wait: c.wait.unwrap_or(c.dead),
            retransmit: c.retransmit,
            delay: c.delay,
            priority: c.priority,
            auth: self.auths.get(&c.name).cloned().unwrap_or_default(),
            mtu,
            // On a link that takes less than 576 octets IP cuts them (RFC 791 §3.1).
            longest: c.packets.longest.unwrap_or(mtu.max(576)),
            ignore_mtu: c.ignore_mtu,
            source,
            addresses,
            mask: len,
            end: match c.pair.address {
                Some(false) => End::Number,
                _ => End::Address,
            },
            everybody: everybody.and_then(|(a, len)| peer.or(speaker::broadcast(a, len))),
            no_link_lsa: c.pair.no_link_lsa,
            statics: Statics {
                neighbors: c.statics.neighbors.clone(),
                poll: c.statics.poll,
                strict: c.statics.strict,
            },
        };
        Some((config, c.packets))
    }

    /// Open the socket of an interface, unless there is one; whether there is now.
    fn open(&mut self, c: &InterfaceConfig, of: igp::Packets) -> bool {
        let with = Opening {
            name: c.name.clone(),
            // RFC 7166 §4.2: with a trailer there is no checksum.
            sums: c.auth.is_empty(),
            ttl: of.ttl,
            tos: of.tos,
            priority: of.priority,
        };
        if let Some(had) = self.ports.get_mut(&c.index)
            && had.with == with
        {
            had.of = of;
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
            interface: Some((&c.name, c.index)),
            groups: &groups,
            checksum_at: with.sums.then_some(CHECKSUM_AT),
            ttl: with.ttl,
            tos: with.tos,
            priority: with.priority,
        };
        let started = RawSocket::open(&options).map_err(|e| e.to_string());
        let to = (self.id, c.index);
        let started = started.and_then(|s| Port::start(s, &c.name, to, self.tx.clone()));
        match started {
            Ok(port) => drop(self.ports.insert(c.index, Opened { port, with, of })),
            Err(e) => {
                bgpfc_log::error!("cannot speak on an interface", name = c.name, error = e);
                return false;
            }
        }
        true
    }

    /// The virtual links of the configuration, each with its number.
    fn virtual_links(&self) -> impl Iterator<Item = InterfaceConfig> {
        let all = self.config.areas.iter();
        let all = all.flat_map(|a| a.virtual_links.iter().map(move |v| (a.id, v)));
        (0..)
            .zip(all)
            .map(|(n, (transit, (router, c)))| InterfaceConfig {
                index: VIRTUAL + n,
                name: format!("vlink{n}"),
                area: BACKBONE,
                kind: Kind::Virtual {
                    transit,
                    router: *router,
                },
                // The engine finds out about the rest.
                has_link: false,
                cost: 0,
                hello: c.hello,
                dead: c.dead,
                wait: c.wait.unwrap_or(c.dead),
                retransmit: c.retransmit,
                delay: c.delay,
                priority: 0,
                auth: self.auths.get(&c.name).cloned().unwrap_or_default(),
                mtu: LONGEST_FAR,
                longest: LONGEST_FAR,
                ignore_mtu: true,
                source: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                addresses: Vec::new(),
                mask: 0,
                end: End::Address,
                everybody: None,
                no_link_lsa: true,
                statics: Statics::default(),
            })
    }

    /// Open what sends packets over virtual links, if there are any.
    fn open_far(&mut self) {
        let wanted: BTreeSet<bool> = (self.virtual_links()).map(|c| c.auth.is_empty()).collect();
        self.far.retain(|sums, _| wanted.contains(sums));
        for sums in wanted {
            if self.far.contains_key(&sums) {
                continue;
            }
            let usual = igp::Packets::default();
            let options = RawOptions {
                protocol: PROTOCOL,
                v6: self.config.version == 3,
                interface: None,
                groups: &[],
                checksum_at: sums.then_some(CHECKSUM_AT),
                ttl: FAR,
                tos: usual.tos,
                priority: usual.priority,
            };
            match RawSocket::open(&options) {
                Ok(socket) => drop(self.far.insert(sums, socket)),
                Err(e) => bgpfc_log::error!("cannot speak over virtual links", error = e),
            }
        }
    }

    /// Send a packet of the engine.
    fn send(&self, interface: u32, to: IpAddr, packet: &[u8]) {
        let up = self
            .engine
            .interfaces()
            .find(|i| i.config.index == interface);
        let Some(i) = up else { return };
        let socket = if interface < VIRTUAL {
            self.ports.get(&interface).map(|o| &*o.port.socket)
        } else {
            self.far.get(&i.config.auth.is_empty())
        };
        let Some(socket) = socket else { return };
        if let Err(e) = socket.send(i.config.source, to, packet) {
            // An interface that just went; the engine is told of it, and sends again
            // what was not acknowledged.
            bgpfc_log::debug!("cannot send", interface = i.config.name, to = to, error = e);
        }
    }

    /// Do what the engine asks.
    fn carry_out(&mut self, out: Vec<Output>, changed: &mut Changed) {
        for o in out {
            match o {
                Output::Send {
                    interface,
                    to,
                    packet,
                } => self.send(interface, to, &packet),
                Output::Route(prefix, _) => drop(changed.insert(prefix)),
                Output::Event(Event::Dropped {
                    interface,
                    from,
                    why,
                }) => self.note_drop(interface, from, &why),
                Output::Event(e) => self.log(&e),
            }
        }
    }

    /// Log that a packet was dropped, unless one like it was a short while ago.
    fn note_drop(&mut self, interface: u32, from: IpAddr, why: &dyn std::fmt::Display) {
        if let Some(before) = self.drops.note(interface, &from, &why) {
            bgpfc_log::warn!(
                "ospf: packet dropped",
                ospf = self.name,
                interface = self.interface_name(interface),
                from = from,
                why = why,
                and_before = before
            );
        }
    }

    pub(crate) fn interface_name(&self, index: u32) -> String {
        let found = self.engine.interfaces().find(|i| i.config.index == index);
        found.map_or_else(|| index.to_string(), |i| i.config.name.clone())
    }

    fn log(&self, event: &Event) {
        let name = |index: u32| self.interface_name(index);
        let ospf = &self.name;
        match event {
            Event::Neighbor {
                interface,
                router,
                from,
                to,
                why,
            } => {
                let interface = name(*interface);
                let (is_up, was_up) = (*to == State::Full, *from == State::Full);
                if is_up {
                    bgpfc_log::info!(
                        "ospf: adjacent",
                        ospf = ospf,
                        neighbor = router,
                        interface = interface
                    );
                } else if was_up {
                    let state = to;
                    bgpfc_log::warn!(
                        "ospf: adjacency lost",
                        ospf = ospf,
                        neighbor = router,
                        interface = interface,
                        state = state,
                        why = why
                    );
                } else {
                    bgpfc_log::debug!(
                        "ospf: neighbor",
                        ospf = ospf,
                        neighbor = router,
                        interface = interface,
                        from = from,
                        to = to,
                        why = why
                    );
                }
            }
            Event::Interface {
                interface,
                state,
                designated,
                backup,
            } => bgpfc_log::info!(
                "ospf: interface",
                ospf = ospf,
                interface = name(*interface),
                state = state,
                designated = designated,
                backup = backup
            ),
            Event::Helping {
                interface,
                router,
                period,
            } => bgpfc_log::info!(
                "ospf: neighbor restarts with our help",
                ospf = ospf,
                neighbor = router,
                interface = name(*interface),
                seconds = period
            ),
            Event::Helped {
                interface,
                router,
                why,
            } => bgpfc_log::info!(
                "ospf: neighbor needs no more help",
                ospf = ospf,
                neighbor = router,
                interface = name(*interface),
                why = why
            ),
            Event::Expired {
                interface,
                id,
                is_last,
            } => bgpfc_log::warn!(
                "ospf: password expired",
                ospf = ospf,
                interface = name(*interface),
                id = id,
                used_on = is_last
            ),
            // `Drops` has them.
            Event::Dropped { .. } => {}
            Event::Computed {
                routers,
                routes,
                changed,
            } => bgpfc_log::debug!(
                "ospf: routes computed",
                ospf = ospf,
                routers = routers,
                routes = routes,
                changed = changed
            ),
        }
    }
}

impl Speaker for Process {
    fn id(&self) -> usize {
        self.id
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn deadline(&self) -> Option<Instant> {
        self.engine.deadline()
    }

    fn routes_due(&self) -> Option<Instant> {
        self.engine.routes_due()
    }

    fn tick(&mut self, now: Instant, changed: &mut Changed) {
        let mut out = Vec::new();
        self.engine.tick(now, &mut out);
        self.carry_out(out, changed);
    }

    fn receive(
        &mut self,
        interface: u32,
        between: Between,
        payload: &[u8],
        now: Instant,
        changed: &mut Changed,
    ) {
        let Between::Ip(from, to, ttl) = between else {
            return;
        };
        // RFC 5082 §3: what comes from further away than the link is not for us.
        let is_checked = (self.ports.get(&interface)).is_some_and(|p| p.of.checks_ttl);
        if is_checked && ttl != Some(255) {
            self.note_drop(interface, from, &"wrong ttl");
            return;
        }
        let mut out = Vec::new();
        (self.engine).receive(interface, (from, to), payload, now, &mut out);
        self.carry_out(out, changed);
    }

    fn apply(&mut self, all: &Interfaces, now: Instant, changed: &mut Changed) {
        let mut out = Vec::new();
        let is_there = |i: &&Interface| i.up || self.config.name.is_some() && i.link != Link::Off;
        let wanted: BTreeMap<u32, (InterfaceConfig, igp::Packets)> = (all.all.values())
            .filter(is_there)
            .filter_map(|i| Some((i.index, self.interface_config(i)?)))
            .chain(
                self.virtual_links()
                    .map(|c| (c.index, (c, igp::Packets::default()))),
            )
            .collect();
        self.open_far();
        let with_bfd = |i: &&Interface| self.said_of(i).is_some_and(|(_, c)| c.bfd);
        self.with_bfd = (all.all.values().filter(with_bfd))
            .map(|i| i.index)
            .collect();
        self.peers = (all.all.values())
            .filter_map(|i| Some((i.index, peer_of(i, wanted.get(&i.index)?.0.source)?)))
            .collect();
        let weight = |i: &Interface| Some((i.index, self.said_of(i)?.1.weight));
        let weights = all.all.values().filter_map(weight).collect();
        if weights != self.weights {
            self.weights = weights;
            changed.extend(self.prefixes());
        }
        let up: Vec<u32> = self.engine.interfaces().map(|i| i.config.index).collect();
        for index in up {
            // One that does without a carrier has lost nothing with it.
            let config = all.all.get(&index).and_then(|i| self.said_of(i));
            let needs_link = config.is_none_or(|(_, c)| c.needs_link);
            let new = wanted.get(&index).map(|(c, _)| c);
            // Nor is one gone whose link alone is, which the engine sees to.
            let is_lost = needs_link && all.lost.contains(&index);
            if new.is_none_or(|c| is_lost && c.has_link) {
                self.engine.interface_down(index, now, &mut out);
            }
        }
        self.ports.retain(|index, _| wanted.contains_key(index));
        for (index, (config, packets)) in wanted {
            if config.speaks() && !self.open(&config, packets) {
                self.engine.interface_down(index, now, &mut out);
                continue;
            }
            self.engine.interface_up(config, now, &mut out);
        }
        // Some may be on a network that OSPF speaks on now, or no longer.
        let told: Vec<_> = (self.told.iter())
            .filter(|(_, t)| t.via.is_some())
            .map(|(p, t)| (*p, self.external(t)))
            .collect();
        for (prefix, external) in told {
            self.engine.set_external(prefix, Some(external), now);
        }
        self.engine.settle(now, &mut out);
        self.carry_out(out, changed);
    }

    fn offer(&mut self, routes: &[KernelRoute], now: Instant, changed: &mut Changed) {
        let mine: Vec<Prefix> = (self.engine.interfaces())
            .flat_map(|i| &i.config.addresses)
            .filter_map(|(a, len)| Prefix::new(*a, *len))
            .collect();
        // The networks of our own interfaces are told of already, and better.
        let wanted = |p: &Prefix| p.afi() == self.config.afi && !mine.contains(p);
        let rules = &self.config.redistribute;
        let mut news = self.taken.offer(&self.name, rules, routes, wanted);
        let default = everything(self.config.afi);
        news.extend(self.config.default_route.map(|_| default));
        for prefix in news {
            let rule = self.taken.best(prefix).map(|n| rules[n].metric);
            let own = self.config.default_route.filter(|_| prefix == default);
            let external = rule.or(own).map(external);
            self.engine.set_external(prefix, external, now);
        }
        let mut out = Vec::new();
        self.engine.settle(now, &mut out);
        self.carry_out(out, changed);
    }

    fn stub_router(&mut self, yes: bool, now: Instant, changed: &mut Changed) {
        let mut config = self.engine.config().clone();
        config.stub_router = yes;
        let mut out = Vec::new();
        self.engine.reconfigure(config, now, &mut out);
        self.carry_out(out, changed);
    }

    fn stops_at(&self, now: Instant) -> Option<Instant> {
        self.engine.stops_at(now)
    }

    fn stop(&mut self, now: Instant, changed: &mut Changed) {
        let mut out = Vec::new();
        self.engine.stop(now, &mut out);
        self.carry_out(out, changed);
    }

    fn route(&self, prefix: &Prefix) -> Option<Found> {
        let path = self.engine.table().get(prefix)?;
        let networks = |interface: u32| {
            let i = self
                .engine
                .interfaces()
                .find(|i| i.config.index == interface);
            i.into_iter()
                .flat_map(|i| i.config.addresses.iter().copied())
        };
        let Some(hops) = speaker::hops(&path.hops, networks) else {
            return Some(Found::Ours);
        };
        Some(Found::Install(Installed {
            hops,
            cost: path.cost.saturating_add(path.external),
            protocol: RTPROT_OSPF,
        }))
    }

    fn prefixes(&self) -> Vec<Prefix> {
        self.engine.table().iter().map(|(p, _)| p).collect()
    }

    fn path(&self, prefix: &Prefix) -> Option<bgpfc_control::igp::Path> {
        under::path(&self.path_to(prefix)?, &self.weights)
    }

    fn tell(&mut self, prefix: Prefix, told: Option<Told>, now: Instant, _: &mut Changed) {
        let external = told.map(|t| self.external(&t));
        self.engine.set_external(prefix, external, now);
        match told {
            Some(told) => drop(self.told.insert(prefix, told)),
            None => drop(self.told.remove(&prefix)),
        }
    }

    fn settle(&mut self, now: Instant, changed: &mut Changed) {
        let mut out = Vec::new();
        self.engine.settle(now, &mut out);
        self.carry_out(out, changed);
    }

    fn has_neighbors(&self) -> bool {
        let mut all = self.engine.interfaces().flat_map(|i| i.neighbors.values());
        all.any(bgpfc_ospf::neighbor::Neighbor::is_adjacent)
    }

    fn watched(&self) -> Vec<(IpAddr, IpAddr, u32)> {
        let with = (self.engine.interfaces()).filter(|i| self.with_bfd.contains(&i.config.index));
        let one = |i: &bgpfc_ospf::interface::Interface| {
            let (source, index) = (i.config.source, i.config.index);
            let all = i.neighbors.values();
            all.map(move |n| (source, n.address, index))
                .collect::<Vec<_>>()
        };
        with.flat_map(one).collect()
    }

    fn lost(&mut self, interface: u32, neighbor: IpAddr, now: Instant, changed: &mut Changed) {
        let mut out = Vec::new();
        self.engine
            .neighbor_lost(interface, neighbor, now, &mut out);
        self.carry_out(out, changed);
    }
}

/// The other end of the link of `i`, where that stands in the place of the network that our
/// address `ours` is in.
fn peer_of(i: &Interface, ours: IpAddr) -> Option<IpAddr> {
    let is_host = |n: &Prefix| *n == Prefix::host(n.addr());
    let its = i.peers.iter().filter(|(a, _)| *a == ours);
    its.map(|(_, n)| n).find(|n| is_host(n)).map(Prefix::addr)
}

fn external(m: igp::Metric) -> External {
    External {
        type_2: m.type_2,
        metric: m.metric,
        tag: m.tag,
        forward: None,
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
