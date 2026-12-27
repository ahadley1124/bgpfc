//! A RIP process: its engine, the sockets of its interfaces, and what of the configuration
//! it is made from.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant, SystemTime};

use bgpfc_config::bird;
use bgpfc_config::igp::{self, RipMode, Room};
use bgpfc_control::igp::{Path, Told};
use bgpfc_fib::interfaces::{Interface, Interfaces, Link};
use bgpfc_fib::{Hop, Hops, Weighted};
use bgpfc_rip::{Address, Arrived, Event, InterfaceConfig, Kind, Output, Rip};
use bgpfc_sys::{LinkUdp, LinkUdpOptions};
use bgpfc_wire::prefix::Prefix;

use crate::daemon::Msg;
use crate::kernel::{KernelRoute, RTPROT_RIP};
use crate::speaker::{Between, Changed, Drops, Found, Installed, Port, Socket, Speaker};

/// A socket, and the longest packet that it takes.
pub(crate) struct Ear {
    socket: LinkUdp,
    longest: usize,
}

impl Socket for Ear {
    fn wait(&self, timeout: Duration) -> std::io::Result<bool> {
        self.socket.wait(timeout)
    }

    fn receive(&self, buf: &mut [u8]) -> std::io::Result<Option<(Between, Vec<u8>)>> {
        let d = self.socket.receive(buf)?;
        let between = Between::Udp {
            from: d.from,
            to: d.to,
            came: Instant::now(),
            ttl: d.ttl,
            is_cut: d.is_cut || d.len > self.longest,
        };
        let octets = buf.get(..d.len.min(self.longest)).unwrap_or_default();
        Ok(Some((between, octets.to_vec())))
    }
}

/// What a socket is opened with.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Opening {
    name: String,
    port: u16,
    group: Option<IpAddr>,
    ttl: u8,
    tos: u8,
    priority: u32,
    longest: usize,
}

/// The socket of an interface.
struct Opened {
    port: Port<Ear>,
    with: Opening,
    /// What packets are sent from.
    source: IpAddr,
}

/// A process.
pub(crate) struct Process {
    pub(crate) name: String,
    id: usize,
    pub(crate) config: igp::Rip,
    pub(crate) engine: Rip,
    ports: BTreeMap<u32, Opened>,
    tx: SyncSender<Msg>,
    drops: Drops,
}

/// The seconds since 1970.
fn wall() -> u64 {
    let since_1970 = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    since_1970.map_or(0, |d| d.as_secs())
}

fn engine_config(c: &igp::Rip) -> bgpfc_rip::Config {
    bgpfc_rip::Config {
        kind: c.kind,
        infinity: c.infinity,
        most_hops: c.max_paths.into(),
    }
}

/// The address that everybody on the network of `a` takes packets to.
fn broadcast(a: IpAddr, len: u8) -> Option<IpAddr> {
    match a {
        IpAddr::V4(a) if len < 31 => {
            Some(Ipv4Addr::from_bits(a.to_bits() | u32::MAX >> len).into())
        }
        _ => None,
    }
}

impl Process {
    pub(crate) fn new(config: igp::Rip, id: usize, tx: SyncSender<Msg>, now: Instant) -> Process {
        // Routers that start together are not to stay in step.
        let since_1970 = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let seed = since_1970.map_or(0, |d| u64::from(d.subsec_nanos()) ^ d.as_secs());
        let seed = seed ^ (u64::from(std::process::id()) << 32) ^ (id as u64);
        Process {
            name: config.name.clone().unwrap_or_default(),
            id,
            engine: Rip::new(engine_config(&config), now, wall(), seed),
            config,
            ports: BTreeMap::new(),
            tx,
            drops: Drops::default(),
        }
    }

    /// Whether it can go on with `config`.
    pub(crate) fn is(&self, config: &igp::Rip) -> bool {
        let key = |c: &igp::Rip| (c.name.clone(), c.kind, c.infinity);
        key(&self.config) == key(config)
    }

    /// Take a changed configuration. The interfaces follow with [`Speaker::apply`].
    pub(crate) fn reconfigure(&mut self, config: igp::Rip, changed: &mut Changed) {
        let mut out = Vec::new();
        self.engine.reconfigure(engine_config(&config), &mut out);
        self.config = config;
        self.carry_out(out, changed);
    }

    /// What the configuration has for the kernel's interface `i`: the first that is about it.
    fn said_of(&self, i: &Interface) -> Option<&igp::RipInterface> {
        let unknown = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let mut all = self.config.interfaces.iter();
        all.find(|c| bird::Interface::is_among(&c.among, &i.name, unknown))
    }

    /// What the engine is told of the kernel's interface `i` and what its socket is opened with,
    /// if it is one of ours and can be used.
    fn interface_config(&self, i: &Interface) -> Option<(InterfaceConfig, Opening)> {
        if i.loopback || i.link == Link::Off {
            return None;
        }
        let c = self.said_of(i)?;
        let kind = self.config.kind;
        let link_local = |a: &IpAddr| matches!(a, IpAddr::V6(a) if a.is_unicast_link_local());
        let is_source = |(a, _): &&(IpAddr, u8)| match kind {
            Kind::Rip => a.is_ipv4(),
            // RFC 2080 §2.5.2: "The IPv6 source address must be a link-local address".
            Kind::Ng => link_local(a),
        };
        let (source, len) = i.addresses.iter().find(is_source).copied()?;
        let of_family = |(ours, network): &(IpAddr, Prefix)| {
            (ours.is_ipv4() == source.is_ipv4()).then_some(Address {
                ours: *ours,
                network: *network,
            })
        };
        // The other end of a link is in the place of the network that ours is in.
        let has_peer = |a: &IpAddr| i.peers.iter().any(|(ours, _)| ours == a);
        let networks = i.addresses.iter().filter(|(a, _)| !has_peer(a));
        let networks = networks.filter_map(|(a, len)| Some((*a, Prefix::new(*a, *len)?)));
        let addresses = networks.chain(i.peers.iter().copied());
        let addresses = addresses.filter_map(|a| of_family(&a)).collect();

        let mode = c.mode.unwrap_or(if kind == Kind::Rip && c.version == 1 {
            RipMode::Broadcast
        } else {
            RipMode::Multicast
        });
        let to = c.address.or_else(|| match mode {
            RipMode::Multicast => Some(kind.group()),
            RipMode::Broadcast => broadcast(source, len),
        });
        let Some(to) = to else {
            bgpfc_log::error!(
                "rip: no broadcast address",
                rip = self.name,
                interface = i.name
            );
            return None;
        };
        let octets = |room| match room {
            Room::Mtu => usize::try_from(i.mtu).unwrap_or(usize::MAX),
            Room::Octets(n) => usize::from(n),
        };
        // The headers of IP and UDP.
        let headers = if kind == Kind::Rip { 28 } else { 48 };
        let config = InterfaceConfig {
            index: i.index,
            name: i.name.clone(),
            is_up: i.link == Link::There || !c.needs_link,
            source,
            addresses,
            to: SocketAddr::new(to, c.port),
            version: c.version,
            metric: c.metric,
            weight: c.weight,
            talk: c.talk,
            horizon: c.horizon,
            demand: c.demand,
            checks: c.checks,
            times: c.times,
            room: octets(c.sends).saturating_sub(headers),
            auth: c.auth.clone(),
        };
        let opening = Opening {
            name: i.name.clone(),
            port: c.port,
            group: (mode == RipMode::Multicast).then_some(to),
            ttl: c.ttl,
            tos: c.tos,
            priority: c.priority,
            longest: octets(c.receives).max(octets(c.sends)),
        };
        Some((config, opening))
    }

    /// Open the socket of an interface, unless there is one already; whether there is now.
    fn open(&mut self, index: u32, source: IpAddr, o: &Opening) -> bool {
        if let Some(had) = self.ports.get_mut(&index)
            && had.with == *o
        {
            had.source = source;
            return true;
        }
        self.ports.remove(&index);
        let options = LinkUdpOptions {
            interface: (&o.name, index),
            port: o.port,
            v6: self.config.kind == Kind::Ng,
            group: o.group,
            ttl: o.ttl,
            tos: o.tos,
            priority: o.priority,
        };
        let started = LinkUdp::open(&options).map_err(|e| e.to_string());
        let started = started.and_then(|socket| {
            let ear = Ear {
                socket,
                longest: o.longest,
            };
            Port::start(ear, &o.name, (self.id, index), self.tx.clone())
        });
        match started {
            Ok(port) => {
                let with = o.clone();
                self.ports.insert(index, Opened { port, with, source });
                true
            }
            Err(e) => {
                bgpfc_log::error!(
                    "rip: cannot open socket",
                    rip = self.name,
                    interface = o.name,
                    error = e
                );
                false
            }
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
                Output::Route(prefix) => drop(changed.insert(prefix)),
                Output::Event(e) => self.log(&e),
            }
        }
    }

    fn send(&self, interface: u32, to: SocketAddr, packet: &[u8]) {
        let Some(o) = self.ports.get(&interface) else {
            return;
        };
        if let Err(e) = o.port.socket.socket.send(o.source, to, packet) {
            // The next update says the same again.
            bgpfc_log::debug!("cannot send", interface = o.with.name, to = to, error = e);
        }
    }

    fn interface_name(&self, index: u32) -> String {
        // The engine has forgotten one that it says is down.
        let found = self.ports.get(&index);
        found.map_or_else(|| index.to_string(), |o| o.with.name.clone())
    }

    fn log(&mut self, event: &Event) {
        match event {
            Event::Neighbor {
                interface,
                address,
                is_there,
            } => bgpfc_log::info!(
                "rip: neighbor",
                rip = self.name,
                interface = self.interface_name(*interface),
                address = address,
                state = if *is_there { "heard" } else { "gone" }
            ),
            Event::Interface { interface, is_up } => bgpfc_log::info!(
                "rip: interface",
                rip = self.name,
                interface = self.interface_name(*interface),
                state = if *is_up { "up" } else { "down" }
            ),
            Event::Dropped {
                interface,
                from,
                why,
            } => {
                if let Some(before) = self.drops.note(*interface, from, why) {
                    bgpfc_log::warn!(
                        "rip: packet dropped",
                        rip = self.name,
                        interface = self.interface_name(*interface),
                        from = from,
                        why = why,
                        and_before = before
                    );
                }
            }
            Event::Ignored {
                interface,
                from,
                prefix,
                why,
            } => {
                if let Some(before) = self.drops.note(*interface, from, why) {
                    let prefix = prefix.map_or_else(|| "?".to_owned(), |p| p.to_string());
                    bgpfc_log::warn!(
                        "rip: route ignored",
                        rip = self.name,
                        interface = self.interface_name(*interface),
                        from = from,
                        prefix = prefix,
                        why = why,
                        and_before = before
                    );
                }
            }
            Event::Expired {
                interface,
                id,
                is_last,
            } => bgpfc_log::warn!(
                "rip: password expired",
                rip = self.name,
                interface = self.interface_name(*interface),
                id = id,
                used_on = is_last
            ),
            Event::Unfit {
                prefix,
                what,
                value,
            } => bgpfc_log::warn!(
                "rip: no room for an attribute",
                rip = self.name,
                prefix = prefix,
                attribute = what,
                value = value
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
        None
    }

    fn tick(&mut self, now: Instant, changed: &mut Changed) {
        let mut out = Vec::new();
        self.engine.set_wall(now, wall());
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
        let Between::Udp {
            from, ttl, is_cut, ..
        } = between
        else {
            return;
        };
        let arrived = Arrived {
            from,
            ttl,
            is_cut,
            octets: payload,
        };
        let mut out = Vec::new();
        self.engine.receive(interface, &arrived, now, &mut out);
        self.carry_out(out, changed);
    }

    fn apply(&mut self, all: &Interfaces, now: Instant, changed: &mut Changed) {
        let mut out = Vec::new();
        let wanted: BTreeMap<u32, (InterfaceConfig, Opening)> = (all.all.values())
            .filter_map(|i| Some((i.index, self.interface_config(i)?)))
            .collect();
        let had: Vec<u32> = self.engine.interfaces().map(|i| i.config.index).collect();
        for index in had {
            // With another socket everything begins anew, as with BIRD.
            let is_same =
                |(_, o): &(_, Opening)| self.ports.get(&index).is_some_and(|p| p.with == *o);
            let stays = wanted.get(&index).is_some_and(is_same);
            if !stays || all.lost.contains(&index) {
                self.engine.interface_down(index, now, &mut out);
            }
        }
        // What it says as it goes takes the socket that it has.
        self.carry_out(std::mem::take(&mut out), changed);
        self.ports.retain(|index, _| wanted.contains_key(index));
        for (index, (config, opening)) in wanted {
            if self.open(index, config.source, &opening) {
                self.engine.interface_up(config, now, &mut out);
            }
        }
        self.carry_out(out, changed);
    }

    fn offer(&mut self, _: &[KernelRoute], _: Instant, _: &mut Changed) {}

    fn stub_router(&mut self, _: bool, _: Instant, _: &mut Changed) {}

    fn stop(&mut self, now: Instant, changed: &mut Changed) {
        let mut out = Vec::new();
        self.engine.stop(now, &mut out);
        self.carry_out(out, changed);
    }

    fn route(&self, prefix: &Prefix) -> Option<Found> {
        let route = self.engine.route(prefix)?;
        let hop = |h: &bgpfc_rip::Hop| Weighted {
            hop: Hop {
                gateway: h.gateway,
                oif: Some(h.interface),
                onlink: false,
                source: None,
                metric: None,
                encap: bgpfc_wire::encap::Encap::None,
            },
            weight: h.weight,
        };
        Some(Found::Install(Installed {
            hops: Hops::new(route.hops.iter().map(hop).collect())?,
            cost: route.metric.into(),
            protocol: RTPROT_RIP,
        }))
    }

    fn prefixes(&self) -> Vec<Prefix> {
        self.engine.prefixes().collect()
    }

    fn path(&self, prefix: &Prefix) -> Option<Path> {
        let route = self.engine.route(prefix)?;
        let nobody = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let hop = |h: &bgpfc_rip::Hop| ((Some(h.gateway), h.interface), h.weight);
        Some(Path {
            kind: bgpfc_control::igp::Kind::Rip,
            cost: route.metric.into(),
            external: 0,
            tag: route.tag.into(),
            router: route.from.unwrap_or(nobody),
            hops: route.hops.iter().map(hop).collect(),
        })
    }

    fn watched(&self) -> Vec<(IpAddr, IpAddr, u32)> {
        let has_bfd = |i: &&bgpfc_rip::Interface| {
            let unknown = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
            let mut all = self.config.interfaces.iter();
            let its = all.find(|c| bird::Interface::is_among(&c.among, &i.config.name, unknown));
            its.is_some_and(|c| c.bfd)
        };
        let all = self.engine.interfaces().filter(has_bfd);
        let of = |i: &bgpfc_rip::Interface| {
            let (source, index) = (i.config.source, i.config.index);
            let its = self.engine.neighbors(index);
            its.map(move |n| (source, n.address, index))
                .collect::<Vec<_>>()
        };
        all.flat_map(of).collect()
    }

    fn tell(&mut self, prefix: Prefix, told: Option<Told>, now: Instant, changed: &mut Changed) {
        let told = told.map(|t| bgpfc_rip::Told {
            metric: t.metric,
            tag: t.tag,
            is_ours: t.is_its_own,
            via: t.via,
        });
        let mut out = Vec::new();
        self.engine.tell(prefix, told, now, &mut out);
        self.carry_out(out, changed);
    }

    fn lost(&mut self, on: u32, neighbor: IpAddr, now: Instant, changed: &mut Changed) {
        let mut out = Vec::new();
        self.engine.neighbor_lost(on, neighbor, now, &mut out);
        self.carry_out(out, changed);
    }
}
