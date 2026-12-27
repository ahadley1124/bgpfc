//! A Babel process: its engine, the sockets of its interfaces, and what of the configuration
//! and of the kernel it is made from. There are such only under bgpfcd ([`crate::under`]), to
//! which its routes go, and which says what it is to tell others of.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant};

use bgpfc_babel::auth::Ends;
use bgpfc_babel::config::ALL_ROUTERS;
use bgpfc_babel::engine::Random;
use bgpfc_babel::{
    Babel, Config, Event, Found as Way, InterfaceConfig, LinkKind, Output, RouterId, Told,
};
use bgpfc_config::babel::{self as config, BabelInterface, LinkType};
use bgpfc_config::bird::Interface as Pattern;
use bgpfc_control::igp::{self, BabelPath, BabelRoute, Said};
use bgpfc_fib::interfaces::{Interface, Interfaces, Link};
use bgpfc_sys::{LinkUdp, LinkUdpOptions};
use bgpfc_wire::prefix::Prefix;

use crate::daemon::Msg;
use crate::kernel::KernelRoute;
use crate::speaker::{Between, Changed, Drops, Found, Port, Socket, Speaker};

/// The headers of IPv6 and UDP (RFC 8966 §4: "48 octets for UDP over IPv6").
const HEADERS: u16 = 48;
/// What every link takes: "or 512 octets, whichever is larger".
const LEAST: u16 = 512 + HEADERS;
/// Nothing goes farther than its link.
const HOPS: u8 = 1;

impl Socket for LinkUdp {
    fn wait(&self, timeout: Duration) -> std::io::Result<bool> {
        LinkUdp::wait(self, timeout)
    }

    fn receive(&self, buf: &mut [u8]) -> std::io::Result<Option<(Between, Vec<u8>)>> {
        let d = LinkUdp::receive(self, buf)?;
        let between = Between::Udp {
            from: d.from,
            to: d.to,
            // RFC 9616 §3.2: "computed just after the packet is received from the network stack".
            came: Instant::now(),
            ttl: d.ttl,
            is_cut: d.is_cut,
        };
        let packet = buf.get(..d.len).filter(|_| !d.is_cut);
        Ok(packet.map(|octets| (between, octets.to_vec())))
    }
}

/// What a socket was opened with.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Made {
    name: String,
    port: u16,
    class: u8,
    priority: u32,
}

/// A process.
pub(crate) struct Process {
    id: usize,
    pub(crate) config: config::Babel,
    pub(crate) engine: Babel,
    ports: BTreeMap<u32, (Port<LinkUdp>, Made)>,
    /// Our address on each of their interfaces.
    sources: BTreeMap<u32, Ipv6Addr>,
    tx: SyncSender<Msg>,
    drops: Drops,
    /// What there is to say of prefixes, the last word on each.
    news: BTreeMap<Prefix, Option<Way>>,
}

/// Octets of the kernel's own source of randomness (`random(4)`), which are never the same
/// twice (RFC 8967 §7).
fn random() -> Result<Random, String> {
    let fail = |e| format!("no random numbers: {e}");
    let mut source = File::open("/dev/urandom").map_err(fail)?;
    Ok(Box::new(move |octets: &mut [u8]| {
        if let Err(e) = source.read_exact(octets) {
            // It never fails once it is open; if it did, no nonce would be one.
            panic!("no random numbers: {e}");
        }
    }))
}

/// The engine's configuration of `c`, on the router `router`.
fn engine_config(c: &config::Babel, router: RouterId) -> Config {
    Config {
        router,
        ipv4: c.ipv4,
        ipv6: c.ipv6,
        hold: c.hold(),
    }
}

impl Process {
    pub(crate) fn new(
        config: config::Babel,
        router: Ipv4Addr,
        id: usize,
        tx: SyncSender<Msg>,
        now: Instant,
    ) -> Result<Process, String> {
        let mut random = random()?;
        let mut upper = [0; 4];
        if config.random_router_id {
            // Others remember what the one before has told them of, and take nothing older from
            // the same router.
            random(&mut upper);
        }
        let upper = u64::from(u32::from_be_bytes(upper)) << 32;
        let router = RouterId(upper | u64::from(router.to_bits()));
        let mut engine = Babel::new(engine_config(&config, router), now, random);
        engine.set_wall(now, crate::wall());
        Ok(Process {
            id,
            engine,
            config,
            ports: BTreeMap::new(),
            sources: BTreeMap::new(),
            tx,
            drops: Drops::default(),
            news: BTreeMap::new(),
        })
    }

    /// Take a changed configuration. The interfaces are to be looked at after that, with
    /// [`Speaker::apply`].
    ///
    /// NOTE(interop): the router ID stays, as in BIRD, until the protocol starts again.
    pub(crate) fn reconfigure(&mut self, config: config::Babel, now: Instant) {
        self.config = config;
        let router = self.engine.config().router;
        let mut out = Vec::new();
        (self.engine).reconfigure(engine_config(&self.config, router), now, &mut out);
        self.carry_out(out);
    }

    /// What there is to say to bgpfcd.
    pub(crate) fn news(&mut self) -> impl Iterator<Item = Said> + use<'_> {
        let protocol = &self.config.name;
        let news = std::mem::take(&mut self.news).into_iter();
        news.map(|(prefix, found)| {
            let protocol = protocol.clone();
            let path = match found {
                None => {
                    return Said::Route {
                        protocol,
                        prefix,
                        path: None,
                    };
                }
                Some(Way::Unreachable) => BabelPath::Unreachable,
                Some(Way::Route(r)) => BabelPath::Route(BabelRoute {
                    metric: r.metric,
                    router: r.router.0,
                    seqno: r.seqno,
                    from: r.from,
                    gateway: r.next_hop,
                    interface: r.interface,
                }),
            };
            Said::Babel {
                protocol,
                prefix,
                path,
            }
        })
    }

    /// What the file has for the kernel's interface `i`.
    fn said_of(&self, i: &Interface) -> Option<&BabelInterface> {
        // They go by the name alone.
        let addr = Ipv6Addr::UNSPECIFIED.into();
        let is_it = |c: &&BabelInterface| Pattern::is_among(&c.names, &i.name, addr);
        self.config.interfaces.iter().find(is_it)
    }

    /// What the engine is told of the kernel's interface `i`, if it is one of ours and can be
    /// used, and what its socket is to be opened with.
    fn interface_config(&self, i: &Interface) -> Option<(InterfaceConfig, Made)> {
        let c = self.said_of(i)?;
        let v6 = i.addresses.iter().find_map(|(a, _)| match a {
            IpAddr::V6(a) if a.is_unicast_link_local() => Some(*a),
            _ => None,
        });
        // RFC 8966 §4: there is nothing to send from without.
        let source = v6.filter(|_| i.has_groups())?;
        let v4 = i.addresses.iter().find_map(|(a, _)| match a {
            IpAddr::V4(a) => Some(*a),
            IpAddr::V6(_) => None,
        });
        let mtu = u16::try_from(i.mtu).unwrap_or(u16::MAX).max(LEAST);
        // "It MUST NOT send packets larger than the attached interface's MTU".
        let most = c.tx_length.unwrap_or(mtu).min(mtu);
        let config = InterfaceConfig {
            index: i.index,
            name: i.name.clone(),
            source,
            up: !c.check_link || i.link == Link::There,
            kind: match c.kind {
                LinkType::Wired | LinkType::Tunnel => LinkKind::Wired(c.limit),
                LinkType::Wireless => LinkKind::Wireless,
            },
            rxcost: c.rxcost,
            hello: c.hello,
            update: c.update,
            port: c.port,
            next_hop_v4: c.next_hop.ipv4.or(v4),
            next_hop_v6: c.next_hop.ipv6.unwrap_or(source),
            prefer_v6: c.next_hop.prefer_ipv6,
            extended: c.extended,
            most: most.saturating_sub(HEADERS).into(),
            rtt: c.rtt,
            auth: c.auth.clone(),
        };
        let made = Made {
            name: i.name.clone(),
            port: c.port,
            class: c.class,
            priority: c.priority,
        };
        Some((config, made))
    }

    /// Open the socket of an interface, unless there is one; whether there is now, and whether it
    /// is a new one.
    fn open(&mut self, index: u32, made: Made) -> (bool, bool) {
        if (self.ports.get(&index)).is_some_and(|(_, m)| *m == made) {
            return (true, false);
        }
        self.ports.remove(&index);
        let options = LinkUdpOptions {
            interface: (&made.name, index),
            port: made.port,
            v6: true,
            group: Some(ALL_ROUTERS.into()),
            ttl: HOPS,
            tos: made.class,
            priority: made.priority,
        };
        let opened = LinkUdp::open(&options).map_err(|e| e.to_string());
        let to = (self.id, index);
        let started = opened.and_then(|s| Port::start(s, &made.name, to, self.tx.clone()));
        match started {
            Ok(port) => {
                self.ports.insert(index, (port, made));
                (true, true)
            }
            Err(e) => {
                bgpfc_log::error!("cannot speak on an interface", name = made.name, error = e);
                (false, true)
            }
        }
    }

    fn interface(&self, index: u32) -> Option<&InterfaceConfig> {
        let mut all = self.engine.interfaces(Instant::now()).map(|(c, ..)| c);
        all.find(|c| c.index == index)
    }

    /// The name of an interface, for logs and commands.
    pub(crate) fn interface_name(&self, index: u32) -> String {
        let found = self.interface(index);
        found.map_or_else(|| index.to_string(), |c| c.name.clone())
    }

    /// Do what the engine asks. A packet has to go out before its interface does.
    fn carry_out(&mut self, out: Vec<Output>) {
        for o in out {
            match o {
                Output::Send {
                    interface,
                    to,
                    packet,
                } => {
                    let (Some((port, made)), Some(source)) =
                        (self.ports.get(&interface), self.sources.get(&interface))
                    else {
                        continue;
                    };
                    let to = SocketAddr::new(to.into(), made.port);
                    if let Err(e) = port.socket.send((*source).into(), to, &packet) {
                        // An interface that just went, of which the engine is told.
                        bgpfc_log::debug!("cannot send", interface = made.name, to = to, error = e);
                    }
                }
                Output::Route(prefix, found) => drop(self.news.insert(prefix, found)),
                Output::Event(e) => self.log(&e),
            }
        }
    }

    fn log(&mut self, event: &Event) {
        let babel = &self.config.name;
        match event {
            Event::Neighbor {
                interface,
                address,
                up,
            } => {
                let interface = self.interface_name(*interface);
                if *up {
                    bgpfc_log::info!(
                        "babel: neighbor",
                        babel = babel,
                        address = address,
                        interface = interface
                    );
                } else {
                    bgpfc_log::warn!(
                        "babel: neighbor lost",
                        babel = babel,
                        address = address,
                        interface = interface
                    );
                }
            }
            Event::NoKey { interface } => {
                bgpfc_log::warn!(
                    "babel: no password is for this time, and no neighbor takes our packets",
                    babel = babel,
                    interface = self.interface_name(*interface)
                );
            }
            Event::Dropped {
                interface,
                from,
                why,
            } => {
                if let Some(before) = self.drops.note(*interface, from, why) {
                    bgpfc_log::warn!(
                        "babel: packet dropped",
                        babel = babel,
                        interface = self.interface_name(*interface),
                        from = from,
                        why = why,
                        and_before = before
                    );
                }
            }
        }
    }
}

impl Speaker for Process {
    fn id(&self) -> usize {
        self.id
    }

    fn name(&self) -> &str {
        &self.config.name
    }

    fn deadline(&self) -> Option<Instant> {
        self.engine.deadline()
    }

    fn routes_due(&self) -> Option<Instant> {
        None
    }

    fn tick(&mut self, now: Instant, _: &mut Changed) {
        let mut out = Vec::new();
        self.engine.set_wall(now, crate::wall());
        self.engine.tick(now, &mut out);
        self.carry_out(out);
    }

    fn receive(
        &mut self,
        interface: u32,
        between: Between,
        payload: &[u8],
        now: Instant,
        _: &mut Changed,
    ) {
        let Between::Udp {
            from: SocketAddr::V6(from),
            to: Some(IpAddr::V6(to)),
            came,
            ..
        } = between
        else {
            return;
        };
        let Some((_, made)) = self.ports.get(&interface) else {
            return;
        };
        let ends = Ends {
            from: *from.ip(),
            from_port: from.port(),
            to,
            to_port: made.port,
        };
        let mut out = Vec::new();
        (self.engine).receive(interface, ends, payload, (came, now), &mut out);
        self.carry_out(out);
    }

    fn apply(&mut self, all: &Interfaces, now: Instant, _: &mut Changed) {
        let mut out = Vec::new();
        let enabled = all.all.values().filter(|i| i.link != Link::Off);
        let wanted: BTreeMap<u32, (InterfaceConfig, Made)> = enabled
            .filter_map(|i| Some((i.index, self.interface_config(i)?)))
            .collect();
        let up: Vec<u32> = (self.engine.interfaces(now))
            .map(|(c, ..)| c.index)
            .collect();
        for index in up {
            if !wanted.contains_key(&index) {
                self.engine.interface_down(index, now, &mut out);
            }
        }
        self.ports.retain(|index, _| wanted.contains_key(index));
        self.sources.retain(|index, _| wanted.contains_key(index));
        for (index, (config, made)) in wanted {
            let (is_open, is_new) = self.open(index, made);
            if is_new {
                // Another port or name: it begins anew.
                self.engine.interface_down(index, now, &mut out);
            }
            if is_open {
                self.sources.insert(index, config.source);
                self.engine.interface_up(config, now, &mut out);
            }
        }
        self.carry_out(out);
    }

    /// Nothing is taken from the kernel: bgpfcd says what others are told of.
    fn offer(&mut self, _: &[KernelRoute], _: Instant, _: &mut Changed) {}

    /// There is no such thing in Babel.
    fn stub_router(&mut self, _: bool, _: Instant, _: &mut Changed) {}

    fn stop(&mut self, now: Instant, _: &mut Changed) {
        let mut out = Vec::new();
        self.engine.stop(now, &mut out);
        self.carry_out(out);
    }

    /// None that are to be installed here.
    fn route(&self, _: &Prefix) -> Option<Found> {
        None
    }

    fn prefixes(&self) -> Vec<Prefix> {
        self.engine.prefixes().collect()
    }

    fn tell(&mut self, prefix: Prefix, told: Option<igp::Told>, now: Instant, _: &mut Changed) {
        let told = told.map(|t| Told {
            metric: u16::try_from(t.metric).unwrap_or(bgpfc_babel::INFINITY),
            of: t.of.map(|(router, seqno)| (RouterId(router), seqno)),
        });
        self.engine.tell(prefix, told, now);
    }
}
