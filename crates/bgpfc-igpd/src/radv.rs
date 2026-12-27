//! A process that sends router advertisements: its engine, the sockets of its interfaces, and
//! what of the configuration it is made from.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant, SystemTime};

use bgpfc_config::{bird, igp};
use bgpfc_control::igp::Told;
use bgpfc_fib::interfaces::{Interface, Interfaces, Link};
use bgpfc_radv::engine::{Told as Route, is_told};
use bgpfc_radv::{Arrived, Event, InterfaceConfig, Output, Preference, Radv};
use bgpfc_sys::RouterSocket;
use bgpfc_wire::prefix::Prefix;

use crate::daemon::Msg;
use crate::kernel::KernelRoute;
use crate::speaker::{Between, Changed, Found, Port, Socket, Speaker};

impl Socket for RouterSocket {
    fn wait(&self, timeout: Duration) -> std::io::Result<bool> {
        RouterSocket::wait(self, timeout)
    }

    fn receive(&self, buf: &mut [u8]) -> std::io::Result<Option<(Between, Vec<u8>)>> {
        let d = RouterSocket::receive(self, buf)?;
        let between = Between::Udp {
            from: d.from,
            to: d.to,
            came: Instant::now(),
            ttl: d.ttl,
            is_cut: d.is_cut,
        };
        let octets = buf.get(..d.len).unwrap_or_default();
        Ok((!d.is_cut).then(|| (between, octets.to_vec())))
    }
}

/// The socket of an interface.
struct Opened {
    port: Port<RouterSocket>,
    name: String,
    /// What packets are sent from.
    source: Ipv6Addr,
}

/// A process.
pub(crate) struct Process {
    pub(crate) name: String,
    id: usize,
    config: igp::Radv,
    pub(crate) engine: Radv,
    /// When it came, for the interfaces that have said nothing yet.
    pub(crate) started: SystemTime,
    ports: BTreeMap<u32, Opened>,
    tx: SyncSender<Msg>,
    /// What bgpfcd has had it tell of, whether the configuration wants it told or not.
    told: BTreeMap<Prefix, Told>,
}

/// Whether this host forwards IPv6. For what is forwarded the kernel goes by this setting, and
/// not by those of single interfaces.
fn forwards() -> bool {
    let path = "/proc/sys/net/ipv6/conf/all/forwarding";
    std::fs::read_to_string(path).map_or(true, |s| s.trim() != "0")
}

/// `t` as hosts are told of it.
fn route(t: &Told) -> Route {
    Route {
        // `bgpfc_control::igp::Told` has the numbers.
        preference: match t.metric {
            1 => Some(Preference::Medium),
            2 => Some(Preference::High),
            4 => Some(Preference::Low),
            _ => None,
        },
        lifetime: t.type_2.then_some(t.tag),
    }
}

impl Process {
    pub(crate) fn new(config: igp::Radv, id: usize, tx: SyncSender<Msg>) -> Process {
        let since_1970 = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let seed = since_1970.map_or(0, |d| u64::from(d.subsec_nanos()) ^ d.as_secs());
        let seed = seed ^ (u64::from(std::process::id()) << 32) ^ (id as u64);
        Process {
            name: config.name.clone().unwrap_or_default(),
            id,
            engine: Radv::new(config.common.clone(), config.trigger.is_none(), seed),
            config,
            started: SystemTime::now(),
            ports: BTreeMap::new(),
            tx,
            told: BTreeMap::new(),
        }
    }

    /// Whether it can go on with `config`.
    pub(crate) fn is(&self, config: &igp::Radv) -> bool {
        self.config.name == config.name
    }

    /// Take a changed configuration. The interfaces follow with [`Speaker::apply`].
    pub(crate) fn reconfigure(&mut self, config: igp::Radv, now: Instant) {
        let old = std::mem::replace(&mut self.config, config);
        let mut out = Vec::new();
        let new = &self.config;
        let is_active = new.trigger.is_none_or(|t| self.told.contains_key(&t));
        self.engine.set_active(is_active, now, &mut out);
        if (old.trigger, old.propagates) != (new.trigger, new.propagates) {
            self.engine.forget_routes(now);
            let others = self.told.iter().filter(|(p, _)| Some(**p) != new.trigger);
            for (prefix, told) in others.filter(|_| new.propagates) {
                self.engine.tell(*prefix, Some(route(told)), now, &mut out);
            }
        }
        // NOTE(interop): hosts are told whether anything changed or not, as by BIRD.
        self.engine.reconfigure(new.common.clone(), now);
        self.carry_out(out);
    }

    /// What the engine is told of the kernel's interface `i`, if it is one of ours and can be
    /// used.
    fn interface_config(&self, i: &Interface) -> Option<InterfaceConfig> {
        if i.loopback || i.link == Link::Off {
            return None;
        }
        let unknown = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let mut all = self.config.interfaces.iter();
        let c = all.find(|c| bird::Interface::is_among(&c.among, &i.name, unknown))?;
        // RFC 4861 §4.2: "MUST be the link-local address assigned to the interface from which
        // this message is sent."
        let source = i.addresses.iter().find_map(|(a, _)| match a {
            IpAddr::V6(a) if a.is_unicast_link_local() => Some(*a),
            _ => None,
        })?;
        let mut networks: Vec<Prefix> = Vec::new();
        // Hosts are to go on with the addresses that they have in a prefix that ours is deprecated
        // in, for as long as the configuration says.
        let all = i.addresses.iter().chain(&i.deprecated);
        for (a, len) in all.filter(|(a, _)| is_told(*a)) {
            let network = Prefix::new(*a, *len);
            networks.extend(network.filter(|n| !networks.contains(n)));
        }
        Some(InterfaceConfig {
            index: i.index,
            name: i.name.clone(),
            has_carrier: i.link == Link::There,
            source,
            networks,
            settings: c.settings.clone(),
        })
    }

    /// Open the socket of an interface, unless there is one already; whether there is now.
    fn open(&mut self, c: &InterfaceConfig) -> bool {
        if let Some(had) = self.ports.get_mut(&c.index) {
            had.source = c.source;
            return true;
        }
        let started = RouterSocket::open(&c.name, c.index).map_err(|e| e.to_string());
        let to = (self.id, c.index);
        match started.and_then(|s| Port::start(s, &c.name, to, self.tx.clone())) {
            Ok(port) => {
                let (name, source) = (c.name.clone(), c.source);
                let new = Opened { port, name, source };
                self.ports.insert(c.index, new);
                true
            }
            Err(e) => {
                bgpfc_log::error!(
                    "radv: cannot open socket",
                    radv = self.name,
                    interface = c.name,
                    error = e
                );
                false
            }
        }
    }

    /// Do what the engine asks.
    fn carry_out(&self, out: Vec<Output>) {
        for o in out {
            match o {
                Output::Send {
                    interface,
                    to,
                    packet,
                } => {
                    let Some(o) = self.ports.get(&interface) else {
                        continue;
                    };
                    if let Err(e) = o.port.socket.send(o.source, to, &packet) {
                        // The next one says the same again.
                        bgpfc_log::debug!("cannot send", interface = o.name, to = to, error = e);
                    }
                }
                Output::Event(Event::Active(active)) => bgpfc_log::info!(
                    "radv: trigger",
                    radv = self.name,
                    state = if active { "triggered" } else { "suppressed" }
                ),
                Output::Event(Event::Forwards(true)) => {
                    bgpfc_log::info!("radv: this host forwards IPv6", radv = self.name);
                }
                Output::Event(Event::Forwards(false)) => bgpfc_log::warn!(
                    "radv: this host does not forward IPv6, and says to be no default router",
                    radv = self.name
                ),
                Output::Event(Event::Full(interface)) => {
                    let name = self.ports.get(&interface).map_or("?", |o| o.name.as_str());
                    bgpfc_log::warn!(
                        "radv: no room for all options",
                        radv = self.name,
                        interface = name
                    );
                }
                Output::Event(Event::Differs(interface, from, what)) => {
                    let name = self.ports.get(&interface).map_or("?", |o| o.name.as_str());
                    bgpfc_log::warn!(
                        "radv: another router tells hosts something else",
                        radv = self.name,
                        interface = name,
                        router = from,
                        what = what
                    );
                }
                Output::Event(Event::Routes(n)) => bgpfc_log::warn!(
                    "radv: more routes than hosts may take",
                    radv = self.name,
                    routes = n
                ),
            }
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

    fn tick(&mut self, now: Instant, _: &mut Changed) {
        let mut out = Vec::new();
        // The kernel does not say when it changes.
        if self.engine.deadline().is_some_and(|at| at <= now) {
            self.engine.set_forwarding(forwards(), now, &mut out);
        }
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
        if let Between::Udp { from, ttl, .. } = between
            && let IpAddr::V6(from) = from.ip()
        {
            let arrived = Arrived {
                from,
                hop_limit: ttl,
                octets: payload,
            };
            let mut out = Vec::new();
            self.engine.receive(interface, &arrived, now, &mut out);
            self.carry_out(out);
        }
    }

    fn apply(&mut self, all: &Interfaces, now: Instant, _: &mut Changed) {
        let wanted: BTreeMap<u32, InterfaceConfig> = (all.all.values())
            .filter_map(|i| Some((i.index, self.interface_config(i)?)))
            .collect();
        let had: Vec<u32> = self.engine.interfaces().map(|i| i.config.index).collect();
        let mut out = Vec::new();
        for index in had.into_iter().filter(|i| !wanted.contains_key(i)) {
            // One that is off takes no packets.
            let is_there = all.all.get(&index).is_some_and(|i| i.link != Link::Off);
            self.engine.interface_down(index, is_there, now, &mut out);
        }
        // What it says as it goes takes the socket that it has.
        self.carry_out(out);
        self.ports.retain(|index, _| wanted.contains_key(index));
        for config in wanted.into_values() {
            if self.open(&config) {
                self.engine.interface_up(config, now);
            }
        }
    }

    fn offer(&mut self, _: &[KernelRoute], _: Instant, _: &mut Changed) {}

    fn stub_router(&mut self, _: bool, _: Instant, _: &mut Changed) {}

    fn stop(&mut self, now: Instant, _: &mut Changed) {
        let mut out = Vec::new();
        self.engine.stop(now, &mut out);
        self.carry_out(out);
    }

    fn route(&self, _: &Prefix) -> Option<Found> {
        None
    }

    fn prefixes(&self) -> Vec<Prefix> {
        Vec::new()
    }

    /// Whether it is active.
    fn has_neighbors(&self) -> bool {
        self.engine.is_active()
    }

    fn tell(&mut self, prefix: Prefix, told: Option<Told>, now: Instant, _: &mut Changed) {
        let mut out = Vec::new();
        if self.config.trigger == Some(prefix) {
            self.engine.set_active(told.is_some(), now, &mut out);
        } else if self.config.propagates {
            let route = told.as_ref().map(route);
            self.engine.tell(prefix, route, now, &mut out);
        }
        match told {
            Some(told) => drop(self.told.insert(prefix, told)),
            None => drop(self.told.remove(&prefix)),
        }
        self.carry_out(out);
    }
}
