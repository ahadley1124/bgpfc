//! The IS-IS process: its engine, the sockets of its interfaces, and what of the
//! configuration and of the kernel it is made from.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant, SystemTime};

use bgpfc_config::igp::{self, LinkKind};
use bgpfc_fib::interfaces::{Interface, Interfaces};
use bgpfc_isis::auth::Auth;
use bgpfc_isis::{
    ALL_LEVEL_1, ALL_LEVEL_2, ALL_ROUTERS, CircuitConfig, Config, Event, External, Isis, Kind,
    Leak, Mac, Output, State, SystemId,
};
use bgpfc_policy::PrefixList;
use bgpfc_sys::LinkSocket;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

use crate::daemon::Msg;
use crate::kernel::{KernelRoute, RTPROT_ISIS};
use crate::secrets;
use crate::speaker::{
    self, Between, Changed, Drops, Found, Installed, Port, Socket, Speaker, Taken,
};

/// Octets of the header of LLC, which the MTU of a link has to hold too.
const LLC: u16 = 3;
/// The largest speed-made cost: more is for no link (RFC 5305 §3).
const MAX_COST: u32 = 0xff_fffe;

impl Socket for LinkSocket {
    fn wait(&self, timeout: Duration) -> std::io::Result<bool> {
        LinkSocket::wait(self, timeout)
    }

    fn receive(&self, buf: &mut [u8]) -> std::io::Result<Option<(Between, Vec<u8>)>> {
        let frame = LinkSocket::receive(self, buf)?;
        Ok(frame.map(|(from, pdu)| (Between::Mac(from), pdu.to_vec())))
    }
}

/// The secrets of LSPs, and those of every interface by its name in the configuration.
pub(crate) type Auths = (Auth, BTreeMap<String, Auth>);

/// The secrets that `i` names.
///
/// # Errors
/// Why one cannot be read.
pub(crate) fn auths(i: &igp::Isis) -> Result<Auths, String> {
    let interfaces = i.interfaces.iter();
    let interfaces = interfaces.map(|x| Ok((x.name.clone(), secrets::load_isis(&x.auth)?)));
    Ok((
        secrets::load_isis(&i.auth)?,
        interfaces.collect::<Result<_, String>>()?,
    ))
}

/// A process.
pub(crate) struct Process {
    id: usize,
    pub(crate) config: igp::Isis,
    pub(crate) engine: Isis,
    pub(crate) auths: Auths,
    ports: BTreeMap<u32, (Port<LinkSocket>, String)>,
    tx: SyncSender<Msg>,
    taken: Taken,
    drops: Drops,
    /// Interfaces that were said to have no Ethernet.
    strange: BTreeSet<u32>,
}

/// The system ID that is made of a router ID: its digits, as many do by hand, so that
/// `192.0.2.1` is `1920.0000.2001`.
fn system_of(router: Ipv4Addr) -> SystemId {
    // Twelve digits, two to an octet.
    let digits = router.octets().map(|o| [o / 100, o / 10 % 10, o % 10]);
    let digits = digits.as_flattened().as_chunks::<2>().0.iter();
    let mut id = [0; 6];
    for (octet, [high, low]) in id.iter_mut().zip(digits) {
        *octet = high << 4 | low;
    }
    SystemId(id)
}

/// The name of this host, up to its first dot.
fn hostname() -> String {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let name = name.trim().split('.').next().unwrap_or_default();
    name.to_owned()
}

/// The engine's configuration of `i`.
fn engine_config(i: &igp::Isis, router: Ipv4Addr, auth: &Auth, taken: &Taken) -> Config {
    let within = |list: &PrefixList| Leak::Only(list.ranges().collect());
    Config {
        system: i.system.unwrap_or_else(|| system_of(router)),
        areas: i.areas.clone(),
        levels: i.levels,
        families: i.families,
        multi_topology: i.multi_topology,
        hostname: i.hostname.clone().unwrap_or_else(hostname),
        router_id: Some(router),
        auth: [auth.clone(), auth.clone()],
        leak: match &i.leak {
            None => Leak::None,
            Some(None) => Leak::All,
            Some(Some(name)) => taken.list(name).map_or(Leak::None, within),
        },
        max_paths: i.max_paths.into(),
        overload: i.stub_router,
    }
}

const FAMILIES: [Afi; 2] = [Afi::Ipv4, Afi::Ipv6];

impl Process {
    pub(crate) fn new(
        config: igp::Isis,
        (router, lists): (Ipv4Addr, Vec<(String, PrefixList)>),
        auths: Auths,
        (id, tx): (usize, SyncSender<Msg>),
        now: Instant,
    ) -> Process {
        let since_1970 = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        // Not the same as that of another router that starts at the same time.
        let seed = since_1970.map_or(0, |d| d.as_secs() ^ u64::from(d.subsec_nanos()))
            ^ u64::from(router.to_bits());
        let taken = Taken::new(&config.redistribute, lists);
        Process {
            id,
            engine: Isis::new(engine_config(&config, router, &auths.0, &taken), now, seed),
            auths,
            taken,
            config,
            ports: BTreeMap::new(),
            tx,
            drops: Drops::default(),
            strange: BTreeSet::new(),
        }
    }

    /// Take a changed configuration. The routes that are told of have to be offered
    /// again, with [`Speaker::offer`].
    pub(crate) fn reconfigure(
        &mut self,
        config: igp::Isis,
        (router, lists): (Ipv4Addr, Vec<(String, PrefixList)>),
        auths: Auths,
        now: Instant,
        changed: &mut Changed,
    ) {
        for prefix in std::mem::take(&mut self.taken).prefixes() {
            self.engine.set_external(prefix, None, now);
        }
        for default in FAMILIES.into_iter().filter_map(Prefix::default_route) {
            self.engine.set_external(default, None, now);
        }
        self.taken = Taken::new(&config.redistribute, lists);
        let new = engine_config(&config, router, &auths.0, &self.taken);
        (self.auths, self.config) = (auths, config);
        let mut out = Vec::new();
        self.engine.reconfigure(new, now, &mut out);
        self.carry_out(out, changed);
    }

    /// What the engine is told of the kernel's interface `i`, if it is one of ours.
    fn circuit(&mut self, i: &Interface) -> Option<CircuitConfig> {
        let all = self.config.interfaces.iter();
        let c = speaker::matching(all, |x| &x.name, &i.name)?;
        let kind = match (c.kind, i.mac) {
            _ if i.loopback => Kind::Passive,
            (Some(LinkKind::Passive), _) => Kind::Passive,
            (_, None) => {
                if self.strange.insert(i.index) {
                    bgpfc_log::warn!(
                        "isis: only an ethernet can have neighbors, this is passive",
                        interface = i.name
                    );
                }
                Kind::Passive
            }
            (Some(LinkKind::PointToPoint), _) => Kind::PointToPoint,
            // The others are of BIRD's language, which has no IS-IS.
            _ => Kind::Broadcast,
        };
        let (mut v4, mut v6, mut link_local) = (Vec::new(), Vec::new(), None);
        for (address, len) in i.addresses.iter().filter(|(a, _)| !a.is_loopback()) {
            match address {
                IpAddr::V4(a) => v4.push((*a, *len)),
                IpAddr::V6(a) if a.is_unicast_link_local() => {
                    link_local.get_or_insert(*a);
                }
                IpAddr::V6(a) => v6.push((*a, *len)),
            }
        }
        let made = || {
            if i.loopback {
                return 0;
            }
            speaker::cost(&i.name, self.config.reference_bandwidth).min(MAX_COST)
        };
        Some(CircuitConfig {
            index: i.index,
            name: i.name.clone(),
            kind,
            levels: c.levels,
            metric: c.cost.unwrap_or_else(made),
            hello: c.hello,
            multiplier: c.multiplier,
            priority: c.priority,
            auth: self.auths.1.get(&c.name).cloned().unwrap_or_default(),
            mtu: u16::try_from(i.mtu).unwrap_or(u16::MAX) - LLC,
            mac: Mac(i.mac.unwrap_or_default()),
            v4,
            v6,
            link_local,
        })
    }

    /// Open the socket of an interface, unless there is one; whether there is now.
    fn open(&mut self, c: &CircuitConfig) -> bool {
        if (self.ports.get(&c.index)).is_some_and(|(_, name)| *name == c.name) {
            return true;
        }
        self.ports.remove(&c.index);
        let groups = [ALL_ROUTERS.0, ALL_LEVEL_1.0, ALL_LEVEL_2.0];
        let started = LinkSocket::open(c.index, &groups).map_err(|e| e.to_string());
        let to = (self.id, c.index);
        let started = started.and_then(|s| Port::start(s, &c.name, to, self.tx.clone()));
        match started {
            Ok(port) => drop(self.ports.insert(c.index, (port, c.name.clone()))),
            Err(e) => {
                bgpfc_log::error!("cannot speak on an interface", name = c.name, error = e);
                return false;
            }
        }
        true
    }

    /// Do what the engine asks.
    fn carry_out(&mut self, out: Vec<Output>, changed: &mut Changed) {
        for o in out {
            match o {
                Output::Send {
                    interface,
                    to,
                    packet,
                } => {
                    let Some((port, name)) = self.ports.get(&interface) else {
                        continue;
                    };
                    if let Err(e) = port.socket.send(to.0, &packet) {
                        // An interface that just went; the engine is told of it, and sends
                        // again what was not acknowledged.
                        bgpfc_log::debug!("cannot send", interface = name, error = e);
                    }
                }
                Output::Route(prefix, _) => drop(changed.insert(prefix)),
                Output::Event(Event::Dropped {
                    interface,
                    from,
                    why,
                }) => {
                    if let Some(before) = self.drops.note(interface, &from, &why) {
                        bgpfc_log::warn!(
                            "isis: packet dropped",
                            interface = self.interface_name(interface),
                            from = from,
                            why = why,
                            and_before = before
                        );
                    }
                }
                Output::Event(e) => self.log(&e),
            }
        }
    }

    pub(crate) fn interface_name(&self, index: u32) -> String {
        let found = self.engine.circuits().find(|c| c.config.index == index);
        found.map_or_else(|| index.to_string(), |c| c.config.name.clone())
    }

    /// `system`, and what it calls itself.
    pub(crate) fn system(&self, system: SystemId) -> String {
        match self.engine.hostname(system).filter(|n| !n.is_empty()) {
            Some(name) => format!("{system}({name})"),
            None => system.to_string(),
        }
    }

    fn log(&self, event: &Event) {
        match event {
            Event::Neighbor {
                interface,
                levels,
                system,
                state,
                why,
            } => {
                let (interface, neighbor) = (self.interface_name(*interface), self.system(*system));
                if *state == Some(State::Up) {
                    bgpfc_log::info!(
                        "isis: adjacent",
                        neighbor = neighbor,
                        level = levels,
                        interface = interface
                    );
                } else {
                    bgpfc_log::warn!(
                        "isis: adjacency lost",
                        neighbor = neighbor,
                        level = levels,
                        interface = interface,
                        why = why
                    );
                }
            }
            Event::Designated {
                interface,
                level,
                lan,
            } => bgpfc_log::info!(
                "isis: lan",
                interface = self.interface_name(*interface),
                level = level,
                designated = lan.map_or_else(|| "none".to_owned(), |l| l.to_string())
            ),
            // `Drops` has them.
            Event::Dropped { .. } => {}
            Event::Purged { level, id, by } => bgpfc_log::info!(
                "isis: lsp purged",
                level = level,
                lsp = id,
                by = by.map_or_else(|| "unknown".to_owned(), |s| self.system(s))
            ),
            Event::Full { level, left_out } => bgpfc_log::error!(
                "isis: more to tell than our lsps hold",
                level = level,
                left_out = left_out
            ),
            Event::Computed {
                routers,
                routes,
                changed,
            } => bgpfc_log::debug!(
                "isis: routes computed",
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

    fn name(&self) -> &'static str {
        "isis"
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
        let Between::Mac(from) = between else {
            return;
        };
        let mut out = Vec::new();
        self.engine
            .receive(interface, Mac(from), payload, now, &mut out);
        self.carry_out(out, changed);
    }

    fn apply(&mut self, all: &Interfaces, now: Instant, changed: &mut Changed) {
        let mut out = Vec::new();
        let up = all.all.values().filter(|i| i.up);
        let wanted: BTreeMap<u32, CircuitConfig> = up
            .filter_map(|i| Some((i.index, self.circuit(i)?)))
            .collect();
        let known: Vec<u32> = self.engine.circuits().map(|c| c.config.index).collect();
        for index in known {
            if !wanted.contains_key(&index) || all.lost.contains(&index) {
                self.engine.circuit_down(index, now, &mut out);
            }
        }
        self.ports.retain(|index, _| wanted.contains_key(index));
        for (index, config) in wanted {
            if config.speaks() && !self.open(&config) {
                self.engine.circuit_down(index, now, &mut out);
                continue;
            }
            self.engine.circuit_up(config, now, &mut out);
        }
        self.carry_out(out, changed);
    }

    fn offer(&mut self, routes: &[KernelRoute], now: Instant, _changed: &mut Changed) {
        let circuits = self.engine.circuits().map(|c| &c.config);
        let mine: Vec<Prefix> = circuits
            .flat_map(|c| {
                let v4 = c.v4.iter().map(|(a, len)| (IpAddr::V4(*a), *len));
                v4.chain(c.v6.iter().map(|(a, len)| (IpAddr::V6(*a), *len)))
            })
            .filter_map(|(a, len)| Prefix::new(a, len))
            .collect();
        // The networks of our own interfaces are told of already, and better.
        let wanted = |p: &Prefix| self.config.families.has(p.afi()) && !mine.contains(p);
        let rules = &self.config.redistribute;
        let mut news = self.taken.offer("isis", rules, routes, wanted);
        let families = FAMILIES
            .into_iter()
            .filter(|f| self.config.families.has(*f));
        let defaults: Vec<Prefix> = families.filter_map(Prefix::default_route).collect();
        if self.config.default_route.is_some() {
            news.extend(&defaults);
        }
        for prefix in news {
            let rule = self.taken.best(prefix).map(|n| rules[n].metric);
            let own = self.config.default_route;
            let own = own.filter(|_| defaults.contains(&prefix));
            let external = rule.or(own).map(|m| External {
                metric: m.metric,
                tag: m.tag,
            });
            self.engine.set_external(prefix, external, now);
        }
    }

    fn has_room(&self) -> bool {
        self.taken.has_room(&self.config.redistribute)
    }

    fn offer_again(&mut self, all: &[KernelRoute], now: Instant, changed: &mut Changed) {
        self.offer(all, now, changed);
        self.taken.offered_again(&self.config.redistribute);
    }

    fn stub_router(&mut self, yes: bool, now: Instant, changed: &mut Changed) {
        let mut config = self.engine.config().clone();
        config.overload = yes;
        let mut out = Vec::new();
        self.engine.reconfigure(config, now, &mut out);
        self.carry_out(out, changed);
    }

    fn stop(&mut self, now: Instant, changed: &mut Changed) {
        let mut out = Vec::new();
        self.engine.stop(now, &mut out);
        self.carry_out(out, changed);
    }

    fn route(&self, prefix: &Prefix) -> Option<Found> {
        let path = self.engine.table().get(prefix)?;
        let networks = |interface: u32| {
            let mut all = self.engine.circuits();
            let c = all.find(|c| c.config.index == interface);
            let v4 = c.into_iter().flat_map(|c| &c.config.v4);
            v4.map(|(a, len)| (IpAddr::V4(*a), *len))
        };
        // One without hops is to a network of ours.
        let Some(hops) = speaker::hops(&path.hops, networks) else {
            return Some(Found::Ours);
        };
        Some(Found::Install(Installed {
            hops,
            cost: path.cost,
            protocol: RTPROT_ISIS,
        }))
    }

    fn prefixes(&self) -> Vec<Prefix> {
        self.engine.table().iter().map(|(p, _)| p).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_router_id_makes_a_system_id() {
        let id = |a: [u8; 4]| system_of(a.into()).to_string();
        assert_eq!(id([192, 0, 2, 1]), "1920.0000.2001");
        assert_eq!(id([255, 255, 255, 255]), "2552.5525.5255");
        assert_eq!(id([10, 1, 2, 3]), "0100.0100.2003");
    }
}
