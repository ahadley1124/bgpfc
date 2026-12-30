//! A process: what comes in goes to it, with the time, and it gives back what is to be done.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use bgpfc_wire::prefix::Prefix;

use crate::auth::{Ends, INDEX};
use crate::config::{ALL_ROUTERS, Config, InterfaceConfig};
use crate::neighbor::{Neighbor, NeighborId};
use crate::packet::{INFINITY, RouterId, Tlv, write};
use crate::table::{Entry, Path, Telling};

/// Time in millionths of a second, from an arbitrary beginning (RFC 9616 §3.1).
pub(crate) type Micros = u64;
pub(crate) const NEVER: Micros = Micros::MAX;
/// How often neighbors and routes are looked at for what is too old.
const TICK: Micros = 1_000_000;
/// How soon something that changed is told of at the latest.
const SOON: Micros = 100_000;
/// How long there is nothing more of the kind after that, at the most: the urgent timeout of
/// RFC 8966 §3.1 is this and [`SOON`].
///
/// NOTE(interop): §B recommends 0.2 seconds; these are BIRD's.
pub(crate) const PAUSE: Micros = 1_000_000;

pub(crate) fn micros(d: Duration) -> Micros {
    Micros::try_from(d.as_micros()).unwrap_or(NEVER / 4)
}

/// `d` as packets have it, in hundredths of a second.
pub(crate) fn centis(d: Duration) -> u16 {
    u16::try_from(d.as_millis() / 10).unwrap_or(u16::MAX).max(1)
}

/// Whom a packet is from and for.
pub type Between = Ends;

/// A way to a prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    /// The interface.
    pub interface: u32,
    /// The router on it.
    pub next_hop: IpAddr,
    /// Who told of it.
    pub from: Ipv6Addr,
    /// How far it is.
    pub metric: u16,
    /// Who it is from.
    pub router: RouterId,
    /// Its sequence number.
    pub seqno: u16,
}

/// What there is for a prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// This route.
    Route(Route),
    /// None any more, and packets for it must go nowhere else for a while (RFC 8966 §3.5.4).
    Unreachable,
}

/// What others are to be told of a prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Told {
    /// With which metric.
    pub metric: u16,
    /// The router and sequence number of a route of Babel; `None` for one of our own.
    pub of: Option<(RouterId, u16)>,
}

/// Why a packet, or a part of one, was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drop {
    /// It is not from a link-local address (§4).
    Source,
    /// It is not from the port that it has to be from (§4).
    Port(u16),
    /// It is shorter than it says.
    Short,
    /// A TLV of this type, there in the body, is malformed. The others were taken.
    Tlv(u8, usize),
    /// RFC 8967 §4.3: none of the codes is of one of our keys, or there is none.
    Code,
    /// It has no counter.
    NoCounter,
    /// The counter is not higher than the last.
    Replayed,
}

impl fmt::Display for Drop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Drop::Source => f.write_str("not from a link-local address"),
            Drop::Port(p) => write!(f, "from port {p}"),
            Drop::Short => f.write_str("shorter than it says"),
            Drop::Tlv(kind, at) => write!(f, "malformed TLV of type {kind} at {at}"),
            Drop::Code => f.write_str("no code of one of our keys"),
            Drop::NoCounter => f.write_str("no packet counter"),
            Drop::Replayed => f.write_str("the packet counter is not higher than before"),
        }
    }
}

/// Something worth to be logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// There is a neighbor, or no longer.
    Neighbor {
        /// The interface.
        interface: u32,
        /// Its address.
        address: Ipv6Addr,
        /// Whether there is.
        up: bool,
    },
    /// The time of every key of an interface is over, or none has come: what goes out has no
    /// code, and nobody takes it.
    NoKey {
        /// The interface.
        interface: u32,
    },
    /// A packet or a part of one was not taken.
    Dropped {
        /// The interface.
        interface: u32,
        /// Who sent it.
        from: Ipv6Addr,
        /// Why.
        why: Drop,
    },
}

/// What is to be done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// Send a packet from our address on the interface.
    Send {
        /// The interface.
        interface: u32,
        /// The group or a neighbor.
        to: Ipv6Addr,
        /// The payload of UDP.
        packet: Vec<u8>,
    },
    /// This is what there is for the prefix now.
    Route(Prefix, Option<Found>),
    /// Log this.
    Event(Event),
}

/// An interface.
pub(crate) struct Interface {
    pub(crate) config: InterfaceConfig,
    /// The sequence number of the next Hello.
    pub(crate) hello_seqno: u16,
    pub(crate) next_hello: Micros,
    pub(crate) next_regular: Micros,
    /// No other update than the regular ones before that.
    pub(crate) next_triggered: Micros,
    /// What changed since then is to be told of.
    pub(crate) wanted: Option<Micros>,
    /// When there is something to do.
    pub(crate) wake: Micros,
    /// What goes to all on the link.
    pub(crate) queue: VecDeque<Tlv>,
    /// RFC 8967 §3.1: our index and the next counter.
    pub(crate) index: [u8; INDEX],
    pub(crate) counter: u32,
    /// There was no key for the last packet, which nobody takes then.
    pub(crate) is_mute: bool,
}

/// A source of random octets.
pub type Random = Box<dyn FnMut(&mut [u8]) + Send>;

/// A process.
pub struct Babel {
    pub(crate) config: Config,
    /// When the clock began.
    epoch: Instant,
    /// The time then, in seconds since 1970, for the times of keys.
    wall: u64,
    pub(crate) now: Micros,
    /// When the packet at hand came.
    pub(crate) came: Micros,
    /// Our sequence number (§3.2.2), and whether it is to go up.
    pub(crate) seqno: u16,
    pub(crate) is_newer_wanted: bool,
    pub(crate) interfaces: Vec<Interface>,
    pub(crate) neighbors: BTreeMap<NeighborId, Neighbor>,
    next_neighbor: u32,
    pub(crate) entries: BTreeMap<Prefix, Entry>,
    /// When some entry is to be looked at, and when that was done last.
    check_at: Micros,
    checked: Micros,
    random: Random,
    /// What goes to one neighbor alone.
    pub(crate) unicast: Vec<(u32, Ipv6Addr, Tlv)>,
    pub(crate) out: Vec<Output>,
}

impl fmt::Debug for Babel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Babel")
            .field("config", &self.config)
            .field("neighbors", &self.neighbors)
            .field("entries", &self.entries)
            .finish_non_exhaustive()
    }
}

impl Babel {
    /// One without interfaces. `random` is to be good enough for secrets: indices and nonces are
    /// never to be the same twice (RFC 8967 §7).
    #[must_use]
    pub fn new(config: Config, now: Instant, random: Random) -> Babel {
        Babel {
            config,
            epoch: now,
            wall: 0,
            now: 0,
            came: 0,
            seqno: 1,
            is_newer_wanted: false,
            interfaces: Vec::new(),
            neighbors: BTreeMap::new(),
            next_neighbor: 0,
            entries: BTreeMap::new(),
            check_at: NEVER,
            checked: 0,
            random,
            unicast: Vec::new(),
            out: Vec::new(),
        }
    }

    /// What it runs with.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// What the clock said at `at`.
    pub(crate) fn since(&self, at: Instant) -> Micros {
        micros(at.saturating_duration_since(self.epoch))
    }

    pub(crate) fn enter(&mut self, now: Instant) {
        self.now = self.since(now).max(self.now);
    }

    /// Put what is to be sent into packets, and hand everything out.
    pub(crate) fn leave(&mut self, out: &mut Vec<Output>) {
        let mut unicast = std::mem::take(&mut self.unicast).into_iter().peekable();
        while let Some((interface, to, tlv)) = unicast.next() {
            let mut tlvs = VecDeque::from([tlv]);
            let same = |(i, t, _): &(u32, Ipv6Addr, Tlv)| (*i, *t) == (interface, to);
            while let Some((_, _, tlv)) = unicast.next_if(same) {
                tlvs.push_back(tlv);
            }
            self.send(interface, to, tlvs);
        }
        for i in 0..self.interfaces.len() {
            let queue = std::mem::take(&mut self.interfaces[i].queue);
            self.send(self.interfaces[i].config.index, ALL_ROUTERS, queue);
        }
        out.append(&mut self.out);
    }

    /// The clock on the wall says `wall`, in seconds since 1970, at `now`: what keys with times
    /// go by.
    pub fn set_wall(&mut self, now: Instant, wall: u64) {
        let since = now.saturating_duration_since(self.epoch).as_secs();
        self.wall = wall.saturating_sub(since);
    }

    /// The time that keys go by.
    pub(crate) fn wall(&self) -> u64 {
        self.wall + self.now / 1_000_000
    }

    fn send(&mut self, interface: u32, to: Ipv6Addr, mut tlvs: VecDeque<Tlv>) {
        let wall = self.wall();
        let is_it = |i: &&mut Interface| i.config.index == interface;
        let Some(i) = self.interfaces.iter_mut().find(is_it) else {
            return;
        };
        let c = &i.config;
        // RFC 8967 §4.2: "the TLV aggregation logic MUST take into account the overhead".
        let overhead = c.auth.as_ref().map_or(0, crate::auth::Auth::overhead);
        let most = c.most.saturating_sub(overhead).max(LEAST);
        // RFC 9616 §3.1: "modulo 2^32".
        while let Some(mut packet) = write(&mut tlvs, most, c.source, stamp(self.now)) {
            if let Some(auth) = &c.auth {
                let ends = Ends {
                    from: c.source,
                    from_port: c.port,
                    to,
                    to_port: c.port,
                };
                let is_signed = auth.sign(&mut packet, (i.counter, &i.index), &ends, wall);
                if !is_signed && !i.is_mute {
                    self.out.push(Output::Event(Event::NoKey { interface }));
                }
                i.is_mute = !is_signed;
                i.counter = i.counter.wrapping_add(1);
                if i.counter == 0 {
                    // §4.2: "if the PC overflows, a fresh index MUST be generated".
                    (self.random)(&mut i.index);
                    i.counter = 1;
                }
            }
            self.out.push(Output::Send {
                interface,
                to,
                packet,
            });
        }
    }

    pub(crate) fn random<const N: usize>(&mut self) -> [u8; N] {
        let mut octets = [0; N];
        (self.random)(&mut octets);
        octets
    }

    /// Some time within `d` from now.
    fn some_time(&mut self, d: Duration) -> Micros {
        let n = u64::from_be_bytes(self.random());
        self.now + n % micros(d).max(1)
    }

    /// Take a changed configuration. The interfaces are given again with
    /// [`Babel::interface_up`]. Whether the routes of a family are still wanted is for who asks
    /// for them.
    pub fn reconfigure(&mut self, config: Config, now: Instant, out: &mut Vec<Output>) {
        self.enter(now);
        self.config = config;
        self.trigger();
        self.check_at = 0;
        self.leave(out);
    }

    /// Speak on an interface, or go on with what changed of it. Another address, port or number
    /// begins anew.
    pub fn interface_up(&mut self, config: InterfaceConfig, now: Instant, out: &mut Vec<Output>) {
        self.enter(now);
        let at = self.position(config.index);
        if let Some(at) = at {
            let old = &self.interfaces[at].config;
            if *old == config {
                return;
            }
            if (old.port, old.source) == (config.port, config.source) {
                self.change(at, config);
                return self.leave(out);
            }
            self.remove(at);
        }
        let index = self.random();
        let is_up = config.up;
        self.interfaces.push(Interface {
            config: InterfaceConfig {
                up: false,
                ..config
            },
            hello_seqno: 1,
            next_hello: NEVER,
            next_regular: NEVER,
            next_triggered: 0,
            wanted: None,
            wake: NEVER,
            queue: VecDeque::new(),
            index,
            counter: 1,
            is_mute: false,
        });
        if is_up {
            self.start(self.interfaces.len() - 1);
        }
        self.leave(out);
    }

    fn change(&mut self, at: usize, config: InterfaceConfig) {
        let fresh = self.random();
        let (hello, update) = (self.some_time(config.hello), self.some_time(config.update));
        let now = self.now;
        let i = &mut self.interfaces[at];
        let (was, up) = (i.config.up, config.up);
        if i.config.auth.is_none() && config.auth.is_some() {
            (i.index, i.counter) = (fresh, 1);
        }
        i.config = InterfaceConfig { up: was, ..config };
        if i.next_hello > now + micros(i.config.hello) {
            i.next_hello = hello;
        }
        if i.next_regular > now + micros(i.config.update) {
            i.next_regular = update;
        }
        match (was, up) {
            (false, true) => self.start(at),
            (true, false) => self.halt(at),
            (true, true) => i.wake = i.wake.min(now + SOON),
            (false, false) => {}
        }
    }

    /// There is a link on it now.
    fn start(&mut self, at: usize) {
        let c = &self.interfaces[at].config;
        let (hello, update) = (c.hello, c.update);
        let (next_hello, next_regular) = (self.some_time(hello), self.some_time(update));
        let now = self.now;
        let i = &mut self.interfaces[at];
        i.config.up = true;
        (i.next_hello, i.next_regular) = (next_hello, next_regular);
        i.next_triggered = now + PAUSE.min(micros(update) / 2);
        i.wanted = None;
        i.wake = now + SOON;
        self.say_hello(at, None);
        // Whoever knew us before forgets it, and tells us what it has.
        let news = [self.retraction(at, None), Tlv::RouteRequest(None)];
        self.interfaces[at].queue.extend(news);
        self.tell_all(at, 0);
    }

    /// There is none any longer. What is known of the neighbors stays for a while, but for their
    /// routes.
    fn halt(&mut self, at: usize) {
        let i = &mut self.interfaces[at];
        (i.config.up, i.wake) = (false, NEVER);
        i.queue.clear();
        let index = i.config.index;
        let its = self.neighbors.iter().filter(|(_, n)| n.interface == index);
        let its = its.map(|(id, _)| *id).collect();
        self.retract_all(&its);
    }

    /// Speak on an interface no longer.
    pub fn interface_down(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        self.enter(now);
        if let Some(at) = self.position(index) {
            self.remove(at);
        }
        self.leave(out);
    }

    fn remove(&mut self, at: usize) {
        let index = self.interfaces[at].config.index;
        let its = self.neighbors.iter().filter(|(_, n)| n.interface == index);
        let its = its.map(|(id, _)| *id).collect();
        self.forget(&its);
        self.interfaces.remove(at);
    }

    pub(crate) fn position(&self, index: u32) -> Option<usize> {
        self.interfaces.iter().position(|i| i.config.index == index)
    }

    /// The neighbor at `address` on an interface.
    pub(crate) fn find(&self, interface: u32, address: Ipv6Addr) -> Option<NeighborId> {
        let is_it = |n: &Neighbor| (n.interface, n.address) == (interface, address);
        let mut found = self.neighbors.iter().filter(|(_, n)| is_it(n));
        found.next().map(|(id, _)| *id)
    }

    /// The same, or a new one.
    pub(crate) fn meet(&mut self, interface: u32, address: Ipv6Addr) -> NeighborId {
        if let Some(id) = self.find(interface, address) {
            return id;
        }
        let id = NeighborId(self.next_neighbor);
        self.next_neighbor += 1;
        let new = Neighbor::new(interface, address, self.now);
        self.neighbors.insert(id, new);
        self.out.push(Output::Event(Event::Neighbor {
            interface,
            address,
            up: true,
        }));
        id
    }

    /// These neighbors are gone, and with them what they told of.
    ///
    /// Time: O(n), n the routes, however many neighbors.
    fn forget(&mut self, gone: &BTreeSet<NeighborId>) {
        if gone.is_empty() {
            return;
        }
        self.retract_all(gone);
        for e in self.entries.values_mut() {
            e.paths.retain(|p| !gone.contains(&p.neighbor));
        }
        self.check_at = 0;
        for n in gone
            .iter()
            .filter_map(|id| self.neighbors.remove(id))
            .collect::<Vec<_>>()
        {
            self.out.push(Output::Event(Event::Neighbor {
                interface: n.interface,
                address: n.address,
                up: false,
            }));
        }
    }

    /// The prefixes that a neighbor has told of.
    ///
    /// Time: O(n), n all of them.
    fn told_by(&self, id: NeighborId) -> Vec<Prefix> {
        let its = self.entries.iter().filter(|(_, e)| e.path(id).is_some());
        its.map(|(prefix, _)| *prefix).collect()
    }

    /// None of the routes of these neighbors can be used. All are marked before others are
    /// looked for, so that none of them takes the place of another.
    ///
    /// Time: O(n), n the routes, however many neighbors.
    pub(crate) fn retract_all(&mut self, of: &BTreeSet<NeighborId>) {
        let mut changed = Vec::new();
        for (prefix, e) in &mut self.entries {
            let its = e.paths.iter_mut().filter(|p| of.contains(&p.neighbor));
            let mut last = None;
            for path in its {
                (path.metric, path.advertised) = (INFINITY, INFINITY);
                last = Some(path.neighbor);
            }
            changed.extend(last.map(|id| (*prefix, id)));
        }
        for (prefix, id) in changed {
            self.select(&prefix, Some(id));
        }
    }

    /// Nor this one of them.
    pub(crate) fn retract(&mut self, prefix: &Prefix, id: NeighborId) {
        let entry = self.entries.get_mut(prefix);
        let Some(path) = entry.and_then(|e| e.path_mut(id)) else {
            return;
        };
        (path.metric, path.advertised) = (INFINITY, INFINITY);
        self.select(prefix, Some(id));
    }

    /// Work out what a neighbor costs, and use what is nearest then.
    ///
    /// Time: O(1), and O(n) if it costs something else, n the prefixes.
    pub(crate) fn price(&mut self, id: NeighborId) {
        let Some(n) = self.neighbors.get_mut(&id) else {
            return;
        };
        let link = (self.interfaces.iter()).find(|i| i.config.index == n.interface);
        if !link.is_some_and(|i| n.price(&i.config)) {
            return;
        }
        let cost = n.cost;
        for prefix in self.told_by(id) {
            let entry = self.entries.get_mut(&prefix);
            if let Some(path) = entry.and_then(|e| e.path_mut(id)) {
                path.metric = path.advertised.saturating_add(cost);
            }
            self.select(&prefix, Some(id));
        }
    }

    /// Use the nearest route to `prefix`, after that of the neighbor `changed` has if one has
    /// (§3.6).
    ///
    /// Time: O(k), k the routes to it.
    pub(crate) fn select(&mut self, prefix: &Prefix, changed: Option<NeighborId>) {
        let Some(e) = self.entries.get_mut(prefix) else {
            return;
        };
        let best = e.best();
        if best == e.selected && (best.is_none() || best != changed) {
            return;
        }
        let lost = e.selected().filter(|_| best.is_none());
        let lost = lost.map(|p| (p.router, p.seqno));
        e.selected = best;
        if let Some((router, seqno)) = lost {
            // §3.8.2.1: "A node that has lost all feasible routes to a given destination but
            // still has unexpired unfeasible routes to that destination MUST send a seqno
            // request; if it doesn't have any such routes, it MAY".
            // NOTE(interop): BIRD does if it was telling others of that route.
            let has_others = e.paths.iter().any(|p| p.metric < INFINITY);
            if has_others || e.telling == Telling::Route && e.router == router {
                // "the requested seqno is the value contained in the source table plus 1".
                let known = e.source(router).map(|s| s.seqno);
                let newest = known.filter(|k| crate::table::is_after(*k, seqno));
                let seqno = newest.unwrap_or(seqno).wrapping_add(1);
                self.request(prefix, (router, seqno), None);
            }
        }
        self.announce(prefix);
    }

    /// Say what there is for `prefix`.
    pub(crate) fn announce(&mut self, prefix: &Prefix) {
        let us = self.config.router;
        let Some(e) = self.entries.get_mut(prefix) else {
            return;
        };
        let route = |p: &Path| {
            let n = self.neighbors.get(&p.neighbor)?;
            Some(Found::Route(Route {
                interface: n.interface,
                next_hop: p.next_hop,
                from: n.address,
                metric: p.metric,
                router: p.router,
                seqno: p.seqno,
            }))
        };
        let found = match e.selected() {
            Some(p) => route(p),
            None => e.is_held(us).then_some(Found::Unreachable),
        };
        e.is_unreachable = found == Some(Found::Unreachable);
        if found.is_some() || e.is_known {
            e.is_known = found.is_some();
            self.out.push(Output::Route(*prefix, found));
        }
        self.touch(prefix);
    }

    /// Look at `prefix` when it is due.
    pub(crate) fn touch(&mut self, prefix: &Prefix) {
        let hold = micros(self.config.hold);
        if let Some(e) = self.entries.get(prefix) {
            self.check_at = self.check_at.min(e.due(hold, self.config.router));
        }
    }

    /// Tell others of `prefix`, or no longer: of the route that who asks has for it, whether it
    /// is of ours or not. What [`Output::Route`] gives is told of only when it comes back.
    ///
    /// Time: O(log n), n the prefixes.
    pub fn tell(&mut self, prefix: Prefix, told: Option<Told>, now: Instant) {
        self.enter(now);
        let now = self.now;
        if let Some(t) = told {
            let (router, seqno) = t.of.unwrap_or((self.config.router, self.seqno));
            let e = self
                .entries
                .entry(prefix)
                .or_insert_with(|| Entry::new(now));
            // §3.7.2: "whenever it changes the selected router-id for a given destination, a
            // node MUST send an update as an urgent TLV".
            let is_other = e.telling != Telling::Route || e.router != router;
            if is_other {
                e.updated = now;
            }
            e.telling = Telling::Route;
            (e.router, e.seqno, e.metric) = (router, seqno, t.metric);
            if is_other {
                self.trigger();
            }
        } else {
            let entry = self.entries.get_mut(&prefix);
            let Some(e) = entry.filter(|e| e.telling == Telling::Route) else {
                return;
            };
            (e.telling, e.metric, e.updated) = (Telling::Gone, INFINITY, now);
            self.trigger();
        }
        self.touch(&prefix);
    }

    /// Tell of what changed soon, on every interface (§3.7.2).
    pub(crate) fn trigger(&mut self) {
        for at in 0..self.interfaces.len() {
            self.trigger_on(at);
        }
    }

    pub(crate) fn trigger_on(&mut self, at: usize) {
        let now = self.now;
        let i = &mut self.interfaces[at];
        if i.config.up && i.wanted.is_none() {
            i.wanted = Some(now);
            i.wake = i.wake.min(now + SOON);
        }
    }

    /// When [`Babel::tick`] has something to do.
    ///
    /// Time: O(n), n the neighbors.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        let interfaces = self.interfaces.iter().map(|i| i.wake);
        let next = interfaces.fold(self.check(), Micros::min);
        (next < NEVER).then(|| self.epoch + Duration::from_micros(next))
    }

    /// When something is to be looked at for its age.
    fn check(&self) -> Micros {
        let neighbors = self.neighbors.values().map(Neighbor::due);
        let next = neighbors.fold(self.check_at, Micros::min);
        if next == NEVER {
            return next;
        }
        next.max(self.checked + TICK)
    }

    /// Do what is due.
    pub fn tick(&mut self, now: Instant, out: &mut Vec<Output>) {
        self.enter(now);
        if self.check() <= self.now {
            self.checked = self.now;
            if self.check_at <= self.now {
                self.expire();
            }
            self.expire_neighbors();
        }
        for at in 0..self.interfaces.len() {
            if self.interfaces[at].wake <= self.now {
                self.wake(at);
            }
        }
        self.leave(out);
    }

    /// Look at what of the entries is too old.
    ///
    /// Time: O(n), n the prefixes, once a second at the most and only if there is any.
    fn expire(&mut self) {
        let (hold, us, now) = (micros(self.config.hold), self.config.router, self.now);
        let due = self.entries.iter().filter(|(_, e)| e.due(hold, us) <= now);
        for prefix in due.map(|(p, _)| *p).collect::<Vec<_>>() {
            self.expire_entry(&prefix, hold);
        }
        let next = self.entries.values().map(|e| e.due(hold, us));
        self.check_at = next.fold(NEVER, Micros::min);
    }

    fn expire_entry(&mut self, prefix: &Prefix, hold: Micros) {
        let now = self.now;
        let Some(e) = self.entries.get_mut(prefix) else {
            return;
        };
        let (mut ask, mut lost) = (None, None);
        for p in &mut e.paths {
            if p.refresh <= now {
                p.refresh = NEVER;
                // §3.8.2.3: "shortly before a selected route expires".
                ask = ask.or(Some(p.neighbor).filter(|n| e.selected == Some(*n)));
            }
            // §3.5.3: "If the metric is finite, it is set to infinity and the expiry timer is
            // reset."
            if p.expires <= now && p.metric < INFINITY {
                (p.metric, p.advertised, p.expires) = (INFINITY, INFINITY, now + hold);
                lost = lost.or(Some(p.neighbor).filter(|n| e.selected == Some(*n)));
            }
        }
        // "If the metric is already infinite, the route is flushed".
        e.paths.retain(|p| p.expires > now);
        e.sources.retain(|s| s.expires > now);
        if e.telling == Telling::Gone && e.updated + hold <= now {
            e.telling = Telling::Nothing;
        }
        let is_free = e.is_unreachable && !e.is_held(self.config.router);
        if let Some(n) = ask.and_then(|id| self.neighbors.get(&id)) {
            let ask = (n.interface, n.address, Tlv::RouteRequest(Some(*prefix)));
            self.unicast.push(ask);
        }
        match lost {
            Some(id) => self.select(prefix, Some(id)),
            None if is_free => self.announce(prefix),
            None => {}
        }
        self.repeat_requests(prefix);
        if self.entries.get(prefix).is_some_and(Entry::is_empty) {
            self.entries.remove(prefix);
        }
    }

    fn expire_neighbors(&mut self) {
        let mut gone = BTreeSet::new();
        let due = self.neighbors.iter().filter(|(_, n)| n.due() <= self.now);
        for id in due.map(|(id, _)| *id).collect::<Vec<_>>() {
            // invariant: nothing but its own turn takes one away.
            let Some(n) = self.neighbors.get_mut(&id) else {
                continue;
            };
            if n.ihu_expiry <= self.now {
                // §3.4.2: "the neighbour's txcost is set to infinity".
                (n.txcost, n.ihu_expiry) = (INFINITY, NEVER);
            }
            if n.first_expiry <= self.now || n.hello_expiry <= self.now && !n.miss(self.now) {
                gone.insert(id);
            } else {
                self.price(id);
            }
        }
        self.forget(&gone);
    }

    /// Tell the neighbors that we go. Nothing is sent after that.
    pub fn stop(&mut self, now: Instant, out: &mut Vec<Output>) {
        self.enter(now);
        for at in 0..self.interfaces.len() {
            if self.interfaces[at].config.up {
                // The next Hello is late at once.
                self.say_hello(at, Some(1));
                let gone = self.retraction(at, None);
                self.interfaces[at].queue.push_back(gone);
            }
        }
        self.leave(out);
        self.interfaces.clear();
    }

    /// The interfaces, each with how many neighbors it has and how long it is until the next
    /// regular packet.
    pub fn interfaces(
        &self,
        now: Instant,
    ) -> impl Iterator<Item = (&InterfaceConfig, usize, Duration)> {
        self.interfaces.iter().map(move |i| {
            let index = i.config.index;
            let its = self.neighbors.values().filter(|n| n.interface == index);
            let next = i.next_hello.min(i.next_regular);
            (&i.config, its.count(), self.left(next, now))
        })
    }

    /// The neighbors, in the order in which they came.
    pub fn neighbors(&self) -> impl Iterator<Item = &Neighbor> {
        self.neighbors.values()
    }

    /// Every prefix that there is a route to, or none any more.
    pub fn prefixes(&self) -> impl Iterator<Item = Prefix> {
        self.entries
            .iter()
            .filter(|(_, e)| e.is_known)
            .map(|(p, _)| *p)
    }

    /// How long it is from `now` until `at`.
    fn left(&self, at: Micros, now: Instant) -> Duration {
        if at == NEVER {
            return Duration::ZERO;
        }
        Duration::from_micros(at.saturating_sub(self.since(now)))
    }

    /// How long it is from `now` until the neighbor `n` is late with its Hello.
    #[must_use]
    pub fn hello_left(&self, n: &Neighbor, now: Instant) -> Duration {
        self.left(n.hello_expiry.min(n.first_expiry), now)
    }

    /// How many routes a neighbor has told of.
    ///
    /// Time: O(n), n the prefixes.
    #[must_use]
    pub fn routes_of(&self, n: &Neighbor) -> usize {
        self.find(n.interface, n.address)
            .map_or(0, |id| self.told_by(id).len())
    }

    /// The prefixes that anything is known of, as commands show them.
    pub fn known(&self) -> impl Iterator<Item = Known> {
        self.entries.iter().map(|(prefix, e)| {
            let told = (e.telling != Telling::Nothing).then_some((e.router, e.metric, e.seqno));
            let used = || e.selected().map(|p| (p.router, p.metric, p.seqno));
            Known {
                prefix: *prefix,
                route: told.or_else(used),
                routes: e.paths.len(),
                sources: e.sources.len(),
            }
        })
    }

    /// Every route of every neighbor, at `now`.
    pub fn routes(&self, now: Instant) -> impl Iterator<Item = Heard> {
        let one = move |prefix: &Prefix, e: &Entry, p: &Path| Heard {
            prefix: *prefix,
            next_hop: p.next_hop,
            interface: self.neighbors.get(&p.neighbor).map_or(0, |n| n.interface),
            metric: p.metric,
            seqno: p.seqno,
            is_selected: e.selected == Some(p.neighbor),
            is_feasible: e.may_use(p),
            left: self.left(p.expires, now),
        };
        (self.entries.iter())
            .flat_map(move |(prefix, e)| e.paths.iter().map(move |p| one(prefix, e, p)))
    }
}

/// What is known of a prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Known {
    /// The prefix.
    pub prefix: Prefix,
    /// The router, the metric and the sequence number with which others are told of it, or of
    /// the route that is used if they are not.
    pub route: Option<(RouterId, u16, u16)>,
    /// How many neighbors have a route.
    pub routes: usize,
    /// How many routers there are whose routes we have told of.
    pub sources: usize,
}

/// A route of a neighbor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heard {
    /// To where.
    pub prefix: Prefix,
    /// The next hop.
    pub next_hop: IpAddr,
    /// The interface to it.
    pub interface: u32,
    /// The metric, with what the neighbor costs.
    pub metric: u16,
    /// The sequence number.
    pub seqno: u16,
    /// It is used.
    pub is_selected: bool,
    /// It may be used.
    pub is_feasible: bool,
    /// How long it is good for without another word.
    pub left: Duration,
}

/// The least room for TLVs in a packet: for one update with all that may go before it, or an
/// answer to a challenge.
const LEAST: usize = 200;

/// The time `now` as packets have it.
pub(crate) fn stamp(now: Micros) -> u32 {
    let [.., a, b, c, d] = now.to_be_bytes();
    u32::from_be_bytes([a, b, c, d])
}
