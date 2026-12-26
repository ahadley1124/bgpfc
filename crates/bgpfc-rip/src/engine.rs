//! The process: interfaces, neighbors and timers. It is given packets, interfaces, routes and
//! the time, and gives back what to send, which routes changed and what to log.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::reader::Reader;

use crate::Kind;
use crate::auth::Refused;
use crate::config::{Config, InterfaceConfig, Talk, is_link_local};
use crate::packet::{self, ENTRY, Header, Malformed};
use crate::send::Session;
use crate::table::{Destination, NEVER, State, Tick};

/// What wakes a timer is gathered for so long.
const GATHER: Tick = 100;
/// The longest from one triggered update to the next.
///
/// NOTE(interop): RFC 2453 §3.10.1 has "a random interval between 1 and 5 seconds"; as with
/// BIRD it is five, or half of the update time.
const TRIGGERED: Tick = 5000;

/// What the process wants done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// Send a packet.
    Send {
        /// Out of this interface.
        interface: u32,
        /// To whom.
        to: SocketAddr,
        /// The octets after the UDP header.
        packet: Vec<u8>,
    },
    /// The route to this prefix may have changed: [`Rip::route`] has it.
    Route(Prefix),
    /// Something to log.
    Event(Event),
}

/// What is worth a line in a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A neighbor was heard for the first time, or is gone.
    Neighbor {
        /// On which interface.
        interface: u32,
        /// Its address.
        address: IpAddr,
        /// It is there.
        is_there: bool,
    },
    /// An interface is used, or no longer.
    Interface {
        /// Which.
        interface: u32,
        /// It is used.
        is_up: bool,
    },
    /// A packet was dropped.
    Dropped {
        /// On which interface.
        interface: u32,
        /// From whom.
        from: IpAddr,
        /// Why.
        why: Drop,
    },
    /// An entry was ignored.
    Ignored {
        /// On which interface.
        interface: u32,
        /// From whom.
        from: IpAddr,
        /// What it was of, if that can be said.
        prefix: Option<Prefix>,
        /// Why.
        why: &'static str,
    },
    /// The time of a password is over (RFC 4822 §5.1).
    Expired {
        /// On which interface.
        interface: u32,
        /// Its number.
        id: u8,
        /// It was the last one, and is used on.
        is_last: bool,
    },
    /// The table has a metric or a tag for a route that there is no room for.
    Unfit {
        /// The route.
        prefix: Prefix,
        /// What it has.
        what: &'static str,
        /// How much.
        value: u32,
    },
}

/// Why a packet was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Drop {
    /// Its sender has no address that it may have.
    Source,
    /// Its sender is not on the link.
    NotNeighbor,
    /// It has come farther than it may.
    Ttl(u8),
    /// It is from another port.
    Port(u16),
    /// It cannot be read.
    Malformed(Malformed),
    /// It has more octets than there was room for.
    Truncated,
    /// It is not authentic.
    Refused(Refused),
    /// Its entries are not whole.
    Length(usize),
    /// One side has a demand circuit and the other does not.
    Demand,
    /// There is no such command.
    Command(u8),
    /// It acknowledges what was not sent, or another one.
    Acknowledgment(u16),
}

impl PartialOrd for Malformed {
    fn partial_cmp(&self, other: &Malformed) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Malformed {
    fn cmp(&self, other: &Malformed) -> std::cmp::Ordering {
        self.to_string().cmp(&other.to_string())
    }
}

impl fmt::Display for Drop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Drop::Source => f.write_str("wrong src address"),
            Drop::NotNeighbor => f.write_str("not from neighbor"),
            Drop::Ttl(n) => write!(f, "wrong TTL ({n})"),
            Drop::Port(n) => write!(f, "wrong src port ({n})"),
            Drop::Malformed(e) => e.fmt(f),
            Drop::Truncated => f.write_str("truncated"),
            Drop::Refused(e) => e.fmt(f),
            Drop::Length(n) => write!(f, "invalid length ({n})"),
            Drop::Demand => f.write_str("demand circuit mode mismatch"),
            Drop::Command(n) => write!(f, "unknown command ({n})"),
            Drop::Acknowledgment(n) => write!(f, "bad acknowledgment ({n})"),
        }
    }
}

/// A packet that came in.
#[derive(Clone, Copy, Debug)]
pub struct Arrived<'a> {
    /// Its sender, with the port.
    pub from: SocketAddr,
    /// Its TTL or hop limit, if that is known.
    pub ttl: Option<u8>,
    /// Whether there was no room for all of it.
    pub is_cut: bool,
    /// The octets after the UDP header.
    pub octets: &'a [u8],
}

/// What the table of this router has for a destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Told {
    /// How far it is.
    pub metric: u32,
    /// Its tag.
    pub tag: u32,
    /// It is what [`Rip::route`] has.
    pub is_ours: bool,
    /// Where it goes: the router, if it is to one, and the interface.
    pub via: Option<(Option<IpAddr>, u32)>,
}

/// An interface.
#[derive(Clone, Debug)]
pub struct Interface {
    /// What is known of it.
    pub config: InterfaceConfig,
    /// When everybody is told everything again; never over a demand circuit.
    pub(crate) regular_at: Tick,
    /// When there may be a triggered update again.
    pub(crate) quiet_until: Tick,
    /// Since when something changed that is to be told.
    pub(crate) wanted: Option<Tick>,
    /// An update that is not sent whole yet, as each packet is to be acknowledged.
    pub(crate) session: Option<Session>,
    /// Whom the last update was for.
    pub(crate) last_to: SocketAddr,
    /// The number of the next update that is to be acknowledged (RFC 2091 §5.1).
    pub(crate) sequence: u16,
    /// Our request was not answered yet, over a demand circuit.
    pub(crate) is_asking: bool,
    /// When what was not acknowledged is sent again.
    pub(crate) again_at: Tick,
    /// The number that packets are signed with; none before the first.
    pub(crate) signed: Option<u32>,
    /// One was sent.
    pub(crate) has_signed: bool,
    /// The last numbers of the neighbors, by key (RFC 4822 §2.2).
    heard: BTreeMap<(IpAddr, u8), u32>,
    /// The seconds since 1970 when the passwords were looked at last.
    pub(crate) seen_wall: u64,
}

/// A router that was heard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Neighbor {
    /// On which interface.
    pub interface: u32,
    /// Its address.
    pub address: IpAddr,
    /// When it said something last.
    pub seen: Instant,
    /// How many of its routes are kept.
    pub routes: u32,
}

/// A process.
#[derive(Debug)]
pub struct Rip {
    pub(crate) config: Config,
    /// When it started, and the seconds since 1970 then.
    started: Instant,
    wall: u64,
    seed: u64,
    pub(crate) table: BTreeMap<Prefix, Destination>,
    pub(crate) interfaces: BTreeMap<u32, Interface>,
    /// By number, in the order in which they were heard.
    pub(crate) neighbors: BTreeMap<u32, Neighbor>,
    numbers: BTreeMap<(u32, IpAddr), u32>,
    next_number: u32,
    /// The destinations whose metric changed, for triggered updates: what no interface waits to
    /// tell of is taken out.
    pub(crate) recent: VecDeque<(Tick, Prefix)>,
    /// When something of the table expires at the earliest.
    pub(crate) sweep_at: Tick,
}

impl Rip {
    /// One that knows nothing yet. `wall` is the time in seconds since 1970, for passwords and the
    /// numbers of signed packets, and `seed` is what the first updates are spread with.
    #[must_use]
    pub fn new(config: Config, now: Instant, wall: u64, seed: u64) -> Rip {
        Rip {
            config,
            started: now,
            wall,
            seed,
            table: BTreeMap::new(),
            interfaces: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            numbers: BTreeMap::new(),
            next_number: 0,
            recent: VecDeque::new(),
            sweep_at: NEVER,
        }
    }

    /// The clock on the wall was set: it is `wall` at `now`.
    pub fn set_wall(&mut self, now: Instant, wall: u64) {
        self.wall = wall.saturating_sub(self.tick_at(now) / 1000);
    }

    /// What it runs with.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Its interfaces, by number.
    pub fn interfaces(&self) -> impl Iterator<Item = &Interface> {
        self.interfaces.values()
    }

    /// The neighbors on `interface`, in the order in which they were heard.
    pub fn neighbors(&self, interface: u32) -> impl Iterator<Item = &Neighbor> {
        self.neighbors
            .values()
            .filter(move |n| n.interface == interface)
    }

    /// How long it is until everybody on `interface` is told everything again; none over a
    /// demand circuit, or while it is not used.
    #[must_use]
    pub fn next_update(&self, interface: u32, now: Instant) -> Duration {
        let at = self.interfaces.get(&interface).map(|i| i.regular_at);
        let at = at.filter(|at| *at != NEVER).unwrap_or(0);
        Duration::from_millis(at.saturating_sub(self.tick_at(now)))
    }

    /// `now` in the table.
    pub(crate) fn tick_at(&self, now: Instant) -> Tick {
        let passed = now.saturating_duration_since(self.started).as_millis();
        Tick::try_from(passed).unwrap_or(NEVER - 1)
    }

    /// The seconds since 1970 at `tick`.
    pub(crate) fn wall_at(&self, tick: Tick) -> u64 {
        self.wall + tick / 1000
    }

    /// A number below `most`, another one each time.
    fn random(&mut self, most: u64) -> u64 {
        // SplitMix64, which is good enough to keep neighbors out of step.
        self.seed = self.seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % most.max(1)
    }

    /// Take another configuration, of the same kind and with the same infinity.
    pub fn reconfigure(&mut self, config: Config, out: &mut Vec<Output>) {
        if config.most_hops != self.config.most_hops {
            let several = self.table.iter().filter(|(_, d)| !d.learned.is_empty());
            out.extend(several.map(|(p, _)| Output::Route(*p)));
        }
        self.config = config;
    }

    /// Use an interface, or go on with what changed about it.
    pub fn interface_up(&mut self, config: InterfaceConfig, now: Instant, out: &mut Vec<Output>) {
        let (index, tick) = (config.index, self.tick_at(now));
        let anew = self.interfaces.get(&index);
        if anew.is_some_and(|i| config.begins_anew(&i.config)) {
            self.interface_down(index, now, out);
        }
        let Some(i) = self.interfaces.get_mut(&index) else {
            let is_up = config.is_up;
            let last_to = config.to;
            let new = Interface {
                config,
                regular_at: NEVER,
                quiet_until: 0,
                wanted: None,
                session: None,
                last_to,
                sequence: 0,
                is_asking: false,
                again_at: NEVER,
                signed: None,
                has_signed: false,
                heard: BTreeMap::new(),
                seen_wall: self.wall_at(self.tick_at(now)),
            };
            self.interfaces.insert(index, new);
            if is_up {
                self.start(index, now, out);
            }
            return;
        };
        if i.config == config {
            return;
        }
        let old = std::mem::replace(&mut i.config, config);
        let (is_up, demand, update) = (
            i.config.is_up,
            i.config.demand,
            millis(i.config.times.update),
        );
        let listens = i.config.talk == Talk::Listens;
        if is_up != old.is_up {
            if is_up {
                self.start(index, now, out);
            } else {
                self.halt(index, &old, now, out);
            }
            return;
        }
        if !is_up {
            return;
        }
        if !demand && i.regular_at > tick + update {
            let at = tick + self.random(update) + GATHER;
            self.regular_from(index, at);
        }
        if demand && listens != (old.talk == Talk::Listens) {
            if listens {
                self.send_flush(index, &old, now, out);
            } else {
                self.send_request(index, now, out);
                self.send_table(index, None, now, out);
            }
        }
    }

    fn regular_from(&mut self, index: u32, at: Tick) {
        if let Some(i) = self.interfaces.get_mut(&index) {
            i.regular_at = at;
        }
    }

    /// The interface can be used from now on.
    fn start(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        let tick = self.tick_at(now);
        let Some(config) = self.interfaces.get(&index).map(|i| &i.config) else {
            return;
        };
        let (demand, update, talk) = (config.demand, millis(config.times.update), config.talk);
        // RFC 2453 §3.8: updates are not to be in step with those of others.
        let at = if demand {
            NEVER
        } else {
            tick + self.random(update) + GATHER
        };
        self.regular_from(index, at);
        out.push(Output::Event(Event::Interface {
            interface: index,
            is_up: true,
        }));
        if talk == Talk::Both {
            // RFC 2453 §3.9.1: "Requests are sent [...] by routers which have just come up".
            self.send_request(index, now, out);
            self.send_table(index, None, now, out);
        }
    }

    /// The interface cannot be used from now on; `old` is what it was used with.
    fn halt(&mut self, index: u32, old: &InterfaceConfig, now: Instant, out: &mut Vec<Output>) {
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        (i.regular_at, i.quiet_until, i.wanted) = (NEVER, 0, None);
        (i.again_at, i.is_asking) = (NEVER, false);
        if i.session.take().is_some_and(|s| s.is_pending()) {
            i.sequence = i.sequence.wrapping_add(1);
        }
        if old.demand && old.talk == Talk::Both {
            self.send_flush(index, old, now, out);
        }
        out.push(Output::Event(Event::Interface {
            interface: index,
            is_up: false,
        }));
        let gone = self.neighbors.iter().filter(|(_, n)| n.interface == index);
        let gone: Vec<u32> = gone.map(|(id, _)| *id).collect();
        for id in gone {
            self.forget(id, now, out);
        }
    }

    /// Do not use an interface any more.
    pub fn interface_down(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        if i.config.is_up {
            let old = i.config.clone();
            self.halt(index, &old, now, out);
        }
        self.interfaces.remove(&index);
    }

    /// Say good-bye to whoever wants to know: the other ends of demand circuits, as others hear
    /// it by our silence.
    pub fn stop(&mut self, now: Instant, out: &mut Vec<Output>) {
        let all: Vec<u32> = self.interfaces.keys().copied().collect();
        for index in all {
            self.interface_down(index, now, out);
        }
    }

    /// The neighbor `address` on `interface` cannot be reached, as somebody else has found out.
    pub fn neighbor_lost(
        &mut self,
        interface: u32,
        address: IpAddr,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        if let Some(id) = self.numbers.get(&(interface, address)).copied() {
            self.forget(id, now, out);
        }
    }

    /// Forget a neighbor. Its routes go with the next look at the table.
    fn forget(&mut self, id: u32, now: Instant, out: &mut Vec<Output>) {
        let Some(n) = self.neighbors.remove(&id) else {
            return;
        };
        self.numbers.remove(&(n.interface, n.address));
        self.due(self.tick_at(now) + GATHER);
        out.push(Output::Event(Event::Neighbor {
            interface: n.interface,
            address: n.address,
            is_there: false,
        }));
    }

    /// Something of the table expires at `at`.
    pub(crate) fn due(&mut self, at: Tick) {
        self.sweep_at = self.sweep_at.min(at);
    }

    /// Take a packet.
    pub fn receive(
        &mut self,
        interface: u32,
        arrived: &Arrived<'_>,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let from = arrived.from.ip();
        let Some(i) = self.interfaces.get(&interface).filter(|i| i.config.is_up) else {
            return;
        };
        // RFC 2453 §3.9.2: "If a router processes its own output as new input, confusion is
        // likely so such datagrams must be ignored."
        if i.config.is_ours(from) {
            return;
        }
        if let Err(why) = self.take(interface, arrived, now, out) {
            out.push(Output::Event(Event::Dropped {
                interface,
                from,
                why,
            }));
        }
    }

    fn take(
        &mut self,
        interface: u32,
        arrived: &Arrived<'_>,
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Result<(), Drop> {
        let from = arrived.from.ip();
        let wall = self.wall_at(self.tick_at(now));
        let Some(i) = self.interfaces.get(&interface) else {
            return Ok(());
        };
        let c = &i.config;
        // RFC 2080 §2.4.2: "the source of the datagram must be a link-local address."
        if self.config.kind == Kind::Ng && !is_link_local(from) {
            return Err(Drop::Source);
        }
        // RFC 2453 §3.9.2: "the source of the datagram must be on a directly-connected network."
        if !c.is_neighbor(from) {
            return Err(Drop::NotNeighbor);
        }
        let is_from_router = arrived.from.port() == c.to.port();
        // RFC 2080 §2.4.2: packets from the port "must be examined to ensure that the hop count
        // is 255", and queries from others need not.
        if let Some(ttl) = arrived.ttl
            && c.checks.ttl
            && is_from_router
            && ttl < 255
        {
            return Err(Drop::Ttl(ttl));
        }
        // RFC 2453 §3.9.2: "The Response must be ignored if it is not from the RIP port"; and
        // §3.9.1 has requests from other ports answered.
        if !is_from_router && arrived.octets.first() != Some(&packet::REQUEST) {
            return Err(Drop::Port(arrived.from.port()));
        }
        if arrived.is_cut {
            return Err(Drop::Truncated);
        }
        let mut r = Reader::new(arrived.octets);
        let header = Header::read(&mut r).map_err(Drop::Malformed)?;
        if c.checks.version && header.version != c.version {
            return Err(Drop::Malformed(Malformed::Version(header.version)));
        }
        let head = header.size();
        let authentic = match self.config.kind {
            Kind::Rip => (c.auth).verify(arrived.octets, head, wall),
            Kind::Ng => Ok(crate::auth::Authentic {
                len: arrived.octets.len(),
                sequence: None,
            }),
        };
        let authentic = authentic.map_err(Drop::Refused)?;
        if let Some((id, number)) = authentic.sequence {
            // RFC 4822 §2.3.2: a number that is not lower, or zero from one that has forgotten
            // everything, which is so if we have nothing from it any more.
            let known = self.numbers.get(&(interface, from));
            let routes = known.and_then(|id| self.neighbors.get(id));
            let has_routes = routes.is_some_and(|n| n.routes > 0);
            let last = i.heard.get(&(from, id)).copied().unwrap_or(0);
            if number < last && (number != 0 || has_routes) {
                return Err(Drop::Refused(Refused::Sequence));
            }
        }
        let head = head + c.auth.head();
        let entries = arrived.octets.get(head..authentic.len).unwrap_or_default();
        if !entries.len().is_multiple_of(ENTRY) {
            return Err(Drop::Length(authentic.len));
        }
        if header.update.is_some() != c.demand {
            return Err(Drop::Demand);
        }
        if let (Some((id, number)), Some(i)) =
            (authentic.sequence, self.interfaces.get_mut(&interface))
        {
            i.heard.insert((from, id), number);
        }
        // One that asks from another port is no router.
        let id = is_from_router.then(|| self.meet(interface, from, now, out));
        self.heed(interface, (header, entries), (id, arrived.from), now, out)
    }

    /// Do what a packet that is as it should be is for.
    fn heed(
        &mut self,
        interface: u32,
        (header, entries): (Header, &[u8]),
        (neighbor, from): (Option<u32>, SocketAddr),
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Result<(), Drop> {
        match (header.command, neighbor) {
            (packet::REQUEST | packet::UPDATE_REQUEST, _) => {
                self.answer(interface, (header, entries), from, now, out);
            }
            (packet::RESPONSE | packet::UPDATE_RESPONSE, Some(id)) => {
                self.learn(interface, (header, entries), id, now, out);
            }
            (packet::UPDATE_ACKNOWLEDGE, _) => {
                let number = header.update.unwrap_or_default().sequence;
                self.acknowledged(interface, number, now, out)?;
            }
            (command, _) => return Err(Drop::Command(command)),
        }
        Ok(())
    }

    /// The number of the neighbor `address`, which was just heard.
    fn meet(
        &mut self,
        interface: u32,
        address: IpAddr,
        now: Instant,
        out: &mut Vec<Output>,
    ) -> u32 {
        let times = self.interfaces.get(&interface).map(|i| i.config.times);
        let timeout = times.map_or(0, |t| millis(t.timeout));
        let at = (interface, address);
        if let Some(id) = self.numbers.get(&at)
            && let Some(n) = self.neighbors.get_mut(id)
        {
            n.seen = now;
            return *id;
        }
        let id = self.next_number;
        self.next_number += 1;
        self.numbers.insert(at, id);
        let new = Neighbor {
            interface,
            address,
            seen: now,
            routes: 0,
        };
        self.neighbors.insert(id, new);
        self.due(self.tick_at(now) + timeout);
        out.push(Output::Event(Event::Neighbor {
            interface,
            address,
            is_there: true,
        }));
        id
    }

    /// What the table of this router has for `prefix`, which others are told of; `None` for
    /// nothing.
    ///
    /// Time: O(log n + i), n the destinations, i the interfaces.
    pub fn tell(
        &mut self,
        prefix: Prefix,
        told: Option<Told>,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let infinity = self.config.infinity;
        // RFC 2080 §2.5.2: "Routes to link-local addresses must never be included".
        if prefix.is_object() || prefix.is_bogus() {
            return;
        }
        let tick = self.tick_at(now);
        let Some(told) = told else {
            let Some(d) = self.table.get_mut(&prefix) else {
                return;
            };
            if d.told.state != State::Valid {
                return;
            }
            let metric = d.told.metric;
            // RFC 2453 §3.8: "The metric for the route is set to 16 (infinity)", and it stays for
            // a while.
            d.told = crate::table::Outgoing {
                state: State::Gone,
                metric: infinity,
                changed: d.told.changed,
                ..Default::default()
            };
            if metric != infinity {
                d.told.changed = tick;
                self.trigger(prefix, tick);
            }
            let at = self.table[&prefix].told.changed + self.garbage();
            self.due(at);
            return;
        };
        let mut unfit = |what, value| {
            out.push(Output::Event(Event::Unfit {
                prefix,
                what,
                value,
            }));
        };
        let mut metric = u8::try_from(told.metric).unwrap_or(u8::MAX);
        if told.metric > infinity.into() {
            unfit("rip_metric", told.metric);
            metric = infinity;
        }
        let tag = u16::try_from(told.tag).unwrap_or_else(|_| {
            unfit("rip_tag", told.tag);
            metric = infinity;
            0
        });
        let d = self.table.entry(prefix).or_default();
        let before = (d.told.state != State::Unsaid).then_some(d.told.metric);
        let interface = told.via.map(|v| v.1);
        d.told = crate::table::Outgoing {
            state: State::Valid,
            metric,
            tag,
            from: interface.filter(|_| told.is_ours),
            interface,
            next_hop: told.via.and_then(|v| v.0).map(Box::new),
            changed: d.told.changed,
        };
        // RFC 2453 §3.10.1: triggered "when a route changes", which its metric says.
        if before != Some(metric) {
            d.told.changed = tick;
            self.trigger(prefix, tick);
        }
    }

    /// The longest garbage-collection time of any interface.
    pub(crate) fn garbage(&self) -> Tick {
        let all = self.interfaces.values();
        let all = all.map(|i| millis(i.config.times.garbage));
        // NOTE(interop): a minute without any, as with BIRD.
        all.max().unwrap_or(0).max(60_000)
    }

    /// The metric of `prefix` has changed: tell everybody soon (RFC 2453 §3.10.1).
    fn trigger(&mut self, prefix: Prefix, tick: Tick) {
        let mut any = false;
        for i in self.interfaces.values_mut() {
            if !i.config.is_up || i.config.talk == Talk::Listens {
                continue;
            }
            any = true;
            i.wanted.get_or_insert(tick);
        }
        if any {
            self.recent.push_back((tick, prefix));
        }
    }

    /// Forget the changes that nobody waits to tell of.
    fn drop_recent(&mut self) {
        let all = self.interfaces.values().filter_map(|i| i.wanted);
        let since = all.min().unwrap_or(NEVER);
        while self.recent.front().is_some_and(|(at, _)| *at < since) {
            self.recent.pop_front();
        }
    }

    /// When [`Rip::tick`] has something to do.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        let all = self.interfaces.values().map(Interface::due);
        let at = all.fold(self.sweep_at, Tick::min);
        (at != NEVER).then(|| self.started + Duration::from_millis(at))
    }

    /// Do what is due.
    pub fn tick(&mut self, now: Instant, out: &mut Vec<Output>) {
        let tick = self.tick_at(now);
        if self.sweep_at <= tick {
            self.sweep(now, out);
        }
        let due = self.interfaces.values().filter(|i| i.due() <= tick);
        let due: Vec<u32> = due.map(|i| i.config.index).collect();
        for index in due {
            self.look_at_passwords(index, tick, out);
            let Some(i) = self.interfaces.get_mut(&index) else {
                continue;
            };
            if i.again_at <= tick {
                i.again_at = NEVER;
                self.send_again(index, now, out);
                continue;
            }
            let period = millis(i.config.times.update);
            if i.regular_at <= tick {
                // The next one is counted from when this was due, whatever this router was busy
                // with (RFC 2453 §3.8).
                i.regular_at += period * (1 + (tick - i.regular_at) / period);
                i.wanted = None;
                self.send_table(index, None, now, out);
            } else if let Some(since) = i.wanted.filter(|_| i.triggered_at() <= tick) {
                i.quiet_until = tick + TRIGGERED.min(period / 2);
                i.wanted = None;
                self.send_table(index, Some(since), now, out);
            }
        }
        self.drop_recent();
    }

    /// Say which passwords have expired since the last time (RFC 4822 §5.1).
    fn look_at_passwords(&mut self, index: u32, tick: Tick, out: &mut Vec<Output>) {
        let wall = self.wall_at(tick);
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        let before = std::mem::replace(&mut i.seen_wall, wall);
        let (crate::Auth::Password(all) | crate::Auth::Digest(all)) = &i.config.auth else {
            return;
        };
        let is_last = !all.iter().any(|s| s.signs.end > wall);
        let over = all
            .iter()
            .filter(|s| (before + 1..=wall).contains(&s.signs.end));
        out.extend(over.map(|s| {
            Output::Event(Event::Expired {
                interface: index,
                id: s.id,
                is_last,
            })
        }));
    }
}

impl Interface {
    /// When what changed is told; never if nothing did.
    fn triggered_at(&self) -> Tick {
        (self.wanted).map_or(NEVER, |since| self.quiet_until.max(since + GATHER))
    }

    /// When something is to be sent.
    fn due(&self) -> Tick {
        if self.config.talk == Talk::Listens || self.session.is_some() {
            return self.again_at;
        }
        let update = self.regular_at.min(self.triggered_at());
        update.min(self.again_at)
    }
}

/// `d` as the table has times.
pub(crate) fn millis(d: Duration) -> Tick {
    Tick::try_from(d.as_millis()).unwrap_or(NEVER / 4)
}
