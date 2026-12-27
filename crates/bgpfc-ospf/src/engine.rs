//! One OSPF process: what comes in, and what is to be done about it.
//!
//! No sockets and no clock: [`Ospf`] is told what arrives and when, and gives back
//! [`Output`]s. The parts of it are in modules of their own: the conversation with
//! a neighbor (`exchange.rs`), flooding (`flood.rs`), what we say ourselves
//! (`origin.rs`), and the routes that follow (`spf.rs`, `table.rs`).
//!
//! Implements: RFC 2328 §8 (the packets), §9.3, §9.5 and §10.5 (interfaces and
//! Hellos), §10.2 and §10.3 (neighbors).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use bgpfc_igp::Schedule;
use bgpfc_wire::prefix::Prefix;

use crate::config::{BACKBONE, Config, External, InterfaceConfig, Kind};
use crate::db::{Db, Seconds};
use crate::flood::MIN_ARRIVAL;
use crate::interface::{Interface, InterfaceState, NOBODY, neighbor_identity};
use crate::lsa::{LsType, LsaKey, MAX_AGE, Scope};
use crate::neighbor::{Grace, Neighbor, State};
use crate::origin::{Basis, Numbers};
use crate::packet::{Body, Frame, Header, Hello, Options, encode};
use crate::spf::Results;
use crate::table::{Path, Table};
use crate::{Version, auth};

/// `AllSPFRouters` and `AllDRouters` (§A.1, RFC 5340 §A.1).
pub const ALL_ROUTERS_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 5);
/// Those that lead a link.
pub const ALL_DESIGNATED_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 6);
/// The same for version 3.
pub const ALL_ROUTERS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 5);
/// And of those that lead a link.
pub const ALL_DESIGNATED_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 6);

/// The least that is made use of in a packet: that of `tx length` in BIRD.
const SHORTEST: u16 = 256;

/// How long a new interface has for its first neighbor before it is told of.
const SETTLE: Duration = Duration::from_millis(200);

/// What the engine wants done, or known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// Send this packet.
    Send {
        /// Out of this interface.
        interface: u32,
        /// To here.
        to: IpAddr,
        /// All of it.
        packet: Vec<u8>,
    },
    /// The route to a prefix is another, or gone.
    Route(Prefix, Option<Path>),
    /// Something that the operator may want to know.
    Event(Event),
}

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A neighbor got further, or fell back.
    Neighbor {
        /// On this interface.
        interface: u32,
        /// Its Router ID.
        router: Ipv4Addr,
        /// Where it was.
        from: State,
        /// Where it is.
        to: State,
        /// What for.
        why: &'static str,
    },
    /// We are something else on a link.
    Interface {
        /// Which.
        interface: u32,
        /// What we are.
        state: InterfaceState,
        /// Who is Designated Router.
        designated: Ipv4Addr,
        /// Who is Backup.
        backup: Ipv4Addr,
    },
    /// A packet was dropped.
    Dropped {
        /// Where it came in.
        interface: u32,
        /// From here.
        from: IpAddr,
        /// Why.
        why: Drop,
    },
    /// A neighbor starts again and asked for our help (RFC 3623 §3.1).
    Helping {
        /// On this interface.
        interface: u32,
        /// Its Router ID.
        router: Ipv4Addr,
        /// For so many seconds.
        period: u32,
    },
    /// It has that no longer (§3.2).
    Helped {
        /// On this interface.
        interface: u32,
        /// Its Router ID.
        router: Ipv4Addr,
        /// What for.
        why: &'static str,
    },
    /// A password is not to sign any more (RFC 2328 §D.3).
    Expired {
        /// That of this interface.
        interface: u32,
        /// With this number.
        id: u16,
        /// Whether it goes on doing so, as there is no other.
        is_last: bool,
    },
    /// The routes were worked out again.
    Computed {
        /// Routers that can be reached.
        routers: usize,
        /// Routes.
        routes: usize,
        /// Routes that changed.
        changed: usize,
    },
}

/// Why a packet was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Drop {
    /// It is no packet of our version, or ends within a field.
    Malformed,
    /// Its checksum is wrong.
    Checksum,
    /// It is not authentic.
    Auth(auth::Refused),
    /// Its number was used before.
    Replayed,
    /// It is of another area.
    Area,
    /// It comes from another network than ours.
    Network,
    /// The neighbor has another Hello interval.
    HelloInterval,
    /// Or another dead interval.
    DeadInterval,
    /// Or another idea of the kind of area.
    AreaKind,
    /// It has no word of address families, and the instance is for one (RFC 5838).
    Family,
    /// It has our Router ID.
    SameRouter,
    /// It is from none of those that are to be on the link.
    Stranger,
    /// The neighbor may be Designated Router and is not to be, or the other way around.
    Eligibility,
    /// The neighbor's packets may be larger than ours.
    Mtu,
}

impl std::fmt::Display for Drop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Drop::Malformed => "malformed",
            Drop::Checksum => "wrong checksum",
            Drop::Auth(why) => return why.fmt(f),
            Drop::Replayed => "old sequence number",
            Drop::Area => "area mismatch",
            Drop::Network => "network mismatch",
            Drop::HelloInterval => "hello interval mismatch",
            Drop::DeadInterval => "dead interval mismatch",
            Drop::AreaKind => "stub or nssa mismatch",
            Drop::Family => "no address families",
            Drop::SameRouter => "our own router id",
            Drop::Stranger => "no neighbor of the configuration",
            Drop::Eligibility => "priority and `eligible` mismatch",
            Drop::Mtu => "mtu larger than ours",
        })
    }
}

/// Which database an LSA is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum At {
    /// That of a link.
    Link(u32),
    /// That of an area.
    Area(Ipv4Addr),
    /// That of the whole.
    As,
}

/// An OSPF process.
#[derive(Debug)]
pub struct Ospf {
    pub(crate) config: Config,
    pub(crate) interfaces: BTreeMap<u32, Interface>,
    pub(crate) areas: BTreeMap<Ipv4Addr, Db>,
    pub(crate) external: Db,
    /// When the clock of the engine was at [`MAX_AGE`].
    epoch: Instant,
    /// Seconds since 1970 then, for the sequence numbers of signed packets.
    wall: u64,
    /// Packets signed since.
    signed: u64,

    /// What we tell of outside.
    pub(crate) externals: BTreeMap<Prefix, External>,
    /// What the LSAs of all of them depend on.
    pub(crate) basis: Basis,
    /// Those of them whose LSAs are to be looked at.
    pub(crate) externals_due: BTreeSet<Prefix>,
    /// Our own LSAs, but for those of `externals`.
    pub(crate) own: BTreeSet<(At, LsaKey)>,
    /// When our own LSAs are to be looked at.
    pub(crate) originate_at: Option<Instant>,
    /// LSAs that wait for every neighbor to know that they are gone.
    pub(crate) leaving: BTreeSet<(At, LsaKey)>,
    /// Those of them that somebody may have learned of just now.
    pub(crate) let_go: BTreeSet<(At, LsaKey)>,
    /// When the ages of the databases are to be looked at.
    pub(crate) sweep_at: Option<Seconds>,
    /// The numbers of our LSAs that version 3 tells apart by a number alone.
    pub(crate) numbers: Numbers,

    /// The not-so-stubby areas whose external routes we tell the rest of the AS of, each with
    /// when that ends, where another is to do it now (RFC 3101 §3.1).
    pub(crate) translators: BTreeMap<Ipv4Addr, Option<Instant>>,

    pub(crate) spf: Schedule,
    pub(crate) results: Results,
    pub(crate) table: Table,
}

impl Ospf {
    /// A process with no interfaces, `wall` being the seconds since 1970 at `now`.
    #[must_use]
    pub fn new(config: Config, now: Instant, wall: u64) -> Ospf {
        let areas = config.areas.keys().map(|a| (*a, Db::default())).collect();
        Ospf {
            config,
            interfaces: BTreeMap::new(),
            areas,
            external: Db::default(),
            epoch: now,
            wall,
            signed: 0,
            externals: BTreeMap::new(),
            basis: Basis::default(),
            externals_due: BTreeSet::new(),
            own: BTreeSet::new(),
            originate_at: None,
            leaving: BTreeSet::new(),
            let_go: BTreeSet::new(),
            sweep_at: None,
            numbers: Numbers::default(),
            translators: BTreeMap::new(),
            spf: Schedule::default(),
            results: Results::default(),
            table: Table::default(),
        }
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The interfaces that are up.
    pub fn interfaces(&self) -> impl Iterator<Item = &Interface> {
        self.interfaces.values()
    }

    /// The routes.
    #[must_use]
    pub fn table(&self) -> &Table {
        &self.table
    }

    /// Every LSA, with the database that it is in and the age that it has.
    pub fn database(
        &self,
        now: Instant,
    ) -> impl Iterator<Item = (At, crate::lsa::LsaHeader, &[u8])> {
        let (version, now) = (self.config.version, self.seconds(now));
        let links = self.interfaces.iter().map(|(i, x)| (At::Link(*i), &x.db));
        let areas = self.areas.iter().map(|(a, db)| (At::Area(*a), db));
        links
            .chain(areas)
            .chain([(At::As, &self.external)])
            .flat_map(|(at, db)| db.0.values().map(move |e| (at, e)))
            .map(move |(at, e)| (at, e.header(version, now), e.lsa.body()))
    }

    /// Seconds since 1970.
    fn wall_at(&self, now: Instant) -> u64 {
        self.wall + now.saturating_duration_since(self.epoch).as_secs()
    }

    /// Say which passwords have expired since the last Hello.
    fn look_at_keys(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        let wall = self.wall_at(now);
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        let before = i.looked_at.replace(wall).unwrap_or(wall);
        let over = i.config.auth.expired(before, wall);
        out.extend(over.map(|(id, is_last)| {
            Output::Event(Event::Expired {
                interface: index,
                id,
                is_last,
            })
        }));
    }

    pub(crate) fn seconds(&self, now: Instant) -> Seconds {
        let since = now.saturating_duration_since(self.epoch).as_secs();
        u32::try_from(since).unwrap_or(u32::MAX / 2) + u32::from(MAX_AGE)
    }

    pub(crate) fn instant(&self, at: Seconds) -> Instant {
        self.epoch + Duration::from_secs(at.saturating_sub(MAX_AGE.into()).into())
    }

    pub(crate) fn db(&self, at: At) -> Option<&Db> {
        match at {
            At::Link(i) => self.interfaces.get(&i).map(|x| &x.db),
            At::Area(a) => self.areas.get(&a),
            At::As => Some(&self.external),
        }
    }

    pub(crate) fn db_mut(&mut self, at: At) -> Option<&mut Db> {
        match at {
            At::Link(i) => self.interfaces.get_mut(&i).map(|x| &mut x.db),
            At::Area(a) => self.areas.get_mut(&a),
            At::As => Some(&mut self.external),
        }
    }

    /// The database of an LSA of `kind` that came in on `interface`. RFC 5340
    /// §4.4.2: one that is unknown and does not ask to be flooded is kept as if of
    /// the link.
    pub(crate) fn place(&self, kind: LsType, interface: &Interface) -> Option<At> {
        let v3 = self.config.version == Version::V3;
        if v3 && !kind.is_known(Version::V3) && !kind.is_flooded_unknown() {
            return Some(At::Link(interface.config.index));
        }
        Some(match kind.scope()? {
            Scope::Link => At::Link(interface.config.index),
            Scope::Area => At::Area(interface.config.area),
            Scope::As => At::As,
        })
    }

    pub(crate) fn takes_externals(&self, area: Ipv4Addr) -> bool {
        (self.config.areas.get(&area)).is_some_and(|a| a.kind.takes_externals())
    }

    fn is_nssa(&self, area: Ipv4Addr) -> bool {
        (self.config.areas.get(&area)).is_some_and(|a| a.kind.is_nssa())
    }

    /// Our options on the links of `area` (§A.2, RFC 5340 §A.2, RFC 5838 §2.4).
    pub(crate) fn options(&self, area: Ipv4Addr) -> Options {
        let own = match self.config.version {
            Version::V2 => Options::default(),
            Version::V3 if self.config.afi == bgpfc_wire::types::Afi::Ipv4 => {
                // RFC 5838 §2.2: "the V6-bit" is for IPv6 unicast alone.
                Options::ROUTER.with(Options::FAMILY)
            }
            Version::V3 => Options::V6.with(Options::ROUTER),
        };
        own.with_if(self.takes_externals(area), Options::EXTERNAL)
            .with_if(self.is_nssa(area), Options::NSSA)
    }

    /// Bring `config.index` up, or change it. `now` is its first Hello.
    pub fn interface_up(&mut self, config: InterfaceConfig, now: Instant, out: &mut Vec<Output>) {
        if !self.config.areas.contains_key(&config.area) {
            return;
        }
        let index = config.index;
        let mut config = config;
        if let (Kind::Virtual { .. }, Some(i)) = (config.kind, self.interfaces.get(&index)) {
            // What we have found out ourselves.
            let own = &i.config;
            (config.has_link, config.cost) = (own.has_link, own.cost);
            (config.source, config.everybody) = (own.source, own.everybody);
        }
        match self.interfaces.get_mut(&index) {
            Some(i) if i.config == config => return,
            Some(i) if i.config.same_session(&config) => {
                i.config = config;
                self.spf.request(now);
            }
            _ => {
                let was = self.interfaces.get(&index);
                let was = was.map(|i| (i.designated, i.backup));
                self.interface_down(index, now, out);
                let mut new = Interface::new(config, now);
                if let Some(was) = was.filter(|_| new.state == InterfaceState::Loopback) {
                    // For whoever asks.
                    (new.designated, new.backup) = was;
                }
                self.interfaces.insert(index, new);
                self.interface_changed(index, out);
                self.say_hello(index, now, out);
                // A neighbor that is there already is adjacent in no time, and what
                // is said now could not be said anew for five seconds (§12.4).
                self.originate_at.get_or_insert(now + SETTLE);
                self.finish(now, out);
                return;
            }
        }
        self.changed(now);
        self.finish(now, out);
    }

    /// The neighbor with `address` on the interface `index` cannot be reached any more, as
    /// something faster than Hellos has found out.
    ///
    /// RFC 5882 §10.1.2: "this should be done by tearing down the corresponding OSPF neighbor".
    pub fn neighbor_lost(
        &mut self,
        index: u32,
        address: IpAddr,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let neighbors = self.interfaces.get(&index).into_iter();
        let mut neighbors = neighbors.flat_map(|i| i.neighbors.values());
        if let Some(router) = neighbors.find(|n| n.address == address).map(|n| n.router) {
            self.set_state(index, router, State::Down, "bfd session down", now, out);
            self.finish(now, out);
        }
    }

    /// `index` is gone, or no longer ours to speak on.
    pub fn interface_down(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        let Some(interface) = self.interfaces.get(&index) else {
            return;
        };
        let routers: Vec<Ipv4Addr> = interface.neighbors.keys().copied().collect();
        for router in routers {
            self.set_state(index, router, State::Down, "interface down", now, out);
        }
        self.interfaces.remove(&index);
        self.own.retain(|(at, _)| *at != At::Link(index));
        self.leaving.retain(|(at, _)| *at != At::Link(index));
        self.changed(now);
        self.spf.request(now);
        self.finish(now, out);
    }

    /// From when on [`Ospf::stop`] is heard by all, if that is later than `now`: until
    /// `MinLSArrival` after they had something from us, others drop what they are told of the
    /// same LSA (§13 step 5 a), and who stops does not say it again.
    ///
    /// Time: O(n), n the LSAs.
    #[must_use]
    pub fn stops_at(&self, now: Instant) -> Option<Instant> {
        let links = self.interfaces.values().map(|i| &i.db);
        let areas = self.areas.values().chain([&self.external]).chain(links);
        let own = (areas.flat_map(|db| &db.0)).filter(|(k, e)| e.told > 0 && self.is_own(**k));
        // One that came in a second is as old as another by the end of the next.
        let last = own.map(|(_, e)| e.arrived).max()?;
        let at = self.instant(last + 1 + MIN_ARRIVAL);
        (at > now).then_some(at)
    }

    /// Tell everybody that we are gone (§14.1): what we said is flushed. Nothing is to be
    /// done with the process afterwards.
    pub fn stop(&mut self, now: Instant, out: &mut Vec<Output>) {
        let databases = [At::As]
            .into_iter()
            .chain(self.areas.keys().map(|a| At::Area(*a)));
        let ours: Vec<(At, LsaKey)> = databases
            .filter_map(|at| Some((at, self.db(at)?)))
            .flat_map(|(at, db)| db.0.keys().map(move |key| (at, *key)))
            .filter(|(_, key)| self.is_own(*key))
            .collect();
        for (at, key) in ours {
            self.expire(at, key, now);
        }
        self.send_flood(now, out);
    }

    /// Take `config` in place of what there was, with the interfaces to be brought
    /// up again if anything that they depend on is another.
    pub fn reconfigure(&mut self, config: Config, now: Instant, out: &mut Vec<Output>) {
        let kinds =
            |c: &Config| -> Vec<_> { c.areas.iter().map(|(a, x)| (*a, x.kind.bits())).collect() };
        let same = Config {
            areas: config.areas.clone(),
            max_paths: config.max_paths,
            stub_router: config.stub_router,
            manner: config.manner,
            merge_externals: config.merge_externals,
            restart: config.restart,
            role: config.role,
            rfc1583: config.rfc1583,
            ..self.config.clone()
        };
        if same != config || kinds(&self.config) != kinds(&config) {
            let up: Vec<u32> = self.interfaces.keys().copied().collect();
            for index in up {
                self.interface_down(index, now, out);
            }
            let externals = std::mem::take(&mut self.externals);
            let (old, spf) = (std::mem::take(&mut self.table), Schedule::default());
            *self = Ospf {
                epoch: self.epoch,
                wall: self.wall,
                signed: self.signed,
                externals_due: externals.keys().copied().collect(),
                externals,
                table: old,
                spf,
                ..Ospf::new(config, now, self.wall)
            };
        } else {
            self.config = config;
            self.externals_due.extend(self.externals.keys());
        }
        self.changed(now);
        self.spf.request(now);
        self.finish(now, out);
    }

    /// Something that our LSAs depend on is another. The routes follow from those.
    pub(crate) fn changed(&mut self, now: Instant) {
        self.originate_at = Some(now);
    }

    pub(crate) fn interface_changed(&self, index: u32, out: &mut Vec<Output>) {
        if let Some(i) = self.interfaces.get(&index) {
            out.push(Output::Event(Event::Interface {
                interface: index,
                state: i.state,
                designated: i.designated,
                backup: i.backup,
            }));
        }
    }

    /// When the routes are worked out again, if something changed that they depend on.
    #[must_use]
    pub fn routes_due(&self) -> Option<Instant> {
        self.originate_at.max(self.spf.at())
    }

    /// When [`Ospf::tick`] has something to do.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        [
            self.originate_at,
            self.spf.at(),
            self.sweep_at.map(|at| self.instant(at)),
            self.translators.values().flatten().min().copied(),
        ]
        .into_iter()
        .chain(self.interfaces.values().map(Interface::deadline))
        .flatten()
        .min()
    }

    /// Do what is due.
    pub fn tick(&mut self, now: Instant, out: &mut Vec<Output>) {
        let up: Vec<u32> = self.interfaces.keys().copied().collect();
        for index in up {
            self.tick_interface(index, now, out);
        }
        if self.sweep_at.is_some_and(|at| at <= self.seconds(now)) {
            self.sweep(now);
        }
        let all = self.translators.len();
        self.translators
            .retain(|_, end| end.is_none_or(|at| at > now));
        if self.translators.len() < all {
            self.spf.request(now);
        }
        self.finish(now, out);
    }

    fn tick_interface(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        let due = |at: Option<Instant>| at.is_some_and(|at| at <= now);
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        let (hello, wait) = (due(i.hello_at), due(i.wait_until));
        let poll = due(i.poll_at);
        let neighbors: Vec<(Ipv4Addr, bool, Option<Grace>)> = (i.neighbors.values())
            .filter(|n| n.deadline() <= now)
            .map(|n| (n.router, n.state > State::Down && n.dead_at <= now, n.grace))
            .collect();
        for (router, is_dead, grace) in neighbors {
            if let Some(grace) = grace.filter(|g| g.until <= now) {
                self.end_help(index, router, grace.why, now, out);
            }
            if is_dead {
                self.set_state(index, router, State::Down, "dead timer expired", now, out);
            } else {
                self.tick_neighbor(index, router, now, out);
            }
        }
        if wait {
            self.elect(index, now, out);
        }
        if hello {
            self.look_at_keys(index, now, out);
            self.say_hello(index, now, out);
        }
        if poll {
            self.poll(index, now, out);
        }
    }

    /// Everything that was put off while the input was dealt with: our own LSAs,
    /// the routes, what is to be flooded, and what is to be acknowledged.
    pub(crate) fn finish(&mut self, now: Instant, out: &mut Vec<Output>) {
        self.go_on_loading(now, out);
        if self.originate_at.is_some_and(|at| at <= now) {
            self.originate(now);
        }
        if self.spf.at().is_some_and(|at| at <= now) {
            self.spf.done();
            self.compute(now, out);
            // What border routers say follows from the routes.
            self.originate(now);
        }
        self.let_go(now);
        self.send_flood(now, out);
        self.send_acks(now, out);
    }

    /// Where the packets for all routers on `interface` go, or for those that lead
    /// it.
    pub(crate) fn group(&self, interface: &Interface, all: bool) -> IpAddr {
        if let Some(everybody) = interface.config.everybody {
            return everybody;
        }
        // §8.1: a link of two has one group.
        let all = all || interface.config.kind.is_of_pairs();
        match (self.config.version, all) {
            (Version::V2, true) => ALL_ROUTERS_V4.into(),
            (Version::V2, false) => ALL_DESIGNATED_V4.into(),
            (Version::V3, true) => ALL_ROUTERS_V6.into(),
            (Version::V3, false) => ALL_DESIGNATED_V6.into(),
        }
    }

    /// Where what is flooded out of `interface` goes, and what is acknowledged there: to a group,
    /// or "as unicasts, to each adjacent neighbor (i.e., those in state Exchange or greater)"
    /// (§8.1, §13.5).
    pub(crate) fn everybody(&self, interface: &Interface) -> Vec<IpAddr> {
        if !interface.config.kind.is_unicast() {
            return vec![self.group(interface, interface.leads())];
        }
        let all = interface.neighbors.values();
        let adjacent = all.filter(|n| n.state >= State::Exchange);
        adjacent.map(|n| n.address).collect()
    }

    /// Octets for the body of a packet on `interface`.
    pub(crate) fn room(&self, interface: &Interface) -> usize {
        let version = self.config.version;
        let ip = if version == Version::V2 { 20 } else { 40 };
        let used = ip + Header::size(version) + interface.config.auth.len(version);
        usize::from(interface.config.longest.max(SHORTEST)).saturating_sub(used)
    }

    /// Send `body` out of `index`.
    pub(crate) fn send(
        &mut self,
        index: u32,
        to: IpAddr,
        body: &Body,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let Some(interface) = self.interfaces.get(&index) else {
            return;
        };
        let version = self.config.version;
        let mut packet = encode(
            Header {
                version,
                kind: body.kind(),
                router: self.config.router,
                area: interface.config.area,
                instance: interface.config.instance,
            },
            body,
        );
        self.signed += 1;
        // Version 2 wants a number that does not go back (§D.3), and version 3 one
        // that no packet had before, over restarts too (RFC 7166 §4.1).
        let wall = self.wall_at(now);
        let sequence = match version {
            Version::V2 => wall,
            Version::V3 => (self.wall << 32) + self.signed,
        };
        let auth = &interface.config.auth;
        let source = interface.config.source;
        auth.sign(version, &mut packet, (source, sequence), wall);
        out.push(Output::Send {
            interface: index,
            to,
            packet,
        });
    }

    /// Send Hellos to whoever gets them now, and again after the interval.
    fn say_hello(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        let version = self.config.version;
        let Some(i) = self
            .interfaces
            .get_mut(&index)
            .filter(|i| i.config.speaks())
        else {
            return;
        };
        i.hello_at = Some(now + Duration::from_secs(i.config.hello.into()));
        let all = if i.config.kind.is_unicast() {
            i.greeted(version, false)
        } else {
            vec![self.group(&self.interfaces[&index], true)]
        };
        for to in all {
            self.greet(index, to, now, out);
        }
    }

    /// Send Hellos to those that nothing is heard of (§9.5.1).
    fn poll(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        let version = self.config.version;
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        i.poll_at = Some(now + Duration::from_secs(i.config.statics.poll.max(1).into()));
        for to in i.greeted(version, true) {
            self.greet(index, to, now, out);
        }
    }

    /// Send a Hello to `to`.
    fn greet(&mut self, index: u32, to: IpAddr, now: Instant, out: &mut Vec<Output>) {
        let version = self.config.version;
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        let c = &i.config;
        let heard = i.neighbors.values().filter(|n| n.state >= State::Init);
        let hello = Hello {
            mask: c.mask,
            interface: index,
            interval: c.hello,
            options: Options::default(),
            priority: c.priority,
            dead: c.dead,
            designated: i.designated,
            backup: i.backup,
            heard: heard.map(|n| n.router).collect(),
        };
        let auth = c.auth.options(version);
        let area = c.area;
        let options = self.options(area).with(auth);
        self.send(
            index,
            to,
            &Body::Hello(Hello { options, ..hello }),
            now,
            out,
        );
    }

    /// A packet came in on `index`, from `from` and for `to`.
    pub fn receive(
        &mut self,
        index: u32,
        (from, to): (IpAddr, IpAddr),
        octets: &[u8],
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        if let Err(why) = self.take(index, (from, to), octets, now, out) {
            out.push(Output::Event(Event::Dropped {
                interface: index,
                from,
                why,
            }));
        }
        self.finish(now, out);
    }

    /// §8.2.
    fn take(
        &mut self,
        index: u32,
        (from, to): (IpAddr, IpAddr),
        octets: &[u8],
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Result<(), Drop> {
        let version = self.config.version;
        let wall = self.wall_at(now);
        let Some(i) = self
            .interfaces
            .get_mut(&index)
            .filter(|i| i.config.speaks())
        else {
            return Ok(());
        };
        let frame = Frame::read(version, octets).map_err(|_| Drop::Malformed)?;
        let header = frame.header;
        // RFC 5340 §4.2.2, RFC 6549 §3: one of another instance is not for us, but over a virtual
        // link, which has its own.
        let (area, instance) = (i.config.area, i.config.instance);
        if header.instance != instance && header.area == area {
            return Ok(());
        }
        if header.router == self.config.router {
            // Our own, heard back, or a router with our number.
            return if from == i.config.source {
                Ok(())
            } else {
                Err(Drop::SameRouter)
            };
        }
        if header.area != i.config.area {
            // §8.2: "the packet has been sent over a virtual link" if it is one of the backbone.
            let its = self.virtual_link(area, header.router, header.instance);
            let its = its.filter(|_| header.area == BACKBONE);
            return match its {
                Some(index) => self.take(index, (from, to), octets, now, out),
                None if header.instance != instance => Ok(()),
                None => Err(Drop::Area),
            };
        }
        // §8.2: "the packet's IP source address is required to be on the same
        // network as the receiving interface", but for a link of two.
        if let (Version::V2, Some(network)) = (version, i.config.network())
            && i.config.kind.has_mask()
            && !network.contains(&Prefix::host(from))
        {
            return Err(Drop::Network);
        }
        let for_leaders = [ALL_DESIGNATED_V4.into(), ALL_DESIGNATED_V6.into()].contains(&to);
        if for_leaders && !i.leads() {
            return Ok(());
        }
        let signed = (i.config.auth.verify(&frame, from, wall)).map_err(Drop::Auth)?;
        if version == Version::V2 && signed.is_none() && !frame.is_intact() {
            return Err(Drop::Checksum);
        }
        // Somebody else with an address of the network speaks for the router already: BIRD does so
        // from every address that it has on a link.
        if i.config.kind == Kind::PointToPoint
            && let Some(network) = i.config.network()
            && let Some(n) = i.neighbors.get(&header.router)
            && n.address != from
            && network.covers(n.address)
            && !network.covers(from)
        {
            return Ok(());
        }
        let kind = usize::from(header.kind.min(5));
        if let (Some(number), Some(n)) = (signed, i.neighbors.get_mut(&header.router)) {
            // §D.4.3 takes the same number again, and RFC 7166 §4.1 does not,
            // counting each kind of packet by itself.
            let (slot, floor) = match version {
                Version::V2 => (0, number),
                Version::V3 => (kind, number.saturating_sub(1)),
            };
            if n.signed[slot].is_some_and(|last| last > floor) {
                return Err(Drop::Replayed);
            }
            n.signed[slot] = Some(number);
        }
        let body = frame.body().map_err(|_| Drop::Malformed)?;
        let router = header.router;
        if let Body::Hello(hello) = body {
            return self.hello(index, (router, from), &hello, now, out);
        }
        // §8.2: other packets are taken from neighbors alone.
        let known = self.interfaces.get(&index);
        let known = known.and_then(|i| i.neighbors.get(&router));
        if known.is_none_or(|n| n.address != from) {
            return Ok(());
        }
        match body {
            Body::Hello(_) => Ok(()),
            Body::Description(d) => self.described(index, router, &d, now, out),
            Body::Request(keys) => {
                self.requested(index, router, &keys, now, out);
                Ok(())
            }
            Body::Update(lsas) => {
                self.updated(index, router, lsas, now, out);
                Ok(())
            }
            Body::Ack(headers) => {
                self.acknowledged(index, router, &headers);
                Ok(())
            }
        }
    }

    /// A Hello came (§10.5).
    fn hello(
        &mut self,
        index: u32,
        (router, from): (Ipv4Addr, IpAddr),
        hello: &Hello,
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Result<(), Drop> {
        let version = self.config.version;
        let us = self.config.router;
        let ours = self.options(self.interfaces[&index].config.area);
        let Some(i) = self.interfaces.get_mut(&index) else {
            return Ok(());
        };
        let c = &i.config;
        // §10.5: "on point-to-point networks and on virtual links, the Network Mask in the received
        // Hello Packet should be ignored".
        if version == Version::V2 && c.kind.has_mask() && hello.mask != c.mask {
            return Err(Drop::Network);
        }
        // Somebody that the operator has not named.
        let statics = &c.statics;
        let named = statics.neighbors.iter().find(|(a, _)| *a == from);
        if c.kind.is_unicast() && statics.strict && named.is_none() {
            return Err(Drop::Stranger);
        }
        // NOTE(interop): as in BIRD the two have to agree on who may lead.
        let is_wrong = |(_, eligible): &(IpAddr, bool)| *eligible != (hello.priority > 0);
        if c.kind == Kind::NonBroadcast && named.is_some_and(is_wrong) {
            return Err(Drop::Eligibility);
        }
        if hello.interval != c.hello {
            return Err(Drop::HelloInterval);
        }
        if hello.dead != c.dead {
            return Err(Drop::DeadInterval);
        }
        // "The setting of the E-bit found in the Hello Packet's Options field must
        // match", and the N-bit (RFC 3101 §2.1).
        let kind = Options::EXTERNAL.with(Options::NSSA).0;
        if hello.options.0 & kind != ours.0 & kind {
            return Err(Drop::AreaKind);
        }
        // RFC 5838 §2.4: "it MUST discard Hello packets having the AF-bit clear",
        // but for the instances of IPv6 unicast.
        if ours.has(Options::FAMILY) && !hello.options.has(Options::FAMILY) {
            return Err(Drop::Family);
        }
        let dead_at = now + Duration::from_secs(c.dead.into());
        let new = !i.neighbors.contains_key(&router);
        // Another address is another router, or the same one started again.
        let moved = i.neighbors.get(&router).is_some_and(|n| n.address != from);
        if moved {
            self.end_help(index, router, "address changed", now, out);
            self.set_state(index, router, State::Down, "address changed", now, out);
        }
        let Some(i) = self.interfaces.get_mut(&index) else {
            return Ok(());
        };
        let n = i
            .neighbors
            .entry(router)
            .or_insert_with(|| Neighbor::new(router, from, now, dead_at));
        let id = neighbor_identity(version, n);
        let was = (n.priority, n.designated == id, n.backup == id, n.interface);
        n.dead_at = dead_at;
        // Those of the exchange have a bit that Hellos do not (RFC 5250 §4.1).
        if n.state <= State::ExStart {
            n.options = hello.options;
        }
        n.priority = hello.priority;
        n.interface = hello.interface;
        n.designated = hello.designated;
        n.backup = hello.backup;
        let is = (n.priority, n.designated == id, n.backup == id, n.interface);
        let before = n.state;
        if before == State::Down {
            self.set_state(index, router, State::Init, "hello received", now, out);
        }
        // §10.5: a neighbor that does not list us has started again, or does not
        // hear us.
        if !hello.heard.contains(&us) {
            if before >= State::TwoWay {
                self.set_state(index, router, State::Init, "1-way received", now, out);
            }
            // It is told at once, as it waits for nothing else.
            let kind = self.interfaces[&index].config.kind;
            if kind.is_unicast() {
                self.answer_hello(index, router, now, out);
            } else if new || moved {
                self.say_hello(index, now, out);
            }
        } else if before <= State::Init {
            self.two_way(index, router, now, out);
        }
        if was.3 != is.3 && before == State::Full {
            self.changed(now);
        }
        let state = self.interfaces.get(&index).map(|i| i.state);
        if state == Some(InterfaceState::Waiting) {
            // §9.2, BackupSeen: there is a Backup, or a Designated Router without.
            let heard = is.2 || is.1 && hello.backup == NOBODY;
            if heard && hello.heard.contains(&us) {
                self.elect(index, now, out);
            }
        } else if (was.0, was.1, was.2) != (is.0, is.1, is.2) && !new {
            // §9.2, NeighborChange.
            self.elect(index, now, out);
        }
        Ok(())
    }

    /// Answer the Hello of a neighbor that has not heard us, where each packet goes to one: if it
    /// may become Designated Router or we may, one of us sends Hellos by itself afterwards
    /// (§9.5.1).
    fn answer_hello(&mut self, index: u32, router: Ipv4Addr, now: Instant, out: &mut Vec<Output>) {
        let n = self.interfaces.get(&index);
        let Some(n) = n.and_then(|i| i.neighbors.get(&router)) else {
            return;
        };
        let to = n.address;
        self.greet(index, to, now, out);
    }

    /// The neighbor hears us too (§10.3, 2-WayReceived).
    pub(crate) fn two_way(
        &mut self,
        index: u32,
        router: Ipv4Addr,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let version = self.config.version;
        self.set_state(index, router, State::TwoWay, "2-way received", now, out);
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        if i.config.kind.has_designated() && i.state != InterfaceState::Waiting {
            self.elect(index, now, out);
        }
        self.look_at_adjacency(index, router, version, now, out);
    }

    /// Choose the Designated Router again (§9.4).
    pub(crate) fn elect(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        let (version, router) = (self.config.version, self.config.router);
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        // RFC 3623 §3: "if X was the Designated Router on network segment S when the helping
        // relationship began, Y maintains X as the Designated Router".
        if !i.config.kind.has_designated() || i.is_helping() || !i.elect(version, router) {
            return;
        }
        let all: Vec<Ipv4Addr> = i.neighbors.keys().copied().collect();
        self.interface_changed(index, out);
        // Step 7: AdjOK? for everybody.
        for neighbor in all {
            self.look_at_adjacency(index, neighbor, version, now, out);
        }
        self.changed(now);
        // Those that were not greeted before may be now.
        if let Some(i) = self.interfaces.get_mut(&index)
            && i.leads()
        {
            i.poll_at = i.poll_at.map(|_| now);
        }
        // Others are told at once, which is what makes a change of hands quick.
        self.say_hello(index, now, out);
    }

    /// Whether to begin or to end an adjacency (§10.3, `AdjOK`?).
    fn look_at_adjacency(
        &mut self,
        index: u32,
        router: Ipv4Addr,
        version: Version,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let Some(i) = self.interfaces.get(&index) else {
            return;
        };
        let Some(n) = i.neighbors.get(&router) else {
            return;
        };
        let wanted = i.state != InterfaceState::Waiting && i.should_be_adjacent(version, n);
        match (n.state, wanted) {
            (State::TwoWay, true) => self.start_exchange(index, router, "adjacency", now, out),
            (state, false) if state >= State::ExStart => {
                self.set_state(index, router, State::TwoWay, "no adjacency", now, out);
            }
            _ => {}
        }
    }

    /// Put a neighbor into `state`, and see to all that follows but for what only
    /// that state does.
    pub(crate) fn set_state(
        &mut self,
        index: u32,
        router: Ipv4Addr,
        state: State,
        why: &'static str,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        let Some(n) = i.neighbors.get_mut(&router) else {
            return;
        };
        let from = n.state;
        if state <= State::ExStart {
            n.forget();
        }
        if from == state {
            return;
        }
        n.state = state;
        n.since = now;
        out.push(Output::Event(Event::Neighbor {
            interface: index,
            router,
            from,
            to: state,
            why,
        }));
        if state == State::Down && n.grace.is_none() {
            i.neighbors.remove(&router);
        }
        // One neighbor less may have been the last to miss them.
        self.let_go.extend(&self.leaving);
        if (from == State::Full) != (state == State::Full) {
            self.changed(now);
            let all = self.interfaces.values().flat_map(|i| i.neighbors.values());
            if state == State::Full && all.filter(|n| n.state == State::Full).count() == 1 {
                // The delays keep routers in step (RFC 8405 §4), and until now there
                // was nobody to be in step with.
                self.spf = Schedule::default();
                self.spf.request(now);
            }
        }
        // §9.2, NeighborChange: one that comes or goes.
        let waits = self.interfaces[&index].state == InterfaceState::Waiting;
        if from >= State::TwoWay && state < State::TwoWay && !waits {
            self.elect(index, now, out);
        }
    }
}
