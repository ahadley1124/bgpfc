//! One IS-IS process: what comes in, and what is to be done about it.
//!
//! No sockets and no clock: [`Isis`] is told what arrives and when, and gives back
//! [`Output`]s. The parts of it are in modules of their own: who is there (`hello.rs`),
//! flooding (`flood.rs`), what we say ourselves (`origin.rs`), and the routes that follow
//! (`spf.rs`, `table.rs`).
//!
//! Implements: RFC 1142 §7.3.15.1 (which PDUs are taken), §10.1 (jitter).

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use bgpfc_igp::Schedule;
use bgpfc_wire::prefix::Prefix;

use crate::auth::Refused;
use crate::circuit::{Circuit, Side, State};
use crate::config::{CircuitConfig, Config, External, Kind};
use crate::db::{Db, Seconds};
use crate::fragment::Fragments;
use crate::id::{Level, Levels, LspId, Mac, NodeId, SystemId};
use crate::pdu::{self, Frame, Malformed};
use crate::spf::Results;
use crate::table::{Path, Table};
use crate::tlv;

/// `AllISs`, where the PDUs of a link of two go (RFC 5309 §4.1).
pub const ALL_ROUTERS: Mac = Mac([0x09, 0x00, 0x2b, 0x00, 0x00, 0x05]);
/// `AllL1ISs` (RFC 1142 §7.5.1, table 2).
pub const ALL_LEVEL_1: Mac = Mac([0x01, 0x80, 0xc2, 0x00, 0x00, 0x14]);
/// `AllL2ISs`.
pub const ALL_LEVEL_2: Mac = Mac([0x01, 0x80, 0xc2, 0x00, 0x00, 0x15]);

/// How long a new circuit has for its first neighbor before it is told of.
const SETTLE: Duration = Duration::from_millis(200);

/// How long after a change our LSPs follow, for more of it to come, and how long after the
/// last time they do. "`minimumLSPGenerationInterval`" (RFC 1142 §7.3.21) is 30 s at first
/// for one LSP, which was for the processors of its time.
const ORIGINATE_AFTER: Duration = Duration::from_millis(20);
const ORIGINATE_GAP: Duration = Duration::from_secs(1);

/// What the engine wants done, or known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// Send this PDU.
    Send {
        /// Out of this interface.
        interface: u32,
        /// To here.
        to: Mac,
        /// All of it, which goes after the header of LLC.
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
    /// A neighbor became adjacent, or is no longer.
    Neighbor {
        /// On this interface.
        interface: u32,
        /// At these levels.
        levels: Levels,
        /// Who.
        system: SystemId,
        /// How far it is now, or that it is gone.
        state: Option<State>,
        /// What for.
        why: &'static str,
    },
    /// Somebody else speaks for a LAN, or nobody.
    Designated {
        /// Which.
        interface: u32,
        /// At this level.
        level: Level,
        /// The LAN, by the name that that one gave it.
        lan: Option<NodeId>,
    },
    /// A PDU was dropped.
    Dropped {
        /// Where it came in.
        interface: u32,
        /// From here.
        from: Mac,
        /// Why.
        why: Drop,
    },
    /// Somebody purged an LSP that the router that it is of still said.
    Purged {
        /// At this level.
        level: Level,
        /// Which.
        id: LspId,
        /// Who, if the purge says so (RFC 6232).
        by: Option<SystemId>,
    },
    /// We have more to say than an LSP of each number has room for.
    Full {
        /// At this level.
        level: Level,
        /// So many neighbors and prefixes are left out.
        left_out: usize,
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

/// Why a PDU was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Drop {
    /// It ends within a field.
    Malformed,
    /// It has system IDs of another length than six octets.
    IdLength,
    /// It allows for another number of areas than three.
    Areas,
    /// Its checksum is wrong.
    Checksum,
    /// It is not authentic.
    Auth(Refused),
    /// It is for a link of another kind.
    Kind,
    /// It is of no area of ours, and of level 1.
    Area,
    /// It is of no level of ours.
    Level,
    /// It has our system ID.
    SameSystem,
    /// It comes from another system than the neighbor on a link of two.
    OtherSystem,
    /// It says that the neighbor hears another router, or that it is in no state.
    ThreeWay,
    /// It is a purge that says more than a purge may, or the other way round.
    Purge,
    /// There is no room for more LSPs.
    Full,
}

impl std::fmt::Display for Drop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Drop::Malformed => "malformed",
            Drop::IdLength => "system id length mismatch",
            Drop::Areas => "maximum area addresses mismatch",
            Drop::Checksum => "wrong checksum",
            Drop::Auth(why) => return why.fmt(f),
            Drop::Kind => "hello for another type of link",
            Drop::Area => "area mismatch",
            Drop::Level => "level mismatch",
            Drop::SameSystem => "our own system id",
            Drop::OtherSystem => "another system than the neighbor",
            Drop::ThreeWay => "neighbor hears another system",
            Drop::Purge => "purge with a body",
            Drop::Full => "too many lsps",
        })
    }
}

/// What there is at one level.
#[derive(Debug, Default)]
pub(crate) struct Domain {
    pub(crate) db: Db,
    /// When each of its LSPs is to be renewed, purged or forgotten ([`Isis::sweep`]).
    pub(crate) due: BTreeSet<(Seconds, LspId)>,
    /// Our LSPs, those of LANs that we speak for among them.
    pub(crate) own: BTreeSet<LspId>,
    /// Where in them everything is, by the number of the LAN.
    pub(crate) fragments: BTreeMap<u8, Fragments>,
    /// The highest number that anybody had for one of ours, after which the next goes.
    pub(crate) floor: BTreeMap<LspId, u32>,
    /// How often we went past one of ours that is not authentic.
    pub(crate) outbid: u16,
    /// Those of ours whose numbers are used up, until all have forgotten them.
    pub(crate) mute: BTreeMap<LspId, Seconds>,
    /// Whether an LSP was left out for lack of room.
    pub(crate) full: bool,
}

/// An IS-IS process.
#[derive(Debug)]
pub struct Isis {
    pub(crate) config: Config,
    pub(crate) circuits: BTreeMap<u32, Circuit>,
    pub(crate) domains: [Domain; 2],
    /// When the clock of the engine was at 0.
    epoch: Instant,
    random: u64,
    /// What we tell of outside.
    pub(crate) externals: BTreeMap<Prefix, External>,
    /// When our own LSPs are to be looked at.
    pub(crate) originate_at: Option<Instant>,
    /// When they were last.
    pub(crate) originated: Option<Instant>,
    pub(crate) settle_until: Option<Instant>,
    /// When the databases are to be looked at for LSPs that end.
    pub(crate) sweep_at: Option<Seconds>,
    pub(crate) spf: Schedule,
    pub(crate) results: Results,
    pub(crate) table: Table,
}

impl Isis {
    /// A process with no circuits. `seed` is for what others should not guess, or do at
    /// the same time.
    #[must_use]
    pub fn new(config: Config, now: Instant, seed: u64) -> Isis {
        Isis {
            config,
            circuits: BTreeMap::new(),
            domains: <[Domain; 2]>::default(),
            epoch: now,
            random: seed | 1,
            externals: BTreeMap::new(),
            originate_at: None,
            originated: None,
            settle_until: None,
            sweep_at: None,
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

    /// The circuits that are up.
    pub fn circuits(&self) -> impl Iterator<Item = &Circuit> {
        self.circuits.values()
    }

    /// The routes.
    #[must_use]
    pub fn table(&self) -> &Table {
        &self.table
    }

    /// Every LSP, with its level, its header as it is now, and its TLVs.
    pub fn database(&self, now: Instant) -> impl Iterator<Item = (Level, pdu::Lsp, tlv::Tlvs<'_>)> {
        let now = self.seconds(now);
        let all = Level::ALL.into_iter().zip(&self.domains);
        all.flat_map(|(level, d)| d.db.values().map(move |e| (level, e)))
            .map(move |(level, e)| {
                let header = pdu::Lsp {
                    entry: e.entry(now),
                    flags: e.flags(),
                };
                (level, header, e.tlvs())
            })
    }

    /// The name that `system` gave itself.
    #[must_use]
    pub fn hostname(&self, system: SystemId) -> Option<String> {
        let id = LspId {
            node: NodeId::router(system),
            number: 0,
        };
        let mut said = self.domains.iter().filter_map(|d| d.db.get(&id));
        said.find_map(|e| e.tlvs().hostname())
    }

    pub(crate) fn domain(&self, level: Level) -> &Domain {
        &self.domains[level.index()]
    }

    pub(crate) fn domain_mut(&mut self, level: Level) -> &mut Domain {
        &mut self.domains[level.index()]
    }

    pub(crate) fn seconds(&self, now: Instant) -> Seconds {
        let since = now.saturating_duration_since(self.epoch).as_secs();
        u32::try_from(since).unwrap_or(u32::MAX / 2)
    }

    pub(crate) fn instant(&self, at: Seconds) -> Instant {
        self.epoch + Duration::from_secs(at.into())
    }

    /// `time`, or up to a quarter less (§10.1), so that not everybody speaks at once.
    pub(crate) fn jitter(&mut self, time: Duration) -> Duration {
        // xorshift64
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        let part = u32::try_from(self.random >> 40 & 0xff).unwrap_or(0);
        time.saturating_sub(time / 1024 * part)
    }

    /// Something that our own LSPs depend on is another.
    pub(crate) fn changed(&mut self, now: Instant) {
        let next = self.originated.map(|last| last + ORIGINATE_GAP);
        self.originate_at
            .get_or_insert(next.unwrap_or(now).max(now + ORIGINATE_AFTER));
    }

    /// The levels of a circuit that we are of too.
    pub(crate) fn levels(&self, circuit: &CircuitConfig) -> Levels {
        circuit.levels.and(self.config.levels)
    }

    /// Bring `config.index` up, or change it. `now` is its first hello.
    pub fn circuit_up(&mut self, config: CircuitConfig, now: Instant, out: &mut Vec<Output>) {
        let index = config.index;
        match self.circuits.get_mut(&index) {
            Some(c) if c.config == config => return,
            Some(c) if c.config.same_session(&config) => {
                let again = c.config.priority != config.priority;
                c.config = config;
                for side in &mut c.sides {
                    side.hello_at = side.hello_at.map(|_| now);
                }
                if again {
                    self.elect(index, now, out);
                }
            }
            _ => {
                self.circuit_down(index, now, out);
                self.add_circuit(config, now);
                // A neighbor that is there already is adjacent in no time.
                self.settle_until.get_or_insert(now + SETTLE);
            }
        }
        self.changed(now);
        self.spf.request(now);
        self.finish(now, out);
    }

    fn add_circuit(&mut self, config: CircuitConfig, now: Instant) {
        // §7.2.3: the number of a LAN is "locally unique", and not zero.
        let taken: BTreeSet<u8> = self.circuits.values().map(|c| c.number).collect();
        let number = (1..=u8::MAX).find(|n| !taken.contains(n));
        let levels = self.levels(&config);
        let wait = Duration::from_secs(config.hello.into()) * 2;
        let side = |level: Level| {
            let speaks = config.speaks()
                && match config.kind {
                    // One hello for both levels.
                    Kind::PointToPoint => level == Level::One && !levels.is_empty(),
                    _ => levels.has(level),
                };
            Side {
                hello_at: speaks.then_some(now),
                // §8.4.5 d): "After waiting iSISHelloTimer * 2 seconds".
                elect_at: (speaks && config.kind == Kind::Broadcast).then_some(now + wait),
                ..Side::default()
            }
        };
        let circuit = Circuit {
            sides: Level::ALL.map(side),
            number: number.unwrap_or(u8::MAX),
            adjacencies: BTreeMap::new(),
            hold_until: None,
            rest_until: None,
            config,
        };
        self.circuits.insert(circuit.config.index, circuit);
    }

    /// `index` is gone, or no longer ours to speak on.
    pub fn circuit_down(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        let Some(circuit) = self.circuits.get(&index) else {
            return;
        };
        let all: Vec<_> = circuit.adjacencies.keys().copied().collect();
        for who in all {
            self.lose(index, who, "interface down", now, out);
        }
        self.circuits.remove(&index);
        self.changed(now);
        self.spf.request(now);
        self.finish(now, out);
    }

    /// Tell everybody that we are gone: what we said is purged, and we no longer hear
    /// anybody. Nothing is to be done with the process afterwards.
    pub fn stop(&mut self, now: Instant, out: &mut Vec<Output>) {
        for level in Level::ALL {
            let ours: Vec<LspId> = self.domain(level).own.iter().copied().collect();
            for id in ours {
                self.purge(level, id, now);
            }
            while self.send_lsps(level, now, out) {
                self.circuits.values_mut().for_each(|c| c.rest_until = None);
            }
        }
        let up: Vec<u32> = self.circuits.keys().copied().collect();
        for index in up {
            if let Some(c) = self.circuits.get_mut(&index) {
                c.adjacencies.clear();
            }
            self.say_hellos(index, true, now, out);
        }
    }

    /// Take `config` in place of what there was, with the circuits to be brought up again
    /// if anything that they depend on is another.
    pub fn reconfigure(&mut self, config: Config, now: Instant, out: &mut Vec<Output>) {
        let same = Config {
            hostname: config.hostname.clone(),
            router_id: config.router_id,
            auth: config.auth.clone(),
            leak: config.leak.clone(),
            max_paths: config.max_paths,
            overload: config.overload,
            ..self.config.clone()
        };
        if same == config {
            self.config = config;
        } else {
            let up: Vec<u32> = self.circuits.keys().copied().collect();
            for index in up {
                self.circuit_down(index, now, out);
            }
            *self = Isis {
                epoch: self.epoch,
                externals: std::mem::take(&mut self.externals),
                table: std::mem::take(&mut self.table),
                ..Isis::new(config, now, self.random)
            };
        }
        self.changed(now);
        self.spf.request(now);
        self.finish(now, out);
    }

    /// Tell of `prefix`, which is outside, or no longer.
    pub fn set_external(&mut self, prefix: Prefix, external: Option<External>, now: Instant) {
        let old = match external {
            Some(e) => self.externals.insert(prefix, e),
            None => self.externals.remove(&prefix),
        };
        if old != external {
            self.changed(now);
        }
    }

    /// When the routes are worked out again, if something changed that they depend on.
    #[must_use]
    pub fn routes_due(&self) -> Option<Instant> {
        self.originate_at.max(self.spf.at())
    }

    /// When [`Isis::tick`] has something to do.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        let originate = self.originate_at;
        [
            originate.map(|at| self.settle_until.map_or(at, |s| s.max(at))),
            self.spf.at(),
            self.sweep_at.map(|at| self.instant(at)),
        ]
        .into_iter()
        .chain(self.circuits.values().map(Circuit::deadline))
        .flatten()
        .min()
    }

    /// Do what is due.
    pub fn tick(&mut self, now: Instant, out: &mut Vec<Output>) {
        let up: Vec<u32> = self.circuits.keys().copied().collect();
        for index in up {
            self.tick_circuit(index, now, out);
        }
        if self.sweep_at.is_some_and(|at| at <= self.seconds(now)) {
            self.sweep(now);
        }
        self.finish(now, out);
    }

    fn tick_circuit(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        let Some(c) = self.circuits.get_mut(&index) else {
            return;
        };
        for who in c.silent(now) {
            self.lose(index, who, "holding time expired", now, out);
        }
        let due = |at: Option<Instant>| at.is_some_and(|at| at <= now);
        if self.circuits[&index].sides.iter().any(|s| due(s.elect_at)) {
            self.elect(index, now, out);
        }
        self.say_hellos(index, false, now, out);
    }

    /// Everything that was put off while the input was dealt with: our own LSPs, the
    /// routes, and what is to be sent.
    pub(crate) fn finish(&mut self, now: Instant, out: &mut Vec<Output>) {
        if self.settle_until.is_some_and(|at| at <= now) {
            self.settle_until = None;
        }
        let due = |at: Option<Instant>| at.is_some_and(|at| at <= now);
        if due(self.spf.at()) {
            self.spf.done();
            self.compute(now, out);
        }
        if due(self.originate_at) && self.settle_until.is_none() {
            self.originate(now, out);
        }
        for level in Level::ALL {
            self.send_lists(level, now, out);
            self.send_lsps(level, now, out);
        }
    }

    /// Where PDUs of `level` go on `circuit`.
    pub(crate) fn group(circuit: &Circuit, level: Level) -> Mac {
        match (circuit.is_lan(), level) {
            (false, _) => ALL_ROUTERS,
            (true, Level::One) => ALL_LEVEL_1,
            (true, Level::Two) => ALL_LEVEL_2,
        }
    }

    /// A PDU came in on `index`, from `from`.
    pub fn receive(
        &mut self,
        index: u32,
        from: Mac,
        octets: &[u8],
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        if let Err(why) = self.take(index, from, octets, now, out) {
            out.push(Output::Event(Event::Dropped {
                interface: index,
                from,
                why,
            }));
        }
        self.finish(now, out);
    }

    fn take(
        &mut self,
        index: u32,
        from: Mac,
        octets: &[u8],
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Result<(), Drop> {
        let Some(circuit) = self.circuits.get(&index).filter(|c| c.config.speaks()) else {
            return Ok(());
        };
        if from == circuit.config.mac {
            // Our own, heard back.
            return Ok(());
        }
        let lan = circuit.is_lan();
        let frame = Frame::read(octets).map_err(|why| match why {
            Malformed::IdLength => Drop::IdLength,
            Malformed::Areas => Drop::Areas,
            Malformed::Length | Malformed::Unknown => Drop::Malformed,
        })?;
        match frame.kind {
            // RFC 5309 §4.5: "If the circuit is configured as the point-to-point type and
            // receives LAN hello packets, the router MUST discard the incoming packets",
            // and the other way round.
            pdu::Kind::LanHello(_) if !lan => Err(Drop::Kind),
            pdu::Kind::P2pHello if lan => Err(Drop::Kind),
            pdu::Kind::LanHello(_) | pdu::Kind::P2pHello => {
                self.take_hello(index, from, &frame, now, out)
            }
            pdu::Kind::Lsp(level) => match self.neighbor(index, level, from) {
                Some(by) => self.take_lsp((index, by), level, &frame, now, out),
                None => Ok(()),
            },
            pdu::Kind::Complete(level) | pdu::Kind::Partial(level)
                if self.neighbor(index, level, from).is_some() =>
            {
                self.take_list(index, level, &frame, now)
            }
            // Neither from nor for a neighbor.
            _ => Ok(()),
        }
    }

    /// The neighbor at `level` that is `from`.
    fn neighbor(&self, index: u32, level: Level, from: Mac) -> Option<SystemId> {
        let mut up = self.circuits.get(&index)?.up(level);
        up.find(|(_, a)| a.mac == from).map(|(_, a)| a.system)
    }
}
