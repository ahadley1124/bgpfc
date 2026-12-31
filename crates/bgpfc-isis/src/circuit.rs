//! A circuit: who is on it, who speaks for it, and what is still to be sent there.
//!
//! Implements: RFC 1142 §7.3.15 (the flags of LSPs), §8.2 and §8.4 (adjacencies).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

use crate::config::{CircuitConfig, Kind};
use crate::id::{Area, Level, Levels, LspId, Mac, NodeId, SystemId};
use crate::tlv;

/// Whom an adjacency is with: at a level on a LAN, and [`PEER`] on a link of two.
pub(crate) type Who = (Level, Mac);

/// The only one there is on a link of two.
pub(crate) const PEER: Who = (Level::One, Mac([0; 6]));

/// How far an adjacency is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    /// We hear the neighbor.
    Initializing,
    /// It hears us too.
    Up,
}

impl std::fmt::Display for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            State::Initializing => "initializing",
            State::Up => "up",
        })
    }
}

/// A neighbor.
#[derive(Clone, Debug)]
pub struct Adjacency {
    /// Who it is.
    pub system: SystemId,
    /// Its address on the link.
    pub mac: Mac,
    /// The levels that both ends are of.
    pub levels: Levels,
    /// How far it is.
    pub state: State,
    /// Since when.
    pub since: Instant,
    /// When it is gone unless it says hello.
    pub until: Instant,
    /// Its areas.
    pub areas: Vec<Area>,
    /// How much it would be Designated Intermediate System.
    pub priority: u8,
    /// The LAN, as it has it.
    pub(crate) lan: NodeId,
    /// Its IPv4 addresses on the link.
    pub v4: Vec<Ipv4Addr>,
    /// Its link-local addresses.
    pub v6: Vec<Ipv6Addr>,
    /// The topologies that it takes part in.
    pub(crate) topologies: Vec<u16>,
    /// The number that it has for the circuit (RFC 5303).
    pub(crate) circuit: Option<u32>,
}

impl Adjacency {
    pub(crate) fn is_up(&self, level: Level) -> bool {
        self.state == State::Up && self.levels.has(level)
    }

    /// Whether it takes part in `topology`, of which the bits do not count.
    pub(crate) fn is_in(&self, topology: u16) -> bool {
        self.topologies.iter().any(|t| t & 0x0fff == topology)
    }
}

/// LSPs that are to be sent, and when: those with the `SRMflag` (§7.3.15).
#[derive(Debug, Default)]
pub(crate) struct Queue {
    at: BTreeMap<LspId, Instant>,
    due: BTreeSet<(Instant, LspId)>,
}

impl Queue {
    pub(crate) fn put(&mut self, id: LspId, at: Instant) {
        self.clear(id);
        self.at.insert(id, at);
        self.due.insert((at, id));
    }

    pub(crate) fn clear(&mut self, id: LspId) {
        if let Some(at) = self.at.remove(&id) {
            self.due.remove(&(at, id));
        }
    }

    /// The next one, and when.
    pub(crate) fn first(&self) -> Option<(Instant, LspId)> {
        self.due.first().copied()
    }

    pub(crate) fn len(&self) -> usize {
        self.at.len()
    }
}

/// What a circuit has for each level.
#[derive(Debug, Default)]
pub(crate) struct Side {
    /// When the next hello is due, and when the last one was sent. A link of two has one
    /// hello for both levels, which is that of level 1.
    pub(crate) hello_at: Option<Instant>,
    pub(crate) hello_sent: Option<Instant>,
    /// When the LAN has been heard for long enough to choose who speaks for it.
    pub(crate) elect_at: Option<Instant>,
    /// The LAN, once somebody speaks for it.
    pub(crate) lan: Option<NodeId>,
    /// When we list all LSPs, if it is us.
    pub(crate) list_at: Option<Instant>,
    /// What is to be sent.
    pub(crate) send: Queue,
    /// LSPs to ask for, or on a link of two to acknowledge: those with the `SSNflag`. One
    /// that is not in the database for its lack of life goes as it came.
    pub(crate) ask: BTreeMap<LspId, Option<tlv::Entry>>,
    pub(crate) ask_at: Option<Instant>,
}

/// A circuit that is up.
#[derive(Debug)]
pub struct Circuit {
    /// What the operator said of it.
    pub config: CircuitConfig,
    /// Its number, which is that of the LAN if we speak for it.
    pub(crate) number: u8,
    pub(crate) adjacencies: BTreeMap<Who, Adjacency>,
    /// The holding time of none of them ends before: hellos, which come all the time, only put
    /// that off.
    pub(crate) hold_until: Option<Instant>,
    pub(crate) sides: [Side; 2],
    /// Until when no LSPs are sent, for the neighbors to keep up.
    pub(crate) rest_until: Option<Instant>,
}

impl Circuit {
    /// The neighbors, with the level at which each is one on a LAN.
    pub fn neighbors(&self) -> impl Iterator<Item = &Adjacency> {
        self.adjacencies.values()
    }

    /// Who speaks for the LAN at `level`.
    #[must_use]
    pub fn designated(&self, level: Level) -> Option<NodeId> {
        self.side(level).lan
    }

    /// LSPs that are still to be sent at `level`, or to be acknowledged.
    #[must_use]
    pub fn unsent(&self, level: Level) -> usize {
        self.side(level).send.len()
    }

    pub(crate) fn is_lan(&self) -> bool {
        self.config.kind == Kind::Broadcast
    }

    pub(crate) fn side(&self, level: Level) -> &Side {
        &self.sides[level.index()]
    }

    pub(crate) fn side_mut(&mut self, level: Level) -> &mut Side {
        &mut self.sides[level.index()]
    }

    /// The neighbors that are adjacent at `level`.
    pub(crate) fn up(&self, level: Level) -> impl Iterator<Item = (&Who, &Adjacency)> {
        self.adjacencies.iter().filter(move |(_, a)| a.is_up(level))
    }

    pub(crate) fn has_up(&self, level: Level) -> bool {
        self.up(level).next().is_some()
    }

    /// Where a packet for `neighbor` goes, if it can be sent one of `afi`: to an address
    /// on a network that is ours too, or to a link-local one.
    pub(crate) fn gateway(&self, neighbor: &Adjacency, afi: Afi) -> Option<IpAddr> {
        if afi == Afi::Ipv6 {
            return neighbor.v6.first().map(|a| (*a).into());
        }
        let network = |(a, len): &(Ipv4Addr, u8)| Prefix::new((*a).into(), *len);
        let ours: Vec<Prefix> = self.config.v4.iter().filter_map(network).collect();
        let near = |a: &&Ipv4Addr| ours.iter().any(|p| p.covers((**a).into()));
        neighbor.v4.iter().find(near).map(|a| (*a).into())
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        let sides = self.sides.iter().flat_map(|s| {
            let send = s
                .send
                .first()
                .map(|(at, _)| at.max(self.rest_until.unwrap_or(at)));
            [s.hello_at, s.elect_at, s.list_at, s.ask_at, send]
        });
        sides.chain([self.hold_until]).flatten().min()
    }

    /// Who has not been heard of for its holding time.
    ///
    /// Time: O(1) until one may be, and O(n) then, n the adjacencies.
    pub(crate) fn silent(&mut self, now: Instant) -> Vec<Who> {
        if self.hold_until.is_none_or(|at| at > now) {
            return Vec::new();
        }
        let (gone, there): (Vec<_>, Vec<_>) =
            (self.adjacencies.iter()).partition(|(_, a)| a.until <= now);
        self.hold_until = there.into_iter().map(|(_, a)| a.until).min();
        gone.into_iter().map(|(who, _)| *who).collect()
    }
}
