//! Our side of a link: its state, and who the Designated Router is.
//!
//! Implements: RFC 2328 §9 (the data structure and the states), §9.4 (the
//! election).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use crate::Version;
use crate::config::{InterfaceConfig, Kind};
use crate::db::Db;
use crate::lsa::{LsaHeader, LsaKey};
use crate::neighbor::{Neighbor, State};
use crate::table::Hop;

/// What we are on a link (§9.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InterfaceState {
    /// Our own addresses, or a link without routers.
    Passive,
    /// Its link is not there.
    Loopback,
    /// Listening for a Designated Router that is there already.
    Waiting,
    /// On a link of two.
    PointToPoint,
    /// Neither of these two.
    Other,
    /// The Backup Designated Router.
    Backup,
    /// The Designated Router.
    Designated,
}

impl fmt::Display for InterfaceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            InterfaceState::Passive => "passive",
            InterfaceState::Loopback => "loopback",
            InterfaceState::Waiting => "waiting",
            InterfaceState::PointToPoint => "point-to-point",
            InterfaceState::Other => "other",
            InterfaceState::Backup => "backup",
            InterfaceState::Designated => "designated",
        })
    }
}

/// Nobody, as Designated Router.
pub(crate) const NOBODY: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

/// An interface that is up.
#[derive(Debug)]
pub struct Interface {
    /// What it was set up with.
    pub config: InterfaceConfig,
    /// What we are on it.
    pub state: InterfaceState,
    /// The Designated Router: by address in version 2, by Router ID in version 3.
    pub designated: Ipv4Addr,
    /// The Backup Designated Router, likewise.
    pub backup: Ipv4Addr,
    /// Who is heard, by Router ID.
    pub neighbors: BTreeMap<Ipv4Addr, Neighbor>,

    /// The LSAs of the link alone.
    pub(crate) db: Db,
    pub(crate) hello_at: Option<Instant>,
    /// When its keys were looked at, in seconds since 1970.
    pub(crate) looked_at: Option<u64>,
    pub(crate) wait_until: Option<Instant>,
    /// When to send Hellos to those that are silent, on a link that cannot reach all at once.
    pub(crate) poll_at: Option<Instant>,
    /// What is to be flooded out of it, when the input at hand is dealt with.
    pub(crate) flood: BTreeSet<LsaKey>,
    /// When to go on with it, where it was too much for once.
    pub(crate) flood_at: Option<Instant>,
    /// What is to be acknowledged, and by when (§13.5).
    pub(crate) acks: Vec<LsaHeader>,
    pub(crate) ack_at: Option<Instant>,
    /// The way of a virtual link.
    pub(crate) via: Vec<Hop>,
}

/// Who takes part in an election.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Candidate {
    /// As it is known in Hellos.
    id: Ipv4Addr,
    router: Ipv4Addr,
    priority: u8,
    designated: Ipv4Addr,
    backup: Ipv4Addr,
}

impl Interface {
    pub(crate) fn new(config: InterfaceConfig, now: Instant) -> Interface {
        let state = match config.kind {
            _ if !config.has_link => InterfaceState::Loopback,
            Kind::PointToPoint | Kind::PointToMultipoint | Kind::Virtual { .. } => {
                InterfaceState::PointToPoint
            }
            // §9.3, InterfaceUp: "if the router is not eligible to become
            // Designated Router the interface state transitions to DR Other".
            _ if !config.speaks() => InterfaceState::Passive,
            _ if config.priority == 0 => InterfaceState::Other,
            _ => InterfaceState::Waiting,
        };
        let wait = std::time::Duration::from_secs(config.wait.into());
        Interface {
            state,
            designated: NOBODY,
            backup: NOBODY,
            neighbors: BTreeMap::new(),
            db: Db::default(),
            hello_at: config.speaks().then_some(now),
            looked_at: None,
            poll_at: (config.speaks() && config.kind == Kind::NonBroadcast).then_some(now),
            wait_until: (state == InterfaceState::Waiting).then(|| now + wait),
            flood: BTreeSet::new(),
            flood_at: None,
            acks: Vec::new(),
            ack_at: None,
            via: Vec::new(),
            config,
        }
    }

    /// Who we are in the Hellos on it, being `router`.
    pub(crate) fn identity(&self, version: Version, router: Ipv4Addr) -> Ipv4Addr {
        match (version, self.config.source) {
            (Version::V2, IpAddr::V4(address)) => address,
            _ => router,
        }
    }

    /// Whether somebody on it starts again with our help.
    pub(crate) fn is_helping(&self) -> bool {
        self.neighbors.values().any(|n| n.grace.is_some())
    }

    /// Whether we are one of the two that everybody on the link talks to.
    pub(crate) fn leads(&self) -> bool {
        self.state >= InterfaceState::Backup
    }

    /// Whether we become adjacent to `n`, and not only hear it (§10.4).
    pub(crate) fn should_be_adjacent(&self, version: Version, n: &Neighbor) -> bool {
        let id = neighbor_identity(version, n);
        self.state == InterfaceState::PointToPoint
            || self.leads()
            || id == self.designated
            || id == self.backup
    }

    /// The neighbor that is Designated Router.
    pub(crate) fn designated_neighbor(&self, version: Version) -> Option<&Neighbor> {
        (self.neighbors.values()).find(|n| neighbor_identity(version, n) == self.designated)
    }

    /// Whether a neighbor may miss an LSA when it is gone from the database: one
    /// that is being told of it now.
    pub(crate) fn is_exchanging(&self) -> bool {
        let busy = |n: &Neighbor| matches!(n.state, State::Exchange | State::Loading);
        self.neighbors.values().any(busy)
    }

    /// Choose the two (§9.4), as `router`; whether anything changed.
    pub(crate) fn elect(&mut self, version: Version, router: Ipv4Addr) -> bool {
        let us = self.identity(version, router);
        let before = (self.state, self.designated, self.backup);
        let mut all: Vec<Candidate> = (self.neighbors.values())
            .filter(|n| (n.state >= State::TwoWay || n.grace.is_some()) && n.priority > 0)
            .map(|n| Candidate {
                id: neighbor_identity(version, n),
                router: n.router,
                priority: n.priority,
                designated: n.designated,
                backup: n.backup,
            })
            .collect();
        if self.config.priority > 0 {
            all.push(Candidate {
                id: us,
                router,
                priority: self.config.priority,
                designated: self.designated,
                backup: self.backup,
            });
        }
        let (mut designated, mut backup) = choose(&all);
        // Step 4: what we became counts at once, and only once.
        let role = |d: Ipv4Addr, b: Ipv4Addr| (d == us, b == us);
        if role(designated, backup) != role(self.designated, self.backup) {
            for c in all.iter_mut().filter(|c| c.id == us) {
                (c.designated, c.backup) = (NOBODY, NOBODY);
                if designated == us {
                    c.designated = us;
                } else if backup == us {
                    c.backup = us;
                }
            }
            (designated, backup) = choose(&all);
        }
        (self.designated, self.backup) = (designated, backup);
        self.state = match role(designated, backup) {
            (true, _) => InterfaceState::Designated,
            (_, true) => InterfaceState::Backup,
            _ => InterfaceState::Other,
        };
        self.wait_until = None;
        before != (self.state, self.designated, self.backup)
    }

    /// Who gets a Hello that goes out every [`InterfaceConfig::hello`], where each packet goes to
    /// one neighbor (§9.5.1); and with `silent` those that nothing is heard of.
    pub(crate) fn greeted(&self, version: Version, silent: bool) -> Vec<IpAddr> {
        let c = &self.config;
        let heard = |a: IpAddr| self.neighbors.values().any(|n| n.address == a);
        let known = c.statics.neighbors.iter();
        if c.kind == Kind::PointToMultipoint {
            let unheard = known.map(|(a, _)| *a).filter(|a| !heard(*a));
            let all = self.neighbors.values().map(|n| n.address);
            return all.chain(unheard).filter(|a| *a != c.source).collect();
        }
        if silent {
            // "If the router is eligible to become Designated Router, it must periodically send
            // Hello Packets to all neighbors that are also eligible. In addition, if the router is
            // itself the Designated Router or Backup [...] to all other neighbors."
            let known = known.filter(|(_, eligible)| self.leads() || c.priority > 0 && *eligible);
            let known = known.map(|(a, _)| *a);
            return known.filter(|a| *a != c.source && !heard(*a)).collect();
        }
        let is_greeted = |n: &&Neighbor| {
            let id = neighbor_identity(version, n);
            self.leads()
                || c.priority > 0 && n.priority > 0
                || [self.designated, self.backup].contains(&id)
        };
        let all = self.neighbors.values().filter(is_greeted);
        all.map(|n| n.address).collect()
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        let hellos = [self.hello_at, self.poll_at];
        [self.wait_until, self.ack_at, self.flood_at]
            .into_iter()
            .chain(hellos)
            .flatten()
            .chain(self.neighbors.values().map(Neighbor::deadline))
            .min()
    }
}

/// Who `n` is in Hellos.
pub(crate) fn neighbor_identity(version: Version, n: &Neighbor) -> Ipv4Addr {
    match (version, n.address) {
        (Version::V2, IpAddr::V4(address)) => address,
        _ => n.router,
    }
}

/// Steps 2 and 3 of §9.4: the Designated Router and the Backup among `all`.
fn choose(all: &[Candidate]) -> (Ipv4Addr, Ipv4Addr) {
    let best = |of: &mut dyn Iterator<Item = &Candidate>| {
        of.max_by_key(|c| (c.priority, c.router))
            .map_or(NOBODY, |c| c.id)
    };
    // "Those routers ... that have not declared themselves to be Designated Router"
    // can be Backup, and those that say they are come first.
    let modest = || all.iter().filter(|c| c.designated != c.id);
    let mut backup = best(&mut modest().filter(|c| c.backup == c.id));
    if backup == NOBODY {
        backup = best(&mut modest());
    }
    let mut designated = best(&mut all.iter().filter(|c| c.designated == c.id));
    if designated == NOBODY {
        designated = backup;
    }
    (designated, backup)
}
