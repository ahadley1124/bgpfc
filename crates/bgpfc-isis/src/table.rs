//! The routes, kept small: there may be a hundred for every LSP.
//!
//! Implements: RFC 5302 §3.2 and RFC 5308 §5 (which of several is taken).

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

pub use bgpfc_igp::Hop;
use bgpfc_igp::Shared;
use bgpfc_wire::prefix::Prefix;

use crate::id::SystemId;

/// What kind of path a route is, the best first (RFC 5308 §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathKind {
    /// Inside the area.
    Level1,
    /// Between areas.
    Level2,
    /// Between areas, by a prefix that came down from further up.
    Level2Down,
    /// To another area, by a prefix that came down from level 2.
    Level1Down,
    /// To anywhere, by the nearest router that leads out of the area.
    Attached,
}

impl fmt::Display for PathKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PathKind::Level1 => "level-1",
            PathKind::Level2 => "level-2",
            PathKind::Level2Down => "level-2-down",
            PathKind::Level1Down => "level-1-down",
            PathKind::Attached => "attached",
        })
    }
}

/// A route, in full.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    /// What kind of path it is.
    pub kind: PathKind,
    /// What it costs, with the metric of the prefix.
    pub cost: u32,
    /// The router whose prefix it is.
    pub system: SystemId,
    /// Where it goes; nowhere for a network of our own.
    pub hops: Vec<Hop>,
}

/// A route as it is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Route {
    /// The number of its router.
    system: u32,
    /// The number of its hops.
    hops: u32,
    cost: u32,
    kind: PathKind,
}

// Its tag, and what engineers of traffic want to know of links, are in the database.
const _: () = assert!(size_of::<Route>() == 16);

/// The routes.
#[derive(Debug, Default)]
pub struct Table {
    routes: BTreeMap<Prefix, Route>,
    hops: Shared<Box<[Hop]>>,
    systems: Shared<SystemId>,
}

impl Table {
    /// How many there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// The route to `prefix`.
    #[must_use]
    pub fn get(&self, prefix: &Prefix) -> Option<Path> {
        self.routes.get(prefix).map(|r| self.path(r))
    }

    /// All of them.
    pub fn iter(&self) -> impl Iterator<Item = (Prefix, Path)> {
        self.routes.iter().map(|(p, r)| (*p, self.path(r)))
    }

    pub(crate) fn prefixes(&self) -> impl Iterator<Item = &Prefix> {
        self.routes.keys()
    }

    pub(crate) fn has(&self, prefix: &Prefix) -> bool {
        self.routes.contains_key(prefix)
    }

    /// Whether the route to `prefix` is the same as in `other`. The numbers of hops and systems
    /// are of one table alone.
    pub(crate) fn is_as_in(&self, other: &Table, prefix: &Prefix) -> bool {
        match (self.routes.get(prefix), other.routes.get(prefix)) {
            (Some(a), Some(b)) => {
                (a.kind, a.cost) == (b.kind, b.cost)
                    && self.systems.get(a.system) == other.systems.get(b.system)
                    && self.hops.get(a.hops) == other.hops.get(b.hops)
            }
            (a, b) => a.is_none() && b.is_none(),
        }
    }

    fn path(&self, r: &Route) -> Path {
        Path {
            kind: r.kind,
            cost: r.cost,
            system: *self.systems.get(r.system),
            hops: self.hops.get(r.hops).to_vec(),
        }
    }

    /// Take a path for `prefix` if it is better than the present one, or with it if it
    /// is as good, up to `max` hops.
    pub(crate) fn offer(
        &mut self,
        prefix: Prefix,
        (kind, cost, system): (PathKind, u32, SystemId),
        hops: &[Hop],
        max: usize,
    ) {
        let mut hops = hops.to_vec();
        if let Some(old) = self.routes.get(&prefix) {
            let known = self.hops.get(old.hops);
            // A network of ours is there, whatever it costs.
            if known.is_empty() {
                return;
            }
            match (old.kind, old.cost).cmp(&(kind, cost)) {
                Ordering::Less if !hops.is_empty() => return,
                Ordering::Equal if !hops.is_empty() => hops.extend_from_slice(known),
                _ => {}
            }
        }
        hops.sort_unstable();
        hops.dedup();
        hops.truncate(max.max(1));
        let route = Route {
            system: self.systems.number(system),
            hops: self.hops.number(hops.into()),
            cost,
            kind,
        };
        self.routes.insert(prefix, route);
    }
}
