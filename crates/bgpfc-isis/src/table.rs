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
    /// What kind of path it is in the bits above `HOPS`, and the number of its hops in
    /// those: a word for the two, where a kind of its own would take four octets.
    kind_hops: u32,
    cost: u32,
}

// Its tag, and what engineers of traffic want to know of links, are in the database.
const _: () = assert!(size_of::<Route>() == 12);

/// How many bits of `Route::kind_hops` the number of the hops has.
const HOPS_BITS: u32 = 29;
/// Those bits, and so the greatest number that fits.
const HOPS: u32 = (1 << HOPS_BITS) - 1;

/// `number`, which has to fit in the bits above the hops.
const fn fits(number: u32) -> u32 {
    assert!(number < 1 << (u32::BITS - HOPS_BITS));
    number
}

/// The number of a kind in `Route::kind_hops`, each checked as the crate is compiled.
fn number(kind: PathKind) -> u32 {
    match kind {
        PathKind::Level1 => const { fits(0) },
        PathKind::Level2 => const { fits(1) },
        PathKind::Level2Down => const { fits(2) },
        PathKind::Level1Down => const { fits(3) },
        PathKind::Attached => const { fits(4) },
    }
}

impl Route {
    fn new(system: u32, hops: u32, cost: u32, kind: PathKind) -> Self {
        // invariant: `Shared` numbers from zero the lists of one calculation, and holds
        // each of them twice: 2^29 lists would take tens of gigabytes, so memory ends first.
        assert!(hops <= HOPS);
        Route {
            system,
            kind_hops: (number(kind) << HOPS_BITS) | hops,
            cost,
        }
    }

    fn kind(self) -> PathKind {
        match self.kind_hops >> HOPS_BITS {
            0 => PathKind::Level1,
            1 => PathKind::Level2,
            2 => PathKind::Level2Down,
            3 => PathKind::Level1Down,
            // 4; `number` gives none of 5 to 7.
            _ => PathKind::Attached,
        }
    }

    /// The number of its hops.
    fn hops(self) -> u32 {
        self.kind_hops & HOPS
    }
}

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

    fn path(&self, r: &Route) -> Path {
        Path {
            kind: r.kind(),
            cost: r.cost,
            system: *self.systems.get(r.system),
            hops: self.hops.get(r.hops()).to_vec(),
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
            let known = self.hops.get(old.hops());
            // A network of ours is there, whatever it costs.
            if known.is_empty() {
                return;
            }
            match (old.kind(), old.cost).cmp(&(kind, cost)) {
                Ordering::Less if !hops.is_empty() => return,
                Ordering::Equal if !hops.is_empty() => hops.extend_from_slice(known),
                _ => {}
            }
        }
        hops.sort_unstable();
        hops.dedup();
        hops.truncate(max.max(1));
        let route = Route::new(
            self.systems.number(system),
            self.hops.number(hops.into()),
            cost,
            kind,
        );
        self.routes.insert(prefix, route);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KINDS: [PathKind; 5] = [
        PathKind::Level1,
        PathKind::Level2,
        PathKind::Level2Down,
        PathKind::Level1Down,
        PathKind::Attached,
    ];

    #[test]
    fn a_kind_and_a_number_of_hops_leave_each_other_alone() {
        const MAX: u32 = u32::MAX;
        for kind in KINDS {
            for hops in [0, HOPS] {
                let route = Route::new(MAX, hops, MAX, kind);
                assert_eq!((route.kind(), route.hops()), (kind, hops));
                assert_eq!((route.system, route.cost), (MAX, MAX));
            }
        }
    }

    #[test]
    #[should_panic(expected = "hops <= HOPS")]
    fn a_number_of_hops_that_would_reach_the_kind_is_refused() {
        let _ = Route::new(0, HOPS + 1, 0, PathKind::Level1);
    }
}
