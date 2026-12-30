//! The routes, kept small: there may be a hundred for every LSP.
//!
//! Implements: RFC 7775 §3.3 and §3.4, and RFC 5308 §5 for paths of one kind (which of
//! several is taken).

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

pub use bgpfc_igp::Hop;
use bgpfc_igp::Shared;
use bgpfc_wire::prefix::Prefix;

use crate::id::SystemId;

/// What kind of path a route is, the best first (RFC 7775 §3.3 for IPv4 and §3.4 for IPv6,
/// which are the same). The kind goes before the cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathKind {
    /// Told at level 1, and not come down: inside the area, or from outside by it.
    Level1,
    /// Told at level 2, whatever its up/down bit says.
    Level2,
    /// Told at level 1 with the up/down bit: from level 2, or from another area.
    Level1Down,
    /// To anywhere, by the nearest router that leads out of the area (RFC 1195 §3.10.1). It is
    /// in no list of RFC 7775: we have it after a default route that somebody tells of.
    Attached,
}

impl fmt::Display for PathKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PathKind::Level1 => "level-1",
            PathKind::Level2 => "level-2",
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
        PathKind::Level1Down => const { fits(2) },
        PathKind::Attached => const { fits(3) },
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
            2 => PathKind::Level1Down,
            // 3; `number` gives none of 4 to 7.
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
    use crate::tlv::MAX_PATH_METRIC;

    const KINDS: [PathKind; 4] = [
        PathKind::Level1,
        PathKind::Level2,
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
    fn the_better_kind_is_taken_whatever_it_costs() {
        let prefix: Prefix = "203.0.113.0/24".parse().unwrap();
        let system = SystemId([0; 6]);
        let [first, second] = [1, 2].map(|interface| Hop {
            interface,
            gateway: None,
        });
        for pair in KINDS.windows(2) {
            let better = (pair[0], MAX_PATH_METRIC, first);
            let worse = (pair[1], 0, second);
            for order in [[better, worse], [worse, better]] {
                let mut table = Table::default();
                for (kind, cost, hop) in order {
                    table.offer(prefix, (kind, cost, system), &[hop], 2);
                }
                let path = table.get(&prefix).unwrap();
                assert_eq!(
                    (path.kind, path.cost, path.hops),
                    (pair[0], MAX_PATH_METRIC, vec![first])
                );
            }
        }
        // RFC 5308 §5: those of one kind and one cost go together.
        let mut table = Table::default();
        for hop in [first, second] {
            table.offer(prefix, (PathKind::Level2, 10, system), &[hop], 2);
        }
        assert_eq!(table.get(&prefix).unwrap().hops, [first, second]);
    }

    #[test]
    #[should_panic(expected = "hops <= HOPS")]
    fn a_number_of_hops_that_would_reach_the_kind_is_refused() {
        let _ = Route::new(0, HOPS + 1, 0, PathKind::Level1);
    }
}
