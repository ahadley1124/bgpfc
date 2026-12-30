//! The routes, kept small: there may be one for every LSA.
//!
//! Implements: RFC 2328 §11.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

pub use bgpfc_igp::Hop;
use bgpfc_igp::Shared;
use bgpfc_wire::prefix::Prefix;

/// What kind of path a route is, the best first (§11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathKind {
    /// To a network of an area that we are in.
    IntraArea,
    /// To one of another area.
    InterArea,
    /// To outside, with a metric that adds to the cost inside.
    External1,
    /// To outside, with a metric above any cost inside.
    External2,
}

impl fmt::Display for PathKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PathKind::IntraArea => "intra-area",
            PathKind::InterArea => "inter-area",
            PathKind::External1 => "external-1",
            PathKind::External2 => "external-2",
        })
    }
}

/// A route, in full.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    /// What kind of path it is.
    pub kind: PathKind,
    /// The cost inside; for [`PathKind::External1`] with the metric.
    pub cost: u32,
    /// The metric of [`PathKind::External2`].
    pub external: u32,
    /// The tag of a route from outside.
    pub tag: u32,
    /// The area whose LSA it is by.
    pub area: Ipv4Addr,
    /// The router whose LSA it is by.
    pub router: Ipv4Addr,
    /// Where it goes; nowhere for an address of our own.
    pub hops: Vec<Hop>,
}

/// A route as it is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Route {
    /// The number of its area and router.
    pub(crate) origin: u32,
    /// What kind of path it is in the bits above `HOPS`, and the number of its hops in
    /// those: a word for the two, where a kind of its own would take four octets.
    kind_hops: u32,
    pub(crate) cost: u32,
    pub(crate) external: u32,
    pub(crate) tag: u32,
}

// What a route is by, its sequence number and age are in the database.
const _: () = assert!(size_of::<Route>() == 20);

/// How many bits of `Route::kind_hops` the number of the hops has.
const HOPS_BITS: u32 = 30;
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
        PathKind::IntraArea => const { fits(0) },
        PathKind::InterArea => const { fits(1) },
        PathKind::External1 => const { fits(2) },
        PathKind::External2 => const { fits(3) },
    }
}

/// The two in one word.
fn kind_hops(kind: PathKind, hops: u32) -> u32 {
    // invariant: `Shared` numbers from zero the lists of one calculation, and holds each
    // of them twice: 2^30 lists would take tens of gigabytes, so memory ends first.
    assert!(hops <= HOPS);
    (number(kind) << HOPS_BITS) | hops
}

impl Route {
    fn new(
        origin: u32,
        (kind, hops): (PathKind, u32),
        (cost, external, tag): (u32, u32, u32),
    ) -> Self {
        Route {
            origin,
            kind_hops: kind_hops(kind, hops),
            cost,
            external,
            tag,
        }
    }

    pub(crate) fn kind(&self) -> PathKind {
        match self.kind_hops >> HOPS_BITS {
            0 => PathKind::IntraArea,
            1 => PathKind::InterArea,
            2 => PathKind::External1,
            // 3: `number` gives no other.
            _ => PathKind::External2,
        }
    }

    /// The number of its hops.
    pub(crate) fn hops(&self) -> u32 {
        self.kind_hops & HOPS
    }

    fn set_hops(&mut self, hops: u32) {
        self.kind_hops = kind_hops(self.kind(), hops);
    }
}

/// The routes.
#[derive(Debug, Default)]
pub struct Table {
    pub(crate) routes: BTreeMap<Prefix, Route>,
    pub(crate) hops: Shared<Box<[Hop]>>,
    pub(crate) origins: Shared<(Ipv4Addr, Ipv4Addr)>,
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

    pub(crate) fn path(&self, r: &Route) -> Path {
        let (area, router) = *self.origins.get(r.origin);
        Path {
            kind: r.kind(),
            cost: r.cost,
            external: r.external,
            tag: r.tag,
            area,
            router,
            hops: self.hops.get(r.hops()).to_vec(),
        }
    }

    /// The route to `addr`: the longest prefix that it is in.
    pub(crate) fn lookup(&self, addr: IpAddr) -> Option<(Prefix, &Route)> {
        let longest = Prefix::host(addr).prefix_len();
        (0..=longest).rev().find_map(|len| {
            let p = Prefix::new(addr, len)?;
            self.routes.get(&p).map(|r| (p, r))
        })
    }

    /// Go to `prefix`, which is in `area` or was told of there, by a way through another area with
    /// this cost and these hops if it is shorter, or by both ways if it is as short (§16.3 steps 3
    /// and 5).
    pub(crate) fn improve(
        &mut self,
        prefix: Prefix,
        (cost, hops): (u32, &[Hop]),
        area: Ipv4Addr,
        max: usize,
    ) {
        let Some(route) = self.routes.get_mut(&prefix) else {
            return;
        };
        let known = self.hops.get(route.hops());
        // One of our own ends here.
        let is_ours = known.iter().all(|h| h.gateway.is_none());
        let is_there =
            route.kind() <= PathKind::InterArea && self.origins.get(route.origin).0 == area;
        if !is_there || is_ours || cost > route.cost {
            return;
        }
        let mut all = hops.to_vec();
        if cost == route.cost {
            if max == 1 {
                return;
            }
            all.extend_from_slice(known);
        }
        all.sort_unstable();
        all.dedup();
        all.truncate(max.max(1));
        route.cost = cost;
        route.set_hops(self.hops.number(all.into()));
    }

    /// Take `path` for `prefix` if it is better than the present one, or with it if
    /// it is as good, up to `max` hops.
    pub(crate) fn offer(&mut self, prefix: Prefix, path: &Path, max: usize) {
        let rank = |k: PathKind, cost: u32, external: u32| (k, external, cost);
        let new = rank(path.kind, path.cost, path.external);
        let mut hops = path.hops.clone();
        if let Some(old) = self.routes.get(&prefix) {
            match rank(old.kind(), old.cost, old.external).cmp(&new) {
                std::cmp::Ordering::Less => return,
                std::cmp::Ordering::Equal => {
                    let known = self.hops.get(old.hops());
                    // One that ends here goes nowhere else, and of others the first is as
                    // good as any.
                    if known.is_empty() {
                        return;
                    }
                    // §16.8: each of them "will have the same associated area".
                    // NOTE(interop): in BIRD that is the one with the greatest ID.
                    let has_area = matches!(path.kind, PathKind::IntraArea | PathKind::InterArea);
                    let area = self.origins.get(old.origin).0;
                    match area.cmp(&path.area) {
                        std::cmp::Ordering::Greater if has_area => return,
                        std::cmp::Ordering::Less if has_area => {}
                        _ if max == 1 => return,
                        _ if hops.is_empty() => {}
                        _ => hops.extend_from_slice(known),
                    }
                }
                std::cmp::Ordering::Greater => {}
            }
        }
        hops.sort_unstable();
        hops.dedup();
        hops.truncate(max.max(1));
        let route = Route::new(
            self.origins.number((path.area, path.router)),
            (path.kind, self.hops.number(hops.into())),
            (path.cost, path.external, path.tag),
        );
        self.routes.insert(prefix, route);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KINDS: [PathKind; 4] = [
        PathKind::IntraArea,
        PathKind::InterArea,
        PathKind::External1,
        PathKind::External2,
    ];

    #[test]
    fn a_kind_and_a_number_of_hops_leave_each_other_alone() {
        const MAX: u32 = u32::MAX;
        for kind in KINDS {
            for (hops, other) in [(0, HOPS), (HOPS, 0)] {
                let mut route = Route::new(MAX, (kind, hops), (MAX, MAX, MAX));
                assert_eq!((route.kind(), route.hops()), (kind, hops));
                route.set_hops(other);
                assert_eq!((route.kind(), route.hops()), (kind, other));
                let rest = (route.origin, route.cost, route.external, route.tag);
                assert_eq!(rest, (MAX, MAX, MAX, MAX));
            }
        }
    }

    #[test]
    #[should_panic(expected = "hops <= HOPS")]
    fn a_number_of_hops_that_would_reach_the_kind_is_refused() {
        let _ = Route::new(0, (PathKind::IntraArea, HOPS + 1), (0, 0, 0));
    }
}
