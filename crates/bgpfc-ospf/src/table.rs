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
    /// The number of its hops.
    pub(crate) hops: u32,
    pub(crate) cost: u32,
    pub(crate) external: u32,
    pub(crate) tag: u32,
    pub(crate) kind: PathKind,
}

// What a route is by, its sequence number and age are in the database.
const _: () = assert!(size_of::<Route>() == 24);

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
            kind: r.kind,
            cost: r.cost,
            external: r.external,
            tag: r.tag,
            area,
            router,
            hops: self.hops.get(r.hops).to_vec(),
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
        let known = self.hops.get(route.hops);
        // One of our own ends here.
        let is_ours = known.iter().all(|h| h.gateway.is_none());
        let is_there =
            route.kind <= PathKind::InterArea && self.origins.get(route.origin).0 == area;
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
        (route.cost, route.hops) = (cost, self.hops.number(all.into()));
    }

    /// Take `path` for `prefix` if it is better than the present one, or with it if
    /// it is as good, up to `max` hops.
    pub(crate) fn offer(&mut self, prefix: Prefix, path: &Path, max: usize) {
        let rank = |k: PathKind, cost: u32, external: u32| (k, external, cost);
        let new = rank(path.kind, path.cost, path.external);
        let mut hops = path.hops.clone();
        if let Some(old) = self.routes.get(&prefix) {
            match rank(old.kind, old.cost, old.external).cmp(&new) {
                std::cmp::Ordering::Less => return,
                std::cmp::Ordering::Equal => {
                    let known = self.hops.get(old.hops);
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
        let route = Route {
            origin: self.origins.number((path.area, path.router)),
            hops: self.hops.number(hops.into()),
            cost: path.cost,
            external: path.external,
            tag: path.tag,
            kind: path.kind,
        };
        self.routes.insert(prefix, route);
    }
}
