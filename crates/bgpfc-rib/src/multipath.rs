//! Several routes to one destination in use at once.
//!
//! Route selection chooses one route, and one only is advertised; the
//! forwarding table may share the traffic among it and the routes it beat
//! by nothing but a tie-break. RFC 4271 §9.1.2.2 tells the preferences,
//! steps a) to e), from the tie-breaks after them: a route level with the
//! best through e) is as good a way there.
//!
//! How many are used, for external and for internal routes, is
//! [`Multipath`], 1 of each by default: none but the best. The set does
//! not depend on the order the routes came in, as route selection does
//! not. Two routes with one next hop are one way there and count once.
//!
//! The share of each is equal, unless every route in the set says how much
//! bandwidth its way has, in a Link Bandwidth extended community: then
//! traffic follows the bandwidths.
//!
//! Implements: RFC 10005 §2 (the community), §3.2 ("When all contributing
//! paths have a non-zero value [...] the bandwidth values of those paths
//! (or their ratio) can be utilized as weights"; its value is no input to
//! route selection), §4 (of several communities the lowest value; a
//! negative one ignored; "If any of the paths lack a valid Link Bandwidth
//! Extended Community, equal load-balancing SHOULD be used").

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::update::PeerKind;

use crate::Policies as _;
use crate::attr_set::AttrSet;
use crate::attrs::Forward;
use crate::nexthop::Hop;
use crate::pool::Packed;
use crate::store::{Destination, Route};
use crate::{FibChange, Output, Rib, Sink};

/// How many routes to a destination may be used at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Multipath {
    /// Of routes from external peers; 1 uses the best alone.
    pub external: u8,
    /// Of routes from internal peers. The interior cost is not known
    /// (RFC 4271 §9.1.2.2 e), so routes through border routers at
    /// different distances count as level.
    pub internal: u8,
    /// Whether routes from different neighboring ASes may be used
    /// together.
    pub relax: bool,
}

impl Default for Multipath {
    fn default() -> Self {
        Multipath {
            external: 1,
            internal: 1,
            relax: false,
        }
    }
}

impl Multipath {
    /// How many routes of a peer of kind `kind` may be used.
    #[must_use]
    pub fn limit(self, kind: PeerKind) -> usize {
        usize::from(match kind {
            PeerKind::External => self.external,
            // RFC 5065 §5.3: "treat a route that is learned from a peer that is
            // in the same confederation ... as "internal"."
            PeerKind::Internal | PeerKind::Confederation => self.internal,
        })
    }

    /// Whether any destination may have several.
    #[must_use]
    pub fn enabled(self) -> bool {
        self.external > 1 || self.internal > 1
    }
}

/// One hop of several, and its share of the traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Weighted {
    /// The hop.
    pub hop: Hop,
    /// Its weight, 1 to [`MAX_WEIGHT`], relative to the others'.
    pub weight: u16,
}

/// The greatest weight: what Linux has room for in a next hop.
pub const MAX_WEIGHT: u16 = 256;

/// What the FIB sends a destination's traffic through: one hop, or several
/// sorted by hop, each once.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Hops {
    /// One.
    One(Hop),
    /// Several.
    Several(Arc<[Weighted]>),
}

impl From<Hop> for Hops {
    fn from(hop: Hop) -> Hops {
        Hops::One(hop)
    }
}

impl Hops {
    /// The only one, or the first of several.
    #[must_use]
    pub fn first(&self) -> Hop {
        match self {
            Hops::One(hop) => *hop,
            // invariant: there are two at least.
            Hops::Several(all) => all.first().map_or(Hop::DISCARD, |w| w.hop),
        }
    }

    /// The same, with `source` for the address that packets of our own go out with, of a
    /// route with `metric`.
    #[must_use]
    pub(crate) fn with(self, source: Option<IpAddr>, metric: Option<u32>) -> Hops {
        let with = |hop: Hop| Hop {
            source,
            metric,
            ..hop
        };
        match self {
            Hops::One(hop) => Hops::One(with(hop)),
            Hops::Several(hops) => {
                let all = hops.iter().map(|w| Weighted {
                    hop: with(w.hop),
                    weight: w.weight,
                });
                Hops::Several(all.collect())
            }
        }
    }
}

/// The bandwidth in bytes a second a route's Link Bandwidth extended
/// community gives, transitive or not: the lowest if there are several
/// (RFC 10005 §4). A negative value, and one that is no finite number, is
/// ignored.
#[must_use]
pub fn link_bandwidth(attrs: &AttrSet) -> Option<f32> {
    attrs
        .ext_communities()
        .filter_map(|c| match c.0 {
            // RFC 10005 §2: type 0x00 or 0x40, sub-type 0x04, a 2-octet
            // Global Administrator that means nothing here, and an IEEE
            // 754 single.
            [0x00 | 0x40, 0x04, _, _, a, b, c, d] => Some(f32::from_be_bytes([a, b, c, d])),
            _ => None,
        })
        .filter(|v| v.is_finite() && *v >= 0.0)
        .min_by(f32::total_cmp)
}

/// The hops of ways with these bandwidths, two ways through one hop
/// together. `None` for no way.
fn share(ways: &[(Hop, Option<f32>)]) -> Option<Hops> {
    // RFC 10005 §3.2 leaves a mix of zero and non-zero values to local
    // policy: equal shares, as when one has no value (§4).
    let weighted = ways.iter().all(|(_, b)| b.is_some_and(|b| b > 0.0));
    let mut hops: BTreeMap<Hop, f64> = BTreeMap::new();
    for (hop, bandwidth) in ways {
        let part = bandwidth.filter(|_| weighted).map_or(1.0, f64::from);
        *hops.entry(*hop).or_default() += part;
    }
    if hops.len() < 2 {
        return hops.into_keys().next().map(Hops::One);
    }
    let most = hops.values().copied().fold(0.0, f64::max);
    // The nearest of the 256 weights with the greatest at the top, one at
    // least. Equal shares come out as 1 each: only the ratio counts.
    let mut weights: Vec<u16> = hops
        .values()
        .map(|part| {
            let exact = part / most * f64::from(MAX_WEIGHT);
            (1..=MAX_WEIGHT)
                .rev()
                .find(|w| f64::from(*w) - 0.5 <= exact)
                .unwrap_or(1)
        })
        .collect();
    let common = weights.iter().copied().fold(0, gcd);
    for w in &mut weights {
        *w /= common;
    }
    Some(Hops::Several(
        hops.into_keys()
            .zip(weights)
            .map(|(hop, weight)| Weighted { hop, weight })
            .collect(),
    ))
}

fn gcd(a: u16, b: u16) -> u16 {
    if b == 0 { a } else { gcd(b, a % b) }
}

/// The hops that a route with `attrs` came with, if it did with any.
///
/// Time: O(1).
pub(crate) fn came_with(attrs: &AttrSet) -> Option<Hops> {
    let hops = attrs.extra()?.hops.as_ref()?;
    Some(match &hops[..] {
        [one] => Hops::One(one.hop),
        _ => Hops::Several(Arc::clone(hops)),
    })
}

/// Takes what comes out and drops it.
pub(crate) struct Discard;

impl Sink for Discard {
    fn put(&mut self, _: Output) {}
}

impl crate::Sessions {
    /// Whether any destination may have several hops.
    pub(crate) fn may_share(&self) -> bool {
        self.multipath.enabled() || self.hops_given
    }

    /// The routes of `dest` in use, the best first: with it those level
    /// with it, as many as [`Multipath`] allows with different next hops,
    /// in the order of the tie-breaks. Not those that the kernel is not to have.
    pub(crate) fn in_use<'a>(
        &self,
        prefix: Prefix,
        dest: &'a Destination,
    ) -> Vec<(&'a Packed, u32)> {
        let Some(best) = dest.best() else {
            return Vec::new();
        };
        let limit = self.multipath.limit(self.peer(best.peer()).neighbor.kind);
        // One that drops its traffic shares it with none.
        let pool = self.pool();
        if limit < 2
            || dest.candidates() < 2
            || pool.attrs(best).marks().forward != Forward::NextHop
        {
            return dest.iter().take(1).collect();
        }
        let mut next_hops = HashSet::new();
        // What of the best is for the kernel is seen to with the whole.
        let goes = |r: &Packed| std::ptr::eq(r, best) || self.is_for_kernel(prefix, r);
        self.decide()
            .level(&self.nexthops, dest, self.multipath.relax)
            .into_iter()
            .filter(|(r, _)| {
                pool.attrs(r).marks().forward == Forward::NextHop
                    && goes(r)
                    && next_hops.insert(pool.next_hop(r))
            })
            .take(limit)
            .collect()
    }

    /// Whether policy lets the kernel have `route`.
    ///
    /// Time: O(1), and what policy takes if it has a say in it.
    fn is_for_kernel(&self, prefix: Prefix, route: &Packed) -> bool {
        if !self.cx.policies.filters_kernel() {
            return true;
        }
        let route = self.pool().used(route);
        let hops = self.nexthops.current_hop(route.next_hop()).map(Hops::One);
        self.to_kernel((prefix.family(), prefix), &route, hops)
            .is_some()
    }

    /// What the FIB is to send the traffic of `dest`, the routes to `prefix`, through; `None`
    /// without a best route.
    pub(crate) fn hops(&self, prefix: Prefix, dest: &Destination) -> Option<Hops> {
        // Those that it came with say so.
        let best = dest.best().map(|best| self.pool().attrs(best));
        if let Some(hops) = best.and_then(|a| came_with(a)) {
            return Some(hops);
        }
        let ways: Vec<(Hop, Option<f32>)> = self
            .in_use(prefix, dest)
            .into_iter()
            // A candidate's next hop resolves (`judge`).
            .filter_map(|(r, _)| {
                let attrs = self.pool().attrs(r);
                let hop = self.nexthops.current_hop(attrs.target())?;
                Some((hop, link_bandwidth(attrs)))
            })
            .collect();
        share(&ways)
    }

    /// The hops of `dest`, noted as what the FIB is given for `prefix`,
    /// after those noted before, if several.
    pub(crate) fn note_hops(
        &mut self,
        prefix: Prefix,
        dest: Option<&Destination>,
    ) -> (Option<Hops>, Option<Hops>) {
        let hops = dest.and_then(|d| self.hops(prefix, d));
        let before = match &hops {
            Some(h @ Hops::Several(_)) => self.several.insert(prefix, h.clone()),
            _ => self.several.remove(prefix),
        };
        (before, hops)
    }

    /// The filters for `best`, the best route to `prefix`, may answer otherwise than when the
    /// FIB was given `previous`: tell it and the others that routes go to.
    ///
    /// Time: as [`note_hops`](Self::note_hops).
    pub(crate) fn resend(
        &mut self,
        (family, prefix): (AddressFamily, Prefix),
        dest: &Destination,
        best: &Route,
        previous: Option<Hops>,
        out: &mut impl Sink,
    ) {
        if self.may_share() {
            self.note_hops(prefix, Some(dest));
        }
        let next_hop = self.given(prefix, best);
        if self.crossings.has(family) {
            self.cross((family, prefix), Some(best), out);
        }
        if self.cx.policies.igps() > 0 {
            self.tell_igps((family, prefix), Some(best), out);
        }
        if next_hop != previous {
            out.put(Output::Fib(FibChange {
                family,
                prefix,
                next_hop,
                previous,
            }));
        }
    }

    /// What the FIB was given for `prefix`, whose best route is `best`.
    pub(crate) fn given(&self, prefix: Prefix, best: &Route) -> Option<Hops> {
        let hops = match self.several.get(prefix) {
            Some(hops) => Some(hops.clone()),
            None => came_with(&best.attrs)
                .or_else(|| self.nexthops.current_hop(best.next_hop()).map(Hops::One)),
        };
        self.to_kernel((self.cx.names.family(prefix), prefix), best, hops)
    }
}

impl Rib {
    /// How many routes to a destination are used at once.
    #[must_use]
    pub fn multipath(&self) -> Multipath {
        self.s.multipath
    }

    /// Use `multipath` from now on: the FIB gets each destination whose
    /// hops change. No best route does, so no peer hears of it. How many
    /// destinations changed.
    pub fn set_multipath(&mut self, multipath: Multipath, out: &mut impl Sink) -> usize {
        if self.s.multipath == multipath {
            return 0;
        }
        self.s.multipath = multipath;
        self.share_all_again(out)
    }

    /// [`Rib::share_again`] for all families.
    ///
    /// Time: O(n), n the destinations.
    pub(crate) fn share_all_again(&mut self, out: &mut impl Sink) -> usize {
        let mut changed = 0;
        for family in [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST] {
            // RFC 4724 §4.1: nothing for the FIB while route selection is
            // deferred; its end notes the hops.
            if !self.s.deferred(family) {
                changed += self.share_again(family, out);
            }
        }
        changed
    }

    /// Work out the hops of every destination of `family` again, and tell
    /// the FIB those that change; how many did.
    pub(crate) fn share_again(&mut self, family: AddressFamily, out: &mut impl Sink) -> usize {
        let Some(table) = (self.tables.get(family)).filter(|_| family.is_unicast()) else {
            return 0;
        };
        let mut changed = 0;
        for (prefix, dest) in table.after(None) {
            // One route has one hop, before and after, unless it came with several.
            if dest.candidates() < 2 && !self.s.hops_given {
                continue;
            }
            let best = self.s.best(dest);
            let previous = best.and_then(|b| self.s.given(prefix, &b));
            let (_, next_hop) = self.s.note_hops(prefix, Some(dest));
            let of = (family, prefix);
            let best = self.s.best(dest);
            let next_hop = best.and_then(|b| self.s.to_kernel(of, &b, next_hop));
            if next_hop != previous {
                changed += 1;
                out.put(Output::Fib(FibChange {
                    family,
                    prefix,
                    next_hop,
                    previous,
                }));
            }
        }
        changed
    }
}
